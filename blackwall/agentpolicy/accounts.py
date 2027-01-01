"""The sessions a hunt may use, as the ENGINE holds them, per agent token (``blackwall hunt --session A=1234``).

Set with the token (human only), never by the agent. A token minted with them, an empty list too, is a hunt's: it may use
the session of its accounts' requests and of the requests it sent itself, and nothing else of the user: no other History
request, cookie jar, session rule or shared browser window (``mine``). No other token is touched by anything here.

The agent names an account by the number of its request. Its values stay in the engine, which puts them on the request
(``session_row``), follows the ones the site renews (``learn``) and takes them out of everything the agent's process gets
(``hidden``). They live in memory until the token ends; the recorded request and the user's cookie jar stay as they are."""
from __future__ import annotations

import base64
import html
import json
import re
import threading
import time
from functools import lru_cache
from typing import Any, Callable, Iterable, Optional
from urllib.parse import quote, unquote, urlsplit

from blackwall.agentpolicy.base import RuleRefused
from blackwall.agentpolicy.runs import _lock, current, owner_key

MAX_ACCOUNTS = 2
NAME = re.compile(r"[A-Za-z0-9_-]{1,20}")
MAX_COOKIES = 300               # a site can make up a new name in every answer
HIDDEN = "«hidden»"             # a session of the user's that this run may not use
_AWAY = re.compile(r"(?i)(log|sign)[-_]?(in|out|off|on)")
# What a cookie holds and a page says for other reasons too ("10001234", "dark-mode"): hidden in headers only
_ID = re.compile(r"\d{1,12}|[^@\s]+(?:@|%40)[\w.-]+")
_WORDS = re.compile(r"(?=.{0,19}\Z)[A-Za-z]+(?:[-_/. ][A-Za-z]+)*")
_held: dict[str, list["Account"]] = {}          # token -> its accounts; empty once it ended: never the user's sessions again


def _pairs(headers: Iterable) -> list[tuple[str, str]]:
    return [(str(h[0]), str(h[1])) for h in headers or () if len(h) == 2]


def _cookies(value: str) -> list[tuple[str, str]]:
    return [(n.strip(), v.strip()) for n, sep, v in (p.partition("=") for p in value.split(";")) if sep and n.strip()]


@lru_cache(4096)
def _carries(name: str) -> bool:
    """Does a header of this name carry a session: Cookie, Authorization, CSRF or another credential?"""
    from blackwall import authz
    return bool(authz.extract_session_headers([(name, "")]) or authz.credential_header(name))


def _odd(value: str, name: str = "") -> bool:
    """Is this value looked for in all text (``hidden``), and not only in headers?"""
    from blackwall import authz
    return len(value) >= 8 and not _ID.fullmatch(value) and (bool(authz._SESSION_COOKIE.search(name)) or not _WORDS.fullmatch(value))


def _bare(value: str) -> str:
    """``value`` of an Authorization header without its scheme."""
    return value.split(None, 1)[-1] if value.strip() else value


class Account:
    """One bound session. ``rows``: the cookies the site set during the run. ``doubt``: others it set in an answer that
    may have ended the session instead of renewing it; asked about before the next use (``_settle``). ``good``: the ones
    that last showed the account's own page. ``rolls``: the site was seen to renew the login."""

    def __init__(self, name: str, row: dict) -> None:
        from blackwall import authz, project
        self.name, self.row, self.flow_id, self.url = name, row, int(row["id"]), str(row["url"])
        self.since = project.generation()
        self.headers = _pairs(json.loads(row["req_headers"] or "[]"))
        self.other = {k.lower(): v for k, v in self.headers if _carries(k.lower()) and k.lower() != "cookie"}
        recorded = [c for k, v in self.headers if k.lower() == "cookie" for c in _cookies(v)]
        self.recorded = {n for n, _ in recorded}
        self.past: dict[str, set[str]] = {}         # name -> every value this account was known to have
        for n, v in recorded:
            self.past.setdefault(n, set()).add(v)
        mine = authz._own_cookies(self.headers)     # (not the analytics ones)
        self.telling = {n for n, v in mine.items() if authz._SESSION_COOKIE.search(n) or authz._RANDOM_COOKIE.fullmatch(v)} or set(mine)
        from blackwall.agentbrowser import is_bot_check_cookie
        self.telling = {n for n in self.telling if not is_bot_check_cookie(n)}      # (left out of every request)
        self.rows: list[dict] = []
        self.good = self.rows
        self.doubt: Optional[list[dict]] = None
        self.rolls = False
        self.page: Optional[dict] = None            # the last answer that showed the account (``db.get_flow``)
        self.guest: Optional[int] = None            # the flow of the last answer without a session
        self.lock = threading.Lock()                # held while ``doubt`` is asked about
        self.known = {v for _n, v in recorded} | set(self.other.values()) | {_bare(v) for v in self.other.values()}
        self.known.discard("")
        self.forms: dict[str, None] = {}            # the spellings looked for in text
        for n, v in [*recorded, *((n, _bare(v)) for n, v in self.other.items())]:
            self._look_for(v, n)

    def _look_for(self, value: str, name: str = "") -> None:
        self.known.add(value)
        if _odd(value, name):
            plain = unquote(value)
            for f in (value, plain, quote(plain, safe=""), quote(plain), html.escape(plain), plain.replace("/", "\\/")):
                if len(f) >= 8:
                    self.forms[f] = None

    def fresh(self, url: str, rows: Optional[list[dict]] = None) -> dict[str, str]:
        """{name: value} of the cookies of ``rows`` (the account's) that belong to ``url``."""
        import httpx
        from blackwall import session
        return {n: c["value"] for n, c in session.pick_for_url(self.rows if rows is None else rows, httpx.URL(url)).items()}

    def carried(self, url: str, headers, rows: Optional[list[dict]] = None, past: bool = False) -> bool:
        """Did this request go out with the session the account has now (with ``rows``; ``past``: has or had)?"""
        from blackwall import authz
        if authz.origin_of(url) != authz.origin_of(self.url):
            return False
        headers = _pairs(headers)
        sent: dict[str, set[str]] = {}
        for k, v in headers:
            for n, c in _cookies(v) if k.lower() == "cookie" else ():
                sent.setdefault(n, set()).add(c)
        fresh = self.fresh(url, rows)
        for n in self.telling:
            if not sent.get(n) or not sent[n] <= (self.past[n] if past or n not in fresh else {fresh[n]}):
                return False
        login = self.other.get("authorization")
        if login is not None and login not in [v for k, v in headers if k.lower() == "authorization"]:
            return False
        return bool(self.telling) or login is not None

    def renewed(self, url: str, headers) -> list[tuple[str, str]]:
        """``headers`` of a request of this account with the values the site has renewed since, and the cookies it added. A
        CSRF header that repeats a renewed cookie follows it."""
        fresh = self.fresh(url)
        out, new = [], dict(fresh)
        for k, v in _pairs(headers):
            if k.lower() == "cookie":
                parts = [(n, fresh[n] if n in fresh and c in self.past.get(n, ()) else c) for n, c in _cookies(v)]
                if parts != _cookies(v):
                    v = "; ".join(f"{n}={c}" for n, c in parts)
                for n, _ in parts:
                    new.pop(n, None)
            elif k.lower() in self.other and k.lower() != "authorization":
                for n, c in fresh.items():
                    if v in self.past.get(n, ()):
                        v = c
                    elif v in {unquote(p) for p in self.past.get(n, ())}:
                        v = unquote(c)
            out.append((k, v))
        if new:
            added = "; ".join(f"{n}={c}" for n, c in new.items())
            at = next((i for i, (k, _) in enumerate(out) if k.lower() == "cookie"), None)
            if at is None:
                out.append(("Cookie", added))
            else:
                out[at] = (out[at][0], f"{out[at][1]}; {added}" if out[at][1] else added)
        return out

    def adopt(self, rows: list[dict]) -> None:
        self.rows, self.doubt = rows, None
        for c in rows:
            self.past.setdefault(c["name"], set()).add(c["value"])


def mine() -> Optional[list[Account]]:
    """The accounts of the hunt whose call is in progress; None for everybody else."""
    who = current.get()
    return _held.get(who[0]) if who else None


def held(key: str) -> Optional[list[Account]]:
    """The accounts of the token ``key``: None when it is not a hunt's, empty once it ended."""
    return _held.get(key)


def close(key: str) -> None:
    """The token is a hunt's: from now on it uses no session but its own."""
    with _lock:
        _held[key] = []


def end(key: str) -> None:
    """The token ended: its sessions are forgotten, and it gets no others."""
    with _lock:
        if key in _held:
            _held[key] = []


_settle: Callable[[Account], None] = lambda a: None


def set_settle(fn: Callable[[Account], None]) -> None:
    """``blackwall.hunt_login`` decides about the cookies in ``doubt`` (it sends requests, which this package does not)."""
    global _settle
    _settle = fn


def session_row(flow_id: int, row, use: bool = True):
    """The stored request ``row`` of ``flow_id`` (None: unknown) as the call in progress may take a session from it. Not a
    hunt's call: ``row``. A hunt's: only an account's request or one the run sent itself, with the values the site has
    renewed since; anything else is refused. ``use`` False: a plan, nothing is sent and the values are the recorded ones."""
    from blackwall import project
    accounts = mine()
    if accounts is None:
        return row
    a = next((x for x in accounts if x.flow_id == flow_id and x.since == project.begun()), None)
    if a is None and (row is None or row["owner"] is None or row["owner"] != owner_key(*current.get())):
        names = ", ".join(f"{x.name}: {x.flow_id}" for x in accounts)
        why = (f"session_from_flow_id={flow_id}: a hunt may use only the session of " + (f"its accounts ({names}) and of " if names else "")
               + "requests it sent itself")
        if not use:
            raise RuleRefused(why)
        from fastapi import HTTPException
        raise HTTPException(403, why)
    row = a.row if a else {k: row[k] for k in row.keys()}
    if not use:
        return row
    headers = json.loads(row["req_headers"] or "[]")
    a = a or next((x for x in accounts if x.carried(str(row["url"]), headers, past=True)), None)
    if a is None:
        return row
    _settle(a)
    return {**row, "req_headers": json.dumps(a.renewed(str(row["url"]), headers))}


def with_session(item, url: str, use: bool = True) -> tuple[Any, dict]:
    """(``item`` with the session headers of its ``session_from_flow_id`` among its ``headers``, what the answer says about
    them): a RepeaterRequest or a RaceItem that goes to ``url``. ``use``: see ``session_row``."""
    fid = item.session_from_flow_id
    if fid is None:
        return item, {}
    from fastapi import HTTPException
    from blackwall import authz, db
    refuse = (lambda why: HTTPException(400, why)) if use else RuleRefused
    if mine() is None:
        raise refuse("session_from_flow_id: here only a hunt names the request; give the headers themselves")
    if getattr(item, "raw", None) is not None:
        raise refuse("session_from_flow_id needs the request in parts (method, url, headers), not raw")
    conn = db.connect()
    try:
        row = db.get_flow_raw(conn, fid)
    finally:
        conn.close()
    row = session_row(fid, row, use)
    try:
        got, skipped = authz.borrowed_session(fid, row["url"], _pairs(json.loads(row["req_headers"] or "[]")), url,
                                              {k.lower() for k, _ in item.headers})
    except ValueError as exc:
        raise refuse(str(exc))
    return (item.model_copy(update={"headers": [*item.headers, *got], "session_from_flow_id": None}),
            {"session_headers_from_flow": sorted({k.lower() for k, _ in got}), "cookies_skipped_bot_check": skipped})


def replayed(bases: list, priv: list, use: bool = True) -> list:
    """The recorded requests [(flow id, request)] of a run_authz call as a hunt may replay them: each with the session it was
    recorded with when that is an account's or the run sent it itself; any other with the one of ``priv_from_flow_id``
    (``priv``), or it is refused. ``use``: see ``session_row``."""
    accounts = mine()
    if accounts is None or not bases:
        return bases
    from fastapi import HTTPException
    from blackwall import active, db
    me = owner_key(*current.get())
    conn = db.connect()
    try:
        own = {f for f, _ in bases if (r := db.get_flow_raw(conn, f)) is not None and r["owner"] == me}
    finally:
        conn.close()
    out = []
    for f, b in bases:
        names = {k.lower() for k, _ in b.headers if _carries(k.lower())}
        a = next((x for x in accounts if x.carried(b.url, b.headers, past=True)), None)
        if a is not None and use:
            _settle(a)
            b = active.Base(b.method, b.url, a.renewed(b.url, b.headers), b.body)
        elif a is None and names and f not in own:
            if not priv:
                why = (f"request {f} was not sent by this run, and a hunt does not use the session it was recorded with: give "
                       "priv_from_flow_id (the account it is to be replayed with)")
                raise HTTPException(403, why) if use else RuleRefused(why)
            b = active.Base(b.method, b.url, [h for h in b.headers if h[0].lower() not in names] + list(priv), b.body)
        out.append((f, b))
    return out


def given(a: Account, base: list[dict], url: str, got) -> tuple[list[dict], str]:
    """What an answer (``got``: its headers) to a request with the cookies ``base`` of an account gives it: (all its cookies
    then, "" nothing new / "cookie" one that is no login / "login" a new login / "gone" a cookie of the login is deleted)."""
    from blackwall import authz, session
    at, fresh, rows, kinds = urlsplit(url), a.fresh(url, base), list(base), {""}
    for h in [v for k, v in _pairs(got) if k.lower() == "set-cookie"]:
        c = session.parse_set_cookie(h, at.hostname or "", at.path or "/")
        if c is None:
            continue
        name, value, gone = c["name"], c["value"], c["delete"] or not c["value"]
        login = name in a.telling or bool(authz._SESSION_COOKIE.search(name))
        if gone and name in a.recorded:         # not followed: the recorded value would come back in its place
            kinds.add("gone")
            continue
        if gone and name not in fresh:
            continue
        session._forget(rows, c)
        if not gone:
            with _lock:
                a._look_for(value, name)
            rows.append({**c, "updated_at": time.time()})
        if gone or ({fresh[name]} if name in fresh else a.past.get(name)) != {value}:
            kinds.add("login" if login else "cookie")
    return rows[-MAX_COOKIES:], next(k for k in ("gone", "login", "cookie", "") if k in kinds)


def learn(method: str, url: str, sent, body: Optional[bytes], status: Optional[int], got, sure: bool = True) -> None:
    """The answer (``got``: its headers) to a request the engine sent for the call in progress. When it went out with the
    session an account has now, to its origin, the cookies it sets are that account's. A new login is used at once only from
    a page that was simply read, when the site is known to renew it; after anything else (a change, an error, a redirect, a
    sign-out) it is in ``doubt``. ``sure`` False: several answers at once. A cookie of the login that is deleted stays, and a
    request that sends a password changes nothing: it logs in somebody else. Refused as logged out with cookies that were
    taken at once: now these are in doubt."""
    accounts = mine()
    if not accounts:
        return
    from blackwall import active, authz, session
    a, base = next(((x, r) for x in accounts for r in (x.rows, x.doubt) if r is not None and x.carried(url, sent, r)), (None, None))
    if a is None:
        return
    asked = base is not a.rows          # (a page in the browser goes on with what it was given)
    rows, kind = given(a, base, url, got)
    if status != 403 and authz.session_stale(active.Resp(status, "", _pairs(got), 0.0)):
        with _lock:
            if not asked and a.doubt is None and a.fresh(a.url) != a.fresh(a.url, a.good):
                a.rows, a.doubt = a.good, a.rows
        return
    if session._sends_password(body):
        return
    read = sure and method.upper() in ("GET", "HEAD") and 200 <= (status or 0) < 300 and kind != "gone" and not _AWAY.search(urlsplit(url).path)
    with _lock:
        if asked:
            a.doubt = rows
        elif not kind:
            a.rows = rows               # (the same values, perhaps for longer)
        elif kind == "cookie" or kind == "login" and read and a.rolls:
            a.adopt(rows)
        elif kind == "login" or rows != base:
            a.doubt = rows


def learn_response(resp) -> None:
    """``learn`` for an httpx response and the redirects before it."""
    if not mine():
        return
    from blackwall import db
    for r in [*resp.history, resp]:
        q = r.request
        learn(q.method, str(q.url), [(db.header_text(k), db.header_text(v)) for k, v in q.headers.raw], q.content, r.status_code,
              [(db.header_text(k), db.header_text(v)) for k, v in r.headers.raw])


def _in_header(name: str, value: str, mask) -> str:
    """A header value with each session value in it given to ``mask``; the names of cookies stay."""
    low = name.lower()
    if low == "cookie":
        return "; ".join(f"{n}={mask(v)}" for n, v in _cookies(value))
    if low in ("set-cookie", "set-cookie2"):
        first, sep, rest = value.partition(";")
        n, eq, v = first.partition("=")
        return f"{n}={mask(v.strip()) if v.strip() else ''}{sep}{rest}" if eq else value
    return mask(value)


_SETS = {"set-cookie", "set-cookie2"}


def _secret(name: str, value: str) -> bool:
    """Is this header of a request a session, or a long random value that could be one under a name of the site's own?"""
    from blackwall import authz
    return _carries(name.lower()) or name.lower() not in ("host", "x-forwarded-host") and bool(authz._RANDOM_COOKIE.fullmatch(value.strip()))


def _mask_headers(headers, request: bool = True) -> list[list[str]]:
    return [[k, _in_header(k, v, lambda _v: HIDDEN) if k.lower() in _SETS or _carries(k.lower()) or request and _secret(k, v) else v]
            for k, v in _pairs(headers)]


def search_headers(value: Any) -> Any:
    """Stored headers (JSON text) as the call in progress may search them: a hunt without the values of sessions."""
    if mine() is None:
        return value
    try:
        return json.dumps(_mask_headers(json.loads(value)), ensure_ascii=False)
    except (TypeError, ValueError):
        return value


# The requests around one of the user's in which its sessions are looked for: a token stands in the answer that brought it
# and in the headers of the requests after it.
_BEFORE, _AFTER = 500, 1500


def readable(flow: dict) -> dict:
    """A History flow (``db.get_flow``) as a hunt may read it. One that the run did not send keeps the names of its session
    headers and cookies, not the values, and these are taken out of its bodies and URL too. ``session_by_engine`` tells the
    MCP server to pass the number of a session's request on instead of its headers."""
    if mine() is None:
        return flow
    from blackwall import db
    flow, me, fid = {**flow, "session_by_engine": True}, owner_key(*current.get()), flow["id"]
    conn = db.connect()
    try:
        r = db.get_flow_raw(conn, fid)
        if r is not None and r["owner"] == me:
            return flow
        around = conn.execute("SELECT req_headers, resp_headers FROM flows WHERE id BETWEEN ? AND ? AND owner IS NOT ?",
                              (fid - _BEFORE, fid + _AFTER, me)).fetchall()
    finally:
        conn.close()
    found: dict[str, None] = {}

    def note(name: str, value: str) -> None:
        for v in {value, _bare(value)}:
            if _odd(v, name):
                found.update(dict.fromkeys((v, unquote(v), v.replace("/", "\\/"))))
    for sent, answered in around:
        for k, v in _pairs(json.loads(sent or "[]")):
            if k.lower() == "cookie":
                for n, c in _cookies(v):
                    note(n, c)
            elif _secret(k, v):
                note("", v)
        for k, v in _pairs(json.loads(answered or "[]")):
            for n, c in _cookies(v.partition(";")[0]) if k.lower() in _SETS else ():
                note(n, c)
    forms = sorted(found, key=len, reverse=True)
    flow["req_headers"], flow["resp_headers"] = _mask_headers(flow.get("req_headers")), _mask_headers(flow.get("resp_headers"), False)
    if flow.get("source") == "raw":             # the headers of a raw send are in its bytes
        flow["req_body"] = {"text": HIDDEN, "base64": None, "size": (flow.get("req_body") or {}).get("size", 0), "truncated": False}
    return {k: _replace(v, forms, HIDDEN) for k, v in flow.items()}


def _replace(value: Any, forms: Iterable[str], by: str) -> Any:
    """``value`` (JSON data) with every text of ``forms`` replaced, in bodies given as base64 too."""
    if isinstance(value, str):
        for f in forms:
            if f in value:
                value = value.replace(f, by)
        return value
    if isinstance(value, dict):
        return {k: _in_base64(v, forms, by) if k.endswith("base64") and isinstance(v, str) else _replace(v, forms, by)
                for k, v in value.items()}
    if isinstance(value, list):
        return [_replace(v, forms, by) for v in value]
    return value


def _in_base64(value: str, forms: Iterable[str], by: str) -> str:
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        return _replace(value, forms, by)
    new = raw
    for f in forms:
        new = new.replace(f.encode("utf-8", "surrogatepass"), by.encode())
    return value if new == raw else base64.b64encode(new).decode("ascii")


# The request as it went out, in one text or as a hex dump: nothing the agent's side reads, and values are cut up in it.
_AS_SENT = ("sent_raw", "sent_request")


def _hide(value: Any, a: Account) -> Any:
    def mask(v: str) -> str:
        return f"«session {a.name}»" if v in a.known or _bare(v) in a.known else v

    def headers(x: Any) -> Any:
        if isinstance(x, dict):
            return {k: None if k in _AS_SENT or k.endswith("_hex") else headers(v) for k, v in x.items()}
        if isinstance(x, list):
            if len(x) == 2 and all(isinstance(v, str) for v in x) and (x[0].lower() in _SETS or _carries(x[0].lower())):
                return [x[0], _in_header(x[0], x[1], mask)]
            return [headers(v) for v in x]
        return x
    with _lock:
        forms = sorted(a.forms, key=len, reverse=True)
    return _replace(headers(value), forms, f"«session {a.name}»")


def hidden(accounts: Optional[list[Account]], value: Any) -> Any:
    """``value`` (JSON data) as the process of the hunt with these ``accounts`` may get it: no value that one has or had."""
    for a in accounts or ():
        value = _hide(value, a)
    return value


async def hidden_answer(key: str, call):
    """``hidden`` for the HTTP answer of ``call``, a call of ``key``. (Its token can end meanwhile.)"""
    accounts = _held.get(key)
    resp = await call
    if not accounts:
        return resp
    import asyncio
    from fastapi.responses import Response
    data = b"".join([c if isinstance(c, bytes) else c.encode() async for c in resp.body_iterator]) if hasattr(resp, "body_iterator") \
        else resp.body

    def work() -> bytes:
        try:
            found = json.loads(data)
        except ValueError:
            return hidden(accounts, data.decode("utf-8", "surrogateescape")).encode("utf-8", "surrogateescape")
        return json.dumps(hidden(accounts, found), ensure_ascii=False).encode("utf-8", "surrogatepass")
    headers = {k: v for k, v in resp.headers.items() if k.lower() != "content-length"}
    return Response(content=await asyncio.to_thread(work) if data else b"", status_code=resp.status_code, headers=headers)
