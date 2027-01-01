"""The sessions a hunt may use, as the ENGINE holds them, per agent token (``blackwall hunt --session A=1234``).

Set with the token (human only), never by the agent. A token minted with them, an empty list too, is a hunt's: it may use
the session of its accounts' requests and of the requests it sent itself, and nothing else of the user: no other History
request, cookie jar, session rule or shared browser window (``mine``). No other token is touched by anything here.

The agent names an account by the number of its request. Its values stay in the engine, which puts them on the request
(``Loan``), follows the ones the site renews (``learn``) and takes them out of everything the agent's process gets
(``hidden``). They live in memory until the token ends; the recorded request and the user's cookie jar stay as they are.

Answers that look logged out make the engine ask whether the account still is logged in (``due``, ``set_login``). Only a clear no
closes it, for the rest of the run: whoever names it then is refused before anything is sent, and told what to do instead."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import contextvars
import html
import json
import re
import threading
import time
from functools import lru_cache
from typing import Any, AsyncIterator, Callable, Iterable, Optional
from urllib.parse import quote, unquote, urljoin, urlsplit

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
# When answers look logged out, the account's page is asked for at once, then again after so many seconds or so many such answers
# in a row (twice as many after each "still logged in"), and not more often than MAX_ASKS times in a run.
ASK_EVERY_S, ASK_IN_A_ROW, MAX_ASKS = 30.0, 5, 20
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
        self.away: Optional[dict] = None            # what the same page was without a session, at the start
        self.lock = threading.Lock()                # held while the site is asked about the account
        self.turn = threading.Lock()                # held by the one request of a job that may be under way (``Loan.turn``)
        self.seen = 0.0                             # when it was last shown to be logged in
        self.sure = True                            # ... and was that the last thing the site said about it?
        # (``due``) did an answer look logged out since the site was last asked; how many in a row; how often and when it was asked
        self.odd, self.in_a_row, self.asks, self.asked, self.patience = False, 0, 0, float("-inf"), ASK_IN_A_ROW
        self.odd_at = 0.0                           # when an answer last looked so
        self.down: Optional[tuple[float, str]] = None       # since when it is logged out, and how that was seen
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

    def carried(self, url: str, headers, rows: Optional[list[dict]] = None, past: bool = False, whole: bool = True) -> bool:
        """Did this request go out with the session the account has now (with ``rows``; ``past``: has or had)? ``whole`` False: one
        or more of its cookies may be others, but none whose name says "session"."""
        from blackwall import authz
        if authz.origin_of(url) != authz.origin_of(self.url):
            return False
        headers = _pairs(headers)
        sent: dict[str, set[str]] = {}
        for k, v in headers:
            for n, c in _cookies(v) if k.lower() == "cookie" else ():
                sent.setdefault(n, set()).add(c)
        fresh = self.fresh(url, rows)
        fits = {n for n in self.telling if sent.get(n) and sent[n] <= (self.past[n] if past or n not in fresh else {fresh[n]})}
        if fits != self.telling and (whole or not fits or any(authz._SESSION_COOKIE.search(n) for n in self.telling - fits)):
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

    def due(self) -> bool:
        """Do its answers look so much like a visitor's that the site is to be asked about it now?"""
        return self.odd and self.down is None and self.asks < MAX_ASKS and (
            time.monotonic() - self.asked >= ASK_EVERY_S or self.in_a_row >= self.patience)

    def closed(self, others: Iterable["Account"] = ()) -> str:
        """What the agent is told once it is ``down``."""
        since, why = self.down or (0.0, "")
        left = [a.name for a in others if a is not self and a.down is None]
        return (f"account {self.name} is logged out since {time.strftime('%H:%M:%S', time.localtime(since))} ({why}) and stays closed for "
                "the rest of this run: Blackwall does not log in again. Record what you found so far, and go on "
                + (f"with account {' and '.join(left)} or " if left else "") + "without a session")

    def state(self) -> dict:
        """For the run's report."""
        at = self.down[0] if self.down else self.seen
        return {"name": self.name, "flow_id": self.flow_id, "state": "logged out" if self.down else "logged in" if self.sure else "not known",
                "at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(at)) if at else None}


class SessionEnded(ValueError):
    """The account is logged out. Nothing was sent."""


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
_ask: Callable[[Account], None] = lambda a: None


def set_login(settle: Callable[[Account], None], ask: Callable[[Account], None]) -> None:
    """``blackwall.hunt_login`` decides about the cookies in ``doubt``, and about an account whose answers look logged out (it
    sends requests, which this package does not)."""
    global _settle, _ask
    _settle, _ask = settle, ask


def _whose(accounts: Iterable[Account], url: str, headers, past: bool = False) -> tuple[Optional[Account], Optional[list[dict]]]:
    """(the account whose session this request went out with, its cookies then); ``past``: has or had. A cookie of it that the agent
    changed (``TrackingId=x'``) makes it nobody's only when it says "session", or when two accounts fit."""
    sets = [(a, rows) for a in accounts for rows in (a.rows, a.doubt) if rows is not None]
    for whole in (True, False):
        found = [x for x in sets if x[0].carried(url, headers, x[1], past, whole)]
        if found and (whole or len({x[0].name for x in found}) == 1):
            return found[0]
    return None, None


def _refuse(why: Exception, use: bool, status: int = 400) -> Exception:
    from fastapi import HTTPException
    return HTTPException(status, str(why)) if use else RuleRefused(str(why))


def _lendable(flow_id: int, row, use: bool) -> tuple[Any, Optional[Account]]:
    """``session_row`` before the values are renewed, and the account whose session it is."""
    from blackwall import project
    accounts = mine() or []
    a = next((x for x in accounts if x.flow_id == flow_id and x.since == project.begun()), None)
    if a is None and (row is None or row["owner"] is None or row["owner"] != owner_key(*current.get())):
        names = ", ".join(f"{x.name}: {x.flow_id}" for x in accounts)
        raise _refuse(ValueError(f"session_from_flow_id={flow_id}: a hunt may use only the session of "
                                 + (f"its accounts ({names}) and of " if names else "") + "requests it sent itself"), use, 403)
    row = a.row if a else {k: row[k] for k in row.keys()}
    a = a or _whose(accounts, str(row["url"]), json.loads(row["req_headers"] or "[]"), past=True)[0]
    if a is not None and a.down:
        raise _refuse(SessionEnded(f"{a.closed(accounts)}. Nothing was sent"), use, 409)
    return row, a


def closed_for(rows: Iterable) -> Optional[str]:
    """Why these stored requests are not worth sending again for the hunt in progress: one went out with an account that is
    logged out now."""
    accounts = mine()
    if not accounts or all(a.down is None for a in accounts):
        return None
    found = (_whose(accounts, str(r["url"]), json.loads(r["req_headers"] or "[]"), past=True)[0] for r in rows)
    return next((a.closed(accounts) for a in found if a is not None and a.down), None)


def session_row(flow_id: int, row, use: bool = True):
    """The stored request ``row`` of ``flow_id`` (None: unknown) as the call in progress may take a session from it. Not a
    hunt's call: ``row``. A hunt's: only an account's request or one the run sent itself, with the values the site has
    renewed since; anything else is refused. ``use`` False: a plan, nothing is sent and the values are the recorded ones."""
    if mine() is None:
        return row
    row, a = _lendable(flow_id, row, use)
    if a is None or not use:
        return row
    _settle(a)
    return {**row, "req_headers": json.dumps(a.renewed(str(row["url"]), json.loads(row["req_headers"] or "[]")))}


# Is another request of the same job under way? Then it is not known whose answer is the newest (``learn``).
_crowd: contextvars.ContextVar[bool] = contextvars.ContextVar("blackwall_session_crowd", default=False)


class Loan:
    """The session of one ``session_from_flow_id``, for each request of a call (``lend``). ``account``: whose it is, None for one
    that the run opened itself."""

    def __init__(self, flow_id: int, row: dict, account: Optional[Account]) -> None:
        self.flow_id, self.account, self.url = flow_id, account, str(row["url"])
        self.headers = _pairs(json.loads(row["req_headers"] or "[]"))
        self.says: dict[str, list[str]] = {}        # what ``on`` last said: for the result of a job

    def fits(self, url: str) -> bool:
        """Does it belong to ``url``: the same scheme, host and port?"""
        from blackwall import authz
        return bool(authz.origin_of(url)[1]) and authz.origin_of(url) == authz.origin_of(self.url)

    def on(self, url: str, headers, use: bool = True) -> tuple[list[tuple[str, str]], dict]:
        """(the ``headers`` of a request to ``url`` with the session, what the answer says about that). What is typed goes first: a
        header as a whole, in Cookie each name by itself, and the other cookies of the session come after them. ``use`` False: a
        plan, with the recorded values. ValueError: why it cannot be had."""
        from blackwall import authz
        a, headers = self.account, _pairs(headers)
        if a is not None and use:
            if a.down:
                raise SessionEnded(f"{a.closed(mine() or ())}. This request was not sent")
            _settle(a)
        typed = {k.lower() for k, _ in headers}
        got, skipped = authz.borrowed_session(self.flow_id, self.url, a.renewed(url, self.headers) if a is not None and use else self.headers,
                                              url, typed - {"cookie"})
        names = {k.lower() for k, _ in got}
        at = next((i for i, (k, _) in enumerate(headers) if k.lower() == "cookie"), None)
        if at is not None:
            written = {n for k, v in headers if k.lower() == "cookie" for n, _ in _cookies(v)}
            rest = "; ".join(f"{n}={c}" for k, v in got if k.lower() == "cookie" for n, c in _cookies(v) if n not in written)
            got = [(k, v) for k, v in got if k.lower() != "cookie"]
            if rest:                    # (what was typed stays as it is, to the byte)
                headers[at] = (headers[at][0], f"{headers[at][1]}; {rest}" if headers[at][1].strip() else rest)
            else:
                names.discard("cookie")
        self.says = {"session_headers_from_flow": sorted(names), "cookies_skipped_bot_check": skipped}
        return [*headers, *got], self.says

    async def put_on(self, url: str, headers) -> list[tuple[str, str]]:
        """``on``, on the event loop."""
        a = self.account
        if a is not None and (a.doubt is not None or a.lock.locked()):         # (the site is asked first)
            return (await asyncio.to_thread(self.on, url, headers))[0]
        return self.on(url, headers)[0]

    @contextlib.asynccontextmanager
    async def turn(self, alone: bool = False) -> AsyncIterator[None]:
        """Around one request of a job. A site that renews the login gets them one after the other: of several answers at once it is
        not known which one holds the newest. ``alone``: the job sends one at a time anyway."""
        a = self.account
        one = a is not None and a.rolls
        while one and not a.turn.acquire(blocking=False):
            await asyncio.sleep(0.01)
        was = _crowd.set(not (one or alone))
        try:
            yield
        finally:
            _crowd.reset(was)
            if one:
                a.turn.release()

    async def over(self) -> Optional[str]:
        """After an answer: why the job ends, when the account turns out to be logged out."""
        return await fallen([self.account] if self.account else ())


def used(requests: Iterable[tuple[str, Any]]) -> list[Account]:
    """The accounts of the hunt in progress whose session one of these requests (url, headers) carries."""
    accounts = mine() or ()
    names = {a.name for u, h in requests if accounts and (a := _whose(accounts, u, h, past=True)[0]) is not None}
    return [a for a in accounts if a.name in names]


async def fallen(accounts: Iterable[Account]) -> Optional[str]:
    """After an answer of a job that uses these: why it ends, when one turns out to be logged out."""
    for a in accounts:
        if a.due():
            await asyncio.to_thread(_ask, a)
        if a.down:
            return a.closed(mine() or ())
    return None


def lend(flow_id: int, use: bool = True, to: Optional[str] = None) -> Loan:
    """The session of ``flow_id`` for the call in progress, which must be a hunt's, and (``to``) one it can use for this address.
    ``use``, and what it raises: ``session_row``."""
    from blackwall import db
    if mine() is None:
        raise _refuse(ValueError("session_from_flow_id: here only a hunt may name a request (blackwall hunt --session)"), use)
    conn = db.connect()
    try:
        row = db.get_flow_raw(conn, flow_id)
    finally:
        conn.close()
    loan = Loan(flow_id, *_lendable(flow_id, row, use))
    if to is not None:
        try:
            loan.on(to, (), use=False)
        except ValueError as exc:
            raise _refuse(exc, use)
    return loan


def with_session(item, url: str, use: bool = True) -> tuple[Any, dict]:
    """(``item`` with the session headers of its ``session_from_flow_id`` among its ``headers``, what the answer says about
    them): a RepeaterRequest or a RaceItem that goes to ``url``. ``use``: see ``session_row``."""
    fid = item.session_from_flow_id
    if fid is None:
        return item, {}
    try:
        loan = lend(fid, use)
        if getattr(item, "raw", None) is not None:
            raise ValueError("session_from_flow_id needs the request in parts (method, url, headers), not raw")
        headers, says = loan.on(url, item.headers, use)
    except ValueError as exc:
        raise _refuse(exc, use)
    return item.model_copy(update={"headers": headers, "session_from_flow_id": None}), says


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
        a = _whose(accounts, b.url, b.headers, past=True)[0]
        if a is not None and a.down:
            raise _refuse(SessionEnded(f"request {f}: {a.closed(accounts)}. Nothing was sent"), use, 409)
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


def given(a: Account, base: list[dict], url: str, got, not_ours: Iterable[str] = ()) -> tuple[list[dict], str]:
    """What an answer (``got``: its headers) to a request with the cookies ``base`` of an account gives it: (all its cookies
    then, "" nothing new / "cookie" one that is no login / "login" a new login / "gone" a cookie of the login is deleted).
    ``not_ours``: names of cookies that the request had from the agent and not from the account; so is what answers them."""
    from blackwall import authz, session
    at, fresh, rows, kinds = urlsplit(url), a.fresh(url, base), list(base), {""}
    for h in [v for k, v in _pairs(got) if k.lower() == "set-cookie"]:
        c = session.parse_set_cookie(h, at.hostname or "", at.path or "/")
        if c is None or c["name"] in not_ours:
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


def _path(url: str, to: str = "") -> str:
    try:
        return urlsplit(urljoin(url, to)).path
    except ValueError:
        return ""


def _as_visitor(a: Account, url: str, status: Optional[int], got, text: str) -> bool:
    """Does this answer to the account look like one to somebody who is not logged in? Only a sign: a page may be closed to this
    user, and a password is asked for in other places too."""
    from blackwall import active, authz
    to = next((v for k, v in _pairs(got) if k.lower() == "location"), "")
    was = a.away or {}
    if was.get("status_code") == status and (status == 403 or status in authz.REDIRECTS):       # as its own page without the session
        there = next((v for k, v in _pairs(was["resp_headers"]) if k.lower() == "location"), "")
        if status == 403 or _path(a.url, there) == _path(url, to):
            return True
    if status != 403 and authz.session_stale(active.Resp(status, "", _pairs(got), 0.0)):
        return True
    return 200 <= (status or 0) < 300 and len(authz._PASSWORD_FIELD.findall(text)) == 1 and not authz.LOGIN_HINT.search(_path(url))


def learn(method: str, url: str, sent, body: Optional[bytes], status: Optional[int], got, sure: bool = True, text: str = "") -> bool:
    """The answer (``got``: its headers) to a request the engine sent for the call in progress. When it went out with the
    session an account has now, to its origin, the cookies it sets are that account's. A new login is used at once only from
    a page that was simply read, when the site is known to renew it; after anything else (a change, an error, a redirect, a
    sign-out) it is in ``doubt``. ``sure`` False: several answers at once. A cookie of the login that is deleted stays, and a
    request that sends a password changes nothing: it logs in somebody else. Refused as logged out with cookies that were
    taken at once: now these are in doubt. ``text``: a page's body. True: the answer looks as if the account was logged out, which
    is counted for ``Account.due``."""
    accounts = mine()
    if not accounts:
        return False
    from blackwall import active, authz, session
    a, base = _whose(accounts, url, sent)
    if a is None:
        return False
    asked = base is not a.rows          # (a page in the browser goes on with what it was given)
    fresh = a.fresh(url, base)
    typed = {n for k, v in _pairs(sent) if k.lower() == "cookie" for n, c in _cookies(v) if c != fresh.get(n) and c not in a.past.get(n, ())}
    rows, kind = given(a, base, url, got, typed)
    odd = _as_visitor(a, url, status, got, text)
    with _lock:
        a.odd, a.in_a_row, a.odd_at = a.odd or odd, a.in_a_row + 1 if odd else 0, time.time() if odd else a.odd_at
    if status != 403 and authz.session_stale(active.Resp(status, "", _pairs(got), 0.0)):
        with _lock:
            if not asked and a.doubt is None and a.fresh(a.url) != a.fresh(a.url, a.good):
                a.rows, a.doubt = a.good, a.rows
        return odd
    if session._sends_password(body):
        return odd
    sure = sure and not _crowd.get()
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
    return odd


def learn_response(resp) -> None:
    """``learn`` for an httpx response and the redirects before it. ``extensions["bw_visitor"]``: when one came that looks
    logged out."""
    if not mine():
        return
    from blackwall import db
    for r in [*resp.history, resp]:
        q = r.request
        odd = learn(
            q.method, str(q.url), [(db.header_text(k), db.header_text(v)) for k, v in q.headers.raw], q.content, r.status_code,
            [(db.header_text(k), db.header_text(v)) for k, v in r.headers.raw], text=r.text if r.is_success else "")
        r.extensions["bw_visitor"] = time.time() if odd else None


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


def _with_state(accounts: list[Account], found: Any) -> Any:
    """``found`` with ``account_state`` while an account is logged out: {its name: what to do now}."""
    down = {a.name: a.closed(accounts) for a in accounts if a.down}
    return {**found, "account_state": down} if down and isinstance(found, dict) else found


async def hidden_answer(key: str, call):
    """``hidden`` for the HTTP answer of ``call``, a call of ``key`` (its token can end meanwhile). Before it goes out the site is
    asked about an account whose answers look logged out (``Account.due``)."""
    accounts = _held.get(key)
    resp = await call
    if not accounts:
        return resp
    from fastapi.responses import Response
    for a in accounts:
        if a.due() and _held.get(key):
            await asyncio.to_thread(_ask, a)
    data = b"".join([c if isinstance(c, bytes) else c.encode() async for c in resp.body_iterator]) if hasattr(resp, "body_iterator") \
        else resp.body

    def work() -> bytes:
        try:
            found = json.loads(data)
        except ValueError:
            return hidden(accounts, data.decode("utf-8", "surrogateescape")).encode("utf-8", "surrogateescape")
        return json.dumps(hidden(accounts, _with_state(accounts, found)), ensure_ascii=False).encode("utf-8", "surrogatepass")
    headers = {k: v for k, v in resp.headers.items() if k.lower() != "content-length"}
    return Response(content=await asyncio.to_thread(work) if data else b"", status_code=resp.status_code, headers=headers)
