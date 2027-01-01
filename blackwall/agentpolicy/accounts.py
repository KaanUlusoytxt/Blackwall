"""The sessions a hunt may use, as the ENGINE holds them, per agent token (``blackwall hunt --session A=1234``).

Set with the token (human only), never by the agent. A token minted with them, an empty list too, is a hunt's: it may use
the session of its accounts' requests and of the requests it sent itself, and nothing else of the user: no other History
request, cookie jar, session rule or shared browser window (``mine``). No other token is touched by anything here.

The agent names an account by the number of its request. Its values stay in the engine, which puts them on the request
(``Loan``), follows the ones the site renews (``learn``) and takes them out of everything the agent's process gets
(``hidden``). They live in memory until the token ends; the recorded request and the user's cookie jar stay as they are.

Of the other requests of the user's it reads no more than an outline (``View``, ``outline``): address, names of parameters,
status, type and sizes. There is no list of what could be a session in them.

What the agent's side reads, it also searches and compares: every search, pattern and marker of a hunt runs on the text with
the values taken out (``shown``, ``seen_row``, ``View``), or asking often enough would tell them letter by letter.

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

from blackwall.agentpolicy.account import judge
from blackwall.agentpolicy.base import RuleRefused
from blackwall.agentpolicy.runs import _lock, current, owner_key

MAX_ACCOUNTS = 3                # two users and the third login that an access proof asks (``replay_marker``)
NAME = re.compile(r"[A-Za-z0-9_-]{1,20}")
MAX_COOKIES = 300               # a site can make up a new name in every answer
HIDDEN = "«hidden»"             # something in a request of the user's that this run may not read
_AWAY = re.compile(r"(?i)(log|sign)[-_]?(in|out|off|on)")
# Headers that a browser, or the tracing of a page, sends by itself. None is a login
_ORDINARY = re.compile(r"(?i):.*|accept(-.*)?|user-agent|host|origin|referer|content-(type|length|encoding|language|disposition)|connection|keep-alive"
                       r"|(proxy-)?connection|cache-control|pragma|upgrade-insecure-requests|sec-(ch|fetch|gpc|purpose)\b.*|dnt|te|expect|range|if-.*"
                       r"|priority|purpose|save-data|x-requested-with|traceparent|tracestate|baggage|sentry-trace|x-(request|correlation)-id")
# A piece of what a page says anyway: a word (with a short number behind it), a number (with a unit), a size, a time
_PLAIN = re.compile(r"(?:[A-Za-z]?[a-z]{0,13}(?:[A-Z][a-z]{2,13})*|[A-Z]{1,13})\d{0,4}|\d{1,13}[A-Za-z]{0,2}|\d{1,5}[xT]\d{1,5}Z?")
LEAST = 8                       # characters of a value, or of a part of one, that are looked for in text
MAX_FORMS = 20_000              # spellings kept of an account's values
# The head of a message, and of a part of an answer to several ranges: what is behind it may start in the middle of a value
_PART_HEAD = re.compile(r"(?i)\AHTTP/[\d.]+ [^\r\n]*\r?\n(?:[^\r\n]+\r?\n){0,300}\r?\n"
                        r"|(?:\A|\r?\n)--[^\r\n]*\r?\n(?:[^\r\n]+\r?\n){0,9}?content-range:[^\r\n]*\r?\n(?:[^\r\n]+\r?\n){0,9}\r?\n|\r?\n--[^\r\n]+--\s*\Z")
# When answers look logged out, the account's page is asked for at once, then again after so many seconds or so many such answers
# in a row (twice as many after each "still logged in"), and not more often than MAX_ASKS times in a run.
ASK_EVERY_S, ASK_IN_A_ROW, MAX_ASKS = 30.0, 5, 20
MAX_PAGES, MAX_PAGE = 3, 500_000                # other pages kept of an account, and characters of one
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


def _session_name(name: str) -> bool:
    """Does a cookie's name say that it is a login? (A CSRF token is none.)"""
    from blackwall import authz
    return bool(authz._SESSION_COOKIE.search(name)) and not _csrf(name)


def _csrf(name: str) -> bool:
    from blackwall import authz
    return any(p in name.lower() for p in authz.CSRF_PATTERNS)


def _odd(value: str, named: bool) -> bool:
    """Is this value looked for in all text, and not only in headers? One that stands under the name of a session (``named``) or
    looks random, but nothing that a page says anyway: words, a date, a version, a region, a path, an address."""
    if len(value) < LEAST or all(_PLAIN.fullmatch(p) for p in re.split(r"[^A-Za-z0-9]+", unquote(value))):
        return False
    return named or len(value) >= 16 and re.search(r"\d", value) is not None and re.search(r"[A-Za-z]", value) is not None


def _bare(value: str) -> str:
    """``value`` of an Authorization header without its scheme."""
    return value.split(None, 1)[-1] if value.strip() else value


class Values:
    """Session values, and what is shown in the place of each. ``exact``: the value of a header or cookie as a whole. ``forms``: the
    spellings looked for in any text; ``starts``: the same by their first characters."""

    def __init__(self) -> None:
        self.exact: dict[str, str] = {}
        self.forms: dict[str, str] = {}
        self.starts: dict[str, list[str]] = {}
        self.longest = 0

    def add(self, value: str, by: str, text: bool) -> None:
        if value:
            self.exact.setdefault(value, by)
        plain = unquote(value)
        for f in (value, plain, quote(plain, safe=""), quote(plain), html.escape(plain), plain.replace("/", "\\/")) if text else ():
            if len(f) >= LEAST and f not in self.forms:
                self.forms[f] = by
                self.starts.setdefault(f[:LEAST], []).append(f)
                self.longest = max(self.longest, len(f))

    def drop(self, count: int, keep: set[str]) -> None:
        """Forget the ``count`` oldest spellings, but none of the values ``keep``."""
        stay = {f for v in keep for f in (v, unquote(v), quote(unquote(v), safe=""))}
        for f in [f for f in list(self.forms)[:count] if f not in stay]:
            del self.forms[f]
            left = [x for x in self.starts.pop(f[:LEAST]) if x != f]
            if left:
                self.starts[f[:LEAST]] = left
        for v in [v for v in list(self.exact)[:count] if v not in keep]:
            del self.exact[v]

    def field(self, value: str) -> str:
        """The value of a header or cookie."""
        return self.exact.get(value) or self.exact.get(_bare(value)) or value

    def hide(self, text: str, cut: str = "") -> str:
        """``text`` without them. ``cut``: it is only a part of something, cut at its "end", at "both" ends or (a browser page) where it
        ends with "…". There a part of a value is taken out too. Nowhere else: whoever gets text of his own back would learn from
        that whether a value starts with it."""
        if len(text) < LEAST or not self.forms:
            return text
        if cut == "…":
            return self.hide(text[:-1], "end") + "…" if text.endswith("…") else self.hide(text)
        if len(self.forms) <= 200:
            found = [f for f in list(self.forms) if f in text]
        else:                       # (a site that renews them in every answer: looking for each would take longer and longer)
            starts = {s for i in range(len(text) - LEAST + 1) if (s := text[i:i + LEAST]) in self.starts}
            found = [f for s in starts for f in list(self.starts.get(s, ())) if f in text]
        for f in sorted(found, key=len, reverse=True):
            text = text.replace(f, self.forms.get(f, HIDDEN))
        if cut == "both":           # (of a whole message, and of each part of one with several ranges)
            at, out = 0, []
            for m in _PART_HEAD.finditer(text):
                out += [self._ends(text[at:m.start()], True, True), m[0]]
                at = m.end()
            return "".join([*out, self._ends(text[at:], True, True)])
        return self._ends(text, False, True) if cut else text

    def _ends(self, text: str, start: bool, end: bool) -> str:
        if end:
            for i in range(max(0, len(text) - self.longest), len(text) - LEAST + 1):
                f = next((f for f in list(self.starts.get(text[i:i + LEAST], ())) if f.startswith(text[i:])), None)
                if f is not None:
                    text = text[:i] + self.forms.get(f, HIDDEN)
                    break
        if start and len(text) >= LEAST:
            best, by = 0, ""
            for f in list(self.forms):
                i = f.find(text[:LEAST], 1)
                while i > 0:
                    rest = f[i:]
                    if len(rest) > best and (text.startswith(rest) or end and rest.startswith(text)):
                        best, by = min(len(rest), len(text)), self.forms.get(f, HIDDEN)
                    i = f.find(text[:LEAST], i + 1)
            text = by + text[best:]
        return text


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
        # the headers that are its login: Authorization; an API key or token (X-Auth-Token) when there is nothing else
        self.login = {k: v for k, v in self.other.items() if k == "authorization" or not self.telling and not _csrf(k)
                      and "authorization" not in self.other}
        self.rows: list[dict] = []
        self.good = self.rows
        self.doubt: Optional[list[dict]] = None
        self.rolls = False
        self.page: Optional[dict] = None            # the last answer that showed the account (``db.get_flow``)
        self.recorded_page: Optional[dict] = None   # ... and the one in History, at the start
        self.away: Optional[dict] = None            # what the same page was without a session, at the start
        self.lock = threading.Lock()                # held while the site is asked about the account
        self.turn = threading.Lock()                # held by the one request of a job that may be under way (``Loan.turn``)
        self.seen = 0.0                             # when it was last shown to be logged in
        self.sure = True                            # ... and was that the last thing the site said about it?
        # (``due``) did an answer look logged out since the site was last asked; how many in a row; how often and when it was asked
        self.odd, self.in_a_row, self.asks, self.asked, self.patience = False, 0, 0, float("-inf"), ASK_IN_A_ROW
        self.odd_at = 0.0                           # when an answer last looked so
        self.vague = False                          # is the last thing its page said one that a block or a new address gives, too?
        self.pages: dict[str, Any] = {}             # the last other pages that the run read with it: URL -> answer (``hunt_login``)
        self.agent = next((v for k, v in self.headers if k.lower() == "user-agent"), None)
        self.down: Optional[tuple[float, str]] = None       # since when it is logged out, and how that was seen
        self.shows = set[str]()                     # the words that tell its page from a visitor's, when they are only a small part of it
        # words of its page that no other account of the run got there, and the words that only each of those got (``hunt_login``)
        self.own: Optional[set[str]] = None
        self.theirs: list[set[str]] = []
        self.values, self.room = Values(), MAX_FORMS
        for n, v in recorded:
            self._look_for(v, n)
        for n, v in self.other.items():
            self._look_for(_bare(v), n, True)
            self.values.exact.setdefault(v, self.mark(n))
        self.heard(row.get("resp_headers"))

    def heard(self, stored: Optional[str]) -> None:
        """An answer to a request of it (its headers as stored): what it sets is a value of the account too."""
        for n, v in [(n, v) for k, h in _pairs(json.loads(stored or "[]")) if k.lower() in _SETS for n, v in _cookies(h.partition(";")[0])]:
            self._look_for(v, n)

    def mark(self, name: str) -> str:
        """What is shown in the place of a value. The one of a CSRF token can be written into a request (``Loan.fill``)."""
        return f"«session {self.name} {name}»" if _csrf(name) else f"«session {self.name}»"

    def _look_for(self, value: str, name: str, named: bool = False) -> None:
        if len(self.values.forms) + len(self.values.exact) >= self.room:        # (a site can send new ones without end)
            self.values.drop(self.room // 2, {v for n in self.recorded for v in self.past[n]} | set(self.other.values()) | {
                _bare(v) for v in self.other.values()} | {c["value"] for rows in (self.rows, self.good, self.doubt) for c in rows or ()})
            self.room = max(MAX_FORMS, 2 * (len(self.values.forms) + len(self.values.exact)))
        self.values.add(value, self.mark(name), _odd(value, named or _session_name(name) or _csrf(name)))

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
        fresh = {} if past else self.fresh(url, rows)
        fits = {n for n in self.telling if sent.get(n) and sent[n] <= (self.past[n] if past or n not in fresh else {fresh[n]})}
        if fits != self.telling and (whole or not fits or any(authz._SESSION_COOKIE.search(n) for n in self.telling - fits)):
            return False
        if any(login not in [v for k, v in headers if k.lower() == name] for name, login in self.login.items()):
            return False
        return bool(self.telling or self.login)

    def alone(self, url: str, headers) -> bool:
        """Is nothing else in this request that could be a login? (Its cookie next to somebody else's token.) The name of a header
        does not tell, so each one that no browser sends by itself must be as in the account's own request."""
        from blackwall import active, authz
        from blackwall.agentbrowser import is_bot_check_cookie
        known = self.values.exact

        def plain(part: str) -> bool:
            name, eq, value = (x.strip() for x in part.partition("="))
            return not part.strip() or value in known or bool(eq) and (
                authz._TRACKING_COOKIE.search(name) is not None or is_bot_check_cookie(name) or not _session_name(name) and _piece(value) == value)
        return all(all(plain(p) for p in v.split(";")) if k.lower() == "cookie" else
                   _ORDINARY.fullmatch(k) or _csrf(k) or v in known or (k, v) in self.headers for k, v in _pairs(headers)) \
            and set(authz.other_credentials(active.Base("GET", url, [], None)).values()) <= set(known)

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
            elif k.lower() in self.other and k.lower() != "authorization" or _csrf(k):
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
        if len(self.past) > MAX_FORMS:          # (names the site made up)
            self.past = {n: v for n, v in self.past.items() if n in self.recorded or n in self.telling}
        for c in rows:
            self.past.setdefault(c["name"], set()).add(c["value"])

    def value(self, name: str, url: str) -> Optional[str]:
        """What a request of it to ``url`` has in this cookie or header now."""
        sent = _pairs(self.renewed(url, self.headers))
        return next((c for k, v in sent if k.lower() == "cookie" for n, c in _cookies(v) if n == name),
                    next((v for k, v in sent if k.lower() == name.lower()), None))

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
    sets = [(a, rows) for a in accounts for rows in ((a.rows,) if past else (a.rows, a.doubt)) if rows is not None]
    for whole in (True, False):
        found = [x for x in sets if x[0].carried(url, headers, x[1], past, whole)]
        if found and (whole or len({x[0].name for x in found}) == 1):
            return found[0]
    return None, None


def account_of(row: Any) -> Optional[str]:
    """The name of the account of the hunt in progress that this stored request went out with: the one it is now or was before."""
    a = _whose(mine() or (), str(row["url"]), json.loads(row["req_headers"] or "[]"), past=True)[0]
    return a and a.name


def dressed(url: str, headers, typed: bool = True) -> Any:
    """``headers`` of a request of the hunt in progress with the User-Agent that the session in it was recorded with (a session the run
    opened itself, or none: that of the first account): some sites end a session that comes from another browser. One that the
    agent wrote stays; ``typed`` False: it did not write this one."""
    from blackwall import authz
    accounts = mine()
    if not accounts or authz.origin_of(url) != authz.origin_of(accounts[0].url):
        return headers
    agent = (_whose(accounts, url, headers, past=True)[0] or accounts[0]).agent
    there = [str(h[1]) for h in headers if str(h[0]).lower() == "user-agent"]
    if there == [agent] * bool(agent) or typed and not {*there} <= {a.agent for a in accounts}:
        return headers
    return [h for h in headers if str(h[0]).lower() != "user-agent"] + ([("User-Agent", agent)] if agent else [])


def undressed(row: Any, always: bool = False) -> Any:
    """A stored request without the User-Agent that ``dressed`` gave it, to compare two that went out with different sessions.
    ``always``: without any."""
    known = {a.agent for a in mine() or ()}
    if not known and not always:
        return row
    headers = [h for h in json.loads(row["req_headers"] or "[]") if h[0].lower() != "user-agent" or not always and h[1] not in known]
    return {k: row[k] for k in row.keys()} | {"req_headers": json.dumps(headers)}


def _refuse(why: Exception, use: bool, status: int = 400) -> Exception:
    from fastapi import HTTPException
    return HTTPException(status, str(why)) if use else RuleRefused(str(why).removesuffix(". Nothing was sent"))       # (it adds that)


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


# What ``Account.mark`` gives, as the agent may write it back: as it is, percent-encoded, or with JSON's escapes
_MARK = re.compile(r"(?i)(?:«|%C2%AB|\\u00ab)session(?: |\+|%20)([\w-]{1,20})(?:(?: |\+|%20)((?:(?!%C2%BB|\\u00bb)[^»\s+]){1,200}))?(?:»|%C2%BB|\\u00bb)")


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
        kept = self.headers if a is None or not use else a.renewed(url, self.headers)
        got, skipped = authz.borrowed_session(self.flow_id, self.url, kept, url, typed - {"cookie"},
                                              [k for k, _ in kept if authz.credential_header(k)])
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

    def fill(self, text: str, url: str, how: str = "") -> str:
        """``text`` of a request to ``url`` with the CSRF tokens that the agent wrote as it was shown them (``Account.mark``): a site
        that compares its cookie with a field of the form wants the value there. Nothing else of an account can be written into a
        request. ``how``: where the text stands, "form" (a query, a form body), "json" or "". ValueError: why one cannot be had."""
        def value(m: re.Match) -> str:
            a, name = self.account, unquote(m[2] or "").strip()
            if a is None or m[1] != a.name or not self.fits(url):
                raise ValueError(f"{unquote(m[0])} stands for a value of account {m[1]}: it can only be written into a request with that "
                                 "account's session_from_flow_id, to the same origin")
            if not name or not _csrf(name):
                raise ValueError(f"{unquote(m[0])} stands for the login of account {a.name}, which is never written into a request: leave it out "
                                 "(session_from_flow_id adds the session)")
            got = a.value(name, url)
            if got is None:
                raise ValueError(f"account {a.name} has no {name[:80]}")
            plain = unquote(got)
            if not plain.isprintable():
                plain = got
            return quote(plain, safe="") if how == "form" else json.dumps(plain)[1:-1] if how == "json" else plain
        return _MARK.sub(value, text) if "session" in text else text

    def filled(self, url: str, headers, body: Optional[bytes]) -> tuple[str, list[tuple[str, str]], Optional[bytes]]:
        """``fill`` for a whole request."""
        from blackwall import authz
        headers = _pairs(headers)
        if body and b"session" in body:
            text = body.decode("utf-8", "surrogateescape")
            new = self.fill(text, url, {"form": "form", "json": "json"}.get(authz._body_kind(headers, body), ""))
            if new != text:
                body = new.encode("utf-8", "surrogateescape")
                headers = [(k, str(len(body)) if k.lower() == "content-length" else v) for k, v in headers]
        return self.fill(url, url, "form"), [(k, self.fill(v, url)) for k, v in headers], body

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
    fid, where = item.session_from_flow_id, "url" if hasattr(item, "url") else "path"
    raw, to = getattr(item, "raw", None), getattr(item, where) or ""
    if fid is None:
        text = "\n".join([to, raw or "", getattr(item, "body_text", None) or "", *(v for _k, v in item.headers)]) if mine() is not None else ""
        if m := _MARK.search(text):
            raise _refuse(ValueError(f"{unquote(m[0])} stands for a value of account {m[1]}, and this request goes without a session: give "
                                     "that account's session_from_flow_id, or leave it out"), use)
        new = dressed(url, item.headers) if raw is None else item.headers
        return item if new is item.headers else item.model_copy(update={"headers": new}), {}
    try:
        loan = lend(fid, use)
        if raw is not None:
            raise ValueError("session_from_flow_id needs the request in parts (method, url, headers), not raw")
        text = getattr(item, "body_text", None)
        body = text.encode("utf-8", "surrogatepass") if text is not None else base64.b64decode(item.body_base64 or "")
        _url, headers, new = loan.filled(url, item.headers, body)
        headers, says = loan.on(url, headers, use)
        given = {where: loan.fill(to, url, "form"), "headers": dressed(url, headers), "session_from_flow_id": None}
    except ValueError as exc:
        raise _refuse(exc, use)
    if new != body:
        given |= {"body_base64": base64.b64encode(new or b"").decode("ascii")} | ({"body_text": None} if text is not None else {})
    return item.model_copy(update=given), says


def replayed(bases: list, use: bool = True) -> list:
    """The recorded requests [(flow id, request)] of a run_authz call, each one that the hunt in progress may read (``View.open``), as
    they are replayed: one of an account goes with the session it has now. ``use``: see ``session_row``."""
    accounts = mine()
    if not accounts:
        return bases
    from blackwall import active
    out = []
    for f, b in bases:
        a = _whose(accounts, b.url, b.headers, past=True)[0]
        if a is not None and a.down:
            raise _refuse(SessionEnded(f"request {f}: {a.closed(accounts)}. Nothing was sent"), use, 409)
        if a is not None and use:
            _settle(a)
            b = active.Base(b.method, b.url, a.renewed(b.url, b.headers), b.body)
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
        if login and not gone and any(value in b.values.exact for b in mine() or () if b is not a):
            continue                            # (the other account's: this one would become the same user)
        if gone and name in a.recorded:         # not followed: the recorded value would come back in its place
            kinds.add("gone")
            continue
        if gone and name not in fresh:
            continue
        session._forget(rows, c)
        if not gone:
            with _lock:
                a._look_for(value, name, login)
            rows.append({**c, "updated_at": time.time()})
        if gone or ({fresh[name]} if name in fresh else a.past.get(name)) != {value}:
            kinds.add("login" if login else "cookie")
    if len(rows) > MAX_COOKIES:                 # (never the login: without it the recorded value would come back)
        login_rows = [c for c in rows[:-MAX_COOKIES] if c["name"] in a.telling or c["name"] in a.recorded]
        rows = login_rows + rows[-MAX_COOKIES:]
    return rows, next(k for k in ("gone", "login", "cookie", "") if k in kinds)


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
    at = urlsplit(url)
    with _lock:
        if not (odd or asked or at.query or a.lock.locked()) and method.upper() == "GET" and 200 <= (status or 0) < 300 and 0 < len(text) < MAX_PAGE \
                and at.path != _path(a.url) and not judge("GET", unquote(at.path), ()):
            a.pages.pop(url, None)
            a.pages = dict([*a.pages.items()][1 - MAX_PAGES:]) | {url: active.Resp(status, text, [], 0.0)}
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


def _mask_headers(headers, request: bool = True) -> list[list[str]]:
    """The headers of a request of the user's with an account, or (``request`` False) of its answer: names, and no value that could
    be a session of it. (What the page before had in its query is no part of this request.)"""
    from blackwall import authz

    def own(name: str, value: str) -> bool:
        return name in _SETS or _carries(name) or request and name not in ("host", "x-forwarded-host") and bool(
            authz._RANDOM_COOKIE.fullmatch(value.strip()))
    return [[k, _in_header(k, v, lambda _v: HIDDEN) if own(k.lower(), v) else f"{v.partition('?')[0]}?{HIDDEN}" if k.lower() == "referer" and "?" in v
             else v] for k, v in _pairs(headers)]


def leaves(headers: Iterable[tuple[str, str]], body: bytes) -> tuple[set[str], bool]:
    """Of a request that follows a redirect to another origin: (names of headers that hold a value of an account, does the body
    hold one?). Those go to their own origin only."""
    values = [a.values for a in mine() or ()]
    text = body.decode("utf-8", "surrogateescape") if values else ""
    return {k.lower() for k, v in headers for x in values if x.field(v) != v or x.hide(v) != v}, any(x.hide(text) != text for x in values)


def _cut(of: Any) -> str:
    """Where the text of ``of`` (an answer, a stored one, JSON data of one; None: no answer) was cut off, for ``Values.hide``: at
    "both" ends in the answer to a Range, whose ends may have been chosen; at its "end" when more came than is kept or read."""
    if of is None:
        return ""
    get = of.get if isinstance(of, dict) else (lambda k: of[k] if k in of.keys() else None) if hasattr(of, "keys") else (lambda k: getattr(of, k, None))
    if 206 in (get("status_code"), get("status")):
        return "both"
    said = f"{get('note')} {get('error')} {'' if isinstance(of, dict) else getattr(of, 'extensions', {}).get('bw_cut')}"
    return "end" if True in (get("truncated"), get("response_truncated")) or "truncated" in said or "body cut in History" in said else ""


def shown(text: str, of: Any) -> str:
    """``text`` of an answer to the hunt in progress as its agent gets it. For everything that is searched, compared or cut before
    it goes out: ``hidden`` would come too late. ``of``: the answer the text is from, None when it is none (``_cut``)."""
    for a in mine() or ():
        text = a.values.hide(text, _cut(of))
    return text


NOT_SHOWN = ("this request was not sent by this run, and not with the session of one of its accounts: only its address, the names of its "
             "parameters, its status, type and sizes are given. Ask the same address with a request of your own")
NOT_REPLAYED = ("a hunt replays only requests that it sent itself or that carry the session of one of its accounts: ask the same address "
                "with a request of your own and test that one")
# What a hunt gets of it from a list, as it is
_OUTLINE = {"id", "flow_id", "created_at", "source", "method", "scheme", "host", "port", "status_code", "resp_size", "state", "msg_count", "last_msg_at"}
MAX_NAMES = 50


@lru_cache(4096)
def _piece(text: str) -> str:
    """A part of a path, or the name of a parameter: HIDDEN when it is long or looks random."""
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", unquote(text)) if p]
    mixed = [p for p in parts if re.search(r"\d", p) and re.search(r"[A-Za-z]", p)]
    return text if len(text) <= 40 and len(mixed) < 2 and all(len(p) <= 4 or _PLAIN.fullmatch(p) for p in parts) else HIDDEN


def _name(text: str) -> str:
    return _piece(text) if re.fullmatch(r"[\w.$:\[\]-]+", unquote(text)) else HIDDEN


def address(url: str) -> str:
    """A stored URL, or the path of one, as an outline has it: no fragment, and in the query only the names."""
    scheme, host, rest = re.match(r"(?:([A-Za-z][A-Za-z0-9+.-]*://)(?:[^/?#]*@)?([^/?#@]*))?(.*)", url, re.S).groups("")
    path, asks, query = rest.partition("#")[0].partition("?")
    path = "/".join((HIDDEN if "=" in head else _piece(head)) + (";" + HIDDEN if more else "")
                    for head, more, _ in (p.partition(";") for p in path.split("/")))
    names = dict.fromkeys(f"{_name(n)}={HIDDEN}" if eq else HIDDEN for n, eq, _ in (p.partition("=") for p in query.split("&") if p))
    return f"{scheme}{host}{path}" + (f"?{'&'.join(list(names)[:MAX_NAMES])}" if asks else "")


def _fields(headers, body: Optional[bytes]) -> list[str]:
    """The names of the fields of a form or a JSON object; none when it is not plainly one."""
    from blackwall import authz
    kind, body = authz._body_kind(_pairs(headers), body or b""), body or b""
    parts = [p.partition("=") for p in body.decode("utf-8", "replace").split("&") if p] if kind == "form" else []
    if any(not eq or not re.fullmatch(r"[\w.$:\[\]-]+", unquote(n)) for n, eq, _ in parts):
        return []
    names = [n for n, _, _ in parts] if parts else list(authz._json_object(body) or ()) if kind == "json" else []
    return list(dict.fromkeys(_name(n) for n in names))[:MAX_NAMES]


class View:
    """History as the hunt in progress may read it, and so search it. A request of its own it reads, and one of the user's that
    went out with the session of an account: with the values of the accounts taken out. Of every other one it has the outline."""

    def __init__(self, conn) -> None:
        self.conn, self.accounts, self.me = conn, mine() or [], owner_key(*current.get())
        self.known: dict[int, int] = {}

    def open(self, flow_id: int) -> int:
        """2: the run sent this request; 1: it is one of an account's; 0: only the outline."""
        if flow_id not in self.known:
            self.known[flow_id] = self._open(flow_id)
        return self.known[flow_id]

    def _open(self, flow_id: int) -> int:
        from blackwall import project, session
        r = self.conn.execute("SELECT owner, source, url, req_headers, resp_headers FROM flows WHERE id=?", (flow_id,)).fetchone()
        if r is None or r["owner"] == self.me:
            return 2 if r else 0
        if any(a.flow_id == flow_id and a.since == project.begun() for a in self.accounts):
            return 1
        headers = json.loads(r["req_headers"] or "[]")
        a = next((a for a in self.accounts if a.carried(r["url"], headers, past=True) and a.alone(r["url"], headers)), None)
        if a is None or r["source"] == "raw":
            return 0
        a.heard(r["resp_headers"])
        # (one that sends a password logs in somebody, perhaps somebody else)
        body = self.conn.execute("SELECT req_body FROM flows WHERE id=?", (flow_id,)).fetchone()[0]
        return int(not session._sends_password(r["url"].encode() + b"\n" + bytes(body or b"")))

    def address(self, text: Optional[str], flow_id: int) -> Optional[str]:
        """``text``: the URL or the path of this request."""
        return text if not text else shown(text, None) if self.open(flow_id) else address(text)

    def text(self, text: Any, *of: Any) -> Optional[str]:
        """A stored body of one it may read. ``of``: status, note and error of its answer."""
        if isinstance(text, bytes):
            text = text.decode("utf-8", "replace").replace("\0", " ")
        return text and shown(text, dict(zip(("status_code", "note", "error"), of)))

    def headers(self, stored: Optional[str], flow_id: int) -> Optional[str]:
        """Stored headers (JSON text) of one it may read."""
        try:
            headers = json.loads(stored or "")
        except ValueError:
            return stored
        return json.dumps(hidden(self.accounts, headers if self.open(flow_id) == 2 else _mask_headers(headers)), ensure_ascii=False)

    def more(self, flow_id: int) -> dict:
        """What the outline of a request has besides its row in a list."""
        r = self.conn.execute("SELECT source, req_headers, req_body, resp_headers, LENGTH(resp_body) FROM flows WHERE id=?", (flow_id,)).fetchone()
        kind = next((v for k, v in _pairs(json.loads(r["resp_headers"] or "[]")) if k.lower() == "content-type"), "").partition(";")[0].strip()
        return {"body_parameters": _fields(json.loads(r["req_headers"] or "[]"), r["req_body"]) if r["source"] != "raw" else [],
                "content_type": kind if re.fullmatch(r"[\w.+-]{1,60}/[\w.+-]{1,60}", kind) else None,
                "req_size": len(r["req_body"] or b""), "resp_size": r[4] or 0}

    def names(self, flow_id: int) -> str:
        """``more`` as a search in bodies has it."""
        more = self.more(flow_id)
        return "\n".join([*more["body_parameters"], more["content_type"] or ""])

    def row(self, row: dict) -> dict:
        """A row of a list of requests (with ``id``)."""
        return row if self.open(row["id"]) else outline(row)


def outline(row: dict) -> dict:
    """A row of a list as far as it is shown of a request, or a WebSocket connection, that the hunt may not read."""
    return {k: v if k in _OUTLINE else address(v) if k in ("url", "path") and v else None for k, v in row.items()} | {"outline": True}


def view(conn) -> Optional[View]:
    """None for everybody but a hunt."""
    return None if mine() is None else View(conn)


def seen_row(row: Any) -> Any:
    """``shown`` for a stored request: for a check whose outcome the agent is told."""
    accounts = mine()
    if not accounts:
        return row
    d = {k: row[k] for k in row.keys()}
    for k in ("req_headers", "resp_headers"):
        if d.get(k):
            d[k] = json.dumps(hidden(accounts, json.loads(d[k])))
    for k in ("req_body", "resp_body", "resp_plain"):
        if d.get(k):
            d[k] = shown(bytes(d[k]).decode("utf-8", "surrogateescape"), None if k == "req_body" else row).encode("utf-8", "surrogateescape")
    if d.get("url"):
        d["url"] = shown(str(d["url"]), None)
    return d


def readable(flow: dict) -> dict:
    """A History flow (``db.get_flow``) as a hunt may read it (``View``). ``session_by_engine`` tells the MCP server to pass the
    number of a session's request on instead of its headers."""
    if mine() is None:
        return flow
    from blackwall import db
    conn = db.connect()
    try:
        seen = View(conn)
        kind, more = seen.open(flow["id"]), {} if seen.open(flow["id"]) else seen.more(flow["id"])
    finally:
        conn.close()
    if kind == 1:
        flow = {**flow, "req_headers": _mask_headers(flow.get("req_headers")), "resp_headers": _mask_headers(flow.get("resp_headers"), False)}
    return {**(flow if kind else outline(flow) | more | {"not_shown": NOT_SHOWN}), "session_by_engine": True}


# The request as it went out, in one text or as a hex dump: nothing the agent's side reads, and values are cut up in it.
_AS_SENT = ("sent_raw", "sent_request")
# ... and the parts of it that the agent wrote, next to the answer: with a part of a value taken out of them it could try out values
_TYPED = re.compile(r"req|payload|url$|path$|method$")


def _taken_out(value: Any, found: list[Values], cut: str = "") -> Any:
    """``value`` (JSON data) with the values of ``found`` taken out of every text, in bodies given as base64 too."""
    if isinstance(value, str):
        for x in found:
            value = x.hide(value, cut)
        return value
    if isinstance(value, dict):
        cut = max(cut, _cut(value), key=["", "…", "end", "both"].index)
        return {k: None if k in _AS_SENT or k.endswith("_hex") else _in_base64(v, found, cut) if k.endswith("base64") and isinstance(v, str)
                else _taken_out(v, found, "" if _TYPED.match(k) else cut) for k, v in value.items()}
    if isinstance(value, list):
        if len(value) == 2 and all(isinstance(v, str) for v in value) and (value[0].lower() in _SETS or _carries(value[0].lower())):
            for x in found:
                value = [value[0], _in_header(value[0], value[1], x.field)]
        return [_taken_out(v, found, cut) for v in value]
    return value


def _in_base64(value: str, found: list[Values], cut: str) -> str:
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        return _taken_out(value, found, cut)
    text = raw.decode("utf-8", "surrogateescape")
    new = _taken_out(text, found, cut)
    return value if new == text else base64.b64encode(new.encode("utf-8", "surrogateescape")).decode("ascii")


def hidden(accounts: Optional[list[Account]], value: Any, cut: str = "") -> Any:
    """``value`` (JSON data) as the process of the hunt with these ``accounts`` may get it: no value that one has or had."""
    return _taken_out(value, [a.values for a in accounts], cut) if accounts else value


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
