"""Is an account of a hunt logged in? Asked before the run (``bind``), before cookies that may have ended its session are used,
when answers look logged out (``agentpolicy.accounts``) and once more when the run ends (``last_look``). Only a clear no closes an
account (``check``): an error, a limit or a page that changed for everybody is no answer, and a page that is gone or forbidden is one
only together with another page (``_elsewhere``)."""
from __future__ import annotations

import itertools
import json
import re
import time
from typing import Optional
from urllib.parse import urljoin

from fastapi import HTTPException

from blackwall import active, agentpolicy, authz, config, db, project, proof
from blackwall.agentpolicy.accounts import _PLAIN, Account, _bare, _carries, _cookies, _csrf, _pairs, _session_name
from blackwall.proof import kinds, planning, replay, retesting
from blackwall.proof.flows import shared_login

CHECK_TIMEOUT_S = 15.0          # one request of a check
CONFIRM_S = 3.0                 # before an account is closed the site is asked once more, after so many seconds
FRESH_S = 60.0                  # at the end of a run an answer of so many seconds ago still holds


def bind(key: str, target: str, wanted: list[tuple[str, int]]) -> None:
    """Give the hunt ``key`` its accounts [(name, flow id)], each checked to be logged in now. Called as the token
    (``current``), so the checks count against its budget. ValueError with the reason in words for the user."""
    accounts = agentpolicy.accounts.held(key)           # (each is there before its check: the check's answers may renew it)
    for name, fid in wanted:
        where = f"session {name} (request {fid})"
        conn = db.connect()
        try:
            r = db.get_flow_raw(conn, fid)
            stored = db.get_flow(conn, fid) if r is not None else None
        finally:
            conn.close()
        if r is None or stored is None:
            raise ValueError(f"{where}: History has no request with this number")
        row = {k: r[k] for k in r.keys()}
        sent_to = str(row["scheme"]).lower(), config.canon_host(str(row["host"])), int(row["port"])
        want = authz.origin_of(target)
        if sent_to != want or authz.origin_of(row["url"]) != want:
            raise ValueError(f"{where} went to {sent_to[0]}://{sent_to[1]}:{sent_to[2]}, the target is {want[0]}://{want[1]}:{want[2]}: "
                             "scheme, host and port must be the same. Choose a request to the target itself")
        if not config.host_in_strict_scope(want[1]):
            raise ValueError(f"{where}: {want[1]} is not in Blackwall's scope")
        if str(row["method"]).upper() != "GET" or not proof.plain_read(row):
            raise ValueError(f"{where} is not a GET without a body, so it cannot be repeated to see whether the session still "
                             "works. Choose the request of a page that only a logged-in user gets, such as the account page")
        try:
            headers = _pairs(json.loads(row["req_headers"] or "[]"))
            authz.borrowed_session(fid, row["url"], headers, target, names=[k for k, _ in headers if authz.credential_header(k)])
        except ValueError as exc:
            raise ValueError(f"{where}: {exc}. Choose the request of a page that you opened while logged in")
        a = Account(name, row)
        if not a.telling and not a.login:
            raise ValueError(f"{where}: it has no Cookie, Authorization or other header that could be a login. Choose the request of a "
                             "page that you opened while logged in")
        for b in accounts:
            same = a.telling == b.telling and all(a.past[n] & b.past[n] for n in a.telling) and \
                a.login == b.login
            if same or shared_login(a.row, b.row):
                raise ValueError(f"sessions {b.name} and {a.name} (requests {b.flow_id} and {fid}) are the same login. Log in with "
                                 "the second account in a separate browser profile, and choose a request of each")
        a.page = a.recorded_page = stored
        accounts.append(a)
        ok, why = _alive(a, start=True)
        if not ok:
            raise ValueError(f"{where}: {why}")
        a.good, a.seen = a.rows, time.time()
    for a, b in itertools.combinations(accounts, 2):
        _two_users(a, b)
    for a in accounts if len(accounts) > 1 else ():
        ok, why = _alive(a)
        if not ok:
            raise ValueError(f"session {a.name} (request {a.flow_id}) worked, but no longer after the pages of the accounts were compared: {why}. "
                             "The site may end a session that asks for another user's page. Log in again and start with this account alone")


_WORD = re.compile(r"[\w.@+-]+")
_MAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def _words(d: dict, random: bool = False) -> set[str]:
    """What an answer says: its words, numbers and mail addresses, without (``random``: with) values that look random."""
    return {w for w in _WORD.findall(replay._text(d)) if random or _MAIL.fullmatch(w) or all(_PLAIN.fullmatch(p) for p in re.split(r"[^A-Za-z0-9]+", w))}


def _two_users(a: Account, b: Account) -> None:
    """Each page is asked for with the other session too: what only its own one is shown tells the two users apart (``Account.own``,
    ``theirs``). ValueError when neither page shows a difference."""
    alike, random = [], False
    theirs = lambda h: _carries(h[0].lower()) or h[0].lower() == "user-agent"         # noqa: E731 - (a session in its own browser)
    for x, y in ((a, b), (b, a)):
        headers = [h for h in x.headers if not theirs(h)] + [h for h in y.renewed(x.url, y.headers) if theirs(h)]
        try:
            d = _get(x, headers)
        except HTTPException:
            return                      # (an error is no answer)
        finally:
            agentpolicy.audit_extra("session_check", x.name, 1, kind="session")
        if replay._failed(d) or not 200 <= d["status_code"] < 300:
            continue
        recorded, now, got = _words(x.recorded_page), _words(x.page), _words(d)
        own = recorded & now - got
        mine, other = ({w for w in s if re.search(r"[^\W\d_]{3}", w)} for s in (own, got - recorded - now))
        x.own = mine if x.own is None else x.own & mine
        x.theirs.append(other)
        alike.append(not own)
        random = random or bool(_words(x.recorded_page, True) & _words(x.page, True) - _words(d, True))
    if alike == [True, True]:
        raise ValueError(f"sessions {a.name} and {b.name} (requests {a.flow_id} and {b.flow_id}) are shown the same pages" + (
            ", except for values that look random (an id, a key) and name nobody" if random else "") + ", so they are the same user, or the "
            "pages do not say who is logged in. Log in with the second account in a separate browser profile, and choose a request of each "
            "to a page that names its user, such as the account page")


def check(a: Account) -> tuple[Optional[bool], str]:
    """Is this account of the hunt in progress still logged in? (True / False / None: it cannot be told now, why.) Costs one
    request of the run when it is, more when its cookies changed: the newest ones that work stay. False closes the account."""
    with a.lock:
        return _check(a)


def _check(a: Account) -> tuple[Optional[bool], str]:
    a.asks, a.asked, sets = a.asks + 1, time.monotonic(), []
    for rows in (a.doubt, a.rows, a.good):
        if rows is not None and a.fresh(a.url, rows) not in [a.fresh(a.url, r) for r in sets]:
            sets.append(rows)
    try:
        ok, why = _try(a, sets)
        if a.vague and not _elsewhere(a):
            ok = None
        elif ok is False or a.vague:
            time.sleep(CONFIRM_S)
            ok, why = _try(a, sets[:1])
            ok = False if a.vague else ok
    except agentpolicy.BudgetExceeded as exc:
        ok, why = None, str(exc)
    a.odd, a.in_a_row, a.asked, a.sure = False, 0, time.monotonic(), ok is True
    if ok:
        a.patience *= 2
    elif ok is False:
        a.down = time.time(), why
    return ok, why


def _ask(a: Account) -> None:
    """Its answers look logged out (``Account.due``). Another call may have asked meanwhile."""
    with project.bound(), a.lock:
        if a.due():
            _check(a)


def last_look() -> None:
    """The hunt in progress ends: what its report says about the accounts is to be true now."""
    for a in agentpolicy.accounts.mine() or ():
        if not a.down and not (a.sure and time.time() - a.seen < FRESH_S):
            check(a)


def _settle(a: Account) -> None:
    """Before the session is used: decide about ``doubt``. The cookies are kept when they show the account's own page, and
    dropped when they do not; when the page cannot be had now, the question stays open. A site whose new cookies never work is not
    asked each time: each such answer counts for ``MAX_ASKS``, and after that they are dropped unasked."""
    with a.lock:
        if a.doubt is None:
            return
        if a.asks >= agentpolicy.accounts.MAX_ASKS:
            a.doubt = None
            return
        try:
            a.asks += not _try(a, [a.doubt])[0]
        except agentpolicy.BudgetExceeded as exc:
            raise HTTPException(429, str(exc))


def _try(a: Account, sets: list[list[dict]]) -> tuple[Optional[bool], str]:
    """``_alive`` with each of these cookie sets until one works; none does: the account has what it had, without the
    ones in doubt."""
    before, ok, why, looked = (a.rows, a.doubt), None, "", (a.odd, a.in_a_row)
    try:
        for rows in sets:
            a.adopt(rows)
            ok, why = _alive(a)
            if ok:
                a.good, a.rolls, a.seen = a.rows, a.rolls or rows is before[1], time.time()
            if ok is not False:
                break
        return ok, why
    finally:
        a.odd, a.in_a_row = looked          # (answers to a question are no new reason to ask)
        if not ok:
            a.rows, a.doubt = before[0], before[1] if ok is None else None


def _place(d: dict) -> str:
    """Where a redirect leads to, without the query (``next=``, ``state=``)."""
    return next((v for k, v in _pairs(d["resp_headers"]) if k.lower() == "location"), "").partition("?")[0]


def _same(a: dict, b: dict) -> bool:
    return a["status_code"] == b["status_code"] and _place(a) == _place(b) and kinds._same_answer(a, b)


def _get(a: Account, headers: list, url: str = "") -> dict:
    """The answer to the account's request (``url``: to another page) with these headers."""
    from blackwall.web import app as eng
    agentpolicy.charge_extra("session_check")
    headers = [[k, v] for k, v in headers if k.lower() not in authz.CONDITIONAL_HEADERS]
    return eng.api_repeater_send(planning.request_of({**a.row, "url": url or a.url, "req_headers": json.dumps(headers)}, CHECK_TIMEOUT_S))


_NEXT = str.maketrans("0123456789abcdefABCDEF", "1234567890bcdefaBCDEFA")


def _other(value: str) -> str:
    """A value that nobody has: of the same make, without the old one in it, and (the x) never the number of another user."""
    return "x" + re.sub(r"%[0-9A-Fa-f]{2}|[0-9A-Fa-f]", lambda m: m[0] if m[0][0] == "%" else m[0].translate(_NEXT), value)


def _broken(a: Account, url: str = "") -> list[tuple[str, str]]:
    """The headers of its request with another value in place of each login. The rest (language, currency, consent) stays, or the
    page would change for another reason than the login."""
    out = []
    for k, v in a.renewed(url or a.url, a.headers):
        if k.lower() == "cookie":
            v = "; ".join(f"{n}={_other(c) if n in a.telling else c}" for n, c in _cookies(v))
        elif k.lower() in a.other and not _csrf(k):
            v = v.removesuffix(_bare(v)) + _other(_bare(v))
        out.append((k, v))
    return out


def _guest(a: Account) -> list[tuple[str, str]]:
    return _pairs(json.loads(retesting._as_guest(a.row)["req_headers"]))


def _no_answer(d: dict) -> bool:
    return bool(replay._failed(d)) or d["status_code"] in (400, 429) or d["status_code"] >= 500


def _seen(d: dict) -> active.Resp:
    return active.Resp(d["status_code"], replay._text(d), _pairs(d["resp_headers"]), 0.0)


def _elsewhere(a: Account) -> bool:
    """Its page says something that a block, a new address or a question for the password would say too. Is the account really logged
    out? Then another page that the run read with it is no longer given either, and answered as with a broken session. Gone, forbidden
    or sent elsewhere than to a login counts only while the site's start page is not (a block, maintenance)."""
    count = 0

    def answer(headers: list, url: str) -> dict:
        nonlocal count
        count += 1
        return _get(a, headers, url)
    try:
        for url, was in reversed(list(a.pages.items())):
            now = answer(a.renewed(url, a.headers), url)
            if _no_answer(now) or now["status_code"] < 300 and not authz.login_page_now(_seen(now), was) or not _same(now, answer(_broken(a, url), url)):
                continue
            if (now["status_code"] == 403 or now["status_code"] >= 300 and not authz.session_stale(_seen(now))) and (
                    _no_answer(home := answer(_guest(a), urljoin(url, "/"))) or _same(now, home)):
                continue
            return True
    except HTTPException:
        pass
    finally:
        agentpolicy.audit_extra("session_check", a.name, count, kind="session")
    return False


def _alive(a: Account, start: bool = False) -> tuple[Optional[bool], str]:
    """Is the session of ``a`` logged in? Its request is sent with the session and with a broken one (``_broken``; without one when
    the site only answers that with an error, or when no name says which value is the login): the two answers must be different pages by the proofs' comparison, which looks past
    tokens and numbers that change. ``start``: the page must still be the recorded one. Later one request is enough: the answer is
    the page of before (the run itself may have changed a part of it), or what the broken session got at the start, or the page of
    another account, or neither. Returns (True / False / None: not known, the reason); ``Account.vague``: the answer alone does not
    show that it is logged out."""
    count, a.vague = 0, False

    def answer(headers: list) -> dict:
        nonlocal count
        count += 1
        return _get(a, headers)

    def shows(now: dict, other: dict) -> set[str]:
        """A small part of a large page may still tell them apart: what the page said then, now and each time it is asked for, and
        never with the broken session (asked in turns, so that it is no clock and no random choice)."""
        own = _words(a.recorded_page) & _words(now) - _words(other)
        for _ in range(2):
            own = own if own and own <= _words(answer(a.renewed(a.url, a.headers))) and not own & _words(answer(_broken(a))) else set()
        return own

    advice = "Choose the request of a page that only a logged-in user gets, such as the account page"
    again = "Log in again and choose a new request of a page that only a logged-in user gets"
    try:
        logged_in = answer(a.renewed(a.url, a.headers))
        if why := replay._failed(logged_in):
            return None, f"the page could not be read ({why}), so the session could not be checked. Try again"
        status, page = logged_in["status_code"], _seen(logged_in)
        said = len(a.shows & _words(logged_in)) * 2 if a.shows else 0
        away = bool(not start and a.away and not said and _same(logged_in, a.away))
        if (start or status != 403) and authz.session_stale(page) or authz.login_page_now(page, _seen(a.page)) and (start or not _as_before(a, logged_in)):
            a.vague = not (start or away or status == 401)
            return False, f"the site no longer accepts this session (it answered {status} or its login page)" + (f". {again}" if start else "")
        if away:
            a.vague = status in (403, 404)
            return False, f"its page is answered as for a visitor who is not logged in ({status})"
        if status == 429 or status >= 500:
            return None, f"the site answered {status}, so the session could not be checked. Try again later"
        a.vague = not start
        if not 200 <= status < 300:
            return False if start else None, (f"the request is answered with {status} and not with a page, which says nothing about the "
                                              f"session. {advice}")
        if not start and a.own and not a.own & (words := _words(logged_in)) and any(t and t <= words for t in a.theirs):
            a.vague = False
            return False, "its page is now the one of another account"
        if not start and not said >= len(a.shows) > 0 and not _as_before(a, logged_in):
            return None, "its page is another one than before, so it is not clear whether the session still works"
        a.vague = False
        if start and 200 <= (a.page["status_code"] or 0) < 300 and replay._body(a.page) and replay._known_text(
                replay._words(replay._body(a.page), []), [replay._words(replay._body(logged_in), [])]) < 0.5:
            return None, ("the page is no longer the one in History, so it is not clear that the session still works. Open the page "
                          "again and choose that new request")
        if start:
            other = answer(_broken(a))
            named = "authorization" in a.login or any(_session_name(n) for n in a.telling)
            if _no_answer(other) or not named and kinds._same_answer(logged_in, other):      # (it may be none of those broken)
                other = answer(_guest(a))
            a.away = other
            if replay._failed(other) or other["status_code"] == 429 or other["status_code"] >= 500:
                return None, "the same page without the session could not be read, so the session could not be checked. Try again"
            alike = kinds._same_answer(logged_in, other)
            a.shows = shows(logged_in, other) if alike else set()
            if alike and not a.shows:
                return False, ("the site gives the same page without the session, so it is not clear that the session works. " + advice)
        rows, kind = agentpolicy.accounts.given(a, a.rows, a.url, logged_in["resp_headers"])
        if kind in ("login", "cookie"):         # (the account's own page brought them)
            a.adopt(rows)
            a.rolls = a.rolls or kind == "login"
        if start and a.away["status_code"] // 100 == 2 and not a.shows and not kinds._same_answer(logged_in, answer(a.renewed(a.url, a.headers))):
            return None, f"the page is another one each time, so it says nothing about the session. {advice}"
        a.page = logged_in
        return True, "logged in"
    except HTTPException as exc:
        return None, f"the session could not be checked: {exc.detail}"
    finally:
        agentpolicy.audit_extra("session_check", a.name, count, kind="session")


def _as_before(a: Account, now: dict) -> bool:
    """Is this answer the page that showed the account before? It must hold half of what a visitor did not get, and be nearer to
    that page than to the visitor's."""
    was, body, away = replay._body(a.page), replay._body(now), replay._body(a.away or {})
    words, for_all = replay._words(was, []), {c for c, _ in replay._words(away, []).text}
    own = words._replace(text=[x for x in words.text if x[0] not in for_all])
    return replay._known_text(own, [replay._words(body, [])]) >= 0.5 and (
        not a.away or replay._page_similarity(was, body) > replay._page_similarity(away, body))


agentpolicy.accounts.set_login(_settle, _ask)
