"""Is an account of a hunt logged in? Asked before the run (``bind``), before cookies that may have ended its session are
used (``agentpolicy.accounts``), and for whoever wants to know during the run (``check``)."""
from __future__ import annotations

import json
from typing import Optional

from fastapi import HTTPException

from blackwall import active, agentpolicy, authz, config, db, proof
from blackwall.agentpolicy.accounts import Account, _pairs
from blackwall.proof import kinds, planning, replay, retesting
from blackwall.proof.flows import shared_login

CHECK_TIMEOUT_S = 15.0          # one request of a check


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
            authz.borrowed_session(fid, row["url"], _pairs(json.loads(row["req_headers"] or "[]")), target)
        except ValueError as exc:
            raise ValueError(f"{where}: {exc}. Choose the request of a page that you opened while logged in")
        a = Account(name, row)
        if not a.telling and "authorization" not in a.other:
            raise ValueError(f"{where}: it has no Cookie or Authorization header that could be a login. Choose the request of a "
                             "page that you opened while logged in")
        for b in accounts:
            same = a.telling == b.telling and all(a.past[n] & b.past[n] for n in a.telling) and \
                a.other.get("authorization") == b.other.get("authorization")
            if same or shared_login(a.row, b.row):
                raise ValueError(f"sessions {b.name} and {a.name} (requests {b.flow_id} and {fid}) are the same login. Log in with "
                                 "the second account in a separate browser profile, and choose a request of each")
        a.page = stored
        accounts.append(a)
        ok, why = _alive(a, start=True)
        if not ok:
            raise ValueError(f"{where}: {why}")
        a.good = a.rows


def check(name: str) -> tuple[Optional[bool], str]:
    """Is this account of the hunt in progress still logged in? (True / False / None: it cannot be told now, why.) Costs
    two or three requests of the run, more when its cookies changed: the newest ones that work stay."""
    a = next(x for x in agentpolicy.accounts.mine() or () if x.name == name)
    with a.lock:
        return _try(a, [r for r in (a.doubt, a.rows, a.good) if r is not None])


def _settle(a: Account) -> None:
    """Before the session is used: decide about ``doubt``. The cookies are kept when they show the account's own page, and
    dropped when they do not; when the page cannot be had now, the question stays open."""
    with a.lock:
        if a.doubt is None:
            return
        try:
            _try(a, [a.doubt], a.guest)
        except agentpolicy.BudgetExceeded as exc:
            raise HTTPException(429, str(exc))


def _try(a: Account, sets: list[list[dict]], guest: Optional[int] = None) -> tuple[Optional[bool], str]:
    """``_alive`` with each of these cookie sets until one works; none does: the account has what it had, without the
    ones in doubt."""
    before, ok, why = (a.rows, a.doubt), None, ""
    try:
        for n, rows in enumerate(sets):
            if any(rows is r for r in sets[:n]):
                continue
            a.adopt(rows)
            ok, why = _alive(a, guest=guest)
            if ok:
                a.good, a.rolls = a.rows, a.rolls or rows is before[1]
            if ok is not False:
                break
        return ok, why
    finally:
        if not ok:
            a.rows, a.doubt = before[0], before[1] if ok is None else None


def _alive(a: Account, start: bool = False, guest: Optional[int] = None) -> tuple[Optional[bool], str]:
    """Is the session of ``a`` logged in? Its request is sent with the session and without one: the two answers must be
    different pages by the proofs' comparison, which looks past tokens and numbers that change. ``start``: the page must
    still be the recorded one (later the run itself may have changed it). ``guest``: the flow of an earlier answer without
    a session, used again when it is there. Returns (True / False / None: not known, the reason)."""
    from blackwall.web import app as eng
    count = 0

    def answer(row: dict) -> dict:
        nonlocal count
        agentpolicy.charge_extra("session_check")
        count += 1
        headers = [[k, v] for k, v in json.loads(row["req_headers"]) if k.lower() not in authz.CONDITIONAL_HEADERS]
        return eng.api_repeater_send(planning.request_of({**row, "req_headers": json.dumps(headers)}, CHECK_TIMEOUT_S))

    def seen(d: dict) -> active.Resp:
        return active.Resp(d["status_code"], replay._text(d), _pairs(d["resp_headers"]), 0.0)
    advice = "Choose the request of a page that only a logged-in user gets, such as the account page"
    again = "Log in again and choose a new request of a page that only a logged-in user gets"
    try:
        logged_in = answer({**a.row, "req_headers": json.dumps(a.renewed(a.url, a.headers))})
        if why := replay._failed(logged_in):
            return None, f"the page could not be read ({why}), so the session could not be checked. Try again"
        status, page = logged_in["status_code"], seen(logged_in)
        if authz.session_stale(page) or authz.login_page_now(page, seen(a.page)):
            return False, f"the site no longer accepts this session (it answered {status} or its login page). {again}"
        if status == 429 or status >= 500:
            return None, f"the site answered {status}, so the session could not be checked. Try again later"
        if not 200 <= status < 300:
            return False, f"the request is answered with {status} and not with a page, which says nothing about the session. {advice}"
        if start and 200 <= (a.page["status_code"] or 0) < 300 and replay._body(a.page) and replay._known_text(
                replay._words(replay._body(a.page), []), [replay._words(replay._body(logged_in), [])]) < 0.5:
            return None, ("the page is no longer the one in History, so it is not clear that the session still works. Open the page "
                          "again and choose that new request")
        conn = db.connect()
        try:
            other = db.get_flow(conn, guest) if guest else None
        finally:
            conn.close()
        if other is None:
            other = answer(retesting._as_guest(a.row))
            a.guest = other.get("id")
        if replay._failed(other) or other["status_code"] == 429 or other["status_code"] >= 500:
            a.guest = None
            return None, "the same page without the session could not be read, so the session could not be checked. Try again"
        if kinds._same_answer(logged_in, other):
            return False, ("the site gives the same page without the session, so it is not clear that the session works. " + advice)
        rows, kind = agentpolicy.accounts.given(a, a.rows, a.url, logged_in["resp_headers"])
        if kind in ("login", "cookie"):         # (the account's own page brought them)
            a.adopt(rows)
            a.rolls = a.rolls or kind == "login"
        if other["status_code"] // 100 == 2 and not guest and not kinds._same_answer(logged_in, answer(
                {**a.row, "req_headers": json.dumps(a.renewed(a.url, a.headers))})):
            return None, f"the page is another one each time, so it says nothing about the session. {advice}"
        a.page = logged_in
        return True, "logged in"
    except HTTPException as exc:
        return None, f"the session could not be checked: {exc.detail}"
    finally:
        agentpolicy.audit_extra("session_check", a.name, count, kind="session")


agentpolicy.accounts.set_settle(_settle)
