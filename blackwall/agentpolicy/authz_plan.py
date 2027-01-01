"""Cost and approval text of ``run_authz``: the recorded requests the engine will replay."""
from __future__ import annotations

import hashlib
import re
from typing import Optional
from urllib.parse import urlsplit

from blackwall import db
from blackwall.agentpolicy.accounts import replayed
from blackwall.agentpolicy.base import RuleRefused, clean_text
from blackwall.agentpolicy.facts import _engine, _fact, _render, _url_target
from blackwall.agentpolicy.masking import mask_url


def _authz_flows(b: dict, cap: int, low=()) -> tuple[int, list]:
    """(how many History flows are charged, the ``(flow id, request)`` pairs it will REPLAY). The
    selection is the engine's own (``web.app.authz_selection``: same source filter, row window, dedup, agent
    scope filter, ``skip_writes`` and cap), so old requests cannot be pushed out of a shorter window here while
    the engine still replays them. ``low``: the low session's headers (``_authz_sessions``), which the selection
    looks at too."""
    ids = [int(i) for i in list(b.get("flow_ids") or [])[:500]]
    if not ids and not b.get("host"):
        return 0, []
    conn = db.connect()
    try:
        sel = _engine().authz_selection(conn, ids, b.get("host"), b.get("path_prefix"), bool(b.get("skip_writes")),
                                        cap, True, low, b.get("low_header_names"), bool(b.get("path_segment")))
    finally:
        conn.close()
    return (len(ids) if ids else len(sel["bases"])), sel["bases"]


def _authz_fact(base) -> dict:
    """One recorded request as ``_fact``. It is the human's traffic and the agent reads the approval text too, so
    password values in the URL are masked."""
    try:
        u = urlsplit(base.url)
        target = (u.path or "/") + (f"?{u.query}" if u.query else "")
    except ValueError:
        target = "?"
    return _fact(base.method, f"{base.method} {mask_url(target)} HTTP/1.1", _url_target(base.url), len(base.body or b""),
                 base.headers, raw=(base.url, base.headers, base.body or b""))


def authz_account(base) -> bool:
    """Would this recorded request, sent with a session, need ``account_change``?"""
    return bool(_authz_fact(base)["found"].account)


def authz_write_key(_flow_id: int, base) -> Optional[str]:
    """Identity of a recorded request that may change state (any method but GET / HEAD / OPTIONS, or what ``_fact``
    calls unsafe or a change of the account); None for a harmless one. An authz approval covers exactly the requests with these keys; harmless
    ones are left out, or every page recorded meanwhile would void it. The flow id is not part of it: a byte-identical
    request the open page sent again (a polling POST) is still the one that was approved."""
    from blackwall import authz
    if not (authz.is_write(base.method, base.headers) or _authz_fact(base)["unsafe"] or authz_account(base)):
        return None
    whole = repr((base.method, base.url, list(base.headers), base.body or b""))
    return hashlib.sha256(whole.encode("utf-8", "surrogatepass")).hexdigest()


def _authz_sessions(b: dict, bases=()) -> tuple[list, list, Optional[str]]:
    """(low, fresh privileged) header lines the engine puts on the replays of a run_authz call, by its own rule
    (typed lines win over those of ``low_from_flow_id``), and why the engine will refuse a session flow (None: it will
    not): unknown, without a session, or of another host than the requests of ``bases``."""
    from types import SimpleNamespace
    import httpx
    from fastapi import HTTPException
    from blackwall import authz
    from blackwall.web import authz_routes
    names = SimpleNamespace(low_header_names=b["low_header_names"], csrf_patterns=b["csrf_patterns"])
    typed = authz.parse_header_lines(b.get("low_headers") or "")
    refused: list[str] = []

    def of_flow(key: str) -> list:
        if b.get(key) is None:
            return []
        try:
            _r, host, _h, got = authz_routes._authz_session_flow(b[key], names, use=False)
        except (HTTPException, re.error) as exc:        # the engine answers it before anything is sent
            refused.append(f"{key}: {getattr(exc, 'detail', None) or f'invalid csrf_patterns: {exc}'}")
            return []
        if not got and not (typed and key == "low_from_flow_id"):
            refused.append(f"{key}: that request has no session header (Cookie / Authorization / CSRF)")
        elif any((httpx.URL(base.url).host or "").lower() != host for _f, base in bases):
            refused.append(f"{key}: that session belongs to another host than a request to test; a session is never sent "
                           "to another host")
        return got
    have = {k.lower() for k, _ in typed}
    low = [h for h in of_flow("low_from_flow_id") if h[0].lower() not in have] + typed
    priv = of_flow("priv_from_flow_id")
    return low, priv, next(iter(refused), None)


def _with_headers(base, headers: list):
    """``base`` as a replay sends it: ``headers`` in place of its own of the same names."""
    from blackwall import active
    names = {k.lower() for k, _ in headers}
    return active.Base(base.method, base.url, [h for h in base.headers if h[0].lower() not in names] + headers, base.body)


def _plan_authz(b: dict) -> tuple[int, list[str], dict, bool, frozenset, list[dict], Optional[str]]:
    """(cost, approval text lines, summary, needs the unsafe_method category, ``authz_write_key`` of every
    state-changing request, the ``_fact`` of every replay, why the engine will refuse it or None) of a run_authz
    call: the requests ``authz.test_request`` sends for each selected flow."""
    from blackwall import authz
    cap = max(1, min(int(b["max_requests"]), 1000))
    nflows, bases = _authz_flows(b, cap, _authz_sessions(b)[0])
    flows = max(1, nflows)
    repl = [(x["from_"], x["to"]) for x in b.get("replace") or [] if x["from_"]]
    # worst case per flow: original re-send + low baseline + low + unauth + swapped replay, and with swapped ids the
    # original once more (is a small difference stable?). Without them: original, low, unauth, the original once more
    cost = flows * (6 if repl else 5)
    low_h, priv_h, refused = _authz_sessions(b, bases)
    low = b.get("low_from_flow_id") is not None or bool(low_h)
    if not refused and b.get("low_member_of"):      # nobody is asked about a call the engine answers with 400
        try:
            authz.member_map(b["low_member_of"])
            refused = None if low else str(authz.members_need_session())
        except ValueError as exc:
            refused = str(exc)
    # A method override (or Transfer-Encoding) among the session headers makes every replay state-changing, a recorded
    # GET too. The approval and skip_writes go by the recorded requests, so such a call must name its requests.
    session = _fact("", "", "", 0, low_h + priv_h)
    if session["unsafe"] and (not b.get("flow_ids") or b.get("skip_writes")):
        raise RuleRefused(f"the session headers carry a {'; '.join(session['why'])}: every replay may change state. Name the "
                          "requests in flow_ids, without skip_writes")
    facts, unsafe = [], bool(b.get("resend_original")) or session["unsafe"]
    for _fid, base in bases if refused else replayed(bases, priv_h, use=False)[0]:
        write = authz.is_write(base.method, base.headers)
        swapped, changed = authz.apply_replacements(base, repl, True)
        plain = _authz_fact(base)
        unsafe = unsafe or plain["unsafe"]
        resent = not write or bool(b.get("resend_original"))
        facts += [_authz_fact(_with_headers(base, priv_h))] * int(resent) + [dict(plain, account=())] * int(bool(b.get("unauth")))
        if low and changed and (not write and base.method.upper() in authz.SAFE_METHODS or b.get("baseline_unsafe_methods")):
            facts.append(_authz_fact(_with_headers(base, low_h)))
        if low:
            facts.append(_authz_fact(_with_headers(swapped, low_h)))
        if b.get("swap_with_privileged") and changed:
            facts.append(_authz_fact(_with_headers(swapped, priv_h)))
    facts.sort(key=lambda f: not authz.is_write(f["method"]))       # a POST is listed before the reads
    lines: list[str] = []
    if facts:
        who = (["the low-privileged session"] if low else []) + (["no credentials"] if b.get("unauth") else []) \
            + (["the privileged session with swapped ids"] if b.get("swap_with_privileged") else [])
        lines = [f"{len(bases)} recorded request(s) will be replayed with: {', '.join(who) or '-'}. A read is also sent "
                 "again as recorded, up to twice; a state-changing request only with resend_original."] + _render(facts)[0]
    summ = {"host": b.get("host"), "flows": flows, "max_requests_est": cost,
            "methods": sorted({clean_text(str(base.method or "").upper(), 40) for _f, base in bases})[:10],
            "resend_original": bool(b.get("resend_original"))}
    return cost, lines, summ, unsafe, frozenset(k for f, base in bases if (k := authz_write_key(f, base))), facts, refused
