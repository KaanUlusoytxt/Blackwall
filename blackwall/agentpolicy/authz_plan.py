"""Cost and approval text of ``run_authz``: the recorded requests the engine will replay."""
from __future__ import annotations

import hashlib
import re
from typing import Optional
from urllib.parse import urlsplit

from blackwall import db
from blackwall.agentpolicy.base import BadArgs, clean_text
from blackwall.agentpolicy.facts import _engine, _fact, _render, _url_target
from blackwall.agentpolicy.masking import mask_url


def _authz_flows(b: dict, cap: int) -> tuple[int, list]:
    """(how many History flows are charged, the ``(flow id, request)`` pairs it will REPLAY). The
    selection is the engine's own (``web.app.authz_selection``: same source filter, row window, dedup, agent
    scope filter, ``skip_writes`` and cap), so old requests cannot be pushed out of a shorter window here while
    the engine still replays them."""
    ids = [int(i) for i in list(b.get("flow_ids") or [])[:500]]
    if not ids and not b.get("host"):
        return 0, []
    conn = db.connect()
    try:
        sel = _engine().authz_selection(conn, ids, b.get("host"), b.get("path_prefix"), bool(b.get("skip_writes")),
                                        cap, True)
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


def authz_write_key(_flow_id: int, base) -> Optional[str]:
    """Identity of a recorded request that may change state (any method but GET / HEAD / OPTIONS, or what ``_fact``
    calls unsafe); None for a harmless one. An authz approval covers exactly the requests with these keys; harmless
    ones are left out, or every page recorded meanwhile would void it. The flow id is not part of it: a byte-identical
    request the open page sent again (a polling POST) is still the one that was approved."""
    from blackwall import authz
    if not (authz.is_write(base.method, base.headers) or _authz_fact(base)["unsafe"]):
        return None
    whole = repr((base.method, base.url, list(base.headers), base.body or b""))
    return hashlib.sha256(whole.encode("utf-8", "surrogatepass")).hexdigest()


def _authz_sessions(b: dict) -> tuple[list, list]:
    """(low, fresh privileged) header lines the engine puts on the replays of a run_authz call, by its own rule
    (typed lines win over those of ``low_from_flow_id``). A flow the engine will refuse gives none."""
    from types import SimpleNamespace
    from fastapi import HTTPException
    from blackwall import authz
    from blackwall.web import authz_routes
    names = SimpleNamespace(low_header_names=b["low_header_names"], csrf_patterns=b["csrf_patterns"])

    def of_flow(key: str) -> list:
        if b.get(key) is None:
            return []
        try:
            return authz_routes._authz_session_flow(b[key], names)[3]
        except (HTTPException, re.error):       # the engine answers it before anything is sent
            return []
    typed = authz.parse_header_lines(b.get("low_headers") or "")
    have = {k.lower() for k, _ in typed}
    return [h for h in of_flow("low_from_flow_id") if h[0].lower() not in have] + typed, of_flow("priv_from_flow_id")


def _with_headers(base, headers: list):
    """``base`` as a replay sends it: ``headers`` in place of its own of the same names."""
    from blackwall import active
    names = {k.lower() for k, _ in headers}
    return active.Base(base.method, base.url, [h for h in base.headers if h[0].lower() not in names] + headers, base.body)


def _plan_authz(b: dict) -> tuple[int, list[str], dict, bool, frozenset, list[dict]]:
    """(cost, approval text lines, summary, needs the unsafe_method category, ``authz_write_key`` of every
    state-changing request, the ``_fact`` of every replay) of a run_authz call: the requests ``authz.test_request``
    sends for each selected flow."""
    from blackwall import authz
    cap = max(1, min(int(b["max_requests"]), 1000))
    nflows, bases = _authz_flows(b, cap)
    flows = max(1, nflows)
    repl = [(x["from_"], x["to"]) for x in b.get("replace") or [] if x["from_"]]
    # worst case per flow: original re-send + low baseline + low + unauth + swapped replay, and with swapped ids the
    # original once more (is a small difference stable?)
    cost = flows * (6 if repl else 5)
    low_h, priv_h = _authz_sessions(b)
    low = b.get("low_from_flow_id") is not None or bool(low_h)
    # A method override (or Transfer-Encoding) among the session headers makes every replay state-changing, a recorded
    # GET too. The approval and skip_writes go by the recorded requests, so such a call must name its requests.
    session = _fact("", "", "", 0, low_h + priv_h)
    if session["unsafe"] and (not b.get("flow_ids") or b.get("skip_writes")):
        raise BadArgs(f"the session headers carry a {'; '.join(session['why'])}: every replay may change state. Name the "
                      "requests in flow_ids, without skip_writes")
    facts, unsafe = [], bool(b.get("resend_original")) or session["unsafe"]
    for _fid, base in bases:
        write = authz.is_write(base.method, base.headers)
        swapped, changed = authz.apply_replacements(base, repl)
        plain = _authz_fact(base)
        unsafe = unsafe or plain["unsafe"]
        resent = not write or bool(b.get("resend_original"))
        facts += [_authz_fact(_with_headers(base, priv_h))] * int(resent) + [plain] * int(bool(b.get("unauth")))
        if low and changed and (not write and base.method.upper() in authz.SAFE_METHODS or b.get("baseline_unsafe_methods")):
            facts.append(_authz_fact(_with_headers(base, low_h)))
        if low:
            facts.append(_authz_fact(_with_headers(swapped, low_h)))
        if b.get("swap_with_privileged") and changed:
            facts.append(_authz_fact(_with_headers(swapped, priv_h if resent else [])))
    facts.sort(key=lambda f: not authz.is_write(f["method"]))       # a POST is listed before the reads
    lines: list[str] = []
    if facts:
        who = (["the low-privileged session"] if low else []) + (["no credentials"] if b.get("unauth") else []) \
            + (["the privileged session with swapped ids"] if b.get("swap_with_privileged") else [])
        lines = [f"{len(bases)} recorded request(s) will be replayed with: {', '.join(who) or '-'}. A read is also sent "
                 "again as recorded; a state-changing request only with resend_original."] + _render(facts)[0]
    summ = {"host": b.get("host"), "flows": flows, "max_requests_est": cost,
            "methods": sorted({clean_text(str(base.method or "").upper(), 40) for _f, base in bases})[:10],
            "resend_original": bool(b.get("resend_original"))}
    return cost, lines, summ, unsafe, frozenset(k for f, base in bases if (k := authz_write_key(f, base))), facts
