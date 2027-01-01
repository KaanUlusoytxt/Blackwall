"""Authorization tester."""
from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Optional
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from blackwall import active, agentpolicy, authz, config, db, hostguard, netguard, regexcost
from blackwall.web.common import TwoLanguageError, _agent_may_read_flow, _require_scope, bad_regex
from blackwall.web.scan_routes import ScanIn, _scan_bases, nothing_to_scan, selection_cut
from blackwall.web.tool_routes import _new_tool_job, _record_tool_issue, _run_tool, _sender, _tool_client

router = APIRouter()


# -- Authorization tester
class AuthzReplace(BaseModel):
    model_config = {"populate_by_name": True}
    # bounded: undoing an echo of the value (active.strip_reflections) takes time with its length, on the event loop
    from_: str = Field(alias="from", max_length=8192)
    to: str = Field("", max_length=8192)


class AuthzIn(BaseModel):
    flow_ids: list[int] = Field(default_factory=list)
    host: Optional[str] = None
    path_prefix: Optional[str] = None
    path_segment: bool = False     # path_prefix is a site map node: only this path and what is below it
    low_headers: str = ""          # "Cookie: session=..." lines for the low-privileged user
    low_from_flow_id: Optional[int] = None   # take the low-privileged session from this History flow
    # fresh privileged session for re-sent originals and the swap_with_privileged replay (same rule as low)
    priv_from_flow_id: Optional[int] = None
    low_header_names: list[str] = Field(default_factory=lambda: list(authz.AUTH_HEADERS))
    csrf_patterns: list[str] = Field(default_factory=lambda: list(authz.CSRF_PATTERNS))
    replace: list[AuthzReplace] = Field(default_factory=list)   # literal from -> to in path/query/body
    # {id: role}: organisations / projects the low account belongs to; the same answer to a read of one is no issue
    low_member_of: dict[str, str] = Field(default_factory=dict)
    swap_with_privileged: bool = False   # 3rd replay: privileged session + replaced ids (IDOR)
    resend_original: bool = False   # re-send state-changing originals (POST/PUT/PATCH/DELETE) instead of using History's response
    baseline_unsafe_methods: bool = False   # also send the low-session baseline (original ids) for POST/PUT/PATCH/DELETE
    # leave every state-changing request (not GET/HEAD/OPTIONS) out: no replay, a "skipped" row. The UI never sets it
    # (its default is unchanged); the MCP tool run_authz sets it for a host-wide selection unless replay_writes=True
    skip_writes: bool = False
    unauth: bool = True
    enforce_regex: str = ""
    delay_ms: int = 0
    max_requests: int = 200


def _stored_text(raw: bytes, headers: list) -> str:
    """A stored body decoded as httpx decodes the replay it is compared with: the declared charset, else UTF-8. With
    another rule an identical answer on an iso-8859-9 page would look different."""
    try:
        return httpx.Response(200, headers=[(k, v) for k, v in headers if k.lower() == "content-type"], content=raw).text
    except Exception:  # noqa: BLE001 - the target chose the charset name ("hex", ...)
        return raw.decode("utf-8", "replace")


def _resp_of_row(r) -> Optional[active.Resp]:
    if r is None or r["status_code"] is None or r["resp_body"] is None or r["error"]:     # error: only part of it came
        return None
    raw = r["resp_plain"] if "resp_plain" in r.keys() and r["resp_plain"] is not None else r["resp_body"]
    hdrs = [(k, v) for k, v in json.loads(r["resp_headers"] or "[]")]
    return active.Resp(r["status_code"], _stored_text(raw or b"", hdrs)[:400_000], hdrs, 0.0)


def _same_body(base: active.Base, r, csrf_rx) -> bool:
    """Record ``r`` sent the same body as ``base``, apart from its own CSRF token: on one RPC / GraphQL URL the body
    says which object is asked for."""
    headers, theirs = db.resend_decoded(r["source"], json.loads(r["req_headers"] or "[]"), r["req_body"])   # as ``base``
    if (base.body or b"") == theirs:
        return True
    fields = authz.body_csrf_fields(theirs, headers, csrf_rx)
    return bool(fields) and authz.swap_body_csrf(base, fields)[0].body == theirs


def _authz_history(fid: int, base: active.Base, low: list[tuple[str, str]], names=None, csrf_rx=None):
    """(stored, own) for one authz request: ``stored`` is the response History recorded for the original
    flow; ``own`` the response to the low-privileged session's own request for the same method + path + query + body
    (a recorded flow whose Cookie/Authorization and ``names`` session headers are the low session's), if any. The query must be equal: with an
    id in it (``/account?id=1`` against the low user's ``/account?id=2``) the two are different objects."""
    conn = db.connect()
    try:
        row = db.get_flow_raw(conn, fid)
        stored = _resp_of_row(row)
        session_names = {*authz.AUTH_HEADERS, *(n.lower() for n in names or ())}
        creds = {k.lower(): v for k, v in low if k.lower() in session_names}
        if not creds:
            return stored, None
        sp = urlsplit(base.url)
        host = (sp.hostname or "").lower()
        rows = conn.execute("SELECT * FROM flows WHERE host = ? AND UPPER(method) = ? AND id != ? AND status_code IS NOT NULL"
                            " AND error IS NULL"
                            " AND source NOT IN ('blocked', 'scanner', 'intruder', 'authz', 'raw') ORDER BY id DESC LIMIT 400",
                            (host, base.method.upper(), fid)).fetchall()
        view = agentpolicy.accounts.view(conn)
        for r in rows if view is None else filter(lambda r: view.open(r["id"]), rows):
            rp = urlsplit(r["url"])
            if (rp.path, rp.query) != (sp.path, sp.query):
                continue
            if authz.own_record(low, json.loads(r["req_headers"] or "[]"), base.headers, names) \
                    and _same_body(base, r, csrf_rx or authz.csrf_regex()):
                return stored, _resp_of_row(r)
        return stored, None
    finally:
        conn.close()


def _authz_session_flow(fid: int, body: AuthzIn, use: bool = True):
    """(row, host, request headers, session headers) of the History flow an authz session is taken from
    (``low_from_flow_id`` / ``priv_from_flow_id``): Cookie, Authorization and CSRF/XSRF headers by
    ``low_header_names`` / ``csrf_patterns``, and the ``authz.credential_header`` ones (no replay keeps the original's). Out of an agent's scope it is as absent as an unknown id. ``use``: see ``accounts.session_row``."""
    conn = db.connect()
    try:
        r = db.get_flow_raw(conn, fid)
    finally:
        conn.close()
    r = agentpolicy.accounts.session_row(fid, r, use)
    host = (httpx.URL(r["url"]).host or "").lower() if r is not None else ""
    if r is None or not _agent_may_read_flow(dict(r)):   # out of an agent's scope: as if absent
        raise HTTPException(404, "Akış bulunamadı")
    _require_scope(host)
    fh = [(k, v) for k, v in json.loads(r["req_headers"] or "[]")]
    names = [*body.low_header_names, *(k for k, _ in fh if authz.credential_header(k))]
    return r, host, fh, authz.extract_session_headers(fh, names, body.csrf_patterns)


def _replay_allow_of(fid: int) -> "hostguard.Allow":
    conn = db.connect()
    try:
        return hostguard.replay_allow(db.get_flow_raw(conn, fid))
    finally:
        conn.close()


def authz_selection(conn, flow_ids, host, path_prefix, skip_writes: bool, max_requests: int, agent: bool,
                    low=(), names=None, path_segment: bool = False) -> dict:
    """The History requests an authz job replays: THE one selection, used by ``/api/authz`` and by the agent policy
    (``agentpolicy._authz_flows``), so the requests the policy judges (``unsafe_methods`` approval) are exactly the
    ones the engine sends. ``bases``: replayed, ``writes``: skipped (``skip_writes``), ``selected``: everything
    matched (before the cap), ``window``: ``rows_not_examined`` when the History row window was hit and
    ``flow_ids_not_read`` when more ids were named than are read, ``other_host``: how
    many in-scope requests an agent's host-wide run leaves out because their URL names another host. ``low`` (the low
    session's headers) and ``names`` (``low_header_names``) choose which recorded request of an endpoint a host-wide run
    tests (``authz.session_rank``): both callers must pass the same. ``closed``: requests of the user's that a hunt does not
    replay (``agentpolicy.accounts.View``), as far as it may read them."""
    # select everything first: requests cut by max_requests are counted and reported, never silently dropped
    sb = ScanIn(flow_ids=list(flow_ids or []), host=host, path_prefix=path_prefix, path_segment=path_segment,
                max_requests=1_000_000)
    # older History rows past the row window are counted too (rows_not_examined): the selection is then a floor
    window: dict = {}
    selected = _scan_bases(conn, sb, window, lambda headers: authz.session_rank(headers, low, names),
                           agentpolicy.mask_url if agent else None, agentpolicy.accounts.view(conn))
    closed = [r for r in window.pop("closed", ()) if config.host_in_strict_scope(httpx.URL(r["url"]).host or "")]
    other_host = 0
    if agent:   # an agent's out-of-scope flows are dropped like unknown ids (no host oracle)
        selected = [(f, b) for f, b in selected if config.host_in_strict_scope(httpx.URL(b.url).host or "")]
        # The replay goes to the URL's host, which a proxied request's Host header names; the History column is the
        # connected host. The MCP allow-list judged only ``host``: a flow whose URL names another one is not tested.
        if host and not flow_ids:
            same = [(f, b) for f, b in selected
                    if config.canon_host(httpx.URL(b.url).host or "") == config.canon_host(host)]
            other_host, selected = len(selected) - len(same), same
    cap = max(1, min(int(max_requests), 1000))
    writes: list = []
    if skip_writes:     # not replayed at all: listed as skipped rows (up to the cap), counted in skipped_writes
        selected_run: list = []
        for f, b in selected:       # (an agent's: a recorded GET /logout too, or one of them would hold up the whole run for approval)
            skip = authz.is_write(b.method, b.headers) or agent and len(selected_run) < cap and agentpolicy.authz_account(b)
            (writes if skip else selected_run).append((f, b))
    else:
        selected_run = selected
    return {"selected": selected, "writes": writes, "run": selected_run, "bases": selected_run[:cap], "window": window,
            "cap": cap, "other_host": other_host, "closed": closed}


@router.post("/api/authz")
async def api_authz(body: AuthzIn):
    low = authz.parse_header_lines(body.low_headers)
    low_host = ""
    low_body_csrf: list = []
    try:
        csrf_rx = authz.csrf_regex(body.csrf_patterns)
    except re.error as exc:
        raise bad_regex(exc, "Geçersiz CSRF deseni", "Invalid CSRF pattern")
    if body.low_from_flow_id is not None:
        r, low_host, fh, got = await asyncio.to_thread(_authz_session_flow, body.low_from_flow_id, body)
        if not got and not low:
            raise HTTPException(400, "Akışta oturum header'ı (Cookie/Authorization/CSRF) bulunamadı")
        typed = {k.lower() for k, _ in low}      # typed lines win over the flow's
        low = [(k, v) for k, v in got if k.lower() not in typed] + low
        # CSRF token(s) the low session sends in its body ({"_csrf": ...}): they replace the same-named
        # fields of the tested request's body in the low replay
        low_body_csrf = [list(x) for x in authz.body_csrf_fields(r["req_body"], fh, csrf_rx)]
    # a fresh privileged session for re-sent originals: same rule, same checks as the low session's flow.
    # Its header values stay in this request handler (never in the job, which is served as JSON)
    priv: list[tuple[str, str]] = []
    priv_host = ""
    priv_csrf: list = []
    if body.priv_from_flow_id is not None:
        r, priv_host, fh, priv = await asyncio.to_thread(_authz_session_flow, body.priv_from_flow_id, body)
        priv_csrf = authz.body_csrf_fields(r["req_body"], fh, csrf_rx)
        if not priv:
            raise HTTPException(400, "priv_from_flow_id: akışta oturum header'ı (Cookie/Authorization/CSRF) bulunamadı")
    # Headers removed from every replay before the low session is added (and from the
    # unauthenticated one): the privileged credentials must never leak into either.
    strip = sorted({*authz.AUTH_HEADERS, *(n.lower() for n in body.low_header_names), *(k.lower() for k, _ in low),
                    *(k.lower() for k, _ in priv)})
    # what the fresh privileged session replaces in a re-sent original (names only)
    priv_strip = sorted({*authz.AUTH_HEADERS, *(n.lower() for n in body.low_header_names), *(k.lower() for k, _ in priv)})
    strip_rx = csrf_rx.pattern
    repl = [(x.from_, x.to) for x in body.replace if x.from_]
    if not low and not body.unauth and not (body.swap_with_privileged and repl):
        raise HTTPException(400, "Düşük yetkili header'lar ya da kimliksiz test gerekli")
    try:
        members = authz.member_map(body.low_member_of)
        if members and not low:
            raise authz.members_need_session()
    except authz.MemberError as exc:
        raise TwoLanguageError(400, exc.tr, str(exc))
    if body.swap_with_privileged and not repl:
        raise HTTPException(400, "swap_with_privileged için replace gerekli")
    if body.enforce_regex:
        try:
            regexcost.compile(body.enforce_regex)
        except re.error as exc:
            raise bad_regex(exc)
    conn = db.connect()
    try:
        sel = authz_selection(conn, body.flow_ids, body.host, body.path_prefix, body.skip_writes, body.max_requests,
                              bool(netguard.agent_ctx.get()), low, body.low_header_names, body.path_segment)
    finally:
        conn.close()
    selected, writes, bases, window, cap = sel["selected"], sel["writes"], sel["bases"], sel["window"], sel["cap"]
    selected_run = sel["run"]
    judged = agentpolicy.authz_judged.get()
    if judged is not None:      # an agent's call: a state-changing request recorded since the policy looked is left out
        judged_writes, charged = judged                 # ... and no more flows are sent than were charged
        bases = [(f, b) for f, b in bases if (k := agentpolicy.authz_write_key(f, b)) is None or k in judged_writes][:charged]
    if not bases and not writes and sel["other_host"]:
        raise HTTPException(400, f"nothing was tested: the URL of all {sel['other_host']} matching request(s) names another "
                                 "host than the one given; name them in flow_ids to test them")
    if not bases and not writes and sel["closed"]:
        raise HTTPException(403, f"nothing was tested: {agentpolicy.accounts.NOT_REPLAYED} (request{'s' if len(sel['closed']) > 1 else ''} "
                                 f"{', '.join(str(r['id']) for r in sel['closed'][:20])}{' ...' if len(sel['closed']) > 20 else ''})")
    if not bases and not writes:
        if netguard.agent_ctx.get() or selected:
            raise HTTPException(400, "Taranacak istek bulunamadı")
        conn = db.connect()
        try:
            raise nothing_to_scan(conn, ScanIn(flow_ids=body.flow_ids, host=body.host, path_prefix=body.path_prefix,
                                               path_segment=body.path_segment))
        finally:
            conn.close()
    skipped_rows = [{"method": b.method, "url": b.url, "orig_status": None, "orig_len": None, "low": None,
                     "unauth": None, "swap": None, "skipped": authz.SKIP_WRITE_WHY, "skip_code": "write", "skipped_write": True,
                     "flow_id": f} for f, b in writes[:cap]]
    cut, cut_log = selection_cut(window)
    if sel["other_host"]:
        cut["other_host_not_tested"] = sel["other_host"]
    for _f, b in bases:
        _require_scope(httpx.URL(b.url).host)
        if low_host and (httpx.URL(b.url).host or "").lower() != low_host:
            raise HTTPException(400, f"low_from_flow_id host '{low_host}' differs from the tested request host "
                                     f"'{httpx.URL(b.url).host}': a session is never sent to another host")
        if priv_host and (httpx.URL(b.url).host or "").lower() != priv_host:
            raise HTTPException(400, f"priv_from_flow_id host '{priv_host}' differs from the tested request host "
                                     f"'{httpx.URL(b.url).host}': a session is never sent to another host")
    bases = await asyncio.to_thread(agentpolicy.accounts.replayed, bases)
    if sel["closed"] and body.flow_ids:
        skipped_rows += [{"method": r["method"], "url": r["url"], "orig_status": None, "orig_len": None, "low": None, "unauth": None, "swap": None,
                          "skipped": agentpolicy.accounts.NOT_REPLAYED, "skip_code": "users_request", "flow_id": r["id"]} for r in sel["closed"]]
    elif sel["closed"]:
        cut["users_requests"] = f"{len(sel['closed'])} recorded request(s) of this host were not replayed: {agentpolicy.accounts.NOT_REPLAYED}"
        cut_log = [*cut_log, cut["users_requests"]]
    job = _new_tool_job("authz", low_headers=low, unauth=body.unauth, enforce_regex=body.enforce_regex,
                        replace=repl, agent=bool(netguard.agent_ctx.get()), low_member_of=members, swap=body.swap_with_privileged, baseline_unsafe=body.baseline_unsafe_methods, resend_original=body.resend_original, low_strip=strip, low_strip_rx=strip_rx,
                        low_body_csrf=low_body_csrf, priv_strip=priv_strip,
                        session_names=[n.lower() for n in body.low_header_names],
                        delay_ms=max(0, body.delay_ms), total=len(bases) + len(skipped_rows), rows=skipped_rows,
                        done=len(skipped_rows), selected=len(selected),
                        not_tested=len(selected_run) - len(bases), **cut,
                        **({"skipped_writes": len(writes)} if body.skip_writes else {}))
    job["log"].extend(cut_log)

    async def test_one(client, fid, base) -> dict:
        send = _sender(job, client, "authz", base.method, history=True)

        def report(itype, b, evidence, r, confidence="firm"):
            _record_tool_issue(job, itype, b.url, "authorization", evidence, r, fid, confidence)
        names = [*body.low_header_names, *(k for k, _ in low if authz.credential_header(k))]
        stored, own = _authz_history(fid, base, low, names, csrf_rx)
        # a replay addresses a name outside the scope only when this agent sent the original with
        # allow_foreign_host (hostguard.replay_allow); else the wire guard refuses it
        tok = hostguard.permit(await asyncio.to_thread(_replay_allow_of, fid))
        try:
            return await authz.test_request(job, base, send, report, stored, own, priv or None, priv_csrf)
        finally:
            hostguard.reset(tok)

    def stopped(why: str, odd: list[tuple[float, dict]]) -> None:
        """An account of a hunt is logged out (``agentpolicy.accounts``): what was refused since it was last seen logged in says
        nothing about anybody's rights."""
        job["state"], job["error"] = "error", f"stopped: {why}"
        seen = min(a.seen for a in used if a.down)
        for row in [r for at, r in odd if at > seen]:
            kept = {k: row.get(k) for k in ("method", "url", "flow_id")}
            row.clear()
            row.update(kept, orig_status=None, orig_len=None, low=None, unauth=None, swap=None,
                       error="not judged: the account was logged out by then")
    used = agentpolicy.accounts.used([*((b.url, b.headers) for _f, b in bases), *((bases[0][1].url, h) for h in (low, priv) if bases)])

    async def run():
        failed, odd = 0, []
        async with _tool_client() as client:
            for fid, base in bases:
                if job["state"] != "running":
                    break
                began = time.time()
                try:
                    row = await test_one(client, fid, base)
                except Exception as exc:  # noqa: BLE001 - one odd answer must not cost the requests after it
                    row = {"method": base.method, "url": base.url, "orig_status": None, "orig_len": None, "low": None,
                           "unauth": None, "swap": None, "error": f"{type(exc).__name__}: {exc}"[:300]}
                    failed += 1
                    if failed == 1:         # the same error on every request would push the other lines out
                        job["log"].append(f"flow {fid} could not be judged, the run goes on: {row['error']}")
                row["flow_id"] = fid
                job["rows"].append(row)
                job["done"] += 1
                if any(a.odd_at >= began for a in used):
                    odd.append((began, row))
                if why := await agentpolicy.accounts.fallen(used):
                    stopped(why, odd)
    asyncio.create_task(_run_tool(job, run()))
    return {"job_id": job["id"], "requests": len(bases), "selected": len(selected),
            "not_tested": len(selected_run) - len(bases), **cut,
            **({"skipped_writes": len(writes)} if body.skip_writes else {})}
