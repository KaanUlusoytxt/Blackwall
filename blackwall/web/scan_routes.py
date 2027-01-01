"""Issues and the active scanner."""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
import uuid
from typing import Any, Optional
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response as _RawResponse
from pydantic import BaseModel, Field

from blackwall import active, config, db, h1report, httpsend, netguard, passive, session, target
from blackwall.web.common import TwoLanguageError, req_lang
from blackwall.web.oast_routes import (OAST_STATE, SCAN_PAYLOADS, _oast_add_url, _oast_poll_now, _oast_scan_evidence,
                                          _oast_url_record)

router = APIRouter()


# ---------------------------------------------------------------------------
# Issues (passive scanner; the active scanner adds to the same table)
# ---------------------------------------------------------------------------
@router.get("/api/issues")
def api_issues(request: Request, host: Optional[str] = None, include_fp: bool = False):
    lang = req_lang(request)
    conn = db.connect()
    try:
        items = passive.list_issues(conn, lang, host, include_fp)
        upto = conn.execute("SELECT value FROM scan_meta WHERE key='passive_upto'").fetchone()
        last = conn.execute("SELECT MAX(id) AS m FROM flows").fetchone()["m"] or 0
    finally:
        conn.close()
    counts = {k: 0 for k in passive.SEV_ORDER}
    for it in items:
        counts[it["severity"]] = counts.get(it["severity"], 0) + 1
    return {"issues": items, "counts": counts, "scanned_upto": int(upto["value"]) if upto else 0,
            "last_flow": last, "passive": config.load()["scanner"]["passive"]}


@router.get("/api/issues/{issue_id}/h1-report")
def api_issue_h1_report(issue_id: int, lang: str = "en", redact: bool = True, download: bool = False):
    if lang not in ("en", "tr"):
        raise HTTPException(400, "lang en | tr")
    conn = db.connect()
    try:
        d = h1report.draft(conn, issue_id, lang=lang, redact=redact)
    finally:
        conn.close()
    if d is None:
        raise HTTPException(404, "Bulgu bulunamadı")
    if download:
        return _RawResponse(f"# {d['title']}\n\n" + d["markdown"], media_type="text/markdown; charset=utf-8",
                            headers={"content-disposition": f'attachment; filename="report-{issue_id}.md"'})
    return d


class IssueStatus(BaseModel):
    status: str   # open | false_positive


@router.post("/api/issues/{issue_id}/status")
def api_issue_status(issue_id: int, body: IssueStatus):
    if body.status not in ("open", "false_positive"):
        raise HTTPException(400, "status open | false_positive olmalı")
    conn = db.connect()
    try:
        n = conn.execute("UPDATE issues SET status=? WHERE id=?", (body.status, issue_id)).rowcount
    finally:
        conn.close()
    if not n:
        raise HTTPException(404, "Bulgu bulunamadı")
    return {"ok": True}


@router.delete("/api/issues")
def api_issues_clear(rescan: bool = False):
    """Delete every issue. ``rescan``: only what the passive scan of History brings back; the findings of the active
    tools and the false-positive marks stay. Without it the requests already in History are done with, also those the
    passive scan had not reached yet (it was off or behind) and a batch it is checking right now."""
    if rescan and not config.load()["scanner"]["passive"]:
        raise TwoLanguageError(409, "Pasif tarama kapalı: yeniden tarama yapılmaz, hiçbir bulgu silinmedi. Önce pasif "
                                    "taramayı açın.",
                               "Passive scanning is off: nothing would be scanned again, so no finding was deleted. "
                               "Turn passive scanning on first.")
    conn = db.connect()
    try:
        passive.init(conn)
        if rescan:
            n = conn.execute("DELETE FROM issues WHERE origin = 'passive' AND status != 'false_positive'").rowcount
            conn.execute("UPDATE issues SET count = 0 WHERE origin = 'passive'")      # they are counted again
            passive.reset(conn)
        else:
            n = passive.clear(conn)
    finally:
        conn.close()
    return {"deleted": n}


class ScannerSettings(BaseModel):
    passive: bool


@router.post("/api/scanner/settings")
def api_scanner_settings(body: ScannerSettings):
    return config.update(lambda d: dict(d, scanner={**d["scanner"], "passive": body.passive}))["scanner"]


# ---------------------------------------------------------------------------
# Active scanner
# ---------------------------------------------------------------------------
SCAN_JOBS: dict[str, dict] = {}


class ScanIn(BaseModel):
    flow_ids: list[int] = Field(default_factory=list)
    host: Optional[str] = None             # or: every request under host (+ path_prefix)
    path_prefix: Optional[str] = None
    path_segment: bool = False             # path_prefix is a site map node: only this path and what is below it
    # sspp changes server state (poisons Object.prototype), so it runs only when asked for by name
    checks: list[str] = Field(default_factory=lambda: [c for c in active.CHECKS if c != "sspp"])
    insertion_points: list[str] = Field(default_factory=lambda: list(active.IP_KINDS))
    headers: list[str] = Field(default_factory=list)   # extra header names to inject into
    concurrency: int = 4
    delay_ms: int = 0
    time_checks: bool = True
    sleep_s: int = 5
    oast_wait: int = 20                     # seconds to wait for late OAST hits at the end
    verify_tls: bool = False
    max_requests: int = 50                  # distinct requests (endpoints) per scan
    points: list[str] = Field(default_factory=list)   # only these insertion points (labels); empty = all


_SCAN_SKIP_SOURCES = ("blocked", "scanner", "intruder", "authz", "dom-scan", "raw")   # tool traffic is never a scan base
_SCAN_CHUNK_ROWS = 2000      # host mode reads History newest-first in chunks of this many rows
_SCAN_MAX_ROWS = 20000       # ...and examines at most this many (static files and duplicates included)
MAX_FLOW_IDS = 500           # the first flow_ids of a call that are read


def _scan_bases(conn, body: ScanIn, info: Optional[dict] = None, rank=None,
                mask_url=None, view=None) -> list[tuple[int, active.Base]]:
    """Distinct, non-static, non-tool requests to scan, newest first.

    Host mode filters tool traffic in SQL and reads in chunks, so a long Intruder run or many static
    files cannot fill the window and hide the real requests. When the row cap is hit before
    max_requests is, older rows stay unexamined: their count goes to info["rows_not_examined"]. The flow_ids past
    the first MAX_FLOW_IDS are not read: info["flow_ids_not_read"]. Named flows left out because an earlier one has the
    same endpoint and parameter names (``active.request_key``): info["merged_duplicates"] (an agent is told of
    in-scope hosts only, not that a flow on another host exists); in host mode those of them that have other values than the requests seen before.
    ``rank`` (request headers -> number, the authorization tester's): in host mode the request with the highest one
    stands for its endpoint, the newest among equals. ``mask_url`` (agent callers): path_prefix is compared with the path as
    the agent reads it, so that it cannot be used to guess a masked password. ``view``: a hunt's (``agentpolicy.accounts.View``);
    requests that it may not read are left out: info["closed"]."""
    out: list = []
    seen: dict[str, list] = {}      # key -> [index in out, rank, digests of the requests seen (host mode)]
    ranked = rank is not None and not body.flow_ids

    def take(r) -> bool:          # False once max_requests is reached
        if r["source"] in _SCAN_SKIP_SOURCES or db._ext(r["path"]) in db.STATIC_EXT:
            return True
        if view is not None and not view.open(r["id"]):
            info.setdefault("closed", []).append(view.row({k: r[k] for k in ("id", "method", "url")}))
            return True
        headers = json.loads(r["req_headers"]) if r["req_headers"] else []
        headers, sent = db.resend_decoded(r["source"], headers, r["req_body"])
        b = active.Base(method=r["method"], url=r["url"], headers=[(k, v) for k, v in headers], body=sent)
        key = active.request_key(b.method, b.url, b.body, b.ctype)
        level = rank(b.headers) if ranked else 0
        same = hashlib.sha256(repr((b.url, b.body or b"")).encode("utf-8", "surrogatepass")).digest() if not body.flow_ids else b""
        if key not in seen:
            seen[key] = [len(out), level, {same}]
            out.append((r["id"], b))
            return len(out) < body.max_requests
        may_tell = config.host_in_strict_scope if netguard.agent_ctx.get() else config.host_in_scope
        if (body.flow_ids or same not in seen[key][2]) and info is not None \
                and may_tell(httpx.URL(b.url).host or ""):
            info["merged_duplicates"] = info.get("merged_duplicates", 0) + 1
        seen[key][2].add(same)
        if level > seen[key][1]:
            out[seen[key][0]], seen[key][1] = (r["id"], b), level
        return len(out) < body.max_requests

    if body.flow_ids:
        if len(body.flow_ids) > MAX_FLOW_IDS and info is not None:
            info["flow_ids_not_read"] = len(body.flow_ids) - MAX_FLOW_IDS
        for fid in dict.fromkeys(body.flow_ids[:MAX_FLOW_IDS]):
            r = db.get_flow_raw(conn, fid)
            if r is not None and not take(r):
                break
    elif body.host:
        where = f"host = ? AND source NOT IN ({','.join('?' * len(_SCAN_SKIP_SOURCES))})"
        args: list[Any] = [body.host, *_SCAN_SKIP_SOURCES]
        if body.path_prefix and body.path_prefix != "/":
            if mask_url is not None:
                conn.create_function("bw_mask_url", 2, (lambda p, i: mask_url(p)) if view is None else lambda p, i: view.address(mask_url(p), i),
                                     deterministic=True)
            cond, more = db.path_filter("path" if mask_url is None else "bw_mask_url(path, id)", body.path_prefix, body.path_segment)
            where += f" AND {cond}"
            args += more
        examined, last_id, full = 0, None, False
        while examined < _SCAN_MAX_ROWS and not full:
            w, a = (where, args) if last_id is None else (where + " AND id < ?", [*args, last_id])
            rows = conn.execute(f"SELECT * FROM flows WHERE {w} ORDER BY id DESC LIMIT ?",
                                [*a, min(_SCAN_CHUNK_ROWS, _SCAN_MAX_ROWS - examined)]).fetchall()
            for r in rows:
                if not take(r):
                    full = True
                    break
            if not rows:
                break
            examined += len(rows)
            last_id = rows[-1]["id"]
            if len(rows) < _SCAN_CHUNK_ROWS:
                break
        if not full and examined >= _SCAN_MAX_ROWS and info is not None:
            left = conn.execute(f"SELECT COUNT(*) FROM flows WHERE {where} AND id < ?",
                                [*args, last_id]).fetchone()[0]
            if left:
                info["rows_not_examined"] = left
    return out


def nothing_to_scan(conn, body: ScanIn) -> TwoLanguageError:
    """The 400 of a selection that left nothing (``_scan_bases``), with the reason of every row it skipped. For a
    human: it tells of flows on any host."""
    if body.flow_ids:
        ids = list(dict.fromkeys(body.flow_ids[:MAX_FLOW_IDS]))
        # not the whole rows: the bodies of 500 flows can be a gigabyte
        found = (conn.execute("SELECT source, path FROM flows WHERE id = ?", (i,)).fetchone() for i in ids)
        rows = [r for r in found if r is not None]
        missing = len(ids) - len(rows)
    else:
        cond, more = db.path_filter("path", body.path_prefix, body.path_segment) \
            if (body.path_prefix or "/") != "/" else ("1", [])
        rows, missing = conn.execute(f"SELECT source, path FROM flows WHERE host = ? AND {cond} ORDER BY id DESC LIMIT ?",
                                     (body.host, *more, _SCAN_MAX_ROWS)).fetchall(), 0
    blocked = sum(r["source"] == "blocked" for r in rows)
    tools_ = [r["source"] for r in rows if r["source"] in _SCAN_SKIP_SOURCES and r["source"] != "blocked"]
    static = sum(r["source"] not in _SCAN_SKIP_SOURCES and db._ext(r["path"]) in db.STATIC_EXT for r in rows)
    names = ", ".join(sorted(set(tools_)))
    why = [(n, tr, en) for n, tr, en in (
        (blocked, "kapsam dışı olduğu için engellenmiş", "blocked as out of scope"),
        (len(tools_), f"araç trafiği ({names})", f"tool traffic ({names})"),
        (static, "statik dosya", "static file"),
        (missing, "Geçmiş'te yok", "not in History")) if n]
    if not why:
        why = [(0, "bu host ve yol için Geçmiş'te kayıt yok", "History has no request for this host and path")]
    return TwoLanguageError(
        400, "Taranacak istek bulunamadı: " + "; ".join(f"{n} {tr}" if n else tr for n, tr, _en in why),
        "No request found to scan: " + "; ".join(f"{n} {en}" if n else en for n, _tr, en in why))


def selection_cut(window: dict) -> tuple[dict, list[str]]:
    """What ``_scan_bases`` left out (its ``info``): the fields of the reply and the job, and the job's log lines."""
    cut: dict[str, Any] = {}
    log = []
    if window.get("rows_not_examined"):
        cut |= {"window_truncated": True, "rows_not_examined": window["rows_not_examined"]}
        log.append(f"{window['rows_not_examined']} older History rows of this host were not examined (row window): "
                   "narrow the path prefix")
    if window.get("flow_ids_not_read"):
        cut["flow_ids_not_read"] = window["flow_ids_not_read"]
        log.append(f"{window['flow_ids_not_read']} flow_ids were not read (at most {MAX_FLOW_IDS} per call): "
                   "split them over several calls")
    if window.get("merged_duplicates"):
        cut["merged_duplicates"] = window["merged_duplicates"]
        log.append(f"{window['merged_duplicates']} selected requests are not tested on their own: another selected "
                   "request has the same endpoint and parameter names")
    return cut, log


async def _run_scan(job: dict, bases: list) -> None:
    SCAN_PAYLOADS[job["id"]] = job["oast"]
    pace = {"next": 0.0}
    lock = asyncio.Lock()

    async def send(url, headers, body_bytes, cleanup=False):
        # cleanup: undoes a change this scan made on the server, so a cancel does not stop it
        def stopped() -> bool:
            return job["state"] != "running" and not cleanup

        not_sent = active.Resp(None, "", [], 0.0, active.CANCELLED)
        if stopped():
            return not_sent
        if job["delay_ms"]:
            async with lock:
                wait = pace["next"] - time.monotonic()
                if wait > 0 and not stopped():
                    await asyncio.sleep(wait)
                if stopped():              # cancelled while this request waited for its turn
                    return not_sent
                pace["next"] = time.monotonic() + job["delay_ms"] / 1000.0
        started = time.perf_counter()
        try:
            resp, req, _raw, _n = await session.send_async(
                client, tool="scanner", method=cur["method"], url=url, headers=headers,
                body=body_bytes or None, follow_redirects=False, verify_tls=job["verify_tls"],
                should_send=lambda: not stopped())
            job["requests"] += 1
            # leave the rate-limit wait and session macros out: time-based checks compare response times
            took = req.extensions.get("bw_elapsed", time.perf_counter() - started)
            if why := httpsend.part_only(resp):      # (not CANCELLED: that means "never sent", so nothing to undo)
                return active.Resp(None, "", [], took, why)
            text = resp.text
            if len(text) > active.MAX_TEXT and not cur.get("cut"):
                cur["cut"] = True
                active._not_fully_tested(job, active.Base(cur["method"], cur["url"], [], None),
                                         f"an answer has {len(text)} characters; only the first {active.MAX_TEXT} are looked at")
            return active.Resp(resp.status_code, text[:active.MAX_TEXT], list(resp.headers.multi_items()),
                               took, None, req, resp)
        except httpsend.SendCancelled:     # cancelled while it waited for its rate-limit slot
            return not_sent
        except config.OutOfScope as exc:
            job["blocked"] += 1
            if job["blocked"] <= 20:
                job["log"].append(str(exc))
            return active.Resp(None, "", [], 0.0, config.BLOCKED_REASON)
        except Exception as exc:  # noqa: BLE001
            job["requests"] += 1
            return active.Resp(None, "", [], time.perf_counter() - started, f"{type(exc).__name__}: {exc}")

    def report(itype, ip, payload, evidence, r, confidence="firm"):
        conn = db.connect()
        try:
            fid = cur["flow_id"]
            if r is not None and r.req is not None and r.raw is not None:
                fid = target._store(conn, "scanner", r.req, r.raw, time.time() - r.elapsed)
            sp = urlsplit(cur["url"])
            if len(payload) > 510:         # a long original value must not push the injected end and the proof out
                payload = f"{payload[:200]} ... {payload[-300:]}"
            issue = {"type": itype, "key": f"{itype}|{passive.key_host(cur['url'])}|{sp.path}|{ip.label}",
                     # bytes of the original value that are no UTF-8 are shown as \udcXX (SQLite stores no such text)
                     "evidence": f"payload: {payload}\n{evidence}"[:2000].encode("utf-8", "backslashreplace").decode(),
                     "detail": f"insertion point: {ip.label}", "path": sp.path or "/",
                     "confidence": confidence}
            passive.init(conn)
            passive.record(conn, issue, {"host": sp.hostname, "url": cur["url"], "id": fid}, origin="active")
        finally:
            conn.close()
        hit = {"type": itype, "url": cur["url"], "point": ip.label}
        if hit not in job["found"]:        # a candidate that the time-based check proved later is one finding
            job["found"].append(hit)

    def oast_new(note: str) -> Optional[str]:
        client_ = OAST_STATE["client"]
        if client_ is None or not OAST_STATE["polling"]:
            return None
        rec = _oast_url_record(client_, f"scan {job['id']}: {note} @ {cur['url']}")
        _oast_add_url(rec, scan=True)
        job["oast"].append({"rec": rec, "note": note, "url": cur["url"], "flow_id": cur["flow_id"]})
        return rec["url"].split("://", 1)[-1].strip("/")

    cur: dict = {}

    async def scope_hook(request: httpx.Request) -> None:
        # Fail-closed against the scope captured at start: the URL host and any
        # Host header (which could steer an in-scope address to another vhost).
        for h in [request.url.host] + [v for k, v in request.headers.multi_items() if k.lower() == "host"]:
            if not config.host_in_strict_scope(h, job["scope"]):
                raise config.OutOfScope(f"{config.BLOCKED_REASON}: {config.bare_host(h) or h}")

    try:
        async with session.own_cookies(httpx.AsyncClient(verify=job["verify_tls"], timeout=job["sleep_s"] + 20,
                                                         event_hooks={"request": [scope_hook]})) as client:
            for fid, base in bases:
                if job["state"] != "running":
                    break
                cur.update(flow_id=fid, url=base.url, method=base.method, cut=False)
                await active.scan_request(job, base, send, report, oast_new)
                if job["state"] == "running":      # not the one a cancel cut off
                    job["requests_done"] += 1
        # Late out-of-band hits: wait, then attribute interactions to their payloads.
        if job["oast"] and job["state"] == "running":
            job["current"] = "waiting for OAST interactions"
            deadline = time.time() + job["oast_wait"]
            while time.time() < deadline and job["state"] == "running":
                await asyncio.sleep(1.0)
            if job["state"] == "running":       # the poll interval may be longer than the wait
                await _oast_poll_now()
        for o in job["oast"]:
            if o["rec"]["hits"] > 0:
                label = o["note"].split(" ", 1)
                check, point = label[0], (label[1] if len(label) > 1 else "")
                itype = {"ssrf": "ssrf", "xxe": "xxe", "bxss": "xss-blind"}.get(check, "oob-interaction")
                evidence, confidence = _oast_scan_evidence(o["rec"])
                conn = db.connect()
                try:
                    sp = urlsplit(o["url"])
                    passive.init(conn)
                    passive.record(conn, {
                        "type": itype, "key": f"{itype}|{passive.key_host(o['url'])}|{sp.path}|{point}|{check}|oast",
                        "evidence": evidence,
                        "detail": f"check: {check}; insertion point: {point}", "path": sp.path or "/",
                        "confidence": confidence}, {"host": sp.hostname, "url": o["url"], "id": o["flow_id"]},
                        origin="active")
                finally:
                    conn.close()
                job["found"].append({"type": itype, "url": o["url"], "point": point})
    except Exception as exc:  # noqa: BLE001
        job["state"] = "error"
        job["log"].append(f"{type(exc).__name__}: {exc}")
    finally:
        job["current"] = ""
        if job["state"] == "running":
            job["state"] = "done"
        job["finished"] = time.time()


@router.post("/api/scan")
async def api_scan_start(body: ScanIn):
    bad = [c for c in body.checks if c not in active.CHECKS]
    bad += [k for k in body.insertion_points if k not in active.IP_KINDS]
    if bad:
        raise HTTPException(400, f"Bilinmeyen seçenek: {', '.join(bad)}")
    if not body.flow_ids and not body.host:
        raise HTTPException(400, "Taranacak istek seçilmedi")
    try:
        header_names = active.normalize_header_names(body.headers)
    except ValueError as exc:
        raise HTTPException(400, f"Geçersiz ya da yasak header adı: {exc}") from None
    cfg = config.load()
    if not config.scope_defined(cfg):
        raise HTTPException(400, "Aktif tarama kapsam ister: Scope sekmesinde kapsamı açıp en az bir host ekleyin.")
    scope = {"scope_enabled": True, "allowed_hosts": list(cfg["allowed_hosts"]),
             "excluded_hosts": list(cfg["excluded_hosts"])}   # snapshot for the run
    window: dict = {}
    conn = db.connect()
    try:
        # everything is selected first, so what max_requests cuts can be counted
        selected = _scan_bases(conn, body.model_copy(update={"max_requests": 1_000_000}), window)
        if not selected:
            raise nothing_to_scan(conn, body)
    finally:
        conn.close()
    bases = selected[:max(1, body.max_requests)]
    for _fid, b in bases:
        host = httpx.URL(b.url).host
        if not config.host_in_strict_scope(host, scope):
            raise HTTPException(403, f"Kapsam dışı host: {host}{config.out_of_scope_note(host)}")
    cut, cut_log = selection_cut(window)
    if len(selected) > len(bases):
        cut |= {"selected": len(selected), "not_tested": len(selected) - len(bases)}
        cut_log.append(f"{cut['not_tested']} of {len(selected)} selected requests are not scanned (max_requests)")
    job_id = uuid.uuid4().hex[:10]
    if len(SCAN_JOBS) > 20:
        for jid, _ in sorted(SCAN_JOBS.items(), key=lambda kv: kv[1]["created"])[:5]:
            if SCAN_JOBS[jid]["state"] != "running":
                SCAN_JOBS.pop(jid, None)
                SCAN_PAYLOADS.pop(jid, None)
    job = {"id": job_id, "created": time.time(), "finished": None, "state": "running",
           "checks": body.checks, "insertion_points": body.insertion_points, "points": body.points,
           "headers": header_names, "scope": scope, "blocked": 0, "timing_skipped": 0,
           # requests that got no answer / a 429 or 503, and base requests whose target stopped answering
           "no_answer": 0, "limited": 0, "not_fully_tested": 0,
           "concurrency": max(1, min(body.concurrency, 20)), "delay_ms": max(0, body.delay_ms),
           "time_checks": body.time_checks, "sleep_s": max(2, min(body.sleep_s, 20)),
           "oast_wait": max(0, min(body.oast_wait, 120)), "verify_tls": body.verify_tls,
           "requests_total": len(bases), "requests_done": 0, "points_total": 0, "points_done": 0,
           "requests": 0, "current": "", "found": [], "oast": [], **cut,
           "log": cut_log,
           "targets": [b.method + " " + b.url for _f, b in bases]}
    SCAN_JOBS[job_id] = job
    asyncio.create_task(_run_scan(job, bases))
    return {"job_id": job_id, "requests": len(bases), **cut,
            "oast": OAST_STATE["client"] is not None and OAST_STATE["polling"]}


def _scan_summary(job: dict, request: Request) -> dict:
    lang = 1 if req_lang(request) == "en" else 0
    return {k: v for k, v in job.items() if k != "oast"} | {
        "oast_payloads": len(job["oast"]), "log": job["log"][-30:],
        "found": [{"type": f["type"], "name": passive.CATALOG[f["type"]]["name"][lang], **f} for f in job["found"]]}


@router.get("/api/scan")
def api_scan_list(request: Request):
    return {"jobs": [_scan_summary(j, request) for j in sorted(SCAN_JOBS.values(), key=lambda j: -j["created"])]}


@router.get("/api/scan/{job_id}")
def api_scan_get(job_id: str, request: Request):
    job = SCAN_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    return _scan_summary(job, request)


@router.post("/api/scan/{job_id}/cancel")
def api_scan_cancel(job_id: str):
    job = SCAN_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    if job["state"] == "running":
        job["state"] = "cancelled"
    return {"state": job["state"]}
