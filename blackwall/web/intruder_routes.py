"""Intruder."""
from __future__ import annotations

import asyncio
import logging
import re
import time
import uuid
from typing import Any, Optional

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from blackwall import agentpolicy, config, db, hostguard, httpsend, netguard, payloads, project, rawrequest, session, tools
from blackwall.web.common import MAX_JOBS, MAX_REQUESTS, _agent_names_or_403, _ascope_hook, _require_scope

router = APIRouter()

MAX_CONCURRENCY = 100
MAX_STORED_BODY = 200_000  # stored response body (characters)


# ---------------------------------------------------------------------------
# Intruder
# ---------------------------------------------------------------------------
# Job state is kept in memory (no persistence needed).
INTRUDER_JOBS: dict[str, dict] = {}


class IntruderStart(BaseModel):
    request_text: str
    scheme: str = "https"
    host: str = ""                        # connection target (from source flow); else from Host header
    port: int = 0                         # 0 -> default per scheme
    attack: str = "sniper"               # sniper | battering | pitchfork | cluster
    payload_sets: list[list[str]] = Field(default_factory=list)
    # Optional generated payload sets (see blackwall/payloads.py); replace payload_sets.
    payload_specs: Optional[list[dict]] = None
    # Processing rules per plain payload set (index-aligned with payload_sets).
    processing: list[list[dict]] = Field(default_factory=list)
    grep_extract: list[str] = Field(default_factory=list)  # regexes; group 1 shown as a column
    delay_ms: int = 0                     # throttle: minimum gap between request starts
    jitter_ms: int = 0                    # + random 0..jitter
    concurrency: int = 10
    timeout: float = 15.0
    verify_tls: bool = False
    follow_redirects: bool = False
    http2: bool = False                   # negotiate HTTP/2 (ALPN h2) on https targets
    grep: list[str] = Field(default_factory=list)   # strings to search in the response body
    use_jar: Optional[bool] = None        # cookie jar for this attack; None = global setting
    save_history: bool = True             # write every request to History (source "intruder")
    # AGENT calls only: Host header / request line may name hosts outside the scope (hostguard; audited)
    allow_foreign_host: bool = False
    # refuse a request whose request line is an absolute URL of another host than ``host`` (the MCP server sets it: its
    # allow-list judged ``host``, and an absolute URL in the request line wins over it)
    stay_on_host: bool = False


INTRUDER_HISTORY_BATCH = 100   # flows per History write (one transaction)


def _intruder_flow(req: httpx.Request, resp: httpx.Response, started: float, duration_ms: float) -> dict:
    """History row (db.insert_flows kwargs) for one Intruder request, as really sent."""
    u = req.url
    body = resp.content
    if len(body) > MAX_STORED_BODY:
        body = body[:MAX_STORED_BODY]
    return dict(
        source="intruder", method=req.method, scheme=u.scheme, host=u.host,
        port=u.port or (443 if u.scheme == "https" else 80),
        path=httpsend.raw_target(str(u)).decode("ascii"), url=str(u), http_version=resp.http_version,
        req_headers=[(k.decode("latin-1"), v.decode("latin-1")) for k, v in req.headers.raw],
        req_body=req.content or None, status_code=resp.status_code, reason=resp.reason_phrase,
        resp_headers=list(resp.headers.multi_items()), resp_body=body, duration_ms=duration_ms,
        created_at=started)


def _intruder_flows(req: httpx.Request, resp: httpx.Response, started: float, duration_ms: float) -> list[dict]:
    """History rows of one Intruder request: one, or with followed redirects one per hop, each request with the
    response it really got."""
    if not resp.history:
        return [_intruder_flow(req, resp, started, duration_ms)]
    rows = []
    for r in [*resp.history, resp]:
        took = r.elapsed.total_seconds()
        rows.append(_intruder_flow(r.request, r, started, took * 1000.0))
        started += took
    return rows


def _not_as_written(concrete: str) -> list[str]:
    """Why the headers of this HTTP/1.1 request cannot go out as written (``rawrequest.raw_reasons``: two Host
    headers, Transfer-Encoding, a malformed header line). Repeater sends such a request byte for byte; here it would
    be changed silently, so the row fails with the reason instead. The request line is not judged: Intruder reads
    it more freely (a payload with spaces, no version, an absolute URL)."""
    head = concrete.replace("\r\n", "\n").lstrip("\n").partition("\n")[2]
    return rawrequest.raw_reasons("GET / HTTP/1.1\n" + head)


def _intruder_flush(rows: list[dict]) -> Optional[list[int]]:
    """Write one batch; returns the new flow ids in row order, or None when they cannot be told for sure."""
    conn = db.connect()
    try:
        n = db.insert_flows(conn, rows)
        # One transaction holds the write lock for the whole batch, so its AUTOINCREMENT ids are consecutive
        # and end at last_insert_rowid(); checked against the table before they are handed out.
        last = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        if not n or not last:
            return None
        first = last - n + 1
        got = conn.execute("SELECT count(*) FROM flows WHERE id BETWEEN ? AND ? AND source = 'intruder'",
                           (first, last)).fetchone()[0]
        return list(range(first, last + 1)) if got == n else None
    finally:
        conn.close()


def _prune_jobs() -> None:
    """Drop the oldest finished jobs over MAX_JOBS. A running job is never dropped: it must stay cancellable
    and counted against the concurrent-job limit."""
    if len(INTRUDER_JOBS) <= MAX_JOBS:
        return
    oldest = sorted(((k, v) for k, v in INTRUDER_JOBS.items() if v["state"] != "running"),
                    key=lambda kv: kv[1]["created"])
    for jid, _ in oldest[: len(INTRUDER_JOBS) - MAX_JOBS]:
        INTRUDER_JOBS.pop(jid, None)


async def _run_intruder(job_id: str) -> None:
    """Run the attack; whatever happens the job ends in a final state (a job left "running" is polled forever and
    counts against the job limit)."""
    job = INTRUDER_JOBS[job_id]
    try:
        await _attack(job_id)
    except Exception as exc:  # noqa: BLE001
        logging.getLogger("blackwall.intruder").exception("intruder %s failed", job_id)
        job["stopped"] = f"the attack failed: {type(exc).__name__}: {exc}"
    if job["state"] != "cancelled":
        job["state"] = "done"


async def _attack(job_id: str) -> None:
    import random

    job = INTRUDER_JOBS[job_id]
    sem = asyncio.Semaphore(job["concurrency"])
    segments = job["segments"]
    cases: list[list[str]] = job["cases"]
    pace_lock = asyncio.Lock()
    pace = {"next": 0.0}

    async def throttle() -> None:
        """Space request starts by delay_ms (+ jitter), whatever the concurrency."""
        if not job["delay_ms"] and not job["jitter_ms"]:
            return
        async with pace_lock:
            now = time.monotonic()
            if pace["next"] > now:
                await asyncio.sleep(pace["next"] - now)
            gap = job["delay_ms"] + (random.randint(0, job["jitter_ms"]) if job["jitter_ms"] else 0)
            pace["next"] = time.monotonic() + gap / 1000.0

    history: list[tuple[dict, dict]] = []     # (result row, History flow)
    generation = project.generation()

    async def flush_history() -> None:
        # swap first: other tasks keep appending while the (threaded) write runs
        batch, history[:] = list(history), []
        if batch and project.generation() == generation:      # never into the History of another project
            try:
                ids = await asyncio.to_thread(_intruder_flush, [flow for _, flow in batch])
                for (res, _), fid in zip(batch, ids or ()):
                    res["flow_id"] = fid
            except Exception as exc:  # noqa: BLE001 — History is a convenience; the attack results stand
                job["history_lost"] = job.get("history_lost", 0) + len(batch)
                logging.getLogger("blackwall.intruder").warning(
                    "intruder %s: %d History rows lost: %s: %s", job_id, len(batch), type(exc).__name__, exc)

    async with httpx.AsyncClient(
        verify=job["verify_tls"],
        follow_redirects=job["follow_redirects"],
        max_redirects=job["max_redirects"],
        timeout=job["timeout"],
        http2=job["http2"],
        event_hooks={"request": [_ascope_hook]},
    ) as client:

        async def one(index: int, values: list[str]) -> None:
            async with sem:
                if job["state"] == "cancelled":
                    return
                concrete = tools.build_request(segments, values)
                grep_terms = job["grep_terms"]
                result: dict[str, Any] = {
                    "index": index,
                    "payloads": values,
                    "status": None,
                    "length": None,
                    "duration_ms": None,
                    "error": None,
                    "grep": [False] * len(grep_terms),
                    "extract": [None] * len(job["extract"]),
                }
                await throttle()
                if job["state"] == "cancelled":
                    return
                started = time.perf_counter()
                sent_raw = concrete  # if parsing fails, at least keep the raw text
                hostguard.clear_last()
                sent = True
                try:
                    # Target is resolved from the source flow (scheme+host+port), NOT the
                    # Host: line; path comes from the request line. Then the same send path as Repeater.
                    method, path, headers, body = tools.parse_request(concrete)
                    if job["agent"] and not job["allow_unsafe"]:
                        # What the agent policy judged and what goes on the wire must not drift (a recursive
                        # grep's later payloads come from the response): no state-changing method unless the
                        # call was granted the category.
                        if agentpolicy.method_is_unsafe(method):
                            raise PermissionError(
                                f"agent policy: {method[:40]!r} is a state-changing method and this call was "
                                f"not approved for one; request not sent")
                        if job["recursive"] and any("\r" in v or "\n" in v for v in values):
                            raise PermissionError("agent policy: a recursive grep payload contains a line break; "
                                                  "request not sent")
                    body = httpsend.expand_bytes(httpsend.fix_multipart_crlf(headers, body))
                    if job["http2"]:
                        headers, _ = httpsend.strip_h2_headers(headers)
                    else:
                        why = _not_as_written(concrete)
                        if why:
                            raise ValueError("Intruder cannot send this request as written (" + "; ".join(why)
                                             + "); request not sent. Repeater can send it byte for byte")
                    url = _intruder_url(job["scheme"], job["host"], job["port"], headers, path)
                    if job["stay_on_host"] and not _same_host(url, job["host"]):
                        raise PermissionError(OTHER_HOST_WHY)
                    resp, _req, sent_raw, notes = await session.send_async(
                        client, tool="intruder", method=method, url=url, headers=headers,
                        body=body, follow_redirects=job["follow_redirects"],
                        verify_tls=job["verify_tls"], jar=job["use_jar"],
                        should_send=lambda: job["state"] != "cancelled",
                    )
                    if notes:
                        result["session"] = notes
                    dur = (time.perf_counter() - started - _req.extensions.get("bw_rate_wait", 0.0)) * 1000.0
                    text = resp.text
                    # grep-match: search each string in the response BODY (before truncation)
                    if grep_terms:
                        result["grep"] = [(t in text) for t in grep_terms]
                    if job["extract"] or job["recursive"]:
                        full = session.response_text(resp)
                        # off the event loop: a slow pattern is cut by payloads' time limit, not by freezing the engine
                        got = await asyncio.to_thread(lambda: [payloads.extract_ex(rx, full) for rx in job["extract"]])
                        result["extract"] = [v for v, _ in got]
                        if any(t for _, t in got):
                            result["regex_timeout"] = True
                        if job["recursive"]:
                            job["last_extract"], rx_to = await asyncio.to_thread(
                                payloads.extract_ex, job["recursive"]["regex"], full)
                            if rx_to:
                                result["regex_timeout"] = True
                                job["last_extract_timeout"] = True
                    truncated = len(text) > MAX_STORED_BODY
                    if truncated:
                        text = text[:MAX_STORED_BODY]
                    result.update(
                        status=resp.status_code,
                        length=len(resp.content),
                        duration_ms=dur,
                    )
                    hv = hostguard.last()       # this request's addressed names (a payload may sit in the Host header)
                    if hv is not None and not hv.refused:
                        result.update(hv.info())
                    status_line = (
                        f"{resp.http_version} {resp.status_code} {resp.reason_phrase}"
                    )
                    hdrs = "\n".join(f"{k}: {v}" for k, v in resp.headers.multi_items())
                    job["responses"][index] = (
                        status_line + "\n" + hdrs + "\n\n" + text
                        + ("\n\n[... truncated ...]" if truncated else "")
                    )
                    job["requests"][index] = sent_raw
                    if job["save_history"]:
                        # the result row links to the request that carried the payload, not to a later hop
                        flows = _intruder_flows(_req, resp, time.time() - dur / 1000.0, dur)
                        history.extend(zip([result] + [{} for _ in flows[1:]], flows))
                        if len(history) >= INTRUDER_HISTORY_BATCH:
                            await flush_history()
                except httpsend.SendCancelled:      # cancelled while it waited for its rate-limit slot
                    sent = False
                except asyncio.CancelledError:      # the project is being changed (project_routes): no row for it
                    sent = False
                    raise
                except Exception as exc:
                    result["error"] = f"{type(exc).__name__}: {exc}"
                    result["duration_ms"] = (time.perf_counter() - started) * 1000.0
                    job["responses"][index] = f"ERROR: {result['error']}"
                    job["requests"][index] = sent_raw
                finally:
                    if sent:
                        job["results"].append(result)
                        job["done"] += 1

        try:
            if job["recursive"]:
                # Recursive grep: each payload is extracted from the previous response.
                value = job["recursive"].get("initial") or ""
                for i in range(job["total"]):
                    if job["state"] == "cancelled":
                        break
                    job["last_extract"] = None
                    job["last_extract_timeout"] = False
                    try:
                        vals = [payloads.process_one(value, job["recursive"].get("processing") or []) or ""]
                    except Exception as exc:  # noqa: BLE001 - e.g. hex-decode of a value that is not hex
                        job["stopped"] = (f"payload processing failed for request {i} (value {value[:80]!r}): "
                                          f"{type(exc).__name__}: {exc}")
                        job["total"] = i
                        break
                    await one(i, vals)
                    if job["last_extract"] is None:
                        job["stopped"] = (f"the recursive grep regex timed out after request {i} (not a no-match; "
                                          "simplify the pattern)" if job.get("last_extract_timeout")
                                          else f"no match for the recursive grep regex after request {i}")
                        job["total"] = i + 1
                        break
                    value = job["last_extract"]
            else:
                await asyncio.gather(*(one(i, v) for i, v in enumerate(cases)))
        finally:
            await flush_history()      # also on cancel: the rest of the batch is not lost


def _intruder_template_names(cfg: "IntruderStart", segments, defaults) -> None:
    """Agent: HTTP 403 before the job starts when the template's FIXED Host header / request line is refused
    (hostguard). A part that holds a payload position is judged per request on the wire instead."""
    head = cfg.request_text.replace("\r\n", "\n").lstrip("\n").split("\n\n", 1)[0].split("\n")
    line_marked = "\u00a7" in head[0] if head else True
    host_marked = any("\u00a7" in ln for ln in head[1:] if ln.partition(":")[0].strip().lower() == "host")
    try:
        method, path, headers, _body = tools.parse_request(tools.build_request(segments, defaults))
        url = _intruder_url(cfg.scheme, cfg.host, cfg.port, headers, path)
    except (ValueError, httpx.InvalidURL):
        return            # the job reports it per request
    names = [(k, v) for k, v in hostguard.header_names(method, path, headers)
             if not (k == "request line" and line_marked) and not (k == "Host header" and host_marked)]
    _agent_names_or_403(names, httpx.URL(url).host or "")


def _intruder_url(scheme: str, host: str, port: int, headers: list, path: str) -> str:
    """Where one Intruder request goes: the source flow's scheme/host/port (else the Host header), the request
    line's path (an absolute URL in it wins). The one rule for the engine and for the agent policy."""
    return tools.resolve_url(scheme, host or tools.host_header(headers), port, path)


OTHER_HOST_WHY = "the request line names another host than the target; request not sent"


def _same_host(url: str, host: str) -> bool:
    """Does ``url`` go to ``host`` (one spelling for both; a name that is none matches nothing)?"""
    want = config.bare_host(tools.clean_host(host)[0])
    return bool(want) and config.bare_host(httpx.URL(url).host or "") == want


def _intruder_cases(cfg: "IntruderStart") -> tuple[list[str], list[str], Optional[dict], list[list[str]]]:
    """(segments, defaults, recursive spec, cases): the attack's concrete payload combinations. Shared
    with the agent policy, which charges and describes exactly this list. Raises ValueError / re.error."""
    segments, defaults = tools.parse_positions(cfg.request_text)
    recursive = None
    for rx in cfg.grep_extract:
        re.compile(rx)
    sets = cfg.payload_sets
    if cfg.payload_specs is not None:
        rec = [s for s in cfg.payload_specs if s.get("type") == "recursive"]
        if rec:
            if cfg.attack != "sniper" or len(defaults) != 1 or len(cfg.payload_specs) != 1:
                raise ValueError("recursive grep needs a sniper attack with exactly one position")
            recursive = dict(rec[0])
            if not recursive.get("regex"):
                raise ValueError("recursive grep needs a regex")
            re.compile(recursive["regex"])
            recursive["processing"] = payloads.validate_rules(recursive.get("processing"))
            sets = [[""] * min(payloads.count(recursive), MAX_REQUESTS)]
        else:
            sets = []
            for spec in cfg.payload_specs:
                spec = dict(spec)
                spec["processing"] = payloads.validate_rules(spec.get("processing"))
                sets.append(payloads.generate(spec, MAX_REQUESTS))
    elif cfg.processing:
        sets = [payloads.process(lst, payloads.validate_rules(cfg.processing[i]))
                if i < len(cfg.processing) else lst for i, lst in enumerate(sets)]
    cases = tools.build_cases(cfg.attack, defaults, sets, MAX_REQUESTS)
    return segments, defaults, recursive, cases


@router.post("/api/intruder/start")
async def api_intruder_start(cfg: IntruderStart):
    try:
        segments, defaults, recursive, cases = _intruder_cases(cfg)
    except (ValueError, re.error, TypeError, AttributeError) as exc:
        raise HTTPException(400, str(exc))

    if not cases:
        raise HTTPException(400, "Üretilecek istek yok (payload listeleri boş olabilir)")
    if len(cases) > MAX_REQUESTS:
        raise HTTPException(
            400,
            f"Toplam istek sayısı {len(cases)}, üst sınır {MAX_REQUESTS}. "
            "Payload listelerini küçültün.",
        )

    if cfg.host:
        _require_scope(cfg.host)
    is_agent = bool(netguard.agent_ctx.get())
    if is_agent:
        # the job (a task created below) inherits the permission; every request is judged on the wire (a payload
        # may sit in the Host header); a template whose Host lines hold no payload position is judged here first
        hostguard.permit(cfg.allow_foreign_host)
        _intruder_template_names(cfg, segments, defaults)
    allow_unsafe = True
    if is_agent:       # the policy's own plan: unsafe facts there mean the unsafe_method category was decided
        try:
            allow_unsafe = any(f["unsafe"] for f in agentpolicy._plan_intruder(cfg)[1])
        except agentpolicy.BadArgs as exc:
            raise HTTPException(400, str(exc))
    concurrency = 1 if recursive else max(1, min(cfg.concurrency, MAX_CONCURRENCY))
    job_id = uuid.uuid4().hex[:12]
    INTRUDER_JOBS[job_id] = {
        "created": time.time(),
        "state": "running",
        "attack": cfg.attack,
        "scheme": cfg.scheme,
        "host": cfg.host.strip(),
        "port": cfg.port,
        "grep_terms": [t for t in (s.strip() for s in cfg.grep) if t],
        "extract": [rx for rx in cfg.grep_extract if rx],
        "recursive": recursive,
        "agent": is_agent,
        "stay_on_host": cfg.stay_on_host,
        "allow_unsafe": allow_unsafe,
        "last_extract": None,
        "stopped": None,
        "delay_ms": max(0, min(cfg.delay_ms, 600_000)),
        "jitter_ms": max(0, min(cfg.jitter_ms, 600_000)),
        "segments": segments,
        "cases": cases,
        "concurrency": concurrency,
        "timeout": cfg.timeout,
        "verify_tls": cfg.verify_tls,
        "follow_redirects": cfg.follow_redirects,
        "max_redirects": netguard.max_redirects(),
        "http2": cfg.http2,
        "use_jar": cfg.use_jar,
        "save_history": True if netguard.agent_ctx.get() else cfg.save_history,   # an agent cannot hide its traffic
        "total": len(cases),
        "done": 0,
        "results": [],
        "responses": {},
        "requests": {},
    }
    _prune_jobs()
    asyncio.create_task(_run_intruder(job_id))
    return {"job_id": job_id, "total": len(cases), "concurrency": concurrency}


@router.get("/api/intruder/status/{job_id}")
def api_intruder_status(job_id: str):
    job = INTRUDER_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    return {
        "state": job["state"],
        "total": job["total"],
        "done": job["done"],
        "attack": job["attack"],
        "grep_terms": job["grep_terms"],
        "extract": job["extract"],
        "stopped": job["stopped"],
        "results": job["results"],
    }


@router.post("/api/intruder/cancel/{job_id}")
def api_intruder_cancel(job_id: str):
    job = INTRUDER_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    if job["state"] == "running":
        job["state"] = "cancelled"
    return {"ok": True, "state": job["state"]}


@router.get("/api/intruder/result/{job_id}/{index}")
def api_intruder_result(job_id: str, index: int):
    job = INTRUDER_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    response = job["responses"].get(index, "(no response)")
    masked: list[str] = []
    if netguard.agent_ctx.get():     # password query values in the response's Location / Refresh / ... headers
        response, masked = agentpolicy.mask_raw_head_urls(response)
    return {
        "request": job["requests"].get(index, ""),
        "response": response,
        **({"masked_fields": masked} if masked else {}),
    }
