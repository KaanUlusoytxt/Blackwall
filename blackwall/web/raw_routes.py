"""Raw TCP/TLS sender and the race-condition attack."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import string
import time
import uuid
from typing import Callable, Optional
from urllib.parse import quote

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from blackwall import (
    agentpolicy, config, db, hostguard, httpsend, netguard, payloads as payloads_mod, project, ratelimit, raw, rawrequest,
    regexcost, session, tools,
)
from blackwall.web.common import MAX_JOBS, _agent_names_or_403, _ascope_hook, _require_scope, bad_regex
from blackwall.web.intruder_routes import MAX_STORED_BODY, _body_positions, _concrete
from blackwall.web.repeater_routes import _BLANK, _recorded

router = APIRouter()


# ---------------------------------------------------------------------------
# Raw — raw TCP/TLS request sender (smuggling)
# ---------------------------------------------------------------------------
class RawSendRequest(BaseModel):
    host: str
    port: int = 80
    tls: bool = False
    http_version: str = "1.1"        # 1.1 (raw socket) | 2 (h2)
    h2_malformed: bool = False       # h2: outbound validation/normalization off (smuggling)
    smuggle: bool = False            # h2 smuggle + follow-up request mode
    rounds: int = 1                  # smuggle modunda otomatik tekrar
    mode: str = "crlf"               # crlf | lf | escape (HTTP/2: the body only)
    request1: str = ""
    request2: Optional[str] = None   # second request on the same socket/connection
    timeout: float = 10.0
    read_idle: float = 1.0
    delay_ms: int = 0
    sni: Optional[str] = None
    # HTTP/1.1: pause request 1 for pause_ms after pause_marker (escape syntax,
    # e.g. "\\r\\n\\r\\n"; empty = end of the header block) — pause-based desync.
    pause_ms: int = 0
    pause_marker: str = ""
    # HTTP/1.1: send request 2 only after reading response 1 (same connection).
    sequential: bool = False
    # HTTP/1.1 repeat (repeat > 1 starts a background job; see /api/raw/jobs/{id}).
    repeat: int = 1                  # 1..RAW_MAX_REPEAT; every round opens a new connection
    repeat_delay_ms: int = 0         # pause between rounds
    stop_regex: str = ""             # searched in the raw response (headers + body, latin-1)
    stop_on: str = "last"            # response1 | response2 | any | last (default: last response)
    stop_ignore_case: bool = False
    stop_negate: bool = False        # stop when the regex does NOT match
    after_match_wait_ms: int = 0     # send nothing for this long after a match
    continue_after_match: bool = False
    max_seconds: float = 0           # total time limit (0 = none)
    check_url: str = ""              # GET this after a match (+ wait); check_regex decides "solved"
    check_regex: str = ""
    # AGENT calls only (ignored for a person): the exact bytes of each write to the one connection, in place of
    # request1 / request2; and hostguard's permission, as in Repeater
    payloads_base64: list[str] = Field(default_factory=list)
    allow_foreign_host: bool = False


RAW_MAX_REPEAT = 500
RAW_MAX_MATCHES = 20                 # matched rounds whose full responses are kept
RAW_MAX_SEARCH = 8_000_000           # bytes of one response the stop / check regex is run against
RAW_JOBS: dict[str, dict] = {}


def _raw_prune_jobs() -> None:
    if len(RAW_JOBS) <= MAX_JOBS:
        return
    oldest = sorted(((k, v) for k, v in RAW_JOBS.items() if v["state"] != "running"),
                    key=lambda kv: kv[1]["created"])
    for jid, _ in oldest[: len(RAW_JOBS) - MAX_JOBS]:
        RAW_JOBS.pop(jid, None)


def _raw_response_info(resp: bytes) -> dict:
    head = resp.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    lines = head.split("\r\n")
    ctype = ""
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        if k.strip().lower() == "content-type":
            ctype = v.strip()
            break
    return {"status_line": lines[0][:200], "size": len(resp), "content_type": ctype[:200]}


def _regex_span(rx: str, text: str) -> tuple[Optional[tuple[int, int]], Optional[str]]:
    """(place of the first match or None, why the answer is not certain or None). In the time-limited worker
    (``payloads.regex_span``): a slow pattern would freeze the engine. Blocks: not on the event loop."""
    span, slow = payloads_mod.regex_span(rx, text, RAW_MAX_SEARCH)
    if slow:
        return None, "the regex hit the time limit (not a no-match; simplify the pattern)"
    if span is None and len(text) > RAW_MAX_SEARCH:
        return None, f"no match in the first {RAW_MAX_SEARCH} bytes; the rest was not searched"
    return span, None


def _match_window(resp: bytes, rx: str) -> int:
    """Where the kept part (``raw.RACE_BODY_CAP`` bytes) of a matched round's response starts: 0, or shortly before
    the match when that lies further on."""
    if len(resp) <= raw.RACE_BODY_CAP:
        return 0
    span, _ = _regex_span(rx, resp.decode("latin-1"))
    return 0 if span is None or span[1] <= raw.RACE_BODY_CAP else max(0, span[0] - 1024)


async def _raw_sleep(job: dict, seconds: float) -> None:
    """Cancel-aware sleep."""
    end = time.monotonic() + seconds
    while job["state"] == "running":
        left = end - time.monotonic()
        if left <= 0:
            return
        await asyncio.sleep(min(left, 0.2))


async def _raw_check(job: dict) -> None:
    """GET check_url through the shared send path (scope hook, rate limit, plugins)."""
    async with httpx.AsyncClient(
        verify=bool(config.load().get("verify_tls", False)), follow_redirects=True,
        timeout=job["params"]["timeout"], event_hooks={"request": [_ascope_hook]},
    ) as client:
        resp, _req, _raw, _n = await session.send_async(
            client, tool="raw", method="GET", url=job["check_url"], headers=[], body=None,
            follow_redirects=True, verify_tls=False, jar=False, should_send=lambda: job["state"] == "running")
    text = session.response_text(resp)
    job["check_status"] = resp.status_code
    span, why = await asyncio.to_thread(_regex_span, job["check_rx"], text)
    job["check_matched"], job["check_error"] = None if why else span is not None, why and f"check regex: {why}"


async def _run_raw_repeat(job_id: str) -> None:
    job = RAW_JOBS[job_id]
    prm = job["params"]
    started = time.monotonic()
    rx = job["stop_rx"]
    try:
        for rnd in range(1, job["repeat"] + 1):
            if job["state"] != "running":
                break
            if job["max_seconds"] and time.monotonic() - started >= job["max_seconds"]:
                job["stopped"] = "max_seconds"
                break
            job["round"] = rnd
            result = await asyncio.to_thread(raw.send_raw, **prm, stopped=lambda: job["state"] != "running")
            entries = result.get("requests", [])
            resps = [base64.b64decode(e.get("response_base64") or "") for e in entries]
            info = [_raw_response_info(r) | {"index": i + 1, "duration_ms": round(e.get("duration_ms", 0))}
                    for i, (r, e) in enumerate(zip(resps, entries))]
            row = {"round": rnd, "error": result.get("error"), "responses": info, "matched": False}
            for e, i in zip(entries, info):
                if e.get("send_error") or e.get("recv_error"):
                    i["error"] = e.get("send_error") or e.get("recv_error")
                    row["error"] = row["error"] or i["error"]
            trigger = False
            if rx is not None:
                on = job["stop_on"]
                if on == "response1":
                    pool = resps[:1]
                elif on == "response2":
                    pool = resps[1:2]
                elif on == "any":
                    pool = resps
                else:
                    pool = resps[-1:]
                # no response to test (timeout, reset, no second answer): a negated pattern must not "match" on nothing
                pool = [r for r in pool if r]
                looked = await asyncio.to_thread(lambda: [_regex_span(rx, r.decode("latin-1")) for r in pool])
                found = [span is not None for span, _ in looked]
                unsure = next((why for _, why in looked if why), None)
                trigger = bool(pool) and ((not any(found) and not unsure) if job["stop_negate"] else any(found))
                if unsure and not any(found):
                    row["stop_note"] = f"stop regex: {unsure}"
                    job["stop_unsure"] += 1
            row["matched"] = trigger
            job["rows"].append(row)
            job["last_responses"] = info
            if trigger:
                job["matches"] += 1
                if len(job["match_results"]) < RAW_MAX_MATCHES:
                    starts = await asyncio.to_thread(lambda: [_match_window(r, rx) for r in resps])
                    kept = [r[s:s + raw.RACE_BODY_CAP] for r, s in zip(resps, starts)]
                    job["match_results"].append({
                        "round": rnd, "responses": info,
                        "responses_base64": [base64.b64encode(k).decode("ascii") for k in kept],
                        # which bytes of a longer response these are ([first, last + 1, all]; None: all of them)
                        "responses_part": [None if len(k) == len(r) else [s, s + len(k), len(r)]
                                           for r, s, k in zip(resps, starts, kept)]})
                if job["after_match_wait_ms"]:
                    job["waiting"] = True
                    await _raw_sleep(job, job["after_match_wait_ms"] / 1000.0)
                    job["waiting"] = False
                    if job["state"] != "running":
                        break
                if job["check_url"]:
                    try:
                        await _raw_check(job)
                    except httpsend.SendCancelled:
                        break
                    except Exception as exc:  # noqa: BLE001 — surfaced in the job, loop decides below
                        job["check_error"] = f"{type(exc).__name__}: {exc}"
                    if job.get("check_matched"):
                        job["solved"] = True
                        job["stopped"] = "solved"
                        break
                if not job["continue_after_match"]:
                    job["stopped"] = "matched"
                    break
            if rnd < job["repeat"] and job["repeat_delay_ms"]:
                await _raw_sleep(job, job["repeat_delay_ms"] / 1000.0)
        else:
            job["stopped"] = job["stopped"] or "repeat_exhausted"
        if job["stopped"] is None and job["state"] == "running":
            job["stopped"] = "repeat_exhausted"
    except Exception as exc:  # noqa: BLE001
        job["error"] = f"{type(exc).__name__}: {exc}"
        job["stopped"] = "error"
    finally:
        job["elapsed"] = time.monotonic() - started
        if job["state"] == "running":
            job["state"] = "error" if job["error"] else "done"
        elif job["state"] == "cancelled":
            job["stopped"] = "cancelled"


def _raw_job_view(job: dict, full: bool = False) -> dict:
    out = {k: job[k] for k in (
        "job_id", "state", "stopped", "repeat", "round", "matches", "solved", "error", "waiting",
        "check_url", "check_matched", "check_status", "check_error", "stop_unsure")}
    out["elapsed"] = job["elapsed"] if job["elapsed"] is not None else time.monotonic() - job["t0"]
    out["last_responses"] = job["last_responses"]
    out["rows"] = job["rows"] if full else job["rows"][-10:]
    out["match_results"] = job["match_results"]
    return out


@router.get("/api/raw/jobs/{job_id}")
def api_raw_job(job_id: str, full: bool = False):
    job = RAW_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    return _raw_job_view(job, full=full)


@router.post("/api/raw/jobs/{job_id}/cancel")
def api_raw_job_cancel(job_id: str):
    job = RAW_JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "İş bulunamadı")
    if job["state"] == "running":
        job["stopped"] = "cancelled"
        job["state"] = "cancelled"
    return {"ok": True, "state": job["state"]}


@router.post("/api/raw/send")
async def api_raw_send(reqdata: RawSendRequest):
    if netguard.agent_ctx.get():
        with project.bound():
            return await _agent_raw(reqdata)
    host = raw._unbracket(reqdata.host.strip())     # scope entries and sockets take an IPv6 literal without brackets
    if not host:
        raise HTTPException(400, "host gerekli")
    if not (1 <= reqdata.port <= 65535):
        raise HTTPException(400, "port 1-65535 arası olmalı")
    _require_scope(host)
    sni = reqdata.sni.strip() if reqdata.sni else None
    # Add the configured global (researcher) headers to the raw request text too. (An HTTP/2 request's head is
    # always read line by line; its mode concerns the body.)
    head_mode = "crlf" if reqdata.smuggle or reqdata.http_version == "2" else reqdata.mode
    reqdata.request1 = config.inject_into_raw_text(reqdata.request1, mode=head_mode)
    if reqdata.request2:
        reqdata.request2 = config.inject_into_raw_text(reqdata.request2, mode=head_mode)

    def _h2_req(text: str) -> dict:
        # Pseudo-header lines (":path: ...") override the request line (HTTP/2 only).
        text, pseudo = raw.split_pseudo(text)
        head, _, body_text = text.partition("\n\n")
        try:
            method, path, headers, _none = tools.parse_request(head)
            # the body bytes as on HTTP/1.1: a CR in it is what an H2.TE / H2.CL payload is made of
            body = raw.encode_payload(body_text, reqdata.mode)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        authority = tools.host_header(headers) or _authority(host, reqdata.port)
        return {"method": method, "path": path, "headers": headers,
                "body": body, "authority": authority, "pseudo": pseudo}

    if reqdata.smuggle:
        # h2 smuggle (Request 1, malformed) + follow-up (Request 2, normal).
        if not (reqdata.request2 and reqdata.request2.strip()):
            raise HTTPException(400, "smuggle modu için İstek 2 (takip) gerekli")
        result = await asyncio.to_thread(
            raw.h2_smuggle_followup,
            host=host, port=reqdata.port,
            smuggle=_h2_req(reqdata.request1),
            followup=_h2_req(reqdata.request2),
            rounds=reqdata.rounds, delay_ms=reqdata.delay_ms,
            timeout=reqdata.timeout, read_idle=reqdata.read_idle, sni=sni,
        )
        return result

    if reqdata.http_version == "2":
        # HTTP/2: the raw request text is parsed and turned into a valid h2 request.
        req_texts = [reqdata.request1]
        if reqdata.request2 and reqdata.request2.strip():
            req_texts.append(reqdata.request2)
        requests = [_h2_req(text) for text in req_texts]
        result = await asyncio.to_thread(
            raw.h2_send, host=host, port=reqdata.port, requests=requests,
            timeout=reqdata.timeout, read_idle=reqdata.read_idle, sni=sni,
            malformed=reqdata.h2_malformed,
        )
        return result

    # HTTP/1.1 raw socket (existing behavior + two-request pipeline).
    if reqdata.mode not in ("crlf", "lf", "escape"):
        raise HTTPException(400, "mode crlf | lf | escape olmalı")
    try:
        payloads = [raw.encode_payload(reqdata.request1, reqdata.mode)]
        if reqdata.request2 and reqdata.request2.strip():
            payloads.append(raw.encode_payload(reqdata.request2, reqdata.mode))
    except ValueError as exc:
        raise HTTPException(400, str(exc))

    send_args = dict(
        host=host,
        port=reqdata.port,
        use_tls=reqdata.tls,
        payloads=payloads,
        timeout=reqdata.timeout,
        read_idle=reqdata.read_idle,
        delay_ms=reqdata.delay_ms,
        sni=sni,
        pause_after=raw._decode_escapes(reqdata.pause_marker) if reqdata.pause_marker else None,
        pause_ms=max(0, min(reqdata.pause_ms, 600_000)),
        sequential=reqdata.sequential,
    )
    if reqdata.repeat <= 1:
        return await asyncio.to_thread(raw.send_raw, **send_args)

    # repeat > 1: background job (raw bytes are encoded once, so injected headers stay the same).
    if reqdata.repeat > RAW_MAX_REPEAT:
        raise HTTPException(400, f"repeat en çok {RAW_MAX_REPEAT} olabilir")
    if reqdata.stop_on not in ("response1", "response2", "any", "last"):
        raise HTTPException(400, "stop_on response1 | response2 | any | last olmalı")
    flags = re.IGNORECASE if reqdata.stop_ignore_case else 0
    try:
        regexcost.compile(reqdata.stop_regex, flags)
        regexcost.compile(reqdata.check_regex, re.IGNORECASE)
    except re.error as exc:
        raise bad_regex(exc, "geçersiz regex", "invalid regex")
    stop_rx = ("(?i)" if flags else "") + reqdata.stop_regex if reqdata.stop_regex else None
    check_rx = "(?i)" + reqdata.check_regex if reqdata.check_regex else None
    check_url = reqdata.check_url.strip()
    if check_url:
        cu = httpx.URL(check_url) if check_url.startswith(("http://", "https://")) else None
        if cu is None or not cu.host:
            raise HTTPException(400, "check_url http(s) olmalı")
        _require_scope(cu.host)
        if check_rx is None:
            raise HTTPException(400, "check_url için check_regex gerekli")
    job_id = uuid.uuid4().hex[:12]
    RAW_JOBS[job_id] = {
        "job_id": job_id, "created": time.time(), "t0": time.monotonic(), "elapsed": None,
        "state": "running", "stopped": None, "error": None, "waiting": False,
        "repeat": reqdata.repeat, "round": 0, "matches": 0, "solved": False,
        "repeat_delay_ms": max(0, min(reqdata.repeat_delay_ms, 600_000)),
        "stop_rx": stop_rx, "stop_on": reqdata.stop_on, "stop_negate": reqdata.stop_negate,
        "after_match_wait_ms": max(0, min(reqdata.after_match_wait_ms, 600_000)),
        "continue_after_match": reqdata.continue_after_match,
        "max_seconds": max(0.0, reqdata.max_seconds),
        "check_url": check_url, "check_rx": check_rx,
        "check_matched": None, "check_status": None, "check_error": None, "stop_unsure": 0,
        "params": send_args, "rows": [], "last_responses": [], "match_results": [],
    }
    _raw_prune_jobs()
    asyncio.create_task(_run_raw_repeat(job_id))
    return {"job_id": job_id, "state": "running", "repeat": reqdata.repeat}


# -- an agent's raw send: the same socket, but one connection, exact bytes, its own rules and a place in History ----
_AGENT_RAW_FIELDS = frozenset({"host", "port", "tls", "sni", "payloads_base64", "timeout", "read_idle", "delay_ms", "sequential",
                               "allow_foreign_host"})
RAW_NOTE = "raw bytes: the request body holds all of them, request line and headers included"


def not_for_agents(m: RawSendRequest) -> list[str]:
    """The options this call sets that only a person has."""
    return [k for k, f in RawSendRequest.model_fields.items() if k not in _AGENT_RAW_FIELDS and getattr(m, k) != f.default]


def raw_target(m: RawSendRequest) -> tuple[str, str, int]:
    """(scheme, host, port) a raw send connects to; the agent policy shows and judges the same. Raises ValueError."""
    host = raw._unbracket(m.host.strip())
    if not host:
        raise ValueError("host is required")
    if not 1 <= m.port <= 65535:
        raise ValueError(f"port {m.port} is not 1-65535")
    return "https" if m.tls else "http", host, m.port


def agent_payloads(m: RawSendRequest) -> tuple[list[bytes], str]:
    """(the bytes of each write, a note or ""): as given, only the global (researcher) headers go into the head of the
    first request, where that is certain to change nothing else. Raises ValueError."""
    try:
        payloads = [tools.decode_base64(p) for p in m.payloads_base64]
    except ValueError as exc:
        raise ValueError(f"payloads_base64 is not valid base64: {exc}")
    if not payloads or not all(payloads):
        raise ValueError("payloads_base64 needs at least one write, and no empty one")
    cfg = config.load()
    added = [{"name": k, "value": db.wire_bytes(v).decode("latin-1"), "enabled": True} for k, v in config.active_headers(cfg)]
    if not added:
        return payloads, ""
    first = payloads[0].decode("latin-1")
    start = len(first) - len(first.lstrip("\r\n"))
    eol = "\r\n" if first[start:].partition("\n")[0].endswith("\r") else "\n"
    end = first.find(eol * 2, start)
    empty = [e for e in hostguard._blank_line_ends(payloads[0], hostguard.MAX_BLANK_LINES) if e > start]
    if end < 0 or not empty or empty[0] != end + 2 * len(eol):
        return payloads, "the global headers are NOT in it: these bytes have no plain end of a request head"
    payloads[0] = config.inject_into_raw_text(first, {"global_headers": added}).encode("latin-1")
    return payloads, "the global headers were added to the first request head only"


async def _agent_raw(m: RawSendRequest) -> dict:
    """Limits, budget and approval were the policy's (``agentpolicy._plan_raw``, from the same bytes)."""
    try:
        scheme, host, port = raw_target(m)
        payloads, note = agent_payloads(m)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    _require_scope(host)
    wire, sni = b"".join(payloads), (m.sni or "").strip()
    hostguard.permit(m.allow_foreign_host)

    def judge() -> tuple:                       # (in a thread: the screen goes on meanwhile)
        names = hostguard.stream_names(wire)
        return (names, _agent_names_or_403(names + ([("TLS SNI", sni)] if sni else []), host, port),
                max(sum(1 for _ in hostguard.stream_requests(wire)), len(payloads)))
    names, pre, counted = await asyncio.to_thread(judge)
    await _race_turn(host, counted)
    result = await asyncio.to_thread(_agent_raw_send, scheme, host, port, payloads, names, m, sni)
    return result | pre.info() | {"requests_counted": counted, "note": note}


def _agent_raw_send(scheme: str, host: str, port: int, payloads: list[bytes], names: list, m: RawSendRequest, sni: str) -> dict:
    """Send and store, in one thread: a caller that hangs up changes nothing about the second."""
    wire = b"".join(payloads)
    # what the target may put together from the writes, or unpack, stands in no single History row
    beside = [p.decode("utf-8", "replace") for p in ([wire] if len(payloads) > 1 else []) + list(hostguard.decoded_parts(wire))]
    began = time.time()
    agentpolicy.goals.note_sent([sni, *beside], began)
    try:
        hostguard.enforce(names, host, port)
        sent = raw.send_raw(host=host, port=port, use_tls=scheme == "https", payloads=payloads, timeout=m.timeout,
                            read_idle=m.read_idle, delay_ms=max(1, m.delay_ms),       # (asks ``stopped`` before each write)
                            sni=sni or None, sequential=m.sequential, stopped=lambda: bool(_race_over()), keep=RACE_KEEP)
    except OSError as exc:
        sent = {"requests": [], "error": f"{type(exc).__name__}: {exc}"}
    out = {"error": sent["error"], "results": [], "samples": []}
    left = [(e, p) for e, p in zip(sent["requests"], payloads) if not str(e["send_error"] or "").startswith(("Stopped:", "not sent:"))]
    for e in sent["requests"]:
        out["results"].append({"index": e["index"], "bytes": e["sent_size"], "sent": any(e is x for x, _p in left),
                               "error": e["send_error"] or e["recv_error"],
                               "answer_ms": round(e["duration_ms"], 1) if e["response_size"] else None})
    if not left:
        return out
    flows = [_raw_flow(e, p, scheme, host, port) for e, p in left]
    for (e, _p), f in zip(left, flows):
        out["results"][e["index"]]["answers"] = f.pop("answers")

    def store(conn) -> dict:
        ids = [db.insert_flow(conn, **f) for f in flows]
        rows = [db.get_flow(conn, i) for i in ids]
        return {"id": ids[0], "ids": ids, "samples": [{"index": e["index"], **{k: r[k] for k in _SAMPLE_KEYS}}
                                                      for (e, _p), r in zip(left, rows)]}
    stored = False
    try:
        detail = _recorded(store)
        stored = detail["id"] is not None
    finally:
        if not stored:                           # not in History: the goal check must know what was sent all the same
            agentpolicy.goals.note_sent([wire.decode("utf-8", "replace")], began)
    for n, (e, _p) in enumerate(left):
        out["results"][e["index"]]["flow_id"] = detail["ids"][n] if stored else None
        if not stored:
            detail["samples"][n]["id"] = None
    return out | {"samples": detail["samples"]} | {k: detail[k] for k in ("not_stored", "project_changed") if k in detail}


def _raw_flow(entry: dict, payload: bytes, scheme: str, host: str, port: int) -> dict:
    """History row (db.insert_flow kwargs, and ``answers``: how many responses its data holds) of one write. The request is
    not taken apart: its bytes are the body, only method and address are read from the first request line in them. Answers
    that follow the first one stay in the body, as they arrived."""
    first = next(hostguard.possible_requests(payload.decode("latin-1")), None)
    method, target = (first.method, first.target) if first else ("RAW", "/")
    if not target.startswith("/") and not hostguard._ABSOLUTE.match(target):
        target = "/" + target
    data = base64.b64decode(entry["response_base64"])
    version, status, reason, headers, body = rawrequest.parse_response(data)
    whole = len(body)
    if not entry["response_truncated"] and [v.strip().lower() for k, v in headers if k.lower() == "transfer-encoding"] == ["chunked"]:
        plain = rawrequest.dechunk(body)            # (odd framing, or an answer behind it, is left as it arrived)
        if plain is not None:
            body = plain[0]
            whole = len(body)
    kept = body[:MAX_STORED_BODY]
    cut = len(kept) < whole or entry["response_truncated"]
    return dict(source="raw", method=method[:40], scheme=scheme, host=host, port=port, path=target, url=_race_url(scheme, host, port, target),
                http_version=version if status is not None else None, req_headers=[], req_body=payload, status_code=status, reason=reason if status is not None else None,
                resp_headers=headers if data else None, resp_body=kept if data else None, duration_ms=entry["duration_ms"],
                error=entry["send_error"] or entry["recv_error"], created_at=entry["started_at"],
                note=(f"response body cut in History: first {len(kept)} of {'at least ' if entry['response_truncated'] else ''}{whole} bytes; "
                      if cut else "") + RAW_NOTE,
                answers=sum(r.startswith(b"HTTP/") for r in raw.split_http_responses(data)))


# ---------------------------------------------------------------------------
# Race — race-condition attack via last-byte synchronization
# ---------------------------------------------------------------------------
class RaceItem(BaseModel):
    """One request of a race in parts, sent as given: no ``---`` lines, §markers§ or {{hex:}} / {{b64:}} are read in it."""
    method: str = "GET"
    path: str = "/"                     # the request target, from its "/" on
    headers: list[tuple[str, str]] = Field(default_factory=list)
    body_base64: Optional[str] = None
    session_from_flow_id: Optional[int] = None      # a hunt's calls only, see RepeaterRequest


class RaceRequest(BaseModel):
    host: str
    port: int = 80
    tls: bool = False
    sync_mode: str = "last-byte"     # last-byte (HTTP/1.1) | single-packet (HTTP/2)
    # One request sent `count` times; or several requests separated by a line that
    # is exactly "---" (a group: each sent once, all in the same burst).
    request: str = ""
    count: int = 20
    # In place of ``request`` (and ``payloads``): the same in parts. One is sent ``count`` times, several once each.
    requests: Optional[list[RaceItem]] = None
    # With §markers§ in a single request: one request per payload (Turbo Intruder
    # style; every marker gets the same payload). `count` is then ignored.
    payloads: list[str] = Field(default_factory=list)
    timeout: float = 10.0
    read_idle: float = 1.0
    prefix_delay_ms: int = 100
    sni: Optional[str] = None
    use_jar: Optional[bool] = None      # cookie jar for the burst; None = global setting (Session)
    # AGENT calls only: Host header / request line / :authority / SNI may name hosts outside the scope (hostguard)
    allow_foreign_host: bool = False


def _authority(host: str, port: int) -> str:
    return raw.url_host(host) if port == 443 else f"{raw.url_host(host)}:{port}"


_GROUP_SPLIT = re.compile(r"(?m)^---[ \t]*\r?$\n?")


def race_requests(text: str, payloads: list[str]) -> list[str]:
    """The concrete request texts of a race: a "---" separated group, payload
    substitutions of one §marked§ template, or the single request as-is. The line break in front of a "---" line
    belongs to that line; every other one at the end of a body is sent as typed."""
    parts = _GROUP_SPLIT.split(text or "")
    parts = [re.sub(r"\r?\n\Z", "", p) for p in parts[:-1]] + parts[-1:]
    parts = [p.lstrip("\r\n") for p in parts if p.strip()]
    if not parts:
        raise ValueError("empty request")
    marked = [p for p in parts if tools.parse_positions(p)[1]]
    values = [v for v in payloads if v != ""]
    if values:
        if len(parts) != 1 or not marked:
            raise ValueError("a payload list needs exactly one request with §markers§")
        segments, defaults = tools.parse_positions(parts[0])
        in_body = _body_positions(segments)
        parts = [_concrete(segments, [v] * len(defaults), in_body) for v in values]      # a CRLF in the body stays one
    elif marked:
        # Markers without payloads: send the default values.
        parts = [tools.build_request(*tools.parse_positions(p)) for p in parts]
    if len(parts) > raw.MAX_RACE:
        raise ValueError(f"{len(parts)} requests; the limit is {raw.MAX_RACE}")
    return parts


def _item_text(item: RaceItem) -> str:
    """The request text of a structured race request. The body goes in as one {{b64:}} mark, so no byte of it is read as
    text. Raises ValueError for what would become another line or word of the head."""
    if not item.path.startswith("/") or re.search(r"[\x00-\x20\x7f]", item.path):
        raise ValueError("a request path must start with / and hold no spaces or control characters")
    if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", item.method):
        raise ValueError(f"not an HTTP method: {item.method[:40]!r}")
    for k, v in item.headers:
        if re.search(r"[\r\n\x00]", k + v):
            raise ValueError(f"header {k[:40]!r} holds a line break or a NUL")
    body = tools.decode_base64(item.body_base64) if item.body_base64 else b""
    return "\n".join([f"{item.method} {item.path} HTTP/1.1", *(f"{k}: {v}" for k, v in item.headers)]) + "\n\n" + (
        "{{b64:" + base64.b64encode(body).decode("ascii") + "}}" if body else "")


def _race_texts(reqdata: "RaceRequest") -> list[str]:
    if reqdata.requests is None:
        return race_requests(reqdata.request, reqdata.payloads)
    if reqdata.request or reqdata.payloads:
        raise ValueError("give requests, or request (with payloads), not both")
    if not 1 <= len(reqdata.requests) <= raw.MAX_RACE:
        raise ValueError(f"{len(reqdata.requests)} requests; a race sends 1 to {raw.MAX_RACE}")
    return [_item_text(i) for i in reqdata.requests]


def _race_refused(text: str, http2: bool) -> list[str]:
    """Why the headers of this request cannot be raced as written (``rawrequest.raw_reasons``): the race would change
    them, or its framing, without a word. The request line goes out as typed (``_typed_line``), and so do two Host
    headers over HTTP/1.1."""
    head = text.replace("\r\n", "\n").lstrip("\n").partition("\n")[2]
    return [r for r in rawrequest.raw_reasons("GET / HTTP/1.1\n" + head) if http2 or r != "more than one Host header"]


def _typed_line(wire: bytes, text: str, path: str) -> bytes:
    """``wire`` with the request target and HTTP/1.x version the user typed: a URL (what the request is built from)
    has no absolute form and no ``*``, and always goes out as HTTP/1.1."""
    line, _, rest = wire.partition(b"\r\n")
    method, target, version = line.split(b" ", 2)
    if not path.startswith("/"):
        target = quote(path, safe=string.punctuation).encode("ascii")
    typed = text.lstrip("\r\n").split("\n", 1)[0].split()[-1]
    if re.fullmatch(r"HTTP/1\.[0-9]", typed):
        version = typed.encode("ascii")
    return b" ".join([method, target, version]) + b"\r\n" + rest


def _race_plan(reqdata: "RaceRequest") -> tuple[list[str], list, bool, int]:
    """(request texts, parsed requests, single, copies): what a race sends. One request alone (also a
    one-payload list) is sent ``count`` times; a group once each. The agent policy charges exactly
    ``len(texts) * copies``. Raises ValueError."""
    texts = _race_texts(reqdata)
    why = [r for t in texts for r in _race_refused(t, reqdata.sync_mode == "single-packet")]
    if why:
        raise ValueError("Race cannot send this request as written (" + "; ".join(list(dict.fromkeys(why))[:4])
                         + "); nothing was sent. Repeater and Raw can send it byte for byte")
    # {{hex:..}} / {{b64:..}} become their bytes in both modes, as in Repeater
    parsed = [(m, p, h, httpsend.expand_bytes(httpsend.fix_multipart_crlf(h, b)))
              for m, p, h, b in map(tools.parse_request, texts)]
    single = len(parsed) == 1
    if reqdata.sync_mode == "single-packet" and (
            refusal := raw.h2_race_refusal([{"method": m, "path": p, "headers": h} for m, p, h, _ in parsed], "h")):
        raise ValueError(refusal)
    copies = max(1, min(reqdata.count, raw.MAX_RACE)) if single else 1   # one request N times
    return texts, parsed, single, copies


def _race_target(reqdata: "RaceRequest") -> tuple[str, str, int]:
    """(scheme, host, port) a race connects to; the agent policy shows and judges the same. Single packet is always TLS."""
    host, port = tools.clean_host(reqdata.host, reqdata.port)
    scheme = "https" if reqdata.tls or reqdata.sync_mode == "single-packet" else "http"
    return scheme, raw._unbracket(host), port or (443 if scheme == "https" else 80)


def _race_sessions(reqdata: "RaceRequest", use: bool = True) -> tuple["RaceRequest", dict]:
    """``accounts.with_session`` for the requests of a race that name one."""
    if not reqdata.requests or all(i.session_from_flow_id is None for i in reqdata.requests) and not agentpolicy.accounts.mine():
        return reqdata, {}
    scheme, host, port = _race_target(reqdata)
    got = [agentpolicy.accounts.with_session(i, _race_url(scheme, host, port, i.path), use) for i in reqdata.requests]
    return (reqdata.model_copy(update={"requests": [i for i, _ in got]}),
            {k: sorted({n for _, says in got for n in says.get(k, ())}) for _, says in got for k in says})


RACE_KEEP = 1024 * 1024         # bytes of one answer an agent's race reads for History (which keeps MAX_STORED_BODY of its body)
RACE_MAX_SAMPLES = 5            # answers an agent gets in full
RACE_MAX_WAIT = 45.0            # seconds an agent's race waits for the rate limit of its host


async def _race_turn(host: str, n: int) -> None:
    """An agent's race (and raw send) keeps to the host's rate limit as a whole: it waits for ``n`` slots, then sends the ``n`` requests
    together. (A person's race is not limited: ``ratelimit.MANUAL_TOOLS``.) Raises HTTPException: nothing was sent."""
    rate = ratelimit.rate_for(host, "agent-race")
    if not rate:
        return
    refused = HTTPException(400, f"{n} requests do not fit the rate limit of this host ({rate:g} per second) within "
                                 f"{RACE_MAX_WAIT:g} s; nothing was sent. Send fewer at once, or try again later")
    if (n - 1) / rate > RACE_MAX_WAIT:
        raise refused

    async def slots() -> None:
        for _ in range(n):
            await ratelimit.wait_async(host, "agent-race")
    try:
        await asyncio.wait_for(slots(), RACE_MAX_WAIT)
    except asyncio.TimeoutError:
        raise refused from None
    # it may have waited long: what held when the call came in must still hold
    _require_scope(host)
    if why := _race_over():
        raise HTTPException(403, f"{why}; nothing was sent")


def _race_over() -> str:
    """Why an agent's race may not go on ("" = it may)."""
    return agentpolicy.over((agentpolicy.current.get() or ("", ""))[0]) or (
        "another project was opened meanwhile" if project.changed() else "")


def _race_flow(sent: dict, row: dict, started_at: float, lead_ms: float) -> dict:
    """History row (db.insert_flow kwargs) of one request of a race: from its first byte to the last one of its answer.
    Adds to ``row`` the answer's ``length`` (its body; ``at_least``: only so much of it is known) and its ``body``."""
    data = base64.b64decode(row.get("response_base64") or "")
    version, status, reason, headers, body = rawrequest.parse_response(data)
    size, least = len(body), False
    chunked = next((v for k, v in headers if k.lower() == "transfer-encoding"), "").strip().lower() == "chunked"
    plain = rawrequest.dechunk(body) if chunked else None       # (odd framing is left as it arrived, as in Repeater)
    hunt = bool(agentpolicy.accounts.mine())                    # (but not for a hunt: a value of its accounts would be in pieces)
    if row.get("response_truncated") or hunt and chunked and plain is None:
        start = rawrequest.dechunk_start(body, hunt) if chunked else None
        if start is None:
            size += row["response_size"] - len(data)
        else:
            body, size, least = start, len(start), True
    elif plain is not None:
        body = plain[0]
        size = len(body)
    row["length"], row["body"] = (size, body) if data else (None, b"")
    if least:
        row["at_least"] = True
    error = row.get("error")
    if row.get("sent_offset_ms") is None:
        error = row["error"] = f"only a part of this request was sent; {error or 'it was answered all the same'}"
    kept, took = body[:MAX_STORED_BODY], row.get("arrival_ms")
    return dict(sent, source="race", http_version=version, status_code=status, reason=reason,
                resp_headers=headers if data else None, resp_body=kept if data else None,
                duration_ms=None if took is None else lead_ms + took, error=error, created_at=started_at,
                note=f"response body cut in History: first {len(kept)} of {'at least ' if least else ''}{size} bytes"
                if len(kept) < size or least else None)


def _race_compare(rows: list[dict]) -> None:
    """Give the rows a ``body_id`` (equal: the same body). Where an answer was cut depends on the size of its headers and
    chunks, not on its content: answers of which only a part is known are compared by the part that is known of all."""
    kinds: dict = {}
    for r in rows:
        if r.get("at_least"):
            r["length"] = min(x["length"] for x in rows if x.get("at_least") and x["status"] == r["status"])
    for r in rows:
        kinds.setdefault((r["status"], r["length"]), []).append(r)
    for same in kinds.values():
        cut = any(r.get("response_truncated") for r in same)
        size = min(len(r["body"]) for r in same) if cut else None
        for r in same:
            r["body_id"] = hashlib.sha256(r["body"][:size]).hexdigest() if r["length"] is not None else None
    for r in rows:
        del r["body"]


def _race_samples(rows: list[dict]) -> list[dict]:
    """The rows whose answers an agent is shown: one of each kind (status, length), then answers that differ from
    those in content only."""
    out: dict[int, dict] = {}
    for key in ("length", "body_id"):
        seen = {(r["status"], r[key]) for r in out.values()}
        for r in rows:
            if r["length"] is not None and (kind := (r["status"], r[key])) not in seen:
                seen.add(kind)
                out[r["index"]] = r
    return sorted(list(out.values())[:RACE_MAX_SAMPLES], key=lambda r: r["index"])


_SAMPLE_KEYS = ("id", "http_version", "status_code", "reason", "error", "resp_headers", "resp_body")


def _race_record(result: dict, sent: list[dict]) -> None:
    """Store an agent's race in History, after the burst: one flow for each request that left. ``sent``: what each row's
    request was. Puts ``flow_id`` and ``length`` into the rows and some of the answers into ``samples``."""
    rows, started = result.get("results") or [], result.get("started_at")
    out = [r for r in rows if r.get("sent")]
    if not out:
        return

    def store(conn) -> dict:
        ids = [db.insert_flow(conn, **f) for f in flows]
        by_row = dict(zip((r["index"] for r in out), ids))
        samples = []
        for r in _race_samples(out):
            flow = agentpolicy.accounts.hidden(agentpolicy.accounts.mine(), db.get_flow(conn, by_row[r["index"]]))     # (its note says where it is cut)
            samples.append({"index": r["index"], **{k: flow[k] for k in _SAMPLE_KEYS}})
        return {"id": ids[0], "ids": by_row, "samples": samples}
    stored = False
    try:
        flows = [_race_flow(sent[r["index"]], r, started, result.get("lead_ms") or 0.0) for r in out]
        for f in flows:
            agentpolicy.accounts.learn(f["method"], f["url"], f["req_headers"], f["req_body"], f["status_code"], f["resp_headers"], sure=False)
        _race_compare(out)
        detail = _recorded(store)
        stored = detail["id"] is not None
    finally:
        if not stored:                           # not in History: the goal check must know what was sent all the same
            agentpolicy.goals.note_lost([sent[r["index"]] for r in out], started)
    for r in out:
        if stored:
            r["flow_id"] = detail["ids"][r["index"]]
        r["body_id"] = (r["body_id"] or "")[:12] or None
        if agentpolicy.accounts.mine():             # (the bytes as they arrived: see ``_race_flow``; its agent reads the samples)
            r["response_base64"] = ""
        elif len(r.get("response_base64") or "") > raw.RACE_BODY_CAP * 4 // 3 + 4:
            r.update(raw._stored(base64.b64decode(r["response_base64"])))
    if not stored:
        for s in detail["samples"]:
            s["id"] = None
        result.update({k: detail[k] for k in ("not_stored", "project_changed") if k in detail})
    result["results"], result["samples"] = rows, detail["samples"]


def _race_burst(engine: Callable[..., dict], sent: Optional[list[dict]], beside: list[str], **args) -> dict:
    """Run a race; an agent's (``sent``) is stored right after it, in the same thread: a caller that hangs up changes
    nothing about that. ``beside``: what goes out and has no place in those rows."""
    if sent is None:
        return engine(**args)
    agentpolicy.goals.note_sent(beside, time.time())
    result = engine(**args, keep=RACE_KEEP, stopped=_race_over)
    _race_record(result, sent)
    return result


def _sent_h2(req: dict, host: str, port: int) -> dict:
    """What a single-packet race sent for ``req``, as a History row's request."""
    return dict(method=req["method"], scheme="https", host=host, port=port, path=req["path"],
                url=_race_url("https", host, port, req["path"]), req_body=req["body"] or None,
                req_headers=[("Host", req["authority"])] + [(k.lower(), v) for k, v in req["headers"]
                                                            if k.lower() not in raw._H2_FORBIDDEN])


def _sent_h1(wire: bytes, tls: bool, host: str, port: int) -> dict:
    """The same for the bytes of a last-byte race."""
    head, _, body = wire.partition(b"\r\n\r\n")
    line, *lines = head.split(b"\r\n")
    method, target = (db.header_text(p) for p in line.split(b" ")[:2])
    scheme = "https" if tls else "http"
    return dict(method=method, scheme=scheme, host=host, port=port, path=target, url=_race_url(scheme, host, port, target),
                req_body=body or None,
                req_headers=[(db.header_text(k).strip(tools.HTTP_WS), db.header_text(v).strip(tools.HTTP_WS))
                             for k, c, v in (h.partition(b":") for h in lines) if c])


def _race_url(scheme: str, host: str, port: int, target: str) -> str:
    default = port == (443 if scheme == "https" else 80)
    origin = f"{scheme}://{raw.url_host(host)}" + ("" if default else f":{port}")
    return (origin if target.startswith("/") else "") + _BLANK.sub(lambda c: f"%{ord(c.group()):02X}", target)


@router.post("/api/race/run")
async def api_race_run(reqdata: RaceRequest):
    with project.bound():
        return await _race_run(reqdata)


async def _race_run(reqdata: RaceRequest) -> dict:
    agent = netguard.agent_ctx.get()
    scheme, host, port = _race_target(reqdata)
    if not host:
        raise HTTPException(400, "host gerekli")
    _require_scope(host)
    if not (1 <= port <= 65535):
        raise HTTPException(400, "port 1-65535 arası olmalı")

    reqdata, borrowed = await asyncio.to_thread(_race_sessions, reqdata)
    try:
        texts, parsed, single, copies = _race_plan(reqdata)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    labels = [f"{m} {p}" for m, p, _, _ in parsed]
    sni = reqdata.sni.strip() if reqdata.sni else None
    if agent:
        # judged before anything is sent (and again on the wire, after the jar and global headers): the race threads
        # inherit the permission
        hostguard.permit(reqdata.allow_foreign_host)
        pre = hostguard.Verdict(connect=host)          # all requests' addressed names, for the result
        for method, path, headers, _b in parsed:
            names = hostguard.header_names(method, path, config.apply_to_pairs(headers))
            if reqdata.sync_mode == "single-packet":
                names.append((":authority", tools.host_header(headers) or raw.url_host(host)))
            if sni:
                names.append(("TLS SNI", sni))
            v = _agent_names_or_403(names, host, port)
            pre.foreign += [n for n in v.foreign if n not in pre.foreign]
            pre.vhost += [n for n in v.vhost if n not in pre.vhost]
        await _race_turn(host, len(texts) * copies)
    # Cookie jar: same rule as Repeater/Intruder (missing cookies added, typed ones kept).
    # Resolved once per request template, before the burst, so the jar lookup costs no wire time.
    jar_cfg = config.load()
    jar_notes: list[str] = []
    if session.jar_applies(jar_cfg, "race", reqdata.use_jar):
        applied = []
        for method, path, headers, body in parsed:
            h, n = await asyncio.to_thread(
                session.apply_jar, jar_cfg, "race", tools.resolve_url(scheme, raw.url_host(host), port, path), headers, True)
            applied.append((method, path, h, body))
            jar_notes += n
        parsed = applied

    tls_name = [sni] if sni and scheme == "https" else []        # in no row (without one it is the host)
    if reqdata.sync_mode == "single-packet":
        # HTTP/2 single-packet attack (ALPN h2 → TLS zorunlu).
        group, shown = [], []
        for method, path, headers, body in parsed:
            headers = config.apply_to_pairs(headers)      # global (researcher) headers
            authority = tools.host_header(headers) or _authority(host, port)
            group.append({"method": method, "path": path, "headers": headers,
                          "body": body, "authority": authority})
            shown.append(_render_h2_request(method, path, authority, headers, body))
        result = await asyncio.to_thread(
            _race_burst, raw.race_single_packet, [_sent_h2(r, host, port) for r in group] * copies if agent else None,
            tls_name,
            host=host, port=port, requests=group * copies,
            timeout=reqdata.timeout, read_idle=reqdata.read_idle,
            prefix_delay_ms=reqdata.prefix_delay_ms, sni=sni,
        )
    else:
        # last-byte (HTTP/1.1): the same wire bytes as Repeater, session jar, global headers and plugins included
        wires = []
        with httpx.Client() as client:
            for text, (method, path, headers, body) in zip(texts, parsed):
                url = tools.resolve_url(scheme, raw.url_host(host), port, path)
                try:
                    req, _ = httpsend.build_request(
                        client, method=method, url=url, headers=headers,
                        body=body, tool="race")
                except (ValueError, httpx.InvalidURL) as exc:
                    raise HTTPException(400, str(exc))
                wire = httpsend.request_wire_bytes(req)
                # (a plugin's own URL is not undone: "/" keeps the target of the wire)
                wires.append(_typed_line(wire, text, "/" if req.extensions.get("bw_plugins_url") else path))
        result = await asyncio.to_thread(
            _race_burst, raw.race_last_byte, [_sent_h1(w, reqdata.tls, host, port) for w in wires] * copies if agent else None,
            tls_name + [t for w in wires for t in agentpolicy.goals.beside_row(w)],
            host=host, port=port, use_tls=reqdata.tls, payloads=wires * copies,
            timeout=reqdata.timeout, read_idle=reqdata.read_idle,
            prefix_delay_ms=reqdata.prefix_delay_ms, sni=sni,
        )
        shown = [w.decode("latin-1") for w in wires]

    if agent and result.pop("refused", False):         # (400: the agent's budget and approval are not used up)
        raise HTTPException(400, result["error"])
    for r in result.get("results", []):
        r["label"] = labels[0] if single else labels[r["index"]]
    sep = "\r\n\r\n--- next request ---\r\n\r\n"
    result["group_size"] = len(texts)
    if agent:
        if result.get("results"):
            result.update(pre.info())
    result["session_notes"] = jar_notes
    result["sent_request"] = sep.join(shown)
    result["sent_request_hex"] = raw.hexdump(result["sent_request"].encode("latin-1", "replace"))
    return result | borrowed


def _render_h2_request(method, path, authority, headers, body: Optional[bytes]) -> str:
    """Render an HTTP/2 request for display (including pseudo-headers), one character per byte sent (latin-1), as the
    HTTP/1.1 requests are shown: the hex view is made from this text."""
    forbidden = {"host", "connection", "keep-alive", "proxy-connection",
                 "transfer-encoding", "upgrade", "content-length"}
    lines = [f":method: {method}", f":path: {path}", ":scheme: https",
             f":authority: {authority}"]
    lines += [f"{k.lower()}: {v}" for k, v in headers if k.lower() not in forbidden]
    return (db.wire_bytes("\r\n".join(lines) + "\r\n\r\n") + (body or b"")).decode("latin-1")
