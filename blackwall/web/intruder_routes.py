"""Intruder."""
from __future__ import annotations

import asyncio
import contextlib
import contextvars
import logging
import re
import sys
import time
import uuid
from typing import Any, Optional

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from blackwall import agentpolicy, config, db, hostguard, httpsend, netguard, payloads, project, raw, rawrequest, regexcost, session, tools
from blackwall.web.common import MAX_JOBS, MAX_REQUESTS, TwoLanguageError, _agent_names_or_403, _ascope_hook, _require_scope, _url_port

router = APIRouter()

MAX_CONCURRENCY = 100
MAX_STORED_BODY = 200_000  # stored response body (characters)
MAX_KEPT_BYTES = 300_000_000  # memory for the requests and responses of all jobs together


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
    session_from_flow_id: Optional[int] = None      # a hunt: every request takes this session along (agentpolicy.accounts)


INTRUDER_HISTORY_BATCH = 100   # flows per History write (one transaction)
INTRUDER_HISTORY_EVERY = 1.0   # seconds after which fewer are written too


def _intruder_flow(req: httpx.Request, resp: httpx.Response, started: float, duration_ms: float) -> dict:
    """History row (db.insert_flows kwargs) for one Intruder request, as really sent."""
    u = req.url
    body, note = resp.content, _cut_note(resp)
    if note:
        body = body[:MAX_STORED_BODY]
    return dict(
        source="intruder", method=req.method, scheme=u.scheme, host=u.host,
        port=u.port or (443 if u.scheme == "https" else 80),
        path=httpsend.raw_target(str(u)).decode("ascii"), url=str(u), http_version=resp.http_version,
        req_headers=[(db.header_text(k), db.header_text(v)) for k, v in req.headers.raw],
        req_body=req.content or None, status_code=resp.status_code, reason=resp.reason_phrase,
        resp_headers=list(resp.headers.multi_items()), resp_body=body, duration_ms=duration_ms,
        error=resp.extensions.get("bw_cut"), created_at=started, note=note)


def _cut_note(resp: httpx.Response) -> Optional[str]:
    """What the History row (and the result row) says when only the first part of the body is stored."""
    size = len(resp.content)
    return f"response body cut in History: first {MAX_STORED_BODY} of {size} bytes" if size > MAX_STORED_BODY else None


def _failed_flow(req: httpx.Request, error: str, duration_ms: Optional[float]) -> dict:
    """History row of a request that went out and got no (whole) answer, as Repeater stores it."""
    u = req.url
    return dict(
        source="intruder", method=req.method, scheme=u.scheme, host=u.host,
        port=u.port or (443 if u.scheme == "https" else 80),
        path=httpsend.raw_target(str(u)).decode("ascii"), url=str(u), http_version=None,
        req_headers=[(db.header_text(k), db.header_text(v)) for k, v in req.headers.raw],
        req_body=req.content or None, duration_ms=duration_ms, error=error,
        created_at=time.time() - (duration_ms or 0.0) / 1000.0)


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
    """Why the headers of this request cannot go out as written (``rawrequest.raw_reasons``: two Host
    headers, Transfer-Encoding, a malformed header line). Repeater sends such a request byte for byte; here it would
    be changed silently, so the row fails with the reason instead. The request line is not judged: Intruder reads
    it more freely (a payload with spaces, no version, an absolute URL)."""
    head = concrete.replace("\r\n", "\n").lstrip("\n").partition("\n")[2]
    return rawrequest.raw_reasons("GET / HTTP/1.1\n" + head)


_BYTE_MARK_OR_CR = re.compile(r"\{\{(?:hex|b64):[0-9A-Za-z+/=\s]*\}\}|\r\n?")
_OPEN_MARK = re.compile(r"\{\{(?:hex|b64):[0-9A-Za-z+/=\s]*\Z")


def _body_positions(segments: list[str]) -> list[bool]:
    """Per payload position: does it lie in the request body, outside a ``{{hex:..}}`` / ``{{b64:..}}`` marker of the
    template? Only there can a payload carry any byte (``httpsend.expand_bytes``)."""
    out, before = [], ""
    for seg in segments[:-1]:
        before += seg.replace("\r\n", "\n")
        out.append("\n\n" in before.lstrip("\n") and not _OPEN_MARK.search(before))
        before += "x"                  # the payload: two line ends around it are no blank line
    return out


def _keep_cr(value: str) -> str:
    """A payload for the body with its carriage returns as byte markers: ``tools.parse_request`` reads the text around
    it as an editor's and turns CRLF into LF."""
    return _BYTE_MARK_OR_CR.sub(lambda m: m[0] if m[0][0] == "{" else "{{hex:" + m[0].encode().hex() + "}}", value)


def _concrete(segments: list[str], values: list[str], in_body: list[bool]) -> str:
    """The text of one request as it is sent; the agent policy judges and shows the same."""
    return tools.build_request(segments, [_keep_cr(v) if b else v for v, b in zip(values, in_body)])


def _payload_cookies(segments: list[str], values: list[str], only: Optional[int] = None) -> frozenset:
    """Names of the request's cookies that a payload is in (its value or its name): a session macro's cookie of that
    name must not take the payload's place. ``only``: the one position that has a payload (sniper); the others hold
    their own text, and a login macro may renew a session cookie there."""
    start, end = "\ue000", "\ue001"         # around each payload; private use characters, in no real request
    text = tools.build_request(segments, [v if only not in (None, i) else start + v + end for i, v in enumerate(values)])
    text = "GET / HTTP/1.1\n" + text.replace("\r\n", "\n").lstrip("\n").partition("\n")[2]      # only the headers matter
    names, inside = set(), False
    for k, v in tools.parse_request(text)[2]:
        for part in v.split(";") if k.strip(start + end).lower() == "cookie" else ():
            if inside or start in part:
                names.add(part.replace(start, "").replace(end, "").strip(tools.HTTP_WS).partition("=")[0])
            inside = part.rfind(start) > part.rfind(end) or inside and end not in part
    return frozenset(names)


_HTTP2 = ("HTTP/2", "HTTP/2.0")
# There was no connection to the target the request could have gone out on.
_NOT_CONNECTED = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, httpx.ProxyError)
# ... or it was refused on this side before its first byte.
_NOT_SENT = (*_NOT_CONNECTED, httpx.LocalProtocolError, netguard.AgentBlocked)


def _half_character(values: list[str]) -> bool:
    """Is there half an emoji (a lone surrogate) in one of these texts? No request and no answer can carry it."""
    try:
        "\0".join(values).encode("utf-8")
        return False
    except UnicodeEncodeError:
        return True


HALF_CHARACTER = "the request, a payload or a search text holds half a character (a lone surrogate); nothing was sent"


def _marked_line(segments: list[str]) -> bool:
    """Does a payload position reach into the HTTP version of the request line?"""
    line = "\0".join(segments).replace("\r\n", "\n").lstrip("\n").split("\n", 1)[0]
    return "\0" in line and not re.search(r"[ \t]HTTP/[0-9.]+[ \t]*\Z", line)


def _line_version(concrete: str) -> Optional[str]:
    """The HTTP version written in the request line."""
    line = concrete.replace("\r\n", "\n").lstrip("\n").split("\n", 1)[0]
    m = re.search(r"[ \t](HTTP/\S*)\s*\Z", line, re.IGNORECASE)
    return m[1] if m else None


def _size(job: dict) -> int:
    return job.get("kept", 0)


def _drop_exchanges(job: dict) -> None:
    job["responses"].clear()
    job["requests"].clear()
    job["kept"] = 0


def _keep_exchange(job: dict, index: int, request: str, response: str) -> None:
    """Keep one request / response for the result view. Over ``MAX_KEPT_BYTES`` the oldest ended jobs lose theirs
    first; an attack that is larger by itself keeps what came first."""
    size = sys.getsizeof(request) + sys.getsizeof(response)
    jobs = [j for j in INTRUDER_JOBS.values() if j is not job]
    room = MAX_KEPT_BYTES - size - _size(job) - sum(map(_size, jobs))
    for j in sorted((j for j in jobs if j["state"] != "running" and _size(j)), key=lambda j: j["created"]):
        if room >= 0:
            break
        room += _size(j)
        _drop_exchanges(j)
    if room < 0:
        return
    job["requests"][index], job["responses"][index] = request, response
    job["kept"] = _size(job) + size


def forget_project() -> None:
    """After a project switch: the ended jobs keep their rows (whoever waits for one can still read it), but no
    traffic of the old project, and no ids of its History, which would name other requests now."""
    for job in list(INTRUDER_JOBS.values()):
        if job.get("finished"):
            _drop_exchanges(job)
            job["old_project"] = True
            for row in job["results"]:
                row.pop("flow_id", None)


def _not_kept(job: dict, index: int) -> str:
    """What the result view says for a row without its response."""
    row = next((r for r in list(job["results"]) if r["index"] == index), None)
    if row is None:
        return "(no response)"
    if job.get("old_project"):
        return "(no longer kept: the project was changed)"
    if row.get("flow_id"):
        return f"(no longer kept here, to save memory; it is in History: request {row['flow_id']})"
    return "(no longer kept, to save memory)"


def _intruder_flush(rows: list[dict], since: int) -> Optional[list[int]]:
    """Write one batch, unless another project was opened after ``since`` (``project.generation``); returns the new
    flow ids in row order, or None when they cannot be told for sure."""
    with project.recording(since) as (conn, same):
        if not same:
            return None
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
    except asyncio.CancelledError:     # its task was ended from outside (Blackwall or its event loop closes)
        job["state"] = "cancelled"
        raise
    finally:
        job["finished"] = True         # every answer is in, and in History; "cancelled" alone only stops new requests
        if job["state"] != "cancelled":
            job["state"] = "done"


# The request being sent in this task: "sent" once it really goes out (after scope and rate limit), "tries" the
# requests it took so far (redirect hops, the retry of a session rule).
_on_wire: contextvars.ContextVar[Optional[dict]] = contextvars.ContextVar("blackwall_intruder_row", default=None)


async def _attack(job_id: str) -> None:
    import random

    job = INTRUDER_JOBS[job_id]
    sem = asyncio.Semaphore(job["concurrency"])
    segments = job["segments"]
    cases: list[list[str]] = job["cases"]
    in_body = _body_positions(segments)
    version_marked = _marked_line(segments)
    pace_lock = asyncio.Lock()
    pace = {"next": 0.0}

    async def throttle() -> None:
        """Space request starts by delay_ms (+ jitter), whatever the concurrency."""
        if not job["delay_ms"] and not job["jitter_ms"]:
            return
        async with pace_lock:
            while (left := pace["next"] - time.monotonic()) > 0 and job["state"] != "cancelled":
                await asyncio.sleep(min(left, 0.25))
            if job["state"] == "cancelled":       # nor does it hold up the ones behind it
                return
            gap = job["delay_ms"] + (random.randint(0, job["jitter_ms"]) if job["jitter_ms"] else 0)
            pace["next"] = time.monotonic() + gap / 1000.0

    history: list[tuple[dict, dict]] = []     # (result row, History flow)
    generation = project.generation()

    async def flush_history() -> None:
        # swap first: other tasks keep appending while the (threaded) write runs
        batch, history[:] = list(history), []
        if batch and project.generation() == generation:      # never into the History of another project
            flows = [flow for _, flow in batch]
            try:
                try:
                    ids = await asyncio.to_thread(_intruder_flush, flows, generation)
                except RuntimeError as exc:
                    if "cannot schedule new futures" not in str(exc):
                        raise
                    ids = _intruder_flush(flows, generation)          # Blackwall is closing: no worker thread any more
                for (res, _), fid in zip(batch, ids or ()):
                    res["flow_id"] = fid
            except Exception as exc:  # noqa: BLE001 — History is a convenience; the attack results stand
                job["history_lost"] = job.get("history_lost", 0) + len(batch)
                agentpolicy.goals.note_lost(flows, min(f["created_at"] for f in flows))
                logging.getLogger("blackwall.intruder").warning(
                    "intruder %s: %d History rows lost: %s: %s", job_id, len(batch), type(exc).__name__, exc)

    ended = asyncio.Event()

    async def flush_regularly() -> None:
        """A slow attack shows in History while it runs, and a killed engine loses a second of it, not 100 rows."""
        while not ended.is_set():
            try:
                await asyncio.wait_for(ended.wait(), INTRUDER_HISTORY_EVERY)
            except asyncio.TimeoutError:
                await flush_history()

    async def went_out(request: httpx.Request) -> None:
        row = _on_wire.get()
        if row is None:
            return
        row["tries"] += 1
        if not row["sent"]:
            row["sent"], row["request"] = True, request
            job["sent"] += 1
            job["in_flight"] += 1

    async with httpx.AsyncClient(
        verify=job["verify_tls"],
        follow_redirects=job["follow_redirects"],
        max_redirects=job["max_redirects"],
        timeout=job["timeout"],
        http2=job["http2"],
        event_hooks={"request": [_ascope_hook, went_out]},
    ) as client:

        async def one(index: int, values: list[str]) -> None:
            async with sem:
                if job["state"] == "cancelled":
                    return
                concrete = _concrete(segments, values, in_body)
                grep_terms, loan = job["grep_terms"], job["loan"]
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
                sent_raw = concrete  # if parsing fails, at least keep the raw text
                hostguard.clear_last()
                sent = True
                wire = {"sent": False, "tries": 0}
                _on_wire.set(wire)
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
                    if job["agent"] and job["recursive"]:               # the policy judged only the first payload
                        fact = agentpolicy._fact_from_text(concrete, f"{job['scheme']}://{job['host']}:{job['port']}")
                        if job["allow_account"] is not None:            # (the jar's cookies for this address, as they are now)
                            adds = agentpolicy._Extras("intruder", job["use_jar"], loan=loan).session(fact["raw"][0])
                            does = agentpolicy.account_change(fact["found"], fact["raw"][1], adds)
                            if not job["allow_account"].issuperset(does):
                                raise PermissionError(f"agent policy: with this recursive grep payload the request {' and '.join(does)}, and "
                                                      "this call was not approved for that; request not sent")
                        if job["allow_internal"] is not None and \
                                not job["allow_internal"].issuperset([*agentpolicy.internal([fact]), fact["found"].unread]):
                            raise PermissionError("agent policy: a recursive grep payload points the target at an internal "
                                                  "address that this call was not approved for, or is too large to check; request not sent")
                    body = httpsend.expand_bytes(httpsend.fix_multipart_crlf(headers, body))
                    why = _not_as_written(concrete)
                    if why and job["http2"]:
                        raise ValueError("HTTP/2 cannot carry this request as written (" + "; ".join(why)
                                         + "); request not sent. Raw can (HTTP/2, malformed)")
                    if why:
                        raise ValueError("Intruder cannot send this request as written (" + "; ".join(why)
                                         + "); request not sent. Repeater can send it byte for byte")
                    if job["http2"]:
                        headers, dropped = httpsend.strip_h2_headers(headers)
                        if dropped:
                            result["session"] = ["HTTP/2: dropped connection-specific headers: " + ", ".join(dropped)]
                    if not path.startswith(("/", "http://", "https://")):       # "/" would be put in front of it
                        raise ValueError(f"Intruder cannot send the request target {path[:80]!r} as written; request "
                                         "not sent. Repeater can send it byte for byte")
                    version = _line_version(concrete) if version_marked else None
                    if version and version not in (("HTTP/1.1", *_HTTP2) if job["http2"] else ("HTTP/1.1",)):
                        raise ValueError(f"Intruder cannot send the HTTP version {version[:40]!r}; request not sent. "
                                         + ("Turn its HTTP/2 option on" if version in _HTTP2 else "Repeater and Raw can"))
                    url = _intruder_url(job["scheme"], job["host"], job["port"], headers, path)
                    if job["stay_on_host"] and not _same_host(url, job["host"]):
                        raise PermissionError(OTHER_HOST_WHY)
                    async with loan.turn(job["concurrency"] == 1) if loan else contextlib.nullcontext():
                        if loan:
                            url, headers, body = loan.filled(url, headers, body)
                            headers = await loan.put_on(url, headers)
                        resp, _req, sent_raw, notes = await session.send_async(
                            client, tool="intruder", method=method, url=url, headers=headers,
                            body=body, follow_redirects=job["follow_redirects"],
                            verify_tls=job["verify_tls"], jar=job["use_jar"],
                            should_send=lambda: job["state"] != "cancelled",
                            payload_cookies=_payload_cookies(
                                segments, values, index * len(values) // len(cases) if job["attack"] == "sniper" else None),
                        )
                    if loan:
                        sent_raw = concrete             # (the view of the result does not need the session's values)
                        if why := await loan.over():
                            job["stopped"], job["state"] = why, "cancelled"
                    if resp.extensions.get("bw_stream_note"):       # e.g. only part of the body was read
                        notes = [*notes, resp.extensions["bw_stream_note"]]
                    if notes:
                        result["session"] = [*result.get("session", ()), *notes]
                    dur = _req.extensions.get("bw_elapsed", 0.0) * 1000.0
                    went = (resp.history or [resp])[0].http_version        # HTTP/2 is negotiated with the target
                    if version and (version in _HTTP2) != (went in _HTTP2):
                        result["error"] = f"the request went out as {went}, not as written ({version})"
                    shown, hidden = agentpolicy.accounts.shown, agentpolicy.accounts.hidden      # (a hunt searches what it is shown)
                    text = shown(resp.text, resp)
                    # grep-match: search each string in the response BODY (before truncation)
                    if grep_terms:
                        result["grep"] = [(t in text) for t in grep_terms]
                    if job["extract"] or job["recursive"]:
                        full = shown(session.response_text(resp), resp)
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
                    hdrs = "\n".join(f"{k}: {v}" for k, v in hidden(agentpolicy.accounts.mine(), [list(h) for h in resp.headers.multi_items()]))
                    _keep_exchange(job, index, sent_raw, status_line + "\n" + hdrs + "\n\n" + text
                                   + ("\n\n[... truncated ...]" if truncated else ""))
                    if job["save_history"]:
                        # the result row links to the request that carried the payload, not to a later hop
                        flows = _intruder_flows(_req, resp, time.time() - dur / 1000.0, dur)
                        history.extend(zip([result] + [{} for _ in flows[1:]], flows))
                        if cut := _cut_note(resp):
                            result["session"] = [*result.get("session", ()), cut]
                        if len(history) >= INTRUDER_HISTORY_BATCH:
                            await flush_history()
                except httpsend.SendCancelled:      # cancelled while it waited for its rate-limit slot
                    sent = False
                except agentpolicy.accounts.SessionEnded as exc:        # found out by another request of the run
                    sent = False
                    job["stopped"], job["state"] = job["stopped"] or str(exc), "cancelled"
                except asyncio.CancelledError:      # the project is being changed (project_routes): no row for it
                    sent = False
                    raise
                except Exception as exc:
                    result["error"] = f"{type(exc).__name__}: {exc}"
                    if job["agent"] and isinstance(exc, config.OutOfScope) and not wire["sent"]:
                        agentpolicy.note_out_of_scope()
                    if (took := getattr(exc, "bw_elapsed", None)) is not None:     # None: it was never sent
                        result["duration_ms"] = took * 1000.0
                    if wire["tries"] == 1 and isinstance(exc, _NOT_CONNECTED):
                        job["sent"] -= 1
                    if job["save_history"] and wire["sent"] and not (wire["tries"] == 1 and isinstance(exc, _NOT_SENT)):
                        history.append((result, _failed_flow(wire["request"], result["error"], result["duration_ms"])))
                    _keep_exchange(job, index, sent_raw, f"ERROR: {result['error']}")
                finally:
                    if wire["sent"]:
                        job["in_flight"] -= 1
                    if sent:
                        job["results"].append(result)
                        job["done"] += 1

        flusher = asyncio.create_task(flush_regularly())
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
                        vals = [payloads.process_one(value, job["recursive"].get("processing") or [],
                                                     binary=in_body == [True]) or ""]
                        if _half_character(vals):
                            raise ValueError("the payload holds half a character (a lone surrogate)")
                    except Exception as exc:  # noqa: BLE001 - e.g. hex-decode of a value that is not hex
                        job["stopped"] = (f"payload processing failed for request {i} (value {value[:80]!r}): "
                                          f"{type(exc).__name__}: {exc}")
                        job["total"] = i
                        break
                    await one(i, vals)
                    if job["last_extract"] is None and job["state"] == "cancelled":
                        break                # not sent, or its answer came too late to matter
                    if job["last_extract"] is None:
                        row = job["results"][-1]
                        if row["error"]:                   # there was no response the regex could match
                            job["stopped"] = f"request {i} failed: {row['error']}"
                            job["total"] = i + 1
                            break
                        job["stopped"] = (f"the recursive grep regex timed out after request {i} (not a no-match; "
                                          "simplify the pattern)" if job.get("last_extract_timeout")
                                          else f"no match for the recursive grep regex after request {i}")
                        job["total"] = i + 1
                        break
                    value = job["last_extract"]
            else:
                await asyncio.gather(*(one(i, v) for i, v in enumerate(cases)))
        finally:
            ended.set()
            await flusher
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
    u = httpx.URL(url)
    _agent_names_or_403(names, u.host or "", _url_port(u))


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
        regexcost.compile(rx)
    sets = cfg.payload_sets
    paired = cfg.attack == "pitchfork"       # a skipped payload takes its whole row with it
    in_body = _body_positions(segments)

    def binary(i: int) -> bool:              # may list i give any bytes? Only where all its positions can carry them
        return all(in_body) if cfg.attack in ("sniper", "battering") else in_body[i:i + 1] == [True]
    if cfg.payload_specs is not None:
        rec = [s for s in cfg.payload_specs if s.get("type") == "recursive"]
        if rec:
            if cfg.attack != "sniper" or len(defaults) != 1 or len(cfg.payload_specs) != 1:
                raise ValueError("recursive grep needs a sniper attack with exactly one position")
            recursive = dict(rec[0])
            if not recursive.get("regex"):
                raise ValueError("recursive grep needs a regex")
            regexcost.compile(recursive["regex"])
            recursive["processing"] = payloads.validate_rules(recursive.get("processing"))
            sets = [[""] * min(payloads.count(recursive), MAX_REQUESTS)]
        else:
            sets = []
            for i, spec in enumerate(cfg.payload_specs):
                spec = dict(spec)
                spec["processing"] = payloads.validate_rules(spec.get("processing"))
                sets.append(payloads.generate(spec, MAX_REQUESTS, paired, binary(i)))
    elif cfg.processing:
        sets = [payloads.process(lst, payloads.validate_rules(cfg.processing[i]), paired, binary(i))
                if i < len(cfg.processing) else lst for i, lst in enumerate(sets)]
    cases = tools.build_cases(cfg.attack, defaults, sets, MAX_REQUESTS)
    return segments, defaults, recursive, cases


@router.post("/api/intruder/start")
async def api_intruder_start(cfg: IntruderStart):
    cfg.host = raw._unbracket(cfg.host.strip())     # scope entries take an IPv6 literal without brackets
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

    if _half_character([cfg.request_text, *cfg.grep, *cfg.grep_extract, *(v for c in cases for v in c)]):
        raise TwoLanguageError(400, "İstekte, bir payload'da ya da arama metninde yarım bir karakter var (eşi olmayan "
                                    "surrogate); hiçbir şey gönderilmedi", HALF_CHARACTER)

    if cfg.host:
        _require_scope(cfg.host)
    is_agent = bool(netguard.agent_ctx.get())
    if is_agent:
        # the job (a task created below) inherits the permission; every request is judged on the wire (a payload
        # may sit in the Host header); a template whose Host lines hold no payload position is judged here first
        hostguard.permit(cfg.allow_foreign_host)
        _intruder_template_names(cfg, segments, defaults)
    loan = agentpolicy.accounts.lend(cfg.session_from_flow_id) if cfg.session_from_flow_id is not None else None
    allow_unsafe, allow_internal = True, None           # None: any; else the internal addresses the call was judged with
    allow_account = None                                # ... and what it does to the account of its session
    if is_agent:       # the policy's own plan: unsafe facts there mean the unsafe_method category was decided
        try:
            facts = agentpolicy._plan_intruder(cfg)[1]
            allow_unsafe = any(f["unsafe"] for f in facts)
            if recursive and agentpolicy.policy()["approval"]["internal_address"] != "allow":
                allow_internal = {*agentpolicy.internal(facts), None, *(f["found"].unread for f in facts)}
            if recursive and agentpolicy.policy()["approval"]["account_change"] != "allow":
                allow_account = {what for f in facts for what in f["account"]}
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
        "grep_terms": [t for t in (s.rstrip("\r\n") for s in cfg.grep) if t.strip()],
        "extract": [rx for rx in cfg.grep_extract if rx],
        "recursive": recursive,
        "agent": is_agent,
        "stay_on_host": cfg.stay_on_host,
        "allow_unsafe": allow_unsafe,
        "allow_internal": allow_internal,
        "allow_account": allow_account,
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
        "loan": loan,
        "save_history": True if netguard.agent_ctx.get() else cfg.save_history,   # an agent cannot hide its traffic
        "total": len(cases),
        "done": 0,             # rows: answered, failed or refused
        "sent": 0,             # requests that went out (not: connection refused); of these the ones without an answer yet
        "in_flight": 0,
        "finished": False,     # True once nothing more will be added (after a cancel: later than ``state``)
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
        "sent": job.get("sent", job["done"]),
        "in_flight": job.get("in_flight", 0),
        "finished": job.get("finished", job["state"] != "running"),
        "attack": job["attack"],
        "grep_terms": job["grep_terms"],
        "extract": job["extract"],
        "stopped": job["stopped"],
        **(job["loan"].says if job.get("loan") else {}),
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
    response = job["responses"].get(index)
    if response is None:
        response = _not_kept(job, index)
    masked: list[str] = []
    if netguard.agent_ctx.get():     # password query values in the response's Location / Refresh / ... headers
        response, masked = agentpolicy.mask_raw_head_urls(response)
    return {
        "request": job["requests"].get(index, ""),
        "response": response,
        **({"masked_fields": masked} if masked else {}),
    }
