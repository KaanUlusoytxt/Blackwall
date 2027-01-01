"""Repeater (also the send path of agents and proofs), WebSocket Repeater, stored tabs."""
from __future__ import annotations

import contextlib
import json
import re
import sqlite3
import threading
import time
from typing import Callable, Optional

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from blackwall import (
    agentpolicy, config, db, hostguard, httpsend, netguard, project, raw, rawrequest, session, tools, wsclient,
)
from blackwall.web.common import TwoLanguageError, _agent_names_or_403, _require_scope, _scope_hook, _url_port, other_project

router = APIRouter()


# ---------------------------------------------------------------------------
# Repeater
# ---------------------------------------------------------------------------
class RepeaterRequest(BaseModel):
    # Either a raw request (Burp-style editor: request line + headers + body) with a
    # connection target, or the structured method/url/headers form (MCP, old clients).
    raw: Optional[str] = None
    target: Optional[str] = None          # "https://host[:port]"; Host header if empty
    method: str = "GET"
    url: Optional[str] = None
    # Headers as [[name, value], ...]; the same header may appear multiple times.
    headers: list[tuple[str, str]] = Field(default_factory=list)
    body_text: Optional[str] = None
    body_base64: Optional[str] = None
    # Server certificate verification (usually disabled for pentest targets).
    verify_tls: bool = False
    follow_redirects: bool = False
    http2: bool = False                   # negotiate HTTP/2 (ALPN h2) on https targets
    # Burp's "Update Content-Length". Off: the Content-Length header is sent as written.
    update_content_length: bool = True
    # Apply the cookie jar to this request. None: follow the global setting (Session > Cookie jar).
    use_jar: Optional[bool] = None
    timeout: float = 30.0
    # AGENT calls only (ignored for a human): the Host header / absolute-form request line may name a host outside
    # the scope (Host header injection test; audited). Excluded, loopback, Blackwall's own and internal names stay
    # refused whatever this says (hostguard).
    allow_foreign_host: bool = False
    # A HUNT's calls only: the History request whose session headers the engine adds to ``headers``
    # (agentpolicy/accounts.py: the values stay here, the agent's process never gets them).
    session_from_flow_id: Optional[int] = None


def _host_info(pre: Optional["hostguard.Verdict"]) -> dict:
    """The result fields for the names the request (as really sent) addressed: foreign_host / virtual_host."""
    v = hostguard.last() or pre
    return v.info() if v is not None and not v.refused else {}


def _repeater_target(target: Optional[str], headers: list) -> tuple[str, str, int]:
    """(scheme, host, port) to connect to: the target field, else the Host header (https)."""
    tgt = (target or "").strip()
    if tgt:
        scheme = "http" if tgt.lower().startswith("http://") else "https"
        host, port = tools.clean_host(tgt)
    else:
        scheme, (host, port) = "https", tools.clean_host(tools.host_header(headers))
    if not host:
        raise ValueError("no target: fill in the target or a Host header")
    if port is not None and not 1 <= port <= 65535:       # the resolver would wrap it to another port
        raise ValueError(f"port {port} is not 1-65535")
    # an IPv6 literal without its brackets, as scope entries and sockets take it
    return scheme, raw._unbracket(host), port or (443 if scheme == "https" else 80)


def _raw_loose_headers(raw_text: str) -> list[tuple[str, str]]:
    """The header lines of an editor text, parsed loosely (name: value), for the connect-target rule."""
    return [(k.strip(), v.strip()) for k, c, v in
            (h.partition(":") for h in rawrequest._split(raw_text)[1])
            if c]


_BLANK = re.compile(r"[\x00-\x20\x7f]")       # what no URL can hold


def _not_stored(detail: dict) -> None:
    """The answer to a request whose project was closed while it was out: its History row was undone, so it has no id."""
    detail["id"] = None
    detail.pop("redirect_flow_ids", None)
    detail["project_changed"] = True


def _recorded(store: Callable[[sqlite3.Connection], dict]) -> dict:
    """The row(s) of a request that has gone out: ``store`` writes them and returns the detail. When the database cannot
    be written the caller still gets the answer, with ``not_stored`` (the reason) and no id: the target has the request,
    and without its answer it would be sent again."""
    try:
        with project.recording() as (conn, same):
            detail = store(conn)
        if not same:
            _not_stored(detail)
        return detail
    except sqlite3.Error as exc:
        with contextlib.closing(db.scratch()) as conn:
            detail = store(conn)
        detail["id"] = None
        detail.pop("redirect_flow_ids", None)
        if project.changed():
            _not_stored(detail)
        return detail | {"not_stored": str(exc)}


def _repeater_send_verbatim(reqdata: "RepeaterRequest", reasons: list[str], exact_body: Optional[bytes] = None,
                            source: str = "repeater") -> dict:
    """Send the editor text byte for byte (rawrequest) and record it in History. ``exact_body``: the body of a
    structured call, sent as it is (its line endings are data, not an editor's)."""
    line = rawrequest._split(reqdata.raw)[0]
    parts = line.split()
    if len(parts) < 2:
        raise TwoLanguageError(400, f"Geçersiz istek satırı: {line!r} (beklenen: 'METOT hedef [HTTP/x]')",
                               f"invalid request line: {line!r} (expected 'METHOD target [HTTP/x]')")
    method, target = parts[0], rawrequest.line_target(line)      # History shows the whole target, spaces included
    loose = _raw_loose_headers(reqdata.raw)
    try:
        scheme, host, port = _repeater_target(reqdata.target, loose)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    _require_scope(host)
    text = config.inject_into_raw_text(reqdata.raw)           # global (researcher) headers
    wire = rawrequest.build_wire(text, reqdata.update_content_length, body=exact_body)
    pre = _agent_names_or_403(hostguard.wire_names(wire), host, port)
    hostguard.clear_last()
    notes = ["sent verbatim over a socket — " + "; ".join(reasons),
             "this mode does not apply session rules, cookie jar, plugins, upstream proxy or redirects"]
    started = time.time()
    agentpolicy.goals.note_sent(agentpolicy.goals.beside_row(wire), started)
    error: Optional[str] = None
    data = b""
    try:
        data = rawrequest.send(host, port, scheme == "https", wire, timeout=reqdata.timeout,
                               head_request=method.upper() == "HEAD", notes=notes)
        if not data:
            error = "no response (connection closed or timed out)"
    except OSError as exc:
        error = f"{type(exc).__name__}: {exc}"
    duration_ms = (time.time() - started) * 1000.0
    error = error or next((n for n in notes if n.startswith("response truncated: ")), None)
    version, status, reason, resp_headers, resp_body = rawrequest.parse_response(data)
    # A chunked answer is shown without its framing, as on the normal path (Content-Encoding could not be undone
    # through it). Framing that is odd, cut short or followed by more bytes is a smuggling clue: left as received.
    te = ",".join(v for k, v in resp_headers if k.lower() == "transfer-encoding")
    if te.rsplit(",", 1)[-1].strip().lower() == "chunked" and method.upper() != "HEAD" and status not in (204, 304):
        plain = rawrequest.dechunk(resp_body)
        if plain is not None:
            resp_body, extra = plain
            notes.append("chunked framing removed from the response body"
                         + (f"; it also carried: {'; '.join(extra)[:500]}" if extra else ""))
        elif agentpolicy.accounts.mine():       # (a hunt: a value of its accounts would be in pieces between the chunks)
            resp_body = rawrequest.dechunk_start(resp_body, True)
            notes.append("response truncated: its chunked framing is odd or cut short, only the data before that is kept")
            error = error or notes[-1]
    head, _, body = wire.partition(b"\r\n\r\n")
    sent_headers = [(db.header_text(k).strip(tools.HTTP_WS), db.header_text(v).strip(tools.HTTP_WS)) for k, c, v in
                    (h.partition(b":") for h in head.split(b"\r\n")[1:]) if c]
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    origin = f"{scheme}://{raw.url_host(host)}" + ("" if default else f":{port}")

    def store(conn: sqlite3.Connection) -> dict:
        flow_id = db.insert_flow(
            conn, source=source, method=method, scheme=scheme, host=host, port=port,
            path=target, url=(origin if target.startswith("/") else "") + _BLANK.sub(lambda c: f"%{ord(c.group()):02X}", target),
            http_version=version, req_headers=sent_headers, req_body=body or None,
            status_code=status, reason=reason, resp_headers=resp_headers if data else None,
            resp_body=resp_body if data else None, duration_ms=duration_ms, error=error,
        )
        return db.get_flow(conn, flow_id)
    detail = _recorded(store)
    if detail["id"] is None:
        agentpolicy.goals.note_lost([dict(method=method, url=target, req_headers=sent_headers, req_body=body)], started)
    if target.startswith("/"):
        agentpolicy.accounts.learn(method, origin + target, sent_headers, body, status, resp_headers)
    detail["session_notes"] = notes
    try:                                                      # as httpsend.render_sent shows it
        detail["sent_raw"] = wire.decode("utf-8")
    except UnicodeDecodeError:
        detail["sent_raw"] = wire.decode("latin-1")
    detail["verbatim"] = True
    detail.update(_host_info(pre))
    return detail


def _repeater_from_raw(raw: str, target: Optional[str]) -> tuple[str, str, list, Optional[bytes]]:
    """Parse a raw request + target into (method, url, headers, body)."""
    method, path, headers, body = tools.parse_request(tools.tidy_request_line(raw))
    scheme, host, port = _repeater_target(target, headers)
    url = tools.resolve_url(scheme, host, port, path)
    body = httpsend.expand_bytes(httpsend.fix_multipart_crlf(headers, body))
    return method, url, headers, (body or None)


def _structured_as_raw(method: str, url: str, headers: list, body: Optional[bytes]) -> Optional[str]:
    """Editor text for a structured Repeater call (None: an unusable URL), so rawrequest.raw_reasons can judge it like
    a hand-typed request. Bytes that are not UTF-8 are U+FFFD here: the call's own body bytes are what is sent."""
    try:
        u = httpx.URL(url)
        text = (body or b"").decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return None
    if u.scheme not in ("http", "https") or not u.host:
        return None
    target = httpsend.raw_target(url).decode("ascii")      # as written, like the httpx path
    lines = [f"{method} {target} HTTP/1.1"]
    if not any(k.lower() == "host" for k, _ in headers):
        lines.append(f"Host: {u.netloc.decode('ascii')}")
    lines += [f"{k}: {v}" for k, v in headers]
    return "\n".join(lines) + "\n\n" + text


def _repeater_plan(reqdata: "RepeaterRequest") -> dict:
    """How ``api_repeater_send`` will send this call (one decision, shared with the agent policy):
    ``{"verbatim": True, "reasons": [...], "reqdata": <effective request>}`` for the byte-for-byte path (plus
    ``"body"``: the exact body bytes of a structured call), else
    ``{"verbatim": False, "method", "url", "headers", "body"}``. Raises HTTPException(400) like the endpoint."""
    if reqdata.raw is not None:
        reasons = rawrequest.raw_reasons(reqdata.raw, reqdata.update_content_length)
        if reasons and reqdata.http2:
            raise HTTPException(400, "HTTP/2 cannot carry this request as written ("
                                + "; ".join(reasons) + "). Use the Raw tab (HTTP/2, malformed) instead.")
        if reasons:
            return {"verbatim": True, "reasons": reasons, "reqdata": reqdata}
        try:
            method, url, headers, body = _repeater_from_raw(reqdata.raw, reqdata.target)
        except (ValueError, httpx.InvalidURL) as exc:
            raise HTTPException(400, str(exc))
    else:
        if not reqdata.url:
            raise HTTPException(400, "url or raw is required")
        method, url = reqdata.method, reqdata.url
        try:
            port_ok = httpsend._port_ok(httpx.URL(url))
        except (httpx.InvalidURL, TypeError):
            port_ok = True                          # not a URL at all: told where it is sent
        if not port_ok:
            raise HTTPException(400, f"port {httpx.URL(url).port} is not 1-65535")
        if reqdata.body_base64 is not None:
            try:
                body = tools.decode_base64(reqdata.body_base64)
            except ValueError as exc:       # binascii.Error, or non-ASCII text
                raise HTTPException(400, f"body_base64 is not valid base64: {exc}")
        elif reqdata.body_text is not None:
            body = reqdata.body_text.encode("utf-8")
        else:
            body = None
        headers = list(reqdata.headers)
        # Same decision as the raw editor: whatever h11 would refuse or rewrite (double Host,
        # absolute-form target, Transfer-Encoding, ...) goes down the byte-for-byte path.
        raw_text = _structured_as_raw(method, url, headers, body)
        if raw_text is not None:
            reasons = rawrequest.raw_reasons(raw_text, reqdata.update_content_length)
            if reasons and reqdata.http2:
                raise HTTPException(400, "HTTP/2 cannot carry this request as written ("
                                    + "; ".join(reasons) + "). Use the Raw tab (HTTP/2, malformed) instead.")
            if reasons:
                pu = httpx.URL(url)
                origin = f"{pu.scheme}://{pu.netloc.decode('ascii')}"
                return {"verbatim": True, "reasons": reasons, "body": body or b"",
                        "reqdata": reqdata.model_copy(update={"raw": raw_text, "target": origin})}
    return {"verbatim": False, "method": method, "url": url, "headers": headers, "body": body}


@router.post("/api/repeater/send")
def api_repeater_send(reqdata: RepeaterRequest):
    # an agent's allow_foreign_host for this send; else what the caller set (a proof replay: the replayed flow's names)
    tok = hostguard.permit(True) if reqdata.allow_foreign_host and netguard.agent_ctx.get() else None
    try:
        with project.bound():
            return _repeater_send(reqdata)
    finally:
        if tok is not None:
            hostguard.reset(tok)


PAGE_SOURCE = "agent-page"            # History source of what a page asked for in the engine's own headless browser


def send_for_page(reqdata: RepeaterRequest) -> dict:
    """One request of a page in the engine's headless browser (``headless``): the Repeater's path, so scope, internal
    addresses, global headers and History are the same. The browser has its own empty session, so no session
    rule, login macro or cookie jar of the user takes part, and the answer's cookies do not reach the jar."""
    with project.bound():
        return _repeater_send(reqdata, PAGE_SOURCE)


def _hop_flows(chain: list[httpx.Response], started: float) -> list[dict]:
    """``_hop_flow`` of a whole chain, each stored with the time its own answer was complete."""
    rows = [_hop_flow(r) for r in chain]
    for row in rows:
        started += row["duration_ms"] / 1000.0
        row["created_at"] = started
    return rows


def _hop_flow(resp: httpx.Response) -> dict:
    """History row (db.insert_flow kwargs) of one response of a followed redirect chain, with its own request."""
    req = resp.request
    u = req.url
    return dict(
        source="repeater", method=req.method, scheme=u.scheme, host=u.host,
        port=u.port or (443 if u.scheme == "https" else 80), path=httpsend.raw_target(str(u)).decode("ascii"),
        url=str(u), http_version=resp.http_version,
        req_headers=[(db.header_text(k), db.header_text(v)) for k, v in req.headers.raw],
        req_body=req.content or None, status_code=resp.status_code, reason=resp.reason_phrase,
        resp_headers=list(resp.headers.multi_items()), resp_body=resp.content,
        duration_ms=resp.elapsed.total_seconds() * 1000.0, error=resp.extensions.get("bw_cut"))


def _repeater_send(reqdata: RepeaterRequest, source: str = "repeater"):
    reqdata, borrowed = agentpolicy.accounts.with_session(reqdata, reqdata.url or "")
    plan = _repeater_plan(reqdata)
    if plan["verbatim"]:
        return _repeater_send_verbatim(plan["reqdata"], plan["reasons"], plan.get("body"), source) | borrowed
    method, url, headers, body = plan["method"], plan["url"], plan["headers"], plan["body"]

    try:
        parsed = httpx.URL(url)
    except httpx.InvalidURL as exc:
        raise TwoLanguageError(400, f"Geçersiz URL: {exc}", f"invalid URL: {exc}")
    _require_scope(parsed.host or "")
    pre = _agent_names_or_403(hostguard.header_names(method, httpsend.raw_target(url).decode("ascii", "replace"),
                                                     headers), parsed.host or "", _url_port(parsed))
    hostguard.clear_last()

    notes: list[str] = []
    if reqdata.http2:
        headers, dropped = httpsend.strip_h2_headers(headers)
        if dropped:
            notes.append("HTTP/2: dropped connection-specific headers: " + ", ".join(dropped))

    started = time.time()
    error: Optional[str] = None
    resp: Optional[httpx.Response] = None
    sent_raw: Optional[str] = None
    sent_url = url
    took: Optional[float] = None       # the request's own time, without a session macro before it
    try:
        with httpx.Client(
            verify=reqdata.verify_tls,
            follow_redirects=reqdata.follow_redirects,
            max_redirects=netguard.max_redirects(),
            timeout=reqdata.timeout,
            http2=reqdata.http2,
            event_hooks={"request": [_scope_hook]},
        ) as client:
            # Same send path as Intruder (CL recomputed), plus session rules
            # (cookie jar / macros) when configured for Repeater.
            resp, sent_req, sent_raw, send_notes = session.send_sync(
                client, tool="repeater", method=method, url=url,
                headers=headers if source == "repeater" else [*headers, (session.KEEP_COOKIE_HEADER, "*")],     # (no session rule, no jar)
                body=body, follow_redirects=reqdata.follow_redirects,
                verify_tls=reqdata.verify_tls, jar=reqdata.use_jar if source == "repeater" else False,
            )
            took = sent_req.extensions.get("bw_elapsed")
            notes += send_notes
            if resp.extensions.get("bw_stream_note"):
                notes.append(resp.extensions["bw_stream_note"])
            # Record what was really sent (global headers, session rules, plugins).
            headers = [(db.header_text(k), db.header_text(v)) for k, v in sent_req.headers.raw]
            body = sent_req.content or None
            sent_url = str(sent_req.url)
            error = resp.extensions.get("bw_cut")      # with the status and the part that arrived, as the proxy stores it
            parsed = sent_req.url
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        took = getattr(exc, "bw_elapsed", took)
    duration_ms = (time.time() - started if took is None else took) * 1000.0

    def store(conn: sqlite3.Connection) -> dict:
        if resp is not None and resp.history:
            # One History row per hop, each request with the response it really got. The reply is the first row (the
            # request the user wrote, and its flow id) showing the last hop's response, as "follow redirects" asks.
            ids = [db.insert_flow(conn, **row) for row in _hop_flows([*resp.history, resp], started)]
            detail, final = db.get_flow(conn, ids[0]), db.get_flow(conn, ids[-1])
            for k in ("http_version", "status_code", "reason", "error", *(f for f in final if f.startswith("resp_"))):
                detail[k] = final[k]
            detail["duration_ms"] = duration_ms
            detail["redirect_flow_ids"] = ids[1:]
        else:
            detail = db.get_flow(conn, db.insert_flow(
                conn,
                source=source,
                method=method,
                scheme=parsed.scheme or "http",
                host=parsed.host or "",
                port=parsed.port or (443 if parsed.scheme == "https" else 80),
                path=httpsend.raw_target(sent_url).decode("ascii"),
                url=sent_url,
                http_version=resp.http_version if resp is not None else None,
                req_headers=headers,
                req_body=body,
                status_code=resp.status_code if resp is not None else None,
                reason=resp.reason_phrase if resp is not None else None,
                # multi_items: keep repeated headers (Set-Cookie) as separate lines.
                resp_headers=list(resp.headers.multi_items()) if resp is not None else None,
                resp_body=resp.content if resp is not None else None,
                duration_ms=duration_ms,
                error=error,
            ))
        return detail
    detail = _recorded(store)
    if detail["id"] is None:
        agentpolicy.goals.note_lost(
            [dict(method=method, url=sent_url, req_headers=headers, req_body=body)] if resp is None or not resp.history
            else _hop_flows([*resp.history, resp], started), started)
    detail["session_notes"] = notes
    detail["sent_raw"] = sent_raw
    detail.update(_host_info(pre))
    return detail | borrowed


# ---------------------------------------------------------------------------
# WebSocket Repeater — new connections with an edited handshake
# ---------------------------------------------------------------------------
WS_REPEATER: dict[str, "wsclient.WsSession"] = {}


class WsRepOpen(BaseModel):
    url: str                                      # ws(s):// or http(s)://
    headers: list[tuple[str, str]] = Field(default_factory=list)
    timeout: float = 15.0


class WsRepSend(BaseModel):
    text: Optional[str] = None
    base64: Optional[str] = None


def _wsrep(sid: str) -> "wsclient.WsSession":
    s = WS_REPEATER.get(sid)
    if s is None:
        raise HTTPException(404, "WebSocket session not found")
    return s


def forget_project() -> None:
    """After a project switch: the connections of the old project are closed, and their messages go with them."""
    old = [WS_REPEATER.pop(sid) for sid in list(WS_REPEATER)]
    if old:                         # (each server is told goodbye: not on the event loop)
        threading.Thread(target=lambda: [s.close() for s in old], name="wsrep-close", daemon=True).start()


@router.post("/api/wsrep/open")
def api_wsrep_open(body: WsRepOpen):
    since = project.generation()
    try:
        host, port, tls, target_ = wsclient.parse_url(body.url)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    _require_scope(host)
    headers = config.apply_to_pairs([(k, v) for k, v in body.headers if k.strip()])
    sess = wsclient.WsSession(body.url, headers, timeout=max(1.0, min(body.timeout, 60.0)))
    started = time.time()
    sess.connect()
    # Keep the most recent sessions only.
    for old in sorted(WS_REPEATER.values(), key=lambda x: x.created)[:-19]:
        old.close()
        WS_REPEATER.pop(old.id, None)
    head = [db.header_text(line) for line in sess.handshake_raw.split(b"\r\n")]
    unsaved: dict = {}
    try:
        with project.recording(since) as (conn, same):
            if same:
                WS_REPEATER[sess.id] = sess
            db.insert_flow(
                conn, source="ws-repeater", method="GET", scheme="https" if tls else "http", host=host, port=port,
                path=target_, url=("https" if tls else "http") + f"://{raw.url_host(host)}:{port}{target_}", http_version="HTTP/1.1",
                req_headers=[(k.strip(tools.HTTP_WS), v.strip(tools.HTTP_WS))
                             for k, c, v in (h.partition(":") for h in head[1:]) if c],
                req_body=None, status_code=sess.status, reason=None,
                resp_headers=sess.response_headers or None, resp_body=None,
                duration_ms=(time.time() - started) * 1000.0, error=sess.error)
    except sqlite3.Error as exc:            # the connection is open all the same
        same, unsaved = not project.changed(since), {"not_stored": str(exc)}
        if same:
            WS_REPEATER[sess.id] = sess
    if not same:                    # it was opened for the project that is closed now
        sess.close()
        return {**sess.summary(), "project_changed": True}
    return {**sess.summary(), **unsaved}


@router.post("/api/wsrep/{sid}/send")
def api_wsrep_send(sid: str, body: WsRepSend):
    sess = _wsrep(sid)
    _require_scope(sess.host)       # the scope may have changed since the connection was opened
    try:
        data = tools.decode_base64(body.base64) if body.base64 is not None else None
    except ValueError as exc:
        raise HTTPException(400, f"Geçersiz base64: {exc}")
    try:
        if data is not None:
            sess.send(data, binary=True)
        else:
            sess.send(body.text or "")
    except (ConnectionError, OSError, ValueError) as exc:
        raise HTTPException(409, f"{type(exc).__name__}: {exc}")
    return {"ok": True}


@router.get("/api/wsrep/{sid}")
def api_wsrep_get(sid: str, since: int = 0):
    return _wsrep(sid).summary(max(0, since))


@router.post("/api/wsrep/{sid}/close")
def api_wsrep_close(sid: str):
    sess = _wsrep(sid)
    sess.close()
    return sess.summary()


# Repeater tabs are kept in the DB (and so in .bwproj project files), like Burp.
REPEATER_TABS_MAX = 16 * 1024 * 1024     # bytes of JSON


class RepeaterTabs(BaseModel):
    tabs: list[dict] = Field(default_factory=list)
    active_id: Optional[int] = None
    seq: int = 0
    # What the tabs were read with (GET). Given: a PUT over another project's tabs, or over tabs another window has saved
    # meanwhile, is refused. Not given: stored as they are.
    project: Optional[str] = None
    rev: Optional[int] = None


def _repeater_state(conn) -> dict:
    state = db.get_ui_state(conn, "repeater")
    if not isinstance(state, dict):
        state = {"tabs": [], "active_id": None, "seq": 0}
    rev = state.get("rev")          # (from a project file it can be anything; the page reads integers up to 2**53)
    return {**state, "rev": rev if type(rev) is int and 0 <= rev < 2 ** 52 else 0}


@router.get("/api/repeater/tabs")
def api_repeater_tabs_get():
    conn = db.connect()
    try:
        db.project_load(conn)
        conn.execute("BEGIN")                   # the tabs and the id of one and the same project
        out = {**_repeater_state(conn), "project": db.project_load(conn)}
        conn.execute("COMMIT")
        return out
    finally:
        conn.close()


@router.put("/api/repeater/tabs")
def api_repeater_tabs_put(state: RepeaterTabs):
    data = state.model_dump(exclude={"project", "rev"})
    text = json.dumps(data, ensure_ascii=False)
    if db._SURROGATES.search(text):         # half of an emoji (a text cut there) has no UTF-8 form
        text = db._SURROGATES.sub("\ufffd", text)
        data = json.loads(text)
    if len(text.encode("utf-8")) > REPEATER_TABS_MAX:
        raise HTTPException(413, "Repeater tabs are too large to store")
    conn = db.connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        if state.project is not None and state.project != db.project_load(conn):
            raise other_project()
        rev = _repeater_state(conn)["rev"]
        if state.rev is not None and state.rev != rev:
            raise TwoLanguageError(409, "Repeater sekmelerini bu arada başka bir pencere kaydetti",
                                   "Another window has saved the Repeater tabs meanwhile")
        db.set_ui_state(conn, "repeater", {**data, "rev": rev + 1})
        conn.execute("COMMIT")
    finally:
        conn.close()            # (an open transaction is rolled back)
    return {"ok": True} if state.rev is None else {"ok": True, "rev": rev + 1}
