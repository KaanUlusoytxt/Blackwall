"""The SINGLE shared request-send path for Repeater and Intruder.

Both tools build the same httpx request from the same (method, url, headers, body)
input, so the bytes sent are identical. Intruder only substitutes the payload and
parses the raw request, then calls this module.

Rules (identical for both tools):
  * Content-Length is recomputed from the REAL body length after the payload is
    substituted (any stale incoming Content-Length is dropped).
  * Other headers and their order are preserved; Host is added by httpx if missing.
"""
from __future__ import annotations

import base64
import codecs
import contextvars
import functools
import json
import re
import time
from http.cookiejar import DefaultCookiePolicy
from typing import Callable, Optional, Union

import httpcore
import httpx

from blackwall import db

# Most bytes read off the wire for one response; past it the connection is dropped and
# what arrived is kept (with a note). The decoded body is capped at db.MAX_DECODED_BODY.
MAX_WIRE_BODY = 64 * 1024 * 1024

# Headers httpx adds on its own. They are sent only when the user's request has them
# (Burp sends what you wrote: deleting User-Agent must not resend "python-httpx").
_HTTPX_DEFAULT_HEADERS = ("accept", "accept-encoding", "connection", "user-agent")

# HTTP/2 forbids connection-specific headers (RFC 9113 §8.2.2); h2 refuses to send them.
H2_CONNECTION_HEADERS = ("connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade")

_ORIGIN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*")


def raw_target(url: str) -> bytes:
    """The request-target exactly as written in ``url`` (path + query).

    httpx would remove dot segments (``/a/../../etc/passwd`` → ``/etc/passwd``) and
    percent-encode characters such as ``<"'>`` — fatal for path traversal, XSS and
    parser-differential tests. Here only bytes that cannot appear in a request line
    at all (whitespace, control characters, non-ASCII) are percent-encoded.
    """
    m = _ORIGIN_RE.match(url)
    rest = url[m.end():] if m else url
    if not rest:
        rest = "/"
    elif rest[0] in "?#":
        rest = "/" + rest
    out = bytearray()
    for b in rest.encode("utf-8"):
        if b <= 0x20 or b >= 0x7F:
            out += b"%%%02X" % b
        else:
            out.append(b)
    return bytes(out)


# Binary data inside a text editor (Repeater): {{hex:89504e47...}} and {{b64:iVBORw0...}}
# are replaced by their bytes when the request is sent (whitespace inside is ignored).
_BYTES_MARK = re.compile(rb"\{\{(hex|b64):([0-9A-Za-z+/=\s]*)\}\}")


def expand_bytes(body: Optional[bytes]) -> Optional[bytes]:
    if not body or b"{{" not in body:
        return body

    def sub(m: "re.Match[bytes]") -> bytes:
        data = re.sub(rb"\s+", b"", m.group(2))
        try:
            if m.group(1) == b"hex":
                return bytes.fromhex(data.decode("ascii"))
            return base64.b64decode(data + b"=" * (-len(data) % 4), validate=True)
        except ValueError:
            return m.group(0)       # not valid hex/base64: leave the text as written
    return _BYTES_MARK.sub(sub, body)


def strip_h2_headers(headers: list[tuple[str, str]]) -> tuple[list[tuple[str, str]], list[str]]:
    """Drop headers HTTP/2 forbids; returns (headers, dropped names)."""
    dropped = [k for k, _ in headers if k.lower() in H2_CONNECTION_HEADERS]
    return [(k, v) for k, v in headers if k.lower() not in H2_CONNECTION_HEADERS], dropped


def fix_multipart_crlf(headers: list[tuple[str, str]], body: Optional[bytes]) -> Optional[bytes]:
    """Browsers turn CRLF into LF inside a textarea; multipart needs CRLF back."""
    ctype = next((v for k, v in headers if k.lower() == "content-type"), "")
    if body and "multipart/" in ctype.lower() and b"\r\n" not in body:
        return body.replace(b"\n", b"\r\n")
    return body


class RawTargetURL(httpx.URL):
    """An httpx.URL whose request-target (``raw_path``) is sent verbatim.

    httpx's transports build the request line (HTTP/1.1) and ``:path`` (HTTP/2)
    from ``url.raw_path``; host, port and scheme still come from the parsed URL,
    so connection, TLS/SNI, proxies, scope checks and redirects work as before.
    """

    def __init__(self, url: Union[str, httpx.URL], target: bytes) -> None:
        super().__init__(url)
        self._bw_target = target

    @property
    def raw_path(self) -> bytes:  # type: ignore[override]
        return self._bw_target

    def __str__(self) -> str:
        origin = f"{self.scheme}://{self.netloc.decode('ascii')}"
        return origin + self._bw_target.decode("ascii")

    def __repr__(self) -> str:
        return f"RawTargetURL({str(self)!r})"


def recompute_headers(
    headers: list[tuple[str, str]], body: Optional[bytes]
) -> list[tuple[str, str]]:
    """Drop stale Content-Length; add the real length when the body is non-empty."""
    out = [(k, v) for k, v in headers if k.lower() != "content-length"]
    if body:
        out.append(("Content-Length", str(len(body))))
    return out


def request_wire_bytes(req: httpx.Request) -> bytes:
    """Produce the FULL wire byte sequence for an httpx request.

    The exact form httpcore sends over HTTP/1.1: request line, headers in
    `req.headers.raw` order, blank line, body. So when Race writes these bytes to
    a raw socket they are byte-identical to what Repeater (httpx) sends.
    """
    target = req.url.raw_path  # bytes: path?query (origin-form)
    out = bytearray()
    out += req.method.encode("ascii") + b" " + target + b" HTTP/1.1\r\n"
    # httpcore puts the Host header first on the wire; reproduce the same order.
    raw_headers = list(req.headers.raw)
    host = [(k, v) for k, v in raw_headers if k.lower() == b"host"]
    rest = [(k, v) for k, v in raw_headers if k.lower() != b"host"]
    for k, v in host + rest:
        out += k + b": " + v + b"\r\n"
    out += b"\r\n"
    out += req.content or b""
    return bytes(out)


def render_sent(req: httpx.Request) -> str:
    """Render the request httpx will send as raw text (for debugging/display)."""
    wire = request_wire_bytes(req)
    try:
        return wire.decode("utf-8")
    except UnicodeDecodeError:
        return wire.decode("latin-1")


def stateless(client: Union[httpx.Client, httpx.AsyncClient]) -> None:
    """Make the client forget cookies: it neither stores Set-Cookie nor adds remembered cookies.
    A tool client is shared by many requests (authz low / unauth replays, intruder payloads), so a
    cookie one response set must never ride on a later request. Cookies are only what the request
    itself carries (Blackwall's own session jar merges into the headers, not into the client).

    The client also stops throwing away a 3xx whose Location httpx cannot turn into a request: httpx builds the
    next request even when redirects are off (see ``_client_redirect``)."""
    jar = client.cookies.jar
    if getattr(jar, "_bw_stateless", False):
        return
    jar.set_policy(DefaultCookiePolicy(allowed_domains=[]))
    jar.clear()
    jar._bw_stateless = True
    client._build_redirect_request = functools.partial(_client_redirect, client)


def _client_redirect(client, request: httpx.Request, response: httpx.Response) -> httpx.Request:
    """httpx's own redirect request, but never an exception. httpx calls this for every 3xx with a Location, also
    when it does not follow it, and an error (``javascript:``, ``data:``, a bad port ...) would drop the response the
    tester is looking for. ``send_sync`` / ``send_async`` follow redirects themselves and never use the result."""
    try:
        return type(client)._build_redirect_request(client, request, response)
    except Exception:  # noqa: BLE001 - whatever the target wrote in Location, its answer is kept
        return request


def header_bytes(headers: list[tuple[str, str]]) -> list[tuple[bytes, bytes]]:
    """Header text as the bytes to send, by the one rule of ``db.wire_bytes`` (also the verbatim path's and
    Intercept's): UTF-8, and the exact bytes of a header History recorded. httpx itself refuses any non-ASCII text."""
    from blackwall import db
    return [(db.wire_bytes(k), db.wire_bytes(v)) for k, v in headers]


def _port_ok(url: httpx.URL) -> bool:
    """The resolver takes a port above 65535 modulo 65536: the request would go to another port than the one named."""
    return url.port is None or 1 <= url.port <= 65535


def build_request(
    client: Union[httpx.Client, httpx.AsyncClient],
    *,
    method: str,
    url: str,
    headers: list[tuple[str, str]],
    body: Optional[bytes],
    tool: str = "tool",
) -> tuple[httpx.Request, str]:
    """Shared setup: recompute CL, build the httpx Request, render the raw text to send.

    Returns (request, sent_raw). Sending (sync/async) is up to the caller, but the
    prepared Request is byte-identical for both tools.
    """
    stateless(client)
    final_headers = recompute_headers(headers, body)
    # Add the configured global (researcher) headers to every outgoing request,
    # overwriting any existing header with the same name.
    from blackwall import config
    final_headers = config.apply_to_pairs(final_headers)
    changed = False
    # Plugins (on_request) see the final request and may change it.
    from blackwall import plugins
    asked_url = url
    method, url, final_headers, body, changed = plugins.run_request(tool, method, url, final_headers, body)
    if changed:
        final_headers = recompute_headers(final_headers, body)
    url_changed = url != asked_url
    from blackwall import netguard
    if netguard.agent_ctx.get() and any(k.strip().lower() == "host" and not v.isascii() for k, v in final_headers):
        # hostguard judges the bytes on the wire one way; a server may read non-ASCII ones as another name
        raise ValueError("an agent request cannot carry a non-ASCII Host header; request not sent")
    # httpx refuses some bytes in a URL (tab, raw control characters); hand it the
    # already-sanitised target, then put the verbatim target back on the request.
    target = raw_target(url)
    m = _ORIGIN_RE.match(url)
    req = client.build_request(
        method,
        (m.group(0) + target.decode("ascii")) if m else url,
        headers=header_bytes(final_headers),
        content=(body if body else None),
    )
    if not _port_ok(req.url):
        raise ValueError(f"port {req.url.port} is not 1-65535; request not sent")
    # Send the request-target as written (no dot-segment removal, no re-encoding).
    req.url = RawTargetURL(req.url, target)
    req.method = method        # as written ("get", "pOST"): httpx makes it upper case, but methods are case-sensitive
    # Do not add httpx's own default headers the user did not write.
    written = {k.lower() for k, _ in final_headers}
    for name in _HTTPX_DEFAULT_HEADERS:
        if name not in written and name in req.headers:
            del req.headers[name]
    if changed:
        req.extensions["bw_plugins_changed"] = True   # lets callers record what was really sent
        req.extensions["bw_plugins_url"] = url_changed
    req.extensions["bw_tool"] = tool                  # the rate limit applies per tool kind
    return req, render_sent(req)


# ---------------------------------------------------------------------------
# Reading responses: server-sent event streams (MCP "Streamable HTTP")
# ---------------------------------------------------------------------------
# An MCP server may answer a JSON-RPC POST with an event stream that it keeps
# open. Reading "until the server closes" would hang until the timeout and then
# lose everything; instead the stream is read until the JSON-RPC response for
# the request's id has arrived (or it ends / times out, keeping what came).
def _rpc_id(body: Optional[bytes]):
    if not body or not body.lstrip().startswith(b"{"):
        return None
    try:
        msg = json.loads(body)
    except ValueError:
        return None
    return msg.get("id") if isinstance(msg, dict) else None


def sse_has_response(data: bytes, rpc_id) -> bool:
    """True when an event in ``data`` is the JSON-RPC result/error for ``rpc_id``."""
    for event in re.split(rb"\r?\n\r?\n", data):
        payload = b"\n".join(ln[5:].lstrip(b" ") for ln in event.splitlines() if ln.startswith(b"data:"))
        if not payload:
            continue
        try:
            msg = json.loads(payload)
        except ValueError:
            continue
        for m in (msg if isinstance(msg, list) else [msg]):
            if isinstance(m, dict) and m.get("id") == rpc_id and ("result" in m or "error" in m):
                return True
    return False


def _is_stream(resp: httpx.Response) -> bool:
    return "text/event-stream" in resp.headers.get("content-type", "").lower()


def _usable_charset(resp: httpx.Response) -> None:
    """``resp.text`` must never raise, else one response header makes the whole answer unreadable. A charset that
    cannot decode this body is read as UTF-8 with replacement (what httpx does for an unknown one): Python's codecs
    that are no charsets (hex, zlib, rot13, undefined, idna ...), or UTF-16 without a byte order mark."""
    declared = resp.charset_encoding
    if declared is None:
        return
    try:
        info = codecs.lookup(declared)
        if info.name in ("utf-8", "ascii", "iso8859-1", "cp1252"):
            return                                    # never raise with errors="replace"
        ok = getattr(info, "_is_text_encoding", True) and info.name not in ("idna", "punycode")
        if ok:
            resp.text                                 # noqa: B018 - decoded once, httpx keeps the result
            return
    except Exception:  # noqa: BLE001 - unknown, or it cannot read this body
        pass
    resp.encoding = "utf-8"


def _finish(resp: httpx.Response, chunks: list, note: Optional[str]) -> None:
    # httpx keeps a read body in ``_content`` (what Response.read() itself sets).
    resp._content = b"".join(chunks)
    _usable_charset(resp)
    if note:
        resp.extensions["bw_stream_note"] = note


def _set_body(resp: httpx.Response, raw: bytes, note: Optional[str] = None) -> None:
    """Decode the body as Content-Encoding says; if that fails, keep the raw bytes.

    A server may send ``Content-Encoding: gzip`` over a body that is not gzip (seen on a
    real lab's SSRF stock check). httpx would raise and the whole response would be
    lost; a proxy tool must show what arrived instead. Decoding is bounded: a body that
    expands past db.MAX_DECODED_BODY is cut there (a compression bomb cannot exhaust memory).
    Encodings httpx does not know are skipped, as httpx itself does.
    """
    notes = [note] if note else []
    enc = resp.headers.get("content-encoding", "")
    known = [e.strip().lower() for e in enc.split(",") if e.strip().lower() in db.SUPPORTED_ENCODINGS]
    body = raw
    if raw and known:
        try:
            body, truncated = db.decode_bounded(raw, ", ".join(known))
            if truncated:
                notes.append(f"body too large to decode in full: decoded body truncated at {db.MAX_DECODED_BODY} bytes")
        except Exception as exc:  # noqa: BLE001 — any decoder error: show the wire bytes
            body = raw
            notes.append(f"Content-Encoding: {enc} could not be decoded ({type(exc).__name__}); raw body shown")
    resp._content = body
    _usable_charset(resp)
    if notes:
        resp.extensions["bw_stream_note"] = "; ".join(notes)


def _wire_note() -> str:
    return f"body truncated: more than {MAX_WIRE_BODY} bytes on the wire; connection dropped, showing what arrived"


# httpx's timeout is per read: a server that sends a byte now and then keeps a response open for good. A body that is
# endless by its type is read for the request's timeout, any other for a multiple of it (a slow download is no fault).
_ENDLESS_TYPES = ("text/event-stream", "multipart/x-mixed-replace")
BODY_MIN_S, BODY_TIMEOUTS = 60.0, 4.0
CANCEL_GRACE_S = 1.0        # a response that was nearly complete when its job was cancelled is still taken


class _ReadLimit:
    """When to stop reading a body that keeps coming, asked after each chunk (a silent one ends by httpx's timeout).
    ``should_send``: the job's "still running"."""

    def __init__(self, resp: httpx.Response, should_send: Optional[Callable[[], bool]] = None) -> None:
        ext = resp._request.extensions if resp._request is not None else {}
        timeout = (ext.get("timeout") or {}).get("read")
        ctype = resp.headers.get("content-type", "").lower()
        if timeout is not None and not any(t in ctype for t in _ENDLESS_TYPES):
            timeout = max(BODY_MIN_S, BODY_TIMEOUTS * timeout)
        self.resp, self.seconds, self.should_send = resp, timeout, should_send
        self.keeps_part = ext.get("bw_tool") == "repeater"     # Repeater shows what arrived; elsewhere it is an error
        self.started = time.monotonic()

    def reached(self) -> Optional[str]:
        took = time.monotonic() - self.started
        if self.seconds is not None and took >= self.seconds:
            return f"not complete after {self.seconds:g} s"
        if self.should_send is not None and took >= CANCEL_GRACE_S and not self.should_send():
            return "cancelled while it was read"
        return None

    def cut(self, why: str) -> str:
        """The note for a response that is only shown in part (proofs and retests look for "truncated")."""
        note = self.resp.extensions["bw_cut"] = f"response truncated: {why}; showing what arrived"
        return note


def part_only(resp: httpx.Response) -> Optional[str]:
    """Why this answer is no evidence for a tool that compares answers: where its body stops is chance (cut off, the
    job was cancelled, or a stream that never paused). A stream that fell silent is judged by what it sent."""
    return resp.extensions.get("bw_cut") or resp.extensions.get("bw_never_silent")


# The head of a response has the same total limit: a server that sends a header line now and then never lets a single
# read time out. httpcore has no such limit; its "trace" hook tells when it waits for the head and hands over each
# new connection, whose reads are then bounded.
_head_until: contextvars.ContextVar[Optional[float]] = contextvars.ContextVar("bw_head_until", default=None)
# Called when the head of an answer is there and its body is not (``headless``: a stream has begun for a page then).
head_came: contextvars.ContextVar[Optional[Callable[[], None]]] = contextvars.ContextVar("bw_head_came", default=None)


def _bound_reads(stream, is_async: bool) -> None:
    read = stream.read

    def left(timeout: Optional[float]) -> Optional[float]:
        until = _head_until.get()
        if until is None:
            return timeout
        rest = until - time.monotonic()
        if rest <= 0:
            raise httpcore.ReadTimeout("the response headers were not complete in time")
        return rest if timeout is None else min(timeout, rest)

    async def read_async(max_bytes: int, timeout: Optional[float] = None) -> bytes:
        return await read(max_bytes, left(timeout))
    stream.read = read_async if is_async else lambda max_bytes, timeout=None: read(max_bytes, left(timeout))


def _limit_head(req: httpx.Request, is_async: bool) -> None:
    timeout = (req.extensions.get("timeout") or {}).get("read")
    if timeout is None:
        return
    limit = max(BODY_MIN_S, BODY_TIMEOUTS * timeout)

    def trace(name: str, info: dict) -> None:
        if ".receive_response_headers." in name:
            _head_until.set(time.monotonic() + limit if name.endswith(".started") else None)
            if name.endswith(".complete") and (tell := head_came.get()):
                tell()
        elif name.endswith((".connect_tcp.complete", ".start_tls.complete")) and info.get("return_value") is not None:
            _bound_reads(info["return_value"], is_async)

    async def trace_async(name: str, info: dict) -> None:
        trace(name, info)
    req.extensions["trace"] = trace_async if is_async else trace


def _read_raw_sync(resp: httpx.Response) -> tuple[bytes, Optional[str]]:
    chunks, total, limit = [], 0, _ReadLimit(resp)
    try:
        for chunk in resp.iter_raw():
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_WIRE_BODY:
                return b"".join(chunks)[:MAX_WIRE_BODY], _wire_note()
            if (why := limit.reached()) and resp.headers.get("content-length") != str(total):
                return b"".join(chunks), limit.cut(why)
    except httpx.TransportError as exc:
        if not limit.keeps_part:
            raise
        return b"".join(chunks), limit.cut(f"{type(exc).__name__}: {exc}")
    return b"".join(chunks), None


async def _read_raw_async(resp: httpx.Response,
                          should_send: Optional[Callable[[], bool]] = None) -> tuple[bytes, Optional[str]]:
    chunks, total, limit = [], 0, _ReadLimit(resp, should_send)
    try:
        async for chunk in resp.aiter_raw():
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_WIRE_BODY:
                return b"".join(chunks)[:MAX_WIRE_BODY], _wire_note()
            if (why := limit.reached()) and resp.headers.get("content-length") != str(total):
                return b"".join(chunks), limit.cut(why)
    except httpx.TransportError as exc:
        if not limit.keeps_part:
            raise
        return b"".join(chunks), limit.cut(f"{type(exc).__name__}: {exc}")
    return b"".join(chunks), None


def _stream_too_large(chunks: list) -> bool:
    return sum(len(c) for c in chunks) > db.MAX_DECODED_BODY


_STREAM_OPEN = "event stream: still open at the timeout; showing what arrived"
_STREAM_TOO_LARGE = "event stream: body too large; truncated"


class _StreamBody:
    """An event stream's body, read from the wire: decoded as Content-Encoding says while that works; if decoding
    fails, the wire bytes are kept and shown with a note (as ``_set_body`` does for a plain body) instead of
    httpx's DecodingError losing the whole response."""

    def __init__(self, resp: httpx.Response) -> None:
        self.enc = resp.headers.get("content-encoding", "")
        self.decoder = resp._get_content_decoder()   # the decoder httpx's own iter_bytes uses
        self.raw: list[bytes] = []
        self.decoded: list[bytes] = []
        self.failed: Optional[str] = None

    def add(self, chunk: bytes) -> None:
        self.raw.append(chunk)
        if self.failed is None:
            try:
                out = self.decoder.decode(chunk)
            except httpx.DecodingError as exc:
                self.failed = type(exc).__name__
            else:
                if out:
                    self.decoded.append(out)

    @property
    def chunks(self) -> list[bytes]:
        return self.raw if self.failed else self.decoded

    def finish(self, resp: httpx.Response, note: Optional[str]) -> None:
        if self.failed is None:
            try:
                tail = self.decoder.flush()
            except httpx.DecodingError as exc:
                self.failed = type(exc).__name__
            else:
                if tail:
                    self.decoded.append(tail)
        if self.failed:
            bad = f"Content-Encoding: {self.enc} could not be decoded ({self.failed}); raw body shown"
            note = f"{note}; {bad}" if note else bad
        _finish(resp, self.chunks, note)


# ---------------------------------------------------------------------------
# Sending, redirects included
# ---------------------------------------------------------------------------
class SendCancelled(Exception):
    """The caller's ``should_send`` said no after the rate-limit wait: the request was not sent."""


class _NoAuth(httpx.Auth):
    """Followed hops: credentials written in a Location are not turned into an Authorization header."""


def _next_hop(client: Union[httpx.Client, httpx.AsyncClient], req: httpx.Request, resp: httpx.Response,
              cookies) -> Optional[httpx.Request]:
    """The request that follows ``resp``'s redirect, or None: no redirect, or a Location that is not a usable
    http(s) URL (then the 3xx is the final response, with a note). Method, body and header rules are httpx's own;
    the Cookie header is built by ``session.HopCookies``, since the client keeps no cookies (``stateless``)."""
    if not resp.has_redirect_location:
        return None
    cookies.observe(resp)
    try:
        nxt = type(client)._build_redirect_request(client, req, resp)
        usable = (nxt.url.scheme in ("http", "https") and bool(nxt.url.raw_host.decode("ascii").encode("idna"))
                  and _port_ok(nxt.url))
        nxt.url = nxt.url.copy_with(fragment=None)        # never sent: History shows the hop as it went out
    except Exception:  # noqa: BLE001 - any error means httpx cannot go there
        usable = False
    if not usable:
        resp.extensions["bw_redirect_note"] = "redirect not followed: its Location is not a usable http(s) URL"
        return None
    if nxt.method == req.method.upper():
        nxt.method = req.method        # as written (see build_request)
    nxt.read()         # keep the body readable (History); it is in memory already
    headers = [(k, v) for k, v in nxt.headers.raw if k.lower() != b"cookie"]
    value = cookies.header_for(nxt.url)
    if value:
        headers.append((b"Cookie", value))
    from blackwall import authz
    from blackwall.agentpolicy import accounts
    if accounts.mine() and authz.origin_of(str(nxt.url)) != authz.origin_of(str(req.url)):
        drop, in_body = accounts.leaves([(k.decode("latin-1"), v.decode("latin-1")) for k, v in headers], nxt.content)
        if in_body:
            resp.extensions["bw_redirect_note"] = "redirect not followed: it would take a value of the account's session to another origin"
            return None
        headers = [(k, v) for k, v in headers if k.decode("latin-1").lower() not in drop]
    if why := _agent_must_ask(req, nxt, headers):
        resp.extensions["bw_redirect_note"] = f"redirect not followed: {why}; send that one as a call of its own"
        return None
    nxt.headers = httpx.Headers(headers)
    return nxt


def _agent_must_ask(req: httpx.Request, nxt: httpx.Request, headers: list) -> Optional[str]:
    """Why this hop of an agent's request needs an approval of its own (``unsafe_methods``, ``account_change``), or None. The
    approval of the first request covers that one only. A macro's steps are the human's."""
    from blackwall import agentpolicy, netguard
    if not netguard.agent_ctx.get() or req.extensions.get("bw_tool") == "macro":
        return None
    pairs = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in headers]
    url, rules = nxt.url, agentpolicy.policy()["approval"]
    found = agentpolicy.inspect(nxt.method, f"{url.scheme}://{url.netloc.decode('ascii')}", (str(url), pairs, nxt.content))
    if rules["unsafe_methods"] != "allow" and (agentpolicy.method_is_unsafe(nxt.method) or agentpolicy.override_unsafe(pairs) or found.changes):
        return "it would repeat a state-changing request at an address nobody approved"
    does = agentpolicy.account_change(found, pairs) if rules["account_change"] != "allow" else ()
    return f"that request {' and '.join(does)}, and nobody approved it" if does else None


def _too_many(client, history: list, nxt: httpx.Request) -> None:
    if len(history) > client.max_redirects:
        raise httpx.TooManyRedirects("Exceeded maximum allowed redirects.", request=nxt)


def _received(req: httpx.Request, history: list[httpx.Response], exc: Exception) -> Optional[httpx.Response]:
    """The last response of a chain whose next hop failed (refused, no connection, redirect limit), with a note.
    Only for Repeater, which shows what arrived; for the other tools (job rows, macros) a broken chain is an error."""
    if not history or req.extensions.get("bw_tool") != "repeater":
        return None
    history[-1].extensions["bw_redirect_note"] = f"redirect not completed: {type(exc).__name__}: {exc}"
    return history[-1]


def redirect_note(resp: httpx.Response) -> Optional[str]:
    """What a followed chain did (``302 /a -> 200 /b``; no query strings, they may carry secrets), and why it ended
    early; None when there was no redirect to tell about."""
    notes = []
    if resp.history:
        first, shown = resp.history[0].request.url, []
        for r in [*resp.history, resp]:
            u = r.request.url
            origin = "" if u.netloc == first.netloc and u.scheme == first.scheme else \
                f"{u.scheme}://{u.host}" + (f":{u.port}" if u.port else "")
            path = u.raw_path.split(b"?", 1)[0].decode("ascii", "replace")
            shown.append(f"{r.status_code} {origin}{path}")
        notes.append("redirects followed: " + " -> ".join(shown))
    notes += [f"{r.status_code} hop: {r.extensions['bw_cut']}" for r in resp.history if r.extensions.get("bw_cut")]
    if resp.extensions.get("bw_redirect_note"):
        notes.append(resp.extensions["bw_redirect_note"])
    return "; ".join(notes) or None


def _read_sync(req: httpx.Request, resp: httpx.Response) -> httpx.Response:
    try:
        if not _is_stream(resp):
            _set_body(resp, *_read_raw_sync(resp))
            return resp
        rpc_id, body, note = _rpc_id(req.content), _StreamBody(resp), None
        limit = _ReadLimit(resp)
        try:
            for chunk in resp.iter_raw():
                body.add(chunk)
                if _stream_too_large(body.chunks):
                    note = _STREAM_TOO_LARGE
                    break
                if rpc_id is not None and sse_has_response(b"".join(body.chunks), rpc_id):
                    note = "event stream: stopped after the JSON-RPC response"
                    break
                if limit.reached():
                    note = resp.extensions["bw_never_silent"] = _STREAM_OPEN
                    break
        except httpx.TimeoutException:
            note = _STREAM_OPEN
        except httpx.TransportError as exc:
            if not limit.keeps_part:
                raise
            note = "event stream: " + limit.cut(f"{type(exc).__name__}: {exc}")
        body.finish(resp, note)
        return resp
    finally:
        resp.close()


async def _read_async(req: httpx.Request, resp: httpx.Response,
                      should_send: Optional[Callable[[], bool]] = None) -> httpx.Response:
    """Async twin of _read_sync."""
    try:
        if not _is_stream(resp):
            _set_body(resp, *(await _read_raw_async(resp, should_send)))
            return resp
        rpc_id, body, note = _rpc_id(req.content), _StreamBody(resp), None
        limit = _ReadLimit(resp, should_send)
        try:
            async for chunk in resp.aiter_raw():
                body.add(chunk)
                if _stream_too_large(body.chunks):
                    note = _STREAM_TOO_LARGE
                    break
                if rpc_id is not None and sse_has_response(b"".join(body.chunks), rpc_id):
                    note = "event stream: stopped after the JSON-RPC response"
                    break
                if why := limit.reached():
                    if why.startswith("cancelled"):
                        note = "event stream: " + limit.cut(why)
                    else:
                        note = resp.extensions["bw_never_silent"] = _STREAM_OPEN
                    break
        except httpx.TimeoutException:
            note = _STREAM_OPEN
        except httpx.TransportError as exc:
            if not limit.keeps_part:
                raise
            note = "event stream: " + limit.cut(f"{type(exc).__name__}: {exc}")
        body.finish(resp, note)
        return resp
    finally:
        await resp.aclose()


def send_sync(client: httpx.Client, req: httpx.Request, follow_redirects: bool) -> httpx.Response:
    """client.send that reads event streams up to the JSON-RPC response.

    Automated tools wait for their host's rate-limit slot first, for every redirect hop too; the waits are summed
    in the first request's ``extensions["bw_rate_wait"]`` so response timings can leave them out.

    Redirects are followed here, one ``client.send`` per hop, so the client's request hooks (scope, budget) run for
    every hop. ``resp.history`` holds the earlier responses, each read and with its own ``request``.
    ``req.extensions["bw_cookies"]``: cookie rows a later hop may need (``session.HopCookies``).
    A later hop that fails: see ``_received``."""
    from blackwall import ratelimit, session
    tool = req.extensions.get("bw_tool", "tool")
    req.extensions["bw_rate_wait"] = ratelimit.wait_sync(req.url.host, tool)
    stateless(client)
    cookies = session.HopCookies(req) if follow_redirects else None
    history: list[httpx.Response] = []
    first = req
    while True:
        try:
            if history:
                _too_many(client, history, req)
                first.extensions["bw_rate_wait"] += ratelimit.wait_sync(req.url.host, tool)
            _limit_head(req, False)
            resp = client.send(req, follow_redirects=False, stream=True, **({"auth": _NoAuth()} if history else {}))
            resp.history = list(history)
            try:
                nxt = _next_hop(client, req, resp, cookies) if follow_redirects else None
                if nxt is None:
                    return _read_sync(req, resp)
                _set_body(resp, *_read_raw_sync(resp))
            finally:
                resp.close()
        except Exception as exc:
            if (got := _received(first, history, exc)) is None:
                raise
            return got
        history.append(resp)
        req = nxt


async def send_async(client: httpx.AsyncClient, req: httpx.Request, follow_redirects: bool,
                     should_send: Optional[Callable[[], bool]] = None) -> httpx.Response:
    """Async twin of send_sync. ``should_send`` is asked after the rate-limit wait, right before the request goes
    out: False raises ``SendCancelled``. Before a redirect hop, False ends the chain at the 3xx."""
    from blackwall import ratelimit, session
    first, tool = req, req.extensions.get("bw_tool", "tool")
    ratelimit.should_send.set(should_send)       # a cancelled job stops waiting and takes no slot
    req.extensions["bw_rate_wait"] = await ratelimit.wait_async(req.url.host, tool)
    if should_send is not None and not should_send():
        raise SendCancelled("cancelled before the request was sent")
    stateless(client)
    cookies = session.HopCookies(req) if follow_redirects else None
    history: list[httpx.Response] = []
    while True:
        _limit_head(req, True)
        resp = await client.send(req, follow_redirects=False, stream=True,
                                 **({"auth": _NoAuth()} if history else {}))
        resp.history = list(history)
        try:
            nxt = _next_hop(client, req, resp, cookies) if follow_redirects else None
            if nxt is not None:
                _set_body(resp, *(await _read_raw_async(resp, should_send)))
        except BaseException:
            await resp.aclose()
            raise
        if nxt is None:
            return await _read_async(req, resp, should_send)
        await resp.aclose()
        _too_many(client, [*history, resp], nxt)
        first.extensions["bw_rate_wait"] += await ratelimit.wait_async(nxt.url.host, tool)
        if should_send is not None and not should_send():
            resp.extensions["bw_redirect_note"] = "redirect not followed: cancelled"
            return resp
        history.append(resp)
        req = nxt
