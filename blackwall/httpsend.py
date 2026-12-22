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
import functools
import json
import re
from http.cookiejar import DefaultCookiePolicy
from typing import Callable, Optional, Union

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
    """Header text as the bytes to send: the rule of the verbatim path (``rawrequest.build_wire``), so ``é`` is the
    same byte from every tool. Latin-1 when all of the head fits in it (which also gives back the exact bytes of a
    request History recorded), else UTF-8. httpx itself refuses any non-ASCII text."""
    try:
        return [(k.encode("latin-1"), v.encode("latin-1")) for k, v in headers]
    except UnicodeEncodeError:
        return [(k.encode("utf-8", "surrogateescape"), v.encode("utf-8", "surrogateescape")) for k, v in headers]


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
    method, url, final_headers, body, changed = plugins.run_request(tool, method, url, final_headers, body)
    if changed:
        final_headers = recompute_headers(final_headers, body)
    from blackwall import netguard
    if netguard.agent_ctx.get() and any(k.strip().lower() == "host" and not v.isascii() for k, v in final_headers):
        # hostguard judges the bytes on the wire one way; a server may read non-ASCII ones as another name
        raise ValueError("an agent request cannot carry a non-ASCII Host header; request not sent")
    # httpx refuses some bytes in a URL (tab, raw control characters); hand it the
    # already-sanitised target, then put the verbatim target back on the request.
    target = raw_target(url)
    m = _ORIGIN_RE.match(url)
    req = client.build_request(
        method.upper(),
        (m.group(0) + target.decode("ascii")) if m else url,
        headers=header_bytes(final_headers),
        content=(body if body else None),
    )
    # Send the request-target as written (no dot-segment removal, no re-encoding).
    req.url = RawTargetURL(req.url, target)
    # Do not add httpx's own default headers the user did not write.
    written = {k.lower() for k, _ in final_headers}
    for name in _HTTPX_DEFAULT_HEADERS:
        if name not in written and name in req.headers:
            del req.headers[name]
    if changed:
        req.extensions["bw_plugins_changed"] = True   # lets callers record what was really sent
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


def _read_raw_sync(resp: httpx.Response) -> tuple[bytes, Optional[str]]:
    chunks, total = [], 0
    for chunk in resp.iter_raw():
        chunks.append(chunk)
        total += len(chunk)
        if total > MAX_WIRE_BODY:
            return b"".join(chunks)[:MAX_WIRE_BODY], _wire_note()
    return b"".join(chunks), None


async def _read_raw_async(resp: httpx.Response) -> tuple[bytes, Optional[str]]:
    chunks, total = [], 0
    async for chunk in resp.aiter_raw():
        chunks.append(chunk)
        total += len(chunk)
        if total > MAX_WIRE_BODY:
            return b"".join(chunks)[:MAX_WIRE_BODY], _wire_note()
    return b"".join(chunks), None


def _stream_too_large(chunks: list) -> bool:
    return sum(len(c) for c in chunks) > db.MAX_DECODED_BODY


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
        usable = nxt.url.scheme in ("http", "https") and bool(nxt.url.raw_host.decode("ascii").encode("idna"))
    except Exception:  # noqa: BLE001 - any error means httpx cannot go there
        usable = False
    if not usable:
        resp.extensions["bw_redirect_note"] = "redirect not followed: its Location is not a usable http(s) URL"
        return None
    nxt.read()         # keep the body readable (History); it is in memory already
    headers = [(k, v) for k, v in nxt.headers.raw if k.lower() != b"cookie"]
    value = cookies.header_for(nxt.url)
    if value:
        headers.append((b"Cookie", value))
    nxt.headers = httpx.Headers(headers)
    return nxt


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
    if resp.extensions.get("bw_redirect_note"):
        notes.append(resp.extensions["bw_redirect_note"])
    return "; ".join(notes) or None


def _read_sync(req: httpx.Request, resp: httpx.Response) -> httpx.Response:
    try:
        if not _is_stream(resp):
            _set_body(resp, *_read_raw_sync(resp))
            return resp
        rpc_id, body, note = _rpc_id(req.content), _StreamBody(resp), None
        try:
            for chunk in resp.iter_raw():
                body.add(chunk)
                if _stream_too_large(body.chunks):
                    note = _STREAM_TOO_LARGE
                    break
                if rpc_id is not None and sse_has_response(b"".join(body.chunks), rpc_id):
                    note = "event stream: stopped after the JSON-RPC response"
                    break
        except httpx.TimeoutException:
            note = "event stream: still open at the timeout; showing what arrived"
        body.finish(resp, note)
        return resp
    finally:
        resp.close()


async def _read_async(req: httpx.Request, resp: httpx.Response) -> httpx.Response:
    """Async twin of _read_sync."""
    try:
        if not _is_stream(resp):
            _set_body(resp, *(await _read_raw_async(resp)))
            return resp
        rpc_id, body, note = _rpc_id(req.content), _StreamBody(resp), None
        try:
            async for chunk in resp.aiter_raw():
                body.add(chunk)
                if _stream_too_large(body.chunks):
                    note = _STREAM_TOO_LARGE
                    break
                if rpc_id is not None and sse_has_response(b"".join(body.chunks), rpc_id):
                    note = "event stream: stopped after the JSON-RPC response"
                    break
        except httpx.TimeoutException:
            note = "event stream: still open at the timeout; showing what arrived"
        body.finish(resp, note)
        return resp
    finally:
        await resp.aclose()


def send_sync(client: httpx.Client, req: httpx.Request, follow_redirects: bool) -> httpx.Response:
    """client.send that reads event streams up to the JSON-RPC response.

    Automated tools wait for their host's rate-limit slot first; the wait is kept
    in ``req.extensions["bw_rate_wait"]`` so response timings can leave it out.

    Redirects are followed here, one ``client.send`` per hop, so the client's request hooks (scope, budget) run for
    every hop. ``resp.history`` holds the earlier responses, each read and with its own ``request``.
    ``req.extensions["bw_cookies"]``: cookie rows a later hop may need (``session.HopCookies``).
    A later hop that fails: see ``_received``."""
    from blackwall import ratelimit, session
    req.extensions["bw_rate_wait"] = ratelimit.wait_sync(req.url.host, req.extensions.get("bw_tool", "tool"))
    stateless(client)
    cookies = session.HopCookies(req) if follow_redirects else None
    history: list[httpx.Response] = []
    first = req
    while True:
        try:
            if history:
                _too_many(client, history, req)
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
    req.extensions["bw_rate_wait"] = await ratelimit.wait_async(req.url.host, req.extensions.get("bw_tool", "tool"))
    if should_send is not None and not should_send():
        raise SendCancelled("cancelled before the request was sent")
    stateless(client)
    cookies = session.HopCookies(req) if follow_redirects else None
    history: list[httpx.Response] = []
    while True:
        resp = await client.send(req, follow_redirects=False, stream=True,
                                 **({"auth": _NoAuth()} if history else {}))
        resp.history = list(history)
        try:
            nxt = _next_hop(client, req, resp, cookies) if follow_redirects else None
            if nxt is not None:
                _set_body(resp, *(await _read_raw_async(resp)))
        except BaseException:
            await resp.aclose()
            raise
        if nxt is None:
            return await _read_async(req, resp)
        await resp.aclose()
        if should_send is not None and not should_send():
            resp.extensions["bw_redirect_note"] = "redirect not followed: cancelled"
            return resp
        history.append(resp)
        _too_many(client, history, nxt)
        req = nxt
