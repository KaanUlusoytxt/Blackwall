"""Corrections to mitmproxy, applied when the addon is loaded (written against mitmproxy 12.3).

* HTTP/1 trailers: mitmproxy raises ``NotImplementedError`` while reading them and cannot write them, so the client
  never got its answer. They are read, and passed on when the other side is chunked HTTP/1, HTTP/2 or HTTP/3 (there
  with names in lower case, as mitmproxy does for the headers).
* HTTP/1 answers without a body (a 304 with ``Transfer-Encoding: chunked``): mitmproxy wrote a last chunk after them.
* HTTP/1 interim answers (100, 103 Early Hints): mitmproxy takes the first head for the final answer. They are
  dropped, as it does for HTTP/2; 101 is a final answer.
* A request that came over HTTP/2 without a Content-Length and goes on over HTTP/1.1: the body was sent without saying
  that there is one, so the server read an empty one. It is sent chunked, or with its length when that is known.
* A connection to a server that could not be opened was remembered for as long as the browser kept its own connection:
  a target that was restarted stayed "502". It is tried again.
* A WebSocket message injected while a fragmented one is still arriving was merged into it.
* The upstream proxy's credentials (``upstream_auth``): mitmproxy put them into the flow (so into History) and, on a
  reverse listener, sent them to the TARGET as its ``Authorization``. They are written on the way to the upstream only.
* Reverse listeners dialled the target directly although an upstream proxy is set.
* Answers with a Content-Length next to ``Transfer-Encoding: chunked``, or the same Content-Length twice, were refused.
  Browsers take them. (Requests are still refused: that check guards against smuggling.)
* An answer that breaks off: the part that arrived was lost, and the client got an error page instead of it.
* Folded header lines went into HTTP/2 and HTTP/3 with their CR LF.
* ``GET http://host/<bytes that are not ASCII>`` was refused, although the same path inside a tunnel works.
* An open WebSocket could not be closed by an addon (``flow.metadata["bw_ws_close"]``: the reason).
* ``Content-Encoding: x-gzip`` is gzip (RFC 9110 8.4.1.3).
* The sixth ``http://`` host asked for over one client connection waited for ever when an upstream proxy is set: five
  connections per address are allowed, and all of them go to the proxy's. The oldest idle one makes room.
* A server that ends an HTTP/2 connection in good order (GOAWAY without an error) took every open request with it. The
  ones it accepted are finished, the ones it says it never looked at are sent again on a new connection.

These are mitmproxy internals: tests/test_hunt2_proxy.py, tests/test_hunt3_proxy.py and tests/test_kalan_ag.py drive each
of them and fail when an update changes them.
"""
from __future__ import annotations

import re

import h11
from h11._readers import ChunkedReader
from h2.events import Event
from hyperframe.frame import GoAwayFrame
from mitmproxy import ctx as mitm_ctx
from mitmproxy.addons import upstream_auth
from mitmproxy.connection import ConnectionState
from mitmproxy.http import Headers
from mitmproxy.net import encoding
from mitmproxy.net.http import http1, validate
from mitmproxy.proxy import commands, events, layer
from mitmproxy.proxy.layers import http as http_layers, modes, websocket
from mitmproxy.proxy.layers.http import _http1, _http2, _http3, _upstream_proxy
from mitmproxy.proxy.layers.http._base import ReceiveHttp
from mitmproxy.proxy.layers.http._events import (
    RequestData, RequestEndOfMessage, RequestHeaders, RequestProtocolError, RequestTrailers, ResponseData, ResponseEndOfMessage,
    ResponseHeaders, ResponseProtocolError, ResponseTrailers,
)
from mitmproxy.proxy.mode_specs import ProxyMode, ReverseMode, UpstreamMode
from wsproto.events import CloseConnection

_INTERIM = re.compile(rb"HTTP/\d\.\d 1(?!01)\d\d[ \r\n]")


class _Chunked(ChunkedReader):
    """Keeps the trailers aside: ``read_body`` raises on an end of message that has them."""
    trailers = None

    def __call__(self, buf):
        event = super().__call__(buf)
        if isinstance(event, h11.EndOfMessage) and event.headers:
            self.trailers = Headers([(bytes(k), bytes(v)) for k, v in event.headers.raw_items()])
            return h11.EndOfMessage()
        return event


def _patch_trailers() -> None:
    make, read = _http1.make_body_reader, _http1.Http1Connection.read_body

    def make_body_reader(expected_size):
        return _Chunked() if expected_size is None else make(expected_size)

    def read_body(self, event):
        reader, stream_id = self.body_reader, self.stream_id
        for cmd in read(self, event):       # (no command here waits for a reply)
            trailers = getattr(reader, "trailers", None)
            if trailers and isinstance(cmd, ReceiveHttp) and isinstance(cmd.event, self.ReceiveEndOfMessage):
                reader.trailers = None
                kind = RequestTrailers if self.ReceiveEndOfMessage is RequestEndOfMessage else ResponseTrailers
                yield ReceiveHttp(kind(stream_id, trailers))
            yield cmd

    _http1.make_body_reader = make_body_reader
    _http1.Http1Connection.read_body = read_body

    def patch_send(cls, trailers_event, end_event):
        send = cls.send

        def send_with_trailers(self, event):
            if isinstance(event, trailers_event):
                self._bw_trailers = event.trailers      # written after the last chunk
                return
            trailers = self.__dict__.pop("_bw_trailers", None) if isinstance(event, end_event) else None
            answer = self.response if isinstance(event, ResponseEndOfMessage) else None
            ended = answer is not None and (answer.status_code < 200 or answer.status_code in (204, 304))
            for cmd in send(self, event):
                if ended and isinstance(cmd, commands.SendData) and cmd.data == b"0\r\n\r\n":
                    continue        # a 304 that names a Transfer-Encoding has no last chunk
                if trailers and isinstance(cmd, commands.SendData) and cmd.data == b"0\r\n\r\n":
                    cmd = commands.SendData(cmd.connection, b"0\r\n" + bytes(trailers) + b"\r\n")
                    trailers = None
                yield cmd
        cls.send = send_with_trailers

    patch_send(_http1.Http1Server, ResponseTrailers, ResponseEndOfMessage)
    patch_send(_http1.Http1Client, RequestTrailers, RequestEndOfMessage)

    def patch_names(cls):
        handle = cls._handle_event

        def handle_event(self, event):
            if isinstance(event, (RequestTrailers, ResponseTrailers)):      # (a copy: the flow keeps its spelling)
                names = _http2.normalize_h1_headers(list(event.trailers.fields), isinstance(event, RequestTrailers))
                if not names:       # only names that HTTP/2 does not have, such as Connection
                    return
                event = type(event)(event.stream_id, Headers(names))
            yield from handle(self, event)
        cls._handle_event = handle_event

    patch_names(_http2.Http2Connection)
    patch_names(_http3.Http3Connection)


def _patch_interim() -> None:
    read = _http1.Http1Client.read_headers

    def read_headers(self, event):
        if isinstance(event, events.DataReceived) and self.request:
            while _INTERIM.match(bytes(self.buf)):
                if self.buf.maybe_extract_lines() is None:
                    return                              # the rest of this head is still to come
        yield from read(self, event)

    _http1.Http1Client.read_headers = read_headers


def _patch_framing() -> None:
    send = _http1.Http1Client.send

    def send_framed(self, event):
        if isinstance(event, RequestHeaders) and not event.end_stream:
            request = event.request
            if (request.is_http2 or request.is_http3) and not (
                    "content-length" in request.headers or "transfer-encoding" in request.headers):
                request = request.copy()                    # (a copy: the flow keeps what the client sent)
                if request.raw_content is None or request.trailers:      # streamed (no length yet), or more to say after it
                    request.headers["Transfer-Encoding"] = "chunked"
                else:
                    request.headers["Content-Length"] = str(len(request.raw_content))
                event = RequestHeaders(event.stream_id, request, event.end_stream, event.replay_flow)
        yield from send(self, event)

    _http1.Http1Client.send = send_framed


def _patch_reconnect() -> None:
    matches = http_layers.GetHttpConnection.connection_spec_matches

    def connection_spec_matches(self, connection):
        return matches(self, connection) and not (connection.error and not connection.connected)

    http_layers.GetHttpConnection.connection_spec_matches = connection_spec_matches


def _patch_injection() -> None:
    relay = websocket.WebsocketLayer.relay_messages

    def relay_messages(self, event):
        if not isinstance(event, websocket.WebSocketMessageInjected):
            yield from relay(self, event)
            return
        source = self.client_ws if event.message.from_client else self.server_ws
        unfinished, source.frame_buf = source.frame_buf, [b""]
        try:
            yield from relay(self, event)
        finally:
            source.frame_buf = unfinished

    websocket.WebsocketLayer.relay_messages = relay_messages


# -- the upstream proxy ------------------------------------------------------------------------------------------------
def upstream_of(options) -> tuple | None:
    """The configured upstream proxy as mitmproxy's ``server.via``; None: there is none."""
    for spec in options.mode:
        if spec.startswith("upstream:"):
            mode = ProxyMode.parse(spec)
            if isinstance(mode, UpstreamMode):
                return mode.scheme, mode.address
    return None


_ORIGIN = re.compile(rb"[A-Za-z][A-Za-z0-9+.-]*://[^/?# ]*")


def _to_upstream(raw: bytes, request, auth: bytes | None, reverse: bool) -> bytes:
    """A request head as a proxy wants it that got no CONNECT: the whole URL in the first line, and its credentials.
    ``reverse``: the URL names the listener's target, whatever the client wrote; the proxy goes where it points."""
    line, rest = raw.split(b"\r\n", 1)
    method, _, target = line.partition(b" ")
    if reverse:
        if m := _ORIGIN.match(target):
            target = target[m.end():]
        if not target.startswith((b"/", b"* ")):
            target = b"/" + target
    if target.startswith((b"/", b"* ")):
        host = request.host
        try:
            name = b"[%s]" % host.encode() if ":" in host else host.encode("idna")
        except UnicodeError:
            name = host.encode("utf-8", "surrogateescape")
        if request.port != 80:
            name += b":%d" % request.port
        line = b"%s http://%s%s" % (method, name, target.removeprefix(b"*"))
    if auth:
        line += b"\r\nProxy-Authorization: " + auth
    return line + b"\r\n" + rest


def _patch_upstream() -> None:
    # Before: the header was in the flow, where History, plugins and Intercept got it, and a replay sent it to the target.
    # The CONNECT to the upstream keeps its own hook (http_connect_upstream).
    upstream_auth.UpstreamAuth.requestheaders = lambda self, f: None

    # A client connection opened before the setting changed still uses the old proxy: it does not get the new password.
    def http_connect_upstream(self, f):
        now = upstream_of(mitm_ctx.options)
        if self.auth and now and f.server_conn.address == now[1]:
            f.request.headers["Proxy-Authorization"] = self.auth

    upstream_auth.UpstreamAuth.http_connect_upstream = http_connect_upstream

    init, connect = _upstream_proxy.HttpUpstreamProxy.__init__, http_layers.HttpLayer.get_connection

    def __init__(self, ctx, tunnel_conn, send_connect):
        if send_connect and isinstance(ctx.client.proxy_mode, ReverseMode):
            # plain http goes to the proxy as from the other listeners: many proxies refuse CONNECT to port 80
            parent = next((x for x in reversed(ctx.layers) if isinstance(x, http_layers.HttpLayer)), None)
            send_connect = parent is None or parent._bw_tunnel
        ctx.server._bw_absolute = not send_connect
        init(self, ctx, tunnel_conn, send_connect)

    def get_connection(self, event, *, reuse=True):
        # (a WebSocket gets through a proxy in a tunnel only)
        flow = getattr(self.command_sources.get(event), "flow", None)
        ws = bool(event.via and flow and flow.request.headers.get("upgrade", "").strip().lower() == "websocket"
                  and isinstance(self.context.client.proxy_mode, ReverseMode))
        self._bw_tunnel = event.tls or ws   # read by __init__ above, which runs before anything else can happen
        yield from connect(self, event, reuse=reuse and not ws)

    _upstream_proxy.HttpUpstreamProxy.__init__ = __init__
    http_layers.HttpLayer.get_connection = get_connection

    send = _http1.Http1Client.send

    def send_absolute(self, event):
        if not isinstance(event, RequestHeaders) or not getattr(self.conn, "_bw_absolute", False):
            yield from send(self, event)
            return
        configured = self.context.options.upstream_auth
        auth = None
        if configured and self.conn.via == upstream_of(self.context.options):       # (see http_connect_upstream)
            auth = upstream_auth.parse_upstream_auth(configured)
        request = event.request
        if auth and "proxy-authorization" in request.headers:
            request = request.copy()
            del request.headers["proxy-authorization"]
            event = RequestHeaders(event.stream_id, request, event.end_stream)
        head, reverse = True, isinstance(self.context.client.proxy_mode, ReverseMode)
        for cmd in send(self, event):       # (no command here waits for a reply)
            if head and isinstance(cmd, commands.SendData):
                cmd, head = commands.SendData(cmd.connection, _to_upstream(cmd.data, request, auth, reverse)), False
            yield cmd

    _http1.Http1Client.send = send_absolute

    start = modes.ReverseProxy._handle_event

    def reverse_start(self, event):
        via = upstream_of(self.context.options)
        if via is None or self.context.client.transport_protocol != "tcp":
            yield from start(self, event)
            return
        spec, server = self.context.client.proxy_mode, self.context.server
        server.address, server.via = spec.address, via
        if spec.scheme == "https" and not self.context.options.keep_host_header:
            server.sni = spec.address[0]
        # HTTP requests open connections of their own (over ``via``). What is relayed as it is (a TLS pass-through
        # host) opens this one: it needs the tunnel around it.
        stack = _upstream_proxy.HttpUpstreamProxy.make(self.context.fork(), True)
        stack[-1].child_layer = layer.NextLayer(self.context)
        self.child_layer = stack[0]
        yield from self.finish_start()

    modes.ReverseProxy._handle_event = reverse_start


# -- messages mitmproxy refuses or loses -------------------------------------------------------------------------------
def _framing(response) -> None:
    """Which header tells the length of an answer, as browsers read it. Told in ``_bw_notes`` of the response."""
    headers = response.headers
    lengths, codings = headers.get_all("content-length"), headers.get_all("transfer-encoding")
    if not lengths:
        return
    note = None
    if codings:
        if len(codings) > 1 or not response.is_http11:
            return
        try:
            coding = validate.parse_transfer_encoding(codings[0])
        except ValueError:
            return
        if coding.endswith("chunked"):
            del headers["content-length"]
            note = f"Content-Length ({', '.join(lengths)}) removed, the answer is also chunked"
        elif coding == "identity":          # says nothing: the length counts
            del headers["transfer-encoding"]
            note = "Transfer-Encoding: identity removed, the answer has a Content-Length"
        else:
            return
    values = {v.strip(" \t") for line in headers.get_all("content-length") for v in line.split(",")}
    if len(values) == 1 and headers.get_all("content-length") != (only := list(values)):
        try:
            validate.parse_content_length(only[0])
        except ValueError:
            return
        headers["content-length"] = only[0]
        note = "; ".join(filter(None, [note, f"repeated Content-Length ({', '.join(lengths)}) sent once"]))
    if note:
        response._bw_notes = [note]


_ABSOLUTE = re.compile(rb"([^\s]+\s+[A-Za-z][A-Za-z0-9+.-]*://[^/?#\s]+)(/\S*)(\s+\S+\s*)")


def _patch_heads() -> None:
    read_response, read_request = http1.read_response_head, http1.read_request_head

    def read_response_head(lines):
        response = read_response(lines)
        _framing(response)
        return response

    def read_request_head(lines):
        m = _ABSOLUTE.fullmatch(lines[0]) if lines and not lines[0].isascii() else None
        if m is None or not m[1].isascii():
            return read_request(lines)
        request = read_request([m[1] + b"/" + m[3], *lines[1:]])
        request.data.path = m[2]            # as it came, as inside a tunnel
        return request

    http1.read_response_head, http1.read_request_head = read_response_head, read_request_head


def _patch_broken_off() -> None:
    handle = http_layers.HttpStream.handle_protocol_error

    def handle_protocol_error(self, event):
        response = getattr(getattr(self, "flow", None), "response", None)
        part = bool(response is not None and self.server_state == self.state_consume_response_body
                    and self.response_body_buf)
        if part:
            response.data.content = bytes(self.response_body_buf)
            self.response_body_buf.clear()
        for cmd in handle(self, event):     # (its hooks give no reply)
            # the addon's error hook has run by now, and said whether the part may go on as it is
            if part and self.flow.metadata.get("bw_pass_part") and isinstance(cmd, http_layers.SendHttp) \
                    and isinstance(cmd.event, ResponseProtocolError):
                yield http_layers.SendHttp(ResponseHeaders(self.stream_id, response, False), self.context.client)
                yield http_layers.SendHttp(ResponseData(self.stream_id, response.raw_content), self.context.client)
            yield cmd

    http_layers.HttpStream.handle_protocol_error = handle_protocol_error


_FOLD = re.compile(rb"\r?\n[ \t]+")


def _patch_folds() -> None:
    h1, h2 = _http2.normalize_h1_headers, _http2.normalize_h2_headers

    def unfold(headers):
        return [(k, _FOLD.sub(b" ", v) if b"\n" in v else v) for k, v in headers]

    def normalize_h2_headers(headers):
        headers[:] = unfold(headers)
        yield from h2(headers)

    _http2.normalize_h1_headers = lambda headers, is_client: h1(unfold(headers), is_client)
    _http2.normalize_h2_headers = normalize_h2_headers


def _patch_ws_close() -> None:
    relay = websocket.WebsocketLayer.relay_messages

    def relay_messages(self, event):
        yield from relay(self, event)
        reason = self.flow.metadata.pop("bw_ws_close", None)
        if reason and self.flow.live:
            self.server_ws._events.append(CloseConnection(1008, reason))
            yield from relay(self, events.DataReceived(self.context.server, b""))

    websocket.WebsocketLayer.relay_messages = relay_messages


PER_ADDRESS = 5         # connections one client may have to one address (mitmproxy: ConnectionHandler.max_conns)


def _patch_upstream_room() -> None:
    connect = http_layers.HttpLayer.get_connection

    def get_connection(self, event, *, reuse=True):
        # An HTTP/1 client has one request at a time, so none of the other connections is in use. (An HTTP/2 client
        # is inside a tunnel to one host.)
        if event.via and self.context.client.alpn not in (b"h2", b"h3") \
                and not any(c.connected and event.connection_spec_matches(c) for c in self.connections):
            # (the connections to the proxy itself; the ones they carry have the target's address)
            opened = [c for c in self.connections
                      if c.address == event.via[1] and c.state is not ConnectionState.CLOSED]
            for c in opened[:max(0, len(opened) - PER_ADDRESS + 1)]:
                yield commands.CloseConnection(c)
        yield from connect(self, event, reuse=reuse)

    http_layers.HttpLayer.get_connection = get_connection


# -- HTTP/2 GOAWAY -----------------------------------------------------------------------------------------------------
RESENDS = 5             # times one request is sent again


class _GoAway(Event):
    """The server takes no new streams on this connection. Not h2's own event: with that one h2 is closed, and refuses
    the answers that are still to come."""

    def __init__(self, last: int) -> None:
        self.last = last


def _patch_goaway() -> None:
    client, stream = _http2.Http2Client, http_layers.HttpStream
    init, handle, handle_h2 = client.__init__, client._handle_event, client.handle_h2_event
    matches, fail = http_layers.GetHttpConnection.connection_spec_matches, stream.handle_protocol_error

    def __init__(self, context):
        init(self, context)
        self._bw_leaving, self._bw_unsent = False, []
        frames = self.h2_conn._frame_dispatch_table
        broken = frames[GoAwayFrame]
        # With an error code a request may be the reason for it: nothing is sent again, the connection ends at once.
        frames[GoAwayFrame] = lambda f: broken(f) if f.error_code else ([], [_GoAway(f.last_stream_id)])

    def unprocessed(stream_id):
        event = ResponseProtocolError(
            stream_id, "HTTP/2 connection closed by the server (GOAWAY), request not processed", ResponseProtocolError.code)
        event._bw_unprocessed = True
        return ReceiveHttp(event)

    def handle_h2_event(self, event):
        if not isinstance(event, _GoAway):
            return (yield from handle_h2(self, event))
        self._bw_leaving = self.conn._bw_leaving = True
        self._bw_unsent += self.stream_queue        # waiting for a free stream: never sent
        self.stream_queue.clear()
        # RFC 9113 6.8: the server has not acted on streams above this one, and will not. It may have on the others.
        for stream_id in [i for i in self.streams if i > event.last]:
            del self.streams[stream_id]
            self.h2_conn.stream_buffers.pop(stream_id, None)
            self.h2_conn.stream_trailers.pop(stream_id, None)
            yield unprocessed(stream_id)
        return False

    def handle_event(self, event):
        # Given up by the client: no answer to wait for any more. (The number here is the client's; a request that still
        # waits for a free stream has none of its own, and the same number may be another one's.)
        given_up = self.our_stream_id.get(event.stream_id) if isinstance(event, RequestProtocolError) else None
        yield from handle(self, event)
        self.streams.pop(given_up, None)
        if self._bw_leaving:
            unsent, self._bw_unsent = self._bw_unsent, []
            for stream_id in unsent:                # (the client's numbers: these have none here yet)
                yield unprocessed(stream_id)
            if not self.streams and self._handle_event != self.done:        # the last answer is complete
                yield commands.CloseConnection(self.conn)
                self._handle_event = self.done

    def connection_spec_matches(self, connection):
        return matches(self, connection) and not getattr(connection, "_bw_leaving", False)

    def handle_protocol_error(self, event):
        again = self.__dict__.get("_bw_resent", 0)
        if not (getattr(event, "_bw_unprocessed", False) and again < RESENDS and self.client_state == self.state_done
                and self.server_state == self.state_wait_for_response_headers
                and not self.flow.request.stream and not self.flow.error):   # (a streamed body is not kept)
            yield from fail(self, event)
            return
        self._bw_resent = again + 1
        yield commands.Log(f"{self.flow.request.host}: HTTP/2 connection closed before the request was processed, "
                           "sending it on a new one")
        if not (yield from self.make_server_connection()):
            return
        # as at the end of state_consume_request_body
        request, server = self.flow.request, self.context.server
        content = request.raw_content
        yield http_layers.SendHttp(RequestHeaders(self.stream_id, request, not (content or request.trailers)), server)
        if content:
            yield http_layers.SendHttp(RequestData(self.stream_id, content), server)
        if request.trailers:
            yield http_layers.SendHttp(RequestTrailers(self.stream_id, request.trailers), server)
        yield http_layers.SendHttp(RequestEndOfMessage(self.stream_id), server)

    client.__init__, client._handle_event, client.handle_h2_event = __init__, handle_event, handle_h2_event
    http_layers.GetHttpConnection.connection_spec_matches = connection_spec_matches
    stream.handle_protocol_error = handle_protocol_error


def apply() -> None:
    """Once per process."""
    if getattr(_http1, "_blackwall_fixed", False):
        return
    _http1._blackwall_fixed = True
    _patch_trailers()
    _patch_interim()
    _patch_framing()
    _patch_reconnect()
    _patch_injection()
    _patch_upstream()
    _patch_heads()
    _patch_broken_off()
    _patch_folds()
    _patch_ws_close()
    _patch_upstream_room()
    _patch_goaway()
    encoding.custom_decode["x-gzip"], encoding.custom_encode["x-gzip"] = encoding.decode_gzip, encoding.encode_gzip
