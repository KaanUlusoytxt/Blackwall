"""Corrections to mitmproxy, applied when the addon is loaded (written against mitmproxy 12.3).

* HTTP/1 trailers: mitmproxy raises ``NotImplementedError`` while reading them and cannot write them, so the client
  never got its answer. They are read, and passed on when the other side is chunked HTTP/1, HTTP/2 or HTTP/3 (there
  with names in lower case, as mitmproxy does for the headers).
* HTTP/1 answers without a body (a 304 with ``Transfer-Encoding: chunked``): mitmproxy wrote a last chunk after them.
* HTTP/1 interim answers (100, 103 Early Hints): mitmproxy takes the first head for the final answer. They are
  dropped, as it does for HTTP/2; 101 is a final answer.
* A WebSocket message injected while a fragmented one is still arriving was merged into it.

These are mitmproxy internals: tests/test_hunt2_proxy.py drives each of them and fails when an update changes them.
"""
from __future__ import annotations

import re

import h11
from h11._readers import ChunkedReader
from mitmproxy.http import Headers
from mitmproxy.proxy import commands, events
from mitmproxy.proxy.layers import websocket
from mitmproxy.proxy.layers.http import _http1, _http2, _http3
from mitmproxy.proxy.layers.http._base import ReceiveHttp
from mitmproxy.proxy.layers.http._events import (
    RequestEndOfMessage, RequestTrailers, ResponseEndOfMessage, ResponseTrailers,
)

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


def apply() -> None:
    """Once per process."""
    if getattr(_http1, "_blackwall_fixed", False):
        return
    _http1._blackwall_fixed = True
    _patch_trailers()
    _patch_interim()
    _patch_injection()
