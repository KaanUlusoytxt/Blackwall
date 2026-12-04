"""WebSocket Repeater: open a NEW WebSocket connection with a handshake you edit.

Burp's WebSocket Repeater lets you reconnect with changed handshake headers
(``X-Forwarded-For``, ``Origin``, ``Cookie``) and send messages by hand — e.g.
to get round an IP ban after an XSS attempt, or to test cross-site WebSocket
hijacking. (Injecting into a live proxied connection stays in the WebSocket tab.)

The protocol work is done by wsproto (a mitmproxy dependency); this module owns
the socket, a reader thread and the message log.
"""
from __future__ import annotations

import base64
import threading
import time
import uuid
from typing import Optional
from urllib.parse import urlsplit

from wsproto import ConnectionType, WSConnection
from wsproto.events import (AcceptConnection, BytesMessage, CloseConnection, Message, Ping,
                            RejectConnection, RejectData, Request, TextMessage)

from blackwall import raw

# Headers wsproto writes itself (or that would break the handshake if duplicated).
_OWN = {"host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version",
        "sec-websocket-extensions", "content-length"}
MAX_MESSAGES = 2000


def parse_url(url: str) -> tuple[str, int, bool, str]:
    """(host, port, tls, request-target) for ws://, wss://, http:// or https:// URLs."""
    sp = urlsplit(url.strip())
    scheme = sp.scheme.lower()
    if scheme not in ("ws", "wss", "http", "https") or not sp.hostname:
        raise ValueError("URL must be ws://, wss://, http:// or https:// with a host")
    tls = scheme in ("wss", "https")
    port = sp.port or (443 if tls else 80)
    target = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")
    return sp.hostname, port, tls, target


class WsSession:
    def __init__(self, url: str, headers: list[tuple[str, str]], timeout: float = 15.0) -> None:
        self.id = uuid.uuid4().hex[:10]
        self.url = url
        self.host, self.port, self.tls, self.target = parse_url(url)
        self.headers = headers
        self.timeout = timeout
        self.messages: list[dict] = []
        self.state = "connecting"          # connecting | open | rejected | closed | error
        self.error: Optional[str] = None
        self.status: Optional[int] = None
        self.response_headers: list[tuple[str, str]] = []
        self.handshake_raw = b""
        self.created = time.time()
        self._lock = threading.Lock()
        self._ws = WSConnection(ConnectionType.CLIENT)
        self._sock = None
        self._partial: dict[str, list] = {"text": [], "bytes": []}

    # -- connection ---------------------------------------------------------------
    def connect(self) -> None:
        host_hdr = next((v for k, v in self.headers if k.lower() == "host"), None)
        default = (self.tls and self.port == 443) or (not self.tls and self.port == 80)
        host_hdr = host_hdr or (self.host if default else f"{self.host}:{self.port}")
        extra = [(k, v) for k, v in self.headers if k.lower() not in _OWN]
        try:
            self._sock, _ = raw.open_connection(self.host, self.port, self.tls, self.timeout)
            data = self._ws.send(Request(host=host_hdr, target=self.target, extra_headers=extra))
            self.handshake_raw = data
            self._sock.sendall(data)
            deadline = time.monotonic() + self.timeout
            while self.state == "connecting":
                if time.monotonic() > deadline:
                    raise TimeoutError("no handshake response")
                self._sock.settimeout(max(0.1, deadline - time.monotonic()))
                chunk = self._sock.recv(65536)
                if not chunk:
                    raise ConnectionError("connection closed during the handshake")
                self._feed(chunk)
        except Exception as exc:  # noqa: BLE001 — report any failure to the UI
            self.state, self.error = "error", f"{type(exc).__name__}: {exc}"
            self._close_socket()
            return
        if self.state == "open":
            threading.Thread(target=self._reader, daemon=True).start()
        else:
            self._close_socket()

    def _feed(self, chunk: bytes) -> None:
        with self._lock:
            self._ws.receive_data(chunk)
            out = b""
            for ev in self._ws.events():
                if isinstance(ev, AcceptConnection):
                    self.state, self.status = "open", 101
                    self.response_headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in ev.extra_headers]
                elif isinstance(ev, RejectConnection):
                    self.state, self.status = "rejected", ev.status_code
                    self.response_headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in ev.headers]
                elif isinstance(ev, RejectData):
                    self._log("in", "text", ev.data.decode("utf-8", "replace"))
                elif isinstance(ev, TextMessage):
                    self._partial["text"].append(ev.data)
                    if ev.message_finished:
                        self._log("in", "text", "".join(self._partial["text"]))
                        self._partial["text"] = []
                elif isinstance(ev, BytesMessage):
                    self._partial["bytes"].append(bytes(ev.data))
                    if ev.message_finished:
                        self._log("in", "binary", b"".join(self._partial["bytes"]))
                        self._partial["bytes"] = []
                elif isinstance(ev, Ping):
                    out += self._ws.send(ev.response())
                    self._log("in", "ping", bytes(ev.payload))
                elif isinstance(ev, CloseConnection):
                    self._log("in", "close", f"{ev.code} {ev.reason or ''}".strip())
                    try:
                        out += self._ws.send(ev.response())
                    except Exception:  # noqa: BLE001
                        pass
                    self.state = "closed"
            if out and self._sock is not None:
                self._sock.sendall(out)

    def _reader(self) -> None:
        while self.state == "open":
            try:
                self._sock.settimeout(1.0)
                chunk = self._sock.recv(65536)
            except (TimeoutError, OSError) as exc:
                if isinstance(exc, TimeoutError) or "timed out" in str(exc):
                    continue
                if self.state == "open":
                    self.state, self.error = "closed", f"{type(exc).__name__}: {exc}"
                break
            if not chunk:
                if self.state == "open":
                    self.state = "closed"
                    self._log("in", "close", "connection closed by the server")
                break
            self._feed(chunk)
        self._close_socket()

    # -- messages -------------------------------------------------------------------
    def _log(self, direction: str, kind: str, data) -> None:
        entry = {"dir": direction, "type": kind, "t": time.time()}
        if isinstance(data, (bytes, bytearray)):
            entry["base64"] = base64.b64encode(bytes(data)).decode("ascii")
            try:
                entry["text"] = bytes(data).decode("utf-8")
            except UnicodeDecodeError:
                entry["text"] = None
        else:
            entry["text"] = data
        self.messages.append(entry)
        del self.messages[:-MAX_MESSAGES]

    def send(self, data, binary: bool = False) -> None:
        if self.state != "open":
            raise ConnectionError(f"connection is {self.state}")
        with self._lock:
            payload = self._ws.send(Message(data=bytes(data) if binary else str(data)))
            self._sock.sendall(payload)
            self._log("out", "binary" if binary else "text", bytes(data) if binary else str(data))

    def close(self) -> None:
        if self.state == "open":
            try:
                with self._lock:
                    self._sock.sendall(self._ws.send(CloseConnection(code=1000, reason="")))
                self._log("out", "close", "1000")
            except Exception:  # noqa: BLE001
                pass
            self.state = "closed"
        self._close_socket()

    def _close_socket(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass

    def summary(self, since: int = 0) -> dict:
        return {"id": self.id, "url": self.url, "state": self.state, "status": self.status,
                "error": self.error, "response_headers": self.response_headers,
                "handshake": self.handshake_raw.decode("latin-1"),
                "messages": self.messages[since:], "total": len(self.messages)}
