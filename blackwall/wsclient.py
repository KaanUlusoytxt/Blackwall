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
import selectors
import socket
import ssl
import threading
import time
import uuid
from typing import Optional
from urllib.parse import urlsplit

from wsproto import ConnectionType, WSConnection
from wsproto.events import (AcceptConnection, BytesMessage, CloseConnection, Message, Ping,
                            RejectConnection, RejectData, Request, TextMessage)

from blackwall import db, raw

# Headers wsproto writes itself (or that would break the handshake if duplicated).
_OWN = {"host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version",
        "sec-websocket-extensions", "content-length"}
MAX_MESSAGES = 2000
REJECT_BODY_WAIT = 2.0         # seconds to wait for the rest of a rejection's body
REJECT_BODY_CAP = 65536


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
        self._lock = threading.Lock()       # protocol state and message log; never held while writing to the socket
        self._send_lock = threading.Lock()  # one writer at a time: a frame goes out whole
        self._dropped = 0                   # log entries trimmed so far (MAX_MESSAGES)
        self._reject_body = b""
        self._reject_done = False
        self._ws = WSConnection(ConnectionType.CLIENT)
        self._sock = None
        self._partial: dict[str, list] = {"text": [], "bytes": []}

    # -- connection ---------------------------------------------------------------
    def connect(self) -> None:
        host_hdr = next((v for k, v in self.headers if k.lower() == "host"), None)
        default = (self.tls and self.port == 443) or (not self.tls and self.port == 80)
        name = raw.url_host(self.host)
        host_hdr = host_hdr or (name if default else f"{name}:{self.port}")
        extra = [(k, v) for k, v in self.headers if k.lower() not in _OWN]
        # wsproto must know the offered subprotocols: it refuses a 101 that picks any other
        protos = [(k, v) for k, v in extra if k.lower() == "sec-websocket-protocol"]
        offered = [p.strip() for _, v in protos for p in v.split(",") if p.strip()]
        if offered:
            extra = [h for h in extra if h not in protos]
        from blackwall import httpsend      # the bytes the HTTP Repeater sends for the same header and URL
        try:
            if not all(k.isascii() and v.isascii() for k, v in protos):
                raise ValueError("Sec-WebSocket-Protocol: a subprotocol can only have ASCII characters")
            self._sock, _ = raw.open_connection(self.host, self.port, self.tls, self.timeout)
            data = self._ws.send(Request(host=host_hdr, target=httpsend.raw_target(self.target).decode("ascii"),
                                         extra_headers=httpsend.header_bytes(extra),
                                         subprotocols=offered))
            if offered:         # ... but the header goes out as the user wrote it
                data = data.replace(f"Sec-WebSocket-Protocol: {', '.join(offered)}\r\n".encode("ascii"),
                                    "".join(f"{k}: {v.strip()}\r\n" for k, v in protos).encode("ascii"), 1)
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
            if self.state == "rejected":
                self._read_reject_body(min(deadline, time.monotonic() + REJECT_BODY_WAIT))
            self._sock.settimeout(self.timeout)
        except Exception as exc:  # noqa: BLE001 — report any failure to the UI
            self.state, self.error = "error", f"{type(exc).__name__}: {exc}"
            self._close_socket()
            return
        if self.state == "open":
            threading.Thread(target=self._reader, daemon=True).start()
        else:
            self._close_socket()

    def _read_reject_body(self, deadline: float) -> None:
        """The explanation of a rejected handshake may come after its headers. Whatever ends it (EOF, the time or
        size limit, an error), the answer stays "rejected"; what came is logged as one message."""
        try:
            while not self._reject_done and len(self._reject_body) < REJECT_BODY_CAP:
                self._sock.settimeout(max(0.01, deadline - time.monotonic()))
                chunk = self._sock.recv(65536)
                if not chunk or time.monotonic() > deadline:
                    break
                self._feed(chunk)
        except Exception:  # noqa: BLE001
            pass
        if self._reject_body:
            with self._lock:
                self._log("in", "text", self._reject_body[:REJECT_BODY_CAP].decode("utf-8", "replace"))

    def _feed(self, chunk: bytes) -> None:
        with self._lock:
            self._ws.receive_data(chunk)
            out = b""
            for ev in self._ws.events():
                if isinstance(ev, AcceptConnection):
                    self.state, self.status = "open", 101
                    self.response_headers = [(db.header_text(k), db.header_text(v)) for k, v in ev.extra_headers]
                    if ev.subprotocol is not None:
                        self.response_headers.append(("Sec-WebSocket-Protocol", ev.subprotocol))
                elif isinstance(ev, RejectConnection):
                    self.state, self.status = "rejected", ev.status_code
                    self.response_headers = [(db.header_text(k), db.header_text(v)) for k, v in ev.headers]
                elif isinstance(ev, RejectData):
                    self._reject_body += bytes(ev.data)
                    self._reject_done = ev.body_finished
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
        if out:
            with self._send_lock:
                self._sock.sendall(out)

    def _reader(self) -> None:
        # Waits with a selector, not with a socket timeout: the timeout is the socket's, so it would cut sends short too.
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(self._sock, selectors.EVENT_READ)
                while self.state == "open":
                    buffered = isinstance(self._sock, ssl.SSLSocket) and self._sock.pending()
                    if not buffered and not sel.select(1.0):
                        continue
                    try:
                        chunk = self._sock.recv(65536)
                    except TimeoutError:        # TLS: only a part of a record so far
                        continue
                    if not chunk:
                        if self.state == "open":
                            self.state = "closed"
                            with self._lock:
                                self._log("in", "close", "connection closed by the server")
                        break
                    self._feed(chunk)
        except Exception as exc:  # noqa: BLE001 - reset, a protocol error of the server, a failed pong
            if self.state == "open":
                self.state = "closed" if isinstance(exc, ConnectionError) else "error"
                self.error = f"{type(exc).__name__}: {exc}"
        self._close_socket()

    # -- messages -------------------------------------------------------------------
    def _log(self, direction: str, kind: str, data) -> None:
        """(the caller holds ``_lock``)"""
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
        over = max(0, len(self.messages) - MAX_MESSAGES)
        del self.messages[:over]
        self._dropped += over

    def send(self, data, binary: bool = False) -> None:
        data = bytes(data) if binary else str(data)
        with self._send_lock:
            if self.state != "open":
                raise ConnectionError(f"connection is {self.state}")
            with self._lock:
                payload = self._ws.send(Message(data=data))
                # before it is sent: the answer can be read (and logged) before sendall returns. When the send
                # fails the entry stays, part of the message may be out; ``error`` tells it
                self._log("out", "binary" if binary else "text", data)
            try:
                self._sock.sendall(payload)
            except Exception as exc:
                # part of the frame may be out: anything sent now would land inside it
                if self.state == "open":
                    self.state, self.error = "error", f"message not sent completely: {type(exc).__name__}: {exc}"
                self._close_socket()
                raise

    def close(self) -> None:
        if self.state == "open":
            # a send that is stuck keeps the lock: then no close frame, the socket is closed under it
            if self._send_lock.acquire(timeout=0.5):
                try:
                    with self._lock:
                        payload = self._ws.send(CloseConnection(code=1000, reason=""))
                        self._log("out", "close", "1000")
                    self._sock.settimeout(1.0)
                    self._sock.sendall(payload)
                except Exception:  # noqa: BLE001
                    pass
                finally:
                    self._send_lock.release()
            self.state = "closed"
        self._close_socket()

    def _close_socket(self) -> None:
        if self._sock is not None:
            try:
                # wakes a reader or a send that waits on it (not SSLSocket.shutdown: it drops the TLS layer, and
                # a send in another thread would go on in the clear)
                socket.socket.shutdown(self._sock, socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self._sock.close()
            except OSError:
                pass

    def summary(self, since: int = 0) -> dict:
        """``total`` counts every message so far, ``since`` is such a count (the oldest may be gone: MAX_MESSAGES)."""
        with self._lock:
            messages, total = self.messages[max(0, since - self._dropped):], self._dropped + len(self.messages)
        return {"id": self.id, "url": self.url, "state": self.state, "status": self.status,
                "error": self.error, "response_headers": self.response_headers,
                "handshake": self.handshake_raw.decode("latin-1"),
                "messages": messages, "total": total}
