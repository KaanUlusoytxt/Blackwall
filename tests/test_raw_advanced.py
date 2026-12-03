"""Raw tab: HTTP/2 request tunnelling primitives (G3) and pause-based sending (G4)."""
from __future__ import annotations

import socket
import threading
import time

from blackwall import raw


def test_split_pseudo():
    text = "GET / HTTP/1.1\n:path: /x\\r\\nHost: y\n:method: HEAD\nHost: lab\n\nbody"
    rest, pseudo = raw.split_pseudo(text)
    assert pseudo == [(":path", "/x\\r\\nHost: y"), (":method", "HEAD")]
    assert rest == "GET / HTTP/1.1\nHost: lab\n\nbody"


def test_h2_headers_names_and_pseudo_decoded():
    pseudo, reg = raw._h2_headers("GET", "/", "lab", [("foo\\x3a bar\\r\\nHost\\x3a evil", "xyz")], True,
                                  [(":path", "/?a HTTP/1.1\\r\\nX: y"), (":protocol", "websocket")])
    d = dict(pseudo)
    assert d[":path"] == b"/?a HTTP/1.1\r\nX: y"
    assert d[":protocol"] == b"websocket"
    assert reg == [(b"foo: bar\r\nHost: evil", b"xyz")]
    # without malformed nothing is decoded
    pseudo, reg = raw._h2_headers("GET", "/", "lab", [("x", "a\\r\\nb")], False, [(":path", "/a\\r\\n")])
    assert dict(pseudo)[":path"] == "/a\\r\\n" and reg == [("x", "a\\r\\nb")]


def test_h2_tunnelling_request_reaches_server(api, h2server):
    req = ("GET / HTTP/1.1\nHost: localhost\n"
           ":path: /?cb=1 HTTP/1.1\\r\\nFoo: bar\n"
           "foo\\x3a bar\\r\\n\\r\\nGET /admin HTTP/1.1\\r\\nX-SSL-VERIFIED\\x3a 1\\r\\nx: y\n\n")
    r = api.post("/api/raw/send", json={"host": "localhost", "port": h2server.port, "tls": True,
                                        "http_version": "2", "h2_malformed": True, "request1": req})
    assert r.status_code == 200, r.text
    assert r.json()["error"] is None, r.json()["error"]
    got = h2server.requests[-1]
    assert (b":path", b"/?cb=1 HTTP/1.1\r\nFoo: bar") in got
    assert any(k == b"foo: bar\r\n\r\nGET /admin HTTP/1.1\r\nX-SSL-VERIFIED: 1\r\nx" and v == b"y" for k, v in got)


class TimingServer:
    """Records (time, bytes) of every recv; answers each full request after `respond_after`."""

    def __init__(self, respond_after: float = 0.0, keep_open: bool = True):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.chunks: list[tuple[float, bytes]] = []
        self.responded_at: list[float] = []
        self.respond_after = respond_after
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        c, _ = self.sock.accept()
        buf = b""
        c.settimeout(5)
        try:
            while True:
                data = c.recv(65536)
                if not data:
                    break
                self.chunks.append((time.monotonic(), data))
                buf += data
                while b"\r\n\r\n" in buf:
                    head, _, buf = buf.partition(b"\r\n\r\n")
                    time.sleep(self.respond_after)
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    self.responded_at.append(time.monotonic())
        except OSError:
            pass
        finally:
            c.close()


def test_pause_after_headers(api):
    srv = TimingServer()
    req = "POST /admin HTTP/1.1\nHost: x\nContent-Length: 5\n\nhello"
    t0 = time.monotonic()
    r = api.post("/api/raw/send", json={"host": "127.0.0.1", "port": srv.port, "request1": req,
                                        "mode": "crlf", "pause_ms": 800, "read_idle": 0.3, "timeout": 5})
    assert r.status_code == 200, r.text
    assert r.json()["requests"][0]["paused_ms"] == 800
    first, second = srv.chunks[0], srv.chunks[1]
    assert first[1].endswith(b"Content-Length: 5\r\n\r\n")      # held right after the headers
    assert second[1] == b"hello"
    assert second[0] - first[0] >= 0.75
    assert time.monotonic() - t0 >= 0.8


def test_pause_with_custom_marker(api):
    srv = TimingServer()
    req = "POST / HTTP/1.1\nHost: x\nContent-Length: 6\n\nab|cde"
    r = api.post("/api/raw/send", json={"host": "127.0.0.1", "port": srv.port, "request1": req, "mode": "crlf",
                                        "pause_ms": 300, "pause_marker": "ab|", "read_idle": 0.3, "timeout": 5})
    assert r.status_code == 200, r.text
    assert srv.chunks[0][1].endswith(b"ab|") and srv.chunks[1][1] == b"cde"


def test_sequential_waits_for_first_response(api):
    srv = TimingServer(respond_after=0.4)
    r1 = "GET /a HTTP/1.1\nHost: x\n\n"
    r2 = "GET /b HTTP/1.1\nHost: 192.168.0.1\n\n"
    r = api.post("/api/raw/send", json={"host": "127.0.0.1", "port": srv.port, "request1": r1, "request2": r2,
                                        "mode": "crlf", "sequential": True, "read_idle": 0.6, "timeout": 5})
    assert r.status_code == 200, r.text
    assert len(r.json()["requests"]) == 2
    t_b = next(t for t, d in srv.chunks if b"GET /b" in d)
    # request 2 left only after response 1 was read (the client waits read_idle=0.6s)
    assert t_b - srv.responded_at[0] >= 0.4


def test_pipeline_is_still_default(api):
    srv = TimingServer(respond_after=0.4)
    r = api.post("/api/raw/send", json={"host": "127.0.0.1", "port": srv.port, "mode": "crlf",
                                        "request1": "GET /a HTTP/1.1\nHost: x\n\n",
                                        "request2": "GET /b HTTP/1.1\nHost: x\n\n",
                                        "read_idle": 1.2, "timeout": 5})
    assert r.status_code == 200, r.text
    t_b = next(t for t, d in srv.chunks if b"GET /b" in d)
    # request 2 was already on the wire while the server was still busy with request 1
    assert t_b - srv.responded_at[0] < 0.2


def test_pause_default_marker_in_lf_mode(api):
    srv = TimingServer()
    r = api.post("/api/raw/send", json={"host": "127.0.0.1", "port": srv.port, "mode": "lf",
                                        "request1": "POST / HTTP/1.1\nHost: x\nContent-Length: 2\n\nhi",
                                        "pause_ms": 200, "read_idle": 0.3, "timeout": 2})
    assert r.json()["requests"][0]["paused_ms"] == 200
    assert srv.chunks[0][1].endswith(b"\n\n") and srv.chunks[1][1] == b"hi"


def test_tls_to_plain_port_reports_the_real_error(api, wire):
    r = api.post("/api/raw/send", json={"host": "127.0.0.1", "port": wire.port, "tls": True,
                                        "request1": "GET / HTTP/1.1\nHost: x\n\n", "timeout": 1})
    err = r.json()["error"]
    # the TLS failure itself (here: the plain server never answers the handshake),
    # not "Bad file descriptor" from retrying on a dead socket
    assert "handshake" in err.lower() or "ssl" in err.lower(), err
    assert "Bad file descriptor" not in err
