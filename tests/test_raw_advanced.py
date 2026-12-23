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
    # (waiting for the first response would add the whole read_idle, 1.2 s)
    assert t_b - srv.responded_at[0] < 0.8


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


# ---- repeat jobs (HTTP/1.1) ---------------------------------------------------------
class SeqServer:
    """Every connection gets the next entry of `ctypes` as Content-Type (then the last one)."""

    def __init__(self, ctypes: list[str]):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.ctypes = ctypes
        self.n = 0
        self.times: list[float] = []
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            ct = self.ctypes[min(self.n, len(self.ctypes) - 1)]
            self.n += 1
            self.times.append(time.monotonic())
            try:
                c.settimeout(2)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = c.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                body = b"hello"
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: " + ct.encode() +
                          b"\r\nContent-Length: 5\r\nConnection: close\r\n\r\n" + body)
            except OSError:
                pass
            finally:
                c.close()


def _wait_job(api, jid, timeout=15.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        j = api.get(f"/api/raw/jobs/{jid}").json()
        if j["state"] != "running":
            return j
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def _repeat_body(port, **kw):
    body = {"host": "127.0.0.1", "port": port, "request1": "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
            "mode": "crlf", "timeout": 3, "read_idle": 0.2, "repeat": 10}
    body.update(kw)
    return body


def test_repeat_stops_on_match(api):
    srv = SeqServer(["text/html", "text/html", "application/javascript"])
    r = api.post("/api/raw/send", json=_repeat_body(srv.port, stop_regex="content-type: application/javascript",
                                                    stop_ignore_case=True))
    assert r.status_code == 200 and "job_id" in r.json()
    j = _wait_job(api, r.json()["job_id"])
    assert j["state"] == "done" and j["stopped"] == "matched"
    assert j["round"] == 3 and j["matches"] == 1 and srv.n == 3
    assert j["rows"][-1]["matched"] and not j["rows"][0]["matched"]
    assert j["rows"][0]["responses"][0]["content_type"] == "text/html"
    assert j["match_results"][0]["round"] == 3 and j["match_results"][0]["responses_base64"]


def test_repeat_negate_and_stop_on(api):
    srv = SeqServer(["application/javascript", "application/javascript", "text/html"])
    r = api.post("/api/raw/send", json=_repeat_body(srv.port, stop_regex="application/javascript", stop_negate=True,
                                                    stop_on="response1"))
    j = _wait_job(api, r.json()["job_id"])
    assert j["round"] == 3 and j["stopped"] == "matched"
    # response2 selected but only one response exists -> never matches, runs all rounds
    srv2 = SeqServer(["text/html"])
    r = api.post("/api/raw/send", json=_repeat_body(srv2.port, repeat=3, stop_regex="html", stop_on="response2"))
    j = _wait_job(api, r.json()["job_id"])
    assert j["round"] == 3 and j["matches"] == 0 and j["stopped"] == "repeat_exhausted"


def test_repeat_after_match_wait_and_continue(api):
    srv = SeqServer(["a", "b", "b"])
    t0 = time.monotonic()
    r = api.post("/api/raw/send", json=_repeat_body(srv.port, repeat=3, stop_regex="Content-Type: b",
                                                    after_match_wait_ms=600, continue_after_match=True))
    j = _wait_job(api, r.json()["job_id"])
    assert j["round"] == 3 and j["matches"] == 2 and j["stopped"] == "repeat_exhausted"
    # two matches, each followed by a 0.6 s silence before the next connection
    assert srv.times[2] - srv.times[1] >= 0.55
    assert time.monotonic() - t0 >= 1.1


def test_repeat_cancel(api):
    srv = SeqServer(["a"])
    r = api.post("/api/raw/send", json=_repeat_body(srv.port, repeat=100, repeat_delay_ms=300))
    jid = r.json()["job_id"]
    time.sleep(0.5)
    assert api.post(f"/api/raw/jobs/{jid}/cancel").json()["ok"]
    j = _wait_job(api, jid)
    assert j["state"] == "cancelled" and j["stopped"] == "cancelled" and j["round"] < 100


def test_repeat_check_url(api, wire):
    wire.responses[b"GET /solved"] = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nis-solved"
    srv = SeqServer(["a", "hit"])
    r = api.post("/api/raw/send", json=_repeat_body(srv.port, stop_regex="Content-Type: hit",
                                                    check_url=wire.origin + "/solved", check_regex="is-solved"))
    j = _wait_job(api, r.json()["job_id"])
    assert j["solved"] is True and j["check_matched"] is True and j["stopped"] == "solved"
    # check not matching: stops as "matched" (no continue_after_match)
    srv = SeqServer(["hit"])
    r = api.post("/api/raw/send", json=_repeat_body(srv.port, stop_regex="hit",
                                                    check_url=wire.origin + "/other", check_regex="is-solved"))
    j = _wait_job(api, r.json()["job_id"])
    assert j["check_matched"] is False and not j["solved"] and j["stopped"] == "matched"


def test_repeat_check_url_out_of_scope(api, scan_scope):
    srv = SeqServer(["a"])
    r = api.post("/api/raw/send", json=_repeat_body(srv.port, stop_regex="a", check_url="http://example.org/",
                                                    check_regex="x"))
    assert r.status_code == 403


def test_repeat_check_url_redirect_out_of_scope_is_not_followed(api, wire, scan_scope):
    wire.responses[b"GET /check"] = (f"HTTP/1.1 302 Found\r\nLocation: http://localhost:{wire.port}/outside\r\n"
                                     "Content-Length: 0\r\nConnection: close\r\n\r\n").encode()
    srv = SeqServer(["hit"])
    r = api.post("/api/raw/send", json=_repeat_body(srv.port, stop_regex="hit", check_url=wire.origin + "/check",
                                                    check_regex="ok"))
    assert r.status_code == 200, r.text
    j = _wait_job(api, r.json()["job_id"])
    assert not j["solved"] and not j["check_matched"]
    assert [q.split(b"\r\n", 1)[0] for q in wire.requests] == [b"GET /check HTTP/1.1"]


def test_repeat_validation_and_single_unchanged(api):
    srv = SeqServer(["a"])
    assert api.post("/api/raw/send", json=_repeat_body(srv.port, repeat=501)).status_code == 400
    assert api.post("/api/raw/send", json=_repeat_body(srv.port, stop_regex="(")).status_code == 400
    r = api.post("/api/raw/send", json=_repeat_body(srv.port, repeat=1, stop_regex="a"))
    d = r.json()
    assert r.status_code == 200 and "job_id" not in d and len(d["requests"]) == 1
    assert d["requests"][0]["response_size"] > 0 and d["error"] is None
