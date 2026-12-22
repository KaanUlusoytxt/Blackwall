"""Repeater sends what h11 would refuse or rewrite, byte for byte (Burp semantics)."""
from __future__ import annotations

import socket
import threading
import time

from blackwall import rawrequest


def _send(api, wire, raw, **kw):
    r = api.post("/api/repeater/send", json={"raw": raw, "target": wire.origin, **kw})
    assert r.status_code == 200, r.text
    return r.json(), wire.requests[-1]


def test_normal_request_stays_on_httpx_path(api, wire):
    f, _ = _send(api, wire, f"GET / HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\n")
    assert not f.get("verbatim")
    assert rawrequest.raw_reasons("POST /x HTTP/1.1\nHost: a\nContent-Type: a/b\n\nq=1") == []
    assert rawrequest.raw_reasons("GET / HTTP/2\nhost: a\n\n") == []


def test_duplicate_host(api, wire):
    f, got = _send(api, wire, f"GET / HTTP/1.1\nHost: 127.0.0.1:{wire.port}\nHost: evil.test\n\n")
    assert f["verbatim"] and f["status_code"] == 200
    assert got == f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{wire.port}\r\nHost: evil.test\r\n\r\n".encode()
    assert any("more than one Host" in n for n in f["session_notes"])


def test_absolute_form_goes_to_target(api, wire):
    f, got = _send(api, wire, "GET https://lab.example/admin HTTP/1.1\nHost: 192.168.0.1\n\n")
    assert f["verbatim"] and f["status_code"] == 200          # connected to the target, not lab.example
    assert got.startswith(b"GET https://lab.example/admin HTTP/1.1\r\nHost: 192.168.0.1\r\n")
    assert f["path"] == "https://lab.example/admin"


def test_cl_te_smuggling_body_untouched(api, wire):
    # CL.TE: front-end uses Content-Length (6), back-end sees chunked "0" + smuggled "G".
    raw = (f"POST / HTTP/1.1\nHost: 127.0.0.1:{wire.port}\nContent-Type: application/x-www-form-urlencoded\n"
           "Content-Length: 6\nTransfer-Encoding: chunked\n\n0\n\nG")
    f, got = _send(api, wire, raw, update_content_length=False)
    assert got.endswith(b"Content-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG")


def test_te_cl_with_update_content_length(api, wire):
    # With the option on, Content-Length becomes the real body length (Burp behaviour).
    raw = (f"POST / HTTP/1.1\nHost: 127.0.0.1:{wire.port}\nContent-Length: 4\nTransfer-Encoding: chunked\n\n"
           "5c\nGPOST / HTTP/1.1\n\nx=1\n0\n\n")
    f, got = _send(api, wire, raw)
    body = got.split(b"\r\n\r\n", 1)[1]
    assert f"Content-Length: {len(body)}\r\n".encode() in got
    assert body.startswith(b"5c\r\nGPOST / HTTP/1.1\r\n")


def test_obfuscated_te_header_kept(api, wire):
    raw = (f"POST / HTTP/1.1\nHost: 127.0.0.1:{wire.port}\nTransfer-Encoding: chunked\n"
           "Transfer-encoding : cow\nContent-Length: 3\n\n0\n\n")
    f, got = _send(api, wire, raw, update_content_length=False)
    assert b"\r\nTransfer-encoding : cow\r\n" in got
    assert any("kept as written" in n for n in f["session_notes"])


def test_content_length_as_written_without_te(api, wire):
    # CL.0 style: the declared length is wrong on purpose.
    # (the test server then waits for the missing bytes, like a real one: short timeout)
    raw = f"POST /resources HTTP/1.1\nHost: 127.0.0.1:{wire.port}\nContent-Length: 34\n\nGET /admin HTTP/1.1\nX: y"
    r = api.post("/api/repeater/send", json={"raw": raw, "target": wire.origin,
                                             "update_content_length": False, "timeout": 1})
    f = r.json()
    assert b"Content-Length: 34\r\n" in f["sent_raw"].encode("latin-1")
    assert f["error"]


def test_the_sent_pane_shows_typed_letters_as_typed(api, wire):
    f, got = _send(api, wire, f"GET /ü HTTP/1.1\nHost: 127.0.0.1:{wire.port}\nTransfer-Encoding: x\nX: café\n\n")
    assert f["verbatim"] and got.startswith("GET /ü HTTP/1.1\r\n".encode()) and "X: café\r\n".encode() in got
    assert f["sent_raw"].startswith("GET /ü HTTP/1.1\r\n") and "\r\nX: café\r\n" in f["sent_raw"]
    # bytes that are not UTF-8 are still shown one character each
    f, got = _send(api, wire, f"POST / HTTP/1.1\nHost: 127.0.0.1:{wire.port}\nTransfer-Encoding: x\n\n{{{{hex:ff41}}}}")
    assert got.endswith(b"\r\n\r\n\xffA") and f["sent_raw"].endswith("\r\n\r\n\xffA")


def test_global_headers_in_verbatim_mode(api, wire):
    from blackwall import config
    data = dict(config.load())
    data["global_headers"] = [{"name": "X-Bug-Bounty", "value": "h1-test", "enabled": True}]
    config.save(data)
    try:
        _, got = _send(api, wire, "GET / HTTP/1.1\nHost: a\nHost: b\n\n")
    finally:
        data["global_headers"] = []
        config.save(data)
    assert b"X-Bug-Bounty: h1-test\r\n" in got


def test_http2_with_verbatim_request_is_refused(api, wire):
    r = api.post("/api/repeater/send", json={
        "raw": "GET / HTTP/1.1\nHost: a\nHost: b\n\n", "target": "https://localhost:1", "http2": True})
    assert r.status_code == 400 and "Raw tab" in r.json()["detail"]


def test_verbatim_scope_enforced(api, wire):
    from blackwall import config
    data = dict(config.load())
    data.update(scope_enabled=True, allowed_hosts=["only.example"])
    config.save(data)
    try:
        r = api.post("/api/repeater/send", json={"raw": "GET / HTTP/1.1\nHost: a\nHost: b\n\n",
                                                 "target": wire.origin})
    finally:
        data.update(scope_enabled=False, allowed_hosts=[])
        config.save(data)
    assert r.status_code == 403
    assert wire.requests == []


def _keepalive_server(response: bytes):
    """A server that answers and keeps the connection open (no close)."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        c, _ = srv.accept()
        c.recv(65536)
        c.sendall(response)
        time.sleep(3)
        c.close()

    threading.Thread(target=run, daemon=True).start()
    return srv


def test_response_read_by_framing_not_by_idle_timeout(api):
    for resp in (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
                 b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"):
        srv = _keepalive_server(resp)
        port = srv.getsockname()[1]
        t0 = time.monotonic()
        r = api.post("/api/repeater/send", json={"raw": "GET / HTTP/1.1\nHost: a\nHost: b\n\n",
                                                 "target": f"http://127.0.0.1:{port}"})
        assert time.monotonic() - t0 < 1.5            # did not wait for the server to close
        assert r.json()["status_code"] == 200
        srv.close()


def test_head_response_has_no_body(api):
    srv = _keepalive_server(b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n")
    t0 = time.monotonic()
    r = api.post("/api/repeater/send", json={"raw": "HEAD / HTTP/1.1\nHost: a\nHost: b\n\n",
                                             "target": f"http://127.0.0.1:{srv.getsockname()[1]}"})
    assert time.monotonic() - t0 < 1.5
    assert r.json()["status_code"] == 200
    srv.close()
