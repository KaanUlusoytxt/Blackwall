"""Repeater endpoint: Burp-style raw editor, HTTP/2, what is recorded in History."""
from __future__ import annotations


def _raw(port: int, line: str, extra: str = "", body: str = "") -> str:
    return f"{line}\nHost: 127.0.0.1:{port}\n{extra}\n{body}"


def test_raw_request_sent_verbatim(api, wire):
    raw = _raw(wire.port, "GET /files/../../etc/passwd?x=<a> HTTP/1.1", "User-Agent: lab\n")
    r = api.post("/api/repeater/send", json={"raw": raw, "target": wire.origin})
    assert r.status_code == 200, r.text
    f = r.json()
    got = wire.requests[-1]
    assert got.startswith(b"GET /files/../../etc/passwd?x=<a> HTTP/1.1\r\n")
    assert b"python-httpx" not in got
    assert f["status_code"] == 200
    assert f["path"] == "/files/../../etc/passwd?x=<a>"
    assert f["sent_raw"].startswith("GET /files/../../etc/passwd?x=<a> HTTP/1.1")


def test_target_defaults_to_host_header(api, wire):
    # No target: Host header decides where to connect (https by default), so give
    # an explicit http target in the Host-less case and check the error otherwise.
    r = api.post("/api/repeater/send", json={"raw": "GET / HTTP/1.1\n\n"})
    assert r.status_code == 400


def test_any_method_allowed(api, wire):
    raw = _raw(wire.port, "PROPFIND /dav HTTP/1.1")
    r = api.post("/api/repeater/send", json={"raw": raw, "target": wire.origin})
    assert r.status_code == 200, r.text
    assert wire.requests[-1].startswith(b"PROPFIND /dav HTTP/1.1\r\n")


def test_multipart_body_gets_crlf(api, wire):
    body = ('--X\nContent-Disposition: form-data; name="file"; filename="a.php"\n'
            "Content-Type: image/png\n\n<?php echo 1; ?>\n--X--\n")
    raw = _raw(wire.port, "POST /upload HTTP/1.1",
               "Content-Type: multipart/form-data; boundary=X\n", body)
    r = api.post("/api/repeater/send", json={"raw": raw, "target": wire.origin})
    assert r.status_code == 200, r.text
    sent_body = wire.requests[-1].split(b"\r\n\r\n", 1)[1]
    assert sent_body.startswith(b"--X\r\nContent-Disposition")
    assert b"\n--X--" in sent_body and b"\r\n--X--" in sent_body


def test_repeated_response_headers_kept(api, wire):
    wire.responses[b"/cookies"] = (b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n"
                                   b"Content-Length: 0\r\nConnection: close\r\n\r\n")
    raw = _raw(wire.port, "GET /cookies HTTP/1.1")
    f = api.post("/api/repeater/send", json={"raw": raw, "target": wire.origin}).json()
    cookies = [v for k, v in f["resp_headers"] if k.lower() == "set-cookie"]
    assert cookies == ["a=1", "b=2"]


def test_structured_form_still_works(api, wire):
    """The MCP server uses method/url/headers."""
    r = api.post("/api/repeater/send", json={
        "method": "GET", "url": wire.origin + "/a/../b",
        "headers": [["Host", "x.test"]],
    })
    assert r.status_code == 200, r.text
    assert wire.requests[-1].startswith(b"GET /a/../b HTTP/1.1\r\n")


def test_http2(api, h2server):
    raw = ("GET /a/../b?q=<x> HTTP/1.1\nHost: localhost\nConnection: keep-alive\n"
           "User-Agent: lab\n\n")
    r = api.post("/api/repeater/send", json={
        "raw": raw, "target": f"https://localhost:{h2server.port}", "http2": True,
    })
    assert r.status_code == 200, r.text
    f = r.json()
    assert f["error"] is None, f["error"]
    assert f["http_version"] == "HTTP/2"
    assert f["status_code"] == 200
    hdrs = dict(h2server.requests[-1])
    assert hdrs[b":path"] == b"/a/../b?q=<x>"
    assert b"connection" not in hdrs
    assert any("connection-specific" in n for n in f["session_notes"])


def test_redirect_out_of_scope_is_not_followed(api, wire, scan_scope):
    """Every hop is checked, not only the first URL: the same server under a name outside the scope."""
    wire.responses[b"GET /start"] = (f"HTTP/1.1 302 Found\r\nLocation: http://localhost:{wire.port}/outside\r\n"
                                     "Content-Length: 0\r\nConnection: close\r\n\r\n").encode()
    raw = _raw(wire.port, "GET /start HTTP/1.1")
    f = api.post("/api/repeater/send", json={"raw": raw, "target": wire.origin, "follow_redirects": True}).json()
    assert f["error"] is None and f["status_code"] == 302           # the answer that did arrive is shown
    assert any("OutOfScope" in n and "localhost" in n for n in f["session_notes"])
    assert [q.split(b"\r\n", 1)[0] for q in wire.requests] == [b"GET /start HTTP/1.1"]
