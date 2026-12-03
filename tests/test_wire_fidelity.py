"""What Repeater / Intruder / scanner put on the wire must be what the user wrote."""
from __future__ import annotations

import httpx
import pytest

from blackwall import httpsend, session


def _send(wire, path: str, headers=None, body=None, method="GET"):
    url = wire.origin + path
    hdrs = headers if headers is not None else [("Host", f"127.0.0.1:{wire.port}")]
    with httpx.Client() as client:
        resp, req, sent_raw, _ = session.send_sync(
            client, tool="repeater", method=method, url=url, headers=hdrs, body=body,
            follow_redirects=False,
        )
    return resp, req, sent_raw, wire.requests[-1]


def _request_line(raw: bytes) -> bytes:
    return raw.split(b"\r\n", 1)[0]


def _header_names(raw: bytes) -> list[bytes]:
    head = raw.split(b"\r\n\r\n", 1)[0]
    return [ln.split(b":", 1)[0].lower() for ln in head.split(b"\r\n")[1:]]


@pytest.mark.parametrize("target", [
    b"/static/../../etc/passwd",
    b"/image?filename=../../../etc/passwd",
    b"/a/./b/%2e%2e/c",
    b"/search?q=<script>alert(\"x\")</script>&x='",
    b"/?q={{7*7}}|`id`^\\",
    b"/..;/admin",
])
def test_request_target_sent_verbatim(wire, target):
    _, _, sent_raw, got = _send(wire, target.decode())
    assert _request_line(got) == b"GET " + target + b" HTTP/1.1"
    assert sent_raw.split("\r\n", 1)[0] == "GET " + target.decode() + " HTTP/1.1"


def test_only_unsendable_bytes_are_encoded(wire):
    _, _, _, got = _send(wire, "/a b/ü?x=1")
    assert _request_line(got) == b"GET /a%20b/%C3%BC?x=1 HTTP/1.1"


def test_no_httpx_default_headers(wire):
    _, _, _, got = _send(wire, "/", headers=[("Host", "example.test"), ("X-Test", "1")])
    names = _header_names(got)
    assert b"user-agent" not in names
    assert b"accept" not in names
    assert b"accept-encoding" not in names
    assert b"connection" not in names
    assert b"python-httpx" not in got


def test_written_defaults_are_kept_as_written(wire):
    hdrs = [("Host", "example.test"), ("User-Agent", "Mozilla/5.0 lab"), ("Accept-Encoding", "identity")]
    _, _, _, got = _send(wire, "/", headers=hdrs)
    assert b"User-Agent: Mozilla/5.0 lab\r\n" in got
    assert b"Accept-Encoding: identity\r\n" in got
    assert got.count(b"User-Agent") == 1


def test_host_header_is_not_rewritten(wire):
    _, _, _, got = _send(wire, "/", headers=[("Host", "evil.example")])
    assert b"Host: evil.example\r\n" in got


def test_duplicate_headers_preserved(wire):
    hdrs = [("Host", "a.test"), ("X-Forwarded-For", "1.1.1.1"), ("X-Forwarded-For", "2.2.2.2")]
    _, _, _, got = _send(wire, "/", headers=hdrs)
    assert got.count(b"X-Forwarded-For:") == 2


def test_content_length_recomputed(wire):
    body = b"user=admin&pass=x"
    hdrs = [("Host", "a.test"), ("Content-Length", "999"),
            ("Content-Type", "application/x-www-form-urlencoded")]
    _, _, _, got = _send(wire, "/login", headers=hdrs, body=body, method="POST")
    assert f"Content-Length: {len(body)}\r\n".encode() in got
    assert b"999" not in got
    assert got.endswith(body)


def test_redirects_still_followed(wire):
    wire.responses[b"/start"] = (b"HTTP/1.1 302 Found\r\nLocation: /next\r\n"
                                 b"Content-Length: 0\r\nConnection: close\r\n\r\n")
    with httpx.Client() as client:
        resp, *_ = session.send_sync(client, tool="repeater", method="GET",
                                     url=wire.origin + "/x/../start",
                                     headers=[("Host", "a.test")], body=None,
                                     follow_redirects=True)
    assert resp.status_code == 200
    assert _request_line(wire.requests[0]) == b"GET /x/../start HTTP/1.1"
    assert _request_line(wire.requests[1]) == b"GET /next HTTP/1.1"


def test_raw_target_helper():
    assert httpsend.raw_target("https://h.test") == b"/"
    assert httpsend.raw_target("https://h.test?x=1") == b"/?x=1"
    assert httpsend.raw_target("https://h.test:8443/a/../b") == b"/a/../b"
    assert httpsend.raw_target("http://h.test/a b") == b"/a%20b"


def test_raw_target_url_keeps_host_and_port():
    u = httpsend.RawTargetURL("https://h.test:8443/x", b"/a/../b?<x>")
    assert (u.host, u.port, u.scheme) == ("h.test", 8443, "https")
    assert u.raw_path == b"/a/../b?<x>"
    assert str(u) == "https://h.test:8443/a/../b?<x>"


def test_async_path_used_by_intruder_and_scanner(wire):
    import asyncio

    async def go():
        async with httpx.AsyncClient() as client:
            return await session.send_async(
                client, tool="intruder", method="GET",
                url=wire.origin + "/download?file=....//....//etc/passwd&p=<x>",
                headers=[("Host", "a.test")], body=None, follow_redirects=False,
            )

    asyncio.run(go())
    got = wire.requests[-1]
    assert _request_line(got) == b"GET /download?file=....//....//etc/passwd&p=<x> HTTP/1.1"
    assert b"python-httpx" not in got


def test_global_headers_still_added(wire):
    from blackwall import config
    data = dict(config.load())
    data["global_headers"] = [{"name": "X-Bug-Bounty", "value": "h1-test", "enabled": True}]
    try:
        config.save(data)
        _, _, _, got = _send(wire, "/", headers=[("Host", "a.test")])
    finally:
        data["global_headers"] = []
        config.save(data)
    assert b"X-Bug-Bounty: h1-test\r\n" in got
