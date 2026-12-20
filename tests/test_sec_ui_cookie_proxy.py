"""The UI token cookie (``bw_token``) never leaves through the proxy or lands in History (security review before
v1.0.0, finding D). A browser sends a host's cookies to every port of it: a human who opened the UI at 127.0.0.1
and browses another 127.0.0.1 service through Blackwall's proxy sent the human API token to that service, and the
flow (Cookie header included) was readable by an agent with 127.0.0.1 in scope."""
from __future__ import annotations

import os
import socket
import time

import pytest
from mitmproxy.http import Headers

from blackwall import config, db

from conftest import TOKEN, WireServer, _free_port, start_mitm


def _via_proxy(port: int, origin_port: int, cookie: str, path: str = "/svc") -> bytes:
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall((f"GET http://127.0.0.1:{origin_port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n"
               f"Cookie: {cookie}\r\nConnection: close\r\n\r\n").encode())
    s.settimeout(5)
    out = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            out += d
    except OSError:
        pass
    s.close()
    return out


@pytest.fixture
def scope127():
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    time.sleep(1.1)                              # the proxy process re-reads the config by mtime
    yield
    config.save(before)


def _flows_with(path: str):
    conn = db.connect()
    try:
        return [dict(r) for r in conn.execute("SELECT id, req_headers FROM flows WHERE path = ?", (path,))]
    finally:
        conn.close()


@pytest.mark.parametrize("cookie,rest", [
    (f"sid=abc; bw_token={TOKEN}; theme=dark", b"sid=abc; theme=dark"),
    (f"bw_token={TOKEN}; sid=abc", b"sid=abc"),
    (f"bw_token={TOKEN}", None),
])
def test_the_ui_token_cookie_neither_reaches_another_local_service_nor_history(proxy, scope127, agent_api, cookie,
                                                                                rest):
    wire = WireServer()
    try:
        path = f"/svc-{abs(hash(cookie))}"
        out = _via_proxy(proxy, wire.port, cookie, path)
        assert out.startswith(b"HTTP/1.1 200"), out[:200]
        sent = wire.requests[-1]
        assert TOKEN.encode() not in sent and b"bw_token" not in sent
        if rest is None:
            assert b"\r\ncookie:" not in sent.lower()
        else:
            assert b"Cookie: " + rest + b"\r\n" in sent
        time.sleep(0.5)
        rows = _flows_with(path)
        assert rows and all(TOKEN not in (r["req_headers"] or "") for r in rows)
        got = agent_api.get(f"/api/flows/{rows[-1]['id']}")
        assert got.status_code == 200 and TOKEN not in got.text and "bw_token" not in got.text
    finally:
        wire.close()


def test_the_ui_itself_still_gets_its_cookie_through_the_proxy_and_is_not_stored(tmp_path, scope127, monkeypatch):
    """The proxied browser may show Blackwall's own UI: the cookie is its login, so it is kept there, and that
    traffic (token cookie, API answers) is not written to History."""
    ui = WireServer()                                   # stands in for the web UI on WEB_PORT
    port, agent_port = _free_port(), _free_port()
    monkeypatch.setenv("WEB_PORT", str(ui.port))
    proc = start_mitm(tmp_path / "mitm", port, agent_port)
    try:
        out = _via_proxy(port, ui.port, f"bw_token={TOKEN}; x=1", "/api/ui-own")
        assert out.startswith(b"HTTP/1.1 200"), out[:200]
        assert f"bw_token={TOKEN}; x=1".encode() in ui.requests[-1]
        time.sleep(0.5)
        assert _flows_with("/api/ui-own") == []
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        ui.close()


def test_strip_cookie_unit():
    from blackwall.addon import strip_cookie
    h = Headers([(b"Cookie", b"a=1;bw_token=x;  b=2"), (b"Cookie", b"bw_token=y"), (b"X", b"bw_token=z")])
    assert strip_cookie(h)
    assert h.get_all("cookie") == ["a=1;  b=2"] and h["x"] == "bw_token=z"
    h = Headers([(b"Cookie", b"bw_tokenx=1; sbw_token=2")])
    assert not strip_cookie(h) and h["cookie"] == "bw_tokenx=1; sbw_token=2"
    assert not strip_cookie(Headers([]))
    assert os.environ.get("BLACKWALL_API_TOKEN") == TOKEN
