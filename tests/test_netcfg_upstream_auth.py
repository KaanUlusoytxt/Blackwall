"""``netcfg.apply_env`` puts the upstream proxy credentials into HTTP(S)_PROXY for the tools: user and password are
percent-encoded, so a '/', '#', '@', ':' or '%' in the password neither breaks the URL (every httpx client failed
with InvalidURL) nor changes the password (httpx decodes '%2F'): the tools send the same Proxy-Authorization as the
engine, which hands mitmproxy the raw value."""
from __future__ import annotations

import base64
import os
import socket
import threading

import httpx
import pytest

from blackwall import netcfg


class FakeProxy:
    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.heads: list[bytes] = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            data = b""
            while b"\r\n\r\n" not in data:
                d = c.recv(65536)
                if not d:
                    break
                data += d
            self.heads.append(data)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            c.close()


@pytest.fixture
def proxy_env(monkeypatch):
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy", "ALL_PROXY",
              "all_proxy"):
        monkeypatch.delenv(k, raising=False)
    srv = FakeProxy()
    yield srv
    srv.sock.close()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        os.environ.pop(k, None)


@pytest.mark.parametrize("auth", ["user:plain", "user:pa/ss", "user:pa#ss", "user:pa%2Fss", "user:p@ss:w?rd",
                                  "us er:pä ss"])
def test_tools_send_the_engine_credentials(proxy_env, auth):
    s = netcfg.normalize_settings({"upstream": f"http://127.0.0.1:{proxy_env.port}", "upstream_auth": auth},
                                  strict=True)
    netcfg.apply_env(s)
    with httpx.Client() as c:      # reads HTTP_PROXY like every tool client
        r = c.get("http://target.invalid/x")
    assert r.status_code == 200
    head = proxy_env.heads[-1].decode("latin-1")
    expected = "Basic " + base64.b64encode(auth.encode()).decode()   # what mitmproxy sends (raw upstream_auth)
    assert f"proxy-authorization: {expected}".lower() in head.lower(), head
