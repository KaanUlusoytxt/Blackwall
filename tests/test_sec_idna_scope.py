"""Scope decisions use ONE spelling of a host: its IDNA (ASCII) form, the one the resolver dials (security review
before v1.0.0, finding B). ``socket.getaddrinfo`` NFKC-maps ``ａdmin.localhost`` (full-width a) to
``admin.localhost``; a check on the raw text let that spelling past ``excluded_hosts: ["admin.localhost"]`` on every
raw-socket path (verbatim Repeater, Raw, Race, the proxy listeners)."""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from blackwall import config, netguard

pytestmark = pytest.mark.usefixtures("changes_allowed")

FW = "ａdmin.localhost"          # full-width "a": resolves to admin.localhost


@pytest.fixture
def excl_scope():
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["*.localhost", "127.0.0.0/8", "::1"],
                     excluded_hosts=["admin.localhost"]))
    yield
    config.save(before)


# -- the spelling itself -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("raw,canon", [
    (FW, "admin.localhost"),
    ("ⓐdmin.localhost", "admin.localhost"),           # circled a
    ("ad­min.localhost", "admin.localhost"),           # soft hyphen
    ("admin.localhost。", "admin.localhost"),           # ideographic full stop
    ("ADMIN.localhost.", "admin.localhost"),
    ("１２７.0.0.1", "127.0.0.1"),
    ("①②⑦.0.0.1", "127.0.0.1"),
    ("münchen.de", "xn--mnchen-3ya.de"),
    ("MÜNCHEN.de", "xn--mnchen-3ya.de"),
    ("xn--mnchen-3ya.de", "xn--mnchen-3ya.de"),
    ("faß.de", ""),                                      # IDNA 2003 fass.de vs IDNA 2008 xn--fa-hia.de: refused
    ("a..ü", ""),
    ("ü" * 70 + ".de", ""),
])
def test_canon_host(raw, canon):
    assert config.canon_host(raw) == canon


def test_canon_host_is_what_the_resolver_dials():
    got = {i[4][0] for i in socket.getaddrinfo(FW, 80, type=socket.SOCK_STREAM)}
    assert got == {i[4][0] for i in socket.getaddrinfo(config.canon_host(FW), 80, type=socket.SOCK_STREAM)}


def test_scope_functions_decide_on_the_canonical_spelling(excl_scope):
    for h in (FW, "admin.localhost.", "ADMIN.LOCALHOST", "ad­min.localhost", f"[{FW}]"):
        assert not config.host_in_scope(h), h
        assert not config.host_in_strict_scope(h), h
    assert config.excluded_by(FW) == "admin.localhost"
    assert config.host_in_scope("www.localhost")
    assert config.bare_host(f"{FW}:8080") == "admin.localhost"
    assert config.is_loopback_host("１２７.0.0.1")


def test_ambiguous_or_unconvertible_names_are_in_scope_of_nothing():
    data = {"scope_enabled": True, "allowed_hosts": ["*.de", "fass.de", "xn--fa-hia.de"], "excluded_hosts": []}
    assert not config.host_in_scope("faß.de", data)
    assert not config.host_in_scope("a..ü.de", data)
    assert config.host_in_scope("fass.de", data) and config.host_in_scope("xn--fa-hia.de", data)


def test_legit_idn_in_scope_under_both_spellings():
    for entry in ("münchen.de", "xn--mnchen-3ya.de", "*.münchen.de"):
        data = config._normalize({"scope_enabled": True, "allowed_hosts": [entry]})
        for h in ("münchen.de", "xn--mnchen-3ya.de", "München.DE."):
            assert config.host_in_scope(h, data), (entry, h)
        assert not config.host_in_scope("munchen.de", data)
    data = config._normalize({"scope_enabled": True, "allowed_hosts": ["*.de"], "excluded_hosts": ["münchen.de"]})
    assert not config.host_in_scope("xn--mnchen-3ya.de", data) and not config.host_in_scope("münchen.de", data)
    data = config._normalize({"scope_enabled": True, "allowed_hosts": ["*.de"], "excluded_hosts": ["*müller*.de"]})
    assert not config.host_in_scope("www.xn--mller-kva.de", data)       # www.müller.de: a Unicode glob exclusion
    assert config.host_in_scope("www.mueller.de", data)


def test_saved_scope_entries_are_stored_canonical(excl_scope):
    before = dict(config.load())
    config.save(dict(before, allowed_hosts=["München.de", "*.ｅxample.com", "10.0.0.0/8"],
                     excluded_hosts=["ａdmin.example.com"], cage_allow_hosts=["münchen.de:8443"]))
    d = config.load()
    assert d["allowed_hosts"] == ["xn--mnchen-3ya.de", "*.example.com", "10.0.0.0/8"]
    assert d["excluded_hosts"] == ["admin.example.com"]
    assert d["cage_allow_hosts"] == ["xn--mnchen-3ya.de:8443"]
    assert config.cage_tunnel_allowed("münchen.de", 8443)
    config.save(before)


# -- the engine's raw-socket send paths -------------------------------------------------------------------------
class _Hits:
    def __init__(self):
        self.n = 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.n += 1
            try:
                c.settimeout(1)
                c.recv(65536)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSECRET")
            except OSError:
                pass
            c.close()

    def close(self):
        self.sock.close()


@pytest.fixture
def sink():
    s = _Hits()
    yield s
    s.close()


@pytest.mark.parametrize("who", ["human", "agent"])
def test_verbatim_repeater_full_width_spelling_of_an_excluded_host_is_refused(agent_api, excl_scope, sink, who):
    c = agent_api.human if who == "human" else agent_api
    raw = "GET /x HTTP/1.1\nHost: admin.localhost\nHost: admin.localhost\n\n"      # duplicate Host -> verbatim
    r = c.post("/api/repeater/send", json={"raw": raw, "target": f"http://{FW}:{sink.port}"})
    assert r.status_code == 403, r.text
    assert "admin.localhost" in r.json()["detail"]
    r = c.post("/api/repeater/send", json={"raw": raw, "target": f"http://admin.localhost.:{sink.port}"})
    assert r.status_code == 403, r.text
    assert sink.n == 0


def test_raw_and_race_and_intruder_refuse_the_full_width_spelling(agent_api, excl_scope, sink):
    c = agent_api.human
    req = "GET /x HTTP/1.1\nHost: admin.localhost\n\n"
    r = c.post("/api/raw/send", json={"host": FW, "port": sink.port, "request1": req})
    assert r.status_code == 403, r.text
    r = c.post("/api/race/run", json={"host": FW, "port": sink.port, "request": req, "count": 2})
    assert r.status_code == 403, r.text
    r = c.post("/api/race/run", json={"host": f"http://{FW}:{sink.port}/", "request": req, "count": 2})
    assert r.status_code == 403, r.text
    r = c.post("/api/intruder/start", json={"scheme": "http", "host": FW, "port": sink.port,
                                            "request_text": "GET /i?x=§1§ HTTP/1.1\nHost: a\n\n",
                                            "payload_sets": [["a"]]})
    assert r.status_code == 403, r.text
    time.sleep(0.5)
    assert sink.n == 0


def test_raw_dial_uses_the_canonical_spelling_and_refuses_an_ambiguous_one(sink):
    from blackwall import raw
    s, _ = raw.open_connection("ｌocalhost", sink.port, False, 2)     # full-width l: localhost
    s.close()
    with pytest.raises(OSError, match="IDNA"):
        raw.open_connection("faß.localhost", sink.port, False, 2)


def test_netguard_resolves_the_spelling_it_checked(excl_scope):
    tok = netguard.agent_ctx.set(True)
    try:
        with pytest.raises(netguard.AgentBlocked):
            netguard.resolve_sync(FW, 80)                       # excluded under its canonical name
        with pytest.raises(netguard.AgentBlocked, match="IDNA"):
            netguard.resolve_sync("faß.localhost", 80)
    finally:
        netguard.agent_ctx.reset(tok)


# -- the proxy: the human listener and the agent listener (CONNECT) ---------------------------------------------
# mitmproxy itself answers a request line or CONNECT authority with a non-ASCII host 400 (checked: it never got to
# the addon, before or after the fix). These lock that in: whatever layer refuses it, nothing reaches the target.
def _proxy_get(port: int, target: str) -> bytes:
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(f"GET http://{target}/x HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode())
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


def test_proxy_listener_refuses_the_full_width_spelling_of_an_excluded_host(proxy, excl_scope, sink):
    time.sleep(1.1)                       # the proxy process re-reads the config by mtime
    out = _proxy_get(proxy, f"{FW}:{sink.port}")
    assert b"SECRET" not in out and sink.n == 0, out[:300]
    out = _proxy_get(proxy, f"www.localhost:{sink.port}")      # the control: an allowed sibling does get through
    assert b"SECRET" in out and sink.n == 1, out[:300]


def test_agent_listener_connect_with_the_full_width_spelling_of_an_excluded_host(tmp_path):
    from test_agent_listener_connect import WRAPPER, Sink, _free_port
    from test_cage import _lan_ips
    ips = _lan_ips()
    if not ips:
        pytest.skip("no non-loopback address on this host")
    sink = Sink(ips[0])
    port, agent_port = _free_port(), _free_port()
    (tmp_path / "wrap.py").write_text(WRAPPER)
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["*.example"], excluded_hosts=["admin.example"]))
    root = Path(__file__).resolve().parent.parent
    env = dict(os.environ, PYTHONPATH=str(root), AGENT_PROXY_PORT=str(agent_port), BW_TEST_PUBLIC_IP=ips[0],
               BW_TEST_PT_PORT=str(sink.port), BW_TEST_PRIVATE="0")
    proc = subprocess.Popen([str(Path(sys.executable).with_name("mitmdump")), "-q", "-s", str(tmp_path / "wrap.py"),
                             "--listen-host", "127.0.0.1", "--listen-port", str(port), "--mode", "regular",
                             "--mode", f"regular@{agent_port}", "--set", "connection_strategy=lazy",
                             "--set", f"confdir={tmp_path / 'conf'}"],
                            cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(150):
            try:
                socket.create_connection(("127.0.0.1", agent_port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.skip("mitmdump did not start")

        def connect(host):
            s = socket.create_connection(("127.0.0.1", agent_port), timeout=5)
            t = f"{host}:{sink.port}"
            s.sendall(f"CONNECT {t} HTTP/1.1\r\nHost: {t}\r\n\r\n".encode())
            s.settimeout(3)
            out = b""
            try:
                while b"\r\n\r\n" not in out:
                    d = s.recv(4096)
                    if not d:
                        break
                    out += d
                if out.startswith(b"HTTP/1.1 200"):
                    s.sendall(f"GET / HTTP/1.1\r\nHost: {t}\r\n\r\n".encode())   # the name it CONNECTed to (Host is judged too)
                    s.settimeout(2)
                    while True:
                        d = s.recv(4096)
                        if not d:
                            break
                        out += d
            except OSError:
                pass
            s.close()
            time.sleep(0.3)
            return out

        out = connect("ａdmin.example")
        assert b"SECRET" not in out and sink.conns == 0, out[:300]
        out = connect("www.example")                          # the control: an allowed sibling gets through
        assert b"SECRET" in out and sink.conns == 1, out[:300]
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        sink.close()
        config.save(before)
