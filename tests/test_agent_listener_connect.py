"""Agent listener: CONNECT is judged at CONNECT time (review B1, M1, M5).

A real mitmdump with the Blackwall addon and an agent listener; the "internet" is a server on a
LAN address of this host. The mitmdump child runs the addon through a tiny wrapper that tells the
internal-address guard to treat that one address as public (and resolves two fake names to it), so
the only thing standing between the agent and the server is the CONNECT/raw-TCP handling under test.
"""
from __future__ import annotations

import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from blackwall import config
from test_cage import _lan_ips

ROOT = Path(__file__).resolve().parent.parent

WRAPPER = '''
import os, socket
from blackwall import netguard
_ip = os.environ["BW_TEST_PUBLIC_IP"]
_orig = netguard.blocked_reason
netguard.blocked_reason = lambda ip, data=None: None if str(ip) == _ip else _orig(ip, data)
_gai = socket.getaddrinfo
def gai(host, *a, **k):
    if isinstance(host, str) and host.endswith(".example"):
        host = _ip
    return _gai(host, *a, **k)
socket.getaddrinfo = gai
from blackwall.addon import addons
'''


class Sink:
    """TCP server that counts connections and keeps every byte it received."""

    def __init__(self, ip: str) -> None:
        self.sock = socket.socket()
        self.sock.bind((ip, 0))
        self.sock.listen(16)
        self.ip, self.port = ip, self.sock.getsockname()[1]
        self.conns = 0
        self.data = b""
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.conns += 1
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c: socket.socket) -> None:
        try:
            c.settimeout(2)
            while True:
                d = c.recv(65536)
                if not d:
                    break
                self.data += d
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSECRET")
        except OSError:
            pass
        finally:
            c.close()

    def close(self) -> None:
        self.sock.close()


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def agent(tmp_path, monkeypatch):
    ips = _lan_ips()
    if not ips:
        pytest.skip("no non-loopback address on this host")
    ip = ips[0]
    port, agent_port = _free_port(), _free_port()
    wrapper = tmp_path / "wrap.py"
    wrapper.write_text(WRAPPER)
    before = dict(config.load())
    sink = Sink(ip)
    state = {"sink": sink, "port": agent_port, "proc": None}

    def start(scope=("inscope.example",), allow=(), passthrough=()):
        net = dict(before["network"], passthrough=list(passthrough))
        config.save(dict(before, scope_enabled=True, allowed_hosts=list(scope), excluded_hosts=[],
                         cage_allow_hosts=list(allow), network=net))
        env = dict(os.environ, PYTHONPATH=str(ROOT), AGENT_PROXY_PORT=str(agent_port), BW_TEST_PUBLIC_IP=ip)
        opts = ["--mode", "regular", "--mode", f"regular@{agent_port}", "--set", "connection_strategy=lazy",
                "--set", f"confdir={tmp_path / 'conf'}"]
        for h in passthrough:
            opts += ["--set", f"ignore_hosts=^{h}(:\\d+)?$"]
        mitmdump = Path(sys.executable).with_name("mitmdump")
        state["proc"] = subprocess.Popen(
            [str(mitmdump), "-q", "-s", str(wrapper), "--listen-host", "127.0.0.1", "--listen-port", str(port), *opts],
            cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(150):
            try:
                socket.create_connection(("127.0.0.1", agent_port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.1)
        pytest.skip("mitmdump did not start")

    state["start"] = start
    yield state
    if state["proc"]:
        state["proc"].terminate()
        state["proc"].wait(timeout=10)
    sink.close()
    config.save(before)


def _connect(agent, target: str, payload: bytes, wait: float = 1.5) -> bytes:
    """CONNECT target through the agent listener; return the CONNECT status line + what came back."""
    s = socket.create_connection(("127.0.0.1", agent["port"]), timeout=5)
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    s.settimeout(3)
    head = b""
    try:
        while b"\r\n\r\n" not in head:
            d = s.recv(4096)
            if not d:
                break
            head += d
    except OSError:
        pass
    got = head
    if head.startswith(b"HTTP/1.1 200") and payload:
        try:
            s.sendall(payload)
            s.settimeout(wait)
            while True:
                d = s.recv(4096)
                if not d:
                    break
                got += d
        except OSError:
            pass
    s.close()
    time.sleep(0.3)
    return got


def _hello(sni: str | None) -> bytes:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    inb, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inb, out, server_hostname=sni)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


RAW = [
    pytest.param(b"\x00\x01\x02\x03binary", id="binary"),
    pytest.param(b"123 hello\r\n", id="digits"),
    pytest.param(b"\r\nGET / HTTP/1.1\r\nHost: other.example\r\n\r\n", id="leading-crlf-http"),
]


@pytest.mark.parametrize("payload", RAW)
def test_connect_to_out_of_scope_host_then_raw_bytes_never_reaches_the_server(agent, payload):
    agent["start"]()
    out = _connect(agent, f"{agent['sink'].ip}:{agent['sink'].port}", payload)
    assert b"SECRET" not in out
    assert agent["sink"].conns == 0 and agent["sink"].data == b""


def test_plain_http_after_connect_to_out_of_scope_host_is_still_blocked(agent):
    agent["start"]()
    out = _connect(agent, f"{agent['sink'].ip}:{agent['sink'].port}", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert b"SECRET" not in out and agent["sink"].conns == 0


def test_passthrough_host_outside_scope_is_not_tunnelled_on_the_agent_listener(agent):
    agent["start"](passthrough=("pass.example",))
    out = _connect(agent, f"pass.example:{agent['sink'].port}", b"GET / HTTP/1.1\r\nHost: pass.example\r\n\r\n")
    assert b"SECRET" not in out
    assert agent["sink"].conns == 0 and agent["sink"].data == b""


def test_raw_bytes_to_an_in_scope_host_are_killed_on_the_agent_listener(agent):
    agent["start"](scope=("inscope.example",))
    out = _connect(agent, f"inscope.example:{agent['sink'].port}", b"\x00\x01\x02 raw")
    assert b"SECRET" not in out and agent["sink"].conns == 0


def test_allow_host_tunnel_requires_matching_sni(agent):
    sink = agent["sink"]
    agent["start"](allow=(f"allowed.example:{sink.port}",))
    target = f"allowed.example:{sink.port}"
    # positive control: the ClientHello names the CONNECT host -> tunnelled
    out = _connect(agent, target, _hello("allowed.example"))
    assert b"SECRET" in out and sink.conns == 1
    # another site behind the same address, no SNI at all, and non-TLS bytes -> refused
    before = sink.conns
    for payload in (_hello("other.example"), _hello(None), b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n"):
        out = _connect(agent, target, payload)
        assert b"SECRET" not in out
    assert sink.conns == before
