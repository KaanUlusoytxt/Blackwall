"""Agent listener: CONNECT is judged at CONNECT time (review B1, M1, M5).

A real mitmdump with the Blackwall addon and an agent listener; the "internet" is a server on a
LAN address of this host. The mitmdump child runs the addon through a tiny wrapper that tells the
internal-address guard to treat that one address as public (and resolves two fake names to it), so
the only thing standing between the agent and the server is the CONNECT/raw-TCP handling under test.
"""
from __future__ import annotations

import contextlib
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from conftest import _free_port

from blackwall import config, netcfg
from test_cage import _lan_ips

ROOT = Path(__file__).resolve().parent.parent

WRAPPER = '''
import os, socket
from blackwall import netguard, netcfg
netcfg.AGENT_PASSTHROUGH_PORTS += (int(os.environ["BW_TEST_PT_PORT"]),)   # the sink's random port stands in for 443
_ip = os.environ["BW_TEST_PUBLIC_IP"]
_orig = netguard.blocked_reason
if os.environ.get("BW_TEST_PRIVATE") != "1":   # "1": the names resolve to an address the guard keeps blocking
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
    state = {"sink": sink, "port": agent_port, "main_port": port, "proc": None}

    def start(scope=("inscope.example",), allow=(), passthrough=(), private=False):
        net = dict(before["network"], passthrough=list(passthrough))
        config.save(dict(before, scope_enabled=True, allowed_hosts=list(scope), excluded_hosts=[],
                         cage_allow_hosts=list(allow), network=net))
        env = dict(os.environ, PYTHONPATH=str(ROOT), AGENT_PROXY_PORT=str(agent_port), BW_TEST_PUBLIC_IP=ip,
                   BW_TEST_PT_PORT=str(sink.port),
                   BW_TEST_PRIVATE="1" if private else "0")
        opts = ["--mode", "regular", "--mode", f"regular@{agent_port}", "--set", "connection_strategy=lazy",
                "--set", f"confdir={tmp_path / 'conf'}"]
        # the real option, as the addon's network loop would set it: it must NOT open an unchecked tunnel here
        pats = [netcfg.host_pattern(h) for h in passthrough if not netcfg.reaches_loopback(h)]
        for pat in pats:
            opts += ["--set", f"ignore_hosts={pat}"]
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


def test_passthrough_tunnel_requires_tls_with_matching_sni(agent):
    sink = agent["sink"]
    agent["start"](passthrough=("pass.example",))
    target = f"pass.example:{sink.port}"
    # positive control: the ClientHello names the CONNECT host -> tunnelled (not intercepted, not in scope)
    out = _connect(agent, target, _hello("pass.example"))
    assert b"SECRET" in out and sink.conns == 1
    # a sub-domain of the entry is covered as on the main listener, with its own SNI
    out = _connect(agent, f"cdn.pass.example:{sink.port}", _hello("cdn.pass.example"))
    assert b"SECRET" in out and sink.conns == 2
    before = sink.conns
    # another site behind the same address, no SNI, non-TLS bytes (also plain HTTP): the server gets nothing
    for payload in (_hello("other.example"), _hello(None), b"GET / HTTP/1.1\r\nHost: pass.example\r\n\r\n",
                    b"\x00\x01\x02\x03binary", b"123 hello\r\n"):
        out = _connect(agent, target, payload)
        assert b"SECRET" not in out
    assert sink.conns == before


def test_passthrough_tunnel_is_not_recorded_in_history(agent):
    from blackwall import db
    db.init_db()
    conn = db.connect()
    n = conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0]
    agent["start"](passthrough=("pass.example",))
    out = _connect(agent, f"pass.example:{agent['sink'].port}", _hello("pass.example"))
    assert b"SECRET" in out
    assert conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == n


def test_host_not_in_passthrough_is_still_refused_at_connect(agent):
    agent["start"](passthrough=("pass.example",))
    out = _connect(agent, f"notlisted.example:{agent['sink'].port}", _hello("notlisted.example"))
    assert out.startswith(b"HTTP/1.1 403") and b"blocked-out-of-scope" in out.lower()
    assert agent["sink"].conns == 0


@pytest.mark.parametrize("entry", ["127.0.0.1", "localhost", "*.localhost"])
def test_loopback_passthrough_entry_is_not_tunnelled_on_the_agent_listener(agent, entry):
    agent["start"](passthrough=(entry,))
    sink = agent["sink"]
    out = _connect(agent, f"127.0.0.1:{sink.port}", _hello(None))
    assert b"SECRET" not in out and sink.conns == 0
    out = _connect(agent, f"localhost:{sink.port}", _hello("localhost"))
    assert b"SECRET" not in out and sink.conns == 0


def test_ip_literal_passthrough_entry_is_not_tunnelled_on_the_agent_listener(agent):
    sink = agent["sink"]
    agent["start"](passthrough=(sink.ip,))
    for payload in (_hello(None), _hello(sink.ip), b"\x00raw"):
        out = _connect(agent, f"{sink.ip}:{sink.port}", payload)
        assert b"SECRET" not in out
    assert sink.conns == 0


def test_passthrough_name_resolving_to_an_internal_address_is_not_dialled(agent):
    sink = agent["sink"]
    agent["start"](passthrough=("pass.example",), private=True)   # the guard keeps the sink's LAN address blocked
    out = _connect(agent, f"pass.example:{sink.port}", _hello("pass.example"))
    assert b"SECRET" not in out and sink.conns == 0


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


def test_ignore_hosts_sni_cannot_open_a_raw_relay_to_an_in_scope_host(agent):
    sink = agent["sink"]
    agent["start"](scope=("inscope.example",), passthrough=("pass.example",))
    # in-scope CONNECT, then the SNI of a pass-through host (what mitmproxy's own ignore_hosts matches) + raw bytes
    out = _connect(agent, f"inscope.example:{sink.port}", _hello("pass.example") + b"RAWEXFIL /secret\r\n")
    assert b"SECRET" not in out
    assert sink.conns == 0 and b"RAWEXFIL" not in sink.data


def test_regex_passthrough_entry_is_not_tunnelled_on_the_agent_listener(agent):
    sink = agent["sink"]
    agent["start"](passthrough=(r"pass\.ex",))
    out = _connect(agent, f"pass.exfil.example:{sink.port}", _hello("pass.exfil.example"))
    assert b"SECRET" not in out and sink.conns == 0


def test_passthrough_tunnel_is_only_for_port_443(agent):
    sink = agent["sink"]
    agent["start"](passthrough=("pass.example",))
    out = _connect(agent, f"pass.example:{sink.port + 1}", _hello("pass.example"))
    assert out.startswith(b"HTTP/1.1 403") and b"SECRET" not in out and sink.conns == 0
    assert netcfg.AGENT_PASSTHROUGH_PORTS[0] == 443


def _rows(host_like: str):
    from blackwall import db
    return db.connect().execute(
        "SELECT method, source, host, port, error FROM flows WHERE host LIKE ? AND method = 'CONNECT'",
        (host_like,)).fetchall()


def test_refused_connect_leaves_one_blocked_history_row(agent):
    from blackwall import db
    sink = agent["sink"]
    agent["start"]()
    db.connect().execute("DELETE FROM flows WHERE method = 'CONNECT' AND host = 'refused1.example'")
    db.connect().commit()
    for _ in range(5):
        out = _connect(agent, f"refused1.example:{sink.port}", _hello("refused1.example"))
        assert out.startswith(b"HTTP/1.1 403")
    rows = _rows("refused1.example")
    assert len(rows) == 1
    assert rows[0]["source"] == "blocked" and rows[0]["port"] == sink.port
    assert str(rows[0]["error"]).startswith("BLOCKED")


def test_refused_passthrough_tunnel_leaves_a_blocked_row_with_the_reason(agent):
    from blackwall import db
    sink = agent["sink"]
    agent["start"](passthrough=("pass.example",))
    db.connect().execute("DELETE FROM flows WHERE method = 'CONNECT' AND host = 'pass.example'")
    db.connect().commit()
    for _ in range(3):
        _connect(agent, f"pass.example:{sink.port}", _hello("other.example"))
    rows = _rows("pass.example")
    assert len(rows) == 1 and "tunnel refused: SNI mismatch" in rows[0]["error"]
    # an allowed tunnel leaves no row (see test_passthrough_tunnel_is_not_recorded_in_history)
    assert b"SECRET" in _connect(agent, f"pass.example:{sink.port}", _hello("pass.example"))
    assert len(_rows("pass.example")) == 1


# -- the model API is never tunnelled for an agent (it goes through the model gate) ------------------------------
MODEL_API = ["api.anthropic.com:443", "API.Anthropic.COM:443", "api.anthropic.com.:443", "console.anthropic.com:443",
             "160.79.104.10:443", "2689558538:443", "[2607:6bc0::10]:443"]


def test_model_api_connect_is_refused_whatever_is_listed(agent):
    agent["start"](allow=("api.anthropic.com", "*.anthropic.com", "160.79.104.10", "2607:6bc0::10"),
                   passthrough=("api.anthropic.com", "*.anthropic.com"))
    for target in MODEL_API:
        assert _connect(agent, target, b"").startswith(b"HTTP/1.1 403"), target
    s = socket.create_connection(("127.0.0.1", agent["port"]), timeout=5)
    s.sendall(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n")
    out = b""
    while b"ANTHROPIC_BASE_URL" not in out and (d := s.recv(4096)):
        out += d
    s.close()
    assert b"model gate" in out                                                  # the refusal says where to go
    # the human's own listener is as before (nothing is sent after the CONNECT, so nothing is dialled)
    assert _connect({"port": agent["main_port"]}, "api.anthropic.com:443", b"").startswith(b"HTTP/1.1 200")


def test_listed_ip_is_not_a_tunnel_to_the_model_api(agent):
    sink = agent["sink"]
    agent["start"](allow=(f"{sink.ip}:{sink.port}",))
    target, hello = f"{sink.ip}:{sink.port}", _hello("API.anthropic.com")
    assert b"SECRET" not in _connect(agent, target, hello) and sink.conns == 0
    s = socket.create_connection(("127.0.0.1", agent["port"]), timeout=5)       # the name arrives in small pieces
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    assert b" 200 " in s.recv(4096)
    for part in (hello[:1], hello[1:2], hello[2:40], hello[40:]):
        with contextlib.suppress(OSError):
            s.sendall(part)
        time.sleep(0.2)
    s.close()
    assert sink.conns == 0
    assert b"SECRET" in _connect(agent, target, _hello(None)) and sink.conns == 1      # the address itself still works


def test_a_client_hello_in_two_segments_still_opens_an_allowed_tunnel(agent):
    sink, hello = agent["sink"], _hello("allowed.example")
    agent["start"](allow=(f"allowed.example:{sink.port}",))
    for cut in (1, 100):
        s = socket.create_connection(("127.0.0.1", agent["port"]), timeout=5)
        s.sendall(f"CONNECT allowed.example:{sink.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        assert b" 200 " in s.recv(4096)
        s.sendall(hello[:cut])
        time.sleep(0.3)
        s.sendall(hello[cut:])
        assert b"SECRET" in s.recv(4096), cut
        s.close()
    assert sink.data == hello * 2
