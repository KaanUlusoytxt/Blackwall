"""Field-session gaps: MCP ``@scope`` allow-list, passthrough for the agent browser (captcha / SSO),
``send_request`` header pairs + binary bodies, and ``excluded_by`` in out-of-scope reports.

The send tests look at the raw bytes a local server receives; the proxy tests run a real mitmdump
with Blackwall's addon (normal + agent listener) and talk to it over sockets."""
from __future__ import annotations

import base64
import socket
import sqlite3
import time

import httpx
import pytest

from blackwall import config, db, mcp_server, netcfg
from blackwall.mcp_tools import engine as mcp_engine
from test_agentbrowser_containment import AGENT_PORT, _cfg, _run_request, agent_port_env  # noqa: F401


class _ClientOf:
    """What ``mcp_tools.engine._client()`` returns: the FastAPI test client without closing it on exit."""

    def __init__(self, api):
        self.api = api

    def __enter__(self):
        return self.api

    def __exit__(self, *a):
        return False


@pytest.fixture
def engine(api, monkeypatch):
    """MCP tools talk to the in-process engine; scope config is restored afterwards."""
    monkeypatch.setattr(mcp_engine, "_client", lambda: _ClientOf(api))
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    before = dict(config.load())
    yield api
    config.save(before)


def _scope(**kw):
    config.save(dict(config.load(), **kw))


# -- 1) BLACKWALL_ALLOWED_HOSTS=@scope -----------------------------------------------------------------
def test_scope_mode_follows_the_engine_scope(engine, monkeypatch):
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "@scope")
    _scope(scope_enabled=True, allowed_hosts=["*.krisp.ai", "10.1.0.0/16"], excluded_hosts=["*dev*.krisp.ai"])
    assert mcp_server._host_allowed("app.krisp.ai")
    assert mcp_server._host_allowed("krisp.ai")
    assert mcp_server._host_allowed("10.1.2.3")
    assert not mcp_server._host_allowed("evil.com")
    assert not mcp_server._host_allowed("developers.krisp.ai")            # exclusion wins
    with pytest.raises(ValueError, match=r"excluded by '\*dev\*\.krisp\.ai'"):
        mcp_engine._require_allowed("developers.krisp.ai")
    mcp_engine._require_allowed("app.krisp.ai")
    # the scope is read at call time: a change in the engine applies to the next call
    _scope(allowed_hosts=["*.other.test"], excluded_hosts=[])
    assert not mcp_server._host_allowed("app.krisp.ai") and mcp_server._host_allowed("x.other.test")


@pytest.mark.parametrize("cfg", [dict(scope_enabled=False, allowed_hosts=["a.test"]),
                                 dict(scope_enabled=True, allowed_hosts=[])])
def test_scope_mode_refuses_when_scope_is_off_or_empty(engine, monkeypatch, cfg):
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "@scope")
    _scope(excluded_hosts=[], **cfg)
    assert not mcp_server._host_allowed("a.test")
    with pytest.raises(ValueError, match="off or empty"):
        mcp_engine._require_allowed("a.test")


def test_scope_mode_fails_closed_when_the_engine_is_unreachable(monkeypatch):
    class Down:
        def __enter__(self):
            raise httpx.ConnectError("down")

        def __exit__(self, *a):
            return False
    monkeypatch.setattr(mcp_engine, "_client", lambda: Down())
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "@scope")
    assert not mcp_server._host_allowed("a.test")
    with pytest.raises(ValueError, match="could not be read"):
        mcp_engine._require_allowed("a.test")


def test_scope_mode_only_for_the_exact_value(monkeypatch):
    for v in ("@scope,a.test", "@scopes", "a.test @scope"):
        monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", v)
        assert not mcp_server._scope_mode()
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "a.test")      # literal lists unchanged
    monkeypatch.setattr(config, "host_in_scope", lambda host, data=None: True)
    assert mcp_server._host_allowed("a.test") and not mcp_server._host_allowed("b.test")
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "")
    with pytest.raises(ValueError, match="not set"):
        mcp_engine._require_allowed("a.test")


def test_scope_mode_gates_send_request_on_the_wire(engine, wire, monkeypatch):
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "@scope")
    _scope(scope_enabled=True, allowed_hosts=["127.0.0.0/8"], excluded_hosts=[])
    assert mcp_server.send_request(wire.origin + "/ok")["status"] == 200
    assert len(wire.requests) == 1
    _scope(excluded_hosts=["127.0.*"])
    with pytest.raises(ValueError, match=r"excluded by '127\.0\.\*'"):
        mcp_server.send_request(wire.origin + "/blocked")
    _scope(scope_enabled=False)
    with pytest.raises(ValueError, match="off or empty"):
        mcp_server.send_request(wire.origin + "/blocked")
    assert len(wire.requests) == 1                                # nothing else left the machine


def test_repo_mcp_json_is_untouched():
    import subprocess
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    out = subprocess.run(["git", "diff", "main", "--", ".mcp.json"], cwd=root, capture_output=True, text=True)
    assert out.stdout == ""


# -- 3) send_request: header pairs, base64 bodies ------------------------------------------------------
@pytest.fixture
def sender(engine, wire, monkeypatch):
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    _scope(scope_enabled=False, excluded_hosts=[])
    return wire


def _hdr_lines(raw: bytes) -> list[bytes]:
    return raw.split(b"\r\n\r\n", 1)[0].split(b"\r\n")[1:]


def test_send_request_headers_as_pairs_keep_duplicates(sender):
    mcp_server.send_request(sender.origin + "/p", headers=[["X-A", "1"], ["X-A", "2"], ["X-B", "3"]])
    lines = _hdr_lines(sender.requests[-1])
    assert [ln for ln in lines if ln.lower().startswith(b"x-a:")] == [b"X-A: 1", b"X-A: 2"]
    assert b"X-B: 3" in lines
    mcp_server.send_request(sender.origin + "/p", headers={"X-C": "4"})          # dict form as before
    assert b"X-C: 4" in _hdr_lines(sender.requests[-1])
    with pytest.raises(ValueError, match="pairs"):
        mcp_server.send_request(sender.origin + "/p", headers=[["only-name"]])
    assert len(sender.requests) == 2


def test_send_request_base64_body_is_sent_byte_for_byte(sender):
    blob = bytes(range(256)) + b"\r\n--x\r\n\x00\xff"
    r = mcp_server.send_request(sender.origin + "/up", method="POST", body_base64=base64.b64encode(blob).decode(),
                                headers=[["Content-Type", "application/octet-stream"]])
    assert r["status"] == 200
    head, _, body = sender.requests[-1].partition(b"\r\n\r\n")
    assert body == blob and f"Content-Length: {len(blob)}".encode() in head.split(b"\r\n")


def test_send_request_body_and_base64_are_exclusive_and_validated(sender):
    with pytest.raises(ValueError, match="not both"):
        mcp_server.send_request(sender.origin + "/", method="POST", body="a", body_base64="YQ==")
    with pytest.raises(ValueError, match="base64"):
        mcp_server.send_request(sender.origin + "/", method="POST", body_base64="***")
    assert sender.requests == []


def test_send_request_base64_body_across_redirects(sender):
    sender.responses[b"POST /r303 "] = b"HTTP/1.1 303 See Other\r\nLocation: /after\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    sender.responses[b"POST /r307 "] = b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /again\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    blob = b"\x00\x01\x02binary\xff"
    b64 = base64.b64encode(blob).decode()
    r = mcp_server.send_request(sender.origin + "/r303", method="POST", body_base64=b64, follow_redirects=True)
    assert r["redirects"] and r["status"] == 200
    first, second = sender.requests[-2:]
    assert first.partition(b"\r\n\r\n")[2] == blob
    assert second.startswith(b"GET /after ") and second.partition(b"\r\n\r\n")[2] == b""    # 303 drops it
    sender.requests.clear()
    mcp_server.send_request(sender.origin + "/r307", method="POST", body_base64=b64, follow_redirects=True)
    first, second = sender.requests[-2:]
    assert second.startswith(b"POST /again ") and second.partition(b"\r\n\r\n")[2] == blob   # 307 keeps it


# -- 4) excluded_by ------------------------------------------------------------------------------------
def test_excluded_by_names_the_matching_entry():
    cfg = _cfg(scope_enabled=True, allowed_hosts=["*.krisp.ai", "tokenizertest.krisp.ai"],
               excluded_hosts=["admin.krisp.ai", "*dev*.krisp.ai", "*test*.krisp.ai"])
    assert config.excluded_by("developers.krisp.ai", cfg) == "*dev*.krisp.ai"      # globs match dots, as before
    assert config.excluded_by("admin.krisp.ai", cfg) == "admin.krisp.ai"
    assert config.excluded_by("app.krisp.ai", cfg) is None
    assert config.excluded_by("tokenizertest.krisp.ai", cfg) is None               # listed by name: stays in scope
    assert config.host_in_scope("tokenizertest.krisp.ai", cfg)
    assert not config.host_in_scope("developers.krisp.ai", cfg)
    assert config.excluded_by("evil.com", cfg) is None                              # merely not allowed
    assert config.out_of_scope_note("developers.krisp.ai", cfg) == " (excluded by '*dev*.krisp.ai')"
    assert config.out_of_scope_note("evil.com", cfg) == ""
    assert config.excluded_by("developers.krisp.ai", _cfg(scope_enabled=False, excluded_hosts=["*dev*"])) is None


def test_proxy_block_message_says_which_exclusion(monkeypatch):
    cfg = _cfg(scope_enabled=True, allowed_hosts=["*.krisp.ai"], excluded_hosts=["*dev*.krisp.ai"])
    f = _run_request("developers.krisp.ai", False, cfg)
    assert f.response.status_code == 403 and "excluded by '*dev*.krisp.ai'" in f.response.text
    f = _run_request("evil.com", False, cfg)
    assert f.response.status_code == 403 and "excluded" not in f.response.text


def test_probe_hosts_reports_the_exclusion(engine, wire, monkeypatch):
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "*.krisp.ai 127.0.0.1")
    _scope(scope_enabled=True, allowed_hosts=["*.krisp.ai", "127.0.0.1"], excluded_hosts=["*dev*.krisp.ai"])
    out = mcp_server.probe_hosts(hosts=["developers.krisp.ai", f"127.0.0.1:{wire.port}"], schemes=["http"], timeout=30)
    assert out["out_of_scope"] == ["developers.krisp.ai"]
    assert out["out_of_scope_detail"] == [{"host": "developers.krisp.ai", "excluded_by": "*dev*.krisp.ai"}]
    assert [r for r in out["rows"] if r.get("skipped")][0]["excluded_by"] == "*dev*.krisp.ai"
    assert any(r["status"] == 200 for r in out["rows"])
    # in @scope mode the MCP layer's own refusal names the entry too
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "@scope")
    out = mcp_server.probe_hosts(hosts=["developers.krisp.ai", f"127.0.0.1:{wire.port}"], schemes=["http"], timeout=30)
    assert out["not_in_allow_list"] == ["developers.krisp.ai"]
    assert out["not_in_allow_list_excluded_by"] == [{"host": "developers.krisp.ai", "excluded_by": "*dev*.krisp.ai"}]


# -- 2) passthrough: captcha / SSO hosts for the agent browser -------------------------------------------
def test_passthrough_options_and_loopback_guard(monkeypatch):
    st = netcfg.normalize_settings({"passthrough": ["www.google.com", "*.gstatic.com", "localhost", "127.0.0.1",
                                                    "*.localhost", "bw.lan", "^.*$"]})
    monkeypatch.setenv("BLACKWALL_UI_HOSTS", "bw.lan")
    with_agent = netcfg.mitm_options(st, 8081)["ignore_hosts"]
    assert with_agent == [netcfg.host_pattern("www.google.com"), netcfg.host_pattern("*.gstatic.com")]
    # without an agent listener nothing is filtered (old behaviour)
    assert len(netcfg.mitm_options(st)["ignore_hosts"]) == 7
    assert netcfg.reaches_loopback("::1") and netcfg.reaches_loopback(r"^127\..*")
    assert not netcfg.reaches_loopback("recaptcha.net") and not netcfg.reaches_loopback("*.example.com")


def test_passthrough_never_makes_a_host_usable_by_the_tools(engine, wire, monkeypatch):
    _scope(scope_enabled=True, allowed_hosts=["127.0.0.1"], excluded_hosts=[],
           network=dict(config.load()["network"], passthrough=["www.google.com", "*.gstatic.com"]))
    assert not config.host_in_scope("www.google.com") and config.agent_block_reason("www.google.com")
    r = engine.post("/api/repeater/send", json={"method": "GET", "url": "http://www.google.com/x"})
    assert r.status_code == 403
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "www.google.com")
    with pytest.raises(ValueError, match="out of scope"):
        mcp_server.send_request("http://www.google.com/recaptcha/api.js")
    assert wire.requests == []


def _talk(port: int, data: bytes, wait: float = 0.4) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as c:
        c.sendall(data)
        c.settimeout(3)
        try:
            out = c.recv(400)
        except OSError:
            out = b""
        time.sleep(wait)
    return out


def _flows_for(host: str) -> int:
    conn = db.connect()
    try:
        return conn.execute("SELECT COUNT(*) FROM flows WHERE host = ?", (host,)).fetchone()[0]
    except sqlite3.Error:
        return 0
    finally:
        conn.close()


def _wait_for(pred, timeout=15.0):
    """True once ``pred()`` is truthy. A refused connection is "not yet": on a loaded runner the proxy's listener
    can still be coming up when the first probe is sent."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if pred():
                return True
        except OSError:
            pass
        time.sleep(0.25)
    return False


def test_real_proxy_passthrough_on_both_listeners(wire, tmp_path, tmp_path_factory, monkeypatch):
    """CONNECT to a passthrough host is tunnelled untouched on the normal listener (the upstream gets the
    CONNECT as-is: no TLS interception, no global header, no History row). On the agent listener it is a
    checked tunnel: the CONNECT goes through, but only TLS with a matching SNI is relayed (here the
    bytes are not TLS, so nothing is). Plain HTTP to a passthrough host is NOT a tunnel."""
    from conftest import _free_port, start_mitm
    port, agent_port = _free_port(), _free_port()
    monkeypatch.setenv("AGENT_PROXY_PORT", str(agent_port))
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["target.test"], excluded_hosts=[],
                     global_headers=[{"name": "X-Researcher", "value": "me", "enabled": True}],
                     match_replace=[],
                     network=dict(before["network"], upstream=f"http://127.0.0.1:{wire.port}",
                                  passthrough=["www.google.com", "*.gstatic.com", "127.0.0.1", "localhost"])))
    proc = start_mitm(tmp_path_factory.mktemp("mitm-pt"), port, agent_port)
    try:
        def tunnelled(p, host):
            wire.requests.clear()
            # (mitmproxy decides ignore / intercept once the client sent its first bytes)
            _talk(p, f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\nGARBAGE-NOT-TLS".encode())
            return [r for r in wire.requests if r.startswith(f"CONNECT {host}:443".encode())]
        assert _wait_for(lambda: tunnelled(port, "www.google.com"))     # settings applied
        for name, p in (("normal", port), ("agent", agent_port)):
            got = tunnelled(p, "www.gstatic.com")
            if p == agent_port:
                # agent listener: the CONNECT is accepted (checked tunnel), but the non-TLS bytes that follow are
                # refused, so the upstream never sees anything for it
                assert wire.requests == [], name
            else:
                assert got and b"x-researcher" not in got[0].lower(), name    # untouched: no global header
            # (the agent listener's refused non-TLS tunnel leaves one BLOCKED CONNECT row; nothing else)
            assert _flows_for("www.gstatic.com") == (1 if p == agent_port else 0), name
            # plain HTTP is not a tunnel: the proxy still judges it (out of scope -> blocked)
            wire.requests.clear()
            r = _talk(p, b"GET http://www.google.com/x HTTP/1.1\r\nHost: www.google.com\r\nConnection: close\r\n\r\n")
            assert r.startswith(b"HTTP/1.1 403") and wire.requests == [], name
        # an in-scope request on either listener carries the global (researcher) headers: the agent browser adds
        # none itself, the proxy does, as the README says
        for name, p in (("normal", port), ("agent", agent_port)):
            wire.requests.clear()
            r = _talk(p, b"GET http://target.test/hdr HTTP/1.1\r\nHost: target.test\r\nConnection: close\r\n\r\n")
            got = [q for q in wire.requests if q.startswith(b"GET http://target.test/hdr")]
            assert r.startswith(b"HTTP/1.1 200") and got and b"x-researcher: me" in got[0].lower(), name
        # loopback / the UI stay unreachable for the agent even with a passthrough entry for them
        wire.requests.clear()
        _talk(agent_port, (f"CONNECT 127.0.0.1:{wire.port} HTTP/1.1\r\nHost: 127.0.0.1:{wire.port}\r\n\r\n"
                           "GET /secret HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").encode())
        assert wire.requests == [], wire.requests      # not tunnelled (the old behaviour forwarded the CONNECT)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        config.save(before)


def test_passthrough_added_live_drops_established_intercepted_tunnel(wire, tmp_path_factory, monkeypatch):
    """A host added to the passthrough list while the engine runs must take effect for a browser that
    already holds an intercepted keep-alive tunnel to it: that connection is closed so the next CONNECT
    is tunnelled (before, only a restart helped: the old tunnel kept answering BLOCKED)."""
    import ssl
    from conftest import _free_port, start_mitm
    port, agent_port = _free_port(), _free_port()
    monkeypatch.setenv("AGENT_PROXY_PORT", str(agent_port))
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["target.test"], excluded_hosts=[], match_replace=[],
                     network=dict(before["network"], upstream=f"http://127.0.0.1:{wire.port}", passthrough=[])))
    proc = start_mitm(tmp_path_factory.mktemp("mitm-live"), port, agent_port)
    try:
        # The listener is open before the addon has applied the upstream setting, and applying it
        # restarts the listener (a CONNECT sent in between is reset). Wait until a request for an
        # in-scope host really goes through the upstream.
        assert _wait_for(lambda: _upstream_applied(port, wire)), "the proxy never applied the upstream"
        s = socket.create_connection(("127.0.0.1", port), timeout=3)
        s.sendall(b"CONNECT www.google.com:443 HTTP/1.1\r\nHost: www.google.com:443\r\n\r\n")
        assert s.recv(200).startswith(b"HTTP/1.1 200")
        ctxt = ssl.create_default_context()
        ctxt.check_hostname, ctxt.verify_mode = False, ssl.CERT_NONE
        t = ctxt.wrap_socket(s, server_hostname="www.google.com")
        t.sendall(b"GET /x HTTP/1.1\r\nHost: www.google.com\r\n\r\n")
        assert t.recv(400).startswith(b"HTTP/1.1 403")          # intercepted and out of scope
        config.save(dict(config.load(), network=dict(config.load()["network"], passthrough=["www.google.com"])))
        t.settimeout(1.0)
        closed = _wait_for(lambda: _closed(t), 10)
        assert closed, "the established intercepted tunnel stayed open after the passthrough change"
        wire.requests.clear()
        _talk(port, b"CONNECT www.google.com:443 HTTP/1.1\r\nHost: www.google.com:443\r\n\r\nGARBAGE")
        assert any(r.startswith(b"CONNECT www.google.com:443") for r in wire.requests)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        config.save(before)


def _upstream_applied(port: int, wire) -> bool:
    """True once the proxy on ``port`` forwards an in-scope request (target.test) to the upstream wire:
    the network settings are applied and the listener is no longer being restarted."""
    wire.requests.clear()
    try:
        r = _talk(port, b"GET http://target.test/ready HTTP/1.1\r\nHost: target.test\r\nConnection: close\r\n\r\n",
                  wait=0)
    except OSError:          # refused / reset while the listener restarts
        return False
    return r.startswith(b"HTTP/1.1 200") and any(q.startswith(b"GET http://target.test/ready") for q in wire.requests)


def _closed(sock) -> bool:
    try:
        sock.sendall(b"GET /x HTTP/1.1\r\nHost: www.google.com\r\n\r\n")
        return sock.recv(400) == b""
    except socket.timeout:
        return False
    except OSError:
        return True
