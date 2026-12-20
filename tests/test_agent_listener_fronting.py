"""Agent listener: the Host header, HTTP/2 ``:authority`` and the TLS SNI are judged like the dialled host
(domain fronting). Before, only the CONNECT target / URL host was checked, so ``GET http://in-scope/`` with
``Host: victim`` - or ``CONNECT in-scope:443`` then SNI / Host ``victim`` - reached the victim site through a
shared front (CDN, virtual hosts); History said ``host=in-scope``.

A real mitmdump with the Blackwall addon; every ``*.example`` name resolves to a server on a LAN address of
this host (see test_agent_listener_connect). The human listener is unchanged.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from blackwall import config, db
from conftest import _self_signed
from test_agent_listener_connect import WRAPPER, _free_port
from test_cage import _lan_ips

ROOT = Path(__file__).resolve().parent.parent


class Origin:
    """HTTP/1.1 server (plain or TLS) that records the SNI and every request head it gets."""

    def __init__(self, ip: str, tls: tuple[str, str] | None = None) -> None:
        self.sock = socket.socket()
        self.sock.bind((ip, 0))
        self.sock.listen(16)
        self.ip, self.port = ip, self.sock.getsockname()[1]
        self.snis: list = []
        self.requests: list[bytes] = []
        self.ctx = None
        if tls:
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ctx.load_cert_chain(*tls)
            self.ctx.set_alpn_protocols(["http/1.1"])
            self.ctx.sni_callback = lambda sock, name, _c: self.snis.append(name)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c: socket.socket) -> None:
        try:
            c.settimeout(3)
            if self.ctx:
                c = self.ctx.wrap_socket(c, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:
                d = c.recv(65536)
                if not d:
                    return
                data += d
            self.requests.append(data)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nORIGIN")
        except (OSError, ssl.SSLError):
            pass
        finally:
            c.close()

    def close(self) -> None:
        self.sock.close()


@pytest.fixture
def front(tmp_path):
    ips = _lan_ips()
    if not ips:
        pytest.skip("no non-loopback address on this host")
    ip = ips[0]
    port, agent_port = _free_port(), _free_port()
    wrapper = tmp_path / "wrap.py"
    wrapper.write_text(WRAPPER)
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["inscope.example", "*.vhost.example"],
                     excluded_hosts=["admin.vhost.example"], cage_allow_hosts=[],
                     network=dict(before["network"], passthrough=[], verify_upstream_tls=False)))
    plain, tls = Origin(ip), Origin(ip, _self_signed(tmp_path))
    env = dict(os.environ, PYTHONPATH=str(ROOT), AGENT_PROXY_PORT=str(agent_port), BW_TEST_PUBLIC_IP=ip,
               BW_TEST_PT_PORT="1", BW_TEST_PRIVATE="0")
    mitmdump = Path(sys.executable).with_name("mitmdump")
    proc = subprocess.Popen(
        [str(mitmdump), "-q", "-s", str(wrapper), "--listen-host", "127.0.0.1", "--listen-port", str(port),
         "--mode", "regular", "--mode", f"regular@{agent_port}", "--set", "connection_strategy=lazy",
         "--set", f"confdir={tmp_path / 'conf'}"],
        cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(150):
        try:
            socket.create_connection(("127.0.0.1", agent_port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    else:
        proc.kill()
        pytest.skip("mitmdump did not start")
    time.sleep(1.0)
    conn = db.connect()
    first = conn.execute("SELECT COALESCE(MAX(id), 0) FROM flows").fetchone()[0]
    conn.close()
    yield {"agent": agent_port, "human": port, "plain": plain, "tls": tls, "first": first}
    proc.terminate()
    proc.wait(timeout=10)
    plain.close()
    tls.close()
    config.save(before)


def _rows(front) -> list[dict]:
    time.sleep(0.4)
    conn = db.connect()
    try:
        return [dict(r) for r in conn.execute(
            "SELECT source, host, url, status_code, error FROM flows WHERE id > ? ORDER BY id", (front["first"],))]
    finally:
        conn.close()


def _read_all(s) -> bytes:
    out = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            out += d
    except (OSError, ssl.SSLError):
        pass
    return out


def _plain(front, listener: str, url_host: str, host_headers: list[str], path="/x") -> bytes:
    s = socket.create_connection(("127.0.0.1", front[listener]), timeout=5)
    hh = "".join(f"Host: {h}\r\n" for h in host_headers)
    s.sendall(f"GET http://{url_host}:{front['plain'].port}{path} HTTP/1.1\r\n{hh}Connection: close\r\n\r\n".encode())
    s.settimeout(4)
    out = _read_all(s)
    s.close()
    return out


def _tls(front, connect_host: str, sni: str | None, host_header: str | None, listener="agent") -> bytes:
    s = socket.create_connection(("127.0.0.1", front[listener]), timeout=5)
    target = f"{connect_host}:{front['tls'].port}"
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:
        d = s.recv(4096)
        if not d:
            break
        head += d
    if not head.startswith(b"HTTP/1.1 200"):
        s.close()
        return head
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ss = ctx.wrap_socket(s, server_hostname=sni)
    hh = f"Host: {host_header}\r\n" if host_header is not None else ""
    ss.sendall(f"GET /y HTTP/1.1\r\n{hh}Connection: close\r\n\r\n".encode())
    ss.settimeout(4)
    out = _read_all(ss)
    ss.close()
    return out


def _h2(front, connect_host: str, sni: str, authority: str) -> int:
    import h2.config
    import h2.connection
    import h2.events
    s = socket.create_connection(("127.0.0.1", front["agent"]), timeout=5)
    target = f"{connect_host}:{front['tls'].port}"
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:
        head += s.recv(4096)
    assert head.startswith(b"HTTP/1.1 200"), head
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    ss = ctx.wrap_socket(s, server_hostname=sni)
    assert ss.selected_alpn_protocol() == "h2"
    c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    c.initiate_connection()
    c.send_headers(1, [(":method", "GET"), (":scheme", "https"), (":authority", authority), (":path", "/z")],
                   end_stream=True)
    ss.sendall(c.data_to_send())
    ss.settimeout(4)
    status = 0
    try:
        while not status:
            data = ss.recv(65536)
            if not data:
                break
            for ev in c.receive_data(data):
                if isinstance(ev, h2.events.ResponseReceived):
                    status = int(dict(ev.headers)[b":status"])
            ss.sendall(c.data_to_send())
    except (OSError, ssl.SSLError):
        pass
    ss.close()
    return status


# -- plain HTTP ------------------------------------------------------------------------------------------
def test_host_header_out_of_scope_is_refused(front):
    out = _plain(front, "agent", "inscope.example", ["victim.example"])
    assert out.startswith(b"HTTP/1.1 403") and b"ORIGIN" not in out
    assert front["plain"].requests == []
    rows = _rows(front)
    assert [r["source"] for r in rows] == ["blocked"] and rows[0]["error"].startswith("BLOCKED")


@pytest.mark.parametrize("hosts", [
    pytest.param(["admin.vhost.example"], id="excluded"),
    pytest.param(["127.0.0.1"], id="loopback"),
    pytest.param(["localhost:8000"], id="localhost"),
    pytest.param(["inscope.example", "victim.example"], id="second-host-header"),
    pytest.param([""], id="empty"),
    pytest.param(["inscope.example@victim.example"], id="userinfo"),
    pytest.param(["inscope.example, victim.example"], id="list"),
])
def test_other_bad_host_headers_are_refused(front, hosts):
    out = _plain(front, "agent", "inscope.example", hosts)
    assert not out.startswith(b"HTTP/1.1 200") and b"ORIGIN" not in out
    assert front["plain"].requests == []


def test_two_in_scope_names_are_allowed_and_recorded(front):
    """Virtual-host testing inside the scope stays possible; History keeps both real names."""
    out = _plain(front, "agent", "inscope.example", ["a.vhost.example"])
    assert out.startswith(b"HTTP/1.1 200") and out.endswith(b"ORIGIN")
    assert b"Host: a.vhost.example" in front["plain"].requests[0]
    (row,) = _rows(front)
    assert row["source"] == "agent-proxy" and row["host"] == "inscope.example"
    assert row["url"].startswith("http://a.vhost.example")


def test_human_listener_is_unchanged(front):
    out = _plain(front, "human", "inscope.example", ["victim.example"])
    assert out.startswith(b"HTTP/1.1 200")
    assert b"Host: victim.example" in front["plain"].requests[0]


# -- TLS (SNI + Host) ------------------------------------------------------------------------------------
@pytest.mark.parametrize("sni,host", [
    pytest.param("victim.example", "victim.example", id="sni+host"),
    pytest.param("victim.example", "inscope.example", id="sni-only"),
    pytest.param("inscope.example", "victim.example", id="host-only"),
    pytest.param(None, "victim.example", id="no-sni-host"),
])
def test_tls_front_is_refused(front, sni, host):
    out = _tls(front, "inscope.example", sni, host)
    assert out.startswith(b"HTTP/1.1 403") and b"ORIGIN" not in out
    assert front["tls"].requests == [] and front["tls"].snis == []
    rows = _rows(front)
    assert rows and all(r["source"] == "blocked" for r in rows)


@pytest.mark.parametrize("sni,host", [
    pytest.param("inscope.example", "inscope.example", id="same"),
    pytest.param(None, "inscope.example", id="no-sni"),
    pytest.param("b.vhost.example", "b.vhost.example", id="other-in-scope-name"),
])
def test_tls_in_scope_names_pass(front, sni, host):
    out = _tls(front, "inscope.example", sni, host)
    assert out.startswith(b"HTTP/1.1 200") and out.endswith(b"ORIGIN")
    assert front["tls"].requests and b"Host: " + host.encode() in front["tls"].requests[0]


def test_human_listener_tls_is_unchanged(front):
    out = _tls(front, "inscope.example", "victim.example", "victim.example", listener="human")
    assert out.startswith(b"HTTP/1.1 200")


# -- HTTP/2 :authority -----------------------------------------------------------------------------------
def test_h2_authority_out_of_scope_is_refused(front):
    assert _h2(front, "inscope.example", "inscope.example", "victim.example") == 403
    assert front["tls"].requests == []


def test_h2_authority_in_scope_passes(front):
    assert _h2(front, "inscope.example", "inscope.example", "inscope.example") == 200
    assert b"Host: inscope.example" in front["tls"].requests[0]


# -- History: an agent reads a row only when its host AND the name it addressed are readable ---------------
def test_agent_does_not_read_a_row_whose_url_names_an_out_of_scope_host(agent_api):
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["inscope.example"], excluded_hosts=[]))
    conn = db.connect()
    try:
        mixed = db.insert_flow(conn, source="proxy", method="GET", scheme="https", host="inscope.example",
                               port=443, path="/m", url="https://victim.example/m", http_version="HTTP/1.1",
                               req_headers=[("Host", "victim.example")], req_body=None, status_code=200,
                               resp_headers=[], resp_body=b"VICTIM-DATA")
        clean = db.insert_flow(conn, source="proxy", method="GET", scheme="https", host="inscope.example",
                               port=443, path="/c", url="https://inscope.example/c", http_version="HTTP/1.1",
                               req_headers=[("Host", "inscope.example")], req_body=None, status_code=200,
                               resp_headers=[], resp_body=b"OK")
        db.ws_flow_start(conn, flow_id="wsmixed", created_at=time.time(), host="inscope.example", port=443,
                         path="/ws", url="wss://victim.example/ws")
        conn.commit()
    finally:
        conn.close()
    try:
        assert agent_api.get(f"/api/flows/{mixed}").status_code == 404
        assert agent_api.get(f"/api/flows/{clean}").status_code == 200
        ids = {f["id"] for f in agent_api.get("/api/flows", params={"limit": 500}).json()["flows"]}
        assert clean in ids and mixed not in ids
        assert "wsmixed" not in {f["flow_id"] for f in agent_api.get("/api/ws/flows").json()["flows"]}
        assert agent_api.get("/api/ws/flows/wsmixed/messages").json()["messages"] == []
        cov = json.dumps(agent_api.get("/api/coverage", params={"host": "inscope.example"}).json())
        assert "victim.example" not in cov
        # the human reads everything, as before
        assert agent_api.human.get(f"/api/flows/{mixed}").status_code == 200
    finally:
        config.save(before)


# -- absolute-form request line inside a CONNECT tunnel ----------------------------------------------------
# In a tunnel mitmproxy dials the CONNECT target and forwards the request line as it came; a server picks the
# site from an absolute-form target (RFC 9112 3.2.2), so its authority is a name the request addresses too.
def _tunnel_abs(front, line_host: str, tls: bool) -> bytes:
    origin = front["tls" if tls else "plain"]
    s = socket.create_connection(("127.0.0.1", front["agent"]), timeout=5)
    target = f"inscope.example:{origin.port}"
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:
        d = s.recv(4096)
        if not d:
            break
        head += d
    assert head.startswith(b"HTTP/1.1 200"), head
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname="inscope.example")
    scheme = "https" if tls else "http"
    s.sendall(f"GET {scheme}://{line_host}/x HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode())
    s.settimeout(4)
    out = _read_all(s)
    s.close()
    return out


@pytest.mark.parametrize("tls", [False, True], ids=["plain-tunnel", "tls-tunnel"])
@pytest.mark.parametrize("line_host", [
    pytest.param("victim.example", id="foreign"),
    pytest.param("169.254.169.254", id="metadata"),
    pytest.param("127.0.0.1:8000", id="own-ui"),
    pytest.param("admin.vhost.example", id="excluded"),
    pytest.param("inscope.example@victim.example", id="userinfo"),
])
def test_tunnel_absolute_form_request_line_is_judged(front, line_host, tls):
    out = _tunnel_abs(front, line_host, tls)
    assert not out.startswith(b"HTTP/1.1 200") and b"ORIGIN" not in out, out[:200]
    assert front["plain"].requests == [] and front["tls"].requests == []


def test_tunnel_absolute_form_message_names_the_request_line(front):
    out = _tunnel_abs(front, "169.254.169.254", tls=False)
    assert out.startswith(b"HTTP/1.1 403") and b"request line" in out, out[:300]
    rows = _rows(front)
    assert rows and all(r["source"] == "blocked" for r in rows)


@pytest.mark.parametrize("tls", [False, True], ids=["plain-tunnel", "tls-tunnel"])
@pytest.mark.parametrize("line_host", ["inscope.example", "a.vhost.example"])
def test_tunnel_absolute_form_in_scope_names_pass(front, line_host, tls):
    out = _tunnel_abs(front, line_host, tls)
    assert out.startswith(b"HTTP/1.1 200") and out.endswith(b"ORIGIN"), out[:200]
