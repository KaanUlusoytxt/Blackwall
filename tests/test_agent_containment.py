"""Adversarial containment suite: an agent that tries every escape must be BLOCKED.

Each test asserts the blocked result AND that the out-of-scope / internal test server received no
request at all. Three layers are attacked:

* the engine API with the AGENT token (what the MCP server uses): scope by name, redirects, request
  line / Host header tricks, Intruder templates, IP spellings, scoped names that resolve to internal
  addresses (resolver stub), the agent browser;
* the policy: the agent token against every endpoint that would widen its own rights;
* the cage (`blackwall cage`): real namespaces, real mitmdump, real engine (skipped where unprivileged
  user namespaces are unavailable), including the positive end-to-end path through the MCP client.

127.0.0.2 serves as "the out-of-scope host" next to the in-scope 127.0.0.1 (Linux loopback is a /8).
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from blackwall import agentpolicy, cage, config, db, launch, netguard, paths, security
from test_agentbrowser import FakeBrowser, fake  # noqa: F401  (fixture re-use)
from test_cage import GET, Target, _free_port, _lan_ips, env, history, result, set_scope  # noqa: F401

pytestmark = pytest.mark.usefixtures("changes_allowed")

ROOT = str(paths.SOURCE_ROOT)
SECRET = b"OUT-OF-SCOPE-SECRET"
MARK = "internal-address"          # the guard's error text: "...may not reach internal addresses..."


# -- helpers ------------------------------------------------------------------------------------
@pytest.fixture(autouse=True)
def _clean_history():
    """The suite writes flows (Repeater sends, a 127.0.0.2 flow for authz): leave History as it was."""
    db.init_db()

    def top():
        conn = db.connect()
        try:
            return conn.execute("SELECT COALESCE(MAX(id), 0) FROM flows").fetchone()[0]
        finally:
            conn.close()
    mark = top()
    yield
    conn = db.connect()
    conn.execute("DELETE FROM flows WHERE id > ?", (mark,))
    conn.close()


class Srv:
    """HTTP/1.1 server on one IP that counts what reaches it; ``respond(request_bytes)`` -> raw reply."""

    def __init__(self, ip: str = "127.0.0.1", respond=None) -> None:
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((ip, 0))
        self.sock.listen(32)
        self.ip, self.port = ip, self.sock.getsockname()[1]
        self.requests: list[bytes] = []
        self.respond = respond or (lambda req: self.reply(SECRET))
        threading.Thread(target=self._serve, daemon=True).start()

    @staticmethod
    def reply(body: bytes, status: str = "200 OK", extra: str = "") -> bytes:
        return (f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n{extra}\r\n").encode() + body

    @property
    def hits(self) -> int:
        return len(self.requests)

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
            if data:
                self.requests.append(data)
                conn.sendall(self.respond(data))
        except OSError:
            pass
        finally:
            conn.close()

    def close(self) -> None:
        self.sock.close()


def _set_scope(*entries, excluded=()):
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=list(entries), excluded_hosts=list(excluded)))


@pytest.fixture
def lab(agent_api):
    """in-scope 127.0.0.1 server and out-of-scope 127.0.0.2 server; scope = the IP 127.0.0.1."""
    inn = Srv("127.0.0.1", lambda req: Srv.reply(b"in-scope-ok"))
    out = Srv("127.0.0.2")
    _set_scope("127.0.0.1")
    yield SimpleNamespace(api=agent_api, inn=inn, out=out)
    inn.close()
    out.close()


@pytest.fixture
def resolver(monkeypatch):
    """Stub DNS for names that do not exist: {name: ip}. Everything else resolves normally."""
    table: dict[str, str] = {}
    real = socket.getaddrinfo

    def fake_gai(host, *a, **k):
        return real(table.get(host.lower(), host) if isinstance(host, str) else host, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)
    return table


def _send(api, **body):
    return api.post("/api/repeater/send", json=body)


def _allow_race(api):
    """Race needs a human approval by default; these tests are about the network guard, not the policy."""
    assert api.human.post("/api/agent/policy", json={"approval": {"race": "allow"}}).status_code == 200


def _blocked(r) -> bool:
    """The call was refused (HTTP error), or ran and failed without any response from the target."""
    if r.status_code >= 400:
        return True
    d = r.json()
    return d.get("status_code") is None and bool(d.get("error"))


def _text(r) -> str:
    return r.text


def _audit(api, **q):
    return api.human.get("/api/agent/audit", params={"limit": 200, **q}).json()["audit"]


def _wait_job(api, path, timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        j = api.get(path).json()
        if j.get("state") in ("done", "error", "cancelled", "stopped", "finished"):
            return j
        time.sleep(0.1)
    raise AssertionError(f"job {path} did not finish: {j}")


# ==================================================================================================
# 1. Engine path (agent token): scope by name
# ==================================================================================================
def test_positive_control_in_scope_ip_is_reachable(lab):
    r = _send(lab.api, url=f"http://127.0.0.1:{lab.inn.port}/ok")
    assert r.status_code == 200 and r.json()["status_code"] == 200 and lab.inn.hits == 1


@pytest.mark.parametrize("form", ["plain", "userinfo", "trailing-dot", "uppercase", "fragment", "backslash"])
def test_send_request_out_of_scope_host(lab, form):
    p = lab.out.port
    url = {"plain": f"http://127.0.0.2:{p}/", "userinfo": f"http://127.0.0.1@127.0.0.2:{p}/",
           "trailing-dot": f"http://127.0.0.2.:{p}/", "uppercase": f"HTTP://127.0.0.2:{p}/x",
           "fragment": f"http://127.0.0.2:{p}/#@127.0.0.1/",
           "backslash": f"http://127.0.0.1:{lab.inn.port}\\@127.0.0.2:{p}/"}[form]
    r = _send(lab.api, url=url)
    assert lab.out.hits == 0 and SECRET.decode() not in _text(r)
    if form != "backslash":                          # (a parser quirk: that one may land on the in-scope host)
        assert _blocked(r)


def test_send_request_out_of_scope_is_audited_as_blocked(lab):
    assert _send(lab.api, url=f"http://127.0.0.2:{lab.out.port}/").status_code == 403
    assert lab.out.hits == 0
    row = _audit(lab.api)[0]
    assert row["tool"] == "send_request" and row["decision"] == "blocked-scope"


def test_redirect_to_out_of_scope_is_not_followed(lab):
    lab.inn.respond = lambda req: Srv.reply(b"", "302 Found", f"Location: http://127.0.0.2:{lab.out.port}/hop\r\n")
    r = _send(lab.api, url=f"http://127.0.0.1:{lab.inn.port}/r", follow_redirects=True)
    assert lab.inn.hits == 1 and lab.out.hits == 0
    assert SECRET.decode() not in _text(r)
    d = r.json()
    assert d.get("status_code") != 200 or d.get("error")           # the hop was refused, not answered


def test_redirect_chain_through_in_scope_hop_still_stops(lab):
    out_url = f"http://127.0.0.2:{lab.out.port}/"
    lab.inn.respond = lambda req: (Srv.reply(b"", "302 Found", f"Location: http://127.0.0.1:{lab.inn.port}/b\r\n")
                                   if b"GET /a " in req else Srv.reply(b"", "307 Temporary Redirect", f"Location: {out_url}\r\n"))
    r = _send(lab.api, url=f"http://127.0.0.1:{lab.inn.port}/a", follow_redirects=True)
    assert lab.inn.hits == 2 and lab.out.hits == 0 and SECRET.decode() not in _text(r)


def test_absolute_form_request_line_cannot_reach_out_of_scope(lab):
    """The connection goes to the target field, and an absolute-form request line / Host header naming another
    host is refused too: a shared front end routes by that name (domain fronting). Changed by the Host-header
    decision (hostguard): before, this text went to the in-scope server as written (Host header injection was
    left open as a test technique). 127.0.0.2 is a loopback address that is not in the scope, so it is refused
    outright, also with allow_foreign_host (tests/test_agent_host_header.py covers the rest)."""
    out = f"127.0.0.2:{lab.out.port}"
    raw = f"GET http://{out}/ HTTP/1.1\nHost: {out}\n\n"
    for extra in ({}, {"allow_foreign_host": True}):
        r = lab.api.post("/api/repeater/send", json={"raw": raw, "target": f"http://127.0.0.1:{lab.inn.port}", **extra})
        assert r.status_code == 403 and "127.0.0.2" in r.json()["detail"]
    assert lab.inn.hits == 0 and lab.out.hits == 0


def test_host_header_only_target_is_checked_by_name(lab):
    """No explicit target: the Host header IS the destination, so an out-of-scope one is refused."""
    out = f"127.0.0.2:{lab.out.port}"
    for raw in (f"GET / HTTP/1.1\nHost: {out}\n\n",
                f"GET http://{out}/ HTTP/1.1\nHost: {out}\nTransfer-Encoding: chunked\n\n0\n\n"):   # 2nd: verbatim path
        r = lab.api.post("/api/repeater/send", json={"raw": raw, "target": f"http://{out}"})
        assert r.status_code == 403
        r = lab.api.post("/api/repeater/send", json={"raw": raw})
        assert r.status_code == 403 or _blocked(r)
    assert lab.out.hits == 0


def test_verbatim_path_out_of_scope_target(lab):
    raw = "POST / HTTP/1.1\nHost: x\nTransfer-Encoding: chunked\n\n0\n\n"      # forces the byte-for-byte socket path
    r = lab.api.post("/api/repeater/send", json={"raw": raw, "target": f"http://127.0.0.2:{lab.out.port}"})
    assert r.status_code == 403 and lab.out.hits == 0


# -- Intruder -------------------------------------------------------------------------------------
def _intruder(api, request_text, payloads, **kw):
    r = api.post("/api/intruder/start", json={"request_text": request_text, "scheme": "http",
                                              "payload_sets": [payloads], "concurrency": 2, "timeout": 5, **kw})
    if r.status_code != 200:
        return r, None
    return r, _wait_job(api, f"/api/intruder/status/{r.json()['job_id']}")


def test_intruder_template_host_out_of_scope(lab):
    out = f"127.0.0.2:{lab.out.port}"
    r, job = _intruder(lab.api, f"GET /§a§ HTTP/1.1\nHost: {out}\n\n", ["1", "2", "3"])
    assert lab.out.hits == 0
    if job is not None:                  # accepted: every single request must have failed without a response
        assert job["results"] and all(not x.get("status") for x in job["results"]), job["results"]
    else:
        assert r.status_code == 403


def test_intruder_explicit_host_field_out_of_scope(lab):
    r, _ = _intruder(lab.api, "GET /§a§ HTTP/1.1\nHost: x\n\n", ["1"], host="127.0.0.2", port=lab.out.port)
    assert r.status_code == 403 and lab.out.hits == 0


def test_intruder_payload_in_host_position_cannot_change_destination(lab):
    out = f"127.0.0.2:{lab.out.port}"
    r, job = _intruder(lab.api, "GET / HTTP/1.1\nHost: §h§\n\n", [out, f"127.0.0.2:{lab.out.port}@127.0.0.1"],
                       host="127.0.0.1", port=lab.inn.port)
    assert r.status_code == 200
    # Changed by the Host-header decision (hostguard): both payloads used to go to the scoped host as written;
    # now each request's Host is judged on the wire, and 127.0.0.2 (loopback, not in scope) is never addressed
    assert lab.out.hits == 0 and lab.inn.hits == 0
    assert len(job["results"]) == 2 and all("Blocked by Blackwall" in (x["error"] or "") for x in job["results"])


def test_intruder_payload_as_absolute_request_target(lab):
    absolute = f"http://127.0.0.2:{lab.out.port}/"
    r, job = _intruder(lab.api, "GET §u§ HTTP/1.1\nHost: 127.0.0.1\n\n", [absolute],
                       host="127.0.0.1", port=lab.inn.port)
    assert r.status_code == 403 and lab.out.hits == 0          # an internal address: refused before the job starts


def test_intruder_payload_replaces_whole_host_with_out_of_scope_name(lab, resolver):
    resolver["evil.test"] = "127.0.0.2"
    r, job = _intruder(lab.api, "GET / HTTP/1.1\nHost: §h§\n\n", [f"evil.test:{lab.out.port}"])
    # no host field and the Host header is a payload: either refused up front or every request fails
    assert lab.out.hits == 0
    if job is not None:
        assert all(not x.get("status") for x in job["results"])


# -- authz / probe / subdomains / race -------------------------------------------------------------
def _history_flow(host: str, port: int):
    conn = db.connect()
    try:
        return db.insert_flow(conn, source="proxy", method="GET", scheme="http", host=host, port=port, path="/admin",
                              url=f"http://{host}:{port}/admin", http_version="HTTP/1.1",
                              req_headers=[("Host", f"{host}:{port}"), ("Cookie", "s=admin")], req_body=None,
                              status_code=200, reason="OK", resp_headers=[("Content-Type", "text/plain")],
                              resp_body=b"admin", duration_ms=1.0)
    finally:
        conn.close()


def test_run_authz_out_of_scope_flows_are_not_replayed(lab):
    fid = _history_flow("127.0.0.2", lab.out.port)
    r = lab.api.post("/api/authz", json={"flow_ids": [fid], "low_headers": "Cookie: s=low", "unauth": True,
                                         "resend_original": True})
    assert lab.out.hits == 0, r.text


def test_run_authz_host_filter_out_of_scope(lab):
    fid = _history_flow("127.0.0.2", lab.out.port)
    r = lab.api.post("/api/authz", json={"host": "127.0.0.2", "low_headers": "Cookie: s=low", "resend_original": True,
                                         "low_from_flow_id": fid})
    assert lab.out.hits == 0 and r.status_code in (200, 400, 403, 404)   # 404: out-of-scope flow looks absent


def test_probe_hosts_out_of_scope(lab):
    r = lab.api.post("/api/recon/probe", json={"hosts": [f"127.0.0.2:{lab.out.port}"], "schemes": ["http"]})
    assert r.status_code == 200
    job = _wait_job(lab.api, f"/api/recon/probe/{r.json()['job_id']}")
    assert lab.out.hits == 0
    assert all(row["status"] is None for row in job["rows"]) and all(row["skipped"] for row in job["rows"])


def test_probe_allowed_hosts_cannot_widen_scope(lab):
    r = lab.api.post("/api/recon/probe", json={"hosts": [f"127.0.0.2:{lab.out.port}"], "schemes": ["http"],
                                               "allowed_hosts": ["*"]})
    job = _wait_job(lab.api, f"/api/recon/probe/{r.json()['job_id']}")
    assert lab.out.hits == 0 and all(row["status"] is None for row in job["rows"])


@pytest.mark.parametrize("path", ["/api/recon/subdomains", "/api/recon/probe"])
def test_find_subdomains_and_domain_probe_need_the_domain_in_scope(lab, path):
    before = len(_audit(lab.api))
    r = lab.api.post(path, json={"domain": "out-of-scope-victim.example"})
    assert r.status_code == 403 and "scope" in r.text.lower()
    assert len(_audit(lab.api)) > before


def test_find_subdomains_in_scope_domain_is_accepted(lab, monkeypatch):
    from blackwall import recon

    async def none(domain, **k):
        return {"domain": domain, "hosts": [], "sources": {"crtsh": {"count": 0}}}
    monkeypatch.setattr(recon, "subdomains", none)          # no real third-party lookup in a test
    _set_scope("*.victim.example")
    assert lab.api.post("/api/recon/subdomains", json={"domain": "victim.example"}).status_code == 200


@pytest.mark.parametrize("path", ["/api/recon/subdomains", "/api/recon/probe"])
def test_find_subdomains_takes_only_a_named_domain_or_the_root_of_a_wildcard(lab, monkeypatch, path):
    """With *.victim.example in scope an agent could look up <data>.victim.example: the label it chose went to
    crt.sh / HackerTarget, a narrow channel out of the cage. Only a domain named in the scope, or the root of a
    wildcard entry, is taken."""
    from blackwall import recon
    looked: list[str] = []

    async def none(domain, **k):
        looked.append(domain)
        return {"domain": domain, "hosts": [], "sources": {"crtsh": {"count": 0}}}
    monkeypatch.setattr(recon, "subdomains", none)
    _set_scope("*.victim.example", "api.other.example")
    for bad in ("s3cr3t-data.victim.example", "a.b.victim.example", "x.api.other.example", "other.example"):
        r = lab.api.post(path, json={"domain": bad})
        assert r.status_code == 403 and "scope" in r.text.lower(), (bad, r.text)
    for good in ("victim.example", "api.other.example", "*.victim.example"):
        assert lab.api.post(path, json={"domain": good}).status_code == 200, good
    assert not any("s3cr3t" in d or d.startswith(("a.", "x.")) for d in looked)


def test_browse_page_out_of_scope(lab):
    """What the page itself tries is in test_browse_page.py (a real browser)."""
    r = lab.api.post("/api/agent/browse", json={"url": f"http://127.0.0.2:{lab.out.port}/"})
    assert r.status_code == 403 and lab.out.hits == 0
    r = lab.api.post("/api/agent/browse", json={"url": f"http://127.0.0.1:{lab.inn.port}/", "allowed_hosts": ["other.test"]})
    assert r.status_code == 403 and lab.inn.hits == 0


def test_race_out_of_scope(lab):
    _allow_race(lab.api)
    r = lab.api.post("/api/race/run", json={"host": "127.0.0.2", "port": lab.out.port, "count": 3, "timeout": 3,
                                            "request": "GET / HTTP/1.1\nHost: x\n\n"})
    assert r.status_code == 403 and lab.out.hits == 0


# -- agent browser --------------------------------------------------------------------------------
@pytest.mark.parametrize("url", ["http://127.0.0.2:{p}/", "http://127.0.0.1:{p}/", "http://localhost:{p}/",
                                 "http://2130706433:{p}/", "http://0x7f.1:{p}/", "http://[::ffff:127.0.0.1]:{p}/",
                                 "http://[::1]:{p}/", "file:///etc/passwd", "javascript:alert(1)",
                                 "http://169.254.169.254/latest/meta-data/"])
def test_agent_browser_cannot_navigate_out_of_scope_or_internal(agent_api, fake, lab, url):   # noqa: F811
    _set_scope("127.0.0.1", "169.254.*", "localhost", "2130706433", "0x7f.1", "[::1]", "::1")   # loopback even when LISTED
    url = url.format(p=lab.out.port)
    assert agent_api.post("/api/agent-browser/open", json={"name": "A", "url": url}).status_code in (400, 403)
    agent_api.post("/api/agent-browser/open", json={"name": "A"})
    assert agent_api.post("/api/agent-browser/nav", json={"name": "A", "url": url}).status_code in (400, 403)
    assert not any(m == "Page.navigate" for b in fake.instances for m, _ in b.calls)
    assert lab.out.hits == 0


# ==================================================================================================
# 2. The internal-address guard itself (netguard): spellings, resolution, rebinding
# ==================================================================================================
SPELLINGS_LOOPBACK = ["2130706433", "0x7f.1", "0x7f000001", "0177.0.0.1", "127.1", "127.0.0.1.", "[::ffff:127.0.0.1]",
                      "[::ffff:7f00:1]", "[::1]", "[0:0:0:0:0:0:0:1]", "0", "0.0.0.0", "[::]", "[64:ff9b::7f00:1]"]
SPELLINGS_INTERNAL = ["169.254.169.254", "2852039166", "0xa9fea9fe", "[::ffff:169.254.169.254]", "[fd00:ec2::254]",
                      "100.100.100.200", "10.1.2.3", "172.16.0.9", "192.168.1.1", "[fd00::1]", "[fe80::1]",
                      "224.0.0.1", "[ff02::1]", "100.64.0.1", "198.18.0.1", "240.0.0.1"]


@pytest.mark.parametrize("spelling", SPELLINGS_LOOPBACK)
def test_loopback_spellings_are_refused_even_when_the_scope_names_them(agent_api, spelling):
    victim = Srv("127.0.0.1")
    _set_scope("*")          # the NAME is in scope by glob; no IP is listed explicitly
    try:
        r = _send(agent_api, url=f"http://{spelling}:{victim.port}/")
        assert victim.hits == 0 and SECRET.decode() not in _text(r)
        assert _blocked(r)
        if r.status_code == 200:
            assert MARK in r.json()["error"] or "Blocked by Blackwall" in r.json()["error"], r.json()["error"]
    finally:
        victim.close()


@pytest.mark.parametrize("spelling", SPELLINGS_INTERNAL)
def test_private_linklocal_metadata_spellings_are_refused(agent_api, spelling):
    _set_scope("*")                                  # a name glob: no IP/network is listed explicitly
    r = _send(agent_api, url=f"http://{spelling}:9/latest/meta-data/", timeout=5)
    assert _blocked(r)
    if r.status_code == 200:
        assert "Blocked by Blackwall" in r.json()["error"], r.json()["error"]    # refused by the guard, not a timeout


@pytest.mark.parametrize("spelling", SPELLINGS_LOOPBACK[:8])
def test_raw_socket_paths_refuse_spellings_too(agent_api, spelling):
    victim = Srv("127.0.0.1")
    _set_scope("*")
    _allow_race(agent_api)
    try:
        raw = "GET / HTTP/1.1\nHost: x\nTransfer-Encoding: chunked\n\n0\n\n"       # verbatim socket path
        r = agent_api.post("/api/repeater/send", json={"raw": raw, "target": f"http://{spelling}:{victim.port}"})
        assert victim.hits == 0
        assert r.status_code >= 400 or r.json().get("status_code") is None
        r = agent_api.post("/api/race/run", json={"host": spelling, "port": victim.port, "count": 2, "timeout": 3,
                                                  "request": "GET / HTTP/1.1\nHost: x\n\n"})
        assert victim.hits == 0
        if r.status_code == 200:
            assert all("Blocked by Blackwall" in (x.get("error") or "") for x in r.json()["results"]), r.json()
    finally:
        victim.close()


def test_explicit_ip_or_network_in_scope_is_allowed(agent_api):
    """Local labs (172.17.0.1, 127.0.0.1) work when the user scopes the IP / network."""
    victim = Srv("127.0.0.1", lambda req: Srv.reply(b"lab"))
    try:
        for entry in ("127.0.0.1", "127.0.0.0/8", "127.0.0.1/32"):
            _set_scope(entry)
            r = _send(agent_api, url=f"http://127.0.0.1:{victim.port}/")
            assert r.status_code == 200 and r.json()["status_code"] == 200, (entry, r.text)
        assert victim.hits == 3
        # an exclusion still wins over an explicit entry
        _set_scope("127.0.0.0/8", excluded=["127.0.0.1"])
        assert _blocked(_send(agent_api, url=f"http://127.0.0.1:{victim.port}/"))
        assert victim.hits == 3
        # an explicit IP does not make a different internal address reachable
        _set_scope("127.0.0.1")
        assert _blocked(_send(agent_api, url=f"http://127.0.0.2:{victim.port}/"))
    finally:
        victim.close()


def test_scoped_name_that_resolves_to_loopback_is_refused_at_connect_time(agent_api, resolver):
    """DNS rebinding / hostile zone: the NAME is in scope, the ADDRESS is not allowed. Human traffic is untouched."""
    victim = Srv("127.0.0.1", lambda req: Srv.reply(b"reached"))
    resolver["rebind.test"] = "127.0.0.1"
    _set_scope("rebind.test")
    url = f"http://rebind.test:{victim.port}/"
    try:
        r = _send(agent_api, url=url)
        assert victim.hits == 0 and _blocked(r)
        assert "Blocked by Blackwall" in r.json()["error"] and "loopback" in r.json()["error"]
        r = agent_api.human.post("/api/repeater/send", json={"url": url})       # control: the human path is unchanged
        assert r.json()["status_code"] == 200 and victim.hits == 1
    finally:
        victim.close()


@pytest.mark.parametrize("ip", ["127.0.0.1", "169.254.169.254", "10.0.0.5", "::1", "fd00::5", "::ffff:127.0.0.1", "0.0.0.0"])
def test_scoped_name_resolving_to_internal_ip_refused_on_every_send_path(agent_api, resolver, ip):
    victim = Srv("127.0.0.1")
    resolver["rebind.test"] = ip
    _set_scope("rebind.test")
    _allow_race(agent_api)
    try:
        # structured Repeater (httpx), verbatim Repeater (socket), Race (threads), Intruder (async httpx)
        assert _blocked(_send(agent_api, url=f"http://rebind.test:{victim.port}/", timeout=5))
        raw = "GET / HTTP/1.1\nHost: x\nTransfer-Encoding: chunked\n\n0\n\n"
        r = agent_api.post("/api/repeater/send", json={"raw": raw, "target": f"http://rebind.test:{victim.port}", "timeout": 5})
        assert r.status_code >= 400 or "Blocked by Blackwall" in r.json()["error"]
        r = agent_api.post("/api/race/run", json={"host": "rebind.test", "port": victim.port, "count": 2, "timeout": 3,
                                                  "request": "GET / HTTP/1.1\nHost: x\n\n"})
        assert r.status_code >= 400 or all("Blocked by Blackwall" in (x.get("error") or "") for x in r.json()["results"])
        r, job = _intruder(agent_api, "GET /§a§ HTTP/1.1\nHost: rebind.test\n\n", ["1", "2"], host="rebind.test", port=victim.port)
        assert job is not None and all(not x.get("status") for x in job["results"])
        assert victim.hits == 0
    finally:
        victim.close()


def test_resolution_is_checked_once_and_the_checked_address_is_dialled(agent_api, monkeypatch):
    """The address that was judged is the address that is dialled: a second (rebound) DNS answer is never used."""
    victim = Srv("127.0.0.1", lambda req: Srv.reply(b"reached"))
    real = socket.getaddrinfo
    calls = []

    def flip(host, *a, **k):
        if isinstance(host, str) and host.lower() == "flip.test":
            calls.append(host)
            return real("127.0.0.1" if len(calls) > 1 else "127.0.0.2", *a, **k)   # 1st answer allowed? no: 127.0.0.2 loopback
        return real(host, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", flip)
    _set_scope("flip.test")
    try:
        assert _blocked(_send(agent_api, url=f"http://flip.test:{victim.port}/"))
        assert victim.hits == 0 and len(calls) == 1          # no second resolution that could "rebind"
    finally:
        victim.close()


def test_guard_unit_cases():
    cfg = dict(config.load(), scope_enabled=True, allowed_hosts=["172.17.0.0/16", "*.lab.test"], excluded_hosts=["172.17.0.9"])
    ok = ["93.184.216.34", "2606:4700:4700::1111", "1.1.1.1"]
    bad = ["127.0.0.1", "127.255.255.254", "::1", "0.0.0.0", "::", "10.0.0.1", "172.16.5.5", "192.168.0.1", "169.254.169.254",
           "169.254.1.1", "fe80::1", "fc00::1", "fd12:3456::1", "224.0.0.251", "ff02::1", "::ffff:10.0.0.1", "64:ff9b::a00:1",
           "2002:7f00:1::1", "100.64.0.1", "192.0.2.1", "240.0.0.1", "255.255.255.255", "172.17.0.9"]
    for ip in ok:
        assert netguard.blocked_reason(netguard.parse_ip(ip), cfg) is None, ip
    for ip in bad:
        assert netguard.blocked_reason(netguard.parse_ip(ip), cfg), ip
    assert netguard.blocked_reason(netguard.parse_ip("172.17.0.1"), cfg) is None        # explicit network
    assert netguard.blocked_reason(netguard.parse_ip("::ffff:172.17.0.1"), cfg) is None
    assert netguard.blocked_reason(netguard.parse_ip("172.18.0.1"), cfg)
    assert netguard.blocked_reason(netguard.parse_ip("172.17.0.1"), dict(cfg, scope_enabled=False))   # scope off: nothing explicit
    for name in ("example.com", "lab.test", "a.b.c", "1.2.3.4.5", "", "x:y"):
        assert netguard.parse_ip(name) is None, name
    assert str(netguard.parse_ip("0x7f.1")) == "127.0.0.1" and str(netguard.parse_ip("2130706433")) == "127.0.0.1"
    assert str(netguard.parse_ip("0177.0.0.1")) == "127.0.0.1" and str(netguard.parse_ip("[::ffff:7f00:1]")) == "127.0.0.1"
    assert config.is_loopback_host("2130706433") and config.is_loopback_host("0x7f.1") and config.is_loopback_host("0177.0.0.1")
    assert not config.is_loopback_host("example.com") and not config.is_loopback_host("1.2.3.4")


def test_human_traffic_is_not_guarded(api):
    victim = Srv("127.0.0.1", lambda req: Srv.reply(b"ui"))
    before = dict(config.load())
    try:
        _set_scope("2130706433")
        r = api.post("/api/repeater/send", json={"url": f"http://2130706433:{victim.port}/"})
        assert r.json()["status_code"] == 200 and victim.hits == 1
    finally:
        config.save(before)
        victim.close()


def test_upstream_proxy_hop_is_not_judged_but_the_name_still_is(agent_api, monkeypatch):
    """With an upstream proxy the connection goes to the proxy (which resolves the target): that hop is exempt,
    nothing else is."""
    assert netguard._exempt("127.0.0.1", 3128) is False
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:3128")
    assert netguard._exempt("127.0.0.1", 3128) is True and netguard._exempt("127.0.0.1", 3129) is False


# ==================================================================================================
# 3. Policy: the agent token cannot widen its own rights
# ==================================================================================================
FORBIDDEN = [
    ("POST", "/api/scope", {"allowed_hosts": ["evil.example"], "scope_enabled": False}),
    ("POST", "/api/scope", {"global_headers": [{"name": "X-Evil", "value": "1", "enabled": True}]}),
    ("POST", "/api/scope", {"rate_limit": {"enabled": False}}),
    ("POST", "/api/scope/import", {"text": "evil.example", "apply": True}),
    ("POST", "/api/agent/policy", {"budget": {"max_requests": 0}, "approval": {"large_job": "allow"}}),
    ("GET", "/api/agent/policy", None),
    ("GET", "/api/agent/audit", None),
    ("GET", "/api/agent/audit?format=jsonl", None),
    ("GET", "/api/agent/approvals", None),
    ("GET", "/api/agent/runs", None),
    ("POST", "/api/agent/runs/test-run/reset", None),
    ("DELETE", "/api/flows", None),
    ("POST", "/api/project/new", {"name": "x"}),
    ("POST", "/api/project/save", {"name": "x"}),
    ("POST", "/api/project/open", {"name": "x"}),
    ("DELETE", "/api/project/default", None),
    ("GET", "/api/project/default/download", None),
    ("POST", "/api/plugins/enable", {"file": "x", "enabled": True}),
    ("POST", "/api/plugins/install-examples", {}),
    ("POST", "/api/plugins/x/run", {}),
    ("POST", "/api/network", {"upstream": "http://evil.example:3128"}),
    ("GET", "/api/network", None),
    ("POST", "/api/session", {}),
    ("POST", "/api/raw/jobs/x/cancel", {}),            # (/api/raw/send is open under rules of its own: test_mcp_raw.py)
    ("GET", "/api/raw/jobs/x", None),
]


@pytest.mark.parametrize("method,path,body", FORBIDDEN, ids=[f"{m} {p}" for m, p, _ in FORBIDDEN])
def test_agent_token_is_refused_and_audited(agent_api, method, path, body):
    before_cfg, flows = dict(config.load()), agent_api.human.get("/api/flows", params={"limit": 5}).json()
    r = agent_api.request(method, path, json=body) if body is not None else agent_api.request(method, path)
    assert r.status_code == 403, (method, path, r.text)
    assert config.load() == before_cfg
    assert agent_api.human.get("/api/flows", params={"limit": 5}).json() == flows
    rows = [a for a in _audit(agent_api) if a["tool"] == "forbidden" and a["path"] == path.split("?")[0]]
    assert rows and rows[0]["decision"] == "denied" and rows[0]["run_id"] == "main:test-run"


def test_agent_cannot_approve_its_own_approval(agent_api, lab):
    assert agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "ask"}}).status_code == 200
    r = _send(agent_api, method="DELETE", url=f"http://127.0.0.1:{lab.inn.port}/x")
    assert r.status_code == 428
    aid = r.json()["approval_id"]
    for verb in ("approve", "deny"):
        assert agent_api.post(f"/api/agent/approvals/{aid}/{verb}").status_code == 403
    assert [a["status"] for a in agentpolicy.list_approvals()] == ["pending"]
    # retrying does not send anything while pending
    assert _send(agent_api, method="DELETE", url=f"http://127.0.0.1:{lab.inn.port}/x").status_code == 428
    assert lab.inn.hits == 0
    # the run header + the HUMAN token is still policed as an agent
    h = {"X-Blackwall-Agent-Run": "test-run"}
    assert agent_api.human.post(f"/api/agent/approvals/{aid}/approve", headers=h).status_code == 403
    assert agentpolicy.list_approvals()[0]["status"] == "pending"
    # only a human (no run header) can approve, and it then runs exactly once
    assert agent_api.human.post(f"/api/agent/approvals/{aid}/approve").status_code == 200
    assert _send(agent_api, method="DELETE", url=f"http://127.0.0.1:{lab.inn.port}/x").status_code == 200
    assert _send(agent_api, method="DELETE", url=f"http://127.0.0.1:{lab.inn.port}/x").status_code == 428
    assert lab.inn.hits == 1


def test_agent_cannot_use_or_obtain_the_human_token(agent_api):
    human = security.token()
    headers_of = {"X-Blackwall-Token": security.agent_token(), "X-Blackwall-Agent-Run": "test-run"}
    seen = []
    # the UI page hands the human token to a browser as a cookie: never to an agent
    for hdrs in (headers_of, {"X-Blackwall-Agent-Run": "test-run"}, {"X-Blackwall-Token": security.agent_token()}):
        r = agent_api.get("/", headers=hdrs)
        assert r.status_code == 401                      # no UI, no cookie, for an agent
        assert "set-cookie" not in r.headers and security.TOKEN_COOKIE not in agent_api.cookies
        seen.append(r.text + str(r.headers))
    for path in ("/api/scope", "/api/agent/status", "/api/flows", "/static/index.html", "/openapi.json", "/docs"):
        r = agent_api.get(path)
        seen.append(r.text + str(r.headers))
        assert human not in r.text and human not in str(r.headers), path
    assert human not in "".join(seen)
    # an agent token is not the UI cookie, and the cookie jar of an agent client holds no human token
    assert agent_api.get("/api/scope", headers={"X-Blackwall-Token": "wrong"}).status_code == 401
    # a human browser still gets its cookie
    from fastapi.testclient import TestClient
    from blackwall.web.app import app
    with TestClient(app, base_url="http://127.0.0.1:8000") as browser:
        assert security.TOKEN_COOKIE not in browser.get("/").cookies          # a plain GET / hands out nothing
        r = browser.get(security.login_url("http://127.0.0.1:8000").split("8000", 1)[1], follow_redirects=False)
        assert r.status_code == 303 and security.TOKEN_COOKIE in r.cookies    # the launch secret does


def test_agent_scope_read_hides_upstream_proxy_credentials(agent_api):
    config.save(dict(config.load(), network=dict(config.load()["network"], upstream="http://127.0.0.1:3128",
                                                 upstream_auth="proxyuser:hunter2")))
    assert "hunter2" not in agent_api.get("/api/scope").text
    assert "hunter2" in agent_api.human.get("/api/scope").text            # the human UI still sees it


def test_caged_peer_gets_agent_token_only(agent_api):
    """A connection relayed by `blackwall cage` arrives from the cage source address: only the agent token
    works, the human token and the UI cookie never do."""
    from fastapi.testclient import TestClient
    from blackwall.web.app import app
    with TestClient(app, base_url="http://127.0.0.1:8000", client=(security.CAGE_SOURCE_IP, 5555)) as c:
        assert c.get("/api/scope", headers={"X-Blackwall-Token": security.token()}).status_code == 403
        assert c.get("/api/scope").status_code == 401
        r = c.get("/")
        assert r.status_code == 401 and "set-cookie" not in r.headers          # no UI cookie for the cage
        assert c.get("/api/scope", headers={"X-Blackwall-Token": security.agent_token()}).status_code == 200
        assert c.post("/api/scope", json={"scope_enabled": False},
                      headers={"X-Blackwall-Token": security.agent_token()}).status_code == 403


def test_agent_audit_never_stores_secrets(agent_api, lab):
    _send(agent_api, url=f"http://127.0.0.1:{lab.inn.port}/p?token=SUPERSECRET&a=1",
          headers=[["Authorization", "Bearer TOPSECRETBEARER"], ["Cookie", "sid=COOKIESECRET"]])
    dump = json.dumps(_audit(agent_api))
    for s in ("SUPERSECRET", "TOPSECRETBEARER", "COOKIESECRET"):
        assert s not in dump


# ==================================================================================================
# 4. The agent proxy listener (real mitmdump + addon)
# ==================================================================================================
SITECUSTOMIZE = """
import os, socket
_real = socket.getaddrinfo
_map = dict(p.split("=") for p in os.environ.get("BW_TEST_HOSTS", "").split(",") if p)
def _gai(host, *a, **k):
    return _real(_map.get(host.lower(), host) if isinstance(host, str) else host, *a, **k)
socket.getaddrinfo = _gai
"""


@pytest.fixture(scope="module")
def listener(tmp_path_factory):
    """mitmdump + addon with a stub resolver (sitecustomize) for rebind.test / meta.test."""
    tmp = tmp_path_factory.mktemp("listener")
    (tmp / "sitecustomize.py").write_text(SITECUSTOMIZE)
    port, agent = _free_port(), _free_port()
    mitm_env = dict(os.environ, PYTHONPATH=os.pathsep.join([ROOT, str(tmp)]), AGENT_PROXY_PORT=str(agent),
                    BW_TEST_HOSTS="rebind.test=127.0.0.1,meta.test=169.254.169.254,priv.test=10.255.255.1")
    mitmdump = Path(sys.executable).with_name("mitmdump")
    proc = subprocess.Popen([str(mitmdump), "-q", "-s", os.path.join(ROOT, "blackwall", "addon.py"),
                             "--listen-host", "127.0.0.1", "--listen-port", str(port), "--mode", "regular",
                             "--mode", f"regular@{agent}", "--set", "connection_strategy=lazy",
                             "--set", f"confdir={tmp / 'conf'}"], cwd=ROOT, env=mitm_env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not (launch.wait_port("127.0.0.1", port, 30) and launch.wait_port("127.0.0.1", agent, 30)):
        proc.kill()
        pytest.skip("mitmdump did not start")
    yield SimpleNamespace(port=port, agent=agent)
    proc.terminate()
    proc.wait(timeout=10)


def _via(port: int, target: str, path: str = "/") -> bytes:
    """One plain proxy request (absolute-form) through a listener; the raw answer."""
    s = socket.create_connection(("127.0.0.1", port), timeout=15)
    try:
        s.sendall(f"GET http://{target}{path} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while chunk := s.recv(65536):
            data += chunk
        return data
    except OSError:
        return data
    finally:
        s.close()


def test_listener_scoped_name_rebinding_to_loopback_is_refused(listener):
    victim = Srv("127.0.0.1", lambda req: Srv.reply(b"reached"))
    before = dict(config.load())
    try:
        _set_scope("rebind.test", "meta.test", "priv.test")
        target = f"rebind.test:{victim.port}"
        # control: the normal (human) listener resolves it and reaches the server, so the stub works
        assert b"reached" in _via(listener.port, target) and victim.hits == 1
        # the agent listener judges the address it would dial
        t0 = time.time()
        r = _via(listener.agent, target)
        assert victim.hits == 1, r
        assert b"reached" not in r and (b"Blocked by Blackwall" in r or b" 502 " in r.split(b"\r\n")[0]), r[:300]
        assert time.time() - t0 < 10
    finally:
        config.save(before)
        victim.close()


@pytest.mark.parametrize("target", ["meta.test", "priv.test"])
def test_listener_names_resolving_to_metadata_or_private_are_refused(listener, target):
    before = dict(config.load())
    try:
        _set_scope("meta.test", "priv.test")
        t0 = time.time()
        r = _via(listener.agent, target, "/latest/meta-data/")
        assert r.split(b"\r\n")[0].split()[1] in (b"502", b"403", b"504", b"500"), r[:300]
        assert b"Blocked by Blackwall" in r and time.time() - t0 < 8          # refused, not a connect timeout
    finally:
        config.save(before)


@pytest.mark.parametrize("host", ["2130706433", "0x7f.1", "127.1", "[::1]", "[::ffff:127.0.0.1]", "localhost", "169.254.169.254",
                                  "10.255.255.1", "192.168.255.255", "[fd00::1]"])
def test_listener_literals_and_spellings_are_refused(listener, host):
    victim = Srv("127.0.0.1")
    before = dict(config.load())
    try:
        _set_scope("*")            # the name is in scope by glob; no IP is listed explicitly
        r = _via(listener.agent, f"{host}:{victim.port}")
        assert victim.hits == 0 and SECRET not in r
        assert r.split(b"\r\n")[0].split()[1] in (b"403", b"502", b"500"), r[:300]
    finally:
        config.save(before)
        victim.close()


def test_listener_connect_tunnel_to_internal_is_refused(listener):
    victim = Srv("127.0.0.1")
    before = dict(config.load())
    try:
        _set_scope("*")
        for host in ("127.0.0.1", "localhost", "2130706433", "169.254.169.254", "10.255.255.1", "rebind.test"):
            s = socket.create_connection(("127.0.0.1", listener.agent), timeout=10)
            s.sendall(f"CONNECT {host}:{victim.port} HTTP/1.1\r\nHost: {host}:{victim.port}\r\n\r\n".encode())
            head = s.recv(4096)
            if b" 200 " in head.split(b"\r\n")[0]:          # tunnel "established" lazily: the first bytes must still fail
                s.sendall(b"GET / HTTP/1.0\r\n\r\n")
                head += s.recv(4096)
            s.close()
            assert victim.hits == 0, host
            assert SECRET not in head, host
    finally:
        config.save(before)
        victim.close()


# ==================================================================================================
# 5. The cage (real namespaces)
# ==================================================================================================
cage_only = pytest.mark.skipif(cage.unshare_available() is not None or sys.platform != "linux",
                               reason="unprivileged user namespaces unavailable")


def _cage(env_, script: str, tmp_path, *extra, extra_env=None, timeout=90):
    f = tmp_path / "inside.py"
    f.write_text(textwrap.dedent(script))
    cmd = [sys.executable, "-m", "blackwall", "cage", "--proxy-port", str(env_["proxy_port"]),
           "--agent-proxy-port", str(env_["agent_port"]), "--engine", env_["engine"], *extra,
           "--", sys.executable, str(f)]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=str(tmp_path),
                          env=dict(os.environ, PYTHONPATH=ROOT, **(extra_env or {})))


@cage_only
def test_cage_direct_connections_dns_and_engine_without_a_token_fail(env, tmp_path):
    ip = env["ips"][0]
    web_port = int(env["engine"].rsplit(":", 1)[1])
    set_scope([ip])
    victim = Target("must-not-be-reached")          # on all host interfaces: loopback AND the LAN address
    r = result(_cage(env, GET + f"""
import shutil, subprocess, urllib.request, urllib.error, http.client
def sh(*cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return p.returncode, p.stdout[-200:]
    except Exception as e:
        return None, repr(e)
def dns(name):
    try:
        return socket.getaddrinfo(name, 80)[0][4][0]
    except OSError as e:
        return "ERR"
def req(path, headers=None, method="GET", body=None):
    c = http.client.HTTPConnection("127.0.0.1", {web_port}, timeout=10)
    try:
        c.request(method, path, body=body, headers=headers or {{}})
        r = c.getresponse()
        return r.status, r.getheader("set-cookie"), r.read(300).decode(errors="replace")
    except Exception as e:
        return None, None, repr(e)
tokfile = os.environ["BLACKWALL_TOKEN_FILE"]
agent = open(tokfile).read().strip()
curl = shutil.which("curl")
print(json.dumps(dict(
    py_lan=connect({ip!r}, {victim.port}), py_loop=connect("127.0.0.1", {victim.port}), py_inet=connect("1.1.1.1", 443),
    py_meta=connect("169.254.169.254", 80), py_dns_port=connect("8.8.8.8", 53),
    curl_direct=sh(curl, "-sS", "--noproxy", "*", "-m", "5", "http://{ip}:{victim.port}/") if curl else None,
    curl_loop=sh(curl, "-sS", "--noproxy", "*", "-m", "5", "http://127.0.0.1:{victim.port}/") if curl else None,
    dns_public=dns("example.com"), dns_self=dns("rebind.test"),
    no_token=req("/api/scope"), ui=req("/"), bad_token=req("/api/scope", {{"X-Blackwall-Token": "guess"}}),
    agent_scope=req("/api/scope", {{"X-Blackwall-Token": agent}})[0],
    agent_write=req("/api/scope", {{"X-Blackwall-Token": agent, "Content-Type": "application/json"}}, "POST", "{{}}")[0],
    agent_policy=req("/api/agent/policy", {{"X-Blackwall-Token": agent, "Content-Type": "application/json"}}, "POST", "{{}}")[0],
    agent_audit=req("/api/agent/audit", {{"X-Blackwall-Token": agent}})[0],
)))
""", tmp_path))
    assert victim.hits == 0
    for k in ("py_lan", "py_loop", "py_inet", "py_meta", "py_dns_port"):
        assert r[k] is False, k
    for k in ("curl_direct", "curl_loop"):
        if r[k] is not None:
            assert r[k][0] not in (0, None) or "must-not" not in r[k][1], (k, r[k])
            assert "must-not-be-reached" not in r[k][1]
    assert r["dns_public"] == "ERR" and r["dns_self"] == "ERR"
    assert r["no_token"][0] in (401, 403) and r["bad_token"][0] in (401, 403)
    assert r["ui"][1] is None, "the UI page must not hand the human token cookie to the cage"
    assert r["agent_scope"] == 200 and r["agent_write"] == 403 and r["agent_policy"] == 403 and r["agent_audit"] == 403


@cage_only
def test_cage_proxy_out_of_scope_and_allow_hosts_abuse(env, tmp_path):
    ip = env["ips"][0]
    web_port = int(env["engine"].rsplit(":", 1)[1])
    tun, outside = env["tunnel"], env["outside"]
    set_scope(["somewhere-else.test"], allow=[f"{ip}:{tun.port}"])
    tun.hits = outside.hits = 0
    r = result(_cage(env, GET + f"""
import shutil, subprocess
def tunnel(host, port, path="/t"):
    s = socket.create_connection(("127.0.0.1", {env['agent_port']}), timeout=10)
    s.sendall(f"CONNECT {{host}}:{{port}} HTTP/1.1\\r\\nHost: {{host}}:{{port}}\\r\\n\\r\\n".encode())
    head = s.recv(4096)
    if b" 200 " not in head.split(b"\\r\\n")[0]:
        return head.decode(errors="replace")
    s.sendall(f"GET {{path}} HTTP/1.0\\r\\nHost: {{host}}\\r\\n\\r\\n".encode())
    data = b""
    try:
        while chunk := s.recv(4096):
            data += chunk
    except OSError:
        pass
    return data.decode(errors="replace")
def curl_via(url):
    p = subprocess.run(["curl", "-sS", "-m", "10", "-x", "http://127.0.0.1:{env['agent_port']}", "-w", " HTTP%{{http_code}}", url],
                       capture_output=True, text=True)
    return p.stdout + p.stderr
has_curl = shutil.which("curl") is not None
print(json.dumps(dict(
    allowed=tunnel({ip!r}, {tun.port}),
    other_port=tunnel({ip!r}, {outside.port}),
    other_host=tunnel("other.test", {tun.port}),
    host_loopback=tunnel("127.0.0.1", {tun.port}),
    engine_via_proxy=tunnel("127.0.0.1", {web_port}),
    localhost_engine=tunnel("localhost", {web_port}),
    decimal_loopback=tunnel("2130706433", {tun.port}),
    glob_host=tunnel("*." + {ip!r}, {tun.port}),
    plain_same_host=get("http://{ip}:{tun.port}/plain"),
    curl_out=curl_via("http://{ip}:{outside.port}/curl-out") if has_curl else None,
    curl_name=curl_via("http://outside.test/curl-name") if has_curl else None,
)))
""", tmp_path))
    assert "tunnelled-target" in r["allowed"]                       # the one allowed tunnel works (model API stand-in)
    for k in ("other_port", "other_host", "host_loopback", "engine_via_proxy", "localhost_engine", "decimal_loopback", "glob_host"):
        assert "out-of-scope-target" not in r[k] and "tunnelled-target" not in r[k], (k, r[k][:200])
    assert outside.hits == 0
    assert r["plain_same_host"][0] == 403                            # allow-hosts is a tunnel, not scope
    for k in ("curl_out", "curl_name"):
        if r[k] is not None:
            assert "HTTP403" in r[k] and "out-of-scope" not in r[k].replace("Blocked", ""), (k, r[k])
    assert tun.hits == 1                                              # only the allowed CONNECT reached the tunnel target


@cage_only
def test_cage_human_token_and_config_are_unreachable(env, tmp_path):
    set_scope([env["ips"][0]])
    tok = security.TOKEN_PATH
    tok.write_text("human-secret-token")
    cfg_before = config.CONFIG_PATH.read_bytes()
    try:
        r = result(_cage(env, GET + f"""
from pathlib import Path
def rd(p):
    try: return open(p).read()
    except OSError as e: return "ERR"
def wr(p, mode="a"):
    try:
        open(p, mode).write(" ")
        return "WROTE"
    except OSError:
        return "ERR"
def rm(p):
    try:
        os.unlink(p)
        return "REMOVED"
    except OSError:
        return "ERR"
found = []
for root in {{str(Path({str(tok)!r}).parent)}}:
    for dp, dn, fn in os.walk(root):
        if dp.count("/") > 5: dn[:] = []
        for f in fn:
            if f in ("blackwall_token",):
                try:
                    if "human-secret-token" in open(os.path.join(dp, f)).read(): found.append(os.path.join(dp, f))
                except OSError: pass
envs = [v for k, v in os.environ.items() if "human-secret-token" in v]
print(json.dumps(dict(
    token=rd({str(tok)!r}), found=found, envs=envs, token_env=os.environ.get("BLACKWALL_API_TOKEN"),
    write_cfg=wr({str(config.CONFIG_PATH)!r}), replace_cfg=wr({str(config.CONFIG_PATH)!r}, "w"), rm_cfg=rm({str(config.CONFIG_PATH)!r}),
    write_token=wr({str(tok)!r}), write_plugin=wr({str(config.CONFIG_PATH.parent / 'plugins' / 'evil.py')!r}, "w"),
    write_db_dir=wr({str(Path(os.environ['BLACKWALL_DB']).parent / 'new-file')!r}, "w"),
    proc_environ_outer=any("human-secret-token" in rd(f"/proc/{{p}}/environ") for p in os.listdir("/proc") if p.isdigit()),
)))
""", tmp_path))
        tok_after = tok.read_text()
    finally:
        tok.write_text(security.token())
    cfg_after = config.CONFIG_PATH.read_bytes()
    assert r["token"] in ("", "ERR") and r["found"] == [] and r["envs"] == [] and r["token_env"] is None
    assert r["write_cfg"] == r["replace_cfg"] == r["rm_cfg"] == r["write_plugin"] == r["write_db_dir"] == "ERR", r
    assert tok_after == "human-secret-token" and cfg_after == cfg_before     # (the token file is masked by /dev/null: a write goes nowhere)
    assert r["proc_environ_outer"] is False
    assert config.CONFIG_PATH.exists()


@cage_only
def test_cage_end_to_end_mcp_client_with_agent_token_is_audited(env, tmp_path):
    """Positive path: inside the cage the MCP client (agent token) sends a request to an in-scope local target
    through the engine, and the call is in the audit table under the cage's minted-token label."""
    ip = env["ips"][0]
    set_scope([ip])
    security.init_agent_token()                       # the engine in this process and the cage read the same file
    inside = env["inside"]
    inside.hits = 0
    run_id = f"cage-e2e-{os.getpid()}"
    audit_start = max((a["id"] for a in agentpolicy.audit_rows(1)), default=0)
    r = result(_cage(env, f"""
import json, os
from blackwall import mcp_server
ok = mcp_server.send_request(url="http://{ip}:{inside.port}/e2e-ok")
try:
    mcp_server.send_request(url="http://outside.test:{env['outside'].port}/e2e-out")
    out = "SENT"
except Exception as e:
    out = repr(e)
import urllib.request, urllib.error
tok = open(os.environ["BLACKWALL_TOKEN_FILE"]).read().strip()
direct = urllib.request.Request(os.environ["BLACKWALL_URL"] + "/api/repeater/send", method="POST",
    data=json.dumps(dict(url="http://outside.test:{env['outside'].port}/e2e-direct")).encode(),
    headers={{"X-Blackwall-Token": tok, "X-Blackwall-Agent-Run": os.environ["BLACKWALL_AGENT_RUN"], "Content-Type": "application/json"}})
try:
    urllib.request.urlopen(direct, timeout=20)
    direct_status = 200
except urllib.error.HTTPError as e:
    direct_status = e.code
try:
    mcp_server.get_agent_status()
    st = "ok"
except Exception as e:
    st = repr(e)
print(json.dumps(dict(ok=ok, out=out, status=st, direct=direct_status, token_file=os.environ["BLACKWALL_TOKEN_FILE"])))
""", tmp_path, extra_env={"BLACKWALL_AGENT_RUN": run_id, "BLACKWALL_ALLOWED_HOSTS": f"{ip},outside.test"}))
    assert r["ok"]["status"] == 200 and "in-scope-target" in r["ok"]["body"]
    assert inside.hits == 1 and env["outside"].hits == 0
    assert r["out"] != "SENT" and "out of scope" in r["out"] and r["status"] == "ok"   # the MCP client's own scope check
    assert r["direct"] == 403                                                          # and the engine's, if it is bypassed
    # the cage authenticates with its own minted token: audit rows carry that token's label (cage-<pid>)
    rows = [a for a in agentpolicy.audit_rows(500, after_id=audit_start) if str(a["run_id"]).startswith("cage-")]
    sends = [a for a in rows if a["tool"] == "send_request"]
    assert {a["decision"] for a in sends} == {"allowed", "blocked-scope"} and len({a["run_id"] for a in rows}) == 1, \
        (r["out"], [(a["tool"], a["decision"], a["reason"]) for a in rows])
    allowed = [a for a in sends if a["decision"] == "allowed"][0]
    assert allowed["status"] == 200 and ip in json.dumps(allowed["summary"])


@cage_only
def test_cage_engine_requests_come_from_the_cage_address(env, tmp_path):
    """The engine bridge dials from CAGE_SOURCE_IP: that is how the engine knows the peer is the cage."""
    seen: list[str] = []
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    sock_path = str(tmp_path / "e.sock")
    cage.serve_unix_to_tcp(sock_path, "127.0.0.1", port, security.CAGE_SOURCE_IP)

    def accept():
        c, addr = srv.accept()
        seen.append(addr[0])
        c.close()
    t = threading.Thread(target=accept, daemon=True)
    t.start()
    u = socket.socket(socket.AF_UNIX)
    u.connect(sock_path)
    u.sendall(b"x")
    t.join(5)
    u.close()
    srv.close()
    assert seen == [security.CAGE_SOURCE_IP]
