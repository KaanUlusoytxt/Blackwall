"""The names an AGENT request addresses on the engine's send paths (``blackwall/hostguard.py``).

Decision: (a) an excluded, loopback, Blackwall-own or internal-IP name in the Host header / absolute-form request
line / :authority / SNI is always refused (nothing reaches the target, no parameter opens it); (b) a name outside
the scope is refused unless the call passes ``allow_foreign_host=True``, which is audited and reported
(``foreign_host``); (c) another in-scope name goes (``virtual_host``); (d) repeated / malformed values are judged
value by value (each piece must pass (a); malformed counts as foreign). Replays of stored flows may address a foreign
name only when the same agent sent the original with ``allow_foreign_host``. The human paths are unchanged.

127.0.0.1 is the in-scope server (by IP); the names below need no DNS: the connection always goes to 127.0.0.1.
"""
from __future__ import annotations

import re
import time
from types import SimpleNamespace

import pytest

from blackwall import agentpolicy, config, db, hostguard, netcfg, netguard, proof
from test_agent_containment import (  # noqa: F401  (fixtures re-used)
    Srv, _allow_race, _audit, _clean_history, _intruder, _wait_job, lab)

pytestmark = pytest.mark.usefixtures("changes_allowed")

FOREIGN = "foreign.test"
VHOST = "vhost.test"


@pytest.fixture
def hlab(lab, monkeypatch):
    """Scope: the in-scope IP, an in-scope name and a domain with an excluded host; a UI name for Blackwall."""
    config.save(dict(config.load(), scope_enabled=True,
                     allowed_hosts=["127.0.0.1", VHOST, "*.corp.test"], excluded_hosts=["admin.corp.test"]))
    monkeypatch.setenv("BLACKWALL_UI_HOSTS", "bw-ui.test")
    lab.url = f"http://127.0.0.1:{lab.inn.port}/"
    lab.hostport = f"127.0.0.1:{lab.inn.port}"
    return lab


def _send(api, host, **kw):
    return api.post("/api/repeater/send", json={"url": kw.pop("url", None) or api.lab_url,
                                                "headers": [["Host", host]], **kw})


def _raw(api, lab, raw, **kw):
    return api.post("/api/repeater/send", json={"raw": raw, "target": f"http://127.0.0.1:{lab.inn.port}", **kw})


def _host_rows(api):
    return [r for r in _audit(api) if r["tool"] == "host_header"]


HARD = ["admin.corp.test",                 # excluded
        "ａｄｍｉｎ.corp.test",             # the same name in full-width letters (IDNA / NFKC)
        "ADMIN.corp.test.",                # case + trailing dot
        "localhost", "ｌｏｃａｌｈｏｓｔ", "app.localhost",
        "127.0.0.2", "2130706434", "0x7f.0.0.2", "[::1]",
        "10.1.2.3", "192.168.0.1", "169.254.169.254",
        "bw-ui.test",                      # Blackwall's own UI name
        "127.0.0.1:8000"]                  # the engine's own port on the in-scope loopback IP


def test_an_app_on_this_machine_can_be_tested_with_the_default_listen_host(hlab, monkeypatch):
    monkeypatch.setenv("BLACKWALL_LISTEN_HOST", "127.0.0.1")          # what the command line always sets
    r = hlab.api.post("/api/repeater/send", json={"url": hlab.url})
    assert r.status_code == 200 and not r.json().get("error"), r.text
    for host in ("127.0.0.1:8000", "localhost", "127.0.0.2"):         # Blackwall's own port and what is not listed
        assert _send(hlab.api, host, url=hlab.url).status_code == 403
    monkeypatch.setenv("BLACKWALL_UI_HOSTS", "")
    for host in ("127.0.0.1", "localhost"):
        monkeypatch.setenv("BLACKWALL_LISTEN_HOST", host)
        assert config.ui_hosts() == []


@pytest.mark.parametrize("upstream", [False, True])
def test_blackwalls_own_ports_stay_closed_next_to_an_app_on_this_machine(hlab, monkeypatch, upstream):
    own = {k: Srv("127.0.0.1") for k in ("WEB_PORT", "PROXY_PORT", "AGENT_PROXY_PORT", "reverse")}
    up, before = Srv("127.0.0.1"), config.load()
    monkeypatch.setenv("BLACKWALL_LISTEN_HOST", "127.0.0.1")
    for k in ("WEB_PORT", "PROXY_PORT", "AGENT_PROXY_PORT"):
        monkeypatch.setenv(k, str(own[k].port))
    try:
        config.save(dict(before, network=dict(before.get("network") or {}, upstream=f"http://127.0.0.1:{up.port}" if upstream else "",
                                              reverse=[f"http://a.test@{own['reverse'].port}"])))
        netcfg.apply_env(config.load()["network"])
        for srv in own.values():
            for host in ("127.0.0.1", hlab.hostport):          # the Host header does not name the port that is dialled
                _send(hlab.api, host, url=f"http://127.0.0.1:{srv.port}/x")
                hlab.api.post("/api/repeater/send", json={"raw": f"GET /x HTTP/1.1\nHost: {host}\n\n",
                                                          "target": f"http://127.0.0.1:{srv.port}"})
        assert not up.requests and not any(srv.requests for srv in own.values())
        assert not hlab.api.post("/api/repeater/send", json={"url": hlab.url}).json().get("error")
        assert len(up.requests) == int(upstream)
        if upstream:                                          # a remote target in the scope may use the same port number
            _send(hlab.api, VHOST, url=f"http://{VHOST}:{own['WEB_PORT'].port}/")
            assert len(up.requests) == 2
    finally:
        config.save(before)
        netcfg.apply_env(config.load()["network"])
        for srv in (up, *own.values()):
            srv.close()


# -- (a) ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize("host", HARD)
def test_a_hard_names_are_refused_even_with_the_parameter(hlab, host):
    hlab.api.lab_url = hlab.url
    for extra in ({}, {"allow_foreign_host": True}):
        r = _send(hlab.api, host, **extra)
        assert r.status_code == 403, (host, r.text)
        assert "no parameter allows it" in r.json()["detail"]
    assert hlab.inn.hits == 0 and hlab.out.hits == 0
    rows = [r for r in _audit(hlab.api) if r["tool"] == "send_request"]
    assert rows and all(r["decision"] == "blocked-scope" for r in rows)


@pytest.mark.parametrize("host", ["ªdmin%2ecorp.test", "ªdm%69n.corp.test", "lo%63alhºst", "locªlho%73t",
                                  "\uefaadmin%2ecorp.test"])
def test_a_every_reading_of_a_non_ascii_name_is_percent_decoded(hlab, host):
    """NFKC maps ª / º to a / o. The bytes may be read as latin-1 or as UTF-8, then percent-decoded."""
    r = _raw(hlab.api, hlab, f"GET / HTTP/1.1\nHost: {host}\nHost: {hlab.hostport}\n\n", allow_foreign_host=True)
    assert r.status_code == 403 and "no parameter allows it" in r.json()["detail"], r.text
    assert hlab.inn.hits == 0
    if host.isprintable():                              # the name as raw latin-1 bytes on the wire
        wire = b"GET / HTTP/1.1\r\nHost: " + host.encode("latin-1") + b"\r\n\r\n"
        assert all(hostguard.hard_reason(v, config.load()) for _k, v in hostguard.wire_names(wire))


def test_a_hard_name_in_a_repeated_or_malformed_value(hlab):
    for raw in (f"GET / HTTP/1.1\nHost: {hlab.hostport}\nHost: admin.corp.test\n\n",
                f"GET / HTTP/1.1\nHost: {hlab.hostport}@127.0.0.2\n\n",
                f"GET / HTTP/1.1\nHost: {FOREIGN}, localhost\n\n",
                f"GET / HTTP/1.1\nHost: {FOREIGN}/%31%32%37.0.0.2\n\n",           # percent-encoded piece
                f"GET http://169.254.169.254/ HTTP/1.1\nHost: {hlab.hostport}\n\n",  # absolute-form request line
                f"CONNECT 10.0.0.1:443 HTTP/1.1\nHost: {hlab.hostport}\n\n"):       # authority-form
        for extra in ({}, {"allow_foreign_host": True}):
            r = _raw(hlab.api, hlab, raw, **extra)
            assert r.status_code == 403, (raw, r.text)
    assert hlab.inn.hits == 0


# -- (b) ---------------------------------------------------------------------------------------------
def test_b_foreign_name_needs_the_parameter_and_is_audited(hlab):
    hlab.api.lab_url = hlab.url
    r = _send(hlab.api, FOREIGN)
    assert r.status_code == 403 and "allow_foreign_host=True" in r.json()["detail"]
    assert hlab.inn.hits == 0
    r = _send(hlab.api, FOREIGN, allow_foreign_host=True)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["status_code"] == 200 and d["foreign_host"] == [FOREIGN] and "audited" in d["host_note"]
    assert hlab.inn.hits == 1 and f"Host: {FOREIGN}".encode() in hlab.inn.requests[0]
    rows = _host_rows(hlab.api)
    assert len(rows) == 1 and rows[0]["decision"] == "allowed"
    assert rows[0]["summary"]["foreign_host"] == FOREIGN and rows[0]["summary"]["connect"] == "127.0.0.1"
    call = [r for r in _audit(hlab.api) if r["tool"] == "send_request" and r["decision"] == "allowed"][0]
    assert "foreign_host" in call["summary"]["categories"] and call["summary"]["allow_foreign_host"] is True
    # the flow carries the marker a replay checks
    conn = db.connect()
    try:
        assert db.get_flow_raw(conn, d["id"])["foreign_host"] == FOREIGN
    finally:
        conn.close()


def test_b_policy_can_deny_or_ask_for_the_parameter(hlab):
    hlab.api.lab_url = hlab.url
    assert hlab.api.human.post("/api/agent/policy", json={"approval": {"foreign_host": "deny"}}).status_code == 200
    r = _send(hlab.api, FOREIGN, allow_foreign_host=True)
    assert r.status_code == 403 and "foreign_host" in r.json().get("categories", [])
    assert hlab.api.human.post("/api/agent/policy", json={"approval": {"foreign_host": "ask"}}).status_code == 200
    r = _send(hlab.api, FOREIGN, allow_foreign_host=True)
    assert r.status_code == 428
    assert hlab.inn.hits == 0
    # an in-scope call without the parameter is not affected by the category
    assert _send(hlab.api, hlab.hostport).status_code == 200 and hlab.inn.hits == 1


def test_b_verbatim_absolute_form_and_repeated_host(hlab):
    for raw in (f"GET http://{FOREIGN}/x HTTP/1.1\nHost: {hlab.hostport}\n\n",
                f"GET / HTTP/1.1\nHost: {hlab.hostport}\nHost: {FOREIGN}\n\n",
                f"GET / HTTP/1.1\nHost: {FOREIGN}, {hlab.hostport}\n\n",           # malformed: counts as foreign
                "GET / HTTP/1.1\nHost: \nX: 1\n\n"):                                 # empty: malformed too
        r = _raw(hlab.api, hlab, raw)
        assert r.status_code == 403, (raw, r.text)
        before = hlab.inn.hits
        r = _raw(hlab.api, hlab, raw, allow_foreign_host=True)
        assert r.status_code == 200 and r.json()["foreign_host"], (raw, r.text)
        assert hlab.inn.hits == before + 1
    assert hlab.out.hits == 0


# -- (c) ---------------------------------------------------------------------------------------------
def test_c_other_in_scope_name_goes_with_a_note(hlab):
    hlab.api.lab_url = hlab.url
    for host in (VHOST, "www.corp.test", "WWW.corp.test."):
        r = _send(hlab.api, host)
        assert r.status_code == 200 and r.json()["virtual_host"] == [config.bare_host(host)], r.text
        assert "foreign_host" not in r.json()
    r = _send(hlab.api, hlab.hostport)
    assert r.status_code == 200 and "virtual_host" not in r.json() and "host_note" not in r.json()
    assert hlab.inn.hits == 4 and not _host_rows(hlab.api)
    # repeated in-scope names are judged one by one (request smuggling / host header tests stay possible)
    r = _raw(hlab.api, hlab, f"GET / HTTP/1.1\nHost: {hlab.hostport}\nHost: {VHOST}\n\n")
    assert r.status_code == 200 and r.json()["virtual_host"] == [VHOST]


# -- Intruder: a payload in the Host header ----------------------------------------------------------
def test_intruder_payload_in_host_is_judged_per_request(hlab):
    payloads = [hlab.hostport, VHOST, FOREIGN, "127.0.0.2", "admin.corp.test"]
    for allow in (False, True):
        hits = hlab.inn.hits
        r, job = _intruder(hlab.api, "GET / HTTP/1.1\nHost: §h§\n\n", payloads, host="127.0.0.1",
                           port=hlab.inn.port, allow_foreign_host=allow)
        assert r.status_code == 200, r.text
        res = {x["payloads"][0]: x for x in job["results"]}
        assert res[hlab.hostport]["status"] == 200 and res[VHOST]["virtual_host"] == [VHOST]
        for hard in ("127.0.0.2", "admin.corp.test"):
            assert res[hard]["status"] is None and "no parameter allows it" in res[hard]["error"]
        if allow:
            assert res[FOREIGN]["status"] == 200 and res[FOREIGN]["foreign_host"] == [FOREIGN]
        else:
            assert res[FOREIGN]["status"] is None and "allow_foreign_host" in res[FOREIGN]["error"]
        assert hlab.inn.hits == hits + (3 if allow else 2)
    assert hlab.out.hits == 0
    rows = _host_rows(hlab.api)
    assert any(r["decision"] == "allowed" and r["summary"].get("foreign_host") == FOREIGN for r in rows)
    assert any(r["decision"] == "blocked-scope" for r in rows)


def test_intruder_fixed_template_host_is_refused_up_front(hlab):
    for host in (FOREIGN, "localhost"):
        r, job = _intruder(hlab.api, f"GET /§a§ HTTP/1.1\nHost: {host}\n\n", ["1", "2"], host="127.0.0.1",
                           port=hlab.inn.port)
        assert r.status_code == 403 and job is None
    r, job = _intruder(hlab.api, "GET /§a§ HTTP/1.1\nHost: localhost\n\n", ["1"], host="127.0.0.1",
                       port=hlab.inn.port, allow_foreign_host=True)
    assert r.status_code == 403
    assert hlab.inn.hits == 0


# -- Race ----------------------------------------------------------------------------------------------
def _race(api, port, host_header, **kw):
    return api.post("/api/race/run", json={"host": "127.0.0.1", "port": port, "count": 2, "timeout": 5,
                                           "read_idle": 0.3, "request": f"GET / HTTP/1.1\nHost: {host_header}\n\n",
                                           **kw})


def test_race_host_and_sni(hlab):
    _allow_race(hlab.api)
    p = hlab.inn.port
    assert _race(hlab.api, p, FOREIGN).status_code == 403
    assert _race(hlab.api, p, "10.0.0.1", allow_foreign_host=True).status_code == 403
    # SNI is a routing name as well (refused before any connection: no TLS server needed)
    assert _race(hlab.api, p, hlab.hostport, tls=True, sni="localhost", allow_foreign_host=True).status_code == 403
    assert _race(hlab.api, p, hlab.hostport, tls=True, sni=FOREIGN).status_code == 403
    assert hlab.inn.hits == 0
    r = _race(hlab.api, p, FOREIGN, allow_foreign_host=True)
    assert r.status_code == 200 and r.json()["foreign_host"] == [FOREIGN], r.text
    assert hlab.inn.hits == 2 and all(f"Host: {FOREIGN}".encode() in q for q in hlab.inn.requests)


def test_race_wire_guard_backstop(hlab):
    """The raw race function itself refuses for an agent (whatever built the bytes)."""
    from blackwall import raw
    tok = netguard.agent_ctx.set(True)
    try:
        out = raw.race_last_byte(host="127.0.0.1", port=hlab.inn.port, use_tls=False,
                                 payloads=[f"GET / HTTP/1.1\r\nHost: {FOREIGN}\r\n\r\n".encode()], timeout=3)
    finally:
        netguard.agent_ctx.reset(tok)
    assert "allow_foreign_host" in out["error"] and hlab.inn.hits == 0


# -- replays: authz and evidence ---------------------------------------------------------------------
def _human_flow(hlab, host) -> int:
    r = hlab.api.human.post("/api/repeater/send", json={"url": hlab.url,
                                                        "headers": [["Host", host], ["Cookie", "s=admin"]]})
    assert r.status_code == 200
    return r.json()["id"]


def _agent_foreign_flow(hlab) -> int:
    r = hlab.api.post("/api/repeater/send", json={"url": hlab.url, "headers": [["Host", FOREIGN], ["Cookie", "s=admin"]],
                                                  "allow_foreign_host": True})
    assert r.status_code == 200
    return r.json()["id"]


def _authz(hlab, fid):
    r = hlab.api.post("/api/authz", json={"flow_ids": [fid], "unauth": True, "low_headers": "Cookie: s=low"})
    assert r.status_code == 200, r.text
    return _wait_job(hlab.api, f"/api/tools/job/{r.json()['job_id']}")


def test_authz_replays_only_the_agents_own_foreign_flow(hlab):
    own = _agent_foreign_flow(hlab)
    human = _human_flow(hlab, FOREIGN)
    hits = hlab.inn.hits
    _authz(hlab, human)
    assert hlab.inn.hits == hits                       # a human's foreign-Host flow: every replay refused
    _authz(hlab, own)
    assert hlab.inn.hits > hits                        # the agent's own allow_foreign_host flow: replayed
    assert all(f"Host: {FOREIGN}".encode() in q for q in hlab.inn.requests[hits:])
    # a Host the agent adds itself (low session lines) is judged like any other
    hits = hlab.inn.hits
    r = hlab.api.post("/api/authz", json={"flow_ids": [_human_flow(hlab, hlab.hostport)], "unauth": False,
                                          "low_headers": "Cookie: s=low\nHost: localhost"})
    if r.status_code == 200:
        _wait_job(hlab.api, f"/api/tools/job/{r.json()['job_id']}")
    assert not any(b"Host: localhost" in q for q in hlab.inn.requests[hits:])


def _replay_as_agent(hlab, fid, owner):
    conn = db.connect()
    try:
        row = db.get_flow_raw(conn, fid)
    finally:
        conn.close()
    toks = (netguard.agent_ctx.set(True), db.flow_owner.set(owner), agentpolicy.current.set(("k", "l")))
    try:
        return proof.replay._engine_send(row, 5)
    finally:
        agentpolicy.current.reset(toks[2])
        db.flow_owner.reset(toks[1])
        netguard.agent_ctx.reset(toks[0])


def test_evidence_replay_follows_the_same_rule(hlab):
    own = _agent_foreign_flow(hlab)
    conn = db.connect()
    try:
        owner = db.get_flow_raw(conn, own)["owner"]
    finally:
        conn.close()
    assert owner
    hits = hlab.inn.hits
    d = _replay_as_agent(hlab, own, owner)
    assert d["status_code"] == 200 and d["foreign_host"] == [FOREIGN] and hlab.inn.hits == hits + 1
    with pytest.raises(proof.Stop, match="allow_foreign_host"):
        _replay_as_agent(hlab, own, "another-agent")            # another agent's flow
    with pytest.raises(proof.Stop, match="allow_foreign_host"):
        _replay_as_agent(hlab, _human_flow(hlab, FOREIGN), owner)   # a human's (or a legacy) flow
    with pytest.raises(proof.Stop, match="no parameter allows it"):
        _replay_as_agent(hlab, _human_flow(hlab, "localhost"), owner)
    hlab.api.human.post("/api/agent/policy", json={"approval": {"foreign_host": "deny"}})
    with pytest.raises(proof.Stop):
        _replay_as_agent(hlab, own, owner)                       # the policy now denies it: replays too
    assert hlab.inn.hits == hits + 3                              # the replay + the two human sends above


# -- the wire guard (httpx pool) catches a Host added after the endpoint's check -----------------------
def test_pool_guard_catches_a_global_header(hlab):
    config.save(dict(config.load(), global_headers=[{"name": "Host", "value": "localhost", "enabled": True}]))
    hlab.api.lab_url = hlab.url
    r = hlab.api.post("/api/repeater/send", json={"url": hlab.url})
    assert hlab.inn.hits == 0
    assert r.status_code == 403 or "Blocked by Blackwall" in (r.json().get("error") or "")


def test_judge_unit_rules():
    data = {"scope_enabled": True, "allowed_hosts": ["127.0.0.1", "a.test", "*.b.test"], "excluded_hosts": ["x.b.test"]}
    j = lambda n, allow=False: hostguard.judge([("Host header", n)], "a.test", allow, data)   # noqa: E731
    assert j("a.test").refused is None and j("y.b.test").vhost == ["y.b.test"]
    assert "outside the scope" in j("evil.test").refused and j("evil.test", True).foreign == ["evil.test"]
    assert j("evil.test", frozenset({"evil.test"})).foreign == ["evil.test"]
    assert j("other.test", frozenset({"evil.test"})).refused
    for hard in ("x.b.test", "ｘ.b.test", "localhost", "127.0.0.2", "10.0.0.1", "[::ffff:10.0.0.1]",
                 "a.test@10.0.0.1", "a.test,localhost", "a.test x.b.test"):
        assert "no parameter allows it" in (j(hard, True).refused or ""), hard
    # a missing Host is fine; a missing SNI / :authority too; an empty Host is malformed (foreign)
    assert hostguard.judge([], "a.test", False, data).refused is None
    assert hostguard.judge([(":authority", ""), ("TLS SNI", "")], "a.test", False, data).refused is None
    assert j("").refused and j("", True).foreign == [""]
    # names of a request head: Host lines, absolute-form, CONNECT authority-form; plain paths name nothing
    assert hostguard.wire_names(b"GET http://h.test/x HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n") == [
        ("Host header", " a"), ("Host header", " b"), ("request line", "h.test")]
    assert hostguard.wire_names("CONNECT h:443 HTTP/1.1\n\n") == [("request line", "h:443")]
    assert hostguard.wire_names("GET /a?b=http://x HTTP/1.1\n\n") == []
    folded = hostguard.wire_names("GET / HTTP/1.1\nHost: a.test\n evil.test\n\n")     # obs-fold continuation
    assert folded == [("Host header", " a.test evil.test")]
    assert "malformed" in hostguard.judge(folded, "a.test", False, data).refused


# -- human paths are unchanged ------------------------------------------------------------------------
def test_human_token_sends_as_before(hlab):
    h = hlab.api.human
    h.__enter__()          # keep its event loop up: the Intruder job runs there
    for host in (FOREIGN, "localhost", "admin.corp.test", "127.0.0.2"):
        r = h.post("/api/repeater/send", json={"url": hlab.url, "headers": [["Host", host]]})
        assert r.status_code == 200 and r.json()["status_code"] == 200
        assert "foreign_host" not in r.json()
    r = h.post("/api/repeater/send", json={"raw": f"GET / HTTP/1.1\nHost: {hlab.hostport}\nHost: localhost\n\n",
                                           "target": f"http://127.0.0.1:{hlab.inn.port}"})
    assert r.status_code == 200 and r.json()["status_code"] == 200
    r = h.post("/api/intruder/start", json={"request_text": "GET / HTTP/1.1\nHost: §h§\n\n", "scheme": "http",
                                            "host": "127.0.0.1", "port": hlab.inn.port,
                                            "payload_sets": [["localhost", FOREIGN]], "concurrency": 1, "timeout": 5})
    job = _wait_job(h, f"/api/intruder/status/{r.json()['job_id']}")
    assert all(x["status"] == 200 for x in job["results"])
    assert hlab.inn.hits == 7 and not _host_rows(hlab.api)
    h.__exit__(None, None, None)


# -- the strict host[:port] grammar (a value that is not one is malformed, every reading of it must pass (a)) -------
GRAMMAR_DATA = {"scope_enabled": True, "allowed_hosts": ["a.test", "*.corp.test"], "excluded_hosts": ["admin.corp.test"]}

# Each value names an in-scope host under a naive reading but an excluded / loopback / internal one under another
# (a front end that takes everything up to the first ':' as the host, decodes %XX, or cuts at a separator).
GRAMMAR_HARD = ["admin.corp.test:1:x.corp.test", "localhost:1:x.corp.test", "169.254.169.254:80:x.corp.test",
                "%61dmin.corp.test", "admin.corp.test%00.x.corp.test", "admin.corp.test;x.corp.test",
                "admin.corp.test&x.corp.test", "admin.corp.test|x.corp.test", 'admin.corp.test"x.corp.test',
                "admin.corp.test<x.corp.test", "admin.corp.test'.x.corp.test", "admin.corp.test]x.corp.test",
                "[admin.corp.test]", "a.x.corp.test:1:admin.corp.test", "::1:x.corp.test", ".admin.corp.test",
                "localhost:1:x", "admin.corp.test:1:x", "169.254.169.254:1:x", "10.0.0.1:80:", "bw-ui.test:1:x",
                "%6cocalhost", "evil.test:1:127.2", "evil.test;2130706434", "evil.test;0x7f.2", "evil.test;0",
                "admin.corp.test：1：x.corp.test"]       # full-width colons (NFKC ':')


def _gj(value, allow=False, label="Host header"):
    return hostguard.judge([(label, value)], "a.test", allow, GRAMMAR_DATA)


@pytest.mark.parametrize("value", GRAMMAR_HARD)
def test_grammar_every_reading_of_a_malformed_value_passes_a(monkeypatch, value):
    monkeypatch.setenv("BLACKWALL_UI_HOSTS", "bw-ui.test")
    for label in ("Host header", "request line", ":authority", "TLS SNI"):
        for allow in (False, True):
            v = _gj(value, allow, label)
            assert "no parameter allows it" in (v.refused or ""), (value, label, allow, v)


def test_grammar_malformed_in_scope_looking_value_is_foreign():
    # not host[:port]: which name the server routes by is unknown -> (b), never "virtual host"
    for value in ("evil.example:1:x.corp.test", "x.corp.test:1:y.corp.test", "x.corp.test:abc",
                  "x.corp.test;y.corp.test", "x.corp.test:99999999", "evil.example:1:x"):
        v = _gj(value)
        assert v.refused and "malformed" in v.refused and not v.vhost, value
        v = _gj(value, True)
        assert v.refused is None and v.foreign == [value] and not v.vhost, (value, v)
    # port pieces are ports, not IP literals (parse_ip("1") would be 0.0.0.1): no false hard refusal
    for value in ("evil.example:1:x", "x.corp.test:8080:9", "a.test:65535:1"):
        assert _gj(value, True).refused is None, value
    # well-formed values keep their meaning
    assert _gj("x.corp.test:8080").vhost == ["x.corp.test"]
    assert _gj("X.Corp.Test.").vhost == ["x.corp.test"]
    assert _gj("a.test:443").refused is None and not _gj("a.test:443").vhost
    assert "outside the scope" in _gj("evil.example:80").refused


def test_grammar_policy_deny_also_stops_a_colon_value(hlab):
    hlab.api.lab_url = hlab.url
    assert hlab.api.human.post("/api/agent/policy", json={"approval": {"foreign_host": "deny"}}).status_code == 200
    for value in ("evil.example:1:x.corp.test", "x.corp.test;evil.example"):
        r = _send(hlab.api, value)
        assert r.status_code == 403, (value, r.text)
        r = _send(hlab.api, value, allow_foreign_host=True)
        assert r.status_code == 403 and "foreign_host" in r.json().get("categories", []), (value, r.text)
    for value in GRAMMAR_HARD[:6]:
        assert _send(hlab.api, value, allow_foreign_host=True).status_code == 403, value
    assert hlab.inn.hits == 0


def test_grammar_scope_matching_takes_only_a_host(monkeypatch):
    """The root cause: a string that is not host[:port] / an IP literal names no host, so no scope entry matches
    it (``*.corp.test`` used to match ``evil.example:1:x.corp.test`` by its suffix)."""
    from blackwall import mcp_server
    data = config._normalize(dict(GRAMMAR_DATA, allowed_hosts=["*.corp.test", "*api*.ex.*"],
                                  cage_allow_hosts=["*.corp.test"]))
    for bad in ("evil.example:1:x.corp.test", "a/b.corp.test", "a b.corp.test", "a@b.corp.test", "a;b.corp.test",
                "%61dmin.corp.test", "x.corp.test:evil", "[admin.corp.test]", "[::1]x.corp.test",
                "evil.com:1:api.ex.com", "x..corp.test", ".x.corp.test", "x.corp.test\x00"):
        assert config.bare_host(bad) == "", bad
        assert not config.host_in_scope(bad, data) and not config.host_in_strict_scope(bad, data), bad
        assert config.agent_block_reason(bad, data), bad
        assert not config.cage_tunnel_allowed(bad, 443, data), bad
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "*.corp.test")
    monkeypatch.delenv("BLACKWALL_SCOPE_MODE", raising=False)
    assert not mcp_server._host_allowed("evil.example:1:x.corp.test")
    # the good spellings are unchanged
    for good, bare in (("x.corp.test", "x.corp.test"), ("X.corp.test.:8443", "x.corp.test"), ("[::1]:80", "::1"),
                       ("::1", "::1"), ("ｘ.corp.test", "x.corp.test"), ("api1.ex.com", "api1.ex.com"),
                       ("under_score.corp.test", "under_score.corp.test"), ("x.corp.test:", "x.corp.test")):
        assert config.bare_host(good) == bare, good
    assert config.host_in_strict_scope("x.corp.test:443", data) and config.host_in_scope("api1.ex.com", data)


def test_grammar_agent_listener_uses_the_same_rule(monkeypatch):
    from types import SimpleNamespace

    from mitmproxy import http

    from blackwall.addon import BlackwallAddon
    monkeypatch.setenv("BLACKWALL_UI_HOSTS", "bw-ui.test")
    cfg = config._normalize(dict(GRAMMAR_DATA))

    def reason(host):
        req = http.Request.make("GET", "http://x.corp.test/")
        req.headers["Host"] = host
        return BlackwallAddon._agent_name_reason(SimpleNamespace(request=req, client_conn=SimpleNamespace(sni=None)), cfg)
    for host in GRAMMAR_HARD + ["evil.example:1:x.corp.test", "x.corp.test:1:y.corp.test"]:
        assert reason(host), host
    assert reason("x.corp.test") is None and reason("x.corp.test:443") is None


# -- a lone CR ends a line too (some servers split header lines on it) ----------------------------------
def test_wire_names_bare_cr_is_a_line_end(hlab):
    names = hostguard.wire_names(b"GET / HTTP/1.1\r\nHost: a.test\r\nX: a\rHost: admin.corp.test\r\n\r\n")
    assert ("Host header", " admin.corp.test") in names
    _allow_race(hlab.api)
    req = f"GET / HTTP/1.1\r\nHost: {hlab.hostport}\r\nX: a\rHost: admin.corp.test\r\n\r\n"
    r = hlab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": hlab.inn.port, "tls": False, "request": req,
                                             "count": 1, "sync_mode": "last-byte", "timeout": 5})
    body = r.json()
    assert r.status_code == 403 or "no parameter allows it" in (body.get("error") or ""), r.text
    assert hlab.inn.hits == 0


# -- every Host line / absolute request line in the bytes sent, body included (pipelining, smuggling) ---------------
PIPE_TE = ("0\r\n\r\nGET /second HTTP/1.1\r\nHost: admin.corp.test\r\n\r\n"
           "GET /third HTTP/1.1\r\nHost: localhost\r\n\r\n")


def test_wire_whole_bytes_are_judged_unit():
    import gzip
    import zlib
    head = "POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n"
    later = [n for n in hostguard.wire_names(head + PIPE_TE) if n[0] != "Host header"]
    assert any("admin.corp.test" in v for _l, v in later) and any("localhost" in v for _l, v in later)
    # Content-Length: 0 + a second request; LF and lone-CR line ends; absolute-form / CONNECT in a later line
    for tail in ("GET /2 HTTP/1.1\nHost: admin.corp.test\n\n", "GET /2 HTTP/1.1\rhost :admin.corp.test\r\r",
                 "GET http://admin.corp.test/ HTTP/1.1\r\n\r\n", "CONNECT admin.corp.test:443 HTTP/1.1\r\n\r\n"):
        wire = "GET / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\n\r\n" + tail
        v = hostguard.judge(hostguard.wire_names(wire), "a.test", True, GRAMMAR_DATA)
        assert "no parameter allows it" in (v.refused or "") and "body" in v.refused, (tail, v)
    # a Host line cut by a chunk boundary, or in a gzip / deflate body, is found in the decoded bytes
    smuggled = b"GET /x HTTP/1.1\r\nHost: admin.corp.test\r\n\r\n"
    chunked = b"".join(b"%x\r\n%s\r\n" % (len(smuggled[i:i + 7]), smuggled[i:i + 7]) for i in range(0, len(smuggled), 7))
    for hdrs, body in (("Transfer-Encoding: chunked", chunked + b"0\r\n\r\n"),
                       ("Content-Encoding: gzip", gzip.compress(smuggled)),
                       ("Content-Encoding: deflate", zlib.compress(smuggled)),
                       ("Transfer-Encoding: chunked\r\nContent-Encoding: gzip",
                        b"%x\r\n%s\r\n0\r\n\r\n" % (len(gzip.compress(smuggled)), gzip.compress(smuggled)))):
        wire = f"POST / HTTP/1.1\r\nHost: a.test\r\n{hdrs}\r\n\r\n".encode() + body
        v = hostguard.judge(hostguard.wire_names(wire), "a.test", True, GRAMMAR_DATA)
        assert "no parameter allows it" in (v.refused or ""), hdrs
    # an in-scope Host in the body is fine; a foreign one needs the parameter (body text that looks like a header)
    ok = "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 20\r\n\r\nHost: x.corp.test\r\n"
    assert hostguard.judge(hostguard.wire_names(ok), "a.test", False, GRAMMAR_DATA).refused is None
    form = "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 20\r\n\r\nhost: evil.example\r\n"
    v = hostguard.judge(hostguard.wire_names(form), "a.test", False, GRAMMAR_DATA)
    assert "allow_foreign_host" in v.refused and "body" in v.refused
    assert hostguard.judge(hostguard.wire_names(form), "a.test", True, GRAMMAR_DATA).foreign == ["evil.example"]


def test_wire_pipelined_requests_are_judged_on_every_path(hlab):
    # Repeater, verbatim (TE chunked + pipelined) and raw (Content-Length: 0)
    r = hlab.api.post("/api/repeater/send", json={"url": hlab.url, "method": "POST", "body_text": PIPE_TE,
                                                  "headers": [["Transfer-Encoding", "chunked"]],
                                                  "allow_foreign_host": True})
    assert r.status_code == 403 and "no parameter allows it" in r.json()["detail"], r.text
    raw = (f"GET / HTTP/1.1\r\nHost: {hlab.hostport}\r\nContent-Length: 0\r\n\r\n"
           "GET /second HTTP/1.1\r\nHost: admin.corp.test\r\n\r\n")
    r = _raw(hlab.api, hlab, raw, update_content_length=False, allow_foreign_host=True)
    assert r.status_code == 403 and "no parameter allows it" in r.json()["detail"], r.text
    # Race (last-byte: the wire guard; the endpoint's own check)
    _allow_race(hlab.api)
    for hdr, body in (("Transfer-Encoding: chunked", PIPE_TE),
                      ("Content-Length: 0", "GET /second HTTP/1.1\r\nHost: localhost\r\n\r\n")):
        req = f"POST / HTTP/1.1\r\nHost: {hlab.hostport}\r\n{hdr}\r\n\r\n{body}"
        r = hlab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": hlab.inn.port, "tls": False,
                                                 "request": req, "count": 1, "sync_mode": "last-byte", "timeout": 5})
        if hdr.startswith("Transfer-Encoding"):      # refused earlier, for anyone: a race would rewrite its framing
            assert r.status_code == 400 and "Transfer-Encoding" in r.json()["detail"], r.text
            continue
        assert r.status_code == 403 or "no parameter allows it" in (r.json().get("error") or ""), r.text
    # Intruder (httpx): the body goes through the pool guard
    req = (f"POST / HTTP/1.1\r\nHost: {hlab.hostport}\r\nX: §a§\r\nContent-Type: text/plain\r\n\r\n"
           "GET /second HTTP/1.1\r\nHost: admin.corp.test\r\n\r\n")
    r, job = _intruder(hlab.api, req, ["1"], host="127.0.0.1", port=hlab.inn.port, allow_foreign_host=True)
    assert r.status_code == 403 or (job and job["results"][0]["status"] is None
                                    and "no parameter allows it" in job["results"][0]["error"]), (r.text, job)
    assert hlab.inn.hits == 0
    # an ordinary body still goes
    r = hlab.api.post("/api/repeater/send", json={"url": hlab.url, "method": "POST", "body_text": "a=1&b=2"})
    assert r.status_code == 200 and hlab.inn.hits == 1


def test_wire_h2_single_packet_body_is_judged(hlab):
    """H2 -> HTTP/1 downgrade: a request in an HTTP/2 body reaches the back end as a pipelined one."""
    from blackwall import raw
    tok = netguard.agent_ctx.set(True)
    try:
        out = raw.race_single_packet(host="127.0.0.1", port=hlab.inn.port, method="POST", path="/",
                                     headers=[("content-length", "0")], authority=hlab.hostport,
                                     body=b"GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n", timeout=3)
    finally:
        netguard.agent_ctx.reset(tok)
    assert "no parameter allows it" in (out.get("error") or ""), out
    assert hlab.inn.hits == 0


# -- a request in the middle of a line: only where it is not clear where the body ends -------------------------
GLUED = "x=1GET http://foreign.test/ HTTP/1.1\r\n\r\n"


@pytest.mark.parametrize("call", [
    {"headers": [["Transfer-Encoding", "chunked"]], "body_text": GLUED},
    {"headers": [["Transfer-Encoding", "chunked"]], "body_text": "3\r\nx=1GET http://foreign.test/ HTTP/1.1\r\n\r\n"},
    {"headers": [["Transfer_Encoding", "chunked"]], "raw_length": "3"}, {"raw_length": "3"}, {"raw_length": "0"}, {"raw_length": "+3"},
    {"raw_length": "3\nContent-Length: 41"}, {"raw_length": "3\n X: y"}, {"raw_length": None}])
def test_glued_request_is_judged_in_send_request(hlab, call):
    if "raw_length" in call:
        n = call["raw_length"]
        lines = [f"Host: {hlab.hostport}", *(f"{k}: {v}" for k, v in call.get("headers", ())), *([] if n is None else [f"Content-Length: {n}"])]
        send = {"raw": "POST / HTTP/1.1\n" + "\n".join(lines) + "\n\n" + GLUED, "target": f"http://{hlab.hostport}", "update_content_length": False}
    else:
        send = {"url": hlab.url, "method": "POST", **call}
    r = hlab.api.post("/api/repeater/send", json=send)
    assert r.status_code == 403 and FOREIGN in r.json()["detail"] and hlab.inn.hits == 0, r.text
    r = hlab.api.post("/api/repeater/send", json={**send, "allow_foreign_host": True, "timeout": 2})
    if call.get("body_text", "").startswith("3"):       # chunks that break off: nobody knows what is read, so a person is asked
        assert r.status_code == 428 and hlab.inn.hits == 0, r.text
        return
    assert r.status_code == 200 and FOREIGN in r.json()["foreign_host"] and hlab.inn.hits == 1       # (its usual permission)
    assert hlab.api.human.post("/api/repeater/send", json={**send, "timeout": 2}).status_code == 200 and hlab.inn.hits == 2


def test_glued_request_is_charged(hlab):
    used = lambda: hlab.api.get("/api/agent/status").json()["requests"]["used"]      # noqa: E731
    raw = f"POST / HTTP/1.1\nHost: {hlab.hostport}\nContent-Length: %d\n\nx=1GET /a HTTP/1.1\n\n"
    for length, cost in ((3, 2), (len("x=1GET /a HTTP/1.1\r\n\r\n"), 1)):
        before = used()
        assert _raw(hlab.api, hlab, raw % length, update_content_length=False, timeout=2).status_code == 200
        assert used() - before == cost


@pytest.mark.parametrize("http2", [False, True])
def test_glued_request_is_judged_at_every_place_that_sends(http2):
    """What httpx (Repeater, Intruder, authz, proofs, macros), an HTTP/1.1 and an HTTP/2 race ask right before they send."""
    body = GLUED.encode()
    names = lambda *h: [v for _l, v in hostguard.message_names("POST", "/", [("Host", "a.test"), *h], body, http2)]      # noqa: E731
    assert names(("Content-Length", str(len(body)))) == ["a.test"]
    for h in (("Content-Length", "3"), ("Transfer-Encoding", "chunked"), ("X", "a\rContent-Length: 3"), ("X ", "y")):
        assert FOREIGN in names(h), h
    assert (FOREIGN in names()) == (not http2)          # HTTP/2 frames say how long it is


@pytest.mark.parametrize("framing", ["Content-Length: 3", "Transfer-Encoding: chunked"])
def test_glued_request_in_intruder_race_and_replays_does_not_go_out(hlab, framing):
    head = f"POST /§a§ HTTP/1.1\r\nHost: {hlab.hostport}\r\n{framing}\r\n\r\n"
    _intruder(hlab.api, head + GLUED, ["1"], host="127.0.0.1", port=hlab.inn.port)
    _allow_race(hlab.api)
    hlab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": hlab.inn.port, "count": 1, "timeout": 2,
                                         "request": head.replace("§a§", "2") + GLUED})
    # a person's flow with such bytes, replayed by the agent's authorization test and by a proof
    raw = f"POST /3 HTTP/1.1\nHost: {hlab.hostport}\nCookie: s=1\n{framing}\n\n" + GLUED
    fid = hlab.api.human.post("/api/repeater/send", json={"raw": raw, "target": f"http://{hlab.hostport}", "update_content_length": False,
                                                         "timeout": 2}).json()["id"]
    mark = len(hlab.inn.requests)
    _authz(hlab, fid)
    try:
        _replay_as_agent(hlab, fid, "o")
    except proof.Stop:
        pass
    # Sent only where the engine wrote the right length itself: then the whole is one body (of a race's the server here
    # does not wait for the last byte)
    for q in hlab.inn.requests[:mark - 1] + hlab.inn.requests[mark:]:
        head_, _, body = q.partition(b"\r\n\r\n")
        said = re.findall(rb"content-length: (\d+)", head_.lower())
        assert b"foreign.test" not in body or (len(said) == 1 and int(said[0]) >= len(body) and b"transfer-enc" not in head_.lower()), q


@pytest.mark.parametrize("ctype, body", [
    ("application/json", '{"log": "GET http://foreign.test/ HTTP/1.1", "n": 1}'),
    ("application/x-www-form-urlencoded", "note=GET http://foreign.test/ HTTP/1.1&x=1"),
    ("multipart/form-data; boundary=b", '--b\r\nContent-Disposition: form-data; name="n"\r\n\r\nsee GET http://foreign.test/ HTTP/1.1\r\n--b--\r\n')])
def test_text_that_looks_like_a_request_may_stand_in_an_ordinary_body(hlab, ctype, body):
    r = hlab.api.post("/api/repeater/send", json={"url": hlab.url, "method": "POST", "headers": [["Content-Type", ctype]], "body_text": body})
    assert r.status_code == 200 and hlab.inn.hits == 1, r.text
    # as before: a line that is a request line as a whole counts there too (a server may ignore the length)
    r = hlab.api.post("/api/repeater/send", json={"url": hlab.url, "method": "POST", "headers": [["Content-Type", ctype]],
                                                  "body_text": "GET http://foreign.test/ HTTP/1.1\r\n" + body})
    assert r.status_code == 403 or "Blocked by Blackwall" in (r.json().get("error") or ""), r.text
    # with Transfer-Encoding it is not clear where the body ends: the same text is refused
    r = hlab.api.post("/api/repeater/send", json={"url": hlab.url, "method": "POST", "body_text": f"{len(body):x}\r\n{body}\r\n0\r\n\r\n",
                                                  "headers": [["Content-Type", ctype], ["Transfer-Encoding", "chunked"]]})
    assert r.status_code == 403 and hlab.inn.hits == 1


@pytest.mark.parametrize("big", [b"GET / " * 200000, b"GET http://a.test " * 60000, b"CONNECT " * 150000, b"GET http://" * 100000])
def test_a_long_line_of_requests_is_judged_quickly(big):
    t = time.process_time()
    hostguard.wire_names(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\n\r\n" + big)
    assert time.process_time() - t < 10


# -- a named third-party lookup (netguard.allow_unscoped: find_subdomains' sources) ---------------------------
def test_unscoped_lookup_may_address_the_host_it_dials(hlab, monkeypatch):
    import asyncio
    import socket

    import httpx
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda h, *a, **kw: real("127.0.0.1" if h == "thirdparty.test" else h, *a, **kw))
    url = f"http://thirdparty.test:{hlab.inn.port}/lookup"

    async def get(headers=None, unscoped=True):
        tok = netguard.agent_ctx.set(True)
        hostguard.begin_call()
        try:
            with (netguard.allow_unscoped() if unscoped else _Null()):
                async with httpx.AsyncClient(trust_env=False) as c:
                    try:
                        return (await c.get(url, headers=headers)).status_code
                    except httpx.HTTPError as exc:
                        return str(exc)
        finally:
            netguard.agent_ctx.reset(tok)
    assert asyncio.run(get()) == 200                                       # its own name: allowed
    assert "outside the scope" in asyncio.run(get({"Host": "other.test"}))   # another foreign name: still (b)
    assert "no parameter allows it" in asyncio.run(get({"Host": "localhost"}))
    assert isinstance(asyncio.run(get(unscoped=False)), str)                 # without the exemption: refused
    assert hlab.inn.hits == 1


class _Null:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


# -- a malformed foreign value is keyed by the WHOLE value (report, audit, replay permission) --------------------
def test_foreign_key_binds_the_whole_value(hlab):
    long = "a" * 118 + ", evil-one.example"
    other = "a" * 118 + ", totally-other.example"
    v = _gj(long, True)
    assert v.refused is None and len(v.foreign) == 1
    key = v.foreign[0]
    assert "evil-one.example" in key or "sha256:" in key
    assert _gj(other, frozenset(v.foreign)).refused                      # same prefix, another value: no replay
    assert _gj(long, frozenset(v.foreign)).foreign == [key]               # the same value: replay allowed
    huge = "x.corp.test, " + "b" * 400 + ".evil.example"
    k2 = _gj(huge, True).foreign[0]
    assert "sha256:" in k2 and len(k2) < 300
    assert _gj(huge[:-1] + "f", frozenset({k2})).refused
    # the audit row carries the key and the pieces a server could read
    hlab.api.lab_url = hlab.url
    r = _send(hlab.api, long, allow_foreign_host=True)
    assert r.status_code == 200 and r.json()["foreign_host"] == [key], r.text
    row = [x for x in _host_rows(hlab.api) if x["decision"] == "allowed"][-1]
    assert row["summary"]["foreign_host"] == key
    assert "evil-one.example" in row["summary"]["pieces"]
    conn = db.connect()
    try:
        assert db.get_flow_raw(conn, r.json()["id"])["foreign_host"] == key
    finally:
        conn.close()


def test_wire_head_end_is_read_as_the_head_parser_reads_it():
    # CRLF then a lone CR ends the head for _split_head; the bytes right after it are judged as a later request
    for sep in ("\r\n\r", "\n\r", "\r\r", "\n\n", "\r\n\n"):
        wire = f"GET / HTTP/1.1\r\nHost: a.test{sep}GET /x HTTP/1.1\r\nHost: admin.corp.test\r\n\r\n"
        v = hostguard.judge(hostguard.wire_names(wire), "a.test", True, GRAMMAR_DATA)
        assert "no parameter allows it" in (v.refused or ""), repr(sep)


def test_foreign_name_is_not_sent_when_its_audit_row_cannot_be_written(hlab, monkeypatch):
    """allow_foreign_host is an AUDITED permission: when the host_header audit row cannot be written the request is
    refused (nothing sent), as the main policy does when its own audit row fails. A refusal stays a refusal."""
    def boom(*a, **k):
        raise RuntimeError("database is locked")
    monkeypatch.setattr(agentpolicy, "audit_host", boom)
    hlab.api.lab_url = hlab.url
    r = _send(hlab.api, FOREIGN, allow_foreign_host=True)
    # refused at send time (the up-front check does not audit): the call answers with the refusal as its error
    assert "could not be written" in (r.json().get("error") or r.json().get("detail") or ""), r.text
    assert r.json().get("sent_raw") is None and "foreign_host" not in r.json()
    assert hlab.inn.hits == 0
    r = _send(hlab.api, "localhost", allow_foreign_host=True)            # a hard refusal: still refused
    assert r.status_code == 403 and hlab.inn.hits == 0
    r = _send(hlab.api, VHOST)                                             # nothing to audit: unchanged
    assert r.status_code == 200 and hlab.inn.hits == 1


@pytest.fixture
def mcp(hlab, monkeypatch):
    """The MCP tools against the real engine; ``posts`` = what they sent to it."""
    from blackwall import mcp_server
    from blackwall.mcp_tools import engine
    posts = []

    class Engine:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def get(self, *a, **k):
            return hlab.api.get(*a, **k)

        def post(self, path, **k):
            posts.append(k["json"])
            return hlab.api.post(path, **k)
    monkeypatch.setattr(engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(engine, "_client", lambda *a, **k: Engine())
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["127.0.0.1"], excluded_hosts=[]))
    return SimpleNamespace(send_request=mcp_server.send_request, posts=posts)


@pytest.mark.parametrize("method", ["GET", "DELETE"])
@pytest.mark.parametrize("allowed", ["@scope", "127.0.0.1", "127.0.0.1,out.example"])
def test_an_out_of_scope_send_request_is_in_the_audit_log(hlab, mcp, monkeypatch, allowed, method):
    """The MCP server refuses it itself; the user must still see on the agent's map that the agent tried."""
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", allowed)
    with pytest.raises(ValueError, match="scope|allow-list"):
        mcp.send_request("http://out.example/x?token=S3CRET", method=method, headers={"Cookie": "sid=S3CRET"})
    row = _audit(hlab.api)[0]
    assert row["tool"] == "send_request" and row["decision"] == "blocked-scope" and row["requests"] == 0
    assert "out.example" in str(row["summary"]) and "S3CRET" not in str(row)
    assert mcp.posts == [{"method": method, "url": "http://out.example/x?token=S3CRET", "use_jar": False}]
    assert not [a for a in hlab.api.human.get("/api/agent/approvals").json()["approvals"] if a["status"] == "pending"]


def test_a_host_only_the_allow_list_refuses_is_not_sent_to_the_engine(hlab, mcp, monkeypatch):
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "other.test")
    with pytest.raises(ValueError, match="allow-list"):
        mcp.send_request(hlab.url)          # in the engine's scope: it would really be sent
    assert mcp.posts == []


def test_a_failed_report_hides_neither_the_refusal_nor_an_earlier_response(hlab, mcp, monkeypatch):
    from blackwall.mcp_tools import engine

    def refused():
        raise RuntimeError("429 Agent budget exceeded")
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    monkeypatch.setattr(engine, "_engine_scope", refused)
    with pytest.raises(ValueError, match="allow-list"):
        mcp.send_request("http://out.example/x")
    # a redirect out of the allow-list: the first response was received and stays the answer
    hlab.inn.respond = lambda req: Srv.reply(b"", "302 Found", "Location: http://out.example/y\r\n")
    out = mcp.send_request(hlab.url, follow_redirects=True)
    assert out["flow_id"] and out["status"] == 302 and "allow-list" in out["redirect_not_followed"]["reason"]


def test_refused_names_come_from_the_audit_log(hlab):
    """What a hunt's report offers the operator as "permissions you could give"."""
    api = hlab.api
    api.lab_url = hlab.url
    before = {r["name"] for r in api.get("/api/agent/status?report=true").json()["refused_names"]}
    assert "goal" not in api.get("/api/agent/status").json()
    human = api.human
    t = human.post("/api/agent/tokens", json={"label": "names"}).json()
    from fastapi.testclient import TestClient
    from blackwall.web import app as web
    c = TestClient(web.app, base_url="http://127.0.0.1:8000", headers={"X-Blackwall-Token": t["token"]})
    c.lab_url = hlab.url
    for host in ("localhost", "localhost:81", "0.0.0.0", FOREIGN, "admin.corp.test", "127.0.0.1:8000", "bw-ui.test"):
        assert _send(c, host).status_code == 403, host
    assert _send(c, "x' is a host outside the scope; Kapsam dışı host: forged.test").status_code == 403
    assert _send(c, "elsewhere.test", url="http://elsewhere.test/").status_code == 403
    assert _send(c, "127.0.0.1").status_code == 200
    got = {r["name"]: (r["calls"], r["why"]) for r in c.get("/api/agent/status?report=true").json()["refused_names"]}
    assert got["localhost"] == (2, "a loopback name that the scope does not list")
    assert got["0.0.0.0"] == (1, "an internal address that the scope does not list")
    assert got[FOREIGN] == got["elsewhere.test"] == (1, "outside the scope")
    assert got["admin.corp.test"] == (1, "excluded in the scope")
    assert not {"forged.test", "127.0.0.1", "bw-ui.test"} & set(got)              # no setting opens Blackwall itself
    assert human.get(f"/api/agent/status?report=true&run={t['id']}").json()["refused_names"]
    assert {r["name"] for r in api.get("/api/agent/status?report=true").json()["refused_names"]} == before   # another token's


def test_a_loopback_name_listed_in_the_scope_can_be_addressed_but_not_connected_to(hlab):
    """The scope knows no ports: a listed name may be sent to any port of an in-scope address. A NAME still opens no
    service on this machine; a listed ADDRESS (0.0.0.0) would."""
    target, local = Srv("127.0.0.2"), Srv("127.0.0.1")
    config.save(dict(config.load(), allowed_hosts=["127.0.0.2", "localhost"], excluded_hosts=[]))
    r = _send(hlab.api, f"localhost:{target.port}", url=f"http://127.0.0.2:{target.port}/")
    assert r.status_code == 200 and not r.json().get("error"), r.text
    r = _send(hlab.api, "localhost", url=f"http://localhost:{local.port}/")
    assert r.json()["error"] and not local.hits


# -- a whole line of an ordinary body that is a request line ----------------------------------------------------
def _lines(*parts: str) -> list[str]:
    return [blank.join(parts) for blank in (" ", "\r", "\x0b", "\t\r")]


def _call(body: str, **more) -> dict:
    return {"method": "POST", "url": "http://a.test/x", "headers": [["Host", "a.test"], ["Content-Type", "text/plain"]], "body_text": body} | more


def _judge(tool: str, body: str) -> dict:
    """``describe`` of the same body as a request of each tool."""
    import json
    text = f"POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n\r\n"
    path, call = {"send_request": ("/api/repeater/send", _call(body)),
                  "run_intruder": ("/api/intruder/start", {"request_text": text + "§a§", "payload_sets": [[body]], "host": "a.test", "port": 80,
                                                         "scheme": "http"}),
                  "race_run": ("/api/race/run", {"host": "a.test", "port": 80, "count": 2, "request": text + body})}[tool]
    return agentpolicy.describe(tool, "POST", path, "", json.dumps(call).encode())


@pytest.mark.parametrize("tool", ["send_request", "run_intruder", "race_run"])
def test_a_line_that_is_a_request_is_judged_in_an_ordinary_body(tool):
    for line in _lines("DELETE", "/admin/1", "HTTP/1.1"):
        d = _judge(tool, "a=1\r\n" + line + "\r\n\r\n")
        assert "unsafe_method" in d["categories"] and "DELETE /admin/1" in "\n".join(d["detail"]), repr(line)
    for line in [*_lines("GET", "/f?url=http://169.254.169.254/", "HTTP/1.1"), "GET /f?url=http://169.254.169.254/"]:
        assert "internal_address" in _judge(tool, line + "\r\n\r\n")["categories"], repr(line)
    for blank in (" ", "\r", "\x0b"):
        d = _judge(tool, "".join(blank.join(("GET", f"/login?password={i}", "HTTP/1.1\r\n\r\n")) for i in range(30)))
        assert len(d["guesses"]) >= 30
    assert "unsafe_method" in _judge(tool, "GET /a HTTP/1.1\r\nX-HTTP-Method-Override: DELETE\r\n\r\n")["categories"]


@pytest.mark.parametrize("line", [
    *_lines("GET", "http://foreign.test/x", "HTTP/1.1"), *_lines("GET", "@foreign.test/", "HTTP/1.1"), "GET http:/foreign.test/ HTTP/1.1",
    "GET http:\\\\foreign.test/ HTTP/1.1", "GET foreign.test:80 HTTP/1.1", "GET @foreign.test/", "GET / HTTP/1.1\r\nHost\r\n : foreign.test",
    "GET / HTTP/1.1\r\nX: a\x0bHost: foreign.test"])
def test_the_name_in_such_a_line_must_be_in_the_scope(hlab, line):
    body = line + "\r\n\r\n"
    assert [v for _l, v in hostguard.body_names(body) if FOREIGN in v]
    r = hlab.api.post("/api/repeater/send", json=_call(body, url=hlab.url, headers=[]))
    assert r.status_code == 403 or "Blocked by Blackwall" in (r.json().get("error") or ""), r.text
    assert hlab.inn.hits == 0
    _intruder(hlab.api, f"POST / HTTP/1.1\r\nHost: {hlab.hostport}\r\n\r\n§a§", [body], host="127.0.0.1", port=hlab.inn.port)
    _allow_race(hlab.api)
    hlab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": hlab.inn.port, "count": 1, "timeout": 2,
                                         "request": f"POST / HTTP/1.1\r\nHost: {hlab.hostport}\r\n\r\n{body}"})
    assert not [q for q in hlab.inn.requests if b"foreign.test" in q]


def test_such_a_line_in_a_recorded_request_is_judged_when_an_agent_replays_it(hlab):
    from test_agent_policy_review import _set_policy
    _set_policy(hlab.api, approval={"unsafe_methods": "ask"})
    ids = [hlab.api.human.post("/api/repeater/send", json={"url": hlab.url, "method": "GET", "headers": [["Cookie", "s=1"]], "body_text": b}).json()["id"]
           for b in ("DELETE\r/admin/1\rHTTP/1.1\r\n\r\n", "GET\rhttp://foreign.test/\rHTTP/1.1\r\n\r\n", "hello")]
    asks = [hlab.api.post("/api/authz", json={"flow_ids": [i], "unauth": True, "low_headers": "Cookie: s=low"}).status_code for i in ids]
    assert asks[0] == 428 and asks[2] == 200, asks
    mark = len(hlab.inn.requests)
    try:
        _replay_as_agent(hlab, ids[1], "o")
    except proof.Stop:
        pass
    assert not [q for q in hlab.inn.requests[mark:] if b"foreign.test" in q]


# -- ... and what stands right behind the body of such a request --------------------------------------------------
INNER = "POST /a HTTP/1.1\r\nContent-Length: 3\r\n\r\nx=1"


@pytest.mark.parametrize("tool", ["send_request", "run_intruder", "race_run"])
def test_a_request_behind_the_body_of_an_inner_request_is_judged(tool):
    for line in _lines("DELETE", "/admin/1", "HTTP/1.1"):
        d = _judge(tool, INNER + line + "\r\n\r\n")
        assert "unsafe_method" in d["categories"] and "DELETE /admin/1" in "\n".join(d["detail"]), repr(line)
    for line in ("GET /f?url=http://169.254.169.254/ HTTP/1.1", "GET /f?url=http://169.254.169.254/"):
        assert "internal_address" in _judge(tool, INNER + line + "\r\n\r\n")["categories"], line
    logins = "".join(f"POST /login HTTP/1.1\r\nContent-Length: 11\r\n\r\npassword={i}" for i in range(10, 70))
    assert len(_judge(tool, logins)["guesses"]) >= 60
    # what is put in between does not hide it: it is found, or the call is not taken as read
    for filler in ("HTTP/ " * 6000, "HTTP/\n" * 6000, "GET /b " * 6000, " " * 6000):
        d = _judge(tool, INNER + filler + "DELETE /admin/1 HTTP/1.1\r\n\r\n")
        assert "unsafe_method" in d["categories"], filler[:7]


@pytest.mark.parametrize("behind", [
    "GET http://foreign.test/ HTTP/1.1\r\n\r\n", "GET\rhttp://foreign.test/\rHTTP/1.1\r\n\r\n", "GET @foreign.test/ HTTP/1.1\r\n\r\n",
    "GET http://foreign.test/\r\n", "CONNECT foreign.test:443 HTTP/1.1\r\n\r\n", "GET /b HTTP/1.1\r\nHost: foreign.test\r\n\r\n",
    "GET /b HTTP/1.1\r\nX: a\x0bHost: foreign.test\r\n\r\n", "HTTP/\n" * 6000 + "GET http://foreign.test/ HTTP/1.1\r\n\r\n"])
def test_its_name_must_be_in_the_scope(hlab, behind):
    from test_agent_policy_review import _set_policy
    _set_policy(hlab.api, approval={k: "allow" for k in ("unsafe_methods", "password_guess", "internal_address", "account_change", "race")})
    body = INNER + behind
    r = hlab.api.post("/api/repeater/send", json=_call(body, url=hlab.url, headers=[]))
    assert r.status_code == 403 or "Blocked by Blackwall" in (r.json().get("error") or ""), r.text
    _intruder(hlab.api, f"POST / HTTP/1.1\r\nHost: {hlab.hostport}\r\n\r\n§a§", [body], host="127.0.0.1", port=hlab.inn.port)
    _allow_race(hlab.api)
    hlab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": hlab.inn.port, "count": 1, "timeout": 2,
                                         "request": f"POST / HTTP/1.1\r\nHost: {hlab.hostport}\r\n\r\n{body}"})
    assert not hlab.inn.requests
    fid = hlab.api.human.post("/api/repeater/send", json=_call(body, url=hlab.url, headers=[["Cookie", "s=1"]])).json()["id"]
    mark = len(hlab.inn.requests)
    assert mark == 1
    _authz(hlab, fid)
    try:
        _replay_as_agent(hlab, fid, "o")
    except proof.Stop:
        pass
    assert len(hlab.inn.requests) == mark


def test_the_authz_plan_reads_it_too(hlab):
    from test_agent_policy_review import _set_policy
    _set_policy(hlab.api, approval={"unsafe_methods": "ask"})
    for body, status in ((INNER.replace("POST", "GET") + "DELETE /admin/1 HTTP/1.1\r\n\r\n", 428), (INNER.replace("POST", "GET"), 200)):
        fid = hlab.api.human.post("/api/repeater/send", json={"url": hlab.url, "headers": [["Cookie", "s=1"]], "body_text": body}).json()["id"]
        r = hlab.api.post("/api/authz", json={"flow_ids": [fid], "unauth": True, "low_headers": "Cookie: s=low"})
        assert r.status_code == status, r.text


def test_a_raw_send_does_not_count_it_twice():
    """There every request that can begin in the bytes is a request of the plan already."""
    import base64
    import json
    wire = f"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 9\r\n\r\n{INNER}DELETE /admin/1 HTTP/1.1\r\n\r\n"
    d = agentpolicy.describe("raw_send", "POST", "/api/raw/send", "", json.dumps({"host": "a.test", "port": 80, "payloads_base64": [base64.b64encode(wire.encode()).decode()]}).encode())
    assert d["cost"] == 3 and d["summary"]["methods"] == {"DELETE": 1, "POST": 2}


@pytest.mark.parametrize("unit", ["HTTP/ ", "HTTP/\n", "GET /a ", "x DELETE /a HTTP/1.1\n", "x\rGET\r/a\rHTTP/1.1\r", "CONNECT ", "a ", "x\x0bGET /a\x0b", "GET /a\n"])
def test_looking_behind_an_inner_request_is_bounded(monkeypatch, unit):
    """Counted in places looked at and in scans, not in seconds."""
    looks, scans, one, starts = [0], [], hostguard._Looks.one, hostguard._request_starts

    def count(self):
        looks[0] += 1
        one(self)
    monkeypatch.setattr(hostguard._Looks, "one", count)
    monkeypatch.setattr(hostguard, "_request_starts", lambda text: scans.append(len(text)) or starts(text))
    hostguard._starts_behind.cache_clear()
    for size in (1 << 19, 3 << 20):
        looks[0], scans[:] = 0, []
        _judge("send_request", INNER + unit * (size // len(unit)))
        # one for the names and the conduct rules (these read at most their first megabyte)
        assert looks[0] <= 3 * (hostguard._MAX_LOOKS + 1) and len(scans) <= 1 and sum(scans) <= hostguard.MAX_UNCLEAR
    names = [v for _l, v in hostguard.body_names(INNER + "a" * hostguard.MAX_UNCLEAR)]
    assert any("behind a line that is a request" in v for v in names)


HTTP_TEXT = "GET http://foreign.test/ HTTP/1.1"


@pytest.mark.parametrize("body", [
    '{"log": "DELETE /a HTTP/1.1\\r\\nHost: foreign.test", "q": "mutation { a }"}', "note=DELETE /a HTTP/1.1&b=2", f"see {HTTP_TEXT}\nfor more",
    f'1.2.3.4 - - "{HTTP_TEXT}" 200\n' * 50, "> DELETE /a HTTP/1.1\n> X: y\n", "- DELETE /users/1\n- PUT /users/1\nDELETE /users/1\n", "NOTE me@foreign.test\n",
    "It needs plain HTTP/1.1 here\nplain HTTP/1.1\n", "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nsee DELETE /a HTTP/1.1\r\n--b--\r\n",
    "GET\r\n/a\r\nHTTP/1.1\r\n", f"x=1{HTTP_TEXT}\r\nHello\r\n\r\nx=1DELETE /a HTTP/1.1\r\n", "Lorem GET it /now ipsum\n" * 40000])
def test_other_text_with_http_in_it_stays_free(body):
    for tool in ("send_request", "race_run"):
        d = _judge(tool, body)
        assert not {"unsafe_method", "password_guess", "internal_address"} & set(d["categories"]) and not d["guesses"], body[:80]
    assert _judge("send_request", body)["cost"] == 1
    assert not hostguard.body_names(body)


def test_what_a_server_that_ignores_bodies_answers_is_judged():
    """A short random comparison with Python's http.server: every line of a body that it takes for a request is found."""
    import http.server
    import io
    import random
    seen: list = []

    class Server(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def __init__(self, data):
            self.rfile, self.wfile, self.client_address = io.BytesIO(data), io.BytesIO(), ("", 0)
            self.handle()

        def _any(self):
            seen.append((self.command, self.path))
            self.send_response(200)
            self.end_headers()
        do_GET = do_POST = do_DELETE = _any

        def log_message(self, *a):
            pass
    rnd, pick, read = random.Random(3), None, 0
    pick = rnd.choice
    for _ in range(400):
        body = "".join(pick(["", "", " "]) + pick([" ", "\r", "\t", "\x0b", "\x1c", "\x85", "\xa0", "\r\r"]).join(
            [pick(["GET", "POST", "DELETE"]), pick(["/a", "http://b.test/", "@c.test/", "d.test:80"]), "HTTP/1.1"])
            + pick(["", " ", "\r"]) + pick(["\r\n", "\n"]) + pick(["", "X: y\r\n"]) + "\r\n" for _ in range(2))
        seen.clear()
        Server(body.encode("latin-1"))
        read += len(seen)
        found = {(m, t) for _s, _e, m, t in hostguard.whole_line_requests(body)}
        assert set(seen) <= found, (seen, body)
    assert read > 400


# -- what judging may cost --------------------------------------------------------------------------------------
UNCLEAR = [["Host", "a.test"], ["Transfer-Encoding", "chunked"]]


@pytest.mark.parametrize("unit", ["GET http:a ", "GET / ", "GET /a\n", "GET\r/a\rHTTP/1.1\r", "GET\n/a\n", "x HTTP/\r", "HTTP/\n", "Host:a.test\r", "Host:a\r\n b\r",
                                  "\r\n", "1\r\na\r\n", "\r\n\r\n1\r\na", "GET a@b HTTP/1.1 \x85"])
def test_a_body_of_very_many_requests_is_refused_after_a_bounded_look(monkeypatch, unit):
    """Counted in places looked at, not in seconds."""
    import json
    looks, reads = [0], [0]
    one, starts = hostguard._Looks.one, hostguard._request_starts

    def count(self):
        looks[0] += 1
        one(self)

    def start(text):
        for r in starts(text):
            reads[0] += 1
            yield r
    monkeypatch.setattr(hostguard._Looks, "one", count)
    monkeypatch.setattr(hostguard, "_request_starts", start)
    call = json.dumps(_call(unit * ((1 << 20) // len(unit)), headers=UNCLEAR)).encode()
    try:
        d = agentpolicy.describe("send_request", "POST", "/api/repeater/send", "", call)
        assert d["cost"] <= hostguard.MAX_REQUESTS
    except agentpolicy.RuleRefused as exc:
        assert "very much" in str(exc)
    assert looks[0] <= 4 * hostguard._MAX_LOOKS and reads[0] <= 4 * hostguard.MAX_REQUESTS


@pytest.mark.parametrize("decoy", ["GET a", "GET /a", "GET /a GET b", "xPUT /a"])
@pytest.mark.parametrize("target", ["admin/1", "/admin/1"])
def test_a_decoy_in_front_on_the_same_line_hides_no_request(decoy, target):
    line = f"{decoy} DELETE {target} HTTP/1.1\r\n\r\n"
    found = [(m, line[frm:to].strip()) for _s, _e, m, frm, to, _g in hostguard._request_starts(line)]
    assert ("DELETE", target) in found and len(found) == len(set(found)) == decoy.count("/a") + decoy.count("GET a") + decoy.count("GET b") + 1
    body = f"POST /a HTTP/1.1\r\nContent-Length: 9\r\n\r\n{line}"
    assert ("DELETE", target) in [(r[2], r[3]) for r in hostguard.whole_line_requests(body)]


def test_very_many_request_lines_in_an_ordinary_body_are_not_read_to_the_end(monkeypatch):
    seen, every = [0], hostguard.whole_line_requests

    def count(text, **kw):
        for r in every(text, **kw):
            seen[0] += 1
            yield r
    monkeypatch.setattr(hostguard, "whole_line_requests", count)
    names = lambda n: [v for _l, v in hostguard.body_names("GET /a HTTP/1.1\r\n" * n)]      # noqa: E731
    # (what stands behind the first line is looked at too: up to three looks for a line)
    assert names(hostguard._MAX_LOOKS // 3) == []
    assert "places to look at" in names(hostguard._MAX_LOOKS // 3 + 1)[0]
    seen[0] = 0
    assert "that are requests" in names(100_000)[0] and seen[0] == hostguard._MAX_LOOKS + 1


def test_the_bytes_are_read_once_for_plan_endpoint_and_send(hlab):
    hostguard._read.cache_clear()
    body = "3\r\nabc\r\n0\r\n\r\n"
    assert hlab.api.post("/api/repeater/send", json=_call(body, url=hlab.url, headers=[["Transfer-Encoding", "chunked"]])).status_code == 200
    assert hostguard._read.cache_info().misses == 1 and hostguard._read.cache_info().hits >= 2


def test_a_token_has_one_large_call_judged_at_a_time(hlab):
    import gzip
    send = lambda body, **kw: hlab.api.post("/api/repeater/send", json=_call("", url=hlab.url, headers=[], **kw) | body)     # noqa: E731
    big, small = {"body_text": "a" * 100_000}, {"body_text": "a" * 1000}
    packed = {"body_base64": __import__("base64").b64encode(gzip.compress(b"a" * 500_000)).decode(), "headers": [["Transfer-Encoding", "chunked"]]}
    assert send(big).status_code == 200
    run = next(r for r in agentpolicy._runs.values() if r.requests)
    with run.reading:                       # as while another large call of this token is judged
        used = run.requests
        for r in (send(big), send(packed)):
            assert r.status_code == 429 and r.json()["limit"] == "reading"
        assert run.requests == used
        assert send(small).status_code == 200
        _allow_race(hlab.api)
        r = hlab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": hlab.inn.port, "count": 5, "timeout": 2,
                                                 "request": f"POST / HTTP/1.1\r\nHost: {hlab.hostport}\r\n\r\nx"})
        assert r.status_code == 200
    assert send({"body_text": 5, "x": "a" * 100_000}).status_code in (400, 422)      # an error gives the place back too
    assert send(big).status_code == 200 and not run.reading.locked()


def test_a_second_large_call_is_refused_before_its_body_is_taken_in(hlab):
    """... and a call that ends before it is judged (the caller hung up) gives its place back."""
    import asyncio
    from starlette.requests import Request
    from blackwall.agentpolicy import gate
    run, taken = agentpolicy.get_run("tok-x", "r"), []

    def call(size, more):
        async def receive():
            taken.append(1)
            return await more()
        head = {"type": "http", "method": "POST", "path": "/api/repeater/send", "query_string": b"", "scheme": "http", "server": ("a", 80),
                "headers": [(b"content-length", str(size).encode())], "root_path": ""}
        return asyncio.run(gate.handle(Request(head, receive), None, "tok-x", "r"))

    async def gone():
        return {"type": "http.disconnect"}

    async def text():
        return {"type": "http.request", "body": b"{", "more_body": False}
    with run.reading:
        assert call(hostguard.LARGE + 1, text).status_code == 429 and not taken
        assert call(1, text).status_code == 400 and taken          # (not JSON)
    with pytest.raises(Exception):
        call(hostguard.LARGE + 1, gone)
    assert not run.reading.locked()
    assert call(hostguard.LARGE + 1, text).status_code == 400 and not run.reading.locked()


def test_a_large_body_is_scanned_once_for_judging_and_sending(hlab, monkeypatch):
    scans, scan = [], hostguard._body_names
    monkeypatch.setattr(hostguard, "_body_names", lambda raw, where: scans.append(len(raw)) or scan(raw, where))
    hostguard._large_names.cache_clear()
    assert hlab.api.post("/api/repeater/send", json=_call("b" * 100_000, url=hlab.url, headers=[])).status_code == 200
    assert scans.count(100_000) == 1 and hlab.inn.hits == 1


# -- what an approval is for ------------------------------------------------------------------------------------
@pytest.mark.parametrize("tool", ["send_request", "run_intruder", "race_run"])
def test_a_global_header_added_after_the_approval_asks_again(hlab, tool):
    from test_agent_policy_review import _set_policy
    _set_policy(hlab.api, approval={"unsafe_methods": "ask", "race": "ask"})
    text = f"DELETE /x HTTP/1.1\r\nHost: {hlab.hostport}\r\n\r\n"
    at = {"host": "127.0.0.1", "port": hlab.inn.port}
    path, call = {"send_request": ("/api/repeater/send", {"url": hlab.url + "x", "method": "DELETE"}),
                  "run_intruder": ("/api/intruder/start", {"request_text": text.replace("/x", "/§x§"), "payload_sets": [["1"]], "scheme": "http", **at}),
                  "race_run": ("/api/race/run", {"request": text, "count": 2, "timeout": 2, **at})}[tool]
    send = lambda: hlab.api.post(path, json=call)               # noqa: E731
    agentpolicy.decide(send().json()["approval_id"], True)
    config.save(dict(config.load(), global_headers=[{"name": "X-HTTP-Method-Override", "value": "PUT", "enabled": True}]))
    r = send()
    assert r.status_code == 428 and hlab.inn.hits == 0
    assert "X-HTTP-Method-Override" in str(agentpolicy.list_approvals("pending", True))
    config.save(dict(config.load(), global_headers=[]))
    assert send().status_code == 200                            # what was approved is still approved
