"""Regression tests for the independent security review of feat/agent-control (B3, H1, known item 1,
M2, M3, M4, L1, L2, L4, L5, L6): each test reproduces the reviewer's exploit and asserts it is stopped.

Servers are 127.0.0.1 listeners that count what reaches them; "the engine" or "a proxy port" is
simulated by pointing the own-port configuration at such a listener (or, for B3, by running the real
engine in a thread), so a leak shows up as ``hits > 0``.
"""
from __future__ import annotations

import time

import pytest

from blackwall import agentpolicy, config, db, launch, netguard, security
from conftest import _free_port
from test_agent_containment import Srv, _allow_race, _send, _set_scope, lab, resolver  # noqa: F401

HUMAN = "test-token"


def _human(agent_api):
    return agent_api.human


def _set_policy(agent_api, **p):
    r = agent_api.human.post("/api/agent/policy", json=p)
    assert r.status_code == 200, r.text


def _wait_job(client, path, tries=100):
    for _ in range(tries):
        j = client.get(path).json()
        if j.get("state") not in ("running", None):
            return j
        time.sleep(0.1)
    return j


@pytest.fixture
def flow_cleanup():
    db.init_db()
    conn = db.connect()
    mark = conn.execute("SELECT COALESCE(MAX(id), 0) FROM flows").fetchone()[0]
    conn.close()
    yield mark
    conn = db.connect()
    conn.execute("DELETE FROM flows WHERE id > ?", (mark,))
    conn.close()


# ===== B3 ===========================================================================================
@pytest.fixture
def own_ports(monkeypatch):
    """Make a counting listener look like the engine / the two proxy listeners."""
    def point(web=None, proxy=None, agent=None):
        for var, srv in (("WEB_PORT", web), ("PROXY_PORT", proxy), ("AGENT_PROXY_PORT", agent)):
            if srv is not None:
                monkeypatch.setenv(var, str(srv.port))
    return point


def test_b3_engine_port_is_never_a_target_even_with_loopback_in_scope(lab, own_ports):
    eng = Srv("127.0.0.1")                       # stands in for the engine
    own_ports(web=eng)
    r = _send(lab.api, method="GET", url=f"http://127.0.0.1:{eng.port}/")
    assert eng.hits == 0, "the agent reached the engine's own port"
    assert r.status_code != 200 or r.json().get("error")
    # Race (raw sockets) is guarded the same way
    _allow_race(lab.api)
    r = lab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": eng.port, "request": "GET / HTTP/1.1\nHost: x\n",
                                            "count": 2, "sync_mode": "last-byte"})
    assert eng.hits == 0
    # the other port of the same address keeps working (a local lab)
    assert _send(lab.api, method="GET", url=f"http://127.0.0.1:{lab.inn.port}/").json()["status_code"] == 200
    eng.close()


@pytest.mark.parametrize("which", ["proxy", "agent"])
def test_b3_proxy_listener_ports_are_never_a_target(lab, own_ports, which):
    srv = Srv("127.0.0.1")
    own_ports(**{which: srv})
    _send(lab.api, method="GET", url=f"http://127.0.0.1:{srv.port}/")
    assert srv.hits == 0
    srv.close()


def test_b3_real_engine_does_not_hand_its_token_to_an_agent_fetch(lab, monkeypatch):
    """The reviewer's exploit: 127.0.0.1 in scope, send_request GET http://127.0.0.1:<engine>/ -> bw_token."""
    port = _free_port()
    monkeypatch.setenv("WEB_PORT", str(port))
    web = launch.WebServer("127.0.0.1", port)
    web.start()
    try:
        assert launch.wait_port("127.0.0.1", port)
        lab.api.headers["X-Blackwall-Token"] = security.agent_token()      # the engine's startup re-issued it
        r = _send(lab.api, method="GET", url=f"http://127.0.0.1:{port}/")
        blob = r.text
        assert r.status_code == 200, blob                        # the call itself worked ...
        assert HUMAN not in blob and security.token() not in blob and "bw_token" not in blob
        r = _send(lab.api, method="POST", url=f"http://127.0.0.1:{port}/api/scope",
                  headers=[["X-Blackwall-Token", security.token()]], body_text="{}")
        assert r.status_code != 200 or r.json().get("error")
    finally:
        web.stop()
        getattr(netguard, "_own_registered", set()).discard(("127.0.0.1", port))


def test_b3_get_root_never_sets_the_cookie(agent_api):
    from fastapi.testclient import TestClient
    from blackwall.web.app import app
    with TestClient(app, base_url="http://127.0.0.1:8000") as c:
        r = c.get("/")
        assert r.status_code == 401 and "set-cookie" not in r.headers and security.TOKEN_COOKIE not in c.cookies
        assert HUMAN not in r.text


def test_b3_launch_secret_is_exchanged_once(agent_api):
    from fastapi.testclient import TestClient
    from blackwall.web.app import app
    path = "/login?launch=" + security.new_launch_secret()
    with TestClient(app, base_url="http://127.0.0.1:8000") as c:
        assert c.get("/login?launch=wrong", follow_redirects=False).status_code == 401
        r = c.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/" and security.TOKEN_COOKIE in r.cookies
        assert c.get("/").status_code == 200                                     # the UI, with the cookie
        assert c.get("/api/scope").status_code == 200
        with TestClient(app, base_url="http://127.0.0.1:8000") as other:          # the same secret again
            assert other.get(path, follow_redirects=False).status_code == 401
            assert security.TOKEN_COOKIE not in other.cookies


def test_b3_agent_cannot_redeem_a_launch_secret_or_mint_one(agent_api):
    sec = security.new_launch_secret()
    r = agent_api.get(f"/login?launch={sec}", follow_redirects=False)
    assert r.status_code == 401 and "set-cookie" not in r.headers
    assert agent_api.post("/api/auth/launch-url").status_code == 403
    # still valid for the human it was meant for
    from fastapi.testclient import TestClient
    from blackwall.web.app import app
    with TestClient(app, base_url="http://127.0.0.1:8000") as c:
        assert c.get(f"/login?launch={sec}", follow_redirects=False).status_code == 303


def test_b3_human_can_get_a_new_login_url(agent_api):
    r = agent_api.human.post("/api/auth/launch-url")
    assert r.status_code == 200
    url = r.json()["url"]
    from fastapi.testclient import TestClient
    from blackwall.web.app import app
    with TestClient(app, base_url="http://127.0.0.1:8000") as c:
        assert c.get(url.split("8000", 1)[1], follow_redirects=False).status_code == 303


def test_b3_launcher_prints_and_loads_the_login_url():
    url = launch.login_url("0.0.0.0", 8123)
    assert url.startswith("http://127.0.0.1:8123/login?launch=")
    assert security.consume_launch_secret(url.split("launch=", 1)[1])


# ===== H1 ===========================================================================================
def test_h1_rotating_the_run_header_does_not_reset_the_budget(lab):
    _set_policy(lab.api, budget={"max_requests": 3})
    sent = [_send(lab.api, method="GET", url=f"http://127.0.0.1:{lab.inn.port}/{i}",
                  headers=[]) for i in range(3)]
    assert [r.status_code for r in sent] == [200, 200, 200]
    for run in ("r2", "r3", "r4"):
        r = lab.api.post("/api/repeater/send", headers={"X-Blackwall-Agent-Run": run},
                         json={"method": "GET", "url": f"http://127.0.0.1:{lab.inn.port}/x"})
        assert r.status_code == 429, (run, r.text)
    assert lab.inn.hits == 3
    s = lab.api.get("/api/agent/status").json()
    assert s["requests"]["used"] == 3 and len(agentpolicy._runs) == 1


def test_h1_denied_is_sticky_across_run_ids(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    body = {"method": "DELETE", "url": f"http://127.0.0.1:{lab.inn.port}/x"}
    r = lab.api.post("/api/repeater/send", json=body)
    assert r.status_code == 428
    assert lab.api.human.post(f"/api/agent/approvals/{r.json()['approval_id']}/deny").status_code == 200
    for run in ("a", "b", "c"):
        r = lab.api.post("/api/repeater/send", json=body, headers={"X-Blackwall-Agent-Run": run})
        assert r.status_code == 403, (run, r.text)
    assert len(agentpolicy.list_approvals()) == 1 and lab.inn.hits == 0


def test_h1_pending_approvals_are_capped_per_token(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    codes = [lab.api.post("/api/repeater/send", json={"method": "DELETE", "url": f"http://127.0.0.1:{lab.inn.port}/{i}"},
                          headers={"X-Blackwall-Agent-Run": f"run{i}"}).status_code for i in range(40)]
    assert codes.count(428) == agentpolicy.MAX_PENDING_PER_TOKEN and codes[-1] == 429
    assert len(agentpolicy.list_approvals("pending")) == agentpolicy.MAX_PENDING_PER_TOKEN


def test_h1_run_table_is_bounded(lab):
    for i in range(agentpolicy.MAX_RUNS + 20):
        agentpolicy.get_run(f"k{i}")
    assert len(agentpolicy._runs) <= agentpolicy.MAX_RUNS


def test_h1_minted_token_has_its_own_budget_and_approvals(lab):
    _set_policy(lab.api, budget={"max_requests": 2}, approval={"unsafe_methods": "ask"})
    human = lab.api.human
    t1 = human.post("/api/agent/tokens", json={"label": "cage-1"}).json()
    t2 = human.post("/api/agent/tokens", json={"label": "cage-2"}).json()
    assert t1["token"] and t1["run_id"] == t1["id"] and t1["label"] == "cage-1" and t1["token"] != t2["token"]
    from fastapi.testclient import TestClient
    from blackwall.web.app import app

    def client(tok):
        c = TestClient(app, base_url="http://127.0.0.1:8000")
        c.headers["X-Blackwall-Token"] = tok
        return c
    c1, c2 = client(t1["token"]), client(t2["token"])
    url = f"http://127.0.0.1:{lab.inn.port}/p"
    for c in (c1, c2):                                               # each has a full budget of 2
        assert [c.post("/api/repeater/send", json={"method": "GET", "url": url}).status_code for _ in range(3)] == [200, 200, 429]
    # a rotating run header on a minted token changes nothing, and its label is the minted one
    assert c1.post("/api/repeater/send", json={"method": "GET", "url": url},
                   headers={"X-Blackwall-Agent-Run": "fresh"}).status_code == 429
    assert c1.get("/api/agent/status").json()["label"] == "cage-1"
    # the main agent token is a third, untouched budget
    assert lab.api.post("/api/repeater/send", json={"method": "GET", "url": url}).status_code == 200
    # approvals are per token too: c1's pending approval is invisible to (and not usable by) c2
    r = c1.post("/api/repeater/send", json={"method": "DELETE", "url": url})
    assert r.status_code == 429 or r.status_code == 428
    # the agent cannot mint, list or revoke tokens
    assert c1.post("/api/agent/tokens", json={}).status_code == 403
    assert lab.api.get("/api/agent/tokens").status_code == 403
    assert lab.api.delete(f"/api/agent/tokens/{t1['id']}").status_code == 403
    listing = human.get("/api/agent/tokens").json()["tokens"]
    assert {t["id"] for t in listing} == {t1["id"], t2["id"]} and t1["token"] not in str(listing)
    # revoke: the token stops working
    assert human.delete(f"/api/agent/tokens/{t1['id']}").json() == {"ok": True}
    assert c1.get("/api/agent/status").status_code == 401
    assert c2.get("/api/agent/status").status_code == 200


def test_h1_minted_tokens_are_capped(agent_api):
    ids = []
    try:
        for _ in range(security.MAX_MINTED):
            ids.append(agent_api.human.post("/api/agent/tokens", json={}).json()["id"])
        assert agent_api.human.post("/api/agent/tokens", json={}).status_code == 409
    finally:
        for i in ids:
            security.revoke_minted(i)


def test_h1_human_token_with_run_header_gets_one_budget_key(lab):
    k = {security.TOKEN_HEADER: HUMAN}
    keys = {agentpolicy.classify({**k, agentpolicy.RUN_HEADER: r}, {})[1] for r in ("a", "b", "c")}
    assert keys == {security.HUMAN_AS_AGENT_KEY}


# ===== known item 1: strict scope for agent calls ======================================================
@pytest.fixture
def public_lab(resolver, monkeypatch):
    """A listener reachable as the NAME ``lab.example`` (the address guard treats loopback as public here, so
    only the SCOPE decides)."""
    srv = Srv("127.0.0.1", lambda req: Srv.reply(b"hello"))
    resolver["lab.example"] = "127.0.0.1"
    real = netguard.blocked_reason
    monkeypatch.setattr(netguard, "blocked_reason", lambda ip, data=None: None if str(ip) == "127.0.0.1" else real(ip, data))
    yield srv
    srv.close()


@pytest.mark.parametrize("scope", ["off", "empty"])
def test_no_scope_means_nothing_for_an_agent(agent_api, public_lab, scope):
    before = dict(config.load())
    config.save(dict(before, scope_enabled=(scope == "empty"), allowed_hosts=[]))
    try:
        r = _send(agent_api, method="GET", url=f"http://lab.example:{public_lab.port}/")
        assert r.status_code == 403, r.text
        assert public_lab.hits == 0
        # ... while the human UI still follows the scope settings (scope off = everything)
        assert agent_api.human.post("/api/repeater/send", json={"method": "GET", "url": f"http://lab.example:{public_lab.port}/"}
                                    ).status_code == 200
        assert public_lab.hits == 1
    finally:
        config.save(before)


def test_no_scope_probe_job_sends_nothing(agent_api, public_lab):
    """A path with no _require_scope of its own (the probe's hook): the connect-time check holds."""
    before = dict(config.load())
    config.save(dict(before, scope_enabled=False, allowed_hosts=[]))
    try:
        r = agent_api.post("/api/recon/probe", json={"hosts": [f"lab.example:{public_lab.port}"], "schemes": ["http"]})
        assert r.status_code == 200
        _wait_job(agent_api, f"/api/recon/probe/{r.json()['job_id']}")
        assert public_lab.hits == 0
    finally:
        config.save(before)


def test_defined_scope_still_works_for_the_agent(agent_api, public_lab):
    _set_scope("lab.example")
    r = _send(agent_api, method="GET", url=f"http://lab.example:{public_lab.port}/")
    assert r.status_code == 200 and r.json()["status_code"] == 200 and public_lab.hits == 1


def test_redirect_out_of_scope_is_refused_for_agent_without_scope(agent_api, public_lab):
    _set_scope("lab.example")
    public_lab.respond = lambda req: Srv.reply(b"", "302 Found", f"Location: http://127.0.0.1:{public_lab.port}/hop\r\n")
    r = agent_api.post("/api/repeater/send", json={"method": "GET", "url": f"http://lab.example:{public_lab.port}/",
                                                   "follow_redirects": True})
    assert r.status_code == 200 and public_lab.hits == 1                   # the hop to the IP is out of scope


# ===== M2 ===========================================================================================
def _unsafe(agent_api, mode="deny"):
    _set_policy(agent_api, approval={"unsafe_methods": mode})


def test_m2_tab_separated_method_is_seen(lab):
    _unsafe(lab.api)
    raw = "DELETE\t/users/7 HTTP/1.1\nHost: 127.0.0.1\n\n"
    r = lab.api.post("/api/repeater/send", json={"raw": raw, "target": f"http://127.0.0.1:{lab.inn.port}"})
    assert r.status_code == 403, r.text
    assert lab.inn.hits == 0


@pytest.mark.parametrize("raw", ["DELETE\x0b/users/7 HTTP/1.1\nHost: x\n\n", "DELETE /users/7 HTTP/1.1\nHost: x\n\n",
                                 "\n\n  DELETE  /users/7 HTTP/1.1\nHost: x\n\n"])
def test_m2_other_whitespace_tricks_in_the_request_line(lab, raw):
    _unsafe(lab.api)
    r = lab.api.post("/api/repeater/send", json={"raw": raw, "target": f"http://127.0.0.1:{lab.inn.port}"})
    assert r.status_code == 403, r.text
    assert lab.inn.hits == 0


def test_m2_intruder_method_as_a_position(lab):
    _unsafe(lab.api)
    r = lab.api.post("/api/intruder/start", json={
        "request_text": "§GET§ /users/7 HTTP/1.1\nHost: 127.0.0.1\n\n", "scheme": "http", "host": "127.0.0.1",
        "port": lab.inn.port, "payload_sets": [["DELETE"]]})
    assert r.status_code == 403, r.text
    assert lab.inn.hits == 0


def test_m2_intruder_position_in_the_path_is_not_a_false_alarm(lab):
    _unsafe(lab.api)
    r = lab.api.post("/api/intruder/start", json={
        "request_text": "GET /users/§7§ HTTP/1.1\nHost: 127.0.0.1\n\n", "scheme": "http", "host": "127.0.0.1",
        "port": lab.inn.port, "payload_sets": [["8"]]})
    assert r.status_code == 200, r.text


def test_m2_race_checks_every_group(lab):
    _unsafe(lab.api)
    _allow_race(lab.api)
    _unsafe(lab.api)
    req = "GET /a HTTP/1.1\nHost: x\n\n---\nDELETE /b HTTP/1.1\nHost: x\n"
    r = lab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": lab.inn.port, "request": req})
    assert r.status_code == 403, r.text
    assert lab.inn.hits == 0


def test_m2_authz_is_classified_by_the_methods_of_the_selected_flows(lab, flow_cleanup):
    conn = db.connect()
    fid = db.insert_flow(conn, source="proxy", method="DELETE", scheme="http", host="127.0.0.1", port=lab.inn.port,
                         path="/users/7", url=f"http://127.0.0.1:{lab.inn.port}/users/7",
                         http_version="HTTP/1.1", req_headers=[("Cookie", "s=1")], req_body=None, status_code=200,
                         reason="OK", resp_headers=[], resp_body=b"x", duration_ms=1.0, error=None)
    conn.close()
    _unsafe(lab.api)
    body = {"flow_ids": [fid], "low_headers": "Cookie: s=2"}
    assert lab.api.post("/api/authz", json=body).status_code == 403          # replays of a DELETE flow
    assert lab.api.post("/api/authz", json={**body, "swap_with_privileged": True,
                                            "replace": [{"from": "7", "to": "8"}]}).status_code == 403
    # selected by host instead of ids: same
    assert lab.api.post("/api/authz", json={"host": "127.0.0.1", "low_headers": "Cookie: s=2"}).status_code == 403


# ===== M3 ===========================================================================================
def test_m3_authz_is_charged_five_per_flow(lab, flow_cleanup):
    conn = db.connect()
    ids = [db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="127.0.0.1", port=lab.inn.port,
                          path=f"/p{i}", url=f"http://127.0.0.1:{lab.inn.port}/p{i}", http_version="HTTP/1.1",
                          req_headers=[("Cookie", "s=1")], req_body=None, status_code=200, reason="OK",
                          resp_headers=[], resp_body=b"x", duration_ms=1.0, error=None) for i in range(3)]
    conn.close()
    d = agentpolicy.describe("run_authz", "POST", "/api/authz", "", b'{"flow_ids": %s, "swap_with_privileged": true}'
                             % str(ids).encode())
    assert d["cost"] == 15


def test_m3_probe_counts_both_schemes_even_when_the_client_names_a_bogus_one():
    d = agentpolicy.describe("probe_hosts", "POST", "/api/recon/probe", "",
                             b'{"hosts": ["a.example", "b.example", "c.example"], "schemes": ["x"]}')
    assert d["cost"] == 6
    d = agentpolicy.describe("probe_hosts", "POST", "/api/recon/probe", "",
                             b'{"hosts": ["a.example"], "schemes": ["https"], "follow_redirects": true}')
    assert d["cost"] >= 2                                                   # redirect hops are requests too


def test_m3_authz_budget_is_actually_charged_per_flow(lab, flow_cleanup):
    conn = db.connect()
    fid = db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="127.0.0.1", port=lab.inn.port,
                         path="/p", url=f"http://127.0.0.1:{lab.inn.port}/p", http_version="HTTP/1.1",
                         req_headers=[("Cookie", "s=1")], req_body=None, status_code=200, reason="OK",
                         resp_headers=[], resp_body=b"x", duration_ms=1.0, error=None)
    conn.close()
    _set_policy(lab.api, budget={"max_requests": 4})
    r = lab.api.post("/api/authz", json={"flow_ids": [fid], "low_headers": "Cookie: s=2", "swap_with_privileged": True,
                                         "replace": [{"from": "p", "to": "q"}]})
    assert r.status_code == 429, r.text                                     # 5 needed, 4 allowed


# ===== M4 ===========================================================================================
def test_m4_approval_shows_what_will_be_sent(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask", "race": "ask"})
    req = "GET /alpha HTTP/1.1\nHost: 127.0.0.1\n\n---\nDELETE /beta/99 HTTP/1.1\nHost: 127.0.0.1\n"
    r = lab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": lab.inn.port, "request": req})
    assert r.status_code == 428
    what = [a for a in agentpolicy.list_approvals("pending")][0]["what"]
    assert "GET /alpha" in what and "DELETE /beta/99" in what
    assert f"127.0.0.1:{lab.inn.port}" in what
    # Repeater: the real connect target, not a free-text host
    r = lab.api.post("/api/repeater/send", json={"raw": "DELETE /gamma HTTP/1.1\nHost: decoy.example\n\n",
                                                 "target": f"http://127.0.0.1:{lab.inn.port}", "allow_foreign_host": True})
    assert r.status_code == 428
    what = [a for a in agentpolicy.list_approvals("pending") if "gamma" in a["what"]][0]["what"]
    assert "DELETE /gamma" in what and f"127.0.0.1:{lab.inn.port}" in what
    # Intruder: request line, payload count, target taken from the engine's own rule
    r = lab.api.post("/api/intruder/start", json={
        "request_text": "DELETE /del/§1§ HTTP/1.1\nHost: decoy.example\n\n", "scheme": "http", "host": "127.0.0.1",
        "port": lab.inn.port, "payload_sets": [["a", "b", "c"]], "allow_foreign_host": True})
    assert r.status_code == 428
    what = [a for a in agentpolicy.list_approvals("pending") if "/del/" in a["what"]][0]["what"]
    assert "payload_count" in what and '"payload_count": 3' in what and f"127.0.0.1:{lab.inn.port}" in what
    assert lab.inn.hits == 0


# ===== L1 ===========================================================================================
@pytest.mark.parametrize("path,body", [
    ("/api/authz", {"flow_ids": [1], "max_requests": "abc"}),
    ("/api/authz", {"flow_ids": ["x"]}),
    ("/api/recon/probe", {"hosts": ["a.example"], "max_hosts": "many"}),
    ("/api/race/run", {"host": "127.0.0.1", "request": "GET / HTTP/1.1\nHost: x\n", "count": "lots"}),
    ("/api/intruder/start", {"request_text": "GET /§1§ HTTP/1.1\nHost: x\n\n", "payload_sets": [["a"]], "concurrency": "x"}),
])
def test_l1_bad_numbers_are_a_400_and_audited(lab, path, body):
    _allow_race(lab.api)
    r = lab.api.post(path, json=body)
    assert r.status_code == 400, r.text
    rows = [a for a in agentpolicy.audit_rows() if a["path"] == path]
    assert rows and rows[0]["decision"] == "denied" and rows[0]["status"] == 400


# ===== L2 ===========================================================================================
def test_l2_status_is_only_the_callers_own_token(lab):
    human = lab.api.human
    t = human.post("/api/agent/tokens", json={"label": "victim"}).json()
    from fastapi.testclient import TestClient
    from blackwall.web.app import app
    victim = TestClient(app, base_url="http://127.0.0.1:8000")
    victim.headers["X-Blackwall-Token"] = t["token"]
    assert victim.post("/api/repeater/send", json={"method": "GET", "url": f"http://127.0.0.1:{lab.inn.port}/"}).status_code == 200
    s = lab.api.get("/api/agent/status", params={"run": t["id"]}).json()
    assert s["run_id"] == security.MAIN_AGENT_KEY and s["requests"]["used"] == 0 and s["approvals"] == []
    assert human.get("/api/agent/status", params={"run": t["id"]}).json()["requests"]["used"] == 1   # a human may look


# ===== L4 ===========================================================================================
def test_l4_agent_cannot_keep_intruder_traffic_out_of_history(lab, flow_cleanup):
    r = lab.api.post("/api/intruder/start", json={
        "request_text": "GET /h/§1§ HTTP/1.1\nHost: 127.0.0.1\n\n", "scheme": "http", "host": "127.0.0.1",
        "port": lab.inn.port, "payload_sets": [["a", "b"]], "save_history": False})
    assert r.status_code == 200, r.text
    jid = r.json()["job_id"]
    _wait_job(lab.api, f"/api/intruder/status/{jid}")
    conn = db.connect()
    n = conn.execute("SELECT COUNT(*) FROM flows WHERE id > ? AND source = 'intruder'", (flow_cleanup,)).fetchone()[0]
    conn.close()
    assert n == 2
    # a human may still turn History off for their own attack
    r = lab.api.human.post("/api/intruder/start", json={
        "request_text": "GET /h2/§1§ HTTP/1.1\nHost: 127.0.0.1\n\n", "scheme": "http", "host": "127.0.0.1",
        "port": lab.inn.port, "payload_sets": [["a", "b"]], "save_history": False})
    _wait_job(lab.api.human, f"/api/intruder/status/{r.json()['job_id']}")
    conn = db.connect()
    n2 = conn.execute("SELECT COUNT(*) FROM flows WHERE id > ? AND source = 'intruder'", (flow_cleanup,)).fetchone()[0]
    conn.close()
    assert n2 == 2


# ===== L5 ===========================================================================================
def test_l5_audit_table_is_created_once(monkeypatch):
    row = {"ts": time.time(), "run_id": "r", "tool": "t", "method": "GET", "path": "/", "summary": {},
           "decision": "allowed", "reason": None}
    agentpolicy._audit_insert(row)                        # warm up
    calls = []
    real = db.connect

    class Spy:
        def __init__(self, c):
            self._c = c

        def executescript(self, sql):
            calls.append(sql)
            return self._c.executescript(sql)

        def __getattr__(self, name):
            return getattr(self._c, name)

    monkeypatch.setattr(db, "connect", lambda: Spy(real()))
    for _ in range(3):
        agentpolicy._audit_insert(row)
    assert calls == []


def test_l5_audit_survives_a_dropped_table():
    conn = db.connect()
    conn.execute("DROP TABLE IF EXISTS agent_audit")
    conn.close()
    row = {"ts": time.time(), "run_id": "r", "tool": "t", "method": "GET", "path": "/", "summary": {},
           "decision": "allowed", "reason": None}
    assert agentpolicy._audit_insert(row) >= 1


# ===== L6 ===========================================================================================
def test_l6_uvicorn_does_not_trust_forwarded_headers(monkeypatch):
    monkeypatch.setenv("WEB_PORT", "8000")
    web = launch.WebServer("127.0.0.1", 0)
    assert web.server.config.proxy_headers is False
