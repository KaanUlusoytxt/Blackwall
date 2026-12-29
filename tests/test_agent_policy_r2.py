"""Second-round independent review of feat/agent-control (engine side): P1-P9, E1, L1 remainder, C7 engine
side, H2 follow-up. Each test reproduces the reviewer's exploit and asserts it is stopped; they fail on 9d4cd5d.

``lab``: an in-scope 127.0.0.1 server that counts what reaches it (``lab.inn.hits``).
"""
from __future__ import annotations

import asyncio
import socket
import time

import pytest

from blackwall import agentpolicy, config, db, netguard, payloads, security
from test_agent_containment import Srv, _allow_race, _set_scope, lab  # noqa: F401
from test_agent_policy_review import _set_policy, _wait_job, flow_cleanup  # noqa: F401


def _url(lab_):
    return f"http://127.0.0.1:{lab_.inn.port}"


def _pending_what(match: str = "") -> str:
    rows = [a for a in agentpolicy.list_approvals("pending") if match in a["what"]]
    assert rows, agentpolicy.list_approvals()
    return rows[0]["what"]


def _minted_client(human, label="t"):
    from fastapi.testclient import TestClient
    from blackwall.web.app import app
    t = human.post("/api/agent/tokens", json={"label": label}).json()
    c = TestClient(app, base_url="http://127.0.0.1:8000")
    c.headers["X-Blackwall-Token"] = t["token"]
    return t, c


# ===== P2: Race cost comes from the engine's own request list ========================================
def test_p2_race_one_payload_with_count_is_charged_every_copy(lab):
    _allow_race(lab.api)
    _set_policy(lab.api, budget={"max_requests": 3})
    body = {"host": "127.0.0.1", "port": lab.inn.port, "request": "GET /§a§ HTTP/1.1\nHost: 127.0.0.1\n\n",
            "payloads": ["x"], "count": 30}
    r = lab.api.post("/api/race/run", json=body)
    assert r.status_code == 429, r.text                    # was: charged 1, all sent
    assert lab.inn.hits == 0
    _set_policy(lab.api, budget={"max_requests": 100})
    assert lab.api.post("/api/race/run", json=body).status_code == 200
    assert lab.api.get("/api/agent/status").json()["requests"]["used"] == 30


def test_p2_race_cost_matches_the_engine_for_every_shape(lab):
    from blackwall.web import app as eng
    cases = [
        {"request": "GET / HTTP/1.1\nHost: 127.0.0.1\n", "count": 7},
        {"request": "GET / HTTP/1.1\nHost: 127.0.0.1\n\n---\nGET /b HTTP/1.1\nHost: 127.0.0.1\n", "count": 7},
        {"request": "GET /§a§ HTTP/1.1\nHost: 127.0.0.1\n", "payloads": ["a", "b", "c"], "count": 7},
        {"request": "GET /§a§ HTTP/1.1\nHost: 127.0.0.1\n", "payloads": ["a"], "count": 9},
        {"request": "GET /§a§ HTTP/1.1\nHost: 127.0.0.1\n", "payloads": [], "count": 4},
    ]
    import json
    for c in cases:
        body = {"host": "h.example", "port": 80, **c}
        m = eng.RaceRequest.model_validate(body)
        texts, _p, _s, copies = eng._race_plan(m)
        d = agentpolicy.describe("race_run", "POST", "/api/race/run", "", json.dumps(body).encode())
        assert d["cost"] == len(texts) * copies, c


# ===== P3: Intruder brute charset normalised identically =============================================
def test_p3_list_valued_charset_is_counted_like_it_is_generated(lab):
    spec = {"type": "brute", "charset": ["0123456789"], "min_len": 2, "max_len": 2}
    assert payloads.count(spec) == len(payloads.generate(spec, 10_000)) == 100
    _set_policy(lab.api, budget={"max_requests": 10})
    body = {"request_text": "GET /§a§ HTTP/1.1\nHost: 127.0.0.1\n\n", "scheme": "http", "host": "127.0.0.1",
            "port": lab.inn.port, "payload_specs": [spec]}
    r = lab.api.post("/api/intruder/start", json=body)
    assert r.status_code == 429, r.text                   # was: charged 1, 100 sent
    assert lab.inn.hits == 0
    # the large-job approval sees the real size, too
    _set_policy(lab.api, budget={"max_requests": 5000}, approval={"large_job": "ask", "large_job_threshold": 50})
    assert lab.api.post("/api/intruder/start", json=body).status_code == 428
    assert lab.inn.hits == 0


@pytest.mark.parametrize("charset", [[1, 2], {"a": 1}, 5, [["a"]]])
def test_p3_non_string_charset_is_refused(lab, charset):
    spec = {"type": "brute", "charset": charset, "min_len": 1, "max_len": 2}
    with pytest.raises(ValueError):
        payloads.count(spec)
    with pytest.raises(ValueError):
        payloads.generate(spec, 100)
    r = lab.api.post("/api/intruder/start", json={
        "request_text": "GET /§a§ HTTP/1.1\nHost: 127.0.0.1\n\n", "scheme": "http", "host": "127.0.0.1",
        "port": lab.inn.port, "payload_specs": [spec]})
    assert r.status_code == 400 and lab.inn.hits == 0


def test_p3_intruder_cost_is_the_number_of_requests_the_engine_builds(lab):
    import json
    from blackwall.web import app as eng
    for attack, sets in (("sniper", [["a", "b", "c"]]), ("cluster", [["a", "b"], ["x", "y", "z"]]),
                         ("pitchfork", [["a", "b"], ["x", "y", "z"]]), ("battering", [["a", "b", "c", "d"]])):
        body = {"request_text": "GET /§1§/§2§ HTTP/1.1\nHost: 127.0.0.1\n\n", "attack": attack, "payload_sets": sets,
                "scheme": "http", "host": "127.0.0.1", "port": 1}
        cases = eng._intruder_cases(eng.IntruderStart.model_validate(body))[3]
        d = agentpolicy.describe("run_intruder", "POST", "/api/intruder/start", "", json.dumps(body).encode())
        assert d["cost"] == len(cases) > 0, attack


# ===== P1: verbatim / pipelined requests are state-changing for an agent =============================
_PIPELINED = [
    ("te", {"raw": "GET / HTTP/1.1\nHost: 127.0.0.1\nTransfer-Encoding: chunked\n\n0\n\nDELETE /users/7 HTTP/1.1\nHost: 127.0.0.1\n\n"}),
    ("cl0", {"raw": "GET / HTTP/1.1\nHost: 127.0.0.1\nContent-Length: 0\n\nDELETE /users/8 HTTP/1.1\nHost: 127.0.0.1\n\n",
             "update_content_length": False}),
    ("structured", {"method": "GET", "headers": [["Transfer-Encoding", "chunked"]],
                    "body_text": "0\r\n\r\nDELETE /users/9 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"}),
]


@pytest.mark.parametrize("name,extra", _PIPELINED)
def test_p1_pipelined_request_does_not_pass_unsafe_methods_deny(lab, name, extra):
    _set_policy(lab.api, approval={"unsafe_methods": "deny"})
    body = dict(extra, **({"target": _url(lab)} if "raw" in extra else {"url": _url(lab) + "/"}))
    r = lab.api.post("/api/repeater/send", json=body)
    assert r.status_code == 403, r.text
    assert lab.inn.hits == 0


def test_p1_approval_shows_body_size_and_framing(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    raw = "GET / HTTP/1.1\nHost: 127.0.0.1\nTransfer-Encoding: chunked\n\n0\n\nDELETE /users/7 HTTP/1.1\nHost: 127.0.0.1\n\n"
    r = lab.api.post("/api/repeater/send", json={"raw": raw, "target": _url(lab)})
    assert r.status_code == 428
    what = _pending_what("send_request")
    assert "Transfer-Encoding: chunked" in what and "body " in what and "byte for byte" in what
    assert "STATE-CHANGING" in what and what.index("STATE-CHANGING") < what.index("[1x] GET /")
    assert lab.inn.hits == 0


def test_p1_plain_requests_are_not_a_false_alarm(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "deny"})
    assert lab.api.post("/api/repeater/send", json={"raw": "GET /ok HTTP/1.1\nHost: 127.0.0.1\n\n",
                                                    "target": _url(lab)}).status_code == 200
    assert lab.api.post("/api/repeater/send", json={"method": "POST", "url": _url(lab) + "/ok",
                                                    "body_text": "a=b"}).status_code == 200
    assert lab.inn.hits == 2


# ===== P4: redirects are charged and capped ==========================================================
@pytest.fixture
def redirector(lab):
    srv = Srv("127.0.0.1")
    srv.respond = lambda req: Srv.reply(b"", "302 Found", f"Location: http://127.0.0.1:{srv.port}/again\r\n")
    yield srv
    srv.close()


def test_p4_follow_redirects_charges_and_caps_the_hops(lab, redirector):
    r = lab.api.post("/api/repeater/send", json={"method": "GET", "url": f"http://127.0.0.1:{redirector.port}/",
                                                 "follow_redirects": True})
    assert r.status_code == 200
    assert redirector.hits <= 1 + netguard.AGENT_MAX_REDIRECTS             # was 21
    assert lab.api.get("/api/agent/status").json()["requests"]["used"] == 1 + netguard.AGENT_MAX_REDIRECTS


def test_p4_intruder_charges_every_payload_with_its_hops(lab, redirector):
    body = {"request_text": "GET /§a§ HTTP/1.1\nHost: 127.0.0.1\n\n", "scheme": "http", "host": "127.0.0.1",
            "port": redirector.port, "payload_sets": [["a", "b"]], "follow_redirects": True}
    r = lab.api.post("/api/intruder/start", json=body)
    assert r.status_code == 200, r.text
    _wait_job(lab.api, f"/api/intruder/status/{r.json()['job_id']}")
    assert redirector.hits <= 2 * (1 + netguard.AGENT_MAX_REDIRECTS)         # was 42
    assert lab.api.get("/api/agent/status").json()["requests"]["used"] == 2 * (1 + netguard.AGENT_MAX_REDIRECTS)


def test_p4_probe_and_exploit_costs():
    d = agentpolicy.describe("probe_hosts", "POST", "/api/recon/probe", "",
                             b'{"hosts": ["a.example"], "schemes": ["https"], "follow_redirects": true}')
    assert d["cost"] == 1 + netguard.AGENT_MAX_REDIRECTS
    for action, cost in (("STORE", 1), ("ACCESS_LOG", 1), ("DELIVER_TO_VICTIM", 5), ("VIEW_EXPLOIT", 5)):
        d = agentpolicy.describe("exploit_server", "POST", "/api/poc/exploit-server", "",
                                 b'{"server": "https://e.example", "html": "x", "action": "%s"}' % action.encode())
        assert d["cost"] == cost, action


def test_p4_clients_of_an_agent_call_use_the_agent_hop_limit():
    assert netguard.max_redirects() == 20                       # httpx default outside an agent call
    tok = netguard.agent_ctx.set(True)
    try:
        assert netguard.max_redirects() == netguard.AGENT_MAX_REDIRECTS
    finally:
        netguard.agent_ctx.reset(tok)


# ===== P5: the approval text ==========================================================================
def test_p5_a_delete_in_group_20_is_listed_first_and_whole(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask", "race": "ask"})
    groups = [f"GET /{'long' * 60}{i} HTTP/1.1\nHost: 127.0.0.1\n" for i in range(19)] + ["DELETE /victim/1 HTTP/1.1\nHost: 127.0.0.1\n"]
    r = lab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": lab.inn.port, "request": "\n---\n".join(groups)})
    assert r.status_code == 428, r.text
    what = _pending_what("race_run")
    assert "DELETE /victim/1" in what
    assert what.index("[1x] DELETE /victim/1") < what.index("[1x] GET /long")
    assert lab.inn.hits == 0


def test_p5_intruder_shows_where_an_absolute_uri_really_goes(lab):
    other = Srv("127.0.0.1")
    try:
        _set_policy(lab.api, approval={"unsafe_methods": "ask"})
        r = lab.api.post("/api/intruder/start", json={
            "request_text": f"§DELETE§ http://127.0.0.1:{other.port}/users/7 HTTP/1.1\nHost: 127.0.0.1\n\n",
            "scheme": "http", "host": "127.0.0.1", "port": lab.inn.port, "payload_sets": [["DELETE"]]})
        assert r.status_code == 428, r.text
        what = _pending_what("run_intruder")
        assert f"-> http://127.0.0.1:{other.port}" in what or f"->  http://127.0.0.1:{other.port}" in what
        assert f"http://127.0.0.1:{lab.inn.port}" not in what.split("STATE-CHANGING", 1)[1]
        assert other.hits == 0 and lab.inn.hits == 0
    finally:
        other.close()


def test_p5_repeater_raw_shows_headers_and_body_and_strips_control_chars(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    raw = "DELETE /a‮gnp.txt\x1b[2J HTTP/1.1\nHost: 127.0.0.1\nContent-Length: 11\n\nhello world"
    r = lab.api.post("/api/repeater/send", json={"raw": raw, "target": _url(lab)})
    assert r.status_code == 428, r.text
    what = _pending_what("send_request")
    assert "body 11 B" in what and "Content-Length: 11" in what
    assert "‮" not in what and "\x1b" not in what and "DELETE /agnp.txt" in what


def test_p5_text_cleaner():
    assert agentpolicy.clean_text("a‮b⁦c\x00d\ne​f") == "abcdef"


# ===== P6: a denial sticks to the validated call ======================================================
def test_p6_denied_is_sticky_across_bodies_identical_on_the_wire(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    body = {"method": "DELETE", "url": _url(lab) + "/x"}
    r = lab.api.post("/api/repeater/send", json=body)
    assert r.status_code == 428
    assert lab.api.human.post(f"/api/agent/approvals/{r.json()['approval_id']}/deny").status_code == 200
    for variant in (dict(body, zzz=1), dict(body, follow_redirects=False), dict(body, verify_tls=False, timeout=30.0)):
        assert lab.api.post("/api/repeater/send", json=variant).status_code == 403, variant
    assert len(agentpolicy.list_approvals()) == 1 and lab.inn.hits == 0


# ===== P7: VIEW_EXPLOIT writes ========================================================================
def test_p7_view_exploit_counts_as_an_exploit_write(lab):
    d = agentpolicy.describe("exploit_server", "POST", "/api/poc/exploit-server", "",
                             b'{"server": "https://e.example", "html": "x", "action": "VIEW_EXPLOIT"}')
    assert "exploit_write" in d["categories"]
    _set_policy(lab.api, approval={"exploit_write": "deny"})
    r = lab.api.post("/api/poc/exploit-server", json={"server": "https://e.example", "html": "x", "action": "VIEW_EXPLOIT"})
    assert r.status_code == 403
    d = agentpolicy.describe("exploit_server", "POST", "/api/poc/exploit-server", "",
                             b'{"server": "https://e.example", "action": "ACCESS_LOG", "html": ""}')
    assert "exploit_write" not in d["categories"]


# ===== P8: approvals expire and cover only what they were granted for ================================
def test_p8_an_approval_expires(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    body = {"method": "DELETE", "url": _url(lab) + "/x"}
    aid = lab.api.post("/api/repeater/send", json=body).json()["approval_id"]
    assert lab.api.human.post(f"/api/agent/approvals/{aid}/approve").status_code == 200
    agentpolicy._approvals[aid]["expires"] = time.time() - 1                 # 30 minutes later
    r = lab.api.post("/api/repeater/send", json=body)
    assert r.status_code == 428 and r.json()["approval_id"] != aid and lab.inn.hits == 0
    assert agentpolicy._approvals[aid]["status"] == "expired"
    assert agentpolicy.APPROVAL_TTL == 30 * 60


def test_p8_an_approval_does_not_cover_a_category_it_was_not_granted_for(lab, flow_cleanup):
    _set_policy(lab.api, approval={"large_job": "ask", "large_job_threshold": 1, "unsafe_methods": "allow"})
    # a path of its own: a host-wide run also takes what earlier tests left in History (one to an internal address, say)
    body = {"host": "127.0.0.1", "path_prefix": "/p8-users", "low_headers": "Cookie: s=2"}
    r = lab.api.post("/api/authz", json=body)
    assert r.status_code == 428
    aid = r.json()["approval_id"]
    assert agentpolicy._approvals[aid]["categories"] == ["large_job"]
    assert lab.api.human.post(f"/api/agent/approvals/{aid}/approve").status_code == 200
    # the History gains a DELETE flow and the human now wants to approve those
    conn = db.connect()
    db.insert_flow(conn, source="proxy", method="DELETE", scheme="http", host="127.0.0.1", port=lab.inn.port,
                   path="/p8-users/7", url=f"{_url(lab)}/p8-users/7", http_version="HTTP/1.1", req_headers=[("Cookie", "s=1")],
                   req_body=None, status_code=200, reason="OK", resp_headers=[], resp_body=b"x", duration_ms=1.0, error=None)
    conn.close()
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    r = lab.api.post("/api/authz", json=body)
    assert r.status_code == 428 and r.json()["approval_id"] != aid
    # the new DELETE is part of the call's identity (tests/test_hunt_policy.py, 27): the grant never matches it
    assert agentpolicy._approvals[aid]["status"] == "approved" and lab.inn.hits == 0


# ===== P9 ==============================================================================================
def test_p9_the_agent_cannot_pass_for_a_minted_run(lab):
    t, _c = _minted_client(lab.api.human, "x")
    r = lab.api.get("/api/agent/status", headers={"X-Blackwall-Agent-Run": t["id"]})
    assert r.json()["label"] == f"main:{t['id']}" != t["id"]


@pytest.fixture
def slow(lab):
    srv = Srv("127.0.0.1", lambda req: (time.sleep(0.4), Srv.reply(b"ok"))[1])
    yield srv
    srv.close()


def _start_slow_job(client, slow_, n=40):
    r = client.post("/api/intruder/start", json={
        "request_text": "GET /§a§ HTTP/1.1\nHost: 127.0.0.1\n\n", "scheme": "http", "host": "127.0.0.1", "port": slow_.port,
        "payload_sets": [[str(i) for i in range(n)]], "concurrency": 1})
    assert r.status_code == 200, r.text
    return r.json()["job_id"]


def test_p9_revoking_a_token_cancels_its_running_jobs(lab, slow):
    from blackwall.web.app import INTRUDER_JOBS
    t, c = _minted_client(lab.api.human)
    c.portal = lab.api.portal               # an event loop that lives on: the client's own ends with each request, and its job too
    jid = _start_slow_job(c, slow)
    assert INTRUDER_JOBS[jid]["state"] == "running"
    assert lab.api.human.delete(f"/api/agent/tokens/{t['id']}").json() == {"ok": True}
    assert INTRUDER_JOBS[jid]["state"] == "cancelled"


def test_p9_an_agent_cancels_only_its_own_jobs(lab, slow):
    from blackwall.web.app import INTRUDER_JOBS
    t, c = _minted_client(lab.api.human)
    jid = _start_slow_job(lab.api, slow)                                     # the main token's job
    r = c.post(f"/api/intruder/cancel/{jid}")                                # another token
    assert r.status_code == 403 and INTRUDER_JOBS[jid]["state"] == "running"
    assert any(a["decision"] == "denied" and a["tool"] == "intruder_cancel" for a in agentpolicy.audit_rows())
    assert lab.api.post(f"/api/intruder/cancel/{jid}").status_code == 200    # its owner
    assert INTRUDER_JOBS[jid]["state"] == "cancelled"
    assert lab.api.post("/api/intruder/cancel/doesnotexist").status_code == 403


# ===== E1 ==============================================================================================
def _lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        ip = s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()
    return ip if ip and not ip.startswith("127.") else None


def test_e1_wildcard_listen_makes_every_local_address_own(monkeypatch):
    monkeypatch.setattr(netguard, "_own_registered", {("0.0.0.0", 8000)})
    monkeypatch.setenv("WEB_PORT", "8000")
    monkeypatch.setattr(netguard, "_bindable", {})
    ip = _lan_ip()
    if ip is None:
        pytest.skip("this machine has no non-loopback address")
    import ipaddress
    assert netguard.is_own_endpoint(ipaddress.ip_address(ip), 8000)          # was False: the LAN address reached the engine
    assert not netguard.is_own_endpoint(ipaddress.ip_address(ip), 9)         # another port stays a normal target
    assert not netguard.is_own_endpoint(ipaddress.ip_address("192.0.2.77"), 8000)   # not ours: bind fails


def test_e1_loopback_listen_does_not_claim_the_lan_address(monkeypatch):
    monkeypatch.setattr(netguard, "_own_registered", {("127.0.0.1", 8000)})
    monkeypatch.setenv("WEB_PORT", "8000")
    monkeypatch.setattr(netguard, "_bindable", {})
    ip = _lan_ip()
    if ip is None:
        pytest.skip("this machine has no non-loopback address")
    import ipaddress
    # the hostname lookup may still name it; the point is that no bind() probing happens without a wildcard
    assert netguard._listens_on_wildcard() is False
    if ipaddress.ip_address(ip) not in netguard._own_addresses():
        assert not netguard.is_own_endpoint(ipaddress.ip_address(ip), 8000)


def test_e1_launcher_registers_the_raw_listen_host(monkeypatch):
    from blackwall import launch
    monkeypatch.setattr(netguard, "_own_registered", set())
    launch.WebServer("0.0.0.0", 18999)
    assert ("0.0.0.0", 18999) in netguard._own_registered and netguard._listens_on_wildcard()


# ===== L1 remainder: wrong types ======================================================================
@pytest.mark.parametrize("path,body", [
    ("/api/repeater/send", {"url": "http://127.0.0.1:1/", "headers": 5}),
    ("/api/repeater/send", {"url": "http://127.0.0.1:1/", "body_text": 5}),
    ("/api/repeater/send", {"raw": 5}),
    ("/api/intruder/start", {"request_text": "GET /§1§ HTTP/1.1\nHost: 127.0.0.1\n\n", "payload_sets": 5}),
    ("/api/intruder/start", {"request_text": "GET /§1§ HTTP/1.1\nHost: 127.0.0.1\n\n", "payload_specs": [{"type": "list", "items": 5}]}),
    ("/api/poc/exploit-server", {"server": "https://e.example", "html": 5}),
    ("/api/agent-browser/eval", {"name": "A", "expression": 5}),
    ("/api/race/run", {"host": "h", "request": 5}),
    ("/api/recon/probe", {"hosts": 5}),
    ("/api/authz", {"flow_ids": 5}),
])
def test_l1_wrong_types_are_a_400_and_audited_never_a_500(lab, path, body):
    r = lab.api.post(path, json=body)
    assert r.status_code == 400, (r.status_code, r.text)
    rows = [a for a in agentpolicy.audit_rows() if a["path"] == path]
    assert rows and rows[0]["decision"] == "denied" and rows[0]["status"] == 400


def test_l1_the_error_does_not_echo_the_value(lab):
    r = lab.api.post("/api/repeater/send", json={"url": "http://127.0.0.1:1/", "headers": [["Cookie", ["SECRET-VALUE"]]]})
    assert r.status_code == 400 and "SECRET" not in r.text


def test_l1_invalid_json_and_arrays_are_a_400_not_a_500(lab):
    for raw in (b"not json", b"[1,2]", b""):
        r = lab.api.post("/api/intruder/start", content=raw, headers={"content-type": "application/json"})
        assert r.status_code in (400, 422), (raw, r.status_code)
        assert r.status_code != 500


# ===== C7: minted tokens have a lifetime ==============================================================
def test_c7_idle_token_expires_and_frees_its_slot(lab, monkeypatch):
    human = lab.api.human
    t, c = _minted_client(human)
    assert c.get("/api/agent/status").status_code == 200
    monkeypatch.setattr(security, "MINT_IDLE_TTL", 0.2)
    time.sleep(0.3)
    assert c.get("/api/agent/status").status_code == 401                   # expired
    assert security.list_minted() == []                                    # slot freed
    assert human.get("/api/agent/tokens").json()["tokens"] == []


def test_c7_use_renews_the_idle_clock(lab, monkeypatch):
    t, c = _minted_client(lab.api.human)
    monkeypatch.setattr(security, "MINT_IDLE_TTL", 0.5)
    for _ in range(4):
        time.sleep(0.25)
        assert c.get("/api/agent/status").status_code == 200


def test_c7_hard_max_age(lab, monkeypatch):
    t, c = _minted_client(lab.api.human)
    for v in security._minted.values():
        v["created"] -= security.MINT_MAX_AGE + 1                          # very busy, still too old
    assert c.get("/api/agent/status").status_code == 401


def test_c7_expired_tokens_do_not_count_toward_the_cap(lab):
    human = lab.api.human
    for _ in range(security.MAX_MINTED):
        assert human.post("/api/agent/tokens", json={}).status_code == 200
    assert human.post("/api/agent/tokens", json={}).status_code == 409
    for v in security._minted.values():
        v["last_used"] -= security.MINT_IDLE_TTL + 1                       # a killed launcher left them all
    assert human.post("/api/agent/tokens", json={}).status_code == 200


def test_c7_an_expired_token_takes_its_jobs_with_it(lab, slow, monkeypatch):
    from blackwall.web.app import INTRUDER_JOBS
    t, c = _minted_client(lab.api.human)
    c.portal = lab.api.portal               # an event loop that lives on: the client's own ends with each request, and its job too
    jid = _start_slow_job(c, slow)
    for v in security._minted.values():
        v["last_used"] -= security.MINT_IDLE_TTL + 1
    assert c.get("/api/agent/status").status_code == 401
    assert INTRUDER_JOBS[jid]["state"] == "cancelled"


# ===== H2 follow-up: unsafe_methods=deny on the agent proxy listener =================================
AGENT_PORT = 18082


def _addon_request(method: str, agent: bool, mode: str, headers=None):
    from mitmproxy.proxy.mode_specs import ProxyMode
    from mitmproxy.test import tflow
    from blackwall import addon
    flow = tflow.tflow()
    flow.request.host = "target.test"
    flow.request.headers["Host"] = "target.test"
    flow.client_conn.sni = "target.test"   # tflow\'s TLS client says SNI "address"
    flow.request.method = method
    for k, v in (headers or {}).items():
        flow.request.headers[k] = v
    flow.client_conn.proxy_mode = ProxyMode.parse(f"regular@{AGENT_PORT}" if agent else "regular")
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["target.test"],
                     agent_policy={"approval": {"unsafe_methods": mode}}))
    try:
        a = addon.BlackwallAddon.__new__(addon.BlackwallAddon)
        a.held, a.live_ws = {}, {}
        asyncio.run(a.request(flow))
    finally:
        config.save(before)
    return flow


@pytest.fixture
def agent_listener(monkeypatch):
    monkeypatch.setenv("AGENT_PROXY_PORT", str(AGENT_PORT))


@pytest.mark.parametrize("method", ["DELETE", "PUT", "PATCH", "delete"])
def test_h2_deny_refuses_state_changing_methods_on_the_agent_listener(agent_listener, method):
    f = _addon_request(method, True, "deny")
    assert f.response is not None and f.response.status_code == 403 and f.metadata["blackwall_blocked"]
    assert "state-changing" in f.response.text


def test_h2_deny_also_refuses_method_override_headers(agent_listener):
    f = _addon_request("POST", True, "deny", {"X-HTTP-Method-Override": "DELETE"})
    assert f.response is not None and f.response.status_code == 403


def test_h2_other_modes_and_other_listeners_are_untouched(agent_listener):
    assert _addon_request("DELETE", True, "allow").response is None
    assert _addon_request("DELETE", True, "ask").response.status_code == 403  # ask = refused here (guvenlik-1)
    assert _addon_request("DELETE", False, "deny").response is None         # the human's own listener
    assert _addon_request("GET", True, "deny").response is None
    assert _addon_request("POST", True, "deny", {"X-HTTP-Method-Override": "GET"}).response is None


def test_h2_the_ui_and_readme_say_what_the_limits_cover():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    i18n = (root / "blackwall/web/static/i18n.js").read_text()
    note = i18n.split("\n  en: {", 1)[1].split('"ag.scopeNote": ', 1)[1].split("\n", 1)[0]
    assert "MCP tool calls" in note and "not</b> counted" in note
    readme = (root / "docs/agent-safety.md").read_text()
    agent = readme.split("\n## Agent policy\n", 1)[1].split("\n## Agent cage\n", 1)[0]
    assert "limits apply to MCP tool calls only" in agent and "unsafe_methods = deny" in agent
