"""Proven findings: the engine re-runs the proof an agent claims (blackwall/proof.py, /api/agent/findings)."""
from __future__ import annotations

import functools
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from blackwall import agentpolicy, config, db, proof


class _H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        time.sleep(float(q.get("sleep", 0)))
        if "len" in q:
            body = "x" * int(q["len"])
        elif u.path == "/dyn":
            body = "page " + str(time.time_ns())
        else:
            body = f"hello {q.get('q', '')} end"
        status = int(q.get("status", 200))
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = _go


@pytest.fixture(autouse=True)
def _clean_findings():
    conn = proof._connect()
    conn.execute("DELETE FROM agent_findings")
    conn.close()


@pytest.fixture
def target():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.origin = f"http://127.0.0.1:{srv.server_address[1]}"
    yield srv
    srv.shutdown()


@pytest.fixture
def scope(target):
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield target
    config.save(before)


def _flow(client, target, path, method="GET"):
    r = client.post("/api/repeater/send", json={"method": method, "url": target.origin + path})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _finding(target, flows, proof_=None, **kw):
    f = {"title": "t", "vuln_class": "xss", "url": target.origin + "/x", "flow_ids": flows,
         "evidence": "e", "confidence": "high"}
    if proof_ is not None:
        f["proof"] = proof_
    return f | kw


def _record(client, target, flows, proof_=None, expect=200, **kw):
    r = client.post("/api/agent/findings", json=_finding(target, flows, proof_, **kw))
    assert r.status_code == expect, r.text
    return r.json()


# -- replay_marker -------------------------------------------------------------------------
def test_marker_proven_and_replays_in_history(agent_api, scope):
    fid = _flow(agent_api.human, scope, "/m?q=ZQ7x1")
    r = _record(agent_api, scope, [fid], {"kind": "replay_marker", "flow_id": fid, "marker": "ZQ7x1"})
    assert r["status"] == "proven" and r["proof_result"]["passed"]
    ids = r["proof_result"]["replay_flow_ids"]
    assert len(ids) == 2 and fid not in ids
    for i in ids:
        d = agent_api.human.get(f"/api/flows/{i}").json()
        assert d["source"] == "proof" and d["status_code"] == 200
    got = agent_api.get("/api/agent/findings").json()["findings"]
    assert got[0]["id"] == r["id"] and got[0]["status"] == "proven" and got[0]["token_id"] == "agent-token"


def test_marker_missing_names_the_replay(agent_api, scope):
    fid = _flow(agent_api.human, scope, "/m?q=abc")
    r = _record(agent_api, scope, [fid], {"kind": "replay_marker", "flow_id": fid, "marker": "NOPE"})
    assert r["status"] == "candidate"
    assert r["proof_result"]["reason"] == f"marker not found in replay 1 of flow {fid}"
    assert len(r["proof_result"]["replay_flow_ids"]) == 1


def test_marker_regex_and_control(agent_api, scope):
    fid = _flow(agent_api.human, scope, "/m?q=ZQ99")
    ctl = _flow(agent_api.human, scope, "/m?q=plain")
    ok = _record(agent_api, scope, [fid], {"kind": "replay_marker", "flow_id": fid, "marker": r"ZQ\d+",
                                           "regex": True, "control_flow_id": ctl})
    assert ok["status"] == "proven" and len(ok["proof_result"]["replay_flow_ids"]) == 3
    bad = _record(agent_api, scope, [fid], {"kind": "replay_marker", "flow_id": fid, "marker": "hello",
                                            "control_flow_id": ctl})
    assert bad["status"] == "candidate" and "control flow" in bad["proof_result"]["reason"]


# -- timing --------------------------------------------------------------------------------
def test_timing_proven_and_failures(agent_api, scope):
    slow = _flow(agent_api.human, scope, "/t?sleep=1.0")
    fast = _flow(agent_api.human, scope, "/t?sleep=0")
    ok = _record(agent_api, scope, [slow], {"kind": "timing", "flow_id": slow, "baseline_flow_id": fast, "min_delay_s": 1.0})
    assert ok["status"] == "proven" and len(ok["proof_result"]["replay_flow_ids"]) == 6
    same = _record(agent_api, scope, [fast], {"kind": "timing", "flow_id": fast, "baseline_flow_id": fast, "min_delay_s": 1.0})
    assert same["status"] == "candidate" and "not slow enough" in same["proof_result"]["reason"]
    swapped = _record(agent_api, scope, [slow], {"kind": "timing", "flow_id": fast, "baseline_flow_id": slow, "min_delay_s": 1.0})
    assert "baseline too slow" in swapped["proof_result"]["reason"]


# -- differential --------------------------------------------------------------------------
def test_differential(agent_api, scope):
    a = _flow(agent_api.human, scope, "/d?len=1000")
    b = _flow(agent_api.human, scope, "/d?len=200")
    ok = _record(agent_api, scope, [a, b], {"kind": "differential", "true_flow_id": a, "false_flow_id": b})
    assert ok["status"] == "proven" and len(ok["proof_result"]["replay_flow_ids"]) == 4
    st = _flow(agent_api.human, scope, "/d?len=1000&status=404")
    assert _record(agent_api, scope, [a, st], {"kind": "differential", "true_flow_id": a, "false_flow_id": st})["status"] == "proven"
    same = _record(agent_api, scope, [a], {"kind": "differential", "true_flow_id": a, "false_flow_id": a})
    assert same["status"] == "candidate" and "no difference" in same["proof_result"]["reason"]


def test_differential_unstable_side(agent_api, scope):
    a = _flow(agent_api.human, scope, "/d?len=1000")
    dyn = _flow(agent_api.human, scope, "/d?len=100")
    # a side whose length differs between its own replays is not a proof
    calls = {"n": 0}

    def send(row, timeout):
        calls["n"] += 1
        from blackwall.proof import _engine_send
        d = _engine_send(row, timeout)
        if row["id"] == dyn and calls["n"] > 2:
            d["resp_body"] = {"text": "y" * 500, "base64": None, "size": 500}
        return d

    rows = proof.load_flows([a, dyn])
    res = proof.run({"kind": "differential", "true_flow_id": a, "false_flow_id": dyn}, rows, send)
    assert not res["passed"] and "unstable" in res["reason"]


# -- oast ----------------------------------------------------------------------------------
@pytest.fixture
def fake_oast(monkeypatch):
    from blackwall.web import app as eng
    saved = dict(eng.OAST_STATE)
    eng.OAST_STATE.update(client=object(), polling=True, interactions=[])
    monkeypatch.setitem(proof._RUN, "oast", functools.partial(proof._oast, wait_s=2.0, poll_s=0.1))
    yield eng.OAST_STATE
    eng.OAST_STATE.clear()
    eng.OAST_STATE.update(saved)


def test_oast_proven_only_by_a_new_interaction(agent_api, scope, fake_oast):
    oid = "abcdefghij1234567890"
    fid = _flow(agent_api.human, scope, f"/o?q={oid}.oast.example")
    fake_oast["interactions"].append({"full_id": oid, "protocol": "dns"})      # an OLD hit does not count
    r = _record(agent_api, scope, [fid], {"kind": "oast", "flow_id": fid, "oast_id": oid})
    assert r["status"] == "candidate" and "no OAST interaction" in r["proof_result"]["reason"]
    threading.Timer(0.4, lambda: fake_oast["interactions"].append({"full_id": "x." + oid.upper(), "protocol": "http"})).start()
    r = _record(agent_api, scope, [fid], {"kind": "oast", "flow_id": fid, "oast_id": oid})
    assert r["status"] == "proven" and len(r["proof_result"]["replay_flow_ids"]) == 1


def test_oast_needs_session_and_id_in_request(agent_api, scope, fake_oast):
    oid = "abcdefghij1234567890"
    fid = _flow(agent_api.human, scope, f"/o?q={oid}")
    other = _flow(agent_api.human, scope, "/o?q=nothing")
    assert "does not appear in the request" in agent_api.post("/api/agent/findings", json=_finding(
        scope, [other], {"kind": "oast", "flow_id": other, "oast_id": oid})).json()["detail"]
    fake_oast["client"] = None
    r = _record(agent_api, scope, [fid], {"kind": "oast", "flow_id": fid, "oast_id": oid})
    assert r["status"] == "candidate" and "no active OAST session" in r["proof_result"]["reason"]
    assert r["proof_result"]["replay_flow_ids"] == []


# -- validation / scope --------------------------------------------------------------------
def test_validation_errors_are_400(agent_api, scope):
    fid = _flow(agent_api.human, scope, "/m")
    for body in (
        _finding(scope, [fid]) | {"confidence": "sure"},
        _finding(scope, [fid]) | {"title": ""},
        {"title": "t"},
        _finding(scope, [fid], {"kind": "nope"}),
        _finding(scope, [fid], {"kind": "replay_marker", "flow_id": fid}),
        _finding(scope, [fid], {"kind": "replay_marker", "flow_id": "1", "marker": "a"}),
        _finding(scope, [fid], {"kind": "replay_marker", "flow_id": fid, "marker": "(", "regex": True}),
        _finding(scope, [fid], {"kind": "timing", "flow_id": fid, "baseline_flow_id": fid, "min_delay_s": 999}),
        _finding(scope, [fid], {"kind": "differential", "true_flow_id": fid, "false_flow_id": 99999999}),
        _finding(scope, [99999999]),
    ):
        for c in (agent_api, agent_api.human):
            r = c.post("/api/agent/findings", json=body)
            assert r.status_code == 400, (body, r.text)
    assert agent_api.get("/api/agent/findings").json()["findings"] == []


def test_flows_must_be_on_the_findings_host_and_in_scope(agent_api, scope):
    conn = db.connect()
    other = db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="other.test", port=80, path="/",
                           url="http://other.test/", http_version="HTTP/1.1", req_headers=[], req_body=None,
                           status_code=200)
    conn.close()
    fid = _flow(agent_api.human, scope, "/m")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid, other]))
    assert r.status_code == 400 and "other.test" in r.json()["detail"]
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [other], url="http://other.test/x"))
    assert r.status_code == 400 and "not in scope" in r.json()["detail"]


def test_no_proof_is_a_candidate(agent_api, scope):
    fid = _flow(agent_api.human, scope, "/m")
    r = _record(agent_api, scope, [fid])
    assert r["status"] == "candidate" and r["proof_result"] == {"passed": False, "reason": "no proof given", "replay_flow_ids": []}


# -- ownership / human-only ----------------------------------------------------------------
def _minted_client(agent_api, label):
    from blackwall.web.app import app
    t = agent_api.human.post("/api/agent/tokens", json={"label": label}).json()
    c = TestClient(app, base_url="http://127.0.0.1:8000")
    c.headers["X-Blackwall-Token"] = t["token"]
    c.token_id = t["id"]
    return c


def test_agent_sees_and_verifies_only_its_own(agent_api, scope):
    fid = _flow(agent_api.human, scope, "/m?q=ZQ7x1")
    p = {"kind": "replay_marker", "flow_id": fid, "marker": "ZQ7x1"}
    other = _minted_client(agent_api, "other")
    mine = _record(agent_api, scope, [fid], p)
    theirs = _record(other, scope, [fid], p)
    assert [f["id"] for f in agent_api.get("/api/agent/findings").json()["findings"]] == [mine["id"]]
    assert [f["id"] for f in other.get("/api/agent/findings", params={"run": "agent-token"}).json()["findings"]] == [theirs["id"]]
    assert other.post(f"/api/agent/findings/{mine['id']}/verify").status_code == 404
    assert agent_api.post(f"/api/agent/findings/{theirs['id']}/verify").status_code == 404
    assert other.post(f"/api/agent/findings/{theirs['id']}/verify").json()["status"] == "proven"
    both = agent_api.human.get("/api/agent/findings").json()["findings"]
    assert {f["id"] for f in both} == {mine["id"], theirs["id"]}
    assert {f["token_id"] for f in both} == {"agent-token", other.token_id}
    assert agent_api.human.get("/api/agent/findings", params={"run": other.token_id}).json()["findings"][0]["id"] == theirs["id"]


def test_status_is_human_only(agent_api, scope):
    fid = _flow(agent_api.human, scope, "/m?q=ZQ7x1")
    r = _record(agent_api, scope, [fid], {"kind": "replay_marker", "flow_id": fid, "marker": "ZQ7x1"})
    url = f"/api/agent/findings/{r['id']}/status"
    assert agent_api.post(url, json={"status": "false_positive"}).status_code == 403
    assert agent_api.human.post(url, json={"status": "bogus"}).status_code == 422
    assert agent_api.human.post(url, json={"status": "false_positive"}).json()["status"] == "false_positive"
    assert agent_api.get("/api/agent/findings", params={"status": "false_positive"}).json()["findings"][0]["id"] == r["id"]
    assert agent_api.post(f"/api/agent/findings/{r['id']}/verify").status_code == 409
    assert agent_api.human.post(url, json={"status": "open"}).json()["status"] == "proven"
    assert agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()["status"] == "proven"


# -- budget / approval ---------------------------------------------------------------------
def _used(agent_api):
    return agent_api.get("/api/agent/status").json()["requests"]["used"]


def test_replays_are_charged_and_audited(agent_api, scope):
    fid = _flow(agent_api.human, scope, "/m?q=ZQ7x1")
    ctl = _flow(agent_api.human, scope, "/m")
    _record(agent_api, scope, [fid], {"kind": "replay_marker", "flow_id": fid, "marker": "ZQ7x1", "control_flow_id": ctl})
    assert _used(agent_api) == 3
    bad = _record(agent_api, scope, [fid], {"kind": "replay_marker", "flow_id": fid, "marker": "NOPE"})
    assert bad["status"] == "candidate" and _used(agent_api) == 4      # failed on replay 1: only 1 sent, 1 refunded
    rows = agent_api.human.get("/api/agent/audit", params={"limit": 50}).json()["audit"]
    tools = [r["tool"] for r in rows]
    assert "record_finding" in tools and tools.count("proof_replay") == 2
    assert sorted(r["requests"] for r in rows if r["tool"] == "proof_replay") == [1, 3]


def test_budget_429_keeps_the_candidate(agent_api, scope):
    fid = _flow(agent_api.human, scope, "/m?q=ZQ7x1")
    agent_api.human.post("/api/agent/policy", json={"budget": {"max_requests": 1}})
    n = len(proof.list_findings())
    r = _record(agent_api, scope, [fid], {"kind": "replay_marker", "flow_id": fid, "marker": "ZQ7x1"})
    assert r["status"] == "candidate" and "max_requests=1" in r["proof_result"]["reason"]
    assert len(proof.list_findings()) == n + 1 and _used(agent_api) == 0
    agent_api.human.post("/api/agent/policy", json={"budget": {"max_requests": 0}})
    assert agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()["status"] == "proven"


def test_unsafe_method_follows_the_policy(agent_api, scope):
    fid = _flow(agent_api.human, scope, "/m?q=ZQ7x1", method="DELETE")
    p = {"kind": "replay_marker", "flow_id": fid, "marker": "ZQ7x1"}
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "ask"}})
    sent = len(proof.load_flows([fid]))        # (flow exists)
    r = _record(agent_api, scope, [fid], p)
    assert r["status"] == "candidate" and r["proof_result"]["reason"].startswith("verification needs approval ")
    aid = r["proof_result"]["reason"].rsplit(" ", 1)[1]
    assert r["proof_result"]["replay_flow_ids"] == [] and _used(agent_api) == 0
    pend = agent_api.human.get("/api/agent/approvals", params={"status": "pending"}).json()["approvals"]
    assert [a["id"] for a in pend] == [aid] and pend[0]["tool"] == "verify_finding"
    # re-verifying before the human decides does not make a second approval
    again = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert aid in again["proof_result"]["reason"]
    assert agent_api.human.post(f"/api/agent/approvals/{aid}/approve").status_code == 200
    ok = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert ok["status"] == "proven" and len(ok["proof_result"]["replay_flow_ids"]) == 2 and sent == 1
    # deny
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "deny"}})
    d = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert d["status"] == "candidate" and "Denied by agent policy" in d["proof_result"]["reason"]
    # allow
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "allow"}})
    assert agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()["status"] == "proven"


def test_human_verification_is_not_charged(agent_api, scope):
    fid = _flow(agent_api.human, scope, "/m?q=ZQ7x1")
    r = _record(agent_api.human, scope, [fid], {"kind": "replay_marker", "flow_id": fid, "marker": "ZQ7x1"})
    assert r["status"] == "proven" and agentpolicy.all_runs() == []
    assert proof.get(r["id"])["token_id"] == "human"


def test_time_cap_stops_the_proof(agent_api, scope):
    fid = _flow(agent_api.human, scope, "/m?q=ZQ7x1")
    rows = proof.load_flows([fid])
    res = proof.run({"kind": "replay_marker", "flow_id": fid, "marker": "ZQ7x1", "regex": False}, rows, total_cap=0.0)
    assert not res["passed"] and "time cap" in res["reason"]
