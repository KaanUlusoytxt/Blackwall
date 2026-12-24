"""Agent policy: budget, approval and audit are enforced by the ENGINE for agent-token calls."""
from __future__ import annotations

import json

import pytest

from blackwall import agentpolicy, config, db


@pytest.fixture
def scope(wire):
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield wire
    config.save(before)


def _set_policy(agent_api, **kw):
    r = agent_api.human.post("/api/agent/policy", json=kw)
    assert r.status_code == 200, r.text
    return r.json()


def _send(agent_api, wire, method="GET", path="/x", headers=None):
    return agent_api.post("/api/repeater/send", json={
        "method": method, "url": f"{wire.origin}{path}", "headers": headers or []})


def _audit(agent_api, **q):
    return agent_api.human.get("/api/agent/audit", params={"limit": 100, **q}).json()["audit"]


# -- identity / what an agent may reach -------------------------------------------------------
def test_agent_token_cannot_change_scope_policy_or_approve(agent_api, scope):
    before = dict(config.load())
    r = agent_api.post("/api/scope", json={"allowed_hosts": ["evil.example"], "scope_enabled": False})
    assert r.status_code == 403
    assert config.load()["allowed_hosts"] == before["allowed_hosts"]
    assert agent_api.post("/api/agent/policy", json={"budget": {"max_requests": 0}}).status_code == 403
    assert agent_api.get("/api/agent/policy").status_code == 403
    assert agent_api.get("/api/agent/audit").status_code == 403
    assert agent_api.get("/api/agent/approvals").status_code == 403
    assert agent_api.post("/api/agent/approvals/abc/approve").status_code == 403
    assert agent_api.post("/api/agent/runs/test-run/reset").status_code == 403
    assert agent_api.post("/api/project/new").status_code == 403
    assert config.load()["agent_policy"] == agentpolicy.policy()
    # these refusals are audited
    assert any(a["tool"] == "forbidden" and a["decision"] == "denied" for a in _audit(agent_api))


def test_agent_can_read_scope_and_status(agent_api, scope):
    assert agent_api.get("/api/scope").status_code == 200
    s = agent_api.get("/api/agent/status").json()
    assert s["label"] == "main:test-run" and s["run_id"] == "agent-token" and s["requests"]["limit"] == 5000


def test_run_header_with_human_token_is_still_policed(api, scope):
    r = api.post("/api/scope", json={"scope_enabled": False}, headers={"X-Blackwall-Agent-Run": "x"})
    assert r.status_code == 403
    assert api.post("/api/scope", json={"scope_enabled": True, "allowed_hosts": ["127.0.0.1"]}).status_code == 200


def test_human_calls_unaffected(agent_api, scope):
    _set_policy(agent_api, budget={"max_requests": 1}, approval={"unsafe_methods": "deny"})
    h = agent_api.human
    for _ in range(3):
        r = h.post("/api/repeater/send", json={"method": "DELETE", "url": f"{scope.origin}/x"})
        assert r.status_code == 200, r.text
    assert h.get("/api/agent/policy").status_code == 200
    assert agentpolicy.all_runs() == []            # human calls open no run, charge nothing
    assert _audit(agent_api) == []


# -- budget -----------------------------------------------------------------------------------
def test_budget_refuses_at_limit_and_records(agent_api, scope):
    _set_policy(agent_api, budget={"max_requests": 2})
    assert _send(agent_api, scope).status_code == 200
    assert _send(agent_api, scope).status_code == 200
    n = len(scope.requests)
    r = _send(agent_api, scope)
    assert r.status_code == 429
    assert "max_requests=2" in r.json()["detail"] and "Raise" in r.json()["detail"]
    assert len(scope.requests) == n                      # nothing was sent
    st = agent_api.get("/api/agent/status").json()
    assert st["requests"] == {"used": 2, "limit": 2}
    rows = _audit(agent_api)
    assert rows[0]["decision"] == "blocked-budget" and "max_requests" in rows[0]["reason"]
    assert [r["decision"] for r in rows].count("allowed") == 2
    # a human raising the limit un-blocks the run; 0 = unlimited
    _set_policy(agent_api, budget={"max_requests": 0})
    assert _send(agent_api, scope).status_code == 200
    assert agent_api.get("/api/agent/status").json()["requests"]["limit"] is None


def test_budget_counts_each_intruder_payload(agent_api, scope):
    _set_policy(agent_api, budget={"max_requests": 5})
    body = {"request_text": f"GET /§a§ HTTP/1.1\nHost: 127.0.0.1:{scope.port}\n\n", "scheme": "http",
            "host": "127.0.0.1", "port": scope.port, "payload_sets": [["1", "2", "3", "4", "5", "6"]]}
    r = agent_api.post("/api/intruder/start", json=body)
    assert r.status_code == 429 and "needs 6" in r.json()["detail"]
    body["payload_sets"] = [["1", "2", "3"]]
    assert agent_api.post("/api/intruder/start", json=body).status_code == 200
    assert agent_api.get("/api/agent/status").json()["requests"]["used"] == 3


def test_rejected_call_is_refunded(agent_api, scope):
    r = agent_api.post("/api/repeater/send", json={"method": "GET", "url": "http://not-in-scope.example/"})
    assert r.status_code == 403
    assert agent_api.get("/api/agent/status").json()["requests"]["used"] == 0
    assert _audit(agent_api)[0]["decision"] == "blocked-scope"


def test_duration_budget(agent_api, scope):
    _set_policy(agent_api, budget={"max_duration_s": 1})
    assert _send(agent_api, scope).status_code == 200
    agentpolicy.get_run("agent-token").started -= 10
    r = _send(agent_api, scope)
    assert r.status_code == 429 and "max_duration_s" in r.json()["detail"]
    assert agent_api.get("/api/agent/status").status_code == 200      # the run can still look at its status


def test_concurrent_jobs_budget(agent_api, scope):
    _set_policy(agent_api, budget={"max_concurrent_jobs": 1})
    body = {"request_text": f"GET /§a§ HTTP/1.1\nHost: 127.0.0.1:{scope.port}\n\n", "scheme": "http",
            "host": "127.0.0.1", "port": scope.port, "payload_sets": [["1", "2", "3"]], "delay_ms": 3000}
    r1 = agent_api.post("/api/intruder/start", json=body)
    assert r1.status_code == 200
    r2 = agent_api.post("/api/intruder/start", json=body)
    assert r2.status_code == 429 and "max_concurrent_jobs" in r2.json()["detail"]
    agent_api.post(f"/api/intruder/cancel/{r1.json()['job_id']}")
    assert agent_api.post("/api/intruder/start", json=body).status_code == 200


# -- approval ---------------------------------------------------------------------------------
def test_ask_creates_pending_and_sends_nothing_until_approved(agent_api, scope):
    _set_policy(agent_api, approval={"unsafe_methods": "ask"})
    r = _send(agent_api, scope, "DELETE", "/item/1")
    assert r.status_code == 428
    j = r.json()
    assert j["status"] == "pending" and j["approval_id"] in j["detail"]
    aid = j["approval_id"]
    assert scope.requests == []
    # same call again while pending: same approval, still nothing sent
    assert _send(agent_api, scope, "DELETE", "/item/1").json()["approval_id"] == aid
    assert scope.requests == []
    pend = agent_api.human.get("/api/agent/approvals", params={"status": "pending"}).json()["approvals"]
    assert [p["id"] for p in pend] == [aid] and "DELETE" in pend[0]["what"] and pend[0]["why"]
    # the agent sees it (read-only) but cannot decide
    assert agent_api.get("/api/agent/status").json()["approvals"][0]["status"] == "pending"
    assert agent_api.post(f"/api/agent/approvals/{aid}/approve").status_code == 403
    assert agent_api.human.post(f"/api/agent/approvals/{aid}/approve").status_code == 200
    # a DIFFERENT call is not covered by the approval
    assert _send(agent_api, scope, "DELETE", "/item/2").status_code == 428
    assert scope.requests == []
    # the approved call goes through exactly once
    assert _send(agent_api, scope, "DELETE", "/item/1").status_code == 200
    assert len(scope.requests) == 1
    assert _send(agent_api, scope, "DELETE", "/item/1").status_code == 428
    decisions = [r["decision"] for r in _audit(agent_api)]
    assert "pending" in decisions and "allowed" in decisions


def test_denied_stays_denied(agent_api, scope):
    _set_policy(agent_api, approval={"unsafe_methods": "ask"})
    aid = _send(agent_api, scope, "PUT", "/a").json()["approval_id"]
    assert agent_api.human.post(f"/api/agent/approvals/{aid}/deny").status_code == 200
    for _ in range(2):
        r = _send(agent_api, scope, "PUT", "/a")
        assert r.status_code == 403 and "denied" in r.json()["detail"]
    assert scope.requests == []
    assert agent_api.human.post(f"/api/agent/approvals/{aid}/approve").status_code == 409   # decided is final
    assert _audit(agent_api)[0]["decision"] == "denied"


def test_methods_ask_by_default_allow_is_logged_deny_refuses(agent_api, scope):
    for m in ("DELETE", "PUT", "PATCH"):
        assert _send(agent_api, scope, m, "/p").status_code == 428          # default: ask, nothing sent
    assert scope.requests == []
    assert _send(agent_api, scope, "POST", "/p").status_code == 200
    _set_policy(agent_api, approval={"unsafe_methods": "allow"})
    assert _send(agent_api, scope, "PATCH", "/other").status_code == 200    # allow: sent and logged
    row = _audit(agent_api)[0]
    assert row["decision"] == "allowed" and "unsafe_method" in row["summary"]["categories"]
    _set_policy(agent_api, approval={"unsafe_methods": "deny"})
    r = _send(agent_api, scope, "DELETE", "/p")
    assert r.status_code == 403 and "Denied by agent policy" in r.json()["detail"]


def test_large_job_asks_above_threshold(agent_api, scope):
    _set_policy(agent_api, approval={"large_job_threshold": 3})
    body = {"request_text": f"GET /§a§ HTTP/1.1\nHost: 127.0.0.1:{scope.port}\n\n", "scheme": "http",
            "host": "127.0.0.1", "port": scope.port, "payload_sets": [["1", "2", "3", "4"]]}
    r = agent_api.post("/api/intruder/start", json=body)
    assert r.status_code == 428 and "large" in agent_api.human.get("/api/agent/approvals").json()["approvals"][0]["why"]
    assert scope.requests == []
    body["payload_sets"] = [["1", "2", "3"]]                              # at the threshold: fine
    assert agent_api.post("/api/intruder/start", json=body).status_code == 200


def test_race_asks_by_default(agent_api, scope):
    body = {"host": "127.0.0.1", "port": scope.port, "request": f"GET / HTTP/1.1\nHost: 127.0.0.1:{scope.port}\n\n",
            "count": 3}
    r = agent_api.post("/api/race/run", json=body)
    assert r.status_code == 428
    assert scope.requests == []


def test_exploit_server_write_modes(agent_api, scope):
    _set_policy(agent_api, approval={"exploit_write": "ask"})
    body = {"server": scope.origin, "html": "<b>x</b>", "action": "STORE"}
    assert agent_api.post("/api/poc/exploit-server", json=body).status_code == 428
    assert scope.requests == []


def test_policy_roundtrip_and_validation(agent_api):
    assert agent_api.human.post("/api/agent/policy", json={"approval": {"race": "bogus"}}).status_code == 400
    p = _set_policy(agent_api, approval={"large_job": "deny"}, budget={"max_requests": "12"})
    assert p["approval"]["race"] == "ask" and p["approval"]["large_job"] == "deny"
    assert p["budget"]["max_requests"] == 12
    assert config.load()["agent_policy"] == p


# -- audit ------------------------------------------------------------------------------------
def test_audit_redacts_secrets_and_exports_jsonl(agent_api, scope):
    secret = "SuperSecretSessionValue123"
    r = agent_api.post("/api/repeater/send", json={
        "method": "GET", "url": f"{scope.origin}/a?token={secret}&x=1",
        "headers": [["Cookie", f"session={secret}"], ["Authorization", f"Bearer {secret}"]]})
    assert r.status_code == 200
    _send(agent_api, scope, "GET", "/b")
    rows = _audit(agent_api)
    assert len(rows) == 2
    blob = json.dumps(rows)
    assert secret not in blob
    first = [r for r in rows if r["summary"].get("url", "").endswith("/a?token,x=*")]
    assert first and first[0]["run_id"] == "main:test-run" and first[0]["tool"] == "send_request"
    assert first[0]["requests"] == 1 and first[0]["status"] == 200 and first[0]["ts"] > 0
    assert "Cookie" in first[0]["summary"]["headers"]            # names only, never values
    jl = agent_api.human.get("/api/agent/audit", params={"format": "jsonl"})
    lines = [json.loads(x) for x in jl.text.splitlines()]
    assert len(lines) == 2 and lines[0]["id"] < lines[1]["id"] and secret not in jl.text
    assert "attachment" in jl.headers["content-disposition"]


def test_redact_helper():
    t = agentpolicy.redact("GET /\nCookie: a=b\nauthorization: Bearer abcdef123456\nx: y?api_key=zzz")
    assert "a=b" not in t and "abcdef123456" not in t and "zzz" not in t and "x: y" in t


def test_audit_table_in_db(agent_api, scope):
    _send(agent_api, scope)
    conn = db.connect()
    try:
        n = conn.execute("SELECT COUNT(*) FROM agent_audit WHERE run_id='main:test-run'").fetchone()[0]
    finally:
        conn.close()
    assert n == 1


def test_quiet_polling_not_audited(agent_api, scope):
    agent_api.get("/api/scope")
    agent_api.get("/api/flows", params={"limit": 1})
    assert _audit(agent_api) == []


# -- MCP side ---------------------------------------------------------------------------------
def test_mcp_client_uses_agent_token_and_run_id(monkeypatch):
    import blackwall.mcp_server as m
    from blackwall.mcp_tools import engine as mcp_engine
    monkeypatch.setenv("BLACKWALL_AGENT_TOKEN", "agent-tok")
    c = mcp_engine._client()
    assert c.headers["x-blackwall-token"] == "agent-tok"
    assert c.headers["x-blackwall-agent-run"] == m.RUN_ID and m.RUN_ID


def test_mcp_reports_pending_approval():
    import httpx
    from blackwall.mcp_tools import engine as mcp_engine
    resp = httpx.Response(428, json={"detail": "pending approval ab12: x", "approval_id": "ab12", "status": "pending"})
    with pytest.raises(RuntimeError, match=r"pending approval ab12.*approval_id=ab12"):
        mcp_engine._raise_for(resp)
    with pytest.raises(RuntimeError, match="429"):
        mcp_engine._raise_for(httpx.Response(429, json={"detail": "budget"}))


def test_mcp_has_no_approval_tool():
    import blackwall.mcp_server as m
    import asyncio
    names = {t.name for t in asyncio.run(m.mcp.list_tools())}
    assert "get_agent_status" in names
    assert not any("approv" in n or "policy" in n for n in names)
