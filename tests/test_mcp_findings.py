"""record_finding / list_findings / verify_finding: MCP tools over the engine's /api/agent/findings."""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from blackwall import mcp_server as m
from blackwall.mcp_tools import engine as mcp_engine


@pytest.fixture
def engine(monkeypatch):
    """Fake engine behind ``_client()``; ``calls`` records (method, path, query, body)."""
    calls: list = []
    state = {"reply": None}

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content else None
        calls.append((req.method, req.url.path, dict(req.url.params), body))
        if req.url.path == "/api/flows":
            return httpx.Response(200, json=[])
        if state["reply"] is not None and req.method == "POST":
            return state["reply"]
        if req.method == "GET":
            return httpx.Response(200, json={"findings": [
                {"id": 1, "title": "t", "vuln_class": "idor", "url": "https://app.test/x", "status": "candidate",
                 "confidence": "high", "flow_ids": [1], "evidence": "long text", "token_id": 9,
                 "proof": None, "proof_result": {"passed": False, "reason": "no proof given", "replay_flow_ids": []}}]})
        return httpx.Response(200, json={"id": 1, "status": "proven",
                                         "proof_result": {"passed": True, "reason": "ok", "replay_flow_ids": [5, 6]}})
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(mcp_engine, "_client", lambda: httpx.Client(base_url="http://engine", transport=transport))
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "app.test")
    return type("E", (), {"calls": calls, "state": state})


def _call(name, args):
    return asyncio.run(m.mcp.call_tool(name, args))


FINDING = {"title": "IDOR", "vuln_class": "idor", "url": "https://app.test/orders/2", "flow_ids": [3, 4],
           "evidence": "saw bob's order", "confidence": "high"}


def test_record_finding_posts_the_contract_body(engine):
    proof = {"kind": "replay_marker", "flow_id": 3, "marker": "bob-order", "control_flow_id": 4}
    out = m.record_finding(**FINDING, proof=proof, impact="read orders", reproduction="GET it")
    assert out["status"] == "proven" and out["proof_result"]["replay_flow_ids"] == [5, 6]
    method, path, _, body = engine.calls[-1]
    assert (method, path) == ("POST", "/api/agent/findings")
    assert body == {**FINDING, "proof": proof, "impact": "read orders", "reproduction": "GET it"}


def test_record_finding_omits_unset_optionals(engine):
    m.record_finding(**FINDING)
    assert engine.calls[-1][3] == FINDING


def test_record_finding_refuses_a_host_outside_the_allow_list(engine):
    with pytest.raises(ValueError, match="not in the allow-list"):
        m.record_finding(**{**FINDING, "url": "https://evil.test/x"})
    assert not [c for c in engine.calls if c[1] == "/api/agent/findings"]
    with pytest.raises(ToolError, match="not in the allow-list"):
        _call("record_finding", {**FINDING, "url": "https://evil.test/x"})


def test_engine_refusal_reaches_the_model(engine):
    engine.state["reply"] = httpx.Response(400, json={"detail": "proof.flow_id 99 is not a flow of this run"})
    with pytest.raises(ToolError) as ei:
        _call("record_finding", {**FINDING, "proof": {"kind": "oast", "flow_id": 99, "oast_id": "x"}})
    assert "proof.flow_id 99 is not a flow of this run" in str(ei.value)


def test_pending_approval_text_is_kept(engine):
    engine.state["reply"] = httpx.Response(409, json={"detail": "needs approval", "status": "pending", "approval_id": 7})
    with pytest.raises(ToolError, match="approval_id=7"):
        _call("verify_finding", {"id": 1})


def test_list_findings_passes_status_and_slims_the_rows(engine):
    out = m.list_findings(status="candidate")
    method, path, query, _ = engine.calls[-1]
    assert (method, path, query) == ("GET", "/api/agent/findings", {"status": "candidate"})
    row = out["findings"][0]
    assert row["proof_result"]["reason"] == "no proof given" and "evidence" not in row and "token_id" not in row
    m.list_findings()
    assert engine.calls[-1][2] == {}
    m.list_findings(status="proven", run="hunt-ab12")
    assert engine.calls[-1][2] == {"status": "proven", "run": "hunt-ab12"}


def test_verify_finding_posts_to_the_id(engine):
    out = m.verify_finding(1)
    assert engine.calls[-1][:2] == ("POST", "/api/agent/findings/1/verify")
    assert out["status"] == "proven"


@pytest.mark.parametrize("tool", ["verify_finding", "retest_finding"])
@pytest.mark.parametrize("hosts,id,why", [("other.test", 1, "not in the allow-list"), ("", 1, "is not set"),
                                          ("app.test", 7, "not one of your findings")])
def test_verify_and_retest_refuse_a_host_outside_the_allow_list(engine, monkeypatch, tool, hosts, id, why):
    """The finding was recorded while the list was another one: nothing is replayed."""
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", hosts)
    with pytest.raises(ToolError, match=why):
        _call(tool, {"id": id})
    assert not [c for c in engine.calls if c[0] == "POST"]
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "app.test")
    _call(tool, {"id": 1})
    assert engine.calls[-1][0] == "POST"


def test_docstrings_explain_the_proof_kinds():
    doc = m.record_finding.__doc__
    for k in ("replay_marker", "oast", "timing", "differential", "control_flow_id", "candidate", "verify_finding",
              "double_flow_id", "original_flow_id", "true_flow_ids", "false_flow_ids", "SLEEP(3)", "reflection", "BINDING", "A HUMAN must have started the OAST",
              "state_change", "action_flow_id", "control_action_flow_id", "check_flow_id", "reset_flow_id", "mass assignment",
              "state already changed", "ALWAYS follows the unsafe_methods", "at most 3 verifications",
              "YOU created with your own second test account", "never on real users", "answering 2xx before AND after",
              "not a csrf / token / nonce / state parameter", "a count or a time"):
        assert k in doc
    assert "regex" in doc and "no regex" in doc and "start an OAST session first" not in doc
    assert "cannot start" in m.check_oast.__doc__ and "first DNS label" in m.check_oast.__doc__


@pytest.mark.parametrize("wait_s, ends_after, asked, waited", [
    (45, 3, 5, 3.0),            # until the proof is through, then the answer
    (10, None, 11, 10.0),       # ... at most as long as asked for
    (9999, None, 46, 45.0),     # ... and never over the maximum
    (0, None, 1, 0.0), (-5, None, 1, 0.0), (float("nan"), None, 1, 0.0),
])
@pytest.mark.parametrize("status", [None, "proven"])
def test_list_findings_waits_for_a_proof_that_still_runs(monkeypatch, wait_s, ends_after, asked, waited, status):
    from types import SimpleNamespace
    from blackwall.mcp_tools import findings
    clock, calls = [100.0], []

    def handler(req):
        if req.url.path == "/api/flows":
            return httpx.Response(200, json=[])
        calls.append(1)
        runs = ends_after is None or len(calls) <= ends_after
        want = req.url.params.get("status")
        return httpx.Response(200, json={"findings": [f for f in [
            {"id": 1, "status": "candidate" if runs else "proven", "proof_result": {"state": "verifying"} if runs else {"passed": True}},
            {"id": 2, "status": "candidate", "proof_result": None}] if want in (None, f["status"])]})
    monkeypatch.setattr(mcp_engine, "_client", lambda: httpx.Client(base_url="http://engine", transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(findings, "time", SimpleNamespace(
        monotonic=lambda: clock[0], sleep=lambda s: clock.__setitem__(0, clock[0] + s)))
    out = m.list_findings(status=status, wait_s=wait_s)
    assert (len(calls), clock[0] - 100.0) == (asked, waited)
    rows = [(f["id"], f["status"]) for f in out["findings"]]
    first = (1, "candidate" if ends_after is None else "proven")
    assert rows == ([first, (2, "candidate")] if status is None else [first] if ends_after else [])
