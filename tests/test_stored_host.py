"""The host that is checked is the host that is contacted. History keeps the connected host in ``host`` while ``url``
holds the name of the Host header, and a replay goes to the URL; an absolute URL in a request line wins over the
target. run_authz's host mode is in test_split_findings.py."""
from __future__ import annotations

import contextlib
import json
from urllib.parse import quote

import pytest

from blackwall import agentpolicy, config, db, mcp_server, proof, security
from blackwall.mcp_tools import engine as mcp_engine

NAME = "localtest.example"          # in the engine's scope and the MCP allow-list; 127.0.0.1 is only in the scope
MARK = "<svg/onload=alert(81)>"


@pytest.fixture
def mcp(agent_api, monkeypatch):
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1", NAME]))
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(agent_api))
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", NAME)
    yield mcp_server
    config.save(before)


def _agent_key():
    return agentpolicy.owner_key(security.MAIN_AGENT_KEY, "main:test-run")


def _add(host, url_host, port, path, cookie="s=mine", body=b"ok"):
    """A flow of the agent's own, sent to ``host`` while its URL names ``url_host`` (a verbatim absolute-form request)."""
    conn = db.connect()
    tok = db.flow_owner.set(_agent_key())
    try:
        return db.insert_flow(conn, source="repeater", method="GET", scheme="http", host=host, port=port, path=path,
                              url=f"http://{url_host}:{port}{path}", http_version="HTTP/1.1",
                              req_headers=[("Host", f"{url_host}:{port}"), ("Cookie", cookie)], req_body=None,
                              status_code=200, reason="OK", resp_headers=[("Content-Type", "text/html")], resp_body=body)
    finally:
        db.flow_owner.reset(tok)
        conn.close()


def _xss_flows(host, url_host, port):
    a = _add(host, url_host, port, "/m?q=" + quote(MARK, safe=""), body=f"<p>{MARK}</p>".encode())
    b = _add(host, url_host, port, "/m?q=plain", body=b"<p>plain</p>")
    return a, {"kind": "replay_marker", "flow_id": a, "control_flow_id": b, "marker": MARK, "reflection": True}


def _finding(host, port, fid, p):
    return {"title": "t", "vuln_class": "xss", "url": f"http://{host}:{port}/m", "flow_ids": [fid], "evidence": "e",
            "confidence": "high", "proof": p}


def _stored(host, port, fid, p, status):
    f = _finding(host, port, fid, p) | {"host": host, "proof": proof.normalize(p), "impact": None, "reproduction": None}
    n = proof.insert(security.MAIN_AGENT_KEY, "main:test-run", f, "candidate", {"passed": False})
    proof.update_result(proof.get(n), status, {"passed": status == "proven", "reason": "", "replay_flow_ids": []})
    return n


# -- run_intruder ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("line, sets", [
    ("GET http://127.0.0.1:{port}/a?x=§1§ HTTP/1.1", ["1", "2"]),
    ("GET §/a§ HTTP/1.1", ["http://127.0.0.1:{port}/a"]),
])
def test_intruder_does_not_follow_an_absolute_request_line_to_another_host(mcp, wire, line, sets):
    text = line.format(port=wire.port) + f"\r\nHost: {NAME}\r\n\r\n"
    out = mcp.run_intruder(text, [[s.format(port=wire.port) for s in sets]], target=f"http://{NAME}:{wire.port}",
                           max_wait=10)
    assert wire.requests == []
    assert out["results"] and all("another host than the target" in r["error"] for r in out["results"]), out


def test_intruder_still_sends_an_absolute_request_line_of_the_target_itself(mcp, wire, monkeypatch):
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    text = f"GET http://127.0.0.1:{wire.port}/a?x=§1§ HTTP/1.1\r\nHost: 127.0.0.1:{wire.port}\r\n\r\n"
    out = mcp.run_intruder(text, [["1", "2"]], target=f"http://127.0.0.1:{wire.port}", max_wait=10)
    assert [r["status"] for r in out["results"]] == [200, 200] and len(wire.requests) == 2


def test_a_humans_intruder_keeps_the_absolute_request_line(api, wire):
    import time
    text = f"GET http://127.0.0.1:{wire.port}/a?x=§1§ HTTP/1.1\r\nHost: other.example\r\n\r\n"
    r = api.post("/api/intruder/start", json={"request_text": text, "scheme": "http", "host": "other.example",
                                              "payload_sets": [["1"]]})
    assert r.status_code == 200, r.text
    end = time.monotonic() + 10
    while api.get(f"/api/intruder/status/{r.json()['job_id']}").json()["state"] == "running" and time.monotonic() < end:
        time.sleep(0.05)
    assert len(wire.requests) == 1


# -- findings: record, verify, retest ----------------------------------------------------------------------
def test_a_finding_is_not_proven_with_flows_whose_url_names_another_host(mcp, wire, agent_api):
    fid, p = _xss_flows(NAME, "127.0.0.1", wire.port)
    r = agent_api.post("/api/agent/findings", json=_finding(NAME, wire.port, fid, p))
    assert wire.requests == []
    assert r.status_code == 400 and "names another host" in r.json()["detail"] and "127.0.0.1" not in r.text


def test_verify_and_retest_do_not_replay_to_another_host(mcp, wire):
    fid, p = _xss_flows(NAME, "127.0.0.1", wire.port)
    out = mcp.verify_finding(_stored(NAME, wire.port, fid, p, "candidate"))
    assert out["status"] == "candidate" and "names another host" in out["proof_result"]["reason"], out
    out = mcp.retest_finding(_stored(NAME, wire.port, fid, p, "proven"))
    assert out["verdict"] == "inconclusive" and "names another host" in out["reason"], out
    assert wire.requests == []


def test_a_flow_that_is_only_evidence_may_name_another_host(mcp, wire, agent_api):
    """Evidence is not replayed: a Host header test keeps its flow."""
    fid = _add(NAME, "127.0.0.1", wire.port, "/e")
    body = _finding(NAME, wire.port, fid, None)
    del body["proof"]
    r = agent_api.post("/api/agent/findings", json=body)
    assert r.status_code == 200 and r.json()["status"] == "candidate", r.text


def test_a_retest_never_borrows_the_session_of_another_name(mcp, wire, monkeypatch):
    """The session flow was sent to the finding's address but its cookies belong to the name in its URL."""
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    fid, p = _xss_flows("127.0.0.1", "127.0.0.1", wire.port)
    n = _stored("127.0.0.1", wire.port, fid, p, "proven")
    other = _add("127.0.0.1", NAME, wire.port, "/me", cookie="s=of-the-other-name")
    with pytest.raises(RuntimeError, match="never sent to another host"):
        mcp.retest_finding(n, session_from_flow_id=other)
    assert not any(b"of-the-other-name" in q for q in wire.requests)
    mine = _add("127.0.0.1", "127.0.0.1", wire.port, "/me", cookie="s=fresh")
    mcp.retest_finding(n, session_from_flow_id=mine)
    assert any(b"s=fresh" in q for q in wire.requests)         # the right one is used


def test_a_retest_session_flow_out_of_scope_is_as_absent_as_an_unknown_id(mcp, wire, agent_api):
    fid, p = _xss_flows("127.0.0.1", "127.0.0.1", wire.port)
    n = _stored("127.0.0.1", wire.port, fid, p, "proven")
    hidden = _add("127.0.0.1", "private.example", wire.port, "/me", cookie="s=private")
    r = agent_api.post(f"/api/agent/findings/{n}/retest", json={"session_from_flow_id": hidden})
    assert r.status_code == 404 and "private.example" not in json.dumps(r.json())
