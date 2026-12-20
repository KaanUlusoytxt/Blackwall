"""GET /api/tools/job/{id} read by an agent: an authz job's low-session header values and body CSRF token
values are returned as names only; a human (the UI) still gets the job as stored."""
from __future__ import annotations

import json

from blackwall import agentpolicy, mcp_server, security
from blackwall.web import app as appmod

SECRETS = ("LOWCOOKIEVALUE", "Bearer LOWTOKENVALUE", "CSRFHEADERVALUE", "BODYCSRFVALUE")


def _authz_job() -> dict:
    job = appmod._new_tool_job(
        "authz", low_headers=[("Cookie", "sid=LOWCOOKIEVALUE"), ("Authorization", "Bearer LOWTOKENVALUE"),
                              ("X-CSRF-Token", "CSRFHEADERVALUE")],
        low_body_csrf=[["_csrf", "BODYCSRFVALUE"]], unauth=True, enforce_regex="", replace=[], swap=False,
        low_strip=["cookie", "authorization", "x-csrf-token"], low_strip_rx="csrf", priv_strip=["cookie"],
        total=1, rows=[{"flow_id": 1, "method": "GET", "url": "https://a.test/x", "orig_status": 200,
                        "orig_len": 10, "orig_source": "resent", "priv_session": ["Cookie"],
                        "low": {"status": 403, "len": 5, "verdict": "enforced", "reason": "403",
                                "snippet": "no", "csrf_body": ["_csrf"]},
                        "unauth": None, "swap": None}])
    job["state"] = "done"
    return job


def _own(job: dict) -> dict:
    """The agent_api run started this job (an agent reads only its own jobs)."""
    agentpolicy.get_run(security.MAIN_AGENT_KEY).owned[job["id"]] = "tool"
    return job


def test_agent_gets_session_header_names_not_values(agent_api):
    job = _own(_authz_job())
    try:
        r = agent_api.get(f"/api/tools/job/{job['id']}")
        assert r.status_code == 200
        for s in SECRETS:
            assert s not in r.text
        d = r.json()
        assert d["low_headers"] == ["Cookie", "Authorization", "X-CSRF-Token"]
        assert d["low_body_csrf"] == ["_csrf"]
        assert d["rows"] == json.loads(json.dumps(job["rows"]))         # rows carry names only: unchanged
        # MCP's compact view of the agent's answer still works and carries no value either
        out = mcp_server._authz_compact(d)
        assert out["rows"][0]["low"]["verdict"] == "enforced" and out["summary"]["low"] == {"enforced": 1}
        for s in SECRETS:
            assert s not in json.dumps(out)
        # the stored job is not changed: the replays still need the values
        assert job["low_headers"][0] == ("Cookie", "sid=LOWCOOKIEVALUE")
        # the human (UI) reads the job as stored
        h = agent_api.human.get(f"/api/tools/job/{job['id']}").json()
        assert h["low_headers"][0] == ["Cookie", "sid=LOWCOOKIEVALUE"]
        assert h["low_body_csrf"] == [["_csrf", "BODYCSRFVALUE"]]
    finally:
        appmod.TOOL_JOBS.pop(job["id"], None)


def test_agent_reads_other_job_kinds_unchanged(agent_api):
    job = _own(appmod._new_tool_job("subdomains", domain="a.test", hosts=["x.a.test"], sources={}))
    try:
        d = agent_api.get(f"/api/tools/job/{job['id']}").json()
        assert d["hosts"] == ["x.a.test"] and "low_headers" not in d
    finally:
        appmod.TOOL_JOBS.pop(job["id"], None)
