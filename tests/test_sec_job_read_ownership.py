"""An agent token reads only the jobs it started: Intruder status / results and tool jobs (authz, probe,
subdomains), as for crawl / discovery jobs (security review before v1.0.0, finding E1). Before, any agent token
could read another run's or the human's job by id (the human's Intruder results: requests and responses)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from blackwall import agentpolicy, security
from blackwall.web import app as appmod, tool_routes


@pytest.fixture
def other_agent(agent_api):
    tok = security.mint_agent_token("other")["token"]
    c = TestClient(appmod.app, base_url="http://127.0.0.1:8000")
    c.headers["X-Blackwall-Token"] = tok
    yield c
    c.close()


@pytest.fixture
def jobs():
    tool = appmod._new_tool_job("authz", low_headers=[], rows=[], total=0)
    tool["state"] = "done"
    sub = appmod._new_tool_job("subdomains", domain="a.test", hosts=["x.a.test"], sources={})
    sub["state"] = "done"
    probe = appmod._new_tool_job("probe", phase="probe", live=0, entries=[], hosts=[])
    probe["state"] = "done"
    jid = "intrtestjob1"
    appmod.INTRUDER_JOBS[jid] = {"state": "done", "total": 1, "done": 1, "attack": "sniper", "grep_terms": [],
                                 "extract": [], "stopped": None, "results": [{"index": 0}],
                                 "responses": {0: "HTTP/1.1 200 OK\r\n\r\nHUMAN-SECRET"}, "requests": {0: "GET /"}}
    yield {"tool": tool["id"], "sub": sub["id"], "probe": probe["id"], "intruder": jid}
    for k in (tool["id"], sub["id"], probe["id"]):
        appmod.TOOL_JOBS.pop(k, None)
    appmod.INTRUDER_JOBS.pop(jid, None)


def _paths(j):
    return [f"/api/tools/job/{j['tool']}", f"/api/recon/subdomains/{j['sub']}", f"/api/recon/probe/{j['probe']}",
            f"/api/intruder/status/{j['intruder']}", f"/api/intruder/result/{j['intruder']}/0"]


def test_an_agent_cannot_read_jobs_it_did_not_start(agent_api, other_agent, jobs):
    for p in _paths(jobs) + ["/api/tools/job/nosuchjob", "/api/intruder/status/nosuchjob"]:
        for c in (agent_api, other_agent):
            r = c.get(p)
            assert r.status_code == 403, (p, r.status_code, r.text[:200])
            assert "HUMAN-SECRET" not in r.text
    for p in _paths(jobs):                            # the human (UI) still reads every job
        r = agent_api.human.get(p)
        assert r.status_code == 200, (p, r.text[:200])


def test_an_agent_reads_its_own_jobs(agent_api, other_agent, jobs):
    run = agentpolicy.get_run(security.MAIN_AGENT_KEY)
    run.owned.update({jobs["tool"]: "tool", jobs["sub"]: "tool", jobs["probe"]: "tool", jobs["intruder"]: "intruder"})
    for p in _paths(jobs):
        assert agent_api.get(p).status_code == 200, p
        assert other_agent.get(p).status_code == 403, p          # another token: still not its job


def test_find_subdomains_job_is_owned_by_the_token_that_started_it(agent_api, other_agent, monkeypatch):
    async def nothing(job):
        job["state"] = "done"
    monkeypatch.setattr(tool_routes, "_run_subdomains", nothing)      # no third-party lookups in a test
    from blackwall import config
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["*.example.com"]))
    try:
        r = agent_api.post("/api/recon/subdomains", json={"domain": "example.com"})
        assert r.status_code == 200, r.text
        jid = r.json()["job_id"]
        assert agent_api.get(f"/api/recon/subdomains/{jid}").status_code == 200
        assert agent_api.get(f"/api/tools/job/{jid}").status_code == 200
        assert other_agent.get(f"/api/recon/subdomains/{jid}").status_code == 403
    finally:
        config.save(before)
        appmod.TOOL_JOBS.pop(locals().get("jid", ""), None)
