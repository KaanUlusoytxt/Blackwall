"""The discovery tools of an unattended hunt: they stay on the one host, nothing of them outlives the run, and their
answers are short. 127.0.0.2 stands for another host that is IN the engine's scope: a hunt may not reach that one either."""
from __future__ import annotations

import contextlib
import json
import time
from types import SimpleNamespace

import httpx
import pytest

from blackwall import agentpolicy, hunt_agent as ha, proof, target
from blackwall.mcp_tools import discovery
from test_agent_containment import Srv, _set_scope
from test_agent_discovery import _clean, _crawl, _discover, _paths, _wait, lab, mcp_engine  # noqa: F401

OPENED = ("get_sitemap", "crawl", "discover_content", "get_target_job", "cancel_target_job")


def test_a_hunt_has_the_discovery_tools_and_the_prompt_names_each():
    for t in OPENED:
        assert t in ha.HUNT_BLACKWALL_TOOLS and ha.tool_allowed(f"mcp__blackwall__{t}") and t in ha.SYSTEM_PROMPT
        assert t not in ha.HUNT_DROPPED_BLACKWALL_TOOLS


# -- one host ----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["link", "redirect", "robots", "base", "form"])
def test_a_crawl_never_leaves_the_start_host_also_when_the_scope_holds_the_other_one(lab, name):  # noqa: F811
    _set_scope("127.0.0.1", "127.0.0.2")
    there = f"127.0.0.2:{lab.out.port}"
    here = lab.origin.removeprefix("http://")
    pages = {
        "link": "".join(f'<a href="{u}">x</a>' for u in (
            f"http://{there}/a", f"//{there}/b", f"\\\\{there}/c", f"http:\\\\{there}\\d", f"http://{here}@{there}/e",
            f"http://{there}\\@{here}/f", f"http://{there}#@{here}/g", f"HTTP://{there}/h", f"http:////{there}/i",
            f"http://2130706434:{lab.out.port}/j")) + f'<iframe src="http://{there}/k"></iframe><a href="/inside">in</a>',
        "base": f'<base href="http://{there}/"><a href="x">x</a><a href="{lab.origin}/inside">in</a>',
        "form": f'<form action="http://{there}/f"><input name="q"></form><a href="/inside">in</a>',
        "robots": '<a href="/inside">in</a>', "redirect": '<a href="/go">go</a><a href="/inside">in</a>'}

    def respond(req: bytes) -> bytes:
        path = req.split(b" ")[1].decode()
        if path == "/go":
            return Srv.reply(b"", "302 Found", f"Location: http://{there}/r\r\n")
        if path == "/robots.txt":
            return Srv.reply(f"Disallow: //{there}/p\nDisallow: http://{there}/q\nAllow: /\\{there}/s".encode(), extra="Content-Type: text/plain\r\n")
        return Srv.reply(pages[name].encode() if path == "/" else b"leaf", extra="Content-Type: text/html\r\n")
    lab.inn.respond = respond
    r = _crawl(lab.api, lab.origin + "/", max_pages=40, max_depth=3, robots=True, submit_get_forms=True, fetch_resources=True)
    assert _wait(lab.api, r.json()["job_id"])["state"] == "done"
    assert any(p.startswith("GET /inside ") for p in _paths(lab.inn)) and lab.out.hits == 0


def test_a_content_discovery_never_leaves_its_host(lab):  # noqa: F811
    _set_scope("127.0.0.1", "127.0.0.2")
    there = f"127.0.0.2:{lab.out.port}"
    lab.inn.respond = lambda req: Srv.reply(b"", "302 Found", f"Location: http://{there}{req.split(b' ')[1].decode()}\r\n")
    r = _discover(lab.api, lab.origin + "/", wordlist=None, extensions=[f"@{there}/"],
                  words=[f"http://{there}/a", f"//{there}/b", f"\\\\{there}\\c", f"@{there}/d", f"../../{there}/e", "x\r\nHost: y"])
    assert _wait(lab.api, r.json()["job_id"])["done"] == 12
    assert lab.inn.hits >= 10 and lab.out.hits == 0


def test_a_crawled_page_is_evidence_but_no_proof_until_it_is_sent_again(lab):  # noqa: F811
    job = _wait(lab.api, _crawl(lab.api, lab.origin + "/", max_pages=2, max_depth=1).json()["job_id"])
    fid, url = job["pages"][0]["flow_id"], job["pages"][0]["url"]
    body = {"title": "t", "vuln_class": "xss", "url": url, "flow_ids": [fid], "evidence": "e", "confidence": "low"}
    assert lab.api.post("/api/agent/findings", json=body).json()["status"] == "candidate"
    r = lab.api.post("/api/agent/findings", json=body | {"proof": {"kind": "timing", "flow_id": fid, "double_flow_id": fid,
                                                                   "baseline_flow_id": fid, "min_delay_s": 1}})
    assert r.status_code == 400 or r.json()["status"] == "candidate"
    with pytest.raises(proof.ProofError, match="not a request this run sent"):
        proof.goal.check(lab.origin + "/", fid, "some text", None, "agent-token|main:test-run", lambda end: ([], False))


# -- nothing outlives the run ------------------------------------------------------------------------------------
@pytest.fixture
def slow_crawl(lab, monkeypatch):  # noqa: F811
    """A crawl of a minted token that would go on for a long time, and the runner's own client for that token."""
    lab.inn.respond = lambda req: Srv.reply(("".join(f'<a href="/{time.monotonic_ns()}{i}">x</a>' for i in range(9))).encode(),
                                            extra="Content-Type: text/html\r\n")
    tok = lab.human.post("/api/agent/tokens", json={"label": "hunt"}).json()
    old = lab.api.headers["X-Blackwall-Token"]
    lab.api.headers["X-Blackwall-Token"] = tok["token"]
    monkeypatch.setattr(ha, "_engine_client", lambda env=None: ("", contextlib.nullcontext(lab.api)))
    jid = _crawl(lab.api, lab.origin + "/", max_pages=300, max_depth=9, delay_ms=50).json()["job_id"]
    yield SimpleNamespace(jid=jid, lab=lab, old=old)
    lab.human.delete(f"/api/agent/tokens/{tok['id']}")


def test_a_crawl_is_stopped_when_the_run_is_over(slow_crawl):
    lab, jid = slow_crawl.lab, slow_crawl.jid  # noqa: F811
    assert lab.api.get("/api/agent/status").json()["running_jobs"] == [{"kind": "target", "id": jid}]
    assert ha.stop_jobs() == 1
    assert _wait(lab.api, jid)["state"] == "cancelled"
    time.sleep(0.3)                                     # (what was on the wire)
    hits = lab.inn.hits
    time.sleep(0.6)
    assert lab.inn.hits == hits and "running_jobs" not in lab.api.get("/api/agent/status").json() and ha.stop_jobs() == 0


def test_jobs_of_a_shared_token_are_left_alone(slow_crawl):
    lab = slow_crawl.lab  # noqa: F811
    lab.api.headers["X-Blackwall-Token"] = slow_crawl.old
    jid = _crawl(lab.api, lab.origin + "/", max_pages=300, max_depth=9, delay_ms=50).json()["job_id"]
    assert ha.stop_jobs() == 0 and lab.api.get(f"/api/target/job/{jid}").json()["state"] == "running"
    lab.api.post(f"/api/target/job/{jid}/cancel")


def test_the_goal_check_says_how_to_stop_a_running_crawl(slow_crawl):
    lab = slow_crawl.lab  # noqa: F811
    d = lab.api.post("/api/agent/goal", json={"target": lab.origin + "/", "text": "secret text", "flow_ids": [1]}).json()
    assert d["ok"] is False and "cancel_target_job" in d["reason"]


def test_stop_jobs_never_raises(monkeypatch):
    monkeypatch.setattr(ha, "fetch_engine_status", lambda env=None, report=False: {"run_id": "run-1", "running_jobs": [
        {"kind": "target", "id": "a"}, {"kind": "new", "id": "b"}, "x"]})

    def down(req):
        raise httpx.ConnectError("gone")
    monkeypatch.setattr(ha, "_engine_client", lambda env=None: ("", httpx.Client(base_url="http://e", transport=httpx.MockTransport(down))))
    assert ha.stop_jobs() == 0
    for status in ({}, {"running_jobs": None}, {"running_jobs": []}):
        monkeypatch.setattr(ha, "fetch_engine_status", lambda env=None, report=False, s=status: s)
        assert ha.stop_jobs() == 0


# -- a target that does not answer any more ----------------------------------------------------------------------
def _job(kind, origin, **kw):
    base = {"kind": kind, "created": 0, "state": "running", "done": 0, "_next": 0.0, "_busy": 0, "concurrency": 1, "delay_ms": 0,
            "timeout": 2.0, "verify_tls": False, "robots": False}
    return base | ({"start_url": origin + "/", "max_pages": 200, "max_depth": 3, "exclude": "", "fetch_resources": False,
                    "submit_get_forms": False, "pages": [], "queued": 0, "skipped": 0} if kind == "crawl" else
                   {"base_url": origin + "/", "words": [f"w{i}" for i in range(60)], "extensions": [""], "recursion": 0,
                    "total": 60, "hits": [], "errors": [], "baselines": {}}) | kw


@pytest.mark.parametrize("kind", ["crawl", "discover"])
def test_a_job_ends_when_nobody_listens_any_more(lab, kind):  # noqa: F811
    import asyncio

    def respond(req: bytes) -> bytes:
        if lab.inn.hits >= 3:
            with contextlib.suppress(OSError):
                lab.inn.sock.shutdown(2)
            lab.inn.close()
        return Srv.reply("".join(f'<a href="/p{i}">x</a>' for i in range(60)).encode(), "200 OK", "Content-Type: text/html\r\n")
    lab.inn.respond = respond
    job = _job(kind, lab.origin)
    asyncio.run(getattr(target, "crawl" if kind == "crawl" else "discover")(job))
    assert job["state"] == "error" and "no answer 10 times in a row (ConnectError)" in job["error"]
    assert job["done"] < 20 and job["no_answer_in_a_row"] == target.SILENT_STOP


def test_single_resets_other_ports_and_refusals_of_blackwall_do_not_end_a_job():
    job = _job("discover", "http://app.test")
    for _ in range(30):
        target._no_answer(job, "http://app.test/.git", httpx.ReadError("reset"))                 # a filter's answer to a name
        target._no_answer(job, "http://app.test:9/", httpx.ConnectError("refused"))              # another port of the host
        target._no_answer(job, "http://app.test/", httpx.ConnectError("Blocked by Blackwall: agent traffic ..."))
    assert job["state"] == "running" and not job.get("no_answer_in_a_row")
    for _ in range(target.SILENT_STOP):
        target._no_answer(job, "http://app.test/a", httpx.ReadTimeout("slow"))
    assert job["state"] == "error"


# -- short answers -----------------------------------------------------------------------------------------------
def test_many_hits_are_cut_and_the_rare_ones_come_first():
    hits = [{"url": f"http://a/.ht{i}", "status": 403, "length": 9, "flow_id": i} for i in range(80)]
    hits.append({"url": "http://a/backup", "status": 200, "length": 77, "flow_id": 99})
    out = discovery._target_compact({"id": "j1", "kind": "discover", "state": "done", "done": 81, "base_url": "http://a/", "hits": hits})
    assert len(out["hits"]) == discovery.MAX_TARGET_ROWS == 50 and out["hits"][0]["url"] == "http://a/backup"
    assert out["hits_more"] == 31 and "get_target_job('j1', max_items=81)" in out["hint"]
    assert len(json.dumps(out)) < 6000
    few = discovery._target_compact({"id": "j1", "kind": "discover", "state": "done", "done": 2, "base_url": "http://a/", "hits": hits[-2:]})
    assert [h["flow_id"] for h in few["hits"]] == [79, 99] and "hint" not in few


def test_get_target_job_can_wait_for_the_end(mcp_engine, monkeypatch):  # noqa: F811
    from blackwall.mcp_tools import engine
    m, _calls = mcp_engine
    asked = []

    def handler(req):
        if "/job/" in req.url.path:
            asked.append(1)
        return httpx.Response(200, json={"kind": "crawl", "state": "running" if len(asked) < 3 else "done", "pages": []})
    monkeypatch.setattr(engine, "_client", lambda: httpx.Client(base_url="http://engine", transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(discovery, "time", SimpleNamespace(sleep=lambda s: None, monotonic=time.monotonic))
    assert m.get_target_job("abc123")["state"] == "running" and len(asked) == 1
    assert m.get_target_job("abc123", wait_s=45)["state"] == "done" and len(asked) == 3


def test_a_time_budget_that_is_over_ends_the_crawl(slow_crawl):
    lab, jid = slow_crawl.lab, slow_crawl.jid  # noqa: F811
    run = next(r for r in agentpolicy._runs.values() if jid in r.owned)
    run.started -= agentpolicy.effective_budget(run.id)["max_duration_s"] + 1
    assert agentpolicy.stop_overdue() == 1 and _wait(lab.api, jid)["state"] == "cancelled"
