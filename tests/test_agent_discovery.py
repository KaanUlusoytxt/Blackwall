"""Discovery tools for agents: site map, crawler, content discovery (engine rules + MCP tools).

The rules are enforced by the ENGINE for agent-token calls (agentpolicy + the target endpoints); a human's
crawl / discovery is unchanged. Every scope test asserts that the out-of-scope server got no request.
127.0.0.2 is "the out-of-scope host" next to the in-scope 127.0.0.1 (Linux loopback is a /8).
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from blackwall import agentpolicy, config, db, netguard, target
from test_agent_containment import Srv, _set_scope


# -- lab ------------------------------------------------------------------------------------------
def _paths(srv) -> list[str]:
    return [r.split(b"\r\n", 1)[0].decode("latin-1") for r in srv.requests]


def _site(out_port: int):
    """A small site: / links to in-scope pages, logout / delete links, an out-of-scope link and forms."""
    def respond(req: bytes) -> bytes:
        line = req.split(b"\r\n", 1)[0].decode("latin-1")
        method, path = line.split(" ")[:2]
        html = "text/html"
        if path == "/":
            body = (f'<a href="/a">a</a><a href="/b?x=1">b</a><a href="/logout">out</a>'
                    f'<a href="/account/delete">del</a><a href="/skipme">s</a>'
                    f'<a href="http://127.0.0.2:{out_port}/secret">ext</a>'
                    f'<form method="post" action="/post-form"><input name="q"></form>'
                    f'<form method="get" action="/search"><input name="q"></form>').encode()
        elif path in ("/a", "/b?x=1", "/logout", "/account/delete", "/skipme", "/admin", "/secret.bak") \
                or path.startswith("/search") or re.fullmatch(r"/p\d+", path):   # not every /p...: a random name may start with p
            body = f'<a href="/p{len(path)}">more</a> page {path}'.encode()
        else:
            return Srv.reply(b"nope", "404 Not Found", "Content-Type: text/plain\r\n")
        return Srv.reply(body, extra=f"Content-Type: {html}\r\n")
    return respond


@pytest.fixture(autouse=True)
def _clean():
    db.init_db()
    conn = db.connect()
    target.init(conn)
    mark = conn.execute("SELECT COALESCE(MAX(id), 0) FROM flows").fetchone()[0]
    conn.close()
    yield
    conn = db.connect()
    conn.execute("DELETE FROM flows WHERE id > ?", (mark,))
    conn.execute("DELETE FROM discovered")
    conn.execute("DELETE FROM target_meta")
    conn.close()


@pytest.fixture
def lab(agent_api):
    out = Srv("127.0.0.2")
    inn = Srv("127.0.0.1", _site(out.port))
    _set_scope("127.0.0.1")
    from fastapi.testclient import TestClient
    from blackwall.web.app import app
    from conftest import TOKEN
    # a human client whose event loop stays up (the crawl / discovery job is a task on it)
    with TestClient(app, base_url="http://127.0.0.1:8000") as human:
        human.headers["X-Blackwall-Token"] = TOKEN
        from blackwall import security
        agent_api.headers["X-Blackwall-Token"] = security.agent_token()     # (startup wrote a new one)
        yield SimpleNamespace(api=agent_api, human=human, inn=inn, out=out, origin=f"http://127.0.0.1:{inn.port}")
    inn.close()
    out.close()


def _wait(client, job_id: str, timeout: float = 20.0) -> dict:
    end = time.time() + timeout
    while time.time() < end:
        r = client.get(f"/api/target/job/{job_id}")
        assert r.status_code == 200, r.text
        job = r.json()
        if job["state"] != "running":
            return job
        time.sleep(0.1)
    raise AssertionError("job did not finish")


def _crawl(api, start, **kw):
    return api.post("/api/target/crawl", json={"start_url": start, "robots": False, **kw})


def _used(api) -> int:
    return api.get("/api/agent/status").json()["requests"]["used"]


def _audit(api) -> list[dict]:
    return api.human.get("/api/agent/audit", params={"limit": 200}).json()["audit"]


def _set_policy(api, **kw):
    r = api.human.post("/api/agent/policy", json=kw)
    assert r.status_code == 200, r.text


# -- crawler: scope, exclusions, forms -------------------------------------------------------------
def test_agent_crawl_visits_in_scope_pages_only(lab):
    r = _crawl(lab.api, lab.origin + "/", max_pages=50, max_depth=2, submit_get_forms=True)
    assert r.status_code == 200, r.text
    job = _wait(lab.api, r.json()["job_id"])
    assert job["state"] == "done"
    seen = _paths(lab.inn)
    assert "GET / HTTP/1.1" in seen and "GET /a HTTP/1.1" in seen and "GET /b?x=1 HTTP/1.1" in seen
    assert any(p.startswith("GET /search?q=") for p in seen)        # GET form: the existing behaviour
    assert lab.out.hits == 0                                         # the out-of-scope link: 0 requests
    assert not any("logout" in p or "delete" in p for p in seen)    # default exclusion
    assert all(p.startswith("GET ") for p in seen)                  # never a POST (a form action is a plain link)
    assert len(seen) <= 50
    # the crawler's flows belong to the agent (its context reached the background task)
    conn = db.connect()
    owners = {r[0] for r in conn.execute("SELECT owner FROM flows WHERE source='crawler'")}
    conn.close()
    assert owners and all(o and o.startswith("agent-token") for o in owners), owners


def test_agent_context_is_set_inside_the_background_crawl(lab, monkeypatch):
    """Every request of an agent crawl is made with netguard.agent_ctx set (strict scope + internal-address
    guard at connect time), although the crawl runs in its own asyncio task."""
    seen: list[bool] = []
    real = target._fetch

    async def spy(client, tool, url, verify_tls):
        seen.append(bool(netguard.agent_ctx.get()))
        return await real(client, tool, url, verify_tls)
    monkeypatch.setattr(target, "_fetch", spy)
    job = _wait(lab.api, _crawl(lab.api, lab.origin + "/", max_pages=5, max_depth=1).json()["job_id"])
    assert job["done"] >= 2 and seen and all(seen)
    seen.clear()
    h = lab.human.post("/api/target/crawl", json={"start_url": lab.origin + "/", "max_pages": 3, "robots": False})
    _wait(lab.human, h.json()["job_id"])
    assert seen and not any(seen)                                   # a human crawl: human rules


@pytest.mark.parametrize("when", ["before the next page is judged", "after it was judged"])
def test_agent_crawl_uses_strict_scope_for_every_request(lab, monkeypatch, when):
    """The scope is re-checked (strictly) for every request of the running job: when the human turns the
    scope OFF mid-crawl (for a human that means everything is in scope) the agent's crawl sends nothing more, and the job
    says why, wherever the change meets it: between two pages, or between the judgement of a page and its request."""
    def scope_off():
        config.save(dict(config.load(), scope_enabled=False))
    if when.startswith("before"):
        answer = lab.inn.respond
        lab.inn.respond = lambda req: (scope_off(), answer(req))[1]             # while the start page is on its way
    else:
        paced, real = [], target._pace

        async def pace(job, lock):                      # the last thing before the request
            await real(job, lock)
            paced.append(1)
            if len(paced) == 2:
                scope_off()
        monkeypatch.setattr(target, "_pace", pace)
    r = _crawl(lab.api, lab.origin + "/", max_pages=20, max_depth=3, concurrency=1)
    assert r.status_code == 200, r.text
    job = _wait(lab.human, r.json()["job_id"], timeout=30)
    assert lab.inn.hits == 1, _paths(lab.inn)
    errors = [p["error"] for p in job["pages"] if p.get("error")]
    assert set(job["skipped_by_policy"]) == {"out_of_scope"}, job
    if when.startswith("before"):
        assert not errors and job["done"] == 1
    else:
        assert len(errors) == 1 and errors[0].startswith("OutOfScope: "), errors
    # a human crawl in the same situation goes on (scope off = everything in scope for a human)
    n = lab.inn.hits
    h = lab.human.post("/api/target/crawl", json={"start_url": lab.origin + "/", "max_pages": 3, "robots": False})
    _wait(lab.human, h.json()["job_id"])
    assert lab.inn.hits > n


def test_agent_exclude_cannot_remove_the_default(lab):
    for exclude in ("", "skipme"):
        lab.inn.requests.clear()
        r = _crawl(lab.api, lab.origin + "/", max_pages=30, max_depth=1, exclude=exclude)
        assert r.status_code == 200, r.text
        job = _wait(lab.api, r.json()["job_id"])
        seen = _paths(lab.inn)
        assert not any("logout" in p or "delete" in p for p in seen), (exclude, seen)
        assert ("skipme" in " ".join(seen)) == (exclude == ""), seen
        assert job["skipped"] >= 2
    # a regex is not accepted from an agent (it would run in the engine): literal terms only
    for bad in ("(a+)+$", ".*", "x|(?i)y", "a b"):
        r = _crawl(lab.api, lab.origin + "/", max_pages=5, exclude=bad)
        assert r.status_code == 400 and "literal terms" in r.json()["detail"], (bad, r.text)


def test_agent_crawl_refusals_and_human_unchanged(lab):
    before = lab.inn.hits
    cases = [({"js": True}, "browser crawler"), ({"submit_post_forms": True}, "POST forms"),
             ({"max_pages": agentpolicy.AGENT_MAX_CRAWL_PAGES + 1}, "at most 300"),
             ({"login_url": lab.origin + "/login", "username": "u", "password": "p"}, "browser crawler")]
    for extra, why in cases:
        r = _crawl(lab.api, lab.origin + "/", **extra)
        assert r.status_code == 400 and why in r.json()["detail"], (extra, r.text)
    assert lab.inn.hits == before and lab.out.hits == 0
    assert _used(lab.api) == 0
    denied = [a for a in _audit(lab.api) if a["tool"] == "crawl"]
    assert len(denied) == len(cases) and all(a["decision"] == "denied" for a in denied)
    # the engine checks again by itself (a call that reached it without the policy, e.g. a future route)
    from blackwall.web import app as eng
    with pytest.raises(Exception) as exc:
        token = netguard.agent_ctx.set(True)
        try:
            asyncio.run(eng.api_crawl(eng.CrawlIn(start_url=lab.origin + "/", js=True)))
        finally:
            netguard.agent_ctx.reset(token)
    assert getattr(exc.value, "status_code", None) == 400
    # human: unchanged (300+ pages, POST-form flag, empty exclude = no exclusion)
    h = lab.human
    r = h.post("/api/target/crawl", json={"start_url": lab.origin + "/", "max_pages": 301, "max_depth": 1,
                                         "exclude": "", "robots": False, "submit_post_forms": True})
    assert r.status_code == 200, r.text
    _wait(h, r.json()["job_id"])
    assert any("logout" in p for p in _paths(lab.inn))
    r = h.post("/api/target/crawl", json={"start_url": lab.origin + "/", "js": True})
    assert r.status_code != 400                                     # the browser crawl is still the human's


def test_agent_crawl_start_url_matching_the_exclusion_is_refused(lab):
    for start, extra in ((lab.origin + "/logout", {}), (lab.origin + "/account/delete", {}),
                         (lab.origin + "/skipme", {"exclude": "skipme"})):
        r = _crawl(lab.api, start, max_pages=5, **extra)
        assert r.status_code == 400 and "start_url matches the crawl exclusion" in r.json()["detail"], (start, r.text)
    assert lab.inn.hits == 0 and _used(lab.api) == 0
    # the engine checks again by itself
    from blackwall.web import app as eng
    token = netguard.agent_ctx.set(True)
    try:
        with pytest.raises(Exception) as exc:
            asyncio.run(eng.api_crawl(eng.CrawlIn(start_url=lab.origin + "/logout")))
    finally:
        netguard.agent_ctx.reset(token)
    assert getattr(exc.value, "status_code", None) == 400
    # human: unchanged
    r = lab.human.post("/api/target/crawl", json={"start_url": lab.origin + "/logout", "max_pages": 1,
                                                  "robots": False})
    assert r.status_code == 200, r.text
    _wait(lab.human, r.json()["job_id"])
    assert "GET /logout HTTP/1.1" in _paths(lab.inn)


def test_agent_crawl_budget(lab):
    _set_policy(lab.api, budget={"max_requests": 10})
    r = _crawl(lab.api, lab.origin + "/", max_pages=20)
    assert r.status_code == 429 and "needs 20" in r.json()["detail"], r.text
    assert lab.inn.hits == 0                                        # refused before anything was sent
    r = _crawl(lab.api, lab.origin + "/", max_pages=4, max_depth=3, concurrency=4)
    assert r.status_code == 200, r.text
    _wait(lab.api, r.json()["job_id"])
    assert _used(lab.api) == 4 and lab.inn.hits <= 4                # never more than max_pages, even concurrently
    # robots.txt is one request more
    r = _crawl(lab.api, lab.origin + "/", max_pages=6, robots=True)
    assert r.status_code == 429 and "needs 7" in r.json()["detail"], r.text


def test_crawl_never_exceeds_max_pages_with_concurrency(lab):
    h = lab.human
    r = h.post("/api/target/crawl", json={"start_url": lab.origin + "/", "max_pages": 3, "max_depth": 5,
                                         "concurrency": 10, "robots": False, "exclude": ""})
    _wait(h, r.json()["job_id"])
    assert lab.inn.hits == 3, _paths(lab.inn)


def test_agent_crawl_out_of_scope_start_is_refused(lab):
    r = _crawl(lab.api, f"http://127.0.0.2:{lab.out.port}/", max_pages=5)
    assert r.status_code == 403
    assert lab.out.hits == 0 and _used(lab.api) == 0


@pytest.fixture
def macro_rule():
    """A session rule for the crawler / discovery on 127.0.0.1 whose macro step goes to ``host:port``."""
    from blackwall import session
    made: list[int] = []

    def make(host: str, port: int) -> None:
        m = session.normalize_macro({"name": "login", "steps": [{
            "scheme": "http", "host": host, "port": port,
            "request_text": f"GET /macro-step HTTP/1.1\r\nHost: {host}\r\n\r\n"}]})
        conn = db.connect()
        made.append(db.macro_save(conn, m))
        conn.close()
        cfg = config.load()
        config.save(dict(cfg, session={**cfg["session"], "rules": [
            {"name": "r", "tools": ["crawler", "discovery"], "hosts": ["127.0.0.1"], "macro_id": made[-1],
             "when": "always"}]}))
    yield make
    conn = db.connect()
    for mid in made:
        db.macro_delete(conn, mid)
    conn.close()


def test_agent_job_macro_steps_use_the_strict_scope(lab, macro_rule, monkeypatch):
    """A session-rule macro run for an agent's crawl judges its steps by the STRICT scope. With an upstream
    proxy the connect-time check does not see the target (simulated: netguard exempts every endpoint), so
    when the human turns the scope off mid-crawl, the macro's out-of-scope step must still not be sent."""
    macro_rule("127.0.0.2", lab.out.port)
    monkeypatch.setattr(netguard, "_exempt", lambda host, port: True)
    r = _crawl(lab.api, lab.origin + "/", max_pages=20, max_depth=3, delay_ms=600, concurrency=1)
    assert r.status_code == 200, r.text
    end = time.time() + 5
    while lab.inn.hits < 1 and time.time() < end:
        time.sleep(0.01)
    config.save(dict(config.load(), scope_enabled=False))
    _wait(lab.human, r.json()["job_id"], timeout=30)
    assert lab.out.hits == 0, _paths(lab.out)
    # a human's macro: unchanged (scope off = everything in scope for a human)
    from blackwall import session
    conn = db.connect()
    macro = db.macro_get(conn, db.macro_list(conn)[-1]["id"])
    conn.close()
    assert session.run_macro(macro)["steps"][0]["status"] is not None and lab.out.hits == 1


def test_agent_macro_steps_are_charged_to_the_budget(lab, macro_rule):
    """A session-rule macro run for an agent's crawl sends requests of its own: each one counts against the
    agent's request budget (before: a 3-page crawl was charged 3 while 6 requests reached the target)."""
    macro_rule("127.0.0.1", lab.inn.port)
    job = _wait(lab.api, _crawl(lab.api, lab.origin + "/", max_pages=3, max_depth=1, concurrency=1).json()["job_id"])
    assert job["state"] == "done" and all(p["error"] is None for p in job["pages"]), job["pages"]
    assert lab.inn.hits == 6, _paths(lab.inn)                       # 3 pages + 3 macro steps
    assert _used(lab.api) == lab.inn.hits
    rows = [a for a in _audit(lab) if a["tool"] == "session_macro"]
    assert sum(a["requests"] for a in rows) == 3 and all(a["decision"] == "allowed" for a in rows)


def test_agent_macro_step_over_budget_is_not_sent(lab, macro_rule):
    """When the budget is spent, a macro step is not sent and the crawl says why (no silent pass); the page
    behind it is not fetched with a half-done login, and the request it was charged for up front is given back
    (before: the counter kept it, one too many per refused page). A human's crawl with the same rule is unchanged."""
    macro_rule("127.0.0.1", lab.inn.port)
    _set_policy(lab, budget={"max_requests": 4})
    job = _wait(lab.api, _crawl(lab.api, lab.origin + "/", max_pages=3, max_depth=1, concurrency=1).json()["job_id"])
    # the crawl is charged 3 up front; the first macro step takes the 4th request; the second page's macro step
    # does not fit (that page is not sent: its request is refunded), so the third page's macro step fits again
    assert lab.inn.hits == 4, _paths(lab.inn)                       # 2 x (macro step + page)
    assert _used(lab.api) == lab.inn.hits                           # counted exactly: no unsent request kept
    errors = [p["error"] for p in job["pages"] if p["error"]]
    assert len(errors) == 1 and all("Agent budget exceeded" in e and "not sent" in e for e in errors), job["pages"]
    rows = [a for a in _audit(lab) if a["tool"] == "session_macro"]
    assert any(a["decision"] == "blocked-budget" for a in rows)
    # human: no budget, macro runs before every page
    before = lab.inn.hits
    h = lab.human.post("/api/target/crawl", json={"start_url": lab.origin + "/", "max_pages": 3, "max_depth": 1,
                                                  "concurrency": 1, "robots": False})
    hjob = _wait(lab.human, h.json()["job_id"])
    assert all(p["error"] is None for p in hjob["pages"]) and lab.inn.hits - before == 6
    assert _used(lab.api) == 4


def _repeater_rule(macro_rule, port: int, **rule) -> None:
    macro_rule("127.0.0.1", port)
    cfg = config.load()
    rules = [dict(r, tools=["repeater"], **rule) for r in cfg["session"]["rules"]]
    config.save(dict(cfg, session={**cfg["session"], "rules": rules}))


def test_agent_send_request_refused_macro_refunds_the_request(lab, macro_rule):
    """send_request is charged 1 up front; when the macro before it does not fit the budget, neither is sent and
    the 1 is given back (before: used stayed 1 with nothing sent)."""
    _repeater_rule(macro_rule, lab.inn.port)
    _set_policy(lab, budget={"max_requests": 1})
    raw = f"GET /a HTTP/1.1\r\nHost: 127.0.0.1:{lab.inn.port}\r\n\r\n"
    r = lab.api.post("/api/repeater/send", json={"raw": raw, "target": lab.origin})
    assert r.status_code == 200 and "Agent budget exceeded" in (r.json()["error"] or ""), r.text
    assert lab.inn.hits == 0 and _used(lab.api) == 0


def test_agent_invalid_session_retry_is_charged(lab, macro_rule):
    """An "invalid session" rule re-sends the tool's request after its macro: that retry is a request of its own
    and is charged (before: 3 requests reached the target, 2 were counted)."""
    _repeater_rule(macro_rule, lab.inn.port, when="invalid", invalid_where="status", invalid_regex="^404$")
    raw = f"GET /missing HTTP/1.1\r\nHost: 127.0.0.1:{lab.inn.port}\r\n\r\n"
    r = lab.api.post("/api/repeater/send", json={"raw": raw, "target": lab.origin})
    assert r.status_code == 200 and r.json()["error"] is None, r.text
    assert lab.inn.hits == 3, _paths(lab.inn)                        # request, macro step, retry
    assert _used(lab.api) == 3
    assert any(a["tool"] == "session_retry" and a["requests"] == 1 for a in _audit(lab))
    # over budget the retry is not sent and the call says why
    _set_policy(lab, budget={"max_requests": 5})                     # used 3: request 4 + macro 5, retry 6 refused
    r = lab.api.post("/api/repeater/send", json={"raw": raw, "target": lab.origin})
    assert "Agent budget exceeded" in (r.json()["error"] or "") and lab.inn.hits == 5 and _used(lab.api) == 5


def test_agent_send_request_macro_is_charged(lab, macro_rule):
    """The synchronous path (send_request -> Repeater, session rule for 'repeater') charges the macro too."""
    macro_rule("127.0.0.1", lab.inn.port)
    cfg = config.load()
    rules = [dict(r, tools=["repeater"]) for r in cfg["session"]["rules"]]
    config.save(dict(cfg, session={**cfg["session"], "rules": rules}))
    raw = f"GET /a HTTP/1.1\r\nHost: 127.0.0.1:{lab.inn.port}\r\n\r\n"
    r = lab.api.post("/api/repeater/send", json={"raw": raw, "target": lab.origin})
    assert r.status_code == 200 and r.json()["error"] is None, r.text
    assert lab.inn.hits == 2 and _used(lab.api) == 2


# -- content discovery ---------------------------------------------------------------------------
def _discover(api, base, **kw):
    return api.post("/api/target/discover", json={"base_url": base, "robots": False, **kw})


def test_agent_discovery_runs_and_is_charged(lab):
    r = _discover(lab.api, lab.origin + "/", wordlist=None, words=["admin", "nothing"], extensions=["bak"])
    assert r.status_code == 200, r.text
    job = _wait(lab.api, r.json()["job_id"])
    assert [h["url"] for h in job["hits"]] == [lab.origin + "/admin"]
    assert lab.inn.hits == 2 * 2 + 2                                # words x (bare + .bak) + a baseline for each
    assert all(p.startswith("GET ") for p in _paths(lab.inn))
    assert _used(lab.api) == 6
    assert lab.out.hits == 0


def test_agent_discovery_limits_and_human_unchanged(lab):
    common = len(target.load_wordlist("common"))
    n_ext = agentpolicy.AGENT_MAX_DISCOVERY // common          # common x (n_ext + 1) > 2000
    cases = [({"extensions": [f"e{i}" for i in range(n_ext)]}, "at most 2000"),
             ({"wordlist": "params"}, "built-in wordlists"),
             ({"wordlist": "../../etc/passwd"}, "unknown wordlist"),
             ({"wordlist": None, "words": [f"w{i}" for i in range(201)]}, "at most 200 extra words"),
             ({"recursion": 1}, "recursion"),
             ({"robots": True}, "robots"),
             ({"wordlist": None, "words": ["x" * 101]}, "at most 100 characters")]
    for extra, why in cases:
        r = _discover(lab.api, lab.origin + "/", **extra)
        assert r.status_code == 400 and why in r.json()["detail"], (extra, r.text)
    assert lab.inn.hits == 0 and _used(lab.api) == 0
    # out of scope
    r = _discover(lab.api, f"http://127.0.0.2:{lab.out.port}/", wordlist=None, words=["admin"])
    assert r.status_code == 403 and lab.out.hits == 0
    # the largest allowed job passes the policy (it needs approval as a large job by default)
    r = _discover(lab.api, lab.origin + "/", extensions=[f"e{i}" for i in range(n_ext - 1)])
    assert r.status_code == 428, r.text
    assert lab.inn.hits == 0
    # human: own wordlist choice, recursion and robots still work
    r = lab.human.post("/api/target/discover", json={"base_url": lab.origin + "/", "wordlist": "params",
                                                          "words": ["admin"], "recursion": 1, "robots": True})
    assert r.status_code == 200, r.text
    _wait(lab.human, r.json()["job_id"])


# -- job ownership -------------------------------------------------------------------------------
def test_agent_reads_and_cancels_only_its_own_target_jobs(lab):
    from test_agent_policy_r2 import _minted_client
    mine = _crawl(lab.api, lab.origin + "/", max_pages=3).json()["job_id"]
    _wait(lab.api, mine)
    assert lab.api.post(f"/api/target/job/{mine}/cancel").status_code == 200
    human_job = lab.human.post("/api/target/discover", json={"base_url": lab.origin + "/", "wordlist": None,
                                                                  "words": ["admin"], "robots": False}).json()["job_id"]
    _t, other = _minted_client(lab.api.human, "other")
    other_job = other.post("/api/target/crawl", json={"start_url": lab.origin + "/", "max_pages": 2,
                                                      "robots": False}).json()["job_id"]
    answers = set()
    for jid in (human_job, other_job, "000000000000"):
        r1 = lab.api.get(f"/api/target/job/{jid}")
        r2 = lab.api.post(f"/api/target/job/{jid}/cancel")
        assert r1.status_code == 403 and r2.status_code == 403
        answers.add((r1.text, r2.text))
    assert len(answers) == 1                         # someone else's job and an unknown id: the same answer
    assert other.get(f"/api/target/job/{other_job}").status_code == 200
    assert lab.human.get(f"/api/target/job/{other_job}").status_code == 200
    # the job counts for max_concurrent_jobs / token end
    from blackwall.web import app as eng
    assert eng._agent_job_state("target", mine) == eng.TARGET_JOBS[mine]["state"]


def test_a_running_agent_job_is_never_dropped_from_the_job_table(lab):
    """Opening 21+ target jobs forgets old FINISHED jobs only: a running agent crawl stays known, so it still
    counts for max_concurrent_jobs, its owner can read it and the token's end cancels it."""
    from blackwall.web import app as eng
    r = _crawl(lab.api, lab.origin + "/", max_pages=20, max_depth=3, delay_ms=3000, concurrency=1)
    assert r.status_code == 200, r.text
    jid = r.json()["job_id"]
    assert eng.TARGET_JOBS[jid]["state"] == "running"
    eng.TARGET_JOBS[jid]["created"] = 0.0                         # the oldest job in the table
    for _ in range(30):                                             # many newer, finished jobs
        eng.TARGET_JOBS[eng._new_job("crawl", pages=[])]["state"] = "done"
    assert jid in eng.TARGET_JOBS and eng.TARGET_JOBS[jid]["state"] == "running"
    assert lab.api.get(f"/api/target/job/{jid}").status_code == 200
    assert lab.api.get("/api/agent/status").json()["concurrent_jobs"]["used"] == 1
    owner = next(k for k, run in agentpolicy._runs.items() if jid in run.owned)
    assert agentpolicy.cancel_jobs(owner) == 1                      # what the token's end does
    assert eng.TARGET_JOBS[jid]["state"] == "cancelled"


def test_agent_target_job_delay_is_capped(lab):
    cap = agentpolicy.AGENT_MAX_DELAY_MS
    r = _crawl(lab.api, lab.origin + "/", max_pages=5, delay_ms=cap + 1)
    assert r.status_code == 400 and f"at most {cap} ms" in r.json()["detail"], r.text
    r = _discover(lab.api, lab.origin + "/", wordlist=None, words=["admin"], delay_ms=cap + 1)
    assert r.status_code == 400 and f"at most {cap} ms" in r.json()["detail"], r.text
    assert lab.inn.hits == 0 and _used(lab.api) == 0
    r = _discover(lab.api, lab.origin + "/", wordlist=None, words=["admin"], delay_ms=1)
    assert r.status_code == 200, r.text
    _wait(lab.api, r.json()["job_id"])
    # a human's delay is unchanged
    r = lab.human.post("/api/target/crawl", json={"start_url": lab.origin + "/", "max_pages": 1,
                                                  "delay_ms": cap + 1, "robots": False})
    assert r.status_code == 200, r.text
    _wait(lab.human, r.json()["job_id"])


# -- site map ------------------------------------------------------------------------------------
def _flow(host: str, path: str, body: bytes = b"") -> None:
    conn = db.connect()
    db.insert_flow(conn, source="proxy", method="GET", scheme="http", host=host, port=80, path=path,
                   url=f"http://{host}{path}", http_version="HTTP/1.1", req_headers=[], req_body=None,
                   status_code=200, reason="OK", resp_headers=[["Content-Type", "text/html"]], resp_body=body)
    conn.close()


def test_agent_sitemap_hides_out_of_scope_hosts(lab):
    _flow("127.0.0.1", "/in?id=1", b'<a href="http://127.0.0.2/leak-path">x</a><a href="/linked">y</a>')
    _flow("127.0.0.2", "/secret-path?token=abc", b'<a href="/other-secret">z</a>')
    human = lab.api.human.get("/api/sitemap").json()
    assert {"127.0.0.1", "127.0.0.2"} <= {h["host"] for h in human["hosts"]}
    agent = lab.api.get("/api/sitemap")
    assert agent.status_code == 200
    assert [h["host"] for h in agent.json()["hosts"]] == ["127.0.0.1"]
    nodes = {n["path"]: n for n in lab.api.get("/api/sitemap", params={"host": "127.0.0.1"}).json()["nodes"]}
    assert nodes["/in"]["requested"] and nodes["/in"]["params"] == ["id"] and not nodes["/linked"]["requested"]
    out = lab.api.get("/api/sitemap", params={"host": "127.0.0.2"}).json()
    none = lab.api.get("/api/sitemap", params={"host": "nothing.invalid"}).json()
    assert out["nodes"] == [] and {k: v for k, v in out.items() if k != "host"} == \
        {k: v for k, v in none.items() if k != "host"}
    text = json.dumps(out)
    assert "secret" not in text and "leak" not in text and text.count("127.0.0.2") == 1    # only the echoed input
    assert lab.api.human.get("/api/sitemap", params={"host": "127.0.0.2"}).json()["nodes"]   # human unchanged
    assert _used(lab.api) == 0
    tools = {a["tool"] for a in _audit(lab.api)}
    assert "get_sitemap" in tools


def test_agent_sitemap_shows_only_links_found_in_readable_responses(lab):
    """A link to the in-scope host seen in an OUT-of-scope response (e.g. a reset link in a webmail the human
    read) is not a site map node for an agent; the same link from an in-scope page is. Human: unchanged.
    Counts are taken relative to the links already recorded (earlier test files leave links to 127.0.0.1 in
    the shared database, e.g. the real-browser containment test's /frame link on an out-of-scope page)."""
    def discovered(client) -> int:
        return {h["host"]: h for h in client.get("/api/sitemap").json()["hosts"]}.get("127.0.0.1", {}).get("discovered", 0)
    agent_before, human_before = discovered(lab.api), discovered(lab.human)
    _flow("127.0.0.1", "/home", b'<a href="/from-in-scope">x</a>')
    _flow("127.0.0.2", "/inbox", b'<a href="http://127.0.0.1/reset/TOKEN123">reset</a>')
    nodes = {n["path"] for n in lab.api.get("/api/sitemap", params={"host": "127.0.0.1"}).json()["nodes"]}
    assert "/from-in-scope" in nodes and not any("TOKEN123" in p for p in nodes), nodes
    assert discovered(lab.api) == agent_before + 1
    human = lab.human.get("/api/sitemap", params={"host": "127.0.0.1"}).json()
    assert "/reset/TOKEN123" in {n["path"] for n in human["nodes"]}
    assert discovered(lab.human) == human_before + 2


def test_agent_sitemap_without_scope_shows_nothing(lab):
    _flow("127.0.0.1", "/in")
    config.save(dict(config.load(), scope_enabled=False))
    assert lab.api.get("/api/sitemap").json()["hosts"] == []
    assert lab.api.get("/api/sitemap", params={"host": "127.0.0.1"}).json()["nodes"] == []


def test_agent_sitemap_hides_a_flow_whose_host_header_is_out_of_scope(lab):
    """arayuz-1: a flow sent to the in-scope address with ``Host: mail.corp`` (Repeater, vhost test) is hidden
    from get_flow / get_history; its path, parameter names and the links in its answer are hidden from the site
    map too. A plain in-scope flow on the same host stays. Human: unchanged."""
    def requests() -> int:      # relative: earlier test files may leave flows to 127.0.0.1 in the shared database
        return {h["host"]: h for h in lab.api.get("/api/sitemap").json()["hosts"]}.get("127.0.0.1", {}).get("requests", 0)
    before = requests()
    _flow("127.0.0.1", "/home?q=1", b'<a href="/from-in-scope">x</a>')
    conn = db.connect()
    fid = db.insert_flow(conn, source="repeater", method="GET", scheme="http", host="127.0.0.1", port=80,
                         path="/owa/inbox?session_hint=1", url="http://mail.corp/owa/inbox?session_hint=1",
                         http_version="HTTP/1.1", req_headers=[("Host", "mail.corp")], req_body=None, status_code=200,
                         reason="OK", resp_headers=[["Content-Type", "text/html"]],
                         resp_body=b'<a href="http://127.0.0.1/reset/SECRET-RESET-TOKEN-123">reset</a>')
    conn.close()
    assert lab.api.get(f"/api/flows/{fid}").status_code == 404
    sm = lab.api.get("/api/sitemap", params={"host": "127.0.0.1"}).json()
    paths = {n["path"] for n in sm["nodes"]}
    assert "/home" in paths and "/from-in-scope" in paths
    text = json.dumps(sm)
    assert "owa" not in text and "session_hint" not in text and "SECRET" not in text, text
    assert requests() == before + 1
    human = lab.human.get("/api/sitemap", params={"host": "127.0.0.1"}).json()
    assert {"/owa/inbox", "/reset/SECRET-RESET-TOKEN-123"} <= {n["path"] for n in human["nodes"]}


def test_sitemap_nodes_are_per_origin():
    """mcp-1: the same path on http:18740, https:18741 is two nodes, each with its own count / last_id; a link
    to another port keeps that port."""
    conn = db.connect()
    try:
        def add(scheme, port, path, body=None):
            return db.insert_flow(conn, source="proxy", method="GET", scheme=scheme, host="127.0.0.9", port=port,
                                  path=path, url=f"{scheme}://127.0.0.9:{port}{path}", http_version="HTTP/1.1",
                                  req_headers=[], req_body=None, status_code=200, reason="OK",
                                  resp_headers=[["Content-Type", "text/html"]], resp_body=body)
        add("http", 18740, "/a", b'<a href="http://127.0.0.9:18742/only-on-18742">x</a><a href="https://127.0.0.9/a">y</a>')
        second = add("http", 18740, "/a")
        last = add("https", 18741, "/a")
        nodes = target.sitemap(conn, "127.0.0.9")["nodes"]
    finally:
        conn.close()
    by = {(n["scheme"], n["port"], n["path"]): n for n in nodes}
    assert by[("http", 18740, "/a")]["count"] == 2 and by[("http", 18740, "/a")]["last_id"] == second
    assert by[("https", 18741, "/a")]["count"] == 1 and by[("https", 18741, "/a")]["last_id"] == last
    assert not by[("http", 18742, "/only-on-18742")]["requested"]
    assert not by[("https", 443, "/a")]["requested"]          # a link to another origin of a requested path
    assert len(nodes) == 4


def test_mcp_sitemap_rows_carry_scheme_and_port(monkeypatch):
    from blackwall import mcp_server as m
    from blackwall.mcp_tools import engine

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"hosts": [], "host": "app.test", "nodes": [
            {"path": "/a", "scheme": "http", "port": 8080, "requested": True, "methods": ["GET"], "statuses": [200],
             "params": [], "count": 1, "last_id": 1},
            {"path": "/a", "scheme": "https", "port": 443, "requested": False, "methods": [], "statuses": [],
             "params": [], "count": 0, "last_id": None, "kind": "link"}]})
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(engine, "_client", lambda: httpx.Client(base_url="http://engine", transport=transport))
    monkeypatch.setattr(engine, "_check_blackwall_running", lambda: None)
    rows = m.get_sitemap("app.test")["nodes"]
    assert [(r["scheme"], r["port"], r["requested"]) for r in rows] == [("http", 8080, True), ("https", 443, False)]


# -- audit ---------------------------------------------------------------------------------------
def test_audit_names_the_new_tools(lab):
    _wait(lab.api, _crawl(lab.api, lab.origin + "/", max_pages=2).json()["job_id"])
    _wait(lab.api, _discover(lab.api, lab.origin + "/", wordlist=None, words=["admin"]).json()["job_id"])
    lab.api.get("/api/sitemap")
    lab.api.get("/api/target/job/000")
    rows = _audit(lab.api)
    by_tool = {a["tool"]: a for a in rows}
    assert {"crawl", "discover_content", "get_sitemap", "target_job"} <= set(by_tool)
    assert by_tool["crawl"]["requests"] == 2 and by_tool["discover_content"]["requests"] == 2
    assert by_tool["target_job"]["decision"] == "denied"
    assert agentpolicy.route("GET", "/api/target/wordlists") == ("target_wordlists", True)
    assert lab.api.get("/api/target/wordlists").json()["wordlists"] == target.wordlists()


# -- MCP -----------------------------------------------------------------------------------------
@pytest.fixture
def mcp_engine(monkeypatch):
    """Fake engine behind the MCP server's ``_client()``: records calls, the job stays 'running'."""
    from blackwall import mcp_server as m
    from blackwall.mcp_tools import engine
    calls: list = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content else None
        calls.append((req.method, req.url.path, body, dict(req.url.params)))
        if req.url.path in ("/api/target/crawl", "/api/target/discover"):
            return httpx.Response(200, json={"job_id": "abc123"})
        if req.url.path == "/api/target/job/abc123":
            return httpx.Response(200, json={"kind": "crawl", "state": "running", "done": 1, "start_url": "x",
                                             "pages": [{"url": "http://app.test/", "status": 200}] * 5})
        if req.url.path == "/api/target/job/abc123/cancel":
            return httpx.Response(200, json={"state": "cancelled"})
        if req.url.path == "/api/sitemap":
            return httpx.Response(200, json={"hosts": [], "host": "app.test", "nodes": [
                {"path": f"/p{i}", "requested": True, "methods": ["GET"], "statuses": [200], "params": [],
                 "count": 1, "last_id": i} for i in range(5)]})
        return httpx.Response(200, json={"flows": []})
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(engine, "_client", lambda: httpx.Client(base_url="http://engine", transport=transport))
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "app.test")
    return m, calls


def test_mcp_crawl_passes_parameters_and_points_to_get_target_job(mcp_engine):
    m, calls = mcp_engine
    out = m.crawl("http://app.test/", max_pages=50, exclude=["admin", "reset"], timeout=1, max_items=2)
    post = next(c for c in calls if c[0] == "POST")
    assert post[1] == "/api/target/crawl"
    assert post[2]["max_pages"] == 50 and post[2]["exclude"] == "admin|reset"
    assert post[2]["js"] is False and post[2]["submit_post_forms"] is False
    assert out["state"] == "running" and "get_target_job('abc123')" in out["hint"] and "do NOT call crawl" in out["hint"]
    assert len(out["pages"]) == 2 and out["pages_more"] == 3
    assert m.get_target_job("abc123")["job_id"] == "abc123"
    assert m.cancel_target_job("abc123")["state"] == "cancelled"
    with pytest.raises(Exception):
        m.get_target_job("../flows")
    with pytest.raises(ValueError):
        m.crawl("http://other.test/")                              # the MCP allow-list, before the engine
    assert not any(c[2] and c[2].get("start_url") == "http://other.test/" for c in calls)


@pytest.mark.parametrize("name, args", [
    ("discover_content", {"base_url": "http://other.test/", "timeout": 1}),
    ("run_intruder", {"request_text": "GET /?q=§1§ HTTP/1.1\nHost: other.test\n\n", "payload_sets": [["a"]],
                      "target": "http://other.test", "max_wait": 0}),
    ("exploit_server", {"server": "https://other.test", "html": "x"}),
])
def test_mcp_tool_refuses_a_host_outside_the_allow_list(mcp_engine, name, args):
    m, calls = mcp_engine
    with pytest.raises(ValueError, match="'other.test' is not in the allow-list"):
        getattr(m, name)(**args)
    assert not [c for c in calls if c[0] == "POST"]                # nothing was started; the liveness check is a GET


def test_mcp_discover_and_sitemap(mcp_engine):
    m, calls = mcp_engine
    m.discover_content("http://app.test/dir/", extra_words=["admin"], extensions=["php"], timeout=1)
    post = next(c for c in calls if c[1] == "/api/target/discover")
    assert post[2]["words"] == ["admin"] and post[2]["extensions"] == ["php"] and post[2]["wordlist"] == "common"
    assert post[2]["recursion"] == 0 and post[2]["robots"] is False
    sm = m.get_sitemap("app.test", max_nodes=2)
    assert calls[-1][3] == {"host": "app.test"} and len(sm["nodes"]) == 2 and sm["more"] == 3
    names = {t.name for t in asyncio.run(m.mcp.list_tools())}
    assert {"get_sitemap", "crawl", "discover_content", "get_target_job", "cancel_target_job"} <= names
    for name in ("get_sitemap", "crawl", "discover_content", "get_target_job"):
        assert "UNTRUSTED DATA" in m.mcp._tool_manager.get_tool(name).description


# -- the built-in lists --------------------------------------------------------------------------
_CHANGES = re.compile(r"(?i)log-?out|sign-?out|log-?off|delete|remove|destroy|drop|purge|flush|clear|reset|shutdown|restart|reboot|stop|kill|"
                      r"install|upgrade|migrate|deploy|rollback|activate|disable|unsubscribe|cancel|approve|execute|refresh|heapdump|cron")


def test_the_large_list_holds_common_and_only_plain_safe_names():
    common, large = target.load_wordlist("common"), target.load_wordlist("large")
    assert target.wordlists() == ["common", "large"] and len(common) == 181        # the UI selects the first one
    assert set(common) <= set(large) and len(large) == len(set(large)) > 4 * len(common)
    for w in large:
        assert re.fullmatch(r"[A-Za-z0-9._~/-]+", w) and not w.startswith("/") and "//" not in w and ".." not in w, w
        assert len(w) <= agentpolicy.AGENT_MAX_WORD_LEN
    out = target.exclude_matcher(target.DEFAULT_EXCLUDE)
    assert not [w for w in large if out("http://app.test/" + w)]
    # "reset" and "install" are in common; the two others are the pages with the "forgot my password" form
    assert {w for w in large if _CHANGES.search(w)} == {"reset", "install", "reset-password", "password-reset"}


def test_the_large_list_with_all_extra_words_needs_no_approval(lab):
    large = target.load_wordlist("large")
    extra = [f"extra-{i}" for i in range(agentpolicy.AGENT_MAX_EXTRA_WORDS)]
    cost = len(large) + len(extra) + 1
    assert cost <= agentpolicy.DEFAULT_POLICY["approval"]["large_job_threshold"] < agentpolicy.AGENT_MAX_DISCOVERY
    # one extension: a large job for a human to approve; two: more than an agent may send
    assert _discover(lab.api, lab.origin + "/", wordlist="large", extensions=["bak"]).status_code == 428
    r = _discover(lab.api, lab.origin + "/", wordlist="large", extensions=["bak", "old"])
    assert r.status_code == 400 and f"{len(large)} words x 3 " in r.json()["detail"] and "at most 2000" in r.json()["detail"]
    assert lab.inn.hits == 0 and _used(lab.api) == 0
    r = _discover(lab.api, lab.origin + "/", wordlist="large", words=extra)
    assert r.status_code == 200 and _used(lab.api) == cost, r.text
    lab.api.post(f"/api/target/job/{r.json()['job_id']}/cancel")


def test_common_stays_the_default_and_the_tool_text_gives_the_sizes(mcp_engine):
    from blackwall import hunt_agent
    from blackwall.web.target_routes import DiscoverIn
    m, calls = mcp_engine
    assert DiscoverIn(base_url="http://app.test/").wordlist == "common"
    tool = m.mcp._tool_manager.get_tool("discover_content")
    assert tool.parameters["properties"]["wordlist"]["default"] == "common"
    docs = Path(__file__).resolve().parents[1] / "docs"
    for name in ("common", "large"):
        n = len(target.load_wordlist(name))
        assert f'"{name}" ({n} words' in tool.description
        assert f"`{name}`, {n} words" in (docs / "mcp.md").read_text("utf-8") and f"`{name}` with {n}" in (docs / "features.md").read_text("utf-8")
    assert 'wordlist="large" (800 requests)' in hunt_agent.SYSTEM_PROMPT and "large is 800 requests" in " ".join(tool.description.split())


def test_the_lists_are_in_the_package():
    import tomllib
    root = Path(__file__).resolve().parents[1]
    patterns = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))["tool"]["setuptools"]["package-data"]["blackwall"]
    packed = {p.name for pattern in patterns for p in (root / "blackwall").glob(pattern) if p.parent == target.WORDLIST_DIR}
    assert {"common.txt", "large.txt"} <= packed
