"""Jobs and the settings file: what a cancel, a project switch or a vanished download leaves behind, session rules on
redirect chains, and saves over a config file that could not be read."""
from __future__ import annotations

import asyncio
import json
import os
import stat
import threading
import time

import httpx
import pytest

from blackwall import browser, config, db, httpsend, jscrawl, project, ratelimit, session, target
from conftest import TOKEN
from test_hunt_cross import _add, empty_project  # noqa: F401
from test_hunt_recon import HTML, _pages, serve  # noqa: F401
from test_hunt_runtime import SCOPED, _forget
from test_hunt_runtime import cfg as conf  # noqa: F401
from test_hunt_send import _attack, _macro, _resp, _row, _rule, _saved, _send, cfg  # noqa: F401
from test_lab_gaps import _job


# -- 20, 22, 23: the config file that could not be read ---------------------------------------------------------
@pytest.fixture
def broken(tmp_path, monkeypatch):
    """The damaged file is there before the config points at it: the background loop of ``api`` reads the config too, and
    in a directory still without a file it would write a good one and keep that as the last good settings."""
    path = tmp_path / "cfg" / "blackwall_config.json"
    path.parent.mkdir()
    path.write_text('{"allowed_hosts": ["keep.test"],}')
    monkeypatch.delenv("BLACKWALL_ALLOWED_HOSTS", raising=False)
    with config._lock:
        monkeypatch.setattr(config, "CONFIG_PATH", path)
        monkeypatch.setattr(config, "_cache", dict.fromkeys(config._cache))
    return path


def test_an_unrelated_setting_never_replaces_a_config_that_could_not_be_read(broken, monkeypatch):
    before = broken.read_bytes()
    with pytest.raises(config.NotSaved, match="could not be read"):
        config.update(lambda d: dict(d, match_replace=[]))
    assert broken.read_bytes() == before
    _forget(monkeypatch)
    assert not config.host_in_scope("keep.test")


@pytest.mark.parametrize("hosts", [["in.test"], [config.UNREADABLE_HOST, "in.test"]])
def test_saving_the_scope_after_a_broken_config_leaves_nothing_of_the_placeholder(broken, monkeypatch, hosts):
    before = broken.read_bytes()
    config.update(lambda d: dict(d, allowed_hosts=hosts))
    _forget(monkeypatch)                                # after a restart
    assert config.load()["allowed_hosts"] == ["in.test"] and config.load()["cage_allow_hosts"] == []
    assert not config.host_in_scope("other.test") and config.out_of_scope_note("other.test") == ""
    assert broken.with_name(broken.name + ".damaged").read_bytes() == before


def test_turning_the_scope_off_drops_the_marker(broken):
    config.update(lambda d: dict(d, scope_enabled=False))
    assert json.loads(broken.read_text())["allowed_hosts"] == []


def test_a_config_without_read_permission_is_kept_and_the_new_one_is_readable(conf, monkeypatch):  # noqa: F811
    config.save(SCOPED)
    old = conf.read_bytes()
    _forget(monkeypatch)
    conf.chmod(0)
    if os.access(conf, os.R_OK):
        pytest.skip("runs as root")
    config.update(lambda d: dict(d, allowed_hosts=["new.test"]))
    assert conf.stat().st_mode & stat.S_IRUSR and config.load()["allowed_hosts"] == ["new.test"]
    kept = conf.with_name(conf.name + ".damaged")
    kept.chmod(0o600)
    assert kept.read_bytes() == old


def test_no_save_when_the_unreadable_config_cannot_be_kept(conf, monkeypatch):  # noqa: F811
    config.save(SCOPED)
    old = conf.read_bytes()
    _forget(monkeypatch)
    conf.chmod(0)
    if os.access(conf, os.R_OK):
        pytest.skip("runs as root")

    def link(*a, **k):                   # another owner's file (fs.protected_hardlinks)
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(os, "link", link)
    with pytest.raises(config.NotSaved, match="no copy"):
        config.update(lambda d: dict(d, allowed_hosts=["new.test"]))
    conf.chmod(0o600)
    assert conf.read_bytes() == old and [p.name for p in conf.parent.iterdir()] == [conf.name]


def test_the_ui_hears_why_a_setting_was_not_saved(api, broken):
    r = api.post("/api/match-replace", json={"rules": []})
    assert r.status_code == 409 and "could not be read" in r.json()["detail"]
    r = api.post("/api/project/save", json={"name": "placeholder"})
    assert r.status_code == 400 and "could not be read" in r.json()["detail"]
    assert api.post("/api/scope", json={"allowed_hosts": ["in.test"]}).status_code == 200


# -- 8: a download never holds the database ------------------------------------------------------------------------
def _get_export(on_body) -> None:
    """GET /api/export/history as an ASGI server calls it; ``on_body(n)`` is awaited for the n-th body part."""
    from blackwall.web.app import app
    n = 0
    asked = False

    async def receive():
        nonlocal asked
        if not asked:
            asked = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await asyncio.sleep(3600)

    async def send(msg):
        nonlocal n
        if msg["type"] == "http.response.body" and msg.get("body"):
            n += 1
            await on_body(n)
    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"}, "http_version": "1.1", "method": "GET",
             "scheme": "http", "path": "/api/export/history", "raw_path": b"/api/export/history",
             "query_string": b"fmt=json", "root_path": "", "client": ("127.0.0.1", 1), "server": ("127.0.0.1", 8000),
             "headers": [(b"host", b"127.0.0.1:8000"), (b"x-blackwall-token", TOKEN.encode())]}
    asyncio.run(app(scope, receive, send))


def _checkpoint_busy() -> int:
    conn = db.connect()
    try:
        conn.execute("PRAGMA busy_timeout=100")
        conn.execute("DELETE FROM flows")
        return conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
    finally:
        conn.close()


def test_a_stalled_or_vanished_history_download_does_not_hold_the_database(api, empty_project):  # noqa: F811
    for i in range(6):
        _add(empty_project, resp_body=b"SECRET" * 40_000)
    busy = []

    async def stalls_then_goes(n):
        if n == 1:
            # the passive scan may read for a moment as well; a download that held the database would do so to its end
            for _ in range(50):
                busy[:] = [await asyncio.to_thread(_checkpoint_busy)]
                if busy == [0]:
                    break
                await asyncio.sleep(0.1)
            raise OSError("client went away")
    try:
        _get_export(stalls_then_goes)
    except Exception:  # noqa: BLE001 - how the server reports the lost client is not the point
        pass
    assert busy == [0]


def test_the_history_download_is_complete_and_leaves_no_file(api, empty_project):  # noqa: F811
    for i in range(4):
        _add(empty_project, path=f"/{i}", resp_body=b"x" * 200_000)
    before = set(os.listdir(db.DB_PATH.parent))
    r = api.get("/api/export/history?fmt=json")
    assert len(r.json()["flows"]) == 4 and int(r.headers["content-length"]) == len(r.content)
    assert set(os.listdir(db.DB_PATH.parent)) <= before | {db.DB_PATH.name + "-wal", db.DB_PATH.name + "-shm"}


# -- 29: a form action that is no URL in the browser crawl ----------------------------------------------------------
@pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")
def test_a_form_with_an_unusable_action_costs_the_browser_crawl_nothing(api, serve):  # noqa: F811
    site = serve(_pages({"/": b"<a href=/b>b</a><a href=/d>d</a>", "/d": b"d", "/c": b"c",
                         "/b": b"<form action='http://[domain]/s'><input name=q></form><a href=/c>c</a>"}))
    job = _job(start_url=site.origin + "/", max_depth=5, log=[])
    jscrawl.crawl(job, None)
    assert job["state"] == "done" and {"/", "/b", "/c", "/d"} <= set(site.paths)
    assert not any(p["error"] for p in job["pages"])


# -- 50: a dead session shows in the redirect, not in the page it leads to -----------------------------------------
@pytest.mark.parametrize("where, rx", [("location", "/login"), ("status", "302"), ("any", "Location: /login")])
@pytest.mark.parametrize("tool", ["repeater", "intruder"])
def test_an_invalid_session_is_seen_behind_followed_redirects(api, wire, cfg, where, rx, tool):  # noqa: F811
    wire.responses[b"GET /me"] = _resp("302 Found", "Location: /login")
    wire.responses[b"GET /relog"] = _resp("200 OK", "Set-Cookie: s=NEW; Path=/")
    _rule(cfg, _saved(_macro(("127.0.0.1", wire.port, "GET /relog HTTP/1.1\nHost: h\n\n", []))), when="invalid",
          invalid_where=where, invalid_regex="(?i)" + rx)
    if tool == "repeater":
        _send(api, wire, "/me", follow_redirects=True)
    else:
        _attack(api, wire, "GET /me?x=§1§ HTTP/1.1\nHost: h\n\n", ["1"], follow_redirects=True)
    lines = [r.split(b"?")[0].split(b" HTTP")[0] for r in wire.requests]
    assert lines == [b"GET /me", b"GET /login", b"GET /relog", b"GET /me", b"GET /login"]


def test_a_body_rule_still_reads_only_the_last_response():
    req = httpx.Request("GET", "http://a.test/")
    resp = httpx.Response(200, text="fine", request=req)
    resp.history = [httpx.Response(302, text="please log in", request=req)]
    assert not session.is_invalid({"invalid_regex": "log in", "invalid_where": "body"}, resp)


# -- 49, 51: Secure cookies ----------------------------------------------------------------------------------------
def test_a_secure_row_does_not_hide_the_plain_cookie_of_the_same_name(api, cfg):  # noqa: F811
    conn = db.connect()
    try:
        session.jar_store(conn, "a.test", "/", ["s=PLAIN; Path=/"])
        session.jar_store(conn, "a.test", "/", ["s=SEC; Path=/app; Secure"])
    finally:
        conn.close()
    for url, want in (("http://a.test/app/x", "s=PLAIN"), ("https://a.test/app/x", "s=SEC")):
        _u, h, _b = session._prepare(config.load(), "repeater", url, [], None, [], [], jar=True)
        assert h == [("Cookie", want)]
    # a login that just set a Secure one: the older plain row is not sent in its place
    res = [{"values": {}, "cookies": {}, "cookie_rows": [_row("s=FRESH; Secure")]}]
    notes: list[str] = []
    _u, h, _b = session._prepare(config.load(), "repeater", "http://a.test/app/x", [], None, res, notes, jar=True)
    assert h == [] and notes == ["Secure cookie not sent over plain http: s"]


# -- 52: a cancelled attack sends no login macro any more -----------------------------------------------------------
@pytest.mark.parametrize("when", ["always", "invalid"])
def test_a_cancelled_attack_sends_no_queued_macro(api, wire, cfg, monkeypatch, when):  # noqa: F811
    waiting, go = threading.Event(), threading.Event()

    def slot(host, tool):                 # the macro's rate-limit wait
        waiting.set()
        go.wait(10)
        return 0.0
    monkeypatch.setattr(ratelimit, "wait_sync", slot)
    step = ("127.0.0.1", wire.port, "POST /login HTTP/1.1\nHost: h\n\nu=1", [])
    _rule(cfg, _saved(_macro(step, step)), when=when, invalid_where="status", invalid_regex="200")
    jid = _attack(api, wire, "GET /t?x=§1§ HTTP/1.1\nHost: h\n\n", ["1", "2", "3"], wait=False, concurrency=3)
    assert waiting.wait(5)
    time.sleep(0.3)
    api.post(f"/api/intruder/cancel/{jid}")
    go.set()
    time.sleep(0.6)
    assert not [r for r in wire.requests if r.startswith(b"POST")]
    rows = api.get(f"/api/intruder/status/{jid}").json()["results"]
    if when == "always":
        assert wire.requests == [] and rows == []
    else:                                 # what was sent before the cancel is still reported
        assert len(wire.requests) == len(rows) == 3 and all(r["status"] == 200 for r in rows)
        assert all("cancelled: not sent again" in r["session"] for r in rows)


# -- 53: content discovery and the crawler -------------------------------------------------------------------------
@pytest.mark.parametrize("delay_ms", [0, 150])
def test_a_cancelled_discovery_sends_nothing_more(api, serve, delay_ms):  # noqa: F811
    def answer(path):
        time.sleep(0.1)
        return 404, HTML, b"nf"
    site = serve(answer)
    job = _job(base_url=site.origin + "/", words=[f"w{i}" for i in range(60)], concurrency=5, delay_ms=delay_ms,
               _next=0.0)

    async def run():
        t = asyncio.create_task(target.discover(job))
        while len(site.paths) < 4:
            await asyncio.sleep(0.02)
        job["state"] = "cancelled"
        sent = len(site.paths)
        await asyncio.wait_for(t, 3)
        return sent
    sent = asyncio.run(run())
    assert len(site.paths) <= sent + 5 and job["errors"] == []


def test_a_cancelled_crawl_does_not_send_what_waits_for_a_slot(api, serve, monkeypatch):  # noqa: F811
    site = serve(_pages({"/": b"x"}))
    job = _job(start_url=site.origin + "/", robots=False)

    async def slot(host, tool):
        job["state"] = "cancelled"
        return 0.0
    monkeypatch.setattr(ratelimit, "wait_async", slot)
    asyncio.run(target.crawl(job))
    assert site.paths == [] and job["pages"] == []


# -- 55: a project switch ends the jobs ------------------------------------------------------------------------------
def _flows() -> int:
    conn = db.connect()
    try:
        return conn.execute("SELECT count(*) FROM flows").fetchone()[0]
    finally:
        conn.close()


@pytest.mark.parametrize("how", ["new", "open"])
def test_a_project_switch_stops_a_running_attack(api, serve, cfg, empty_project, how):  # noqa: F811
    def answer(path):
        time.sleep(1.5 if path.endswith("=2") else 0)          # still open after the grace time
        return 200, HTML, b"ok"
    site = serve(answer)
    project.save("switch-test")
    try:
        jid = _attack(api, site, "GET /t?x=§1§ HTTP/1.1\nHost: h\n\n", [str(i) for i in range(30)], wait=False)
        while len(site.paths) < 3:
            time.sleep(0.02)
        assert api.post("/api/project/open", json={"name": "no-such"}).status_code == 404
        assert api.get(f"/api/intruder/status/{jid}").json()["state"] == "running"      # a refused switch stops nothing
        r = api.post(f"/api/project/{how}", json={"name": "switch-test"} if how == "open" else {})
        assert r.status_code == 200, r.text
        sent = len(site.paths)
        assert api.get(f"/api/intruder/status/{jid}").json()["state"] == "cancelled"
        time.sleep(1.0)
        assert len(site.paths) == sent and _flows() == 0
    finally:
        project.delete("switch-test")


def test_a_project_switch_stops_discovery_scan_and_tool_jobs(api, serve, cfg, empty_project, scan_scope):  # noqa: F811
    def answer(path):
        time.sleep(0.2)
        return 200, HTML, path.encode()
    site = serve(answer)
    fid = _add(empty_project, url=site.origin + "/?a=1", host="127.0.0.1", port=site.port, path="/?a=1")
    api.post("/api/target/discover", json={"base_url": site.origin + "/", "words": ["a"], "delay_ms": 5000})
    api.post("/api/scan", json={"flow_ids": [fid], "time_checks": False, "oast_wait": 0})
    api.post("/api/paramminer", json={"flow_id": fid})
    time.sleep(0.5)
    assert api.post("/api/project/new", json={}).status_code == 200
    sent = len(site.paths)
    time.sleep(1.0)
    assert len(site.paths) == sent and _flows() == 0


def test_a_switch_is_refused_while_a_job_cannot_end(api, empty_project, monkeypatch):  # noqa: F811
    from blackwall.web import project_routes, target_routes
    monkeypatch.setattr(project_routes, "_STOP_GRACE", 0.1)
    monkeypatch.setattr(project_routes, "_STOP_WAIT", 0.1)
    monkeypatch.setattr(target_routes, "_proxy_listening", lambda port: True)
    monkeypatch.setattr(target_routes.browser, "find_browser", lambda: "/bin/true")
    end = threading.Event()
    monkeypatch.setattr(jscrawl, "crawl", lambda job, proxy: end.wait(10))
    _add(empty_project)
    api.post("/api/target/crawl", json={"start_url": "http://127.0.0.1:9/", "js": True})
    r = api.post("/api/project/new", json={})
    assert r.status_code == 409 and "not changed" in r.json()["detail"] and _flows() == 1
    end.set()
    time.sleep(0.2)
    assert api.post("/api/project/new", json={}).status_code == 200 and _flows() == 0


def test_a_macro_of_the_old_project_writes_no_cookie_into_the_new_one(api, wire, cfg, empty_project, monkeypatch):  # noqa: F811
    wire.responses[b"GET /login"] = _resp("200 OK", "Set-Cookie: s=OLD; Path=/")
    real = httpsend.send_sync

    def send(*a, **k):
        resp = real(*a, **k)
        project.new_project()             # while the answer was on its way
        return resp
    monkeypatch.setattr(httpsend, "send_sync", send)
    with pytest.raises(httpsend.SendCancelled):
        session.run_macro(_macro(("127.0.0.1", wire.port, "GET /login HTTP/1.1\nHost: h\n\n", [])))
    assert db.jar_list(empty_project) == []


# -- the same rules in the files between the groups ------------------------------------------------------------------
@pytest.mark.parametrize("path,body", [("/api/intercept/settings", {"requests": True}), ("/api/scanner/settings", {"passive": False})])
def test_every_settings_route_says_why_nothing_was_saved(api, broken, path, body):
    before = broken.read_bytes()
    r = api.post(path, json=body)
    assert r.status_code == 409 and "could not be read" in r.json()["detail"], r.text
    assert broken.read_bytes() == before


def test_a_cancelled_tool_job_sends_nothing_that_waits_for_a_slot(api, serve, monkeypatch):  # noqa: F811
    from blackwall.web import raw_routes, tool_routes
    site = serve(_pages({"/": b"x"}))
    tool, rep = tool_routes._new_tool_job("paramminer"), {"state": "running", "params": {"timeout": 5}, "check_url": site.origin + "/"}

    async def slot(host, name):
        tool["state"] = rep["state"] = "cancelled"
        return 0.0
    monkeypatch.setattr(ratelimit, "wait_async", slot)

    async def run():
        async with tool_routes._tool_client() as client:
            r = await tool_routes._sender(tool, client, "paramminer", "GET")(site.origin + "/", [], None)
        with pytest.raises(httpsend.SendCancelled):
            await raw_routes._raw_check(rep)
        return r
    r = asyncio.run(run())
    assert r.status is None and r.error == "cancelled" and tool["requests"] == 0 and site.paths == []


def test_tool_job_findings_are_named_in_the_ui_language(api, empty_project):  # noqa: F811
    from blackwall import passive
    from blackwall.web import tool_routes
    job = tool_routes._new_tool_job("authz")
    tool_routes._record_tool_issue(job, "authz-bypass", "http://127.0.0.1/a", "p", "e", None, 1)
    names = passive.CATALOG["authz-bypass"]["name"]
    for cookie, name in (({}, names[0]), ({"Cookie": "lang=en"}, names[1])):
        assert [f["name"] for f in api.get(f"/api/tools/job/{job['id']}", headers=cookie).json()["found"]] == [name]


def test_a_header_byte_that_is_not_utf8_survives_every_tool_and_the_jar(api):
    from blackwall import recon
    from blackwall.web import intruder_routes
    raw = "n=ö".encode() + b"\xe9"
    assert [db.wire_bytes(v) for v in session.set_cookies_of(httpx.Response(200, headers=[(b"Set-Cookie", raw)]))] == [raw]
    req = httpx.Request("GET", "http://127.0.0.1/x", headers=[(b"Cookie", raw)])
    conn = db.connect()
    try:
        ids = [target._store(conn, "crawler", req, None, time.time()), recon._store(conn, req, None, time.time(), "e"),
               db.insert_flow(conn, **intruder_routes._intruder_flow(req, httpx.Response(200, request=req), time.time(), 1.0))]
        for fid in ids:
            stored = dict(json.loads(db.get_flow_raw(conn, fid)["req_headers"]))
            assert db.wire_bytes(next(v for k, v in stored.items() if k.lower() == "cookie")) == raw
    finally:
        conn.close()


def test_two_processes_may_add_the_retests_column_at_once(tmp_path, monkeypatch):
    from blackwall.proof import store
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "old.db")
    other = db.connect()
    store.init(other)
    other.execute("ALTER TABLE agent_findings DROP COLUMN retests")
    other.execute("BEGIN IMMEDIATE")                 # the other process is migrating
    failed: list = []

    def start():
        conn = db.connect()
        try:
            store.init(conn)
        except Exception as exc:  # noqa: BLE001
            failed.append(exc)
        finally:
            conn.close()
    t = threading.Thread(target=start)
    t.start()
    time.sleep(0.5)
    other.execute("ALTER TABLE agent_findings ADD COLUMN retests TEXT")
    other.execute("COMMIT")
    t.join(20)
    other.close()
    assert not t.is_alive() and failed == []
