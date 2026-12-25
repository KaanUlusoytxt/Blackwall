"""Bug hunt fixes that cross the borders of the groups: settings saved at the same time, exact bytes of structured
calls, Secure cookies in the jar, host names without case, malformed URLs, project switches, start-up of the window."""
from __future__ import annotations

import argparse
import asyncio
import json
import signal
import sqlite3
import threading
import time
import types

import httpx
import pytest

from blackwall import (
    addon, agentbrowser, config, coverage, db, desktop, hostguard, hunt_agent, launch, passive, project, proof, ratelimit,
    rawrequest, session, target, tools,
)
from blackwall.mcp_tools import authz as mcp_authz
from blackwall.proof import replay
from blackwall.web import raw_routes, repeater_routes
from test_hunt_send import _resp
from test_hunt_ui import _page

BIN = b"\xff\x00\x01\x02A"
FINDING = {"title": "t", "vuln_class": "idor", "host": "h.test", "url": "http://h.test/", "flow_ids": [], "evidence": "e",
           "confidence": "low", "proof": None}


@pytest.fixture
def cfg():
    before = config.load()
    yield dict(before)
    config.save(before)


@pytest.fixture
def empty_project():
    project.new_project()
    conn = db.connect()
    yield conn
    conn.close()
    project.new_project()


def _add(conn, url="http://app.test/", host="app.test", **kw):
    return db.insert_flow(conn, **{**dict(source="proxy", method="GET", scheme="http", host=host, port=80, path="/",
                                          url=url, http_version="HTTP/1.1", req_headers=[], req_body=None,
                                          status_code=200, resp_headers=[], resp_body=b""), **kw})


# -- settings (46) ----------------------------------------------------------------------------------
def test_two_settings_saved_at_once_are_both_kept(api, cfg, monkeypatch):
    real = config.save
    monkeypatch.setattr(config, "save", lambda d: (time.sleep(0.15), real(d))[1])        # room for the other one
    posts = [("/api/scope", {"allowed_hosts": ["a.test"]}), ("/api/scanner/settings", {"passive": False}),
             ("/api/intercept/settings", {"hosts": ["b.test"]}), ("/api/dom/settings", {"canary": "cnry123"}),
             ("/api/agent/policy", {"budget": {"max_requests": 77}})]
    got = []
    ts = [threading.Thread(target=lambda u=u, b=b: got.append(api.post(u, json=b).status_code)) for u, b in posts]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert got == [200] * len(posts)
    c = config.load()
    assert c["allowed_hosts"] == ["a.test"] and c["scanner"]["passive"] is False and c["intercept"]["hosts"] == ["b.test"]
    assert c["dom_monitor"]["canary"] == "cnry123" and c["agent_policy"]["budget"]["max_requests"] == 77


# -- exact bytes (105, 141) -------------------------------------------------------------------------
def test_a_structured_verbatim_call_keeps_its_body_bytes(api, wire):
    body = "a\nb\r\nc {{hex:41}}"
    r = api.post("/api/repeater/send", json={"method": "POST", "url": wire.origin + "/", "body_text": body,
                                             "headers": [["Host", "a.test"], ["Host", "b.test"]]}).json()
    assert r["verbatim"] and wire.requests[0].split(b"\r\n\r\n", 1)[1] == body.encode()
    assert f"Content-Length: {len(body)}".encode() in wire.requests[0]


def test_race_sends_byte_markers_as_bytes_in_both_modes(api, wire, h2server):
    base = {"request": "POST /up HTTP/1.1\nHost: localhost\n\n{{hex:ff000102}}A", "count": 1, "timeout": 4, "read_idle": 0.3}
    api.post("/api/race/run", json={"host": "127.0.0.1", "port": wire.port, **base})
    api.post("/api/race/run", json={"host": "localhost", "port": h2server.port, "tls": True,
                                    "sync_mode": "single-packet", **base})
    assert wire.requests[0].split(b"\r\n\r\n", 1)[1] == BIN and h2server.bodies[b"/up"] == BIN


def test_race_markers_in_a_multipart_body_are_not_touched_again():
    text = "POST / HTTP/1.1\nContent-Type: multipart/form-data; boundary=B\n\n--B\n\n{{hex:0a}}\n--B--"
    body = raw_routes._race_plan(raw_routes.RaceRequest(host="h", request=text))[1][0][3]
    assert body == b"--B\r\n\r\n\n\r\n--B--"


def test_only_ascii_whitespace_is_stripped_around_values():
    v = "voil\u00c3\u00a0"                              # UTF-8 "voilà", one character per byte
    assert tools.parse_request(f"GET / HTTP/1.1\nX:  {v} \n\n")[2] == [("X", v)]
    assert session.parse_set_cookie(f"n={v}; Path=/", "h", "/")["value"] == v
    assert rawrequest.parse_response(f"HTTP/1.1 200 OK\r\nX: {v}\r\n\r\n".encode("latin-1"))[3] == [("X", v)]
    assert agentbrowser.handoff_cookies([f"a={v}; b=1"])[0] == [("a", v), ("b", "1")]


def test_a_handed_over_cookie_is_text_again(empty_project, cfg):
    from blackwall.web import browser_routes
    config.save(dict(cfg, scope_enabled=False))
    fid = _add(empty_project, req_headers=[("Cookie", "n=voil\u00c3\u00a0")])
    assert browser_routes._handoff_cookies(fid, httpx.URL("http://app.test/"))[1] == [("n", "voilà")]


@pytest.mark.parametrize("status", ["99999999999999999999", "20", "2000", "-20", "abc"])
def test_a_status_that_is_none_is_not_stored(status):
    assert rawrequest.parse_response(f"HTTP/1.1 {status} OK\r\n\r\nx".encode())[1] is None


def test_an_absurd_status_line_does_not_lose_the_answer(api, wire):
    wire.responses[b"/"] = b"HTTP/1.1 99999999999999999999 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
    r = api.post("/api/repeater/send", json={"raw": f"GET / HTTP/1.1\nHost: x\nHost: 127.0.0.1:{wire.port}\n\n",
                                             "target": wire.origin})
    assert r.status_code == 200 and r.json()["resp_body"]["text"] == "hi"


def test_global_header_stays_out_of_a_body_with_other_line_ends():
    data = {"global_headers": [{"name": "X-R", "value": "1", "enabled": True}]}
    out = config.inject_into_raw_text("POST / HTTP/1.1\nHost: h\n\na\r\n\r\nb", data)
    assert out == "POST / HTTP/1.1\nHost: h\nX-R: 1\n\na\r\n\r\nb"
    out = config.inject_into_raw_text("POST / HTTP/1.1\r\nHost: h\r\n\r\na\n\nb", data)
    assert out == "POST / HTTP/1.1\r\nHost: h\r\nX-R: 1\r\n\r\na\n\nb"


def test_ipv6_url_of_a_verbatim_request(api, cfg, monkeypatch):
    config.save(dict(cfg, scope_enabled=False))
    monkeypatch.setattr(repeater_routes.rawrequest, "send", lambda *a, **k: b"HTTP/1.1 200 OK\r\n\r\n")
    r = api.post("/api/repeater/send", json={"raw": "GET /p HTTP/1.1\nHost: a\nHost: b\n\n", "target": "::1"})
    assert r.json()["url"] == "https://[::1]/p"


# -- the jar and Secure (111) -----------------------------------------------------------------------
def test_the_jar_never_sends_a_secure_cookie_over_http(empty_project, cfg):
    session.jar_store(empty_project, "app.test", "/", ["sid=s3cret; Secure; Path=/", "lang=en; Path=/"])
    c = dict(cfg, session=session.normalize_settings({}))

    def cookies(url):
        return [v for k, v in session.apply_jar(c, "repeater", url, [], True)[0] if k == "Cookie"]
    assert cookies("http://app.test/") == ["lang=en"]
    assert sorted(cookies("https://app.test/")[0].split("; ")) == ["lang=en", "sid=s3cret"]
    session.jar_store(empty_project, "app.test", "/", ["sid=new; Path=/"])       # set again without Secure
    assert "sid=new" in cookies("http://app.test/")[0]


def test_an_older_database_gets_the_secure_column(tmp_path, monkeypatch):
    p = tmp_path / "old.db"
    c = sqlite3.connect(p)
    c.executescript(db.SCHEMA)
    c.execute("ALTER TABLE cookie_jar DROP COLUMN secure")
    c.execute("INSERT INTO cookie_jar (domain, name, value, updated_at) VALUES ('h', 'a', 'b', 1)")
    c.commit()
    c.close()
    monkeypatch.setattr(db, "DB_PATH", p)
    db.init_db()
    conn = db.connect()
    assert [(r["name"], r["secure"]) for r in db.jar_list(conn)] == [("a", 0)]
    conn.close()


# -- History filters and malformed URLs (47, 86) ----------------------------------------------------
def test_history_finds_a_host_in_any_case(api, empty_project):
    ids = {_add(empty_project), _add(empty_project, host="App.TEST")}
    _add(empty_project, host="other.test")
    for h in ("app.test", "APP.test"):
        assert {f["id"] for f in db.list_flows(empty_project, host=h)} == ids
    empty_project.execute("INSERT INTO ws_flows (flow_id, created_at, host) VALUES ('w', 1, 'app.test')")
    assert [w["flow_id"] for w in db.ws_list_flows(empty_project, "App.Test")] == ["w"]


def test_a_malformed_url_in_history_breaks_no_view(api, empty_project):
    _add(empty_project, url="http://[::1/", path="http://[::1/")
    _add(empty_project)
    target.init(empty_project)
    empty_project.execute("INSERT INTO discovered (host, path, url, kind, created_at) "
                          "VALUES ('app.test', '/x', 'http://[::1/x', 'link', 1)")
    for url in ("/api/sitemap", "/api/sitemap?host=app.test", "/api/coverage"):
        assert api.get(url).status_code == 200, url
    assert coverage.normalize_path("http://[::1/")


def test_passive_checks_run_on_a_malformed_url_and_origin():
    f = dict(id=1, url="http://[::1/?password=x1", host="app.test", scheme="http", path="/?password=x1", method="GET",
             req_headers=[("Origin", "http://[bad")], req_body=None, status_code=200, resp_text="",
             resp_headers=[("Access-Control-Allow-Origin", "http://[bad"), ("Access-Control-Allow-Credentials", "true")])
    assert {"sensitive-url", "cors-reflect"} <= {i["type"] for i in passive.check_flow(f)}


def test_deliver_goes_on_after_an_unusable_location(api, cfg, wire):
    config.save(dict(cfg, scope_enabled=False))
    wire.responses[b"POST"] = _resp("302 Found", "Location: http://127.0.0.1:x/")      # joining it raises
    r = api.post("/api/poc/exploit-server", json={"server": wire.origin, "html": "<p>x</p>", "action": "DELIVER_TO_VICTIM"})
    assert r.status_code == 200 and r.json()["delivered"]
    assert [q.split(b" ")[1] for q in wire.requests] == [b"/", b"/deliver-to-victim"]


# -- findings (90 ff., 96, 121) ---------------------------------------------------------------------
def test_a_result_and_a_retest_need_the_same_finding(empty_project):
    fid = proof.insert("human", "human", FINDING, "candidate", {"passed": False, "reason": "mine"})
    f = proof.get(fid)
    for other in (dict(f, created_at=f["created_at"] - 1), dict(f, token_id="run-x")):
        assert not proof.update_result(other, "proven", {"passed": True})
        assert not proof.add_retest(other, {"at": 1.0})
    assert (proof.get(fid)["status"], proof.get(fid)["retests"]) == ("candidate", [])
    assert proof.update_result(f, "proven", {"passed": True}) and proof.add_retest(f, {"at": 1.0})
    assert (proof.get(fid)["status"], len(proof.get(fid)["retests"])) == ("proven", 1)


def test_a_project_saved_during_a_verification_opens_interrupted(empty_project):
    fid = proof.insert("human", "human", FINDING, "candidate", {"passed": False, "state": "verifying", "reason": "v"})
    try:
        project.save("hunt-verifying")
        project.open_project("hunt-verifying")
        res = proof.get(fid)["proof_result"]
        assert "state" not in res and "interrupted" in res["reason"]
    finally:
        project.delete("hunt-verifying")


def test_a_cut_answer_is_no_answer_for_a_proof():
    assert replay._failed({"status_code": 200, "session_notes": ["sent verbatim"]}) is None
    assert "cut short" in replay._failed({"status_code": 200, "session_notes": ["response truncated: ConnectionResetError"]})
    assert replay._failed({"status_code": None, "error": "boom"}) == "boom"


# -- cancel while waiting for a rate-limit slot (133) -----------------------------------------------
def test_a_scan_request_waiting_for_its_slot_is_not_sent_after_cancel(api, scan_scope, wire, monkeypatch):
    waiting = threading.Event()

    async def slow(host, tool):
        waiting.set()
        await asyncio.sleep(0.6)
        return 0.6
    monkeypatch.setattr(ratelimit, "wait_async", slow)
    conn = db.connect()
    fid = _add(conn, url=wire.origin + "/?a=1", host="127.0.0.1", port=wire.port, path="/?a=1")
    conn.close()
    job = api.post("/api/scan", json={"flow_ids": [fid], "checks": ["sqli"], "time_checks": False, "oast_wait": 0}).json()
    assert waiting.wait(5)
    api.post(f"/api/scan/{job['job_id']}/cancel")
    time.sleep(1.2)
    assert wire.requests == []


# -- agent limits -----------------------------------------------------------------------------------
@pytest.mark.parametrize("field", ["delay_ms", "jitter_ms"])
def test_an_agent_attack_cannot_be_stretched_without_end(agent_api, scan_scope, wire, field):
    body = {"request_text": "GET /?a=§1§ HTTP/1.1\nHost: 127.0.0.1\n\n", "scheme": "http", "host": "127.0.0.1", "port": wire.port,
            "payload_sets": [["1", "2"]]}
    r = agent_api.post("/api/intruder/start", json={**body, field: 60_000})
    assert r.status_code == 400 and field in r.text and wire.requests == []
    assert agent_api.post("/api/intruder/start", json={**body, field: 1}).status_code == 200


def test_utf8_bytes_of_a_host_are_judged_too():
    data = {"scope_enabled": True, "allowed_hosts": ["*.corp.test"], "excluded_hosts": ["admin.corp.test"]}
    name = "ａｄｍｉｎ.corp.test"
    wire = f"GET / HTTP/1.1\r\nHost: {name}\r\n\r\n".encode()
    assert hostguard.judge(hostguard.wire_names(wire), "app.corp.test", True, data).refused
    assert hostguard.judge([("Host header", name)], "app.corp.test", True, data).refused
    assert not hostguard.judge(hostguard.wire_names(b"GET / HTTP/1.1\r\nHost: app.corp.test\r\n\r\n"), "app.corp.test",
                               True, data).refused


def test_run_authz_tells_about_merged_flows():
    out = mcp_authz._authz_compact({"id": "j", "state": "done", "merged_duplicates": 2})
    assert out["merged_duplicates"] == 2 and "NOT tested on their own" in out["merged_duplicates_note"]
    assert "merged_duplicates" not in mcp_authz._authz_compact({"id": "j", "state": "done"})


def test_the_hunt_reads_its_findings_without_a_proxy(tmp_path, monkeypatch, wire):
    (tmp_path / "t").write_text("tok")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    body = b'{"findings": []}'
    wire.responses[b"/api/agent/findings"] = _resp("200 OK", "Content-Type: application/json", body=body)
    env = {"BLACKWALL_URL": wire.origin, "BLACKWALL_TOKEN_FILE": str(tmp_path / "t")}
    assert hunt_agent.fetch_engine_findings(env) == [] and len(wire.requests) == 1


# -- proxy status (68) ------------------------------------------------------------------------------
def test_settings_that_cannot_be_turned_into_options_show_in_the_status(monkeypatch):
    a = addon.BlackwallAddon.__new__(addon.BlackwallAddon)
    a.conn = sqlite3.connect(":memory:")
    a._running = True
    monkeypatch.setattr(addon, "ctx", types.SimpleNamespace(
        log=types.SimpleNamespace(warn=lambda m: None),
        master=types.SimpleNamespace(addons={}),
        options=types.SimpleNamespace(listen_host="", listen_port=8080, mode=["regular"], upstream_auth=None, client_certs=None,
                                      ssl_insecure=True, update=lambda **k: None)))
    seen, n = [], [0]

    def options(net, port):
        n[0] += 1
        if n[0] in (2, 3):
            raise ValueError("bad pattern")
        return {"ignore_hosts": []}
    monkeypatch.setattr(addon.netcfg, "mitm_options", options)

    async def tick(_s):
        row = a.conn.execute("SELECT value FROM proxy_status").fetchone()
        seen.append(json.loads(row[0])["error"])
        a._running = len(seen) < 4
    monkeypatch.setattr(addon.asyncio, "sleep", tick)
    asyncio.run(a._network_loop())
    assert seen == [None, "network settings not applied: ValueError: bad pattern",
                    "network settings not applied: ValueError: bad pattern", None]


# -- the desktop window (44) ------------------------------------------------------------------------
@pytest.mark.parametrize("fails", ["web server", "not ready", "window"])
def test_the_window_never_leaves_the_proxy_behind(monkeypatch, fails):
    log = []
    kept = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    webview = types.ModuleType("webview")

    def boom(*a, **k):
        raise RuntimeError(fails)
    webview.create_window = boom
    monkeypatch.setitem(__import__("sys").modules, "webview", webview)
    monkeypatch.setattr(desktop, "_configure_qtwebengine", lambda: None)
    monkeypatch.setenv("WEB_PORT", "1")

    def start_proxy(*a):
        log.append("start" if signal.getsignal(signal.SIGTERM) is not kept[signal.SIGTERM] else "start without handler")
        return "proxy"

    class Web:
        def __init__(self, *a):
            if fails == "web server":
                boom()

        def start(self):
            pass

        def stop(self):
            log.append("web stopped")
    for name, v in {"claim_instance": lambda *a: None, "start_proxy": start_proxy, "WebServer": Web,
                    "stop_proxy": lambda p: log.append(f"{p} stopped"), "close_browsers": lambda: None,
                    "wait_port": lambda *a, **k: fails != "not ready", "login_url": lambda *a: "u"}.items():
        monkeypatch.setattr(launch, name, v)
    args = argparse.Namespace(listen_host="127.0.0.1", web_port=1, proxy_port=2, agent_proxy_port=3)
    try:
        if fails == "not ready":
            assert desktop.run(args) == 1
        else:
            with pytest.raises(RuntimeError, match=fails):
                desktop.run(args)
    finally:
        for s, h in kept.items():
            signal.signal(s, h)
    assert log[:2] == ["start", "proxy stopped"]


# -- UI ---------------------------------------------------------------------------------------------
def test_ui_line_ending_mode_and_skipped_har_entries():
    out = _page("""$("#raw-httpver").value = "2"; $("#raw-httpver").onchange();
      const off = $("#raw-mode").disabled;
      engine = (m, u) => u === "/api/import/har" ? { imported: 1, skipped: 2, skipped_entries: [{ entry: 3, reason: "bad" }] } : undefined;
      await $("#ex-har-in").onchange({ target: { files: [{ text: async () => "{}" }], value: "" } });
      done([off, $("#ex-state").textContent]);""")
    assert out[0] is False and "2" in out[1] and "#3: bad" in out[1]
