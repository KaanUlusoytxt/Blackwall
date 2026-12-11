"""Agent browser containment: MCP allow-list, API loopback refusal, proxy-side tagging, plus
the robustness fixes (event marks, JS dialogs, viewport bounds, forget, log rotation)."""
from __future__ import annotations

import asyncio
import contextlib
import threading

import pytest

from blackwall import agentbrowser, browser, cdp, config, mcp_server
from test_agentbrowser import FakeBrowser, fake  # noqa: F401  (fixture re-use)


def _cfg(**kw):
    return dict(config.load(), **kw)


# -- config.agent_block_reason ---------------------------------------------------------
@pytest.mark.parametrize("host", ["127.0.0.1", "127.9.9.9", "localhost", "LOCALHOST.", "a.localhost", "::1", "[::1]:8000",
                                  "0.0.0.0", "::ffff:127.0.0.1"])
def test_loopback_hosts_are_never_allowed(host):
    cfg = _cfg(scope_enabled=True, allowed_hosts=[config.bare_host(host)])
    assert config.agent_block_reason(host, cfg)


def test_strict_scope_fail_closed():
    assert config.agent_block_reason("example.com", _cfg(scope_enabled=False, allowed_hosts=["example.com"]))
    assert config.agent_block_reason("example.com", _cfg(scope_enabled=True, allowed_hosts=[]))
    assert config.agent_block_reason("other.com", _cfg(scope_enabled=True, allowed_hosts=["example.com"]))
    ok = _cfg(scope_enabled=True, allowed_hosts=["*.example.com"])
    assert config.agent_block_reason("sub.example.com:8443", ok) is None   # in-scope hosts (captcha, SSO) work
    assert config.agent_block_reason("evil.com", _cfg(scope_enabled=True, allowed_hosts=["*.example.com"],
                                                      excluded_hosts=[]))


def test_ui_hosts_blocked(monkeypatch):
    monkeypatch.setenv("BLACKWALL_UI_HOSTS", "bw.lan, other.lan")
    cfg = _cfg(scope_enabled=True, allowed_hosts=["bw.lan"])
    assert "UI" in config.agent_block_reason("bw.lan", cfg)


# -- API layer ---------------------------------------------------------------------------
@pytest.mark.parametrize("url", ["http://127.0.0.1:8000/", "http://localhost/", "http://[::1]:8000/", "http://x.localhost/",
                                 "http://2130706433/"])
def test_api_refuses_loopback_open_and_nav(api, fake, url):   # noqa: F811
    assert api.post("/api/agent-browser/open", json={"name": "A", "url": url}).status_code == 403
    api.post("/api/agent-browser/open", json={"name": "A"})
    assert api.post("/api/agent-browser/nav", json={"name": "A", "url": url}).status_code == 403
    assert not any(m == "Page.navigate" for m, _ in fake.instances[-1].calls)


def test_api_refuses_when_scope_is_off_or_empty(api, fake):   # noqa: F811
    before = dict(config.load())
    try:
        for cfg in (dict(before, scope_enabled=False, allowed_hosts=["target.test"]),
                    dict(before, scope_enabled=True, allowed_hosts=[])):
            config.save(cfg)
            r = api.post("/api/agent-browser/open", json={"name": "A", "url": "http://target.test/"})
            assert r.status_code == 403 and "scope" in r.json()["detail"]
    finally:
        config.save(before)


# -- MCP layer -----------------------------------------------------------------------------
class _FakeClient:
    calls: list = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def post(self, path, json=None):
        _FakeClient.calls.append((path, json))

        class R:
            status_code = 200
            def json(self_):  # noqa: N805
                return {"url": "http://a.test/", "title": "t"}
        return R()

    get = lambda self, path: self.post(path)  # noqa: E731


@pytest.fixture
def mcp(monkeypatch):
    _FakeClient.calls = []
    monkeypatch.setattr(mcp_server, "_client", lambda: _FakeClient())
    monkeypatch.setattr(mcp_server, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(mcp_server, "_raise_for", lambda r: None)
    return _FakeClient


def test_mcp_browser_tools_refuse_with_empty_allow_list(mcp, monkeypatch):
    monkeypatch.delenv("BLACKWALL_ALLOWED_HOSTS", raising=False)
    calls = [lambda: mcp_server.browser_open("A", "http://a.test/"), lambda: mcp_server.browser_nav("http://a.test/"),
             lambda: mcp_server.browser_eval("1"), lambda: mcp_server.browser_click(selector="a"),
             lambda: mcp_server.browser_type("x"), lambda: mcp_server.browser_key("Enter"),
             lambda: mcp_server.browser_text(), lambda: mcp_server.browser_list(),
             lambda: mcp_server.browser_close(), lambda: mcp_server.browser_forget(),
             lambda: mcp_server.browser_screenshot()]
    for c in calls:
        with pytest.raises(ValueError, match="BLACKWALL_ALLOWED_HOSTS"):
            c()
    assert mcp.calls == []   # nothing reached the API


def test_mcp_open_and_nav_check_the_allow_list(mcp, monkeypatch):
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "a.test")
    monkeypatch.setattr(config, "host_in_scope", lambda host, data=None: True)
    with pytest.raises(ValueError, match="allow-list"):
        mcp_server.browser_open("A", "http://evil.test/")
    with pytest.raises(ValueError, match="allow-list"):
        mcp_server.browser_nav("http://127.0.0.1:8000/")
    assert mcp.calls == []
    res = mcp_server.browser_nav("http://a.test/x")
    assert mcp.calls == [("/api/agent-browser/nav", {"name": "A", "url": "http://a.test/x"})]
    assert "UNTRUSTED" in res["untrusted"]
    mcp_server.browser_open("A")             # no url: only the allow-list must exist
    mcp_server.browser_forget("A")
    assert mcp.calls[-1][0] == "/api/agent-browser/forget"


# -- proxy layer (the addon) -----------------------------------------------------------------
def _run_request(host: str, tagged: bool, cfg: dict):
    from mitmproxy.test import tflow
    from blackwall import addon
    flow = tflow.tflow()
    flow.request.host = host
    flow.request.headers["Host"] = host
    if tagged:
        flow.request.headers[config.AGENT_HEADER] = "1"
    before = dict(config.load())
    config.save(cfg)
    try:
        a = addon.BlackwallAddon.__new__(addon.BlackwallAddon)
        a.held, a.live_ws = {}, {}
        asyncio.run(a.request(flow))
    finally:
        config.save(before)
    return flow


def test_addon_blocks_tagged_requests_and_strips_the_marker():
    on = _cfg(scope_enabled=True, allowed_hosts=["target.test", "127.0.0.1"])
    # loopback is blocked even when it is "in scope"
    f = _run_request("127.0.0.1", True, on)
    assert f.response.status_code == 403 and f.metadata["blackwall_blocked"] and "loopback" in f.response.text
    assert config.AGENT_HEADER not in f.request.headers
    # strict scope: off / empty -> blocked; in scope -> goes out (no synthetic response)
    assert _run_request("target.test", True, _cfg(scope_enabled=False)).response.status_code == 403
    assert _run_request("target.test", True, _cfg(scope_enabled=True, allowed_hosts=[])).response.status_code == 403
    assert _run_request("other.test", True, on).response.status_code == 403
    ok = _run_request("target.test", True, on)
    assert ok.response is None and config.AGENT_HEADER not in ok.request.headers
    # untagged traffic (the user's normal browser, tools) keeps the old semantics
    assert _run_request("anything.test", False, _cfg(scope_enabled=False)).response is None
    assert _run_request("127.0.0.1", False, on).response is None


# -- tagging in the session -------------------------------------------------------------------
def test_every_page_and_new_target_is_tagged(api, fake):   # noqa: F811
    api.post("/api/agent-browser/open", json={"name": "A"})
    fb = fake.instances[0]
    hdr = {"headers": {config.AGENT_HEADER: "1"}}
    assert ("Network.setExtraHTTPHeaders", hdr) in fb.calls
    assert any(m == "Target.setAutoAttach" and p["waitForDebuggerOnStart"] for m, p in fb.calls)
    s = agentbrowser.manager.get("A")
    fb.calls.clear()
    s._on_event({"method": "Target.attachedToTarget", "params": {
        "sessionId": "CH", "waitingForDebugger": True, "targetInfo": {"type": "iframe", "targetId": "F1"}}})
    names = fb.names()
    assert "Network.setExtraHTTPHeaders" in names and names[-1] == "Runtime.runIfWaitingForDebugger"
    # a new tab opened by the page/user is tagged and becomes the newest tab
    fb.calls.clear()
    s._on_event({"method": "Target.attachedToTarget", "params": {
        "sessionId": "CH2", "waitingForDebugger": False, "targetInfo": {"type": "page", "targetId": "T7"}}})
    assert ("Network.setExtraHTTPHeaders", hdr) in fb.calls and s._recent[-1] == "T7"


def test_tagging_failure_is_fatal(api, fake, monkeypatch):   # noqa: F811
    orig = FakeBrowser.call

    def call(self, method, params=None, session=None, timeout=None):
        if method == "Network.setExtraHTTPHeaders":
            raise cdp.CDPError("nope")
        return orig(self, method, params, session, timeout)
    monkeypatch.setattr(FakeBrowser, "call", call)
    assert api.post("/api/agent-browser/open", json={"name": "A"}).status_code in (409, 502)
    assert fake.instances[-1].open is False   # the half-started browser is closed


# -- S1: event marks survive trimming ------------------------------------------------------------
def test_marks_are_absolute_beyond_5000_events(monkeypatch, tmp_path):
    import subprocess

    class P:
        returncode = None
        def poll(self): return None
        def wait(self, timeout=None): ...
        def kill(self): ...
    monkeypatch.setattr(subprocess, "Popen", lambda args, **k: P())
    monkeypatch.setattr(cdp.Browser, "call", lambda self, *a, **k: {})
    monkeypatch.setattr(cdp.Browser, "_reader", lambda self: None)
    b = cdp.Browser(None, binary="/x", profile_dir=str(tmp_path / "p"))
    for i in range(cdp.MAX_EVENTS + 700):
        b._push({"method": "Noise", "params": {"i": i}})
    mark = b.mark()
    assert mark == cdp.MAX_EVENTS + 700
    b._push({"method": "Page.loadEventFired", "sessionId": "S"})
    assert b.wait_event("Page.loadEventFired", "S", mark, 0.2) is not None   # was: always timed out
    evs, new = b.events_since(mark)
    assert [e["method"] for e in evs] == ["Page.loadEventFired"] and new == mark + 1
    # an old (trimmed) mark still works without raising
    assert len(b.events_since(0)[0]) == cdp.MAX_EVENTS
    got, m2 = b.wait_events(new, 0.05)
    assert got == [] and m2 == new
    b.close()


def test_headless_args_have_webrtc_policy_and_spki(monkeypatch, tmp_path):
    import subprocess
    seen = {}

    class P:
        returncode = None
        def poll(self): return None
        def wait(self, timeout=None): ...
        def kill(self): ...
    monkeypatch.setattr(subprocess, "Popen", lambda args, **k: seen.setdefault("args", args) and P())
    monkeypatch.setattr(cdp.Browser, "call", lambda self, *a, **k: {})
    monkeypatch.setattr(cdp.Browser, "_reader", lambda self: None)
    cdp.Browser("127.0.0.1:8080", binary="/x", profile_dir=str(tmp_path / "a"), headless=False, spki="ABC=").close()
    a = seen["args"]
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in a
    assert "--ignore-certificate-errors-spki-list=ABC=" in a and "--ignore-certificate-errors" not in a
    seen.clear()
    cdp.Browser("127.0.0.1:8080", binary="/x", profile_dir=str(tmp_path / "b")).close()
    assert "--ignore-certificate-errors" in seen["args"]    # headless crawler unchanged
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in seen["args"]


def test_agent_session_pins_the_ca(api, fake, monkeypatch):   # noqa: F811
    monkeypatch.setattr(browser, "_ca_spki_hash", lambda ca: "PIN=")
    api.post("/api/agent-browser/open", json={"name": "A"})
    assert fake.instances[0].kw["spki"] == "PIN="
    monkeypatch.setattr(browser, "_ca_spki_hash", lambda ca: None)
    api.post("/api/agent-browser/open", json={"name": "B"})
    assert fake.instances[1].kw["spki"] is None   # fallback only without a CA


# -- S2: JS dialogs ------------------------------------------------------------------------------
def test_js_dialogs_are_handled_and_reported(api, fake):   # noqa: F811
    api.post("/api/agent-browser/open", json={"name": "A"})
    fb = fake.instances[0]
    s = agentbrowser.manager.get("A")
    for kind, msg in (("alert", "hi"), ("confirm", "Delete everything?"), ("beforeunload", "x" * 500)):
        s._on_event({"method": "Page.javascriptDialogOpening", "sessionId": s.sid, "params": {"type": kind, "message": msg}})
    handled = [p["accept"] for m, p in fb.calls if m == "Page.handleJavaScriptDialog"]
    assert handled == [True, False, True]      # confirm is dismissed, never "agreed" to
    r = api.post("/api/agent-browser/nav", json={"name": "A", "url": "http://target.test/"}).json()
    assert [d["type"] for d in r["dialogs"]] == ["alert", "confirm", "beforeunload"]
    assert r["dialogs"][1]["action"] == "dismissed" and len(r["dialogs"][2]["message"]) <= 201
    # reported once
    assert "dialogs" not in api.post("/api/agent-browser/nav", json={"name": "A", "url": "http://target.test/"}).json()
    # eval reports them too
    s._on_event({"method": "Page.javascriptDialogOpening", "sessionId": s.sid, "params": {"type": "alert", "message": "m"}})
    assert api.post("/api/agent-browser/eval", json={"name": "A", "expression": "1"}).json()["dialogs"][0]["message"] == "m"


def test_dialog_handled_twice_is_reported_once(api, fake, monkeypatch):   # noqa: F811
    api.post("/api/agent-browser/open", json={"name": "A"})
    s = agentbrowser.manager.get("A")
    orig = FakeBrowser.call

    def call(self, method, params=None, session=None, timeout=None):
        if method == "Page.handleJavaScriptDialog":
            raise cdp.CDPError("No dialog is showing")
        return orig(self, method, params, session, timeout)
    monkeypatch.setattr(FakeBrowser, "call", call)
    s._on_event({"method": "Page.javascriptDialogOpening", "sessionId": "x", "params": {"type": "alert", "message": "m"}})
    assert s.take_dialogs() == []


# -- N1/N4/N5/N6/N7 -------------------------------------------------------------------------------
def test_info_clips_page_controlled_fields(api, fake, monkeypatch):   # noqa: F811
    api.post("/api/agent-browser/open", json={"name": "A"})
    orig = FakeBrowser.call

    def call(self, method, params=None, session=None, timeout=None):
        if method == "Runtime.evaluate" and params["expression"] == "document.title":
            return {"result": {"value": "T" * 5000}}
        return orig(self, method, params, session, timeout)
    monkeypatch.setattr(FakeBrowser, "call", call)
    r = api.post("/api/agent-browser/nav", json={"name": "A", "url": "http://target.test/"}).json()
    assert len(r["title"]) <= 201


def test_dead_session_is_closed_on_reopen(api, fake):   # noqa: F811
    api.post("/api/agent-browser/open", json={"name": "A"})
    first = fake.instances[0]
    closed = []
    first.close = lambda: closed.append(1)
    first.open = False
    api.post("/api/agent-browser/open", json={"name": "A"})
    assert closed == [1] and len(fake.instances) == 2


def test_newest_tab_is_chosen_after_the_current_one_closes(api, fake):   # noqa: F811
    api.post("/api/agent-browser/open", json={"name": "A"})
    fb, s = fake.instances[0], agentbrowser.manager.get("A")
    fb.pages += [{"targetId": "Z9", "type": "page", "url": "u"}, {"targetId": "B1", "type": "page", "url": "u"}]
    s._note_page("Z9")
    s._note_page("B1")          # newest, although sorted() would pick Z9
    fb.pages = [p for p in fb.pages if p["targetId"] != "T1"]
    s._ensure_page()
    assert s.target == "B1"


def test_list_does_not_block_behind_a_running_action(api, fake, monkeypatch):   # noqa: F811
    api.post("/api/agent-browser/open", json={"name": "A"})
    monkeypatch.setattr(agentbrowser, "LIST_LOCK_WAIT", 0.1)
    s = agentbrowser.manager.get("A")
    started, release = threading.Event(), threading.Event()

    def hold():
        with s.lock:
            started.set()
            release.wait(5)
    t = threading.Thread(target=hold)
    t.start()
    started.wait(2)
    try:
        assert api.get("/api/agent-browser").json()["sessions"] == [{"name": "A", "alive": True, "busy": True}]
    finally:
        release.set()
        t.join()


def test_viewport_is_bounded_on_open_and_full_page_is_capped(api, fake):   # noqa: F811
    assert api.post("/api/agent-browser/open", json={"name": "A", "width": 99999, "height": 800}).status_code == 409
    assert api.post("/api/agent-browser/open", json={"name": "A", "width": 50, "height": 800}).status_code == 409
    assert fake.instances == []
    api.post("/api/agent-browser/open", json={"name": "A", "width": 1000, "height": 700})
    fb = fake.instances[0]
    orig = FakeBrowser.call

    def call(self, method, params=None, session=None, timeout=None):
        if method == "Page.getLayoutMetrics":
            return {"cssContentSize": {"width": 90000, "height": 900000}}
        return orig(self, method, params, session, timeout)
    fb.call = lambda m, p=None, s=None, t=None: call(fb, m, p, s, t)
    api.post("/api/agent-browser/screenshot", json={"name": "A", "full_page": True})
    clip = [p for m, p in fb.calls if m == "Page.captureScreenshot"][-1]["clip"]
    assert clip["width"] <= agentbrowser.MAX_SIDE and clip["height"] <= agentbrowser.MAX_FULL_HEIGHT


def test_forget_deletes_the_profile(api, fake, tmp_path):   # noqa: F811
    api.post("/api/agent-browser/open", json={"name": "A"})
    prof = tmp_path / "ab" / "A"
    prof.mkdir(parents=True, exist_ok=True)
    (prof / "Cookies").write_text("login")
    assert api.post("/api/agent-browser/forget", json={"name": "A"}).json() == {"closed": True, "profile_deleted": True}
    assert not prof.exists() and api.get("/api/agent-browser").json()["sessions"] == []
    assert api.post("/api/agent-browser/forget", json={"name": "A"}).json() == {"closed": False, "profile_deleted": False}
    assert api.post("/api/agent-browser/forget", json={"name": "../x"}).status_code == 409


def test_browser_log_rotates(tmp_path):
    log = tmp_path / "browser.log"
    log.write_bytes(b"x" * 100)
    browser._rotate_log(log, limit=1000)
    assert log.exists()
    log.write_bytes(b"x" * 2000)
    browser._rotate_log(log, limit=1000)
    assert not log.exists() and (tmp_path / "browser.log.1").stat().st_size == 2000


# -- the real thing: Chromium + the real proxy + the addon ------------------------------------------
@pytest.mark.skipif(browser.find_browser() is None, reason="needs Chromium")
def test_real_proxy_blocks_everything_the_agent_page_loads(proxy, wire, tmp_path, monkeypatch):
    """Navigation, fetch() from the page and iframes all carry the marker, so the proxy refuses
    loopback even though the host is "in scope"; an untagged browser still reaches it."""
    import time
    from blackwall import db
    wire.responses[b"GET /p"] = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<title>wire</title>ok")
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    real = cdp.Browser
    monkeypatch.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: real(*a, **{**k, "headless": True}))
    try:
        with real(f"127.0.0.1:{proxy}") as ctl:        # control: an untagged browser gets through
            sid = ctl.new_page()
            mark = ctl.mark()
            ctl.call("Page.navigate", {"url": wire.origin + "/p"}, sid)
            assert ctl.wait_event("Page.loadEventFired", sid, mark, 20)
        assert any(r.startswith(b"GET /p") for r in wire.requests)
        wire.requests.clear()
        s = agentbrowser.AgentSession("R", f"127.0.0.1:{proxy}", profile=tmp_path / "prof")
        try:
            s.nav(wire.origin + "/p")
            s.evaluate(f"fetch({wire.origin!r} + '/secret', {{mode: 'no-cors'}}).then(() => 'sent', () => 'failed')")
            s.evaluate(f"(() => {{ var f = document.createElement('iframe'); f.src = {wire.origin!r} + '/frame'; document.body.append(f); return 1 }})()")
            time.sleep(1.0)
        finally:
            s.close()
        assert wire.requests == [], "nothing may reach loopback from the agent browser"
        conn = db.connect()
        try:
            blocked = conn.execute("SELECT COUNT(*) FROM flows WHERE path LIKE '/secret%' OR path LIKE '/frame%' OR path='/p'").fetchone()[0]
        finally:
            conn.close()
        assert blocked >= 2
    finally:
        config.save(before)
