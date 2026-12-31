"""Agent browser containment: MCP allow-list, API loopback refusal, proxy-side tagging, plus
the robustness fixes (event marks, JS dialogs, viewport bounds, forget, log rotation)."""
from __future__ import annotations

import asyncio
import json
import threading

import pytest

from blackwall import agentbrowser, browser, cdp, config, mcp_server
from blackwall.mcp_tools import engine as mcp_engine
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
    monkeypatch.setattr(mcp_engine, "_client", lambda: _FakeClient())
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(mcp_engine, "_raise_for", lambda r: None)
    return _FakeClient


def test_mcp_browser_tools_refuse_with_empty_allow_list(mcp, monkeypatch):
    monkeypatch.delenv("BLACKWALL_ALLOWED_HOSTS", raising=False)
    calls = [lambda: mcp_server.browser_open("A", "http://a.test/"), lambda: mcp_server.browser_nav("http://a.test/"),
             lambda: mcp_server.browser_eval("1"), lambda: mcp_server.browser_click(selector="a"),
             lambda: mcp_server.browser_type("x"), lambda: mcp_server.browser_key("Enter"),
             lambda: mcp_server.browser_text(), lambda: mcp_server.browser_screenshot()]
    for c in calls:
        with pytest.raises(ValueError, match="BLACKWALL_ALLOWED_HOSTS"):
            c()
    assert mcp.calls == []   # nothing reached the API


def test_mcp_housekeeping_works_without_an_allow_list(mcp, monkeypatch):
    """list / close / forget send nothing to a target: they must still work to clean up (N3)."""
    monkeypatch.delenv("BLACKWALL_ALLOWED_HOSTS", raising=False)
    mcp_server.browser_list()
    mcp_server.browser_close("A")
    mcp_server.browser_forget("A")
    assert [c[0] for c in mcp.calls] == ["/api/agent-browser", "/api/agent-browser/close", "/api/agent-browser/forget"]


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


# -- proxy layer (the addon): classification by LISTENER ------------------------------------------
AGENT_PORT = 18081


def _run_request(host: str, agent: bool, cfg: dict, *, how: str = "mode", extra_headers=None):
    from mitmproxy.proxy.mode_specs import ProxyMode
    from mitmproxy.test import tflow
    from blackwall import addon
    flow = tflow.tflow()
    flow.request.host = host
    flow.request.headers["Host"] = host
    flow.client_conn.sni = host     # tflow's TLS client says SNI "address"; a real browser names the host it asks for
    for k, v in (extra_headers or {}).items():
        flow.request.headers[k] = v
    port = AGENT_PORT if agent else 8080
    if how == "mode":
        flow.client_conn.proxy_mode = ProxyMode.parse("regular" if not agent else f"regular@{port}")
    else:
        flow.client_conn.sockname = ("127.0.0.1", port)
    before = dict(config.load())
    config.save(cfg)
    try:
        a = addon.BlackwallAddon.__new__(addon.BlackwallAddon)
        a.held, a.live_ws = {}, {}
        asyncio.run(a.request(flow))
    finally:
        config.save(before)
    return flow


@pytest.fixture
def agent_port_env(monkeypatch):
    monkeypatch.setenv("AGENT_PROXY_PORT", str(AGENT_PORT))


@pytest.mark.parametrize("how", ["mode", "sockname"])
def test_addon_contains_flows_of_the_agent_listener(agent_port_env, how):
    on = _cfg(scope_enabled=True, allowed_hosts=["target.test", "127.0.0.1"])
    # loopback is blocked even when it is "in scope"; a BLOCKED row is stored (blackwall_blocked)
    f = _run_request("127.0.0.1", True, on, how=how)
    assert f.response.status_code == 403 and f.metadata["blackwall_blocked"] and "loopback" in f.response.text
    # strict scope: off / empty -> blocked; out of scope -> blocked; in scope -> goes out
    assert _run_request("target.test", True, _cfg(scope_enabled=False), how=how).response.status_code == 403
    assert _run_request("target.test", True, _cfg(scope_enabled=True, allowed_hosts=[]), how=how).response.status_code == 403
    assert _run_request("other.test", True, on, how=how).response.status_code == 403
    assert "scope" in _run_request("other.test", True, on, how=how).response.text
    assert _run_request("target.test", True, on, how=how).response is None
    # the regular listener keeps the old semantics (the user's browser, tools)
    assert _run_request("anything.test", False, _cfg(scope_enabled=False), how=how).response is None
    assert _run_request("127.0.0.1", False, on, how=how).response is None


def test_addon_ui_hosts_blocked_for_the_agent_listener(agent_port_env, monkeypatch):
    monkeypatch.setenv("BLACKWALL_UI_HOSTS", "bw.lan")
    on = _cfg(scope_enabled=True, allowed_hosts=["bw.lan"])
    assert _run_request("bw.lan", True, on).response.status_code == 403
    assert _run_request("bw.lan", False, on).response is None


@pytest.mark.parametrize("how", ["mode", "sockname"])
def test_agent_listener_flows_are_stored_as_agent_proxy(agent_port_env, how):
    """History tells the agent listener's flows (agent browser, a caged agent's client) from the human's proxy
    traffic: source ``agent-proxy``; no owner is written (the listener has no token); a tool-source header a page
    sends cannot relabel them; blocked stays ``blocked``; the regular listener keeps ``proxy`` / its tool tags."""
    from blackwall import addon, db
    on = _cfg(scope_enabled=True, allowed_hosts=["target.test"])
    a = addon.BlackwallAddon.__new__(addon.BlackwallAddon)
    a.conn = db.connect()
    try:
        def stored(flow):
            a._store(flow)
            return a.conn.execute("SELECT source, owner FROM flows ORDER BY id DESC LIMIT 1").fetchone()
        assert tuple(stored(_run_request("target.test", True, on, how=how))) == ("agent-proxy", None)
        spoof = _run_request("target.test", True, on, how=how, extra_headers={addon.SOURCE_HEADER: "crawler-js"})
        assert tuple(stored(spoof)) == ("agent-proxy", None)
        assert stored(_run_request("other.test", True, on, how=how))["source"] == "blocked"
        assert stored(_run_request("target.test", False, on, how=how))["source"] == "proxy"
        tool = _run_request("target.test", False, on, how=how, extra_headers={addon.SOURCE_HEADER: "crawler-js"})
        assert stored(tool)["source"] == "crawler-js"
    finally:
        a.conn.close()


def test_without_a_configured_agent_port_nothing_is_agent_traffic(monkeypatch):
    monkeypatch.delenv("AGENT_PROXY_PORT", raising=False)
    assert _run_request("127.0.0.1", True, _cfg(scope_enabled=False)).response is None


def test_no_marker_header_is_involved():
    """The old header scheme is gone: nothing in the code path adds or reads one."""
    import inspect
    from blackwall import addon
    assert not hasattr(config, "AGENT_HEADER") and not hasattr(addon, "AGENT_HEADER")
    assert "setExtraHTTPHeaders" not in inspect.getsource(agentbrowser)
    # and a request that happens to carry a header of that name on the regular listener is not "agent"
    f = _run_request("127.0.0.1", False, _cfg(scope_enabled=False), extra_headers={"x-blackwall-agent": "1"})
    assert f.response is None


def test_agent_port_config(monkeypatch):
    monkeypatch.delenv("AGENT_PROXY_PORT", raising=False)
    assert config.agent_proxy_port(9090) == 9091 and config.agent_listener_port() is None
    monkeypatch.setenv("AGENT_PROXY_PORT", "9500")
    assert config.agent_proxy_port(9090) == 9500 and config.agent_listener_port() == 9500
    monkeypatch.setenv("AGENT_PROXY_PORT", "junk")
    assert config.agent_proxy_port(9090) == 9091


def test_network_modes_include_the_agent_listener():
    from blackwall import netcfg
    base = netcfg.normalize_settings({})
    assert netcfg.mitm_options(base)["mode"] == ["regular"]
    assert netcfg.mitm_options(base)["connection_strategy"] == "lazy"
    assert netcfg.mitm_options(base, 8081)["mode"] == ["regular", "regular@8081"]
    up = netcfg.normalize_settings({"upstream": "http://10.0.0.1:3128", "reverse": ["https://a.test@9001"]})
    assert netcfg.mitm_options(up, 8081)["mode"] == [
        "upstream:http://10.0.0.1:3128", "upstream:http://10.0.0.1:3128@8081", "reverse:https://a.test@9001"]


def test_start_proxy_command_has_both_listeners(monkeypatch):
    from blackwall import launch
    monkeypatch.delenv("AGENT_PROXY_PORT", raising=False)      # the session's proxy fixture sets it
    seen = {}
    monkeypatch.setattr(launch.subprocess, "Popen", lambda cmd, **k: seen.update(cmd=cmd, env=k["env"]))
    launch.start_proxy(9090, "127.0.0.1")
    cmd = seen["cmd"]
    assert cmd[cmd.index("--listen-port") + 1] == "9090"
    modes = [cmd[i + 1] for i, c in enumerate(cmd) if c == "--mode"]
    assert modes == ["regular", "regular@9091"] and seen["env"]["AGENT_PROXY_PORT"] == "9091"
    assert "connection_strategy=lazy" in cmd
    with pytest.raises(ValueError):
        launch.start_proxy(9090, "127.0.0.1", agent_port=9090)


# -- the session: no header, no Network domain, listener required -----------------------------------
def test_session_uses_the_agent_listener_and_sets_no_headers(api, fake):   # noqa: F811
    assert api.post("/api/agent-browser/open", json={"name": "A"}).status_code == 200
    fb = fake.instances[0]
    assert fb.proxy == "127.0.0.1:8081"
    assert not any(m.startswith("Network.") for m in fb.names())
    # auto-attach is set once, at the browser level, without pausing targets
    assert [p for m, p in fb.calls if m == "Target.setAutoAttach"] == [
        {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True}]
    s = agentbrowser.manager.get("A")
    fb.calls.clear()
    # a new tab opened by the page/user is followed (newest tab) and its dialogs are watched
    s._on_event({"method": "Target.attachedToTarget", "params": {
        "sessionId": "CH2", "waitingForDebugger": False, "targetInfo": {"type": "page", "targetId": "T7"}}})
    assert ("Page.enable", {}) in fb.calls and s._recent[-1] == "T7"
    # workers / frames are not kept attached (nobody reads them) and are never resumed or tagged
    fb.calls.clear()
    s._on_event({"method": "Target.attachedToTarget", "params": {
        "sessionId": "W1", "waitingForDebugger": False, "targetInfo": {"type": "worker", "targetId": "W"}}})
    assert fb.names() == ["Target.detachFromTarget"]
    assert not any(m.startswith("Network.") for m in fb.names())


def test_agent_browser_refuses_without_the_agent_listener(api, fake, monkeypatch):   # noqa: F811
    monkeypatch.setattr(agentbrowser, "_listening", lambda proxy: False)
    with pytest.raises(agentbrowser.AgentBrowserError, match="agent proxy listener"):
        agentbrowser.manager.open("A", None, "127.0.0.1:8081")
    assert fake.instances == []
    asked = []         # manager.open refuses too: only the recorded call shows that the endpoint itself asked
    monkeypatch.setattr("blackwall.web.browser_routes._proxy_listening", lambda port: bool(asked.append(port)))
    r = api.post("/api/agent-browser/open", json={"name": "A"})
    assert asked == [8081]
    assert r.status_code == 409 and "agent proxy listener" in r.json()["detail"]
    with pytest.raises(agentbrowser.AgentBrowserError):
        agentbrowser.AgentSession("Z", "")


def test_chromium_does_not_bypass_the_proxy_for_loopback(monkeypatch, tmp_path):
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
    cdp.Browser("127.0.0.1:8081", binary="/x", profile_dir=str(tmp_path / "p"), headless=False, isolate_services=False).close()
    a = seen["args"]
    assert "--proxy-server=127.0.0.1:8081" in a
    bypass = [x for x in a if x.startswith("--proxy-bypass-list=")][0]
    assert "<-loopback>" in bypass       # loopback is NOT bypassed: it reaches the listener and is blocked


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
    # ... and what they weigh together is limited too; the newest stays, however large
    for size in (cdp.MAX_EVENT_BYTES // 2, cdp.MAX_EVENT_BYTES // 2 + 1, 10, cdp.MAX_EVENT_BYTES * 2):
        b._push({"method": "Big", "params": {"n": size}}, size)
        assert b._events[-1]["params"]["n"] == size and b._weight == sum(b._sizes) and len(b._sizes) == len(b._events)
    assert len(b._events) == 1 and b.mark() == new + 4 and len(b.events_since(new + 3)[0]) == 1
    b.close()


def test_a_long_text_of_the_page_is_cut_when_it_arrives(tmp_path, monkeypatch):
    import os
    import subprocess

    class P:
        returncode = None
        def poll(self): return None
        def wait(self, timeout=None): ...
        def kill(self): ...
    monkeypatch.setattr(subprocess, "Popen", lambda args, **k: P())
    monkeypatch.setattr(cdp.Browser, "call", lambda self, *a, **k: {})
    b = cdp.Browser(None, binary="/x", profile_dir=str(tmp_path / "p"))
    r, w = os.pipe()
    b._reader_thread.join(5)
    b._r.close()
    b._r = os.fdopen(r, "rb", buffering=0)
    big = "x" * 300_000

    def write():
        for m in ({"method": "Runtime.consoleAPICalled", "params": {"args": [{"value": big}]}},
                  {"method": "Fetch.requestPaused", "params": {"postData": big}}, {"method": "Page.loadEventFired"}):
            data = json.dumps(m).encode() + b"\0"
            while data:
                data = data[os.write(w, data):]
        os.close(w)
    t = threading.Thread(target=write)
    t.start()
    b._reader()
    t.join()
    said, paused, load = b._events
    assert len(said["params"]["args"][0]["value"]) == cdp.MAX_PAGE_WORDS and paused["params"]["postData"] == big
    assert load["method"] == "Page.loadEventFired" and b._weight < 400_000
    b.close()


def test_a_long_body_of_a_page_is_not_kept():
    import base64
    def req(body):
        return {"postData": body, "postDataEntries": [{"bytes": base64.b64encode(body.encode()).decode()}], "hasPostData": True}
    fits, long = req("a" * cdp.MAX_SENT_BODY), req("a" * (cdp.MAX_SENT_BODY + 1))
    before = dict(fits)
    cdp._drop_long_body(fits)
    cdp._drop_long_body(long)
    assert fits == before and long == {"hasPostData": True, "bodyDropped": True}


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
def _dialog(s, kind, msg, sid=None):
    s._on_event({"method": "Page.javascriptDialogOpening", "sessionId": sid or s.sid,
                 "params": {"type": kind, "message": msg}})


def test_js_dialogs_are_handled_and_reported(api, fake):   # noqa: F811
    api.post("/api/agent-browser/open", json={"name": "A"})
    fb = fake.instances[0]
    s = agentbrowser.manager.get("A")
    with s._acting():       # a dialog that opens during an agent action is the agent's
        for kind, msg in (("alert", "hi"), ("confirm", "Delete everything?"), ("beforeunload", "x" * 500)):
            _dialog(s, kind, msg)
    handled = [p["accept"] for m, p in fb.calls if m == "Page.handleJavaScriptDialog"]
    assert handled == [True, False, True]      # confirm is dismissed, never "agreed" to
    r = api.post("/api/agent-browser/nav", json={"name": "A", "url": "http://target.test/"}).json()
    assert [d["type"] for d in r["dialogs"]] == ["alert", "confirm", "beforeunload"]
    assert r["dialogs"][1]["action"] == "dismissed" and len(r["dialogs"][2]["message"]) <= 201
    # reported once
    assert "dialogs" not in api.post("/api/agent-browser/nav", json={"name": "A", "url": "http://target.test/"}).json()
    # eval reports them too
    with s._acting():
        _dialog(s, "alert", "m")
    assert api.post("/api/agent-browser/eval", json={"name": "A", "expression": "1"}).json()["dialogs"][0]["message"] == "m"


def test_dialog_of_the_user_is_left_to_the_user(api, fake, monkeypatch):   # noqa: F811
    api.post("/api/agent-browser/open", json={"name": "A"})
    fb = fake.instances[0]
    s = agentbrowser.manager.get("A")
    s._grace_until = 0.0
    fb.calls.clear()
    _dialog(s, "confirm", "Really log out?")     # no agent action running, grace window over
    assert not any(m == "Page.handleJavaScriptDialog" for m, _ in fb.calls)
    d = s.take_dialogs()
    assert len(d) == 1 and d[0]["type"] == "confirm" and "user" in d[0]["action"]
    s._on_event({"method": "Page.javascriptDialogClosed", "sessionId": s.sid, "params": {"result": True}})   # answered
    # right after an action it is still treated as the agent's (the action may have caused it)
    s.evaluate("1")
    _dialog(s, "confirm", "from the click")
    assert [p["accept"] for m, p in fb.calls if m == "Page.handleJavaScriptDialog"] == [False]
    monkeypatch.setattr(agentbrowser, "DIALOG_GRACE", 0.0)
    s.evaluate("1")
    fb.calls.clear()
    _dialog(s, "alert", "later")
    assert not any(m == "Page.handleJavaScriptDialog" for m, _ in fb.calls)


def test_dialog_handled_twice_is_reported_once(api, fake, monkeypatch):   # noqa: F811
    api.post("/api/agent-browser/open", json={"name": "A"})
    s = agentbrowser.manager.get("A")
    orig = FakeBrowser.call

    def call(self, method, params=None, session=None, timeout=None):
        if method == "Page.handleJavaScriptDialog":
            raise cdp.CDPError("No dialog is showing")
        return orig(self, method, params, session, timeout)
    monkeypatch.setattr(FakeBrowser, "call", call)
    with s._acting():
        _dialog(s, "alert", "m", "x")
    assert s.take_dialogs() == []


def test_recent_and_forget_are_thread_safe(api, fake, tmp_path):   # noqa: F811
    api.post("/api/agent-browser/open", json={"name": "A"})
    s = agentbrowser.manager.get("A")
    assert hasattr(s, "_tlock")
    errs = []

    def churn(i):
        try:
            for n in range(300):
                s._note_page(f"T{i}-{n % 5}")
                with s._tlock:
                    list(s._recent)
        except Exception as e:  # noqa: BLE001
            errs.append(e)
    ts = [threading.Thread(target=churn, args=(i,)) for i in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert errs == []
    # forget holds the lock of its name: a concurrent open() of it waits instead of racing the rmtree
    prof = tmp_path / "ab" / "A"
    prof.mkdir(parents=True, exist_ok=True)
    order = []
    orig = agentbrowser.shutil.rmtree

    def slow_rmtree(*a, **k):
        order.append("rm-start")
        import time as _t
        _t.sleep(0.3)
        orig(*a, **k)
        order.append("rm-end")
    agentbrowser.shutil.rmtree = slow_rmtree
    try:
        t = threading.Thread(target=lambda: agentbrowser.manager.forget("A"))
        t.start()
        import time as _t
        _t.sleep(0.1)
        agentbrowser.manager.open("A", None, "127.0.0.1:8081")
        order.append("open-done")
        t.join()
    finally:
        agentbrowser.shutil.rmtree = orig
    assert order == ["rm-start", "rm-end", "open-done"]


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


# -- the real thing: Chromium + a real proxy with the agent listener + the addon ----------------------
def _wait_until(pred, timeout=20.0):
    import time
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.2)
    return False


@pytest.mark.skipif(browser.find_browser() is None, reason="needs Chromium")
def test_real_agent_listener_end_to_end(wire, tmp_path, tmp_path_factory, monkeypatch):
    """Headless Chromium through a real mitmdump (normal + agent listener) whose upstream is the
    wire server (so in-scope fake hosts need no DNS). Navigation, fetch, iframe and a worker to
    loopback never leave; in-scope hosts do; a simple cross-origin GET is NOT preflighted; and
    no marker header exists anywhere on the wire."""
    import socket
    import subprocess  # noqa: F401
    import time
    from conftest import _free_port, start_mitm, stop_mitm
    from blackwall import db
    port, agent_port = _free_port(), _free_port()
    monkeypatch.setenv("AGENT_PROXY_PORT", str(agent_port))
    W = wire.port
    page = ("<title>agent</title><script>"
            "fetch('http://other.test/simple').catch(()=>{});"
            "fetch('http://other.test/custom',{headers:{'X-Custom':'1'}}).catch(()=>{});"
            f"fetch('http://127.0.0.1:{W}/secret').catch(()=>{{}});"
            f"new Worker(URL.createObjectURL(new Blob([\"fetch('http://127.0.0.1:{W}/worker').catch(()=>{{}})\"])));"
            f"</script><iframe src='http://127.0.0.1:{W}/frame'></iframe><iframe src='http://target.test/inner'></iframe>")
    hdr = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: %d\r\n\r\n"
    wire.responses[b"GET http://target.test/p "] = hdr % len(page.encode()) + page.encode()
    wire.responses[b"OPTIONS http://other.test/custom"] = (
        b"HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: x-custom\r\n"
        b"Connection: close\r\n\r\n")
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1", "target.test", "other.test"],
                     excluded_hosts=[], network=dict(before["network"], upstream=f"http://127.0.0.1:{W}")))
    proc = start_mitm(tmp_path_factory.mktemp("mitm2"), port, agent_port)
    real = cdp.Browser
    monkeypatch.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: real(*a, **{**k, "headless": True}))
    try:
        def ready(p):    # the addon applies the upstream (and keeps both listeners) within ~1 s
            try:
                with socket.create_connection(("127.0.0.1", p), timeout=2) as c:
                    c.sendall(b"GET http://target.test/ready HTTP/1.1\r\nHost: target.test\r\nConnection: close\r\n\r\n")
                    c.settimeout(3)
                    return c.recv(100).startswith(b"HTTP/1.1 200")
            except OSError:
                return False
        assert _wait_until(lambda: ready(agent_port)) and _wait_until(lambda: ready(port))
        # control: the normal listener lets loopback through (in scope)
        wire.requests.clear()
        with real(f"127.0.0.1:{port}") as ctl:
            sid = ctl.new_page()
            mark = ctl.mark()
            ctl.call("Page.navigate", {"url": f"http://127.0.0.1:{W}/control"}, sid)
            assert ctl.wait_event("Page.loadEventFired", sid, mark, 20)
        assert any(b"/control" in r.split(b"\r\n", 1)[0] for r in wire.requests)
        wire.requests.clear()

        s = agentbrowser.AgentSession("R", f"127.0.0.1:{agent_port}", profile=tmp_path / "prof")
        try:
            s.nav(f"http://127.0.0.1:{W}/nav")                     # top-level navigation to loopback
            s.nav("http://target.test/p")
            time.sleep(2.0)
            assert _wait_until(lambda: any(b"/inner" in r for r in wire.requests), 5)
        finally:
            s.close()
        lines = [r.split(b"\r\n", 1)[0].decode("latin1") for r in wire.requests]
        assert not any(f"127.0.0.1:{W}" in ln for ln in lines), f"loopback reached the target: {lines}"
        assert any(ln.startswith("GET http://other.test/simple ") for ln in lines)
        assert not any(ln.startswith("OPTIONS http://other.test/simple") for ln in lines), "simple GET was preflighted"
        pre = [r for r in wire.requests if r.startswith(b"OPTIONS http://other.test/custom")]
        assert pre and b"access-control-request-headers: x-custom" in pre[0].lower()   # only the page's own header
        assert not any(b"x-blackwall" in r.lower() for r in wire.requests), "a marker header reached the target"
        conn = db.connect()
        try:
            rows = conn.execute("SELECT path, error FROM flows WHERE source='blocked' AND host='127.0.0.1'").fetchall()
        finally:
            conn.close()
        assert any(r[0] == "/nav" for r in rows) and all(config.BLOCKED_REASON in (r[1] or "") for r in rows)
    finally:
        stop_mitm(proc)
        config.save(before)


@pytest.mark.skipif(browser.find_browser() is None, reason="needs Chromium")
def test_real_agent_listener_blocks_everything_without_scope(wire, tmp_path, tmp_path_factory, monkeypatch):
    """No scope defined: the agent listener lets nothing out, not even a fake in-scope-looking host."""
    from conftest import _free_port, start_mitm, stop_mitm
    port, agent_port = _free_port(), _free_port()
    monkeypatch.setenv("AGENT_PROXY_PORT", str(agent_port))
    before = dict(config.load())
    config.save(dict(before, scope_enabled=False, network=dict(before["network"], upstream=f"http://127.0.0.1:{wire.port}")))
    proc = start_mitm(tmp_path_factory.mktemp("mitm3"), port, agent_port)
    real = cdp.Browser
    monkeypatch.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: real(*a, **{**k, "headless": True}))
    try:
        import time
        time.sleep(2.5)    # let the addon apply the network settings
        s = agentbrowser.AgentSession("N", f"127.0.0.1:{agent_port}", profile=tmp_path / "prof")
        try:
            s.nav("http://target.test/p")
            s.evaluate("fetch('http://other.test/x').then(() => 1, () => 0)")
        finally:
            s.close()
        assert wire.requests == [], [r[:60] for r in wire.requests]
    finally:
        stop_mitm(proc)
        config.save(before)


@pytest.mark.skipif(browser.find_browser() is None, reason="needs Chromium")
def test_blocked_https_target_gets_no_connection_at_all(tmp_path, tmp_path_factory, monkeypatch):
    """mitmproxy's default (eager) connection strategy dials the target at CONNECT time, before
    the addon can refuse the request: a blocked host would still receive a TLS ClientHello."""
    import socket
    import threading
    import time
    from conftest import _free_port, start_mitm, stop_mitm
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    hits = []

    def accept():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            hits.append(c.recv(50))
            c.close()
    threading.Thread(target=accept, daemon=True).start()
    port, agent_port = _free_port(), _free_port()
    monkeypatch.setenv("AGENT_PROXY_PORT", str(agent_port))
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"], excluded_hosts=[]))
    proc = start_mitm(tmp_path_factory.mktemp("mitm4"), port, agent_port)
    real = cdp.Browser
    monkeypatch.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: real(*a, **{**k, "headless": True}))
    try:
        time.sleep(1.5)
        s = agentbrowser.AgentSession("H", f"127.0.0.1:{agent_port}", profile=tmp_path / "prof")
        try:
            s.nav(f"https://127.0.0.1:{srv.getsockname()[1]}/x")
            time.sleep(1.0)
        finally:
            s.close()
        assert hits == []
    finally:
        srv.close()
        stop_mitm(proc)
        config.save(before)
