"""Agent browser: API + session logic against a fake CDP browser (no real window), plus an
opt-in real-browser test (BLACKWALL_REAL_BROWSER=1; it opens a visible window)."""
from __future__ import annotations

import base64
import os

import pytest

from blackwall import agentbrowser, browser, cdp


class FakeBrowser:
    """Stands in for cdp.Browser; records every CDP call."""
    instances: list["FakeBrowser"] = []
    eval_result: object = None

    def __init__(self, proxy=None, **kw):
        self.proxy, self.kw = proxy, kw
        self.calls: list[tuple[str, dict]] = []
        self.pages = [{"targetId": "T1", "type": "page", "url": "about:blank"}]
        self.open = True
        FakeBrowser.instances.append(self)

    def alive(self):
        return self.open

    def mark(self):
        return 0

    def wait_events(self, mark, timeout):
        import time
        time.sleep(min(timeout, 0.05))
        return [], mark

    def wait_event(self, *a, **k):
        return {"method": "Page.loadEventFired"}

    nav_events: list = []

    def events_since(self, mark, session=None):
        return list(FakeBrowser.nav_events), mark

    def call(self, method, params=None, session=None, timeout=None):
        params = params or {}
        self.calls.append((method, params))
        if method == "Target.getTargets":
            return {"targetInfos": list(self.pages)}
        if method == "Target.attachToTarget":
            return {"sessionId": "S-" + params["targetId"]}
        if method == "Target.createTarget":
            self.pages.append({"targetId": "T2", "type": "page", "url": "about:blank"})
            return {"targetId": "T2"}
        if method == "Page.navigate":
            return {"loaderId": "L"}
        if method == "Runtime.evaluate" and params.get("returnByValue") is False:   # browser_type's pick
            return {"result": {"type": "object", "subtype": "node", "objectId": "OBJ"}}
        if method == "Runtime.callFunctionOn":
            fn = params["functionDeclaration"]
            if "focus()" in fn:
                return {"result": {"value": {"focused": True, "tag": "input", "password": False, "length": 3}}}
            typed = [p["text"] for m, p in self.calls if m == "Input.insertText"]
            return {"result": {"value": len(typed[-1]) if typed else 0}}
        if method == "Runtime.evaluate":
            e = params["expression"]
            if e == "location.href":
                return {"result": {"value": "http://127.0.0.1/x"}}
            if e == "document.title":
                return {"result": {"value": "T"}}
            if "getBoundingClientRect" in e:
                return {"result": {"value": {"x": 10.0, "y": 20.0, "tag": "a", "visible": True}}}
            if "el.focus()" in e:
                return {"result": {"value": True}}
            if e == "BOOM":
                return {"result": {}, "exceptionDetails": {"text": "x", "exception": {"description": "ReferenceError: BOOM"}}}
            return {"result": {"value": FakeBrowser.eval_result}}
        if method == "Page.captureScreenshot":
            return {"data": base64.b64encode(b"\x89PNGfake").decode()}
        return {}

    def close(self):
        self.open = False

    def names(self):
        return [m for m, _ in self.calls]


@pytest.fixture
def fake(monkeypatch, tmp_path):
    FakeBrowser.instances.clear()
    FakeBrowser.eval_result = None
    FakeBrowser.nav_events = []
    monkeypatch.setattr(agentbrowser.cdp, "Browser", FakeBrowser)
    monkeypatch.setattr(agentbrowser, "sessions_root", lambda: tmp_path / "ab")
    monkeypatch.setattr(browser, "find_browser", lambda: "/usr/bin/chromium")
    monkeypatch.setattr("blackwall.web.browser_routes._proxy_listening", lambda port: True)
    monkeypatch.setattr(agentbrowser, "_listening", lambda proxy: True)
    monkeypatch.delenv("AGENT_PROXY_PORT", raising=False)
    monkeypatch.setenv("PROXY_PORT", "8080")
    from blackwall import config
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["target.test"]))
    yield FakeBrowser
    agentbrowser.manager.close_all()
    config.save(before)


def test_open_is_headed_persistent_and_proxied(api, fake, tmp_path):
    r = api.post("/api/agent-browser/open", json={"name": "A", "url": "http://target.test/"})
    assert r.status_code == 200, r.text
    fb = fake.instances[0]
    assert fb.proxy == "127.0.0.1:8081" and fb.kw["headless"] is False
    assert fb.kw["profile_dir"] == str(tmp_path / "ab" / "A")
    # the 1400x900 viewport is set via CDP (window resize does not work on Wayland)
    m = [p for n, p in fb.calls if n == "Emulation.setDeviceMetricsOverride"][0]
    assert (m["width"], m["height"]) == (1400, 900)
    assert r.json()["url"] == "http://127.0.0.1/x"
    # reopening the same name reuses the session
    api.post("/api/agent-browser/open", json={"name": "A"})
    assert len(fake.instances) == 1
    api.post("/api/agent-browser/open", json={"name": "B"})
    assert len(fake.instances) == 2
    names = {s["name"] for s in api.get("/api/agent-browser").json()["sessions"]}
    assert names == {"A", "B"}


def test_bad_name_unknown_session_and_scope(api, fake):
    assert api.post("/api/agent-browser/open", json={"name": "../x"}).status_code == 409
    assert api.post("/api/agent-browser/nav", json={"name": "Z", "url": "http://target.test/"}).status_code == 409
    api.post("/api/agent-browser/open", json={"name": "A"})
    assert api.post("/api/agent-browser/nav", json={"name": "A", "url": "http://evil.example/"}).status_code == 403
    assert api.post("/api/agent-browser/nav", json={"name": "A", "url": "file:///etc/passwd"}).status_code == 400


def test_requires_token(api, fake):
    from fastapi.testclient import TestClient
    from blackwall.web.app import app
    with TestClient(app, base_url="http://127.0.0.1:8000") as c:
        assert c.get("/api/agent-browser").status_code in (401, 403)


def test_nav_eval_text_and_js_error(api, fake):
    api.post("/api/agent-browser/open", json={"name": "A"})
    fb = fake.instances[0]
    assert api.post("/api/agent-browser/nav", json={"name": "A", "url": "http://target.test/p"}).json()["title"] == "T"
    assert ("Page.navigate", {"url": "http://target.test/p"}) in fb.calls
    fake.eval_result = {"a": [1, 2]}
    assert api.post("/api/agent-browser/eval", json={"name": "A", "expression": "x"}).json() == {"value": {"a": [1, 2]}}
    fake.eval_result = "hello world"
    t = api.post("/api/agent-browser/text", json={"name": "A", "max_chars": 5}).json()
    assert t["text"] == "hello" and t["truncated"] is True and t["chars"] == 11
    r = api.post("/api/agent-browser/eval", json={"name": "A", "expression": "BOOM"})
    assert r.status_code == 409 and "ReferenceError" in r.json()["detail"]


def test_eval_timeout_is_passed_through_and_explained(api, fake):
    api.post("/api/agent-browser/open", json={"name": "A"})
    fb = fake.instances[0]
    orig, seen = fb.call, []

    def call(method, params=None, session=None, timeout=None):
        if method == "Runtime.evaluate" and (params or {}).get("expression") == "SLOW":
            seen.append(timeout)
            raise cdp.CDPError("timeout waiting for Runtime.evaluate")
        return orig(method, params, session, timeout)
    fb.call = call
    r = api.post("/api/agent-browser/eval", json={"name": "A", "expression": "SLOW"})
    assert r.status_code == 409 and seen == [None]                      # default: the CDP timeout
    assert "within 30 s" in r.json()["detail"] and "timeout_s" in r.json()["detail"]
    r = api.post("/api/agent-browser/eval", json={"name": "A", "expression": "SLOW", "timeout_s": 90})
    assert seen[-1] == 90 and "within 90 s" in r.json()["detail"] and "up to 120 s" in r.json()["detail"]
    for bad in (0, -1, 121):
        r = api.post("/api/agent-browser/eval", json={"name": "A", "expression": "SLOW", "timeout_s": bad})
        assert r.status_code == 409 and "timeout_s" in r.json()["detail"]
    assert len(seen) == 2                                               # refused before evaluating
    fake.eval_result = 7
    assert api.post("/api/agent-browser/eval", json={"name": "A", "expression": "x", "timeout_s": 5}).json() == {"value": 7}


def test_click_sends_real_mouse_events(api, fake):
    api.post("/api/agent-browser/open", json={"name": "A"})
    fb = fake.instances[0]
    r = api.post("/api/agent-browser/click", json={"name": "A", "selector": "#go"})
    assert r.status_code == 200 and r.json()["clicked"] == {"x": 10.0, "y": 20.0}
    ev = [p for n, p in fb.calls if n == "Input.dispatchMouseEvent"]
    assert [e["type"] for e in ev] == ["mouseMoved", "mousePressed", "mouseReleased"]
    assert all((e["x"], e["y"]) == (10.0, 20.0) for e in ev)
    api.post("/api/agent-browser/click", json={"name": "A", "x": 5, "y": 6})
    assert api.post("/api/agent-browser/click", json={"name": "A"}).status_code == 409


def test_click_follows_a_new_tab(api, fake, monkeypatch):
    api.post("/api/agent-browser/open", json={"name": "A"})
    fb = fake.instances[0]
    orig = fb.call

    def call(method, params=None, session=None, timeout=None):
        if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased":
            fb.pages.append({"targetId": "T9", "type": "page", "url": "http://127.0.0.1/new"})
        return orig(method, params, session, timeout)
    fb.call = call
    api.post("/api/agent-browser/click", json={"name": "A", "text": "open"})
    assert ("Target.attachToTarget", {"targetId": "T9", "flatten": True}) in fb.calls


def test_type_uses_insert_text_and_key_events(api, fake):
    api.post("/api/agent-browser/open", json={"name": "A"})
    fb = fake.instances[0]
    r = api.post("/api/agent-browser/type", json={"name": "A", "text": "hi there", "selector": "#q", "clear": True, "submit": True})
    assert r.status_code == 200 and r.json()["typed"] == 8 and r.json()["value_length"] == 8
    assert "warning" not in r.json()
    assert ("Input.insertText", {"text": "hi there"}) in fb.calls
    keys = [p for n, p in fb.calls if n == "Input.dispatchKeyEvent"]
    assert [k["type"] for k in keys] == ["keyDown", "keyUp"] and keys[0]["key"] == "Enter" and keys[0]["text"] == "\r"
    assert api.post("/api/agent-browser/key", json={"name": "A", "key": "Tab"}).json()["key"] == "Tab"
    assert api.post("/api/agent-browser/key", json={"name": "A", "key": "nonsense"}).status_code == 409


def test_screenshot_sets_a_persistent_viewport(api, fake):
    api.post("/api/agent-browser/open", json={"name": "A"})
    fb = fake.instances[0]
    r = api.post("/api/agent-browser/screenshot", json={"name": "A", "width": 1000, "height": 700}).json()
    assert base64.b64decode(r["png_base64"]).startswith(b"\x89PNG") and r["viewport"] == [1000, 700]
    last = [p for n, p in fb.calls if n == "Emulation.setDeviceMetricsOverride"][-1]
    assert (last["width"], last["height"]) == (1000, 700)
    # a later screenshot keeps it, a tab switch re-applies it
    assert api.post("/api/agent-browser/screenshot", json={"name": "A"}).json()["viewport"] == [1000, 700]
    assert api.post("/api/agent-browser/screenshot", json={"name": "A", "width": 50, "height": 50}).status_code == 409


def test_close_keeps_profile_and_removes_session(api, fake):
    api.post("/api/agent-browser/open", json={"name": "A"})
    assert api.post("/api/agent-browser/close", json={"name": "A"}).json() == {"closed": True}
    assert api.get("/api/agent-browser").json()["sessions"] == []
    assert api.post("/api/agent-browser/close", json={"name": "A"}).json() == {"closed": False, "reason": "not open"}


def test_dead_window_gives_a_clear_error_and_reopens(api, fake):
    api.post("/api/agent-browser/open", json={"name": "A"})
    fake.instances[0].open = False   # user closed the window
    assert "Open it first" in api.post("/api/agent-browser/nav", json={"name": "A", "url": "http://target.test/"}).json()["detail"]
    api.post("/api/agent-browser/open", json={"name": "A"})
    assert len(fake.instances) == 2


def test_cdp_headed_args(monkeypatch, tmp_path):
    """cdp.Browser(headless=False) builds a windowed, persistent command line (Popen mocked)."""
    import subprocess

    seen = {}

    class P:
        returncode = None

        def poll(self):
            return None

        def wait(self, timeout=None): ...
        def kill(self): ...

    monkeypatch.setattr(subprocess, "Popen", lambda args, **k: seen.setdefault("args", args) and P())
    monkeypatch.setattr(cdp.Browser, "call", lambda self, *a, **k: {})
    monkeypatch.setattr(cdp.Browser, "_reader", lambda self: None)
    prof = tmp_path / "prof"
    b = cdp.Browser("127.0.0.1:8080", binary="/usr/bin/chromium", headless=False, profile_dir=str(prof),
                    isolate_services=False)
    a = seen["args"]
    assert "--headless=new" not in a and "--disable-gpu" not in a and "--remote-debugging-pipe" in a
    assert f"--user-data-dir={prof}" in a and "--proxy-server=127.0.0.1:8080" in a
    assert not any("accounts.google.com" in x for x in a)
    b.close()
    assert prof.exists()   # a persistent profile survives close


def test_info_leaves_an_unresponsive_tab_or_names_it(fake, tmp_path):
    s = agentbrowser.AgentSession("S", "127.0.0.1:8081", profile=tmp_path / "p")
    fb = fake.instances[0]
    fb.pages.append({"targetId": "T2", "type": "page", "url": "http://t2/"})
    orig = fb.call
    dead = {"S-T1"}

    def call(method, params=None, session=None, timeout=None):
        if method == "Runtime.evaluate" and session in dead:
            raise cdp.CDPError("timeout waiting for Runtime.evaluate")
        return orig(method, params, session, timeout)
    fb.call = call
    out = s.info()                       # T1 is frozen: the session moves on to T2
    assert out["alive"] is True and out["target"] == "T2"
    dead.add("S-T2")
    s.target = "T1"
    out = s.info()                       # nothing answers: the error names the tabs
    assert out["alive"] is False and "T1" in out["error"] and "http://t2/" in out["error"]
    assert s.target == "T1"              # and the session stays on the agent's own tab, not the last one tried
    s.close()


@pytest.mark.skipif(os.environ.get("BLACKWALL_REAL_BROWSER") != "1" or browser.find_browser() is None,
                    reason="opens a visible window: set BLACKWALL_REAL_BROWSER=1 (needs Chromium + a display)")
def test_real_browser_roundtrip(api, tmp_path, monkeypatch, wire):
    monkeypatch.setattr(agentbrowser, "sessions_root", lambda: tmp_path / "ab")
    monkeypatch.setattr("blackwall.web.browser_routes._proxy_listening", lambda port: True)
    monkeypatch.setattr(agentbrowser, "_listening", lambda proxy: True)
    monkeypatch.delenv("AGENT_PROXY_PORT", raising=False)
    monkeypatch.setenv("PROXY_PORT", "8080")
    wire.responses[b"GET /p"] = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n"
                                 b"<title>wire</title><input id=q><button onclick=\"document.title=document.getElementById('q').value\">go</button>")
    try:
        r = api.post("/api/agent-browser/open", json={"name": "R", "url": wire.origin + "/p"})
        assert r.status_code == 200, r.text
        api.post("/api/agent-browser/type", json={"name": "R", "selector": "#q", "text": "hello"})
        api.post("/api/agent-browser/click", json={"name": "R", "text": "go"})
        assert api.post("/api/agent-browser/eval", json={"name": "R", "expression": "document.title"}).json()["value"] == "hello"
        shot = api.post("/api/agent-browser/screenshot", json={"name": "R", "width": 800, "height": 600}).json()
        assert base64.b64decode(shot["png_base64"]).startswith(b"\x89PNG")
    finally:
        api.post("/api/agent-browser/close", json={"name": "R"})


@pytest.mark.skipif(browser.find_browser() is None, reason="needs Chromium")
def test_real_click_opening_popup_follows_new_tab(tmp_path, monkeypatch):
    """window.open(relative, '_blank', '') from a click: the popup used to stay frozen (about:blank,
    never navigating, never painting) while auto-attached and unresumed, which blocked the click's
    mouse ack and every later call on the new tab."""
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):      # also the "proxy": the browser sends absolute URLs
        def do_GET(self):
            if "/notes/create_note" in self.path:
                body = b"<title>created</title><h1>created</h1>"
            else:
                body = (b"<title>main</title><button id=b onclick=\"window.open('/notes/create_note?x=1',"
                        b"'_blank','')\">go</button>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    real = cdp.Browser
    monkeypatch.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: real(*a, **{**k, "headless": True, "timeout": 10.0}))
    s = agentbrowser.AgentSession("P", f"127.0.0.1:{srv.server_address[1]}", profile=tmp_path / "prof")
    try:
        s.nav("http://site.test/")
        out = s.click(selector="#b")
        assert out["alive"] is True, out
        assert out["url"] == "http://site.test/notes/create_note?x=1" and out["title"] == "created"
        assert s.evaluate("document.body.innerText").strip() == "created"
        assert base64.b64decode(s.screenshot()["png_base64"]).startswith(b"\x89PNG")
    finally:
        s.close()
        srv.shutdown()


_EDGE_PAGE = (b"<title>login</title><style>body{margin:0;font:16px sans-serif} .row{width:700px;padding:20px 0}"
              b" .wide{display:block;width:700px;text-align:left;position:relative}"
              b" .cover{position:absolute;left:300px;top:0;width:400px;height:60px}</style>"
              b"<h1>Sign in faster with passkeys</h1>"
              b"<div class=row><div><a href='#' onclick=\"document.title='link';return false\">"
              b"Continue without passkeys</a></div></div>"
              b"<div class=row style='position:relative'><button class=wide style='height:60px'"
              b" onclick=\"document.title='button'\">Use a password</button>"
              b"<div class=cover onclick=\"document.title='cover'\"></div></div>")


@pytest.mark.skipif(browser.find_browser() is None, reason="needs Chromium")
def test_real_click_by_text_hits_the_text_not_the_block(tmp_path, monkeypatch):
    """Field (Auth0): browser_click(text="Continue without passkeys") missed the link. Its wrapper blocks have
    the same innerText and come first in document order, so the widest one (up to <html>) was taken and its
    middle clicked, far right of the left-aligned link. Now the innermost element is taken (its clickable
    ancestor), and the click goes to the middle of the text itself: a wide button whose right part is
    covered by another element is clicked on its text, not on the cover."""
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):      # also the "proxy": the browser sends absolute URLs
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(_EDGE_PAGE)))
            self.end_headers()
            self.wfile.write(_EDGE_PAGE)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    real = cdp.Browser
    monkeypatch.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: real(*a, **{**k, "headless": True, "timeout": 10.0}))
    s = agentbrowser.AgentSession("E", f"127.0.0.1:{srv.server_address[1]}", profile=tmp_path / "prof")
    try:
        s.nav("http://site.test/")
        out = s.click(text="Continue without passkeys")
        assert out["title"] == "link", out
        assert out["clicked"]["x"] < 300 and out["clicked"]["on"] == "text"    # not the 700px block's middle
        out = s.click(text="use a password")
        assert out["title"] == "button" and out["clicked"]["on"] == "text", out
        assert s.click(text="Continue without passkeys")["title"] == "link"
        out = s.click(selector="button.wide")            # a selector still clicks the element's middle
        assert out["title"] == "cover" and out["clicked"]["x"] == 350.0 and out["clicked"]["on"] == "element"
    finally:
        s.close()
        srv.shutdown()


def test_watcher_keeps_only_the_iframe_targets_it_attached_itself(fake, tmp_path):
    """Auto-attached workers/frames are dropped; an iframe target that _frame_eval is attaching is not."""
    s = agentbrowser.AgentSession("W", "127.0.0.1:8081", profile=tmp_path / "p")
    fb = fake.instances[0]
    s._own_frames.add("F1")
    for tid, sid in (("F1", "S-F1"), ("F2", "S-F2")):
        s._on_event({"method": "Target.attachedToTarget",
                     "params": {"sessionId": sid, "targetInfo": {"type": "iframe", "targetId": tid}}})
    detached = [p["sessionId"] for n, p in fb.calls if n == "Target.detachFromTarget"]
    assert detached == ["S-F2"]
    s.close()


@pytest.mark.skipif(browser.find_browser() is None, reason="needs Chromium")
def test_real_eval_and_text_inside_frames(tmp_path, monkeypatch):
    """Field (Box Notes inside app.box.com): the app ran in a cross-origin iframe and eval/text only reached
    the top frame. `frame` picks one child frame by URL text: a cross-origin (out-of-process) iframe and a
    same-origin one, in the frame's own JS world; no / several matches list the frame URLs."""
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):      # also the "proxy": the browser sends absolute URLs
        def do_GET(self):
            host = self.headers.get("Host", "")
            if host.startswith("notes.other.test"):
                body = b"<p>inner note text</p><script>window.who = 'oopif:' + location.host</script>"
            elif "/same" in self.path:
                body = b"<p>same-origin frame</p><script>window.who = 'same:' + location.pathname</script>"
            else:
                body = (b"<title>top</title><p>top text</p><script>window.who = 'top'</script>"
                        b"<iframe src='http://notes.other.test/app?fileId=1'></iframe>"
                        b"<iframe src='http://site.test/same?x=1'></iframe>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    real = cdp.Browser
    monkeypatch.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: real(*a, **{**k, "headless": True, "timeout": 10.0}))
    s = agentbrowser.AgentSession("F", f"127.0.0.1:{srv.server_address[1]}", profile=tmp_path / "prof")
    try:
        s.nav("http://site.test/")
        import time
        for _ in range(50):                  # the iframes load after the top page's load event
            if any(f["target"] for f in s._frames(s._ensure_page())) and len(s._frames(s._ensure_page())) >= 3:
                break
            time.sleep(0.1)
        assert s.evaluate("window.who") == "top"                       # no frame: as before
        assert s.evaluate("window.who", frame="notes.other.test") == "oopif:notes.other.test"
        assert s.evaluate("window.who", frame="/same?") == "same:/same"
        t = s.text(frame="notes.other.test")
        assert t["text"].strip() == "inner note text" and t["url"] == "http://site.test/"
        assert s.text()["text"].strip() == "top text"
        for frame, start in (("nowhere.test", "No frame"), ("?", "2 frames")):
            with pytest.raises(agentbrowser.AgentBrowserError) as e:
                s.evaluate("1", frame=frame)
            assert str(e.value).startswith(start)
            assert "http://notes.other.test/app?fileId=1" in str(e.value) and "http://site.test/same?x=1" in str(e.value)
        assert s.evaluate("window.who", frame="notes.other.test") == "oopif:notes.other.test"   # again: no leftovers
        assert s.info()["alive"] is True
    finally:
        s.close()
        srv.shutdown()


def test_api_and_mcp_pass_frame_through(api, fake, monkeypatch):
    from blackwall import mcp_server as m
    from blackwall.mcp_tools import browser as mcp_browser
    api.post("/api/agent-browser/open", json={"name": "A"})
    r = api.post("/api/agent-browser/eval", json={"name": "A", "expression": "1", "frame": "notes.test"})
    assert r.status_code == 409 and "No frame of this tab match 'notes.test'" in r.json()["detail"]
    r = api.post("/api/agent-browser/text", json={"name": "A", "frame": "notes.test"})
    assert r.status_code == 409 and "No frame" in r.json()["detail"]
    sent = []
    monkeypatch.setattr(mcp_browser, "_ab", lambda path, body=None, **k: sent.append((path, body)) or {"value": 1, "text": ""})
    m.browser_eval("1", frame="notes.test")
    m.browser_text(frame="notes.test")
    m.browser_eval("1")
    assert [b.get("frame") for _, b in sent] == ["notes.test", "notes.test", None]


def test_mcp_browser_eval_passes_timeout_s(monkeypatch):
    from blackwall import mcp_server as m
    from blackwall.mcp_tools import browser as mcp_browser
    sent = []
    monkeypatch.setattr(mcp_browser, "_ab", lambda path, body=None, **k: sent.append(body) or {"value": 1})
    m.browser_eval("1")
    m.browser_eval("1", timeout_s=100)
    assert "timeout_s" not in sent[0] and sent[1]["timeout_s"] == 100      # default body unchanged
    for bad in (0, 121):
        with pytest.raises(ValueError, match="timeout_s"):
            m.browser_eval("1", timeout_s=bad)
    assert len(sent) == 2
