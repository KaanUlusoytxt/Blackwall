"""Agent browser, bugs of the 2026-12 hunt, on real Chromium: smooth scrolling, two dialogs in a row, half emoji,
an old domain cookie next to a handed-over one, an open dialog, text lengths, punctuation keys, a hidden tab and
closing a busy session. The page server is also the "proxy" (the browser sends it absolute URLs)."""
from __future__ import annotations

import http.server
import threading
import time
from urllib.parse import urlsplit

import pytest
from fastapi.responses import JSONResponse

from blackwall import agentbrowser, browser, cdp

pytestmark = pytest.mark.skipif(browser.find_browser() is None, reason="needs Chromium")

_FAR = b"<title>start</title>%s<div style='height:3000px'></div><button id=b onclick=\"document.title='hit'\">Far down</button>"
_PAGES = {
    "/plain": _FAR % b"",
    "/smooth": _FAR % b"<style>:root{scroll-behavior:smooth}</style>",
    "/offscreen": b"<title>start</title><button id=b style='position:absolute;left:-9999px'>Gone</button>",
    "/dialogs": b"""<button id=ac onclick="alert('Saved');window.res=confirm('Delete account?')">ac</button>
        <button id=ap onclick="alert('Saved');window.res=prompt('Name','x')">ap</button>
        <button id=many onclick="window.res=[];for(var i=0;i<8;i++){alert(i);res.push(confirm(i))}">many</button>
        <button id=half onclick="alert('Great deal \xf0\x9f\x98\x80'.slice(0,12))">half</button>
        <button id=late onclick="setTimeout(function(){alert('late')},1500)">late</button><input id=i>""",
    "/opener": b"<button id=b onclick=\"window.open('/popup')\">open</button>",
    "/popup": b"<title>pop</title><script>alert(1);window.a=confirm(1);alert(2);window.b=confirm(2)</script>",
    "/half": b"<body>x<script>document.title='Great deal \xf0\x9f\x98\x80'.slice(0,12)</script>",
    "/fields": b"<input id=i value=abcdef><input id=e><textarea id=ta></textarea><input id=max maxlength=2>",
}


class _Pages:
    def __init__(self):
        self.cookies: list[tuple[str, str]] = []        # (path, Cookie header) of every request
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                path = urlsplit(self.path).path
                outer.cookies.append((path, self.headers.get("Cookie") or ""))
                body = _PAGES.get(path, b"<title>t</title>text")
                self.send_response(200)
                if path == "/login":
                    for c in ("sid=OLD; Domain=site.test; Path=/; HttpOnly", "sid=OLDPATH; Path=/app",
                              "keep=1; Domain=site.test; Path=/"):
                        self.send_header("Set-Cookie", c)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.proxy = f"127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


@pytest.fixture
def pages(monkeypatch):
    p = _Pages()
    real = cdp.Browser
    monkeypatch.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: real(*a, **{**k, "headless": True, "timeout": 10.0}))
    yield p
    p.srv.shutdown()
    p.srv.server_close()


@pytest.fixture
def session(pages, tmp_path):
    s = agentbrowser.AgentSession("H", pages.proxy, profile=tmp_path / "prof")
    try:
        yield s
    finally:
        s.close()


def _nav(s, path):
    return s.nav("http://site.test" + path)


# -- click ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("path", ["/plain", "/smooth"])
@pytest.mark.parametrize("how", [{"selector": "#b"}, {"text": "far down"}])
def test_click_below_the_fold_hits_with_and_without_smooth_scrolling(session, path, how):
    _nav(session, path)
    out = session.click(**how)
    assert session.evaluate("document.title") == "hit"
    assert 0 <= out["clicked"]["y"] <= agentbrowser.DEFAULT_VIEWPORT[1]


@pytest.mark.parametrize("how", [{"selector": "#b"}, {"text": "gone"}])
def test_an_element_that_cannot_be_scrolled_into_view_is_not_reported_as_clicked(session, how):
    _nav(session, "/offscreen")
    with pytest.raises(agentbrowser.AgentBrowserError, match="Nothing clicked.*outside the viewport"):
        session.click(**how)


# -- dialogs -------------------------------------------------------------------------------------
def test_a_confirm_or_prompt_right_after_an_alert_is_dismissed(session):
    for sel, kind, want in (("#ac", "confirm", False), ("#ap", "prompt", None)):
        for _ in range(3):
            _nav(session, "/dialogs")
            session.take_dialogs()
            out = session.click(selector=sel)
            assert session.evaluate("window.res") is want
            assert [(d["type"], d["action"]) for d in out["dialogs"]] == [("alert", "accepted"), (kind, "dismissed")]
    session.click(selector="#many")
    assert session.evaluate("window.res") == [False] * 8


def test_a_click_that_opens_a_tab_with_dialogs_returns_and_answers_them(session):
    _nav(session, "/opener")
    t0 = time.monotonic()
    out = session.click(selector="#b")
    assert time.monotonic() - t0 < 5 and out["title"] == "pop"
    assert session.evaluate("[window.a, window.b]") == [False, False]
    assert [d["action"] for d in out["dialogs"]] == ["accepted", "dismissed"] * 2
    assert session.click(x=5, y=5)["title"] == "pop"


def test_a_dialog_left_for_the_user_is_not_answered_by_an_action_that_starts_meanwhile(session):
    """The same dialog is reported once per CDP session of the tab; the second report must not answer it."""
    _nav(session, "/dialogs")
    calls, real = [], session.b.call
    session.b.call = lambda m, *a, **k: calls.append(m) or real(m, *a, **k)
    session._sid_target.update({"S-1": "TX", "S-2": "TX"})
    ev = {"method": "Page.javascriptDialogOpening", "params": {"type": "alert", "message": "m"}}
    session._grace_until = 0.0
    session._on_event({**ev, "sessionId": "S-1"})
    with session._acting():
        session._on_event({**ev, "sessionId": "S-2"})
    assert "Page.handleJavaScriptDialog" not in calls and "waits for the user" in session._open_dialog("TX")
    session._on_event({"method": "Page.javascriptDialogClosed", "sessionId": "S-2", "params": {}})
    assert session._open_dialog("TX") == ""


def test_type_and_screenshot_name_an_open_dialog_at_once(session, monkeypatch):
    monkeypatch.setattr(agentbrowser, "DIALOG_GRACE", 0.0)
    _nav(session, "/dialogs")
    session.click(selector="#late")
    deadline = time.monotonic() + 5
    while not session._open_dialog(session.target) and time.monotonic() < deadline:
        time.sleep(0.05)
    for act in (lambda: session.type("x", selector="#i"), session.screenshot):
        t0 = time.monotonic()
        with pytest.raises(agentbrowser.AgentBrowserError, match="late.*waits for the user"):
            act()
        assert time.monotonic() - t0 < 3


# -- half an emoji (a lone surrogate) from the page ----------------------------------------------
def test_half_an_emoji_from_the_page_can_be_sent_as_json(session, monkeypatch):
    out = _nav(session, "/half")
    assert ascii(out["title"]) == ascii("Great deal \ufffd")      # ascii(): a surrogate in a failure report breaks xdist
    JSONResponse(out)
    monkeypatch.setattr(agentbrowser.manager, "_sessions", {"H": session})
    JSONResponse(agentbrowser.manager.list())
    JSONResponse(session.evaluate("({['k\\ud83d']: ['\\ud83d', '\\ud83d\\ude00']})"))
    assert session.evaluate("'\\ud83d\\ude00'") == "\U0001f600"        # a whole one stays
    with pytest.raises(agentbrowser.AgentBrowserError) as e:
        session.evaluate("throw new Error('\\ud83d')")
    JSONResponse(str(e.value))
    _nav(session, "/dialogs")
    out = session.click(selector="#half")
    assert ascii(out["dialogs"][0]["message"]) == ascii("Great deal \ufffd")
    JSONResponse(out)


# -- session hand-over ---------------------------------------------------------------------------
def test_hand_over_replaces_old_cookies_of_the_same_name(pages, session):
    _nav(session, "/login")
    session.b.call("Storage.setCookies", {"cookies": [
        {"name": "sid", "value": "OTHER", "url": "http://other.test/"},
        {"name": "sid", "value": "SUB", "url": "http://sub.site.test/"}]})
    assert session.set_cookies("http://site.test", [("sid", "NEW"), ("theme", "dark")]) == ["sid"]
    _nav(session, "/app/x")
    sent = dict(pages.cookies)["/app/x"]
    assert sorted(sent.split("; ")) == ["keep=1", "sid=NEW", "theme=dark"]
    left = {(c["domain"], c["value"]) for c in session.b.call("Storage.getCookies")["cookies"] if c["name"] == "sid"}
    assert left == {("site.test", "NEW"), ("other.test", "OTHER"), ("sub.site.test", "SUB")}
    assert session.set_cookies("http://site.test", [("sid", "NEW2")]) == []      # its own cookie is just overwritten


def test_a_refused_hand_over_keeps_the_old_cookies(pages, session, monkeypatch):
    _nav(session, "/login")
    real = session.b.call

    def refuse(method, *a, **k):
        if method == "Storage.setCookies":
            raise cdp.CDPError("Invalid cookie fields")
        return real(method, *a, **k)
    monkeypatch.setattr(session.b, "call", refuse)
    with pytest.raises(agentbrowser.AgentBrowserError, match="none was set"):
        session.set_cookies("http://site.test", [("sid", "NEW")])
    _nav(session, "/app/y")
    assert "sid=OLD" in dict(pages.cookies)["/app/y"]


# -- type and key --------------------------------------------------------------------------------
def test_type_counts_like_the_page_does(session):
    _nav(session, "/fields")
    out = session.type("hi \U0001f600", selector="#e")
    assert out["value_length"] == 5 and "warning" not in out
    out = session.type("!", selector="#e")
    assert out["value_length"] == 6 and "warning" not in out
    out = session.type("a\r\nb\rc", selector="#ta")
    assert out["value_length"] == 5 and "warning" not in out
    assert "expected 3" in session.type("abc", selector="#max")["warning"]


def test_key_types_punctuation_and_non_ascii_characters(session):
    _nav(session, "/fields")
    for ch in ".'#$%&(-!\"/a5A \u00df\u0131\u00e9\U0001f600":
        session.evaluate("i.value='abcdef';i.focus();i.setSelectionRange(3,3)")
        session.key(ch)
        assert session.evaluate("i.value") == f"abc{ch}def", ch
    session.evaluate("addEventListener('keydown',function(e){window.k=[e.key,e.keyCode,e.code]})")
    for ch, want in (("a", ["a", 65, "KeyA"]), (" ", [" ", 32]), ("5", ["5", 53]), ("Delete", ["Delete", 46, "Delete"])):
        session.key(ch)
        assert session.evaluate("window.k")[:len(want)] == want
    with pytest.raises(agentbrowser.AgentBrowserError, match="Unknown key"):
        session.key("\ud83d")


# -- another tab in front ------------------------------------------------------------------------
def test_capture_of_a_hidden_tab_is_asked_again():
    """A busy machine: Chromium did not answer the first capture. The tab is drawn anew before each try."""
    class B:
        timeout = 20.0
        calls: list = []

        def call(self, method, params=None, session=None, timeout=None):
            self.calls.append((method, timeout))
            if method == "Page.captureScreenshot" and self.answer is not True:
                raise cdp.CDPError(self.answer)
            return {"data": "x"} if method == "Page.captureScreenshot" else {}

    s = agentbrowser.AgentSession.__new__(agentbrowser.AgentSession)
    s.b, s.viewport, s.sid = B(), (800, 600), "S"

    class Once(B):
        calls: list = []

        def call(self, method, params=None, session=None, timeout=None):
            self.answer = True if any(m == "Page.captureScreenshot" for m, _ in self.calls) \
                else "timeout waiting for Page.captureScreenshot"
            return super().call(method, params, session, timeout)

    s.b = Once()
    assert s._capture_hidden({"format": "png"}, "S") == {"data": "x"}
    draw = ["Emulation.clearDeviceMetricsOverride", "Emulation.setDeviceMetricsOverride", "Page.captureScreenshot"]
    assert [m for m, _ in s.b.calls] == draw * 2
    assert all(t is None or t < B.timeout for _, t in s.b.calls)
    # any other failure is not asked again
    s.b = B()
    s.b.answer = "browser exited during Page.captureScreenshot"
    with pytest.raises(cdp.CDPError, match="exited"):
        s._capture_hidden({"format": "png"}, "S")
    assert [m for m, _ in s.b.calls] == draw


def test_screenshot_of_a_tab_behind_another_one(pages, tmp_path, monkeypatch):
    monkeypatch.undo()        # the fixture's headless wrapper: only a windowed browser hides a background tab
    windowed = cdp.Browser
    monkeypatch.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: windowed(*a, **{
        **k, "timeout": 6.0, "extra_args": [*(k.get("extra_args") or []), "--ozone-platform=headless"]}))
    s = agentbrowser.AgentSession("W", pages.proxy, profile=tmp_path / "prof")
    try:
        _nav(s, "/plain")
        other = s.b.call("Target.createTarget", {"url": "about:blank"})["targetId"]
        s.b.call("Target.activateTarget", {"targetId": other})
        deadline = time.monotonic() + 5
        while s.evaluate("document.visibilityState") != "hidden" and time.monotonic() < deadline:
            time.sleep(0.05)
        time.sleep(1)                   # Chromium drops the tab's surface a moment after it is hidden
        for i in range(4):
            s.evaluate(f"document.body.style.background='rgb({i * 40},0,0)'")
            assert s.screenshot()["bytes"] > 1000
        assert s.screenshot(full_page=True)["bytes"] > 1000
        assert s.evaluate("document.visibilityState") == "hidden"        # the user's tab stayed in front
    finally:
        s.close()


def test_clicks_on_a_tab_behind_another_one_arrive(pages, tmp_path, monkeypatch):
    monkeypatch.undo()
    windowed = cdp.Browser
    monkeypatch.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: windowed(*a, **{
        **k, "timeout": 6.0, "extra_args": [*(k.get("extra_args") or []), "--ozone-platform=headless"]}))
    s = agentbrowser.AgentSession("W", pages.proxy, profile=tmp_path / "prof")
    try:
        _nav(s, "/dialogs")
        s.evaluate("window.n=0;document.body.insertAdjacentHTML('afterbegin','<button id=c onclick=n++>count</button>')")
        other = s.b.call("Target.createTarget", {"url": "about:blank"})["targetId"]
        s.b.call("Target.activateTarget", {"targetId": other})
        deadline = time.monotonic() + 5
        while s.evaluate("document.visibilityState") != "hidden" and time.monotonic() < deadline:
            time.sleep(0.05)
        time.sleep(1)
        for i in range(1, 5):
            assert "clicked" in s.click(selector="#c") and s.evaluate("n") == i
        out = s.click(selector="#ac")                                    # a click that opens dialogs
        assert [d["action"] for d in out["dialogs"]] == ["accepted", "dismissed"]
        assert s.evaluate("document.visibilityState") == "hidden"        # the user's tab stayed in front
        real = s.b.call

        def dead(method, *a, **kw):
            if method == "Input.dispatchMouseEvent":
                raise cdp.CDPError("timeout waiting for Input.dispatchMouseEvent")
            return real(method, *a, **kw)
        monkeypatch.setattr(s.b, "call", dead)
        with pytest.raises(agentbrowser.AgentBrowserError, match="behind another tab"):
            s.click(selector="#c")
    finally:
        s.close()


# -- closing a busy session ----------------------------------------------------------------------
def test_close_ends_a_running_action_and_does_not_block_other_sessions(pages, tmp_path, monkeypatch):
    monkeypatch.setattr(agentbrowser, "sessions_root", lambda: tmp_path / "ab")
    m = agentbrowser.Manager()
    errors: list[Exception] = []
    try:
        m.open("X", "http://site.test/plain", pages.proxy)
        s = m.get("X")

        def busy():
            try:
                s.evaluate("new Promise(function(){})", timeout=20)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
        t = threading.Thread(target=busy)
        t.start()
        while not s._acting_n:
            time.sleep(0.01)
        time.sleep(0.3)
        t0 = time.monotonic()
        assert m.close("X") == {"closed": True}
        t.join(10)
        assert time.monotonic() - t0 < 10 and not t.is_alive()
        assert len(errors) == 1 and isinstance(errors[0], (cdp.CDPError, agentbrowser.AgentBrowserError))
        assert m.close("X") == {"closed": False, "reason": "not open"}
    finally:
        m.close_all()


def test_a_slow_close_holds_up_only_its_own_name(pages, tmp_path, monkeypatch):
    monkeypatch.setattr(agentbrowser, "sessions_root", lambda: tmp_path / "ab")
    m = agentbrowser.Manager()
    order: list[str] = []
    try:
        m.open("X", None, pages.proxy)
        s, started, release = m.get("X"), threading.Event(), threading.Event()
        real = s.close

        def slow():
            started.set()
            release.wait(20)
            real()
            order.append("X closed")
        monkeypatch.setattr(s, "close", slow)
        a = threading.Thread(target=m.close, args=("X",))
        a.start()
        started.wait(5)
        again = threading.Thread(target=lambda: (m.open("X", None, pages.proxy), order.append("X open")))
        again.start()
        other = threading.Thread(target=lambda: (m.open("Y", None, pages.proxy), order.append("Y open")))
        other.start()
        other.join(15)
        assert order == ["Y open"]
        release.set()
        a.join(15)
        again.join(15)
        assert order == ["Y open", "X closed", "X open"]
    finally:
        release.set()
        m.close_all()
