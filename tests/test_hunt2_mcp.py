"""Regressions of the second 2026-12 hunt, MCP tools and agent browser: run_intruder's timeout, redirects of send_request
and probe_hosts, masked passwords in page addresses, clip notes, remote HTTP mode, clicks on a covered element, Turkish
İ, viewport of an open window, cut screenshots, false typing warnings and values JSON does not have."""
from __future__ import annotations

import asyncio
import base64
import http.server
import threading
import time
from urllib.parse import urlsplit

import httpx
import pytest

from blackwall import agentbrowser, browser, cdp, config, db, mcp_server, netguard, ratelimit, session
from blackwall.mcp_tools import engine as mcp_engine
from blackwall.mcp_tools import intruder as mcp_intruder
from conftest import WireServer
from test_field_gaps import engine, sender  # noqa: F401
from test_recon import _probe, probe_scope  # noqa: F401


def _redirect(to: str) -> bytes:
    return f"HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode()


def _call(name, **args):
    return asyncio.run(mcp_server.mcp.call_tool(name, args))


# -- run_intruder: max_wait runs out while requests are on the wire (mcp-0) ------------------------------
class _Gate(WireServer):
    """Reads every request, answers only once ``open`` is set."""

    def __init__(self):
        self.open = threading.Event()
        super().__init__()

    def _handle(self, conn):
        with conn:
            self.requests.append(self._read_request(conn))
            self.open.wait(20)
            try:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except OSError:
                pass


@pytest.fixture
def gate(sender):  # noqa: F811
    srv = _Gate()
    yield srv
    srv.open.set()
    srv.close()


def _until(true) -> None:
    end = time.monotonic() + 20
    while not true() and time.monotonic() < end:
        time.sleep(0.01)
    assert true()


def _cancel_when(monkeypatch, ready, then=lambda: None) -> None:
    """The cancel run_intruder sends after max_wait goes out once ``ready(status)`` holds; ``then`` runs after it."""
    real = mcp_engine._client

    class Client:
        def __enter__(self):
            self.c = real().__enter__()
            return self

        def __exit__(self, *a):
            return False

        def get(self, *a, **k):
            return self.c.get(*a, **k)

        def post(self, path, **k):
            if "/cancel/" not in path:
                return self.c.post(path, **k)
            _until(lambda: ready(self.c.get(path.replace("/cancel/", "/status/")).json()))
            r = self.c.post(path, **k)
            then()
            return r
    monkeypatch.setattr(mcp_engine, "_client", Client)


def _cancel_with_two_on_the_wire(gate, monkeypatch, answer: bool) -> dict:
    """run_intruder with 4 payloads, 2 at a time: the cancel after max_wait comes when two requests have arrived."""
    _cancel_when(monkeypatch, lambda _: len(gate.requests) >= 2, gate.open.set if answer else lambda: None)
    return mcp_server.run_intruder("GET /§x§ HTTP/1.1\nHost: a\n\n", [["a", "b", "c", "d"]], target=gate.origin,
                                   concurrency=2, max_wait=0)


def test_run_intruder_timeout_reads_the_answers_still_on_the_wire(gate, monkeypatch):
    out = _cancel_with_two_on_the_wire(gate, monkeypatch, answer=True)
    assert out["state"] == "cancelled" and out["done"] == 2 and len(gate.requests) == 2
    assert [(r["index"], r["status"]) for r in out["results"]] == [(0, 200), (1, 200)]
    assert all(r["flow_id"] for r in out["results"])               # History is written before the rows are read
    assert "2 of 4 requests sent" in out["note"] and "no answer" not in out["note"]


def test_run_intruder_timeout_does_not_call_a_request_in_flight_unsent(gate, monkeypatch):
    monkeypatch.setattr(mcp_intruder, "CANCEL_GRACE", -2.0)         # no patience at all
    out = _cancel_with_two_on_the_wire(gate, monkeypatch, answer=False)
    assert out["done"] == 0 and out["results"] == []
    assert "2 of 4 requests sent" in out["note"] and "2 of the sent ones had no answer yet" in out["note"]


@pytest.fixture
def one_slot(sender):  # noqa: F811
    """One request per 10 s for the target: the first goes out at once, the next ones wait for their slot."""
    before = config.load()
    config.save({**before, "rate_limit": {"enabled": True, "rps": 0.1, "exempt_hosts": [], "per_host": {}}})
    ratelimit.reset()
    yield sender
    config.save(before)
    ratelimit.reset()


def test_run_intruder_timeout_does_not_wait_for_rate_limit_slots(one_slot, monkeypatch):
    """The workers that wait for a slot (10 to 30 s) will not send: the answered row is in History without them."""
    _cancel_when(monkeypatch, lambda status: status["done"] == 1)
    out = mcp_server.run_intruder("GET /§x§ HTTP/1.1\nHost: a\n\n", [["a", "b", "c", "d", "e"]], target=one_slot.origin,
                                  concurrency=4, max_wait=0, timeout=3)
    assert [r["status"] for r in out["results"]] == [200] and out["results"][0]["flow_id"]
    assert "1 of 5 requests sent" in out["note"] and len(one_slot.requests) == 1


def test_a_cancelled_intruder_job_does_not_sleep_through_its_delay(sender):  # noqa: F811
    with mcp_engine._client() as c:
        job = c.post("/api/intruder/start", json={
            "request_text": "GET /§x§ HTTP/1.1\nHost: a\n\n", "scheme": "http", "host": "127.0.0.1", "port": sender.port,
            "payload_sets": [["a", "b", "c"]], "delay_ms": 600_000}).json()["job_id"]

        def status():
            return c.get(f"/api/intruder/status/{job}").json()
        _until(lambda: status()["done"] == 1)
        c.post(f"/api/intruder/cancel/{job}")
        _until(lambda: status()["finished"])
        assert status()["done"] == 1 and status()["results"][0]["flow_id"] and len(sender.requests) == 1


def test_run_intruder_does_not_call_a_payload_sent_when_only_its_macro_was(one_slot, monkeypatch):
    conn = db.connect()
    mid = db.macro_save(conn, session.normalize_macro({"name": "login", "steps": [
        {"scheme": "http", "host": "127.0.0.1", "port": one_slot.port,
         "request_text": "GET /csrf HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"}]}))
    cfg = config.load()
    config.save({**cfg, "session": {**cfg["session"], "rules": [
        {"name": "r", "tools": ["intruder"], "hosts": ["127.0.0.1"], "macro_id": mid, "when": "always"}]}})
    monkeypatch.setattr(mcp_intruder, "CANCEL_GRACE", -2.0)
    _cancel_when(monkeypatch, lambda _: len(one_slot.requests) == 1)
    try:
        out = mcp_server.run_intruder("GET /§x§ HTTP/1.1\nHost: a\n\n", [["a", "b", "c"]], target=one_slot.origin,
                                      concurrency=2, max_wait=0)
    finally:
        db.macro_delete(conn, mid)
        conn.close()
    assert one_slot.requests[0].startswith(b"GET /csrf ") and len(one_slot.requests) == 1
    assert "0 of 3 requests sent" in out["note"] and "no answer" not in out["note"]


# -- send_request (mcp-2, mcp-9) and addresses that do not parse (mcp-8) ---------------------------------
def _host_line(raw: bytes) -> bytes:
    return next(ln for ln in raw.split(b"\r\n") if ln.lower().startswith(b"host:"))


def test_a_typed_host_header_stays_on_its_origin(sender):  # noqa: F811
    other = WireServer()
    try:
        host = f"127.0.0.1:{sender.port}"
        sender.responses[b"GET /same "] = _redirect("/away")
        sender.responses[b"GET /away "] = _redirect(other.origin + "/x")
        r = mcp_server.send_request(sender.origin + "/same", headers={"Host": host, "X-Mine": "1"}, follow_redirects=True)
        assert r["status"] == 200 and len(sender.requests) == 2
        assert [_host_line(q) for q in sender.requests] == [f"Host: {host}".encode()] * 2
        assert _host_line(other.requests[0]).split(b": ")[1] == f"127.0.0.1:{other.port}".encode()
        assert b"X-Mine: 1" in other.requests[0] and "virtual_host" not in r
    finally:
        other.close()


def test_the_redirect_limit_is_reported(sender):  # noqa: F811
    sender.responses[b"GET /loop"] = _redirect("/loop?password=LoopPw1")
    r = mcp_server.send_request(sender.origin + "/loop", follow_redirects=True)
    assert r["status"] == 302 and len(r["redirects"]) == 10 and len(sender.requests) == 11
    assert r["redirect_not_followed"]["reason"] == "redirect limit (10) reached"
    assert r["redirect_not_followed"]["url"].startswith(sender.origin + "/loop?") and "LoopPw1" not in str(r)


@pytest.mark.parametrize("target", ["http://127.0.0.1:abc", "http://127.0.0.1:80§", "[::1"])
def test_run_intruder_names_a_target_that_does_not_parse(sender, target):  # noqa: F811
    with pytest.raises(Exception, match="target is not a valid URL"):
        _call("run_intruder", request_text="GET /§x§ HTTP/1.1\n\n", payload_sets=[["a"]], target=target)


def test_any_tool_reports_an_invalid_url_and_send_request_says_what_is_wrong(sender):  # noqa: F811
    from blackwall.mcp_tools.app import _BlackwallMCP
    server = _BlackwallMCP("t")

    @server.tool()
    def broken() -> str:
        return str(httpx.URL("http://h:abc/"))
    with pytest.raises(Exception, match="Invalid port"):
        asyncio.run(server.call_tool("broken", {}))
    with pytest.raises(ValueError, match="not a valid URL with a host"):
        mcp_server.send_request("http://127.0.0.1:abc/")


# -- probe_hosts (mcp-4, mcp-5) --------------------------------------------------------------------------
def test_probe_rows_say_where_the_answer_came_from_and_mask_passwords(engine, wire, probe_scope, monkeypatch):  # noqa: F811
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    wire.responses[b"GET / "] = _redirect("/home?password=RootPw1&next=2")
    host = f"127.0.0.1:{wire.port}"
    plain = mcp_server.probe_hosts(hosts=[host], schemes=["http"], rps=0)
    assert plain["rows"][0]["location"] == "/home?password=«masked»&next=2" and "url" not in plain["rows"][0]
    assert plain["masked_fields"] == ["password"]
    out = mcp_server.probe_hosts(hosts=[host], schemes=["http"], rps=0, follow_redirects=True)
    row = out["rows"][0]
    assert row["status"] == 200 and row["url"] == f"http://{host}/home?password=«masked»&next=2"
    assert out["masked_fields"] == ["password"]
    assert "RootPw1" not in str(mcp_server.get_probe_job(plain["job_id"])) + str(mcp_server.get_probe_job(out["job_id"]))


def test_the_probe_job_endpoint_masks_for_an_agent_only(api, wire, probe_scope):  # noqa: F811
    from blackwall.web import tool_routes
    wire.responses[b"GET / "] = _redirect("/home?password=RootPw1")
    job = _probe(api, [f"127.0.0.1:{wire.port}"], schemes=["http"])
    assert job["rows"][0]["location"] == "/home?password=RootPw1" and "masked_fields" not in job    # the user
    token = netguard.agent_ctx.set(True)
    try:
        seen = tool_routes.api_recon_probe_job(job["id"])
    finally:
        netguard.agent_ctx.reset(token)
    assert "RootPw1" not in str(seen["rows"]) and seen["masked_fields"] == ["password"]
    assert "RootPw1" in str(tool_routes.TOOL_JOBS[job["id"]]["rows"])                               # the job keeps it


# -- MCP browser tools (mcp-1, mcp-6, mcp-11, desk-8) ----------------------------------------------------
@pytest.fixture
def ab(monkeypatch):
    """The engine's answer to every browser call (``ab.answer``) and the bodies sent to it."""
    class Client:
        answer: dict = {}
        sent: list = []

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, path, json=None):
            Client.sent.append(json)
            return httpx.Response(200, json=Client.answer)

        def get(self, path):
            return httpx.Response(200, json=Client.answer)
    Client.sent = []
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    monkeypatch.setattr(mcp_engine, "_client", Client)
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    return Client


def test_browser_tools_mask_a_password_in_the_page_address(ab):
    ab.answer = {"url": "http://a.test/login?user=u&password=Pw77", "title": "t"}
    out = mcp_server.browser_click(selector="a")
    assert out["url"] == "http://a.test/login?user=u&password=«masked»" and out["masked_fields"] == ["password"]
    ab.answer = {"sessions": [{"name": "A", "url": "http://a.test/?pwd=Pw77"}, {"name": "B", "alive": False}]}
    out = mcp_server.browser_list()
    assert "Pw77" not in str(out) and out["masked_fields"] == ["pwd"] and len(out["sessions"]) == 2


def test_the_browser_endpoints_know_an_agent_by_its_token(api, agent_api, monkeypatch):  # noqa: F811
    """AgentSession.info() masks by netguard.agent_ctx: the request's flag has to reach the session's code."""
    monkeypatch.setattr(agentbrowser.manager, "list", lambda: [{"agent": bool(netguard.agent_ctx.get())}])
    assert api.get("/api/agent-browser").json()["sessions"] == [{"agent": False}]
    assert agent_api.get("/api/agent-browser").json()["sessions"] == [{"agent": True}]


def test_browser_text_says_that_it_clipped_and_names_its_own_parameter(ab):
    ab.answer = {"text": "x" * 50, "chars": 50, "truncated": False}
    out = mcp_server.browser_text(max_chars=20)
    assert out["truncated"] is True and "max_chars (0 = full)" in out["text"] and "max_body_chars" not in out["text"]
    for n in (0, 50):
        out = mcp_server.browser_text(max_chars=n)
        assert out["truncated"] is False and out["text"] == "x" * 50
    for value in ("y" * 50, ["y" * 50]):
        ab.answer = {"value": value}
        out = mcp_server.browser_eval("1", max_chars=20)["value"]
        assert "max_chars (0 = full)" in out and "max_body_chars" not in out


def test_get_flow_does_not_send_the_reader_to_itself(sender):  # noqa: F811
    sender.responses[b"GET /long "] = b"HTTP/1.1 200 OK\r\nContent-Length: 90\r\nConnection: close\r\n\r\n" + b"z" * 90
    r = mcp_server.send_request(sender.origin + "/long", max_body_chars=10)
    assert "use get_flow" in r["body"]
    text = mcp_server.get_flow(r["flow_id"], max_body_chars=10)["response"]
    assert "increase max_body_chars (0 = full)" in text and "use get_flow" not in text


def test_browser_open_passes_a_single_side_on(ab):
    mcp_server.browser_open(width=500)
    mcp_server.browser_open(height=600)
    mcp_server.browser_open()
    assert [(b.get("width"), b.get("height")) for b in ab.sent] == [(500, None), (None, 600), (None, None)]


def test_browser_screenshot_says_when_the_page_was_cut(ab):
    png = base64.b64encode(b"\x89PNG").decode()
    ab.answer = {"png_base64": png, "page_size": [1385, 30000], "image_size": [1385, 12000], "truncated": True}
    image, note = _call("browser_screenshot", full_page=True).content
    assert image.type == "image" and "1385 x 30000" in note.text and "1385 x 12000" in note.text
    ab.answer = {"png_base64": png}
    assert [c.type for c in _call("browser_screenshot").content] == ["image"]


# -- remote HTTP mode (mcp-10) ---------------------------------------------------------------------------
@pytest.mark.parametrize("host,extra,hint", [("0.0.0.0", "", True), ("::", "", True), ("0.0.0.0", "10.1.2.3", False),
                                             ("10.1.2.3", "", False), ("127.0.0.1", "", False)])
def test_a_wildcard_bind_names_the_variable_that_lets_clients_in(monkeypatch, capsys, host, extra, hint):
    import uvicorn
    monkeypatch.setenv("BLACKWALL_MCP_ALLOW_REMOTE", "1")
    monkeypatch.setenv("BLACKWALL_MCP_TOKEN", "t")
    monkeypatch.setenv("BLACKWALL_MCP_EXTRA_HOSTS", extra)
    started = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **k: started.append(k["host"]))
    mcp_server._run_http("streamable-http", {"host": host, "port": 9000, "path": "/mcp"})
    assert started == [host] and ("BLACKWALL_MCP_EXTRA_HOSTS" in capsys.readouterr().err) is hint


# -- Manager.open: the size of a window (mcp-11, desk-9) -------------------------------------------------
@pytest.fixture
def manager(monkeypatch):
    monkeypatch.setattr(agentbrowser, "_listening", lambda proxy: True)
    monkeypatch.setattr(agentbrowser.browser, "find_browser", lambda: "/bin/true")
    return agentbrowser.Manager()


def test_a_new_window_fills_the_side_not_given(manager, monkeypatch):
    made = []

    class S:
        lock = threading.RLock()

        def __init__(self, name, proxy, viewport):
            made.append(viewport)

        def info(self):
            return {}
    monkeypatch.setattr(agentbrowser, "AgentSession", S)
    for i, size in enumerate([(500, None), (None, 600), (500, 600), None]):
        manager.open(f"S{i}", None, "p", size)
    assert made == [(500, 900), (1400, 600), (500, 600), (1400, 900)]
    with pytest.raises(agentbrowser.AgentBrowserError, match="Viewport"):
        manager.open("bad", None, "p", (5, None))
    assert len(made) == 4                          # refused before a window is started


def test_the_open_route_passes_a_single_side_on(api, monkeypatch):
    from blackwall.web import browser_routes
    got = []
    monkeypatch.setattr(browser_routes, "_proxy_listening", lambda port: True)
    monkeypatch.setattr(agentbrowser.manager, "open", lambda name, url, proxy, vp: got.append(vp) or {})
    for body in ({"width": 500}, {"height": 600}, {"width": 5, "height": 6}, {}):
        assert api.post("/api/agent-browser/open", json={"name": "A", **body}).status_code == 200
    assert got == [(500, None), (None, 600), (5, 6), None]


# -- the window itself, on real Chromium -----------------------------------------------------------------
_HIT = "onclick=\"document.title='hit'\""
_PAGES = {
    "/cover": f"""<title>start</title><button id=b {_HIT}>Buy</button><input id=box type=checkbox><label for=box
        style="position:absolute;left:0;top:200px;width:80px;height:40px;background:#eee">Agree</label>
        <input id=under type=checkbox style="position:absolute;left:10px;top:210px;margin:0">
        <button id=icon {_HIT}><svg id=pic width=20 height=20 style="pointer-events:none"></svg></button>
        <div id=banner class="cookie top" style="display:none;position:fixed;inset:0;background:#fff"
          onclick="document.title='banner'">We use cookies</div>""",
    "/parts": f"""<title>start</title><ul><li role=menuitem {_HIT}><span style="pointer-events:none">Settings</span></li></ul>
        <div role=tab {_HIT}><b style="pointer-events:none">Tab one</b></div>
        <div {_HIT}><svg id=ic width=20 height=20 style="pointer-events:none"></svg></div>
        <div id=bar><button id=off style="pointer-events:none" {_HIT}>Off</button></div>""",
    "/tr": f"<title>start</title><button {_HIT}>İPTAL</button><p>ÇIKIŞ YAP İÇİN</p>",
    "/big": "<body style='margin:0'><div style='height:13000px'>top</div>",
    "/small": "<body style='margin:0'><div style='height:20px'>top</div>",
    "/edit": """<div id=br contenteditable><br></div><div id=p contenteditable><p><br></p></div><div id=full contenteditable>abc</div>
        <div id=host></div><script>var r = document.getElementById('host').attachShadow({mode: 'open'});
        r.innerHTML = '<div id=inner></div><input id=plain>';
        r.getElementById('inner').attachShadow({mode: 'open'}).innerHTML = '<input id=deep>';</script>""",
    "/login": "<title>in</title>welcome<iframe src='/frame?password=FramePw1'></iframe>",
}


@pytest.fixture(scope="module")
def window(tmp_path_factory):
    if browser.find_browser() is None:
        pytest.skip("needs Chromium")

    class H(http.server.BaseHTTPRequestHandler):       # also the "proxy": the browser sends absolute URLs
        def do_GET(self):
            body = _PAGES.get(urlsplit(self.path).path, "x").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    real = cdp.Browser
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: real(*a, **{**k, "headless": True, "timeout": 20.0}))
        s = agentbrowser.AgentSession("H2", f"127.0.0.1:{srv.server_address[1]}",
                                      profile=tmp_path_factory.mktemp("ab") / "prof")
    yield s
    s.close()
    srv.shutdown()
    srv.server_close()


def _nav(s, path):
    return s.nav("http://site.test" + path)


@pytest.mark.parametrize("how", [{"selector": "#b"}, {"text": "buy"}])
def test_a_click_that_an_overlay_received_is_reported(window, how):
    _nav(window, "/cover")
    out = window.click(**how)
    assert out["title"] == "hit" and "warning" not in out
    window.evaluate("document.getElementById('banner').style.display = 'block'")
    out = window.click(**how)
    assert out["title"] == "banner"
    assert "went to <div#banner.cookie>, not to the button" in out["warning"]


def test_a_label_over_its_checkbox_and_an_icon_in_a_button_are_no_overlay(window):
    _nav(window, "/cover")
    window.evaluate("document.querySelector('label').htmlFor = 'under';"
                    "document.body.append(document.querySelector('label'))")
    assert "warning" not in window.click(selector="#under")
    assert window.evaluate("document.getElementById('under').checked") is True
    out = window.click(selector="#pic")
    assert out["title"] == "hit" and "warning" not in out


@pytest.mark.parametrize("how", [{"text": "Settings"}, {"text": "Tab one"}, {"selector": "#ic"}])
def test_a_part_without_pointer_events_hands_its_click_to_the_control_around_it(window, how):
    _nav(window, "/parts")
    out = window.click(**how)
    assert out["title"] == "hit" and "warning" not in out


def test_a_click_on_a_button_that_takes_no_pointer_events_is_still_reported(window):
    _nav(window, "/parts")
    out = window.click(selector="#off")
    assert out["title"] == "start" and "went to <div#bar>, not to the button" in out["warning"]


@pytest.mark.parametrize("text", ["İptal", "İPTAL", "iptal", "PTAL"])
def test_click_by_text_finds_a_turkish_capital_i(window, text):
    _nav(window, "/tr")
    out = window.click(text=text)
    assert out["title"] == "hit" and out["clicked"]["on"] == "text"


def test_an_open_window_takes_the_size_browser_open_gives(window, manager):
    before = window.viewport
    manager._sessions["H2"] = window
    try:
        def size(url=None, vp=None):
            manager.open("H2", url, "p", vp)
            return window.evaluate("[innerWidth, innerHeight]")
        assert size("http://site.test/small", (400, 800)) == [400, 800]
        assert size(None, (500, None)) == [500, 800]
        assert size(None, (None, 700)) == [500, 700]
        assert size("http://site.test/small") == [500, 700]           # nothing given: nothing changes
        with pytest.raises(agentbrowser.AgentBrowserError, match="Viewport"):
            size(None, (5, 5))
        assert window.viewport == (500, 700)
    finally:
        window.resize(*before)


def test_a_full_page_screenshot_tells_when_it_is_cut(window):
    _nav(window, "/big")
    out = window.screenshot(full_page=True)
    assert out["truncated"] is True and out["page_size"][1] == 13000
    assert out["image_size"][1] == agentbrowser.MAX_FULL_HEIGHT
    _nav(window, "/small")
    assert window.screenshot(full_page=True)["truncated"] is False
    assert "truncated" not in window.screenshot()


def test_typing_into_empty_editors_and_shadow_fields_gives_no_false_warning(window):
    _nav(window, "/edit")
    for sel in ("#br", "#p"):
        out = window.type("hello", selector=sel)
        assert out["value_length"] == 5 and "warning" not in out
    out = window.type("x", selector="#full")
    assert out["value_length"] == 4 and "warning" not in out
    root = "document.getElementById('host').shadowRoot"
    for field in (f"{root}.getElementById('plain')", f"{root}.getElementById('inner').shadowRoot.getElementById('deep')"):
        window.evaluate(field + ".focus()")
        out = window.type("hello")
        assert out["value_length"] == 5 and "warning" not in out
        out = window.type("bye", clear=True)
        assert out["value_length"] == 3 and "warning" not in out and window.evaluate(field + ".value") == "bye"


def test_eval_returns_values_json_does_not_have_and_the_text_of_a_thrown_string(window):
    _nav(window, "/small")
    for expr, want in (("10n", "10n"), ("NaN", "NaN"), ("Infinity", "Infinity"), ("-0", 0), ("undefined", None),
                       ("null", None), ("5", 5)):
        assert window.evaluate(expr) == want
    for expr, want in (("(() => { throw 'why' })()", "why"), ("Promise.reject('no')", "no"),
                       ("(() => { throw {a: 1} })()", "Object"), ("(() => { throw new Error('boom') })()", "Error: boom")):
        with pytest.raises(agentbrowser.AgentBrowserError, match=want):
            window.evaluate(expr)


def test_an_agent_reads_the_page_address_without_the_password(window):
    _nav(window, "/login?user=u&password=TypedPw1")
    assert "TypedPw1" in window.info()["url"] and "masked_fields" not in window.info()          # the user's own list
    token = netguard.agent_ctx.set(True)
    try:
        seen = window.info()
    finally:
        netguard.agent_ctx.reset(token)
    assert "TypedPw1" not in str(seen) and seen["masked_fields"] == ["password"]
    with pytest.raises(agentbrowser.AgentBrowserError, match="child frames: http://site.test/frame") as err:
        window.text(frame="nomatch")
    assert "FramePw1" not in str(err.value)


@pytest.mark.parametrize("target, want", [
    ("shop.example", ("https", "shop.example", 443)), ("shop.example:8443", ("https", "shop.example", 8443)),
    ("shop.example:80", ("http", "shop.example", 80)), ("shop.example:80/x", ("http", "shop.example", 80)),
    ("shop.example:8080", ("https", "shop.example", 8080)), ("http://shop.example", ("http", "shop.example", 80)),
])
def test_an_intruder_target_without_a_scheme_is_https(target, want):
    """As on the Intruder screen: a session does not go out in clear text because the scheme was left out."""
    from blackwall.mcp_tools.intruder import _parse_target
    assert _parse_target(target) == want
