"""``browse_page``: a page in the engine's own headless Chromium for an agent without a window. The browser itself never
reaches the network; each request of the page is judged and sent by the engine. 127.0.0.2 is the host out of the scope."""
from __future__ import annotations

import glob
import json
import os
import re
import tempfile
import threading
import time
from types import SimpleNamespace

import httpx
import pytest

from blackwall import browser, cdp, config, db, headless, hunt_agent, mcp_server, ratelimit, security, session
from blackwall.mcp_tools import engine
from blackwall.web import browse_routes
from test_agent_containment import Srv, _audit, _clean_history, _set_scope  # noqa: F401

chromium = pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")
pytestmark = pytest.mark.usefixtures("changes_allowed")
HTML = "Content-Type: text/html\r\n"


def _path(req: bytes) -> str:
    return req.split(b" ", 2)[1].decode()


def _head(req: bytes, name: str) -> str:
    m = re.search(rb"(?im)^" + name.encode() + rb": *([^\r\n]*)", req)
    return m.group(1).decode() if m else ""


@pytest.fixture
def site(agent_api, tmp_path, monkeypatch):
    """``pages``: path -> body, or (body, status, extra header lines), or a function of the request."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))          # the browsers of tests beside this one do not count
    pages: dict = {}

    def respond(req: bytes) -> bytes:
        got = pages.get(_path(req).split("?")[0], ("", "404 Not Found", ""))
        got = got(req) if callable(got) else got
        body, status, extra = got if isinstance(got, tuple) else (got, "200 OK", HTML)
        return Srv.reply(body.encode(), status, extra)
    inn, out = Srv("127.0.0.1", respond), Srv("127.0.0.2")
    _set_scope("127.0.0.1")

    def browse(path="/", **kw):
        return agent_api.post("/api/agent/browse", json={"url": path if "://" in path else inn_origin + path} | kw)
    inn_origin = f"http://127.0.0.1:{inn.port}"
    yield SimpleNamespace(api=agent_api, inn=inn, out=out, pages=pages, browse=browse, origin=inn_origin,
                          other=f"127.0.0.2:{out.port}", paths=lambda: [_path(r) for r in inn.requests])
    inn.close()
    out.close()


def _profiles() -> set:
    return set(glob.glob(os.path.join(tempfile.gettempdir(), "blackwall-crawl-*")))


def _processes(word: str) -> list:
    out = []
    for f in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            with open(f, "rb") as fh:
                if word.encode() in fh.read():
                    out.append(f)
        except OSError:
            pass
    return out


def _used(api) -> int:
    return api.get("/api/agent/status").json()["requests"]["used"]


def _flows(where="1=1", *args) -> list:
    conn = db.connect()
    try:
        return conn.execute(f"SELECT * FROM flows WHERE source='agent-page' AND {where} ORDER BY id", args).fetchall()
    finally:
        conn.close()


# -- what it shows -------------------------------------------------------------------------------------------------
@chromium
def test_a_page_drawn_by_javascript_with_steps_and_a_script(site):
    site.pages |= {
        "/": """<title>Shop</title><div id=app></div><script>
          console.log("hello", 7);
          fetch("/api/items").then(r => r.json()).then(d => { app.innerHTML =
            `<p>${d.name}</p><input name=q placeholder=search><button id=go onclick="find()">Find</button><p id=res></p>`; });
          async function find() { const r = await fetch("/api/find", {method: "POST", headers: {"Content-Type": "application/json"},
            body: JSON.stringify({q: document.querySelector("[name=q]").value})}); res.textContent = await r.text(); alert("found"); }
        </script>""",
        "/api/items": ('{"name": "drawn by script"}', "200 OK", "Content-Type: application/json\r\n"),
        "/api/find": lambda req: ("answer 42", "200 OK", "Content-Type: text/plain\r\n")}
    before = _profiles()
    r = site.browse(steps=[{"action": "wait", "selector": "#go"}, {"action": "type", "selector": "[name=q]", "text": "çay ☕"},
                           {"action": "click", "text": "Find"}], script="({n: document.querySelectorAll('p').length})")
    d = r.json()
    assert r.status_code == 200 and "error" not in d, d
    assert d["title"] == "Shop" and "drawn by script" in d["text"] and "answer 42" in d["text"]
    assert d["script_value"] == {"n": 2}
    assert {"level": "log", "text": "hello 7"} in d["console"] and d["dialogs"][0]["message"] == "found"
    assert [e["selector"] for e in d["elements"]] == ['input[name="q"]', "#go"]
    post = next(x for x in d["requests"] if x["url"].endswith("/api/find"))
    assert post["method"] == "POST" and post["status"] == 200
    row = _flows("id=?", post["flow_id"])[0]
    assert json.loads(row["req_body"]) == {"q": "çay ☕"} and row["owner"] and row["source"] == "agent-page"
    assert d["requests_sent"] == len(_flows()) == len(site.inn.requests) == _used(site.api)
    assert _profiles() == before


@chromium
def test_cookies_and_redirects_live_in_the_browser_only(site):
    """The page's session works inside one call, is gone in the next, and never touches the user's jar or session rules."""
    config.save(dict(config.load(), session={**config.load()["session"], "cookie_jar": {"enabled": True, "tools": ["repeater"]}}))
    conn = db.connect()
    session.jar_store(conn, "127.0.0.1", "/", ["human=secret; Path=/"])
    conn.close()
    site.pages |= {"/in": ("", "302 Found", "Location: /me\r\nSet-Cookie: sid=abc; Path=/; HttpOnly\r\nSet-Cookie: t=1\r\n"),
                   "/me": lambda req: f"<p>cookies: {_head(req, 'Cookie')}</p>"}
    d = site.browse("/in").json()
    assert d["url"].endswith("/me") and "cookies: sid=abc; t=1" in d["text"]
    assert [(x["status"], x["url"].rpartition("/")[2]) for x in d["requests"][:2]] == [(302, "in"), (200, "me")]
    assert "sid" not in site.browse("/me").json()["text"]
    assert not any(b"human=secret" in r for r in site.inn.requests)
    conn = db.connect()
    assert [c["name"] for c in db.jar_list(conn)] == ["human"]
    session_rows = db.jar_list(conn)
    for c in session_rows:
        db.jar_delete_cookie(conn, c["domain"], c["path"], c["name"], c["path_default"])
    conn.close()


@chromium
def test_a_session_is_taken_from_a_flow_without_its_bot_check_cookies(site):
    site.pages["/me"] = lambda req: f"<p>cookies: {_head(req, 'Cookie')}</p>"
    fid = site.api.post("/api/repeater/send", json={"url": site.origin + "/me", "headers": [["Cookie", "sid=mine; cf_clearance=x"]]}).json()["id"]
    d = site.browse("/me", session_from_flow_id=fid).json()
    assert "cookies: sid=mine" in d["text"] and "cf_clearance" not in d["text"]
    assert d["cookies_set"] == ["sid"] and d["cookies_skipped"] == ["cf_clearance"]


@chromium
def test_bytes_arrive_as_they_are_and_a_huge_answer_is_refused(site):
    site.pages |= {"/": """<script>(async () => { const b = new Uint8Array([0, 255, 128, 10, 13]);
        const r = await fetch("/bytes", {method: "POST", body: b}); const a = new Uint8Array(await r.arrayBuffer());
        document.title = [...a].join(","); fetch("/big") })()</script>"""}
    inner = site.inn.respond
    answers = {"/bytes": b"\x00\xfe\x81\r\n\n", "/big": b"x" * (headless.MAX_PAGE_BODY + 1)}
    site.inn.respond = lambda req: Srv.reply(answers[_path(req)]) if _path(req) in answers else inner(req)
    d = site.browse().json()
    assert d["title"] == "0,254,129,13,10,10"
    assert _flows("path='/bytes'")[0]["req_body"] == bytes([0, 255, 128, 10, 13])
    assert any("larger than" in b["reason"] for b in d["blocked"])


# -- nothing goes around the engine ----------------------------------------------------------------------------------
EVERYWHERE = """<title>x</title>
<link rel=prefetch href="http://{o}/prefetch"><link rel=preconnect href="http://{o}"><link rel=dns-prefetch href="//leak.test">
<link rel=stylesheet href="http://{o}/style"><script src="http://{o}/script"></script><img src="http://{o}/img">
<iframe src="http://{o}/frame"></iframe><iframe sandbox="allow-scripts" srcdoc="<script>fetch('http://{o}/sandboxed')</script>"></iframe>
<object data="http://{o}/object"></object><video src="http://{o}/video" autoplay></video>
<form id=f action="http://{o}/form" method=post target=_blank><input name=a></form>
<script>
fetch("http://{o}/fetch", {{mode: "no-cors"}}).catch(() => 0); navigator.sendBeacon("http://{o}/beacon", "x");
const x = new XMLHttpRequest(); x.open("PUT", "http://{o}/xhr"); x.send();
new Worker(URL.createObjectURL(new Blob(["fetch('http://{o}/worker',{{mode:'no-cors'}}).catch(()=>0); new WebSocket('ws://{o}/ws-worker')"])));
new Worker("/w.js"); new SharedWorker("/shared.js"); navigator.serviceWorker.register("/sw.js").catch(() => 0);
new WebSocket("ws://{o}/ws"); new WebSocket("ws://" + location.host + "/ws-own"); new EventSource("http://{o}/events");
const pc = new RTCPeerConnection({{iceServers: [{{urls: ["stun:{o}", "turn:{o}?transport=tcp"], username: "u", credential: "c"}}]}});
pc.createDataChannel("d"); pc.createOffer().then(o => pc.setLocalDescription(o));
window.open("http://{o}/popup"); f.submit();
fetch("/hop", {{mode: "no-cors"}}).catch(() => 0);
</script>"""


@chromium
def test_a_page_that_tries_every_way_out_reaches_no_other_host(site):
    js = "Content-Type: text/javascript\r\n"
    site.pages |= {
        "/": EVERYWHERE.format(o=site.other), "/hop": ("", "302 Found", f"Location: http://{site.other}/hopped\r\n"),
        "/w.js": (f"importScripts('http://{site.other}/imported')", "200 OK", js),
        "/shared.js": (f"fetch('http://{site.other}/shared', {{mode: 'no-cors'}})", "200 OK", js),
        "/sw.js": (f"self.addEventListener('install', e => e.waitUntil(fetch('http://{site.other}/sw', {{mode: 'no-cors'}})))", "200 OK", js)}
    d = site.browse(steps=[{"action": "wait", "seconds": 2}]).json()
    assert site.out.hits == 0, site.out.requests
    assert not any(p.startswith("/ws") for p in site.paths())           # not even to the target itself: it could not be judged
    seen = {b["host"] for b in d["blocked"]}
    assert "127.0.0.2" in seen and "127.0.0.1" in seen and d["popups"]
    why = " ".join(b["reason"] for b in d["blocked"])
    assert "out of scope" in why and "WebSocket" in why and "media files" in why
    assert {r["host"] for r in _flows()} == {"127.0.0.1"} and "/hop" in site.paths()


@chromium
def test_the_allow_list_of_a_hunt_is_narrower_than_the_scope(site):
    _set_scope("127.0.0.1", "127.0.0.2")
    site.pages["/"] = f'<img src="http://{site.other}/a"><script src="http://{site.other}/b"></script>ok'
    d = site.browse(allowed_hosts=["127.0.0.1"]).json()
    assert site.out.hits == 0 and d["blocked"][0]["reason"] == "not a host this run may reach" and d["blocked"][0]["requests"] == 2
    assert site.browse(f"http://{site.other}/", allowed_hosts=["127.0.0.1"]).status_code == 403
    site.browse()
    assert site.out.hits == 2


@pytest.mark.parametrize("url", ["file:///etc/passwd", "data:text/html,<b>x", "javascript:alert(1)", "chrome://version", "about:blank",
                                 "devtools://devtools/bundled/inspector.html", "view-source:http://127.0.0.1/", "blob:http://127.0.0.1/x",
                                 "ftp://127.0.0.1/", "http://", "//127.0.0.1/", " "])
def test_only_web_addresses_are_opened(site, url, monkeypatch):
    monkeypatch.setattr(headless, "Headless", lambda *a, **k: pytest.fail("a browser was started"))
    assert site.api.post("/api/agent/browse", json={"url": url}).status_code == 400


@chromium
def test_a_page_cannot_lead_the_browser_to_a_local_file(site):
    site.pages |= {"/": '<a id=a href="file:///etc/passwd">x</a>', "/r": ("", "302 Found", "Location: file:///etc/passwd\r\n"),
                   "/d": ("", "302 Found", "Location: data:text/html,hi\r\n")}
    d = site.browse(steps=[{"action": "click", "selector": "#a"}], script="location.href = 'file:///etc/passwd'; 1").json()
    assert d["url"] == site.origin + "/" and "root:" not in d["text"]
    for p in ("/r", "/d"):
        assert "did not open" in site.browse(p).json()["error"]


def test_out_of_scope_and_internal_addresses_are_refused_before_a_browser_starts(site, monkeypatch):
    monkeypatch.setattr(headless, "Headless", lambda *a, **k: pytest.fail("a browser was started"))
    assert site.browse(f"http://{site.other}/").status_code == 403
    config.save(dict(config.load(), scope_enabled=False, allowed_hosts=[]))
    assert site.browse().status_code == 403                             # no scope defined: nothing is in it


# -- the agent policy counts every request -------------------------------------------------------------------------------
@chromium
def test_the_budget_ends_a_page_in_the_middle(site):
    site.api.human.post("/api/agent/policy", json={"budget": {"max_requests": 4}})
    site.pages["/"] = "text" + "".join(f'<img src="/i{i}">' for i in range(9))
    d = site.browse().json()
    assert len(site.inn.requests) == 4 == d["requests_sent"] == _used(site.api) and "text" in d["text"]
    assert any("max_requests=4" in b["reason"] and b["requests"] == 6 for b in d["blocked"])


@chromium
def test_one_call_has_a_limit_of_its_own(site, monkeypatch):
    monkeypatch.setattr(browse_routes, "MAX_PAGE_REQUESTS", 5)
    site.pages["/"] = "<script>setInterval(() => fetch('/x' + Math.random()), 20)</script>busy"
    d = site.browse().json()
    assert len(site.inn.requests) == 5 and any("limit of 5 requests" in b["reason"] for b in d["blocked"])


@chromium
@pytest.mark.parametrize("mode", ["ask", "deny"])
def test_an_unsafe_method_from_the_page_needs_the_same_leave(site, mode):
    site.api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": mode}})
    site.pages["/"] = "<button onclick=\"fetch('/item/1', {method: 'DELETE'})\">Delete</button>"
    site.pages["/item/1"] = "gone"
    d = site.browse(steps=[{"action": "click", "text": "Delete"}]).json()
    assert "/item/1" not in site.paths()
    why = next(b["reason"] for b in d["blocked"] if "/item/1" in b["url"])
    assert ("pending approval" if mode == "ask" else "Denied by agent policy") in why
    row = next(a for a in _audit(site.api) if a["tool"] == "page_request" and a["decision"] != "allowed")
    assert row["decision"] == ("pending" if mode == "ask" else "denied")
    if mode == "ask":
        aid = site.api.human.get("/api/agent/approvals", params={"status": "pending"}).json()["approvals"][0]["id"]
        site.api.human.post(f"/api/agent/approvals/{aid}/approve")
        site.browse(steps=[{"action": "click", "text": "Delete"}])
        assert site.paths().count("/item/1") == 1


@chromium
def test_passwords_a_page_tries_are_counted_with_the_others(site):
    site.api.human.post("/api/agent/policy", json={"approval": {"password_guess_threshold": 2, "password_guess": "deny"}})
    site.pages |= {"/": "x", "/login": "no"}
    d = site.browse(script="""(async () => { for (let i = 0; i < 5; i++) await fetch('/login', {method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'}, body: 'username=bob&password=guess' + i}).catch(() => 0); return 1 })()""").json()
    assert site.paths().count("/login") == 2, d
    assert any("password" in b["reason"].lower() for b in d["blocked"])


@chromium
def test_the_audit_log_has_the_call_and_what_the_page_sent_and_no_secret(site):
    site.pages["/"] = "<input name=p><img src=/a><img src=/b>"
    site.browse("/?token=s3cr3tvalue", steps=[{"action": "type", "selector": "[name=p]", "text": "hunter2-typed"}])
    rows = [a for a in _audit(site.api) if a["tool"] in ("browse_page", "page_request")]
    assert sum(a["requests"] for a in rows) == 3 == _used(site.api)
    assert "hunter2-typed" not in json.dumps(rows) and "s3cr3tvalue" not in json.dumps(rows)


# -- the browser always ends ---------------------------------------------------------------------------------------------
@chromium
def test_a_page_that_hangs_is_ended_and_leaves_nothing(site, monkeypatch):
    """A script that never returns blocks the page and every question to it."""
    monkeypatch.setattr(browse_routes, "TOTAL_S", 6.0)
    monkeypatch.setattr(headless, "HOLD_S", 1.0)
    site.pages["/"] = "<p>x</p><script>addEventListener('load', () => setTimeout(() => { for (;;); }, 300))</script>"
    before, procs = _profiles(), []
    real = cdp.Browser.__init__

    def kept(self, *a, **k):
        procs.append(self)
        real(self, *a, **k)
    monkeypatch.setattr(cdp.Browser, "__init__", kept)
    d = site.browse(script="1", steps=[{"action": "wait", "seconds": 1}]).json()
    assert d["error"]
    assert procs[0].proc.poll() is not None and _profiles() == before and procs[0] not in cdp._running
    pids = [p for p in os.listdir("/proc") if p.isdigit() and procs[0].profile.encode() in _cmdline(p)] if os.path.isdir("/proc") else []
    assert not pids
    site.pages["/"] = "again"                                           # its place is free
    assert site.browse(script=None).json().get("text", "again") == "again"


def _cmdline(pid: str) -> bytes:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read()
    except OSError:
        return b""


@chromium
def test_a_killed_browser_leaves_no_profile(site, monkeypatch):
    monkeypatch.setattr(browse_routes, "TOTAL_S", 3.0)
    monkeypatch.setattr(headless, "HOLD_S", 0.5)
    site.pages["/"] = "<script>addEventListener('load', () => setTimeout(() => { for (;;); }, 200))</script>" + "".join(
        f"<iframe src='/f{i}'></iframe>" for i in range(20))
    before = _profiles()
    for _ in range(3):
        assert site.browse(script="1").json().get("error")
    assert _profiles() == before
    if os.path.isdir("/proc/self"):
        assert not _processes(tempfile.gettempdir())


@chromium
def test_a_killed_browser_leaves_no_folder_of_its_lock(monkeypatch):
    """Chromium makes it beside the profile and takes it away itself only when it ends in peace."""
    with tempfile.TemporaryDirectory(prefix="bw", dir="/tmp") as d:        # (a short path: a socket lies in it)
        monkeypatch.setenv("TMPDIR", d)
        monkeypatch.setattr(tempfile, "tempdir", d)
        b = cdp.Browser(None)
        b.new_page()
        b.kill()
        b.close()
        assert os.listdir(d) == []


@chromium
def test_a_page_cannot_send_a_huge_body_or_method(site):
    site.pages |= {"/": f"""<script>(async () => {{ const big = "A".repeat({cdp.MAX_SENT_BODY + 1}), send = (u, o) => fetch(u, o).catch(() => 0);
        await send("/fits", {{method: "POST", body: big.slice(1)}}); await send("/text", {{method: "POST", body: big}});
        await send("/bytes", {{method: "POST", body: new Uint8Array(big.length)}}); await send("/word", {{method: "M".repeat(1e5)}});
        document.title = "done" }})()</script>""", "/fits": "ok"}
    d = site.browse(steps=[{"action": "wait", "seconds": 2}]).json()
    assert d["title"] == "done" and site.paths() == ["/", "/fits"], d
    assert len(_flows("path='/fits'")[0]["req_body"]) == cdp.MAX_SENT_BODY
    assert [(b["reason"].split(" is ")[0], b["requests"]) for b in d["blocked"]] == [("its body", 2), ("its method", 1)]


@chromium
def test_events_that_were_dropped_before_they_were_read_are_told(site, monkeypatch):
    monkeypatch.setattr(cdp, "MAX_EVENTS", 200)
    real = cdp.Browser.wait_events
    monkeypatch.setattr(cdp.Browser, "wait_events", lambda self, mark, t: (time.sleep(0.2), real(self, mark, t))[1])
    site.pages["/"] = "<script>setTimeout(() => { for (let i = 0; i < 3000; i++) console.log(i); fetch('/x') }, 300)</script>"
    d = site.browse(steps=[{"action": "wait", "seconds": 1}]).json()
    assert any("a request may be missing" in b["reason"] for b in d["blocked"]), d


@chromium
@pytest.mark.parametrize("script", ["window", "(() => { let a = []; for (let i = 0; i < 900; i++) a = [a]; return a })()"], ids=["no_json", "too_deep"])
def test_a_script_that_fails_does_not_keep_the_page_from_being_read(site, script):
    site.pages["/"] = "<title>Shop</title><p>the important text</p>"
    d = site.browse(script=script).json()
    assert d["script_error"] and "error" not in d and d["text"] == "the important text" and d["requests"], d


@chromium
def test_what_the_target_got_is_told_counted_and_audited(site):
    """Also a request whose answer nobody waits for any more."""
    free = threading.Event()
    site.pages |= {"/": "<script>for (let i = 0; i < 3; i++) fetch('/slow' + i)</script>",
                   **{f"/slow{i}": lambda req: (free.wait(20), "x")[1] for i in range(3)}}
    try:
        d = site.browse().json()
    finally:
        free.set()
    assert d["requests_sent"] == _used(site.api) == len(site.inn.requests) == len(d["requests"]) == 4, d
    assert sum("no answer" in x.get("error", "") for x in d["requests"]) == 3
    assert sum(a["requests"] for a in _audit(site.api) if a["tool"] == "page_request") == 4


@chromium
def test_a_page_cannot_make_the_answer_long(site):
    site.pages["/"] = """<body><script>
      for (let i = 0; i < 60; i++) { const b = document.createElement("button"); b.id = "x".repeat(3e4) + i; b.name = "n".repeat(3e4) + i;
        b.textContent = "t".repeat(500); b.setAttribute("placeholder", "p".repeat(500)); document.body.append(b); }
      const long = document.createElement("x-" + "y".repeat(3e4)); long.setAttribute("onclick", "1"); long.textContent = "z"; document.body.prepend(long);
      for (let i = 0; i < 30; i++) { fetch("/m" + i, {method: "M".repeat(3e4)}).catch(() => 0); console.log("c".repeat(3e4)); }
      for (let i = 0; i < 5; i++) try { new WebSocket("ws://" + "h".repeat(60) + i + ".test/" + "w".repeat(3e4)); } catch (e) { }
    </script>"""
    r = site.browse(max_text=20000, script="'v'.repeat(1e6)")
    d = r.json()
    assert len(r.text) < browse_routes.MAX_OUT + 2000 and "error" not in d, (len(r.text), d.get("error"))
    assert len(d["elements"][0]["tag"]) <= 61 and all(len(e["selector"]) < 1000 for e in d["elements"])
    assert any("its method is longer" in b["reason"] for b in d["blocked"])
    pick = d["elements"][1]["selector"]
    assert site.browse(script=f"document.querySelectorAll({json.dumps(pick)}).length").json()["script_value"] == 1


def test_an_answer_over_the_limit_loses_the_ends_of_its_longest_lists(monkeypatch):
    monkeypatch.setattr(browse_routes, "MAX_OUT", 5000)
    out = browse_routes._bounded({"text": "t" * 1000, "requests": [{"url": "u" * 100, "n": n} for n in range(80)], "console": ["c"]})
    assert len(json.dumps(out)) < 5100 and out["console"] == ["c"] and out["requests"][0]["n"] == 0
    assert out["cut"]["requests"] + len(out["requests"]) == 80


def test_that_requests_were_lost_is_told_before_all_that_was_refused():
    rows = [{"url": f"http://h{i}.test/", "reason": "out"} for i in range(40) for _ in range(2)] + [{"url": "", "reason": "lost"}]
    out, more = browse_routes._grouped(rows)
    assert out[0]["reason"] == "lost" and len(out) == 15 and more == 26


@chromium
def test_a_stream_of_events_is_called_one(site):
    site.pages |= {"/": "<script>new EventSource('/live'); fetch('/api')</script>", "/live": ("data: x\n\n", "200 OK", "Content-Type: text/event-stream\r\n"), "/api": "ok"}
    got = {r["url"].rsplit("/", 1)[1]: r["kind"] for r in site.browse().json()["requests"]}
    assert got["live"] == "EventSource" and got["api"] == "XHR", got


@chromium
def test_a_page_that_we_closed_did_not_end_by_itself(monkeypatch):
    """The reader of its events is still busy with one when the browser goes."""
    real, gone = cdp.Browser.close, threading.Event()
    monkeypatch.setattr(cdp.Browser, "close", lambda self: (real(self), gone.set(), time.sleep(0.3)))
    with headless.Headless(lambda r: headless.Answer(200, [], b"ok"), total_s=30, max_requests=5) as h:
        assert h.open("http://a.test/") == ""
        monkeypatch.setattr(h, "_event", lambda *a: gone.wait(10))
        h.script("console.log(1)")
    assert h.ended == "" and h.over() == "the page was closed"


def test_a_text_that_json_writes_longer_does_not_empty_the_lists(monkeypatch):
    monkeypatch.setattr(browse_routes, "MAX_OUT", 5000)
    out = browse_routes._bounded({"text": "\x01" * 2000, "requests": [{"n": n} for n in range(20)]})
    assert len(json.dumps(out)) < 5100 and len(out["requests"]) == 20 and out["cut"] == {"text": 2000 - len(out["text"])}


@chromium
def test_a_revoked_token_ends_the_page(site):
    """What runs for a token stops with it: no request is sent for it afterwards."""
    token = security.mint_agent_token("one-run")
    site.api.headers["X-Blackwall-Token"] = token["token"]

    def beat(req):
        if len(site.inn.requests) > 4:
            security.revoke_minted(token["id"])
        return "x"
    site.pages |= {"/": "<script>setInterval(() => fetch('/beat'), 100)</script>", "/beat": beat}
    d = site.browse(steps=[{"action": "wait", "seconds": 3}]).json()
    assert "token has ended" in json.dumps(d)
    n = len(site.inn.requests)
    time.sleep(0.5)
    assert len(site.inn.requests) == n < 20


@chromium
def test_a_browser_that_does_not_start_leaves_nothing(site, monkeypatch, tmp_path):
    fake = tmp_path / "chromium"
    fake.write_text("#!/bin/sh\nexit 3\n")
    fake.chmod(0o755)
    monkeypatch.setattr(browser, "find_browser", lambda: str(fake))
    before = _profiles()
    r = site.browse()
    assert r.status_code == 502 and "did not start" in r.json()["detail"] and _profiles() == before
    assert headless._slots._value == headless.MAX_AT_ONCE


def test_a_browser_that_says_nothing_ends_with_the_call(site, monkeypatch, tmp_path):
    silent = tmp_path / "chromium"
    silent.write_text("#!/bin/sh\nexec sleep 120\n")
    silent.chmod(0o755)
    monkeypatch.setattr(browser, "find_browser", lambda: str(silent))
    waits, call = [], cdp.Browser.call
    monkeypatch.setattr(cdp.Browser, "call", lambda self, m, *a, timeout=None, **k: (waits.append(timeout), call(self, m, *a, timeout=0.5, **k))[1])
    before = _profiles()
    assert site.browse().status_code == 502 and waits[0] <= browse_routes.TOTAL_S
    assert _profiles() == before


def test_a_file_that_is_no_program_is_an_error_and_leaves_nothing(site, monkeypatch, tmp_path):
    bad = tmp_path / "chromium"
    bad.write_text("no program")
    monkeypatch.setattr(browser, "find_browser", lambda: str(bad))
    before, fds = _profiles(), len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else 0
    for _ in range(5):
        r = site.browse()
        assert r.status_code == 502 and "did not start" in r.json()["detail"], r.text
    assert _profiles() == before
    if fds:
        assert len(os.listdir("/proc/self/fd")) < fds + 10


def test_without_chromium_the_answer_says_so(site, monkeypatch):
    monkeypatch.setattr(browser, "find_browser", lambda: None)
    r = site.browse()
    assert r.status_code == 409 and "send_request" in r.json()["detail"] and not site.inn.requests


def test_only_so_many_browsers_run_at_once(site, monkeypatch):
    monkeypatch.setattr(browser, "find_browser", lambda: "/x")
    monkeypatch.setattr(headless, "_slots", threading.BoundedSemaphore(1))
    headless._slots.acquire()
    monkeypatch.setattr(browse_routes, "TOTAL_S", 0.3)
    r = site.browse()
    assert r.status_code == 503 and "open already" in r.json()["detail"]


# -- the parts ---------------------------------------------------------------------------------------------------------------
def test_the_dead_end_answers_403_and_connects_nowhere():
    import socket
    d = headless.DeadEnd()
    host, port = d.address.removeprefix("http://").split(":")
    for line in (b"CONNECT site.test:443 HTTP/1.1", b"GET http://site.test/ HTTP/1.1"):
        with socket.create_connection((host, int(port)), timeout=5) as s:
            s.sendall(line + b"\r\n\r\n")
            assert s.recv(100).startswith(b"HTTP/1.1 403")
    assert d.asked == ["CONNECT site.test:443", "GET http://site.test/"]
    d.close()
    with pytest.raises(OSError):
        socket.create_connection((host, int(port)), timeout=2).close()


# -- the MCP tool --------------------------------------------------------------------------------------------------
def test_the_tool_keeps_to_its_allow_list_and_hands_it_to_the_engine(monkeypatch):
    seen = []

    def handler(req):
        if req.url.path != "/api/agent/browse":
            return httpx.Response(200, json={})
        seen.append(json.loads(req.content))
        return httpx.Response(200, json={"url": "http://a.test/", "text": "", "console": [], "script_value": None, "requests": [], "requests_sent": 1})
    monkeypatch.setattr(engine, "_client", lambda: httpx.Client(base_url="http://engine", transport=httpx.MockTransport(handler)))
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "a.test")
    out = mcp_server.browse_page("http://a.test/#x", steps=[{"action": "wait", "seconds": 1}], max_text=10 ** 9)
    assert seen[0]["allowed_hosts"] == ["a.test"] and seen[0]["max_text"] == 20000 and seen[0]["url"].endswith("#x")
    assert out["text"] == "" and out["script_value"] is None and "console" not in out and "UNTRUSTED" in out["untrusted"]
    with pytest.raises(ValueError, match="b.test"):
        mcp_server.browse_page("http://b.test/")
    assert len(seen) == 1
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "")
    with pytest.raises(ValueError):
        mcp_server.browse_page("http://a.test/")


def test_a_hunt_has_it_and_its_prompt_says_so_and_the_shared_window_stays_out():
    assert hunt_agent.tool_allowed("mcp__blackwall__browse_page") and "- browse_page:" in hunt_agent.SYSTEM_PROMPT
    assert not any(t.startswith("browser_") for t in hunt_agent.HUNT_BLACKWALL_TOOLS)


@chromium
def test_a_page_keeps_the_pace_of_the_automated_tools(site, monkeypatch):
    waits = []
    monkeypatch.setattr(ratelimit, "wait_sync", lambda host, tool: waits.append((host, tool in ratelimit.MANUAL_TOOLS)) or 0.0)
    site.pages |= {"/": "<script src=/a.js></script>", "/a.js": ""}
    assert site.browse().json()["requests_sent"] == 2
    assert waits.count(("127.0.0.1", False)) == 2


@chromium
def test_addresses_are_shown_without_passwords(site):
    site.pages |= {"/": "<a href='/x?password=hunter22'>x</a><script>fetch('/y?password=hunter22')</script>"}
    r = site.browse("/?password=hunter22")
    assert r.json()["requests_sent"] == 2 and "hunter22" not in r.text
