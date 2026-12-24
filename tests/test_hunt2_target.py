"""Regressions of the second bug hunt: browser crawl, DOM scanner, Param Miner, crawler, content discovery, site map
and host probe."""
from __future__ import annotations

import asyncio
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import httpx
import pytest

from blackwall import active, agentpolicy, browser, cdp, config, db, domscan, jscrawl, paramminer, recon, target
from conftest import _free_port
from test_hunt_ui import _page
from test_lab_gaps import _job

chromium = pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")
HTML = {"Content-Type": "text/html; charset=utf-8"}


@pytest.fixture(autouse=True)
def _no_leftover_rows():
    def clean():
        conn = db.connect()
        try:
            target.init(conn)
            conn.execute("DELETE FROM flows")
            conn.execute("DELETE FROM discovered")
            conn.execute("DELETE FROM target_meta")
        finally:
            conn.close()
    db.init_db()
    clean()
    yield
    clean()


@pytest.fixture
def serve():
    """serve(answer) -> a server; ``answer(method, path, body)`` gives (status, headers, body), or None for a 404.
    ``sent`` holds (method, path, body) of every request."""
    made = []

    def make(answer):
        class H(BaseHTTPRequestHandler):
            sent: list = []

            def log_message(self, *a):
                pass

            def _any(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                H.sent.append((self.command, self.path, body))
                code, headers, out = answer(self.command, self.path, body) or (404, HTML, b"nf")
                out = out.encode() if isinstance(out, str) else out
                self.send_response(code)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
            do_GET = do_POST = _any
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
        made.append(srv)
        srv.sent, srv.origin = H.sent, f"http://127.0.0.1:{srv.server_address[1]}"
        return srv
    yield make
    for s in made:
        s.shutdown()
        s.server_close()


def _pages(pages: dict):
    def answer(method, path, body):
        got = pages.get(path.split("?", 1)[0])
        return got if got is None or isinstance(got, tuple) else (200, HTML, got)
    return answer


def _browser_crawl(site, path="/", job=None, **kw):
    job = job if job is not None else {}
    job.update(_job(start_url=site.origin + path, max_depth=5, exclude=target.DEFAULT_EXCLUDE, log=[], timeout=15) | kw)
    jscrawl.crawl(job, None)
    assert job["state"] != "error", job["error"]
    return job


def _posts(site):
    return [(p, dict(parse_qsl(b.decode()))) for m, p, b in site.sent if m == "POST"]


# -- browser crawl ----------------------------------------------------------------------------------------------
@chromium
def test_a_click_that_opens_another_page_does_not_make_its_form_the_one_submitted(serve):
    site = serve(_pages({
        "/": "<form method=POST action=/comment><input name=text></form>"
             "<button onclick=\"location.href='/settings'\">Settings</button>",
        "/settings": "<form method=POST action=/account/delete><input name=sure></form>", "/comment": "ok"}))
    job = _browser_crawl(site, submit_post_forms=True)
    assert [p for p, _ in _posts(site)] == ["/comment"] and job["forms_submitted"] == 1


@chromium
def test_a_form_that_leads_elsewhere_after_the_reload_is_not_submitted(serve):
    seen = []

    def answer(method, path, body):
        if path == "/" and method == "GET":
            seen.append(path)
            action = "/save?t=1" if len(seen) == 1 else "/save?do=delete"
            return 200, HTML, f"<form method=POST action='{action}'><input name=a></form>"
        return 200, HTML, "ok"
    site = serve(answer)
    job = _browser_crawl(site, submit_post_forms=True)
    assert len(seen) == 2 and _posts(site) == [] and "not submitted" in job["log"][-1]


@chromium
def test_the_form_of_a_hash_route_is_submitted_after_a_click_removed_it(serve):
    site = serve(_pages({"/app": """<div id=o></div><script>
        const draw = () => { o.innerHTML = location.hash === "#/f" ? "<form method=POST action=/app><input name=a></form>"
          + "<form method=POST action=/save><input name=b></form><button onclick=\\"o.innerHTML=''\\">Close</button>" : ""; };
        addEventListener("hashchange", draw); draw();</script>""", "/save": "ok"}))
    job = _browser_crawl(site, "/app#/f", submit_post_forms=True)
    # each once: the first form leads to the page's own address, and loading that again must not repeat the POST
    assert [p for p, _ in _posts(site)] == ["/app", "/save"] and job["forms_submitted"] == 2


@chromium
def test_dialogs_do_not_stop_the_browser_crawl(serve):
    site = serve(_pages({"/": "<script>alert('hi')</script><a href=/linked>l</a>"
                              "<button onclick=\"confirm('sure?') && (location.href='/agreed')\">a</button>"
                              "<button onclick=\"history.pushState({}, '', '/second')\">b</button>",
                         "/linked": "x", "/second": "y"}))
    job = _browser_crawl(site)
    assert {urlsplit(p["url"]).path for p in job["pages"]} == {"/", "/linked", "/second"}


@chromium
def test_a_hash_route_is_not_waited_for_as_a_page_load(serve, monkeypatch):
    waits = []
    real = cdp.Browser.wait_event
    monkeypatch.setattr(cdp.Browser, "wait_event", lambda self, method, *a: (waits.append(method), real(self, method, *a))[1])
    site = serve(_pages({"/app": "<a href='#/a'>a</a><a href='#/b'>b</a>"}))
    job = _browser_crawl(site, "/app")
    assert [(p["url"].partition("#")[2], p["status"]) for p in job["pages"]] == [("", 200), ("/a", 200), ("/b", 200)]
    assert waits == ["Page.loadEventFired"]                 # one document, one load


@chromium
def test_an_iframe_does_not_give_the_page_its_status(serve):
    site = serve(_pages({"/": "<iframe src=/missing></iframe>"}))
    job = _browser_crawl(site)
    assert {urlsplit(p["url"]).path: p["status"] for p in job["pages"]} == {"/": 200, "/missing": 404}


LOGIN = """<form id=f><input name=username><input name=password type=password><input name=keep type=checkbox></form><script>
const state = { username: "", password: "", keep: false };
for (const el of document.querySelectorAll("input")) {
  // as React does it: a value set on the element itself is known already and is no input
  const d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value"); let known = el.value;
  Object.defineProperty(el, "value", { get() { return d.get.call(this); }, set(v) { known = v; d.set.call(this, v); } });
  el.addEventListener("input", () => { if (el.type === "checkbox") state.keep = el.checked;
                                       else if (d.get.call(el) !== known) state[el.name] = d.get.call(el); });
}
f.addEventListener("submit", (e) => { e.preventDefault(); fetch("/api/login", { method: "POST", body: JSON.stringify(state) }); });
</script>"""


@chromium
def test_the_login_reaches_a_page_that_keeps_its_values_from_events(serve):
    site = serve(_pages({"/": "home", "/login": LOGIN, "/api/login": "{}"}))
    job = _browser_crawl(site, login_url=site.origin + "/login", username="wiener", _password="peter")
    sent = [json.loads(b) for m, p, b in site.sent if m == "POST"]
    assert sent == [{"username": "wiener", "password": "peter", "keep": True}] and "login submitted" in job["log"][0]


@chromium
def test_a_crawl_cancelled_while_the_login_page_loads_keeps_the_credentials(serve):
    job: dict = {}

    def answer(method, path, body):
        if path == "/login":
            job["state"] = "cancelled"
        return 200, HTML, "<form method=POST action=/in><input name=user><input name=pw type=password></form>"
    site = serve(answer)
    _browser_crawl(site, job=job, login_url=site.origin + "/login", username="wiener", _password="peter")
    assert _posts(site) == [] and "logged_in_at" not in job and job["log"] == []


# -- DOM scanner ------------------------------------------------------------------------------------------------
def _domscan(site_or_urls, checks, paths=(), proxy=None):
    urls = [site_or_urls.origin + p for p in paths] if paths else site_or_urls
    job = {"state": "running", "urls": urls, "checks": checks, "timeout": 15, "log": [], "found": [], "done": 0}
    domscan.run(job, proxy)
    return job


def _types(job, path):
    return {(f["type"], f["confidence"]) for f in job["found"] if urlsplit(f["url"]).path == path}


@chromium
def test_messages_come_from_another_site(serve):
    site = serve(_pages({
        "/own": "<div id=o></div><script>addEventListener('message', (e) => {"
                " if (e.origin !== location.origin) return; o.innerHTML = e.data; })</script>",
        "/any": "<div id=o></div><script>addEventListener('message', (e) => { o.innerHTML = e.data.value; })</script>",
    }))
    job = _domscan(site, ["messages"], ["/own", "/any"])
    assert _types(job, "/own") == {("web-message", "tentative")}
    assert _types(job, "/any") == {("web-message", "firm"), ("dom-xss", "certain")}


@chromium
def test_messages_have_a_sender_window(serve):
    def page(check):
        return f"<div id=o></div><script>addEventListener('message', (e) => {{ {check} o.innerHTML = e.data; }})</script>"
    parent = page("if (e.source !== window.parent) return;")
    site = serve(_pages({
        "/reply": page("e.source.postMessage('ack', '*');"), "/parent": parent,
        "/unframable": (200, HTML | {"X-Frame-Options": "DENY"}, parent),           # nobody can be its parent
        "/itself": page("if (e.source !== window) return; parent;"),
        "/frame": page("if (e.source !== (window[0] || document.querySelector('iframe')?.contentWindow)) return;"),
        "/looks": page("if (e.source.location.href === 'x') return;")}))            # throws for another site's window
    job = _domscan(site, ["messages"], ["/reply", "/parent", "/unframable", "/itself", "/frame", "/looks"])
    proven = {urlsplit(f["url"]).path: f for f in job["found"] if f["type"] == "dom-xss"}
    assert set(proven) == {"/reply", "/parent"}
    assert "window.parent" in proven["/parent"]["evidence"] and "window.parent" not in proven["/reply"]["evidence"]


@chromium
def test_dom_scan_sees_through_a_dialog_and_keeps_the_hash_route(serve):
    site = serve(_pages({
        "/": "<div id=o></div><script>if (location.hash === '#/home') o.innerHTML = 'Hi ' + window.name</script>",
        "/spa": "<script>alert('welcome')</script><div id=o></div><script>if (location.hash === '#/find')"
                " o.innerHTML = new URLSearchParams(location.search).get('term')</script>"}))
    job = _domscan(site, ["url"], ["/#/home", "/spa?term=1#/find"])
    certain = {(urlsplit(f["url"]).path, f["source"]) for f in job["found"] if f["type"] == "dom-xss"}
    assert certain == {("/", "window.name"), ("/spa", "query:term")}


@chromium
def test_dom_scan_says_what_was_not_scanned(proxy, serve):
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    try:
        site = serve(lambda *a: (502, HTML, "the target's own 502"))
        job = _domscan([f"http://127.0.0.1:{_free_port()}/", "http://127.0.0.2/", site.origin + "/"], [],
                       proxy=f"http://127.0.0.1:{proxy}")
    finally:
        config.save(before)
    assert job["state"] == "done" and len(job["log"]) == 2
    assert "not scanned: the target could not be reached" in job["log"][0] and "not scanned: out of scope" in job["log"][1]


@chromium
def test_dom_scan_whose_browser_died_is_an_error(monkeypatch):
    def scan(self, url):
        self.b.proc.kill()
        self.b.proc.wait()
    monkeypatch.setattr(domscan.DomScanner, "scan", scan)
    job = _domscan(["http://127.0.0.1/a", "http://127.0.0.1/b"], ["url"])
    assert job["state"] == "error" and "0 of 2 pages" in job["error"] and job["done"] == 0


def test_origin_checks_and_message_fields_of_modern_listeners():
    says, confidence = domscan.origin_check("({origin, data}) => { if (origin !== 'https://a.example') return; f(data); }")
    assert "no origin check" not in says and confidence == "tentative"
    assert domscan.origin_check("(e) => { f(e.data) }") == ("no origin check seen", "firm")
    assert domscan.origin_check("(e) => { load(location.origin + e.data) }") == ("no origin check seen", "tentative")

    def shapes(src):
        return [{k: v for k, v in s.items()} for s in domscan.message_shapes([src])]
    assert {"type": "render", "html": None} in shapes(
        "(e) => { const {type, html: h = ''} = e.data; if (type === 'render') o.innerHTML = h; }")
    assert shapes("(e) => { o.innerHTML = e.data.value }")[0] == {"value": None}
    assert {"kind": "go", "href": None} in shapes(
        "function(e){var a=1,m=JSON.parse(e.data);switch(m.kind){case 'go':location=m.href}}")
    assert shapes("({origin, data: {body}}) => { o.innerHTML = body }")[0] == {"body": None}
    assert domscan.message_shapes(["(e) => { if (e.data.indexOf('http:') > -1) location.href = e.data.trim() }"]) == []


def test_dom_scan_refuses_more_urls_than_it_scans(api):
    r = api.post("/api/tools/domscan", json={"urls": [f"http://127.0.0.1/{i}" for i in range(21)]},
                 headers={"Accept-Language": "en"})
    assert r.status_code == 400 and r.json()["detail"] == "A DOM scan takes at most 20 URLs, 21 were given. Split the list."


# -- Param Miner ------------------------------------------------------------------------------------------------
def _mine(answer, url="http://t.test/list", body=b"", method="GET", **kw):
    """``answer(query, headers, body)`` -> (status, text)"""
    job = {"state": "running", "params": True, "headers": False, "total": 0, "done": 0, "log": [], "extra_params": [],
           "batch": 30, **kw}
    headers = [("Host", "t.test")] + ([("Content-Type", "application/x-www-form-urlencoded")] if body else [])
    sent, found = [], []

    async def send(url, headers, body):
        sent.append(url)
        status, text = answer(urlsplit(url).query, headers, body)
        if status is None:
            return active.Resp(status=None, text="", headers=[], elapsed=0.01, error=text)
        return active.Resp(status=status, text=text, headers=[], elapsed=0.01)
    asyncio.run(paramminer.mine(job, active.Base(method=method, url=url, headers=headers, body=body), send,
                                lambda kind, point, *a: found.append(point)))
    return job, found, sent


@pytest.mark.parametrize("text", ["<link rel=canonical href='/list?{q}'><p>items</p>",
                                  "<form action='/list?{amp}'></form><a href='/list?{amp}&amp;page=2'>2</a>"])
def test_a_page_that_prints_its_own_url_has_no_hidden_parameters(text):
    def page(query, headers, body, more=""):
        return 200, text.replace("{q}", query).replace("{amp}", query.replace("&", "&amp;")) + more
    job, found, _ = _mine(page)
    assert found == [] and paramminer.ECHO_NOTE in job["log"] and job["done"] == job["total"]

    def knows_two(query, headers, body):
        got = dict(parse_qsl(query))
        return page(query, headers, body, f"<b>{got.get('search', '')}</b>" + ("DEBUG " * 50 if "debug" in got else ""))
    assert sorted(_mine(knows_two)[1]) == ["query:debug", "query:search"]


@pytest.mark.parametrize("row", ["<tr><td>{}</td><td>{}</td></tr>", "<dt>{}</dt><dd>{}</dd>", "<li>unknown: {}</li>"])
def test_a_page_that_lists_its_parameters_has_no_hidden_ones(row):
    def dump(query, headers, body, more=""):
        return 200, "<p>" + "items " * 100 + "</p>" + "".join(row.format(k, v) for k, v in parse_qsl(query)) + more
    job, found, sent = _mine(dump)
    assert found == [] and len(sent) < 60 and job["done"] == job["total"]

    def knows_one(query, headers, body):
        return dump(query, headers, body, "DEBUG IS ON " * 5 if "debug=" in query else "")
    assert _mine(knows_one)[1] == ["query:debug"]


def test_a_page_that_prints_the_request_headers_supports_none_of_them():
    def dump(query, headers, body):
        return 200, "<pre>" + "\n".join(f"{k}: {v}" for k, v in headers) + "</pre>"
    job, found, _ = _mine(dump, params=False, headers=True)
    assert found == [] and job["done"] == job["total"]

    def link(query, headers, body):
        return 200, dump(query, headers, body)[1] + f"<a href='//{dict(headers).get('X-Forwarded-Host', 't.test')}/'>"
    assert _mine(link, params=False, headers=True)[1] == ["header:X-Forwarded-Host"]


@pytest.mark.parametrize("status", [429, 403, 302])
@pytest.mark.parametrize("params", [True, False])
def test_a_target_that_changes_its_answer_for_good_ends_the_run(status, params):
    n = 0

    def limits(query, headers, body):
        nonlocal n
        n += 1
        return (200, "welcome " * 20) if n <= 5 else (status, f"blocked: {query}")
    job, found, sent = _mine(limits, params=params, headers=True)
    assert found == [] and len(sent) <= 8
    assert any("stopped at" in x and str(status) in x for x in job["log"])


@pytest.mark.parametrize("params", [True, False])
@pytest.mark.parametrize("dropped, stops", [(range(6, 10000), True), ([6], False)])
def test_a_target_that_drops_the_connections_ends_the_run(params, dropped, stops):
    n = 0

    def drops(query, headers, body):
        nonlocal n
        n += 1
        return (None, "ConnectError") if n in dropped else (200, "welcome")
    job, found, sent = _mine(drops, params=params, headers=not params)
    assert found == [] and (len(sent) <= 8) == stops
    assert any("stopped at" in x and "ConnectError" in x for x in job["log"]) == stops


def test_one_stray_answer_does_not_end_the_run():
    n = 0

    def flaps(query, headers, body):
        nonlocal n
        n += 1
        if n == 5:                              # the check after the first changed batch
            return 503, "busy"
        return 200, "x" * (500 if "debug" in dict(parse_qsl(query)) else 100)
    assert _mine(flaps, extra_params=["debug"], batch=100)[1] == ["query:debug"]


def test_the_forms_own_fields_are_not_guessed():
    def login(query, headers, body):
        f = dict(parse_qsl(body.decode(), keep_blank_values=True))          # the last one wins, as in PHP
        ok = f.get("username") == "admin" and f.get("password") == "pw" and f.get("token") == ""
        return (302, "") if ok else (200, "wrong password")
    assert _mine(login, body=b"username=admin&password=pw&token=", method="POST")[1] == []


# -- crawler ----------------------------------------------------------------------------------------------------
def test_a_get_form_is_sent_as_a_browser_encodes_it(serve):
    site = serve(_pages({"/": "<form action=/s><input name=cat value='R&amp;D'><input name=tag value='c#7'>"
                              "<input name='ids[]' value='50%+x'><input name=q></form>", "/s": "ok"}))
    asyncio.run(target.crawl(_job(start_url=site.origin + "/", max_depth=2, robots=False, submit_get_forms=True)))
    query = next(p for _, p, _ in site.sent if p.startswith("/s?")).partition("?")[2]
    assert parse_qsl(query) == [("cat", "R&D"), ("tag", "c#7"), ("ids[]", "50%+x"), ("q", "test")]


def test_the_default_exclusion_is_about_actions_not_host_names():
    out = target.exclude_matcher(target.DEFAULT_EXCLUDE)
    assert not out("http://undelete.example/list") and not out("http://undelete.example")
    assert out("http://a.test/Logout") and out("http://a.test?do=delete") and out("http://a.test/%64elete")
    added = target.exclude_matcher(target.DEFAULT_EXCLUDE + "|Shop")
    assert added("http://shop.test/") and added("http://a.test/shop") and not added("http://undelete.example/")
    assert target.exclude_matcher("undelete")("http://undelete.example/")           # typed by the user: anywhere
    assert target.exclude_matcher("çıkış")("http://a.test/%C3%A7%C4%B1k%C4%B1%C5%9F")
    assert not target.exclude_matcher("")("http://a.test/logout")


def test_a_site_with_an_excluded_word_in_its_name_is_crawled_but_not_by_an_agent(monkeypatch):
    async def fetch(client, tool, url, job):
        req = httpx.Request("GET", url)
        return httpx.Response(200, headers=HTML, text="<a href=/a>a</a><a href=/logout>o</a>", request=req), req
    monkeypatch.setattr(target, "_fetch", fetch)
    job = _job(start_url="http://undelete.test/", max_depth=2, robots=False, exclude=target.DEFAULT_EXCLUDE)
    asyncio.run(target.crawl(job))
    assert [p["url"] for p in job["pages"]] == ["http://undelete.test/", "http://undelete.test/a"] and job["skipped"] >= 1
    why = agentpolicy.crawl_refusal({"start_url": "http://undelete.test/", "max_pages": 5})
    assert "start_url matches the crawl exclusion" in why and "host name" in why
    assert agentpolicy.crawl_refusal({"start_url": "http://a.test/%64elete", "max_pages": 5})


# -- site map ---------------------------------------------------------------------------------------------------
def test_a_crawled_page_with_non_ascii_letters_is_one_node(serve):
    site = serve(_pages({"/": "<a href='/ürünler'>a</a><a href='/%C3%BCr%C3%BCnler'>b</a><a href='/my page?q=ı'>c</a>",
                         "/%C3%BCr%C3%BCnler": "u", "/my%20page": "m"}))
    asyncio.run(target.crawl(_job(start_url=site.origin + "/", max_depth=2, robots=False)))
    assert sorted(p for _, p, _ in site.sent) == ["/", "/%C3%BCr%C3%BCnler", "/my%20page?q=%C4%B1"]
    conn = db.connect()
    try:
        # a row an older version wrote
        conn.execute("INSERT INTO discovered (url, host, path, kind, created_at) VALUES (?, '127.0.0.1', '/ürünler', 'link', 0)",
                     (site.origin + "/ürünler",))
        nodes = target.sitemap(conn, "127.0.0.1")["nodes"]
    finally:
        conn.close()
    assert [(n["path"], n["requested"]) for n in nodes] == [("/", True), ("/%C3%BCr%C3%BCnler", True), ("/my%20page", True)]


def test_an_idn_site_is_one_host():
    conn = db.connect()
    try:
        req = httpx.Request("GET", "http://münchen.example/")
        resp = httpx.Response(200, headers=HTML, text="<a href='http://münchen.example/a'>a</a>", request=req)
        target._store(conn, "crawler", req, resp, 0.0)
        recon._store(conn, req, resp, 0.0, None)
        assert target.sitemap(conn)["hosts"] == [{"host": "xn--mnchen-3ya.example", "requests": 2, "discovered": 1}]
    finally:
        conn.close()


def _add_pages(conn, n, host="big.test"):
    for i in range(n):
        db.insert_flow(conn, source="proxy", method="GET", scheme="http", host=host, port=80, path=f"/{i}",
                       url=f"http://{host}/{i}", http_version="HTTP/1.1", req_headers=[], req_body=None, status_code=200,
                       resp_headers=[("Content-Type", "text/html")], resp_body=f"<a href=/l{i}>x</a>".encode())


def test_the_site_map_reads_all_responses_or_says_how_many_are_left(api, monkeypatch):
    conn = db.connect()
    try:
        monkeypatch.setattr(target, "ANALYZE_BATCH", 3)
        monkeypatch.setattr(target, "ANALYZE_SECONDS", 60)
        _add_pages(conn, 8)
        out = target.sitemap(conn, "big.test")
        assert out["unanalyzed"] == 0 and sum(not n["requested"] for n in out["nodes"]) == 8
        monkeypatch.setattr(target, "ANALYZE_SECONDS", 0)
        _add_pages(conn, 4)
        _add_pages(conn, 4, "other.test")
        # an agent hears only of responses it may read
        assert target.sitemap(conn, flow_ok=lambda f: bool(f) and f["host"] == "big.test")["unanalyzed"] == 1
    finally:
        conn.close()
    assert api.get("/api/sitemap?host=big.test").json()["unanalyzed"] == 2
    assert api.get("/api/sitemap").json()["unanalyzed"] == 0


def test_the_ui_and_the_agent_hear_of_unread_responses(monkeypatch):
    out = _page("""engine = (m, u) => u.startsWith("/api/sitemap") ? { hosts: [{ host: "a.test", requests: 1, discovered: 0 }],
        nodes: [], unanalyzed: u.includes("host=") ? 7 : 0 } : undefined;
      const seen = () => [$("#tg-unread").hidden, $("#tg-unread").textContent];
      await tgLoadHosts(); const none = seen(); await tgLoadHost("a.test"); done([none, seen()]);""")
    assert out[0] == [True, ""] and out[1][0] is False and "7" in out[1][1]
    from blackwall.mcp_tools import discovery, engine
    monkeypatch.setattr(engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(engine, "_client", lambda: httpx.Client(base_url="http://e", transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json={"hosts": [], "host": "a.test", "nodes": [], "unanalyzed": 7}))))
    assert discovery.get_sitemap()["unanalyzed"] == 7 and discovery.get_sitemap("a.test")["unanalyzed"] == 7


def test_the_ui_shows_what_the_dom_scan_did_not_scan():
    out = _page("""engine = (m, u) => u === "/api/tools/domscan" ? { job_id: "j" } : u === "/api/tools/job/j" ?
        { state: "done", done: 2, total: 2, loads: 1, found: [], log: ["a: not scanned", "b: not scanned"] } : undefined;
      $("#ds-urls").value = "http://a.test/"; await $("#dsc-start").onclick(); await sleep();
      done($("#dsc-state").textContent);""")
    assert "b: not scanned (+1)" in out


# -- content discovery ------------------------------------------------------------------------------------------
def _discover(site, words, **kw):
    job = _job(base_url=site.origin + "/", words=words, robots=False) | kw
    asyncio.run(target.discover(job))
    assert job["state"] == "done"
    return job, sorted(urlsplit(h["url"]).path for h in job["hits"])


def test_a_redirect_to_another_place_than_the_catch_all_is_a_hit(serve):
    def answer(method, path, body):
        to = {"/admin": "/admin/", "/dashboard": "/dashboard/overview", "/login": "/login/"}.get(path)
        if path == "/admin/backup":
            return 200, HTML, "backup"
        return 302, {"Location": to or f"/login;jsessionid={len(site.sent)}?next={path}"}, ""
    site = serve(answer)
    _, hits = _discover(site, ["admin", "dashboard", "nothing", "log", "backup"], recursion=1)
    assert hits == ["/admin", "/admin/backup", "/dashboard"]


def test_a_catch_all_that_adds_a_slash_finds_nothing(serve):
    site = serve(lambda m, path, b: (301, {"Location": path + "/"}, ""))
    assert _discover(site, ["admin", "x"])[1] == []


@pytest.mark.parametrize("ending", ["", "/"])
@pytest.mark.parametrize("ext", ["html", "tar.gz"])
def test_a_catch_all_that_drops_the_extension_finds_nothing(serve, ext, ending):
    def answer(method, path, body):
        if path == "/robots.txt":
            return 200, {"Content-Type": "text/plain"}, f"Disallow: /listed.{ext}\nDisallow: /real.{ext}\n"
        if path.endswith("." + ext):
            to = "/moved/away" if path.startswith("/real.") else path[:-len(ext) - 1] + ending
            return 301, {"Location": to}, f"<a href='{to}'>Moved</a>"
        return None
    site = serve(answer)
    assert _discover(site, ["admin", "x1", "real"], extensions=[ext], robots=True)[1] == [f"/real.{ext}"]


def test_a_robots_line_that_is_only_a_query_asks_no_other_host(serve, monkeypatch):
    asked = []
    real = target._fetch

    async def fetch(client, tool, url, job):
        asked.append(url)
        return await real(client, tool, url, job)
    monkeypatch.setattr(target, "_fetch", fetch)
    site = serve(lambda m, path, b: (200, {"Content-Type": "text/plain"}, "Disallow: /?s=\nDisallow: /a/?q=http://b.test/c.d\n")
                 if path == "/robots.txt" else (200, HTML, "home") if path.startswith("/?") else None)
    job, hits = _discover(site, ["w1"], robots=True)
    assert all(u.startswith(site.origin + "/") for u in asked) and site.origin + "/?s=" in asked
    assert hits == ["/"] and job["errors"] == [] and all(k.startswith(site.origin + "/") for k in job["baselines"])


def test_robots_paths_are_compared_with_unknown_ones_too(serve):
    def answer(method, path, body):
        if path == "/robots.txt":
            return 200, {"Content-Type": "text/plain"}, "Disallow: /old/\nDisallow: /tmp-x\nDisallow: /real/\nDisallow: /a.php\n"
        if path.endswith(".php"):
            return 404, HTML, "no"
        return 200, HTML, "the real directory listing" if path == "/real/" else f"page {path} not found"
    site = serve(answer)
    job, hits = _discover(site, ["w1"], robots=True, recursion=1)
    assert hits == ["/real/"] and job["hits"][0]["via"] == "robots.txt"
    assert not [p for _, p, _ in site.sent if p.startswith("/old/w")] and [p for _, p, _ in site.sent if p == "/real/w1"]


@pytest.mark.parametrize("given, base", [("/a%2Fb/", "/a%2Fb/"), ("/a%23b", "/a%23b/"), ("/50%25/x.php?q=1", "/50%25/"),
                                         ("", "/"), ("/ü/", "/%C3%BC/")])
def test_discovery_keeps_the_encoded_path_of_its_base(api, scan_scope, monkeypatch, given, base):
    jobs = []

    async def discover(job):
        jobs.append(job)
    monkeypatch.setattr(target, "discover", discover)
    r = api.post("/api/target/discover", json={"base_url": "http://127.0.0.1:1" + given, "words": ["a"], "wordlist": None})
    assert r.status_code == 200, r.text
    assert api.get("/api/target/job/" + r.json()["job_id"]).json()["base_url"] == "http://127.0.0.1:1" + base


# -- host probe -------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("rps", [0, 20])
def test_a_cancelled_probe_contacts_no_waiting_host(serve, scan_scope, monkeypatch, rps):
    job: dict = {}

    def answer(method, path, body):
        job["state"] = "cancelled"
        return 200, HTML, "ok"
    sites = [serve(answer) for _ in range(6)]
    if not rps:                    # all of them wait for the shared rate limit
        from blackwall import ratelimit
        first = []

        async def wait(host, tool):
            if first:
                while job["state"] == "running":
                    await asyncio.sleep(0.01)
            first.append(host)
            return 0.0
        monkeypatch.setattr(ratelimit, "wait_async", wait)
    job.update(state="running", done=0, requests=0, **recon.new_probe_fields(
        [urlsplit(s.origin).netloc for s in sites], ["http"], False, 50, rps, 10, 5))
    asyncio.run(recon.probe(job))
    assert sum(len(s.sent) for s in sites) == 1
    assert [r["status"] for r in job["rows"]] == [200] and job["requests"] == job["done"] == 1


def test_help_texts_name_the_url_limit():
    from test_hunt_ui import STATIC
    text = (STATIC / "i18n.js").read_text(encoding="utf-8")
    hints = re.findall(r'"ds\.hint": "(.*)"', text)
    assert len(hints) == 2 and all("20 URL" in h for h in hints)
