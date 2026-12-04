"""Browser-powered crawl: headless Chromium through a real Blackwall proxy (mitmdump)."""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from blackwall import browser, jscrawl

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(scope="module")
def proxy(tmp_path_factory):
    """mitmdump with Blackwall's addon, writing to the test DB."""
    port = _free_port()
    confdir = tmp_path_factory.mktemp("mitm")
    mitmdump = Path(sys.executable).with_name("mitmdump")
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    proc = subprocess.Popen([str(mitmdump), "-q", "-s", str(ROOT / "blackwall" / "addon.py"),
                             "--listen-host", "127.0.0.1", "--listen-port", str(port),
                             "--set", f"confdir={confdir}"], cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    else:
        proc.kill()
        pytest.skip("mitmdump did not start")
    old = os.environ.get("PROXY_PORT")
    os.environ["PROXY_PORT"] = str(port)
    yield port
    proc.terminate()
    proc.wait(timeout=10)
    if old is None:
        os.environ.pop("PROXY_PORT", None)
    else:
        os.environ["PROXY_PORT"] = old


PAGES = {
    "/": """<html><body><h1>Shop</h1>
<a href="/about">About</a> <a href="/logout">Log out</a> <a href="#/dash">Dashboard</a>
<button id="s" onclick="history.pushState({}, '', '/spa/settings'); fetch('/api/settings')">Settings</button>
<form action="/search" method="GET"><input name="q"><input type="submit"></form>
<form action="/comment" method="POST"><textarea name="text"></textarea><input type="submit"></form>
<div id="out"></div>
<script>
  fetch('/api/data').then(r => r.json()).then(d => {
    const a = document.createElement('a'); a.href = d.next; a.textContent = 'next'; document.body.appendChild(a);
  });
  addEventListener('hashchange', () => { if (location.hash === '#/dash') fetch('/api/dash'); });
  if (location.hash === '#/dash') fetch('/api/dash');
</script></body></html>""",
    "/about": "<html><body>About us</body></html>",
    "/spa/settings": "<html><body>Settings page</body></html>",
    "/rendered-by-js": "<html><body>Only reachable through a link that JavaScript adds</body></html>",
    "/login": """<html><body><form action="/login" method="POST">
<input name="username"><input name="password" type="password"><input type="submit"></form></body></html>""",
}


class _App(BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _record(self, body=b""):
        _App.seen.append((self.command, self.path, self.headers.get("Cookie", ""),
                          self.headers.get("X-Blackwall-Source"), body))

    def do_GET(self):
        self._record()
        path = self.path.split("?", 1)[0]
        logged_in = "session=ok" in (self.headers.get("Cookie") or "")
        if path == "/api/data":
            return self._send(200, b'{"next": "/rendered-by-js"}', [("Content-Type", "application/json")])
        if path.startswith("/api/") or path == "/search" or path == "/logout":
            return self._send(200, b"{}", [("Content-Type", "application/json")])
        if path == "/account":
            if not logged_in:
                return self._send(302, b"", [("Location", "/login")])
            return self._send(200, b'<html><body><a href="/account/secret">secret</a></body></html>',
                              [("Content-Type", "text/html")])
        if path == "/account/secret":
            return self._send(200 if logged_in else 403, b"<html><body>ok</body></html>", [("Content-Type", "text/html")])
        if path in PAGES:
            return self._send(200, PAGES[path].encode(), [("Content-Type", "text/html")])
        return self._send(404, b"nope", [("Content-Type", "text/plain")])

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._record(body)
        if self.path == "/login" and b"username=wiener" in body and b"password=peter" in body:
            return self._send(302, b"", [("Location", "/account"), ("Set-Cookie", "session=ok; Path=/")])
        return self._send(200, b"<html><body>thanks</body></html>", [("Content-Type", "text/html")])


@pytest.fixture
def app():
    _App.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _crawl(api, **body):
    r = api.post("/api/target/crawl", json={"js": True, "max_pages": 30, "max_depth": 4, "timeout": 10, **body})
    assert r.status_code == 200, r.text
    job_id = r.json()["job_id"]
    for _ in range(600):
        job = api.get(f"/api/target/job/{job_id}").json()
        if job["state"] != "running":
            return job
        time.sleep(0.1)
    raise AssertionError("crawl did not finish")


def _paths(method=None):
    return {p for m, p, *_ in _App.seen if method is None or m == method}


def test_js_regex():
    import re
    assert jscrawl._js_regex(re.compile(r"(?i)log-?out|delete")) == 'new RegExp("log-?out|delete", "i")'
    assert jscrawl._js_regex(re.compile(r"admin", re.I)) == 'new RegExp("admin", "i")'
    assert jscrawl._js_regex(None) == "/$^/"


def test_get_form_url():
    form = {"action": "http://x/search?old=1#f", "fields": [
        {"name": "q", "type": "text", "value": "", "options": None},
        {"name": "cat", "type": "select-one", "value": "", "options": ["", "books"]},
        {"name": "go", "type": "submit", "value": "Go", "options": None}]}
    assert jscrawl.get_form_url(form) == "http://x/search?q=blackwall&cat=books"


def test_browser_crawl_finds_what_javascript_builds(api, proxy, app):
    job = _crawl(api, start_url=app + "/")
    assert job["state"] == "done", (job.get("error"), job.get("log"))
    seen = _paths()
    assert "/api/data" in seen                       # the page's own JavaScript ran
    assert "/rendered-by-js" in seen                 # link added by JavaScript was followed
    assert "/spa/settings" in seen                   # route reached by clicking a button (pushState)
    assert "/api/settings" in seen and "/api/dash" in seen   # click handler and hash route ran
    assert "/about" in seen and "/search?q=blackwall" in seen
    assert "/logout" not in seen                     # excluded by default
    assert "/comment" not in _paths("POST")          # POST forms are off by default
    assert all(src is None for *_, src, _b in _App.seen)    # the marker header never reaches the target
    flows = api.get("/api/flows?limit=300").json()
    flows = flows["flows"] if isinstance(flows, dict) else flows
    js_flows = [f for f in flows if f.get("source") == "crawler-js"]
    assert any(f["path"] == "/api/data" for f in js_flows)       # recorded through the proxy
    assert any(p["url"].endswith("/rendered-by-js") for p in job["pages"])


def test_browser_crawl_post_forms_when_asked(api, proxy, app):
    _crawl(api, start_url=app + "/", submit_post_forms=True, max_depth=1)
    posts = [b for m, p, _c, _s, b in _App.seen if m == "POST" and p == "/comment"]
    assert posts and b"text=blackwall" in posts[0]


def test_browser_crawl_logs_in(api, proxy, app):
    job = _crawl(api, start_url=app + "/account", login_url=app + "/login", username="wiener", password="peter")
    assert "password" not in job and "_password" not in job          # never returned by the API
    assert any("login submitted" in line for line in job["log"])
    secret = [c for m, p, c, *_ in _App.seen if p == "/account/secret"]
    assert secret and "session=ok" in secret[0]


def test_browser_crawl_needs_the_proxy(api, app, monkeypatch):
    monkeypatch.setenv("PROXY_PORT", str(_free_port()))
    r = api.post("/api/target/crawl", json={"js": True, "start_url": app + "/"})
    assert r.status_code == 409


def test_browser_makes_no_traffic_of_its_own(api, proxy, app):
    """Chromium's Google service calls (autofill, sign-in, leak check, …) must not go out."""
    before = {f["id"] for f in _all_flows(api)}
    _crawl(api, start_url=app + "/", max_depth=1)
    time.sleep(3)                                   # background calls come a few seconds in
    new = [f for f in _all_flows(api) if f["id"] not in before]
    assert new and all(f["host"] == "127.0.0.1" for f in new), sorted({f["host"] for f in new})


def _all_flows(api):
    flows = api.get("/api/flows?limit=1000").json()
    return flows["flows"] if isinstance(flows, dict) else flows


def test_empty_exclusion_is_called_out(api, proxy, app):
    job = _crawl(api, start_url=app + "/about", exclude="", max_depth=0)
    assert any("no exclusion pattern" in line for line in job["log"])
