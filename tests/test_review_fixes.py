"""Fixes from the v0.13.0 review: scan defaults, NoSQLi false positives, exploit-server
delivery/log, stale jar rows, CSTI render pacing, Intruder History flush, site map, robots."""
from __future__ import annotations

import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackwall import active, db, session, target
from blackwall.web import app as webapp, intruder_routes
from test_scanner_active import _scan
from test_scanner_nosql_sspp_csti import _req, _got, lab  # noqa: F401  (lab is a fixture)
from test_tool_options import _intruder


# -- 1. API default: sspp only when asked for ----------------------------------------------------
def test_scan_default_checks_exclude_sspp():
    d = webapp.ScanIn().checks
    assert "sspp" not in d and "nosqli" in d and set(d) == set(active.CHECKS) - {"sspp"}
    assert "sspp" in webapp.ScanIn(checks=["sspp"]).checks


# -- 2. NoSQLi: generic syntax errors are not a finding -------------------------------------------
class _Errs(BaseHTTPRequestHandler):
    BODIES = {
        "/json-end": (400, "SyntaxError: Unexpected end of JSON input"),
        "/json-tok": (400, "SyntaxError: Unexpected token { in JSON at position 1"),
        "/py": (500, "File \"app.py\", line 3\n    x = (\nSyntaxError: invalid syntax"),
        "/generic": (500, "<pre>SyntaxError: unterminated string literal</pre>"),
        "/mongo": (500, "<pre>MongoServerError: bad query</pre>"),
    }

    def log_message(self, *a):
        pass

    def do_GET(self):
        from urllib.parse import parse_qsl, urlsplit
        sp = urlsplit(self.path)
        v = dict(parse_qsl(sp.query, keep_blank_values=True)).get("q", "")
        status, text = self.BODIES.get(sp.path, (200, "fine"))
        if not any(ch in v for ch in "'\"\\{$;"):
            status, text = 200, "fine"
        data = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def errlab():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Errs)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


@pytest.mark.parametrize("path", ["/json-end", "/json-tok", "/py"])
def test_nosqli_json_and_python_syntax_errors_are_not_findings(api, errlab, scan_scope, path):
    fid = _req(api, errlab, "GET", f"{path}?q=1")
    job = _scan(api, fid, ["nosqli"])
    assert not _got(api, "nosqli", path), job["log"]


def test_nosqli_generic_syntax_error_is_tentative_only(api, errlab, scan_scope):
    fid = _req(api, errlab, "GET", "/generic?q=1")
    _scan(api, fid, ["nosqli"])
    got = _got(api, "nosqli", "/generic")
    assert got and got[0]["confidence"] == "tentative"


def test_nosqli_mongo_signature_is_firm(api, errlab, scan_scope):
    fid = _req(api, errlab, "GET", "/mongo?q=1")
    _scan(api, fid, ["nosqli"])
    got = _got(api, "nosqli", "/mongo")
    assert got and got[0]["confidence"] == "firm"


# -- 3. exploit server -----------------------------------------------------------------------------
class _XS(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list = []
    post_status = 200

    def log_message(self, *a):
        pass

    def _reply(self, code, body=b"", loc=None):
        self.send_response(code)
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        _XS.seen.append(("POST", self.path))
        self._reply(_XS.post_status)

    def do_GET(self):
        _XS.seen.append(("GET", self.path))
        self._reply(200, b"<pre>10.0.0.1 2026-12-11 10:00:00 \"GET / HTTP/1.1\" 200 \"UA\"</pre>")


@pytest.fixture
def xs():
    _XS.seen, _XS.post_status = [], 200
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _XS)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _post(api, server, action, html="<p>x</p>"):
    return api.post("/api/poc/exploit-server", json={"server": server, "html": html, "action": action})


def test_deliver_not_requested_when_store_failed(api, xs):
    _XS.post_status = 500
    d = _post(api, xs, "DELIVER_TO_VICTIM").json()
    assert d["delivered"] is False and "500" in d["error"]
    assert ("GET", "/deliver-to-victim") not in _XS.seen


def test_access_log_is_a_plain_get(api, xs):
    d = _post(api, xs, "ACCESS_LOG", html="").json()
    assert _XS.seen == [("GET", "/log")] and len(d["log"]) == 1


@pytest.mark.parametrize("action", ["STORE", "DELIVER_TO_VICTIM"])
def test_exploit_server_rejects_empty_html(api, xs, action):
    r = _post(api, xs, action, html="  ")
    assert r.status_code == 400 and _XS.seen == []


# -- 4. jar: a stale single row must not shadow a fresh Path-less cookie -----------------------------
def test_jar_newest_row_wins_over_stale_specific_path():
    conn = db.connect()
    try:
        db.jar_delete(conn)
        conn.execute("INSERT INTO cookie_jar (domain, host_only, path, name, value, expires, updated_at, path_default)"
                     " VALUES ('lab.example', 1, '/my-account', 'session', 'OLD', NULL, ?, 0)", (time.time() - 1000,))
        session.jar_store(conn, "lab.example", "/login", ["session=NEW; HttpOnly"])
        assert dict(session.jar_cookies_for(conn, "lab.example", "/my-account/x"))["session"] == "NEW"
        assert dict(session.jar_cookies_for(conn, "lab.example", "/other"))["session"] == "NEW"
        db.jar_delete(conn)
    finally:
        conn.close()


def test_jar_legacy_flagging_helper_for_old_projects():
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    c.execute("CREATE TABLE cookie_jar (id INTEGER PRIMARY KEY, domain TEXT, name TEXT, path TEXT,"
              " path_default INTEGER NOT NULL DEFAULT 0)")
    c.executemany("INSERT INTO cookie_jar (domain, name, path) VALUES (?,?,?)",
                  [("a", "s", "/x"), ("a", "s", "/y"), ("a", "t", "/z")])
    db.jar_flag_legacy_defaults(c)
    assert [r["path_default"] for r in c.execute("SELECT path_default FROM cookie_jar ORDER BY id")] == [1, 1, 0]


# -- 5. CSTI render: paced scans are not rendered; no misleading CSP hint on a login page ----------------
def test_csti_skips_render_when_delay_set(api, lab, scan_scope, monkeypatch):
    called = []
    real = active._make_renderer

    def spy(job):
        inner = real(job)

        async def r(url):
            called.append(url)
            return await inner(url)
        return r
    monkeypatch.setattr(active, "_make_renderer", spy)
    fid = _req(api, lab, "GET", "/csti/vuln?q=a")
    _scan(api, fid, ["csti"], delay_ms=1)
    got = [i for i in _got(api, "csti", "/csti/vuln") if f":{lab.server_address[1]}/" in i["url"]]       # not another file's lab
    assert got and got[0]["confidence"] == "tentative" and "delay" in got[0]["evidence"] and called


def test_csti_login_page_evidence(api, lab, scan_scope, monkeypatch):
    async def fake(url):
        return "Please log in. Password:"
    monkeypatch.setattr(active, "_make_renderer", lambda job: fake)
    fid = _req(api, lab, "GET", "/csti/vuln-login?q=a")
    _scan(api, fid, ["csti"])
    ev = _got(api, "csti", "/csti/vuln-login")[0]["evidence"]
    assert "without a session" in ev and "login page" in ev and "CSP" not in ev


# -- 6. Intruder History flush errors do not touch the results -------------------------------------------
def test_intruder_history_flush_error_keeps_results_ok(api, wire, monkeypatch):
    def boom(rows):
        raise RuntimeError("disk full")
    monkeypatch.setattr(intruder_routes, "_intruder_flush", boom)
    st = _intruder(api, wire, [f"p{i}" for i in range(230)])
    assert st["state"] == "done" and len(st["results"]) == 230
    assert not [r for r in st["results"] if r["error"]]


# -- 7. Intruder flows stay out of the site map / link discovery ------------------------------------------
def test_intruder_flows_not_in_sitemap_or_discovery():
    conn = db.connect()
    try:
        conn.execute("DELETE FROM flows")
        db.insert_flow(conn, source="intruder", method="GET", scheme="http", host="ix.example", port=80,
                       path="/p", url="http://ix.example/p", http_version="HTTP/1.1", req_headers=[],
                       req_body=None, status_code=200, resp_headers=[("Content-Type", "text/html")],
                       resp_body=b'<a href="/secret-link">x</a>')
        target.init(conn)
        assert target.analyze_new(conn) == 0
        assert not conn.execute("SELECT 1 FROM discovered WHERE host='ix.example'").fetchone()
        assert all(h["host"] != "ix.example" for h in target.sitemap(conn)["hosts"])
        conn.execute("DELETE FROM flows")
    finally:
        conn.close()


# -- 8. robots.txt can be turned off; depth 0 never queues its paths ---------------------------------------------
def test_robots_option_and_depth_zero():
    import asyncio
    assert webapp.CrawlIn(start_url="http://x/").robots is True and webapp.DiscoverIn(base_url="http://x/").robots is True
    assert webapp.CrawlIn(start_url="http://x/", robots=False).robots is False
    assert asyncio.run(target.robots_urls(None, {"robots": False}, "http://x", "crawler")) == []


def test_crawler_depth_zero_does_not_fetch_robots(api):
    import asyncio
    from test_lab_gaps import _job, _Site, site  # noqa: F401
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    _Site.hits = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        asyncio.run(target.crawl(_job(start_url=f"http://127.0.0.1:{srv.server_address[1]}/", max_depth=0)))
        assert "/robots.txt" not in _Site.hits and "/secret-admin/" not in _Site.hits
        _Site.hits = []
        asyncio.run(target.crawl(_job(start_url=f"http://127.0.0.1:{srv.server_address[1]}/", max_depth=1, robots=False)))
        assert "/robots.txt" not in _Site.hits
    finally:
        srv.shutdown()
