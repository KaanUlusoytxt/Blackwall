"""Gaps found on real PortSwigger labs: exploit server delivery/log, hazır listeler,
robots.txt, structured Repeater -> verbatim path, raw h2 host vs :authority, OAST attribution."""
from __future__ import annotations

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackwall import payloads, pocgen, target
from blackwall.web import app as webapp

LOG_HTML = ('<html><body><h1>Access log</h1><pre class=\'\'>'
            '10.0.4.1        2026-12-11 10:00:01 "GET /exploit/?x=a%26b HTTP/1.1" 200 "User-Agent: Mozilla"\n'
            '10.0.4.2        2026-12-11 10:00:02 "GET /?token=s3cr3t&amp;y=1 HTTP/1.1" 404 "User-Agent: victim"\n'
            '</pre></body></html>')


class _Exploit(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list = []
    redirect_to = {"DELIVER_TO_VICTIM": "/deliver-to-victim", "ACCESS_LOG": "/log"}

    def log_message(self, *a):
        pass

    def _reply(self, code, body=b"", loc=None, ctype="text/html"):
        self.send_response(code)
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode()
        _Exploit.seen.append(("POST", self.path, body))
        for action, loc in _Exploit.redirect_to.items():
            if f"formAction={action}" in body:
                return self._reply(302, loc=loc)
        self._reply(200, b"stored")

    def do_GET(self):
        _Exploit.seen.append(("GET", self.path, ""))
        if self.path == "/log":
            return self._reply(200, LOG_HTML.encode())
        self._reply(200, b"ok")


@pytest.fixture
def xserver():
    _Exploit.seen = []
    _Exploit.redirect_to = {"DELIVER_TO_VICTIM": "/deliver-to-victim", "ACCESS_LOG": "/log"}
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Exploit)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _xs(api, server, action, **kw):
    r = api.post("/api/poc/exploit-server", json={"server": server, "html": "<p>x</p>", "action": action, **kw})
    assert r.status_code == 200, r.text
    return r.json()


# -- 1. delivery in one call ------------------------------------------------------------
def test_deliver_one_call_hits_deliver_endpoint(api, xserver):
    d = _xs(api, xserver, "DELIVER_TO_VICTIM")
    assert d["delivered"] and d["ok"]
    assert ("GET", "/deliver-to-victim", "") in _Exploit.seen


def test_deliver_still_triggered_when_redirect_goes_elsewhere(api, xserver):
    """302 to somewhere else (or an http:// absolute Location on a TLS lab): the endpoint is hit anyway."""
    _Exploit.redirect_to = {"DELIVER_TO_VICTIM": "http://other.invalid/"}
    d = _xs(api, xserver, "DELIVER_TO_VICTIM")
    assert d["delivered"]
    assert [s for s in _Exploit.seen if s[0] == "GET"] == [("GET", "/deliver-to-victim", "")]


def test_deliver_when_server_does_not_redirect(api, xserver):
    _Exploit.redirect_to = {}
    d = _xs(api, xserver, "DELIVER_TO_VICTIM")
    assert d["delivered"] and ("GET", "/deliver-to-victim", "") in _Exploit.seen


def test_deliver_follows_absolute_location_scheme_kept(api, xserver):
    port = xserver.rsplit(":", 1)[1]
    _Exploit.redirect_to = {"DELIVER_TO_VICTIM": f"https://127.0.0.1:{port}/deliver-to-victim"}
    d = _xs(api, xserver, "DELIVER_TO_VICTIM")
    assert d["delivered"] and len(d["flow_ids"]) == 2   # POST + the GET, over the given http origin


# -- 2. access log ----------------------------------------------------------------------
def test_access_log_returns_pre_text_and_lines(api, xserver):
    d = _xs(api, xserver, "ACCESS_LOG")
    assert "token=s3cr3t&y=1" in d["log_text"]
    assert len(d["log"]) == 2
    assert d["log"][1]["status"] == "404" and d["log"][1]["ip"] == "10.0.4.2"
    assert d["log"][1]["request"].startswith("GET /?token=s3cr3t")


def test_parse_access_log_without_pre():
    text, rows = pocgen.parse_access_log("<p>nothing logged</p>")
    assert text == "nothing logged" and rows[0]["line"] == "nothing logged"


def test_mcp_exploit_server_tool_exists():
    from blackwall import mcp_server
    assert callable(mcp_server.exploit_server)


# -- 3. lists ---------------------------------------------------------------------------
def test_portswigger_candidate_lists():
    u = payloads.builtin_list("auth-usernames")
    p = payloads.builtin_list("auth-passwords")
    assert u[:3] == ["carlos", "root", "admin"] and len(u) == 101
    assert p[:2] == ["123456", "password"] and len(p) == 100


def test_email_parsing_list_and_placeholders(api):
    items = payloads.builtin_list("email-parsing")
    assert any(i.startswith("=?utf-8?q?") for i in items)
    assert any(i.startswith("=?iso-8859-1?q?") and "=40" in i for i in items)
    assert any(i.startswith("=?utf-7?q?") and "&AEA-" in i for i in items)
    assert any(i.startswith("foo=40") for i in items)
    assert all("{{collab}}" in i or "{{domain}}" in i for i in items)
    r = api.get("/api/payload-lists/email-parsing", params={"collab": "abc.oast.pro", "domain": "lab.test"}).json()
    assert not any("{{" in i for i in r["items"]) and "foo=40abc.oast.pro@lab.test" in r["items"]


# -- 4. robots.txt ----------------------------------------------------------------------
def test_parse_robots():
    txt = ("User-agent: *\nDisallow: /admin/\nDisallow: /private$\nAllow: /public/x.html\n"
           "Disallow: /*.json$\nDisallow: /a/*/b\nDisallow: /\nDisallow:\nDisallow: /admin/ # dup\n")
    assert target.parse_robots(txt) == ["/admin/", "/private", "/public/x.html", "/a/"]


class _Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        _Site.hits.append(self.path)
        if self.path == "/robots.txt":
            body, ct, code = b"User-agent: *\nDisallow: /secret-admin/\nDisallow: /*.bak$\n", "text/plain", 200
        elif self.path == "/secret-admin/":
            body, ct, code = b"<html>admin panel</html>", "text/html", 200
        elif self.path == "/":
            body, ct, code = b"<html>home</html>", "text/html", 200
        else:
            body, ct, code = b"nf", "text/plain", 404
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def site():
    _Site.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _job(**kw):
    base = dict(state="running", done=0, skipped=0, queued=0, _busy=0, verify_tls=False, timeout=5,
                delay_ms=0, concurrency=2, pages=[], hits=[], errors=[], baselines={}, total=0,
                exclude="", max_pages=20, max_depth=0, fetch_resources=False, submit_get_forms=False,
                extensions=[""], words=["nothing"], recursion=0)
    base.update(kw)
    return base


def test_crawler_queues_robots_paths(api, site):
    job = _job(start_url=site + "/", max_depth=1)
    asyncio.run(target.crawl(job))
    assert "/robots.txt" in _Site.hits and "/secret-admin/" in _Site.hits
    assert "/*.bak" not in " ".join(_Site.hits)
    assert any(p["url"].endswith("/secret-admin/") and p["status"] == 200 for p in job["pages"])


def test_discovery_probes_robots_paths(api, site):
    job = _job(base_url=site + "/")
    asyncio.run(target.discover(job))
    hit = [h for h in job["hits"] if h["url"].endswith("/secret-admin/")]
    assert hit and hit[0]["via"] == "robots.txt"


# -- 5. structured Repeater -> verbatim ---------------------------------------------------
def test_structured_double_host_goes_verbatim(api, wire):
    r = api.post("/api/repeater/send", json={
        "method": "GET", "url": wire.origin + "/x",
        "headers": [["Host", "a.test"], ["Host", "b.test"], ["X-A", "1"]]})
    assert r.status_code == 200, r.text
    f = r.json()
    assert f["verbatim"] is True and f["status_code"] == 200
    got = wire.requests[-1]
    assert got.count(b"Host: ") == 2 and b"Host: a.test\r\nHost: b.test\r\n" in got


def test_structured_absolute_url_and_te_go_verbatim(api, wire):
    r = api.post("/api/repeater/send", json={
        "method": "POST", "url": wire.origin + "/x",
        "headers": [["Transfer-Encoding", "chunked"]], "body_text": "0\r\n\r\n"})
    assert r.status_code == 200, r.text
    assert r.json()["verbatim"] is True
    assert b"Transfer-Encoding: chunked" in wire.requests[-1]
    # a plain structured request keeps the normal path
    f = api.post("/api/repeater/send", json={"method": "GET", "url": wire.origin + "/y"}).json()
    assert not f.get("verbatim")


def test_structured_and_raw_share_decision():
    from blackwall import rawrequest
    text = webapp._structured_as_raw("GET", "http://h.test/p?q=1", [("Host", "a"), ("Host", "b")], None)
    assert rawrequest.raw_reasons(text) == ["more than one Host header"]
    # a binary body does not hide the headers: they decide the path, the body goes out as its own bytes
    assert webapp._structured_as_raw("GET", "http://h.test/", [], b"\xff\xfe").endswith("\n\n\ufffd\ufffd")


# -- 6. raw h2: host separate from :authority ------------------------------------------------
def test_h2_host_header_separate_from_authority(api, h2server):
    req = "GET / HTTP/1.1\n:authority: auth.test\nHost: host.test\n\n"
    for malformed in (False, True):
        r = api.post("/api/raw/send", json={"host": "localhost", "port": h2server.port, "tls": True,
                                            "http_version": "2", "h2_malformed": malformed, "request1": req})
        assert r.status_code == 200, r.text
        assert r.json()["error"] is None, r.json()["error"]
        got = h2server.requests[-1]
        assert (b":authority", b"auth.test") in got
        assert (b"host", b"host.test") in [(k.lower(), v) for k, v in got]


def test_h2_host_only_still_becomes_authority(api, h2server):
    r = api.post("/api/raw/send", json={"host": "localhost", "port": h2server.port, "tls": True,
                                        "http_version": "2", "request1": "GET / HTTP/1.1\nHost: only.test\n\n"})
    assert r.json()["error"] is None
    got = h2server.requests[-1]
    assert (b":authority", b"only.test") in got and not any(k == b"host" for k, _ in got)


# -- 7. OAST attribution ------------------------------------------------------------------
@pytest.fixture
def oast_urls():
    before = webapp.OAST_STATE["urls"]
    webapp.OAST_STATE["urls"] = [{"url": "x", "label": "Abc123xyz456", "nonce": "n1", "note": "note1", "hits": 0}]
    yield
    webapp.OAST_STATE["urls"] = before


@pytest.mark.parametrize("full_id", [
    "abc123xyz456",                 # exact (lower-cased by the server)
    "ABC123XYZ456",                 # 0x20 case randomisation
    "pre.abc123xyz456",             # sub-domain prefix
    "pre.fix.Abc123xyz456",         # nested prefix
    "prefixabc123xyz456",           # prefix glued without a dot
    "abc123xyz456.extra",           # trailing component
])
def test_oast_attribute_forms(oast_urls, full_id):
    assert webapp._oast_attribute(full_id) == ("n1", "note1", True)


def test_oast_attribute_falls_back_to_unique_id_and_misses(oast_urls):
    assert webapp._oast_attribute("zzz.other", "abc123xyz456")[2] is True
    assert webapp._oast_attribute("zzz.other", "") == ("", "", False)
    assert webapp._oast_attribute("", "") == ("", "", False)


def test_parse_access_log_real_portswigger_lines():
    # Lines as the real exploit server prints them (time zone, double-space padding).
    page = ('<pre class="container">88.234.226.199  2026-12-10 23:28:51 +0000 &quot;GET /deliver-to-victim HTTP/1.1&quot; 302 \n'
            '10.0.3.101      2026-12-10 23:28:51 +0000 &quot;GET /exploit/ HTTP/1.1&quot; 200 '
            '&quot;user-agent: Mozilla/5.0 (Victim) AppleWebKit/537.36&quot;\n</pre>')
    _text, rows = pocgen.parse_access_log(page)
    assert [r["ip"] for r in rows] == ["88.234.226.199", "10.0.3.101"]
    assert rows[0]["time"] == "2026-12-10 23:28:51 +0000"
    assert rows[1]["request"] == "GET /exploit/ HTTP/1.1" and rows[1]["status"] == "200"
    assert "Victim" in rows[1]["ua"]


def test_global_header_goes_into_escaped_raw_header_block():
    # Raw escape mode: CRLFs are typed as text. The researcher header used to be
    # appended after the request (into the body), breaking smuggling payloads.
    from blackwall import config, raw
    data = {"global_headers": [{"name": "X-Research", "value": "me", "enabled": True}]}
    text = "POST / HTTP/1.1\\r\\nHost: a\\r\\nContent-Length: 3\\r\\n\\r\\nabc"
    out = config.inject_into_raw_text(text, data, mode="escape")
    assert raw._decode_escapes(out) == b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nX-Research: me\r\n\r\nabc"
    # no recognizable header end: left as typed
    partial = "GET / HTTP/1.1\\r\\nHost: a\\r\\n"
    assert config.inject_into_raw_text(partial, data, mode="escape") == partial
    # crlf mode is unchanged
    assert "X-Research: me\n\nabc" in config.inject_into_raw_text("POST / HTTP/1.1\nHost: a\n\nabc", data)
