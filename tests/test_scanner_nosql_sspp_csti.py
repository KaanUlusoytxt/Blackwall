"""Active scanner: NoSQL injection (MongoDB), server-side prototype pollution and
AngularJS client-side template injection, each against a vulnerable and a safe endpoint."""
from __future__ import annotations

import html
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import pytest

from blackwall import active, browser, h1report, passive
from test_scanner_active import _issues, _scan

ITEMS = "".join(f"<li>Item {i}: a sturdy, well-reviewed thing</li>" for i in range(3))

FAKE_ANGULAR = """
document.addEventListener('DOMContentLoaded', function () {
  var root = document.querySelector('[ng-app]');
  if (!root) return;
  var w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT), n, todo = [];
  while ((n = w.nextNode())) todo.push(n);
  todo.forEach(function (t) {
    t.nodeValue = t.nodeValue.replace(/\\{\\{(\\d+)\\*(\\d+)\\}\\}/g, function (_, a, b) { return String(a * b); });
  });
});
"""


def _mongo_match(v, expected: str) -> bool:
    if isinstance(v, dict):
        ops = {"$ne": lambda a: a != expected, "$eq": lambda a: a == expected,
               "$regex": lambda a: re.search(a, expected) is not None}
        return bool(v) and all(op in ops and ops[op](a) for op, a in v.items())      # as MongoDB: all must hold
    return v == expected


class _Lab(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="text/html", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        sp = urlsplit(self.path)
        v = dict(parse_qsl(sp.query, keep_blank_values=True)).get("q", "")
        p = sp.path
        if p == "/nosql/err":
            if "'" in v:
                return self._send(500, "<pre>MongoError: SyntaxError: unterminated string literal</pre>")
            return self._send(200, f"<p>Results for {html.escape(v)}</p>{ITEMS}")
        if p == "/nosql/bool":
            m = re.fullmatch(r"1' && '(\w+)'=='(\w+)", v)
            ok = v == "1" or bool(m and m.group(1) == m.group(2))
            return self._send(200, f"<h1>Results for: {html.escape(v)}</h1>{ITEMS if ok else '<p>none</p>'}")
        if p == "/nosql/safe":
            return self._send(200, f"<h1>Results for: {html.escape(v)}</h1>{ITEMS}")
        if p == "/nosql/time":
            m = re.search(r"sleep\((\d+)\)", v)
            if m:
                time.sleep(int(m.group(1)) / 1000)
            return self._send(200, "<p>ok</p>")
        if p == "/static/angular.min.js":
            return self._send(200, FAKE_ANGULAR, "application/javascript")
        script = '<script src="/static/angular.min.js"></script>'
        if p.startswith("/csti/vuln"):
            return self._send(200, f'<html ng-app><head>{script}</head><body><h1>Results for: {html.escape(v)}</h1></body></html>')
        if p == "/csti/escaped":     # braces neutralised server side
            e = html.escape(v).replace("{", "&#123;").replace("}", "&#125;")
            return self._send(200, f'<html ng-app><head>{script}</head><body><h1>Results for: {e}</h1></body></html>')
        if p == "/csti/noangular":
            return self._send(200, f"<html><body><h1>Results for: {html.escape(v)}</h1></body></html>")
        if p == "/csti/outside":     # reflected before the ng-app region starts
            return self._send(200, f'<html><head>{script}</head><body><p>{html.escape(v)}</p><div ng-app>static</div></body></html>')
        return self._send(200, "<p>home</p>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        p = urlsplit(self.path).path
        st = self.server.state
        if p in ("/nosql/login", "/nosql/login-safe"):
            try:
                d = json.loads(raw)
            except ValueError:
                return self._send(400, "{}", "application/json")
            if p == "/nosql/login-safe":
                d = {k: v for k, v in d.items() if isinstance(v, str)}
            if _mongo_match(d.get("user"), "admin") and _mongo_match(d.get("pass"), "s3cret"):
                return self._send(302, "", headers=[("Location", "/account"), ("Set-Cookie", "session=abc123")])
            return self._send(401, '{"error": "invalid credentials"}', "application/json")
        if p in ("/nosql/login-form", "/nosql/login-form-safe"):
            d: dict = {}
            for k, v in parse_qsl(raw.decode(), keep_blank_values=True):
                m = re.fullmatch(r"(\w+)\[(\$\w+)\]", k)
                if m and p == "/nosql/login-form":
                    d[m.group(1)] = {m.group(2): v}
                elif not m:
                    d[k] = v
            if _mongo_match(d.get("user"), "admin") and _mongo_match(d.get("pass"), "s3cret"):
                return self._send(302, "", headers=[("Location", "/account"), ("Set-Cookie", "session=abc123")])
            return self._send(200, "<p>Login failed</p>")
        if p.startswith("/sspp/"):
            try:
                d = json.loads(raw)
            except ValueError:
                s = st.get("status")
                return self._send(s if isinstance(s, int) and 400 <= s < 600 else 400, '{"error": "bad json"}', "application/json")
            if p.startswith("/sspp/vuln"):
                for src in (d.get("__proto__"), (d.get("constructor") or {}).get("prototype") if isinstance(d.get("constructor"), dict) else None):
                    if isinstance(src, dict):
                        st.update(src)
            data = {"ok": True, "user": {"name": "x", "tags": [1, 2]}}
            spaces = st.get("json spaces")
            indent = spaces if isinstance(spaces, int) and spaces else None
            if p == "/sspp/reflect" and "__proto__" in d:      # pretty only for the probe itself
                indent = 10
            return self._send(200, json.dumps(data, indent=indent), "application/json")
        return self._send(404, "nope")


@pytest.fixture
def lab():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Lab)
    srv.state = {}
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def _req(api, lab, method, path, ctype="", body=""):
    port = lab.server_address[1]
    head = f"{method} {path} HTTP/1.1\nHost: 127.0.0.1:{port}\n"
    if body:
        head += f"Content-Type: {ctype}\nContent-Length: {len(body)}\n"
    r = api.post("/api/repeater/send", json={"raw": head + "\n" + body, "target": f"http://127.0.0.1:{port}"})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _got(api, itype, path):
    return [i for i in _issues(api, itype) if i["path"] == path]


# -- catalog / report --------------------------------------------------------------------------
def test_new_types_registered():
    for t, cwe in (("nosqli", 943), ("sspp", 1321), ("csti", 1336)):
        assert t in passive.CATALOG and t in active.CHECKS
        assert h1report.CWE[t][0] == cwe
    assert "server state" in passive.CATALOG["sspp"]["desc"][1]


# -- NoSQL injection ---------------------------------------------------------------------------
def test_nosqli_error_signature(api, lab, scan_scope):
    fid = _req(api, lab, "GET", "/nosql/err?q=a")
    _scan(api, fid, ["nosqli"])
    got = _got(api, "nosqli", "/nosql/err")
    assert got and "error-based" in got[0]["evidence"] and got[0]["confidence"] == "firm"


def test_nosqli_boolean_js(api, lab, scan_scope):
    fid = _req(api, lab, "GET", "/nosql/bool?q=1")
    _scan(api, fid, ["nosqli"])
    got = _got(api, "nosqli", "/nosql/bool")
    assert got and "boolean JS" in got[0]["evidence"]


def test_nosqli_safe_endpoint_is_clean(api, lab, scan_scope):
    fid = _req(api, lab, "GET", "/nosql/safe?q=1")
    job = _scan(api, fid, ["nosqli"])
    assert not _got(api, "nosqli", "/nosql/safe"), job["log"]


def test_nosqli_operator_json_login_bypass(api, lab, scan_scope):
    fid = _req(api, lab, "POST", "/nosql/login", "application/json", '{"user": "admin", "pass": "wrong"}')
    job = _scan(api, fid, ["nosqli"], kinds=("body",))
    got = _got(api, "nosqli", "/nosql/login")
    assert got, job["log"]
    assert got[0]["confidence"] == "firm" and "json:pass" in got[0]["detail"] and "$ne" in got[0]["evidence"]
    # the username alone does not log in, so no finding on that point
    assert not [g for g in got if "json:user" in g["detail"]]


def test_nosqli_operator_urlencoded_login_bypass(api, lab, scan_scope):
    fid = _req(api, lab, "POST", "/nosql/login-form", "application/x-www-form-urlencoded", "user=admin&pass=wrong")
    job = _scan(api, fid, ["nosqli"], kinds=("body",))
    got = _got(api, "nosqli", "/nosql/login-form")
    assert got and "pass[$ne]=" in got[0]["evidence"], job["log"]


@pytest.mark.parametrize("path,ctype,body", [
    ("/nosql/login-safe", "application/json", '{"user": "admin", "pass": "wrong"}'),
    ("/nosql/login-form-safe", "application/x-www-form-urlencoded", "user=admin&pass=wrong"),
])
def test_nosqli_operator_safe_login_is_clean(api, lab, scan_scope, path, ctype, body):
    fid = _req(api, lab, "POST", path, ctype, body)
    job = _scan(api, fid, ["nosqli"], kinds=("body",))
    assert not _got(api, "nosqli", path), job["log"]


def test_operator_request_shapes():
    b = active.Base("POST", "http://x.test/l?a=1", [("Content-Type", "application/x-www-form-urlencoded")], b"u=a&p=b")
    ip = active.InsertionPoint("body", "p", "b", 1)
    assert active._op_request(b, ip, "$ne", "z")[2] == b"u=a&p[$ne]=z"
    q = active.InsertionPoint("query", "a", "1", 0)
    assert active._op_request(b, q, "$regex", ".*")[0].endswith("?a[$regex]=.%2A")
    j = active.Base("POST", "http://x.test/l", [("Content-Type", "application/json")], b'{"u": "a", "p": "b"}')
    assert json.loads(active._op_request(j, active.InsertionPoint("json", "p", "b"), "$ne", "z")[2]) == {"u": "a", "p": {"$ne": "z"}}


def test_nosqli_time_based(api, lab, scan_scope):
    fid = _req(api, lab, "GET", "/nosql/time?q=a")
    job = _scan(api, fid, ["nosqli"], time_checks=True, sleep_s=2, wait=90)
    got = _got(api, "nosqli", "/nosql/time")
    ev = got[0]["evidence"] if got else ""
    assert "2s → +2" in ev and "0s control" in ev, (got, job["log"])


# -- server-side prototype pollution -----------------------------------------------------------
def test_sspp_detected_and_reverted(api, lab, scan_scope):
    fid = _req(api, lab, "POST", "/sspp/vuln", "application/json", '{"name": "a", "age": 3}')
    job = _scan(api, fid, ["sspp"], kinds=("body",))
    got = _got(api, "sspp", "/sspp/vuln")
    assert len(got) == 1 and got[0]["confidence"] == "firm", (got, job["log"])
    assert "WARNING" in got[0]["evidence"] and "json spaces" in got[0]["evidence"] and "went back to normal" in got[0]["evidence"]
    assert lab.state["json spaces"] == ""          # reset sent


def test_sspp_status_technique(api, lab, scan_scope, monkeypatch):
    # the indentation probe is blind here (compact JSON only): only `status` shows it
    monkeypatch.setattr(_Lab, "_send", _no_spaces(_Lab._send))
    fid = _req(api, lab, "POST", "/sspp/vuln-status", "application/json", '{"name": "a"}')
    job = _scan(api, fid, ["sspp"], kinds=("body",))
    got = _got(api, "sspp", "/sspp/vuln-status")
    assert got and "555" in got[0]["evidence"] and "broken JSON" in got[0]["evidence"], (got, job["log"])
    assert lab.state["status"] == ""


def _no_spaces(orig):
    def send(self, status, body, ctype="text/html", headers=()):
        if ctype == "application/json" and status == 200:
            body = json.dumps(json.loads(body))
        return orig(self, status, body, ctype, headers)
    return send


@pytest.mark.parametrize("path", ["/sspp/safe", "/sspp/reflect"])
def test_sspp_safe_endpoints_are_clean(api, lab, scan_scope, path):
    fid = _req(api, lab, "POST", path, "application/json", '{"name": "a"}')
    job = _scan(api, fid, ["sspp"], kinds=("body",))
    assert not _got(api, "sspp", path), job["log"]


def test_sspp_only_for_json_bodies(api, lab, scan_scope):
    seen = []
    orig = _Lab.do_POST

    def spy(self):
        seen.append(self.headers.get("Content-Type"))
        orig(self)
    _Lab.do_POST = spy
    try:
        fid = _req(api, lab, "POST", "/sspp/vuln", "application/x-www-form-urlencoded", "name=a")
        n = len(seen)
        _scan(api, fid, ["sspp"], kinds=("body",))
    finally:
        _Lab.do_POST = orig
    assert "json spaces" not in lab.state and "status" not in lab.state
    assert not [c for c in seen[n:] if c and "json" in c]


# -- AngularJS CSTI ----------------------------------------------------------------------------
@pytest.fixture
def no_browser(monkeypatch):
    monkeypatch.setenv("PROXY_PORT", "1")        # nothing listens: the browser check is skipped


def test_csti_tentative_without_browser(api, lab, scan_scope, no_browser):
    fid = _req(api, lab, "GET", "/csti/vuln?q=a")
    job = _scan(api, fid, ["csti"])
    got = _got(api, "csti", "/csti/vuln")
    assert got and got[0]["confidence"] == "tentative" and "ng-app region" in got[0]["evidence"], (got, job["log"])


@pytest.mark.parametrize("path", ["/csti/escaped", "/csti/noangular", "/csti/outside"])
def test_csti_clean_pages(api, lab, scan_scope, no_browser, path):
    fid = _req(api, lab, "GET", f"{path}?q=a")
    job = _scan(api, fid, ["csti"])
    assert not _got(api, "csti", path), job["log"]


@pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")
def test_csti_confirmed_in_browser(api, lab, scan_scope, proxy, monkeypatch):
    monkeypatch.setenv("PROXY_PORT", str(proxy))
    fid = _req(api, lab, "GET", "/csti/vuln-browser?q=a")
    job = _scan(api, fid, ["csti"], wait=120)
    got = _got(api, "csti", "/csti/vuln-browser")
    assert got and got[0]["confidence"] == "firm" and "Chromium rendered it" in got[0]["evidence"], (got, job["log"])
