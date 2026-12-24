"""Passive checks, plugin isolation, DOM scan storage, DOM monitor placement and coverage by host name:
regressions of the bug hunt of 2026-12-22."""
from __future__ import annotations

import http.server
import json
import threading
import time
import uuid
from urllib.parse import quote

import pytest

from blackwall import browser, config, coverage, db, dommon, domscan, passive, plugins, project

needs_browser = pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")


# -- check_flow --------------------------------------------------------------------------
def _flow(body="", *, query="", headers=(), req_headers=(), req_body=None, path="/p", host="t.test"):
    return {"id": 1, "url": f"https://{host}{path}{query}", "scheme": "https", "host": host, "path": path + query,
            "method": "GET", "source": "proxy", "req_headers": list(req_headers), "req_body": req_body,
            "status_code": 200, "resp_headers": [("Content-Type", "text/html"), *headers], "resp_text": body}


def _found(f, *types):
    return [i for i in passive.check_flow(f) if i["type"] in types]


def test_stack_trace_pattern_is_linear():
    t = time.process_time()
    assert not passive.STACK.search("System." * 71_000)
    assert not passive.STACK.search("System.A " * 55_000)
    assert not passive.STACK.search("\\nSystem." * 55_000)
    assert not passive.STACK.search("\\tSystem.a" * 55_000)
    assert time.process_time() - t < 1.0
    for text in ("System.NullReferenceException: x", "[System.Data.SqlClient.SqlException]", "x: System.IO.IOException"):
        assert passive.STACK.search(text), text
    for br in ("\n", "\r\n", "\t"):                   # an escaped line break of a JSON string
        body = json.dumps({"error": f"An error occurred.{br}System.InvalidOperationException: Sequence"})
        assert _found(_flow(body), "stack-trace"), body
    assert not passive.STACK.search("MySystem.FooException")


def test_frame_ancestors_in_a_second_csp_header():
    csp = "Content-Security-Policy"
    assert not _found(_flow("<html>", headers=[(csp, "default-src 'self'"), (csp, "Frame-Ancestors 'none'")]), "clickjacking")
    assert _found(_flow("<html>", headers=[(csp, "default-src 'self'"), (csp, "img-src *")]), "clickjacking")


def test_parameters_are_decoded_once():
    refl = ("reflected-input", "reflected-xss")
    assert [i["type"] for i in _found(_flow("<p>c++guide</p>", query="?q=c%2B%2Bguide"), *refl)] == ["reflected-input"]
    f = _flow("<p>a+b@x.co</p>", req_headers=[("Content-Type", "application/json")], req_body=b'{"m": "a+b@x.co"}')
    assert [i["type"] for i in _found(f, *refl)] == ["reflected-input"]
    # the page echoes the once-decoded value safely; <script> is its own tag
    f = _flow("<script>1</script><p>%3Cscript%3E</p>", query="?q=%253Cscript%253E")
    assert [i["type"] for i in _found(f, *refl)] == ["reflected-input"]
    assert _found(_flow("<b>x<i>", query="?q=" + quote("<b>x")), "reflected-xss")
    f = _flow(query="?next=https%3A%2F%2Fevil.example%2Fa", headers=[("Location", "https://evil.example/a")])
    assert _found(f, "open-redirect")


def test_every_secret_of_a_response_is_reported():
    google, stripe = "AIza" + "a" * 35, "sk_" + "live_" + "b1" * 12
    keys = {i["key"] for i in _found(_flow(f"k={google} again {google} s={stripe}"), "secret-in-response")}
    assert keys == {f"secret-in-response|t.test|/p|{google[:20]}", f"secret-in-response|t.test|/p|{stripe[:20]}"}
    many = " ".join("AIza" + f"{n:035d}"[::-1] for n in range(50))
    assert len(_found(_flow(many), "secret-in-response")) == passive.MAX_SECRETS


def test_two_slack_tokens_of_one_workspace_are_two_secrets():
    one, two = ("xoxb-" + f"700011112222-71{n * 11}-" + c * 24 for n, c in (("0", "a"), ("5", "b")))
    assert one[:20] == two[:20]
    a, b = _found(_flow(f"{one} {two} {one} {two}"), "secret-in-response")
    assert a["key"] == f"secret-in-response|t.test|/p|{one[:20]}" and one[:40] in a["evidence"]
    assert b["key"].startswith(a["key"] + "|") and two not in b["key"] and two[:40] in b["evidence"]


def test_an_unsigned_jwt_after_a_signed_one_is_seen():
    import base64
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    signed, unsigned = (f"{enc({'alg': a})}.{enc({'sub': 'user'})}.{s}" for a, s in (("RS256", "sig"), ("none", "")))
    f = _flow(req_headers=[("Authorization", f"Bearer {signed}"), ("Cookie", f"t={unsigned}")])
    assert [i["type"] for i in _found(f, "jwt", "jwt-none")] == ["jwt-none", "jwt"]


def test_one_issue_per_email_address():
    keys = [i["key"] for t in ("a@t.test", "a@t.test b@t.test", "b@t.test", "b@t.test c@t.test")
            for i in _found(_flow(t), "email-disclosure")]
    assert set(keys) == {f"email-disclosure|t.test|{a}@t.test" for a in "abc"}


# -- stored flows ------------------------------------------------------------------------
@pytest.fixture
def conn():
    """The live tables, emptied before and after."""
    project.new_project()
    c = db.connect()
    yield c
    c.close()
    project.new_project()


def _add(c, host="t.test", path="/", body=b"<html>x", headers=(), ctype="text/html", source="proxy"):
    return db.insert_flow(c, source=source, method="GET", scheme="https", host=host, port=443, path=path,
                          url=f"https://{host}{path}", http_version="HTTP/1.1", req_headers=[("Host", host)],
                          req_body=None, status_code=200, reason="OK",
                          resp_headers=[("Content-Type", ctype), *headers], resp_body=body)


def _upto(c):
    r = c.execute("SELECT value FROM scan_meta WHERE key='passive_upto'").fetchone()
    return r and int(r["value"])


def test_cors_null_with_credentials_is_not_hidden_by_one_without(conn):
    acao = ("Access-Control-Allow-Origin", "null")
    _add(conn, path="/api", headers=[acao])
    _add(conn, path="/api", headers=[acao, ("Access-Control-Allow-Credentials", "true")])
    passive.scan_new(conn)
    rows = conn.execute("SELECT severity, evidence FROM issues WHERE type='cors-null' ORDER BY id").fetchall()
    assert [r["severity"] for r in rows] == ["info", "medium"] and "credentials: true" in rows[1]["evidence"]


@pytest.mark.parametrize("pad", range(4))
def test_cut_inside_a_character_keeps_utf8(conn, pad):
    body = b"x" * pad + "ısıtma ".encode() + "ığ".encode() * 260_000
    assert len(body) > 1_000_000
    row = conn.execute("SELECT * FROM flows WHERE id=?", (_add(conn, body=body),)).fetchone()
    text = passive.flow_for_check(row)["resp_text"]
    assert text[pad:].startswith("ısıtma ığ") and set(text[pad + 7:]) == {"ı", "ğ"}
    # a plugin reads the bytes itself
    raw = passive.flow_for_check(row)["resp_bytes"]
    assert plugins.Response(200, "", [], raw).text == text and len(raw) >= 999_997


def test_cut_of_a_body_that_is_no_utf8_keeps_every_byte(conn):
    body = b"\xe9" + b"a" * 999_998 + b"\xc4" * 5
    row = conn.execute("SELECT * FROM flows WHERE id=?", (_add(conn, body=body),)).fetchone()
    assert passive.flow_for_check(row)["resp_bytes"] == body[:1_000_000]


def test_short_or_broken_utf8_still_falls_back_to_latin1(conn):
    row = conn.execute("SELECT * FROM flows WHERE id=?", (_add(conn, body=b"caf\xe9\xc3"),)).fetchone()
    assert passive.flow_for_check(row)["resp_text"] == "caf\xe9\xc3"


# -- a project change (or a rescan) while a batch runs ---------------------------------------
def _during_batch(monkeypatch, action, at=3):
    real, n = passive.check_flow, {"n": 0}

    def check(f):
        n["n"] += 1
        if n["n"] == at:
            action()
        return real(f)
    monkeypatch.setattr(passive, "check_flow", check)


def _scan_all(c):
    for _ in range(5):
        passive.scan_new(c)


def test_new_project_during_a_batch(conn, monkeypatch):
    for n in range(6):
        _add(conn, "old.test", f"/{n}")
    _during_batch(monkeypatch, project.new_project)
    passive.scan_new(conn)
    assert conn.execute("SELECT COUNT(*) FROM issues").fetchone()[0] == 0 and not _upto(conn)
    for n in range(4):
        _add(conn, "new.test", f"/{n}")
    _scan_all(conn)
    assert {r["host"] for r in conn.execute("SELECT host FROM issues")} == {"new.test"} and _upto(conn) == 4


def test_open_project_during_a_batch(conn, monkeypatch, tmp_path):
    monkeypatch.setattr(project, "PROJECT_DIR", tmp_path)
    for n in range(6):
        _add(conn, "b.test", f"/{n}")
    project.save("b")
    project.new_project()
    for n in range(6):
        _add(conn, "c.test", f"/{n}")
    _during_batch(monkeypatch, lambda: project.open_project("b"))
    passive.scan_new(conn)
    _scan_all(conn)
    assert {r["host"] for r in conn.execute("SELECT host FROM issues")} == {"b.test"} and _upto(conn) == 6


def test_rescan_during_a_batch_is_not_lost(conn, monkeypatch):
    _add(conn, path="/first")
    passive.scan_new(conn)
    for n in range(3):
        _add(conn, path=f"/{n}")

    def rescan():
        c = db.connect()
        c.execute("DELETE FROM issues")
        passive.reset(c)
        c.close()
    _during_batch(monkeypatch, rescan, at=1)
    passive.scan_new(conn)
    assert passive.scan_new(conn) == 4                    # from the first flow again


# -- plugins -----------------------------------------------------------------------------
@pytest.fixture
def plugin(tmp_path, monkeypatch):
    """plugin(source) enables a plugin file with that source; returns the log lines the plugins wrote."""
    log: list[tuple] = []
    before = dict(config.load())
    monkeypatch.setattr(plugins, "PLUGIN_DIR", tmp_path)
    monkeypatch.setattr(config, "dir_pin_ok", lambda *a: True)
    monkeypatch.setattr(plugins, "_sink", lambda pid, level, msg: log.append((level, msg)))
    clean = {"loaded": {}, "sig": None, "checked": 0.0, "errors": {}}
    monkeypatch.setattr(plugins, "_state", dict(clean))

    def add(**files):
        for name, src in files.items():
            (tmp_path / f"{name}.py").write_text("from blackwall.plugin_api import Plugin, Issue\n" + src)
        config.save(dict(config.load(), plugins={"enabled": sorted(files)}))
        plugins._state.update(clean)
        return log
    yield add
    config.save(before)


def test_plugin_issue_with_odd_fields_does_not_stop_the_scanner(conn, plugin):
    log = plugin(odd="class Odd(Plugin):\n def passive_check(self, req, resp):\n"
                     "  return [Issue('none', evidence=None, detail=None, description=None, confidence=None),\n"
                     "          Issue(None), Issue('sur', evidence='\\ud800', key=5), Issue('fine', evidence='e')]\n")
    _add(conn, path="/1")
    last = _add(conn, path="/2")
    assert passive.scan_new(conn) == 2 and _upto(conn) == last
    assert conn.execute("SELECT count FROM issues WHERE type='csp-missing'").fetchone()[0] == 2     # once per flow
    got = {r["type"]: r for r in conn.execute("SELECT * FROM issues WHERE type LIKE 'plugin:%'")}
    assert set(got) == {"plugin:odd:none", "plugin:odd:sur", "plugin:odd:fine"}
    assert (got["plugin:odd:none"]["evidence"], got["plugin:odd:none"]["confidence"]) == ("", "firm")
    assert [m for level, m in log if level == "error" and "passive_check" in m]       # the unusable one is said
    project.report_html(conn, "en")                       # None texts do not break the report


def test_failed_batch_leaves_no_counts(conn, monkeypatch):
    import sqlite3
    _add(conn)
    real = passive.record
    monkeypatch.setattr(passive, "record", lambda c, i, f: (real(c, i, f), (_ for _ in ()).throw(
        sqlite3.OperationalError("disk full"))))
    with pytest.raises(sqlite3.OperationalError):
        passive.scan_new(conn)
    assert not conn.in_transaction and conn.execute("SELECT COUNT(*) FROM issues").fetchone()[0] == 0


def test_passive_plugin_gets_the_real_bytes(conn, plugin):
    plugin(png="class Png(Plugin):\n def passive_check(self, req, resp):\n"
               "  return [Issue('body', evidence=resp.body.hex())]\n")
    body = b"\x89PNG\r\n\x1a\n\xff\xd8"
    _add(conn, body=body, ctype="image/png")
    passive.scan_new(conn)
    assert conn.execute("SELECT evidence FROM issues WHERE type='plugin:png:body'").fetchone()[0] == body.hex()


NO_SUPER = ("class NoSuper(Plugin):\n def __init__(self): self.n = 0\n"
            " def on_request(self, req, ctx): ctx.log('hi'); req.set_header('X-N', '1')\n"
            " def passive_check(self, req, resp): return [Issue('seen')]\n")


def test_plugin_without_super_init(conn, plugin):
    log = plugin(nosuper=NO_SUPER)
    out = plugins.run_request("repeater", "GET", "https://t.test/", [("Host", "t.test")], None)
    assert out[2] == [("Host", "t.test"), ("X-N", "1")] and out[4] is True
    assert ("log", "nosuper: hi") in log
    _add(conn)
    assert passive.scan_new(conn) == 1
    assert conn.execute("SELECT 1 FROM issues WHERE type='plugin:nosuper:seen'").fetchone()


def test_changes_of_a_plugin_that_raises_are_undone(plugin):
    log = plugin(
        a_ok="class A(Plugin):\n def on_request(self, req, ctx): req.add_header('X-A', '1')\n"
             " def on_response(self, req, resp, ctx): resp.add_header('X-A', '1')\n",
        b_bad="class B(Plugin):\n def on_request(self, req, ctx):\n"
              "  req.headers[0][1] = 'evil'; req.remove_header('Authorization'); req.body = b'half'; req.url += 'x'\n"
              "  raise ValueError('boom')\n"
              " def on_response(self, req, resp, ctx):\n"
              "  resp.headers[0][1] = 'evil'; resp.status = 500; resp.body = b'half'; raise ValueError('boom')\n",
        c_ok="class C(Plugin):\n def on_request(self, req, ctx): req.headers[0][1] += ':1'\n")
    out = plugins.run_request("repeater", "POST", "https://t.test/", [("Host", "t.test"), ("Authorization", "k")], b"orig")
    assert out == ("POST", "https://t.test/", [("Host", "t.test:1"), ("Authorization", "k"), ("X-A", "1")], b"orig", True)
    resp = plugins.Response(200, "OK", [["Server", "s"]], b"orig")
    assert plugins.run_response("proxy", plugins.Request("GET", "https://t.test/"), resp) is True
    assert (resp.status, resp.headers, resp.body) == (200, [["Server", "s"], ["X-A", "1"]], b"orig")
    assert sum("boom" in m for _, m in log) == 2


def test_a_plugin_may_assign_an_iterator_to_headers(plugin):
    plugin(a_it="class A(Plugin):\n"
                " def on_request(self, req, ctx): req.headers = filter(lambda h: h[0] != 'X-Debug', req.headers)\n"
                " def on_response(self, req, resp, ctx): resp.headers = (h for h in resp.headers if h[0] != 'Server')\n",
           b_next="class B(Plugin):\n def on_request(self, req, ctx): req.headers[0][1] += ':1'\n")
    out = plugins.run_request("repeater", "GET", "https://t.test/", [("Host", "t.test"), ("X-Debug", "1"), ("Cookie", "k")], None)
    assert out[2] == [("Host", "t.test:1"), ("Cookie", "k")] and out[4] is True
    resp = plugins.Response(200, "OK", [["Server", "s"], ["Set-Cookie", "a=b"]], b"")
    assert plugins.run_response("proxy", plugins.Request("GET", "https://t.test/"), resp) is True
    assert resp.headers == [["Set-Cookie", "a=b"]]


def test_only_a_raising_plugin_means_unchanged(plugin):
    plugin(bad="class B(Plugin):\n def on_request(self, req, ctx):\n  req.body = b'half'; raise ValueError('boom')\n")
    assert plugins.run_request("repeater", "GET", "https://t.test/", [("Host", "t.test")], None) == \
        ("GET", "https://t.test/", [("Host", "t.test")], None, False)


# -- DOM monitor -------------------------------------------------------------------------
@pytest.mark.parametrize("start", ["<!doctype html>", "\ufeff<!DOCTYPE html>", " \n<!-- a --><!-- b -->\n<!doctype html>",
                                   '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/x.dtd">'])
def test_monitor_goes_after_the_doctype(start):
    s = dommon.normalize_settings({"enabled": True})
    tag = "<script>" + dommon.script(s) + "</script>"
    assert dommon.inject(start + "<title>x</title><p>hi", s) == start + tag + "<title>x</title><p>hi"
    assert dommon.inject("<p>a</p>" + start, s) == tag + "<p>a</p>" + start      # too late to be the page's doctype


def test_doctype_search_is_linear():
    t = time.process_time()
    for text in (" " * 5000, "<!---->" * 700, "<!--" * 1200, "<!-- " + "--" * 2400):
        assert not dommon._DOCTYPE.match(text)
    assert time.process_time() - t < 0.5


# -- DOM scan ----------------------------------------------------------------------------
PAGES = {
    "/vuln": "<div id=o></div><script>o.innerHTML = decodeURIComponent(location.hash.slice(1))</script>",
    "/evil": "<script>__bwReport('[]'); __bwReport('5')</script>",
    "/evil2": "<script>__bwReport(JSON.stringify({t: 'sink', sink: {}, value: 5, url: location.href}));"
              "__bwReport(JSON.stringify({t: 'fire', id: []})); __bwReport(JSON.stringify({t: 'listener', src: 7}))</script>",
    # a sink name no database can store
    "/evil3": "<script>const v = decodeURIComponent(location.hash.slice(1)); if (v) __bwReport('{\"t\":\"sink\","
              "\"sink\":\"\\\\ud800\",\"url\":\"http://x\",\"value\":' + JSON.stringify(v) + '}')</script>",
}


class _Pages(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b"<!doctype html><title>t</title>" + PAGES.get(self.path.split("?")[0], "").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _job(urls):
    return {"state": "running", "urls": urls, "checks": ["url"], "log": [], "found": [], "done": 0, "timeout": 10}


@needs_browser
def test_a_hostile_page_does_not_discard_the_dom_scan(conn):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Pages)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        job = _job([base + p for p in ("/evil3", "/evil", "/evil2", "/vuln")])
        domscan.run(job, None)
    finally:
        srv.shutdown()
        srv.server_close()
    assert (job["state"], job["done"], job["log"]) == ("done", 4, [])
    assert [r["path"] for r in conn.execute("SELECT path FROM issues WHERE type='dom-xss'")] == ["/vuln"]
    json.dumps(job["found"], ensure_ascii=False).encode("utf-8")        # the job answer can be sent


def test_an_error_on_one_page_keeps_the_scan_and_its_findings(conn, monkeypatch):
    class Tab:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def new_page(self): return "s"
        def call(self, *a, **k): return {}
        def alive(self): return True

    def scan(self, url):
        self.report("dom-xss", url, "location.hash", "innerHTML", "ran", "certain", "p")
        if url.endswith("/bad"):
            raise TypeError("odd page")
    monkeypatch.setattr(domscan.cdp, "Browser", Tab)
    monkeypatch.setattr(domscan.DomScanner, "scan", scan)
    job = _job(["http://a.test/bad", "http://a.test/ok"])
    domscan.run(job, None)
    assert job["state"] == "done" and job["done"] == 2 and "odd page" in job["log"][0]
    assert {r["path"] for r in conn.execute("SELECT path FROM issues")} == {"/bad", "/ok"}


# -- coverage ----------------------------------------------------------------------------
def test_coverage_host_is_case_insensitive(conn):
    host = f"app-{uuid.uuid4().hex[:6]}.test"
    _add(conn, host, "/a")
    _add(conn, host.upper(), "/a", source="repeater")     # an absolute-form request keeps the client's spelling
    _add(conn, "other.test", "/a")
    for asked in (host, host.upper(), host.title() + ":443", host + "."):
        for allow in (None, lambda h: True):
            out = coverage.build(conn, host=asked, host_filter=allow)
            assert [(r["host"], r["seen"], r["tested"]) for r in out["endpoints"]] == [(host, 1, {"manual": 1})], asked
    assert coverage.build(conn, host=host.upper(), host_filter=lambda h: False)["endpoints"] == []
