"""Active scanner: fail-closed scope, chosen headers, reflection-aware boolean SQLi,
context-checked XSS and the serial, noise-gated, proportional time-based checks."""
from __future__ import annotations

import html
import itertools
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from blackwall import active, config

PRODUCTS = "".join(f"<li>Product {i}: a sturdy, well-reviewed thing</li>" for i in range(3))
_noisy = itertools.count()


def _bool_sql(v: str) -> bool:
    """A string-context SQL WHERE clause on id='<v>' with no error output."""
    if v == "1":
        return True
    m = re.fullmatch(r"1' AND '(\w+)'='(\w+)", v)
    return bool(m and m.group(1) == m.group(2))


class _Lab(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        sp = urlsplit(self.path)
        q = parse_qs(sp.query, keep_blank_values=True)
        v = q.get("q", [""])[0]
        self.server.hits += 1
        p = sp.path
        if p == "/xss/text":
            body = f"<p>Search: {v}</p>"
        elif p == "/xss/comment":
            body = f"<p>hi</p><!-- debug: {v} --><p>bye</p>"
        elif p == "/xss/textarea-encoded":
            body = f"<textarea>{html.escape(v)}</textarea>"
        elif p == "/xss/js":
            body = f"<script>var s = '{v}';</script>"
        elif p == "/xss/js-escaped":
            esc = v.replace("\\", "\\\\").replace("'", "\\'").replace("<", "\\x3c").replace(">", "\\x3e")
            body = f"<script>var s = '{esc}';</script>"
        elif p == "/xss/href":
            body = f'<a href="{html.escape(v)}">back</a>'
        elif p == "/xss/header":
            body = f"<p>Your IP: {self.headers.get('X-Forwarded-For', '')}</p>"
        elif p == "/sqli":
            rows = PRODUCTS if _bool_sql(v) else "<p>No results</p>"
            body = f"<h1>Results for: {html.escape(v)}</h1><ul>{rows}</ul>"
        elif p == "/time":            # OS command injection, blind: `sleep N` really sleeps
            m = re.search(r"sleep (\d+)", v)
            if m:
                time.sleep(int(m.group(1)))
            body = "<p>ok</p>"
        elif p == "/tarpit":          # fixed delay on anything that looks like sleep N>0
            if re.search(r"sleep [1-9]", v):
                time.sleep(2.5)
            body = "<p>ok</p>"
        elif p == "/file-encoded":    # the file's content, HTML-encoded down to the colon
            body = "root&#x3a;x&#x3a;0&#x3a;0&#x3a;root&#x3a;&#x2f;root" if v.endswith("../etc/passwd") else "no such file"
        elif p == "/file-echo":       # shows the name it was given, reads nothing
            body = f"cannot open {html.escape(v)}"
        elif p == "/exec":            # Runtime.exec(value): split on spaces, no shell
            a = v.split(" ")
            ok = len(a) == 4 and a[0] == "expr" and a[2] == "*"
            body = str(int(a[1]) * int(a[3])) if ok else f"Cannot run program {html.escape(a[0])}"
        elif p == "/sqli-hsqldb":     # a stored procedure call built from the value
            odd = v.count("'") % 2
            body = "java.sql.SQLSyntaxErrorException: malformed string: '" if odd else "<p>ok</p>"
        elif p == "/bound":           # a bound parameter: a cast error, no injection
            body = "<p>ok</p>" if v.isdigit() else "java.sql.SQLDataException: data exception: invalid character value for cast"
        elif p == "/noisy":           # jitter: every other response is slow
            if next(_noisy) % 2:
                time.sleep(0.8)
            m = re.search(r"sleep (\d+)", v)
            if m:
                time.sleep(int(m.group(1)))
            body = "<p>ok</p>"
        else:
            body = "<p>home</p>"
        data = f"<html><body>{body}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def lab():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Lab)
    srv.hits = 0
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def _flow(api, lab, path, extra_headers=""):
    port = lab.server_address[1]
    raw = f"GET {path} HTTP/1.1\nHost: 127.0.0.1:{port}\n{extra_headers}\n"
    r = api.post("/api/repeater/send", json={"raw": raw, "target": f"http://127.0.0.1:{port}"})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _scan(api, flow_id, checks, kinds=("query",), wait=60.0, **extra):
    body = {"flow_ids": [flow_id], "checks": checks, "insertion_points": list(kinds),
            "concurrency": 4, "time_checks": False, "oast_wait": 0} | extra
    r = api.post("/api/scan", json=body)
    assert r.status_code == 200, r.text
    job_id = r.json()["job_id"]
    deadline = time.time() + wait
    while time.time() < deadline:
        job = api.get(f"/api/scan/{job_id}").json()
        if job["state"] != "running":
            return job
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def _issues(api, itype):
    return [i for i in api.get("/api/issues").json()["issues"] if i["type"] == itype]


# -- scope: fail-closed -------------------------------------------------------------------
def test_strict_scope_helpers():
    assert not config.host_in_strict_scope("a.test", {"scope_enabled": False, "allowed_hosts": ["a.test"]})
    assert not config.host_in_strict_scope("a.test", {"scope_enabled": True, "allowed_hosts": []})
    data = {"scope_enabled": True, "allowed_hosts": ["127.0.0.1", "*.example.com"]}
    assert config.host_in_strict_scope("127.0.0.1:8080", data)
    assert config.host_in_strict_scope("api.example.com.", data)
    assert not config.host_in_strict_scope("evil.test", data)
    assert not config.host_in_strict_scope("", data)


def test_scan_refuses_without_scope(api, lab):
    fid = _flow(api, lab, "/xss/text?q=a")
    before = dict(config.load())
    try:
        config.save(dict(before, scope_enabled=False, allowed_hosts=[]))
        r = api.post("/api/scan", json={"flow_ids": [fid], "checks": ["xss"]})
        assert r.status_code == 400 and "kapsam" in r.json()["detail"].lower()
        config.save(dict(before, scope_enabled=True, allowed_hosts=["other.test"]))
        r = api.post("/api/scan", json={"flow_ids": [fid], "checks": ["xss"]})
        assert r.status_code == 403
    finally:
        config.save(before)


def test_out_of_scope_host_header_is_blocked(api, lab, scan_scope):
    port = lab.server_address[1]
    before = dict(config.load())
    config.save(dict(before, scope_enabled=False))          # store the flow with scope off
    try:
        raw = "GET /xss/text?q=a HTTP/1.1\nHost: evil.test\n\n"
        fid = api.post("/api/repeater/send", json={"raw": raw, "target": f"http://127.0.0.1:{port}"}).json()["id"]
    finally:
        config.save(before)
    hits = lab.hits
    job = _scan(api, fid, ["xss"])
    assert job["blocked"] > 0 and not job["found"]
    assert lab.hits == hits, "no scanner request may reach the target"


# -- chosen headers --------------------------------------------------------------------------
def test_header_names_validated(api, lab, scan_scope):
    fid = _flow(api, lab, "/xss/header")
    r = api.post("/api/scan", json={"flow_ids": [fid], "checks": ["xss"], "headers": ["Host"]})
    assert r.status_code == 400
    assert active.normalize_header_names(["X-Forwarded-For", "x-forwarded-for", " "]) == ["X-Forwarded-For"]


def test_chosen_header_is_scanned(api, lab, scan_scope):
    fid = _flow(api, lab, "/xss/header", "X-Forwarded-For: 10.0.0.1\n")
    job = _scan(api, fid, ["xss"], kinds=(), headers=["X-Forwarded-For"])
    assert [f for f in job["found"] if f["point"] == "header:X-Forwarded-For"], job


# -- XSS contexts ------------------------------------------------------------------------------
@pytest.mark.parametrize("path,expect", [
    ("/xss/text?q=a", "firm"),
    ("/xss/comment?q=a", "firm"),
    ("/xss/js?q=a", "firm"),
    ("/xss/href?q=a", "firm"),                # quotes encoded, but the value is a URL
    ("/xss/textarea-encoded?q=a", None),
    ("/xss/js-escaped?q=a", None),            # \' escaping: no breakout
])
def test_xss_context(api, lab, scan_scope, path, expect):
    fid = _flow(api, lab, path)
    job = _scan(api, fid, ["xss"])
    p = urlsplit(path).path
    got = [i for i in _issues(api, "xss") if i["path"] == p]
    if expect is None:
        assert not got, got
    else:
        assert got and got[0]["confidence"] == expect, (got, job["log"])


def test_xss_context_classifier():
    t = ("<!-- C --><title>C</title><a href=\"C\" onclick=\"f('C')\" title=C>C</a>"
         "<script>var s='C'; var n=C; var e='a\\'C';</script>")
    got = [active.xss_context(t, m.start()) for m in re.finditer("C", t)]
    kinds = [(g.kind, g.quote, g.attr or g.tag) for g in got]
    assert kinds == [("comment", "", ""), ("rawtext", "", "title"), ("attr", '"', "href"),
                     ("attr", '"', "onclick"), ("attr", "", "title"), ("html", "", ""),
                     ("script", "'", ""), ("script", "", ""), ("script", "'", "")]


# -- boolean SQLi with the payload echoed back -------------------------------------------------
def test_boolean_sqli_with_reflected_payload(api, lab, scan_scope):
    fid = _flow(api, lab, "/sqli?q=1")
    _scan(api, fid, ["sqli"])
    got = [i for i in _issues(api, "sqli") if i["path"] == "/sqli"]
    assert got and "boolean-based" in got[0]["evidence"]


def test_similar_ignores_reflections():
    a = active.Resp(200, "<h1>Results for: 1</h1>" + PRODUCTS, [], 0.0)
    b = active.Resp(200, "<h1>Results for: 1' AND 'x'='x</h1>".replace("'", "&#x27;") + PRODUCTS, [], 0.0)
    assert active.similar(a, b, ["' AND 'x'='x"])


# -- time-based --------------------------------------------------------------------------------
def test_time_based_cmdi_found_serially(api, lab, scan_scope):
    fid = _flow(api, lab, "/time?q=a")
    job = _scan(api, fid, ["cmdi"], time_checks=True, sleep_s=2, wait=90)
    got = [i for i in _issues(api, "cmdi") if i["path"] == "/time"]
    ev = got[0]["evidence"] if got else ""
    assert "2s → +2" in ev and "1s → +1" in ev and "0s control" in ev, (got, job["log"])


def test_fixed_delay_is_not_a_finding(api, lab, scan_scope):
    fid = _flow(api, lab, "/tarpit?q=a")
    job = _scan(api, fid, ["cmdi"], time_checks=True, sleep_s=2, wait=120)
    assert not [i for i in _issues(api, "cmdi") if i["path"] == "/tarpit"], job["log"]


def test_noisy_target_skips_timing(api, lab, scan_scope):
    fid = _flow(api, lab, "/noisy?q=a")
    job = _scan(api, fid, ["cmdi"], time_checks=True, sleep_s=2, wait=120)
    assert job["timing_skipped"] > 0
    assert any("too noisy" in line for line in job["log"])
    assert not [i for i in _issues(api, "cmdi") if i["path"] == "/noisy"]


def test_timing_math():
    assert active.timing_delays(5) == (5, 2) and active.timing_delays(2) == (2, 1)
    assert active.timing_too_noisy([0.1, 0.1, 0.9], 2)
    assert not active.timing_too_noisy([0.10, 0.12, 0.11], 2)
    assert active._fill("||ping -c {N1} x||", 0) == "||ping -c 1 x||"


# -- gaps found next to OWASP ZAP (2026-12-22) ----------------------------------------------
@pytest.mark.parametrize("path,check,itype", [
    ("/file-encoded?q=a.txt", "traversal", "path-traversal"),
    ("/exec?q=ls", "cmdi", "cmdi"),
    ("/sqli-hsqldb?q=1", "sqli", "sqli"),
])
def test_gaps_found_next_to_zap(api, lab, scan_scope, path, check, itype):
    _scan(api, _flow(api, lab, path), [check])
    got = [i for i in _issues(api, itype) if i["path"] == path.split("?")[0]]
    assert len(got) == 1 and got[0]["confidence"] == "firm"


@pytest.mark.parametrize("path,check,itype", [
    ("/file-echo?q=a.txt", "traversal", "path-traversal"),
    ("/file-echo?q=b.txt", "cmdi", "cmdi"),
    ("/bound?q=1", "sqli", "sqli"),
])
def test_gap_checks_stay_quiet_without_the_bug(api, lab, scan_scope, path, check, itype):
    _scan(api, _flow(api, lab, path), [check])
    assert not [i for i in _issues(api, itype) if i["path"] == path.split("?")[0]]
