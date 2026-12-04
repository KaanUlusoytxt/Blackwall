"""Active scanner: nested insertion points (Burp's "non-standard data structures")."""
from __future__ import annotations

import base64
import html
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

import pytest

from blackwall import active


@pytest.mark.parametrize("outer,label,piece", [
    ("wiener%3aAbc123", "url → split ':' #0", "wiener"),
    ("admin|7|x", "split '|' #1", "7"),
    (base64.b64encode(b'{"user":"wiener","role":"user"}').decode(), "b64 → json role", "user"),
    ('{"id":"42","name":"bob"}', "json name", "bob"),
])
def test_nested_points_found(outer, label, piece):
    pts = active.nested_points(active.InsertionPoint("cookie", "session", outer))
    match = [p for p in pts if p.label.endswith(f"[{label}]")]
    assert match and match[0].value == piece


def test_wrap_round_trip():
    outer = base64.b64encode(b'{"user":"wiener","role":"user"}').decode()
    p = next(p for p in active.nested_points(active.InsertionPoint("cookie", "s", outer))
             if p.label.endswith("[b64 → json role]"))
    new = active._wrap(outer, p.layers, "admin")
    assert json.loads(base64.b64decode(new)) == {"user": "wiener", "role": "admin"}
    # untouched value comes back unchanged
    assert active._wrap("a%3Ab", (("url",), ("split", ":", 1)), "b") == "a%3Ab"


def test_plain_values_have_no_nested_points():
    for v in ("hello", "12345678", "https://x.test/a:b", "", "abcdefgh"):
        assert active.nested_points(active.InsertionPoint("query", "q", v)) == []


def test_build_rebuilds_the_whole_cookie():
    base = active.Base("GET", "http://lab/", [("Cookie", "a=1; session=wiener%3aAbc123")], b"")
    p = next(p for p in active.insertion_points(base, ("cookie", "nested")) if "split ':' #0" in p.label)
    _, headers, _ = active.build(base, p, "<x>")
    assert dict(headers)["Cookie"] == "a=1; session=%3Cx%3E%3AAbc123"


class _Lab(BaseHTTPRequestHandler):
    """session=<user>%3a<token>: the user part is echoed unescaped, but only when
    the token is right — so only the nested point can find the XSS."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        cookies = dict(c.strip().split("=", 1) for c in self.headers.get("Cookie", "").split(";") if "=" in c)
        user, _, token = unquote(cookies.get("session", "")).partition(":")
        if token == "Abc123":
            body = f"<html><body><p>Welcome back, {user}</p></body></html>"
        else:
            body = f"<html><body><p>Invalid session for {html.escape(user)}</p></body></html>"
        data = body.encode()
        self.send_response(200 if token == "Abc123" else 401)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def lab():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Lab)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def _scan(api, flow_id, kinds):
    r = api.post("/api/scan", json={"flow_ids": [flow_id], "checks": ["xss"], "insertion_points": kinds,
                                    "concurrency": 4, "time_checks": False, "oast_wait": 0})
    assert r.status_code == 200, r.text
    job_id = r.json()["job_id"]
    for _ in range(200):
        job = api.get(f"/api/scan/{job_id}").json()
        if job["state"] != "running":
            return job
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def test_scan_finds_xss_only_through_the_nested_point(api, lab, scan_scope):
    port = lab.server_address[1]
    raw = f"GET /my-account HTTP/1.1\nHost: 127.0.0.1:{port}\nCookie: session=wiener%3aAbc123\n\n"
    flow = api.post("/api/repeater/send", json={"raw": raw, "target": f"http://127.0.0.1:{port}"}).json()
    assert flow["status_code"] == 200

    flat = _scan(api, flow["id"], ["cookie"])
    assert not [f for f in flat["found"] if f["type"].startswith("xss")]

    nested = _scan(api, flow["id"], ["cookie", "nested"])
    xss = [f for f in nested["found"] if f["type"].startswith("xss")]
    assert xss, nested["log"]
    assert "split ':' #0" in xss[0]["point"]
