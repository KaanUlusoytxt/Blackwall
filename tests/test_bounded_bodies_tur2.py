"""Unbounded body decoding (swarm tur2 guvenlik2-2 / -3):

* macro steps go through httpsend.send_sync: a compression bomb is cut at the decode cap;
* a user/agent regex in a macro (extract) or session rule (invalid_regex) is time-limited and
  a timeout is visible, not a silent "no match";
* match & replace / intercept leave a message whose body exceeds the cap alone (unchanged);
* the DOM report endpoint reads the raw body only, and stores nothing while the monitor is
  off or for the agent listener.
"""
from __future__ import annotations

import asyncio
import gzip
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest

from blackwall import config, db, dommon, session

CAP = 4096          # db.MAX_DECODED_BODY for these tests
AGENT_PORT = 18083


class Lab(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/bomb":
            self._send(200, gzip.compress(b"\x00" * (CAP * 50)), [("Content-Encoding", "gzip")])
        elif self.path == "/login":
            self._send(200, b'<input name="csrf" value="tok123">')
        elif self.path == "/my-account":
            ok = "session=LOGGEDIN" in (self.headers.get("Cookie") or "")
            self._send(200, b"Your username is: wiener" if ok else b"login first")
        elif self.path == "/slow":
            self._send(200, b"a" * 40 + b"!")
        else:
            self._send(404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode()
        if body == "csrf=tok123&username=wiener":
            self._send(302, headers=[("Set-Cookie", "session=LOGGEDIN; Path=/"), ("Location", "/my-account")])
        else:
            self._send(400)


@pytest.fixture
def lab(api, monkeypatch):
    monkeypatch.setattr(config, "enforce_scope", lambda host: None)
    srv = HTTPServer(("127.0.0.1", 0), Lab)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def _step(port, text, extracts=(), follow=False):
    return {"scheme": "http", "host": "127.0.0.1", "port": port, "request_text": text,
            "follow_redirects": follow, "extracts": list(extracts)}


# ----- macro path ------------------------------------------------------------------------------
def test_macro_bomb_is_cut_at_the_decode_cap(lab, monkeypatch):
    monkeypatch.setattr(db, "MAX_DECODED_BODY", CAP)
    macro = session.normalize_macro({"steps": [
        _step(lab, "GET /bomb HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", [{"name": "x", "regex": "nothing-here"}])]})
    res = session.run_macro(macro)
    step = res["steps"][0]
    assert step["status"] == 200 and step["error"] is None
    assert "truncated" in step["note"]


def test_macro_login_and_extract_still_work(lab):
    macro = session.normalize_macro({"steps": [
        _step(lab, "GET /login HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
              [{"name": "csrf", "regex": r'name="csrf" value="([^"]+)"'}]),
        _step(lab, "POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded"
                   "\r\n\r\ncsrf={{csrf}}&username=wiener"),
        _step(lab, "GET /my-account HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
              [{"name": "user", "regex": r"username is: (\w+)"}]),
    ]})
    res = session.run_macro(macro)
    assert res["ok"], res
    assert res["values"] == {"csrf": "tok123", "user": "wiener"}
    assert res["cookies"] == {"session": "LOGGEDIN"}
    assert [s["status"] for s in res["steps"]] == [200, 302, 200]


def test_macro_extract_timeout_is_reported(lab):
    macro = session.normalize_macro({"steps": [
        _step(lab, "GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", [{"name": "x", "regex": r"(a+)+$"}])]})
    res = session.run_macro(macro)
    assert not res["ok"]
    assert "time limit" in res["steps"][0]["error"] and res["steps"][0]["extracted"] == {"x": None}


def test_invalid_regex_timeout_is_a_note():
    resp = httpx.Response(200, content=b"a" * 40 + b"!")
    notes: list[str] = []
    rule = {"name": "r1", "invalid_regex": r"(a+)+$", "invalid_where": "body"}
    assert session.is_invalid(rule, resp, notes) is False
    assert notes and "time limit" in notes[0]
    assert session.is_invalid({"invalid_regex": "a!", "invalid_where": "body"}, resp) is True


# ----- proxy side ------------------------------------------------------------------------------
class _Log:
    def __init__(self):
        self.lines: list[str] = []

    def warn(self, msg):
        self.lines.append(msg)

    info = warn


@pytest.fixture(autouse=True)
def mlog(monkeypatch):
    """mitmproxy's ctx.log only exists inside a running proxy."""
    from blackwall import addon
    log = _Log()
    monkeypatch.setattr(addon.ctx, "log", log, raising=False)
    return log


def _addon():
    from blackwall import addon
    a = addon.BlackwallAddon.__new__(addon.BlackwallAddon)
    a.held, a.live_ws, a.conn = {}, {}, db.connect()
    return a


def _resp_flow(body: bytes, gz: bool):
    from mitmproxy.test import tflow
    f = tflow.tflow(resp=True)
    if gz:
        f.response.headers["Content-Encoding"] = "gzip"
        f.response.raw_content = gzip.compress(body)
    else:
        f.response.raw_content = body
    return f


RULES = [{"enabled": True, "type": "resp_body", "match": "secret", "replace": "XXXX", "regex": False}]


@pytest.mark.parametrize("gz", [True, False])
def test_match_replace_skips_a_body_over_the_cap(api, monkeypatch, mlog, gz):
    from blackwall import addon
    monkeypatch.setattr(db, "MAX_DECODED_BODY", CAP)
    f = _resp_flow(b"secret" + b"\x00" * (CAP * 4), gz)
    raw_before = f.response.raw_content
    addon.BlackwallAddon._match_replace(f, "resp", {"match_replace": RULES})
    assert f.response.raw_content == raw_before
    assert f.metadata.get("bw_body_too_large") == ["match & replace (resp)"]
    assert not f.metadata.get("bw_match_replace")
    assert any("match & replace (resp) skipped" in line for line in mlog.lines)


def test_match_replace_still_edits_a_small_gzip_body(api, monkeypatch):
    from blackwall import addon
    monkeypatch.setattr(db, "MAX_DECODED_BODY", CAP)
    f = _resp_flow(b"the secret value", True)
    addon.BlackwallAddon._match_replace(f, "resp", {"match_replace": RULES})
    assert f.response.content == b"the XXXX value"
    assert f.response.headers["content-encoding"] == "gzip"
    assert f.metadata.get("bw_match_replace")


def test_intercept_does_not_hold_a_body_over_the_cap(api, monkeypatch):
    monkeypatch.setattr(db, "MAX_DECODED_BODY", CAP)
    f = _resp_flow(b"\x00" * (CAP * 4), True)
    a = _addon()
    asyncio.run(a._hold(f, "response"))
    assert a.held == {} and f.metadata.get("bw_body_too_large") == ["intercept (response)"]


# ----- DOM report endpoint ---------------------------------------------------------------------
REPORT = json.dumps({"page": "https://lab.test/x?q=bwdom", "sink": "innerHTML",
                     "source": "canary", "value": "bwdom"}).encode()


def _dom_rows():
    conn = db.connect()
    try:
        dommon.init(conn)
        return conn.execute("SELECT COUNT(*) FROM dom_events").fetchone()[0]
    finally:
        conn.close()


def _report(body: bytes, *, enabled: bool, gz: bool = False, agent: bool = False, monkeypatch=None):
    from mitmproxy.proxy.mode_specs import ProxyMode
    from mitmproxy.test import tflow
    if agent:
        monkeypatch.setenv("AGENT_PROXY_PORT", str(AGENT_PORT))
    before = dict(config.load())
    config.save(dict(before, dom_monitor={"enabled": enabled, "hosts": []}))
    try:
        f = tflow.tflow()
        f.request.host, f.request.scheme, f.request.port = dommon.REPORT_HOST, "https", 443
        f.request.method, f.request.path = "POST", dommon.REPORT_PATH
        if gz:
            f.request.headers["Content-Encoding"] = "gzip"
            f.request.raw_content = gzip.compress(body)
        else:
            f.request.raw_content = body
        f.client_conn.proxy_mode = ProxyMode.parse(f"regular@{AGENT_PORT}" if agent else "regular")
        asyncio.run(_addon().request(f))
        return f
    finally:
        config.save(before)


def test_dom_report_not_stored_while_monitor_is_off(api):
    n = _dom_rows()
    f = _report(REPORT, enabled=False)
    assert f.response.status_code == 204 and _dom_rows() == n


def test_dom_report_stored_while_on_but_not_from_the_agent(api, monkeypatch):
    n = _dom_rows()
    _report(REPORT, enabled=True, agent=True, monkeypatch=monkeypatch)
    assert _dom_rows() == n
    monkeypatch.delenv("AGENT_PROXY_PORT")
    _report(REPORT, enabled=True)
    assert _dom_rows() == n + 1


def test_dom_report_body_is_read_raw_and_small(api, monkeypatch):
    calls = []

    def boom(*a, **k):
        calls.append(a)
        raise AssertionError("DOM report body was decoded")
    monkeypatch.setattr(db, "decode_bounded", boom)
    from mitmproxy.net import encoding
    monkeypatch.setattr(encoding, "decode", boom)
    n = _dom_rows()
    _report(REPORT.replace(b"bwdom", b"gzbody"), enabled=True, gz=True)       # gzip is not undone
    big = json.dumps({"page": "https://lab.test/", "sink": "eval", "value": "v" * dommon.MAX_REPORT_BODY}).encode()
    _report(big, enabled=True)                                                  # over the size cap
    assert _dom_rows() == n and calls == []


def test_dom_report_hostless_page_kept_for_restricted_hosts():
    """A frame without a host (about:srcdoc) of a monitored page still reports; another host's page does not."""
    import sqlite3
    from blackwall import dommon
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    settings = {"enabled": True, "hosts": ["lab.test"]}
    ev = lambda page: json.dumps({"sink": "innerHTML", "page": page, "value": "x" + page}).encode()  # noqa: E731
    assert dommon.store(conn, ev("about:srcdoc"), settings)
    assert dommon.store(conn, ev("https://lab.test/a"), settings)
    assert not dommon.store(conn, ev("https://other.test/a"), settings)
    assert not dommon.store(conn, ev("about:srcdoc"), {"enabled": False, "hosts": []})
    assert conn.execute("SELECT COUNT(*) FROM dom_events").fetchone()[0] == 2
