"""One login macro for every lab: {{host}} in a step follows the request that triggered it."""
from __future__ import annotations

import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import httpx
import pytest

from blackwall import config, session


class _Lab(BaseHTTPRequestHandler):
    """PortSwigger-style login: GET /login gives a CSRF token bound to the session cookie,
    POST /login with token + credentials logs in, /my-account redirects to /login otherwise."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, status, body=b"", headers=()):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session(self):
        m = re.search(r"session=([^;]+)", self.headers.get("Cookie") or "")
        return m.group(1) if m else None

    def do_GET(self):
        st = self.server.state
        sid = self._session()
        if self.path == "/login":
            if sid not in st["tokens"]:
                sid = secrets.token_hex(8)
            st["tokens"][sid] = tok = secrets.token_hex(6)
            body = f'<form method=POST><input name="csrf" value="{tok}"></form>'.encode()
            return self._send(200, body, [("Set-Cookie", f"session={sid}; Path=/")])
        if self.path == "/my-account":
            if sid in st["logged_in"]:
                return self._send(200, b"Your username is: wiener")
            return self._send(302, headers=[("Location", "/login")])
        self._send(404)

    def do_POST(self):
        st = self.server.state
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        sid = self._session()
        ok = (sid and st["tokens"].get(sid) == form.get("csrf", [""])[0]
              and form.get("username") == ["wiener"] and form.get("password") == ["peter"])
        st["logins"].append(bool(ok))
        if not ok:
            return self._send(400, b"Invalid CSRF token or credentials")
        new = secrets.token_hex(8)
        st["logged_in"].add(new)
        self._send(302, headers=[("Location", "/my-account"), ("Set-Cookie", f"session={new}; Path=/")])


def _lab():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Lab)
    srv.state = {"tokens": {}, "logged_in": set(), "logins": []}
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture
def labs(api):
    a, b = _lab(), _lab()
    before = dict(config.load())
    yield api, a, b
    config.save(before)
    a.shutdown()
    b.shutdown()


LOGIN_MACRO = {"name": "lab login", "steps": [
    {"scheme": "http", "host": "{{host}}", "port": 0,
     "request_text": "GET /login HTTP/1.1\r\nHost: {{host}}\r\n\r\n",
     "extracts": [{"name": "csrf", "regex": 'name="csrf" value="([^"]+)"'}]},
    {"scheme": "http", "host": "{{host}}", "port": 0,
     "request_text": "POST /login HTTP/1.1\r\nHost: {{host}}\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
                     "csrf={{csrf}}&username=wiener&password=peter",
     "extracts": []},
]}


def test_one_macro_logs_in_on_each_lab(labs):
    api, a, b = labs
    mid = api.post("/api/macros", json=LOGIN_MACRO).json()["id"]
    cfg = config.load()
    config.save(dict(cfg, session={
        "cookie_jar": {"enabled": True, "from_proxy": True, "tools": ["repeater"]},
        "rules": [{"name": "labs", "tools": ["repeater"], "hosts": [], "macro_id": mid,
                   "when": "invalid", "invalid_where": "location", "invalid_regex": "/login"}]}))
    for srv in (a, b):
        url = f"http://127.0.0.1:{srv.server_address[1]}/my-account"
        with httpx.Client() as client:
            resp, _req, _raw, notes = session.send_sync(
                client, tool="repeater", method="GET", url=url,
                headers=[("Host", f"127.0.0.1:{srv.server_address[1]}")], body=None, follow_redirects=False)
        assert resp.status_code == 200 and b"wiener" in resp.content, notes
        assert srv.state["logins"] == [True]          # logged in on *this* lab, once
        assert any("lab login" in n for n in notes)


def test_macro_test_button_needs_a_target(labs):
    api, a, _b = labs
    mid = api.post("/api/macros", json=LOGIN_MACRO).json()["id"]
    res = api.post(f"/api/macros/{mid}/run").json()
    assert not res["ok"] and "{{host}} needs a target" in res["steps"][0]["error"]
    res = api.post(f"/api/macros/{mid}/run", params={"target": f"127.0.0.1:{a.server_address[1]}"}).json()
    assert res["ok"] and res["values"]["csrf"] and a.state["logins"] == [True]
    assert "host" not in res["values"]                 # {{host}} never leaks into the tool's request


def test_target_respects_scope(labs):
    api, _a, _b = labs
    mid = api.post("/api/macros", json=LOGIN_MACRO).json()["id"]
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["lab.test"]))
    assert api.post(f"/api/macros/{mid}/run", params={"target": "127.0.0.1:1"}).status_code == 403
