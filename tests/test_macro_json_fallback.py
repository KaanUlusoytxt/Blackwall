"""Macro login steps can fall back to JSON.

Real case (PortSwigger server-side prototype pollution labs): the login form is posted
by JavaScript as JSON (jsonSubmit); the urlencoded macro step got 500 and never logged in.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from blackwall import config, session


class Lab(BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode()
        ctype = self.headers.get("Content-Type", "")
        Lab.seen.append(ctype)
        if "json" in ctype and json.loads(body) == {"csrf": "abc", "username": "wiener", "password": "x"}:
            self.send_response(302)
            self.send_header("Set-Cookie", "session=LOGGEDIN; Path=/")
            self.send_header("Location", "/my-account")
        else:
            self.send_response(500)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def lab(api):
    srv = HTTPServer(("127.0.0.1", 0), Lab)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    Lab.seen = []
    yield srv
    srv.shutdown()


def _macro(port, fallback):
    return session.normalize_macro({"name": "login", "steps": [{
        "scheme": "http", "host": "127.0.0.1", "port": port, "json_fallback": fallback,
        "request_text": "POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded"
                        "\r\n\r\ncsrf=abc&username=wiener&password=x"}]})


@pytest.mark.parametrize("fallback", [True, False])
def test_json_fallback(lab, fallback, monkeypatch):
    monkeypatch.setattr(config, "enforce_scope", lambda host: None)
    res = session.run_macro(_macro(lab.server_address[1], fallback))
    if fallback:
        assert res["cookies"].get("session") == "LOGGEDIN"
        assert Lab.seen == ["application/x-www-form-urlencoded", "application/json"]
        assert res["steps"][0]["status"] == 302 and res["steps"][0].get("json_fallback")
    else:
        assert "session" not in res["cookies"] and Lab.seen == ["application/x-www-form-urlencoded"]


def test_flag_survives_normalisation():
    assert _macro(1, True)["steps"][0]["json_fallback"] is True
    assert _macro(1, False)["steps"][0]["json_fallback"] is False
