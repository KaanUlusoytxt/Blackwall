"""MCP send_request(response_headers=...): "all" (default, unchanged), "none" or a list of names (case-insensitive);
headers_omitted counts the rest. The password masking of URL-valued headers applies to the headers shown."""
from __future__ import annotations

import pytest

from blackwall import mcp_server as m
from blackwall.agentpolicy import MASK
from blackwall.mcp_tools import engine as mcp_engine

SECRET = "hunter2"
HEADERS = [["Date", "Sat, 20 Dec 2026 10:00:00 GMT"], ["Server", "x"], ["Content-Type", "text/html"],
           ["Set-Cookie", "sid=abc; Path=/"], ["Set-Cookie", "t=1; Path=/"],
           ["Location", f"/welcome?password={SECRET}"], ["Content-Location", f"/c?pwd={SECRET}"],
           ["X-Frame-Options", "DENY"]]


class _R:
    status_code = 200
    is_success = True

    def __init__(self, d):
        self.d = d

    def json(self):
        return self.d


@pytest.fixture
def send(monkeypatch):
    resp = {"id": 1, "status_code": 302, "reason": "Found", "resp_headers": [list(h) for h in HEADERS],
            "resp_body": {"text": "", "size": 0}}

    class C:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, json=None):
            return _R(resp)
    monkeypatch.setattr(mcp_engine, "_client", lambda: C())
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(mcp_engine, "_require_allowed", lambda h: None)
    return lambda **kw: m.send_request("https://app.test/login", **kw)


def test_default_is_all_headers_unchanged(send):
    out = send()
    assert len(out["headers"]) == len(HEADERS) and "headers_omitted" not in out
    assert out["headers"][5] == ["Location", f"/welcome?password={MASK}"]
    assert out["masked_fields"] == ["password", "pwd", "set-cookie:sid", "set-cookie:t"]
    assert send(response_headers="ALL") == out


def test_none_drops_every_header_and_counts_them(send):
    out = send(response_headers="none")
    assert out["headers"] == [] and out["headers_omitted"] == len(HEADERS)
    assert "masked_fields" not in out and SECRET not in repr(out)
    assert out["status"] == 302


def test_list_keeps_named_headers_case_insensitively_and_masks_them(send):
    out = send(response_headers=["location", "SET-COOKIE", "Content-Type"])
    assert out["headers"] == [["Content-Type", "text/html"], ["Set-Cookie", "sid=«3 chars»; Path=/"],
                              ["Set-Cookie", "t=«1 chars»; Path=/"], ["Location", f"/welcome?password={MASK}"]]
    assert out["headers_omitted"] == len(HEADERS) - 4
    assert SECRET not in repr(out)
    # only what is shown; Content-Location was left out
    assert out["masked_fields"] == ["password", "set-cookie:sid", "set-cookie:t"]
    out = send(response_headers=["content-location"])
    assert out["headers"] == [["Content-Location", f"/c?pwd={MASK}"]] and out["masked_fields"] == ["pwd"]


def test_bad_values_are_refused(send):
    for bad in ("some", "location", 5, ["location", 3]):
        with pytest.raises(ValueError, match="response_headers"):
            send(response_headers=bad)


def test_redirects_are_followed_on_the_real_location_whatever_is_shown(monkeypatch):
    sent = []
    hops = [{"id": 1, "status_code": 302, "reason": "Found", "resp_headers": [["Location", f"/next?password={SECRET}"]],
             "resp_body": {"text": "", "size": 0}},
            {"id": 2, "status_code": 200, "reason": "OK", "resp_headers": [["Content-Type", "text/plain"], ["Server", "x"]],
             "resp_body": {"text": "ok", "size": 2}}]

    class C:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, json=None):
            sent.append(json["url"])
            return _R(hops[len(sent) - 1])
    monkeypatch.setattr(mcp_engine, "_client", lambda: C())
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(mcp_engine, "_require_allowed", lambda h: None)
    out = m.send_request("https://app.test/a", follow_redirects=True, response_headers="none")
    assert sent == ["https://app.test/a", f"https://app.test/next?password={SECRET}"]
    assert out["redirects"] == [f"https://app.test/next?password={MASK}"] and out["masked_fields"] == ["password"]
    assert out["headers"] == [] and out["headers_omitted"] == 2
