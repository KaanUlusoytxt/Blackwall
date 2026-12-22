"""Password values in URL query strings are masked in every agent output that can carry a URL from History or
from the target: run_authz / get_authz_job rows and issues, send_request's response headers and redirect hops,
crawl / discover_content pages and hits (url and Location), the engine's Intruder result view; and the
URL-valued headers now include Content-Location and Refresh. History and the human's view keep the real value."""
from __future__ import annotations

import pytest

from blackwall import netguard
from blackwall import mcp_server as m
from blackwall.agentpolicy import MASK, mask_header_urls, mask_raw_head_urls
from blackwall.mcp_tools import engine as mcp_engine
from blackwall.web import app as webapp

SECRET = "hunter2"


@pytest.fixture
def as_agent():
    tok = netguard.agent_ctx.set(True)
    yield
    netguard.agent_ctx.reset(tok)


def test_content_location_and_refresh_are_url_headers():
    hdrs = [["Content-Location", f"/doc?password={SECRET}"], ["Refresh", f"0; url=/next?pwd={SECRET}&a=1"],
            ["X-Other", f"/a?password={SECRET}"]]
    out, names = mask_header_urls(hdrs)
    assert out[0] == ["Content-Location", f"/doc?password={MASK}"]
    assert out[1] == ["Refresh", f"0; url=/next?pwd={MASK}&a=1"]
    assert out[2] == hdrs[2] and names == ["password", "pwd"]


def test_raw_head_masking_leaves_the_body():
    raw = f"HTTP/1.1 302 Found\nlocation: /a?password={SECRET}\nrefresh: 1; url=/b?pwd={SECRET}\n\nlocation: /a?password={SECRET}"
    out, names = mask_raw_head_urls(raw)
    assert out == (f"HTTP/1.1 302 Found\nlocation: /a?password={MASK}\nrefresh: 1; url=/b?pwd={MASK}\n\n"
                   f"location: /a?password={SECRET}") and names == ["password", "pwd"]
    crlf = f"HTTP/1.1 302 Found\r\nLocation: /a?password={SECRET}\r\n\r\nbody"
    assert mask_raw_head_urls(crlf) == (f"HTTP/1.1 302 Found\r\nLocation: /a?password={MASK}\r\n\r\nbody", ["password"])
    assert mask_raw_head_urls("ERROR: x") == ("ERROR: x", [])


# -- send_request ---------------------------------------------------------------------------------------------
class _R:
    status_code = 200
    is_success = True

    def __init__(self, d):
        self.d = d

    def json(self):
        return self.d


def test_send_request_masks_response_url_headers_and_hops_but_follows_the_real_url(monkeypatch):
    sent = []
    hops = [
        {"id": 1, "status_code": 302, "reason": "Found", "resp_headers": [["Location", f"/welcome?password={SECRET}"]],
         "resp_body": {"text": "", "size": 0}},
        {"id": 2, "status_code": 200, "reason": "OK",
         "resp_headers": [["Content-Location", f"/welcome?password={SECRET}"], ["Refresh", f"5; url=/x?pwd={SECRET}"]],
         "resp_body": {"text": "ok", "size": 2}},
    ]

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
    out = m.send_request("https://app.test/login", follow_redirects=True)
    assert sent[1] == f"https://app.test/welcome?password={SECRET}"       # the hop itself goes out as answered
    assert SECRET not in repr(out)
    assert out["redirects"] == [f"https://app.test/welcome?password={MASK}"]
    assert out["headers"] == [["Content-Location", f"/welcome?password={MASK}"], ["Refresh", f"5; url=/x?pwd={MASK}"]]
    assert out["masked_fields"] == ["password", "pwd"]


def test_send_request_without_passwords_has_no_masked_fields(monkeypatch):
    resp = {"id": 1, "status_code": 302, "reason": "Found", "resp_headers": [["Location", "/a?q=1"]],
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
    out = m.send_request("https://app.test/x")
    assert out["headers"] == [["Location", "/a?q=1"]] and "masked_fields" not in out


# -- run_authz / get_authz_job --------------------------------------------------------------------------------
def _authz_job():
    url = f"https://app.test/account?id=7&password={SECRET}"
    return {"id": "j1", "kind": "authz", "state": "done", "done": 1, "total": 1, "log": [],
            "rows": [{"method": "GET", "url": url, "orig_status": 200, "orig_len": 10, "flow_id": 3,
                      "low": {"status": 200, "len": 10, "verdict": "bypassed", "reason": "same"}}],
            "found": [{"type": "authz-bypass", "name": "x", "url": url, "evidence": "same 200"}]}


def test_authz_compact_masks_row_paths_and_issue_urls():
    out = m._authz_compact(_authz_job())
    assert SECRET not in repr(out)
    assert out["rows"][0]["path"] == f"/account?id=7&password={MASK}"
    assert out["issues"][0]["url"] == f"https://app.test/account?id=7&password={MASK}"
    assert out["masked_fields"] == ["password"]


def test_engine_tool_job_masks_for_an_agent_only(as_agent, monkeypatch):
    monkeypatch.setitem(webapp.TOOL_JOBS, "j1", _authz_job())
    out = webapp.api_tool_job("j1")
    assert SECRET not in repr(out) and out["masked_fields"] == ["password"]
    assert out["rows"][0]["url"].endswith(f"password={MASK}")
    assert webapp.TOOL_JOBS["j1"]["rows"][0]["url"].endswith(SECRET)        # the job itself keeps it
    netguard.agent_ctx.set(False)
    human = webapp.api_tool_job("j1")
    assert human["rows"][0]["url"].endswith(SECRET) and "masked_fields" not in human


# -- crawl / discover_content ---------------------------------------------------------------------------------
def _discover_job():
    return {"id": "t1", "kind": "discover", "state": "done", "done": 1, "base_url": "https://app.test/",
            "total": 1, "errors": [], "words": [],
            "hits": [{"url": f"https://app.test/old?pass={SECRET}", "status": 302,
                      "location": f"/login?password={SECRET}", "flow_id": 4}]}


def test_target_compact_masks_url_and_location():
    out = m._target_compact(_discover_job())
    assert SECRET not in repr(out)
    assert out["hits"][0] == {"url": f"https://app.test/old?pass={MASK}", "status": 302,
                              "location": f"/login?password={MASK}", "flow_id": 4}
    assert out["masked_fields"] == ["pass", "password"]


def test_engine_target_job_masks_location_for_an_agent(as_agent, monkeypatch):
    monkeypatch.setitem(webapp.TARGET_JOBS, "t1", _discover_job())
    out = webapp.api_target_job("t1")
    assert SECRET not in repr(out) and out["masked_fields"] == ["pass", "password"]


# -- the engine's Intruder result view ------------------------------------------------------------------------
def test_engine_intruder_result_masks_response_url_headers_for_an_agent(as_agent, monkeypatch):
    raw = f"HTTP/1.1 302 Found\nlocation: /in?password={SECRET}\n\n<a href='/in?password={SECRET}'>"
    monkeypatch.setitem(webapp.INTRUDER_JOBS, "i1", {"requests": {0: "GET / HTTP/1.1"}, "responses": {0: raw}})
    out = webapp.api_intruder_result("i1", 0)
    assert f"location: /in?password={MASK}" in out["response"] and out["masked_fields"] == ["password"]
    assert out["response"].endswith(f"<a href='/in?password={SECRET}'>")     # the body is not masked (as get_flow)
    netguard.agent_ctx.set(False)
    assert webapp.api_intruder_result("i1", 0)["response"] == raw
