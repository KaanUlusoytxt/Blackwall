"""MCP output hides the cookie VALUES a target sets (Set-Cookie / Set-Cookie2): send_request and get_flow show
"«N chars»" with name and attributes kept, name them "set-cookie:<name>" in masked_fields, and show the real
value only with reveal_set_cookie=True. History, the human API, the cookie jar and session_from_flow_id keep
working with the real values."""
from __future__ import annotations

import contextlib
import json

import pytest

from blackwall import db, mcp_server as m
from blackwall.mcp_tools import engine as mcp_engine
from test_authz import app_server, mcp  # noqa: F401
from test_field_gaps import _scope, engine  # noqa: F401
from test_tool_options import _cookie_of, _jar

TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1In0.c2lnbmF0dXJl"
REFRESH = "rf-0123456789abcdef"


# -- the masking itself -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("value,shown,names", [
    (f"keycloak_token={TOKEN}; Path=/; Domain=app.test; Max-Age=300; HttpOnly; Secure; SameSite=Lax",
     f"keycloak_token=«{len(TOKEN)} chars»; Path=/; Domain=app.test; Max-Age=300; HttpOnly; Secure; SameSite=Lax",
     ["set-cookie:keycloak_token"]),
    ("sid=abc; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/",          # the date's comma is not a new cookie
     "sid=«3 chars»; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/", ["set-cookie:sid"]),
    ("sid=; Max-Age=0; Path=/", "sid=; Max-Age=0; Path=/", []),          # deleted cookie: empty stays empty
    ('q="quoted value"', 'q=«14 chars»', ["set-cookie:q"]),
    ("a=1; Version=1, b=22; Version=1", "a=«1 chars»; Version=1, b=«2 chars»; Version=1",
     ["set-cookie:a", "set-cookie:b"]),                                    # Set-Cookie2 list / folded header
    ("flag", "flag", []),                                                  # no "=": nothing to hide
])
def test_mask_cookie_value(value, shown, names):
    out, masked = m._mask_set_cookies([["Set-Cookie", value]])
    assert out == [["Set-Cookie", shown]]
    assert masked == names


def test_mask_set_cookie2_and_other_headers_untouched_and_idempotent():
    hs = [["Set-Cookie2", f"t={TOKEN}; Version=1"], ["X-Token", TOKEN], ["Content-Type", "text/html"]]
    out, masked = m._mask_set_cookies(hs)
    assert out[0] == ["Set-Cookie2", f"t=«{len(TOKEN)} chars»; Version=1"]
    assert out[1:] == hs[1:] and masked == ["set-cookie:t"]
    again, masked2 = m._mask_set_cookies(out)
    assert again == out and masked2 == masked
    assert m._mask_set_cookies(hs, reveal=True) == (hs, [])
    assert hs[0][1].startswith("t=eyJ")                  # the caller's list is not changed


# -- send_request: through the engine to a local server ------------------------------------------------------------
def _resp(*set_cookies: str, status: str = "200 OK", extra: str = "") -> bytes:
    head = "".join(f"Set-Cookie: {c}\r\n" for c in set_cookies)
    return (f"HTTP/1.1 {status}\r\n{head}{extra}Content-Length: 2\r\nConnection: close\r\n\r\nok").encode()


@pytest.fixture
def target(engine, wire, monkeypatch):  # noqa: F811
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    _scope(scope_enabled=False, excluded_hosts=[])
    _jar(["repeater"])                   # the jar on for Repeater, empty
    wire.responses[b"/login"] = _resp(f"keycloak_token={TOKEN}; Path=/; HttpOnly; SameSite=Lax",
                                      f"refresh={REFRESH}; Path=/; Secure", "old=; Max-Age=0")
    return wire


def _stored_resp_headers(fid: int) -> list:
    conn = db.connect()
    try:
        return db.get_flow(conn, fid)["resp_headers"]
    finally:
        conn.close()


def test_send_request_masks_set_cookie_and_history_keeps_it(target, engine):  # noqa: F811
    out = m.send_request(target.origin + "/login")
    sc = [v for k, v in out["headers"] if k.lower() == "set-cookie"]
    assert sc == [f"keycloak_token=«{len(TOKEN)} chars»; Path=/; HttpOnly; SameSite=Lax",
                  f"refresh=«{len(REFRESH)} chars»; Path=/; Secure", "old=; Max-Age=0"]
    assert out["masked_fields"] == ["set-cookie:keycloak_token", "set-cookie:refresh"]
    assert TOKEN not in json.dumps(out) and REFRESH not in json.dumps(out)
    # History (the user's record) and the human API keep the real values
    stored = json.dumps(_stored_resp_headers(out["flow_id"]))
    assert TOKEN in stored and REFRESH in stored
    human = engine.get(f"/api/flows/{out['flow_id']}").json()
    assert TOKEN in json.dumps(human["resp_headers"])
    # the jar took the real value: the next request with use_jar sends it
    m.send_request(target.origin + "/next", use_jar=True)
    assert f"keycloak_token={TOKEN}" in _cookie_of(target.requests[-1])


def test_send_request_reveal_and_header_selection(target):
    out = m.send_request(target.origin + "/login", reveal_set_cookie=True)
    assert f"keycloak_token={TOKEN}; Path=/; HttpOnly; SameSite=Lax" in [v for _, v in out["headers"]]
    assert "masked_fields" not in out
    out = m.send_request(target.origin + "/login", response_headers=["set-cookie"])
    assert all("«" in v or v.startswith("old=;") for _, v in out["headers"])
    assert out["masked_fields"] == ["set-cookie:keycloak_token", "set-cookie:refresh"]
    out = m.send_request(target.origin + "/login", response_headers="none")
    assert "masked_fields" not in out


def test_send_request_redirect_masks_the_final_answer_and_sends_real_values(target):
    target.responses[b"/start"] = _resp(f"keycloak_token={TOKEN}; Path=/", status="302 Found",
                                        extra="Location: /landing\r\n")
    target.responses[b"/landing"] = _resp(f"refresh={REFRESH}; Path=/")
    out = m.send_request(target.origin + "/start", follow_redirects=True, use_jar=True)
    assert out["redirects"] == [target.origin + "/landing"]
    assert [[k.lower(), v] for k, v in out["headers"]][0] == ["set-cookie", f"refresh=«{len(REFRESH)} chars»; Path=/"]
    assert out["masked_fields"] == ["set-cookie:refresh"]
    assert TOKEN not in json.dumps(out) and REFRESH not in json.dumps(out)
    # the hop's cookie went into the jar with its real value and was sent on the second hop
    assert f"keycloak_token={TOKEN}" in (_cookie_of(target.requests[-1]) or "")


def test_session_from_flow_id_sends_the_real_session(target):
    conn = db.connect()
    try:
        fid = db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="127.0.0.1", port=target.port,
                             path="/me", url=target.origin + "/me", http_version="HTTP/1.1",
                             req_headers=[["Cookie", f"keycloak_token={TOKEN}"], ["Authorization", f"Bearer {TOKEN}"]],
                             req_body=b"", status_code=200, reason="OK",
                             resp_headers=[["Set-Cookie", f"refresh={REFRESH}; Path=/"]], resp_body=b"ok",
                             error=None, duration_ms=1.0)
        conn.commit()
    finally:
        conn.close()
    out = m.send_request(target.origin + "/login", session_from_flow_id=fid)
    raw = target.requests[-1]
    assert _cookie_of(raw) == f"keycloak_token={TOKEN}"
    assert f"Bearer {TOKEN}".encode() in raw
    assert out["session_headers_from_flow"] == ["authorization", "cookie"]
    assert TOKEN not in json.dumps(out)
    # get_flow of that flow: response Set-Cookie masked, the request's own Cookie / Authorization as recorded
    got = m.get_flow(fid)
    assert f"Set-Cookie: refresh=«{len(REFRESH)} chars»; Path=/" in got["response"]
    assert f"Cookie: keycloak_token={TOKEN}" in got["request"]
    assert got["masked_fields"] == ["set-cookie:refresh"]


# -- get_flow on the engine, as the agent --------------------------------------------------------------------------
@pytest.fixture
def agent_flow(agent_api, monkeypatch):
    monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(agent_api))
    from blackwall import config
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["app.test"]))
    conn = db.connect()
    fid = db.insert_flow(conn, source="proxy", method="POST", scheme="https", host="app.test", port=443,
                         path="/login?password=hunter2", url="https://app.test/login?password=hunter2",
                         http_version="HTTP/1.1", req_headers=[["Cookie", "sid=old"]], req_body=b"",
                         status_code=302, reason="Found",
                         resp_headers=[["Location", "/home"],
                                       ["Set-Cookie", f"keycloak_token={TOKEN}; Path=/; HttpOnly"],
                                       ["set-cookie", "sid=; Max-Age=0"]],
                         resp_body=b"", error=None, duration_ms=1.0)
    conn.commit()
    yield fid
    conn.execute("DELETE FROM flows WHERE id = ?", (fid,))
    conn.commit()
    conn.close()


def test_get_flow_masks_set_cookie_in_text_and_parts(agent_flow, agent_api):
    out = m.get_flow(agent_flow)
    assert f"Set-Cookie: keycloak_token=«{len(TOKEN)} chars»; Path=/; HttpOnly" in out["response"]
    assert "set-cookie: sid=; Max-Age=0" in out["response"]
    assert TOKEN not in json.dumps(out)
    assert out["masked_fields"] == ["password", "set-cookie:keycloak_token"]
    part = m.get_flow(agent_flow, parts=["response_headers"])
    assert TOKEN not in json.dumps(part) and "set-cookie:keycloak_token" in part["masked_fields"]
    part = m.get_flow(agent_flow, parts=["request_body"])            # headers not shown: not named
    assert part["masked_fields"] == ["password"]
    shown = m.get_flow(agent_flow, reveal_set_cookie=True)
    assert f"keycloak_token={TOKEN}; Path=/; HttpOnly" in shown["response"]
    assert shown["masked_fields"] == ["password"]
    # the human's view of the same flow is unchanged
    assert TOKEN in json.dumps(agent_api.human.get(f"/api/flows/{agent_flow}").json()["resp_headers"])


# -- run_authz(low_from_flow_id) replays the real session of a flow whose answer set cookies ------------------
def test_low_from_flow_id_uses_the_real_session(api, scan_scope, mcp, app_server):  # noqa: F811
    from test_authz import _App, _flow
    a = _flow(app_server, "sessA", "/leaky/100")
    b = _flow(app_server, "sessB", "/own/200")
    conn = db.connect()
    try:
        conn.execute("UPDATE flows SET resp_headers = ? WHERE id = ?",
                     (json.dumps([["Set-Cookie", "s=sessB-refreshed; Path=/; HttpOnly"]]), b))
        conn.commit()
    finally:
        conn.close()
    assert "sessB-refreshed" not in json.dumps(mcp.get_flow(b))          # the agent's view of b is masked
    _App.seen = []
    out = mcp.run_authz(flow_ids=[a], low_from_flow_id=b, unauth=False, max_wait=20)
    assert out["rows"][0]["low"]["status"] == 200
    assert any(s["headers"].get("Cookie") == "s=sessB" and s["path"] == "/leaky/100" for s in _App.seen)
