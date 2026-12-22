"""Password masking in MCP output: the agent never gets a password value from a request body
(History keeps it; only what the MCP tools return is masked)."""
from __future__ import annotations

import contextlib
import json
import time

import pytest

from blackwall import db
from blackwall import mcp_server as m
from blackwall.mcp_server import MASK, _mask_passwords
from blackwall.mcp_tools import engine as mcp_engine


def test_nested_json_any_depth():
    body = json.dumps({"user": {"email": "a@b.test", "credentials": {"Password": "s3cret", "otp": "123"}},
                       "list": [{"newPassword": "n1"}, {"password_confirmation": "n1"}],
                       "_csrf": "tok", "pass": True, "pwd": "", "passphrase": ["x", {"y": 7}]})
    out, fields = _mask_passwords(body)
    data = json.loads(out)
    assert data["user"]["credentials"] == {"Password": MASK, "otp": "123"}
    assert data["list"] == [{"newPassword": MASK}, {"password_confirmation": MASK}]
    assert data["_csrf"] == "tok" and data["user"]["email"] == "a@b.test"     # tokens stay
    assert data["pass"] is True and data["pwd"] == ""                          # nothing secret to hide
    assert data["passphrase"] == [MASK, {"y": MASK}]                           # a container under a password key
    assert fields == ["Password", "newPassword", "passphrase", "password_confirmation"]
    assert "s3cret" not in out and '"n1"' not in out


def test_json_keeps_compact_shape():
    out, fields = _mask_passwords('{"password":"hunter2","_csrf":"c"}')
    assert out == '{"password":"«masked»","_csrf":"c"}' and fields == ["password"]
    out, _ = _mask_passwords('{\n  "password": "hunter2"\n}')
    assert json.loads(out) == {"password": MASK}


def test_form_body():
    out, fields = _mask_passwords("username=bob&password=hunter%212&user%5Bcurrent_password%5D=old&next=%2Fhome")
    assert out == f"username=bob&password={MASK}&user%5Bcurrent_password%5D={MASK}&next=%2Fhome"
    assert fields == ["password", "user[current_password]"]
    out, fields = _mask_passwords("user[password]=x&PassWd=y&pwd=")       # empty value: nothing to hide
    assert out == f"user[password]={MASK}&PassWd={MASK}&pwd=" and fields == ["PassWd", "user[password]"]


def test_non_parseable_body_regex_fallback():
    frame = '42["login",{"user":"bob","password":"hunter2"}]'                 # socket.io, not plain JSON
    out, fields = _mask_passwords(frame)
    assert out == f'42["login",{{"user":"bob","password":"{MASK}"}}]' and fields == ["password"]
    broken = '{"password": "hunter2", "a": '                                    # truncated JSON
    out, fields = _mask_passwords(broken)
    assert out == f'{{"password": "{MASK}", "a": ' and fields == ["password"]
    multipart = ('--b\r\nContent-Disposition: form-data; name="new_password"\r\n\r\nhunter2\r\n'
                 '--b\r\nContent-Disposition: form-data; name="note"\r\n\r\nhi\r\n--b--\r\n')
    out, fields = _mask_passwords(multipart)
    assert "hunter2" not in out and f"\r\n\r\n{MASK}\r\n" in out and "\r\n\r\nhi\r\n" in out
    assert fields == ["new_password"]


@pytest.mark.parametrize("body", [
    '{"user":"bob","token":"abc","passwordHint":"dog"}',
    '{ "a" : [1, 2, {"b": null}] }',
    "q=password&mode=pass",
    "username=bob&session=xyz",
    "plain text that mentions a password",
    "",
    None,
    "[1, 2, 3]",
])
def test_no_password_field_is_byte_identical(body):
    out, fields = _mask_passwords(body)
    assert out == body and fields == []


# -- the tools ---------------------------------------------------------------------------------
@pytest.fixture
def mcp_agent(agent_api, monkeypatch):
    monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(agent_api))
    from blackwall import config     # an agent reads only flows of hosts in its strict scope (agent_api restores it)
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["app.test"]))
    return agent_api


@pytest.fixture
def reauth_flow():
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    fid = db.insert_flow(conn, source="proxy", method="POST", scheme="https", host="app.test", port=443,
                         path="/login/reauth", url="https://app.test/login/reauth", http_version="HTTP/1.1",
                         req_headers=[["Content-Type", "application/json"], ["Cookie", "sid=abc"]],
                         req_body=b'{"password":"hunter2","_csrf":"tok"}', status_code=200, reason="OK",
                         resp_headers=[], resp_body=b'{"password":"from-server"}', duration_ms=1.0)
    conn.commit()
    yield fid
    conn.execute("DELETE FROM flows")
    conn.commit()
    conn.close()


def test_get_flow_masks_request_body_only(mcp_agent, reauth_flow):
    out = m.get_flow(reauth_flow)
    assert "hunter2" not in out["request"] and f'"password":"{MASK}"' in out["request"]
    assert '"_csrf":"tok"' in out["request"] and "Cookie: sid=abc" in out["request"]
    assert '"from-server"' in out["response"]                                  # responses are not masked
    assert out["masked_fields"] == ["password"]
    part = m.get_flow(reauth_flow, parts=["request_body"])
    assert part["request_body"] == f'{{"password":"{MASK}","_csrf":"tok"}}' and part["masked_fields"] == ["password"]
    assert "masked_fields" not in m.get_flow(reauth_flow, parts=["request_headers", "response_body"])
    # History (the human's record, and Repeater's source) still has the real value
    conn = db.connect()
    assert db.get_flow(conn, reauth_flow)["req_body"]["text"] == '{"password":"hunter2","_csrf":"tok"}'
    conn.close()


def test_ws_c2s_messages_are_masked(mcp_agent):
    conn = db.connect()
    conn.execute("DELETE FROM ws_messages")
    conn.execute("DELETE FROM ws_flows")
    now = time.time()
    db.ws_flow_start(conn, flow_id="ws-1", created_at=now, host="app.test", port=443, path="/ws",
                     url="wss://app.test/ws")
    db.ws_insert_message(conn, flow_id="ws-1", created_at=now, direction="c2s", type="text",
                         content=b'42["auth",{"password":"hunter2"}]')
    db.ws_insert_message(conn, flow_id="ws-1", created_at=now, direction="s2c", type="text",
                         content=b'{"password":"server-side"}')
    db.ws_insert_message(conn, flow_id="ws-1", created_at=now, direction="c2s", type="text", content=b'{"x":1}')
    conn.commit()
    try:
        c2s, s2c, plain = m.get_ws_messages(flow_id="ws-1")
        assert c2s["content"] == f'42["auth",{{"password":"{MASK}"}}]' and c2s["masked_fields"] == ["password"]
        assert s2c["content"] == '{"password":"server-side"}' and "masked_fields" not in s2c
        assert plain["content"] == '{"x":1}' and "masked_fields" not in plain
    finally:
        conn.execute("DELETE FROM ws_messages")
        conn.execute("DELETE FROM ws_flows")
        conn.commit()
        conn.close()


# -- the URL query: same names, same mask ------------------------------------------------------
def test_mask_url_fields_names_and_idempotence():
    from blackwall.agentpolicy import mask_url_fields
    url = "https://app.test/auth?user=bob&password=hunter2&user%5Bnew_password%5D=x&next=%2Fhome#f"
    out, names = mask_url_fields(url)
    assert out == f"https://app.test/auth?user=bob&password={MASK}&user%5Bnew_password%5D={MASK}&next=%2Fhome#f"
    assert names == ["password", "user[new_password]"]
    assert mask_url_fields(out) == (out, names)                    # a second pass (MCP over the engine) keeps the names
    for same in ("https://app.test/auth?q=password&pwd=", "/x", "", None, "/login?passwordHint=dog"):
        assert mask_url_fields(same) == (same, [])


@pytest.fixture
def query_flows():
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    common = dict(source="proxy", scheme="https", host="app.test", port=443, http_version="HTTP/1.1",
                  status_code=200, reason="OK", resp_headers=[], resp_body=b"ok", duration_ms=1.0)
    ids = {
        "get": db.insert_flow(conn, method="GET", path="/auth?user=bob&password=hunter2",
                              url="https://app.test/auth?user=bob&password=hunter2",
                              req_headers=[["Cookie", "sid=abc"]], req_body=b"", **common),
        "both": db.insert_flow(conn, method="POST", path="/reset?pwd=old1",
                               url="https://app.test/reset?pwd=old1",
                               req_headers=[["Content-Type", "application/x-www-form-urlencoded"]],
                               req_body=b"new_password=new1&user=bob", **common),
    }
    conn.commit()
    yield ids
    conn.execute("DELETE FROM flows")
    conn.commit()
    conn.close()


def _no_secret(obj) -> bool:
    text = json.dumps(obj, ensure_ascii=False)
    return not any(s in text for s in ("hunter2", "old1", "new1"))


@pytest.mark.parametrize("engine_masks", [True, False])
def test_get_flow_and_history_mask_the_url_query(mcp_agent, query_flows, monkeypatch, engine_masks):
    if not engine_masks:     # the MCP pass holds on its own, also against an engine that did not mask
        monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(mcp_agent.human))
    out = m.get_flow(query_flows["get"])
    assert _no_secret(out) and out["url"] == f"https://app.test/auth?user=bob&password={MASK}"
    assert out["request"].startswith(f"GET /auth?user=bob&password={MASK} HTTP/1.1")
    assert out["masked_fields"] == ["password"]
    part = m.get_flow(query_flows["get"], parts=["request_headers"])       # the url is always shown, so named
    assert _no_secret(part) and part["masked_fields"] == ["password"]
    both = m.get_flow(query_flows["both"])
    assert _no_secret(both) and both["masked_fields"] == ["new_password", "pwd"]
    assert m.get_flow(query_flows["both"], parts=["response_body"])["masked_fields"] == ["pwd"]
    rows = {r["id"]: r for r in m.get_history()}
    assert _no_secret(rows)
    assert rows[query_flows["get"]]["path"] == f"/auth?user=bob&password={MASK}"
    assert rows[query_flows["get"]]["masked_fields"] == ["password"]
    assert rows[query_flows["both"]]["masked_fields"] == ["pwd"]               # (the list shows no body)
    # History and the human's view keep the real values
    conn = db.connect()
    assert db.get_flow(conn, query_flows["get"])["url"].endswith("password=hunter2")
    conn.close()
    assert mcp_agent.human.get(f"/api/flows/{query_flows['get']}").json()["path"].endswith("password=hunter2")


def test_engine_names_url_query_fields_for_an_agent(mcp_agent, query_flows):
    one = mcp_agent.get(f"/api/flows/{query_flows['both']}").json()
    assert one["path"] == f"/reset?pwd={MASK}" and one["masked_fields"] == ["new_password", "pwd"]
    rows = {r["id"]: r for r in mcp_agent.get("/api/flows").json()["flows"]}
    assert rows[query_flows["get"]]["masked_fields"] == ["password"]
    assert "masked_fields" not in mcp_agent.human.get(f"/api/flows/{query_flows['get']}").json()


def test_ws_connection_path_query_is_masked(mcp_agent):
    conn = db.connect()
    conn.execute("DELETE FROM ws_messages")
    conn.execute("DELETE FROM ws_flows")
    db.ws_flow_start(conn, flow_id="ws-q", created_at=time.time(), host="app.test", port=443,
                     path="/ws?token=t1&password=hunter2", url="wss://app.test/ws?token=t1&password=hunter2")
    conn.commit()
    try:
        (row,) = [r for r in m.get_ws_messages() if r["flow_id"] == "ws-q"]
        assert row["path"] == f"/ws?token=t1&password={MASK}" and row["masked_fields"] == ["password"]
        assert _no_secret(row)
    finally:
        conn.execute("DELETE FROM ws_flows")
        conn.commit()
        conn.close()


# -- the same URL in a Referer / Location header -----------------------------------------------
@pytest.fixture
def header_flows():
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    common = dict(source="proxy", scheme="https", host="app.test", port=443, http_version="HTTP/1.1",
                  req_body=b"", resp_body=b"ok", duration_ms=1.0)
    ids = {
        # the page after a GET login form: the password is in the Referer only
        "referer": db.insert_flow(conn, method="GET", path="/home", url="https://app.test/home",
                                  req_headers=[["Referer", "https://app.test/auth?user=bob&password=hunter2"],
                                               ["Cookie", "sid=abc"]],
                                  status_code=200, reason="OK", resp_headers=[["Content-Type", "text/html"]],
                                  **common),
        # a redirect that carries it on: Location (relative) in the response
        "location": db.insert_flow(conn, method="GET", path="/go", url="https://app.test/go",
                                   req_headers=[["Cookie", "sid=abc"]], status_code=302, reason="Found",
                                   resp_headers=[["location", "/auth?pwd=old1&next=%2F"]], **common),
    }
    conn.commit()
    yield ids
    conn.execute("DELETE FROM flows")
    conn.commit()
    conn.close()


def test_mask_header_urls():
    from blackwall.agentpolicy import mask_header_urls
    hdrs = [["Referer", "https://app.test/a?password=hunter2&x=1"], ["X-Other", "/a?password=keep"]]
    out, names = mask_header_urls(hdrs)
    assert out == [["Referer", f"https://app.test/a?password={MASK}&x=1"], ["X-Other", "/a?password=keep"]]
    assert names == ["password"] and mask_header_urls(out) == (out, names)          # idempotent, names kept
    assert mask_header_urls([["Referer", "https://app.test/a?q=1"]]) == ([["Referer", "https://app.test/a?q=1"]], [])
    assert mask_header_urls(None) == (None, [])


@pytest.mark.parametrize("engine_masks", [True, False])
def test_get_flow_masks_referer_and_location(mcp_agent, header_flows, monkeypatch, engine_masks):
    if not engine_masks:     # the MCP pass holds on its own, also against an engine that did not mask
        monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(mcp_agent.human))
    ref = m.get_flow(header_flows["referer"])
    assert _no_secret(ref) and f"Referer: https://app.test/auth?user=bob&password={MASK}" in ref["request"]
    assert ref["masked_fields"] == ["password"]
    part = m.get_flow(header_flows["referer"], parts=["request_headers"])
    assert _no_secret(part) and part["masked_fields"] == ["password"]
    assert "masked_fields" not in m.get_flow(header_flows["referer"], parts=["response_body"])
    loc = m.get_flow(header_flows["location"])
    assert _no_secret(loc) and f"location: /auth?pwd={MASK}&next=%2F" in loc["response"]
    assert loc["masked_fields"] == ["pwd"]
    assert m.get_flow(header_flows["location"], parts=["response_headers"])["masked_fields"] == ["pwd"]
    # History and the human's view keep the real values
    human = mcp_agent.human.get(f"/api/flows/{header_flows['referer']}").json()
    assert "password=hunter2" in json.dumps(human) and "masked_fields" not in human


def test_engine_masks_referer_for_an_agent_and_search_is_no_oracle(mcp_agent, header_flows):
    one = mcp_agent.get(f"/api/flows/{header_flows['referer']}").json()
    assert _no_secret(one) and one["masked_fields"] == ["password"]
    assert one["req_headers"][0] == ["Referer", f"https://app.test/auth?user=bob&password={MASK}"]
    assert one["req_headers"][1] == ["Cookie", "sid=abc"]
    loc = mcp_agent.get(f"/api/flows/{header_flows['location']}").json()
    assert _no_secret(loc) and loc["masked_fields"] == ["pwd"]
    # a header search runs on what the agent is shown: the real value matches nothing, the masked one does
    assert mcp_agent.get("/api/flows", params={"body_q": "hunter2"}).json()["flows"] == []
    assert mcp_agent.get("/api/flows", params={"body_q": "pwd=old1"}).json()["flows"] == []
    hits = mcp_agent.get("/api/flows", params={"body_q": f"password={MASK}"}).json()["flows"]
    assert [f["id"] for f in hits] == [header_flows["referer"]]
    assert len(mcp_agent.human.get("/api/flows", params={"body_q": "hunter2"}).json()["flows"]) == 1
