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
    monkeypatch.setattr(m, "_client", lambda: contextlib.nullcontext(agent_api))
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
