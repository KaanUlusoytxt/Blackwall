"""An agent cannot search for a password it is shown masked.

History keeps password values as sent; an agent reads them as "«masked»" (request body, client
WebSocket messages, URL query). Its searches (``body_q``, ``q``, ``path_prefix``, WebSocket ``q``)
must run on that masked text too, or the search answer becomes an oracle that recovers the
password one character at a time. A human (UI) search is unchanged.
"""
from __future__ import annotations

import time

import pytest

from blackwall import config, db

HOST = "mask.test"


@pytest.fixture
def flows(agent_api):
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=[HOST]))
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    common = dict(source="proxy", scheme="https", host=HOST, port=443, http_version="HTTP/1.1",
                  status_code=200, reason="OK", resp_headers=[], error=None, duration_ms=1.0)
    ids = {
        "form": db.insert_flow(conn, method="POST", path="/login", url=f"https://{HOST}/login",
                               req_headers=[["Content-Type", "application/x-www-form-urlencoded"]],
                               req_body=b"user=bob&password=hunter2", resp_body=b"welcome bob", **common),
        "json": db.insert_flow(conn, method="POST", path="/api/login", url=f"https://{HOST}/api/login",
                               req_headers=[["Content-Type", "application/json"]],
                               req_body=b'{"user":"bob","password":"hunter2"}', resp_body=b"{}", **common),
        "url": db.insert_flow(conn, method="GET", path="/auth?user=bob&password=hunter2",
                              url=f"https://{HOST}/auth?user=bob&password=hunter2",
                              req_headers=[], req_body=b"", resp_body=b"ok", **common),
    }
    conn.commit()
    conn.close()
    yield ids
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    conn.commit()
    conn.close()


def _ids(client, **params) -> list[int]:
    r = client.get("/api/flows", params=params)
    assert r.status_code == 200, r.text
    return sorted(f["id"] for f in r.json()["flows"])


@pytest.mark.parametrize("guess", ["password=hunter2", "password=h", "password=hunter3",
                                   '"password":"hunter2"', '"password":"h', "hunter2", "hunt"])
def test_agent_body_q_gives_no_oracle(agent_api, flows, guess):
    # right, partial and wrong guesses all get the same (empty) answer
    assert _ids(agent_api, body_q=guess) == []


def test_agent_body_q_still_matches_visible_text(agent_api, flows):
    assert _ids(agent_api, body_q="user=bob") == [flows["form"]]                 # request body, not masked part
    assert _ids(agent_api, body_q="password=«masked»") == [flows["form"]]        # what the agent is shown
    assert _ids(agent_api, body_q="welcome bob") == [flows["form"]]              # response body
    assert _ids(agent_api, body_q="application/json") == [flows["json"]]         # request header


def test_human_body_q_unchanged(agent_api, flows):
    assert _ids(agent_api.human, body_q="password=hunter2") == [flows["form"]]
    assert _ids(agent_api.human, body_q="hunter2") == sorted([flows["form"], flows["json"]])


@pytest.mark.parametrize("guess", ["password=hunter2", "password=h", "password=x", "hunter"])
def test_agent_url_q_and_path_prefix_give_no_oracle(agent_api, flows, guess):
    assert _ids(agent_api, q=guess) == []
    assert _ids(agent_api, path_prefix="/auth?user=bob&" + guess) == []


def test_agent_sees_url_password_masked(agent_api, flows):
    rows = {f["id"]: f for f in agent_api.get("/api/flows").json()["flows"]}
    row = rows[flows["url"]]
    assert "hunter2" not in row["url"] and "hunter2" not in row["path"]
    assert row["url"] == f"https://{HOST}/auth?user=bob&password=«masked»"
    one = agent_api.get(f"/api/flows/{flows['url']}").json()
    assert one["url"].endswith("password=«masked»") and one["path"] == "/auth?user=bob&password=«masked»"
    # still searchable by what it shows
    assert _ids(agent_api, q="user=bob") == [flows["url"]]
    assert _ids(agent_api, path_prefix="/auth?user=bob&password=«masked»") == [flows["url"]]


def test_human_url_unchanged(agent_api, flows):
    assert _ids(agent_api.human, q="password=hunter2") == [flows["url"]]
    one = agent_api.human.get(f"/api/flows/{flows['url']}").json()
    assert one["url"].endswith("password=hunter2")


def test_agent_paging_counts_masked_matches(agent_api, flows):
    # limit / offset / after_id page over the masked matches only
    assert _ids(agent_api, body_q="bob", limit=1) == [flows["json"]]             # newest first
    assert _ids(agent_api, body_q="bob", limit=1, offset=1) == [flows["form"]]
    assert _ids(agent_api, body_q="bob", after_id=flows["form"]) == [flows["json"]]


def test_mcp_get_flow_request_line_masked(agent_api, flows, monkeypatch):
    from blackwall import mcp_server
    from blackwall.mcp_tools import engine as mcp_engine
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(mcp_engine, "_client", lambda: _Ctx(agent_api))
    out = mcp_server.get_flow(flows["url"])
    assert "hunter2" not in out["request"] and "hunter2" not in out["url"]


class _Ctx:
    def __init__(self, client):
        self.client = client

    def __enter__(self):
        return self.client

    def __exit__(self, *exc):
        return False


@pytest.fixture
def ws(agent_api):
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=[HOST]))
    conn = db.connect()
    now = time.time()
    db.ws_flow_start(conn, flow_id="ws-mask", created_at=now, host=HOST, port=443, path="/ws",
                     url=f"wss://{HOST}/ws")
    db.ws_insert_message(conn, flow_id="ws-mask", created_at=now, direction="c2s", type="text",
                         content=b'{"password":"hunter2","op":"login"}')
    db.ws_insert_message(conn, flow_id="ws-mask", created_at=now, direction="s2c", type="text",
                         content=b'{"op":"welcome","hint":"hunter2"}')
    conn.commit()
    conn.close()
    yield "ws-mask"
    conn = db.connect()
    conn.execute("DELETE FROM ws_messages WHERE flow_id='ws-mask'")
    conn.execute("DELETE FROM ws_flows WHERE flow_id='ws-mask'")
    conn.commit()
    conn.close()


def _ws(client, flow_id, **params) -> list[str]:
    r = client.get(f"/api/ws/flows/{flow_id}/messages", params=params)
    assert r.status_code == 200, r.text
    return [m["direction"] for m in r.json()["messages"]]


@pytest.mark.parametrize("guess", ['"password":"hunter2"', '"password":"h', '"password":"x'])
def test_agent_ws_q_gives_no_oracle(agent_api, ws, guess):
    assert _ws(agent_api, ws, q=guess) == []


def test_agent_ws_q_visible_text(agent_api, ws):
    assert _ws(agent_api, ws, q='"op":"login"') == ["c2s"]
    assert _ws(agent_api, ws, q="«masked»") == ["c2s"]
    assert _ws(agent_api, ws, q="hunter2") == ["s2c"]        # server messages are not masked (shown as is)


def test_human_ws_q_unchanged(agent_api, ws):
    assert _ws(agent_api.human, ws, q='"password":"hunter2"') == ["c2s"]
