"""get_ws_messages (read-only WebSocket view) and the compact get_history, end to end on the engine."""
from __future__ import annotations

import contextlib
import time

import pytest

from blackwall import agentpolicy, db
from blackwall import mcp_server as m
from blackwall.mcp_tools import engine as mcp_engine


@pytest.fixture
def mcp_agent(agent_api, monkeypatch):
    """The MCP tools talk to the real engine app with the agent token."""
    monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(agent_api))
    from blackwall import config     # an agent reads only flows of hosts in its strict scope (agent_api restores it)
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["*.test"]))
    return agent_api


@pytest.fixture
def ws_data():
    conn = db.connect()
    conn.execute("DELETE FROM ws_messages")
    conn.execute("DELETE FROM ws_flows")
    now = time.time()
    db.ws_flow_start(conn, flow_id="aaaa-1", created_at=now - 10, host="notes.test", port=443,
                     path="/socket.io/?EIO=4&transport=websocket" + "x" * 200, url="wss://notes.test/socket.io/")
    db.ws_flow_start(conn, flow_id="bbbb-2", created_at=now, host="other.test", port=443,
                     path="/ws", url="wss://other.test/ws")
    db.ws_flow_end(conn, flow_id="aaaa-1", closed_at=now, close_code=1000)
    db.ws_insert_message(conn, flow_id="aaaa-1", created_at=now - 9, direction="c2s", type="text",
                         content=b'42["join",{"note":"1"}]')
    db.ws_insert_message(conn, flow_id="aaaa-1", created_at=now - 8, direction="s2c", type="text",
                         content=b'42["unauthorizedAccess"]' + b" " + b"p" * 800)
    db.ws_insert_message(conn, flow_id="aaaa-1", created_at=now - 7, direction="s2c", type="binary",
                         content=b"\xff\xfe\x00\x01", injected=True)
    conn.commit()
    ids = [r[0] for r in conn.execute("SELECT id FROM ws_messages WHERE flow_id='aaaa-1' ORDER BY id")]
    conn.close()
    yield ids
    conn = db.connect()
    conn.execute("DELETE FROM ws_messages")
    conn.execute("DELETE FROM ws_flows")
    conn.commit()
    conn.close()


def test_ws_connection_list(mcp_agent, ws_data):
    rows = m.get_ws_messages()
    assert [r["flow_id"] for r in rows] == ["bbbb-2", "aaaa-1"]          # newest first
    a = rows[1]
    assert a["host"] == "notes.test" and a["state"] == "closed" and a["messages"] == 3
    assert a["last_message_at"] is not None and a["path"].endswith("...") and len(a["path"]) <= 103
    assert [r["flow_id"] for r in m.get_ws_messages(host="other.test")] == ["bbbb-2"]
    assert len(m.get_ws_messages(limit=1)) == 1


def test_ws_messages_clip_binary_after_id_and_q(mcp_agent, ws_data):
    first, second, third = ws_data
    msgs = m.get_ws_messages(flow_id="aaaa-1")
    assert [x["id"] for x in msgs] == ws_data
    assert msgs[0]["direction"] == "c2s" and msgs[0]["content"] == '42["join",{"note":"1"}]'
    assert "chars truncated" in msgs[1]["content"] and len(msgs[1]["content"]) < 700   # max_chars 500
    assert msgs[2]["content"] == "[binary 4 bytes, base64 omitted]" and msgs[2]["injected"] is True
    assert len(m.get_ws_messages(flow_id="aaaa-1", max_chars=0)[1]["content"]) > 800
    assert [x["id"] for x in m.get_ws_messages(flow_id="aaaa-1", after_id=first)] == [second, third]
    assert [x["id"] for x in m.get_ws_messages(flow_id="aaaa-1", limit=1)] == [first]
    assert [x["id"] for x in m.get_ws_messages(flow_id="aaaa-1", q="UNAUTHORIZED")] == [second]
    assert m.get_ws_messages(flow_id="aaaa-1", q="100%") == []                        # % is plain text
    assert m.get_ws_messages(flow_id="nope") == []


def test_agent_can_read_ws_but_not_inject(agent_api, ws_data):
    assert agent_api.get("/api/ws/flows").status_code == 200
    assert agent_api.get("/api/ws/flows/aaaa-1/messages").status_code == 200
    assert agentpolicy.route("GET", "/api/ws/flows") == ("get_ws_messages", False)
    assert agentpolicy.route("GET", "/api/ws/flows/aaaa-1/messages") == ("get_ws_messages", False)
    assert agentpolicy.route("GET", "/api/flows") == ("get_history", False)       # same class as get_history
    # nothing that writes to a WebSocket (or anything else under /api/ws) became reachable
    for method, path in [("POST", "/api/ws/inject"), ("GET", "/api/ws/inject/1"), ("POST", "/api/ws/flows"),
                         ("DELETE", "/api/ws/flows"), ("POST", "/api/ws/flows/aaaa-1/messages"),
                         ("POST", "/api/wsrep/open"), ("GET", "/api/ws/flows/aaaa-1/messages/x")]:
        assert agentpolicy.route(method, path) is None, (method, path)
    r = agent_api.post("/api/ws/inject", json={"flow_id": "bbbb-2", "direction": "c2s", "content_text": "x"})
    assert r.status_code in (401, 403)
    conn = db.connect()
    assert db.ws_pending_injects(conn) == []
    conn.close()


@pytest.fixture
def flows():
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    def add(method, host, path, scheme="https", port=443):
        return db.insert_flow(conn, source="proxy", method=method, scheme=scheme, host=host, port=port, path=path,
                              url=f"{scheme}://{host}{path}", http_version="HTTP/1.1", req_headers=[],
                              req_body=None, status_code=200, resp_body=b"ok", duration_ms=3.4)
    ids = {
        "a": add("GET", "app.test", "/api/notes"),
        "b": add("POST", "app.test", "/api/notes/1"),
        "c": add("GET", "cdn.test", "/static/app.js"),
        "d": add("GET", "app.test", "/q?" + "z" * 300),
        "e": add("GET", "lab.test", "/x", scheme="http", port=8080),
        "f": add("GET", "app.test", "/100%_done"),
    }
    conn.commit()
    conn.close()
    yield ids
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    conn.commit()
    conn.close()


def test_history_rows_are_compact(mcp_agent, flows):
    rows = {r["id"]: r for r in m.get_history()}
    assert all("url" not in r for r in rows.values())
    a = rows[flows["a"]]
    assert a["host"] == "app.test" and a["path"] == "/api/notes" and "scheme" not in a and "port" not in a
    assert "path_truncated" not in a
    e = rows[flows["e"]]
    assert e["scheme"] == "http" and e["port"] == 8080
    d = rows[flows["d"]]
    assert len(d["path"]) == 200 and d["path_truncated"] is True
    full = {r["id"]: r for r in m.get_history(max_path_chars=0)}
    assert len(full[flows["d"]]["path"]) > 300 and "path_truncated" not in full[flows["d"]]


def test_history_filters(mcp_agent, flows):
    ids = lambda **kw: {r["id"] for r in m.get_history(**kw)}  # noqa: E731
    assert ids(host="cdn.test") == {flows["c"]}
    assert ids(host="app") == set()                                                  # exact match only
    assert ids(method="post") == {flows["b"]}
    assert ids(after_id=flows["c"]) == {flows["d"], flows["e"], flows["f"]}
    assert flows["a"] not in ids(exclude=["/api/notes"]) and flows["b"] not in ids(exclude=["/api/notes"])
    assert ids(exclude=["/static", "/x"]) == {flows["a"], flows["b"], flows["d"], flows["f"]}
    assert ids(exclude=["100%_"]) == set(flows.values()) - {flows["f"]}              # % and _ are plain text
    assert ids(exclude=["10%0"]) == set(flows.values())
    assert len(m.get_history(limit=2, exclude=["/api"])) == 2                        # filtered in SQL: limit still fills
    assert len(m.get_history(limit=3, host="app.test", exclude=["/q?"])) == 3


def test_history_source_filters(mcp_agent, flows):
    conn = db.connect()
    extra = {src: db.insert_flow(conn, source=src, method="GET", scheme="https", host="app.test", port=443,
                                 path=f"/{src}", url=f"https://app.test/{src}", http_version="HTTP/1.1",
                                 req_headers=[], req_body=None, status_code=200, resp_body=b"ok")
             for src in ("authz", "repeater", "intruder")}
    conn.commit()
    conn.close()
    ids = lambda **kw: {r["id"] for r in m.get_history(**kw)}  # noqa: E731
    everything = set(flows.values()) | set(extra.values())
    assert ids() == everything                                                       # default unchanged
    assert ids(source="proxy") == set(flows.values())
    assert ids(source="authz") == {extra["authz"]}
    assert ids(exclude_sources=["authz"]) == everything - {extra["authz"]}
    assert ids(exclude_sources=["authz", "intruder", ""]) == everything - {extra["authz"], extra["intruder"]}
    assert ids(exclude_sources=[]) == everything
    assert ids(source="repeater", exclude_sources=["repeater"]) == set()
    assert ids(source="proxy", host="cdn.test") == {flows["c"]}


@pytest.mark.parametrize("bad", ["../inject", "a/../../flows/1", "x?y=1", "a b", ""])
def test_ws_flow_id_cannot_reshape_the_request_path(mcp_agent, ws_data, bad):
    with pytest.raises(ValueError):
        m.get_ws_messages(flow_id=bad)


def test_proxy_start_closes_ws_rows_left_open_by_a_previous_run(monkeypatch):
    """A WebSocket still 'open' from before the proxy started is closed (it cannot be live: its proxy is gone);
    one opened by this run, and already closed rows, are left alone."""
    import asyncio

    from blackwall import addon as addon_mod, netguard

    conn = db.connect()
    conn.execute("DELETE FROM ws_flows")
    t0 = time.time()
    db.ws_flow_start(conn, flow_id="old-open", created_at=t0 - 60, host="h.test", port=443, path="/ws", url="wss://h.test/ws")
    db.ws_flow_start(conn, flow_id="old-done", created_at=t0 - 60, host="h.test", port=443, path="/ws", url="wss://h.test/ws")
    db.ws_flow_end(conn, flow_id="old-done", closed_at=t0 - 30, close_code=1000, close_reason="bye")
    a = addon_mod.BlackwallAddon()
    db.ws_flow_start(conn, flow_id="this-run", created_at=time.time() + 1, host="h.test", port=443, path="/ws",
                     url="wss://h.test/ws")

    async def idle():
        return None
    monkeypatch.setattr(netguard, "guard_loop", lambda loop: None)
    monkeypatch.setattr(a, "_inject_loop", idle)
    monkeypatch.setattr(a, "_network_loop", idle)

    async def go():
        a.running()
        await asyncio.sleep(0)
    asyncio.run(go())
    rows = {r["flow_id"]: dict(r) for r in conn.execute("SELECT * FROM ws_flows")}
    conn.close()
    assert rows["old-open"]["state"] == "closed" and rows["old-open"]["close_reason"] == db.WS_STALE_REASON
    assert rows["old-open"]["closed_at"] >= t0
    assert rows["old-done"]["close_reason"] == "bye" and rows["old-done"]["closed_at"] == t0 - 30
    assert rows["this-run"]["state"] == "open"
