"""Security gaps guvenlik-1 / -4 / -5:

1. ``unsafe_methods: ask`` is enforced on the agent proxy listener as a refusal (like ``deny``).
4. An agent reads stored flows (History, WebSocket) only of hosts in its strict scope.
5. An agent reading a flow from the engine directly gets password values masked; the human does not.
"""
from __future__ import annotations

import asyncio
import contextlib
import time

import pytest

from blackwall import config, db
from blackwall import mcp_server as m
from blackwall.mcp_tools import engine as mcp_engine

AGENT_PORT = 18082


# ----- guvenlik-1: agent listener, unsafe_methods = ask --------------------------------------------
def _addon_request(method: str, agent: bool, policy, headers=None):
    from mitmproxy.proxy.mode_specs import ProxyMode
    from mitmproxy.test import tflow
    from blackwall import addon
    flow = tflow.tflow()
    flow.request.host = "target.test"
    flow.request.headers["Host"] = "target.test"
    flow.client_conn.sni = "target.test"   # tflow\'s TLS client says SNI "address"
    flow.request.method = method
    for k, v in (headers or {}).items():
        flow.request.headers[k] = v
    flow.client_conn.proxy_mode = ProxyMode.parse(f"regular@{AGENT_PORT}" if agent else "regular")
    before = dict(config.load())
    cfg = dict(before, scope_enabled=True, allowed_hosts=["target.test"])
    cfg.pop("agent_policy", None)
    if policy is not None:
        cfg["agent_policy"] = {"approval": {"unsafe_methods": policy}}
    config.save(cfg)
    try:
        a = addon.BlackwallAddon.__new__(addon.BlackwallAddon)
        a.held, a.live_ws = {}, {}
        asyncio.run(a.request(flow))
    finally:
        config.save(before)
    return flow


@pytest.fixture
def agent_listener(monkeypatch):
    monkeypatch.setenv("AGENT_PROXY_PORT", str(AGENT_PORT))


@pytest.mark.parametrize("method", ["DELETE", "PUT", "PATCH"])
def test_ask_refuses_state_changing_methods_on_the_agent_listener(agent_listener, method):
    f = _addon_request(method, True, "ask")
    assert f.response is not None and f.response.status_code == 403 and f.metadata["blackwall_blocked"]
    assert "send_request" in f.response.text and method in f.response.text


def test_ask_refuses_method_override_on_the_agent_listener(agent_listener):
    f = _addon_request("POST", True, "ask", {"X-HTTP-Method-Override": "PUT"})
    assert f.response is not None and f.response.status_code == 403 and "send_request" in f.response.text


def test_ask_default_allow_and_human_listener_unchanged(agent_listener):
    assert _addon_request("DELETE", True, "allow").response is None
    f = _addon_request("DELETE", True, None)                             # no agent_policy: default ask, refused here
    assert f.response.status_code == 403 and "send_request" in f.response.text
    assert _addon_request("DELETE", False, None).response is None
    assert _addon_request("DELETE", False, "ask").response is None      # the human's own listener
    assert _addon_request("DELETE", False, "deny").response is None
    assert _addon_request("GET", True, "ask").response is None
    assert _addon_request("POST", True, "ask").response is None
    f = _addon_request("DELETE", True, "deny")                           # deny: refused, no send_request hint
    assert f.response.status_code == 403 and "send_request" not in f.response.text


# ----- shared data for -4 / -5 ----------------------------------------------------------------------
@pytest.fixture
def data():
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    conn.execute("DELETE FROM ws_messages")
    conn.execute("DELETE FROM ws_flows")
    conn.commit()

    def add(host, body=b'{"note":"hi"}'):
        return db.insert_flow(conn, source="proxy", method="POST", scheme="https", host=host, port=443,
                              path="/login", url=f"https://{host}/login", http_version="HTTP/1.1",
                              req_headers=[["Content-Type", "application/json"], ["Cookie", f"sid=secret-{host}"]],
                              req_body=body, status_code=200, reason="OK", resp_headers=[],
                              resp_body=b"ok", error=None, duration_ms=1.0)
    ids = {"in": add("in.test"), "out": add("out.test"),
           "pw": add("in.test", b'{"user":"bob","password":"hunter2"}')}
    now = time.time()
    for fid, host in (("ws-in", "in.test"), ("ws-out", "out.test")):
        db.ws_flow_start(conn, flow_id=fid, created_at=now, host=host, port=443, path="/ws", url=f"wss://{host}/ws")
        db.ws_insert_message(conn, flow_id=fid, created_at=now, direction="c2s", type="text",
                          content=b'{"password":"hunter2","op":"login"}')
    conn.commit()
    yield ids
    conn.execute("DELETE FROM flows")
    conn.execute("DELETE FROM ws_messages")
    conn.execute("DELETE FROM ws_flows")
    conn.commit()
    conn.close()


def _scope(hosts):
    config.save(dict(config.load(), scope_enabled=bool(hosts), allowed_hosts=list(hosts)))


# ----- guvenlik-4: agent reads only in-scope flows ------------------------------------------------
def test_agent_history_lists_only_in_scope_hosts(agent_api, data):
    _scope(["in.test"])
    hosts = {f["host"] for f in agent_api.get("/api/flows").json()["flows"]}
    assert hosts == {"in.test"}
    assert agent_api.get("/api/flows", params={"q": "out.test"}).json()["flows"] == []
    assert agent_api.get("/api/flows", params={"host": "out.test"}).json()["flows"] == []
    assert {f["host"] for f in agent_api.get("/api/flows", params={"scope_only": True}).json()["flows"]} == {"in.test"}
    # the human sees everything, as before
    assert {f["host"] for f in agent_api.human.get("/api/flows").json()["flows"]} == {"in.test", "out.test"}


def test_agent_cannot_read_an_out_of_scope_flow(agent_api, data):
    _scope(["in.test"])
    r = agent_api.get(f"/api/flows/{data['out']}")
    assert r.status_code == 404 and "secret-out.test" not in r.text
    assert agent_api.get(f"/api/flows/{data['in']}").status_code == 200
    h = agent_api.human.get(f"/api/flows/{data['out']}")
    assert h.status_code == 200 and ["Cookie", "sid=secret-out.test"] in h.json()["req_headers"]


def test_no_scope_means_nothing_for_the_agent(agent_api, data):
    _scope([])
    assert agent_api.get("/api/flows").json()["flows"] == []
    assert agent_api.get(f"/api/flows/{data['in']}").status_code == 404
    assert agent_api.get("/api/ws/flows").json()["flows"] == []
    assert len(agent_api.human.get("/api/flows").json()["flows"]) == 3


def test_agent_ws_reads_only_in_scope_connections(agent_api, data):
    _scope(["in.test"])
    assert [f["flow_id"] for f in agent_api.get("/api/ws/flows").json()["flows"]] == ["ws-in"]
    assert agent_api.get("/api/ws/flows/ws-out/messages").json()["messages"] == []
    assert len(agent_api.get("/api/ws/flows/ws-in/messages").json()["messages"]) == 1
    assert {f["flow_id"] for f in agent_api.human.get("/api/ws/flows").json()["flows"]} == {"ws-in", "ws-out"}
    assert len(agent_api.human.get("/api/ws/flows/ws-out/messages").json()["messages"]) == 1


def test_mcp_get_flow_of_an_out_of_scope_flow_is_404(agent_api, data, monkeypatch):
    _scope(["in.test"])
    monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(agent_api))
    with pytest.raises(Exception) as exc:
        m.get_flow(data["out"])
    assert "404" in str(exc.value)


# ----- guvenlik-5: masking in the engine for agent callers -----------------------------------------
def test_engine_masks_passwords_for_the_agent_only(agent_api, data):
    _scope(["in.test"])
    a = agent_api.get(f"/api/flows/{data['pw']}").json()
    assert "hunter2" not in a["req_body"]["text"] and a["req_body"]["text"].count(m.MASK) == 1
    assert a["masked_fields"] == ["password"]
    assert ["Cookie", "sid=secret-in.test"] in a["req_headers"]         # session material is not masked
    h = agent_api.human.get(f"/api/flows/{data['pw']}").json()
    assert h["req_body"]["text"] == '{"user":"bob","password":"hunter2"}' and "masked_fields" not in h
    plain = agent_api.get(f"/api/flows/{data['in']}").json()          # no password: unchanged
    assert plain["req_body"]["text"] == '{"note":"hi"}' and "masked_fields" not in plain
    # the stored flow keeps the real value (Repeater / proof replays use it)
    conn = db.connect()
    try:
        assert b"hunter2" in db.get_flow_raw(conn, data["pw"])["req_body"]
    finally:
        conn.close()


def test_engine_masks_ws_c2s_for_the_agent_only(agent_api, data):
    _scope(["in.test"])
    msg = agent_api.get("/api/ws/flows/ws-in/messages").json()["messages"][0]
    assert "hunter2" not in msg["content"]["text"] and msg["masked_fields"] == ["password"]
    hmsg = agent_api.human.get("/api/ws/flows/ws-in/messages").json()["messages"][0]
    assert "hunter2" in hmsg["content"]["text"] and "masked_fields" not in hmsg


def test_mcp_output_shape_unchanged_with_engine_masking(agent_api, data, monkeypatch):
    _scope(["in.test"])
    monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(agent_api))
    out = m.get_flow(data["pw"])
    assert set(out) == {"id", "url", "status", "request", "response", "masked_fields"}
    assert out["masked_fields"] == ["password"]
    assert out["request"].endswith('{"user":"bob","password":"' + m.MASK + '"}')
    part = m.get_flow(data["pw"], parts=["request_body"])
    assert part["request_body"] == '{"user":"bob","password":"' + m.MASK + '"}' and part["masked_fields"] == ["password"]
    ws = m.get_ws_messages(flow_id="ws-in")
    assert ws[0]["masked_fields"] == ["password"] and "hunter2" not in ws[0]["content"]


def test_masking_is_idempotent():
    from blackwall import agentpolicy
    for body in ('{"password":"x","a":1}', "user=bob&password=x", '42["login",{"password":"x"}]'):
        once, f1 = agentpolicy.mask_passwords(body)
        twice, f2 = agentpolicy.mask_passwords(once)
        assert twice == once and f1 == f2 == ["password"]
