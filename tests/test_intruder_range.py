"""run_intruder's numeric-range payload source (an alternative to a typed-out list), and its budget
accounting (agentpolicy._plan_intruder goes through the same engine spec path as a list payload)."""
from __future__ import annotations

import pytest

from blackwall import agentpolicy, config, mcp_server
from test_field_gaps import _scope, engine  # noqa: F401


def test_payload_sources_plain_list_is_unchanged():
    sets, specs = mcp_server._payload_sources([["a", "b", "c"]])
    assert sets == [["a", "b", "c"]] and specs is None


def test_payload_sources_range_expands_to_a_numbers_spec():
    sets, specs = mcp_server._payload_sources([{"range": [1, 5]}])
    assert sets == [] and specs == [{"type": "numbers", "from": 1, "to": 5, "step": 1}]


def test_payload_sources_range_with_step():
    _, specs = mcp_server._payload_sources([{"range": [0, 100, 10]}])
    assert specs == [{"type": "numbers", "from": 0, "to": 100, "step": 10}]


def test_payload_sources_mixes_list_and_range_positions():
    _, specs = mcp_server._payload_sources([["admin", "carlos"], {"range": [1, 3]}])
    assert specs == [
        {"type": "list", "items": ["admin", "carlos"]},
        {"type": "numbers", "from": 1, "to": 3, "step": 1},
    ]


def test_payload_sources_range_is_capped():
    with pytest.raises(ValueError, match="limit is 2000"):
        mcp_server._payload_sources([{"range": [1, 100000]}])


def test_payload_sources_range_rejects_bad_shapes():
    for bad in ({"range": [1]}, {"range": ["a", 2]}, {"range": [1, 2, 0]}, {"range": [1, 2], "x": 1}, {}):
        with pytest.raises(ValueError):
            mcp_server._payload_sources([bad])
    with pytest.raises(ValueError, match="empty"):
        mcp_server._payload_sources([{"range": [10, 1, 1]}])      # wrong-signed step: no values
    with pytest.raises(ValueError):
        mcp_server._payload_sources([])


def test_run_intruder_sweeps_a_numeric_range(engine, wire, monkeypatch):  # noqa: F811
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    _scope(scope_enabled=False, excluded_hosts=[])
    req = f"GET /id/§x§ HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\n"
    res = mcp_server.run_intruder(req, [{"range": [1, 5]}], target=wire.origin, concurrency=5)
    assert [r["payloads"] for r in res["results"]] == [["1"], ["2"], ["3"], ["4"], ["5"]]
    sent = sorted(q.split(b"\r\n", 1)[0] for q in wire.requests)
    assert sent == [f"GET /id/{i} HTTP/1.1".encode() for i in range(1, 6)]


def test_run_intruder_range_charges_the_agent_budget_like_a_list(engine, wire, monkeypatch):  # noqa: F811
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    _scope(scope_enabled=False, excluded_hosts=[])
    before = dict(config.load())
    try:
        config.save(dict(before, scope_enabled=False, excluded_hosts=[]))
        req = f"GET /id/§x§ HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\n"
        from fastapi.testclient import TestClient
        from blackwall.web import app as webapp
        client = TestClient(webapp.app)
        client.headers.update({"X-Blackwall-Agent": "agent-token"})
        body = {"request_text": req, "scheme": "http", "host": "127.0.0.1", "port": wire.port,
                "payload_specs": [{"type": "numbers", "from": 1, "to": 500}]}
        cost, facts, summ = agentpolicy._plan_intruder(_body_model(body))
        assert cost == 500 and summ["payload_count"] == 500
    finally:
        config.save(before)


def _body_model(body: dict):
    from blackwall.web.app import IntruderStart
    return IntruderStart(**body)


def test_sniper_refuses_before_building_when_positions_times_values_is_too_large():
    from blackwall import tools
    lst = ["x"] * 6000
    with pytest.raises(ValueError, match="sniper would produce 12000"):
        tools.build_cases("sniper", ["a", "b"], [lst], 10_000)
    assert len(tools.build_cases("sniper", ["a", "b"], [["1", "2"]], 10_000)) == 4


def test_the_engine_caps_an_agents_numeric_range_at_2000(engine):  # noqa: F811
    from blackwall.web.app import IntruderStart
    req = "GET /id/§x§ HTTP/1.1\nHost: 127.0.0.1\n\n"
    ok = IntruderStart(request_text=req, host="127.0.0.1", scheme="http", port=80,
                       payload_specs=[{"type": "numbers", "from": 1, "to": 2000}])
    assert agentpolicy._plan_intruder(ok)[0] == 2000
    big = IntruderStart(request_text=req, host="127.0.0.1", scheme="http", port=80,
                        payload_specs=[{"type": "numbers", "from": 1, "to": 2001}])
    with pytest.raises(agentpolicy.BadArgs, match="at most 2000"):
        agentpolicy._plan_intruder(big)


def test_no_mcp_tool_description_has_escalation_wording():
    import asyncio
    tools_ = asyncio.run(mcp_server.mcp.list_tools())
    assert tools_
    for t in tools_:
        text = f"{t.name} {t.description or ''}".lower()
        for bad in ("maximum impact", "max impact", "escalat", "extract data", "exploiting the bug", "keep exploiting",
                    "exploit further"):
            assert bad not in text, (t.name, bad)
