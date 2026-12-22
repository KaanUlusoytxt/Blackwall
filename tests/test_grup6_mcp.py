"""MCP layer: get_history after_id=0 is a real after_id; unknown tool arguments are refused."""
from __future__ import annotations

import asyncio

import httpx
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from blackwall import mcp_server as m
from blackwall.mcp_tools import engine as mcp_engine


@pytest.fixture
def engine(monkeypatch):
    """Fake engine behind ``_client()``; ``calls`` records the /api/flows query params."""
    calls: list = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(dict(req.url.params))
        return httpx.Response(200, json={"flows": [
            {"id": i, "method": "GET", "status_code": 200, "host": "app.test", "path": f"/p{i}",
             "source": "proxy", "resp_size": 1, "duration_ms": 1.0, "error": None, "scheme": "https",
             "port": 443} for i in (1, 2, 3)]})
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(mcp_engine, "_client", lambda: httpx.Client(base_url="http://engine", transport=transport))
    return calls


def _call(name, args):
    return asyncio.run(m.mcp.call_tool(name, args))


# -- get_history: after_id=0 ------------------------------------------------------------------------
def test_get_history_after_id_zero_is_sent_and_pages(engine):
    rows = m.get_history(after_id=0, limit=2)
    sent = engine[-1]
    assert sent["after_id"] == "0" and sent["limit"] == "3"        # the extra row that tells "more"
    assert [r["id"] for r in rows] == [1, 2] and rows[-1]["more"] is True


def test_get_history_without_after_id_is_unchanged(engine):
    rows = m.get_history(limit=2)
    assert "after_id" not in engine[-1] and engine[-1]["limit"] == "2"
    assert all("more" not in r for r in rows)


# -- unknown arguments ------------------------------------------------------------------------------
def test_unknown_argument_is_an_error_naming_it_and_the_valid_ones(engine):
    with pytest.raises(ToolError) as exc:
        _call("get_history", {"limit": 2, "max_requests": 5})
    text = str(exc.value)
    assert "max_requests" in text and "after_id" in text and "exclude_sources" in text
    assert engine == []                                            # the tool did not run


def test_known_arguments_still_work_through_the_mcp_layer(engine):
    _call("get_history", {"limit": 2, "after_id": 0})
    assert engine[-1]["after_id"] == "0"


def test_json_string_arguments_still_kept_and_parsed():
    meta = m.mcp._tool_manager.get_tool("run_authz").fn_metadata
    got = meta.pre_parse_json({"low_headers": '{"a": 1}', "flow_ids": "[1, 2]"})
    assert got == {"low_headers": '{"a": 1}', "flow_ids": [1, 2]}


@pytest.mark.parametrize("bad", ["../flows/1", "abc/../../x", "a?b=1", "a#b", "%2e%2e", "", "x" * 65, "a b"])
def test_get_authz_job_refuses_a_job_id_that_is_not_one(monkeypatch, bad):
    """get_authz_job put job_id into the URL path unchecked (`../flows/1` reached another engine route); the
    other job tools check it with _job_id_ok. Nothing is requested for such an id."""
    def no_client(*a, **k):
        raise AssertionError("no engine request for a bad job_id")
    monkeypatch.setattr(mcp_engine, "_client", no_client)
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    with pytest.raises(ValueError, match="job_id"):
        m.get_authz_job(bad)
