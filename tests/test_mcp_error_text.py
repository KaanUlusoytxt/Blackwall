"""MCP SDK 2.x masks non-ToolError exceptions as "Error executing tool <name>".

Blackwall's refusals (scope, pending approval, budget, bad argument) must reach the model
with their reason; real crashes must stay masked.
"""
from __future__ import annotations

import asyncio

import pytest
from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError

from blackwall import mcp_server as m
from blackwall.mcp_tools import engine as mcp_engine


def _call(name: str, args: dict):
    return asyncio.run(m.mcp.call_tool(name, args))


def test_refusal_reason_reaches_the_model(monkeypatch):
    def refuse(*a, **kw):
        raise RuntimeError("Host out of scope: example.com")
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", refuse)
    with pytest.raises(ToolError) as ei:
        _call("send_request", {"url": "https://example.com/"})
    assert not isinstance(ei.value, UnexpectedToolError)
    assert "Host out of scope: example.com" in str(ei.value)


def test_argument_error_text_is_kept():
    with pytest.raises(ToolError) as ei:
        _call("send_request", {"url": "https://example.com/", "body": "a", "body_base64": "YQ=="})
    assert "give body or body_base64, not both" in str(ei.value)


def test_crash_stays_masked(monkeypatch):
    def crash(*a, **kw):
        raise KeyError("secret-internal-detail")
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", crash)
    with pytest.raises(UnexpectedToolError) as ei:
        _call("send_request", {"url": "https://example.com/"})
    assert "secret-internal-detail" not in str(ei.value)
