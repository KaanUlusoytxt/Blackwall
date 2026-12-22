"""Old bugs noticed while web/app.py and mcp_server.py were split into modules: run_authz and the MCP allow-list."""
from __future__ import annotations

import contextlib
import uuid

import pytest

from blackwall import config, db, mcp_server
from blackwall.mcp_tools import engine as mcp_engine


def _add(host, path, *, url_host=None, port=80):
    conn = db.connect()
    try:
        return db.insert_flow(conn, source="proxy", method="GET", scheme="http", host=host, port=port, path=path,
                              url=f"http://{url_host or host}:{port}{path}", http_version="HTTP/1.1",
                              req_headers=[("Host", f"{url_host or host}:{port}"), ("Cookie", "s=owner")], req_body=None, status_code=200,
                              reason="OK", resp_headers=[], resp_body=b"ok")
    finally:
        conn.close()


# -- run_authz and the MCP server's own allow-list ------------------------------------------------------
@pytest.fixture
def mcp(agent_api, monkeypatch):
    """The MCP tools against the real API as the agent. The engine's scope is wider than BLACKWALL_ALLOWED_HOSTS."""
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1", "localtest.example"]))
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(agent_api))
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "localtest.example")
    yield mcp_server
    config.save(before)


def test_host_mode_authz_never_replays_a_flow_whose_url_names_another_host(mcp, wire):
    """The proxy stores the connected host in ``host`` and the Host header's name in ``url``. run_authz checks the
    ``host`` it is given, the replay goes to the URL: such a flow reached a host outside the MCP allow-list."""
    prefix = f"/w{uuid.uuid4().hex[:8]}/"
    _add("localtest.example", prefix + "other", url_host="127.0.0.1", port=wire.port)
    with contextlib.suppress(RuntimeError):         # nothing left to test
        mcp.run_authz(host="localtest.example", path_prefix=prefix, max_wait=10)
    assert wire.requests == []


def test_host_mode_authz_keeps_the_flows_of_the_host():
    from blackwall.web.authz_routes import authz_selection
    prefix = f"/w{uuid.uuid4().hex[:8]}/"
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1", "localtest.example"]))
    mine = _add("localtest.example", prefix + "mine")
    other = _add("localtest.example", prefix + "other", url_host="127.0.0.1")
    conn = db.connect()
    try:
        def ids(agent):
            sel = authz_selection(conn, [], "localtest.example", prefix, False, 50, agent)
            return {f for f, _b in sel["bases"]}
        assert ids(True) == {mine}
        assert ids(False) == {mine, other}       # a human's selection is unchanged
    finally:
        conn.close()
        config.save(before)


def test_run_authz_refuses_more_flow_ids_than_the_engine_tests(mcp, monkeypatch):
    """The engine reads the first 500 ids only; the rest were dropped without a word."""
    def no_client():
        raise AssertionError("nothing is requested for a list that is too long")
    monkeypatch.setattr(mcp_engine, "_client", no_client)
    with pytest.raises(ValueError, match="at most 500 flow_ids per call, got 501"):
        mcp.run_authz(flow_ids=list(range(1, 502)))
