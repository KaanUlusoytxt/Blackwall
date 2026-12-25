"""Agent browser traffic must not feed the shared cookie jar; MCP send_request / run_intruder
only use the jar when asked (use_jar) and report what it added."""
from __future__ import annotations

import pytest

from blackwall import addon, db, mcp_server, session
from test_agentbrowser_containment import AGENT_PORT, agent_port_env  # noqa: F401
from test_field_gaps import _scope, engine  # noqa: F401
from test_tool_options import _cookie_of, _jar


def _flow(agent: bool):
    from mitmproxy.proxy.mode_specs import ProxyMode
    from mitmproxy.test import tflow
    flow = tflow.tflow(resp=True)
    flow.request.host = "lab.example"
    flow.request.path = "/login"
    flow.response.headers["Set-Cookie"] = "sid=AAA; Path=/"
    port = AGENT_PORT if agent else 8080
    flow.client_conn.proxy_mode = ProxyMode.parse(f"regular@{port}" if agent else "regular")
    return flow


@pytest.mark.parametrize("agent,stored", [(True, False), (False, True)])
def test_only_the_normal_listener_feeds_the_jar(agent_port_env, monkeypatch, agent, stored):  # noqa: F811
    calls = []
    monkeypatch.setattr(session, "jar_store", lambda conn, host, path, sc: calls.append((host, sc)))
    cfg = {"session": {"cookie_jar": {"enabled": True, "from_proxy": True}}}
    a = addon.BlackwallAddon.__new__(addon.BlackwallAddon)
    a.conn = db.connect()           # (the check and the write are one transaction)
    a._update_cookie_jar(_flow(agent), cfg)
    a.conn.close()
    assert bool(calls) is stored


@pytest.fixture
def sender(engine, wire, monkeypatch):  # noqa: F811
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    _scope(scope_enabled=False, excluded_hosts=[])
    _jar(["repeater", "intruder"], [("session", "JAR"), ("lang", "en")])
    return wire


def test_send_request_does_not_use_the_jar_by_default(sender):
    res = mcp_server.send_request(sender.origin + "/p")
    assert _cookie_of(sender.requests[-1]) is None
    assert res["cookies_added_by_jar"] == [] and res["session_notes"] == []


def test_send_request_use_jar_adds_cookies_and_reports_them(sender):
    res = mcp_server.send_request(sender.origin + "/p", use_jar=True)
    assert sorted(_cookie_of(sender.requests[-1]).split("; ")) == ["lang=en", "session=JAR"]
    assert sorted(res["cookies_added_by_jar"]) == ["lang", "session"]
    assert any(n.startswith("cookie jar:") for n in res["session_notes"])


def test_send_request_typed_cookie_is_kept_with_use_jar(sender):
    res = mcp_server.send_request(sender.origin + "/p", headers={"Cookie": "session=MINE"}, use_jar=True)
    assert _cookie_of(sender.requests[-1]) in ("session=MINE; lang=en", "lang=en; session=MINE")
    assert res["cookies_added_by_jar"] == ["lang"]


def _intruder(sender, **kw):
    req = f"GET /i/§x§ HTTP/1.1\nHost: 127.0.0.1:{sender.port}\n\n"
    return mcp_server.run_intruder(req, [["a"]], target=f"http://127.0.0.1:{sender.port}", **kw)


def test_run_intruder_jar_off_by_default(sender):
    _intruder(sender)
    assert _cookie_of(sender.requests[-1]) is None
    res = _intruder(sender, use_jar=True)
    assert sorted(_cookie_of(sender.requests[-1]).split("; ")) == ["lang=en", "session=JAR"]
    assert res["results"][0]["session_notes"]
