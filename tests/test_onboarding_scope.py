"""mitmproxy's CA page (http://mitm.it) is answered inside the proxy by its onboarding addon, which runs
before Blackwall's; the scope check must not replace that local answer with a 403 (README "First use")."""
import asyncio

import pytest
from mitmproxy import http
from mitmproxy.addons import onboarding
from mitmproxy.proxy.mode_specs import ProxyMode
from mitmproxy.test import taddons, tflow

from blackwall import addon, config

AGENT_PORT = 18083


@pytest.fixture
def scoped(monkeypatch):
    monkeypatch.setenv("AGENT_PROXY_PORT", str(AGENT_PORT))
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["target.test"]))
    yield
    config.save(before)


def _run(host: str, answered: bool, agent: bool = False):
    flow = tflow.tflow()
    flow.request.host = host
    flow.request.headers["Host"] = host
    flow.client_conn.proxy_mode = ProxyMode.parse(f"regular@{AGENT_PORT}" if agent else "regular")
    if answered:      # what the onboarding addon (earlier in the chain) leaves on the flow
        flow.response = http.Response.make(200, b"mitmproxy CA page", {"Content-Type": "text/html"})
    a = addon.BlackwallAddon.__new__(addon.BlackwallAddon)
    a.held, a.live_ws = {}, {}
    with taddons.context(onboarding.Onboarding()):
        asyncio.run(a.request(flow))
    return flow


def test_ca_page_answered_by_onboarding_is_not_blocked(scoped):
    f = _run("mitm.it", answered=True)
    assert f.response.status_code == 200 and f.response.content == b"mitmproxy CA page"
    assert not f.metadata.get("blackwall_blocked")


def test_mitm_it_not_answered_locally_still_needs_scope(scoped):
    f = _run("mitm.it", answered=False)
    assert f.response.status_code == 403 and f.metadata["blackwall_blocked"]


def test_other_out_of_scope_host_with_a_response_is_still_blocked(scoped):
    f = _run("elsewhere.test", answered=True)
    assert f.response.status_code == 403 and f.metadata["blackwall_blocked"]


def test_agent_listener_gets_no_exemption(scoped):
    f = _run("mitm.it", answered=True, agent=True)
    assert f.response.status_code == 403 and f.metadata["blackwall_blocked"]
