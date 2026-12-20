"""Agent browser: a navigation names the sub-resource hosts the agent listener refused (saha: a page whose
scripts / styles come from an out-of-scope CDN stayed blank and the tool said nothing). Fake CDP only."""
from __future__ import annotations

from blackwall import agentbrowser

from test_agentbrowser import FakeBrowser, fake  # noqa: F401  (fixture)


def _req(rid, url):
    return {"method": "Network.requestWillBeSent", "params": {"requestId": rid, "request": {"url": url}}}


def _fail(rid, err="net::ERR_TUNNEL_CONNECTION_FAILED"):
    return {"method": "Network.loadingFailed", "params": {"requestId": rid, "errorText": err}}


def _resp(rid, url, status=200, headers=None):
    return {"method": "Network.responseReceived",
            "params": {"requestId": rid, "response": {"url": url, "status": status, "headers": headers or {}}}}


def _blocks(host):
    return None if host.endswith("target.test") else "outside the strict scope"


def test_refused_tunnels_and_blocked_http_are_counted_per_host():
    evs = [_req("1", "https://cdn.example/app.js"), _fail("1"),
           _req("2", "https://cdn.example/app.css"), _fail("2"),
           _req("3", "http://fonts.example/f.woff"),
           _resp("3", "http://fonts.example/f.woff", 403, {"X-Blackwall": "blocked-out-of-scope"}),
           _req("4", "https://target.test/api"), _fail("4"),                  # in scope: an upstream failure
           _req("5", "https://other.example/x.js"), _fail("5", "net::ERR_ABORTED"),   # not a refusal
           _req("6", "https://other.example/y"), _resp("6", "https://other.example/y", 403)]  # site's own 403
    hosts, more = agentbrowser.blocked_hosts(evs, _blocks)
    assert hosts == [{"host": "cdn.example", "requests": 2}, {"host": "fonts.example", "requests": 1}]
    assert more == 0


def test_at_most_ten_hosts_and_the_rest_is_counted():
    evs = []
    for i in range(13):
        evs += [_req(str(i), f"https://h{i:02d}.example/s.js"), _fail(str(i))]
    hosts, more = agentbrowser.blocked_hosts(evs, _blocks)
    assert len(hosts) == agentbrowser.MAX_BLOCKED_HOSTS and more == 3


def test_nav_result_names_blocked_hosts_and_does_not_open_them(api, fake):  # noqa: F811
    from blackwall import config
    fake.nav_events = [_req("1", "https://cdn.example/app.js"), _fail("1")]
    r = api.post("/api/agent-browser/open", json={"name": "A", "url": "http://target.test/"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["blocked_hosts"] == [{"host": "cdn.example", "requests": 1}]
    assert "scope" in body["blocked_note"] and "pass-through" in body["blocked_note"]
    # the host is only named: scope and pass-through stay as they were
    cfg = config.load()
    assert "cdn.example" not in cfg.get("allowed_hosts", [])
    assert "cdn.example" not in str((cfg.get("network") or {}).get("passthrough", ""))
    fb = fake.instances[0]
    names = fb.names()
    # Network is on only around the navigation
    assert names.index("Network.enable") < names.index("Page.navigate") < names.index("Network.disable")
    fake.nav_events = []
    r = api.post("/api/agent-browser/nav", json={"name": "A", "url": "http://target.test/b"})
    assert r.status_code == 200 and "blocked_hosts" not in r.json() and "blocked_note" not in r.json()
