"""Recon: passive subdomain discovery (mocked sources) and bulk host probing (local servers)."""
from __future__ import annotations

import asyncio
import json
import time

import httpx
import pytest

from blackwall import config, ratelimit, recon
from conftest import _free_port

CRT = [
    {"name_value": "www.example.com\n*.api.example.com", "common_name": "www.example.com"},
    {"name_value": "EXAMPLE.com", "common_name": "example.com"},
    {"name_value": "mail.example.com\nuser@example.com", "common_name": "mail.example.com"},
    {"name_value": "www.example.com", "common_name": "www.example.com"},
    {"name_value": "evil.com\nnotexample.com\nx.notexample.com", "common_name": "evil.com"},
]


def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_normalize_names():
    got = recon.normalize_names(["*.A.example.com", "a.example.com.", "example.com", "x.notexample.com",
                                 "evil.com", "me@example.com", "", "b.example.com\nc.example.com"], "example.com")
    assert got == ["a.example.com", "b.example.com", "c.example.com", "example.com"]


def test_clean_domain():
    assert recon.clean_domain(" HTTPS://Example.COM/x ") == "example.com"
    assert recon.clean_domain("*.example.com") == "example.com"
    for bad in ("", "localhost", "1.2.3.4", "a b.com", "exa_mple.com/../x"):
        with pytest.raises(recon.ReconError):
            recon.clean_domain(bad)


def test_subdomains_parses_dedupes_and_never_leaves_the_sources():
    hosts_seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        hosts_seen.append(req.url.host)
        if req.url.host == "crt.sh":
            assert req.url.params["q"] == "%.example.com" and req.url.params["output"] == "json"
            return httpx.Response(200, json=CRT)
        return httpx.Response(200, text="ftp.example.com,1.2.3.4\nwww.example.com,1.2.3.5\nother.org,9.9.9.9\n")

    res = asyncio.run(recon.subdomains("Example.com", client=_client(handler), backoff=0))
    assert res["hosts"] == ["api.example.com", "example.com", "ftp.example.com", "mail.example.com", "www.example.com"]
    assert res["sources"] == {"crtsh": {"count": 4}, "hackertarget": {"count": 2}}
    assert set(hosts_seen) == {"crt.sh", "api.hackertarget.com"}      # the target itself is never contacted


def test_subdomains_retries_flaky_crtsh():
    calls = {"n": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host != "crt.sh":
            return httpx.Response(200, text="error check your search parameter")
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(503, text="busy")
        if calls["n"] == 2:
            return httpx.Response(200, text="<html><body>Gateway timeout</body></html>")
        return httpx.Response(200, content=json.dumps(CRT))

    res = asyncio.run(recon.subdomains("example.com", client=_client(handler), backoff=0))
    assert calls["n"] == 3
    assert "www.example.com" in res["hosts"] and res["sources"]["crtsh"]["count"] == 4
    assert "error" in res["sources"]["hackertarget"]          # one source failing is reported, not fatal


def test_subdomains_all_sources_down():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "crt.sh":
            raise httpx.ConnectTimeout("slow", request=req)
        return httpx.Response(404, text="nope")

    res = asyncio.run(recon.subdomains("example.com", client=_client(handler), retries=2, backoff=0))
    assert res["hosts"] == [] and all("error" in s for s in res["sources"].values())


def _wait(api, kind, job_id, timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        st = api.get(f"/api/recon/{kind}/{job_id}").json()
        if st["state"] != "running":
            return st
        time.sleep(0.05)
    raise AssertionError("recon job did not finish")


def _probe(api, hosts, **kw):
    kw.setdefault("rps", 0)
    kw.setdefault("timeout", 2)      # the plain test server never answers a TLS hello
    r = api.post("/api/recon/probe", json={"hosts": hosts, **kw})
    assert r.status_code == 200, r.text
    return _wait(api, "probe", r.json()["job_id"])


def _history(api):
    return api.get("/api/flows", params={"sources": "probe", "limit": 1000}).json()["flows"]


@pytest.fixture
def probe_scope():
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1", "*.invalid"], excluded_hosts=[],
                     global_headers=[{"name": "X-Researcher", "value": "bw-test", "enabled": True}]))
    ratelimit.reset()
    yield
    config.save(before)
    ratelimit.reset()


def _resp(body: bytes, status="200 OK", extra=""):
    return (f"HTTP/1.1 {status}\r\nContent-Type: text/html\r\nServer: bw-test/1.0\r\n{extra}"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body


def test_probe_extracts_fields_and_stores_history(api, wire, probe_scope):
    wire.responses[b"GET / "] = _resp(b"<html><head><TITLE>\n  Admin &amp; Co \n</TITLE></head></html>",
                                      extra="Set-Cookie: a=b\r\n")
    before = len(_history(api))
    st = _probe(api, [f"127.0.0.1:{wire.port}"])
    assert st["state"] == "done" and st["live"] == 1 and st["done"] == 1
    row = st["rows"][0]
    assert (row["status"], row["scheme"], row["server"], row["title"]) == (200, "http", "bw-test/1.0", "Admin & Co")
    assert row["length"] == len(b"<html><head><TITLE>\n  Admin &amp; Co \n</TITLE></head></html>")
    assert row["error"] == "" and row["time_ms"] is not None and row["ips"] == ["127.0.0.1"]
    # global researcher header on the wire; request stored in History tagged `probe`
    # (the TLS try on the plain port is recorded too, sometimes after the request)
    sent = [r for r in wire.requests if r.startswith(b"GET / ")]
    assert len(sent) == 1 and b"x-researcher: bw-test" in sent[0].lower()
    flows = _history(api)
    assert len(flows) > before
    assert any(f["status_code"] == 200 and f["source"] == "probe" for f in flows)


def test_probe_scheme_fallback_records_failed_https(api, wire, probe_scope):
    st = _probe(api, [f"127.0.0.1:{wire.port}"], schemes=["https", "http"])
    row = st["rows"][0]
    assert row["scheme"] == "http" and row["status"] == 200 and row["error"] == ""
    errs = [f for f in _history(api) if f["url"].startswith(f"https://127.0.0.1:{wire.port}") and f["error"]]
    assert errs                                           # the failed TLS attempt is in History too


def test_probe_out_of_scope_is_skipped_never_contacted(api, wire, probe_scope):
    st = _probe(api, [f"localhost:{wire.port}", f"127.0.0.1:{wire.port}"])
    by = {r["host"]: r for r in st["rows"]}
    assert by[f"localhost:{wire.port}"]["skipped"] == "out of scope" and by[f"localhost:{wire.port}"]["status"] is None
    assert by[f"127.0.0.1:{wire.port}"]["status"] == 200
    assert st["skipped"] == [f"localhost:{wire.port}"]
    assert not any(b"localhost" in q for q in wire.requests)   # the out-of-scope host was never contacted
    assert not any("localhost" in f["url"] for f in _history(api))


def test_probe_location_no_redirect_by_default_and_follow(api, wire, probe_scope):
    wire.responses[b"GET / "] = _resp(b"", "302 Found", "Location: /landing\r\n")
    wire.responses[b"GET /landing"] = _resp(b"<title>Landing</title>")
    host = f"127.0.0.1:{wire.port}"
    st = _probe(api, [host])
    r = st["rows"][0]
    assert (r["status"], r["location"], r["title"]) == (302, "/landing", "")
    assert not any(b"GET /landing" in q for q in wire.requests)
    st = _probe(api, [host], follow_redirects=True)
    r = st["rows"][0]
    assert (r["status"], r["title"]) == (200, "Landing") and r["url"].endswith("/landing")


def test_probe_errors_dns_and_connection(api, probe_scope):
    dead = _free_port()                                    # nothing listens here
    st = _probe(api, [f"127.0.0.1:{dead}", "no-such-host.invalid"], timeout=3)
    by = {r["host"]: r for r in st["rows"]}
    assert by["no-such-host.invalid"]["error"].startswith("DNS") and by["no-such-host.invalid"]["status"] is None
    dead_row = by[f"127.0.0.1:{dead}"]
    assert dead_row["status"] is None and "https:" in dead_row["error"] and "http:" in dead_row["error"]
    assert st["live"] == 0


def test_probe_pace_is_probe_wide(api, wire, probe_scope):
    # one server, several "hosts" (ports differ only by textual entry): 127.0.0.1:port variants
    hosts = [f"127.0.0.1:{wire.port}", f"localhost:{wire.port}"]
    cfg = dict(config.load(), allowed_hosts=["127.0.0.1", "localhost", "127.1", "*.invalid"])
    config.save(cfg)
    t0 = time.monotonic()
    st = _probe(api, hosts + [f"127.1:{wire.port}"], rps=5, schemes=["http"])
    assert st["state"] == "done" and len(wire.requests) >= 2
    gaps = [b - a for a, b in zip(wire.completed_at, wire.completed_at[1:])]
    assert min(gaps) >= 0.12                               # 5 req/s -> 0.2 s apart (some slack)
    assert time.monotonic() - t0 >= 0.35


def test_probe_uses_the_shared_rate_limit_tool():
    cfg = {"rate_limit": ratelimit.normalize({"rps": 5})}
    assert ratelimit.rate_for("www.target.test", recon.SOURCE_TAG, cfg) == 5     # not a manual tool


def test_probe_max_hosts_and_validation(api, wire, probe_scope):
    st = _probe(api, [f"127.0.0.1:{wire.port}", "a.invalid", "b.invalid"], max_hosts=2, timeout=3)
    assert st["total"] == 2 and st["truncated"] == 1
    assert api.post("/api/recon/probe", json={}).status_code == 400
    assert api.post("/api/recon/probe", json={"domain": "not a domain"}).status_code == 400
    assert api.post("/api/recon/subdomains", json={"domain": "1.2.3.4"}).status_code == 400
    assert api.get("/api/recon/probe/nope").status_code == 404


def test_subdomains_job_and_probe_by_domain(api, wire, probe_scope, monkeypatch):
    async def fake(domain, **kw):
        return {"domain": domain, "hosts": [f"127.0.0.1:{wire.port}"], "sources": {"crtsh": {"count": 1}}}

    monkeypatch.setattr(recon, "subdomains", fake)
    jid = api.post("/api/recon/subdomains", json={"domain": "Example.com"}).json()["job_id"]
    st = _wait(api, "subdomains", jid)
    assert st["state"] == "done" and st["domain"] == "example.com" and st["hosts"] == [f"127.0.0.1:{wire.port}"]
    jid = api.post("/api/recon/probe", json={"domain": "example.com", "rps": 0}).json()["job_id"]
    st = _wait(api, "probe", jid)
    assert st["state"] == "done" and st["rows"][0]["status"] == 200


def test_subdomains_job_error_when_every_source_fails(api, monkeypatch):
    async def fake(domain, **kw):
        return {"domain": domain, "hosts": [], "sources": {"crtsh": {"error": "HTTP 503"}}}

    monkeypatch.setattr(recon, "subdomains", fake)
    jid = api.post("/api/recon/subdomains", json={"domain": "example.com"}).json()["job_id"]
    st = _wait(api, "subdomains", jid)
    assert st["state"] == "error" and "HTTP 503" in st["log"][-1]


# -- MCP tools (the HTTP client is pointed at the in-process API) ------------------------
def test_mcp_tools(api, wire, probe_scope, monkeypatch):
    import contextlib
    from blackwall import mcp_server
    from blackwall.mcp_tools import engine as mcp_engine

    @contextlib.contextmanager
    def _ctx():
        yield api

    async def fake(domain, **kw):
        return {"domain": domain, "hosts": ["b.example.com", "a.example.com"], "sources": {"crtsh": {"count": 2}}}

    monkeypatch.setattr(recon, "subdomains", fake)
    monkeypatch.setattr(mcp_engine, "_client", _ctx)
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    res = mcp_server.find_subdomains("example.com")
    assert res["state"] == "done" and res["count"] == 2 and res["sources"]["crtsh"]["count"] == 2
    out = mcp_server.probe_hosts(hosts=[f"127.0.0.1:{wire.port}", "other.test"], rps=0, schemes=["http"])
    assert out["not_in_allow_list"] == ["other.test"]
    assert out["state"] == "done" and out["live"] == 1
    assert out["rows"][0]["status"] == 200 and out["rows"][0]["host"] == f"127.0.0.1:{wire.port}"
    with pytest.raises(ValueError):
        mcp_server.probe_hosts(hosts=["other.test"])
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "")
    with pytest.raises(ValueError):
        mcp_server.probe_hosts(hosts=[f"127.0.0.1:{wire.port}"])


def test_probe_follow_redirects_stores_every_hop(api, wire, probe_scope):
    wire.responses[b"GET / "] = _resp(b"", "302 Found", "Location: /landing\r\n")
    wire.responses[b"GET /landing"] = _resp(b"<title>Landing</title>")
    before = {f["id"] for f in _history(api)}
    _probe(api, [f"127.0.0.1:{wire.port}"], follow_redirects=True, schemes=["http"])
    new = [f for f in _history(api) if f["id"] not in before]
    got = sorted((f["url"].rsplit(":", 1)[-1].split("/", 1)[1], f["status_code"]) for f in new)
    assert got == [("", 302), ("landing", 200)]           # each hop with its own response


def _two_host_scope():
    from blackwall import config
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1", "localhost"], excluded_hosts=[],
                     global_headers=[]))
    return before


def test_probe_redirect_hop_outside_the_allow_list_is_not_followed(api, wire):
    from blackwall import config
    before = _two_host_scope()
    try:
        wire.responses[b"GET / "] = _resp(b"", "302 Found", f"Location: http://localhost:{wire.port}/secret\r\n")
        wire.responses[b"GET /secret"] = _resp(b"<title>Secret</title>")
        host = f"127.0.0.1:{wire.port}"
        st = _probe(api, [host], follow_redirects=True, schemes=["http"], allowed_hosts=["127.0.0.1"])
        row = st["rows"][0]
        assert row["status"] == 302 and "allow-list" in row["redirect_refused"]
        assert not any(b"GET /secret" in q for q in wire.requests)       # the hop was never requested
        st = _probe(api, [host], follow_redirects=True, schemes=["http"], allowed_hosts=["127.0.0.1", "localhost"])
        assert st["rows"][0]["status"] == 200                              # allowed: followed
        st = _probe(api, [host], follow_redirects=True, schemes=["http"])  # no allow-list: scope only (old behaviour)
        assert st["rows"][0]["status"] == 200
    finally:
        config.save(before)


def test_mcp_probe_hosts_passes_the_allow_list_to_the_job(api, wire, monkeypatch):
    import contextlib
    from blackwall import config, mcp_server
    from blackwall.mcp_tools import engine as mcp_engine

    before = _two_host_scope()
    try:
        monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(api))
        monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
        monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
        wire.responses[b"GET / "] = _resp(b"", "302 Found", f"Location: http://localhost:{wire.port}/secret\r\n")
        wire.responses[b"GET /secret"] = _resp(b"<title>Secret</title>")
        out = mcp_server.probe_hosts(hosts=[f"127.0.0.1:{wire.port}"], rps=0, schemes=["http"], follow_redirects=True)
        assert out["live"] == 1 and "allow-list" in out["rows"][0]["redirect_refused"]
        assert not any(b"GET /secret" in q for q in wire.requests)
    finally:
        config.save(before)


def test_refused_redirect_hop_keeps_the_hops_that_were_sent(api, wire, probe_scope):
    wire.responses[b"GET / "] = _resp(b"", "302 Found", f"Location: http://127.0.0.1:{wire.port}/step2\r\n")
    wire.responses[b"GET /step2"] = _resp(b"", "302 Found", f"Location: http://localhost:{wire.port}/out\r\n")
    host = f"127.0.0.1:{wire.port}"
    before = {f["id"] for f in _history(api)}
    st = _probe(api, [host], schemes=["http"], follow_redirects=True)
    row = st["rows"][0]
    assert row["status"] == 302 and row["redirect_refused"]  # the last answer before the refused hop
    assert not any(b"localhost" in q or b"/out" in q for q in wire.requests)
    new = [f for f in _history(api) if f["id"] not in before]
    by_path = {f["path"]: f for f in new}
    assert by_path["/"]["status_code"] == 302 and by_path["/step2"]["status_code"] == 302   # sent hops kept
    refused = [f for f in new if "localhost" in f["url"]]
    assert len(refused) == 1 and refused[0]["status_code"] is None and refused[0]["error"]  # plus the refusal
    assert len(new) == 3 and [f["path"] for f in new if "127.0.0.1" in f["url"]].count("/") == 1
