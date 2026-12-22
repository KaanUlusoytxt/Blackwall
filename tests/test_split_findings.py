"""Old bugs noticed while web/app.py and mcp_server.py were split into modules: run_authz and the MCP allow-list,
the scanner's row window and OAST payloads, invalid base64, the job tools with a bad id."""
from __future__ import annotations

import asyncio
import contextlib
import uuid

import httpx
import pytest

from blackwall import active, config, db, mcp_server
from blackwall.mcp_tools import engine as mcp_engine
from blackwall.web import oast_routes, scan_routes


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


def test_host_mode_authz_counts_the_requests_it_leaves_out(mcp, wire, monkeypatch):
    """Left out without a word, they made the run look complete."""
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    prefix = f"/w{uuid.uuid4().hex[:8]}/"
    _add("127.0.0.1", prefix + "other", url_host="localtest.example", port=wire.port)
    with pytest.raises(RuntimeError, match="all 1 matching request.* names another host"):
        mcp.run_authz(host="127.0.0.1", path_prefix=prefix, max_wait=10)
    _add("127.0.0.1", prefix + "mine", port=wire.port)
    out = mcp.run_authz(host="127.0.0.1", path_prefix=prefix, max_wait=10)
    assert out["total"] == 1 and out["other_host_not_tested"] == 1 and "flow_ids" in out["other_host_note"], out
    assert "localtest.example" not in str(out)              # a count, not the name
    out = mcp.run_authz(host="127.0.0.1", path_prefix=prefix + "mine", max_wait=10)
    assert "other_host_not_tested" not in out and "other_host_note" not in out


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


# -- active scanner -------------------------------------------------------------------------------------
def test_scan_reports_history_rows_it_did_not_examine(api, scan_scope, monkeypatch):
    monkeypatch.setattr(scan_routes, "_SCAN_CHUNK_ROWS", 10)
    monkeypatch.setattr(scan_routes, "_SCAN_MAX_ROWS", 20)

    async def no_run(job, bases):
        job["state"] = "done"
    monkeypatch.setattr(scan_routes, "_run_scan", no_run)
    prefix = f"/w{uuid.uuid4().hex[:8]}/"
    for i in range(27):
        _add("127.0.0.1", prefix + f"n{i}", port=9)
    d = api.post("/api/scan", json={"host": "127.0.0.1", "path_prefix": prefix}).json()
    assert d["requests"] == 20 and d["window_truncated"] is True and d["rows_not_examined"] == 7
    job = api.get(f"/api/scan/{d['job_id']}").json()
    assert job["window_truncated"] is True and job["rows_not_examined"] == 7
    assert any("7 older History rows" in line for line in job["log"])       # what the UI's log button shows
    d = api.post("/api/scan", json={"host": "127.0.0.1", "path_prefix": prefix + "n1"}).json()
    assert "window_truncated" not in d and "rows_not_examined" not in d


@pytest.fixture
def no_scan(monkeypatch):
    async def no_run(job, bases):
        job["state"] = "done"
    monkeypatch.setattr(scan_routes, "_run_scan", no_run)


def test_scan_reports_what_max_requests_cuts(api, scan_scope, no_scan):
    prefix = f"/w{uuid.uuid4().hex[:8]}/"
    ids = [_add("127.0.0.1", prefix + f"n{i}", port=9) for i in range(7)]
    for sel in ({"host": "127.0.0.1", "path_prefix": prefix}, {"flow_ids": ids}):
        d = api.post("/api/scan", json={**sel, "max_requests": 5}).json()
        assert (d["requests"], d["selected"], d["not_tested"]) == (5, 7, 2), d
        job = api.get(f"/api/scan/{d['job_id']}").json()
        assert job["not_tested"] == 2 and any("2 of 7 selected requests are not scanned" in x for x in job["log"])
        d = api.post("/api/scan", json={**sel, "max_requests": 7}).json()       # nothing is cut: nothing is said
        assert d["requests"] == 7 and "not_tested" not in d and api.get(f"/api/scan/{d['job_id']}").json()["log"] == []


def test_scan_and_authz_report_the_flow_ids_they_do_not_read(api, scan_scope, no_scan, monkeypatch, wire):
    monkeypatch.setattr(scan_routes, "MAX_FLOW_IDS", 3)
    prefix = f"/w{uuid.uuid4().hex[:8]}/"
    ids = [_add("127.0.0.1", prefix + f"n{i}", port=wire.port) for i in range(5)]
    for path, job_path in (("/api/scan", "/api/scan/"), ("/api/authz", "/api/tools/job/")):
        d = api.post(path, json={"flow_ids": ids}).json()
        assert d["requests"] == 3 and d["flow_ids_not_read"] == 2 and "window_truncated" not in d, d
        job = api.get(job_path + d["job_id"]).json()
        assert job["flow_ids_not_read"] == 2 and any("2 flow_ids were not read" in x for x in job["log"]), job
        assert "flow_ids_not_read" not in api.post(path, json={"flow_ids": ids[:3]}).json()


class _Oast:
    correlation_id = "c" * 20

    def __init__(self):
        self.n = 0

    def new_url(self):
        self.n += 1
        return f"{self.correlation_id}{self.n:013d}.oast.test"


def test_scan_payloads_respect_the_url_cap_and_early_ones_still_count(monkeypatch):
    """A long scan makes more payloads than MAX_OAST_URLS: the list stays bounded, and a hit on a payload that
    dropped out of it is still attributed to the scan."""
    monkeypatch.setitem(oast_routes.OAST_STATE, "client", _Oast())
    monkeypatch.setitem(oast_routes.OAST_STATE, "polling", True)
    monkeypatch.setitem(oast_routes.OAST_STATE, "backend", "interactsh")
    monkeypatch.setitem(oast_routes.OAST_STATE, "urls", [])
    monkeypatch.setitem(oast_routes.SCAN_PAYLOADS, "scan-cap", [])      # removed again after the test
    seen = {}

    async def scan_request(job, base, send, report, oast_new):
        names = [oast_new(f"ssrf p{i}") for i in range(oast_routes.MAX_OAST_URLS + 50)]
        seen["kept"] = len(oast_routes.OAST_STATE["urls"])
        seen["first"] = oast_routes._oast_attribute(names[0].split(".")[0], protocol="http")
    monkeypatch.setattr(active, "scan_request", scan_request)
    db.init_db()
    job = {"id": "scan-cap", "state": "running", "verify_tls": False, "sleep_s": 2, "requests_done": 0, "oast": [],
           "oast_wait": 0, "current": "", "found": [], "log": [], "delay_ms": 0, "requests": 0, "blocked": 0,
           "scope": {"scope_enabled": True, "allowed_hosts": ["127.0.0.1"], "excluded_hosts": []}}
    fid = _add("127.0.0.1", "/cap", port=9)
    asyncio.run(scan_routes._run_scan(job, [(fid, active.Base("GET", "http://127.0.0.1:9/cap", [], b""))]))
    assert job["state"] == "done", job["log"]
    assert seen["kept"] == oast_routes.MAX_OAST_URLS
    assert seen["first"][2] is True
    assert [f["point"] for f in job["found"]] == ["p0"]


def test_a_scan_never_pushes_out_a_payload_someone_else_made(monkeypatch):
    """A person's or a proof's payload is attributed only through the list; a scan's own also through its job."""
    urls: list = []
    monkeypatch.setitem(oast_routes.OAST_STATE, "urls", urls)
    monkeypatch.setitem(oast_routes.OAST_STATE, "backend", "interactsh")
    client, cap = _Oast(), oast_routes.MAX_OAST_URLS
    mine = oast_routes._oast_url_record(client, "my manual payload")
    oast_routes._oast_add_url(mine)
    for i in range(cap + 50):
        oast_routes._oast_add_url(oast_routes._oast_url_record(client, f"scan {i}"), scan=True)
    assert len(urls) == cap and urls[0] is mine and urls[-1]["note"] == f"scan {cap + 49}"
    assert oast_routes._oast_attribute(mine["label"], protocol="http") == (mine["nonce"], "my manual payload", True)
    for i in range(cap - 1):                                # newer manual ones replace the scan's first
        oast_routes._oast_add_url(oast_routes._oast_url_record(client, f"manual {i}"))
    assert len(urls) == cap and urls[0] is mine and not any(u.get("scan") for u in urls)
    oast_routes._oast_add_url(oast_routes._oast_url_record(client, "scan"), scan=True)
    assert len(urls) == cap and urls[0] is mine and urls[-1]["note"] == f"manual {cap - 2}"
    oast_routes._oast_add_url(oast_routes._oast_url_record(client, "one more"))     # the limit still holds
    assert len(urls) == cap and urls[0] is not mine and urls[-1]["note"] == "one more"


# -- invalid base64 is a 400 ---------------------------------------------------------------------------
@pytest.mark.parametrize("bad", ["abc", "é"])
def test_repeater_refuses_invalid_base64(api, agent_api, bad):
    body = {"method": "POST", "url": "http://127.0.0.1:9/", "body_base64": bad}
    for client in (api, agent_api):
        r = client.post("/api/repeater/send", json=body)
        assert r.status_code == 400 and "body_base64 is not valid base64" in r.json()["detail"]


@pytest.mark.parametrize("bad", ["abc", "é"])
def test_ws_inject_refuses_invalid_base64_in_both_languages(api, bad):
    body = {"flow_id": "nope", "type": "binary", "content_base64": bad}
    r = api.post("/api/ws/inject", json=body)
    assert r.status_code == 400 and r.json()["detail"].startswith("Geçersiz base64: ")
    r = api.post("/api/ws/inject", json=body, headers={"Cookie": "lang=en"})
    assert r.status_code == 400 and r.json()["detail"].startswith("Invalid base64: ")
    # line breaks in pasted base64 stay fine: the next check answers
    assert api.post("/api/ws/inject", json={**body, "content_base64": "YWJj\nZGVm"}).status_code == 404


# -- job tools -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("tool", ["get_authz_job", "get_probe_job", "get_target_job", "cancel_target_job"])
def test_job_tools_judge_the_id_before_the_engine(monkeypatch, tool):
    """A bad id gets the same answer whether the engine runs or not."""
    def down():
        raise httpx.ConnectError("engine is down")
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", down)
    with pytest.raises(ValueError, match="job_id must be"):
        getattr(mcp_server, tool)("../flows/1")
