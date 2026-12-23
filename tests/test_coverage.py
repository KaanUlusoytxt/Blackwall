"""Coverage (blackwall/coverage.py, GET /api/coverage, MCP get_coverage): endpoints derived from History,
seen vs tested per kind, parameter names, bounds, and the agent's strict-scope view."""
from __future__ import annotations

import json
import time
import uuid

import pytest

from blackwall import config, coverage, db, mcp_server
from blackwall.web import app as appmod
from test_field_gaps import engine  # noqa: F401  (fixture re-use)


@pytest.fixture(autouse=True)
def _clean_history():
    db.init_db()
    conn = db.connect()
    mark = conn.execute("SELECT COALESCE(MAX(id), 0) FROM flows").fetchone()[0]
    conn.close()
    yield
    conn = db.connect()
    conn.execute("DELETE FROM flows WHERE id > ?", (mark,))
    conn.close()


def _host() -> str:
    return f"cov-{uuid.uuid4().hex[:8]}.test"


def _flow(host, path, *, source="proxy", method="GET", status=200, headers=(), body=None, scheme="https",
          port=None):
    port = port or (443 if scheme == "https" else 80)
    conn = db.connect()
    try:
        return db.insert_flow(conn, source=source, method=method, scheme=scheme, host=host, port=port, path=path,
                              url=f"{scheme}://{host}{path}", http_version="HTTP/1.1",
                              req_headers=list(headers), req_body=body, status_code=status,
                              resp_headers=[], resp_body=b"resp")
    finally:
        conn.close()


def _cov(**kw):
    conn = db.connect()
    try:
        return coverage.build(conn, **kw)
    finally:
        conn.close()


def _rows(out):
    return {(r["method"], r["path"]): r for r in out["endpoints"]}


# -- normalisation --------------------------------------------------------------------------------
def test_normalize_path():
    n = coverage.normalize_path
    assert n("/users/123/orders/9f8b2c1e-4a5b-4c6d-8e7f-0123456789ab") == "/users/{id}/orders/{id}"
    assert n("/api/v1/items?id=5&x=1") == "/api/v1/items"
    assert n("/files/0123456789abcdef0123") == "/files/{id}"                   # long hex
    assert n("/t/eyJhbGciOiJIUzI1NiJ9abcDEF123") == "/t/{id}"                  # base64url-like token
    assert n("/blog/release-notes-2024-final-version") == "/blog/release-notes-2024-final-version"  # slug
    assert n("/about/team/contact") == "/about/team/contact"                  # short words untouched
    assert n("/v2/api") == "/v2/api" and n("/") == "/" and n("") == "/"
    assert n("http://a.test/x/42?q=1") == "/x/{id}"


def test_query_not_in_key_methods_split_static_dropped():
    h = _host()
    _flow(h, "/users/1?a=1")
    _flow(h, "/users/2?b=2")
    _flow(h, "/users/3", method="POST")
    _flow(h, "/static/app.js")
    _flow(h, "/logo.png?v=3")
    rows = _rows(_cov(host=h))
    assert set(rows) == {("GET", "/users/{id}"), ("POST", "/users/{id}")}
    get = rows[("GET", "/users/{id}")]
    assert get["seen"] == 2 and get["host"] == h and "scheme" not in get
    assert get["params"] == ["b", "a"]                     # newest flow first


def test_port_and_scheme_in_row_and_host_arg():
    h = _host()
    _flow(h, "/a", scheme="http", port=8080)
    _flow(h, "/a", scheme="http", port=80)
    out = _cov(host=h)
    hosts = sorted((r["host"], r.get("scheme")) for r in out["endpoints"])
    assert hosts == [(h, "http"), (f"{h}:8080", "http")]
    only = _cov(host=f"{h}:8080")["endpoints"]
    assert len(only) == 1 and only[0]["host"] == f"{h}:8080"


# -- classification --------------------------------------------------------------------------------
def test_seen_tested_ignored():
    h = _host()
    _flow(h, "/only-seen")
    _flow(h, "/tested")
    for _ in range(3):
        _flow(h, "/tested", source="authz")
    for _ in range(2):
        _flow(h, "/tested", source="mcp")
    _flow(h, "/tested", source="repeater")
    _flow(h, "/ignored", source="blocked")
    _flow(h, "/ignored", source="exploit")
    _flow(h, "/scanned", source="scanner")
    _flow(h, "/proved", source="proof")
    _flow(h, "/fuzzed", source="intruder")
    out = _cov(host=h)
    rows = _rows(out)
    assert ("GET", "/ignored") not in rows
    assert rows[("GET", "/only-seen")]["tested"] == {} and rows[("GET", "/only-seen")]["seen"] == 1
    assert rows[("GET", "/tested")]["tested"] == {"authz": 3, "manual": 3}
    assert rows[("GET", "/tested")]["seen"] == 1
    assert rows[("GET", "/scanned")]["tested"] == {"scan": 1} and rows[("GET", "/scanned")]["seen"] == 0
    s = out["summary"]
    assert s["endpoints"] == 5 and s["tested"] == 4 and s["untested"] == 1
    assert s["by_kind"] == {"scan": 1, "authz": 1, "intruder": 1, "manual": 1, "proof": 1}


def test_every_known_source_is_classified():
    """A source the code writes is either seen, tested or ignored (a new one must be added on purpose)."""
    known = set(coverage.SEEN_SOURCES) | set(coverage.TEST_KINDS) | set(coverage.IGNORED_SOURCES)
    assert {"proxy", "blocked", "repeater", "dom-scan", "intruder", "authz", "exploit", "probe", "scanner", "mcp",
            "discovery", "ws-repeater", "crawler", "crawler-js", "proof", "import", "agent-proxy"} <= known
    assert not set(coverage.SEEN_SOURCES) & set(coverage.TEST_KINDS)


def test_agent_browser_traffic_is_seen_not_tested():
    """The agent listener's flows (source agent-proxy) count as seen like the human's proxy traffic; send_request
    (repeater) and proof replays count as tested only, never as seen."""
    h = _host()
    _flow(h, "/a", source="agent-proxy")
    _flow(h, "/a", source="proxy")
    _flow(h, "/b", source="repeater")
    _flow(h, "/b", source="proof")
    rows = _rows(_cov(host=h))
    assert rows[("GET", "/a")]["seen"] == 2 and rows[("GET", "/a")]["tested"] == {}
    assert rows[("GET", "/b")]["seen"] == 0 and rows[("GET", "/b")]["tested"] == {"manual": 1, "proof": 1}


def test_statuses_auth_last_flow():
    h = _host()
    ids = [_flow(h, "/x", status=s) for s in (200, 302, 404, 500, 401, 403, 201, 200)]
    out = _rows(_cov(host=h))[("GET", "/x")]
    assert len(out["statuses"]) == 6 and out["statuses"] == sorted(out["statuses"]) and 200 in out["statuses"]
    assert out["auth"] is False and out["last_flow_id"] == max(ids)
    _flow(h, "/x", headers=[("Authorization", "Bearer abc")])
    assert _rows(_cov(host=h))[("GET", "/x")]["auth"] is True
    _flow(h, "/y", headers=[("cookie", "s=1")])
    assert _rows(_cov(host=h))[("GET", "/y")]["auth"] is True


# -- params ------------------------------------------------------------------------------------------
def test_params_query_form_json_names_only():
    h = _host()
    _flow(h, "/f?q=secretq", method="POST", headers=[("Content-Type", "application/x-www-form-urlencoded")],
          body=b"user=alice&password=hunter2")
    _flow(h, "/j", method="POST", headers=[("Content-Type", "application/json; charset=utf-8")],
          body=json.dumps({"email": "a@b.c", "nested": {"inner": 1}}).encode())
    _flow(h, "/big", method="POST", headers=[("Content-Type", "application/json")],
          body=json.dumps({"hidden": "x" * (coverage.MAX_BODY + 10)}).encode())
    _flow(h, "/txt", method="POST", headers=[("Content-Type", "text/plain")], body=b"a=1")
    rows = _rows(_cov(host=h))
    assert rows[("POST", "/f")]["params"] == ["q", "user", "password"]
    assert rows[("POST", "/j")]["params"] == ["email", "nested"]
    assert rows[("POST", "/big")]["params"] == []
    assert rows[("POST", "/txt")]["params"] == []
    blob = json.dumps(list(rows.values()))
    assert "hunter2" not in blob and "alice" not in blob and "secretq" not in blob and "a@b.c" not in blob


def test_params_capped():
    h = _host()
    _flow(h, "/many?" + "&".join(f"p{i}=1" for i in range(50)))
    assert len(_rows(_cov(host=h))[("GET", "/many")]["params"]) == coverage.MAX_PARAMS


def test_response_bodies_never_selected(monkeypatch):
    h = _host()
    _flow(h, "/x")
    seen = []
    real = db.connect

    def spy():
        c = real()
        c.set_trace_callback(seen.append)
        return c
    monkeypatch.setattr(db, "connect", spy)
    _cov(host=h)
    assert seen and not any("resp_body" in s for s in seen)


# -- untested_only, ordering, limits, window ---------------------------------------------------------
def test_untested_only_order_limit():
    h = _host()
    for _ in range(3):
        _flow(h, "/popular")
    _flow(h, "/rare")
    _flow(h, "/done")
    _flow(h, "/done", source="scanner")
    out = _cov(host=h)
    assert [r["path"] for r in out["endpoints"]] == ["/popular", "/rare", "/done"]
    assert out["summary"]["rows_truncated"] is False
    un = _cov(host=h, untested_only=True)
    assert [r["path"] for r in un["endpoints"]] == ["/popular", "/rare"]
    assert un["summary"]["endpoints"] == 3                   # the summary still counts every endpoint
    one = _cov(host=h, limit=1)
    assert [r["path"] for r in one["endpoints"]] == ["/popular"]
    assert one["summary"]["rows_truncated"] is True and one["summary"]["endpoints"] == 3
    two = _cov(host=h, limit=1, offset=1)
    assert [r["path"] for r in two["endpoints"]] == ["/rare"] and two["summary"]["rows"] == 3
    assert two["summary"]["rows_truncated"] is True
    assert _cov(host=h, limit=1, offset=2)["summary"]["rows_truncated"] is False
    assert _cov(host=h, offset=9)["endpoints"] == []


def test_options_preflights_left_out_and_counted(api):
    h = _host()
    _flow(h, "/api/items")
    _flow(h, "/api/items", method="OPTIONS", status=204)
    _flow(h, "/api/users/7", method="OPTIONS", status=204)
    _flow(h, "/api/users/7", method="OPTIONS", source="scanner")
    out = _cov(host=h)
    assert [(r["method"], r["path"]) for r in out["endpoints"]] == [("GET", "/api/items")]
    s = out["summary"]
    assert s["endpoints"] == 1 and s["untested"] == 1 and s["tested"] == 0 and s["by_kind"]["scan"] == 0
    assert s["options_excluded"] == 2
    full = _cov(host=h, include_options=True)
    assert {(r["method"], r["path"]) for r in full["endpoints"]} == {
        ("GET", "/api/items"), ("OPTIONS", "/api/items"), ("OPTIONS", "/api/users/{id}")}
    assert full["summary"]["endpoints"] == 3 and full["summary"]["options_excluded"] == 0
    assert full["summary"]["by_kind"]["scan"] == 1
    d = api.get("/api/coverage", params={"host": h}).json()
    assert d["summary"]["options_excluded"] == 2 and len(d["endpoints"]) == 1
    d = api.get("/api/coverage", params={"host": h, "include_options": "true"}).json()
    assert d["summary"]["endpoints"] == 3


def test_window_truncated(monkeypatch):
    h = _host()
    monkeypatch.setattr(coverage, "WINDOW", 5)
    for i in range(4):
        _flow(h, f"/p{i}")
    assert _cov(host=h)["summary"]["window_truncated"] is False
    for i in range(4, 7):
        _flow(h, f"/p{i}")
    out = _cov(host=h)
    assert out["summary"]["window_truncated"] is True
    assert {r["path"] for r in out["endpoints"]} == {f"/p{i}" for i in range(2, 7)}     # the newest 5


# -- engine endpoint, agent view ---------------------------------------------------------------------
def test_human_sees_every_host(api):
    a, b = _host(), _host()
    _flow(a, "/x")
    _flow(b, "/y")
    d = api.get("/api/coverage").json()
    hosts = {r["host"] for r in d["endpoints"]}
    assert {a, b} <= hosts
    assert api.get("/api/coverage", params={"limit": 1001}).status_code == 422
    assert api.get("/api/coverage", params={"offset": -1}).status_code == 422


def test_agent_sees_only_strict_scope(agent_api):
    inn, out = _host(), _host()
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=[inn], excluded_hosts=[]))
    _flow(inn, "/in", headers=[("Cookie", "a=1")])
    _flow(inn, "/in", source="authz")
    _flow(out, "/secret-out?leaky=1")
    _flow(out, "/secret-out", source="scanner")
    r = agent_api.get("/api/coverage")
    assert r.status_code == 200
    d = r.json()
    assert {x["host"] for x in d["endpoints"]} == {inn}
    assert d["summary"]["endpoints"] == 1 and d["summary"]["tested"] == 1
    assert d["summary"]["by_kind"]["scan"] == 0
    assert out not in r.text and "secret-out" not in r.text and "leaky" not in r.text
    # an out-of-scope host answers exactly like a host with no flows
    a = agent_api.get("/api/coverage", params={"host": out})
    b = agent_api.get("/api/coverage", params={"host": _host()})
    assert a.status_code == b.status_code == 200 and a.content == b.content
    assert a.json()["endpoints"] == []
    # the human sees the out-of-scope host
    h = agent_api.human.get("/api/coverage", params={"host": out}).json()
    assert [x["path"] for x in h["endpoints"]] == ["/secret-out"]


def test_agent_without_scope_sees_nothing(agent_api):
    h = _host()
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=[], excluded_hosts=[]))
    _flow(h, "/x")
    d = agent_api.get("/api/coverage").json()
    assert d["endpoints"] == [] and d["summary"]["endpoints"] == 0


def test_agent_call_is_audited_and_free(agent_api):
    from blackwall import agentpolicy
    h = _host()
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=[h], excluded_hosts=[]))
    assert agentpolicy.route("GET", "/api/coverage") == ("get_coverage", False)
    assert agent_api.get("/api/coverage", params={"host": h}).status_code == 200
    run = next(iter(agentpolicy._runs.values()))
    assert run.requests == 0


def test_agent_hidden_oast_label_left_out(agent_api, monkeypatch):
    h = _host()
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=[h], excluded_hosts=[]))
    _flow(h, "/cb/zzlabel123zz")
    _flow(h, "/visible")
    monkeypatch.setitem(appmod.OAST_STATE, "hidden", ["zzlabel123zz"])
    paths = {r["path"] for r in agent_api.get("/api/coverage").json()["endpoints"]}
    assert paths == {"/visible"}
    paths = {r["path"] for r in agent_api.human.get("/api/coverage", params={"host": h}).json()["endpoints"]}
    assert "/cb/zzlabel123zz" in paths


# -- MCP ----------------------------------------------------------------------------------------------
def test_mcp_get_coverage_compacts_engine_answer(engine):  # noqa: F811
    h = _host()
    _flow(h, "/a")
    _flow(h, "/b?q=1", headers=[("Cookie", "s=1")])
    _flow(h, "/b", source="repeater")
    eng = engine.get("/api/coverage", params={"host": h}).json()
    out = mcp_server.get_coverage(host=h)
    assert out["summary"] == eng["summary"]
    assert out["page"] == {"offset": 0, "shown": 2, "remaining": 0} and "next" not in out
    rows = {r["path"]: r for r in out["endpoints"]}
    assert rows["/a"] == {"method": "GET", "path": "/a", "seen": 1, "statuses": [200],
                          "last_flow_id": eng["endpoints"][0]["last_flow_id"]}       # no host, {}, [], False
    assert rows["/b"]["tested"] == {"manual": 1} and rows["/b"]["params"] == ["q"] and rows["/b"]["auth"] is True
    assert "host" not in rows["/b"]
    un = mcp_server.get_coverage(host=h, untested_only=True, limit=5000)       # limit is clamped, not refused
    assert [r["path"] for r in un["endpoints"]] == ["/a"]
    # no host filter: every row names its host
    assert all(r.get("host") for r in mcp_server.get_coverage(limit=5)["endpoints"])


def test_mcp_get_coverage_pages(engine):  # noqa: F811
    h = _host()
    for i in range(7):
        _flow(h, f"/p{i}")
    _flow(h, "/done", source="scanner")
    first = mcp_server.get_coverage(host=h)
    assert first["page"] == {"offset": 0, "shown": 8, "remaining": 0}          # default page holds 50
    page = mcp_server.get_coverage(host=h, untested_only=True, limit=3)
    assert page["page"] == {"offset": 0, "shown": 3, "remaining": 4}
    assert page["summary"]["endpoints"] == 8 and page["summary"]["rows"] == 7  # counts are not paged
    assert page["next"] == f"4 more row(s): get_coverage(host={h!r}, untested_only=True, limit=3, offset=3)"
    seen = [r["path"] for r in page["endpoints"]]
    nxt = mcp_server.get_coverage(host=h, untested_only=True, limit=3, offset=3)
    last = mcp_server.get_coverage(host=h, untested_only=True, limit=3, offset=6)
    seen += [r["path"] for r in nxt["endpoints"]] + [r["path"] for r in last["endpoints"]]
    assert sorted(seen) == [f"/p{i}" for i in range(7)]
    assert last["page"] == {"offset": 6, "shown": 1, "remaining": 0} and "next" not in last
    assert last["summary"]["rows_truncated"] is False and nxt["summary"]["rows_truncated"] is True


def test_mcp_get_coverage_options(engine):  # noqa: F811
    h = _host()
    _flow(h, "/a")
    _flow(h, "/a", method="OPTIONS")
    out = mcp_server.get_coverage(host=h)
    assert [r["method"] for r in out["endpoints"]] == ["GET"] and out["summary"]["options_excluded"] == 1
    out = mcp_server.get_coverage(host=h, include_options=True)
    assert {r["method"] for r in out["endpoints"]} == {"GET", "OPTIONS"}


# -- performance guard ---------------------------------------------------------------------------------
def test_20000_flows_fast():
    h = _host()
    rows = [dict(source="proxy" if i % 3 else "scanner", method="GET" if i % 2 else "POST", scheme="https", host=h,
                 port=443, path=f"/api/item/{i}?x={i}" if i % 5 else f"/r{i % 997}/list",
                 url=f"https://{h}/x", http_version="HTTP/1.1",
                 req_headers=[("Content-Type", "application/json"), ("Cookie", "s=1")],
                 req_body=b'{"a": 1, "b": 2}', status_code=200, reason="OK", resp_headers=[],
                 resp_body=b"x" * 2000, duration_ms=1.0, created_at=time.time())
            for i in range(20000)]
    conn = db.connect()
    try:
        db.insert_flows(conn, rows)
    finally:
        conn.close()
    t0 = time.process_time()                    # not the clock: a busy CI machine is not a slow coverage
    out = _cov()
    took = time.process_time() - t0
    assert took < 3.0, took
    assert out["summary"]["endpoints"] >= 997
