"""Host-mode request selection (_scan_bases): tool traffic and static files never fill the row window and
hide real requests; a window that really ran out is reported (rows_not_examined), never a silent cut."""
from __future__ import annotations

import uuid

import pytest

from blackwall import db
from blackwall.web import app as webapp, scan_routes


@pytest.fixture(autouse=True)
def _tables():
    db.init_db()


def _add(conn, host, path, source="proxy", port=80):
    return db.insert_flow(conn, source=source, method="GET", scheme="http", host=host, port=port, path=path,
                          url=f"http://{host}:{port}{path}", http_version="HTTP/1.1", req_headers=[("Host", host)],
                          req_body=None, status_code=200, reason="OK", resp_headers=[], resp_body=b"ok")


def _select(host, info=None, **kw):
    conn = db.connect()
    try:
        sb = webapp.ScanIn(host=host, max_requests=1_000_000, **kw)
        return webapp._scan_bases(conn, sb, info)
    finally:
        conn.close()


def test_static_rows_do_not_hide_older_api_requests():
    host = f"win-{uuid.uuid4().hex[:8]}.test"
    conn = db.connect()
    try:
        old = [_add(conn, host, f"/api/old/{i}") for i in range(300)]
        for i in range(1900):
            _add(conn, host, f"/static/a{i}.js")
        new = [_add(conn, host, f"/api/new/{i}") for i in range(100)]
        conn.commit()
    finally:
        conn.close()
    info: dict = {}
    got = {fid for fid, _b in _select(host, info)}
    assert got == set(old) | set(new)
    assert info == {}


def test_intruder_rows_do_not_hide_proxy_requests():
    host = f"win-{uuid.uuid4().hex[:8]}.test"
    conn = db.connect()
    try:
        proxied = [_add(conn, host, f"/api/item/{i}") for i in range(50)]
        for i in range(2100):
            _add(conn, host, f"/api/item/1?p={i}", source="intruder")
        conn.commit()
    finally:
        conn.close()
    info: dict = {}
    got = {fid for fid, _b in _select(host, info)}
    assert got == set(proxied)
    assert info == {}


def test_row_cap_reports_unexamined_rows(monkeypatch):
    monkeypatch.setattr(scan_routes, "_SCAN_CHUNK_ROWS", 40)
    monkeypatch.setattr(scan_routes, "_SCAN_MAX_ROWS", 120)
    host = f"win-{uuid.uuid4().hex[:8]}.test"
    conn = db.connect()
    try:
        _add(conn, host, "/api/oldest")
        for i in range(200):
            _add(conn, host, f"/static/b{i}.css")
        _add(conn, host, "/api/newest")
        for i in range(30):
            _add(conn, host, f"/api/x?i={i}", source="intruder")     # filtered in SQL: not counted
        conn.commit()
    finally:
        conn.close()
    info: dict = {}
    got = _select(host, info)
    assert [b.url for _f, b in got] == [f"http://{host}:80/api/newest"]
    assert info == {"rows_not_examined": 202 - 120}


def test_max_requests_reached_is_not_a_window_cut(monkeypatch):
    monkeypatch.setattr(scan_routes, "_SCAN_CHUNK_ROWS", 10)
    monkeypatch.setattr(scan_routes, "_SCAN_MAX_ROWS", 20)
    host = f"win-{uuid.uuid4().hex[:8]}.test"
    conn = db.connect()
    try:
        for i in range(50):
            _add(conn, host, f"/api/n/{i}")
        conn.commit()
    finally:
        conn.close()
    info: dict = {}
    conn = db.connect()
    try:
        got = webapp._scan_bases(conn, webapp.ScanIn(host=host, max_requests=5), info)
    finally:
        conn.close()
    assert len(got) == 5 and info == {}


def test_api_authz_flags_window_truncation(api, scan_scope, wire, monkeypatch):
    monkeypatch.setattr(scan_routes, "_SCAN_CHUNK_ROWS", 10)
    monkeypatch.setattr(scan_routes, "_SCAN_MAX_ROWS", 20)
    prefix = f"/w{uuid.uuid4().hex[:8]}/"
    conn = db.connect()
    try:
        _add(conn, "127.0.0.1", prefix + "api/old", port=wire.port)
        for i in range(25):
            _add(conn, "127.0.0.1", prefix + f"s{i}.png", port=wire.port)
        _add(conn, "127.0.0.1", prefix + "api/new", port=wire.port)
        conn.commit()
    finally:
        conn.close()
    r = api.post("/api/authz", json={"host": "127.0.0.1", "path_prefix": prefix, "unauth": True})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["requests"] == 1 and d["not_tested"] == 0
    assert d["window_truncated"] is True and d["rows_not_examined"] == 27 - 20
    job = webapp.TOOL_JOBS[d["job_id"]]
    assert job["window_truncated"] is True and job["rows_not_examined"] == 7


def test_api_authz_without_cut_has_no_window_flag(api, scan_scope, wire):
    prefix = f"/w{uuid.uuid4().hex[:8]}/"
    conn = db.connect()
    try:
        _add(conn, "127.0.0.1", prefix + "api/one", port=wire.port)
        conn.commit()
    finally:
        conn.close()
    d = api.post("/api/authz", json={"host": "127.0.0.1", "path_prefix": prefix, "unauth": True}).json()
    assert d["requests"] == 1 and "window_truncated" not in d and "rows_not_examined" not in d


def test_mcp_summary_reports_the_row_window():
    from blackwall import mcp_server
    job = {"id": "j", "state": "done", "done": 1, "total": 1, "rows": [], "selected": 5, "not_tested": 0,
           "window_truncated": True, "rows_not_examined": 123}
    out = mcp_server._authz_compact(job)
    assert out["truncated"] is True and out["rows_not_examined"] == 123
    assert "123 older History rows" in out["truncated_note"]
    both = mcp_server._authz_compact({**job, "not_tested": 4})
    assert "max_requests" in both["truncated_note"] and "row window" in both["truncated_note"]
    assert "truncated" not in mcp_server._authz_compact({**job, "window_truncated": False})
