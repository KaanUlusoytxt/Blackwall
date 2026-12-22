"""Agent-facing fixes: bounded run_intruder output, no orphan job after max_wait, Host-header port kept,
gap-free get_history paging, run_authz truncation report, English authz errors, Intruder pruning keeps
running jobs, "clear history" gives the space back, removed dead endpoints (decoder ops, Sequencer)."""
from __future__ import annotations

import importlib
import socket
import sqlite3
import threading
import time

import pytest

from blackwall import agentpolicy, db, mcp_server, tools
from test_field_gaps import _scope, engine  # noqa: F401


# -- 1) run_intruder output is bounded ----------------------------------------------------------------
def _row(i, status=200, length=100, error=None, grep=None):
    r = {"index": i, "payloads": [str(i)], "status": status, "length": length, "duration_ms": 1, "error": error}
    if grep is not None:
        r["grep"] = grep
    return r


def test_intruder_rows_small_table_is_returned_whole():
    rows = [_row(i) for i in range(10)]
    assert mcp_server._intruder_rows(rows) == {"results": rows}


def test_intruder_rows_large_table_is_summarised_outliers_first():
    rows = [_row(i, grep={"hello": False}) for i in range(900)]
    rows[500] = _row(500, status=302, length=0, grep={"hello": False})       # different status/length
    rows[700] = _row(700, grep={"hello": True})                              # the grep hit
    rows[800] = _row(800, status=None, length=None, error="ConnectError", grep={"hello": False})
    out = mcp_server._intruder_rows(rows)
    shown = [r["index"] for r in out["results"]]
    assert len(shown) <= mcp_server.INTRUDER_MAX_ROWS
    assert {500, 700, 800} <= set(shown)
    assert shown == sorted(shown)
    assert out["omitted"] == 900 - len(shown) and "not shown" in out["results_note"]
    groups = {(g["status"], g["length"]): g["count"] for g in out["groups"]}
    assert groups[(200, 100)] == 898 and groups[(302, 0)] == 1 and sum(groups.values()) == 900


def test_intruder_rows_char_cap():
    rows = [_row(i) | {"payloads": ["x" * 2000]} for i in range(50)]      # few rows, but large ones
    out = mcp_server._intruder_rows(rows)
    assert len(out["results"]) < 50 and out["omitted"] == 50 - len(out["results"])


# -- 2) max_wait cancels the job instead of leaving it running -----------------------------------------
class _SlowServer:
    def __init__(self, delay: float) -> None:
        self.delay, self.hits = delay, 0
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        with conn:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                data += chunk
            self.hits += 1
            time.sleep(self.delay)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")

    def close(self):
        self.sock.close()


def test_run_intruder_max_wait_cancels_the_job(engine, monkeypatch):  # noqa: F811
    from blackwall.web import app as webapp
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    _scope(scope_enabled=False, excluded_hosts=[])
    srv = _SlowServer(0.4)
    try:
        req = f"GET /slow/§x§ HTTP/1.1\nHost: 127.0.0.1:{srv.port}\n\n"
        res = mcp_server.run_intruder(req, [{"range": [1, 40]}], target=f"http://127.0.0.1:{srv.port}",
                                      concurrency=1, max_wait=1.0)
        assert res["state"] == "cancelled"
        assert res["note"].startswith("timed out after 1s; job cancelled")
        assert f"of {res['total']} requests sent" in res["note"] and res["done"] < res["total"] == 40
        assert webapp.INTRUDER_JOBS[res["job_id"]]["state"] == "cancelled"
        time.sleep(1.5)                     # nothing more goes out (at most the one in flight)
        assert srv.hits <= res["done"] + 1
    finally:
        srv.close()
    assert agentpolicy.route("POST", "/api/intruder/cancel/abc123") is not None    # the agent may cancel


# -- 6) Host header port is kept when no target is given -----------------------------------------------
def test_host_from_request_text_keeps_the_port():
    h = mcp_server._host_from_request_text
    assert h("GET / HTTP/1.1\r\nHost: 127.0.0.1:28100\r\n\r\n") == ("127.0.0.1", 28100)
    assert h("GET / HTTP/1.1\nhost: Example.COM\n\n") == ("example.com", 0)
    assert h("GET / HTTP/1.1\nHost: lab.test:80\n\n") == ("lab.test", 80)
    assert h("GET / HTTP/1.1\nHost: [::1]:8443\n\n") == ("::1", 8443)
    assert h("GET / HTTP/1.1\n\n") == ("", 0)


def test_run_intruder_without_target_goes_to_the_host_header_port(engine, wire, monkeypatch):  # noqa: F811
    from blackwall.web import app as webapp
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    _scope(scope_enabled=False, excluded_hosts=[])
    req = f"GET /p/§x§ HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\n"
    res = mcp_server.run_intruder(req, [["a"]], timeout=2, max_wait=10)
    job = webapp.INTRUDER_JOBS[res["job_id"]]
    assert job["port"] == wire.port and job["scheme"] == "https"     # not 443: the header's port


# -- 3) get_history after_id pages forward without gaps -----------------------------------------------
@pytest.fixture
def seven_flows():
    conn = db.connect()
    ids = [db.insert_flow(conn, source="proxy", method="GET", scheme="https", host="page.test", port=443,
                          path=f"/p{i}", url=f"https://page.test/p{i}", http_version="HTTP/1.1",
                          req_headers=[], req_body=None, status_code=200, resp_body=b"ok", duration_ms=1.0)
           for i in range(7)]
    conn.close()
    yield ids
    conn = db.connect()
    conn.execute(f"DELETE FROM flows WHERE id IN ({','.join('?' * len(ids))})", ids)
    conn.close()


def test_get_history_after_id_pages_oldest_first(engine, seven_flows):  # noqa: F811
    first = seven_flows[0]
    seen, after = [], first
    while True:
        page = mcp_server.get_history(host="page.test", after_id=after, limit=2)
        seen += [r["id"] for r in page]
        assert all("more" not in r for r in page[:-1])
        if not page or not page[-1].get("more"):
            break
        after = page[-1]["id"]
    assert seen == seven_flows[1:]                       # ascending, nothing skipped
    newest = [r["id"] for r in mcp_server.get_history(host="page.test", limit=3)]
    assert newest == seven_flows[::-1][:3]               # without after_id: newest first, unchanged


def test_get_history_after_id_zero_pages_from_the_first_flow(engine, seven_flows):  # noqa: F811
    seen, after = [], 0
    while True:
        page = mcp_server.get_history(host="page.test", after_id=after, limit=3)
        seen += [r["id"] for r in page]
        if not page or not page[-1].get("more"):
            break
        after = page[-1]["id"]
    assert seen == seven_flows                           # after_id=0 is "from the start", oldest first


def test_list_flows_order(seven_flows):
    conn = db.connect()
    try:
        asc = [r["id"] for r in db.list_flows(conn, host="page.test", after_id=seven_flows[2], limit=2)]
        desc = [r["id"] for r in db.list_flows(conn, host="page.test", limit=2)]
    finally:
        conn.close()
    assert asc == seven_flows[3:5] and desc == seven_flows[:-3:-1]


# -- 4) run_authz reports what max_requests left untested ----------------------------------------------
def test_authz_reports_untested_requests(engine, wire, scan_scope):  # noqa: F811
    conn = db.connect()
    ids = [db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="127.0.0.1", port=wire.port,
                          path=f"/authz-trunc/{i}", url=f"{wire.origin}/authz-trunc/{i}", http_version="HTTP/1.1",
                          req_headers=[["Cookie", "s=1"]], req_body=None, status_code=200, resp_body=b"ok",
                          duration_ms=1.0) for i in range(4)]
    conn.close()
    try:
        r = engine.post("/api/authz", json={"host": "127.0.0.1", "path_prefix": "/authz-trunc/",
                                            "max_requests": 2, "unauth": True})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["requests"] == 2 and body["selected"] == 4 and body["not_tested"] == 2
        for _ in range(100):
            job = engine.get(f"/api/tools/job/{body['job_id']}").json()
            if job["state"] != "running":
                break
            time.sleep(0.1)
        tested = [r["flow_id"] for r in job["rows"]]
        assert len(tested) == 2 and set(tested) <= set(ids)      # max_requests=2 of the 4 flows inserted above
        out = mcp_server._authz_compact(job)
        assert out["truncated"] is True and out["selected"] == 4 and out["not_tested"] == 2
        assert "2 of 4 selected requests were NOT tested" in out["truncated_note"]
    finally:
        conn = db.connect()
        conn.execute("DELETE FROM flows WHERE path LIKE '/authz-trunc/%'")
        conn.close()


def test_authz_compact_without_truncation_has_no_flag():
    out = mcp_server._authz_compact({"id": "x", "state": "done", "rows": [], "found": [], "log": [],
                                     "selected": 3, "not_tested": 0})
    assert "truncated" not in out


# -- 8) the two authz errors are English for lang=en ---------------------------------------------------
def test_authz_errors_are_translated(engine, wire, scan_scope):  # noqa: F811
    conn = db.connect()
    fid = db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="127.0.0.1", port=wire.port,
                         path="/nocookie", url=f"{wire.origin}/nocookie", http_version="HTTP/1.1",
                         req_headers=[["Accept", "*/*"]], req_body=None, status_code=200, resp_body=b"ok",
                         duration_ms=1.0)
    conn.close()
    try:
        engine.cookies.set("lang", "en")
        r = engine.post("/api/authz", json={"flow_ids": [fid], "low_from_flow_id": fid})
        assert r.status_code == 400
        assert r.json()["detail"] == "No session header (Cookie/Authorization/CSRF) found in the flow"
        r = engine.post("/api/authz", json={"flow_ids": [fid], "swap_with_privileged": True})
        assert r.status_code == 400 and r.json()["detail"] == "swap_with_privileged requires replace"
    finally:
        engine.cookies.delete("lang")
        conn = db.connect()
        conn.execute("DELETE FROM flows WHERE id = ?", (fid,))
        conn.close()


# -- 5) pruning never drops a running Intruder job -----------------------------------------------------
def test_prune_jobs_keeps_running_jobs(monkeypatch):
    from blackwall.web import app as webapp, intruder_routes
    jobs = {f"done{i}": {"created": 100 + i, "state": "done"} for i in range(webapp.MAX_JOBS + 3)}
    jobs["run-old"] = {"created": 1, "state": "running"}
    jobs["cancelled-old"] = {"created": 2, "state": "cancelled"}
    monkeypatch.setattr(intruder_routes, "INTRUDER_JOBS", jobs)
    webapp._prune_jobs()
    assert "run-old" in jobs and "cancelled-old" not in jobs
    assert len(jobs) == webapp.MAX_JOBS
    allrun = {f"r{i}": {"created": i, "state": "running"} for i in range(webapp.MAX_JOBS + 5)}
    monkeypatch.setattr(intruder_routes, "INTRUDER_JOBS", allrun)
    webapp._prune_jobs()
    assert len(allrun) == webapp.MAX_JOBS + 5                     # nothing running is ever dropped


# -- 9) clearing History gives the disk space back -----------------------------------------------------
def _flow_db(path):
    conn = sqlite3.connect(str(path), isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(db.SCHEMA)
    big = b"x" * 200_000
    conn.execute("BEGIN")
    for i in range(40):
        conn.execute("INSERT INTO flows (created_at, source, method, scheme, host, port, path, url, req_headers,"
                     " resp_body) VALUES (?, 'proxy', 'GET', 'https', 'h.test', 443, '/', 'https://h.test/', '[]', ?)",
                     (time.time(), big))
    conn.execute("COMMIT")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return conn


def test_clear_flows_vacuums(tmp_path):
    path = tmp_path / "c.db"
    conn = _flow_db(path)
    before = path.stat().st_size
    timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
    db.clear_flows(conn)
    assert conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == 0
    assert conn.execute("PRAGMA freelist_count").fetchone()[0] == 0
    assert path.stat().st_size < before / 10
    wal = path.with_name(path.name + "-wal")
    assert not wal.exists() or wal.stat().st_size == 0
    assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == timeout      # restored
    conn.close()


class _NoVacuum:
    """A connection whose VACUUM reports a busy database."""

    def __init__(self, conn):
        self.conn = conn

    @property
    def in_transaction(self):
        return self.conn.in_transaction

    def execute(self, sql, *a):
        if sql == "VACUUM":
            raise sqlite3.OperationalError("database is locked")
        return self.conn.execute(sql, *a)


def test_clear_flows_busy_vacuum_is_not_a_failure(tmp_path, caplog):
    conn = _flow_db(tmp_path / "b.db")
    db.clear_flows(_NoVacuum(conn))
    assert conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == 0
    assert "VACUUM skipped: database is locked" in caplog.text
    conn.close()


def test_clear_flows_inside_a_transaction_skips_vacuum(tmp_path, caplog):
    conn = _flow_db(tmp_path / "t.db")
    conn.execute("BEGIN")
    db.clear_flows(conn)
    conn.execute("COMMIT")
    assert conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == 0
    assert "open transaction" in caplog.text
    conn.close()


def test_api_clear_still_ok(engine):  # noqa: F811
    assert engine.delete("/api/flows").json() == {"ok": True}


# -- 7) decode / jwt_sign descriptions match the engine ------------------------------------------------
def test_decode_doc_lists_every_op():
    doc = mcp_server.decode.__doc__
    missing = [op for op in tools.DECODER_OPS if op not in doc]
    assert not missing


def test_jwt_sign_doc_mentions_rs256():
    doc = mcp_server.jwt_sign.__doc__
    assert '"RS256"' in doc and "private_key" in doc and "jwk" in doc


# -- 10, 11) removed endpoints ------------------------------------------------------------------------
def test_removed_endpoints(engine):  # noqa: F811
    assert engine.get("/api/decoder/ops").status_code in (404, 405)
    assert engine.post("/api/sequencer/analyze", json={"tokens": ["a", "b"]}).status_code in (404, 405)
    assert engine.post("/api/sequencer/capture", json={"flow_id": 1, "spec": "s"}).status_code in (404, 405)
    with pytest.raises(ImportError):
        importlib.import_module("blackwall.sequencer")
