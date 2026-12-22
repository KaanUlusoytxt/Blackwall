"""Intruder group 3: slow rows in the MCP summary, flow_id per result row, regex timeouts in
grep_extract / recursive grep, and jwt_sign's private_key_pem / jku over MCP."""
from __future__ import annotations

import base64
import json

import pytest

from blackwall import db, mcp_server, payloads
from blackwall.mcp_tools import engine as mcp_engine
from blackwall.web import intruder_routes
from test_field_gaps import _ClientOf
from test_tool_options import _intruder, _wait


# -- 1. slow rows are surfaced in a large table (time-based blind SQLi) -------------------------------------
def _rows(n, dur=95):
    return [{"index": i, "payloads": [f"p{i}"], "status": 200, "length": 3050, "duration_ms": dur,
             "error": None} for i in range(1, n + 1)]


@pytest.mark.parametrize("n", [200, 300])
def test_one_slow_row_is_shown(n):
    rows = _rows(n)
    rows[149]["duration_ms"] = 10100           # same status and length, only slower
    out = mcp_server._intruder_rows(rows)
    assert any(r["index"] == 150 for r in out["results"])
    assert out["slow"] == 1
    assert out["groups"] == [{"status": 200, "length": 3050, "count": n, "duration_ms": {"min": 95, "max": 10100}}]
    assert "slow" in out["results_note"]


def test_all_equally_slow_marks_nothing_slow():
    out = mcp_server._intruder_rows(_rows(200, dur=10_000))
    assert "slow" not in out and out["omitted"] == 100


def test_no_duration_is_never_slow():
    rows = _rows(200)
    for r in rows:
        r["duration_ms"] = None
    out = mcp_server._intruder_rows(rows)
    assert "slow" not in out and out["groups"][0]["duration_ms"] is None


def test_session_notes_row_is_rare():
    rows = _rows(200)
    rows[180]["session_notes"] = ["jar: Set-Cookie session replaced"]
    out = mcp_server._intruder_rows(rows)
    assert any(r["index"] == 181 for r in out["results"])


def test_small_table_unchanged():
    rows = _rows(50)
    rows[10]["duration_ms"] = 10100
    assert mcp_server._intruder_rows(rows) == {"results": rows}


# -- 2. every stored result row carries its History flow id -------------------------------------------------
def test_result_rows_carry_their_flow_id(api, wire):
    st = _intruder(api, wire, [f"p{i}" for i in range(230)])      # > one History batch
    assert st["state"] == "done" and len(st["results"]) == 230
    ids = [r["flow_id"] for r in st["results"]]
    assert len(set(ids)) == 230
    conn = db.connect()
    try:
        for r in st["results"][:: 23]:
            f = conn.execute("SELECT source, path FROM flows WHERE id = ?", (r["flow_id"],)).fetchone()
            assert f["source"] == "intruder" and f["path"] == f"/item/{r['payloads'][0]}"
    finally:
        conn.close()


def test_no_flow_id_without_history(api, wire):
    st = _intruder(api, wire, ["a", "b"], save_history=False)
    assert st["state"] == "done" and not any("flow_id" in r for r in st["results"])


def test_no_flow_id_when_history_write_fails(api, wire, monkeypatch):
    def boom(rows):
        raise RuntimeError("disk full")
    monkeypatch.setattr(intruder_routes, "_intruder_flush", boom)
    st = _intruder(api, wire, ["a", "b"])
    assert st["state"] == "done" and not any("flow_id" in r for r in st["results"])


@pytest.fixture
def engine(api, monkeypatch):
    monkeypatch.setattr(mcp_engine, "_client", lambda: _ClientOf(api))
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    return api


def test_mcp_row_passes_flow_id_and_regex_timeout():
    data = {"state": "done", "grep_terms": [], "results": [
        {"index": 0, "payloads": ["a"], "status": 200, "length": 1, "duration_ms": 3.2, "error": None,
         "flow_id": 42, "regex_timeout": True},
        {"index": 1, "payloads": ["b"], "status": 200, "length": 1, "duration_ms": 3.2, "error": None}]}
    rows = _mcp_rows(data)
    assert rows[0]["flow_id"] == 42 and rows[0]["regex_timeout"] is True
    assert "flow_id" not in rows[1] and "regex_timeout" not in rows[1]


def _mcp_rows(data):
    """Run run_intruder's row mapping on a canned engine status (no engine needed)."""
    class C:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, json=None):
            return _R({"job_id": "j"})

        def get(self, url):
            return _R(data)

    class _R:
        status_code = 200

        def __init__(self, d):
            self.d = d

        def json(self):
            return self.d

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(mcp_engine, "_client", lambda: C())
        mp.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
        mp.setattr(mcp_engine, "_raise_for", lambda r: None)
        mp.setattr(mcp_engine, "_require_allowed", lambda h: None)
        fn = getattr(mcp_server.run_intruder, "fn", mcp_server.run_intruder)
        out = fn(request_text="GET /§a§ HTTP/1.1\nHost: 127.0.0.1\n\n", payload_sets=[["a", "b"]],
                 target="http://127.0.0.1:1")
    finally:
        mp.undo()
    return out["results"]


# -- 3. a regex timeout is not a "no match" ------------------------------------------------------------------
SLOW_RX = r"slow((?:\w+)+)!"


def _fake_extract_ex(real):
    def f(rx, text):
        return (None, True) if rx == SLOW_RX else real(rx, text)
    return f


def test_grep_extract_timeout_is_flagged(api, wire, monkeypatch):
    monkeypatch.setattr(payloads, "extract_ex", _fake_extract_ex(payloads.extract_ex))
    st = _intruder(api, wire, ["a"], grep_extract=[SLOW_RX, r"(HTTP)"])
    r = st["results"][0]
    assert r["regex_timeout"] is True and r["extract"][0] is None


def test_grep_extract_plain_no_match_is_not_a_timeout(api, wire):
    st = _intruder(api, wire, ["a"], grep_extract=[r"zzz-not-there-(\d+)"])
    r = st["results"][0]
    assert r["extract"] == [None] and "regex_timeout" not in r


def _recursive(api, wire, regex):
    req = f"GET /item/§x§ HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\n"
    r = api.post("/api/intruder/start", json={
        "request_text": req, "scheme": "http", "host": "127.0.0.1", "port": wire.port, "attack": "sniper",
        "payload_specs": [{"type": "recursive", "regex": regex, "initial": "x", "count": 3}]})
    assert r.status_code == 200, r.text
    return _wait(api, r.json()["job_id"])


def test_recursive_grep_timeout_stop_reason(api, wire, monkeypatch):
    monkeypatch.setattr(payloads, "extract_ex", _fake_extract_ex(payloads.extract_ex))
    st = _recursive(api, wire, SLOW_RX)
    assert "timed out" in st["stopped"] and "no match" not in st["stopped"].split("(")[0]
    assert st["results"][0]["regex_timeout"] is True


def test_recursive_grep_no_match_stop_reason(api, wire):
    st = _recursive(api, wire, r"zzz-not-there-(\d+)")
    assert st["stopped"].startswith("no match") and "regex_timeout" not in st["results"][0]


def test_real_catastrophic_regex_is_reported_as_timeout():
    """The underlying behaviour: extract() hides a timeout as None, extract_ex() tells it apart."""
    rx = r"csrf=((?:\w+)+)!"
    assert payloads.extract(rx, "csrf=" + "a" * 34 + "?") is None
    assert payloads.extract_ex(rx, "csrf=" + "a" * 34 + "?") == (None, True)


# -- 4. jwt_sign over MCP passes private_key_pem and jku on --------------------------------------------------
def _hdr(token):
    h = token.split(".")[0]
    return json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))


def test_mcp_jwt_sign_jku_and_key_reuse(engine):
    fn = getattr(mcp_server.jwt_sign, "fn", mcp_server.jwt_sign)
    first = fn(payload={"sub": "administrator"}, alg="RS256")
    url = "https://exploit.example/.well-known/jwks.json"
    again = fn(payload={"sub": "administrator"}, alg="RS256", private_key_pem=first["private_key"], jku=url)
    h = _hdr(again["token"])
    assert h["jku"] == url and "jwk" not in h
    assert again["jwks"]["keys"][0]["n"] == first["jwks"]["keys"][0]["n"]     # same key reused


def test_session_notes_on_every_row_do_not_hide_the_outlier():
    """A session rule that leaves a note on every request must not push the one odd status out of the shown rows."""
    from blackwall import mcp_server as m
    rows = [{"index": i, "payloads": [f"p{i}"], "status": 200, "length": 3050, "error": None, "grep": {},
             "duration_ms": 95, "session_notes": ["macro ran"]} for i in range(1, 301)]
    rows[249]["status"] = 302
    out = m._intruder_rows(rows)
    assert any(r["index"] == 250 for r in out["results"])
