"""Authz tester, field round: a state-changing replay that succeeds as another identity is flagged (row, summary,
warning) without touching the verdict, and the MCP tool does not replay state-changing requests in a host-wide run
unless asked (flow_ids or replay_writes=True). The engine / UI default is unchanged."""
from __future__ import annotations

import json

import pytest

from blackwall import active, authz, db
from test_authz import _App, _flow, _flow_resp, _wait, app_server, mcp  # noqa: F401

NOTE = ("the low-privileged replay of a state-changing request succeeded (2xx): it may have changed the target; "
        "check and clean up")


@pytest.fixture(autouse=True)
def _fresh_history():
    """Host-wide runs select every flow of 127.0.0.1: start each test from an empty History (test database)."""
    db.init_db()
    conn = db.connect()
    try:
        conn.execute("DELETE FROM flows")
    finally:
        conn.close()


def _contact(port, sess="sessA"):
    body = json.dumps({"contactId": "c-1"}).encode()
    f = _flow(port, sess, "/api/contact", "POST", body)
    _flow_resp(f, json.dumps({"contact": "c-1", "owner": "y" * 80}), status=201)
    return f


# -- units -------------------------------------------------------------------------------------------
def test_write_succeeded_rule():
    mk = lambda t, st=200: active.Resp(st, t, [], 0.0)
    assert authz.write_succeeded("POST", mk('{"id": 7}', 201))
    assert authz.write_succeeded("delete", mk("", 204))
    assert not authz.write_succeeded("GET", mk('{"id": 7}'))            # not a write
    assert not authz.write_succeeded("OPTIONS", mk(""))
    assert not authz.write_succeeded("POST", mk('{"err":"no"}', 403))    # not 2xx
    assert not authz.write_succeeded("POST", mk('{"success": false}'))   # 2xx refusal (negative_body)
    assert not authz.write_succeeded("POST", mk('{"error": "denied"}'))
    rx = authz.TimedRegex("(?i)not allowed")
    assert not authz.write_succeeded("POST", mk("<p>Not allowed</p>"), rx)   # enforce_regex says denied
    assert authz.write_succeeded("POST", mk("<p>created</p>"), rx)
    assert not authz.write_succeeded("POST", active.Resp(None, "", [], 0.0, error="timeout"))


# -- engine ------------------------------------------------------------------------------------------
def test_low_write_2xx_is_flagged_and_the_verdict_is_unchanged(api, scan_scope, app_server):
    a = _contact(app_server)
    b = _flow(app_server, "sessB", "/own/200")
    job = _wait(api, api.post("/api/authz", json={"flow_ids": [a], "low_from_flow_id": b, "unauth": True}).json()["job_id"])
    row = job["rows"][0]
    # the low replay was really sent and succeeded: same verdict logic as before (status 201 -> 200: unknown)
    assert row["low"]["status"] == 200 and row["low"]["verdict"] == "unknown"
    assert row["low"]["state_changed"] is True
    assert row["state_changed_as_low"] is True and row["state_change_note"] == NOTE
    # the unauth replay was refused (401): not flagged
    assert row["unauth"]["status"] == 401 and "state_changed" not in row["unauth"]


def test_refusing_2xx_body_and_get_are_not_flagged(api, scan_scope, app_server):
    a = _flow(app_server, "sessA", "/api/grant", "POST", b'{"user":"7"}')
    _flow_resp(a, '{"success": true, "n": "' + "x" * 40 + '"}')
    b = _flow(app_server, "sessB", "/own/200")
    _App.grants = 1
    g = _flow(app_server, "sessA", "/leaky/100")         # a GET that leaks: bypassed, but not a write
    job = _wait(api, api.post("/api/authz", json={"flow_ids": [a, g], "low_from_flow_id": b,
                                                  "unauth": False}).json()["job_id"])
    rows = {r["flow_id"]: r for r in job["rows"]}
    assert rows[a]["low"]["status"] == 200 and rows[a]["low"]["verdict"] == "enforced"   # {"success": false}
    assert "state_changed" not in rows[a]["low"] and "state_changed_as_low" not in rows[a]
    assert "state_changed_as_low" not in rows[g]


def test_ui_host_run_still_replays_writes(api, scan_scope, app_server):
    """The engine default (what the Authz screen sends) is unchanged: a host-wide run replays a POST."""
    a = _contact(app_server)
    b = _flow(app_server, "sessB", "/own/200")
    r = api.post("/api/authz", json={"host": "127.0.0.1", "path_prefix": "/api/contact", "low_from_flow_id": b,
                                     "unauth": False})
    assert r.status_code == 200 and "skipped_writes" not in r.json()
    job = _wait(api, r.json()["job_id"])
    assert [x["flow_id"] for x in job["rows"]] == [a] and job["rows"][0]["low"]["state_changed"] is True
    assert any(s["path"] == "/api/contact" for s in _App.seen)


# -- MCP ---------------------------------------------------------------------------------------------
def test_mcp_flags_a_successful_low_write(api, scan_scope, mcp, app_server):
    a = _contact(app_server)
    b = _flow(app_server, "sessB", "/own/200")
    out = mcp.run_authz(flow_ids=[a], low_from_flow_id=b, unauth=False, max_wait=20)
    assert next(iter(out)) == "warning"                   # the first key of the reply
    assert "1 state-changing request(s) succeeded" in out["warning"] and "\n" not in out["warning"]
    assert out["summary"]["low_writes_2xx"] == 1
    row = out["rows"][0]
    assert row["state_changed_as_low"] is True and row["state_change_note"] == NOTE
    assert row["low"]["verdict"] == "unknown"             # verdict untouched
    assert "skipped_writes" not in out["summary"]         # flow_ids given: nothing skipped


def test_mcp_no_warning_without_a_successful_write(api, scan_scope, mcp, app_server):
    a = _flow(app_server, "sessA", "/leaky/100")
    b = _flow(app_server, "sessB", "/own/200")
    out = mcp.run_authz(flow_ids=[a], low_from_flow_id=b, unauth=False, max_wait=20)
    assert "warning" not in out and "low_writes_2xx" not in out["summary"]


def test_mcp_host_run_skips_writes_by_default(api, scan_scope, mcp, app_server):
    w = _contact(app_server)
    g = _flow(app_server, "sessA", "/leaky/100")
    b = _flow(app_server, "sessB", "/own/200")
    _App.seen = []
    out = mcp.run_authz(host="127.0.0.1", low_from_flow_id=b, unauth=False, max_wait=20)
    rows = {r["flow_id"]: r for r in out["rows"]}
    assert rows[w]["skipped"] == ("state-changing request not replayed in a host-wide run; pass flow_ids or "
                                  "replay_writes=True")
    assert "low" not in rows[w]
    assert out["summary"]["skipped_writes"] == 1
    assert "replay_writes=True" in out["skipped_writes_note"]
    assert "warning" not in out
    # nothing was sent for the POST; the GETs were tested
    assert all(s["path"] != "/api/contact" for s in _App.seen)
    assert rows[g]["low"]["verdict"] == "bypassed"


def test_mcp_host_run_of_writes_only_is_not_an_error(api, scan_scope, mcp, app_server):
    w = _contact(app_server)
    b = _flow(app_server, "sessB", "/own/200")
    out = mcp.run_authz(host="127.0.0.1", path_prefix="/api/contact", low_from_flow_id=b, unauth=False, max_wait=20)
    assert [r["flow_id"] for r in out["rows"]] == [w] and out["summary"]["skipped_writes"] == 1
    assert out["state"] == "done" and _App.seen == []


def test_mcp_replay_writes_and_flow_ids_restore_the_old_behaviour(api, scan_scope, mcp, app_server):
    w = _contact(app_server)
    b = _flow(app_server, "sessB", "/own/200")
    out = mcp.run_authz(host="127.0.0.1", path_prefix="/api/contact", low_from_flow_id=b, unauth=False,
                        replay_writes=True, max_wait=20)
    assert out["rows"][0]["state_changed_as_low"] is True and "skipped_writes" not in out["summary"]
    _App.seen = []
    out = mcp.run_authz(flow_ids=[w], host="127.0.0.1", low_from_flow_id=b, unauth=False, max_wait=20)
    assert out["rows"][0].get("skipped") is None and out["summary"]["low_writes_2xx"] == 1
    assert [s["path"] for s in _App.seen] == ["/api/contact"]
