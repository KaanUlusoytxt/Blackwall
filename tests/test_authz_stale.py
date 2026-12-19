"""Authz tester, field fixes: a stale privileged original (401/403) compares nothing, a fresh privileged session
from ``priv_from_flow_id``, conditional headers dropped and a 304 original."""
from __future__ import annotations

import json
import logging

import pytest

from blackwall import db
from test_authz import CSRF, _App, _flow, _other_host_flow, _wait, app_server, mcp  # noqa: F401

CONDITIONAL = ("if-none-match", "if-modified-since", "if-match", "if-unmodified-since", "if-range")
TOKEN = "Bearer PRIV-TOKEN-VALUE-7f3a"


def _run(api, **body):
    r = api.post("/api/authz", json=body)
    assert r.status_code == 200, r.text
    return _wait(api, r.json()["job_id"])


def _wrong_csrf_flow(port, path):
    """A flow with a valid cookie but a CSRF header the app refuses: the original answers 403."""
    conn = db.connect()
    try:
        return db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="127.0.0.1", port=port,
                              path=path, url=f"http://127.0.0.1:{port}{path}", http_version="HTTP/1.1",
                              req_headers=[("Host", f"127.0.0.1:{port}"), ("Cookie", "s=sessA"), (CSRF, "csrf-old")],
                              req_body=None, status_code=200)
    finally:
        conn.close()


def test_stale_original_401_makes_every_replay_unknown(api, scan_scope, mcp, app_server):
    stale = _flow(app_server, "sessOld", "/leaky/100")      # yesterday's session: 401 today
    low = _flow(app_server, "sessB", "/own/200")
    out = mcp.run_authz(flow_ids=[stale], low_from_flow_id=low, unauth=True, max_wait=20)
    row = out["rows"][0]
    assert row["orig"]["status"] == 401 and row["orig"]["source"] == "resent" and row["orig"]["stale"] is True
    for mode in ("low", "unauth"):
        assert row[mode]["verdict"] == "unknown"
        assert row[mode]["reason"] == "original is not authorized (401): its session is stale, nothing to compare"
    assert out["issues"] == []
    assert out["summary"]["stale_originals"] == 1 and out["summary"]["unauth"] == {"unknown": 1}
    assert "priv_from_flow_id" in out["stale_note"]
    # nothing but the original was sent for the row: a replay compared with a refused original proves nothing
    assert [s["path"] for s in _App.seen] == ["/leaky/100"]


def test_stale_original_403_is_unknown_too(api, scan_scope, app_server):
    f = _wrong_csrf_flow(app_server, "/leaky/100")
    job = _run(api, flow_ids=[f], unauth=True, swap_with_privileged=True, replace=[{"from": "100", "to": "200"}])
    row = job["rows"][0]
    assert row["orig_status"] == 403 and row["stale_original"] is True
    assert row["unauth"]["verdict"] == row["swap"]["verdict"] == "unknown"
    assert "(403)" in row["unauth"]["reason"]
    assert job["found"] == []


def test_priv_from_flow_id_resends_the_stale_original_with_the_fresh_session(api, scan_scope, app_server):
    stale = _flow(app_server, "sessOld", "/leaky/100")
    fresh = _flow(app_server, "sessA", "/own/100", extra=[("Authorization", TOKEN)])
    low = _flow(app_server, "sessB", "/own/200")
    job = _run(api, flow_ids=[stale], priv_from_flow_id=fresh, low_from_flow_id=low, unauth=True,
               swap_with_privileged=True, replace=[{"from": "100", "to": "200"}])
    row = job["rows"][0]
    assert row["orig_status"] == 200 and not row.get("stale_original")
    assert row["priv_session"] == ["Authorization", "Cookie", CSRF]          # names only
    assert row["unauth"]["verdict"] == "enforced" and row["unauth"]["status"] == 401
    assert row["low"]["verdict"] == "bypassed"           # /leaky hands B the first tenant's record: normal verdict
    assert row["swap"]["verdict"] == "bypassed"
    orig = next(s for s in _App.seen if s["path"] == "/leaky/100" and s["headers"].get("Cookie") == "s=sessA")
    assert orig["headers"][CSRF] == "csrf-sessA" and orig["headers"]["Authorization"] == TOKEN
    assert orig["headers"]["X-Other"] == "keep-me-sessOld"     # other headers are the tested flow's
    swap = [s for s in _App.seen if s["path"] == "/leaky/200" and s["headers"].get("Cookie") != "s=sessB"]
    assert swap and all(s["headers"]["Cookie"] == "s=sessA" for s in swap)     # the fresh session, swapped id
    assert not any(s["headers"].get("Cookie") == "s=sessOld" for s in _App.seen)
    # the unauthenticated replay carries neither session
    unauth = [s for s in _App.seen if "Cookie" not in s["headers"]]
    assert unauth and all("Authorization" not in s["headers"] for s in unauth)


def test_priv_from_flow_id_does_not_touch_an_original_taken_from_history(api, scan_scope, app_server):
    a = _flow(app_server, "sessOld", "/api/grant", "POST", b'{"x":1}', resp_body=b'{"success": true, "n": "' + b"x" * 40 + b'"}')
    fresh = _flow(app_server, "sessA", "/own/100")
    job = _run(api, flow_ids=[a], priv_from_flow_id=fresh, unauth=True)
    row = job["rows"][0]
    assert row["orig_source"] == "history" and "priv_session" not in row
    assert _App.grants == 0                            # the state-changing original was not re-sent


def test_priv_from_flow_id_from_another_host_is_refused_and_never_sent(api, app_server):
    from blackwall import config
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1", "127.0.0.2"]))
    try:
        a = _flow(app_server, "sessOld", "/leaky/100")
        foreign = _other_host_flow(app_server)
        r = api.post("/api/authz", json={"flow_ids": [a], "priv_from_flow_id": foreign})
        assert r.status_code == 400 and "another host" in r.text and "priv_from_flow_id" in r.text
        assert not _App.seen
        config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
        assert api.post("/api/authz", json={"flow_ids": [a], "priv_from_flow_id": foreign}).status_code == 403
        assert api.post("/api/authz", json={"flow_ids": [a], "priv_from_flow_id": 99999999}).status_code == 404
        assert not _App.seen
    finally:
        config.save(before)


def test_mcp_priv_from_flow_id_host_must_be_allowed(api, scan_scope, mcp, app_server):
    a = _flow(app_server, "sessOld", "/leaky/100")
    foreign = _other_host_flow(app_server, "evil.example")
    with pytest.raises(ValueError, match="allow-list"):
        mcp.run_authz(flow_ids=[a], priv_from_flow_id=foreign)
    assert not _App.seen


def test_conditional_headers_are_never_sent(api, scan_scope, app_server):
    cond = [("If-None-Match", '"v1"'), ("If-Modified-Since", "Wed, 18 Dec 2026 10:00:00 GMT"),
            ("If-Match", '"v1"'), ("If-Unmodified-Since", "Wed, 18 Dec 2026 10:00:00 GMT"), ("If-Range", '"v1"')]
    a = _flow(app_server, "sessA", "/etag/100?portalId=100", extra=cond)
    b = _flow(app_server, "sessB", "/own/200")
    job = _run(api, flow_ids=[a], low_from_flow_id=b, unauth=True, swap_with_privileged=True,
               replace=[{"from": "100", "to": "200"}])
    row = job["rows"][0]
    assert row["orig_status"] == 200 and row["orig_len"] > 0      # a body, not a 304
    assert len(_App.seen) >= 4
    for s in _App.seen:
        assert not {k.lower() for k in s["headers"]} & set(CONDITIONAL), s


def test_original_answering_304_is_unknown(api, scan_scope, app_server):
    a = _flow(app_server, "sessA", "/always304/100")
    job = _run(api, flow_ids=[a], unauth=True)
    row = job["rows"][0]
    assert row["orig_status"] == 304 and not row.get("stale_original")
    assert row["unauth"]["verdict"] == "unknown" and "304" in row["unauth"]["reason"]
    assert job["found"] == []


def test_priv_header_values_never_appear_in_output_or_log(api, scan_scope, mcp, app_server, caplog):
    caplog.set_level(logging.DEBUG)
    stale = _flow(app_server, "sessOld", "/leaky/100")
    fresh = _flow(app_server, "sessFRESHVALUE", "/own/100", extra=[("Authorization", TOKEN)])
    out = mcp.run_authz(flow_ids=[stale], priv_from_flow_id=fresh, unauth=True, max_wait=20)
    job = api.get(f"/api/tools/job/{out['job_id']}").json()
    assert out["rows"][0]["orig"]["session_from_flow"] == ["Authorization", "Cookie", CSRF]
    for text in (json.dumps(out), json.dumps(job), caplog.text):
        assert "PRIV-TOKEN-VALUE" not in text and "sessFRESHVALUE" not in text
    # the session did travel: the value reached the target (sessFRESHVALUE is unknown there, hence 401)
    assert any(s["headers"].get("Authorization") == TOKEN for s in _App.seen)
