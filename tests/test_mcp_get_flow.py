"""get_flow: default text output and the optional `parts` selection, end to end on the engine."""
from __future__ import annotations

import contextlib
import json
from types import SimpleNamespace

import httpx
import pytest

from blackwall import db
from blackwall import mcp_server as m
from blackwall.mcp_tools import engine as mcp_engine


@pytest.fixture
def mcp_agent(agent_api, monkeypatch):
    """The MCP tools talk to the real engine app with the agent token."""
    monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(agent_api))
    from blackwall import config     # an agent reads only flows of hosts in its strict scope (agent_api restores it)
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["app.test"]))
    return agent_api


@pytest.fixture
def flow_db():
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    conn.commit()

    def add(req_body: bytes, *, error=None, resp_body=b'{"ok":true}', path="/api/x"):
        fid = db.insert_flow(conn, source="proxy", method="POST", scheme="https", host="app.test", port=443,
                             path=path, url=f"https://app.test{path}", http_version="HTTP/1.1",
                             req_headers=[["Content-Type", "application/json"], ["Cookie", "sid=abc"]],
                             req_body=req_body, status_code=None if error else 200, reason="OK",
                             resp_headers=[["Content-Security-Policy", "default-src 'self'"]],
                             resp_body=None if error else resp_body, error=error, duration_ms=1.0)
        conn.commit()
        return fid
    yield add
    conn.execute("DELETE FROM flows")
    conn.commit()
    conn.close()


def test_default_output_is_unchanged(mcp_agent, flow_db):
    fid = flow_db(b'{"note":"hi"}')
    out = m.get_flow(fid)
    assert set(out) == {"id", "url", "status", "request", "response"}
    assert out["request"] == ('POST /api/x HTTP/1.1\nContent-Type: application/json\nCookie: sid=abc\n\n'
                              '{"note":"hi"}')
    assert out["response"] == ("HTTP/1.1 200 OK\nContent-Security-Policy: default-src 'self'\n\n"
                               '{"ok":true}')


def test_parts_selects_what_is_returned(mcp_agent, flow_db):
    fid = flow_db(b'{"note":"' + b"n" * 50 + b'"}')
    out = m.get_flow(fid, parts=["request_body"])
    assert out == {"id": fid, "url": "https://app.test/api/x", "method": "POST", "status": 200,
                   "request_body": '{"note":"' + "n" * 50 + '"}'}
    out = m.get_flow(fid, parts=["response_headers", "request_headers"])
    assert out["request_headers"] == "Content-Type: application/json\nCookie: sid=abc"
    assert out["response_headers"] == "Content-Security-Policy: default-src 'self'"
    assert "request_body" not in out and "response_body" not in out
    clipped = m.get_flow(fid, parts=["request_body"], max_body_chars=10)["request_body"]
    assert clipped.startswith('{"note":"n') and "chars truncated" in clipped
    full = m.get_flow(fid, parts=list(m.FLOW_PARTS))
    assert full["response_body"] == '{"ok":true}'


def test_parts_on_a_failed_flow(mcp_agent, flow_db):
    fid = flow_db(b"x=1", error="connection refused")
    out = m.get_flow(fid, parts=list(m.FLOW_PARTS))
    assert out["error"] == "connection refused" and out["status"] is None
    assert out["request_body"] == "x=1"
    assert "response_body" not in out and "response_headers" not in out


@pytest.mark.parametrize("bad", [[], ["body"], ["request_body", "cookies"]])
def test_parts_rejects_unknown_names(mcp_agent, flow_db, bad):
    fid = flow_db(b"")
    with pytest.raises(ValueError, match="parts must be"):
        m.get_flow(fid, parts=bad)


def test_a_method_of_any_length_does_not_fill_the_answers(mcp_agent, flow_db):
    """A page can ask with one, and so can whatever goes through the proxy."""
    fid = flow_db(b"")
    conn = db.connect()
    conn.execute("UPDATE flows SET method=? WHERE id=?", ("M" * 100_000, fid))
    conn.commit()
    conn.close()
    shown = [m.get_history()[0]["method"], m.get_coverage()["endpoints"][0]["method"], m.get_flow(fid, parts=["request_body"])["method"]]
    assert shown == ["M" * 40] * 3 and m.get_flow(fid)["request"].startswith("M" * 40 + " /api/x ")


def test_long_addresses_headers_and_errors_are_cut_and_say_so(mcp_agent, flow_db):
    long = "/" + "p" * 30_000
    fid = flow_db(b"", path=long, error="e" * 30_000)
    row, seen = m.get_history(max_path_chars=0)[0], m.get_coverage()["endpoints"][0]
    assert row["path"] == long and row["error"] == "e" * 500 + "...[29500/30000 chars cut]"
    assert seen["path"].startswith(long[:200] + "...[") and len(seen["path"]) < 250
    conn = db.connect()
    conn.execute("UPDATE flows SET resp_headers=?, error=NULL, status_code=200 WHERE id=?", (json.dumps([["X-Long", "h" * 30_000], ["X-Last", "1"]]), fid))
    conn.commit()
    conn.close()
    out = m.get_flow(fid)
    assert len(json.dumps(out)) < 21_000 and out["url"].endswith("chars cut]") and "chars cut]" in out["response"] and "Cookie: sid=abc" in out["request"]
    assert "chars cut]" in m.get_flow(fid, parts=["response_headers"])["response_headers"]


def test_the_text_of_an_approval_is_cut_in_the_status(monkeypatch):
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    answer = httpx.Response(200, json={"approvals": [{"id": 1, "what": "w" * 5000}, {"id": 2, "what": "short"}]})
    monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(SimpleNamespace(get=lambda *a, **k: answer)))
    assert [len(a["what"]) for a in m.get_agent_status()["approvals"]] == [1000 + len("...[4000/5000 chars cut]"), 5]
