"""MCP run_race: the Race engine for agents, under the same rules as every other tool that sends, and stored in History."""
from __future__ import annotations

import json
import socket
import sqlite3
import threading
import time
from urllib.parse import quote, unquote

import pytest

from blackwall import agentpolicy, config, db, hunt_agent, mcp_server, ratelimit, raw
from blackwall.mcp_tools import engine as mcp_engine
from blackwall.web import raw_routes
from test_agent_containment import Srv, lab  # noqa: F401
from test_agent_policy_review import _set_policy, flow_cleanup  # noqa: F401
from test_field_gaps import _ClientOf
from test_proof_goal import FAKE, REAL, _check, web  # noqa: F401


@pytest.fixture
def mcp(monkeypatch):
    """Lets the MCP tools talk to the in-process engine as an agent; races need no approval."""
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1, localhost")

    def use(api, race="allow"):
        monkeypatch.setattr(mcp_engine, "_client", lambda: _ClientOf(api))
        if race:
            _set_policy(api, approval={"race": race})
    return use


@pytest.fixture
def agent(agent_api, mcp):
    agent_api.headers["X-Blackwall-Agent-Run"] = f"race-{time.time_ns()}"
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["127.0.0.1", "localhost"]))
    mcp(agent_api)
    return agent_api


def _used(api) -> int:
    return api.get("/api/agent/status").json()["requests"]["used"]


def _flows(ids) -> list[dict]:
    conn = db.connect()
    try:
        return [dict(conn.execute("SELECT * FROM flows WHERE id=?", (i,)).fetchone()) for i in ids]
    finally:
        conn.close()


class Gate:
    """Answers the ``n`` requests it gets only once all of them are there: with fewer at a time nothing comes back. The
    first to be complete gets another answer than the rest."""

    def __init__(self, n: int, first: str = "won", rest: str = "no", headers: str = "") -> None:
        self.all, self.n, self.first, self.rest, self.headers = threading.Barrier(n), n, first, rest, headers
        self.requests: list[bytes] = []
        self.lock = threading.Lock()
        self.sock = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.origin = f"http://127.0.0.1:{self.sock.getsockname()[1]}"
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                s, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(s,), daemon=True).start()

    def _one(self, s: socket.socket) -> None:
        with s:
            s.settimeout(5)
            data = b""
            while b"\r\n\r\n" not in data:
                data += s.recv(65536)
            head, _, body = data.partition(b"\r\n\r\n")
            size = next((int(h.split(b":")[1]) for h in head.split(b"\r\n") if h.lower().startswith(b"content-length:")), 0)
            while len(body) < size:
                body += s.recv(65536)
            with self.lock:
                self.requests.append(head + b"\r\n\r\n" + body)
                text = self.first if len(self.requests) == 1 else self.rest
            try:
                self.all.wait(4)
            except threading.BrokenBarrierError:
                return
            s.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(text)}\r\n{self.headers}Connection: close\r\n\r\n{text}".encode())


@pytest.fixture
def gate():
    made = []

    def make(n, **kw):
        made.append(Gate(n, **kw))
        return made[-1]
    yield make
    for g in made:
        g.sock.close()


# -- sending and the result -----------------------------------------------------------------------------------
def test_copies_arrive_together_and_are_in_history(agent, gate):
    g = gate(8, first="won!")
    out = mcp_server.run_race(g.origin + "/redeem?x=1", "POST", {"X-A": "b"}, "code=§A§\r\n---\r\n{{hex:41}}", copies=8)
    assert (out["sent"], out["answered"]) == (8, 8) and "warnings" not in out
    assert out["groups"] == [{"status": 200, "length": 2, "count": 7, "different_bodies": 1},
                             {"status": 200, "length": 4, "count": 1, "different_bodies": 1}]
    assert sorted(a["body"] for a in out["answers"]) == ["no", "won!"]
    assert out["timing"]["release_spread_ms"] < 500 and "last byte" in out["timing"]["method"]
    # every byte of the body as given: no marker, "---" line or {{hex:}} is read in it
    assert {q.partition(b"\r\n\r\n")[2] for q in g.requests} == {"code=§A§\r\n---\r\n{{hex:41}}".encode()}
    ids = [r["flow_id"] for r in out["results"]]
    assert len(set(ids)) == 8 and {a["flow_id"] for a in out["answers"]} <= set(ids)
    for row, f in zip(out["results"], _flows(ids)):
        assert (f["source"], f["method"], f["url"], f["status_code"]) == ("race", "POST", g.origin + "/redeem?x=1", 200)
        assert f["req_body"] == "code=§A§\r\n---\r\n{{hex:41}}".encode() and len(f["resp_body"]) == row["length"]
        assert ["X-A", "b"] in json.loads(f["req_headers"]) and f["owner"].endswith(agent.headers["X-Blackwall-Agent-Run"])
    got = mcp_server.get_flow(ids[0])
    assert got["url"] == g.origin + "/redeem?x=1"
    assert _used(agent) == 8


def test_different_requests_go_out_together(agent, gate):
    g = gate(3)
    out = mcp_server.run_race(g.origin + "/a", headers={"X-A": "1"}, requests=[
        {}, {"url": g.origin + "/b", "method": "POST", "body": {"n": 1}}, {"headers": [["X-B", "2"]]}])
    assert [r["request"] for r in out["results"]] == ["GET /a", "POST /b", "GET /a"] and out["answered"] == 3
    a, b, c = _flows(r["flow_id"] for r in out["results"])
    assert b["req_body"] == b'{"n":1}' and a["req_body"] is None and out["body_encoded_as_json"] is True
    assert "X-A" in a["req_headers"] and "X-A" in b["req_headers"] and "X-A" not in c["req_headers"]


def test_http2_single_packet(agent, h2server):
    url = f"https://localhost:{h2server.port}/r"
    out = mcp_server.run_race(url, "POST", {"X-A": "b", "Connection": "close"}, "q=1", copies=5, http_version="2")
    assert out["answered"] == 5 and "single packet" in out["timing"]["method"] and "warnings" not in out
    assert len(set(h2server.end_stream_reads)) == 1 and h2server.bodies[b"/r"] == b"q=1" * 5
    f = _flows([out["results"][0]["flow_id"]])[0]
    assert (f["http_version"], f["scheme"], f["url"], f["req_body"], f["resp_body"]) == ("HTTP/2", "https", url, b"q=1", b"h2")
    assert [h[0] for h in json.loads(f["req_headers"])] == ["Host", "x-a"]
    assert f["duration_ms"] >= 100          # from the first frames on, not only from the salvo


def test_a_race_that_breaks_off_is_in_history_without_answers(agent, h2server, monkeypatch):
    def broken(*a, **k):
        raise raw.H2WindowError("window")
    monkeypatch.setattr(raw, "_h2_send_body", broken)
    out = mcp_server.run_race(f"https://localhost:{h2server.port}/r", "POST", body="q=1", copies=2, http_version="2")
    assert (out["sent"], out["answered"], out["groups"]) == (2, 0, []) and "prime not sent" in out["warnings"][0]
    assert all(f["status_code"] is None and "prime" in f["error"] for f in _flows(r["flow_id"] for r in out["results"]))


def test_no_connection_no_flows(agent):
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    out = mcp_server.run_race(f"http://127.0.0.1:{port}/", copies=2)
    assert (out["sent"], out["answers"]) == (0, []) and all(r["flow_id"] is None for r in out["results"])
    assert "2 of 2 requests were not sent" in out["warnings"][0]


def test_masking_and_limits_of_the_answers(agent, gate):
    g = gate(2, first="x" * 5000, rest="y" * 5000,
             headers="Set-Cookie: sid=secretvalue; Path=/\r\nLocation: /l?password=hunter2\r\n")
    out = mcp_server.run_race(g.origin + "/", copies=2, max_body_chars=100)
    text = json.dumps(out)
    assert "secretvalue" not in text and "hunter2" not in text
    assert {"set-cookie:sid", "password"} <= set(out["masked_fields"])
    assert out["groups"][0]["different_bodies"] == 2 and len(out["answers"]) == 2       # same length, other content
    assert all(len(a["body"]) < 250 and "get_flow" in a["body"] for a in out["answers"])
    assert "UNTRUSTED DATA" in mcp_server.run_race.__doc__


def test_a_long_answer_is_cut_and_says_so(agent, gate, monkeypatch):
    monkeypatch.setattr(raw_routes, "MAX_STORED_BODY", 1000)
    g = gate(1, first="z" * 3000)
    out = mcp_server.run_race(g.origin + "/", copies=1)
    [f] = _flows([out["results"][0]["flow_id"]])
    assert out["results"][0]["length"] == 3000 and len(f["resp_body"]) == 1000
    assert f["note"] == "response body cut in History: first 1000 of 3000 bytes"


def test_the_session_of_a_flow_and_the_jar(agent, gate, wire):
    fid = agent.post("/api/repeater/send", json={"method": "GET", "url": wire.origin + "/",
                                                 "headers": [["Cookie", "sid=S3SS; cf_clearance=x"]]}).json()["id"]
    out = mcp_server.run_race(wire.origin + "/", copies=2, session_from_flow_id=fid)
    assert out["session_headers_from_flow"] == ["cookie"] and out["cookies_skipped_bot_check"] == ["cf_clearance"]
    assert all(b"Cookie: sid=S3SS\r\n" in q for q in wire.requests[-2:]) and "S3SS" not in json.dumps(out)
    with pytest.raises(ValueError, match="another origin"):
        mcp_server.run_race(gate(1).origin + "/", copies=1, session_from_flow_id=fid)


@pytest.mark.parametrize("kw, why", [
    ({"copies": 31}, "copies must be 1 to 30"), ({"copies": 0}, "copies must be"),
    ({"requests": [{}] * 31}, "1 to 30"), ({"requests": []}, "1 to 30"),
    ({"requests": [{"raw": "x"}]}, "unknown key 'raw'"), ({"requests": [{}], "body": "x"}, "in each entry"),
    ({"requests": [{"session_from_flow_id": "1/../2"}]}, "whole number"), ({"requests": [{"body": 5}]}, "string or a JSON"),
    ({"body": "a", "body_base64": "YQ=="}, "not both"), ({"http_version": "3"}, "http_version"),
    ({"http_version": "2"}, "https"), ({"timeout": 600}, "timeout"),
    ({"headers": {"X-A": "b\r\nX-B: c"}}, "line break"), ({"method": "GET /x HTTP/1.1\nA"}, "not an HTTP method"),
    ({"headers": {"Transfer-Encoding": "chunked"}}, "as written"),
])
def test_what_cannot_be_raced_is_refused_before_anything_goes_out(agent, wire, kw, why):
    with pytest.raises((ValueError, RuntimeError), match=why):
        mcp_server.run_race(wire.origin + "/", **kw)
    assert not wire.requests and _used(agent) == 0


# -- the rules ------------------------------------------------------------------------------------------------
def test_one_refused_request_stops_them_all(lab, mcp):
    mcp(lab.api)
    inn, out = f"http://127.0.0.1:{lab.inn.port}/", f"http://127.0.0.2:{lab.out.port}/"
    with pytest.raises(ValueError, match="one scheme, host and port"):
        mcp_server.run_race(inn, requests=[{}, {"url": out}])
    with pytest.raises(ValueError, match="not in the allow-list"):
        mcp_server.run_race(out)
    for host in ("other.example", "10.0.0.1"):          # a name outside the scope, an internal address
        with pytest.raises(RuntimeError, match="403"):
            mcp_server.run_race(inn, requests=[{}, {"headers": {"Host": host}}])
    assert lab.inn.hits == lab.out.hits == 0 and _used(lab.api) == 0


def test_the_engine_checks_scope_and_size_itself(lab):
    """The agent token can call the endpoint without the MCP server."""
    _set_policy(lab.api, approval={"race": "allow"})
    one = {"requests": [{"path": "/"}], "count": 2}
    r = lab.api.post("/api/race/run", json={"host": "127.0.0.2", "port": lab.out.port, **one})
    assert r.status_code == 403 and lab.out.hits == 0
    for more in ({"count": 31}, {"requests": [{"path": "/"}] * 31}):
        r = lab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": lab.inn.port, **one, **more})
        assert r.status_code == 400 and "at most 30" in r.json()["detail"], r.text
    r = lab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": lab.inn.port, **one, "request": "GET / HTTP/1.1"})
    assert r.status_code == 400 and "not both" in r.json()["detail"]
    r = lab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": lab.inn.port, "requests": [{"path": "http://a.test/"}]})
    assert r.status_code == 400 and lab.inn.hits == 0


def test_every_copy_counts_against_the_budget(agent, wire):
    _set_policy(agent, budget={"max_requests": 9})
    with pytest.raises(RuntimeError, match="max_requests=9"):
        mcp_server.run_race(wire.origin + "/", copies=10)
    assert not wire.requests and mcp_server.run_race(wire.origin + "/", copies=9)["sent"] == 9
    assert _used(agent) == 9


def test_it_waits_for_an_approval_by_default(agent, wire, mcp):
    mcp(agent, race=None)
    assert agentpolicy.DEFAULT_POLICY["approval"]["race"] == "ask"
    _set_policy(agent, approval={"race": "ask"})
    call = lambda: mcp_server.run_race(wire.origin + "/r", "POST", body="n=1", copies=3)      # noqa: E731
    with pytest.raises(RuntimeError, match="pending approval"):
        call()
    assert not wire.requests and _used(agent) == 0
    [card] = agent.human.get("/api/agent/approvals", params={"status": "pending"}).json()["approvals"]
    assert card["tool"] == "race_run" and "n=1" in json.dumps(card["request_details"])
    agent.human.post(f"/api/agent/approvals/{card['id']}/approve")
    assert call()["answered"] == 3 and len(wire.requests) == 3
    with pytest.raises(RuntimeError, match="pending approval"):      # once
        call()


def test_a_changing_method_needs_its_own_approval(agent, wire):
    _set_policy(agent, approval={"race": "allow", "unsafe_methods": "ask"})
    with pytest.raises(RuntimeError, match="changes data"):
        mcp_server.run_race(wire.origin + "/", requests=[{}, {"method": "DELETE"}])
    _set_policy(agent, approval={"race": "deny", "unsafe_methods": "allow"})
    with pytest.raises(RuntimeError, match="Denied by agent policy"):
        mcp_server.run_race(wire.origin + "/")
    assert not wire.requests


def test_an_agents_race_waits_for_the_rate_limit_and_a_persons_does_not(agent, wire, monkeypatch):
    limit = {"enabled": True, "rps": 10.0, "exempt_hosts": []}
    config.save(dict(config.load(), rate_limit=limit))
    ratelimit.reset()
    t = time.monotonic()
    assert mcp_server.run_race(wire.origin + "/", copies=6)["answered"] == 6
    assert time.monotonic() - t >= 0.5 and max(wire.completed_at) - min(wire.completed_at) < 0.3
    config.save(dict(config.load(), rate_limit=dict(limit, rps=0.1)))
    n = len(wire.requests)
    with pytest.raises(RuntimeError, match="do not fit the rate limit"):
        mcp_server.run_race(wire.origin + "/", copies=6)
    monkeypatch.setattr(raw_routes, "RACE_MAX_WAIT", 0.3)
    with pytest.raises(RuntimeError, match="do not fit the rate limit"):      # its slot is taken by the race before
        mcp_server.run_race(wire.origin + "/", copies=1)
    assert len(wire.requests) == n and _used(agent) == 6                      # nothing sent, nothing charged
    r = agent.human.post("/api/race/run", json={"host": "127.0.0.1", "port": wire.port, "count": 6, "request": "GET / HTTP/1.1\nHost: x\n\n"})
    assert r.json()["count"] == 6


def test_a_persons_race_is_not_stored(agent, wire):
    conn = db.connect()
    count = lambda: conn.execute("SELECT count(*) FROM flows").fetchone()[0]      # noqa: E731
    before = count()
    r = agent.human.post("/api/race/run", json={"host": "127.0.0.1", "port": wire.port, "count": 2, "request": "GET / HTTP/1.1\nHost: x\n\n"})
    assert r.status_code == 200 and "samples" not in r.json() and count() == before
    conn.close()


# -- evidence -------------------------------------------------------------------------------------------------
def test_the_goal_check_reads_the_flows_of_a_race(agent_api, web, mcp):  # noqa: F811
    mcp(agent_api)
    web.page = lambda *a: REAL
    fid = mcp_server.run_race(web.origin + "/x", copies=2)["results"][1]["flow_id"]
    assert _check(agent_api, web, fid, REAL)[0]
    # what the race itself sent is no answer of the target
    web.page = lambda *a: FAKE
    out = mcp_server.run_race(web.origin + "/x", requests=[{}, {"url": web.origin + "/?q=" + quote(FAKE)}])
    ok, why = _check(agent_api, web, out["results"][0]["flow_id"])
    assert not ok and f"flow {out['results'][1]['flow_id']}" in why


def test_the_goal_check_knows_a_race_that_could_not_be_stored(agent_api, web, mcp, monkeypatch):  # noqa: F811
    mcp(agent_api)
    web.page = lambda *a: FAKE

    def full(*a, **k):
        raise sqlite3.OperationalError("disk full")
    with monkeypatch.context() as m:
        m.setattr("blackwall.web.repeater_routes.project.recording", full)
        out = mcp_server.run_race(web.origin + "/?q=" + quote(FAKE), copies=2)
    assert "could not be stored" in out["warnings"][0] and out["answers"][0]["body"] == FAKE
    assert out["results"][0]["flow_id"] is None and out["answers"][0]["flow_id"] is None
    fid = agent_api.post("/api/repeater/send", json={"method": "GET", "url": web.origin + "/x"}).json()["id"]
    ok, why = _check(agent_api, web, fid)
    assert not ok and "History does not hold" in why


def test_a_finding_can_rest_on_a_race(agent):
    def echo(req: bytes) -> bytes:
        q = unquote(req.split(b" ")[1].decode()).partition("q=")[2]
        return Srv.reply(f"<html><p>{q}</p></html>".encode(), "200 OK", "Content-Type: text/html\r\n")
    srv = Srv("127.0.0.1", echo)
    try:
        url, marker = f"http://127.0.0.1:{srv.port}/x?q=", "<img src=x onerror=alert(1)>"
        a, b = (r["flow_id"] for r in mcp_server.run_race(url, requests=[{"url": url + quote(marker)}, {"url": url + "plain"}])["results"])
        out = mcp_server.record_finding("t", "xss", url + quote(marker), [a], "e", "low", {
            "kind": "replay_marker", "flow_id": a, "control_flow_id": b, "marker": marker, "reflection": True})
        assert out["status"] == "proven", out
    finally:
        srv.close()


# -- hunt -----------------------------------------------------------------------------------------------------
def test_a_hunt_has_it_on_its_one_host_only(agent, monkeypatch):
    assert "mcp__blackwall__run_race" in hunt_agent.ALLOWED_TOOLS
    assert hunt_agent.SYSTEM_PROMPT.count("run_race") == 1
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")        # what a hunt sets; localhost is in the scope
    with pytest.raises(ValueError, match="not in the allow-list"):
        mcp_server.run_race("http://localhost:9/")
