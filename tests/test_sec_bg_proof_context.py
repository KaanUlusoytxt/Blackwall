"""A slow (timing) proof runs its replays in a background thread (agent_routes._run_in_background). That thread
must carry the agent call's context: the agent flag (netguard's internal-address guard + the strict scope), the
flow owner and the budget key. Without it the engine replayed, for the agent, requests the agent itself could not
send (security review before v1.0.0, finding A)."""
from __future__ import annotations

import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest
from conftest import patch_agent_routes_proof

from blackwall import agentpolicy, config, db, netguard, proof
from blackwall.web import agent_routes

OWNER = "agent-token|main:test-run"          # the agent_api fixture: shared token + run header test-run


class _H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    hits: list[str] = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
        type(self).hits.append(self.path)
        m = re.search(r"sleep\((\d)\)", q.get("sleep", ""))
        time.sleep(int(m[1]) if m else 0)
        d = b"hello"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(d)))
        self.end_headers()
        self.wfile.write(d)


@pytest.fixture
def target():
    _H.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.port = srv.server_address[1]
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["localhost", "127.0.0.1"]))
    conn = proof._connect()
    conn.execute("DELETE FROM agent_findings")
    conn.close()
    proof._busy_tokens.clear()
    yield srv
    srv.shutdown()
    config.save(before)


@pytest.fixture
def spy(monkeypatch):
    seen = []
    real = proof.run

    def run(*a, **k):
        seen.append((threading.current_thread().name, netguard.agent_ctx.get(), db.flow_owner.get(),
                     agentpolicy.current.get()))
        agentpolicy.charge_extra("test-extra")   # what a session rule's login macro does inside the replays
        agentpolicy.refund_unsent()
        return real(*a, **k)
    patch_agent_routes_proof(monkeypatch, run=run)
    return seen


def _flow(client, port, path):
    r = client.post("/api/repeater/send", json={"method": "GET", "url": f"http://localhost:{port}{path}"})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _timing_finding(port, a, b, z):
    return {"title": "t", "vuln_class": "sqli", "url": f"http://localhost:{port}/t", "flow_ids": [a],
            "evidence": "e", "confidence": "high",
            "proof": {"kind": "timing", "flow_id": a, "double_flow_id": b, "baseline_flow_id": z, "min_delay_s": 1.0}}


def _settle(client, fid, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not proof._busy_tokens:
            break
        time.sleep(0.1)
    return proof.get(fid)


def _max_id():
    conn = db.connect()
    try:
        return conn.execute("SELECT COALESCE(MAX(id), 0) FROM flows").fetchone()[0]
    finally:
        conn.close()


def _proof_rows(after=0):
    conn = db.connect()
    try:
        return [tuple(r) for r in conn.execute(
            "SELECT owner, status_code, error FROM flows WHERE source='proof' AND id > ?", (after,))]
    finally:
        conn.close()


def test_background_timing_proof_keeps_the_agent_guard_and_sends_nothing_out_of_reach(agent_api, target, spy,
                                                                                       monkeypatch):
    """Scope lists only the NAME; the loopback IP it resolves to is no longer listed. The agent's own request is
    refused by netguard, so the timing proof's replays (background thread) must be refused too: 0 target hits."""
    monkeypatch.setattr(agent_routes, "VERIFY_WAIT_S", 0.1)         # force the detached path as well
    a, b, z = _flow(agent_api, target.port, "/t?sleep=sleep(1)"), _flow(agent_api, target.port, "/t?sleep=sleep(2)"), \
        _flow(agent_api, target.port, "/t?sleep=0")
    config.save(dict(config.load(), allowed_hosts=["localhost"]))
    n0, m0 = len(_H.hits), _max_id()
    r = agent_api.post("/api/repeater/send", json={"method": "GET", "url": f"http://localhost:{target.port}/d"})
    assert "Blocked by Blackwall" in (r.json().get("error") or ""), r.text   # the agent's own request: blocked
    r = agent_api.post("/api/agent/findings", json=_timing_finding(target.port, a, b, z))
    assert r.status_code == 200, r.text
    f = _settle(agent_api, r.json()["id"])
    assert len(_H.hits) == n0, f"the background proof reached the target: {_H.hits[n0:]}"
    assert f["status"] != "proven"
    assert spy and spy[0][0].startswith("verify-")
    assert spy[0][1] is True and spy[0][2] == OWNER and spy[0][3] is not None
    assert all(o == OWNER for o, _s, _e in _proof_rows(m0))


def test_background_timing_proof_writes_its_flows_as_the_agent_and_charges_its_budget(agent_api, target, spy):
    a, b, z = _flow(agent_api, target.port, "/t?sleep=sleep(1)"), _flow(agent_api, target.port, "/t?sleep=sleep(2)"), \
        _flow(agent_api, target.port, "/t?sleep=0")
    used0, m0 = agent_api.get("/api/agent/status").json()["requests"]["used"], _max_id()
    r = agent_api.post("/api/agent/findings", json=_timing_finding(target.port, a, b, z))
    assert r.status_code == 200, r.text
    f = _settle(agent_api, r.json()["id"])
    assert f["status"] == "proven", f["proof_result"]
    name, agent, owner, cur = spy[0]
    assert name.startswith("verify-") and agent is True and owner == OWNER
    assert cur is not None and agentpolicy.owner_key(*cur) == OWNER
    rows = _proof_rows(m0)
    assert rows and all(o == OWNER for o, _s, _e in rows)
    used = agent_api.get("/api/agent/status").json()["requests"]["used"]
    assert used - used0 >= len(rows), (used0, used, len(rows))
