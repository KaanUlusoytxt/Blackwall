"""The agent policy judges the methods of the requests run_authz will REALLY replay: the engine's own selection
(``web.app.authz_selection``), not a shorter window of its own (security review before v1.0.0, finding C). Before,
the policy looked at the host's newest 2000 History rows while the engine skips tool rows and reads up to 20000:
2001 filler requests pushed an old DELETE out of the policy's view and ``unsafe_methods: ask`` was bypassed."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackwall import agentpolicy, config, db


class _H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    hits: list = []

    def log_message(self, *a):
        pass

    def _go(self):
        type(self).hits.append((self.command, self.path))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_DELETE = do_POST = _go


@pytest.fixture
def lab(agent_api):
    _H.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    before = dict(config.load())
    cfg = dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"])
    cfg["agent_policy"] = {**before["agent_policy"],
                           "approval": dict(before["agent_policy"]["approval"], unsafe_methods="ask")}
    config.save(cfg)
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    conn.close()
    yield port
    srv.shutdown()
    config.save(before)


def _insert(port, method, path, source="proxy", n=1):
    conn = db.connect()
    try:
        for i in range(n):
            p = path.format(i=i)
            db.insert_flow(conn, source=source, method=method, scheme="http", host="127.0.0.1", port=port, path=p,
                           url=f"http://127.0.0.1:{port}{p}", http_version="HTTP/1.1",
                           req_headers=[["Host", f"127.0.0.1:{port}"], ["Cookie", "sid=admin"]], req_body=None,
                           status_code=200, reason="OK", resp_headers=[], resp_body=b"ok")
    finally:
        conn.close()


def _authz(agent_api, **kw):
    return agent_api.post("/api/authz", json={"host": "127.0.0.1", "low_headers": "Cookie: sid=low", "unauth": True,
                                              **kw})


@pytest.mark.parametrize("filler", [10, 2001, 2500])
def test_an_old_delete_behind_many_tool_rows_still_needs_approval(agent_api, lab, filler):
    _insert(lab, "DELETE", "/account/7")
    _insert(lab, "GET", "/f?i={i}", source="intruder", n=filler)
    r = _authz(agent_api)
    assert r.status_code == 428, r.text
    assert "DELETE" in r.json()["detail"]
    assert _H.hits == []


def test_policy_and_engine_share_one_selection(agent_api, lab):
    from blackwall.web import app as eng
    _insert(lab, "DELETE", "/account/7")
    _insert(lab, "GET", "/f?i={i}", source="intruder", n=2001)
    _insert(lab, "GET", "/page{i}", n=3)
    _n, bases = agentpolicy._authz_flows({"host": "127.0.0.1", "max_requests": 200}, 200)
    conn = db.connect()
    try:
        sel = eng.authz_selection(conn, [], "127.0.0.1", None, False, 200, True)
    finally:
        conn.close()
    assert bases == sel["bases"] and {b.method for _f, b in bases} == {"DELETE", "GET"}


def test_skip_writes_needs_no_approval_and_replays_no_write(agent_api, lab):
    """MCP host mode default: writes are not replayed at all, so there is nothing to approve."""
    _insert(lab, "DELETE", "/account/7")
    _insert(lab, "GET", "/f?i={i}", source="intruder", n=2001)
    _insert(lab, "GET", "/me")
    r = _authz(agent_api, skip_writes=True)
    assert r.status_code == 200, r.text
    assert r.json()["skipped_writes"] == 1
    import time
    for _ in range(50):
        if _H.hits:
            break
        time.sleep(0.1)
    time.sleep(0.5)
    assert _H.hits and all(m == "GET" for m, _p in _H.hits), _H.hits


def test_a_delete_past_the_cap_is_not_replayed_and_needs_no_approval(agent_api, lab):
    _insert(lab, "DELETE", "/account/7")
    _insert(lab, "GET", "/p{i}", n=3)                    # newer: the engine takes these first
    r = _authz(agent_api, max_requests=3)
    assert r.status_code == 200, r.text
    r = _authz(agent_api, max_requests=4)
    assert r.status_code == 428, r.text
