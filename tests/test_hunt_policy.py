"""Bug hunt before v1.0.4, group "policy": agent budget, approvals, password masking, the authorization tester's
verdicts and the finding endpoints. The tests named "still" (and the "new pages" / "own record" ones) guard what the
fixes must not change; every other one failed on 484021e."""
from __future__ import annotations

import base64
import json
import re
import sqlite3
import threading
import time
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackwall import active, agentpolicy, authz, config, db, project, proof, security
from blackwall.web import agent_routes
from test_agent_policy_r2 import _minted_client

pytestmark = pytest.mark.usefixtures("changes_allowed")

PNG = b"\x89PNG\r\n\x1a\n\xff\xfe\x00"


class _H(BaseHTTPRequestHandler):
    """Records (method, path, headers); ``answer(handler) -> (status, headers, body)`` can be replaced per test."""
    protocol_version = "HTTP/1.0"
    hits: list = []
    answer = None

    def log_message(self, *a):
        pass

    def _go(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.body = self.rfile.read(n) if n else b""
        type(self).hits.append((self.command, self.path, dict(self.headers)))
        st, hdrs, body = type(self).answer(self) if type(self).answer else (200, {}, b"ok")
        self.send_response(st)
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_DELETE = do_POST = do_PUT = do_PATCH = _go


@pytest.fixture
def lab(agent_api):
    _H.hits, _H.answer = [], None
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    conn = db.connect()
    conn.execute("DELETE FROM flows")
    conn.close()
    # Only this test's own jobs are waited for (up to 15 s each time); one left by another test is named, so that it can be found.
    old = {id(j) for j in _running()}
    for j in _running():
        warnings.warn(f"a job of an earlier test still runs: { {k: str(j.get(k))[:80] for k in ('id', 'kind', 'attack', 'host', 'done', 'total')} }")
    yield srv.server_address[1]
    _wait(lambda: not [j for j in _running() if id(j) not in old])
    srv.shutdown()
    srv.server_close()
    config.save(before)


def _running():
    from blackwall.web.intruder_routes import INTRUDER_JOBS
    from blackwall.web.tool_routes import TOOL_JOBS
    return [j for j in [*INTRUDER_JOBS.values(), *TOOL_JOBS.values()] if j["state"] == "running"]


def _wait(cond, seconds=15.0):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def _policy(agent_api, **kw):
    assert agent_api.human.post("/api/agent/policy", json=kw).status_code == 200


def _used(client):
    return client.get("/api/agent/status").json()["requests"]["used"]


def _flow(port, method="GET", path="/", headers=(), body=None, status=200, resp=b"ok", resp_headers=(), cookie="sid=admin"):
    conn = db.connect()
    try:
        return db.insert_flow(
            conn, source="proxy", method=method, scheme="http", host="127.0.0.1", port=port, path=path,
            url=f"http://127.0.0.1:{port}{path}", http_version="HTTP/1.1",
            req_headers=[["Host", f"127.0.0.1:{port}"], ["Cookie", cookie], *[list(h) for h in headers]], req_body=body,
            status_code=status, reason="OK", resp_headers=[list(h) for h in resp_headers], resp_body=resp)
    finally:
        conn.close()


def _authz(client, **kw):
    return client.post("/api/authz", json={"low_headers": "Cookie: sid=low", "unauth": True, **kw})


def _rows(client, r):
    assert r.status_code == 200, r.text
    jid = r.json()["job_id"]
    assert _wait(lambda: client.get(f"/api/tools/job/{jid}").json()["state"] != "running")
    job = client.get(f"/api/tools/job/{jid}").json()
    assert job["state"] == "done", job["log"]
    return job


def _send(client, port, path="/", method="GET", **kw):
    return client.post("/api/repeater/send", json={"method": method, "url": f"http://127.0.0.1:{port}{path}", **kw})


# -- 24 / 25: password masking ------------------------------------------------------------------
@pytest.mark.parametrize("n", [1500, 200_000])
def test_24_deeply_nested_json_is_readable(n):
    plain = "[" * n + "]" * n
    assert agentpolicy.mask_passwords(plain) == (plain, [])


@pytest.mark.parametrize("pair", ['"password":"hunter2"', '"pass\\u0077ord":"hunter2"', '"pwd":["hunter2"]', '"pin":0,"pwd":12345'])
def test_24_a_password_in_deeply_nested_json_is_still_masked(pair):
    out, names = agentpolicy.mask_passwords('{"a":' * 5000 + "{" + pair + "}" + "}" * 5000)
    assert "hunter2" not in out and "12345" not in out and names and agentpolicy.MASK in out


def test_24_an_agent_reads_a_flow_with_a_deep_body(agent_api, lab):
    fid = _flow(lab, "POST", "/deep", body=b'{"a":' * 1500 + b"1" + b"}" * 1500)
    assert agent_api.get(f"/api/flows/{fid}").status_code == 200


def _multipart():
    return (b'--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nhunter2\r\n'
            b'--b\r\nContent-Disposition: form-data; name="f"; filename="a.png"\r\n\r\n' + PNG + b"\r\n--b--\r\n")


def test_25_password_in_a_body_that_is_not_utf8_is_masked_for_an_agent(agent_api, lab):
    fid = _flow(lab, "POST", "/up", [("Content-Type", "multipart/form-data; boundary=b")], _multipart())
    f = agent_api.get(f"/api/flows/{fid}").json()
    raw = base64.b64decode(f["req_body"]["base64"])
    assert raw == _multipart().replace(b"hunter2", agentpolicy.MASK.encode())       # every other byte is unchanged
    assert f["masked_fields"] == ["password"]
    human = agent_api.human.get(f"/api/flows/{fid}").json()
    assert base64.b64decode(human["req_body"]["base64"]) == _multipart()


def test_25_a_websocket_message_that_is_not_utf8_is_masked_too():
    raw = b"user=a&password=hunter2&x=\xff"
    msg = {"direction": "c2s", "content": db._decode_body(raw)}
    out = agentpolicy.mask_ws_message(msg)
    assert b"hunter2" not in base64.b64decode(out["content"]["base64"]) and out["masked_fields"] == ["password"]
    assert agentpolicy.mask_ws_message({**msg, "direction": "s2c"})["content"] == msg["content"]


def test_25_the_part_headers_may_hold_more_lines_and_only_the_value_is_masked():
    more = "X-A: b\r\n" * 30
    text = (f'--b\r\nContent-Disposition: form-data; name="user"\r\n\r\nann\r\n--b\r\n{more}'
            f'Content-Disposition: form-data; filename="x"; name="new_password"\r\n{more}\r\nhunter2\r\n--b\n'
            'Content-Disposition: form-data; name="pwd"\n\n\n--b--')
    assert agentpolicy.mask_passwords(text) == (text.replace("hunter2", agentpolicy.MASK), ["new_password"])
    assert agentpolicy.mask_passwords(text.replace("hunter2", ""))[1] == []


@pytest.mark.parametrize("unit", ['form-data; name="a"', 'form-data; name="a"\r\n', "form-data;", 'name="a"', '"a":"'])
@pytest.mark.parametrize("tail", [b"", b"\xff"])
def test_25_masking_takes_no_time_on_a_hostile_body(unit, tail):
    raw = ('form-data; name="a"' + unit * (100_000 // len(unit))).encode() + tail
    t0 = time.monotonic()
    agentpolicy._mask_body(db._decode_body(raw))
    assert time.monotonic() - t0 < 1.5


# -- 26 / 27 / 28: run_authz cost and approval --------------------------------------------------
def test_26_a_run_with_replace_costs_what_it_can_send(agent_api, lab):
    page = "<p>" + "lorem ipsum dolor " * 60 + "</p>"

    def answer(h):
        m = re.search(r"/doc/(\d+)", h.path)
        return 200, {"Content-Type": "text/html"}, (page + f"<b>key-{int(m.group(1)) * 7}abc</b>").encode()
    _H.answer = answer
    fid = _flow(lab, "GET", "/doc/1001")
    body = {"flow_ids": [fid], "replace": [{"from": "1001", "to": "1002"}], "swap_with_privileged": True}
    _policy(agent_api, budget={"max_requests": 5})
    r = _authz(agent_api, **body)
    assert r.status_code == 429 and "needs 6" in r.json()["detail"] and _H.hits == []
    _policy(agent_api, budget={"max_requests": 6})
    row = _rows(agent_api, _authz(agent_api, **body))["rows"][0]
    assert row["orig_resent_twice"] is True and len(_H.hits) == 6 == _used(agent_api)
    agentpolicy.reset_run("agent-token")
    _rows(agent_api, _authz(agent_api, flow_ids=[fid]))
    assert _used(agent_api) == 5                                              # without replace: as before


def test_26_a_host_wide_run_is_charged_for_the_flows_it_selects(agent_api, lab, monkeypatch):
    _flow(lab, "GET", "/doc/1001")
    body = {"host": "127.0.0.1", "replace": [{"from": "1001", "to": "1002"}], "swap_with_privileged": True}
    r = _authz(agent_api, **body)               # max_requests at its default of 200: no "large job"
    assert r.status_code == 200, r.text
    _rows(agent_api, r)
    assert _used(agent_api) == 6
    real = agentpolicy._decide

    def decide(*a, **kw):                       # pages recorded after the policy counted are not sent for free
        for i in range(3):
            _flow(lab, "GET", f"/later/{i}")
        return real(*a, **kw)
    monkeypatch.setattr(agentpolicy.gate, "_decide", decide)
    r = _authz(agent_api, **body)
    monkeypatch.setattr(agentpolicy.gate, "_decide", real)
    assert len(_rows(agent_api, r)["rows"]) == 1 and r.json()["not_tested"] == 3 and _used(agent_api) == 12
    for i in range(170):
        _flow(lab, "GET", f"/p/{i}")
    assert _authz(agent_api, **body).status_code == 428         # 174 x 6: a large job by what it really sends


def _pending():
    return agentpolicy.list_approvals("pending")


def test_27_the_approval_names_the_requests_and_covers_only_those(agent_api, lab):
    _policy(agent_api, approval={"unsafe_methods": "ask"})
    _flow(lab, "DELETE", "/drafts/1?password=hunter2&pwd=hunter2")
    _flow(lab, "GET", "/home")
    r = _authz(agent_api, host="127.0.0.1")
    assert r.status_code == 428
    [a] = _pending()
    assert "DELETE /drafts/1?" in a["what"] and "GET /home" in a["what"] and f"127.0.0.1:{lab}" in a["what"]
    assert "hunter2" not in a["what"] and "hunter2" not in r.text            # the agent reads this text too
    assert a["what"].index("DELETE /drafts/1") < a["what"].index("GET /home")
    _flow(lab, "DELETE", "/accounts/7")                                       # recorded after the human read it
    agentpolicy.decide(a["id"], True)
    r = _authz(agent_api, host="127.0.0.1")
    assert r.status_code == 428 and _H.hits == []
    [b] = _pending()
    assert b["id"] != a["id"] and "DELETE /accounts/7" in b["what"]
    agentpolicy.decide(b["id"], True)
    _rows(agent_api, _authz(agent_api, host="127.0.0.1"))
    assert {p.split("?")[0] for m, p, _h in _H.hits if m == "DELETE"} == {"/drafts/1", "/accounts/7"}


def test_27_new_pages_do_not_void_an_approval(agent_api, lab):
    _policy(agent_api, approval={"unsafe_methods": "ask"})
    _flow(lab, "DELETE", "/drafts/1")
    assert _authz(agent_api, host="127.0.0.1").status_code == 428
    agentpolicy.decide(_pending()[0]["id"], True)
    _flow(lab, "GET", "/another-page")
    _rows(agent_api, _authz(agent_api, host="127.0.0.1"))
    assert any(m == "DELETE" for m, _p, _h in _H.hits)


def test_27_swapped_ids_are_shown_as_they_will_be_sent(agent_api, lab):
    _policy(agent_api, approval={"unsafe_methods": "ask"})
    fid = _flow(lab, "DELETE", "/users/1001")
    r = _authz(agent_api, flow_ids=[fid], replace=[{"from": "1001", "to": "2002"}], swap_with_privileged=True)
    assert r.status_code == 428
    what = _pending()[0]["what"]
    assert "[2x] DELETE /users/2002" in what and "[1x] DELETE /users/1001" in what       # low + privileged; no session


@pytest.mark.parametrize("key", ["from", "to"])
def test_a_replaced_id_has_a_length_limit(agent_api, lab, key):
    """Undoing its echo takes time with its length: 64 KiB of ``&%\\`` held the engine for half a minute."""
    fid = _flow(lab, "GET", "/users/1001")
    pair = {"from": "1001", "to": "2002"}
    assert _authz(agent_api, flow_ids=[fid], replace=[{**pair, key: "a" * 8193}]).status_code in (400, 422)
    _rows(agent_api, _authz(agent_api, flow_ids=[fid], replace=[{**pair, key: "a" * 8192}]))


@pytest.mark.parametrize("mode", ["ask", "deny"])
def test_27_a_delete_recorded_between_the_policy_and_the_engine_is_not_replayed(agent_api, lab, monkeypatch, mode):
    _policy(agent_api, approval={"unsafe_methods": mode})
    _flow(lab, "GET", "/home")
    real = agentpolicy._decide

    def decide(*a, **kw):
        _flow(lab, "DELETE", "/accounts/7")
        return real(*a, **kw)
    monkeypatch.setattr(agentpolicy.gate, "_decide", decide)
    r = _authz(agent_api, host="127.0.0.1")
    monkeypatch.setattr(agentpolicy.gate, "_decide", real)
    job = _rows(agent_api, r)
    assert _H.hits and all(m == "GET" for m, _p, _h in _H.hits)
    assert r.json()["not_tested"] == 1 and len(job["rows"]) == 1


@pytest.mark.parametrize("method", ["POST", "GET"])
@pytest.mark.parametrize("mode,status", [("deny", 403), ("ask", 428)])
def test_28_a_method_override_header_is_state_changing_for_authz(agent_api, lab, method, mode, status):
    _policy(agent_api, approval={"unsafe_methods": mode})
    ov = [("X-HTTP-Method-Override", "DELETE")]
    fid = _flow(lab, method, "/users/7", ov)
    assert _send(agent_api, lab, "/users/7", method, headers=ov).status_code == status
    assert _authz(agent_api, flow_ids=[fid]).status_code == status
    time.sleep(0.2)
    assert _H.hits == []


def test_28_skip_writes_and_the_original_follow_the_same_rule(agent_api, lab):
    fid = _flow(lab, "GET", "/users/7", [("X-HTTP-Method-Override", "DELETE")])
    _flow(lab, "GET", "/home")
    job = _rows(agent_api, _authz(agent_api, host="127.0.0.1", skip_writes=True))
    assert job["skipped_writes"] == 1 and {p for _m, p, _h in _H.hits} == {"/home"}
    _H.hits = []
    _policy(agent_api, approval={"account_change": "allow"})              # (deletes an account: a category of its own)
    row = _rows(agent_api, _authz(agent_api, flow_ids=[fid]))["rows"][0]
    assert row["orig_source"] == "history" and len(_H.hits) == 2              # not re-sent as the privileged user


_LOW_OVERRIDE = {"low_headers": "Cookie: sid=low\nX-HTTP-Method-Override: DELETE"}


@pytest.mark.parametrize("mode,status", [("deny", 403), ("ask", 428)])
@pytest.mark.parametrize("where", ["low_headers", "low_from_flow_id", "priv_from_flow_id"])
def test_an_override_in_the_session_headers_is_state_changing(agent_api, lab, mode, status, where):
    _policy(agent_api, approval={"unsafe_methods": mode})
    fid = _flow(lab, "GET", "/account/7")
    src = _flow(lab, "GET", "/x", [("X-HTTP-Method-Override", "DELETE")], cookie="sid=low")
    extra = _LOW_OVERRIDE if where == "low_headers" else {
        where: src, "low_header_names": ["Cookie", "Authorization", "X-HTTP-Method-Override"]}
    r = _authz(agent_api, flow_ids=[fid], **extra)
    assert r.status_code == status, r.text
    time.sleep(0.2)
    assert _H.hits == []
    if mode == "ask":
        [a] = _pending()
        assert "method override header (x-http-method-override: DELETE)" in a["what"]
        agentpolicy.decide(a["id"], True)
        _rows(agent_api, _authz(agent_api, flow_ids=[fid], **extra))
        assert any(h.get("X-HTTP-Method-Override") == "DELETE" for _m, _p, h in _H.hits)


@pytest.mark.parametrize("extra", [{"skip_writes": True}, {}])
def test_an_override_in_the_session_headers_needs_named_requests(agent_api, lab, extra):
    """skip_writes and a host-wide approval go by the recorded requests: neither would cover these replays."""
    fid = _flow(lab, "GET", "/account/7")
    sel = {"flow_ids": [fid]} if extra else {"host": "127.0.0.1"}
    r = _authz(agent_api, **sel, **extra, **_LOW_OVERRIDE)
    assert r.status_code == 400 and "flow_ids" in r.json()["detail"]
    time.sleep(0.2)
    assert _H.hits == [] and _used(agent_api) == 0


def test_a_harmless_low_session_still_needs_no_approval(agent_api, lab):
    _policy(agent_api, approval={"unsafe_methods": "ask"})
    _flow(lab, "GET", "/account/7")
    src = _flow(lab, "GET", "/x", [("X-HTTP-Method-Override", "DELETE")], cookie="sid=low")
    _rows(agent_api, _authz(agent_api, host="127.0.0.1", path_prefix="/account", low_headers="X-HTTP-Method-Override: GET",
                            low_from_flow_id=src))
    assert _H.hits


def test_an_identical_request_recorded_again_keeps_the_approval(agent_api, lab):
    _policy(agent_api, approval={"unsafe_methods": "ask"})
    _flow(lab, "DELETE", "/drafts/1")
    _flow(lab, "POST", "/poll", body=b"t=1")
    assert _authz(agent_api, host="127.0.0.1").status_code == 428
    agentpolicy.decide(_pending()[0]["id"], True)
    _flow(lab, "POST", "/poll", body=b"t=1")
    _rows(agent_api, _authz(agent_api, host="127.0.0.1"))
    assert _authz(agent_api, host="127.0.0.1").status_code == 428             # one approval, one run
    agentpolicy.decide(_pending()[0]["id"], True)
    _flow(lab, "POST", "/poll", body=b"t=2")
    assert _authz(agent_api, host="127.0.0.1").status_code == 428             # another body: asked again


# -- requests hidden in a body marker, the audit row of a refused call ------------------------------
@pytest.mark.parametrize("form", ["plain", "hex", "b64"])
def test_pipelined_requests_in_a_byte_marker_are_charged(agent_api, lab, form):
    more = f"DELETE /x HTTP/1.1\r\nHost: 127.0.0.1:{lab}\r\n\r\n" * 4
    body = {"plain": more, "hex": "{{hex:%s}}" % more.encode().hex(),
            "b64": "{{b64:%s}}" % base64.b64encode(more.encode()).decode()}[form]
    call = {"raw": f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{lab}\r\nContent-Length: 0\r\n\r\n{body}",
            "target": f"http://127.0.0.1:{lab}", "update_content_length": False}
    assert agent_api.post("/api/repeater/send", json=call).status_code == 200
    assert _used(agent_api) == 5
    _policy(agent_api, approval={"unsafe_methods": "ask"})
    assert agent_api.post("/api/repeater/send", json=call).status_code == 428
    assert f"body {len(more)} B" in _pending()[0]["what"]


def test_a_marker_in_a_structured_body_is_charged_as_it_is_sent(agent_api, lab):
    """A structured body goes out as written: its marker is plain text there."""
    text = "{{hex:%s}}" % b"GET /x HTTP/1.1\r\n\r\n".hex()
    r = _send(agent_api, lab, "/", "POST", body_text=text, headers=[["Content-Length", "0"]], update_content_length=False)
    assert r.status_code == 200, r.text
    assert _used(agent_api) == 1


def test_the_audit_row_of_a_refunded_call_counts_no_request(agent_api, lab):
    assert agent_api.post("/api/repeater/send", json={"method": "GET", "url": "http://no.example/"}).status_code == 403
    assert _authz(agent_api, flow_ids=[987654321]).status_code == 400
    assert _send(agent_api, lab).status_code == 200
    rows = agentpolicy.audit_rows(limit=3)
    assert [(r["tool"], r["requests"]) for r in rows] == [("send_request", 1), ("run_authz", 0), ("send_request", 0)]
    assert _used(agent_api) == 1


@pytest.mark.parametrize("action", ["STORE", "VIEW_EXPLOIT", "DELIVER_TO_VICTIM"])
@pytest.mark.parametrize("path", ["/exploit?id=5", "/e#z"])
def test_an_exploit_path_with_a_query_is_a_form_field(agent_api, lab, action, path):
    call = {"server": f"http://127.0.0.1:{lab}", "path": path, "action": action}
    r = agent_api.post("/api/poc/exploit-server", json={**call, "html": "<b>x"})
    assert r.status_code == 200, r.text
    assert _H.hits[0][0] == "POST"
    used = _used(agent_api)
    assert agent_api.post("/api/poc/exploit-server", json={**call, "html": ""}).status_code == 400
    assert _used(agent_api) == used


# -- 29: a token that ends while its call is in progress ----------------------------------------
def _intruder(port, n=40):
    return {"request_text": f"GET /§a§ HTTP/1.1\nHost: 127.0.0.1:{port}\n\n", "scheme": "http", "host": "127.0.0.1",
            "port": port, "payload_sets": [[str(i) for i in range(n)]], "delay_ms": 50, "concurrency": 1}


def test_29_a_token_revoked_during_planning_starts_nothing(agent_api, lab, monkeypatch):
    t, c = _minted_client(agent_api.human)
    real = agentpolicy.describe

    def describe(*a):
        d = real(*a)
        assert security.revoke_minted(t["id"])
        return d
    monkeypatch.setattr(agentpolicy.gate, "describe", describe)
    r = c.post("/api/intruder/start", json=_intruder(lab))
    assert r.status_code == 401 and "ended" in r.json()["detail"]
    time.sleep(0.3)
    assert _H.hits == [] and t["id"] not in agentpolicy._runs


def test_29_a_job_that_starts_while_its_token_ends_is_cancelled(agent_api, lab, monkeypatch):
    from blackwall.web.intruder_routes import INTRUDER_JOBS
    t, c = _minted_client(agent_api.human)
    real = agentpolicy._json

    def after_the_start(data):              # handle() reads the job id: the job runs, the run does not know it yet
        if b"job_id" in (data or b"") and t["id"] not in agentpolicy._ended:
            security.revoke_minted(t["id"])
        return real(data)
    monkeypatch.setattr(agentpolicy.gate, "_json", after_the_start)
    jid = c.post("/api/intruder/start", json=_intruder(lab)).json()["job_id"]
    assert INTRUDER_JOBS[jid]["state"] == "cancelled"


def test_29_an_ended_token_gets_no_new_budget_for_extra_requests(agent_api):
    t = security.mint_agent_token("x")
    agentpolicy.get_run(t["id"], "x")
    security.revoke_minted(t["id"])
    tok = agentpolicy.current.set((t["id"], "x"))
    try:
        with pytest.raises(agentpolicy.BudgetExceeded, match="ended"):
            agentpolicy.charge_extra("session_macro")
    finally:
        agentpolicy.current.reset(tok)
    assert t["id"] not in agentpolicy._runs


# -- 30 / 31 / 32: what is given back -------------------------------------------------------------
def test_30_a_failed_audit_row_costs_nothing_and_keeps_the_approval(agent_api, lab, monkeypatch):
    _policy(agent_api, budget={"max_concurrent_jobs": 1}, approval={"large_job": "ask", "large_job_threshold": 2})
    body = _intruder(lab, 3)
    assert agent_api.post("/api/intruder/start", json=body).status_code == 428
    agentpolicy.decide(_pending()[0]["id"], True)
    real = agentpolicy._insert_row

    def broken(*a):
        raise sqlite3.OperationalError("database or disk is full")
    monkeypatch.setattr(agentpolicy.audit, "_insert_row", broken)
    r = agent_api.post("/api/intruder/start", json=body)
    assert r.status_code == 500 and "database or disk is full" in r.json()["detail"]
    monkeypatch.setattr(agentpolicy.audit, "_insert_row", real)
    assert _H.hits == [] and _used(agent_api) == 0
    assert agent_api.post("/api/intruder/start", json=body).status_code == 200


def test_31_an_unreadable_status_line_does_not_refund_the_request(agent_api, wire):
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    _policy(agent_api, budget={"max_requests": 2})
    wire.responses[b"GET /"] = b"HTTP/1.1 99999999999999999999 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    raw = f"GET / HTTP/1.1\nHost: 127.0.0.1:{wire.port}\nX-Odd : 1\n\n"
    codes = [agent_api.post("/api/repeater/send", json={"raw": raw, "target": wire.origin, "timeout": 3}).status_code
             for _ in range(4)]
    assert codes[2:] == [429, 429] and len(wire.requests) == 2 and _used(agent_api) == 2


def test_31_an_exploit_server_redirect_that_cannot_be_read_does_not_refund(agent_api, lab):
    _policy(agent_api, budget={"max_requests": 5})
    _H.answer = lambda h: (302, {"Location": "http://xn--/"}, b"")
    body = {"server": f"http://127.0.0.1:{lab}", "html": "<p>x", "action": "DELIVER_TO_VICTIM"}
    for _ in range(3):
        agent_api.post("/api/poc/exploit-server", json=body)
    assert len([h for h in _H.hits if h[0] == "POST"]) == 1 and _used(agent_api) == 5


def test_31_an_unexpected_error_after_the_send_keeps_the_charge(agent_api, lab, monkeypatch):
    from blackwall.web import repeater_routes
    real = db.insert_flow

    def broken(*a, **kw):
        raise RuntimeError("boom")
    monkeypatch.setattr(repeater_routes.db, "insert_flow", broken)
    with pytest.raises(RuntimeError):
        _send(agent_api, lab)
    monkeypatch.setattr(repeater_routes.db, "insert_flow", real)
    assert len(_H.hits) == 1 and _used(agent_api) == 1


@pytest.mark.parametrize("path,body", [
    ("/api/repeater/send", {"raw": "GET\n\n", "target": "http://127.0.0.1"}),
    ("/api/repeater/send", {"raw": "GET / HTTP/1.1\nX-Odd : 1\n\n"}),
    ("/api/repeater/send", {"method": "GET", "url": "http://[127.0.0.1/"}),
    ("/api/repeater/send", {"method": "GET", "url": "http://not-in-scope.example/", "follow_redirects": True}),
    ("/api/poc/exploit-server", {"server": "ftp://127.0.0.1", "html": "x"}),
    ("/api/poc/exploit-server", {"server": "http://127.0.0.1", "html": "", "action": "STORE"}),
    ("/api/poc/exploit-server", {"server": "http://127.0.0.1", "html": "x", "action": "NOPE"}),
    ("/api/authz", {"flow_ids": [987654321], "low_headers": "Cookie: a=b"}),
])
def test_31_calls_refused_before_sending_still_cost_nothing(agent_api, lab, path, body):
    r = agent_api.post(path, json=body)
    assert r.status_code in (400, 403), r.text
    assert _used(agent_api) == 0


def test_31_a_verification_that_breaks_off_keeps_its_charge(agent_api, lab, monkeypatch):
    from conftest import patch_agent_routes_proof
    f = _proven(agent_api, lab)
    before = _used(agent_api)

    def run(*a, **kw):
        raise RuntimeError("after some requests")
    patch_agent_routes_proof(monkeypatch, run=run)
    with pytest.raises(RuntimeError):
        agent_api.post(f"/api/agent/findings/{f['id']}/verify")
    assert _used(agent_api) > before


def test_32_a_reset_during_a_refused_call_gives_nothing_extra(agent_api, lab, monkeypatch):
    real = agentpolicy._decide

    def decide(run, *a):
        out = real(run, *a)
        time.sleep(0.01)
        agentpolicy.reset_run(run.id)
        run.requests = 3                                                      # charged by other calls since the reset
        return out
    monkeypatch.setattr(agentpolicy.gate, "_decide", decide)
    r = agent_api.post("/api/repeater/send", json={"method": "GET", "url": "http://not-in-scope.example/",
                                                   "follow_redirects": True})
    monkeypatch.setattr(agentpolicy.gate, "_decide", real)
    assert r.status_code == 403 and _used(agent_api) == 3
    agentpolicy.refund("agent-token", 100)
    assert _used(agent_api) == 0


# -- 33 / 34 / 35: verdicts of the authorization tester ------------------------------------------
def _resp(status, text="", headers=()):
    return active.Resp(status, text, list(headers), 0.0)


SECRET = json.dumps({"id": 4711, "name": "root", "notes": "the administrator's own notes " * 4})


@pytest.mark.parametrize("status", [400, 429, 500, 503])
@pytest.mark.parametrize("swapped", [False, True])
def test_33_an_error_that_is_no_denial_is_unknown(status, swapped):
    v, why = authz.judge(_resp(200, SECRET), _resp(status, "slow down"), None, swapped)
    assert v == "unknown" and str(status) in why


@pytest.mark.parametrize("status", [401, 403, 404])
@pytest.mark.parametrize("swapped", [False, True])
def test_33_a_clear_denial_is_still_enforced(status, swapped):
    assert authz.judge(_resp(200, SECRET), _resp(status, "no"), None, swapped)[0] == "enforced"
    rx = re.compile("no access")
    assert authz.judge(_resp(200, SECRET), _resp(400, "no access"), rx, swapped)[0] == "enforced"


def _same_for_all(h):
    return 200, {"Content-Type": "application/json"}, SECRET.encode()


def test_34_an_earlier_bypass_by_hand_does_not_hide_the_finding(api, lab):
    _H.answer = _same_for_all
    fid = _flow(lab, "GET", "/admin/users/4711")
    _flow(lab, "GET", "/admin/users/4711", resp=SECRET.encode(), cookie="sid=low")
    job = _rows(api, _authz(api, flow_ids=[fid], unauth=False))
    assert job["rows"][0]["low"]["verdict"] == "bypassed" and [i["type"] for i in job["found"]] == ["authz-bypass"]


def test_34_the_low_users_answer_about_another_object_is_not_its_own_record(api, lab):
    _H.answer = _same_for_all
    ct = [("Content-Type", "application/json")]
    fid = _flow(lab, "POST", "/rpc", ct, b'{"q": "listAll"}', resp=SECRET.encode())
    _flow(lab, "POST", "/rpc", ct, b'{"q": "mine"}', resp=SECRET.encode(), cookie="sid=low")
    assert _rows(api, _authz(api, flow_ids=[fid], unauth=False))["rows"][0]["low"]["verdict"] == "bypassed"


@pytest.mark.parametrize("path,body,low_body", [
    ("/api/session", None, None),
    ("/oauth2/userinfo", None, None),
    ("/rest/api/3/myself", None, None),
    ("/api/1/session", None, None),
    ("/api/2024-01/session", None, None),
    ("/api/notificationPreferences/mine", None, None),
    ("/settings", b"_csrf=Ab3dEf6hIj9kLmNoPqRs&lang=en", b"_csrf=Zz9yXx8wVv7uTt6sRr5q&lang=en"),
])
def test_34_the_own_record_of_a_request_that_names_no_object_still_counts(api, lab, path, body, low_body):
    _H.answer = _same_for_all
    ct = [("Content-Type", "application/x-www-form-urlencoded")] if body else []
    fid = _flow(lab, "POST" if body else "GET", path, ct, body, resp=SECRET.encode())
    _flow(lab, "POST" if body else "GET", path, ct, low_body, resp=SECRET.encode(), cookie="sid=low")
    low = _rows(api, _authz(api, flow_ids=[fid], unauth=False))["rows"][0]["low"]
    assert (low["verdict"], low["reason"]) == ("unknown", authz.OWN_RECORD_WHY)


@pytest.mark.parametrize("path", ["/api/users/me/notificationSettings", "/ApplicationServices/account/profile"])
@pytest.mark.parametrize("seen", [True, False])
def test_a_long_camel_case_segment_is_no_object_id(api, lab, path, seen):
    _H.answer = _same_for_all
    fid = _flow(lab, "GET", path, resp=SECRET.encode())
    if seen:
        _flow(lab, "GET", path, resp=SECRET.encode(), cookie="sid=low")
    job = _rows(api, _authz(api, flow_ids=[fid], unauth=False))
    assert job["rows"][0]["low"]["verdict"] == "unknown" and job["found"] == []


@pytest.mark.parametrize("path,names", [
    ("/users/7", True), ("/api/3", True), ("/api/users/7/orders", True), ("/api/123/orders", True), ("/api/2/users/7", True),
    ("/api/org-7/x", True), ("/api/v2/items/Ab3dEf6hIj9kLmNoPq", True), ("/rest/2.0/user", False), ("/api/2024-01-15/shop", False)])
def test_34_only_a_version_right_after_api_is_no_object(path, names):
    assert authz.names_object(active.Base("GET", "http://a.test" + path, [], b"")) is names


@pytest.mark.parametrize("status,location", [(500, ""), (429, ""), (400, ""), (404, ""), (302, "/users/sign_in"),
                                             (302, "/login"), (302, "/log_in?next=/")])
def test_35_a_failed_original_reports_nothing(api, lab, status, location):
    _H.answer = lambda h: (status, {"Location": location} if location else {}, b"the same error page for everyone " * 3)
    job = _rows(api, _authz(api, flow_ids=[_flow(lab, "GET", "/x")]))
    row = job["rows"][0]
    assert row["low"]["verdict"] == row["unauth"]["verdict"] == "unknown" and job["found"] == []
    assert len(_H.hits) == 1 and bool(row.get("stale_original")) is bool(location)


def test_35_a_redirect_to_an_author_is_no_login_page():
    assert not authz.LOGIN_HINT.search("/authors/5") and not authz.LOGIN_HINT.search("/author?id=5")
    for loc in ("/auth", "/auth/x", "/authorize?x=1", "/authenticate", "/oauth/../signin", "/sign-in", "/login.php"):
        assert authz.LOGIN_HINT.search(loc), loc


# -- 124: charset ---------------------------------------------------------------------------------
@pytest.mark.parametrize("charset,verdict", [("iso-8859-9", "bypassed"), ("no-such-charset", "bypassed")])
def test_124_a_stored_answer_is_decoded_like_the_replay(api, lab, charset, verdict):
    page = ("<p>Yönetici: şifre değişikliği için özel çağrı, ığüşöç</p>" * 5).encode("iso-8859-9")
    ct = {"Content-Type": f"text/html; charset={charset}"}
    _H.answer = lambda h: (200, ct, page)
    fid = _flow(lab, "POST", "/save", body=b"a=b", resp=page, resp_headers=ct.items())
    row = _rows(api, _authz(api, flow_ids=[fid], unauth=False))["rows"][0]
    assert row["orig_source"] == "history" and row["low"]["verdict"] == verdict


def test_124_a_charset_that_is_no_text_encoding_does_not_raise():
    from blackwall.web import authz_routes
    assert authz_routes._stored_text("ü".encode(), [("Content-Type", "text/html; charset=hex")])


# -- 121 / 122: findings ----------------------------------------------------------------------------
def _proven(client, port):
    """A proven IDOR finding (owner view, exploit and a control identity)."""
    def answer(h):
        c = h.headers.get("Cookie") or ""
        if "sid=" not in c:
            return 401, {}, b"log in first"
        if h.path == "/orders":                 # everyone's own list
            mine = "TR-SECRET-1234" if "sid=alice" in c else "TR-OTHER-" + c.split("sid=")[1][:3]
            return 200, {"Content-Type": "application/json"}, json.dumps({"mine": [mine], "total": 1}).encode()
        if "sid=bob" in c or "sid=alice" in c:
            return 200, {"Content-Type": "application/json"}, b'{"order": 7, "owner": "alice", "iban": "TR-SECRET-1234"}'
        return 200, {"Content-Type": "application/json"}, b'{"order": 7, "owner": "alice", "iban": "hidden from you"}'
    _H.answer = answer
    ids = {}
    for who, path in (("bob", "/order/7"), ("alice", "/orders"), ("eve", "/order/7")):
        r = _send(client, port, path, headers=[["Cookie", f"sid={who}"]])
        assert r.status_code == 200, r.text
        ids[who] = r.json()["id"]
    r = client.post("/api/agent/findings", json={
        "title": "IDOR", "vuln_class": "idor", "url": f"http://127.0.0.1:{port}/order/7", "flow_ids": [ids["bob"]],
        "evidence": "e", "confidence": "high",
        "proof": {"kind": "replay_marker", "flow_id": ids["bob"], "control_flow_id": ids["eve"],
                  "owner_flow_id": ids["alice"], "marker": "TR-SECRET-1234"}})
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text
    return r.json()


def _refused_other_run(c):
    c.headers["X-Blackwall-Agent-Run"] = "another-run"


def _refused_budget(c):
    _policy(c, budget={"max_requests": 1})


def _refused_scope(c):
    config.save(dict(config.load(), allowed_hosts=["other.example"]))


@pytest.mark.parametrize("why", [_refused_other_run, _refused_budget, _refused_scope])
def test_122_a_verification_that_never_ran_keeps_the_proof(agent_api, lab, why):
    f = _proven(agent_api, lab)
    stored = proof.get(f["id"])
    n = len(_H.hits)
    why(agent_api)
    r = agent_api.post(f"/api/agent/findings/{f['id']}/verify").json()
    assert len(_H.hits) == n and r["proof_result"]["passed"] is False and "stays proven" in r["proof_result"]["reason"]
    assert r["status"] == "proven" and "not_run" not in r["proof_result"]
    now = proof.get(f["id"])
    assert (now["status"], now["proof_result"]) == ("proven", stored["proof_result"])


def test_122_pending_approval_keeps_the_proof(agent_api, lab, monkeypatch):
    f = _proven(agent_api, lab)
    monkeypatch.setattr(agentpolicy, "charge_verification", lambda *a, **kw: ("pending", "needs approval", "abc123"))
    r = agent_api.post(f"/api/agent/findings/{f['id']}/verify").json()
    assert r["status"] == "proven" and "abc123" in r["proof_result"]["reason"]
    assert proof.get(f["id"])["status"] == "proven"


def test_122_a_proof_that_fails_is_still_demoted(agent_api, lab):
    f = _proven(agent_api, lab)
    _H.answer = lambda h: (403, {}, b"fixed: nobody reads this any more")
    assert agent_api.post(f"/api/agent/findings/{f['id']}/verify").json()["status"] == "candidate"
    assert proof.get(f["id"])["status"] == "candidate"


def _insert(title):
    return proof.insert("human", "human", {"title": title, "vuln_class": "sqli", "host": "127.0.0.1", "flow_ids": [],
                                           "url": "http://127.0.0.1/" + title, "evidence": "", "confidence": "low"},
                        "candidate", {"passed": False, "reason": "no proof given", "replay_flow_ids": []})


@pytest.mark.parametrize("passed", [True, False])
def test_121_a_result_does_not_land_on_another_projects_finding(agent_api, lab, monkeypatch, passed):
    from conftest import patch_agent_routes_proof
    f = _proven(agent_api, lab)
    other = {}

    def run(*a, **kw):                  # the human starts a new project while the replays run
        project.new_project()
        other["id"] = _insert("unrelated")
        return {"passed": passed, "reason": "from the old project", "replay_flow_ids": [1], "requests_sent": 1}
    conn = db.connect()                 # the same id in both projects
    conn.execute("DELETE FROM agent_findings WHERE id != ?", (f["id"],))
    conn.execute("UPDATE agent_findings SET id = 1 WHERE id = ?", (f["id"],))
    conn.close()
    patch_agent_routes_proof(monkeypatch, run=run)
    agent_api.post("/api/agent/findings/1/verify")
    assert other["id"] == 1
    now = proof.get(1)
    assert (now["title"], now["status"], now["proof_result"]["reason"]) == ("unrelated", "candidate", "no proof given")


def test_121_a_background_result_and_a_retest_are_dropped_too(agent_api, lab, monkeypatch):
    f = _proven(agent_api, lab)
    old = proof.get(f["id"])
    conn = db.connect()
    conn.execute("DELETE FROM agent_findings")
    conn.execute("DELETE FROM sqlite_sequence WHERE name = 'agent_findings'")
    conn.close()
    fid = _insert("unrelated")
    old["id"] = fid
    agent_routes._write_interrupted(old, 1)
    agent_routes._store_result(old, "proven", {"passed": True, "reason": "x", "replay_flow_ids": [1]})
    assert not proof.update_result(old, "proven", {"passed": True})
    assert not proof.add_retest(old, {"at": 1.0, "verdict": "fixed", "reason": "", "by": "human"})
    assert proof.get(fid)["retests"] == []
    assert proof.get(fid)["status"] == "candidate" and proof.get(fid)["proof_result"]["reason"] == "no proof given"
