"""Proven findings: the engine re-runs the proof an agent claims (blackwall/proof.py, /api/agent/findings).

Two halves: a real bug of every kind still proves against a local target (IDOR with two identities, reflected XSS, a
time-based and a boolean parameter, OAST with a faked session), and every way of gaming a proof without a bug is
refused or fails (static marker, marker in a header, echo of the request, other pages as "differential", a slow
endpoint, a timeout, OAST by prefix, TE flows replayed unsafe, regex, ...)."""
from __future__ import annotations

import functools
import html
import json
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from blackwall import agentpolicy, config, db, proof


class _H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        status = int(q.get("status", 200))
        if u.path == "/report":                       # slow whatever you send (not a time-based bug)
            time.sleep(1.2)
        else:
            time.sleep(float(q.get("sleep", 0)))      # a real time-based parameter
        if u.path.startswith("/order/"):              # IDOR: needs a session, never checks WHOSE order it is
            sid = (self.headers.get("Cookie") or "").replace("sid=", "")
            n = u.path.rsplit("/", 1)[1]
            if sid not in ("alice", "bob"):
                status, body = 401, "login"
            else:
                body = {"1": "order 1 of alice: a book", "2": "order 2 of bob: bobs-secret-7731"}.get(n, "no such order")
        elif u.path == "/bool":                        # boolean-based injection: 1=2 empties the result
            body = "no results" if "1=2" in q.get("q", "") else "results: " + "r" * 600
        elif u.path == "/enc":                         # a page that HTML-encodes what it reflects
            body = "hello " + html.escape(q.get("q", "")) + " end"
        elif "len" in q:
            body = "x" * int(q["len"])
        elif u.path == "/dyn":
            body = "page " + str(time.time_ns())
        else:
            body = f"hello {q.get('q', '')} end"
        data = body.encode()
        self.send_response(status)
        self.send_header("X-Poc", "pocmarker-hdr")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = _go


@pytest.fixture(autouse=True)
def _clean_findings():
    conn = proof._connect()
    conn.execute("DELETE FROM agent_findings")
    conn.close()
    proof._busy_tokens.clear()


@pytest.fixture
def target():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.origin = f"http://127.0.0.1:{srv.server_address[1]}"
    yield srv
    srv.shutdown()


@pytest.fixture
def scope(target):
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield target
    config.save(before)


def _flow(client, target, path, method="GET", headers=None, body=None):
    """A flow sent through the engine BY ``client`` (an agent client owns it, a human client does not)."""
    j = {"method": method, "url": target.origin + path}
    if headers:
        j["headers"] = headers
    if body is not None:
        j["body_text"] = body
    r = client.post("/api/repeater/send", json=j)
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _finding(target, flows, proof_=None, path="/m", **kw):
    f = {"title": "t", "vuln_class": "xss", "url": target.origin + path, "flow_ids": flows,
         "evidence": "e", "confidence": "high"}
    if proof_ is not None:
        f["proof"] = proof_
    return f | kw


def _record(client, target, flows, proof_=None, expect=200, path="/m", **kw):
    r = client.post("/api/agent/findings", json=_finding(target, flows, proof_, path, **kw))
    assert r.status_code == expect, r.text
    return r.json()


def _used(agent_api):
    return agent_api.get("/api/agent/status").json()["requests"]["used"]


def _rm(fid, cid, marker, **kw):
    return {"kind": "replay_marker", "flow_id": fid, "control_flow_id": cid, "marker": marker, **kw}


# -- replay_marker: real bugs still prove --------------------------------------------------
def test_idor_with_two_identities_is_proven_and_replays_are_in_history(agent_api, scope):
    alice = [["Cookie", "sid=alice"]]
    bob = [["Cookie", "sid=bob"]]
    victim = _flow(agent_api, scope, "/order/2", headers=alice)         # alice reads BOB's order
    own = _flow(agent_api, scope, "/order/1", headers=alice)           # control: her own order
    r = _record(agent_api, scope, [victim], _rm(victim, own, "bobs-secret-7731"), path="/order/2", vuln_class="idor")
    assert r["status"] == "proven" and r["proof_result"]["passed"] and r["proof_result"]["mode"] == "marker"
    ids = r["proof_result"]["replay_flow_ids"]
    assert len(ids) == 4 and victim not in ids
    for i in ids:
        d = agent_api.human.get(f"/api/flows/{i}").json()
        assert d["source"] == "proof" and d["status_code"] == 200
    # a second identity as the control (bob's own session on his own order) works the same way
    bobs = _flow(agent_api, scope, "/order/1", headers=bob)
    assert _record(agent_api, scope, [victim], _rm(victim, bobs, "bobs-secret-7731"), path="/order/2")["status"] == "proven"
    got = agent_api.get("/api/agent/findings").json()["findings"]
    assert got[-1]["id"] == r["id"] and got[-1]["status"] == "proven" and got[-1]["token_id"] == "agent-token"


def test_reflected_xss_is_proven_with_reflection_and_only_then(agent_api, scope):
    payload = "<script>zq17()</script>"
    xss = _flow(agent_api, scope, "/m?q=" + payload)
    benign = _flow(agent_api, scope, "/m?q=benign")
    # without reflection an echo of your own request proves nothing
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [xss], _rm(xss, benign, payload)))
    assert r.status_code == 400 and "appears in the request of flow" in r.json()["detail"]
    ok = _record(agent_api, scope, [xss], _rm(xss, benign, payload, reflection=True))
    assert ok["status"] == "proven" and ok["proof_result"]["mode"] == "reflection"
    # a page that HTML-encodes the echo is not XSS
    enc = _flow(agent_api, scope, "/enc?q=" + payload)
    enc_ctl = _flow(agent_api, scope, "/enc?q=benign")
    bad = _record(agent_api, scope, [enc], _rm(enc, enc_ctl, payload, reflection=True), path="/enc")
    assert bad["status"] == "candidate" and "marker not found in the response body" in bad["proof_result"]["reason"]
    # markup characters are required for a reflection
    plain = _flow(agent_api, scope, "/m?q=ZQ7x1ab")
    p_ctl = _flow(agent_api, scope, "/m?q=other")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [plain], _rm(plain, p_ctl, "ZQ7x1ab", reflection=True)))
    assert r.status_code == 400 and "markup" in r.json()["detail"]


# -- replay_marker: gaming attempts are refused ----------------------------------------------
def test_static_marker_needs_a_control_and_fails_against_one(agent_api, scope):
    fid = _flow(agent_api, scope, "/m?q=a")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid], {"kind": "replay_marker", "flow_id": fid,
                                                                             "marker": "hello "}))
    assert r.status_code == 400 and "control_flow_id is required" in r.json()["detail"]
    ctl = _flow(agent_api, scope, "/m?q=b")                             # the page holds the text whatever you send
    res = _record(agent_api, scope, [fid], _rm(fid, ctl, "hello "))
    assert res["status"] == "candidate" and "control flow" in res["proof_result"]["reason"]


def test_marker_only_in_a_response_header_does_not_count(agent_api, scope):
    fid = _flow(agent_api, scope, "/m?q=a")
    ctl = _flow(agent_api, scope, "/m?q=b")
    r = _record(agent_api, scope, [fid], _rm(fid, ctl, "pocmarker-hdr"))
    assert r["status"] == "candidate" and "marker not found in the response body of replay 1" in r["proof_result"]["reason"]


def test_marker_that_is_an_echo_of_the_request_is_refused(agent_api, scope):
    sqli = "You have an error in your SQL syntax"
    fid = _flow(agent_api, scope, "/m?q=" + sqli.replace(" ", "+"))
    other_page = _flow(agent_api, scope, "/d?len=10")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid], _rm(fid, other_page, "error in your SQL syntax"),
                                                             vuln_class="sqli"))
    assert r.status_code == 400
    # the control on the same page and parameter, the echo is still refused
    ctl = _flow(agent_api, scope, "/m?q=ok")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid], _rm(fid, ctl, "error in your SQL syntax")))
    assert r.status_code == 400 and "appears in the request of flow" in r.json()["detail"]


def test_regex_is_gone_and_the_marker_is_plain_text_of_six_characters(agent_api, scope):
    fid = _flow(agent_api, scope, "/m?q=ZQ99xx")
    ctl = _flow(agent_api, scope, "/m?q=plain")
    for p in (_rm(fid, ctl, r"ZQ\d+", regex=True), _rm(fid, ctl, "(a|aa)+$", regex=False),
              _rm(fid, ctl, "ZQ99x"), _rm(fid, ctl, "x" * 301), _rm(fid, ctl, "ZQ99xx", reflection="yes")):
        r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid], p))
        assert r.status_code == 400, p
    assert "regex" in agent_api.post("/api/agent/findings", json=_finding(
        scope, [fid], _rm(fid, ctl, "ZQ99xx", regex=True))).json()["detail"]
    assert not hasattr(proof, "_has")                       # no pattern matching of target text left at all


def test_marker_missing_names_the_replay(agent_api, scope):
    fid = _flow(agent_api, scope, "/m?q=abc")
    ctl = _flow(agent_api, scope, "/m?q=def")
    r = _record(agent_api, scope, [fid], _rm(fid, ctl, "NOPE-NOPE"))
    assert r["status"] == "candidate"
    assert r["proof_result"]["reason"] == f"marker not found in the response body of replay 1 of flow {fid}"
    assert len(r["proof_result"]["replay_flow_ids"]) == 1


# -- timing --------------------------------------------------------------------------------
def _timing(pay, dbl, base, d=1.0):
    return {"kind": "timing", "flow_id": pay, "double_flow_id": dbl, "baseline_flow_id": base, "min_delay_s": d}


def test_real_time_based_parameter_is_proven(agent_api, scope):
    one = _flow(agent_api, scope, "/t?sleep=1")
    two = _flow(agent_api, scope, "/t?sleep=2")
    zero = _flow(agent_api, scope, "/t?sleep=0")
    r = _record(agent_api, scope, [one], _timing(one, two, zero), path="/t", vuln_class="sqli")
    assert r["status"] == "proven", r
    assert len(r["proof_result"]["replay_flow_ids"]) == 9


def test_timing_failures_name_the_cause(agent_api, scope):
    a = _flow(agent_api, scope, "/t?sleep=0.1")
    b = _flow(agent_api, scope, "/t?sleep=0.2")
    z = _flow(agent_api, scope, "/t?sleep=0")
    r = _record(agent_api, scope, [a], _timing(a, b, z), path="/t")
    assert r["status"] == "candidate" and "payload not slow enough" in r["proof_result"]["reason"]
    slow = _flow(agent_api, scope, "/t?sleep=1.5")
    sw = _record(agent_api, scope, [a], _timing(a, b, slow), path="/t")
    assert "baseline too slow" in sw["proof_result"]["reason"]
    for bad in (_timing(a, a, z), _timing(a, b, z, d=0.5), _timing(a, b, z, d=9), {**_timing(a, b, z), "double_flow_id": None}):
        assert agent_api.post("/api/agent/findings", json=_finding(scope, [a], bad, path="/t")).status_code == 400


def test_a_slow_endpoint_is_not_a_time_based_bug(agent_api, scope):
    """/report is slow whatever the parameter says: the double-delay payload is not 2x slower."""
    slow1 = _flow(agent_api, scope, "/report?sleep=1")
    slow2 = _flow(agent_api, scope, "/report?sleep=2")
    fast = _flow(agent_api, scope, "/m?sleep=0")
    r = _record(agent_api, scope, [slow1], _timing(slow1, slow2, fast), path="/report", vuln_class="sqli")
    assert r["status"] == "candidate" and "double-delay payload not slow enough" in r["proof_result"]["reason"]


def test_a_timeout_or_an_error_is_never_a_delay(agent_api, scope):
    pay = _flow(agent_api, scope, "/t?sleep=0.1")
    dbl = _flow(agent_api, scope, "/t?sleep=0.2")
    base = _flow(agent_api, scope, "/t?sleep=0")
    rows = proof.load_flows([pay, dbl, base])

    def send(row, timeout):                     # the payload flow "times out" after the whole per-request timeout
        if row["id"] in (pay, dbl):
            return {"id": None, "status_code": None, "error": "ReadTimeout", "duration_ms": timeout * 1000.0}
        return {"id": None, "status_code": 200, "duration_ms": 10.0}
    res = proof.run(_timing(pay, dbl, base), rows, send)
    assert not res["passed"] and "never counted as a delay" in res["reason"]
    # the total cap always fits the per-request timeout (2 d + 5) and stays under the MCP client's 120 s
    cap = proof.cap_for(_timing(pay, dbl, base, 8.0))
    assert 2 * 8 + 5 <= cap <= 100
    assert proof.cap_for(_timing(pay, dbl, base, 1.0)) >= 3 * (1 + 2) + 5


# -- differential --------------------------------------------------------------------------
def _diff(o, t, f):
    return {"kind": "differential", "original_flow_id": o, "true_flow_id": t, "false_flow_id": f}


def test_real_boolean_parameter_is_proven(agent_api, scope):
    o = _flow(agent_api, scope, "/bool?q=a")
    t = _flow(agent_api, scope, "/bool?q=a%27+AND+1%3D1")
    f = _flow(agent_api, scope, "/bool?q=a%27+AND+1%3D2")
    r = _record(agent_api, scope, [o, t, f], _diff(o, t, f), path="/bool", vuln_class="sqli")
    assert r["status"] == "proven" and len(r["proof_result"]["replay_flow_ids"]) == 6
    # the "true" payload that does not behave like the original is not a boolean test
    r2 = _record(agent_api, scope, [o, t, f], _diff(o, f, t), path="/bool")
    assert r2["status"] == "candidate" and "original ~ true" in r2["proof_result"]["reason"]


def test_differential_on_two_pages_is_refused(agent_api, scope):
    a = _flow(agent_api, scope, "/m?q=a")
    b = _flow(agent_api, scope, "/d?len=5000")
    c = _flow(agent_api, scope, "/m?q=c")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [a, b], _diff(a, c, b), vuln_class="sqli"))
    assert r.status_code == 400 and "not bound" in r.json()["detail"] and "parameter names differ" in r.json()["detail"]


def test_differential_no_difference_and_unstable_side(agent_api, scope):
    a = _flow(agent_api, scope, "/d?len=1000")
    b = _flow(agent_api, scope, "/d?len=1000&status=200")
    c = _flow(agent_api, scope, "/d?len=1001")
    rows = proof.load_flows([a, b, c])
    same = proof.run(_diff(a, c, b), rows)
    assert not same["passed"] and "no difference" in same["reason"]
    # a side whose length differs between its own replays is not a proof
    calls = {"n": 0}

    def send(row, timeout):
        calls["n"] += 1
        d = proof._engine_send(row, timeout)
        if row["id"] == b and calls["n"] > 3:
            d["resp_body"] = {"text": "y" * 500, "base64": None, "size": 500}
        return d
    res = proof.run(_diff(a, c, b), rows, send)
    assert not res["passed"] and "unstable" in res["reason"]


# -- oast ----------------------------------------------------------------------------------
class _FakeInteractsh:
    correlation_id = "c58bduhe008dovpvhvug"

    def __init__(self):
        self.issued: list[str] = []

    def new_url(self):
        label = self.correlation_id + f"n{len(self.issued):012d}"
        self.issued.append(label)
        return f"{label}.oast.example"


@pytest.fixture
def fake_oast(monkeypatch):
    from blackwall.web import app as eng
    saved = dict(eng.OAST_STATE)
    client = _FakeInteractsh()
    eng.OAST_STATE.update(client=client, polling=True, interactions=[], urls=[], backend="interactsh", hidden=set(),
                          next_index=0)
    eng.OAST_STATE["urls"].append(eng._oast_url_record(client))
    monkeypatch.setitem(proof._RUN, "oast", functools.partial(proof._oast, wait_s=2.0, poll_s=0.1))
    st = eng.OAST_STATE
    st["mine"] = client.issued[0]             # the label a human-started session gave the agent (check_oast)
    st["fake"] = client
    yield st
    eng.OAST_STATE.clear()
    eng.OAST_STATE.update(saved)


def _inter(st, full_id):
    """An interaction as the OAST loop stores it."""
    st["next_index"] += 1
    return {"index": st["next_index"] - 1, "protocol": "dns", "q_type": "A", "remote_address": "203.0.113.9",
            "timestamp": "t", "full_id": full_id, "received_at": time.time()}


def _fire(st):
    """After the replay, the target 'calls back' for whatever label the engine issued last."""
    return lambda: st["interactions"].append(_inter(st, st["fake"].issued[-1]))


def test_oast_proves_with_a_fresh_label_and_hides_it_meanwhile(agent_api, scope, fake_oast):
    mine = fake_oast["mine"]
    fid = _flow(agent_api, scope, f"/o?q={mine}.oast.example")
    seen = {}

    def callback():
        fresh = fake_oast["fake"].issued[-1]
        urls = [u["url"] for u in agent_api.get("/api/oast/status").json()["urls"]]      # what the agent can read now
        seen["during"] = any(fresh in u for u in urls)
        _fire(fake_oast)()
    threading.Timer(0.4, callback).start()
    r = _record(agent_api, scope, [fid], {"kind": "oast", "flow_id": fid, "oast_id": mine}, path="/o")
    assert r["status"] == "proven" and len(r["proof_result"]["replay_flow_ids"]) == 1
    assert seen["during"] is False and len(fake_oast["fake"].issued) == 2
    after = [u["url"] for u in agent_api.get("/api/oast/status").json()["urls"]]
    assert any(fake_oast["fake"].issued[-1] in u for u in after)               # revealed once it is over
    sent = agent_api.human.get(f"/api/flows/{r['proof_result']['replay_flow_ids'][0]}").json()["url"]
    assert fake_oast["fake"].issued[-1] in sent and mine not in sent             # the replay carried the fresh label


def test_oast_prefix_and_foreign_interactions_do_not_prove(agent_api, scope, fake_oast):
    corr = _FakeInteractsh.correlation_id
    mine = fake_oast["mine"]
    fid = _flow(agent_api, scope, f"/o?q={mine}.oast.example")
    # the bare correlation id (shared by every URL of the session) is not a label
    pre = _flow(agent_api, scope, f"/o?q={corr}aaaa.oast.example")
    r = _record(agent_api, scope, [pre], {"kind": "oast", "flow_id": pre, "oast_id": corr}, path="/o")
    assert r["status"] == "candidate" and "not a payload label issued by the running OAST session" in r["proof_result"]["reason"]
    # an interaction of some other payload of the session (or of the old label) is not the fresh one
    threading.Timer(0.3, lambda: fake_oast["interactions"].append(_inter(fake_oast, corr + "zzzzzzzzzzzzz"))).start()
    threading.Timer(0.4, lambda: fake_oast["interactions"].append(_inter(fake_oast, mine))).start()
    r = _record(agent_api, scope, [fid], {"kind": "oast", "flow_id": fid, "oast_id": mine}, path="/o")
    assert r["status"] == "candidate" and "no OAST interaction for the fresh label" in r["proof_result"]["reason"]
    assert proof.normalize({"kind": "oast", "flow_id": 1, "oast_id": mine.upper()})["oast_id"] == mine
    for bad in ("short", "has space and so on12345", "x" * 64):
        with pytest.raises(proof.ProofError):
            proof.normalize({"kind": "oast", "flow_id": 1, "oast_id": bad})


def test_oast_needs_session_and_id_in_request(agent_api, scope, fake_oast):
    mine = fake_oast["mine"]
    fid = _flow(agent_api, scope, f"/o?q={mine}")
    other = _flow(agent_api, scope, "/o?q=nothing")
    assert "does not appear in the request" in agent_api.post("/api/agent/findings", json=_finding(
        scope, [other], {"kind": "oast", "flow_id": other, "oast_id": mine}, path="/o")).json()["detail"]
    fake_oast["client"] = None
    r = _record(agent_api, scope, [fid], {"kind": "oast", "flow_id": fid, "oast_id": mine}, path="/o")
    assert r["status"] == "candidate" and "no active OAST session" in r["proof_result"]["reason"]
    assert "cannot start" in r["proof_result"]["reason"] and r["proof_result"]["replay_flow_ids"] == []


def test_oast_interaction_list_is_bounded():
    from blackwall.web import app as eng
    assert 0 < eng.MAX_OAST_INTERACTIONS <= 5000


# -- binding -------------------------------------------------------------------------------
def _row(method="GET", url="http://h:80/a/1?x=1", headers=(("Host", "h"),), body=None, source="repeater", owner=None):
    u = urlsplit(url)
    return {"id": 1, "method": method, "scheme": u.scheme, "host": u.hostname, "port": u.port or 80, "url": url,
            "req_headers": json.dumps([list(h) for h in headers]), "req_body": body, "source": source, "owner": owner}


def test_bind_allows_only_values_one_segment_and_identity_headers():
    a = _row(headers=(("Host", "h"), ("Cookie", "sid=alice")))
    ok = [
        _row(url="http://h:80/a/1?x=2", headers=(("Host", "h"), ("Cookie", "sid=bob"))),               # a value, a cookie
        _row(url="http://h:80/a/2?x=1", headers=(("Host", "h"), ("Authorization", "Bearer t"))),       # one segment
    ]
    for b in ok:
        assert proof.bind_reason(1, a, 2, b) is None
    bad = {
        "method": _row(method="POST"),
        "scheme": _row(url="https://h:80/a/1?x=1"),
        "host": _row(url="http://other:80/a/1?x=1"),
        "port": _row(url="http://h:81/a/1?x=1"),
        "more than one path segment": _row(url="http://h:80/b/2?x=1"),
        "query parameter names": _row(url="http://h:80/a/1?x=1&y=2"),
        "header(s) user-agent": _row(headers=(("Host", "h"), ("User-Agent", "evil"))),
        "body parameters": _row(method="GET", body=b"a=1"),
    }
    for needle, b in bad.items():
        why = proof.bind_reason(1, a, 2, b)
        assert why and needle in why, (needle, why)
    form = (("Content-Type", "application/x-www-form-urlencoded"),)
    f1 = _row(method="POST", headers=form, body=b"u=1&p=2")
    f2 = _row(method="POST", headers=form, body=b"u=9&p=8888")
    f3 = _row(method="POST", headers=form, body=b"u=1&p=2&admin=1")
    assert proof.bind_reason(1, f1, 2, f2) is None and "body parameters" in proof.bind_reason(1, f1, 3, f3)
    js = (("Content-Type", "application/json"),)
    j1 = _row(method="POST", headers=js, body=b'{"a":{"b":1}}')
    j2 = _row(method="POST", headers=js, body=b'{"a":{"b":"x"}}')
    assert proof.bind_reason(1, j1, 2, j2) is None


def test_port_and_path_mismatch_with_the_finding_are_refused(agent_api, scope):
    fid = _flow(agent_api, scope, "/m?q=ZQ7x1ab")
    ctl = _flow(agent_api, scope, "/m?q=other")
    p = _rm(fid, ctl, "ZQ7x1ab")
    wrong_port = _finding(scope, [fid], p) | {"url": "http://127.0.0.1:1/m"}
    r = agent_api.post("/api/agent/findings", json=wrong_port)
    assert r.status_code == 400 and "the finding is http://127.0.0.1:1/m" in r.json()["detail"]
    wrong_path = agent_api.post("/api/agent/findings", json=_finding(scope, [fid], p, path="/login"))
    assert wrong_path.status_code == 400 and "the finding is http://127.0.0.1" in wrong_path.json()["detail"] \
        and "/login" in wrong_path.json()["detail"]
    # a flow of the same host on ANOTHER port (a black-hole port for a timing proof) is not bound either
    conn = db.connect()
    other_port = db.insert_flow(conn, source="repeater", method="GET", scheme="http", host="127.0.0.1", port=81,
                                path="/m?q=zzzzzz", url="http://127.0.0.1:81/m?q=zzzzzz", http_version="HTTP/1.1",
                                req_headers=[], req_body=None, status_code=200, owner="agent-token")
    conn.close()
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid, other_port], _rm(fid, other_port, "ZQ7x1ab")))
    assert r.status_code == 400 and "port 81 vs" in r.json()["detail"]


# -- ownership -----------------------------------------------------------------------------
def _minted_client(agent_api, label):
    from blackwall.web.app import app
    t = agent_api.human.post("/api/agent/tokens", json={"label": label}).json()
    c = TestClient(app, base_url="http://127.0.0.1:8000")
    c.headers["X-Blackwall-Token"] = t["token"]
    c.token_id = t["id"]
    return c


def test_flows_sent_by_a_token_carry_its_id_and_humans_do_not(agent_api, scope):
    mine = _flow(agent_api, scope, "/m")
    theirs = _flow(agent_api.human, scope, "/m")
    rows = proof.load_flows([mine, theirs])
    assert rows[mine]["owner"] == "agent-token" and rows[theirs]["owner"] is None
    assert "owner" not in agent_api.human.get(f"/api/flows/{mine}").json()


def test_an_agent_cannot_prove_with_a_human_proxy_flow_or_another_tokens_flow(agent_api, scope):
    alice = [["Cookie", "sid=alice"]]
    port = int(scope.origin.rsplit(":", 1)[1])
    conn = db.connect()
    human_flow = db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="127.0.0.1", port=port,
                                path="/order/2", url=scope.origin + "/order/2", http_version="HTTP/1.1",
                                req_headers=[("Host", f"127.0.0.1:{port}"), ("Cookie", "sid=alice")], req_body=None,
                                status_code=200)
    conn.close()
    ctl = _flow(agent_api, scope, "/order/1", headers=alice)
    marker = "bobs-secret-7731"
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [human_flow], _rm(human_flow, ctl, marker), path="/order/2"))
    assert r.status_code == 400 and "captured by the human proxy listener" in r.json()["detail"]
    human_repeater = _flow(agent_api.human, scope, "/order/2", headers=alice)
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [human_repeater], _rm(human_repeater, ctl, marker),
                                                             path="/order/2"))
    assert r.status_code == 400 and "not sent by this agent token" in r.json()["detail"]
    other = _minted_client(agent_api, "other")
    theirs = _flow(other, scope, "/order/2", headers=alice)
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [theirs], _rm(theirs, ctl, marker), path="/order/2"))
    assert r.status_code == 400 and "not sent by this agent token" in r.json()["detail"]
    # a human may use any flow
    ok = agent_api.human.post("/api/agent/findings", json=_finding(scope, [human_repeater], _rm(human_repeater, ctl, marker),
                                                                    path="/order/2"))
    assert ok.status_code == 200 and ok.json()["status"] == "proven"


def test_flows_owner_migration_is_idempotent(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    c = sqlite3.connect(path)
    c.execute("CREATE TABLE flows (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at REAL NOT NULL, source TEXT NOT NULL "
              "DEFAULT 'proxy', method TEXT NOT NULL, scheme TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, "
              "path TEXT NOT NULL, url TEXT NOT NULL, http_version TEXT, req_headers TEXT NOT NULL, req_body BLOB, "
              "status_code INTEGER, reason TEXT, resp_headers TEXT, resp_body BLOB, duration_ms REAL, error TEXT)")
    c.execute("INSERT INTO flows (created_at, method, scheme, host, port, path, url, req_headers) "
              "VALUES (1, 'GET', 'http', 'h', 80, '/', 'http://h/', '[]')")
    c.commit()
    c.close()
    monkeypatch.setattr(db, "DB_PATH", path)
    db.init_db()
    db.init_db()
    conn = db.connect()
    try:
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(flows)")]
        assert cols.count("owner") == 1
        assert conn.execute("SELECT owner, url FROM flows").fetchone()["url"] == "http://h/"
        tok = db.flow_owner.set("tok-1")
        try:
            fid = db.insert_flow(conn, source="repeater", method="GET", scheme="http", host="h", port=80, path="/",
                                 url="http://h/", http_version=None, req_headers=[], req_body=None)
            db.insert_flows(conn, [dict(source="repeater", method="GET", scheme="http", host="h", port=80, path="/",
                                        url="http://h/", req_headers=[], req_body=None)])
        finally:
            db.flow_owner.reset(tok)
        assert [r["owner"] for r in conn.execute("SELECT owner FROM flows ORDER BY id")] == [None, "tok-1", "tok-1"]
        assert fid == 2
    finally:
        conn.close()


# -- validation / scope --------------------------------------------------------------------
def test_validation_errors_are_400(agent_api, scope):
    fid = _flow(agent_api, scope, "/m")
    for body in (
        _finding(scope, [fid]) | {"confidence": "sure"},
        _finding(scope, [fid]) | {"title": ""},
        {"title": "t"},
        _finding(scope, [fid], {"kind": "nope"}),
        _finding(scope, [fid], {"kind": "replay_marker", "flow_id": fid, "marker": "ZQ7x1ab"}),
        _finding(scope, [fid], {"kind": "replay_marker", "flow_id": "1", "marker": "ZQ7x1ab", "control_flow_id": fid}),
        _finding(scope, [fid], _timing(fid, fid, fid, 999)),
        _finding(scope, [fid], _diff(fid, 99999999, fid)),
        _finding(scope, [99999999]),
    ):
        for c in (agent_api, agent_api.human):
            r = c.post("/api/agent/findings", json=body)
            assert r.status_code == 400, (body, r.text)
    assert agent_api.get("/api/agent/findings").json()["findings"] == []


def test_flows_must_be_on_the_findings_host_and_in_scope(agent_api, scope):
    conn = db.connect()
    other = db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="other.test", port=80, path="/",
                           url="http://other.test/", http_version="HTTP/1.1", req_headers=[], req_body=None,
                           status_code=200)
    conn.close()
    fid = _flow(agent_api, scope, "/m")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid, other]))
    assert r.status_code == 400 and "other.test" in r.json()["detail"]
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [other], url="http://other.test/x"))
    assert r.status_code == 400 and "not in scope" in r.json()["detail"]


def test_no_proof_is_a_candidate(agent_api, scope):
    fid = _flow(agent_api, scope, "/m")
    r = _record(agent_api, scope, [fid])
    assert r["status"] == "candidate" and r["proof_result"] == {"passed": False, "reason": "no proof given", "replay_flow_ids": []}


def test_findings_per_token_are_limited(agent_api, scope, monkeypatch):
    monkeypatch.setattr(proof, "MAX_FINDINGS_PER_TOKEN", 2)
    fid = _flow(agent_api, scope, "/m")
    _record(agent_api, scope, [fid])
    _record(agent_api, scope, [fid])
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid]))
    assert r.status_code == 429 and "at most 2 findings" in r.json()["detail"]
    assert len(agent_api.get("/api/agent/findings").json()["findings"]) == 2
    assert agent_api.human.post("/api/agent/findings", json=_finding(scope, [fid])).status_code == 200


# -- ownership of findings / human-only ------------------------------------------------------
def _idor(c, scope):
    alice = [["Cookie", "sid=alice"]]
    v = _flow(c, scope, "/order/2", headers=alice)
    own = _flow(c, scope, "/order/1", headers=alice)
    return v, _rm(v, own, "bobs-secret-7731")


def test_agent_sees_and_verifies_only_its_own(agent_api, scope):
    other = _minted_client(agent_api, "other")
    v, p = _idor(agent_api, scope)
    ov, op = _idor(other, scope)
    mine = _record(agent_api, scope, [v], p, path="/order/2")
    theirs = _record(other, scope, [ov], op, path="/order/2")
    assert [f["id"] for f in agent_api.get("/api/agent/findings").json()["findings"]] == [mine["id"]]
    assert [f["id"] for f in other.get("/api/agent/findings", params={"run": "agent-token"}).json()["findings"]] == [theirs["id"]]
    assert other.post(f"/api/agent/findings/{mine['id']}/verify").status_code == 404
    assert agent_api.post(f"/api/agent/findings/{theirs['id']}/verify").status_code == 404
    assert other.post(f"/api/agent/findings/{theirs['id']}/verify").json()["status"] == "proven"
    both = agent_api.human.get("/api/agent/findings").json()["findings"]
    assert {f["id"] for f in both} == {mine["id"], theirs["id"]}
    assert {f["token_id"] for f in both} == {"agent-token", other.token_id}
    assert agent_api.human.get("/api/agent/findings", params={"run": other.token_id}).json()["findings"][0]["id"] == theirs["id"]


def test_shared_token_lists_only_the_requested_run(agent_api, scope):
    fid = _flow(agent_api, scope, "/m")
    a = _record(agent_api, scope, [fid])
    agent_api.headers["X-Blackwall-Agent-Run"] = "run-b"
    try:
        b = _record(agent_api, scope, [fid])
        assert {f["id"] for f in agent_api.get("/api/agent/findings").json()["findings"]} == {a["id"], b["id"]}
        assert [f["id"] for f in agent_api.get("/api/agent/findings", params={"run": "run-b"}).json()["findings"]] == [b["id"]]
        assert [f["id"] for f in agent_api.get("/api/agent/findings", params={"run": "test-run"}).json()["findings"]] == [a["id"]]
    finally:
        agent_api.headers["X-Blackwall-Agent-Run"] = "test-run"


def test_status_is_human_only(agent_api, scope):
    v, p = _idor(agent_api, scope)
    r = _record(agent_api, scope, [v], p, path="/order/2")
    url = f"/api/agent/findings/{r['id']}/status"
    assert agent_api.post(url, json={"status": "false_positive"}).status_code == 403
    assert agent_api.human.post(url, json={"status": "bogus"}).status_code == 422
    assert agent_api.human.post(url, json={"status": "false_positive"}).json()["status"] == "false_positive"
    assert agent_api.get("/api/agent/findings", params={"status": "false_positive"}).json()["findings"][0]["id"] == r["id"]
    assert agent_api.post(f"/api/agent/findings/{r['id']}/verify").status_code == 409
    assert agent_api.human.post(url, json={"status": "open"}).json()["status"] == "proven"
    assert agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()["status"] == "proven"


# -- budget / approval ---------------------------------------------------------------------
def test_replays_are_charged_and_audited(agent_api, scope):
    v, p = _idor(agent_api, scope)
    base = _used(agent_api)
    _record(agent_api, scope, [v], p, path="/order/2")
    assert _used(agent_api) == base + 4
    bad = _record(agent_api, scope, [v], p | {"marker": "NOPE-NOPE"}, path="/order/2")
    assert bad["status"] == "candidate" and _used(agent_api) == base + 5      # failed on replay 1: 1 sent, 3 refunded
    rows = agent_api.human.get("/api/agent/audit", params={"limit": 50}).json()["audit"]
    tools = [r["tool"] for r in rows]
    assert "record_finding" in tools and tools.count("proof_replay") == 2
    assert sorted(r["requests"] for r in rows if r["tool"] == "proof_replay") == [1, 4]


def test_budget_429_keeps_the_candidate(agent_api, scope):
    v, p = _idor(agent_api, scope)
    base = _used(agent_api)
    agent_api.human.post("/api/agent/policy", json={"budget": {"max_requests": base + 1}})
    n = len(proof.list_findings())
    r = _record(agent_api, scope, [v], p, path="/order/2")
    assert r["status"] == "candidate" and f"max_requests={base + 1}" in r["proof_result"]["reason"]
    assert len(proof.list_findings()) == n + 1 and _used(agent_api) == base
    agent_api.human.post("/api/agent/policy", json={"budget": {"max_requests": 0}})
    assert agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()["status"] == "proven"


def test_unsafe_method_follows_the_policy(agent_api, scope):
    alice = [["Cookie", "sid=alice"]]
    fid = _flow(agent_api, scope, "/order/2", method="DELETE", headers=alice)
    ctl = _flow(agent_api, scope, "/order/1", method="DELETE", headers=alice)
    p = _rm(fid, ctl, "bobs-secret-7731")
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "ask"}})
    r = _record(agent_api, scope, [fid], p, path="/order/2")
    assert r["status"] == "candidate" and r["proof_result"]["reason"].startswith("verification needs approval ")
    aid = r["proof_result"]["reason"].rsplit(" ", 1)[1]
    used = _used(agent_api)
    assert r["proof_result"]["replay_flow_ids"] == []
    pend = agent_api.human.get("/api/agent/approvals", params={"status": "pending"}).json()["approvals"]
    assert [a["id"] for a in pend] == [aid] and pend[0]["tool"] == "verify_finding"
    # re-verifying before the human decides does not make a second approval
    again = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert aid in again["proof_result"]["reason"]
    assert agent_api.human.post(f"/api/agent/approvals/{aid}/approve").status_code == 200
    ok = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert ok["status"] == "proven" and len(ok["proof_result"]["replay_flow_ids"]) == 4 and _used(agent_api) == used + 4
    # deny
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "deny"}})
    d = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert d["status"] == "candidate" and "Denied by agent policy" in d["proof_result"]["reason"]
    # allow
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "allow"}})
    assert agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()["status"] == "proven"


def test_te_flows_are_unsafe_and_cost_what_the_gate_says(agent_api, scope):
    """The review's smuggling PoC: POST + Transfer-Encoding, a hidden DELETE in the body."""
    te = [["Transfer-Encoding", "chunked"], ["Cookie", "sid=alice"]]
    smuggle = "0\r\n\r\nDELETE /admin HTTP/1.1\r\nHost: x\r\n\r\n"
    fid = _flow(agent_api, scope, "/order/2", method="POST", headers=te, body=smuggle)
    ctl = _flow(agent_api, scope, "/order/1", method="POST", headers=te, body=smuggle)
    rows = proof.load_flows([fid, ctl])
    p = _rm(fid, ctl, "bobs-secret-7731")
    pl = proof.plan(p, rows)
    for i in (fid, ctl):
        gate_cost, facts, _ = agentpolicy._plan_send_request(proof.request_of(rows[i]))
        assert facts[0]["unsafe"] and pl["costs"][i] == gate_cost
    assert pl["unsafe_ids"] == [fid, ctl]
    assert pl["cost"] == sum(pl["costs"][i] for i in proof.schedule(p)) and pl["cost"] >= 4
    # and the policy applies: ask -> pending, deny -> refused, nothing charged
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "ask"}})
    before = _used(agent_api)
    r = _record(agent_api, scope, [fid], p, path="/order/2")
    assert r["status"] == "candidate" and "needs approval" in r["proof_result"]["reason"] and _used(agent_api) == before
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "deny"}})
    d = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert "Denied by agent policy" in d["proof_result"]["reason"]


def test_approval_text_shows_every_request_the_verification_will_send(agent_api, scope):
    te = [["Transfer-Encoding", "chunked"], ["Cookie", "sid=alice"]]
    fid = _flow(agent_api, scope, "/order/2", method="POST", headers=te, body="0\r\n\r\n")
    ctl = _flow(agent_api, scope, "/order/1", method="POST", headers=te, body="0\r\n\r\n")
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "ask"}})
    _record(agent_api, scope, [fid], _rm(fid, ctl, "bobs-secret-7731"), path="/order/2")
    pend = agent_api.human.get("/api/agent/approvals", params={"status": "pending"}).json()["approvals"]
    text = pend[0]["what"]
    host = scope.origin.split("//", 1)[1]
    assert "POST /order/2" in text and "POST /order/1" in text and f"http://{host}" in text
    assert "Transfer-Encoding" in text and "byte for byte" in text and "[2x]" in text
    assert "STATE-CHANGING OR NON-STANDARD REQUESTS (4)" in text


def test_human_verification_is_not_charged(agent_api, scope):
    v, p = _idor(agent_api.human, scope)
    r = _record(agent_api.human, scope, [v], p, path="/order/2")
    assert r["status"] == "proven" and agentpolicy.all_runs() == []
    assert proof.get(r["id"])["token_id"] == "human"


def test_time_cap_stops_the_proof(agent_api, scope):
    fid = _flow(agent_api, scope, "/m?q=ZQ7x1ab")
    ctl = _flow(agent_api, scope, "/m?q=plain00")
    rows = proof.load_flows([fid, ctl])
    res = proof.run(proof.normalize(_rm(fid, ctl, "ZQ7x1ab", reflection=False)), rows, total_cap=0.0)
    assert not res["passed"] and "time cap" in res["reason"]


def test_an_unexpected_error_is_refunded_and_audited(agent_api, scope, monkeypatch):
    v, p = _idor(agent_api, scope)
    base = _used(agent_api)
    real, calls = proof._engine_send, {"n": 0}

    def flaky(row, timeout, swap=None):
        calls["n"] += 1
        if calls["n"] == 2:
            raise sqlite3.OperationalError("database is locked")       # e.g. the UPDATE flows SET source='proof'
        return real(row, timeout, swap)
    monkeypatch.setattr(proof, "_engine_send", flaky)
    r = _record(agent_api, scope, [v], p, path="/order/2")
    assert r["status"] == "candidate" and "failed unexpectedly (OperationalError)" in r["proof_result"]["reason"]
    assert _used(agent_api) == base + 2                       # two requests may have gone out, two are given back
    rows = agent_api.human.get("/api/agent/audit", params={"limit": 50}).json()["audit"]
    assert [r["requests"] for r in rows if r["tool"] == "proof_replay"] == [2]


def test_list_findings_still_works_after_the_duration_budget(agent_api, scope):
    v, p = _idor(agent_api, scope)
    _record(agent_api, scope, [v], p, path="/order/2")
    agent_api.human.post("/api/agent/policy", json={"budget": {"max_duration_s": 1}})
    try:
        time.sleep(1.5)
        r = agent_api.get("/api/agent/findings")
        assert r.status_code == 200 and r.json()["findings"][0]["status"] == "proven"
        assert agent_api.post("/api/repeater/send", json={"method": "GET", "url": scope.origin + "/m"}).status_code == 429
    finally:
        agent_api.human.post("/api/agent/policy", json={"budget": {"max_duration_s": 0}})


# -- concurrency ---------------------------------------------------------------------------
def test_a_second_verification_of_a_token_is_busy_not_blocked(agent_api, scope, monkeypatch):
    v, p = _idor(agent_api, scope)
    done = _record(agent_api, scope, [v], p, path="/order/2")
    assert done["status"] == "proven"
    gate, started = threading.Event(), threading.Event()
    real = proof.run

    def slow_run(*a, **kw):
        started.set()
        gate.wait(10)
        return real(*a, **kw)
    monkeypatch.setattr(proof, "run", slow_run)
    out = {}
    t = threading.Thread(target=lambda: out.update(agent_api.post("/api/agent/findings", json=_finding(
        scope, [v], p, path="/order/2")).json()))
    t.start()
    assert started.wait(10)
    before = _used(agent_api)
    busy = agent_api.post(f"/api/agent/findings/{done['id']}/verify").json()
    assert busy["status"] == "candidate" and busy["proof_result"]["reason"].startswith("verification busy, retry")
    assert _used(agent_api) == before                           # the refusal came before any charge
    gate.set()
    t.join(15)
    assert out["status"] == "proven"
    assert agent_api.post(f"/api/agent/findings/{done['id']}/verify").json()["status"] == "proven"


def test_engine_wide_verification_slots():
    from contextlib import ExitStack
    with ExitStack() as st:
        for i in range(proof.MAX_PARALLEL_ENGINE):
            st.enter_context(proof.slot(f"tok-{i}"))
        with pytest.raises(proof.Busy, match="engine"):
            with proof.slot("one-too-many"):
                pass
        with pytest.raises(proof.Busy, match="per token"):
            with proof.slot("tok-0"):
                pass
    with proof.slot("tok-0"):
        pass
