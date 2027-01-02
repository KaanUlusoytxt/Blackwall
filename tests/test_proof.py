"""Proven findings: the engine re-runs the proof an agent claims (blackwall/proof/, /api/agent/findings).

Two halves: a real bug of every kind still proves against a local target (IDOR with two identities, reflected XSS, a
time-based and a boolean parameter, OAST with a faked session), and every way of gaming a proof without a bug is
refused or fails (static marker, marker in a header, echo of the request, other pages as "differential", a slow
endpoint, a timeout, OAST by prefix, TE flows replayed unsafe, regex, ...)."""
from __future__ import annotations

import functools
import html
import json
import re
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest
from conftest import patch_agent_routes_proof
from fastapi.testclient import TestClient

from blackwall import agentpolicy, config, db, proof
from blackwall.web import agent_routes

pytestmark = pytest.mark.usefixtures("changes_allowed")


class _H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        status = int(q.get("status", 200))
        ctype = "text/html"
        if u.path == "/report":                       # slow whatever you send (not a time-based bug)
            time.sleep(1.2)
        elif u.path == "/nosleep":                    # a "sleep" parameter that does nothing
            pass
        else:
            time.sleep(float(q.get("sleep", 0)))      # a real time-based parameter
            m = re.search(r"SLEEP\((\d+)\)", q.get("q", ""))      # ... or a SQL-style one
            if m:
                time.sleep(float(m.group(1)))
        sid = (self.headers.get("Cookie") or "").replace("sid=", "")
        user = USERS.get(sid)
        if u.path == "/orders":                       # the caller's OWN orders, by session (the owner's own view)
            if user is None:
                status, body = 401, "login"
            else:
                body = {"alice": "orders of alice: order 1 a book", "bob": f"orders of bob: order 2 {SECRET}",
                        "carol": "orders of carol: none"}[user]
        elif u.path in ("/dashboard", "/account"):    # the caller's OWN session data (debug=session shows its hash)
            if user is None:
                status, body = 401, "login"
            elif u.path == "/account" or q.get("debug") == "session":
                body = f"session of {user}: password_hash={HASHES[user]}"
            else:
                body = f"welcome {user}"
        elif u.path == "/public/order/2":             # anonymous access: anyone reads bob's order without a session
            body = f"order 2 of bob: {SECRET}"
        elif u.path.startswith("/order/"):            # IDOR: needs a session, never checks WHOSE order it is
            n = u.path.rsplit("/", 1)[1]
            if sid not in ("alice", "bob", "carol"):
                status, body = 401, "login"
            elif sid == "carol":                       # carol owns nothing: an empty page, not an error
                body = "no orders for you"
            else:
                body = {"1": "order 1 of alice: a book", "2": "order 2 of bob: bobs-secret-7731"}.get(n, "no such order")
        elif u.path == "/bool":                        # boolean-based injection: a false AND condition empties the result
            conds = re.findall(r"AND (\d+)\s*(=|<|>)\s*(\d+)", q.get("q", ""))       # the target evaluates them
            body = "no results" if any(not {"=": a == b, "<": int(a) < int(b), ">": int(a) > int(b)}[op] for a, op, b in conds) else "results: " + "r" * 600
        elif u.path == "/json":                        # echoes as JSON (not HTML)
            ctype, body = "application/json", json.dumps({"q": q.get("q", "")})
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
        self.send_header("Content-Type", ctype)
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


OWNER = "agent-token|main:test-run"          # the agent_api fixture: shared token + run header test-run
ALICE, BOB, CAROL = ([["Cookie", f"sid={n}"]] for n in ("alice", "bob", "carol"))
ALICE2 = [["Cookie", "sid=alice2"]]          # alice logged in a second time: another session, the same user
SECRET = "bobs-secret-7731"
USERS = {"alice": "alice", "alice2": "alice", "bob": "bob", "carol": "carol"}
HASHES = {u: f"{n:x}" * 3 + "c0ffee" for n, u in ((0xa11ce5, "alice"), (0xb0b0b0, "bob"), (0xca201, "carol"))}


# -- replay_marker: real bugs still prove --------------------------------------------------
def _bob_view(c, scope):
    """Bob's own view of his data (his order list, by his session): the owner flow of an access proof."""
    return _flow(c, scope, "/orders", headers=BOB)


def _idor(c, scope):
    """Alice (the attacker) reads Bob's order; the control is the SAME request as Carol, who sees an empty page; the
    owner flow is Bob's own order list, which shows the secret to Bob and not to Alice."""
    v = _flow(c, scope, "/order/2", headers=ALICE)
    ctl = _flow(c, scope, "/order/2", headers=CAROL)
    return v, _rm(v, ctl, SECRET, owner_flow_id=_bob_view(c, scope))


def test_idor_with_two_identities_is_proven_and_replays_are_in_history(agent_api, scope):
    victim, p = _idor(agent_api, scope)
    r = _record(agent_api, scope, [victim], p, path="/order/2", vuln_class="idor")
    pr = r["proof_result"]
    assert r["status"] == "proven" and pr["passed"] and pr["mode"] == "access"
    assert "Cookie" in pr["diff"] and "human to judge" in pr["reason"] and pr["owner_flow_id"] == p["owner_flow_id"]
    ids = pr["replay_flow_ids"]
    # per round: exploit, control, owner, owner's view as alice; round 1 also the owner's view as the control and
    # without a session (the session witness: a visitor gets another answer)
    assert len(ids) == 10 and victim not in ids
    codes = []
    for i in ids:
        d = agent_api.human.get(f"/api/flows/{i}").json()
        assert d["source"] == "proof"
        codes.append(d["status_code"])
    assert codes.count(200) == 9 and codes[5] != 200, codes
    got = agent_api.get("/api/agent/findings").json()["findings"]
    assert got[-1]["id"] == r["id"] and got[-1]["status"] == "proven" and got[-1]["token_id"] == "agent-token"


def test_idor_control_must_be_the_same_request_and_the_same_kind_of_answer(agent_api, scope):
    own = _flow(agent_api, scope, "/order/1", headers=ALICE)            # alice reads HER OWN order ...
    gone = _flow(agent_api, scope, "/order/9", headers=ALICE)           # ... "control": an id that does not exist
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [own], _rm(own, gone, "order 1 of alice"),
                                                             path="/order/1", vuln_class="idor"))
    assert r.status_code == 400 and "byte-identical" in r.json()["detail"]
    v = _flow(agent_api, scope, "/order/2", headers=ALICE)
    nobody = _flow(agent_api, scope, "/order/2", headers=[["Cookie", "sid=nobody"]])      # 401: a login page
    res = _record(agent_api, scope, [v], _rm(v, nobody, SECRET, owner_flow_id=_bob_view(agent_api, scope)),
                  path="/order/2", vuln_class="idor")
    assert res["status"] == "candidate" and "same kind of answer" in res["proof_result"]["reason"]
    same = _flow(agent_api, scope, "/order/2", headers=ALICE)                # the identical request is no control
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [v], _rm(v, same, SECRET), path="/order/2"))
    assert r.status_code == 400 and "another identity" in r.json()["detail"]
    other_header = _flow(agent_api, scope, "/order/2", headers=CAROL + [["X-Debug", "1"]])
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [v], _rm(v, other_header, SECRET), path="/order/2"))
    assert r.status_code == 400


def test_a_flow_outside_the_scope_is_reported_like_one_that_does_not_exist():
    """The agent may not read such a flow, so the refusal does not name its host either."""
    db.init_db()
    conn = db.connect()
    try:
        hidden, other = (db.insert_flow(conn, source="proxy", method="GET", scheme="https", host=h, port=443, path="/",
                                        url=f"https://{h}/", http_version="HTTP/1.1", req_headers=[], req_body=None,
                                        status_code=200, reason="OK", resp_headers=[], resp_body=b"x")
                         for h in ("private.example", "b.test"))
    finally:
        conn.close()

    def why(i):
        with pytest.raises(proof.ProofError) as e:
            proof.check_flows([i], "a.test", lambda h: h.endswith(".test"))
        return str(e.value)
    assert why(hidden) == f"flow {hidden} does not exist" and why(10 ** 9) == f"flow {10 ** 9} does not exist"
    assert why(other) == f"flow {other} is on host b.test, the finding is on a.test"


def test_reflected_xss_is_proven_in_reflection_mode_only_for_xss_html(agent_api, scope):
    payload = "<script>zq17()</script>"
    xss = _flow(agent_api, scope, "/m?q=" + payload)
    benign = _flow(agent_api, scope, "/m?q=benign")
    # without reflection an echo of your own request proves nothing
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [xss], _rm(xss, benign, payload)))
    assert r.status_code == 400 and "appears in the request of flow" in r.json()["detail"]
    ok = _record(agent_api, scope, [xss], _rm(xss, benign, payload, reflection=True))
    assert ok["status"] == "proven" and ok["proof_result"]["mode"] == "reflection"
    assert "q" in ok["proof_result"]["diff"] and "benign" in ok["proof_result"]["diff"]
    # another vuln class cannot use the reflection mode (an echo with a quote is not an injection)
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [xss], _rm(xss, benign, payload, reflection=True),
                                                             vuln_class="sqli"))
    assert r.status_code == 400 and "only for XSS" in r.json()["detail"]
    # a page that HTML-encodes the echo is not XSS; a JSON / plain-text echo is not XSS either
    enc = _flow(agent_api, scope, "/enc?q=" + payload)
    enc_ctl = _flow(agent_api, scope, "/enc?q=benign")
    bad = _record(agent_api, scope, [enc], _rm(enc, enc_ctl, payload, reflection=True), path="/enc")
    assert bad["status"] == "candidate" and "marker not found in the response body" in bad["proof_result"]["reason"]
    js = _flow(agent_api, scope, "/json?q=" + payload)
    js_ctl = _flow(agent_api, scope, "/json?q=benign")
    bad = _record(agent_api, scope, [js], _rm(js, js_ctl, payload, reflection=True), path="/json")
    assert bad["status"] == "candidate" and "not text/html" in bad["proof_result"]["reason"]
    # markup characters are required for a reflection
    plain = _flow(agent_api, scope, "/m?q=ZQ7x1ab")
    p_ctl = _flow(agent_api, scope, "/m?q=other")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [plain], _rm(plain, p_ctl, "ZQ7x1ab", reflection=True)))
    assert r.status_code == 400 and "markup" in r.json()["detail"]


def test_reflection_mode_needs_the_marker_in_the_request_and_a_one_parameter_control(agent_api, scope):
    quote = _flow(agent_api, scope, "/m?q=%27x")                    # body: hello 'x end
    ctl = _flow(agent_api, scope, "/m?q=y")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [quote], _rm(quote, ctl, "hello 'x end", reflection=True)))
    assert r.status_code == 400 and "payload that is in the request" in r.json()["detail"]
    xss = _flow(agent_api, scope, "/m?q=<b onload='1'>")
    other_page = _flow(agent_api, scope, "/d?q=ok")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [xss], _rm(xss, other_page, "<b onload='1'>", reflection=True)))
    assert r.status_code == 400
    two = _flow(agent_api, scope, "/m?q=ok&extra=1")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [xss], _rm(xss, two, "<b onload='1'>", reflection=True)))
    assert r.status_code == 400


# -- replay_marker: gaming attempts are refused ----------------------------------------------
def test_static_marker_needs_a_control_and_fails_against_one(agent_api, scope):
    fid = _flow(agent_api, scope, "/m?q=a", headers=ALICE)
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid], {"kind": "replay_marker", "flow_id": fid,
                                                                             "marker": "hello a"}))
    assert r.status_code == 400 and "control_flow_id is required" in r.json()["detail"]
    ctl = _flow(agent_api, scope, "/m?q=a", headers=CAROL)             # the page holds the text whoever asks
    own = _flow(agent_api, scope, "/m?q=a&o=1", headers=BOB)
    res = _record(agent_api, scope, [fid], _rm(fid, ctl, "hello a", owner_flow_id=own))
    assert res["status"] == "candidate" and "control flow" in res["proof_result"]["reason"]


def test_marker_only_in_a_response_header_does_not_count(agent_api, scope):
    fid = _flow(agent_api, scope, "/m?q=a", headers=ALICE)
    ctl = _flow(agent_api, scope, "/m?q=a", headers=CAROL)
    own = _flow(agent_api, scope, "/m?q=b", headers=BOB)
    # refused at record time already: the owner's stored answer has the marker only in a header, not in its body
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid], _rm(fid, ctl, "pocmarker-hdr", owner_flow_id=own)))
    assert r.status_code == 400 and "does not contain the marker" in r.json()["detail"]
    # and the replay itself searches bodies only
    res = proof.run(proof.normalize(_rm(fid, ctl, "pocmarker-hdr", owner_flow_id=own)), proof.load_flows([fid, ctl, own]))
    assert not res["passed"] and "marker not found in the response body of replay 1" in res["reason"]


def test_marker_that_is_an_echo_of_the_request_is_refused_in_any_cheap_encoding(agent_api, scope):
    sqli = "You have an error in your SQL syntax"
    fid = _flow(agent_api, scope, "/m?q=" + sqli.replace(" ", "+"), headers=ALICE)
    other_page = _flow(agent_api, scope, "/d?q=ok")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid], _rm(fid, other_page, "error in your SQL syntax"),
                                                             vuln_class="sqli"))
    assert r.status_code == 400 and "appears in the request of flow" in r.json()["detail"]
    ctl = _flow(agent_api, scope, "/m?q=" + sqli.replace(" ", "+"), headers=CAROL)
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid], _rm(fid, ctl, "error in your SQL syntax")))
    assert r.status_code == 400 and "appears in the request of flow" in r.json()["detail"]
    import base64
    from urllib.parse import quote
    variants = {
        "double URL-encoded": "/m?q=" + quote(quote("secret value 42")),
        "base64": "/m?q=" + base64.b64encode(b"secret value 42").decode().rstrip("="),
        "JSON-escaped body": None,
    }
    for name, path in variants.items():
        if path:
            f = _flow(agent_api, scope, path, headers=ALICE)
            c = _flow(agent_api, scope, path, headers=CAROL)
        else:
            f = _flow(agent_api, scope, "/m", method="POST", headers=ALICE + [["Content-Type", "application/json"]],
                      body='{"q": "secret\\u0020value 42"}')
            c = _flow(agent_api, scope, "/m", method="POST", headers=CAROL + [["Content-Type", "application/json"]],
                      body='{"q": "secret\\u0020value 42"}')
        r = agent_api.post("/api/agent/findings", json=_finding(scope, [f], _rm(f, c, "secret value 42")))
        assert r.status_code == 400 and "appears in the request" in r.json()["detail"], name


def test_regex_is_gone_and_the_marker_is_plain_text_of_six_characters(agent_api, scope):
    fid = _flow(agent_api, scope, "/m?q=ZQ99xx", headers=ALICE)
    ctl = _flow(agent_api, scope, "/m?q=ZQ99xx", headers=CAROL)
    for p in (_rm(fid, ctl, r"ZQ\d+", regex=True), _rm(fid, ctl, "(a|aa)+$", regex=False),
              _rm(fid, ctl, "ZQ99x"), _rm(fid, ctl, "x" * 301), _rm(fid, ctl, "ZQ99xx", reflection="yes")):
        r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid], p))
        assert r.status_code == 400, p
    assert "regex" in agent_api.post("/api/agent/findings", json=_finding(
        scope, [fid], _rm(fid, ctl, "ZQ99xx", regex=True))).json()["detail"]
    assert not hasattr(proof, "_has")                       # no pattern matching of target text left at all


def test_marker_missing_names_the_replay(agent_api, scope):
    fid = _flow(agent_api, scope, "/m?q=abc", headers=ALICE)
    ctl = _flow(agent_api, scope, "/m?q=abc", headers=CAROL)
    own = _flow(agent_api, scope, "/orders", headers=BOB)
    r = _record(agent_api, scope, [fid], _rm(fid, ctl, "orders of bob", owner_flow_id=own))
    assert r["status"] == "candidate"
    assert r["proof_result"]["reason"] == f"marker not found in the response body of replay 1 of flow {fid}"
    assert len(r["proof_result"]["replay_flow_ids"]) == 1


# -- timing --------------------------------------------------------------------------------
def _timing(pay, dbl, base, d=1.0):
    return {"kind": "timing", "flow_id": pay, "double_flow_id": dbl, "baseline_flow_id": base, "min_delay_s": d}


def test_real_time_based_parameter_is_proven_with_sleep_d_and_sleep_2d(agent_api, scope):
    one = _flow(agent_api, scope, "/t?q=1%27+AND+SLEEP(1)--+")
    two = _flow(agent_api, scope, "/t?q=1%27+AND+SLEEP(2)--+")
    zero = _flow(agent_api, scope, "/t?q=1")
    r = _record(agent_api, scope, [one], _timing(one, two, zero), path="/t", vuln_class="sqli")
    assert r["status"] == "proven", r
    assert len(r["proof_result"]["replay_flow_ids"]) == 10             # nine and the engine's control, the bare number


def test_a_plain_delay_parameter_is_not_a_time_based_bug(agent_api, scope):
    s1 = _flow(agent_api, scope, "/t?x=a&sleep=1")
    s2 = _flow(agent_api, scope, "/t?x=a&sleep=2")
    s0 = _flow(agent_api, scope, "/t?x=a&sleep=0")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [s1], _timing(s1, s2, s0), path="/t", vuln_class="rce"))
    assert r.status_code == 400 and "control_flow_id" in r.json()["detail"], r.text
    control = _flow(agent_api, scope, "/t?x=b&sleep=2")
    r = _record(agent_api, scope, [s1], _timing(s1, s2, s0) | {"control_flow_id": control}, path="/t", vuln_class="rce")
    assert r["status"] == "candidate" and "waits for the number itself" in r["proof_result"]["reason"], r
    assert len(r["proof_result"]["replay_flow_ids"]) == 11


def test_timing_delay_must_be_the_one_that_was_asked_for(agent_api, scope):
    """Any parameter that merely scales with its value (count=1000 / 2000) is not a claimed delay of d."""
    a = _flow(agent_api, scope, "/t?sleep=1.3")
    b = _flow(agent_api, scope, "/t?sleep=2.5")
    z = _flow(agent_api, scope, "/t?sleep=0")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [a], _timing(a, b, z, 1.0), path="/t", vuln_class="sqli"))
    assert r.status_code == 400 and "must contain the delay 1" in r.json()["detail"]
    one = _flow(agent_api, scope, "/t?sleep=1")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [one], _timing(one, b, z, 1.0), path="/t"))
    assert r.status_code == 400 and "must contain the delay 2" in r.json()["detail"]
    two_params = _flow(agent_api, scope, "/t?sleep=2&x=1")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [one], _timing(one, two_params, z), path="/t"))
    assert r.status_code == 400
    other_page = _flow(agent_api, scope, "/nosleep?sleep=0")
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [one], _timing(one, b, other_page), path="/t"))
    assert r.status_code == 400 and "baseline flow" in r.json()["detail"]


def test_timing_failures_name_the_cause(agent_api, scope):
    a = _flow(agent_api, scope, "/nosleep?sleep=SLEEP(1)")              # the parameter does nothing
    b = _flow(agent_api, scope, "/nosleep?sleep=SLEEP(2)")
    z = _flow(agent_api, scope, "/nosleep?sleep=0")
    r = _record(agent_api, scope, [a], _timing(a, b, z), path="/nosleep")
    assert r["status"] == "candidate" and "payload not slow enough" in r["proof_result"]["reason"]
    slow = _flow(agent_api, scope, "/t?sleep=1.5&q=1")
    pay = _flow(agent_api, scope, "/t?sleep=1.5&q=SLEEP(1)")
    dbl = _flow(agent_api, scope, "/t?sleep=1.5&q=SLEEP(2)")
    sw = _record(agent_api, scope, [pay], _timing(pay, dbl, slow), path="/t")
    assert "baseline too slow" in sw["proof_result"]["reason"]
    for bad in (_timing(a, a, z), _timing(a, b, z, d=0.5), _timing(a, b, z, d=9), {**_timing(a, b, z), "double_flow_id": None}):
        assert agent_api.post("/api/agent/findings", json=_finding(scope, [a], bad, path="/nosleep")).status_code == 400


# -- background timing verification (slow proofs outlast the MCP client's HTTP timeout) --------------------
def test_a_timing_verification_that_outlasts_the_request_returns_quickly_then_shows_proven(agent_api, scope, monkeypatch):
    monkeypatch.setattr(agent_routes, "VERIFY_WAIT_S", 0.1)
    one = _flow(agent_api, scope, "/t?q=1%27+AND+SLEEP(1)--+")
    two = _flow(agent_api, scope, "/t?q=1%27+AND+SLEEP(2)--+")
    zero = _flow(agent_api, scope, "/t?q=1")
    t0 = time.monotonic()
    r = _record(agent_api, scope, [one], _timing(one, two, zero), path="/t", vuln_class="sqli")
    elapsed = time.monotonic() - t0
    assert elapsed < 2.0, f"record_finding blocked for {elapsed}s instead of returning at once"
    assert r["status"] == "verifying" and r["proof_result"]["state"] == "verifying"
    assert "list_findings" in r["proof_result"]["reason"] and "verify_finding" in r["proof_result"]["reason"]
    deadline = time.monotonic() + 15
    status = "candidate"
    while time.monotonic() < deadline:
        found = agent_api.get("/api/agent/findings").json()["findings"]
        f = next(x for x in found if x["id"] == r["id"])
        status = f["status"]
        if status != "candidate" or f["proof_result"].get("state") != "verifying":
            break
        time.sleep(0.2)
    assert status == "proven", f"finding never settled past 'verifying': {status}"


def test_a_second_verify_while_a_timing_verification_runs_is_informatively_busy(agent_api, scope, monkeypatch):
    monkeypatch.setattr(agent_routes, "VERIFY_WAIT_S", 0.1)
    one = _flow(agent_api, scope, "/t?q=1%27+AND+SLEEP(1)--+")
    two = _flow(agent_api, scope, "/t?q=1%27+AND+SLEEP(2)--+")
    zero = _flow(agent_api, scope, "/t?q=1")
    r = _record(agent_api, scope, [one], _timing(one, two, zero), path="/t", vuln_class="sqli")
    assert r["proof_result"]["state"] == "verifying"
    busy = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    reason = busy["proof_result"]["reason"]
    assert busy["status"] == "candidate"
    assert reason.startswith("verification busy") and "list_findings" in reason and "keep testing" in reason.lower()
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        f = next(x for x in agent_api.get("/api/agent/findings").json()["findings"] if x["id"] == r["id"])
        if f["status"] != "candidate" or f["proof_result"].get("state") != "verifying":
            break
        time.sleep(0.2)
    assert f["status"] == "proven"


def _timing_flows(agent_api, scope):
    one = _flow(agent_api, scope, "/t?q=1%27+AND+SLEEP(1)--+")
    two = _flow(agent_api, scope, "/t?q=1%27+AND+SLEEP(2)--+")
    zero = _flow(agent_api, scope, "/t?q=1")
    return one, _timing(one, two, zero)


def _wait_slot_free(timeout=20):
    end = time.monotonic() + timeout
    while proof._busy_tokens and time.monotonic() < end:
        time.sleep(0.1)
    assert not proof._busy_tokens, "the verification slot was never released"


def _stored(fid):
    f = proof.get(fid)
    return f["status"], f["proof_result"]


def test_a_background_result_never_overwrites_a_false_positive(agent_api, scope, monkeypatch):
    monkeypatch.setattr(agent_routes, "VERIFY_WAIT_S", 0.1)
    one, p = _timing_flows(agent_api, scope)
    r = _record(agent_api, scope, [one], p, path="/t", vuln_class="sqli")
    assert r["status"] == "verifying"
    assert agent_api.human.post(f"/api/agent/findings/{r['id']}/status", json={"status": "false_positive"}).status_code == 200
    _wait_slot_free()
    assert _stored(r["id"])[0] == "false_positive"


def test_a_failing_final_write_is_retried_then_falls_back_to_an_interrupted_candidate(agent_api, scope, monkeypatch):
    monkeypatch.setattr(agent_routes, "VERIFY_WAIT_S", 0.1)
    real = proof.update_result
    calls = {"final": 0}

    def flaky(fid, status, res):
        if res.get("state") != "verifying" and "interrupted" not in str(res.get("reason")):
            calls["final"] += 1
            if calls["final"] <= 3:
                raise sqlite3.OperationalError("database is locked")
        return real(fid, status, res)
    patch_agent_routes_proof(monkeypatch, update_result=flaky)
    one, p = _timing_flows(agent_api, scope)
    r = _record(agent_api, scope, [one], p, path="/t", vuln_class="sqli")
    assert r["status"] == "verifying"
    _wait_slot_free()
    status, pr = _stored(r["id"])
    assert status == "candidate" and "verification interrupted" in pr["reason"] and pr["attempts"] == 1
    assert calls["final"] == 3


def test_a_final_write_that_works_on_the_second_try_is_kept(agent_api, scope, monkeypatch):
    monkeypatch.setattr(agent_routes, "VERIFY_WAIT_S", 0.1)
    real = proof.update_result
    calls = {"final": 0}

    def flaky(fid, status, res):
        if res.get("state") != "verifying":
            calls["final"] += 1
            if calls["final"] == 1:
                raise sqlite3.OperationalError("database is locked")
        return real(fid, status, res)
    patch_agent_routes_proof(monkeypatch, update_result=flaky)
    one, p = _timing_flows(agent_api, scope)
    r = _record(agent_api, scope, [one], p, path="/t", vuln_class="sqli")
    _wait_slot_free()
    assert _stored(r["id"])[0] == "proven"


def test_stale_verifying_rows_become_interrupted_candidates_at_startup(agent_api, scope):
    f = _finding(scope, [], None, path="/t")
    fid = proof.insert("tok", "run", {**f, "host": "127.0.0.1", "proof": None}, "candidate",
                       {"passed": False, "state": "verifying", "reason": "verifying: ...", "attempts": 2})
    other = proof.insert("tok", "run", {**f, "host": "127.0.0.1", "proof": None}, "candidate",
                         {"passed": False, "reason": "no proof given"})
    assert proof.fail_stale_verifying() == 1
    status, pr = _stored(fid)
    assert status == "candidate" and "interrupted" in pr["reason"] and pr["attempts"] == 2 and "state" not in pr
    assert _stored(other)[1]["reason"] == "no proof given"


def test_a_background_verification_is_audited_when_it_ends(agent_api, scope, monkeypatch):
    monkeypatch.setattr(agent_routes, "VERIFY_WAIT_S", 0.1)
    one, p = _timing_flows(agent_api, scope)
    r = _record(agent_api, scope, [one], p, path="/t", vuln_class="sqli")
    _wait_slot_free()
    rows = agent_api.human.get("/api/agent/audit", params={"limit": 50}).json()["audit"]
    replay = [x for x in rows if x["tool"] == "proof_replay"]
    assert len(replay) == 1 and replay[0]["requests"] == 10 and r["id"]


def test_a_thread_that_cannot_start_frees_the_slot(agent_api, scope, monkeypatch):
    class Boom:
        def __init__(self, *a, **kw):
            pass

        def start(self):
            raise RuntimeError("can't start new thread")
    one, p = _timing_flows(agent_api, scope)
    from types import SimpleNamespace
    monkeypatch.setattr(agent_routes, "threading", SimpleNamespace(Thread=Boom, Lock=threading.Lock, Event=threading.Event))
    with pytest.raises(RuntimeError):
        _record(agent_api, scope, [one], p, path="/t", vuln_class="sqli")
    assert not proof._busy_tokens and proof.slots._engine_slots == 0


def test_a_slow_endpoint_is_not_a_time_based_bug(agent_api, scope):
    """/report is slow whatever the parameter says."""
    slow1 = _flow(agent_api, scope, "/report?sleep=SLEEP(1)")
    slow2 = _flow(agent_api, scope, "/report?sleep=SLEEP(2)")
    fast = _flow(agent_api, scope, "/report?sleep=0")
    r = _record(agent_api, scope, [slow1], _timing(slow1, slow2, fast), path="/report", vuln_class="sqli")
    assert r["status"] == "candidate" and "baseline too slow" in r["proof_result"]["reason"]
    rows = proof.load_flows([slow1, slow2, fast])

    def send(row, timeout):                     # a baseline that is fast but a payload that never scales
        t = 0.01 if row["id"] == fast else 1.2
        return {"id": None, "status_code": 200, "duration_ms": t * 1000}
    res = proof.run(_timing(slow1, slow2, fast), rows, send)
    assert not res["passed"] and "double-delay payload not slow enough" in res["reason"]


def test_a_timeout_or_an_error_is_never_a_delay(agent_api, scope):
    pay = _flow(agent_api, scope, "/nosleep?sleep=1")
    dbl = _flow(agent_api, scope, "/nosleep?sleep=2")
    base = _flow(agent_api, scope, "/nosleep?sleep=0")
    rows = proof.load_flows([pay, dbl, base])

    def send(row, timeout):                     # the payload flow "times out" after the whole per-request timeout
        if row["id"] in (pay, dbl):
            return {"id": None, "status_code": None, "error": "ReadTimeout", "duration_ms": timeout * 1000.0}
        return {"id": None, "status_code": 200, "duration_ms": 10.0}
    res = proof.run(_timing(pay, dbl, base), rows, send)
    assert not res["passed"] and "never counted as a delay" in res["reason"]
    # the total cap fits a legitimate d = 8 run (3 x (baseline < 8 + payload + double ~ 16 + slack)) and each request
    # timeout (2 d + 5); the MCP client waits longer than the cap
    from blackwall import mcp_server
    cap = proof.cap_for(_timing(pay, dbl, base, 8.0))
    assert cap >= 3 * (7.9 + 8.5 + 16.5) and 2 * 8 + 5 <= cap < mcp_server.HTTP_TIMEOUT
    assert proof.cap_for(_timing(pay, dbl, base, 1.0)) >= 3 * (1 + 2) + 5


# -- differential --------------------------------------------------------------------------
def _diff(o, ts, fs):
    return {"kind": "differential", "original_flow_id": o, "true_flow_ids": list(ts), "false_flow_ids": list(fs)}


def _bool_flows(c, scope, path="/bool", name="q", orig="a", t=("1=1", "2=2"), f=("1=2", "2=3")):
    mk = lambda v: _flow(c, scope, f"{path}?{name}=" + v.replace(" ", "+").replace("'", "%27").replace("=", "%3D"))  # noqa: E731
    return mk(orig), [mk(f"{orig}' AND {x}") for x in t], [mk(f"{orig}' AND {x}") for x in f]


def test_real_boolean_parameter_is_proven_with_two_trues_and_two_falses(agent_api, scope):
    o, ts, fs = _bool_flows(agent_api, scope)
    r = _record(agent_api, scope, [o, *ts, *fs], _diff(o, ts, fs), path="/bool", vuln_class="sqli")
    # 5 flows twice, then the engine's own probe, 3 rounds (the true payload with fresh literals: N=N, N=M, N<M, M<N)
    assert r["status"] == "proven" and len(r["proof_result"]["replay_flow_ids"]) == 22
    # swapped labels: the engine evaluates the literals itself, so "trues" that are evidently false are refused ...
    r2 = agent_api.post("/api/agent/findings", json=_finding(scope, [o], _diff(o, fs, ts), path="/bool", vuln_class="sqli"))
    assert r2.status_code == 400 and "evidently true in both trues" in r2.json()["detail"]
    # ... and a "true" pair that does not behave like the original is not a boolean test when replayed either
    r2 = proof.run(_diff(o, fs, ts), proof.load_flows([o, *ts, *fs]))
    assert not r2["passed"] and "original ~ true" in r2["reason"]


def test_differential_refuses_the_cheap_fakes(agent_api, scope):
    def post(proof_, path="/d"):
        return agent_api.post("/api/agent/findings", json=_finding(scope, [], proof_, path=path, vuln_class="sqli"))
    o = _flow(agent_api, scope, "/d?len=600&status=200")
    same = _flow(agent_api, scope, "/d?len=600&status=200")             # the SAME request again
    t2 = _flow(agent_api, scope, "/d?len=600&status=203")
    f1 = _flow(agent_api, scope, "/d?len=600&status=400")
    f2 = _flow(agent_api, scope, "/d?len=600&status=401")
    r = post(_diff(o, [same, t2], [f1, f2]))
    assert r.status_code == 400 and "ONE parameter value" in r.json()["detail"]
    # other pages (single-segment paths differ) are not variants of the original
    a = _flow(agent_api, scope, "/m?q=a")
    b = _flow(agent_api, scope, "/m?q=b")
    c = _flow(agent_api, scope, "/m?q=c")
    dyn = _flow(agent_api, scope, "/dyn?q=a")
    dyn2 = _flow(agent_api, scope, "/dyn?q=b")
    r = post(_diff(a, [b, c], [dyn, dyn2]), "/m")
    assert r.status_code == 400 and "SAME path" in r.json()["detail"]
    # two variants that repeat a value / change another parameter
    e = _flow(agent_api, scope, "/d?len=600&status=201")
    r = post(_diff(o, [e, e], [f1, f2]))
    assert r.status_code == 400
    g = _flow(agent_api, scope, "/d?len=601&status=200")
    r = post(_diff(o, [e, g], [f1, f2]))
    assert r.status_code == 400 and "same single parameter" in r.json()["detail"]
    # a different status is never a difference: 400/401 answers against 200s fail even with proper variants
    # (four plain numbers hold no condition: refused at record time now; the replay judges the status all the same)
    t1 = _flow(agent_api, scope, "/d?len=600&status=201")
    t2 = _flow(agent_api, scope, "/d?len=600&status=202")
    r = post(_diff(o, [t1, t2], [f1, f2]))
    assert r.status_code == 400 and "BOOLEAN injection" in r.json()["detail"]
    res = proof.run(_diff(o, [t1, t2], [f1, f2]), proof.load_flows([o, t1, t2, f1, f2]))
    assert not res["passed"] and "status difference alone is never proof" in res["reason"]
    # search / pagination: a value that just changes the amount of data is not true/false (the "trues" differ already)
    p10 = _flow(agent_api, scope, "/d?len=100")
    p10b = _flow(agent_api, scope, "/d?len=101")
    p102 = _flow(agent_api, scope, "/d?len=102")
    p1 = _flow(agent_api, scope, "/d?len=1000")
    p2 = _flow(agent_api, scope, "/d?len=2000")
    r = post(_diff(p10, [p10b, p102], [p1, p2]))
    assert r.status_code == 400 and "BOOLEAN injection" in r.json()["detail"]
    pg = proof.run(_diff(p10, [p10b, p102], [p1, p2]), proof.load_flows([p10, p10b, p102, p1, p2]))
    assert not pg["passed"] and "do not answer alike" in pg["reason"]


def test_an_echo_page_is_not_a_boolean_test(agent_api, scope):
    """A page that prints the value back differs for ANY value: equal lengths, different bodies prove nothing."""
    o = _flow(agent_api, scope, "/m?q=aaaa")
    ts = [_flow(agent_api, scope, f"/m?q={v}") for v in ("bbbb", "cccc")]
    fs = [_flow(agent_api, scope, f"/m?q={v}") for v in ("dddd", "eeee")]
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [o], _diff(o, ts, fs), path="/m", vuln_class="sqli"))
    assert r.status_code == 400 and "BOOLEAN injection" in r.json()["detail"]      # no condition at all
    res = proof.run(_diff(o, ts, fs), proof.load_flows([o, *ts, *fs]))          # and the replay sees only an echo
    assert not res["passed"] and "no difference" in res["reason"]
    # the same with boolean-looking values: the echo of the value is undone, nothing is left
    o = _flow(agent_api, scope, "/m?q=a")
    ts = [_flow(agent_api, scope, "/m?q=" + v) for v in ("a%27+AND+1%3D1", "a%27+AND+2%3D2")]
    fs = [_flow(agent_api, scope, "/m?q=" + v) for v in ("a%27+AND+1%3D2", "a%27+AND+2%3D3")]
    r = _record(agent_api, scope, [o], _diff(o, ts, fs), path="/m", vuln_class="sqli")
    assert r["status"] == "candidate" and "no difference" in r["proof_result"]["reason"]


def test_differential_no_difference_and_unstable_side(agent_api, scope):
    o = _flow(agent_api, scope, "/d?len=1000&z=0")
    ts = [_flow(agent_api, scope, f"/d?len=1000&z={n}") for n in (1, 2)]
    fs = [_flow(agent_api, scope, f"/d?len=1000&z={n}") for n in (3, 4)]
    rows = proof.load_flows([o, *ts, *fs])
    same = proof.run(_diff(o, ts, fs), rows)
    assert not same["passed"] and "no difference" in same["reason"]
    o2 = _flow(agent_api, scope, "/d?len=1000&z=0&w=1")
    ts2 = [_flow(agent_api, scope, f"/d?len=1000&z=0&w={n}") for n in (2, 3)]
    fs2 = [_flow(agent_api, scope, f"/d?len=1000&z=0&w={n}") for n in (4, 5)]
    rows = proof.load_flows([o2, *ts2, *fs2])
    assert not proof.run(_diff(o2, ts2, fs2), rows)["passed"]
    # a page whose length really changes for the false values passes the replay of the five flows, but values
    # without a comparison leave the engine nothing to build its own probe from: not proven
    o = _flow(agent_api, scope, "/d?len=1000")
    ts = [_flow(agent_api, scope, f"/d?len={n}") for n in (1001, 1002)]
    fs2 = [_flow(agent_api, scope, f"/d?len={n}") for n in (100, 101)]
    rows = proof.load_flows([o, *ts, *fs2])
    res = proof.run(_diff(o, ts, fs2), rows)
    assert not res["passed"] and "BOOLEAN injection" in res["reason"], res
    # a side whose length differs between its own replays is not a proof
    seen = {}

    def send(row, timeout):
        seen[row["id"]] = seen.get(row["id"], 0) + 1
        d = proof.replay._engine_send(row, timeout)
        if row["id"] == fs2[0] and seen[row["id"]] == 2:
            d["resp_body"] = {"text": "y" * 500, "base64": None, "size": 500}
        return d
    res = proof.run(_diff(o, ts, fs2), rows, send)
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
    st.update(error=None, last_ok=time.time() + 3600)         # its polls succeed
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
        seen["status"] = any(fresh in u for u in urls)
        hist = agent_api.get("/api/flows", params={"limit": 10}).json()["flows"]          # ... and in History
        seen["history"] = any(fresh in json.dumps(f) for f in hist)
        conn = db.connect()
        row = conn.execute("SELECT id FROM flows WHERE url LIKE ?", (f"%{fresh}%",)).fetchone()
        conn.close()
        seen["row"] = row["id"] if row else None
        seen["get"] = agent_api.get(f"/api/flows/{row['id']}").status_code if row else None
        seen["human_get"] = agent_api.human.get(f"/api/flows/{row['id']}").status_code if row else None
        _fire(fake_oast)()
    threading.Timer(0.6, callback).start()
    r = _record(agent_api, scope, [fid], {"kind": "oast", "flow_id": fid, "oast_id": mine}, path="/o")
    pr = r["proof_result"]
    assert r["status"] == "proven" and len(pr["replay_flow_ids"]) == 1 and pr["protocol"] == "dns" and "DNS only" in pr["reason"]
    assert seen["status"] is False and seen["history"] is False and seen["row"] and seen["get"] == 404
    assert seen["human_get"] == 200                                               # the human sees everything
    assert len(fake_oast["fake"].issued) == 2
    after = [u["url"] for u in agent_api.get("/api/oast/status").json()["urls"]]
    assert any(fake_oast["fake"].issued[-1] in u for u in after)               # revealed once it is over
    sent = agent_api.get(f"/api/flows/{pr['replay_flow_ids'][0]}")
    assert sent.status_code == 200
    assert fake_oast["fake"].issued[-1] in sent.json()["url"] and mine not in sent.json()["url"]    # the fresh label


def test_oast_url_list_is_capped_and_status_shows_a_bounded_tail(agent_api, fake_oast):
    from blackwall.web import app as eng
    for _ in range(eng.MAX_OAST_URLS + 50):
        eng._oast_add_url(eng._oast_url_record(fake_oast["fake"]))
    assert len(fake_oast["urls"]) == eng.MAX_OAST_URLS
    assert len(agent_api.get("/api/oast/status").json()["urls"]) == eng.MAX_OAST_URLS
    assert eng.MAX_OAST_STATUS_INTERACTIONS <= 500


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


# -- oast with the Burp Collaborator backend: the proof's fresh label is not predictable --------------------------
def _collab_decrypt(label: str) -> str:
    """The plaintext of a Collaborator interaction id (the salts are its first two characters)."""
    from blackwall import collaborator as co
    a = co.ALPHABET
    state, out = [label[0], label[1]], []
    for i, ch in enumerate(label[3:]):
        out.append(a[(a.index(ch) - a.index(state[i % 2])) % 36])
        state[i % 2] = ch
    return "".join(out)


def _collab_candidates(key_hash: str, counter: int) -> set[str]:
    """Every label a Collaborator client with ``key_hash`` can give its payload number ``counter`` (36 x 36 salts)."""
    from blackwall import collaborator as co
    out = set()
    for s1 in co.ALPHABET:
        for s2 in co.ALPHABET:
            state, enc = [s1, s2], []
            for i, ch in enumerate(f"{key_hash}1g{counter:x}yz"):
                c = co.ALPHABET[(co.ALPHABET.index(ch) + co.ALPHABET.index(state[i % 2])) % 36]
                enc.append(c)
                state[i % 2] = c
            out.add(s1 + s2 + co.ALPHABET[(ord(s1) + ord(s2)) % 36] + "".join(enc))
    return out


@pytest.fixture
def fake_collab(monkeypatch):
    from blackwall import collaborator as co
    from blackwall.web import app as eng
    polled: list[str] = []
    monkeypatch.setattr(co.CollaboratorClient, "_poll_raw", lambda self, timeout: polled.append(self.biid) or [])
    saved = dict(eng.OAST_STATE)
    client = co.CollaboratorClient()
    eng.OAST_STATE.update(client=client, polling=True, interactions=[], urls=[], backend="collaborator",
                          hidden=set(), next_index=0)
    eng.OAST_STATE["urls"].append(eng._oast_url_record(client))
    monkeypatch.setitem(proof._RUN, "oast", functools.partial(proof._oast, wait_s=2.0, poll_s=0.1))
    st = eng.OAST_STATE
    st.update(error=None, last_ok=time.time() + 3600)         # its polls succeed
    st["mine"] = st["urls"][0]["label"]
    st["polled"] = polled
    yield st
    eng.OAST_STATE.clear()
    eng.OAST_STATE.update(saved)


def test_collaborator_proof_label_cannot_be_derived_from_the_labels_an_agent_sees(agent_api, scope, fake_collab):
    """Any Collaborator label the agent got (check_oast) decrypts to the session's key hash and payload counter, so
    the next label of the session is one of 1296 (the salts): an agent with its own network could look them all up
    and prove an OAST finding with no callback from the target. The proof's fresh label now comes from a client of
    its own (a new random biid, never shown), polled with the session."""
    client = fake_collab["client"]
    mine = fake_collab["mine"]
    assert _collab_decrypt(mine).startswith(client.key_hash)          # what the agent can read off its own label
    guess = set().union(*(_collab_candidates(client.key_hash, n) for n in range(0, 8)))
    fid = _flow(agent_api, scope, f"/o?q={mine}.oastify.com")
    seen = {}

    def callback():
        fresh = next(iter(fake_collab["hidden"]))
        seen["fresh"] = fresh
        fake_collab["interactions"].append(_inter(fake_collab, fresh))
    threading.Timer(0.6, callback).start()
    r = _record(agent_api, scope, [fid], {"kind": "oast", "flow_id": fid, "oast_id": mine}, path="/o")
    assert r["status"] == "proven", r
    fresh = seen["fresh"]
    assert fresh not in guess
    assert not _collab_decrypt(fresh).startswith(client.key_hash)
    assert client.correlation_id not in fresh
    # the fresh label's own client is polled with the session (its interactions reach the OAST loop)
    client.poll()
    assert len(set(fake_collab["polled"])) == 2 and client.biid in fake_collab["polled"]


def test_collaborator_secret_clients_are_polled_without_losing_interactions(monkeypatch):
    from blackwall import collaborator as co
    c = co.CollaboratorClient()
    a, b = c.new_secret_url(), c.new_secret_url()
    assert a.split(".")[0][3:] != b.split(".")[0][3:]
    kids = {k.biid for _, k in c._children}
    assert len(kids) == 2 and c.biid not in kids
    fail = {"on": True}

    def raw(self, timeout):
        if self.biid in kids and fail["on"]:
            raise co.CollaboratorError("boom")
        return [{"interactionString": self.biid[:6]}]
    monkeypatch.setattr(co.CollaboratorClient, "_poll_raw", raw)
    with pytest.raises(co.CollaboratorError):
        c.poll()                                     # a failed child poll is an error (no silent "no interaction")
    fail["on"] = False
    got = [x["interactionString"] for x in c.poll()]
    assert got.count(c.biid[:6]) == 2 and len(got) == 4   # the main session's answer of the failed round is kept
    monkeypatch.setattr(co, "SECRET_TTL_S", 0.0)
    c.poll()
    assert c._children == []                         # old secret clients are no longer polled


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
                                req_headers=[], req_body=None, status_code=200, owner=OWNER)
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
    assert rows[mine]["owner"] == OWNER and rows[theirs]["owner"] is None
    assert "owner" not in agent_api.human.get(f"/api/flows/{mine}").json()


def test_an_agent_cannot_prove_with_a_human_proxy_flow_or_another_tokens_flow(agent_api, scope):
    port = int(scope.origin.rsplit(":", 1)[1])
    conn = db.connect()
    human_flow = db.insert_flow(conn, source="proxy", method="GET", scheme="http", host="127.0.0.1", port=port,
                                path="/order/2", url=scope.origin + "/order/2", http_version="HTTP/1.1",
                                req_headers=[("Host", f"127.0.0.1:{port}"), ("Cookie", "sid=alice")], req_body=None,
                                status_code=200)
    conn.close()
    ctl = _flow(agent_api, scope, "/order/2", headers=CAROL)
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [human_flow], _rm(human_flow, ctl, SECRET), path="/order/2"))
    assert r.status_code == 400 and "captured by the human proxy listener" in r.json()["detail"]
    human_repeater = _flow(agent_api.human, scope, "/order/2", headers=ALICE)
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [human_repeater], _rm(human_repeater, ctl, SECRET),
                                                             path="/order/2"))
    assert r.status_code == 400 and "not sent by this agent token" in r.json()["detail"]
    other = _minted_client(agent_api, "other")
    theirs = _flow(other, scope, "/order/2", headers=ALICE)
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [theirs], _rm(theirs, ctl, SECRET), path="/order/2"))
    assert r.status_code == 400 and "not sent by this agent token" in r.json()["detail"]
    # a human may use any flow
    ok = agent_api.human.post("/api/agent/findings", json=_finding(
        scope, [human_repeater], _rm(human_repeater, ctl, SECRET, owner_flow_id=_bob_view(agent_api.human, scope)),
        path="/order/2"))
    assert ok.status_code == 200 and ok.json()["status"] == "proven"


def test_flows_of_automated_tools_are_not_the_agents_own_even_when_owned(agent_api, scope):
    """run_authz / scanner / crawler flows carry the token but also the human's sessions: not usable as proof."""
    v = _flow(agent_api, scope, "/order/2", headers=ALICE)
    ctl = _flow(agent_api, scope, "/order/2", headers=CAROL)
    conn = db.connect()
    conn.execute("UPDATE flows SET source='authz' WHERE id=?", (v,))
    conn.close()
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [v], _rm(v, ctl, SECRET), path="/order/2"))
    assert r.status_code == 400 and "automated tool (source authz)" in r.json()["detail"]


def test_two_runs_of_the_shared_token_do_not_borrow_flows_share_the_cap_or_block_each_other(agent_api, scope, monkeypatch):
    v, p = _idor(agent_api, scope)                                           # run "test-run"
    agent_api.headers["X-Blackwall-Agent-Run"] = "run-b"
    try:
        r = agent_api.post("/api/agent/findings", json=_finding(scope, [v], p, path="/order/2"))
        assert r.status_code == 400 and "not sent by this agent token / run" in r.json()["detail"]
        # the cap counts per (token, run): run-b is not locked by run test-run's findings
        patch_agent_routes_proof(monkeypatch, MAX_FINDINGS_PER_TOKEN=2)
        agent_api.headers["X-Blackwall-Agent-Run"] = "test-run"
        fid = _flow(agent_api, scope, "/m")
        _record(agent_api, scope, [fid])
        _record(agent_api, scope, [fid])
        assert agent_api.post("/api/agent/findings", json=_finding(scope, [fid])).status_code == 429
        agent_api.headers["X-Blackwall-Agent-Run"] = "run-b"
        fid_b = _flow(agent_api, scope, "/m")
        assert _record(agent_api, scope, [fid_b])["status"] == "candidate"
    finally:
        agent_api.headers["X-Blackwall-Agent-Run"] = "test-run"
    # the verification slot is per (token, run) too
    ka = agentpolicy.owner_key("agent-token", "main:a")
    kb = agentpolicy.owner_key("agent-token", "main:b")
    assert ka != kb and agentpolicy.owner_key("minted-1", "x") == "minted-1"
    with proof.slot(ka), proof.slot(kb):
        with pytest.raises(proof.Busy):
            with proof.slot(ka):
                pass


def test_concurrent_humans_and_agents_never_swap_flow_ownership(agent_api, scope):
    errs = []

    def human():
        for _ in range(8):
            fid = _flow(agent_api.human, scope, "/m?q=h")
            o = proof.load_flows([fid])[fid]["owner"]
            if o is not None:
                errs.append(("human", fid, o))

    def agent():
        for _ in range(8):
            fid = _flow(agent_api, scope, "/m?q=a")
            o = proof.load_flows([fid])[fid]["owner"]
            if o != OWNER:
                errs.append(("agent", fid, o))
    ts = [threading.Thread(target=human), threading.Thread(target=agent), threading.Thread(target=human)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errs


def test_intruder_flows_belong_to_the_token_that_started_the_attack(agent_api, scope):
    port = int(scope.origin.rsplit(":", 1)[1])
    r = agent_api.post("/api/intruder/start", json={
        "scheme": "http", "host": "127.0.0.1", "port": port, "attack": "sniper",
        "request_text": "GET /m?q=§a§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "payload_sets": [["x1", "x2", "x3"]]})
    assert r.status_code == 200, r.text
    jid = r.json()["job_id"]
    for _ in range(100):
        s = agent_api.get(f"/api/intruder/status/{jid}").json()
        if s.get("status") in ("done", "finished", "complete", "stopped") or (s.get("total") and s.get("done") == s.get("total")):
            break
        time.sleep(0.1)
    time.sleep(0.5)
    conn = db.connect()
    rows = conn.execute("SELECT id, owner FROM flows WHERE source='intruder' ORDER BY id DESC LIMIT 3").fetchall()
    conn.close()
    assert len(rows) == 3 and all(x["owner"] == OWNER for x in rows)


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
        _finding(scope, [fid], _rm(fid, fid, "ZQ7x1ab")),
        _finding(scope, [fid], _timing(fid, fid, fid, 999)),
        _finding(scope, [fid], _diff(fid, [99999999, 1], [2, 3])),
        _finding(scope, [fid], {"kind": "differential", "original_flow_id": fid, "true_flow_id": 2, "false_flow_id": 3}),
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
    assert r.status_code == 400 and r.json()["detail"] == f"flow {other} does not exist"     # not the host's name
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [other], url="http://other.test/x"))
    assert r.status_code == 400 and "not in scope" in r.json()["detail"]


def test_no_proof_is_a_candidate(agent_api, scope):
    fid = _flow(agent_api, scope, "/m")
    r = _record(agent_api, scope, [fid])
    assert r["status"] == "candidate" and r["proof_result"] == {"passed": False, "reason": "no proof given", "replay_flow_ids": []}


def test_findings_per_token_are_limited(agent_api, scope, monkeypatch):
    patch_agent_routes_proof(monkeypatch, MAX_FINDINGS_PER_TOKEN=2)
    fid = _flow(agent_api, scope, "/m")
    _record(agent_api, scope, [fid])
    _record(agent_api, scope, [fid])
    r = agent_api.post("/api/agent/findings", json=_finding(scope, [fid]))
    assert r.status_code == 429 and "at most 2 findings" in r.json()["detail"]
    assert len(agent_api.get("/api/agent/findings").json()["findings"]) == 2
    assert agent_api.human.post("/api/agent/findings", json=_finding(scope, [fid])).status_code == 200


# -- ownership of findings / human-only ------------------------------------------------------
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
    assert _used(agent_api) == base + 10
    # "orders of bob" is in the owner's view only: the exploit misses it on replay 1
    bad = _record(agent_api, scope, [v], p | {"marker": "orders of bob"}, path="/order/2")
    assert bad["status"] == "candidate" and _used(agent_api) == base + 11     # failed on replay 1: 1 sent, 9 refunded
    rows = agent_api.human.get("/api/agent/audit", params={"limit": 50}).json()["audit"]
    tools = [r["tool"] for r in rows]
    assert "record_finding" in tools and tools.count("proof_replay") == 2
    assert sorted(r["requests"] for r in rows if r["tool"] == "proof_replay") == [1, 10]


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
    fid = _flow(agent_api, scope, "/order/2", method="DELETE", headers=ALICE)
    ctl = _flow(agent_api, scope, "/order/2", method="DELETE", headers=CAROL)
    p = _rm(fid, ctl, SECRET, owner_flow_id=_bob_view(agent_api, scope))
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
    assert ok["status"] == "proven" and len(ok["proof_result"]["replay_flow_ids"]) == 10 and _used(agent_api) == used + 10
    # deny
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "deny"}})
    d = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert d["status"] == "proven" and "Denied by agent policy" in d["proof_result"]["reason"]   # nothing ran: kept
    # allow
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "allow"}})
    assert agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()["status"] == "proven"


def test_te_flows_are_unsafe_and_cost_what_the_gate_says(agent_api, scope):
    """The review's smuggling PoC: POST + Transfer-Encoding, a hidden DELETE in the body."""
    te = [["Transfer-Encoding", "chunked"]]
    # the smuggled request names the in-scope host: a foreign one would need allow_foreign_host (hostguard judges
    # every Host line in the bytes, body included)
    smuggle = "0\r\n\r\nDELETE /admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    fid = _flow(agent_api, scope, "/order/2", method="POST", headers=te + ALICE, body=smuggle)
    ctl = _flow(agent_api, scope, "/order/2", method="POST", headers=te + CAROL, body=smuggle)
    own = _bob_view(agent_api, scope)
    rows = proof.load_flows([fid, ctl, own])
    p = _rm(fid, ctl, SECRET, owner_flow_id=own)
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
    te = [["Transfer-Encoding", "chunked"]]
    fid = _flow(agent_api, scope, "/order/2", method="POST", headers=te + ALICE, body="0\r\n\r\n")
    ctl = _flow(agent_api, scope, "/order/2", method="POST", headers=te + CAROL, body="0\r\n\r\n")
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "ask"}})
    _record(agent_api, scope, [fid], _rm(fid, ctl, SECRET, owner_flow_id=_bob_view(agent_api, scope)), path="/order/2")
    pend = agent_api.human.get("/api/agent/approvals", params={"status": "pending"}).json()["approvals"]
    text = pend[0]["what"]
    host = scope.origin.split("//", 1)[1]
    assert "POST /order/2" in text and f"http://{host}" in text
    assert "Transfer-Encoding" in text and "byte for byte" in text and "[4x]" in text and "Cookie" not in text.split("->")[0]
    assert "STATE-CHANGING OR NON-STANDARD REQUESTS (4)" in text


def test_human_verification_is_not_charged(agent_api, scope):
    v, p = _idor(agent_api.human, scope)
    r = _record(agent_api.human, scope, [v], p, path="/order/2")
    assert r["status"] == "proven" and agentpolicy.all_runs() == []
    assert proof.get(r["id"])["token_id"] == "human"


def test_time_cap_stops_the_proof(agent_api, scope):
    fid = _flow(agent_api, scope, "/m?q=ZQ7x1ab")
    ctl = _flow(agent_api, scope, "/m?q=plain00")
    own = _bob_view(agent_api, scope)
    rows = proof.load_flows([fid, ctl, own])
    res = proof.run(proof.normalize(_rm(fid, ctl, "ZQ7x1ab", reflection=False, owner_flow_id=own)), rows, total_cap=0.0)
    assert not res["passed"] and "time cap" in res["reason"]


def test_an_unexpected_error_is_refunded_and_audited(agent_api, scope, monkeypatch):
    v, p = _idor(agent_api, scope)
    base = _used(agent_api)
    real, calls = proof.replay._engine_send, {"n": 0}

    def flaky(row, timeout, swap=None):
        calls["n"] += 1
        if calls["n"] == 2:
            raise sqlite3.OperationalError("database is locked")       # e.g. the UPDATE flows SET source='proof'
        return real(row, timeout, swap)
    monkeypatch.setattr(proof.replay, "_engine_send", flaky)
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
    patch_agent_routes_proof(monkeypatch, run=slow_run)
    out = {}
    t = threading.Thread(target=lambda: out.update(agent_api.post("/api/agent/findings", json=_finding(
        scope, [v], p, path="/order/2")).json()))
    t.start()
    assert started.wait(10)
    before = _used(agent_api)
    busy = agent_api.post(f"/api/agent/findings/{done['id']}/verify").json()
    assert busy["status"] == "proven" and busy["proof_result"]["reason"].startswith("verification busy")
    assert "list_findings" in busy["proof_result"]["reason"] and "keep testing" in busy["proof_result"]["reason"].lower()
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


# -- state_change: a request changes state, a separate read shows the consequence -------------------------------
MARK = "ADMIN-PANEL-xyz"
FORM = [["Content-Type", "application/x-www-form-urlencoded"]]
JSONH = [["Content-Type", "application/json"]]
BOBS = "bobs-secret-7731"


def _fresh_state() -> dict:
    return {"users": {n: {"name": n, "admin": False, "flash": False, "archive": [], "reads": 0}
                      for n in ("alice", "bob")},
            "orders": {"1": "order 1 of alice: a book", "2": f"order 2 of bob: {BOBS}"}}


class _SH(BaseHTTPRequestHandler):
    """A target with real state: mass assignment on /profile, an archive that never checks whose order it archives."""
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        st = self.server.state
        u = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        params = {k: v[0] for k, v in parse_qs(u.query).items()}
        if "json" in (self.headers.get("Content-Type") or ""):
            params |= {k: str(v) for k, v in json.loads(raw or b"{}").items()}
        else:
            params |= {k: v[0] for k, v in parse_qs(raw.decode()).items()}
        user = st["users"].get((self.headers.get("Cookie") or "").replace("sid=", ""))
        post, path, status = self.command == "POST", u.path, 200
        truthy = params.get("is_admin") in ("1", "true", "True")
        if user is None:
            status, body = 401, "login"
        elif path in ("/profile", "/profile-echo", "/leaky", "/profile-flash", "/profile-sticky") and post:
            if path == "/profile-sticky" or truthy:                    # sticky: ANY post makes you admin
                user["admin" if path != "/profile-flash" else "flash"] = True
            if path != "/profile-sticky" and params.get("name"):
                user["name"] = params["name"]
            body = "saved"
            if path == "/profile-echo":
                body = f"Profile of {user['name']}" + (f" {MARK}" if user["admin"] else "")
            if path == "/leaky":
                body = MARK
        elif path == "/profile/reset":
            user.update(admin=False, flash=False, name="alice")
            body = "reset"
        elif path == "/profile":
            body = f"Profile of {user['name']}" + (f" {MARK}" if user["admin"] else "")
        elif path == "/flash":                                         # a one-shot flash message
            body = MARK if user["flash"] else "nothing"
            user["flash"] = False
        elif path == "/archive" and post:                              # IDOR: archives ANY order id
            user["archive"].append(st["orders"].get(params.get("id", ""), "no such order"))
            body = "archived"
        elif path == "/archive/add":                                   # the same, as a GET (state change by GET)
            user["archive"].append(st["orders"].get(params.get("id", ""), "no such order"))
            body = "archived"
        elif path == "/archive/clear" and post:
            user["archive"] = []
            body = "cleared"
        elif path == "/archive":
            body = "archive: " + " | ".join(user["archive"])
        else:
            status, body = 404, "not found"
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _go


@pytest.fixture
def sscope():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _SH)
    srv.state = _fresh_state()
    srv.reset = lambda: setattr(srv, "state", _fresh_state())
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.origin = f"http://127.0.0.1:{srv.server_address[1]}"
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1", "localhost"]))
    yield srv
    config.save(before)
    srv.shutdown()


def _srec(c, s, flows, p, path="/profile", **kw):
    return _record(c, s, flows, p, path=path, **kw)


def _sc(**kw):
    return {"kind": "state_change", "marker": MARK, **kw}


def _mass(c, s, path="/profile", check="/profile", reset=True, body_x="name=alice&is_admin=1", body_c="name=alice"):
    """Mass assignment: the exploit sends the extra parameter is_admin, the control does not. The flows were really
    sent, so the state is changed: ``reset`` gives the proof a reset flow."""
    x = _flow(c, s, path, "POST", ALICE + FORM, body_x)
    k = _flow(c, s, path, "POST", ALICE + FORM, body_c)
    chk = _flow(c, s, check, headers=ALICE)
    rs = _flow(c, s, "/profile/reset", "POST", ALICE) if reset else None
    p = _sc(action_flow_id=x, control_action_flow_id=k, check_flow_id=chk)
    if rs:
        p["reset_flow_id"] = rs
    return x, k, chk, rs, p


def _order(c, s, reset=True):
    """Object take-over: archive bob's order 2; the control archives the agent's own order 1."""
    x = _flow(c, s, "/archive?id=2", "POST", ALICE)
    k = _flow(c, s, "/archive?id=1", "POST", ALICE)
    chk = _flow(c, s, "/archive", headers=ALICE)
    rs = _flow(c, s, "/archive/clear", "POST", ALICE) if reset else None
    p = {"kind": "state_change", "marker": BOBS, "action_flow_id": x, "control_action_flow_id": k,
         "check_flow_id": chk}
    if rs:
        p["reset_flow_id"] = rs
    return x, k, chk, rs, p


def _refused(c, s, flows, p, text, path="/profile", **kw):
    r = c.post("/api/agent/findings", json=_finding(s, flows, p, path, **kw))
    assert r.status_code == 400 and text in r.json()["detail"], r.text


def _candidate_with(c, s, flows, p, text, path="/profile", **kw):
    r = _srec(c, s, flows, p, path=path, **kw)
    assert r["status"] == "candidate" and text in r["proof_result"]["reason"], r
    return r


def test_mass_assignment_is_proven_with_a_reset_and_shows_what_differs(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    base = _used(agent_api)
    r = _srec(agent_api, sscope, [x], p, path="/profile", vuln_class="mass-assignment")
    pr = r["proof_result"]
    assert r["status"] == "proven", pr
    assert pr["mode"] == "state_change" and pr["check_statuses"] == [200] * 6 and pr["order_checked"] is True
    assert "is_admin" in pr["diff"] and "absent in the control" in pr["diff"]
    assert pr["action_statuses"] == {"control": 200, "exploit": 200} and pr["marker_in_exploit_response"] is False
    assert len(pr["replay_flow_ids"]) == 11 and _used(agent_api) == base + 11   # 2 rounds: 2 resets + 6 reads + 3 actions
    for i in pr["replay_flow_ids"]:
        assert agent_api.human.get(f"/api/flows/{i}").json()["source"] == "proof"
    assert sscope.state["users"]["alice"]["admin"] is True                       # it really changed the target
    again = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()      # reset_flow: a 2nd run is fine
    assert again["status"] == "proven"


def test_mass_assignment_as_json_body_with_one_added_key(agent_api, sscope):
    x = _flow(agent_api, sscope, "/profile", "POST", ALICE + JSONH, '{"name": "alice", "is_admin": 1}')
    k = _flow(agent_api, sscope, "/profile", "POST", ALICE + JSONH, '{"name": "alice"}')
    chk = _flow(agent_api, sscope, "/profile", headers=ALICE)
    rs = _flow(agent_api, sscope, "/profile/reset", "POST", ALICE)
    p = _sc(action_flow_id=x, control_action_flow_id=k, check_flow_id=chk, reset_flow_id=rs)
    assert _srec(agent_api, sscope, [x], p)["status"] == "proven"


def test_object_takeover_is_proven_control_archives_the_agents_own_order(agent_api, sscope):
    x, k, chk, rs, p = _order(agent_api, sscope)
    r = _srec(agent_api, sscope, [x], p, path="/archive?id=2", vuln_class="idor")
    assert r["status"] == "proven", r["proof_result"]
    assert "query:id" in r["proof_result"]["diff"] and "'2'" in r["proof_result"]["diff"]


def test_without_a_reset_the_proof_needs_fresh_state_and_cannot_be_repeated(agent_api, sscope):
    x, k, chk, _rs, p = _order(agent_api, sscope, reset=False)
    _candidate_with(agent_api, sscope, [x], p, "state already changed; give a reset_flow_id or record fresh flows",
                    path="/archive?id=2")
    sscope.reset()                                                  # fresh flows / a fresh target
    r = _srec(agent_api, sscope, [x], p, path="/archive?id=2")
    assert r["status"] == "proven"
    again = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert again["status"] == "candidate" and again["proof_result"]["reason"].startswith("state already changed")
    # a reset flow makes it repeatable
    rs = _flow(agent_api, sscope, "/archive/clear", "POST", ALICE)
    assert _srec(agent_api, sscope, [x], p | {"reset_flow_id": rs}, path="/archive?id=2")["status"] == "proven"


def test_a_reset_that_does_not_restore_the_state_is_a_candidate(agent_api, sscope):
    x, k, chk, _rs, p = _order(agent_api, sscope, reset=False)
    noop = _flow(agent_api, sscope, "/archive?id=1", "GET", ALICE)       # harmless GET: restores nothing
    r = _candidate_with(agent_api, sscope, [x], p | {"reset_flow_id": noop}, "reset did not restore", path="/archive?id=2")
    assert r["proof_result"]["check_statuses"] == [200]


# -- refused: echoes, identities, bindings -----------------------------------------------------------------------
@pytest.mark.parametrize("enc", ["raw", "url", "double-url", "json-escape", "base64"])
def test_marker_in_an_action_request_is_refused_in_any_cheap_encoding(agent_api, sscope, enc):
    import base64
    from urllib.parse import quote
    val = {"raw": MARK, "url": quote(MARK, safe=""), "double-url": quote(quote(MARK, safe=""), safe=""),
           "json-escape": MARK.replace("-", "\\u002d"), "base64": base64.b64encode(MARK.encode()).decode()}[enc]
    if enc == "json-escape":
        hdr, bx, bc = JSONH, '{"name": "%s", "is_admin": 1}' % val, '{"name": "%s"}' % val
    else:
        hdr, bx, bc = FORM, f"name={val}&is_admin=1", f"name={val}"
    x = _flow(agent_api, sscope, "/profile", "POST", ALICE + hdr, bx)
    k = _flow(agent_api, sscope, "/profile", "POST", ALICE + hdr, bc)
    chk = _flow(agent_api, sscope, "/profile", headers=ALICE)
    _refused(agent_api, sscope, [x], _sc(action_flow_id=x, control_action_flow_id=k, check_flow_id=chk),
             "appears in the request of flow")


def test_set_my_name_to_the_marker_then_read_my_profile_is_refused(agent_api, sscope):
    x = _flow(agent_api, sscope, "/profile", "POST", ALICE + FORM, f"name={MARK}")
    k = _flow(agent_api, sscope, "/profile", "POST", ALICE + FORM, "name=alice")
    chk = _flow(agent_api, sscope, "/profile", headers=ALICE)
    _refused(agent_api, sscope, [x], _sc(action_flow_id=x, control_action_flow_id=k, check_flow_id=chk),
             f"request of flow {x}")


@pytest.mark.parametrize("path", ["/profile?q=ADMIN-PANEL-xyz", "/profile?q=ADMIN%252DPANEL%252Dxyz"])
def test_marker_in_the_check_request_is_refused(agent_api, sscope, path):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    bad = _flow(agent_api, sscope, path, headers=ALICE)
    _refused(agent_api, sscope, [x], p | {"check_flow_id": bad}, f"request of flow {bad}")


def test_marker_in_the_reset_request_is_refused(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    bad = _flow(agent_api, sscope, "/profile/reset?note=ADMIN-PANEL-xyz", "POST", ALICE)
    _refused(agent_api, sscope, [x], p | {"reset_flow_id": bad}, f"request of flow {bad}")


def test_a_check_with_another_identity_is_refused(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    bob = _flow(agent_api, sscope, "/profile", headers=BOB)
    anon = _flow(agent_api, sscope, "/profile")
    for other in (bob, anon):
        _refused(agent_api, sscope, [x], p | {"check_flow_id": other}, "another identity")


def test_a_control_action_with_another_identity_is_refused(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    kb = _flow(agent_api, sscope, "/profile", "POST", BOB + FORM, "name=alice")
    _refused(agent_api, sscope, [x], p | {"control_action_flow_id": kb}, "headers differ")


def test_control_must_differ_in_exactly_one_parameter(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    two = _flow(agent_api, sscope, "/profile", "POST", ALICE + FORM, "name=bob")        # name changed AND is_admin gone
    same = _flow(agent_api, sscope, "/profile", "POST", ALICE + FORM, "name=alice&is_admin=1")
    other_path = _flow(agent_api, sscope, "/profile-echo", "POST", ALICE + FORM, "name=alice")
    other_method = _flow(agent_api, sscope, "/profile", "GET", ALICE)
    for ctl, text in ((two, "2 parameters differ"), (same, "0 parameters differ"), (other_path, "paths differ"),
                      (other_method, "method")):
        _refused(agent_api, sscope, [x], p | {"control_action_flow_id": ctl}, text)


def test_a_control_that_moves_the_parameter_elsewhere_is_refused(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    q = _flow(agent_api, sscope, "/profile?is_admin=1", "POST", ALICE + FORM, "name=alice")
    _refused(agent_api, sscope, [x], p | {"control_action_flow_id": q}, "2 parameters differ")


def test_an_opaque_body_is_refused(agent_api, sscope):
    mp = [["Content-Type", "multipart/form-data; boundary=zz"]]
    b1 = '--zz\r\nContent-Disposition: form-data; name="name"\r\n\r\nalice\r\n--zz--\r\n'
    b2 = '--zz\r\nContent-Disposition: form-data; name="name"\r\n\r\nbob\r\n--zz--\r\n'
    x = _flow(agent_api, sscope, "/profile", "POST", ALICE + mp, b1)
    k = _flow(agent_api, sscope, "/profile", "POST", ALICE + mp, b2)
    chk = _flow(agent_api, sscope, "/profile", headers=ALICE)
    _refused(agent_api, sscope, [x], _sc(action_flow_id=x, control_action_flow_id=k, check_flow_id=chk), "opaque body")


def test_the_check_must_be_a_plain_read_on_the_findings_host(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    post = _flow(agent_api, sscope, "/profile", "POST", ALICE + FORM, "name=zed")
    with_body = _flow(agent_api, sscope, "/profile", "GET", ALICE + FORM, "a=b")
    for bad, text in ((post, "must be a GET"), (with_body, "request body"), (x, "different flows"),
                      (k, "different flows")):
        _refused(agent_api, sscope, [x], p | {"check_flow_id": bad}, text)
    same_url = _flow(agent_api, sscope, "/archive/add?id=1", "GET", ALICE)
    p2 = _sc(action_flow_id=same_url, control_action_flow_id=_flow(agent_api, sscope, "/archive/add?id=2", "GET", ALICE),
             check_flow_id=_flow(agent_api, sscope, "/archive/add?id=1", "GET", ALICE))
    _refused(agent_api, sscope, [same_url], p2, "same request as action flow", path="/archive/add?id=1")
    # another in-scope host: the whole proof lives on the finding's host
    r = agent_api.post("/api/repeater/send", json={"method": "GET", "headers": ALICE,
                                                    "url": sscope.origin.replace("127.0.0.1", "localhost") + "/profile"})
    assert r.status_code == 200
    _refused(agent_api, sscope, [x], p | {"check_flow_id": r.json()["id"]}, "localhost")


def test_a_check_that_is_unsafe_by_override_header_is_a_candidate(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    agent_api.human.post("/api/agent/policy", json={"approval": {"account_change": "allow"}})
    ov = _flow(agent_api, sscope, "/profile", "GET", ALICE + [["X-HTTP-Method-Override", "DELETE"]])
    r = _srec(agent_api, sscope, [x], p | {"check_flow_id": ov})
    assert r["status"] == "candidate" and "not a plain read" in r["proof_result"]["reason"]


def test_validation_of_the_parameters_is_400(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    for bad, text in ((p | {"marker": "short"}, "marker"), (p | {"check_flow_id": None}, "check_flow_id"),
                      (p | {"reset_flow_id": "x"}, "reset_flow_id"), (p | {"reset_flow_id": x}, "different flows"),
                      (p | {"control_action_flow_id": x}, "different flows")):
        _refused(agent_api, sscope, [x], bad, text)


# -- fails at verification ---------------------------------------------------------------------------------------
def test_a_control_that_also_produces_the_marker_does_not_prove(agent_api, sscope):
    """An ordinary profile edit where ANY post makes the profile show the marker: the control does it too."""
    x = _flow(agent_api, sscope, "/profile-sticky", "POST", ALICE + FORM, "name=alice&is_admin=1")
    k = _flow(agent_api, sscope, "/profile-sticky", "POST", ALICE + FORM, "name=alice")
    chk = _flow(agent_api, sscope, "/profile", headers=ALICE)
    rs = _flow(agent_api, sscope, "/profile/reset", "POST", ALICE)
    p = _sc(action_flow_id=x, control_action_flow_id=k, check_flow_id=chk, reset_flow_id=rs)
    r = _candidate_with(agent_api, sscope, [x], p, "also produces the marker", path="/profile-sticky")
    assert r["proof_result"]["check_statuses"] == [200, 200]


def test_a_marker_in_the_control_response_does_not_prove(agent_api, sscope):
    x = _flow(agent_api, sscope, "/leaky", "POST", ALICE + FORM, "name=alice&is_admin=1")
    k = _flow(agent_api, sscope, "/leaky", "POST", ALICE + FORM, "name=alice")
    chk = _flow(agent_api, sscope, "/profile", headers=ALICE)
    rs = _flow(agent_api, sscope, "/profile/reset", "POST", ALICE)
    p = _sc(action_flow_id=x, control_action_flow_id=k, check_flow_id=chk, reset_flow_id=rs)
    _candidate_with(agent_api, sscope, [x], p, "response of the control action", path="/leaky")


def test_an_exploit_response_that_holds_the_marker_is_allowed_but_recorded(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope, path="/profile-echo")
    r = _srec(agent_api, sscope, [x], p, path="/profile-echo")
    assert r["status"] == "proven" and r["proof_result"]["marker_in_exploit_response"] is True
    assert "also holds the marker" in r["proof_result"]["reason"]


def test_a_change_that_does_not_survive_a_second_read_does_not_prove(agent_api, sscope):
    """A one-shot flash message: shown by the first read after the exploit, gone at the second."""
    x = _flow(agent_api, sscope, "/profile-flash", "POST", ALICE + FORM, "name=alice&is_admin=1")
    k = _flow(agent_api, sscope, "/profile-flash", "POST", ALICE + FORM, "name=alice")
    chk = _flow(agent_api, sscope, "/flash", headers=ALICE)
    rs = _flow(agent_api, sscope, "/profile/reset", "POST", ALICE)
    p = _sc(action_flow_id=x, control_action_flow_id=k, check_flow_id=chk, reset_flow_id=rs)
    _candidate_with(agent_api, sscope, [x], p, "not stable", path="/profile-flash")


def test_exploit_that_changes_nothing_does_not_prove(agent_api, sscope):
    x = _flow(agent_api, sscope, "/profile", "POST", ALICE + FORM, "name=alice&is_admin=0")
    k = _flow(agent_api, sscope, "/profile", "POST", ALICE + FORM, "name=alice")
    chk = _flow(agent_api, sscope, "/profile", headers=ALICE)
    p = _sc(action_flow_id=x, control_action_flow_id=k, check_flow_id=chk)
    _candidate_with(agent_api, sscope, [x], p, "marker not found in check 7")


def test_a_check_that_is_not_a_success_does_not_prove(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    gone = _flow(agent_api, sscope, "/missing", headers=ALICE)
    _candidate_with(agent_api, sscope, [x], p | {"check_flow_id": gone}, "check 1 answered 404")


def test_a_check_that_always_shows_the_marker_is_no_proof(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    sscope.state["users"]["alice"]["admin"] = True
    always = _flow(agent_api, sscope, "/leaky?x=1", "POST", ALICE)       # a check must be a GET: refused
    _refused(agent_api, sscope, [x], p | {"check_flow_id": always}, "must be a GET")


# -- policy: state changes are unsafe whatever the method; cost; slot ---------------------------------------------
def test_all_actions_are_unsafe_even_a_get_and_cost_what_the_gate_says(agent_api, sscope):
    x = _flow(agent_api, sscope, "/archive/add?id=2", "GET", ALICE)
    k = _flow(agent_api, sscope, "/archive/add?id=1", "GET", ALICE)
    chk = _flow(agent_api, sscope, "/archive", headers=ALICE)
    rs = _flow(agent_api, sscope, "/archive/clear", "POST", ALICE)
    p = proof.normalize({"kind": "state_change", "marker": BOBS, "action_flow_id": x, "control_action_flow_id": k,
                         "check_flow_id": chk, "reset_flow_id": rs})
    rows = proof.load_flows(proof.proof_flow_ids(p))
    pl = proof.plan(p, rows)
    assert sorted(pl["unsafe_ids"]) == sorted([x, k, rs]) and chk not in pl["unsafe_ids"]
    assert pl["cost"] == 11 and proof.schedule(p) == [rs, chk, k, chk, x, chk, chk, rs, chk, x, chk]
    unsafe = [f for f in pl["facts"] if f["unsafe"]]
    assert len(unsafe) == 5 and all("changes state" in " ".join(f["why"]) for f in unsafe)
    assert _srec(agent_api, sscope, [x], p | {}, path="/archive/add?id=2")["status"] == "proven"


def test_state_change_follows_unsafe_methods_ask_then_approve_or_deny(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "ask"}})
    before = _used(agent_api)
    r = _srec(agent_api, sscope, [x], p)
    assert r["status"] == "candidate" and r["proof_result"]["reason"].startswith("verification needs approval ")
    assert _used(agent_api) == before and r["proof_result"]["replay_flow_ids"] == []
    pend = agent_api.human.get("/api/agent/approvals", params={"status": "pending"}).json()["approvals"]
    host = sscope.origin
    text = pend[0]["what"]
    assert "\nthis proof will change state on the target: " in text
    assert f"POST {host}/profile/reset ×1, POST {host}/profile ×1, POST {host}/profile ×1, POST {host}/profile/reset ×1, POST {host}/profile ×1" in text
    assert "STATE-CHANGING OR NON-STANDARD REQUESTS (5)" in text and "OTHER REQUESTS (6)" in text
    assert "state change under test: parameter body:is_admin: only in the exploit action ('1'), absent in the control" in text
    assert f"reset: POST {host}/profile/reset" in text
    aid = r["proof_result"]["reason"].rsplit(" ", 1)[1]
    agent_api.human.post(f"/api/agent/approvals/{aid}/approve")
    ok = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert ok["status"] == "proven" and _used(agent_api) == before + 11
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "deny"}})
    d = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert d["status"] == "proven" and "Denied by agent policy" in d["proof_result"]["reason"]   # nothing ran: kept
    assert _used(agent_api) == before + 11


def test_cost_is_charged_and_unsent_requests_are_refunded_on_an_exception(agent_api, sscope, monkeypatch):
    x, k, chk, rs, p = _mass(agent_api, sscope, reset=False)
    sscope.reset()
    base = _used(agent_api)
    assert _srec(agent_api, sscope, [x], p)["status"] == "proven" and _used(agent_api) == base + 12   # no reset: 10 reads, 2 actions
    sscope.reset()
    real, calls = proof.replay._engine_send, {"n": 0}

    def flaky(row, timeout, swap=None):
        calls["n"] += 1
        if calls["n"] == 4:
            raise sqlite3.OperationalError("database is locked")
        return real(row, timeout, swap)
    monkeypatch.setattr(proof.replay, "_engine_send", flaky)
    mid = _used(agent_api)
    r = _srec(agent_api, sscope, [x], p)
    assert r["status"] == "candidate" and "failed unexpectedly (OperationalError)" in r["proof_result"]["reason"]
    assert _used(agent_api) == mid + 4                         # 4 may have gone out, 8 are given back
    assert calls["n"] == 4                                     # and nothing was retried


def test_a_failed_action_is_not_retried(agent_api, sscope, monkeypatch):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    real, seen = proof.replay._engine_send, []

    def count(row, timeout, swap=None):
        seen.append(row["id"])
        d = real(row, timeout, swap)
        if row["id"] == x:
            d = dict(d, status_code=None, error="boom")
        return d
    monkeypatch.setattr(proof.replay, "_engine_send", count)
    r = _srec(agent_api, sscope, [x], p)
    assert r["status"] == "candidate" and "exploit action" in r["proof_result"]["reason"]
    assert seen.count(x) == 1


def test_a_busy_slot_is_a_candidate_and_charges_nothing(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    before = _used(agent_api)
    with proof.slot(OWNER):
        r = _srec(agent_api, sscope, [x], p)
    assert r["status"] == "candidate" and r["proof_result"]["reason"].startswith("verification busy")
    assert "list_findings" in r["proof_result"]["reason"] and "keep testing" in r["proof_result"]["reason"].lower()
    assert _used(agent_api) == before


def test_another_agents_flows_are_not_usable_for_a_state_change_proof(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    human_check = _flow(agent_api.human, sscope, "/profile", headers=ALICE)
    _refused(agent_api, sscope, [x], p | {"check_flow_id": human_check}, "a proof may only use flows you sent yourself")


def test_human_may_verify_a_state_change_without_a_charge(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api.human, sscope)
    r = _srec(agent_api.human, sscope, [x], p)
    assert r["status"] == "proven" and agentpolicy.all_runs() == []


# -- review of state_change (feat/proof-state, 6d41854): every PoC that produced a fake "proven" ------------------
class _TH(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        st = self.server.st
        st["hits"] += 1
        u = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        p = {k: v[0] for k, v in parse_qs(u.query).items()} | {k: v[0] for k, v in parse_qs(raw).items()}
        post, status, body = self.command == "POST", 200, "ok"
        if u.path == "/reset":
            st.update(addrs=[], email="a@x", items=["note"], hits=0)
        elif u.path == "/addr" and post:                  # add an address: any value
            st["addrs"].append(p.get("a", ""))
        elif u.path == "/addrs":
            body = f"You have {len(st['addrs'])} saved addresses"
        elif u.path == "/email" and post:                 # CSRF-protected email change
            if p.get("csrf") != "good":
                status, body = 403, "bad token"
            else:
                st["email"] = p.get("email", "")
                st["changed"] = True
        elif u.path == "/email2" and post:                # a PIN-protected change (a parameter that is no token)
            if p.get("pin") != "1234":
                status, body = 403, "bad pin"
            else:
                st["changed"] = True
        elif u.path == "/me":
            body = "Account page" + (" - your email address was changed" if st.get("changed") else "")
        elif u.path == "/item" and post:                  # action selector
            if p.get("action") == "delete":
                st["items"] = []
        elif u.path == "/items":
            body = "items: " + (", ".join(st["items"]) or "Nothing here yet")
        elif u.path == "/home":                           # a threshold: after 4 requests a captcha box shows
            body = "home" + (" Please solve the captcha" if st["hits"] > 4 else "")
        else:
            status, body = 404, "nf"
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _go


@pytest.fixture
def tgt():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _TH)
    srv.st = {"addrs": [], "email": "a@x", "items": ["note"], "hits": 0}
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.origin = f"http://127.0.0.1:{srv.server_address[1]}"
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield srv
    config.save(before)
    srv.shutdown()



def _sx(x, k, chk, marker, rs=None):
    p = {"kind": "state_change", "marker": marker, "action_flow_id": x, "control_action_flow_id": k,
         "check_flow_id": chk}
    if rs:
        p["reset_flow_id"] = rs
    return p


def test_h1_a_padded_echo_of_a_plain_form_edit_is_refused(agent_api, sscope):
    """name=zzqq77 vs name=alice, marker 'Profile of zzqq77': the page text around the value does not make it a
    consequence. Also in other cases and encodings of the value."""
    x = _flow(agent_api, sscope, "/profile", "POST", ALICE + FORM, "name=zzqq77")
    k = _flow(agent_api, sscope, "/profile", "POST", ALICE + FORM, "name=alice")
    chk = _flow(agent_api, sscope, "/profile", headers=ALICE)
    rs = _flow(agent_api, sscope, "/profile/reset", "POST", ALICE)
    for marker in ("Profile of zzqq77", "PROFILE OF ZZQQ77", "Profile of zzqq77".replace("zzqq77", "zzqq%3777"),
                   "Profile of zzqq77!"):
        _refused(agent_api, sscope, [x], _sx(x, k, chk, marker, rs), "contains the value of the differing parameter")
    import base64
    b64 = base64.b64encode(b"zzqq77").decode()
    _refused(agent_api, sscope, [x], _sx(x, k, chk, f"Profile of {b64}", rs), "contains the value of the differing")
    # the control's value counts too, and a JSON value too
    jx = _flow(agent_api, sscope, "/profile", "POST", ALICE + JSONH, '{"name": "zzqq77"}')
    jk = _flow(agent_api, sscope, "/profile", "POST", ALICE + JSONH, '{"name": "alice"}')
    _refused(agent_api, sscope, [jx], _sx(jx, jk, chk, "Profile of alice", rs), "contains the value of the differing")
    _refused(agent_api, sscope, [jx], _sx(jx, jk, chk, "Profile of zzqq77", rs), "contains the value of the differing")


def test_h1_a_padded_echo_of_a_short_value_is_refused(agent_api, sscope):
    """name=zq7 vs name=alice, marker 'Profile of zq7': a value under 4 characters is matched as a whole word (before,
    it was skipped and the stored name shown back was proven as a consequence); a word of a longer value too."""
    x = _flow(agent_api, sscope, "/profile", "POST", ALICE + FORM, "name=zq7")
    k = _flow(agent_api, sscope, "/profile", "POST", ALICE + FORM, "name=alice")
    chk = _flow(agent_api, sscope, "/profile", headers=ALICE)
    rs = _flow(agent_api, sscope, "/profile/reset", "POST", ALICE)
    _refused(agent_api, sscope, [x], _sx(x, k, chk, "Profile of zq7", rs), "contains the value of the differing")
    wx = _flow(agent_api, sscope, "/profile", "POST", ALICE + FORM, "name=zzqq77+x")
    _refused(agent_api, sscope, [wx], _sx(wx, k, chk, "Profile of zzqq77", rs), "contains the value of the differing")


def test_h1_short_values_and_unrelated_markers_are_not_affected(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)                 # is_admin=1 (1 character) vs absent
    assert _srec(agent_api, sscope, [x], p)["status"] == "proven"


def test_h2_a_counter_that_follows_the_number_of_actions_does_not_prove_with_a_reset(agent_api, tgt):
    x = _flow(agent_api, tgt, "/addr", "POST", ALICE + FORM, "a=home")
    k = _flow(agent_api, tgt, "/addr", "POST", ALICE + FORM, "a=work")
    chk = _flow(agent_api, tgt, "/addrs", headers=ALICE)
    rs = _flow(agent_api, tgt, "/reset", "POST", ALICE)
    r = _srec(agent_api, tgt, [x], _sx(x, k, chk, "have 2 saved", rs), path="/addr")
    assert r["status"] == "candidate" and "check 6" in r["proof_result"]["reason"], r
    assert "request count / order" in r["proof_result"]["reason"]


def test_h2_a_counter_without_a_reset_stays_a_candidate_as_a_count(agent_api, tgt):
    x = _flow(agent_api, tgt, "/addr", "POST", ALICE + FORM, "a=home")
    k = _flow(agent_api, tgt, "/addr", "POST", ALICE + FORM, "a=work")
    chk = _flow(agent_api, tgt, "/addrs", headers=ALICE)
    tgt.st["addrs"] = []                                          # fresh state, one round only
    r = _srec(agent_api, tgt, [x], _sx(x, k, chk, "have 2 saved"), path="/addr")
    assert r["status"] == "candidate" and "a count or a time" in r["proof_result"]["reason"], r
    assert r["proof_result"]["order_checked"] is False


def test_h2_a_threshold_page_does_not_prove_with_a_reset_and_reports_one_round_without(agent_api, tgt):
    x = _flow(agent_api, tgt, "/addr", "POST", ALICE + FORM, "a=1")
    k = _flow(agent_api, tgt, "/addr", "POST", ALICE + FORM, "a=2")
    chk = _flow(agent_api, tgt, "/home", headers=ALICE)
    rs = _flow(agent_api, tgt, "/reset", "POST", ALICE)
    r = _srec(agent_api, tgt, [x], _sx(x, k, chk, "solve the captcha", rs), path="/addr")
    assert r["status"] == "candidate" and "request count / order" in r["proof_result"]["reason"], r
    # accepted limit (named in docs/plans/proof.md): without a reset there is one round only; it is reported
    tgt.st["hits"] = -3                                # the page changes between the 7th and the 9th request
    r2 = _srec(agent_api, tgt, [x], _sx(x, k, chk, "solve the captcha"), path="/addr")
    assert r2["status"] == "proven" and r2["proof_result"]["order_checked"] is False


def test_h3_a_token_parameter_as_the_difference_is_refused(agent_api, tgt):
    x = _flow(agent_api, tgt, "/email", "POST", ALICE + FORM, "email=b@x&csrf=good")
    k = _flow(agent_api, tgt, "/email", "POST", ALICE + FORM, "email=b@x&csrf=bad")
    chk = _flow(agent_api, tgt, "/me", headers=ALICE)
    _refused(agent_api, tgt, [x], _sx(x, k, chk, "email address was changed"), "looks like a token", path="/email")
    for name in ("_csrf", "XSRF-TOKEN", "authenticity_token", "nonce", "State", "_wpnonce", "access_token"):
        a = _flow(agent_api, tgt, "/email", "POST", ALICE + FORM, f"email=b@x&{name}=good")
        b = _flow(agent_api, tgt, "/email", "POST", ALICE + FORM, f"email=b@x&{name}=bad")
        _refused(agent_api, tgt, [a], _sx(a, b, chk, "email address was changed"), "looks like a token", path="/email")


def test_h3_a_rejected_control_is_no_control(agent_api, tgt):
    x = _flow(agent_api, tgt, "/email2", "POST", ALICE + FORM, "email=b@x&pin=1234")
    k = _flow(agent_api, tgt, "/email2", "POST", ALICE + FORM, "email=b@x&pin=0000")
    chk = _flow(agent_api, tgt, "/me", headers=ALICE)
    tgt.st["changed"] = False
    r = _srec(agent_api, tgt, [x], _sx(x, k, chk, "email address was changed"), path="/email2")
    assert r["status"] == "candidate" and "a rejected control is no control" in r["proof_result"]["reason"], r
    assert r["proof_result"]["action_statuses"] == {"control": 403, "exploit": 200}


def test_accepted_limits_still_prove_and_show_what_differs(agent_api, sscope, tgt):
    """Named in docs/plans/proof.md: the engine cannot tell WHOSE object it is (own object vs a missing id) or
    whether the differing parameter is a vulnerability (action=delete vs view). The report shows the diff."""
    x = _flow(agent_api, sscope, "/archive?id=1", "POST", ALICE)
    k = _flow(agent_api, sscope, "/archive?id=99", "POST", ALICE)
    chk = _flow(agent_api, sscope, "/archive", headers=ALICE)
    rs = _flow(agent_api, sscope, "/archive/clear", "POST", ALICE)
    r = _srec(agent_api, sscope, [x], _sx(x, k, chk, "of alice: a book", rs), path="/archive?id=1")
    assert r["status"] == "proven" and "query:id" in r["proof_result"]["diff"]
    x = _flow(agent_api, tgt, "/item", "POST", ALICE + FORM, "id=1&action=delete")
    k = _flow(agent_api, tgt, "/item", "POST", ALICE + FORM, "id=1&action=view")
    chk = _flow(agent_api, tgt, "/items", headers=ALICE)
    rs = _flow(agent_api, tgt, "/reset", "POST", ALICE)
    r = _srec(agent_api, tgt, [x], _sx(x, k, chk, "Nothing here yet", rs), path="/item")
    assert r["status"] == "proven" and "body:action" in r["proof_result"]["diff"]


def test_m2_at_most_three_verifications_per_finding_for_every_kind(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    r = _srec(agent_api, sscope, [x], p)
    assert r["status"] == "proven" and r["proof_result"]["attempts"] == 1
    for n in (2, 3):
        assert agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()["proof_result"]["attempts"] == n
    before = _used(agent_api)
    last = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert last["status"] == "proven" and last["proof_result"]["reason"].startswith("verification limit reached")
    assert _used(agent_api) == before and last["proof_result"]["attempts"] == 3
    assert proof.get(r["id"])["status"] == "proven"
    # a human is not limited and does not burn the agent's attempts
    assert agent_api.human.post(f"/api/agent/findings/{r['id']}/verify").json()["status"] == "proven"


def test_m2_the_limit_covers_the_other_kinds_and_refusals_do_not_count(agent_api, scope):
    v, p = _idor(agent_api, scope)
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "allow"}})
    r = _record(agent_api, scope, [v], p, path="/order/2")
    for _ in range(2):
        assert agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()["status"] == "proven"
    again = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert again["status"] == "proven" and "verification limit reached" in again["proof_result"]["reason"]
    # busy slots and pending approvals do not use up attempts
    r2 = _record(agent_api, scope, [v], p, path="/order/2")
    with proof.slot(OWNER):
        assert agent_api.post(f"/api/agent/findings/{r2['id']}/verify").json()["proof_result"]["reason"].startswith("verification busy")
    assert agent_api.post(f"/api/agent/findings/{r2['id']}/verify").json()["proof_result"]["attempts"] == 2


def test_l2_head_is_not_a_read(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    head = _flow(agent_api, sscope, "/profile", "HEAD", ALICE)
    _refused(agent_api, sscope, [x], p | {"check_flow_id": head}, "must be a GET")


def test_l3_reset_and_check_are_bound_to_the_actions(agent_api, sscope):
    x, k, chk, rs, p = _mass(agent_api, sscope)
    bob_reset = _flow(agent_api, sscope, "/profile/reset", "POST", BOB)
    _refused(agent_api, sscope, [x], p | {"reset_flow_id": bob_reset}, "reset flow")
    other = ThreadingHTTPServer(("127.0.0.1", 0), _SH)
    other.state = _fresh_state()
    threading.Thread(target=other.serve_forever, daemon=True).start()
    try:
        o = f"http://127.0.0.1:{other.server_address[1]}"
        r = agent_api.post("/api/repeater/send", json={"method": "GET", "url": o + "/profile", "headers": ALICE})
        r2 = agent_api.post("/api/repeater/send", json={"method": "POST", "url": o + "/profile/reset", "headers": ALICE})
        _refused(agent_api, sscope, [x], p | {"check_flow_id": r.json()["id"]}, "scheme / port")
        _refused(agent_api, sscope, [x], p | {"reset_flow_id": r2.json()["id"]}, "scheme / port")
    finally:
        other.shutdown()
