"""Proof engine: verdicts and refusals found wrong in the bug hunt (a "fixed" on an unfixed target, a verification a
target can hold for good, a result lost behind false_positive, a wrong cause, true proofs refused)."""
from __future__ import annotations

import json
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from blackwall import config, proof
from blackwall.proof import kinds, slots
from blackwall.proof.checks import _num_in
from blackwall.web import agent_routes
from test_retest import FORM, _calls_back, _clean, _flow, _record, _retest, _row, fake_oast, tgt  # noqa: F401

JS = [["Content-Type", "application/json"]]
KEY = "key-9f31ab77"
ADMIN = "role: administrator"
LOGIN = "<html><h1>Please log in</h1><form>user pass</form></html>"


def _sid(x):
    return [["Cookie", f"sid={x}"]]


def _req(i, body, headers=JS):
    return dict(_row(i, "x", cookie="sid=a", headers=headers), req_body=body)


class _H(BaseHTTPRequestHandler):
    """Logged-out requests get a 200 login page; forms need the session's own CSRF token and answer a wrong one with
    a 200 page (``srv.back``: with a redirect to where a good one goes too)."""
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _form(self, q, sid, done):
        s = self.server
        token = self.headers.get(s.header_token) if s.header_token else q.get("csrf")
        ok = token == "tok-" + sid
        if ok:
            done()
        if s.back:
            return 302, ""
        return 200, "<p>saved</p>" if ok else "<p>Your form has expired, please try again</p>"

    def _go(self):
        s = self.server
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        sid = (self.headers.get("Cookie") or "").replace("sid=", "")
        user, u, st = s.sess.get(sid), urlsplit(self.path), 200
        q = {k: v[0] for k, v in parse_qs(raw).items()}
        if s.api_key and not self.headers.get("X-Api-Key"):
            st, body = 403, "missing application key"
        elif u.path == "/ids":                      # evaluates the condition of the FIRST id
            conds = [] if s.fixed else re.findall(r"AND (\d+)\s*(=|<)\s*(\d+)", parse_qs(u.query)["id"][0])
            bad = any(not (a == b if op == "=" else int(a) < int(b)) for a, op, b in conds)
            body = "none" if bad else "rows " + "r" * 500
        elif u.path == "/acct":
            if self.command == "POST":
                if "locks" in json.loads(raw) or "admin" in json.dumps(json.loads(raw).get("roles")):
                    s.locks = False
                body = "saved"
            else:
                body = "account " + ("locked" if s.locks else "all restrictions lifted")
        elif u.path == "/relock":
            s.locks, body = True, "ok"
        elif not user:
            body = LOGIN
        elif u.path == "/reset":
            s.admin, body = False, "reset"
        elif u.path == "/profile" and self.command == "POST":
            def save():
                s.admin = s.admin or (q.get("is_admin") == "1" and not s.fixed)
            st, body = self._form(q, sid, save)
        elif u.path == "/profile":
            body = "<h1>profile</h1>" + (f" {ADMIN}" if s.admin else "")
        elif u.path == "/fetch":
            def fetch():
                s.fetches += 1
            st, body = self._form(q, sid, fetch)
        elif u.path == "/order/2":
            body = "empty page" if user == "carol" or s.fixed else f"order of bob {KEY}"
        elif u.path == "/orders":
            body = f"orders of {user}: " + (KEY if user == "bob" else "nothing here")
        elif u.path == "/public":
            body = "<h1>about us</h1><p>we sell books</p>"
        else:
            body = f"<h1>home</h1><p>hello {user}</p><a href=/logout>log out</a>"
        data = body.encode()
        self.send_response(st)
        if st == 302:
            self.send_header("Location", "/profile")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _go


@pytest.fixture
def app():
    s = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    s.sess = {"a": "alice", "b": "bob", "c": "carol"}
    s.admin = s.fixed = s.back = s.header_token = s.api_key = False
    s.locks, s.fetches = True, 0
    threading.Thread(target=s.serve_forever, daemon=True).start()
    s.origin = f"http://127.0.0.1:{s.server_address[1]}"
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield s
    config.save(before)
    s.shutdown()
    s.server_close()


def _post(c, t, path, p, vuln_class="sqli", url=None):
    return c.post("/api/agent/findings", json={
        "title": "t", "vuln_class": vuln_class, "url": url or t.origin + path, "flow_ids": [], "evidence": "e",
        "confidence": "high", "proof": p})


# -- 94: "fixed" while the replays carried the old session's CSRF token ------------------------------------------------
def _mass_assignment(c, t, csrf=True, check_after_exploit=False):
    c.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "allow"}})
    head = _sid("a") + FORM + ([["X-CSRF-Token", "tok-a"]] if t.header_token else [])
    tail = "&csrf=tok-a" if csrf else ""
    rs = _flow(c, t, "/reset", "POST", _sid("a"))
    k = _flow(c, t, "/profile", "POST", head, "name=a" + tail)
    chk = None if check_after_exploit else _flow(c, t, "/profile", headers=_sid("a"))
    x = _flow(c, t, "/profile", "POST", head, "name=a" + tail + "&is_admin=1")
    chk = chk or _flow(c, t, "/profile", headers=_sid("a"))
    r = _record(c, t, [x], {"kind": "state_change", "marker": ADMIN, "action_flow_id": x, "control_action_flow_id": k,
                            "check_flow_id": chk, "reset_flow_id": rs}, "/profile", "mass-assignment")
    assert r["status"] == "proven", r
    return r["id"]


def _new_login(c, t):
    del t.sess["a"]
    t.sess["a2"] = "alice"
    return _flow(c, t, "/home", headers=_sid("a2"))


@pytest.mark.parametrize("back", [False, True])
def test_state_change_with_the_old_csrf_field_is_not_fixed(agent_api, app, back):
    app.back = back
    fid = _mass_assignment(agent_api, app)
    r = _retest(agent_api, fid, session_from_flow_id=_new_login(agent_api, app))        # nothing was fixed
    assert r["verdict"] == "inconclusive" and "body:csrf" in r["reason"] and "tok-a" not in r["reason"], r


def test_state_change_needs_the_control_action_as_witness(agent_api, app):
    """The token went stale by itself (same session): both actions are refused with a page, the reads look as before."""
    fid = _mass_assignment(agent_api, app)
    app.header_token = "X-CSRF-Token"                        # the form field is not accepted any more
    r = _retest(agent_api, fid)
    assert r["verdict"] == "inconclusive" and "witness" in r["reason"], r


@pytest.mark.parametrize("after", [False, True])
def test_state_change_really_fixed_is_still_fixed(agent_api, app, after):
    """Also when the check flow was stored after the exploit (it shows the changed state)."""
    fid = _mass_assignment(agent_api, app, check_after_exploit=after)
    app.fixed = True
    assert _retest(agent_api, fid)["verdict"] == "fixed"


def test_oast_with_the_old_csrf_field_is_not_fixed(agent_api, app, fake_oast):        # noqa: F811
    mine = fake_oast["mine"]
    f = _flow(agent_api, app, "/fetch", "POST", _sid("a") + FORM, f"csrf=tok-a&url=http://{mine}.oast.example/")
    _calls_back(fake_oast, 1)
    r = _record(agent_api, app, [f], {"kind": "oast", "flow_id": f, "oast_id": mine}, "/fetch", "ssrf")
    assert r["status"] == "proven", r
    n = app.fetches
    r = _retest(agent_api, r["id"], session_from_flow_id=_new_login(agent_api, app))
    assert app.fetches == n and r["verdict"] == "inconclusive" and "body:csrf" in r["reason"], r


def test_oast_whose_csrf_header_is_dropped_is_not_fixed(agent_api, app, fake_oast):        # noqa: F811
    """The fresh flow (a GET) has no X-CSRF-Token, so the replay is sent without one and is refused with a page."""
    mine, app.header_token = fake_oast["mine"], "X-CSRF-Token"
    f = _flow(agent_api, app, "/fetch", "POST", _sid("a") + FORM + [["X-CSRF-Token", "tok-a"]],
              f"url=http://{mine}.oast.example/")
    _calls_back(fake_oast, 1)
    r = _record(agent_api, app, [f], {"kind": "oast", "flow_id": f, "oast_id": mine}, "/fetch", "ssrf")
    assert r["status"] == "proven", r
    r = _retest(agent_api, r["id"], session_from_flow_id=_new_login(agent_api, app))
    assert r["verdict"] == "inconclusive" and "header X-CSRF-Token" in r["reason"], r


def test_the_payload_parameter_is_no_token():
    mine = "a" * 24
    rows = {1: _req(1, f"state=http://{mine}.oast.example/".encode(), FORM)}
    p = {"kind": "oast", "flow_id": 1, "oast_id": mine}
    assert proof._stale_token(p, rows) is None
    rows[1] = _req(1, b"state=af0ifjsldkj", FORM)
    assert proof._stale_token(p, rows) == "body:state"
    rows[1] = _req(1, b'{"meta": {"_csrf": "z"}}')
    assert proof._stale_token(p, rows) == "body:meta._csrf"
    multi = [["Content-Type", "multipart/form-data; boundary=B"]]
    rows[1] = _req(1, b'--B\r\nContent-Disposition: form-data; name="form_key"\r\n\r\nz\r\n--B--\r\n', multi)
    assert proof._stale_token(p, rows) == "body:form_key"
    rows[1] = _req(1, rows[1]["req_body"].replace(b"form_key", b"state"), multi)
    assert proof._stale_token(p, rows) is None


@pytest.mark.parametrize("name,value,token", [
    ("state", "open", False), ("state", "New York", False), ("state", "2024", False), ("us_state", "california", False),
    ("statement", "a1b2c3d4e5f6", False), ("estate_id", "a1b2c3d4e5f6", False), ("max_tokens", "5000000", False),
    ("tokenize", "true", False), ("tokenid", "a1b2c3d4e5f6", True), ("token_count", "120000", False), ("breadcrumb", "a1b2c3d4", False),
    ("announce", "a1b2c3d4", False), ("token", "BTC", False), ("use_token", "false", False),
    ("state", "af0ifjsldkj", True), ("oauthState", "qwertyuiopasdfgh", True), ("token", "tok-a", True),
    ("accessToken", "839201", True), ("csrfmiddlewaretoken", "z", True), ("__RequestVerificationToken", "abcdef", True),
    ("_wpnonce", "1", True), ("__VIEWSTATE", "/w", True), ("sesskey", "z", True), ("session_key", "z", True),
    ("Jenkins-Crumb", "z", True), ("meta.CSRFToken", "z", True),
])
def test_a_token_is_told_from_an_ordinary_parameter(name, value, token):
    rows = {1: dict(_row(1, "x", cookie="sid=a"), url=f"http://h/x?{quote(name)}={quote(value)}")}
    got = proof._stale_token({"kind": "oast", "flow_id": 1, "oast_id": "a" * 24}, rows)
    assert got == (f"query:{name}" if token else None)
    rows[1] = _req(1, json.dumps({name: value}).encode())
    got = proof._stale_token({"kind": "oast", "flow_id": 1, "oast_id": "a" * 24}, rows)
    assert got == (f"body:{name}" if token else None)


@pytest.mark.parametrize("extra", ["&state=NY", "&max_tokens=5", "&csrf=tok-a"])
def test_a_really_fixed_injection_is_fixed_with_a_new_session(agent_api, app, extra):
    """Also with a real token: the original request carries it too and is answered as before."""
    ids = [_flow(agent_api, app, f"/ids?id={quote(v)}{extra}", headers=_sid("a"))
           for v in ("1", "1 AND 1=1", "1 AND 2=2", "1 AND 1=2", "1 AND 2=3")]
    r = _post(agent_api, app, "/ids", {"kind": "differential", "original_flow_id": ids[0], "true_flow_ids": ids[1:3],
                                       "false_flow_ids": ids[3:]}).json()
    assert r["status"] == "proven", r
    fresh = _new_login(agent_api, app)
    assert _retest(agent_api, r["id"], session_from_flow_id=fresh)["verdict"] == "still_vulnerable"
    app.fixed = True
    r = _retest(agent_api, r["id"], session_from_flow_id=fresh)
    assert r["verdict"] == "fixed", r


def test_an_old_token_is_only_accepted_when_the_original_is_answered_exactly_as_stored():
    page = "".join(f"<p>line {w}</p>" for w in "abcdefghijklmnopqrstuvwxyz") + "<b>saved</b>"
    p = {"kind": "timing", "baseline_flow_id": 1, "flow_id": 2, "double_flow_id": 3, "min_delay_s": 1}

    def ok(text, stored=page, status=200, kind=p):
        row = dict(_row(1, "x", cookie="sid=a"), status_code=status, resp_body=stored.encode(), resp_plain=None)
        return proof.retesting._token_accepted(kind, {1: row}, [(1, {"status_code": status,
                                                                   "resp_body": {"text": text}})])
    assert ok(page)
    assert not ok(page.replace("saved", "retry"))            # close enough for a witness, but it may be the refusal
    assert not ok("", "") and not ok(page, status=302)       # a refusal may look just like this
    assert not ok(page, kind={"kind": "oast", "flow_id": 1, "oast_id": "a" * 24})


@pytest.mark.parametrize("name", ["RequestVerificationToken", "X-WP-Nonce", "X-Session-Token"])
def test_an_old_token_in_another_header_is_not_fixed(agent_api, app, fake_oast, name):        # noqa: F811
    mine, app.header_token = fake_oast["mine"], name
    f = _flow(agent_api, app, "/fetch", "POST", _sid("a") + FORM + [[name, "tok-a"]], f"url=http://{mine}.oast.example/")
    _calls_back(fake_oast, 1)
    r = _record(agent_api, app, [f], {"kind": "oast", "flow_id": f, "oast_id": mine}, "/fetch", "ssrf")
    assert r["status"] == "proven", r
    r = _retest(agent_api, r["id"], session_from_flow_id=_new_login(agent_api, app))
    assert r["verdict"] == "inconclusive" and f"header {name}" in r["reason"] and "tok-a" not in r["reason"], r


def test_a_token_header_with_the_payload_or_the_fresh_value_is_not_stale():
    mine = "a" * 24
    p = {"kind": "oast", "flow_id": 1, "oast_id": mine}

    def stale(value, fresh):
        row = _row(1, "x", cookie="sid=a", headers=[["X-Device-Token", value]])
        sess = _row(9, "w", cookie="sid=a2", headers=[["X-Device-Token", fresh]])
        return proof.with_session(p, {1: row}, sess)[0][1]["_stale"]
    assert stale("dev-12345", "dev-12345") == [] and stale(f"http://{mine}.oast.example/", "dev-12345") == []
    assert stale("dev-12345", "dev-67890") == ["X-Device-Token"]


# -- 95: a login page as the session witness ---------------------------------------------------------------------------
def _idor(c, t):
    v, ctl = _flow(c, t, "/order/2", headers=_sid("a")), _flow(c, t, "/order/2", headers=_sid("c"))
    own = _flow(c, t, "/orders", headers=_sid("b"))
    r = _record(c, t, [v], {"kind": "replay_marker", "flow_id": v, "control_flow_id": ctl, "owner_flow_id": own,
                            "marker": KEY}, "/order/2")
    assert r["status"] == "proven", r
    return r["id"]


def test_a_login_page_is_no_session_witness(agent_api, app):
    fid = _idor(agent_api, app)
    del app.sess["a"]                                       # her session is dead, nothing was fixed
    dead = _flow(agent_api, app, "/home", headers=_sid("a"))
    r = _retest(agent_api, fid, session_from_flow_id=dead)
    assert r["verdict"] == "inconclusive" and "not logged in" in r["reason"], r


@pytest.mark.parametrize("alive", [False, True])
def test_a_static_api_key_does_not_make_a_dead_session_a_witness(agent_api, app, alive):
    app.api_key = True
    key = [["X-Api-Key", "public-app-key"]]
    v, ctl = (_flow(agent_api, app, "/order/2", headers=_sid(x) + key) for x in "ac")
    own = _flow(agent_api, app, "/orders", headers=_sid("b") + key)
    r = _record(agent_api, app, [v], {"kind": "replay_marker", "flow_id": v, "control_flow_id": ctl,
                                      "owner_flow_id": own, "marker": KEY}, "/order/2")
    assert r["status"] == "proven", r
    if alive:
        app.fixed = True
    else:
        del app.sess["a"]
    r = _retest(agent_api, r["id"], session_from_flow_id=_flow(agent_api, app, "/home", headers=_sid("a") + key))
    assert r["verdict"] == ("fixed" if alive else "inconclusive"), r


def test_a_logged_in_page_is_a_witness_and_a_public_one_is_not(agent_api, app):
    fid = _idor(agent_api, app)
    app.fixed = True
    r = _retest(agent_api, fid, session_from_flow_id=_flow(agent_api, app, "/home", headers=_sid("a")))
    assert r["verdict"] == "fixed", r
    # a page that is the same with and without a session, whatever the session is worth
    witness = _row(9, "w", cookie="sid=a")
    seen = [(9, {"status_code": 200, "resp_body": {"text": "about us"}}),
            (-9, {"status_code": 200, "resp_body": {"text": "about us"}})]
    witness["resp_plain"] = witness["resp_body"] = b"about us"
    p = {"kind": "oast", "flow_id": 1, "oast_id": "a" * 24}
    why = proof._witness_problem(p, {1: _row(1, "x", cookie="sid=a")}, seen, witness)
    assert why and "the page is public" in why


def test_the_request_without_a_session_is_charged_up_front(agent_api, app, fake_oast):        # noqa: F811
    """oast: every planned replay is sent when nothing calls back, so the extra request must be in the plan."""
    mine = fake_oast["mine"]
    f = _flow(agent_api, app, f"/home?u={mine}.oast.example", headers=_sid("a"))
    _calls_back(fake_oast, 1)
    fid = _record(agent_api, app, [f], {"kind": "oast", "flow_id": f, "oast_id": mine}, "/home", "ssrf")["id"]
    fresh = _flow(agent_api, app, "/home", headers=_sid("a"))
    def used():
        return agent_api.get("/api/agent/status").json()["requests"]["used"]
    n = used()
    r = _retest(agent_api, fid, session_from_flow_id=fresh)
    assert r["verdict"] == "fixed" and len(r["replay_flow_ids"]) == 4 and used() == n + 4, r
    agent_api.human.post("/api/agent/policy", json={"budget": {"max_requests": used() + 3}})
    r = _retest(agent_api, fid, session_from_flow_id=fresh)
    assert r["verdict"] == "inconclusive" and "budget" in r["reason"].lower() and r["replay_flow_ids"] == []


# -- 93: a target that drips its answer --------------------------------------------------------------------------------
def test_a_dripping_target_cannot_hold_a_verification(agent_api, tgt, monkeypatch):        # noqa: F811
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    stop, drip = threading.Event(), threading.Event()

    def one(c):
        c.recv(65536)
        n = 100000 if drip.is_set() else 2
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % n)
        if n == 2:
            c.sendall(b"ok")
        else:
            while not stop.wait(0.3):
                try:
                    c.sendall(b"x")
                except OSError:
                    break
        c.close()

    def serve():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()

    class T:
        origin = f"http://127.0.0.1:{s.getsockname()[1]}"
    monkeypatch.setattr(kinds, "cap_for", lambda p: 2.0)
    try:
        x = _flow(agent_api, T, "/m?q=" + quote("<script>zq17()</script>"))
        b = _flow(agent_api, T, "/m?q=benign")
        drip.set()
        box = {}
        th = threading.Thread(target=lambda: box.update(_record(agent_api, T, [x], {
            "kind": "replay_marker", "flow_id": x, "control_flow_id": b, "marker": "<script>zq17()</script>",
            "reflection": True}, "/m", "xss")), daemon=True)
        t = time.monotonic()
        th.start()
        th.join(8)
        took = time.monotonic() - t
        assert not th.is_alive() and took < 6 and not slots._busy_tokens, took
        assert box["status"] == "candidate" and "time cap of 2 s" in box["proof_result"]["reason"], box
    finally:
        stop.set()
        s.close()


@pytest.mark.parametrize("retest", [True, False])
def test_a_run_given_up_in_its_first_replay_counts_against_the_limit(agent_api, tgt, monkeypatch, retest):   # noqa: F811
    marker = "<script>zq17()</script>"
    x, b = _flow(agent_api, tgt, "/m?q=" + quote(marker)), _flow(agent_api, tgt, "/m?q=benign")
    p = {"kind": "replay_marker", "flow_id": x, "control_flow_id": b, "marker": marker, "reflection": True}
    fid = proof.insert("agent-token", "main:test-run", {
        "title": "t", "vuln_class": "xss", "host": "127.0.0.1", "url": tgt.origin + "/m", "flow_ids": [x],
        "evidence": "e", "confidence": "high", "proof": p}, "proven", {"passed": True, "reason": "ok",
                                                                      "replay_flow_ids": [1], "attempts": 0})
    release = threading.Event()
    monkeypatch.setattr(proof.replay, "_engine_send", lambda row, timeout: release.wait(20) and {})
    monkeypatch.setattr(kinds, "cap_for", lambda p: 1.2)
    monkeypatch.setattr(proof.retesting, "cap_for", lambda p: 1.2)
    try:
        for n in range(1, 4):
            if retest:
                r = _retest(agent_api, fid)
                assert r["verdict"] == "inconclusive" and r["recorded"] is True and r["replay_flow_ids"] == [], r
                assert len(proof.get(fid)["retests"]) == n
            else:
                r = agent_api.post(f"/api/agent/findings/{fid}/verify").json()
                assert "time cap" in r["proof_result"]["reason"] and r["proof_result"]["attempts"] == n, r
                assert "requests_sent" not in r["proof_result"]
        if retest:
            _retest(agent_api, fid, expect=429)
        else:
            r = agent_api.post(f"/api/agent/findings/{fid}/verify").json()
            assert "verification limit reached" in r["proof_result"]["reason"], r
    finally:
        release.set()


def test_a_replay_given_up_is_counted_and_never_gone():
    release = threading.Event()
    rows = {1: _row(1, "x", cookie="sid=a"), 2: _row(2, "x", cookie="sid=c")}
    rp = proof.Replayer(rows, lambda row, timeout: release.wait(5) and {}, 1.2)
    try:
        with pytest.raises(proof.Stop, match="time cap"):
            rp.replay(1)
        assert rp.sent_cost == 1 and rp.flow_ids == []
    finally:
        release.set()


# -- 96: false_positive while the proof runs ---------------------------------------------------------------------------
def _slow_timing(c, t, monkeypatch):
    monkeypatch.setattr(agent_routes, "VERIFY_WAIT_S", 0.1)
    b, p, d = (_flow(c, t, "/t?q=" + v) for v in ("a", "SLEEP(1)", "SLEEP(2)"))
    r = _record(c, t, [p], {"kind": "timing", "flow_id": p, "double_flow_id": d, "baseline_flow_id": b,
                            "min_delay_s": 1}, "/t", "sqli")
    assert r["status"] == "verifying", r
    return r["id"]


def test_a_result_behind_false_positive_is_kept(agent_api, tgt, monkeypatch):        # noqa: F811
    fid = _slow_timing(agent_api, tgt, monkeypatch)
    agent_api.human.post(f"/api/agent/findings/{fid}/status", json={"status": "false_positive"})
    end = time.monotonic() + 40
    while slots._busy_tokens and time.monotonic() < end:
        time.sleep(0.1)
    f = proof.get(fid)
    assert f["status"] == "false_positive" and f["proof_result"].get("state") is None and f["proof_result"]["passed"]
    agent_api.human.post(f"/api/agent/findings/{fid}/status", json={"status": "open"})
    assert proof.get(fid)["status"] == "proven"


def test_a_stale_verifying_row_is_repaired_behind_false_positive():
    fid = proof.insert("tok", "", {"title": "t", "vuln_class": "", "host": "h", "url": "http://h/", "flow_ids": [],
                                   "evidence": "", "confidence": "low"}, "false_positive",
                       {"passed": False, "state": "verifying", "reason": "verifying", "attempts": 1})
    assert proof.fail_stale_verifying() == 1
    f = proof.get(fid)
    assert f["status"] == "false_positive" and "interrupted" in f["proof_result"]["reason"]


# -- 92: an empty list / object is a parameter -------------------------------------------------------------------------
def test_state_change_names_an_empty_list_as_the_difference(agent_api, app):
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "allow"}})
    k = _flow(agent_api, app, "/acct", "POST", _sid("a") + JS, '{"name":"harmless1"}')
    chk = _flow(agent_api, app, "/acct", headers=_sid("a"))
    rs = _flow(agent_api, app, "/relock", "POST", _sid("a"))

    def record(body):
        x = _flow(agent_api, app, "/acct", "POST", _sid("a") + JS, body)
        return _post(agent_api, app, "/acct", {
            "kind": "state_change", "action_flow_id": x, "control_action_flow_id": k, "check_flow_id": chk,
            "reset_flow_id": rs, "marker": "all restrictions lifted"}, "mass-assignment")
    r = record('{"name":"harmless2","locks":[]}')
    assert r.status_code == 400 and "2 parameters differ (body:locks, body:name)" in r.json()["detail"], r.text
    r = record('{"name":"harmless1","locks":[]}').json()
    assert r["status"] == "proven" and "body:locks" in r["proof_result"]["diff"], r


@pytest.mark.parametrize("full,empty,name", [
    ('{"roles":["admin"]}', '{"roles":[]}', "body:roles.[]"),
    ('{"meta":{"admin":true}}', '{"meta":{}}', "body:meta.admin"),
    ('{"a":[{"x":1}]}', '{"a":[]}', "body:a.[].x"),
    ('{"role":"admin"}', "{}", "body:role"),
    ('{"locks":[]}', "{}", "body:locks"),
    ('[{"a":1}]', "[]", "body:[].a"),
    ('{"items":[{"id":1},{"price":0}]}', '{"items":[{"id":1},{}]}', "body:items.[].price"),
    ('{"items":[{},{"price":0}]}', '{"items":[{},{}]}', "body:items.[].price"),
    ('[{"id":1},{"id":2}]', '[{"id":1},{}]', "body:[].id"),
    ('[{"id":1},{}]', '[{"id":1}]', "body:[]"),
    ('[{},{"id":1}]', '[{"id":1}]', "body:[]"),
])
def test_filling_an_empty_container_is_one_parameter(full, empty, name):
    a, b = (_req(i, v.encode()) for i, v in ((1, full), (2, empty)))
    assert proof.state_param_diff(a, b)[0][0] == name and proof.state_param_diff(b, a)[0][0] == name
    # ... but not when something else differs too
    if len(empty) > 2 and empty[0] == "{":
        c = _req(3, empty[:-1].encode() + b',"z":{}}')
        assert proof.state_param_diff(a, c)[0] is None


def test_only_the_filled_container_itself_is_left_out_of_the_difference():
    def diff(a, b, headers=JS):
        return proof.state_param_diff(_req(1, a, headers), _req(2, b, headers))[0]
    form = [("Content-Type", "application/x-www-form-urlencoded")]
    assert diff(b'{"role":"admin","x":1}', b"{}") is None
    assert diff(b'{"role":"admin"}', b'{"":{}}') is None             # a member with an empty name was removed as well
    assert diff(b"a.b=1", b"a={}", form) is None                      # a form: two parameters, no container
    assert diff(b"role=admin", b"={}", form) is None
    assert diff(b'[{"id":1},{"x":0}]', b'[{"id":2},{}]') is None       # another element changed too
    assert diff(b'[{"x":0,"y":0}]', b"[{}]") is None                   # two members


def test_an_empty_json_body_as_the_control_of_a_state_change_is_proven(agent_api, app):
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "allow"}})
    k, x = (_flow(agent_api, app, "/acct", "POST", _sid("a") + JS, v) for v in ("{}", '{"roles":"admin"}'))
    chk, rs = _flow(agent_api, app, "/acct", headers=_sid("a")), _flow(agent_api, app, "/relock", "POST", _sid("a"))
    r = _post(agent_api, app, "/acct", {
        "kind": "state_change", "action_flow_id": x, "control_action_flow_id": k, "check_flow_id": chk,
        "reset_flow_id": rs, "marker": "all restrictions lifted"}, "mass-assignment").json()
    assert r["status"] == "proven" and "body:roles" in r["proof_result"]["diff"], r


# -- 91: a port that is none -------------------------------------------------------------------------------------------
def test_an_invalid_port_in_the_url_is_a_400(agent_api, tgt):        # noqa: F811
    b, p, d = (_flow(agent_api, tgt, "/t?q=" + v) for v in ("a", "SLEEP(1)", "SLEEP(2)"))
    r = _post(agent_api, tgt, "/t", {"kind": "timing", "flow_id": p, "double_flow_id": d, "baseline_flow_id": b,
                                     "min_delay_s": 1}, url="http://127.0.0.1:99999/t")
    assert r.status_code == 400 and "not a valid URL" in r.json()["detail"], r.text


# -- 89: WAITFOR DELAY '00:00:05' --------------------------------------------------------------------------------------
@pytest.mark.parametrize("value,delay,ok", [
    ("1';WAITFOR DELAY '00:00:05'--", 5, True), ("1';WAITFOR DELAY '0:0:5'--", 5, True),
    ("1';WAITFOR DELAY '00:00:10'--", 10, True), ("1';WAITFOR DELAY '00:00:02.5'--", 2.5, True),
    ("SLEEP(13)", 3, False), ("SLEEP(3.5)", 3, False), ("SLEEP(0.05)", 5, False), ("SLEEP(0.5)", 5, False),
    ("SLEEP(50)", 5, False), ("SLEEP(105)", 5, False), ("SLEEP(1.05)", 5, False), ("WAITFOR DELAY '00:00:10'", 1, False),
])
def test_a_delay_with_leading_zeros_is_that_delay(value, delay, ok):
    assert _num_in(value, delay) is ok


# -- 88: one of several values of the same name ------------------------------------------------------------------------
def _bool_proof(c, t, make, values=("1", "1 AND 1=1", "1 AND 2=2", "1 AND 1=2", "1 AND 2=3")):
    ids = [_flow(c, t, make(v)) for v in values]
    return _post(c, t, "/ids", {"kind": "differential", "original_flow_id": ids[0], "true_flow_ids": ids[1:3],
                                "false_flow_ids": ids[3:]})


def test_a_boolean_injection_in_the_first_of_two_values_is_proven(agent_api, app):
    r = _bool_proof(agent_api, app, lambda v: f"/ids?id={quote(v)}&id=5")
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text


def test_the_changed_value_still_has_to_start_with_its_original(agent_api, app):
    r = _bool_proof(agent_api, app, lambda v: f"/ids?id={quote(v)}&id=5",
                    ("7", "1 AND 1=1", "1 AND 2=2", "1 AND 1=2", "1 AND 2=3"))
    assert r.status_code == 400 and "does not start with the original value" in r.json()["detail"], r.text
    # the target reads "1 AND 5=" and "5": the comparison exists only in the engine's joined text
    rows = {i: _req(i, json.dumps({"id": v}).encode())
            for i, v in enumerate((["1", "5"], ["1 AND 5=", "5"], ["1 AND 6-1=", "5"]))}
    assert not proof.boolean._added_to_one(rows, "body:id.[]", 0, (1, 2))
    # two different values of the list, or two at once
    rows = {i: _req(i, json.dumps({"id": v}).encode())
            for i, v in enumerate((["1", "5"], ["1 AND 1=1", "5"], ["1", "5 AND 1=1"], ["1 AND 1=1", "5 AND 1=1"]))}
    assert proof.boolean._added_to_one(rows, "body:id.[]", 0, (1,))
    assert not proof.boolean._added_to_one(rows, "body:id.[]", 0, (1, 2))
    assert not proof.boolean._added_to_one(rows, "body:id.[]", 0, (3,))
