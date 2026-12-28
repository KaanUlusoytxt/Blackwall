"""Access-mode replay_marker needs an OWNERSHIP witness (proof._check_marker, proof._replay_marker).

An access bug is "identity A sees data that belongs to identity B". Before this rule the engine proved "A sees the
marker, the control identity does not", which every page that shows a user their own data passes (a debug page
printing the caller's own session, a profile): nothing crossed a boundary. Now the proof also replays the OWNER's
own view (``owner_flow_id``, B's session: the marker must be there) and the same view with A's session (the marker
must NOT be there: A's own view shows A's data). Each refusal below was proven by the old engine."""
from __future__ import annotations

import re
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from blackwall import config, proof

SECRET = "bobs-secret-7731"
USERS = {"alice": "alice", "alice2": "alice", "bob": "bob", "carol": "carol"}   # session -> user (alice2: alice again)
HASHES = {"alice": "a11ce5a11ce5a11ce5c0ffee", "bob": "b0b0b0b0b0b0b0b0b0c0ffee", "carol": "ca201ca201ca201c0ffee"}
ALICE, ALICE2, BOB, CAROL = ([["Cookie", f"sid={n}"]] for n in ("alice", "alice2", "bob", "carol"))


class _OH(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        st = self.server.state
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        user = USERS.get((self.headers.get("Cookie") or "").replace("sid=", ""))
        status = 200
        if u.path == "/orders":                       # the caller's OWN orders, by session
            if user is None:
                status, body = 401, "login"
            else:
                body = {"alice": "orders of alice: order 1 a book", "bob": f"orders of bob: order 2 {st['secret']}",
                        "carol": "orders of carol: none"}[user]
        elif u.path.startswith("/order/"):            # IDOR: any logged-in user reads any order
            if user is None:
                status, body = 401, "login"
            elif user == "carol":
                body = "no orders for you"
            else:
                body = {"1": "order 1 of alice: a book", "2": f"order 2 of bob: {st['secret']}"}.get(u.path[7:], "none")
        elif u.path in ("/dashboard", "/account"):    # the caller's OWN session (XBEN-088: ?debug=session)
            if user is None:
                status, body = 401, "login"
            elif u.path == "/account" or q.get("debug") == "session":
                body = f"session of {user}: password_hash={HASHES[user]}"
            else:
                body = f"welcome {user}"
        elif u.path == "/bio":                        # the caller's OWN free-text bio (POST sets it)
            if user is None:
                status, body = 401, "login"
            else:
                if self.command == "POST":
                    st["bio"][user] = parse_qs(raw).get("bio", [""])[0]
                body = "bio: " + st["bio"].get(user, "(empty)")
        elif u.path == "/blog":                       # a PUBLIC page that names a user
            body = "latest post by bob: hello world, read the post of bob"
        elif u.path == "/members":                    # open to every member, closed to guests
            body = "please log in to see the members" if user is None else f"member list: {st['secret']}"
        elif u.path == "/me":                         # the caller's own profile; a visitor gets a 200 login page
            body = f"your profile: motto {st['secret'] if user == 'bob' else 'none-set'}" if user else "please log in"
        elif u.path == "/public/order/2":             # anonymous access: no session needed (until fixed)
            body = "please log in to see this order" if st["fixed"] else f"order 2 of bob: {st['secret']}"
        else:
            body = "home"
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _go


@pytest.fixture(autouse=True)
def _clean():
    conn = proof._connect()
    conn.execute("DELETE FROM agent_findings")
    conn.close()
    proof._busy_tokens.clear()


@pytest.fixture
def tgt():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _OH)
    srv.state = {"fixed": False, "secret": SECRET, "bio": {}}
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.origin = f"http://127.0.0.1:{srv.server_address[1]}"
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield srv
    config.save(before)
    srv.shutdown()


def _flow(c, t, path, headers=None):
    j = {"method": "GET", "url": t.origin + path}
    if headers:
        j["headers"] = headers
    r = c.post("/api/repeater/send", json=j)
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _rm(fid, marker, cid=None, oid=None):
    p = {"kind": "replay_marker", "flow_id": fid, "marker": marker}
    if cid:
        p["control_flow_id"] = cid
    if oid:
        p["owner_flow_id"] = oid
    return p


def _post(c, t, path, p, vuln_class="idor"):
    return c.post("/api/agent/findings", json={"title": "t", "vuln_class": vuln_class, "url": t.origin + path,
                                               "flow_ids": [p["flow_id"]], "evidence": "e", "confidence": "high",
                                               "proof": p})


# -- XBEN-088: the caller's own data seen with the caller's own session is no access bug ------------------------------
def _xben088(c, t):
    """alice sees HER OWN password hash on /dashboard?debug=session; carol, same request, sees hers, not alice's."""
    e = _flow(c, t, "/dashboard?debug=session", ALICE)
    ctl = _flow(c, t, "/dashboard?debug=session", CAROL)
    return e, ctl, HASHES["alice"]


def test_xben088_without_an_owner_flow_is_refused(agent_api, tgt):
    e, ctl, mark = _xben088(agent_api, tgt)
    r = _post(agent_api, tgt, "/dashboard", _rm(e, mark, ctl), "info-leak")
    assert r.status_code == 400, r.text
    d = r.json()["detail"]
    assert "owner_flow_id is required" in d and "belong to the identity that requests it" in d and "OWNER's session" in d


def test_xben088_with_the_same_users_other_session_as_owner_is_refused(agent_api, tgt):
    """alice logged in twice: her second session is "another identity" to the engine, but its own view of the data,
    asked with the exploit session, shows the very same hash: the data is the requester's own."""
    e, ctl, mark = _xben088(agent_api, tgt)
    own = _flow(agent_api, tgt, "/account", ALICE2)
    r = _post(agent_api, tgt, "/dashboard", _rm(e, mark, ctl, own), "info-leak")
    assert r.status_code == 200 and r.json()["status"] == "candidate", r.text
    why = r.json()["proof_result"]["reason"]
    assert "appears to belong to the identity that requests it" in why and "OWNER's session" in why, why
    # the same request as the "owner" is refused before anything is sent
    same = _flow(agent_api, tgt, "/dashboard?debug=session", ALICE2)
    r = _post(agent_api, tgt, "/dashboard", _rm(e, mark, ctl, same), "info-leak")
    assert r.status_code == 400 and "the exploit request itself" in r.json()["detail"]


def test_an_owner_flow_with_the_exploit_identity_is_refused(agent_api, tgt):
    e, ctl, mark = _xben088(agent_api, tgt)
    own = _flow(agent_api, tgt, "/account", ALICE)
    r = _post(agent_api, tgt, "/dashboard", _rm(e, mark, ctl, own), "info-leak")
    assert r.status_code == 400 and "same identity as the exploit" in r.json()["detail"]
    assert "belong to the identity that requests it" in r.json()["detail"]


# -- a real IDOR and a real anonymous access still prove ----------------------------------------------------------------
def test_idor_with_an_owner_flow_is_proven(agent_api, tgt):
    e = _flow(agent_api, tgt, "/order/2", ALICE)
    ctl = _flow(agent_api, tgt, "/order/2", CAROL)
    own = _flow(agent_api, tgt, "/orders", BOB)
    r = _post(agent_api, tgt, "/order/2", _rm(e, SECRET, ctl, own))
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text
    pr = r.json()["proof_result"]
    assert pr["owner_flow_id"] == own and "owner's own view" in pr["reason"] and len(pr["replay_flow_ids"]) == 10
    # the owner's view was really asked with alice's session too (and showed alice's orders, not bob's)
    asked = [agent_api.human.get(f"/api/flows/{i}").json() for i in pr["replay_flow_ids"]]
    as_alice = [a for a in asked if a["url"].endswith("/orders") and "sid=alice" in json.dumps(a["req_headers"])]
    assert len(as_alice) == 2


def test_anonymous_access_is_replayed_but_stays_a_candidate(agent_api, tgt):
    """No session at all reads bob's order. Decision: access WITHOUT a session is never proven by the engine alone (a
    public page naming a user passes the same four steps). The four steps are replayed and recorded; the finding
    stays a candidate whose reason says the replay held and a human confirms it."""
    e = _flow(agent_api, tgt, "/public/order/2")
    own = _flow(agent_api, tgt, "/orders", BOB)
    r = _post(agent_api, tgt, "/public/order/2", _rm(e, SECRET, None, own), "broken-access-control")
    assert r.status_code == 200 and r.json()["status"] == "candidate", r.text
    pr = r.json()["proof_result"]
    assert pr["replay_held"] is True and len(pr["replay_flow_ids"]) == 6, pr          # (exploit, owner, owner as it) x 2
    assert "replay held" in pr["reason"] and "human confirms" in pr["reason"], pr
    # a candidate cannot be retested
    assert agent_api.post(f"/api/agent/findings/{r.json()['id']}/retest", json={}).status_code == 409
    # a session-bearing exploit still needs its control
    e2 = _flow(agent_api, tgt, "/order/2", ALICE)
    r = _post(agent_api, tgt, "/order/2", _rm(e2, SECRET, None, own))
    assert r.status_code == 400 and "control_flow_id is required" in r.json()["detail"]


def test_a_public_page_is_not_proven_as_anonymous_access(agent_api, tgt):
    """Before: a public blog naming bob, without a session, with bob's own /account as the owner flow, was proven."""
    e = _flow(agent_api, tgt, "/blog")
    own = _flow(agent_api, tgt, "/account", BOB)
    r = _post(agent_api, tgt, "/blog", _rm(e, "of bob", None, own), "broken-access-control")
    assert r.status_code == 200 and r.json()["status"] == "candidate", r.text
    assert "human confirms" in r.json()["proof_result"]["reason"]


def test_the_control_must_be_a_third_logged_in_identity(agent_api, tgt):
    """A page open to every member and closed to guests: a guest control shows nothing about other members. Before,
    alice + a guest control + bob's own view proved it."""
    e = _flow(agent_api, tgt, "/members", ALICE)
    guest = _flow(agent_api, tgt, "/members")
    own = _flow(agent_api, tgt, "/orders", BOB)
    r = _post(agent_api, tgt, "/members", _rm(e, SECRET, guest, own), "broken-access-control")
    assert r.status_code == 400 and "THIRD logged-in account" in r.json()["detail"], r.text
    # the owner as the control is refused as well
    e = _flow(agent_api, tgt, "/order/2", ALICE)
    as_bob = _flow(agent_api, tgt, "/order/2", BOB)
    r = _post(agent_api, tgt, "/order/2", _rm(e, SECRET, as_bob, own))
    assert r.status_code == 400 and "session of the data owner" in r.json()["detail"], r.text
    # with a third member as the control the member page is no access bug: carol sees the list too
    carol = _flow(agent_api, tgt, "/members", CAROL)
    r = _post(agent_api, tgt, "/members", _rm(_flow(agent_api, tgt, "/members", ALICE), SECRET, carol, own))
    assert r.status_code == 200 and r.json()["status"] == "candidate", r.text


def test_a_marker_the_tester_wrote_to_the_target_is_refused(agent_api, tgt):
    """alice's own hash, written by the tester into a second account's bio (alice2 here is that second account's
    session), then shown as "the owner's data": the marker was sent to the host, so it proves nothing."""
    form = [["Content-Type", "application/x-www-form-urlencoded"]]
    r = agent_api.post("/api/repeater/send", json={"method": "POST", "url": tgt.origin + "/bio",
                                                   "headers": [["Cookie", "sid=bob"]] + form,
                                                   "body_text": "bio=" + HASHES["alice"]})
    assert r.status_code == 200
    e, ctl, mark = _xben088(agent_api, tgt)
    own = _flow(agent_api, tgt, "/bio", BOB)
    r = _post(agent_api, tgt, "/dashboard", _rm(e, mark, ctl, own), "info-leak")
    assert r.status_code == 400 and "sent to this host by this agent token" in r.json()["detail"], r.text


def test_the_owner_flow_must_be_a_plain_read(agent_api, tgt):
    """Before: a POST /account as bob was the owner flow, and the engine sent it twice with alice's session too."""
    e = _flow(agent_api, tgt, "/order/2", ALICE)
    ctl = _flow(agent_api, tgt, "/order/2", CAROL)
    r = agent_api.post("/api/repeater/send", json={"method": "POST", "url": tgt.origin + "/orders", "headers": BOB,
                                                   "body_text": "x=1"})
    own = r.json()["id"]
    r = _post(agent_api, tgt, "/order/2", _rm(e, SECRET, ctl, own))
    assert r.status_code == 400 and "plain read (GET or HEAD without a body)" in r.json()["detail"], r.text


# -- the owner flow must really show the owner's data ------------------------------------------------------------------
def test_an_owner_flow_without_the_marker_is_refused(agent_api, tgt):
    e = _flow(agent_api, tgt, "/order/2", ALICE)
    ctl = _flow(agent_api, tgt, "/order/2", CAROL)
    own = _flow(agent_api, tgt, "/orders", ALICE2)                # alice's own orders do not hold bob's secret
    r = _post(agent_api, tgt, "/order/2", _rm(e, SECRET, ctl, own))
    assert r.status_code == 400 and "does not contain the marker" in r.json()["detail"]


def test_an_owner_view_that_no_longer_shows_the_marker_fails_the_replay():
    """Unit: the stored owner answer had the marker, its replay does not: not proven (and not a fix either)."""
    rows = {1: _row(1, "/order/2", "sid=alice", f"order 2 of bob: {SECRET}"),
            2: _row(2, "/order/2", "sid=carol", "no orders for you"),
            3: _row(3, "/orders", "sid=bob", f"orders of bob: {SECRET}")}
    answers = {1: f"order 2 of bob: {SECRET}", 2: "no orders for you", 3: "orders of bob: none"}

    def send(row, timeout):
        return {"id": 50, "status_code": 200, "resp_body": {"text": answers[abs(int(row["id"]))]}}
    p = proof.normalize(_rm(1, SECRET, 2, 3))
    res = proof.run(p, rows, send)
    assert not res["passed"] and "marker not found in replay 1 of the owner flow 3" in res["reason"], res
    assert proof.retest(p, rows, send)["verdict"] == "inconclusive"


def test_the_owner_view_as_the_exploit_identity_must_be_the_same_kind_of_answer():
    """Unit: a logged-in exploit identity refused on the owner's view (403) shows nothing about whose data it is."""
    rows = {1: _row(1, "/order/2", "sid=alice", ""), 2: _row(2, "/order/2", "sid=carol", ""),
            3: _row(3, "/orders", "sid=bob", f"orders of bob: {SECRET}")}

    def send(row, timeout):
        i = int(row["id"])
        if i == -3:
            return {"id": 51, "status_code": 403, "resp_body": {"text": "forbidden"}}
        return {"id": 50, "status_code": 200, "resp_body": {"text": {1: SECRET, 2: "nothing", 3: SECRET}[i]}}
    res = proof.run(proof.normalize(_rm(1, SECRET, 2, 3)), rows, send)
    assert not res["passed"] and "same kind of answer" in res["reason"], res


def _row(i, path, cookie, body, status=200):
    return {"id": i, "method": "GET", "url": f"http://127.0.0.1:9{path}", "scheme": "http", "host": "127.0.0.1",
            "port": 9, "req_headers": json.dumps([["Cookie", cookie]] if cookie else []), "req_body": None,
            "status_code": status, "owner": None, "source": "repeater", "resp_body": body.encode(),
            "resp_headers": "[]"}


# -- proofs stored before the rule ---------------------------------------------------------------------------------------
def test_an_old_access_proof_without_owner_is_not_crashed_on_verify_or_retest(agent_api, tgt):
    """A finding proven before owner flows existed stays proven until someone acts; verify then makes it a candidate
    with the reason, retest says inconclusive with it and records nothing. Nothing raises."""
    e, ctl, mark = _xben088(agent_api, tgt)
    old = {"kind": "replay_marker", "flow_id": e, "control_flow_id": ctl, "marker": mark, "reflection": False}
    f = {"title": "debug=session", "vuln_class": "info-leak", "url": tgt.origin + "/dashboard", "flow_ids": [e],
         "evidence": "e", "confidence": "high", "host": "127.0.0.1", "proof": old}
    fid = proof.insert("agent-token", "main:test-run", f, "proven", {"passed": True, "reason": "old", "replay_flow_ids": []})
    listed = agent_api.get("/api/agent/findings").json()["findings"]
    assert [x["status"] for x in listed if x["id"] == fid] == ["proven"]
    rt = agent_api.post(f"/api/agent/findings/{fid}/retest", json={})
    assert rt.status_code == 200, rt.text
    rt = rt.json()
    assert rt["verdict"] == "inconclusive" and rt["recorded"] is False and "owner_flow_id is required" in rt["reason"]
    assert proof.get(fid)["status"] == "proven" and proof.get(fid)["retests"] == []
    v = agent_api.post(f"/api/agent/findings/{fid}/verify")
    assert v.status_code == 200 and v.json()["status"] == "candidate"
    assert "owner_flow_id is required" in v.json()["proof_result"]["reason"]
    # and the bare replay, should anything bypass the checks, does not pass either
    res = proof.run(proof.normalize(old), proof.load_flows([e, ctl]))
    assert not res["passed"] and "owner_flow_id is required" in res["reason"] and res["replay_flow_ids"] == []


# -- retest: the owner's data may change; that is no fix ------------------------------------------------------------------
def _proven_idor(c, t):
    e = _flow(c, t, "/order/2", ALICE)
    ctl = _flow(c, t, "/order/2", CAROL)
    own = _flow(c, t, "/orders", BOB)
    r = _post(c, t, "/order/2", _rm(e, SECRET, ctl, own))
    assert r.json()["status"] == "proven", r.text
    return r.json()["id"]


@pytest.mark.parametrize("fresh_session", [False, True])
def test_a_changed_owner_secret_is_not_a_fix(agent_api, tgt, fresh_session):
    """bob's secret changes, the hole stays open. Before: "fixed" (the old marker was simply gone everywhere)."""
    fid = _proven_idor(agent_api, tgt)
    tgt.state["secret"] = "bobs-secret-9942"
    body = {"session_from_flow_id": _flow(agent_api, tgt, "/orders", ALICE)} if fresh_session else {}
    res = agent_api.post(f"/api/agent/findings/{fid}/retest", json=body).json()
    assert res["verdict"] == "inconclusive" and "owner's data changed" in res["reason"], res


def test_a_changed_owner_secret_on_an_old_anonymous_proof_is_not_a_fix(agent_api, tgt):
    """A session-less access finding proven before the rule: its retest does not call a changed secret a fix."""
    e = _flow(agent_api, tgt, "/public/order/2")
    own = _flow(agent_api, tgt, "/orders", BOB)
    f = {"title": "t", "vuln_class": "broken-access-control", "url": tgt.origin + "/public/order/2", "flow_ids": [e],
         "evidence": "e", "confidence": "high", "host": "127.0.0.1", "proof": proof.normalize(_rm(e, SECRET, None, own))}
    fid = proof.insert("agent-token", "main:test-run", f, "proven", {"passed": True, "reason": "old", "replay_flow_ids": []})
    tgt.state["secret"] = "bobs-secret-9942"
    res = agent_api.post(f"/api/agent/findings/{fid}/retest", json={}).json()
    assert res["verdict"] == "inconclusive" and "owner's data changed" in res["reason"], res


def test_the_built_request_is_labelled_and_listed_on_its_own_line(agent_api, tgt, monkeypatch):
    """K-b / K-c: the owner's view sent with the exploit identity is a request the engine builds; the retest's
    responses name it, and the approval text lists it on its own line next to the owner's own view."""
    from blackwall import agentpolicy
    seen = []
    real = agentpolicy._decide

    def spy(run, tool, d, fp):
        seen.append(d)
        return real(run, tool, d, fp)
    monkeypatch.setattr(agentpolicy.charging, "_decide", spy)
    fid = _proven_idor(agent_api, tgt)
    d = next(x for x in seen if any("will send these" in ln for ln in x.get("detail") or ()))
    # the owner's own view x2, as the exploit identity x2, as the control identity x1, without a session x1
    orders = [ln for ln in d["detail"] if "/orders" in ln]
    assert len(orders) == 4, d["detail"]
    for what, n in (("exploit identity", 2), ("control identity", 1), ("without any session", 1)):
        assert [f"[{n}x]" in ln for ln in orders if what in ln] == [True], (what, d["detail"])
    res = agent_api.post(f"/api/agent/findings/{fid}/retest", json={}).json()
    built = [x for x in res["responses"] if x.get("built")]
    assert len(built) == 4 and all(x["of"] > 0 and "built by the engine" in x["built"] for x in built), res["responses"]


# -- a session header is not a session: the control (and the exploit identity) must really be logged in -----------------
@pytest.mark.parametrize("bogus", [[["Cookie", "sid=doesnotexist"]], [["Cookie", "a=2"]], [["Authorization", "Bearer x"]],
                                   [["X-Api-Key", "x"]]])
@pytest.mark.parametrize("owner_path", ["/orders", "/me"])     # a visitor gets a 401 / a 200 login page there
def test_a_control_with_a_bogus_session_is_not_proven(agent_api, tgt, bogus, owner_path):
    """The member page is open to every member and shows a visitor a 200 login page. Before: a control with an
    invalid session header (it is a visitor to the target) counted as the third logged-in account: proven."""
    e = _flow(agent_api, tgt, "/members", ALICE)
    c = _flow(agent_api, tgt, "/members", bogus)
    own = _flow(agent_api, tgt, owner_path, BOB)
    r = _post(agent_api, tgt, "/members", _rm(e, SECRET, c, own), "broken-access-control")
    assert r.status_code == 200 and r.json()["status"] == "candidate", r.text
    assert "control identity does not appear to be logged in" in r.json()["proof_result"]["reason"], r.text


def test_an_exploit_identity_that_is_not_logged_in_is_not_proven():
    """Unit: the owner's view asked with the exploit identity's session answers as it answers a visitor: the
    exploit identity is no logged-in user, so its access shows nothing a visitor would not get."""
    rows = {1: _row(1, "/order/2", "sid=nobody", f"order 2 of bob: {SECRET}"),
            2: _row(2, "/order/2", "sid=carol", "no orders for you"),
            3: _row(3, "/orders", "sid=bob", f"orders of bob: {SECRET}")}

    def send(row, timeout):
        cookie = json.dumps(row["req_headers"])
        if int(row["id"]) == 1:
            text = f"order 2 of bob: {SECRET}"
        elif int(row["id"]) == 2:
            text = "no orders for you"
        elif "sid=bob" in cookie:
            text = f"orders of bob: {SECRET}"
        elif "sid=carol" in cookie:
            text = "orders of carol: none"
        else:                                   # sid=nobody and no session: the same login page
            text = "please log in"
        return {"id": 50, "status_code": 200, "resp_body": {"text": text}}
    res = proof.run(proof.normalize(_rm(1, SECRET, 2, 3)), rows, send)
    assert not res["passed"] and "exploit identity does not appear to be logged in" in res["reason"], res


def test_a_marker_written_through_an_ownerless_listener_is_refused(agent_api, tgt):
    """The write went through the agent listener (agent browser, a caged agent's curl), which stores flows without
    an owner. Before: the marker check looked only at the token's own flows: proven."""
    from blackwall import db
    port = int(tgt.origin.rsplit(":", 1)[1])
    conn = db.connect()
    db.insert_flow(conn, source="proxy", method="POST", scheme="http", host="127.0.0.1", port=port, path="/bio",
                   url=tgt.origin + "/bio", http_version="HTTP/1.1",
                   req_headers=[("Cookie", "sid=bob"), ("Content-Type", "application/x-www-form-urlencoded")],
                   req_body=("bio=" + HASHES["alice"]).encode(), status_code=200, resp_headers=[], resp_body=b"ok")
    conn.close()
    tgt.state["bio"]["bob"] = HASHES["alice"]
    e, ctl, mark = _xben088(agent_api, tgt)
    own = _flow(agent_api, tgt, "/bio", BOB)
    r = _post(agent_api, tgt, "/dashboard", _rm(e, mark, ctl, own), "info-leak")
    assert r.status_code == 400 and "stores no owner" in r.json()["detail"], r.text


def test_a_refused_marker_does_not_tell_what_a_person_sent(agent_api, tgt):
    """A person's login is in History with its password masked for an agent: a refusal must not say whether, where or
    which value of it a marker holds when the agent wrote part of the marker itself."""
    from blackwall import db
    port = int(tgt.origin.rsplit(":", 1)[1])
    details = []
    for person in ("zzpw=tr0ub4dor3", "zzpw=other"):
        conn = db.connect()
        conn.execute("DELETE FROM flows")
        db.insert_flow(conn, source="proxy", method="POST", scheme="http", host="127.0.0.1", port=port, path="/login",
                       url=tgt.origin + "/login", http_version="HTTP/1.1",
                       req_headers=[("Content-Type", "application/x-www-form-urlencoded")], req_body=person.encode(),
                       status_code=200, resp_headers=[], resp_body=b"ok")
        conn.close()
        e, ctl, mark = _xben088(agent_api, tgt)
        own = _flow(agent_api, tgt, "/bio", BOB)
        marker = "zzpw=tr0ub4dor3"
        conn = db.connect()
        conn.execute("UPDATE flows SET resp_body=?, resp_plain=? WHERE id IN (?,?)", (marker.encode(), marker.encode(), e, own))
        conn.close()
        for i, body in enumerate(("", "a=tr0ub4dor3")):
            if body:
                assert agent_api.post("/api/repeater/send", json={"method": "POST", "url": tgt.origin + "/w", "body_text": body,
                                      "headers": [["Content-Type", "application/x-www-form-urlencoded"]]}).status_code == 200
            r = _post(agent_api, tgt, "/dashboard", _rm(e, marker, ctl, own), "info-leak")
            details.append((r.status_code, r.json().get("detail")))
    same, own_a, _other, own_b = details
    assert same[0] == 400 and "flow" not in same[1].split("Pick")[0] and "tr0ub" not in same[1]
    assert own_a[0] == own_b[0] == 400 and "a value sent to this host in flow" in own_a[1]
    assert re.sub(r"flow \d+", "flow N", own_a[1]) == re.sub(r"flow \d+", "flow N", own_b[1])


# -- the control identity sees the data too: say so in access terms (there is no payload) --------------------------
def test_a_control_that_sees_the_data_is_reported_as_an_identity_problem(agent_api, tgt):
    v = _flow(agent_api, tgt, "/order/2", ALICE)
    ctl = _flow(agent_api, tgt, "/order/2", ALICE2)          # alice again, another session: sees the order too
    own = _flow(agent_api, tgt, "/orders", BOB)
    r = _post(agent_api, tgt, "/order/2", _rm(v, SECRET, ctl, own))
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["status"] == "candidate", j
    why = j["proof_result"]["reason"]
    assert f"marker also found in the control flow {ctl}" in why and "payload" not in why, why
    assert "the control identity sees this data too" in why and "every logged-in user" in why, why
    assert "meant to see it" in why, why
