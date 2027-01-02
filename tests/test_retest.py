"""Retest of a proven finding (proof.retest, POST /api/agent/findings/{id}/retest, MCP retest_finding).

The engine replays the stored proof after a fix and says still_vulnerable / fixed / inconclusive. The quality bar:
a target that cannot be reached, a stale session, a server error, a refusal or a half-gone result is never "fixed";
the finding's own status and proof result are never touched; the retest history travels with the finding."""
from __future__ import annotations

import asyncio
import functools
import html
import json
import re
import sqlite3
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from blackwall import config, db, project, proof

pytestmark = pytest.mark.usefixtures("changes_allowed")

SECRET = "bobs-secret-7731"
LOGIN = "<html><body>Please log in to continue. <form>user / password</form></body></html>"
MARK = "role: administrator"
USERS = {"alice": "alice", "alice2": "alice", "bob": "bob", "carol": "carol"}  # session id -> user (alice2: alice again)


def _state():
    return {"fixed": False, "error": False, "valid": {"alice", "bob", "carol"}, "admin": False}


class _RH(BaseHTTPRequestHandler):
    """A target whose bugs can be fixed (``state['fixed']``), whose sessions can expire (``state['valid']``) and
    which can break (``state['error']``: every answer is a 500)."""
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        st = self.server.state
        u = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        q = {k: v[0] for k, v in parse_qs(u.query).items()} | {k: v[0] for k, v in parse_qs(raw.decode()).items()}
        sid = (self.headers.get("Cookie") or "").replace("sid=", "")
        user = USERS.get(sid) if sid in st["valid"] else None
        status, body = 200, ""
        if st["error"]:
            status, body = 500, "internal error"
        elif st.get("soft") and (user is None or u.path == "/o"):     # 200 login / WAF page instead of an error
            body = LOGIN
        elif u.path == "/orders":                     # the caller's own orders by session (the owner's own view)
            if user is None:
                status, body = 401, "login"
            else:
                body = {"alice": "orders of alice: order 1", "bob": f"orders of bob: order 2 {SECRET}",
                        "carol": "orders of carol: none"}[user]
        elif u.path.startswith("/order/"):            # IDOR: any logged-in user reads any order (until fixed)
            n = u.path.rsplit("/", 1)[1]
            if user is None:
                status, body = 401, "login"
            elif user == "carol":
                body = "no orders for you"
            elif n == "2" and not st["fixed"]:
                body = f"order 2 of bob: {SECRET}"
            else:
                body = "order 1 of alice: a book" if n == "1" else "no such order"
        elif u.path == "/m":                          # reflected XSS (fixed: encoded)
            v = q.get("q", "")
            body = f"hello {html.escape(v) if st['fixed'] else v} end"
        elif u.path == "/bool":                       # boolean-based injection (fixed: the condition is ignored)
            conds = re.findall(r"AND (\d+)\s*(=|<|>)\s*(\d+)", q.get("q", ""))       # the target evaluates them
            body = ("no results" if not st["fixed"] and any(not {"=": a == b, "<": int(a) < int(b), ">": int(a) > int(b)}[op] for a, op, b in conds)
                    else "results: " + "r" * 600)
        elif u.path == "/t":                          # time-based injection (fixed: no sleep)
            m = re.search(r"SLEEP\((\d+)\)", q.get("q", ""))
            if m and not st["fixed"]:
                time.sleep(float(m.group(1)))
            body = "ok"
        elif u.path == "/o":                          # OAST: the callback is faked by the test
            body = "ok"
        elif u.path == "/profile/reset" and user:
            st["admin"] = False
            body = "reset"
        elif u.path == "/profile" and user:            # mass assignment (fixed: is_admin ignored)
            if self.command == "POST":
                if q.get("is_admin") == "1" and not st["fixed"]:
                    st["admin"] = True
                body = "saved"
            else:
                body = "profile of alice" + (f" {MARK}" if st["admin"] else "")
        elif user is None and u.path == "/profile":
            status, body = 401, "login"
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
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _RH)
    srv.state = _state()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.origin = f"http://127.0.0.1:{srv.server_address[1]}"
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    srv.up = True
    yield srv
    config.save(before)
    if srv.up:
        srv.shutdown()


ALICE, ALICE2, BOB, CAROL = ([["Cookie", f"sid={n}"]] for n in ("alice", "alice2", "bob", "carol"))
FORM = [["Content-Type", "application/x-www-form-urlencoded"]]


def _flow(client, t, path, method="GET", headers=None, body=None):
    j = {"method": method, "url": t.origin + path}
    if headers:
        j["headers"] = headers
    if body is not None:
        j["body_text"] = body
    r = client.post("/api/repeater/send", json=j)
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _record(client, t, flows, p, path, vuln_class="idor"):
    r = client.post("/api/agent/findings", json={"title": "t", "vuln_class": vuln_class, "url": t.origin + path,
                                                 "flow_ids": flows, "evidence": "e", "confidence": "high", "proof": p})
    assert r.status_code == 200, r.text
    return r.json()


def _idor(c, t):
    v = _flow(c, t, "/order/2", headers=ALICE)
    ctl = _flow(c, t, "/order/2", headers=CAROL)
    own = _flow(c, t, "/orders", headers=BOB)                 # bob's own view of his order: the owner flow
    r = _record(c, t, [v], {"kind": "replay_marker", "flow_id": v, "control_flow_id": ctl, "marker": SECRET,
                            "owner_flow_id": own}, "/order/2")
    assert r["status"] == "proven", r
    return r["id"]


def _retest(c, fid, expect=200, **body):
    r = c.post(f"/api/agent/findings/{fid}/retest", json=body)
    assert r.status_code == expect, r.text
    return r.json()


def _used(c):
    return c.get("/api/agent/status").json()["requests"]["used"]


def _flow_count():
    conn = db.connect()
    try:
        return conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0]
    finally:
        conn.close()


# -- verdicts -----------------------------------------------------------------------------------------------------
def test_still_vulnerable_then_fixed_and_the_proof_stays_proven(agent_api, tgt):
    fid = _idor(agent_api, tgt)
    before = proof.get(fid)
    r = _retest(agent_api, fid)
    assert r["verdict"] == "still_vulnerable" and r["status"] == "proven" and r["recorded"] is True
    # 10 replays: round 1 also asks the owner's view as the control and without a session (the visitor: 401)
    codes = [x["status"] for x in r["responses"]]
    assert len(r["replay_flow_ids"]) == 10 and codes.count(200) == 9 and codes[5] == 401, codes
    tgt.state["fixed"] = True
    r = _retest(agent_api.human, fid)          # an access proof of a logged-in identity has no witness on its own
    assert r["verdict"] == "inconclusive" and "witness" in r["reason"] and "session_from_flow_id" in r["reason"], r
    fresh = _flow(agent_api, tgt, "/order/1", headers=ALICE)   # alice's own page, made now: the witness
    r = _retest(agent_api, fid, session_from_flow_id=fresh)
    assert r["verdict"] == "fixed", r
    assert "2 replays" in r["reason"] and "does not mean the vulnerability class is closed" in r["reason"]
    assert f"flow {fresh}" in r["reason"] and "same user" in r["reason"]
    # the exploit, seen twice without the marker, the owner's own view (still showing it: the data did not change)
    # and the witness, with its session and without
    assert len(r["replay_flow_ids"]) == 5
    r = _retest(agent_api.human, fid, session_from_flow_id=fresh)   # a human retests too
    assert r["verdict"] == "fixed" and r["by"] == "human"
    after = proof.get(fid)
    for k in ("status", "proof", "proof_result", "created_at", "updated_at", "flow_ids", "title"):
        assert after[k] == before[k], k
    hist = after["retests"]
    assert [e["verdict"] for e in hist] == ["still_vulnerable", "inconclusive", "fixed", "fixed"]
    assert [e["by"] for e in hist] == ["agent", "human", "agent", "human"] and hist[0]["run"]
    assert all(e["at"] >= before["created_at"] and e["kind"] == "replay_marker" for e in hist)
    listed = agent_api.get("/api/agent/findings").json()["findings"][0]
    assert listed["status"] == "proven" and listed["retests"][-1]["verdict"] == "fixed"


def test_the_reason_a_human_reads_names_the_ui_not_the_agent_tool(agent_api, tgt):
    """No witness / a stale session: an agent is told session_from_flow_id + send_request; a human retesting from the
    Agent tab is told the UI way (a History flow number in the retest's flow # box), never send_request."""
    fid = _idor(agent_api, tgt)
    tgt.state["fixed"] = True
    agent = _retest(agent_api, fid)["reason"]
    assert "session_from_flow_id" in agent and "send_request" in agent
    human = _retest(agent_api.human, fid)["reason"]
    assert "witness" in human and "send_request" not in human and "pass session_from_flow_id" not in human
    assert "flow #" in human and "History" in human and "Open Browser" in human
    assert human.endswith("so the engine can replay it as the witness")
    from blackwall.web import agent_routes
    stale = agent_routes._for_human("the replay of flow 3 answered 401 (the proven request got 200): "
                                    + proof._NOTE_SESSION)
    assert "pass session_from_flow_id" not in stale and "flow #" in stale and "retest again" in stale


def test_unreachable_target_is_inconclusive(agent_api, tgt):
    fid = _idor(agent_api, tgt)
    tgt.shutdown()
    tgt.server_close()
    tgt.up = False
    r = _retest(agent_api, fid)
    assert r["verdict"] == "inconclusive" and "not reached" in r["reason"], r
    assert r["recorded"] is True and proof.get(fid)["status"] == "proven"


def test_server_error_is_inconclusive(agent_api, tgt):
    fid = _idor(agent_api, tgt)
    tgt.state["error"] = True
    r = _retest(agent_api, fid)
    assert r["verdict"] == "inconclusive" and "500" in r["reason"] and "not a fix" in r["reason"]


def test_stale_session_is_inconclusive_and_session_from_flow_id_fixes_it(agent_api, tgt):
    fid = _idor(agent_api, tgt)
    tgt.state["valid"] = {"alice2", "bob", "carol"}           # alice's old session expired; she logged in again
    r = _retest(agent_api, fid)
    assert r["verdict"] == "inconclusive" and "401" in r["reason"] and "session_from_flow_id" in r["reason"], r
    fresh = _flow(agent_api, tgt, "/order/1", headers=ALICE2)
    r = _retest(agent_api, fid, session_from_flow_id=fresh)
    assert r["verdict"] == "still_vulnerable", r
    assert r["session_from_flow_id"] == fresh and r["session_headers"] == ["cookie"]
    tgt.state["fixed"] = True
    r = _retest(agent_api, fid, session_from_flow_id=fresh)
    assert r["verdict"] == "fixed", r
    # the "rests on the same user" note travels with the verdict: the answer, the listing the Agent tab draws its
    # Retest column from (the cell's title is the newest retest's reason) and MCP list_findings' last_retest
    note = f"rests on flow {fresh} (session_from_flow_id) belonging to the same user"
    assert note in r["reason"]
    listing = agent_api.get("/api/agent/findings").json()
    (row,) = [f for f in listing["findings"] if f["id"] == fid]
    assert note in row["retests"][-1]["reason"]
    from blackwall import mcp_server as m
    from blackwall.mcp_tools import engine as mcp_engine
    import contextlib
    import pathlib
    old_client = mcp_engine._client
    mcp_engine._client = lambda: contextlib.nullcontext(agent_api)
    try:
        (mrow,) = [f for f in m.list_findings()["findings"] if f["id"] == fid]
    finally:
        mcp_engine._client = old_client
    assert mrow["last_retest"]["verdict"] == "fixed" and note in mrow["last_retest"]["reason"]
    js = (pathlib.Path(proof.__file__).parent.parent / "web" / "static" / "app.js").read_text("utf-8")
    assert "const last = (f.retests || []).slice(-1)[0];" in js and "v.title = last.reason" in js
    # the session value is in no output: not the answer, not the listing, not the stored history, not the audit
    audit = agent_api.human.get("/api/agent/audit").json()
    for text in (json.dumps(r), json.dumps(listing), json.dumps(proof.get(fid)["retests"]), json.dumps(audit)):
        assert "alice2" not in text
    # the replays really carried the fresh session and the data owner kept its own identity
    hdrs = [json.dumps(agent_api.human.get(f"/api/flows/{i}").json()["req_headers"]) for i in r["replay_flow_ids"]]
    # (the last one is the witness asked without any session)
    assert "sid=" not in hdrs.pop()
    assert all(("sid=alice2" in h) != ("sid=bob" in h) for h in hdrs) and sum("sid=bob" in h for h in hdrs) == 1


def test_session_from_flow_id_must_be_on_the_findings_origin_and_carry_a_session(agent_api, tgt):
    fid = _idor(agent_api, tgt)
    other = ThreadingHTTPServer(("127.0.0.1", 0), _RH)
    other.state = _state()
    threading.Thread(target=other.serve_forever, daemon=True).start()
    try:
        other.origin = f"http://127.0.0.1:{other.server_address[1]}"
        elsewhere = _flow(agent_api, other, "/order/1", headers=ALICE)
        r = agent_api.post(f"/api/agent/findings/{fid}/retest", json={"session_from_flow_id": elsewhere})
        assert r.status_code == 400 and "another origin" in r.json()["detail"]
    finally:
        other.shutdown()
    bare = _flow(agent_api, tgt, "/order/1")
    r = agent_api.post(f"/api/agent/findings/{fid}/retest", json={"session_from_flow_id": bare})
    assert r.status_code == 400 and "no Cookie" in r.json()["detail"]
    r = agent_api.post(f"/api/agent/findings/{fid}/retest", json={"session_from_flow_id": 999999})
    assert r.status_code == 404
    assert proof.get(fid)["retests"] == []


def test_a_fresh_session_that_is_refused_too_stays_inconclusive(agent_api, tgt):
    fid = _idor(agent_api, tgt)
    still_old = _flow(agent_api, tgt, "/order/1", headers=[["Cookie", "sid=expired-too"]])
    tgt.state["valid"] = {"carol"}
    r = _retest(agent_api, fid, session_from_flow_id=still_old)
    assert r["verdict"] == "inconclusive" and "even with the session of session_from_flow_id" in r["reason"]


# -- what may be retested, by whom, and what it costs ---------------------------------------------------------------
def test_candidate_and_false_positive_are_refused(agent_api, tgt):
    v = _flow(agent_api, tgt, "/order/2", headers=ALICE)
    r = _record(agent_api, tgt, [v], None, "/order/2")
    assert r["status"] == "candidate"
    res = agent_api.post(f"/api/agent/findings/{r['id']}/retest", json={})
    assert res.status_code == 409 and "prove it first" in res.json()["detail"]
    fid = _idor(agent_api, tgt)
    agent_api.human.post(f"/api/agent/findings/{fid}/status", json={"status": "false_positive"})
    res = agent_api.human.post(f"/api/agent/findings/{fid}/retest", json={})
    assert res.status_code == 409 and "false_positive" in res.json()["detail"]


def test_an_agent_retests_only_its_own_findings(agent_api, tgt):
    h = agent_api.human
    v = _flow(h, tgt, "/order/2", headers=ALICE)
    ctl = _flow(h, tgt, "/order/2", headers=CAROL)
    own = _flow(h, tgt, "/orders", headers=BOB)
    human = _record(h, tgt, [v], {"kind": "replay_marker", "flow_id": v, "control_flow_id": ctl, "marker": SECRET,
                                  "owner_flow_id": own}, "/order/2")
    assert human["status"] == "proven"
    assert agent_api.post(f"/api/agent/findings/{human['id']}/retest", json={}).status_code == 404
    tok = h.post("/api/agent/tokens", json={"label": "other"}).json()
    other = h.__class__(h.app, base_url="http://127.0.0.1:8000")
    other.headers["X-Blackwall-Token"] = tok["token"]
    mine = _idor(other, tgt)
    assert agent_api.post(f"/api/agent/findings/{mine}/retest", json={}).status_code == 404
    assert _retest(other, mine)["verdict"] == "still_vulnerable"
    assert _retest(h, human["id"])["verdict"] == "still_vulnerable"          # a human may retest any finding


def test_out_of_scope_host_is_refused_for_an_agent_and_sends_nothing(agent_api, tgt):
    fid = _idor(agent_api, tgt)
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["only.example"]))
    n, used = _flow_count(), _used(agent_api)
    r = _retest(agent_api, fid)
    assert r["verdict"] == "inconclusive" and "not in scope" in r["reason"] and r["recorded"] is False
    assert _flow_count() == n and _used(agent_api) == used and proof.get(fid)["retests"] == []


def test_budget_is_charged_up_front_and_refunded(agent_api, tgt):
    fid = _idor(agent_api, tgt)
    used = _used(agent_api)
    _retest(agent_api, fid)
    assert _used(agent_api) == used + 10                     # the ten replays of the proof
    tgt.state["fixed"] = True
    fresh = _flow(agent_api, tgt, "/order/1", headers=ALICE)
    used = _used(agent_api)
    _retest(agent_api, fid, session_from_flow_id=fresh)
    assert _used(agent_api) == used + 5     # 10 + 2 charged; 2 exploit replays, the owner, the witness with / without session
    rows = agent_api.human.get("/api/agent/audit").json()["audit"]
    rep = [a for a in rows if a["tool"] == "proof_replay" and a["path"].endswith("/retest")]
    assert rep and rep[0]["summary"]["retest"] == "fixed" and rep[0]["requests"] == 5
    assert any(a["tool"] == "retest_finding" for a in rows)


def test_budget_exhausted_refuses_and_records_nothing(agent_api, tgt):
    fid = _idor(agent_api, tgt)
    agent_api.human.post("/api/agent/policy", json={"budget": {"max_requests": _used(agent_api) + 1}})
    n = _flow_count()
    r = _retest(agent_api, fid)
    assert r["verdict"] == "inconclusive" and "budget" in r["reason"].lower() and r["recorded"] is False
    assert _flow_count() == n


def test_an_agent_may_retest_a_finding_three_times(agent_api, tgt):
    fid = _idor(agent_api, tgt)
    for _ in range(proof.MAX_RETESTS):
        _retest(agent_api, fid)
    r = agent_api.post(f"/api/agent/findings/{fid}/retest", json={})
    assert r.status_code == 429 and "human" in r.json()["detail"]
    assert _retest(agent_api.human, fid)["verdict"] == "still_vulnerable"


def test_state_change_retest_follows_the_approval_policy(agent_api, tgt):
    x = _flow(agent_api, tgt, "/profile", "POST", ALICE + FORM, "name=a&is_admin=1")
    k = _flow(agent_api, tgt, "/profile", "POST", ALICE + FORM, "name=a")
    chk = _flow(agent_api, tgt, "/profile", headers=ALICE)
    rs = _flow(agent_api, tgt, "/profile/reset", "POST", ALICE)
    p = {"kind": "state_change", "marker": MARK, "action_flow_id": x, "control_action_flow_id": k,
         "check_flow_id": chk, "reset_flow_id": rs}
    r = _record(agent_api, tgt, [x], p, "/profile", "mass-assignment")
    assert r["status"] == "proven", r
    agent_api.human.post("/api/agent/policy", json={"approval": {"unsafe_methods": "ask"}})
    n = _flow_count()
    res = _retest(agent_api, r["id"])
    assert res["verdict"] == "inconclusive" and "needs approval" in res["reason"] and res["recorded"] is False
    assert _flow_count() == n
    aid = re.search(r"approval (\w+)", res["reason"]).group(1)
    pend = agent_api.human.get("/api/agent/approvals").json()["approvals"]
    assert pend[0]["tool"] == "retest_finding" and "change state" in pend[0]["what"]
    agent_api.human.post(f"/api/agent/approvals/{aid}/approve")
    tgt.state["fixed"] = True
    res = _retest(agent_api, r["id"])
    assert res["verdict"] == "fixed", res
    assert "two reads" in res["reason"]


def test_state_change_without_reset_that_still_shows_its_change_is_inconclusive(agent_api, tgt):
    x = _flow(agent_api, tgt, "/profile", "POST", ALICE + FORM, "name=a&is_admin=1")
    k = _flow(agent_api, tgt, "/profile", "POST", ALICE + FORM, "name=a")
    chk = _flow(agent_api, tgt, "/profile", headers=ALICE)
    tgt.state["admin"] = False
    p = {"kind": "state_change", "marker": MARK, "action_flow_id": x, "control_action_flow_id": k,
         "check_flow_id": chk}
    r = _record(agent_api, tgt, [x], p, "/profile", "mass-assignment")
    assert r["status"] == "proven", r
    tgt.state["fixed"] = True                                 # fixed, but the admin flag the proof set is still there
    res = _retest(agent_api, r["id"])
    assert res["verdict"] == "inconclusive" and "state already changed" in res["reason"]


# -- the other proof kinds ------------------------------------------------------------------------------------------
def test_reflected_xss_fixed_by_encoding(agent_api, tgt):
    payload = "<script>zq17()</script>"
    xss = _flow(agent_api, tgt, "/m?q=" + payload)
    benign = _flow(agent_api, tgt, "/m?q=benign")
    r = _record(agent_api, tgt, [xss], {"kind": "replay_marker", "flow_id": xss, "control_flow_id": benign,
                                        "marker": payload, "reflection": True}, "/m", "xss")
    assert r["status"] == "proven", r
    assert _retest(agent_api, r["id"])["verdict"] == "still_vulnerable"
    tgt.state["fixed"] = True
    res = _retest(agent_api, r["id"])
    assert res["verdict"] == "fixed" and "verbatim" in res["reason"], res["reason"]


def _bool(c, t):
    q = lambda v: "/bool?q=" + v.replace(" ", "%20")       # noqa: E731
    o = _flow(c, t, q("a"))
    ts = [_flow(c, t, q("a AND 1=1")), _flow(c, t, q("a AND 2=2"))]
    fs = [_flow(c, t, q("a AND 1=2")), _flow(c, t, q("a AND 2=3"))]
    r = _record(c, t, [o], {"kind": "differential", "original_flow_id": o, "true_flow_ids": ts, "false_flow_ids": fs},
                "/bool", "sqli")
    assert r["status"] == "proven", r
    return r["id"]


def test_differential_still_vulnerable_then_fixed(agent_api, tgt):
    fid = _bool(agent_api, tgt)
    assert _retest(agent_api, fid)["verdict"] == "still_vulnerable"
    tgt.state["fixed"] = True
    res = _retest(agent_api, fid)
    assert res["verdict"] == "fixed" and len(res["replay_flow_ids"]) == 10


def test_timing_fixed_needs_every_payload_replay_undelayed(agent_api, tgt):
    q = lambda v: "/t?q=" + v                              # noqa: E731
    base, pay, dbl = _flow(agent_api, tgt, q("a")), _flow(agent_api, tgt, q("SLEEP(1)")), _flow(agent_api, tgt, q("SLEEP(2)"))
    r = _record(agent_api, tgt, [pay], {"kind": "timing", "flow_id": pay, "double_flow_id": dbl,
                                        "baseline_flow_id": base, "min_delay_s": 1}, "/t", "sqli")
    assert r["status"] == "proven", r
    tgt.state["fixed"] = True
    res = _retest(agent_api, r["id"])
    assert res["verdict"] == "fixed" and "none of the 6" in res["reason"] and len(res["replay_flow_ids"]) == 9


def test_a_bare_delay_recorded_before_its_control_was_asked_for_can_be_fixed(agent_api, tgt):
    """... and a second look at it takes nothing away: it cannot pass any more, but nothing was sent either."""
    ids = [_flow(agent_api, tgt, f"/t?q={n}") for n in (0, 1, 2)]                # (the repaired page: nothing waits)
    p = {"kind": "timing", "baseline_flow_id": ids[0], "flow_id": ids[1], "double_flow_id": ids[2], "min_delay_s": 1}
    fid = proof.insert("agent-token", "main:test-run", {
        "title": "t", "vuln_class": "rce", "host": "127.0.0.1", "url": tgt.origin + "/t", "flow_ids": ids, "evidence": "", "confidence": "high",
        "proof": p}, "proven", {"passed": True, "reason": "ok", "replay_flow_ids": [1], "attempts": 1})
    before = proof.get(fid)
    for c in (agent_api, agent_api.human):
        r = c.post(f"/api/agent/findings/{fid}/verify").json()
        assert r["status"] == "proven" and "control_flow_id" in r["proof_result"]["reason"] and "retest" in r["proof_result"]["reason"], r
        assert proof.get(fid) == before
    res = _retest(agent_api, fid)
    assert res["verdict"] == "fixed" and len(res["replay_flow_ids"]) == 9, res
    proof.update_result(proof.get(fid), "candidate", {"passed": False, "reason": "x", "replay_flow_ids": []})
    r = agent_api.post(f"/api/agent/findings/{fid}/verify").json()
    assert r["status"] == "candidate" and proof.get(fid)["status"] == "candidate" and "control_flow_id" in proof.get(fid)["proof_result"]["reason"]
    assert "proven before" not in r["proof_result"]["reason"]


def test_timing_with_one_slow_payload_is_inconclusive():
    """Unit: a fixed-looking run where one payload replay was still slow is neither proven nor gone."""
    rows = {1: _row(1, "a"), 2: _row(2, "SLEEP(2)"), 3: _row(3, "SLEEP(4)")}
    p = {"kind": "timing", "flow_id": 2, "double_flow_id": 3, "baseline_flow_id": 1, "min_delay_s": 2.0}
    n = {"i": 0}

    def send(row, timeout):
        n["i"] += 1
        ms = 1500 if (row["id"] == 2 and n["i"] == 2) else 50          # the first payload replay is slow
        return {"id": 100 + n["i"], "status_code": 200, "duration_ms": ms, "resp_body": {"text": "ok"}}
    res = proof.retest(p, rows, send)
    assert res["verdict"] == "inconclusive" and "unstable" in res["reason"], res


def test_flaky_marker_is_inconclusive():
    """Unit: the marker missing from one replay of the exploit but back in the next is not a fix."""
    rows = {1: _row(1, "a", cookie="sid=a"), 2: _row(2, "a", cookie="sid=b"), 3: _owner_row()}
    p = {"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": SECRET, "reflection": False,
         "owner_flow_id": 3}
    n = {"i": 0}

    def send(row, timeout):
        n["i"] += 1
        body = SECRET if n["i"] == 2 else "nothing"
        return {"id": 100 + n["i"], "status_code": 200, "duration_ms": 5, "resp_body": {"text": body}}
    res = proof.retest(p, rows, send)
    assert res["verdict"] == "inconclusive" and "1 of 2" in res["reason"], res


def test_redirect_where_the_proof_got_a_page_is_inconclusive():
    rows = {1: _row(1, "a", cookie="sid=a"), 2: _row(2, "a", cookie="sid=b"), 3: _owner_row()}
    p = {"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": SECRET, "reflection": False,
         "owner_flow_id": 3}
    res = proof.retest(p, rows, lambda row, t: {"id": 5, "status_code": 302, "resp_body": {"text": ""}})
    assert res["verdict"] == "inconclusive" and "redirect" in res["reason"]


def _row(i, q, cookie=None, body=None, status=200, resp_headers=None, headers=None):
    hs = ([["Cookie", cookie]] if cookie else []) + (headers or [])
    return {"id": i, "method": "GET", "url": f"http://127.0.0.1:9/x?q={q}", "scheme": "http", "host": "127.0.0.1",
            "port": 9, "req_headers": json.dumps(hs), "req_body": None, "status_code": status, "owner": None,
            "source": "repeater", "resp_body": body.encode() if body is not None else None,
            "resp_headers": json.dumps(resp_headers or [])}


def _owner_keeps(send):
    """``send`` with the data owner's own view (flow 3) answering as stored: the owner's data did not change."""
    def wrapped(row, t):
        if row["id"] == 3:
            return {"id": 6, "status_code": 200, "duration_ms": 9, "resp_body": {"text": f"my orders: {SECRET}"}}
        return send(row, t)
    return wrapped


def _owner_row():
    """The data owner's own view (another session) whose answer shows the marker: the owner flow of an access proof."""
    return _row(3, "me", cookie="sid=owner", body=f"my orders: {SECRET}")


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
    monkeypatch.setitem(proof._RUN, "oast", functools.partial(proof._oast, wait_s=1.0, poll_s=0.1))
    st = eng.OAST_STATE
    st["mine"], st["fake"] = client.issued[0], client
    alive = {"on": True}

    def polls():                                  # the OAST loop's successful polls (it stamps last_ok)
        while alive["on"]:
            st["last_ok"] = time.time()
            time.sleep(0.1)
    threading.Thread(target=polls, daemon=True).start()
    yield st
    alive["on"] = False
    eng.OAST_STATE.clear()
    eng.OAST_STATE.update(saved)


def _calls_back(st, times):
    """The target calls back (for the label the engine issued last) ``times`` times, then never again."""
    left = {"n": times}

    def fire():
        if left["n"] > 0:
            left["n"] -= 1
            st["interactions"].append({"index": 0, "protocol": "http", "full_id": st["fake"].issued[-1],
                                       "received_at": time.time()})

    def loop():
        seen = 0
        while left["n"] > 0 and seen < 200:
            n = len(st["fake"].issued)
            if n > st.setdefault("_fired_for", 1):
                time.sleep(0.2)
                st["_fired_for"] = n
                fire()
            seen += 1
            time.sleep(0.05)
    threading.Thread(target=loop, daemon=True).start()


def test_oast_still_vulnerable_then_fixed_after_two_quiet_rounds(agent_api, tgt, fake_oast):
    mine = fake_oast["mine"]
    fid = _flow(agent_api, tgt, f"/o?q={mine}.oast.example")
    _calls_back(fake_oast, 2)
    r = _record(agent_api, tgt, [fid], {"kind": "oast", "flow_id": fid, "oast_id": mine}, "/o", "ssrf")
    assert r["status"] == "proven", r
    assert _retest(agent_api, r["id"])["verdict"] == "still_vulnerable"
    used = _used(agent_api)
    res = _retest(agent_api, r["id"])                            # nothing calls back any more
    assert res["verdict"] == "fixed" and "two rounds" in res["reason"], res
    assert len(res["replay_flow_ids"]) == 2 and _used(agent_api) == used + 2



def test_oast_retest_works_after_the_oast_session_was_restarted(agent_api, tgt, fake_oast):
    from blackwall.web import app as eng
    mine = fake_oast["mine"]
    fid = _flow(agent_api, tgt, f"/o?q={mine}.oast.example")
    _calls_back(fake_oast, 1)
    r = _record(agent_api, tgt, [fid], {"kind": "oast", "flow_id": fid, "oast_id": mine}, "/o", "ssrf")
    assert r["status"] == "proven", r
    fake_oast["urls"][:] = [eng._oast_url_record(fake_oast["fake"])]     # a new session: the old label is gone
    fake_oast["_fired_for"] = len(fake_oast["fake"].issued)
    _calls_back(fake_oast, 1)
    res = _retest(agent_api, r["id"])
    assert res["verdict"] == "still_vulnerable", res


# -- storage: old databases, projects -------------------------------------------------------------------------------
OLD = """CREATE TABLE agent_findings (id INTEGER PRIMARY KEY AUTOINCREMENT, token_id TEXT NOT NULL,
    run_label TEXT NOT NULL DEFAULT '', title TEXT NOT NULL, vuln_class TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '', flow_ids TEXT NOT NULL DEFAULT '[]',
    evidence TEXT NOT NULL DEFAULT '', impact TEXT NOT NULL DEFAULT '', reproduction TEXT NOT NULL DEFAULT '',
    confidence TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'candidate', proof TEXT,
    proof_result TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL)"""


def test_a_database_from_before_retests_opens_and_gets_the_column(tmp_path):
    conn = sqlite3.connect(str(tmp_path / "old.db"), isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute(OLD)
    conn.execute("INSERT INTO agent_findings (token_id, title, status, proof_result, created_at, updated_at) "
                 "VALUES ('t', 'old', 'proven', '{\"passed\": true}', 1, 1)")
    proof.init(conn)
    proof.init(conn)                                          # idempotent
    assert "retests" in {r[1] for r in conn.execute("PRAGMA table_info(agent_findings)")}
    row = proof._row(conn.execute("SELECT * FROM agent_findings").fetchone())
    assert row["retests"] == [] and row["status"] == "proven" and row["proof_result"] == {"passed": True}
    conn.close()


FINDING = {"title": "IDOR", "vuln_class": "idor", "host": "program-a.example", "url": "http://program-a.example/o/2",
           "flow_ids": [3], "evidence": "e", "confidence": "high",
           "proof": {"kind": "replay_marker", "flow_id": 3, "control_flow_id": 7, "marker": "bwmark123"}}


def test_project_save_and_open_carry_the_retest_history(api):
    name = f"rt-{uuid.uuid4().hex[:8]}"
    assert api.post("/api/project/new", json={"keep_config": True}).status_code == 200
    fid = proof.insert("tok", "run", FINDING, "proven", {"passed": True, "reason": "ok", "replay_flow_ids": [9]})
    proof.add_retest(proof.get(fid), {"at": 5.0, "verdict": "fixed", "reason": "gone", "by": "human"})
    try:
        assert api.post("/api/project/save", json={"name": name}).status_code == 200
        assert api.post("/api/project/new", json={"keep_config": True}).status_code == 200
        assert proof.list_findings() == []
        assert api.post("/api/project/open", json={"name": name}).status_code == 200
        got = proof.get(fid)
        assert got["status"] == "proven" and [e["verdict"] for e in got["retests"]] == ["fixed"]
    finally:
        api.delete(f"/api/project/{name}")
        api.post("/api/project/new", json={"keep_config": True})


def test_a_project_saved_before_retests_opens_with_an_empty_history(api):
    name = f"rt-old-{uuid.uuid4().hex[:8]}"
    assert api.post("/api/project/new", json={"keep_config": True}).status_code == 200
    fid = proof.insert("tok", "run", FINDING, "proven", {"passed": True, "reason": "ok", "replay_flow_ids": []})
    try:
        assert api.post("/api/project/save", json={"name": name}).status_code == 200
        c = sqlite3.connect(str(project._path(name)))
        c.execute("ALTER TABLE agent_findings DROP COLUMN retests")
        c.commit()
        c.close()
        assert api.post("/api/project/open", json={"name": name}).status_code == 200
        got = proof.get(fid)
        assert got["status"] == "proven" and got["retests"] == []
        proof.add_retest(proof.get(fid), {"at": 1.0, "verdict": "inconclusive", "reason": "x", "by": "human"})
        assert len(proof.get(fid)["retests"]) == 1
    finally:
        api.delete(f"/api/project/{name}")
        api.post("/api/project/new", json={"keep_config": True})


def test_history_keeps_the_newest_entries():
    fid = proof.insert("tok", "run", FINDING, "proven", {"passed": True, "reason": "ok", "replay_flow_ids": []})
    for i in range(proof.MAX_RETEST_HISTORY + 5):
        proof.add_retest(proof.get(fid), {"at": float(i), "verdict": "fixed", "reason": "", "by": "human"})
    hist = proof.get(fid)["retests"]
    assert len(hist) == proof.MAX_RETEST_HISTORY and hist[-1]["at"] == proof.MAX_RETEST_HISTORY + 4


# -- MCP ------------------------------------------------------------------------------------------------------------
def test_mcp_retest_finding_and_last_retest_in_list_findings(monkeypatch):
    from blackwall import mcp_server as m
    from blackwall.mcp_tools import engine as mcp_engine
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path, json.loads(req.content) if req.content else None))
        if req.method == "GET" and req.url.path == "/api/agent/findings":
            return httpx.Response(200, json={"findings": [
                {"id": 1, "title": "t", "vuln_class": "idor", "url": "https://app.test/x", "status": "proven",
                 "confidence": "high", "flow_ids": [1], "proof": None, "proof_result": {"passed": True},
                 "retests": [{"at": 1.0, "verdict": "still_vulnerable", "reason": "a", "by": "agent", "responses": []},
                             {"at": 2.0, "verdict": "fixed", "reason": "b", "by": "human", "responses": [{"of": 1}]}]},
                {"id": 2, "title": "u", "vuln_class": "xss", "url": "https://app.test/y", "status": "candidate",
                 "confidence": "low", "flow_ids": [], "proof": None, "proof_result": None, "retests": []}]})
        if req.url.path == "/api/flows":
            return httpx.Response(200, json=[])
        return httpx.Response(200, json={"id": 1, "status": "proven", "verdict": "fixed", "reason": "gone"})
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(mcp_engine, "_client", lambda: httpx.Client(base_url="http://engine", transport=transport))
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "app.test")
    out = m.retest_finding(1, session_from_flow_id=12)
    assert out["verdict"] == "fixed" and calls[-1] == ("POST", "/api/agent/findings/1/retest", {"session_from_flow_id": 12})
    m.retest_finding(2)
    assert calls[-1] == ("POST", "/api/agent/findings/2/retest", {})
    rows = m.list_findings()["findings"]
    assert rows[0]["last_retest"] == {"at": 2.0, "verdict": "fixed", "reason": "b", "by": "human"}
    assert rows[0]["retests"] == 2 and "last_retest" not in rows[1] and "retests" not in rows[1]
    doc = m.mcp._tool_manager.get_tool("retest_finding").description
    for k in ("still_vulnerable", "fixed", "inconclusive", "does NOT mean", "session_from_flow_id", "proven"):
        assert k in doc
    assert "retest_finding" in {t.name for t in asyncio.run(m.mcp.list_tools())}


def test_hunt_findings_and_report_show_the_last_retest(tmp_path):
    from blackwall import hunt_agent as ha
    f = ha.Findings(str(tmp_path), ha.Redactor())
    eng = {"id": 4, "status": "proven", "title": "IDOR", "vuln_class": "idor", "url": "https://app.test/o/2",
           "flow_ids": [1], "evidence": "e", "confidence": "high", "proof": {"kind": "replay_marker"},
           "proof_result": {"passed": True, "reason": "ok"},
           "retests": [{"at": 1.0, "verdict": "still_vulnerable", "reason": "again", "by": "agent"},
                       {"at": 2.0, "verdict": "fixed", "reason": "marker gone", "by": "human"}]}
    f.refresh(lambda: [eng])
    item = json.loads((tmp_path / "findings.json").read_text())[0]
    assert item["status"] == "proven" and item["last_retest"]["verdict"] == "fixed"
    lines = "\n".join(ha._finding_lines(item, True))
    assert "Last retest: ` fixed `: ` marker gone `" in lines


# -- review round: a soft failure (200 login / WAF page, redirect to login, a borrowed identity, a broken OAST poll)
# is never "fixed": "fixed" needs a witness, a replay of a flow the fix does not touch that answers as it did ------
def _login(row, t):
    return {"id": 5, "status_code": 200, "duration_ms": 30, "resp_body": {"text": LOGIN}}


def test_soft_logout_is_not_fixed_replay_marker():
    rows = {1: _row(1, "a", cookie="sid=a", body=f"order: {SECRET}"), 2: _row(2, "a", cookie="sid=b", body="none"), 3: _owner_row()}
    p = {"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": SECRET, "reflection": False,
         "owner_flow_id": 3}
    res = proof.retest(p, rows, _owner_keeps(_login))
    assert res["verdict"] == "inconclusive" and "witness" in res["reason"], res


def test_soft_logout_is_not_fixed_differential():
    rows = {i: _row(i, q, cookie="sid=a", body=b) for i, q, b in (
        (1, "x", "results: " + "r" * 600), (2, "x AND 1=1", "results: " + "r" * 600),
        (3, "x AND 2=2", "results: " + "r" * 600), (4, "x AND 1=2", "no results"), (5, "x AND 3=4", "no results"))}
    p = {"kind": "differential", "original_flow_id": 1, "true_flow_ids": [2, 3], "false_flow_ids": [4, 5]}
    res = proof.retest(p, rows, _login)
    assert res["verdict"] == "inconclusive" and "witness" in res["reason"], res


def test_soft_logout_is_not_fixed_timing():
    rows = {i: _row(i, q, cookie="sid=a", body="ok") for i, q in ((1, "x"), (2, "SLEEP(2)"), (3, "SLEEP(4)"))}
    p = {"kind": "timing", "flow_id": 2, "double_flow_id": 3, "baseline_flow_id": 1, "min_delay_s": 2.0}
    res = proof.retest(p, rows, _owner_keeps(_login))
    assert res["verdict"] == "inconclusive" and "witness" in res["reason"], res


def test_stored_status_unknown_is_inconclusive():
    rows = {1: _row(1, "a", cookie="sid=a", status=None), 2: _row(2, "a", cookie="sid=b", body="none"), 3: _owner_row()}
    p = {"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": SECRET, "reflection": False,
         "owner_flow_id": 3}
    res = proof.retest(p, rows, lambda row, t: {"id": 5, "status_code": 302, "resp_headers": [["Location", "/login"]],
                                                "resp_body": {"text": ""}})
    assert res["verdict"] == "inconclusive", res


def test_redirect_to_another_place_than_the_proven_redirect_is_inconclusive():
    loc = [["Location", "/order/view"]]
    rows = {1: _row(1, "a", cookie="sid=a", status=302, resp_headers=loc, body=""),
            2: _row(2, "a", cookie="sid=b", status=302, resp_headers=loc, body=""), 3: _owner_row()}
    p = {"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": SECRET, "reflection": False,
         "owner_flow_id": 3}
    res = proof.retest(p, rows, lambda row, t: {"id": 5, "status_code": 302, "resp_headers": [["Location", "/login"]],
                                                "resp_body": {"text": ""}})
    assert res["verdict"] == "inconclusive" and "/login" in res["reason"], res


def test_a_truncated_answer_is_inconclusive():
    rows = {i: _row(i, q, cookie="sid=a", body="ok") for i, q in ((1, "x"), (2, "SLEEP(2)"), (3, "SLEEP(4)"))}
    p = {"kind": "timing", "flow_id": 2, "double_flow_id": 3, "baseline_flow_id": 1, "min_delay_s": 2.0}
    res = proof.retest(p, rows, lambda row, t: {"id": 5, "status_code": 200, "duration_ms": 30, "resp_body": {"text": "ok"},
                                                "session_notes": ["body truncated: more than 1 bytes on the wire"]})
    assert res["verdict"] == "inconclusive" and "truncated" in res["reason"], res


def test_a_connection_cut_mid_body_is_no_answer(api, wire, scan_scope):
    """K7: the Repeater shows what arrived of a half body, and always says so: a replay never judges it."""
    wire.responses[b"/cut"] = b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\nConnection: close\r\n\r\nonly a part"
    d = api.post("/api/repeater/send", json={"method": "GET", "url": wire.origin + "/cut", "timeout": 5}).json()
    assert d["resp_body"]["text"] == "only a part" and any("truncated" in n for n in d["session_notes"]), d
    rows = {i: _row(i, q, cookie="sid=a", body="ok") for i, q in ((1, "x"), (2, "SLEEP(2)"), (3, "SLEEP(4)"))}
    p = {"kind": "timing", "flow_id": 2, "double_flow_id": 3, "baseline_flow_id": 1, "min_delay_s": 2.0}
    res = proof.retest(p, rows, lambda row, t: d)
    assert res["verdict"] == "inconclusive" and "truncated" in res["reason"], res


def test_with_session_refuses_a_primary_without_identity_and_a_mixed_session():
    rows = {1: _row(1, "a"), 2: _row(2, "a", cookie="sid=b")}
    p = {"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": SECRET, "reflection": False,
         "owner_flow_id": 3}
    with pytest.raises(proof.ProofError, match="no session"):
        proof.with_session(p, rows, _row(9, "z", cookie="sid=admin"))
    rows = {1: _row(1, "a", cookie="sid=a", headers=[["Authorization", "Bearer old"]]), 2: _row(2, "a", cookie="sid=b")}
    with pytest.raises(proof.ProofError, match="Authorization"):
        proof.with_session(p, rows, _row(9, "z", cookie="sid=new"))


def test_the_control_identity_is_refused_as_session(agent_api, tgt):
    v = _flow(agent_api, tgt, "/order/2", headers=ALICE)
    ctl = _flow(agent_api, tgt, "/order/2", headers=CAROL)
    own = _flow(agent_api, tgt, "/orders", headers=BOB)
    r = _record(agent_api, tgt, [v], {"kind": "replay_marker", "flow_id": v, "control_flow_id": ctl, "marker": SECRET,
                                      "owner_flow_id": own}, "/order/2")
    other_carol = _flow(agent_api, tgt, "/order/1", headers=CAROL)
    for sess in (ctl, other_carol):
        res = agent_api.post(f"/api/agent/findings/{r['id']}/retest", json={"session_from_flow_id": sess})
        assert res.status_code == 400 and "control" in res.json()["detail"], res.text
    assert proof.get(r["id"])["retests"] == []


def test_soft_logout_state_change_is_not_fixed(agent_api, tgt):
    x = _flow(agent_api, tgt, "/profile", "POST", ALICE + FORM, "name=a&is_admin=1")
    k = _flow(agent_api, tgt, "/profile", "POST", ALICE + FORM, "name=a")
    chk = _flow(agent_api, tgt, "/profile", headers=ALICE)
    rs = _flow(agent_api, tgt, "/profile/reset", "POST", ALICE)
    p = {"kind": "state_change", "marker": MARK, "action_flow_id": x, "control_action_flow_id": k,
         "check_flow_id": chk, "reset_flow_id": rs}
    r = _record(agent_api, tgt, [x], p, "/profile", "mass-assignment")
    assert r["status"] == "proven", r
    tgt.state["valid"], tgt.state["soft"] = {"carol"}, True        # alice's session expired: 200 login pages
    res = _retest(agent_api, r["id"])
    assert res["verdict"] == "inconclusive" and "witness" in res["reason"], res


def test_waf_page_on_oast_is_not_fixed(agent_api, tgt, fake_oast):
    mine = fake_oast["mine"]
    fid = _flow(agent_api, tgt, f"/o?q={mine}.oast.example")
    _calls_back(fake_oast, 1)
    r = _record(agent_api, tgt, [fid], {"kind": "oast", "flow_id": fid, "oast_id": mine}, "/o", "ssrf")
    assert r["status"] == "proven", r
    tgt.state["soft"] = True                                      # a WAF answers 200 with its own page
    res = _retest(agent_api, r["id"])
    assert res["verdict"] == "inconclusive" and "witness" in res["reason"], res


def test_broken_oast_polling_is_not_fixed(agent_api, tgt, fake_oast):
    mine = fake_oast["mine"]
    fid = _flow(agent_api, tgt, f"/o?q={mine}.oast.example")
    _calls_back(fake_oast, 1)
    r = _record(agent_api, tgt, [fid], {"kind": "oast", "flow_id": fid, "oast_id": mine}, "/o", "ssrf")
    assert r["status"] == "proven", r
    fake_oast["error"] = "interactsh poll failed: connection refused"
    res = _retest(agent_api, r["id"])
    assert res["verdict"] == "inconclusive" and "poll" in res["reason"], res


def test_a_retest_that_sent_nothing_is_not_recorded_or_counted(agent_api, tgt, fake_oast):
    mine = fake_oast["mine"]
    fid = _flow(agent_api, tgt, f"/o?q={mine}.oast.example")
    _calls_back(fake_oast, 1)
    r = _record(agent_api, tgt, [fid], {"kind": "oast", "flow_id": fid, "oast_id": mine}, "/o", "ssrf")
    assert r["status"] == "proven", r
    fake_oast["client"] = None                                    # no OAST session: nothing can be sent
    for _ in range(proof.MAX_RETESTS + 1):
        res = _retest(agent_api, r["id"])
        assert res["verdict"] == "inconclusive" and res["recorded"] is False and res["replay_flow_ids"] == []
    assert proof.get(r["id"])["retests"] == []


def test_a_damaged_history_does_not_break_a_retest(agent_api, tgt):
    fid = _idor(agent_api, tgt)
    conn = proof._connect()
    conn.execute("UPDATE agent_findings SET retests='[1, \"x\", null]' WHERE id=?", (fid,))
    conn.close()
    assert proof.get(fid)["retests"] == []
    assert _retest(agent_api, fid)["verdict"] == "still_vulnerable"


# -- the witness is the same page, not only the same size -------------------------------------------------------------
def _page(token: str, stamp: str) -> str:
    return ("<html><head><title>Orders</title></head><body><nav><a href=\"/\">Home</a><a href=\"/orders\">Orders</a>"
            "</nav><h1>Your orders</h1><ul><li>Order 1: a book</li><li>Order 3: a lamp</li><li>Order 4: a pen</li></ul>"
            f"<form><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><button>Refresh</button></form>"
            f"<footer>Rendered at {stamp}</footer></body></html>")


STORED_PAGE = _page("9f86d081884c7d659a2feaa0c55ad015", "2026-12-01 10:00:00")
SAME_SIZE_LOGIN = ("<html><body><h1>Sign in</h1><p>Your session has ended. Please sign in again to continue.</p>"
                   "<form method=\"post\"><input name=\"user\"><input name=\"password\" type=\"password\"></form>")
SAME_SIZE_LOGIN += "<!--" + "x" * (len(STORED_PAGE) - len(SAME_SIZE_LOGIN) - 21) + "--></body></html>"


def _access_rows():
    """An access proof whose primary carries no session: its control is the witness."""
    return {1: _row(1, "a", body=f"order 2 of bob: {SECRET}"), 2: _row(2, "a", cookie="sid=b", body=STORED_PAGE),
            3: _owner_row()}


def test_a_same_size_login_page_is_no_witness():
    """A login / WAF page of the stored witness's size (within 5 %) is not the witness answering as before: the
    retest is inconclusive (before: the length check alone passed it and the retest said fixed)."""
    assert abs(len(SAME_SIZE_LOGIN) - len(STORED_PAGE)) <= 0.05 * len(STORED_PAGE)
    p = {"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": SECRET, "reflection": False,
         "owner_flow_id": 3}
    res = proof.retest(p, _access_rows(), _owner_keeps(lambda row, t: {"id": 5, "status_code": 200, "duration_ms": 9,
                                                                      "resp_body": {"text": SAME_SIZE_LOGIN}}))
    assert res["verdict"] == "inconclusive" and "witness" in res["reason"] and "another page" in res["reason"], res


def test_the_same_page_with_new_tokens_and_times_is_a_witness():
    """The witness page answered again with a new CSRF token, a new timestamp and one item changed is still the same
    page: the fix is confirmed."""
    again = _page("2c26b46b68ffc68ff99b453c1d304134", "2026-12-19 18:41:07").replace("a lamp", "a cup")

    def send(row, t):
        body = again if row["id"] == 2 else "no such order"
        return {"id": 5, "status_code": 200, "duration_ms": 9, "resp_body": {"text": body}}
    p = {"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": SECRET, "reflection": False,
         "owner_flow_id": 3}
    res = proof.retest(p, _access_rows(), _owner_keeps(send))
    assert res["verdict"] == "fixed", res
    assert proof._page_similarity(again.encode(), STORED_PAGE.encode()) >= proof.WITNESS_SIMILARITY
