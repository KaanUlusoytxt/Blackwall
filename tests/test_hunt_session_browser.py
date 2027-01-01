"""The accounts of a hunt were recorded in different browsers: an access proof must not take the browser for the identity
(blackwall/proof/planning.py ``_browser_rows``), and what a run found itself is its own (target.py, raw_routes.py)."""
from __future__ import annotations

import pytest

from blackwall import agentpolicy, db, mcp_server
from test_agent_containment import Srv, _clean_history, _set_scope  # noqa: F401
from test_hunt_session import ALICE, BOB, TEXT, _agent, bound, lab  # noqa: F401
from test_hunt_session_hidden import _send

pytestmark = pytest.mark.usefixtures("changes_allowed")
CAROL, NOTE = "ca.99aa88bb77cc66dd", "the lamp goes to Long Street"
# What the page of the claim and the owner's own page say: (to the user, in the browser) -> is it the note?
SHOP = lambda user, agent: user in ("alice", "bob"), lambda user, agent: user == "bob"            # noqa: E731 - alice reads what is bob's
CASES = {
    # case: (the two pages, the browsers of A, B and C, the status, what the reason says)
    "an access bug": (SHOP, "DPT", "proven", "'s data"),
    "an access bug, the owner has another browser": (SHOP, "DPD", "proven", "'s data"),
    "an access bug, a request without a User-Agent": (SHOP, ["", "P", ""], "proven", "'s data"),
    "the page depends on it": ((lambda user, agent: agent != "P", SHOP[1]), ["", "", "P"], "candidate", "the browser makes the difference"),
    "the page depends on the control's browser": ((lambda user, agent: agent != "P", SHOP[1]), "DDP", "candidate", "the browser makes the difference"),
    "the owner's page depends on the browser": ((lambda user, agent: user == "alice", lambda user, agent: agent == "P"), "DPT", "candidate", "to the owner either"),
    "a browser is shown more on the own page": ((SHOP[0], lambda user, agent: user == "bob" or agent == "P"), "DPD", "candidate", "the browser makes the difference"),
    "the same, the control has the browser of the exploit": ((lambda user, agent: user == "alice", lambda user, agent: user != "carol" and agent == "P"), "DPD",
                                                             "candidate", "to the owner either")}


def _claim(lab, pages, browsers):
    """(the finding, its accounts, the requests of the proof) of a run with A, B and C."""
    lab.site.who[CAROL] = "carol"

    def page(says):
        def answer(req):
            user = lab.site.who.get(lab.site.sid(req))
            if not user:
                return Srv.reply(b"", "302 Found", "Location: /login\r\n")
            return Srv.reply(f"<p>Account of {user}</p><p>{TEXT}</p><p>{NOTE if says(user, _agent(req)) else 'nothing here'}</p>".encode())
        return answer
    lab.site.pages |= {"/order/5": page(pages[0]), "/orders": page(pages[1])}
    flows = [lab.user(sid=sid, headers=[["User-Agent", x]] if x else []) for sid, x in zip((ALICE, BOB, CAROL), browsers)]
    h = lab.start(*flows)
    a, b, c = flows
    ids = {"flow_id": _send(lab, "/order/5", a)["id"], "control_flow_id": _send(lab, "/order/5", c)["id"], "owner_flow_id": _send(lab, "/orders", b)["id"]}
    lab.site.srv.requests.clear()
    used = agentpolicy.status(h.id)["requests"]["used"]
    found = h.c.post("/api/agent/findings", json={"title": "t", "vuln_class": "idor", "url": lab.site.origin + "/order/5", "evidence": "e", "confidence": "high",
                                                  "proof": {"kind": "replay_marker", "marker": NOTE} | ids}).json()
    return found, h, agentpolicy.status(h.id)["requests"]["used"] - used


@pytest.mark.parametrize("case", CASES)
def test_the_browser_is_not_taken_for_the_identity(lab, case):
    pages, browsers, status, why = CASES[case]
    found, _h, used = _claim(lab, pages, browsers)
    got = found["proof_result"]
    assert found["status"] == status and why in got["reason"], got
    others = ["control"] * (browsers[2] != browsers[0]) + ["owner"] * (browsers[1] != browsers[0])
    assert got["diff"] == f"identity header(s) differ: Cookie; other User-Agent than the exploit: {', '.join(others)}"
    sent = [(lab.site.sid(r), _agent(r)) for r in lab.site.srv.requests]
    exploit = browsers[0]
    assert {x for s, x in sent if s == ALICE} == {exploit}              # (the session under test stays in its browser)
    assert exploit or not any(ALICE.encode() in r and b"user-agent" in r.lower() for r in lab.site.srv.requests)
    if status == "proven":
        assert used == len(sent) == 10 + 2 + (browsers[2] != exploit) and {x for s, x in sent if s == CAROL} == {
            browsers[2], "P" if browsers[2] == exploit else exploit}
        assert sent[-1] == (BOB, exploit)                               # (and the owner's leaves it last)
        again = lab.human.post(f"/api/agent/findings/{found['id']}/verify", json={}).json()
        assert again["status"] == "proven" and again["proof_result"]["diff"].startswith("identity header(s) differ: Cookie"), again


def test_a_control_that_is_not_logged_in_is_compared_with_a_visitor_in_its_browser(lab):
    lab.site.pages |= {"/order/5": lambda req: Srv.reply(f"<p>{NOTE if lab.site.sid(req) in (ALICE, BOB) else 'Log in to see it'}</p>".encode()),
                       "/orders": lambda req: Srv.reply(f"<p>Orders {NOTE if lab.site.sid(req) == BOB else ''}</p>".encode() if lab.site.sid(req) in (ALICE, BOB)
                                                        else b"<h1>Get the application</h1>" if _agent(req) == "P" else b"<h2>Please log in first</h2><i>Shortcuts</i>")}
    a, b = (lab.user(sid=sid, headers=[["User-Agent", "D"]]) for sid in (ALICE, BOB))
    h = lab.start(a, b)
    nobody = _send(lab, "/order/5", None, headers=[["Cookie", "sid=nobody.001122"], ["User-Agent", "P"]])["id"]
    ids = {"flow_id": _send(lab, "/order/5", a)["id"], "control_flow_id": nobody, "owner_flow_id": _send(lab, "/orders", b)["id"]}
    got = h.c.post("/api/agent/findings", json={"title": "t", "vuln_class": "idor", "url": lab.site.origin + "/order/5", "evidence": "e", "confidence": "high",
                                                "proof": {"kind": "replay_marker", "marker": NOTE} | ids}).json()["proof_result"]
    assert not got["passed"] and "does not appear to be logged in" in got["reason"], got


def test_one_browser_costs_no_more_requests(lab):
    found, _h, used = _claim(lab, SHOP, "DDD")
    assert found["status"] == "proven" and used == len(lab.site.srv.requests) == 10 and "User-Agent" not in found["proof_result"]["diff"]


@pytest.mark.parametrize("browsers", ["DPT", "DPD"])
def test_a_site_that_binds_a_session_to_its_browser_costs_the_control_only(lab, bound, browsers):  # noqa: F811
    found, h, _used = _claim(lab, SHOP, browsers)
    assert found["status"] == "candidate" and "may bind a session to its browser" in found["proof_result"]["reason"], found
    assert ALICE in lab.site.who and BOB in lab.site.who and CAROL not in lab.site.who
    assert [x.down is None for x in h.accounts[:2]] == [True, True]


def test_other_proofs_want_one_browser(lab):
    """There a page that is slower for a phone, or another one, would look like the effect of a parameter."""
    h = lab.start(lab.user(sid=ALICE, headers=[["User-Agent", "D"]]), lab.user(sid=BOB, headers=[["User-Agent", "P"]]))
    a = h.accounts[0].flow_id

    def send(path, agent="D"):
        return _send(lab, path, a, headers=[["User-Agent", agent]])["id"]
    for proof in ({"kind": "timing", "baseline_flow_id": send("/p?x=0"), "flow_id": send("/p?x=1", "P"), "double_flow_id": send("/p?x=2", "P"), "min_delay_s": 1},
                  {"kind": "differential", "original_flow_id": send("/p?x=1"), "true_flow_ids": [send("/p?x=1%20and%201%3D1"), send("/p?x=1%20and%202%3D2")],
                   "false_flow_ids": [send("/p?x=1%20and%201%3D2", "P"), send("/p?x=1%20and%202%3D3", "P")]},
                  {"kind": "state_change", "action_flow_id": send("/p?x=1"), "control_action_flow_id": send("/p?x=2", "P"), "check_flow_id": send("/c"),
                   "marker": "you are a member now"}):
        r = h.c.post("/api/agent/findings", json={"title": "t", "vuln_class": "sqli", "url": lab.site.origin + "/p", "evidence": "e", "confidence": "high", "proof": proof})
        assert r.status_code == 400 and "headers" in r.json()["detail"], r.text


# -- what the run found and what it was answered --------------------------------------------------------
def test_a_link_that_the_user_had_seen_too_is_in_the_map(lab):
    """Each run has the links it found itself, whoever found them first."""
    lab.site.pages["/index"] = lambda req: Srv.reply(b'<a href="/deep">x</a>', extra="Content-Type: text/html\r\n")
    lab.user("/index", sid="")
    nodes = lambda c: {n["path"] for n in c.get("/api/sitemap", params={"host": "127.0.0.1"}).json()["nodes"]}         # noqa: E731
    assert "/deep" in nodes(lab.human)
    for _run in range(2):
        h = lab.start()
        assert "/deep" not in nodes(h.c)
        _send(lab, "/index", None)
        assert "/deep" in nodes(h.c)
    conn = db.connect()                     # (also when the request that had it first is deleted)
    conn.execute("DELETE FROM flows WHERE owner IS NULL")
    conn.commit()
    conn.close()
    assert "/deep" in nodes(h.c)


@pytest.mark.parametrize("size, text", [("11", "<p>here: «session A»"), ("12", "")])
def test_a_value_in_pieces_between_odd_chunks(lab, size, text):
    """``Content-Length`` typed: sent byte for byte, and the answer stored as it arrived (for everybody else)."""
    lab.site.pages["/p"] = lambda req: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%s\r\n<p>here: %s\r\nzz\r\n%s" % (
        size.encode(), ALICE[:8].encode(), ALICE[8:].encode())
    a = lab.user(sid=ALICE)
    lab.start(a)
    as_typed = {"headers": [["Content-Length", "0"]], "update_content_length": False}
    got = _send(lab, "/p", a, **as_typed)
    assert got["verbatim"] and got["resp_body"]["text"] == text and "odd or cut short" in got["error"], got
    r = lab.human.post("/api/repeater/send", json={"url": lab.site.origin + "/p"} | as_typed).json()
    assert r["verbatim"] and r["resp_body"]["text"].startswith(size + "\r\n<p>here: ") and r["error"] is None


@pytest.mark.parametrize("how", ["odd chunks", "odd chunks, cut", "long"])
def test_a_race_knows_a_value_that_is_cut(lab, how):
    """In pieces between the chunks, or at the end of what is kept."""
    lab.human.post("/api/agent/policy", json={"approval": {"race": "allow"}})
    half = ALICE[:12]
    start = f"<p>{'x' * 50}</p>{half}".encode()
    lab.site.pages["/p"] = {
        "long": lambda req: Srv.reply(b"y" * (200_000 - len(half)) + ALICE.encode() + b"</p>"),
        "odd chunks": lambda req: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\nzz\r\n%s\r\n0\r\n\r\n" % (len(start), start, ALICE[12:].encode()),
        "odd chunks, cut": lambda req: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\nzz\r\n%s" % (
            len(start), start, b"z" * 3_000_000)}[how]
    h = lab.start(a := lab.user(sid=ALICE))
    got = mcp_server.run_race(lab.site.origin + "/p", requests=[{"session_from_flow_id": a}] * 2)
    assert got["answered"] == 2
    r = h.c.post("/api/race/run", json={"host": "127.0.0.1", "port": lab.site.srv.port, "requests": [{"path": "/p", "session_from_flow_id": a}] * 2}).json()
    assert r["samples"][0]["resp_body"]["text"].endswith("«session A»"), r["samples"][0]["resp_body"]["text"][-60:]
    assert h.c.get(f"/api/flows/{r['samples'][0]['id']}").json()["resp_body"]["text"].endswith("«session A»")
    assert not any(ALICE[:8] in g or ALICE[12:20] in g for g in h.got) and not any(x["response_base64"] for x in r["results"])


@pytest.mark.parametrize("extra", ["X-Api-Key", "csrftoken", "device_id"])
def test_what_the_engine_adds_to_another_login_does_not_make_it_the_account(lab, extra):
    """Only A is given; the run has two users of its own. The key that the site asks of everybody, or another cookie of A, goes with them."""
    mara, nils, value = "aa11223344556677bb8899", "cc99887766554433dd2211", "Zk3v9Q1xT7mN2bV5cX8a"
    lab.site.who |= {mara: "mara", nils: "nils"}

    def page(*see):
        def answer(req):
            who = lab.site.who.get(lab.site.sid(req))
            if not who or value.encode() not in req:
                return Srv.reply(b"", "302 Found", "Location: /login\r\n")
            return Srv.reply(f"<p>Account of {who}</p><p>{NOTE if who in see else 'no such order'}</p>".encode(), extra="Content-Type: text/html\r\n")
        return answer
    lab.site.pages |= {"/account": page(), "/order": page("alice", "mara"), "/orders": page("mara")}
    a = lab.user(sid=ALICE, headers=[[extra, value]]) if extra == "X-Api-Key" else lab.user(sid=f"{ALICE}; {extra}={value}")
    h = lab.start(a)
    as_ = lambda sid: {"headers": [["Cookie", f"sid={sid}"]]}          # noqa: E731
    ids = {"flow_id": _send(lab, "/order", a)["id"], "control_flow_id": _send(lab, "/order", a, **as_(nils))["id"],
           "owner_flow_id": _send(lab, "/orders", a, **as_(mara))["id"]}
    r = h.c.post("/api/agent/findings", json={"title": "t", "vuln_class": "idor", "url": lab.site.origin + "/order", "evidence": "e",
                                              "confidence": "high", "proof": {"kind": "replay_marker", "marker": NOTE} | ids}).json()
    assert r.get("status") == "proven", r
