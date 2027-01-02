"""What a hunt may read, it may also search, compare and send: no search, pattern, marker or error message tells the value of a
session that is hidden from it, and no session that the user did not give it goes out (blackwall/agentpolicy/accounts.py)."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import unquote

import pytest

from blackwall import agentpolicy, browser, db, hunt_login, mcp_server
from blackwall.agentpolicy import accounts
from test_agent_containment import Srv, _clean_history, _set_scope, _wait_job  # noqa: F401
from test_hunt_session import ALICE, BOB, OTHER, TEXT, _flow, lab  # noqa: F401

pytestmark = pytest.mark.usefixtures("changes_allowed")
TOKEN, JWT = "q9w8e7r6t5y4u3i2o1Zx", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiAiYWxpY2UifQ.Ag3dfZoQEg1vsY2zLCC8a1b2"
HTML = "Content-Type: text/html\r\n"


def _send(lab, path, fid, method="GET", **kw):
    r = lab.agent.post("/api/repeater/send", json={"method": method, "url": lab.site.origin + path, "session_from_flow_id": fid} | kw)
    assert r.status_code == 200, r.text
    return r.json()


def _authz(h, job=True, **kw):
    r = h.c.post("/api/authz", json=kw)
    if r.status_code != 200 or not job:
        return r
    return _wait_job(h.c, f"/api/tools/job/{r.json()['job_id']}")


def _sent(lab):
    return b"\n".join(lab.site.srv.requests)


# -- the user's own requests: an outline, and no replay -------------------------------------------------
JSON = [["Content-Type", "application/json"]]
# What a request of the user's can be that --session does not name: (path, cookie, method, more)
OTHERS = {
    "no login at all": ("/orders", "", "GET", {}), "another user": ("/orders", OTHER, "GET", {}), "the account itself": ("/orders", ALICE, "GET", {}),
    "a password": ("/login", ALICE, "POST", {"body_text": "user=admin&password=hunter2"}),
    "another login next to it": ("/orders", ALICE, "GET", {"headers": [["Authorization", f"Bearer {TOKEN}"]]})}


@pytest.mark.parametrize("what", OTHERS)
def test_what_is_not_named_is_neither_read_nor_replayed(lab, what):
    path, sid, method, more = OTHERS[what]
    theirs, a = lab.user(path, sid, method, **more), lab.user(sid=ALICE)
    h = lab.start(a)
    own = _send(lab, "/account", a)["id"]
    lab.site.srv.requests.clear()
    got = h.c.get(f"/api/flows/{theirs}").json()
    assert got["not_shown"] == accounts.NOT_SHOWN and not any(got[k] for k in ("req_headers", "resp_headers", "req_body", "resp_body"))
    r = _authz(h, job=False, flow_ids=[theirs], low_from_flow_id=own)
    assert r.status_code == 403 and accounts.NOT_REPLAYED in r.json()["detail"] and not lab.site.srv.requests, r.text
    row = next(x for x in _authz(h, flow_ids=[theirs, own], low_from_flow_id=own)["rows"] if x["flow_id"] == theirs)
    assert row["skipped"] == accounts.NOT_REPLAYED and row["low"] is None           # (next to one of its own it is left out, and said so)
    assert b"/orders" not in _sent(lab) and b"/login" not in _sent(lab)
    assert not any(v in g for g in h.got for v in (TOKEN, OTHER, ALICE, "hunter2"))


def test_the_named_request_is_read_and_replayed_as_the_account_is_now(lab):
    """Without a login in its address, and without the session that the site answered it with. Only this one: not the same request made again."""
    def me(req):
        new = "" if b"renewed=no" in req else TOKEN
        return Srv.reply(f"<p>Account of alice</p><p>{new}</p>".encode(), extra=f"{HTML}{f'Set-Cookie: sid={new}; Path=/' if new else 'X-Y: 1'}\r\n") \
            if lab.site.who.get(lab.site.sid(req)) else Srv.reply(b"", "302 Found", "Location: /login\r\n")
    lab.site.pages["/me"] = me
    a, again = (lab.user(f"/me?access_token={JWT}&view=1", ALICE, headers=[["Accept", "text/html"]]) for _ in range(2))
    lab.site.pages["/me"] = lambda req: me(req + b"renewed=no")
    h = lab.start(a)
    got = h.c.get(f"/api/flows/{a}").json()
    assert got["resp_body"]["text"] == "<p>Account of alice</p><p>«session A»</p>" and ["Accept", "text/html"] in got["req_headers"]
    assert got["url"].endswith("/me?access_token=«session A»&view=1") and "not_shown" not in got
    assert h.c.get(f"/api/flows/{again}").json()["outline"]
    assert not h.c.get("/api/flows", params={"body_q": TOKEN[2:12]}).json()["flows"]
    _send(lab, "/renew", a), lab.site.srv.requests.clear()
    job = _authz(h, flow_ids=[a], low_headers="Cookie: sid=x", unauth=False)
    assert job["rows"][0]["orig_status"] == 200 and lab.seen()[0].startswith("new.") and ALICE not in lab.seen(), job
    assert not any(v in g for g in h.got for v in (TOKEN, ALICE, JWT))


def test_a_run_over_a_whole_host_says_how_many_requests_of_the_users_it_left_out(lab):
    conn = db.connect()
    try:
        conn.execute("DELETE FROM flows")
        conn.commit()
    finally:
        conn.close()
    theirs = {lab.user(f"/orders?sessionid={TOKEN}"), lab.user("/orders/4711"), lab.user(f"/x/{TOKEN}")}
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    job = _authz(h, host="127.0.0.1", low_headers="Cookie: sid=x", skip_writes=True)
    assert len(job["rows"]) == 1 and job["rows"][0]["flow_id"] not in theirs and job["users_requests"].startswith("3 recorded request(s)")
    assert _authz(h, host="127.0.0.1", path_prefix="/orders", low_headers="Cookie: sid=x", job=False).json()["detail"].count("(requests") == 1
    r = _authz(h, job=False, host="127.0.0.1", path_prefix=f"/x/{TOKEN[:3]}", low_headers="Cookie: sid=x")
    assert r.status_code == 400 and "bulunamadı" in r.json()["detail"]                # (a prefix is compared with what it reads)
    assert not any(TOKEN in g or OTHER in g for g in h.got)


SHOWN = {"/orders/4711": "/orders/4711", "/api/v2/user-profile": "/api/v2/user-profile", f"/reset/{TOKEN}": "/reset/«hidden»",
         "/i/AB12-CD34-EF56": "/i/«hidden»", "/u/550e8400-e29b-41d4-a716-446655440000/edit": "/u/«hidden»/edit", f"/mine;jsessionid={TOKEN}": "/mine;«hidden»",
         "/k/sid=abcd": "/k/«hidden»", f"/cb?code={TOKEN}&x=1&x=2#access_token={TOKEN}": "/cb?code=«hidden»&x=«hidden»", f"/?{TOKEN}": "/?«hidden»",
         f"/?{TOKEN}=1&user[name]=x": "/?«hidden»=«hidden»&user[name]=«hidden»", "/a/" + "word-" * 12: "/a/«hidden»",
         "/orders#anna": "/orders"}


@pytest.mark.parametrize("path", SHOWN)
def test_an_address_in_an_outline(path):
    assert accounts.address(path) == SHOWN[path]
    assert accounts.address(f"https://bob:pass@shop.example.test:8443{path}") == f"https://shop.example.test:8443{SHOWN[path]}"


@pytest.mark.parametrize("kind,body,names", [
    ("application/x-www-form-urlencoded", f"user=bob&{TOKEN}=1&csrf={TOKEN}", ["user", "«hidden»", "csrf"]),
    ("application/x-www-form-urlencoded", f"user=bob&{TOKEN}", []), ("application/x-www-form-urlencoded", '{"pin":"1234","q":"a=b"}', []),
    ("application/json", json.dumps({"items": [{"id": TOKEN}], TOKEN: 1}), ["items", "«hidden»"]), ("application/json", f'["{TOKEN}"]', []),
    ("application/json", '{"a": ', []), ("text/plain", "a=1", []), ("multipart/form-data; boundary=x", '--x\r\nname="a"\r\n\r\n1', [])])
def test_the_names_of_a_body_in_an_outline(kind, body, names):
    assert accounts._fields([["Content-Type", kind]], body.encode()) == names


def test_lists_searches_and_maps_have_the_outline_only(lab):
    """A session can stand anywhere in a request and its answer, under any name; so nothing but the outline is there to be found."""
    link = b'<a href="/private/report">report</a>'
    lab.site.pages["/token"] = lambda req: Srv.reply(link + json.dumps({"key": "pin-4711"}).encode(), extra="Content-Type: text/html; charset=utf-8\r\nX-Key: pin-4711\r\n")
    first = lab.user("/token", headers=[["X-Key", "pin-4711"]])
    lab.user("/token?next=pin-4711&q=1", method="POST", body_text='{"note": "pin-4711"}', headers=JSON)
    lab.human.post(f"/api/flows/{first}/annotate", json={"highlight": "red", "note": "pin-4711"})
    lab.user(f"/reset/{TOKEN}?{TOKEN}=1")
    h = lab.start(lab.user(sid=ALICE))
    get = lambda **p: {r["id"]: r for r in h.c.get("/api/flows", params=p).json()["flows"] if first <= r["id"] <= first + 1}          # noqa: E731
    rows = get()
    assert rows[first]["path"] == "/token" and rows[first + 1]["path"] == "/token?next=«hidden»&q=«hidden»"
    assert rows[first] == {k: rows[first].get(k) for k in rows[first]} and {k for k, v in rows[first].items() if v is not None} == {
        "id", "created_at", "source", "method", "scheme", "host", "port", "path", "url", "status_code", "resp_size", "outline"}
    for p in ({"body_q": "4711"}, {"q": "4711"}, {"q": "pin"}, {"body_q": "x-key"}, {"body_q": "report"}, {"body_q": "sid="}, {"highlighted_only": True}):
        assert not get(**p), p
    assert len(get(exclude="4711")) == 2 and not get(path_prefix="/token?next=p") and len(get(path_prefix="/token?next=")) == 1
    assert set(get(body_q="note")) == {first + 1} and set(get(body_q="text/html")) == {first, first + 1} and set(get(q="next=")) == {first + 1}
    got = mcp_server.get_flow(first + 1)
    assert got | {"url": ""} == {"id": first + 1, "url": "", "method": "POST", "status": 200, "body_parameters": ["note"], "req_size": 20,
                                 "content_type": "text/html", "resp_size": len(link) + 19, "not_shown": accounts.NOT_SHOWN}
    at = {"host": "127.0.0.1"}
    nodes = {n["path"]: n for n in h.c.get("/api/sitemap", params=at).json()["nodes"]}
    assert nodes["/token"]["params"] == ["next", "q"] and "/private/report" not in nodes
    ends = {(e["method"], e["path"]): e for e in h.c.get("/api/coverage", params=at | {"limit": 1000}).json()["endpoints"]}
    assert set(ends["POST", "/token"]["params"]) >= {"next", "q", "note"}
    assert not any("pin-4711" in g or TOKEN in g for g in h.got)
    seen = lab.human.get("/api/sitemap", params=at).json()["nodes"]
    assert "/private/report" in {n["path"] for n in seen} and "pin-4711" in lab.human.get("/api/flows", params={"body_q": "x-key"}).text


def test_no_search_tells_the_session_of_an_account(lab):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    _send(lab, "/echo", a)
    get = lambda q: h.c.get("/api/flows", params={"body_q": q}).json()["flows"]          # noqa: E731
    assert get('"b64": "x"') and not get(ALICE[:4]) and not get('"raw": "a') and not get("sid=a")


def test_websocket_messages_are_not_shown(lab):
    conn = db.connect()
    try:
        path, port = f"/ws?token={TOKEN}", lab.site.srv.port
        db.ws_flow_start(conn, flow_id="w1", created_at=time.time(), host="127.0.0.1", port=port, path=path, url=f"ws://127.0.0.1:{port}{path}")
        db.ws_insert_message(conn, flow_id="w1", created_at=time.time(), direction="s2c", type="text", content=b"lamp")
    finally:
        conn.close()
    lab.start()
    (row,) = mcp_server.get_ws_messages()
    assert row["path"] == "/ws?token=«hidden»" and row["messages"] == 1 and row["state"] == "open"
    for q in ("lamp", "zzz"):
        with pytest.raises(Exception, match="not shown"):
            mcp_server.get_ws_messages("w1", q=q)
    assert "lamp" in lab.human.get("/api/ws/flows/w1/messages").text


# -- a marker, a pattern, an error ----------------------------------------------------------------------
def _claim(h, url, **proof):
    return h.c.post("/api/agent/findings", json={"title": "t", "vuln_class": "sqli", "url": url, "evidence": "e",
                                                 "confidence": "high", "proof": proof}).json()


def test_a_proof_does_not_tell_what_the_engine_added(lab):
    """The reason of a refusal shows how two requests differ, without the start they share: half a value would not be recognised.
    And whether a number stands in a hidden value is no reason either."""
    a = lab.user(sid=ALICE)
    h = lab.start(a)

    def send(sid):
        return h.c.post("/api/repeater/send", json={"url": lab.site.origin + "/account", "headers": [["Cookie", f"lang=en; sid={sid}"]]}).json()["id"]
    with_session, other, start = _send(lab, "/account", a)["id"], send("zz"), send("a")
    said = {}
    for delay in (7, 8):
        r = _claim(h, lab.site.origin + "/account", kind="timing", flow_id=with_session, double_flow_id=other, baseline_flow_id=start, min_delay_s=delay)
        said[delay] = json.dumps(r, ensure_ascii=False).replace(f"{delay}", "N")
        assert "must contain the delay" in said[delay] and "«session A»" in said[delay], r
        assert not any(unquote(ALICE)[i:i + 5] in json.dumps(r) for i in range(len(unquote(ALICE)) - 5)), r
    assert said[7] == said[8] and "7" in ALICE and "8" in ALICE


@pytest.mark.parametrize("kind", ["timing", "differential", "state_change"])
def test_two_values_of_one_account_are_no_difference_of_one_parameter(lab, kind):
    """Both read as «session A». The site answers by the session, not by the parameter that is claimed to matter."""
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    post = {"method": "POST", "headers": [["Content-Type", "application/x-www-form-urlencoded"]]} if kind == "state_change" else {}
    send = lambda x: _send(lab, "/p" if post else f"/p?x={x}", a, **post, **({"body_text": f"x={x}"} if post else {}))["id"]        # noqa: E731

    def claim(old, new):
        ids = [f() for f in old]
        _send(lab, "/renew", a) if new else None
        ids += [f() for f in new]
        names = {"timing": ("baseline_flow_id", "flow_id", "double_flow_id"), "state_change": ("control_action_flow_id", "action_flow_id", "check_flow_id")}
        given = dict(zip(names[kind], ids)) if kind in names else {"original_flow_id": ids[0], "true_flow_ids": ids[1:3], "false_flow_ids": ids[3:]}
        given |= {"timing": {"min_delay_s": 1}, "state_change": {"marker": "you are a member now"}}.get(kind, {})
        return json.dumps(_claim(h, lab.site.origin + "/p", kind=kind, **given), ensure_ascii=False)
    check = lambda: _send(lab, "/check", a)["id"]        # noqa: E731
    steps = {"timing": [lambda: send("0"), lambda: send("1"), lambda: send("2")], "state_change": [lambda: send("a"), lambda: send("b"), check],
             "differential": [lambda n=n: send(n) for n in ("1", "1%20and%201%3D1", "1%20and%202%3D2", "1%20and%201%3D2", "1%20and%202%3D3")]}[kind]
    said = claim(steps[:1], steps[1:])
    assert "different values of an account" in said and ALICE[:6] not in said and "new." not in said
    assert "different values of an account" not in claim(steps, [])


def test_the_control_of_a_bare_delay_has_the_same_session_and_is_a_flow_of_the_run(lab):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    send = lambda x, d: _send(lab, f"/p?x={x}&d={d}", a)["id"]          # noqa: E731
    base, one, two, good = send("evil", 0), send("evil", 1), send("evil", 2), send("good", 2)
    claim = lambda **more: json.dumps(_claim(h, lab.site.origin + "/p", kind="timing", baseline_flow_id=base, flow_id=one,      # noqa: E731
                                             double_flow_id=two, min_delay_s=1, **more), ensure_ascii=False)
    assert "d: the delay is a bare number there" in claim()
    assert "payload not slow enough" in claim(control_flow_id=good)
    _send(lab, "/renew", a)
    said = claim(control_flow_id=send("good", 2))
    assert "the control flow" in said and "different values of an account" in said and ALICE[:6] not in said and "new." not in said
    assert "a proof may only use flows you sent yourself" in claim(control_flow_id=lab.user("/p?x=good&d=2", sid=ALICE))


def test_where_every_answer_renews_the_login_a_race_sends_two_requests_with_one(lab):
    """What the reason above tells the agent to do there."""
    renews = lambda req: Srv.reply(f"<p>orders of {lab.site.who.get(lab.site.sid(req))}</p>".encode(), extra=f"Set-Cookie: sid={lab.site.renewed(req)}; Path=/\r\n")  # noqa: E731
    lab.site.pages["/always"] = renews
    lab.human.post("/api/agent/policy", json={"approval": {"race": "allow"}})
    a = lab.user(sid=ALICE)
    h = lab.start(a)

    def claim(ids):
        return json.dumps(_claim(h, lab.site.origin + "/always", kind="timing", min_delay_s=1, **dict(zip(("baseline_flow_id", "flow_id", "double_flow_id"), ids))))
    said = claim([_send(lab, f"/always?x={x}", a)["id"] for x in (0, 1, 2)])
    assert "in one run_race" in said and "lets a human approve that first; without it, record the finding without a proof" in said
    r = h.c.post("/api/race/run", json={"host": "127.0.0.1", "port": lab.site.srv.port, "requests": [{"path": f"/always?x={x}", "session_from_flow_id": a} for x in (0, 1, 2)]})
    ids = [s["id"] for s in sorted(r.json()["samples"], key=lambda s: s["index"])]
    assert "different values of an account" not in claim(ids)


def test_one_account_is_not_two_people(lab):
    """replay_marker, the site renewed the session in between: the exploit, the control and the owner are told apart by their account."""
    lab.site.who[carol := "ca.99aa88bb77cc66dd"] = "carol"
    both = "device=d9f8e7a6b5c4d3e2f1a0"                                            # (one browser, or one office: no sign of one account)
    a, b, c = (lab.user(sid=f"{sid}; {both}; {more}") for sid, more in ((ALICE, "remember_token=r1a2b3c4d5"), (BOB, "x=1"), (carol, "nick=Account of bobby")))
    h = lab.start(a, b, c)
    send = lambda path, f: _send(lab, path, f)["id"]          # noqa: E731
    first = {n: send("/x", f) for n, f in zip("abc", (a, b, c))}
    _send(lab, "/renew", a), _send(lab, "/renew", b), _send(lab, "/renew", c)
    claim = lambda ex, ctl, owner, marker="Account of bob": json.dumps(h.c.post("/api/agent/findings", json={          # noqa: E731
        "title": "t", "vuln_class": "idor", "url": lab.site.origin + "/x", "evidence": "e", "confidence": "high", "proof": {
            "kind": "replay_marker", "flow_id": ex, "control_flow_id": ctl, "owner_flow_id": owner, "marker": marker}}).json(), ensure_ascii=False)
    for who, ids in (("A", (first["a"], first["b"], send("/account", a))), ("A", (first["a"], send("/x", a), send("/account", b))),
                     ("B", (first["a"], first["b"], send("/account", b)))):
        assert f"both sent with account {who} of this run" in claim(*ids)
    typed = [_send(lab, "/x", f, headers=[["Cookie", f"remember_token=zz{f}"]])["id"] for f in (a, c)]         # (in place of the account's, or a new one)
    _send(lab, "/renew", a)
    assert "both sent with account A of this run" in claim(*typed, send("/account", a))
    other = claim(first["a"], first["c"], send("/account", b))
    assert "both sent with account" not in other and "is also in what the engine added to flow" in other          # (the name in a cookie of C)


def test_what_a_reason_quotes_is_cleaned_before_it_is_cut(lab):
    from blackwall import authz
    from blackwall.proof import flows
    h = lab.start(lab.user(sid=ALICE))
    text = "x" * 110 + " " + ALICE
    assert ALICE[:5] in flows._scrub(text) and ALICE[5:] in flows._shown("cookie:sid", ALICE, ALICE[:5] + "-") and ALICE[:5] in authz.snippet(text, 120)
    token = agentpolicy.current.set((h.id, h.id))
    try:
        assert ALICE[:5] not in flows._scrub(text) and ALICE[5:] not in flows._shown("cookie:sid", ALICE, ALICE[:5] + "-")
        assert ALICE[:5] not in authz.snippet(text, 120)
    finally:
        agentpolicy.current.reset(token)


def test_a_marker_is_looked_for_in_what_was_shown(lab):
    from blackwall.agentpolicy.runs import current
    from blackwall.proof import markers, replay
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    fid = _send(lab, "/echo", a)["id"]
    conn = db.connect()
    try:
        row = db.get_flow_raw(conn, fid)
    finally:
        conn.close()
    assert markers.marker_in_request(row, ALICE) and replay._holds(_flow(fid), ALICE)               # the user's own tools: as it was
    token = current.set((h.id, h.id))
    try:
        assert accounts.mine() and not markers.marker_in_request(row, ALICE) and not replay._holds(_flow(fid), ALICE[:9])
        assert markers.marker_in_request(row, "/echo") and replay._holds(_flow(fid), '"b64"')
    finally:
        current.reset(token)


def test_a_goal_is_checked_on_what_was_shown(lab):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    fid = _send(lab, "/echo", a)["id"]
    say = lambda text: h.c.post("/api/agent/goal", json={"target": lab.site.origin, "flow_ids": [fid], "text": text}).json()          # noqa: E731
    assert say(ALICE[:10]) == say("al.0000000") and "does not contain" in str(say(ALICE))


def test_patterns_see_what_is_shown(lab):
    a, b = lab.user("/echo", ALICE), lab.user(sid=BOB)
    a = lab.user(sid=ALICE)
    h = lab.start(a, b)
    echo = _send(lab, "/echo", a)["id"]
    rows = [_authz(h, flow_ids=[echo], low_from_flow_id=b, enforce_regex=rx)["rows"][0]["low"] for rx in (f'"raw": "{BOB[:4]}', '"raw": "zzzz')]
    assert rows[0]["verdict"] == rows[1]["verdict"] and rows[0]["reason"] == rows[1]["reason"]
    job = h.c.post("/api/intruder/start", json={
        "request_text": f"GET /echo?n=§1§ HTTP/1.1\nHost: 127.0.0.1:{lab.site.srv.port}\n\n", "scheme": "http", "host": "127.0.0.1",
        "port": lab.site.srv.port, "payload_sets": [["1"]], "session_from_flow_id": a, "grep": [ALICE[:6], '"b64"'],
        "grep_extract": ['"raw": "([^"]*)"', '"raw": "(.{5})']}).json()["job_id"]          # (five letters nobody would recognise later)
    got = _wait_job(h.c, f"/api/intruder/status/{job}")["results"][0]
    assert got["grep"] == [False, True] and got["extract"] == ["«session A»", "«sess"], got


# -- cut values -----------------------------------------------------------------------------------------
def test_a_value_that_is_cut_is_known(lab):
    a = lab.user(headers=[["Authorization", f"Bearer {JWT}"]], sid=ALICE)
    lab.site.pages["/part"] = lambda req: Srv.reply(JWT[5:45].encode(), "206 Partial Content", "Content-Range: bytes 5-44/300\r\n")
    lab.site.pages["/long"] = lambda req: Srv.reply(("x" * 90 + " " + JWT).encode())
    h = lab.start(a)
    assert "«session A»" in _send(lab, "/part", a)["resp_body"]["text"]
    part, long = (_send(lab, p, a)["id"] for p in ("/part", "/long"))
    for row in _authz(h, flow_ids=[part, long], low_from_flow_id=a, priv_from_flow_id=a)["rows"]:
        assert not any(JWT[i:i + 8] in json.dumps(row) for i in range(len(JWT) - 8)), row
    v = accounts.Values()
    v.add(JWT, "«s»", True)
    assert v.hide(f"see {JWT[:20]}", "end") == "see «s»" and v.hide(f"{JWT[9:]} end", "both") == "«s» end"
    assert v.hide(f"title {JWT[:12]}…", "…") == "title «s»…"
    assert v.hide(f"see {JWT[:20]}") == f"see {JWT[:20]}"           # the agent's own guess at it: no answer
    assert v.hide(f"see {JWT[:7]}", "end") == f"see {JWT[:7]}"


def _ranges(req):
    """A page with the cookie in it that answers a Range, one or several."""
    body = b'{"sid": "' + re.search(rb"(?i)sid=([^;\r]*)", req)[1] + b'", "text": "' + b"x" * 400 + b'"}'
    asked = [(int(x), int(y)) for x, y in re.findall(rb"(\d+)-(\d+)", (re.search(rb"(?i)\r\nrange: bytes=([^\r]*)", req) or [b"", b""])[1])]
    parts = [(body[x:y + 1], f"Content-Range: bytes {x}-{y}/{len(body)}\r\n") for x, y in asked]
    if len(parts) < 2:
        return Srv.reply(*((parts[0][0], "206 Partial Content", parts[0][1]) if parts else (body, "200 OK")))
    text = b"".join(b"\r\n--part\r\nContent-Type: text/html\r\n" + head.encode() + b"\r\n" + part for part, head in parts) + b"\r\n--part--\r\n"
    return Srv.reply(text, "206 Partial Content", "Content-Type: multipart/byteranges; boundary=part\r\n")


@pytest.mark.parametrize("span", ["11-60", "0-26", "12-27", "0-8, 11-60", "11-27, 12-30"])
def test_every_tool_knows_a_value_whose_ends_a_range_cut_off(lab, span):
    """ALICE stands at 9 to 34. What is searched or compared would else tell it letter by letter."""
    lab.site.pages["/part"] = _ranges
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    left = [ALICE[i:i + 8] for i in range(len(ALICE) - 7)]
    head = f"GET /part?x=§1§ HTTP/1.1\nHost: 127.0.0.1:{lab.site.srv.port}\nRange: bytes={span}\n\n"
    job = h.c.post("/api/intruder/start", json={"host": "127.0.0.1", "port": lab.site.srv.port, "scheme": "http", "session_from_flow_id": a,
                                                "request_text": head, "payload_sets": [["1"]], "grep": left, "grep_extract": ["(.{8})\"", "\"(.{8})", "(F3a91c2)", "(5b8d06)", "(3a91c)", "(8d06)"]}).json()["job_id"]
    while (got := h.c.get(f"/api/intruder/status/{job}").json())["state"] == "running":
        time.sleep(0.02)
    row = got["results"][0]
    assert row["status"] == 206 and True not in row["grep"] and not any(row["extract"][2:]) and "«session A»" in h.c.get(f"/api/intruder/result/{job}/0").text, row
    fid = _send(lab, "/part", a, headers=[["Range", f"bytes={span}"]])["id"]
    assert "«session A»" in h.c.get(f"/api/flows/{fid}").json()["resp_body"]["text"]
    for part in left:
        assert not h.c.get("/api/flows", params={"body_q": part}).json()["flows"], part
    answers = [re.sub(r'"grep_terms": \[.*?\]', "", g) for g in h.got]          # (those the agent wrote)
    assert not any(part in g for g in answers for part in left)


def test_a_short_value_is_not_shown_in_the_headers_of_an_attack(lab):
    """In text it is not looked for, but as the value of a session header it is known."""
    lab.site.who["kq7x2"] = "alice"
    lab.site.pages["/short"] = lambda req: Srv.reply(b"ok", extra="Set-Cookie: sid=kq7x2; Path=/\r\n")
    a = lab.user(sid="kq7x2")
    h = lab.start(a)
    job = h.c.post("/api/intruder/start", json={"host": "127.0.0.1", "port": lab.site.srv.port, "scheme": "http", "session_from_flow_id": a, "payload_sets": [["1"]],
                                                "request_text": f"GET /short?x=§1§ HTTP/1.1\nHost: 127.0.0.1:{lab.site.srv.port}\n\n"}).json()["job_id"]
    while h.c.get(f"/api/intruder/status/{job}").json()["state"] == "running":
        time.sleep(0.02)
    got = h.c.get(f"/api/intruder/result/{job}/0").text
    assert "sid=«session A»; Path=/" in got and "kq7x2" not in got


def test_what_the_agent_wrote_itself_is_not_taken_for_a_part(lab):
    """Else it could try out the start of a value, letter by letter, in the payloads of an attack whose answers are 206."""
    a = accounts.Account("A", {"id": 1, "url": "http://h/", "req_headers": json.dumps([["Cookie", f"sid={ALICE}"]]), "resp_headers": None})
    row = {"status": 206, "payloads": [ALICE[:9]], "url": f"http://h/?x={ALICE[:9]}", "extract": [ALICE[:9]]}
    assert accounts.hidden([a], row) == row | {"extract": ["«session A»"]}


@pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")
def test_the_text_of_a_page_is_cleaned_before_it_is_cut(lab):
    lab.site.pages["/long"] = lambda req: Srv.reply(f"<title>{'t' * 190} {ALICE}</title><p>{'x' * 40} {ALICE}</p>".encode(), extra=HTML)
    h = lab.start(lab.user(sid=ALICE, headers=[["User-Agent", "Recorded/1"]]))
    out = h.c.post("/api/agent/browse", json={"url": lab.site.origin + "/long", "session_from_flow_id": h.accounts[0].flow_id, "max_text": 53})
    assert out.status_code == 200 and out.json()["text"] == f"{'x' * 40} «session A»" and out.json()["title"] == f"{'t' * 190} «session A»…"
    assert lab.site.srv.requests and all(b"User-Agent: Recorded/1\r\n" in r for r in lab.site.srv.requests)       # (the browser of its session)


# -- what is hidden, and what is not ---------------------------------------------------------------------
PLAIN = ["eu-west-1", "2026-12-25", "10.12.2026", "1.25000000", "1920x1080", "dark2024", "Europe/Istanbul", "tr-TR.utf8", "customer_basic_2",
         "127.0.0.1:33799", "list-compact-v2", "/account/orders", "premium-monthly", "alice_smith1"]


def test_ordinary_words_stay_readable():
    """A cookie also holds a region, a date or a path: hiding these in every page would spoil it."""
    cookie = "; ".join(f"c{i}={v}" for i, v in enumerate(PLAIN))
    a = accounts.Account("A", {"id": 1, "url": "http://t.example.test/a", "req_headers": json.dumps([["Cookie", f"sid={ALICE}; {cookie}"]])})
    text = " | ".join(PLAIN)
    assert accounts.hidden([a], {"body": f"{text} | {ALICE}"}) == {"body": f"{text} | «session A»"}
    assert not any(accounts._odd(v, True) for v in PLAIN) and accounts._odd(ALICE, True) and accounts._odd(TOKEN, False)


def test_the_forms_that_are_kept_are_limited(monkeypatch):
    monkeypatch.setattr(accounts, "MAX_FORMS", 300)
    a = accounts.Account("A", {"id": 1, "url": "http://t.example.test/a", "req_headers": json.dumps([["Cookie", f"sid={ALICE}"]])})
    now = "new.1a7c3e9b5d1f2"           # (it must outlive every cookie that comes after it)
    a.adopt(accounts.given(a, a.rows, a.url, [["Set-Cookie", f"sid={now}; Path=/"]])[0])
    size = []
    for i in range(3000):
        rows, _ = accounts.given(a, a.rows, a.url, [["Set-Cookie", f"n{i}=r{i}a7c3e9b5d1f2{i}; Path=/"]])
        a.adopt(rows)
        size.append(len(a.values.forms) + len(a.values.exact))
    assert len(a.rows) <= accounts.MAX_COOKIES + 1 and max(size[2000:]) <= max(size[:1500]), (max(size), len(a.rows))
    page = f"{ALICE} {now} {a.rows[-1]['value']}"
    assert accounts.hidden([a], page) == " ".join(["«session A»"] * 3)
    assert dict(a.renewed(a.url, a.headers))["Cookie"].startswith(f"sid={now}")


# -- a CSRF token the agent writes back --------------------------------------------------------------------
class _Whole(Srv):
    """Answers once the body is there, too."""

    def _one(self, conn):
        with conn:
            conn.settimeout(3)
            data = b""
            while b"\r\n\r\n" not in data or len(data.split(b"\r\n\r\n", 1)[1]) < int((re.search(rb"(?i)content-length: *(\d+)", data) or [0, 0])[1]):
                data += (chunk := conn.recv(65536))
                if not chunk:
                    return
            self.requests.append(data)
            conn.sendall(self.respond(data))


def _shop(lab):
    """A double submit: the field of the form must be what the cookie csrf_token is."""
    lab.site.srv.close()
    lab.site.srv = _Whole(respond=lab.site._answer)
    lab.site.origin = f"http://127.0.0.1:{lab.site.srv.port}"
    sent = lambda req: re.search(r"csrf_token=([^;\r\n]*)", req.decode("latin-1").split("\r\n\r\n")[0])          # noqa: E731

    def save(req):
        head, _, body = req.decode("latin-1").partition("\r\n\r\n")
        want = sent(req)[1]
        field = re.search(r"(?:csrf=|\"csrf\": ?\")([^&\"]*)", body) or re.search(r"(?im)^x-csrf-token: *([^\r\n]*)", head)
        ok = field and field[1] == want and f"content-length: {len(body)}" in head.lower()
        return Srv.reply(b"saved" if ok else b"bad token", "200 OK" if ok else "403 Forbidden")
    lab.site.pages["/form"] = lambda req: Srv.reply(f"<form><input name=csrf value={sent(req)[1]}></form>".encode(), extra=HTML)
    lab.site.pages["/save"] = save


@pytest.mark.parametrize("how", ["form", "json", "header"])
def test_a_csrf_token_can_be_written_back_as_it_was_shown(lab, how):
    _shop(lab)
    value = "c5rfA1b2C3d4E5f6G7h8"
    a, b = lab.user(headers=[["Cookie", f"sid={ALICE}; csrf_token={value}"]], sid=""), lab.user(sid=BOB)
    h = lab.start(a, b)
    page = _send(lab, "/form", a)["resp_body"]["text"]
    mark = re.search(r"value=([^>]*)>", page)[1]
    assert mark == "«session A csrf_token»" and value not in page
    kw = {"form": {"body_text": f"csrf={mark}&name=x", "headers": [["Content-Type", "application/x-www-form-urlencoded"]]},
          "json": {"body_text": json.dumps({"csrf": mark, "name": "x"}), "headers": [["Content-Type", "application/json"]]},
          "header": {"body_text": "name=x", "headers": [["X-CSRF-Token", mark]]}}[how]
    d = _send(lab, "/save", a, method="POST", **kw)
    assert d["resp_body"]["text"] == "saved", d
    assert value in json.dumps(_flow(d["id"])) and value not in json.dumps(h.c.get(f"/api/flows/{d['id']}").json())      # History: as sent
    lab.site.srv.requests.clear()
    for fid, text, why in ((b, mark, "stands for a value of account A"), (None, mark, "goes without a session"), (a, "«session A»", "never written into")):
        r = h.c.post("/api/repeater/send", json={"method": "POST", "url": lab.site.origin + "/save", "body_text": f"csrf={text}",
                                                 **({"session_from_flow_id": fid} if fid else {})})
        assert r.status_code == 400 and why in r.json()["detail"], r.text
    assert not lab.site.srv.requests


def test_an_attack_and_a_race_write_it_back_too(lab):
    _shop(lab)
    lab.human.post("/api/agent/policy", json={"approval": {"race": "allow"}})
    a = lab.user(headers=[["Cookie", f"sid={ALICE}; csrf_token=c5rfA1b2C3d4E5f6G7h8"]], sid="")
    lab.start(a)
    body = "csrf=«session A csrf_token»&name=§1§"
    out = mcp_server.run_intruder(f"POST /save HTTP/1.1\nHost: 127.0.0.1:{lab.site.srv.port}\nContent-Type: application/x-www-form-urlencoded\n\n{body}",
                                  [["1", "22"]], target=lab.site.origin, session_from_flow_id=a)
    assert [r["status"] for r in out["results"]] == [200, 200], out
    out = mcp_server.run_race(lab.site.origin + "/save", "POST", {"Content-Type": "application/x-www-form-urlencoded"}, body.replace("§", ""),
                              copies=2, session_from_flow_id=a)
    assert [r["status"] for r in out["results"]] == [200, 200], out


# -- the check at the start ------------------------------------------------------------------------------
MENU = "".join(f"<li><a href='/p{i}'>lamp {chr(97 + i % 26) * 4}</a> costs %s</li>\n" for i in range(40))


def _menu_site(lab, alive):
    """A large menu in the currency of a cookie, and a small box that says who is logged in."""
    def page(req):
        coin = "lira" if b"cur=TRY" in req else "dollar"
        user = lab.site.who.get(lab.site.sid(req)) if alive["on"] else None
        return Srv.reply((MENU.replace("%s", coin) + (f"<b>Welcome {user}</b>" if user else "<a href=/login>Log in</a>")).encode(), extra=HTML)
    lab.site.pages["/menu"] = page


def test_a_page_that_only_another_cookie_changes_shows_no_login(lab):
    alive = {"on": True}
    _menu_site(lab, alive)
    a = lab.user("/menu", "", headers=[["Cookie", f"cur=TRY; sid={ALICE}"]])
    assert lab.mint(a).status_code == 200                   # a small box is enough ...
    alive["on"] = False
    r = lab.mint(a)                                         # ... and the currency is not
    assert r.status_code == 400 and "the same page without the session" in r.json()["detail"], r.text


def test_the_broken_login_is_nobodys():
    h = [["Cookie", f"lang=en; cur=TRY; sid={ALICE}"], ["Authorization", f"Bearer {TOKEN}"], ["X-CSRF-Token", "c5rfA1b2C3d4"], ["Accept", "a1"]]
    got = dict(hunt_login._broken(accounts.Account("A", {"id": 1, "url": "http://t.example.test/a", "req_headers": json.dumps(h)})))
    assert got["Cookie"].startswith("lang=en; cur=TRY; sid=x") and ALICE not in got["Cookie"] and got["Cookie"].count("%") == ALICE.count("%")
    assert got["Authorization"].startswith("Bearer x") and TOKEN not in got["Authorization"]
    assert got["X-CSRF-Token"] == "c5rfA1b2C3d4" and got["Accept"] == "a1"
    assert hunt_login._other("1001") == "x2112"         # (not the number of somebody else)


def test_an_ended_session_that_has_a_page_of_its_own_does_not_start(lab):
    alive = {"on": True}
    lab.site.pages["/box"] = lambda req: Srv.reply(b"", "302 Found", "Location: /login\r\n") if not lab.site.sid(req) else Srv.reply(
        (MENU + ("<h1>Orders of alice</h1>" if alive["on"] and lab.site.sid(req) == ALICE else "<h1>It has expired</h1>")).encode(), extra=HTML)
    a = lab.user("/box", ALICE)
    assert lab.mint(a).status_code == 200
    alive["on"] = False
    assert "the same page without the session" in lab.mint(a).json()["detail"]


def test_a_small_box_still_tells_that_the_account_is_logged_out(lab):
    alive = {"on": True}
    _menu_site(lab, alive)
    h = lab.start(lab.user("/menu", "", headers=[["Cookie", f"cur=TRY; sid={ALICE}"]]))
    a, who = h.accounts[0], agentpolicy.runs.current
    token = who.set((h.id, h.id))
    try:
        assert a.shows == {"Welcome", "alice", "b"} and hunt_login.check(a)[0] is True
        alive["on"] = False
        assert hunt_login.check(a)[0] is False
    finally:
        who.reset(token)


def test_two_sessions_of_one_user_do_not_start(lab):
    lab.site.who["al.9988776655443322"] = "alice"
    a, a2, b = lab.user(sid=ALICE), lab.user(sid="al.9988776655443322"), lab.user(sid=BOB)
    for given in ((a, a2), (a, b, a2), (b, a, a2)):
        r = lab.mint(*given)
        assert r.status_code == 400 and "they are the same user" in r.json()["detail"], r.text
    assert lab.mint(a, b).status_code == 200


@pytest.mark.parametrize("how", ["a new session", "the value of the other account"])
def test_an_account_does_not_become_the_other_one(lab, how):
    """B opens a link that logs in as A: from then on every comparison of the two would be one of A with itself."""
    def link(req):
        new = ALICE
        if how == "a new session":
            new = f"new.{next(lab.site.n)}a7c3e9b5d1f2"
            lab.site.who[new] = "alice"
        return Srv.reply(b"ok", extra=f"Set-Cookie: sid={new}; Path=/\r\n")
    lab.site.pages["/switch"] = link
    a, b = lab.user(sid=ALICE), lab.user(sid=BOB)
    h = lab.start(a, b)
    if how != "a new session":          # (also where a new login is taken at once)
        h.accounts[1].rolls = True
    _send(lab, "/switch", b, method="POST" if how == "a new session" else "GET")
    assert "Account of bob" in _send(lab, "/orders", b)["resp_body"]["text"] and "Account of alice" in _send(lab, "/orders", a)["resp_body"]["text"]


@pytest.mark.parametrize("name", ["X-Auth-Token", "X-Api-Key"])
def test_an_account_that_is_only_a_header(lab, name):
    lab.site.pages["/api/me"] = lambda req: Srv.reply(b'{"me": "alice"}') if f"{name}: {TOKEN}".lower().encode() in req.lower() else \
        Srv.reply(b'{"error": "x"}', "401 Unauthorized")
    a = lab.user("/api/me", "", headers=[[name, TOKEN]])
    h = lab.start(a)
    d = _send(lab, "/api/me", a)
    assert d["status_code"] == 200 and "alice" in d["resp_body"]["text"] and not any(TOKEN in g for g in h.got)
    assert "«session A»" in json.dumps(h.c.get(f"/api/flows/{d['id']}").json()["req_headers"], ensure_ascii=False)


# -- a redirect ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("code", ["302 Found", "307 Temporary Redirect"])
def test_nothing_of_the_session_follows_a_redirect_to_another_origin(lab, code):
    other = Srv("127.0.0.1")
    try:
        token = "c5rfA1b2C3d4E5f6G7h8"
        lab.site.pages["/away"] = lambda req: Srv.reply(b"", code, f"Location: http://127.0.0.1:{other.port}/in\r\n")
        lab.site.pages["/near"] = lambda req: Srv.reply(b"", code, "Location: /account\r\n")
        a = lab.user(headers=[["Cookie", f"sid={ALICE}; csrf_token={token}"], ["X-CSRF-Token", token], ["X-Auth-Token", TOKEN]], sid="")
        h = lab.start(a)
        go = lambda path, **kw: h.c.post("/api/repeater/send", json={          # noqa: E731
            "url": lab.site.origin + path, "session_from_flow_id": a, "follow_redirects": True, "headers": [["X-View", "list"]]} | kw).json()
        assert go("/away")["status_code"] == 200 and len(other.requests) == 1
        assert b"X-View: list" in other.requests[0]
        assert not any(x in other.requests[0].lower() for x in (b"x-csrf-token", b"x-auth-token", b"cookie", token.encode().lower()))
        go("/near")
        assert token.encode() in lab.site.srv.requests[-1] and lab.site.srv.requests[-1].startswith(b"GET /account")
        d = go("/away", method="POST", body_text="csrf=«session A csrf_token»", headers=[["Content-Type", "application/x-www-form-urlencoded"]])
        assert (d["status_code"] == 307) == code.startswith("307") and not any(token.encode() in r for r in other.requests)
    finally:
        other.close()


def test_speed_of_reading_a_large_answer(lab):
    """Every answer to the agent goes through it."""
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    big = TEXT * 5000
    t = time.perf_counter()
    for _ in range(3):
        accounts.hidden(h.accounts, {"text": big})
    assert time.perf_counter() - t < 3
