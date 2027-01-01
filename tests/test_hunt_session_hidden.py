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


# -- only the sessions it was given --------------------------------------------------------------------
@pytest.mark.parametrize("what", ["a password", "the URL", "the body", "another login"])
def test_a_request_of_the_users_is_not_replayed_with_what_is_hidden_in_it(lab, what):
    """run_authz with an account as its session: the user's own login went along in the rest of the request."""
    bearer = [["Authorization", f"Bearer {TOKEN}"]]
    theirs = {"a password": lambda: lab.user("/login", "", "POST", body_text="user=admin&password=hunter2"),
              "the URL": lambda: lab.user(f"/orders?sessionid={TOKEN}"),
              "the body": lambda: lab.user("/orders", method="POST", body_text=json.dumps({"access_token": TOKEN, "q": 1})),
              "another login": lambda: lab.user("/orders", ALICE, headers=bearer)}[what]()
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    own = _send(lab, "/account", a)["id"]
    lab.site.srv.requests.clear()
    r = _authz(h, job=False, flow_ids=[theirs], low_from_flow_id=own)
    why = {"a password": "a password", "the URL": "a value in its URL", "the body": "a value in its body",
           "another login": "does not use the session it was recorded with"}[what]
    assert r.status_code in (400, 403) and why in r.json()["detail"] and r.json()["detail"].count("Nothing was sent") == 1, r.text
    assert not lab.site.srv.requests
    job = _authz(h, flow_ids=[theirs, own], low_from_flow_id=own)            # next to one of its own it is left out, and said so
    assert any(why in (x.get("skipped") or "") and x["flow_id"] == theirs for x in job["rows"]), job
    assert TOKEN.encode() not in _sent(lab) and b"hunter2" not in _sent(lab)
    assert not any(v in g for g in h.got for v in (TOKEN, OTHER, ALICE, "hunter2"))         # (the row of what is left out names its URL)


def test_a_run_over_a_whole_host_names_no_session_of_the_users(lab):
    """What is skipped is listed too: a state-changing request, and one with a session in its URL."""
    lab.user(f"/save?sessionid={TOKEN}", method="POST", body_text="a=1"), lab.user(f"/orders?sessionid={TOKEN}"), lab.user("/orders")
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    job = _authz(h, host="127.0.0.1", low_from_flow_id=a, priv_from_flow_id=a, skip_writes=True)
    assert sum("sessionid=«hidden»" in r["url"] for r in job["rows"]) == 2 and not any(TOKEN in g or OTHER in g for g in h.got), job["rows"]


def test_a_header_of_the_users_that_is_hidden_stays_behind(lab):
    theirs, a = lab.user("/orders", headers=[["X-Acme", TOKEN], ["X-View", "list"]]), lab.user(sid=ALICE)
    lab.start(a)
    lab.user("/open", "", headers=[["X-Unused", "1"]])
    h = lab.start(a)
    job = _authz(h, flow_ids=[theirs], low_from_flow_id=a, priv_from_flow_id=a)
    hidden = dict(h.c.get(f"/api/flows/{theirs}").json()["req_headers"])["X-Acme"] == accounts.HIDDEN
    assert hidden and TOKEN.encode() not in _sent(lab) and b"X-View: list" in _sent(lab), job
    assert OTHER.encode() not in _sent(lab) and set(lab.seen()) <= {ALICE, ""}


# -- a search finds what can be read --------------------------------------------------------------------
def test_no_search_and_no_list_tells_a_session_of_the_users(lab):
    lab.site.pages["/token"] = lambda req: Srv.reply(json.dumps({"token": TOKEN, "plan": "basic"}).encode())
    first = lab.user("/token")
    lab.user(f"/cb?sessionid={TOKEN}&x=1"), lab.user(f"/mine;jsessionid={TOKEN}")
    h = lab.start()
    get = lambda **p: [r for r in h.c.get("/api/flows", params=p).json()["flows"] if r["id"] >= first]          # noqa: E731
    assert {r["path"] for r in get()} == {"/token", "/cb?sessionid=«hidden»&x=1", "/mine;jsessionid=«hidden»"}
    assert len(get(body_q="basic")) == 1 and len(get(q="sessionid")) == 2
    for part in (TOKEN, TOKEN[:5], OTHER[:6]):
        assert not get(body_q=part) and not get(q=part), part
    for path in ("/api/coverage", "/api/sitemap"):
        r = h.c.get(path, params={"host": "127.0.0.1"})
        assert r.status_code == 200 and TOKEN not in r.text, path
    r = _authz(h, job=False, host="127.0.0.1", path_prefix=f"/cb?sessionid={TOKEN[:3]}", low_headers="Cookie: sid=x")
    assert r.status_code == 400 and "bulunamadı" in r.json()["detail"] and not lab.site.srv.requests, r.text
    assert {TOKEN in r["path"] for r in lab.human.get("/api/flows").json()["flows"] if r["id"] >= first} == {True, False}


def test_no_search_tells_the_session_of_an_account(lab):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    _send(lab, "/echo", a)
    get = lambda q: h.c.get("/api/flows", params={"body_q": q}).json()["flows"]          # noqa: E731
    assert get('"b64": "x"') and not get(ALICE[:4]) and not get('"raw": "a') and not get("sid=a")


def test_a_websocket_message_is_searched_as_it_is_shown(lab):
    conn = db.connect()
    try:
        path, port = f"/ws?token={TOKEN}", lab.site.srv.port
        db.ws_flow_start(conn, flow_id="w1", created_at=time.time(), host="127.0.0.1", port=port, path=path, url=f"ws://127.0.0.1:{port}{path}")
        db.ws_insert_message(conn, flow_id="w1", created_at=time.time(), direction="s2c", type="text",
                             content=json.dumps({"session_token": TOKEN, "room": "lamp"}).encode())
    finally:
        conn.close()
    h = lab.start()
    url = h.c.get("/api/ws/flows").json()["flows"][0]["url"]
    assert url.endswith("?token=«hidden»")
    get = lambda q: h.c.get("/api/ws/flows/w1/messages", params={"q": q}).json()["messages"]          # noqa: E731
    assert len(get("lamp")) == 1 and len(get("«hidden»")) == 1 and TOKEN not in json.dumps(get("")) and not get(TOKEN[:4])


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


@pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")
def test_the_text_of_a_page_is_cleaned_before_it_is_cut(lab):
    lab.site.pages["/long"] = lambda req: Srv.reply(f"<title>{'t' * 190} {ALICE}</title><p>{'x' * 40} {ALICE}</p>".encode(), extra=HTML)
    h = lab.start(lab.user(sid=ALICE))
    out = h.c.post("/api/agent/browse", json={"url": lab.site.origin + "/long", "session_from_flow_id": h.accounts[0].flow_id, "max_text": 53})
    assert out.status_code == 200 and out.json()["text"] == f"{'x' * 40} «session A»" and out.json()["title"] == f"{'t' * 190} «session A»…"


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
