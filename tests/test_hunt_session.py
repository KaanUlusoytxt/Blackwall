"""``blackwall hunt --session A=12``: which sessions a hunt may use, on every path that takes one; what a renewed session
does; and that no value of one reaches the agent's process or the run directory (blackwall/agentpolicy/accounts.py)."""
from __future__ import annotations

import base64
import itertools
import json
import os
import re
import time
from types import SimpleNamespace
from urllib.parse import unquote

import pytest

from blackwall import agentpolicy, browser, cage, config, db, hunt, hunt_login, mcp_server, security, session
from blackwall.agentpolicy import accounts
from blackwall.mcp_tools import engine as mcp_engine
from test_agent_containment import Srv, _clean_history, _set_scope, _wait_job  # noqa: F401
from test_field_gaps import _ClientOf
from test_hunt import _result, hunt_env  # noqa: F401

pytestmark = pytest.mark.usefixtures("changes_allowed")
ALICE, BOB, OTHER = "al.7F3a91c2%2Fe5b8d064%3D", "bo.1122aabbccddee99", "us.5566778899aabbcc"
CSRF = "csrf0a1b2c3d4e5f6071"
TEXT = " ".join(f"line {i} of the page that everybody who is logged in gets" for i in range(12))


class Site:
    """Users by session cookie. ``strict``: a renewed session ends the old one. Each page holds a new token and counter."""

    def __init__(self, ip="127.0.0.1"):
        self.who, self.strict, self.n = {ALICE: "alice", BOB: "bob", OTHER: "owner"}, False, itertools.count(1000)
        self.srv, self.pages = Srv(ip, self._answer), {}
        self.origin = f"http://{ip}:{self.srv.port}"

    def sid(self, req: bytes) -> str:
        m = re.search(r"(?im)^cookie:.*?\bsid=([^;\r\n]*)", req.decode("latin-1"))
        return m.group(1) if m else ""

    def renewed(self, req: bytes) -> str:
        old, new = self.sid(req), f"new.{next(self.n)}a7c3e9b5d1f2"
        self.who[new] = self.who[old]
        if self.strict:
            del self.who[old]
        return new

    def _answer(self, req: bytes) -> bytes:
        method, path = req.split(b" ", 2)[:2]
        user, path = self.who.get(self.sid(req)), path.decode().split("?")[0]
        n, body, extra = next(self.n), "", ""
        if path in self.pages:
            return self.pages[path](req)
        if path == "/open":
            body = f"<p>{TEXT}</p>"
        elif path == "/login" and method == b"POST":
            self.who[f"login.{n}aabbccdd"] = "carol"
            extra = f"Set-Cookie: sid=login.{n}aabbccdd; Path=/\r\n"
            body = "welcome"
        elif path == "/login" or not user:
            if path != "/login":
                return Srv.reply(b"", "302 Found", "Location: /login\r\n")
            body = "<form method=post><input name=user><input type=password name=password></form>"
        elif path == "/echo":
            raw = self.sid(req)
            body = json.dumps({"raw": raw, "plain": unquote(raw), "b64": "x", "head": req.decode("latin-1")})
        elif path == "/renew":
            extra = f"Set-Cookie: sid={self.renewed(req)}; Path=/; HttpOnly\r\n"
            body = f"{TEXT} renewed"
        elif path == "/sign-off":
            extra = "Set-Cookie: sid=; Path=/; Max-Age=0\r\n"
        elif path == "/broken":
            extra = "Set-Cookie: sid=garbage.00112233445566; Path=/\r\n"
        elif path == "/change":
            extra = f"Set-Cookie: sid={self.renewed(req)}; Path=/\r\nSet-Cookie: theme=dark; Path=/\r\n"
        else:
            body = f'<input type=hidden name=_csrf value="t{n}f00dfeed{n}"><p>Account of {user}, view {n}</p><p>{TEXT}</p>'
        return Srv.reply(body.encode(), extra="Content-Type: text/html\r\n" + extra)


@pytest.fixture
def lab(agent_api, monkeypatch):
    site = Site()
    _set_scope("127.0.0.1")
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(mcp_engine, "_accounts_told", set())
    monkeypatch.setattr(hunt_login, "CONFIRM_S", 0.0)
    accounts._held.clear()

    def user(path="/account", sid=OTHER, method="GET", headers=(), **kw):
        """A request of the user's in History."""
        r = agent_api.human.post("/api/repeater/send", json={
            "method": method, "url": path if "://" in path else site.origin + path,
            "headers": [*([["Cookie", f"lang=en; sid={sid}"]] if sid else []), *headers], "use_jar": False} | kw)
        assert r.status_code == 200 and r.json()["error"] is None, r.text
        return r.json()["id"]

    def mint(*flows, target=None):
        return agent_api.human.post("/api/agent/tokens", json={"label": "hunt", "sessions": {
            "target": target or site.origin + "/", "accounts": [{"name": n, "flow_id": f} for n, f in zip("ABC", flows)]}})

    def start(*flows):
        """A hunt with accounts A and B: its client, what came back to its process, and the MCP tools on it."""
        r = mint(*flows)
        assert r.status_code == 200, r.text
        got: list[str] = []
        c = agent_api
        c.event_hooks = {"response": [lambda r: got.append(r.read().decode() + str(r.headers))]}
        c.headers["X-Blackwall-Token"] = r.json()["token"]
        monkeypatch.setattr(mcp_engine, "_client", lambda: _ClientOf(c))
        site.srv.requests.clear()
        return SimpleNamespace(c=c, id=r.json()["id"], got=got, accounts=accounts._held[r.json()["id"]])
    yield SimpleNamespace(site=site, human=agent_api.human, agent=agent_api, user=user, mint=mint, start=start,
                          seen=lambda: [site.sid(r) for r in site.srv.requests])
    site.srv.close()
    accounts._held.clear()


def _flow(fid):
    conn = db.connect()
    try:
        return db.get_flow(conn, fid)
    finally:
        conn.close()


def _audit(lab):
    return lab.human.get("/api/agent/audit", params={"limit": 500}).json()["audit"]


# -- the start ---------------------------------------------------------------------------------------
def test_two_working_sessions_start_although_every_page_differs_a_little(lab):
    a, b = lab.user(sid=ALICE), lab.user(sid=BOB)
    r = lab.mint(a, b)
    assert r.status_code == 200 and r.json()["sessions"] == [{"name": "A", "flow_id": a}, {"name": "B", "flow_id": b}]
    assert ALICE not in r.text and BOB not in r.text
    assert agentpolicy.status(r.json()["id"])["requests"]["used"] == 8          # each with the session, a broken one, the other one and once more
    assert [(x["summary"]["session"], x["requests"]) for x in _audit(lab) if x["tool"] == "session_check"] == \
        [("B", 1), ("A", 1), ("B", 1), ("A", 1), ("B", 2), ("A", 2)]


def test_two_users_that_only_a_random_address_tells_apart(lab):
    mail = {ALICE: "9f3ac1d27be84410@box.example.test", BOB: "c07e5512afd94b38@box.example.test"}
    show = {"value": lambda sid: mail[sid]}
    lab.site.pages["/me"] = lambda req: Srv.reply(f"<h1>My account</h1><p>{show['value'](sid)}</p><p>{TEXT}</p>".encode()) if (
        sid := lab.site.sid(req)) in mail else Srv.reply(b"", "302 Found", "Location: /login\r\n")
    a, b = lab.user("/me", ALICE), lab.user("/me", BOB)
    assert lab.mint(a, b).status_code == 200
    show["value"] = lambda sid: mail[sid].partition("@")[0]
    said = lab.mint(lab.user("/me", ALICE), lab.user("/me", BOB)).json()["detail"]
    assert "except for values that look random" in said and "9f3ac1d2" not in said
    show["value"] = lambda sid: "welcome"
    assert "look random" not in lab.mint(lab.user("/me", ALICE), lab.user("/me", BOB)).json()["detail"]


def test_a_hunt_does_not_start_with_a_session_that_the_comparison_ended(lab):
    def own_page(user, sid):
        def page(req):
            if lab.site.sid(req) != sid and lab.site.sid(req) in (ALICE, BOB):
                lab.site.who.pop(lab.site.sid(req), None)                   # somebody asks for another user's page: out
            return Srv.reply(f"<p>Account of {user}</p><p>{TEXT}</p>".encode()) if lab.site.who.get(lab.site.sid(req)) == user else \
                Srv.reply(b"", "302 Found", "Location: /login\r\n")
        return page
    lab.site.pages |= {"/u/alice": own_page("alice", ALICE), "/u/bob": own_page("bob", BOB)}
    r = lab.mint(lab.user("/u/alice", ALICE), lab.user("/u/bob", BOB))
    assert r.status_code == 400 and "no longer after the pages of the accounts were compared" in r.json()["detail"], r.text
    assert "start with this account alone" in r.json()["detail"]


def _agent(req):
    return (re.search(rb"(?im)^user-agent: *(.*?)\r$", req) or [b"", b""])[1].decode()


@pytest.fixture
def bound(lab):
    """A site that ends a session as soon as another browser uses it."""
    agents, answer = {}, lab.site.srv.respond

    def strict(req):
        sid = lab.site.sid(req)
        if sid in lab.site.who and agents.setdefault(sid, _agent(req)) != _agent(req):
            lab.site.who.pop(sid)
        return answer(req)
    lab.site.srv.respond = strict
    return agents


def test_a_session_goes_with_the_browser_it_was_recorded_in(lab, bound):
    """Every tool; a User-Agent that the agent wrote itself is sent as it is."""
    a, b = (lab.user(sid=sid, headers=[["User-Agent", f"Mozilla/5.0 ({sid[:2]})"]]) for sid in (ALICE, BOB))
    lab.human.post("/api/agent/policy", json={"approval": {"race": "allow"}})
    h = lab.start(a, b)
    origin = lab.site.origin
    lab.site.pages["/index"] = lambda req: Srv.reply(b'<a href="/deep">x</a>', extra="Content-Type: text/html\r\n")
    mine = _send(lab, "/account", a)["flow_id"]
    _send(lab, "/orders", mine), _send(lab, "/account", b), _send(lab, "/account", None)
    mcp_server.run_race(origin + "/open", session_from_flow_id=a, copies=2)
    mcp_server.run_race(origin + "/open", requests=[{"headers": {"Cookie": "sid=x"}}, {"session_from_flow_id": b}])
    mcp_server.run_intruder("GET /p§1§ HTTP/1.1\n\n", [["1", "2"]], target=origin, session_from_flow_id=b)
    for got in (mcp_server.crawl(origin + "/index", session_from_flow_id=a), mcp_server.discover_content(origin + "/", session_from_flow_id=b)):
        end = time.monotonic() + 30
        while got["state"] == "running" and time.monotonic() < end:
            time.sleep(0.05)
            got = mcp_server.get_target_job(got["job_id"])
    _wait_job(h.c, f"/api/tools/job/{h.c.post('/api/authz', json={'flow_ids': [mine, a], 'low_from_flow_id': b}).json()['job_id']}")
    want = {ALICE: "Mozilla/5.0 (al)", BOB: "Mozilla/5.0 (bo)"}
    used = [(lab.site.sid(r), _agent(r)) for r in lab.site.srv.requests]
    assert len(used) > 20 and {(s, want.get(s, want[ALICE])) for s, _ in used} == set(used), set(used)
    assert lab.site.who[ALICE] == "alice" and lab.site.who[BOB] == "bob"
    assert all(x.down is None for x in h.accounts)
    for fid, own in ((a, "own"), (a, "Mozilla/5.0 (bo)"), (None, "Mozilla/5.0 (bo)")):         # (also when it is that of another account)
        _send(lab, "/open", fid, headers=[["user-agent", own]])
        assert _agent(lab.site.srv.requests[-1]) == own


def test_a_dead_session_is_not_taken_for_a_living_one_by_its_browser(lab):
    """The broken login of the second account goes out with its own User-Agent too: a page may be another one for each browser."""
    lab.site.pages["/hello"] = lambda req: Srv.reply(f"<h1>Welcome</h1><p>{'Get it in the store' if b'Phone' in req else 'Shortcuts and downloads'}</p>".encode())
    a, dead = lab.user(sid=ALICE, headers=[["User-Agent", "Desktop/1"]]), lab.user("/hello", "dead.00998877", headers=[["User-Agent", "Phone/1"]])
    lab.site.srv.requests.clear()
    r = lab.mint(a, dead)
    assert r.status_code == 400 and "session B" in r.json()["detail"] and "same page without the session" in r.json()["detail"], r.text
    assert {_agent(q) for q in lab.site.srv.requests if b"GET /hello" in q} == {"Phone/1"}


def test_without_a_recorded_browser_nothing_is_added(lab):
    a, b = lab.user(sid=ALICE), lab.user(sid=BOB, headers=[["User-Agent", "B/1"]])
    lab.start(a, b)
    _send(lab, "/account", a), _send(lab, "/account", b), _send(lab, "/open", None)
    assert [_agent(r) for r in lab.site.srv.requests] == ["", "B/1", ""]
    lab.start()
    _send(lab, "/open", None)
    assert _agent(lab.site.srv.requests[-1]) == ""


def test_a_recorded_request_that_asks_only_for_changes_starts_too(lab):
    lab.site.pages["/p"] = lambda req: Srv.reply(b"", "304 Not Modified") if b"if-none-match" in req.lower() else \
        Srv.reply(f"<p>{'orders of alice' if lab.site.sid(req) == ALICE else 'please log in'}: {TEXT if lab.site.sid(req) == ALICE else ''}</p>".encode())
    fid = lab.user("/p", ALICE, headers=[["If-None-Match", '"x"']])
    assert lab.mint(fid).status_code == 200


def test_a_page_that_is_another_one_each_time_shows_nothing(lab):
    def news(req):
        n = next(lab.site.n)
        new = "".join(f"\n{''.join(chr(97 + int(d)) for d in str(n * 7919 + i))} happened today" for i in range(10))
        return Srv.reply((TEXT.replace("line", "\nline") + new).encode())
    lab.site.pages["/news"] = news
    assert "another one each time" in lab.mint(lab.user("/news", ALICE)).json()["detail"]


def _post(lab):
    return lab.user("/account", ALICE, "POST", body_text="x=1")


REFUSED = {
    "unknown": (lambda lab: 999_999_999, "no request with this number"),
    "other port": (lambda lab: lab.user(Srv("127.0.0.1").reply and f"http://127.0.0.1:{Srv('127.0.0.1').port}/account", ALICE), "must be the same"),
    "a change": (_post, "not a GET without a body"),
    "no session": (lambda lab: lab.user("/open", sid=""), "carries no Cookie"),
    "the same page for all": (lambda lab: lab.user("/open", ALICE), "the same page without the session"),
    "a redirect": (lambda lab: lab.user("/renewed-elsewhere", ALICE), "answered with 302"),
    "401": (lambda lab: lab.user("/401", ALICE), "no longer accepts this session"),
    "403": (lambda lab: lab.user("/403", ALICE), "no longer accepts this session"),
    "404": (lambda lab: lab.user("/404", ALICE), "answered with 404"),
    "500": (lambda lab: lab.user("/500", ALICE), "answered 500"),
    "only a bot check": (lambda lab: lab.user("/account", "", headers=[["Cookie", "cf_clearance=abcdef0123456789"]]), "only bot-check cookies"),
    "only analytics": (lambda lab: lab.user("/account", "", headers=[["Cookie", "_ga=GA1.2.1234567890.1234567890"]]), "no Cookie, Authorization or other header"),
}


@pytest.mark.parametrize("case", REFUSED)
def test_a_session_that_cannot_be_shown_to_work_does_not_start(lab, case):
    for code in ("401 Unauthorized", "403 Forbidden", "404 Not Found", "500 Oops"):
        lab.site.pages["/" + code[:3]] = lambda req, c=code: Srv.reply(b"no", c)
    lab.site.pages["/renewed-elsewhere"] = lambda req: Srv.reply(b"", "302 Found", "Location: /account\r\n")
    fid, why = REFUSED[case][0](lab), REFUSED[case][1]
    r = lab.mint(fid)
    assert r.status_code == 400 and why in r.json()["detail"], r.text
    assert f"session A (request {fid})" in r.json()["detail"] and ALICE not in r.text
    assert not security.list_minted()                       # the token is gone with it


def test_an_expired_session_does_not_start(lab):
    a, soft = lab.user(sid=ALICE), lab.user("/soft", ALICE) if lab.site.pages.update({"/soft": lambda req: Srv.reply(
        (f"<p>Hello, {TEXT}</p>" if lab.site.who.get(lab.site.sid(req)) else "<form><input type=password></form>").encode(),
        extra="Content-Type: text/html\r\n")}) is None else 0
    assert lab.mint(soft).status_code == 200
    del lab.site.who[ALICE]
    for fid in (a, soft):                                   # a redirect to the login, and a login page with 200
        r = lab.mint(fid)
        assert r.status_code == 400 and "no longer accepts this session" in r.json()["detail"], r.text


def test_the_page_must_still_be_the_recorded_one(lab):
    lab.site.pages["/p"] = lambda req: Srv.reply(f"<p>orders of alice: {TEXT}</p>".encode())
    fid = lab.user("/p", ALICE)
    lab.site.pages["/p"] = lambda req: Srv.reply(b"<p>a maintenance notice, nothing of what was here before is on this page</p>"
                                                 if lab.site.sid(req) else b"something else for a guest")
    assert "no longer the one in History" in lab.mint(fid).json()["detail"]


def test_two_names_for_one_login_and_a_host_out_of_scope_are_refused(lab):
    a, again = lab.user(sid=ALICE), lab.user("/other", ALICE)
    assert "are the same login" in lab.mint(a, again).json()["detail"]
    _set_scope("10.9.9.9")
    assert "not in Blackwall's scope" in lab.mint(a).json()["detail"]
    assert lab.human.post("/api/agent/tokens", json={"sessions": {"target": "http://x/", "accounts": [
        {"name": n, "flow_id": i} for i, n in enumerate("ABCD", 1)]}}).status_code == 422


def test_an_agent_cannot_give_itself_a_session(lab):
    h = lab.start(lab.user(sid=ALICE))
    other = {"target": lab.site.origin, "accounts": [{"name": "B", "flow_id": lab.user()}]}
    assert h.c.post("/api/agent/tokens", json={"sessions": other}).status_code == 403


# -- whose session: every path -----------------------------------------------------------------------
def test_send_request(lab):
    a, theirs = lab.user(sid=ALICE), lab.user()
    h = lab.start(a)
    out = mcp_server.send_request(lab.site.origin + "/account", session_from_flow_id=a)
    assert "Account of alice" in out["body"] and out["session_headers_from_flow"] == ["cookie"]
    again = mcp_server.send_request(lab.site.origin + "/other", session_from_flow_id=out["flow_id"])      # one it sent itself
    assert "Account of alice" in again["body"] and lab.seen() == [ALICE, ALICE]
    for fid in (theirs, 999_999_999):                       # the user's other login and an unknown number: the same answer
        r = h.c.post("/api/repeater/send", json={"url": lab.site.origin + "/account", "session_from_flow_id": fid})
        assert r.status_code == 400 and f"may use only the session of its accounts (A: {a})" in r.json()["detail"]
    with pytest.raises(Exception, match="may use only the session"):
        mcp_server.send_request(lab.site.origin + "/account", session_from_flow_id=theirs)
    r = h.c.post("/api/repeater/send", json={"url": "http://127.0.0.1:1/", "session_from_flow_id": a})
    assert r.status_code == 400 and "never sent to another host" in r.json()["detail"]
    assert h.c.post("/api/repeater/send", json={"raw": "GET / HTTP/1.1\nHost: 127.0.0.1\n\n", "target": lab.site.origin,
                                                "session_from_flow_id": a}).status_code == 400
    assert len(lab.seen()) == 2


def test_a_hunt_without_accounts_uses_none_of_the_users_sessions_either(lab):
    h, theirs = lab.start(), lab.user()
    r = h.c.post("/api/repeater/send", json={"url": lab.site.origin + "/account", "session_from_flow_id": theirs})
    assert r.status_code == 400 and "only the session of requests it sent itself" in r.json()["detail"]
    lab.site.srv.requests.clear()
    own = mcp_server.send_request(lab.site.origin + "/account", headers={"Cookie": f"sid={BOB}"})       # an account it opened itself
    assert "Account of bob" in mcp_server.send_request(lab.site.origin + "/x", session_from_flow_id=own["flow_id"])["body"]


def test_every_other_token_works_as_before(lab, monkeypatch):
    theirs = lab.user()
    t = lab.human.post("/api/agent/tokens", json={"label": "cage"}).json()
    lab.agent.headers["X-Blackwall-Token"] = t["token"]
    monkeypatch.setattr(mcp_engine, "_client", lambda: _ClientOf(lab.agent))
    assert "sessions" not in t
    assert "Account of owner" in mcp_server.send_request(lab.site.origin + "/account", session_from_flow_id=theirs)["body"]
    assert OTHER in mcp_server.get_flow(theirs)["request"]
    assert theirs in [f["id"] for f in lab.agent.get("/api/flows", params={"body_q": OTHER}).json()["flows"]]
    r = lab.agent.post("/api/repeater/send", json={"url": lab.site.origin + "/", "session_from_flow_id": theirs})
    assert r.status_code == 400 and "only a hunt" in r.json()["detail"]


def test_run_race(lab):
    lab.human.post("/api/agent/policy", json={"approval": {"race": "allow"}})
    a, theirs = lab.user(sid=ALICE), lab.user()
    h = lab.start(a)
    out = mcp_server.run_race(lab.site.origin + "/account", copies=2, session_from_flow_id=a)
    assert out["answered"] == 2 and out["session_headers_from_flow"] == ["cookie"] and lab.seen() == [ALICE, ALICE]
    with pytest.raises(Exception, match="may use only the session"):
        mcp_server.run_race(lab.site.origin + "/account", requests=[{"session_from_flow_id": a}, {"session_from_flow_id": theirs}])
    assert len(lab.seen()) == 2 and not any(ALICE in g for g in h.got)


def test_browse_page_is_given_only_an_accounts_cookies(lab, monkeypatch):
    from blackwall.web import browse_routes
    a, theirs = lab.user(sid=ALICE), lab.user()
    h, given = lab.start(a), []
    monkeypatch.setattr(browser, "find_browser", lambda: "/x")
    monkeypatch.setattr(browse_routes, "_handoff_cookies", lambda *x, real=browse_routes._handoff_cookies: given.append(real(*x)) or 1 / 0)
    with pytest.raises(ZeroDivisionError):
        h.c.post("/api/agent/browse", json={"url": lab.site.origin + "/", "session_from_flow_id": a})
    assert dict(given[0][1]) == {"lang": "en", "sid": ALICE}
    r = h.c.post("/api/agent/browse", json={"url": lab.site.origin + "/", "session_from_flow_id": theirs})
    assert r.status_code == 403 and "may use only the session" in r.json()["detail"] and len(given) == 1


@pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")
def test_browse_page_in_the_browser(lab):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    out = mcp_server.browse_page(lab.site.origin + "/renew", session_from_flow_id=a, script="document.cookie")
    assert "renewed" in json.dumps(out) and lab.seen()[0] == ALICE and not any(ALICE in g for g in h.got)
    assert "Account of alice" in mcp_server.send_request(lab.site.origin + "/account", session_from_flow_id=a)["body"]
    assert lab.seen()[-1].startswith("new.")                # what the page was given is the account's from now on


def test_run_authz(lab):
    a, b, theirs = lab.user(sid=ALICE), lab.user(sid=BOB), lab.user("/orders")
    h = lab.start(a, b)
    ask = lambda **kw: h.c.post("/api/authz", json={"unauth": False} | kw)  # noqa: E731
    for kw in ({"low_from_flow_id": theirs}, {"low_from_flow_id": b, "priv_from_flow_id": theirs}):
        r = ask(flow_ids=[a], **kw)
        assert r.status_code == 400 and "may use only the session" in r.json()["detail"], r.text
    for kw in ({}, {"priv_from_flow_id": a}):               # its recorded session would be replayed
        r = ask(flow_ids=[theirs], low_from_flow_id=b, **kw)
        assert r.status_code == 403 and accounts.NOT_REPLAYED in r.json()["detail"]
    assert not lab.seen()
    job = ask(flow_ids=[theirs, a], low_from_flow_id=b).json()["job_id"]
    done = _wait_job(h.c, f"/api/tools/job/{job}")
    assert done["state"] == "done" and len(done["rows"]) == 2 and set(lab.seen()) == {ALICE, BOB}
    assert not any(v in g for g in h.got for v in (ALICE, BOB, OTHER))


def test_intruder_and_raw_send_have_only_what_is_typed(lab):
    lab.human.post("/api/agent/policy", json={"approval": {"raw": "allow"}})
    theirs = lab.user("/account", headers=[["X-CSRF-Token", CSRF], ["Authorization", "Bearer tok.99887766554433"]])
    h = lab.start(lab.user(sid=ALICE))
    flow = mcp_server.get_flow(theirs)
    assert flow["not_shown"] and "session_by_engine" not in flow
    for v in (OTHER, CSRF, "tok.99887766554433"):
        assert not any(v in g for g in h.got) and v not in json.dumps(flow)
        found = h.c.get("/api/flows", params={"body_q": v}).json()
        assert theirs not in [f["id"] for f in found["flows"]]          # nor can it be guessed by searching
    head = f"GET /account?x=§1§ HTTP/1.1\nHost: 127.0.0.1:{lab.site.srv.port}\n\n"
    with pytest.raises(Exception, match="cookie jar"):
        mcp_server.run_intruder(head, [["1"]], target=lab.site.origin, use_jar=True)
    job = mcp_server.run_intruder(head, [["1", "2"]], target=lab.site.origin)
    assert lab.seen() and set(lab.seen()) == {""}, job
    mcp_server.send_raw(lab.site.origin, f"GET /account HTTP/1.1\r\nHost: 127.0.0.1:{lab.site.srv.port}\r\n\r\n")
    assert set(lab.seen()) == {""}


def test_the_users_cookie_jar_rules_and_windows_are_closed(lab):
    from blackwall import db as _db
    a = lab.user(sid=ALICE)
    config.save(dict(config.load(), session={"cookie_jar": {"enabled": True, "tools": ["repeater", "intruder", "race"]}, "rules": []}))
    conn = _db.connect()
    _db.jar_upsert(conn, session.parse_set_cookie(f"sid={OTHER}; Path=/", "127.0.0.1", "/"))
    conn.close()
    try:
        h = lab.start(a)
        r = h.c.post("/api/repeater/send", json={"url": lab.site.origin + "/account", "use_jar": True})
        assert r.status_code == 400 and "cookie jar" in r.json()["detail"]
        assert h.c.post("/api/repeater/send", json={"url": lab.site.origin + "/account"}).status_code == 200      # (the user's setting: on)
        mcp_server.send_request(lab.site.origin + "/renew", session_from_flow_id=a)
        assert lab.seen() == ["", ALICE]
        conn = _db.connect()
        assert [c["value"] for c in _db.jar_list(conn) if c["domain"] == "127.0.0.1"] == [OTHER]        # and nothing is written to it
        conn.close()
        for path in ("open", "eval", "text", "screenshot"):
            r = h.c.post(f"/api/agent-browser/{path}", json={"name": "x", "url": lab.site.origin})
            assert r.status_code == 403 and "not open to a hunt" in r.json()["detail"]
        assert h.c.get("/api/agent-browser").status_code == 403 or "sessions" in h.c.get("/api/agent-browser").json()
    finally:
        conn = _db.connect()
        conn.execute("DELETE FROM cookie_jar WHERE domain='127.0.0.1'")
        conn.commit()
        conn.close()


def test_a_crawl_and_a_content_discovery_go_without_the_users_cookies(lab):
    config.save(dict(config.load(), session={"cookie_jar": {"enabled": True, "tools": ["crawler", "discovery"]}, "rules": []}))
    conn = db.connect()
    db.jar_upsert(conn, session.parse_set_cookie(f"sid={OTHER}; Path=/", "127.0.0.1", "/"))
    conn.close()
    try:
        for token in ("hunt", "other"):
            h = lab.start() if token == "hunt" else SimpleNamespace(c=lab.agent)
            if token == "other":
                h.c.headers["X-Blackwall-Token"] = lab.human.post("/api/agent/tokens", json={"label": "cage"}).json()["token"]
            lab.site.srv.requests.clear()
            for path, body in (("crawl", {"start_url": lab.site.origin + "/open", "max_pages": 2, "robots": False}),
                               ("discover", {"base_url": lab.site.origin + "/", "wordlist": None, "words": ["open"], "robots": False})):
                r = h.c.post(f"/api/target/{path}", json=body)
                assert r.status_code == 200, r.text
                _wait_job(h.c, f"/api/target/job/{r.json()['job_id']}")
            assert lab.seen() and (OTHER in lab.seen()) == (token == "other")
    finally:
        conn = db.connect()
        conn.execute("DELETE FROM cookie_jar WHERE domain='127.0.0.1'")
        conn.commit()
        conn.close()


def test_no_session_rule_runs_for_a_hunt(lab):
    h = lab.start(lab.user(sid=ALICE))
    cfg = config.load()
    rule = {"id": "r1", "name": "login", "enabled": True, "tools": ["repeater"], "hosts": [], "when": "always", "macro_id": "m1"}
    cfg["session"] = {**cfg["session"], "rules": [rule]}
    assert session.active_rules(cfg, "repeater", "127.0.0.1")
    tok = agentpolicy.current.set((h.id, h.id))
    try:
        assert not session.active_rules(cfg, "repeater", "127.0.0.1")
    finally:
        agentpolicy.current.reset(tok)


MARK = "The invoice total of Quentin is 4711 credits"


def test_findings_are_proven_only_with_the_runs_own_requests(lab):
    lab.site.pages["/inv"] = lambda req: Srv.reply((MARK if lab.site.sid(req) else "please log in").encode())
    a, theirs = lab.user(sid=ALICE), lab.user("/inv")
    h = lab.start(a)
    body = {"title": "t", "severity": "high", "url": lab.site.origin + "/inv", "description": "d", "vuln_class": "idor"}
    ctl = mcp_server.send_request(lab.site.origin + "/inv")["flow_id"]
    lab.site.srv.requests.clear()
    r = h.c.post("/api/agent/findings", json=body | {"flow_ids": [theirs], "proof": {
        "kind": "marker", "flow_id": theirs, "control_flow_id": ctl, "marker": MARK}})
    assert r.status_code == 400 and not lab.seen()
    r = h.c.get("/api/agent/findings").json()
    assert not r["findings"]


def test_retest_takes_only_the_runs_sessions(lab):
    from blackwall.web import agent_routes
    a, theirs = lab.user(sid=ALICE), lab.user()
    h = lab.start(a)
    prim = {"scheme": "http", "host": "127.0.0.1", "port": lab.site.srv.port}
    tok = agentpolicy.current.set((h.id, h.id))
    try:
        assert agent_routes._session_row(a, {}, prim, lambda _h: True)["id"] == a
        for fid in (theirs, 999_999_999):
            with pytest.raises(Exception, match="may use only the session"):
                agent_routes._session_row(fid, {}, prim, lambda _h: True)
    finally:
        agentpolicy.current.reset(tok)


def test_an_account_belongs_to_the_project_it_was_taken_from(lab, monkeypatch):
    from blackwall import project
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    tok = agentpolicy.current.set((h.id, h.id))
    try:
        assert accounts.session_row(a, None)["url"].endswith("/account")
        monkeypatch.setattr(project, "_switches", project.generation() + 1)     # the number is another request now
        with pytest.raises(Exception, match="may use only the session"):
            accounts.session_row(a, None)
    finally:
        agentpolicy.current.reset(tok)


# -- a session that the site renews ------------------------------------------------------------------
def _send(lab, path, fid, **kw):
    return mcp_server.send_request(lab.site.origin + path, session_from_flow_id=fid, **kw)


@pytest.mark.parametrize("strict", [False, True])
def test_a_renewed_session_is_used_from_then_on(lab, strict):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    lab.site.strict = strict
    first = _send(lab, "/renew", a)                         # not its own page: asked about before the next use
    lab.site.srv.requests.clear()
    assert "Account of alice" in _send(lab, "/account", a)["body"]
    new = lab.seen()[-1]
    assert new.startswith("new.") and lab.seen() == [new, new]           # (one question: the page with the new session)
    assert "renewed" in _send(lab, "/renew", a)["body"]                  # known to renew: no question any more
    lab.site.srv.requests.clear()
    assert "Account of alice" in _send(lab, "/account", first["flow_id"])["body"]        # its own earlier request follows too
    assert len(lab.seen()) == 1 and lab.seen()[0] != new
    assert f"sid={ALICE}" in dict(_flow(a)["req_headers"])["Cookie"]                       # History keeps what was sent
    assert not any(v in g for g in h.got for v in (ALICE, new, lab.seen()[0]))
    lab.human.delete(f"/api/agent/tokens/{h.id}")
    assert accounts._held == {h.id: []} and accounts.held(h.id) is not None       # forgotten with the run, and closed for good


def test_an_account_page_that_renews_the_session_itself(lab):
    def own(req):
        old = lab.site.sid(req)
        if old not in lab.site.who:
            return Srv.reply(b"please log in first")
        return Srv.reply(f"<p>orders of {lab.site.who[old]}: {TEXT}</p>".encode(), extra=f"Set-Cookie: sid={lab.site.renewed(req)}; Path=/\r\n")
    lab.site.pages["/own"], lab.site.strict = own, True
    lab.site.who[f"first.{ALICE}"] = "alice"
    del lab.site.who[ALICE]
    a = lab.user("/own", f"first.{ALICE}")
    lab.site.who[f"first.{ALICE}"] = "alice"                # (the user's own visit ended it: a strict site, and a request of an open page)
    lab.start(a)
    for _ in range(3):
        assert "orders of alice" in _send(lab, "/own", a)["body"]
    assert len(lab.seen()) == len(set(lab.seen())) == 3     # each with the newest, and no question in between


def test_what_a_bad_request_brings_does_not_replace_a_working_session(lab):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    with pytest.raises(Exception, match="pending approval"):            # (``account_change``: the session the engine adds counts)
        _send(lab, "/sign-off", a)
    assert "/sign-off" not in [r["path"] for r in lab.site.srv.requests]
    lab.human.post("/api/agent/policy", json={"approval": {"account_change": "allow"}})
    for path in ("/sign-off", "/broken"):
        _send(lab, path, a)
        assert "Account of alice" in _send(lab, "/account", a)["body"] and lab.seen()[-1] == ALICE
    _send(lab, "/login", a, method="POST", body="user=carol&password=x", headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert "Account of alice" in _send(lab, "/account", a)["body"]       # a login as somebody else is not this account
    assert h.accounts[0].doubt is None and not h.accounts[0].rows


def test_a_site_that_renews_gives_other_cookies_too(lab):
    """Known to renew the login, so new cookies are used at once: but not every answer that sets one renews it."""
    lab.human.post("/api/agent/policy", json={"approval": {"race": "allow"}})
    a = lab.user(sid=ALICE)
    acc = lab.start(a).accounts[0]
    lab.site.strict = True
    _send(lab, "/renew", a)
    _send(lab, "/account", a)
    assert acc.rolls and lab.seen()[-1].startswith("new.")
    lab.site.pages["/visitor"] = lab.site.pages["/logout-page"] = lambda req: Srv.reply(b"hi", extra="Set-Cookie: sid=visitor.00112233; Path=/\r\n")
    lab.site.pages["/drop"] = lambda req: Srv.reply(b"hi", extra="Set-Cookie: sid=; Max-Age=0; Path=/\r\n")
    _send(lab, "/logout-page", a)
    assert "Account of alice" in _send(lab, "/account", a)["body"]
    mcp_server.run_race(lab.site.origin + "/visitor", copies=2, session_from_flow_id=a)
    assert "Account of alice" in _send(lab, "/account", a)["body"]
    lab.site.srv.requests.clear()
    _send(lab, "/drop", a)
    assert "Account of alice" in _send(lab, "/account", a)["body"] and len(lab.seen()) == 2       # nothing to ask about
    _send(lab, "/visitor", a)                               # taken at once: the next answer says that it was wrong
    assert _send(lab, "/account", a)["status"] == 302 and [s[:4] for s in lab.seen()[-2:]] == ["visi", "new."]      # (and is asked about)
    assert "Account of alice" in _send(lab, "/account", a)["body"]


def test_run_authz_replays_an_account_with_its_renewed_session(lab):
    a, b = lab.user(sid=ALICE), lab.user(sid=BOB)
    h = lab.start(a, b)
    lab.site.strict = True
    _send(lab, "/renew", a)
    job = h.c.post("/api/authz", json={"unauth": False, "flow_ids": [a], "low_from_flow_id": b}).json()["job_id"]
    assert _wait_job(h.c, f"/api/tools/job/{job}")["state"] == "done"
    assert BOB in lab.seen() and lab.seen().count(ALICE) == 1          # (/renew itself)


def test_an_unanswered_question_stays_open(lab):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    _send(lab, "/change", a, method="POST", body="x=1")
    lab.site.pages["/account"] = lambda req: Srv.reply(b"busy", "503 Service Unavailable")
    _send(lab, "/open", a)
    assert lab.seen()[-1] == ALICE and h.accounts[0].doubt is not None       # not known now: the old one, and asked again
    del lab.site.pages["/account"]
    _send(lab, "/open", a)
    assert lab.seen()[-1].startswith("new.") and h.accounts[0].doubt is None


def test_only_an_answer_to_the_session_on_its_own_origin_changes_it(lab):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    other = Srv("127.0.0.1", lambda req: Srv.reply(b"", extra="Set-Cookie: sid=foreign.001122334455; Path=/\r\n"))
    lab.site.pages["/gift"] = lambda req: Srv.reply(b"", extra="Set-Cookie: sid=gift.001122334455; Path=/\r\n")
    try:
        mcp_server.send_request(lab.site.origin + "/gift")                                   # without the session
        mcp_server.send_request(lab.site.origin + "/gift", headers={"Cookie": f"sid={BOB}"})      # with another one
        mcp_server.send_request(f"http://127.0.0.1:{other.port}/", headers={"Cookie": f"lang=en; sid={ALICE}"})
    finally:
        other.close()
    assert not h.accounts[0].rows and h.accounts[0].doubt is None


def test_a_race_and_a_byte_for_byte_request_renew_it_too(lab):
    lab.human.post("/api/agent/policy", json={"approval": {"race": "allow", "unsafe_methods": "allow"}})
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    mcp_server.run_race(lab.site.origin + "/renew", copies=2, session_from_flow_id=a)
    assert h.accounts[0].doubt                              # two answers at once: which one is the newest is not known
    _send(lab, "/account", a)
    assert lab.seen()[-1].startswith("new.") and h.accounts[0].doubt is None
    before = lab.seen()[-1]
    r = _send(lab, "/renew", a, headers=[["Host", f"127.0.0.1:{lab.site.srv.port}"], ["X-Odd ", "1"]])
    assert r["status"] == 200 and h.accounts[0].rows[-1]["value"] != before


def test_a_page_that_goes_on_with_a_cookie_in_doubt_is_followed(lab):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    lab.site.strict = True
    tok = agentpolicy.current.set((h.id, h.id))
    try:
        for sid, new in ((ALICE, "new.1a2b3c4d5e6f7a8b"), ("new.1a2b3c4d5e6f7a8b", "new.9a8b7c6d5e4f3a2b")):      # what a browser does
            accounts.learn("GET", lab.site.origin + "/renew", [("Cookie", f"lang=en; sid={sid}")], None, 200, [("Set-Cookie", f"sid={new}; Path=/")])
    finally:
        agentpolicy.current.reset(tok)
    lab.site.who = {"new.9a8b7c6d5e4f3a2b": "alice"}
    assert "Account of alice" in _send(lab, "/account", a)["body"]


def test_the_csrf_header_follows_the_cookie_it_repeats():
    h = [("Cookie", "sid=s.1122334455667788; XSRF-TOKEN=x%2F1122334455"), ("X-XSRF-TOKEN", "x/1122334455"),
         ("X-CSRF-Token", "x%2F1122334455"), ("Accept", "*/*")]
    a = accounts.Account("A", {"id": 1, "url": "http://t.example.test/a", "req_headers": json.dumps(h)})
    c = session.parse_set_cookie("XSRF-TOKEN=y%2F99; Path=/", "t.example.test", "/")
    a.adopt([{**c, "updated_at": time.time()}])
    got = dict(a.renewed(a.url, h))
    assert got["X-XSRF-TOKEN"] == "y/99" and got["X-CSRF-Token"] == "y%2F99" and got["Cookie"] == "sid=s.1122334455667788; XSRF-TOKEN=y%2F99" and got["Accept"] == "*/*"


def test_check_says_whether_an_account_is_still_logged_in(lab):
    h = lab.start(lab.user(sid=ALICE))
    tok = agentpolicy.current.set((h.id, h.id))
    try:
        assert hunt_login.check(h.accounts[0]) == (True, "logged in")
        lab.site.strict = True
        _send(lab, "/renew", h.accounts[0].flow_id)
        assert hunt_login.check(h.accounts[0])[0] and h.accounts[0].rows and h.accounts[0].doubt is None       # with the newest cookies
        lab.site.who.clear()
        ok, why = hunt_login.check(h.accounts[0])
        assert ok is False and "no longer accepts this session" in why
        lab.site.pages["/account"] = lambda req: Srv.reply(b"", "503 Busy")
        assert hunt_login.check(h.accounts[0])[0] is None
    finally:
        agentpolicy.current.reset(tok)


# -- the value stays in the engine -------------------------------------------------------------------
def test_no_form_of_a_value_reaches_the_agents_process(lab):
    lab.human.post("/api/agent/policy", json={"approval": {"race": "allow", "raw": "allow"}})
    a = lab.user("/account", ALICE, headers=[["X-CSRF-Token", CSRF]])
    h = lab.start(a)
    lab.site.pages["/b64"] = lambda req: Srv.reply(b"\xff\xfe" + lab.site.sid(req).encode())      # not text: the body comes as base64
    sent = [_send(lab, p, a) for p in ("/echo", "/renew", "/echo", "/b64", "/change")]
    for s in sent:
        mcp_server.get_flow(s["flow_id"], reveal_set_cookie=True)
    mcp_server.get_flow(a)
    mcp_server.run_race(lab.site.origin + "/echo", copies=2, session_from_flow_id=a)
    new = [v for v in lab.site.who if v.startswith("new.")]
    assert len(new) == 2 and "«session A»" in sent[0]["body"]
    for v in (ALICE, unquote(ALICE), CSRF, *new):
        for text in h.got:
            assert v not in text
            for b64 in re.findall(r'base64": ?"([A-Za-z0-9+/=]+)"', text):
                assert v.encode() not in base64.b64decode(b64)
        assert not any(v in json.dumps(row) for row in _audit(lab))


def test_an_answer_that_comes_after_the_end_of_the_token_is_cleaned_too(lab):
    a = lab.user(sid=ALICE)
    h = lab.start(a)

    def ends(req):
        lab.human.delete(f"/api/agent/tokens/{h.id}")
        return Srv.reply(lab.site.sid(req).encode())
    lab.site.pages["/slow"] = ends
    r = h.c.post("/api/repeater/send", json={"url": lab.site.origin + "/slow", "session_from_flow_id": a})
    assert r.status_code == 200 and "«session A»" in r.text and ALICE not in r.text and accounts._held == {h.id: []}


def test_ids_and_words_that_a_cookie_repeats_stay_readable():
    h = [("Cookie", "sid=s.1122334455667788; user_id=10001234; auth_user=10001234; mail=a.b%40example.test; theme=dark-mode; session=abcdefghijklmnop")]
    a = accounts.Account("A", {"id": 1, "url": "http://t.example.test/a", "req_headers": json.dumps(h)})
    text = "user 10001234 a.b@example.test uses dark-mode: s.1122334455667788 abcdefghijklmnop"
    got = accounts.hidden([a], {"body": text, "req_headers": [list(h[0]), ["X-Id", "10001234"]], "sent_raw": "s.11\r\n 22", "sent_request_hex": "73 2e"})
    assert got["sent_raw"] is None and got["sent_request_hex"] is None          # cut up there, and read by nobody
    assert got["body"] == "user 10001234 a.b@example.test uses dark-mode: «session A» «session A»"
    assert got["req_headers"] == [["Cookie", "; ".join(f"{n}=«session A»" for n in ("sid", "user_id", "auth_user", "mail", "theme", "session"))],
                                  ["X-Id", "10001234"]]


def test_the_audit_log_holds_no_value_either(lab):
    h = lab.start(lab.user(sid=ALICE))
    tok = agentpolicy.current.set((h.id, h.id))
    try:
        agentpolicy.audit_extra("send_request", f"sid={ALICE}", 1, refused=f"the site said {unquote(ALICE)}")
    finally:
        agentpolicy.current.reset(tok)
    row = _audit(lab)[0]
    assert "«session A»" in row["summary"]["macro"] and "the site said «session A»" in row["reason"]


def _call(fn, *a, **kw):
    try:
        return json.dumps(fn(*a, **kw))
    except Exception as exc:  # noqa: BLE001 - what the model would be told
        return str(exc)


@pytest.fixture
def hunt_here(lab, hunt_env, monkeypatch, tmp_path, capsys):  # noqa: F811
    """``blackwall hunt`` from the command to run.json, without a cage: ``agent(argv)`` is the process in it and uses the real
    engine. Returns (exit code, run directory, what the command said)."""
    from blackwall import hunt_agent as ha
    monkeypatch.setattr(cage, "engine_scope", lambda *x: {"scope_enabled": True, "allowed_hosts": ["127.0.0.1"]})
    monkeypatch.setenv("BLACKWALL_TOKEN_FILE", os.devnull)

    def engine_call(engine, method, path, token, body=None, timeout=8):
        r = lab.human.request(method, path, json=body)
        if r.status_code >= 400:
            raise cage.urllib.error.HTTPError(path, r.status_code, "x", {}, __import__("io").BytesIO(r.content))
        return r.json()

    def go(agent, *words):
        def launch(args, final_status=None, signalled=None):
            plan = {"share_token": False, "engine_host": "127.0.0.1", "engine_port": 1, "token_sessions": args.session_spec}
            (tmp_path / "sock").mkdir(exist_ok=True)
            path = cage.stage_agent_token(plan, str(tmp_path / "sock"))
            c = lab.agent                   # (its event loop goes on between two requests, as a job needs it)
            c.headers["X-Blackwall-Token"] = open(path).read()
            monkeypatch.setattr(mcp_engine, "_client", lambda: _ClientOf(c))
            monkeypatch.setattr(ha, "_engine_client", lambda env=None: ("", _ClientOf(c)))
            monkeypatch.setattr(ha, "fetch_engine_findings", lambda env=None: c.get("/api/agent/findings").json()["findings"])
            rc = agent(args.cmd[3:])
            final_status.update(engine_call("", "GET", f"/api/agent/status?run={plan['minted_token_id']}&report=true", ""))
            return rc
        monkeypatch.setattr(cage, "_engine_call", engine_call)
        monkeypatch.setattr(cage, "launch", launch)
        rc = hunt.main([lab.site.origin + "/", "--out", str(tmp_path / "run"), *words])
        return rc, tmp_path / "run", capsys.readouterr().err
    return go


def test_the_run_directory_holds_names_and_numbers_only(lab, hunt_here):
    """The whole way: the command, the token body, the agent's run with real tool calls, and every file it leaves."""
    pytest.importorskip("claude_agent_sdk")
    from blackwall import hunt_agent as ha
    from test_hunt_agent import _tool_exchange, stream
    a, b = lab.user("/account", ALICE, headers=[["X-CSRF-Token", CSRF]]), lab.user(sid=BOB)
    prompts = []

    def agent(argv):
        text = "\n".join([_call(_send, lab, "/echo", a), _call(_send, lab, "/renew", b), _call(mcp_server.get_flow, a),
                          _call(mcp_server.send_request, "http://127.0.0.1:1/", session_from_flow_id=a), _call(_send, lab, "/account", lab.user())])

        async def q(*, prompt, options):
            prompts.append((await anext(prompt))["message"]["content"])
            async for m in stream(*_tool_exchange(text, False))(prompt=prompt, options=options):
                yield m
        ha.run(ha.parse_args(argv), query_fn=q)
        return 0
    _rc, out, err = hunt_here(agent, "--session", f"A={a}", f"--session=B={b}")
    assert "use test accounts only" in err and "go to the model" in err
    assert f"account A: session_from_flow_id={a}\naccount B: session_from_flow_id={b}" in prompts[0]
    for file in (out / "run.json", out / "work" / "result.json"):
        got = json.loads(file.read_text())["sessions"]
        assert [(s["name"], s["flow_id"], s["state"]) for s in got] == [("A", a, "logged in"), ("B", b, "logged in")] and all(s["at"] for s in got)
    assert f"Account A: the session of request {a}, last seen logged in at 2" in (out / "work" / "report.md").read_text()
    files = [f for f in out.rglob("*") if f.is_file()]
    assert {"run.json", "result.json", "report.md", "transcript.jsonl"} <= {f.name for f in files}
    said = (out / "work" / "transcript.jsonl").read_text()
    assert "absession A" in said and "renewed" in said and "may use only the session" in said       # the calls did their work
    for v in (ALICE, unquote(ALICE), BOB, CSRF, OTHER, *(x for x in lab.site.who if x.startswith("new."))):
        assert v not in err and v not in prompts[0] and not any(v.encode() in f.read_bytes() for f in files), v


# -- the command -------------------------------------------------------------------------------------
@pytest.mark.parametrize("words,why", [
    (["A"], "needs NAME=FLOW"), (["A=x"], "needs NAME=FLOW"), (["A b=1"], "needs NAME=FLOW"), (["A=0"], "needs NAME=FLOW"),
    ([f"A={'n' * 21}"], "needs NAME=FLOW"), (["A=1", "A=2"], "two names"), (["A=1", "B=1"], "two requests"), (["A=1", "B=2", "C=3", "D=4"], "at most 3")])
def test_the_command_refuses_what_is_no_session(hunt_env, tmp_path, capsys, words, why):  # noqa: F811
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "o"), *(f"--session={w}" for w in words)]) == 125
    err = capsys.readouterr().err
    assert why in err and "args" not in hunt_env and not (tmp_path / "o").exists()
    assert "nnnn" not in err                                # (it could be a pasted cookie)


def test_a_hunt_without_the_option_is_closed_too(hunt_env, tmp_path, capsys):  # noqa: F811
    hunt_env["hook"] = lambda rd: (_result(rd), 0)[1]
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "o")]) == 0
    assert hunt_env["args"].session_spec == {"target": "https://target.test/", "accounts": []}
    assert not any("--session" in w for w in hunt_env["args"].cmd) and "test accounts" not in capsys.readouterr().err
    assert "sessions" not in json.loads((tmp_path / "o" / "run.json").read_text())


def test_the_engines_reason_is_shown_and_an_old_engine_is_refused(lab, monkeypatch, tmp_path):
    fid = lab.user("/open", ALICE)
    plan = {"share_token": False, "engine_host": "127.0.0.1", "engine_port": 1,
            "token_sessions": {"target": lab.site.origin, "accounts": [{"name": "A", "flow_id": fid}]}}
    asked = []

    def call(engine, method, path, token, body=None, timeout=8):
        asked.append((method, timeout))
        r = lab.human.request(method, path, json=body)
        if r.status_code >= 400:
            raise cage.urllib.error.HTTPError(path, r.status_code, "x", {}, __import__("io").BytesIO(r.content))
        return {k: v for k, v in r.json().items() if k != "sessions"}
    monkeypatch.setattr(cage, "_engine_call", call)
    with pytest.raises(cage.CageError, match=rf"session A \(request {fid}\).*the same page without the session"):
        cage.stage_agent_token(plan, str(tmp_path))
    assert asked == [("POST", cage.SESSION_CHECK_S)]
    plan["token_sessions"]["accounts"] = []
    with pytest.raises(cage.CageError, match="restart Blackwall"):
        cage.stage_agent_token(plan, str(tmp_path))
    assert not security.list_minted()
