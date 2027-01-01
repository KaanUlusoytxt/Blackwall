"""The accounts of a hunt in the tools that send many requests (run_intruder, crawl, discover_content), with a cookie of the
agent's own next to the session's, and in the proofs that are built from such requests."""
from __future__ import annotations

import json
import re
import threading
import time
from urllib.parse import unquote

import pytest

from blackwall import mcp_server, proof
from blackwall.agentpolicy import accounts
from test_agent_containment import Srv, _clean_history, _wait_job  # noqa: F401
from test_hunt_session import ALICE, BOB, TEXT, _flow, _send, lab  # noqa: F401

pytestmark = pytest.mark.usefixtures("changes_allowed")


def _cookie(req: bytes) -> str:
    m = re.search(rb"(?im)^cookie: ?([^\r\n]*)", req)
    return m.group(1).decode() if m else ""


def _paths(lab):
    return [r.split(b" ", 2)[1].decode() for r in lab.site.srv.requests]


def _attack(lab, path, values, fid, method="GET", head="", body="", **kw):
    text = f"{method} {path} HTTP/1.1\nHost: 127.0.0.1:{lab.site.srv.port}\n{head}\n{body}"
    return mcp_server.run_intruder(text, [values], target=lab.site.origin, session_from_flow_id=fid, **kw)


# -- run_intruder --------------------------------------------------------------------------------------
def test_an_attack_goes_with_the_session(lab):
    a, b, theirs = lab.user(sid=ALICE), lab.user(sid=BOB), lab.user()
    h = lab.start(a, b)
    out = _attack(lab, "/orders?id=§1§", ["1", "2", "3"], a, grep=["Account of alice"])
    assert lab.seen() == [ALICE] * 3 and all(r["grep"]["Account of alice"] for r in out["results"]), out
    assert out["session_headers_from_flow"] == ["cookie"] and out["state"] == "done" and not out["note"]
    row = h.c.get(f"/api/intruder/result/{out['job_id']}/0").json()
    assert "Cookie" not in row["request"] and "GET /orders?id=1" in row["request"]
    assert f"sid={ALICE}" in dict(_flow(out["results"][0]["flow_id"])["req_headers"])["Cookie"]      # History: as it was sent
    assert "«session A»" in h.c.get(f"/api/flows/{out['results'][0]['flow_id']}").text
    assert not any(ALICE in g or unquote(ALICE) in g for g in h.got)
    mine = _attack(lab, "/x?id=§1§", ["1"], out["results"][0]["flow_id"])             # a request of the run's own is as good
    assert mine["results"][0]["status"] == 200 and lab.seen()[-1] == ALICE
    for fid, origin, why in ((theirs, lab.site.origin, "may use only the session"), (a, "http://127.0.0.1:1", "never sent to another host")):
        with pytest.raises(Exception, match=why):
            mcp_server.run_intruder("GET /§1§ HTTP/1.1\nHost: 127.0.0.1\n\n", [["1"]], target=origin, session_from_flow_id=fid)
    assert len(lab.seen()) == 4


def test_only_a_request_to_its_own_origin_gets_the_session(lab):
    a = lab.user(sid=ALICE)
    lab.start(a)
    other = Srv("127.0.0.1")
    try:
        out = _attack(lab, "§/account§", ["/account", f"http://127.0.0.1:{other.port}/account"], a)
        assert out["results"][0]["status"] == 200 and "never sent to another host" in out["results"][1]["error"], out
        assert not other.requests and lab.seen() == [ALICE]
    finally:
        other.close()


def test_an_attack_outside_a_hunt_cannot_name_a_session(lab):
    theirs = lab.user()
    lab.agent.headers["X-Blackwall-Token"] = lab.human.post("/api/agent/tokens", json={"label": "cage"}).json()["token"]
    lab.site.srv.requests.clear()
    body = {"request_text": "GET /§1§ HTTP/1.1\n\n", "scheme": "http", "host": "127.0.0.1", "port": lab.site.srv.port, "payload_sets": [["1"]],
            "session_from_flow_id": theirs}
    for c in (lab.agent, lab.human):
        r = c.post("/api/intruder/start", json=body)
        assert r.status_code == 400 and "only a hunt" in r.json()["detail"], r.text
    assert not lab.seen()


def test_an_attack_that_would_cost_the_account_asks_first(lab):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    form = {"head": "Content-Type: application/x-www-form-urlencoded\n", "method": "POST", "body": "email=§x§"}
    with pytest.raises(Exception, match="pending approval"):
        _attack(lab, "/profile/email", ["a@example.test"], a, **form)
    assert not lab.seen()
    pending = lab.human.get("/api/agent/approvals").json()["approvals"][0]
    assert pending["categories"] == ["account_change"] and f"the session of request {a} (account A) is added" in json.dumps(pending)
    text = f"POST /profile/email HTTP/1.1\nHost: 127.0.0.1:{lab.site.srv.port}\n{form['head']}\n{form['body']}"
    mcp_server.run_intruder(text, [["a@example.test"]], target=lab.site.origin)                           # nobody's account
    assert lab.seen() == [""]
    # a payload from the site's answer, which the plan does not know
    lab.site.pages["/first"] = lambda req: Srv.reply(b'<a href="/sign-off">')
    spec = {"type": "recursive", "initial": "first", "regex": 'href="/([a-z-]+)"', "count": 3}
    job = h.c.post("/api/intruder/start", json={"request_text": "GET /§x§ HTTP/1.1\n\n", "scheme": "http", "host": "127.0.0.1", "port": lab.site.srv.port,
                                                "payload_specs": [spec], "session_from_flow_id": a}).json()
    done = _wait_job(h.c, f"/api/intruder/status/{job['job_id']}")
    assert "was not approved for that" in done["results"][-1]["error"] and "/sign-off" not in _paths(lab), done


def test_the_session_a_site_renews_during_an_attack_is_followed(lab):
    a = lab.user(sid=ALICE)
    acc = lab.start(a).accounts[0]
    out = _attack(lab, "/renew?n=§1§", [str(i) for i in range(12)], a, concurrency=6)     # (the old session goes on to work)
    assert {r["status"] for r in out["results"]} == {200}
    assert "Account of alice" in _send(lab, "/account", a)["body"] and acc.rolls and lab.seen()[-1].startswith("new.")
    lab.site.strict = True                  # and here each answer ends the session of the one before: only one at a time works
    lab.site.srv.requests.clear()
    out = _attack(lab, "/renew?n=§1§", [str(i) for i in range(12)], a, concurrency=6)
    assert {r["status"] for r in out["results"]} == {200} and len(set(lab.seen())) == len(lab.seen()) == 12
    assert "Account of alice" in _send(lab, "/account", a)["body"] and acc.down is None


def test_answers_that_come_together_are_not_taken_at_their_word(lab):
    """Two answers at once give two sessions: which one is the newest is asked, not guessed."""
    a = lab.user(sid=ALICE)
    acc = lab.start(a).accounts[0]
    lab.site.pages["/one"] = lambda req: Srv.reply(b"hi", extra="Set-Cookie: sid=visitor.00112233; Path=/\r\n")
    _attack(lab, "/one?§1§", ["1", "2"], a, concurrency=2)
    assert acc.doubt is not None or not acc.rows
    assert "Account of alice" in _send(lab, "/account", a)["body"] and lab.seen()[-1] == ALICE

    # the site turns out to renew logins while two requests are under way: the answer that comes first has a session that is over
    both, late = threading.Barrier(2, timeout=10), threading.Event()

    def two(req):
        first = req.split()[1].endswith(b"1")
        both.wait()
        acc.rolls = True
        if first:
            late.set()
            return Srv.reply(b"hi", extra="Set-Cookie: sid=visitor.44556677; Path=/\r\n")
        late.wait(10)
        time.sleep(0.3)
        return Srv.reply(b"hi", extra=f"Set-Cookie: sid={lab.site.renewed(req)}; Path=/\r\n")
    lab.site.strict, lab.site.pages["/two"] = True, two
    _attack(lab, "/two?§1§", ["1", "2"], a, concurrency=2)
    assert "Account of alice" in _send(lab, "/account", a)["body"]


# -- a cookie of the agent's own next to the session ---------------------------------------------------
def _site_with_an_injection(lab):
    """``TrackingId`` goes into a query, for logged-in users only: a true condition shows a greeting, SLEEP waits."""
    def track(req):
        if not lab.site.who.get(lab.site.sid(req)):
            return Srv.reply(b"", "302 Found", "Location: /login\r\n")
        value = unquote((re.search(r"TrackingId=([^;]*)", _cookie(req)) or [""] * 2)[1])
        cond = re.search(r"' AND (\d+)\s*([=<])\s*(\d+)--", value)
        ok = value == "abc" or bool(cond) and (int(cond[1]) == int(cond[3]) if cond[2] == "=" else int(cond[1]) < int(cond[3]))
        if wait := re.search(r"SLEEP\((\d+)\)", value):
            time.sleep(int(wait[1]))
        return Srv.reply((f"<html>shop {TEXT}</html>" + (f"Welcome back! {'w ' * 200}" if ok else "")).encode(), extra="Content-Type: text/html\r\n")
    lab.site.pages["/track"] = track


def test_a_typed_cookie_stands_next_to_the_session(lab):
    lab.human.post("/api/agent/policy", json={"approval": {"race": "allow"}})
    a = lab.user(headers=[["Cookie", f"TrackingId=q1w2e3r4t5y6u7i8; lang=en; sid={ALICE}"]], sid="")
    h = lab.start(a)
    typed = {"Cookie": "TrackingId=x'; promo=1"}
    want = f"TrackingId=x'; promo=1; lang=en; sid={ALICE}"
    out = _send(lab, "/account", a, headers=typed)
    assert "Account of alice" in out["body"] and out["session_headers_from_flow"] == ["cookie"]
    mcp_server.run_race(lab.site.origin + "/account", copies=2, headers=typed, session_from_flow_id=a)
    _attack(lab, "/account", ["x'"], a, head="Cookie: TrackingId=§y§; promo=1\n")
    assert [_cookie(r) for r in lab.site.srv.requests] == [want] * 4
    _send(lab, "/account", a, headers={"Cookie": "sid=; TrackingId=x';x"})                 # each name by itself: without the login, too
    assert _cookie(lab.site.srv.requests[-1]) == "sid=; TrackingId=x';x; lang=en"
    assert not h.accounts[0].odd                           # and nobody's: its answer says nothing about the account
    _send(lab, "/account", out["flow_id"])                  # what it sent can be named again, and is the account's
    assert _cookie(lab.site.srv.requests[-1]) == want and h.accounts[0].rows == []
    assert not any(ALICE in g for g in h.got)


def test_outside_a_hunt_a_typed_cookie_header_stays_the_whole_one(lab, monkeypatch):
    from blackwall.mcp_tools import engine as mcp_engine
    from test_field_gaps import _ClientOf
    theirs = lab.user()
    lab.agent.headers["X-Blackwall-Token"] = lab.human.post("/api/agent/tokens", json={"label": "cage"}).json()["token"]
    monkeypatch.setattr(mcp_engine, "_client", lambda: _ClientOf(lab.agent))
    _send(lab, "/open", theirs, headers={"Cookie": "TrackingId=x'"})
    assert _cookie(lab.site.srv.requests[-1]) == "TrackingId=x'"


def test_what_answers_the_agents_own_cookie_is_not_the_accounts(lab):
    first = f"TrackingId=q1w2e3r4t5y6u7i8; sid={ALICE}"
    a = lab.user(headers=[["Cookie", first]], sid="")
    acc = lab.start(a).accounts[0]
    lab.site.pages["/t"] = lambda req: Srv.reply(b"hi", extra="Set-Cookie: TrackingId=z9y8x7w6v5u4t3s2; Path=/\r\nSet-Cookie: theme=dark; Path=/\r\n")
    _send(lab, "/t", a, headers={"Cookie": "TrackingId=x'"})
    assert [c["name"] for c in acc.rows] == ["theme"] and acc.doubt is None       # the rest of the answer counts
    _send(lab, "/t", a)
    assert acc.doubt is not None                            # without a cookie of its own the new value is the account's


def test_whose_request_it_is_when_one_of_its_cookies_was_typed():
    def account(name, cookie):
        return accounts.Account(name, {"id": 1, "url": "http://t.example.test/a", "req_headers": json.dumps([["Cookie", cookie]])})
    same = "TrackingId=q1w2e3r4t5y6u7i8"
    a, b = account("A", f"{same}; sid={ALICE}"), account("B", f"{same}; sid={BOB}")
    x, y = account("X", f"{same}; who=z9x8c7v6b5n4m3l2"), account("Y", f"{same}; who=p0o9i8u7y6t5r4e3")      # (no name that says "session")
    for known, cookie, whose in (([a, b], f"TrackingId=x'; sid={BOB}", "B"), ([a, b], f"TrackingId=x'; sid={ALICE}", "A"), ([a], f"{same}; sid=x", None),
                                 ([a], same, None), ([a], "sid=x", None), ([x], f"{same}; who=x", "X"), ([x, y], f"{same}; who=x", None),
                                 ([x, y], "TrackingId=x; who=p0o9i8u7y6t5r4e3", "Y")):
        got = accounts._whose(known, "http://t.example.test/b", [("Cookie", cookie)])[0]
        assert (got.name if got else None) == whose, cookie


def test_an_injection_in_a_cookie_of_a_logged_in_page_is_proven(lab, monkeypatch):
    """The proofs send the stored requests again: the session stands in them as it went out, so one cookie differs."""
    _site_with_an_injection(lab)
    a = lab.user(headers=[["Cookie", f"lang=en; sid={ALICE}"]], sid="")
    h = lab.start(a)
    ids = {v: _send(lab, "/track", a, headers={"Cookie": f"TrackingId={v}"})["flow_id"]
           for v in ("abc", "abc' AND 1=1--", "abc' AND 2=2--", "abc' AND 1=2--", "abc' AND 2=3--", "abc' AND SLEEP(1)--", "abc' AND SLEEP(2)--")}
    base, *rest = ids.values()
    url = lab.site.origin + "/track"
    lab.site.srv.requests.clear()
    got = mcp_server.record_finding("Blind SQL injection", "sqli", url, [base], "the greeting follows the condition", "high", proof={
        "kind": "differential", "original_flow_id": base, "true_flow_ids": rest[:2], "false_flow_ids": rest[2:4]})
    assert got["status"] == "proven", got
    assert set(lab.seen()) == {ALICE}                       # the engine's own probes went with the session too
    got = mcp_server.record_finding("Time-based SQL injection", "sqli", url, [rest[4]], "it waits", "high", proof={
        "kind": "timing", "flow_id": rest[4], "double_flow_id": rest[5], "baseline_flow_id": base, "min_delay_s": 1.0})
    end = time.monotonic() + 60
    while got["status"] != "proven" and time.monotonic() < end:
        time.sleep(0.5)
        got = next(f for f in mcp_server.list_findings()["findings"] if f["title"].startswith("Time"))
    assert got["status"] == "proven", got
    assert not any(ALICE in g for g in h.got)
    conn = proof._connect()
    conn.execute("DELETE FROM agent_findings")
    conn.close()


# -- crawl and discover_content ------------------------------------------------------------------------
def _linked(lab, path, *links):
    """A page for logged-in users with these links."""
    def page(req):
        if not lab.site.who.get(lab.site.sid(req)):
            return Srv.reply(b"", "302 Found", "Location: /login\r\n")
        return Srv.reply("".join(f'<a href="{x}">x</a>' for x in links).encode() + TEXT.encode(), extra="Content-Type: text/html\r\n")
    lab.site.pages[path] = page


def _crawl(lab, path, fid, **kw):
    return mcp_server.crawl(lab.site.origin + path, robots=False, session_from_flow_id=fid, **kw)


def test_a_crawl_sees_what_the_account_sees(lab):
    from blackwall import config, db
    a, theirs = lab.user(sid=ALICE), lab.user()
    other = Srv("127.0.0.1")
    _linked(lab, "/home", "/orders", "/sign-off", "/orders/5/delete", "/moved", f"http://127.0.0.1:{other.port}/shop", "/open",
            "/profile/email?new_email=a@example.test&save=1")
    lab.site.pages["/moved"] = lambda req: Srv.reply(b"", "302 Found", f"Location: http://127.0.0.1:{other.port}/account\r\n")
    config.save(dict(config.load(), session={"cookie_jar": {"enabled": True, "tools": ["crawler", "discovery"]}, "rules": []}))
    conn = db.connect()
    before = [dict(c) for c in db.jar_list(conn)]
    try:
        h = lab.start(a)
        out = _crawl(lab, "/home", a)
        got = {p["url"].removeprefix(lab.site.origin): p["status"] for p in out["pages"]}
        assert out["state"] == "done" and got["/home"] == got["/orders"] == 200 and out["session_headers_from_flow"] == ["cookie"], out
        assert set(lab.seen()) == {ALICE} and sorted(_paths(lab)) == ["/home", "/moved", "/open", "/orders"]
        assert out["skipped"] == 3 and out["skipped_by_policy"] == {"account_change": 1}
        assert sorted(r.split()[1] for r in other.requests) == [b"/account", b"/shop"] and not any(b"ookie" in r for r in other.requests)
        assert [dict(c) for c in db.jar_list(conn)] == before and not any(ALICE in g for g in h.got)
        lab.human.post("/api/agent/policy", json={"approval": {"account_change": "allow"}})
        lab.site.srv.requests.clear()
        _crawl(lab, "/home", a)
        assert "/sign-off" not in _paths(lab) and "/orders/5/delete" not in _paths(lab)        # never, whatever is allowed
        lab.site.srv.requests.clear()
        for fid, url, why in ((theirs, lab.site.origin, "may use only the session"), (a, f"http://127.0.0.1:{other.port}", "never sent to another host")):
            for call in (mcp_server.crawl, mcp_server.discover_content):
                with pytest.raises(Exception, match=why):
                    call(url + "/", session_from_flow_id=fid)
        assert not lab.seen()
    finally:
        conn.close()
        other.close()


def test_a_crawl_or_a_search_that_needs_approval_says_whose_session_it_takes(lab):
    lab.human.post("/api/agent/policy", json={"approval": {"large_job_threshold": 10}})
    a = lab.user(sid=ALICE)
    lab.start(a)
    for call, why in ((lambda fid: mcp_server.crawl(lab.site.origin + "/2fa/disable", robots=False, max_pages=3, session_from_flow_id=fid), "account_change"),
                      (lambda fid: mcp_server.discover_content(lab.site.origin + "/", session_from_flow_id=fid), "large_job")):
        with pytest.raises(Exception, match="pending approval"):
            call(a)
        pending = lab.human.get("/api/agent/approvals").json()["approvals"][0]
        assert pending["categories"] == [why] and f"the session of request {a} (account A) is added" in json.dumps(pending), pending
    assert not lab.seen()
    mcp_server.crawl(lab.site.origin + "/2fa/disable", robots=False, max_pages=3)           # without a session it costs nobody's account
    with pytest.raises(Exception, match="no word is left"):
        mcp_server.discover_content(lab.site.origin + "/", wordlist=None, extra_words=["logout", "2fa/disable"], session_from_flow_id=a)
    assert set(lab.seen()) == {""}


def test_outside_a_hunt_a_crawl_cannot_name_a_session(lab):
    theirs = lab.user()
    lab.agent.headers["X-Blackwall-Token"] = lab.human.post("/api/agent/tokens", json={"label": "cage"}).json()["token"]
    lab.site.srv.requests.clear()
    for c in (lab.agent, lab.human):
        for path, body in (("crawl", {"start_url": lab.site.origin}), ("discover", {"base_url": lab.site.origin, "robots": False})):
            r = c.post(f"/api/target/{path}", json=body | {"session_from_flow_id": theirs})
            assert r.status_code == 400 and "only a hunt" in r.json()["detail"], r.text
    assert not lab.seen()


def test_a_crawl_and_a_search_keep_up_with_a_session_that_is_renewed(lab):
    a = lab.user(sid=ALICE)
    acc = lab.start(a).accounts[0]
    _linked(lab, "/home", *(f"/p{i}" for i in range(15)))

    def each(req):
        if not lab.site.who.get(lab.site.sid(req)):
            return Srv.reply(b"", "302 Found", "Location: /login\r\n")
        return Srv.reply(f"{_paths(lab)[-1]} {TEXT}".encode(), extra=f"Set-Cookie: sid={lab.site.renewed(req)}; Path=/\r\n")
    for i in range(15):
        lab.site.pages[f"/p{i}"] = each
    _send(lab, "/renew", a)
    lab.site.strict = True
    for out, key in ((_crawl(lab, "/home", a), "pages"), (mcp_server.discover_content(
            lab.site.origin + "/", wordlist=None, extra_words=[f"p{i}" for i in range(15)], session_from_flow_id=a), "hits")):
        assert out["state"] == "done" and [p["status"] for p in out[key]] == [200] * (16 if key == "pages" else 15), out
    assert "Account of alice" in _send(lab, "/account", a)["body"] and acc.rolls and acc.down is None


@pytest.mark.parametrize("tool", ["crawl", "discover_content"])
def test_a_job_ends_when_its_account_is_logged_out(lab, tool, monkeypatch):
    """The pages that lead to the login after that are no pages of the site: they are counted, not listed."""
    monkeypatch.setattr(accounts, "ASK_EVERY_S", 1000.0)
    a = lab.user(sid=ALICE)
    acc = lab.start(a).accounts[0]
    names = [f"p{i:03}" for i in range(150)]
    _linked(lab, "/home", "/closed", *("/" + n for n in names))
    served = []

    def page(req):
        served.append(1)
        if len(served) == 10:
            lab.site.who.pop(ALICE)
        ok = lab.site.who.get(lab.site.sid(req))
        return Srv.reply(f"page {len(served)} {TEXT}".encode()) if ok else Srv.reply(b"", "302 Found", "Location: /login\r\n")
    for n in names:
        lab.site.pages["/" + n] = page
    lab.site.pages["/closed"] = lambda req: Srv.reply(b"", "302 Found", "Location: /login?for=admins\r\n")       # for this account, always
    if tool == "crawl":
        out, key = _crawl(lab, "/home", a, max_pages=200), "pages"
    else:
        out, key = mcp_server.discover_content(lab.site.origin + "/", wordlist=None, extra_words=["closed", "sign-off", "x/delete", "2fa/disable", *names],
                                               session_from_flow_id=a), "hits"
        assert out["words_left_out"] == ["sign-off", "x/delete", "2fa/disable"]
    assert out["state"] == "error" and out["error"].startswith("stopped: account A is logged out since"), out
    assert "Record what you found" in out["account_state"]["A"] and "without a session" in out["account_state"]["A"]
    assert acc.down and len(served) < 60
    away = [p["url"] for p in out[key] if p["status"] == 302]
    assert away == [lab.site.origin + "/closed"] and out["logged_out_answers"] >= 5       # (asked about while the account was logged in)
    assert sum(p["status"] == 200 for p in out[key]) >= 9
    sent = len(lab.seen())
    for call in (lambda: _crawl(lab, "/home", a), lambda: mcp_server.discover_content(lab.site.origin + "/", session_from_flow_id=a)):
        with pytest.raises(Exception, match="account A is logged out"):
            call()
    assert len(lab.seen()) == sent


@pytest.mark.parametrize("looked_at", [True, False])
def test_an_attack_ends_when_its_account_is_logged_out(lab, looked_at):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    served = []

    def page(req):
        served.append(1)
        if len(served) == 10:
            lab.site.who.pop(ALICE)
        return Srv.reply(b"ok") if lab.site.who.get(lab.site.sid(req)) else Srv.reply(b"", "302 Found", "Location: /login\r\n")
    lab.site.pages["/order"] = page
    if not looked_at:                                       # (each look at the job is an answer of the engine, which asks too)
        h.c.post("/api/intruder/start", json={"request_text": "GET /order?id=§1§ HTTP/1.1\n\n", "scheme": "http", "host": "127.0.0.1", "concurrency": 4,
                                              "port": lab.site.srv.port, "payload_specs": [{"type": "numbers", "from": 1, "to": 300}], "session_from_flow_id": a})
        end = time.monotonic() + 10
        while not h.accounts[0].down and time.monotonic() < end:
            time.sleep(0.05)
        time.sleep(0.3)
        assert h.accounts[0].down and len(served) < 30
        return
    out = _attack(lab, "/order?id=§1§", {"range": [1, 300]}, a, concurrency=4)
    assert out["state"] == "cancelled" and "account A is logged out since" in out["note"] and "A" in out["account_state"], out
    assert len(served) < 30 and out["done"] < 30
