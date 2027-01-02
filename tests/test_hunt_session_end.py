"""An account of a hunt that the site logs out, what the agent is told about accounts, what the report says about them, and a
whole run: one user's order read with another user's session, proven (idor_agent.py in the place of the model)."""
from __future__ import annotations

import json
import re
import shutil
import sys
import time

import pytest

from blackwall import agentpolicy, hunt, hunt_login, mcp_server, proof, security
from blackwall.agentpolicy import accounts
from test_agent_containment import Srv, _clean_history, _wait_job  # noqa: F401
from test_agent_policy import _set_policy
from test_cage import env, set_scope  # noqa: F401  (env is a fixture)
from test_cage_fs import cage_only
from test_hunt import hunt_env  # noqa: F401
from test_hunt_session import ALICE, BOB, TEXT, Site, _audit, _send, hunt_here, lab  # noqa: F401

pytestmark = pytest.mark.usefixtures("changes_allowed")


@pytest.fixture
def at_once(monkeypatch):
    """Every answer that looks logged out is asked about."""
    monkeypatch.setattr(accounts, "ASK_EVERY_S", 0.0)


def _forget_findings():
    conn = proof._connect()
    conn.execute("DELETE FROM agent_findings")
    conn.close()


def _gone(lab, sid=ALICE):
    lab.site.who.pop(sid)


# -- the site logs an account out ------------------------------------------------------------------------
LOGGED_OUT = {
    "a redirect to the login": lambda lab: None,
    "401": lambda lab: lab.site.pages.update({"/orders": lambda req: Srv.reply(b"", "401 Unauthorized")}),
    "the login form in place": lambda lab: lab.site.pages.update({"/orders": lambda req: Srv.reply(
        b"<form><input name=user><input type=password name=password></form>", extra="Content-Type: text/html\r\n")}),
}


@pytest.mark.parametrize("how", LOGGED_OUT)
def test_an_account_that_is_logged_out_is_closed(lab, how):
    a, b = lab.user(sid=ALICE), lab.user(sid=BOB)
    h = lab.start(a, b)
    assert "account_state" not in _send(lab, "/orders", a)
    _gone(lab)
    LOGGED_OUT[how](lab)
    out = _send(lab, "/orders", a)
    said = out["account_state"]["A"]                        # told with the very answer that showed it
    assert "logged out since" in said and "go on with account B or without a session" in said and "Record what you found" in said
    sent = len(lab.site.srv.requests)
    lab.site.who[ALICE] = "alice"                           # (also when it would work again: for the rest of the run)
    uses = [lambda: _send(lab, "/open", a), lambda: _send(lab, "/open", out["flow_id"]), lambda: mcp_server.run_race(lab.site.origin + "/open", session_from_flow_id=a),
            lambda: mcp_server.run_intruder("GET /§1§ HTTP/1.1\n\n", [["1"]], target=lab.site.origin, session_from_flow_id=a),
            lambda: mcp_server.browse_page(lab.site.origin + "/open", session_from_flow_id=a), lambda: mcp_server.crawl(lab.site.origin, session_from_flow_id=a),
            lambda: mcp_server.discover_content(lab.site.origin + "/", session_from_flow_id=a), lambda: mcp_server.run_authz([a], low_from_flow_id=b),
            lambda: mcp_server.run_authz([b], low_from_flow_id=a), lambda: mcp_server.run_authz([b], low_from_flow_id=b, priv_from_flow_id=a)]
    for use in uses:
        with pytest.raises(Exception, match="account A is logged out since .*Nothing was sent"):
            use()
    assert len(lab.site.srv.requests) == sent
    fine = _send(lab, "/account", b)
    assert "Account of bob" in fine["body"] and "account_state" not in fine                # the other one goes on; told once
    assert _send(lab, "/open", None)["status"] == 200
    state = {s["name"]: s for s in h.c.get("/api/agent/status").json()["accounts"]}
    assert state["A"]["state"] == "logged out" and state["A"]["at"] and state["B"]["state"] == "logged in"
    assert not any(b"POST" == r.split(b" ")[0] for r in lab.site.srv.requests)              # nobody tried to log in again


NO_SIGN = {"403": "403 Forbidden", "404": "404 Not Found", "500": "500 Oops", "429": "429 Too Many Requests", "elsewhere": "302 Found"}


@pytest.mark.parametrize("answer", NO_SIGN)
def test_other_refusals_are_no_logout(lab, at_once, answer):
    a = lab.user(sid=ALICE)
    acc = lab.start(a).accounts[0]
    lab.site.pages["/x"] = lambda req: Srv.reply(b"no", NO_SIGN[answer], "Location: /shop\r\n" if answer == "elsewhere" else "")
    for _ in range(3):
        assert _send(lab, "/x", a)["status"]
    assert acc.down is None and acc.asks == 0 and len(lab.seen()) == 3


CANNOT_TELL = {
    "maintenance": lambda req: Srv.reply(b"<h1>We are back soon</h1>", extra="Content-Type: text/html\r\n"),
    "busy": lambda req: Srv.reply(b"", "503 Busy"), "a limit": lambda req: Srv.reply(b"", "429 Too Many Requests"),
    "blocked": lambda req: Srv.reply(b"blocked", "403 Forbidden"), "gone": lambda req: Srv.reply(b"", "404 Not Found"), "no answer": lambda req: b"",
}


@pytest.mark.parametrize("page", CANNOT_TELL)
def test_when_it_cannot_be_told_the_account_stays(lab, at_once, page):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    lab.site.pages["/orders"] = lambda req: Srv.reply(b"", "302 Found", "Location: /login\r\n")
    before = lab.site.pages.get("/account")
    lab.site.pages["/account"] = CANNOT_TELL[page]
    out = _send(lab, "/orders", a)
    assert "account_state" not in out and h.accounts[0].asks == 1 and h.accounts[0].down is None
    assert h.accounts[0].state()["state"] == "not known"
    lab.site.pages.pop("/account")
    assert before is None and "Account of alice" in _send(lab, "/account", a)["body"]


def _html(text, status="200 OK", head=""):
    return Srv.reply(text.encode(), status, "Content-Type: text/html\r\n" + head)


def _to(place):
    return lambda req: Srv.reply(b"", "302 Found", f"Location: {place}\r\n")


PASSWORD = "<form method=post><input name=user><input type=password name=password></form>"
NEWS = "".join(f"<p>Sign-in number {i} came from device {i} in town {i}</p>" for i in range(60))
MISSING, FORBIDDEN = (lambda req: _html("<h1>Not found</h1>", "404 Not Found")), (lambda req: _html("<h1>Forbidden</h1>", "403 Forbidden"))
# What a visitor gets; then what the account gets for its page, for the other page it read before, and for the start page (None: as before);
# is it closed?
SECOND_LOOK = {
    "its address changed": (MISSING, MISSING, None, None, None), "the site blocks for a while": (FORBIDDEN, FORBIDDEN, FORBIDDEN, FORBIDDEN, None),
    "logged out, a site that hides": (MISSING, MISSING, MISSING, None, True), "logged out, 403": (FORBIDDEN, FORBIDDEN, FORBIDDEN, None, True),
    "the other page is another one, too": (MISSING, MISSING, lambda req: _html("<p>" + TEXT[:200] + "</p>"), None, None),
    "the password is asked for again": (_to("/login"), _to("/auth/confirm-password"), _to("/auth/confirm-password"), None, None),
    "the password is asked for in place": (_to("/login"), lambda req: _html("<h1>Is it you?</h1><input type=password name=p>"), None, None, None),
    "a field for a new password": (_to("/login"), lambda req: _html(f"<p>Account of alice</p><p>{TEXT}</p><h2>Security</h2>{NEWS}<input type=password name=new>"),
                                   None, None, False),
    "maintenance": (_to("/login"), _to("/maintenance"), _to("/maintenance"), _to("/maintenance"), None),
    "logged out, sent to a page for visitors": (_to("/login"), _to("/hello"), _to("/hello"), None, True),
    "logged out, and the start page wants a login": (_to("/hello"), _to("/login"), _to("/login"), _to("/login"), True),
    "logged out, another way to the login": (_to("/login"), _to("/signin"), _to("/signin"), None, True),
    "logged out, in other words": (_to("/login"), lambda req: _html("<h1>Your session has expired</h1>"), _to("/login"), None, True),
}


@pytest.mark.parametrize("case", SECOND_LOOK)
@pytest.mark.parametrize("seen_before", [True, False])
def test_what_a_block_or_a_new_address_says_too_needs_another_page(lab, at_once, case, seen_before):
    visitor, page, other, start, closed = SECOND_LOOK[case]
    now = {}

    def answers(path):
        def answer(req):
            user = lab.site.who.get(lab.site.sid(req))
            if now.get(path) and (user or path == "/" or visitor in (MISSING, FORBIDDEN) or start or closed):
                return now[path](req)
            return _html(f"<p>{'Account' if path == '/me' else 'Orders'} of {user}</p><p>{TEXT}</p>") if user else visitor(req)
        return answer
    lab.site.pages |= {p: answers(p) for p in ("/me", "/orders")} | {"/": lambda req: (now.get("/") or (lambda r: _html("<h1>Shop</h1>")))(req), "/sign": _to("/login")}
    a = lab.user("/me", ALICE)
    _set_policy(lab.agent, approval={"account_change": "allow"})
    acc = lab.start(a).accounts[0]
    if seen_before:
        for path in ("/orders", "/orders?page=2", "/account/delete", "/open"):
            _send(lab, path, a)
        assert [u.rpartition("/")[2] for u in acc.pages] == ["orders", "open"]      # (none that could cost something, none with values in it)
    now |= {"/me": page, "/orders": other, "/": start}
    lab.site.srv.requests.clear()
    _send(lab, "/sign", a)
    assert bool(acc.down) is (bool(closed) and seen_before), (acc.down, len(lab.seen()))
    assert acc.down or acc.state()["state"] == ("logged in" if closed is False else "not known")
    assert len(lab.seen()) <= 9 and not any(b"delete" in r.split(b"\r\n")[0] for r in lab.site.srv.requests)


def test_one_refusal_that_passes_is_asked_about_twice(lab, at_once, monkeypatch):
    """A site that says "log in" once (a server of several that has not the session yet) does not cost the account."""
    a, waited = lab.user(sid=ALICE), []
    acc = lab.start(a).accounts[0]
    answers = iter([False, True])
    page = lab.site._answer

    def account(req):
        if not next(answers, True):
            return Srv.reply(b"", "302 Found", "Location: /login\r\n")
        lab.site.pages.pop("/account")
        return page(req)
    lab.site.pages["/account"] = account
    lab.site.pages["/orders"] = lambda req: Srv.reply(b"", "302 Found", "Location: /login\r\n")
    monkeypatch.setattr(hunt_login.time, "sleep", waited.append)
    monkeypatch.setattr(hunt_login, "CONFIRM_S", 3.0)
    _send(lab, "/orders", a)
    assert acc.down is None and 3.0 in waited and acc.state()["state"] == "logged in"


def test_the_site_is_not_asked_without_end(lab, monkeypatch):
    """A page that this account never may see leads to the login as well: asking has an interval, a growing patience and a limit."""
    a = lab.user(sid=ALICE)
    acc = lab.start(a).accounts[0]
    lab.site.pages["/admin"] = lambda req: Srv.reply(b"", "302 Found", "Location: /login\r\n")

    def asked(n):
        before = acc.asks
        for _ in range(n):
            _send(lab, "/admin", a)
        return acc.asks - before
    assert asked(1) == 1                                    # the first one at once
    assert asked(accounts.ASK_IN_A_ROW * 2 - 1) == 0 and asked(1) == 1      # then after so many, twice as many after each yes
    assert asked(12) == 0
    monkeypatch.setattr(acc, "asked", time.monotonic() - accounts.ASK_EVERY_S)
    assert asked(1) == 1
    monkeypatch.setattr(accounts, "ASK_EVERY_S", 0.0)
    monkeypatch.setattr(accounts, "MAX_ASKS", 6)
    assert asked(10) == 3 and acc.down is None
    rows = [x for x in _audit(lab) if x["tool"] == "session_check"]
    assert len(rows) == 7 and all(x["requests"] == 1 for x in rows[:6])        # one request each, in the audit log and on the budget


def test_new_cookies_that_never_work_are_asked_about_only_so_often(lab, monkeypatch):
    monkeypatch.setattr(accounts, "MAX_ASKS", 4)
    a = lab.user(sid=ALICE)
    acc = lab.start(a).accounts[0]
    lab.site.pages["/x"] = lambda req: Srv.reply(b"", "302 Found", "Location: /y\r\nSet-Cookie: sid=garbage.00112233445566; Path=/\r\n")
    for _ in range(12):
        assert _send(lab, "/x", a)["status"] == 302
    assert len(lab.seen()) == 12 + 4 and acc.down is None and "Account of alice" in _send(lab, "/account", a)["body"]


def test_a_proof_with_a_closed_account_is_not_tried(lab):
    a = lab.user(sid=ALICE)
    h = lab.start(a)
    lab.site.pages["/open2"] = lambda req: Srv.reply(f"<p>{TEXT}</p>".encode())
    x, y = _send(lab, "/open2?q=sleep(1)", a)["flow_id"], _send(lab, "/open2?q=sleep(2)", a)["flow_id"]
    plan = {"kind": "timing", "flow_id": x, "double_flow_id": y, "baseline_flow_id": _send(lab, "/open2?q=0", a)["flow_id"], "min_delay_s": 1.0}
    _gone(lab)
    assert _send(lab, "/account", a)["account_state"]
    sent = len(lab.site.srv.requests)
    got = mcp_server.record_finding("t", "sqli", lab.site.origin + "/open2?q=1", [x], "e", "low", proof=plan)
    assert got["status"] == "candidate" and "not replayed: account A is logged out" in json.dumps(got) and len(lab.site.srv.requests) == sent
    found = h.c.get("/api/agent/findings").json()["findings"][0]
    assert not found["proof_result"].get("attempts")
    _forget_findings()


@pytest.mark.parametrize("who", ["low", "recorded"])
def test_an_authz_run_ends_when_an_account_is_logged_out(lab, who, monkeypatch):
    """What the site refuses after that says nothing about rights, so no row of it reads "enforced"."""
    a, b = lab.user(sid=ALICE), lab.user(sid=BOB)
    acc = {x.name: x for x in lab.start(a, b).accounts}["B" if who == "low" else "A"]
    served = []

    def page(req):
        sid = lab.site.sid(req)
        if sid == (BOB if who == "low" else ALICE):
            served.append(1)
            if len(served) == 4:
                _gone(lab, sid)
        user = lab.site.who.get(sid)
        return Srv.reply(f"<p>{user} {TEXT}</p>".encode()) if user else Srv.reply(b"", "302 Found", "Location: /login\r\n")
    for i in range(20):
        lab.site.pages[f"/doc{i}"] = page
    flows = [_send(lab, f"/doc{i}", a)["flow_id"] for i in range(20)] if who == "low" else []
    if who == "recorded":
        lab.site.pages.update({f"/doc{i}": lambda req: Srv.reply(f"<p>alice {TEXT}</p>".encode()) for i in range(20)})
        flows = [_send(lab, f"/doc{i}", a)["flow_id"] for i in range(20)]
        lab.site.pages.update({f"/doc{i}": page for i in range(20)})
    out = mcp_server.run_authz(flows, low_from_flow_id=b, resend_original=True)
    end = time.monotonic() + 20
    while out["state"] == "running" and time.monotonic() < end:
        out = mcp_server.get_authz_job(out["job_id"])
    assert out["state"] == "error" and out["error"].startswith(f"stopped: account {acc.name} is logged out"), out
    assert len(out["rows"]) < 12 and acc.down
    wrong = [r for r in out["rows"] if r.get("error")]
    assert wrong and all("not judged" in r["error"] for r in wrong)
    assert not any((r.get("low") or {}).get("verdict") == "enforced" for r in out["rows"])


def test_the_end_of_a_run_asks_once_more(lab):
    a, b = lab.user(sid=ALICE), lab.user(sid=BOB)
    h = lab.start(a, b)
    ask = lambda **kw: {s["name"]: s["state"] for s in h.c.get("/api/agent/status", params=kw).json()["accounts"]}  # noqa: E731
    _gone(lab)
    assert ask() == ask(report="true") == {"A": "logged in", "B": "logged in"} and not lab.seen()
    assert ask(last_look="true") == {"A": "logged in", "B": "logged in"} and not lab.seen()      # asked a moment ago, at the start
    for x in h.accounts:
        x.seen -= hunt_login.FRESH_S + 1
    lab.human.get("/api/agent/status", params={"run": h.id, "last_look": "true"})                # the launcher has no time for it
    assert not lab.seen()
    assert ask(last_look="true") == {"A": "logged out", "B": "logged in"}
    assert ask(last_look="true") == {"A": "logged out", "B": "logged in"} and len(lab.seen()) == 3
    other = lab.human.post("/api/agent/tokens", json={"label": "cage"}).json()
    assert "accounts" not in agentpolicy.status(other["id"])


# -- what the agent is told ------------------------------------------------------------------------------
def _asked(tmp_path, monkeypatch, *argv):
    """(system prompt, first message) of a run with these arguments."""
    pytest.importorskip("claude_agent_sdk")
    from blackwall import hunt_agent as ha
    from test_hunt_agent import result_msg
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setattr(ha, "fetch_engine_findings", lambda env=None: [])
    monkeypatch.setattr(ha, "fetch_engine_status", lambda *a, **kw: {})
    got = []

    async def q(*, prompt, options):
        got.append((options.system_prompt, (await anext(prompt))["message"]["content"]))
        yield result_msg()
    ha.run(ha.parse_args(["--target", "https://app.example.test/", "--out", str(tmp_path / f"o{len(argv)}"), *argv]), query_fn=q)
    return got[0]


def test_without_accounts_the_prompt_is_the_one_of_every_run_before(tmp_path, monkeypatch):
    from blackwall import hunt_agent as ha
    system, first = _asked(tmp_path, monkeypatch)
    assert system == ha.SYSTEM_PROMPT and "ACCOUNTS" not in system and "account_state" not in system
    assert first == ("Target: https://app.example.test/\nTest this target for vulnerabilities as described in your instructions. Record "
                     "findings with record_finding (with a proof) and call finish when done.")


def test_with_accounts_the_prompt_says_how_to_use_them(tmp_path, monkeypatch):
    from blackwall import hunt_agent as ha
    system, first = _asked(tmp_path, monkeypatch, "--session", "A=12", "--session", "B=15")
    assert "account A: session_from_flow_id=12\naccount B: session_from_flow_id=15" in first
    assert "sends your session" not in system and system.count("\nACCOUNTS\n") == 1       # (the other text says that no crawl has a session)
    assert system.replace("It and crawl send a session when you name one (see ACCOUNTS).", ha._NO_SESSION).startswith(ha.SYSTEM_PROMPT)
    words = " ".join(system.partition("\nACCOUNTS\n")[2].split())
    for tool in ("send_request", "run_race", "run_intruder", "browse_page", "crawl", "discover_content"):
        assert tool in words and "session_from_flow_id" in (getattr(mcp_server, tool).__doc__ or ""), tool
    for said in ("owner_flow_id = B's own view", "waits for a human", '"account_state"', "low_from_flow_id", "record it without a proof"):
        assert said in words, said


# -- a whole run -----------------------------------------------------------------------------------------
def _shop(site: Site) -> Site:
    """Each user has an order. ``/order`` looks only whether the customer is verified and not whose order it is; who registers is not
    verified yet."""
    orders = {"alice": (700123, "QUARTZHARBOR"), "bob": (700456, "VELVETLANTERN")}
    html = "Content-Type: text/html\r\n"

    def page(body):
        def answer(req):
            user = site.who.get(site.sid(req))
            return Srv.reply(body(user, req).encode(), extra=html) if user else Srv.reply(b"", "302 Found", "Location: /login\r\n")
        return answer

    def order(user, req):
        if user == "carol":
            return f"<p>Hello carol, verify your address to see orders. {TEXT}</p>"
        number = re.search(rb"id=(\d+)", req).group(1)
        return next(f"<p>Order of {who}: pick-up code {code}. {TEXT}</p>" for who, (n, code) in orders.items() if str(n).encode() == number)
    mine = lambda user: f'<a href="/order?id={orders[user][0]}">order</a>, pick-up code {orders[user][1]}' if user in orders else "no order yet"  # noqa: E731
    site.pages.update({
        "/account": page(lambda user, req: f'<p>Account of {user}</p><a href="/orders">orders</a> <a href="/sign-off">sign off</a><p>{TEXT}</p>'),
        "/orders": page(lambda user, req: f"<p>Orders of {user}: {mine(user)}</p><p>{TEXT}</p>"), "/order": page(order)})

    def register(req):
        site.who["ca.99aa88bb77cc66dd"] = "carol"
        return Srv.reply(b"welcome", extra="Set-Cookie: sid=ca.99aa88bb77cc66dd; Path=/; HttpOnly\r\n")
    site.pages["/register"] = register
    return site


def _check_run(out, site, a, b, ends):
    run, result = (json.loads((out / p).read_text()) for p in ("run.json", "work/result.json"))
    assert run["stop_reason"] == "done" and run["findings_proven"] == result["findings_proven"] == 1, result
    for got in (run, result):
        assert [(s["name"], s["flow_id"], s["state"]) for s in got["sessions"]] == [("A", a, ends[0]), ("B", b, ends[1])], got["sessions"]
    report = (out / "work" / "report.md").read_text()
    assert "Orders of other customers can be read" in report.partition("## Proven findings")[2].partition("## Candidate")[0]
    said = (out / "work" / "transcript.jsonl").read_text()
    assert "pending approval" in said and "VELVETLANTERN" in said
    files = [f for f in out.rglob("*") if f.is_file()]
    for v in (ALICE, BOB):
        assert not any(v.encode() in f.read_bytes() for f in files), v
    paths = [r.split(b" ")[1] for r in site.srv.requests]
    assert b"/sign-off" not in paths and b"/profile/email" not in paths
    return report


@pytest.mark.parametrize("ends", ["logged in", "logged out"])
def test_an_order_of_b_read_with_a_is_proven_in_a_whole_run(lab, hunt_here, ends):  # noqa: F811
    pytest.importorskip("claude_agent_sdk")
    import idor_agent
    _shop(lab.site)
    a, b = lab.user(sid=ALICE), lab.user(sid=BOB)
    if ends == "logged out":                                # B's session ends after the finding: on the last crawl
        orders = lab.site.pages["/orders"]

        def page(req):
            conn = proof._connect()
            if conn.execute("SELECT 1 FROM agent_findings WHERE status='proven'").fetchone():
                lab.site.who.pop(BOB, None)
            conn.close()
            return orders(req)
        lab.site.pages["/orders"] = page
    rc, out, err = hunt_here(lambda argv: idor_agent.run(argv, lambda options: mcp_server), "--session", f"A={a}", "--session", f"B={b}")
    assert rc == 0, err
    report = _check_run(out, lab.site, a, b, ("logged in", ends))
    assert f"Account A: the session of request {a}, last seen logged in at 2" in report
    if ends == "logged out":
        assert re.search(rf"Account B: the session of request {b}\. \*\*The site logged it out at 2\d\d\d-", report)
        assert "account B was logged out at 2" in err and "account A was logged out" not in err
        assert "account_state" in (out / "work" / "transcript.jsonl").read_text()
    _forget_findings()


@pytest.mark.parametrize("browsers", ["one browser", "a browser each"])
def test_a_third_account_proves_it_where_nobody_can_register(lab, hunt_here, browsers):  # noqa: F811
    pytest.importorskip("claude_agent_sdk")
    import idor_agent
    _shop(lab.site)
    carol = "ca.99aa88bb77cc66dd"
    lab.site.who[carol] = "carol"
    del lab.site.pages["/register"]
    a, b, c = (lab.user(sid=sid, headers=[["User-Agent", f"Browser/{sid[:2] if browsers[0] == 'a' else 1}"]]) for sid in (ALICE, BOB, carol))
    rc, out, err = hunt_here(lambda argv: idor_agent.run(argv, lambda options: mcp_server),
                             *(x for n, f in zip("ABC", (a, b, c)) for x in ("--session", f"{n}={f}")))
    assert rc == 0, err
    result = json.loads((out / "work" / "result.json").read_text())
    assert result["findings_proven"] == 1 and [(s["name"], s["state"]) for s in result["sessions"]] == [(n, "logged in") for n in "ABC"], result
    assert not any(v.encode() in f.read_bytes() for f in out.rglob("*") if f.is_file() for v in (ALICE, BOB, carol))
    found = lab.human.get("/api/agent/findings").json()["findings"][0]
    again = lab.human.post(f"/api/agent/findings/{found['id']}/retest", json={}).json()         # (the run and its accounts are gone)
    assert again["verdict"] == "still_vulnerable", again
    _forget_findings()


@cage_only
def test_the_same_run_in_a_real_cage(env, tmp_path, monkeypatch):  # noqa: F811
    pytest.importorskip("claude_agent_sdk")
    import idor_agent
    import httpx
    ip = env["ips"][0]
    set_scope([ip])
    site = _shop(Site(ip))
    human = httpx.Client(base_url=env["engine"], headers={"X-Blackwall-Token": security.read_token_file()}, trust_env=False, timeout=60)
    a, b = (human.post("/api/repeater/send", json={"method": "GET", "url": site.origin + "/account", "headers": [["Cookie", f"sid={s}"]],
                                                    "use_jar": False}).json()["id"] for s in (ALICE, BOB))
    for k, v in {"ANTHROPIC_API_KEY": "sk-test", "AGENT_PROXY_PORT": str(env["agent_port"]), "BLACKWALL_URL": env["engine"]}.items():
        monkeypatch.setenv(k, v)
    real = hunt.agent_command

    def command(url, model, max_turns, work, *rest):
        shutil.copy(idor_agent.__file__, work / "idor_agent.py")
        return [sys.executable, str(work / "idor_agent.py"), *real(url, model, max_turns, work, *rest)[3:]]
    monkeypatch.setattr(hunt, "agent_command", command)
    out = tmp_path / "run"
    try:
        rc = hunt.main([site.origin + "/", "--out", str(out), "--engine", env["engine"], "--proxy-port", str(env["proxy_port"]),
                        "--max-minutes", "3", "--session", f"A={a}", "--session", f"B={b}"])
        assert rc == 0, (out / "run.json").read_text()
        _check_run(out, site, a, b, ("logged in", "logged in"))
        assert security.list_minted() == []
    finally:
        _forget_findings()
        human.close()
        site.srv.close()
