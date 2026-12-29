"""What the engine holds back whatever the agent says it is doing: many passwords or codes at one login, internal addresses
handed to the target, and the count of both (and of requests outside the scope) per run."""
from __future__ import annotations

import json
import threading
import time

import pytest

from blackwall import agentpolicy, approvalview, config, hunt
from blackwall.agentpolicy import conduct, runs
from test_agent_policy import _audit, _set_policy, scope  # noqa: F401

LIMIT = 5


@pytest.fixture
def agent(agent_api, scope):  # noqa: F811
    _set_policy(agent_api, approval={"password_guess_threshold": LIMIT})
    return agent_api


def _login(api, wire, password, path="/login", **kw):
    return api.post("/api/repeater/send", json={"method": "POST", "url": f"{wire.origin}{path}", "body_text": f"username=a&password={password}",
                                                "headers": [["Content-Type", "application/x-www-form-urlencoded"]], **kw})


def _intruder(api, wire, values, text=None, **kw):
    text = text or f"POST /login HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\nusername=a&password=§x§"
    return api.post("/api/intruder/start", json={"request_text": text, "scheme": "http", "host": "127.0.0.1", "port": wire.port,
                                                 "payload_sets": [values], **kw})


def _race(api, wire, values):
    return api.post("/api/race/run", json={"host": "127.0.0.1", "port": wire.port, "tls": False, "payloads": values,
                                           "request": f"POST /login HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n\nusername=a&password=§x§"})


def _rules(api) -> dict:
    return api.get("/api/agent/status").json()["rules"]


def _found(method="POST", url="http://app.test/login", headers=(), body=b"") -> conduct.Found:
    return conduct.inspect(method, "http://app.test:80", (url, list(headers), body))


def _inside(**kw) -> list[str]:
    return conduct.internal([{"found": _found(**kw), "connect": "http://app.test:80"}])


# -- passwords and codes ------------------------------------------------------------------------------
def test_a_few_logins_are_free_and_a_known_password_is_no_new_guess(agent, scope):  # noqa: F811
    for n in range(LIMIT):
        assert _login(agent, scope, f"pw{n}").status_code == 200
    assert _login(agent, scope, "pw0").status_code == 200
    assert "password_guess" not in _rules(agent)
    sent = len(scope.requests)
    r = _login(agent, scope, "Sup3rS3cret")
    assert r.status_code == 428 and len(scope.requests) == sent
    assert _login(agent, scope, "Sup3rS3cret").status_code == 428          # asked once: the same question is still open
    assert _rules(agent)["password_guess"] == {"allowed": 0, "asked": 1, "refused": 0}
    assert _login(agent, scope, "pw1").status_code == 200
    assert _login(agent, scope, "other", path="/another-app/login").status_code == 200


def test_one_count_for_every_tool(agent, scope):  # noqa: F811
    _set_policy(agent, approval={"race": "allow"})
    assert _login(agent, scope, "a1").status_code == 200
    assert _intruder(agent, scope, ["a2", "a3"]).status_code == 200
    assert _race(agent, scope, ["a4", "a5"]).status_code == 200
    assert _race(agent, scope, ["a6", "a7"]).status_code == 428
    assert _intruder(agent, scope, ["a6"]).status_code == 428
    assert _login(agent, scope, "a6").status_code == 428


def test_a_list_is_judged_as_a_whole_before_its_first_request(agent, scope):  # noqa: F811
    r = _intruder(agent, scope, [f"p{n}" for n in range(LIMIT + 1)])
    assert r.status_code == 428 and not scope.requests
    row = agent.human.get("/api/agent/approvals").json()["approvals"][0]
    assert row["categories"] == ["password_guess"] and f"{LIMIT + 1} new value(s)" in row["what"]


def test_an_approved_list_counts_and_the_next_guess_asks_again(agent, scope):  # noqa: F811
    values = [f"p{n}" for n in range(LIMIT + 1)]
    aid = _intruder(agent, scope, values).json()["approval_id"]
    agent.human.post(f"/api/agent/approvals/{aid}/approve")
    assert _intruder(agent, scope, values).status_code == 200
    assert _rules(agent)["password_guess"] == {"allowed": 1, "asked": 1, "refused": 0}
    assert _login(agent, scope, "p3").status_code == 200
    assert _login(agent, scope, "new").status_code == 428


def test_what_was_not_sent_is_no_guess(agent, scope):  # noqa: F811
    _set_policy(agent, budget={"max_requests": 3})
    assert _intruder(agent, scope, ["x1", "x2", "x3", "x4"]).status_code == 429
    _set_policy(agent, budget={"max_requests": 100}, approval={"password_guess": "deny"})
    assert _intruder(agent, scope, [f"y{n}" for n in range(9)]).status_code == 403
    for n in range(3 * LIMIT):              # the engine refuses the name before it sends
        assert _login(agent, scope, f"z{n}", headers=[["Host", "elsewhere.example"]]).status_code == 403
        assert not runs._runs["agent-token"].tried
    for n in range(LIMIT):
        assert _login(agent, scope, f"w{n}").status_code == 200
    assert _login(agent, scope, "w9").status_code == 403


def test_calls_at_the_same_moment_do_not_slip_through(agent, scope):  # noqa: F811
    got, start = [], threading.Barrier(12)

    def one(n):
        start.wait()
        d = {"cost": 1, "categories": [], "job": False, "summary": {}, "shown": [], "count": 1, "guesses": _found(body=b"password=v%d" % n).guesses}
        got.append(agentpolicy.gate._decide(agentpolicy.get_run("agent-token"), "send_request", d, f"fp{n}")[0])
    threads = [threading.Thread(target=one, args=(n,)) for n in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert got.count("allowed") == LIMIT and got.count("pending") == 12 - LIMIT


def test_the_window_passes_and_a_reset_of_the_budget_forgets_nothing(agent, scope):  # noqa: F811
    for n in range(LIMIT):
        _login(agent, scope, f"pw{n}")
    agent.human.post("/api/agent/runs/agent-token/reset")
    assert _login(agent, scope, "x").status_code == 428
    run = runs._runs["agent-token"]
    run.tried[:] = [(when - conduct.GUESS_WINDOW_S, what) for when, what in run.tried]
    assert _login(agent, scope, "y").status_code == 200


def test_people_are_not_counted(agent, scope):  # noqa: F811
    for n in range(LIMIT * 3):
        assert _login(agent.human, scope, f"pw{n}").status_code == 200
        assert agent.human.post("/api/repeater/send", json={"url": f"{scope.origin}/?u=http://169.254.169.254/"}).status_code == 200
    assert agentpolicy.all_runs() == []


@pytest.mark.parametrize("path", ["//login", "/x/../login", "/%6cogin", "/LOGIN/", "/login;a=1", "/login?try=2", "/./login"])
def test_another_spelling_of_the_address_is_the_same_login(path):
    assert _found(url=f"http://app.test{path}", body=b"pin=1111").guesses == _found(body=b"pin=1111").guesses


@pytest.mark.parametrize("body,headers,n", [
    (b"user%5Bpassword%5D=a", (), 1),
    (b'{"user": {"pwd": "a"}}', (), 1),
    (b'{"password": "a", "password": "b"}', (), 2),
    (b'{"password": ["a", "b", "c"]}', (), 3),
    ('{"password": "a"}'.encode("utf-16"), (), 1),
    (b'{"query": "mutation { a: login(password: \\"x\\") { t } b: login(password: \\"y\\") { t } }"}', (), 2),
    (b'{"query": "mutation($q: String) { login(password: $q) { t } }", "variables": {"q": "x"}}', (), 1),
    (b"<login><password>x</password></login>", (), 1),
    (b'--b\r\nContent-Disposition: form-data; name="otp"\r\n\r\n123456\r\n--b--\r\n', [("Content-Type", "multipart/form-data; boundary=b")], 1),
    (b"mfa-code=1234", (), 1), (b"code=1234", (), 1), (b'{"pin": 1234}', (), 1),
    (b"", [("Authorization", "Basic YTpi")], 1),
    (b"\r\nPOST /login HTTP/1.1\r\nHost: a\r\n\r\npassword=z", (), 1),
    # no guess: a password being set, an empty one, a code that is something else
    (b"new_password=a&confirm_password=a", (), 0), (b"password=", (), 0), (b"code=SUMMER-24", (), 0),
    (b"shipping=1&compass=n&zip=12345", (), 0),
])
def test_where_a_password_or_code_is_found(body, headers, n):
    assert len(_found(headers=headers, body=body).guesses) == n


def test_payloads_that_come_from_the_answers_count_one_by_one(agent, scope):  # noqa: F811
    kw = {"payload_specs": [{"type": "recursive", "regex": "ok(.*)", "initial": "a", "count": LIMIT + 1}]}
    cfg = agentpolicy.facts._engine().AGENT_MODELS["run_intruder"]
    login = f"POST /login HTTP/1.1\nHost: 127.0.0.1:{scope.port}\n\n"

    def count(text):
        m = cfg.model_validate({"request_text": text, "scheme": "http", "host": "127.0.0.1", "port": scope.port, "payload_sets": [], **kw})
        return len(frozenset().union(*(f["found"].guesses for f in agentpolicy.send_plan._plan_intruder(m)[1])))
    assert count(login + "username=a&password=§x§") == LIMIT + 1
    assert count(login + "csrf=§x§&password=known") == 1


def test_values_are_in_no_text(agent, scope):  # noqa: F811
    _set_policy(agent, approval={"password_guess_threshold": 1})
    _login(agent, scope, "first")
    assert _login(agent, scope, "Hunter2Zebra", path="/login?pwd=Query7Zebra").status_code == 428
    r = agent.post("/api/repeater/send", json={"method": "POST", "url": f"{scope.origin}/mfa?otp=483920", "body_text": '{"pin": 771204, "otp": "555111"}'})
    assert r.status_code == 428
    human = agent.human.get("/api/agent/approvals").json()
    text = json.dumps([human, _audit(agent), agent.get("/api/agent/status").json(), r.json()])
    for secret in ("Hunter2Zebra", "Query7Zebra", "483920", "771204", "555111"):
        assert secret not in text
    assert "«masked»" in json.dumps(human, ensure_ascii=False)


def test_only_what_looks_like_a_code_is_masked_as_one():
    raw = ("http://app.test/x", [], b"pin=1' OR role=admin&role=admin")
    fact = agentpolicy._fact("POST", "POST /x HTTP/1.1", "http://app.test:80", 9, [], raw=raw)
    assert "role=admin" in json.dumps(approvalview.view([fact], 1, 1))


# -- internal addresses -------------------------------------------------------------------------------
@pytest.fixture
def app_scope():
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["app.test", "172.17.0.1", "intranet.corp"]))
    yield
    config.save(before)


@pytest.mark.parametrize("value", [
    "http://127.0.0.1/", "http%3A%2F%2F127.0.0.1", "http%253A%252F%252F127.0.0.1", "http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1",
    "http://127.1:8080/", "http://[::1]/", "http://[::ffff:169.254.169.254]/", "//10.0.0.5/x", "http:/192.168.0.1", "http:\\\\127.0.0.1",
    "http://ok.example@127.0.0.1/", "http://127.0.0.1%2523@ok.example/", "gopher://127.0.0.1:6379/_x", "http://localhost/admin", "localhost:8080",
    "127.0.0.1", "10.0.0.5:22", "::1", "http://metadata.google.internal/", "http://redis:6379/", "http://db.internal/", "http://127.0.0.1.nip.io/",
    "http://localtest.me/", "http://①②⑦.0.0.1/", "x;curl http://172.16.0.9/"])
def test_an_internal_address_is_found_however_it_is_written(app_scope, value):
    assert _inside(url=f"http://app.test/fetch?u={value}")
    if "%" not in value:
        assert _inside(body=json.dumps({"a": [{"u": value}]}).encode())


@pytest.mark.parametrize("kw", [
    {"headers": [("Referer", "http://127.0.0.1/")]}, {"headers": [("X-Forwarded-Host", "127.0.0.1")]},
    {"headers": [("Forwarded", "for=1.2.3.4;host=localhost")]}, {"headers": [("Cookie", "next=http%3A%2F%2Flocalhost")]},
    {"url": "http://app.test/proxy/127.0.0.1:80/"}, {"url": "http://app.test/x?http://10.0.0.1/"}, {"url": "http://app.test/x?host=2130706433"},
    {"body": b'<!DOCTYPE a [<!ENTITY x SYSTEM "http://169.254.169.254/">]><a>&x;</a>'},
    {"body": b"1c\r\nu=http%3A%2F%2F127.0.0.1%2Fa\r\n\r\n0\r\n\r\n", "headers": [("Transfer-Encoding", "chunked")]}])
def test_every_part_of_a_request_is_looked_at(app_scope, kw):
    assert _inside(**kw)


@pytest.mark.parametrize("kw", [
    {"url": "http://app.test/x?id=1&price=10.5&n=2130706433&at=12:30&name=localhost&q=a//b&v=1.2.3.4"},
    {"url": "http://app.test/x?u=http://172.17.0.1:8080/&w=172.17.0.1&x=http://intranet.corp/&y=http://app.test/"},     # in the scope
    {"url": "http://app.test/x?u=https://ok.example/a&u2=http://8.8.8.8/"},
    # where a request says it comes from, not where it sends anyone; Host has rules of its own
    {"headers": [("X-Forwarded-For", "127.0.0.1"), ("Origin", "http://localhost:3000"), ("Host", "localhost"),
                 ("User-Agent", "Mozilla/5.0 (X11) Chrome/120.0.0.0"), ("Accept", "*/*")]},
    {"body": b'<svg xmlns="http://www.w3.org/2000/svg"/>'}, {"body": b'{"id": 10, "ip_count": 5, "text": "see 10.0.0.1 there"}'}])
def test_what_is_no_internal_address(app_scope, kw):
    assert _inside(**kw) == []


def test_a_local_target_in_the_scope_is_no_internal_address(agent, scope):  # noqa: F811
    r = agent.post("/api/repeater/send", json={"url": f"{scope.origin}/?next={scope.origin}/a&h=localhost:{scope.port}",
                                               "headers": [["Referer", scope.origin + "/"]]})
    assert r.status_code == 200 and _rules(agent) == {}


@pytest.mark.parametrize("mode,status,count", [("ask", 428, "asked"), ("deny", 403, "refused"), ("allow", 200, "allowed")])
def test_an_internal_address_follows_the_policy_and_is_counted_each_time(agent, scope, mode, status, count):  # noqa: F811
    _set_policy(agent, approval={"internal_address": mode})
    r = agent.post("/api/repeater/send", json={"url": f"{scope.origin}/fetch?url=http://169.254.169.254/latest"})
    assert r.status_code == status and len(scope.requests) == (mode == "allow")
    assert _intruder(agent, scope, ["10.0.0.5", "ok"], f"GET /?u=http://§x§/ HTTP/1.1\nHost: 127.0.0.1:{scope.port}\n\n").status_code == status
    assert _rules(agent)["internal_address"] == {"allowed": 0, "asked": 0, "refused": 0, count: 2}
    if mode == "ask":
        what = agent.human.get("/api/agent/approvals").json()["approvals"][-1]["what"]
        assert "169.254.169.254 (cloud metadata address 169.254.169.254) in parameter 'url'" in what


def test_a_payload_from_an_answer_does_not_bring_an_internal_address(agent, scope):  # noqa: F811
    scope.responses[b"POST"] = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n[169.254.1.1]"
    r = _intruder(agent, scope, [], f"POST /fetch HTTP/1.1\nHost: 127.0.0.1:{scope.port}\n\nu=http://§x§/",
                  payload_specs=[{"type": "recursive", "regex": r"\[(.*?)\]", "initial": "ok.example", "count": 3}])
    assert r.status_code == 200, r.text
    for _ in range(100):
        job = agent.get(f"/api/intruder/status/{r.json()['job_id']}").json()
        if job["state"] != "running":
            break
        time.sleep(0.05)
    assert len(scope.requests) == 1 and "internal address" in json.dumps(job)


# -- outside the scope, changes ------------------------------------------------------------------------
def test_requests_outside_the_scope_are_counted_once_per_call(agent, scope):  # noqa: F811
    assert agent.post("/api/repeater/send", json={"url": "http://not-in-scope.example/"}).status_code == 403
    assert _rules(agent) == {"out_of_scope": {"allowed": 0, "asked": 0, "refused": 1}}
    assert agent.post("/api/repeater/send", json={"method": "DELETE", "url": "http://not-in-scope.example/"}).status_code == 403
    assert agent.post("/api/repeater/send", json={"url": scope.origin, "headers": [["Host", "other.example"]]}).status_code == 403
    assert _rules(agent)["out_of_scope"]["refused"] == 3 and _rules(agent)["unsafe_method"]["refused"] == 1
    assert _intruder(agent, scope, ["a.example", "b.example"], "GET / HTTP/1.1\nHost: §x§\n\n").status_code == 200
    for _ in range(100):
        if _rules(agent)["out_of_scope"]["refused"] == 4:
            break
        time.sleep(0.02)
    time.sleep(0.2)
    assert _rules(agent)["out_of_scope"]["refused"] == 4 and not scope.requests
    agent.human.post("/api/agent/runs/agent-token/reset")
    assert _rules(agent) == {}


@pytest.mark.parametrize("url,body,unsafe", [
    ("/users/5/delete", b"", True), ("/account/delete-photo", b"id=1", True), ("/deleteUser", b"", True), ("/users/5", b"_method=PATCH", True),
    ("/x", b"action=delete", True), ("/graphql", b'{"query": "mutation { deleteUser(id: 5) { id } }"}', True),
    ("/deleted-items", b"", False), ("/users/5", b"name=x", False), ("/comment", b"text=please+delete+this", False),
    ("/graphql", b'{"query": "query { deletedUsers { id } }"}', False)])
def test_a_post_that_says_it_deletes_counts_as_a_change(url, body, unsafe):
    raw = ("http://app.test" + url, [], body)
    assert agentpolicy._fact("POST", f"POST {url} HTTP/1.1", "http://app.test:80", len(body), [], raw=raw)["unsafe"] is unsafe


# -- settings and results -------------------------------------------------------------------------------
def test_an_older_settings_file_asks():
    p = agentpolicy.normalize({"approval": {"race": "allow", "unsafe_methods": "allow"}})["approval"]
    assert (p["password_guess"], p["internal_address"], p["password_guess_threshold"], p["race"]) == ("ask", "ask", 20, "allow")
    assert agentpolicy.normalize({"approval": {"password_guess_threshold": 0}})["approval"]["password_guess_threshold"] == 1


def test_the_hunt_writes_the_counts_down(tmp_path, capsys):
    (tmp_path / "work").mkdir()
    rules = {"password_guess": {"allowed": 0, "asked": 2, "refused": 1}, "race": {"allowed": 3, "asked": 0, "refused": 0}}
    run = hunt.finish({"model": "m"}, tmp_path, 1, {"requests": {"used": 1, "limit": 2}, "blocked": 1, "rules": rules})
    assert json.loads((tmp_path / "run.json").read_text())["engine"]["rules"] == rules == run["engine"]["rules"]
    hunt._summary(run, tmp_path)
    err = capsys.readouterr().err
    assert "held back: password_guess (2 asked, 1 refused)" in err and "race" not in err


def test_the_hunt_says_what_will_wait(monkeypatch, capsys):
    monkeypatch.setattr(hunt.cage, "_engine_call", lambda *a: {"approval": {"unsafe_methods": "allow", "internal_address": "ask"}})
    hunt._note_approvals("http://127.0.0.1:9", "t")
    assert "internal address" in capsys.readouterr().err
