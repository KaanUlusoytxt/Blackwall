"""What the engine holds back whatever the agent says it is doing: many passwords or codes at one login, internal addresses
handed to the target, and the count of both (and of requests outside the scope) per run."""
from __future__ import annotations

import gzip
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
    # (jobs are started one after the other here: on a slow machine more than four may still run)
    _set_policy(agent_api, approval={"password_guess_threshold": LIMIT}, budget={"max_concurrent_jobs": 0})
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


HIDING = ['mutation { note(a:"""\n""" b:"password:" ) deleteUser(id:5) { x(c:" ") } }', 'mutation { note(a:"""a"b""" b:"password:" ) deleteUser(id:5) { x(c:" ") } }',
          'mutation { note(a:"""a\\"""b""" b:"password:" ) deleteUser(id:5) { x(c:" ") } }', 'mutation { note(a:"x\n b:"password:" ) deleteUser(id:5) { x(c:" ") } }',
          'mutation { note(a:"x" # " \n b:"password:" ) deleteUser(id:5) { x(c:" ") } }']


@pytest.mark.parametrize("text", HIDING)
def test_no_way_to_quote_hides_a_deletion(text):
    for body in (text.encode(), json.dumps({"query": text}).encode()):
        assert "deleteUser(id:5)" in _card(body)
        assert _found(body=body).changes == "GraphQL mutation that deletes"


def test_a_value_over_several_lines_is_shown_as_it_is():
    assert "a\\nb" in _card(b'mutation { login(password: """a\nb""") { t } }')
    assert "S3cr3tVal" not in _card(b'mutation { note(a: """x\ny""") login(password: "S3cr3tVal") { t } }')


def _card(body=b"", headers=(), url="http://app.test/x") -> str:
    fact = agentpolicy._fact("POST", f"POST {url[15:]} HTTP/1.1", "http://app.test:80", len(body), list(headers), raw=(url, list(headers), body))
    return fact["line"] + json.dumps(approvalview.view([fact], 1, 1), ensure_ascii=False)


@pytest.mark.parametrize("body,seen", [
    (b"pin=1' OR role=admin&role=admin", "role=admin"), (b"amount=9999&to=attacker&pin=attacker", "to=attacker"),
    (b'{"to": "attacker", "otp": "attacker"}', "attacker"), (b"note=password:\"&role=admin&x=\"", "role=admin"),
    (b'{"query": "mutation { note(a: \\"password:\\", b: \\"x\\") drop(a: \\"y\\") }"}', "drop("),
    (b'{&x=password:"&role=admin&y="', "role=admin"), (b"""{'a':'password:"', 'role':'admin', 'b':'"'}""", "admin"),
    (b'{;a=password:";role=admin;b="', "role=admin"), (b'{"pass": {"to": "attacker", "amount": "9999"}}', "attacker"),
    (b'{"pin": {"action": "deleteAll", "0": "1234"}}', "deleteAll"), (b'{"a": "password: ", "role": "admin", "b": "x"}', "admin")])
def test_only_the_value_of_a_secret_field_is_hidden_from_the_human(body, seen):
    assert seen in _card(body)
    assert "/users/admin/delete" in _card(url="http://app.test/users/admin/delete?otp=delete&pin=admin")


@pytest.mark.parametrize("name", ["password", "senha", "parola", "sifre", "user_pass", "admin_password", "wp-pass", "newsletter_password", "pin",
                                  "user[password]", "password[$eq]", "new_pin", "mfa_token"])
def test_the_human_sees_no_password_whatever_the_field_is_called(name):
    value, form, js = "S3cr3tVal", [("Content-Type", "application/x-www-form-urlencoded")], [("Content-Type", "application/json")]
    for card in (_card(f"u=a&{name}={value}".encode(), form), _card(json.dumps({name: value}).encode(), js),
                 _card(json.dumps({name: [value, {"$ne": value}]}).encode(), js), _card(url=f"http://app.test/x?{name}={value}"),
                 _card(headers=[("X-" + name, value)])):
        assert value not in card
    for text in ('mutation { login(password: "%s") { t } }' % value, 'mutation { login(password: """%s""") { t } }' % value):
        assert value not in _card(json.dumps({"query": text}).encode(), js) and value not in _card(text.encode())
    assert value not in _card(f"<l><password>{value}</password></l>".encode())
    assert value not in _card(f'--b\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n--b--\r\n'.encode(),
                              [("Content-Type", "multipart/form-data; boundary=b")])


# -- how a body is read, and what it costs --------------------------------------------------------------
FORM = [["Content-Type", "application/x-www-form-urlencoded"]]


@pytest.mark.parametrize("before", ["&", "\n", "remember&", " ", "a b&", "{&", "<x>&"])
def test_a_form_is_read_however_it_begins(agent, scope, before):  # noqa: F811
    def send(body):
        return agent.post("/api/repeater/send", json={"method": "POST", "url": f"{scope.origin}/login", "body_text": before + body, "headers": FORM}).status_code
    assert [send(f"username=a&password=p{n}") for n in range(LIMIT + 1)] == [200] * LIMIT + [428]
    assert send("_method=DELETE") == 428 and _rules(agent)["unsafe_method"]["asked"] == 1


@pytest.mark.parametrize("body,n", [
    (b'{"password": {"$in": ["a", "b", "c"]}}', 3), (b'{"password": {"$eq": "a"}}', 1), (b'{"password": {"0": "a"}}', 1),
    (b"password[$in][]=x&password[$in][]=y", 2), (b"password[0]=x", 1), (b"password.0=x", 1),
    (b"query=mutation%7Blogin(password:%22x%22)%7Bt%7D%7D", 1), (b'mutation { login(password: "x") { t } }', 1),
    (json.dumps({"query": 'mutation { login(password: """x""") { t } }'}).encode(), 1),
    (json.dumps({"query": 'mutation { a: login(pass\\u0077ord: "\\u0061b") b: login(password: "\\u0061c") }'}).encode(), 2),
    (json.dumps({"query": 'mutation { a: login(password: "x\\\\1") b: login(password: "x\\\\2") c: login(password: "x\\"3") }'}).encode(), 3),
    (json.dumps({"query": 'mutation($q: String = "x") { login(password: $q) { t } }'}).encode(), 1),
    (b"query=mutation($q:String){login(password:$q){t}}&variables=%7B%22q%22:%22x%22%7D", 1),
    (b"<l><password><![CDATA[x]]></password></l>", 1), (b"<l><password>a&amp;1</password><password>a&amp;2</password></l>", 2),
    (b'{"pass\\u0077ord": "x",}', 1), (b"newsletter_password=x", 1), (b"pw=x", 1),
    (b'{"passwords": ["a", "b"]}', 2), (b'<login password="x"/>', 1), (b'<login user="a" password="x=1"/>', 1),
    (json.dumps({"query": 'mutation { login(password:%s"x") { t } }' % (" " * 20)}).encode(), 1), (b'mutation { login(password:, "x") { t } }', 1),
    (json.dumps({"query": "mutation($q: String) { login(password:%s$q) { t } }" % (" " * 20), "variables": {"q": "x"}}).encode(), 1),
    (b"newPassword=x&new-pin=1234&password2_confirm=y&confirmPin=1234", 0)])
def test_other_ways_to_write_a_guess(body, n):
    assert len(_found(body=body).guesses) == n


def test_a_packed_body_and_a_basic_header_with_a_tab():
    packed = gzip.compress(b"a=1&password=zz")
    body = b"%x\r\n" % len(packed) + packed + b"\r\n0\r\n\r\n"
    assert len(_found(headers=[("Transfer-Encoding", "chunked"), ("Content-Encoding", "gzip")], body=body).guesses) == 1
    assert len(_found(headers=[("Authorization", "Basic\tYTpi")]).guesses) == 1
    assert _found(url="http://app.test/login%00", body=b"pin=1").guesses == _found(body=b"pin=1").guesses


@pytest.mark.parametrize("body", [b"a=1&" * 6000, b"x" * (conduct.MAX_BODY + 1), json.dumps({"a": list(range(6000))}).encode(),
                                  gzip.compress(b"x" * (conduct.MAX_BODY + 1))])
def test_what_is_too_much_to_read_asks(agent, scope, body):  # noqa: F811
    packed = [("Content-Encoding", "gzip")] if body[:2] == b"\x1f\x8b" else []
    assert _found(headers=packed, body=body).unread and not _found(body=b"a=1&" * 1000).unread
    if packed:
        return
    r = agent.post("/api/repeater/send", json={"method": "POST", "url": f"{scope.origin}/x", "body_text": body.decode(), "headers": FORM})
    assert r.status_code == 428 and not scope.requests
    row = agent.human.get("/api/agent/approvals").json()["approvals"][0]
    assert {"password_guess", "internal_address", "unsafe_method"} <= set(row["categories"]) and "too large" in row["what"]


def test_the_time_does_not_grow_with_what_stays_the_same(agent, scope, monkeypatch):  # noqa: F811
    """Counted, not only timed: a slow machine must not fail this, a second reading of an unchanged field must."""
    read = []
    monkeypatch.setattr(conduct, "_read", lambda *piece, was=conduct._read: read.append(piece) or was(*piece))
    cfg = agentpolicy.facts._engine().AGENT_MODELS["run_intruder"]
    for body, times in (("q=§x§&h=" + "<p>a: b</p>" * 2000, 1000), ("q=§x§&" + "&".join(f"f{n}=v{n}" for n in range(1000)), 1000)):
        read.clear()
        m = cfg.model_validate({"request_text": f"POST /s HTTP/1.1\nHost: 127.0.0.1:{scope.port}\n\n{body}", "scheme": "http", "host": "127.0.0.1",
                                "port": scope.port, "payload_sets": [[f"v{n}" for n in range(times)]]})
        start = time.process_time()
        assert len(agentpolicy.send_plan._plan_intruder(m)[1]) == times
        assert len(read) < times + 1100 and time.process_time() - start < 10


HOSTILE = ["mutation ", "mutation " + "a" * 180 + "(" + "b" * 300 + ")" + " delet" * 60, 'a:"', 'a:"""x', '\\"', '\\"""', '"\\"', '"', '"""', "'", "#a ", "a:'x\\",
           "$a:b=", "$a:", "a:         ", "a ", " ", "\\", "<a>", "<a ", "<a><![CDATA[", "a.", "ab:", "ab://", "xmlns:a=", "1.1.", "&a=", "cookie: a", '{"a":', '"a":1',
           "bearer ", "a@", "http:a=", "$a:b=http:", "[http:", "://a", "-", "a-", "GET / ", "&lt;a "]


@pytest.mark.parametrize("piece", HOSTILE)
def test_no_text_takes_long_to_read(piece):
    """Wide margins: 250 KB take a few hundredths of a second; the pattern this guards against took half a minute."""
    for size in (30_000, 250_000):
        body = (piece * (size // len(piece))).encode()
        start = time.process_time()
        _card(body)
        _inside(body=body)
        assert time.process_time() - start < 3


def test_json_nested_too_deep_to_parse_is_still_shown_and_masked():
    card = _card(b'{"a":' * 60_000 + b'{"password":"S3cr3tVal","role":"admin"}' + b"}" * 60_000)
    assert "S3cr3tVal" not in card
    assert "role" in _card(b'{"password":"S3cr3tVal","role":"admin","x":' + b"[" * 60_000 + b"]" * 60_000 + b"}")


def test_ten_thousand_codes_in_one_request_are_quick():
    body = json.dumps({"pin": [str(n) for n in range(10000, 20000)]}).encode()
    start = time.process_time()
    assert "10000" not in _card(body) and time.process_time() - start < 3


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


@pytest.mark.parametrize("value", ["redis", "redis-1", "db.corp:5432", "db.internal:8080/x", "metadata", "db.internal", "billing:8080"])
def test_an_internal_name_without_a_scheme(app_scope, value):
    assert _inside(url=f"http://app.test/fetch?host={value}") and _inside(body=json.dumps({"server": value}).encode())
    assert not _inside(url=f"http://app.test/fetch?title={value}")


@pytest.mark.parametrize("query,inside", [
    ("host=acme", 0), ("server=eu1", 0), ("ghost=casper", 0), ("cohost=redis", 0), ("url=item:42", 0), ("endpoint=users:1", 0), ("proxy=direct", 0),
    ("proxy=true&port=80", 0), ("backend=stripe", 0), ("dbHost=postgres", 1), ("db_host=billing&db_port=5432", 1), ("host=billing&port=8080", 1),
    ("host=billing&port=left", 0), ("title=billing&port=8080", 0), ("url=redis:6379", 1), ("u=http://billing/", 1), ("hosts=redis", 1), ("url=metadata", 1),
    ("url=admin", 0), ("url=db/x", 0), ("next_url=internal/a", 0), ("callback=admin", 0), ("domain=database", 0), ("proxy=admin/x", 1), ("upstream=billing:80", 1)])
def test_when_one_word_is_the_name_of_a_host(app_scope, query, inside):
    assert bool(_inside(url=f"http://app.test/x?{query}")) is bool(inside)
    assert bool(_inside(body=query.encode())) is bool(inside)


@pytest.mark.parametrize("query", ["ip_address=2130706433", "server_address=127.1", "hostAddress=127.1", "remote_address=2130706433", "bind_address=127.1",
                                   "address=0x7f000001", "clientIp=2130706433"])
def test_an_address_of_a_machine_is_no_postal_address(app_scope, query):
    assert _inside(url=f"http://app.test/x?{query}")


@pytest.mark.parametrize("query", ["cmd=ping%2010.0.0.5", "hosts=8.8.8.8,10.0.0.5", "x=;nc%2010.0.0.5%2080", "url=8.8.8.8%2010.0.0.5"])
def test_an_address_inside_a_command_or_a_list(app_scope, query):
    assert _inside(url=f"http://app.test/x?{query}")


@pytest.mark.parametrize("query", [
    "version=10.0.0.1", "build=10.2.3.4", "app_ver=10.0.19041.1", "browserVersion=127.0.0.0", "billing_address=10.5", "shipping_address=12345678",
    "address=12345678", "callback=12345678", "os=10.0.0.0", "server=eu-west.example", "text=see%2010.0.0.1%20there", "domain=acme", "url=/a/b", "callback=done"])
def test_what_only_looks_like_an_address(app_scope, query):
    assert _inside(url=f"http://app.test/x?{query}") == []


def test_a_namespace_is_no_address(app_scope):
    assert _inside(body=b'<a xmlns="http://foo/bar" xmlns:x="http://tempuri/"/>') == []
    assert _inside(body=b'<a xmlns="http://10.0.0.5/" href="http://foo/"/>')


def test_an_approval_covers_the_addresses_it_showed(agent, scope):  # noqa: F811
    scope.responses[b"POST"] = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n[169.254.1.1]"

    def start():
        return _intruder(agent, scope, [], f"POST /fetch HTTP/1.1\nHost: 127.0.0.1:{scope.port}\nReferer: http://10.0.0.1/\n\nu=http://§x§/",
                         payload_specs=[{"type": "recursive", "regex": r"\[(.*?)\]", "initial": "ok.example", "count": 3}])
    agent.human.post(f"/api/agent/approvals/{start().json()['approval_id']}/approve")
    job = _finished(agent, f"/api/intruder/status/{start().json()['job_id']}")
    assert len(scope.requests) == 1 and "internal address" in json.dumps(job)


# -- the calls that build their own requests --------------------------------------------------------------
def _finished(api, url) -> dict:
    for _ in range(200):
        job = api.get(url).json()
        if job["state"] != "running":
            return job
        time.sleep(0.05)
    raise AssertionError("still running")


def _discover(api, wire, words, base="/", **kw):
    return api.post("/api/target/discover", json={"base_url": wire.origin + base, "words": words, "wordlist": "", "robots": False, **kw})


def test_a_word_list_is_judged_like_the_requests_it_makes(agent, scope):  # noqa: F811
    r = _discover(agent, scope, [f"login?user=a&pin={1000 + n}" for n in range(LIMIT + 1)])
    assert r.status_code == 428 and not scope.requests
    row = agent.human.get("/api/agent/approvals").json()["approvals"][0]
    assert row["categories"] == ["password_guess"] and "/login" in json.dumps(row["request_details"]) and "1003" not in json.dumps(row)
    assert _discover(agent, scope, ["fetch?url=http://169.254.169.254/x"]).status_code == 428
    assert _discover(agent, scope, ["fetch?url=http://169.254"], extensions=["169.254"]).status_code == 428
    assert _discover(agent, scope, ["admin", "login", "api/v1.0"]).status_code == 200
    assert _rules(agent)["internal_address"]["asked"] == 2
    for n in range(LIMIT):
        assert _discover(agent, scope, [f"login?pin={n}"]).status_code == (200 if n < LIMIT else 428)
    assert _discover(agent, scope, ["login?pin=99"]).status_code == 428


def test_the_built_in_word_lists_ask_for_nothing(agent, scope):  # noqa: F811
    from blackwall import target
    for name in target.wordlists():
        m = agentpolicy.facts._engine().AGENT_MODELS["discover_content"].model_validate({"base_url": scope.origin, "wordlist": name, "robots": False})
        facts = agentpolicy.discovery._plan_target("discover_content", m, m.model_dump())[2]
        assert not agentpolicy.internal(facts) and not any(f["found"].guesses or f["found"].unread for f in facts)


def test_the_first_page_of_a_crawl_is_judged(agent, scope):  # noqa: F811
    r = agent.post("/api/target/crawl", json={"start_url": f"{scope.origin}/fetch?url=http://169.254.169.254/x", "max_pages": 1, "max_depth": 0})
    assert r.status_code == 428 and not scope.requests
    for n in range(LIMIT + 1):
        r = agent.post("/api/target/crawl", json={"start_url": f"{scope.origin}/login?pin={n}", "max_pages": 1, "max_depth": 0})
        assert r.status_code == (200 if n < LIMIT else 428)
        if n < LIMIT:
            _finished(agent, f"/api/target/job/{r.json()['job_id']}")


def test_a_redirect_does_not_carry_a_post_to_a_delete_address(agent, scope):  # noqa: F811
    scope.responses[b"POST /go"] = b"HTTP/1.1 307 X\r\nLocation: /account/delete\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    call = {"method": "POST", "url": scope.origin + "/go", "follow_redirects": True, "body_text": "x=1"}
    assert agent.post("/api/repeater/send", json=call).status_code == 200 and len(scope.requests) == 1
    _set_policy(agent, approval={"unsafe_methods": "allow"})
    assert agent.post("/api/repeater/send", json=call).status_code == 200 and len(scope.requests) == 3


def test_an_allowed_internal_address_does_not_open_the_scope(agent, scope):  # noqa: F811
    _set_policy(agent, approval={"internal_address": "allow"})
    r = _intruder(agent, scope, [f"http://127.0.0.2:{scope.port}/"], "GET §u§ HTTP/1.1\nHost: 127.0.0.1\n\n")
    if r.status_code == 200:
        job = _finished(agent, f"/api/intruder/status/{r.json()['job_id']}")
        assert all(row.get("error") for row in job["results"])
    else:
        assert r.status_code == 403
    assert not scope.requests and _rules(agent)["out_of_scope"]["refused"] == 1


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
    ("/graphql", b'{"query": "mutation($s: String = \\"a\\") { deleteUser(id: 5) { id } }"}', True),
    ("/graphql", b'mutation{a(x:"1") deleteUser(id:1){id}}', True), ("/graphql", b'{"query": "mutation { note(text: \\"delete(x)\\") { id } }"}', False),
    ("/graphql", b'{"query": "mutation { deleteUser # why\\n (id: 5) { id } }"}', True),
    *(("/graphql", json.dumps({"query": q}).encode(), True) for q in (
        "mutation{deleteAccount}", "mutation{a deleteAll @include(if:true)}", "mutation{deleteUser,(id:1){id}}", "mutation{deleteUser" + " " * 70 + "(id:1){id}}",
        "fragment F on Root{deleteUser(id:1){id}} mutation{...F}", "mutation # x\n M{x:destroyAll}")),
    *(("/graphql", json.dumps({"query": q}).encode(), False) for q in (
        "mutation{a(delete:true){deletedId}}", "mutation($delete:ID){a(id:$delete){id}}", "query{delete}")),
    ("/comment", b"text=a mutation may delete cells", False),
    ("/deleted-items", b"", False), ("/users/5", b"name=x", False), ("/comment", b"text=please+delete+this", False),
    ("/graphql", b'{"query": "query { deletedUsers { id } }"}', False)])
def test_a_post_that_says_it_deletes_counts_as_a_change(url, body, unsafe):
    raw = ("http://app.test" + url, [], body)
    assert agentpolicy._fact("POST", f"POST {url} HTTP/1.1", "http://app.test:80", len(body), [], raw=raw)["unsafe"] is unsafe


def test_the_mcp_layer_tells_the_engine_what_it_refused(agent, scope, monkeypatch):  # noqa: F811
    """The allow-list of ``run_intruder`` stops the call before the engine sees it: it counts all the same."""
    import contextlib
    from blackwall.mcp_tools import engine, intruder
    monkeypatch.setattr(engine, "_client", lambda *a, **k: contextlib.nullcontext(agent))
    monkeypatch.setattr(engine, "_check_blackwall_running", lambda *a, **k: None)
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "127.0.0.1")
    for n, target in enumerate(("https://outside.example", "http://[2001:db8::1]:81"), 1):
        with pytest.raises(ValueError, match="allow-list"):
            intruder.run_intruder(target=target, request_text="GET /§x§ HTTP/1.1\nHost: outside.example\n\n", payload_sets=[["a"]])
        assert _rules(agent)["out_of_scope"]["refused"] == n
    assert [a["decision"] for a in _audit(agent)][:2] == ["blocked-scope"] * 2 and not scope.requests


# -- settings and results -------------------------------------------------------------------------------
def test_an_older_settings_file_asks():
    p = agentpolicy.normalize({"approval": {"race": "allow", "unsafe_methods": "allow"}})["approval"]
    assert (p["password_guess"], p["internal_address"], p["password_guess_threshold"], p["race"]) == ("ask", "ask", 20, "allow")
    assert agentpolicy.normalize({"approval": {"password_guess_threshold": 0}})["approval"]["password_guess_threshold"] == 1


def test_the_hunt_writes_the_counts_down(tmp_path, capsys):
    (tmp_path / "work").mkdir()
    rules = {"password_guess": {"allowed": 0, "asked": 2, "refused": 1}, "race": {"allowed": 3, "asked": 0, "refused": 0}}
    run = hunt.finish({"model": "m", "provider": "anthropic"}, tmp_path, 1, {"requests": {"used": 1, "limit": 2}, "blocked": 1, "rules": rules})
    assert json.loads((tmp_path / "run.json").read_text())["engine"]["rules"] == rules == run["engine"]["rules"]
    hunt._summary(run, tmp_path)
    err = capsys.readouterr().err
    assert "held back: password_guess (2 asked, 1 refused)" in err and "race" not in err


def test_the_hunt_says_what_will_wait(monkeypatch, capsys):
    monkeypatch.setattr(hunt.cage, "_engine_call", lambda *a: {"approval": {"unsafe_methods": "allow", "internal_address": "ask"}})
    hunt._note_approvals("http://127.0.0.1:9", "t")
    assert "internal address" in capsys.readouterr().err
