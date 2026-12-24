"""Second hunt, access-control tester: which recorded request is tested, answers that prove nothing, credentials a
replay really carries, one bad answer in a run, and what the screen and the MCP tools say about it."""
from __future__ import annotations

import asyncio
import base64
import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from blackwall import active, agentpolicy, authz, db
from test_authz import _wait, mcp, app_server  # noqa: F401
from test_hunt_ui import _page

ADMIN, LOW = "sid=ADMIN; theme=dark", "sid=LOW; theme=dark"
NOTE = "the very same words for every caller " * 5
JSON = [("Content-Type", "application/json")]


class _Shop(BaseHTTPRequestHandler):
    """/<any prefix>/invoice?id=N leaks to everyone logged in, /home is the caller's own page, /nest is hostile."""
    protocol_version = "HTTP/1.1"
    seen: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        cookie = self.headers.get("Cookie", "")
        _Shop.seen.append((self.path, cookie))
        what = self.path.split("?")[0].rsplit("/", 1)[-1]
        who = "ADMIN" if "sid=ADMIN" in cookie else "LOW" if "sid=LOW" in cookie else ""
        if not who:
            status, body = 401, "{}"
        elif what == "nest":
            status, body = 200, "[" * 200_000
        else:
            status, body = 200, json.dumps({"page": self.path, "note": NOTE})
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())


@pytest.fixture
def shop():
    _Shop.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Shop)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def _rec(port, path, cookie, method="GET", body=None, extra=(), status=200, resp=None):
    conn = db.connect()
    try:
        return db.insert_flow(conn, source="proxy", method=method, scheme="http", host="127.0.0.1", port=port,
                              path=path.split("?")[0], url=f"http://127.0.0.1:{port}{path}", http_version="HTTP/1.1",
                              req_headers=[("Host", f"127.0.0.1:{port}"), *([("Cookie", cookie)] if cookie else []), *extra],
                              req_body=body, status_code=status, resp_headers=JSON, resp_body=resp)
    finally:
        conn.close()


def _prefix() -> str:
    """A path of this test alone, without a digit: a path with one names an object."""
    return "/h" + uuid.uuid4().hex[:8].translate(str.maketrans("0123456789", "ghijklmnop"))


def _run(api, **body):
    r = api.post("/api/authz", json=body)
    assert r.status_code == 200, r.text
    return _wait(api, r.json()["job_id"])


def _judge(answer, base, stored=None, own=None, priv=None, priv_csrf=(), low=(("Cookie", LOW),), **job):
    """``authz.test_request`` against a function instead of a server: (row, reported issues, requests sent)."""
    sent, found = [], []

    async def send(url, headers, body):
        sent.append((url, headers, body))
        return answer(url, {k.lower(): v for k, v in headers}, body, len(sent))
    job = {"enforce_regex": None, "low_headers": list(low), "unauth": False, "replace": [], **job}
    row = asyncio.run(authz.test_request(job, base, send, lambda t, b, e, r, c="firm": found.append((t, c)), stored, own,
                                         priv, *([priv_csrf] if priv_csrf else [])))
    return row, found, sent


def _get(path, *headers):
    return active.Base("GET", "http://t.test" + path, list(headers) or [("Cookie", ADMIN)], b"")


def _resp(status, text="", headers=()):
    return active.Resp(status, text, list(headers), 0.0)


# -- authz-0 / authz-5: which recorded request stands for an endpoint

def test_host_run_tests_the_privileged_users_request_not_the_low_users_newer_one(api, scan_scope, shop):
    p = _prefix()
    admin = _rec(shop, p + "/invoice?id=1001", ADMIN)
    _rec(shop, p + "/home", ADMIN)
    low = _rec(shop, p + "/invoice?id=2002", LOW)
    _rec(shop, p + "/home", LOW, resp=json.dumps({"page": p + "/home", "note": NOTE}).encode())
    only_low = _rec(shop, p + "/basket", LOW)
    job = _run(api, host="127.0.0.1", path_prefix=p, low_from_flow_id=low)
    rows = {r["flow_id"]: r for r in job["rows"]}
    assert rows[admin]["low"]["verdict"] == "bypassed"                       # the real IDOR
    # the low user's own page is not replayed as the low user, and says why; "without credentials" still is
    assert rows[only_low]["low"]["reason"] == authz.OWN_REQUEST_WHY and rows[only_low]["unauth"]["verdict"] == "enforced"
    assert [(f["type"], f["url"].split("/")[-1]) for f in job["found"]] == [("authz-bypass", "invoice?id=1001")]
    assert job["merged_duplicates"] == 1                                     # invoice 2002; /home twice is one request


def test_a_named_request_of_the_low_session_is_not_compared_with_itself(api, scan_scope, shop):
    f = _rec(shop, "/x/home", LOW)
    row = _run(api, flow_ids=[f], low_from_flow_id=f, unauth=False)["rows"][0]
    assert row["skipped"] == authz.OWN_REQUEST_WHY and row["skip_code"] == "own_request" and not _Shop.seen
    # with other ids it is a test: the low session asks for somebody else's object, without a false "original ids" issue
    f = _rec(shop, "/x/invoice?id=2002", LOW)
    job = _run(api, flow_ids=[f], low_from_flow_id=f, unauth=False, replace=[{"from": "2002", "to": "1001"}])
    assert job["rows"][0]["low"]["replaced"] == 1 and "low_baseline" not in job["rows"][0]


def test_a_later_visit_without_a_session_does_not_hide_the_request_with_one(api, scan_scope, shop):
    p = _prefix()
    admin = _rec(shop, p + "/invoice?id=1001", ADMIN)
    _rec(shop, p + "/invoice?id=1001", "_ga=GA1.2.3")
    _rec(shop, p + "/invoice?id=1001", None)
    job = _run(api, host="127.0.0.1", path_prefix=p)
    assert [r["flow_id"] for r in job["rows"]] == [admin] and job["rows"][0]["unauth"]["verdict"] == "enforced"


def test_own_request_needs_every_cookie_but_not_the_analytics_ones():
    low = [("Cookie", "sid=L; a=1; b=2; c=3; _ga=1")]
    assert authz.own_request(low, [("cookie", "sid=L; a=1; _ga=2")])
    assert not authz.own_request(low, [("Cookie", "sid=ADMIN; a=1; b=2; c=3")])            # 3 of 4 are equal
    assert not authz.own_request(low, [("Cookie", "sid=L; a=1"), ("Authorization", "Bearer admin")])
    assert not authz.own_request(low, [("Cookie", "sid=L"), ("X-Role-Key", "admin")], ["x-role-key"])
    assert not authz.own_request(low, [("Cookie", "_ga=1")])                               # no session at all


def _jwt(**claims) -> str:
    part = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJIUzI1NiJ9.{part}.c2ln"


def _low_twice(kind):
    """(headers of the low user's older requests, of the one that is named as the low session): not quite the same."""
    if kind == "jwt":
        return tuple(("theme=dark", [("Authorization", "Bearer " + _jwt(sub="low", exp=n))]) for n in (1, 2))
    if kind == "jwt cookie":
        return tuple(("access_token=" + _jwt(email="low@t.test", iat=n) + "; sid=LOW", []) for n in (1, 2))
    return tuple((f"sid=LOW; {kind}={v}", []) for v in ("/a", "/b"))


@pytest.mark.parametrize("kind", ["jwt", "jwt cookie", "OptanonConsent", "last"])
def test_the_low_users_slightly_different_session_does_not_replace_the_admins_request(api, scan_scope, shop, monkeypatch, kind):
    monkeypatch.setattr(_Shop, "do_GET", _token_or_cookie(_Shop.do_GET))
    p, ((older, extra), (newer, extra2)) = _prefix(), _low_twice(kind)
    admin = [("Authorization", "Bearer " + _jwt(sub="admin", exp=1))] if kind == "jwt" else []
    a = _rec(shop, p + "/invoice?id=1001", "theme=dark" if admin else "sid=ADMIN; last=/a", extra=admin)
    _rec(shop, p + "/invoice?id=2002", older, extra=extra)
    home = _rec(shop, p + "/orders", older, extra=extra)
    low = _rec(shop, p + "/basket", newer, extra=extra2)
    job = _run(api, host="127.0.0.1", path_prefix=p, low_from_flow_id=low)
    rows = {r["flow_id"]: r for r in job["rows"]}
    assert set(rows) == {a, home, low} and rows[a]["low"]["verdict"] == "bypassed"
    assert rows[home]["low"]["reason"] == (authz.OWN_REQUEST_WHY if kind == "OptanonConsent" else authz.PROBABLY_OWN_WHY)
    assert [f["url"].split("/")[-1] for f in job["found"]] == ["invoice?id=1001"]


def _token_or_cookie(real):
    """The shop's handler for a target that also knows its users by a bearer token."""
    def do_GET(self):
        payload = self.headers.get("Authorization", "..").split(".")[1]
        sub = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["sub"] if payload else ""
        if sub:
            self.headers.replace_header("Cookie", "sid=" + sub.upper())
        real(self)
    return do_GET


def test_who_probably_made_a_request():
    def same(low, rec):
        return authz.probably_own_request([("Cookie", low[0]), *low[1:]], [("Cookie", rec[0]), *rec[1:]])

    def bearer(**claims):
        return "Authorization", "Bearer " + _jwt(**claims)
    assert same(("a=1", bearer(id=7, iat=1)), ("a=2", bearer(id=7, iat=2)))
    assert not same(("sid=L", bearer(sub="low")), ("sid=L", bearer(sub="admin")))     # the token names somebody else
    # another user of the same browser: everything but the session is equal
    assert not same(("sid=L; a=1; b=2; c=3",), ("sid=ADMIN; a=1; b=2; c=3",))
    assert not same(("a=1; b=2; c=k3Jd83hfKe92Lsm1",), ("a=1; b=2; c=Zk39dhKe02mPq8f7",))
    assert same(("last=/a; c=k3Jd83hfKe92Lsm1",), ("last=/b; c=k3Jd83hfKe92Lsm1",))
    assert not same(("a=1",), ("a=1", ("X-Auth-Token", "ADM")))
    assert not same(("csrftoken=x; sid=L",), ("csrftoken=x; sid=ADMIN",))
    assert not same(("a=1", ("Authorization", "Bearer eyJ.%%.x")), ("a=1", ("Authorization", "Bearer eyJ.[[.x")))


def test_a_swapped_id_still_counts_on_a_request_the_low_user_probably_made():
    def answer(url, h, body, n):
        return _resp(200, json.dumps({"order": url[-4:], "of": "somebody quite else" if "1001" in url else "the low user"}))
    row, found, _sent = _judge(answer, _get("/orders/2002", ("Cookie", "sid=LOW; last=/a")), replace=[("2002", "1001")],
                               low=[("Cookie", "sid=LOW; last=/b")])
    assert row["low_baseline"]["reason"] == authz.PROBABLY_OWN_WHY and found == [("authz-bypass", "firm")]


def test_a_logged_out_visit_with_the_public_api_key_does_not_hide_the_admins_request(api, scan_scope, shop):
    p, key = _prefix(), [("X-Api-Key", "PUBLIC")]
    admin = _rec(shop, p + "/invoice?id=1001", ADMIN, extra=key)
    _rec(shop, p + "/invoice?id=1001", None, extra=key)
    _rec(shop, p + "/invoice?id=1001", "theme=dark", extra=key)
    assert [r["flow_id"] for r in _run(api, host="127.0.0.1", path_prefix=p)["rows"]] == [admin]


def test_the_agent_policy_judges_the_same_requests(api, scan_scope):
    from blackwall.web.authz_routes import AuthzIn
    p = _prefix()
    admin = _rec(80, p + "/pay", ADMIN, "POST", b"acc=1001")
    low = _rec(80, p + "/pay", LOW, "POST", b"acc=2002")
    b = AuthzIn(host="127.0.0.1", path_prefix=p, low_from_flow_id=low).model_dump()
    conn = db.connect()
    try:
        r = db.get_flow_raw(conn, admin)
    finally:
        conn.close()
    base = active.Base("POST", r["url"], [(k, v) for k, v in json.loads(r["req_headers"])], b"acc=1001")
    assert agentpolicy._plan_authz(b)[4] == {agentpolicy.authz_write_key(admin, base)}


# -- authz-1: redirects

def test_two_redirects_to_different_places_are_not_the_same_content():
    def verdict(a, b):
        return authz.judge(_resp(302, "", [("Location", a)]), _resp(302, "", [("Location", b)]), None,
                           url="http://t.test/admin/grant")
    v, why = verdict("/admin/users?granted=1", "/access-denied")
    assert v == "unknown" and "/admin/users?granted=1" in why and "/access-denied" in why
    assert verdict("/admin/users?granted=1", "/admin/users?error=denied")[0] == "unknown"
    assert verdict("/admin/users?t=17975434", "http://t.test/admin/users/?t=17975499")[0] == "bypassed"
    assert verdict("http://[", "/a")[0] == "unknown"                      # a Location that is no URL


# -- authz-2: a refusal in the body of a swapped-id replay

def test_a_swapped_replay_whose_body_refuses_is_enforced():
    orig = _resp(200, '{"deleted": true, "message": "Document 1001 is gone for good"}')
    no = '{"deleted": false, "message": "You are not the owner of it"}'
    assert authz.judge(orig, _resp(200, no), None, swapped=True)[0] == "enforced"
    assert authz.judge(orig, _resp(200, '{"deleted": false}'), None, swapped=True)[0] == "enforced"
    # the original says the same: no refusal; an error-shaped body stays "unknown", as documented
    assert authz.judge(_resp(200, '{"allowed": false, "name": "first"}'), _resp(200, '{"allowed": false, "name": "zzzzzz"}'),
                       None, swapped=True)[0] == "bypassed"
    assert authz.judge(orig, _resp(200, '{"error": "no such document here"}'), None, swapped=True)[0] == "unknown"


# -- authz-3: the login page with 200

LOGIN = "<html><form action=/login><input type=hidden name=next value=/orders/4711><input type='password' name=p></form></html>"


def test_a_login_page_with_200_makes_the_original_stale():
    stored = _resp(200, "<html><h1>Order 4711</h1>" + "<p>one line of the order</p>" * 20 + "</html>")
    row, found, sent = _judge(lambda *a: _resp(200, LOGIN), _get("/orders/4711"), stored, unauth=True)
    assert found == [] and len(sent) == 1 and row["stale_original"]
    assert row["low"]["verdict"] == row["unauth"]["verdict"] == "unknown" and "login form" in row["low"]["reason"]
    # a page that had the password field when it was recorded is compared as before
    _row, found, _sent = _judge(lambda *a: _resp(200, LOGIN), _get("/orders/4711"), _resp(200, LOGIN), unauth=True)
    assert ("authz-unauth", "firm") in found


# -- authz-4: the fresh privileged session on a swapped write

def test_the_swapped_write_carries_the_fresh_privileged_session():
    base = active.Base("POST", "http://t.test/pay", [("Cookie", "sid=OLD"), *JSON], b'{"acc":"1001","_csrf":"old"}')

    def answer(url, h, body, n):
        ok = h.get("cookie") == "sid=NEW" and json.loads(body)["_csrf"] == "new"
        return _resp(200, '{"paid": true, "from": "somebody else entirely"}') if ok else _resp(401)
    row, found, sent = _judge(answer, base, _resp(200, '{"paid": true, "from": "me"}'), priv=[("Cookie", "sid=NEW")],
                              priv_csrf=[("_csrf", "new")], low=(), swap=True, replace=[("1001", "7007")])
    assert row["swap"]["verdict"] == "bypassed" and found == [("authz-idor", "firm")]
    assert row["orig_source"] == "history" and row["priv_session"] == ["Cookie"]
    assert [json.loads(b)["acc"] for _u, _h, b in sent] == ["7007"]             # the original was not sent


@pytest.mark.parametrize("needs", ["any", "fresh"])
def test_a_swapped_write_without_a_fresh_csrf_value_is_not_enforced(needs):
    base = active.Base("POST", "http://t.test/pay", [("Cookie", "sid=REC"), ("X-CSRF-Token", "old"), *JSON], b'{"acc":"1001"}')

    def answer(url, h, body, n):
        token = h.get("x-csrf-token")
        ok = h.get("cookie") == "sid=NEW" and token and (needs == "any" or token == "new")
        return _resp(200, '{"paid": true, "from": "somebody else entirely"}') if ok else _resp(403)

    def run(*priv):
        return _judge(answer, base, _resp(200, '{"paid": true, "from": "me"}'), priv=[("Cookie", "sid=NEW"), *priv], low=(),
                      swap=True, replace=[("1001", "7007")])
    row, found, _sent = run()       # the fresh flow is a page view: no CSRF header
    if needs == "any":
        assert found == [("authz-idor", "firm")]
    else:
        assert found == [] and row["swap"]["verdict"] == "unknown" and "X-CSRF-Token" in row["swap"]["reason"]
    row, _found, sent = run(("X-XSRF-Token", "new"))        # it has one, by whatever name: the old one goes
    assert "x-csrf-token" not in {k.lower() for k, _ in sent[-1][1]} and row["swap"]["verdict"] == "enforced"


def test_a_swapped_write_names_what_else_the_fresh_session_lacks():
    base = active.Base("POST", "http://t.test/pay", [("Cookie", "_ga=1"), ("Authorization", "Bearer old"), *JSON],
                       b'{"acc":"1001","_csrf":"old"}')
    row, _found, _sent = _judge(lambda *a: _resp(401), base, _resp(200, "{}"), priv=[("X-Auth-Token", "new")], low=(),
                                swap=True, replace=[("1001", "7007")])
    assert row["swap"]["verdict"] == "unknown" and "no value for Authorization, body _csrf:" in row["swap"]["reason"]


# -- authz-7: credentials outside Cookie / Authorization

@pytest.mark.parametrize("name", ["X-Auth-Token", "X-API-Key", "x-access-token", "X-Token", "apikey", "Api-Key", "X-Session-Token",
                                  "X-Auth"])
def test_without_credentials_means_without_the_token_header(name):
    def answer(url, h, body, n):
        return _resp(200, '{"salary": "the same long secret"}') if h.get(name.lower()) == "ADM" else _resp(401)
    base = _get("/salaries", ("Cookie", "_ga=GA1.1"), (name, "ADM"))
    row, found, _sent = _judge(answer, base, unauth=True)
    assert found == [] and row["removed_credentials"] == [name]
    assert row["unauth"]["verdict"] == ("unknown" if name.lower().endswith("key") else "enforced")     # a key may be the same for everyone
    assert _judge(answer, base, unauth=True, session_names=[name.lower()])[0]["unauth"]["verdict"] == "enforced"
    # the low session has no such header: its 401 may only mean "no API key", unless the caller named the header
    assert row["low"]["verdict"] == "unknown" and name in row["low"]["reason"]
    assert _judge(answer, base, session_names=[name.lower()])[0]["low"]["verdict"] == "enforced"
    assert _judge(answer, base, low=[("Cookie", LOW), (name, "LOWTOK")])[0]["low"]["verdict"] == "enforced"
    # a request with nothing but that header has a session
    assert "skipped" not in _judge(answer, _get("/salaries", (name, "ADM")))[0]


def test_a_public_api_key_does_not_make_an_open_endpoint_look_protected():
    def answer(url, h, body, n):
        return _resp(200, '{"salary": "the same long secret"}') if h.get("x-api-key") == "PUBLIC" else _resp(403)
    base = _get("/salaries", ("Cookie", ADMIN), ("X-Api-Key", "PUBLIC"))
    row, found, _sent = _judge(answer, base, unauth=True)
    assert found == [] and row["unauth"]["verdict"] == "unknown" and "X-Api-Key" in row["unauth"]["reason"]
    # the low user sends the same key: it is nobody's credential
    row, found, _sent = _judge(answer, base, unauth=True, low=[("Cookie", LOW), ("X-Api-Key", "PUBLIC")])
    assert ("authz-unauth", "tentative") in found and "X-Api-Key" in row["unauth"]["reason"]
    assert "removed_credentials" not in row
    # ... but not when the request is the low user's own, or the caller named the header as a session header
    for low, job in ((ADMIN, {}), (ADMIN + "; last=1", {}), (LOW, {"session_names": ["x-api-key"]})):
        found = _judge(answer, base, unauth=True, low=[("Cookie", low), ("X-Api-Key", "PUBLIC")], **job)[1]
        assert "authz-unauth" not in dict(found)


def test_the_low_flows_own_token_header_is_lifted(api, scan_scope, shop):
    a = _rec(shop, "/x/a", ADMIN, extra=[("X-Auth-Token", "ADM")])
    b = _rec(shop, "/x/b", LOW, extra=[("X-Auth-Token", "LOWTOK")])
    job = _run(api, flow_ids=[a], low_from_flow_id=b)
    assert ["X-Auth-Token", "LOWTOK"] in [list(h) for h in job["low_headers"]]


def test_a_token_left_in_the_url_or_body_proves_nothing():
    same = _resp(200, '{"salary": "the same long secret"}')
    row, found, _sent = _judge(lambda *a: same, _get("/salaries?access_token=ADMTOK"), unauth=True)
    assert found == [] and "query access_token" in row["low"]["reason"] and row["unauth"]["verdict"] == "unknown"
    base = active.Base("POST", "http://t.test/s", [("Cookie", ADMIN), *JSON], b'{"q": 1, "auth": {"api_key": "ADM"}}')
    row, found, _sent = _judge(lambda *a: same, base, same)
    assert found == [] and "body auth.api_key" in row["low"]["reason"]
    # the caller swapped the token for the low user's: nothing of the original is left; nor is an empty one a credential
    other = _resp(200, '{"wage": "quite another record, of somebody else"}')
    assert _judge(lambda u, *a: other if "LOWTOK" in u else same, _get("/salaries?token=ADMTOK"),
                  replace=[("ADMTOK", "LOWTOK")])[0]["low"]["verdict"] == "bypassed"
    assert _judge(lambda *a: same, _get("/salaries?token="))[0]["low"]["verdict"] == "bypassed"


# -- authz-9: the low user's own numbers

PAGE = "<html><h1>Your account</h1>" + "<p>The same words for everyone.</p>" * 40


def _account(url, h, body, n):
    number = "91734" if "ADMIN" in h.get("cookie", "") else "20485"
    return _resp(200, f"{PAGE}<td>{number}</td><p>Shown {n + 1000} times</p></html>")


def test_other_numbers_on_the_same_page_are_the_low_users_own_record():
    row, found, sent = _judge(_account, _get("/account/summary"))
    assert found == [] and row["low"]["verdict"] == "unknown" and "91734" in row["low"]["reason"]
    assert len(sent) == 3 and row["orig_resent_twice"]


USERS = "".join(f"<tr><td>user{i}@t.test</td><td>role {i % 3}</td></tr>" for i in range(60))


@pytest.mark.parametrize("page", [
    f'<script>window.user={{"id":%s,"beta":false}}</script>{USERS}', f"<nav>Customer no. %s</nav>{USERS}",
    f"<div>Customer no. %s</div>{USERS}", "<nav>Customer no. %s</nav>" + "<p>The same words for everyone.</p>" * 40])
def test_the_viewers_own_id_does_not_hide_a_leaked_page(page):
    def answer(url, h, body, n):
        return _resp(200, f"<html>{page % ('1001' if 'ADMIN' in h['cookie'] else '2002')}</html>")
    row, found, _sent = _judge(answer, _get("/admin/users"))
    assert found == [("authz-bypass", "tentative")] and "1001" in row["low"]["reason"]


def test_a_counter_a_token_or_a_named_object_does_not_soften_a_bypass():
    def counter(url, h, body, n):
        token = "111222333444" if "ADMIN" in h["cookie"] else "555666777888"
        return _resp(200, f'{PAGE}<input name=csrf value={token}><p>csrf: {token}</p><p>Shown {n + 1000} times</p></html>')
    assert _judge(counter, _get("/admin/users"))[1] == [("authz-bypass", "firm")]
    assert _judge(_account, _get("/accounts/91734"))[1] == [("authz-bypass", "firm")]        # someone's object
    # a write is judged against History: never sent a second time
    base = active.Base("POST", "http://t.test/account/close", [("Cookie", ADMIN)], b"")
    _row, _found, sent = _judge(_account, base, _account("", {"cookie": ADMIN}, b"", 1))
    assert len(sent) == 1


# -- authz-10: nothing at all

def test_an_empty_answer_to_a_read_is_no_bypass():
    for status, text in ((204, ""), (200, " \n")):
        row, found, _sent = _judge(lambda *a, s=status, t=text: _resp(s, t), _get("/notifications"))
        assert found == [] and row["low"]["reason"] == authz.EMPTY_WHY
    # for a write the identical 204 is the proof; two redirects to the same place keep their verdict
    base = active.Base("DELETE", "http://t.test/users/1001", [("Cookie", ADMIN)], b"")
    assert _judge(lambda *a: _resp(204), base, _resp(204))[1] == [("authz-bypass", "firm")]
    assert _judge(lambda *a: _resp(302, "", [("Location", "/a")]), _get("/b"))[1]


# -- authz-11: one bad answer

def test_a_deeply_nested_answer_does_not_end_the_run(api, scan_scope, shop):
    low = _rec(shop, "/x/other", LOW)
    ids = [_rec(shop, "/x/nest", ADMIN), _rec(shop, "/x/invoice?id=1001", ADMIN)]
    job = _run(api, flow_ids=ids, low_from_flow_id=low)
    assert job["state"] == "done" and [r["flow_id"] for r in job["rows"]] == ids and job["done"] == 2
    assert job["rows"][1]["low"]["verdict"] == "bypassed"
    for deep in ("[" * 200_000, "[" * 3000 + "]" * 3000):
        assert authz.negative_body(deep) is None and authz.same_shape_list(deep, deep) in (True, False)
        assert not authz.error_shaped(deep) and authz.carries_no_data(deep) in (True, False)
        assert authz.names_object(active.Base("POST", "http://t.test/a", JSON, deep.encode())) in (True, False)


def test_an_unexpected_error_costs_one_row(api, scan_scope, shop, monkeypatch):
    real = authz.test_request

    async def broken(job, base, *a, **kw):
        if base.url.endswith("/bad"):
            raise RuntimeError("odd answer")
        return await real(job, base, *a, **kw)
    monkeypatch.setattr(authz, "test_request", broken)
    ids = [_rec(shop, "/x/bad", ADMIN), _rec(shop, "/x/good", ADMIN)]
    job = _run(api, flow_ids=ids)
    assert job["state"] == "done" and job["rows"][0]["error"] == "RuntimeError: odd answer"
    assert job["rows"][1]["unauth"]["verdict"] == "enforced" and any("odd answer" in x for x in job["log"])


def test_a_broken_link_in_the_page_is_no_error():
    page = '<html><a href="http://[">Admin panel</a>' + "<p>The same words for everyone.</p>" * 60
    assert authz.missing_content(page + "</html>", page.replace("http://[", "/else") + "</html>", "http://t.test/a")


# -- authz-6: the screen

def _screen(job):
    return _page("""const job = %s; selectedId = 1;
      engine = (m, u) => u === "/api/authz" ? { job_id: "j1" } : u === "/api/tools/job/j1" ? job : undefined;
      $("#az-lowflow").value = ""; $("#az-target").value = "flow"; await $("#az-start").onclick(); await sleep();
      done([$("#az-state").textContent, $("#az-rows").children.map((r) => r.textContent)]);"""
                 % json.dumps({"found": [], "log": [], "rows": [], "done": 1, "total": 1, "state": "done", **job}))


def test_the_screen_says_what_was_left_out_and_why():
    row = {"flow_id": 5, "method": "POST", "url": "http://a.test/p", "low": None, "unauth": None, "swap": None}
    state, rows = _screen({"not_tested": 20, "rows_not_examined": 7, "merged_duplicates": 3, "rows": [
        {**row, "skipped": "original request carries no session header", "skip_code": "no_session"},
        {**row, "skipped": "History has no response", "skip_code": "no_response"},
        {**row, "skipped": "own", "skip_code": "own_request"}, {**row, "skipped": "a new reason"},
        {**row, "error": "RuntimeError: odd"}]})
    assert "limit: 20" in state and "looked at: 7" in state and "on their own: 3" in state
    assert "no session in request" in rows[0] and "History has no response" in rows[1] and "session" not in rows[1]
    assert "low-privilege session" in rows[2] and "a new reason" in rows[3] and "RuntimeError: odd" in rows[4]


def test_the_screen_says_why_a_run_failed():
    state, rows = _screen({"state": "error", "done": 0, "log": ["first", "OSError: disk full"]})
    assert "OSError: disk full" in state and rows == ["The test could not be completed."]
    assert _screen({})[0].endswith("1/1")                                       # nothing left out: nothing added


# -- mcp-3 / mcp-7

@pytest.mark.parametrize("bad", [
    {"low_headers": "Cookie sid=SECRET"}, {"low_headers": "Cookie: a=1\nX Token SECRET: b"},
    {"replace": [{"From": "7", "To": "8"}]}, {"replace": [{"from": "", "to": "8"}]}, {"replace": [{"from": "7"}]},
    {"replace": [{"from": None, "to": "8"}]}, {"replace": ["7=>8"]}])
def test_run_authz_refuses_what_the_engine_would_drop(api, scan_scope, mcp, shop, bad):  # noqa: F811
    f = _rec(shop, "/x/a", ADMIN)
    with pytest.raises(ValueError, match="nothing was sent") as e:
        mcp.run_authz(flow_ids=[f], **bad)
    assert "SECRET" not in str(e.value) and not _Shop.seen


def test_run_authz_takes_blank_lines_and_an_empty_replacement(api, scan_scope, mcp, shop):  # noqa: F811
    f = _rec(shop, "/x/a?v=77", ADMIN)
    out = mcp.run_authz(flow_ids=[f], low_headers=f"\nCookie: {LOW}\n\n", replace=[{"from": "77", "to": ""}], max_wait=20)
    assert out["state"] == "done" and "low" in out["rows"][0]


def test_run_authz_with_a_port_says_what_to_do(mcp):  # noqa: F811
    with pytest.raises(ValueError, match="without the port .'127.0.0.1'.*flow_ids"):
        mcp.run_authz(host="127.0.0.1:20280")


def test_get_sitemap_takes_the_host_and_port_that_coverage_prints(monkeypatch):
    from blackwall import mcp_server as m
    from blackwall.mcp_tools import engine
    asked = []

    def handler(req):
        asked.append(req.url.params["host"])
        return httpx.Response(200, json={"host": asked[-1], "nodes": [
            {"path": "/a", "scheme": "http", "port": 8080, "requested": True}, {"path": "/b", "scheme": "https", "port": 443}]})
    monkeypatch.setattr(engine, "_client", lambda: httpx.Client(base_url="http://engine", transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(engine, "_check_blackwall_running", lambda: None)
    assert [n["path"] for n in m.get_sitemap("app.test:8080")["nodes"]] == ["/a"]
    assert m.get_sitemap("app.test")["total"] == 2 and m.get_sitemap("::1")["total"] == 2
    assert asked == ["app.test", "app.test", "::1"]


def test_the_email_search_is_quick_on_a_very_long_word():
    import time
    started = time.monotonic()
    assert not authz.EMAIL_RX.search("a" * 300_000) and time.monotonic() - started < 2
    assert authz.EMAIL_RX.findall("to: <a.b+c@x.example.com>, d@e.fr") == ["a.b+c@x.example.com", "d@e.fr"]
