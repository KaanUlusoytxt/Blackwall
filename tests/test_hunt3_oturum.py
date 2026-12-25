"""Third hunt, access-control tester and session handling: whose record is the low user's own, GraphQL and JSON-RPC
operations on one URL, answers that refuse, a missing CSRF token, ID replacements, and what a macro does to a request."""
from __future__ import annotations

import email.utils
import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackwall import active, authz, config, db, session
from blackwall.web import authz_routes, scan_routes
from test_authz import _wait, mcp, app_server  # noqa: F401
from test_hunt2_authz import _judge, _resp

J = "application/json"
SHARED = "; theme=dark; lang=en; consent=yes"
ADMIN, LOW = "session=adm" + SHARED, "session=low" + SHARED


def _flow(path, cookie="", body=None, resp=b"{}", method="POST", host="hunt3.example.test", port=443, extra=()):
    conn = db.connect()
    try:
        return db.insert_flow(conn, source="proxy", method=method, scheme="https", host=host, port=port, path=path,
                              url=f"https://{host}{path}", http_version="HTTP/1.1",
                              req_headers=[("Host", host), *([("Cookie", cookie)] if cookie else []), *extra],
                              req_body=body, status_code=200, resp_headers=[("Content-Type", J)], resp_body=resp)
    finally:
        conn.close()


# -- oturum-0: the own record of the low user

def _own(path, low, **kw):
    base = active.Base("GET", f"https://hunt3.example.test{path}", [("Cookie", ADMIN)], b"")
    return authz_routes._authz_history(0, base, [("Cookie", low)], **kw)[1]


@pytest.mark.parametrize("recorded", [ADMIN, SHARED[2:]])       # another user, and a visit before the login
def test_a_record_of_the_same_browser_is_not_the_low_users_own(api, recorded):
    path = "/admin/users-" + uuid.uuid4().hex
    _flow(path, recorded, method="GET", resp=b'{"who":"other"}')
    assert _own(path, LOW) is None
    _flow(path, LOW.replace("lang=en", "lang=tr"), method="GET", resp=b'{"who":"low"}')
    _flow(path, recorded, method="GET", resp=b'{"who":"other"}')
    assert "low" in _own(path, LOW).text         # the real one is still found, behind the newer record


def test_whose_record_it_is_goes_by_what_sets_the_two_sessions_apart():
    def own(*cookies, auth=("", "", "")):       # of the low session, the record, the privileged session
        return authz.own_record(*([("Cookie", c + SHARED), *([("Authorization", a)] if a else [])] for c, a in zip(cookies, auth)))
    # the low user's own record, though an analytics cookie with a session-like name moved on
    assert own("session=low; s_sess=2", "session=low; s_sess=1", "session=adm; s_sess=0")
    assert own("refresh_token=2", "refresh_token=1", "refresh_token=9", auth=("Bearer l", "Bearer l", "Bearer a"))
    # the privileged user's, whatever the login cookie is called, and with a gate password that everyone sends
    for name in ("user", "wordpress_logged_in_5c0a", ".ASPXAUTH"):
        assert not own(f"{name}=bob", f"{name}=alice", f"{name}=alice")
    assert not own("session=low", "session=adm", "session=adm", auth=("Basic x",) * 3)
    # a visit before the login, with an analytics cookie all three have
    assert not own("session=low; __stripe_sid=1", "__stripe_sid=1", "session=adm; __stripe_sid=1")
    low, admin = ([("Cookie", f"wordpress_logged_in_5c0a={u}%7C176{SHARED}")] for u in ("bob", "admin"))
    assert not authz.probably_own_request(low, admin)


# -- oturum-1: two operations are two endpoints

def _key(body, ctype=J, url="https://a.test/graphql", method="POST"):
    return active.request_key(method, url, body if isinstance(body, bytes) else json.dumps(body).encode(), ctype)


def _gql(query, **more):
    return {"query": query, "variables": {"id": "1"}, **more}


def test_operations_have_their_own_key():
    order, delete = "query Order($id:ID!){order(id:$id){id}}", "mutation Del($id:ID!){deleteUser(id:$id){id}}"
    rpc = lambda m, **p: {"jsonrpc": "2.0", "id": 1, "method": m, "params": p}  # noqa: E731
    stored = lambda h: {"operationName": "A", "variables": {}, "extensions": {"persistedQuery": {"sha256Hash": h}}}  # noqa: E731
    for a, b in ((_gql(order), _gql(delete)), ([_gql(order)], [_gql(delete)]), (_gql("{a}"), _gql("{b}")),
                 (_gql(order, operationName="Order"), _gql(order, operationName="Other")),
                 (rpc("user.get", id=1), rpc("user.delete", id=1)), (stored("aa"), stored("bb")),
                 (rpc("tools/call", name="read", arguments={}), rpc("tools/call", name="drop", arguments={})),
                 ({"doc_id": "11", "variables": {}}, {"doc_id": "12", "variables": {}})):
        assert _key(a) != _key(b), a
    assert _key(order.encode(), "application/graphql") != _key(delete.encode(), "application/graphql")
    form = "application/x-www-form-urlencoded"
    assert _key(b"query={a}", form) != _key(b"query={b}", form)
    get = "https://a.test/graphql?variables=1&query="
    assert _key(b"", "", get + "%7Ba%7D", "GET") != _key(b"", "", get + "%7Bb%7D", "GET")
    m = "multipart/form-data; boundary=bb"
    part = '--bb\r\nContent-Disposition: form-data; name="operations"\r\n\r\n%s\r\n--bb--\r\n'
    assert _key((part % json.dumps(_gql(order))).encode(), m) != _key((part % json.dumps(_gql(delete))).encode(), m)


def test_the_same_operation_with_other_values_is_one_key():
    assert _key(_gql('query A { user(id: 1001, name: "x") { id } }')) \
        == _key(_gql('# hi\nquery A{\n  user(id:2002, name:"y \\" }")\n{ id } }'))
    assert _key({"query": "red shoes"}) == _key({"query": "hats {blue}"}) == _key({"query": "mutation in dna"})
    assert _key({"method": "card", "sum": 1}) == _key({"method": "cash", "sum": 2})
    rpc = {"jsonrpc": "2.0", "id": 1, "method": "user.get", "params": {"id": 1}}
    assert _key(rpc) == _key({**rpc, "id": 2, "params": {"id": 7}})


def test_a_hostile_query_does_not_slow_the_key_down():
    for text in ('{"' + '\\"' * 200_000, "{" + "#" * 200_000, "{" + '"' * 200_001, " " * 200_000 + "{"):
        start = time.perf_counter()
        _key({"query": text})
        assert time.perf_counter() - start < 2


def _selected(ids):
    conn, info = db.connect(), {}
    try:
        return [f for f, _ in scan_routes._scan_bases(conn, scan_routes.ScanIn(flow_ids=ids), info)], info
    finally:
        conn.close()


def test_both_operations_are_selected_and_a_merge_is_told_without_a_scope(api, monkeypatch):
    path, ct = "/g-" + uuid.uuid4().hex, [("Content-Type", J)]
    a, b, a2 = (_flow(path, ADMIN, json.dumps(_gql(q)).encode(), extra=ct)
                for q in ("{order(id:1){id}}", "mutation{drop(id:1){id}}", "{order(id:2){id}}"))
    real = config.load()
    monkeypatch.setattr(config, "load", lambda *_a, **_k: {**real, "scope_enabled": False, "allowed_hosts": []})
    assert _selected([a, b, a2]) == ([a, b], {"merged_duplicates": 1})
    tok = scan_routes.netguard.agent_ctx.set(True)          # an agent hears of in-scope hosts only
    try:
        assert _selected([a, b, a2]) == ([a, b], {})
    finally:
        scan_routes.netguard.agent_ctx.reset(tok)


# -- oturum-2: an answer that refuses is not another object's data

ORDER = '{"data": {"order": {"id": "1001", "total": "129.90"}}}'
DONE = '{"data": {"cancelOrder": {"success": true, "message": "Order cancelled now"}}}'


@pytest.mark.parametrize("orig,rep", [
    ('{"data": {"invoicePdf": {"url": "/f/1001"}}}', '{"data": {"invoicePdf": null}}'),
    (f"[{ORDER}]", '[{"errors": [{"message": "Not authorized to view order"}], "data": null}]'),
    (DONE, '{"data": {"cancelOrder": {"success": false, "message": "You do not own this"}}}'),
    (DONE, '{"data": {"cancelOrder": {"order": null, "userErrors": [{"message": "You do not own this"}]}}}'),
    (ORDER, '{"data": {"__typename": "Query", "order": null}}'),
    (ORDER, '{"data": {"orders": {"totalCount": 0, "pageInfo": {"hasNextPage": false}, "edges": []}}}'),
    (ORDER, '{"data": {"cancel": {"clientMutationId": "m1", "order": null, "userErrors": [{"message": "Not found"}]}}}'),
    (ORDER, '{"data": {"order": {"__typename": "NotAuthorizedError", "message": "You may not view this order"}}}'),
    (ORDER, '{"data": {"order": {"code": "FORBIDDEN", "message": "not your order", "order": null}}}')])
def test_a_refused_swap_is_no_idor(orig, rep):
    assert authz.judge(_resp(200, orig), _resp(200, rep), None, True, ("1001", "2002"))[0] == "unknown"


@pytest.mark.parametrize("orig,rep", [
    (ORDER, '{"data": {"order": {"id": "2002", "total": "77.10", "note": null}}}'),
    (f"[{ORDER}]", '[{"data": {"order": {"id": "2002", "total": "77.10"}}}]'),
    ('[{"id": 1001, "detail": "first one"}]', '[{"id": 2002, "detail": "VIP customer"}]'),
    ('{"data": {"user": {"id": 1001, "error": null, "iban": "TR33"}}}',
     '{"data": {"user": {"id": 2002, "error": "card expired", "iban": "TR44"}}}'),
    ('{"data": {"payment": {"id": "1001", "amount": "129.90", "success": true}}}',      # a failed payment is still data
     '{"data": {"payment": {"id": "2002", "amount": "77.10", "success": false}}}'),
    ('{"data": {"chat": {"message": "hello there", "files": ["a"]}}}', '{"data": {"chat": {"message": "my PIN is 4711", "files": []}}}'),
    ('[{"id": 1, "user": "alice", "data": {"f": 1}}]', '[{"id": 2, "user": "eve@x.test", "data": null}]')])
def test_another_objects_data_is_still_an_idor(orig, rep):
    assert authz.judge(_resp(200, orig), _resp(200, rep), None, True, ("1001", "2002"))[0] == "bypassed"


def test_a_plain_refusal_below_data_is_still_enforced():
    v, _why = authz.judge(_resp(200, '{"data": {"deleted": true, "id": 1001}}'),
                          _resp(200, '{"data": {"deleted": false}}'), None, True)
    assert v == "enforced"


# -- oturum-6: one refused field

def test_a_partial_graphql_answer_is_not_enforced():
    user = {"id": "1001", "email": "eve@x.test", "iban": "TR330006100519786457841326", "salary": 9000}
    orig = _resp(200, json.dumps({"data": {"user": user}}))
    errors = [{"message": "no access to field salary", "path": ["user", "salary"]}]
    part = json.dumps({"errors": errors, "data": {"user": {**user, "salary": None}}})
    for swapped in (False, True):
        assert authz.judge(orig, _resp(200, part), None, swapped) == ("unknown", authz.PARTIAL_WHY)
    assert authz.negative_body(part) is None
    for data in (None, {"user": None}, {"user": {"success": False, "message": "no"}}):
        none = json.dumps({"errors": errors, "data": data})
        assert authz.negative_body(none) and authz.judge(orig, _resp(200, none), None)[0] == "enforced"
    deep = '{"errors": [1], "data": ' + '{"a":' * 900 + "1" + "}" * 900 + "}"
    authz.judge(orig, _resp(200, deep), None)       # no RecursionError


# -- oturum-4: the low user's missing CSRF token

FORM = ("Content-Type", "application/x-www-form-urlencoded")


def _write(url="http://t.test/role", body=b"role=x", *extra, method="POST"):
    return active.Base(method, url, [("Cookie", "session=adm"), *extra], body)


def _csrf_row(base, answer, low=(("Cookie", "session=low"),), **job):
    row, found, _ = _judge(lambda *_: answer, base, stored=_resp(200, '{"ok": true, "role": "changed"}'), low=low, **job)
    assert not found
    return row["low"]


@pytest.mark.parametrize("base,name", [
    (_write("http://t.test/role", b"role=x", ("X-CSRF-Token", "t-adm")), "X-CSRF-Token"),
    (_write("http://t.test/role", b"role=x&_csrf=t-adm", FORM), "body _csrf"),
    (_write("http://t.test/role?_csrf=t-adm"), "query _csrf")])
def test_a_denial_without_the_low_users_csrf_token_is_unknown(base, name):
    denied = _resp(403, '{"error": "CSRF token missing"}')
    low = _csrf_row(base, denied)
    assert low["verdict"] == "unknown" and name in low["reason"]
    assert _csrf_row(base, _resp(401))["verdict"] == "enforced"
    assert _csrf_row(base, _resp(302, "", [("Location", "/login")]))["verdict"] == "enforced"


def test_a_denial_with_the_low_users_own_token_is_enforced():
    denied = _resp(403, "no")
    header = _write("http://t.test/role", b"role=x", ("X-CSRF-Token", "t-adm"))
    assert _csrf_row(header, denied, (("Cookie", "session=low"), ("X-CSRF-Token", "t-low")))["verdict"] == "enforced"
    form = _write("http://t.test/role", b"role=x&_csrf=t-adm", FORM)
    assert _csrf_row(form, denied, low_body_csrf=[["_csrf", "t-low"]])["verdict"] == "enforced"
    assert _csrf_row(_write(), denied)["verdict"] == "enforced"         # the request has no token at all


# -- oturum-5: replacements at once

def test_id_replacements_do_not_touch_each_others_result():
    def swap(repl):
        got, n = authz.apply_replacements(
            active.Base("POST", "http://101.test/orgs/101/items/202?peer=202", [("Content-Length", "11")], b"\xff101,202,101"), repl)
        return got.url, got.body, dict(got.headers)["Content-Length"], n
    assert swap([("101", "202"), ("202", "3030")]) \
        == ("http://101.test/orgs/202/items/3030?peer=3030", b"\xff202,3030,202", "13", 3)
    want = ("http://101.test/orgs/202/items/101?peer=101", b"\xff202,101,202", "12", 3)
    assert swap([("101", "202"), ("202", "101")]) == swap([("202", "101"), ("101", "202")]) == want
    assert authz._swap("a12 a1", [("a1", "x"), ("a12", "y"), ("", "z"), ("a1", "w")]) == "y x"      # the longer one, the first one


# -- oturum-3: a payload in a cookie that a macro sets too

class _Shop(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _go(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/buy":
            self.server.seen.append(self.headers.get("Cookie"))
        self.send_response(200)
        if self.path == "/form":
            self.send_header("Set-Cookie", "TrackingId=fresh; Path=/")
        self.send_header("Content-Length", "14")
        self.end_headers()
        self.wfile.write(b'csrf="abc123" ')
    do_GET = do_POST = _go


@pytest.fixture
def shop(api):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Shop)
    srv.seen = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    before = config.load()["session"]
    step = {"scheme": "http", "host": "127.0.0.1", "port": port, "extracts": [{"name": "csrf", "regex": 'csrf="([^"]+)"'}],
            "request_text": f"GET /form HTTP/1.1\nHost: 127.0.0.1:{port}\n\n"}
    mid = api.post("/api/macros", json={"name": "m", "steps": [step]}).json()["id"]
    api.post("/api/session", json={"cookie_jar": {"enabled": False, "tools": []}, "rules": [
        {"name": "r", "tools": ["repeater", "intruder"], "macro_id": mid, "when": "always"}]})
    yield srv
    api.post("/api/session", json=before)
    api.delete(f"/api/macros/{mid}")
    srv.shutdown()
    srv.server_close()


def test_an_intruder_payload_in_a_cookie_is_sent_though_a_macro_sets_it(api, shop):
    port = shop.server_address[1]
    text = f"POST /buy HTTP/1.1\nHost: 127.0.0.1:{port}\nCookie: TrackingId=abc§x§; s=1\nContent-Type: {FORM[1]}\n\ncsrf=old"
    pays = ["'", "' AND SLEEP(5)--"]
    r = api.post("/api/intruder/start", json={"request_text": text, "scheme": "http", "host": "127.0.0.1", "port": port,
                                              "payload_sets": [pays], "concurrency": 1})
    assert r.status_code == 200, r.text
    for _ in range(200):
        job = api.get("/api/intruder/status/" + r.json()["job_id"]).json()
        if job["finished"]:
            break
        time.sleep(0.05)
    assert shop.seen == [f"TrackingId=abc{p}; s=1" for p in pays]
    assert all("macro cookies: kept your TrackingId" in x["session"] for x in job["results"])


def test_a_macro_still_renews_a_marked_cookie_while_sniper_attacks_another_place(api, shop):
    port = shop.server_address[1]
    text = f"GET /buy HTTP/1.1\nHost: 127.0.0.1:{port}\nX-A: §a§\nCookie: TrackingId=§old§; s=1\n\n"
    r = api.post("/api/intruder/start", json={"request_text": text, "scheme": "http", "host": "127.0.0.1", "port": port,
                                              "payload_sets": [["p", "old"]], "concurrency": 1})
    for _ in range(200):
        if api.get("/api/intruder/status/" + r.json()["job_id"]).json()["finished"]:
            break
        time.sleep(0.05)
    assert shop.seen == ["TrackingId=fresh; s=1"] * 2 + ["TrackingId=p; s=1", "TrackingId=old; s=1"]


def test_repeater_says_which_typed_cookie_a_macro_replaced(api, shop):
    port = shop.server_address[1]
    r = api.post("/api/repeater/send", json={"raw": f"GET /buy HTTP/1.1\nHost: 127.0.0.1:{port}\nCookie: TrackingId=abc'; s=1\n\n",
                                             "target": f"http://127.0.0.1:{port}"}).json()
    assert shop.seen == ["TrackingId=fresh; s=1"]
    assert "macro cookies: replaced your TrackingId" in r["session_notes"]


def test_payload_cookie_names():
    from blackwall.web.intruder_routes import _payload_cookies
    head = "GET / HTTP/1.1\nHost: a\nX: "
    assert _payload_cookies([head + "\nCookie: a=1; b=x", "y; c=2\n\n", ""], ["p; d=4", "q"]) == {"b", "d"}
    assert _payload_cookies([head + "\nCookie: Tr", "=1; b=2\n\n"], ["ack"]) == {"Track"}
    assert _payload_cookies([head, "\nCookie: a=1\n\n"], ["v; a=2"]) == frozenset()
    assert _payload_cookies(["", " / HTTP/", "\r\nCookie: a=1\r\n\r\n"], ["P UT", "1.1"]) == frozenset()     # any request line


def test_the_retry_after_a_dead_session_names_the_replaced_cookie():
    notes = ["cookie jar: lang"]
    session._attempt_notes(notes, 1, ["cookie jar: lang", "cookie jar: x", "macro cookies: replaced your session"])
    assert notes == ["cookie jar: lang", "macro cookies: replaced your session"]


# -- oturum-7: a JSON number stays one

def test_a_macro_value_keeps_the_json_type_of_the_member():
    body = b'{"cart": 7, "on": true, "csrf": "1", "n": 5, "z": 1, "x": null, "cart": 1.5}'
    values = {"cart": "42", "on": "false", "csrf": "99", "n": "a1", "z": "007", "x": "3"}
    assert session.update_params("/", [("Content-Type", J)], body, values)[1] \
        == b'{"cart": 42, "on": false, "csrf": "99", "n": "a1", "z": "007", "x": "3", "cart": 42}'


def test_a_macro_value_does_not_overwrite_a_file_named_like_it():
    part = '--B\r\nContent-Disposition: form-data; name="%s\r\n\r\n%s\r\n'
    text = part % ('csrf"', "%s") + part % ('f"; filename="csrf"', "FILE") + "--B--\r\n"
    head = [("Content-Type", "multipart/form-data; boundary=B")]
    assert session.update_params("/", head, (text % "old").encode(), {"csrf": "new"})[1] == (text % "new").encode()


# -- oturum-8: a cookie date without a zone

@pytest.fixture
def istanbul(monkeypatch):
    if not hasattr(time, "tzset"):
        pytest.skip("no tzset here")
    monkeypatch.setenv("TZ", "UTC-3")       # POSIX spelling of UTC+3
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_a_cookie_date_without_a_zone_is_utc(istanbul):
    at = time.time() + 3600
    for zone in ("", " GMT", " -0000"):
        date = email.utils.formatdate(at, usegmt=True).removesuffix(" GMT") + zone
        c = session.parse_set_cookie(f"sid=1; Expires={date}", "a.test", "/")
        assert not c["delete"] and abs(c["expires"] - at) < 2, zone
