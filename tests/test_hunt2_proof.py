"""Proof engine, second bug hunt (2026-12-24): a user's own data proven as another's, a harmless tag proven as XSS, a
random page proven as a change, "fixed" on a payload that never went out, a proven finding lost without a replay, and
true injections (XML, multipart, JSON, strict servers) that could not be proven."""
from __future__ import annotations

import html
import json
import random
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

import pytest

from blackwall import config, db, proof, session, target
from blackwall.proof import flows
from blackwall.web import agent_routes
from test_proof import _clean_findings, fake_oast  # noqa: F401

pytestmark = pytest.mark.usefixtures("changes_allowed")

SECRET = "TR-9931-KEY"
XML = [["Content-Type", "application/xml"]]
TEXT = [["Content-Type", "text/plain"]]
JSON = [["Content-Type", "application/json"]]
FORM = [["Content-Type", "application/x-www-form-urlencoded"]]
MULTI = [["Content-Type", "multipart/form-data; boundary=zz"]]


class _H(BaseHTTPRequestHandler):
    """``srv.page(method, target, headers, body) -> text | (status, text)`` answers; ``srv.seen`` keeps the requests."""
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.seen.append((self.path, dict(self.headers.items()), body))
        got = self.server.page(self.command, self.path, self.headers, body)
        status, text = got if isinstance(got, tuple) else (200, got)
        data = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _go


@pytest.fixture(scope="module", autouse=True)
def _no_backlog():
    """The site map parses at most 500 new flows per call: leave none of this file's to the next test's site map."""
    yield
    db.init_db()
    conn = db.connect()
    try:
        while target.analyze_new(conn):
            pass
        conn.commit()
    finally:
        conn.close()


@pytest.fixture
def web():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    srv.seen, srv.page = [], lambda *a: "home"
    threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
    srv.origin = f"http://127.0.0.1:{srv.server_address[1]}"
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1", "bücher.localhost"]))
    yield srv
    config.save(before)
    srv.shutdown()
    srv.server_close()


def _flow(c, web, path, method="GET", headers=None, body=None, **kw):
    j = {"method": method, "url": path if "://" in path else web.origin + path, "headers": headers or [], **kw}
    if body is not None:
        j["body_text"] = body
    r = c.post("/api/repeater/send", json=j)
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _post(c, web, path, p, vuln_class="sqli"):
    return c.post("/api/agent/findings", json={
        "title": "t", "vuln_class": vuln_class, "url": path if "://" in path else web.origin + path, "flow_ids": [],
        "evidence": "e", "confidence": "high", "proof": p})


def _record(c, web, path, p, vuln_class="sqli"):
    r = _post(c, web, path, p, vuln_class)
    assert r.status_code == 200, r.text
    return r.json()


def _verify(c, fid):
    return c.post(f"/api/agent/findings/{fid}/verify").json()


def _retest(c, fid, **body):
    r = c.post(f"/api/agent/findings/{fid}/retest", json=body)
    return r.json() | {"http": r.status_code}


def _cookie(*pairs):
    return [["Cookie", "; ".join(pairs)]]


def _jar(headers):
    return dict(x.strip().partition("=")[::2] for v in headers.get_all("Cookie") or [] for x in v.split(";"))


# -- access proofs: one login is one identity (proofcore-0) ------------------------------------------------------------
def _workspaces(_m, target, headers, _b):
    """A safe site: every user sees the invoices of the workspace picked by the ws cookie, and only its own."""
    ck = _jar(headers)
    if ck.get("sid") not in ("al", "ca"):
        return 401, "log in"
    if ck["sid"] == "ca":
        return "no invoices of yours"
    shown = target == "/invoice/2" or ck.get("ws") == "2"
    return "invoices of al " + (SECRET if shown else "of workspace 1: none")


def _access(c, web, a, ctl, own, path="/invoice/2", view="/invoices"):
    v, k, o = _flow(c, web, path, headers=a), _flow(c, web, path, headers=ctl), _flow(c, web, view, headers=own)
    return {"kind": "replay_marker", "flow_id": v, "control_flow_id": k, "owner_flow_id": o, "marker": SECRET}


def test_one_session_with_another_preference_cookie_is_no_other_identity(agent_api, web):
    web.page = _workspaces
    p = _access(agent_api, web, _cookie("sid=al", "ws=1"), _cookie("sid=ca", "ws=1"), _cookie("sid=al", "ws=2"))
    r = _post(agent_api, web, "/invoice/2", p, "idor")
    assert r.status_code == 400 and "the same cookie sid" in r.json()["detail"], r.text
    p = _access(agent_api, web, _cookie("sid=al", "ws=1"), _cookie("sid=al", "ws=3"), _cookie("sid=bo", "ws=2"))
    r = _post(agent_api, web, "/invoice/2", p, "idor")
    assert r.status_code == 400 and "control flow" in r.json()["detail"] and "same cookie sid" in r.json()["detail"]


def _r(*headers):
    return {"req_headers": json.dumps(list(headers)), "source": "repeater"}


@pytest.mark.parametrize("a,b,same", [
    ([["Authorization", "Bearer t1"], ["Cookie", "lang=en"]], [["Authorization", "Bearer t1"], ["Cookie", "lang=tr"]], "Authorization"),
    ([["Cookie", "PHPSESSID=q1; lang=en"]], [["Cookie", "PHPSESSID=q1; lang=tr"]], "PHPSESSID"),
    ([["Cookie", "sid=q1; lang=en"]], [["Cookie", "sid=q2; lang=en"]], None),
    ([["Cookie", "sid=q1; csrftoken=x9; sidebar=open"]], [["Cookie", "sid=q2; csrftoken=x9; sidebar=open"]], None),
    ([["Cookie", "sid=q1; logged_in=yes"]], [["Cookie", "sid=q2; logged_in=yes"]], None),
    # a Basic gate in front of the site: the accounts differ in their session cookie
    ([["Authorization", "Basic Z2F0ZQ=="], ["Cookie", "sid=q1"]], [["Authorization", "Basic Z2F0ZQ=="], ["Cookie", "sid=q2"]], None),
    ([["Authorization", "Basic YWw6eA=="], ["Cookie", "ws=1"]], [["Authorization", "Basic YWw6eA=="], ["Cookie", "ws=2"]], "Authorization"),
    ([["X-User-Id", "7"], ["Cookie", "ws=1"]], [["X-User-Id", "7"], ["Cookie", "ws=2"]], "X-User-Id"),
    # an API key is a login like Basic credentials, or a gateway's key next to the real session
    ([["X-Api-Key", "al"], ["Cookie", "ws=1"]], [["X-Api-Key", "al"], ["Cookie", "ws=2"]], "X-Api-Key"),
    ([["X-Api-Key", "gw"], ["Cookie", "sid=q1"]], [["X-Api-Key", "gw"], ["Cookie", "sid=q2"]], None),
    ([["X-Api-Key", "gw"], ["Authorization", "Bearer t1"]], [["X-Api-Key", "gw"], ["Authorization", "Bearer t2"]], None),
    ([["Authorization", "Basic Z2F0ZQ=="], ["X-Api-Key", "al"]], [["Authorization", "Basic Z2F0ZQ=="], ["X-Api-Key", "bo"]], None),
    # the cookie of a firewall / analytics script belongs to the browser
    ([["Cookie", "sid=q1; visid_incap_9=ab; ai_session=x|1; __stripe_sid=7"]],
     [["Cookie", "sid=q2; visid_incap_9=ab; ai_session=x|1; __stripe_sid=7"]], None),
    ([["Cookie", "sid=q1; ai_session=x1"]], [["Cookie", "sid=q1; ai_session=x2"]], "sid"),
])
def test_what_counts_as_the_same_login(a, b, same):
    got = flows.shared_login(_r(*a), _r(*b))
    assert (got is None) if same is None else (got and same in got), got


GATE = ["Authorization", "Basic Z2F0ZQ=="]


@pytest.mark.parametrize("each,shared", [
    (lambda n: [["Cookie", f"sid=q{n}; device_token=d1"]], None),
    (lambda n: [["Cookie", f"ws={n}; device_token=d1"]], "device_token"),              # nothing else tells them apart
    (lambda n: [["Cookie", f"sid=q{min(n, 2)}; device_token=d1"]], "device_token"),    # two of the three are one login
    (lambda n: [["Cookie", f"sid=q1; device_token=d{n}"]], "sid"),
    (lambda n: [GATE, ["Cookie", f"user={n}"]], None),
    (lambda n: [["X-Api-Key", "gw"], ["X-User-Id", str(n)]], None),
    (lambda n: [GATE, ["Cookie", f"ws={n}"]], "Authorization"),
    (lambda n: [GATE, ["Cookie", f"user={min(n, 2)}"]], "Authorization"),
    (lambda n: [GATE if n < 3 else ["Authorization", "Basic Y2E6eA=="], ["Cookie", f"user={n}"]], "Authorization"),
])
def test_what_all_three_accounts_share_is_no_login_when_something_else_tells_them_apart(each, shared):
    rows = [_r(*each(n)) for n in (1, 2, 3)]
    got = flows.shared_login(*rows[:2], people=rows)
    assert (got is None) if shared is None else (got and shared in got), got


def test_one_api_key_with_another_workspace_cookie_is_no_other_identity(agent_api, web):
    def page(_m, target, headers, _b):              # safe: each key sees only its own invoices
        key = headers.get("X-Api-Key")
        if key not in ("al", "ca"):
            return 401, "no key"
        return SECRET if key == "al" and (target == "/invoice/2" or _jar(headers).get("ws") == "2") else f"none for {key}"
    web.page = page
    ident = lambda key, ws: [["X-Api-Key", key], *_cookie(f"ws={ws}")]      # noqa: E731
    p = _access(agent_api, web, ident("al", 1), ident("ca", 1), ident("al", 2))
    r = _post(agent_api, web, "/invoice/2", p, "idor")
    assert r.status_code == 400 and "the same X-Api-Key header" in r.json()["detail"], r.text


def _idor(_m, target, headers, _b):
    """A real IDOR: al reads bo's order; ca gets an empty page."""
    sid = _jar(headers).get("sid")
    if sid not in ("al", "bo", "ca"):
        return 401, "log in"
    if target == "/orders":
        return f"orders of {sid}: " + (SECRET if sid == "bo" else "none")
    return "empty" if sid == "ca" else f"order 2: {SECRET}"


def _proven_idor(c, web, *extra):
    web.page = _idor
    p = _access(c, web, *(_cookie(f"sid={s}", *extra) for s in ("al", "ca", "bo")), "/order/2", "/orders")
    r = _record(c, web, "/order/2", p, "idor")
    assert r["status"] == "proven", r
    return r["id"], p


def test_a_real_idor_with_a_shared_language_cookie_is_still_proven(agent_api, web):
    _proven_idor(agent_api, web, "lang=en")


@pytest.mark.parametrize("cookie", ["visid_incap_9=abcdef", "device_token=d1"])
def test_a_real_idor_from_one_browser_is_proven_and_retested(agent_api, web, cookie):
    fid, _p = _proven_idor(agent_api, web, cookie)
    s = _flow(agent_api, web, "/orders", headers=_cookie("sid=al", cookie))
    assert _retest(agent_api, fid, session_from_flow_id=s)["verdict"] == "still_vulnerable"
    s = _flow(agent_api, web, "/orders", headers=_cookie("sid=ca", cookie, "lang=en"))
    assert _retest(agent_api, fid, session_from_flow_id=s)["http"] == 400


def test_a_real_idor_behind_a_basic_gate_is_proven(agent_api, web):
    def page(_m, target, headers, _b):
        user = _jar(headers).get("user")
        if headers.get("Authorization") != GATE[1] or user not in ("al", "bo", "ca"):
            return 401, "gate"
        if target == "/orders":
            return f"orders of {user}: " + (SECRET if user == "bo" else "none")
        return "empty" if user == "ca" else f"order 2: {SECRET}"
    web.page = page
    p = _access(agent_api, web, *([GATE, *_cookie(f"user={u}")] for u in ("al", "ca", "bo")), "/order/2", "/orders")
    assert _record(agent_api, web, "/order/2", p, "idor")["status"] == "proven"


# -- split Cookie headers of HTTP/2 (proofflow-3) ----------------------------------------------------------------------
def test_one_cookie_header_per_cookie_is_read_as_one_identity(agent_api, web):
    web.page = _idor
    split = [[["Cookie", f"sid={s}"], ["Cookie", "lang=tr"]] for s in ("al", "ca", "bo")]
    assert flows._session_identity(_r(*split[0])) == flows._session_identity(_r(["Cookie", "sid=al; lang=tr"]))
    p = _access(agent_api, web, *split, "/order/2", "/orders")
    assert _record(agent_api, web, "/order/2", p, "idor")["status"] == "proven"


@pytest.mark.parametrize("headers", [
    [["Cookie", "sid=ca"], ["Cookie", "lang=en"]], [["Cookie", "sid=ca; lang=en; theme=dark"]]])
def test_the_session_of_the_control_is_refused_in_any_form_in_a_retest(agent_api, web, headers):
    fid, _p = _proven_idor(agent_api, web, "lang=en")
    r = _retest(agent_api, fid, session_from_flow_id=_flow(agent_api, web, "/orders", headers=headers))
    assert r["http"] == 400 and "another identity" in r["detail"], r


# -- reflection: a harmless tag is no XSS (proofcore-1) ----------------------------------------------------------------
def _reflect(marker, page="<p>@</p>"):
    rows = {i: {"id": i, "method": "GET", "scheme": "http", "host": "h", "port": 80, "req_headers": "[]", "req_body": b"",
                "url": "http://h/s?q=" + quote(v)} for i, v in ((1, marker), (2, "benign"))}

    def send(row, timeout):
        v = parse_qs(urlsplit(row["url"]).query)["q"][0]
        return {"status_code": 200, "resp_body": {"text": page.replace("@", v)}, "resp_headers": [["Content-Type", "text/html"]]}
    return proof.run({"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": marker, "reflection": True},
                     rows, send)


@pytest.mark.parametrize("marker", ["<b>hello7731</b>", "<u title='x'>zq99</u>", "<b title='<script>'>zq99</b>",
                                    "<b title='onclick=zq1()'>zq</b>", "<img src=x onerror=>",
                                    "<script>zq99()", "<script type=text/plain src=//h/x.js></script>",
                                    "<script src=//h/x.js>"])
def test_a_tag_that_runs_nothing_is_no_xss(marker):
    r = _reflect(marker)
    assert not r["passed"] and "brings a tag that runs nothing" in r["reason"], r


@pytest.mark.parametrize("marker", ['<a href="javascript:alert(1)">zq</a>', "<iframe srcdoc='<script>alert(1)</script>'>"])
def test_what_the_engine_does_not_judge_is_said_so(marker):
    r = _reflect(marker)
    assert not r["passed"] and "does not judge" in r["reason"] and "runs nothing" not in r["reason"], r


@pytest.mark.parametrize("marker,page", [
    ("<script type=module src=//h/x.js></script>", "<p>@</p>"), ("<script type='' src=//h/x.js></script>", "<p>@</p>"),
    ("<script type=text/javascript src=//h/x.js></script>", "<p>@</p>"), ("<script type=module>zq()</script>", "<p>@</p>"),
    ("<img src=x onerror=alert(1)>", "<p>@</p>"), ("<svg/onload=alert(1)>", "<p>@</p>"),
    ('<b onmouseover="zq()">x</b>', "<p>@</p>"), ("<script>zq()</script>", "<p>@</p>"),
    ("<script src=//h/x.js></script>", "<p>@</p>"), ("</p><SCRIPT>zq()</SCRIPT>", "<p>@</p>"),
    ("zq\"><b>7x", '<input value="@">'), ("</title><b>7x", "<title>@</title>")])
def test_a_marker_that_runs_script_or_leaves_a_value_is_still_proven(marker, page):
    assert _reflect(marker, page)["passed"]


# -- state_change without a reset (proofcore-2) ------------------------------------------------------------------------
def _state_rows():
    head = json.dumps(FORM)
    return {i: {"id": i, "method": m, "scheme": "http", "host": "h", "port": 80, "url": "http://h" + p, "req_headers": head,
                "req_body": b} for i, m, p, b in ((1, "POST", "/save", b"theme=dark"), (2, "POST", "/save", b"theme=light"),
                                                 (3, "GET", "/home", b""))}


STATE = {"kind": "state_change", "action_flow_id": 1, "control_action_flow_id": 2, "check_flow_id": 3, "marker": "Try Premium"}


def test_a_page_with_random_text_does_not_pass_as_a_change():
    rng = random.Random(7)

    def send(row, timeout):
        shown = row["id"] == 3 and rng.random() < 0.5
        return {"status_code": 200, "resp_body": {"text": "home " + ("Try Premium" if shown else "")}}
    passed = sum(proof.run(STATE, _state_rows(), send)["passed"] for _ in range(1000))
    assert passed <= 6                              # about 1 in 1000 (one read each: 1 in 16)


def test_a_real_change_without_a_reset_is_proven_and_costs_what_was_planned():
    state = {"dark": False}

    def send(row, timeout):
        if row["id"] < 3:
            state["dark"] = row["id"] == 1
        return {"status_code": 200, "resp_body": {"text": "Try Premium" if row["id"] == 3 and state["dark"] else "ok"}}
    r = proof.run(STATE, _state_rows(), send)
    assert r["passed"] and r["check_statuses"] == [200] * 10 and r["order_checked"] is False, r
    assert r["requests_sent"] == len(proof.schedule(STATE)) == 12


# -- injections, evaluated by a real SQLite ----------------------------------------------------------------------------
def _sql(where: str) -> str:
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE TABLE t (id INTEGER, name TEXT)")
        conn.execute("INSERT INTO t VALUES (1, 'bob')")
        try:
            hit = conn.execute(f"SELECT 1 FROM t WHERE {where}").fetchall()
        except sqlite3.Error:
            return "error"
        return "rows " + "r" * 600 if hit else "none"
    finally:
        conn.close()


NUM = ("1", "1 AND 1=1", "1 AND 2=2", "1 AND 1=2", "1 AND 2=3")


def _diff(ids):
    return {"kind": "differential", "original_flow_id": ids[0], "true_flow_ids": ids[1:3], "false_flow_ids": ids[3:]}


def _prove(c, web, path, reqs):
    """``reqs``: (path, method, headers, body) of the original, two trues and two falses."""
    return _post(c, web, path, _diff([_flow(c, web, *r) for r in reqs]))


@pytest.mark.parametrize("eq", ["=", "%3D"])
def test_the_probe_writes_no_raw_angle_bracket_into_a_url(agent_api, web, eq):
    def strict(_m, target, _h, _b):                 # RFC 3986: < is no URI character
        return (400, "bad request") if re.search("[<>]", target) else _sql("id=" + parse_qs(urlsplit(target).query)["id"][0])
    web.page = strict
    r = _prove(agent_api, web, "/s", [("/s?id=" + v.replace(" ", "%20").replace("=", eq),) for v in NUM])
    assert r.json()["status"] == "proven", r.text
    assert any("%3C" in t for t, _h, _b in web.seen)


@pytest.mark.parametrize("wrap", ["<q><id>{}</id><z>9</z></q>", "<q><id><![CDATA[{}]]></id></q>", '<q id="{}"><z/></q>'])
def test_an_injection_in_an_xml_field_is_proven(agent_api, web, wrap):
    import xml.etree.ElementTree as ET

    def page(_m, _t, _h, body):
        root = ET.fromstring(body)
        v = root.get("id") or root.findtext("id")
        return f"<p>result for {html.escape(v)}</p>" + _sql("id=" + v)[:60]          # a short page that echoes the field
    web.page = page
    r = _prove(agent_api, web, "/x", [("/x", "POST", XML, wrap.format(v)) for v in NUM])
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text


def _part(v):
    return f'--zz\r\nContent-Disposition: form-data; name="id"\r\n\r\n{v}\r\n--zz--\r\n'


@pytest.mark.parametrize("col,vals", [
    ("id=%s", NUM), ("name='%s'", ("bob", "bob' AND 'a'='a", "bob' AND 'b'='b", "bob' AND 'a'='b", "bob' AND 'b'='c"))])
def test_an_injection_in_a_multipart_field_is_proven(agent_api, web, col, vals):
    web.page = lambda _m, _t, _h, body: _sql(col % body.decode().split("\r\n\r\n")[1].split("\r\n--zz")[0])
    r = _prove(agent_api, web, "/u", [("/u", "POST", MULTI, _part(v)) for v in vals])
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text


def test_a_plain_text_body_gets_a_plain_operator(agent_api, web):
    web.page = lambda _m, _t, _h, body: _sql("id=" + body.decode())
    r = _prove(agent_api, web, "/p", [("/p", "POST", TEXT, v) for v in NUM])
    assert r.json()["status"] == "proven", r.text
    assert not any(b"&lt;" in b for _t, _h, b in web.seen) and any(b"<" in b for _t, _h, b in web.seen)


def test_a_body_that_changes_in_two_places_is_still_refused(agent_api, web):
    bodies = [f"<q><id>{v}</id><z>{n}</z></q>" for n, v in enumerate(NUM)]
    r = _prove(agent_api, web, "/x", [("/x", "POST", XML, b) for b in bodies])
    assert r.status_code == 400
    bodies = ["<q><id>5</id></q>"] + [f"<q><id>{v}</id></q>" for v in NUM[1:]]      # not the original's value
    r = _prove(agent_api, web, "/x", [("/x", "POST", XML, b) for b in bodies])
    assert r.status_code == 400 and "ONE piece added at the same place" in r.json()["detail"]


def test_a_safe_xml_page_that_echoes_the_field_is_not_proven(agent_api, web):
    web.page = lambda _m, _t, _h, body: "<p>you sent " + html.escape(re.search("<id>(.*)</id>", body.decode())[1]) + "</p>"
    r = _prove(agent_api, web, "/x", [("/x", "POST", XML, f"<q><id>{v}</id></q>") for v in NUM])
    assert r.json()["status"] == "candidate", r.text


@pytest.mark.parametrize("body", [lambda v: {"q": v}, lambda v: {"q": ["first", v]}])
def test_the_echo_of_a_json_string_is_undone(agent_api, web, body):
    def page(_m, _t, _h, raw):
        q = json.loads(raw)["q"]
        v = q if isinstance(q, str) else q[1]
        return f"<p>1 hit for {v}</p>" + _sql("id=" + v)[:60]
    web.page = page
    r = _prove(agent_api, web, "/j", [("/j", "POST", JSON, json.dumps(body(v))) for v in NUM])
    assert r.json()["status"] == "proven", r.text


def test_a_quoted_comparison_right_behind_a_keyword_is_read(agent_api, web):
    web.page = lambda _m, target, _h, _b: _sql("name='" + parse_qs(urlsplit(target).query)["n"][0] + "'")
    vals = ("bob", "bob'AND'a'='a", "bob'AND'b'='b", "bob'AND'a'='b", "bob'AND'b'='c")
    r = _prove(agent_api, web, "/n", [("/n?n=" + quote(v),) for v in vals])
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text
    assert not proof._b_parts("BRAND'a'='a") and not proof._b_parts("AND1=1")       # a word, not the keyword; a number


# -- timing (proofcore-6) ----------------------------------------------------------------------------------------------
def _timing(bodies, headers, url="http://h/t"):
    rows = {i: {"id": i, "method": "POST", "scheme": "http", "host": "h", "port": 80, "url": url if b is not None else u,
                "req_headers": json.dumps(headers), "req_body": (b or "").encode()} for i, (u, b) in enumerate(bodies, 1)}
    proof.check_proof_flows({"kind": "timing", "baseline_flow_id": 1, "flow_id": 2, "double_flow_id": 3, "min_delay_s": 1.0},
                            rows, "http://h/t")


@pytest.mark.parametrize("headers,wrap", [(XML, "<q><id>{}</id></q>"), (MULTI, _part("{}")), (TEXT, "{}")])
def test_the_delay_is_read_in_an_opaque_body(headers, wrap):
    ok = [("", wrap.replace("{}", v)) for v in ("1", "1 AND SLEEP(1)=0", "1 AND SLEEP(2)=0")]
    _timing(ok, headers)
    with pytest.raises(proof.ProofError, match=r"SLEEP\(7\).* must contain the delay 2"):
        _timing([*ok[:2], ("", wrap.replace("{}", "1 AND SLEEP(7)=0"))], headers)


def test_a_number_elsewhere_in_the_body_is_no_delay_and_whole_numbers_are_read():
    wrap = "<q><n>1</n><m>2</m><id>{}</id></q>"
    with pytest.raises(proof.ProofError, match="must contain the delay 1 "):
        _timing([("", wrap.replace("{}", v)) for v in ("x", "x SLEEP(5)", "x SLEEP(9)")], XML)
    with pytest.raises(proof.ProofError, match="must contain the delay 2 "):        # 12 differs from 10 only in its 2
        _timing([("", wrap.replace("{}", v)) for v in ("SLEEP(10)", "SLEEP(1)", "SLEEP(12)")], XML)


def test_a_double_encoded_delay_is_read():
    _timing([("http://h/t?id=" + quote(quote(v)), None) for v in ("1", "1 AND SLEEP(1)", "1 AND SLEEP(2)")], [])


# -- oast in the Host header (proofcore-7) -----------------------------------------------------------------------------
def test_an_oast_label_in_the_host_header_is_proven(agent_api, web, fake_oast):  # noqa: F811
    import time

    def page(_m, _t, headers, _b):                  # the front end calls whatever Host it gets
        host = headers["Host"]
        if host.endswith(".oast.example"):
            fake_oast["interactions"].append({"index": len(fake_oast["interactions"]), "protocol": "http",
                                              "full_id": host.removesuffix(".oast.example"), "received_at": time.time()})
        return "ok"
    web.page = page
    host = f"{fake_oast['mine']}.oast.example"
    x = _flow(agent_api, web, "/r", headers=[["Host", host]], allow_foreign_host=True)
    p = {"kind": "oast", "flow_id": x, "oast_id": fake_oast["mine"]}
    r = _record(agent_api, web, "/r", p, "ssrf")
    assert r["status"] == "proven", r
    assert web.seen[-1][1]["Host"] == f"{fake_oast['fake'].issued[-1]}.oast.example"
    conn = db.connect()                             # without the agent's own permission for that name: refused as before
    conn.execute("UPDATE flows SET foreign_host='other.example' WHERE id=?", (x,))
    conn.close()
    n = len(web.seen)
    r = _record(agent_api, web, "/r", p, "ssrf")
    assert r["status"] == "candidate" and "Nothing was sent" in r["proof_result"]["reason"] and len(web.seen) == n


# -- a session rule or a global header rewrites the replay (proofflow-0) -----------------------------------------------
def _global(**headers):
    config.save(dict(config.load(), global_headers=[{"name": k.replace("_", "-"), "value": v, "enabled": True}
                                                    for k, v in headers.items()]))


def _value_rule(monkeypatch, **values):
    """An "always" macro for Repeater that extracts ``values`` (they replace the parameters of the same name)."""
    monkeypatch.setattr(session, "active_rules", lambda cfg, tool, host: [{"name": "v", "when": "always", "enabled": True, "macro_id": None}])
    monkeypatch.setattr(session, "_run_rule_macros", lambda *a, **kw: [{"values": values, "cookies": {}}])


def _login_rule(monkeypatch, **cookies):
    """An "always" login macro for Repeater whose answer sets ``cookies``."""
    rule = {"name": "login", "when": "always", "enabled": True, "macro_id": None}
    monkeypatch.setattr(session, "active_rules", lambda cfg, tool, host: [rule])
    monkeypatch.setattr(session, "_run_rule_macros", lambda *a, **kw: [{"values": {}, "cookies": cookies}])


def _cookie_sqli(c, web):
    web.page = lambda _m, _t, headers, _b: _sql("id=" + unquote(_jar(headers).get("vid", "1")))
    ids = [_flow(c, web, "/list", headers=_cookie("vid=" + quote(v), "sid=old")) for v in NUM]
    r = _record(c, web, "/list", _diff(ids))
    assert r["status"] == "proven", r
    return r["id"]


def test_a_payload_that_a_rule_replaced_is_never_fixed(agent_api, web, monkeypatch):
    fid = _cookie_sqli(agent_api, web)
    _global(X_Bug_Bounty="me")                      # a harmless header changes nothing the proof stands on
    assert _retest(agent_api.human, fid)["verdict"] == "still_vulnerable"
    _global(Cookie="sid=new; vid=1")
    r = _retest(agent_api.human, fid)
    assert r["verdict"] == "inconclusive" and "global header changed" in r["reason"] and "cookie:vid" in r["reason"], r
    _global()
    _login_rule(monkeypatch, sid="new")             # only the session is refreshed: the payload still goes out
    assert _retest(agent_api.human, fid)["verdict"] == "still_vulnerable"
    _login_rule(monkeypatch, sid="new", vid="1")
    assert _retest(agent_api.human, fid)["verdict"] == "inconclusive"


def test_a_login_rule_does_not_demote_a_proven_idor(agent_api, web, monkeypatch):
    fid, _p = _proven_idor(agent_api, web)
    before = proof.get(fid)["proof_result"]
    _login_rule(monkeypatch, sid="al")
    r = _verify(agent_api, fid)
    assert r["status"] == "proven" and "its Cookie header" in r["proof_result"]["reason"], r
    now = proof.get(fid)
    assert now["status"] == "proven" and now["proof_result"] == before | {"attempts": 2}      # it did send requests


@pytest.mark.parametrize("path,kw", [
    ("/order?id=2&csrf=c1", {}), ("/order", {"method": "POST", "headers": FORM, "body": "id=2&csrf=c1"}),
    ("/order", {"method": "POST", "headers": JSON, "body": '{"id":"2","csrf":"c1"}'}),
    ("/order", {"method": "POST", "headers": MULTI, "body": _part("2").replace(
        "--zz--", '--zz\r\nContent-Disposition: form-data; name="csrf"\r\n\r\nc1\r\n--zz--')})])
def test_a_rule_that_replaces_the_object_id_is_never_fixed(agent_api, web, monkeypatch, path, kw):
    def page(_m, target, headers, body):
        if target == "/orders":
            return _idor(_m, target, headers, body)
        sid, sent = _jar(headers).get("sid"), target + body.decode()
        mine = re.search(r'id(?:=|":"|"\r\n\r\n)2', sent)
        return "empty" if sid == "ca" else f"order 2: {SECRET}" if mine else f"order 1 of {sid}"
    web.page = page
    more = {k: v for k, v in kw.items() if k != "headers"}
    v, k = (_flow(agent_api, web, path, headers=kw.get("headers", []) + _cookie(f"sid={s}"), **more) for s in ("al", "ca"))
    o = _flow(agent_api, web, "/orders", headers=_cookie("sid=bo"))
    p = {"kind": "replay_marker", "flow_id": v, "control_flow_id": k, "owner_flow_id": o, "marker": SECRET}
    r = _record(agent_api, web, "/order", p, "idor")
    assert r["status"] == "proven", r
    _value_rule(monkeypatch, csrf="c2")             # a new token is no other request
    assert _retest(agent_api.human, r["id"])["verdict"] == "still_vulnerable"
    _value_rule(monkeypatch, csrf="c2", id="1")
    got = _retest(agent_api.human, r["id"])
    assert got["verdict"] == "inconclusive" and ":id" in got["reason"], got
    assert _verify(agent_api, r["id"])["status"] == "proven"


@pytest.mark.parametrize("flow,change,what", [
    (3, {"url": "http://h/home?user=1"}, "query:user"), (1, {"req_body": b"theme=dark&user=1"}, "body:user"),
    (3, {"url": "http://h/other?user=2"}, "its path")])
def test_a_state_change_on_another_object_is_no_answer(flow, change, what):
    rows = _state_rows()
    rows[3]["url"] += "?user=2"
    for i in (1, 2):
        rows[i]["req_body"] += b"&user=2"

    def send(row, timeout):
        return {"status_code": 200, "resp_body": {"text": "ok"}, "_sent": dict(row, **(change if row["id"] == flow else {}))}
    r = proof.run(STATE, rows, send)
    assert not r["passed"] and r["not_run"] and what in r["reason"], r


def test_a_gateway_key_that_every_flow_carries_is_no_identity(agent_api, web):
    _global(X_Api_Key="gateway")
    _proven_idor(agent_api, web)                    # the owner's view without a session gets the key too


@pytest.mark.parametrize("p,i,j,url,body", [
    (STATE, 1, 2, "http://h/save", b"theme=light"),
    ({"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": "dark<", "reflection": True}, 1, 2,
     "http://h/save", b"theme=light")])
def test_a_rewritten_parameter_stops_the_other_kinds_too(p, i, j, url, body):
    rows = _state_rows()

    def send(row, timeout):                         # a rule writes the same value into every action
        return {"status_code": 200, "resp_body": {"text": "ok"}, "resp_headers": [["Content-Type", "text/html"]],
                "_sent": dict(row, req_body=body if row["req_body"] else b"")}
    r = proof.run(p, rows, send)
    assert not r["passed"] and r["not_run"] and "the value of body:theme" in r["reason"], r


# -- a proven finding is not lost without a replay (proofflow-1, -5, -6) -----------------------------------------------
def _same_as(fid, before):
    now = proof.get(fid)
    return (now["status"], now["proof_result"]) == ("proven", before["proof_result"])


def test_the_limit_and_a_cleared_history_keep_the_proof(agent_api, web):
    fid, p = _proven_idor(agent_api, web)
    for _ in range(2):
        assert _verify(agent_api, fid)["status"] == "proven"
    before, n = proof.get(fid), len(web.seen)
    r = _verify(agent_api, fid)
    assert r["status"] == "proven" and "verification limit reached" in r["proof_result"]["reason"], r
    assert _same_as(fid, before) and len(web.seen) == n
    fid, p = _proven_idor(agent_api, web)
    before, n = proof.get(fid), len(web.seen)
    conn = db.connect()
    conn.execute("DELETE FROM flows WHERE id=?", (p["flow_id"],))
    conn.close()
    r = _verify(agent_api, fid)
    assert r["status"] == "proven" and "does not exist" in r["proof_result"]["reason"], r
    assert _same_as(fid, before) and len(web.seen) == n


@pytest.mark.parametrize("change", [{"client": None}, {"polling": False}, {"urls": []}])
def test_an_oast_finding_without_its_session_keeps_the_proof(agent_api, web, fake_oast, change):  # noqa: F811
    x = _flow(agent_api, web, f"/o?u={fake_oast['mine']}.oast.example")
    fid = proof.insert("agent-token", "main:test-run", {
        "title": "t", "vuln_class": "ssrf", "host": "127.0.0.1", "url": web.origin + "/o", "flow_ids": [x], "evidence": "",
        "confidence": "high", "proof": {"kind": "oast", "flow_id": x, "oast_id": fake_oast["mine"]}},
        "proven", {"passed": True, "reason": "ok", "replay_flow_ids": [1], "attempts": 1})
    before = proof.get(fid)
    fake_oast.update(change)
    r = _verify(agent_api, fid)
    assert r["status"] == "proven" and "OAST session" in r["proof_result"]["reason"] and _same_as(fid, before), r


def test_the_verifications_of_a_human_do_not_count_for_the_agent(agent_api, web):
    fid, _p = _proven_idor(agent_api, web)
    for _ in range(3):
        assert _verify(agent_api.human, fid)["proof_result"]["attempts"] == 1
    assert _verify(agent_api, fid)["proof_result"]["attempts"] == 2


def test_a_busy_answer_gives_the_real_status(agent_api, web):
    fid, _p = _proven_idor(agent_api, web)
    with proof.slot("agent-token|main:test-run"):
        r = _verify(agent_api, fid)
    assert r["status"] == "proven" and r["proof_result"]["reason"].startswith("verification busy")


# -- an interrupted background verification (proofflow-2) --------------------------------------------------------------
def _verifying(monkeypatch, web, c):
    """A proven timing finding whose second verification runs in the background and does not end until released."""
    ids = [_flow(c, web, "/t?q=" + v) for v in ("1", "SLEEP(1)", "SLEEP(2)")]
    p = {"kind": "timing", "baseline_flow_id": ids[0], "flow_id": ids[1], "double_flow_id": ids[2], "min_delay_s": 1.0}
    fid = proof.insert("agent-token", "main:test-run", {
        "title": "t", "vuln_class": "sqli", "host": "127.0.0.1", "url": web.origin + "/t", "flow_ids": ids, "evidence": "",
        "confidence": "high", "proof": p}, "proven", {"passed": True, "reason": "ok", "replay_flow_ids": [1], "attempts": 1})
    release = threading.Event()
    monkeypatch.setattr(agent_routes, "VERIFY_WAIT_S", 0.01)
    monkeypatch.setattr(agent_routes, "_charge_and_run", lambda *a: release.wait(20) and
                        {"passed": False, "reason": "late", "replay_flow_ids": [2], "requests_sent": 9})
    done = threading.Event()
    real = proof.acquire

    def acquire(*a):
        free = real(*a)
        return lambda: (free(), done.set())
    from conftest import patch_agent_routes_proof
    patch_agent_routes_proof(monkeypatch, acquire=acquire)
    assert _verify(c, fid)["status"] == "verifying"
    return fid, release, done


@pytest.mark.parametrize("human", [None, "false_positive"])
def test_a_restart_during_a_verification_gives_the_proof_back(agent_api, web, monkeypatch, human):
    fid, release, done = _verifying(monkeypatch, web, agent_api)
    try:
        assert proof.get(fid)["proof_result"]["state"] == "verifying"
        if human:
            agent_api.human.post(f"/api/agent/findings/{fid}/status", json={"status": human})
        assert proof.fail_stale_verifying() == 1    # what the next engine start does
        f = proof.get(fid)
        assert f["status"] == (human or "proven")
        assert f["proof_result"] == {"passed": True, "reason": "ok", "replay_flow_ids": [1], "attempts": 2}
        if human:
            agent_api.human.post(f"/api/agent/findings/{fid}/status", json={"status": "open"})
            assert proof.get(fid)["status"] == "proven"
    finally:
        release.set()
        assert done.wait(20)


def test_a_verification_that_ends_replaces_the_kept_proof(agent_api, web, monkeypatch):
    fid, release, done = _verifying(monkeypatch, web, agent_api)
    release.set()
    assert done.wait(20)
    f = proof.get(fid)
    assert f["status"] == "candidate" and f["proof_result"]["reason"] == "late" and "previous" not in f["proof_result"]


def test_a_result_that_cannot_be_stored_leaves_the_proof(agent_api, web):
    fid, _p = _proven_idor(agent_api, web)
    before = proof.get(fid)
    agent_routes._write_interrupted(before, 2)
    now = proof.get(fid)
    assert now["status"] == "proven" and now["proof_result"] == before["proof_result"] | {"attempts": 2}


# -- non-ASCII addresses (proofflow-4) ---------------------------------------------------------------------------------
def test_either_spelling_of_a_non_ascii_path_and_host_is_the_same_address(agent_api, web):
    web.page = lambda _m, target, _h, _b: "<p>" + unquote(urlsplit(target).query) + "</p>"
    m = "<script>zq17()</script>"

    def p(base):
        return {"kind": "replay_marker", "flow_id": _flow(agent_api, web, base + "?q=" + quote(m)),
                "control_flow_id": _flow(agent_api, web, base + "?q=x"), "marker": m, "reflection": True}
    got = p("/ürün")
    for path in ("/ürün", "/%C3%BCr%C3%BCn"):
        assert _record(agent_api, web, path, got, "xss")["status"] == "proven"
    for path in ("/%c3%bcrun", "/urun"):
        assert _post(agent_api, web, path, got, "xss").status_code == 400
    a, b = ({7: {"host": h}} for h in ("bücher.localhost", "xn--bcher-kva.localhost"))
    for rows in (a, b):
        for host in ("bücher.localhost", "xn--bcher-kva.localhost"):
            assert flows.same_host(rows[7]["host"], host)
    assert not flows.same_host("a..b", "c..d") and not flows.same_host("bücher.localhost", "bucher.localhost")


def test_the_finding_url_may_name_the_host_as_the_flow_shows_it(monkeypatch):
    row = {"scheme": "http", "host": "bücher.localhost", "port": 80, "url": "http://xn--bcher-kva.localhost/%C3%A7ay",
           "method": "GET", "source": "repeater", "req_headers": "[]", "req_body": b"", "id": 7}
    monkeypatch.setattr(flows, "load_flows", lambda ids: {7: row})
    p = {"kind": "oast", "flow_id": 7, "oast_id": "çay"}
    for url in ("http://bücher.localhost/çay", "http://xn--bcher-kva.localhost/%C3%A7ay"):
        rows = flows.check_flows([7], proof.host_of(url), lambda h: True)
        with pytest.raises(proof.ProofError, match="oast_id"):          # past the address check, on to the kind's own
            proof.check_proof_flows(p, rows, url)
