"""Active and passive scanner, coverage and the site map selection: regressions of the bug hunt of 2026-12-24. Each
check that got stricter keeps a vulnerable example next to the safe one."""
from __future__ import annotations

import asyncio
import base64
import html
import json
import re
import time
from urllib.parse import parse_qs, quote, urlsplit
from xml.parsers import expat

import pytest

from blackwall import active, config, coverage, db, paramminer, passive, project, raw
from blackwall.web import authz_routes, scan_routes
from test_hunt_ui import _page

HTML = [("Content-Type", "text/html")]
SQL_ERROR = "You have an error in your SQL syntax"
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


# -- a scan against a page that is a function ------------------------------------------------------------------
def _job(checks, kinds=("query",), **extra):
    return {"log": [], "sleep_s": 2, "time_checks": False, "insertion_points": list(kinds), "checks": list(checks),
            "concurrency": 1, "state": "running", "points_total": 0, "points_done": 0, "delay_ms": 0, **extra}


def scan(page, checks, base=None, **job):
    """``page(value of q, body)`` -> text, (status, text) or a whole Resp. Returns (hits, job, sent bodies)."""
    base = base or active.Base("GET", "http://t.example/p?q=hat", [], b"")
    j, hits, sent = _job(checks, **job), [], []

    async def send(url, headers, body, cleanup=False):
        sent.append(body)
        got = page(parse_qs(urlsplit(url).query, keep_blank_values=True).get("q", [""])[0], body)
        if isinstance(got, active.Resp):
            return got
        status, text = got if isinstance(got, tuple) else (200, got)
        return active.Resp(status, text, HTML, 0.01)

    def report(itype, ip, payload, evidence, r, confidence="firm"):
        hits.append((itype, ip.label, confidence, payload, evidence))
    asyncio.run(active.scan_request(j, base, send, report, lambda note: None))
    return hits, j, sent


def kinds_of(hits):
    return [(h[0], h[2]) for h in hits]


def _post(body: bytes, ctype: str) -> active.Base:
    return active.Base("POST", "http://t.example/api", [("Content-Type", ctype)] if ctype else [], body)


# -- scan-0: a target that dies or blocks ----------------------------------------------------------------------
def _dying(after, lost):
    n = {"n": 0}

    def page(q, body):
        n["n"] += 1
        return lost if n["n"] > after else SQL_ERROR if q.endswith("\\") else "ok"
    return page


@pytest.mark.parametrize("lost,key", [(active.Resp(None, "", [], 0.0, "ConnectError: refused"), "no_answer"),
                                      ((429, "slow down"), "limited"), ((503, "busy"), "limited")])
def test_a_scan_of_a_dead_or_blocking_target_says_so(lost, key):
    hits, job, _ = scan(_dying(4, lost), ["sqli"])
    assert not hits and job[key] > 0 and job["not_fully_tested"] == 1
    assert any("what they tested is not known" in x for x in job["log"]) and any("NOT FULLY TESTED" in x for x in job["log"])
    hits, job, _ = scan(_dying(10 ** 6, lost), ["sqli"])            # the target stays up: found, and nothing is said
    assert kinds_of(hits) == [("sqli", "firm")] and key not in job and "not_fully_tested" not in job and job["log"] == []


def test_one_dropped_payload_is_counted_but_the_request_was_tested():
    drop = active.Resp(None, "", [], 0.0, "ReadError: reset")
    _, job, _ = scan(lambda q, b: drop if q.endswith('"') else "ok", ["sqli"])
    assert job["no_answer"] == 1 and "not_fully_tested" not in job


def test_a_baseline_that_is_already_limited_is_said_once():
    _, job, _ = scan(lambda q, b: (429, "slow down"), ["sqli"])
    assert job["not_fully_tested"] == 1 and "limited" not in job and any("429" in x for x in job["log"])


def test_a_cancelled_scan_is_not_called_lost():
    _, job, _ = scan(_dying(4, active.Resp(None, "", [], 0.0, active.CANCELLED)), ["sqli"])
    assert "no_answer" not in job and "not_fully_tested" not in job


def test_param_miner_says_what_was_lost(monkeypatch):
    monkeypatch.setattr(paramminer.target, "load_wordlist", lambda name: ["a", "b"])
    n = {"n": 0}

    async def send(url, headers, body):
        n["n"] += 1
        return active.Resp(200 if n["n"] < 3 else 429, "ok", [], 0.0)
    job = {"log": [], "state": "running", "params": True, "headers": False, "extra_params": [], "batch": 1, "total": 0,
           "done": 0}
    asyncio.run(paramminer.mine(job, active.Base("GET", "http://t.example/p", [], b""), send, lambda *a, **k: None))
    assert job["limited"] == 2 and any("429 / 503" in x for x in job["log"])


def test_the_job_row_shows_lost_requests():
    out = _page("""done([scLost({}), scLost({ no_answer: 3, limited: 2, not_fully_tested: 1 })]);""")
    assert out[0] == "" and all(x in out[1] for x in ("3 without an answer", "2 got 429/503", "not fully tested: 1"))


# -- scan-1: the javascript: URL must be the whole value -------------------------------------------------------
@pytest.mark.parametrize("page,firm", [
    ('<a href="@">x</a>', True), ("<a href='@'>x</a>", True), ("<a href=@>x</a>", True), ('<a href = " @">x</a>', True),
    ('<a title="a <b" href="@">x</a>', True), ('<form action="@">', True), ('<iframe src="@"></iframe>', True),
    ('<a href="/s?q=@">1</a><a href="@">x</a>', True),
    ('<link rel="canonical" href="/canon?q=@">', False), ('<a href="/s?q=@">2</a>', False), ("<a href=/s?q=@>2</a>", False),
    ("<a href=/s/href=@>2</a>", False), ('<a href="x&#39;@">2</a>', False), ('<a href="x\'@">2</a>', False),
    ('<img src="@">', False), ('<link rel="canonical" href="@">', False),
    ('<svg><a xlink:href="@"><text>x</text></a></svg>', True), ('<map><area href="@"></map>', True),
    ('<form><button formaction="@">x</button></form>', True), ('<form><input type="submit" formaction="@"></form>', True),
    ('<form><input type="image" src="@"></form>', False), ('<svg><use xlink:href="@"/></svg>', False),
    ('<div href="@">x</div>', False), ('<div data="@">x</div>', False), ('<object data="@"></object>', False),
    (f'<img alt="{"x" * 5000}" src="@">', False), (f'<img alt="{"<b " * 30}" src="@">', False)])
def test_only_a_whole_url_value_is_a_javascript_url(page, firm):
    # quotes and blanks are encoded, so the attribute cannot be left: only the URL itself can run
    hits, _, _ = scan(lambda q, b: page.replace("@", html.escape(q).replace(" ", "%20")), ["xss"])
    assert kinds_of(hits) == [("xss", "firm" if firm else "tentative")], hits


def test_a_page_full_of_links_is_judged_fast():
    text = '<a href="/s?q=javascript:x(1)">p</a>' * 900 + '<img src="javascript:x(1)">' * 900
    t = time.process_time()
    assert not active._runs_as_url(text, "javascript:x(1)", "href")
    assert time.process_time() - t < 2.0


# -- scan-2: a raw echo behind many escaped ones ----------------------------------------------------------------
@pytest.mark.parametrize("before", [
    '<title>@</title><meta content="@"><input value="@">', '<i data-q="@"></i>' * 11, '<i data-q="@"></i>' * 200,
    "".join(f'<i data-{c}="@"></i>' for c in "abcdefghijklmnop")])
def test_a_raw_echo_behind_many_escaped_ones_is_found(before):
    def page(raw):
        return lambda q, b: before.replace("@", html.escape(q)) + f"<p>Results for {raw(q)}</p>"
    hits, _, sent = scan(page(str), ["xss"])
    assert kinds_of(hits) == [("xss", "firm")] and "context: html" in hits[0][4]
    assert len(sent) < 10                                             # the same kind of place is probed once
    assert scan(page(html.escape), ["xss"])[0] == []


def test_more_echoes_than_are_read_is_said(monkeypatch):
    monkeypatch.setattr(active, "_MAX_ECHOES", 5)
    _, job, _ = scan(lambda q, b: f"<p>{html.escape(q)}</p>" * 6, ["xss"])
    assert any("echoed more than 5 times" in x for x in job["log"])


# -- scan-3: XXE behind a byte order mark or beside a DOCTYPE ---------------------------------------------------
def _xml_page(q, body):
    """A parser that resolves external entities, as a vulnerable application does."""
    out: list[str] = []
    p = expat.ParserCreate()

    def external(context, _base, system, _public):
        if system == "file:///etc/passwd":
            out.append(PASSWD)
        return 1
    p.ExternalEntityRefHandler = external
    p.CharacterDataHandler = out.append
    p.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        p.Parse(body, True)
    except expat.ExpatError as exc:
        return 400, f"bad xml: {exc}"
    return "".join(out)


@pytest.mark.parametrize("doc", [
    b"<a><n>hat</n></a>", b'<?xml version="1.0"?><a><n>hat</n></a>', b'\xef\xbb\xbf<?xml version="1.0"?><a><n>hat</n></a>',
    b"\xef\xbb\xbf<a><n>hat</n></a>", b'<?xml version="1.0"?>\n<!DOCTYPE a [<!ELEMENT a ANY>]>\n<a><n>hat</n></a>',
    b'<!-- "x" > --><!DOCTYPE a><a><n>hat</n></a>', b'<!DOCTYPE a SYSTEM "x>[y.dtd"><a><n>hat</n></a>',
    b'<!DOCTYPE a [<!ENTITY e "]>v"><!-- it\'s ]> --><!ELEMENT a ANY>]><a><n>hat</n>&e;</a>'])
def test_xxe_document_stays_well_formed(doc):
    assert not isinstance(_xml_page("", doc), tuple)
    hits, _, _ = scan(_xml_page, ["xxe"], _post(doc, "application/xml"), kinds=("body",))
    assert kinds_of(hits) == [("xxe", "firm")]
    safe, _, sent = scan(lambda q, b: "ok", ["xxe"], _post(doc, "application/xml"), kinds=("body",))
    assert not safe and not isinstance(_xml_page("", sent[-1]), tuple)


# -- scan-4 / passive-5: words that are no SQL error -----------------------------------------------------------
@pytest.mark.parametrize("text,sql", [
    ("sh: 1: Syntax error: Unterminated quoted string", False), ('ERROR: unterminated quoted string at or near "\'"', True),
    ('<a href="/p/aurora-12345">lamp</a>', False), ('<a href="/ora-12345">x</a>', False), ("ORA-123456", False),
    ("ORA-00933: SQL command not properly ended", True), ("java.sql.SQLException: ORA-01756: x", True)])
def test_sql_errors_are_of_a_database(text, sql):
    assert bool(_found(_flow(text), "sql-error")) == sql
    hits, _, _ = scan(lambda q, b: f"<pre>{text}</pre>" if q.endswith("'") else "ok", ["sqli"])
    assert kinds_of(hits) == ([("sqli", "firm")] if sql else [])


# -- scan-5: Mongoose refuses a value -------------------------------------------------------------------------------
@pytest.mark.parametrize("status", [200, 500])
@pytest.mark.parametrize("error,firm", [
    ("CastError: Cast to ObjectId failed for value \"x\" (type string) at path \"_id\" BSONError: input must be hex", False),
    ("MongoServerError: E11000 duplicate key error collection: a.b", False),
    ("BSONError: input must be a 24 character hex string, 12 byte Uint8Array, or an integer", False),
    ("BSONError: Argument passed in must be a single String of 12 bytes or a string of 24 hex characters", False),
    ("BSONError: Argument passed in must be a string of 12 bytes or a string of 24 hex characters or an integer", False),
    ("bson.errors.InvalidId: 'x' is not a valid ObjectId, it must be a 12-byte input or a 24-character hex string", False),
    ("BSONError: Invalid regular expression", True),
    ("MongoServerError: unknown operator: $x", True), ("MongoError: $where: SyntaxError", True)])
def test_a_refused_value_is_no_nosql_injection(status, error, firm):
    item = "507f1f77bcf86cd799439011"
    base = active.Base("GET", f"http://t.example/p?q={item}", [], b"")
    hits, _, _ = scan(lambda q, b: "<p>hat</p>" if q == item else (status, json.dumps({"error": error})), ["nosqli"], base)
    assert kinds_of(hits) == ([("nosqli", "firm")] if firm else [])


# -- scan-6: a product with digit grouping --------------------------------------------------------------------------
@pytest.mark.parametrize("sep", ["", ",", ".", " ", "\u00a0", "\u202f", "'"])
def test_ssti_product_with_grouped_digits(sep):
    def page(q, b):
        m = re.search(r"\$\{(\d+)\*(\d+)\}", q)                     # only ${a*b} is evaluated
        return f"<p>{int(m[1]) * int(m[2]):,}</p>".replace(",", sep) if m else html.escape(q)
    hits, _, _ = scan(page, ["ssti"])
    assert kinds_of(hits) == [("ssti", "firm")] and hits[0][4].split(": ", 1)[1]
    assert scan(lambda q, b: html.escape(q), ["ssti"])[0] == []
    assert active._number_regex(12345678).search("12,345,678")
    assert not active._number_regex(12345678).search("12,345.678 12, 345, 678")


# -- scan-7: JSON under another Content-Type --------------------------------------------------------------------------
def _json_sql(q, body):
    try:
        return SQL_ERROR if "'" in str(json.loads(body)["name"]) else "ok"
    except (ValueError, KeyError):
        return 400, "bad json"


@pytest.mark.parametrize("ctype", ["application/json", "text/plain;charset=UTF-8", "application/x-www-form-urlencoded", ""])
def test_a_json_body_is_json_whatever_its_type_says(ctype):
    for body in (b'{"name": "hat"}', b'\xef\xbb\xbf{"name": "hat"}'):
        hits, _, _ = scan(_json_sql, ["sqli"], _post(body, ctype), kinds=("body",))
        assert [h[1] for h in hits] == ["json:name"], ctype
    one, two = (active.request_key("POST", "http://a.test/x", b, ctype) for b in (b'{"a": 1}', b'{"b": 1}'))
    assert one != two


@pytest.mark.parametrize("body,ctype,labels", [
    (b"a=1&b=2", "application/x-www-form-urlencoded", ["body:a", "body:b"]), (b"{a}=1", "text/plain", ["body:{a}"]),
    (b"[a]=1", "application/x-www-form-urlencoded", ["body:[a]"]), (b"<a>1</a>", "text/plain", ["xml:(body)"])])
def test_other_bodies_are_read_as_before(body, ctype, labels):
    assert [p.label for p in active.insertion_points(_post(body, ctype), ("body",))] == labels


# -- scan-8: a candidate still gets the time-based check -------------------------------------------------------------
def _blind_500(q, body):
    if m := re.search(r"'\|\|pg_sleep\((\d+)\)--$", q):
        return active.Resp(200, "ok", HTML, 0.01 + int(m[1]))
    return (500, "error") if q.count("'") % 2 else "ok"


def test_a_candidate_is_proven_by_the_time_check():
    hits, _, _ = scan(_blind_500, ["sqli"], time_checks=True)
    assert kinds_of(hits) == [("sqli", "tentative"), ("sqli", "firm")] and "time-based" in hits[1][4]


def test_a_proven_point_gets_no_time_check():
    values: list[str] = []
    hits, _, _ = scan(lambda q, b: values.append(q) or (SQL_ERROR if q.endswith("'") else "ok"), ["sqli"], time_checks=True)
    assert kinds_of(hits) == [("sqli", "firm")] and not [v for v in values if "sleep" in v.lower()]


# -- scan-9 (and the job list of scan-8): a surer proof replaces the candidate ---------------------------------------
@pytest.fixture
def conn():
    """The live tables, emptied before and after."""
    project.new_project()
    c = db.connect()
    passive.init(c)
    yield c
    c.close()
    project.new_project()


def _record(c, confidence, n, **extra):
    passive.record(c, {"key": "k", "type": "xss", "path": "/", "evidence": f"e{n}", "detail": f"d{n}",
                       "confidence": confidence, **extra}, {"host": "t.test", "url": f"https://t.test/{n}", "id": n}, "active")
    return tuple(c.execute("SELECT confidence, evidence, detail, url, flow_id, count, status, severity FROM issues").fetchone())


def test_a_surer_proof_replaces_the_evidence_and_never_the_other_way(conn):
    _record(conn, "tentative", 1)
    conn.execute("UPDATE issues SET status = 'false_positive'")
    firm = ("firm", "e2", "d2", "https://t.test/2", 2)
    assert _record(conn, "firm", 2) == (*firm, 2, "false_positive", "high")
    assert _record(conn, "tentative", 3) == (*firm, 3, "false_positive", "high")
    assert _record(conn, "firm", 4) == (*firm, 4, "false_positive", "high")
    assert _record(conn, "certain", 5)[:5] == ("certain", "e5", "d5", "https://t.test/5", 5)


def test_a_point_is_listed_once_when_it_is_proven_later(conn, monkeypatch):
    async def scan_request(job, base, send, report, oast_new):
        ip = active.InsertionPoint("query", "q", "")
        report("sqli", ip, "p1", "candidate", None, "tentative")
        report("sqli", ip, "p2", "time-based", None, "firm")
    monkeypatch.setattr(active, "scan_request", scan_request)
    monkeypatch.setitem(scan_routes.SCAN_PAYLOADS, "h2", [])
    job = {"id": "h2", "state": "running", "verify_tls": False, "sleep_s": 2, "requests_done": 0, "oast": [], "oast_wait": 0,
           "current": "", "found": [], "log": [], "delay_ms": 0, "requests": 0, "blocked": 0, "scope": {}}
    asyncio.run(scan_routes._run_scan(job, [(1, active.Base("GET", "http://127.0.0.1:9/c?q=", [], b""))]))
    assert job["state"] == "done" and [f["point"] for f in job["found"]] == ["query:q"], job["log"]
    assert conn.execute("SELECT confidence, evidence FROM issues").fetchone()["evidence"] == "payload: p2\ntime-based"


# -- scan-10 / 11: what is not tested is said ------------------------------------------------------------------------
def test_an_xml_body_says_what_it_is_tested_for():
    base = _post(b"<a><id>1</id></a>", "text/xml")
    for checks, line in ((["sqli", "xxe"], "for XXE only"), (["sqli"], "not tested"), (["xxe"], None)):
        _, job, _ = scan(lambda q, b: "ok", checks, base, kinds=("body",))
        assert [line in x for x in job["log"]] == ([True] if line else []), job["log"]
    _, job, _ = scan(lambda q, b: "ok", ["xxe"], _post(b'<a id="1"/>', "text/xml"), kinds=("body",))
    assert any("no element with text" in x for x in job["log"])


def test_json_values_that_are_left_out_are_counted():
    def log(doc, **more):
        body = json.dumps(doc).encode()
        return scan(lambda q, b: "ok", ["redirect"], _post(body, "application/json"), kinds=("body",), **more)[1]["log"]
    rows = [{"n": "a", "v": "b"} for _ in range(30)]
    assert any("only 50 of 60 nested JSON values" in x for x in log({"top": 1, "rows": rows}))
    assert any("only 50 of 60 nested JSON values" in x for x in log(rows))
    assert log({"top": 1, "rows": rows[:25]}) == [] and log({"a": 1}) == []
    assert log({"top": 1, "rows": rows}, points=["json:top"]) == []              # the user chose the points
    deep: object = "x"
    for _ in range(12):
        deep = {"d": deep}
    assert any("only 1 of 2 nested" in x for x in log({"a": {"b": "x"}, "deep": deep}))
    assert any("only 0 of 1 nested" in x for x in log({"id": 1, "deep": deep}))        # the whole loss is said too
    query = scan(lambda q, b: "ok", ["redirect"], _post(json.dumps({"deep": deep}).encode(), "application/json"))
    assert query[1]["log"] == []                                                 # the body was not asked for


# -- life-4: prototype pollution and a stopped engine ---------------------------------------------------------------
def test_pollution_is_reset_when_the_engine_stops():
    state, sent, polluted = {}, [], asyncio.Event()

    async def send(url, headers, body, cleanup=False):
        try:
            props = json.loads(body).get("__proto__", {})
        except ValueError:
            props = {}
        state.update(props)
        if props:
            sent.append(dict(props))
        if any(props.values()):
            polluted.set()
            await asyncio.Event().wait()                                         # its answer never comes
        return active.Resp(200, "{}", [("Content-Type", "application/json")], 0.0)

    async def run():
        job = _job(["sspp"], ("body",))
        task = asyncio.create_task(active.scan_request(job, _post(b'{"a": "b"}', "application/json"), send,
                                                       lambda *a, **k: None, lambda n: None))
        await asyncio.wait_for(polluted.wait(), 20)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(run())
    assert len(sent) == 2 and state == {"json spaces": ""}


def test_a_pollution_that_was_not_sent_is_not_reset():
    sent = []

    async def send(url, headers, body, cleanup=False):
        if b"__proto__" in body or b"prototype" in body:
            sent.append(cleanup)
            return active.Resp(None, "", [], 0.0, config.BLOCKED_REASON)
        return active.Resp(200, "{}", [("Content-Type", "application/json")], 0.0)
    asyncio.run(active.scan_request(_job(["sspp"], ("body",)), _post(b'{"a": "b"}', "application/json"), send,
                                    lambda *a, **k: None, lambda n: None))
    assert sent and not any(sent)


# -- uitraffic-0: a node of the site map ------------------------------------------------------------------------------
def _add(c, path="/", *, host="127.0.0.1", source="proxy", body=b"<html>x", headers=(), ctype="text/html", status=200,
         error=None, req_headers=(), req_body=None):
    return db.insert_flow(c, source=source, method="GET", scheme="https", host=host, port=443, path=path,
                          url=f"https://{host}{path}", http_version="HTTP/1.1", req_headers=[("Host", host), *req_headers],
                          req_body=req_body, status_code=status, reason="OK",
                          resp_headers=[("Content-Type", ctype), *headers], resp_body=body, error=error)


NODE_PATHS = ["/user", "/user?id=1", "/user/1", "/user/", "/users-admin/delete?id=7", "/User/x", "/user_x", "/a_b/1", "/aXb/1"]


@pytest.mark.parametrize("prefix,segment,want", [
    ("/user", True, ["/user", "/user?id=1", "/user/1", "/user/"]), ("/user/", True, ["/user", "/user?id=1", "/user/1", "/user/"]),
    ("/a_b", True, ["/a_b/1"]), ("/", True, NODE_PATHS), ("/a_b", False, ["/a_b/1"]),
    ("/user", False, [p for p in NODE_PATHS if p.lower().startswith("/user")])])
def test_a_site_map_node_is_not_its_siblings(conn, prefix, segment, want):
    for p in NODE_PATHS:
        _add(conn, p)
    rows = db.list_flows(conn, host="127.0.0.1", path_prefix=prefix, path_segment=segment)
    assert sorted(r["path"] for r in rows) == sorted(want)
    body = scan_routes.ScanIn(host="127.0.0.1", path_prefix=prefix, path_segment=segment)
    got = {urlsplit(b.url).path for _, b in scan_routes._scan_bases(conn, body)}
    assert got == {urlsplit(p).path for p in want}
    sel = authz_routes.authz_selection(conn, [], "127.0.0.1", prefix, False, 50, False, path_segment=segment)
    assert {urlsplit(b.url).path for _, b in sel["selected"]} == got


def test_the_reason_of_an_empty_node_is_its_own(conn):
    _add(conn, "/users-admin", source="intruder")
    for segment, text in ((False, "tool traffic"), (True, "no request for this host and path")):
        body = scan_routes.ScanIn(host="127.0.0.1", path_prefix="/user", path_segment=segment)
        assert text in scan_routes.nothing_to_scan(conn, body).detail_en


def test_the_agent_policy_judges_the_selection_the_engine_sends(conn, scan_scope):
    from blackwall.agentpolicy import authz_plan
    for p in ("/user/1", "/users-admin/delete"):
        _add(conn, p)
    for segment, want in ((True, ["/user/1"]), (False, ["/user/1", "/users-admin/delete"])):
        _, flows = authz_plan._authz_flows({"host": "127.0.0.1", "path_prefix": "/user", "path_segment": segment}, 50)
        assert sorted(urlsplit(b.url).path for _, b in flows) == want


def test_the_site_map_sends_a_node_not_a_prefix():
    out = _page("""tg.host = "h.test"; tg.sel = "/user"; tg.nodes = [];
      $("#tg-scan").onclick(); await tgShowNode({ path: "/user" }); $("#az-target").value = "node"; await $("#az-start").onclick();
      done(["/api/scan", "/api/authz"].map((u) => { const c = calls.find((x) => x.method === "POST" && x.url === u); return [c.body.path_prefix, c.body.path_segment]; })
        .concat([calls.some((c) => c.url.includes("/api/flows") && c.url.includes("path_segment=true"))]));""")
    assert out == [["/user", True], ["/user", True], True]


# -- passive checks ------------------------------------------------------------------------------------------------------
def _flow(body="", *, url="https://t.test/p", ctype="text/html", headers=(), req_headers=(), req_body=None, status=200,
          source="proxy"):
    sp = urlsplit(url)
    return {"id": 1, "url": url, "scheme": sp.scheme, "host": sp.hostname, "path": sp.path + (f"?{sp.query}" if sp.query else ""),
            "method": "GET", "source": source, "req_headers": list(req_headers), "req_body": req_body, "status_code": status,
            "resp_headers": [("Content-Type", ctype)] * bool(ctype) + list(headers), "resp_text": body}


def _found(f, *types):
    return [i for i in passive.check_flow(f) if i["type"] in types]


def _too_deep(*a, **k):
    raise RecursionError("too deep")


def test_deeply_nested_json_stops_neither_coverage_nor_the_checks(conn, monkeypatch):
    json_type = ("Content-Type", "application/json")
    _add(conn, "/deep", source="repeater", req_headers=[json_type], req_body=b"[[1]]")
    f = _flow("Traceback (most recent call last)", req_headers=[json_type], req_body=b"[[1]]")
    # the depth that is too much depends on the Python version and the stack
    monkeypatch.setattr(coverage, "json", type("J", (), {"loads": staticmethod(
        lambda s: _too_deep() if s == "[[1]]" else json.loads(s))}))
    assert coverage.build(conn, host="127.0.0.1")["endpoints"][0]["tested"] == {"manual": 1}
    monkeypatch.setattr(passive, "json", type("J", (), {"loads": staticmethod(_too_deep)}))
    assert _found(f, "stack-trace")


@pytest.fixture
def quiet_passive(monkeypatch):
    """The engine's own passive loop does nothing, the test calls the scanner itself."""
    monkeypatch.setattr(passive, "scan_new", lambda *a, **k: 0)


def test_rescan_keeps_what_it_cannot_bring_back(api, conn, monkeypatch):
    real = passive.scan_new
    monkeypatch.setattr(passive, "scan_new", lambda *a, **k: 0)
    _add(conn, "/a")
    real(conn)
    _record(conn, "firm", 1)
    conn.execute("UPDATE issues SET status = 'false_positive' WHERE type = 'csp-missing'")
    before = {r["type"]: r["status"] for r in conn.execute("SELECT type, status FROM issues")}
    assert {"xss", "csp-missing", "clickjacking"} <= set(before)
    config.update(lambda d: dict(d, scanner={**d["scanner"], "passive": False}))
    r = api.delete("/api/issues?rescan=true", headers={"Accept-Language": "en"})
    assert r.status_code == 409 and "off" in r.json()["detail"]
    assert conn.execute("SELECT COUNT(*) FROM issues").fetchone()[0] == len(before)
    config.update(lambda d: dict(d, scanner={**d["scanner"], "passive": True}))
    assert api.delete("/api/issues?rescan=true").json() == {"deleted": len(before) - 2}
    assert {r["type"] for r in conn.execute("SELECT type FROM issues")} == {"xss", "csp-missing"}
    real(conn)
    rows = {r["type"]: (r["status"], r["count"]) for r in conn.execute("SELECT type, status, count FROM issues")}
    assert {k: v[0] for k, v in rows.items()} == before and set(rows.values()) == {("open", 1), ("false_positive", 1)}
    assert api.delete("/api/issues").json() == {"deleted": len(before)}          # without a rescan: everything


def test_a_refused_rescan_is_shown():
    out = _page("""engine = (m) => m === "DELETE" ? [409, { detail: "Passive scanning is off" }] : undefined;
      await $("#is-rescan").onclick(); const said = dialogs.join();
      engine = (m, u) => u.startsWith("/api/issues") ? { issues: [], counts: {}, passive: false, scanned_upto: 0, last_flow: 19 } : undefined;
      await issLoad(); done([said, $("#is-progress").textContent]);""")
    assert out == ["Passive scanning is off", "passive scan is off (0/19 flows scanned)"]


def _jwt(alg):
    return ".".join(base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
                    for d in ({"alg": alg}, {"sub": "admin"})) + "."


@pytest.mark.parametrize("source,status,want", [
    ("proxy", 200, (None, None)), ("proxy", 401, None), ("proxy", 403, None), ("repeater", 401, None),
    ("repeater", 200, ("low", "tentative")), ("proof", 302, ("low", "tentative"))])
def test_a_refused_or_forged_unsigned_token_is_not_in_use(source, status, want):
    f = _flow("x", source=source, status=status, req_headers=[("Authorization", "Bearer " + _jwt("none"))])
    got = _found(f, "jwt-none")
    assert [(i.get("severity"), i.get("confidence")) for i in got] == ([want] if want else [])


def test_a_forged_token_does_not_hide_a_real_one(conn):
    token = [("Authorization", "Bearer " + _jwt("none"))]
    _add(conn, "/a", source="repeater", req_headers=token)
    _add(conn, "/b", req_headers=token)
    passive.scan_new(conn)
    rows = conn.execute("SELECT severity, confidence FROM issues WHERE type = 'jwt-none' ORDER BY id").fetchall()
    assert [tuple(r) for r in rows] == [("low", "tentative"), ("high", "firm")]


KEY = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"      # the shape of a key, not one


@pytest.mark.parametrize("text,leak", [
    ("-----BEGIN RSA PRIVATE KEY-----\n" + KEY + "\n", True), ("-----BEGIN PRIVATE KEY-----\r\n" + KEY, True),
    (json.dumps({"k": "-----BEGIN PRIVATE KEY-----\n" + KEY}), True),
    (json.dumps(json.dumps({"k": "-----BEGIN PRIVATE KEY-----\n" + KEY})), True),
    ("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES", True),
    ('k = "-----BEGIN PRIVATE KEY-----\\n" +\n  "' + KEY + '"', True),
    ('function pem(k){return "-----BEGIN RSA PRIVATE KEY-----\\n"+k+"\\n-----END RSA PRIVATE KEY-----"}', False),
    ("s.replace('-----BEGIN PRIVATE KEY-----', '')", False)])
def test_a_pem_header_without_a_key_is_no_secret(text, leak):
    assert bool(_found(_flow(text, ctype="application/javascript"), "secret-in-response")) == leak


@pytest.mark.parametrize("url,form,want", [
    ("http://t.test/login", '<form action="https://sso.example/login">@</form>', "password-form-http"),
    ("http://t.test/login", "<form action=https://sso.example/login>@</form>", "password-form-http"),
    ("http://t.test/login", '<base href="https://t.test/"><form action="login">@</form>', "password-form-http"),
    ("http://t.test/login", "<form>@</form>", "cleartext-password"),
    ("http://t.test/login", '<form action="/login">@</form>', "cleartext-password"),
    ("http://t.test/login", '<form action="//t.test/login">@</form>', "cleartext-password"),
    ("http://t.test/login", '<form action="javascript:send()">@</form>', "cleartext-password"),
    ("http://t.test/login", '<form action="http://[::1/">@</form>', "cleartext-password"),
    ("https://t.test/login", '<form action="http://t.test/login">@</form>', "cleartext-password"),
    ("https://t.test/login", "<form action=http://t.test/login>@</form>", "cleartext-password"),
    ("https://t.test/login", '<form action="/login">@<button formaction="http://t.test/x">go</button></form>', "cleartext-password"),
    ("https://t.test/login", '<base href="http://t.test/"><form action="login">@</form>', "cleartext-password"),
    ("https://t.test/login", '<form action="/login">@</form>', None), ("https://t.test/login", "<form>@</form>", None),
    # "action" in another value, in a script or in a comment is no target
    *[("http://t.test/login", f'<form action="https://sso.example/login">@{x}</form>', "password-form-http") for x in (
        '<a href="/index.php?action=forgot">Forgot?</a>', '<input type=hidden name=next value="/?action=home">',
        '<input type=hidden name=next value="/? formaction=/x">', '<a formaction="/x">a</a>',
        '<script>var action = "login"; b = "<button formaction=/x>";</script>', '<!-- <button formaction="/x"> -->')],
    ("http://t.test/login", '<form onsubmit="this.action=\'/x\'" action="https://t/x">@</form>', "password-form-http"),
    ("http://t.test/login", '<form onsubmit="return n > 0" data-x="a action=/x" action="https://t/x">@</form>', "password-form-http"),
    ("http://t.test/login", '<form action="https&#x3a;&#x2f;&#x2f;sso.example/x">@</form>', "password-form-http"),
    ("http://t.test/login", '<form action="https://t/x">@<!-- a --><input type=submit formaction="/x"></form>', "cleartext-password"),
    ("https://t.test/login", '<!-- <base href="http://dev/"> --><form action="/x">@</form>', None),
    ("https://t.test/login", '<!-- a --><base target=_top><base href="http://dev/"><form action="/x">@</form>', "cleartext-password")])
def test_a_password_goes_where_the_form_sends_it(url, form, want):
    f = _flow("<html>" + form.replace("@", "<input type=password name=p>"), url=url)
    assert [i["type"] for i in _found(f, "cleartext-password", "password-form-http")] == ([want] if want else [])


@pytest.mark.parametrize("source,error,tested", [
    ("repeater", "ConnectError: [Errno 111] Connection refused", False), ("proof", "ConnectTimeout: ", False),
    ("repeater", "ConnectionRefusedError: [Errno 111] x", False), ("repeater", "gaierror: [Errno -2] x", False),
    ("repeater", "OSError: [Errno 113] No route to host", False),
    ("repeater", "ReadTimeout: ", True), ("repeater", "no response (connection closed or timed out)", True),
    ("repeater", "RemoteProtocolError: Server disconnected", True), ("repeater", "TimeoutError: timed out", True)])
def test_a_request_that_was_never_sent_is_no_test(conn, source, error, tested):
    _add(conn, "/admin", source=source, status=None, body=None, error=error)
    out = coverage.build(conn, host="127.0.0.1", untested_only=True)
    assert out["summary"]["tested"] == int(tested) and [r["path"] for r in out["endpoints"]] == ([] if tested else ["/admin"])


@pytest.mark.parametrize("connects", [False, True])
def test_a_connect_timeout_of_a_verbatim_send_is_no_test(api, conn, scan_scope, monkeypatch, connects):
    class Stuck:                                     # connected, but it takes no byte: something may have been sent
        settimeout = setsockopt = lambda *a: None
        close = lambda self: None

        def sendall(self, data):
            raise TimeoutError("timed out")

    def dial(*a):
        if connects:
            return Stuck()
        raise TimeoutError("timed out")
    monkeypatch.setattr(raw, "_dial", dial)
    r = api.post("/api/repeater/send", json={"raw": "GET /slow HTTP/1.1\nHost: 127.0.0.1\nHost: b\n\n",
                                             "target": "http://127.0.0.1:9"})
    assert r.status_code == 200 and r.json()["error"] == ("TimeoutError: timed out" if connects else "ConnectTimeout: timed out")
    assert coverage.build(conn, host="127.0.0.1")["summary"]["tested"] == int(connects)


def test_reading_tags_is_linear():
    t = time.process_time()
    for text in ("<a x='", "<a x=\"' ", "<!--", "<script>", "<a " + " " * 50, "<button formaction=x>", "<a =", "<a x = "):
        page = "<form><input type=password>" + text * 20_000 + "</form>"
        passive.check_flow(_flow("<html>" + page, url="http://t.test/"))
    assert time.process_time() - t < 6.0


@pytest.mark.parametrize("ctype,xss", [
    ("text/html", True), ("application/xhtml+xml", True), ("image/svg+xml", True), ("text/xml; charset=utf-8", True), ("", True),
    ("application/javascript", True), ("application/json", False), ("application/problem+json", False), ("text/plain", False)])
def test_an_echo_in_json_is_not_xss(ctype, xss):
    f = _flow('{"q": "O\'Brien"}', url="https://t.test/api?q=O%27Brien", ctype=ctype)
    assert [i["type"] for i in _found(f, "reflected-xss", "reflected-input")] == ["reflected-xss" if xss else "reflected-input"]


def test_a_mislabelled_page_is_still_a_page():
    f = _flow("<!doctype html><p>O'Brien", url="https://t.test/api?q=O%27Brien", ctype="application/json")
    assert _found(f, "reflected-xss")


def test_a_secret_behind_the_sample_is_found():
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    assert _found(_flow("x " * 300_000 + key, ctype="application/javascript"), "secret-in-response")
    assert not _found(_flow("x " * 300_000 + key[:-1], ctype="application/javascript"), "secret-in-response")


def _checked(c, body, ctype, path="/"):
    row = c.execute("SELECT * FROM flows WHERE id = ?", (_add(c, path, body=body, ctype=ctype),)).fetchone()
    return passive.flow_for_check(row)


@pytest.mark.parametrize("charset", ["windows-1254", "iso-8859-9", "utf-8"])
def test_a_page_is_read_in_its_charset(conn, charset):
    path = "/ara?q=" + quote("şapka<b>", encoding=charset)
    f = _checked(conn, "<p>şapka<b></p>".encode(charset), f"text/html; charset={charset}", path)
    assert [i["evidence"] for i in _found(f, "reflected-xss")] == ["q=şapka<b>"]
    safe = _checked(conn, "<p>şapka&lt;b&gt;</p>".encode(charset), f"text/html; charset={charset}", path)
    assert not _found(safe, "reflected-xss")


@pytest.mark.parametrize("ctype,raw", [
    ("text/html; charset=utf-16le", lambda s: s.encode("utf-16le")), ("text/html; charset=UTF-16", lambda s: s.encode("utf-16")),
    ("text/html", lambda s: b"\xfe\xff" + s.encode("utf-16be")), ("text/html; charset=utf-16", lambda s: s.encode())])
def test_a_utf16_page_is_checked(conn, ctype, raw):
    f = _checked(conn, raw("<html>Traceback (most recent call last) " + "AKIA" + "ABCDEFGHIJKLMNOP"), ctype)
    assert len(_found(f, "stack-trace", "secret-in-response")) == 2


@pytest.mark.parametrize("name", ["hex", "zlib", "undefined", "idna", "no-such", "utf-16", "shift_jis", ""])
def test_a_charset_that_cannot_read_the_page_falls_back(conn, name):
    assert _checked(conn, b"caf\xe9\xff", f"text/html; charset={name}")["resp_text"] == "caf\xe9\xff"


def test_a_comment_that_changes_on_every_load_is_one_issue():
    def keys(*comments):
        return {i["key"] for c in comments for i in _found(_flow(f"<html><!--{c}-->"), "interesting-comment")}
    for same in (["debug: page generated in 0.00011 s", "debug: page generated in 12.5 s"],
                 ["debug at 2026-12-24 10:11:12", "debug at 2026-12-25 1:02:03"],
                 ["debug req 3f2a9c1be0", "debug req 77aa01cdef"],
                 ["debug id 0b7e3f7e-4a4b-4d0e-9e1a-aaaaaaaaaaaa", "debug id ffffffff-1a2b-4c3d-8e9f-0123456789ab"],
                 ["token aB3xY9kLmN0pQrStUvWxYz12", "token ZZ9plural-Zalpha_77qwErTyUi"]):
        assert len(keys(*same)) == 1, same
    assert len(keys("TODO remove admin", "TODO remove debug", "admin panel at /admin/secret-panel-for-staff-members",
                    "admin panel at /admin/other-panel-for-staff-members")) == 4
    [i] = _found(_flow("<html><!-- debug 17 -->"), "interesting-comment")
    assert "debug 17" in i["evidence"]


@pytest.mark.parametrize("headers,framed", [
    ([], True), ([("X-Frame-Options", "ALLOWALL")], True), ([("X-Frame-Options", "ALLOW-FROM https://b.test")], True),
    ([("X-Frame-Options", "sameorigin")], False), ([("X-Frame-Options", "DENY"), ("X-Frame-Options", "DENY")], False),
    ([("X-Frame-Options", "DENY, SAMEORIGIN")], False), ([("Content-Security-Policy", "frame-ancestors *")], True),
    ([("Content-Security-Policy", "frame-ancestors https:")], True), ([("Content-Security-Policy", "frame-ancestors")], False),
    ([("Content-Security-Policy", "frame-ancestors 'self' https://a.test")], False),
    ([("Content-Security-Policy", "frame-ancestors *"), ("X-Frame-Options", "DENY")], True),
    ([("Content-Security-Policy", "frame-ancestors *"), ("Content-Security-Policy", "frame-ancestors 'none'")], False),
    ([("Content-Security-Policy", "img-src *, frame-ancestors 'none'")], False),
    ([("Content-Security-Policy", "img-src *"), ("X-Frame-Options", "DENY")], False)])
def test_a_frame_header_counts_only_when_it_works(headers, framed):
    assert bool(_found(_flow("<html>", headers=headers), "clickjacking")) == framed


@pytest.mark.parametrize("value,on", [("max-age=31536000; includeSubDomains", True), ('includeSubDomains; Max-Age="600"', True),
                                      ("max-age=0", False), ("max-age=0; includeSubDomains", False), ("includeSubDomains", False)])
def test_hsts_counts_only_when_it_is_on(value, on):
    [i] = _found(_flow("<html>", headers=[("Strict-Transport-Security", value)]), "hsts-missing") or [None]
    assert (i is None) == on and (on or value in i["evidence"])


def test_clear_deletes_the_findings_and_does_not_scan_again():
    out = _page("""let sure = false; const asked = []; global.confirm = (m) => { asked.push(m); return sure; };
      const sent = () => calls.filter((c) => c.method === "DELETE").map((c) => c.url);
      await $("#is-clear").onclick(); const no = sent(); sure = true; iss.sel = 1; $("#is-detail").hidden = false;
      await $("#is-clear").onclick(); done([no, sent(), iss.sel, $("#is-detail").hidden, asked[0]]);""")
    assert out[:4] == [[], ["/api/issues"], None, True] and "not scanned again" in out[4]


def test_cleared_findings_stay_away_until_new_traffic(api, conn, monkeypatch):
    real = passive.scan_new
    monkeypatch.setattr(passive, "scan_new", lambda *a, **k: 0)
    _add(conn, "/a")
    assert real(conn) == 1 and api.get("/api/issues").json()["issues"]
    assert api.delete("/api/issues").status_code == 200
    assert real(conn) == 0 and api.get("/api/issues?include_fp=true").json()["issues"] == []
    _add(conn, "/b")
    assert real(conn) == 1 and {i["count"] for i in api.get("/api/issues").json()["issues"]} == {1}      # counted from here
