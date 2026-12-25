"""The scanners (active, passive, Param Miner): regressions of the third bug hunt. Every detection that was added stands
next to a safe page on which it must stay silent."""
from __future__ import annotations

import asyncio
import base64
import html
import itertools
import json
import re
import sqlite3
import time
from email.utils import formatdate
from urllib.parse import parse_qs, parse_qsl, unquote, urlsplit
from xml.parsers import expat

import pytest

from blackwall import active, db, paramminer, passive
from blackwall.web import scan_routes
from test_hunt2_scan import HTML, PASSWD, _job, _post, kinds_of, scan


# -- XSS -------------------------------------------------------------------------------------------------------
def _js(escape):
    return lambda q, body: f"<html><script>var a='{escape(q).replace('<', '&lt;')}';</script></html>"


def test_xss_in_a_js_string_that_escapes_the_quote_but_not_the_backslash():
    hits, _, _ = scan(_js(lambda q: q.replace("'", "\\'")), ["xss"])
    assert kinds_of(hits) == [("xss", "firm")] and "\\'-" in hits[0][3]
    for safe in (lambda q: q.replace("\\", "\\\\").replace("'", "\\'"), lambda q: json.dumps(q)[1:-1].replace("'", "\\u0027"),
                 lambda q: q.replace("'", "").replace("\\", "")):
        assert scan(_js(safe), ["xss"])[0] == []


@pytest.mark.parametrize("page", ["<p>{}</p>", '<input value="{}">', "<script>var a='{}';</script>", '<a href="{}">x</a>',
                                  "<textarea>{}</textarea>"])
def test_xss_in_a_page_that_prints_capitals(page):
    assert kinds_of(scan(lambda q, b: page.format(q.upper()), ["xss"])[0]) == [("xss", "firm")]
    if "href" not in page and "script" not in page:
        assert scan(lambda q, b: page.format(html.escape(q.upper())), ["xss"])[0] == []


# -- SQL injection inside LIKE '%value%' -----------------------------------------------------------------------
def _shop(query, params):
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE p (name TEXT)")
    con.executemany("INSERT INTO p VALUES (?)", [("red hat",), ("hat 1",), ("shoe",)])

    def page(q, body):
        try:
            rows = con.execute(query.replace("{}", q), params(q)).fetchall()
        except sqlite3.Error:
            rows = []
        return "<ul>" + "".join(f"<li>{r[0]}</li>" for r in rows) + "</ul>"
    return page


def test_sql_injection_inside_like_is_found_without_an_error_text():
    for query in ("SELECT name FROM p WHERE name LIKE '%{}%'", "SELECT name FROM p WHERE (name LIKE '%{}%' OR name LIKE '%{}%')"):
        hits, _, _ = scan(_shop(query, lambda q: ()), ["sqli"])
        assert kinds_of(hits) == [("sqli", "firm")] and "LIKE" in hits[0][3]
    page = _shop("SELECT name FROM p WHERE name LIKE ?", lambda q: (f"%{q}%",))
    assert scan(page, ["sqli"])[0] == []


def test_the_like_probe_costs_a_safe_page_at_most_one_request():
    def count(page):
        sent = []
        scan(lambda q, b: (sent.append(q), page(q))[1], ["sqli"])
        return sum("LIKE" in q for q in sent)
    assert count(lambda q: "the same page") == 0 and count(lambda q: f"{len(q)} hits") == 1


# -- OS command injection inside single quotes -------------------------------------------------------------------
_CLOSED = re.compile(r"'\s*(?:[;|]|&&?)\s*(.*)", re.S)


def test_command_injection_inside_single_quotes():
    def page(q, body):                    # sh -c "echo '<q>'"
        m = _CLOSED.search(q)
        calc = re.match(r"echo \$\(\((\d+)\*(\d+)\)\)", m[1]) if m else None
        return f"host {int(calc[1]) * int(calc[2])}" if calc else "host " + q
    hits, _, _ = scan(page, ["cmdi"])
    assert kinds_of(hits) == [("cmdi", "firm")]
    assert scan(lambda q, b: "host " + q, ["cmdi"])[0] == []          # quoted for the shell: printed as it is


def test_blind_command_injection_inside_single_quotes():
    ip = active.InsertionPoint("query", "q", "a", 0)
    for vulnerable in (True, False):
        hits = []

        async def send(url, headers, body):
            q = parse_qs(urlsplit(url).query)["q"][0]
            m = _CLOSED.search(q) if vulnerable else None
            slept = re.match(r"sleep (\d+)", m[1]) if m else None
            return active.Resp(200, "ok", HTML, float(slept[1]) if slept else 0.01)
        ctx = active.Ctx(base=active.Base("GET", "http://t.example/p?q=a", [], b""), send=send, sleep_s=4, stable=True,
                         report=lambda *a: hits.append(a), oast_new=lambda n: None, baseline=active.Resp(200, "ok", HTML, 0.01))
        asyncio.run(active.check_cmdi_time(ctx, ip))
        assert len(hits) == vulnerable
        sent = []
        ctx.oast_new = lambda n: "x.oast.test"
        ctx.send = lambda url, h, b: (sent.append(unquote(url)), send(url, h, b))[1]
        asyncio.run(active.check_cmdi(ctx, ip))
        assert any(re.search(r"'\s*[;|&]\s*nslookup x\.oast\.test", u) for u in sent)


# -- JSON values, CRLF, XXE --------------------------------------------------------------------------------------
@pytest.mark.parametrize("value", [None, True, False])
def test_null_and_boolean_json_values_are_tested(value):
    base = _post(json.dumps({"id": 5, "note": value}).encode(), "application/json")
    assert [(p.label, p.value) for p in active.insertion_points(base, ("body",))] == [
        ("json:id", "5"), ("json:note", json.dumps(value))]
    note = lambda body: str(json.loads(body)["note"])      # noqa: E731
    assert kinds_of(scan(lambda q, b: f"<p>{note(b)}</p>", ["xss"], base, insertion_points=["body"])[0]) == [("xss", "firm")]
    assert scan(lambda q, b: f"<p>{html.escape(note(b))}</p>", ["xss"], base, insertion_points=["body"])[0] == []
    cookie = active.Base("GET", "http://t.example/", [("Cookie", "s=" + json.dumps({"a": value}))], b"")
    nested = [p for p in active.insertion_points(cookie, ("cookie", "nested")) if p.layers]
    assert [p.value for p in nested] == [json.dumps(value)]
    assert json.loads(active.build(cookie, nested[0], "x")[1][0][1][2:]) == {"a": "x"}


_MP = b'--zz\r\nContent-Disposition: form-data; name="lang"\r\n\r\nen\r\n--zz--\r\n'


@pytest.mark.parametrize("base,read", [
    (_post(b'{"lang":"en"}', "application/json"), lambda q, b: json.loads(b)["lang"]),
    (_post(_MP, "multipart/form-data; boundary=zz"), lambda q, b: b.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--zz", 1)[0].decode()),
    (active.Base("GET", "http://t.example/p?q=" + base64.b64encode(b"lang=en 1").decode(), [], b""),
     lambda q, b: base64.b64decode(q).decode()),
], ids=["json", "multipart", "base64"])
def test_crlf_in_a_value_that_is_not_url_decoded(base, read):
    def page(clean):
        def answer(q, body):
            try:
                value = read(q, body)
            except ValueError:
                return "bad request"
            lines = ("Content-Language: " + (re.sub(r"[\r\n]", "", value) if clean else value)).splitlines()
            return active.Resp(200, "ok", HTML + [tuple(x.split(": ", 1)) for x in lines if ": " in x], 0.01)
        return answer
    kinds = {"insertion_points": ["query", "body", "nested"]}
    assert ("crlf", "firm") in kinds_of(scan(page(False), ["crlf"], base, **kinds)[0])
    assert scan(page(True), ["crlf"], base, **kinds)[0] == []


def test_crlf_in_a_part_of_a_cookie_still_uses_the_percent_forms():
    hits = []

    async def send(url, headers, body):                       # the cookie is <language>|<theme>, each part URL-encoded
        lines = ("Content-Language: " + unquote(dict(headers)["Cookie"][2:].split("|")[0])).splitlines()
        return active.Resp(200, "ok", HTML + [tuple(x.split(": ", 1)) for x in lines if ": " in x], 0.01)
    base = active.Base("GET", "http://t.example/", [("Cookie", "s=en|dark")], b"")
    point = next(p for p in active.insertion_points(base, ("cookie", "nested")) if p.layers and p.value == "en")
    ctx = active.Ctx(base=base, send=send, baseline=active.Resp(200, "ok", HTML, 0.01), stable=True,
                     report=lambda *a: hits.append(a), oast_new=lambda n: None)
    asyncio.run(active.check_crlf(ctx, point))
    assert [(h[0], h[-1]) for h in hits] == [("crlf", "firm")]


def _xml_page(resolve):
    def page(q, body):
        out, parser = [], expat.ParserCreate()
        parser.CharacterDataHandler = out.append
        parser.ExternalEntityRefHandler = lambda ctx, b, system, public: out.append(PASSWD if resolve else "") or 1
        try:
            parser.Parse(body, True)
        except expat.ExpatError as exc:
            return 400, str(exc)
        return "".join(out)
    return page


@pytest.mark.parametrize("xml", ["<r><id> 5 </id></r>", "<r><id>\n   5\n</id></r>", "<r><id><![CDATA[5]]></id></r>",
                                 "<r><id>\n<![CDATA[a > <b>5</b>]]>\n</id></r>", "<r><id>5</id></r>"])
def test_xxe_in_text_with_spaces_or_cdata(xml):
    base = _post(xml.encode(), "text/xml")
    hits, job, _ = scan(_xml_page(True), ["xxe"], base, insertion_points=["body"])
    assert kinds_of(hits) == [("xxe", "firm")] and not [x for x in job["log"] if "no element" in x]
    assert scan(_xml_page(False), ["xxe"], base, insertion_points=["body"])[0] == []


def test_an_xml_body_without_text_is_still_named_and_hostile_ones_are_read_in_linear_time():
    for xml in (b"<r>\n <a/>\n <b><![CDATA[ ]]></b></r>", b"<r>" + b"<![CDATA[" * 40_000, b"<r>" + b">  \n" * 40_000):
        started = time.process_time()
        _, job, _ = scan(lambda q, b: "ok", ["xxe"], _post(xml, "text/xml"), insertion_points=["body"])
        assert [x for x in job["log"] if "no element with text" in x] and time.process_time() - started < 5


# -- what a job says about itself ---------------------------------------------------------------------------------
def test_no_payload_with_a_nul_goes_into_a_cookie():
    sent = []

    async def send(url, headers, body, cleanup=False):
        sent.append(url + "".join(v for _k, v in headers))
        return active.Resp(200, "ok", HTML, 0.01)
    base = active.Base("GET", "http://t.example/p?q=1", [("Cookie", "s=abc; t=user:one")], b"")
    job = _job(["traversal"], ["cookie", "query", "nested"])
    asyncio.run(active.scan_request(job, base, send, lambda *a: None, lambda n: None))
    assert not [s for s in sent if "\0" in s]
    assert [s for s in sent if "p?q=" in s and "passwd%00.png" in s.split("s=abc")[0]]        # the query still gets it


def test_a_cancelled_scan_counts_only_what_it_finished(monkeypatch):
    job = _job(["traversal"], delay_ms=0, id="j", oast=[], verify_tls=False, requests=0, requests_done=0, found=[], blocked=0,
               scope={"scope_enabled": True, "allowed_hosts": ["t.example"], "excluded_hosts": []})
    n = itertools.count(1)

    async def send_async(client, **kw):
        if next(n) == 14:                       # in the second of the three points
            job["state"] = "cancelled"
        req = scan_routes.httpx.Request(kw["method"], kw["url"])
        return scan_routes.httpx.Response(200, text="ok", request=req), req, b"", 0
    monkeypatch.setattr(scan_routes.session, "send_async", send_async)
    asyncio.run(scan_routes._run_scan(job, [(None, active.Base("GET", "http://t.example/p?a=1&b=2&c=3", [], b""))] * 2))
    assert (job["state"], job["points_done"], job["points_total"], job["requests_done"]) == ("cancelled", 1, 3, 0)


def test_a_host_scan_counts_the_requests_it_merged(monkeypatch):
    monkeypatch.setattr(scan_routes.config, "host_in_strict_scope", lambda h, *a: h == "merge.example")
    conn = db.connect()
    db.init_db()
    ids = [db.insert_flow(conn, source="proxy", method="GET", scheme="https", host="merge.example", port=443, path=path, http_version="HTTP/1.1",
                          url="https://merge.example" + path, req_headers=[], req_body=b"")
           for path in ("/ajax?action=search&id=5", "/ajax?action=list&id=5", "/ajax?action=list&id=5", "/other")]
    try:
        info: dict = {}
        bases = scan_routes._scan_bases(conn, scan_routes.ScanIn(host="merge.example"), info)
        cut, log = scan_routes.selection_cut(info)
        assert len(bases) == 2 and cut == {"merged_duplicates": 1} and "not tested on their own" in log[0]
        info = {}                                # the same request twice leaves nothing out
        scan_routes._scan_bases(conn, scan_routes.ScanIn(host="merge.example", path_prefix="/other"), info)
        assert info == {}
    finally:
        conn.execute(f"DELETE FROM flows WHERE id IN ({','.join('?' * len(ids))})", ids)
        conn.close()


# -- passive ------------------------------------------------------------------------------------------------------
def _passive(prefix, body="", headers=(), **flow):
    f = {"url": "https://a.example/", "scheme": "https", "host": "a.example", "path": "/", "method": "GET", "req_headers": [],
         "req_body": b"", "status_code": 200, "resp_headers": [["Content-Type", "text/html"], *headers],
         "resp_text": "<html>" + body, "id": 1, "source": "proxy", **flow}
    return [i for i in passive.check_flow(f) if i["type"].startswith(prefix)]


@pytest.mark.parametrize("attrs,deleted", [
    ("expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/", True), ("Expires=Thu, 01 Jan 1970 00:00:00 GMT", True),
    ("expires=Mon, 01 Jan 1990 00:00:00 GMT", True), ("Max-Age=-1", True), ("Max-Age=0", True), ("max-age = 0", True),
    ("Max-Age=3600", False), ("Max-Age=0; Max-Age=60", False), ("Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT", False),
    ("Expires=Thu, 01 Jan 2099 00:00:00 GMT", False), ("Expires=0", False), ("Expires=-1", False), ("Max-Age=0x", False),
    ("Expires=Thu, 99 Foo 1970 99:99:99 GMT", False), ("Path=/", False)])
def test_a_cookie_that_is_deleted_has_no_flags_to_miss(attrs, deleted):
    assert bool(_passive("cookie-", headers=[["Set-Cookie", "session=x; " + attrs]])) is not deleted


def test_a_cookie_that_has_expired_since_it_was_captured_was_no_deletion():
    then = time.time() - 90 * 86400
    cookie = ["Set-Cookie", f"session=x; Expires={formatdate(then + 3600, usegmt=True)}"]
    assert _passive("cookie-", headers=[cookie], created_at=then)
    assert _passive("cookie-", headers=[cookie, ["Date", formatdate(then, usegmt=True)]])


@pytest.mark.parametrize("tag,mixed", [
    ('<script data-src="http://x/a.js" src="/a.js"></script>', False), ("<script src=http://x/a.js></script>", True),
    ('<iframe src="http://x/a"></iframe>', True), ("<SCRIPT SRC='HTTP://x/a.js'></SCRIPT>", True),
    ('<script src="https://x/a.js"></script><a href="http://x/">x</a>', False), ('<!-- <script src="http://x/a.js"> -->', False),
    ('<link title="a > b" rel=stylesheet href=http://x/a.css>', True), ('<link rel=canonical href=http://x/>', False),
    ("<script>var t = '<iframe src=\"http://x/a\">'</script>", False)])
def test_mixed_content_reads_the_attributes_a_browser_reads(tag, mixed):
    assert bool(_passive("mixed-content", tag)) is mixed


def test_mixed_content_names_the_tag_and_reads_hostile_pages_in_linear_time():
    def evidence(body):
        return [i["evidence"] for i in _passive("mixed-content", body)]
    assert "<script defer src=\"http://x/a.js" in evidence('<script defer src="http://x/a.js"></script>')[0]
    assert '<script src="http://x/a.js' in evidence('<a href="http://x/a.js">x</a><script id="a>b" src="http://x/a.js"></script>')[0]
    for body in ("src=" + " " * 200_000, '<script id=">" src="http://x/a.js"></script>' + "<script " * 50_000):
        started = time.process_time()
        passive._mixed_content(body)
        assert time.process_time() - started < 3


# -- Param Miner --------------------------------------------------------------------------------------------------
BIG = "".join(f"<li>Product {i} costs {i * 7} euro</li>" for i in range(150))


def _mine(page, params=True, headers=True, **job):
    """``page(query pairs, headers)`` -> text. Returns (findings, job, number of requests)."""
    j = {"state": "running", "params": params, "headers": headers, "total": 0, "done": 0, "log": [], "extra_params": [],
         "batch": 30, **job}
    found, n = [], itertools.count(1)

    async def send(url, hdrs, body):
        j["n"] = next(n)
        return active.Resp(200, page(dict(parse_qsl(urlsplit(url).query)), {k.lower(): v for k, v in hdrs}), HTML, 0.01)
    asyncio.run(paramminer.mine(j, active.Base("GET", "http://t.example/p?a=1", [], b""), send,
                                lambda kind, point, *a: found.append((kind, point))))
    return found, j, j["n"]


def test_a_small_change_on_a_large_page_is_found():
    found, job, _ = _mine(lambda q, h: BIG + "<a href='/admin'>Admin</a>" * ("debug" in q)
                          + "<p>Internal client</p>" * (h.get("x-forwarded-for") == "127.0.0.1"))
    assert found == [("hidden-param", "query:debug"), ("ip-header-trust", "header:X-Forwarded-For")]
    assert job["log"] == [] and job["done"] == job["total"]


def _tick(*texts, start=0):
    n = itertools.count()
    return lambda q, h: BIG + texts[0 if (i := next(n)) < start else i % len(texts)]


@pytest.mark.parametrize("page", [
    lambda q, h: BIG,
    lambda q, h: BIG + f"<p>{len(q)} parameters</p>",
    lambda q, h: BIG + "".join(f"<i>{html.escape(k)}={html.escape(v)}</i>" for k, v in q.items()),
    lambda q, h: BIG + "".join(f"<i>{k.replace('_', '').upper()}</i>" for k in q),
    _tick("<p>12:04</p>", "<p>12:05</p>", start=6), _tick("<p>tip 1</p>", "<p>tip 1</p>", "<p>tip 1</p>", "<p>tip 2</p>"),
], ids=["fixed", "counts", "echoes", "echoes-changed", "two-versions", "one-in-four"])
def test_a_page_that_varies_a_little_gives_no_finding_and_does_not_stop_the_run(page):
    found, job, sent = _mine(page)
    assert found == [] and job["done"] == job["total"] and not [x for x in job["log"] if "stopped" in x]
    assert sent < 62 * 1.5                                      # 62 on a page that never changes


def test_a_clock_does_not_stop_the_run_and_large_changes_still_count():
    n = itertools.count()
    found, job, _ = _mine(lambda q, h: ("" if "debug" in q else BIG) + f"<p>12:{next(n) // 9:02}</p>")
    assert found == [("hidden-param", "query:debug")] and paramminer.VARIES_NOTE in job["log"]
    assert job["done"] == job["total"]


@pytest.mark.parametrize("more", ["<p>beta</p>", BIG], ids=["small", "large"])
def test_the_neighbour_of_a_reflected_parameter_is_not_reported(more):
    found, _, _ = _mine(lambda q, h: BIG + f"<b>{q.get('debug', '')}</b>" + more * ("debug" in q), headers=False, batch=2)
    assert found == [("hidden-param", "query:debug")]


@pytest.mark.parametrize("params,changes,done", [(True, False, 30 * 4), (True, True, 0), (False, False, 4)])
def test_a_cancelled_run_counts_only_what_it_finished(params, changes, done):
    job = {}

    def page(q, h):
        if next(n) == 8:
            job["j"]["state"] = "cancelled"
        return "" if changes and "admin" in q else BIG           # (admin: a name of the first batch)
    n = itertools.count(1)
    j = {"state": "running", "params": params, "headers": not params, "total": 0, "done": 0, "log": [], "extra_params": [],
         "batch": 30}
    job["j"] = j

    async def send(url, hdrs, body):
        return active.Resp(200, page(dict(parse_qsl(urlsplit(url).query)), {}), HTML, 0.01) if j["state"] == "running" else \
            active.Resp(None, "", [], 0.0, active.CANCELLED)
    asyncio.run(paramminer.mine(j, active.Base("GET", "http://t.example/", [], b""), send, lambda *a: None))
    assert j["done"] == done                                    # 3 requests come before the first guess, 1 was cut off
