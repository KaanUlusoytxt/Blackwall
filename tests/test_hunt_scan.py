"""Active scanner: requests that were silently not tested (multipart, encoded paths, split Cookie headers, merged
requests), echo forms, the cost of comparing pages, and what still happens after a cancel."""
from __future__ import annotations

import difflib
import html
import json
import random
import re
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

import httpx
import pytest

from blackwall import active, db
from blackwall.web import scan_routes
from test_scanner_active import PRODUCTS, _bool_sql, _scan
from test_scanner_active import _issues as _all_issues

SQL_ERROR = "You have an error in your SQL syntax"
MULTIPART = [("Content-Type", "multipart/form-data; boundary=BB")]
JSON = [("Content-Type", "application/json")]
ECHO = {"/echo/py": html.escape,
        "/echo/jinja": lambda v: html.escape(v).replace("&#x27;", "&#39;"),
        "/echo/php": lambda v: html.escape(v).replace("&#x27;", "&#039;"),
        "/echo/handlebars": lambda v: html.escape(v).replace("=", "&#x3D;"),
        "/echo/json": lambda v: json.dumps(v).replace("'", "\\u0027")}


class _Lab(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _go(self):
        s = self.server
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        s.log.append((self.path, self.headers.get_all("cookie") or [], body))
        sp = urlsplit(self.path)
        status, ctype, out = 200, "text/html", "ok"
        if sp.path in ECHO:
            v = parse_qs(sp.query, keep_blank_values=True).get("q", [""])[0]
            out = f"<h1>Results for {ECHO[sp.path](v)}</h1>" + (PRODUCTS if _bool_sql(v) else "none")
        elif sp.path.startswith("/cat/"):
            v = unquote(sp.path[5:])
            if v == "Çay Seti'":
                out = SQL_ERROR
            elif not v.startswith("Çay Seti"):
                status = 404
        elif sp.path == "/cookie":
            c = "; ".join(self.headers.get_all("cookie") or [])
            m = re.search(r"tid=([^;]*)", c)
            if "session=GOOD" not in c:
                status = 401
            elif m and "'" in m.group(1):
                out = SQL_ERROR
        elif sp.path == "/latin":              # a Latin-1 site: the row is found by the byte E7 only
            v = parse_qs(sp.query + "&" + body.decode(), encoding="latin-1").get("q", [""])[0]
            out = PRODUCTS if v == "\xe7ay" or v.startswith("\xe7ay'") and _bool_sql("1" + v[3:]) else "none"
        elif sp.path == "/upload":
            tags = re.findall(rb'name="tag\[\]"\r\n\r\n(.*?)\r\n--BB', body, re.S)
            if len(tags) > 1 and b"'" in tags[1]:
                out = SQL_ERROR
        elif sp.path == "/sspp":
            ctype = "application/json"
            try:
                got = json.loads(body).get("__proto__", {})
            except ValueError:
                got, status = {}, s.state.get("status") or 400
            s.state.update(got)
            if s.on_pollute and any(got.values()):
                s.on_pollute()
            out = json.dumps({"a": 1}, indent=s.state.get("json spaces") or None)
        data = out.encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass                    # the client gave up waiting

    do_GET = do_POST = _go


@pytest.fixture
def lab():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Lab)
    srv.log, srv.state, srv.on_pollute = [], {}, None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _flow(port, method, path, headers=(), body=b"", host="127.0.0.1"):
    conn = db.connect()
    try:
        row = {"created_at": time.time(), "method": method, "scheme": "http", "host": host, "port": port, "path": path,
               "url": f"http://{host}:{port}{path}", "req_headers": json.dumps([list(h) for h in headers]),
               "req_body": body, "status": 200, "source": "proxy"}
        have = {r[1] for r in conn.execute("PRAGMA table_info(flows)")}
        row = {k: v for k, v in row.items() if k in have}
        return conn.execute(f"INSERT INTO flows ({','.join(row)}) VALUES ({','.join('?' * len(row))})",
                            list(row.values())).lastrowid
    finally:
        conn.close()


def _port(lab):
    return lab.server_address[1]


def _issues(api, lab, itype):
    """This test's own findings: every lab has its own port."""
    return [i for i in _all_issues(api, itype) if f":{_port(lab)}/" in i["url"]]


def _parts(*parts: tuple[bytes, bytes]) -> bytes:
    return b"".join(b"--BB\r\nContent-Disposition: form-data; " + head + b"\r\n\r\n" + value + b"\r\n"
                    for head, value in parts) + b"--BB--\r\n"


PNG = b'\x89PNG\xff\xfe\r\n\r\nname="fake"\r\n\r\nx\r\n--BBQ'
FILE = (b'name="f"; filename="a.png"\r\nContent-Type: image/png', PNG)


# -- insertion points --------------------------------------------------------------------------
def test_multipart_with_a_binary_file_keeps_its_text_fields():
    base = active.Base("POST", "http://x.test/u", MULTIPART, _parts((b'name="title"', b"hi"), FILE))
    [ip] = active.insertion_points(base, ("body",))
    assert (ip.label, ip.value) == ("multipart:title", "hi")
    assert active.build(base, ip, "hi'ç")[2] == _parts((b'name="title"', "hi'ç".encode()), FILE)


def test_multipart_value_is_the_whole_value_of_the_part():
    base = active.Base("POST", "http://x.test/u", MULTIPART,
                       _parts((b"name=note", b"a\r\nb"), (b'name="empty"', b""), (b'name="old"', b"\xe7ay")))
    ips = active.insertion_points(base, ("body",))
    assert [(p.name, p.value) for p in ips] == [("note", "a\r\nb"), ("empty", ""), ("old", "\udce7ay")]
    for p in ips:
        assert active.build(base, p, p.value)[2] == base.body
    assert active.build(base, ips[2], ips[2].value + "'")[2] == base.body.replace(b"\xe7ay", b"\xe7ay'")


def test_multipart_part_with_a_folded_header():
    body = (b'--BB\r\nContent-Disposition: form-data;\r\n\tname="a"\r\n\r\nx\r\n'
            b'--BB\r\nContent-Disposition: form-data;\r\n name="f";\r\n filename="a.txt"\r\n\r\ny\r\n--BB--\r\n')
    base = active.Base("POST", "http://x.test/u", MULTIPART, body)
    [ip] = active.insertion_points(base, ("body",))
    assert (ip.label, ip.value) == ("multipart:a", "x")
    assert active.build(base, ip, "P")[2] == body.replace(b"\r\nx\r\n", b"\r\nP\r\n")


def test_query_and_form_values_that_are_no_utf8_keep_their_bytes():
    form = [("Content-Type", "application/x-www-form-urlencoded")]
    base = active.Base("POST", "http://x.test/?q=%FEeker&%E7=1", form, b"a=%E7ay&b=%C3%A7")
    ips = active.insertion_points(base, ("query", "body"))
    got = [active.build(base, ip, ip.value + "'") for ip in ips]
    assert [g[0] for g in got[:2]] == ["http://x.test/?q=%FEeker%27&%E7=1", "http://x.test/?q=%FEeker&%E7=1%27"]
    assert [g[2] for g in got[2:]] == [b"a=%E7ay%27&b=%C3%A7", b"a=%E7ay&b=%C3%A7%27"]
    for ip in ips:
        ip.label.encode()


@pytest.mark.parametrize("method,path,headers,body,kind", [
    ("GET", "/latin?q=%E7ay", (), b"", "query"),
    ("POST", "/latin", [("Content-Type", "application/x-www-form-urlencoded")], b"q=%E7ay", "body")])
def test_boolean_sqli_behind_a_latin1_value(api, scan_scope, lab, method, path, headers, body, kind):
    job = _scan(api, _flow(_port(lab), method, path, headers, body), ["sqli"], (kind,))
    assert [f["point"] for f in job["found"]] == [f"{kind}:q"], job["log"]


def test_hit_on_a_json_key_that_is_no_utf8(api, scan_scope, lab):
    body = _parts((b'name="tag[]"', b"a"), (b'name="tag[]"', b'{"na\xefve":"x"}'))
    job = _scan(api, _flow(_port(lab), "POST", "/upload", MULTIPART, body), ["sqli"], ("body", "nested"))
    point = "multipart:tag[] [json na\\udcefve]"
    assert point in [f["point"] for f in job["found"]], job["log"]
    assert any(point in i["detail"] for i in _issues(api, lab, "sqli"))
    assert api.get("/api/scan").status_code == 200


def test_found_names_follow_the_ui_language(api, scan_scope, lab):
    body = _parts((b'name="tag[]"', b"a"), (b'name="tag[]"', b"b"))
    job = _scan(api, _flow(_port(lab), "POST", "/upload", MULTIPART, body), ["sqli"], ("body",))
    names = active.passive.CATALOG["sqli"]["name"]
    assert names[0] != names[1] and [f["name"] for f in job["found"]] == [names[0]]
    for url in (f"/api/scan/{job['id']}", "/api/scan"):
        got = api.get(url, headers={"Cookie": "lang=en"}).json()
        got = got if "found" in got else next(j for j in got["jobs"] if j["id"] == job["id"])
        assert [f["name"] for f in got["found"]] == [names[1]]


def test_repeated_multipart_name_is_injected_at_its_own_place(api, scan_scope, lab):
    body = _parts((b'name="tag[]"', b"a"), (b'name="tag[]"', b"b"), FILE)
    job = _scan(api, _flow(_port(lab), "POST", "/upload", MULTIPART, body), ["sqli"], ("body",))
    assert job["points_total"] == 2 and [f["point"] for f in job["found"]] == ["multipart:tag[]"], job["log"]


def test_finding_on_a_value_that_is_no_utf8_is_stored(api, scan_scope, lab):
    body = _parts((b'name="tag[]"', b"a"), (b'name="tag[]"', b"\xe7ay"))
    job = _scan(api, _flow(_port(lab), "POST", "/upload", MULTIPART, body), ["sqli"], ("body",))
    assert len(job["found"]) == 1, job["log"]
    assert any("\\udce7ay'" in i["evidence"] for i in _issues(api, lab, "sqli"))


@pytest.mark.parametrize("value", [b"b" * 3000, b"one line bbb\r\n" * 200 + b"bbb"])
def test_a_long_value_does_not_hide_the_proof(api, scan_scope, lab, value):
    body = _parts((b'name="tag[]"', b"a"), (b'name="tag[]"', value))
    job = _scan(api, _flow(_port(lab), "POST", "/upload", MULTIPART, body), ["sqli"], ("body",))
    assert len(job["found"]) == 1, job["log"]
    [issue] = _issues(api, lab, "sqli")
    assert "bbb'" in issue["evidence"] and "error-based" in issue["evidence"]


def test_a_body_without_any_field_is_logged(api, scan_scope, lab):
    job = _scan(api, _flow(_port(lab), "POST", "/x", MULTIPART, b"\xff\xfe"), ["sqli"], ("body",))
    assert any("no field found in the request body" in line for line in job["log"])


@pytest.mark.parametrize("ctype", ["text/plain", "application/x-www-form-urlencoded"])
@pytest.mark.parametrize("body,xml", [(b"<stock><id>1</id></stock>", True), (b" <!DOCTYPE a><a/>", True),
                                      (b"<?xml version='1.0'?><a/>", True), (b"a=<b>", False), (b"<=1", False)])
def test_xml_body_is_known_by_its_start(ctype, body, xml):
    ips = active.insertion_points(active.Base("POST", "http://x.test/", [("Content-Type", ctype)], body), ("body",))
    assert [p.kind for p in ips] == ["xml" if xml else "body"]


@pytest.mark.parametrize("seg", ["Pet%20Food", "%C3%87ay%20Seti", "a%2Fb", "%E7ay", "plain"])
def test_path_segment_is_encoded_once(seg):
    base = active.Base("GET", f"http://x.test/cat/{seg}?a=1", [], b"")
    [ip] = active.insertion_points(base, ("path",))
    assert active.build(base, ip, ip.value)[0] == base.url
    assert active.build(base, ip, ip.value + "'")[0] == f"http://x.test/cat/{seg}%27?a=1"


def test_sqli_in_an_encoded_path_segment(api, scan_scope, lab):
    fid = _flow(_port(lab), "GET", "/cat/" + quote("Çay Seti"))
    assert _scan(api, fid, ["sqli"], ("path",))["found"]


def test_split_cookie_headers_keep_the_session(api, scan_scope, lab):
    cookies = [("cookie", "tid=abc"), ("cookie", "session=GOOD; x=1")]
    base = active.Base("GET", "http://x.test/", cookies, b"")
    for name, want in (("tid", ["tid=P", "session=GOOD; x=1"]), ("session", ["tid=abc", "session=P; x=1"]),
                       ("x", ["tid=abc", "session=GOOD; x=P"])):
        ip = next(p for p in active.insertion_points(base, ("cookie",)) if p.name == name)
        assert [v for k, v in active.build(base, ip, "P")[1] if k == "cookie"] == want
    job = _scan(api, _flow(_port(lab), "GET", "/cookie", cookies), ["sqli"], ("cookie",))
    assert [f["point"] for f in job["found"]] == ["cookie:tid"], job["log"]


# -- echoes and similarity ---------------------------------------------------------------------
@pytest.mark.parametrize("path", list(ECHO))
def test_boolean_sqli_with_an_encoded_echo(api, scan_scope, lab, path):
    _scan(api, _flow(_port(lab), "GET", path + "?q=1"), ["sqli"])
    got = [i for i in _issues(api, lab, "sqli") if i["path"] == path]
    assert got and "boolean-based" in got[0]["evidence"]


def test_strip_reflections_forms():
    p = "a&b \"c\" 'd' <é😀>\\/"
    php = p.replace("&", "&amp;").replace('"', "&#34;").replace("'", "&apos;").replace("é", "&eacute;")
    for echo in (p, html.escape(p), php, quote(p, safe=""), quote(p, safe="").lower(), quote(p, safe="!'()*~"),
                 json.dumps(p)[1:-1], json.dumps(p, ensure_ascii=False)[1:-1].replace("/", "\\/")):
        assert active.strip_reflections(f"x{echo}y", [p]) == "xy", echo
    # a payload that itself holds encoded text, and pages that encode only some of the characters
    for p in ("a&amp;b", "%2527 %27", "\\\\&'", "\\u005c\\", "&amp;\\\\%25\"", "\\\"\\\""):
        for echo in (p, html.escape(p), quote(p, safe=""), json.dumps(p)[1:-1],
                     p.replace('"', '\\"')):
            assert active.strip_reflections(f"x{echo}y", [p]) == "xy", (p, echo)
    assert active.strip_reflections("x&y", ["&"]) == active.strip_reflections("x&amp;y", ["&"]) == "xy"
    assert active.strip_reflections("11 A a", ["1", "a"]) == " A "        # letters and digits: as they are


@pytest.mark.parametrize("payload,page", [
    ("\\" * 40 + "x", "\\" * 2000), ('\\"' * 40 + "x", '\\\\"' * 2000), ('\\"' * 40 + "x", '\\\\\\"' * 2000),
    ("&amp;" * 40 + "x", "&amp;amp;" * 1000), ("%25" * 40 + "x", "%2525" * 1000)])
def test_strip_reflections_does_not_backtrack(payload, page):
    # in a process of its own: the exponential match would hold the GIL for hours
    code = "import sys; from blackwall import active; assert active.strip_reflections(sys.argv[2], [sys.argv[1]]) == sys.argv[2]"
    subprocess.run([sys.executable, "-c", code, payload, page], check=True, timeout=20)


def test_strip_reflections_shortcuts_give_the_regex_answer():
    rnd, changed = random.Random(11), 0
    for _ in range(3000):
        letters = rnd.choice(["A", "A1'", "A'\"", "A&;m", "A%25", "A\\n\n", "A +é&"])
        p = "".join(rnd.choice(letters) for _ in range(rnd.randint(1, 9)))
        page = "".join(rnd.choice([p, p[1:], html.escape(p), quote(p, safe=""), json.dumps(p)[1:-1], p.replace(" ", "+"),
                                   rnd.choice(letters), "&", "-"]) for _ in range(rnd.randint(1, 8)))
        want = re.sub(active._echo_regex(p), "", page)
        assert active.strip_reflections(page, [p]) == want, (page, p)
        changed += want != page
    assert changed > 1000


@pytest.mark.parametrize("payload,page", [("'" * 4000 + "x", "'" * 1_000_000), ("'" * 4000 + "x", "'" * 1_000_000 + " x"),
                                          ("'\"" * 2000 + "x", "&'\"" * 300_000)])
def test_strip_reflections_on_a_repetitive_page(payload, page):
    t = time.process_time()                                  # the regex alone: about a minute
    assert active.strip_reflections(page, [payload]) == page
    assert time.process_time() - t < 2


def test_similar_gives_difflibs_answer():
    rnd, seen = random.Random(7), set()
    for _ in range(400):
        letters = rnd.choice(["a", "01", "ab<>/ ", 'abcdefghij klmnop<>="'])
        x = [rnd.choice(letters) for _ in range(rnd.randint(1, 300))]
        y = list(x)
        for _ in range(int(len(x) * rnd.choice([0, .01, .02, .03, .05])) + 1):
            i = rnd.randrange(len(y) + 1)
            y[i:i + rnd.randint(0, 1)] = rnd.choice(["", "Z", rnd.choice(letters)])
        a, b = "".join(x), "".join(y)
        want = difflib.SequenceMatcher(None, a, b, autojunk=False).ratio() > 0.97
        assert active._nearly_equal(a, b) is want, (a, b)
        seen.add(want)
    assert seen == {True, False}


def test_similar_is_fast_on_repetitive_text():
    rnd = random.Random(1)
    a, b = ("".join(rnd.choice("01") for _ in range(8000)) for _ in range(2))
    near = "".join("2" if i % 100 == 0 else c for i, c in enumerate(a))
    pairs = [(a, b, False), (a, near, True), ("a" * 7999 + "b", "b" + "a" * 7999, True)]
    started = time.process_time()
    for x, y, want in pairs:
        assert active.similar(active.Resp(200, x, [], 0.0), active.Resp(200, y, [], 0.0)) is want
    assert time.process_time() - started < 2          # difflib: about 15 s


# -- after a cancel ----------------------------------------------------------------------------
def _cancel_running():
    for job in scan_routes.SCAN_JOBS.values():
        if job["state"] == "running":
            job["state"] = "cancelled"            # what POST /cancel does


def _sspp_flow(lab):
    return _flow(_port(lab), "POST", "/sspp", JSON, b'{"x": "1"}')


def _settle(cond):
    deadline = time.time() + 10
    while not cond() and time.time() < deadline:
        time.sleep(0.05)
    return cond()


def test_cancel_during_pollution_still_resets(api, scan_scope, lab):
    lab.on_pollute = _cancel_running
    job = _scan(api, _sspp_flow(lab), ["sspp"], ("body",))
    assert job["state"] == "cancelled"
    assert _settle(lambda: lab.state.get("json spaces") == ""), lab.state
    time.sleep(0.3)
    assert len(lab.log) == 5        # two baselines, the polluting request, the reset, its check


def _run_sspp(monkeypatch, lab, send_hook):
    """check_sspp's scan with ``send_hook(body, real_send)`` in front of the real send path."""
    real = scan_routes.session.send_async

    async def hooked(client, **kw):
        return await send_hook(kw["body"] or b"", lambda: real(client, **kw))
    monkeypatch.setattr(scan_routes.session, "send_async", hooked)


def test_cancel_after_the_hit_does_not_claim_a_reset_it_did_not_see(api, scan_scope, lab, monkeypatch):
    async def hook(body, go):
        r = await go()
        if b"__proto__" not in body and active._indented(r[0].text, lab.state.get("json spaces") or 99):
            _cancel_running()
        return r
    _run_sspp(monkeypatch, lab, hook)
    _scan(api, _sspp_flow(lab), ["sspp"], ("body",))
    assert _settle(lambda: lab.state.get("json spaces") == "")
    assert _settle(lambda: [i for i in _issues(api, lab, "sspp") if "went back to normal" in i["evidence"]])


@pytest.mark.parametrize("key", ["json spaces", "status"])
def test_unanswered_polluting_request_is_reset(api, scan_scope, lab, monkeypatch, key):
    seen = []

    async def hook(body, go):
        r = await go()
        if b"__proto__" in body and f'"{key}": ""'.encode() not in body and f'"{key}"'.encode() in body:
            seen.append(dict(lab.state))
            raise httpx.ReadTimeout("no answer")
        return r
    _run_sspp(monkeypatch, lab, hook)
    if key == "status":
        monkeypatch.setattr(active, "_is_json", lambda text: False)       # only the status technique runs
    job = _scan(api, _sspp_flow(lab), ["sspp"], ("body",))
    assert seen and seen[0][key] and lab.state[key] == ""
    assert not job["found"]


def test_reset_without_an_answer_is_not_called_verified(api, scan_scope, lab, monkeypatch):
    resets = []

    async def hook(body, go):
        r = await go()
        if resets:
            raise httpx.ReadTimeout("no answer")
        if b'"json spaces": ""' in body:
            resets.append(1)
        return r
    _run_sspp(monkeypatch, lab, hook)
    _scan(api, _sspp_flow(lab), ["sspp"], ("body",))
    assert any("could NOT be verified" in i["evidence"] for i in _issues(api, lab, "sspp"))


def test_no_queued_request_is_sent_after_cancel(api, scan_scope, lab):
    fid = _flow(_port(lab), "GET", "/x?a=1&b=1&c=1&d=1&e=1&f=1")
    r = api.post("/api/scan", json={"flow_ids": [fid], "checks": ["sqli"], "insertion_points": ["query"],
                                    "delay_ms": 400, "concurrency": 6, "time_checks": False, "oast_wait": 0}).json()
    assert _settle(lambda: len(lab.log) >= 3)
    assert api.post(f"/api/scan/{r['job_id']}/cancel").json()["state"] == "cancelled"
    n = len(lab.log)
    time.sleep(1.5)
    assert len(lab.log) <= n + 1


# -- which requests are the same target --------------------------------------------------------
def _key(url, body=b"", ctype=""):
    return active.request_key("POST", url, body, ctype)


def test_request_key():
    u, j = "http://h.test/a", "application/json"
    assert len({_key(u), _key("https://h.test/a"), _key("http://h.test:81/a")}) == 3
    assert _key(u) == _key("http://H.test:80/a")
    assert _key(u, b'{"a":1}', j) != _key(u, b'{"b":1}', j)
    assert _key(u, b'{"a":{"x":1}}', j) != _key(u, b'{"a":{"y":1}}', j)
    assert _key(u, b'{"b":2,"a":[{"x":1}]}', j) == _key(u, b'{"a":[{"x":5},{"x":6}],"b":"z"}', j)
    assert _key(u, b'{"17":{"n":1}}', j) == _key(u, b'{"18":{"n":1},"19":{"n":2}}', j)       # keyed by id
    m = "multipart/form-data; boundary=bb"
    assert _key(u, _parts((b'name="a"', b"1")), m) != _key(u, _parts((b'name="b"', b"1")), m)
    assert _key(u, _parts((b'name="a"', b"1")), m) == _key(u, _parts((b'name="a"', b"2")), m)
    f = "application/x-www-form-urlencoded"
    assert _key(u, b"a=1", f) == _key(u, b"a=2", f) != _key(u, b"b=2", f)


def _start(api, ids):
    r = api.post("/api/scan", json={"flow_ids": ids, "checks": ["redirect"], "insertion_points": ["body"],
                                    "oast_wait": 0}).json()
    return r, api.get("/api/scan/" + r["job_id"]).json()


def test_different_json_bodies_are_both_scanned_and_a_merge_is_told(api, scan_scope, lab):
    a, b, c = (_flow(_port(lab), "POST", "/api", JSON, x) for x in (b'{"user":"x"}', b'{"search":"x"}', b'{"user":"y"}'))
    r, _job = _start(api, [a, b])
    assert r["requests"] == 2 and "merged_duplicates" not in r
    r, job = _start(api, [a, b, c, a])                     # the same id twice is no merge
    assert (r["requests"], r["merged_duplicates"], job["merged_duplicates"]) == (2, 1, 1)
    assert any("same endpoint and parameter names" in line for line in job["log"])


def test_merge_count_does_not_tell_about_out_of_scope_flows(api, scan_scope):
    ids = [_flow(80, "GET", "/secret?a=1", host="other.test") for _ in range(2)]
    conn, info = db.connect(), {}
    try:
        scan_routes._scan_bases(conn, scan_routes.ScanIn(flow_ids=ids), info)
    finally:
        conn.close()
    assert info == {}
