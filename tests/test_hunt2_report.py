"""Bug hunt of 2026-12-24: the report draft and its curl line, the CSRF PoC, Comparer, Decoder and JWT tools."""
from __future__ import annotations

import base64
import http.server
import json
import random
import re
import shutil
import subprocess
import threading

import pytest
from test_hunt_ui import _page

from blackwall import compare, db, h1report, passive, pocgen, tools


# -- the report's curl line, run by a real shell --------------------------------------------------------
class _Target(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.seen.append((self.requestline, self.headers.items(), body))
        self.send_response(200)
        self.send_header("Content-Length", "5")        # HEAD: curl -X HEAD would wait for these
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b"hello")

    do_GET = do_POST = do_HEAD = _any


@pytest.fixture
def target():
    if not shutil.which("curl") or not shutil.which("bash"):
        pytest.skip("curl or bash is not installed")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    srv.seen = []
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _flow(srv, path="/", method="GET", headers=(), body: bytes = b"") -> dict:
    url = f"http://127.0.0.1:{srv.server_port}{path}"
    return {"method": method, "url": url, "path": path, "source": "proxy", "http_version": "HTTP/1.1",
            "req_headers": [("Host", f"127.0.0.1:{srv.server_port}"), *headers], "req_body": db._decode_body(body or None)}


def _run(srv, flow, **kw):
    """(request line, {header: value}, body) of every request the curl line sent."""
    srv.seen.clear()
    r = subprocess.run(["bash", "-c", h1report.curl_command(flow, **{"redact": False, **kw})], capture_output=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return [(line, dict(h), body) for line, h, body in srv.seen]


@pytest.mark.parametrize("path", ["/a/../../etc/passwd", "/?q={{7*7}}", "/?filter[name]=x", "/?id=[1-3]", "/?f={a,b}"])
def test_curl_sends_the_url_as_recorded(target, path):
    assert [line for line, _, _ in _run(target, _flow(target, path))] == [f"GET {path} HTTP/1.1"]


def test_curl_shows_its_own_errors(target):
    flow = _flow(target)
    flow["url"] = "http://127.0.0.1:1/"
    r = subprocess.run(["bash", "-c", h1report.curl_command(flow)], capture_output=True, timeout=30)
    assert r.returncode and r.stderr


def test_curl_keeps_a_forged_host_only(target):
    flow = _flow(target)
    assert "Host" not in h1report.curl_command(flow)
    flow["req_headers"][0] = ("Host", "evil.example")
    assert _run(target, flow)[0][1]["Host"] == "evil.example"


@pytest.mark.parametrize("url,host,own", [
    ("https://Shop.test/a", "shop.test", True), ("https://shop.test/a", "shop.test:443", True),
    ("https://shop.test:443/a", "shop.test", True), ("http://shop.test/", "shop.test:443", False),
    ("http://shop.test:81/", "shop.test", False), ("http://[::1]:81/", "[::1]:81", True), ("http://[::1]/", "[::1]", True),
    ("http://shop.test/", "evil.test", False)])
def test_own_host(url, host, own):
    assert h1report._own_host(url, host) is own


def test_curl_does_not_read_a_file_named_by_the_body(target, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("LOCAL-FILE")
    for body in (f"@{secret}".encode(), b"\n l1\r\nl2 'q' \"$HOME\" \n"):
        assert _run(target, _flow(target, "/", "POST", [("Content-Type", "text/plain")], body))[0][2] == body


@pytest.mark.parametrize("body", [b"\xff\xfe1", b"a\0b"])
def test_curl_sends_a_binary_body(target, body):
    ctype = [("Content-Type", "application/octet-stream")]
    assert _run(target, _flow(target, "/", "POST", ctype, body))[0][2] == body
    masked = h1report.curl_command(_flow(target, "/", "POST", ctype, body))
    assert masked.endswith("@body.bin") and base64.b64encode(body).decode() not in masked      # it would hide a credential


def test_curl_head_empty_header_and_missing_content_type(target):
    (line, headers, _), = _run(target, _flow(target, "/h", "HEAD", [("X-Empty", ""), ("X-Full", "1")]))
    assert line == "HEAD /h HTTP/1.1" and headers["X-Empty"] == "" and headers["X-Full"] == "1"
    (_, headers, body), = _run(target, _flow(target, "/", "POST", [], b'{"a":1}'))
    assert "Content-Type" not in headers and body == b'{"a":1}'


# -- the report draft ------------------------------------------------------------------------------------
def _draft(*, path="/x", req_headers=(), req_body=None, resp_headers=(), resp_body=b"", evidence="e", method="POST", **kw) -> str:
    db.init_db()
    conn = db.connect()
    try:
        passive.init(conn)
        url = "https://shop.test" + path
        fid = db.insert_flow(conn, source="proxy", method=method, scheme="https", host="shop.test", port=443, path=path, url=url,
                             http_version="HTTP/1.1", req_headers=[("Host", "shop.test"), *req_headers], req_body=req_body,
                             status_code=200, reason="OK", resp_headers=list(resp_headers), resp_body=resp_body)
        passive.record(conn, {"key": f"h2-{fid}", "type": "secret-in-response", "severity": "high", "path": path,
                              "evidence": evidence, "detail": "d"}, {"host": "shop.test", "url": url, "id": fid}, origin="active")
        iid = conn.execute("SELECT id FROM issues WHERE flow_id = ?", (fid,)).fetchone()["id"]
        return h1report.draft(conn, iid, **kw)["markdown"]
    finally:
        conn.close()


def test_a_binary_body_is_named_in_the_draft():
    body = b"\xff\xfe" + b"1" * 10
    for kw in ({}, {"lang": "tr"}):
        md = _draft(req_body=body, **kw)
        assert "[binary body, 12 bytes]" in md and "`body.bin`" in md and "12 ba" in md.replace("12 by", "12 ba")
    md = _draft(req_body=body, redact=False)
    assert "body.bin" not in md and base64.b64encode(body).decode() in md
    big = _draft(req_body=b"\xff" * 7000, redact=False)
    assert "`body.bin`" in big and "7000 bytes" in big


@pytest.mark.parametrize("nl", ["\n", "\\n"])
@pytest.mark.parametrize("end", [True, False])
def test_a_private_key_is_masked_up_to_its_end(nl, end):
    key = nl.join(["-----BEGIN RSA PRIVATE KEY-----", "MIIEKEYBODYONE", "KEYBODYTWO"] + ["-----END RSA PRIVATE KEY-----"] * end)
    md = _draft(resp_body=key.encode(), req_body=b"k=" + key.encode(), evidence="-----BEGIN RSA PRIVATE KEY-----")
    assert "KEYBODY" not in md and "-----BEGIN RSA PRIVATE KEY-----" in md
    assert "## Impact" in md and "## Remediation" in md             # only the key is taken out of the draft
    assert "KEYBODYTWO" in _draft(resp_body=key.encode(), redact=False)


def test_token_headers_and_passwords_are_masked():
    md = _draft(path="/x?password=urlpass11", req_headers=[
        ("X-Access-Token", "opaqueTOKENvalue1"), ("Private-Token", "glpat-AAAABBBB"), ("Api-Key", "opaqueAPIKEY"),
        ("Referer", "https://shop.test/?password=refpass22"), ("X-Token-Type", "Bearer"), ("Accept-Language", "tr")],
        req_body=b"user=bob&password=hunter2secret", resp_body=b'{"password":"jsonpass33","echo":"opaqueTOKENvalue1"}')
    for secret in ("opaqueTOKENvalue1", "glpat-AAAABBBB", "opaqueAPIKEY", "hunter2secret", "urlpass11", "refpass22", "jsonpass33"):
        assert secret not in md, secret
    assert "user=bob&password=<redacted>" in md and "Accept-Language: tr" in md
    curl = md.split("```bash\n")[1].split("\n```")[0]
    assert subprocess.run(["bash", "-n", "-c", curl]).returncode == 0


def test_a_cors_proof_stays_in_the_masked_draft():
    md = _draft(resp_headers=[("Access-Control-Allow-Origin", "https://evil.example"), ("Access-Control-Allow-Credentials", "true"),
                              ("Access-Control-Allow-Headers", "X-Access-Token"), ("X-Credential", "opaqueCRED1")])
    for line in ("Allow-Origin: https://evil.example", "Allow-Credentials: true", "Allow-Headers: X-Access-Token"):
        assert "Access-Control-" + line in md
    assert "opaqueCRED1" not in md


def test_token_fields_are_masked_in_bodies_and_urls():
    part = '--X\r\nContent-Disposition: form-data; name="auth_token"\r\n\r\nPARTtok/1+2\r\n--X--\r\n'
    for body in (b"access_token=FORMtok123&user=bob&user%5Bapi_key%5D=FORMkey%2B12", part.encode()):
        md = _draft(path="/x?access_token=URLtok1234&id=7&api_key=URLkey1234", req_body=body, req_headers=[("Referer", "https://a.test/#id_token=REFtok1234")],
                    resp_headers=[("Location", "/cb?refresh_token=LOCtok1234")], evidence='{"refresh_token":"EVItok1234',
                    resp_body=b'{"id": 5, "html": "\\u003cb\\u003e", "clientSecret": "JSONsec\\/1&2#3(4)", "in": "{\\"token\\":\\"NESTtok123\\"}"}')
        for secret in ("FORMtok", "FORMkey", "PARTtok", "URLtok", "URLkey", "REFtok", "LOCtok", "EVItok", "JSONsec", "NESTtok"):
            assert secret not in md, secret
        assert "/x?access_token=<redacted>&id=7&api_key=<redacted>" in md
        assert '{"id": 5, "html": "\\u003cb\\u003e", "clientSecret": "<redacted>"' in md             # the rest as received
        assert "yourself" in md.splitlines()[-1]
    assert "user=bob" in _draft(req_body=b"access_token=FORMtok123&user=bob")
    assert "URLtok1234" in _draft(path="/x?access_token=URLtok1234", redact=False)


@pytest.mark.parametrize("path", ["/x?token=%3Cscript%3Ealert(1)", "/x?token='%20OR%201=1--", "/x?token={{7*7}}", "/x?token_type=bearerXX",
                                  "/x?next=tokenvalue1", "/x?token=tr"])
def test_a_payload_in_a_token_field_stays(path):
    assert h1report._url("https://shop.test" + path, True) == "https://shop.test" + path


def test_script_code_in_a_response_is_not_taken_for_a_token_field():
    code = "<script>var token=location.hash;if(token==other){}</script>"
    assert h1report._clean(code, []) == code


def test_a_credential_at_the_cut_is_masked():
    secret = "SUPERSECRETVALUE1234567890"
    for pad in range(2940, 3000, 7):
        md = _draft(req_headers=[("Cookie", f"s={secret}")], resp_body=b"x" * pad + secret.encode() + b"y" * 50)
        assert "SUPERS" not in md


# -- CSRF PoC ---------------------------------------------------------------------------------------------
FORM = [("Content-Type", "application/x-www-form-urlencoded")]


def _inputs(page: str) -> list[tuple[str, str]]:
    return re.findall(r'<input type="hidden" name="([^"]*)" value="([^"]*)">', page)


def test_auto_submit_works_with_a_field_named_submit():
    r = pocgen.parse_request("POST", "https://lab.test/c", FORM, b"a=1&submit=1")
    for kw in ({}, {"prestep_url": "https://lab.test/p"}):
        page = pocgen.csrf_poc(r, **kw)["html"]
        assert "HTMLFormElement.prototype.submit.call(" in page and "').submit()" not in page


def test_a_get_form_keeps_the_query_of_its_action():
    r = pocgen.parse_request("POST", "https://lab.test/c?id=7&e=", FORM, b"email=a")
    out = pocgen.csrf_poc(r, method="GET")
    assert _inputs(out["html"]) == [("id", "7"), ("e", ""), ("email", "a")] and 'action="https://lab.test/c"' in out["html"]
    assert out["fields"] == [["email", "a"]]             # sent back on "Regenerate": the query must not be added twice
    out = pocgen.csrf_poc(r, method="GET", action="https://lab.test/d?_method=POST")
    assert _inputs(out["html"]) == [("_method", "POST"), ("email", "a")]
    assert 'action="https://lab.test/c?id=7&amp;e="' in pocgen.csrf_poc(r)["html"]      # a POST keeps it in the URL


def test_a_get_request_typed_as_the_target_is_sent_once():
    url = "https://lab.test/email?email=x&id=7"
    r = pocgen.parse_request("GET", url, [], None)
    assert _inputs(pocgen.csrf_poc(r, action=url)["html"]) == [("email", "x"), ("id", "7")]
    assert _inputs(pocgen.csrf_poc(r, action=url + "&b=%20", fields=[["email", "y"]])["html"]) == [("b", " "), ("email", "y")]
    nav = pocgen.csrf_poc(r, action=url + "&b=%20", delivery="navigate")["html"]
    assert 'document.location = "https://lab.test/email?b=%20&email=x&id=7"' in nav.replace("\\u0026", "&")
    # a body field is not the URL's: both go out, as in the request
    r = pocgen.parse_request("POST", url, FORM, b"id=7")
    assert _inputs(pocgen.csrf_poc(r, method="GET")["html"]) == [("email", "x"), ("id", "7"), ("id", "7")]


def test_one_line_xml_is_not_a_form():
    xml = b'<u a="1">x+y &amp; z</u>'
    for headers in ([("Content-Type", "application/xml")], []):
        r = pocgen.parse_request("POST", "https://lab.test/x", headers, xml)
        assert r["encoding"] == "text/plain" and any("unknown body type" in n for n in r["notes"])
        assert "=".join(r["fields"][0]).encode() == xml
    assert pocgen.parse_request("POST", "https://lab.test/x", [], b"a=1&b=2")["fields"] == [["a", "1"], ["b", "2"]]


def test_bytes_that_are_not_utf8_get_a_note():
    multi = [("Content-Type", "multipart/form-data; boundary=X")]
    part = b'--X\r\nContent-Disposition: form-data; name="n"\r\n\r\n%s\r\n--X--\r\n'
    lossy = [("GET", "https://lab.test/?n=M%FCller", [], None), ("POST", "https://lab.test/", FORM, b"n=M%FCller"),
             ("POST", "https://lab.test/", multi, part % b"M\xfcller"), ("POST", "https://lab.test/", [("Content-Type", "a/b")], b"\xff")]
    for req in lossy:
        assert pocgen._NOT_UTF8 in pocgen.csrf_poc(pocgen.parse_request(*req))["notes"], req
    for req in [("GET", "https://lab.test/?n=M%C3%BCller", [], None), ("POST", "https://lab.test/", FORM, b"n=%EF%BF%BD+%00"),
                ("POST", "https://lab.test/", multi, part % "Mü".encode())]:
        assert pocgen._NOT_UTF8 not in pocgen.csrf_poc(pocgen.parse_request(*req))["notes"], req
    r = pocgen.parse_request("POST", "https://lab.test/?n=%FC", FORM, b"a=1")
    assert pocgen._NOT_UTF8 not in pocgen.csrf_poc(r)["notes"]           # in a POST the query goes out as it is
    assert pocgen.csrf_poc(r, method="GET")["notes"].count(pocgen._NOT_UTF8) == 1


def test_regenerating_unchanged_fields_keeps_them():
    fields = [["comment", "line1\nline2\r\n"], ["", ""], ["a=b", "c=d"], ["path", "C:\\new\\"], ['{\n "e":"x=y","bw":"', '"}'], ["x", ""]]
    out = _page("""poc.flow = 1; engine = (m, u, b) => ({ fields: b.fields || %s, html: "", head: "", method: "POST", encoding: "x" });
      await csrfGenerate(null); await $("#csrf-regen").onclick(); const sent = calls.pop().body.fields;
      $("#csrf-fields").value = "plain=1\\nnovalue\\nq=a=b"; done([sent, csrfFieldLines()]);""" % json.dumps(fields))
    assert out == [fields, [["plain", "1"], ["novalue", ""], ["q", "a=b"]]]


# -- the draft on the screen ----------------------------------------------------------------------------------
_H1 = """let answer = true; const asked = []; globalThis.confirm = (m) => { asked.push(m); return answer; };
  const it = (id) => ({ id, name: "I" + id, severity: "low", status: "open", count: 1 }); $("#h1-lang").value = "en"; $("#h1-redact").checked = true;
  engine = (m, u) => u.includes("h1-report") ? { title: "T", markdown: "MD " + u.split("/")[3] + (u.includes("lang=tr") ? " tr" : "") } : { path: "/e/d.md" };
  const md = $("#h1-md"); issShow(it(1)); await $("#is-h1").onclick();
"""


def test_an_edited_draft_is_downloaded():
    out = _page(_H1 + """const files = []; globalThis.Blob = class { constructor(p) { files.push(p.join("")); } }; URL.createObjectURL = () => "blob:x";
      md.value = "EDITED"; await $("#h1-download").onclick(); globalThis.pywebview = {}; await $("#h1-download").onclick();
      done([files, calls.pop().body]);""")
    assert out == [["# T\n\nEDITED"], {"kind": "draft", "text": "# T\n\nEDITED"}]


def test_an_edited_draft_is_not_replaced_without_a_question():
    out = _page(_H1 + """const res = []; md.value = "EDITED"; answer = false;
      $("#h1-lang").value = "tr"; await $("#h1-lang").onchange(); res.push([md.value, $("#h1-lang").value, asked.length]);
      $("#h1-redact").checked = false; await $("#h1-redact").onchange(); res.push([md.value, $("#h1-redact").checked, asked.length]);
      issShow(it(2)); await $("#is-h1").onclick(); res.push([md.value, $("#h1-box").hidden, asked.length]);
      issShow(it(1)); await $("#is-h1").onclick(); res.push([md.value, $("#h1-box").hidden, h1.id, asked.length]);
      answer = true; $("#h1-lang").value = "tr"; await $("#h1-lang").onchange(); res.push([md.value, asked.length]);
      $("#h1-lang").value = "en"; await $("#h1-lang").onchange(); res.push([md.value, asked.length]); done(res);""")
    assert out == [["EDITED", "en", 1], ["EDITED", True, 2], ["EDITED", True, 3], ["EDITED", False, 1, 3], ["MD 1 tr", 4], ["MD 1", 4]]


def test_a_draft_does_not_go_to_the_next_project():
    out = _page(_H1 + """const res = []; md.value = "EDITED A"; await projectChanged(); res.push([md.value, h1.id]);
      calls.length = 0; issShow(it(1)); await $("#is-h1").onclick();
      res.push([md.value, $("#h1-box").hidden, asked.length, calls.filter((c) => c.url.includes("h1-report")).length]);
      const [slow, go] = later(), usual = engine; engine = (m, u) => u.includes("h1-report") ? slow : usual(m, u);
      const a = $("#is-h1").onclick(); await projectChanged();
      engine = usual; issShow(it(1)); await $("#is-h1").onclick(); go({ title: "A", markdown: "LATE A" }); await a;
      res.push([md.value, h1.title]); done(res);""")
    assert out == [["", None], ["MD 1", False, 0, 1], ["MD 1", "T"]]


def test_the_question_before_another_project_names_an_edited_draft():
    out = _page(_H1 + """answer = false; await $("#pj-new").onclick(); md.value = "EDITED"; await $("#pj-new").onclick();
      done([asked.map((q) => q.includes(t("h1.discard"))), md.value]);""")
    assert out == [[False, True], "EDITED"]


def test_the_desktop_window_saves_the_draft_as_a_file(api):
    out = api.post("/api/export/save", json={"kind": "draft", "text": "# Başlık\n"}).json()
    try:
        assert out["path"].endswith(".md") and open(out["path"], encoding="utf-8").read() == "# Başlık\n"
    finally:
        import os
        os.unlink(out["path"])


# -- Comparer ------------------------------------------------------------------------------------------------
def _records(first: int, n: int) -> str:
    return json.dumps([{"id": i, "name": f"user{i}", "active": True} for i in range(first, first + n)], indent=2)


def _sides(r: dict) -> tuple[str, str]:
    assert "".join(s for t, s in r["a"] if t == "eq") == "".join(s for t, s in r["b"] if t == "eq")
    return "".join(s for _, s in r["a"]), "".join(s for _, s in r["b"])


def test_comparing_lists_with_repeated_lines_does_not_use_the_quadratic_matcher(monkeypatch):
    def slow(*a, **kw):
        raise AssertionError("difflib on a large text with repeated tokens")
    monkeypatch.setattr(compare.difflib, "SequenceMatcher", slow)
    a, b = _records(1, 1000), _records(1001, 1000)
    for x, y, mode in ((a, b, "words"), (_records(1, 200), _records(201, 200), "words")):
        r = compare.diff(x, y, mode)
        assert _sides(r) == (x, y) and r["ratio"] > 0.59 and r["changes"] <= 2 * x.count('"id"')


def _lcs(a: str, b: str) -> int:
    row = [0] * (len(b) + 1)
    for x in a:
        new = [0]
        for j, y in enumerate(b):
            new.append(row[j] + 1 if x == y else max(row[j + 1], new[-1]))
        row = new
    return row[-1]


def test_the_myers_diff_is_right(monkeypatch):
    monkeypatch.setattr(compare, "_DIFFLIB_TOKENS", -1)
    rnd = random.Random(7)
    pairs = [("a", ""), ("", "a"), ("ab", "ab")]
    pairs += [("".join(rnd.choices("abcd", k=rnd.randrange(16))), "".join(rnd.choices("abce", k=rnd.randrange(16)))) for _ in range(400)]
    pairs = [p for p in pairs if p != ("", "")]
    for step in (2_000, 3):
        monkeypatch.setattr(compare, "_STEP", step)
        for a, b in pairs:
            r = compare.diff(a, b, "bytes")
            assert _sides(r) == (a, b)
            if step == 2_000:
                assert r["ratio"] == round(2 * _lcs(a, b) / len(a + b), 4)


def test_texts_too_different_are_refused_in_both_languages(api, monkeypatch):
    monkeypatch.setattr(compare, "_DIFFLIB_TOKENS", -1)
    monkeypatch.setattr(compare, "_STEP", 2)
    monkeypatch.setattr(compare, "_MAX_DIFFERENCES", 2)
    a = "1\n2\n3\n4\n5\n6\n7\n8\n"
    for lang, word in (("tr", "metinler"), ("en", "too different")):
        r = api.post("/api/compare", json={"a": a, "b": a[::-1].strip() + "\n", "mode": "lines"}, headers={"Accept-Language": lang})
        assert r.status_code == 400 and word in r.json()["detail"]


def test_comparing_half_an_emoji(api):
    r = api.post("/api/compare", content=b'{"a":"x \\ud83d","b":"x \\ud83e","mode":"words"}', headers={"Content-Type": "application/json"})
    assert r.status_code == 200 and not r.json()["identical"]


# -- Decoder ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("op", ["base64-decode", "base64url-decode"])
def test_base64_decode_gives_the_right_bytes_or_an_error(op):
    raw = bytes(range(256))
    std = base64.b64encode(raw).decode()
    url = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    wrapped = "\r\n".join(std.rstrip("=")[i:i + 76] for i in range(0, len(std), 76))
    for text in (std, url, wrapped):
        assert tools.run_pipeline(text, [op, "hex-encode"])[-1]["output"] == raw.hex()
    assert tools.run_pipeline("YQ==Yg==", [op])[-1]["output"] == "ab"
    for text in ("this is not base64!", "aGVsü", "abcde"):
        step = tools.run_pipeline(text, [op])[-1]
        assert step["output"] is None and "not base64" in step["error"]


def test_a_late_decoder_answer_does_not_replace_the_current_result():
    out = _page("""const [slow, go] = later(), [bad, fail] = later(); const r = (v) => ({ steps: [], result: v });
      engine = (m, u, b) => b.input === "old" ? slow : b.input === "bad" ? bad : r(b.input);
      const run = (v) => { $("#dec-input").value = v; return runDecoder(); };
      const a = run("old"), b = run("bad"); await run("new"); go(r("OLD")); fail([500, {}]); await a; await b; done($("#dec-result").textContent);""")
    assert out == "new"


# -- JWT ---------------------------------------------------------------------------------------------------------
def _seg(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


HEAD = _seg('{"alg":"HS256"}')


@pytest.mark.parametrize("claim", ['"S \\ud83d"', "NaN", "1e999"])
def test_jwt_decode_of_claims_that_cannot_be_written_again(api, claim):
    text = '{"name":%s}' % claim
    r = api.post("/api/jwt/decode", json={"token": f"{HEAD}.{_seg(text)}.AAAA"})
    assert r.status_code == 200 and r.json()["payload"] == text and r.json()["alg"] == "HS256"
    header = _seg('{"alg":%s}' % claim)
    r = api.post("/api/jwt/decode", json={"token": f"{header}.{HEAD}."})
    assert r.status_code == 200 and isinstance(r.json()["alg"], str)


def test_a_failed_jwt_decode_does_not_keep_the_previous_token():
    out = _page("""engine = () => ({ header: { alg: "HS256" }, payload: "OLD", alg: "HS256", parts: 3, signature: "x" });
      $("#jwt-token").value = "x.y.z"; await jwtDecode(); $("#jwt-header").value = "MINE";
      engine = () => [500, null]; $("#jwt-token").value = "a.b.c"; await jwtDecode();
      done([$("#jwt-header").value, $("#jwt-payload").value, $("#jwt-out").textContent]);""")
    assert out[:2] == ["MINE", ""] and "HTTP 500" in out[2]


def test_a_wrapped_token_is_read_as_one():
    token = tools.jwt_sign({"sub": "wiener"}, alg="HS256", secret="secret")["token"]
    wrapped = token[:40] + "\r\n  " + token[40:]
    assert tools.jwt_crack(wrapped, ["x", "secret"])["secret"] == "secret"
    assert tools.jwt_decode(wrapped) == tools.jwt_decode(token)
    with pytest.raises(ValueError, match="payload"):
        tools.jwt_crack(token.replace(".", ".!", 1), ["secret"])


def test_jwt_sign_keeps_the_payload_and_header_as_typed(api):
    payload = '{ "role": "user",\n "role": "admin", "n": 1e3, "big": 1e999, "s": "a \\u00e9 b" }'
    sent = _page("""engine = () => ({ token: "T" }); $("#jwt-payload").value = %s; $("#jwt-header").value = '{"alg":"HS256"}';
      await jwtSign("HS256"); done(calls.pop().raw);""" % json.dumps(payload))
    token = api.post("/api/jwt/sign", content=sent, headers={"Content-Type": "application/json"}).json()["token"]
    h, p = (base64.urlsafe_b64decode(s + "===").decode() for s in token.split(".")[:2])
    assert h == '{"alg":"HS256"}' and p == '{"role":"user","role":"admin","n":1e3,"big":1e999,"s":"a \\u00e9 b"}'
    default = tools.jwt_sign({}, alg="HS256")["header"]
    assert default == {"alg": "HS256", "typ": "JWT"}


def test_jwt_sign_tells_an_agent_that_its_header_is_the_whole_header():
    from blackwall import mcp_server
    assert tools.jwt_sign({}, alg="HS256", extra_header={"kid": "k"})["header"] == {"kid": "k", "alg": "HS256"}
    doc = mcp_server.jwt_sign.__doc__
    assert "typ is NOT added" in doc and "add/override" not in doc


def test_jwt_sign_never_writes_infinity(api):
    r = api.post("/api/jwt/sign", content=b'{"payload":{"a":1e999}}', headers={"Content-Type": "application/json"})
    assert r.status_code == 400
    r = api.post("/api/jwt/sign", json={"payload": {}, "payload_text": "{broken"})
    assert r.status_code == 400


def _rs256(key, claims: dict) -> str:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    text = _seg('{"alg":"RS256"}') + "." + _seg(json.dumps(claims))
    return text + "." + base64.urlsafe_b64encode(key.sign(text.encode(), padding.PKCS1v15(), hashes.SHA256())).decode().rstrip("=")


def test_modulus_recovery_runs_in_its_own_process(api, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=3, key_size=1024)       # e=3: the numbers stay small
    t1, t2 = _rs256(key, {"a": 1}), _rs256(key, {"a": 2})

    def here(*a, **kw):
        raise AssertionError("computed in the engine's process")
    monkeypatch.setattr(tools, "recover_rsa_modulus", here)
    out = tools.recover_rsa_modulus_apart(t1[:50] + "\n" + t1[50:], t2, e=3, payload_text='{"x":1,"x":2}')
    assert [int(c["n_hex"], 16) for c in out["candidates"]] == [key.public_key().public_numbers().n]
    assert out["candidates"][0]["test_token"].split(".")[1] == _seg('{"x":1,"x":2}')
    r = api.post("/api/jwt/recover-modulus", json={"token1": t1, "token2": t1})
    assert r.status_code == 400 and "identical" in r.json()["detail"]
    monkeypatch.setattr(tools, "RECOVER_TIMEOUT", 0.001)
    r = api.post("/api/jwt/recover-modulus", json={"token1": t1, "token2": t2})
    assert r.status_code == 400 and "stopped" in r.json()["detail"]
