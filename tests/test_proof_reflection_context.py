"""Reflection-mode proof looks at WHERE the marker lands: an echo is proven XSS only when the marker changes how the
page is parsed there (kanit-1: a lone quote in a text node of a page that escapes < > & " was "proven").
Fake ``send``: no network."""
import json
import time
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from blackwall import active, db, proof


def _esc_php_compat(s):          # PHP < 8.1 htmlspecialchars default: & " < > escaped, ' NOT
    return s.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")


def _esc_no_dq(s):               # & ' < > escaped, " NOT
    return s.replace("&", "&amp;").replace("'", "&#39;").replace("<", "&lt;").replace(">", "&gt;")


def _js_dq(s):                   # a correctly escaped "-string (\ and " escaped, < left alone)
    return s.replace("\\", "\\\\").replace('"', '\\"')


PAGES = {
    "text-php": lambda q: f"<html><body><p>Results for: {_esc_php_compat(q)}</p></body></html>",
    "text-nodq": lambda q: f"<html><body><p>Results for: {_esc_no_dq(q)}</p></body></html>",
    "text-raw": lambda q: f"<html><body><p>Results for: {q}</p></body></html>",
    "attr-dq": lambda q: f'<html><body><input value="{q.replace(chr(34), "&quot;")}"></body></html>',
    "attr-sq": lambda q: f"<html><body><input value='{q.replace(chr(39), '&#39;')}'></body></html>",
    "attr-unq": lambda q: f"<html><body><input value={q.replace(chr(34), '&quot;').replace(chr(39), '&#39;')}></body></html>",
    "attr-unq-gt": lambda q: f"<html><body><input value={q.replace('>', '&gt;').replace(' ', '+')}></body></html>",
    "attr-dq-raw": lambda q: f'<html><body><input value="{q}"></body></html>',
    "attr-sq-raw": lambda q: f"<html><body><input value='{q}'></body></html>",
    "textarea-raw": lambda q: f"<html><body><textarea>{q}</textarea></body></html>",
    "title-raw": lambda q: f"<html><head><title>{q}</title></head></html>",
    "textarea": lambda q: f"<html><body><textarea>{q.replace('</', '&lt;/')}</textarea></body></html>",
    "title": lambda q: f"<html><head><title>{q.replace('</', '&lt;/')}</title></head></html>",
    "comment": lambda q: f"<html><body><!-- q={q} --></body></html>",
    "js-dq": lambda q: f"<html><body><script>\n// don't cache\nvar q = \"{_js_dq(q)}\";\n</script></body></html>",
    "js-dq-raw": lambda q: f"<html><body><script>\n// don't cache\nvar q = \"{q}\";\n</script></body></html>",
    "js-sq-raw": lambda q: f"<html><body><script>var q = '{q}';</script></body></html>",
    "js-legacy-json": lambda q: (f"<html><body><script><!--\nvar q = {json.dumps(q).replace('/', chr(92) + '/')};\n"
                                 f"//--></script></body></html>"),
}


def _prove(page, marker):
    rows = {i: {"id": i, "method": "GET", "scheme": "http", "host": "127.0.0.1", "port": 80,
                "url": "http://127.0.0.1/s?q=" + quote(q), "req_headers": "[]", "req_body": b""}
            for i, q in ((1, marker), (2, "benign"))}

    def send(row, timeout):
        q = parse_qs(urlsplit(row["url"]).query)["q"][0]
        return {"status_code": 200, "resp_body": {"text": PAGES[page](q), "base64": None},
                "resp_headers": [["Content-Type", "text/html"]], "duration_ms": 5, "id": None}
    return proof.run({"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": marker,
                      "reflection": True}, rows, send)


@pytest.mark.parametrize("page,marker,where", [
    ("text-php", "zq'7731x", "HTML text node"),              # kanit-1
    ("text-nodq", 'zq"7731x', "HTML text node"),             # the skeptic's variant
    ("text-raw", "zq'7731x>", "HTML text node"),             # unencoded, but ' and > do nothing in a text node
    ("text-raw", "zq<7731x", "HTML text node"),              # < before a digit opens no tag
    ("attr-dq", "zq'7731x", '"-quoted value'),               # the other quote
    ("attr-sq", 'zq"7731x', "'-quoted value"),
    ("attr-unq-gt", "zq\"'<b7x", "unquoted value"),          # quotes and < inside an unquoted value are text
    ("textarea", "zq<b>7731x", "<textarea>"),
    ("title", "zq<img src=x>", "<title>"),
    ("comment", "zq<b>7731x", "HTML comment"),
    ("js-dq", "zq'7731x<b>", '"-quoted JS string'),          # ' and < inside a "-string after a // comment with '
    ("js-dq", '"7731x', '"-quoted JS string'),               # comes back as \"7731x: the escaped quote does not close
    ("js-legacy-json", "zq--><b>7x", '"-quoted JS string'),  # kanit-3 page: <!-- in <script> is no HTML comment
])
def test_echo_that_breaks_nothing_stays_a_candidate(page, marker, where):
    r = _prove(page, marker)
    assert not r["passed"] and r["mode"] == "reflection", r
    assert "none of its characters changes how the page is parsed" in r["reason"] and where in r["reason"], r


@pytest.mark.parametrize("page,marker", [
    ("text-raw", "<script>zq17()</script>"),
    ("text-raw", "zq<img src=x onerror=zq17()>"),
    ("attr-dq-raw", 'zq" autofocus onfocus=zq17() x="'),
    ("attr-sq-raw", "zq' onmouseover=zq17() x='"),
    ("attr-unq", "zq><b>7x"),                                 # > closes the tag
    ("textarea-raw", "zq</textarea><b>7x"),
    ("title-raw", "zq</title><b>7x"),
    ("comment", "zq--><b>7x"),
    ("js-dq-raw", 'zq";zq17();//'),
    ("js-sq-raw", "zq';zq17();//"),
    ("js-dq-raw", "zq</script><b>7x"),
])
def test_real_breakout_is_still_proven(page, marker):
    r = _prove(page, marker)
    assert r["passed"] and r["mode"] == "reflection", r


def test_breakout_rule_is_shared_with_the_scanner():
    broke, ctxs = active.reflection_breaks_out("<p>a zq'7731x b</p>", "zq'7731x")
    assert not broke and [c.kind for c in ctxs] == ["html"]
    # one meaningful occurrence is enough
    broke, _ = active.reflection_breaks_out("<p>zq\"x1</p><input value=\"zq\"x1\">", 'zq"x1')
    assert broke


@pytest.mark.parametrize("before,marker,after", [
    ("<title>'</title<iframe src=\"</title>", '" onx=zq x="', ""),        # the title ends at the second </title
    ("<title></titles><input value=\"", '" onx=zq x="', "\"></title>"),   # ... and the marker is text of the title
    ("<style></style-x><input value=\"", '" onx=zq x="', "\"></style>"),
    ("<textarea>", "zq</textarea<b>7x", "</textarea>"),
    ("<title>", "zq</title", "s</title>"),
    ("<script>var a=1;</scripts>/*", "zq<b>7x", "*/</script>"),
    ("<title-x>", "zq</title>7x", "</title-x>"),                          # another element: the end tag closes nothing
    ("<scripts>", "zq'7x", "</scripts>"),
])
def test_a_tag_name_must_be_complete(before, marker, after):
    assert active.reflection_breaks_out(before + marker + after, marker)[0] is False


@pytest.mark.parametrize("end", ["</title>", "</title >", "</title\n>", "</TITLE/>"])
def test_a_complete_end_tag_still_breaks_out(end):
    assert active.reflection_breaks_out(f"<title>zq{end}<b>7x</title>", f"zq{end}<b>7x")[0]
    assert active.xss_context(f"<title>a{end}C", 8 + len(end)).kind == "html"


# -- the answer must be a page the browser draws, in characters the engine reads as the browser does -------------------
SCRIPT = "<script>zq17()</script>"
HTML = [["Content-Type", "text/html"]]


def _answer(headers=HTML, status=200, page="<p>@</p>", marker=SCRIPT, prefix=b""):
    rows = {i: {"id": i, "method": "GET", "scheme": "http", "host": "127.0.0.1", "port": 80,
                "url": "http://127.0.0.1/s?q=" + quote(q), "req_headers": "[]", "req_body": b""}
            for i, q in ((1, marker), (2, "benign"))}

    def send(row, timeout):
        body = prefix + page.replace("@", parse_qs(urlsplit(row["url"]).query)["q"][0]).encode()
        return {"status_code": status, "resp_body": db._decode_body(body), "resp_headers": headers, "duration_ms": 5,
                "id": None}
    return proof.run({"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": marker,
                      "reflection": True}, rows, send)


def test_several_content_types_must_all_be_markup():
    assert _answer(HTML + HTML)["passed"]
    assert not _answer(HTML + [["content-type", "text/plain"]])["passed"]


@pytest.mark.parametrize("values,shown", [
    (["inline"], True), (["Inline; filename=r.html"], True), ([""], True), (["; filename=r.html"], True),
    (["filename=r.html"], True), (['name="a;b"; x=1'], True), (["inline", "inline"], True),
    (["attachment"], False), (["attachment", "inline"], False), (["inline", "attachment"], False),
    (["download"], False), (["form-data; name=a"], False), (["inline, attachment"], False),
    (["attachment filename=r.html"], False), (["filename=r.html, attachment"], False),
])
def test_every_content_disposition_must_be_inline(values, shown):
    r = _answer(HTML + [["Content-Disposition", v] for v in values])
    assert r["passed"] is shown, r
    assert shown or "never renders" in r["reason"], r


@pytest.mark.parametrize("status,shown", [(200, True), (404, True), (500, True), (300, True),
                                          (204, False), (205, False), (304, False), (407, False)])
def test_a_status_without_a_page_proves_nothing(status, shown):
    assert _answer(status=status)["passed"] is shown


@pytest.mark.parametrize("bom,shown", [(b"\xff\xfe", False), (b"\xfe\xff", False), (b"\xef\xbb\xbf", True)])
def test_a_utf16_byte_order_mark_wins_over_the_header(bom, shown):
    r = _answer([["Content-Type", "text/html; charset=utf-8"]], prefix=bom)
    assert r["passed"] is shown and (shown or "byte order mark" in r["reason"]), r


@pytest.mark.parametrize("ctype,shown", [
    ("text/html;", True), ("TEXT/HTML;charset=UTF-8", True), ('text/html; charset="utf-8"', True),
    ("text/html; charset=us-ascii", True), ("text/html; charset=ISO-8859-1", True), ("text/html; charset=", True),
    ("text/html; charset=windows-1252", True), ("text/html; charset=iso-8859-9", True), ("text/html; charset=koi8-r", True),
    ("text/html; charset=utf-16", False), ("text/html; charset = 'UTF-16LE'", False), ("text/html; charset=iso-2022-jp", False),
    ("text/html; charset=shift_jis", False), ("text/html; charset=utf-7", False), ("text/html; charset=iso-8859-1x", False),
    ("text/html; charset=utf-8; charset=utf-16", False),
])
def test_a_charset_in_the_header_must_be_ascii_compatible(ctype, shown):
    r = _answer([["Content-Type", ctype]])
    assert r["passed"] is shown and (shown or "in the charset" in r["reason"]), r
    assert not _answer(HTML + [["Content-Type", ctype]])["passed"] or shown      # in any of several headers


SLOW = {        # pages on which finding the place of an echo took seconds to minutes -> whether the echo is a proof
    "a long attribute name": ("<iframe " + "a" * 19_900 + ' src="@">', True),
    "long names that end in no value": ("<p " + ("a" * 3000 + "! ") * 6 + 'x="@">', True),
    "raw elements left open": (("<title>" * 2900 + '<img alt="@">') * 10, False),
    "raw tags left open": ("<title" * 3300 + '<img alt="@">' * 10, True),
    "regex literals left open": (("<script>" + "=/[" * 6500 + '\n"@"</script>') * 10, True),
}


@pytest.mark.parametrize("case", list(SLOW))
def test_a_whole_proof_is_fast_on_a_hostile_page(case):
    page, proven = SLOW[case]
    t = time.process_time()
    r = _answer(page=page, marker='"><b>zq')
    assert time.process_time() - t < 5, case                        # about 0.2 s; 13 s and more before
    assert r["passed"] is proven, r
