"""Reflected XSS context inside <script>: JS comments, legacy ``<script><!--`` and regex literals do not make a
safely escaped string look breakable (no false firm XSS), and a real breakout there is still found."""
import asyncio
import json
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from blackwall import active


def _scan(page):
    """check_xss on one query parameter of a page built by ``page(q)``; returns [(confidence, evidence)]."""
    url = "http://t.example/p?q=x"

    async def send(u, headers, body):
        q = parse_qs(urlsplit(u).query, keep_blank_values=True).get("q", [""])[0]
        return active.Resp(200, page(q), [("Content-Type", "text/html")], 0.01)

    hits = []

    def report(itype, ip, payload, evidence, r, confidence="firm"):
        hits.append((confidence, evidence))
    base = active.Base(method="GET", url=url, headers=[], body=b"")
    b1, b2 = asyncio.run(send(url, [], b"")), asyncio.run(send(url, [], b""))
    c = active.Ctx(base=base, send=send, report=report, oast_new=lambda n: None, baseline=b1, baseline2=b2,
                   stable=active.similar(b1, b2))
    asyncio.run(active.check_xss(c, active.insertion_points(base, ("query",))[0]))
    return hits


def _dq_escaped(q):
    return q.replace("\\", "\\\\").replace('"', '\\"').replace("<", "\\u003c").replace("\n", "\\n")


def _sq_escaped(q):
    return q.replace("\\", "\\\\").replace("'", "\\'").replace("<", "\\u003c").replace("\n", "\\n")


def _php_json(q):                     # PHP json_encode default: " \ / escaped, < > ' left alone
    return json.dumps(q, ensure_ascii=False).replace("/", "\\/")


@pytest.mark.parametrize("comment", ["// don't cache this", "/* it's cached */", "var re = /'/;"])
def test_apostrophe_in_js_comment_or_regex_is_not_an_open_string(comment):
    # kanit-2: the apostrophe used to look like an open '-string, so a probe harmless inside "..." was "firm"
    assert _scan(lambda q: f"<html><body><script>\n{comment}\nvar q = \"{_dq_escaped(q)}\";\n</script></body></html>") == []
    assert _scan(lambda q: f"<html><body><script>\n{comment}\nvar q = '{_sq_escaped(q)}';\n</script></body></html>") == []


def test_unescaped_js_string_after_a_comment_is_still_firm():
    hits = _scan(lambda q: f"<html><body><script>\n// don't cache this\nvar q = \"{q}\";\n</script></body></html>")
    assert hits and hits[0][0] == "firm" and 'quote "' in hits[0][1]


def test_legacy_script_html_comment_is_script_not_comment():
    # kanit-3: <script><!-- ... //--></script> made a JSON-encoded JS string look like an HTML comment
    legacy = lambda enc: (lambda q: f"<html><body><script type=\"text/javascript\"><!--\nvar q = {enc(q)};\n"
                                    f"document.title = q;\n//--></script></body></html>")
    assert _scan(legacy(_php_json)) == []
    hits = _scan(legacy(lambda q: '"' + q + '"'))           # no escaping at all: a real breakout
    assert hits and hits[0][0] == "firm" and "context: script" in hits[0][1]


def test_reflection_in_a_js_line_comment_needs_a_newline_or_script_close():
    # the reflection sits in a // comment: ;bwx(1); there is not code. Newlines stripped and < escaped: no XSS
    safe = lambda q: (f"<html><body><script>\n// searched: {q.replace(chr(10), ' ').replace('<', '&lt;')}\n"
                      f"var a = 1;\n</script></body></html>")
    assert _scan(safe) == []
    raw = lambda q: f"<html><body><script>\n// searched: {q}\nvar a = 1;\n</script></body></html>"
    hits = _scan(raw)
    assert hits and hits[0][0] == "firm"


def test_js_and_html_context_classifier():
    t = ("<script>/* it's */ var a='C'; var r=/'/; var s=\"C\"; // C\n/* C */ var d = 4 / 2; var e = 'C';"
         "</script><script><!--\nvar f=\"C\";\n//--></script>"
         "<script>// <!-- not a comment opener\n</script><p>C</p><a title=a\"C>")
    got = [active.xss_context(t, m.start()) for m in re.finditer("C", t)]
    kinds = [(g.kind, g.quote) for g in got]
    assert kinds == [("script", "'"), ("script", '"'), ("script", "//"), ("script", "/*"), ("script", "'"),
                     ("script", '"'), ("html", ""), ("attr", "")]
