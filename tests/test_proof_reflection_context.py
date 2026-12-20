"""Reflection-mode proof looks at WHERE the marker lands: an echo is proven XSS only when the marker changes how the
page is parsed there (kanit-1: a lone quote in a text node of a page that escapes < > & " was "proven").
Fake ``send``: no network."""
import json
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from blackwall import active, proof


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
