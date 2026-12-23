"""The HTML reader behind the XSS contexts (``blackwall/htmlread.py``) on hostile pages: it follows the states a
browser's tokenizer has. A wrong context is false evidence: an echo that breaks nothing is "proven", or a scanner probe
is "firm". Random pages were compared with Chromium when it was written."""
import html
import re
import time

import pytest

from blackwall import active
from blackwall.htmlread import unescape
from blackwall.recon import extract_title
from test_scanner_xss_jsctx import _scan

ATTR = '" onfocus=zq17() x="'
TAG = "zq<img src=x onerror=zq17()>"


def _breaks(page, marker):
    return active.reflection_breaks_out(page.replace("@", marker), marker)[0]


def _ctx(page):
    """(kind, quote, attribute or element) at the ``@`` of ``page``."""
    c = active.xss_context(page, page.index("@"))
    return c.kind, c.quote, c.attr or c.tag


# -- the marker lands where it breaks nothing ------------------------------------------------------------------------
@pytest.mark.parametrize("page,marker", [
    # "<x" inside an open attribute value is text of the value, not a tag
    ("<a title='<b c=\"@'>t</a>", ATTR),
    ("<a title=\"<b c='@\">t</a>", "' onfocus=zq17() x='"),
    ("<a title='<b>@'>t</a>", TAG),
    ("<a title='<!-- '>x</a><p title='@'>", TAG),
    ("<a title='<script>'>x</a><p title='@'>", ATTR),
    ("<a title='<title>'><i title='@'>", "</title>" + TAG),
    # a raw text element ends only at its own end tag
    ("<textarea><script></textarea><p title='@'>", ATTR),
    ("<textarea><script>\"@</textarea>", '";zq17();//'),
    ("<title><style></title><p title='@'>", "</style>" + TAG),
    ("<title><!--</title><p title='@'>", "-->" + TAG),
    ("<style><textarea></style><p title='@'>", "</textarea>" + TAG),
    ("<noscript><p title=\"@\"></noscript>", ATTR),
    ("<xmp>@</xmp>", TAG),
    ("<iframe>@</iframe>", TAG),
    ("<noembed><a b='@'></noembed>", "'><b>zq"),
    ("<noframes>@</noframes>", TAG),
    ("<noscript>@</noscript>", TAG),
    ("<plaintext></plaintext>@", TAG),
    ("<noscript><!--</noscript><p title='@'>", "-->" + TAG),
    ("<!-- <title> --><p title='@'>", "</title>" + TAG),
    # <script><!--<script> : the first </script> does not end the element
    ("<script>/*<!--<script></script>@*/</script>", TAG),
    # a tag that is never closed is dropped by the browser
    ("<input value=\"@", ATTR),
    # attributes of an end tag do nothing
    ("</p title=\"@\">", ATTR),
])
def test_an_echo_that_breaks_nothing(page, marker):
    assert not _breaks(page, marker), active.reflection_breaks_out(page.replace("@", marker), marker)


# -- the marker does leave its place ---------------------------------------------------------------------------------
@pytest.mark.parametrize("page,marker", [
    ("<a title=\"<b c='@\">t</a>", ATTR),
    ("<a title='<b c=\"@'>t</a>", "' onfocus=zq17() x='"),
    ("<a title='<title>'>@</a>", TAG),
    ("<a title='<!--'>@</a>", TAG),
    ("<textarea><script></textarea>@", TAG),
    ("<title><style></title>@", TAG),
    ("<title><!--</title>@", TAG),
    ("<!-->@<!-- -->", TAG),
    ("<!--->@<!-- -->", TAG),
    ("<!-- --!>@<!-- -->", TAG),
    ("<!--x>@-->", "--!>" + TAG),
    ("<noscript>@</noscript>", "</noscript>" + TAG),
    ("<xmp>@</xmp>", "</XMP >" + TAG),
    ("<iframe>@</iframe>", "</iframe/>" + TAG),
    ("<script>/*<!--<script></script>@*/</script>", "</script>" + "</script>" + TAG),
    ("<script><!--<script>--></script>@", TAG),
    ("</p title=\"@\">", "\">" + TAG),
    ("<svg><title>@</title></svg>", TAG),
    ("<svg><style>@</style></svg>", TAG),
    ("<svg><![CDATA[@]]></svg>", "]]>" + TAG),
    ("<svg><path d=''/></svg><title>@</title>", "</title>" + TAG),
])
def test_a_real_breakout(page, marker):
    assert _breaks(page, marker)


@pytest.mark.parametrize("page,want", [
    ("<a title='<b c=\"@'>", ("attr", "'", "title")),
    ("<a b=\"x\"c='@'>", ("attr", "'", "c")),
    ("<a/b/c=@>", ("attr", "", "c")),
    ("<a =b=@>", ("attr", "", "")),
    ("<a b = '@'>", ("attr", "'", "b")),
    ("<a b=x @>", ("attr", "", "")),
    ("<a b=>@", ("html", "", "")),
    ("<A HREF=@>", ("attr", "", "href")),
    ("<TextArea>@", ("rawtext", "", "textarea")),
    ("<title>a</title x='>'>@", ("html", "", "")),
    ("<noscript>@</noscript>", ("rawtext", "", "noscript")),
    ("<title>&lt;/title>@", ("rawtext", "", "title")),
    ("<!doctype html \"@\">", ("comment", "", "")),
    ("<?php '@' ?>", ("comment", "", "")),
    ("</ @>", ("comment", "", "")),
    ("a < b @", ("html", "", "")),
    ("<p>1<2 '@'", ("html", "", "")),
    ("<script\n>'@'</script>", ("script", "'", "")),
    ("<script>'</script>@", ("html", "", "")),
    ("<svg><script>a='@'</script></svg>", ("script", "'", "")),
    ("<svg><desc><style>@", ("rawtext", "", "style")),
    ("<svg><g><p><style>@", ("rawtext", "", "style")),              # <p> ends the svg
    ("<svg><style/>@</svg>", ("html", "", "")),
    ("<math><mi><title>@", ("rawtext", "", "title")),
    ("<svg><![CDATA[<a b='@']]></svg>", ("cdata", "", "")),
    ("<![CDATA[@]]>", ("comment", "", "")),
])
def test_context(page, want):
    assert _ctx(page) == want


# -- where browsers or the light reader may read something else, nothing is proven --------------------------------------
@pytest.mark.parametrize("page,marker", [
    ("<div><svg></div><style>@</style>", TAG),                       # is the svg still open?
    ("<div><svg></div><style>@</style>", "</style>" + TAG),
    ("<select><title>@</title></select>", "</title>" + TAG),         # old browsers ignore a <title> in a <select>
    ("<frameset><title>@</title>", "</title>" + TAG),                # a frameset page draws nothing else
    ("<svg><foreignObject><div></foreignObject><style>@", TAG),
])
def test_a_doubtful_place_is_no_proof(page, marker):
    broke, ctxs = active.reflection_breaks_out(page.replace("@", marker), marker)
    assert not broke and "not certain" in active.describe_xss_context(ctxs[0])


def test_after_the_doubtful_part_the_reader_is_certain_again():
    assert _breaks("<div><svg></div></svg><p>@</p>", TAG)
    assert _breaks("<div><svg></div></svg><title>@</title>", "</title>" + TAG)
    assert _breaks("<select><option>a</select><title>@</title>", "</title>" + TAG)


# -- hostile sizes ----------------------------------------------------------------------------------------------------
N = 2_000_000
HOSTILE = ["<", "<a ", "<a>", "<a b='", "<a b='<a b=\"", "<title>", "<title></titl", "<!--", "<!-", "--", "</a ", "</", "<svg>",
           "<svg></x>", "<svg><g>", "<svg><desc>", "<svg><desc><b></g>", "<svg></div><g></y>", "<script>", "<script><!--",
           "<script>/", "<script>/a\n", "<script><!--<script>", "a=", "= ", "<a b", "\"'", "<select><svg>", "<svg><![CDATA[",
           "<math><mi><svg>", "<a\t\t\t", "/*", "//\n", "<svg><script>a<!---->", "<svg></b><style><b></style>", "`${", "}/a/", "(",
           "<template><col>", "<svg><desc><li><p>"]


@pytest.mark.parametrize("unit", HOSTILE)
@pytest.mark.parametrize("head", ["", "<script>", "<svg>", "<a b"])
def test_time_is_linear(unit, head):
    def cost(n):
        page = head + unit * (n // len(unit)) + "zq\"<'>7" * 12
        t = time.process_time()
        active.reflection_breaks_out(page, "zq\"<'>7")
        return time.process_time() - t
    small, big = (min(cost(n) for _ in range(2)) for n in (N // 16, N // 4))        # (the better of two: a busy machine)
    assert big < 0.3 or big < 12 * small, (small, big)               # linear: 4 times; quadratic: 16 times


def test_many_positions_in_one_long_script():
    page = "<script>" + "var a = 'b'; // c\n" * 50_000 + "'" + "\"" * 300 + "'</script>"
    t = time.process_time()
    assert not active.reflection_breaks_out(page, '"' * 300)[0]
    assert time.process_time() - t < 5


# -- the scanner uses the same reader ------------------------------------------------------------------------------------
@pytest.mark.parametrize("page,firm", [
    ("<a title='<b c=\"@'>t</a>", False), ("<noscript><p title=\"@\"></noscript>", False),
    ("</p title=\"@\">", False), ("<p>@</p>", True), ("<noscript>@</noscript>", True), ("</p title=\"@\">!", True)])
def test_scanner_verdict(page, firm):
    # the first three pages leave only the other quote / the quote alone unescaped
    enc = (lambda q: q) if firm else (lambda q: re.sub("[<>']", "", q))
    hits = _scan(lambda q: page.replace("@", enc(q)))
    assert any(h[0] == "firm" for h in hits) is firm, hits


def test_scanner_says_when_the_place_is_not_certain():
    hits = _scan(lambda q: f"<div><svg></div><style>{q}</style>")
    assert [h[0] for h in hits] == ["tentative"] and "not certain" in hits[0][1]


# -- the script an echo stands in ----------------------------------------------------------------------------------------
SQ, DQ = "zq';zq17();//", 'zq";zq17();//'


@pytest.mark.parametrize("page,marker", [
    # <!--> closes itself also where the script is escaped already: the </script> behind it is the end
    ("<script><!--a<!--><script></script>\n<p>@</p>", "zq'\"zq"),
    ("<script><!--a<!--><script></script>\n<textarea>@</textarea>", "zq'\"zq"),
    # the quote is not the one of the open string
    ("<script>var a='x\\\r\ny @';</script>", DQ),
    ("<script>function f(){return /'/}; var a='@';</script>", DQ),
    ("<script>var b = typeof /'/; var a='@';</script>", DQ),
    ("<script>if(1)/'/.test(1); var a='@';</script>", DQ),
    ("<script>a.return/2; var b='/'; var a='@';</script>", DQ),
    ("<script>a++/2; var b='/'; var a='@';</script>", DQ),
    ("<script>var a=`${'`'}`; var b='@';</script>", DQ),
    ("<script>var a=`${f({b:`'`})}`; var b='@';</script>", DQ),
    ("<script>{}/'/.test(1); var a='@';</script>", DQ),                  # block or object: not known
    ("<script>var a='\n'; var b='@';</script>", SQ),                      # a syntax error: nothing runs
    # not run as JS, or not at all
    ("<script type='application/json'>{\"a\":\"@\"}</script>", DQ),
    ("<script type='text/&#120;-template'>'@'</script>", SQ),
    ("<script src=x>var a='@';</script>", SQ),
    ("<script nomodule>var a='@';</script>", SQ),
    ("<script language=vbscript>var a='@';</script>", SQ),
    ("<svg><script type=x>var a='@';</script></svg>", SQ),
    ("<script>var a='@';", SQ),
    ("<svg><script>var a='@';</svg>", SQ),
    ("<template><script>var a='@';</script></template>", SQ),
    ("<svg><script>a &amp; '@';</script></svg>", SQ),
    ("<svg><script><![CDATA[var a='@';]]></script></svg>", TAG),
    # everything but <col> is dropped there, also the <title>
    ("<template><col><title></template><p title='@'>x</p>", "zq</title>zq"),
    ("<template><col>@</template>", TAG),
    # the name of a tag alone
    ("<@ class=t>", "zq7731"),
])
def test_an_echo_that_runs_nothing(page, marker):
    assert not _breaks(page, marker), active.reflection_breaks_out(page.replace("@", marker), marker)


SVG = "<svg><foreignObject>%s</foreignObject></svg><script>if(a<b)x='>'</script><p>@</p>"


@pytest.mark.parametrize("page,marker", [
    ("<script><!--<script>x<!---></script><p>@</p>", TAG),
    ("<svg><script><![CDATA[var a='@';]]></script></svg>", SQ),
    ("<svg><script>//<![CDATA[\nvar a='@';\n//]]></script></svg>", SQ),
    ("<svg><script><![CDATA[var a='@';]]></script></svg>", "]]>" + TAG),
    ("<svg><script><!-- x -->var a='@';</script></svg>", SQ),
    ("<svg><script>var a='<g>x</g>@';</script></svg>", SQ),
    ("<script>var a=`@`;</script>", "zq${zq17()}"),
    ("<script>var a=`@`;</script>", "zq`;zq17();//"),
    ("<script type=' Text/JavaScript '>var a='@';</script>", SQ),
    ("<script type=module>var a='@';</script>", SQ),
    ("<script type='' language=x>var a='@';</script>", SQ),
    ("<script type='application/json'>\"@\"</script>", "</script>" + TAG),
    ("<script>var a='\n'; var b='@';</script>", "</script>" + TAG),
    ("<template><table><colgroup><col></table><title>@</title></template>", "</title>" + TAG),
    # the name of a tag
    ("<@ class=t>Hello</div>", "img src=x onerror=zq17() "),
    ("<@>Hello</div>", "img src=x onerror=zq17()"),
    ("<h@>Hello</div>", "1 onclick=zq17() "),
    # an <svg> / <math> that is closed as it should be leaves no doubt
    (SVG % "<div><p>a<p>b</div>", TAG),
    (SVG % "<ul><li>a<li>b</ul>", TAG),
    (SVG % "<table><tr><td>a<tr><td>b</table>", TAG),
    (SVG % "<p>a</b></p>", TAG),
    ("<svg><font id=a></font></svg><style>@</style>", "</style>" + TAG),
    ("<math><annotation-xml encoding='MathML-Content'><ci>x</ci></annotation-xml></math><style>@</style>", "</style>" + TAG),
    # ... and one that is not, only as far as it matters
    ("<div><svg></div><script>if(a<b)x='>'</script><p>@</p>", TAG),
    ("<select><title>a<b></title></select><p>@</p>", TAG),
])
def test_a_script_or_tag_breakout(page, marker):
    broke, ctxs = active.reflection_breaks_out(page.replace("@", marker), marker)
    assert broke and not ctxs[0].doubt, ctxs


@pytest.mark.parametrize("body", ["<b title='", "<!--", "<svg>", "<title>", "<b "])
def test_a_raw_text_that_two_readings_leave_differently_keeps_the_doubt(body):
    assert not _breaks(f"<div><svg></div><style>{body}</style><p>@</p>", TAG)


def test_a_marker_after_a_raw_text_in_the_foreign_font():
    assert _ctx("<svg><font color=x><style>@") == ("rawtext", "", "style")       # <font color> ends the svg
    assert _ctx("<svg><font id=x><style>@") == ("html", "", "")
    assert _ctx("<math><annotation-xml encoding=Text/HTML><style>@") == ("rawtext", "", "style")
    assert _ctx("<math><annotation-xml><svg><title><style>@") == ("rawtext", "", "style")


NO_TAGS = str.maketrans("", "", "<>")


@pytest.mark.parametrize("page,want", [
    # the end tag / the other raw text element has the probe, the place of the echo does not
    (lambda q: f"<a title=\"{html.escape(q)}\">x</a title=\"{q.translate(NO_TAGS)}\">", []),
    (lambda q: f"<title>{html.escape(q)}</title><style>{re.sub('(?i)</style', '', q)}</style>", []),
    (lambda q: f"<script><!--a<!--><script></script>\n<p>{q.translate(NO_TAGS)}</p>", []),
    (lambda q: f"<script type='application/json'>{{\"a\":\"{q.translate(NO_TAGS)}\"}}</script>", []),
    (lambda q: f"<svg><script><![CDATA[var a='{q.translate(NO_TAGS)}';]]></script></svg>", ["firm"]),
    (lambda q: f"<script>var a=`{q.translate(NO_TAGS).replace('`', '')}`;</script>", ["firm"]),
    (lambda q: f"<{q.translate(NO_TAGS)} class=t>x", ["firm"]),
    (lambda q: f"<template><script>var a='{q.translate(NO_TAGS)}';</script></template>", ["tentative"]),
])
def test_scanner_verdict_in_scripts_and_tags(page, want):
    assert [h[0] for h in _scan(page)] == want


# -- the limits of Python are not the ones of a browser --------------------------------------------------------------------
@pytest.mark.parametrize("ref,want", [
    ("&#" + "1" * 5000 + ";", "\ufffd"), ("&#" + "1" * 5000, "\ufffd"), ("&#x" + "1" * 5000 + ";", "\ufffd"),
    ("&#" + "0" * 5000 + "106;", "j"), ("&#" + "0" * 5000 + "106 ", "j "), ("&#X" + "0" * 5000 + "6a;", "j"),
    ("&#" + "0" * 5000 + ";", "\ufffd"), ("&#11141111;", "\ufffd"), ("&#01114109;", "\U0010fffd"), ("&#00000039;", "'"),
])
def test_a_character_reference_of_any_length(ref, want):
    assert unescape(f"a{ref}&amp;b") == f"a{want}&b"             # as Chromium reads them
    assert _ctx(f"<script type='{ref}'>'@'</script>") == ("rawtext", "", "script")
    assert active._file_hit(f"{ref}root&#58;x:0:0:", active.PASSWD)
    assert active.strip_reflections(f"{ref} a&#39;b", ["a'b"]) == f"{ref} "
    assert extract_title(f"<title>a{ref}b</title>".encode()) == f"a{want}b"


def test_a_script_type_behind_many_zeros_is_the_type_it_names():
    assert _breaks("<script type='text/&#" + "0" * 5000 + "106;avascript'>var a='@';</script>", SQ)


def test_unescape_is_linear():
    t = time.process_time()
    for unit in ("&#", "&#0", "0", "&#1"):
        unescape("&#" + unit * 500_000)
    assert time.process_time() - t < 5


def test_json_nested_too_deep_is_no_json():
    assert not active._is_json("[" * 200_000) and not active._is_json("[" * 200_000 + "]" * 200_000)


@pytest.mark.parametrize("attrs,runs", [
    ("for=window event=onload", True), ("event='\n OnLoad() ' for=' WINDOW\t'", True),
    ("for=window event=onclick", False), ("for=document event=onload", False), ("for=window event='onload( )'", False),
    ("for='&nbsp;window' event=onload", False), ("for event", False), ("for=x", True), ("event=x", True),
    ("for=window event=onload src=x", False), ("for=window event=onload type=text/x", False),
])
def test_a_script_for_an_event_runs_only_for_the_load_of_the_window(attrs, runs):
    assert _breaks(f"<script {attrs}>var a='@';</script>", SQ) is runs
