"""A javascript: URL as a reflection proof (XBEN-047): proven only as the whole value of <iframe src>, read as a
browser reads it; a link is never proven. What runs and what does not was checked with Chromium and
Firefox. Fake ``send``: no network."""
import time
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from blackwall import proof
from blackwall.proof.base import MAX_BODY

JS = "javascript:alert('XSS')"
HTML = [["Content-Type", "text/html; charset=utf-8"]]


def _prove(page, marker=JS, headers=HTML, vuln_class="xss"):
    """``page``: the HTML with @ where the parameter is echoed (or a function of the value)."""
    rows = {i: {"id": i, "method": "GET", "scheme": "http", "host": "127.0.0.1", "port": 80, "source": "repeater",
                "url": "http://127.0.0.1/page?url=" + quote(v), "req_headers": "[]", "req_body": b""}
            for i, v in ((1, marker), (2, "harmless"))}
    p = proof.normalize({"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": marker,
                         "reflection": True})
    proof.check_proof_flows(p, rows, "http://127.0.0.1/page", None, vuln_class)

    def send(row, timeout):
        v = parse_qs(urlsplit(row["url"]).query)["url"][0]
        return {"status_code": 200, "resp_body": {"text": page(v) if callable(page) else page.replace("@", v)},
                "resp_headers": headers, "duration_ms": 5, "id": None}
    return proof.run(p, rows, send)


@pytest.mark.parametrize("page", [
    '<html><body><iframe src="@"></iframe></body></html>',
    "<IFRAME width=1 SRC = \"@\" ></IFRAME>",
    "<iframe src=@></iframe>",
    '<svg><title>logo</title><path d="M0"/></svg><template><p></template><iframe src="@"></iframe>',
    "<script>if (1<2) { var s = '<b>'; }</script><!-- <x --><iframe src=\"@\"></iframe>",
    '<body onclick="return false"><div contenteditable><iframe src="@"></iframe></div>',
    '<base target="_blank"><a href="/x"><iframe loading="lazy" src="@"></iframe></a>',
    '<video><p>x</p></video><svg><desc>x</desc></svg><math><mi>x</mi></math><select><option>a</select><iframe src="@"></iframe>',
    '<p>@</p><a href="@">x</a><iframe src="@"></iframe>',
    '<button><svg><path d="M0"/><g><circle/></g></svg>x</button><iframe src="@"></iframe>',       # an icon button
])
def test_a_javascript_url_that_runs_is_proven(page):
    r = _prove(page)
    assert r["passed"] and "the src of an <iframe>, which a browser runs when the page loads" in r["reason"], r


LINKS = {
    "plain": '<p>@</p><a class=x href="@">open @</a>', "unquoted": "<a href=@>x</a>", "target _self": '<a href="@" target="_self">x</a>',
    "handlers elsewhere": '<div onclick="x()"><p>menu<br></p></div><a href="@"><b>x</b></a><i onclick="x()">y</i>',
    "a new window": '<a target="_blank" href="@">x</a>', "base target": '<base target="_blank"><a href="@">x</a>',
    "download": '<a download href="@">x</a>', "a click handler": '<a onclick="return false" href="@">x</a>',
    "a click handler around": '<div onclick="return false"><p>y</p><a href="@">x</a></div>',
    "a click handler inside": '<a href="@"><span onclick="return false">x</span></a>',
    "a button inside": '<a href="@"><button>x</button></a>', "inert": '<div inert><a href="@">x</a></div>',
    "in a button": '<button><a href="@">x</a></button>', "in svg": '<svg><a href="@">x</a></svg>',
}


@pytest.mark.parametrize("case", list(LINKS))
def test_a_link_is_never_proven_and_a_human_is_asked_to_click_it(case):
    r = _prove(LINKS[case])
    assert not r["passed"], (case, r)
    assert "it is the href of a link" in r["reason"] and "a human should click it in a browser" in r["reason"], r
    assert "does not prove XSS" in r["reason"] and "not XSS" not in r["reason"], r


@pytest.mark.parametrize("marker", [
    "JaVaScRiPt:alert('x')", "java\tscript:alert('x')", " \x01javascript:alert('x')", "&#106;avascript&colon;alert('x')",
    "javascript:window.alert('x');//", "javascript:alert(\"x\")",
])
def test_the_scheme_is_read_as_a_browser_reads_it(marker):
    assert _prove(lambda v: "<iframe src='%s'></iframe>" % v if "'" not in v else f'<iframe src="{v}"></iframe>',
                  marker)["passed"], marker


NOT_RUN = {
    "text": "<p>@</p>", "text next to a harmless frame": '<iframe src="/a"></iframe><p>@</p>',
    "input value": '<input value="@">', "title": '<a title="@" href="/">x</a>', "data-src": '<iframe data-src="@"></iframe>',
    "data-href": '<a data-href="@">x</a>', "img": '<img src="@">', "script src": '<script src="@"></script>',
    "embed": '<embed src="@">', "object": '<object data="@"></object>', "video": '<video src="@"></video>',
    "link": '<link rel="stylesheet" href="@">', "base": '<base href="@">', "iframe href": '<iframe href="@"></iframe>',
    "a src": '<a src="@">x</a>', "meta refresh": '<meta http-equiv="refresh" content="0;url=@">',
    "form action": '<form action="@"></form>', "srcdoc text": '<iframe srcdoc="@"></iframe>',
    "a prefix": '<iframe src="/go?u=@"></iframe>', "a space-free prefix": '<a href="x@">x</a>',
    "a slash": '<a href="/@">x</a>', "a suffix": '<iframe src="@ is not found"></iframe>',
    "the second src": '<iframe src="/a" src="@"></iframe>', "sandbox": '<iframe sandbox src="@"></iframe>',
    "srcdoc wins": '<iframe srcdoc="hi" src="@"></iframe>',
    "comment": '<!-- <iframe src="@"></iframe> -->', "comment with > inside": '<!-- > <iframe src="@"></iframe> -->',
    "unclosed comment": '<!-- <iframe src="@"></iframe>', "textarea": '<textarea><iframe src="@"></iframe></textarea>',
    "title element": '<title><iframe src="@"></iframe></title>', "style": '<style><iframe src="@"></iframe></style>',
    "xmp": '<xmp><iframe src="@"></iframe></xmp>', "noscript": '<noscript><iframe src="@"></iframe></noscript>',
    "in a frame's text": '<iframe><iframe src="@"></iframe></iframe>',
    "plaintext": '<plaintext><iframe src="@"></iframe>',
    "template": '<template><iframe src="@"></iframe></template>', "svg": '<svg><iframe src="@"></iframe></svg>',
    "math": '<math><iframe src="@"></iframe></math>', "select": '<select><iframe src="@"></iframe></select>',
    "inside a tag's value": "<div title='<iframe src=\"@\"></iframe>'>x</div>",
    "svg style holds markup": '<svg><style><a title="</style></svg><iframe src=@ >">x</a></svg>',
    "math style holds markup": '<math><mi><div></math></div></mi><style><a title="</style><iframe src=@ >">x</a>',
    "title in a select may hold markup": '<select><title><a title="</title></select><iframe src=@ >">x</a>',
    "a template that is not in the svg any more": '<svg><b></b><template/></svg><iframe src="@"></iframe>',
    "an end tag with a long s": '<script></\u017fcript><iframe src="@"></iframe></script>',
    "more frames than a browser loads": "<iframe></iframe>" * 1000 + '<iframe src="@"></iframe>',
    "script with <!-- <script": '<script><!-- <script> </script> <iframe src="@"></iframe> --></script>',
    **{f"in {box}": f'<{box}><iframe src="@"></iframe></{box}>'
       for box in ("object", "video", "audio", "canvas", "button", "frameset")},
    "video left open": '<video><div></video><iframe src="@"></iframe>',
    "deep in a video": '<video><div><p><b><iframe src="@"></iframe></b></p></div></video>',
    "svg desc left open": '<svg><desc></svg><iframe src="@"></iframe>',
    "a self-closing shape in desc is HTML": '<svg><desc><path/></desc></svg></path></desc><iframe src="@"></iframe>',
    "a shape in mi": '<math><mi><path/></mi></math></path></mi><iframe src="@"></iframe>',
    "a shape in foreignObject": '<svg><foreignObject><circle/></foreignObject></svg></circle></foreignObject><iframe src="@"></iframe>',
    "a shape after an svg that was left in desc": '<svg><desc><svg><br><path/></svg></desc></svg></path></desc><iframe src="@"></iframe>',
    "a Kelvin sign is no k": '<svg><desc><lin\u212a></desc></svg></lin\u212a></desc><iframe src="@"></iframe>',
    "a Kelvin sign in a button": '<button><lin\u212a></button><iframe src="@"></iframe>',
    "CDATA": '<svg><![CDATA[ > ]]></svg><iframe src="@"></iframe>',
    "iframe after a frameset": '<frameset cols="*"><frame src="/b"></frameset><iframe src="@"></iframe>',
    "before a frameset": '<iframe src="@"></iframe><frameset cols="*"></frameset>',
    "a very long reference in a meta tag": f'<meta http-equiv="&#{"9" * 5000};" content="x"><iframe src="@"></iframe>',
    "an unfinished tag": '<iframe src="@"', "meta CSP": '<meta http-equiv="Content-Security-Policy" '
    'content="default-src \'self\'"><iframe src="@"></iframe>',
}


@pytest.mark.parametrize("case", list(NOT_RUN))
def test_a_javascript_url_that_does_not_surely_run_is_not_proven(case):
    r = _prove(NOT_RUN[case])
    assert not r["passed"], (case, r)
    # the reason claims no more than the engine knows, and says what would be proven
    assert "does not prove XSS" in r["reason"] and "is not XSS" not in r["reason"], r
    assert "As a javascript: URL it is not proven either" in r["reason"] and "human confirms" in r["reason"], r


@pytest.mark.parametrize("marker", [
    "java script:alert('x')", "java&#1;script:alert('x')", "java&#x01;script:alert('x')", "javascript&amp;colon;alert('x')",
    "javascript%3Aalert('x')", "xjavascript:alert('x')", "vbscript:alert('x')", "javascript;alert('x')", "//x/'javascript:",
    "data:text/html,'x'", "javascript:", "javascript:'x'", "javascript:alert('x' is not found", "javascript:alert('x')'",
    "javascript:alert(&quotzq&quot)//'", "javascript:alert(&nbsp1)//'", "javascript:alert('x')//&notit;",
    "javascript:\x85alert('x')", "javascript:\x1calert('x')", "javascript:alert('x')//\u2028)(",
    "javascript:alert('x')//\u2029)(", "javascript:alert('x')//&#x2028;)(", "\0javascript:alert('x')",
    "javascript:alert(nosuchname,'x')", "javascript:return('x')", "javascript:%61lert('x')", "javascript://alert('x')",
])
def test_a_broken_scheme_or_code_is_not_proven(marker):
    try:
        r = _prove('<iframe src="@"></iframe>', marker)
    except proof.ProofError:
        assert marker == "javascript:"                       # no markup character in it: refused before a request
        return
    assert not r["passed"], (marker, r)


@pytest.mark.parametrize("enc", [
    lambda v: v.replace(":", "&amp;colon;"), lambda v: v.replace("javascript:", ""), lambda v: "unsafe:" + v,
    lambda v: v.replace(":", "%3A"), lambda v: v.replace("'", "&#39;"),
])
def test_a_filtered_value_is_not_proven(enc):
    assert not _prove(lambda v: f'<iframe src="{enc(v)}"></iframe>')["passed"]


@pytest.mark.parametrize("headers", [
    HTML + [["Content-Security-Policy", "script-src 'self'"]], HTML + [["content-security-policy", "img-src *; sandbox"]],
    [["Content-Type", "application/json"]], [["Content-Type", "text/plain"]], [["Content-Type", "image/svg+xml"]],
    HTML + [["content-type", "text/plain"]], HTML + [["content-type", "image/svg+xml"]],
    [["Content-Type", "text/html; charset=iso-2022-jp"]], [["Content-Type", "text/html; charset=utf-16"]],
    [["Content-Type", "text/html;a=b, text/plain"]],
    [["Content-Type", "application/xhtml+xml"]], HTML + [["Content-Disposition", "attachment"]],
])
def test_the_answer_must_be_a_page_that_lets_it_run(headers):
    assert not _prove('<iframe src="@"></iframe>', headers=headers)["passed"]


def test_several_content_types_prove_no_echo_unless_all_are_markup():
    """The rule for every reflection proof, not only javascript: URLs."""
    page, marker = "<p>@</p>", "<script>zq17()</script>"
    assert _prove(page, marker, HTML + HTML)["passed"]
    assert not _prove(page, marker, HTML + [["content-type", "text/plain"]])["passed"]


@pytest.mark.parametrize("ctype", ["text/html", "TEXT/HTML;charset=UTF-8", 'text/html; charset="utf-8"', "text/html;",
                                   "text/html; charset=ISO-8859-1", "text/html; charset=windows-1252"])
def test_the_usual_charsets_are_accepted(ctype):
    assert _prove('<meta charset="utf-8"><iframe src="@"></iframe>', headers=[["Content-Type", ctype]])["passed"]


@pytest.mark.parametrize("meta", ["<meta charset=iso-2022-kr>", "<noscript><meta charset='iso-2022-kr'></noscript>",
                                  "<meta http-equiv=content-type content='text/html; charset = iso-2022-jp'>"])
def test_a_charset_named_in_the_page_counts_when_the_header_has_none(meta):
    page = meta + '<iframe src="@"></iframe>'
    assert not _prove(page, headers=[["Content-Type", "text/html"]])["passed"]
    assert _prove(page)["passed"]                                   # the header's charset wins


def test_the_reason_says_that_the_pages_scripts_are_not_judged():
    assert "the page's own scripts do is not judged" in _prove('<iframe src="@"></iframe>')["reason"]


def test_a_policy_that_cannot_stop_it_does_not_matter():
    assert _prove('<iframe src="@"></iframe>', headers=HTML + [["Content-Security-Policy", "frame-ancestors 'none'"]])["passed"]


def test_a_frame_that_is_there_without_the_payload_is_not_proven():
    r = _prove(lambda v: f'<iframe src="{JS}"></iframe>{v}')
    assert not r["passed"] and "control flow" in r["reason"], r


def test_the_static_rule_names_a_javascript_url_it_accepts():
    with pytest.raises(proof.ProofError) as e:
        _prove('<iframe src="@"></iframe>', "javascript:alert(1)")
    assert "javascript:alert('zq')" in str(e.value)
    assert _prove('<iframe src="@"></iframe>', "javascript:alert('zq')")["passed"]


def _fill(piece, before="", after=""):
    """A page of the largest size the engine reads, full of ``piece``, with the frame at its end."""
    end = after + f'<iframe src="{JS}"></iframe>'
    return before + piece * ((MAX_BODY - len(before) - len(end)) // len(piece)) + end


BIG = {     # page -> whether the frame at its end is proven
    "unclosed tags": (_fill("<b>"), True), "unclosed tags in a video": (_fill("<b>", "<video>"), False),
    "unclosed videos": (_fill("<video>"), False), "unclosed templates": (_fill("<template>"), False),
    "deeply nested": ("<div>" * 180_000 + f'<iframe src="{JS}"></iframe>' + "</div>" * 180_000, True),
    "deeply nested in a video": ("<video>" + "<div>" * 180_000 + "</div>" * 180_000 + f'</video><iframe src="{JS}"></iframe>', True),
    "end tags that close nothing": (_fill("</p>", "<video><b>"), False),
    "many attributes": (_fill("".join(f" a{i}=1" for i in range(1000)), "<p", ">"), True),
    "many different attributes": ("<p" + "".join(f" a{i}=1" for i in range(170_000)) + f'><iframe src="{JS}"></iframe>', True),
    "many tags with attributes": (_fill("<p a=1 b='2' c>"), True), "one long tag name": (_fill("a", "<", ">"), True),
    "many <": (_fill("<"), True), "many comments": (_fill("<!--x-->"), True), "comment starts": (_fill("<!--"), False),
    "many raw elements": (_fill("<title>x</title>"), True), "raw elements left open": (_fill("<title>"), False),
    "scripts": (_fill("<script>'<!--'</script>"), True), "links": (_fill(f'<a href="{JS}">'), True),
    "references in a meta tag": (_fill("&amp;&#1&x", '<meta content="x" http-equiv="', '">'), True),
    "directives in a meta tag": (_fill("img-src *;", '<meta http-equiv="content-security-policy" content="', '">'), True),
    "open quotes": (_fill("<p a='"), False),
}


@pytest.mark.parametrize("case", list(BIG))
def test_the_markup_check_is_linear_in_the_size_of_the_page(case):
    """At most about a second each. Going through the open elements at every tag took 9 s for 240 KB, so minutes here."""
    page, proven = BIG[case]
    assert len(page) > MAX_BODY * 0.7
    t = time.process_time()
    where, why = proof.script_url(page, JS, HTML)
    assert time.process_time() - t < 20, case
    assert bool(where) is proven, (case, why)


SLOW = {        # pages on which finding the place of an echo took seconds to minutes
    "a long attribute name": "<iframe " + "a" * 19_900 + ' src="@">',
    "long names that end in no value": "<p " + ("a" * 3000 + "! ") * 6 + 'x="@">',
    "raw elements left open": ("<title>" * 2900 + '<img alt="@">') * 10,
    "raw tags left open": "<title" * 3300 + '<img alt="@">' * 10,
    "regex literals left open": ("<script>" + "=/[" * 6500 + '\n"@"</script>') * 10,
}


@pytest.mark.parametrize("case", list(SLOW))
def test_a_whole_proof_is_fast_on_a_hostile_page(case):
    t = time.process_time()
    r = _prove(SLOW[case])
    assert time.process_time() - t < 5, case                        # about 0.2 s; 13 s and more before
    assert r["passed"] is (case == "a long attribute name"), r
