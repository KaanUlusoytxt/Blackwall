"""Whether an echoed ``javascript:`` URL is one a browser runs: the only XSS that needs no character of the marker to
leave the place it lands in.

Accepted is one narrow case: the marker is the WHOLE value of ``<iframe src>``, which runs when the page loads, and the
value, read as a browser reads it, is ``javascript:`` followed by one simple call. Checked with Chromium and Firefox
(2026-12): neither runs a javascript: URL in img / script / embed / video ``src``, link ``href``, object ``data``, a meta
refresh or a ``data-*`` attribute. Both run it in ``<a href>``, ``<area href>``, ``<form action>`` and ``formaction``
after a click, but whether a click gets there depends on the rest of the page (what is around, inside and on top of the
element, its styles and handlers): those are left to a human. Only the markup is read: what the page's own scripts do
(one can keep the iframe from being created) is not judged, and the stored reason says so.

Everything unclear is refused: a refusal costs a candidate, a mistake proves something untrue."""
from __future__ import annotations

import html
import re
from html.entities import html5
from typing import Optional

from blackwall.active import ascii_lower

_WS = "\t\n\f\r "
# elements whose content is text up to their end tag (noscript: scripting is on)
_RAW = frozenset({"script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript"})
# elements in which an iframe is not created or is not an HTML element
_INERT = frozenset({"template", "svg", "math", "select"})
# elements in SVG / MathML that hold HTML: with HTML open in them, </svg> and </math> are ignored, so only text is
# followed in them
_HTML_POINTS = frozenset({"desc", "foreignobject", "mi", "mo", "mn", "ms", "mtext", "annotation-xml"})
# elements refused to be safe, although Chromium loads one in them (fallback content, a control). Their end tag counts
# only when everything opened inside was closed before it, see _start_tags
_HIDING = frozenset({"object", "video", "audio", "canvas", "button"}) | _HTML_POINTS
_VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"})
_SHAPES = frozenset({"path", "circle", "rect", "line", "polyline", "polygon", "ellipse", "use", "stop"})
# CSP directives that cannot stop a javascript: URL; any other one may
_CSP_HARMLESS = frozenset({"frame-ancestors", "report-uri", "report-to", "upgrade-insecure-requests",
                           "block-all-mixed-content", "base-uri", "form-action", "img-src", "style-src", "font-src",
                           "media-src", "connect-src", "manifest-src"})
_ARG = (r"(?:\d{1,9}|'[^'\"\\%<>&]*'|\"[^'\"\\%<>&]*\"|(?:window\.)?(?:origin|document\.(?:domain|cookie|title|URL)|"
        r"location(?:\.(?:href|origin|host))?))")
# in another charset the browser may read other markup than the engine; no charset is taken as UTF-8
_CHARSET = r"(?:utf-?8|us-ascii|iso-8859-1|windows-1252)"
_CONTENT_TYPE = re.compile(rf"\s*text/html\s*(?:;\s*(?:charset=(\"?){_CHARSET}\1)?\s*)?", re.I | re.A)
_OTHER_CHARSET = re.compile(rf"charset\s*=[\s\"']*(?!{_CHARSET}(?![-\w]))[-\w&]", re.I | re.A)     # in a <meta>
_MAX_FRAMES = 500           # Chromium loads no more than 1000 frames in a page
_CALL = re.compile(rf" *(?:(?:window|self|top|parent)\.)?(?:alert|confirm|prompt|print)\( *(?:{_ARG})? *\) *;? *"
                   r"(?://[^%]*)?")
_REF = re.compile(r"&(?:#\d{1,7};|#x[0-9a-f]{1,6};|([a-z][a-z0-9]*;))", re.I)
_CONTROL_REF = re.compile(r"&#(?:x([0-9a-f]+)|(\d+))", re.I)
EXAMPLE = "javascript:alert('zq')"
_NOT_HTML = "the page is not surely text/html in UTF-8, ISO-8859-1 or Windows-1252"
_LINK = ("it is the href of a link, and the engine cannot tell from the markup whether a click on it runs the code: a "
         "human should click it in a browser")


class _Unclear(Exception):
    """The page holds markup this small tokenizer does not follow."""


def _tag(text: str, i: int) -> Optional[tuple[str, dict[str, tuple[int, int]], bool, int]]:
    """The tag whose name starts at ``i``: (name, attribute -> (start, end) of its raw value, self-closing, position
    after it). The first of two equal attributes counts, as in a browser. None: the page ends inside the tag."""
    n = len(text)
    j = i
    while j < n and text[j] not in _WS + "/>":
        j += 1
    name, attrs, closing = ascii_lower(text[i:j]), {}, False
    while j < n:
        ch = text[j]
        if ch == ">":
            return name, attrs, closing and text[j - 1] == "/", j + 1
        closing = ch == "/"
        if ch in _WS + "/":
            j += 1
            continue
        k = j + 1                                   # a name may start with "="
        while k < n and text[k] not in _WS + "/>=":
            k += 1
        attr, j = ascii_lower(text[j:k]), k
        while k < n and text[k] in _WS:
            k += 1
        if k >= n or text[k] != "=":
            attrs.setdefault(attr, (j, j))
            continue
        k += 1
        while k < n and text[k] in _WS:
            k += 1
        if k < n and text[k] in "\"'":
            end = text.find(text[k], k + 1)
            if end < 0:
                return None
            attrs.setdefault(attr, (k + 1, end))
            j = end + 1
        else:
            j = k
            while j < n and text[j] not in _WS + ">":
                j += 1
            attrs.setdefault(attr, (k, j))
    return None


def _unescape(raw: str) -> str:
    if re.search(r"&#\d{10}", raw):                 # html.unescape raises on thousands of digits
        raise _Unclear("a very long character reference")
    return html.unescape(raw)


def _start_tags(text: str):
    """(name, attributes, the element that keeps an iframe in it from working or "") of every start tag, in order.
    Raises _Unclear. The time is linear in the size of the page: no step looks at all open elements.

    ``nested``: the open elements from the first one of ``_HIDING`` on, so everything is hidden by ``nested[0]`` until
    the list is empty. A browser ignores some end tags (``<video><div></video>`` leaves the video open), so an end tag
    counts only when it closes the last element opened; after a mismatch everything that follows is taken as inside."""
    i, n, frames = 0, len(text), 0
    inside: dict[str, int] = {}
    nested: list[str] = []
    while (i := text.find("<", i)) >= 0 and i + 1 < n:
        nxt = text[i + 1]
        if text.startswith("<!--", i):
            if m := re.compile(r"-?>").match(text, i + 4):
                i = m.end()
                continue
            m = re.compile(r"--!?>").search(text, i + 4)
            if m is None:
                return
            i = m.end()
            continue
        end_tag = nxt == "/"
        start = i + 1 + end_tag
        if not re.match(r"[A-Za-z]", text[start:start + 1]):
            if nxt in "!?/":                        # doctype / bogus comment: up to the next >
                if text.startswith("<![CDATA[", i) and (inside.get("svg") or inside.get("math")):
                    raise _Unclear("a CDATA section")
                i = text.find(">", i)
                if i < 0:
                    return
            i += 1
            continue
        got = _tag(text, start)
        if got is None:
            return
        name, attrs, self_closing, i = got
        if end_tag:
            if not nested or nested[-1] == name:
                if inside.get(name):
                    inside[name] -= 1
                if nested:
                    nested.pop()
            continue
        if nested and nested[-1] in _HTML_POINTS:
            raise _Unclear(f"a tag in a <{nested[-1]}>")
        frames += name in ("iframe", "frame", "object", "embed")
        if frames > _MAX_FRAMES:
            raise _Unclear("too many frames")
        if name == "frameset":                      # it replaces the body, before and after it
            raise _Unclear("a <frameset>")
        yield name, attrs, next((x for x, c in inside.items() if c), "") or (nested[0] if nested else "")
        if name == "plaintext":
            return
        foreign = inside.get("svg") or inside.get("math")
        if name in _INERT and not (self_closing and name in ("svg", "math")):
            inside[name] = inside.get(name, 0) + 1
        hides = name in _HIDING and (foreign or name not in _HTML_POINTS)
        if (nested or hides) and name not in _VOID and not (self_closing and name in _SHAPES):
            nested.append(name)
        if name in _RAW:
            m = re.compile(rf"</{name}(?=[\t\n\f\r />])", re.I | re.A).search(text, i)
            body = text[i:m.start() if m else n]
            if (foreign or inside.get("select")) and "<" in body:       # there these may hold markup, not text
                raise _Unclear(f"markup in a <{name}> inside SVG, MathML or a <select>")
            if name == "script" and "<!--" in body and "<script" in body.lower():
                raise _Unclear("a script with <!-- and <script in it")
            if m is None:
                return
            i = m.start()


def _runs(raw: str) -> str:
    """Why the raw attribute value ``raw`` is no javascript: URL that surely runs ("" if it is one). Read as a browser
    does: character references decoded, control characters and spaces around it dropped, tabs and newlines removed.
    Where Python and a browser differ (a reference without its semicolon, NUL, line ends and spaces outside ASCII) the
    value is refused."""
    for m in re.finditer(r"&(?=[A-Za-z0-9#])", raw):
        ref = _REF.match(raw, m.start())
        if not ref or ref[1] and ref[1] not in html5:
            return "it holds a character reference the engine cannot read for sure (write it out, with its semicolon)"
    for m in _CONTROL_REF.finditer(raw):
        if (int(m[1], 16) if m[1] else int(m[2])) < 0x20:       # html.unescape drops some that a browser keeps
            return "it holds a character reference to a control character"
    url = re.sub(r"[\t\n\r]", "", html.unescape(raw)).strip("".join(map(chr, range(0x21))))
    if "\0" in raw or not re.fullmatch(r"[ -~]*", url):
        return "it holds a character that is not printable ASCII"
    if url[:11].lower() != "javascript:":
        return "read as a browser reads it, it does not start with javascript:"
    if not _CALL.fullmatch(url[11:]):
        return f"its code is not one simple call the engine can read (use {EXAMPLE})"
    return ""


def _csp_may_block(policy: str) -> bool:
    names = {d.split()[0].lower() for d in re.split(r"[;,]", policy) if d.strip()}
    return bool(names - _CSP_HARMLESS)


def script_url(text: str, marker: str, headers) -> tuple[str, str]:
    """(where it runs, "") when ``marker`` is the whole value of an ``<iframe src>`` of the page ``text`` and a browser
    runs it as a javascript: URL, else ("", why not)."""
    hs = [(str(k).lower(), str(v)) for k, v in headers or []]
    types = [v for k, v in hs if k == "content-type"]
    if not types or not all(_CONTENT_TYPE.fullmatch(v) for v in types):
        return "", _NOT_HTML
    if not any("charset" in v.lower() for v in types) and _OTHER_CHARSET.search(text):
        return "", _NOT_HTML
    if (why := _runs(marker)):
        return "", why
    csp = any(k == "content-security-policy" and _csp_may_block(v) for k, v in hs)
    runs, whys = False, []
    try:
        for name, attrs, inert in _start_tags(text):
            if name == "meta" and "http-equiv" in attrs and "content" in attrs:
                equiv, content = (_unescape(text[slice(*attrs[a])]) for a in ("http-equiv", "content"))
                csp = csp or equiv.strip().lower() == "content-security-policy" and _csp_may_block(content)
            attr = {"iframe": "src", "a": "href"}.get(name)
            if attr not in attrs or text[slice(*attrs[attr])] != marker:
                continue
            bad = next((a for a in ("sandbox", "srcdoc") if a in attrs), "")
            if name == "a":
                whys.append(_LINK)
            elif inert:
                whys.append(f"the <iframe> is inside a <{inert}>")
            elif bad:
                whys.append(f"the <iframe> has a {bad} attribute")
            else:
                runs = True
    except _Unclear as exc:
        return "", f"the engine cannot follow the page's markup ({exc})"
    if not runs:
        return "", whys[0] if whys else "it is not the whole value of an <iframe src>"
    if csp:
        return "", "the page's Content-Security-Policy may block it"
    return ("the src of an <iframe>, which a browser runs when the page loads (what the page's own scripts do is not "
            "judged)"), ""
