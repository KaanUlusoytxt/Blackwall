"""Whether an echoed ``javascript:`` URL is one a browser runs: the only XSS that needs no character of the marker to
leave the place it lands in.

Accepted is one narrow case: the marker is the WHOLE value of ``<iframe src>`` (runs when the page loads) or
``<a href>`` (runs when the link is clicked), and the value, read as a browser reads it, is ``javascript:`` followed by
one simple call. Checked with Chromium and Firefox (2026-12): both run these two, and neither runs a javascript: URL
in img / script / embed / video ``src``, link ``href``, object ``data``, a meta refresh or a ``data-*`` attribute.
Both also run it in ``<area href>``, ``<form action>`` and ``formaction``, which depend on more of the page (an image
map, a submit button, the form's method): those are left to a human. So is whether a link can be seen, and whether a
script or a style of the page keeps it from being clicked: only the markup is read.

Everything unclear is refused: a refusal costs a candidate, a mistake proves something untrue."""
from __future__ import annotations

import html
import re
from html.entities import html5
from typing import Optional

_WS = "\t\n\f\r "
_ATTRS = {"iframe": "src", "a": "href"}
# elements whose content is text up to their end tag (noscript: scripting is on)
_RAW = frozenset({"script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript"})
# elements in which an iframe / a link is not created or is not an HTML element
_INERT = frozenset({"template", "svg", "math", "select"})
# elements in which one is not shown or cannot be clicked (desc / foreignobject: only inside SVG, whose end tag does not
# close them). Their end tag counts only when everything opened inside was closed before it, see _start_tags
_HIDING = frozenset({"object", "video", "audio", "canvas", "button", "desc", "foreignobject"})
# attributes that can keep a click on the element, or on a link around or inside it, from following the link
_NO_CLICK = ("onclick", "contenteditable", "inert")
# elements in a link that may take the click themselves
_TAKES_CLICK = frozenset({"button", "input", "select", "textarea", "label", "iframe", "object", "embed", "video", "audio",
                          "details"})
_VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"})
_SHAPES = frozenset({"path", "circle", "rect", "line", "polyline", "polygon", "ellipse", "use", "stop"})
# CSP directives that cannot stop a javascript: URL; any other one may
_CSP_HARMLESS = frozenset({"frame-ancestors", "report-uri", "report-to", "upgrade-insecure-requests",
                           "block-all-mixed-content", "base-uri", "form-action", "img-src", "style-src", "font-src",
                           "media-src", "connect-src", "manifest-src"})
_ARG = (r"(?:\d{1,9}|'[^'\"\\%<>&]*'|\"[^'\"\\%<>&]*\"|(?:window\.)?(?:origin|document\.(?:domain|cookie|title|URL)|"
        r"location(?:\.(?:href|origin|host))?))")
_CALL = re.compile(rf" *(?:(?:window|self|top|parent)\.)?(?:alert|confirm|prompt|print)\( *(?:{_ARG})? *\) *;? *"
                   r"(?://[^%]*)?")
_REF = re.compile(r"&(?:#\d{1,7};|#x[0-9a-f]{1,6};|([a-z][a-z0-9]*;))", re.I)
_CONTROL_REF = re.compile(r"&#(?:x([0-9a-f]+)|(\d+))", re.I)
EXAMPLE = "javascript:alert('zq')"


class _Unclear(Exception):
    """The page holds markup this small tokenizer does not follow."""


def _tag(text: str, i: int) -> Optional[tuple[str, dict[str, tuple[int, int]], bool, int]]:
    """The tag whose name starts at ``i``: (name, attribute -> (start, end) of its raw value, self-closing, position
    after it). The first of two equal attributes counts, as in a browser. None: the page ends inside the tag."""
    n = len(text)
    j = i
    while j < n and text[j] not in _WS + "/>":
        j += 1
    name, attrs, closing = text[i:j].lower(), {}, False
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
        attr, j = text[j:k].lower(), k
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


def _no_click(attrs) -> str:
    return next((a for a in _NO_CLICK if a in attrs), "")


def _start_tags(text: str):
    """(name, attributes, the element that keeps it from working or "", why a click on it may be blocked or "") of
    every start tag, in order; for ``</a>`` only the name "/a". Raises _Unclear.

    ``nested``: the open elements from the first one that hides or blocks what is inside it. A browser ignores some end
    tags (``<span><div></span>`` leaves the span open), so an end tag counts only when it closes the last element
    opened; after a mismatch everything that follows is taken as inside."""
    i, n = 0, len(text)
    inside: dict[str, int] = {}
    nested: list[tuple[str, str, str]] = []         # (name, hiding element, why a click is blocked)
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
            if inside.get(name):
                inside[name] -= 1
            if nested and nested[-1][0] == name:
                nested.pop()
            if name == "a":
                yield "/a", {}, "", ""
            continue
        if name == "frameset":                      # it replaces the body, before and after it
            raise _Unclear("a <frameset>")
        yield (name, attrs, next((x for x, c in inside.items() if c), "") or next((h for _, h, _ in nested if h), ""),
               next((w for _, _, w in nested if w), ""))
        if name == "plaintext":
            return
        foreign = inside.get("svg") or inside.get("math")
        if name in _INERT and not (self_closing and (foreign or name in ("svg", "math"))):
            inside[name] = inside.get(name, 0) + 1
        hides = name if name in _HIDING and (foreign or name not in ("desc", "foreignobject")) else ""
        blocks = f"it is inside a <{name}> with a {_no_click(attrs)} attribute" if _no_click(attrs) else ""
        if (nested or hides or blocks) and name not in _VOID and (blocks or not (self_closing and name in _SHAPES)):
            nested.append((name, hides, blocks))
        if name in _RAW:
            m = re.compile(rf"</{name}(?=[\t\n\f\r />])", re.I).search(text, i)
            body = text[i:m.start() if m else n]
            if foreign and "<" in body:             # in SVG / MathML these hold markup, not text
                raise _Unclear(f"markup in a <{name}> inside SVG / MathML")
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
    """(where it runs, "") when ``marker`` is the whole value of an ``<iframe src>`` / ``<a href>`` of the page
    ``text`` and a browser runs it as a javascript: URL, else ("", why not)."""
    hs = [(str(k).lower(), str(v)) for k, v in headers or []]
    if not any(k == "content-type" and v.split(";")[0].strip().lower() == "text/html" for k, v in hs):
        return "", "the page is not text/html"
    if (why := _runs(marker)):
        return "", why
    csp = any(k == "content-security-policy" and _csp_may_block(v) for k, v in hs)
    where, whys, base_target, body_blocks, in_link = [], [], False, "", False
    try:
        for name, attrs, inert, blocked in _start_tags(text):
            if name == "/a":
                in_link = False
                continue
            if in_link and (name in _TAKES_CLICK or _no_click(attrs)):
                in_link = False
                where.remove("a")
                whys.append(f"a <{name}> inside the link may take the click")
            if name in ("html", "body") and not body_blocks:        # a later <body> tag adds its attributes too
                body_blocks = _no_click(attrs)
            val = lambda a: _unescape(text[slice(*attrs[a])]).strip().lower() if a in attrs else ""  # noqa: E731, B023
            if name == "meta" and val("http-equiv") == "content-security-policy":
                csp = csp or _csp_may_block(val("content"))
            base_target = base_target or name == "base" and "target" in attrs
            attr = _ATTRS.get(name)
            if attr not in attrs or text[slice(*attrs[attr])] != marker:
                continue
            bad = [a for a in (("sandbox", "srcdoc") if name == "iframe" else (*_NO_CLICK, "download")) if a in attrs]
            if inert:
                whys.append(f"the <{name}> is inside a <{inert}>")
            elif bad:
                whys.append(f"the <{name}> has a {bad[0]} attribute")
            elif name == "a" and "target" in attrs and text[slice(*attrs["target"])].lower() not in ("", "_self"):
                whys.append("the link opens in another window or frame")
            elif name == "a" and blocked:
                whys.append(f"a click on the link may be blocked: {blocked}")
            else:
                where.append(name)
                in_link = name == "a"
    except _Unclear as exc:
        return "", f"the engine cannot follow the page's markup ({exc})"
    if base_target:
        whys += ["the page's <base target> may open the link in another window"] * ("a" in where)
        where = [n for n in where if n != "a"]
    if body_blocks and "a" in where:
        whys.append(f"a click on the link may be blocked: the page's <html> or <body> has a {body_blocks} attribute")
        where = [n for n in where if n != "a"]
    if not where:
        return "", whys[0] if whys else "it is not the whole value of an <iframe src> or an <a href>"
    if csp:
        return "", "the page's Content-Security-Policy may block it"
    return ("the src of an <iframe>, which a browser runs when the page loads" if "iframe" in where
            else "the href of a link, which a browser runs when the link is clicked (handlers and styles added by the "
                 "page's scripts and CSS are not checked)"), ""
