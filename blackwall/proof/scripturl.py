"""Whether an echoed ``javascript:`` URL is one a browser runs: the only XSS that needs no character of the marker to
leave the place it lands in.

Accepted is one narrow case: the marker is the WHOLE value of ``<iframe src>`` (runs when the page loads) or
``<a href>`` (runs when the link is clicked), and the value, read as a browser reads it, is ``javascript:`` followed by
one simple call. Checked with Chromium and Firefox (2026-12): both run these two, and neither runs a javascript: URL
in img / script / embed / video ``src``, link ``href``, object ``data``, a meta refresh or a ``data-*`` attribute.
Both also run it in ``<area href>``, ``<form action>`` and ``formaction``, which depend on more of the page (an image
map, a submit button, the form's method): those are left to a human.

Everything unclear is refused: a refusal costs a candidate, a mistake proves something untrue."""
from __future__ import annotations

import html
import re
from typing import Optional

_WS = "\t\n\f\r "
_ATTRS = {"iframe": "src", "a": "href"}
# elements whose content is text up to their end tag (noscript: scripting is on)
_RAW = frozenset({"script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript"})
# elements in which an iframe / a link is not created, is not an HTML element, is not shown or cannot be clicked
_INERT = frozenset({"template", "svg", "math", "select", "frameset", "object", "video", "audio", "canvas", "button"})
# CSP directives that cannot stop a javascript: URL; any other one may
_CSP_HARMLESS = frozenset({"frame-ancestors", "report-uri", "report-to", "upgrade-insecure-requests",
                           "block-all-mixed-content", "base-uri", "form-action", "img-src", "style-src", "font-src",
                           "media-src", "connect-src", "manifest-src"})
_ARG = (r"(?:\d{1,9}|'[^'\"\\%<>&]*'|\"[^'\"\\%<>&]*\"|(?:window\.)?(?:origin|document\.(?:domain|cookie|title|URL)|"
        r"location(?:\.(?:href|origin|host))?))")
_CALL = re.compile(rf"\s*(?:(?:window|self|top|parent)\.)?(?:alert|confirm|prompt|print)\(\s*(?:{_ARG})?\s*\)\s*;?\s*"
                   r"(?://[^%]*)?")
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


def _start_tags(text: str):
    """(name, attributes, inert elements it is inside) of every start tag, in order. Raises _Unclear."""
    i, n = 0, len(text)
    inside: dict[str, int] = {}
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
            continue
        yield name, attrs, [x for x, c in inside.items() if c]
        if name == "plaintext":
            return
        foreign = inside.get("svg") or inside.get("math")
        if name in _INERT and not (self_closing and (foreign or name in ("svg", "math"))):
            inside[name] = inside.get(name, 0) + 1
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
    does: character references decoded, control characters and spaces around it dropped, tabs and newlines removed."""
    for m in _CONTROL_REF.finditer(raw):
        if (int(m[1], 16) if m[1] else int(m[2])) < 0x20:       # html.unescape drops some that a browser keeps
            return "it holds a character reference to a control character"
    url = re.sub(r"[\t\n\r]", "", html.unescape(raw)).strip("".join(map(chr, range(0x21))))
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
    where, whys, base_target = [], [], False
    try:
        for name, attrs, inert in _start_tags(text):
            val = lambda a: html.unescape(text[slice(*attrs[a])]).strip().lower() if a in attrs else ""  # noqa: E731, B023
            if name == "meta" and val("http-equiv") == "content-security-policy":
                csp = csp or _csp_may_block(val("content"))
            base_target = base_target or name == "base" and "target" in attrs
            attr = _ATTRS.get(name)
            if attr not in attrs or text[slice(*attrs[attr])] != marker:
                continue
            bad = [a for a in (("sandbox", "srcdoc") if name == "iframe" else ("onclick", "download")) if a in attrs]
            if inert:
                whys.append(f"the <{name}> is inside a <{inert[0]}>")
            elif bad:
                whys.append(f"the <{name}> has a {bad[0]} attribute")
            elif name == "a" and val("target") not in ("", "_self"):
                whys.append("the link opens in another window or frame")
            else:
                where.append(name)
    except _Unclear as exc:
        return "", f"the engine cannot follow the page's markup ({exc})"
    if base_target:
        whys += ["the page's <base target> may open the link in another window"] * ("a" in where)
        where = [n for n in where if n != "a"]
    if not where:
        return "", whys[0] if whys else "it is not the whole value of an <iframe src> or an <a href>"
    if csp:
        return "", "the page's Content-Security-Policy may block it"
    return ("the src of an <iframe>, which a browser runs when the page loads" if "iframe" in where
            else "the href of a link, which a browser runs when the link is clicked"), ""
