"""Where in an HTML page is this character? ``contexts`` reads the page once, from its start, in linear time, through
the states of the WHATWG tokenizer, and gives the parsing context at each position asked for. The active scanner and
the reflection proof decide with it whether an echo leaves its place, and the page is the target's: any text, no crash.

The tokenizer needs a little of the tree: which start tags switch it to raw text, and that they do not inside <svg> /
<math>. ``_Tree`` follows only that. Where it would take a whole tree builder, or where browsers differ, the context
carries a ``doubt`` and nothing may be proven with it. Scripting is on, as in the browser of a victim: <noscript> is
raw text."""
from __future__ import annotations

import html
import re
from bisect import bisect_right
from dataclasses import dataclass, field, replace
from typing import Iterable, Optional


@dataclass(frozen=True)
class XssCtx:
    kind: str           # html | comment | rawtext | attr | script | cdata
    quote: str = ""     # open quote (attr value / JS string), "//" or "/*" in a JS comment, "" if none
    tag: str = ""       # rawtext element ("script": one that is not run as JS); "<" in the name of a start tag, "/"
                        # inside an end tag; "cdata" in a CDATA section of an <svg><script>
    attr: str = ""      # attribute name ("" if the reflection is not in a value)
    doubt: str = field(default="", compare=False)      # why a browser may read this place differently ("" if certain)
    js_doubt: str = field(default="", compare=False)   # it is in a script, but why ``quote`` proves nothing ("" if it does)


_WS = " \t\n\f\r"
_MARKUP = re.compile(r"<(?=[A-Za-z!?/])")
_NAME = re.compile(rf"[^{_WS}/>]*")
_GAP = re.compile(rf"[{_WS}/]*")
_ATTR = re.compile(rf"[^{_WS}/>][^{_WS}/>=]*")            # a leading = belongs to the name
_EQUALS = re.compile(rf"[{_WS}]*(=)[{_WS}]*")
_UNQUOTED = re.compile(rf"[^{_WS}>]*")
_PLAIN_ATTR = re.compile(r"[-a-z0-9_:.@#$*()\[\]]{1,100}")    # names worth showing; another one is given as ""
_COMMENT_END = re.compile(r"--!?>")
_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


def ascii_lower(s: str) -> str:
    """Lower case as HTML has it: only A-Z. ``str.lower`` also turns the Kelvin sign into k and changes the length of
    some text."""
    return s.translate(_ASCII_LOWER)


_LONG_REF = re.compile(r"&#([0-9]{8,})")


def short_refs(s: str) -> str:
    """Over-long decimal references cut to eight digits: Python's ``int`` refuses more than 4300 (ValueError), and
    eight digits without the leading zeros are already no character (U+FFFD)."""
    return _LONG_REF.sub(lambda m: "&#" + (m[1].lstrip("0")[:8] or "0"), s)


def unescape(s: str) -> str:
    """``html.unescape`` for text of the target (see ``short_refs``)."""
    return html.unescape(short_refs(s))


# -- the part of the tree the tokenizer depends on ------------------------------------------------------------------
_RAW = frozenset({"script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript", "plaintext"})
_RAW_END = {t: re.compile("</" + "".join(f"[{c}{c.upper()}]" for c in t) + rf"(?=[{_WS}/>])") for t in _RAW}
_SCRIPT_MARK = re.compile(rf"(<!--)|(-->)|<(/?)[sS][cC][rR][iI][pP][tT](?=[{_WS}/>])")
# start tags that end an <svg> / <math> they stand in
_BREAKOUT = frozenset("b big blockquote body br center code dd div dl dt em embed h1 h2 h3 h4 h5 h6 head hr i img li "
                      "listing menu meta nobr ol p pre ruby s small span strong strike sub sup table tt u ul var".split())
_VOID = frozenset("area base basefont bgsound br col embed frame hr image img input keygen link meta param source track "
                  "wbr html head body".split())             # html, head, body: ignored where they are asked about
_TABLE_PARTS = frozenset("caption col colgroup tbody td tfoot th thead tr".split())
_HTML_INSIDE = {"svg": frozenset({"foreignobject", "desc", "title"}), "math": frozenset({"mi", "mo", "mn", "ms", "mtext"})}
# elements whose end tag may be left out, and the end tags that close them on their way
_OPTIONAL = frozenset("caption colgroup dd dt li optgroup option p rp rt tbody td tfoot th thead tr".split())
_CLOSES = frozenset("article aside blockquote button caption center dd details div dl dt fieldset figure footer header li "
                    "main menu nav ol pre section select table tbody td tfoot th thead tr ul".split())
_HEADINGS = frozenset("h1 h2 h3 h4 h5 h6".split())
_IN_HEAD = frozenset("base basefont bgsound link meta noframes script style title".split())
# start tags after which two readings of the same text may not meet again
_DIVERGE = _RAW | _HTML_INSIDE["svg"] | _HTML_INSIDE["math"] | {"svg", "math", "select", "frameset", "template",
                                                                "annotation-xml"}
_ATTRS_OF = frozenset({"script", "font", "annotation-xml"})      # what they do depends on their attributes
_DOUBT = "how a browser reads the page here is not certain: "


class _Tree:
    """The elements open since the outermost <svg> / <math>, as (name, namespace, HTML inside). ``loose``: a stray end
    tag may have closed that <svg> already. ``lost``: it is not known any more what is open. ``second``: this is the
    other reading of a raw text (``_Reader.meets``)."""

    def __init__(self, second: bool = False) -> None:
        self.open: list[tuple[str, str, bool]] = []
        self.names: dict[tuple[str, bool], int] = {}      # by (name, not HTML)
        self.inside = 0                           # how many of them hold HTML
        self.loose = self.select = False
        self.lost = self.second = second
        self.templates: list[str] = []            # open <template>s: "new", "columns" (began with a <col>) or ""
        self.doubt = ""

    def why(self) -> str:
        if not self.doubt and self.templates and self.templates[-1] == "columns":
            return _DOUBT + "a <template> that begins with a <col> drops everything else"
        return self.doubt

    def foreign(self) -> bool:
        return bool(self.open) and self.open[-1][1] != ""

    def _push(self, name: str, ns: str, inside: bool = False) -> None:
        self.open.append((name, ns, inside))
        self.names[name, ns != ""] = self.names.get((name, ns != ""), 0) + 1
        self.inside += inside

    def _pop(self) -> None:
        name, ns, inside = self.open.pop()
        self.names[name, ns != ""] -= 1
        self.inside -= inside
        if not self.open:
            self.loose = False

    def _lose(self) -> None:
        self.lost, self.open = True, []

    def _leave(self) -> None:
        """Out of the <svg> / <math> content, up to the next element that holds HTML."""
        while self.open and self.open[-1][1] and not self.open[-1][2]:
            self._pop()

    def start(self, name: str, closed: bool, attrs: dict[str, str]) -> str:
        """A start tag; returns the raw text element it opens ("" if none)."""
        if self.second and name in _DIVERGE:
            self.doubt = _DOUBT
            return ""
        if name == "frameset":
            self.doubt = self.doubt or _DOUBT + "the page may be a <frameset>, which draws nothing else"
        if self.foreign():
            top, ns, inside = self.open[-1]
            if inside:
                as_html = not (ns == "math" and top != "annotation-xml" and name in ("mglyph", "malignmark"))
            else:
                as_html = ns == "math" and top == "annotation-xml" and name == "svg"
            if not as_html and (name in _BREAKOUT or (name == "font" and attrs.keys() & {"color", "face", "size"})):
                self._leave()
            elif not as_html:
                if self.loose and name in _RAW:
                    return name
                inside = name in _HTML_INSIDE[ns] or (
                    ns == "math" and name == "annotation-xml"
                    and ascii_lower(attrs.get("encoding", "")) in ("text/html", "application/xhtml+xml"))
                if self.loose and (inside or name in ("svg", "math")):
                    self._lose()
                else:
                    if not closed:
                        self._push(name, ns, inside)
                    return ""
        if self.templates:
            if self.templates[-1] == "columns" and name not in ("col", "template"):
                return ""
            if self.templates[-1] == "new" and name not in _IN_HEAD and name != "template":
                self.templates[-1] = "columns" if name == "col" else ""
        if name == "template":
            self.templates.append("new")
        if name in ("svg", "math"):
            if not closed and not self.lost:
                self.loose = self.loose or self.select          # old browsers ignore it in a <select>
                self._push(name, name)
            return ""
        if name in _RAW:
            return name
        if name in ("select", "input"):
            self.select = name == "select"
        if self.open and name not in _VOID:
            top, ns, _ = self.open[-1]
            if name in _TABLE_PARTS and (ns or (top != "table" and top not in _TABLE_PARTS)):
                self._lose()
            else:
                if name in _OPTIONAL and top == name and not ns:
                    self._pop()
                self._push(name, "")
        return ""

    def unsure(self, name: str) -> str:
        """Why the raw text element ``name`` that was just opened may be none ("" if it is one)."""
        if self.lost or self.loose:
            return _DOUBT + f"it is not known whether the <{name}> before it is inside an <svg> or <math>"
        if self.select and name not in ("script", "textarea"):
            return _DOUBT + f"some browsers ignore the <{name}> before it, inside a <select>"
        return ""

    def end(self, name: str) -> None:
        if self.templates:
            if name == "template":
                self.templates.pop()
            elif self.templates[-1] == "columns":
                return
        if name == "select":
            self.select = False
        if not self.open:
            return
        if self.foreign():
            if name in ("p", "br"):
                self._leave()
                if not self.foreign():
                    self._end_html(name)
                return
            if self.names.get((name, True)):
                at = len(self.open) - 1
                while at >= 0 and self.open[at][1] and self.open[at][0] != name:
                    at -= 1
                if at >= 0 and self.open[at][1]:
                    while len(self.open) > at:
                        self._pop()
                    return
            if self.inside:
                self._lose()
            else:
                self.loose = True
            return
        self._end_html(name)

    def _end_html(self, name: str) -> None:
        if not self.open:
            return
        at = len(self.open) - 1
        if name in _CLOSES and self.names.get((name, False)):
            while at > 0 and not self.open[at][1] and self.open[at][0] != name and self.open[at][0] in _OPTIONAL:
                at -= 1
        if self.open[at][0] == name and not self.open[at][1]:
            while len(self.open) > at:
                self._pop()
        elif self.names.get((name, False)) or self.names.get((name, True)) or name in _HEADINGS \
                or name in _TABLE_PARTS or name in ("table", "template"):
            self._lose()                          # it may close elements around the <svg>, or leave some open
        # else: no such element is open inside the <svg>, and an end tag does not reach out of it


# -- the tokenizer --------------------------------------------------------------------------------------------------
_JS_TYPES = frozenset(["module"] + [f"{a}/{b}" for a in ("text", "application") for b in (
    "ecmascript", "javascript", "x-ecmascript", "x-javascript")] + ["text/jscript", "text/livescript"]
    + [f"text/javascript1.{n}" for n in range(6)])


def _is_js(attrs: dict[str, str], svg: bool) -> bool:
    """Whether a browser runs the text of a <script> with these attributes: not a data block, not one with a ``src``,
    not one for an event (the old ``for`` / ``event`` pair) other than the load of the window."""
    if attrs.keys() & ({"href", "xlink:href"} if svg else {"src", "nomodule"}):
        return False
    if {"event", "for"} <= attrs.keys() and (ascii_lower(attrs["for"].strip(_WS)) != "window" or
                                             ascii_lower(attrs["event"].strip(_WS)) not in ("onload", "onload()")):
        return False
    kind = attrs.get("type")
    if kind is None and not svg and attrs.get("language"):
        kind = "text/" + attrs["language"]
    return not kind or ascii_lower(kind.strip(_WS)) in _JS_TYPES


def loads_script(text: str, i: int) -> bool:
    """Whether the <script> tag whose name starts at ``i`` loads and runs an external script (a ``src``, no data block,
    and an end tag behind it: a <script> that is never closed is not run)."""
    end, _name, _closed, attrs = _Reader(text, []).tag(i, False)
    src = attrs.pop("src", "").strip(_WS)
    return bool(src) and _is_js(attrs, False) and bool(re.search("</script", text[end:], re.I))


@dataclass
class _SvgScript:
    """The text of an open <svg><script>: it goes on behind comments, CDATA sections and child elements."""
    depth: int                                    # how many elements are open in it
    parts: list[str] = field(default_factory=list)
    size: int = 0
    asked: list[tuple[int, int, bool]] = field(default_factory=list)      # (index in out, offset, behind an entity)
    entity: bool = False


class _Reader:
    def __init__(self, text: str, positions: list[int], second: bool = False) -> None:
        self.text, self.ps = text, positions
        self.out: list[XssCtx] = []
        self.tree = _Tree(second)
        self.scripts: list[_SvgScript] = []

    def upto(self, end: int, kind: str, quote: str = "", tag: str = "", attr: str = "") -> None:
        """The positions up to ``end`` that have no context yet are in this one."""
        k = len(self.out)
        if k < len(self.ps) and self.ps[k] <= end:
            c = XssCtx(kind, quote, tag, attr, self.tree.why())
            self.out += [c] * (bisect_right(self.ps, end, k) - k)

    def script(self, start: int, end: int, doubt: str) -> None:
        """The positions up to ``end`` are in the script text that starts at ``start``."""
        k = len(self.out)
        ps = self.ps[k:bisect_right(self.ps, end, k)]
        if ps:
            states = js_states(self.text[start:ps[-1]], [p - start for p in ps])
            self.out += [XssCtx("script", q, doubt=self.tree.why(), js_doubt=doubt or d) for q, d in states]

    def svg_text(self, start: int, end: int, last: int, cdata: bool) -> bool:
        """The text (or CDATA section) from ``start`` to ``end``, if it stands in an <svg><script>; the positions up to
        ``last`` belong to it."""
        s = self.scripts[-1] if self.scripts else None
        if s is None or len(self.tree.open) != s.depth:
            return False
        k = len(self.out)
        self.upto(last, "script", tag="cdata" if cdata else "")
        amp = -1 if cdata else self.text.find("&", start, end)
        for n in range(k, len(self.out)):
            p = min(self.ps[n], end)
            s.asked.append((n, s.size + p - start, s.entity or 0 <= amp < p))
        s.entity = s.entity or amp >= 0
        s.parts.append(self.text[start:end])
        s.size += end - start
        return True

    def svg_script_ends(self, runs: bool) -> None:
        s = self.scripts.pop()
        if not s.asked:
            return
        doubt = self.not_run() if runs else "the <script> is never closed, so it is not run"
        for (n, _, entity), (q, d) in zip(s.asked, js_states("".join(s.parts), [p for _, p, _ in s.asked])):
            d = doubt or (entity and "a script inside an <svg> has entities in it") or d
            self.out[n] = replace(self.out[n], quote=q, js_doubt=d)

    def not_run(self) -> str:
        return "the <script> is in a <template>, so it is not run where it stands" if self.tree.templates else ""

    def run(self) -> list[XssCtx]:
        text, size, i, tree = self.text, len(self.text), 0, self.tree
        while len(self.out) < len(self.ps) or self.scripts:
            m = _MARKUP.search(text, i)
            lt = m.start() if m else size
            c = text[lt + 1:lt + 2]
            if not self.svg_text(i, lt, lt, False):
                self.upto(lt, "html")
            if not m:
                break
            if c == "!" or c == "?" or (c == "/" and not (text[lt + 2:lt + 3].isascii() and text[lt + 2:lt + 3].isalpha())):
                i = self.declaration(lt)
                continue
            is_end = c == "/"
            i, name, closed, attrs = self.tag(lt + 1 + is_end, is_end)
            depth = len(tree.open)
            raw = tree.end(name) if is_end else tree.start(name, closed, attrs)
            while self.scripts and len(tree.open) < self.scripts[-1].depth:
                self.svg_script_ends(is_end and name == "script" and depth == self.scripts[-1].depth)
            if raw:
                i = self.raw(raw, i, closed, attrs)
            elif name == "script" and len(tree.open) > depth and tree.open[-1][1] == "svg" and _is_js(attrs, True):
                self.scripts.append(_SvgScript(len(tree.open)))
        while self.scripts:
            self.svg_script_ends(False)
        return self.out

    def declaration(self, lt: int) -> int:
        """<!-- -->, <![CDATA[ ]]>, or what the browser takes for a comment up to the next >: <!x>, <?x>, </ x>."""
        text, tree = self.text, self.tree
        if text.startswith("<!--", lt):
            if text.startswith((">", "->"), lt + 4):
                end = text.index(">", lt) + 1
            else:
                m = _COMMENT_END.search(text, lt + 4)
                end = m.end() if m else 0
        elif text.startswith("<![CDATA[", lt) and (tree.foreign() or tree.lost):
            if tree.lost or tree.loose:
                tree.doubt = tree.doubt or _DOUBT + "a CDATA section that may be outside of an <svg>"
            self.upto(lt + 8, "comment")
            close = text.find("]]>", lt + 9)
            stop, end = (close, close + 3) if close >= 0 else (len(text), len(text) + 1)
            if not self.svg_text(lt + 9, stop, end - 1, True):
                self.upto(end - 1, "cdata")
            return end
        else:
            end = text.find(">", lt + 2) + 1
        end = end or len(text) + 1
        self.upto(end - 1, "comment")
        return end

    def tag(self, i: int, is_end: bool) -> tuple[int, str, bool, dict[str, str]]:
        """A tag from its name on: (where it ends, name, closed by />, the attributes of the ``_ATTRS_OF``)."""
        text, size, first, upto = self.text, len(self.text), len(self.out), self.upto
        mark = "/" if is_end else ""
        attrs: dict[str, str] = {}
        nm = _NAME.match(text, i)
        i, name = nm.end(), ascii_lower(nm[0])
        keep = not is_end and name in _ATTRS_OF
        upto(i, "attr", tag=mark or "<")
        while True:
            gap = i
            i = _GAP.match(text, i).end()
            if i >= size:
                break
            if text[i] == ">":
                upto(i, "attr", tag=mark)
                return i + 1, name, i > gap and text[i - 1] == "/", attrs
            nm = _ATTR.match(text, i)
            i = nm.end()
            eq = _EQUALS.match(text, i)
            if not eq:
                if keep:
                    attrs.setdefault(ascii_lower(nm[0]), "")
                continue
            upto(eq.start(1), "attr", tag=mark)
            attr = "" if is_end or len(nm[0]) > 100 else ascii_lower(nm[0])
            attr = attr if _PLAIN_ATTR.fullmatch(attr) else ""
            i = eq.end()
            q = text[i:i + 1]
            if q == '"' or q == "'":
                end = text.find(q, i + 1)
                upto(i, "attr", tag=mark, attr=attr)
                if end < 0:
                    upto(size, "attr", q, mark, attr)
                    break
                upto(end, "attr", q, mark, attr)
                value, i = (i + 1, end), end + 1
            else:
                end = _UNQUOTED.match(text, i).end()
                upto(end, "attr", tag=mark, attr=attr)
                value, i = (i, end), end
            if keep:
                attrs.setdefault(ascii_lower(nm[0]), unescape(text[value[0]:value[1]]))
        upto(size, "attr", tag=mark)
        self.out[first:] = [replace(c, doubt=c.doubt or _DOUBT + "the tag is never closed, so it is dropped")
                            for c in self.out[first:]]
        return size, name, False, attrs

    def raw(self, name: str, start: int, closed: bool, attrs: dict[str, str]) -> int:
        """The text of a raw text element from ``start`` and its end tag; returns where that ends."""
        text, size, tree = self.text, len(self.text), self.tree
        before, unsure = tree.doubt, tree.unsure(name)
        tree.doubt = before or unsure
        if name == "plaintext":
            end = size
        elif name == "script":
            end = self.script_end(start)
        else:
            m = _RAW_END[name].search(text, start)
            end = m.start() if m else size
        # an end tag is known as one only with the character behind its name
        last = min(size, end + 2 + len(name))
        if name == "script" and _is_js(attrs, False):
            self.script(start, last, self.not_run() if end < size else "the <script> is never closed, so it is not run")
        else:
            self.upto(last, "rawtext", tag=name)
        if end == size:
            return size
        after = self.tag(last, True)[0]
        if unsure and not before and not closed and self.meets(start, end):
            tree.doubt = ""
        return after

    def meets(self, start: int, end: int) -> bool:
        """Whether a browser that takes no raw text element here comes to its end tag in the same state."""
        c = _Reader(self.text[start:end], [end - start], second=True).run()[0]
        return c.kind == "html" and not c.doubt

    def script_end(self, start: int) -> int:
        """Where the </script> that ends the element starts. After <!-- <script> the next </script> does not."""
        i, escaped, double = start, False, False
        while m := _SCRIPT_MARK.search(self.text, i):
            i = m.end()
            if m[1]:
                escaped = True
                i = m.start() + 2                     # its -- may be the one of a -->: <!--> is closed at once
            elif m[2]:
                escaped = double = False
            elif m[3]:
                if not double:
                    return m.start()
                double = False
            elif escaped:
                double = True
        return len(self.text)


def contexts(text: str, positions: Iterable[int]) -> list[XssCtx]:
    """The parsing context of ``text`` at each position. A position behind the ``<`` of a tag is inside that tag; the end
    tag of a raw text element is one only from the character behind its name."""
    ps = list(positions)
    order = sorted(range(len(ps)), key=ps.__getitem__)
    out: list = [None] * len(ps)
    for k, c in zip(order, _Reader(text, [min(max(ps[k], 0), len(text)) for k in order]).run()):
        out[k] = c
    return out


# -- JavaScript -----------------------------------------------------------------------------------------------------
_JS_NEWLINE = "\n\r\u2028\u2029"
_JS_LINE_END = re.compile(f"[{_JS_NEWLINE}]")
_JS_SKIP = {"'": re.compile(r"[^'\\\n\r]+"), '"': re.compile(r'[^"\\\n\r]+'), "`": re.compile(r"[^`\\$]+"),
            "//": re.compile(rf"[^{_JS_NEWLINE}]+"), "/*": re.compile(r"[^*]+")}
_JS_CODE = re.compile(rf"[^\"'`/<+\-(){{}}{_JS_NEWLINE}]+")
_JS_REGEX_PART = re.compile(rf"[^\\\[\]/{_JS_NEWLINE}]+")
_JS_WORD = re.compile(r"(?:(\.)\s*)?([\w$\\#]+)$")
_JS_BEFORE_VALUE = frozenset("return typeof case do else in instanceof new void delete throw default extends".split())
_JS_TAIL = 24                                   # characters of code kept to know what stands before a / or a (


def _ends_value(tail: str) -> Optional[bool]:
    """Whether the JS code that ends in ``tail`` ends a value, so that a / behind it divides (None: not known). Where
    it does not, a / starts a regex."""
    tail = tail.rstrip()
    last = tail[-1:]
    if last == "}":                             # an object or a block
        return None
    if last == ".":
        return tail[-2:-1].isdigit()
    m = _JS_WORD.search(tail)
    if not m:
        return last in (")", "]", '"') and last != ""
    if m[1] or m[2] not in _JS_BEFORE_VALUE:
        return None if m[2] in ("yield", "await", "of") and not m[1] else True
    return False


def js_states(code: str, positions: list[int]) -> list[tuple[str, str]]:
    """State of the JS ``code`` at each of the ascending ``positions``: (the quote of an open string (' " `), ``//`` /
    ``/*`` inside a comment, "" in code; why that is not certain, or ""). Honours escapes, ``${ }`` in templates, ``//``
    and ``/* */`` comments, the HTML-like ``<!--`` and line-start ``-->`` comments (legacy ``<script><!-- ... //-->``)
    and regex literals (a ``/`` where a value is expected), so a quote in one of them does not look like an open string."""
    out: list[tuple[str, str]] = []
    st, i, n, total = "", 0, len(code), len(positions)
    tail = ""                                   # the last significant characters; a literal is one "
    nest: list[str] = []                        # open brackets: "(", "if" (the one of an if, a loop), "{", "${"
    line_start = True                           # only whitespace / comments since the last newline
    no_regex = 0                                # no regex literal starts before this position
    opened = 0                                  # where the open comment started
    doubt = ""

    def upto(end: int, state: str) -> None:
        while len(out) < total and positions[len(out)] <= end:
            out.append((state, doubt))

    if code.startswith("#!"):
        st = "//"
    while i < n and len(out) < total:
        upto(i, st)
        if st:
            m = _JS_SKIP[st].match(code, i)
            if m:
                i = m.end()
                upto(i, st)
                continue
            ch = code[i]
            if st == "//":
                st, line_start, tail = "", True, tail.rstrip() + " "
            elif st == "/*":
                if code.startswith("*/", i):
                    upto(i + 1, st)
                    st, tail = "", tail.rstrip() + " "
                    line_start = line_start or bool(_JS_LINE_END.search(code, opened, i))
                    i += 1
            elif ch == "\\":
                i += 3 if code.startswith("\r\n", i + 1) else 2
                upto(i, st)
                continue
            elif ch == st:
                st, tail = "", '"'
            elif ch == "$":
                if code.startswith("{", i + 1):
                    upto(i + 1, st)
                    nest.append("${")
                    st, tail = "", "{"
                    i += 1
            else:                              # a string never spans a raw newline
                st, tail, line_start = "", "", True
                doubt = doubt or "a string before it has a line break in it, so the script does not run"
            i += 1
            continue
        m = _JS_CODE.match(code, i)
        if m:
            i = m.end()
            if part := m[0].strip():
                tail = (tail + " " * m[0][0].isspace() + part)[-_JS_TAIL:]
                line_start = False
            continue
        ch = code[i]
        if ch in _JS_NEWLINE:
            line_start, tail = True, tail.rstrip() + " "
        elif ch in "\"'`":
            st, line_start = ch, False
        elif code.startswith(("//", "/*"), i):
            upto(i + 1, "")
            st, opened = code[i:i + 2], i
            i += 2
            continue
        elif code.startswith("<!--", i) or (line_start and code.startswith("-->", i)):
            upto(i + 2 + (ch == "<"), "")
            st = "//"
            i += 3
            continue
        elif ch == "/" and i >= no_regex and not (value := _ends_value(tail)):
            j, cls = i + 1, False               # skip a regex literal: /.../ with \ escapes and [...] classes
            while j < n and code[j] not in _JS_NEWLINE:
                if m := _JS_REGEX_PART.match(code, j):
                    j = m.end()
                    continue
                c2 = code[j]
                if c2 == "\\":
                    j += 2
                    continue
                if c2 == "/" and not cls:
                    break
                cls = c2 == "[" or (cls and c2 != "]")
                j += 1
            if value is None and code[j:j + 1] == "/":
                doubt = doubt or "a / before it may divide or start a regular expression"
            upto(j, "")
            if j >= n:                          # still open at the end: treat as code, not a string
                break
            line_start = False
            if code[j] == "/":
                i, tail = j + 1, '"'
                continue
            tail += "/"                         # a newline before the closing /: it was a division after all, and
            no_regex = j                        # the line is not read again for its other slashes
        else:
            if ch == "(":
                m = _JS_WORD.search(tail.rstrip())
                loop = bool(m) and not m[1] and (m[2] in ("if", "while", "for", "with")
                                                 or (m[2] == "await" and tail.split()[-2:-1] == ["for"]))
                nest.append("if" if loop else "(")
                tail = "("
            elif ch == ")":
                tail = ";" if nest and nest[-1] == "if" else ")"
                if nest and nest[-1] in ("(", "if"):
                    nest.pop()
            elif ch == "{":
                nest.append("{")
                tail = "{"
            elif ch == "}":
                tail = "}"
                if nest and nest[-1] in ("{", "${") and nest.pop() == "${":
                    st = "`"
            elif ch in "+-" and code.startswith(ch, i + 1):
                if line_start or _ends_value(tail) is False:
                    tail = ch                   # ++x; behind a value it is x++, still a value
                upto(i + 1, "")
                i += 1
            else:
                tail = (tail + ch)[-_JS_TAIL:]
            line_start = False
        i += 1
    upto(n, st)
    return out
