"""Secrets: what the audit log may hold (``redact``) and what an agent may read (``mask_*``)."""
from __future__ import annotations

import base64
import json
import re
from typing import Any, Optional
from urllib.parse import parse_qsl, quote, quote_plus, unquote_plus, urlsplit

_SECRET_HEADERS = ("cookie", "set-cookie", "authorization", "proxy-authorization", "x-api-key",
                   "x-auth-token", "x-csrf-token", "x-xsrf-token")
_SECRET_LINE = re.compile(r"(?im)\b(" + "|".join(re.escape(h) for h in _SECRET_HEADERS) + r")\s*:[^\r\n]*")
_SECRET_QS = re.compile(r"(?i)\b(token|access_token|api[_-]?key|apikey|password|passwd|secret|session|sessionid|auth|jwt)=[^&\s\"']+")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}")


def redact(text: Any, limit: int = 300) -> str:
    """Text safe for the audit log: credential header lines, bearer tokens and secret-looking
    query parameters are replaced; clipped to ``limit``."""
    s = str(text if text is not None else "")
    s = _SECRET_LINE.sub(lambda m: f"{m.group(1)}: [redacted]", s)
    s = _BEARER.sub(lambda m: f"{m.group(1)} [redacted]", s)
    s = _SECRET_QS.sub(lambda m: f"{m.group(1)}=[redacted]", s)
    return s if len(s) <= limit else s[:limit] + "..."


# Passwords the user typed (e.g. into the agent browser) are stored in History as sent, but an
# agent is not handed them: the engine (flow / WebSocket read endpoints, agent callers only) and the
# MCP tools mask them. In request bodies (and client-to-server WebSocket
# messages) the VALUE of a field with one of these names is replaced by MASK. Names compare
# case-insensitively with "_", "-", "." and spaces ignored (newPassword = new_password); for a
# form name like user[password] the last bracket part counts. Response bodies, cookies and
# tokens are NOT masked: the agent needs session material to test authorization.
MASK = "«masked»"
PASSWORD_FIELDS = frozenset({
    "password", "passwd", "pwd", "pass", "passphrase", "passcode",
    "currentpassword", "oldpassword", "newpassword", "userpassword", "loginpassword",
    "password1", "password2", "passwordconfirmation", "passwordconfirm", "confirmpassword",
    "repeatpassword", "passwordrepeat", "retypepassword", "verifypassword",
})
_JSON_PAIR_RE = re.compile(r'"((?:[^"\\]|\\.){1,64}+)"(\s*+:\s*+)"((?:[^"\\]|\\.)*+)"')
_JSON_KEY_RE = re.compile(r'"((?:[^"\\]|\\.){1,200}+)"\s*+:')
_FORM_PAIR_RE = re.compile(r'(?<![^\s&?;])([^=&\s]{1,64}+)=([^&\s]*+)')
_PART_NAME_RE = re.compile(r"""(?i)\bname\*?=(?:"([^"\r\n]{1,64})"|'?([^\s;"']{1,64}(?:''[^\s;"']{1,64})?))""")
# The text is the target's or the agent's choice: every quantifier below is bounded, possessive or cannot meet its own
# text again, and what a search has passed over is used up, so that the time stays proportional to the length.
_FORM_START_RE = re.compile(r"""[\s"']{0,16}+[^\s=&<>"'(){}]{1,256}+=""")
_FRAME_RE = re.compile(r"\d{1,16}+(?:/[^,\s]{0,64}+,)?\d{0,16}+(?=[\[{])")     # socket.io: 42["event",{...}], 42/chat,7[...]
_FORM_SPLIT_RE = re.compile(r"([&\r\n])")
_URL_SPLIT_RE = re.compile(r"([&\s])")
_PATH_PARAM_RE = re.compile(r";([^=/;]{1,256}+)=([^/;]*+(?:;(?![^=/;]{1,256}+=)[^/;]*+)*+)")
# A place where a password can begin: <password>, also escaped inside XML; "password": (JSON; in a JSON string the quotes
# are escaped); password: (a GraphQL argument, a script; not $password: Type) and password=" (an XML attribute); password=
_KEY_RE = re.compile(r"""
    (?P<lt><|&lt;)(?P<tag>(?:[\w.\-]{1,64}:)?(?P<elem>[\w.\-]{1,64}+))(?=[\s/>&])
  | (?<!\\)(?P<esc>\\*+)(?P<q>["'])(?P<key>(?:[^"'\\]|\\.){1,64}?)(?P=esc)(?P=q)\s*+:\s*+
  | (?<![\w$.\-])(?:[\w.\-]{1,64}:)?(?P<bare>[\w.\-]{1,64}+)\s*+(?::\s*+|(?P<attr>=)\s*+(?=\\*+["']))
  | (?<![^\s&?;#"'])(?P<form>[^=&\s;?#"']{1,256}+)=
""", re.X)
_OPEN_QUOTE_RE = re.compile(r"""(\\*+)(\"{3}|["'])""")
_NUMBER_RE = re.compile(r"-?\d[\w.+\-]*+")
_BRACKET_RE = re.compile(r"""(?<!\\)\\*+["']|[\[\]{}]""")
_DISPOSITION_RE = re.compile(r"(?i)form-data\s*+;")
_CLOSE_RE = {'"': re.compile(r'[^"\\]*+(?:\\.[^"\\]*+)*+', re.S), "'": re.compile(r"[^'\\]*+(?:\\.[^'\\]*+)*+", re.S)}
_STOP_RE = {"": re.compile(r"[&\s]|\Z"), '"': re.compile(r'[&\r\n"]|\Z'), "'": re.compile(r"[&\r\n']|\Z")}
_LINE_END_RE = re.compile(r"[\r\n]|\Z")
_QUERY_RE = re.compile(r"[?#]")
_PAIR_SIGN_RE = re.compile(r"[=:<%]|&lt;")
_PASS_WORD_RE = re.compile(r"(?i)pass|pwd")
# Without one of these there is no field of that name in a text, however it is written (escaped, URL-encoded)
_MAYBE_RE = re.compile(r"(?i)p[\s_.\-]*+(?:a[\s_.\-]*+s[\s_.\-]*+s|w[\s_.\-]*+d)|\\u|%")
INNER_KEY_RE = re.compile(r"\$.*|\d*", re.S)       # says how or which, not what: password[$in][0]
MAX_NESTING = 8         # JSON in a string in JSON ...: opened up to this depth


def is_password_field(name: str) -> bool:
    parts = [p for p in re.split(r"[\[\]]", str(name)) if p]      # user[password] -> password
    name = parts[-1] if parts else ""
    return re.sub(r"[\s_.\-]", "", name).lower() in PASSWORD_FIELDS


def _named_password(name: str, _value: Optional[str] = None) -> bool:
    return is_password_field(name)


def _part_name(header: str, named) -> Optional[str]:
    for quoted, bare in _PART_NAME_RE.findall(header):
        if named(name := quoted or bare.rpartition("''")[2]):
            return name
    return None


def _mask_multipart(text: str, masked: list[str], named=_named_password, *, value=None, rest=None,
                    one_line: bool = False) -> str:
    """The value of every multipart part named like a password (``named``) replaced by MASK (names added to ``masked``).
    ``value`` masks the value of another part, each by itself, and ``rest`` what stands around the values.
    ``one_line``: only the first line of a password is replaced and nothing left out, and ``named`` is asked about it too.
    One pass over the lines: the text is the target's choice, and a regex over whole parts can take minutes."""
    if "form-data" not in text.lower():
        return rest(text) if rest else text
    out: list[str] = []
    piece: list[str] = []               # the lines since the last value

    def flush(mask) -> None:
        if piece:
            joined = "\n".join(piece)
            cut = joined[:-1] if joined.endswith("\r") else joined       # (the line end before the boundary)
            out.append((mask(cut) + joined[len(cut):]) if mask else joined)
            piece.clear()
    state, field = "text", None         # "head": the header lines of a part, "value"; the password name seen there
    dashes = end = ""                   # the last line that can be a boundary; the one before this part
    for line in text.split("\n"):
        bare = line[:-1] if line.endswith("\r") else line
        if state == "value":
            if not (end and bare.startswith(end)):
                if field is None:
                    piece.append(line)
                    continue
                if bare and field and one_line and not named(field, bare):
                    out.append(line)
                elif bare and field:
                    masked.append(field)
                    out.append(MASK + line[len(bare):])
                    field = ""                      # its other lines are left out
                elif field:                         # a value that begins with an empty line, or is empty
                    out.append(line)
                if not end or one_line:
                    state, field = "text", None
                continue
            flush(value)
            state, field = "text", None
        piece.append(line)
        if bare.startswith("--") and len(bare) > 2:
            dashes = bare
            if one_line:                # a new part: what a value or a header before it said is not about this one
                state, field = "new", None
        m = _DISPOSITION_RE.search(bare) if state != "text" or not one_line else None
        if m:
            state, end = "head", dashes
            field = field or _part_name(bare[m.end():], named)
        elif state == "head" and not bare:
            state = "value" if field or end else "text"
            if state == "value":
                flush(rest)
        elif state == "head" and bare[0] in " \t":            # the header goes on in this line
            field = field or _part_name(bare, named)
    flush(value if state == "value" else rest)
    return "\n".join(out)


def _too_deep(text: str) -> tuple[str, list[str]]:
    """JSON nested deeper than the parser goes: its password values cannot be found one by one, so a body with a
    password key anywhere is masked whole. Without one only the plain text rules are left (``_mask_plain``)."""
    names = set()
    for m in _JSON_KEY_RE.finditer(text):
        try:
            name = json.loads(f'"{m.group(1)}"')            # "pass\\u0077ord" is a password key too
        except ValueError:
            name = m.group(1)
        if is_password_field(name):
            names.add(name)
    return (MASK, sorted(names)) if names else _mask_plain(text, MAX_NESTING)


def mask_passwords(text: Optional[str], _depth: int = 0) -> tuple[Optional[str], list[str]]:
    """Mask password field values in a request body shown to an agent.

    Returns ``(text, masked_field_names)``. A JSON body is parsed and masked at any depth (a
    container under a password key is masked entirely) and re-serialized; its other strings are
    masked as bodies of their own (``_nested``), NDJSON line by line. Anything else is taken apart first, a
    multipart body into its parts and a form into its fields, so that nothing in one reaches the next; then
    see ``_mask_text``. With no password field the text is returned unchanged, so the output stays byte-identical.
    JSON nested too deeply to parse never raises: see ``_too_deep``.

    What a human approves is masked by ``mask_named`` instead, which never hides anything else."""
    if not text or not _MAYBE_RE.search(text):
        return text, []
    try:
        if frame := _FRAME_RE.match(text):
            if done := _mask_json(text[frame.end():], _depth):
                return frame.group() + done[0], done[1]
        return _mask_json(text, _depth) or _mask_json_lines(text, _depth) or _mask_plain(text, _depth)
    except RecursionError:
        return _too_deep(text)


def _nested(text: str, masked: list[str], depth: int) -> str:
    """A string found inside a body (a JSON string, a decoded form value), masked as a body of its own: it may hold JSON,
    a GraphQL query, a form or XML. Deeper than ``MAX_NESTING`` it is masked whole when it speaks of a password."""
    if not _PAIR_SIGN_RE.search(text):
        return text
    if depth >= MAX_NESTING:
        if not _PASS_WORD_RE.search(text):
            return text
        masked.append("password")
        return MASK
    out, names = mask_passwords(text, depth + 1)
    masked += names
    return out or ""


def _mask_json(text: str, depth: Optional[int], named=_named_password) -> Optional[tuple[str, list[str]]]:
    """A body that is one JSON document. None when it is not. ``depth`` None: its strings are only looked into for
    what ``_mask_literals`` finds. ``named``: is the value of this name one to mask?"""
    stripped = text.strip()
    if stripped[:1] not in ("{", "["):
        return None
    twice = False

    def pairs(items: list[tuple[str, Any]]) -> dict:
        nonlocal twice
        d = dict(items)
        twice = twice or len(d) != len(items)
        return d
    try:
        data = json.loads(stripped, object_pairs_hook=pairs)
    except ValueError:
        return None
    masked: list[str] = []

    def walk(node, field: Optional[str]):
        """``field``: the password field this node sits under (for an agent everything below it is masked)."""
        if isinstance(node, dict):
            if depth is None:           # for a human: what stands under "pass" by another name is shown
                return {k: walk(v, k if named(k) else field if INNER_KEY_RE.fullmatch(k) else None) for k, v in node.items()}
            return {k: walk(v, field or (k if named(k) else None)) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v, field) for v in node]
        if field is not None and isinstance(node, (str, int, float)) and not isinstance(node, bool) and node != "" \
                and named(field, str(node)):
            masked.append(field)
            return MASK
        if not isinstance(node, str):
            return node
        return _mask_literals(node, masked, named) if depth is None else _nested(node, masked, depth)

    out = walk(data, None)
    if not masked:              # of two equal keys the parser keeps the last: the first is looked for in the text
        return _mask_plain(text, depth) if twice and depth is not None else (text, [])
    compact = '": ' not in text and '", ' not in text
    return json.dumps(out, ensure_ascii=False, separators=(",", ":") if compact else None), sorted(set(masked))


def _mask_json_lines(text: str, depth: int) -> Optional[tuple[str, list[str]]]:
    """One JSON document per line (NDJSON), each masked on its own. None when it is something else."""
    lines = text.split("\n")
    if len(lines) < 2 or text.lstrip()[:1] not in ("{", "["):
        return None
    masked: list[str] = []
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        done = _mask_json(line, depth)
        if done is None:
            return None
        if done[1]:
            masked += done[1]
            lines[i] = done[0] + ("\r" if line.endswith("\r") else "")
    return ("\n".join(lines), sorted(set(masked))) if masked else (text, [])


def _mask_plain(text: str, depth: int) -> tuple[str, list[str]]:
    """``mask_passwords`` for what is not JSON."""
    masked: list[str] = []

    def rest(piece: str) -> str:
        return (_mask_form(piece, masked, depth) if _FORM_START_RE.match(piece) else _mask_text(piece, masked))
    out = _mask_multipart(text, masked, value=lambda piece: _nested(piece, masked, depth), rest=rest)
    return (out, sorted(set(masked))) if masked else (text, [])


def _json_pairs(text: str, masked: list[str], named=_named_password) -> str:
    def pair(m: re.Match) -> str:
        if m.group(3) and named(m.group(1), m.group(3)):
            masked.append(m.group(1))
            return f'"{m.group(1)}"{m.group(2)}"{MASK}"'
        return m.group(0)
    return _JSON_PAIR_RE.sub(pair, text)


def _mask_form(text: str, masked: list[str], depth: int, split: re.Pattern = _FORM_SPLIT_RE) -> str:
    """``name=value`` fields, joined by "&" or one per line. Each is masked by itself: an open quote or bracket in one
    never reaches the next."""
    if split is _FORM_SPLIT_RE:
        text = _json_pairs(text, masked)            # (JSON that was put into a form as it is may hold an "&")
    out = split.split(text)
    for i in range(0, len(out), 2):
        if _MAYBE_RE.search(out[i]):
            out[i] = _mask_field(out[i], masked, depth)
    return "".join(out)


def _mask_field(field: str, masked: list[str], depth: int) -> str:
    """One field of a form or a query. Named like a password (the name URL-decoded): its whole value. Another one: what
    is found in it as it stands, and in its decoded value."""
    name, _, value = field.partition("=")
    if is_password_field(plain := unquote_plus(name)):
        if not value:
            return field
        masked.append(plain)
        return f"{name}={MASK}"
    field = _mask_text(field, masked)
    name, eq, value = field.partition("=")
    if "%" not in value and "+" not in value:
        return field
    plain = unquote_plus(value)
    new = _nested(plain, masked, depth)
    if new == plain:
        return field
    # written as a value again, so that a second pass reads the same
    return name + eq + (quote_plus if "+" in value else quote)(new, safe="").replace(quote(MASK), MASK)


def _value_end(text: str, i: int, lines: bool, line_end) -> Optional[tuple[int, str]]:
    """Where the literal at ``i`` ends, and its quote ("" for a number, a list or an object). None: no literal (a
    $variable, true, null). ``lines``: a quoted text may go over several lines. One that is never closed ends with its
    line, what cannot end there with the text. ``line_end(i)``: where the line of ``i`` ends."""
    if q := _OPEN_QUOTE_RE.match(text, i):
        quote_, start = q.group(), q.end()
        if q.group(1) or len(q.group(2)) == 3:
            close = text.find(quote_, start)
            while q.group(1) and close > 0 and text[close - 1] == "\\":     # an escaped quote inside the value
                close = text.find(quote_, close + len(quote_))
            return (close + len(quote_) if close >= 0 else len(text)), quote_
        limit = len(text) if lines else line_end(start)
        close = _CLOSE_RE[quote_].match(text, start, limit).end()
        if text[close:close + 1] == quote_ and close < limit:
            return close + 1, quote_
        return line_end(start), quote_
    if n := _NUMBER_RE.match(text, i):
        return n.end(), ""
    if text[i:i + 1] not in ("[", "{"):
        return None
    opened, pos = [], i
    while m := _BRACKET_RE.search(text, pos):
        c = m.group()
        if c[-1] in "\"'":
            pos = _value_end(text, m.start(), True, line_end)[0]
            continue
        pos = m.end()
        if c in "[{":
            opened.append(c)
        elif opened.pop() + c not in ("[]", "{}"):
            break                                   # no list or object after all: where it ends is unknown
        elif not opened:
            return pos, ""
    return len(text), ""


def _mask_text(text: str, masked: list[str]) -> str:
    """The passwords in what is neither JSON nor a form (JSON that was cut off or stands in a frame, GraphQL, XML, a
    script), in one pass from left to right: a masked value is not looked into again. Only the quoted value of a bare
    name is: its first quote may be the end of a text (user: "pass:", password: "x")."""
    out: list[str] = []
    done = pos = again = 0                  # again: the length of the values looked for inside a masked one
    at: dict[str, int] = {}                 # where each was found last (-1: nowhere any more): not looked for twice

    def find(what: str, start: int) -> int:
        if what not in at or 0 <= at[what] < start:
            at[what] = text.find(what, start)
        return at[what]

    line = [0, -1]                          # the line looked at last: all of it ends at the same place

    def line_end(i: int) -> int:
        if not line[0] <= i <= line[1]:
            line[:] = i, _LINE_END_RE.search(text, i).start()
        return line[1]
    while m := _KEY_RE.search(text, pos):
        pos = begin = m.end()
        inside, look = m.start() < done, 0
        if again > 4 * len(text):           # (hostile: each value starts in the one before)
            return "".join(out) + MASK
        if m["tag"]:                                            # an XML element: its content
            if not is_password_field(name := m["elem"]):
                continue
            lt, gt = m["lt"], ">" if m["lt"] == "<" else "&gt;"
            if (close := find(gt, begin)) < 0 or text[close - 1] == "/":
                continue
            if begin >= done:
                out += [text[done:begin], _mask_text(text[begin:close], masked)]
            done = max(done, close)
            begin = close
            begin += len(gt)
            data = max(begin, find("]]>", begin)) if text.startswith("<![CDATA[", begin) else begin
            end = find(f"{lt}/", data)
            if end >= 0 and not text.startswith(m["tag"], end + len(lt) + 1) and len(at) < 50:
                end = max(end, find(f"{lt}/{m['tag']}", end))         # it has elements of its own
            end = end if end >= 0 else len(text)
            new = MASK if text[begin:end].strip() else ""
        elif m["form"] is not None or m["attr"] and m.start() and text[m.start() - 1] in "&?":       # password=value
            name = unquote_plus(m["form"] or m["bare"])
            if not is_password_field(name):
                pos = m.start() + 1                 # what looks like a name can be XML up to the next "="
                continue
            begin = text.index("=", m.start()) + 1
            before = text[m.start() - 1] if m.start() else ""
            end = _STOP_RE.get(before, _STOP_RE[""]).search(text, begin).start()
            new = MASK if end > begin else ""
        else:                                                   # "password": "value", password: "value", password="value"
            name = m["key"] or m["bare"]
            if "\\" in name:
                try:
                    name = json.loads(f'"{name}"')              # "pass\\u0077ord" is a password key too
                except ValueError:
                    pass
            if not is_password_field(name):
                if m["key"]:                        # two stray quotes: what is between them counts too
                    pos = m.start("key")
                continue
            if (found := _value_end(text, begin, bool(m["key"] or m["attr"]), line_end)) is None:
                continue
            end, q = found
            if q and not m["key"]:
                look = begin + len(q)
            if m["attr"] and text[end:end + 1] not in ("", *" \t\r\n&;,<>/)]}\\\"'"):      # password='a'b: no quoting
                end = _STOP_RE[""].search(text, end).start()
                new = MASK
            else:
                inner = text[begin + len(q):end]
                inner = inner[:-len(q)] if q and inner.endswith(q) else inner
                q = q or ((m["esc"] + m["q"]) if m["key"] else '"')
                new = q + MASK + q if inner.strip("[]{} \t\r\n") else ""
        pos = end
        if new and look:
            pos = look
        if inside:
            again += end - begin
        if begin < done:                                        # its first part is masked already
            if new and end > done:
                done = end
                masked.append(name)
        elif new:
            out += [text[done:begin], new]
            done = end
            masked.append(name)
    return "".join(out) + text[done:] if out else text


_GRAPHQL_RE = re.compile(r"\s*(?:\{|#|(?:query|mutation|subscription|fragment)\b(?!\s*=))")
_NOT_GRAPHQL_RE = re.compile(r"[';/*<%+]")         # outside strings and comments: other quotes hold here ({'a': 'x:"'})
# The strings of GraphQL, for what is masked here and what ``conduct`` judges: a character of a block string and of a plain one
BLOCK_CHAR = r'(?:[^"\\]|\\"""|\\|"(?!""))'
LINE_CHAR = r'(?:[^"\\\r\n]|\\[^\r\n])'
# A comment or a string, passed over whole: a label inside one is no label. One that never ends is taken to its end too, or
# each quote in it would be a new start; ``end`` and ``stop`` are empty then.
_TOKEN_RE = re.compile(rf'''#[^\r\n]*+|(?:(?<![\w$])(?P<name>\w{{1,64}}+)(?P<sep>[\s,]*+:[\s,]*+))?+
    (?:"""(?P<block>{BLOCK_CHAR}*+)(?P<end>"""|)|"(?P<line>{LINE_CHAR}*+)(?P<stop>"|))'''.replace("\n    ", ""))


def graphql_code(text: str) -> str:
    """A GraphQL document without its comments and strings; as it is when a string in it never ends."""
    whole = True

    def blank(m: re.Match) -> str:
        nonlocal whole
        whole = whole and not _open(m)
        return (m["name"] or "") + (m["sep"] or "") + " "
    out = _TOKEN_RE.sub(blank, text)
    return out if whole else text


def _open(m: re.Match) -> bool:
    return m[0][0] != "#" and not (m["end"] or m["stop"])


_XML_TEXT_RE = re.compile(r"(<(?:[\w.\-]{1,64}+:)?([\w.\-]{1,64}+)(?:\s[^<>]{0,1024}+)?>)([^<>&\r\n]++|<!\[CDATA\[[^<>&\]\r\n]*+\]\]>)(?=</)")


def _mask_literals(text: str, masked: list[str], named) -> str:
    """The narrow rules for a GraphQL document or XML: a string literal given to an argument, or the text of an element,
    of such a name, on one line. Each is read as the target reads it, so nothing around the value goes with it; where a
    string never ends nobody knows what is around it, and nothing is masked."""
    def argument(m: re.Match) -> str:
        value, amp, rest = (m["block"] or m["line"] or "").partition("&")         # (in a form another field follows it)
        if not m["name"] or not value or "\n" in m[0] or "\r" in m[0] or not named(m["name"], value):
            return m[0]
        masked.append(m["name"])
        return f'{m["name"]}{m["sep"]}"{MASK}{amp}{rest}"'

    def element(m: re.Match) -> str:
        if not m[3].strip() or not named(m[2], m[3].removeprefix("<![CDATA[").removesuffix("]]>")):
            return m[0]
        masked.append(m[2])
        return m[1] + MASK
    if text.lstrip()[:1] == "<":
        return _XML_TEXT_RE.sub(element, text)
    if not _GRAPHQL_RE.match(text) or any(map(_open, _TOKEN_RE.finditer(text))) or _NOT_GRAPHQL_RE.search(graphql_code(text)):
        return text
    return _TOKEN_RE.sub(argument, text)


def mask_named(text: str, multipart: bool = False, named=_named_password) -> tuple[str, list[str]]:
    """The narrow rules, for the human who is asked to approve a request (``approvalview``): the values of JSON keys, form
    fields and multipart parts named like a password, one field of a form at a time. Whatever else a request says about
    passwords stays readable, so that an agent cannot hide a part of it behind one: of a password with an "&" outside
    JSON only the part before it is masked, for a target may read the rest as a field of its own. ``multipart``: the
    request says it is one, so an "&" separates nothing. ``named(name, value)``: which fields (``conduct.concealed``)."""
    try:
        if done := _mask_json(text, None, named):
            return done
    except RecursionError:                      # nested too deep to parse: masked in place, like any other text
        pass
    masked: list[str] = []
    if multipart:
        return _mask_multipart(text, masked, named, one_line=True), sorted(set(masked))
    text = _mask_literals(text, masked, named)
    out = [_mask_multipart(_json_pairs(part, masked, named), masked, named, one_line=True) for part in text.split("&")]
    return _form_pairs("&".join(out), masked, named), sorted(set(masked))


def _form_pairs(text: str, masked: list[str], named=_named_password) -> str:
    def pair(m: re.Match) -> str:
        if m.group(2) and named(name := unquote_plus(m.group(1)), unquote_plus(m.group(2))):
            masked.append(name)
            return f"{m.group(1)}={MASK}"
        return m.group(0)
    return _FORM_PAIR_RE.sub(pair, text)


def mask_query(url: str, named=_named_password) -> str:
    """``mask_named`` for a URL: the values of the query's own fields."""
    head, mark, query = url.partition("?")
    return head + mark + _form_pairs(query, [], named)


def mask_url(url: Optional[str]) -> Optional[str]:
    """A URL (or a path with a query) as an agent may read it: password values in the query string, the fragment and
    the path parameters (";password=") are replaced by MASK (same field names as ``mask_passwords``). Unchanged when
    there is none."""
    return mask_url_fields(url)[0]


def mask_url_fields(url: Optional[str]) -> tuple[Optional[str], list[str]]:
    """``mask_url`` plus the names of the fields it masked (URL-decoded). Idempotent: an already
    masked value stays MASK and keeps its name, so a second pass (MCP over the engine) lists it too."""
    if not url or not _MAYBE_RE.search(url):
        return url, []
    masked: list[str] = []

    def param(m: re.Match) -> str:
        if is_password_field(name := unquote_plus(m.group(1))) and m.group(2):
            masked.append(name)
            return f";{m.group(1)}={MASK}"
        return m.group(0)
    cut = m.start() if (m := _QUERY_RE.search(url)) else len(url)
    out = _PATH_PARAM_RE.sub(param, url[:cut]) + url[cut:cut + 1] + _mask_form(url[cut + 1:], masked, 0, _URL_SPLIT_RE)
    return (out, sorted(set(masked))) if masked else (url, [])


# Headers whose value is a URL: a password in its query is the same password as in the flow's own URL (the
# next request's Referer, a redirect's Location / Content-Location, a Refresh "5; url=..."), so it is masked
# the same way.
URL_HEADERS = frozenset({"referer", "location", "content-location", "refresh"})


def mask_header_urls(headers) -> tuple[Any, list[str]]:
    """Header pairs (``[[name, value], ...]``) with password query values masked in the URL-valued headers
    (``URL_HEADERS``), as ``mask_url_fields`` does; plus the masked field names. Unchanged when there is none."""
    if not headers:
        return headers, []
    out, masked = [], []
    for pair in headers:
        if len(pair) == 2 and str(pair[0]).lower() in URL_HEADERS and isinstance(pair[1], str):
            value, names = mask_url_fields(pair[1])
            if names:
                masked += names
                pair = [pair[0], value]
        out.append(pair)
    return (out, sorted(set(masked))) if masked else (headers, [])


_HEAD_END_RE = re.compile(r"\r?\n\r?\n")       # the blank line, also with mixed line ends


def mask_raw_head_urls(text: Optional[str]) -> tuple[Optional[str], list[str]]:
    """A raw HTTP message as text (status / request line, ``Name: value`` lines, a blank line, the body) with
    ``mask_header_urls`` applied to its header lines; the body is left as is. Unchanged when there is none."""
    if not text:
        return text, []
    cut = m.start() if (m := _HEAD_END_RE.search(text)) else len(text)
    head, rest = text[:cut], text[cut:]
    lines = head.split("\n")
    masked: list[str] = []
    for i, line in enumerate(lines[1:], 1):
        name, colon, value = line.partition(":")
        if colon and name.strip().lower() in URL_HEADERS:
            end = "\r" if value.endswith("\r") else ""
            out, names = mask_url_fields(value[:-1] if end else value)
            if names:
                masked += names
                lines[i] = name + colon + out + end
    return ("\n".join(lines) + rest, sorted(set(masked))) if masked else (text, [])


def mask_raw_request(text: Optional[str]) -> tuple[Optional[str], list[str]]:
    """A raw HTTP request as text, as an agent may read it: password values masked in the request line's query, the
    URL-valued headers and the body; plus the masked field names. Text that is no HTTP request (an SMTP conversation)
    is masked as a body. Unchanged when there is none."""
    if not text:
        return text, []
    line, nl, rest = text.partition("\n")
    parts = line.split(" ")
    if len(parts) < 3 or not parts[-1].strip().upper().startswith("HTTP/"):
        return mask_passwords(text)
    target, masked = mask_url_fields(" ".join(parts[1:-1]))
    text, names = mask_raw_head_urls(f"{parts[0]} {target} {parts[-1]}{nl}{rest}")
    start = m.end() if (m := _HEAD_END_RE.search(text)) else text.find("\n") + 1 or len(text)     # no blank line: all of it
    body, body_names = mask_passwords(text[start:])
    text, names = text[:start] + (body or ""), names + body_names
    return text, sorted(set(masked) | set(names))


def mask_rows_url(rows: Any, key: str = "url") -> tuple[Any, list[str]]:
    """Rows (dicts) with password query values masked in ``row[key]`` (a URL or a path), as ``mask_url_fields``
    does; plus the masked field names. Unchanged (the same list) when there is none."""
    if not isinstance(rows, list):
        return rows, []
    out, masked = [], []
    for r in rows:
        if isinstance(r, dict) and isinstance(r.get(key), str):
            value, names = mask_url_fields(r[key])
            if names:
                masked += names
                r = {**r, key: value}
        out.append(r)
    return (out, sorted(set(masked))) if masked else (rows, [])


def search_headers(value: Any) -> Optional[str]:
    """Stored request / response headers (JSON text) as the text an agent may search: ``mask_header_urls``
    applied, so a History search never matches a value the agent is shown masked."""
    if value is None:
        return None
    try:
        headers = json.loads(value)
    except (TypeError, ValueError):
        return value
    out, masked = mask_header_urls(headers if isinstance(headers, list) else None)
    return json.dumps(out, ensure_ascii=False) if masked else value


def search_text(value: Any) -> Optional[str]:
    """A stored request body / client message (bytes or text) as the text an agent may search:
    ``mask_passwords`` applied, so a search never matches a value the agent is shown masked.
    Used as a SQLite function by ``db.list_flows`` / ``db.ws_list_messages`` for agent callers."""
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return mask_passwords(str(value))[0]


def _mask_body(body: dict) -> tuple[dict, list[str]]:
    """A stored body (``db._decode_body`` shape) with its password values masked, and their field names. A body that
    is not UTF-8 (a form with a file upload) is in ``base64``: masked too, its other bytes unchanged."""
    if body.get("text") is None and body.get("base64"):
        out, masked = mask_passwords(base64.b64decode(body["base64"]).decode("latin-1"))
        if not masked:
            return body, []
        raw = (out or "").replace(MASK, MASK.encode().decode("latin-1")).encode("latin-1", "backslashreplace")
        return {**body, "base64": base64.b64encode(raw).decode("ascii")}, masked
    text, masked = mask_passwords(body.get("text"))
    return ({**body, "text": text}, masked) if masked else (body, [])


def mask_flow(flow: dict) -> dict:
    """A History flow (``db.get_flow`` shape) as an agent may read it: password values in the request
    body, the URL query and the URL-valued headers (``URL_HEADERS``) masked, their field names in
    ``masked_fields``. The stored flow is not changed (a copy is returned)."""
    flow = mask_flow_url(flow)
    body, masked = _mask_body(flow.get("req_body") or {})
    req_headers, req_names = mask_header_urls(flow.get("req_headers"))
    resp_headers, resp_names = mask_header_urls(flow.get("resp_headers"))
    if not (masked or req_names or resp_names):
        return flow
    flow = {**flow, "req_headers": req_headers, "resp_headers": resp_headers,
            "masked_fields": sorted(set(masked) | set(req_names) | set(resp_names)
                                    | set(flow.get("masked_fields") or ()))}
    if masked:
        flow["req_body"] = body
    return flow


def mask_flow_url(flow: dict) -> dict:
    """``url`` and ``path`` of a flow / History row with password query values masked (a copy if changed);
    the masked query field names go into ``masked_fields``."""
    url, url_names = mask_url_fields(flow.get("url"))
    path, path_names = mask_url_fields(flow.get("path"))
    if not url_names and not path_names:
        return flow
    names = sorted(set(url_names) | set(path_names) | set(flow.get("masked_fields") or ()))
    return {**flow, "url": url, "path": path, "masked_fields": names}


def mask_ws_message(msg: dict) -> dict:
    """A WebSocket message (``db.ws_list_messages`` shape) as an agent may read it: in what the client
    sent (c2s) password values are masked and named in ``masked_fields``."""
    content = msg.get("content") or {}
    if msg.get("direction") != "c2s":
        return msg
    content, masked = _mask_body(content)
    return {**msg, "content": content, "masked_fields": masked} if masked else msg


def _url_summary(url: str) -> str:
    """scheme://host/path?names — query VALUES are dropped (they often carry tokens)."""
    try:
        u = urlsplit(url or "")
    except ValueError:
        return redact(url, 120)
    names = ",".join(k for k, _ in parse_qsl(u.query, keep_blank_values=True))
    return f"{u.scheme}://{u.netloc.rsplit('@', 1)[-1]}{u.path}" + (f"?{names}=*" if names else "")
