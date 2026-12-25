"""Intercept (Burp "Proxy → Intercept"): hold requests/responses for manual editing.

The proxy addon renders a held message as raw HTTP text and puts it on the
``intercepts`` queue (SQLite). The web UI shows it; the user forwards it
(optionally edited) or drops it, and the addon applies the decision.

Editing contract: the UI edits text in a <textarea>, which normalises line endings
to ``\\n``. To avoid corrupting what the user did not touch, the header block and
the body are compared with the original separately; an unchanged part keeps its
original bytes exactly. In a changed body the lines keep the line endings they had.

Settings live in the shared runtime config (``config.load()["intercept"]``).
"""
from __future__ import annotations

import re
from typing import Optional

DEFAULT_SKIP_EXT = [
    "js", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp",
    "woff", "woff2", "ttf", "otf", "eot", "map", "mp4", "webm", "mp3",
]


# -- settings ----------------------------------------------------------------
def _norm_list(value, lower: bool = True) -> list[str]:
    if isinstance(value, str):
        value = value.replace(",", " ").split()
    out, seen = [], set()
    for item in value or []:
        s = str(item).strip()
        if lower:
            s = s.lower()
        s = s.lstrip(".") if lower else s
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*://")


def host_entry(entry: str) -> str:
    """One entry of a host list as the bare host (or ``*.domain``) a request is compared with: ``[::1]``,
    ``host:8080`` and ``http://host/`` are what people copy. "" when it names no host."""
    from blackwall import config        # (config imports this module)
    s = str(entry or "").strip().lower()
    if m := _SCHEME.match(s):
        s = re.split(r"[/?#]", s[m.end():], maxsplit=1)[0].rpartition("@")[2]
    elif re.search(r"/\d+$", s):
        return ""                       # an IP network: not supported here, and its address alone is another rule
    else:
        s = re.split(r"[/?#]", s, maxsplit=1)[0]
    wild = s.startswith("*.")
    host = config.bare_host(s[2:] if wild else s)
    return ("*." if wild else "") + host if host else ""


def host_list(value) -> list[str]:
    """A saved host list. An entry that names no host stays as it is: without it the list could be empty, which means
    every host. (The settings endpoints refuse it, see ``bad_hosts``.)"""
    return list(dict.fromkeys(host_entry(h) or h for h in _norm_list(value)))


def bad_hosts(value) -> list[str]:
    return [h for h in _norm_list(value) if not host_entry(h)]


def normalize_settings(data) -> dict:
    data = data if isinstance(data, dict) else {}
    skip = data.get("skip_ext")
    return {
        "requests": bool(data.get("requests", False)),
        "responses": bool(data.get("responses", False)),
        "hosts": host_list(data.get("hosts")),                   # empty = every host
        "methods": [m.upper() for m in _norm_list(data.get("methods"))],  # empty = every method
        "skip_ext": DEFAULT_SKIP_EXT[:] if skip is None else _norm_list(skip),
    }


def _host_match(host: str, patterns: list[str]) -> bool:
    if not patterns:
        return True
    from blackwall import config
    host = config.bare_host(host) or (host or "").lower()       # the spelling the entries are saved in
    for p in patterns:
        if p == host:
            return True
        if p.startswith("*.") and (host == p[2:] or host.endswith(p[1:])):
            return True
    return False


def path_ext(path: str) -> str:
    p = (path or "").split("?", 1)[0].split("#", 1)[0]
    last = p.rsplit("/", 1)[-1]
    return last.rsplit(".", 1)[-1].lower() if "." in last else ""


def matches(settings: dict, host: str, method: str, path: str) -> bool:
    """Do the intercept rules select this request (independent of the on/off toggles)?"""
    if not _host_match(host, settings.get("hosts") or []):
        return False
    methods = settings.get("methods") or []
    if methods and (method or "").upper() not in methods:
        return False
    ext = path_ext(path)
    return not (ext and ext in (settings.get("skip_ext") or []))


# -- text <-> message ----------------------------------------------------------
def decode_body(body: bytes) -> tuple[str, str]:
    """Body bytes -> (text, encoding). latin-1 round-trips arbitrary bytes."""
    try:
        return body.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return body.decode("latin-1"), "latin-1"


def encode_body(text: str, encoding: str) -> bytes:
    """Edited text -> bytes. In a latin-1 text every character is one byte of the original; a character latin-1 does
    not have was typed (or put in by a rule) and goes as UTF-8, alone: the bytes around it stay."""
    if encoding != "latin-1":
        return text.encode("utf-8")
    return re.sub("[^\x00-\xff]+", lambda m: m.group().encode("utf-8").decode("latin-1"), text).encode("latin-1")


def render(start_line: str, headers: list[tuple[str, str]], body: bytes) -> tuple[str, str, str]:
    """Return (full text, header block text, encoding)."""
    head = "\r\n".join([start_line] + [f"{k}: {v}" for k, v in headers])
    text, enc = decode_body(body or b"")
    return head + "\r\n\r\n" + text, head, enc


# ASCII whitespace only: a header byte such as 0xA0 or 0x85 is shown as a character str.strip() would remove
_WS = " \t\r\n\v\f"


def _lf(s: str) -> str:
    return s.replace("\r\n", "\n")


def _textarea(s: str) -> str:
    """What a <textarea> makes of the text: every line ending is one \\n."""
    return s.replace("\r\n", "\n").replace("\r", "\n")


_LINE_END = re.compile("(\r\n|\r|\n)")


def _restore_line_ends(original: str, edited: str, multipart: bool) -> str:
    """Give the edited body the original's line endings, which the <textarea> turned into \\n. A line that can be
    matched (the unchanged lines before and after the edit, and lines edited in place) keeps its own; a new line
    gets CRLF in a multipart body and in a body that used nothing else, else \\n."""
    old, new = _LINE_END.split(original), _LINE_END.split(edited)     # text, end, text, end, ..., text
    o_text, o_end, n_text, n_end = old[::2], old[1::2], new[::2], new[1::2]
    default = "\r\n" if multipart or (o_end and set(o_end) == {"\r\n"}) else "\n"
    common = min(len(o_text), len(n_text))
    head = next((i for i in range(common) if o_text[i] != n_text[i]), common)
    tail = next((i for i in range(common - head) if o_text[-1 - i] != n_text[-1 - i]), common - head)
    shift = len(o_text) - len(n_text)
    for i, end in enumerate(n_end):
        if end != "\n":
            continue                 # not from a <textarea>: written on purpose
        if i < head or not shift:
            n_end[i] = o_end[i] if i < len(o_end) else default
        elif i >= len(n_text) - tail:
            n_end[i] = o_end[i + shift]
        else:
            n_end[i] = default
    return "".join(t + e for t, e in zip(n_text, n_end + [""]))


def split_text(text: str) -> tuple[str, str]:
    """Edited text -> (header block, body). Accepts \\r\\n or \\n."""
    t = _lf(text)
    head, sep, body = t.partition("\n\n")
    return head, body


def parse_head(head: str) -> tuple[str, list[tuple[str, str]]]:
    lines = [ln for ln in _lf(head).split("\n")]
    while lines and not lines[0].strip(_WS):
        lines.pop(0)
    if not lines:
        raise ValueError("empty message: the first line must be the request/status line")
    headers: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if not ln.strip(_WS):
            continue
        if ln[0] in " \t" and headers:      # a folded header goes on here; kept as mitmproxy reads one
            k, v = headers[-1]
            headers[-1] = (k, f"{v}\r\n {ln.strip(_WS)}")
            continue
        if ":" not in ln:
            raise ValueError(f"invalid header line (no ':'): {ln!r}")
        k, v = ln.split(":", 1)
        if not k.strip(_WS):
            raise ValueError(f"invalid header line (empty name): {ln!r}")
        headers.append((k.strip(_WS), v.strip(_WS)))
    return lines[0].strip(_WS), headers


def diff_edit(original_head: str, original_body: bytes, encoding: str,
              edited: str) -> tuple[Optional[tuple[str, list[tuple[str, str]]]], Optional[bytes]]:
    """Compare the edited text with the original.

    Returns (new_head or None if unchanged, new_body or None if unchanged), where
    new_head is (start line, headers).
    """
    e_head, e_body = split_text(edited)
    new_head = None
    if _lf(e_head).strip("\n") != _lf(original_head).strip("\n"):
        new_head = parse_head(e_head)
    orig_text, _ = decode_body(original_body or b"")
    new_body = None
    # Compared as the <textarea> shows both, so a lone CR in a binary body is no edit.
    if _textarea(edited).partition("\n\n")[2] != _textarea(orig_text):
        multipart = re.search(r"(?im)^content-type:[ \t]*multipart/", _lf(e_head)) is not None
        e_body = _restore_line_ends(orig_text, e_body, multipart)
        new_body = encode_body(e_body, encoding)
    return new_head, new_body


# METHOD target [HTTP/x]: the target is everything between the method and one trailing version (as tools.parse_request)
_REQUEST_LINE = re.compile(f"([^{_WS}]+)[{_WS}]+(.+?)(?:[{_WS}]+(HTTP/[^{_WS}]*))?", re.IGNORECASE | re.DOTALL)


def parse_request_line(line: str) -> tuple[str, str, Optional[str]]:
    """(method, target, version or None). White space typed into the target (``' OR 1=1--``) is percent-encoded: it
    would end the target on the wire."""
    m = _REQUEST_LINE.fullmatch(line.strip(_WS))
    if m is None:
        raise ValueError(f"invalid request line: expected 'METHOD /path HTTP/x', got {line!r}")
    return m.group(1), re.sub(f"[{_WS}]", lambda c: f"%{ord(c.group()):02X}", m.group(2)), m.group(3)


def parse_status_line(line: str) -> tuple[Optional[str], int, str]:
    parts = line.split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise ValueError(f"invalid status line: expected 'HTTP/x CODE Reason', got {line!r}")
    code = int(parts[1])
    if not (100 <= code <= 999):
        raise ValueError(f"invalid status code: {code}")
    return parts[0], code, (parts[2] if len(parts) > 2 else "")
