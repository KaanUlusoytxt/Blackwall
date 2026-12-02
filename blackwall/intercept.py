"""Intercept (Burp "Proxy → Intercept"): hold requests/responses for manual editing.

The proxy addon renders a held message as raw HTTP text and puts it on the
``intercepts`` queue (SQLite). The web UI shows it; the user forwards it
(optionally edited) or drops it, and the addon applies the decision.

Editing contract: the UI edits text in a <textarea>, which normalises line endings
to ``\\n``. To avoid corrupting what the user did not touch, the header block and
the body are compared with the original separately; an unchanged part keeps its
original bytes exactly.

Settings live in the shared runtime config (``config.load()["intercept"]``).
"""
from __future__ import annotations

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


def normalize_settings(data) -> dict:
    data = data if isinstance(data, dict) else {}
    skip = data.get("skip_ext")
    return {
        "requests": bool(data.get("requests", False)),
        "responses": bool(data.get("responses", False)),
        "hosts": _norm_list(data.get("hosts")),                  # empty = every host
        "methods": [m.upper() for m in _norm_list(data.get("methods"))],  # empty = every method
        "skip_ext": DEFAULT_SKIP_EXT[:] if skip is None else _norm_list(skip),
    }


def _host_match(host: str, patterns: list[str]) -> bool:
    if not patterns:
        return True
    host = (host or "").lower()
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


def render(start_line: str, headers: list[tuple[str, str]], body: bytes) -> tuple[str, str, str]:
    """Return (full text, header block text, encoding)."""
    head = "\r\n".join([start_line] + [f"{k}: {v}" for k, v in headers])
    text, enc = decode_body(body or b"")
    return head + "\r\n\r\n" + text, head, enc


def _lf(s: str) -> str:
    return s.replace("\r\n", "\n")


def split_text(text: str) -> tuple[str, str]:
    """Edited text -> (header block, body). Accepts \\r\\n or \\n."""
    t = _lf(text)
    head, sep, body = t.partition("\n\n")
    return head, body


def parse_head(head: str) -> tuple[str, list[tuple[str, str]]]:
    lines = [ln for ln in _lf(head).split("\n")]
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines:
        raise ValueError("empty message: the first line must be the request/status line")
    headers: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if not ln.strip():
            continue
        if ":" not in ln:
            raise ValueError(f"invalid header line (no ':'): {ln!r}")
        k, v = ln.split(":", 1)
        if not k.strip():
            raise ValueError(f"invalid header line (empty name): {ln!r}")
        headers.append((k.strip(), v.strip()))
    return lines[0].strip(), headers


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
    if e_body != _lf(orig_text):
        try:
            new_body = e_body.encode(encoding if encoding in ("utf-8", "latin-1") else "utf-8")
        except UnicodeEncodeError:  # typed a char latin-1 cannot hold
            new_body = e_body.encode("utf-8")
    return new_head, new_body


def parse_request_line(line: str) -> tuple[str, str, Optional[str]]:
    parts = line.split()
    if len(parts) < 2:
        raise ValueError(f"invalid request line: expected 'METHOD /path HTTP/x', got {line!r}")
    return parts[0], parts[1], (parts[2] if len(parts) > 2 else None)


def parse_status_line(line: str) -> tuple[Optional[str], int, str]:
    parts = line.split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise ValueError(f"invalid status line: expected 'HTTP/x CODE Reason', got {line!r}")
    code = int(parts[1])
    if not (100 <= code <= 999):
        raise ValueError(f"invalid status code: {code}")
    return parts[0], code, (parts[2] if len(parts) > 2 else "")
