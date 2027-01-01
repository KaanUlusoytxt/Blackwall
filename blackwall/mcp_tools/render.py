"""What the agent sees of stored traffic: clipped, decoded and masked."""
from __future__ import annotations

import base64
import os
import re
from typing import Any, Optional

MAX_BODY_CHARS = int(os.environ.get("BLACKWALL_MCP_MAX_BODY_CHARS", "3000"))


def _clip(text, limit, hint="increase max_body_chars or use get_flow for the full body", offset: int = 0):
    """Clip a body to protect the LLM context window. limit<=0 returns it in full. ``hint``: how the caller of
    this tool gets the rest. ``offset``: characters left out at the start (the notes count from there)."""
    if text is None:
        return ""
    if offset > 0:
        head = f"[from character {offset} of {len(text)}]\n"
        rest = text[offset:]
        cut = 0 < limit < len(rest)
        return head + (rest[:limit] + f"\n\n...[{len(rest) - limit}/{len(text)} chars truncated; {hint}]" if cut else rest)
    if limit <= 0 or len(text) <= limit:
        return text
    return (text[:limit] +
            f"\n\n...[{len(text) - limit}/{len(text)} chars truncated; "
            f"{hint}]")


# Bodies the engine could not decode as UTF-8 arrive as base64 (``db._decode_body``; the UI and the stored
# bytes rely on that and stay as they are). For the agent only, such a body is decoded here: with the
# Content-Type charset, else (when it looks like text) with a <meta>/XML charset or UTF-8 with U+FFFD for
# the bad bytes; ``_agent_body`` reports which encoding was used and whether the text is lossy. Real binary
# content (images, archives, many NUL/control bytes) stays "[binary N bytes]". A multipart/form-data body
# shows its part headers and text fields; a file part's content is shown as its size and first bytes.
_TEXT_CT = ("text/", "json", "xml", "javascript", "ecmascript", "x-www-form-urlencoded", "graphql", "yaml",
            "csv", "html")
_BINARY_CT = ("image/", "audio/", "video/", "font/", "application/octet-stream", "application/pdf",
              "application/zip", "application/gzip", "application/x-gzip", "application/x-tar", "application/x-7z",
              "application/x-rar", "application/x-bzip", "application/zstd", "application/wasm", "application/grpc",
              "application/x-protobuf", "application/protobuf", "application/java-archive", "application/x-msdownload",
              "application/vnd.ms-", "application/msword", "application/vnd.openxmlformats", "application/x-shockwave")
_BINARY_MAGIC = (b"\x89PNG", b"GIF87a", b"GIF89a", b"\xff\xd8\xff", b"%PDF-", b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf",
                 b"Rar!", b"\x7fELF", b"\x00asm", b"wOFF", b"wOF2", b"OggS", b"fLaC", b"BZh", b"\x28\xb5\x2f\xfd")
FILE_PREVIEW_BYTES = 256          # first bytes of a multipart file part shown to the agent


def _ct_param(ct: str, name: str) -> Optional[str]:
    m = re.search(rf'(?:^|;)\s*{name}\s*=\s*"?([^";\s]+)"?', ct or "", re.I)
    return m.group(1) if m else None


# Python codecs that are no charset of a page: they fail on, or rewrite, ordinary text (browsers dropped UTF-7; its
# decoder also returns lone surrogates, which no answer can carry).
_NO_CHARSET = frozenset({"utf_7", "undefined", "idna", "punycode", "unicode_escape", "raw_unicode_escape"})


def _codec(name: Optional[str]) -> Optional[str]:
    """A Python codec name for a declared charset, or None if unknown or not a text encoding (``hex``, ``zlib``)."""
    import codecs
    if not name:
        return None
    try:
        found = codecs.lookup(name.strip().strip("'\""))
    except (LookupError, ValueError):     # ValueError: a NUL in the name
        return None
    if not getattr(found, "_is_text_encoding", True) or found.name.replace("-", "_") in _NO_CHARSET:
        return None
    return found.name


def _looks_binary(raw: bytes) -> bool:
    """Known binary magic, or more NUL / control bytes than text has (sampled)."""
    if raw.startswith(_BINARY_MAGIC):
        return True
    sample = raw[:4096]
    bad = sum(1 for b in sample if b < 0x20 and b not in (0x09, 0x0a, 0x0c, 0x0d, 0x1b))
    return bad > 0.05 * len(sample) + 1


def _decode_text(raw: bytes, charset: Optional[str]) -> tuple[str, str, bool]:
    """(text, encoding, lossy): the declared charset strictly, else with replacement; no charset -> UTF-8."""
    enc = _codec(charset) or "utf-8"
    try:
        return raw.decode(enc), enc, False
    except UnicodeDecodeError:
        pass
    except (LookupError, UnicodeError):   # a codec _codec should not have let through
        enc = "utf-8"
    return raw.decode(enc, errors="replace"), enc, True


def _bytes_preview(raw: bytes, n: int = FILE_PREVIEW_BYTES) -> str:
    return repr(raw[:n])[2:-1] + ("..." if len(raw) > n else "")


def _multipart_text(raw: bytes, boundary: str, charset: Optional[str]) -> Optional[tuple[str, bool]]:
    """(text, lossy) of a multipart/form-data body: part headers and text fields as text, a file part (or a
    binary one) as "[file content: N bytes; first bytes: ...]". None if the boundary is not found."""
    delim = b"--" + boundary.encode("latin-1", errors="replace")
    pieces = raw.split(delim)
    if len(pieces) < 2:
        return None
    out, lossy = [], False
    d = delim.decode("latin-1")
    if pieces[0].strip():
        text, _, lo = _decode_text(pieces[0], charset)
        out.append(text.rstrip("\r\n"))
        lossy |= lo
    for piece in pieces[1:]:
        if piece.startswith(b"--"):                     # closing delimiter (+ epilogue)
            out.append(d + "--")
            break
        if piece.startswith(b"\r\n"):
            piece = piece[2:]
        elif piece.startswith(b"\n"):
            piece = piece[1:]
        if piece.endswith(b"\r\n"):
            piece = piece[:-2]
        elif piece.endswith(b"\n"):
            piece = piece[:-1]
        sep, n = piece.find(b"\r\n\r\n"), 4
        if sep < 0:
            sep, n = piece.find(b"\n\n"), 2
        head, content = (piece, b"") if sep < 0 else (piece[:sep], piece[sep + n:])
        head_text, _, lo = _decode_text(head, charset)
        lossy |= lo
        part_ct = next((ln.split(":", 1)[1].strip() for ln in head_text.splitlines()
                        if ln.split(":", 1)[0].strip().lower() == "content-type"), "")
        is_file = re.search(r'\bfilename\*?\s*=', head_text, re.I) is not None
        if not is_file and not (part_ct and part_ct.lower().startswith(_BINARY_CT)):
            # a form field: always text (so a password field is masked like any other text)
            body_text, _, lo = _decode_text(content, _ct_param(part_ct, "charset") or charset)
            lossy |= lo
        else:
            body_text = f"[file content: {len(content)} bytes; first bytes: {_bytes_preview(content)}]"
        out.append(f"{d}\r\n{head_text}\r\n\r\n{body_text}")
    return "\r\n".join(out), lossy


def _agent_body(b: Optional[dict], headers: Optional[list]) -> tuple[Optional[str], Optional[dict]]:
    """A body as an agent reads it: ``(text, decoding)``.

    ``b`` is the engine's body object (``text`` when it was valid UTF-8, else ``base64``). ``text`` is None for
    real binary content (the caller shows "[binary N bytes]"); ``decoding`` is None for a UTF-8 body and
    otherwise says how the text was made: ``{"encoding", "lossy"}`` (lossy: U+FFFD replaced undecodable
    bytes), plus ``"multipart"`` when file parts are summarised. Password masking is the caller's job and
    runs on this text."""
    if not b:
        return None, None
    if b.get("text") is not None:
        return b["text"], None
    if not b.get("base64") or b.get("not_decoded"):      # nothing to decode / still compressed on the wire
        return None, None
    try:
        raw = base64.b64decode(b["base64"])
    except (ValueError, TypeError):
        return None, None
    ct = next((str(v) for k, v in (headers or []) if str(k).strip().lower() == "content-type"), "")
    mime = ct.split(";", 1)[0].strip().lower()
    charset = _ct_param(ct, "charset")
    if mime == "multipart/form-data" and _ct_param(ct, "boundary"):
        res = _multipart_text(raw, _ct_param(ct, "boundary"), charset)
        if res is not None:
            text, lossy = res
            return text, {"encoding": _codec(charset) or "utf-8", "lossy": lossy,
                          "multipart": f"file parts shown as size + first {FILE_PREVIEW_BYTES} bytes"}
    if not _codec(charset):
        texty = mime.startswith("text/") or any(t in mime for t in _TEXT_CT)
        if raw.startswith(_BINARY_MAGIC) or (mime.startswith(_BINARY_CT) and not texty):
            return None, None
        if not texty and _looks_binary(raw):
            return None, None
        head = raw[:2048]
        m = (re.search(rb'<meta[^>]+charset\s*=\s*["\']?([\w.:-]+)', head, re.I)
             or re.search(rb'<\?xml[^>]+encoding\s*=\s*["\']([\w.:-]+)', head, re.I))
        if m and _codec(m.group(1).decode("ascii", "replace")):
            charset = m.group(1).decode("ascii")
    text, enc, lossy = _decode_text(raw, charset)
    return text, {"encoding": enc, "lossy": lossy}


def _binary_label(b: Optional[dict], suffix: str = ", base64 omitted") -> str:
    return f"[binary {(b or {}).get('size', 0)} bytes{suffix}]"


# Passwords the user typed (e.g. into the agent browser) are stored in History as sent, but the agent is
# not handed them: the ENGINE masks password values in request bodies and client-to-server WebSocket
# messages for agent callers (``agentpolicy.mask_passwords``, see there for the rules). This process
# uses the same function again, so it holds even against an engine that did not mask (the pass is
# idempotent: an already masked value stays "«masked»" and keeps its field name).
from blackwall.agentpolicy import MASK, PASSWORD_FIELDS  # noqa: E402,F401  (re-exported for callers/tests)
from blackwall.agentpolicy import is_password_field as _is_password_field  # noqa: E402,F401
from blackwall.agentpolicy import mask_passwords as _mask_passwords  # noqa: E402,F401
from blackwall.agentpolicy import mask_url_fields as _mask_url_fields  # noqa: E402,F401
from blackwall.agentpolicy import mask_header_urls as _mask_header_urls  # noqa: E402,F401
from blackwall.agentpolicy import mask_raw_request as _mask_raw_request  # noqa: E402,F401
from blackwall.agentpolicy import mask_rows_url as _mask_rows_url  # noqa: E402,F401


# Cookie VALUES the target sets (a refreshed session, an access / refresh token) are not handed to the agent by
# default: the request side already never returns session header values (session_from_flow_id), and a fresh
# token in the model's context is the same secret. Only this process hides them, only in what a tool returns:
# History, the UI, the cookie jar and every session hand-over keep and use the real values.
SET_COOKIE_HEADERS = frozenset({"set-cookie", "set-cookie2"})
# a new cookie inside one header value (a folded / Set-Cookie2 list): a comma, then "name=". An Expires date's
# comma ("Wed, 21 Oct ...") is not followed by "name=", so it never splits; an extra split only masks more.
_COOKIE_SPLIT = re.compile(r",(?=\s*[^\s;,=]+=)")


def _mask_cookie_value(text: str, masked: list[str]) -> str:
    """One ``Set-Cookie`` value with each cookie's value replaced by ``«N chars»`` (N = its length); name and
    attributes (Path, Domain, Max-Age, Expires, HttpOnly, Secure, SameSite, ...) are kept. An empty value
    (a cookie being deleted) stays empty and is not listed. The names masked go to ``masked``."""
    out = []
    for item in _COOKIE_SPLIT.split(text):
        first, semi, attrs = item.partition(";")
        name, eq, value = first.partition("=")
        if eq and value.strip() and not re.fullmatch(r"\s*«(?:\d+ chars|hidden|session [\w-]+)»\s*", value):
            lead = value[:len(value) - len(value.lstrip())]
            trail = value[len(value.rstrip()):]
            first = f"{name}={lead}«{len(value.strip())} chars»{trail}"
            masked.append(f"set-cookie:{name.strip()}")
        elif eq and value.strip():       # already masked (idempotent): still named
            masked.append(f"set-cookie:{name.strip()}")
        out.append(first + semi + attrs)
    return ",".join(out)


def _mask_set_cookies(headers, reveal: bool = False) -> tuple[Any, list[str]]:
    """Header pairs with the cookie VALUES of ``Set-Cookie`` / ``Set-Cookie2`` masked (see ``_mask_cookie_value``);
    plus the masked names as ``set-cookie:<cookie name>``. ``reveal`` (or no such header) = unchanged."""
    if reveal or not headers:
        return headers, []
    out, masked = [], []
    for pair in headers:
        if len(pair) == 2 and str(pair[0]).lower() in SET_COOKIE_HEADERS and isinstance(pair[1], str):
            pair = [pair[0], _mask_cookie_value(pair[1], masked)]
        out.append(pair)
    return (out, sorted(set(masked))) if masked else (headers, [])
