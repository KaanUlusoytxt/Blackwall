"""Secrets: what the audit log may hold (``redact``) and what an agent may read (``mask_*``)."""
from __future__ import annotations

import base64
import json
import re
from typing import Any, Optional
from urllib.parse import parse_qsl, unquote_plus, urlsplit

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
_JSON_PAIR_RE = re.compile(r'"((?:[^"\\]|\\.){1,64})"(\s*:\s*)"((?:[^"\\]|\\.)*)"')
_JSON_KEY_RE = re.compile(r'"((?:[^"\\]|\\.){1,200})"\s*:')
_FORM_PAIR_RE = re.compile(r'(?<![^\s&?;])([^=&\s]{1,64})=([^&\s]*)')
_PART_NAME_RE = re.compile(r'\bname="([^"\r\n]{1,64})"')


def is_password_field(name: str) -> bool:
    parts = [p for p in re.split(r"[\[\]]", str(name)) if p]      # user[password] -> password
    name = parts[-1] if parts else ""
    return re.sub(r"[\s_.\-]", "", name).lower() in PASSWORD_FIELDS


def _mask_multipart(text: str, masked: list[str], named=is_password_field) -> str:
    """The value line of every multipart part named like a password (``named``) replaced by MASK (names added to ``masked``).
    One pass over the lines: the text is the target's choice, and a regex over whole parts can take minutes."""
    if "form-data;" not in text:
        return text
    lines = text.split("\n")
    in_head, field = False, None        # inside the header lines of a part; the password name seen there
    value_next = False
    for i, line in enumerate(lines):
        bare = line[:-1] if line.endswith("\r") else line
        if value_next:
            value_next = False
            if bare:
                masked.append(field)
                lines[i] = MASK + line[len(bare):]
                field = None
                continue
            field = None
        _, disposition, rest = bare.partition("form-data;")
        if disposition:
            in_head = True
            field = field or next((n for n in _PART_NAME_RE.findall(rest) if named(n)), None)
        elif in_head and not bare:
            in_head, value_next = False, field is not None
    return "\n".join(lines)


def _too_deep(text: str) -> tuple[str, list[str]]:
    """JSON nested deeper than the parser goes: its password values cannot be found one by one, so a body with a
    password key anywhere is masked whole. Without one there is nothing to mask."""
    names = set()
    for m in _JSON_KEY_RE.finditer(text):
        try:
            name = json.loads(f'"{m.group(1)}"')            # "pass\\u0077ord" is a password key too
        except ValueError:
            name = m.group(1)
        if is_password_field(name):
            names.add(name)
    return (MASK, sorted(names)) if names else (text, [])


def mask_passwords(text: Optional[str]) -> tuple[Optional[str], list[str]]:
    """Mask password field values in a request body shown to an agent (``_mask_passwords``). JSON nested too deeply
    to parse never raises: see ``_too_deep``."""
    try:
        return _mask_passwords(text)
    except RecursionError:
        return _too_deep(text or "")


def _mask_passwords(text: Optional[str]) -> tuple[Optional[str], list[str]]:
    """Mask password field values in a request body shown to an agent.

    Returns ``(text, masked_field_names)``. A JSON body is parsed and masked at any depth (a
    container under a password key is masked entirely) and re-serialized; anything else
    (form-urlencoded included) gets a conservative regex pass over key=value pairs (keys
    URL-decoded), "key": "value" pairs and multipart parts (name="password"). With no password
    field the text is returned unchanged, so the output stays byte-identical."""
    if not text:
        return text, []
    masked: list[str] = []
    stripped = text.strip()
    if stripped[:1] in ("{", "["):
        try:
            data = json.loads(stripped)
        except ValueError:
            data = None
        if isinstance(data, (dict, list)):
            def walk(node, field: Optional[str]):
                """``field``: the password field this node sits under (everything below it is masked)."""
                if isinstance(node, dict):
                    return {k: walk(v, field or (k if is_password_field(k) else None)) for k, v in node.items()}
                if isinstance(node, list):
                    return [walk(v, field) for v in node]
                if field is not None and isinstance(node, (str, int, float)) and not isinstance(node, bool) \
                        and node != "":
                    masked.append(field)
                    return MASK
                return node

            out = walk(data, None)
            if not masked:
                return text, []
            compact = '": ' not in text and '", ' not in text
            return (json.dumps(out, ensure_ascii=False, separators=(",", ":") if compact else None),
                    sorted(set(masked)))
    # not JSON: form-urlencoded pairs (key=value split on &, keys URL-decoded), plus JSON-looking
    # "key": "value" pairs (e.g. inside a socket.io frame) and multipart parts named like a password
    def json_pair(m: re.Match) -> str:
        if is_password_field(m.group(1)) and m.group(3):
            masked.append(m.group(1))
            return f'"{m.group(1)}"{m.group(2)}"{MASK}"'
        return m.group(0)

    def form_pair(m: re.Match) -> str:
        if is_password_field(unquote_plus(m.group(1))) and m.group(2):
            masked.append(unquote_plus(m.group(1)))
            return f"{m.group(1)}={MASK}"
        return m.group(0)
    out_text = _FORM_PAIR_RE.sub(form_pair, _mask_multipart(_JSON_PAIR_RE.sub(json_pair, text), masked))
    return (out_text, sorted(set(masked))) if masked else (text, [])


def mask_url(url: Optional[str]) -> Optional[str]:
    """A URL (or a path with a query) as an agent may read it: password values in the query string
    are replaced by MASK (same field names as ``mask_passwords``). Unchanged when there is none."""
    return mask_url_fields(url)[0]


def mask_url_fields(url: Optional[str]) -> tuple[Optional[str], list[str]]:
    """``mask_url`` plus the names of the query fields it masked (URL-decoded). Idempotent: an already
    masked value stays MASK and keeps its name, so a second pass (MCP over the engine) lists it too."""
    if not url or "?" not in url:
        return url, []
    head, _, query = url.partition("?")
    masked: list[str] = []

    def form_pair(m: re.Match) -> str:
        name = unquote_plus(m.group(1))
        if is_password_field(name) and m.group(2):
            masked.append(name)
            return f"{m.group(1)}={MASK}"
        return m.group(0)
    out = head + "?" + _FORM_PAIR_RE.sub(form_pair, query)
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


def mask_raw_head_urls(text: Optional[str]) -> tuple[Optional[str], list[str]]:
    """A raw HTTP message as text (status / request line, ``Name: value`` lines, a blank line, the body) with
    ``mask_header_urls`` applied to its header lines; the body is left as is. Unchanged when there is none."""
    if not text:
        return text, []
    cut = min((i for i in (text.find("\r\n\r\n"), text.find("\n\n")) if i >= 0), default=len(text))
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
