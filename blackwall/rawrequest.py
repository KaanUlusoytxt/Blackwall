"""Repeater's verbatim HTTP/1.1 path (Burp Repeater semantics).

The normal send path (httpx + h11) is safe and supports session rules, proxies and
redirects, but h11 refuses or rewrites requests that matter in testing:

* two ``Host`` headers (h11: "Found multiple Host: headers"),
* an absolute-form request target (``GET https://x/ HTTP/1.1``) — httpx would
  connect to *that* host instead of the target,
* ``Transfer-Encoding`` — h11 re-chunks the body, so a hand-written chunked
  body (request smuggling) is mangled,
* obfuscated header lines (``Transfer-Encoding : chunked``, leading whitespace,
  odd characters), another HTTP version, a Content-Length left as written.

For those the editor text is sent byte for byte over a socket. Line endings become
CRLF (as Burp's editor writes them); with *update Content-Length* on, an existing
Content-Length is set to the real body length (and one is added when the body is
non-empty and there is no Transfer-Encoding), exactly like Burp's option.
"""
from __future__ import annotations

import re
import socket
import ssl
import time
from typing import Optional

from blackwall import httpsend, raw

_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def _split(text: str) -> tuple[str, list[str], str]:
    """(request line, header lines, body) of an editor text (LF or CRLF)."""
    text = text.replace("\r\n", "\n").replace("\r", "\n").lstrip("\n")
    head, sep, body = text.partition("\n\n")
    lines = head.split("\n")
    return lines[0], lines[1:], body if sep else ""


def raw_reasons(text: str, update_content_length: bool = True) -> list[str]:
    """Why this request cannot go through httpx unchanged (empty: it can)."""
    line, headers, _ = _split(text)
    reasons: list[str] = []
    parts = line.split()
    if len(parts) >= 2 and not parts[1].startswith(("/", "*")):
        reasons.append("absolute-form or unusual request target")
    if len(parts) != 3 or parts[2].upper() not in ("HTTP/1.1", "HTTP/2", "HTTP/2.0"):
        reasons.append(f"request line is not 'METHOD target HTTP/1.1'")
    names = []
    for h in headers:
        if not h.strip():
            continue
        name, colon, _ = h.partition(":")
        if not colon or h[:1] in (" ", "\t") or not _TOKEN.fullmatch(name):
            reasons.append(f"header line kept as written: {h[:40]!r}")
            continue
        names.append(name.lower())
    if names.count("host") > 1:
        reasons.append("more than one Host header")
    if "transfer-encoding" in names:
        reasons.append("Transfer-Encoding body sent as written")
    if not update_content_length:
        reasons.append("Content-Length left as written")
    return reasons


def build_wire(text: str, update_content_length: bool = True) -> bytes:
    """The bytes to send: the editor text with CRLF line endings, Content-Length
    optionally updated, nothing else touched."""
    line, headers, body = _split(text)
    parts = line.split(" ")
    if len(parts) == 3 and parts[2].upper() in ("HTTP/2", "HTTP/2.0"):
        line = " ".join(parts[:2] + ["HTTP/1.1"])   # this path speaks HTTP/1.1
    body_b = httpsend.expand_bytes(body.replace("\n", "\r\n").encode("utf-8")) or b""
    headers = [h for h in headers if h != ""]
    if update_content_length:
        has_te = any(h.partition(":")[0].strip().lower() == "transfer-encoding" for h in headers)
        found = False
        for i, h in enumerate(headers):
            name, colon, _ = h.partition(":")
            if colon and name.strip().lower() == "content-length":
                headers[i] = f"{name}: {len(body_b)}"
                found = True
        if not found and body_b and not has_te:
            headers.append(f"Content-Length: {len(body_b)}")
    head = "\r\n".join([line] + headers) + "\r\n\r\n"
    try:
        head_b = head.encode("latin-1")
    except UnicodeEncodeError:
        head_b = head.encode("utf-8")
    return head_b + body_b


def _response_complete(data: bytes, head_request: bool) -> bool:
    end = data.find(b"\r\n\r\n")
    if end == -1:
        return False
    status = raw._parse_status(data)
    hdrs = raw._header_dict(data[:end])
    start = end + 4
    if head_request or (status is not None and (100 <= status < 200 or status in (204, 304))):
        return True
    if "chunked" in hdrs.get("transfer-encoding", "").lower():
        return raw._chunked_end(data, start) is not None
    if "content-length" in hdrs:
        try:
            return len(data) - start >= int(hdrs["content-length"])
        except ValueError:
            return False
    return False   # read until the server closes


def read_response(sock: socket.socket, timeout: float, head_request: bool = False) -> bytes:
    """Read one HTTP/1.1 response: stops as soon as it is complete by its own
    framing (Content-Length / chunked), else when the server closes or the timeout ends."""
    data = b""
    deadline = time.monotonic() + timeout
    while not _response_complete(data, head_request):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(65536)
        except (socket.timeout, TimeoutError):
            break
        except ssl.SSLWantReadError:
            continue
        if not chunk:
            break
        data += chunk
    return data


def send(host: str, port: int, use_tls: bool, wire: bytes, *, timeout: float = 30.0,
         sni: Optional[str] = None, head_request: bool = False) -> bytes:
    """Open a connection, write ``wire``, return the response bytes. An agent's request must pass ``hostguard``
    (Host headers, absolute-form request line) first: refused, nothing is dialled (``HostRefused``, an OSError)."""
    from blackwall import hostguard
    hostguard.enforce_wire(host, wire)
    sock, _ = raw.open_connection(host, port, use_tls, timeout, sni)
    try:
        sock.settimeout(timeout)
        sock.sendall(wire)
        return read_response(sock, timeout, head_request)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def parse_response(data: bytes) -> tuple[Optional[str], Optional[int], Optional[str], list, bytes]:
    """(version, status, reason, [(name, value)], body) — body as received."""
    end = data.find(b"\r\n\r\n")
    head, body = (data[:end], data[end + 4:]) if end != -1 else (data, b"")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ", 2) if lines and lines[0] else []
    version = parts[0] if parts else None
    try:
        status = int(parts[1]) if len(parts) > 1 else None
    except ValueError:
        status = None
    reason = parts[2] if len(parts) > 2 else None
    headers = []
    for ln in lines[1:]:
        k, colon, v = ln.partition(":")
        if colon:
            headers.append((k.strip(), v.strip()))
    return version, status, reason, headers, body

