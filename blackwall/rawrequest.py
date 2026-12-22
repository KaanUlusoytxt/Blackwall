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

from blackwall import db, httpsend, raw
from blackwall.tools import HTTP_WS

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
        reasons.append("request line is not 'METHOD target HTTP/1.1'")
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


def build_wire(text: str, update_content_length: bool = True, body: Optional[bytes] = None) -> bytes:
    """The bytes to send: the editor text with CRLF line endings, Content-Length
    optionally updated, nothing else touched. ``body``: the exact body bytes of a structured
    call, sent as they are in place of the text's body."""
    line, headers, text_body = _split(text)
    parts = line.split(" ")
    if len(parts) == 3 and parts[2].upper() in ("HTTP/2", "HTTP/2.0"):
        line = " ".join(parts[:2] + ["HTTP/1.1"])   # this path speaks HTTP/1.1
    body_b = body
    if body_b is None:
        body_b = httpsend.expand_bytes(text_body.replace("\n", "\r\n").encode("utf-8")) or b""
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
    return db.wire_bytes(head) + body_b


def _interim(status: Optional[int]) -> bool:
    """An interim response (100 Continue, 103 Early Hints, ...): the final response follows on the same
    connection. 101 Switching Protocols is final (the connection is no longer HTTP)."""
    return status is not None and 100 <= status < 200 and status != 101


class _Framing:
    """Incremental HTTP/1.1 response framing over a growing buffer: interim 1xx responses are skipped, the final
    one is complete by its Content-Length / chunked framing (or never: read until close). Each byte is looked at
    a bounded number of times, so a large body is linear, not quadratic."""

    def __init__(self, head_request: bool) -> None:
        self.head_request = head_request
        self.start = 0          # where the current (not yet framed) response begins
        self.hscan = 0          # where to resume looking for the end of its head
        self.mode: Optional[str] = None   # None (head not complete), "done", "length", "chunked", "close"
        self.need = 0           # "length": the buffer size at which the body is complete
        self.cpos = 0           # "chunked": start of the next chunk-size (or trailer) line
        self.trailers = False
        self.interim: list[int] = []

    def complete(self, buf) -> bool:
        while self.mode is None:
            end = buf.find(b"\r\n\r\n", self.hscan)
            if end == -1:
                self.hscan = max(self.start, len(buf) - 3)
                return False
            head = bytes(buf[self.start:end])
            status = raw._parse_status(head)
            if _interim(status):
                self.interim.append(status)
                self.start = self.hscan = end + 4
                continue
            hdrs = raw._header_dict(head)
            body_start = end + 4
            if self.head_request or (status is not None and (100 <= status < 200 or status in (204, 304))):
                self.mode = "done"
            elif "chunked" in hdrs.get("transfer-encoding", "").lower():
                self.mode, self.cpos = "chunked", body_start
            elif "content-length" in hdrs:
                length = raw._content_length(hdrs["content-length"])
                if length is None:
                    self.mode = "close"
                else:
                    self.mode, self.need = "length", body_start + length
            else:
                self.mode = "close"   # read until the server closes
        if self.mode == "done":
            return True
        if self.mode == "length":
            return len(buf) >= self.need
        if self.mode == "chunked":
            return self._chunked(buf)
        return False

    def _chunked(self, buf) -> bool:
        n = len(buf)
        while self.cpos < n:
            le = buf.find(b"\r\n", self.cpos)
            if le == -1:
                return False
            if self.trailers:
                if le == self.cpos:       # blank line: end of the chunked body
                    self.mode = "done"
                    return True
                self.cpos = le + 2
                continue
            size = raw._chunk_size(bytes(buf[self.cpos:le]))
            if size is None:
                self.mode = "close"       # not chunked framing after all: read until the server closes
                return False
            if size == 0:
                self.trailers = True
                self.cpos = le + 2
                continue
            nxt = le + 2 + size + 2       # chunk data + the following CRLF
            if nxt > n:
                return False
            self.cpos = nxt
        return False


def _response_complete(data: bytes, head_request: bool) -> bool:
    return _Framing(head_request).complete(data)


def read_response(sock: socket.socket, timeout: float, head_request: bool = False,
                  notes: Optional[list] = None) -> bytes:
    """Read one HTTP/1.1 response: stops as soon as the final response is complete by its own framing
    (Content-Length / chunked; interim 1xx responses before it are read past), else when the server closes or
    the timeout ends. At most ``httpsend.MAX_WIRE_BODY`` bytes are kept (as on the httpx path); what was cut or
    skipped is told in ``notes``. A connection that fails after part of the response came: that part, with a note
    (retest reads "truncated" in it); an OSError only when nothing came."""
    data = bytearray()
    framing = _Framing(head_request)
    cap = httpsend.MAX_WIRE_BODY
    deadline = time.monotonic() + timeout
    cut: Optional[str] = None
    while not framing.complete(data):
        if len(data) > cap:
            del data[cap:]
            if notes is not None:
                notes.append(f"response truncated: more than {cap} bytes on the wire; connection dropped, "
                             f"showing what arrived")
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            cut = f"not complete after {timeout:g} s"
            break
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(262144)
        except (socket.timeout, TimeoutError):
            cut = f"not complete after {timeout:g} s"
            break
        except ssl.SSLWantReadError:
            continue
        except OSError as exc:
            if not data:
                raise
            cut = f"{type(exc).__name__}: {exc}"
            break
        if not chunk:
            if framing.mode in ("length", "chunked"):
                cut = "the server closed the connection before the end of the body"
            elif framing.mode is None and data.startswith(b"HTTP/", framing.start) and b"\n\n" not in data:
                cut = "the server closed the connection before the end of the headers"
            break
        data += chunk
    if cut and data and notes is not None:
        notes.append(f"response truncated: {cut}; showing what arrived")
    if framing.interim and notes is not None:
        notes.append("interim response(s) before the final one: " + ", ".join(map(str, framing.interim))
                     + " (read past; the final response is shown)")
    return bytes(data)


def send(host: str, port: int, use_tls: bool, wire: bytes, *, timeout: float = 30.0,
         sni: Optional[str] = None, head_request: bool = False, notes: Optional[list] = None) -> bytes:
    """Open a connection, write ``wire``, return the response bytes. An agent's request must pass ``hostguard``
    (Host headers, absolute-form request line) first: refused, nothing is dialled (``HostRefused``, an OSError)."""
    from blackwall import hostguard
    hostguard.enforce_wire(host, wire)
    sock, _ = raw.open_connection(host, port, use_tls, timeout, sni)
    try:
        sock.settimeout(timeout)
        try:
            sock.sendall(wire)
        except ConnectionError as exc:      # refused before all was sent: the answer may be there already
            try:
                data = read_response(sock, timeout, head_request, notes)
            except OSError:
                data = b""
            if not data:
                raise exc
            if notes is not None:
                notes.append(f"response possibly truncated: the request could not be sent completely "
                             f"({type(exc).__name__}: {exc}); showing what arrived")
            return data
        return read_response(sock, timeout, head_request, notes)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def parse_response(data: bytes) -> tuple[Optional[str], Optional[int], Optional[str], list, bytes]:
    """(version, status, reason, [(name, value)], body) of the final response — body as received; interim 1xx
    responses before it (100 Continue, 103 Early Hints) are skipped."""
    while True:
        end = data.find(b"\r\n\r\n")
        if end == -1 or end + 4 >= len(data) or not _interim(raw._parse_status(data[:end])):
            break   # (an interim response with nothing after it - the final one never came - is shown as is)
        data = data[end + 4:]
    end = data.find(b"\r\n\r\n")
    head, body = (data[:end], data[end + 4:]) if end != -1 else (data, b"")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ", 2) if lines and lines[0] else []
    version = parts[0] if parts else None
    # three digits, as RFC 9112 says: a longer number is no status (and SQLite could not store it)
    status = int(parts[1]) if len(parts) > 1 and re.fullmatch(r"[0-9]{3}", parts[1]) else None
    reason = parts[2] if len(parts) > 2 else None
    headers = []
    for ln in lines[1:]:
        k, colon, v = ln.partition(":")
        if colon:
            headers.append((k.strip(HTTP_WS), v.strip(HTTP_WS)))
    return version, status, reason, headers, body

