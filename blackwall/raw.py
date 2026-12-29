"""Raw TCP/TLS request sender — for request smuggling / desync research.

Design principles:
  * ONLY stdlib socket + ssl. NO httpx/requests.
  * The user's bytes are untouched: Content-Length / Transfer-Encoding are not
    auto-computed or fixed, header order is preserved, and a chunked body is sent
    as-is.
  * Multiple requests can be sent back-to-back on a single connection (one socket) —
    required for desync tests like CL.TE / TE.CL.

Line-ending modes (since a literal CR cannot be typed in a textarea):
  * crlf   — real line endings are converted to CRLF (for normal requests).
  * lf     — real line endings stay LF (UTF-8).
  * escape — real line endings are ignored; only \\r \\n \\t \\0 \\xHH \\\\
             escapes produce bytes; other characters are UTF-8. Full byte control.
"""
from __future__ import annotations

import base64
import contextvars
import re
import socket
import ssl
import threading
import time
from collections import Counter
from typing import Callable, NamedTuple, Optional

from blackwall import netguard

MAX_RACE = 255          # max number of concurrent connections
RACE_BODY_CAP = 65536   # max stored response body (bytes)
H2_SMUGGLE_KEEP = 8 * 1024 * 1024   # stored follow-up responses of one h2 smuggle run, all rounds together
NO_RESPONSE = "no response received"


def _stored(resp: bytes, cap: int = RACE_BODY_CAP) -> dict:
    """The stored form of a response, at most ``cap`` bytes; ``response_truncated`` says that it is not all."""
    return {"response_base64": base64.b64encode(resp[:cap]).decode("ascii"), "response_truncated": len(resp) > cap}


def _decode_escapes(text: str) -> bytes:
    out = bytearray()
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in ("\r", "\n"):
            # in escape mode real line endings are purely visual and ignored
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            nxt = text[i + 1]
            simple = {"r": 0x0D, "n": 0x0A, "t": 0x09, "0": 0x00, "\\": 0x5C}
            if nxt in simple:
                out.append(simple[nxt])
                i += 2
                continue
            if nxt == "x" and i + 3 < n + 1:
                try:
                    out.append(int(text[i + 2 : i + 4], 16))
                    i += 4
                    continue
                except ValueError:
                    pass
            # unknown escape: keep the backslash as-is
            out.append(0x5C)
            i += 1
            continue
        out.extend(c.encode("utf-8"))
        i += 1
    return bytes(out)


def encode_payload(text: str, mode: str) -> bytes:
    """Convert text to raw bytes per the line-ending mode (no other changes)."""
    if mode == "lf":
        return text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    if mode == "crlf":
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        return normalized.replace("\n", "\r\n").encode("utf-8")
    if mode == "escape":
        return _decode_escapes(text)
    raise ValueError(f"unknown mode: {mode}")


def _canon_or_refuse(host: str) -> str:
    """A non-ASCII name is dialled in the spelling the scope was checked in (``config.canon_host``)."""
    if str(host).isascii():
        return host
    from blackwall import config
    c = config.canon_host(host)
    if not c:
        raise OSError(f"invalid host name {host!r}: no single IDNA spelling")
    return c


def url_host(host: str) -> str:
    """``host`` as it is written before ``:port`` (URL, Host header, :authority): an IPv6 literal in brackets."""
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _unbracket(host: str) -> str:
    """``[::1]`` -> ``::1``, the spelling a socket takes (only an IPv6 literal goes in brackets)."""
    return host[1:-1] if host.startswith("[") and host.endswith("]") and ":" in host else host


def _dial(host: str, port: int, timeout: float) -> socket.socket:
    """TCP connect; for agent traffic only to checked, non-internal addresses (netguard)."""
    host = _canon_or_refuse(_unbracket(host))
    try:
        if netguard.agent_ctx.get():
            return netguard.connect_sync(host, port, timeout)
        return socket.create_connection((host, port), timeout=timeout)
    except UnicodeError as exc:        # an empty or too long label ("a..b"): not an OSError, which callers report
        raise OSError(f"invalid host name {host!r}: {exc}") from exc


def _tls_connect(host: str, port: int, timeout: float, alpn: list[str],
                 sni: Optional[str] = None) -> ssl.SSLSocket:
    """TCP + TLS (no certificate checks). If the handshake fails with SNI, it is
    retried once on a FRESH connection without SNI; if that fails too, the first
    (real) error is raised — never a confusing error from a dead socket."""
    if sni and netguard.agent_ctx.get():
        # an agent's SNI is a name the request addresses (a shared front picks the site by it): hostguard's rule
        from blackwall import hostguard
        hostguard.enforce([("TLS SNI", sni)], host)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_alpn_protocols(alpn)
    except NotImplementedError:
        pass

    def attempt(server_hostname: Optional[str]) -> ssl.SSLSocket:
        sock = _dial(host, port, timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            return ctx.wrap_socket(sock, server_hostname=server_hostname)
        except BaseException:
            sock.close()
            raise

    name = sni or _unbracket(host)
    try:
        return attempt(name)
    except ValueError:            # not a valid SNI name (e.g. an IP literal)
        return attempt(None)
    except ssl.SSLError as first:
        try:
            return attempt(None)  # some servers reject the SNI they get
        except OSError:
            raise first


class ConnectTimeout(TimeoutError):
    """No connection (TCP or TLS) in time: nothing of the request was sent. Named as httpx names it, so History
    (``coverage``) tells it from a timeout while sending or reading."""


def open_connection(
    host: str, port: int, use_tls: bool, timeout: float, sni: Optional[str] = None
) -> tuple[socket.socket, Optional[str]]:
    """Open a raw TCP (optionally TLS) connection. Errors raise as OSError/SSLError."""
    tls_version: Optional[str] = None
    try:
        # Same TLS as Repeater (httpx): ALPN is http/1.1 only (do not negotiate h2).
        sock = _tls_connect(host, port, timeout, ["http/1.1"], sni) if use_tls else _dial(host, port, timeout)
    except TimeoutError as exc:
        raise ConnectTimeout(*exc.args) from exc
    if use_tls:
        tls_version = sock.version()
    else:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock, tls_version


def hexdump(data: bytes) -> str:
    """Return a classic hex dump of the byte sequence (debug)."""
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08x}  {hexpart:<47}  {asc}")
    return "\n".join(lines)


class _Received(NamedTuple):
    data: bytes
    error: Optional[str]        # the connection failed (reset, ...) after ``data``
    last_at: Optional[float]    # perf_counter() when the last byte arrived


def _recv_response(sock: socket.socket, total_timeout: float, read_idle: float,
                   keep: Optional[int] = None) -> _Received:
    """Read until the connection closes or fails, goes idle, or total_timeout elapses. ``read_idle`` counts only
    once data has arrived: a slow first byte is waited for with the total timeout. Never raises OSError: what
    arrived before a reset is returned with the error next to it. ``keep``: stop once more than so many bytes are there."""
    chunks: list[bytes] = []
    size = 0
    last_at: Optional[float] = None
    error: Optional[str] = None
    deadline = time.perf_counter() + total_timeout
    while True:
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            break
        try:
            sock.settimeout(min(read_idle, remaining) if chunks else remaining)
            data = sock.recv(65536)
        except (socket.timeout, TimeoutError):
            break  # no data for a while -> response (for now) complete
        except ssl.SSLWantReadError:
            continue
        except OSError as exc:
            error = f"{type(exc).__name__}: {exc}"
            break
        if not data:
            break  # the peer closed
        last_at = time.perf_counter()
        chunks.append(data)
        size += len(data)
        if keep is not None and size > keep:
            break
    return _Received(b"".join(chunks), error, last_at)


def _header_dict(block: bytes) -> dict[str, str]:
    """Convert the response header block (excluding the status line) to a lowercased dict."""
    out: dict[str, str] = {}
    for line in block.split(b"\r\n")[1:]:
        if b":" not in line:
            continue
        k, _, v = line.partition(b":")
        out[k.strip().lower().decode("latin-1")] = v.strip().decode("latin-1")
    return out


def _chunk_size(field: bytes) -> Optional[int]:
    """The size a chunk-size line gives (extensions ignored), None if it is not plain hex digits: ``int()`` also
    takes ``-6``, and a negative size would keep the parser at the same place forever."""
    field = field.split(b";", 1)[0].strip()
    return int(field, 16) if re.fullmatch(rb"[0-9A-Fa-f]+", field) else None


def _content_length(value: str) -> Optional[int]:
    """The Content-Length value, None if it is not a plain (sane) decimal number."""
    return int(value) if re.fullmatch(r"[0-9]{1,18}", value) else None


def _chunked_end(data: bytes, start: int) -> Optional[int]:
    """Return the index where the chunked body ends (after the final 0-chunk + terminator)."""
    i, n = start, len(data)
    while i < n:
        le = data.find(b"\r\n", i)
        if le == -1:
            return None
        size = _chunk_size(data[i:le])
        if size is None:
            return None
        i = le + 2
        if size == 0:
            # if trailers exist, consume up to the blank line
            while i < n:
                le2 = data.find(b"\r\n", i)
                if le2 == -1:
                    return None
                if le2 == i:          # blank line -> end of chunked
                    return i + 2
                i = le2 + 2
            return None
        i += size + 2                 # chunk data + the following \r\n
    return None


def split_http_responses(data: bytes, head_requests: Optional[list[bool]] = None) -> list[bytes]:
    """Split concatenated HTTP/1.1 responses from a single socket into separate ones.

    Body length is taken from Transfer-Encoding: chunked, else Content-Length, else
    up to EOF (only for the last response). An interim 1xx response (not 101) stays in front of
    the final response it belongs to. 204, 304 and the answer to a HEAD request
    (``head_requests``: per request, was it HEAD) have no body - unless what follows is not
    another response: in smuggling the n-th answer need not belong to the n-th request.
    """
    heads = head_requests or []
    responses: list[bytes] = []
    i = pos = 0                    # start of this entry / of the response being framed
    n = len(data)
    while i < n:
        hdr_end = data.find(b"\r\n\r\n", pos)
        if hdr_end == -1:
            responses.append(data[i:])        # incomplete/raw remainder
            break
        status = _parse_status(data[pos:hdr_end])
        body_start = hdr_end + 4
        if status is not None and 100 <= status < 200 and status != 101:
            pos = body_start
            continue
        headers = _header_dict(data[pos:hdr_end])
        end: Optional[int] = None  # None: up to EOF
        is_head = len(responses) < len(heads) and heads[len(responses)]
        if (status in (204, 304) or is_head) and data[body_start:body_start + 5] in (b"HTTP/", b""):
            end = body_start
        elif "chunked" in headers.get("transfer-encoding", "").lower():
            end = _chunked_end(data, body_start)
        else:
            length = _content_length(headers.get("content-length", ""))
            if length is not None:
                end = body_start + length
        if end is None or end > n:
            responses.append(data[i:])        # no framing, or an incomplete body
            break
        responses.append(data[i:end])
        i = pos = end
    return responses


class Stopped(OSError):
    """The job was cancelled between two writes: the rest is not sent."""


def _rest(ms: int, stopped: Optional[Callable[[], bool]]) -> None:
    """Wait ``ms``; ``Stopped`` as soon as ``stopped()``."""
    end = time.monotonic() + ms / 1000.0
    while True:
        if stopped is not None and stopped():
            raise Stopped("cancelled, the rest was not sent")
        left = end - time.monotonic()
        if left <= 0:
            return
        time.sleep(left if stopped is None else min(left, 0.1))


def _write(sock: socket.socket, payload: bytes, pause_after: Optional[bytes], pause_ms: int,
           entry: dict, stopped: Optional[Callable[[], bool]] = None) -> None:
    """Write a payload; with ``pause_ms`` it stops after the first ``pause_after``
    (default: the end of the header block), waits, then writes the rest
    (pause-based desync: the server times out waiting for the body)."""
    if pause_ms > 0:
        marker = pause_after
        if not marker:   # default: end of the header block (CRLF, or LF in "lf" mode)
            marker = b"\r\n\r\n" if b"\r\n\r\n" in payload else b"\n\n"
        cut = payload.find(marker)
        if cut != -1 and cut + len(marker) < len(payload):
            cut += len(marker)
            sock.sendall(payload[:cut])
            entry["paused_ms"] = pause_ms
            entry["paused_at"] = cut
            _rest(pause_ms, stopped)
            sock.sendall(payload[cut:])
            return
        entry["pause_note"] = "pause marker not found before the end of the request; sent without pause"
    sock.sendall(payload)


def send_raw(
    *,
    host: str,
    port: int,
    use_tls: bool,
    payloads: list[bytes],
    timeout: float = 10.0,
    read_idle: float = 1.0,
    delay_ms: int = 0,
    sni: Optional[str] = None,
    pause_after: Optional[bytes] = None,
    pause_ms: int = 0,
    sequential: bool = False,
    stopped: Optional[Callable[[], bool]] = None,
    keep: Optional[int] = None,
) -> dict:
    """Open one socket and send the payloads.

    * Single request: send -> read the response (existing behavior).
    * Two+ requests (smuggling): all requests are written to the same socket
      back-to-back without waiting for the first response (pipeline), then ALL
      incoming data is read and split into responses. This way the second response
      (e.g. 404) is captured even with `Connection: close`.
    * ``sequential``: send each request only after the previous response was read
      (same connection) — e.g. pause-based desync, connection-state attacks.
    * ``pause_ms``: the FIRST request is paused after ``pause_after``.
    * ``stopped`` (a job's "cancelled"): asked during a pause or delay; what was not sent yet then stays unsent.
    * ``keep``: the most bytes read of the answer to one write (without ``sequential``: of all answers together); an
      entry then says ``response_truncated`` and when its write began (``started_at``).
    """
    result: dict = {"requests": [], "error": None, "tls": use_tls}
    sock: Optional[socket.socket] = None
    try:
        sock, tls_version = open_connection(host, port, use_tls, timeout, sni)
        if tls_version:
            result["tls_version"] = tls_version
    except OSError as exc:
        result["error"] = f"Connection error: {type(exc).__name__}: {exc}"
        if sock:
            try:
                sock.close()
            except Exception:
                pass
        return result

    try:
        pause = (pause_after, pause_ms)
        if len(payloads) >= 2 and not sequential:
            _send_pipeline(sock, payloads, result, timeout, read_idle, delay_ms, pause, stopped, keep)
        else:
            _send_sequential(sock, payloads, result, timeout, read_idle, delay_ms, pause, stopped, keep)
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return result


def _entry(index: int, payload: bytes) -> dict:
    return {
        "index": index,
        "sent_size": len(payload),
        "sent_base64": base64.b64encode(payload).decode("ascii"),
        "send_error": None,
        "recv_error": None,
        "response_base64": "",
        "response_size": 0,
        "duration_ms": 0.0,            # send -> last byte of the response (without the read_idle wait after it)
    }


def _set_response(entry: dict, resp: bytes) -> None:
    entry["response_base64"] = base64.b64encode(resp).decode("ascii")
    entry["response_size"] = len(resp)


def _send_sequential(sock, payloads, result, timeout, read_idle, delay_ms, pause=(None, 0), stopped=None, keep=None) -> None:
    """Single-request (and generally sequential) behavior: send -> read the response."""
    for i, payload in enumerate(payloads):
        entry = _entry(i, payload)
        result["requests"].append(entry)
        started = time.perf_counter()
        got = _Received(b"", None, None)
        try:
            if i > 0 and delay_ms > 0:
                _rest(delay_ms, stopped)
                started = time.perf_counter()
            if keep is not None:
                entry["started_at"] = time.time()
            sock.settimeout(timeout)
            _write(sock, payload, pause[0], pause[1] if i == 0 else 0, entry, stopped)
        except OSError as exc:
            entry["send_error"] = f"{type(exc).__name__}: {exc}"
            if isinstance(exc, ConnectionError):   # refused early: the answer may be there already
                got = _recv_response(sock, timeout, read_idle, keep)
        else:
            got = _recv_response(sock, timeout, read_idle, keep)
            entry["recv_error"] = got.error or (None if got.data else NO_RESPONSE)
        if keep is not None:
            entry["response_truncated"] = len(got.data) > keep
        _set_response(entry, got.data[:keep])
        entry["duration_ms"] = ((got.last_at or time.perf_counter()) - started) * 1000.0
        if entry["send_error"]:
            break


def _send_pipeline(sock, payloads, result, timeout, read_idle, delay_ms, pause=(None, 0), stopped=None, keep=None) -> None:
    """Pipeline: write all requests back-to-back, then read all data and split into responses."""
    entries = [_entry(i, payload) for i, payload in enumerate(payloads)]
    result["requests"] += entries
    if keep is not None:
        for entry in entries:
            entry["started_at"] = time.time()

    started = time.perf_counter()
    # Write all payloads back-to-back without waiting for the first response.
    for i, payload in enumerate(payloads):
        try:
            if i > 0 and delay_ms > 0:
                _rest(delay_ms, stopped)
            sock.settimeout(timeout)
            _write(sock, payload, pause[0], pause[1] if i == 0 else 0, entries[i], stopped)
        except OSError as exc:
            entries[i]["send_error"] = f"{type(exc).__name__}: {exc}"
            for later in entries[i + 1:]:
                later["send_error"] = "not sent: the connection failed before this request"
            if isinstance(exc, Stopped):
                return
            break

    # Read ALL incoming data (EOF if Connection: close, otherwise stop on read_idle).
    got = _recv_response(sock, timeout, read_idle, keep)
    elapsed = ((got.last_at or time.perf_counter()) - started) * 1000.0
    responses = split_http_responses(
        got.data[:keep], [p.lstrip(b"\r\n").startswith(b"HEAD ") for p in payloads])
    # If more responses arrived than requests (rare), append to the last request.
    if len(responses) > len(entries):
        responses[len(entries) - 1:] = [b"".join(responses[len(entries) - 1:])]

    for i, entry in enumerate(entries):
        entry["duration_ms"] = elapsed
        if i < len(responses):
            _set_response(entry, responses[i])
        elif not entry["send_error"]:
            entry["recv_error"] = got.error or NO_RESPONSE
        if keep is not None:
            entry["response_truncated"] = len(got.data) > keep and i == len(responses) - 1
        if got.error and i == len(responses) - 1:
            entry["recv_error"] = got.error      # the data stopped here: this response may be cut off


def _parse_status(resp: bytes) -> Optional[int]:
    if not resp:
        return None
    try:
        line = resp.split(b"\r\n", 1)[0]
        parts = line.split(b" ")
        if len(parts) >= 2 and parts[0].upper().startswith(b"HTTP"):
            return int(parts[1])
    except (ValueError, IndexError):
        pass
    return None


def _send_marked(sock: socket.socket, data: bytes, entry: dict) -> None:
    """``sendall`` that sets ``entry["sent"]`` once the first bytes are really written."""
    if data:
        n = sock.send(data)
        entry["sent"] = True
        if n < len(data):
            sock.sendall(memoryview(data)[n:])


def race_last_byte(
    *,
    host: str,
    port: int,
    use_tls: bool,
    payload: bytes = b"",
    count: int = 1,
    payloads: Optional[list[bytes]] = None,
    timeout: float = 10.0,
    read_idle: float = 1.0,
    prefix_delay_ms: int = 100,
    sni: Optional[str] = None,
    keep: int = RACE_BODY_CAP,
    stopped: Callable[[], str] = lambda: "",
) -> dict:
    """Race-condition attack via last-byte synchronization.

    Each connection sends all but the LAST byte of the request, waits a short while
    (so the server buffers the prefix), then meets at a barrier and flushes the last
    byte together -> requests arrive at the server ~simultaneously (HTTP/1.1).

    ``payloads`` sends a group of *different* requests (one connection each, in
    one burst); otherwise ``payload`` is sent ``count`` times. ``keep``: the most bytes of a response that are returned.

    ``stopped`` is asked once more when everything but the last bytes is out: a reason keeps those back.

    The result also has ``started_at`` (wall clock; the rows' times count from it) and, per row, ``sent``: did any byte
    of the request go out? A row that has it but no ``sent_offset_ms`` went out in part only.
    """
    group = list(payloads) if payloads else [payload] * max(1, min(count, MAX_RACE))
    group = group[:MAX_RACE]
    if not group or any(len(p) < 1 for p in group):
        return {"error": "cannot send an empty request", "results": [], "count": 0}
    if netguard.agent_ctx.get():
        # every request's Host / absolute-form request line, before any connection is opened (hostguard)
        from blackwall import hostguard
        try:
            for p in dict.fromkeys(group):
                hostguard.enforce_wire(host, p, port)
        except hostguard.HostRefused as exc:
            return {"error": str(exc), "results": [], "count": 0}
    count = len(group)
    results: list[Optional[dict]] = [None] * count
    halt = {"why": ""}
    # (asked by the last thread to arrive, while the others still wait: it costs them no time against each other)
    barrier = threading.Barrier(count, action=lambda: halt.update(why=stopped()))
    started_at, t0 = time.time(), time.perf_counter()

    def receive(sock: socket.socket, entry: dict, idx: int) -> None:
        from blackwall import rawrequest          # (lazy: it imports this module)
        got = _recv_response(sock, timeout, read_idle)
        if got.last_at is not None:          # the last byte of the response, not the end of the idle wait
            entry["arrival_ms"] = (got.last_at - t0) * 1000.0
        entry["response_size"] = len(got.data)
        if _parse_status(got.data) is not None:      # of the final response, not of a 103 / 100 before it
            entry["status"] = rawrequest.parse_response(got.data)[1]
        entry.update(_stored(got.data, keep))
        error = got.error
        framing = rawrequest._Framing(group[idx].startswith(b"HEAD "))
        complete = framing.complete(got.data)
        if error and complete:
            entry["note"], error = f"connection failed after the complete response: {error}", None
        elif not error and not complete and (framing.mode in ("length", "chunked") or
                                             framing.mode is None and got.data.startswith(b"HTTP/")):
            # its own framing says that more was to come: its size is no difference to the others (no "distinct")
            error = (f"response truncated: the connection closed or was silent for {read_idle:g} s before the end "
                     f"of the response (a longer read idle waits for it)")
        entry["error"] = entry["error"] or error or (None if got.data else NO_RESPONSE)

    def worker(idx: int) -> None:
        entry: dict = {
            "index": idx, "status": None, "response_size": 0,
            "sent_offset_ms": None, "arrival_ms": None, "error": None,
            "response_base64": "", "tls_version": None, "sent": False,
        }
        sock: Optional[socket.socket] = None
        prefix, last = group[idx][:-1], group[idx][-1:]
        try:
            sock, entry["tls_version"] = open_connection(host, port, use_tls, timeout, sni)
            _send_marked(sock, prefix, entry)
            time.sleep(prefix_delay_ms / 1000.0)
        except Exception as exc:
            entry["error"] = f"{type(exc).__name__}: {exc}"
            results[idx] = entry
            try:
                barrier.abort()  # release the other waiting threads
            except Exception:
                pass
            if sock and isinstance(exc, ConnectionError):       # refused early: the answer may be there already
                receive(sock, entry, idx)
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
            return

        # Sync point: all connections ready -> flush the last bytes together
        try:
            barrier.wait(timeout=max(5.0, timeout))
            why = halt["why"]
        except threading.BrokenBarrierError:
            why = stopped()  # a connection dropped; send the last byte anyway
        if why:
            entry["error"] = f"stopped before the last byte: {why}"
            sock.close()
            results[idx] = entry
            return

        entry["sent_offset_ms"] = (time.perf_counter() - t0) * 1000.0
        try:
            try:
                _send_marked(sock, last, entry)
            except ConnectionError as exc:       # refused early: the answer may be there already
                entry["error"] = f"{type(exc).__name__}: {exc}"
            receive(sock, entry, idx)
        except OSError as exc:
            entry["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            try:
                sock.close()
            except Exception:
                pass
        results[idx] = entry

    # (each thread runs in a copy of this context: the agent flag of netguard must follow it)
    threads = [threading.Thread(target=contextvars.copy_context().run, args=(worker, i), daemon=True)
               for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    final = [r for r in results if r is not None]
    return _finalize_race(final) | {"started_at": started_at}


def _finalize_race(results: list[dict], error: Optional[str] = None) -> dict:
    """Shared result packaging: signature, race-winner (distinct), and sync spread."""
    # Race winner: the most common (status, length) signature is "normal"; others are distinct.
    sigs = Counter((r["status"], r["response_size"]) for r in results if r["error"] is None)
    majority = sigs.most_common(1)[0][0] if sigs else None
    for r in results:
        r["signature"] = f"{r['status']}·{r['response_size']}B"
        r["distinct"] = (
            r["error"] is None and majority is not None
            and (r["status"], r["response_size"]) != majority
        )
    offsets = [r["sent_offset_ms"] for r in results if r["sent_offset_ms"] is not None]
    spread = (max(offsets) - min(offsets)) if len(offsets) >= 2 else 0.0
    return {
        "error": error,
        "results": results,
        "count": len(results),
        "majority": (f"{majority[0]}·{majority[1]}B" if majority else None),
        "sync_spread_ms": spread,
    }


H2_SETTINGS_WAIT = 2.0  # seconds to wait for the server's first SETTINGS before sending a body


class H2WindowError(Exception):
    """The server did not open the HTTP/2 flow-control window in time (body not fully sent)."""


class _GoAway(NamedTuple):
    last_stream_id: int
    error_code: int


def _h2_feed(conn, data: bytes, on_event) -> None:
    """Give received bytes to h2 frame by frame. h2 returns the events of a whole chunk at once: when one frame is
    a protocol error, the answers in front of it in the same chunk would be lost. GOAWAY is reported as ``_GoAway``
    and kept from h2, which would refuse every later frame, although the server may still answer the streams up to
    its last_stream_id."""
    buf = conn.__dict__.setdefault("_blackwall_in", bytearray())
    buf += data
    while len(buf) >= 9:
        length = int.from_bytes(buf[:3], "big")
        if len(buf) < 9 + length <= 9 + conn.max_inbound_frame_size:
            return                      # the rest of the frame is still to come (an oversized one: h2 refuses it)
        frame = bytes(buf[:9 + length])
        del buf[:9 + length]
        if frame[3] == 0x7 and length >= 8:
            on_event(_GoAway(int.from_bytes(frame[9:13], "big") & 0x7FFFFFFF, int.from_bytes(frame[13:17], "big")))
            continue
        for ev in conn.receive_data(frame):
            on_event(ev)


def _h2_code(code) -> str:
    from h2.errors import ErrorCodes
    try:
        return f"error code {int(code)} ({ErrorCodes(int(code)).name})"
    except ValueError:
        return f"error code {int(code)}"


class _H2Responses:
    """The responses of one HTTP/2 connection: ``on_event`` collects them for the streams given to ``add``,
    ``read`` waits for them. Whatever ends the reading (reset, GOAWAY, protocol error), what arrived stays."""

    def __init__(self, conn, tsock) -> None:
        self.conn, self.tsock = conn, tsock
        self.streams: dict[int, dict] = {}
        self.ended: set[int] = set()
        self.goaway: Optional[_GoAway] = None
        self.error: Optional[str] = None      # reading failed (connection reset, protocol error)
        self.closed = False                   # the server closed the connection
        self.t0: Optional[float] = None       # arrival times count from here

    def add(self, sid: int) -> None:
        self.streams[sid] = {"status": None, "headers": [], "body": b"", "arrival": None, "reset": None}

    def on_event(self, ev) -> None:
        import h2.events
        if isinstance(ev, _GoAway):
            self.goaway = ev
            return
        sid = getattr(ev, "stream_id", None)
        if isinstance(ev, h2.events.DataReceived):
            # every stream's data is acknowledged, so the connection window never stalls
            self.conn.acknowledge_received_data(ev.flow_controlled_length, sid)
        if sid not in self.streams or sid in self.ended:
            return
        s = self.streams[sid]
        if isinstance(ev, h2.events.ResponseReceived):
            s["headers"] = ev.headers
            for k, v in ev.headers:
                if _as_bytes(k) == b":status":
                    try:
                        s["status"] = int(v)
                    except ValueError:
                        pass
        elif isinstance(ev, h2.events.DataReceived):
            s["body"] += ev.data
        elif isinstance(ev, (h2.events.StreamEnded, h2.events.StreamReset)):
            if isinstance(ev, h2.events.StreamReset):
                s["reset"] = f"stream reset by {'server' if ev.remote_reset else 'h2'}, {_h2_code(ev.error_code)}"
            self.ended.add(sid)
            if self.t0 is not None:
                s["arrival"] = (time.perf_counter() - self.t0) * 1000.0

    def pending(self) -> bool:
        """Is any stream still to be answered? None is after a GOAWAY with an error; after a graceful one, those up
        to its last_stream_id."""
        if self.goaway and self.goaway.error_code:
            return False
        return any(sid not in self.ended and not (self.goaway and sid > self.goaway.last_stream_id)
                   for sid in self.streams)

    def read(self, timeout: float, read_idle: float) -> None:
        deadline = time.time() + timeout
        try:
            while self.pending():
                remaining = deadline - time.time()
                if remaining <= 0:
                    break
                self.tsock.settimeout(min(read_idle, remaining))
                try:
                    data = self.tsock.recv(65536)
                except (socket.timeout, TimeoutError):
                    continue   # idle gap; wait until all streams end / the deadline
                if not data:
                    self.closed = True
                    break
                _h2_feed(self.conn, data, self.on_event)
                out = self.conn.data_to_send()
                if out:
                    self.tsock.sendall(out)
        except Exception as exc:  # noqa: BLE001 - told next to the responses that did arrive
            self.error = f"{type(exc).__name__}: {exc}"

    def problem(self, sid: int) -> Optional[str]:
        """Why stream ``sid`` has no (complete) response; None: it has one."""
        s = self.streams[sid]
        why = s["reset"]
        if not why:
            if sid in self.ended:
                return None if s["status"] is not None else NO_RESPONSE
            if self.error:
                why = self.error
            elif self.goaway:
                why = f"connection ended by server (GOAWAY), {_h2_code(self.goaway.error_code)}"
            elif self.closed:
                why = "connection closed by the server"
        if s["status"] is None:
            return f"{NO_RESPONSE}: {why}" if why else NO_RESPONSE
        return f"response truncated: {why or 'the stream was still open when reading stopped'}"


def _h2_pump(conn, tsock, on_event, wait: float) -> bool:
    """Flush, read once (up to ``wait`` s) and hand every event to ``on_event``. False = connection closed."""
    out = conn.data_to_send()
    if out:
        tsock.sendall(out)
    tsock.settimeout(max(0.01, wait))
    try:
        data = tsock.recv(65536)
    except (socket.timeout, TimeoutError):
        return True
    if not data:
        return False
    _h2_feed(conn, data, on_event)
    out = conn.data_to_send()
    if out:
        tsock.sendall(out)
    return True


def _h2_await_settings(conn, tsock, on_event, wait: float = H2_SETTINGS_WAIT) -> None:
    """Read until the server's first SETTINGS arrived (its frame size and initial window then apply to what
    is sent), at most ``wait`` seconds; a server that sends none is written to with the protocol defaults."""
    import h2.events
    seen: list = []

    def handle(ev) -> None:
        if isinstance(ev, h2.events.RemoteSettingsChanged):
            seen.append(ev)
        on_event(ev)

    end = time.time() + wait
    while not seen and time.time() < end:
        if not _h2_pump(conn, tsock, handle, end - time.time()):
            return


def _h2_send_body(conn, tsock, sid: int, body: bytes, end_stream: bool, on_event, timeout: float) -> None:
    """Send ``body`` on stream ``sid`` as DATA frames no larger than the peer's max frame size, within the
    stream and connection flow-control windows: when the window is shut, wait for the server's WINDOW_UPDATE
    (events read meanwhile go to ``on_event``). Raises H2WindowError if it stays shut for ``timeout`` s.
    A stream the server reset meanwhile gets no more data (its missing response tells the rest)."""
    import h2.exceptions
    sent, total = 0, len(body)
    deadline = time.time() + timeout
    while sent < total:
        try:
            window = conn.local_flow_control_window(sid)
        except h2.exceptions.StreamClosedError:
            return
        size = min(window, conn.max_outbound_frame_size, total - sent)
        if size <= 0:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise H2WindowError(
                    f"HTTP/2 flow-control window stayed shut for {timeout:g}s: the server did not send "
                    f"WINDOW_UPDATE (stream {sid}: {sent} of {total} body bytes sent)")
            if not _h2_pump(conn, tsock, on_event, min(0.5, remaining)):
                raise H2WindowError(
                    f"connection closed while waiting for the HTTP/2 flow-control window "
                    f"(stream {sid}: {sent} of {total} body bytes sent)")
            continue
        last = sent + size >= total
        conn.send_data(sid, body[sent:sent + size], end_stream=end_stream and last)
        sent += size
        out = conn.data_to_send()
        if out:
            tsock.sendall(out)
    if not total and end_stream:
        conn.end_stream(sid)


def _h2_race_headers(r: dict, host: str) -> list[tuple]:
    """The header list of one request of a single-packet race: pseudo-headers first, without the connection-specific
    ones, Host and Content-Length."""
    hdrs = r.get("headers") or []
    return [
        (":method", r.get("method") or "GET"),
        (":path", r.get("path") or "/"),
        (":scheme", "https"),
        (":authority", r.get("authority") or tools_host_header(hdrs) or url_host(host)),
    ] + [(k.lower(), v if v.isascii() else _as_bytes(v)) for k, v in hdrs if k.lower() not in _H2_FORBIDDEN]


def _h2_race_connection():
    import h2.config
    import h2.connection
    # an odd response header of one stream must not end the connection for all the others
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True, validate_inbound_headers=False))
    conn.initiate_connection()
    return conn


def h2_race_refusal(group: list[dict], host: str) -> str:
    """Why the h2 library will not send this group ("": it will). The whole group is written into a connection that leads
    nowhere, so a header it refuses in the last request is known before the first one has left."""
    conn = _h2_race_connection()
    for i, r in enumerate(group):
        try:
            conn.send_headers(conn.get_next_available_stream_id(), _h2_race_headers(r, host), end_stream=False)
        except Exception as exc:  # noqa: BLE001 - whatever it is, it would come up again in mid-race
            return (f"request {i + 1} of {len(group)} cannot be sent over HTTP/2: {type(exc).__name__}: {exc}; "
                    f"nothing was sent")
    return ""


def race_single_packet(
    *,
    host: str,
    port: int,
    method: str = "GET",
    path: str = "/",
    headers: Optional[list[tuple[str, str]]] = None,
    body: Optional[bytes] = None,
    count: int = 1,
    requests: Optional[list[dict]] = None,
    timeout: float = 15.0,
    read_idle: float = 2.0,
    prefix_delay_ms: int = 100,
    sni: Optional[str] = None,
    authority: Optional[str] = None,
    keep: int = RACE_BODY_CAP,
    stopped: Callable[[], str] = lambda: "",
) -> dict:
    """HTTP/2 single-packet attack.

    Opens one TLS connection (ALPN h2); prepares N requests as separate streams
    (HEADERS + body if any, NO END_STREAM). Once all are ready, it sends every
    stream's END_STREAM frame in a SINGLE write() -> the requests arrive at the
    server in one TCP packet, simultaneously.

    ``requests`` ([{method, path, headers, body, authority}]) sends a group of
    *different* requests; otherwise the one request is sent ``count`` times. ``keep``, ``stopped``: as in
    ``race_last_byte``.

    Either the whole group can go out or nothing is sent: with ``refused`` in the result, the h2 library does not take one
    of the requests, or the server does not take that many at once. Later on the result has ``started_at`` (wall clock) and
    a row for every request; the rows' times count from the salvo, ``lead_ms`` after it. Per row, ``sent``: did any byte of
    it go out? Without a ``sent_offset_ms`` it went out in part only.
    """
    import h2.exceptions

    if requests:
        group = [dict(r) for r in requests[:MAX_RACE]]
    else:
        group = [{"method": method, "path": path, "headers": headers or [], "body": body,
                  "authority": authority}] * max(1, min(count, MAX_RACE))
    count = len(group)
    if netguard.agent_ctx.get():
        # every stream's :authority (and Host / absolute :path), before the connection is opened (hostguard)
        from blackwall import hostguard
        try:
            for r in group:
                # (H2 downgrade: a request in the body)
                names = hostguard.message_names(r.get("method") or "GET", r.get("path") or "/", r.get("headers") or [],
                                                r.get("body"), http2=True)
                names.append((":authority", r.get("authority") or url_host(host)))
                hostguard.enforce(names, host, port)
        except hostguard.HostRefused as exc:
            return _finalize_race([], error=str(exc))

    if why := h2_race_refusal(group, host):
        return _finalize_race([], error=why) | {"refused": True}

    # Connection (ALPN h2 required)
    try:
        tsock = _tls_connect(host, port, timeout, ["h2"], sni)
    except OSError as exc:
        return _finalize_race([], error=f"Connection error: {type(exc).__name__}: {exc}")

    if tsock.selected_alpn_protocol() != "h2":
        try:
            tsock.close()
        except Exception:
            pass
        return _finalize_race([], error="Server does not support HTTP/2 (ALPN h2)")

    clock: dict = {}
    conn = _h2_race_connection()
    got = _H2Responses(conn, tsock)
    stream_ids: list[int] = []
    marks: list[dict] = [{"sent": False} for _ in group]

    def rows(broke: Optional[str] = None) -> list[dict]:
        """One row per request (stream order = index). ``broke``: why the salvo never went out."""
        out: list[dict] = []
        for i, mark in enumerate(marks):
            sid = stream_ids[i] if i < len(stream_ids) else None
            a = got.streams[sid] if sid is not None else {"status": None, "headers": [], "body": b"", "arrival": None}
            answered = a["status"] is not None or not broke
            full = _reconstruct_h2_response(a["status"], a["headers"], a["body"]) if answered else b""
            out.append({
                "index": i,
                "status": a["status"],
                "response_size": len(full),
                "sent_offset_ms": None if broke else 0.0,        # single packet -> all at once
                "arrival_ms": a["arrival"],
                "error": got.problem(sid) if mark["sent"] and answered else broke if mark["sent"] else f"not sent: {broke}",
                **mark,
                **_stored(full, keep),
            })
        return out

    try:
        tsock.sendall(conn.data_to_send())

        # the server's SETTINGS first: its max frame size and initial window decide how bodies are framed
        _h2_await_settings(conn, tsock, got.on_event, min(H2_SETTINGS_WAIT, timeout))
        tsock.settimeout(timeout)
        most = conn.remote_settings.max_concurrent_streams
        if most < count:
            return _finalize_race([], error=(
                f"the server takes at most {most} HTTP/2 requests at once (MAX_CONCURRENT_STREAMS) and this race has "
                f"{count}; nothing was sent. Send fewer, or use the last-byte sync mode (HTTP/1.1)")) | {"refused": True}

        # Prime: HEADERS (NO END_STREAM) + the whole body if any (NO END_STREAM), split into frames that fit
        # the peer's frame size and flow-control window. So every request gets its END_STREAM in the salvo
        # (an empty DATA frame, which needs no window) -> single-packet whatever the body size.
        clock["started_at"], began = time.time(), time.perf_counter()
        for r, mark in zip(group, marks):
            sid = conn.get_next_available_stream_id()
            stream_ids.append(sid)
            got.add(sid)
            conn.send_headers(sid, _h2_race_headers(r, host), end_stream=False)
            _send_marked(tsock, conn.data_to_send(), mark)        # (each on its own: so it is known which ones left)
            if r.get("body"):
                try:
                    _h2_send_body(conn, tsock, sid, r["body"], False, got.on_event, timeout)
                except H2WindowError as exc:
                    why = (
                        f"single-packet prime not sent: {exc}. Every request body must reach the server before "
                        f"the final END_STREAM frames go out together; use smaller or fewer bodies, or the "
                        f"last-byte sync mode.")
                    return _finalize_race(rows(why), error=why) | clock

        # Short wait so the server buffers the prime.
        time.sleep(max(0, prefix_delay_ms) / 1000.0)

        if why := stopped():
            why = f"stopped before the final frames: {why}"
            return _finalize_race(rows(why), error=why) | clock

        # Salvo: every stream's END_STREAM frame in a SINGLE write().
        for sid in stream_ids:
            try:
                conn.end_stream(sid)
            except h2.exceptions.StreamClosedError:   # the server already reset this stream (early answer)
                pass
        salvo = conn.data_to_send()

        got.t0 = time.perf_counter()
        clock["lead_ms"] = (got.t0 - began) * 1000.0
        salvo_error: Optional[str] = None
        if salvo:
            try:
                tsock.sendall(salvo)   # SINGLE PACKET: all END_STREAM frames
            except OSError as exc:      # answers sent before the connection failed can still be read
                salvo_error = f"{type(exc).__name__}: {exc}"
        got.read(timeout, read_idle)

        # a failure while reading is told next to the answers that came
        return _finalize_race(rows(), error=salvo_error or got.error) | clock
    except Exception as exc:
        why = f"{type(exc).__name__}: {exc}"
        return _finalize_race(rows(why) if "started_at" in clock else [], error=why) | clock
    finally:
        try:
            tsock.close()
        except Exception:
            pass


def _reconstruct_h2_response(status, headers, body: bytes) -> bytes:
    """Approximate the h2 response as HTTP/2 text for display."""
    lines = [f"HTTP/2 {status if status is not None else '?'}"]
    for k, v in headers:
        kk = k.decode("latin-1") if isinstance(k, bytes) else k
        vv = v.decode("latin-1") if isinstance(v, bytes) else v
        if kk == ":status":
            continue
        lines.append(f"{kk}: {vv}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")
    return head + body


def tools_host_header(headers: list[tuple[str, str]]) -> str:
    for k, v in headers:
        if k.lower() == "host":
            return v
    return ""


_H2_FORBIDDEN = {
    "host", "connection", "keep-alive", "proxy-connection",
    "transfer-encoding", "upgrade", "content-length",
}


def _as_bytes(x) -> bytes:
    if isinstance(x, (bytes, bytearray)):
        return x
    from blackwall import db
    return db.wire_bytes(str(x))


def split_pseudo(text: str) -> tuple[str, list[tuple[str, str]]]:
    """Take pseudo-header lines (``:path: /x``) out of a raw request's header block.

    They override the values derived from the request line (HTTP/2 only), e.g. a
    ``:path`` carrying ``\\r\\n`` for request tunnelling. Only the head's line endings become LF: the body is
    returned as written.
    """
    text = text.lstrip("\r\n")
    blank = re.search(r"\r?\n\r?\n", text)
    head, body = (text[:blank.start()], "\n\n" + text[blank.end():]) if blank else (text, "")
    lines = head.replace("\r\n", "\n").split("\n")
    keep, pseudo = lines[:1], []
    for ln in lines[1:]:
        if ln.startswith(":") and ":" in ln[1:]:
            name, _, value = ln[1:].partition(":")
            pseudo.append((":" + name.strip(), value.lstrip(" ")))
        else:
            keep.append(ln)
    return "\n".join(keep) + body, pseudo


def _h2_headers(method, path, authority, headers, malformed, pseudo_override=None):
    """Build the h2 pseudo + regular header list.

    malformed=False: connection-specific headers are dropped, names lowercased.
    malformed=True: untouched except Host->:authority; \\r \\n \\t \\0 \\xHH
      \\\\ escapes in header NAMES and VALUES (and in pseudo-header overrides) are
      turned into real bytes — CRLF injection and request tunnelling. A colon
      inside a name is written as \\x3a.
    pseudo_override: [(":path", "/x"), ...] replaces the request-line values; an
      unknown pseudo-header is appended to the pseudo block.
    """
    pseudo = [(":method", method), (":path", path),
              (":scheme", "https"), (":authority", authority)]
    for name, value in pseudo_override or []:
        value = _decode_escapes(value) if malformed else value
        for i, (k, _) in enumerate(pseudo):
            if k == name:
                pseudo[i] = (k, value)
                break
        else:
            pseudo.append((name, value))
    # An explicit ":authority:" line means the author wants :authority and Host to differ
    # (Burp Inspector style): the Host header then goes out as its own regular "host" header.
    # Without one, Host only supplies :authority (it is dropped as a header).
    split_host = any(k == ":authority" for k, _ in pseudo_override or [])
    if malformed:
        reg = [(_decode_escapes(k), _decode_escapes(v)) for k, v in headers
               if k.lower() != "host" or split_host]
    else:
        reg = [(k.lower(), v if v.isascii() else _as_bytes(v)) for k, v in headers
               if k.lower() not in _H2_FORBIDDEN or (split_host and k.lower() == "host")]
    return pseudo, reg


def _render_h2_from_parts(pseudo: list, reg: list, body: bytes) -> bytes:
    """Render the pseudo + regular headers and body that enter the frame as raw bytes.

    reg values may be bytes (raw CRLF etc. from escape decoding in malformed mode);
    these bytes are written inline as-is so they appear in the hex dump.
    """
    out = bytearray()
    for k, v in pseudo:
        out += _as_bytes(k) + b": " + _as_bytes(v) + b"\r\n"
    for k, v in reg:
        out += _as_bytes(k) + b": " + _as_bytes(v) + b"\r\n"
    out += b"\r\n"
    out += body or b""
    return bytes(out)


def h2_send(
    *,
    host: str,
    port: int,
    requests: list[dict],
    timeout: float = 15.0,
    read_idle: float = 3.0,
    sni: Optional[str] = None,
    malformed: bool = False,
) -> dict:
    """Send HTTP/2 request(s) over a single TLS connection (ALPN h2).

    requests: [{method, path, headers, body, authority}] — each a separate stream.
    Responses are collected and converted to the same result shape as send_raw
    (a requests list).

    malformed=False (Layer 1): valid request — connection-specific headers (host,
      content-length, transfer-encoding, connection, ...) are dropped, names
      lowercased, h2 outbound validation on.
    malformed=True (h2 smuggling): h2 outbound validation/normalization OFF;
      normally-forbidden headers (content-length, transfer-encoding, ...) go into the
      frame exactly as written in the raw request. Only Host -> :authority is mapped;
      other headers (name/value) are untouched.
    """
    import h2.config
    import h2.connection

    result: dict = {"requests": [], "error": None, "tls": True, "malformed": malformed}
    try:
        tsock = _tls_connect(host, port, timeout, ["h2"], sni)
        result["tls_version"] = tsock.version()
    except OSError as exc:
        result["error"] = f"Connection error: {type(exc).__name__}: {exc}"
        return result

    if tsock.selected_alpn_protocol() != "h2":
        try:
            tsock.close()
        except Exception:
            pass
        result["error"] = "Server does not support HTTP/2 (ALPN h2)"
        return result

    try:
        if malformed:
            cfg = h2.config.H2Configuration(
                client_side=True,
                validate_outbound_headers=False,
                normalize_outbound_headers=False,
                split_outbound_cookies=False,
                validate_inbound_headers=False,
            )
        else:
            cfg = h2.config.H2Configuration(
                client_side=True,
                validate_inbound_headers=False,   # show the answer the server gave, however odd its headers
                # a "host" header next to :authority is deliberate (Host/:authority mismatch tests)
                validate_outbound_headers=not any(
                    k == ":authority" for rq in requests for k, _ in rq.get("pseudo") or []))
        conn = h2.connection.H2Connection(config=cfg)
        conn.initiate_connection()
        tsock.sendall(conn.data_to_send())

        got = _H2Responses(conn, tsock)
        started = time.time()
        meta: list[dict] = []   # {sid, index, sent, send_error}
        if any(rq["body"] for rq in requests):
            # the server's SETTINGS first: its max frame size and initial window decide how bodies are framed
            _h2_await_settings(conn, tsock, got.on_event, min(H2_SETTINGS_WAIT, timeout))
        try:
            for i, rq in enumerate(requests):
                body = rq["body"] or b""
                pseudo, reg = _h2_headers(
                    rq["method"], rq["path"], rq.get("authority") or url_host(host),
                    rq["headers"], malformed, rq.get("pseudo"),
                )
                sid = conn.get_next_available_stream_id()
                got.add(sid)
                m = {"sid": sid, "index": i, "sent": b"", "send_error": None}
                meta.append(m)
                conn.send_headers(sid, pseudo + reg, end_stream=(not body))
                m["sent"] = _render_h2_from_parts(pseudo, reg, body)
                if body:
                    # frames of the peer's max size, within its flow-control window (WINDOW_UPDATE awaited)
                    _h2_send_body(conn, tsock, sid, body, True, got.on_event, timeout)
            tsock.sendall(conn.data_to_send())
        except Exception as exc:  # noqa: BLE001 - told next to the answers that did arrive
            if not meta:
                raise
            result["error"] = meta[-1]["send_error"] = f"{type(exc).__name__}: {exc}"
            if isinstance(exc, ConnectionError):   # answers sent before the connection failed can still be read
                got.read(timeout, read_idle)
        else:
            got.read(timeout, read_idle)
            result["error"] = got.error

        elapsed = (time.time() - started) * 1000.0
        for m in meta:
            a = got.streams[m["sid"]]
            full = _reconstruct_h2_response(a["status"], a["headers"], a["body"])
            result["requests"].append({
                "index": m["index"],
                "sent_size": len(m["sent"]),
                "sent_base64": base64.b64encode(m["sent"]).decode("ascii"),
                "response_base64": base64.b64encode(full).decode("ascii"),
                "response_size": len(full),
                "duration_ms": elapsed,
                "send_error": m["send_error"],
                "recv_error": None if m["send_error"] and a["status"] is None else got.problem(m["sid"]),
            })
        return result
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    finally:
        try:
            tsock.close()
        except Exception:
            pass


def _h2_smuggle_round(host, port, smuggle, followup, delay, timeout, read_idle, sni, keep=RACE_BODY_CAP) -> dict:
    """One h2 connection: the smuggle stream first, then the follow-up stream.

    Because it is the same connection, the smuggled prefix left on the back-end can
    stick in front of the follow-up request. The follow-up stream's response is
    collected and returned, at most ``keep`` bytes of it.
    """
    import h2.config
    import h2.connection

    out: dict = {"conn_error": None, "tls_version": None, "followup": None}
    tsock = None
    try:
        tsock = _tls_connect(host, port, timeout, ["h2"], sni)
        out["tls_version"] = tsock.version()
    except OSError as exc:
        out["conn_error"] = f"Connection error: {type(exc).__name__}: {exc}"
        return out

    if tsock.selected_alpn_protocol() != "h2":
        try:
            tsock.close()
        except Exception:
            pass
        out["conn_error"] = "Server does not support HTTP/2 (ALPN h2)"
        return out

    try:
        # Validation/normalization OFF: let the malformed smuggle through (follow-up is valid).
        conn = h2.connection.H2Connection(config=h2.config.H2Configuration(
            client_side=True, validate_outbound_headers=False,
            normalize_outbound_headers=False, split_outbound_cookies=False,
            validate_inbound_headers=False))
        conn.initiate_connection()
        tsock.sendall(conn.data_to_send())

        # only the follow-up stream's response is collected (the smuggle stream may be reset, ignore it)
        got = _H2Responses(conn, tsock)

        sbody = smuggle["body"] or b""
        fbody = followup["body"] or b""
        if sbody or fbody:
            # the server's SETTINGS first: its max frame size and initial window decide how bodies are framed
            _h2_await_settings(conn, tsock, got.on_event, min(H2_SETTINGS_WAIT, timeout))

        # 1) Smuggle stream (malformed) — the first stream on the same connection.
        ps, rs = _h2_headers(smuggle["method"], smuggle["path"],
                             smuggle.get("authority") or url_host(host), smuggle["headers"], True,
                             smuggle.get("pseudo"))
        s_sid = conn.get_next_available_stream_id()
        conn.send_headers(s_sid, ps + rs, end_stream=(not sbody))
        if sbody:
            _h2_send_body(conn, tsock, s_sid, sbody, True, got.on_event, timeout)
        tsock.sendall(conn.data_to_send())

        if delay:
            time.sleep(delay)

        # 2) Follow-up stream (valid) — right after, on the SAME connection.
        pf, rf = _h2_headers(followup["method"], followup["path"],
                             followup.get("authority") or url_host(host), followup["headers"], False,
                             followup.get("pseudo"))
        f_sid = conn.get_next_available_stream_id()
        got.add(f_sid)
        conn.send_headers(f_sid, pf + rf, end_stream=(not fbody))
        if fbody:
            _h2_send_body(conn, tsock, f_sid, fbody, True, got.on_event, timeout)
        tsock.sendall(conn.data_to_send())
        f_sent = _render_h2_from_parts(pf, rf, fbody)

        started = time.time()
        got.read(timeout, read_idle)
        a = got.streams[f_sid]
        full = _reconstruct_h2_response(a["status"], a["headers"], a["body"])
        out["followup"] = {
            "sent_size": len(f_sent),
            "sent_base64": base64.b64encode(f_sent).decode("ascii"),
            **_stored(full, keep),
            "response_size": len(full),
            "duration_ms": (time.time() - started) * 1000.0,
            "send_error": None,
            "recv_error": got.problem(f_sid),
        }
        return out
    except Exception as exc:
        out["conn_error"] = f"{type(exc).__name__}: {exc}"
        return out
    finally:
        try:
            tsock.close()
        except Exception:
            pass


def h2_smuggle_followup(
    *,
    host: str,
    port: int,
    smuggle: dict,
    followup: dict,
    rounds: int = 1,
    delay_ms: int = 0,
    timeout: float = 10.0,
    read_idle: float = 3.0,
    sni: Optional[str] = None,
) -> dict:
    """h2 smuggle + follow-up request — consecutive streams on the SAME connection.

    Each round opens a NEW h2 connection (so the prefix does not accumulate): the
    smuggle stream first (malformed; leaves a smuggled prefix on the back-end via
    TE/CRLF), then the follow-up stream on the same connection. The follow-up
    response is shown — the smuggled prefix is reflected here.
    """
    result: dict = {"requests": [], "error": None, "tls": True, "smuggle": True}
    rounds = max(1, min(int(rounds), 100))
    delay = max(0, min(int(delay_ms), 500)) / 1000.0

    # Sent view of the smuggle request (same every round; show it once).
    ps, rs = _h2_headers(smuggle["method"], smuggle["path"],
                         smuggle.get("authority") or url_host(host), smuggle["headers"], True,
                             smuggle.get("pseudo"))
    smuggle_sent = _render_h2_from_parts(ps, rs, smuggle["body"] or b"")
    result["requests"].append({
        "index": 0,
        "label": "smuggle (h2 malformed — first stream on the SAME connection as the follow-up each round)",
        "sent_size": len(smuggle_sent),
        "sent_base64": base64.b64encode(smuggle_sent).decode("ascii"),
        "response_base64": "",
        "response_size": 0,
        "duration_ms": 0.0,
        "send_error": None,
        "recv_error": None,
    })

    idx = 1
    for rnd in range(rounds):
        rr = _h2_smuggle_round(host, port, smuggle, followup, delay, timeout, read_idle, sni,
                               max(RACE_BODY_CAP, H2_SMUGGLE_KEEP // rounds))
        if rr.get("tls_version") and not result.get("tls_version"):
            result["tls_version"] = rr["tls_version"]
        if rr.get("conn_error"):
            result["requests"].append({
                "index": idx, "label": f"follow-up #{rnd + 1}",
                "sent_size": 0, "sent_base64": "", "response_base64": "",
                "response_size": 0, "duration_ms": 0.0,
                "send_error": None, "recv_error": rr["conn_error"],
            })
        else:
            e = dict(rr["followup"])
            e["index"] = idx
            e["label"] = f"follow-up #{rnd + 1}"
            result["requests"].append(e)
        idx += 1

    return result
