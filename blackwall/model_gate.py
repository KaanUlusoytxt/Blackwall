"""The model gate: the caged agent's only way to the model API.

A raw TLS tunnel to api.anthropic.com is a way out of the cage: whoever runs inside can use an API key of
their own (Files, Batches), or have Anthropic fetch a URL or call a remote MCP server for them. So the
tunnel is closed, and the launcher runs this gate OUTSIDE the cage on a UNIX socket instead. The agent
speaks plain HTTP to it (``ANTHROPIC_BASE_URL``) with a random per-cage placeholder as its key.

* The real credential never enters the cage; the gate puts it on requests that passed.
* Requests are judged by an ALLOW-list (paths, headers, betas, body fields, content block types). What is
  not known is refused, so a new API feature is closed until somebody has looked at it.
* The bytes that were checked are the bytes that are sent. JSON two parsers could read differently
  (duplicate keys, NaN, lone surrogates) is refused, never repaired.
* The answer is streamed back as it arrives. Neither bodies nor credentials are logged.
* Another provider than Anthropic (``Upstream.provider``, hunt only): the same rules, one pinned model, no count_tokens.
  The gate then counts the tokens the answers report, one request at a time, and stops at ``max_usd`` and at a refusal.

``check_request`` is pure. ``serve`` runs in the cage launcher, which has many threads, starts processes and
handles signals: the gate uses daemon threads only and touches no process-wide state (umask, cwd, signals).
Sockets are shut down before they are closed, so a descriptor some forked child still holds keeps no
connection open. Standard library only, like cage.py.
"""
from __future__ import annotations

import base64
import contextlib
import hmac
import http.client
import io
import json
import math
import os
import re
import secrets
import select
import socket
import ssl
import threading
import time
import urllib.parse
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field

from blackwall.providers import TOKEN_KINDS, Provider, model_problem

API_KEY, OAUTH = "api-key", "oauth"
MAX_HEAD = 64 * 1024
MAX_BODY = 32 * 1024 * 1024         # the API's own limit
MAX_NODES = 1_000_000               # brackets and commas in a body: bounds the memory its parsed form takes
MAX_CONNECTIONS = 128
HEAD_S = 15.0                       # a started request head must be complete after this long
IDLE_S = 300.0                      # keep-alive connection without a request
BODY_S = 300.0                      # the whole request body
STALL_S = 300.0                     # a client that does not read its answer
SLOT_S = 30.0                       # wait for one of the ``max_concurrent`` places
CONNECT_S = 15.0
UPSTREAM_READ_S = 660.0             # silence from the API (the CLI itself gives up after 600 s)
LINGER_S = 5.0
MAX_ERROR = 1024 * 1024             # an error answer is read whole before it is passed on
MAX_OUTPUT = 64_000                 # another provider: the most ``max_tokens`` of one request (the CLI asks for 32000)
LOG_UNSENT = 200                    # so many requests that were not sent get a log line each


class GateError(ValueError):
    """A setting the gate cannot work with. The text never contains a credential."""


@dataclass(frozen=True)
class Upstream:
    """Where checked requests go. ``proxy``: the user's own upstream proxy (http:// or https://, may carry
    user:password). ``cafile``: extra roots to trust besides the system's (a company proxy's CA). ``provider``: whose
    ``base`` this is, when it is not Anthropic."""
    base: str = "https://api.anthropic.com"
    proxy: str | None = field(default=None, repr=False)
    cafile: str | None = None
    provider: Provider | None = None


@dataclass(frozen=True)
class Credential:
    """What the cage holds (``placeholder``) and what it stands for. ``secret()`` is called for every request,
    so a login that is renewed outside the cage is picked up. ``workspace_id``: for organisation-wide keys."""
    placeholder: str = field(repr=False)
    kind: str
    secret: Callable[[], str] = field(repr=False)
    workspace_id: str | None = None


def new_placeholder() -> str:
    return "blackwall-cage-" + secrets.token_urlsafe(32)


@dataclass(frozen=True)
class Allowed:
    target: str
    headers: tuple[tuple[str, str], ...]    # what is forwarded; credentials are added by the gate
    kind: str
    model: str
    stream: bool
    max_tokens: int | None = None


@dataclass(frozen=True)
class Refused:
    status: int
    type: str
    message: str
    retry: bool = False


class _Refuse(Exception):
    def __init__(self, status: int, type_: str, message: str, retry: bool = False):
        super().__init__(message)
        self.answer = Refused(status, type_, message, retry)


def _clean(value, limit: int = 80) -> str:
    """Text from inside the cage, made safe for a log line, a terminal and an error message."""
    return "".join(c if " " <= c <= "~" else "?" for c in str(value)[:limit])


def _bad(message: str) -> _Refuse:
    return _Refuse(400, "invalid_request_error", message)


# ============================================================================================
# The rules: path, headers
# ============================================================================================
_MESSAGES, _COUNT = "/v1/messages", "/v1/messages/count_tokens"
USAGE = "/blackwall/usage"          # answered by the gate itself (GET, with the placeholder): what the run has cost so far
_TARGETS = {p + q: p for p in (_MESSAGES, _COUNT) for q in ("", "?beta=true")}
BETAS = frozenset({"claude-code-20250219", "interleaved-thinking-2025-05-14", "effort-2025-11-24",
                   "context-1m-2025-08-07"})    # the last: a longer context, for models chosen with ``[1m]``
OAUTH_BETA = "oauth-2025-04-20"                 # sent by the CLI with a subscription login only
COUNT_BETA = "token-counting-2024-11-01"        # the SDKs always send it to count_tokens
_FORWARD = frozenset({"accept", "user-agent", "x-app", "x-claude-code-session-id",
                      "anthropic-dangerous-direct-browser-access"})
_STAINLESS = re.compile(r"x-stainless-[a-z0-9-]{1,40}")
_VERSION = "2023-06-01"
_FRAMING = ("content-length", "transfer-encoding", "content-encoding", "content-type", "expect", "connection")
_VALUE = re.compile(r"[\t\x20-\x7e]*")
_JSON_TYPE = re.compile(r'application/json(?:\s*;\s*charset="?utf-8"?)?', re.IGNORECASE)


def _header_map(headers: Mapping[str, str] | Iterable[tuple[str, str]]) -> dict[str, str]:
    """Lower-cased names. A second copy of a header that means something here is refused: two readers may
    each believe a different one."""
    out: dict[str, str] = {}
    for name, value in (headers.items() if isinstance(headers, Mapping) else headers):
        low = name.lower()
        if not _VALUE.fullmatch(value):
            raise _bad("header values must be printable ASCII")
        if low in out and (low in _FORWARD or low in _FRAMING or low.startswith(("anthropic-", "x-stainless-"))
                           or low in ("authorization", "x-api-key")):
            raise _bad(f"duplicate header: {_clean(low)}")
        out[low] = value
    return out


def _presented(h: dict[str, str]) -> tuple[str, str]:
    """(kind, value) of the one credential the request carries."""
    key, auth = h.get("x-api-key"), h.get("authorization")
    if key is not None and auth is None:
        return API_KEY, key
    if auth is not None and key is None:
        scheme, _, token = auth.partition(" ")
        if scheme.lower() == "bearer":
            return OAUTH, token
    raise _Refuse(401, "authentication_error", "send exactly one credential: the placeholder this cage was given")


def _check_head(method: str, target: str, h: dict[str, str], kinds: Collection[str]) -> tuple[str, str]:
    """Everything that can be judged before the body is read. Returns (path, credential kind)."""
    path = _TARGETS.get(target)
    if method != "POST" or path is None:
        raise _Refuse(404, "not_found_error", "the Blackwall model gate only serves POST /v1/messages and "
                                              "POST /v1/messages/count_tokens")
    kind, _ = _presented(h)
    if kind not in kinds:
        raise _Refuse(401, "authentication_error", f"this cage has no {kind} credential")
    if "transfer-encoding" in h:
        raise _bad("Transfer-Encoding is not accepted: send a Content-Length")
    if "content-encoding" in h:
        raise _bad("Content-Encoding is not accepted: send the body uncompressed")
    if not _JSON_TYPE.fullmatch(h.get("content-type", "application/json").strip()):
        raise _bad("Content-Type must be application/json")
    return path, kind


def _forward_headers(path: str, kind: str, h: dict[str, str]) -> tuple[tuple[str, str], ...]:
    version = h.get("anthropic-version", _VERSION).strip()
    if version != _VERSION:
        raise _bad(f"anthropic-version: only {_VERSION} is allowed")
    allowed = BETAS | ({OAUTH_BETA} if kind == OAUTH else set()) | ({COUNT_BETA} if path == _COUNT else set())
    betas = [b.strip() for b in h.get("anthropic-beta", "").split(",") if b.strip()]
    unknown = [b for b in betas if b not in allowed]
    if unknown:     # the API's own wording: the CLI drops the value it names and tries again
        names = ", ".join(f"`{_clean(b).replace('`', '?')}`" for b in unknown[:20])
        raise _bad(f"Unexpected value(s) {names} for the `anthropic-beta` header.")
    if kind == OAUTH and OAUTH_BETA not in betas:
        betas.append(OAUTH_BETA)
    out = [("content-type", "application/json"), ("anthropic-version", version), ("accept-encoding", "identity")]
    if betas:
        out.append(("anthropic-beta", ",".join(betas)))
    out += [(k, v) for k, v in h.items() if k in _FORWARD or _STAINLESS.fullmatch(k)]
    return tuple(out)


# ============================================================================================
# The rules: body
# ============================================================================================
_SURROGATE = re.compile(rb"\\u[dD][89a-fA-F]")


def _pairs(pairs: list) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate key in an object")
    return out


def _constant(name: str):
    raise ValueError(f"{name} is not JSON")


def _float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("number out of range")
    return value


def _parse(body: bytes) -> dict:
    if len(body) > MAX_BODY:
        raise _Refuse(413, "request_too_large", f"the request body is larger than {MAX_BODY} bytes")
    if body.count(b",") + body.count(b"[") + body.count(b"{") > MAX_NODES:
        raise _Refuse(413, "request_too_large", "the request body has too many JSON values")
    try:
        data = json.loads(body.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant,
                          parse_float=_float)
        if _SURROGATE.search(body):         # half a surrogate pair does not encode
            json.dumps(data, ensure_ascii=False).encode("utf-8")
    except UnicodeError:
        raise _bad("the request body is not valid UTF-8 text") from None
    except RecursionError:
        raise _bad("the request body is nested too deeply") from None
    except json.JSONDecodeError as exc:
        raise _bad(f"the request body is not valid JSON: {exc.msg} at {exc.pos}") from None
    except ValueError as exc:               # ours, or an integer with thousands of digits
        raise _bad(f"the request body is not acceptable JSON: {_clean(exc, 120)}") from None
    if not isinstance(data, dict):
        raise _bad("the request body must be a JSON object")
    return data


def _is(kind: type | tuple[type, ...], what: str) -> Callable:
    def check(value, path: str) -> None:
        if not isinstance(value, kind) or (kind is not bool and isinstance(value, bool)):
            raise _bad(f"{path}: Input should be {what}")
    return check


_str, _int, _bool = _is(str, "a string"), _is(int, "an integer"), _is(bool, "a boolean")
_number = _is((int, float), "a number")
_free = _is(dict, "an object")      # tool input and JSON schemas: data, never read as content blocks


def _null(check: Callable) -> Callable:
    return lambda value, path: None if value is None else check(value, path)


def _one_of(*names: str | None) -> Callable:
    def check(value, path: str) -> None:
        if not (value is None or isinstance(value, str)) or value not in names:
            raise _bad(f"{path}: `{_clean(value)}` is not allowed by the Blackwall model gate")
    return check


def _obj(required: dict[str, Callable], optional: dict[str, Callable] | None = None) -> Callable:
    spec = {**required, **(optional or {})}

    def check(value, path: str) -> None:
        if not isinstance(value, dict):
            raise _bad(f"{path}: Input should be an object")
        for key, item in value.items():
            if key not in spec:
                raise _bad(f"{path}.{_clean(key)}: Extra inputs are not permitted".lstrip("."))
            spec[key](item, f"{path}.{key}".lstrip("."))
        for key in required:
            if key not in value:
                raise _bad(f"{path}.{key}: Field required".lstrip("."))
    return check


def _list(check: Callable) -> Callable:
    def run(value, path: str) -> None:
        if not isinstance(value, list):
            raise _bad(f"{path}: Input should be a list")
        for i, item in enumerate(value):
            check(item, f"{path}.{i}")
    return run


def _tagged(kinds: dict[str, Callable], what: str) -> Callable:
    """An object whose ``type`` picks its rules; an unknown type is refused."""
    def check(value, path: str) -> None:
        tag = value.get("type") if isinstance(value, dict) else None
        if not isinstance(tag, str) or tag not in kinds:
            raise _bad(f"{path}: {what} type `{_clean(tag)}` is not allowed by the Blackwall model gate")
        kinds[tag](value, path)
    return check


def _text_or(blocks: Callable) -> Callable:
    return lambda value, path: None if isinstance(value, str) else blocks(value, path)


_cache = {"cache_control": _null(_obj({"type": _one_of("ephemeral")}, {"ttl": _one_of("5m", "1h")}))}
_citation = _obj({"type": _one_of("char_location", "page_location", "content_block_location")},
                 {"cited_text": _str, "document_index": _int, "document_title": _null(_str),
                  "file_id": _one_of(None),
                  **{f"{a}_{b}": _int for a in ("start", "end") for b in ("char_index", "page_number", "block_index")}})
_text = _obj({"type": _str, "text": _str}, {"citations": _null(_list(_citation)), **_cache})
_inline = _obj({"type": _str, "media_type": _str, "data": _str})
_image = _obj({"type": _str, "source": _tagged({"base64": _inline}, "source")}, _cache)
_document = _obj(
    {"type": _str, "source": _tagged({
        "base64": _inline, "text": _inline,
        "content": _obj({"type": _str, "content": _text_or(_list(_tagged({"text": _text, "image": _image},
                                                                       "content block")))})}, "source")},
    {"title": _null(_str), "context": _null(_str), "citations": _null(_obj({"enabled": _bool})), **_cache})
_media = {"text": _text, "image": _image, "document": _document}
_texts = _text_or(_list(_tagged({"text": _text}, "content block")))
_blocks = _text_or(_list(_tagged({
    **_media,
    "thinking": _obj({"type": _str, "thinking": _str, "signature": _str}),
    "redacted_thinking": _obj({"type": _str, "data": _str}),
    # ``caller``: the API writes it into its own tool_use blocks; anything but "direct" is server-side code
    "tool_use": _obj({"type": _str, "id": _str, "name": _str, "input": _free},
                     {"caller": _obj({"type": _one_of("direct")}), **_cache}),
    "tool_result": _obj({"type": _str, "tool_use_id": _str},
                        {"content": _text_or(_list(_tagged(_media, "content block"))), "is_error": _bool, **_cache}),
}, "content block")))


def _message(value, path: str) -> None:
    _obj({"role": _one_of("user", "assistant", "system"),
          "content": _texts if isinstance(value, dict) and value.get("role") == "system" else _blocks})(value, path)


_body = _obj(
    {"model": _str, "messages": _list(_message)},
    # (temperature: Claude Code sends it to 4.x models when thinking is off)
    {"temperature": _number, "top_p": _number, "top_k": _int,
     "max_tokens": _int, "system": _texts, "stream": _bool, "stop_sequences": _list(_str),
     "tools": _list(_obj({"name": _str, "input_schema": _free},
                         {"type": _one_of("custom"), "description": _str, "strict": _bool,
                          "eager_input_streaming": _bool, **_cache})),
     "tool_choice": _obj({"type": _one_of("auto", "any", "tool", "none")},
                         {"name": _str, "disable_parallel_tool_use": _bool}),
     "thinking": _obj({"type": _one_of("adaptive", "enabled", "disabled")}, {"budget_tokens": _int, "display": _str}),
     "output_config": _obj({}, {"effort": _null(_str),
                                "format": _null(_obj({"type": _one_of("json_schema"), "schema": _free}))}),
     "metadata": _obj({}, {"user_id": _null(_str)}), **_cache})
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/\[\]-]{0,127}")


def _check_body(data: dict, model: str | Collection[str] | None) -> tuple[str, bool, int | None]:
    _body(data, "")
    name = data["model"]
    if not _MODEL.fullmatch(name):
        raise _bad("model: not a model name")
    if model is not None and name not in ({model} if isinstance(model, str) else model):
        raise _bad(f"model: `{name}` is not the model this cage was started with")
    return name, data.get("stream", False), data.get("max_tokens")


def check_request(method: str, target: str, headers: Mapping[str, str] | Iterable[tuple[str, str]], body: bytes, *,
                  credential_kinds: Collection[str], model: str | Collection[str] | None = None) -> Allowed | Refused:
    """Judge one request; no I/O. Whether the credential IS the placeholder is for the caller to check
    (``serve`` does, before it reads the body): this only looks at which kind it is."""
    try:
        h = _header_map(headers)
        path, kind = _check_head(method, target, h, credential_kinds)
        forward = _forward_headers(path, kind, h)
        name, stream, most = _check_body(_parse(body), model)
    except _Refuse as exc:
        return exc.answer
    return Allowed(target, forward, kind, name, stream, most)


# ============================================================================================
# Reaching the API
# ============================================================================================
class _Failed(Exception):
    """The API could not be used. The text is ours, never the peer's: it may be shown inside the cage."""

    def __init__(self, message: str, retry: bool = True):
        super().__init__(message)
        self.retry = retry


class _Pipe(io.RawIOBase):
    """TLS inside TLS (an https:// proxy): ``ssl`` cannot wrap an SSLSocket, so go through memory BIOs.
    Has what http.client asks of a socket."""

    def __init__(self, sock: ssl.SSLSocket, ctx: ssl.SSLContext, host: str):
        self._sock, self._in, self._out = sock, ssl.MemoryBIO(), ssl.MemoryBIO()
        self._tls = ctx.wrap_bio(self._in, self._out, server_hostname=host)
        self._run(self._tls.do_handshake)

    def _run(self, call, *args):
        while True:
            try:
                result, wait = call(*args), False
            except ssl.SSLWantReadError:
                result, wait = None, True
            if self._out.pending:
                self._sock.sendall(self._out.read())
            if not wait:
                return result
            data = self._sock.recv(65536)
            self._in.write(data) if data else self._in.write_eof()

    def readable(self) -> bool:
        return True

    def readinto(self, buf) -> int:
        try:
            return self._run(self._tls.read, len(buf), buf)
        except ssl.SSLZeroReturnError:
            return 0

    def sendall(self, data) -> None:
        view = memoryview(data)
        while view:
            view = view[self._run(self._tls.write, view[:65536]):]

    def makefile(self, mode: str = "rb", *args, **kw) -> io.BufferedReader:
        return io.BufferedReader(self)

    def close(self) -> None:        # the gate closes the real socket itself
        pass


def _split(url: str, what: str) -> urllib.parse.SplitResult:
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.hostname and (parts.port is None or parts.port > 0):
            return parts
    except ValueError:              # its text may quote part of a password
        pass
    raise GateError(f"{what} is not a usable URL")


class _Dialer:
    def __init__(self, up: Upstream):
        base = _split(up.base, "the model API address")
        self.prefix = base.path.rstrip("/")
        if base.scheme not in ("http", "https") or base.query or base.username or self.prefix and not (
                up.provider and re.fullmatch(r"(?:/[A-Za-z0-9_-]+)+", self.prefix)):
            raise GateError("the model API address must be https://host[:port]")
        self.tls, self.host = base.scheme == "https", base.hostname
        self.port = base.port or (443 if self.tls else 80)
        if not self.tls and self.host not in ("127.0.0.1", "::1", "localhost"):
            raise GateError("the model API is only reached over https")
        name = f"[{self.host}]" if ":" in self.host else self.host
        self.authority = f"{name}:{self.port}"
        self.host_header = name if self.port == (443 if self.tls else 80) else self.authority
        self.proxy = None
        if up.proxy:
            self.proxy = p = _split(up.proxy if "://" in up.proxy else "http://" + up.proxy, "the upstream proxy")
            if p.scheme not in ("http", "https"):
                raise GateError(f"the upstream proxy must be http:// or https:// ({_clean(p.scheme, 10)} is not "
                                "supported by the model gate)")
        try:
            self.ctx = ssl.create_default_context()
            if up.cafile:
                self.ctx.load_verify_locations(cafile=up.cafile)
        except (OSError, ssl.SSLError):
            raise GateError(f"cannot read the CA file {up.cafile}") from None
        self.ctx.set_alpn_protocols(["http/1.1"])

    def _wrap(self, sock: socket.socket, host: str) -> ssl.SSLSocket:
        return self.ctx.wrap_socket(sock, server_hostname=host, suppress_ragged_eofs=False)

    def dial(self) -> tuple[object, socket.socket]:
        """(what http.client talks to, the real socket underneath)."""
        host, port = self.host, self.port
        if self.proxy:
            host, port = self.proxy.hostname, self.proxy.port or (443 if self.proxy.scheme == "https" else 80)
        raw = socket.create_connection((host, port), timeout=CONNECT_S)
        try:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if self.proxy:
                if self.proxy.scheme == "https":
                    try:
                        raw = self._wrap(raw, host)
                    except ssl.SSLCertVerificationError:        # (not the API's: that one was never asked)
                        raise _Failed("the TLS certificate of the upstream proxy could not be verified", retry=False) from None
                self._connect(raw)
            top: object = raw
            if self.tls:
                if isinstance(raw, ssl.SSLSocket):
                    top = _Pipe(raw, self.ctx, self.host)
                else:
                    top = raw = self._wrap(raw, self.host)
            raw.settimeout(UPSTREAM_READ_S)
            return top, raw
        except BaseException:
            raw.close()
            raise

    def _connect(self, sock: socket.socket) -> None:
        req = f"CONNECT {self.authority} HTTP/1.1\r\nHost: {self.authority}\r\n"
        if self.proxy.username is not None:
            user, pw = (urllib.parse.unquote(x or "") for x in (self.proxy.username, self.proxy.password))
            req += "Proxy-Authorization: Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode() + "\r\n"
        sock.sendall((req + "\r\n").encode("ascii"))
        head = b""
        while not head.endswith(b"\r\n\r\n"):       # byte by byte: what follows belongs to TLS
            c = sock.recv(1)
            if not c or len(head) > MAX_HEAD:
                raise _Failed("the upstream proxy did not answer CONNECT")
            head += c
        m = re.match(rb"HTTP/1\.[01] (\d{3})\b", head)
        if not m or m[1] != b"200":
            code = m[1].decode() if m else "no HTTP status"
            raise _Failed(f"the upstream proxy refused the connection ({code})", retry=code != "407")


# ============================================================================================
# The server
# ============================================================================================
_ANSWER_HEADERS = frozenset({"content-type", "content-encoding", "request-id", "retry-after", "retry-after-ms",
                             "x-should-retry"})
_REQUEST_LINE = re.compile(rb"([A-Z]{1,16}) ([\x21-\x7e]+) (HTTP/\d\.\d)")
_HEADER_LINE = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([\t\x20-\x7e]*)")
_SECRET = re.compile(r"[\x21-\x7e]+")


def _kill(sock: socket.socket) -> None:
    """Wake whoever waits on this socket. Not ``SSLSocket.shutdown``: that also drops the TLS state, and a
    reader in another thread would go on with the raw bytes."""
    with contextlib.suppress(OSError):
        socket.socket.shutdown(sock, socket.SHUT_RDWR)


def _drop(sock: socket.socket) -> None:
    _kill(sock)
    with contextlib.suppress(OSError):
        sock.close()


def _hung_up(client: socket.socket) -> bool:
    """Has the client left, now? (Data it still sends does not matter; a half-close is how the relay passes it on.)"""
    p = select.poll()
    p.register(client, select.POLLRDHUP)
    return bool(p.poll(0))


class _Listener(socket.socket):
    """``cage.launch`` closes its servers with ``close()``: closing alone would leave accept() waiting."""

    def close(self) -> None:
        _kill(self)
        super().close()


class _Meter:
    """The tokens one answer reports: the events of a stream, or one JSON object. Reads along, changes nothing."""
    MAX = 4 * 1024 * 1024               # a longer line (or JSON answer) is not read
    BYTES_PER_TOKEN = 20                # text takes 3 to 5: fewer tokens than this for what came is no real count

    def __init__(self, stream: bool, most: int = MAX_OUTPUT):
        self._stream, self._buf, self._skip = stream, bytearray(), False
        self.seen: dict[str, int] = {}
        self.charged = dict.fromkeys(TOKEN_KINDS, 0)
        self.model, self.complete = "", False       # complete: the closing event said how long the output was
        self.content = 0                            # bytes of text, thinking and tool input that came
        self.most, self.whole = most, False         # max_tokens; the answer came to its end, and can be read

    def feed(self, data: bytes) -> None:
        for i, part in enumerate(data.split(b"\n") if self._stream else [data]):
            if i:
                self._line()
            if len(self._buf) + len(part) > self.MAX:
                self._skip = True
            if not self._skip:
                self._buf += part

    def _line(self) -> None:
        line, skip = bytes(self._buf), self._skip
        self._buf.clear()
        self._skip = False
        if skip or self._stream and not line.startswith(b"data:"):
            return
        with contextlib.suppress(ValueError, RecursionError):
            doc = json.loads(line[5:] if self._stream else line)
            kind = doc.get("type") if isinstance(doc, dict) else None
            for part in (doc.get("delta"), doc.get("content_block"), *(c if isinstance(c := doc.get("content"), list) else ())) if kind else ():
                if isinstance(part, dict):
                    self.content += sum(len(v if isinstance(v, str) else json.dumps(v)) for k, v in part.items()
                                        if k in ("text", "thinking", "partial_json", "input", "data"))
            msg = doc.get("message") if kind == "message_start" else doc if kind in ("message", "message_delta") else None
            usage = msg.get("usage") if isinstance(msg, dict) else None
            if not isinstance(usage, dict):
                return
            for k, v in usage.items():          # (the events of a stream give running totals)
                if k in _USAGE and isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 10**9:
                    self.seen[k] = max(v, self.seen.get(k, 0))
                    self.complete = self.complete or k == "output_tokens" and kind != "message_start"
            self.model = self.model or _clean(msg.get("model") or "")

    def tokens(self, up: int, down: int) -> tuple[dict[str, int], bool]:
        """(tokens by ``providers.TOKEN_KINDS``, did the answer report them all). What it did not report is counted on
        the high side, from the size of the request and of the answer: a limit must not be blind to it."""
        if not self._stream:
            self._line()
        got = dict.fromkeys(_USAGE.values(), 0)
        for k, v in self.seen.items():
            got[_USAGE[k]] += v
        told = got["input"] + got["cache_read"] > 0
        if not told:
            got["input"] = up // 3 + 1
        ended = self.complete and got["output"] * self.BYTES_PER_TOKEN >= self.content
        if not ended:
            got["output"] = max(got["output"], min(down // 3, self.most) if self.whole else self.most)
        return got, told and ended


_USAGE = {"input_tokens": "input", "cache_creation_input_tokens": "input", "cache_read_input_tokens": "cache_read",
          "output_tokens": "output"}


class _Request:
    """One exchange, for the log line."""

    def __init__(self) -> None:
        self.start, self.what, self.model, self.reason = time.monotonic(), "?", "-", ""
        self.status = self.up = self.down = 0
        self.begun = False          # part of an answer is out: no second one


class Gate:
    def __init__(self, sock_path: str, credentials: list[Credential], upstream: Upstream,
                 model: str | Collection[str] | None, max_requests: int | None, max_concurrent: int,
                 max_bytes: int | None, log: Callable[[str], object] | None, max_usd: float | None = None):
        self._provider = upstream.provider
        if self._provider and (not isinstance(model, str) or model_problem(model)):
            raise GateError(f"{self._provider.name} needs one model of its own")
        self._price = self._provider.price(model) if self._provider else None
        if max_usd is not None and not self._price:
            raise GateError("a cost limit needs a known price")
        self._max_usd = max_usd
        self._tokens = dict.fromkeys(TOKEN_KINDS, 0)
        self._no_usage = 0                          # answers that did not say (all of) what they took
        self._answered: dict[str, int] = {}         # the model names in the answers
        self._declined = ""                         # the provider's refusal (HTTP 400): nothing is sent after it
        if self._provider:                          # so only one request can pass the limit, and its cost is known before the next
            max_concurrent = 1
        if not credentials:
            raise GateError("the model gate needs a credential")
        for c in credentials:
            if c.kind not in (API_KEY, OAUTH):
                raise GateError("unknown credential kind")
            if len(c.placeholder) < 16 or not _SECRET.fullmatch(c.placeholder):
                raise GateError("a placeholder must be at least 16 printable characters")
        self._credentials, self._model, self._log_to = list(credentials), model, log
        self._kinds = frozenset(c.kind for c in credentials)
        self._max_requests, self._max_bytes = max_requests, max_bytes
        self._dialer = _Dialer(upstream)
        self._slots = threading.BoundedSemaphore(max_concurrent)
        self._parsing = threading.Lock()            # one body at a time: bounds memory
        self._lock = threading.Lock()
        self._open: set[socket.socket] = set()
        self._threads: set[threading.Thread] = set()
        self._closed = False
        self._unsent = 0                            # log lines about requests that never left
        self._stats = dict.fromkeys(("connections", "requests", "refused", "failed", "bytes_up", "bytes_down"), 0)
        self._models: dict[str, int] = {}           # (only names the gate was started with: a bounded list)
        self._path = sock_path
        self.socket = _Listener(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.socket.bind(sock_path)
            os.chmod(sock_path, 0o600)
            self.socket.listen(64)
        except OSError:
            self.socket.close()
            raise
        threading.Thread(target=self._accept, name="model-gate", daemon=True).start()

    @property
    def stats(self) -> dict[str, int | dict[str, int]]:
        """``requests`` and ``bytes_up`` count what was sent to the API, ``refused`` what was not. ``models``: the
        requests of each model, for a gate that takes certain models only. For another provider also ``usage``."""
        with self._lock:
            return {**self._stats, **({"models": dict(self._models)} if self._model is not None else {}),
                    **({"usage": self._usage()} if self._provider else {})}

    def _usage(self) -> dict:
        return {"tokens": dict(self._tokens), "cost_usd": self._price.usd(self._tokens) if self._price else None,
                "max_usd": self._max_usd, "answers_without_usage": self._no_usage, "answered_by": dict(self._answered)}

    def close(self) -> None:
        """Stop listening and cut every connection. Safe to call twice and from any thread."""
        with self._lock:
            first, self._closed = not self._closed, True
            socks, threads = list(self._open), list(self._threads)
        self.socket.close()
        if first:
            with contextlib.suppress(OSError):
                os.unlink(self._path)
        for s in socks:
            _kill(s)
        end = time.monotonic() + 2
        for t in threads:
            if t is not threading.current_thread():
                t.join(max(0.0, end - time.monotonic()))

    # -- connections ---------------------------------------------------------------------------
    def _accept(self) -> None:
        while not self._closed:
            try:
                client, _ = self.socket.accept()
            except OSError:
                if self._closed or self.socket.fileno() < 0:
                    break
                time.sleep(0.05)            # out of descriptors, an aborted connection: go on
                continue
            t = threading.Thread(target=self._connection, args=(client,), name="model-gate-conn", daemon=True)
            try:
                with self._lock:
                    full = self._closed or len(self._threads) >= MAX_CONNECTIONS
                    if not full:
                        t.start()               # under the lock: ``close`` joins what is listed, so only started ones
                        self._threads.add(t)
                        self._open.add(client)
                        self._stats["connections"] += 1
                if full:
                    req = _Request()
                    if not self._closed:
                        req.status, req.reason = 503, "too many connections"
                        self._count("refused")
                        self._note(req)
                    client.settimeout(0.2)
                    self._error(client, req, Refused(503, "overloaded_error", "too many connections", True))
                    _drop(client)
            except (OSError, RuntimeError):     # the peer is gone, or out of threads
                _drop(client)
        self.close()

    def _connection(self, client: socket.socket) -> None:
        buf = bytearray()
        try:
            while not self._closed and self._exchange(client, buf):
                pass
        except OSError:
            pass                                # the client went away
        finally:
            with self._lock:
                self._open.discard(client)
                self._threads.discard(threading.current_thread())
            _drop(client)

    def _exchange(self, client: socket.socket, buf: bytearray) -> bool:
        """One request and its answer. True: the connection can carry another one."""
        req = _Request()
        try:
            head = self._read_head(client, buf)
            if head is None:
                return False
            req.start = time.monotonic()
            keep = self._handle(client, buf, req, *head)
            self._note(req)
            return keep
        except _Refuse as exc:
            answer = exc.answer
            self._count("refused")
        except _Failed as exc:
            answer = Refused(502, "api_error", f"Blackwall model gate: {exc}", exc.retry)
            self._count("failed")
        except OSError:
            req.reason = req.reason or "the client went away"
            self._note(req)
            raise
        except Exception as exc:                # a bug here must not take the cage down, nor print a request
            answer = Refused(500, "api_error", f"Blackwall model gate: internal error ({type(exc).__name__})")
            self._count("failed")
        req.reason = answer.message
        try:
            if not req.begun and not self._closed:      # close() cuts the API first, then the client: no answer between
                self._error(client, req, answer)
                self._linger(client)
        finally:
            self._note(req)
        return False

    def _read_head(self, client: socket.socket, buf: bytearray) -> tuple[str, str, list[tuple[str, str]]] | None:
        deadline = time.monotonic() + (HEAD_S if buf else IDLE_S)
        while (end := buf.find(b"\r\n\r\n")) < 0:
            if len(buf) > MAX_HEAD:
                raise _Refuse(431, "invalid_request_error", "the request head is too large")
            started = bool(buf)
            try:
                client.settimeout(max(0.01, deadline - time.monotonic()))
                data = client.recv(65536)
            except TimeoutError:
                if not started:
                    return None
                raise _Refuse(408, "invalid_request_error", "the request head did not arrive in time") from None
            if not data:
                return None
            buf += data
            if not started:
                deadline = time.monotonic() + HEAD_S
        if end > MAX_HEAD:
            raise _Refuse(431, "invalid_request_error", "the request head is too large")
        first, *lines = bytes(buf[:end]).split(b"\r\n")
        del buf[:end + 4]
        m = _REQUEST_LINE.fullmatch(first)
        if not m:
            raise _bad("malformed request line")
        if m[3] != b"HTTP/1.1":
            raise _Refuse(505, "invalid_request_error", "HTTP/1.1 only")
        headers = []
        for line in lines:
            h = _HEADER_LINE.fullmatch(line)    # no folding, no space before the colon, no bare CR, LF or NUL
            if not h:
                raise _bad("malformed header line")
            headers.append((h[1].decode("ascii"), h[2].decode("ascii").rstrip(" \t")))
        return m[1].decode("ascii"), m[2].decode("ascii"), headers

    def _handle(self, client: socket.socket, buf: bytearray, req: _Request, method: str, target: str,
                headers: list[tuple[str, str]]) -> bool:
        req.what = _clean(f"{method} {target}")
        h = _header_map(headers)
        if self._provider and (method, target) == ("GET", USAGE):
            self._credential(h)
            with self._lock:
                body = json.dumps(self._usage()).encode()
            req.status, req.begun = 200, True
            client.settimeout(LINGER_S)
            client.sendall(_head(200, [("content-type", "application/json"), ("content-length", str(len(body))),
                                       ("connection", "close")]) + body)
            return False
        path, _ = _check_head(method, target, h, self._kinds)
        cred = self._credential(h)
        if self._provider and path == _COUNT:       # (Claude Code then estimates)
            raise _Refuse(404, "not_found_error", f"{self._provider.name} has no count_tokens")
        length = h.get("content-length")
        if length is None:
            raise _Refuse(411, "invalid_request_error", "Content-Length is required")
        if not re.fullmatch(r"[0-9]{1,12}", length):
            raise _bad("malformed Content-Length")
        if int(length) > MAX_BODY:
            raise _Refuse(413, "request_too_large", f"the request body is larger than {MAX_BODY} bytes")
        expect = h.get("expect")
        if expect is not None and expect.lower() != "100-continue":
            raise _Refuse(417, "invalid_request_error", "unknown Expect")
        if not self._slots.acquire(timeout=SLOT_S if not self._provider else STALL_S):
            raise _Refuse(429, "rate_limit_error", "too many model requests at once in this cage", retry=True)
        try:
            if expect:
                client.settimeout(STALL_S)
                client.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            body = self._read_body(client, buf, int(length))
            with self._parsing:
                verdict = check_request(method, target, headers, body, credential_kinds=self._kinds,
                                        model=self._model)
            if isinstance(verdict, Refused):
                raise _Refuse(verdict.status, verdict.type, verdict.message, verdict.retry)
            if self._provider and not 0 < (verdict.max_tokens or 0) <= MAX_OUTPUT:
                raise _bad(f"max_tokens: must be between 1 and {MAX_OUTPUT} with {self._provider.name}")
            req.model = verdict.model
            secret = self._secret(cred)
            if _hung_up(client):                # while it waited for a place
                raise ConnectionResetError("the client went away")
            self._spend(len(body), verdict.model)
            self._forward(client, req, verdict, cred, secret, body)
        finally:
            self._slots.release()
        return "close" not in h.get("connection", "").lower()

    def _credential(self, h: dict[str, str]) -> Credential:
        kind, value = _presented(h)
        found = None
        for c in self._credentials:
            if hmac.compare_digest(c.placeholder.encode(), value.encode()) and c.kind == kind:
                found = c
        if found is None:
            raise _Refuse(401, "authentication_error", "this is not the placeholder this cage was given; the model "
                                                       "gate takes no other key")
        return found

    @staticmethod
    def _secret(cred: Credential) -> str:
        try:
            value = cred.secret()
        except Exception as exc:                # its text could hold a path or worse
            raise _Failed(f"the credential could not be read outside the cage ({type(exc).__name__})",
                          retry=False) from None
        if not isinstance(value, str) or not _SECRET.fullmatch(value):
            raise _Failed("the credential outside the cage is empty or malformed", retry=False)
        return value

    @staticmethod
    def _read_body(client: socket.socket, buf: bytearray, length: int) -> bytes:
        if len(buf) > length:                   # a second request, or a body longer than it says
            raise _bad("more bytes than Content-Length announced")
        deadline = time.monotonic() + BODY_S
        while len(buf) < length:
            try:
                client.settimeout(max(0.01, deadline - time.monotonic()))
                data = client.recv(min(1 << 20, length - len(buf)))
            except TimeoutError:
                raise _Refuse(408, "invalid_request_error", "the request body did not arrive in time") from None
            if not data:
                raise ConnectionResetError("the client went away")
            buf += data
        body = bytes(buf)
        buf.clear()
        return body

    def _spend(self, size: int, model: str) -> None:
        with self._lock:
            s = self._stats
            if self._declined:          # (in the provider's words: the CLI and the agent take it for the refusal it is)
                raise _bad(f"{self._declined} ({self._provider.name} declined a request of this run: no further one is sent)")
            if self._max_requests is not None and s["requests"] >= self._max_requests:
                raise _Refuse(403, "permission_error", f"this cage has used its {self._max_requests} model requests")
            if self._max_bytes is not None and s["bytes_up"] + size > self._max_bytes:
                raise _Refuse(403, "permission_error", f"this cage has used its {self._max_bytes} bytes of model input")
            if self._max_usd is not None and self._price.usd(self._tokens) >= self._max_usd:
                raise _Refuse(403, "permission_error", f"this run has used its {self._max_usd:g} USD (estimated)")
            s["requests"] += 1
            s["bytes_up"] += size
            if self._model is not None:
                self._models[model] = self._models.get(model, 0) + 1

    def _give_back(self, size: int, model: str) -> None:
        """Undo ``_spend`` (which counts first, so that requests at the same time cannot pass the limit together) for a
        request of which nothing was sent."""
        with self._lock:
            self._stats["requests"] -= 1
            self._stats["bytes_up"] -= size
            if self._model is not None:
                self._models[model] -= 1
                if not self._models[model]:
                    del self._models[model]

    # -- to the API and back -------------------------------------------------------------------
    def _forward(self, client: socket.socket, req: _Request, ok: Allowed, cred: Credential, secret: str,
                 body: bytes) -> None:
        dialed = False
        try:
            top, raw = self._dialer.dial()
            dialed = True
        except ssl.SSLCertVerificationError:
            raise _Failed("the TLS certificate of the model API could not be verified", retry=False) from None
        except (OSError, UnicodeError) as exc:
            raise _Failed(f"the model API cannot be reached ({type(exc).__name__})") from None
        finally:
            if not dialed:
                self._give_back(len(body), ok.model)
        if _hung_up(client):
            _drop(raw)
            self._give_back(len(body), ok.model)
            raise ConnectionResetError("the client went away")
        req.up = len(body)                          # from here on it counts as sent
        with self._lock:
            self._open.add(raw)
            if self._closed:
                _kill(raw)
        # The client hanging up must end the paid-for request upstream, also while the API is still thinking.
        gone = threading.Event()
        done_r, done_w = os.pipe()

        def watch() -> None:
            p = select.poll()
            p.register(client, select.POLLRDHUP)    # the relay passes a hang-up on as a half-close
            p.register(done_r, select.POLLIN)
            if any(fd != done_r for fd, _ in p.poll()):
                gone.set()
                _kill(raw)
        watcher = threading.Thread(target=watch, name="model-gate-watch", daemon=True)
        conn = http.client.HTTPConnection(self._dialer.host, self._dialer.port)
        conn.sock, conn.auto_open = top, 0
        started = False
        meter = _Meter(ok.stream, ok.max_tokens or MAX_OUTPUT) if self._provider else None
        try:
            try:
                watcher.start()
            except RuntimeError:
                self._give_back(len(body), ok.model)
                req.up = 0
                raise _Failed("out of threads") from None
            started = True
            try:
                resp = self._send(conn, ok, cred, secret, body)
            except (OSError, http.client.HTTPException) as exc:
                if gone.is_set():
                    raise ConnectionResetError("the client went away") from None
                raise _Failed(f"the model API did not answer ({type(exc).__name__})") from None
            with contextlib.closing(resp):
                if meter and resp.status < 300 and (resp.getheader("content-encoding") or "identity").lower() != "identity":
                    raise _Failed("the model API sent a packed answer, which cannot be counted", retry=False)
                self._relay(client, req, resp, gone, meter if resp.status < 300 else None, secret)
        finally:
            if meter and req.up and (not req.status or req.status < 300):      # (an error answer is not charged)
                self._charge(meter, req, last=True)
            os.close(done_w)
            if started:
                watcher.join()                      # before ``client`` can be closed and its number reused
            os.close(done_r)
            with self._lock:
                self._open.discard(raw)
                self._stats["bytes_down"] += req.down
            conn.close()
            _drop(raw)

    def _charge(self, meter: _Meter, req: _Request, last: bool = False) -> None:
        """Bring the totals up to what the answer has reported so far."""
        tokens, told = meter.tokens(req.up, req.down)
        with self._lock:
            for k, n in tokens.items():
                self._tokens[k] += n - meter.charged[k]
            meter.charged = tokens
            if not last:
                return
            self._no_usage += not told
            if meter.model and (meter.model in self._answered or len(self._answered) < 8):
                self._answered[meter.model] = self._answered.get(meter.model, 0) + 1

    def _send(self, conn: http.client.HTTPConnection, ok: Allowed, cred: Credential, secret: str,
              body: bytes) -> http.client.HTTPResponse:
        conn.putrequest("POST", self._dialer.prefix + ok.target, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", self._dialer.host_header)
        for name, value in ok.headers:
            conn.putheader(name, value)
        if cred.workspace_id:
            conn.putheader("anthropic-workspace-id", cred.workspace_id)
        if cred.kind == OAUTH or self._provider:
            conn.putheader("Authorization", f"Bearer {secret}")
        else:
            conn.putheader("x-api-key", secret)
        conn.putheader("Content-Length", str(len(body)))
        conn.putheader("Connection", "close")
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):    # it may answer before it read it all
            conn.endheaders(body)
        return conn.getresponse()

    def _relay(self, client: socket.socket, req: _Request, resp: http.client.HTTPResponse,
               gone: threading.Event, meter: _Meter | None = None, secret: str = "") -> None:
        if resp.status < 200 or 300 <= resp.status < 400:       # never follow a redirect with the key
            raise _Failed(f"the model API answered with an unexpected status ({resp.status})", retry=False)
        out = [(k.lower(), v) for k, v in resp.getheaders()
               if (k.lower() in _ANSWER_HEADERS or k.lower().startswith("anthropic-ratelimit-"))
               and _VALUE.fullmatch(v)]
        size = None if resp.chunked else resp.length
        if resp.status >= 400:
            self._relay_error(client, req, resp, gone, out, secret)
            return
        out.append(("transfer-encoding", "chunked") if size is None else ("content-length", str(size)))
        req.status, req.begun = resp.status, True
        client.settimeout(STALL_S)
        client.sendall(_head(resp.status, out))
        while True:
            try:
                data = resp.read1(65536)
            except (OSError, http.client.HTTPException) as exc:
                # The answer is cut short: say so by cutting the client off too, never by a clean end.
                req.reason = "the client went away" if gone.is_set() else f"answer cut short ({type(exc).__name__})"
                raise ConnectionAbortedError(req.reason) from None
            if not data:
                break
            req.down += len(data)
            if meter:
                meter.feed(data)
                if meter.complete or req.down == size:      # before the client has it: its next question is what this cost
                    meter.whole = True
                    self._charge(meter, req)
            client.sendall(data if size is not None else b"%x\r\n%b\r\n" % (len(data), data))
        if gone.is_set() or self._closed or (size is not None and req.down != size):
            req.reason = "the client went away" if gone.is_set() else "answer cut short"
            raise ConnectionAbortedError(req.reason)
        if size is None:
            if meter:
                meter.whole = True
                self._charge(meter, req)
            client.sendall(b"0\r\n\r\n")

    def _relay_error(self, client: socket.socket, req: _Request, resp: http.client.HTTPResponse, gone: threading.Event,
                     out: list[tuple[str, str]], secret: str) -> None:
        """An error may quote the request, the real key with it: read whole, that is taken out, then passed on."""
        want, body = resp.length, b""
        try:
            while len(body) <= MAX_ERROR and (data := resp.read1(65536)):
                body += data
        except (OSError, http.client.HTTPException) as exc:
            req.reason = "the client went away" if gone.is_set() else f"answer cut short ({type(exc).__name__})"
        if not req.reason and (gone.is_set() or self._closed or want is not None and len(body) < min(want, MAX_ERROR)):
            req.reason = "the client went away" if gone.is_set() else "answer cut short"
        if req.reason:
            req.status = resp.status
            raise ConnectionAbortedError(req.reason)
        if len(body) > MAX_ERROR or any(k == "content-encoding" and v.lower() != "identity" for k, v in out):
            body = json.dumps({"type": "error", "error": {"type": "api_error", "message":
                               "Blackwall model gate: the model API's error text could not be checked"}}).encode()
            out = [(k, v) for k, v in out if k not in ("content-encoding", "content-type")] + [("content-type", "application/json")]
        for form in (secret, secret.replace("/", "\\/")):
            body = body.replace(form.encode(), b"[key removed]")
            out = [(k, v.replace(form, "[key removed]")) for k, v in out]
        if self._provider and resp.status == 400:
            text = body.decode("utf-8", "replace").lower()
            with self._lock:
                self._declined = self._declined or next((r for r in self._provider.refusals if r.lower() in text), "")
        req.status, req.begun, req.down = resp.status, True, len(body)
        client.settimeout(STALL_S)
        client.sendall(_head(resp.status, [*out, ("content-length", str(len(body)))]) + body)

    # -- answers of our own, the log -----------------------------------------------------------
    @staticmethod
    def _error(client: socket.socket, req: _Request, answer: Refused) -> None:
        body = json.dumps({"type": "error", "error": {"type": answer.type, "message": answer.message}}).encode()
        out = [("content-type", "application/json"), ("content-length", str(len(body))),
               ("x-should-retry", "true" if answer.retry else "false"), ("connection", "close")]
        if answer.retry:
            out.append(("retry-after", "1"))
        req.status, req.begun = answer.status, True
        client.settimeout(LINGER_S)
        client.sendall(_head(answer.status, out) + (b"" if req.what.startswith("HEAD ") else body))

    @staticmethod
    def _linger(client: socket.socket) -> None:
        """Read what the client is still sending: closing on unread bytes would lose it the answer."""
        with contextlib.suppress(OSError):
            client.shutdown(socket.SHUT_WR)
            end = time.monotonic() + LINGER_S
            while (left := end - time.monotonic()) > 0:
                client.settimeout(left)
                if not client.recv(1 << 20):
                    break

    def _count(self, what: str) -> None:
        with self._lock:
            self._stats[what] += 1

    def _note(self, req: _Request) -> None:
        if self._log_to is None:
            return
        # A loop inside the cage must not fill the user's disk with refusals. What was sent is always logged:
        # otherwise a caged command could hide its requests behind 200 refused ones.
        more = ""
        if not req.up:
            with self._lock:
                self._unsent += 1
                n = self._unsent
            if n > LOG_UNSENT and n % 100:
                return
            more = f" ({n} not sent so far, from here every 100th is logged)" if n >= LOG_UNSENT else ""
        line = (f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} model-gate {req.what} model={req.model} "
                f"status={req.status or '-'} up={req.up} down={req.down} ms={int((time.monotonic() - req.start) * 1000)}")
        with contextlib.suppress(Exception):
            self._log_to(line + (f" reason={_clean(req.reason, 300)}" if req.reason else "") + more)


def _head(status: int, headers: list[tuple[str, str]]) -> bytes:
    lines = [f"HTTP/1.1 {status} {http.client.responses.get(status, 'Status')}", *(f"{k}: {v}" for k, v in headers)]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def serve(sock_path: str, credentials: list[Credential], *, upstream: Upstream = Upstream(),
          model: str | Collection[str] | None = None, max_requests: int | None = None, max_concurrent: int = 16,
          max_bytes: int | None = None, log: Callable[[str], object] | None = None, max_usd: float | None = None) -> Gate:
    """Start a gate on the UNIX socket ``sock_path`` and return it (``.socket``, ``.stats``, ``.close()``).
    ``model``: the full model name(s) the CLI sends, not an alias. ``max_requests`` / ``max_bytes``: how much may be
    sent in all (every turn sends the whole conversation again). ``max_usd``: no new request once the estimated cost has
    reached it (``upstream.provider`` with a known price only). ``log`` gets one line per request.
    Raises GateError for settings it cannot use, OSError when the socket cannot be made."""
    return Gate(sock_path, credentials, upstream, model, max_requests, max_concurrent, max_bytes, log, max_usd)
