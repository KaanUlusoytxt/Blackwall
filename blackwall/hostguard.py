"""The names an AGENT request addresses: Host header, absolute-form request line, HTTP/2 ``:authority``, TLS SNI.

The engine's scope checks judge the host a request is DIALLED to. A shared front end (CDN, reverse proxy with
virtual hosts) picks the site by the name the request addresses, so an in-scope address with ``Host: other``
reaches ``other`` (domain fronting). For agent traffic (``netguard.agent_ctx``) every such name passes ``judge``:

(a) a name that is excluded (``excluded_hosts``), loopback, one of Blackwall's own UI names / listener ports, or an
    internal IP literal (private, link-local, metadata ...; unless that IP is listed in the scope, the same rule as
    the dialled address, ``netguard.blocked_reason``) is ALWAYS refused; no parameter opens it;
(b) a name outside the strict scope (not excluded, not local) is refused unless the call allows foreign names
    (``allow_foreign_host=True`` on send_request / run_intruder / race; for a replay of a stored flow: only the
    names that flow was sent with under that permission by the same agent, see ``replay_allow``). Allowed ones are
    written to the agent audit log and reported in the result (``foreign_host``);
(c) a different name that IS in the strict scope goes (virtual-host testing) and is reported (``virtual_host``).

Repeated and malformed values (``a, b``, ``a@b``, ``a/b``, whitespace; the character class of the agent listener's
rule) are not refused as such: they are request smuggling / Host header test techniques. Each host a server might
take out of such a value (every piece between the separators, also percent-decoded) must pass (a); a malformed value
counts as foreign for (b), since which piece the server routes by is unknown. An empty value is malformed too; a
missing one is fine (the dialled host is used), as on the agent listener.

Every name is judged in its one canonical spelling (``config.bare_host`` / ``canon_host``: IDNA, full-width forms);
a name with two IDNA spellings is judged in both.

Enforcement: ``enforce`` is called right before bytes go out on every engine path an agent can use (httpcore's
connection pool for all httpx clients, the verbatim socket path, the race paths); the endpoints call ``check_*``
first so a refusal is a clean 403 with nothing sent and nothing written. Human traffic is never touched.
"""
from __future__ import annotations

import contextvars
import re
from dataclasses import dataclass, field
from typing import Iterable, Optional, Union
from urllib.parse import unquote

from blackwall import config, netguard

# The agent listener's rule for a malformed authority (``addon.BlackwallAddon._BAD_AUTHORITY`` uses this one).
BAD_AUTHORITY = re.compile(r"[\s,@/\\?#\x00-\x1f\x7f]")
_SPLIT = re.compile(r"[\s,@/\\?#\x00-\x1f\x7f]+")
_ABSOLUTE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")

FOREIGN_NOTE = ("Host header injection test: the request was sent to the in-scope address with a name outside the "
                "scope; a shared front end may have answered for another site (audited)")
VHOST_NOTE = "virtual-host test: the request addressed another in-scope name than the host it was sent to"

Allow = Union[bool, frozenset]
# What the current agent call may address outside the scope: False, True (allow_foreign_host) or the names a replayed
# flow was sent with. Like ``netguard.agent_ctx`` it follows tasks and ``to_thread``.
_allow: contextvars.ContextVar[Allow] = contextvars.ContextVar("blackwall_foreign_allow", default=False)
# The verdict of the last request this context sent (for the tool's per-request result).
_last: contextvars.ContextVar[Optional["Verdict"]] = contextvars.ContextVar("blackwall_host_last", default=None)
# (decision, connect, name) already written to the audit log in this agent call: one row each.
_audited: contextvars.ContextVar[Optional[set]] = contextvars.ContextVar("blackwall_host_audited", default=None)


class HostRefused(netguard.AgentBlocked):
    """An agent request addressed a name it may not (an OSError: every send path reports a failed connection)."""


@dataclass
class Verdict:
    refused: Optional[str] = None
    foreign: list[str] = field(default_factory=list)      # names that went under (b)
    vhost: list[str] = field(default_factory=list)        # other in-scope names (c)
    connect: str = ""

    def info(self) -> dict:
        """Fields for a tool's result."""
        out: dict = {}
        if self.foreign:
            out["foreign_host"] = list(self.foreign)
            out["host_note"] = FOREIGN_NOTE
        if self.vhost:
            out["virtual_host"] = list(self.vhost)
            out.setdefault("host_note", VHOST_NOTE)
        return out


# -- the call's permission -----------------------------------------------------------------------
def permit(allow: Allow) -> contextvars.Token:
    return _allow.set(allow if isinstance(allow, frozenset) else bool(allow))


def reset(token: contextvars.Token) -> None:
    _allow.reset(token)


class permitted:
    """``with hostguard.permitted(x):`` the sends inside may address what ``x`` allows."""

    def __init__(self, allow: Allow) -> None:
        self.allow = allow

    def __enter__(self):
        self._tok = permit(self.allow)
        return self

    def __exit__(self, *exc):
        reset(self._tok)


def current_allow() -> Allow:
    return _allow.get()


def begin_call() -> None:
    """A new agent call (``agentpolicy.handle``): fresh audit de-duplication, no permission inherited."""
    _audited.set(set())
    _allow.set(False)
    _last.set(None)


def clear_last() -> None:
    _last.set(None)


def last() -> Optional[Verdict]:
    return _last.get()


def policy_mode(data: Optional[dict] = None) -> str:
    data = data if data is not None else config.load()
    from blackwall import agentpolicy
    return agentpolicy.normalize(data.get("agent_policy"))["approval"]["foreign_host"]


# -- names of a request ----------------------------------------------------------------------------
def _target_name(method: str, target: str) -> Optional[str]:
    """The authority an absolute-form (``http://h/``) or, for CONNECT, authority-form target names; else None."""
    t = (target or "").strip()
    if _ABSOLUTE.match(t):
        rest = t.split("://", 1)[1]
        auth = re.split(r"[/?#]", rest, maxsplit=1)[0]
        return auth
    if (method or "").upper() == "CONNECT":
        return t
    return None


def request_names(method: str, target: str, host_values: Iterable[str],
                  authority: Optional[str] = None, sni: Optional[str] = None) -> list[tuple[str, str]]:
    names = [("Host header", v) for v in host_values]
    t = _target_name(method, target)
    if t is not None:
        names.append(("request line", t))
    if authority is not None:
        names.append((":authority", authority))
    if sni:
        names.append(("TLS SNI", sni))
    return names


def _split_head(head: Union[str, bytes]) -> tuple[str, str, list[str]]:
    """(method, target, Host values) of a request head (text or wire bytes; LF or CRLF)."""
    text = head.decode("latin-1") if isinstance(head, (bytes, bytearray)) else head
    text = text.replace("\r\n", "\n").lstrip("\n")
    head_text = text.split("\n\n", 1)[0]
    lines = head_text.split("\n")
    parts = lines[0].split() if lines else []
    method, target = (parts[0], parts[1]) if len(parts) >= 2 else ("", "")
    hosts: list[str] = []
    last_host = False
    for ln in lines[1:]:
        if ln[:1] in (" ", "\t") and last_host:      # obs-fold: a continuation line belongs to the Host value
            hosts[-1] += " " + ln.strip()
            continue
        k, c, v = ln.partition(":")
        last_host = bool(c) and k.strip().lower() == "host"
        if last_host:
            hosts.append(v)
    return method, target, hosts


def wire_names(wire: Union[str, bytes]) -> list[tuple[str, str]]:
    method, target, hosts = _split_head(wire)
    return request_names(method, target, hosts)


def header_names(method: str, target: str, headers) -> list[tuple[str, str]]:
    def s(x):
        return x.decode("latin-1") if isinstance(x, (bytes, bytearray)) else str(x)
    return request_names(s(method), s(target), [s(v) for k, v in headers if s(k).strip().lower() == "host"])


# -- the rule --------------------------------------------------------------------------------------
def _spellings(token: str) -> list[str]:
    """The canonical spelling(s) of one host[:port] piece: [] when it names nothing."""
    h = config.bare_host(token)
    if h:
        return [h]
    raw = (token or "").strip().lower()
    if raw.startswith("["):
        raw = raw[1:].split("]", 1)[0]
    elif raw.count(":") == 1:
        raw = raw.split(":", 1)[0]
    raw = raw.rstrip(".。．｡")
    out = []
    try:
        out.append(raw.encode("idna").decode("ascii").lower().rstrip("."))
    except UnicodeError:
        pass
    try:
        import idna
        out.append(idna.encode(raw, uts46=True, transitional=False).decode("ascii").lower())
    except Exception:  # noqa: BLE001
        pass
    return [x for x in dict.fromkeys(out) if x]


def _port_of(token: str) -> Optional[int]:
    t = (token or "").strip()
    p = t.rsplit("]:", 1)[1] if t.startswith("[") and "]:" in t else (t.split(":", 1)[1] if t.count(":") == 1 else "")
    return int(p) if p.isdigit() and 0 < int(p) < 65536 else None


def _hard_reason(h: str, port: Optional[int], data: dict) -> Optional[str]:
    """(a): why this name may never be addressed by an agent (None = it may, subject to scope)."""
    if h in config.ui_hosts():
        return "Blackwall's own UI"
    ip = netguard.parse_ip(h)
    if ip is not None:
        if netguard.is_own_endpoint(ip, port):
            return "Blackwall's own listener"
        why = netguard.blocked_reason(ip, data)
        if why:
            return f"internal address ({why})"
    elif h == "localhost" or h.endswith(".localhost"):
        if port is not None and port in netguard.own_ports():
            return "Blackwall's own listener"
        if h not in [config.bare_host(e) for e in data.get("allowed_hosts") or () if "*" not in e]:
            return "loopback name (list it in the scope by name to allow it)"
    ex = config.excluded_by(h, data)
    if ex is not None:
        return f"excluded by '{ex}'"
    return None


def judge(names: list[tuple[str, str]], connect: str, allow: Allow = False,
          data: Optional[dict] = None) -> Verdict:
    """The rule above for the names one request addresses; ``connect`` is the host it is dialled to."""
    data = data if data is not None else config.load()
    conn = config.bare_host(connect)
    v = Verdict(connect=conn)
    for label, value in names:
        value = (value or "").strip(" \t")
        if not value and label in (":authority", "TLS SNI", "request line"):
            continue
        malformed = (not value) or bool(BAD_AUTHORITY.search(value)) or not config.bare_host(value)
        pieces = [p for p in _SPLIT.split(value) if p] if malformed else [value]
        if malformed:
            pieces += [u for u in (unquote(p) for p in pieces) if u not in pieces]
        out_of_scope = malformed
        shown = value[:120] if malformed else config.bare_host(value)
        for piece in pieces:
            for h in _spellings(piece):
                why = _hard_reason(h, _port_of(piece), data)
                if why:
                    v.refused = (f"Blocked by Blackwall: an agent request may not address {h[:80]} ({label}: {why}); "
                                 f"no parameter allows it. Nothing was sent.")
                    return v
                if not config.host_in_strict_scope(h, data):
                    out_of_scope = True
        if out_of_scope:
            key = shown
            ok = (allow is True) or (isinstance(allow, frozenset) and key in allow)
            if not ok:
                what = "a malformed value" if malformed else "a host outside the scope"
                if isinstance(allow, frozenset):
                    hint = ("a replay may address a foreign name only when the same agent sent the original with "
                            "allow_foreign_host=True (and agent_policy.approval.foreign_host is 'allow')")
                else:
                    hint = ("for a Host header injection test pass allow_foreign_host=True (audited; a shared front "
                            "end may then answer for another site)")
                v.refused = (f"Blocked by Blackwall: {label} {shown[:80]!r} is {what}; {hint}. Nothing was sent.")
                return v
            if key not in v.foreign:
                v.foreign.append(key)
        elif shown != conn and shown not in v.vhost:
            v.vhost.append(shown)
    return v


# -- enforcement -----------------------------------------------------------------------------------
def _audit(v: Verdict, names: list[tuple[str, str]]) -> None:
    seen = _audited.get()
    items = [("blocked", v.refused or "")] if v.refused else [("foreign", n) for n in v.foreign]
    todo = []
    for decision, what in items:
        k = (decision, v.connect, what)
        if seen is not None:
            if k in seen:
                continue
            seen.add(k)
        todo.append((decision, what))
    if not todo:
        return
    from blackwall import agentpolicy
    for decision, what in todo:
        try:
            agentpolicy.audit_host(v.connect, what if decision == "foreign" else None,
                                   v.refused if decision == "blocked" else None)
        except Exception:  # noqa: BLE001 - the audit log is a record; the decision stands either way
            pass


def check(names: list[tuple[str, str]], connect: str, *, audit: bool = True) -> Optional[Verdict]:
    """Judge (agent calls only; None for human traffic). Does not raise: ``.refused`` says why."""
    if not netguard.agent_ctx.get():
        return None
    v = judge(names, connect, _allow.get())
    if audit and (v.refused or v.foreign):
        _audit(v, names)
    return v


def enforce(names: list[tuple[str, str]], connect: str) -> Optional[Verdict]:
    """Right before the bytes go out: raise HostRefused for a refused agent request, remember the verdict."""
    if not netguard.agent_ctx.get():
        return None
    v = check(names, connect)
    _last.set(v)
    if v is not None and v.refused:
        raise HostRefused(v.refused)
    return v


def enforce_wire(connect: str, wire: Union[str, bytes]) -> Optional[Verdict]:
    return enforce(wire_names(wire), connect) if netguard.agent_ctx.get() else None


# -- stored flows ----------------------------------------------------------------------------------
def flow_marker(host: str, path: str, method: str, req_headers) -> Optional[str]:
    """For a flow an agent call writes: the foreign names it was sent with under that call's permission, one per
    line (the ``flows.foreign_host`` column ``replay_allow`` reads), else None."""
    if not netguard.agent_ctx.get() or not _allow.get():
        return None
    try:
        v = judge(header_names(method or "", path or "", req_headers or []), host or "", _allow.get())
    except Exception:  # noqa: BLE001
        return None
    return "\n".join(v.foreign) if v.foreign and not v.refused else None


def replay_allow(row) -> Allow:
    """What a replay of stored flow ``row`` may address outside the scope: the names it was sent with when the SAME
    agent (flow owner) sent it with allow_foreign_host and the policy still allows it; otherwise nothing."""
    if not netguard.agent_ctx.get() or row is None:
        return False
    try:
        keys = row.keys()
        marker = row["foreign_host"] if "foreign_host" in keys else None
        owner = row["owner"] if "owner" in keys else None
    except AttributeError:
        marker, owner = row.get("foreign_host"), row.get("owner")
    from blackwall import db
    me = db.flow_owner.get()
    if not marker or not owner or owner != me or policy_mode() != "allow":
        return False
    return frozenset(x for x in str(marker).split("\n") if x)


# -- httpcore: every engine httpx client (Repeater, Intruder, authz, macros, crawl, probe, exploit server ...) ----
_installed = False


def _core_names(request) -> tuple[list[tuple[str, str]], str]:
    url = request.url
    method = request.method.decode("latin-1") if isinstance(request.method, bytes) else str(request.method)
    target = url.target.decode("latin-1") if isinstance(url.target, bytes) else str(url.target)
    host = url.host.decode("latin-1") if isinstance(url.host, bytes) else str(url.host)
    return header_names(method, target, request.headers), host


def install() -> None:
    """Judge every agent request in httpcore's connection pool (sync + async), after event hooks, session rules,
    global headers and plugins, right before a connection is used. Idempotent; a no-op for human traffic. A refusal
    is an ``httpcore.ConnectError`` (httpx: ``ConnectError``): nothing is sent."""
    global _installed
    if _installed:
        return
    _installed = True
    import httpcore

    orig_sync = httpcore.ConnectionPool.handle_request
    orig_async = httpcore.AsyncConnectionPool.handle_async_request

    def _guard(request) -> None:
        names, host = _core_names(request)
        try:
            enforce(names, host)
        except HostRefused as exc:
            raise httpcore.ConnectError(str(exc)) from exc

    def handle_request(self, request):
        if netguard.agent_ctx.get():
            _guard(request)
        return orig_sync(self, request)

    async def handle_async_request(self, request):
        if netguard.agent_ctx.get():
            _guard(request)
        return await orig_async(self, request)

    httpcore.ConnectionPool.handle_request = handle_request
    httpcore.AsyncConnectionPool.handle_async_request = handle_async_request
