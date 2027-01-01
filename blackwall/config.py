"""Runtime config shared across processes: bug-bounty scope + global headers.

The web process and the mitmproxy addon run as separate processes, so settings
that both must see live in a small JSON file (``blackwall_config.json`` next to
the DB, overridable via ``BLACKWALL_CONFIG``). The web UI writes it; the proxy
addon re-reads it per request (cached by the file's identity, time and size). A save
replaces the file in one step. A file that is there but cannot be read never means
"no scope": the last good config stays, and with none nothing is in scope. A file that
disappears while Blackwall runs is written back.

Config shape::

    {
      "scope_enabled": true,
      "allowed_hosts": ["*.example.com", "0a12.web-security-academy.net"],
      "global_headers": [{"name": "X-HackerOne-Research", "value": "<your-handle>",
                          "enabled": true}],
      "intercept": {"requests": false, "responses": false, "hosts": [],
                    "methods": [], "skip_ext": ["js", "css", "png", ...]}
    }

Scope: when ``scope_enabled`` and the list is non-empty, requests to hosts not in
the allow-list are blocked at the proxy and marked BLOCKED in history. Entries can
be exact hosts, ``*.domain`` wildcards (match subdomains and the apex) or IP
networks (``10.0.0.0/24``). ``excluded_hosts`` (same syntax) wins over the
allow-list: a program's out-of-scope assets stay blocked even under a wildcard.

Global headers: every enabled header is added to every outgoing request (proxy,
Repeater, Intruder, Raw), overwriting any existing header with the same name.
"""
from __future__ import annotations

import fnmatch
import errno
import ipaddress
import json
import logging
import os
import re
import secrets
import stat
import threading
from pathlib import Path

from blackwall import paths, regexcost

# Shown in history (as the flow's `error`) for an out-of-scope request.
BLOCKED_REASON = "BLOCKED (out of scope)"

_DB_PATH = paths.default_db()
CONFIG_PATH = Path(os.environ.get("BLACKWALL_CONFIG") or _DB_PATH.parent / "blackwall_config.json")

_lock = threading.RLock()
_cache: dict = {"mtime": None, "data": None}      # "mtime": the file's _stamp


# -- host spelling -------------------------------------------------------------
def canon_host(host: str) -> str:
    """The ONE spelling of a host name every scope decision uses: lower case, no trailing dot, and a non-ASCII
    name in its IDNA (ASCII, ``xn--``) form. The resolver does the same (``socket.getaddrinfo`` encodes with the
    IDNA codec, which NFKC-maps ``ａdmin`` / ``①②⑦`` / a soft hyphen / ``。``), so a decision taken on the raw
    text could be fooled by a spelling the resolver turns into another, excluded or internal, name.

    ``""`` (in scope of nothing) when the name cannot be converted, or when IDNA 2003 (the resolver) and
    UTS-46 / IDNA 2008 (httpx) turn it into two DIFFERENT names (``faß.de``: ``fass.de`` vs ``xn--fa-hia.de``):
    which one a send path dials is then unknown, so it is refused rather than guessed.

    ``""`` as well for anything that is not a host: the result must be a name of ``[a-z0-9_-]`` labels joined by
    single dots, or an IPv6 literal (``valid_host``), which gets its shortest form. ``evil.example:1:x.corp.test``, ``a/b.corp.test``,
    ``%61dmin.corp.test`` name no host, so no scope entry (``*.corp.test`` matches by suffix) may take them in."""
    h = (host or "").strip()
    if h.isascii():
        h = h.lower().rstrip(".")
        return (str(ipaddress.IPv6Address(h)) if ":" in h else h) if valid_host(h) else ""
    try:
        a = h.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return ""
    try:
        import idna
        b = idna.encode(h.rstrip(".\u3002\uff0e\uff61"), uts46=True, transitional=False).decode("ascii").lower()
    except Exception:  # noqa: BLE001 - idna.IDNAError and friends, or no idna module: fail closed
        return ""
    return a if a == b.rstrip(".") and valid_host(a) else ""


_NAME = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
_PORT = re.compile(r"[0-9]*")


def valid_host(h: str) -> bool:
    """Is ``h`` (lower case, no trailing dot) a host: dot-separated ``[a-z0-9_-]`` labels, none empty (IPv4
    literals in any spelling are such names too), or an IPv6 literal without brackets or zone?"""
    if _NAME.fullmatch(h or ""):
        return True
    if ":" not in (h or "") or "%" in h:
        return False
    try:
        ipaddress.IPv6Address(h)
        return True
    except ValueError:
        return False


def _unicode_host(host: str, exclusion: bool = False) -> str:
    """The Unicode spelling of a canonical (ASCII) host, for scope entries written in Unicode globs. For an exclusion
    also of a name only the newer IDNA standard has (``xn--fa-hia.de``)."""
    if "xn--" not in host:
        return host
    try:
        return host.encode("ascii").decode("idna")
    except UnicodeError:
        if not exclusion:
            return host
    try:
        return ".".join(p[4:].encode("ascii").decode("punycode") if p.startswith("xn--") else p for p in host.split("."))
    except UnicodeError:
        return host


def _loose(name: str) -> str:
    """A Unicode name without what the two IDNA standards treat differently (``ß`` / ``ss``, joiners, emoji selectors)."""
    return re.sub("[\u200c\u200d\ufe00-\ufe0f]", "", name.casefold())


def canon_entry(entry: str) -> str:
    """A scope entry in the spelling ``canon_host`` gives hosts: ``*.münchen.de`` -> ``*.xn--mnchen-3ya.de``,
    ``münchen.de:443`` (cage entries) -> ``xn--mnchen-3ya.de:443``. A Unicode glob (``*müller*.de``) cannot be
    IDNA-encoded; it stays in NFKC lower case and is matched against the host's Unicode spelling.
    A trailing dot and the brackets of an IPv6 literal go: hosts are compared without them."""
    e = (entry or "").strip().lower().rstrip("/")
    if e.strip("*."):                            # never "*." -> "*"
        e = e.rstrip(".")
    if ":" in e:
        e = canon_host(e[1:-1] if e.startswith("[") and e.endswith("]") else e) or e
    if not e or e.isascii():
        return e
    import unicodedata
    port = ""
    head, sep, tail = e.rpartition(":")
    if sep and tail.isdigit() and ":" not in head:
        e, port = head, sep + tail
    if e.startswith("*.") and "*" not in e[2:]:
        c = canon_host(e[2:])
        return ("*." + c + port) if c else unicodedata.normalize("NFKC", e) + port
    if "*" not in e:
        c = canon_host(e)
        return (c + port) if c else unicodedata.normalize("NFKC", e) + port
    return unicodedata.normalize("NFKC", e).casefold() + port


# -- normalization -----------------------------------------------------------
def _norm_hosts(value) -> list[str]:
    if isinstance(value, str):
        value = value.replace(",", " ").split()
    out, seen = [], set()
    for h in value or []:
        h = canon_entry(str(h))
        if h and h not in seen:
            seen.add(h)
            out.append(h)
    return out


_IPV4_RANGE = re.compile(r"(\d+(?:\.\d+){3})\s*[-\u2013]\s*(\d+(?:\.\d+){3}|\d+)")


def ip_range(text: str) -> list[str] | None:
    """``10.0.0.1-10.0.0.20`` / ``10.0.0.1-20`` as IP networks; None when the text is no such range, ValueError when
    it is one that cannot be (reversed, an octet over 255)."""
    m = _IPV4_RANGE.fullmatch((text or "").strip())
    if not m:
        return None
    first, last = m.groups()
    if "." not in last:
        last = first.rpartition(".")[0] + "." + last
    nets = ipaddress.summarize_address_range(ipaddress.IPv4Address(first), ipaddress.IPv4Address(last))
    return [str(n.network_address) if n.num_addresses == 1 else str(n) for n in nets]


def host_part(text: str) -> str:
    """The host a URL-like text names, lower case: without scheme, user, port, path and trailing dot."""
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", (text or "").strip().lower())
    s = re.split(r"[/?#]", s, maxsplit=1)[0].rsplit("@", 1)[-1]
    if s.startswith("[") and "]" in s:                    # [v6]:port
        s = s[1:s.index("]")]
    elif s.count(":") == 1:
        s = s.split(":", 1)[0]
    return s.rstrip(".")


_told_entries: set[str] = set()


def _checked_hosts(value, exclusion: bool = False) -> list[str]:
    """The entries of a stored list. One that can match no host (``scope_entry``; from an older version or a file
    written by hand) is logged once. An exclusion is then read as the host or the IP range it names, because one
    that matches nothing leaves the host open; an allowed entry stays as it is: it only keeps a host closed."""
    out: list[str] = []
    for e in _norm_hosts(value):
        read = [e]
        try:
            scope_entry(e, exclusion)
        except ValueError:
            if exclusion and regexcost.cost(e) > regexcost.MAX_COST:
                read = ["*"]            # not known what it names: nothing stays open
            elif exclusion:
                try:
                    read = ip_range(e) or [scope_entry(host_part(e), True)]
                except ValueError:
                    pass
            if e not in _told_entries:
                _told_entries.add(e)
                _log.warning("scope: the %s entry %r is not a host, *.domain, IP network or pattern; %s",
                             "excluded" if exclusion else "allowed", e,
                             "it matches nothing" if read == [e] else f"read as {', '.join(read)}")
        out += [r for r in read if r not in out]
    return out


DEFAULT_CAGE_ALLOW_HOSTS: list[str] = []

# The model API, which no agent may reach through a raw tunnel: whoever runs in the cage could use an API key of
# their own there, or have the provider fetch a URL for them. The way to it is the model gate (model_gate.py).
# All of their domains, because names served by one edge can stand in for each other (SNI of one, Host of another).
MODEL_API_HOST = "api.anthropic.com"
_MODEL_API_DOMAINS = ("anthropic.com", "claude.com", "claude.ai")
_MODEL_API_NETS = tuple(ipaddress.ip_network(n) for n in ("160.79.104.0/21", "153.61.208.0/20", "153.61.224.0/22",
                                                             "2607:6bc0::/48"))     # platform.claude.com/docs/en/api/ip-addresses
MODEL_GATE_HINT = ("the model API is not tunnelled for agents; a command in `blackwall cage` reaches it through the "
                   "model gate (ANTHROPIC_BASE_URL inside the cage)")


def is_model_api_host(host: str) -> bool:
    """Does this host, in any spelling (case, trailing dot, IDNA, an address), name the model API?"""
    from blackwall import netguard
    h = bare_host(host)
    ip = netguard.parse_ip(h) if h else None
    if ip is not None:
        return any(ip.version == n.version and ip in n for n in _MODEL_API_NETS)
    return any(h == d or h.endswith("." + d) for d in _MODEL_API_DOMAINS)


def _norm_cage_hosts(value) -> list[str]:
    """``cage_allow_hosts`` entries: ``host``, ``host:port`` or ``*.domain`` (443 when no port).
    Patterns that would be broad (a bare ``*``, ``*`` in the middle, IP networks) are dropped:
    this list opens plain TCP tunnels out of the agent cage."""
    out = []
    for e in _norm_hosts(value):
        host = e.rpartition(":")[0] if e.rpartition(":")[2].isdigit() else e
        if not host or "/" in host or "*" in (host[2:] if host.startswith("*.") else host):
            continue
        out.append(e)
    return out


def _norm_headers(value) -> list[dict]:
    out = []
    for h in value or []:
        if not isinstance(h, dict):
            continue
        name = str(h.get("name", "")).strip()
        if not name:
            continue
        out.append({
            "name": name,
            "value": str(h.get("value", "")),
            "enabled": bool(h.get("enabled", True)),
        })
    return out


MAX_HOST_NAME_GRANTS = 20


def host_name_grant(entry) -> dict:
    """One ``host_name_grants`` entry a person gives, ``{"name": "localhost", "to": "172.17.0.1:8080"}``, in the stored
    spelling. ``name`` is one exact host; ``to`` an IP address with its port (no name: DNS must not decide where the grant
    holds). ValueError for anything else."""
    name, to = (str(entry.get(k) or "").strip() for k in ("name", "to")) if isinstance(entry, dict) else ("", "")
    host, _, port = to.rpartition(":")
    if host.startswith("[") != (":" in host) or host.startswith("[") != host.endswith("]"):
        raise ValueError(str(entry))
    ip = ipaddress.ip_address(host.strip("[]"))
    canon = canon_host(name)
    if not canon or not re.fullmatch(r"[a-z0-9._:-]+", canon) or not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) < 65536:
        raise ValueError(str(entry))
    return {"name": canon, "to": f"[{ip}]:{int(port)}" if ip.version == 6 else f"{ip}:{int(port)}"}


def _norm_host_name_grants(value) -> list[dict]:
    out: list[dict] = []
    for entry in value if isinstance(value, list) else ():
        try:
            g = host_name_grant(entry)
        except ValueError:
            continue
        if g not in out:
            out.append(g)
    return out[:MAX_HOST_NAME_GRANTS]


def _normalize(data: dict) -> dict:
    data = data if isinstance(data, dict) else {}
    hosts = _checked_hosts(data.get("allowed_hosts"))
    if len(hosts) > 1 or not data.get("scope_enabled", True):
        # a real scope was saved next to the marker, or the scope turned off: the marker has done its job
        hosts = [h for h in hosts if h != UNREADABLE_HOST]
    excluded = _checked_hosts(data.get("excluded_hosts"), exclusion=True)
    # local imports: these modules have no config dependency
    from blackwall import agentpolicy, dommon, intercept, matchreplace, netcfg, plugins, ratelimit, session
    return {
        "scope_enabled": bool(data.get("scope_enabled", bool(hosts))),
        "allowed_hosts": hosts,
        "excluded_hosts": excluded,
        # Hosts the agent cage lets through as a plain CONNECT tunnel; never in scope, never the model API.
        "cage_allow_hosts": _norm_cage_hosts(data.get("cage_allow_hosts", DEFAULT_CAGE_ALLOW_HOSTS)),
        # Host header values an agent may send to one ip:port only (hostguard); they open no connection.
        "host_name_grants": _norm_host_name_grants(data.get("host_name_grants")),
        "global_headers": _norm_headers(data.get("global_headers")),
        "intercept": intercept.normalize_settings(data.get("intercept")),
        "match_replace": matchreplace.normalize_rules(data.get("match_replace")),
        "session": session.normalize_settings(data.get("session")),
        "scanner": {"passive": bool((data.get("scanner") or {}).get("passive", True))},
        "dom_monitor": dommon.normalize_settings(data.get("dom_monitor")),
        "network": netcfg.normalize_settings(data.get("network")),
        "plugins": plugins.normalize_settings(data.get("plugins")),
        "rate_limit": ratelimit.normalize(data.get("rate_limit")),
        "agent_policy": agentpolicy.normalize(data.get("agent_policy")),
        "agent_policy_rev": AGENT_POLICY_REV,
    }


# Every save writes the whole policy, so a file from before revision 2 says ``unsafe_methods: allow`` whether the user
# chose it or not (it was the default). Such a file is read as ``ask``; an ``allow`` saved from now on stays.
AGENT_POLICY_REV = 2
_upgrade_told = False


def _upgrade(raw: dict) -> dict:
    """A config file's content with settings of older versions brought up to date (before ``_normalize``)."""
    rev, policy = raw.get("agent_policy_rev"), raw.get("agent_policy")
    if isinstance(rev, int) and rev >= AGENT_POLICY_REV:
        return raw
    approval = policy.get("approval") if isinstance(policy, dict) else None
    if isinstance(approval, dict) and str(approval.get("unsafe_methods")).lower() == "allow":
        raw = dict(raw, agent_policy=dict(policy, approval=dict(approval, unsafe_methods="ask")))
        global _upgrade_told
        if not _upgrade_told:
            _upgrade_told = True
            _log.warning("%s is from an older version, where agents could send DELETE / PUT / PATCH without asking by "
                         "default: they ask now. To allow them, choose Allow on the Agent and approvals screen (in a "
                         "file you write yourself, add \"agent_policy_rev\": %d)", CONFIG_PATH, AGENT_POLICY_REV)
    return raw


def _seed() -> dict:
    seed = os.environ.get("BLACKWALL_ALLOWED_HOSTS", "")
    return _normalize({
        # "@scope" is the MCP server's "follow the engine's scope" switch, not a host
        "allowed_hosts": "" if seed.strip() == "@scope" else seed,
        "global_headers": [],  # none by default; add yours in the Scope tab
    })


# The one allowed host of a config that could not be read: scope on, and no real name matches (".invalid" never
# resolves), so every check that takes the scope from the config refuses. The UI shows it in the scope list. While
# it is there, the agent cage's tunnels are refused too (``cage_tunnel_allowed``).
UNREADABLE_HOST = "blackwall-config-unreadable.invalid"


class NotSaved(OSError):
    """A save was refused because it would lose the settings of a config file that could not be read."""


def is_placeholder(data: dict) -> bool:
    """Is this the closed config that stands in for a file that could not be read (``_closed``)?"""
    return data.get("allowed_hosts") == [UNREADABLE_HOST]


def _closed() -> dict:
    """What applies when the config file exists but cannot be read and no good one was ever loaded."""
    return _normalize({"scope_enabled": True, "allowed_hosts": [UNREADABLE_HOST]})


# -- directory identity pin ----------------------------------------------------
# The engine and the proxy read the config (and plugins) BY PATH. A confined process that can rename a
# parent of that directory and create a new one at the same path could otherwise feed them its own
# scope and code. So the (st_dev, st_ino) of the directory is recorded the first time it is seen
# (at import when it exists) and every later read or write must find the same directory.
_log = logging.getLogger("blackwall.config")
_pins: dict[str, tuple[int, int]] = {}
_pin_warned: set[str] = set()


def dir_pin_ok(directory: Path, what: str = "config") -> bool:
    """True when ``directory`` is the directory seen first (or has never been seen). False, with one
    warning per path, when it was replaced, moved or removed since: the caller keeps its last good state."""
    key = str(directory)
    try:
        st = os.stat(directory)
        ident: tuple[int, int] | None = (st.st_dev, st.st_ino)
    except OSError:
        ident = None
    with _lock:
        pinned = _pins.get(key)
        if pinned is None:
            if ident is not None:
                _pins[key] = ident
            return True
        if ident == pinned:
            _pin_warned.discard(key)
            return True
        if key not in _pin_warned:
            _pin_warned.add(key)
            _log.warning("%s directory %s is not the directory seen at startup (identity changed: it was "
                         "moved, replaced or removed); ignoring it and keeping the last good state. "
                         "Restart Blackwall if this was intentional.", what, key)
        return False


dir_pin_ok(CONFIG_PATH.parent)


# -- load / save -------------------------------------------------------------
def load() -> dict:
    """Return the current config, re-reading the file when it has changed."""
    if not dir_pin_ok(CONFIG_PATH.parent):
        with _lock:
            return _cache["data"] if _cache["data"] is not None else _closed()
    try:
        stamp = _stamp(CONFIG_PATH.stat())
    except FileNotFoundError:
        with _lock:
            if CONFIG_PATH.exists():     # the other process (engine or proxy) has just written it back
                return load()
            _unreadable_seen.clear()     # a file that could not be read is gone too: there is nothing to keep a copy of
            last = _cache["data"]
            if last is not None and not _cache.get("gone"):    # deleted or moved while Blackwall runs: that must not open the scope
                _cache["gone"] = True                          # said once, until the file is read or saved again
                _log.warning("the config file %s is gone; the settings in use are written back (to start with new ones, "
                             "delete it while Blackwall is not running)", CONFIG_PATH)
            data = last if last is not None else _seed()
            try:
                save(data)
            except OSError:
                pass
            return data
    except OSError as exc:
        return _unreadable(exc)

    with _lock:
        if _cache["mtime"] == stamp and _cache["data"] is not None:
            return _cache["data"]

    try:
        raw = json.loads(CONFIG_PATH.read_text("utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("not a JSON object")
        data = _normalize(_upgrade(raw))
    except Exception as exc:  # noqa: BLE001 - whatever is wrong with it, it must not open the scope
        return _unreadable(exc)

    if not dir_pin_ok(CONFIG_PATH.parent):       # replaced since the look above: what was read may be from the new one
        with _lock:
            return _cache["data"] if _cache["data"] is not None else _closed()
    with _lock:
        _cache["mtime"] = stamp
        _cache["data"] = data
        _cache["gone"] = False
        _unreadable_seen.clear()
    return data


def _stamp(st: os.stat_result) -> tuple:
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)


_unreadable_seen: set[str] = set()


def _unreadable(exc: Exception) -> dict:
    """The config to use while the file cannot be read: the last good one, else a closed one. Not cached, so the
    file counts again as soon as it can be read. Logged once per reason, as a warning: mitmproxy ends the proxy
    process on any error logged while it starts."""
    msg = f"{type(exc).__name__}: {exc}"
    with _lock:
        last, new = _cache["data"], msg not in _unreadable_seen
        _unreadable_seen.add(msg)
    if new:
        _log.warning("the config file %s could not be read (%s); %s", CONFIG_PATH, msg,
                     "the last good settings stay in use" if last is not None else
                     "nothing is in scope until it is repaired or the scope is saved again")
    return last if last is not None else _closed()


def update(change) -> dict:
    """``change(config) -> new config``, saved. Nothing else in this process saves in between, so two settings
    changed at the same time are both kept (``load`` + ``save`` by hand loses one of them)."""
    with _lock:
        return save(change(dict(load())))


def _keep_damaged() -> None:
    """Copy a config file that could not be read to ``<name>.damaged`` before a save replaces it: what it held may
    still be repaired by hand. Readable by the owner only (it can hold passwords). ``NotSaved`` when no copy can be
    kept. Caller holds ``_lock``."""
    path = Path(os.path.realpath(CONFIG_PATH))
    copy = path.with_name(path.name + ".damaged")
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    try:
        try:
            try:
                raw = path.read_bytes()
            except PermissionError:
                os.link(path, tmp)                   # the save puts a new file in its place; this name keeps the old one
            else:
                with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                    f.write(raw)
            os.replace(tmp, copy)                    # an older copy goes only once the new one is there
        finally:
            tmp.unlink(missing_ok=True)
    except OSError as exc:
        raise NotSaved(f"the config file {path} could not be read and no copy of it could be kept ({exc}); not "
                       "saved: repair it, fix its permissions or move it away") from exc
    _log.warning("the config file that could not be read was kept as %s", copy)


def _write(text: str) -> tuple:
    """Replace the config file in one step (a reader, or a crash, sees the old file or the new one, never a part)
    and return its stamp. A symlink stays one: the file it leads to is replaced. Caller holds ``_lock``."""
    path = Path(os.path.realpath(CONFIG_PATH))
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    try:
        try:
            with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
                if path.exists():                    # it can hold tokens and a proxy password: the owner's only
                    mode = stat.S_IMODE(path.stat().st_mode) & 0o700
                    os.chmod(tmp, mode if mode & stat.S_IRUSR else 0o600)      # never a file its owner cannot read
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
                stamp = _stamp(os.fstat(f.fileno()))
            os.replace(tmp, path)
            return stamp
        finally:
            tmp.unlink(missing_ok=True)
    except OSError as exc:
        # a file that can be written but not replaced: mounted on its own into a container, or in a read-only directory
        if exc.errno not in (errno.EBUSY, errno.EACCES, errno.EPERM, errno.EROFS):
            raise
    path.write_text(text, "utf-8")
    paths.make_private(path)
    return _stamp(path.stat())


def save(data: dict) -> dict:
    """Write the config (normalized) and refresh the cache. ``NotSaved`` for the closed placeholder: only a config
    with a scope decision of its own (a host, or the scope turned off) replaces a file that could not be read."""
    data = _normalize(data)
    if is_placeholder(data):
        raise NotSaved(f"the config file {CONFIG_PATH} could not be read, so nothing is saved over it: repair it, or "
                       "list a host in the scope and save the scope first")
    if not dir_pin_ok(CONFIG_PATH.parent):
        raise OSError(f"config directory {CONFIG_PATH.parent} changed identity since startup; not writing")
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    dir_pin_ok(CONFIG_PATH.parent)                    # first sight of a directory we just created
    text = json.dumps(data, indent=2, ensure_ascii=False)
    with _lock:
        if _unreadable_seen and CONFIG_PATH.exists():
            _keep_damaged()
        _cache["mtime"] = _write(text)
        _cache["data"] = data
        _cache["gone"] = False
        _unreadable_seen.clear()
    return data


# -- scope -------------------------------------------------------------------
class OutOfScope(Exception):
    """Raised when an outgoing request targets a host outside the scope."""


def enforce_scope(host: str, data: dict | None = None) -> None:
    """Single scope gate for every send path (proxy, Repeater, Intruder, Raw, Race, WS)."""
    if not host_in_scope(host, data):
        raise OutOfScope(f"{BLOCKED_REASON}: {host}{out_of_scope_note(host, data)}")


def scope_defined(data: dict | None = None) -> bool:
    """True if scope is on and lists at least one host."""
    data = data if data is not None else load()
    return bool(data.get("scope_enabled") and data.get("allowed_hosts"))


def bare_host(host: str) -> str:
    """Host without port, brackets or trailing dot, in its one canonical spelling (``canon_host``). ``""`` when
    ``host`` is not ``host[:digits]``, ``[IPv6][:digits]`` or a bare IPv6 literal (``x.test:evil``,
    ``[name]``, ``[::1]junk``, ``a:1:b.test``): it names no host."""
    h = (host or "").strip().lower()
    if h.startswith("["):                       # [::1]:8080 - only an IPv6 literal goes in brackets
        inner, close, port = h[1:].partition("]")
        if not close or ":" not in inner or (port and not (port[:1] == ":" and _PORT.fullmatch(port[1:]))):
            return ""
        h = inner
    elif h.count(":") == 1:                     # host:port (bare IPv6 keeps its colons); the port is digits
        h, _, port = h.partition(":")
        if not _PORT.fullmatch(port):
            return ""
    return canon_host(h)


def host_in_strict_scope(host: str, data: dict | None = None) -> bool:
    """Fail-closed variant of ``host_in_scope``: with no scope defined nothing is in scope.

    Used by the tools that send attack traffic (the active scanner)."""
    data = data if data is not None else load()
    if not scope_defined(data):
        return False
    h = bare_host(host)
    return bool(h) and host_in_scope(h, data)


def agent_listener_port() -> int | None:
    """AGENT_PROXY_PORT when set and valid (the proxy process gets it from ``launch``)."""
    raw = os.environ.get("AGENT_PROXY_PORT", "").strip()
    return int(raw) if raw.isdigit() and 1 <= int(raw) <= 65535 else None


def agent_proxy_port(proxy_port: int | None = None) -> int:
    """Port of the proxy listener reserved for the agent browser (env AGENT_PROXY_PORT, default
    proxy port + 1). The addon treats every flow that arrives on it as agent traffic."""
    port = agent_listener_port()
    if port:
        return port
    base = proxy_port if proxy_port is not None else int(os.environ.get("PROXY_PORT", "8080") or 8080)
    return base + 1


def is_loopback_host(host: str) -> bool:
    """localhost, *.localhost, 127.0.0.0/8, ::1, 0.0.0.0 (any spelling of them)."""
    h = bare_host(host)
    if not h:
        return False
    if h == "localhost" or h.endswith(".localhost"):
        return True
    from blackwall import netguard
    ip = netguard.parse_ip(h)       # also 2130706433 / 0x7f.1 / 0177.0.0.1 / ::ffff:127.0.0.1
    return ip is not None and (ip.is_loopback or ip.is_unspecified)


def listen_host() -> str:
    """The ONE address or name given with ``--listen-host`` (BLACKWALL_LISTEN_HOST), as a browser writes it; "" for
    "every interface" in any spelling: that names no host, and the UI's host allow-list must not grow by it."""
    from blackwall import netguard
    h = bare_host(os.environ.get("BLACKWALL_LISTEN_HOST", ""))
    ip = netguard.parse_ip(h) if h else None
    if ip is None:
        return h
    return "" if ip.is_unspecified else str(ip)


def ui_hosts() -> list[str]:
    """Host names Blackwall's own UI/API is reachable under besides loopback: BLACKWALL_UI_HOSTS and ``listen_host``.
    The UI answers to them, and everything that keeps an agent away from the UI refuses them. The default listen host,
    127.0.0.1, is not one of them: a practice app may run there next to the UI, which its own ports tell apart."""
    named = [bare_host(h) for h in os.environ.get("BLACKWALL_UI_HOSTS", "").split(",") if h.strip()]
    return named + [h for h in [listen_host()] if h and h not in ("127.0.0.1", "::1", "localhost")]


def agent_block_reason(host: str, data: dict | None = None) -> str | None:
    """Why a request made by the agent browser must not leave: loopback / Blackwall's own UI
    are never reachable from it, and it needs a STRICT scope (nothing in scope when scope is
    off or empty), so out-of-scope third parties (captcha, SSO, CDNs) are blocked as well.
    None = allowed."""
    h = bare_host(host)
    if is_loopback_host(h) or h in ui_hosts():
        return "agent browser may not reach loopback or Blackwall's own UI"
    if not host_in_strict_scope(h, data):
        return "agent browser needs a defined scope and the host in it"
    from blackwall import netguard
    ip = netguard.parse_ip(h)          # a private / link-local / metadata IP must be listed as an IP, not matched by a glob
    if ip is not None and netguard.blocked_reason(ip, data if data is not None else load()):
        return "agent browser may not reach internal addresses (list the IP in the scope to allow it)"
    return None


def cage_tunnel_allowed(host: str, port: int | str = 443, data: dict | None = None) -> bool:
    """May the agent listener open an uninspected CONNECT tunnel to host:port (``cage_allow_hosts``)?
    Never for loopback / Blackwall's own UI, nor for the model API, whatever is listed (settings saved by an
    older version still name it). Says nothing about scope: these hosts stay out of it."""
    data = data if data is not None else load()
    h = bare_host(host)
    if not h or is_loopback_host(h) or h in ui_hosts() or UNREADABLE_HOST in (data.get("allowed_hosts") or ()):
        return False
    if is_model_api_host(h):
        return False
    port = int(port)
    for entry in data.get("cage_allow_hosts") or ():
        e_host, _, e_port = entry.rpartition(":")
        if not e_port.isdigit():
            e_host, e_port = entry, "443"
        if int(e_port) == port and host_matches(h, e_host):
            return True
    return False


def _is_glob(entry: str) -> bool:
    """A pattern with ``*`` somewhere other than a leading ``*.`` (``*test*.example.com``)."""
    return "*" in (entry[2:] if entry.startswith("*.") else entry)


def host_matches(host: str, entry: str, unicode_names: bool = False) -> bool:
    """One scope entry: exact host, ``*.domain`` (subdomains + apex), an IP network, or a
    glob with ``*`` anywhere (``*test*.example.com``, ``*api-v3*.example.*``) — programs
    use those for out-of-scope host families; ``*`` there also matches dots."""
    if entry == host:
        return True
    if not entry.isascii() and (unicode_names or _is_glob(entry)):
        # an entry canon_entry could not encode (a Unicode glob; for an EXCLUSION also a name the two IDNA
        # standards spell differently): match the host's Unicode spelling
        host = _unicode_host(host, unicode_names)
        if unicode_names:
            host, entry = _loose(host), _loose(entry)
        if entry == host:
            return True
    if _is_glob(entry):         # (a glob becomes a regex)
        return regexcost.cost(entry) <= regexcost.MAX_COST and fnmatch.fnmatchcase(host, entry)
    if entry.startswith("*."):
        suffix = entry[1:]                    # ".example.com"
        return host == suffix[1:] or host.endswith(suffix)
    if "/" in entry:
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return False
    return False


def _spelled(text: str, ascii_chars: str) -> bool:
    """Can a scope entry hold these characters: the given ASCII ones, and of the others all but spaces, control
    characters, dashes and the ideographic full stop? (``\\w`` alone would refuse the vowel signs of Hindi or Thai.)"""
    import unicodedata
    return all(re.fullmatch(ascii_chars, ch) if ch.isascii() else ch in "\u200c\u200d" or
               (unicodedata.category(ch) not in ("Cc", "Cf", "Co", "Cs", "Pd", "Zl", "Zp", "Zs") and ch != "\u3002") for ch in text)


def scope_entry(text: str, exclusion: bool = False) -> str:
    """One scope entry a person names (exact host, ``*.domain``, IP network or glob), in the stored spelling.
    ValueError for a text that could never match a host (a URL, a port, two hosts), which a list would keep in vain.
    An ``exclusion`` may be a name the two IDNA standards spell differently: it blocks both (``host_matches``)."""
    e = canon_entry(text)
    if "/" in e:
        try:
            ipaddress.ip_network(e, strict=False)
            return e
        except ValueError:
            raise ValueError(text) from None
    if _is_glob(e):
        if regexcost.cost(e) <= regexcost.MAX_COST and _spelled(e, r"[\w.*?\[\]!-]"):
            return e
        raise ValueError(text)
    head, name = ("*.", e[2:]) if e.startswith("*.") else ("", e)
    c = canon_host(name)
    if not c:
        if exclusion and not name.isascii() and _spelled(name, r"[\w.-]") and all(name.split(".")):
            return e
        raise ValueError(text)
    # only digits: an address, or no host at all (10.0.0.1-20); a lone "-" is what is left of "10.0.0.1 - 10.0.0.20"
    if re.fullmatch(r"[\d.-]+|[_.-]+|\d+(\.\d+){3}-[^.]*", c):
        from blackwall import netguard
        if netguard.parse_ip(c) is None:
            raise ValueError(text)
    return head + c


def entry_covers(broad: str, entry: str) -> bool:
    """Does the scope entry ``broad`` match everything ``entry`` can match? False when it is not certain."""
    if broad == entry:
        return True
    if "/" in entry:
        try:
            a, b = ipaddress.ip_network(entry, strict=False), ipaddress.ip_network(broad, strict=False)
            return a.version == b.version and a.subnet_of(b)
        except ValueError:
            return False
    if _is_glob(entry):
        return False
    if entry.startswith("*."):
        return all(host_matches(h, broad, unicode_names=True) for h in (entry[2:], "any-name." + entry[2:]))
    return host_matches(entry, broad, unicode_names=True)


def blocking_rule(entry: str, data: dict) -> str | None:
    """The exclusion that keeps an entry of (or for) the allow-list out of scope, else None. A pattern or network
    counts as kept out only when one exclusion covers all of it."""
    if "*" in entry or "/" in entry:
        return next((e for e in data.get("excluded_hosts") or () if entry_covers(e, entry)), None)
    # a host already listed by name may win over a pattern; one that is not listed does not
    allowed = data.get("allowed_hosts") or ()
    return excluded_by(entry, dict(data, scope_enabled=True, allowed_hosts=allowed if entry in allowed else ["*"]))


def excluded_by(host: str, data: dict | None = None) -> str | None:
    """The ``excluded_hosts`` entry that keeps this host out of scope (the first match), else None.
    Exclusions win over the allow-list — except that a host the program lists by name stays in scope
    under a pattern exclusion (e.g. tokenizertest.example.com vs *test*.example.com)."""
    data = data if data is not None else load()
    if not data.get("scope_enabled") or not data.get("allowed_hosts"):
        return None
    from blackwall import netguard
    host = canon_host(host)
    ip = netguard.parse_ip(host)                # 16843009 and ::ffff:1.1.1.1 are 1.1.1.1
    hits = [e for e in data.get("excluded_hosts") or () if host_matches(host, e, unicode_names=True)
            or (ip is not None and (host_matches(str(ip), e) or netguard.parse_ip(e) == ip))]
    if hits and not (host in data["allowed_hosts"] and all("*" in e for e in hits)):
        return hits[0]
    return None


def host_in_scope(host: str, data: dict | None = None) -> bool:
    """True if the host is in scope (or scope is disabled); exclusions win."""
    data = data if data is not None else load()
    if not data.get("scope_enabled") or not data.get("allowed_hosts"):
        return True
    host = canon_host(host)                     # "" when the spelling is ambiguous: in scope of nothing
    if not host or excluded_by(host, data) is not None:
        return False
    return any(host_matches(host, e) for e in data["allowed_hosts"])


def out_of_scope_note(host: str, data: dict | None = None) -> str:
    """`` (excluded by 'entry')`` when an exclusion is why the host is out of scope, else ''. Also says so when
    everything is out of scope because the config file could not be read."""
    if UNREADABLE_HOST in ((data if data is not None else load()).get("allowed_hosts") or ()):
        return " (Blackwall's config file could not be read; see its log and save the scope again)"
    e = excluded_by(host, data)
    return f" (excluded by '{e}')" if e else ""


# -- global headers ----------------------------------------------------------
def active_headers(data: dict | None = None) -> list[tuple[str, str]]:
    """Enabled (name, value) global headers."""
    data = data if data is not None else load()
    return [(h["name"], h["value"]) for h in data.get("global_headers", [])
            if h.get("enabled") and h.get("name")]


def apply_to_pairs(headers: list[tuple[str, str]], data: dict | None = None) -> list[tuple[str, str]]:
    """Return `headers` with active global headers applied (same-name overwritten)."""
    active = active_headers(data)
    if not active:
        return list(headers)
    drop = {name.lower() for name, _ in active}
    out = [(k, v) for (k, v) in headers if k.lower() not in drop]
    out.extend(active)
    return out


def inject_into_raw_text(text: str, data: dict | None = None, mode: str = "crlf") -> str:
    """Insert active global headers into an HTTP request's header block (text).

    Overwrites same-named headers in the first (request-line) block. Preserves the
    body and the original line ending. Best-effort: returns the text unchanged if
    it has no recognizable header block.

    ``mode="escape"`` (Raw tool): line breaks are written as ``\\r\\n`` escapes and
    real newlines are ignored, so the header goes in before the first escaped blank
    line; with no escaped header end the text is left untouched — appending would put
    the header into the body and break smuggling payloads.
    """
    active = active_headers(data)
    if not active or not text.strip():
        return text
    if mode == "escape":
        return _inject_escaped(text, active)
    # Blank lines in front (a paste artifact): the senders skip them, Raw sends them; the header goes in either way.
    rest = text.lstrip("\r\n")
    if len(rest) < len(text):
        return text[:len(text) - len(rest)] + inject_into_raw_text(rest, data, mode)
    # The line ending of the head: a body may have another one (CRLF in a body under an LF head).
    eol = "\r\n" if text.partition("\n")[0].endswith("\r") else "\n"
    lines = text.split(eol)
    if len(lines) < 1 or not lines[0].strip():
        return text
    # Header block ends at the first empty line.
    try:
        blank = next(i for i, ln in enumerate(lines) if ln in ("", "\r"))
    except StopIteration:
        blank = len(lines)
    drop = {name.lower() for name, _ in active}
    kept = [ln for ln in lines[1:blank]
            if ":" not in ln or ln.split(":", 1)[0].strip().lower() not in drop]
    injected = [f"{name}: {value}" for name, value in active]
    new_lines = [lines[0]] + kept + injected + lines[blank:]
    return eol.join(new_lines)


def _inject_escaped(text: str, active: list[tuple[str, str]]) -> str:
    """inject_into_raw_text for Raw's escape syntax (``\\r\\n`` typed as text)."""
    flat = text.replace("\r", "").replace("\n", "")          # real newlines are ignored there
    start = re.match(r"(?:\\r|\\n)*", flat).end()            # blank lines in front of the request line
    for end in ("\\r\\n\\r\\n", "\\n\\n"):
        i = flat.find(end, start)
        if i != -1:
            eol = end[: len(end) // 2]
            esc = lambda v: v.replace("\\", "\\\\")
            added = "".join(f"{eol}{esc(n)}: {esc(v)}" for n, v in active)
            return flat[:i] + added + flat[i:]
    return text

