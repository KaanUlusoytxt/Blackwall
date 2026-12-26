"""Network settings of the proxy (Burp "Network" / "Proxy listeners" / "TLS").

Stored in the runtime config (``config["network"]``) and applied by the proxy
addon while it runs (mitmproxy rebuilds its listeners when ``mode`` changes):

* upstream proxy (``http://host:port``) with optional ``user:pass`` (sent to that proxy only, see mitmfix);
* client TLS certificate (PEM file, or a directory of ``<host>.pem`` files);
* reverse listeners — a fixed target on an extra local port, for clients that
  cannot be configured to use a proxy (``https://api.target.com@8081``); they use the upstream proxy too;
* TLS pass-through — hosts whose TLS is not intercepted (certificate pinning; also the way to
  let the agent browser reach captcha / SSO third parties). It covers HTTPS tunnels (CONNECT):
  a tunnelled host is never seen by the addon (no scope check, headers, History or match/replace).
  The tools do not use it: they follow scope. Entries reaching loopback / the UI are not applied
  while the agent listener runs. On the agent listener a pass-through host is tunnelled only as a
  checked tunnel (TLS whose SNI is the CONNECT host, never an IP literal), see ``passthrough_tunnel_allowed``;
* verify upstream TLS certificates or not.
"""
from __future__ import annotations

import logging
import os
import re
import ssl
from typing import Optional
from urllib.parse import quote

from blackwall import regexcost

_UPSTREAM = re.compile(r"^(https?)://([A-Za-z0-9.\-\[\]:]+):(\d{1,5})/?$")
_REVERSE = re.compile(r"^(https?)://([A-Za-z0-9.\-]+(?::\d{1,5})?)@(\d{1,5})$")


def _list(value) -> list[str]:
    if isinstance(value, str):
        value = value.replace(",", " ").split()
    return [str(v).strip() for v in value or [] if str(v).strip()]


_REGEX_CHARS = re.compile(r"[\\^$()|+?\[\]]")      # a pass-through entry with one of these is a regex, not a host


class SettingsError(ValueError):
    """Settings that cannot be used; ``tr`` is the text in Turkish."""

    def __init__(self, errors: list[tuple[str, str]]) -> None:
        super().__init__("; ".join(en for en, _ in errors))
        self.tr = "; ".join(tr for _, tr in errors)


def _port_ok(port: Optional[str]) -> bool:
    return port is None or 1 <= int(port) <= 65535


def _upstream_ok(upstream: str) -> bool:
    m = _UPSTREAM.fullmatch(upstream)
    return bool(m) and _port_ok(m.group(3))


def _reverse_ok(entry: str) -> bool:
    m = _REVERSE.fullmatch(entry)
    return bool(m) and _port_ok(m.group(3)) and _port_ok(m.group(2).partition(":")[2] or None)


def _cert_error(path: str) -> Optional[str]:
    """None when mitmproxy can use this client certificate; else why not ("" for what OpenSSL refuses). With a file it
    cannot use, EVERY upstream TLS connection fails."""
    try:
        if os.path.isdir(path):             # it reads <host>.pem only, for that host
            bad = [n for n in sorted(os.listdir(path)) if n.endswith(".pem") and _cert_error(os.path.join(path, n)) is not None]
            if bad:
                logging.getLogger("blackwall.netcfg").warning(
                    "client certificates in %s without a usable certificate and unencrypted key: %s", path, ", ".join(bad))
            return None
        if not os.path.isfile(path):
            return "not a regular file"
        # the password: without one OpenSSL would ask for it on the terminal and wait
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(path, password=lambda: "-")
        return None
    except (ssl.SSLError, ValueError):
        return ""
    except OSError as exc:
        return exc.strerror or type(exc).__name__


def normalize_settings(data, strict: bool = False) -> dict:
    data = data if isinstance(data, dict) else {}
    out = {
        "upstream": str(data.get("upstream") or "").strip(),
        "upstream_auth": str(data.get("upstream_auth") or "").strip(),
        "client_cert": str(data.get("client_cert") or "").strip(),
        "reverse": _list(data.get("reverse")),
        # a regex stays as typed: \D in lower case means the opposite (matching ignores case anyway)
        "passthrough": [h if _REGEX_CHARS.search(h) else h.lower() for h in _list(data.get("passthrough"))],
        "verify_upstream_tls": bool(data.get("verify_upstream_tls", True)),
    }
    errors = []
    if out["upstream"] and not _upstream_ok(out["upstream"]):
        errors.append(("upstream must look like http://host:port (port 1-65535)",
                       "üst proxy http://host:port biçiminde olmalı (port 1-65535)"))
    if out["upstream_auth"] and ":" not in out["upstream_auth"]:
        errors.append(("upstream auth must be user:password", "üst proxy kimliği kullanıcı:parola biçiminde olmalı"))
    if out["client_cert"] and not os.path.exists(os.path.expanduser(out["client_cert"])):
        errors.append((f"client certificate not found: {out['client_cert']}",
                       f"istemci sertifikası bulunamadı: {out['client_cert']}"))
    elif out["client_cert"] and strict:      # only on a save: the proxy process reads the same settings elsewhere
        out["client_cert"] = os.path.abspath(os.path.expanduser(out["client_cert"]))
        why = _cert_error(out["client_cert"])
        if why is not None:
            shown = out["client_cert"] + (f" ({why})" if why else "")
            errors.append((f"client certificate cannot be used: {shown}; the PEM file must hold "
                           "the certificate and its private key, without a password",
                           f"istemci sertifikası kullanılamıyor: {shown}; PEM dosyasında "
                           "sertifika ve parolasız özel anahtarı birlikte bulunmalı"))
    errors += [(f"reverse listener must look like https://target.com@8081 (ports 1-65535): {r}",
                f"ters dinleyici https://hedef.com@8081 biçiminde olmalı (portlar 1-65535): {r}")
               for r in out["reverse"] if not _reverse_ok(r)]
    bad = [h for h in out["passthrough"] if not _compiles(h)]
    errors += [(f"invalid pass-through pattern: {h}", f"geçersiz TLS geçiş deseni: {h}") for h in bad]
    if errors:
        if strict:
            raise SettingsError(errors)
        # a port no proxy can have stays: without the upstream the tools would go straight to the target
        if out["upstream"] and not _UPSTREAM.fullmatch(out["upstream"]):
            out["upstream"] = ""
        out["reverse"] = [r for r in out["reverse"] if _reverse_ok(r)]
        if bad:     # one broken entry must not keep the proxy from applying the rest (the upstream!)
            logging.getLogger("blackwall.netcfg").warning("ignoring invalid pass-through pattern(s): %s", ", ".join(bad))
            out["passthrough"] = [h for h in out["passthrough"] if h not in bad]
    return out


def _compiles(entry: str) -> bool:
    try:
        regexcost.compile(host_pattern(entry), re.IGNORECASE)
        return True
    except re.error:
        return False


def host_pattern(h: str) -> str:
    """'example.com' / '*.example.com' -> ignore_hosts regex; anything with regex chars is kept."""
    if _REGEX_CHARS.search(h):
        return h
    h = h[2:] if h.startswith("*.") else h
    return r"^(.+\.)?" + re.escape(h) + r"(:\d+)?$"


def reaches_loopback(entry: str) -> bool:
    """Would this pass-through entry also tunnel loopback / Blackwall's own UI (localhost, 127.x,
    ::1, BLACKWALL_UI_HOSTS, or a regex broad enough to match them)? mitmproxy applies
    ``ignore_hosts`` to every listener and a tunnelled connection never reaches the addon, so
    such an entry would let the agent browser out to the UI."""
    from blackwall import config
    rex = re.compile(host_pattern(entry), re.IGNORECASE)
    samples = ["127.0.0.1", "127.1.2.3", "localhost", "x.localhost", "::1", "[::1]", "0.0.0.0",
               "::ffff:127.0.0.1", *config.ui_hosts()]
    return any(rex.search(f"{h}:{p}") for h in samples for p in (80, 443, 8000))


# Ports the agent listener tunnels for ``network.passthrough`` (entries carry no port; same default
# as ``cage_allow_hosts``).
AGENT_PASSTHROUGH_PORTS = (443,)
_PLAIN_ENTRY = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")


def passthrough_tunnel_allowed(host: str, port: int | str, settings: dict) -> bool:
    """May the agent listener open an inspected-at-the-edge tunnel (TLS + matching SNI only, see
    ``BlackwallAddon.next_layer``) to host:port because of the pass-through list? Same pattern
    meaning as the ``ignore_hosts`` option. Only named hosts: never loopback / the UI, never an IP
    literal (it has no SNI to check), never the model API (``config.is_model_api_host``), and entries that
    reach loopback are not applied here either.
    Only plain ``host`` / ``*.host`` entries and only ``AGENT_PASSTHROUGH_PORTS`` count here; regex
    entries stay a main-listener feature."""
    from blackwall import config, netguard
    h = config.bare_host(host)
    if not h or config.is_loopback_host(h) or h in config.ui_hosts() or netguard.parse_ip(h) is not None:
        return False
    if config.is_model_api_host(h):
        return False
    if int(port) not in AGENT_PASSTHROUGH_PORTS:
        return False
    target = f"{h}:{int(port)}"
    for entry in settings.get("passthrough") or ():
        if not _PLAIN_ENTRY.fullmatch(entry) or netguard.parse_ip(entry) is not None or reaches_loopback(entry):
            continue
        if re.search(host_pattern(entry), target, re.IGNORECASE):
            return True
    return False


def mitm_options(settings: dict, agent_port: Optional[int] = None) -> dict:
    """mitmproxy option values for these settings. ``agent_port`` adds the agent browser's own
    listener (same upstream), which the addon recognises by its port and contains. With that
    listener present, pass-through entries that would reach loopback / the UI are not applied."""
    main = f"upstream:{settings['upstream']}" if settings["upstream"] else "regular"
    modes = [main]
    if agent_port:
        modes.append(f"upstream:{settings['upstream']}@{agent_port}" if settings["upstream"]
                     else f"regular@{agent_port}")
    for r in settings["reverse"]:
        m = _REVERSE.fullmatch(r)
        if m:
            modes.append(f"reverse:{m.group(1)}://{m.group(2)}@{m.group(3)}")
    # a certificate file that is away (an unplugged disk) is not used, but its path stays in the settings: the next save
    # of anything would write them without it
    cert = os.path.expanduser(settings["client_cert"]) if settings["client_cert"] else None
    return {
        "mode": modes,
        # Never dial the target before the addon has judged the request: the default ("eager")
        # connects at CONNECT/TLS time, i.e. even a blocked out-of-scope or loopback host would
        # get a TCP connection and a TLS ClientHello.
        "connection_strategy": "lazy",
        "upstream_auth": settings["upstream_auth"] or None,
        "client_certs": cert if cert and os.path.exists(cert) else None,
        "ignore_hosts": [host_pattern(h) for h in settings["passthrough"]
                         if not (agent_port and reaches_loopback(h))],
        "ssl_insecure": not settings["verify_upstream_tls"],
    }


def apply_env(settings: dict) -> None:
    """Route the web process's tool traffic (Repeater, Intruder, scanner, crawler, ...)
    through the same upstream proxy: httpx reads these variables for new clients.
    Raw/Race write to sockets directly and are not routed."""
    up = settings.get("upstream") or ""
    if up:
        if settings.get("upstream_auth"):
            # percent-encoded: a '/', '#', '@' or '%' in the password must not break the URL, and httpx
            # decodes it back, so the tools send the same Proxy-Authorization as the engine (raw value)
            scheme, rest = up.split("://", 1)
            user, _, password = settings["upstream_auth"].partition(":")
            up = f"{scheme}://{quote(user, safe='')}:{quote(password, safe='')}@{rest}"
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            os.environ[k] = up
        for k in ("ALL_PROXY", "all_proxy"):
            os.environ.pop(k, None)
        # Everything the tools send goes upstream, localhost targets included (as in Burp).
        for k in ("NO_PROXY", "no_proxy"):
            os.environ.pop(k, None)
    else:
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            os.environ.pop(k, None)
