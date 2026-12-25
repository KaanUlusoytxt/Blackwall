"""Import a bug bounty program's scope into Blackwall's allow-list / exclusions.

Accepted input (detected from the text):

* HackerOne's scope CSV (program page → Scope → *Download CSV*): columns
  ``identifier, asset_type, instruction, eligible_for_bounty,
  eligible_for_submission, …``;
* HackerOne API JSON (``/v1/hackers/programs/{handle}/structured_scopes``, or a
  list of such objects) with ``attributes.asset_identifier`` / ``asset_type`` /
  ``eligible_for_submission``;
* plain text: one asset per line; a line starting with ``-`` or ``!`` is out of
  scope, ``#`` starts a comment.

Web assets become host patterns (``https://api.x.com/v1`` → ``api.x.com``,
``*.x.com``, ``10.0.0.0/24``). Assets that are not eligible for submission go to
the exclusions. Mobile apps, source code, hardware, TLD wildcards (``x.*``) and
the like cannot be expressed as a host and are listed as skipped, with why.
An IP range (``10.0.0.1-10.0.0.20``) becomes IP networks. An out-of-scope URL
with a path excludes its whole host (``paths`` in the result says so): the
scope knows hosts only.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from typing import Any

from blackwall import config

WEB_TYPES = {"URL", "WILDCARD", "DOMAIN", "IP_ADDRESS", "CIDR", "API", "OTHER", ""}
_HOST_RE = re.compile(r"^(\*\.)?([a-z0-9_-]+\.)*[a-z0-9_-]+$")


def to_pattern(identifier: str) -> tuple[str | None, str]:
    """(host pattern or None, reason when None) for one scope identifier."""
    s = identifier.strip().lower()
    if not s:
        return None, "empty"
    try:                                       # IP network or address
        net = ipaddress.ip_network(s, strict=False)
        return (str(net.network_address) if net.num_addresses == 1 else str(net)), ""
    except ValueError:
        pass
    if re.fullmatch(r"([\d.]+|[0-9a-f.]*:[0-9a-f.]*:[0-9a-f:.]*)/\d+", s):     # 10.0.0.0/33 is not the host 10.0.0.0
        return None, "not a valid IP network"
    s = config.host_part(s)
    try:
        return str(ipaddress.ip_address(s)), ""
    except ValueError:
        pass
    if s.startswith("*") and not s.startswith("*."):      # "*example.com" style
        s = "*." + s.lstrip("*").lstrip(".")
    if "*" in s[2:] or s.endswith(".*") or s.startswith(("*.-", "*._")):       # "*-staging.x.com" is no "*.domain"
        return None, "wildcard in the middle or the TLD (e.g. example.*) cannot be a host pattern; add the hosts you test"
    if not s.isascii():
        s = config.canon_entry(s)
        if not s.isascii():
            return None, "a non-ASCII name without one clear xn-- spelling"
    if not _HOST_RE.fullmatch(s) or "." not in s.lstrip("*."):
        return None, "not a host name"
    try:
        return config.scope_entry(s), ""
    except ValueError:
        return None, "not a valid IP address or range"


def to_glob(identifier: str) -> str | None:
    """An exclusion pattern with ``*`` anywhere (``*test*.example.com``), or None."""
    try:
        s = config.scope_entry(re.sub(r"\*+", "*", config.host_part(identifier)), exclusion=True)
    except ValueError:
        return None
    return s if "*" in s and "." in s and s.strip("*.") else None


def _patterns(ident: str, eligible: bool) -> tuple[list[str], str]:
    """(scope entries, reason when there is none) for one identifier."""
    try:
        nets = config.ip_range(ident)
    except ValueError:
        return [], "not a valid IP range"
    if nets:
        return nets, ""
    # out-of-scope host families (*test*.example.com, *-staging.example.com) are kept as they are written
    glob = None if eligible else to_glob(ident)
    if glob and not glob.startswith("*."):
        return [glob], ""
    pat, why = to_pattern(ident)
    host = config.host_part(ident)
    if pat is None and not eligible and not glob and not host.isascii() and "." in host:
        try:
            glob = config.scope_entry(host, exclusion=True)
        except ValueError:
            pass
    pat = pat or glob
    return ([pat], "") if pat else ([], why)


def _has_path(ident: str) -> bool:
    try:
        ipaddress.ip_network(ident, strict=False)
        return False
    except ValueError:
        return bool(re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", ident).partition("/")[2].strip("/*"))


_SPACED_RANGE = re.compile(r"(\d+(?:\.\d+){3})\s*[-\u2013]\s*(\d+(?:\.\d+){3}(?=[\s,]|$)|\d{1,3}(?=[\s,]|$))")


def _join_range(m: re.Match, out: bool) -> str:
    """``10.0.0.1 - 10.0.0.20`` / ``10.0.0.1 - 20`` as one asset. What may be a remark (``10.0.0.5 - 2 servers``) is not
    joined; where it could be either (``10.0.0.5 - 24 servers``) the range counts for an exclusion only."""
    joined = f"{m[1]}-{m[2]}"
    if "." not in m[2]:
        if not out and re.match(r"\s*[^\s,]", m.string[m.end():]):
            return m[0]
        try:
            config.ip_range(joined)
        except ValueError:                 # lower than the first address, or no octet
            return m[0]
    return joined


def _truthy(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("true", "1", "yes", "y")


# What marks a line as out of scope. An editor, a chat or a web page turns the "-" at its start into another dash.
_OUT = "-!\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe58\ufe63\uff0d"


def _rows(text: str) -> tuple[str, list[dict]]:
    """Detect the format; rows of {identifier, type, eligible, instruction}."""
    t = text.strip().lstrip("﻿")
    if t[:1] in ("{", "["):
        data = json.loads(t)
        items = data.get("data", data.get("relationships", {}).get("structured_scopes", {}).get("data", [])) \
            if isinstance(data, dict) else data
        rows = []
        for it in items or []:
            a = it.get("attributes", it) if isinstance(it, dict) else {}
            rows.append({"identifier": str(a.get("asset_identifier") or a.get("identifier") or ""),
                         "type": str(a.get("asset_type") or "").upper(),
                         "eligible": _truthy(a.get("eligible_for_submission", True)),
                         "instruction": str(a.get("instruction") or "")})
        return "hackerone-json", rows
    first = t.splitlines()[0].lower() if t else ""
    if "identifier" in first and "asset_type" in first:
        rows = []
        for r in csv.DictReader(io.StringIO(t)):
            r = {(k or "").strip().lower(): (v or "") for k, v in r.items()}
            rows.append({"identifier": r.get("identifier", ""), "type": r.get("asset_type", "").strip().upper(),
                         "eligible": _truthy(r.get("eligible_for_submission", "true")),
                         "instruction": r.get("instruction", "").strip()})
        return "hackerone-csv", rows
    rows = []
    for line in t.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        out = line[0] in _OUT
        line = _SPACED_RANGE.sub(lambda m, out=out: _join_range(m, out), line)
        for ident in re.split(r"[\s,]+", line.lstrip(_OUT + " \t").strip()):
            if ident:
                rows.append({"identifier": ident, "type": "", "eligible": not out, "instruction": ""})
    return "text", rows


def parse(text: str) -> dict:
    """Parse a scope; returns allowed / excluded patterns, skipped assets and instructions."""
    fmt, rows = _rows(text)
    allowed: list[str] = []
    excluded: list[str] = []
    skipped: list[dict] = []
    notes: list[dict] = []
    paths: list[dict] = []
    for r in rows:
        ident = r["identifier"].strip()
        if r["type"] not in WEB_TYPES:
            skipped.append({"identifier": ident, "type": r["type"], "reason": "not a web asset"})
            continue
        pats, why = _patterns(ident, r["eligible"])
        if not pats:
            skipped.append({"identifier": ident, "type": r["type"], "reason": why})
            continue
        dest = allowed if r["eligible"] else excluded
        dest += [p for p in pats if p not in dest]
        if not r["eligible"] and _has_path(ident):
            paths.append({"identifier": ident, "host": pats[0]})
        if r["instruction"]:
            notes.append({"identifier": ident, "instruction": r["instruction"]})
    # an excluded exact host under an allowed wildcard is the normal case; an
    # identical entry on both sides means "out of scope" wins.
    cancelled = [a for a in allowed if a in excluded]
    allowed = [a for a in allowed if a not in excluded]
    rates = [r for n in notes for r in [suggested_rps(n["instruction"])] if r]
    return {"format": fmt, "allowed": allowed, "excluded": excluded, "skipped": skipped, "instructions": notes,
            "cancelled": cancelled, "paths": paths,
            "suggested_rps": min(rates) if rates else None}


_NUM = r"(?<!\d)(?<!\d[.,])(\d{1,3}(?:[.,]\d{3})+(?!\d)|\d+(?:[.,]\d+)?)"
_RATE_RE = re.compile(
    _NUM + r"\s*(?:requests?|reqs?|r)\s*(?:/|per|a|an|each)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes)\b"
    r"|" + _NUM + r"\s*(rps|rpm)\b", re.I)


def _number(text: str, per_minute: bool) -> float:
    """``1,000`` is a thousand, ``0,250`` and ``2,5`` are fractions. ``1.500`` is a thousand and a half only per minute:
    per second the slower reading (1.5) is taken."""
    seps = re.findall(r"[.,]", text)
    if len(seps) > 1 or (seps and re.fullmatch(r"[1-9]\d{0,2}[.,]\d{3}", text) and (seps[0] == "," or per_minute)):
        return float(re.sub(r"[.,]", "", text))
    return float(text.replace(",", "."))


def suggested_rps(text: str) -> float | None:
    """The request rate a program note asks for (``5 requests per second``, ``300 req/min``, ``10 rps``)."""
    best = None
    for m in _RATE_RE.finditer(text or ""):
        unit = (m.group(2) or m.group(4)).lower()
        per_minute = unit.startswith(("m", "rpm"))
        n = _number(m.group(1) or m.group(3), per_minute)
        rps = n / 60.0 if per_minute else n
        if rps > 0 and (best is None or rps < best):
            best = rps
    return round(best, 3) if best else None


def merge(cfg: dict, parsed: dict, replace: bool = False) -> dict:
    """Config with the parsed scope applied (and switched on)."""
    allowed = [] if replace else list(cfg.get("allowed_hosts") or [])
    excluded = [] if replace else list(cfg.get("excluded_hosts") or [])
    for h in parsed["allowed"]:
        if h not in allowed:
            allowed.append(h)
    for h in parsed["excluded"]:
        if h not in excluded:
            excluded.append(h)
    allowed = [a for a in allowed if a not in excluded]
    return dict(cfg, scope_enabled=bool(allowed) or bool(cfg.get("scope_enabled")),
                allowed_hosts=allowed, excluded_hosts=excluded)


def conflicts(before: dict, after: dict, parsed: dict, replace: bool = False) -> list[dict]:
    """[{host, rule}]: what the text lists as in scope, or the allow-list held until now, and an exclusion of the
    merged config (``after``) keeps out. A host excluded below an allowed wildcard is the normal case and not listed."""
    gone = [] if replace else [a for a in before.get("allowed_hosts") or () if a not in after["allowed_hosts"]]
    names = dict.fromkeys([*parsed["allowed"], *parsed["cancelled"], *gone])
    return [{"host": h, "rule": rule} for h in names if (rule := config.blocking_rule(h, after))]
