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
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from typing import Any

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
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)          # scheme
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    s = s.rsplit("@", 1)[-1]                              # user@host
    if s.startswith("[") and "]" in s:                    # [v6]:port
        s = s[1:s.index("]")]
    elif s.count(":") == 1:
        s = s.split(":", 1)[0]                            # host:port
    s = s.rstrip(".")
    try:
        return str(ipaddress.ip_address(s)), ""
    except ValueError:
        pass
    if s.startswith("*") and not s.startswith("*."):      # "*example.com" style
        s = "*." + s.lstrip("*").lstrip(".")
    if "*" in s[2:] or s.endswith(".*"):
        return None, "wildcard in the middle or the TLD (e.g. example.*) cannot be a host pattern; add the hosts you test"
    if not _HOST_RE.fullmatch(s) or "." not in s.lstrip("*."):
        return None, "not a host name"
    return s, ""


_GLOB_RE = re.compile(r"^[a-z0-9*_.-]+$")


def to_glob(identifier: str) -> str | None:
    """An exclusion pattern with ``*`` anywhere (``*test*.example.com``), or None."""
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", identifier.strip().lower())
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].rstrip(".")
    if "*" not in s or not _GLOB_RE.fullmatch(s) or "." not in s or not s.strip("*."):
        return None
    return s


def _truthy(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("true", "1", "yes", "y")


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
        out = line[0] in "-!"
        for ident in re.split(r"[\s,]+", line.lstrip("-! ").strip()):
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
    for r in rows:
        ident = r["identifier"].strip()
        if r["type"] not in WEB_TYPES:
            skipped.append({"identifier": ident, "type": r["type"], "reason": "not a web asset"})
            continue
        pat, why = to_pattern(ident)
        if pat is None and not r["eligible"]:
            pat = to_glob(ident)             # out-of-scope host families: *test*.example.com
        if pat is None:
            skipped.append({"identifier": ident, "type": r["type"], "reason": why})
            continue
        dest = allowed if r["eligible"] else excluded
        if pat not in dest:
            dest.append(pat)
        if r["instruction"]:
            notes.append({"identifier": ident, "instruction": r["instruction"]})
    # an excluded exact host under an allowed wildcard is the normal case; an
    # identical entry on both sides means "out of scope" wins.
    allowed = [a for a in allowed if a not in excluded]
    rates = [r for n in notes for r in [suggested_rps(n["instruction"])] if r]
    return {"format": fmt, "allowed": allowed, "excluded": excluded, "skipped": skipped, "instructions": notes,
            "suggested_rps": min(rates) if rates else None}


_RATE_RE = re.compile(
    r"(\d+(?:[.,]\d+)?)\s*(?:requests?|reqs?|r)\s*(?:/|per|a|an|each)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes)\b"
    r"|(\d+(?:[.,]\d+)?)\s*(rps|rpm)\b", re.I)


def suggested_rps(text: str) -> float | None:
    """The request rate a program note asks for (``5 requests per second``, ``300 req/min``, ``10 rps``)."""
    best = None
    for m in _RATE_RE.finditer(text or ""):
        n = float((m.group(1) or m.group(3)).replace(",", "."))
        unit = (m.group(2) or m.group(4)).lower()
        rps = n / 60.0 if unit.startswith(("m", "rpm")) and unit != "rps" else n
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
