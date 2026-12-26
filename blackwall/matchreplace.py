"""Match & Replace (Burp "Proxy → Match and replace").

Rules rewrite proxied traffic automatically. Each rule::

    {"enabled": true, "type": "req_header", "match": "^User-Agent:.*$",
     "replace": "User-Agent: blackwall", "regex": true, "comment": ""}

Types:
  req_first_line / resp_first_line — the request line / status line
  req_header / resp_header         — applied to each header line ("Name: value").
                                     Empty match → the replacement is ADDED as a new
                                     header line; a line replaced by "" is REMOVED.
  req_body / resp_body             — the (decoded) body text

Literal rules match text exactly; regex rules use Python ``re`` and accept both
``\\1`` / ``\\g<1>`` and Burp-style ``$1`` back-references in the replacement.
Like Burp, the rules apply to proxy traffic only (Repeater/Intruder send exactly
what you wrote; use session rules there).

Regex rules run time limited (``payloads.regex_sub``): ``re`` holds the GIL, so a
catastrophic pattern would stall the proxy. A rule whose match times out (or whose
text is longer than ``payloads.REGEX_MAX_TEXT``), whose pattern is too costly to compile
(``regexcost``), or whose replacement is invalid, is not applied to that message, which is
logged and noted on its History row; the other rules still apply.
"""
from __future__ import annotations

import logging
import re
from typing import Optional

from blackwall import regexcost
from blackwall.intercept import encode_body
from blackwall.payloads import REGEX_MAX_TEXT, regex_sub

TYPES = ("req_first_line", "req_header", "req_body",
         "resp_first_line", "resp_header", "resp_body")

_DOLLAR = re.compile(r"\$(\d+)")
log = logging.getLogger(__name__)


class _NotApplied(Exception):
    """A regex rule gave up on a text (time limit or size): the rule is skipped for this message."""


class RuleError(ValueError):
    """A rule that cannot be saved; ``tr`` is the text in Turkish."""

    def __init__(self, en: str, tr: Optional[str] = None) -> None:
        super().__init__(en)
        self.tr = tr or en


def normalize_rules(value, strict: bool = False) -> list[dict]:
    """Clean a rule list. A bad regex or replacement raises RuleError with ``strict`` (API input). Else a rule with an
    invalid regex is dropped; one with an invalid replacement or a too costly regex stays, and ``apply`` skips it."""
    out = []
    spent = 0
    for r in value or []:
        if not isinstance(r, dict) or r.get("type") not in TYPES:
            continue
        rule = {
            "enabled": bool(r.get("enabled", True)),
            "type": r["type"],
            "match": str(r.get("match") or ""),
            "replace": str(r.get("replace") or ""),
            "regex": bool(r.get("regex", False)),
            "comment": str(r.get("comment") or ""),
        }
        if rule["regex"] and rule["match"]:
            # many costly rules in one file: what is over the limit in sum is compiled by the regex worker only
            spent += regexcost.cost(rule["match"])
            if not strict and spent > regexcost.MAX_COST:
                out.append(rule)
                continue
            try:
                pattern = regexcost.compile(rule["match"])
            except re.error as exc:
                if strict:
                    shown = repr(rule["match"][:80])
                    raise RuleError(f"invalid regex {shown}: {exc}",
                                    f"{shown}: {exc.tr}" if isinstance(exc, regexcost.TooCostly) else None)
                continue
            if strict:
                try:
                    pattern.sub(_template(rule), "")        # re reads the replacement even when nothing matches
                except (re.error, IndexError, ValueError, OverflowError) as exc:
                    raise RuleError(f"invalid replacement {rule['replace']!r} for {rule['match']!r}: {exc}")
        if not rule["match"] and not rule["type"].endswith("_header"):
            continue  # an empty match only means something for headers (add)
        out.append(rule)
    return out


def _template(rule: dict) -> str:
    return _DOLLAR.sub(r"\\g<\1>", rule["replace"])


def _sub(rule: dict, text: str) -> str:
    if rule["regex"]:
        repl = _template(rule)
        if len(text) > REGEX_MAX_TEXT:
            raise _NotApplied(f"text longer than {REGEX_MAX_TEXT} characters")
        out, timed_out = regex_sub(rule["match"], repl, text)
        if timed_out:
            raise _NotApplied("regex timed out")
        return out
    return text.replace(rule["match"], rule["replace"])


def _active(rules: list[dict], kind: str) -> list[dict]:
    return [r for r in rules if r.get("enabled") and r["type"].startswith(kind)]


def apply(rules: list[dict], kind: str, start_line: str, headers: list[tuple[str, str]],
          body: Optional[bytes], skipped: Optional[list] = None,
          ) -> tuple[str, list[tuple[str, str]], Optional[bytes], bool]:
    """Apply the ``kind`` ("req" | "resp") rules. A rule that fails is left out; ``skipped`` gets a text about it.

    Returns (start_line, headers, body, changed). ``body`` is returned unchanged
    (same object) when no body rule changed it.
    """
    active = _active(rules, kind)
    if not active:
        return start_line, headers, body, False
    changed = False
    new_body = body
    for rule in active:
        try:
            start_line, headers, new_body, hit = _apply_rule(rule, start_line, headers, new_body)
        except Exception as exc:  # noqa: BLE001 - _apply_rule returns new values, so nothing is half done
            log.warning("Blackwall: match & replace rule %r (%s) not applied: %s",
                        rule["match"][:80], rule["type"], exc)
            if skipped is not None:
                skipped.append(f"match & replace rule {rule['match'][:80]!r} ({rule['type']}) not applied: {exc}")
            continue
        changed = changed or hit
    return start_line, headers, new_body, changed


def _apply_rule(rule: dict, start_line: str, headers: list[tuple[str, str]],
                body: Optional[bytes]) -> tuple[str, list[tuple[str, str]], Optional[bytes], bool]:
    """One rule; raises _NotApplied before changing anything when a regex gives up."""
    part = rule["type"].split("_", 1)[1]
    changed = False
    if part == "first_line":
        new = _sub(rule, start_line)
        if new != start_line:
            start_line, changed = new, True
    elif part == "header":
        if not rule["match"]:
            k, sep, v = rule["replace"].partition(":")
            if sep and k.strip():
                headers = list(headers) + [(k.strip(), v.strip())]
                changed = True
            return start_line, headers, body, changed
        out = []
        for k, v in headers:
            line = f"{k}: {v}"
            new = _sub(rule, line)
            if new == line:
                out.append((k, v))
                continue
            changed = True
            for ln in new.split("\n"):          # a replacement may add lines
                ln = ln.strip("\r")
                if not ln.strip():
                    continue                    # replaced by "" -> header removed
                nk, sep, nv = ln.partition(":")
                if sep and nk.strip():
                    out.append((nk.strip(), nv.strip()))
        headers = out
    elif part == "body" and body is not None:
        try:
            text, enc = body.decode("utf-8"), "utf-8"
        except UnicodeDecodeError:
            text, enc = body.decode("latin-1"), "latin-1"
        new = _sub(rule, text)
        if new != text:
            body = encode_body(new, enc)
            changed = True
    return start_line, headers, body, changed
