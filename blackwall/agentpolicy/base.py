"""What the agent policy consists of: its categories, defaults and the ``agent_policy`` config key. Imports no other
module of the package."""
from __future__ import annotations

import re
import unicodedata
from typing import Any, Optional

from blackwall import config

RUN_HEADER = "x-blackwall-agent-run"
DEFAULT_RUN = "default"
MODES = ("allow", "ask", "deny")
MAX_RUNS = 64                 # budget states kept (one per token: bounded by the token count anyway)
MAX_PENDING_PER_TOKEN = 25    # open approvals one token may leave for the human
MAX_APPROVALS = 500           # approvals kept in memory (finished ones are dropped first; denied stay sticky)
APPROVAL_TTL = 30 * 60        # an approval (pending or granted) is good for this long, then it must be asked again

# category -> (policy key, human description)
CATEGORIES = {
    "large_job": ("large_job", "large Intruder / probe / authz job"),
    "unsafe_method": ("unsafe_methods", "request that changes data (DELETE/PUT/PATCH) or can carry more than it shows"),
    "race": ("race", "race / turbo attack"),
    "raw": ("raw", "raw bytes sent as written (request smuggling test): what is left of them on a shared server can be put in "
                   "front of another user's request"),
    "exploit_write": ("exploit_write", "exploit server write"),
    "foreign_host": ("foreign_host", "Host header / request line / SNI naming a host outside the scope "
                                     "(allow_foreign_host)"),
    "password_guess": ("password_guess", "many different passwords, PINs or one-time codes tried at one login"),
    "internal_address": ("internal_address", "request that points the target at an internal address (loopback, private "
                                             "network, cloud metadata)"),
    "account_change": ("account_change", "request that can cost the account of its own session: logout, another password, e-mail address, "
                                         "phone number or two-step login, closing it"),
}
OUT_OF_SCOPE = "out_of_scope"           # counted beside the categories (``runs.note``); no setting opens it
UNSAFE_METHODS = {"DELETE", "PUT", "PATCH"}

DEFAULT_POLICY: dict = {
    "budget": {"max_requests": 5000, "max_duration_s": 7200, "max_concurrent_jobs": 4},   # 0 = unlimited
    "approval": {"large_job": "ask", "large_job_threshold": 1000, "unsafe_methods": "ask",
                 "race": "ask", "raw": "ask", "exploit_write": "allow", "foreign_host": "allow",
                 "password_guess": "ask", "password_guess_threshold": 20, "internal_address": "ask", "account_change": "ask"},
}


def _nonneg(v: Any, default: int) -> int:
    try:
        return max(0, int(float(v)))
    except (TypeError, ValueError, OverflowError):
        return default


def whole(v: Any) -> bool:
    """Is it a limit as a person means one: a whole number, zero or more (also ``"300"`` and ``5000.0``)?"""
    try:
        return not isinstance(v, bool) and float(v) >= 0 and float(v).is_integer()
    except (TypeError, ValueError, OverflowError):
        return False


def _limit(v: Any, default: int) -> int:
    """A budget limit from the config file. 0 means unlimited, so only a written 0 becomes one: ``-1``, ``0.5`` and what cannot
    be read give the default."""
    try:
        return int(float(v)) if not isinstance(v, bool) and (float(v) >= 1 or float(v) == 0) else default
    except (TypeError, ValueError, OverflowError):
        return default


def normalize(value: Any) -> dict:
    """The ``agent_policy`` config key: defaults filled in, bad values replaced. A mode that is none of ``MODES`` is read
    as "ask", never as a default that allows."""
    value = value if isinstance(value, dict) else {}
    b = value.get("budget") if isinstance(value.get("budget"), dict) else {}
    a = value.get("approval") if isinstance(value.get("approval"), dict) else {}
    d = DEFAULT_POLICY
    out = {"budget": {k: _limit(b.get(k, d["budget"][k]), d["budget"][k]) for k in d["budget"]},
           "approval": {}}
    for k, default in d["approval"].items():
        if k.endswith("_threshold"):
            out["approval"][k] = max(1, _nonneg(a.get(k, default), default))      # too low asks more often: the strict side
        else:
            mode = str(a.get(k, default)).lower()
            out["approval"][k] = mode if mode in MODES else "ask"
    return out


def policy() -> dict:
    return config.load().get("agent_policy") or normalize(None)


# The policy does NOT re-derive what a call will send. Every cost and every line of the approval text
# comes from the same objects the engine builds from the same validated request model: the Repeater plan,
# Intruder's case list (payload generation included), Race's request list and copies, ``resolve_url`` for
# the connect target. So a charge can only drift from the wire if the engine itself changes.
class BadArgs(ValueError):
    """An argument that cannot be read (wrong type, bad number, a request the engine refuses): HTTP 400, audited."""


class RuleRefused(BadArgs):
    """A call that can be read, but that an agent rule does not allow: HTTP 400 too, and it counts as blocked."""


_BAD_CHARS = ("Cc", "Cf", "Zl", "Zp", "Cs")      # Cs: a lone surrogate, which no JSON answer can carry


def clean_text(s: Any, limit: int = 0) -> str:
    """Text for a human to read in an approval: control characters, bidi overrides / isolates and other
    format characters removed (they could reorder or hide what is shown), lone surrogates too; optionally clipped."""
    out = "".join(c for c in str(s if s is not None else "") if unicodedata.category(c) not in _BAD_CHARS)
    return out if not limit or len(out) <= limit else out[:limit] + "..."


_METHOD_TOKEN = re.compile(r"[A-Za-z]+")


def method_is_unsafe(method: str) -> bool:
    """DELETE / PUT / PATCH, or a method that is not a plain token (it can hide one). The single rule used
    by the engine's policy and by the proxy addon."""
    m = (method or "").strip()
    return bool(m) and (m.upper() in UNSAFE_METHODS or _METHOD_TOKEN.fullmatch(m) is None)


OVERRIDE_HEADERS = ("x-http-method-override", "x-method-override", "x-http-method")


def override_unsafe(headers) -> Optional[str]:
    """First method-override header (any value of it, comma lists included) that asks for a state-changing
    method, as "name: value"; None when there is none. ``headers``: (name, value) pairs. The one rule for the
    engine's policy and the proxy addon. Form-field overrides (``_method=DELETE``) are not covered."""
    for k, v in headers or ():
        name = str(k).strip().lower()
        if name in OVERRIDE_HEADERS:
            for part in str(v).split(","):
                if method_is_unsafe(part):
                    return f"{name}: {part.strip()[:20]}"
    return None
