"""A concrete request as the human will read it (``_fact``), whether it counts as state-changing, and the approval text
made of such requests."""
from __future__ import annotations

import json
import re
from typing import Optional

from blackwall import netguard
from blackwall.agentpolicy.account import UNREAD, carries_session
from blackwall.agentpolicy.base import BadArgs, clean_text, method_is_unsafe, override_unsafe
from blackwall.agentpolicy.conduct import Found, hide, inspect, secrets_of
from blackwall.agentpolicy.masking import _url_summary, redact


def _engine():
    from blackwall.web import app as eng            # lazy: the web app imports this module
    return eng


def _json(body: bytes) -> dict:
    try:
        d = json.loads(body or b"{}")
    except ValueError:
        return {}
    return d if isinstance(d, dict) else {}


def _int(b: dict, key: str, default: int, lo: int = 0, hi: int = 10**9) -> int:
    """An integer argument, clamped like the engine does; anything unreadable is BadArgs (HTTP 400)."""
    v = b.get(key)
    if v is None:
        return default
    if isinstance(v, bool) or not isinstance(v, (int, float, str)):
        raise BadArgs(f"'{key}' must be a number")
    try:
        n = int(float(v))
    except (ValueError, OverflowError):
        raise BadArgs(f"'{key}' must be a number")
    return max(lo, min(hi, n))


def _read_model(tool: str, body: bytes):
    """(validated model or None, canonical dict). The body goes through the engine's own request model: a wrong
    type is BadArgs here (400 + audit row), never a 500, and the canonical dict is what the engine will see
    (defaults filled in, unknown keys gone)."""
    raw = _json(body)
    model = _engine().AGENT_MODELS.get(tool)
    if model is None:
        return None, raw
    try:
        m = model.model_validate(raw)
    except Exception as exc:  # noqa: BLE001 — pydantic.ValidationError; never echo the values back
        errs = getattr(exc, "errors", None)
        if callable(errs):
            msg = "; ".join(f"{'.'.join(str(x) for x in e.get('loc', ()))}: {e.get('msg', 'invalid')}" for e in errs()[:5])
        else:
            msg = type(exc).__name__
        raise BadArgs(msg or "invalid request")
    return m, m.model_dump(mode="json")




_FRAMING = ("content-length", "transfer-encoding")


def _fact(method: str, line: str, connect: str, body_len: int, headers, why=(), raw=None, seen=None) -> dict:
    """One concrete request as the human will read it. ``unsafe``: a state-changing method, OR something that
    can put more on the wire than its first line says (the verbatim path, Transfer-Encoding). ``raw``: its
    (url, headers, body), unmasked, for ``approvalview`` only: never copied into a text or a summary. A planner may set
    ``adds``: what the engine does beyond these bytes when it sends (``send_plan._Extras``); it does not make a request
    state-changing. ``found``: what
    ``conduct`` read in it (``seen``: what it already read for this plan). ``account``: what it does to the account of the session
    it carries; ``send_plan._Extras.judge`` adds the session that the engine puts on it."""
    why = list(why)
    found = inspect(method or "", connect, raw, seen) if raw else Found()
    named = secrets_of(found)
    why += [w for w in (found.changes, found.unread) if w]
    why += [f"a line of the body is a request of its own for a server that does not read the body: {clean_text(redact(hide(x, named), 200))}"
            for x in found.inside[:5]] + ([f"... and {len(found.inside) - 5} more"] if len(found.inside) > 5 else [])
    framing = []
    for k, v in headers or ():
        n = str(k).strip().lower()
        if n in _FRAMING:
            framing.append(f"{clean_text(str(k).strip(), 40)}: {clean_text(str(v).strip(), 60)}")
            if n == "transfer-encoding":
                why.append("Transfer-Encoding header (the body can carry another request)")
    ov = override_unsafe(headers)
    if ov:
        why.append(f"method override header ({clean_text(ov, 60)})")
    m = (method or "").strip()
    return {"method": clean_text(m.upper(), 40), "sent_method": clean_text(m, 40), "line": clean_text(redact(hide(line, named), 300)), "connect": connect,
            "body": body_len, "framing": tuple(framing[:4]), "why": tuple(dict.fromkeys(why)),
            "unsafe": method_is_unsafe(m) or bool(why), "raw": raw, "found": found,
            "account": account_change(found, raw[1] if raw else ())}


def account_change(found: Found, headers, session: bool = False) -> tuple[str, ...]:
    """Why a request needs ``account_change``. ``session``: it carries a session whatever its own headers say."""
    does = tuple(what for what, carried in found.account if carried or session)
    if found.unread and UNREAD not in does and (session or carries_session(headers)):
        does += (UNREAD,)
    return does


def changing(facts: list[dict]) -> tuple[list[str], list[str]]:
    """(``POST /account/password HTTP/1.1 changes the password ...`` for a human, the reasons alone for the audit)."""
    lines = {f"{f['line'] or f['method'] + ' ' + _url_summary(f['raw'][0])} {' and '.join(f['account'])}": f["account"] for f in facts if f["account"]}
    return list(lines), list(dict.fromkeys(what for does in lines.values() for what in does))


def _as_sent(headers, body, cfg: Optional[dict] = None) -> list:
    """The header lines ``httpsend.build_request`` sends for these: the global headers in, a typed Content-Length
    corrected."""
    from blackwall import config, httpsend
    if any(str(k).lower() == "content-length" for k, _ in headers):
        headers = httpsend.recompute_headers(headers, body)
    return config.apply_to_pairs(headers, cfg)


_BREAK = re.compile(r"\r\n|\r|\n")


def _split_breaks(headers) -> tuple[list, list[str]]:
    """(header lines as a server may read them, reasons): a line break inside a header (usually a lone CR, which no
    parser here ends a line at) goes out as it is over HTTP/2 and in a race; what follows it can be a header of its own,
    or after an empty line another request."""
    out, why = [], []
    for k, v in headers:
        lines = _BREAK.split(f"{k}: {v}")
        if len(lines) == 1:
            out.append((k, v))
            continue
        out += [(n, x.strip()) for n, _, x in (ln.partition(":") for ln in lines)]
        why = ["line break inside a header (a server can read more headers or another request)"]
    return out, why


def _fact_from_text(text: str, connect: str, why=(), cfg: Optional[dict] = None, breaks: bool = True, seen=None) -> dict:
    """A concrete request text (Intruder / Race): read with the parser the engine sends with. ``breaks``: a line break
    inside a header can go out (``_split_breaks``); the HTTP/1.1 client refuses such a request."""
    from blackwall import httpsend, tools
    norm = (text or "").replace("\r\n", "\n").lstrip("\n")
    line = norm.split("\n", 1)[0]
    try:
        method, path, headers, body = tools.parse_request(text)
    except ValueError:
        return _fact(line.split(None, 1)[0] if line.split() else "", line, connect, 0, [],
                     list(why) + ["unparseable request (the engine refuses it)"], (connect, [], norm.encode("utf-8", "replace")), seen)
    body = httpsend.expand_bytes(httpsend.fix_multipart_crlf(headers, body)) or b""      # as Intruder / Race send it
    headers = _as_sent(headers, body, cfg)
    if breaks:
        headers, more = _split_breaks(headers)
        why = [*why, *more]
    return _fact(method, line, connect, len(body), headers, why, (_full_url(connect, path), headers, body), seen)


def _full_url(connect: str, target: str) -> str:
    """The URL of a request line's target sent to ``connect``; an absolute-form target is one already."""
    return connect + target if target.startswith("/") else target


def _connect(scheme: str, host: str, port) -> str:
    """The real connect target as text; an IPv6 address in brackets, so that the port can be told from it."""
    return f"{scheme}://[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{scheme}://{host}:{port}"


def _url_target(url: str) -> str:
    import httpx
    try:
        u = httpx.URL(url or "")
        if not u.host:
            return "?"
        return _connect(u.scheme, u.host, u.port or (443 if u.scheme == 'https' else 80))
    except Exception:  # noqa: BLE001
        return "?"


_MAX_SAFE_GROUPS = 40           # distinct harmless requests listed; the state-changing ones are always all listed
_MAX_UNSAFE_GROUPS = 300        # (identical lines are folded into "[Nx]"; the per-method counts are never cut)


def _render(facts: list[dict]) -> tuple[list[str], dict]:
    """(approval text lines, summary counts). State-changing / non-standard requests come FIRST and are
    never dropped silently; identical requests are folded into one line with a count."""
    groups: dict[tuple, int] = {}
    for f in facts:
        k = (f["unsafe"], f["method"], f["line"], f["connect"], f["body"], f["framing"], (*f["account"], *f["why"]), f.get("varies"),
             f.get("adds", ()), bool(f["account"]))
        groups[k] = groups.get(k, 0) + 1

    def row(k, n):
        _u, _m, line, connect, body, framing, why, varies, adds, _a = k
        line = line.replace("->", "-\\u003e")      # the arrow before the server is the engine's alone, the line is the agent's
        extra = [f"body {body} B"] + list(framing) + [f"!! {w}" for w in (*why, varies) if w] + [f"+ {a}" for a in adds]
        return f"  [{n}x] {line}  ->  {connect}  | " + "; ".join(extra)

    unsafe = [(k, n) for k, n in groups.items() if k[0] or k[-1]]
    safe = [(k, n) for k, n in groups.items() if not (k[0] or k[-1])]
    lines: list[str] = []
    if unsafe:
        total = sum(n for _k, n in unsafe)
        lines.append(f"STATE-CHANGING OR NON-STANDARD REQUESTS ({total}):")
        lines += [row(k, n) for k, n in unsafe[:_MAX_UNSAFE_GROUPS]]
        if len(unsafe) > _MAX_UNSAFE_GROUPS:
            rest = sum(n for _k, n in unsafe[_MAX_UNSAFE_GROUPS:])
            lines.append(f"  ... and {rest} more state-changing request(s) in {len(unsafe) - _MAX_UNSAFE_GROUPS} "
                         f"further distinct forms (approve only if you accept all of them)")
    if safe:
        lines.append(f"OTHER REQUESTS ({sum(n for _k, n in safe)}):")
        lines += [row(k, n) for k, n in safe[:_MAX_SAFE_GROUPS]]
        if len(safe) > _MAX_SAFE_GROUPS:
            lines.append(f"  ... and {sum(n for _k, n in safe[_MAX_SAFE_GROUPS:])} more harmless request(s)")
    methods: dict[str, int] = {}
    for f in facts:
        methods[f["method"] or "?"] = methods.get(f["method"] or "?", 0) + 1
    return lines, {"requests": len(facts), "methods": dict(sorted(methods.items())),
                   "unsafe_requests": sum(1 for f in facts if f["unsafe"])}


def _hops(follow: bool) -> int:
    """Requests one send can cost: itself plus the redirect hops the agent clients are limited to
    (``netguard.max_redirects``, which the engine applies to every agent client)."""
    return 1 + (netguard.AGENT_MAX_REDIRECTS if follow else 0)
