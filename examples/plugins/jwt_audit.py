"""Example plugin: passive JWT audit + a decode form.

Hooks: passive_check (Issues tab), on_response (logs JWT cookies being set) and a
form that decodes a token.
"""
import base64
import json
import re
import time

from blackwall.plugin_api import Field, Issue, Plugin

JWT = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")


def _part(seg: str) -> dict:
    try:
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except Exception:  # noqa: BLE001
        return {}


class JwtAudit(Plugin):
    id = "jwt-audit"
    name = "JWT audit"
    description = "Flags JWTs without expiry, very long lifetimes and a 'kid' header; decodes tokens."
    fields = [Field("token", "JWT", "textarea")]

    def run(self, params):
        tok = (params.get("token") or "").strip()
        parts = tok.split(".")
        if len(parts) < 2:
            return "not a JWT"
        return {"header": _part(parts[0]), "payload": _part(parts[1]), "signature_length": len(parts[2]) if len(parts) > 2 else 0}

    def passive_check(self, req, resp):
        text = req.url + "\n" + "\n".join(f"{k}: {v}" for k, v in req.headers)
        m = JWT.search(text)
        if not m:
            return []
        head, payload = (_part(s) for s in m.group(0).split(".")[:2])
        out = []
        if "exp" not in payload:
            out.append(Issue("JWT without expiry", "medium", detail="no 'exp' claim", evidence=json.dumps(payload)[:300],
                             description="The token never expires, so a stolen token stays valid forever.",
                             remediation="Issue short-lived tokens with an 'exp' claim.", key=f"jwt-noexp|{req.host}"))
        elif isinstance(payload.get("exp"), (int, float)) and payload["exp"] - time.time() > 30 * 86400:
            out.append(Issue("Long-lived JWT", "low", detail=f"expires in {int((payload['exp'] - time.time()) / 86400)} days",
                             evidence=json.dumps(payload)[:300], description="The token lives for more than 30 days.",
                             remediation="Shorten the token lifetime; use refresh tokens.", key=f"jwt-long|{req.host}"))
        if "kid" in head:
            out.append(Issue("JWT 'kid' header", "info", detail=f"kid = {head['kid']!r}", evidence=json.dumps(head)[:300],
                             confidence="tentative", description="'kid' selects the key; test it for path traversal or SQL injection.",
                             remediation="Look kid up in a fixed allow-list.", key=f"jwt-kid|{req.host}"))
        return out

    def on_response(self, req, resp, ctx):
        for k, v in resp.headers:
            if k.lower() == "set-cookie" and JWT.search(v):
                ctx.log(f"JWT cookie set by {req.host}{req.path.split('?')[0]} ({ctx.tool})")
