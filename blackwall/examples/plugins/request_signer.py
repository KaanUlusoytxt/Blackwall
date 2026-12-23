"""Example plugin: sign requests with HMAC-SHA256 (APIs that reject unsigned requests).

Hooks: on_request (proxy and every tool) + a form in the Plugins tab to set the
host, header name and secret. Settings live in request_signer.json next to this
file, so the proxy process and the web process see the same values.
"""
import hashlib
import hmac
import json
import time
from pathlib import Path

from blackwall import paths
from blackwall.plugin_api import Field, Plugin

SETTINGS = Path(__file__).with_suffix(".json")


def _settings() -> dict:
    try:
        return json.loads(SETTINGS.read_text("utf-8"))
    except (OSError, ValueError):
        return {}


class RequestSigner(Plugin):
    id = "request-signer"
    name = "Request signer (HMAC)"
    description = "Adds an HMAC-SHA256 signature of timestamp + body to requests for one host."
    fields = [
        Field("host", "Host (exact)", "text"),
        Field("header", "Signature header", "text", "X-Signature"),
        Field("secret", "Shared secret", "text"),
    ]

    def run(self, params: dict):
        cfg = {k: str(params.get(k) or "").strip() for k in ("host", "header", "secret")}
        if not cfg["host"] or not cfg["secret"]:
            return "host and secret are required"
        cfg["header"] = cfg["header"] or "X-Signature"
        paths.write_private(SETTINGS, json.dumps(cfg).encode("utf-8"))      # it holds the secret: mode 0600
        return f"signing requests to {cfg['host']} in {cfg['header']}"

    def on_request(self, req, ctx):
        cfg = _settings()
        if not cfg or req.host != cfg.get("host"):
            return
        ts = str(int(time.time()))
        mac = hmac.new(cfg["secret"].encode(), (ts + "\n").encode() + (req.body or b""), hashlib.sha256)
        req.set_header("X-Timestamp", ts)
        req.set_header(cfg.get("header") or "X-Signature", mac.hexdigest())
