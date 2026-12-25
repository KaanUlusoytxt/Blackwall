"""MCP server discovery (Burp: "MCP Server Scanner" extension, the manual part).

An MCP server is a JSON-RPC 2.0 API behind one HTTP endpoint (usually /mcp). This
module talks to it directly — no AI assistant involved:

1. ``initialize`` (protocol version, client info) → server info, instructions and,
   on servers that use sessions, an ``Mcp-Session-Id`` header;
2. ``notifications/initialized``;
3. ``tools/list``, ``resources/list``, ``resources/templates/list``, ``prompts/list``.

Every request goes through the normal send path (scope, global headers, session
rules) and is stored in History as ``mcp``. The UI turns each tool / resource /
prompt into a ready Repeater request (``tools/call`` with an argument skeleton
from the input schema, ``resources/read``, ``prompts/get``).

Answers may be plain JSON or server-sent events; both are read (see
httpsend.send_sync for streams that stay open).
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from typing import Any, Optional

import httpx

PROTOCOL_VERSION = "2025-06-18"
LISTS = (("tools", "tools/list"), ("resources", "resources/list"),
         ("resource_templates", "resources/templates/list"), ("prompts", "prompts/list"))


_NO_OBJECT = "the result is not a JSON object"


def rpc(method: str, params: Optional[dict] = None, id_: Optional[int] = None) -> bytes:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if id_ is not None:
        msg["id"] = id_
    if params is not None:
        msg["params"] = params
    return json.dumps(msg, separators=(",", ":")).encode("utf-8")


def parse_messages(body: bytes, content_type: str) -> list[dict]:
    """JSON-RPC messages in a response body (JSON, a JSON batch, or an event stream)."""
    payloads: list[bytes] = []
    if "text/event-stream" in content_type.lower():
        for event in re.split(rb"\r?\n\r?\n", body):
            data = b"\n".join(ln[5:].lstrip(b" ") for ln in event.splitlines() if ln.startswith(b"data:"))
            if data:
                payloads.append(data)
    elif body.strip():
        payloads.append(body)
    out: list[dict] = []
    for p in payloads:
        try:
            msg = json.loads(p)
        except ValueError:
            continue
        out += [m for m in (msg if isinstance(msg, list) else [msg]) if isinstance(m, dict)]
    return out


def response_for(messages: list[dict], id_: int) -> Optional[dict]:
    return next((m for m in messages if m.get("id") == id_ and ("result" in m or "error" in m)), None)


def discover(endpoint: str, headers: list[tuple[str, str]], *, verify_tls: bool = False,
             timeout: float = 20.0, protocol_version: str = PROTOCOL_VERSION) -> dict:
    """Run the discovery sequence against ``endpoint``; returns what the server offers."""
    from blackwall import config, db, project, session, target

    out: dict[str, Any] = {"endpoint": endpoint, "session_id": None, "protocol_version": None,
                           "server_info": None, "instructions": None, "capabilities": None,
                           "tools": [], "resources": [], "resource_templates": [], "prompts": [],
                           "errors": [], "flow_ids": []}
    base = [(k, v) for k, v in headers if k.lower() not in ("content-type", "accept", "mcp-session-id")]
    base += [("Content-Type", "application/json"), ("Accept", "application/json, text/event-stream")]
    conn = db.connect()
    try:
        with httpx.Client(verify=verify_tls, timeout=timeout,
                          event_hooks={"request": [lambda r: config.enforce_scope(r.url.host)]}) as client:

            def call(body: bytes) -> tuple[Optional[httpx.Response], list[dict]]:
                if project.changed():
                    out["errors"].append(f"{json.loads(body).get('method')}: not sent, another project was opened meanwhile")
                    return None, []
                hdrs = list(base)
                if out["session_id"]:
                    hdrs.append(("Mcp-Session-Id", out["session_id"]))
                started = time.time()
                resp = req = None
                try:
                    resp, req, _raw, _notes = session.send_sync(
                        client, tool="mcp", method="POST", url=endpoint, headers=hdrs, body=body,
                        follow_redirects=False, verify_tls=verify_tls)
                    try:
                        with project.storing(conn) as same:
                            fid = target._store(conn, "mcp", req, resp, started)
                        if same:
                            out["flow_ids"].append(fid)
                    except sqlite3.Error as exc:        # the server has answered: go on with it
                        out["not_stored"] = str(exc)
                except httpx.HTTPError as exc:
                    out["errors"].append(f"{json.loads(body).get('method')}: {type(exc).__name__}: {exc}")
                    return None, []
                return resp, parse_messages(resp.content, resp.headers.get("content-type", ""))

            resp, msgs = call(rpc("initialize", {"protocolVersion": protocol_version, "capabilities": {},
                                                 "clientInfo": {"name": "blackwall", "version": "1.0"}}, 1))
            if resp is None:
                return out
            out["session_id"] = resp.headers.get("mcp-session-id")
            init = response_for(msgs, 1)
            if resp.status_code >= 400 or init is None or "error" in init or not isinstance(init["result"], dict):
                why = (init or {}).get("error") or (_NO_OBJECT if init and "result" in init and resp.status_code < 400
                                                    else f"HTTP {resp.status_code}")
                out["errors"].append(f"initialize: {why}")
                out["status"] = resp.status_code
                out["www_authenticate"] = resp.headers.get("www-authenticate")
                if resp.status_code >= 400:
                    return out
            else:
                r = init["result"]
                out["protocol_version"] = r.get("protocolVersion")
                out["server_info"] = r.get("serverInfo")
                out["instructions"] = r.get("instructions")
                out["capabilities"] = r.get("capabilities")
            call(rpc("notifications/initialized"))
            for i, (key, method) in enumerate(LISTS, start=2):
                resp, msgs = call(rpc(method, {}, i))
                if resp is None:
                    continue
                res = response_for(msgs, i)
                if res is None:
                    out["errors"].append(f"{method}: no JSON-RPC response (HTTP {resp.status_code})")
                elif "error" in res:
                    out["errors"].append(f"{method}: {res['error']}")
                elif not isinstance(res["result"], dict):
                    out["errors"].append(f"{method}: {_NO_OBJECT}")
                else:
                    items = res["result"].get({"resource_templates": "resourceTemplates"}.get(key, key)) or []
                    out[key] = [x for x in items if isinstance(x, dict)] if isinstance(items, list) else []
                    if not isinstance(items, list) or len(out[key]) != len(items):
                        out["errors"].append(f"{method}: entries that are not JSON objects were left out")
    finally:
        conn.close()
        if project.changed():           # their ids would name other requests now
            out |= {"flow_ids": [], "project_changed": True}
    return out
