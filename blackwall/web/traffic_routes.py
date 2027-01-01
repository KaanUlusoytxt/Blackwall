"""Captured traffic: History, coverage, annotations, the Intercept queue, WebSocket messages."""
from __future__ import annotations

import json
import time
from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from blackwall import agentpolicy, config, coverage, db, intercept, netguard, tools
from blackwall.web.common import (
    TwoLanguageError, _agent_may_read, _agent_may_read_flow, _csv, _require_scope, other_project, refuse_bad_hosts,
)
from blackwall.web.oast_routes import _oast_hidden_for_caller, _oast_is_hidden

router = APIRouter()


# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------
@router.get("/api/flows")
def api_flows(
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    q: Optional[str] = None,
    body_q: Optional[str] = None,
    methods: Optional[str] = None,
    status: Optional[str] = None,
    sources: Optional[str] = None,
    exclude_sources: Optional[str] = None,
    hide_static: bool = False,
    scope_only: bool = False,
    params_only: bool = False,
    highlighted_only: bool = False,
    host: Optional[str] = None,
    port: Optional[int] = Query(None, ge=1, le=65535),
    path_prefix: Optional[str] = None,
    path_segment: bool = False,
    after_id: Optional[int] = Query(None, ge=0),
    exclude: list[str] = Query(default=[]),
):
    host_filter = None
    if scope_only:
        cfg = config.load()
        if cfg["allowed_hosts"]:
            host_filter = lambda h: config.host_in_scope(h, {**cfg, "scope_enabled": True})  # noqa: E731
    agent = bool(netguard.agent_ctx.get())
    if agent:                          # an agent lists only flows of hosts in its strict scope
        cfg_a, ui_filter = config.load(), host_filter
        host_filter = lambda h: (config.host_in_strict_scope(h, cfg_a)  # noqa: E731
                                 and (ui_filter is None or ui_filter(h)))
    view = agentpolicy.accounts.view()
    conn = db.connect()
    try:
        load, storage = (None, None) if agent else (db.project_load(conn), db.storage_state(conn))
        # an agent searches what it is shown (password values masked), never the stored value:
        # otherwise body_q / q would be an oracle for a masked password
        flows = db.list_flows(
            conn, limit=limit, offset=offset, q=q, body_q=body_q, methods=_csv(methods),
            status=_csv(status), sources=_csv(sources), exclude_sources=_csv(exclude_sources),
            hide_static=hide_static,
            params_only=params_only, highlighted_only=highlighted_only, host_filter=host_filter,
            host=host, port=port, path_prefix=path_prefix, path_segment=path_segment, after_id=after_id, exclude=exclude,
            mask_body=agentpolicy.search_text if agent else None,
            mask_url=agentpolicy.mask_url if agent else None,
            mask_headers=agentpolicy.search_headers if agent else None, view=view,
            row_filter=_agent_may_read_flow if agent else None)
        if view is not None:
            flows = view.rows(conn, flows)
    finally:
        conn.close()
    hidden = _oast_hidden_for_caller()
    if hidden:         # a proof replay carrying a fresh OAST label stays out of an agent's History until it is verified
        flows = [f for f in flows if not _oast_is_hidden(hidden, json.dumps(f, default=str))]
    if agent:          # password values in a URL query are masked for an agent (History keeps them)
        flows = [agentpolicy.mask_flow_url(f) for f in flows]
        return {"flows": flows}
    return {"flows": flows, "project": load, "storage": storage}       # a window sees here that another one opened a project


@router.get("/api/coverage")
def api_coverage(host: Optional[str] = None, untested_only: bool = False,
                 limit: int = Query(coverage.DEFAULT_LIMIT, ge=1, le=coverage.MAX_LIMIT),
                 include_options: bool = False, offset: int = Query(0, ge=0)):
    """Endpoints seen in History and the kinds of test requests sent to each (see blackwall/coverage.py).
    OPTIONS endpoints (CORS preflights) only with ``include_options``; ``summary.options_excluded`` counts them.
    An agent sees only hosts of its strict scope: rows, counts and the window alike (``_agent_may_read``)."""
    agent = bool(netguard.agent_ctx.get())
    hidden = _oast_hidden_for_caller()
    conn = db.connect()
    try:
        out = coverage.build(conn, host=host, untested_only=untested_only, limit=limit,
                             include_options=include_options, offset=offset, host_filter=_agent_may_read if agent else None,
                             row_filter=_agent_may_read_flow if agent else None,
                             hide=(lambda text: _oast_is_hidden(hidden, text)) if hidden else None)
        view = agentpolicy.accounts.view()
        for e in out["endpoints"] if agent else ():
            e["path"] = agentpolicy.mask_url(e["path"])         # ";password=" is part of the path
            if view is not None:
                e["path"] = view.text(e["path"], None)
        return out
    finally:
        conn.close()


class Annotation(BaseModel):
    highlight: Optional[str] = None   # red | orange | yellow | green | blue | purple | None
    note: Optional[str] = None
    project: Optional[str] = None     # the "project" of the list the id comes from: refused when another one is open now


MAX_NOTE = 2000
HIGHLIGHTS = {"red", "orange", "yellow", "green", "blue", "purple"}


@router.post("/api/flows/{flow_id}/annotate")
def api_flow_annotate(flow_id: int, a: Annotation):
    if a.highlight and a.highlight not in HIGHLIGHTS:
        raise HTTPException(400, "Geçersiz renk")
    if len(a.note or "") > MAX_NOTE:      # said, not cut: the end would be missing the next time
        raise TwoLanguageError(400, f"Not en çok {MAX_NOTE} karakter olabilir (bu {len(a.note)}); kaydedilmedi",
                               f"A note can be at most {MAX_NOTE} characters (this one has {len(a.note)}); it was not saved")
    conn = db.connect()
    try:
        if not db.annotate_flow(conn, flow_id, a.highlight, a.note or "", a.project):
            if a.project is not None and a.project != db.project_load(conn):
                raise other_project()
            raise HTTPException(404, "Akış bulunamadı")
    finally:
        conn.close()
    return {"ok": True}


@router.get("/api/flows/{flow_id}")
def api_flow(flow_id: int):
    conn = db.connect()
    try:
        flow = db.get_flow(conn, flow_id)
    finally:
        conn.close()
    if flow is None or not _agent_may_read_flow(flow):     # out of an agent's scope: as if absent
        raise HTTPException(404, "Akış bulunamadı")
    hidden = _oast_hidden_for_caller()
    if hidden and _oast_is_hidden(hidden, json.dumps(flow, default=str)):
        raise HTTPException(404, "Akış bulunamadı")
    if netguard.agent_ctx.get():       # an agent never reads a password the user typed (body, URL query, Referer /
        # Location; History keeps it)
        flow = agentpolicy.mask_flow(agentpolicy.accounts.readable(flow))
    return flow


@router.delete("/api/flows")
def api_clear():
    conn = db.connect()
    try:
        db.clear_flows(conn)
    finally:
        conn.close()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Intercept (Burp "Proxy → Intercept")
# ---------------------------------------------------------------------------
class InterceptSettings(BaseModel):
    requests: Optional[bool] = None
    responses: Optional[bool] = None
    hosts: object = None          # list[str] or comma/space separated
    methods: object = None
    skip_ext: object = None


class InterceptDecision(BaseModel):
    edited: Optional[str] = None  # full edited text; None = forward unchanged
    intercept_response: bool = False


def _intercept_item(row: dict) -> dict:
    text = row["head"] + "\r\n\r\n" + intercept.decode_body(row["body"] or b"")[0]
    return {
        "id": row["id"], "phase": row["phase"], "created_at": row["created_at"],
        "method": row["method"], "url": row["url"], "host": row["host"],
        "scheme": row["scheme"], "port": row["port"],        # None: held by an older version
        "status_code": row["status_code"], "text": text, "encoding": row["encoding"],
    }


@router.get("/api/intercept")
def api_intercept_state():
    conn = db.connect()
    try:
        pending = [_intercept_item(r) for r in db.intercept_pending(conn)]
        gone = db.intercept_gone(conn)
    finally:
        conn.close()
    return {"settings": config.load()["intercept"], "pending": pending, "gone": gone}


@router.post("/api/intercept/settings")
def api_intercept_settings(body: InterceptSettings):
    new = {k: v for k in ("requests", "responses", "hosts", "methods", "skip_ext")
           if (v := getattr(body, k)) is not None}
    refuse_bad_hosts(new.get("hosts"))
    old: dict = {}

    def change(d: dict) -> dict:
        old.update(d["intercept"])
        return dict(d, intercept={**d["intercept"], **new})
    saved = config.update(change)["intercept"]
    # Turning a phase off releases what is held in it (Burp behaviour). With Responses off a response may still be
    # held, asked for with its request: only the change from on to off releases those.
    conn = db.connect()
    try:
        if not saved["requests"]:
            db.intercept_release(conn, "request")
        if old["responses"] and not saved["responses"]:
            db.intercept_release(conn, "response")
    finally:
        conn.close()
    return saved


def _validate_edit(row: dict, edited: str) -> None:
    try:
        new_head, _ = intercept.diff_edit(row["head"], row["body"] or b"", row["encoding"], edited)
        if new_head is not None:
            if row["phase"] == "request":
                intercept.parse_request_line(new_head[0])
            else:
                intercept.parse_status_line(new_head[0])
    except ValueError as exc:
        raise HTTPException(400, f"Düzenlenen mesaj geçersiz: {exc}")


@router.post("/api/intercept/{item_id}/forward")
def api_intercept_forward(item_id: int, body: InterceptDecision = InterceptDecision()):
    conn = db.connect()
    try:
        row = db.intercept_get(conn, item_id)
        if row is None:
            raise HTTPException(404, "Yakalanan mesaj bulunamadı")
        if body.edited is not None:
            _validate_edit(row, body.edited)
        if not db.intercept_decide(conn, item_id, "forward", edited=body.edited,
                                   intercept_response=body.intercept_response):
            raise HTTPException(409, "Mesaj artık beklemede değil")
    finally:
        conn.close()
    return {"ok": True}


@router.post("/api/intercept/{item_id}/drop")
def api_intercept_drop(item_id: int):
    conn = db.connect()
    try:
        if db.intercept_get(conn, item_id) is None:
            raise HTTPException(404, "Yakalanan mesaj bulunamadı")
        if not db.intercept_decide(conn, item_id, "drop"):
            raise HTTPException(409, "Mesaj artık beklemede değil")
    finally:
        conn.close()
    return {"ok": True}


@router.post("/api/intercept/forward-all")
def api_intercept_forward_all():
    conn = db.connect()
    try:
        n = db.intercept_release(conn)
    finally:
        conn.close()
    return {"released": n}


# ---------------------------------------------------------------------------
# WebSocket (capture viewing + injection queue)
# ---------------------------------------------------------------------------
class WsInjectRequest(BaseModel):
    flow_id: str
    direction: str = "c2s"       # c2s | s2c
    type: str = "text"           # text | binary
    content_text: Optional[str] = None
    content_base64: Optional[str] = None


@router.get("/api/ws/flows")
def api_ws_flows(host: Optional[str] = None, limit: int = Query(0, ge=0, le=1000)):
    conn = db.connect()
    try:
        flows = db.ws_list_flows(conn, host=host or None, limit=None if netguard.agent_ctx.get() else (limit or None))
    finally:
        conn.close()
    view = agentpolicy.accounts.view()
    if netguard.agent_ctx.get():       # an agent lists only connections to hosts in its strict scope
        flows = [f for f in flows if _agent_may_read_flow(f)][:limit or None]
    hidden = _oast_hidden_for_caller()
    if hidden:
        flows = [f for f in flows if not _oast_is_hidden(hidden, json.dumps(f, default=str))]
    if netguard.agent_ctx.get():       # password values in a URL query are masked for an agent
        flows = [agentpolicy.mask_flow_url(f) for f in flows]
    if view is not None:               # (no connection has an owner)
        flows = [view.all_of(f) for f in flows]
    return {"flows": flows}


@router.get("/api/ws/flows/{flow_id}/messages")
def api_ws_messages(flow_id: str, after_id: int = 0, limit: int = Query(0, ge=0, le=1000),
                    q: Optional[str] = None):
    view = agentpolicy.accounts.view()
    conn = db.connect()
    try:
        if netguard.agent_ctx.get():   # an agent reads only connections to hosts in its strict scope
            row = conn.execute("SELECT host, url FROM ws_flows WHERE flow_id=?", (flow_id,)).fetchone()
            if row is None or not _agent_may_read_flow(dict(row)):
                return {"messages": []}    # same answer as an unknown connection id
        # an agent's q matches a client message as it is shown masked (no oracle for a password)
        msgs = db.ws_list_messages(conn, flow_id, after_id=after_id, limit=limit or None, q=q or None,
                                   mask_c2s=agentpolicy.search_text if netguard.agent_ctx.get() else None, view=view)
    finally:
        conn.close()
    hidden = _oast_hidden_for_caller()
    if hidden:
        msgs = [m for m in msgs if not _oast_is_hidden(hidden, json.dumps(m, default=str))]
    if netguard.agent_ctx.get():       # c2s password values are masked for an agent (History keeps them)
        msgs = [agentpolicy.mask_ws_message(m) for m in msgs]
    if view is not None:
        msgs = [view.all_of(m) for m in msgs]
    return {"messages": msgs}


@router.post("/api/ws/inject")
def api_ws_inject(reqdata: WsInjectRequest):
    if reqdata.direction not in ("c2s", "s2c"):
        raise HTTPException(400, "direction c2s veya s2c olmalı")
    if reqdata.content_base64 is not None:
        try:
            content = tools.decode_base64(reqdata.content_base64)
        except ValueError as exc:           # binascii.Error, or non-ASCII text
            raise HTTPException(400, f"Geçersiz base64: {exc}")
    elif reqdata.content_text is not None:
        content = reqdata.content_text.encode("utf-8")
    else:
        content = b""

    conn = db.connect()
    try:
        flow = conn.execute(
            "SELECT state, host FROM ws_flows WHERE flow_id=?", (reqdata.flow_id,)
        ).fetchone()
        if flow is None:
            raise HTTPException(404, "WebSocket akışı bulunamadı")
        _require_scope(flow["host"] or "")
        if flow["state"] != "open":
            raise HTTPException(409, "Bağlantı artık açık değil; mesaj gönderilemez")
        inject_id = db.ws_enqueue_inject(
            conn,
            flow_id=reqdata.flow_id,
            direction=reqdata.direction,
            type=reqdata.type,
            content=content,
            created_at=time.time(),
        )
    finally:
        conn.close()
    # the addon processes the queue within ~0.4s; status is polled from a separate endpoint.
    return {"inject_id": inject_id, "status": "pending"}


@router.get("/api/ws/inject/{inject_id}")
def api_ws_inject_status(inject_id: int):
    conn = db.connect()
    try:
        row = db.ws_get_inject(conn, inject_id)
    finally:
        conn.close()
    if row is None:
        raise HTTPException(404, "Enjeksiyon kaydı bulunamadı")
    return row
