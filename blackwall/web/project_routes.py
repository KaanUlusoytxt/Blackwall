"""Projects, export and import, report."""
from __future__ import annotations

import json
import time
from typing import Iterator, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, Response as _RawResponse, StreamingResponse
from pydantic import BaseModel

from blackwall import config, db, netcfg, passive, project
from blackwall.web.common import _csv

router = APIRouter()


# ---------------------------------------------------------------------------
# Project: save / open / new, export / import, report, network settings
# ---------------------------------------------------------------------------
class ProjectName(BaseModel):
    name: str


@router.get("/api/project")
def api_projects():
    return {"projects": project.list_projects(), "dir": str(project.PROJECT_DIR)}


@router.post("/api/project/save")
def api_project_save(body: ProjectName):
    try:
        return project.save(body.name)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/api/project/open")
def api_project_open(body: ProjectName):
    try:
        out = project.open_project(body.name)
    except FileNotFoundError:
        raise HTTPException(404, "Proje bulunamadı")
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    netcfg.apply_env(config.load()["network"])
    return out


class NewProject(BaseModel):
    keep_config: bool = True


@router.post("/api/project/new")
def api_project_new(body: NewProject = NewProject()):
    project.new_project(body.keep_config)
    netcfg.apply_env(config.load()["network"])
    return {"ok": True}


@router.delete("/api/project/{name}")
def api_project_delete(name: str):
    try:
        project.delete(name)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True}


@router.get("/api/project/{name}/download")
def api_project_download(name: str):
    try:
        path = project._path(name)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if not path.exists():
        raise HTTPException(404, "Proje bulunamadı")
    return FileResponse(path, media_type="application/octet-stream", filename=path.name)


@router.post("/api/project/upload")
async def api_project_upload(request: Request, name: str):
    data = await request.body()
    if len(data) > 2_000_000_000:
        raise HTTPException(400, "Dosya çok büyük")
    try:
        return project.import_file(name, data)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


_MAX_ROWID = 2 ** 63 - 1    # SQLite INTEGER: a larger id names no row


def _export_history(fmt: str, flow_ids: Optional[str] = None, **filters) -> Iterator[bytes]:
    ids = None
    if flow_ids:
        ids = [i for i in (int(x) for x in flow_ids.split(",") if x.strip().isdigit()) if i <= _MAX_ROWID]
    return project.export_history(fmt, ids, filters)


@router.get("/api/export/history")
def api_export_history(fmt: str = "har", flow_ids: Optional[str] = None, q: Optional[str] = None,
                       methods: Optional[str] = None, status: Optional[str] = None,
                       sources: Optional[str] = None, host: Optional[str] = None,
                       hide_static: bool = False):
    name = f"blackwall-history-{time.strftime('%Y%m%d-%H%M')}.{'json' if fmt == 'json' else 'har'}"
    return StreamingResponse(
        _export_history(fmt, flow_ids, q=q, methods=_csv(methods), status=_csv(status), sources=_csv(sources),
                        host=host, hide_static=hide_static),
        media_type="application/json", headers={"content-disposition": f'attachment; filename="{name}"'})


@router.post("/api/import/har")
async def api_import_har(request: Request):
    try:
        har = json.loads(await request.body())
    except ValueError:
        raise HTTPException(400, "Geçersiz HAR (JSON değil)")
    skipped: list = []
    conn = db.connect()
    try:
        n = project.import_har(conn, har, skipped)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    finally:
        conn.close()
    return {"imported": n, "skipped": len(skipped), "skipped_entries": skipped[:20]}


@router.get("/api/export/issues")
def api_export_issues(request: Request, host: Optional[str] = None):
    lang = "en" if request.cookies.get("lang") == "en" else "tr"
    conn = db.connect()
    try:
        items = passive.list_issues(conn, lang, host)
    finally:
        conn.close()
    return _RawResponse(json.dumps({"blackwall": project._version(), "issues": items}, ensure_ascii=False, indent=1),
                        media_type="application/json",
                        headers={"content-disposition": 'attachment; filename="blackwall-issues.json"'})


@router.get("/api/report")
def api_report(request: Request, min_sev: str = "info", host: Optional[str] = None, title: str = "",
               requests: bool = True, download: bool = False):
    if min_sev not in passive.SEV_ORDER:
        raise HTTPException(400, "min_sev high | medium | low | info olmalı")
    lang = "en" if request.cookies.get("lang") == "en" else "tr"
    conn = db.connect()
    try:
        doc = project.report_html(conn, lang, min_sev, host, title, requests)
    finally:
        conn.close()
    headers = {"content-security-policy": "default-src 'none'; style-src 'unsafe-inline'"}
    if download:
        headers["content-disposition"] = f'attachment; filename="blackwall-report-{time.strftime("%Y%m%d")}.html"'
    return _RawResponse(doc, media_type="text/html; charset=utf-8", headers=headers)


class ExportSave(BaseModel):
    kind: str                     # report | har | json | issues
    min_sev: str = "info"
    host: Optional[str] = None
    title: str = ""
    requests: bool = True


@router.post("/api/export/save")
def api_export_save(request: Request, body: ExportSave):
    """Write an export to <data dir>/exports/ (works in the desktop window, where
    browser downloads may not)."""
    out_dir = config.CONFIG_PATH.parent / "exports"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    if body.kind == "report":
        resp = api_report(request, body.min_sev, body.host, body.title, body.requests)
        path = out_dir / f"blackwall-report-{stamp}.html"
    elif body.kind in ("har", "json"):
        path = out_dir / f"blackwall-history-{stamp}.{body.kind}"
        part = path.with_suffix(".part")        # a failed export leaves no file that looks complete
        try:
            with open(part, "wb") as f:
                f.writelines(_export_history(body.kind, host=body.host))
            part.replace(path)
        finally:
            part.unlink(missing_ok=True)
        return {"path": str(path), "size": path.stat().st_size}
    elif body.kind == "issues":
        resp = api_export_issues(request, body.host)
        path = out_dir / f"blackwall-issues-{stamp}.json"
    else:
        raise HTTPException(400, "kind report | har | json | issues olmalı")
    path.write_bytes(resp.body)
    return {"path": str(path), "size": path.stat().st_size}
