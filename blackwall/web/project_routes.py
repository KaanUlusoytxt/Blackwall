"""Projects, export and import, report."""
from __future__ import annotations

import asyncio
import itertools
import json
import os
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import BinaryIO, Iterator, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, Response as _RawResponse, StreamingResponse
from pydantic import BaseModel

from blackwall import agentpolicy, cdp, config, db, netcfg, passive, project
from blackwall.web.common import TwoLanguageError, _csv, other_project, req_lang

router = APIRouter()


def _forget_oast() -> None:
    from blackwall.web import oast_routes
    oast_routes.forget_project()


# ---------------------------------------------------------------------------
# Project: save / open / new, export / import, report, network settings
# ---------------------------------------------------------------------------
class ProjectName(BaseModel):
    name: str


class ProjectSave(ProjectName):
    overwrite: bool = False         # also replace a file the open project did not come from


def _name_taken(exc: project.NameTaken) -> TwoLanguageError:
    return TwoLanguageError(409, f"'{exc}' adında kayıtlı bir proje zaten var; üzerine yazılmadı",
                            f"A saved project named '{exc}' already exists; it was not replaced")


_JOBS_ENDED = (" Çalışan işler durduruldu.", " Running jobs were stopped.")


def _bad_file(exc: ValueError, jobs: bool = False) -> HTTPException:
    if isinstance(exc, project.Damaged):
        return TwoLanguageError(400, f"Proje dosyası hasarlı ya da okunamıyor ({exc})",
                                f"The project file is damaged or cannot be read ({exc})")
    if isinstance(exc, project.NotOpened):
        return TwoLanguageError(409, f"Proje açılamadı ({exc}). Hiçbir şey değiştirilmedi.{_JOBS_ENDED[0] if jobs else ''}",
                                f"The project could not be opened ({exc}). Nothing was changed.{_JOBS_ENDED[1] if jobs else ''}")
    return HTTPException(400, str(exc))


def _not_written(exc: Exception) -> TwoLanguageError:
    return TwoLanguageError(500, f"Proje dosyası yazılamadı ({exc}). Eski dosya, varsa, olduğu gibi duruyor.",
                            f"The project file could not be written ({exc}). The old file, if there was one, is unchanged.")


@router.get("/api/project")
def api_projects():
    return {"projects": project.list_projects(), "dir": str(project.PROJECT_DIR)}


@router.post("/api/project/save")
def api_project_save(body: ProjectSave):
    try:
        return project.save(body.name, body.overwrite)
    except project.NameTaken as exc:
        raise _name_taken(exc)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except (sqlite3.Error, OSError) as exc:
        raise _not_written(exc)


# The tasks that run jobs. ``_WAITED``: not ended by force, because a thread behind the task would go on (a headless
# browser, a raw send) or because it undoes a change on the target when it is cancelled (the scanner's cleanup).
_FORCED = {"_run_intruder", "_run_tool", "_run_target_job"}
_WAITED = {"_run_scan", "_run_domscan", "_run_js_crawl", "_run_raw_repeat"}
_STOP_GRACE = 1.0        # seconds a cancelled job gets to end by itself
_STOP_WAIT = 15.0        # ... and the ones in _WAITED
_END_WAIT = 5.0          # ... when Blackwall is being closed


def _cancel_jobs() -> bool:
    """Returns whether there was one."""
    from blackwall.web import intruder_routes, raw_routes, scan_routes, target_routes, tool_routes
    found = False
    for jobs in (intruder_routes.INTRUDER_JOBS, raw_routes.RAW_JOBS, scan_routes.SCAN_JOBS, target_routes.TARGET_JOBS,
                 tool_routes.TOOL_JOBS):
        for job in list(jobs.values()):
            if job["state"] == "running":
                job["state"], found = "cancelled", True
    return found


def _forget_traffic() -> None:
    from blackwall.web import intruder_routes, repeater_routes
    intruder_routes.forget_project()
    repeater_routes.forget_project()
    agentpolicy.forget_project()


def _job_tasks(names: set) -> set:
    return {t for t in asyncio.all_tasks() if getattr(t.get_coro(), "__name__", "") in names}


async def _stop_jobs() -> bool:
    """Cancel every running job and wait until it has ended, so that a job of one project neither attacks on nor
    writes into the next. 409, with nothing changed in the project, when one is still ending. Returns whether there
    was one."""
    found = _cancel_jobs()
    if tasks := _job_tasks(_FORCED | _WAITED):
        await asyncio.wait(tasks, timeout=_STOP_GRACE)
    if tasks := _job_tasks(_FORCED):        # waiting for a slow answer or for a rate-limit slot
        for t in tasks:
            t.cancel()
        await asyncio.wait(tasks, timeout=_STOP_WAIT)
    if tasks := _job_tasks(_WAITED):
        await asyncio.wait(tasks, timeout=_STOP_WAIT)
    if _job_tasks(_FORCED | _WAITED):
        raise HTTPException(409, "Running jobs were cancelled but one is still ending; the project was not changed. "
                                 "Try again in a moment.")
    return found


async def end_jobs() -> None:
    """For the shutdown: as ``_stop_jobs``, but never an error, and it does not wait for long."""
    _cancel_jobs()
    if tasks := _job_tasks(_FORCED | _WAITED):
        await asyncio.wait(tasks, timeout=_STOP_GRACE)
    for t in _job_tasks(_FORCED):
        t.cancel()
    if _job_tasks(_WAITED):                 # a page that is still loading: its browser, and so the wait for it, ends
        await asyncio.to_thread(cdp.close_all)
    if tasks := _job_tasks(_FORCED | _WAITED):
        await asyncio.wait(tasks, timeout=_END_WAIT)


@router.post("/api/project/open")
async def api_project_open(body: ProjectName):
    stopped = False
    try:
        await asyncio.to_thread(project.check_readable, body.name)      # a file that cannot be opened stops no job
        stopped = await _stop_jobs()
        out = await asyncio.to_thread(project.open_project, body.name)
        _forget_oast()
        _cancel_jobs()                      # started while the data was replaced
        _forget_traffic()
    except FileNotFoundError:
        raise HTTPException(404, "Proje bulunamadı")
    except ValueError as exc:
        raise _bad_file(exc, stopped)
    except config.NotSaved as exc:
        raise HTTPException(409, str(exc))
    netcfg.apply_env(config.load()["network"])
    return out


class NewProject(BaseModel):
    keep_config: bool = True


@router.post("/api/project/new")
async def api_project_new(body: NewProject = NewProject()):
    stopped = False
    try:
        await asyncio.to_thread(project.check_writable)     # as for an open: no job is stopped for nothing
        stopped = await _stop_jobs()
        await asyncio.to_thread(project.new_project, body.keep_config)
    except project.NotOpened as exc:
        raise TwoLanguageError(409, f"Yeni proje açılamadı ({exc}). Hiçbir şey değiştirilmedi.{_JOBS_ENDED[0] if stopped else ''}",
                               f"The new project could not be created ({exc}). Nothing was changed."
                               + (_JOBS_ENDED[1] if stopped else ""))
    except config.NotSaved as exc:          # the data is cleared, the settings are not: no 4xx ("nothing changed")
        _forget_oast()
        _cancel_jobs()
        _forget_traffic()
        raise HTTPException(500, str(exc))
    _forget_oast()
    _cancel_jobs()                          # started while the data was replaced
    _forget_traffic()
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
async def api_project_upload(request: Request, name: str, overwrite: bool = False):
    data = await request.body()
    if len(data) > 2_000_000_000:
        raise HTTPException(400, "Dosya çok büyük")
    try:
        return await asyncio.to_thread(project.import_file, name, data, overwrite)
    except project.NameTaken as exc:
        raise _name_taken(exc)
    except ValueError as exc:
        raise _bad_file(exc)
    except OSError as exc:
        raise _not_written(exc)


_MAX_ROWID = 2 ** 63 - 1    # SQLite INTEGER: a larger id names no row


def _export_history(fmt: str, flow_ids: Optional[str] = None, **filters) -> Iterator[bytes]:
    ids = None
    if flow_ids:
        ids = [i for i in (int(x) for x in flow_ids.split(",") if x.strip().isdigit()) if i <= _MAX_ROWID]
    return project.export_history(fmt, ids, filters)


class _FileStream(StreamingResponse):
    """Streams an open file and closes it when the answer ends, a client that went away included."""

    def __init__(self, f: BinaryIO, **kwargs) -> None:
        super().__init__(iter(lambda: f.read(project.EXPORT_CHUNK), b""), **kwargs)
        self._file = f

    async def __call__(self, scope, receive, send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._file.close()


@router.get("/api/export/history")
def api_export_history(fmt: str = "har", flow_ids: Optional[str] = None, q: Optional[str] = None,
                       methods: Optional[str] = None, status: Optional[str] = None,
                       sources: Optional[str] = None, host: Optional[str] = None,
                       hide_static: bool = False):
    name = f"blackwall-history-{time.strftime('%Y%m%d-%H%M')}.{'json' if fmt == 'json' else 'har'}"
    # Written to a file without a name first: the export reads one database snapshot, and one held open while a slow
    # or vanished client downloads would keep deleted requests on disk after History is cleared.
    f = tempfile.TemporaryFile(dir=db.DB_PATH.parent)
    try:
        with closing(_export_history(fmt, flow_ids, q=q, methods=_csv(methods), status=_csv(status),
                                     sources=_csv(sources), host=host, hide_static=hide_static)) as parts:
            f.writelines(parts)
        size = f.tell()
        f.seek(0)
    except BaseException:
        f.close()
        raise
    return _FileStream(f, media_type="application/json", headers={
        "content-disposition": f'attachment; filename="{name}"', "content-length": str(size)})


@router.post("/api/import/har")
async def api_import_har(request: Request):
    since = project.generation()                # a large file takes a while to come in
    # in a thread: a large file takes long to read, and the write waits while another one holds the database
    return await asyncio.to_thread(_import_har, await request.body(), since)


def _import_har(data: bytes, since: int) -> dict:
    try:
        har = json.loads(data)
    except ValueError:
        raise HTTPException(400, "Geçersiz HAR (JSON değil)")
    skipped: list = []
    no_body: list = []
    conn = db.connect()
    try:
        n = project.import_har(conn, har, skipped, since, no_body)
    except project.Moved:
        raise other_project()
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    finally:
        conn.close()
    return {"imported": n, "skipped": len(skipped), "skipped_entries": skipped[:20],
            "without_body": len(no_body), "without_body_entries": no_body[:20]}


@router.get("/api/export/issues")
def api_export_issues(request: Request, host: Optional[str] = None):
    lang = req_lang(request)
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
    lang = req_lang(request)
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
    kind: str                     # report | har | json | issues | draft
    min_sev: str = "info"
    host: Optional[str] = None
    title: str = ""
    requests: bool = True
    text: str = ""                # draft: the bug report draft as edited on the screen (Markdown)


def _reserve(out_dir: Path, name: str, ext: str) -> tuple[Path, Path]:
    """(file, its ``.part``) for an export: a failed one leaves no file that looks complete. The part is created here,
    so two exports of the same second never write into one file."""
    for n in itertools.count(1):
        path = out_dir / f"{name}{f'-{n}' if n > 1 else ''}.{ext}"
        part = path.with_name(path.name + ".part")
        if path.exists():
            continue
        try:
            os.close(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            continue
        if path.exists():           # finished by another export between the two looks
            part.unlink(missing_ok=True)
            continue
        return path, part
    raise AssertionError("unreachable")


@router.post("/api/export/save")
def api_export_save(request: Request, body: ExportSave):
    """Write an export to <data dir>/exports/ (works in the desktop window, where
    browser downloads may not)."""
    out_dir = config.CONFIG_PATH.parent / "exports"
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    if body.kind == "report":
        parts = iter([api_report(request, body.min_sev, body.host, body.title, body.requests).body])
        path, part = _reserve(out_dir, f"blackwall-report-{stamp}", "html")
    elif body.kind in ("har", "json"):
        parts = _export_history(body.kind, host=body.host)
        path, part = _reserve(out_dir, f"blackwall-history-{stamp}", body.kind)
    elif body.kind == "issues":
        parts = iter([api_export_issues(request, body.host).body])
        path, part = _reserve(out_dir, f"blackwall-issues-{stamp}", "json")
    elif body.kind == "draft":
        parts = iter([body.text.encode("utf-8", "replace")])
        path, part = _reserve(out_dir, f"blackwall-draft-{stamp}", "md")
    else:
        raise HTTPException(400, "kind report | har | json | issues | draft olmalı")
    try:
        with open(part, "wb") as f:
            f.writelines(parts)
        part.replace(path)
    finally:
        part.unlink(missing_ok=True)
        if hasattr(parts, "close"):
            parts.close()
    return {"path": str(path), "size": path.stat().st_size}
