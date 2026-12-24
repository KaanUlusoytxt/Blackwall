"""Projects, export/import and the HTML report.

A *project file* (``.bwproj``) is a SQLite database with the same tables as the
live DB plus ``project_meta`` (the runtime config: scope, global headers, Match &
Replace, session rules, scanner/DOM/network settings). The live DB path never
changes — the proxy and the web app keep their connections — so *opening* a
project replaces the rows of the live tables, and *saving* copies them out.

Export: History as HAR 1.2 or JSON (with the same filters as the History list),
issues as JSON. Import: HAR into History. Report: a self-contained HTML file of the
issues (severity summary, then each issue with description, evidence, remediation
and the evidence request/response).
"""
from __future__ import annotations

import base64
import functools
import html
import json
import math
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional
from urllib.parse import parse_qsl, urlsplit

from blackwall import config, db, passive, paths

PROJECT_DIR = Path(config.CONFIG_PATH.parent / "projects")
# Persistent data that belongs to a project (transient queues are left out).
TABLES = ["flows", "ws_flows", "ws_messages", "cookie_jar", "macros", "discovered", "target_meta",
          "issues", "scan_meta", "dom_events", "ui_state", "agent_findings"]
NAME_RE = re.compile(r"^[A-Za-z0-9._ -]{1,80}$")
# Settings that belong to this machine, not to a project: opening a project file keeps the live values, and a
# saved project never holds the upstream proxy password. A project file may come from someone else, so nothing in
# it may widen what this machine lets out or runs: the agent cage (``cage_allow_hosts``), the agent policy, the
# enabled plugins (local code), the rate limit, and ALL network settings — the upstream proxy and its TLS
# verification, ``passthrough`` (uninspected TLS tunnels the agent listener opens out of scope), ``reverse``
# (listeners on this machine) and ``client_cert`` (a file path on this machine). Scope, global headers, Match &
# Replace, session rules, intercept, scanner and DOM monitor settings belong to the project.
MACHINE_KEYS = ("cage_allow_hosts", "agent_policy", "plugins", "rate_limit", "network")


def _ensure_tables(conn) -> None:
    from blackwall import dommon, proof, target
    db.init_db()
    target.init(conn)
    passive.init(conn)
    dommon.init(conn)
    proof.init(conn)


def _path(name: str) -> Path:
    name = name.strip()
    if name.endswith(".bwproj"):
        name = name[:-7]
    if not NAME_RE.fullmatch(name) or name.startswith("."):
        raise ValueError("project name may contain letters, digits, space, dot, dash and underscore")
    return PROJECT_DIR / f"{name}.bwproj"


_DB_MAGIC = (b"SQLite format 3\x00", b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7")      # a database, its rollback journal


def _is_database(p: Path) -> bool:
    try:
        with open(p, "rb") as f:
            return f.read(16).startswith(_DB_MAGIC)
    except OSError:
        return False


def make_files_private() -> None:
    """At start: what an older version left readable for other users. Settings, saved projects (and the whole copy of
    the database that a save cut short leaves), exports, the example signing plugin's secret, the browser's log (it
    holds URLs). Only Blackwall's own files, never a directory or what a link leads to: with ``--db ~/x.db`` the
    ``projects`` and ``exports`` next to it may be the user's own."""
    from blackwall import plugins
    home = config.CONFIG_PATH.parent
    paths.make_private(config.CONFIG_PATH)
    found = [home / (config.CONFIG_PATH.name + ".damaged"), plugins.PLUGIN_DIR / "request_signer.json"]
    try:
        found += PROJECT_DIR.glob("*.bwproj")
        found += [p for ext in ("tmp", "upload", "tmp-journal") for p in PROJECT_DIR.glob(f"*.{ext}")
                  if p.is_file() and _is_database(p)]
        found += [p for kind in ("report", "history", "issues") for p in (home / "exports").glob(f"blackwall-{kind}-*")]
        found += paths.data_dir().glob("browser.log*")
    except OSError:
        pass                    # a directory that cannot be listed
    for p in found:
        if p.is_file() and not p.is_symlink():
            paths.make_private(p)


class NameTaken(Exception):
    """A file of this name exists that the open project did not come from; it is only replaced with ``overwrite``."""


class Damaged(ValueError):
    """The project file cannot be read to its end. The text is SQLite's own."""


class NotOpened(ValueError):
    """Opening failed for a reason outside the project file (full disk, locked database); nothing was changed."""


_NOT_THE_FILE = {sqlite3.SQLITE_FULL, sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_NOMEM,
                 sqlite3.SQLITE_READONLY, sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_PERM, sqlite3.SQLITE_INTERRUPT}


def _open_error(exc: sqlite3.Error) -> ValueError:
    code = getattr(exc, "sqlite_errorcode", None) or 0      # an error of the sqlite3 module itself (text not UTF-8) has none
    return (NotOpened if code & 0xff in _NOT_THE_FILE else Damaged)(str(exc))


_files = threading.RLock()


def _alone(fn):
    """Saving, opening, uploading and New project one after the other: they share the live data and, for one name, the
    temporary file. Not to be called on the event loop: it may wait for a long save."""
    @functools.wraps(fn)
    def call(*args, **kwargs):
        with _files:
            return fn(*args, **kwargs)
    return call


def _file_mark(path: Path) -> list:
    st = path.stat()
    return [path.name, st.st_mtime_ns, st.st_size]


def _is_open_file(path: Path) -> bool:
    """Is this the file, unchanged since, that the live project was opened from or last saved to?"""
    conn = db.connect()
    try:
        return db.get_ui_state(conn, "project_file") == _file_mark(path)
    finally:
        conn.close()


def _drop_temp(tmp: Path) -> None:
    for p in (tmp, tmp.with_name(tmp.name + "-journal")):
        p.unlink(missing_ok=True)


def list_projects() -> list[dict]:
    PROJECT_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    out = []
    for p in sorted(PROJECT_DIR.glob("*.bwproj"), key=lambda x: -x.stat().st_mtime):
        out.append({"name": p.stem, "size": p.stat().st_size, "modified": p.stat().st_mtime})
    return out


@_alone
def save(name: str, overwrite: bool = False) -> dict:
    """Write the live project (tables + config) to projects/<name>.bwproj. ``NameTaken`` when that file is not the one
    this project was opened from or last saved to, unless ``overwrite``."""
    path = _path(name)
    if config.is_placeholder(config.load()):    # it would replace the scope an older save of this project holds
        raise ValueError("the config file could not be read: repair it or save the scope again, then save the project")
    PROJECT_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not overwrite and path.exists() and not _is_open_file(path):
        raise NameTaken(path.stem)
    tmp = path.with_suffix(".tmp")
    _drop_temp(tmp)
    try:
        _write_copy(tmp)
        tmp.replace(path)
    except BaseException:
        _drop_temp(tmp)                 # a partial copy would keep a full disk full
        raise
    try:
        conn = db.connect()
        try:
            db.set_ui_state(conn, "project_file", _file_mark(path))
        finally:
            conn.close()
    except sqlite3.Error:
        pass                            # saved all the same: the next save under this name asks
    return {"name": path.stem, "size": path.stat().st_size}


def _write_copy(tmp: Path) -> None:
    paths.create_private(tmp)           # VACUUM INTO accepts an empty file and keeps its mode
    conn = db.connect()
    try:
        _ensure_tables(conn)
        conn.execute("VACUUM INTO ?", (str(tmp),))
    finally:
        conn.close()
    out = sqlite3.connect(str(tmp))
    try:
        # Only project data goes into the file: not the queues, and not what this machine keeps across projects
        # (agent audit log, plugin log, the proxy status with its upstream password). Then store the runtime config.
        for (t,) in out.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite~_%'"
                                " ESCAPE '~'").fetchall():
            if t not in TABLES:
                out.execute('DROP TABLE "{}"'.format(t.replace('"', '""')))
        out.execute("CREATE TABLE IF NOT EXISTS project_meta (key TEXT PRIMARY KEY, value TEXT)")
        cfg = json.loads(json.dumps(config.load()))    # a copy: the cached config is not touched
        cfg["network"]["upstream_auth"] = ""
        meta = {"config": cfg, "saved_at": time.time(), "format": 1}
        for k, v in meta.items():
            out.execute("INSERT OR REPLACE INTO project_meta (key, value) VALUES (?, ?)", (k, json.dumps(v)))
        out.commit()
        out.execute("VACUUM")
    finally:
        out.close()


def _check_project_file(path: Path) -> None:
    with open(path, "rb") as f:
        if f.read(16) != b"SQLite format 3\x00":
            raise ValueError("not a Blackwall project (SQLite) file")
    c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    except sqlite3.DatabaseError as exc:
        raise _open_error(exc) from None
    finally:
        c.close()
    if "flows" not in names or "project_meta" not in names:
        raise ValueError("not a Blackwall project file (flows/project_meta tables missing)")


def clear_all(conn) -> None:
    """Delete every project row. Call _ensure_tables() first, outside any transaction:
    executescript() (used to create tables) commits an open transaction."""
    for t in TABLES + ["ws_inject", "intercepts"]:
        conn.execute(f"DELETE FROM {t}")
    # Ids start at 1 again, except in the intercept queue: the proxy may still hold a message under an old id.
    conn.execute("DELETE FROM sqlite_sequence WHERE name <> 'intercepts'")


_switches = 0


def generation() -> int:
    """Changes when this process starts to open or create a project: what began before that must not write into the
    data any more."""
    return _switches


_switch_lock = threading.Lock()


def _whole(fn):
    """One project switch at a time, and ``settle`` can wait for it."""
    @functools.wraps(fn)
    def run(*args, **kwargs):
        with _switch_lock:
            return fn(*args, **kwargs)
    return run


def settle(timeout: float) -> None:
    """Before the process is ended: wait until no project is being opened or created (its rows and its settings are
    written one after the other)."""
    if _switch_lock.acquire(timeout=timeout):
        _switch_lock.release()


def _switch() -> None:
    global _switches
    _switches += 1


def check_openable(name: str) -> Path:
    """The file of a project that can be opened. FileNotFoundError / ValueError when it cannot."""
    path = _path(name)
    if not path.exists():
        raise FileNotFoundError(name)
    _check_project_file(path)
    return path


_MAX_ID = 2 ** 53           # an id from a file above this is made up: near 2**63 no row could be added any more


def _keep_ids(conn, src_tables: set) -> None:
    """New rows get ids above every id the project has used. Its issues, findings and scan bookmarks name flows by id,
    also flows that are gone (History cleared): a new flow under such an id would be shown as their evidence, and one
    below the bookmark is never scanned."""
    used: dict[str, list] = {}
    if "sqlite_sequence" in src_tables:
        for t, seq in conn.execute("SELECT name, seq FROM p.sqlite_sequence").fetchall():
            if t in TABLES:
                used.setdefault(t, []).append(seq)
    # a file saved after an earlier version had lost the counter
    flows = used.setdefault("flows", [])
    flows += [r[0] for r in conn.execute("SELECT flow_id FROM main.issues")]

    def named(pairs):           # flow_id, control_flow_id, true_flow_ids, replay_flow_ids, ...
        for k, v in pairs:
            if k.endswith(("flow_id", "flow_ids")):
                flows.extend(v if isinstance(v, list) else [v])
    for ids, *texts in conn.execute("SELECT flow_ids, proof, proof_result, retests FROM main.agent_findings").fetchall():
        for text in ('{"flow_ids": %s}' % (ids or "[]"), *texts):
            try:
                json.loads(text or "{}", object_pairs_hook=named)
            except (TypeError, ValueError, RecursionError):
                pass
    for (value,) in conn.execute("SELECT value FROM main.scan_meta WHERE key IN ('passive_upto', 'plain_upto')"):
        flows.append(int(value) if str(value).isdecimal() else None)
    for t, ids in used.items():
        top = max((i for i in ids if type(i) is int and 0 < i <= _MAX_ID), default=0)
        if top and not conn.execute("UPDATE main.sqlite_sequence SET seq = MAX(seq, ?) WHERE name = ?", (top, t)).rowcount:
            conn.execute("INSERT INTO main.sqlite_sequence (name, seq) VALUES (?, ?)", (t, top))


@_alone
@_whole
def open_project(name: str) -> dict:
    """Replace the live data with the project's rows and restore its config (except ``MACHINE_KEYS``)."""
    from blackwall import proof
    path = check_openable(name)
    mark = _file_mark(path)
    _switch()
    conn = db.connect()
    counts, committed = {}, False
    try:
        _ensure_tables(conn)
        conn.execute("ATTACH DATABASE ? AS p", (str(path),))
        src_tables = {r[0] for r in conn.execute("SELECT name FROM p.sqlite_master WHERE type='table'")}
        # The project's config is parsed and checked BEFORE anything changes: a broken one is a clean refusal
        # (it used to fail after the tables were committed: History of the new project, scope of the old one).
        meta = dict(conn.execute("SELECT key, value FROM p.project_meta").fetchall())
        new_cfg = _project_config(meta, config.load()) if "config" in meta else None
        conn.execute("BEGIN")
        try:
            clear_all(conn)
            for t in TABLES:
                if t not in src_tables:
                    continue
                live_cols = [r[1] for r in conn.execute(f"PRAGMA main.table_info({t})")]
                src_cols = {r[1] for r in conn.execute(f"PRAGMA p.table_info({t})")}
                cols = [c for c in live_cols if c in src_cols]
                cl = ", ".join(cols)
                conn.execute(f"INSERT INTO main.{t} ({cl}) SELECT {cl} FROM p.{t}")
                if t == "cookie_jar" and "path_default" not in src_cols:
                    db.jar_flag_legacy_defaults(conn, "main")   # project saved before path_default existed
                counts[t] = conn.execute(f"SELECT COUNT(*) FROM main.{t}").fetchone()[0]
            proof.fail_stale_verifying(conn)    # saved during a verification: nothing runs for these rows
            db.ws_close_saved(conn)
            _keep_ids(conn, src_tables)
            conn.execute("DELETE FROM ui_state WHERE key = 'project_load'")     # a new one is made on first use
            db.set_ui_state(conn, "project_file", mark)
            old_cfg = config.load()
            if new_cfg is not None:
                config.save(new_cfg)        # before COMMIT: a failed write rolls the tables back too
            try:
                conn.execute("COMMIT")
            except Exception:
                if new_cfg is not None:
                    config.save(old_cfg)
                raise
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        committed = True
        conn.execute("DETACH DATABASE p")
    except sqlite3.DatabaseError as exc:
        if committed:
            raise
        raise _open_error(exc) from exc         # a damaged page is only met when it is read; nothing was changed
    finally:
        conn.close()
    return {"name": path.stem, "rows": counts}


def _project_config(meta: dict, live: dict) -> dict:
    """The config a project restores (its own settings + this machine's ``MACHINE_KEYS``), parsed and normalized
    without writing anything. ValueError when it is not a JSON object or does not normalize."""
    try:
        cfg = json.loads(meta["config"])
    except (TypeError, ValueError) as exc:
        raise ValueError(f"project config is not valid JSON: {exc}") from None
    if not isinstance(cfg, dict):
        raise ValueError("project config is not a JSON object")
    cfg.update({k: json.loads(json.dumps(live[k])) for k in MACHINE_KEYS})    # "network" whole, as it is live
    try:
        return config._normalize(cfg)
    except Exception as exc:  # noqa: BLE001 - any normalizer failure means the stored config is unusable
        raise ValueError(f"project config is invalid ({type(exc).__name__}: {str(exc)[:120]})") from None


@_alone
@_whole
def new_project(keep_config: bool = True) -> None:
    """Clear every project row. ``keep_config=False`` also resets the project's settings to the defaults; this
    machine's settings (``MACHINE_KEYS``: agent policy, rate limit, network / upstream proxy, agent cage, plugins)
    stay as they are live, as when a project is opened."""
    _switch()
    conn = db.connect()
    try:
        _ensure_tables(conn)
        conn.execute("BEGIN")
        clear_all(conn)
        conn.execute("COMMIT")
    finally:
        conn.close()
    if not keep_config:
        live = config.load()
        config.save({k: json.loads(json.dumps(live[k])) for k in MACHINE_KEYS})


@_alone
def import_file(name: str, data: bytes, overwrite: bool = False) -> dict:
    """Store an uploaded project file. ``NameTaken`` when there is one of that name, unless ``overwrite``."""
    path = _path(name)
    PROJECT_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".upload")
    try:
        paths.write_private(tmp, data)
        _check_project_file(tmp)
        if not overwrite and path.exists():
            raise NameTaken(path.stem)
        tmp.replace(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return {"name": path.stem, "size": path.stat().st_size}


def delete(name: str) -> None:
    _path(name).unlink(missing_ok=True)


# -- HAR -------------------------------------------------------------------------
def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts or 0, timezone.utc).isoformat().replace("+00:00", "Z")


# HAR content field (custom, "_"-prefixed as HAR 1.2 allows) naming the Content-Encoding the text still has: a body
# Blackwall could not decode (over MAX_DECODED_BODY decoded, an unknown or broken encoding) is exported as stored
_STILL_ENCODED = "_blackwallEncoded"


def _har_content(body: Optional[bytes], headers: list) -> dict:
    ctype = next((v for k, v in headers if str(k).lower() == "content-type"), "")
    decoded, removed, _too_large = db.decode_body(body, headers)
    if not decoded:
        return {"size": 0, "mimeType": ctype, "text": ""}
    enc = next((str(v).strip() for k, v in headers if str(k).lower() == "content-encoding"), "")
    kept = {} if removed or not enc or enc.lower() == "identity" else {
        _STILL_ENCODED: enc, "comment": f"not decoded: the text holds the {enc}-encoded bytes as received"}
    try:
        return {"size": len(decoded), "mimeType": ctype, "text": decoded.decode("utf-8"), **kept}
    except UnicodeDecodeError:
        return {"size": len(decoded), "mimeType": ctype, "text": base64.b64encode(decoded).decode(), "encoding": "base64",
                **kept}


def _query(url: str) -> str:
    try:
        return urlsplit(url).query
    except ValueError:      # e.g. "http://[::1/": sent on purpose, and one such row must not stop the export
        return url.partition("#")[0].partition("?")[2]


def har_entry(r) -> dict:
    rqh = json.loads(r["req_headers"]) if r["req_headers"] else []
    rsh = json.loads(r["resp_headers"]) if r["resp_headers"] else []
    req_body = r["req_body"] or b""
    ctype = next((v for k, v in rqh if str(k).lower() == "content-type"), "")
    req = {"method": r["method"], "url": r["url"], "httpVersion": r["http_version"] or "HTTP/1.1",
           "headers": [{"name": k, "value": v} for k, v in rqh],
           "queryString": [{"name": k, "value": v} for k, v in parse_qsl(_query(r["url"]), keep_blank_values=True)],
           "cookies": [], "headersSize": -1, "bodySize": len(req_body)}
    if req_body:
        try:
            req["postData"] = {"mimeType": ctype, "text": req_body.decode("utf-8")}
        except UnicodeDecodeError:
            req["postData"] = {"mimeType": ctype, "text": base64.b64encode(req_body).decode(), "encoding": "base64"}
    resp = {"status": r["status_code"] or 0, "statusText": r["reason"] or "", "httpVersion": r["http_version"] or "HTTP/1.1",
            "headers": [{"name": k, "value": v} for k, v in rsh], "cookies": [],
            "content": _har_content(r["resp_body"], rsh),
            "redirectURL": next((v for k, v in rsh if str(k).lower() == "location"), ""),
            "headersSize": -1, "bodySize": len(r["resp_body"] or b"")}
    took = db._finite(r["duration_ms"]) or 0
    return {"startedDateTime": _iso(db._finite(r["created_at"])), "time": took,
            "request": req, "response": resp, "cache": {},
            "timings": {"send": 0, "wait": took, "receive": 0},
            "comment": " ".join(x for x in (r["source"], r["note"] or "", r["error"] or "") if x)}


def to_har(rows: list) -> dict:
    return {"log": {"version": "1.2", "creator": {"name": "Blackwall", "version": _version()},
                    "entries": [har_entry(r) for r in rows]}}


EXPORT_CHUNK = 256 * 1024


def export_history(fmt: str, flow_ids: Optional[list[int]], filters: dict) -> Iterator[bytes]:
    """The History export ("har" | "json") piece by piece, every matching flow, one flow in memory at a time. It
    reads one snapshot of the database, so opening another project meanwhile cannot mix two of them."""
    if fmt == "json":
        doc = json.dumps({"blackwall": _version(), "flows": []}, ensure_ascii=False)
    else:
        doc = json.dumps(to_har([]), ensure_ascii=False)
    head, _, tail = doc.rpartition("[]")
    conn = db.connect(any_thread=True)
    try:
        conn.execute("BEGIN")
        ids = flow_ids if flow_ids is not None else [f["id"] for f in db.iter_flows(conn, **filters)]
        buf, sep = bytearray((head + "[").encode()), "\n"
        for i in ids:
            row = db.get_flow_raw(conn, i)
            if row is None:
                continue
            item = db.flow_detail(row) if fmt == "json" else har_entry(row)
            buf += (sep + json.dumps(item, ensure_ascii=False, indent=1 if fmt == "json" else None)).encode(
                "utf-8", "replace")
            sep = ",\n"
            if len(buf) >= EXPORT_CHUNK:
                yield bytes(buf)
                buf.clear()
        yield bytes(buf) + ("]" + tail).encode()
    finally:
        conn.close()


def _version() -> str:
    from blackwall import __version__
    return __version__


def _har_status(v) -> Optional[int]:
    """A HAR response status as an int (100-999), else None: a text or out-of-range value stored as is breaks every
    reader that takes it as a number (coverage, the History filter)."""
    if isinstance(v, bool):
        return None
    try:
        n = int(v)
    except (TypeError, ValueError, OverflowError):
        return None
    return n if 100 <= n <= 999 else None


def _har_body(part: dict) -> Optional[bytes]:
    text = part.get("text")
    if not text:
        return None
    if part.get("encoding") == "base64":
        return base64.b64decode(text)
    # Half of a surrogate pair (text cut inside an emoji) has no UTF-8 form: a browser sends U+FFFD for it
    return re.sub("[\ud800-\udfff]", "\ufffd", text).encode("utf-8")


def _har_headers(part: dict) -> list[tuple[str, str]]:
    """Without the pseudo-headers (``:path``) browsers list for HTTP/2: they are no header lines, and a request with one
    cannot be sent again."""
    return [(k, v) for k, v in _har_pairs(part) if not k.startswith(":")]


def _har_pairs(part: dict) -> list[tuple[str, str]]:
    return [(str(h.get("name", "")), str(h.get("value", ""))) for h in part.get("headers") or []
            if isinstance(h, dict)]


def _har_request_headers(req: dict) -> list[tuple[str, str]]:
    headers = _har_headers(req)
    authority = next((v for k, v in _har_pairs(req) if k.lower() == ":authority"), "")
    if authority and not any(k.lower() == "host" for k, _ in headers):
        headers.insert(0, ("Host", authority))
    return headers


def _har_text(v) -> Optional[str]:
    return None if v is None else str(v)


def _har_row(e: dict) -> dict:
    """insert_flow's arguments for one HAR entry. Any exception: the entry cannot be imported."""
    req, resp = e.get("request") or {}, e.get("response") or {}
    url = str(req.get("url") or "")
    sp = urlsplit(url)
    if not sp.hostname:
        raise ValueError("no host in the URL")
    content = resp.get("content") or {}
    # A HAR body is decoded: drop Content-Encoding so it is not decoded twice. Not when the text says it still
    # holds the encoded bytes (Blackwall's own export of a body it could not decode): the header then stays
    still_encoded = bool(content.get(_STILL_ENCODED))
    try:
        ts = datetime.fromisoformat(str(e.get("startedDateTime", "")).replace("Z", "+00:00")).timestamp()
    except (ValueError, OverflowError):
        ts = time.time()
    took = e.get("time")
    # a HAR body is decoded; Blackwall's own export of a body chunked by hand (Repeater) is not
    req_headers, req_body = db.resend_decoded("repeater", _har_request_headers(req), _har_body(req.get("postData") or {}))
    path = sp.path or "/"
    if sp.query:
        path += "?" + sp.query
    return dict(
        source="import", method=str(req.get("method") or "GET"), scheme=sp.scheme or "http", host=sp.hostname,
        port=sp.port or (443 if sp.scheme == "https" else 80), path=path, url=url,
        http_version=_har_text(req.get("httpVersion")), req_headers=req_headers,
        req_body=req_body or None, status_code=_har_status(resp.get("status")),
        reason=_har_text(resp.get("statusText")),
        resp_headers=[h for h in _har_headers(resp) if still_encoded or h[0].lower() != "content-encoding"],
        resp_body=_har_body(content), duration_ms=float(took) if isinstance(took, (int, float)) and math.isfinite(took) else None,
        created_at=ts)


def import_har(conn, har: dict, skipped: Optional[list] = None) -> int:
    """Add the entries of a HAR to History, all in one transaction. Returns how many were added; an entry that
    cannot be read is left out and described in ``skipped`` ({"entry": position from 1, "reason"})."""
    log = har.get("log", {}) if isinstance(har, dict) else None
    entries = log.get("entries", []) if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise ValueError("not a HAR file: log.entries is not a list")
    rows = []
    for n, e in enumerate(entries, 1):
        try:
            rows.append(_har_row(e))
        except Exception as exc:  # noqa: BLE001 - any malformed entry: the others are still imported
            if skipped is not None:
                skipped.append({"entry": n, "reason": f"{type(exc).__name__}: {str(exc)[:200]}"})
    return db.insert_flows(conn, rows)


# -- HTML report -------------------------------------------------------------------
# The light side of the interface (printable): neutral greys, red for high, amber for medium.
SEV_COLORS = {"high": "#b3192b", "medium": "#8f5a0a", "low": "#4d4d55", "info": "#6b6b74"}


# Characters that cannot be seen or that turn the reading direction, the same as in the interface (UNSEEN in app.js).
_UNSEEN = re.compile("[\x00-\x1f\x7f-\x9f\xad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")


def _one_line(text) -> str:
    """HTML of a value of the target that stands on one line: those characters written out (``\\u202e``)."""
    return html.escape(_UNSEEN.sub(lambda m: f"\\u{ord(m.group()):04x}", str(text)))


def _lines(text) -> str:
    """The same for a text of several lines: its line ends and tabs stay."""
    return re.sub(r"[^\n\t]+", lambda m: _one_line(m.group()), str(text).replace("\r\n", "\n"))


def _flow_excerpt(conn, flow_id: Optional[int], limit: int = 4000) -> tuple[str, str]:
    if not flow_id:
        return "", ""
    f = db.get_flow(conn, flow_id)
    if not f:
        return "", ""
    req = f"{f['method']} {f['path']} {f.get('http_version') or 'HTTP/1.1'}\n" + \
          "\n".join(f"{k}: {v}" for k, v in db.resend_headers(f["source"], f["req_headers"])) + "\n\n" + ((f["req_body"] or {}).get("text") or "")
    resp = ""
    if f.get("status_code") is not None:
        resp = f"{f.get('http_version') or 'HTTP/1.1'} {f['status_code']} {f.get('reason') or ''}\n" + \
               "\n".join(f"{k}: {v}" for k, v in f["resp_headers"]) + "\n\n" + ((f["resp_body"] or {}).get("text") or "")
    cut = lambda s: s if len(s) <= limit else s[:limit] + f"\n… [{len(s) - limit} more characters]"  # noqa: E731
    return cut(req), cut(resp)


def report_html(conn, lang: str = "tr", min_sev: str = "info", host: Optional[str] = None,
                title: str = "", include_requests: bool = True) -> str:
    order = passive.SEV_ORDER
    issues = [i for i in passive.list_issues(conn, lang, host)
              if order.get(i["severity"], 9) <= order.get(min_sev, 3)]
    tr = lang == "tr"
    L = (lambda a, b: a if tr else b)
    esc = html.escape
    counts = {s: sum(1 for i in issues if i["severity"] == s) for s in order}
    hosts = sorted({i["host"] for i in issues})
    title = title or L("Blackwall güvenlik raporu", "Blackwall security report")
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    parts = [f"""<!doctype html><html lang="{'tr' if tr else 'en'}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{esc(title)}</title>
<style>
body {{ font: 15px/1.6 'Hanken Grotesk', system-ui, sans-serif; color: #18181b; background: #f7f7f8; max-width: 980px; margin: 48px auto; padding: 0 28px; }}
h1 {{ font: 600 28px/1.2 'Hanken Grotesk', system-ui, sans-serif; letter-spacing: -.01em; margin: 0 0 6px; }}
h2 {{ font: 600 19px/1.3 'Hanken Grotesk', system-ui, sans-serif; letter-spacing: -.01em; margin: 44px 0 6px; padding-top: 16px;
      background: linear-gradient(90deg, #c81e32 0 56px, #dcdce0 56px 100%) top left / 100% 1px no-repeat; }}
h3 {{ font: 600 12px/1.4 'Hanken Grotesk', system-ui, sans-serif; letter-spacing: .04em; color: #3f3f46; margin: 18px 0 4px; }}
p {{ margin: 4px 0 10px; }}
.meta {{ color: #5c5c65; font-size: 13px; }}
.sev {{ font: 600 12px 'JetBrains Mono', ui-monospace, monospace; letter-spacing: .06em; }}
table.sum {{ border-collapse: collapse; margin: 18px 0; font: 14px 'JetBrains Mono', ui-monospace, monospace; }}
table.sum td {{ padding: 2px 22px 2px 0; }}
table.idx {{ border-collapse: collapse; width: 100%; font-size: 13.5px; }}
table.idx th {{ text-align: left; font-weight: 600; color: #5c5c65; padding: 4px 10px 6px 0; border-bottom: 1px solid #3f3f46; }}
table.idx td {{ padding: 5px 10px 5px 0; border-bottom: 1px solid #dcdce0; vertical-align: top; }}
pre {{ font: 12px/1.5 'JetBrains Mono', ui-monospace, monospace; white-space: pre-wrap; word-break: break-all; margin: 4px 0;
       padding: 10px 12px; background: #ececef; }}
a {{ color: #b3192b; }}
@media print {{ body {{ background: #fff; margin: 0 auto; }} h2 {{ break-before: page; }} }}
</style></head><body>
<h1>{esc(title)}</h1>
<div class="meta">{esc(L('Oluşturulma', 'Generated'))}: {esc(now)} · Blackwall {esc(_version())} · {esc(L('Hedefler', 'Targets'))}: {_one_line(', '.join(hosts) or '—')}</div>
<table class="sum">""" + "".join(
        f'<tr><td class="sev" style="color:{SEV_COLORS[s]}">{s.upper()}</td><td>{counts[s]}</td></tr>' for s in order) + "</table>"]
    if not issues:
        parts.append(f"<p>{esc(L('Seçilen ölçütlere uyan bulgu yok.', 'No issues match the selected criteria.'))}</p>")
    else:
        parts.append(f"<table class='idx'><tr><th>#</th><th>{esc(L('Önem', 'Severity'))}</th><th>{esc(L('Bulgu', 'Issue'))}</th>"
                     f"<th>{esc(L('Yer', 'Location'))}</th></tr>")
        for n, i in enumerate(issues, 1):
            parts.append(f"<tr><td><a href='#i{n}'>{n}</a></td><td class='sev' style='color:{SEV_COLORS[i['severity']]}'>"
                         f"{esc(i['severity'].upper())}</td><td>{_one_line(i['name'])}</td><td>{_one_line(i['host'] + i['path'])}</td></tr>")
        parts.append("</table>")
        for n, i in enumerate(issues, 1):
            parts.append(f"<h2 id='i{n}'>{n}. {_one_line(i['name'])}</h2>"
                         f"<div class='meta'><span class='sev' style='color:{SEV_COLORS[i['severity']]}'>{esc(i['severity'].upper())}</span>"
                         f" · {esc(L('güven', 'confidence'))}: {esc(i['confidence'])} · {esc(i['origin'])} · "
                         f"{_one_line(i['url'])}{(' · ' + _lines(i['detail'])) if i['detail'] else ''}</div>")
            parts.append(f"<h3>{esc(L('AÇIKLAMA', 'DESCRIPTION'))}</h3><p>{esc(i['description'])}</p>")
            if i["evidence"]:
                parts.append(f"<h3>{esc(L('KANIT', 'EVIDENCE'))}</h3><pre>{esc(i['evidence'])}</pre>")
            parts.append(f"<h3>{esc(L('ÇÖZÜM', 'REMEDIATION'))}</h3><p>{esc(i['remediation'])}</p>")
            if include_requests:
                rq, rs = _flow_excerpt(conn, i["flow_id"])
                if rq:
                    parts.append(f"<h3>{esc(L('İSTEK', 'REQUEST'))}</h3><pre>{esc(rq)}</pre>")
                if rs:
                    parts.append(f"<h3>{esc(L('YANIT', 'RESPONSE'))}</h3><pre>{esc(rs)}</pre>")
    parts.append("</body></html>")
    return "".join(parts)
