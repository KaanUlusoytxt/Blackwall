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
import html
import json
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl, urlsplit

from blackwall import config, db, passive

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


def list_projects() -> list[dict]:
    PROJECT_DIR.mkdir(parents=True, exist_ok=True)
    out = []
    for p in sorted(PROJECT_DIR.glob("*.bwproj"), key=lambda x: -x.stat().st_mtime):
        out.append({"name": p.stem, "size": p.stat().st_size, "modified": p.stat().st_mtime})
    return out


def save(name: str) -> dict:
    """Write the live project (tables + config) to projects/<name>.bwproj."""
    path = _path(name)
    PROJECT_DIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    if tmp.exists():
        tmp.unlink()
    conn = db.connect()
    try:
        _ensure_tables(conn)
        conn.execute("VACUUM INTO ?", (str(tmp),))
    finally:
        conn.close()
    out = sqlite3.connect(str(tmp))
    try:
        # Drop transient tables; store the runtime config.
        for t in ("ws_inject", "intercepts"):
            out.execute(f"DROP TABLE IF EXISTS {t}")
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
    tmp.replace(path)
    return {"name": path.stem, "size": path.stat().st_size}


def _check_project_file(path: Path) -> None:
    with open(path, "rb") as f:
        if f.read(16) != b"SQLite format 3\x00":
            raise ValueError("not a Blackwall project (SQLite) file")
    c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        c.close()
    if "flows" not in names or "project_meta" not in names:
        raise ValueError("not a Blackwall project file (flows/project_meta tables missing)")


def clear_all(conn) -> None:
    """Delete every project row. Call _ensure_tables() first, outside any transaction:
    executescript() (used to create tables) commits an open transaction."""
    for t in TABLES + ["ws_inject", "intercepts"]:
        conn.execute(f"DELETE FROM {t}")
    conn.execute("DELETE FROM sqlite_sequence")


def open_project(name: str) -> dict:
    """Replace the live data with the project's rows and restore its config (except ``MACHINE_KEYS``)."""
    path = _path(name)
    if not path.exists():
        raise FileNotFoundError(name)
    _check_project_file(path)
    conn = db.connect()
    counts = {}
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
        conn.execute("DETACH DATABASE p")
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


def new_project(keep_config: bool = True) -> None:
    """Clear every project row. ``keep_config=False`` also resets the project's settings to the defaults; this
    machine's settings (``MACHINE_KEYS``: agent policy, rate limit, network / upstream proxy, agent cage, plugins)
    stay as they are live, as when a project is opened."""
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


def import_file(name: str, data: bytes) -> dict:
    path = _path(name)
    PROJECT_DIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".upload")
    tmp.write_bytes(data)
    try:
        _check_project_file(tmp)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    tmp.replace(path)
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


def to_har(rows: list) -> dict:
    entries = []
    for r in rows:
        rqh = json.loads(r["req_headers"]) if r["req_headers"] else []
        rsh = json.loads(r["resp_headers"]) if r["resp_headers"] else []
        req_body = r["req_body"] or b""
        ctype = next((v for k, v in rqh if str(k).lower() == "content-type"), "")
        req = {"method": r["method"], "url": r["url"], "httpVersion": r["http_version"] or "HTTP/1.1",
               "headers": [{"name": k, "value": v} for k, v in rqh],
               "queryString": [{"name": k, "value": v} for k, v in parse_qsl(urlsplit(r["url"]).query, keep_blank_values=True)],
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
        entries.append({"startedDateTime": _iso(r["created_at"]), "time": r["duration_ms"] or 0,
                        "request": req, "response": resp, "cache": {},
                        "timings": {"send": 0, "wait": r["duration_ms"] or 0, "receive": 0},
                        "comment": " ".join(x for x in (r["source"], r["note"] or "", r["error"] or "") if x)})
    return {"log": {"version": "1.2", "creator": {"name": "Blackwall", "version": _version()}, "entries": entries}}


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


def import_har(conn, har: dict) -> int:
    entries = (har or {}).get("log", {}).get("entries", [])
    n = 0
    for e in entries:
        req, resp = e.get("request") or {}, e.get("response") or {}
        url = req.get("url") or ""
        sp = urlsplit(url)
        if not sp.hostname:
            continue
        pd = req.get("postData") or {}
        body = None
        if pd.get("text"):
            body = base64.b64decode(pd["text"]) if pd.get("encoding") == "base64" else pd["text"].encode("utf-8")
        content = resp.get("content") or {}
        rbody = None
        if content.get("text"):
            rbody = base64.b64decode(content["text"]) if content.get("encoding") == "base64" else content["text"].encode("utf-8")
        # A HAR body is decoded: drop Content-Encoding so it is not decoded twice. Not when the text says it still
        # holds the encoded bytes (Blackwall's own export of a body it could not decode): the header then stays
        still_encoded = bool(content.get(_STILL_ENCODED))
        rsh = [(str(h.get("name", "")), str(h.get("value", ""))) for h in resp.get("headers") or []
               if isinstance(h, dict) and (still_encoded or str(h.get("name", "")).lower() != "content-encoding")]
        try:
            ts = datetime.fromisoformat(str(e.get("startedDateTime", "")).replace("Z", "+00:00")).timestamp()
        except ValueError:
            ts = time.time()
        path = sp.path or "/"
        if sp.query:
            path += "?" + sp.query
        db.insert_flow(conn, source="import", method=req.get("method") or "GET", scheme=sp.scheme or "http",
                       host=sp.hostname, port=sp.port or (443 if sp.scheme == "https" else 80), path=path, url=url,
                       http_version=req.get("httpVersion"), req_headers=[(str(h.get("name", "")), str(h.get("value", ""))) for h in req.get("headers") or []
                                    if isinstance(h, dict)],
                       req_body=body, status_code=_har_status(resp.get("status")), reason=resp.get("statusText"),
                       resp_headers=rsh, resp_body=rbody, duration_ms=e.get("time"), created_at=ts)
        n += 1
    return n


# -- HTML report -------------------------------------------------------------------
# Light variant of the Blackwall palette (printable): one red family + greys.
SEV_COLORS = {"high": "#9b082f", "medium": "#cc3b5e", "low": "#3e0611", "info": "#4a4a4a"}


def _flow_excerpt(conn, flow_id: Optional[int], limit: int = 4000) -> tuple[str, str]:
    if not flow_id:
        return "", ""
    f = db.get_flow(conn, flow_id)
    if not f:
        return "", ""
    req = f"{f['method']} {f['path']} {f.get('http_version') or 'HTTP/1.1'}\n" + \
          "\n".join(f"{k}: {v}" for k, v in f["req_headers"]) + "\n\n" + ((f["req_body"] or {}).get("text") or "")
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
body {{ font: 15px/1.6 'Hanken Grotesk', system-ui, sans-serif; color: #1a0309; background: #f6efef; max-width: 980px; margin: 48px auto; padding: 0 28px; }}
h1 {{ font: 500 34px/1.15 'Source Serif 4', Georgia, serif; letter-spacing: -.01em; margin: 0 0 6px; }}
h2 {{ font: 500 23px/1.25 'Source Serif 4', Georgia, serif; letter-spacing: -.01em; margin: 44px 0 6px; padding-top: 16px;
      background: linear-gradient(90deg, #9b082f 0 56px, #e3cfd3 56px 100%) top left / 100% 1px no-repeat; }}
h3 {{ font: 600 12px/1.4 'Hanken Grotesk', system-ui, sans-serif; letter-spacing: .04em; color: #7f182e; margin: 18px 0 4px; }}
p {{ margin: 4px 0 10px; }}
.meta {{ color: #6b5a5e; font-size: 13px; }}
.sev {{ font: 600 12px 'JetBrains Mono', ui-monospace, monospace; letter-spacing: .06em; }}
table.sum {{ border-collapse: collapse; margin: 18px 0; font: 14px 'JetBrains Mono', ui-monospace, monospace; }}
table.sum td {{ padding: 2px 22px 2px 0; }}
table.idx {{ border-collapse: collapse; width: 100%; font-size: 13.5px; }}
table.idx th {{ text-align: left; font-weight: 600; color: #6b5a5e; padding: 4px 10px 6px 0; border-bottom: 1px solid #3e0611; }}
table.idx td {{ padding: 5px 10px 5px 0; border-bottom: 1px solid #e3cfd3; vertical-align: top; }}
pre {{ font: 12px/1.5 'JetBrains Mono', ui-monospace, monospace; white-space: pre-wrap; word-break: break-all; margin: 4px 0;
       padding: 10px 12px; background: linear-gradient(90deg, #ead9dc 0%, rgba(234, 217, 220, .5) 50%, transparent 88%); }}
a {{ color: #9b082f; }}
@media print {{ body {{ background: #fff; margin: 0 auto; }} h2 {{ break-before: page; }} }}
</style></head><body>
<h1>{esc(title)}</h1>
<div class="meta">{esc(L('Oluşturulma', 'Generated'))}: {esc(now)} · Blackwall {esc(_version())} · {esc(L('Hedefler', 'Targets'))}: {esc(', '.join(hosts) or '—')}</div>
<table class="sum">""" + "".join(
        f'<tr><td class="sev" style="color:{SEV_COLORS[s]}">{s.upper()}</td><td>{counts[s]}</td></tr>' for s in order) + "</table>"]
    if not issues:
        parts.append(f"<p>{esc(L('Seçilen ölçütlere uyan bulgu yok.', 'No issues match the selected criteria.'))}</p>")
    else:
        parts.append(f"<table class='idx'><tr><th>#</th><th>{esc(L('Önem', 'Severity'))}</th><th>{esc(L('Bulgu', 'Issue'))}</th>"
                     f"<th>{esc(L('Yer', 'Location'))}</th></tr>")
        for n, i in enumerate(issues, 1):
            parts.append(f"<tr><td><a href='#i{n}'>{n}</a></td><td class='sev' style='color:{SEV_COLORS[i['severity']]}'>"
                         f"{esc(i['severity'].upper())}</td><td>{esc(i['name'])}</td><td>{esc(i['host'] + i['path'])}</td></tr>")
        parts.append("</table>")
        for n, i in enumerate(issues, 1):
            parts.append(f"<h2 id='i{n}'>{n}. {esc(i['name'])}</h2>"
                         f"<div class='meta'><span class='sev' style='color:{SEV_COLORS[i['severity']]}'>{esc(i['severity'].upper())}</span>"
                         f" · {esc(L('güven', 'confidence'))}: {esc(i['confidence'])} · {esc(i['origin'])} · "
                         f"{esc(i['url'])}{(' · ' + esc(i['detail'])) if i['detail'] else ''}</div>")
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
