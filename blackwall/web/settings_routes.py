"""Stored engine settings: scope, match and replace, session handling, macros, network, plugins."""
from __future__ import annotations

import asyncio
import json
from csv import Error as csv_Error
from typing import Optional

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from blackwall import agentpolicy, config, db, h1scope, matchreplace, netcfg, netguard, plugins, ratelimit, session, uiprefs
from blackwall.web.common import TwoLanguageError, _require_scope, req_lang

router = APIRouter()


def _update(change) -> dict:
    """``config.update``; 409 with the reason when the save is refused (``config.NotSaved``)."""
    try:
        return config.update(change)
    except config.NotSaved as exc:
        raise HTTPException(409, str(exc))


# ---------------------------------------------------------------------------
# Scope (bug-bounty allow-list) + global (researcher) headers
# ---------------------------------------------------------------------------
def _bad_entries(bad: list[str]) -> TwoLanguageError:
    shown = ", ".join(f"'{agentpolicy.clean_text(b.strip(), 200)}'" for b in bad[:10]) + (", …" if len(bad) > 10 else "")
    return TwoLanguageError(
        400, f"Geçerli bir host değil, kaydedilmedi: {shown} (host, *.alan, IP ağı; şema, port, yol ve IP aralığı olmadan)",
        f"Not a valid host, not saved: {shown} (host, *.domain, IP network; without scheme, port, path or IP range)")


def _scope_entries(value, exclusion: bool) -> tuple[list[str], list[str]]:
    """(entries, texts that can match no host) of a list or a comma/space-separated string."""
    if isinstance(value, str):
        value = value.replace(",", " ").split()
    good, bad = [], []
    for v in value or []:
        if str(v).strip():
            try:
                good.append(config.scope_entry(str(v), exclusion))
            except ValueError:
                bad.append(str(v))
    return good, bad


class ScopeConfig(BaseModel):
    scope_enabled: Optional[bool] = None
    allowed_hosts: object = None       # list[str] or a comma/space-separated string
    excluded_hosts: object = None      # same; wins over allowed_hosts
    global_headers: Optional[list] = None
    host_name_grants: Optional[list] = None   # [{name, to: "ip:port"}]: Host header values an agent may send there only
    rate_limit: Optional[dict] = None   # {enabled, rps, exempt_hosts, per_host}


@router.get("/api/scope")
def api_scope_get():
    cfg = config.load()
    if netguard.agent_ctx.get():     # an agent reads scope, not the upstream proxy's credentials
        cfg = dict(cfg, network=dict(cfg.get("network") or {}, upstream_auth="[hidden]"))
    return cfg


@router.post("/api/scope")
def api_scope_set(cfg: ScopeConfig):
    per_host = (cfg.rate_limit or {}).get("per_host")
    for host in [h for h in per_host if str(h).strip()] if isinstance(per_host, dict) else []:
        try:
            ratelimit.host_key(str(host))
        except ValueError:
            shown = agentpolicy.clean_text(str(host), 200)
            raise TwoLanguageError(400, f"Hız sınırı: geçerli bir host değil: '{shown}'; hiçbir şey kaydedilmedi",
                                   f"Rate limit: not a valid host: '{shown}'; nothing was saved")
    new = {k: v for k in ("scope_enabled", "allowed_hosts", "excluded_hosts", "global_headers")
           if (v := getattr(cfg, k)) is not None}
    bad: list[str] = []
    for k in ("allowed_hosts", "excluded_hosts"):
        if k in new:
            new[k], wrong = _scope_entries(new[k], exclusion=k == "excluded_hosts")
            bad += wrong
    if bad:                          # an exclusion that matches nothing would leave its host open
        raise _bad_entries(bad)
    if cfg.host_name_grants is not None:
        try:
            new["host_name_grants"] = [config.host_name_grant(g) for g in cfg.host_name_grants]
            if len(new["host_name_grants"]) > config.MAX_HOST_NAME_GRANTS:
                raise ValueError("too many")
        except ValueError:
            raise TwoLanguageError(
                400, f"Host adı izni geçersiz, kaydedilmedi: her biri {{name: tek host, to: IP:port}}, en çok {config.MAX_HOST_NAME_GRANTS}",
                f"Not a valid Host name grant, not saved: each is {{name: one host, to: IP:port}}, at most {config.MAX_HOST_NAME_GRANTS}")
    return _update(lambda d: dict(d, **new, rate_limit=dict(d["rate_limit"], **(cfg.rate_limit or {}))))


class ScopeHost(BaseModel):
    host: str                               # one entry: host, *.domain, IP network or glob
    scope_enabled: Optional[bool] = None    # as in POST /api/scope: left out, the switch stays as it is


@router.post("/api/scope/hosts")
def api_scope_add_host(body: ScopeHost):
    """Human only: add one entry to ``allowed_hosts``; everything else stays, also what is saved at the same time."""
    try:
        entry = config.scope_entry(body.host)
    except ValueError:
        raise _bad_entries([body.host])
    out: dict = {}

    def add(d: dict) -> dict:
        allowed = list(d["allowed_hosts"])
        rule = config.blocking_rule(entry, d)
        if rule:
            raise TwoLanguageError(409, f"'{entry}' kapsama eklenmedi: dışlama kuralı '{rule}' engelliyor",
                                   f"'{entry}' was not added to the scope: the exclusion '{rule}' blocks it")
        by = next((e for e in allowed if config.entry_covers(e, entry)), None)
        out.update(host=entry, added=by is None, covered_by=by)
        new = {} if body.scope_enabled is None else {"scope_enabled": body.scope_enabled}
        return dict(d, allowed_hosts=allowed if by else [*allowed, entry], **new)
    saved = _update(add)
    return {**out, "config": saved}


class ScopeImport(BaseModel):
    text: str
    apply: bool = False          # False: preview only
    replace: bool = False        # True: replace the lists instead of adding to them


@router.post("/api/scope/import")
def api_scope_import(body: ScopeImport):
    if not body.text.strip():
        raise HTTPException(400, "Scope metni boş")
    try:
        parsed = h1scope.parse(body.text)
    except (ValueError, csv_Error) as exc:
        raise HTTPException(400, f"Scope okunamadı: {exc}")
    out: dict = {}

    def merged(d: dict) -> dict:
        new = h1scope.merge(d, parsed, body.replace)
        out["conflicts"] = h1scope.conflicts(d, new, parsed, body.replace)
        return new

    def apply(d: dict) -> dict:
        new = merged(d)
        listed = parsed["allowed"] or parsed["cancelled"] or (d["allowed_hosts"] and (d["scope_enabled"] or not body.replace))
        if listed and not new["allowed_hosts"]:        # an empty allow-list means "no scope": every host would be open
            raise _nothing_left(out["conflicts"], parsed["paths"])
        return new

    if body.apply:
        if not parsed["allowed"] and not parsed["excluded"]:
            raise HTTPException(400, "İçe alınacak web varlığı yok")
        out["config"] = _update(apply)
    else:
        merged(config.load())
    kept_out = {c["host"] for c in out["conflicts"]}
    del parsed["cancelled"]                            # they are among the conflicts
    return {**parsed, "allowed": [h for h in parsed["allowed"] if h not in kept_out], **out}


def _nothing_left(conflicts: list[dict], paths: list[dict]) -> TwoLanguageError:
    tr = "Kaydedilmedi: bu içe aktarmadan sonra izinli listede host kalmazdı; boş liste kapsamı kapatır ve her host'a izin verir."
    en = "Not saved: this import would leave no host in the allow-list, and an empty list turns the scope off and lets every host through."
    if conflicts:
        names = ", ".join(c["host"] for c in conflicts[:10]) + (", …" if len(conflicts) > 10 else "")
        tr += f" Hem kapsamda hem kapsam dışında: {names}."
        en += f" Both in scope and out of scope: {names}."
    hosts = {c["host"] for c in conflicts}
    lines = [p["identifier"] for p in paths if p["host"] in hosts]
    if lines:
        shown = ", ".join(agentpolicy.clean_text(x, 200) for x in lines[:5]) + (", …" if len(lines) > 5 else "")
        tr += f" Tek bir yol dışlanamaz, host'un tamamı dışlanır: host'u test edecekseniz şu satırları metinden çıkarın ve o yollardan kendiniz uzak durun: {shown}"
        en += f" A path cannot be excluded on its own, only its whole host: to test the host, take these lines out of the text and keep away from those paths yourself: {shown}"
    return TwoLanguageError(409, tr, en)


# ---------------------------------------------------------------------------
# Match & Replace + session handling (cookie jar, macros, session rules)
# ---------------------------------------------------------------------------
class RuleList(BaseModel):
    rules: list = Field(default_factory=list)


@router.get("/api/match-replace")
def api_mr_get():
    return {"rules": config.load()["match_replace"]}


@router.post("/api/match-replace")
def api_mr_set(body: RuleList):
    try:
        rules = matchreplace.normalize_rules(body.rules, strict=True)
    except matchreplace.RuleError as exc:
        raise TwoLanguageError(400, f"Geçersiz kural: {exc.tr}", f"Invalid rule: {exc}")
    return {"rules": _update(lambda d: dict(d, match_replace=rules))["match_replace"]}


class SessionSettings(BaseModel):
    cookie_jar: Optional[dict] = None
    rules: Optional[list] = None


@router.get("/api/session")
def api_session_get():
    return config.load()["session"]


@router.post("/api/session")
def api_session_set(body: SessionSettings):
    new = {k: v for k in ("cookie_jar", "rules") if (v := getattr(body, k)) is not None}
    try:
        return _update(lambda d: dict(d, session=session.normalize_settings({**d["session"], **new},
                                                                                  strict=True)))["session"]
    except ValueError as exc:
        raise HTTPException(400, f"Geçersiz kural: {exc}")


@router.get("/api/cookies")
def api_cookies():
    conn = db.connect()
    try:
        return {"cookies": db.jar_list(conn)}
    finally:
        conn.close()


class CookieIn(BaseModel):
    domain: str
    name: str
    value: str = ""
    path: str = "/"
    host_only: bool = True


@router.post("/api/cookies")
def api_cookie_set(c: CookieIn):
    if not c.domain.strip() or not c.name.strip():
        raise HTTPException(400, "domain ve name gerekli")
    domain = c.domain.strip()
    # ".example.com", as the jar table and the browsers write it, is a cookie for the subdomains too
    host_only = c.host_only if "host_only" in c.model_fields_set else not domain.startswith(".")
    conn = db.connect()
    try:
        db.jar_upsert(conn, {"domain": session._host(domain.lstrip(".")), "name": c.name.strip(),
                             "value": c.value, "path": c.path or "/", "host_only": host_only,
                             "expires": None})
    finally:
        conn.close()
    return {"ok": True}


@router.delete("/api/cookies")
def api_cookies_clear(cookie_id: Optional[int] = None):
    conn = db.connect()
    try:
        return {"deleted": db.jar_delete(conn, cookie_id)}
    finally:
        conn.close()


class MacroIn(BaseModel):
    name: str = "macro"
    steps: list = Field(default_factory=list)


def _macro_clean(m: MacroIn) -> dict:
    try:
        macro = session.normalize_macro(m.model_dump())
    except ValueError as exc:
        raise HTTPException(400, f"Geçersiz makro: {exc}")
    if not macro["steps"]:
        raise HTTPException(400, "Makroda en az bir adım olmalı")
    return macro


@router.get("/api/macros")
def api_macros():
    conn = db.connect()
    try:
        return {"macros": db.macro_list(conn)}
    finally:
        conn.close()


@router.post("/api/macros")
def api_macro_create(m: MacroIn):
    macro = _macro_clean(m)
    conn = db.connect()
    try:
        return db.macro_get(conn, db.macro_save(conn, macro))
    finally:
        conn.close()


@router.put("/api/macros/{macro_id}")
def api_macro_update(macro_id: int, m: MacroIn):
    macro = _macro_clean(m)
    conn = db.connect()
    try:
        if db.macro_get(conn, macro_id) is None:
            raise HTTPException(404, "Makro bulunamadı")
        db.macro_save(conn, macro, macro_id)
        return db.macro_get(conn, macro_id)
    finally:
        conn.close()


@router.delete("/api/macros/{macro_id}")
def api_macro_delete(macro_id: int):
    conn = db.connect()
    try:
        if not db.macro_delete(conn, macro_id):
            raise HTTPException(404, "Makro bulunamadı")
    finally:
        conn.close()
    return {"ok": True}


@router.post("/api/macros/{macro_id}/run")
async def api_macro_run(macro_id: int, target: Optional[str] = None):
    """Test a macro; ``target`` (host[:port]) stands in for {{host}}."""
    conn = db.connect()
    try:
        macro = db.macro_get(conn, macro_id)
    finally:
        conn.close()
    if macro is None:
        raise HTTPException(404, "Makro bulunamadı")
    target = (target or "").strip() or None
    if target:
        _require_scope(config.bare_host(target))
    return await asyncio.to_thread(session.run_macro, macro, target=target)


@router.get("/api/flows/{flow_id}/as-step")
def api_flow_as_step(flow_id: int):
    """A History flow as a macro step (raw request text + connection target)."""
    conn = db.connect()
    try:
        f = db.get_flow(conn, flow_id)
    finally:
        conn.close()
    if f is None:
        raise HTTPException(404, "Akış bulunamadı")
    headers, sent = db.resend_decoded(f["source"], f["req_headers"],
                                      ((f.get("req_body") or {}).get("text") or "").encode("utf-8", "surrogatepass"))
    lines = [f"{f['method']} {f['path']} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers]
    body = sent.decode("utf-8", "surrogatepass")
    return {"scheme": f["scheme"], "host": f["host"], "port": f["port"],
            "request_text": "\r\n".join(lines) + "\r\n\r\n" + body,
            "follow_redirects": False, "extracts": []}


@router.get("/api/network")
def api_network_get():
    conn = db.connect()
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS proxy_status (key TEXT PRIMARY KEY, value TEXT)")
        r = conn.execute("SELECT value FROM proxy_status WHERE key='network'").fetchone()
        storage = db.storage_state(conn)
    finally:
        conn.close()
    return {"settings": config.load()["network"], "status": json.loads(r["value"]) if r else None, "storage": storage}


@router.post("/api/network")
def api_network_set(body: dict):
    try:
        clean = netcfg.normalize_settings(body, strict=True)
    except netcfg.SettingsError as exc:
        raise TwoLanguageError(400, exc.tr, str(exc))
    saved = _update(lambda d: dict(d, network=clean))["network"]
    netcfg.apply_env(saved)
    return saved


# ---------------------------------------------------------------------------
# UI preferences (the desktop window keeps no localStorage between starts)
# ---------------------------------------------------------------------------
class UiPrefs(BaseModel):
    prefs: dict = Field(default_factory=dict)      # {"bw-...": any JSON value; null removes the key}


@router.get("/api/ui/prefs")
def api_ui_prefs_get():
    return {"prefs": uiprefs.load()}


@router.post("/api/ui/prefs")
def api_ui_prefs_set(body: UiPrefs):
    """Human only. Changes the keys given, keeps the others."""
    try:
        return {"prefs": uiprefs.update(body.prefs)}
    except ValueError as exc:
        raise HTTPException(400, f"Geçersiz tercih: {exc}")
    except OSError as exc:
        raise HTTPException(409, f"Tercihler kaydedilemedi: {exc}")


# ---------------------------------------------------------------------------
# Plugins
# ---------------------------------------------------------------------------
@router.get("/api/plugins")
def api_plugins(request: Request):
    files = plugins.discover()
    for f in files:
        if f["error"] == plugins.BAD_NAME[1] and req_lang(request) == "tr":
            f["error"] = plugins.BAD_NAME[0]
    loaded, bad = [], {}
    for p in plugins.current():
        try:
            fields = plugins.form_fields(p)
        except plugins.ERRORS as exc:       # changed after the load: the others and the switch must still be shown
            fields, bad[getattr(p, "_file", "")] = [], plugins.sendable(f"{type(exc).__name__}: {exc}")
        loaded.append({"id": plugins.sendable(p.id), "name": plugins.sendable(p.name), "file": getattr(p, "_file", ""),
                       "fields": fields,
                       "hooks": [h for h in plugins.HOOKS if plugins._implements(p, h)]})
    for f in files:
        f["load_error"] = plugins._state["errors"].get(f["file"]) or bad.get(f["file"])
    return {"dir": str(plugins.PLUGIN_DIR), "files": files, "loaded": loaded,
            "examples": sorted(x.stem for x in plugins.EXAMPLES_DIR.glob("*.py"))}


class PluginToggle(BaseModel):
    file: str
    enabled: bool


@router.post("/api/plugins/enable")
def api_plugins_enable(body: PluginToggle):
    if plugins.bad_file_name(body.file):
        raise TwoLanguageError(400, *plugins.BAD_NAME)
    if not plugins.FILE_NAME.fullmatch(body.file) or not (plugins.PLUGIN_DIR / f"{body.file}.py").exists():
        raise HTTPException(404, "Eklenti bulunamadı")
    def toggle(d: dict) -> dict:
        others = set(d["plugins"]["enabled"]) - {body.file}
        return dict(d, plugins={"enabled": sorted(others | {body.file} if body.enabled else others)})
    enabled = _update(toggle)["plugins"]["enabled"]
    plugins._state["checked"] = 0.0     # reload now
    plugins.current()
    return {"enabled": enabled, "error": plugins._state["errors"].get(body.file)}


@router.post("/api/plugins/install-examples")
def api_plugins_examples():
    return {"copied": plugins.install_examples()}


class PluginRun(BaseModel):
    params: dict = Field(default_factory=dict)


@router.post("/api/plugins/{plugin_id}/run")
async def api_plugin_run(plugin_id: str, body: PluginRun):
    p = plugins.find(plugin_id)
    if p is None:
        raise HTTPException(404, "Eklenti bulunamadı")
    try:
        out = await asyncio.to_thread(p.run, body.params)
    except plugins.ERRORS as exc:
        plugins._fail(p, "run", exc)
        raise HTTPException(400, plugins.sendable(f"Eklenti hatası: {type(exc).__name__}: {exc}"))
    finally:
        plugins._flush_logs(p)
    return {"result": plugins.sendable(out)}


@router.get("/api/plugins/log")
def api_plugins_log(limit: int = Query(200, ge=1, le=1000)):
    conn = db.connect()
    try:
        rows = conn.execute("SELECT * FROM plugin_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    finally:
        conn.close()
    return {"log": [dict(r) for r in rows]}


@router.delete("/api/plugins/log")
def api_plugins_log_clear():
    conn = db.connect()
    try:
        conn.execute("DELETE FROM plugin_log")
    finally:
        conn.close()
    return {"ok": True}
