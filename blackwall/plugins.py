"""Plugin manager: discovers, loads and calls plugins (see plugin_api.py).

* Discovery reads plugin files statically (``ast``) so a disabled plugin's code is
  never executed; only enabled files are imported.
* Both processes (the proxy addon and the web app) use the manager; each reloads a
  plugin when it is enabled/disabled or its file changes.
* Every hook call is isolated: an exception is recorded (``plugin_log`` table, so
  the UI sees proxy-side errors too) and the traffic continues unchanged.
"""
from __future__ import annotations

import ast
import importlib.util
import inspect
import json
import os
import re
import shutil
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from blackwall import config
from blackwall.plugin_api import Context, Issue, Plugin, Request, Response

PLUGIN_DIR = Path(os.environ.get("BLACKWALL_PLUGINS", config.CONFIG_PATH.parent / "plugins"))
EXAMPLES_DIR = Path(__file__).resolve().parent / "examples" / "plugins"
HOOKS = ("on_request", "on_response", "passive_check", "active_check", "run")
_lock = threading.RLock()
_state: dict[str, Any] = {"loaded": {}, "sig": None, "checked": 0.0, "errors": {}}
config.dir_pin_ok(PLUGIN_DIR, "plugin")      # pin the directory seen at startup (see config.dir_pin_ok)
_sink = None          # callable(plugin_id, level, message) — set by each process
PROCESS = "web"
# What a plugin's own code may raise. SystemExit too: ``sys.exit("pip install x first")`` in a plugin would end the
# proxy or the engine. Not every BaseException: a cancelled scan and Ctrl-C must get through.
ERRORS = (Exception, SystemExit)


# A plugin file's name without .py: it is stored in the settings and is part of a module's name.
FILE_NAME = re.compile(r"[A-Za-z0-9_\-]{1,64}")
BAD_NAME = ("Dosyayı yeniden adlandırın: .py'den önce yalnız harf (a-z), rakam, _ ve - olabilir, en çok 64 karakter",
            "Rename the file: before .py only letters (a-z), digits, _ and - are allowed, at most 64 characters")


def bad_file_name(name: str) -> bool:
    """Is ``name`` a plugin file that is there but cannot be switched on because of its name?"""
    return not FILE_NAME.fullmatch(name) and any(sendable(p.stem) == name for p in PLUGIN_DIR.glob("*.py"))


def normalize_settings(data) -> dict:
    data = data if isinstance(data, dict) else {}
    en = data.get("enabled") or []
    return {"enabled": sorted({str(x) for x in en if FILE_NAME.fullmatch(str(x))})}


def set_sink(fn, process: str) -> None:
    global _sink, PROCESS
    _sink, PROCESS = fn, process


def _emit(pid: str, level: str, msg: str) -> None:
    if _sink:
        try:
            _sink(pid, level, msg[:2000])
        except Exception:  # noqa: BLE001
            pass


def sendable(value):
    """A plugin's value as an answer can carry it: as it is when it is JSON, else as text. A lone surrogate, which no
    answer can hold, is written as its escape."""
    try:
        json.dumps(value, allow_nan=False, ensure_ascii=False).encode("utf-8")
        return value
    except (TypeError, ValueError, RecursionError):
        return str(value).encode("utf-8", "backslashreplace").decode("utf-8")


# -- discovery (no code execution) ------------------------------------------------
def _static_info(path: Path) -> dict:
    info = {"file": sendable(path.stem), "plugins": [], "error": None}
    try:
        tree = ast.parse(path.read_text("utf-8"), filename=str(path))
    except (SyntaxError, UnicodeDecodeError, OSError) as exc:
        info["error"] = sendable(f"{type(exc).__name__}: {exc}")
        return info
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        if not any(getattr(b, "id", None) == "Plugin" or getattr(b, "attr", None) == "Plugin" for b in node.bases):
            continue
        meta = {"class": node.name, "id": "", "name": node.name, "description": "", "hooks": []}
        for st in node.body:
            if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                if isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
                    if st.targets[0].id in ("id", "name", "description"):
                        meta[st.targets[0].id] = sendable(st.value.value)
                if st.targets[0].id == "fields":
                    meta["hooks"].append("run")
            elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)) and st.name in HOOKS:
                if st.name not in meta["hooks"]:
                    meta["hooks"].append(st.name)
        meta["id"] = meta["id"] or node.name.lower()
        info["plugins"].append(meta)
    if not info["plugins"]:
        info["error"] = "no Plugin subclass found"
    return info


def discover() -> list[dict]:
    PLUGIN_DIR.mkdir(parents=True, exist_ok=True)
    enabled = set(config.load()["plugins"]["enabled"])
    out = []
    for p in sorted(PLUGIN_DIR.glob("*.py")):
        if p.name.startswith("_"):
            continue
        info = _static_info(p)
        if not FILE_NAME.fullmatch(p.stem):
            info["error"] = BAD_NAME[1]
        info["enabled"] = p.stem in enabled
        info["load_error"] = _state["errors"].get(p.stem)
        out.append(info)
    return out


# -- loading ----------------------------------------------------------------------
def _signature(enabled: list[str]) -> tuple:
    sig = []
    for name in enabled:
        p = PLUGIN_DIR / f"{name}.py"
        try:
            sig.append((name, p.stat().st_mtime_ns))
        except OSError:
            sig.append((name, None))
    return tuple(sig)


def _load_file(name: str) -> list[Plugin]:
    path = PLUGIN_DIR / f"{name}.py"
    source = path.read_bytes()
    if not config.dir_pin_ok(PLUGIN_DIR, "plugin"):        # after the read: what runs is from the directory seen at startup
        raise RuntimeError("plugin directory identity changed since startup")
    modname = f"blackwall_plugin_{name}_{int(time.time() * 1000)}"
    spec = importlib.util.spec_from_file_location(modname, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[modname] = module
    # Not exec_module: Python's bytecode cache knows a file by its size and the whole second it was saved in, and would
    # run the old code after a second save.
    exec(spec.loader.source_to_code(source, str(path)), module.__dict__)
    found = []
    for _n, obj in inspect.getmembers(module, inspect.isclass):
        if issubclass(obj, Plugin) and obj is not Plugin and obj.__module__ == modname:
            inst = obj()
            if not hasattr(inst, "_log"):          # an __init__ that does not call super().__init__()
                inst._log = []
            inst.id = sendable(str(inst.id or obj.__name__.lower()))
            inst.name = sendable(str(inst.name or obj.__name__))
            inst._file = name
            form_fields(inst)
            found.append(inst)
    if not found:
        raise ValueError("no Plugin subclass found")
    return found


def form_fields(p: Plugin) -> list[dict]:
    """The plugin's form as JSON values for the Plugins screen; TypeError when ``fields`` is not a list of Field."""
    fields = p.fields or []
    if not isinstance(fields, (list, tuple)):
        raise TypeError(f"{p.id}.fields must be a list of Field, not {type(fields).__name__}")
    out = []
    for f in fields:
        if not all(hasattr(f, a) for a in ("name", "label", "type", "default")):
            raise TypeError(f"{p.id}.fields must hold Field objects (blackwall.plugin_api.Field), not {type(f).__name__}")
        out.append({"name": sendable(str(f.name)), "label": sendable(str(f.label or f.name)),
                    "type": sendable(str(f.type)), "default": sendable(f.default)})
    return out


def current() -> list[Plugin]:
    """Enabled plugin instances. One is loaded when it is enabled or its file changes; the others keep their state."""
    now = time.monotonic()
    with _lock:
        if now - _state["checked"] < 1.0 and _state["sig"] is not None:
            return [p for ps in _state["loaded"].values() for p in ps]
        _state["checked"] = now
        if not config.dir_pin_ok(PLUGIN_DIR, "plugin"):
            return [p for ps in _state["loaded"].values() for p in ps]     # keep what is loaded
        enabled = config.load()["plugins"]["enabled"]
        sig = _signature(enabled)
        if sig != _state["sig"]:
            loaded, errors = {}, {}
            same = {name for name, _mtime in set(sig) & set(_state["sig"] or ())}
            for name in enabled:
                if not (PLUGIN_DIR / f"{name}.py").exists():
                    continue
                if name in same and name in _state["loaded"]:       # (one that failed is tried again)
                    loaded[name] = _state["loaded"][name]
                    continue
                try:
                    loaded[name] = _load_file(name)
                    _emit(name, "info", f"loaded in {PROCESS}")
                except ERRORS as exc:
                    errors[name] = sendable(f"{type(exc).__name__}: {exc}")
                    _emit(name, "error", f"load failed in {PROCESS}: {errors[name]}")
            _state.update(loaded=loaded, errors=errors, sig=sig)
        return [p for ps in _state["loaded"].values() for p in ps]


def has(hook: str) -> bool:
    return any(_implements(p, hook) for p in current())


def _implements(p: Plugin, hook: str) -> bool:
    return getattr(type(p), hook, None) is not getattr(Plugin, hook)


def _fail(p: Plugin, hook: str, exc: BaseException) -> None:
    tb = traceback.format_exception_only(type(exc), exc)[-1].strip()
    _emit(getattr(p, "_file", p.id), "error", f"{p.id}.{hook} ({PROCESS}): {tb}")


def _flush_logs(p: Plugin) -> None:
    log = getattr(p, "_log", None)
    if log:
        for line in log:
            _emit(getattr(p, "_file", p.id), "log", f"{p.id}: {line}")
        log.clear()


# -- hook runners -------------------------------------------------------------------
def _snap(msg, names: tuple) -> dict:
    """Copy of a message's fields (headers copied row by row: hooks change them in place)."""
    return {n: [[k, v] for k, v in msg.headers] if n == "headers" else getattr(msg, n) for n in names}


SLOW_HOOK = 1.0     # seconds; in the proxy nothing else moves while a hook runs


def _timed(p: Plugin, hook: str, call):
    """``call()``; one that takes long is named in the plugin log, since all traffic waited for it."""
    start = time.monotonic()
    try:
        return call()
    finally:
        took = time.monotonic() - start
        if took > SLOW_HOOK:
            _emit(getattr(p, "_file", p.id), "warn",
                  f"{p.id}.{hook} ({PROCESS}) took {took:.1f} s; other traffic waits while a hook runs")


def _text(value, what: str) -> str:
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", "surrogateescape")
    elif isinstance(value, int):
        value = str(value)
    if not isinstance(value, str):
        raise TypeError(f"{what} must be str, not {type(value).__name__}")
    value.encode("utf-8", "surrogateescape")        # half a surrogate pair cannot be sent
    return value


def _server(url: str) -> str:
    """Scheme, host and port as written; never raises."""
    return re.match(r"(?:[^/?#]*//)?[^/?#]*", url).group()


def _check(msg, before: dict) -> None:
    """Put what a plugin left in ``msg`` into the types the senders need; raises (the change is then undone and
    logged) when it cannot be sent. Without this the new headers went out with the old body."""
    if isinstance(msg.body, str):
        msg.body = msg.body.encode("utf-8")
    elif msg.body is None:
        msg.body = b""
    elif isinstance(msg.body, (bytearray, memoryview)):
        msg.body = bytes(msg.body)
    elif not isinstance(msg.body, bytes):
        raise TypeError(f"body must be bytes, not {type(msg.body).__name__}")
    msg.headers = [[_text(k, "header name"), _text(v, "header value")] for k, v in msg.headers]
    if isinstance(msg, Request):
        msg.method, msg.url = _text(msg.method, "method"), _text(msg.url, "url")
        if _server(msg.url) != _server(before["url"]):      # (in the proxy it is the Host header: may be no host at all)
            new = urlsplit(msg.url)
            if not new.hostname or new.port == 0:           # (.port raises for a bad one)
                raise ValueError(f"url has no valid host and port: {msg.url[:200]!r}")
    else:
        msg.reason = _text(msg.reason or "", "reason")
        msg.status = int(msg.status)
        if not 100 <= msg.status <= 999:
            raise ValueError(f"invalid status: {msg.status}")


def _run_in_place(plugins: list, hook: str, msg, names: tuple, call) -> tuple[dict, dict]:
    """Run ``call(plugin)`` for each plugin; what a plugin changed before it raised is undone, changes of the
    others stay. Returns the message's fields (before, after)."""
    before = good = _snap(msg, names)
    for p in plugins:
        try:
            _timed(p, hook, lambda: call(p))
            _check(msg, before)
            good = _snap(msg, names)
            msg.headers = [list(h) for h in good["headers"]]      # a plugin may have assigned an iterator: now used up
        except ERRORS as exc:
            _fail(p, hook, exc)
            for n in names:
                setattr(msg, n, [list(h) for h in good[n]] if n == "headers" else good[n])
        _flush_logs(p)
    return before, good


def run_request(tool: str, method: str, url: str, headers: list, body: Optional[bytes]):
    """Apply every on_request; returns (method, url, headers, body, changed)."""
    plugins = [p for p in current() if _implements(p, "on_request")]
    if not plugins:
        return method, url, headers, body, False
    req = Request(method=method, url=url, headers=[[k, v] for k, v in headers], body=body or b"")
    before, after = _run_in_place(plugins, "on_request", req, ("method", "url", "headers", "body"),
                                  lambda p: p.on_request(req, Context(tool, p)))
    return req.method, req.url, [(k, v) for k, v in req.headers], (req.body or None), after != before


def run_response(tool: str, req: Request, resp: Response) -> bool:
    """Apply every on_response (resp may be changed in place). Returns changed."""
    plugins = [p for p in current() if _implements(p, "on_response")]
    if not plugins:
        return False
    before, after = _run_in_place(plugins, "on_response", resp, ("status", "reason", "headers", "body"),
                                  lambda p: p.on_response(req, resp, Context(tool, p)))
    return after != before


def passive(req: Request, resp: Response) -> list[tuple[Plugin, Issue]]:
    out = []
    for p in current():
        if not _implements(p, "passive_check"):
            continue
        try:
            _timed(p, "passive_check", lambda: out.extend(
                (p, issue) for issue in p.passive_check(req, resp) or [] if isinstance(issue, Issue)))
        except ERRORS as exc:
            _fail(p, "passive_check", exc)
        _flush_logs(p)
    return out


def active_plugins() -> list[Plugin]:
    return [p for p in current() if _implements(p, "active_check")]


def find(plugin_id: str) -> Optional[Plugin]:
    return next((p for p in current() if p.id == plugin_id), None)


def issue_type(p: Plugin, issue: Issue) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", issue.name.lower()).strip("-")[:40] or "issue"
    return f"plugin:{p.id}:{slug}"


def register_issue_type(p: Plugin, issue: Issue) -> str:
    """Make a plugin issue show up with its own name/description in the Issues list."""
    from blackwall import passive as _passive
    t = issue_type(p, issue)
    sev = issue.severity if issue.severity in ("high", "medium", "low", "info") else "info"
    name = f"{issue.name} [{p.name}]"
    _passive.CATALOG[t] = {"sev": sev, "name": (name, name),
                           "desc": (str(issue.description or ""),) * 2,
                           "fix": (str(issue.remediation or ""),) * 2}
    return t


def install_examples() -> list[str]:
    PLUGIN_DIR.mkdir(parents=True, exist_ok=True)
    copied = []
    for src in sorted(EXAMPLES_DIR.glob("*.py")):
        dst = PLUGIN_DIR / src.name
        if not dst.exists():
            shutil.copyfile(src, dst)
            copied.append(src.stem)
    return copied
