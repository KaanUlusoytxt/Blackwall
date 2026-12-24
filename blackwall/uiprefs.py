"""The UI's own preferences (language, folded menus, ...) in ``blackwall_ui.json`` next to the config.

The desktop window runs in private mode, so its localStorage is empty at every start. A persistent browser profile
would put the UI's token cookie (QtWebEngine writes session cookies too) and captured traffic (the HTTP cache of
``/api`` answers) on disk; these few display settings are kept here instead. No secrets, no engine settings: nothing in the engine reads them but the
login (it sets the language cookie) and the start page and window (the theme, so nothing flashes in the other one). Not in a project file: they belong to the person, not to the project.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
from pathlib import Path

from blackwall import config

MAX_KEYS = 64
MAX_BYTES = 64 * 1024
_KEY = re.compile(r"bw-[a-z0-9-]{1,40}")
_lock = threading.Lock()


def _path() -> Path:
    return config.CONFIG_PATH.parent / "blackwall_ui.json"


def _sendable(value) -> bool:
    """Can an answer carry it? Half of an emoji (a lone surrogate), NaN and Infinity can be stored but not sent."""
    try:
        json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        return True
    except (ValueError, RecursionError):
        return False


def load() -> dict:
    """The stored preferences; none when the file is missing or damaged (they are not worth an error)."""
    try:
        data = json.loads(_path().read_text("utf-8")) if config.dir_pin_ok(_path().parent) else {}
    except (OSError, ValueError, RecursionError):
        return {}
    return {k: v for k, v in data.items() if _KEY.fullmatch(k) and _sendable(v)} if isinstance(data, dict) else {}


def update(changes: dict) -> dict:
    """Set the given keys, ``None`` removes one; the others stay. ValueError when a key, a value or the size is refused."""
    bad = [k for k in changes if not _KEY.fullmatch(k)]
    if bad:
        raise ValueError(f"unknown preference name: {bad[0][:60]!r} (bw-...)")
    bad = [k for k, v in changes.items() if not _sendable(v)]
    if bad:
        raise ValueError(f"the value of {bad[0]!r} is not valid JSON text (half a character, NaN or Infinity)")
    with _lock:
        data = {k: v for k, v in {**load(), **changes}.items() if v is not None}
        text = json.dumps(data, ensure_ascii=True, indent=1)
        if len(data) > MAX_KEYS or len(text) > MAX_BYTES:
            raise ValueError(f"too many preferences (at most {MAX_KEYS} keys, {MAX_BYTES} bytes)")
        path = _path()
        if not config.dir_pin_ok(path.parent):
            raise OSError(f"directory {path.parent} changed identity since startup; not writing")
        tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
        try:
            with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
                f.write(text)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
        return data


def lang() -> str | None:
    v = load().get("bw-lang")
    return v if v in ("tr", "en") else None


def theme() -> str:
    return "light" if load().get("bw-theme") == "light" else "dark"
