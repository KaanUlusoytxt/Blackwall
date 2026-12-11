"""Where Blackwall keeps its data (DB, config, token, projects, plugins, exports).

Resolution order for the data directory:

1. ``BLACKWALL_DB`` set -> its parent directory (the DB decides, as always).
2. ``BLACKWALL_HOME`` set -> that directory.
3. Running from a source checkout (the directory above the package holds ``.git``,
   ``run.sh`` or an existing ``blackwall.db``) -> that checkout. This keeps the
   historical ``./run.sh`` / ``python app.py`` behaviour: existing DB, config and
   token in the repo root are picked up untouched.
4. Otherwise (installed with pip / pipx / Docker) -> the per-user data directory:
   Linux ``$XDG_DATA_HOME/blackwall`` (``~/.local/share/blackwall``), macOS
   ``~/Library/Application Support/Blackwall``, Windows ``%LOCALAPPDATA%\\Blackwall``.

Detection is by marker files, not by "is the package in site-packages", so an
editable install inside a checkout (``pip install -e .``) behaves like the checkout.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
SOURCE_ROOT = PACKAGE_DIR.parent


def is_checkout() -> bool:
    return any((SOURCE_ROOT / m).exists() for m in (".git", "run.sh", "blackwall.db"))


def user_data_dir() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / "Blackwall"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Blackwall"
    base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "blackwall"


def data_dir() -> Path:
    if os.environ.get("BLACKWALL_DB"):
        return Path(os.environ["BLACKWALL_DB"]).expanduser().resolve().parent
    if os.environ.get("BLACKWALL_HOME"):
        return Path(os.environ["BLACKWALL_HOME"]).expanduser()
    return SOURCE_ROOT if is_checkout() else user_data_dir()


def default_db() -> Path:
    env = os.environ.get("BLACKWALL_DB")
    if env:
        return Path(env)
    return data_dir() / "blackwall.db"
