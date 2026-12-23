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
import stat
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


# -- private files -----------------------------------------------------------
# What Blackwall stores (captured traffic, projects, exports, settings) holds sessions and passwords: only the user who
# runs it may read it, whatever the umask is.
def create_private(path: Path) -> None:
    """Create ``path`` empty with mode 0600 when it does not exist. An existing file is not even opened: closing a
    second descriptor of a database would drop the locks SQLite holds on it in this process."""
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        if os.path.islink(path) and not os.path.exists(path):      # a link to a file that is not there yet
            real = Path(os.path.realpath(path))
            if not os.path.islink(real):           # (a link that leads to itself)
                create_private(real)
    except OSError:
        pass            # no such directory, read-only, ...: whoever opens the file next gets the error and reports it


def make_private(path: Path) -> None:
    """Take the rights of group and others away from a file or directory an older version left readable. Best effort: a file of
    another user, or a file system without modes, stays as it is."""
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode & 0o077:
            os.chmod(path, mode & 0o700)
    except OSError:
        pass


def write_private(path: Path, data: bytes) -> None:
    create_private(path)
    make_private(path)
    path.write_bytes(data)
