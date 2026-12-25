"""Shared start-up pieces for the CLI (headless) and the desktop window.

Brings up mitmproxy (``mitmdump`` in its own process) and the FastAPI web UI
(uvicorn), and shuts both down cleanly.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import NoReturn

from blackwall import config, paths

ADDON_PATH = Path(__file__).resolve().parent / "addon.py"

# Run mitmproxy through the interpreter that runs Blackwall: it works the same in a
# pipx/pip venv, an editable checkout and a container, whatever PATH holds.
# On Linux the proxy also dies with the process that started it, whatever ended that one (kill -9, a crash):
# PR_SET_PDEATHSIG. An orphan would keep proxying without a UI and block the ports for the next start.
_MITMDUMP_CODE = (
    "import os,signal,sys\n"
    "parent = int(sys.argv.pop(1))\n"
    "if sys.platform == 'linux':\n"
    "    import ctypes\n"
    "    ctypes.CDLL(None).prctl(1, int(signal.SIGTERM), 0, 0, 0)\n"
    "    if os.getppid() != parent: sys.exit(1)\n"
    "from mitmproxy.tools.main import mitmdump\n"
    "sys.exit(mitmdump())\n")


def port_open(host: str, port: int, timeout: float = 0.25) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            return s.connect_ex((host, port)) == 0
        except OSError:                 # a host name that does not resolve
            return False


def wait_port(host: str, port: int, timeout: float = 20.0, stop: threading.Event | None = None) -> bool:
    """True once something listens there; False after ``timeout``, or as soon as ``stop`` is set."""
    deadline = time.time() + timeout
    while time.time() < deadline and not (stop and stop.is_set()):
        if port_open(host, port):
            return True
        time.sleep(0.1)
    return False


def wait_web(host: str, port: int, web=None, stop: threading.Event | None = None, timeout: float = 90.0) -> bool:
    """``wait_port`` for the web server ``web``: a slow machine gets its time as long as the server's thread is still
    starting, and a server that gave up (its port was taken) is noticed at once."""
    thread = getattr(web, "thread", None)
    if thread is None:
        return wait_port(host, port, stop=stop)
    deadline = time.time() + timeout
    while time.time() < deadline and not (stop and stop.is_set()):
        alive = thread.is_alive()
        if wait_port(host, port, timeout=0.5, stop=stop):
            return True
        if not alive:
            return False
    return False


def connect_host(listen_host: str) -> str:
    """Address to dial for a listening host (0.0.0.0 / :: cannot be dialled)."""
    return "127.0.0.1" if listen_host in ("0.0.0.0", "::", "") else listen_host


def proxy_host() -> str:
    """Address of this Blackwall's proxy listeners: they listen on ``--listen-host``, not always on 127.0.0.1."""
    return connect_host(os.environ.get("BLACKWALL_LISTEN_HOST", "").strip())


def login_url(host: str, port: int) -> str:
    """One-time URL that logs a browser / the desktop window into the UI (swapped for the cookie once).
    The human token is not served to a plain ``GET /``."""
    from blackwall import security
    return security.login_url(f"http://{connect_host(host)}:{port}")


def start_proxy(proxy_port: int, listen_host: str = "127.0.0.1",
                agent_port: int | None = None) -> subprocess.Popen:
    """Start mitmdump with the Blackwall addon as a separate process.

    Two listeners: the normal one on ``proxy_port`` and the agent browser's on ``agent_port``
    (default: config.agent_proxy_port). The addon classifies flows by the listener they came in on.
    """
    agent_port = agent_port or config.agent_proxy_port(proxy_port)
    if agent_port == proxy_port:
        raise ValueError("The agent proxy port must differ from the proxy port (AGENT_PROXY_PORT).")
    env = dict(os.environ)
    env["AGENT_PROXY_PORT"] = str(agent_port)
    # The addon imports `blackwall`; make sure the child finds the same copy.
    root = str(paths.SOURCE_ROOT)
    env["PYTHONPATH"] = root + os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else root
    cmd = [sys.executable, "-c", _MITMDUMP_CODE, str(os.getpid()),
           "-s", str(ADDON_PATH),
           "--listen-host", listen_host,
           "--listen-port", str(proxy_port),
           "--mode", "regular", "--mode", f"regular@{agent_port}",
           "--set", "connection_strategy=lazy"]   # no connection to a target the addon has not allowed
    return subprocess.Popen(
        cmd, env=env, cwd=str(paths.data_dir() if paths.data_dir().is_dir() else paths.SOURCE_ROOT),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,  # own process group: shut down cleanly
    )


def stop_proxy(proxy: subprocess.Popen) -> None:
    try:
        if proxy.poll() is None:
            proxy.terminate()
            try:
                proxy.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proxy.kill()
    except Exception:  # noqa: BLE001
        pass


def close_browsers() -> None:
    try:
        from blackwall import browser
        browser.close_all()
    except Exception:  # noqa: BLE001
        pass


def end_process(status: int) -> NoReturn:
    """End the engine's process after its cleanup. A normal exit would first wait for every worker thread, so one
    send to a target that does not answer kept a process without UI alive, with the data folder locked."""
    # Not imported here: a signal during start-up may come in the middle of that import (then no project is open).
    settle = getattr(sys.modules.get("blackwall.project"), "settle", None)
    if settle:
        settle(30)
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.flush()
    os._exit(status)


class AlreadyRunning(RuntimeError):
    """Another engine uses the same token files or ports; starting would break it."""


class NoDatabase(RuntimeError):
    """The database cannot be opened or written; the text names the file and the reason."""


def check_database() -> None:
    """Before the proxy and the web server are started: their failure would look like a busy port."""
    from blackwall import db, project
    try:
        db.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        db.init_db()          # also a file that can be read but not written
        with contextlib.closing(db.connect()) as conn:
            project._ensure_tables(conn)
            db.try_write(conn)
    except (sqlite3.Error, OSError) as exc:
        release_instance()
        outside = isinstance(exc, (sqlite3.OperationalError, OSError))      # else the file itself is damaged
        raise NoDatabase(f"The database {db.DB_PATH} cannot be opened: {exc}. Nothing was started. "
                         + ("Check the path (--db), its permissions, the free disk space and that no other program holds it." if outside else
                            "Move the file away to start with an empty one, or give another one with --db.")) from None


_instance_lock = None     # open file holding this process's lock; released by the OS when the process ends


def claim_instance(listen_host: str, web_port: int, proxy_port: int, agent_port: int) -> None:
    """Refuse to start next to a running engine, BEFORE anything is written. Every start publishes new API
    tokens; a second engine that then failed on the busy port left the first one running with tokens nobody
    could read any more (every MCP call: 401 until a restart).

    A lock next to the token file covers a second engine on other ports with the same data folder; the port
    check covers another program (or an engine of another folder) on ours."""
    global _instance_lock
    from blackwall import security
    if _instance_lock is None:
        path = security.TOKEN_PATH.with_name(security.TOKEN_PATH.name + ".lock")
        try:
            import fcntl
            path.parent.mkdir(parents=True, exist_ok=True)
            f = open(path, "a")   # noqa: SIM115 - held for the life of the process
        except (ImportError, OSError):
            f = None              # no flock here (Windows) or an unwritable folder: the port check remains
        if f is not None:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                f.close()
                raise AlreadyRunning(
                    f"Blackwall is already running with this data folder ({path.parent}). Use that one, or close "
                    "it first; for a second, separate instance give it its own --db and ports.") from None
            except OSError:
                f.close()         # a file system without locks
            else:
                _instance_lock = f
    host = connect_host(listen_host)
    for name, port in (("web UI", web_port), ("proxy", proxy_port), ("agent proxy", agent_port)):
        if port and port_open(host, port):
            release_instance()
            raise AlreadyRunning(f"Port {port} ({name}) is already in use, maybe by another Blackwall. "
                                 "Nothing was started; close it or choose other ports.")


def release_instance() -> None:
    global _instance_lock
    if _instance_lock is not None:
        _instance_lock.close()
        _instance_lock = None


class WebServer:
    """uvicorn in a background thread, with clean shutdown."""

    def __init__(self, host: str, port: int) -> None:
        import uvicorn

        from blackwall.web.app import app

        from blackwall import netguard
        netguard.register_own(host, port)     # agents may never target the engine itself (the raw listen host: a wildcard matters)
        os.environ["WEB_PORT"] = str(port)
        # proxy_headers off: X-Forwarded-For from a local client must not rewrite the peer address
        # (the engine's caged-peer rule trusts the real source address only).
        # timeout_graceful_shutdown: a request that still runs (a target that does not answer) must not hold the exit
        self.server = uvicorn.Server(uvicorn.Config(
            app, host=host, port=port, log_level="warning", access_log=False, proxy_headers=False,
            timeout_graceful_shutdown=2))
        self.server.install_signal_handlers = lambda: None  # no signals in a thread
        self.loop: asyncio.AbstractEventLoop | None = None
        serve = self.server.serve

        async def serve_here(sockets=None) -> None:
            self.loop = asyncio.get_running_loop()
            await serve(sockets)
        self.server.serve = serve_here
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        """End the running jobs, then the server. Returns after some seconds even when a worker thread still waits
        for a target (see ``end_process``)."""
        from blackwall.web import project_routes
        if self.loop is not None and self.thread.is_alive():
            with contextlib.suppress(Exception):        # the server ended by itself, or a job does not end
                asyncio.run_coroutine_threadsafe(project_routes.end_jobs(), self.loop).result(timeout=10)
        # Requests that are cut off now are no errors to print.
        logging.getLogger("uvicorn.error").setLevel(logging.CRITICAL)
        self.server.should_exit = True
        self.thread.join(timeout=5)
