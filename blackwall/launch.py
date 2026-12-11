"""Shared start-up pieces for the CLI (headless) and the desktop window.

Brings up mitmproxy (``mitmdump`` in its own process) and the FastAPI web UI
(uvicorn), and shuts both down cleanly.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from blackwall import paths

ADDON_PATH = Path(__file__).resolve().parent / "addon.py"

# Run mitmproxy through the interpreter that runs Blackwall: it works the same in a
# pipx/pip venv, an editable checkout and a container, whatever PATH holds.
_MITMDUMP_CODE = "import sys; from mitmproxy.tools.main import mitmdump; sys.exit(mitmdump())"


def port_open(host: str, port: int, timeout: float = 0.25) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((host, port)) == 0


def wait_port(host: str, port: int, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if port_open(host, port):
            return True
        time.sleep(0.1)
    return False


def connect_host(listen_host: str) -> str:
    """Address to dial for a listening host (0.0.0.0 / :: cannot be dialled)."""
    return "127.0.0.1" if listen_host in ("0.0.0.0", "::", "") else listen_host


def start_proxy(proxy_port: int, listen_host: str = "127.0.0.1") -> subprocess.Popen:
    """Start mitmdump with the Blackwall addon as a separate process."""
    env = dict(os.environ)
    # The addon imports `blackwall`; make sure the child finds the same copy.
    root = str(paths.SOURCE_ROOT)
    env["PYTHONPATH"] = root + os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else root
    cmd = [sys.executable, "-c", _MITMDUMP_CODE,
           "-s", str(ADDON_PATH),
           "--listen-host", listen_host,
           "--listen-port", str(proxy_port)]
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


class WebServer:
    """uvicorn in a background thread, with clean shutdown."""

    def __init__(self, host: str, port: int) -> None:
        import uvicorn

        from blackwall.web.app import app

        self.server = uvicorn.Server(uvicorn.Config(
            app, host=host, port=port, log_level="warning", access_log=False))
        self.server.install_signal_handlers = lambda: None  # no signals in a thread
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)
