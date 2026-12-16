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

from blackwall import config, paths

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
    cmd = [sys.executable, "-c", _MITMDUMP_CODE,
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
        self.server = uvicorn.Server(uvicorn.Config(
            app, host=host, port=port, log_level="warning", access_log=False, proxy_headers=False))
        self.server.install_signal_handlers = lambda: None  # no signals in a thread
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)
