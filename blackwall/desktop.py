"""Desktop window (pywebview + Qt). Needs the ``desktop`` extra:

    pipx install 'blackwall[desktop] @ git+https://github.com/KaanUlusoytxt/Blackwall.git'

Without it, ``blackwall`` falls back to headless mode and tells you where to open the UI.
"""
from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
from pathlib import Path

from blackwall import launch, paths


def _configure_qtwebengine() -> None:
    """Stabilize the embedded QtWebEngine (Chromium) before the window opens.

    On Linux with Wayland + an NVIDIA GPU, QtWebEngine's GPU/render process is
    prone to crashing or losing its GL context — the window turns black and stops
    responding (no core dump, since the crash is in Chromium's sandboxed GPU/render
    subprocess, not this process). To avoid that we run Qt under XWayland (xcb) and
    disable the Chromium GPU path (the UI is lightweight, so software rendering is
    smooth), and we write Chromium's logs to a file so any recurrence is captured.

    Only applied on Linux + Wayland + NVIDIA; nothing is changed on other setups,
    and values the user set explicitly are kept. Set BLACKWALL_QT_WORKAROUND=0 to
    skip it entirely.
    """
    if sys.platform != "linux" or os.environ.get("BLACKWALL_QT_WORKAROUND") == "0":
        return

    wayland = bool(os.environ.get("WAYLAND_DISPLAY")) or \
        os.environ.get("XDG_SESSION_TYPE", "").lower() == "wayland"
    nvidia = (Path("/proc/driver/nvidia/version").exists()
              or Path("/proc/driver/nvidia").is_dir()
              or Path("/dev/nvidiactl").exists())

    flags = os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "")

    def _add(flag: str) -> None:
        nonlocal flags
        key = flag.split("=", 1)[0]
        if not any(tok.split("=", 1)[0] == key for tok in flags.split()):
            flags = (flags + " " + flag).strip()

    if wayland and nvidia:
        # XWayland is far more stable for QtWebEngine on NVIDIA than native Wayland.
        os.environ.setdefault("QT_QPA_PLATFORM", "xcb")
        _add("--disable-gpu")
        _add("--disable-gpu-compositing")
        print("Qt     : Wayland+NVIDIA -> XWayland + software rendering (stability)")

    # Capture Chromium logs so a future black-screen is diagnosable.
    log_path = paths.data_dir() / "blackwall-qtwebengine.log"
    _add("--enable-logging")
    _add(f"--log-file={log_path}")
    os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = flags
    print(f"Qt log : {log_path}")


def run(args: argparse.Namespace) -> int:
    from blackwall import cli

    try:
        import webview  # noqa: F401
    except ImportError:
        print("The desktop window needs the 'desktop' extra (pywebview + Qt), which is not installed.\n"
              "  Install it:  pipx install --force 'blackwall[desktop] @ git+https://github.com/KaanUlusoytxt/Blackwall.git'\n"
              "  Or use your browser: starting headless mode; open the one-time Login URL it prints\n",
              file=sys.stderr)
        return cli.run_headless(args)

    try:
        launch.claim_instance(args.listen_host, args.web_port, args.proxy_port, args.agent_proxy_port)
    except launch.AlreadyRunning as exc:
        print(exc, file=sys.stderr)
        return 1

    _configure_qtwebengine()
    import webview

    web_host = launch.connect_host(args.listen_host)
    os.environ["WEB_PORT"] = str(args.web_port)   # the proxy child tells Blackwall's own UI apart by this port
    proxy = web = None
    cleaned, clean = threading.Event(), threading.Event()      # started, done

    def cleanup() -> None:
        if cleaned.is_set():
            return
        cleaned.set()
        try:
            launch.close_browsers()
            if proxy is not None:
                launch.stop_proxy(proxy)
            if web is not None:
                web.stop()
        finally:
            clean.set()

    # Ctrl-C, SIGTERM or a closed terminal must not orphan the proxy, during start-up neither: installed before it runs.
    def _on_signal(signum, frame) -> None:  # noqa: ANN001
        cleanup()
        launch.end_process(0)

    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        sig = getattr(signal, name, None)               # no SIGHUP on Windows
        try:
            if sig is not None and not (name == "SIGHUP" and signal.getsignal(sig) == signal.SIG_IGN):   # nohup
                signal.signal(sig, _on_signal)
        except (ValueError, OSError):
            pass

    try:
        proxy = launch.start_proxy(args.proxy_port, args.listen_host, args.agent_proxy_port)
        web = launch.WebServer(args.listen_host, args.web_port)
        web.start()
        return _show_window(args, webview, web_host, cleanup, web)
    finally:
        cleanup()
        clean.wait(30)      # the closed window's event runs it in a thread of its own, and the process ends after this


def _show_window(args: argparse.Namespace, webview, web_host: str, cleanup, web=None) -> int:
    """Wait for the engine, then run the window until it is closed. Returns the exit status."""
    from blackwall import cli

    if not launch.wait_web(web_host, args.web_port, web):
        print("Failed to start the web server.", file=sys.stderr)
        return 1

    if not launch.wait_port(web_host, args.proxy_port, timeout=10.0):
        print(f"Warning: proxy not visible on port {args.proxy_port} (continuing anyway).",
              file=sys.stderr)

    print(f"Proxy  : http://{web_host}:{args.proxy_port}")
    print(f"Web UI : http://{web_host}:{args.web_port}")
    print(f"DB     : {os.environ['BLACKWALL_DB']}")
    cli.warn_listen_host(args.listen_host)

    from blackwall import uiprefs      # after the data directory is known
    window = webview.create_window(
        "Blackwall",
        url=launch.login_url(args.listen_host, args.web_port),   # one-time secret -> UI cookie, then redirects to /
        width=1400,
        height=900,
        min_size=(900, 600),
        background_color="#f4f4f6" if uiprefs.theme() == "light" else "#0a0a0b",  # no flash while loading
    )

    window.events.closed += cleanup

    # Pin the Qt backend (avoid a noisy traceback when the GTK 'gi' module is missing).
    # Private mode (the default) stays on: a persistent profile would write the token cookie and cached captured
    # traffic to disk. The UI keeps its preferences on the server (blackwall/uiprefs.py).
    webview.start(gui="qt", private_mode=True, icon=str(paths.PACKAGE_DIR / "web" / "static" / "blackwall.png"))
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry for the root ``app.py`` wrapper: same as ``blackwall`` (desktop)."""
    from blackwall import cli
    return cli.main(argv)
