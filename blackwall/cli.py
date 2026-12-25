"""``blackwall`` command line: desktop window (default) or headless proxy + web UI."""
from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
import traceback

from blackwall import __version__


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="blackwall",
        description="Blackwall — a mitmproxy-powered web pentesting tool. "
                    "Opens the desktop window; use --headless to serve the UI to your browser.")
    p.add_argument("command", nargs="?", choices=("serve", "desktop"),
                   help="'serve' = headless (same as --headless); 'desktop' = window (default). "
                        "Also: `blackwall cage -- <command...>` runs a command whose only way out is Blackwall; "
                        "`blackwall hunt URL` lets a model agent test one in-scope target inside the cage")
    p.add_argument("--headless", action="store_true",
                   help="proxy + web UI only, open the UI in your browser (no desktop window)")
    p.add_argument("--proxy-port", type=int, default=_env_int("PROXY_PORT", 8080),
                   help="proxy port (default 8080, env PROXY_PORT)")
    p.add_argument("--agent-proxy-port", type=int, default=_env_int("AGENT_PROXY_PORT", 0) or None,
                   help="proxy listener of the AI agent browser (default: proxy port + 1, env AGENT_PROXY_PORT); "
                        "it blocks loopback and everything outside a strict scope")
    p.add_argument("--web-port", type=int, default=_env_int("WEB_PORT", 8000),
                   help="web UI port (default 8000, env WEB_PORT)")
    p.add_argument("--db", metavar="PATH", help="SQLite database path (env BLACKWALL_DB); "
                   "config, token, projects and plugins live next to it")
    p.add_argument("--listen-host", default=os.environ.get("BLACKWALL_LISTEN_HOST", "").strip() or "127.0.0.1",
                   help="bind address for proxy and UI (default 127.0.0.1; 0.0.0.0 only in a container)")
    p.add_argument("--version", action="version", version=f"blackwall {__version__}")
    return p


PATH_VARS = ("BLACKWALL_DB", "BLACKWALL_CONFIG", "BLACKWALL_HOME", "BLACKWALL_TOKEN_FILE", "BLACKWALL_AGENT_TOKEN_FILE",
             "BLACKWALL_PLUGINS")


def _check_listen(args: argparse.Namespace) -> None:
    ports = {"--web-port": args.web_port, "--proxy-port": args.proxy_port, "--agent-proxy-port": args.agent_proxy_port}
    for name, port in ports.items():
        if not 1 <= port <= 65535:
            raise SystemExit(f"{name}: {port} is not a port (1-65535)."
                             + (" It defaults to the proxy port + 1; give another one." if name == "--agent-proxy-port" else ""))
    if args.agent_proxy_port in (args.proxy_port, args.web_port):
        raise SystemExit("The agent proxy port must differ from the proxy and web ports (--agent-proxy-port).")
    if args.web_port == args.proxy_port:
        raise SystemExit("The web port and the proxy port must differ (--web-port, --proxy-port).")
    if not args.listen_host.strip():        # the servers would take "" as "every interface"
        raise SystemExit("--listen-host is empty; use 127.0.0.1 (or 0.0.0.0 in a container).")
    if ":" in args.listen_host:
        raise SystemExit(f"--listen-host {args.listen_host}: IPv6 listen addresses are not supported; "
                         "use 127.0.0.1 (or 0.0.0.0 in a container).")


def configure_env(args: argparse.Namespace) -> None:
    """Pin the DB path and ports for this process and its children (the addon)."""
    # Must run before any `blackwall` module that reads BLACKWALL_DB is imported.
    for var in PATH_VARS:        # the proxy child runs in the data directory: a relative path would name another file there
        if os.environ.get(var):
            os.environ[var] = os.path.abspath(os.path.expanduser(os.environ[var]))
    if args.db:
        os.environ["BLACKWALL_DB"] = os.path.abspath(os.path.expanduser(args.db))
    elif not os.environ.get("BLACKWALL_DB"):
        from blackwall import paths
        d = paths.data_dir()
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.environ["BLACKWALL_DB"] = str(d / "blackwall.db")
    os.environ["PROXY_PORT"] = str(args.proxy_port)   # "Open Browser" uses it
    from blackwall import config
    if not args.agent_proxy_port:
        os.environ.pop("AGENT_PROXY_PORT", None)   # not given: proxy port + 1
        args.agent_proxy_port = config.agent_proxy_port(args.proxy_port)
    _check_listen(args)
    os.environ["AGENT_PROXY_PORT"] = str(args.agent_proxy_port)   # the agent browser + the proxy child use it
    os.environ["WEB_PORT"] = str(args.web_port)
    os.environ["BLACKWALL_LISTEN_HOST"] = args.listen_host   # the proxy child's internal-address guard reads it


def warn_listen_host(host: str) -> None:
    if host not in ("127.0.0.1", "localhost"):
        print(f"Warning: listening on {host} — anyone who can reach these ports can use the "
              "proxy; publish them on 127.0.0.1 only (see docs/install.md).", file=sys.stderr)


def run_headless(args: argparse.Namespace) -> int:
    from blackwall import launch

    host = args.listen_host
    try:
        launch.claim_instance(host, args.web_port, args.proxy_port, args.agent_proxy_port)
        launch.check_database()
    except (launch.AlreadyRunning, launch.NoDatabase) as exc:
        print(exc, file=sys.stderr)
        return 1

    done = threading.Event()

    def on_signal(signum, frame) -> None:  # noqa: ANN001
        done.set()

    # Before the proxy is started: from then on every way out goes through the cleanup below.
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):       # HUP: the terminal was closed (Windows has none)
        sig = getattr(signal, name, None)
        try:
            if sig is not None and not (name == "SIGHUP" and signal.getsignal(sig) == signal.SIG_IGN):    # nohup
                signal.signal(sig, on_signal)
        except (ValueError, OSError):
            pass

    proxy = launch.start_proxy(args.proxy_port, host, args.agent_proxy_port)
    web = None
    try:
        web = launch.WebServer(host, args.web_port)
        web.start()
        return _serve(args, proxy, done, web)
    finally:
        launch.close_browsers()
        launch.stop_proxy(proxy)
        if web is not None:
            web.stop()


def _serve(args: argparse.Namespace, proxy, done: threading.Event, web=None) -> int:
    """Wait for the listeners, print where they are, then run until ``done`` is set or the proxy dies."""
    from blackwall import launch

    host = args.listen_host
    dial = launch.connect_host(host)
    web_up = launch.wait_web(dial, args.web_port, web, stop=done)
    if done.is_set():
        return 0
    if not web_up:
        print("Failed to start the web server (is the port in use?).", file=sys.stderr)
        return 1
    if not launch.wait_port(dial, args.proxy_port, timeout=15.0, stop=done) and not done.is_set():
        print(f"Warning: proxy not visible on port {args.proxy_port} (is it in use?).",
              file=sys.stderr)

    if not launch.wait_port(dial, args.agent_proxy_port, timeout=5.0, stop=done) and not done.is_set():
        print(f"Warning: agent proxy listener not visible on port {args.agent_proxy_port}; "
              "the agent browser will refuse to open.", file=sys.stderr)

    if done.is_set():
        return 0
    print(f"Proxy  : http://{dial}:{args.proxy_port}  (browser/device proxy setting)")
    print(f"Agent  : http://{dial}:{args.agent_proxy_port}  (AI agent browser only; scope-strict, never loopback)")
    print(f"Web UI : http://{dial}:{args.web_port}")
    print(f"Login  : {launch.login_url(host, args.web_port)}   (one-time link: open it in your browser)")
    print(f"DB     : {os.environ['BLACKWALL_DB']}")
    warn_listen_host(host)
    sys.stdout.flush()
    # Wake up regularly: also notice a proxy that died on its own.
    while not done.wait(1.0):
        if proxy.poll() is not None:
            if done.wait(0.2):           # the Ctrl-C that stops Blackwall reaches the proxy too, maybe first
                break
            print("The proxy process exited; shutting down.", file=sys.stderr)
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    """Without ``argv`` this is the process entry (the ``blackwall`` script, ``python -m blackwall``, app.py): once an
    engine has run, it ends the process itself (``launch.end_process``)."""
    is_entry = argv is None
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["cage"]:   # `blackwall cage [options] -- <command...>`: own parser (the command is free-form)
        from blackwall import cage
        return cage.main(argv[1:])
    if argv[:1] == ["hunt"]:   # `blackwall hunt URL [options]`: own parser
        from blackwall import hunt
        return hunt.main(argv[1:])
    args = build_parser().parse_args(argv)
    configure_env(args)
    if args.headless or args.command == "serve":
        run = run_headless
    else:
        from blackwall import desktop
        run = desktop.run
    if not is_entry:
        return run(args)
    from blackwall import launch
    try:
        status = run(args)
    except Exception:  # noqa: BLE001 - printed as Python would, without its wait for the worker threads
        traceback.print_exc()
        status = 1
    launch.end_process(status)


if __name__ == "__main__":
    raise SystemExit(main())
