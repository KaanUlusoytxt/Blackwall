"""``blackwall`` command line: desktop window (default) or headless proxy + web UI."""
from __future__ import annotations

import argparse
import os
import signal
import sys
import threading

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
    p.add_argument("--listen-host", default=os.environ.get("BLACKWALL_LISTEN_HOST", "127.0.0.1"),
                   help="bind address for proxy and UI (default 127.0.0.1; 0.0.0.0 only in a container)")
    p.add_argument("--version", action="version", version=f"blackwall {__version__}")
    return p


def configure_env(args: argparse.Namespace) -> None:
    """Pin the DB path and ports for this process and its children (the addon)."""
    # Must run before any `blackwall` module that reads BLACKWALL_DB is imported.
    if args.db:
        os.environ["BLACKWALL_DB"] = os.path.abspath(os.path.expanduser(args.db))
    elif not os.environ.get("BLACKWALL_DB"):
        from blackwall import paths
        d = paths.data_dir()
        d.mkdir(parents=True, exist_ok=True)
        os.environ["BLACKWALL_DB"] = str(d / "blackwall.db")
    os.environ["PROXY_PORT"] = str(args.proxy_port)   # "Open Browser" uses it
    from blackwall import config
    if not args.agent_proxy_port:
        os.environ.pop("AGENT_PROXY_PORT", None)   # not given: proxy port + 1
        args.agent_proxy_port = config.agent_proxy_port(args.proxy_port)
    if args.agent_proxy_port == args.proxy_port or args.agent_proxy_port == args.web_port:
        raise SystemExit("The agent proxy port must differ from the proxy and web ports (--agent-proxy-port).")
    os.environ["AGENT_PROXY_PORT"] = str(args.agent_proxy_port)   # the agent browser + the proxy child use it
    os.environ["WEB_PORT"] = str(args.web_port)
    os.environ["BLACKWALL_LISTEN_HOST"] = args.listen_host   # the proxy child's internal-address guard reads it


def run_headless(args: argparse.Namespace) -> int:
    from blackwall import launch

    host = args.listen_host
    try:
        launch.claim_instance(host, args.web_port, args.proxy_port, args.agent_proxy_port)
    except launch.AlreadyRunning as exc:
        print(exc, file=sys.stderr)
        return 1
    proxy = launch.start_proxy(args.proxy_port, host, args.agent_proxy_port)
    web = launch.WebServer(host, args.web_port)
    web.start()

    done = threading.Event()
    cleaned = threading.Event()

    def cleanup() -> None:
        if cleaned.is_set():
            return
        cleaned.set()
        launch.close_browsers()
        launch.stop_proxy(proxy)
        web.stop()

    def on_signal(signum, frame) -> None:  # noqa: ANN001
        done.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, on_signal)
        except (ValueError, OSError):
            pass

    dial = launch.connect_host(host)
    if not launch.wait_port(dial, args.web_port):
        print("Failed to start the web server (is the port in use?).", file=sys.stderr)
        cleanup()
        return 1
    if not launch.wait_port(dial, args.proxy_port, timeout=15.0):
        print(f"Warning: proxy not visible on port {args.proxy_port} (is it in use?).",
              file=sys.stderr)

    if not launch.wait_port(dial, args.agent_proxy_port, timeout=5.0):
        print(f"Warning: agent proxy listener not visible on port {args.agent_proxy_port}; "
              "the agent browser will refuse to open.", file=sys.stderr)

    print(f"Proxy  : http://{dial}:{args.proxy_port}  (browser/device proxy setting)")
    print(f"Agent  : http://{dial}:{args.agent_proxy_port}  (AI agent browser only; scope-strict, never loopback)")
    print(f"Web UI : http://{dial}:{args.web_port}")
    print(f"Login  : {launch.login_url(host, args.web_port)}   (one-time link: open it in your browser)")
    print(f"DB     : {os.environ['BLACKWALL_DB']}")
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(f"Warning: listening on {host} — anyone who can reach these ports can use the "
              "proxy; publish them on 127.0.0.1 only (see README).", file=sys.stderr)
    sys.stdout.flush()
    try:
        # Wake up regularly: also notice a proxy that died on its own.
        while not done.wait(1.0):
            if proxy.poll() is not None:
                print("The proxy process exited; shutting down.", file=sys.stderr)
                break
    finally:
        cleanup()
    return 0


def main(argv: list[str] | None = None) -> int:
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
        return run_headless(args)
    from blackwall import desktop
    return desktop.run(args)


if __name__ == "__main__":
    raise SystemExit(main())
