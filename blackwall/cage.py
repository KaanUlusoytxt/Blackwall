"""``blackwall cage -- <command...>``: run a command whose ONLY way out is Blackwall.

An AI agent with a shell can bypass any proxy setting with ``curl --noproxy '*'`` or a raw socket.
The cage takes the network away instead: the command runs in fresh user + network + mount + pid
namespaces (``unshare``, no root). Inside, only loopback exists - no interface, no route, no DNS.
Two things are bridged back in over UNIX sockets (filesystem objects cross network namespaces):

* Blackwall's AGENT proxy listener (strict scope, loopback / UI always refused) appears as
  127.0.0.1:<agent port>; HTTP(S)_PROXY, ALL_PROXY and the CA bundle variables point at it;
* the engine API (for the MCP server) appears as 127.0.0.1:<engine port>.

Hardening done by the in-cage helper before the command starts (all fail closed):
* the human API token file is masked (``/dev/null`` bound over it) and BLACKWALL_API_TOKEN scrubbed;
  a ``blackwall_agent_token`` file next to it, if present, is what the cage sees as its token;
* the filesystem is INVERTED (bubblewrap model): the whole tree is read-only, with exactly one
  writable directory (``--workdir``, default the current dir) and private tmpfs mounts on /tmp,
  /var/tmp, /run, /dev/shm and $HOME. Nothing the agent writes outlives the cage except inside the
  work dir, and no parent of Blackwall's data/config/plugin/CA dirs can be renamed or replaced
  (everything outside the work dir is read-only; the cage refuses a work dir that contains them).
  Tools living under $HOME (the agent CLI, the Blackwall venv) are bound read-only; ``--home-from``
  COPIES agent-CLI config (~/.claude ...) into the private home, so writes there die with the cage;
* a fresh /proc (pid namespace: no host processes to read or ptrace) and no host /tmp, /run or
  $HOME: X11, tmux, ssh-agent, dbus and docker sockets are simply not there;
* the command gets its own session (no controlling terminal: no TIOCSTI keystroke injection into
  the caller's shell) unless ``--tty`` is given;
* the command runs as the caller's own uid in a nested user namespace with no capabilities over
  the cage, and ``no_new_privs`` set.

Layout: ``main`` / ``launch`` run outside (checks, UNIX-socket servers -> real TCP ports);
``inner_main`` runs as pid 1 inside the namespaces (TCP servers -> UNIX sockets, mounts, exec).
Only the standard library is imported at module level so the helper starts fast.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

EXIT_REFUSED = 125          # the cage itself could not be set up (the command never ran)
SPEC_ENV = "BLACKWALL_CAGE_SPEC"
DEFAULT_ENGINE = "http://127.0.0.1:8000"
LOOPBACK_NO_PROXY = "localhost,127.0.0.1,::1"


class CageError(Exception):
    """A user-facing reason the cage will not start."""


# ============================================================================================
# Byte pumps (used on both sides)
# ============================================================================================
def _copy(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        with contextlib.suppress(OSError):
            dst.shutdown(socket.SHUT_WR)


def pump(a: socket.socket, b: socket.socket) -> None:
    """Relay both directions until both sides are done, then close."""
    t = threading.Thread(target=_copy, args=(b, a), daemon=True)
    t.start()
    _copy(a, b)
    t.join()
    for s in (a, b):
        with contextlib.suppress(OSError):
            s.close()


def _accept_loop(server: socket.socket, connect) -> None:
    while True:
        try:
            client, _ = server.accept()
        except OSError:
            return

        def handle(c=client):
            try:
                upstream = connect()
            except OSError:
                c.close()
                return
            pump(c, upstream)

        threading.Thread(target=handle, daemon=True).start()


def serve_unix_to_tcp(path: str, host: str, port: int, source: str | None = None) -> socket.socket:
    """Outside: a UNIX socket whose connections are relayed to host:port (from ``source`` if given:
    the engine recognises that peer address as the cage, see security.CAGE_SOURCE_IP)."""
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    os.chmod(path, 0o600)
    srv.listen(64)
    threading.Thread(target=_accept_loop, daemon=True,
                     args=(srv, lambda: socket.create_connection((host, port), timeout=10,
                                                               source_address=(source, 0) if source else None))).start()
    return srv


def listen_tcp(port: int) -> socket.socket:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    return srv


def serve_tcp_to_unix(srv: socket.socket, path: str) -> None:
    """Inside: connections to a loopback port are relayed to a UNIX socket."""
    def connect() -> socket.socket:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(path)
        return s
    threading.Thread(target=_accept_loop, args=(srv, connect), daemon=True).start()


# ============================================================================================
# Outside: checks and launch
# ============================================================================================
def unshare_available() -> str | None:
    """None when unprivileged user + network namespaces work, else the reason."""
    exe = shutil.which("unshare")
    if not exe:
        return "'unshare' (util-linux) is not installed"
    if not sys.platform.startswith("linux"):
        return "the cage needs Linux namespaces"
    try:
        r = subprocess.run([exe, "--user", "--map-root-user", "--net", "--mount", "--pid", "--fork",
                            "true"], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"could not run unshare: {exc}"
    if r.returncode != 0:
        return ("unprivileged user namespaces are unavailable "
                f"({(r.stderr or '').strip() or 'unshare failed'}); enable them "
                "(sysctl kernel.unprivileged_userns_clone=1, user.max_user_namespaces>0, and on "
                "Ubuntu kernel.apparmor_restrict_unprivileged_userns=0)")
    return None


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=3):
            return True
    except OSError:
        return False


def engine_scope(engine: str, token: str) -> dict:
    """GET /api/scope on the engine: proves it runs and our token works, returns the scope config."""
    req = urllib.request.Request(engine.rstrip("/") + "/api/scope", headers={"X-Blackwall-Token": token})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:       # noqa: S310 (loopback engine URL)
            data = json.loads(r.read())
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise CageError(f"the engine at {engine} refused the API token (is this the instance "
                            "that owns this data dir? use --db).") from exc
        raise CageError(f"the engine at {engine} answered HTTP {exc.code} for /api/scope") from exc
    except (OSError, ValueError) as exc:
        raise CageError(f"no Blackwall engine at {engine} ({exc}). Start it first "
                        "(`blackwall --headless`) or point --engine at it.") from exc
    if not isinstance(data, dict) or "allowed_hosts" not in data:
        raise CageError(f"{engine} does not look like a Blackwall engine")
    return data


def find_ca_cert() -> Path:
    cands = [os.environ.get("BLACKWALL_CA_CERT"), os.environ.get("MITMPROXY_CA_CERT"),
             str(Path(os.environ.get("MITMPROXY_CONFDIR") or "~/.mitmproxy").expanduser()
                 / "mitmproxy-ca-cert.pem")]
    for c in cands:
        if c and Path(c).expanduser().is_file():
            return Path(c).expanduser()
    raise CageError("mitmproxy's CA certificate was not found (~/.mitmproxy/mitmproxy-ca-cert.pem). "
                    "Start Blackwall once so it is created, or set BLACKWALL_CA_CERT.")


def _system_ca_bundle() -> str:
    paths = ssl.get_default_verify_paths()
    for p in (paths.cafile, paths.openssl_cafile, "/etc/ssl/certs/ca-certificates.crt",
              "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"):
        if p and Path(p).is_file():
            return Path(p).read_text(errors="ignore")
    return ""


def build_plan(args: argparse.Namespace) -> dict:
    """All pre-flight checks (fail closed) and the facts the helper needs."""
    from blackwall import config, paths, security

    if not args.cmd:
        raise CageError("no command given: blackwall cage [options] -- <command...>")
    why = unshare_available()
    if why:
        raise CageError(why)

    engine = args.engine or os.environ.get("BLACKWALL_URL") or DEFAULT_ENGINE
    eu = urllib.parse.urlparse(engine)
    if eu.scheme not in ("http", "https") or not eu.hostname:
        raise CageError(f"bad --engine URL: {engine}")
    engine_host = eu.hostname
    engine_port = eu.port or (443 if eu.scheme == "https" else 80)
    if eu.scheme == "https":
        raise CageError("--engine must be a plain http:// URL (the cage relays raw TCP to it)")
    if not _is_loopback_host(engine_host) and not args.unsafe_remote_engine:
        raise CageError(f"--engine {engine_host} is not a loopback address. The engine tells a caged peer "
                        "from the human by the cage's 127.0.0.2 source address, which a remote engine "
                        "cannot see: a leaked human token would then work from inside the cage. Run the "
                        "engine locally, or pass --unsafe-remote-engine if you accept that.")

    agent_port = args.agent_proxy_port or config.agent_proxy_port(args.proxy_port)
    agent_host = args.proxy_host

    token = security.read_token_file()
    scope = engine_scope(f"http://{engine_host}:{engine_port}", token)
    if not (scope.get("scope_enabled") and scope.get("allowed_hosts")):
        raise CageError("no strict scope is defined (scope off or empty): the agent would have nothing "
                        "it may reach. Define the scope in Blackwall first.")
    if not _port_open(agent_host, agent_port):
        raise CageError(f"the agent proxy listener is not running on {agent_host}:{agent_port} "
                        "(start Blackwall; --proxy-port / --agent-proxy-port must match it).")
    ca = find_ca_cert()

    token_path = Path(security.TOKEN_PATH)
    agent_token = token_path.with_name("blackwall_agent_token")
    db_path = Path(os.environ.get("BLACKWALL_DB", "") or paths.default_db())
    plugins_dir = Path(os.environ.get("BLACKWALL_PLUGINS", "") or config.CONFIG_PATH.parent / "plugins")
    # Directories whose contents Blackwall (or the human) executes or trusts later: the work dir may
    # neither be nor contain any of them (the agent could then replace them from inside).
    protect = _resolved_dirs(paths.data_dir(), config.CONFIG_PATH.parent, plugins_dir, ca.parent,
                             db_path.parent, paths.PACKAGE_DIR, Path(sys.prefix))
    home = _home_dir()
    workdir = _resolve_workdir(args.workdir, home, protect)
    home_src = None
    if args.home_from:
        home_src = Path(args.home_from).expanduser().resolve()
        if not home_src.is_dir():
            raise CageError(f"--home-from {args.home_from} is not a directory")
    ro_extra = [str(Path(p).expanduser().resolve()) for p in (args.ro or [])]
    for p in ro_extra:
        if not os.path.exists(p):
            raise CageError(f"--ro {p} does not exist")
    hide = []
    if not args.share_token:
        for p in (token_path, db_path, Path(str(db_path) + "-wal"), Path(str(db_path) + "-shm")):
            with contextlib.suppress(OSError):
                if p.is_file():
                    hide.append(str(p.resolve()))
    return {
        "engine_host": engine_host, "engine_port": engine_port,
        "agent_host": agent_host, "agent_port": agent_port,
        "ca": str(ca),
        "token_path": str(token_path.resolve()) if token_path.exists() else str(token_path),
        "agent_token": str(agent_token.resolve()) if agent_token.is_file() and not args.share_token else "",
        "share_token": bool(args.share_token),
        "hide_files": hide,
        "workdir": str(workdir), "home": str(home), "tty": bool(args.tty),
        "home_from": str(home_src) if home_src else "", "home_keep": list(args.home_keep or HOME_KEEP),
        "ro_paths": _tool_paths(args.cmd, ro_extra),
    }


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _resolved_dirs(*dirs: Path) -> list[str]:
    out: list[str] = []
    for p in dirs:
        with contextlib.suppress(OSError, RuntimeError):
            rp = p.expanduser().resolve()
            if rp.is_dir() and str(rp) not in out and str(rp) != "/":
                out.append(str(rp))
    return out


def _home_dir() -> Path:
    h = os.environ.get("HOME") or ""
    return Path(os.path.realpath(h)) if h and os.path.isdir(h) else Path("/nonexistent-home")


def _within(path: str, parent: str) -> bool:
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def _resolve_workdir(arg: str | None, home: Path, protect: list[str]) -> Path:
    wd = Path(arg).expanduser() if arg else Path.cwd()
    try:
        wd = wd.resolve(strict=True)
    except OSError as exc:
        raise CageError(f"--workdir {wd}: {exc.strerror or exc}") from exc
    if not wd.is_dir():
        raise CageError(f"--workdir {wd} is not a directory")
    w = str(wd)
    if w == "/" or _within(str(home), w):
        raise CageError(f"work dir {w} is the filesystem root, your home directory or a parent of it: "
                        "the agent could then rewrite ~/.bashrc and the like. Run the cage from (or "
                        "pass --workdir) a project directory.")
    for p in protect:
        if _within(p, w):
            raise CageError(f"work dir {w} is, or contains, {p} (Blackwall's data, config, plugin, CA or "
                            "DB directory, or its code). The agent could rename or replace it from "
                            "inside, and Blackwall would run what it planted. Use a project directory "
                            "that does not contain it (--workdir).")
    return wd


def _tool_paths(cmd: list[str], extra: list[str]) -> list[str]:
    """Read-only bind list: the Blackwall code and venv, the command's own install dir and --ro paths.
    Only needed where $HOME/tmp would otherwise hide them; the rest of / is visible anyway."""
    from blackwall import paths
    cand = [str(paths.PACKAGE_DIR), os.path.realpath(sys.prefix), os.path.realpath(sys.base_prefix), *extra]
    exe = shutil.which(cmd[0]) if cmd else None
    if exe:
        cand += [os.path.dirname(exe), os.path.dirname(os.path.realpath(exe))]
    out: list[str] = []
    for c in cand:
        c = os.path.realpath(c)
        if c != "/" and os.path.exists(c) and c not in out:
            out.append(c)
    return out


HOME_KEEP = (".claude", ".claude.json", ".gitconfig")
# Big or per-machine state the agent CLI does not need to start; never copied.
HOME_SKIP = {"projects", "file-history", "shell-snapshots", "todos", "debug", "telemetry", "statsig",
             "cache", "paste-cache", "session-env", "ide", "transcripts", "history.jsonl", "backups"}
HOME_COPY_LIMIT = 200 * 1024 * 1024


def child_env(plan: dict, sockdir: str, bundle: str) -> dict:
    env = {k: v for k, v in os.environ.items()
           if k not in ("BLACKWALL_API_TOKEN", "BLACKWALL_MCP_TOKEN", "PYTHONPATH_BLACKWALL_CAGE",
                        "SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "TMUX", "TMUX_PANE",
                        "DISPLAY", "WAYLAND_DISPLAY", "GPG_AGENT_INFO", "GNUPGHOME")}
    env["TMPDIR"] = "/tmp"
    proxy = f"http://127.0.0.1:{plan['agent_port']}"
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env[k] = proxy
    env["NO_PROXY"] = env["no_proxy"] = LOOPBACK_NO_PROXY
    for k in ("REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
              "GIT_SSL_CAINFO", "AWS_CA_BUNDLE"):
        env[k] = bundle
    env["NODE_USE_ENV_PROXY"] = "1"       # Node >= 24 honours HTTP(S)_PROXY only with this
    env["BLACKWALL_URL"] = f"http://127.0.0.1:{plan['engine_port']}"
    env["BLACKWALL_CAGE"] = "1"
    if plan["agent_token"]:
        env["BLACKWALL_TOKEN_FILE"] = plan["agent_token"]
    elif not plan["share_token"]:
        env["BLACKWALL_TOKEN_FILE"] = os.devnull
    return env


def _engine_call(engine: str, method: str, path: str, token: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(engine.rstrip("/") + path, data=data, method=method,
                                 headers={"X-Blackwall-Token": token, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=8) as r:               # noqa: S310 (loopback engine URL)
        raw = r.read()
    return json.loads(raw) if raw else {}


def stage_agent_token(plan: dict, sockdir: str) -> str:
    """The ONE place that decides what the caged command authenticates with: returns the path the cage
    sees as its token file ("" = none). The cage gets its OWN agent token, minted through the human-only
    ``POST /api/agent/tokens`` from outside the cage: its own budget and approvals, revoked when the cage
    exits (see ``revoke_agent_token``). Fails closed: no minted token, no cage."""
    if plan["share_token"]:
        return ""
    from blackwall import security
    engine = f"http://{plan['engine_host']}:{plan['engine_port']}"
    try:
        res = _engine_call(engine, "POST", "/api/agent/tokens", security.read_token_file(),
                           {"label": f"cage-{os.getpid()}"})
    except (OSError, ValueError) as exc:
        raise CageError(f"could not mint a per-cage agent token on {engine} ({exc})") from exc
    if not res.get("token") or not res.get("id"):
        raise CageError("the engine returned no agent token for the cage")
    dst = os.path.join(sockdir, "blackwall_agent_token")
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(res["token"])
    plan["minted_token_id"] = res["id"]
    return dst


def revoke_agent_token(plan: dict) -> None:
    """Revoke the cage's minted token when the cage exits (best effort; it dies with the engine anyway)."""
    tid = plan.get("minted_token_id")
    if not tid:
        return
    from blackwall import security
    with contextlib.suppress(OSError, ValueError):
        _engine_call(f"http://{plan['engine_host']}:{plan['engine_port']}", "DELETE",
                     f"/api/agent/tokens/{tid}", security.read_token_file())


def launch(args: argparse.Namespace) -> int:
    from blackwall import security
    plan = build_plan(args)
    sockdir = os.path.realpath(tempfile.mkdtemp(prefix="bw-cage-", dir="/tmp"))
    os.chmod(sockdir, 0o700)
    servers: list[socket.socket] = []
    try:
        agent_sock = os.path.join(sockdir, "agent.sock")
        engine_sock = os.path.join(sockdir, "engine.sock")
        servers.append(serve_unix_to_tcp(agent_sock, plan["agent_host"], plan["agent_port"]))
        loop4 = plan["engine_host"] == "localhost" or plan["engine_host"].startswith("127.")
        servers.append(serve_unix_to_tcp(engine_sock, "127.0.0.1" if plan["engine_host"] == "localhost" else plan["engine_host"], plan["engine_port"],
                                         security.CAGE_SOURCE_IP if loop4 else None))
        # CA bundle: the system roots PLUS mitmproxy's CA. SSL_CERT_FILE replaces the roots, and the
        # cage_allow_hosts tunnel (the model API) is verified against the real chain, not by mitmproxy.
        bundle = os.path.join(sockdir, "ca-bundle.pem")
        Path(bundle).write_text(_system_ca_bundle() + "\n" + Path(plan["ca"]).read_text())
        plan["agent_token"] = stage_agent_token(plan, sockdir)
        spec = dict(plan, agent_sock=agent_sock, engine_sock=engine_sock, sockdir=sockdir,
                    env=child_env(plan, sockdir, bundle), cmd=list(args.cmd),
                    uid=os.getuid(), gid=os.getgid(), cwd=plan["workdir"])
        root = str(Path(__file__).resolve().parent.parent)
        henv = dict(os.environ)
        henv[SPEC_ENV] = json.dumps(spec)
        henv["PYTHONPATH"] = root + (os.pathsep + henv["PYTHONPATH"] if henv.get("PYTHONPATH") else "")
        cmd = [shutil.which("unshare"), "--user", "--map-root-user", "--net", "--mount", "--pid",
               "--fork", "--kill-child", "--",
               sys.executable, "-m", "blackwall.cage", "--inner"]
        proc = subprocess.Popen(cmd, env=henv)

        def forward(signum, frame):   # noqa: ANN001
            with contextlib.suppress(OSError):
                proc.send_signal(signum)
        old = {s: signal.signal(s, forward) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        try:
            return proc.wait()
        finally:
            for s, h in old.items():
                signal.signal(s, h)
    finally:
        revoke_agent_token(plan)
        for s in servers:
            with contextlib.suppress(OSError):
                s.close()
        shutil.rmtree(sockdir, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="blackwall cage",
        description="Run a command (an AI agent, a shell) with Blackwall as its only way to the network.",
        usage="blackwall cage [options] -- <command...>")
    p.add_argument("--engine", help=f"engine API URL (default env BLACKWALL_URL or {DEFAULT_ENGINE})")
    p.add_argument("--proxy-port", type=int, default=int(os.environ.get("PROXY_PORT", "8080") or 8080),
                   help="Blackwall's proxy port (default 8080, env PROXY_PORT); the agent listener is this + 1")
    p.add_argument("--agent-proxy-port", type=int, default=None,
                   help="agent listener port (default: proxy port + 1, env AGENT_PROXY_PORT)")
    p.add_argument("--proxy-host", default="127.0.0.1", help="where the agent listener runs (default 127.0.0.1)")
    p.add_argument("--db", metavar="PATH", help="SQLite database path (selects the data dir and token)")
    p.add_argument("--workdir", metavar="DIR",
                   help="the ONE writable directory (default: the current directory). Refused when it is "
                        "or contains Blackwall's data/config/plugin/CA/DB dirs or code, or is / or $HOME")
    p.add_argument("--home-from", metavar="DIR",
                   help="copy agent-CLI config (default: .claude, .claude.json, .gitconfig) from this home "
                        "directory into the cage's private $HOME; writes there are lost at exit")
    p.add_argument("--home-keep", action="append", metavar="NAME",
                   help="entry of --home-from to copy (repeatable; replaces the default list)")
    p.add_argument("--ro", action="append", metavar="PATH",
                   help="make this path visible read-only inside (repeatable; e.g. a tool installed under $HOME)")
    p.add_argument("--tty", action="store_true",
                   help="keep the caller's controlling terminal (job control, raw-mode TUIs). Weaker: where "
                        "dev.tty.legacy_tiocsti=1 a caged process could inject keystrokes into your shell")
    p.add_argument("--unsafe-remote-engine", action="store_true",
                   help="UNSAFE: allow a non-loopback --engine (the engine cannot recognise the cage there)")
    p.add_argument("--share-token", action="store_true",
                   help="UNSAFE: leave the human API token readable inside (the agent could then change "
                        "the scope through the API and widen its own cage)")
    p.add_argument("cmd", nargs=argparse.REMAINDER, help="the command to run")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd and args.cmd[0] == "--":
        args.cmd = args.cmd[1:]
    if args.db:
        os.environ["BLACKWALL_DB"] = os.path.abspath(os.path.expanduser(args.db))
    elif not os.environ.get("BLACKWALL_DB"):
        from blackwall import paths
        os.environ["BLACKWALL_DB"] = str(paths.data_dir() / "blackwall.db")
    try:
        return launch(args)
    except CageError as exc:
        print(f"blackwall cage: refusing to start: {exc}", file=sys.stderr)
        return EXIT_REFUSED


# ============================================================================================
# Inside (pid 1 of the new namespaces)
# ============================================================================================
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
MS_REC, MS_PRIVATE = 16384, 1 << 18
MS_REMOUNT, MS_BIND, MS_NOATIME, MS_NODIRATIME, MS_RELATIME = 32, 4096, 1024, 2048, 2097152
_ST_TO_MS = ((os.ST_NOSUID, MS_NOSUID), (os.ST_NODEV, MS_NODEV), (os.ST_NOEXEC, MS_NOEXEC),
             (os.ST_NOATIME, MS_NOATIME), (os.ST_NODIRATIME, MS_NODIRATIME), (os.ST_RELATIME, MS_RELATIME))
_libc = None


def _mount(src, target, fstype, flags, data=None) -> None:
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
    enc = lambda x: x.encode() if x is not None else None   # noqa: E731
    if _libc.mount(enc(src), enc(target), enc(fstype), flags, enc(data)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"mount {src or fstype} on {target}: {os.strerror(err)}")


def _remount_ro(path: str) -> None:
    # A remount must keep the locked flags of the original mount (nosuid, nodev, ...) or it is refused.
    keep = 0
    flags = os.statvfs(path).f_flag
    for st_flag, ms_flag in _ST_TO_MS:
        if flags & st_flag:
            keep |= ms_flag
    _mount(None, path, None, MS_REMOUNT | MS_BIND | MS_RDONLY | keep)


def _umount_lazy(path: str) -> None:
    if _libc.umount2(path.encode(), 2) != 0:                       # MNT_DETACH
        err = ctypes.get_errno()
        raise OSError(err, f"umount {path}: {os.strerror(err)}")


def _mountinfo() -> list[tuple[str, str]]:
    """(mount point, fs type) for every mount in this namespace."""
    out = []
    with open("/proc/self/mountinfo") as fh:
        for line in fh:
            f = line.split()
            sep = f.index("-")
            mp = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), f[4])
            out.append((mp, f[sep + 1]))
    return out


_SKIP_RO_FS = {"proc", "sysfs", "devpts", "mqueue", "cgroup", "cgroup2", "securityfs", "debugfs",
               "tracefs", "bpf", "pstore", "configfs", "fusectl", "binfmt_misc", "autofs"}


def _make_readonly(rw_exact: set[str], rw_tree: str) -> None:
    """Remount every mount read-only except the writable ones: the mounts listed in ``rw_exact`` (our
    private tmpfs mounts) and everything at or under ``rw_tree`` (the work dir). Fails closed."""
    for mp, fstype in _mountinfo():
        if fstype in _SKIP_RO_FS or mp in rw_exact or _within(mp, rw_tree):
            continue
        if mp == "/proc" or mp.startswith("/proc/") or mp == "/sys" or mp.startswith("/sys/"):
            continue
        try:
            _remount_ro(mp)
        except FileNotFoundError:
            continue                    # covered by one of our tmpfs mounts: not visible any more
        except OSError as exc:
            raise OSError(exc.errno, f"cannot make {mp} ({fstype}) read-only: {exc.strerror}") from exc


def _copy_home(src: str, dst: str, names: list[str]) -> None:
    """Copy the named entries of the real home into the private one (best effort, size-capped)."""
    total = 0
    for name in names:
        s_, d_ = os.path.join(src, name), os.path.join(dst, name)
        if name in HOME_SKIP or not os.path.lexists(s_):
            continue
        os.makedirs(os.path.dirname(d_), exist_ok=True)

        def ignore(d, entries, _top=s_):
            return [e for e in entries if d == _top and e in HOME_SKIP]
        try:
            if os.path.isdir(s_) and not os.path.islink(s_):
                shutil.copytree(s_, d_, symlinks=True, ignore=ignore, dirs_exist_ok=True)
                total += sum(f.stat().st_size for f in Path(d_).rglob("*") if f.is_file() and not f.is_symlink())
            else:
                shutil.copy2(s_, d_, follow_symlinks=False)
                total += os.lstat(d_).st_size
        except (OSError, shutil.Error) as exc:
            print(f"blackwall cage: warning: could not copy {name} into the private home: {exc}",
                  file=sys.stderr)
        if total > HOME_COPY_LIMIT:
            raise OSError(0, f"--home-from copy exceeds {HOME_COPY_LIMIT // 2**20} MB; narrow it with --home-keep")


def _build_filesystem(spec: dict) -> None:
    """Inside the mount namespace: everything read-only, one writable work dir, private tmpfs scratch."""
    workdir, home = spec["workdir"], spec["home"]
    sockdir = spec["sockdir"]
    _mount("none", "/", None, MS_REC | MS_PRIVATE)
    _mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    with contextlib.suppress(OSError):    # so /sys/class/net shows the cage's interfaces, not the host's
        _mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    _mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=755")

    # 1. Stage what must survive the tmpfs mounts below (the work dir, the cage's socket dir, tools and
    #    config living under $HOME or /tmp) on /run, where nothing hides it.
    stage_root = "/run/.bw"
    os.makedirs(stage_root)
    binds: list[tuple[str, str]] = []                 # (staged source, final target)
    wanted = [workdir, sockdir, *spec["ro_paths"]]
    for i, src in enumerate(dict.fromkeys(wanted)):
        st = f"{stage_root}/{i}"
        if os.path.isdir(src):
            os.makedirs(st)
        else:
            Path(st).touch()
        _mount(src, st, None, MS_BIND | MS_REC)
        binds.append((st, src))
    home_stage = ""
    if spec["home_from"]:
        home_stage = f"{stage_root}/home-src"
        os.makedirs(home_stage)
        _mount(spec["home_from"], home_stage, None, MS_BIND)

    # 2. Private scratch: a fresh tmpfs on /tmp, /var/tmp, /dev/shm and $HOME (parents first).
    home_mount = home if os.path.isdir(home) else "/tmp/home"
    spec["home"] = home_mount
    scratch = [("/tmp", "mode=1777,size=1g"), ("/var/tmp", "mode=1777,size=512m"),
               ("/dev/shm", "mode=1777,size=512m")]
    for target, opts in sorted(scratch, key=lambda t: len(t[0])):
        if os.path.isdir(target):
            _mount("tmpfs", target, "tmpfs", MS_NOSUID | MS_NODEV, opts)
    os.makedirs(home_mount, exist_ok=True)
    if home_mount != "/tmp/home":
        _mount("tmpfs", home_mount, "tmpfs", MS_NOSUID | MS_NODEV, "mode=700,size=512m")
    os.chmod(home_mount, 0o700)
    if home_stage:
        _copy_home(home_stage, home_mount, spec["home_keep"])

    # 3. Put the staged paths back where they were, shallowest first.
    for st, target in sorted(binds, key=lambda b: len(b[1])):
        if os.path.isdir(st):
            os.makedirs(target, exist_ok=True)
        else:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if not os.path.lexists(target):
                Path(target).touch()
        _mount(st, target, None, MS_BIND | MS_REC)
    for st, _t in binds:
        _umount_lazy(st)
    if home_stage:
        _umount_lazy(home_stage)
    shutil.rmtree(stage_root, ignore_errors=True)

    # 4. Mask files that must not be readable (the human token, the DB).
    for f in spec["hide_files"]:
        if os.path.lexists(f):
            _mount("/dev/null", f, None, MS_BIND)

    # 5. Everything read-only, except the work dir and the private scratch mounts.
    rw = {"/tmp", "/var/tmp", "/dev/shm", "/run", home_mount}
    _make_readonly(rw, workdir)
    # the sockdir and tool binds are read-only on purpose: connect() to a socket needs no write access.


def _loopback_up() -> None:
    import fcntl
    import struct
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        ifreq = struct.pack("16sH14x", b"lo", 0)
        cur = struct.unpack("16sH14x", fcntl.ioctl(s, 0x8913, ifreq))[1]            # SIOCGIFFLAGS
        fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", b"lo", cur | 0x1 | 0x40))     # SIOCSIFFLAGS: UP|RUNNING
    finally:
        s.close()


def _lock_down_helper() -> None:
    """no_new_privs (inherited by the command: no setuid tricks) and non-dumpable. The helper keeps its
    capabilities (the nested ``unshare`` needs them) but the command, a user namespace deeper, cannot
    signal-inspect or ptrace it: that would need CAP_SYS_PTRACE over this namespace."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl(38, 1, 0, 0, 0)                    # PR_SET_NO_NEW_PRIVS
    libc.prctl(4, 0, 0, 0, 0)                     # PR_SET_DUMPABLE 0


def inner_main() -> int:
    spec = json.loads(os.environ.pop(SPEC_ENV))
    try:
        _loopback_up()
        _build_filesystem(spec)
        # The relays: loopback ports -> the UNIX sockets (listeners opened while we still hold caps).
        agent_srv = listen_tcp(spec["agent_port"])
        engine_srv = listen_tcp(spec["engine_port"]) if spec["engine_port"] != spec["agent_port"] else None
        serve_tcp_to_unix(agent_srv, spec["agent_sock"])
        if engine_srv:
            serve_tcp_to_unix(engine_srv, spec["engine_sock"])
        _lock_down_helper()
    except OSError as exc:
        print(f"blackwall cage: refusing to start: could not set up the cage: {exc}", file=sys.stderr)
        return EXIT_REFUSED

    unshare = shutil.which("unshare")
    # Back to the caller's own uid/gid in a nested user namespace: no capabilities over this cage.
    cmd = [unshare, "--user", f"--map-user={spec['uid']}", f"--map-group={spec['gid']}", "--", *spec["cmd"]]
    try:
        env = dict(spec["env"], HOME=spec["home"])
        # New session = no controlling terminal (TIOCSTI on the caller's tty is refused) unless --tty.
        child = subprocess.Popen(cmd, env=env, cwd=spec["cwd"], start_new_session=not spec.get("tty"))
    except OSError as exc:
        print(f"blackwall cage: cannot run {spec['cmd'][0]!r}: {exc}", file=sys.stderr)
        return 127

    def forward(signum, frame):   # noqa: ANN001
        with contextlib.suppress(OSError):
            child.send_signal(signum)
    for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, forward)
    while True:
        try:
            rc = child.wait()
            break
        except InterruptedError:
            continue
    return 128 - rc if rc < 0 else rc


if __name__ == "__main__":
    if sys.argv[1:2] == ["--inner"]:
        raise SystemExit(inner_main())
    raise SystemExit(main())
