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
* Blackwall's data dir (config = scope, DB, plugins), the config dir and mitmproxy's CA dir are
  read-only, so the agent cannot edit the scope or plant a plugin the engine would run outside;
* a fresh /proc (pid namespace: no host processes to read or ptrace), a private /run, and every
  UNIX socket under /tmp (X11, tmux, ssh-agent, ...) neutralised: they are other ways out;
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
import json
import os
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
    protect = []
    for p in (paths.data_dir(), config.CONFIG_PATH.parent, Path(os.environ.get("BLACKWALL_PLUGINS", "")
              or config.CONFIG_PATH.parent / "plugins"), ca.parent, Path(os.environ.get("BLACKWALL_DB", "")
              or paths.default_db()).parent):
        with contextlib.suppress(OSError):
            rp = p.expanduser().resolve()
            if rp.is_dir() and str(rp) not in protect and str(rp) != "/":
                protect.append(str(rp))
    hide = []
    if not args.share_token:
        for p in (token_path,):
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
        "protect_ro": protect, "hide_files": hide,
    }


def child_env(plan: dict, sockdir: str, bundle: str) -> dict:
    env = {k: v for k, v in os.environ.items()
           if k not in ("BLACKWALL_API_TOKEN", "BLACKWALL_MCP_TOKEN", "PYTHONPATH_BLACKWALL_CAGE")}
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


def launch(args: argparse.Namespace) -> int:
    from blackwall import security
    plan = build_plan(args)
    sockdir = tempfile.mkdtemp(prefix="bw-cage-", dir="/tmp")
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
        spec = dict(plan, agent_sock=agent_sock, engine_sock=engine_sock, sockdir=sockdir,
                    env=child_env(plan, sockdir, bundle), cmd=list(args.cmd),
                    uid=os.getuid(), gid=os.getgid(), cwd=os.getcwd())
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


def _bind_readonly(path: str) -> None:
    _mount(path, path, None, MS_BIND)
    # A remount must keep the locked flags of the original mount (nosuid, nodev, ...) or it is refused.
    keep = 0
    flags = os.statvfs(path).f_flag
    for st_flag, ms_flag in _ST_TO_MS:
        if flags & st_flag:
            keep |= ms_flag
    _mount(None, path, None, MS_REMOUNT | MS_BIND | MS_RDONLY | keep)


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


def _neutralise_sockets(root: str, keep: str, depth: int = 3) -> int:
    """Bind /dev/null over every UNIX socket below root (not under keep). Returns how many."""
    n = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if dirpath == keep or dirpath.startswith(keep + os.sep):
            dirnames[:] = []
            continue
        if dirpath[len(root):].count(os.sep) >= depth:
            dirnames[:] = []
        for name in filenames + list(dirnames):
            p = os.path.join(dirpath, name)
            try:
                if stat.S_ISSOCK(os.lstat(p).st_mode):
                    _mount("/dev/null", p, None, MS_BIND)
                    n += 1
            except OSError as exc:
                print(f"blackwall cage: warning: could not neutralise socket {p}: {exc}", file=sys.stderr)
    return n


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
        _mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
        with contextlib.suppress(OSError):    # so /sys/class/net shows the cage's interfaces, not the host's
            _mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC)
        _mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=755")
        for d in spec["protect_ro"]:
            _bind_readonly(d)
        for f in spec["hide_files"]:
            _mount("/dev/null", f, None, MS_BIND)
        _neutralise_sockets("/tmp", spec["sockdir"])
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
        child = subprocess.Popen(cmd, env=spec["env"], cwd=spec["cwd"])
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
