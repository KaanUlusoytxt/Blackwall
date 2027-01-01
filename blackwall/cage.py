"""``blackwall cage -- <command...>``: run a command whose ONLY way out is Blackwall.

An AI agent with a shell can bypass any proxy setting with ``curl --noproxy '*'`` or a raw socket.
The cage takes the network away instead: the command runs in fresh user + network + mount + pid
namespaces (``unshare``, no root). Inside, only loopback exists - no interface, no route, no DNS.
Two or three things are bridged back in over UNIX sockets (filesystem objects cross network namespaces):

* Blackwall's AGENT proxy listener (strict scope, loopback / UI always refused) appears as
  127.0.0.1:<agent port>; HTTP(S)_PROXY, ALL_PROXY and the CA bundle variables point at it;
* the engine API (for the MCP server) appears as 127.0.0.1:<engine port>;
* the model gate (``model_gate.py``, running in the launcher) appears as 127.0.0.1:<gate port> when the command
  was given an Anthropic key or login: ANTHROPIC_BASE_URL points at it. The agent listener opens no tunnel to the
  model API, and the command holds a placeholder instead of the real credential (``cage_model.py``).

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
* a private /dev (tmpfs with null, zero, full, random, urandom, tty, a NEW devpts instance and
  /dev/shm): no host input, audio, kvm, dri or fuse nodes and no host terminals; fresh IPC, UTS and
  cgroup namespaces and a new session keyring (no host SysV shm, no keyring secrets);
* the launcher's death takes the cage down (PR_SET_PDEATHSIG);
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
import errno
import http.client
import ipaddress
import json
import os
import re
import select
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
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
        except OSError as exc:
            if exc.errno in (errno.EBADF, errno.EINVAL, errno.ENOTSOCK):
                return                      # the listener was closed
            time.sleep(0.05)                # out of descriptors, an aborted connection: the relay must go on
            continue

        def handle(c=client):
            try:
                upstream = connect()
            except OSError:
                c.close()
                return
            pump(c, upstream)

        try:
            threading.Thread(target=handle, daemon=True).start()
        except RuntimeError:                # out of threads: this connection fails, the relay goes on
            client.close()


def serve_unix_to_tcp(path: str, host: str, port: int, source: str | None = None) -> socket.socket:
    """Outside: a UNIX socket whose connections are relayed to host:port (from ``source`` if given:
    the engine recognises that peer address as the cage, see security.CAGE_SOURCE_IP)."""
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    os.chmod(path, 0o600)
    srv.listen(64)

    def connect() -> socket.socket:
        s = socket.create_connection((host, port), timeout=10, source_address=(source, 0) if source else None)
        s.settimeout(None)      # 10 s to connect, not to answer: a slow target or a proof run takes longer
        return s
    threading.Thread(target=_accept_loop, args=(srv, connect), daemon=True).start()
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
# What the launcher runs itself, outside the cage, never comes from the user's PATH: an activated venv or
# node_modules/.bin there can be a work dir, where an earlier command left an `unshare` of its own.
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin"        # (the last: NixOS)


def system_tool(name: str) -> str | None:
    """The real path of one of the system's own programs."""
    exe = shutil.which(name, path=SYSTEM_PATH)
    return os.path.realpath(exe) if exe else None


def unshare_available() -> str | None:
    """None when unprivileged user + network namespaces work, else the reason."""
    exe = system_tool("unshare")
    if not exe:
        return f"'unshare' (util-linux) is not installed (looked in {SYSTEM_PATH})"
    if not sys.platform.startswith("linux"):
        return "the cage needs Linux namespaces"
    try:
        r = subprocess.run([exe, "--user", "--map-root-user", "--net", "--mount", "--pid", "--ipc", "--uts", "--cgroup", "--fork",
                            exe, "--version"], capture_output=True, text=True, timeout=15)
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
    except (OSError, OverflowError):
        return False


# Engine calls carry the human token: they never go through a proxy named in the environment (http_proxy).
# Plain http only, and no redirects. (An https handler reads SSL_CERT_FILE as soon as it is made: a FIFO that an earlier
# command left there would hang every start.)
_direct = urllib.request.OpenerDirector()
for _h in (urllib.request.HTTPHandler, urllib.request.HTTPDefaultErrorHandler, urllib.request.HTTPErrorProcessor,
           urllib.request.UnknownHandler):
    _direct.add_handler(_h())


def engine_scope(engine: str, token: str) -> dict:
    """GET /api/scope on the engine: proves it runs and our token works, returns the scope config."""
    try:
        req = urllib.request.Request(engine.rstrip("/") + "/api/scope", headers={"X-Blackwall-Token": token})
        with _direct.open(req, timeout=8) as r:
            data = json.loads(r.read())
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise CageError(f"the engine at {engine} refused the API token (is this the instance "
                            "that owns this data dir? use --db).") from exc
        raise CageError(f"the engine at {engine} answered HTTP {exc.code} for /api/scope") from exc
    except (OSError, ValueError, OverflowError, http.client.HTTPException) as exc:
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


_CERTIFICATE = re.compile(r"-----BEGIN ((?:TRUSTED )?CERTIFICATE)-----[A-Za-z0-9+/=\s]+-----END \1-----")


def _certificates(path: str | Path) -> str:
    """The certificates in a PEM file and nothing else of it: the command gets to read them, and where SSL_CERT_FILE
    names a file in a work dir, an earlier command can have put a link to a private key there."""
    from blackwall import cage_model
    try:
        text = cage_model._read(str(path)).decode("utf-8", "ignore")
    except OSError:
        return ""
    return "".join(m[0] + "\n" for m in _CERTIFICATE.finditer(text))


def _system_ca_bundle() -> str:
    paths = ssl.get_default_verify_paths()
    for p in (paths.cafile, paths.openssl_cafile, "/etc/ssl/certs/ca-certificates.crt",
              "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"):
        if p and (found := _certificates(p)):
            return found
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
    try:
        eu = urllib.parse.urlparse(engine)
        engine_host, engine_port = eu.hostname, eu.port or (443 if eu.scheme == "https" else 80)
    except ValueError as exc:
        raise CageError(f"bad --engine URL: {engine} ({exc})") from exc
    if eu.scheme not in ("http", "https") or not engine_host:
        raise CageError(f"bad --engine URL: {engine}")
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
    try:        # (now, not when the work dir is noted: only a directory that exists is hidden in the cage)
        paths.data_dir().mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise CageError(f"cannot create the data directory {paths.data_dir()}: {exc.strerror or exc}") from exc
    sensitive = _sensitive_dirs(ca)
    # Directories whose contents Blackwall (or the human) executes or trusts later: the work dir may
    # neither be nor contain any of them (the agent could then replace them from inside).
    protect = _resolved_dirs(*sensitive, paths.PACKAGE_DIR, Path(sys.prefix), Path(sys.base_prefix))
    home = _home_dir()
    earlier = _earlier_workdirs()
    workdir = _resolve_workdir(args.workdir, home, protect, earlier)
    places = [str(workdir), *(d for d in earlier if d != str(workdir))]
    home_src = None
    if args.home_from:
        home_src = Path(_vetted("--home-from", args.home_from, places))
        if not home_src.is_dir():
            raise CageError(f"--home-from {args.home_from} is not a directory")
        if any(_within(str(home_src), t) for t in places):
            raise CageError(f"--home-from {home_src} lies in {_place(str(home_src), places)}. The command could "
                            "change what the next cage takes from it: keep that home elsewhere.")
    home_keep = _home_names(home_src, args.home_from, args.home_keep) if home_src and args.home_keep else list(HOME_KEEP)
    private = [*([str(home)] if str(home) != "/nonexistent-home" else []), *_SCRATCH_DIRS]
    # (a second look, now that the paths that need no trust are known: a link to one of those shows nothing new)
    plain = [real for real, link in (_way_out(str(Path(p).expanduser()), places) for p in args.ro or []) if not link]
    ro_ways = [_way(str(Path(p).expanduser())) for p in args.ro or []]
    ro_inside = _ro_in_workdir(ro_ways, str(workdir))
    ro_extra = list(filter(None, (_vetted("--ro", p, places, private, [str(workdir), *_own_dirs(), *plain]) for p in args.ro or [])))
    sens = _resolved_dirs(*sensitive)
    for p in ro_extra:
        if not os.path.exists(p):
            raise CageError(f"--ro {p} does not exist")
        if _holds_scratch(p):
            raise CageError(f"--ro {p} is or contains one of the host's scratch directories (/tmp, /var/tmp, "
                            "/dev/shm, /run), with the sockets and files of everything else you run. "
                            "Bind the subdirectory you need.")
        for d in sens:
            if _within(d, p) or _within(p, d):
                raise CageError(f"--ro {p} is, contains or lies inside {d} (Blackwall's data, config, plugin, "
                                "CA or DB directory: tokens, the database, browser profiles). It would be "
                                "readable by the caged command. Bind a narrower path that does not touch it.")
    # A save replaces the config file, and a replaced file sheds the mask the cage put on it: where the config is a
    # symlink, the directory it leads to is hidden too, and may not be what the command gets to see.
    real_cfg = config.CONFIG_PATH.resolve()
    for p in (str(workdir), *ro_extra):
        if _within(str(real_cfg), p):
            raise CageError(f"{p} contains Blackwall's config file {real_cfg}; use a directory without it.")
    hide = []
    if not args.share_token:
        # human token, the launch's agent token (a second budget identity), the config, the DB
        for p in (token_path, security.AGENT_TOKEN_PATH, agent_token, config.CONFIG_PATH,
                  real_cfg.with_name(real_cfg.name + ".damaged"), db_path,
                  Path(str(db_path) + "-wal"), Path(str(db_path) + "-shm")):
            with contextlib.suppress(OSError):
                if p.is_file() and str(p.resolve()) not in hide:
                    hide.append(str(p.resolve()))
    return {
        "outside": {"network": scope.get("network") or {}, "allow": scope.get("cage_allow_hosts") or [],
                    "api_in_scope": config.host_in_strict_scope(config.MODEL_API_HOST, scope), "scope": scope},   # never in the SPEC
        "engine_host": engine_host, "engine_port": engine_port,
        "agent_host": agent_host, "agent_port": agent_port,
        "ca": str(ca),
        "token_path": str(token_path.resolve()) if token_path.exists() else str(token_path),
        "agent_token": str(agent_token.resolve()) if agent_token.is_file() and not args.share_token else "",
        "share_token": bool(args.share_token),
        "hide_files": hide, "cover_dirs": _cover_dirs(_resolved_dirs(*sensitive, real_cfg.parent), home, keep=_resolved_dirs(ca.parent)),
        "workdir": str(workdir), "home": str(home), "tty": bool(args.tty),
        "home_from": str(home_src) if home_src else "", "home_keep": home_keep,
        "home_links": _home_links(home_src, home_keep, protect, places) if home_src else {},
        "ro_paths": (ro := _tool_paths(args.cmd, ro_extra, home, [*sens, str(real_cfg)], places)),
        # bound under the link's own path, with where it leads: whatever else the helper finds there was swapped
        "ro_links": {p: _vetted_way("the command", p, places, private, [str(workdir), *ro])[0]
                     for p in ro if os.path.islink(p) and not any(_within(p, t) for t in places)},
        "ro_inside": ro_inside,
        # the links on the way to a --ro path, which the private home and scratch directories hide
        "ro_names": {k: _way(k)[0] for _, links in ro_ways for k in links
                     if any(_within(k, p) for p in private) and not any(_within(k, b) for b in (str(workdir), *ro))},
        "places": places,
        "unreachable_mounts": unreachable_mounts(),
        "clean_env": bool(args.clean_env or args.env_keep), "env_keep": list(args.env_keep or []),
        "token_label": getattr(args, "label", None) or "", "token_budget": _token_budget(args), "token_goal": getattr(args, "goal_spec", None),
        "token_sessions": getattr(args, "session_spec", None),
    }


def _ro_in_workdir(ways: list[tuple[str, list[str]]], workdir: str) -> list[str]:
    """The --ro paths that lie in the work dir: there with it, but to be kept from the command's writes."""
    out: list[str] = []
    for real, links in ways:
        if not _within(real, workdir) or real in out:
            continue
        if real == workdir:
            raise CageError(f"--ro {real} is the work dir itself, the one directory the command may write to. Name what "
                            "it must not change in it, or use another --workdir.")
        if link := next((k for k in links if _within(k, workdir)), ""):
            print(f"blackwall cage: warning: {real} is read-only in the cage, but not the link {link} that leads to it: "
                  "the command can put something else in its place", file=sys.stderr)
        if os.path.isfile(real) and os.stat(real).st_nlink > 1:
            print(f"blackwall cage: warning: {real} is read-only in the cage, but the file has another name (a hard link): "
                  "if that lies in the work dir too, the command can change the content there", file=sys.stderr)
        out.append(real)
    return out


def _sensitive_dirs(ca: Path | None = None) -> list[Path]:
    """Directories that hold Blackwall's secrets or what it later executes (data, config, plugins, CA, DB):
    never a work dir, never readable through ``--ro``."""
    from blackwall import config, paths
    db_path = Path(os.environ.get("BLACKWALL_DB", "") or paths.default_db())
    plugins_dir = Path(os.environ.get("BLACKWALL_PLUGINS", "") or config.CONFIG_PATH.parent / "plugins")
    out = [paths.data_dir(), config.CONFIG_PATH.parent, plugins_dir, db_path.parent]
    if ca is not None:
        out.append(ca.parent)
    return out


_SYSTEM_DIRS = {"/usr", "/etc", "/var", "/opt", "/srv", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/boot",
                "/sys", "/proc", "/dev", "/run", "/root", "/home", "/mnt", "/media", "/tmp", "/var/tmp"}
_SYSTEM_TREES = ("/usr", "/etc", "/lib", "/lib32", "/lib64", "/bin", "/sbin", "/boot", "/sys", "/proc", "/dev")
_SCRATCH_DIRS = ("/tmp", "/var/tmp", "/dev/shm", "/run")


def _holds_scratch(path: str) -> bool:
    """Is ``path`` one of the host's scratch directories (or $XDG_RUNTIME_DIR, /run/user/<uid>), or a parent of
    one? Binding it would put the host's X11, tmux, ssh-agent and dbus sockets and the token files of other
    cages back into the cage. A subdirectory of its own is fine."""
    p = os.path.realpath(path)
    return any(_within(os.path.realpath(d), p) for d in (*_SCRATCH_DIRS, f"/run/user/{os.getuid()}"))


# ==== what an earlier cage can have left ====
# Every work dir a cage had is a place where a command could write: files, links, modes. What the launcher reads there
# with the user's rights must not lead the next cage to anything it does not show anyway.
WORKDIRS_MAX = 1000


def _workdirs_file() -> Path:
    from blackwall import paths
    return paths.data_dir() / "cage-workdirs.jsonl"


def _place(path: str, places: list[str] | tuple) -> str:
    """For a refusal: the place ``path`` lies in, and the way out."""
    return (f"{next(t for t in places if _within(path, t))}, where a caged command can write or could (this work dir, or "
            f"an earlier one: once you have checked it, you can take its line out of {_workdirs_file()})")


def _earlier_workdirs() -> list[str]:
    """The work dirs of earlier cages (real paths), the latest last. One JSON string a line: the user may take lines out."""
    p = _workdirs_file()
    try:
        with open(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), encoding="utf-8") as f:
            dirs = [json.loads(line) for line in f if line.strip()]
        if not all(isinstance(d, str) and d.startswith("/") for d in dirs):
            raise ValueError("not a list of paths")
    except FileNotFoundError:
        return []
    except (OSError, ValueError, RecursionError) as exc:
        raise CageError(f"the list of earlier work dirs, {p}, cannot be read ({exc}). Repair it, or delete it: cages then "
                        "start again, without knowing in which directories an earlier command can have left links.") from exc
    return dirs


def _remember_workdir(workdir: str) -> str:
    """Note ``workdir`` before a command can write there; the path of the list. Only a full list forgets: first what
    no longer exists (old hunts), then the oldest."""
    import fcntl
    p = _workdirs_file()
    tmp = p.with_name(f".{p.name}.{os.getpid()}.tmp")
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        lock = os.open(p.parent, os.O_RDONLY | os.O_CLOEXEC)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            old = _earlier_workdirs()
            new = [*(d for d in old if d != workdir), workdir]
            if len(new) > WORKDIRS_MAX:
                new = [d for d in new if os.path.isdir(d)]
                if len(new) > WORKDIRS_MAX:
                    print(f"blackwall cage: warning: more than {WORKDIRS_MAX} work dirs in {p}: the oldest are forgotten",
                          file=sys.stderr)
                    new = new[-WORKDIRS_MAX:]
            if new != old:
                tmp.unlink(missing_ok=True)
                with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
                    f.writelines(json.dumps(d) + "\n" for d in new)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, p)
        finally:
            try:
                tmp.unlink(missing_ok=True)     # (still under the lock: another start in this process has the same name for it)
            finally:
                os.close(lock)
    except OSError as exc:
        raise CageError(f"cannot note the work dir in {p}: {exc.strerror or exc}") from exc
    return os.path.realpath(p)


def _cwd() -> str:
    """The current directory as the shell names it: the kernel's own path no longer shows a link that led there."""
    try:
        here, named = os.getcwd(), os.environ.get("PWD") or ""
    except OSError as exc:
        raise CageError(f"the current directory cannot be used ({exc.strerror}): change to another one") from exc
    with contextlib.suppress(OSError, ValueError):
        if named.startswith("/") and os.path.samefile(named, here):
            return named
    return here


def _way(path: str, limit: int = 40) -> tuple[str, list[str]]:
    """(real path, every symlink met on the way, by its own real path): in one walk, so that no link can be swapped
    between the look at it and its use. Nobody may resolve the path again after that."""
    links: list[str] = []
    todo, cur = (path if path.startswith("/") else os.path.join(_cwd(), path)).split("/")[::-1], "/"
    while todo:
        name = todo.pop()
        if name in ("", "."):
            continue
        if name == "..":
            cur = os.path.dirname(cur)
            continue
        p = os.path.join(cur, name)
        try:
            to = os.readlink(p)
        except OSError:
            cur = p
            continue
        links.append(p)
        if len(links) > limit:              # the kernel's own limit: nothing can be opened there
            raise CageError(f"{path} leads through more than {limit} links, or in a circle (at {p}): name its target itself")
        cur = "/" if to.startswith("/") else cur
        todo += to.split("/")[::-1]
    return cur, links


def _way_out(path: str, places: list[str] | tuple) -> tuple[str, str]:
    """(real path, the link in one of ``places`` that leads out of that place, "" = none)."""
    real, links = _way(path)
    return real, next((k for k in links for t in places if k != t and _within(k, t) and not _within(real, t)), "")


def _vetted_way(what: str, path: str, places: list[str] | tuple, private: list[str] | tuple = ("/",),
                shown: list[str] | tuple = ()) -> tuple[str, bool]:
    """(real path of what the user named, does it need a bind), unless an earlier cage can have chosen it. No bind:
    a link of such a cage leads to what this one shows already (``shown``), or to a place outside ``private``, which is
    visible or hidden for a reason of its own."""
    path = str(Path(path).expanduser())
    real, link = _way_out(path, places)
    if not link:
        return real, True
    if any(_within(real, s) for s in shown) or not any(_within(real, p) for p in private):
        return real, False
    raise CageError(f"{what} {path} leads through the link {link} to {real}. That link lies in {_place(link, places)}. If "
                    "you mean its target, name that yourself (what a command needs, with --ro: for an interpreter from uv "
                    "or pyenv the directory of all its versions, such as ~/.local/share/uv/python).")


def _vetted(what: str, path: str, places: list[str] | tuple, private: list[str] | tuple = ("/",),
            shown: list[str] | tuple = ()) -> str:
    """``_vetted_way`` for a path to bind: "" = it needs none."""
    real, bind = _vetted_way(what, path, places, private, shown)
    return real if bind else ""


def _own_dirs() -> list[str]:
    from blackwall import paths
    return [str(paths.PACKAGE_DIR), os.path.realpath(sys.prefix), os.path.realpath(sys.base_prefix)]


def _home_names(home_src: Path, typed: str, names: list[str]) -> list[str]:
    """The --home-keep names, relative to --home-from: a shell makes a full path of ``~/.npmrc``."""
    out = []
    for name in names:
        full = os.path.normpath(os.path.join(home_src, os.path.expanduser(name)))
        bases = (str(home_src), os.path.abspath(os.path.expanduser(typed)))        # (a home can itself be a link)
        base = next((b for b in bases if _within(full, b)), None)
        if base is None:
            raise CageError(f"--home-keep {name} is not in --home-from {home_src}: give the name of an entry of that directory")
        rel = os.path.relpath(full, base)
        if not os.path.lexists(os.path.join(home_src, rel)):
            print(f"blackwall cage: warning: --home-keep {name}: there is no {rel} in {home_src}, nothing is copied for it",
                  file=sys.stderr)
        out.append(rel)
    return out


def _home_links(home_src: Path, names: list[str], protect: list[str], places: list[str] | tuple = ()) -> dict[str, str]:
    """``--home-from`` entries that are links, or lie behind one (dotfiles kept with stow and the like), and what
    they point to: the cage hides the real home, so the link alone would lead nowhere. A link into Blackwall's
    own directories, or to a directory that holds the home, is not followed, nor one that leads out of one of
    ``places``: an earlier cage can have put it there."""
    out: dict[str, str] = {}
    for name in names:
        src = os.path.join(home_src, name)
        try:
            real, link = _way_out(src, places)
        except CageError as exc:
            print(f"blackwall cage: warning: {name} is not copied into the private home: {exc}", file=sys.stderr)
            out[name] = ""
            continue
        if name in HOME_SKIP or not os.path.lexists(src) or real == os.path.normpath(src):
            continue
        why = ("does not exist" if not os.path.exists(real)
               else "holds your home directory" if _within(str(home_src), real)
               else "is, contains or lies inside one of Blackwall's own directories"
               if any(_within(d, real) or _within(real, d) for d in protect)
               else f"a caged command can have chosen: the link {link} lies in {_place(link, places)}" if link else "")
        if why:
            print(f"blackwall cage: warning: {name} is not copied into the private home: it links to {real}, "
                  f"which {why}", file=sys.stderr)
        out[name] = "" if why else real
    return out


def _cover_dirs(sensitive: list[str], home: Path, keep: list[str] | tuple = ()) -> list[str]:
    """Sensitive directories the cage must HIDE with a tmpfs: those outside $HOME and the scratch mounts
    (those two are already replaced by a tmpfs). Without this the rest of / is visible read-only: a data
    dir at /srv/bw, /etc/blackwall or /usr/local/share/blackwall, or a checkout in /opt included. What the
    command needs from inside them (code, venv, the MCP shim) is rebound read-only from ``ro_paths``.
    Nested ones are covered by their ancestor. A root-managed tree itself (/usr, /etc ...) is refused:
    hiding it would break the command. ``keep``: directories under such a tree left alone (the CA
    certificate's own directory, e.g. /etc/ssl/certs: a public certificate, and the system's trust store)."""
    h = str(home)
    out: list[str] = []
    for d in sorted(sensitive, key=len):
        if (h != "/nonexistent-home" and _within(d, h)) or any(_within(d, t) for t in _SCRATCH_DIRS):
            continue
        if d in _SYSTEM_DIRS:
            raise CageError(f"{d} is a system directory but holds Blackwall's data, config, plugins, CA or "
                            "database. The cage cannot hide it without breaking the system; point "
                            "BLACKWALL_DB / the config at a dedicated directory.")
        if d in keep and any(_within(d, t) for t in _SYSTEM_TREES):
            continue
        if not any(_within(d, o) for o in out):
            out.append(d)
    return out


def refuse_protected_path(path: str | Path) -> None:
    """CageError when ``path`` (which need not exist yet) is, contains or lies inside one of the protected
    directories. Lets a launcher refuse before it creates a run directory the cage would reject anyway."""
    from blackwall import paths
    p = os.path.realpath(os.fspath(path))
    ca_dir = None
    with contextlib.suppress(CageError):
        ca_dir = find_ca_cert()
    for d in _resolved_dirs(*_sensitive_dirs(ca_dir), paths.PACKAGE_DIR, Path(sys.prefix), Path(sys.base_prefix)):
        if _within(d, p) or _within(p, d):
            raise CageError(f"{p} is, contains or lies inside {d} (Blackwall's data, config, plugin, CA or DB "
                            "directory, its code or the Python install): the cage would refuse it. "
                            "Use a directory elsewhere.")


def _token_budget(args: argparse.Namespace) -> dict:
    """The per-token budget asked for on the command line (only tightens the engine's global policy)."""
    out = {}
    mins = getattr(args, "max_minutes", None)
    if mins is not None and not 1 <= mins * 60 < float("inf"):      # (NaN fails too)
        raise CageError("--max-minutes must be a number of at least 1 second (a value that rounds to 0 would mean "
                        "\"no extra cap\")")
    for key, val in (("max_requests", getattr(args, "max_requests", None)),
                     ("max_duration_s", None if getattr(args, "max_minutes", None) is None
                      else int(args.max_minutes * 60)),
                     ("max_concurrent_jobs", getattr(args, "max_jobs", None))):
        if val is not None:
            if val < 0:
                raise CageError(f"{key}: must not be negative")
            out[key] = int(val)
    return out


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


def _account_home() -> str:
    """The home directory of the user's account, whatever $HOME says ("" = none of its own)."""
    import pwd
    try:
        h = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir or "/")
    except KeyError:
        return ""
    return h if h != "/" and os.path.isdir(h) else ""


def _home_dir() -> Path:
    """The home the cage replaces by a private one. Without a usable $HOME (cron, a service, ``env -i``) it is the
    account's: the real one must not stay visible because a variable is missing."""
    h = os.environ.get("HOME") or ""
    return Path(os.path.realpath(h) if h and os.path.isdir(h) else _account_home() or "/nonexistent-home")


def _within(path: str, parent: str) -> bool:
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def _resolve_workdir(arg: str | None, home: Path, protect: list[str], places: list[str] | tuple = ()) -> Path:
    wd = Path(_vetted("--workdir" if arg else "the current directory", arg or _cwd(), places))
    try:
        if not stat.S_ISDIR(wd.lstat().st_mode):
            raise CageError(f"--workdir {wd} is not a directory")
    except OSError as exc:
        raise CageError(f"--workdir {wd}: {exc.strerror or exc}") from exc
    w = str(wd)
    if w == "/" or _within(str(home), w):
        raise CageError(f"work dir {w} is the filesystem root, your home directory or a parent of it: "
                        "the agent could then rewrite ~/.bashrc and the like. Run the cage from (or "
                        "pass --workdir) a project directory.")
    if _holds_scratch(w):
        raise CageError(f"work dir {w} is or contains one of the host's scratch directories (/tmp, /var/tmp, "
                        "/dev/shm, /run), with the sockets and files of everything else you run. "
                        "Use a subdirectory (--workdir).")
    for p in protect:
        if _within(p, w):
            raise CageError(f"work dir {w} is, or contains, {p} (Blackwall's data, config, plugin, CA or "
                            "DB directory, or its code). The agent could rename or replace it from "
                            "inside, and Blackwall would run what it planted. Use a project directory "
                            "that does not contain it (--workdir).")
        if _within(w, p):
            raise CageError(f"work dir {w} is inside {p} (Blackwall's data, config, plugin, CA or DB "
                            "directory, its code or the Python install). The agent could rewrite what "
                            "Blackwall serves or runs there. Use a project directory elsewhere (--workdir).")
    h = str(home)
    if h != "/nonexistent-home" and w != h and _within(w, h):
        top = w[len(h.rstrip("/")) + 1:].split("/", 1)[0]
        if top.startswith("."):
            print(f"blackwall cage: warning: the work dir {w} is inside ~/{top}, a dot-directory that "
                  "usually holds credentials or tool config; the agent can rewrite everything in it.",
                  file=sys.stderr)
    return wd


def _tool_paths(cmd: list[str], extra: list[str], home: Path | None = None,
                sensitive: list[str] | None = None, places: list[str] | tuple = ()) -> list[str]:
    """Read-only bind list: the Blackwall code and venv, the command's own install dir and --ro paths.
    Only needed where $HOME/tmp would otherwise hide them; the rest of / is visible anyway.
    A directory that IS $HOME or an ancestor of it is never bound whole (it would bring the real home,
    ~/.ssh and all, into the cage): for the command only the executable file (and its resolved target)
    is bound; for anything else the cage refuses and names ``--ro``. The same for a command directly in /tmp
    or another scratch directory (``_holds_scratch``), and for a command directory
    that is, contains or lies inside one of Blackwall's ``sensitive`` directories (default: those of
    ``_sensitive_dirs``): ``cage -- ~/projects/agent.sh`` with the data dir at ~/projects/Blackwall
    would otherwise bring its project files, browser profiles and DB backups into the cage.
    ``places`` (the work dir first): see ``_vetted``; ``extra`` is vetted already. What lies in the work dir is there
    with it, and gets no bind of its own."""
    from blackwall import paths
    if sensitive is None:
        ca_dir = None
        with contextlib.suppress(CageError):
            ca_dir = find_ca_cert()
        sensitive = _resolved_dirs(*_sensitive_dirs(ca_dir))
    sens = [os.path.realpath(s) for s in sensitive]
    h = os.path.realpath(str(home)) if home and str(home) != "/nonexistent-home" else ""
    out: list[str] = []

    def add(c: str) -> None:            # a real path, or a link to be bound under its own path
        if c != "/" and os.path.exists(c) and c not in out and not any(_within(c, w) for w in places[:1]):
            out.append(c)
    for c in _own_dirs():
        if h and _within(h, c) and c != "/":
            raise CageError(f"{c} (Blackwall's code or its Python install) is your home directory or a "
                            "parent of it; binding it would expose your real home. Install Blackwall "
                            "in a subdirectory, or bind just what you need with --ro PATH.")
        add(c)
    # A source checkout's MCP shim (`mcp_server.py` beside the package) is what `claude mcp add` was
    # told to run; bind the file alone (its directory may hold the DB, tokens and config).
    shim = paths.PACKAGE_DIR.parent / "mcp_server.py"
    if shim.is_file():
        add(os.path.realpath(shim))
    for c in extra:
        add(c)
    exe = shutil.which(cmd[0]) if cmd else None
    if exe:
        private, shown = [*([h] if h else []), *_SCRATCH_DIRS], [*places[:1], *out]
        folder, real = (_vetted("the command", p, places, private, shown) for p in (os.path.dirname(exe) or ".", exe))
        for f in (os.path.join(folder, os.path.basename(exe)) if folder else "", real):
            rd = os.path.dirname(f)
            if not f or rd in out:
                continue
            if (h and _within(h, rd)) or _holds_scratch(rd) or any(_within(rd, s) or _within(s, rd) for s in sens):
                add(f)      # the file only; its siblings (the real home, /tmp, Blackwall's data) stay hidden
            else:
                if h and rd != h and _within(rd, h) and rd[len(h.rstrip("/")) + 1:].startswith("."):
                    print(f"blackwall cage: warning: the command lives in {rd}, a dot-directory of your home "
                          "that usually holds credentials or tool config; all of it becomes visible "
                          "(read-only) inside the cage. Move the command or pass it by a path outside.",
                          file=sys.stderr)
                add(rd)
    # The links on the way to an interpreter (a venv's bin/python from uv leads through ~/.local/share/uv/python/
    # cpython-3.13-<arch>, itself a link to the versioned install), bound under their own path, but only a link that
    # resolves inside what is already bound: nothing new becomes visible, the cage only finds its way there.
    bound = [*out, *places[:1]]
    for link in (*_way(sys.executable)[1], *(_way(exe)[1] if exe else ())):
        if not any(_within(link, b) for b in (*bound, *places)) and any(_within(os.path.realpath(link), b) for b in bound):
            add(link)
    return out


KILL_GRACE_S = 5.0     # the command was told to end: seconds before the cage is killed
SAME_PRESS_S = 1.0     # one Ctrl+C can be delivered twice, so close together
INT_AGAIN_S = 3.0      # so close to the last one, a Ctrl+C means the cage and not what runs in it
PRESS_PAIR_S = 0.3          # --tty: how long the launcher's word of a Ctrl+C waits for the one the terminal sent
INT_RELAY = signal.SIGUSR1  # the launcher's word to the helper for "the user pressed Ctrl+C"
HOME_KEEP = (".claude", ".claude.json", ".gitconfig")
# Big or per-machine state the agent CLI does not need to start; never copied.
HOME_SKIP = {"projects", "file-history", "shell-snapshots", "todos", "debug", "telemetry", "statsig",
             "cache", "paste-cache", "session-env", "ide", "transcripts", "history.jsonl", "backups"}
HOME_COPY_LIMIT = 200 * 1024 * 1024


# Always removed from the command's environment (human/agent credentials, host session channels).
ENV_SCRUB = ("BLACKWALL_API_TOKEN", "BLACKWALL_AGENT_TOKEN", "BLACKWALL_AGENT_TOKEN_FILE", "BLACKWALL_MCP_TOKEN",
             "PYTHONPATH_BLACKWALL_CAGE", "SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR",
             "TMUX", "TMUX_PANE", "DISPLAY", "WAYLAND_DISPLAY", "GPG_AGENT_INFO", "GNUPGHOME")
# --clean-env / --env-keep: the only inherited variables (plus the proxy/CA/token ones set below).
ENV_BASE = ("PATH", "HOME", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "TERM", "COLORTERM", "TZ", "USER", "LOGNAME")


def child_env(plan: dict, sockdir: str, bundle: str) -> dict:
    """The command's environment, before ``cage_model.prepare`` takes the model credentials out of it. DEFAULT:
    the caller's whole environment minus ``ENV_SCRUB`` and the keys of ``providers.PROVIDERS`` (with any ``GH_TOKEN`` or cloud key in your shell: use
    ``--clean-env`` / ``--env-keep NAME``, an allow-list). The proxy, CA and token variables are set after."""
    if plan.get("clean_env"):
        keep = set(ENV_BASE) | set(plan.get("env_keep") or [])
        env = {k: v for k, v in os.environ.items() if k in keep and k not in ENV_SCRUB}
    else:
        from blackwall import providers
        keys = {p.key_env for p in providers.PROVIDERS.values()} & os.environ.keys()
        env = {k: v for k, v in os.environ.items() if k not in ENV_SCRUB and k not in keys}
        if keys:
            print(f"blackwall cage: {', '.join(sorted(keys))} is not passed into the cage (--env-keep NAME passes a variable, and then "
                  "only those you name)", file=sys.stderr)
    env["TMPDIR"] = "/tmp"
    if not os.path.isdir(env.get("HOME") or ""):        # what the helper will set
        env["HOME"] = plan["home"] if os.path.isdir(plan["home"]) else "/tmp/home"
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


def _engine_call(engine: str, method: str, path: str, token: str, body: dict | None = None, timeout: float = 8) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(engine.rstrip("/") + path, data=data, method=method,
                                 headers={"X-Blackwall-Token": token, "Content-Type": "application/json"})
    with _direct.open(req, timeout=timeout) as r:
        raw = r.read()
    return json.loads(raw) if raw else {}


SESSION_CHECK_S = 120       # the engine asks the target whether the sessions of a hunt work before it gives the token


def _refusal(exc: urllib.error.HTTPError) -> str:
    """The engine's own words in an error answer."""
    try:
        detail = json.loads(exc.read()).get("detail")
    except (OSError, ValueError, AttributeError):
        detail = None
    return detail if isinstance(detail, str) else str(exc)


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
        body: dict = {"label": plan.get("token_label") or f"cage-{os.getpid()}"}
        if plan.get("token_budget"):
            body["budget"] = plan["token_budget"]
        if plan.get("token_goal"):
            body["goal"] = plan["token_goal"]
        args, sessions = (engine, "POST", "/api/agent/tokens", security.read_token_file(), body), plan.get("token_sessions")
        if sessions:
            body["sessions"] = sessions
        res = _engine_call(*args, timeout=SESSION_CHECK_S) if sessions and sessions["accounts"] else _engine_call(*args)
    except urllib.error.HTTPError as exc:
        raise CageError(f"could not mint a per-cage agent token on {engine}: {_refusal(exc)}") from exc
    except (OSError, ValueError) as exc:
        raise CageError(f"could not mint a per-cage agent token on {engine} ({exc})") from exc
    if not res.get("token") or not res.get("id"):
        raise CageError("the engine returned no agent token for the cage")
    if sessions and "sessions" not in res:
        with contextlib.suppress(OSError, ValueError):
            _engine_call(engine, "DELETE", f"/api/agent/tokens/{res['id']}", security.read_token_file())
        raise CageError("the Blackwall that is running is older than this command and does not keep the sessions of its user from a "
                        "hunt: restart Blackwall")
    dst = os.path.join(sockdir, "blackwall_agent_token")
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(res["token"])
    plan["minted_token_id"] = res["id"]
    return dst


MODEL_PORTS = (8790, 8791, 8792)        # inside the cage, where only the two relays can be in the way


def _model_upstream(network: dict):
    """Where the model gate sends what it lets through (tests put a local server here)."""
    from blackwall import cage_model
    return cage_model.upstream(network)


def _system_dir(d: str) -> bool:
    """Not to be hidden whole: the command, or everything else of /, needs it."""
    return d == "/" or d in _SYSTEM_DIRS or any(_within(d, t) for t in _SYSTEM_TREES)


def _keep_out(plan: dict, files: list[str], dirs: list[str] | tuple = ()) -> None:
    """Real files with a model credential must not be readable in the cage. Most are not there: the home and the
    scratch directories are private. Elsewhere their directory is hidden, not the file alone: Claude Code outside
    replaces the login file when it renews it, and a replaced file sheds its mask. ``dirs``: hidden whole, unless they
    are the command's to see (the work dir, --ro) or the system's; ``files`` holds what must be masked there (also
    directories of backups, where new ones appear while the cage runs). Not in the work dir: the command could move the
    directory around a mask, or take away its permissions, and the next cage would not find the file."""
    shown, private = (plan["workdir"], *plan["ro_paths"]), (plan["home"], *_SCRATCH_DIRS)
    cover = [d for d in dirs if not _system_dir(d) and not any(_within(d, t) for t in (*shown, *private))]
    masked, whole = [], []
    for p in dict.fromkeys(files):
        if _within(p, plan["workdir"]):
            raise CageError(f"{p} lies in the work dir and belongs to your Claude directory or is linked from it. It holds an "
                            "Anthropic credential, or cannot be read to rule that out. The command could read it: move it "
                            "out of the work dir (or make it readable, if it holds none).")
        if any(_within(p, d) for d in shown):
            if os.path.basename(p) == ".credentials.json":
                raise CageError(f"your Claude login {p} lies in a --ro path, where the command could "
                                "read it. Use another directory; --home-from gives the command a placeholder login.")
            plan["hide_files"].append(p)
            masked.append(p)
            continue
        if any(_within(p, d) for d in private):
            continue
        d = plan["home_from"] if plan["home_from"] and _within(p, plan["home_from"]) else \
            p if os.path.isdir(p) else os.path.dirname(p)
        if _system_dir(d):
            plan["hide_files"].append(p)
            masked.append(p)
        else:
            cover.append(d)
            if d not in (p, plan["home_from"]) and not any(_within(d, t) for t in dirs):
                whole.append(f"{d} (for {os.path.basename(p)})")
    for what, found in (("empty and not writable in the cage", masked),
                        ("not visible in the cage (--ro shows it without that file)", whole)):
        if found:
            more = f" and {len(found) - 8} more" if len(found) > 8 else ""
            print(f"blackwall cage: warning: {what}, an Anthropic credential can be read there: {', '.join(found[:8])}{more}",
                  file=sys.stderr)
    every = list(dict.fromkeys([*plan["cover_dirs"], *cover]))
    # (a directory below a covered one is gone: it cannot be covered again)
    top = [d for d in every if not any(d != o and _within(d, o) for o in every)]
    if (real := _account_home()) in top and real not in plan["cover_dirs"] and real != plan["home_from"]:
        print(f"blackwall cage: warning: your account's home directory {real} is hidden as well: it holds an Anthropic "
              "credential and $HOME names another directory. Pass what the command needs from it with --ro.", file=sys.stderr)
    plan["cover_dirs"] = top


def _no_tunnel_to(host: str, out: dict) -> None:
    """The run's model provider is reached through the gate alone: a tunnel there would take any key and any request."""
    from blackwall import config, netcfg
    if config.cage_tunnel_allowed(host, 443, {"cage_allow_hosts": out["allow"]}) or \
            netcfg.passthrough_tunnel_allowed(host, 443, out["network"]):
        raise CageError(f"cage_allow_hosts or the TLS pass-through list opens a tunnel to {host}, past the model gate: take "
                        "it out of there for this run")
    if config.host_in_strict_scope(host, out["scope"]):
        print(f"blackwall cage: warning: {host} is in the scope: the command can also reach it through the proxy (recorded in "
              "History), past the model gate", file=sys.stderr)


def start_model_gate(args: argparse.Namespace, plan: dict, env: dict, sockdir: str):
    """Take the model credentials out of what the command gets and, if there were any, start the model gate for
    them. Returns (gate or None, ``ModelAccess``); adds what the helper needs to ``plan``. Fails closed."""
    import dataclasses

    from blackwall import cage_model, model_gate, paths
    out = plan["outside"]
    port = next(p for p in MODEL_PORTS if p not in (plan["agent_port"], plan["engine_port"]))
    model, fallback = getattr(args, "gate_model", None), getattr(args, "gate_fallback", None)
    provider = getattr(args, "gate_provider", None)
    sight = cage_model.Sight([plan["workdir"], *plan["ro_paths"]], [plan["home"], *_SCRATCH_DIRS], _system_dir, plan["places"])
    if provider:
        _no_tunnel_to(provider.host, out)
    try:
        if provider:
            env = cage_model.provider_env(env, provider)
        acc = cage_model.prepare(env, out_dir=sockdir, base_url=f"http://127.0.0.1:{port}", home_from=plan["home_from"],
                                 names=plan["home_keep"], links=plan["home_links"], skip=HOME_SKIP,
                                 model=model, homes=[plan["home"], _account_home()],
                                 config_dir=os.environ.get("CLAUDE_CONFIG_DIR") or "", sight=sight, fallback=fallback,
                                 provider_name=provider.name if provider else "")
    except OSError as exc:
        raise CageError(f"could not prepare the model credentials for the cage: {exc.strerror or exc}") from exc
    if provider and [c.kind for c in acc.credentials] != [model_gate.API_KEY]:
        raise CageError(f"the model gate would hold another credential than your {provider.name} key")
    _keep_out(plan, acc.hide, acc.hide_dirs)
    plan["home_overlay"], plan["home_leave"] = acc.overlay, acc.leave
    gate = None
    if acc.on:
        for name in ("SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS"):
            for path in filter(None, (os.environ.get(name) or "").split(os.pathsep)):
                if by := sight.planted(path):
                    raise CageError(f"{name} names {path}, which lies in, or is linked through, {_place(by, plan['places'])}. The model "
                                    "gate would trust the certificates there with your real key: unset the variable for the "
                                    "cage, or keep that file elsewhere.")
        plan["model_port"], plan["model_sock"] = port, os.path.join(sockdir, "model.sock")
        upstream = _model_upstream(out["network"])
        if provider:
            upstream = dataclasses.replace(upstream, base=provider.base, provider=provider)
        try:
            gate = model_gate.serve(plan["model_sock"], acc.credentials, upstream=upstream,
                                    model=[model, fallback] if model and fallback else model, max_requests=getattr(args, "gate_max_requests", None),
                                    max_bytes=getattr(args, "gate_max_bytes", None), max_usd=getattr(args, "gate_max_usd", None),
                                    log=cage_model.open_log(getattr(args, "gate_log", None)
                                                            or paths.data_dir() / "model-gate.log"))
        except (OSError, ValueError) as exc:
            raise CageError(f"the model gate could not start: {exc}") from exc
    print(f"blackwall cage: {acc.note}", file=sys.stderr)
    from blackwall import config
    tunnels = [e for e in out["allow"] if not config.is_model_api_host(e.removeprefix("*."))]
    if tunnels:
        print(f"blackwall cage: warning: cage_allow_hosts opens uninspected tunnels, a way out for data: "
              f"{', '.join(tunnels)[:300]}", file=sys.stderr)
    if out["api_in_scope"]:
        print(f"blackwall cage: warning: {config.MODEL_API_HOST} is in the scope: the command can also reach it "
              "through the proxy (recorded in History), past the model gate", file=sys.stderr)
    return gate, acc


HEARTBEAT_S = 15 * 60


def _wait_with_heartbeat(proc: subprocess.Popen, plan: dict, deadline_s: float | None = None, stop=None) -> int:
    """Wait for the caged command; meanwhile touch the engine with the cage's minted token every
    HEARTBEAT_S so its idle lifetime does not run out while the agent only uses the proxy.
    ``stop()`` is called once when the command still runs after ``deadline_s``."""
    end = None if deadline_s is None else time.monotonic() + deadline_s
    tok_file = plan.get("agent_token") or ""
    engine = f"http://{plan['engine_host']}:{plan['engine_port']}"
    while True:
        try:
            return proc.wait(timeout=HEARTBEAT_S if end is None
                             else min(HEARTBEAT_S, max(0.0, end - time.monotonic())))
        except subprocess.TimeoutExpired:
            if end is not None and time.monotonic() >= end:
                end = None
                stop()
                continue
            if plan.get("minted_token_id") and tok_file:
                with contextlib.suppress(OSError, ValueError):
                    _engine_call(engine, "GET", "/api/agent/status", Path(tok_file).read_text().strip())


def revoke_agent_token(plan: dict) -> None:
    """Revoke the cage's minted token when the cage exits (best effort; it dies with the engine anyway)."""
    tid = plan.get("minted_token_id")
    if not tid:
        return
    from blackwall import security
    with contextlib.suppress(OSError, ValueError):
        _engine_call(f"http://{plan['engine_host']}:{plan['engine_port']}", "DELETE",
                     f"/api/agent/tokens/{tid}", security.read_token_file())


# Runs in the child before exec: the whole cage (unshare -> helper -> command) must die with the
# launcher, also when the launcher is SIGKILLed (its ``finally`` then never runs). PDEATHSIG survives
# the exec; ``--kill-child`` carries it on to the namespace's pid 1, whose death ends the pid namespace.
_PDEATHSIG_EXEC = (
    "import ctypes,os,signal,sys\n"
    "ctypes.CDLL(None).prctl(1, int(signal.SIGKILL), 0, 0, 0)\n"       # PR_SET_PDEATHSIG
    "signal.signal(signal.SIGHUP, signal.SIG_IGN)\n"      # a closed terminal would end unshare, and with it the cage at once
    "if os.getppid() != int(sys.argv[1]): os._exit(1)\n"               # the launcher is already gone
    "os.execv(sys.argv[2], sys.argv[2:])\n")


def reap_stale_sockdirs(tmp: str = "/tmp") -> int:
    """Best effort: remove ``bw-cage-<pid>-*`` socket dirs of ours whose launcher is gone (SIGKILL,
    power loss). Only real directories owned by this uid with a dead pid are touched."""
    n = 0
    try:
        names = os.listdir(tmp)
    except OSError:
        return 0
    for name in names:
        m = re.fullmatch(r"bw-cage-(\d+)-.+", name)
        if not m:
            continue
        pid, path = int(m.group(1)), os.path.join(tmp, name)
        try:
            st = os.lstat(path)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
                continue
            os.kill(pid, 0)
            continue                        # launcher alive (or not ours to signal): leave it
        except ProcessLookupError:
            pass
        except OSError:
            continue
        shutil.rmtree(path, ignore_errors=True)
        n += not os.path.exists(path)
    return n


def _child_pids(pid: int) -> list[int]:
    """Direct children of ``pid`` (Linux /proc; empty where unavailable)."""
    out: list[int] = []
    with contextlib.suppress(OSError, ValueError):
        for tid in os.listdir(f"/proc/{pid}/task"):
            with open(f"/proc/{pid}/task/{tid}/children") as f:
                out += [int(x) for x in f.read().split()]
    return out


@contextlib.contextmanager
def _deferred_interrupts():
    """Hold INT/TERM/HUP back while the body runs: a handler that only notes the signal (a thread-level
    ``pthread_sigmask`` does not help: the kernel hands the signal to ANY thread that does not block it, and
    Python still runs the handler in the main one). After the body the old handlers are back and the first
    held signal is delivered again."""
    got: list[int] = []
    old: dict = {}
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        with contextlib.suppress(OSError, ValueError):      # (ValueError: not the main thread)
            old[sig] = signal.signal(sig, lambda signum, frame: got.append(signum))
    try:
        yield got
    finally:
        for sig, h in old.items():
            signal.signal(sig, h)
        if got:
            os.kill(os.getpid(), got[0])


def _command(cmd: list[str], workdir: str) -> list[str]:
    """The command starts in the work dir. ``./tool`` means the caller's directory, where ``_tool_paths`` found and
    bound it: name it in full if that is another one (not its target: a venv's python depends on its own name)."""
    folder, name = os.path.split(cmd[0])
    if not folder or os.path.isabs(cmd[0]) or os.path.realpath(_cwd()) == workdir:
        return list(cmd)
    return [os.path.join(os.path.realpath(os.path.join(_cwd(), folder)), name), *cmd[1:]]


def _say(text: str) -> None:
    """A line on stderr from a signal handler or a timer: ``print`` may not be entered twice, and the terminal can be gone."""
    with contextlib.suppress(OSError):
        os.write(2, f"blackwall cage: {text}\n".encode())


def launch(args: argparse.Namespace, final_status: dict | None = None, signalled: list | None = None) -> int:
    """Run the cage. ``final_status``, if given, is filled (before the token is revoked) with the engine's
    view of the cage's token run (``GET /api/agent/status``: requests used, limits), for callers like hunt.
    ``signalled``, if given, receives the number of every INT/TERM/HUP this launcher got while the cage ran,
    so a caller can tell an interrupt from a crash even when the cage had to be killed (rc -9).
    ``args.deadline_s``, if set, ends a command that is still running after that many seconds.
    ``args.kill_grace_s``, if set, is for a command that works on its own: so many seconds (not ``KILL_GRACE_S``) to wrap
    up, the first Ctrl+C ends it too, and the second kills it.
    ``args.gate_model`` / ``gate_fallback`` / ``gate_max_requests`` / ``gate_max_bytes`` / ``gate_log``, if set, narrow the model gate (hunt);
    ``args.gate_provider`` / ``gate_max_usd``: it sends to another provider than Anthropic, with that provider's key.
    ``args.goal_spec`` ({target, pattern}), if set, is given to the engine with the token: it decides whether the goal is reached.
    ``args.session_spec`` ({target, accounts: [{name, flow_id}]}), if set, is too: the sessions the token may use."""
    from blackwall import security
    plan = build_plan(args)
    reap_stale_sockdirs()
    sockdir = os.path.realpath(tempfile.mkdtemp(prefix=f"bw-cage-{os.getpid()}-", dir="/tmp"))
    os.chmod(sockdir, 0o700)
    servers: list = []
    gate = None
    try:
        agent_sock = os.path.join(sockdir, "agent.sock")
        engine_sock = os.path.join(sockdir, "engine.sock")
        servers.append(serve_unix_to_tcp(agent_sock, plan["agent_host"], plan["agent_port"]))
        loop4 = plan["engine_host"] == "localhost" or plan["engine_host"].startswith("127.")
        servers.append(serve_unix_to_tcp(engine_sock, "127.0.0.1" if plan["engine_host"] == "localhost" else plan["engine_host"], plan["engine_port"],
                                         security.CAGE_SOURCE_IP if loop4 else None))
        # CA bundle: the system roots PLUS mitmproxy's CA. SSL_CERT_FILE replaces the roots, and the
        # cage_allow_hosts tunnel is verified against the real chain, not by mitmproxy.
        bundle = os.path.join(sockdir, "ca-bundle.pem")
        if not (own_ca := _certificates(plan["ca"])):
            raise CageError(f"{plan['ca']} holds no certificate that can be read: it should be mitmproxy's CA certificate")
        Path(bundle).write_text(_system_ca_bundle() + own_ca)
        plan["agent_token"] = stage_agent_token(plan, sockdir)
        gate, access = start_model_gate(args, plan, child_env(plan, sockdir, bundle), sockdir)
        if gate:
            servers.append(gate)
        plan["hide_files"].append(_remember_workdir(plan["workdir"]))
        unshare = system_tool("unshare")
        nohup = signal.getsignal(signal.SIGHUP) is signal.SIG_IGN       # (then so for the command, as outside a cage)
        spec = dict({k: v for k, v in plan.items() if k not in ("outside", "places")}, unshare=unshare, agent_sock=agent_sock, engine_sock=engine_sock, sockdir=sockdir,
                    env=access.env, cmd=_command(args.cmd, plan["workdir"]), nohup=nohup,
                    uid=os.getuid(), gid=os.getgid(), cwd=plan["workdir"])
        # In a file, not in one env string (E2BIG at 128 KiB): a prompt can be long, and the mounts of a k8s node, or
        # the transcripts that hold a key. The helper removes it before the command starts.
        spec_file = os.path.join(sockdir, "spec.json")
        with os.fdopen(os.open(spec_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
            json.dump(spec, f)
        root = str(Path(__file__).resolve().parent.parent)
        from blackwall.cage_model import helper_env
        henv = helper_env(dict(os.environ))
        henv[SPEC_ENV] = spec_file
        # Both Pythons start outside the cage: no module may come from the work dir, by the current directory (-P, cwd)
        # or a PYTHONPATH of the user's. An earlier command can have left a ctypes.py there.
        henv["PYTHONPATH"] = root
        cmd = [sys.executable, "-P", "-c", _PDEATHSIG_EXEC, str(os.getpid()),
               unshare, "--user", "--map-root-user", "--net", "--mount", "--pid",
               "--ipc", "--uts", "--cgroup", "--fork", "--kill-child", "--",
               sys.executable, "-P", "-m", "blackwall.cage", "--inner"]
        try:
            proc = subprocess.Popen(cmd, env=henv, cwd="/")
        except OSError as exc:
            raise CageError(f"could not start the cage: {exc.strerror or exc}") from exc

        own_grace = getattr(args, "kill_grace_s", None)
        grace = KILL_GRACE_S if own_grace is None else own_grace
        presses: list[float] = []           # Ctrl+C, each soon after the one before
        asked: list[float] = []             # when a signal first asked a command with its own grace to end
        ending: list[threading.Timer] = []

        def forward(signum, frame):   # noqa: ANN001
            if signalled is not None:
                signalled.append(int(signum))
            now = time.monotonic()
            if own_grace is None and signum == signal.SIGINT and not ending:
                # In a shell or a REPL Ctrl+C ends what runs there, not the session: only pass it on
                if presses and now - presses[-1] > INT_AGAIN_S:
                    presses.clear()
                presses.append(now)
                if len(presses) < 3:
                    if len(presses) == 2:
                        _say("Ctrl+C once more ends the cage")
                    pass_on(signum)
                    return
                signum = signal.SIGTERM         # now the command itself is asked to end, not what runs in it
            if own_grace is not None and signum != signal.SIGHUP:
                if asked and now - asked[0] > SAME_PRESS_S:
                    kill()
                    return
                if not asked:
                    asked.append(now)
                    _say(f"ending: the command has {grace:g} s to finish its work; Ctrl+C again kills it now")
            stop(signum)

        def pass_on(signum: int) -> None:
            with contextlib.suppress(OSError):
                proc.send_signal(signum)
            # util-linux `unshare --fork` does not pass a signal on: also signal its child, the namespace's pid 1
            # (the inner helper), which hands it to the command so it can wrap up (hunt writes result.json)
            for cpid in _child_pids(proc.pid):
                with contextlib.suppress(OSError):
                    if signum != signal.SIGINT or not plan["tty"]:      # (--tty: the helper counts those of the terminal)
                        os.kill(cpid, signum)       # (SIGINT: only ends a helper that is still setting up)
                    if signum == signal.SIGINT:
                        os.kill(cpid, INT_RELAY)

        def kill() -> None:
            with contextlib.suppress(OSError):
                if proc.poll() is None:
                    proc.kill()

        def too_late() -> None:
            if proc.poll() is None:
                _say(f"the command still ran {grace:g} s after it was told to end: the cage is killed")
                kill()

        def stop(signum: int = signal.SIGTERM) -> None:
            pass_on(signum)
            if not ending:
                # `unshare --fork` ignores the signal in the parent: kill after a grace period (PDEATHSIG and
                # --kill-child take the rest of the cage down with it)
                t = threading.Timer(grace, too_late)
                t.daemon = True
                ending.append(t)
                t.start()
        old = {s: signal.signal(s, forward) for s in (signal.SIGINT, signal.SIGTERM, *(() if nohup else (signal.SIGHUP,)))}
        try:
            return _wait_with_heartbeat(proc, plan, getattr(args, "deadline_s", None), stop)
        finally:
            for s, h in old.items():
                signal.signal(s, h)
    finally:
        # A second Ctrl+C / TERM must not skip the revoke or leave the token-bearing sockdir behind:
        # hold the signals back while cleaning up and nest the steps.
        with _deferred_interrupts():
            try:
                if final_status is not None and gate:
                    gate.close()            # (waits 2 s at most: a request cut short just now is counted too)
                    final_status["model_gate"] = gate.stats
                if final_status is not None and plan.get("minted_token_id"):
                    with contextlib.suppress(OSError, ValueError):
                        final_status.update(_engine_call(
                            f"http://{plan['engine_host']}:{plan['engine_port']}", "GET",
                            f"/api/agent/status?run={plan['minted_token_id']}&report=true", security.read_token_file()))
            finally:
                try:
                    revoke_agent_token(plan)
                finally:
                    for s in servers:
                        with contextlib.suppress(OSError):
                            s.close()
                    shutil.rmtree(sockdir, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    from blackwall.cli import _env_int
    p = argparse.ArgumentParser(
        prog="blackwall cage",
        description="Run a command (an AI agent, a shell) with Blackwall as its only way to the network.",
        usage="blackwall cage [options] -- <command...>")
    p.add_argument("--engine", help=f"engine API URL (default env BLACKWALL_URL or {DEFAULT_ENGINE})")
    p.add_argument("--proxy-port", type=int, default=_env_int("PROXY_PORT", 8080),
                   help="Blackwall's proxy port (default 8080, env PROXY_PORT); the agent listener is this + 1")
    p.add_argument("--agent-proxy-port", type=int, default=None,
                   help="agent listener port (default: proxy port + 1, env AGENT_PROXY_PORT)")
    p.add_argument("--proxy-host", default="127.0.0.1", help="where the agent listener runs (default 127.0.0.1)")
    p.add_argument("--db", metavar="PATH", help="SQLite database path (selects the data dir and token)")
    p.add_argument("--workdir", metavar="DIR",
                   help="the ONE writable directory (default: the current directory). The command starts there, so "
                        "relative paths in its arguments mean this directory. Refused when it is "
                        "or contains Blackwall's data/config/plugin/CA/DB dirs or code, or is / or $HOME")
    p.add_argument("--home-from", metavar="DIR",
                   help="copy agent-CLI config (default: .claude, .claude.json, .gitconfig) from this home "
                        "directory into the cage's private $HOME, with placeholders for the Claude login and "
                        "Anthropic keys (the model gate holds the real ones); writes there are lost at exit")
    p.add_argument("--home-keep", action="append", metavar="NAME",
                   help="entry of --home-from to copy (repeatable; replaces the default list)")
    p.add_argument("--ro", action="append", metavar="PATH",
                   help="make this path visible read-only inside (repeatable; e.g. a tool installed under $HOME). In the "
                        "work dir: keep the command from changing it (e.g. .git)")
    p.add_argument("--tty", action="store_true",
                   help="keep the caller's controlling terminal (job control, raw-mode TUIs). Weaker: where "
                        "dev.tty.legacy_tiocsti=1 a caged process could inject keystrokes into your shell")
    p.add_argument("--unsafe-remote-engine", action="store_true",
                   help="UNSAFE: allow a non-loopback --engine (the engine cannot recognise the cage there)")
    p.add_argument("--share-token", action="store_true",
                   help="UNSAFE: leave the human API token readable inside (the agent could then change "
                        "the scope through the API and widen its own cage)")
    p.add_argument("--env-keep", action="append", metavar="NAME",
                   help="allow-list mode: pass ONLY PATH, HOME, LANG, TERM (and friends), the proxy/CA/token "
                        "variables and the variables named here (repeatable; e.g. ANTHROPIC_API_KEY, "
                        "which arrives as a placeholder for the model gate)")
    p.add_argument("--clean-env", action="store_true",
                   help="allow-list mode with no extra variables (implied by --env-keep). Default: the "
                        "caller's whole environment is passed, minus Blackwall tokens and session sockets")
    p.add_argument("--label", help="label of the cage's agent token (default cage-<pid>)")
    p.add_argument("--max-requests", type=int, metavar="N",
                   help="cap this cage's request budget (can only tighten the engine's global policy; 0 = no extra cap)")
    p.add_argument("--max-minutes", type=float, metavar="N",
                   help="cap this cage's wall-clock budget in minutes (only tightens the policy)")
    p.add_argument("--max-jobs", type=int, metavar="N",
                   help="cap this cage's concurrent jobs (only tightens the policy)")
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
MS_REC, MS_PRIVATE, MS_NOSYMFOLLOW = 16384, 1 << 18, 256
MS_REMOUNT, MS_BIND, MS_NOATIME, MS_NODIRATIME, MS_RELATIME = 32, 4096, 1024, 2048, 2097152
_ST_TO_MS = ((os.ST_NOSUID, MS_NOSUID), (os.ST_NODEV, MS_NODEV), (os.ST_NOEXEC, MS_NOEXEC),
             (os.ST_NOATIME, MS_NOATIME), (os.ST_NODIRATIME, MS_NODIRATIME), (os.ST_RELATIME, MS_RELATIME))
_libc = None


def _mount(src, target, fstype, flags, data=None, at=None) -> None:
    """``at``: another path of ``target``, for the kernel."""
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
    enc = lambda x: os.fsencode(x) if x is not None else None   # noqa: E731
    if _libc.mount(enc(src), enc(at or target), enc(fstype), flags, enc(data)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"mount {src or fstype} on {target}: {os.strerror(err)}")


def _is_still(path: str, fd: int) -> None:
    """The launcher checked ``path``, a real path. Another cage that can write there can have put a link in it since."""
    if os.readlink(f"/proc/self/fd/{fd}") != path:
        raise OSError(0, f"{path} was replaced while the cage started")


def _mount_on(src, target: str, fstype, flags, data=None) -> None:
    """``_mount`` on ``target`` itself, never on what a link leads to: a directory of a command's choice would
    otherwise end up over one of the system's, and the helper would run programs from it."""
    fd = os.open(target, os.O_PATH | os.O_CLOEXEC)
    try:
        _is_still(target, fd)
        _mount(src, target, fstype, flags, data, at=f"/proc/self/fd/{fd}")
    finally:
        os.close(fd)


def _remount_ro(path: str, more: int = 0) -> None:
    # A remount must keep the locked flags of the original mount (nosuid, nodev, ...) or it is refused.
    keep = 0
    flags = os.statvfs(path).f_flag
    for st_flag, ms_flag in _ST_TO_MS:
        if flags & st_flag:
            keep |= ms_flag
    _mount(None, path, None, MS_REMOUNT | MS_BIND | MS_RDONLY | keep | more)


_SYS_MOUNT_SETATTR = 442            # (the same on every architecture that has a number for keyctl below)
_ATTR_RDONLY, _ATTR_NOSYMFOLLOW = 0x1, 0x200000


def _seal_tree(top: str, real: str) -> None:
    """Make ``top``, a bind of ``real``, and every mount below it read-only, and let nothing follow a link there. The
    mounts below in one call that looks none of them up: one may be a network disk that does not answer. Fails closed."""
    _remount_ro(top, MS_NOSYMFOLLOW)
    below = [mp for mp, _fs in _mountinfo() if mp != top and _within(mp, top)]
    if not below:
        return
    import struct
    attr = struct.pack("=4Q", _ATTR_RDONLY | _ATTR_NOSYMFOLLOW, 0, 0, 0)        # struct mount_attr: set, clear, ...
    if _libc.syscall(ctypes.c_long(_SYS_MOUNT_SETATTR), ctypes.c_int(-100), ctypes.c_char_p(os.fsencode(top)),   # AT_FDCWD
                     ctypes.c_uint(0x8000), ctypes.c_char_p(attr), ctypes.c_size_t(len(attr))) != 0:             # AT_RECURSIVE
        err = ctypes.get_errno()
        raise OSError(err, f"--home-from: something is mounted at {os.path.join(real, os.path.relpath(below[0], top))}, and the "
                           f"mounts below {real} cannot be sealed for the copy (this needs Linux 5.14): {os.strerror(err)}. "
                           "Unmount it, or name a home directory without a mount in it")


def _umount_lazy(path: str) -> None:
    if _libc.umount2(os.fsencode(path), 2) != 0:                       # MNT_DETACH
        err = ctypes.get_errno()
        raise OSError(err, f"umount {path}: {os.strerror(err)}")


def _mountinfo_fields() -> list[list[str]]:
    """The fields of each line. A path in it is bytes of any kind: only a space ends a field, only a newline a line."""
    raw = Path("/proc/self/mountinfo").read_bytes()
    return [os.fsdecode(line).split(" ") for line in raw.split(b"\n") if line]


def _mountinfo() -> list[tuple[str, str]]:
    """(mount point, fs type) for every mount in this namespace."""
    out = []
    for f in _mountinfo_fields():
        sep = f.index("-")
        mp = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), f[4])
        out.append((mp, f[sep + 1]))
    return out


def _covered(mp: str) -> bool:
    """Is what is visible at ``mp`` now part of another mount (one of ours covers it), not the mount listed there?"""
    fd = os.open(mp, os.O_PATH | os.O_CLOEXEC)
    try:
        info = Path(f"/proc/self/fdinfo/{fd}").read_text()
    finally:
        os.close(fd)
    m = re.search(r"^mnt_id:\s*(\d+)", info, re.M)
    points = {f[0]: f[4] for f in _mountinfo_fields()}
    seen = points.get(m.group(1)) if m else None
    return seen is not None and re.sub(r"\\([0-7]{3})", lambda x: chr(int(x.group(1), 8)), seen) != mp


_SKIP_RO_FS = {"proc", "sysfs", "devpts", "mqueue", "cgroup", "cgroup2", "securityfs", "debugfs",
               "tracefs", "bpf", "pstore", "configfs", "fusectl", "binfmt_misc", "autofs"}


def _unreachable(path: str) -> bool:
    """True if the CALLER (real uid, checked outside the cage) cannot reach ``path``: some ancestor
    directory denies it search (x) permission. Such a path cannot be read or written by the caged
    command either, whatever its mount flags are."""
    parts = Path(path).parts
    cur = Path(parts[0]) if parts else Path("/")
    for part in parts[1:-1] if len(parts) > 1 else []:
        cur = cur / part
        try:
            if not os.access(cur, os.X_OK):
                return True
        except OSError:
            return True
    return False


def unreachable_mounts() -> list[str]:
    """Mount points the caller cannot reach at all (e.g. Docker's overlay mounts under the root-only
    /var/lib/docker). Computed OUTSIDE the cage with the caller's real uid; inside, a mount the helper
    may not remount read-only (a locked mount from the host) is skipped ONLY if it is in this list."""
    return sorted({mp for mp, _fs in _mountinfo() if _unreachable(mp)})


def _hold_in_place(path: str, workdir: str) -> None:
    """Make ``path`` (in the work dir) a mount of its own, to be remounted read-only, and every directory on the way to
    it: a mount point cannot be renamed or removed, so the command cannot put another directory in its place."""
    way = [path]
    while (up := os.path.dirname(way[-1])) != workdir:
        way.append(up)
    for p in reversed(way):
        fd = os.open(p, os.O_PATH | os.O_CLOEXEC)
        try:
            _is_still(p, fd)
            _mount(f"/proc/self/fd/{fd}", p, None, MS_BIND | MS_REC, at=f"/proc/self/fd/{fd}")
        finally:
            os.close(fd)


def _make_readonly(rw_exact: set[str], rw_tree: str, unreachable: frozenset[str] = frozenset(),
                   ro_inside: list[str] | tuple = ()) -> None:
    """Remount every mount read-only except the writable ones: the mounts listed in ``rw_exact`` (our
    private tmpfs mounts) and everything at or under ``rw_tree`` (the work dir) but ``ro_inside``. Fails closed."""
    for mp, fstype in _mountinfo():
        if fstype in _SKIP_RO_FS or mp in rw_exact or _within(mp, rw_tree) and not any(_within(mp, p) for p in ro_inside):
            continue
        if mp == "/proc" or mp.startswith("/proc/") or mp == "/sys" or mp.startswith("/sys/"):
            continue
        try:
            _remount_ro(mp)
        except FileNotFoundError:
            continue                    # covered by one of our tmpfs mounts: not visible any more
        except OSError as exc:
            if exc.errno == errno.EINVAL and _covered(mp):
                continue                    # the same, where a directory of that name was made again (a work dir below it)
            if exc.errno in (errno.EPERM, errno.EACCES) and mp in unreachable:
                continue                # a locked host mount the caller cannot reach anyway (Docker overlays)
            hint = (" (a mount added after the cage was planned? start it again)"
                    if exc.errno in (errno.EPERM, errno.EACCES) else "")
            raise OSError(exc.errno, f"cannot make {mp} ({fstype}) read-only: {exc.strerror}{hint}") from exc


def _copy_home(src: str, dst: str, names: list[str], links: dict[str, str] | None = None, overlay: str = "",
               leave: list[str] | tuple = ()) -> None:
    """Copy the named entries of the real home into the private one (best effort, size-capped). ``links``:
    for an entry that is a link, where its target is staged ("" = leave it out); links inside an entry stay links.
    ``overlay``: files to put in place of the real ones, which are then never copied (``cage_model.prepare``: they
    hold credentials); a login file without a replacement is left out. ``leave``: what the launcher could not read, and so
    not search; this helper could (it is root in its namespace)."""
    total = 0
    links = links or {}
    instead = {*leave, *((str(f.relative_to(overlay)) for f in Path(overlay).rglob("*") if f.is_file()) if overlay else ())}

    def replaced(rel: str) -> bool:
        return os.path.normpath(rel) in instead or bool(overlay) and os.path.basename(rel) == ".credentials.json"
    for name in names:
        s_, d_ = links.get(name, os.path.join(src, name)), os.path.join(dst, name)
        if name in HOME_SKIP or not os.path.lexists(s_) or replaced(name):
            continue
        os.makedirs(os.path.dirname(d_), exist_ok=True)

        def ignore(d, entries, _top=s_, _name=name):
            rel = os.path.join(_name, os.path.relpath(d, _top))
            return [e for e in entries if (d == _top and e in HOME_SKIP) or replaced(os.path.join(rel, e))]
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
    if overlay:
        shutil.copytree(overlay, dst, symlinks=True, dirs_exist_ok=True)


DEV_NODES = ("null", "zero", "full", "random", "urandom", "tty")


def _private_dev(stage_root: str) -> None:
    """Replace the host's /dev by a tmpfs holding only DEV_NODES (bound from the host: device nodes
    cannot be created in a user namespace), a new devpts instance (own ptys, none of the host's),
    /dev/ptmx -> pts/ptmx, /dev/shm and the /dev/fd, stdin, stdout, stderr links. The host's
    uinput, snd, kvm, dri, fuse, input nodes and terminals are simply not there. Descriptors the
    caller passed in (stdio) keep working: they are open files, not paths."""
    stage = f"{stage_root}/dev"
    os.makedirs(stage)
    staged = []
    for name in DEV_NODES:
        src = f"/dev/{name}"
        if not os.path.exists(src):
            continue
        st = f"{stage}/{name}"
        Path(st).touch()
        _mount(src, st, None, MS_BIND)
        staged.append((st, f"/dev/{name}"))
    _mount("tmpfs", "/dev", "tmpfs", MS_NOSUID | MS_NOEXEC, "mode=755,size=1m")
    for st, target in staged:
        Path(target).touch()
        _mount(st, target, None, MS_BIND)
        _umount_lazy(st)
    os.makedirs("/dev/pts")
    os.makedirs("/dev/shm")
    _mount("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666,mode=620")
    for link, target in (("ptmx", "pts/ptmx"), ("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"),
                         ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")):
        os.symlink(target, f"/dev/{link}")


def _build_filesystem(spec: dict) -> None:
    """Inside the mount namespace: everything read-only, one writable work dir, private tmpfs scratch."""
    workdir, home = spec["workdir"], spec["home"]
    sockdir = spec["sockdir"]
    _mount("none", "/", None, MS_REC | MS_PRIVATE)
    _mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    with contextlib.suppress(OSError):    # so /sys/class/net shows the cage's interfaces, not the host's
        _mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    # Hold on to every source before the tmpfs below covers /run: it may lie there (a disk under /run/media).
    wanted = list(dict.fromkeys([workdir, sockdir, *spec["ro_paths"]]))
    links = {name: src for name, src in (spec.get("home_links") or {}).items() if src}
    held = {src: os.open(src, os.O_PATH | os.O_CLOEXEC)
            for src in dict.fromkeys([*wanted, *links.values(), *([spec["home_from"]] if spec["home_from"] else [])])}
    for src, fd in held.items():
        _is_still(spec["ro_links"].get(src, src), fd)

    def bind_held(src: str, target: str) -> None:
        if stat.S_ISDIR(os.fstat(held[src]).st_mode):
            os.makedirs(target)
        else:
            Path(target).touch()
        _mount(f"/proc/self/fd/{held[src]}", target, None, MS_BIND | MS_REC)
    _mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=755")

    # 1. Stage what must survive the tmpfs mounts below (the work dir, the cage's socket dir, tools and
    #    config living under $HOME or /tmp) on /run, where nothing hides it.
    stage_root = "/run/.bw"
    os.makedirs(stage_root)
    binds: list[tuple[str, str]] = []                 # (staged source, final target)
    for i, src in enumerate(wanted):
        st = f"{stage_root}/{i}"
        bind_held(src, st)
        binds.append((st, src))
    home_stage = ""
    home_links = dict.fromkeys(spec.get("home_links") or {}, "")
    if spec["home_from"]:
        home_stage = f"{stage_root}/home-src"
        bind_held(spec["home_from"], home_stage)        # (with the mounts below it: the kernel refuses a bind without them)
        for i, (name, src) in enumerate(links.items()):
            home_links[name] = f"{stage_root}/home-link-{i}"
            bind_held(src, home_links[name])
        # Nothing is copied through a link: one swapped in now could lead to the rest of the real home, staged here.
        for st, src in ((home_stage, spec["home_from"]), *((home_links[name], src) for name, src in links.items())):
            _seal_tree(st, src)
    for fd in held.values():
        os.close(fd)

    # 1b. A private /dev (the bubblewrap --dev model): only the harmless nodes, a NEW devpts instance.
    _private_dev(stage_root)

    # 2. Private scratch: a fresh tmpfs on /tmp, /var/tmp, /dev/shm and $HOME (parents first).
    home_mount = home if os.path.isdir(home) else "/tmp/home"
    spec["home"] = home_mount
    scratch = [("/tmp", "mode=1777,size=1g"), ("/var/tmp", "mode=1777,size=512m"),
               ("/dev/shm", "mode=1777,size=512m")]
    for target, opts in sorted(scratch, key=lambda t: len(t[0])):
        if os.path.isdir(target):
            _mount("tmpfs", target, "tmpfs", MS_NOSUID | MS_NODEV, opts)
    # Sensitive dirs outside $HOME and /tmp (data dir, config, plugins, CA, DB, a checkout in /opt ...):
    # hidden by an empty tmpfs; what the command needs from them comes back in step 3 (ro_paths).
    for c in sorted((c for c in spec.get("cover_dirs") or [] if os.path.isdir(c)), key=len):
        _mount_on("tmpfs", c, "tmpfs", MS_NOSUID | MS_NODEV, "mode=755,size=1m")
    os.makedirs(home_mount, exist_ok=True)
    if home_mount != "/tmp/home":
        _mount_on("tmpfs", home_mount, "tmpfs", MS_NOSUID | MS_NODEV, "mode=700,size=512m")
    os.chmod(home_mount, 0o700)
    if home_stage or spec.get("home_overlay"):
        # (the overlay lies in the socket dir: read from its staged bind, and before a work dir is put back in $HOME)
        overlay = spec.get("home_overlay") or ""
        if overlay:
            stage = next(st for st, target in binds if target == sockdir)
            overlay = os.path.join(stage, os.path.relpath(overlay, sockdir))
        _copy_home(home_stage, home_mount, spec["home_keep"] if home_stage else [], home_links, overlay, spec["home_leave"])

    # The names by which the user gave a --ro path, before anything of the host is bound here again. (A copied link can
    # lead out of the private home: nothing is made behind one.)
    for link, real in spec["ro_names"].items():
        top = os.path.dirname(link)
        while not os.path.lexists(top):
            top = os.path.dirname(top)
        if os.path.realpath(top) == top and not os.path.lexists(link):
            os.makedirs(os.path.dirname(link), exist_ok=True)
            os.symlink(real, link)

    # 3. Put the staged paths back where they were, shallowest first.
    for st, target in sorted(binds, key=lambda b: len(b[1])):
        if target in spec["ro_links"] and os.path.islink(target):
            continue                    # the link itself is visible, and its target is bound or visible too
        if os.path.isdir(st):
            os.makedirs(target, exist_ok=True)
        else:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if not os.path.lexists(target):
                Path(target).touch()
        _mount_on(st, target, None, MS_BIND | MS_REC)
    for st, _t in binds:
        _umount_lazy(st)
    for st in (home_stage, *home_links.values()):
        if st:
            _umount_lazy(st)
    shutil.rmtree(stage_root, ignore_errors=True)
    for p in sorted(spec["ro_inside"], key=len):
        _hold_in_place(p, workdir)

    # 4. Mask files that must not be readable (the human token, the DB), and directories of such files.
    for f in spec["hide_files"]:
        if os.path.isdir(f):
            _mount_on("tmpfs", f, "tmpfs", MS_NOSUID | MS_NODEV, "mode=755,size=1m")
        elif os.path.lexists(f):
            _mount_on("/dev/null", f, None, MS_BIND)

    # 5. Everything read-only, except the work dir and the private scratch mounts.
    rw = {"/tmp", "/var/tmp", "/dev/shm", "/run", home_mount}     # (/dev/pts is its own devpts instance)
    # a scratch path that a read-only bind covers again is the host's, not our tmpfs: never leave it writable
    rw = {m for m in rw if not any(_within(m, p) for p in spec["ro_paths"])}
    _make_readonly(rw, workdir, frozenset(spec.get("unreachable_mounts") or ()), spec["ro_inside"])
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


_SYS_KEYCTL = {"x86_64": 250, "aarch64": 219, "armv7l": 311, "i686": 288, "riscv64": 219, "ppc64le": 271,
               "s390x": 280}


def _new_session_keyring() -> None:
    """keyctl(KEYCTL_JOIN_SESSION_KEYRING): the command gets a fresh, empty session keyring instead of
    the caller's (which links the user keyring: Kerberos caches, fscrypt keys, other secrets)."""
    import platform
    nr = _SYS_KEYCTL.get(platform.machine())
    if nr is None:
        raise OSError(0, f"no keyctl syscall number known for {platform.machine()}")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.syscall(nr, 1, None) == -1:                  # KEYCTL_JOIN_SESSION_KEYRING, anonymous
        err = ctypes.get_errno()
        if err != 38:                                    # ENOSYS: kernel without keyrings, nothing to leak
            raise OSError(err, f"cannot start a new session keyring: {os.strerror(err)}")


def _run_as_init(cmd: list[str], env: dict, cwd: str, new_session: bool, nohup: bool) -> int:
    """Run the command and pass the launcher's signals on to it, as pid 1 of the cage; returns its exit code. The handlers
    are there before the command is: a signal that comes while it starts is kept for it, and never ends this process
    (and with it the cage). As functions, not ``SIG_IGN``, they are back to the default in the command."""
    child: subprocess.Popen | None = None
    early: list[int] = []
    last: dict[int, float] = {}
    # --tty: presses the terminal gave to the command itself, and the launcher's word of a press (when to pass it on).
    # Lists, matched in the loop below: one handler can run in the middle of the other.
    had: list[int] = []
    told: list[float] = []

    def from_terminal(signum, frame):   # noqa: ANN001
        if child is not None and not new_session:
            had.append(signum)

    def forward(signum, frame):   # noqa: ANN001
        if child is None:
            early.append(signum)
            return
        now = time.monotonic()
        if signum == INT_RELAY and not new_session:
            told.append(now + PRESS_PAIR_S)
            return
        send(signum, now)

    def send(signum: int, now: float) -> None:
        if signum == INT_RELAY:
            signum = signal.SIGINT          # every press counts: a program may end on the second one
        elif now - last.get(signum, -10.0) < 1.0:
            return                          # the launcher and the terminal can both deliver one signal
        last[signum] = now
        if child.returncode is None:        # (not ``send_signal``: it polls, and could take the status from the loop below)
            with contextlib.suppress(OSError):
                os.kill(child.pid, signum)
    # The terminal sends a Ctrl+C to the launcher and to this process: only the launcher's word is passed on, so one press
    # is one signal, however close the next one is. With --tty the command is in the terminal's group too, and has it already:
    # then the launcher's word counts only when this process got nothing itself (a signal sent to the launcher alone). Either
    # of the two can be here first, so the word waits a moment for the other.
    for s in (INT_RELAY, signal.SIGTERM, *(() if nohup else (signal.SIGHUP,))):
        signal.signal(s, forward)
    signal.signal(signal.SIGINT, from_terminal)
    signal.signal(signal.SIGCHLD, lambda signum, frame: None)
    # The kernel may hand a signal to any thread here, and then a ``waitpid`` in this one sleeps on and the handler never
    # runs. So each signal also writes a byte to a pipe, and this thread waits for that.
    wake, wake_w = os.pipe()
    os.set_blocking(wake, False)
    os.set_blocking(wake_w, False)
    signal.set_wakeup_fd(wake_w, warn_on_full_buffer=False)
    # New session = no controlling terminal (TIOCSTI on the caller's tty is refused) unless --tty.
    child = subprocess.Popen(cmd, env=env, cwd=cwd, start_new_session=new_session)
    while early:
        forward(early.pop(0), None)
    # As pid 1 this process inherits every orphan of the cage: without a wait for them all, a daemon that was stopped
    # would look alive (a zombie) until the cage ends.
    while child.returncode is None:
        pid, status = os.waitpid(-1, os.WNOHANG)
        if pid == child.pid:
            child.returncode = os.waitstatus_to_exitcode(status)
        elif not pid:
            while had and told:
                had.pop(0)
                told.pop(0)
            if told and told[0] <= time.monotonic():
                told.pop(0)
                send(INT_RELAY, time.monotonic())
                continue
            select.select([wake], [], [], max(0.0, told[0] - time.monotonic()) if told else None)
            with contextlib.suppress(BlockingIOError):
                os.read(wake, 4096)
    rc = child.returncode
    return 128 - rc if rc < 0 else rc


def inner_main() -> int:
    spec_file = os.environ.pop(SPEC_ENV)
    try:
        with open(spec_file, encoding="utf-8") as fh:
            spec = json.load(fh)
        os.unlink(spec_file)            # (the socket directory is visible to the command)
        if spec.get("tty"):             # the launcher then sends no SIGINT: its word ends the setup as well
            signal.signal(INT_RELAY, signal.default_int_handler)
        _loopback_up()
        _build_filesystem(spec)
        # The relays: loopback ports -> the UNIX sockets (listeners opened while we still hold caps).
        agent_srv = listen_tcp(spec["agent_port"])
        engine_srv = listen_tcp(spec["engine_port"]) if spec["engine_port"] != spec["agent_port"] else None
        serve_tcp_to_unix(agent_srv, spec["agent_sock"])
        if engine_srv:
            serve_tcp_to_unix(engine_srv, spec["engine_sock"])
        if spec.get("model_sock"):
            serve_tcp_to_unix(listen_tcp(spec["model_port"]), spec["model_sock"])
        _new_session_keyring()
        _lock_down_helper()
    except (OSError, ValueError) as exc:
        print(f"blackwall cage: refusing to start: could not set up the cage: {exc}", file=sys.stderr)
        return EXIT_REFUSED

    # Back to the caller's own uid/gid in a nested user namespace: no capabilities over this cage.
    cmd = [spec["unshare"], "--user", f"--map-user={spec['uid']}", f"--map-group={spec['gid']}", "--", *spec["cmd"]]
    try:
        env = dict(spec["env"], HOME=spec["home"])
        if "PWD" in env:
            env["PWD"] = spec["cwd"]    # where the command starts, not where the caller was
        return _run_as_init(cmd, env, spec["cwd"], new_session=not spec.get("tty"), nohup=spec["nohup"])
    except OSError as exc:
        print(f"blackwall cage: cannot run {spec['cmd'][0]!r}: {exc}", file=sys.stderr)
        return 127


if __name__ == "__main__":
    if sys.argv[1:2] == ["--inner"]:
        raise SystemExit(inner_main())
    raise SystemExit(main())
