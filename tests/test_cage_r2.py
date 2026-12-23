"""Second-round review of the cage (C1-C7): private /dev, IPC + keyring isolation, command in $HOME,
work dir inside a protected dir, hidden launch token + config, environment allow-list, launcher death.
Real namespaces and the ``env`` fixture of test_cage; skipped where user namespaces are unavailable."""
from __future__ import annotations

import ctypes
import os
import platform
import pty
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from blackwall import cage, config, paths, security
from test_cage import env, set_scope  # noqa: F401  (env is a fixture)
from test_cage_fs import ROOT, cage_only, fs_cage, out

_libc = ctypes.CDLL(None, use_errno=True)
_NR = {"x86_64": (248, 249), "aarch64": (217, 218)}.get(platform.machine())   # add_key, request_key


def _cage_cmd(env_, *extra, cmd):
    return [sys.executable, "-m", "blackwall", "cage", "--proxy-port", str(env_["proxy_port"]),
            "--agent-proxy-port", str(env_["agent_port"]), "--engine", env_["engine"], *extra, "--", *cmd]


# ---------------------------------------------------------------------------------------------
# C1: private /dev
@cage_only
def test_private_dev_has_no_host_devices_or_terminals(env, tmp_path):
    set_scope([env["ips"][0]])
    master, slave = pty.openpty()                      # a "host terminal": its slave lives in the host devpts
    host_slave = os.ttyname(slave)
    try:
        r = out(fs_cage(env, f"""
            import os, json, pty
            res = {{"ls": sorted(os.listdir("/dev"))}}
            def can_open(p):
                try:
                    os.close(os.open(p, os.O_RDWR | os.O_NOCTTY)); return True
                except OSError:
                    return False
            res["host_slave"] = can_open({host_slave!r})
            res["nodes"] = {{p: os.path.lexists(p) for p in ("/dev/uinput", "/dev/snd", "/dev/kvm", "/dev/dri",
                              "/dev/fuse", "/dev/input", "/dev/mem", "/dev/kmsg", "/dev/console")}}
            res["safe"] = {{p: can_open(p) for p in ("/dev/null", "/dev/zero", "/dev/full", "/dev/urandom", "/dev/random")}}
            res["urandom"] = len(open("/dev/urandom", "rb").read(8))
            m, s = pty.openpty()                       # a pty of the cage's OWN devpts instance works
            os.write(m, b"ping\\n")
            res["own_pty"] = os.read(s, 16) in (b"ping\\r\\n", b"ping\\n")
            res["own_pty_name"] = os.ttyname(s)
            res["ptmx"] = os.readlink("/dev/ptmx")
            res["std"] = [os.readlink("/dev/" + n) for n in ("stdin", "stdout", "stderr", "fd")]
            res["shm_writable"] = os.access("/dev/shm", os.W_OK)
            print(json.dumps(res))
        """, tmp_path / "wd"))
    finally:
        os.close(master), os.close(slave)
    assert r["host_slave"] is False
    assert set(r["ls"]) <= {"null", "zero", "full", "random", "urandom", "tty", "pts", "shm", "ptmx", "fd",
                            "stdin", "stdout", "stderr"}, r["ls"]
    assert not any(r["nodes"].values()), r["nodes"]
    assert all(r["safe"].values()), r["safe"]
    assert r["urandom"] == 8 and r["own_pty"] is True
    assert r["ptmx"] == "pts/ptmx" and r["std"] == ["/proc/self/fd/0", "/proc/self/fd/1", "/proc/self/fd/2",
                                                    "/proc/self/fd"]
    assert r["shm_writable"] is True


@cage_only
def test_inherited_stdio_still_works_in_the_cage(env, tmp_path):
    set_scope([env["ips"][0]])
    p = fs_cage(env, "import sys; sys.stderr.write('E\\n'); print('hello-out')", tmp_path / "wd2")
    assert p.returncode == 0 and "hello-out" in p.stdout and "E" in p.stderr


# ---------------------------------------------------------------------------------------------
# C2: IPC namespace and session keyring
@cage_only
def test_host_sysv_shm_and_keyring_are_invisible(env, tmp_path):
    set_scope([env["ips"][0]])
    key = 0x5B570000 + os.getpid() % 0xFFFF
    shmid = _libc.shmget(key, 4096, 0o1666 | 0o600)
    assert shmid != -1
    desc = f"bw-test-{os.getpid()}"
    serial = -1
    if _NR:
        # a key in the caller's session keyring (creates one when the test run has none)
        serial = _libc.syscall(_NR[0], b"user", desc.encode(), b"HOST-KEY-SECRET", 15, -3)
        assert serial != -1
    try:
        r = out(fs_cage(env, f"""
            import ctypes, json, os, platform
            libc = ctypes.CDLL(None, use_errno=True)
            res = {{}}
            res["shm"] = libc.shmget({key}, 0, 0o666)
            res["shm_errno"] = ctypes.get_errno()
            nr = {{"x86_64": 249, "aarch64": 218}}.get(platform.machine())
            if nr:
                res["key"] = libc.syscall(nr, b"user", {desc!r}.encode(), None, -3)
            res["ipcns"] = os.readlink("/proc/self/ns/ipc")
            print(json.dumps(res))
        """, tmp_path / "wd"))
    finally:
        _libc.shmctl(shmid, 0, None)                    # IPC_RMID
        if serial != -1:                                # KEYCTL_UNLINK from the session keyring
            _libc.syscall(_NR[0] + 2, 9, serial, -3)    # keyctl follows add_key, request_key
    assert r["shm"] == -1 and r["shm_errno"] == 2       # ENOENT
    assert r["ipcns"] != os.readlink("/proc/self/ns/ipc")
    if _NR:
        assert r["key"] == -1


# ---------------------------------------------------------------------------------------------
# C3: a command that lives directly in $HOME
@cage_only
def test_command_in_home_does_not_expose_the_real_home(env, tmp_path):
    set_scope([env["ips"][0]])
    home = Path(os.environ["HOME"])
    (home / ".ssh").mkdir(exist_ok=True)
    (home / ".ssh" / "id_test").write_text("FAKE-SSH-KEY")
    agent = home / "agent.sh"
    agent.write_text(f"#!{sys.executable}\nimport os, json\n"
                     "h = os.environ['HOME']\n"
                     "print(json.dumps({'ls': sorted(os.listdir(h)),\n"
                     "  'key': os.path.exists(h + '/.ssh/id_test')}))\n")
    agent.chmod(0o755)
    wd = tmp_path / "wd"
    wd.mkdir()
    p = subprocess.run(_cage_cmd(env, cmd=[str(agent)]), capture_output=True, text=True, timeout=90,
                       cwd=str(wd), env=dict(os.environ, PYTHONPATH=ROOT))
    r = out(p)
    assert r["key"] is False and ".ssh" not in r["ls"]
    assert r["ls"] == ["agent.sh"]                      # the executable itself is bound, nothing else


def test_tool_paths_binds_file_not_home_dir(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    exe = home / "agent"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    got = cage._tool_paths([str(exe)], [], home)
    assert str(exe) in got and str(home) not in got
    sub = home / "bin"
    sub.mkdir()
    (sub / "tool").write_text("#!/bin/sh\n")
    (sub / "tool").chmod(0o755)
    got = cage._tool_paths([str(sub / "tool")], [], home)
    assert str(sub) in got                              # a subdirectory is still bound whole



def test_tool_paths_binds_checkout_mcp_shim_file_only(tmp_path):
    # The MCP config of a source checkout runs <repo>/mcp_server.py; without it the caged agent's
    # Blackwall MCP server dies at start. Only the file is bound, not the repo dir.
    shim = paths.PACKAGE_DIR.parent / "mcp_server.py"
    if not shim.is_file():
        pytest.skip("installed package, no checkout shim")
    got = cage._tool_paths(["/bin/sh"], [], tmp_path)
    assert os.path.realpath(shim) in got
    assert os.path.realpath(paths.PACKAGE_DIR.parent) not in got

# ---------------------------------------------------------------------------------------------
# C4: work dir INSIDE a protected dir
def test_workdir_inside_protected_dirs_refused(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    pkg, venv, data = tmp_path / "pkg", tmp_path / "venv", tmp_path / "data"
    for d in (home / ".ssh", home / "proj", pkg / "web" / "static", venv / "lib", data / "plugins" / "sub",
              data / "ws"):
        d.mkdir(parents=True)
    protect = cage._resolved_dirs(data, pkg, venv)
    for bad in (pkg / "web" / "static", pkg / "web", venv / "lib", data / "plugins" / "sub", data / "ws", pkg):
        with pytest.raises(cage.CageError):
            cage._resolve_workdir(str(bad), home.resolve(), protect)
    assert cage._resolve_workdir(str(home / "proj"), home.resolve(), protect) == (home / "proj").resolve()
    assert capsys.readouterr().err == ""
    cage._resolve_workdir(str(home / ".ssh"), home.resolve(), protect)      # allowed, but loudly
    assert "dot-directory" in capsys.readouterr().err


# ---------------------------------------------------------------------------------------------
# C5: launch agent token and config hidden, BLACKWALL_AGENT_TOKEN scrubbed
@cage_only
def test_launch_agent_token_and_config_hidden(env, tmp_path):
    set_scope([env["ips"][0]])
    ap = security.AGENT_TOKEN_PATH
    existed = ap.exists()
    if not existed:
        ap.write_text("LAUNCH-AGENT-TOKEN")
    try:
        r = out(fs_cage(env, f"""
            import os, json
            def rd(p):
                try:
                    return open(p).read()
                except OSError:
                    return None
            print(json.dumps({{"agent": rd({str(ap)!r}), "cfg": rd({str(config.CONFIG_PATH)!r}),
                              "env": os.environ.get("BLACKWALL_AGENT_TOKEN"),
                              "envfile": os.environ.get("BLACKWALL_AGENT_TOKEN_FILE")}}))
        """, tmp_path / "wd", extra_env={"BLACKWALL_AGENT_TOKEN": "ENV-AGENT-TOKEN"}))
    finally:
        if not existed:
            ap.unlink()
    assert not r["agent"] and not r["cfg"]              # None (unreadable) or "" (masked by /dev/null)
    assert r["env"] is None and r["envfile"] is None


# ---------------------------------------------------------------------------------------------
# C6: environment passthrough, --clean-env, --env-keep
def _plan(**kw):
    return dict({"agent_port": 8081, "engine_port": 8000, "agent_token": "", "share_token": True}, **kw)


def test_child_env_default_passes_through_but_scrubs(monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "ghp_x")
    monkeypatch.setenv("BLACKWALL_AGENT_TOKEN", "a")
    e = cage.child_env(_plan(), "/tmp/x", "/tmp/x/ca")
    assert e["GH_TOKEN"] == "ghp_x" and "BLACKWALL_AGENT_TOKEN" not in e


def test_child_env_clean_and_keep(monkeypatch):
    for k, v in (("GH_TOKEN", "ghp_x"), ("ANTHROPIC_API_KEY", "sk-test"), ("LANG", "C.UTF-8"),
                 ("BLACKWALL_API_TOKEN", "human")):
        monkeypatch.setenv(k, v)
    e = cage.child_env(_plan(clean_env=True), "/tmp/x", "/tmp/x/ca")
    assert "GH_TOKEN" not in e and "ANTHROPIC_API_KEY" not in e and e["LANG"] == "C.UTF-8"
    assert e["HTTPS_PROXY"] == "http://127.0.0.1:8081" and "PATH" in e
    e = cage.child_env(_plan(clean_env=True, env_keep=["ANTHROPIC_API_KEY", "BLACKWALL_API_TOKEN"]),
                       "/tmp/x", "/tmp/x/ca")
    assert e["ANTHROPIC_API_KEY"] == "sk-test" and "GH_TOKEN" not in e
    assert "BLACKWALL_API_TOKEN" not in e               # credentials stay scrubbed even if named


@cage_only
def test_env_keep_cli_inside_the_cage(env, tmp_path):
    set_scope([env["ips"][0]])
    r = out(fs_cage(env, """
        import os, json
        print(json.dumps({k: os.environ.get(k) for k in ("GH_TOKEN", "ANTHROPIC_API_KEY", "HTTPS_PROXY")}))
    """, tmp_path / "wd", "--env-keep", "ANTHROPIC_API_KEY",
        extra_env={"GH_TOKEN": "ghp_x", "ANTHROPIC_API_KEY": "sk-test"}))
    assert r["GH_TOKEN"] is None and r["HTTPS_PROXY"]
    assert r["ANTHROPIC_API_KEY"].startswith("blackwall-cage-")         # the real key stays with the model gate


# ---------------------------------------------------------------------------------------------
# C7: the cage dies with the launcher; stale socket dirs are reaped
@cage_only
def test_cage_dies_when_launcher_is_sigkilled(env, tmp_path):
    set_scope([env["ips"][0]])
    wd = tmp_path / "wd"
    wd.mkdir()
    beat = wd / "beat"
    script = wd / ".beat.py"
    script.write_text("import time, os\nwhile True:\n    open('beat','w').write(str(time.time()))\n"
                      "    time.sleep(0.1)\n")
    p = subprocess.Popen(_cage_cmd(env, cmd=[sys.executable, str(script)]), cwd=str(wd),
                         env=dict(os.environ, PYTHONPATH=ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(200):
            if beat.exists() and beat.read_text():
                break
            time.sleep(0.1)
        assert beat.exists(), "cage never started"
        p.send_signal(signal.SIGKILL)
        p.wait(10)
        time.sleep(1.0)
        t1 = beat.read_text()
        time.sleep(1.0)
        assert beat.read_text() == t1, "the caged command survived its launcher"
    finally:
        p.kill()
        p.wait()


def test_reap_stale_sockdirs(tmp_path):
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    stale = tmp_path / f"bw-cage-{dead.pid}-abc"
    live = tmp_path / f"bw-cage-{os.getpid()}-abc"
    other = tmp_path / "bw-cage-notmine"
    for d in (stale, live, other):
        d.mkdir()
        (d / "agent.sock").write_text("")
    assert cage.reap_stale_sockdirs(str(tmp_path)) == 1
    assert not stale.exists() and live.exists() and other.exists()


# ---------------------------------------------------------------------------------------------
# C8: the command's directory holds (or is) one of Blackwall's sensitive directories
def test_tool_paths_binds_only_the_file_when_its_dir_touches_a_sensitive_dir(tmp_path, monkeypatch):
    """`blackwall cage -- ~/projects/agent.sh` with the data dir at ~/projects/Blackwall bound all of
    ~/projects read-only: project files, agent browser profiles, DB backups readable in the cage."""
    home = tmp_path / "home"
    projects = home / "projects"
    data = projects / "Blackwall"
    (data / "projects").mkdir(parents=True)
    (data / "projects" / "x.bwproj").write_text("secret project")
    for where in (projects, data, data / "projects"):          # contains, is, lies inside the data dir
        exe = where / "agent.sh"
        exe.write_text("#!/bin/sh\n")
        exe.chmod(0o755)
        monkeypatch.setattr(cage, "_sensitive_dirs", lambda ca=None: [data])
        got = cage._tool_paths([str(exe)], [], home)
        assert str(exe) in got and str(where) not in got, (where, got)
        assert not any(cage._within(str(data), g) for g in got if g != str(exe))
    other = home / "bin"
    other.mkdir()
    (other / "tool").write_text("#!/bin/sh\n")
    (other / "tool").chmod(0o755)
    assert str(other) in cage._tool_paths([str(other / "tool")], [], home)     # unrelated dirs as before


def test_cover_dirs_hides_a_sensitive_dir_under_usr_or_etc(tmp_path):
    """A data / config / DB dir under /etc or /usr was skipped (left visible, read-only, in the cage)."""
    home = tmp_path / "home"
    got = cage._cover_dirs(["/etc/blackwall", "/usr/local/share/blackwall", "/srv/bw"], home)
    assert sorted(got) == ["/etc/blackwall", "/srv/bw", "/usr/local/share/blackwall"]
    # the CA certificate's own directory in a system tree (a cert, no key) is still left alone
    assert cage._cover_dirs(["/etc/ssl/certs"], home, keep=["/etc/ssl/certs"]) == []
    with pytest.raises(cage.CageError):
        cage._cover_dirs(["/etc"], home)
