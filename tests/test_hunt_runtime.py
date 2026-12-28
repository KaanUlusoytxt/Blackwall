"""The runtime around the engine: the cage and its relays, the config file, start-up and shutdown, network
settings, agent-token expiry, two instances in one browser, and the parts of a hunt that need no model."""
from __future__ import annotations

import argparse
import errno
import http.server
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
from pathlib import Path

import pytest

from blackwall import cage, cli, config, hunt, launch, netcfg, paths, security
from conftest import _free_port

ROOT = str(paths.SOURCE_ROOT)


# ==== the cage's relay =====================================================================================
def _tcp_server(handler):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv


def _ask(path: str, timeout: float = 5.0) -> bytes:
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    with s:
        s.connect(path)
        s.sendall(b"hi")
        return s.recv(100)


def test_relay_waits_for_a_slow_answer(tmp_path, monkeypatch):
    """The connect timeout must not stay on the socket: it cut every answer slower than 10 s."""
    real = socket.create_connection
    monkeypatch.setattr(cage.socket, "create_connection",
                        lambda addr, timeout=None, **k: real(addr, timeout=min(timeout or 0.3, 0.3), **k))

    def slow(c):
        with c:
            c.recv(100)
            time.sleep(1.0)
            c.sendall(b"late")
    srv = _tcp_server(slow)
    relay = cage.serve_unix_to_tcp(str(tmp_path / "r.sock"), "127.0.0.1", srv.getsockname()[1])
    try:
        assert _ask(str(tmp_path / "r.sock")) == b"late"
    finally:
        relay.close()
        srv.close()


class _Listener:
    """accept() raises the given errors first, then hands out one client, then says it is closed."""

    def __init__(self, *errors: BaseException, client=None) -> None:
        self.todo = [*errors, *([(client, "")] if client else [])]

    def accept(self):
        if not self.todo:
            raise OSError(errno.EBADF, "closed")
        x = self.todo.pop(0)
        if isinstance(x, BaseException):
            raise x
        return x


def test_relay_survives_running_out_of_descriptors():
    a, b = socket.socketpair()
    up, far = socket.socketpair()
    far.sendall(b"answer")
    far.close()
    b.settimeout(5)
    lst = _Listener(OSError(errno.EMFILE, "too many"), OSError(errno.ECONNABORTED, "gone"), client=a)
    t = threading.Thread(target=cage._accept_loop, args=(lst, lambda: up), daemon=True)
    t.start()
    with b:
        assert b.recv(100) == b"answer"
    t.join(5)
    assert not t.is_alive()               # a closed listener still ends the loop


# ==== the cage's engine calls ================================================================================
class _FakeEngine:
    """The three engine endpoints the cage needs, and an open port in the agent proxy's place."""

    def __init__(self) -> None:
        outer = self
        self.seen: list[tuple[str, str]] = []

        class H(http.server.BaseHTTPRequestHandler):
            def _answer(self):
                outer.seen.append((self.path, self.headers.get("X-Blackwall-Token") or ""))
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                body = json.dumps({"scope_enabled": True, "allowed_hosts": ["app.test"], "id": "run-1",
                                   "token": "minted"}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            do_GET = do_POST = do_DELETE = _answer

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def engine():
    e = _FakeEngine()
    yield e
    e.close()


def test_engine_calls_never_go_through_an_environment_proxy(engine, monkeypatch):
    """They carry the HUMAN token."""
    spy = _FakeEngine()
    try:
        for k in ("http_proxy", "HTTP_PROXY", "all_proxy"):
            monkeypatch.setenv(k, spy.url)
        for k in ("no_proxy", "NO_PROXY"):
            monkeypatch.delenv(k, raising=False)
        assert cage.engine_scope(engine.url, "HUMAN")["allowed_hosts"] == ["app.test"]
        assert cage._engine_call(engine.url, "POST", "/api/agent/tokens", "HUMAN", {"label": "x"})["id"] == "run-1"
        assert spy.seen == [] and [t for _, t in engine.seen] == ["HUMAN", "HUMAN"]
    finally:
        spy.close()


@pytest.mark.parametrize("url", ["http://[::1", "nonsense", "http://127.0.0.1:99999", "http://127.0.0.1:x"])
def test_a_bad_engine_url_is_a_refusal(url):
    with pytest.raises(cage.CageError):
        cage.engine_scope(url, "t")
    assert cage.main(["--engine", url, "--", "true"]) == cage.EXIT_REFUSED


# ==== what the cage makes visible =============================================================================
def _exe(path: Path, body: str = "#!/bin/sh\n") -> Path:
    path.write_text(body)
    path.chmod(0o755)
    return path


@pytest.fixture
def tmp_script():
    fd, name = tempfile.mkstemp(prefix="bw-runtime-", suffix=".sh", dir="/tmp")
    os.close(fd)
    yield Path(name)
    os.unlink(name)


def test_a_command_directly_in_tmp_binds_only_its_file(tmp_script, tmp_path):
    _exe(tmp_script)
    home = tmp_path / "home"
    home.mkdir()
    got = cage._tool_paths([str(tmp_script)], [], home, sensitive=[])
    assert str(tmp_script) in got and "/tmp" not in got
    sub = tmp_path / "tools"                              # a directory of its own under /tmp: bound as before
    sub.mkdir()
    assert str(sub) in cage._tool_paths([str(_exe(sub / "t"))], [], home, sensitive=[])


def _plan_args(tmp_path, engine, *extra):
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    return cage.build_parser().parse_args(["--engine", engine.url, "--agent-proxy-port", str(engine.port),
                                           "--workdir", str(work), *extra, "--", "true"])


@pytest.fixture
def plan_env(monkeypatch, tmp_path):
    ca = tmp_path / "ca"
    ca.mkdir()
    (ca / "ca.pem").write_text("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("BLACKWALL_CA_CERT", str(ca / "ca.pem"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setattr(cage, "unshare_available", lambda: None)
    monkeypatch.setattr(cage, "_sensitive_dirs", lambda ca=None: [])


@pytest.mark.parametrize("flag", ["--ro", "--workdir"])
@pytest.mark.parametrize("path", ["/tmp", "/var/tmp", "/dev/shm", "/run", "/var"])
def test_a_scratch_directory_is_refused_as_ro_and_as_work_dir(plan_env, tmp_path, engine, flag, path):
    with pytest.raises(cage.CageError, match="scratch|your home directory or a parent"):
        cage.build_plan(_plan_args(tmp_path, engine, flag, path))
    assert engine.seen == [("/api/scope", security.read_token_file())]


@pytest.mark.parametrize("value", ["nan", "inf"])
def test_a_max_minutes_that_is_no_number_is_a_refusal(value):
    with pytest.raises(cage.CageError):
        cage._token_budget(argparse.Namespace(max_minutes=float(value)))


def test_the_cage_hides_where_a_linked_config_leads(plan_env, tmp_path, engine, monkeypatch):
    """A save replaces that file, and a replaced file sheds a mask on the file itself."""
    monkeypatch.setattr(cage, "_SCRATCH_DIRS", ())             # (pytest's directories lie in /tmp)
    (tmp_path / "work").mkdir()
    (tmp_path / "srv").mkdir()
    for real in (tmp_path / "srv" / "c.json", tmp_path / "work" / "c.json"):
        real.write_text("{}")
    link = tmp_path / "link.json"
    link.symlink_to(tmp_path / "srv" / "c.json")
    monkeypatch.setattr(config, "CONFIG_PATH", link)
    assert str(tmp_path / "srv") in cage.build_plan(_plan_args(tmp_path, engine))["cover_dirs"]
    link.unlink()
    link.symlink_to(tmp_path / "work" / "c.json")
    with pytest.raises(cage.CageError, match="config file"):
        cage.build_plan(_plan_args(tmp_path, engine))
    link.unlink()                                             # the command lies beside the real file: only it is bound
    link.symlink_to(tmp_path / "srv" / "c.json")
    args = _plan_args(tmp_path, engine)
    args.cmd = [str(_exe(tmp_path / "srv" / "agent.sh"))]
    ro = cage.build_plan(args)["ro_paths"]
    assert str(tmp_path / "srv" / "agent.sh") in ro and str(tmp_path / "srv") not in ro
    (tmp_path / "srv" / "tool" / "bin").mkdir(parents=True)
    args.cmd = [str(_exe(tmp_path / "srv" / "tool" / "bin" / "agent"))]      # its own directory holds no config: whole
    (tmp_path / "srv" / "c.json.damaged").write_text("{}")
    plan = cage.build_plan(args)
    assert str(tmp_path / "srv" / "tool" / "bin") in plan["ro_paths"]
    assert {str(tmp_path / "srv" / n) for n in ("c.json", "c.json.damaged")} <= set(plan["hide_files"])


needs_cage = pytest.mark.skipif(cage.unshare_available() is not None or sys.platform != "linux",
                                reason="unprivileged user namespaces unavailable")


@pytest.fixture
def real_cage(engine):
    """Run a command in a real cage against the fake engine; data dir and home lie outside /tmp."""
    base = Path(tempfile.mkdtemp(prefix="bw-runtime-", dir="/var/tmp"))
    for d in ("home", "data", "work"):
        (base / d).mkdir()
    (base / "data" / "ca.pem").write_text("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("BLACKWALL_")}
    env.update(HOME=str(base / "home"), BLACKWALL_DB=str(base / "data" / "blackwall.db"), BLACKWALL_API_TOKEN="human",
               BLACKWALL_CA_CERT=str(base / "data" / "ca.pem"), PYTHONPATH=ROOT)

    def run(*args: str, workdir=None):
        return subprocess.run([sys.executable, "-m", "blackwall", "cage", "--engine", engine.url,
                               "--agent-proxy-port", str(engine.port), "--workdir", str(workdir or base / "work"),
                               *args], env=env, capture_output=True, text=True, timeout=60)
    run.base = base
    yield run
    shutil.rmtree(base, ignore_errors=True)


@needs_cage
def test_host_tmp_stays_hidden_from_a_command_that_lives_in_it(real_cage, tmp_script):
    d = Path(tempfile.mkdtemp(prefix="bw-runtime-", dir="/tmp"))
    try:
        (d / "host").write_text("HOSTSECRET")
        _exe(tmp_script, f"#!/bin/sh\necho ran\ncat {d}/host\necho x > {d}/planted\necho $(ls /tmp)\n")
        r = real_cage("--", str(tmp_script))
        assert r.returncode == 0 and "ran" in r.stdout, r.stderr
        assert "HOSTSECRET" not in r.stdout and not (d / "planted").exists()
        assert d.name not in r.stdout and tmp_script.name in r.stdout
    finally:
        shutil.rmtree(d)


@needs_cage
def test_home_from_copies_what_a_linked_entry_points_to(real_cage):
    home = real_cage.base / "home"
    dots = home / "dotfiles"
    (dots / "claude").mkdir(parents=True)
    (dots / "claude" / "settings.json").write_text("SETTINGS")
    (home / ".claude").symlink_to(dots / "claude")                      # inside the home, absolute
    outside = real_cage.base / "elsewhere"
    outside.mkdir()
    (outside / "gitconfig").write_text("GITCONF")
    (home / ".gitconfig").symlink_to(outside / "gitconfig")
    (real_cage.base / "data" / "secret").write_text("DATADIR")
    (home / ".claude.json").symlink_to(real_cage.base / "data" / "secret")      # Blackwall's own data: never
    r = real_cage("--home-from", str(home), "--", "sh", "-c",
                  "cat ~/.claude/settings.json ~/.gitconfig ~/.claude.json; touch ~/.claude/new && echo WRITABLE")
    assert "SETTINGS" in r.stdout and "GITCONF" in r.stdout and "WRITABLE" in r.stdout, r.stderr
    assert "DATADIR" not in r.stdout and ".claude.json" in r.stderr
    assert not (dots / "claude" / "new").exists()                        # a copy, not the original


@needs_cage
def test_a_work_dir_below_run_works(real_cage):
    run = f"/run/user/{os.getuid()}"
    if not os.access(run, os.W_OK):
        pytest.skip("no writable directory below /run")
    work = Path(tempfile.mkdtemp(prefix="bw-runtime-", dir=run))
    try:
        r = real_cage("--", "sh", "-c", f"pwd; echo out > made; ls {run}; touch {run}/x", workdir=work)
        assert r.returncode in (0, 1), r.stderr
        assert (work / "made").read_text() == "out\n"
        assert r.stdout.split() == [str(work), work.name]                 # nothing else of the host's /run
        assert not os.path.exists(f"{run}/x")
        assert real_cage("--", "true", workdir=run).returncode == cage.EXIT_REFUSED     # ssh-agent, dbus, ...
    finally:
        shutil.rmtree(work)


@needs_cage
def test_the_cage_ends_at_its_deadline(engine, plan_env, tmp_path, monkeypatch):
    monkeypatch.setattr(cage, "KILL_GRACE_S", 0.5)
    args = _plan_args(tmp_path, engine)
    args.cmd = ["sh", "-c", "trap '' TERM; sleep 60 & wait; sleep 60"]
    args.deadline_s = 1.5
    t0 = time.monotonic()
    assert cage.launch(args) != 0
    assert time.monotonic() - t0 < 20


# ==== hunt: what comes from the caged side ===================================================================
def test_check_target_refuses_a_broken_url():
    with pytest.raises(cage.CageError):
        hunt.check_target("http://[::1", {"scope_enabled": True, "allowed_hosts": ["x.test"]})


@pytest.mark.parametrize("raw", ["[" * 500_000, '{"cost_usd": 1' + "0" * 400 + "}", '{"error": "a\\ud800b"}',
                                 '{"usage": ' + '{"a":' * 3000 + "1" + "}" * 3001],
                         ids=["deep", "huge-int", "surrogate", "deep-usage"])
def test_finish_survives_a_malformed_result(tmp_path, raw):
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "result.json").write_text(raw)
    run = hunt.finish({"target": "x"}, tmp_path, 1, {})
    disk = json.loads((tmp_path / "run.json").read_text("utf-8"))
    assert run["stop_reason"] == disk["stop_reason"] == "error"


def test_hunt_gives_the_cage_a_deadline_above_the_agents_own(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    monkeypatch.setattr(cage, "engine_scope", lambda e, t: {"scope_enabled": True, "allowed_hosts": ["x.test"]})
    monkeypatch.setattr(cage, "refuse_protected_path", lambda p: None)
    monkeypatch.setattr(cage, "launch", lambda a, status, signalled=None: seen.update(d=a.deadline_s) or 0)
    hunt.main(["http://x.test/", "--max-minutes", "2", "--out", str(tmp_path / "r")])
    assert 120 < seen["d"] < 600


# ==== hunt agent: the transcript ============================================================================
def test_redactor_is_linear_on_backslashes_and_still_redacts():
    from blackwall import hunt_agent as ha
    code = ("from blackwall.hunt_agent import Redactor\n"
            "Redactor().text('{\\\\\"token\\\\\":\\\\\"' + chr(92) * 60000 + 'x\"')\n"
            "for s in ('\\nkey-', '\"key-', '?token'): Redactor().text(s[0] + s[1:] * 50000)\n"
            "Redactor().text('{\"' + 'key-' * 50000 + '\": 1}')")
    subprocess.run([sys.executable, "-c", code], env=dict(os.environ, PYTHONPATH=ROOT), timeout=20, check=True)
    r = ha.Redactor()
    for v in (r"hunter2", r"ab\\/cd", r"a\\\\b", r"a\\nb"):
        assert r.text(r'x {\"password\": \"' + v + r'\"} y') == r'x {\"password\": \"[redacted]\"} y'


def _hunt(tmp_path, monkeypatch, body: str):
    pytest.importorskip("claude_agent_sdk")
    from claude_agent_sdk import ResultMessage, ToolResultBlock, UserMessage
    from blackwall import hunt_agent as ha
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-api03-SECRETKEYVALUE1234567890")
    monkeypatch.delenv("BLACKWALL_TOKEN_FILE", raising=False)

    async def q(*, prompt, options):
        yield UserMessage(content=[ToolResultBlock(tool_use_id="1", content=body)])
        yield ResultMessage(subtype="success", duration_ms=1, duration_api_ms=1, is_error=False, num_turns=7,
                            session_id="s", total_cost_usd=0.1, usage={})
    finding = {"id": 1, "status": "candidate", "title": "t \ud83d", "vuln_class": "x", "url": "http://x.test/",
               "flow_ids": [1], "evidence": "e \ud83d", "confidence": "low"}
    a = types.SimpleNamespace(target="http://x.test/", model="m", max_turns=5, out=str(tmp_path / "out"))
    ha.run(a, query_fn=q, fetch_fn=lambda: [finding])
    out = tmp_path / "out"
    assert json.loads((out / "findings.json").read_text("utf-8"))[0]["title"].startswith("t ")
    assert (out / "report.md").read_text("utf-8")
    lines = [json.loads(x) for x in (out / "transcript.jsonl").read_text("utf-8").splitlines()]
    return json.loads((out / "result.json").read_text()), lines


@pytest.mark.parametrize("body", ['{"name":"abc\\ud83d","token":"SECRETVALUE"}',
                                  '{"token":"SECRETVALUE","a":' + "[" * 200_000],
                         ids=["surrogate", "deep"])
def test_an_odd_response_does_not_end_the_hunt(tmp_path, monkeypatch, body):
    result, lines = _hunt(tmp_path, monkeypatch, body)
    assert result["cost_usd"] == 0.1 and "Error:" not in (result["error"] or "")      # it reached the last message
    assert len(lines) == 2 and "SECRETVALUE" not in json.dumps(lines)


# ==== the config file ========================================================================================
@pytest.fixture
def cfg(tmp_path, monkeypatch):
    p = tmp_path / "cfg" / "blackwall_config.json"
    p.parent.mkdir()
    monkeypatch.setattr(config, "CONFIG_PATH", p)
    monkeypatch.setattr(config, "_cache", dict.fromkeys(config._cache))
    monkeypatch.delenv("BLACKWALL_ALLOWED_HOSTS", raising=False)
    return p


def _forget(monkeypatch):
    """A process that starts now: nothing cached."""
    monkeypatch.setattr(config, "_cache", dict.fromkeys(config._cache))


SCOPED = {"scope_enabled": True, "allowed_hosts": ["in.test"], "excluded_hosts": ["no.in.test"]}


@pytest.mark.parametrize("junk", ["", '{"scope_enabled": true, "allowed_', "[]", "null", '{"allowed_hosts": 5}', "\udcff"])
def test_an_unreadable_config_never_opens_the_scope(cfg, monkeypatch, junk, caplog):
    config.save(SCOPED)
    cfg.write_bytes(junk.encode("utf-8", "surrogateescape"))
    assert config.load()["allowed_hosts"] == ["in.test"]                   # a running process keeps the last good one
    assert not config.host_in_scope("evil.test") and config.host_in_scope("in.test")
    _forget(monkeypatch)                                                   # a fresh one has none: nothing is in scope
    for h in ("evil.test", "in.test", "127.0.0.1"):
        assert not config.host_in_scope(h) and not config.host_in_strict_scope(h)
        assert not config.cage_tunnel_allowed(h)
    assert "could not be read" in config.out_of_scope_note("in.test")
    assert "blackwall_config.json" in caplog.text
    config.save(SCOPED)                                                    # saving settings repairs it
    assert config.host_in_scope("in.test") and json.loads(cfg.read_text())["allowed_hosts"] == ["in.test"]


def test_the_first_save_after_a_damaged_config_keeps_the_old_file(cfg, monkeypatch, caplog):
    damaged = '{"allowed_hosts": ["keep.test"], "network": {"upstream_auth": "u:p"},}'
    cfg.write_text(damaged)
    with pytest.raises(config.NotSaved):
        config.update(lambda d: dict(d, match_replace=[]))                 # a setting that has nothing to do with it
    assert cfg.read_text() == damaged
    assert not config.host_in_scope("keep.test")
    config.update(lambda d: dict(d, allowed_hosts=[config.UNREADABLE_HOST, "in.test"]))      # added below the marker
    copy = cfg.with_name(cfg.name + ".damaged")
    assert copy.read_text() == damaged and stat.S_IMODE(copy.stat().st_mode) == 0o600
    assert config.load()["allowed_hosts"] == ["in.test"] and config.out_of_scope_note("other.test") == ""
    assert not config.host_in_scope("other.test") and config.host_in_scope("in.test")
    assert config.load()["cage_allow_hosts"] == []                         # the default: no tunnel
    config.update(lambda d: dict(d, match_replace=[]))
    assert copy.read_text() == damaged                                     # a later save leaves the copy alone


def test_an_unreadable_config_permission_is_not_a_missing_file(cfg, monkeypatch):
    config.save(SCOPED)
    _forget(monkeypatch)
    real = Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **k: (_ for _ in ()).throw(PermissionError(13, "no"))
                        if self == cfg else real(self, *a, **k))
    assert not config.host_in_scope("evil.test")


def test_a_failed_save_leaves_the_old_file(cfg):
    config.save(SCOPED)
    before = cfg.read_bytes()
    code = ("import resource,signal,sys; from blackwall import config\n"
            "signal.signal(signal.SIGXFSZ, signal.SIG_IGN); resource.setrlimit(resource.RLIMIT_FSIZE, (100, 100))\n"
            "try: config.save(dict(config.load(), allowed_hosts=['other.test']))\n"
            "except OSError: sys.exit(7)")
    r = subprocess.run([sys.executable, "-B", "-c", code], timeout=60,
                       env=dict(os.environ, BLACKWALL_CONFIG=str(cfg), PYTHONPATH=ROOT))
    assert r.returncode == 7 and cfg.read_bytes() == before
    assert [p.name for p in cfg.parent.iterdir()] == [cfg.name]            # no temp file left behind


def test_saves_and_reads_never_meet_half_a_file(cfg):
    """A reader in another process, as the proxy is."""
    config.save(SCOPED)
    code = ("import sys,time; from blackwall import config\nprint('up', flush=True)\nn=0; end=time.time()+2.5\n"
            "import json,pathlib\nwhile time.time()<end:\n"
            "    json.loads(config.CONFIG_PATH.read_text('utf-8')); n+=config.host_in_scope('evil.test')\nprint(n)")
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True,
                         env=dict(os.environ, BLACKWALL_CONFIG=str(cfg), PYTHONPATH=ROOT))
    assert p.stdout.readline() == "up\n"

    def saver(i):
        while p.poll() is None:
            config.save(dict(SCOPED, excluded_hosts=[f"h{i}.in.test"] * (i + 1)))
    ts = [threading.Thread(target=saver, args=(i,)) for i in range(3)]
    for t in ts:
        t.start()
    out, _ = p.communicate(timeout=30)
    for t in ts:
        t.join()
    assert p.returncode == 0 and out.strip() == "0"


def test_save_keeps_a_symlink_and_the_file_mode(cfg):
    real = cfg.parent.parent / "real.json"
    real.write_text("{}")
    real.chmod(0o600)
    cfg.symlink_to(real)
    config.save(SCOPED)
    assert cfg.is_symlink() and json.loads(real.read_text())["allowed_hosts"] == ["in.test"]
    assert stat.S_IMODE(real.stat().st_mode) == 0o600


def test_save_works_where_the_file_cannot_be_replaced(cfg, monkeypatch):
    """A config file bind-mounted on its own into a container: rename answers EBUSY."""
    config.save(SCOPED)

    def busy(*a, **k):
        raise OSError(errno.EBUSY, "busy")
    monkeypatch.setattr(config.os, "replace", busy)
    config.save(dict(SCOPED, allowed_hosts=["two.test"]))
    assert json.loads(cfg.read_text())["allowed_hosts"] == ["two.test"]
    assert [p.name for p in cfg.parent.iterdir()] == [cfg.name]


def test_update_keeps_changes_made_at_the_same_time(cfg):
    config.save(SCOPED)

    def add(i):
        def change(d):
            hosts = d["allowed_hosts"]
            time.sleep(0.005)
            return dict(d, allowed_hosts=[*hosts, f"h{i}.test"])
        config.update(change)
    ts = [threading.Thread(target=add, args=(i,)) for i in range(12)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert set(config.load()["allowed_hosts"]) == {"in.test", *(f"h{i}.test" for i in range(12))}


# ==== start-up ===============================================================================================
@pytest.fixture
def cli_env(monkeypatch, tmp_path):
    for k in ("BLACKWALL_DB", "BLACKWALL_CONFIG", "BLACKWALL_HOME", "BLACKWALL_TOKEN_FILE", "BLACKWALL_AGENT_TOKEN_FILE",
              "BLACKWALL_PLUGINS", "PROXY_PORT", "WEB_PORT", "AGENT_PROXY_PORT", "BLACKWALL_LISTEN_HOST"):
        monkeypatch.setenv(k, "x")          # restored at teardown: configure_env writes them
        monkeypatch.delenv(k)
    monkeypatch.setenv("BLACKWALL_DB", str(tmp_path / "bw.db"))
    monkeypatch.chdir(tmp_path)


def test_relative_path_variables_are_made_absolute(cli_env, monkeypatch, tmp_path):
    """The proxy child runs in another directory: a relative path named another file there."""
    monkeypatch.setenv("BLACKWALL_CONFIG", "my.json")
    monkeypatch.setenv("BLACKWALL_DB", "sub/run1.db")
    monkeypatch.setenv("BLACKWALL_PLUGINS", "~/plug")
    cli.configure_env(cli.build_parser().parse_args([]))
    assert os.environ["BLACKWALL_CONFIG"] == str(tmp_path / "my.json")
    assert os.environ["BLACKWALL_DB"] == str(tmp_path / "sub" / "run1.db")
    assert os.environ["BLACKWALL_PLUGINS"] == os.path.expanduser("~/plug")
    assert "BLACKWALL_TOKEN_FILE" not in os.environ


@pytest.mark.parametrize("argv", [["--web-port", "8080"], ["--proxy-port", "65535"], ["--web-port", "0"],
                                  ["--web-port", "70000"], ["--proxy-port", "-1"], ["--agent-proxy-port", "8000"],
                                  ["--listen-host", "::1"], ["--listen-host", "::"]])
def test_bad_ports_and_listen_hosts_are_refused_with_a_message(cli_env, argv):
    with pytest.raises(SystemExit) as e:
        cli.configure_env(cli.build_parser().parse_args(argv))
    assert isinstance(e.value.code, str) and ("port" in e.value.code or "IPv6" in e.value.code)


def _start(folder: Path, *pre: str):
    ports = _free_port(), _free_port(), _free_port()
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("BLACKWALL_") and k not in ("WEB_PORT", "PROXY_PORT", "AGENT_PROXY_PORT")}
    env.update(HOME=str(folder), PYTHONPATH=ROOT)
    p = subprocess.Popen([*pre, sys.executable, "-m", "blackwall", "--headless", "--db", str(folder / "bw.db"),
                          "--web-port", str(ports[0]), "--proxy-port", str(ports[1]), "--agent-proxy-port", str(ports[2])],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=folder)
    return p, ports


def _proxy_child(pid: int) -> int:
    """The proxy process, as soon as it runs mitmdump's start code."""
    end = time.time() + 40
    while time.time() < end:
        for c in cage._child_pids(pid):
            if b"--listen-port" in Path(f"/proc/{c}/cmdline").read_bytes():
                return c
        time.sleep(0.01)
    raise AssertionError("no proxy child")


def _gone(pid: int, timeout: float = 15.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z":
                return True
        except OSError:
            return True
        time.sleep(0.05)
    return False


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")
@pytest.mark.parametrize("sig,ready", [(signal.SIGHUP, True), (signal.SIGKILL, True), (signal.SIGINT, False),
                                       (signal.SIGTERM, False), (signal.SIGHUP, False)])
def test_no_proxy_is_left_behind(tmp_path, sig, ready):
    p, (web, proxy, _agent) = _start(tmp_path)
    child = 0
    try:
        child = _proxy_child(p.pid)
        if ready:
            assert launch.wait_port("127.0.0.1", web, 40) and launch.wait_port("127.0.0.1", proxy, 40)
        t0 = time.monotonic()
        p.send_signal(sig)
        p.communicate(timeout=30)
        assert _gone(child) and not launch.port_open("127.0.0.1", proxy)
        assert p.returncode == (-sig if sig == signal.SIGKILL else 0) and time.monotonic() - t0 < 15
    finally:
        p.kill()
        if child and not _gone(child, 0.1):
            os.kill(child, signal.SIGKILL)


def test_the_proxy_starts_with_a_damaged_config_and_refuses_everything(tmp_path, monkeypatch):
    """mitmproxy ends the process when an error is logged while it starts."""
    (tmp_path / "c.json").write_text('{"a":1,}')
    for k, v in {"HOME": tmp_path, "BLACKWALL_CONFIG": tmp_path / "c.json", "BLACKWALL_DB": tmp_path / "bw.db"}.items():
        monkeypatch.setenv(k, str(v))
    port = _free_port()
    p = launch.start_proxy(port, agent_port=_free_port())
    try:
        end = time.time() + 40
        while not cage._port_open("127.0.0.1", port):
            assert p.poll() is None and time.time() < end, "the proxy did not start"
            time.sleep(0.05)
        time.sleep(1)
        assert p.poll() is None
        for host in ("in.test", "127.0.0.1:9"):
            with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
                s.sendall(f"GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                assert b" 403 " in s.recv(4096).split(b"\r\n")[0]
    finally:
        launch.stop_proxy(p)


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")
def test_nohup_still_works(tmp_path):
    p, (web, *_rest) = _start(tmp_path, "sh", "-c", 'trap "" HUP; exec "$@"', "sh")
    try:
        assert launch.wait_port("127.0.0.1", web, 40)
        p.send_signal(signal.SIGHUP)
        time.sleep(1.5)
        assert p.poll() is None and launch.port_open("127.0.0.1", web)
    finally:
        p.terminate()
        p.communicate(timeout=30)


# ==== network settings =======================================================================================
def test_a_broken_passthrough_pattern_does_not_block_the_other_settings(caplog):
    for bad in ("(foo", "(a){99999999999}"):
        with pytest.raises(ValueError, match="pass-through"):
            netcfg.normalize_settings({"passthrough": ["ok.test", bad]}, strict=True)
        s = netcfg.normalize_settings({"upstream": "http://10.0.0.1:3128", "passthrough": ["ok.test", bad]})
        assert s["passthrough"] == ["ok.test"] and bad in caplog.text
        assert netcfg.mitm_options(s, 8081)["mode"][0] == "upstream:http://10.0.0.1:3128"
    assert netcfg.normalize_settings({"passthrough": [r"^a\.test:443$", "*.b.test"]}, strict=True)["passthrough"]


@pytest.mark.parametrize("upstream", ["", "http://10.0.0.1:3128"])
def test_apply_env_leaves_no_all_proxy(monkeypatch, upstream):
    names = [f(k) for k in ("http_proxy", "https_proxy", "all_proxy") for f in (str.lower, str.upper)]
    for k in (*names, "no_proxy", "NO_PROXY"):
        monkeypatch.setenv(k, "socks5://127.0.0.1:1080")
    netcfg.apply_env(netcfg.normalize_settings({"upstream": upstream}))
    left = {os.environ[k] for k in names if k in os.environ}
    assert left == ({upstream} if upstream else set())


# ==== agent tokens ===========================================================================================
def test_an_expired_token_ends_without_any_request(monkeypatch):
    from blackwall.web import app as appmod
    import asyncio
    ended = []
    monkeypatch.setattr(security, "_token_ended", [ended.append])
    monkeypatch.setattr(security, "_minted", {})
    tid = security.mint_agent_token("x")["id"]
    live = security.mint_agent_token("y")["id"]
    for v in security._minted.values():
        if v["id"] == tid:
            v["last_used"] -= security.MINT_IDLE_TTL + 1

    async def stop(_s):
        raise asyncio.CancelledError
    monkeypatch.setattr(appmod.asyncio, "sleep", stop)
    monkeypatch.setattr(appmod, "_plain_batch", lambda: 0)
    monkeypatch.setattr(appmod, "_passive_batch", lambda: 0)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(appmod._passive_loop())
    assert ended == [tid] and [v["id"] for v in security._minted.values()] == [live]


# ==== two instances, one browser ==============================================================================
def test_two_instances_share_a_browser(monkeypatch):
    """Cookies do not know ports: both instances see the one ``bw_token`` cookie of 127.0.0.1."""
    from fastapi.testclient import TestClient
    from blackwall.web import app as appmod
    c = TestClient(appmod.app, base_url="http://127.0.0.1")

    def get(tok, port, path):
        monkeypatch.setattr(security, "_token", tok)
        return c.get(f"http://127.0.0.1:{port}{path}", follow_redirects=False)

    def login(tok, port):
        assert get(tok, port, security.login_url("")).status_code == 303
    login("A" * 43, 8000)
    assert get("B" * 43, 8001, "/api/scope").status_code == 401
    login("B" * 43, 8001)
    login("B" * 43, 8001)                                         # twice: its token is held once
    assert len(c.cookies) == 1 and c.cookies["bw_token"].count("B" * 43) == 1      # one name: the proxy strips it
    for i in range(20):                                           # restarts of the second one: always the same place
        login(f"{i:043d}", 8001)
    for tok, port in (("A" * 43, 8000), (f"{19:043d}", 8001)):
        assert get(tok, port, "/").status_code == 200 and get(tok, port, "/api/scope").status_code == 200
    for tok in ("B" * 43, "C" * 43):
        assert get(tok, 8001, "/").status_code == 401 and get(tok, 8001, "/api/scope").status_code == 401
    for i in range(20):
        login(f"{i:043d}", 9000 + i)
    assert len(c.cookies["bw_token"]) < 500


def test_an_api_token_of_any_shape_still_logs_in(monkeypatch):
    for tok in ("a|b", "with space;", "x" * 300):
        monkeypatch.setattr(security, "_token", tok)
        assert security.cookie_token_ok(security.login_cookie("A" * 43))


def test_ui_cookie_token_checks():
    good = security.token()
    assert security.cookie_token_ok(good)
    for bad in ("", "|", "x|y", good[:-1], good + "x", "x" + good):
        assert not security.cookie_token_ok(bad)
