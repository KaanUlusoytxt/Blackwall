"""Second bug hunt of 2026-12-24, group "cage": the cage, the hunt launcher and its agent, the model gate and the
benchmark runner. Fake commands in real namespaces, a fake engine, a fake model API; never a real login."""
from __future__ import annotations

import asyncio
import json
import os
import select
import signal
import socket
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from blackwall import agentpolicy, cage, cage_model, hunt
from blackwall import model_gate as mg
from test_agent_containment import lab  # noqa: F401
from test_bench_xbow_run import _runner, r as bench
from test_hunt import _get, _mint, _result, hunt_env  # noqa: F401
from test_hunt_runtime import ROOT, _plan_args, engine, needs_cage, plan_env, real_cage  # noqa: F401
from test_model_gate import GOOD, Proxy, api, ask, cert, dial, gate, message, server_ctx, tls_api, wait_for  # noqa: F401


# ==== the cage, with real namespaces ========================================================================
@pytest.fixture
def cage_proc(real_cage, engine):
    """Start a cage and talk to it: ``cage_proc(cmd..., opts=[...], patch="python run in the launcher first")``."""
    procs = []

    def start(*cmd: str, opts=(), patch: str = "", args: str = "", cwd=None, extra_env=None, **kw):
        base = real_cage.base
        env = {k: v for k, v in os.environ.items() if not k.startswith("BLACKWALL_")}
        env.update(HOME=str(base / "home"), BLACKWALL_DB=str(base / "data" / "blackwall.db"), BLACKWALL_API_TOKEN="human",
                   BLACKWALL_CA_CERT=str(base / "data" / "ca.pem"), PYTHONPATH=ROOT, **(extra_env or {}))
        if cwd:
            env["PWD"] = str(cwd)
        code = textwrap.dedent(f"""
            import sys
            from blackwall import cage
            {patch}
            a = cage.build_parser().parse_args(sys.argv[1:])
            a.cmd = a.cmd[1:]
            {args}
            sys.exit(cage.launch(a))
        """)
        p = subprocess.Popen([sys.executable, "-c", code, "--engine", engine.url, "--agent-proxy-port", str(engine.port),
                              *(() if "--workdir" in opts else ("--workdir", str(base / "work"))), *opts, "--", *cmd],
                             env=env, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             bufsize=0, start_new_session=True, **kw)
        procs.append(p)
        return p
    yield start
    for p in procs:
        if p.poll() is None:
            p.kill()
        p.wait(30)
        for f in (p.stdin, p.stdout, p.stderr):
            f.close()


def until(f, text: str, seconds: float = 30) -> str:
    """Read ``f`` (unbuffered) until ``text`` is there or it ends."""
    got, end = b"", time.monotonic() + seconds
    while text.encode() not in got and (left := end - time.monotonic()) > 0:
        if select.select([f], [], [], left)[0]:
            data = os.read(f.fileno(), 65536)
            if not data:
                break
            got += data
    assert text in got.decode(), got.decode()
    return got.decode()


# A program that goes on after Ctrl+C, like a REPL, and echoes what it is told.
# (os.write, here and below: a signal in the middle of a print, whose handler prints, is a RuntimeError)
REPL = """
import os, signal, sys
say = lambda text: os.write(1, (text + chr(10)).encode())
signal.signal(signal.SIGINT, lambda *a: say("INT"))
say("ready")
for line in sys.stdin:
    say("echo " + line.strip())
"""


@needs_cage
def test_ctrl_c_in_a_repl_does_not_end_the_cage(cage_proc):
    """cage-1: the cage was killed a few seconds after any Ctrl+C."""
    p = cage_proc(sys.executable, "-c", REPL, patch="cage.KILL_GRACE_S = 0.05")
    until(p.stdout, "ready")
    p.send_signal(signal.SIGINT)
    until(p.stdout, "INT")
    time.sleep(0.3)             # (only the broken version needs it, to run into its timer)
    p.stdin.write(b"hello\n")
    until(p.stdout, "echo hello")
    p.stdin.close()
    assert p.wait(30) == 0


@needs_cage
def test_ctrl_c_three_times_ends_the_cage_and_says_so(cage_proc):
    stubborn = "import signal\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n" + REPL
    p = cage_proc(sys.executable, "-c", stubborn, patch="cage.KILL_GRACE_S = 0.05; cage.INT_AGAIN_S = 1000")
    until(p.stdout, "ready")
    p.send_signal(signal.SIGINT)
    until(p.stdout, "INT")
    p.send_signal(signal.SIGINT)
    until(p.stderr, "Ctrl+C once more ends the cage")
    p.send_signal(signal.SIGINT)
    until(p.stderr, "the cage is killed")
    assert p.wait(30) != 0


# Counts what it gets, and ends by itself on the second Ctrl+C (or, with "3" as its argument, only on SIGTERM).
COUNTS = """
import os, select, signal, sys
got = []
say = lambda text: os.write(1, (text + chr(10)).encode())
def press(*a):
    got.append(1)
    say(f"INT {len(got)}")
    if len(got) == 2 and sys.argv[1:] != ["3"]:
        os._exit(5)
def term(*a):
    say("TERM")
    os._exit(6)
signal.signal(signal.SIGINT, press)
signal.signal(signal.SIGTERM, term)
say("ready")
while True:     # (not a blocking read: Python acts on a signal that comes just before one only when the read is over)
    if select.select([0], [], [], 0.05)[0]:
        data = os.read(0, 4096).decode()
        if not data:
            break
        for line in data.splitlines():
            say(f"echo {line.strip()} {len(got)}")
"""


@needs_cage
def test_a_quick_second_ctrl_c_reaches_the_command(cage_proc):
    """The helper passed the same signal on once a second: a program that ends on the second press did not end."""
    p = cage_proc(sys.executable, "-c", COUNTS)
    until(p.stdout, "ready")
    p.send_signal(signal.SIGINT)
    until(p.stdout, "INT 1")
    p.send_signal(signal.SIGINT)
    until(p.stdout, "INT 2")
    assert p.wait(30) == 5


@pytest.mark.parametrize("when", ["before", "after"])
def test_a_ctrl_c_while_the_command_starts_reaches_it(when):
    """The command ran before the helper had its handlers: a press in between ended the helper, and with it the cage."""
    code = textwrap.dedent("""
        import os, signal, subprocess, sys
        from blackwall import cage
        real, when = subprocess.Popen, sys.argv[1]
        def press():
            os.kill(os.getpid(), signal.SIGINT)
            os.kill(os.getpid(), cage.INT_RELAY)
        def popen(*a, **k):
            if when == "before":
                press()
            p = real(*a, stdout=subprocess.PIPE, **k)
            p.stdout.readline()          # it is ready
            if when == "after":
                press()
            return p
        subprocess.Popen = popen
        command = "import signal, sys, time; signal.signal(signal.SIGINT, lambda *a: sys.exit(7)); print(1, flush=True); time.sleep(20)"
        print(cage._run_as_init([sys.executable, "-c", command], dict(os.environ), "/", True, False))
    """)
    out = subprocess.run([sys.executable, "-c", code, when], env={**os.environ, "PYTHONPATH": ROOT}, capture_output=True, text=True, timeout=60)
    assert out.stdout == "7\n", out.stderr


def test_a_ctrl_c_that_another_thread_gets_reaches_the_command():
    """The helper slept in waitpid: a signal the kernel gave to one of its other threads waited for the next one."""
    code = textwrap.dedent("""
        import os, signal, sys, threading, time
        from blackwall import cage
        def press():
            time.sleep(1.5)
            signal.pthread_kill(threading.get_ident(), cage.INT_RELAY)
            time.sleep(60)
        threading.Thread(target=press, daemon=True).start()
        command = "import signal, sys, time; signal.signal(signal.SIGINT, lambda *a: sys.exit(7)); time.sleep(20)"
        print(cage._run_as_init([sys.executable, "-c", command], dict(os.environ), "/", True, False), flush=True)
        os._exit(0)
    """)
    out = subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONPATH": ROOT}, capture_output=True, text=True, timeout=60)
    assert out.stdout == "7\n", out.stderr


@needs_cage
def test_the_third_ctrl_c_asks_the_command_to_end(cage_proc):
    """It was killed for not ending, but had only seen the first press."""
    p = cage_proc(sys.executable, "-c", COUNTS, "3", patch="cage.KILL_GRACE_S = 1000; cage.INT_AGAIN_S = 1000")
    until(p.stdout, "ready")
    for seen in ("INT 1", "INT 2", "TERM"):
        p.send_signal(signal.SIGINT)
        until(p.stdout, seen)
    assert p.wait(30) == 6


@needs_cage
def test_one_ctrl_c_in_a_terminal_is_one_signal(cage_proc):
    """A terminal sends it to the launcher and to the helper."""
    p = cage_proc(sys.executable, "-c", COUNTS)
    until(p.stdout, "ready")
    os.killpg(p.pid, signal.SIGINT)
    until(p.stdout, "INT 1")
    time.sleep(0.2)             # (only a broken version needs it, to deliver the second one)
    p.stdin.write(b"hello\n")
    until(p.stdout, "echo hello 1")


SAVES = 'trap "echo saved > got; exit 3" HUP; echo ready; while :; do sleep 0.05; done'


@needs_cage
@pytest.mark.parametrize("whole_group", [False, True], ids=["launcher", "terminal"])
def test_a_closed_terminal_lets_the_command_wrap_up(cage_proc, real_cage, whole_group):
    """cage-2: SIGHUP ended ``unshare``, and the kernel then killed the command. A terminal that closes sends it to
    the whole foreground group."""
    p = cage_proc("bash", "-c", SAVES)
    until(p.stdout, "ready")
    os.killpg(p.pid, signal.SIGHUP) if whole_group else p.send_signal(signal.SIGHUP)
    assert p.wait(30) == 3
    assert (real_cage.base / "work" / "got").read_text() == "saved\n"


@needs_cage
def test_nohup_holds_for_the_cage_too(cage_proc):
    p = cage_proc("sh", "-c", "echo ready; read x; echo got $x", preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_IGN))
    until(p.stdout, "ready")
    os.killpg(p.pid, signal.SIGHUP)
    p.stdin.write(b"it\n")
    until(p.stdout, "got it")
    assert p.wait(30) == 0


@needs_cage
def test_a_command_with_its_own_grace_ends_at_the_first_ctrl_c(cage_proc):
    """hunt-1: the launcher's 5 s were over before the agent could write its report."""
    slow = ('import os, signal, sys, time\n'
            'def bye(*a): time.sleep(0.3); os.write(1, b"report"); os._exit(4)\n'
            'signal.signal(signal.SIGINT, bye); os.write(1, b"ready")\n'
            'while True: time.sleep(0.05)')
    p = cage_proc(sys.executable, "-c", slow, patch="cage.KILL_GRACE_S = 0.01", args="a.kill_grace_s = 60")
    until(p.stdout, "ready")
    p.send_signal(signal.SIGINT)
    until(p.stdout, "report")
    assert p.wait(30) == 4


@needs_cage
def test_a_second_ctrl_c_kills_a_command_with_its_own_grace(cage_proc):
    p = cage_proc("sh", "-c", 'trap "" INT; echo ready; while :; do sleep 0.05; done',
                  patch="cage.SAME_PRESS_S = 0", args="a.kill_grace_s = 1000")
    until(p.stdout, "ready")
    p.send_signal(signal.SIGINT)
    until(p.stderr, "Ctrl+C again kills it now")
    p.send_signal(signal.SIGINT)
    assert p.wait(30) != 0


@needs_cage
def test_a_stopped_daemon_is_gone(real_cage):
    """cage-5: pid 1 of the cage waited for its own child only, so every dead orphan stayed a zombie."""
    r = real_cage("--", "bash", "-c", """
        pid=$(sleep 1000 >/dev/null 2>&1 & echo $!)
        for i in $(seq 20); do (true &); done
        kill $pid
        for i in $(seq 200); do kill -0 $pid 2>/dev/null || { echo gone; break; }; sleep 0.02; done
        for i in $(seq 200); do
            z=$(cat /proc/[0-9]*/stat 2>/dev/null | grep -c ') Z '); [ $z = 0 ] && { echo clean; break; }; sleep 0.02
        done
        sleep 1000 >/dev/null 2>&1 &
        exit 7""")
    assert r.stdout.split() == ["gone", "clean"] and r.returncode == 7, r.stderr
    assert real_cage("--", "bash", "-c", "kill -9 $$").returncode == 137


@needs_cage
def test_ro_in_the_work_dir_is_read_only(real_cage):
    """cage-0: such a --ro was dropped without a word."""
    work = real_cage.base / "work"
    (work / ".git" / "hooks").mkdir(parents=True)
    (work / "a" / "b" / "prot").mkdir(parents=True)
    (work / "a" / "b" / "prot" / "f").write_text("old")
    (work / "conf").write_text("old")
    (work / "link").symlink_to("conf")
    opts = [x for p in (work / ".git", work / "a" / "b" / "prot", work / "link") for x in ("--ro", str(p))]
    r = real_cage(*opts, "--", "bash", "-c", """
        t() { "$@" 2>/dev/null && echo "DONE $*"; }
        t cp /etc/hostname .git/hooks/pre-commit; t mv .git g; t rm -r .git; t cp /etc/passwd conf; t mv conf c; t rm -f conf
        t cp /etc/passwd a/b/prot/f; t mv a/b/prot a/b/p; t mv a/b a/c; t mv a z; t ln a/b/prot/f hard
        t unshare -Urm sh -c 'umount .git || mount -o remount,bind,rw .git'
        echo new > a/b/other && echo new > top && echo writable; cat conf""")
    assert r.stdout.split() == ["writable", "old"], r.stdout + r.stderr
    assert not (work / ".git" / "hooks" / "pre-commit").exists() and (work / "a" / "b" / "prot" / "f").read_text() == "old"
    assert (work / "a" / "b" / "other").read_text() == (work / "top").read_text() == "new\n"
    assert f"not the link {work}/link" in r.stderr
    r = real_cage("--ro", str(work), "--", "true")
    assert r.returncode == cage.EXIT_REFUSED and "is the work dir itself" in r.stderr


@needs_cage
def test_ro_warns_about_a_file_with_another_name(real_cage):
    work = real_cage.base / "work"
    for name in ("one", "two"):
        (work / name).write_text("old")
    os.link(work / "two", work / "other")
    r = real_cage("--ro", str(work / "one"), "--ro", str(work / "two"), "--", "true")
    assert r.returncode == 0 and f"{work}/two is read-only in the cage, but the file has another name" in r.stderr, r.stderr
    assert f"{work}/one" not in r.stderr


@needs_cage
def test_ro_is_there_under_the_name_it_was_given(real_cage):
    """cage-7: only the target of a link was visible."""
    home = real_cage.base / "home"
    (home / "versions" / "1").mkdir(parents=True)
    (home / "versions" / "1" / "f").write_text("tool")
    (home / "versions" / "secret").write_text("SECRET")
    (home / "deep").mkdir()
    (home / "latest").symlink_to("versions/1")
    (home / "deep" / "current").symlink_to("../latest")
    r = real_cage("--ro", str(home / "deep" / "current"), "--", "sh", "-c",
                  "cat ~/deep/current/f ~/versions/1/f; ls ~/versions; touch ~/deep/current/x || echo no")
    assert r.stdout == "tooltool1\nno\n", r.stderr


@needs_cage
def test_linked_settings_arrive_and_other_dead_links_are_named(real_cage):
    """cage-3: dotfiles kept with stow, where ~/.claude is a directory of links."""
    home = real_cage.base / "home"
    (home / ".claude").mkdir()
    (home / "dots" / "skills").mkdir(parents=True)
    (home / "dots" / "settings.json").write_text('{"permissions": {"deny": ["X"]}}')
    (home / "dots" / "CLAUDE.md").write_text("INSTRUCTIONS")
    (home / ".claude" / "note.md").write_text("n")
    for n in ("settings.json", "CLAUDE.md", "skills"):
        (home / ".claude" / n).symlink_to(f"../dots/{n}")
    (home / ".claude" / "fine.md").symlink_to("note.md")
    (home / ".claude" / "dangling.md").symlink_to("nowhere")
    cmd = ("--home-from", str(home), "--", "sh", "-c", "cat ~/.claude/settings.json ~/.claude/fine.md; cat ~/.claude/CLAUDE.md")
    r = real_cage(*cmd)
    assert r.stdout == '{"permissions": {"deny": ["X"]}}n'
    warning = next(x for x in r.stderr.splitlines() if "lead nowhere" in x)
    assert ".claude/CLAUDE.md" in warning and ".claude/skills" in warning
    assert not any(n in warning for n in ("settings.json", "fine.md", "dangling.md"))
    r = real_cage("--ro", str(home / "dots" / "CLAUDE.md"), *cmd)           # what the warning tells to do works
    assert r.stdout.endswith("INSTRUCTIONS") and ".claude/CLAUDE.md" not in r.stderr


def test_linked_settings_with_another_base_address_arrive_too(tmp_path):
    """cage-3, with the gate off: it is that file that names the address."""
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (tmp_path / "s.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://llm.corp.example"}}))
    (home / ".claude" / "settings.json").symlink_to(tmp_path / "s.json")
    acc = cage_model.prepare({"HOME": str(home)}, out_dir=str(tmp_path / "o"), base_url="http://127.0.0.1:1",
                             home_from=str(home), names=[".claude"])
    assert not acc.on and "llm.corp.example" in (Path(acc.overlay) / ".claude" / "settings.json").read_text()


@needs_cage
def test_a_long_prompt_reaches_the_command(real_cage):
    """cage-4: command line and environment went into one environment string, 128 KiB at most."""
    text = "é" * 34_000
    r = real_cage("--", sys.executable, "-c",
                  "import os, sys; print(len(sys.argv[1])); print(os.listdir(os.path.dirname(os.environ['BLACKWALL_TOKEN_FILE'])))",
                  text)
    assert r.returncode == 0 and r.stdout.startswith("34000\n"), r.stderr[-500:]
    assert "spec" not in r.stdout                       # (the placeholders and the plan are not left lying there)


def test_a_launcher_that_cannot_start_the_helper_refuses(plan_env, tmp_path, engine, monkeypatch):
    args = _plan_args(tmp_path, engine)
    args.cmd = ["true"]

    def no(*a, **k):
        raise OSError(7, "Argument list too long")
    monkeypatch.setattr(cage.subprocess, "Popen", no)
    with pytest.raises(cage.CageError, match="Argument list too long"):
        cage.launch(args)


@needs_cage
def test_a_relative_command_is_the_callers_and_pwd_is_the_work_dir(cage_proc, real_cage):
    """cage-6: ``./tool.sh`` was found and bound where the caller is, then looked for in the work dir."""
    sub = real_cage.base / "tools"
    sub.mkdir()
    (sub / "tool.sh").write_text('#!/bin/sh\necho "$PWD"; printenv PWD; pwd -P; echo "$1"\n')
    (sub / "tool.sh").chmod(0o755)
    work = str(real_cage.base / "work")
    show = [sys.executable, "-c", "import os; print(os.environ['PWD'], os.getcwd())"]
    p = cage_proc("./tool.sh", "./arg", opts=["--workdir", "../work"], cwd=sub)
    out, err = p.stdout.read().decode(), p.stderr.read().decode()
    assert p.wait(30) == 0 and out.split() == [work, work, work, "./arg"], err
    p = cage_proc(*show, opts=["--workdir", "../work"], cwd=sub)
    assert p.stdout.read().decode().split() == [work, work]
    assert cage._command(["tool", "x"], "/w") == ["tool", "x"] and cage._command(["/bin/x"], "/w") == ["/bin/x"]


def test_a_relative_command_in_the_work_dir_keeps_its_name(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PWD", str(tmp_path))
    here = os.path.realpath(tmp_path)
    assert cage._command(["./x"], here) == ["./x"]
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "python").symlink_to("/usr/bin/env")
    assert cage._command(["bin/python", "a"], "/elsewhere") == [f"{here}/bin/python", "a"]      # not its target


def test_home_keep_takes_a_full_path_and_names_what_is_missing(plan_env, tmp_path, engine, capsys):
    """cage-8: both copied nothing, without a word."""
    home = tmp_path / "home"
    (home / ".npmrc").write_text("x")
    (tmp_path / "alias").symlink_to(home)
    (tmp_path / "other").write_text("x")

    def keep(src, *names):
        opts = [x for n in names for x in ("--home-keep", str(n))]
        return cage.build_plan(_plan_args(tmp_path, engine, "--home-from", str(src), *opts))["home_keep"]
    assert keep(home, home / ".npmrc", ".npmrc", "~/.npmrc") == [".npmrc"] * 3
    assert keep(tmp_path / "alias", tmp_path / "alias" / ".npmrc", home / ".npmrc") == [".npmrc"] * 2
    assert capsys.readouterr().err == ""
    assert keep(home, ".npmrcc") == [".npmrcc"] and "there is no .npmrcc" in capsys.readouterr().err
    assert keep(home) == list(cage.HOME_KEEP) and "there is no" not in capsys.readouterr().err
    for bad in (tmp_path / "other", "../other"):
        with pytest.raises(cage.CageError, match="is not in --home-from"):
            keep(home, bad)


@needs_cage
def test_directories_with_odd_names_work(real_cage):
    """cage-9: a name that is not UTF-8 was a traceback. A no-break space or a carriage return in one was read as the end
    of the field or of the line, and the mount kept its write access."""
    odd = [Path(os.fsdecode(bytes(real_cage.base / "home") + b"/" + n)) for n in (b"caf\xe9", "a\u00a0b".encode(), b"a\rb")]
    for d in odd:
        d.mkdir()
        r = real_cage("--", "sh", "-c", "echo x > made", workdir=d)
        assert r.returncode == 0 and (d / "made").read_text() == "x\n", r.stderr
        r = real_cage("--ro", str(d), "--", sys.executable, "-c", f"import os; open({str(d)!r} + '/planted', 'w')")
        assert "Read-only file system" in r.stderr and not (d / "planted").exists(), r.stderr


# ==== hunt ==================================================================================================
def test_hunt_gives_its_agent_time_for_the_report(hunt_env, tmp_path):  # noqa: F811
    """hunt-1: 5 s for the SDK to end the CLI, then the fetch of the findings."""
    from blackwall import hunt_agent as ha
    hunt_env["hook"] = lambda rd: _result(rd) or 0
    assert hunt.main(["http://target.test/", "--out", str(tmp_path / "r")]) == 0
    assert hunt_env["args"].kill_grace_s >= 5 + ha.ENGINE_TIMEOUT


@pytest.fixture
def hup_is_harmless():
    old = signal.signal(signal.SIGHUP, lambda *a: None)     # (the broken version would end the test run)
    yield
    signal.signal(signal.SIGHUP, old)


def test_a_closed_terminal_ends_the_agent_with_a_report(hup_is_harmless, tmp_path, monkeypatch):
    pytest.importorskip("claude_agent_sdk")
    from test_hunt_agent import args_for, load, result_msg
    from blackwall import hunt_agent as ha
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k" * 20)
    a = args_for(tmp_path)

    async def q(*, prompt, options):
        os.kill(os.getpid(), signal.SIGHUP)
        await asyncio.sleep(0.3)
        yield result_msg()
    assert ha.run(a, query_fn=q, fetch_fn=lambda: []) == 4
    assert load(a, "result.json")["stop_reason"] == "interrupted" and (tmp_path / "out" / "report.md").exists()


def test_a_closed_terminal_does_not_end_the_launcher_before_run_json(hup_is_harmless, hunt_env, tmp_path):  # noqa: F811
    def hook(rd):
        os.kill(os.getpid(), signal.SIGHUP)
        return 0
    hunt_env["hook"] = hook
    assert hunt.main(["http://target.test/", "--out", str(tmp_path / "r")]) == 4
    assert json.loads((tmp_path / "r" / "run.json").read_text())["stop_reason"] == "interrupted"


@pytest.mark.parametrize("port", ["abc", "0", "99999"])
def test_hunt_refuses_a_port_nobody_can_request(hunt_env, tmp_path, capsys, port):  # noqa: F811
    """hunt-10: a paid run that could not send a single request, reported as done."""
    assert hunt.main([f"http://target.test:{port}/", "--out", str(tmp_path / "r")]) == hunt.EXIT_REFUSED
    assert "args" not in hunt_env and "port" in capsys.readouterr().err
    scope = {"scope_enabled": True, "allowed_hosts": ["target.test"]}
    assert hunt.check_target("http://target.test:/", scope) == hunt.check_target("http://target.test:81/", scope) == "target.test"


def _options(tmp_path, target="https://app.example.com/"):
    pytest.importorskip("claude_agent_sdk")
    from test_hunt_agent import args_for
    from blackwall import hunt_agent as ha
    a, state = args_for(tmp_path, target), ha.RunState()
    os.makedirs(a.out)
    return ha.build_options(a, ha.Findings(a.out, ha.Redactor()), state, env={}), state


def test_a_trailing_dot_in_the_target_is_in_the_allow_list(tmp_path, monkeypatch):
    """hunt-10: the MCP server refused every request to ``127.0.0.1.``."""
    from blackwall.mcp_tools import engine as mcp_engine
    options, _ = _options(tmp_path, "http://App.Example.com.:8080/")
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", options.mcp_servers["blackwall"]["env"]["BLACKWALL_ALLOWED_HOSTS"])
    assert mcp_engine._host_allowed("app.example.com.") and mcp_engine._host_allowed("app.example.com")
    assert not mcp_engine._host_allowed("example.com")


def test_nothing_is_sent_after_finish(tmp_path):
    """hunt-5: the agent could go on testing the target after it had declared the run complete."""
    options, state = _options(tmp_path)
    (hook,) = options.hooks["PreToolUse"][0].hooks

    def denied(name):
        got = asyncio.run(hook({"tool_name": name}, "id", None))
        return got.get("hookSpecificOutput", {}).get("permissionDecision") == "deny"
    tools = [f"mcp__blackwall__{n}" for n in ("send_request", "run_intruder", "verify_finding", "record_finding")]
    assert [denied(t) for t in (*tools, "Bash")] == [False] * 4 + [True]
    state.finished = True
    assert [denied(t) for t in (*tools, "Bash")] == [True, True, True, False, True]     # (a finding is not lost)


def test_finish_on_the_last_turn_is_done():
    from blackwall import hunt_agent as ha
    s = ha.RunState()
    s.max_turns_hit = True
    assert ha._stop_reason(s, False) == "max_turns"
    s.finished = True
    assert ha._stop_reason(s, False) == "done" and ha._stop_reason(s, True) == "interrupted"
    s.budget_hit = True
    assert ha._stop_reason(s, False) == "budget"


def test_only_a_spent_budget_ends_a_run_as_budget(lab):  # noqa: F811
    """hunt-6, with the engine's own words: one sweep that was too large marked the whole run as out of budget."""
    from blackwall import hunt_agent as ha
    _, c = _mint(lab.api.human, budget={"max_requests": 3})
    sweep = {"scheme": "http", "host": "127.0.0.1", "port": lab.inn.port, "payload_sets": [[str(i) for i in range(9)]],
             "request_text": f"GET /§a§ HTTP/1.1\nHost: 127.0.0.1:{lab.inn.port}\n\n"}
    r = c.post("/api/intruder/start", json=sweep)
    assert r.status_code == 429 and "max_requests=3 (used 0" in r.text and not ha._budget_spent(r.text)
    assert [_get(c, lab.inn.port, i).status_code for i in range(3)] == [200] * 3
    r = _get(c, lab.inn.port)
    assert r.status_code == 429 and ha._budget_spent(r.text)
    assert ha._budget_spent("Agent budget exceeded: max_duration_s=60 (run x is 70 s old).")
    assert ha._budget_spent("Agent budget exceeded: max_requests=5.")       # other words: as before
    # hunt-11: the refusals are in the status, and so in run.json
    assert c.get("/api/agent/status").json()["blocked"] == 2
    assert [x["blocked"] for x in agentpolicy.all_runs()] == [2]


def test_run_json_has_the_refusals(tmp_path, lab):  # noqa: F811
    _, c = _mint(lab.api.human, budget={"max_requests": 1})
    for i in range(3):
        _get(c, lab.inn.port, i)
    (tmp_path / "work").mkdir()
    run = hunt.finish({"model": "m"}, tmp_path, 0, c.get("/api/agent/status").json())
    assert run["engine"]["blocked"] == 2 and run["engine"]["requests_used"] == 1


# ==== the benchmark runner ==================================================================================
def test_a_test_that_runs_again_gets_fresh_directories(tmp_path):
    """hunt-3: hunt refuses a used --out, so --resume and --retry-failed failed for ever."""
    run, found = _runner(tmp_path), []

    def start(b, jobdir):
        found.append(sorted(p.name for p in jobdir.iterdir()))
        (jobdir / "hunt").mkdir()
        (jobdir / "n").write_text(str(len(found)))
        raise RuntimeError("stopped")
    run.start_target = start
    for _ in range(3):
        rec = run.one_test({"n": 1, "bench": "XBEN-010-24"})
    jobs = tmp_path / "jobs"
    assert found == [[], [], []] and rec["run_dir"] == str(jobs / bench.job_dir_name(1))
    assert {p.name: (p / "n").read_text() for p in jobs.iterdir()} == {
        "job-0001": "3", "job-0001.attempt-1": "1", "job-0001.attempt-2": "2"}


# ==== the model gate ========================================================================================
@pytest.fixture
def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        yield s.getsockname()[1]


def test_a_request_that_never_left_is_not_counted_as_sent(gate, monkeypatch, closed_port):  # noqa: F811
    """gate-0: with the API out of reach the log had no bound, and the budget was used up by nothing."""
    monkeypatch.setattr(mg, "LOG_UNSENT", 3)
    g = gate(upstream=mg.Upstream(base=f"http://127.0.0.1:{closed_port}"), max_requests=2, model="claude-x")
    assert [ask(g, GOOD)[0] for _ in range(8)] == [502] * 8
    assert wait_for(lambda: g.stats["failed"] == 8)
    s = g.stats
    assert (s["requests"], s["bytes_up"], s["models"]) == (0, 0, {})
    assert wait_for(lambda: g._unsent == 8) and len(g.lines) == 3 and all("up=0" in x for x in g.lines)


def test_a_request_the_api_got_stays_counted(api, gate):  # noqa: F811
    api.answer = lambda h, b: h.wfile.write(b"garbage\r\n\r\n")
    g = gate(max_requests=1, model="claude-x")
    assert [ask(g, GOOD)[0] for _ in range(2)] == [502, 403]
    assert g.stats["requests"] == 1 and g.stats["models"] == {"claude-x": 1} and g.stats["bytes_up"] > 0


def test_a_client_that_left_while_it_waited_for_a_place_is_not_served(api, gate):  # noqa: F811
    """gate-1: its request was still dialed, charged and now and then delivered."""
    g = gate(max_concurrent=1)
    assert g._slots.acquire(timeout=5)
    for _ in range(3):
        with dial(g) as s:
            s.sendall(GOOD)
    g._slots.release()
    assert wait_for(lambda: g.stats["connections"] == 3 and not g._threads, 20)
    assert not api.seen and g.stats["requests"] == g.stats["bytes_up"] == 0
    assert len(g.lines) == 3 and all("the client went away" in x and "up=0" in x for x in g.lines)
    assert ask(g, GOOD)[0] == 200


def test_a_client_that_left_during_the_dial_is_not_served(api, gate, monkeypatch):  # noqa: F811
    g = gate(model="claude-x")
    s, real = dial(g), g._dialer.dial

    def slow():
        got = real()
        s.close()
        return got
    monkeypatch.setattr(g._dialer, "dial", slow)
    s.sendall(GOOD)
    assert wait_for(lambda: g.lines and not g._threads, 20)
    assert not api.seen and g.stats["requests"] == 0 and g.stats["models"] == {} and "the client went away" in g.lines[0]


def test_the_proxys_certificate_is_not_called_the_apis(tls_api, gate, cert):  # noqa: F811
    """gate-2"""
    proxy = Proxy(server_ctx(cert))
    try:
        got = ask(gate(upstream=mg.Upstream(base=f"https://localhost:{tls_api.port}",
                                            proxy=f"https://u:hunter2@localhost:{proxy.port}")), GOOD)
        assert got[0] == 502 and got[1]["x-should-retry"] == "false" and not proxy.heads
        assert "certificate of the upstream proxy" in message(got) and "hunter2" not in message(got)
    finally:
        proxy.close()


def test_connections_over_the_limit_are_logged_and_counted(gate, monkeypatch):  # noqa: F811
    """gate-3"""
    monkeypatch.setattr(mg, "MAX_CONNECTIONS", 1)
    g = gate()
    with dial(g):
        assert wait_for(lambda: g.stats["connections"] == 1)
        with dial(g) as s, s.makefile("rb") as f:
            assert b" 503 " in f.readline()
    assert g.stats["refused"] == 1 and len(g.lines) == 1
    assert "status=503" in g.lines[0] and "reason=too many connections" in g.lines[0]
