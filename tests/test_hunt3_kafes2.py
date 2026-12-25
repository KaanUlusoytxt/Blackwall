"""Third hunt, area "kafes2": a mount below the home of --home-from, Ctrl+C with --tty, plugins that are loaded again,
an address that does not answer in the agent browser, and the first click in a new window."""
from __future__ import annotations

import http.server
import os
import pty
import shutil
import signal
import subprocess
import sys
import threading
import time

import pytest

from blackwall import agentbrowser, browser, cage, cdp, config, plugins
from test_hunt2_cage import COUNTS, cage_proc, until  # noqa: F401
from test_hunt_runtime import engine, needs_cage, real_cage  # noqa: F401


# ==== kafes2-0: --home-from with a mount below it =============================================================
# Runs the launcher where ~/disk and ~/.claude/more are mounts that the cage finds locked, as those of the real system are.
MOUNTS = """
set -e
mount -t tmpfs none "$H/disk"; echo DISKSECRET > "$H/disk/file"
mount -t tmpfs none "$H/.claude/more"; echo INSIDE > "$H/.claude/more/note"; ln -s "$H/disk/file" "$H/.claude/more/link"
exec unshare --user --map-user=$U --map-group=$G -- "$@"
"""


def _mounts_allowed() -> bool:
    return bool(shutil.which("unshare")) and subprocess.run(
        ["unshare", "--user", "--map-root-user", "--mount", "sh", "-c",
         "mount -t tmpfs none /mnt && unshare --user --map-user=1 --map-group=1 -- true"], capture_output=True).returncode == 0


@pytest.fixture
def home_with_mounts(cage_proc, real_cage, monkeypatch):  # noqa: F811
    if not _mounts_allowed():
        pytest.skip("cannot mount in a user namespace here")
    home = real_cage.base / "home"
    (home / "disk").mkdir()
    (home / ".claude" / "more").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("{}")
    real = subprocess.Popen

    def popen(cmd, *a, env=None, **k):
        env = dict(env, H=str(home), U=str(os.getuid()), G=str(os.getgid()))
        return real(["unshare", "--user", "--map-root-user", "--mount", "sh", "-c", MOUNTS, "sh", *cmd], *a, env=env, **k)

    def start(*cmd, **k):
        with monkeypatch.context() as m:
            m.setattr(subprocess, "Popen", popen)
            return cage_proc(*cmd, opts=["--home-from", str(home)], **k)
    return start


@needs_cage
def test_home_from_with_mounts_below_it(home_with_mounts):
    p = home_with_mounts("sh", "-c", "cat ~/.claude/more/note; readlink ~/.claude/more/link; cat ~/.claude/more/link ~/disk/file; "
                         "echo x > ~/.claude/more/new && echo WRITABLE; grep -c home-src /proc/self/mountinfo; ls -A /run")
    out, err = p.communicate(timeout=60)
    assert p.returncode == 0, err.decode()
    assert out.decode().splitlines()[0] == "INSIDE" and "WRITABLE\n0\n" in out.decode()
    assert b"DISKSECRET" not in out and b".bw" not in out         # only what is copied, and nothing stays staged


@needs_cage
def test_no_link_in_a_mount_below_the_home_is_followed_while_it_is_copied(home_with_mounts):
    """The seal must hold for the mounts below, not only for the home itself: asked in the helper, right before the copy."""
    probe = """
import os
from blackwall import cage
real = cage._copy_home
def copy(src, dst, *a, **k):
    for what, path, flags in (("top", "/.claude/toplink", os.O_RDONLY), ("below", "/.claude/more/link", os.O_RDONLY),
                              ("write", "/disk/new", os.O_WRONLY | os.O_CREAT)):
        try:
            os.close(os.open(src + path, flags))
            print(what, "OPEN", flush=True)
        except OSError as exc:
            print(what, exc.errno, flush=True)
    real(src, dst, *a, **k)
cage._copy_home = copy
raise SystemExit(cage.inner_main())
"""
    patch = "\n".join(["import os", "os.symlink('settings.json', os.path.expanduser('~/.claude/toplink'))",
                       "real_popen = cage.subprocess.Popen",
                       "def popen(cmd, *a, **k):",
                       f"    if cmd[-1:] == ['--inner']: cmd = [*cmd[:-3], '-c', {probe!r}]",
                       "    return real_popen(cmd, *a, **k)",
                       "cage.subprocess.Popen = popen"])
    p = home_with_mounts("true", patch=patch.replace("\n", "\n            "))
    out, err = p.communicate(timeout=60)
    assert p.returncode == 0, err.decode()
    assert out.decode().split() == ["top", "40", "below", "40", "write", "30"]       # ELOOP, ELOOP, EROFS


def test_mounts_that_cannot_be_sealed_are_a_refusal_that_names_them(monkeypatch):
    class Old:                  # a kernel without mount_setattr
        def syscall(self, *a):
            cage.ctypes.set_errno(38)
            return -1
    monkeypatch.setattr(cage, "_libc", Old())
    monkeypatch.setattr(cage, "_remount_ro", lambda *a: None)
    monkeypatch.setattr(cage, "_mountinfo", lambda: [("/", "ext4"), ("/run/.bw/home-src", "ext4"), ("/run/.bw/home-src/disk", "fuse")])
    with pytest.raises(OSError, match="mounted at /home/u/disk.*Linux 5.14"):
        cage._seal_tree("/run/.bw/home-src", "/home/u")
    monkeypatch.setattr(cage, "_mountinfo", lambda: [("/run/.bw/home-src", "ext4"), ("/run/.bw/home-src2", "ext4")])
    cage._seal_tree("/run/.bw/home-src", "/home/u")       # nothing below: no need for the call


# ==== kafes2-2: Ctrl+C with --tty =============================================================================
@pytest.fixture
def tty_cage(cage_proc):  # noqa: F811
    """A cage on a terminal of its own; returns (process, the terminal's other end)."""
    ends = []

    def start(*cmd):
        master, slave = pty.openpty()
        ends.append(os.fdopen(master, "r+b", buffering=0))

        def own_terminal():
            import fcntl
            import termios
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)       # (the new session of ``cage_proc`` has none yet)
        try:
            p = cage_proc(*cmd, opts=["--tty"], preexec_fn=own_terminal, pass_fds=(slave,))
        finally:
            os.close(slave)
        return p, ends[-1]
    yield start
    for f in ends:
        f.close()


@needs_cage
def test_one_ctrl_c_with_tty_is_one_signal(tty_cage):
    p, terminal = tty_cage(sys.executable, "-c", COUNTS, "3")
    until(p.stdout, "ready")
    time.sleep(0.3)                         # until the command waits in its read: before, Python would keep the signal
    terminal.write(b"\x03")
    until(p.stdout, "INT 1")
    time.sleep(0.5)
    p.stdin.write(b"a\n")
    until(p.stdout, "echo a 1")
    p.send_signal(signal.SIGINT)            # one for the launcher alone: only it can pass it on
    until(p.stdout, "INT 2")
    p.stdin.write(b"b\n")
    until(p.stdout, "echo b 2")


@pytest.mark.parametrize("alone", [0, 1])
def test_either_word_of_a_press_can_come_first(alone):
    """The launcher's word before the terminal's signal: still one press, and the next one is not swallowed."""
    code = f"""
import os, signal, sys, threading, time
from blackwall import cage
def later():
    time.sleep(1.5)
    me = os.getpid()
    for relay_first in (True, False):
        for s in ((cage.INT_RELAY, signal.SIGINT) if relay_first else (signal.SIGINT, cage.INT_RELAY)):
            os.kill(me, s); time.sleep(0.05)
        time.sleep(0.6)
    if {alone}:
        os.kill(me, cage.INT_RELAY); time.sleep(0.6)
    os.kill(me, signal.SIGTERM)
threading.Thread(target=later, daemon=True).start()
cage._run_as_init([sys.executable, "-c", {COUNTS!r}, "3"], dict(os.environ), "/", False, False)
"""
    with subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                          start_new_session=True) as p:         # (its input stays open: the command ends by the TERM)
        out = p.stdout.read()
    assert out.count("INT") == alone and "TERM" in out, out         # (only the word without a signal of the terminal)


# ==== kafes2-3, kafes2-4: loading plugins again ================================================================
@pytest.fixture
def plugin(tmp_path, monkeypatch):
    """plugin(name, source, mtime): writes and enables a plugin file."""
    before = dict(config.load())
    monkeypatch.setattr(sys, "dont_write_bytecode", False)
    monkeypatch.setattr(plugins, "PLUGIN_DIR", tmp_path)
    monkeypatch.setattr(config, "dir_pin_ok", lambda *a: True)
    monkeypatch.setattr(plugins, "_state", {"loaded": {}, "sig": None, "checked": 0.0, "errors": {}})

    def write(name, body, ns):
        path = tmp_path / f"{name}.py"
        path.write_text(f"from blackwall.plugin_api import Plugin\nclass P(Plugin):\n    id = {name!r}\n    {body}\n")
        os.utime(path, ns=(ns, ns))
        enable(*{*config.load()["plugins"]["enabled"], name})

    def enable(*names):
        config.save(dict(config.load(), plugins={"enabled": sorted(names)}))
        plugins._state["checked"] = 0.0
    write.enable = enable
    yield write
    config.save(before)


T0 = 1_700_000_000_000_000_000


def test_a_plugin_saved_twice_in_a_second_runs_its_new_code(plugin):
    plugin("a", "value = 1", T0)
    assert plugins.find("a").value == 1
    plugin("a", "value = 2", T0 + 1000)
    assert plugins.find("a").value == 2
    plugins._state.update(sig=None, checked=0.0)            # a restart
    assert plugins.find("a").value == 2


def test_a_plugin_file_does_not_get_the_loaders_own_future_imports(plugin):
    plugin("a", "x: int = 1", T0)
    assert type(plugins.find("a")).__annotations__ == {"x": int}


def test_a_change_of_one_plugin_leaves_the_others_running(plugin):
    plugin("a", "count = 0", T0)
    plugin("b", "value = 1", T0)
    a, b = plugins.find("a"), plugins.find("b")
    a.count = 3
    plugin("b", "value = 2", T0 + 1000)                     # edited
    assert plugins.find("a") is a and plugins.find("b").value == 2
    plugin.enable("a")                                      # switched off, and on again
    assert plugins.find("a") is a and plugins.find("b") is None
    plugin.enable("a", "b")
    assert plugins.find("a") is a and plugins.find("b") not in (None, b)
    plugin("a", "count = 0", T0 + 1000)
    assert plugins.find("a") is not a


def test_a_plugin_that_failed_is_tried_again_and_a_broken_edit_stops_the_old_code(plugin):
    plugin("a", "value = 1", T0)
    plugin("b", "value = missing", T0)
    assert plugins.find("a") and "NameError" in plugins._state["errors"]["b"]
    plugin("a", "value = missing", T0 + 1000)
    assert plugins.find("a") is None and set(plugins._state["errors"]) == {"a", "b"}


# ==== kafes2-1, kafes2-5: the agent browser ====================================================================
PAGE = b"""<title>first</title><p>first page</p><button id=a onclick="document.title='clicked'">x</button>
<script>addEventListener('keydown', e => document.title = 'key ' + e.key)</script>"""


@pytest.fixture
def window(tmp_path, monkeypatch):
    if browser.find_browser() is None:
        pytest.skip("needs Chromium")
    ending = threading.Event()

    class H(http.server.BaseHTTPRequestHandler):      # also the "proxy": the browser sends absolute URLs
        def do_GET(self):
            if self.path.endswith("/hang"):
                ending.wait(60)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(PAGE)))
            self.end_headers()
            self.wfile.write(PAGE)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    real = cdp.Browser
    monkeypatch.setattr(agentbrowser.cdp, "Browser", lambda *a, **k: real(*a, **{**k, "headless": True, "timeout": 10.0}))
    open_ = []

    def start(name="W"):
        s = agentbrowser.AgentSession(name, f"127.0.0.1:{srv.server_address[1]}", profile=tmp_path / name)
        open_.append(s)
        s.nav("http://site.test/")
        return s
    try:
        yield start
    finally:
        ending.set()
        for s in open_:
            s.close()
        srv.shutdown()
        srv.server_close()


def test_an_address_that_does_not_answer_leaves_the_tab_usable(window, monkeypatch):
    s = window()
    real, calls = s.b.call, []

    def call(method, params=None, session=None, timeout=None):
        calls.append(method)
        return real(method, params, session, timeout=1.0 if method == "Page.navigate" else timeout)
    monkeypatch.setattr(s.b, "call", call)
    with pytest.raises(agentbrowser.AgentBrowserError, match="did not answer"):
        s.nav("http://site.test/hang")
    assert calls.index("Page.stopLoading") == calls.index("Page.navigate") + 1
    assert "first page" in s.text()["text"] and s.info()["alive"] is True
    assert s.nav("http://site.test/two")["url"] == "http://site.test/two"


def test_a_link_to_an_address_that_does_not_answer_leaves_the_tab_usable(window):
    s = window()
    s.b.timeout = 1.5
    s.evaluate("document.querySelector('p').innerHTML = '<a href=/hang>go</a>'; 1")
    out = s.click(selector="p a")
    assert out["alive"] is True and out["url"] == "http://site.test/" and "stopped" in out["load_note"]
    assert s.text()["text"].startswith("go") and "load_note" not in s.info()


def test_a_click_or_key_waits_for_the_page_to_have_drawn(window):
    """Chromium drops a press before the first drawing. (Without a screen that is too short to be seen here every time:
    so the frames are counted.)"""
    s = window()
    s.evaluate("""var frames = 0, atPress = -1, next = requestAnimationFrame.bind(window);
        window.requestAnimationFrame = f => next(t => { frames++; f(t); });
        for (const what of ['mousedown', 'keydown']) addEventListener(what, () => { atPress = frames; frames = 0; }, true); 1""")
    s.click(selector="#a")
    assert s.evaluate("document.title") == "clicked" and s.evaluate("atPress") == 2
    s.key("x")
    assert s.evaluate("document.title") == "key x" and s.evaluate("atPress") == 2


def test_a_page_that_never_draws_does_not_hold_up_a_click(window, monkeypatch):
    s = window()
    s.evaluate("window.requestAnimationFrame = () => 0; window.setTimeout = () => 0; 1")
    monkeypatch.setattr(agentbrowser, "DRAW_WAIT", 0.2, raising=False)
    s.click(selector="#a")
    assert s.evaluate("document.title") == "clicked"
