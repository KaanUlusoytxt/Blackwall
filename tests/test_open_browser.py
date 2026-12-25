"""'Open Browser': command line / environment construction and early-exit detection (no real browser)."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from blackwall import browser
from blackwall.web import browser_routes


class _Dead:
    pid = 1

    def poll(self):
        return 1


class _Alive:
    pid = 4242

    def poll(self):
        return None

    def terminate(self): ...
    def wait(self, timeout=None): ...
    def kill(self): ...


@pytest.fixture
def launch(monkeypatch, tmp_path):
    monkeypatch.setattr(browser, "find_browser", lambda: "/usr/bin/chromium")
    monkeypatch.setattr(browser, "log_path", lambda: tmp_path / "browser.log")
    monkeypatch.setattr(browser_routes, "_proxy_listening", lambda port: True)
    seen = {}

    def factory(proc):
        def popen(args, **kw):
            seen["args"], seen["kw"] = args, kw
            kw["stderr"].write(b"[ERR] boom from chromium\n")
            return proc
        monkeypatch.setattr(subprocess, "Popen", popen)
        return seen
    yield factory
    browser._procs.clear()


def test_args_trust_ca_by_spki_without_touching_home():
    args, method = browser.build_args("/usr/bin/chromium", Path("/tmp/x"), "127.0.0.1", 8080, "abc=")
    assert method == "spki"
    assert "--ignore-certificate-errors-spki-list=abc=" in args
    assert "--ignore-certificate-errors" not in args
    assert "--proxy-server=127.0.0.1:8080" in args and "--proxy-bypass-list=<-loopback>" in args


def test_args_fall_back_to_ignoring_errors_without_ca():
    args, method = browser.build_args("/usr/bin/chromium", Path("/tmp/x"), "127.0.0.1", 8080, None)
    assert method == "ignore" and "--ignore-certificate-errors" in args


def test_environment_is_passed_through_unchanged(launch, monkeypatch):
    monkeypatch.setenv("HOME", "/home/someone")
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-1")
    seen = launch(_Alive())
    res = browser.open_browser(settle=0.1)
    assert seen["kw"]["env"]["HOME"] == "/home/someone"
    assert seen["kw"]["env"]["WAYLAND_DISPLAY"] == "wayland-1"
    assert not any(a.startswith("--user-data-dir=/home/someone") for a in seen["args"])
    assert res["pid"] == 4242 and res["log"].endswith("browser.log")
    assert Path(res["log"]).read_bytes().count(b"launching") == 1


def test_early_exit_is_an_error_with_the_log_tail(launch):
    launch(_Dead())
    with pytest.raises(browser.BrowserLaunchError) as e:
        browser.open_browser(settle=0.3)
    assert "exited immediately" in str(e.value) and "boom from chromium" in str(e.value)
    assert not browser._procs


def test_api_reports_early_exit(api, launch):
    launch(_Dead())
    r = api.post("/api/browser/open")
    assert r.status_code == 500 and "exited immediately" in r.json()["detail"]


# --- Wayland / Vulkan fallback and the optional start URL (saha denemesi) ---

class _Seq:
    """Fake Popen: each launch takes the next (proc, log line) from ``plan``."""

    def __init__(self, monkeypatch, plan):
        self.calls = []
        self.plan = list(plan)

        def popen(args, **kw):
            proc, line = self.plan.pop(0)
            self.calls.append(args)
            if line:
                kw["stderr"].write(line)
            return proc
        monkeypatch.setattr(subprocess, "Popen", popen)


class _Stoppable(_Alive):
    def __init__(self):
        self.terminated = False

    def poll(self):
        return 0 if self.terminated else None

    def terminate(self):
        self.terminated = True


VULKAN = b"[1:1:ERROR:wayland_surface_factory.cc:248] '--ozone-platform=wayland' is not compatible with Vulkan. Consider switching to '--ozone-platform=x11' or disabling Vulkan\n"


@pytest.fixture
def wl(monkeypatch, tmp_path):
    monkeypatch.setattr(browser, "find_browser", lambda: "/usr/bin/chromium")
    monkeypatch.setattr(browser, "log_path", lambda: tmp_path / "browser.log")
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-1")
    monkeypatch.delenv("DISPLAY", raising=False)
    yield
    browser._procs.clear()


def test_wayland_early_death_retries_once_with_x11(wl, monkeypatch):
    seq = _Seq(monkeypatch, [(_Dead(), VULKAN), (_Alive(), b"")])
    res = browser.open_browser(settle=0.1)
    assert len(seq.calls) == 2
    assert browser.X11_FLAG not in seq.calls[0] and browser.X11_FLAG in seq.calls[1]
    # fresh profile directory for the retry (a second Chromium on the same profile
    # would hand over to the first process and ignore its flags)
    d0 = [a for a in seq.calls[0] if a.startswith("--user-data-dir=")]
    d1 = [a for a in seq.calls[1] if a.startswith("--user-data-dir=")]
    assert d0 != d1
    assert seq.calls[1][-1] == "about:blank"
    assert res["pid"] == 4242 and res["ozone_x11_retry"] is True


def test_wayland_vulkan_mark_on_a_live_process_also_retries(wl, monkeypatch):
    first = _Stoppable()
    seq = _Seq(monkeypatch, [(first, VULKAN), (_Alive(), b"")])
    res = browser.open_browser(settle=0.1)
    assert first.terminated, "the windowless first browser must be stopped before the retry"
    assert len(seq.calls) == 2 and browser.X11_FLAG in seq.calls[1]
    assert res["ozone_x11_retry"] is True and len(browser._procs) == 1


def test_wayland_retry_dies_too_is_an_error_with_the_log_tail(wl, monkeypatch):
    _Seq(monkeypatch, [(_Dead(), VULKAN), (_Dead(), b"[ERR] x11 failed too\n")])
    with pytest.raises(browser.BrowserLaunchError) as e:
        browser.open_browser(settle=0.1)
    msg = str(e.value)
    assert "exited immediately" in msg and "--ozone-platform=x11" in msg and "x11 failed too" in msg
    assert not browser._procs


def test_no_retry_outside_wayland(monkeypatch, tmp_path):
    monkeypatch.setattr(browser, "find_browser", lambda: "/usr/bin/chromium")
    monkeypatch.setattr(browser, "log_path", lambda: tmp_path / "browser.log")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setenv("XDG_SESSION_TYPE", "x11")
    seq = _Seq(monkeypatch, [(_Dead(), b"[ERR] boom\n")])
    with pytest.raises(browser.BrowserLaunchError):
        browser.open_browser(settle=0.1)
    assert len(seq.calls) == 1
    browser._procs.clear()


def test_healthy_wayland_start_is_not_retried(wl, monkeypatch):
    seq = _Seq(monkeypatch, [(_Alive(), b"")])
    res = browser.open_browser(settle=0.1)
    assert len(seq.calls) == 1 and res["ozone_x11_retry"] is False


def test_with_xwayland_the_first_start_uses_it_and_no_window_opens_twice(wl, monkeypatch):
    monkeypatch.setenv("DISPLAY", ":0")
    seq = _Seq(monkeypatch, [(_Alive(), b"")])
    res = browser.open_browser(settle=0.1)
    assert len(seq.calls) == 1 and browser.X11_FLAG in seq.calls[0] and res["ozone_x11_retry"] is False


def test_an_xwayland_start_that_dies_is_tried_natively(wl, monkeypatch):
    monkeypatch.setenv("DISPLAY", ":0")
    seq = _Seq(monkeypatch, [(_Dead(), b"[ERR] cannot open display\n"), (_Alive(), b"")])
    res = browser.open_browser(settle=0.1)
    assert browser.X11_FLAG in seq.calls[0] and browser.X11_FLAG not in seq.calls[1]
    assert res["ozone_x11_retry"] is False and len(browser._procs) == 1


def test_start_url_replaces_about_blank(wl, monkeypatch):
    seq = _Seq(monkeypatch, [(_Alive(), b"")])
    res = browser.open_browser(settle=0.1, url="https://example.test/login?x=1")
    assert seq.calls[0][-1] == "https://example.test/login?x=1" and "about:blank" not in seq.calls[0]
    assert res["url"] == "https://example.test/login?x=1"


@pytest.mark.parametrize("bad", ["file:///etc/passwd", "javascript:alert(1)", "--remote-debugging-port=1",
                                 "chrome://settings", "https://", "https://a b", "http://x\n--y"])
def test_start_url_must_be_http_or_https(bad):
    with pytest.raises(ValueError):
        browser.check_url(bad)


def test_api_open_takes_an_optional_url(api, monkeypatch, tmp_path):
    seen = {}

    def fake(proxy_host="127.0.0.1", proxy_port=8080, settle=1.5, url=None):
        seen["url"] = url
        return {"pid": 1, "url": url or "about:blank"}
    monkeypatch.setattr(browser, "open_browser", fake)
    monkeypatch.setattr(browser_routes, "_proxy_listening", lambda port: True)
    assert api.post("/api/browser/open").status_code == 200 and seen["url"] is None  # the button: no body
    r = api.post("/api/browser/open", json={"url": "https://example.test/"})
    assert r.status_code == 200 and seen["url"] == "https://example.test/"
    seen.clear()
    r = api.post("/api/browser/open", json={"url": "file:///etc/passwd"})
    assert r.status_code == 400 and "url" not in seen
