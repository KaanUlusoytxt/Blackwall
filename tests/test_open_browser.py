"""'Open Browser': command line / environment construction and early-exit detection (no real browser)."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from blackwall import browser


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
