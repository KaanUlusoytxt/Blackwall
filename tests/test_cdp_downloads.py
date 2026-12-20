"""The automated Chromium (``cdp.Browser``: agent window, JS crawl, DOM scan, render) refuses downloads:
a page script (``browser_eval``) saving a Blob or data: URL through ``<a download>`` wrote straight into the
user's ``~/Downloads`` without asking."""
from __future__ import annotations

import socket
import time

import pytest

from blackwall import browser, cdp

needs_browser = pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@needs_browser
def test_downloads_are_refused(tmp_path, monkeypatch):
    """A page script's Blob download and an attachment response write nothing under $HOME."""
    home = tmp_path / "home"
    (home / ".config").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.delenv("XDG_DOWNLOAD_DIR", raising=False)
    prof = tmp_path / "prof"
    with cdp.Browser(f"127.0.0.1:{_closed_port()}", headless=True, timeout=30, profile_dir=str(prof)) as b:
        sid = b.new_page()
        js = ("var a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['AGENT-WROTE-THIS']));"
              "a.download='agent-note.txt';document.body.appendChild(a);a.click();"
              "var d=document.createElement('a');d.href='data:application/octet-stream,DATA-URL';"
              "d.download='data-note.bin';document.body.appendChild(d);d.click();1")
        b.call("Runtime.evaluate", {"expression": js, "returnByValue": True, "userGesture": True}, sid)
        time.sleep(2.5)
    # Chromium's own bookkeeping under $HOME (.config, and .cache: fontconfig writes its font cache there on a
    # machine that has none yet, as on CI) is not a download; anything else is, and so are the two files by name
    own = {".config", ".cache"}
    written = [p for p in home.rglob("*") if p.is_file() and not own & set(p.relative_to(home).parts)]
    assert written == []
    assert [p for p in home.rglob("*") if p.name in ("agent-note.txt", "data-note.bin")] == []
    in_profile = [p for p in prof.rglob("*") if p.is_file() and p.name in ("agent-note.txt", "data-note.bin")]
    assert in_profile == []


def test_download_deny_is_sent_at_start_and_a_failure_stops_the_browser(monkeypatch, tmp_path):
    import json
    calls = []

    class P:
        returncode = None
        def poll(self): return None
        def wait(self, timeout=None): ...
        def kill(self): ...

    def call(self, method, params=None, *a, **k):
        calls.append((method, params))
        if method == "Browser.setDownloadBehavior" and getattr(self, "_refuse", False):
            raise cdp.CDPError("Browser.setDownloadBehavior: not supported")
        return {}
    monkeypatch.setattr(cdp.subprocess, "Popen", lambda args, **k: P())
    monkeypatch.setattr(cdp.Browser, "call", call)
    monkeypatch.setattr(cdp.Browser, "_reader", lambda self: None)
    cdp.Browser("127.0.0.1:1", binary="/x", profile_dir=str(tmp_path / "p")).close()
    assert ("Browser.setDownloadBehavior", {"behavior": "deny"}) in calls
    prefs = json.loads((tmp_path / "p" / "Default" / "Preferences").read_text())
    assert prefs["download"]["default_directory"].startswith(str(tmp_path / "p"))
    monkeypatch.setattr(cdp.Browser, "_refuse", True, raising=False)
    with pytest.raises(cdp.CDPError, match="did not start"):
        cdp.Browser("127.0.0.1:1", binary="/x", profile_dir=str(tmp_path / "q"))
