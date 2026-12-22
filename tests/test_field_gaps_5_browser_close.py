"""Field gap (round 5): ``browser_close`` on a window the user already closed is a clean no-op instead
of a 500. A tiny fake Chromium (a Python script speaking CDP over fds 3/4) makes the dead process real."""
from __future__ import annotations

import os
import signal
import stat
import sys
import time

import pytest

from blackwall import agentbrowser, browser, cdp, mcp_server
from blackwall.mcp_tools import engine as mcp_engine
from test_field_gaps import _ClientOf

# -- 3) browser_close on a window that is already gone -------------------------------------------------
FAKE_CHROMIUM = r'''
import json, os, sys
r, w = os.fdopen(3, "rb", buffering=0), os.fdopen(4, "wb", buffering=0)
buf = b""
while True:
    chunk = r.read(65536)
    if not chunk:
        sys.exit(0)
    buf += chunk
    while b"\0" in buf:
        raw, buf = buf.split(b"\0", 1)
        msg = json.loads(raw)
        m = msg.get("method")
        res = {}
        if m == "Target.getTargets":
            res = {"targetInfos": [{"targetId": "T1", "type": "page", "url": "about:blank"}]}
        elif m == "Target.attachToTarget":
            res = {"sessionId": "S1"}
        elif m == "Runtime.evaluate":
            res = {"result": {"value": "about:blank"}}
        w.write(json.dumps({"id": msg["id"], "result": res}).encode() + b"\0")
        if m == "Browser.close":
            sys.exit(0)
'''


@pytest.fixture
def fake_chromium(tmp_path, monkeypatch):
    exe = tmp_path / "chromium"
    exe.write_text(f"#!{sys.executable}\n" + FAKE_CHROMIUM)
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setattr(browser, "find_browser", lambda: str(exe))
    monkeypatch.setattr(browser, "_mitm_ca", lambda: None)
    monkeypatch.setattr(agentbrowser, "sessions_root", lambda: tmp_path / "ab")
    monkeypatch.setattr("blackwall.web.browser_routes._proxy_listening", lambda port: True)
    monkeypatch.setattr(agentbrowser, "_listening", lambda proxy: True)
    monkeypatch.delenv("AGENT_PROXY_PORT", raising=False)
    monkeypatch.setenv("PROXY_PORT", "8080")
    yield exe
    agentbrowser.manager.close_all()


def _kill(b: cdp.Browser) -> None:
    """What closing the window by hand does to us: the process is gone, the pipe is dead."""
    os.kill(b.proc.pid, signal.SIGKILL)
    b.proc.wait(timeout=5)
    deadline = time.monotonic() + 5
    while b.alive() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not b.alive()


def test_cdp_close_and_call_after_the_browser_died(fake_chromium, tmp_path):
    b = cdp.Browser(binary=str(fake_chromium), profile_dir=str(tmp_path / "p"), timeout=3)
    _kill(b)
    b.close()                                       # was: BrokenPipeError from writing Browser.close
    b.close()                                       # twice is fine too (the pipe is closed by then)
    with pytest.raises(cdp.CDPError):
        b.call("Target.getTargets")                 # transport failures are CDPError, nothing else


def test_browser_close_after_the_user_closed_the_window(api, fake_chromium, monkeypatch):
    monkeypatch.setattr(mcp_engine, "_client", lambda: _ClientOf(api))
    monkeypatch.setattr(mcp_engine, "_check_blackwall_running", lambda: None)
    assert api.post("/api/agent-browser/open", json={"name": "B"}).status_code == 200
    _kill(agentbrowser.manager._sessions["B"].b)
    out = mcp_server.browser_close(name="B")                                   # was: Blackwall API 500
    assert out["closed"] is False and "already closed" in out["reason"]
    assert "B" not in agentbrowser.manager._sessions
    assert mcp_server.browser_close(name="B") == {"closed": False, "reason": "not open"}
    r = api.post("/api/agent-browser/open", json={"name": "B"})                # the same name opens again
    assert r.status_code == 200, r.text
    assert mcp_server.browser_close(name="B") == {"closed": True}
