"""v1.0.3: one engine per data folder, no unauthenticated API description, late CDP answers, open dialogs,
blank single-page apps, CSRF fields in nested JSON and multipart bodies."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

from blackwall import active, agentbrowser, authz, cdp, launch
from conftest import _free_port
from test_agentbrowser import fake   # noqa: F401 - fixture

ROOT = Path(__file__).resolve().parent.parent


# -- one engine per data folder -------------------------------------------------------------------
def _engine(folder: Path, web: int, proxy: int, agent: int) -> subprocess.Popen:
    env = {k: v for k, v in os.environ.items() if not k.startswith("BLACKWALL_") and k not in ("WEB_PORT", "PROXY_PORT", "AGENT_PROXY_PORT")}
    return subprocess.Popen([sys.executable, str(ROOT / "app.py"), "--headless", "--db", str(folder / "blackwall.db"),
                             "--web-port", str(web), "--proxy-port", str(proxy), "--agent-proxy-port", str(agent)],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def _wait_up(engine: subprocess.Popen, web: int) -> None:
    """The engine gives a slow machine 90 s; one that has ended says why."""
    deadline = time.time() + 100
    while not launch.wait_port("127.0.0.1", web, 0.5):
        assert engine.poll() is None, engine.communicate()[0]
        assert time.time() < deadline, "the engine runs, but its web port does not open"


class _SlowWeb:
    def __init__(self, seconds: float, port: int, opens: bool) -> None:
        self.thread = threading.Thread(target=self._run, args=(seconds, port, opens), daemon=True)
        self.end = threading.Event()
        self.thread.start()

    def _run(self, seconds: float, port: int, opens: bool) -> None:
        time.sleep(seconds)
        if opens:
            with socket.create_server(("127.0.0.1", port)):
                self.end.wait(20)


def test_a_web_server_still_starting_is_waited_for_and_a_dead_one_is_not():
    """The engine gave up after 20 s although its web server was still starting (a busy CI machine)."""
    port = _free_port()
    slow = _SlowWeb(1.5, port, True)
    assert launch.wait_web("127.0.0.1", port, slow)
    slow.end.set()
    t0 = time.monotonic()
    assert not launch.wait_web("127.0.0.1", _free_port(), _SlowWeb(0.1, 0, False)) and time.monotonic() - t0 < 10
    never = _SlowWeb(5, 0, False)
    assert not launch.wait_web("127.0.0.1", _free_port(), never, timeout=0.6)
    stop = threading.Event()
    stop.set()
    assert not launch.wait_web("127.0.0.1", _free_port(), never, stop=stop)


def test_a_second_start_does_not_break_the_running_engine(tmp_path):
    """The second start used to publish new tokens and only then fail on the busy port: the running engine
    answered 401 to every MCP call from then on."""
    web, proxy, agent = _free_port(), _free_port(), _free_port()
    first = _engine(tmp_path, web, proxy, agent)
    try:
        _wait_up(first, web)
        token = tmp_path / "blackwall_agent_token"
        before = token.read_text()

        def status() -> int:
            return httpx.get(f"http://127.0.0.1:{web}/api/flows?limit=1",
                             headers={"X-Blackwall-Token": token.read_text()}).status_code
        assert status() == 200
        # same ports; then other ports but the same data folder (the port check alone would let it start)
        for ports in ((web, proxy, agent), (_free_port(), _free_port(), _free_port())):
            second = _engine(tmp_path, *ports)
            out, _ = second.communicate(timeout=40)
            assert second.returncode == 1 and "already running" in out and "Login" not in out
            assert token.read_text() == before and status() == 200
        # another data folder on a busy port: refused too, and it writes no token either
        other = tmp_path / "other"
        other.mkdir()
        third = _engine(other, web, _free_port(), _free_port())
        out, _ = third.communicate(timeout=40)
        assert third.returncode == 1 and f"Port {web}" in out and not (other / "blackwall_agent_token").exists()
    finally:
        first.terminate()
        first.communicate(timeout=20)
    again = _engine(tmp_path, web, proxy, agent)      # a clean stop leaves nothing that blocks the next start
    try:
        _wait_up(again, web)
    finally:
        again.terminate()
        again.communicate(timeout=20)


def test_api_description_is_not_served(api):
    for path in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
        assert api.get(path).status_code == 404, path


# -- cdp: late answers ----------------------------------------------------------------------------
def test_answers_that_come_after_the_timeout_are_dropped():
    b = object.__new__(cdp.Browser)
    b._cond, b._lock, b._next, b._closed, b.timeout = threading.Condition(), threading.Lock(), 0, False, 5.0
    b._pending, b._waiting, b._events, b._base = {}, set(), [], 0

    class Pipe:
        def write(self, data):
            msg = json.loads(data.rstrip(b"\0"))
            if msg["method"] == "Fast":
                b._push({"id": msg["id"], "result": {"ok": 1}})
    b._w = Pipe()
    with pytest.raises(cdp.CDPError, match="timeout"):
        b.call("Slow", timeout=0.05)
    b._push({"id": 1, "result": {"big": "x"}})
    assert b._pending == {} and b._waiting == set()
    assert b.call("Fast") == {"ok": 1} and b._pending == {} and b._waiting == set()


def test_reader_ends_quietly_when_the_pipe_was_closed():
    b = object.__new__(cdp.Browser)
    b._cond, b._closed = threading.Condition(), False
    r, w = os.pipe()
    b._r = os.fdopen(r, "rb", buffering=0)
    b._r.close()
    os.close(w)
    b._reader()
    assert b._closed is True


# -- agent browser: a dialog left open for the user -----------------------------------------------
def _user_dialog(s, msg="Leave?"):
    s._grace_until = 0.0
    s._on_event({"method": "Page.javascriptDialogOpening", "sessionId": s.sid,
                 "params": {"type": "confirm", "message": msg}})


def test_a_tab_with_an_open_dialog_is_not_waited_for(fake, tmp_path):   # noqa: F811
    s = agentbrowser.AgentSession("D", "127.0.0.1:8081", profile=tmp_path / "p")
    fb = fake.instances[0]
    _user_dialog(s)
    s._sid_target["S-auto"] = "T1"      # the watcher's own session of the tab reports the same dialog again
    s._on_event({"method": "Page.javascriptDialogOpening", "sessionId": "S-auto",
                 "params": {"type": "confirm", "message": "Leave?"}})
    assert len(s.take_dialogs()) == 1
    fb.calls.clear()
    out = s.info()
    assert out["alive"] is False and "waits for the user" in out["error"] and "Leave?" in out["error"]
    for act in (lambda: s.evaluate("1"), lambda: s.nav("http://target.test/")):
        with pytest.raises(agentbrowser.AgentBrowserError, match="browser_list"):
            act()
    assert not {"Runtime.evaluate", "Page.navigate"} & set(fb.names())     # nothing sent that would hang
    fb.pages.append({"targetId": "T2", "type": "page", "url": "http://t2/"})
    assert s.info()["target"] == "T2"                                      # another tab answers: go there
    s._attach("T1")
    s._on_event({"method": "Page.javascriptDialogClosed", "sessionId": s.sid, "params": {"result": True}})
    out = s.info()                                                         # answered: the tab works again
    assert out["alive"] is True and out["target"] == "T1"
    s.close()


# -- agent browser: single-page app ---------------------------------------------------------------
def _nav_with_blank(fake, tmp_path, monkeypatch, answers):   # noqa: F811
    monkeypatch.setattr(agentbrowser, "RENDER_WAIT", 0.4)
    s = agentbrowser.AgentSession("N", "127.0.0.1:8081", profile=tmp_path / "p")
    fb, orig, seen = fake.instances[0], fake.instances[0].call, []

    def call(method, params=None, session=None, timeout=None):
        if method == "Runtime.evaluate" and params["expression"] == agentbrowser._BLANK_JS:
            seen.append(1)
            return {"result": {"value": answers[min(len(seen), len(answers)) - 1]}}
        return orig(method, params, session, timeout)
    fb.call = call
    out = s.nav("http://target.test/")
    s.close()
    return out, len(seen)


def test_nav_waits_for_the_first_text_of_a_scripted_page(fake, tmp_path, monkeypatch):   # noqa: F811
    out, n = _nav_with_blank(fake, tmp_path, monkeypatch, [True, True, False])
    assert n == 3 and "render_note" not in out


def test_nav_of_a_drawn_page_costs_one_check_and_a_blank_one_is_named(fake, tmp_path, monkeypatch):   # noqa: F811
    out, n = _nav_with_blank(fake, tmp_path, monkeypatch, [False])
    assert n == 1 and "render_note" not in out
    fake.instances.clear()
    t = time.monotonic()
    out, _ = _nav_with_blank(fake, tmp_path, monkeypatch, [True])
    assert "browser_text" in out["render_note"] and time.monotonic() - t < 5


# -- authz: CSRF fields in nested JSON and multipart ----------------------------------------------
RX = authz.csrf_regex()


def _swap(ctype, priv, low, low_ctype=None):
    fields = authz.body_csrf_fields(low, [("Content-Type", low_ctype or ctype)], RX)
    base = active.Base("POST", "http://t.test/", [("Content-Type", ctype), ("Content-Length", str(len(priv)))], priv)
    out, names = authz.swap_body_csrf(base, fields)
    assert dict(out.headers)["Content-Length"] == str(len(out.body))
    return out.body, names


def test_nested_json_csrf_field_is_swapped():
    priv = b'{"name":"x","meta":{"_csrf":"A","n":1},"items":[{"csrfToken":"A2"}],"csrf":{"token":"A3"},"x":{"csrf":{"on":1}}}'
    low = b'{"meta":{"_csrf":"BB"},"items":[{"csrfToken":"B2"}],"csrf":{"token":"B3"},"x":{"csrf":{"on":2}},"name":"y"}'
    body, names = _swap("application/json", priv, low)
    assert json.loads(body) == {"name": "x", "meta": {"_csrf": "BB", "n": 1}, "items": [{"csrfToken": "B2"}],
                                "csrf": {"token": "B3"}, "x": {"csrf": {"on": 1}}}
    assert names == ["meta._csrf", "items.0.csrfToken", "csrf"]
    # the same name at another depth is another field: not touched
    assert _swap("application/json", b'{"_csrf":"A"}', b'{"meta":{"_csrf":"B"}}') == (b'{"_csrf":"A"}', [])


def _mp(b, token, blob=b"\x00\xff\r\n\x89PNG", eol=b"\r\n"):
    return eol.join([b"--" + b, b'Content-Disposition: form-data; name="_csrf"', b"", token,
                     b"--" + b, b'Content-Disposition: form-data; name="csrf_file"; filename="a.png"',
                     b"Content-Type: image/png", b"", blob,
                     b"--" + b, b'Content-Disposition: form-data; name="title"', b"", b"hello", b"--" + b + b"--", b""])


def test_multipart_csrf_field_is_swapped_and_files_stay_byte_exact():
    ct = "multipart/form-data; boundary="
    assert _swap(ct + "XX", _mp(b"XX", b"A"), _mp(b"YY", b"B-long"), ct + '"YY"') == (_mp(b"XX", b"B-long"), ["_csrf"])
    assert _swap(ct + "XX", _mp(b"XX", b""), _mp(b"YY", b"B"), ct + "YY") == (_mp(b"XX", b"B"), ["_csrf"])   # empty value
    assert _swap(ct + "XX", _mp(b"XX", b"A"), b"_csrf=B%2B", "application/x-www-form-urlencoded")[0] == _mp(b"XX", b"B+")
    assert _swap(ct + "XX", _mp(b"XX", b"A"), b"title=z", "application/x-www-form-urlencoded") == (_mp(b"XX", b"A"), [])
    assert authz.body_csrf_fields(b"junk", [("Content-Type", "multipart/form-data")], RX) == []
