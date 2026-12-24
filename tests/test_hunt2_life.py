"""Second bug hunt, group life: plugins that exit or have a wrong form, the WebSocket Repeater's bytes and scope, the
last OAST poll, and closing Blackwall while something still waits for a target."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import subprocess
import sys
import textwrap
import threading
import time
import types
from pathlib import Path

import pytest
from conftest import _free_port
from test_hunt_ui import _page
from test_ws_repeater import _WsServer

from blackwall import active, cdp, cli, config, db, desktop, launch, plugins, project
from blackwall.web import intruder_routes, oast_routes, project_routes, raw_routes


# -- plugins (ws-0, ws-4) ---------------------------------------------------------------------------
@pytest.fixture
def plugin(tmp_path, monkeypatch):
    """plugin(name, source): writes and enables a plugin file."""
    before = dict(config.load())
    log = []
    monkeypatch.setattr(plugins, "PLUGIN_DIR", tmp_path)
    monkeypatch.setattr(config, "dir_pin_ok", lambda *a: True)
    monkeypatch.setattr(plugins, "_state", {"loaded": {}, "sig": None, "checked": 0.0, "errors": {}})

    def write(name, source):
        (tmp_path / f"{name}.py").write_text("from blackwall.plugin_api import *\nimport sys\n" + textwrap.dedent(source))
        config.save(dict(config.load(), plugins={"enabled": sorted({*config.load()["plugins"]["enabled"], name})}))
        plugins._state["checked"] = 0.0
        plugins.set_sink(lambda pid, level, msg: log.append((pid, level, msg)), "web")
        return log
    yield write
    config.save(before)


EXITS = """
    class P(Plugin):
        id = "exits"
        def on_request(self, req, ctx):
            req.method = "CHANGED"
            sys.exit("no key")
        def on_response(self, req, resp, ctx): sys.exit("no key")
        def passive_check(self, req, resp): sys.exit("no key")
        async def active_check(self, point): sys.exit("no key")
        def run(self, params): sys.exit("no key")
"""


def test_a_plugin_that_exits_in_a_hook_does_not_end_the_program(plugin, api):
    log = plugin("exits", EXITS)
    assert plugins.run_request("proxy", "GET", "http://a.test/", [], None) == ("GET", "http://a.test/", [], None, False)
    req, resp = plugins.Request("GET", "http://a.test/"), plugins.Response(200)
    assert plugins.run_response("proxy", req, resp) is False
    assert plugins.passive(req, resp) == []
    ctx = types.SimpleNamespace(base=types.SimpleNamespace(url="http://a.test/"), baseline=None)
    ip = types.SimpleNamespace(kind="query", name="a", value="1", label="a")
    asyncio.run(active._run_plugins({"state": "running"}, ctx, ip, None))
    r = api.post("/api/plugins/exits/run", json={"params": {}})
    assert r.status_code == 400 and "no key" in r.json()["detail"]
    failed = [m for _, level, m in log if level == "error"]
    assert [h for h in plugins.HOOKS if any(f"exits.{h} " in m and "no key" in m for m in failed)] == list(plugins.HOOKS)


def test_a_plugin_that_exits_on_import_is_a_load_error_that_can_be_switched_off(plugin, api):
    plugin("dep", 'sys.exit("pip install jose first")')
    assert plugins.run_request("proxy", "GET", "http://a.test/", [], None)[4] is False
    r = api.get("/api/plugins")
    assert r.status_code == 200
    (f,) = r.json()["files"]
    assert f["enabled"] and f["load_error"] == "SystemExit: pip install jose first"
    assert api.post("/api/plugins/enable", json={"file": "dep", "enabled": False}).json() == {"enabled": [], "error": None}


def test_a_cancelled_scan_is_not_a_plugin_error(plugin):
    plugin("slow", """
        import asyncio
        class P(Plugin):
            async def active_check(self, point): raise asyncio.CancelledError
    """)
    ctx = types.SimpleNamespace(base=types.SimpleNamespace(url="http://a.test/"), baseline=None)
    ip = types.SimpleNamespace(kind="query", name="a", value="1", label="a")

    async def run():
        with pytest.raises(asyncio.CancelledError):
            await active._run_plugins({"state": "running"}, ctx, ip, None)
    asyncio.run(run())


@pytest.mark.parametrize("fields", ["['token']", "[{'name': 'token', 'label': 'Token'}]", "'token'", "5"])
def test_wrong_plugin_fields_are_that_files_load_error(plugin, api, fields):
    plugin("good", "class G(Plugin):\n    fields = [Field('q')]\n    def run(self, p): return 'x'")
    plugin("bad", f"class B(Plugin):\n    fields = {fields}\n    def run(self, p): return 'x'")
    r = api.get("/api/plugins")
    assert r.status_code == 200
    errors = {f["file"]: f["load_error"] for f in r.json()["files"]}
    assert errors["good"] is None and "Field" in errors["bad"]
    assert [p["file"] for p in r.json()["loaded"]] == ["good"]
    assert "Field" in api.post("/api/plugins/enable", json={"file": "bad", "enabled": True}).json()["error"]


def test_a_plugin_field_default_that_is_no_json_is_shown_as_text(plugin, api):
    plugin("odd", "class O(Plugin):\n    fields = [Field('a', default=float('nan')), Field('b', default=b'\\xff'),"
                  " Field('c', type='checkbox', default=True), Field('d', default=object)]")
    r = api.get("/api/plugins")
    assert r.status_code == 200
    (p,) = r.json()["loaded"]
    assert [f["default"] for f in p["fields"]] == ["nan", "b'\\xff'", True, "<class 'object'>"]
    # changed later, by the plugin itself: still only its own problem
    plugins.current()[0].fields = ["x"]
    r = api.get("/api/plugins")
    assert r.status_code == 200 and "Field" in r.json()["files"][0]["load_error"]


HALF = "\\ud800"        # as written in the plugin's source: half of an emoji, which no answer can carry


@pytest.mark.parametrize("source", [
    f"fields = [Field('{HALF}')]", f"fields = [Field('a', label='{HALF}')]", f"fields = [Field('a', type='{HALF}')]",
    f"name = '{HALF}'", f"id = '{HALF}'", f"description = '{HALF}'", f"raise ValueError('{HALF}')"])
def test_a_plugin_text_that_no_answer_can_carry_is_shown_escaped(plugin, api, source):
    plugin("half", f"class H(Plugin):\n    {source}\n    def run(self, p): return 'x'")
    assert api.post("/api/plugins/enable", json={"file": "half", "enabled": True}).status_code == 200
    r = api.get("/api/plugins")
    assert r.status_code == 200 and HALF in json.dumps(r.json()).replace("\\\\", "\\")


def test_a_plugin_result_or_error_that_no_answer_can_carry_is_shown_escaped(plugin, api):
    plugin("res", f"class R(Plugin):\n    id = 'res'\n    def run(self, p):\n        if p: raise ValueError('{HALF}')\n"
                  f"        return '{HALF}'")
    assert api.post("/api/plugins/res/run", json={"params": {}}).json() == {"result": HALF}
    r = api.post("/api/plugins/res/run", json={"params": {"a": 1}})
    assert r.status_code == 400 and HALF in r.json()["detail"]


def test_the_plugins_screen_says_that_the_list_could_not_be_loaded():
    out = _page("""engine = (m, u) => u === "/api/plugins" ? [500, {}] : u.startsWith("/api/plugins/log") ? { log: [] } : undefined;
      await plLoad();
      done([$("#pl-files").textContent, t("pl.loadFailed")]);""")
    assert out[1] != "pl.loadFailed" and out[1] in out[0]


# -- WebSocket Repeater (ws-5, ws-10) -----------------------------------------------------------------
@pytest.fixture
def ws_server():
    srv = _WsServer()
    yield srv
    srv.sock.close()


def test_ws_repeater_sends_non_ascii_headers_and_urls_as_the_http_repeater(api, ws_server):
    r = api.post("/api/wsrep/open", json={"url": f"ws://127.0.0.1:{ws_server.port}/echo?ad=Şule",
                                          "headers": [["Cookie", "ad=Şule"]]}).json()
    try:
        assert r["state"] == "open", r["error"]
        assert "GET /echo?ad=%C5%9Eule HTTP/1.1\r\n" in r["handshake"]
        assert "Cookie: ad=Şule\r\n".encode() in r["handshake"].encode("latin-1")
        conn = db.connect()
        try:
            row = conn.execute("SELECT req_headers FROM flows WHERE source='ws-repeater' ORDER BY id DESC").fetchone()
        finally:
            conn.close()
        assert ["Cookie", "ad=Şule"] in json.loads(row[0])
    finally:
        api.post(f"/api/wsrep/{r['id']}/close")


def test_ws_repeater_says_what_is_wrong_with_a_non_ascii_subprotocol(api, ws_server):
    r = api.post("/api/wsrep/open", json={"url": f"ws://127.0.0.1:{ws_server.port}/",
                                          "headers": [["Sec-WebSocket-Protocol", "çat"]]}).json()
    assert r["state"] == "error" and "ASCII" in r["error"] and "codec" not in r["error"]


def test_ws_repeater_does_not_send_to_a_host_that_left_the_scope(api, ws_server):
    before = dict(config.load())
    r = api.post("/api/wsrep/open", json={"url": f"ws://127.0.0.1:{ws_server.port}/", "headers": []}).json()
    send = f"/api/wsrep/{r['id']}/send"
    try:
        assert api.post(send, json={"text": "a"}).status_code == 200
        config.save(dict(before, scope_enabled=True, allowed_hosts=["other.test"]))
        refused = api.post(send, json={"text": "late"})
        assert refused.status_code == 403 and "127.0.0.1" in refused.json()["detail"]
        log = api.get(f"/api/wsrep/{r['id']}").json()        # it can still be read, and closed
        assert "late" not in [m["text"] for m in log["messages"]] and log["state"] == "open"
        config.save(before)                                 # the scope edit was a mistake: the connection is still there
        assert api.post(send, json={"text": "b"}).status_code == 200
    finally:
        config.save(before)
        assert api.post(f"/api/wsrep/{r['id']}/close").json()["state"] == "closed"


# -- OAST: Stop (ws-11) --------------------------------------------------------------------------------
class _Oast:
    correlation_id = "c"

    def __init__(self, waiting=()) -> None:
        self.waiting, self.calls = list(waiting), []
        self.hold = None                # an Event: poll waits for it
        self.polling = threading.Event()

    def poll(self):
        self.calls.append("poll")
        got, self.waiting = self.waiting, []
        self.polling.set()
        if self.hold:
            self.hold.wait(20)
        return got

    def deregister(self):
        self.calls.append("deregister")


@pytest.fixture
def oast_session(monkeypatch):
    def start(client, **more):
        rec = {"label": "abclabel", "nonce": "n1", "note": "", "url": "abclabel.oast.test", "hits": 0}
        for k, v in dict(client=client, polling=True, task=None, poll=None, interval=60, error=None, interactions=[],
                         next_index=0, urls=[rec], server="s", normalize=lambda raw: {
                             "full_id": raw, "protocol": "http", "q_type": "", "remote_address": "", "timestamp": ""},
                         **more).items():
            monkeypatch.setitem(oast_routes.OAST_STATE, k, v)
        return oast_routes.OAST_STATE
    return start


async def _until(cond):
    for _ in range(2000):
        if cond():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("did not happen")


def test_stop_fetches_the_interactions_since_the_last_poll(oast_session):
    client = _Oast()
    st = oast_session(client)

    async def run():
        st["task"] = asyncio.create_task(oast_routes._oast_loop())
        await _until(lambda: st["poll"] and st["poll"].done())
        client.waiting = ["abclabel"]
        assert await oast_routes.api_oast_stop() == {"ok": True, "last_poll": True}
    asyncio.run(run())
    assert [(i["full_id"], i["matched"]) for i in st["interactions"]] == [("abclabel", True)]
    assert st["urls"][0]["hits"] == 1
    assert client.calls == ["poll", "poll", "deregister"] and st["client"] is None


def test_stop_keeps_what_a_running_poll_has_already_taken_from_the_server(oast_session):
    client = _Oast(["abclabel"])
    client.hold = threading.Event()
    st = oast_session(client)

    async def run():
        st["task"] = asyncio.create_task(oast_routes._oast_loop())
        await _until(client.polling.is_set)
        stop = asyncio.create_task(oast_routes.api_oast_stop())
        await _until(lambda: not st["polling"])
        assert client.calls == ["poll"]             # never two at once
        client.hold.set()
        assert (await stop)["last_poll"] is True
    asyncio.run(run())
    assert [i["full_id"] for i in st["interactions"]] == ["abclabel"]


def test_stop_does_not_wait_long_for_a_silent_server_and_says_so(oast_session, monkeypatch):
    monkeypatch.setattr(oast_routes, "LAST_POLL_WAIT", 0.05, raising=False)
    client = _Oast(["abclabel"])
    client.hold = threading.Event()
    st = oast_session(client)

    async def run():
        assert await oast_routes.api_oast_stop() == {"ok": True, "last_poll": False}
        assert client.calls == ["poll", "deregister"] and st["client"] is None
        client.hold.set()                           # its late answer belongs to no session any more
    asyncio.run(run())
    assert st["interactions"] == []


class _NewOast(_Oast):
    correlation_id = "new"
    refuse = False

    def __init__(self, **k) -> None:
        super().__init__()

    def register(self):
        if self.refuse:
            raise oast_routes.oast.InteractshError("refused")

    def new_url(self):
        return "newlabel.oast.test"


def test_start_over_a_running_session_returns_what_that_session_still_got(oast_session, monkeypatch):
    monkeypatch.setattr(oast_routes.oast, "InteractshClient", _NewOast)
    client = _Oast(["abclabel"])
    st = oast_session(client, backend="interactsh", started_at=None)

    async def run():
        r = await oast_routes.api_oast_start(oast_routes.OastStart(server="new.test"))
        st["task"].cancel()
        again = await oast_routes.api_oast_stop()
        assert again["ok"]
        return r, await oast_routes.api_oast_start(oast_routes.OastStart(server="new.test")), st["task"].cancel()
    first, second, _ = asyncio.run(run())
    old = first["replaced"]
    assert [(i["full_id"], i["matched"]) for i in old["interactions"]] == [("abclabel", True)]
    assert old["urls"][0]["hits"] == old["count"] == 1 and old["last_poll"] is True and old["server"] == "s"
    assert first["interactions"] == [] and [u["url"] for u in first["urls"]] == ["newlabel.oast.test"]
    assert second["replaced"] is None                       # the first one had been stopped


def test_a_start_that_fails_leaves_the_old_sessions_interactions_in_the_list(oast_session, monkeypatch):
    monkeypatch.setattr(oast_routes.oast, "InteractshClient", _NewOast)
    monkeypatch.setattr(_NewOast, "refuse", True)
    st = oast_session(_Oast(["abclabel"]), backend="interactsh")
    with pytest.raises(oast_routes.HTTPException):
        asyncio.run(oast_routes.api_oast_start(oast_routes.OastStart(server="new.test")))
    s = oast_routes._oast_status()
    assert not s["active"] and not s["polling"] and [i["full_id"] for i in s["interactions"]] == ["abclabel"]
    assert st["urls"][0]["hits"] == 1


def test_a_failed_last_poll_is_told_on_the_screen():
    out = _page("""const seen = [];
      engine = (m, u) => u === "/api/oast/stop" ? (seen.push($("#oast-state").textContent), { ok: true, last_poll: false })
        : u === "/api/oast/status" ? { active: false, polling: false, urls: [], interactions: [], count: 0 } : undefined;
      await $("#oast-stop").onclick();
      done([seen[0], $("#oast-state").textContent, t("js.oastStopping"), t("js.oastLastPollFailed")]);""")
    assert out[0] == out[2] != "js.oastStopping" and out[3] in out[1] and out[3] != "js.oastLastPollFailed"


# -- closing Blackwall (life-0) ------------------------------------------------------------------------
def test_end_jobs_cancels_every_running_job_and_waits_for_it(monkeypatch):
    ended, closed = [], []
    job, raw = {"state": "running"}, {"state": "running"}
    monkeypatch.setitem(intruder_routes.INTRUDER_JOBS, "life", job)
    monkeypatch.setitem(raw_routes.RAW_JOBS, "life", raw)
    monkeypatch.setattr(project_routes, "_STOP_GRACE", 0.02)
    gone = threading.Event()
    monkeypatch.setattr(cdp, "close_all", lambda: (closed.append(1), gone.set()))

    async def _run_intruder():          # (the tasks are known by their names) waits for a slow answer
        try:
            await asyncio.sleep(60)
        finally:
            ended.append("intruder")

    async def _run_domscan():           # its thread waits for a browser
        await asyncio.to_thread(gone.wait, 20)
        ended.append("dom")

    async def run():
        tasks = [asyncio.create_task(_run_intruder()), asyncio.create_task(_run_domscan())]
        await asyncio.sleep(0)
        await project_routes.end_jobs()
        assert all(t.done() for t in tasks)
    asyncio.run(run())
    assert job["state"] == raw["state"] == "cancelled" and sorted(ended) == ["dom", "intruder"] and closed == [1]


def test_the_web_server_ends_its_jobs_before_it_stops(monkeypatch):
    monkeypatch.setattr(logging.getLogger("uvicorn.error"), "level", logging.WARNING)
    monkeypatch.setenv("WEB_PORT", "1")
    port = _free_port()
    web = launch.WebServer("127.0.0.1", port)
    assert web.server.config.timeout_graceful_shutdown       # an open request does not hold it for ever
    seen = []

    async def end_jobs():
        seen.append((asyncio.get_running_loop() is web.loop, web.server.should_exit))
    monkeypatch.setattr(project_routes, "end_jobs", end_jobs)
    web.start()
    try:
        assert launch.wait_port("127.0.0.1", port)
    finally:
        web.stop()
        from blackwall import netguard
        getattr(netguard, "_own_registered", set()).discard(("127.0.0.1", port))
    assert seen == [(True, False)] and not web.thread.is_alive()


_ENTRY = """
import signal, sys, threading
from concurrent.futures import ThreadPoolExecutor
from blackwall import cli, launch
pool = ThreadPoolExecutor(1)
def run(args):
    pool.submit(threading.Event().wait, 60)         # a worker that waits for a target
    print("cleaned up")
    if "{how}" == "raise": raise RuntimeError("window")
    return {status}
cli.run_headless = run
sys.argv = ["blackwall", "--headless", "--web-port", "1801", "--proxy-port", "1802"]
sys.exit(cli.main())
"""


@pytest.mark.parametrize("how, status, code", [("return", 0, 0), ("return", 1, 1), ("raise", 0, 1)])
def test_a_waiting_worker_thread_does_not_keep_the_process(tmp_path, how, status, code):
    env = dict(os.environ, BLACKWALL_DB=str(tmp_path / "b.db"), BLACKWALL_CONFIG=str(tmp_path / "c.json"),
               PYTHONPATH=str(Path(__file__).resolve().parent.parent))
    out = subprocess.run([sys.executable, "-c", _ENTRY.format(how=how, status=status)], env=env, capture_output=True,
                         text=True, timeout=45)
    assert out.returncode == code and out.stdout == "cleaned up\n", out.stderr
    assert ("RuntimeError: window" in out.stderr) == (how == "raise")


def test_main_called_with_arguments_returns_to_its_caller(monkeypatch):
    monkeypatch.setattr(cli, "configure_env", lambda args: None)
    monkeypatch.setattr(cli, "run_headless", lambda args: 7)
    assert cli.main(["--headless"]) == 7


def test_the_process_does_not_end_while_a_project_is_being_opened(monkeypatch):
    order, opening, go = [], threading.Event(), threading.Event()

    def slow():
        opening.set()
        go.wait(20)
        order.append("opened")
    t = threading.Thread(target=project._whole(slow))
    t.start()
    assert opening.wait(20)
    monkeypatch.setattr(launch.os, "_exit", lambda status: order.append(status))
    end = threading.Thread(target=launch.end_process, args=(0,))
    end.start()
    end.join(0.05)
    assert order == []
    go.set()
    t.join(20)
    end.join(20)
    assert order == ["opened", 0]


@pytest.mark.parametrize("loaded", [None, types.ModuleType("blackwall.project")])
def test_the_process_ends_also_before_the_project_code_is_loaded(monkeypatch, loaded):
    """A signal during start-up: nothing imported yet, or in the middle of the import."""
    ended = []
    monkeypatch.setattr(launch.os, "_exit", ended.append)
    monkeypatch.delattr("blackwall.project")
    monkeypatch.setitem(sys.modules, "blackwall.project", loaded)
    launch.end_process(0)
    assert ended == [0]


@pytest.fixture
def window(monkeypatch):
    """window(start, stop): desktop.run with a stub window; ``start(closed)`` is its main loop, ``stop`` the server's."""
    handlers = []
    kept = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    webview = types.ModuleType("webview")

    class Closed:
        def __iadd__(self, fn):
            handlers.append(fn)
            return self
    webview.create_window = lambda *a, **k: types.SimpleNamespace(events=types.SimpleNamespace(closed=Closed()))
    monkeypatch.setitem(sys.modules, "webview", webview)
    monkeypatch.setattr(desktop, "_configure_qtwebengine", lambda: None)
    monkeypatch.setenv("WEB_PORT", "1")

    def run(start, stop):
        webview.start = lambda **k: start(handlers[0])
        web = types.SimpleNamespace(start=lambda: None, stop=stop)
        for name, v in {"claim_instance": lambda *a: None, "start_proxy": lambda *a: "proxy",
                        "WebServer": lambda *a: web, "stop_proxy": lambda p: None, "close_browsers": lambda: None,
                        "wait_port": lambda *a, **k: True, "login_url": lambda *a: "u"}.items():
            monkeypatch.setattr(launch, name, v)
        return desktop.run(argparse.Namespace(listen_host="127.0.0.1", web_port=1, proxy_port=2, agent_proxy_port=3))
    yield run
    for s, h in kept.items():
        signal.signal(s, h)


def test_the_closed_windows_cleanup_is_waited_for(window):
    """pywebview runs the ``closed`` handlers in a thread; the process ends when run() returns."""
    log, stopping = [], threading.Event()

    def start(closed):
        threading.Thread(target=closed).start()
        assert stopping.wait(20)

    def stop():
        stopping.set()
        time.sleep(0.1)
        log.append("web stopped")
    assert window(start, stop) == 0
    assert log == ["web stopped"]


@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM", "SIGHUP"])
def test_a_signal_to_the_desktop_waits_for_a_project_that_is_being_opened(window, monkeypatch, name):
    order, opening, go = [], threading.Event(), threading.Event()
    if name == "SIGHUP":
        signal.signal(signal.SIGHUP, signal.SIG_DFL)        # under nohup it stays ignored

    class Exit(BaseException): ...

    def end(status):
        order.append(status)
        raise Exit
    settle = project.settle

    def settle_and_go(timeout):         # the open goes on only once the exit waits for it
        go.set()
        settle(timeout)

    def slow():
        opening.set()
        go.wait(20)
        order.append("opened")
    t = threading.Thread(target=project._whole(slow))

    def start(closed):
        t.start()
        assert opening.wait(20)
        signal.getsignal(getattr(signal, name))(getattr(signal, name), None)
    monkeypatch.setattr(project, "settle", settle_and_go)
    monkeypatch.setattr(launch.os, "_exit", end)
    with pytest.raises(Exit):
        window(start, lambda: order.append("web stopped"))
    go.set()
    t.join(20)
    assert order == ["web stopped", "opened", 0]
