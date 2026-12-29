"""Third hunt, review of the second sweep's fixes: what they broke or left half done."""
from __future__ import annotations

import json
import os
import signal
import socket
import ssl
import time
from types import SimpleNamespace

import h2.config
import h2.connection
import httpx
import pytest
from test_hunt2_proof import _proven_idor, _verify, web  # noqa: F401 - fixtures
from test_hunt2_proxy import OK, conn, mlog, origin, settings  # noqa: F401 - fixtures
from test_hunt3_proxy import free, network, upstream  # noqa: F401 - fixtures
from test_hunt3_tarama2 import Tunnel

from blackwall import agentpolicy, config, db, hunt_agent, netcfg, project, proof, session
from blackwall.web import project_routes


# -- the proxy -------------------------------------------------------------------------------------------------------
def test_a_way_out_that_was_refused_first_still_closes_the_open_connections(proxy, network, settings, conn, upstream, origin):  # noqa: F811
    """The new upstream came with a listener on a taken address: refused as a whole. Without that listener it is taken,
    and only then is the way out another one."""
    network()
    o = origin(r=[OK, OK])

    def get(s):
        s.sendall(b"GET http://127.0.0.1:%d/r HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % (o.port, o.port))
        data = b""
        while b"\r\n\r\nok" not in data:
            data += (more := s.recv(65536))
            assert more, data
    with socket.create_connection(("127.0.0.1", proxy), 5) as s:
        s.settimeout(10)
        get(s)
        up = f"http://127.0.0.1:{upstream.port}"
        settings(network=netcfg.normalize_settings({"upstream": up, "reverse": [f"http://127.0.0.1:{o.port}@{proxy}"]}))
        end = time.monotonic() + 10
        while "same address" not in (json.loads(conn.execute(
                "SELECT value FROM proxy_status WHERE key='network'").fetchone()[0])["error"] or ""):
            assert time.monotonic() < end
            time.sleep(0.05)
        get(s)                                      # nothing was applied: the connection stays
        assert len(o.seen) == 2 and not upstream.heads
        network(upstream=up)
        assert s.recv(100) == b""


def test_an_http2_body_gets_its_length_on_the_way_to_the_upstream_too(proxy, network, upstream, origin):  # noqa: F811
    """Framing and the absolute first line are two corrections of the same method."""
    o, port = origin(up=[OK]), free()
    network(reverse=[f"http://127.0.0.1:{o.port}@{port}"], upstream=f"http://127.0.0.1:{upstream.port}", upstream_auth="u:p")
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    t = Tunnel.__new__(Tunnel)
    t.target, t.next = o.port, 1
    t.sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), 5), server_hostname="localhost")
    t.sock.settimeout(10)
    t.c = h2.connection.H2Connection(h2.config.H2Configuration(header_encoding="utf-8"))
    t.c.initiate_connection()
    with t.sock:
        assert t.ask("/up", b"hello=world") == "200"
    head = upstream.heads[0].lower()
    assert head.startswith(b"post http://127.0.0.1:%d/up http/1.1\r\nproxy-authorization: basic " % o.port)
    assert head.count(b"content-length: 11") == 1 and b"transfer-encoding" not in head


# -- session rules -----------------------------------------------------------------------------------------------------
def _retry(monkeypatch, settings, jar: list[str], typed: str, login_ok: bool = True) -> dict:  # noqa: F811
    """The cookies of the last request of a Repeater send whose "invalid" rule ran a login that sets no cookie."""
    settings(scope_enabled=False)
    db.init_db()

    def site(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login" and not login_ok:
            raise httpx.ConnectError("down")
        return httpx.Response(200, stream=httpx.ByteStream(b"please log in"))
    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(site),
                                                          event_hooks=kw.get("event_hooks") or {}))
    c = db.connect()
    try:
        c.execute("DELETE FROM cookie_jar")
        session.jar_store(c, "keep.test", "/", jar)
    finally:
        c.close()
    macro = session.normalize_macro({"name": "login", "steps": [
        {"scheme": "http", "host": "keep.test", "request_text": "GET /login HTTP/1.1\nHost: keep.test\n\n"}]})
    monkeypatch.setattr(session, "_macro_for", lambda rule: macro)
    monkeypatch.setattr(session, "active_rules", lambda *a: [
        session.normalize_rule({"name": "r", "enabled": True, "when": "invalid", "invalid_regex": "please log in",
                                "macro_id": 1, "tools": ["repeater"], "hosts": ["keep.test"]})])
    with httpx.Client() as client:
        _resp, req, _raw, _notes = session.send_sync(
            client, tool="repeater", method="GET", url="http://keep.test/me",
            headers=[("Cookie", typed)], body=None, follow_redirects=False)
    return session._cookie_values(list(req.headers.multi_items()))


def test_a_login_replaces_the_session_and_not_the_cookie_under_test(monkeypatch, settings):  # noqa: F811
    sent = _retry(monkeypatch, settings, ["sid=fresh; Path=/", "role=user; Path=/"], "sid=expired; role=admin")
    assert sent == {"sid": "fresh", "role": "admin"}


def test_a_session_cookie_with_an_unknown_name_is_replaced(monkeypatch, settings):  # noqa: F811
    assert _retry(monkeypatch, settings, ["xq=fresh; Path=/"], "xq=expired") == {"xq": "fresh"}


def test_a_login_that_failed_replaces_nothing(monkeypatch, settings):  # noqa: F811
    assert _retry(monkeypatch, settings, ["sid=old; Path=/"], "sid=typed", login_ok=False) == {"sid": "typed"}


# -- exports -----------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("kind", ["report", "issues", "draft"])
def test_two_reports_of_one_second_do_not_share_a_file(api, tmp_path, monkeypatch, kind):
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "config.json")
    monkeypatch.setattr(project_routes.time, "strftime", lambda f, *a: "20260101-000000")
    files = [api.post("/api/export/save", json={"kind": kind, "text": text}).json()["path"] for text in ("one", "two")]
    assert len(set(files)) == 2 and len(list((tmp_path / "exports").iterdir())) == 2
    assert os.name == "nt" or {os.stat(f).st_mode & 0o777 for f in files} == {0o600}
    if kind == "draft":
        assert [project.Path(f).read_text() for f in files] == ["one", "two"]


def test_an_export_that_ends_between_the_two_looks_is_not_overwritten(tmp_path, monkeypatch):
    real = os.open

    def other_finishes_first(path, *a, **kw):
        if not (tmp_path / "x.har").exists():
            (tmp_path / "x.har").write_text("other")
        return real(path, *a, **kw)
    monkeypatch.setattr(project_routes.os, "open", other_finishes_first)
    path, part = project_routes._reserve(tmp_path, "x", "har")
    assert path.name == "x-2.har" and sorted(p.name for p in tmp_path.iterdir()) == ["x-2.har.part", "x.har"]


# -- proofs --------------------------------------------------------------------------------------------------------------
def test_a_proven_finding_is_not_demoted_when_its_agents_time_ends_during_a_replay(agent_api, web):  # noqa: F811
    fid = _proven_idor(agent_api, web)[0]
    before, seen, page = proof.get(fid)["proof_result"], len(web.seen), web.page

    def last(*a):
        for run in agentpolicy.runs._runs.values():
            run.started -= 10 ** 6
        return page(*a)
    web.page = last
    r = _verify(agent_api, fid)
    assert r["status"] == "proven" and "time budget is over" in r["proof_result"]["reason"], r
    assert len(web.seen) == seen + 1
    now = proof.get(fid)
    assert now["status"] == "proven" and now["proof_result"] == before | {"attempts": 2}


# -- blackwall hunt ----------------------------------------------------------------------------------------------------
@pytest.mark.skipif(os.name == "nt", reason="signals")
def test_an_interrupt_ends_the_wait_for_a_proof_and_the_report_is_written(tmp_path, monkeypatch):
    monkeypatch.setattr(hunt_agent, "PROOF_POLL_S", 0.0)
    f = {"id": 1, "status": "candidate", "title": "t", "proof_result": {"state": "verifying"}}
    calls = []

    def fetch():
        calls.append(1)
        assert len(calls) < 50, "the interrupt was ignored"
        if len(calls) == 3:
            os.kill(os.getpid(), signal.SIGINT)
        return [f]
    before = signal.signal(signal.SIGINT, signal.SIG_IGN)       # as run() leaves it
    try:
        state = hunt_agent.RunState()
        state.finished = True
        args = SimpleNamespace(target="http://t.test/", out=str(tmp_path), max_minutes=None)
        hunt_agent._finish(args, str(tmp_path), time.monotonic(), state, hunt_agent.Findings(str(tmp_path), hunt_agent.Redactor()),
                           hunt_agent.Redactor(), {"assistant": 1}, False, fetch)
        assert len(calls) == 3 and signal.getsignal(signal.SIGINT) is signal.SIG_IGN
    finally:
        signal.signal(signal.SIGINT, before)
    assert (tmp_path / "report.md").exists() and (tmp_path / "result.json").exists()


@pytest.mark.parametrize("why, waits", [("finished", True), ("max_turns_hit", True), ("budget_hit", True),
                                        ("error", True), ("interrupted", False)])
def test_a_proof_that_still_runs_is_waited_for_however_the_agent_ended(tmp_path, monkeypatch, why, waits):
    """A run that ended on its last turn cut the proof off that it had asked for: the finding stayed a candidate."""
    monkeypatch.setattr(hunt_agent, "PROOF_POLL_S", 0.0)
    calls = []

    def fetch():
        calls.append(1)
        through = len(calls) > 3
        return [{"id": 1, "status": "proven" if through else "candidate", "title": "t",
                 "proof_result": {"passed": True} if through else {"state": "verifying"}}]
    state = hunt_agent.RunState()
    if why != "interrupted":
        setattr(state, why, "it broke" if why == "error" else True)
    args = SimpleNamespace(target="http://t.test/", out=str(tmp_path), max_minutes=None)
    hunt_agent._finish(args, str(tmp_path), time.monotonic(), state, hunt_agent.Findings(str(tmp_path), hunt_agent.Redactor()),
                       hunt_agent.Redactor(), {"assistant": 1}, why == "interrupted", fetch)
    result = json.loads((tmp_path / "result.json").read_text())
    assert result["findings_proven"] == (1 if waits else 0)
    assert result["stop_reason"] == {"finished": "done", "max_turns_hit": "max_turns", "error": "error",
                                     "budget_hit": "budget", "interrupted": "interrupted"}[why]
