"""Third bug hunt: a hunt's report and findings.json, the report draft, and the start options of blackwall, hunt and cage."""
from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from test_hunt2_report import _draft

from blackwall import cage, cli, db, desktop, h1report, hunt, hunt_agent, launch, passive, plugins

ROOT = str(Path(cli.__file__).resolve().parent.parent)


# -- the agent's own words in a hunt's report ---------------------------------------------------------
@pytest.mark.parametrize("text", [
    "Missing authorization: any user reads another user's order", "Broken authorization: IDOR",
    "No authorization = full read of /admin", "Session fixation: the cookie: value is kept after login",
    "GET /order/2 with A's cookie: 200, body holds B's address", "Missing x-csrf-token: the request is accepted",
    "With A's cookie: GET /order/2?id=2 answers B's address", "Basic authentication bypass on /admin",
    "Bearer tokens accepted without signature", "Missing authorization: DeleteUser", "Broken authorization: BOLA/IDOR",
    "Missing authorization:\n1. log in as B", "Authorization: bearer tokens are not checked"])
def test_sentences_with_a_header_name_stay_whole(text):
    assert hunt_agent.Redactor([]).prose(text) == text


@pytest.mark.parametrize("text, secret", [
    ("Cookie: sid=ab1", "ab1"), ("1. Cookie: LEAKYSESSION", "LEAKY"), ("sent with Cookie: sid=ab1; theme=x -> 200", "ab1"),
    ("curl -H 'Authorization: opensesame' http://x/", "opensesame"), ("curl -H 'Cookie: s=ab1' http://x/", "ab1"),
    ("Authorization: Bearer opensesame", "opensesame"), ("sent Authorization: Bearer opensesame", "opensesame"),
    ("log in with Basic dXNlcjpwYXNz", "dXNl"), ("A's cookie: the value sid=ab1 was sent", "ab1"),
    ("A's cookie: as captured, 9f8e7d6c5b4a, works", "9f8e"), (r"cookie: old\nAuthorization: Token abcdef123456", "abcdef"),
    ("Missing authorization: none, then Authorization: Bearer zz1122", "zz1122"), ("X-Api-Key: hunter", "hunter"),
    ("GET /\r\nSet-Cookie: opensesame; Path=/", "opensesame"), ("the cookie: http://x/?token=opensesame", "opensesame"),
    ("Cookie:\nsid=opensesame", "opensesame"), ("Authorization:\r\n  Bearer opensesame", "opensesame"), ("with cookie: sid = opensesame", "opensesame"),
    ("**Authorization:** Bearer opensesame", "opensesame"), ("sent Authorization: Bearer opensesame and got 200", "opensesame"),
    ("sent (Authorization: opensesame) twice", "opensesame"), ("cookie: a1b2c3 works", "a1b2c3")])
def test_credentials_in_the_agents_words_stay_masked(text, secret):
    out = hunt_agent.Redactor([]).prose(text)
    assert secret not in out and "[redacted]" in out


def test_the_agents_summary_stays_whole_too():
    r = hunt_agent.Redactor([])
    for text in ("Missing authorization: any user reads orders", "Session: it is not renewed after login"):
        assert r.summary(text) == text
    for text in ("X-Session-Token: opensesame", "Session: it was 9f8e7d6c5b4a then", 'got {"password": "opensesame"}', "/a?token=opensesame",
                 "Cookie: sid=opensesame"):
        out = r.summary(text)
        assert "[redacted]" in out and "opensesame" not in out and "9f8e" not in out
    assert "redactor.summary(_attempt_text(state, 1))" in Path(hunt_agent.__file__).read_text(encoding="utf-8")


def test_findings_json_lists_proven_findings_first(tmp_path):
    f = hunt_agent.Findings(str(tmp_path), hunt_agent.Redactor([]))
    f.refresh(lambda: [{"id": 4, "status": "candidate"}, {"id": 3, "status": "false_positive"}, {"id": 2, "status": "candidate"},
                       {"id": 1, "status": "proven"}])
    assert f.engine_error is None
    assert [(x["id"], x["status"]) for x in json.loads((tmp_path / "findings.json").read_text())] == [
        (1, "proven"), (2, "candidate"), (4, "candidate"), (3, "false_positive")]


# -- the report draft ---------------------------------------------------------------------------------
def test_a_plain_cookie_value_is_not_cut_out_of_the_address():
    cookie = "view=orders; last_visited=/products; back=https://shop.test/products; last=/products/12345678"
    md = _draft(path="/products/orders", method="GET", req_headers=[("Cookie", cookie)])
    assert "https://shop.test/products/orders" in md and "GET /products/orders HTTP/1.1" in md
    assert "Cookie: view=<redacted>; last_visited=<redacted>; back=<redacted>; last=<redacted>" in md
    assert "https://shop.test/products/12345678" in _draft(path="/products/12345678", method="GET", req_headers=[("Cookie", cookie)])


@pytest.mark.parametrize("cookie, secret", [("sid=opensesame", "opensesame"), ("auth_token=orders", "orders"), ("a=9f8e7d6c5b", "9f8e7d6c5b"),
                                            ("a=OPENSESAME", "OPENSESAME"), ("a=/aB3dE9fGhIjKl", "aB3dE9fGhIjKl"),
                                            ("a=qwertyuiopasdfghjk", "qwertyuiop")])
def test_a_cookie_that_may_be_a_credential_is_masked_everywhere(cookie, secret):
    value = cookie.split("=", 1)[1]
    assert secret not in _draft(req_headers=[("Cookie", cookie)], resp_body=f"hello {value}".encode(), evidence=f"saw {value}")


def test_the_curl_line_shows_a_compressed_answer_decoded():
    if not shutil.which("curl") or not shutil.which("bash"):
        pytest.skip("curl or bash is not installed")
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get_all("Accept-Encoding"))
            body = gzip.compress(b"error in your SQL syntax")
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        flow = {"method": "GET", "url": f"http://127.0.0.1:{srv.server_port}/", "path": "/", "source": "proxy",
                "req_headers": [("accept-encoding", "gzip, deflate, br")], "req_body": None}
        for redact in (True, False):
            r = subprocess.run(["bash", "-c", h1report.curl_command(flow, redact)], capture_output=True, timeout=30)
            assert r.returncode == 0 and b"error in your SQL syntax" in r.stdout, r
    finally:
        srv.shutdown()
        srv.server_close()
    assert seen == [["gzip, deflate, br"]] * 2         # sent once, as recorded
    assert "--compressed" not in h1report.curl_command(dict(flow, req_headers=[]))


def test_the_impact_of_a_plugins_finding_is_left_to_the_reporter():
    db.init_db()
    conn = db.connect()
    try:
        passive.init(conn)
        type_ = "plugin:sq:stored-sql-injection"
        passive.record(conn, {"key": "avkip-plugin", "type": type_, "severity": "high", "path": "/", "evidence": "e", "detail": ""},
                       {"host": "shop.test", "url": "https://shop.test/", "id": None}, origin="passive")
        iid = conn.execute("SELECT id FROM issues WHERE type = ?", (type_,)).fetchone()["id"]
        for lang, words in (("en", "Describe what an attacker can do"), ("tr", "saldırganın ne yapabileceğini yazın")):
            d = h1report.draft(conn, iid, lang=lang)
            assert words in d["impact"] and d["impact"] in d["markdown"]
    finally:
        conn.close()


# -- start options ------------------------------------------------------------------------------------
def test_hunt_passes_the_agent_proxy_port_to_the_cage(tmp_path, monkeypatch):
    got = []
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("BLACKWALL_DB", os.environ["BLACKWALL_DB"])
    monkeypatch.setattr(hunt.cage, "engine_scope", lambda *a: {"scope_enabled": True, "allowed_hosts": ["app.test"]})
    monkeypatch.setattr(hunt, "_note_approvals", lambda *a: None)

    def launched(args, *a, **k):
        got.append((args.proxy_port, args.agent_proxy_port))
        raise cage.CageError("stop here")
    monkeypatch.setattr(hunt.cage, "launch", launched)
    for n, extra in enumerate((["--agent-proxy-port", "9555"], [])):
        assert hunt.main(["http://app.test/", "--proxy-port", "9000", "--out", str(tmp_path / f"r{n}"), *extra]) == hunt.EXIT_REFUSED
    assert got == [(9000, 9555), (9000, None)]


@pytest.mark.parametrize("module", [hunt, cage])
@pytest.mark.parametrize("value", ["abc", ""])
def test_a_proxy_port_variable_that_is_no_number_means_the_default(monkeypatch, module, value):
    monkeypatch.setenv("PROXY_PORT", value)
    assert module.build_parser().parse_args(["x"]).proxy_port == 8080


def test_no_qt_log_file_is_announced(monkeypatch, capsys):
    monkeypatch.setattr(desktop.sys, "platform", "linux")
    monkeypatch.delenv("BLACKWALL_QT_WORKAROUND", raising=False)
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    monkeypatch.setenv("QTWEBENGINE_CHROMIUM_FLAGS", "--mine")
    desktop._configure_qtwebengine()
    flags = os.environ["QTWEBENGINE_CHROMIUM_FLAGS"].split()
    assert flags[0] == "--mine" and "--enable-logging" in flags and not any(f.startswith("--log-file") for f in flags)
    assert "Qt log" not in capsys.readouterr().out


def test_a_database_that_cannot_be_opened_is_named(tmp_path):
    ports = [str(p) for p in _free_ports(3)]
    env = {k: v for k, v in os.environ.items() if not k.startswith("BLACKWALL_") and k not in ("WEB_PORT", "PROXY_PORT", "AGENT_PROXY_PORT")}
    r = subprocess.run([sys.executable, "-m", "blackwall", "--headless", "--db", str(tmp_path), "--web-port", ports[0],
                        "--proxy-port", ports[1], "--agent-proxy-port", ports[2]],
                       env=dict(env, PYTHONPATH=ROOT, HOME=str(tmp_path)), cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and r.stderr.startswith(f"The database {tmp_path} cannot be opened: "), r.stderr
    assert "Traceback" not in r.stderr and "port" not in r.stderr


def test_a_database_that_can_be_read_but_not_written_is_named(monkeypatch, tmp_path):
    path = tmp_path / "x.db"
    monkeypatch.setattr(db, "DB_PATH", path)
    launch.check_database()
    monkeypatch.setattr(db, "init_db", lambda: (_ for _ in ()).throw(db.sqlite3.OperationalError("attempt to write a readonly database")))
    with pytest.raises(launch.NoDatabase, match="x.db cannot be opened: attempt to write a readonly database"):
        launch.check_database()


def _free_ports(n: int) -> list[int]:
    import socket
    socks = [socket.socket() for _ in range(n)]
    try:
        for s in socks:
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


def test_nothing_is_started_without_a_database(monkeypatch, tmp_path):
    started = []
    monkeypatch.setattr(db, "DB_PATH", tmp_path)
    monkeypatch.setattr(launch, "claim_instance", lambda *a: None)
    monkeypatch.setattr(launch, "start_proxy", lambda *a: started.append(a))
    monkeypatch.setattr(cli.signal, "signal", lambda *a: None)
    args = argparse.Namespace(listen_host="127.0.0.1", web_port=1, proxy_port=2, agent_proxy_port=3)
    assert cli.run_headless(args) == 1 and started == []


# -- plugins ------------------------------------------------------------------------------------------
def test_a_plugin_file_with_a_bad_name_says_so(api, monkeypatch, tmp_path):
    code = "from blackwall.plugin_api import Plugin\nclass A(Plugin):\n    id = 'q'\n    def run(self, p): return p\n"
    for name in ("my plugin", "sig.v2", "good"):
        (tmp_path / f"{name}.py").write_text(code)
    monkeypatch.setattr(plugins, "PLUGIN_DIR", tmp_path)
    for lang, words in (("en", "Rename the file"), ("tr", "Dosyayı yeniden adlandırın")):
        api.cookies.set("lang", lang)
        files = {f["file"]: f["error"] for f in api.get("/api/plugins").json()["files"]}
        assert files["good"] is None and files["my plugin"].startswith(words) and files["sig.v2"].startswith(words)
        for name in ("my plugin", "sig.v2"):
            r = api.post("/api/plugins/enable", json={"file": name, "enabled": True})
            assert r.status_code == 400 and r.json()["detail"].startswith(words)
        for name in ("no such", "../good", "nosuch"):
            assert api.post("/api/plugins/enable", json={"file": name, "enabled": True}).status_code == 404
