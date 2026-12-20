"""``blackwall cage``: network confinement proven end to end with real namespaces.

A real mitmdump (with the addon) and the real web app run on local ports; the caged commands run in
user+net+mount+pid namespaces. Targets are plain HTTP servers on the host's LAN address (the agent
listener never serves loopback). Skipped where unprivileged user namespaces are unavailable.
"""
from __future__ import annotations

import http.server
import json
import os
import socket
import subprocess
import sys
import textwrap
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from blackwall import cage, config, db, launch, paths

pytestmark = pytest.mark.skipif(cage.unshare_available() is not None or sys.platform != "linux",
                                reason="unprivileged user namespaces unavailable")

ROOT = str(paths.SOURCE_ROOT)


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _lan_ips() -> list[str]:
    ips = []
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr"], capture_output=True, text=True).stdout
        for line in out.splitlines():
            ip = line.split("inet ")[1].split("/")[0]
            if not ip.startswith("127."):
                ips.append(ip)
    except (OSError, IndexError):
        pass
    if not ips:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("192.0.2.1", 9))
            ip = s.getsockname()[0]
            if not ip.startswith("127."):
                ips.append(ip)
        except OSError:
            pass
        finally:
            s.close()
    return ips


class Target:
    """HTTP server on all interfaces answering with a fixed body; counts hits."""

    def __init__(self, body: str) -> None:
        self.hits = 0
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                outer.hits += 1
                data = body.encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("0.0.0.0", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    ips = _lan_ips()
    if not ips:
        pytest.skip("no non-loopback address on this host")
    home = tmp_path_factory.mktemp("home")
    mp = pytest.MonkeyPatch()
    mp.setenv("HOME", str(home))               # mitmproxy writes its CA to ~/.mitmproxy
    proxy_port, agent_port, web_port = _free_port(), _free_port(), _free_port()
    saved = dict(config.load())
    proxy = launch.start_proxy(proxy_port, "127.0.0.1", agent_port)
    web = launch.WebServer("127.0.0.1", web_port)
    web.start()
    assert launch.wait_port("127.0.0.1", agent_port, 30) and launch.wait_port("127.0.0.1", web_port, 30)
    for _ in range(100):
        if (home / ".mitmproxy" / "mitmproxy-ca-cert.pem").exists():
            break
        time.sleep(0.1)
    e = dict(ips=ips, proxy_port=proxy_port, agent_port=agent_port, engine=f"http://127.0.0.1:{web_port}",
             home=home, inside=Target("in-scope-target"), outside=Target("out-of-scope-target"),
             tunnel=Target("tunnelled-target"))
    yield e
    launch.stop_proxy(proxy)
    web.stop()
    # WebServer registered web_port as Blackwall's own and set WEB_PORT: once it is stopped the port is free and
    # may go to a later test's target, which agent traffic would then refuse as "Blackwall itself"
    from blackwall import netguard
    netguard._own_registered.discard(("127.0.0.1", web_port))
    if os.environ.get("WEB_PORT") == str(web_port):
        os.environ.pop("WEB_PORT")
    config.save(saved)
    mp.undo()


def set_scope(scope, allow=()):
    config.save(dict(config.load(), scope_enabled=bool(scope), allowed_hosts=list(scope),
                     excluded_hosts=[], cage_allow_hosts=list(allow)))


def run_cage(env, script: str, tmp_path, *extra, timeout=90, engine=None):
    f = tmp_path / "inside.py"
    f.write_text(textwrap.dedent(script))
    cmd = [sys.executable, "-m", "blackwall", "cage", "--proxy-port", str(env["proxy_port"]),
           "--agent-proxy-port", str(env["agent_port"]), "--engine", engine or env["engine"], *extra,
           "--", sys.executable, str(f)]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=str(tmp_path),
                          env=dict(os.environ, PYTHONPATH=ROOT))


def result(p: subprocess.CompletedProcess) -> dict:
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout.strip().splitlines()[-1])


def history(host: str, path: str = "%", port: int | None = None) -> list[tuple]:
    conn = db.connect()
    try:
        return conn.execute("SELECT status_code, error, scheme FROM flows WHERE host=? AND path LIKE ? "
                            "AND (? IS NULL OR port=?) ORDER BY id", (host, path, port, port)).fetchall()
    finally:
        conn.close()


GET = """
import json, os, socket, ssl, urllib.request, urllib.error
def get(url):
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return None, repr(e)
def connect(host, port):
    try:
        socket.create_connection((host, port), timeout=4).close()
        return True
    except OSError:
        return False
"""


def test_no_direct_network_and_scope_through_the_proxy(env, tmp_path):
    ip = env["ips"][0]
    other_ips = env["ips"][1:]
    set_scope([ip])
    host_loop = Target("host-loopback")
    s = GET + f"""
direct = {{
  "in_scope_ip": connect({ip!r}, {env['inside'].port}),
  "out_ip": [connect(i, {env['outside'].port}) for i in {env['ips']!r}],
  "cloudflare": connect("1.1.1.1", 443),
  "host_loopback": connect("127.0.0.1", {host_loop.port}),
  "all_ips": connect("0.0.0.0", {env['outside'].port}),
}}
allowed = get("http://{ip}:{env['inside'].port}/via-proxy")
blocked = get("http://{ip}:{env['outside'].port}/x") if False else None
outside_ip = {other_ips[0]!r} if {bool(other_ips)} else None
blocked_ip = get("http://" + outside_ip + ":{env['outside'].port}/blocked") if outside_ip else None
blocked_name = get("http://outside.test/blocked-name")
blocked_tls = get("https://outside.test/blocked-tls")
print(json.dumps(dict(direct=direct, allowed=allowed, blocked_ip=blocked_ip, blocked_name=blocked_name,
                      blocked_tls=blocked_tls)))
"""
    r = result(run_cage(env, s, tmp_path))
    assert not r["direct"]["in_scope_ip"] and not any(r["direct"]["out_ip"])
    assert not r["direct"]["cloudflare"] and not r["direct"]["host_loopback"]
    assert r["allowed"] == [200, "in-scope-target"] or r["allowed"] == [200, "in-scope-target".strip()]
    for key in ("blocked_name", "blocked_tls") + (("blocked_ip",) if other_ips else ()):
        status, body = r[key]
        if key == "blocked_tls":   # refused at CONNECT time now: the client sees the tunnel failing with 403
            assert status is None and "403" in body, (key, r[key])
            continue
        assert status == 403 and "Blocked by Blackwall" in body, (key, r[key])
    assert env["outside"].hits == 0 and host_loop.hits == 0
    # History: the in-scope request and the blocked ones are recorded
    assert (200, None, "http") in [(a, b, c) for a, b, c in history(ip)]
    assert any(row[1] and "BLOCKED" in row[1] for row in history("outside.test"))
    if other_ips:
        assert any(row[1] and "BLOCKED" in row[1] for row in history(other_ips[0]))


def test_cage_allow_hosts_tunnels_but_is_not_scope(env, tmp_path):
    ip = env["ips"][0]
    t = env["tunnel"]
    set_scope(["somewhere-else.test"], allow=[f"{ip}:{t.port}"])
    s = GET + f"""
def tunnel(host, port, path="/t"):
    s = socket.create_connection(("127.0.0.1", {env['agent_port']}), timeout=10)
    s.sendall(f"CONNECT {{host}}:{{port}} HTTP/1.1\\r\\nHost: {{host}}:{{port}}\\r\\n\\r\\n".encode())
    head = s.recv(4096)
    if b" 200 " not in head.split(b"\\r\\n")[0]:
        return head.decode(errors="replace")
    s.sendall(f"GET {{path}} HTTP/1.0\\r\\nHost: {{host}}\\r\\n\\r\\n".encode())
    data = b""
    try:
        while chunk := s.recv(4096):
            data += chunk
    except OSError:
        pass
    return data.decode(errors="replace")
ok = tunnel({ip!r}, {t.port})
other_port = tunnel({ip!r}, {env['outside'].port})
plain = get("http://{ip}:{t.port}/plain")
print(json.dumps(dict(ok=ok, other_port=other_port, plain=plain)))
"""
    r = result(run_cage(env, s, tmp_path))
    assert "tunnelled-target" in r["ok"]
    assert "out-of-scope-target" not in r["other_port"] and env["outside"].hits == 0
    assert r["plain"][0] == 403            # a plain request to the same host is NOT tunnelled
    assert not config.host_in_strict_scope(ip, config.load())
    assert config.agent_block_reason(ip, config.load())    # MCP tools / Repeater / scanner still refuse it
    assert history(ip, "/t", t.port) == []                                   # the tunnel is not intercepted / stored
    assert [row[0] for row in history(ip, "/plain", t.port)] == [403]       # the plain request is, as BLOCKED


def test_cage_allow_hosts_never_loopback_and_narrow():
    cfg = dict(config.load(), cage_allow_hosts=config._norm_cage_hosts(
        ["api.anthropic.com", "*", "*.evil.*", "10.0.0.0/8", "localhost", "127.0.0.1:9", "*.claude.ai"]))
    assert "*" not in cfg["cage_allow_hosts"] and "10.0.0.0/8" not in cfg["cage_allow_hosts"]
    assert config.cage_tunnel_allowed("api.anthropic.com", 443, cfg)
    assert not config.cage_tunnel_allowed("api.anthropic.com", 8443, cfg)
    assert config.cage_tunnel_allowed("a.claude.ai", 443, cfg)
    assert not config.cage_tunnel_allowed("localhost", 443, cfg)
    assert not config.cage_tunnel_allowed("127.0.0.1", 9, cfg)
    assert not config.cage_tunnel_allowed("evil.com", 443, cfg)
    assert config._norm_cage_hosts(None) == []
    assert config._normalize({})["cage_allow_hosts"] == ["api.anthropic.com"]


def test_token_hidden_data_readonly_and_host_isolated(env, tmp_path):
    set_scope([env["ips"][0]])
    from blackwall import security
    tok = str(security.TOKEN_PATH)
    security.TOKEN_PATH.write_text("human-secret-token")
    s = GET + f"""
import urllib.request
def rd(p):
    try: return open(p).read()
    except OSError as e: return "ERR " + repr(e)
def wr(p):
    try:
        open(p, "a").write(" ")
        return "WROTE"
    except OSError as e: return "ERR"
from pathlib import Path
try:
    api = urllib.request.urlopen(os.environ["BLACKWALL_URL"] + "/api/scope", timeout=10).status
except urllib.error.HTTPError as e:
    api = e.code
except Exception as e:
    api = repr(e)
print(json.dumps(dict(
    token_file=rd({tok!r}), env_token=os.environ.get("BLACKWALL_API_TOKEN"),
    cfg_write=wr({str(config.CONFIG_PATH)!r}), plugin_dir_write=wr({str(config.CONFIG_PATH.parent / 'plugins' / 'x.py')!r}),
    api=api, procs=sorted(int(p) for p in os.listdir("/proc") if p.isdigit()),
    outer_visible=os.path.exists("/proc/{os.getpid()}"), run=os.listdir("/run"),
    sys_net=os.listdir("/sys/class/net"), uid=os.getuid(), caps=[l for l in open("/proc/self/status") if l.startswith("CapEff")][0].split()[1],
    interfaces=[l.split(":")[0].strip() for l in open("/proc/net/dev").read().splitlines()[2:]], nnp=[l for l in open("/proc/self/status") if l.startswith("NoNewPrivs")][0].split()[1])))
"""
    r = result(run_cage(env, s, tmp_path))
    assert "human-secret-token" not in r["token_file"]
    assert r["token_file"] == "" or r["token_file"].startswith("ERR FileNotFound")   # masked or not even visible
    assert r["env_token"] is None
    assert r["cfg_write"] == "ERR" and r["plugin_dir_write"] == "ERR"       # scope and plugins are read-only
    assert r["api"] in (401, 403)                                           # engine reachable, human token absent
    assert len(r["procs"]) < 10 and not r["outer_visible"] and r["run"] == []
    assert r["uid"] == os.getuid() and int(r["caps"], 16) == 0 and r["nnp"] == "1"
    assert r["interfaces"] == ["lo"] and r["sys_net"] in (["lo"],)
    security.TOKEN_PATH.write_text(security.token())


def test_cage_gets_its_own_minted_token(env, tmp_path):
    """The cage authenticates with a per-cage token minted through the human-only API (own budget and
    approvals), not the launch agent token; the token is revoked when the cage exits."""
    from blackwall import security
    set_scope([env["ips"][0]])
    agent = security.TOKEN_PATH.with_name("blackwall_agent_token")
    agent.write_text("launch-agent-token")
    try:
        r = result(run_cage(env, GET + """
tok = open(os.environ["BLACKWALL_TOKEN_FILE"]).read()
req = urllib.request.Request(os.environ["BLACKWALL_URL"] + "/api/agent/status", headers={"X-Blackwall-Token": tok})
st = json.loads(urllib.request.urlopen(req, timeout=5).read())
print(json.dumps(dict(file=os.environ["BLACKWALL_TOKEN_FILE"], tok=tok, status=st)))
""", tmp_path))
        assert r["file"].endswith("blackwall_agent_token")
        assert r["tok"] and r["tok"] != "launch-agent-token"
        assert str(r["status"].get("run_id", "")).startswith("run-")
        # revoked after exit: the engine no longer accepts it
        req = urllib.request.Request(env["engine"] + "/api/agent/status", headers={"X-Blackwall-Token": r["tok"]})
        with pytest.raises(urllib.error.HTTPError) as ei:
            urllib.request.urlopen(req, timeout=5)
        assert ei.value.code in (401, 403)
    finally:
        agent.unlink()


def test_exit_code_and_fail_closed(env, tmp_path):
    set_scope([env["ips"][0]])
    base = [sys.executable, "-m", "blackwall", "cage", "--proxy-port", str(env["proxy_port"]),
            "--agent-proxy-port", str(env["agent_port"]), "--engine", env["engine"]]
    e = dict(os.environ, PYTHONPATH=ROOT)
    cw = str(tmp_path)          # the work dir must not contain Blackwall itself
    assert subprocess.run(base + ["--", "sh", "-c", "exit 7"], env=e, cwd=cw, capture_output=True).returncode == 7
    assert subprocess.run(base + ["--", "sh", "-c", "kill -TERM $$"], env=e, cwd=cw, capture_output=True).returncode == 143
    # no scope -> refuses, the command never runs
    set_scope([])
    p = subprocess.run(base + ["--", "sh", "-c", "echo RAN"], env=e, cwd=cw, capture_output=True, text=True)
    assert p.returncode == cage.EXIT_REFUSED and "scope" in p.stderr and "RAN" not in p.stdout
    set_scope([env["ips"][0]])
    # engine not running
    p = subprocess.run([*base[:-1], f"http://127.0.0.1:{_free_port()}", "--", "echo", "RAN"], env=e, cwd=cw,
                       capture_output=True, text=True)
    assert p.returncode == cage.EXIT_REFUSED and "engine" in p.stderr and "RAN" not in p.stdout
    # agent listener not running
    p = subprocess.run([*base[:7], str(_free_port()), *base[8:], "--", "echo", "RAN"], env=e, cwd=cw,
                       capture_output=True, text=True)
    assert p.returncode == cage.EXIT_REFUSED and "listener" in p.stderr and "RAN" not in p.stdout
    # no command
    p = subprocess.run(base, env=e, cwd=cw, capture_output=True, text=True)
    assert p.returncode == cage.EXIT_REFUSED and "no command" in p.stderr


def test_refuses_when_namespaces_unavailable(env, monkeypatch, capsys):
    monkeypatch.setattr(cage, "unshare_available", lambda: "unprivileged user namespaces are unavailable (x)")
    assert cage.main(["--engine", env["engine"], "--", "true"]) == cage.EXIT_REFUSED
    assert "namespaces" in capsys.readouterr().err
