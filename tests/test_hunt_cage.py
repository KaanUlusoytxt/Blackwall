"""``blackwall hunt`` end to end in a real cage (real engine + proxy, a stub standing in for
``blackwall.hunt_agent``): the module path is visible inside, only the API key is passed, the run dir is
the one writable place, the token is minted with the hunt's budget and revoked afterwards."""
from __future__ import annotations

import json
import os
import sys
import textwrap
from pathlib import Path

from blackwall import hunt, paths, security
from test_cage import env, set_scope  # noqa: F401  (env is a fixture)
from test_cage_fs import cage_only

STUB = """
import json, os, sys, urllib.request
out = sys.argv[sys.argv.index("--out") + 1]
target = sys.argv[sys.argv.index("--target") + 1]
body = urllib.request.urlopen(target, timeout=20).read().decode()
import blackwall                                      # the package is importable inside the cage
import blackwall.mcp_server, blackwall.hunt_agent       # what the SDK's MCP child and the agent import
root = os.path.dirname(os.path.dirname(blackwall.__file__))
repo_listing = sorted(os.listdir(root))                # H1: the repo root itself is NOT bound, only the package
parent_write = None
try:
    open(os.path.join(os.path.dirname(out), "run.json"), "w").write("x")     # B1: the launcher dir is not writable
    parent_write = True
except OSError:
    parent_write = False
bundled = None
try:
    import claude_agent_sdk
    cli = os.path.join(os.path.dirname(claude_agent_sdk.__file__), "_bundled", "claude")
    bundled = [os.path.exists(cli), os.access(cli, os.X_OK)]
except ImportError:
    pass
tok = open(os.environ["BLACKWALL_TOKEN_FILE"]).read().strip()
req = urllib.request.Request(os.environ["BLACKWALL_URL"] + "/api/agent/status", headers={"X-Blackwall-Token": tok})
st = json.loads(urllib.request.urlopen(req, timeout=10).read())
json.dump({"stop_reason": "done", "turns": 1, "usage": {}, "cost_usd": None, "duration_s": 0.1, "findings": 0,
           "error": None}, open(os.path.join(out, "result.json"), "w"))
json.dump({"body": body, "key": os.environ.get("ANTHROPIC_API_KEY"), "gh": os.environ.get("GH_TOKEN"), "tel": os.environ.get("DISABLE_TELEMETRY"),
           "label": st["label"], "limit": st["requests"]["limit"], "dur": st["duration_s"]["limit"],
           "module": " ".join(sys.argv[:1]), "repo_listing": repo_listing, "parent_write": parent_write,
           "bundled": bundled, "has_git": os.path.exists(os.path.join(root, ".git")),
           "has_data": [n for n in ("agent-browser", "projects", "blackwall.db", "blackwall_token") if os.path.exists(os.path.join(root, n))]}, open(os.path.join(out, "seen.json"), "w"))
"""


@cage_only
def test_hunt_runs_a_stub_agent_in_the_cage(env, tmp_path, monkeypatch):
    ip = env["ips"][0]
    set_scope([ip])
    out = tmp_path / "run"
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("GH_TOKEN", "ghp_x")
    # The env fixture points HOME at a scratch dir, which would leave the real checkout visible (read-only) as
    # part of "the rest of /". With the real home the cage hides it, so the bind list is what shows.
    import pwd
    real_home = pwd.getpwuid(os.getuid()).pw_dir
    real_ca = Path(real_home) / ".mitmproxy" / "mitmproxy-ca-cert.pem"
    hidden_home = real_ca.exists() and str(paths.SOURCE_ROOT).startswith(real_home + os.sep)
    if hidden_home:
        monkeypatch.setenv("HOME", real_home)
    monkeypatch.setenv("AGENT_PROXY_PORT", str(env["agent_port"]))
    monkeypatch.setenv("BLACKWALL_URL", env["engine"])
    real = hunt.agent_command

    def stub_command(url, model, max_turns, work, *rest):
        (work / "stub.py").write_text(textwrap.dedent(STUB))
        assert real(url, model, max_turns, work, *rest)[1:3] == ["-m", "blackwall.hunt_agent"]
        return [sys.executable, str(work / "stub.py"), "--target", url, "--out", str(work)]
    monkeypatch.setattr(hunt, "agent_command", stub_command)
    rc = hunt.main([f"http://{ip}:{env['inside'].port}/", "--out", str(out), "--engine", env["engine"],
                    "--proxy-port", str(env["proxy_port"]), "--max-requests", "11", "--max-minutes", "2"])
    assert rc == 0
    seen = json.loads((out / "work" / "seen.json").read_text())
    assert seen["body"] == "in-scope-target"
    # allow-list env: only the API key, as a placeholder for the model gate
    assert seen["key"].startswith("blackwall-cage-") and seen["gh"] is None
    assert seen["tel"] == "1"
    if hidden_home:
        # H1: not the checkout (data dir) as a whole. A venv inside the checkout is bound read-only for the
        # interpreter (local dev setup; CI and worktrees have none there), so it may show up too.
        venv_inside = Path(sys.prefix).resolve().parent == Path(hunt.__file__).resolve().parent.parent
        expected = ["blackwall", "mcp_server.py"] + ([Path(sys.prefix).name] if venv_inside else [])
        assert sorted(seen["repo_listing"]) == sorted(expected)
        assert not seen["has_git"] and seen["has_data"] == []
    # B1: whatever the agent writes next to its work dir lands in the cage's private tmpfs, never in <run>/
    assert json.loads((out / "run.json").read_text())["target"].startswith("http")
    if seen["bundled"] is not None and seen["bundled"][0]:
        assert seen["bundled"][1]                                      # the SDK's bundled CLI is there and runnable
    assert seen["label"].startswith(f"hunt-{ip}-") and seen["limit"] == 11 and seen["dur"] == 120
    run = json.loads((out / "run.json").read_text())
    assert run["stop_reason"] == "done" and run["exit_code"] == 0 and run["engine"]["requests_used"] == 0
    assert security.list_minted() == []                                # the run's token is revoked


SIGSTUB = """
import json, os, signal, sys, time
out = sys.argv[sys.argv.index("--out") + 1]
def bye(sig, frame):
    json.dump({"stop_reason": "interrupted", "turns": 0, "usage": {}, "cost_usd": None, "duration_s": 0.1,
               "findings": 0, "error": None}, open(os.path.join(out, "result.json"), "w"))
    os._exit(4)
signal.signal(signal.SIGTERM, bye)
open(os.path.join(out, "ready"), "w").write("1")
time.sleep(60)
"""


@cage_only
def test_M4_sigterm_to_the_launcher_reaches_the_caged_agent(env, tmp_path, monkeypatch):
    import os
    import signal
    import threading
    import time
    ip = env["ips"][0]
    set_scope([ip])
    out = tmp_path / "run"
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("AGENT_PROXY_PORT", str(env["agent_port"]))
    monkeypatch.setenv("BLACKWALL_URL", env["engine"])

    def stub_command(url, model, max_turns, work, *rest):
        (work / "stub.py").write_text(textwrap.dedent(SIGSTUB))
        return [sys.executable, str(work / "stub.py"), "--out", str(work)]
    monkeypatch.setattr(hunt, "agent_command", stub_command)

    def killer():
        for _ in range(600):
            if (out / "work" / "ready").exists():
                break
            time.sleep(0.1)
        os.kill(os.getpid(), signal.SIGTERM)
    threading.Thread(target=killer, daemon=True).start()
    rc = hunt.main([f"http://{ip}:{env['inside'].port}/", "--out", str(out), "--engine", env["engine"],
                    "--proxy-port", str(env["proxy_port"])])
    run = json.loads((out / "run.json").read_text())
    assert rc == 4 and run["stop_reason"] == "interrupted"
    assert run["exit_code"] != -9 and (out / "work" / "result.json").exists()    # the agent got the TERM itself
    assert security.list_minted() == []
