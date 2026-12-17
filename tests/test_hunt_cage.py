"""``blackwall hunt`` end to end in a real cage (real engine + proxy, a stub standing in for
``blackwall.hunt_agent``): the module path is visible inside, only the API key is passed, the run dir is
the one writable place, the token is minted with the hunt's budget and revoked afterwards."""
from __future__ import annotations

import json
import sys
import textwrap

from blackwall import hunt, security
from test_cage import env, set_scope  # noqa: F401  (env is a fixture)
from test_cage_fs import cage_only

STUB = """
import json, os, sys, urllib.request
out = sys.argv[sys.argv.index("--out") + 1]
target = sys.argv[sys.argv.index("--target") + 1]
body = urllib.request.urlopen(target, timeout=20).read().decode()
import blackwall                                      # the package is importable inside the cage
tok = open(os.environ["BLACKWALL_TOKEN_FILE"]).read().strip()
req = urllib.request.Request(os.environ["BLACKWALL_URL"] + "/api/agent/status", headers={"X-Blackwall-Token": tok})
st = json.loads(urllib.request.urlopen(req, timeout=10).read())
json.dump({"stop_reason": "done", "turns": 1, "usage": {}, "cost_usd": None, "duration_s": 0.1, "findings": 0,
           "error": None}, open(os.path.join(out, "result.json"), "w"))
json.dump({"body": body, "key": os.environ.get("ANTHROPIC_API_KEY"), "gh": os.environ.get("GH_TOKEN"), "tel": os.environ.get("DISABLE_TELEMETRY"),
           "label": st["label"], "limit": st["requests"]["limit"], "dur": st["duration_s"]["limit"],
           "module": " ".join(sys.argv[:1])}, open(os.path.join(out, "seen.json"), "w"))
"""


@cage_only
def test_hunt_runs_a_stub_agent_in_the_cage(env, tmp_path, monkeypatch):
    ip = env["ips"][0]
    set_scope([ip])
    out = tmp_path / "run"
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("GH_TOKEN", "ghp_x")
    monkeypatch.setenv("AGENT_PROXY_PORT", str(env["agent_port"]))
    monkeypatch.setenv("BLACKWALL_URL", env["engine"])
    real = hunt.agent_command

    def stub_command(url, model, max_turns, run_dir):
        (run_dir / "stub.py").write_text(textwrap.dedent(STUB))
        assert real(url, model, max_turns, run_dir)[1:3] == ["-m", "blackwall.hunt_agent"]
        return [sys.executable, str(run_dir / "stub.py"), "--target", url, "--out", str(run_dir)]
    monkeypatch.setattr(hunt, "agent_command", stub_command)
    rc = hunt.main([f"http://{ip}:{env['inside'].port}/", "--out", str(out), "--engine", env["engine"],
                    "--proxy-port", str(env["proxy_port"]), "--max-requests", "11", "--max-minutes", "2"])
    assert rc == 0
    seen = json.loads((out / "seen.json").read_text())
    assert seen["body"] == "in-scope-target"
    assert seen["key"] == "sk-test" and seen["gh"] is None            # allow-list env: only the API key
    assert seen["tel"] == "1"
    assert seen["label"].startswith(f"hunt-{ip}-") and seen["limit"] == 11 and seen["dur"] == 120
    run = json.loads((out / "run.json").read_text())
    assert run["stop_reason"] == "done" and run["exit_code"] == 0 and run["engine"]["requests_used"] == 0
    assert security.list_minted() == []                                # the run's token is revoked
