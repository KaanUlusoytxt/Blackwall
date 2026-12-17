"""``blackwall hunt``: per-token budgets that can only tighten, cage option plumbing and the launcher
(refusals, run dir, run.json, result merge, exit codes). No real network and no real model."""
from __future__ import annotations

import json
import os
import signal
import stat
import sys
import time

import pytest

from blackwall import agentpolicy, cage, hunt, security
from test_agent_containment import Srv, _set_scope, lab  # noqa: F401
from test_agent_policy_r2 import _minted_client
from test_agent_policy_review import _send, _set_policy  # noqa: F401


def _mint(human, label="t", budget=None):
    body = {"label": label} | ({"budget": budget} if budget is not None else {})
    r = human.post("/api/agent/tokens", json=body)
    assert r.status_code == 200, r.text
    from fastapi.testclient import TestClient
    from blackwall.web.app import app
    t = r.json()
    c = TestClient(app, base_url="http://127.0.0.1:8000")
    c.headers["X-Blackwall-Token"] = t["token"]
    return t, c


def _get(c, port, i=0):
    return c.post("/api/repeater/send", json={"method": "GET", "url": f"http://127.0.0.1:{port}/{i}"})


# ===== per-token budget =====================================================================================
def test_tighter_of_handles_zero():
    assert [agentpolicy._tighter(a, b) for a, b in ((0, 0), (0, 5), (5, 0), (3, 5), (5, 3))] == [0, 5, 5, 3, 3]


def test_token_budget_tighter_than_global_wins_429(lab):
    _set_policy(lab.api, budget={"max_requests": 100})
    t, c = _mint(lab.api.human, budget={"max_requests": 2})
    assert t["budget"]["max_requests"] == 2
    assert [_get(c, lab.inn.port, i).status_code for i in range(2)] == [200, 200]
    r = _get(c, lab.inn.port, 3)
    assert r.status_code == 429 and "max_requests=2" in r.text
    assert lab.inn.hits == 2
    s = c.get("/api/agent/status").json()
    assert s["requests"] == {"used": 2, "limit": 2}
    # the main agent token is not bound by it
    assert _get(lab.api, lab.inn.port).status_code == 200


def test_token_budget_cannot_loosen_the_global_policy(lab):
    _set_policy(lab.api, budget={"max_requests": 2})
    t, c = _mint(lab.api.human, budget={"max_requests": 1000, "max_duration_s": 0, "max_concurrent_jobs": 0})
    assert c.get("/api/agent/status").json()["requests"]["limit"] == 2
    assert [_get(c, lab.inn.port, i).status_code for i in range(3)] == [200, 200, 429]


def test_token_budget_zero_means_inherit_not_unlimited_when_global_is_set(lab):
    _set_policy(lab.api, budget={"max_requests": 2, "max_duration_s": 0, "max_concurrent_jobs": 4})
    t, c = _mint(lab.api.human, budget={"max_requests": 0, "max_duration_s": 60})
    s = c.get("/api/agent/status").json()
    assert s["requests"]["limit"] == 2                      # 0 = unlimited on the token side: global stays
    assert s["duration_s"]["limit"] == 60                   # global unlimited (0): the token's value applies
    assert s["concurrent_jobs"]["limit"] == 4               # omitted key: inherits


def test_token_budget_when_global_is_unlimited(lab):
    _set_policy(lab.api, budget={"max_requests": 0})
    t, c = _mint(lab.api.human, budget={"max_requests": 1})
    assert [_get(c, lab.inn.port, i).status_code for i in range(2)] == [200, 429]


def test_token_budget_wall_clock(lab):
    _set_policy(lab.api, budget={"max_duration_s": 7200})
    t, c = _mint(lab.api.human, budget={"max_duration_s": 1})
    assert _get(c, lab.inn.port).status_code == 200
    agentpolicy.get_run(t["id"]).started -= 5
    r = _get(c, lab.inn.port)
    assert r.status_code == 429 and "max_duration_s=1" in r.text


def test_token_budget_validation_and_human_only(lab):
    h = lab.api.human
    for bad in ({"max_requests": -1}, {"max_requests": "x"}, {"max_duration_s": -5}):
        assert h.post("/api/agent/tokens", json={"label": "x", "budget": bad}).status_code == 422
    t, c = _mint(h)                                         # no budget: inherits the policy
    assert c.get("/api/agent/status").json()["requests"]["limit"] == agentpolicy.policy()["budget"]["max_requests"] or None
    assert c.post("/api/agent/tokens", json={"label": "y", "budget": {"max_requests": 1}}).status_code == 403
    assert lab.api.post("/api/agent/tokens", json={"label": "y"}).status_code == 403


def test_budget_dies_with_the_token(lab):
    t, c = _mint(lab.api.human, budget={"max_requests": 1})
    assert security.minted_budget(t["id"]) == {"max_requests": 1}
    lab.api.human.delete(f"/api/agent/tokens/{t['id']}")
    assert security.minted_budget(t["id"]) == {}


# ===== cage option plumbing =================================================================================
def test_cage_parser_budget_options_and_token_body(monkeypatch):
    a = cage.build_parser().parse_args(["--max-requests", "10", "--max-minutes", "1.5", "--max-jobs", "2",
                                        "--label", "hunt-x", "--", "true"])
    assert cage._token_budget(a) == {"max_requests": 10, "max_duration_s": 90, "max_concurrent_jobs": 2}
    assert cage._token_budget(cage.build_parser().parse_args(["--", "true"])) == {}
    calls = []
    monkeypatch.setattr(cage, "_engine_call", lambda eng, m, p, tok, body=None: calls.append((m, p, body))
                        or {"token": "tok", "id": "run-1"})
    plan = {"share_token": False, "engine_host": "127.0.0.1", "engine_port": 1, "token_label": "hunt-x",
            "token_budget": {"max_requests": 10}}
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        cage.stage_agent_token(plan, d)
    assert calls == [("POST", "/api/agent/tokens", {"label": "hunt-x", "budget": {"max_requests": 10}})]
    calls.clear()
    with tempfile.TemporaryDirectory() as d:
        cage.stage_agent_token({"share_token": False, "engine_host": "h", "engine_port": 1}, d)
    assert calls[0][2] == {"label": f"cage-{os.getpid()}"}          # unchanged default: label, no budget


def test_cage_rejects_negative_budget():
    a = cage.build_parser().parse_args(["--max-requests", "-1", "--", "true"])
    with pytest.raises(cage.CageError):
        cage._token_budget(a)


# ===== hunt launcher ========================================================================================
SCOPE = {"scope_enabled": True, "allowed_hosts": ["target.test", "*.in.test"], "excluded_hosts": ["admin.in.test"]}


@pytest.fixture
def hunt_env(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.delenv("DISABLE_TELEMETRY", raising=False)
    monkeypatch.setenv("BLACKWALL_DB", str(tmp_path / "x.db"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(security, "read_token_file", lambda: "human")
    monkeypatch.setattr(cage, "engine_scope", lambda engine, token: dict(SCOPE))
    launched = {}

    def fake_launch(args, final_status=None):
        launched["args"] = args
        launched["env_in_launch"] = {k: os.environ.get(k) for k in ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY")}
        launched["cwd_mode"] = None
        rd = args.workdir
        launched["run_dir"] = rd
        launched["mode"] = stat.S_IMODE(os.stat(rd).st_mode)
        launched["run_json_at_start"] = json.loads(open(os.path.join(rd, "run.json")).read())
        if final_status is not None:
            final_status.update({"requests": {"used": 7, "limit": 1500}, "duration_s": {"used": 3, "limit": 3600}})
        launched["hook"] = launched.get("hook", lambda rd: 0)
        return launched["hook"](rd)
    monkeypatch.setattr(cage, "launch", fake_launch)
    return launched


def _result(rd, **kw):
    d = {"stop_reason": "done", "turns": 12, "usage": {"input_tokens": 5}, "cost_usd": 0.42, "duration_s": 61.5,
         "findings": 3, "error": None} | kw
    open(os.path.join(rd, "result.json"), "w").write(json.dumps(d))


@pytest.mark.parametrize("url", ["ftp://target.test/", "target.test", "file:///etc/passwd", "http://"])
def test_hunt_refuses_non_http_urls(hunt_env, url, capsys):
    assert hunt.main([url]) == 125
    assert "not an http(s) URL" in capsys.readouterr().err
    assert "args" not in hunt_env


def test_hunt_refuses_out_of_scope_and_excluded_and_scope_off(hunt_env, capsys, monkeypatch, tmp_path):
    for url in ("https://other.test/", "https://admin.in.test/"):
        assert hunt.main([url]) == 125, url
        assert "not in Blackwall's scope" in capsys.readouterr().err
    monkeypatch.setattr(cage, "engine_scope", lambda e, t: {"scope_enabled": False, "allowed_hosts": ["target.test"]})
    assert hunt.main(["https://target.test/"]) == 125
    assert "no strict scope" in capsys.readouterr().err
    assert "args" not in hunt_env and not (tmp_path / "hunts").exists()


def test_hunt_refuses_without_api_key(hunt_env, monkeypatch, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    assert hunt.main(["https://target.test/"]) == 125
    assert "ANTHROPIC_API_KEY" in capsys.readouterr().err and "args" not in hunt_env


def test_hunt_refuses_when_engine_is_down(hunt_env, monkeypatch, capsys):
    def down(engine, token):
        raise cage.CageError(f"no Blackwall engine at {engine}")
    monkeypatch.setattr(cage, "engine_scope", down)
    assert hunt.main(["https://target.test/"]) == 125
    assert "no Blackwall engine" in capsys.readouterr().err and "args" not in hunt_env


def test_hunt_run_dir_run_json_and_cage_args(hunt_env, tmp_path):
    out = tmp_path / "my-run"
    hunt_env["hook"] = lambda rd: (_result(rd), 0)[1]
    rc = hunt.main(["https://target.test/app", "--out", str(out), "--model", "m1", "--max-turns", "9",
                    "--max-requests", "50", "--max-minutes", "3", "--proxy-port", "9999"])
    assert rc == 0
    assert hunt_env["mode"] == 0o700 and hunt_env["run_dir"] == str(out.resolve())
    start = hunt_env["run_json_at_start"]
    assert start["target"] == "https://target.test/app" and start["model"] == "m1"
    assert start["limits"] == {"max_turns": 9, "max_requests": 50, "max_minutes": 3}
    assert start["started_at"] and start["blackwall_version"] and "git_commit" in start
    a = hunt_env["args"]
    assert a.workdir == str(out.resolve()) and a.clean_env and a.env_keep[:2] == ["ANTHROPIC_API_KEY", "PYTHONPATH"]
    assert a.max_requests == 50 and a.max_minutes == 3 and a.label.startswith("hunt-target.test-")
    assert a.proxy_port == 9999
    from pathlib import Path
    assert a.ro == [str(Path(hunt.__file__).resolve().parent.parent)]            # repo root (.venv), read-only
    assert {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY"} <= set(a.env_keep)
    assert hunt_env["env_in_launch"] == {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_TELEMETRY": "1"}
    assert "DISABLE_TELEMETRY" not in os.environ                                  # restored afterwards
    assert a.cmd == [sys.executable, "-m", "blackwall.hunt_agent", "--target", "https://target.test/app",
                     "--model", "m1", "--max-turns", "9", "--out", str(out.resolve())]
    final = json.loads((out / "run.json").read_text())
    assert final["stop_reason"] == "done" and final["exit_code"] == 0 and final["finished_at"]
    assert final["findings"] == 3 and final["turns"] == 12 and final["cost_usd"] == 0.42
    assert final["engine"]["requests_used"] == 7 and final["target"] == "https://target.test/app"


def test_hunt_default_run_dir_and_defaults(hunt_env, tmp_path):
    hunt_env["hook"] = lambda rd: (_result(rd), 0)[1]
    assert hunt.main(["http://sub.in.test:8080/"]) == 0
    dirs = list((tmp_path / "hunts").iterdir())
    assert len(dirs) == 1 and dirs[0].name.endswith("-sub.in.test")
    a = hunt_env["args"]
    assert a.max_requests == 1500 and a.max_minutes == 60
    assert a.cmd[a.cmd.index("--model") + 1] == "claude-sonnet-5-5" and a.cmd[a.cmd.index("--max-turns") + 1] == "60"


@pytest.mark.parametrize("reason,code", [("done", 0), ("budget", 2), ("max_turns", 3), ("interrupted", 4), ("error", 1)])
def test_hunt_exit_code_is_the_agents(hunt_env, reason, code, tmp_path):
    hunt_env["hook"] = lambda rd: (_result(rd, stop_reason=reason), code)[1]
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "r")]) == code
    assert json.loads((tmp_path / "r" / "run.json").read_text())["stop_reason"] == reason


def test_hunt_missing_result_is_an_error(hunt_env, tmp_path, capsys):
    hunt_env["hook"] = lambda rd: 7
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "r")]) == 7
    run = json.loads((tmp_path / "r" / "run.json").read_text())
    assert run["stop_reason"] == "error" and run["exit_code"] == 7 and "no result.json" in run["error"]
    hunt_env["hook"] = lambda rd: 0                       # clean exit without a result is still a failure
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "r2")]) == 1


def test_hunt_does_not_trust_result_json(hunt_env, tmp_path):
    def hook(rd):
        open(os.path.join(rd, "result.json"), "w").write(json.dumps(
            {"stop_reason": "pwned", "turns": "many", "findings": True, "cost_usd": "free", "usage": 3,
             "target": "http://evil/", "exit_code": 0, "limits": {}}))
        open(os.path.join(rd, "run.json"), "w").write("{}")       # the agent can write the directory
        return 1
    hunt_env["hook"] = hook
    hunt.main(["https://target.test/", "--out", str(tmp_path / "r")])
    run = json.loads((tmp_path / "r" / "run.json").read_text())
    assert run["stop_reason"] == "error" and run["target"] == "https://target.test/"
    assert run["turns"] is None and run["findings"] is None and run["cost_usd"] is None and run["usage"] == {}
    assert "evil" not in json.dumps(run)
    hook2 = lambda rd: (open(os.path.join(rd, "result.json"), "w").write("not json"), 1)[1]   # noqa: E731
    hunt_env["hook"] = hook2
    hunt.main(["https://target.test/", "--out", str(tmp_path / "r3")])
    assert json.loads((tmp_path / "r3" / "run.json").read_text())["stop_reason"] == "error"


def test_hunt_ctrl_c_still_finishes_run_json(hunt_env, tmp_path):
    def hook(rd):
        raise KeyboardInterrupt
    hunt_env["hook"] = hook
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "r")]) == 4
    run = json.loads((tmp_path / "r" / "run.json").read_text())
    assert run["stop_reason"] == "interrupted" and run["finished_at"]


def test_hunt_sigterm_to_the_launcher_is_an_interrupt(hunt_env, tmp_path):
    def hook(rd):
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(1)
        return 0
    hunt_env["hook"] = hook
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "r")]) == 4
    assert json.loads((tmp_path / "r" / "run.json").read_text())["stop_reason"] == "interrupted"


def test_hunt_killed_agent_without_result_is_interrupted(hunt_env, tmp_path):
    hunt_env["hook"] = lambda rd: 130
    hunt.main(["https://target.test/", "--out", str(tmp_path / "r")])
    assert json.loads((tmp_path / "r" / "run.json").read_text())["stop_reason"] == "interrupted"


def test_hunt_cage_refusal_is_recorded_and_125(hunt_env, tmp_path, capsys):
    def hook(rd):
        raise cage.CageError("work dir is bad")
    hunt_env["hook"] = hook
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "r")]) == 125
    run = json.loads((tmp_path / "r" / "run.json").read_text())
    assert run["stop_reason"] == "error" and "work dir is bad" in run["error"] and run["exit_code"] == 125
    assert "refusing to start" in capsys.readouterr().err


def test_hunt_workdir_passes_the_cages_protections(tmp_path, monkeypatch):
    """The run dir goes through cage._resolve_workdir: a dir inside Blackwall's code is refused."""
    from blackwall import paths
    with pytest.raises(cage.CageError):
        cage._resolve_workdir(str(paths.PACKAGE_DIR), tmp_path, cage._resolved_dirs(paths.PACKAGE_DIR))
    d = hunt.make_run_dir(str(tmp_path / "ok"), "h")
    assert cage._resolve_workdir(str(d), tmp_path / "home", []) == d


def test_cli_dispatches_hunt(monkeypatch):
    from blackwall import cli
    seen = []
    monkeypatch.setattr(hunt, "main", lambda argv: seen.append(argv) or 5)
    assert cli.main(["hunt", "https://target.test/", "--model", "x"]) == 5
    assert seen == [["https://target.test/", "--model", "x"]]
