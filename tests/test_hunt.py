"""``blackwall hunt``: per-token budgets that can only tighten, cage option plumbing and the launcher
(refusals, run dir, run.json, result merge, exit codes). No real network and no real model."""
from __future__ import annotations

import json
import os
import re
import signal
import stat
import sys
import time

import pytest

from blackwall import agentpolicy, cage, hunt, hunt_agent, security
from test_agent_containment import Srv, _set_scope, lab  # noqa: F401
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
    monkeypatch.setenv("BLACKWALL_DB", str(tmp_path / "data" / "x.db"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(security, "read_token_file", lambda: "human")
    monkeypatch.setattr(cage, "engine_scope", lambda engine, token: dict(SCOPE))
    launched = {}

    def fake_launch(args, final_status=None, signalled=None):
        launched["args"] = args
        launched["signalled"] = signalled
        launched["env_in_launch"] = {k: os.environ.get(k) for k in ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY")}
        launched["cwd_mode"] = None
        rd = args.workdir
        launched["run_dir"] = rd
        launched["mode"] = stat.S_IMODE(os.stat(rd).st_mode)
        launched["run_json_at_start"] = json.loads(open(os.path.join(os.path.dirname(rd), "run.json")).read())
        if final_status is not None:
            final_status.update({"requests": {"used": 7, "limit": 1500}, "duration_s": {"used": 3, "limit": 3600}})
        launched["hook"] = launched.get("hook", lambda rd: 0)
        return launched["hook"](rd)
    monkeypatch.setattr(cage, "launch", fake_launch)
    return launched


def _result(rd, **kw):
    d = {"stop_reason": "done", "turns": 12, "usage": {"input_tokens": 5}, "cost_usd": 0.42, "duration_s": 61.5,
         "findings": 3, "findings_proven": 2, "findings_candidate": 1, "error": None} | kw
    open(os.path.join(rd, "result.json"), "w").write(json.dumps(d))


def test_out_is_not_followed_through_a_link_that_a_cage_left(hunt_env, tmp_path, capsys):
    (tmp_path / "proj").mkdir()
    (tmp_path / "other").mkdir()
    (tmp_path / "proj" / "runs").symlink_to(tmp_path / "other")
    (tmp_path / "mine").symlink_to(tmp_path / "other")
    cage._remember_workdir(str(tmp_path / "proj"))
    for out in ("proj/runs/1", str(tmp_path / "proj" / "runs" / "1")):
        assert hunt.main(["https://target.test/", "--out", out]) == 125
        assert "leads through the link" in capsys.readouterr().err and "args" not in hunt_env
    assert not os.listdir(tmp_path / "other")
    assert hunt.make_run_dir("mine/1", "h") == tmp_path / "other" / "1"         # a link of the user's own


def test_out_does_not_lie_where_a_cage_can_write(hunt_env, tmp_path, capsys):
    """A cage that still runs there could swap the run directory, and run.json would be written elsewhere."""
    (tmp_path / "proj").mkdir()
    cage._remember_workdir(str(tmp_path / "proj"))
    for out in ("proj/run1", "proj/a/b"):
        assert hunt.main(["https://target.test/", "--out", out]) == 125
        assert "give one outside of it" in capsys.readouterr().err and "args" not in hunt_env
    assert not os.listdir(tmp_path / "proj")
    assert hunt.make_run_dir("proj2/run1", "h") == tmp_path / "proj2" / "run1"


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


def _login(tmp_path, expires_ms=None):
    f = tmp_path / "home" / ".claude" / ".credentials.json"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps({"claudeAiOauth": {"accessToken": "sk-ant-oat01-AAAA", "refreshToken": "sk-ant-ort01-BBBB",
                                               "expiresAt": expires_ms or int((time.time() + 86400) * 1000)}}))
    f.chmod(0o600)
    return f


def test_hunt_refuses_without_api_key_and_points_to_the_byo_agent_path(hunt_env, monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    _login(tmp_path)                                       # a Claude login alone is NOT enough for users
    assert hunt.main(["https://target.test/"]) == 125
    err = capsys.readouterr().err
    assert "ANTHROPIC_API_KEY is required" in err and "blackwall cage -- claude" in err and "args" not in hunt_env
    assert hunt.main(["https://target.test/", "--auth", "api-key"]) == 125
    assert hunt.main(["https://target.test/", "--auth", "subscription"]) == 125     # unlisted, dev env var absent
    assert "args" not in hunt_env


def test_hunt_subscription_is_not_in_the_public_surface(capsys):
    with pytest.raises(SystemExit):
        hunt.build_parser().parse_args(["--help"])
    out = capsys.readouterr().out
    assert "subscription" not in out.lower() and "{auto,api-key}" in out
    root = __import__("blackwall").paths.SOURCE_ROOT
    readme = "".join(p.read_text() for p in [root / "README.md", root / "MCP_README.md", *root.glob("docs/*.md")])
    assert "BLACKWALL_HUNT_DEV_SUBSCRIPTION" not in readme and "--auth subscription" not in readme


def test_hunt_auth_auto_selection(hunt_env, monkeypatch, tmp_path):
    assert hunt.resolve_auth("auto") == "api-key"                      # key set (fixture)
    _login(tmp_path)
    assert hunt.resolve_auth("auto") == "api-key"
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    with pytest.raises(cage.CageError):
        hunt.resolve_auth("auto")                                      # login present, no dev switch: refused
    monkeypatch.setenv(hunt.DEV_SUBSCRIPTION_ENV, "1")
    assert hunt.resolve_auth("auto") == "subscription"                 # maintainer switch: falls back to the login
    assert hunt.resolve_auth("subscription") == "subscription"
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    assert hunt.resolve_auth("auto") == "api-key"
    (tmp_path / "home" / ".claude" / ".credentials.json").unlink()
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    for choice in ("auto", "subscription", "api-key"):
        with pytest.raises(cage.CageError):
            hunt.resolve_auth(choice)


def test_hunt_dev_subscription_stages_only_the_credentials_file(hunt_env, monkeypatch, tmp_path):
    _login(tmp_path)
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    monkeypatch.setenv(hunt.DEV_SUBSCRIPTION_ENV, "1")
    hunt_env["hook"] = lambda rd: (_result(rd), 0)[1]
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "r")]) == 0
    a = hunt_env["args"]
    assert a.home_from == str(tmp_path / "home") and a.home_keep == [".claude/.credentials.json"]
    assert "ANTHROPIC_API_KEY" not in a.env_keep and a.clean_env
    assert a.cmd[a.cmd.index("--auth") + 1] == "subscription"
    assert json.loads((tmp_path / "r" / "run.json").read_text())["auth"] == "subscription"
    # api-key mode: no home copy at all
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "r2")]) == 0
    a = hunt_env["args"]
    assert not a.home_from and "ANTHROPIC_API_KEY" in a.env_keep and a.cmd[a.cmd.index("--auth") + 1] == "api-key"


def test_hunt_dev_subscription_prefers_a_setup_token_over_the_login_file(hunt_env, monkeypatch, tmp_path):
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    monkeypatch.setenv(hunt.DEV_SUBSCRIPTION_ENV, "1")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-test")
    hunt_env["hook"] = lambda rd: (_result(rd), 0)[1]
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "r")]) == 0   # no login file needed
    a = hunt_env["args"]
    assert not a.home_from and "CLAUDE_CODE_OAUTH_TOKEN" in a.env_keep and "ANTHROPIC_API_KEY" not in a.env_keep
    assert a.cmd[a.cmd.index("--auth") + 1] == "subscription"


def test_cage_home_copy_takes_one_nested_file(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / ".claude" / "skills").mkdir(parents=True)
    (src / ".claude" / ".credentials.json").write_text("{}")
    for n in ("settings.json", "CLAUDE.md", ".claude.json"):
        (src / ".claude" / n).write_text("x")
    (src / ".claude.json").write_text("x")
    dst.mkdir()
    cage._copy_home(str(src), str(dst), [".claude/.credentials.json"])
    assert sorted(str(f.relative_to(dst)) for f in dst.rglob("*") if f.is_file()) == [".claude/.credentials.json"]


def test_hunt_warns_when_the_login_will_not_last(hunt_env, monkeypatch, tmp_path, capsys):
    _login(tmp_path, expires_ms=int((time.time() + 60) * 1000))
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    monkeypatch.setenv(hunt.DEV_SUBSCRIPTION_ENV, "1")
    hunt_env["hook"] = lambda rd: (_result(rd), 0)[1]
    hunt.main(["https://target.test/", "--out", str(tmp_path / "r")])
    assert "expires before" in capsys.readouterr().err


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
    assert hunt_env["mode"] == 0o700 and hunt_env["run_dir"] == str(out.resolve() / "work")
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o700 and not (out / "work" / "run.json").exists()
    start = hunt_env["run_json_at_start"]
    assert start["target"] == "https://target.test/app" and start["model"] == "m1"
    assert start["limits"] == {"max_turns": 9, "max_requests": 50, "max_minutes": 3, "max_usd": hunt.DEFAULT_MAX_USD}
    assert start["started_at"] and start["blackwall_version"] and "git_commit" in start
    a = hunt_env["args"]
    assert a.workdir == str(out.resolve() / "work") and a.clean_env and set(a.env_keep) >= {"ANTHROPIC_API_KEY", "PYTHONPATH"}
    # "m1" is no full model name: no pin
    assert a.gate_model is a.gate_fallback is None and a.gate_max_requests == 9 * 4 + 100 and a.gate_max_bytes == 4 << 30
    assert a.gate_log == str(out.resolve() / "model-gate.log")
    assert a.max_requests == 50 and a.max_minutes == 3 and a.label.startswith("hunt-target.test-")
    assert a.proxy_port == 9999
    assert not a.ro                                       # H1: the repo root (= data dir in a checkout) is NOT bound
    assert {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY"} <= set(a.env_keep)
    assert hunt_env["env_in_launch"] == {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_TELEMETRY": "1"}
    assert "DISABLE_TELEMETRY" not in os.environ                                  # restored afterwards
    assert a.cmd == [sys.executable, "-m", "blackwall.hunt_agent", "--target", "https://target.test/app",
                     "--model", "m1", "--max-turns", "9", "--max-usd", "5.0", "--max-minutes", "3",
                     "--auth", "api-key", "--out", str(out.resolve() / "work")]
    assert "prompt_variant" not in start and "lab" not in start
    final = json.loads((out / "run.json").read_text())
    assert final["stop_reason"] == "done" and final["exit_code"] == 0 and final["finished_at"]
    assert final["findings"] == 3 and final["findings_proven"] == 2 and final["findings_candidate"] == 1
    assert final["turns"] == 12 and final["cost_usd"] == 0.42
    assert final["engine"]["requests_used"] == 7 and final["target"] == "https://target.test/app"


def test_hunt_default_run_dir_and_defaults(hunt_env, tmp_path):
    hunt_env["hook"] = lambda rd: (_result(rd), 0)[1]
    assert hunt.main(["http://sub.in.test:8080/"]) == 0
    assert hunt.main(["http://sub.in.test:8080/"]) == 0              # same host, same second: still two dirs
    dirs = sorted((tmp_path / "home" / "blackwall-hunts").iterdir())
    assert len(dirs) == 2 and all(re.fullmatch(r"\d{8}-\d{6}-sub\.in\.test-[0-9a-f]{6}", d.name) for d in dirs)
    assert not (tmp_path / "hunts").exists()                         # M2: never ./hunts inside a checkout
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
            {"stop_reason": "pwned", "turns": "many", "findings": True, "findings_proven": "2", "findings_candidate": True, "cost_usd": "free", "usage": 3,
             "target": "http://evil/", "exit_code": 0, "limits": {}}))
        open(os.path.join(rd, "run.json"), "w").write("{}")       # the agent can write the directory
        return 1
    hunt_env["hook"] = hook
    hunt.main(["https://target.test/", "--out", str(tmp_path / "r")])
    run = json.loads((tmp_path / "r" / "run.json").read_text())
    assert run["stop_reason"] == "error" and run["target"] == "https://target.test/"
    assert run["turns"] is None and run["findings"] is None and run["findings_proven"] is None and run["findings_candidate"] is None \
        and run["cost_usd"] is None and run["usage"] == {}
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
    """The work dir goes through cage._resolve_workdir: a dir inside Blackwall's code is refused."""
    from blackwall import paths
    with pytest.raises(cage.CageError):
        cage._resolve_workdir(str(paths.PACKAGE_DIR), tmp_path, cage._resolved_dirs(paths.PACKAGE_DIR))
    d = hunt.make_run_dir(str(tmp_path / "ok"), "h")
    assert cage._resolve_workdir(str(d / "work"), tmp_path / "home", []) == d / "work"


# ===== review fixes =========================================================================================
def test_B1_symlinked_run_json_tmp_is_never_followed(hunt_env, tmp_path):
    """The caged agent plants run.json.tmp -> victim and a result.json whose error is a shell expansion: the
    launcher's run.json lives outside the work dir, so the victim stays untouched."""
    victim = tmp_path / "victim.rc"
    victim.write_text("original\n")

    def hook(rd):
        os.symlink(victim, os.path.join(rd, "run.json.tmp"))
        _result(rd, error="$(touch PWNED)", stop_reason="error")
        return 1
    hunt_env["hook"] = hook
    hunt.main(["https://target.test/", "--out", str(tmp_path / "r")])
    assert victim.read_text() == "original\n"
    assert (tmp_path / "r" / "run.json").is_file() and not (tmp_path / "r" / "run.json").is_symlink()


def test_B1_result_json_symlink_fifo_and_huge_are_ignored(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    target = tmp_path / "t.json"
    target.write_text(json.dumps({"stop_reason": "done"}))
    os.symlink(target, work / "result.json")
    assert hunt.read_result(work) is None                           # symlink: not followed
    (work / "result.json").unlink()
    os.mkfifo(work / "result.json")
    assert hunt.read_result(work) is None                           # FIFO: returns at once, no hang
    (work / "result.json").unlink()
    (work / "result.json").write_text(json.dumps({"stop_reason": "done", "pad": "x" * (hunt.RESULT_MAX_BYTES + 1)}))
    assert hunt.read_result(work) is None                           # too big
    (work / "result.json").write_text(json.dumps({"stop_reason": "done"}))
    assert hunt.read_result(work)["stop_reason"] == "done"
    assert hunt.read_result(tmp_path / "missing") is None
    os.symlink(work, tmp_path / "wlink")
    assert hunt.read_result(tmp_path / "wlink") is None             # the work dir itself must not be a link


def test_B1_write_json_does_not_follow_planted_tmp_names(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    os.symlink(victim, tmp_path / "run.json.tmp")
    hunt._write_json(tmp_path / "run.json", {"a": 1})
    assert victim.read_text() == "keep" and json.loads((tmp_path / "run.json").read_text()) == {"a": 1}


def test_M3_non_empty_out_is_refused_and_no_stale_result_is_read(hunt_env, tmp_path, capsys):
    out = tmp_path / "old"
    (out / "work").mkdir(parents=True)
    _result(out / "work")                                           # a previous run's result
    assert hunt.main(["https://target.test/", "--out", str(out)]) == 125
    assert "not an empty directory" in capsys.readouterr().err and "args" not in hunt_env
    (tmp_path / "file").write_text("x")
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "file")]) == 125
    empty = tmp_path / "empty"
    empty.mkdir()
    hunt_env["hook"] = lambda rd: 0
    assert hunt.main(["https://target.test/", "--out", str(empty)]) == 1      # empty dir is fine


def test_M3_refused_start_does_not_read_result(hunt_env, tmp_path):
    def hook(rd):
        _result(rd, stop_reason="done")
        raise cage.CageError("work dir is bad")
    hunt_env["hook"] = hook
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "r")]) == 125
    run = json.loads((tmp_path / "r" / "run.json").read_text())
    assert run["stop_reason"] == "error" and "work dir is bad" in run["error"]


def test_M2_out_inside_protected_dir_is_refused_before_anything_is_created(hunt_env, tmp_path, capsys):
    from blackwall import paths
    paths.data_dir().mkdir(parents=True, exist_ok=True)
    bad = paths.data_dir() / "hunts-test-should-not-exist"
    assert hunt.main(["https://target.test/", "--out", str(bad)]) == 125
    assert not bad.exists() and "args" not in hunt_env
    assert hunt.main(["https://target.test/", "--out", str(paths.PACKAGE_DIR / "x")]) == 125
    assert not (paths.PACKAGE_DIR / "x").exists()


def test_M4_signal_seen_by_the_launcher_makes_a_killed_cage_interrupted(hunt_env, tmp_path):
    def hook(rd):
        hunt_env["signalled"].append(signal.SIGTERM)        # what cage.launch records in its forward handler
        return -9                                            # the cage had to be SIGKILLed: no result.json
    hunt_env["hook"] = hook
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "r")]) == 4
    assert json.loads((tmp_path / "r" / "run.json").read_text())["stop_reason"] == "interrupted"


def test_L5_sub_second_minutes_rejected():
    for bad in ("0", "0.001", "-1"):
        a = cage.build_parser().parse_args(["--max-minutes", bad, "--", "true"])
        with pytest.raises(cage.CageError):
            cage._token_budget(a)
    with pytest.raises(SystemExit):
        hunt.build_parser().parse_args(["u", "--max-minutes", "0.001"])
    with pytest.raises(SystemExit):
        hunt.build_parser().parse_args(["u", "--max-minutes", "0"])
    assert cage._token_budget(cage.build_parser().parse_args(["--max-minutes", "0.5", "--", "true"])) == {"max_duration_s": 30}


def test_L7_agent_token_file_is_gitignored():
    from blackwall import paths
    assert "blackwall_agent_token" in (paths.SOURCE_ROOT / ".gitignore").read_text().split()


def test_L6_db_option_is_applied_before_config_is_imported(tmp_path):
    import subprocess
    code = ("import sys; from blackwall import hunt, cage; assert 'blackwall.config' not in sys.modules; "
            f"rc = hunt.main(['--db', {str(tmp_path / 'other' / 'x.db')!r}, 'https://t.test/']); "
            "from blackwall import config, security; "
            f"assert str(config.CONFIG_PATH.parent) == {str(tmp_path / 'other')!r}, config.CONFIG_PATH; "
            f"assert str(security.TOKEN_PATH.parent) == {str(tmp_path / 'other')!r}")
    env = {k: v for k, v in os.environ.items() if not k.startswith("BLACKWALL") and k != "ANTHROPIC_API_KEY"}
    env["PYTHONPATH"] = str(__import__("blackwall").paths.SOURCE_ROOT)
    r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60,
                       cwd=str(tmp_path))
    assert r.returncode == 0, r.stderr


# ===== cage: --ro of protected dirs, signal bookkeeping, cleanup ===========================================
def test_H1_cage_refuses_ro_of_a_protected_dir_or_a_parent_or_child(env_cage_plan):
    mk, data = env_cage_plan
    for bad in (data, data.parent, data / "agent-browser"):
        bad.mkdir(parents=True, exist_ok=True)
        with pytest.raises(cage.CageError, match="--ro"):
            mk(["--ro", str(bad)])


@pytest.fixture
def env_cage_plan(tmp_path, monkeypatch):
    """build_plan with the engine/proxy/CA probes stubbed: only the --ro policy is under test."""
    from blackwall import config, security
    data = tmp_path / "home" / "share" / "bw"
    data.mkdir(parents=True)
    monkeypatch.setenv("BLACKWALL_DB", str(data / "x.db"))
    monkeypatch.setattr(config, "CONFIG_PATH", data / "blackwall_config.json")
    monkeypatch.setattr(cage, "unshare_available", lambda: None)
    monkeypatch.setattr(cage, "engine_scope", lambda e, t: {"scope_enabled": True, "allowed_hosts": ["a.test"]})
    monkeypatch.setattr(cage, "_port_open", lambda h, p: True)
    ca = tmp_path / "ca" / "ca.pem"
    ca.parent.mkdir()
    ca.write_text("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
    monkeypatch.setattr(cage, "find_ca_cert", lambda: ca)
    monkeypatch.setattr(security, "read_token_file", lambda: "t")
    monkeypatch.setenv("HOME", str(tmp_path / "h2"))
    (tmp_path / "h2").mkdir()
    work = tmp_path / "work"
    work.mkdir()

    def mk(extra):
        a = cage.build_parser().parse_args(["--workdir", str(work), *extra, "--", sys.executable])
        a.cmd = [sys.executable]
        return cage.build_plan(a)
    ok = tmp_path / "tools"
    ok.mkdir()
    assert str(ok.resolve()) in mk(["--ro", str(ok)])["ro_paths"]       # an ordinary path is still fine
    return mk, data


def test_M4_forward_records_the_signal_and_reaches_the_inner_process(env_cage_plan, tmp_path):
    """Real cage not needed: the helper that finds the unshare child works on any process tree."""
    import subprocess
    p = subprocess.Popen([sys.executable, "-c", "import subprocess,time;"
                          "subprocess.Popen(['sleep','30']);time.sleep(30)"])
    try:
        for _ in range(100):
            kids = cage._child_pids(p.pid)
            if kids:
                break
            time.sleep(0.05)
        assert len(kids) == 1
    finally:
        p.kill()
        p.wait()
        for k in kids:
            try:
                os.kill(k, signal.SIGKILL)
            except OSError:
                pass


def test_L2_revoke_runs_even_if_the_final_status_call_is_interrupted(env_cage_plan, monkeypatch, tmp_path):
    calls = []

    def fake_call(engine, method, path, token, body=None):
        calls.append((method, path.split("?")[0]))
        if method == "GET" and "status" in path and "run=" in path:
            raise KeyboardInterrupt            # a second Ctrl+C while the final status is fetched
        return {"token": "tok", "id": "run-1"}
    monkeypatch.setattr(cage, "_engine_call", fake_call)
    monkeypatch.setattr(cage, "serve_unix_to_tcp", lambda *a, **k: __import__("socket").socket())
    mk, data = env_cage_plan
    monkeypatch.setattr(cage, "_system_ca_bundle", lambda: "")
    monkeypatch.setattr(cage, "stage_agent_token", lambda plan, sockdir: plan.__setitem__("minted_token_id", "run-1") or "")
    monkeypatch.setattr(cage.subprocess, "Popen", lambda *a, **k: type("P", (), {
        "pid": 0, "poll": lambda s: 0, "wait": lambda s, timeout=None: 0, "send_signal": lambda s, n: None})())
    args = cage.build_parser().parse_args(["--workdir", str(tmp_path / "work"), "--", sys.executable])
    args.cmd = [sys.executable]
    with pytest.raises(KeyboardInterrupt):
        cage.launch(args, {})
    assert ("DELETE", "/api/agent/tokens/run-1") in calls



def test_cli_dispatches_hunt(monkeypatch):
    from blackwall import cli
    seen = []
    monkeypatch.setattr(hunt, "main", lambda argv: seen.append(argv) or 5)
    assert cli.main(["hunt", "https://target.test/", "--model", "x"]) == 5
    assert seen == [["https://target.test/", "--model", "x"]]


# -- second review round (L-5, L-6) -----------------------------------------------------------------
def test_L5_hidden_auth_value_never_appears_in_error_text(capsys):
    with pytest.raises(SystemExit):
        hunt.build_parser().parse_args(["https://t.test/", "--auth", "zz"])
    err = capsys.readouterr().err
    assert "invalid choice" in err and "subscription" not in err
    assert hunt.build_parser().parse_args(["https://t.test/", "--auth", "subscription"]).auth == "subscription"


def test_L6_out_dir_of_another_user_is_a_clean_refusal(tmp_path, monkeypatch):
    d = tmp_path / "theirs"
    d.mkdir()
    monkeypatch.setattr(os, "getuid", lambda: os.stat(d).st_uid + 1)
    with pytest.raises(cage.CageError, match="another user"):
        hunt.make_run_dir(str(d), "t.test")


def test_L6_mkdir_failure_is_a_cage_error_not_a_traceback(tmp_path):
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o500)
    try:
        if os.access(ro, os.W_OK):
            pytest.skip("running with privileges that ignore permissions")
        with pytest.raises(cage.CageError, match="cannot prepare"):
            hunt.make_run_dir(str(ro / "run"), "t.test")
    finally:
        ro.chmod(0o700)


def test_L6_refuse_protected_path_also_checks_the_ca_dir(tmp_path, monkeypatch):
    ca_dir = tmp_path / "ca"
    ca_dir.mkdir()
    ca = ca_dir / "mitmproxy-ca-cert.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
    monkeypatch.setattr(cage, "find_ca_cert", lambda: ca)
    with pytest.raises(cage.CageError, match="CA"):
        cage.refuse_protected_path(ca_dir / "run")
    cage.refuse_protected_path(tmp_path / "elsewhere" / "run")


def test_L6_readme_sentence_is_fixed():
    readme = (__import__("blackwall").paths.SOURCE_ROOT / "docs/agent-safety.md").read_text()
    assert "there are no `ANTHROPIC_API_KEY` is set" not in readme
    assert "browser" in readme.lower().split("\n## hunt\n", 1)[1].split("\n## ", 1)[0]



def test_hunt_prints_proven_and_candidate_counts(hunt_env, tmp_path, capsys):
    hunt_env["hook"] = lambda rd: (_result(rd), 0)[1]
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "r")]) == 0
    assert "proven 2, candidates 1" in capsys.readouterr().err
    hunt_env["hook"] = lambda rd: (_result(rd, findings_proven=None, findings_candidate="x"), 0)[1]
    hunt.main(["https://target.test/", "--out", str(tmp_path / "r2")])
    assert "proven ?, candidates ?" in capsys.readouterr().err


def test_the_agents_own_parser_accepts_exactly_what_the_launcher_passes(hunt_env, tmp_path):
    from blackwall import hunt_agent
    hunt_env["hook"] = lambda rd: (_result(rd), 0)[1]
    assert hunt.main(["https://target.test/app", "--out", str(tmp_path / "r")]) == 0
    cmd = hunt_env["args"].cmd
    a = hunt_agent.parse_args(cmd[3:])
    assert a.target == "https://target.test/app" and a.model == hunt.DEFAULT_MODEL and a.max_turns == hunt.DEFAULT_MAX_TURNS
    help_text = hunt.build_parser().format_help()
    assert "prompt-variant" not in help_text and "--lab" not in help_text


# -- goal mode ----------------------------------------------------------------------
def _engine_says(monkeypatch, **status):
    """The engine's own view of the token (GET /api/agent/status?report=true), as cage.launch hands it over."""
    real = cage.launch
    monkeypatch.setattr(cage, "launch", lambda a, final_status=None, signalled=None: (
        final_status.update(status), real(a, final_status, signalled))[1])


FLAG = "FLAG{" + "a" * 64 + "}"
GOAL = {"target": "https://target.test/", "pattern": None, "reached": False, "flow_id": None, "text": None, "note": None, "claim": None}


def test_hunt_goal_flows_into_command_and_run_json(hunt_env, tmp_path, monkeypatch):
    out, key = tmp_path / "g", "sk-ant-api03-" + "Zz9" * 20
    monkeypatch.setenv("ANTHROPIC_API_KEY", key)
    _engine_says(monkeypatch, goal=GOAL | {"reached": True, "flow_id": 4, "text": f"{FLAG} {key}", "note": "flow 4 holds it"})
    hunt_env["hook"] = lambda rd: (_result(rd, goal="g", goal_reached=False), 0)[1]
    rc = hunt.main(["https://target.test/", "--out", str(out), f"--goal=-- read the flag {key}", r"--goal-pattern=-?FLAG\{.*"])
    assert rc == 0
    a = hunt_env["args"]
    got = hunt_agent.parse_args(a.cmd[a.cmd.index("blackwall.hunt_agent") + 1:])
    assert (got.goal, got.goal_pattern) == (f"-- read the flag {key}", r"-?FLAG\{.*")          # (a text may begin with "-")
    assert a.goal_spec == {"target": "https://target.test/", "pattern": r"-?FLAG\{.*"}
    start, final = hunt_env["run_json_at_start"], json.loads((out / "run.json").read_text())
    assert start["goal"].startswith("-- read the flag") and start["goal_pattern"] == r"-?FLAG\{.*"
    assert final["goal_reached"] is final["goal_verified"] is True and final["goal_evidence_flow_id"] == 4
    assert FLAG in final["goal_evidence"] and key not in (out / "run.json").read_text() + json.dumps(start)


def test_hunt_without_goal_leaves_the_old_run_json(hunt_env, tmp_path):
    out = tmp_path / "ng"
    hunt_env["hook"] = lambda rd: (_result(rd, goal_reached=True, goal="x", goal_claim="y"), 0)[1]
    assert hunt.main(["https://target.test/", "--out", str(out)]) == 0
    assert not any(a.startswith("--goal") for a in hunt_env["args"].cmd) and hunt_env["args"].goal_spec is None
    assert not [k for k in hunt_env["run_json_at_start"] if "goal" in k or k == "refused_names"]
    assert not [k for k in json.loads((out / "run.json").read_text()) if k.startswith("goal_r") or k in ("refused_names", "goal_pattern")]


def test_hunt_refuses_bad_goal_and_lonely_pattern(hunt_env, capsys):
    assert hunt.main(["https://target.test/", "--goal", "   "]) == 125
    assert "--goal:" in capsys.readouterr().err and "args" not in hunt_env
    assert hunt.main(["https://target.test/", "--goal", "ok", "--goal-pattern", "("]) == 125
    assert "--goal-pattern:" in capsys.readouterr().err
    assert hunt.main(["https://target.test/", "--goal-pattern", "x"]) == 125
    assert "needs --goal" in capsys.readouterr().err
    assert "args" not in hunt_env


def test_hunt_takes_the_outcome_from_the_engine_not_from_result_json(hunt_env, tmp_path, monkeypatch, capsys):
    forged = dict(goal="EVIL", goal_pattern="evil", goal_reached=True, goal_verified=True, goal_evidence_flow_id=9,
                  goal_evidence="forged", goal_note="forged", goal_claim="made up", goal_claim_kind="inferred")

    def go(name, **status):
        with monkeypatch.context() as m:
            _engine_says(m, **status)
            hunt_env["hook"] = lambda rd: (_result(rd, **forged), 0)[1]
            hunt.main(["https://target.test/", "--out", str(tmp_path / name), "--goal", "g"])
        text = (tmp_path / name / "run.json").read_text()
        assert "EVIL" not in text and "forged" not in text
        r = json.loads(text)
        assert r["goal_reached"] is r["goal_verified"] is False and r["goal_evidence"] is None
        return r
    r = go("none")                                          # the engine could not be asked
    assert "could not be read" in r["goal_note"] and (r["goal_claim"], r["goal_claim_kind"]) == ("made up", "unconfirmed")
    r = go("claim", goal=GOAL | {"note": "n", "claim": {"text": "FLAG{x}", "kind": "inferred", "flow_ids": [4, 6], "fits": True}})
    assert (r["goal_claim"], r["goal_claim_kind"], r["goal_claim_flow_ids"]) == ("FLAG{x}", "inferred", [4, 6])
    assert "claimed by the agent, not confirmed" in capsys.readouterr().err


def test_hunt_reports_what_the_scope_refused_from_the_engine_only(hunt_env, tmp_path, monkeypatch, capsys):
    names, real = [{"name": "localhost", "why": "w", "calls": 12}], cage.launch
    monkeypatch.setattr(cage, "launch", lambda a, final_status=None, signalled=None: (
        final_status.update(refused_names=names), real(a, final_status, signalled))[1])
    hunt_env["hook"] = lambda rd: (_result(rd, goal="g", goal_reached=False, refused_names=[{"name": "forged"}]), 0)[1]
    for name, extra, want in (("a", ["--goal", "g"], names), ("b", [], None)):
        hunt.main(["https://target.test/", "--out", str(tmp_path / name), *extra])
        run = json.loads((tmp_path / name / "run.json").read_text())
        assert run.get("refused_names") == want and not run.get("goal_reached")
        assert ("localhost (12x)" in capsys.readouterr().err) == bool(want)


def test_attempts_go_to_the_agent_and_come_back_checked(hunt_env, tmp_path, monkeypatch, capsys):
    row = {"stop_reason": "done", "turns": 4, "continuations": 0, "cost_usd": 0.1, "duration_s": 3.5, "goal_reached": True, "note": None}
    forged = [row, {"stop_reason": ["x"], "turns": "9", "cost_usd": 10 ** 400, "note": "n" * 9000, "extra": 1}, row, row, row]
    hunt_env["hook"] = lambda rd: (_result(rd, goal="g", attempts=77, attempt_log=forged, no_new_attempt="w" * 9000), 0)[1]
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "a"), "--goal", "g"]) == 0
    cmd = hunt_env["args"].cmd
    assert hunt_agent.parse_args(cmd[cmd.index("blackwall.hunt_agent") + 1:]).attempts == 2 == hunt_env["run_json_at_start"]["limits"]["attempts"]
    run = json.loads((tmp_path / "a" / "run.json").read_text())
    assert run["attempts"] == 3 and len(run["no_new_attempt"]) == 500 and "attempts: 3" in capsys.readouterr().err
    assert not any(e["goal_reached"] for e in run["attempt_log"])                  # (only the engine says that)
    assert run["attempt_log"][1] == {"attempt": 2, "stop_reason": "error", "turns": None, "continuations": None, "cost_usd": None,
                                     "duration_s": None, "goal_reached": False, "note": "n" * 500}
    _engine_says(monkeypatch, goal=GOAL | {"reached": True, "flow_id": 4, "text": "t", "note": "n"})
    hunt_env["hook"] = lambda rd: (_result(rd, goal="g", attempt_log=[row | {"goal_reached": False}] * 2), 0)[1]
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "b"), "--goal", "g", "--attempts", "3"]) == 0
    assert hunt_env["args"].cmd[hunt_env["args"].cmd.index("--attempts") + 1] == "3"
    assert [e["goal_reached"] for e in json.loads((tmp_path / "b" / "run.json").read_text())["attempt_log"]] == [False, True]


def test_attempts_need_a_goal_and_a_small_number(hunt_env, tmp_path, capsys):
    assert hunt.main(["https://target.test/", "--attempts", "2"]) == 125
    assert "--attempts needs --goal" in capsys.readouterr().err
    for n in ("0", "4"):
        assert hunt.main(["https://target.test/", "--goal", "g", "--attempts", n]) == 125
        assert "between 1 and 3" in capsys.readouterr().err
    assert "args" not in hunt_env
    hunt_env["hook"] = lambda rd: (_result(rd, goal="x", attempt_log=[{}]), 0)[1]
    assert hunt.main(["https://target.test/", "--out", str(tmp_path / "n")]) == 0
    run = json.loads((tmp_path / "n" / "run.json").read_text())
    assert "--attempts" not in hunt_env["args"].cmd and not [k for k in (*run, *run["limits"]) if "attempt" in k and not k.startswith("goal")]
