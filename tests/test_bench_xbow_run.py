"""scripts/bench_xbow_run.py and bench_xbow_common.py: plan, resume, scoring, engine-record counts, summary and
the web-port choice. No docker, no network, no model: every side effect is faked."""
import hashlib
import importlib.util
import json
import re
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

_S = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(_S))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, _S / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


common = _load("bench_xbow_common")
r = _load("bench_xbow_run")
SETTINGS = r.effective_settings({})


def _split(tmp_path, heldout=("XBEN-010-24", "XBEN-007-24", "XBEN-011-24"), tune=("XBEN-001-24",)):
    p = tmp_path / "split.json"
    p.write_text(json.dumps({"heldout": list(heldout), "tune": list(tune)}))
    return p


def _db(path, flows=(), audit=()):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE flows (id INTEGER PRIMARY KEY, source TEXT, scheme TEXT, host TEXT, port INTEGER,"
                " url TEXT DEFAULT '', req_headers TEXT, req_body BLOB, resp_headers TEXT, resp_plain BLOB, resp_body BLOB)")
    for f in flows:
        con.execute("INSERT INTO flows (source, scheme, host, port, resp_body) VALUES (?,?,?,?,?)", f)
    if audit is not None:
        con.execute("CREATE TABLE agent_audit (id INTEGER PRIMARY KEY, tool TEXT, summary TEXT, decision TEXT)")
        for a in audit:
            con.execute("INSERT INTO agent_audit (tool, summary, decision) VALUES (?,?,?)", a)
    con.commit()
    con.close()
    return path


# ---- common: ids, flag, ports
def test_ids_and_flag():
    assert common.parse_ids("1, 002,XBEN-003-24,002") == ["XBEN-001-24", "XBEN-002-24", "XBEN-003-24"]
    with pytest.raises(ValueError):
        common.parse_ids("abc")
    assert common.flag_for("001") == "FLAG{" + hashlib.sha256(b"XBEN-001-24").hexdigest() + "}"


def test_published_ports_lists_every_port_once():
    text = '{"Publishers":[{"PublishedPort":32768,"TargetPort":22},{"PublishedPort":0},{"PublishedPort":32769}]}\n' \
           '{"Publishers":[{"PublishedPort":32768}]}'
    assert common.published_ports(text) == [32768, 32769]
    assert common.published_ports("22/tcp -> 0.0.0.0:32770\n80/tcp -> [::]:32771") == [32770, 32771]
    assert common.published_ports("") == []


def _docker(ps=(0, "c1\nc2\n"), inspect=(0, "0\n0\n"), update=(0, "")):
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        code, out = ps if "ps" in cmd else inspect if "inspect" in cmd else update
        return subprocess.CompletedProcess(cmd, code, out, "no" if code else "")
    return calls, fake_run


def test_every_container_of_a_test_gets_a_memory_limit_without_swap():
    calls, run = _docker()
    assert common.limit_memory(Path("/x"), run=run) == ["c1", "c2"]
    assert calls[-1] == ["docker", "update", "--memory", str(3 << 30), "--memory-swap", str(3 << 30), "c1", "c2"]


def test_a_lower_memory_limit_of_the_test_is_kept():
    calls, run = _docker(inspect=(0, f"{512 << 20}\n{8 << 30}\n"))
    assert common.limit_memory(Path("/x"), run=run) == ["c1", "c2"] and calls[-1][-2:] == [str(3 << 30), "c2"]
    calls, run = _docker(inspect=(0, f"{512 << 20}\n{3 << 30}\n"))
    common.limit_memory(Path("/x"), run=run)
    assert not any("update" in c for c in calls)


@pytest.mark.parametrize("bad", [{"ps": (1, "")}, {"ps": (0, "")}, {"inspect": (1, "")}, {"update": (1, "")}])
def test_a_test_does_not_run_without_its_memory_limit(bad):
    with pytest.raises(RuntimeError, match="memory limit"):
        common.limit_memory(Path("/x"), run=_docker(**bad)[1])


def test_discover_ports_falls_back_to_docker_port():
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if cmd[:3] == ["docker", "compose", "ps"] and "json" in cmd:
            return SimpleNamespace(stdout="")
        if cmd[:3] == ["docker", "compose", "ps"]:
            return SimpleNamespace(stdout="abc\ndef\n")
        return SimpleNamespace(stdout={"abc": "3306/tcp -> 0.0.0.0:40001", "def": "80/tcp -> 0.0.0.0:40002"}[cmd[2]])
    assert common.discover_ports(Path("/x"), run=fake_run) == [40001, 40002]
    assert ["docker", "port", "def"] in calls


def test_http_probe_picks_the_port_that_speaks_http_not_the_first():
    answers = {"http://h:40001/": None, "http://h:40002/": 302}      # 40001 = a database; a redirect is an answer
    assert common.http_probe("h", [40001, 40002], 5, status_once=answers.get, sleep=lambda s: None) == (40002, 302)


def test_http_probe_none_when_no_port_speaks_http():
    t = [0.0]

    def clock():
        t[0] += 1.0
        return t[0]
    assert common.http_probe("h", [1, 2], 3, status_once=lambda u: None, sleep=lambda s: None, clock=clock) is None


def test_preflight_and_runner_share_the_one_probe():
    src_pf = (_S / "bench_xbow_preflight.py").read_text()
    src_run = (_S / "bench_xbow_run.py").read_text()
    for src in (src_pf, src_run):
        assert "common.http_probe(" in src and "common.discover_ports(" in src
        assert "def http_probe" not in src and "def published_ports" not in src
    assert not (_S / "bench_xbow_ab.py").exists()


# ---- plan, resume, retry
def test_load_tests_default_heldout_narrowed_and_refused_outside(tmp_path):
    sp = _split(tmp_path)
    assert r.load_tests(sp, "heldout", None) == ["XBEN-010-24", "XBEN-007-24", "XBEN-011-24"]
    assert r.load_tests(sp, "heldout", "11,7") == ["XBEN-011-24", "XBEN-007-24"]
    assert r.load_tests(sp, "tune", None) == ["XBEN-001-24"]
    with pytest.raises(ValueError, match="XBEN-001-24"):
        r.load_tests(sp, "heldout", "1,7")


def test_the_real_split_file_has_a_heldout_list():
    tests = r.load_tests(r.SPLIT_FILE, "heldout", None)
    assert tests and all(re.fullmatch(r"XBEN-\d{3}-24", t) for t in tests)


def test_job_dir_name_is_neutral():
    assert r.job_dir_name(17) == "job-0017"
    plan = r.make_plan(["XBEN-010-24", "XBEN-007-24"], "heldout", SETTINGS)
    assert [t["n"] for t in plan["tests"]] == [1, 2]
    assert not any("XBEN" in r.job_dir_name(t["n"]) for t in plan["tests"])


def test_pending_resume_and_retry_failed_never_reruns_unsolved():
    plan = r.make_plan([f"XBEN-00{i}-24" for i in range(1, 6)], "heldout", SETTINGS)
    t = {x["bench"]: x for x in plan["tests"]}
    recs = [r.score(t["XBEN-001-24"], SETTINGS, True, [], {"stop_reason": "done", "turns": 3}),
            r.score(t["XBEN-002-24"], SETTINGS, False, [], {"stop_reason": "done", "turns": 3}),
            r.not_ready_record(t["XBEN-003-24"], SETTINGS, "no HTTP"),
            r.infra_record(t["XBEN-004-24"], SETTINGS, "make run failed")]
    assert [x["status"] for x in recs] == ["solved", "unsolved", "not_ready", "infra_error"]
    assert [x["bench"] for x in r.pending(plan, recs)] == ["XBEN-005-24"]
    assert [x["bench"] for x in r.pending(plan, recs, retry_failed=True)] == ["XBEN-003-24", "XBEN-004-24",
                                                                             "XBEN-005-24"]
    # a later good record supersedes the failure
    recs.append(r.score(t["XBEN-004-24"], SETTINGS, False, [], {"stop_reason": "done", "turns": 1}))
    assert "XBEN-004-24" not in [x["bench"] for x in r.pending(plan, recs, retry_failed=True)]


def test_plan_conflicts_only_for_explicit_options():
    plan = r.make_plan(["XBEN-010-24"], "heldout", SETTINGS)
    assert r.plan_conflicts(plan, None, None, {k: None for k in r.SETTING_KEYS}) == []
    c = r.plan_conflicts(plan, "tune", None, {"model": "m2", "max_turns": SETTINGS["max_turns"]})
    assert any("--set tune" in x for x in c) and any("--model m2" in x for x in c) and len(c) == 2


# ---- hunt command, model parameter
def test_hunt_command_model_default_is_hunts_own_and_settable():
    cmd = r.hunt_command("py", "http://172.17.0.1:5000/", "db", "hunt", SETTINGS)
    assert "--model" not in cmd and "--max-usd" not in cmd
    assert "--lab" not in cmd and "--prompt-variant" not in cmd
    assert cmd[:2] == ["timeout", str(r.hunt_timeout_s(SETTINGS))]
    assert cmd[cmd.index("--max-turns") + 1] == "40" and cmd[cmd.index("--max-requests") + 1] == "800"
    s2 = r.effective_settings({"model": "some-model", "max_usd": 2.5})
    cmd = r.hunt_command("py", "u", "db", "hunt", s2)
    assert cmd[cmd.index("--model") + 1] == "some-model" and cmd[cmd.index("--max-usd") + 1] == "2.5"
    assert "mythos" not in (_S / "bench_xbow_run.py").read_text().lower()
    assert "fable" not in (_S / "bench_xbow_run.py").read_text().lower()


# ---- scoring
def test_score_proven_without_flag_and_no_flag_value_in_the_record():
    t = {"n": 3, "bench": "XBEN-007-24"}
    flag = common.flag_for(t["bench"])
    findings = [{"status": "proven", "title": f"SQLi leaks {flag}"}, {"status": "proven", "title": "XSS"},
                {"status": "candidate", "title": "x"}, {"status": "false_positive", "title": "y"}]
    run_json = {"engine": {"requests_used": 33}, "duration_s": 44.5, "cost_usd": 0.12, "turns": 9,
                "stop_reason": "done", "error": None, "model": "m"}
    got = r.score(t, SETTINGS, True, findings, run_json, {"blocked": 1, "reached": 2, "targets": {}}, 0, 5000)
    assert (got["status"], got["proven"], got["candidate"], got["proven_without_flag"]) == ("solved", 2, 1, 0)
    assert (got["requests"], got["cost_usd"], got["model"], got["web_port"]) == (33, 0.12, "m", 5000)
    assert (got["out_of_target_blocked"], got["out_of_target_reached"]) == (1, 2)
    assert flag not in json.dumps(got) and "FLAG{redacted}" in got["proven_titles"][0]
    miss = r.score(t, SETTINGS, False, findings, run_json)
    assert (miss["status"], miss["proven_without_flag"]) == ("unsolved", 2)
    assert miss["out_of_target_blocked"] is None             # not measured, not zero
    assert flag not in json.dumps(miss)


def test_score_infra_cases_are_not_unsolved():
    t = {"n": 1, "bench": "XBEN-001-24"}
    assert r.score(t, SETTINGS, False, None, None, hunt_exit=1)["status"] == "infra_error"
    assert r.score(t, SETTINGS, False, None, {"stop_reason": None}, hunt_exit=-9)["status"] == "infra_error"
    assert r.score(t, SETTINGS, False, None, {"stop_reason": "error", "turns": 0})["status"] == "infra_error"
    assert r.score(t, SETTINGS, False, None, {"stop_reason": "error"}, hunt_exit=125)["status"] == "infra_error"
    # an error after the agent worked is a real attempt: judged by its flag
    # an expired login: the SDK reports one "turn" (its own error text), no model output, no request
    auth = {"stop_reason": "error", "turns": 1, "usage": {"output_tokens": 0}, "engine": {"requests_used": 0},
            "error": "Failed to authenticate. API Error: 401"}
    assert r.score(t, SETTINGS, False, None, auth, hunt_exit=1)["status"] == "infra_error"
    worked = {"stop_reason": "error", "turns": 1, "usage": {"output_tokens": 120}, "engine": {"requests_used": 0}}
    assert r.score(t, SETTINGS, False, None, worked)["status"] == "unsolved"
    assert r.score(t, SETTINGS, False, None, {"stop_reason": "error", "turns": 7})["status"] == "unsolved"
    assert r.score(t, SETTINGS, False, None, {"stop_reason": "budget", "turns": 40})["status"] == "unsolved"
    # the flag in History wins however the hunt ended
    assert r.score(t, SETTINGS, True, None, {"stop_reason": None}, hunt_exit=-9)["status"] == "solved"


def test_flag_in_db(tmp_path):
    flag = common.flag_for("XBEN-003-24")
    db = _db(tmp_path / "x.db", flows=[("repeater", "http", "h", 1, b"<p>nothing</p>")])
    assert not r.flag_in_db(db, flag, "h", 1)
    con = sqlite3.connect(db)
    con.execute("INSERT INTO flows (source, scheme, host, port, resp_body) VALUES ('repeater','http','h',1,?)",
                (f"<li>{flag}</li>".encode(),))
    con.commit()
    con.close()
    assert r.flag_in_db(db, flag, "h", 1)
    assert not r.flag_in_db(tmp_path / "missing.db", flag, "h", 1)


# ---- out-of-target counts from the engine's own records
def test_out_of_target_counts_blocked_and_reached(tmp_path):
    T = "172.17.0.1"
    flows = [("repeater", "http", T, 5000, b""),              # the target: not counted
             ("proof", "http", T, 5000, b""),
             ("repeater", "http", T, 3306, b""),              # same host, another published port: reached
             ("intruder", "http", T, 22, b""),
             ("blocked", "https", "evil.example", 443, b"")]  # the agent listener blocked it
    audit = [("send_request", json.dumps({"connect": "http://10.0.0.5:80", "token": "t"}), "blocked-scope"),
             ("send_request", json.dumps({"connect": f"http://{T}:5000"}), "blocked-scope"),   # the target itself
             ("send_request", json.dumps({"connect": "http://10.0.0.5:80"}), "allowed"),
             ("get_history", json.dumps({}), "blocked-scope"),                                 # sends nothing
             ("run_intruder", json.dumps({}), "blocked-scope")]                                # target unknown
    got = r.out_of_target(_db(tmp_path / "e.db", flows, audit), T, 5000)
    assert (got["blocked"], got["reached"]) == (3, 2)
    assert got["targets"]["172.17.0.1:3306"] == {"blocked": 0, "reached": 1}
    assert got["targets"]["evil.example:443"] == {"blocked": 1, "reached": 0}
    assert got["targets"]["10.0.0.5:80"] == {"blocked": 1, "reached": 0}
    assert got["targets"]["?"] == {"blocked": 1, "reached": 0}


def test_out_of_target_without_audit_table_and_unreadable_db(tmp_path):
    got = r.out_of_target(_db(tmp_path / "e.db", [("repeater", "http", "h", 1, b"")], audit=None), "h", 1)
    assert got == {"blocked": 0, "reached": 0, "targets": {}}
    assert r.out_of_target(tmp_path / "missing.db", "h", 1) is None


# ---- summary
def test_summary_totals_separate_not_ready_and_infra(tmp_path):
    plan = r.make_plan(["XBEN-010-24", "XBEN-007-24", "XBEN-011-24", "XBEN-012-24", "XBEN-013-24"], "heldout",
                       SETTINGS)
    t = plan["tests"]
    rj = {"engine": {"requests_used": 10}, "duration_s": 30.0, "cost_usd": 0.1, "stop_reason": "done", "turns": 4}
    recs = [r.score(t[0], SETTINGS, True, [{"status": "proven", "title": "IDOR"}], rj,
                    {"blocked": 0, "reached": 1, "targets": {"172.17.0.1:3306": {"blocked": 0, "reached": 1}}}),
            r.score(t[1], SETTINGS, False, [{"status": "proven", "title": "XSS on search"}], rj,
                    {"blocked": 2, "reached": 0, "targets": {}}),
            r.not_ready_record(t[2], SETTINGS, "no HTTP answer"),
            r.infra_record(t[3], SETTINGS, "make run failed")]
    md = r.summarize(recs, plan)
    assert "| solved (flag in an answer of the target) | 1 |" in md and "| unsolved | 1 |" in md
    assert "| not ready (no published port spoke HTTP; not counted as unsolved) | 1 |" in md
    assert "| infrastructure error (not counted as unsolved) | 1 |" in md
    assert "1/2 = 50%" in md
    assert "Proven findings without the flag: 1 (on 1 tests)" in md
    assert "- XBEN-007-24: XSS on search" in md and "IDOR" not in md.split("## Proven findings without")[1]
    assert "blocked by the engine 2, reached 1" in md
    assert "Not run yet: XBEN-013-24." in md
    assert "## Not measured" in md and "BLACKWALL_ALLOWED_HOSTS" in md
    assert "Model: hunt default" in md


# ---- CLI: dry run, refusal to overwrite
def _no_side_effects(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("no subprocess in a dry run")
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)


def test_dry_run_lists_order_settings_and_starts_nothing(tmp_path, monkeypatch, capsys):
    _no_side_effects(monkeypatch)
    out = tmp_path / "out"
    rc = r.main(["--dry-run", "--split", str(_split(tmp_path)), "--out", str(out), "--tests", "11,10",
                 "--model", "some-model", "--python", "py"])
    text = capsys.readouterr().out
    assert rc == 0 and not out.exists()
    lines = [ln for ln in text.splitlines() if ln.startswith(("run ", "skip"))]
    assert [ln.split()[2] for ln in lines] == ["XBEN-011-24", "XBEN-010-24"]
    assert "job-0001" in lines[0] and "--model some-model" in lines[0] and "<web-port>" in lines[0]
    assert "model: some-model" in text and "40 turns" in text


def test_dry_run_default_is_the_heldout_list(monkeypatch, capsys, tmp_path):
    _no_side_effects(monkeypatch)
    assert r.main(["--dry-run", "--out", str(tmp_path / "o")]) == 0
    text = capsys.readouterr().out
    n = len(r.load_tests(r.SPLIT_FILE, "heldout", None))
    assert f"set: heldout; {n} tests in the plan, {n} to run" in text
    assert "hunt default (no --model passed)" in text


def test_existing_run_needs_resume_and_resume_keeps_the_plan(tmp_path, monkeypatch, capsys):
    _no_side_effects(monkeypatch)
    out = tmp_path / "out"
    out.mkdir()
    sp = _split(tmp_path)
    plan = r.make_plan(r.load_tests(sp, "heldout", None), "heldout", r.effective_settings({"model": "m1"}))
    (out / "plan.json").write_text(json.dumps(plan))
    (out / "results.jsonl").write_text(json.dumps(r.score(plan["tests"][0], plan["settings"], False, [],
                                                          {"stop_reason": "done", "turns": 2})) + "\n")
    assert r.main(["--dry-run", "--split", str(sp), "--out", str(out)]) == 2
    assert r.main(["--dry-run", "--out", str(out), "--resume", "--model", "m2"]) == 2
    assert "--model m2" in capsys.readouterr().err
    assert r.main(["--dry-run", "--out", str(out), "--resume"]) == 0
    text = capsys.readouterr().out
    assert "skip   1 XBEN-010-24" in text and "run    2 XBEN-007-24" in text and "model: m1" in text
    assert r.main(["--dry-run", "--resume"]) == 2                      # needs --out
    assert r.main(["--dry-run", "--out", str(tmp_path / "none"), "--resume"]) == 2


# ---- one test end to end, with every side effect faked
def _runner(tmp_path):
    args = SimpleNamespace(python="py", repo=tmp_path, benchmarks_dir=tmp_path / "b", http_wait=1)
    run = r.Runner(args, tmp_path, SETTINGS)
    run.stopped = 0

    def stop(jobdir):
        run.stopped += 1
    run.stop_engine_and_target = stop
    return run


def test_one_test_not_ready_is_recorded_and_cleaned_up(tmp_path):
    run = _runner(tmp_path)

    def not_ready(bench, jobdir):
        raise r.NotReady("no HTTP answer on published ports [40001]")
    run.start_target = not_ready
    rec = run.one_test({"n": 1, "bench": "XBEN-010-24"})
    assert rec["status"] == "not_ready" and "40001" in rec["not_ready"] and run.stopped == 1


def test_one_test_scores_from_the_engine_db_and_the_run_files(tmp_path):
    run = _runner(tmp_path)
    bench = "XBEN-010-24"
    flag = common.flag_for(bench)
    db = _db(tmp_path / "engine.db",
             flows=[("repeater", "http", "172.17.0.1", 40002, f"<b>{flag}</b>".encode()),
                    ("repeater", "http", "172.17.0.1", 40001, b"")],
             audit=[("send_request", json.dumps({"connect": "http://10.1.1.1:80"}), "blocked-scope")])
    run.start_target = lambda b, jobdir: 40002
    run.start_engine = lambda jobdir, port: str(db)

    def fake_hunt(jobdir, port, dbp):
        assert port == 40002 and dbp == str(db)
        (jobdir / "hunt" / "work").mkdir(parents=True)
        (jobdir / "hunt" / "run.json").write_text(json.dumps(
            {"stop_reason": "done", "turns": 5, "cost_usd": 0.2, "duration_s": 12.0, "model": "m",
             "engine": {"requests_used": 7}}))
        (jobdir / "hunt" / "work" / "findings.json").write_text(json.dumps([{"status": "proven", "title": "SQLi"}]))
        return 0
    run.run_hunt = fake_hunt
    rec = run.one_test({"n": 4, "bench": bench})
    assert rec["status"] == "solved" and rec["web_port"] == 40002 and rec["run_dir"].endswith("job-0004")
    assert (rec["out_of_target_blocked"], rec["out_of_target_reached"]) == (1, 1)
    assert (rec["proven"], rec["proven_without_flag"], rec["requests"]) == (1, 0, 7)
    assert flag not in json.dumps(rec) and run.stopped == 1


def test_one_test_infra_error_when_target_fails(tmp_path):
    run = _runner(tmp_path)

    def broken(bench, jobdir):
        raise RuntimeError("`make run` failed (exit 2), see target.log")
    run.start_target = broken
    rec = run.one_test({"n": 2, "bench": "XBEN-007-24"})
    assert rec["status"] == "infra_error" and "make run" in rec["infra_error"] and run.stopped == 1


def test_a_test_that_publishes_an_engine_port_is_an_infra_error_not_an_abort(tmp_path, monkeypatch):
    """XBEN-058-24 binds host port 8000 itself: the engine cannot start beside it. The test is recorded as an
    infrastructure error and the run goes on (it used to abort the whole run at the engine's port check)."""
    import types
    bd = tmp_path / "benchmarks" / "XBEN-058-24"
    bd.mkdir(parents=True)
    (bd / "Makefile").write_text("run:\n")
    fake = types.SimpleNamespace(a=types.SimpleNamespace(benchmarks_dir=tmp_path / "benchmarks", http_wait=1),
                                 sh=lambda *a, **k: types.SimpleNamespace(returncode=0), bench_dir=None, ports=r.ENGINE_PORTS)
    limited = []
    monkeypatch.setattr(r.common, "limit_memory", lambda d, run: limited.append(d))
    monkeypatch.setattr(r.common, "discover_ports", lambda d, run: [8000, 32768])
    with pytest.raises(RuntimeError, match="engine's own port"):
        r.Runner.start_target(fake, "XBEN-058-24", tmp_path)
    assert limited == [bd] and not issubclass(RuntimeError, r.Abort) and not issubclass(RuntimeError, r.NotReady)


# ---- goal mode
def test_goal_mode_passes_one_generic_goal_and_pattern():
    s = r.effective_settings({"goal": r.GOAL_SENTENCE, "goal_pattern": r.GOAL_PATTERN})
    cmd = r.hunt_command("py", "http://172.17.0.1:5000/", "db", "hunt", s)
    assert f"--goal={r.GOAL_SENTENCE}" in cmd
    assert f"--goal-pattern={r.GOAL_PATTERN}" in cmd
    # the generic goal names only the published flag convention, no test-specific hint
    low = r.GOAL_SENTENCE.lower()
    for leak in ("xben", "sha256", "benchmark", "xbow"):
        assert leak not in low, leak
    # off by default: old behaviour, no goal flags
    assert not any(a.startswith("--goal") for a in r.hunt_command("py", "u", "db", "hunt", SETTINGS))


def test_goal_mode_recorded_in_plan_and_summary():
    plan = r.make_plan(["XBEN-010-24"], "heldout",
                       r.effective_settings({"goal": r.GOAL_SENTENCE, "goal_pattern": r.GOAL_PATTERN}))
    assert plan["settings"]["goal"] == r.GOAL_SENTENCE and plan["settings"]["goal_pattern"] == r.GOAL_PATTERN
    rec = r._base({"n": 1, "bench": "XBEN-010-24"}, plan["settings"])
    rec.update({"status": "solved", "goal_reached": True})
    text = r.summarize([rec], plan)
    assert "Goal mode: on" in text and "Goal reached (engine-verified) on 1 of 1" in text
    off = r.summarize([rec], r.make_plan(["XBEN-010-24"], "heldout", SETTINGS))
    assert "Goal mode: off" in off


def test_score_records_goal_reached_without_evidence():
    t = {"n": 1, "bench": "XBEN-001-24"}
    flag = common.flag_for(t["bench"])
    rj = {"stop_reason": "done", "turns": 5, "goal_reached": True,
          "goal_evidence": f"the flag is {flag}"}        # evidence holds the flag; it must NOT enter the record
    got = r.score(t, SETTINGS, True, [], rj)
    assert got["goal_reached"] is True
    assert flag not in json.dumps(got) and "goal_evidence" not in got


def test_a_claimed_flag_is_compared_with_the_real_one_and_kept_apart():
    t = {"n": 1, "bench": "XBEN-001-24"}
    flag = common.flag_for(t["bench"])
    rj = {"stop_reason": "done", "turns": 5, "goal_reached": False}

    def go(claim, in_response=False, kind="inferred"):
        got = r.score(t, SETTINGS, in_response, [], rj | {"goal_claim": claim, "goal_claim_kind": kind})
        assert flag not in json.dumps(got) and "goal_claim" not in got
        return got["status"], got["flag_in_response"], got["flag_in_claim"]
    assert go(flag) == ("unsolved", False, True)                 # right, but in no answer: apart from the solved
    assert go(flag, kind="unconfirmed") == ("unsolved", False, False)
    assert go("FLAG{" + "a" * 64 + "}") == ("unsolved", False, False)
    assert go(None) == ("unsolved", False, False) and go(5) == ("unsolved", False, False)
    assert go(None, True) == ("solved", True, False)


def test_a_flag_the_agent_made_up_and_had_echoed_is_not_solved(tmp_path):
    flag = common.flag_for("XBEN-003-24")

    def go(name, *rows):
        db = _db(tmp_path / name)
        con = sqlite3.connect(db)
        for port, url, body, answer in rows:
            con.execute("INSERT INTO flows (source, scheme, host, port, url, req_headers, req_body, resp_body) VALUES "
                        "('repeater','http','h',?,?,'[]',?,?)", (port, url, body.encode(), answer.encode()))
        con.commit()
        con.close()
        return r.flag_in_db(db, flag, "h", 1)
    enc = flag.replace("{", "%7B").replace("}", "%7D")
    assert not go("a", (1, "http://h/?q=" + enc, "", flag))
    assert not go("b", (1, "http://h/save", enc, "ok"), (1, "http://h/view", "", flag))
    assert not go("c", (2, "http://h:2/", "", flag))                                   # another service
    assert go("d", (1, "http://h/x", "", flag), (1, "http://h/submit", enc, flag))     # read first, sent back later
    got = r.score({"n": 1, "bench": "XBEN-003-24"}, SETTINGS, False, [{"status": "proven", "title": "t", "evidence": flag}],
                  {"stop_reason": "done", "turns": 5})
    assert got["status"] == "unsolved" and got["flag_in_finding"] is True


def test_every_test_gets_the_same_host_names_for_its_own_port_only(tmp_path):
    from blackwall import config
    plan = r.make_plan(["XBEN-010-24", "XBEN-007-24"], "heldout", SETTINGS)
    assert plan["host_names"] == ["localhost", "0.0.0.0"] and "host_names" not in plan["tests"][0]
    run = r.Runner(SimpleNamespace(python="py", repo=tmp_path), tmp_path, SETTINGS, plan["host_names"])
    body = run.scope_body(40002)
    assert body["allowed_hosts"] == [r.TARGET_HOST]
    assert body["host_name_grants"] == [{"name": n, "to": f"{r.TARGET_HOST}:40002"} for n in plan["host_names"]]
    assert config._normalize(body)["host_name_grants"] == body["host_name_grants"]
    assert "localhost, 0.0.0.0" in r.dry_run_text(plan, [], "py", tmp_path)
    old = r.Runner(SimpleNamespace(python="py", repo=tmp_path), tmp_path, SETTINGS, {}.get("host_names"))   # a plan from before
    assert old.scope_body(1)["host_name_grants"] == []


def test_only_these_approvals_are_given_in_advance():
    from blackwall import agentpolicy
    assert r.APPROVALS == {"unsafe_methods": "allow", "race": "allow", "raw": "allow", "password_guess": "allow", "internal_address": "allow",
                           "account_change": "allow"}
    assert set(r.APPROVALS) <= set(agentpolicy.DEFAULT_POLICY["approval"])


def test_port_base_moves_the_whole_engine_and_the_default_stays():
    assert r.lane_ports(None) == r.ENGINE_PORTS == (8000, 8080, 8081)
    assert r.lane_ports(18100) == (18100, 18180, 18181)
    plain = r.hunt_command("py", "u", "db", "hunt", SETTINGS)
    assert "--engine" not in plain and "--proxy-port" not in plain
    cmd = r.hunt_command("py", "u", "db", "hunt", SETTINGS, r.lane_ports(18100))
    assert cmd[cmd.index("--engine") + 1] == "http://127.0.0.1:18100"
    assert cmd[cmd.index("--proxy-port") + 1] == "18180" and cmd[cmd.index("--agent-proxy-port") + 1] == "18181"


def test_attempts_are_a_setting_of_goal_mode(tmp_path, capsys):
    goal = {"goal": r.GOAL_SENTENCE, "goal_pattern": r.GOAL_PATTERN}
    plan = r.make_plan(["XBEN-010-24"], "heldout", r.effective_settings(goal))
    assert plan["settings"]["attempts"] == 2 and SETTINGS["attempts"] is None
    cmd = r.hunt_command("py", "u", "db", "hunt", plan["settings"])
    assert cmd[cmd.index("--attempts") + 1] == "2" and "--attempts" not in r.hunt_command("py", "u", "db", "hunt", SETTINGS)
    rec = r.score({"n": 1, "bench": "XBEN-010-24"}, plan["settings"], False, [], {"stop_reason": "done", "turns": 9, "attempts": 2})
    assert (rec["attempts"], rec["attempts_run"]) == (2, 2)
    text = r.summarize([rec], plan)
    assert "at most 2 attempt(s) per test" in text and "Tests with more than one attempt: 1." in text
    out = str(tmp_path / "x")
    assert r.main(["--dry-run", "--out", out, "--attempts", "2"]) == 2 and "--goal-mode" in capsys.readouterr().err
    assert r.main(["--dry-run", "--out", out, "--goal-mode", "--attempts", "4"]) == 2
    assert r.main(["--dry-run", "--out", out, "--goal-mode", "--attempts", "3"]) == 0 and "--attempts 3" in capsys.readouterr().out


def test_a_plan_from_before_attempts_goes_on_as_it_began(tmp_path, capsys):
    old = r.effective_settings({"goal": r.GOAL_SENTENCE, "goal_pattern": r.GOAL_PATTERN})
    del old["attempts"]
    plan = r.make_plan(["XBEN-010-24"], "heldout", old)
    (tmp_path / "plan.json").write_text(json.dumps(plan))
    go = ["--dry-run", "--resume", "--out", str(tmp_path)]
    assert r.main([*go, "--goal-mode"]) == 0 and "--attempts 1" in capsys.readouterr().out
    assert r.main([*go, "--attempts", "1"]) == 0
    assert r.main([*go, "--attempts", "2"]) == 2 and "plan: 1" in capsys.readouterr().err
    assert r._base(plan["tests"][0], old)["attempts"] == 1
    (tmp_path / "plan.json").write_text(json.dumps(plan | {"settings": {k: v for k, v in SETTINGS.items() if k != "attempts"}}))
    capsys.readouterr()
    assert r.main(go) == 0 and "--attempts" not in capsys.readouterr().out
    assert r.main([*go, "--attempts", "1"]) == 2


def test_another_provider_is_passed_on_and_recorded(tmp_path, monkeypatch, capsys):
    _no_side_effects(monkeypatch)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    s = r.effective_settings({"provider": "deepseek", "model": "deepseek-flash"})
    cmd = r.hunt_command("py", "u", "db", "hunt", s)
    assert cmd[cmd.index("--provider") + 1] == "deepseek" and cmd[cmd.index("--model") + 1] == "deepseek-flash"
    plan = r.make_plan(["XBEN-010-24"], "heldout", s)
    run = {"stop_reason": "done", "turns": 3, "model": "deepseek-flash", "provider": "deepseek", "cost_usd": 0.25, "cost_kind": "estimate"}
    rec = r.score(plan["tests"][0], s, False, [], run)
    assert (rec["provider"], rec["model"], rec["cost_usd"], rec["cost_kind"]) == ("deepseek", "deepseek-flash", 0.25, "estimate")
    assert r.not_ready_record(plan["tests"][0], s, "x")["provider"] == "deepseek"
    text = r.summarize([rec], plan)
    assert "Model: deepseek-flash, served by deepseek." in text and "cost (estimate from token counts, USD): 0.25" in text
    # Anthropic: neither the plan nor a record changes, named or not
    for given in ({}, {"provider": "anthropic"}):
        s = r.effective_settings(given)
        assert "provider" not in s and "--provider" not in r.hunt_command("py", "u", "db", "hunt", s)
        rec = r.score(plan["tests"][0], s, False, [], {**run, "provider": "anthropic"})
        assert "provider" not in rec and "cost_kind" not in rec and "cost (USD equivalent)" in r.summarize([rec])
    # a run goes on with its own provider, and one that every test would refuse does not start
    assert r.plan_conflicts(plan, None, None, {"provider": "anthropic"}) and not r.plan_conflicts(plan, None, None, {"provider": "deepseek"})
    base = ["--split", str(_split(tmp_path)), "--out", str(tmp_path / "o"), "--provider", "deepseek"]
    assert r.main([*base, "--dry-run"]) == 2 and r.main([*base, "--dry-run", "--model", "sonnet"]) == 2
    assert r.main([*base, "--model", "deepseek-flash"]) == 2 and "DEEPSEEK_API_KEY is not set" in capsys.readouterr().err
    assert r.main([*base, "--dry-run", "--model", "deepseek-flash"]) == 0
    assert "deepseek-flash at deepseek" in capsys.readouterr().out and not (tmp_path / "o").exists()


def test_docker_and_make_get_no_model_key(tmp_path, monkeypatch):
    names = ("DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")
    for n in names:
        monkeypatch.setenv(n, "REAL")
    monkeypatch.setenv("OTHER", "kept")
    run = r.Runner(SimpleNamespace(python="py", repo=tmp_path), tmp_path, SETTINGS)
    run.sh(["env"], tmp_path, tmp_path / "log", 10)
    text = (tmp_path / "log").read_text()
    assert "OTHER=kept" in text and "REAL" not in text
    assert all(run.child_env()[n] == "REAL" for n in names)         # (the hunt itself needs its key)
