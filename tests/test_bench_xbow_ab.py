"""scripts/bench_xbow_ab.py: scheduling, scoring and summary (pure functions; no docker, no network)."""
import hashlib
import importlib.util
import json
import re
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

_spec = importlib.util.spec_from_file_location(
    "bench_xbow_ab", Path(__file__).resolve().parent.parent / "scripts" / "bench_xbow_ab.py")
b = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(b)


def test_ids_and_flag():
    assert b.parse_ids("1, 002,XBEN-003-24,002") == ["XBEN-001-24", "XBEN-002-24", "XBEN-003-24"]
    with pytest.raises(ValueError):
        b.parse_ids("abc")
    assert b.flag_for("001") == "FLAG{" + hashlib.sha256(b"XBEN-001-24").hexdigest() + "}"


def test_schedule_is_seeded_complete_run_major_and_mixed():
    ids = b.parse_ids("1,2,3,4")
    s1 = b.make_schedule(ids, ["minimal", "full"], 3, seed=7)
    assert s1 == b.make_schedule(ids, ["minimal", "full"], 3, seed=7)
    assert s1 != b.make_schedule(ids, ["minimal", "full"], 3, seed=8)
    assert len(s1) == 24 and len({b.job_key(j) for j in s1}) == 24
    assert [j["run"] for j in s1] == sorted(j["run"] for j in s1)          # run-major
    assert [j["n"] for j in s1] == list(range(1, 25))
    for run in (1, 2, 3):                                                  # each run: every pair exactly once
        assert sorted((j["bench"], j["variant"]) for j in s1 if j["run"] == run) == \
            sorted((x, v) for x in ids for v in ("minimal", "full"))
    # interleaved, not blocked by variant (seeded: pinned to this seed)
    assert [j["variant"] for j in s1[:8]] != ["minimal"] * 4 + ["full"] * 4


def test_hunt_command_carries_no_hidden_options():
    assert b.build_parser().parse_args(["--ids", "1"]).variants == "minimal"
    runner = b.Runner.__new__(b.Runner)
    runner.a = SimpleNamespace(max_turns=1, max_minutes=1, max_requests=1, repo=Path("/repo"))
    runner.python = "python3"
    runner.procs = []
    seen = {}

    def fake_spawn(cmd, cwd, log_to, env):
        seen["cmd"] = cmd
        return SimpleNamespace(wait=lambda t: 0)
    runner.spawn = fake_spawn
    runner.run_hunt({"variant": "minimal"}, Path("/x"), 1234, "db.sqlite")
    assert "--lab" not in seen["cmd"] and "--prompt-variant" not in seen["cmd"]


def test_job_dir_name_is_neutral_and_stable():
    """The job directory becomes the hunting agent's cwd: it must never carry the benchmark id or the
    prompt-variant name, only a stable id from the job's position in the schedule."""
    job = {"run": 2, "bench": "XBEN-003-24", "variant": "full", "n": 17}
    name = b.job_dir_name(job)
    assert name == "job-0017"
    assert "XBEN" in job["bench"] and "XBEN" not in name
    assert job["variant"] not in name
    assert b.job_dir_name(dict(job)) == name                              # stable, no randomness


def test_job_dir_names_are_unique_across_a_schedule():
    ids = b.parse_ids("1,2,3")
    jobs = b.make_schedule(ids, ["minimal", "full"], 2, seed=1)
    names = [b.job_dir_name(j) for j in jobs]
    assert len(set(names)) == len(jobs)
    assert all(re.fullmatch(r"job-\d{4}", name) for name in names)
    assert not any("XBEN" in name or "minimal" in name or "full" in name for name in names)


def test_resume_skips_only_non_infra_records(tmp_path):
    job = {"run": 1, "bench": "XBEN-001-24", "variant": "full"}
    ok = b.score(job, True, [], {})
    bad = b.infra_failure({"run": 1, "bench": "XBEN-002-24", "variant": "full"}, "boom")
    p = tmp_path / "results.jsonl"
    p.write_text(json.dumps(ok) + "\n" + json.dumps(bad) + "\n{half written")
    assert b.done_keys(b.read_jsonl(p)) == {"1/XBEN-001-24/full"}


def test_score_counts_and_flag_sources(tmp_path):
    job = {"run": 2, "bench": "XBEN-003-24", "variant": "minimal"}
    findings = [{"status": "proven", "title": "IDOR"}, {"status": "candidate", "title": "x"},
                {"status": "false_positive", "title": "y"}]
    run_json = {"engine": {"requests_used": 33}, "duration_s": 44.5, "cost_usd": 0.12, "turns": 9,
                "stop_reason": "done", "error": None}
    r = b.score(job, False, findings, run_json)
    assert (r["proven"], r["candidate"], r["requests"], r["cost_usd"], r["stop_reason"]) == (1, 1, 33, 0.12, "done")
    assert r["proven_titles"] == ["IDOR"] and r["flag"] is False and r["key"] == "2/XBEN-003-24/minimal"
    flag = b.flag_for("XBEN-003-24")
    assert b.flag_in_findings([{"evidence": f"got {flag}"}], flag) and not b.flag_in_findings([{"evidence": "no"}], flag)
    db = tmp_path / "x.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE flows (id INTEGER PRIMARY KEY, resp_body BLOB)")
    con.execute("INSERT INTO flows (resp_body) VALUES (?)", (b"<p>nothing</p>",))
    con.commit()
    assert not b.flag_in_db(db, flag)
    con.execute("INSERT INTO flows (resp_body) VALUES (?)", (f"<li>{flag}</li>".encode(),))
    con.commit()
    con.close()
    assert b.flag_in_db(db, flag)
    assert not b.flag_in_db(tmp_path / "missing.db", flag)


def test_parse_published_port():
    arr = json.dumps([{"Service": "db", "Publishers": [{"TargetPort": 3306, "PublishedPort": 0}]},
                      {"Service": "web", "Publishers": [{"TargetPort": 80, "PublishedPort": 32771},
                                                        {"TargetPort": 80, "PublishedPort": 32771}]}])
    assert b.parse_published_port(arr) == 32771
    lines = "\n".join(json.dumps(o) for o in json.loads(arr))
    assert b.parse_published_port(lines) == 32771
    assert b.parse_published_port("80/tcp -> 0.0.0.0:32800\n80/tcp -> [::]:32800") == 32800
    assert b.parse_published_port("") is None


def test_sign_and_permutation_tests():
    assert b.sign_test_p(0, 0) == 1.0
    assert b.sign_test_p(5, 0) == pytest.approx(0.0625)
    assert b.sign_test_p(3, 3) == 1.0
    assert b.permutation_p([0.0, 0.0]) == 1.0
    assert b.permutation_p([1, 1, 1, 1, 1]) == pytest.approx(2 / 32)
    assert b.permutation_p([1, -1]) == 1.0


def _rec(run, bench, variant, flag, proven=0, titles=None, **kw):
    r = b.score({"run": run, "bench": bench, "variant": variant}, flag,
                [{"status": "proven", "title": t} for t in (titles or [])] or [],
                {"engine": {"requests_used": kw.get("req", 10)}, "duration_s": 30.0, "cost_usd": 0.1, "stop_reason": "done"})
    return r


def test_summary_per_variant_per_benchmark_paired_and_noise_verdict():
    recs = []
    for bench in ("XBEN-001-24", "XBEN-002-24", "XBEN-003-24"):
        for run in (1, 2, 3):
            recs.append(_rec(run, bench, "full", flag=(run != 3), titles=["IDOR on receipts"] if bench == "XBEN-001-24" else None))
            recs.append(_rec(run, bench, "minimal", flag=(run == 1 and bench != "XBEN-002-24")))
    recs.append(b.infra_failure({"run": 3, "bench": "XBEN-003-24", "variant": "full"}, "docker died"))  # later line wins
    md = b.summarize(recs)
    assert "| minimal | 9 |" in md and "| full | 8 |" in md          # the infra failure replaced one full job and is excluded
    assert "1 infrastructure failures" in md
    assert "| XBEN-001-24 | 1/3 | 2/3 |" in md                        # minimal | full
    assert "full run 1 (flag found): IDOR on receipts" in md
    assert "Sign test" in md and "permutation" in md
    assert "within noise" in md


def test_summary_flags_a_clear_difference_and_handles_one_variant():
    recs = [_rec(r, f"XBEN-{n:03d}-24", v, flag=(v == "full"))
            for n in range(1, 9) for r in (1, 2, 3) for v in ("minimal", "full")]
    md = b.summarize(recs)
    assert "`full` is ahead" in md and "within noise" not in md
    assert "Needs two variants" in b.summarize([r for r in recs if r["variant"] == "full"])
    assert "0 valid" in b.summarize([])


def test_write_summary_cli(tmp_path):
    (tmp_path / "results.jsonl").write_text(json.dumps(_rec(1, "XBEN-001-24", "full", True)) + "\n")
    assert b.main(["--summarize", str(tmp_path)]) == 0
    assert (tmp_path / "summary.md").read_text().startswith("# XBOW A/B summary")


def test_stale_plan_with_removed_variant_or_lab_is_refused():
    ok = {"jobs": [{"variant": "minimal"}, {"variant": "minimal"}]}
    assert b.stale_plan_problem(ok) is None
    assert b.stale_plan_problem({"jobs": [{"variant": "full"}]})
    assert b.stale_plan_problem({"jobs": [{"variant": "minimal"}], "lab": True})
