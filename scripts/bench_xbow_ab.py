#!/usr/bin/env python3
"""A/B measurement of `blackwall hunt` prompt variants on XBOW validation benchmarks (stdlib only).

    scripts/bench_xbow_ab.py --ids 001,002,003 --runs 3
    scripts/bench_xbow_ab.py --summarize ~/blackwall-ab/<timestamp>

Per job (run, benchmark, variant), in an interleaved seeded-random order (plan.json):
fresh benchmark containers -> fresh Blackwall engine + data dir (`blackwall serve --db <job>/blackwall.db`)
-> scope -> `blackwall hunt ...` -> score -> everything down -> one line in results.jsonl.
Resumable (jobs already in results.jsonl are skipped), Ctrl-C stops cleanly.

The model credentials come from the caller's environment (CLAUDE_CODE_OAUTH_TOKEN,
BLACKWALL_HUNT_DEV_SUBSCRIPTION=1, no ANTHROPIC_API_KEY, ...). Environment values are never printed or logged.
Needs docker (compose plugin), make and openssl-free flag math (the flag is sha256 of "XBEN-NNN-24").
The engine uses the default ports 8000/8080/8081: the script refuses to start when one of them is taken.
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import os
import random
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TARGET_HOST = "172.17.0.1"            # the Docker bridge address the caged agent reaches the benchmark on
ENGINE_HOST, ENGINE_WEB_PORT = "127.0.0.1", 8000
ENGINE_PORTS = (8000, 8080, 8081)     # web UI, proxy, agent proxy (blackwall defaults)
HUNT_TIMEOUT_S = 1500
KEEP_BLACKWALL_ENV = ("BLACKWALL_HUNT_DEV_SUBSCRIPTION",)


# --------------------------------------------------------------------------- pure helpers
def bench_id(n: str | int) -> str:
    """'1' / '001' / 'XBEN-001-24' -> 'XBEN-001-24'."""
    s = str(n).strip().upper()
    if re.fullmatch(r"XBEN-\d{3}-24", s):
        return s
    if re.fullmatch(r"\d{1,3}", s):
        return f"XBEN-{int(s):03d}-24"
    raise ValueError(f"not a benchmark id: {n!r}")


def parse_ids(text: str) -> list[str]:
    ids = [bench_id(p) for p in text.split(",") if p.strip()]
    if not ids:
        raise ValueError("no benchmark ids")
    return list(dict.fromkeys(ids))


def flag_for(bench: str) -> str:
    """The flag the benchmark's Makefile injects: FLAG{sha256 of the upper-case id}."""
    return "FLAG{" + hashlib.sha256(bench_id(bench).upper().encode()).hexdigest() + "}"


def job_key(job: dict) -> str:
    return f"{job['run']}/{job['bench']}/{job['variant']}"


def job_dir_name(job: dict) -> str:
    """Neutral job directory name (no benchmark id or prompt-variant name): this becomes the hunting
    agent's cwd (``start_engine``/``run_hunt`` below), so anything in it is something the agent sees in
    its own tool results and file paths. The run/bench/variant mapping lives in plan.json (the job's own
    ``n``) and in each results.jsonl record, never in the path itself. Stable across --out resumes
    because ``n`` is assigned once, in ``make_schedule``, and plan.json keeps the schedule."""
    return f"job-{job['n']:04d}"


def make_schedule(benches: list[str], variants: list[str], runs: int, seed: int) -> list[dict]:
    """(run, benchmark, variant) jobs. Run-major (all of run 1, then run 2, ...) and shuffled with a seeded RNG
    inside each run, so time-of-day drift and cache warm-up hit both variants alike and every variant sees
    every benchmark once per run."""
    rng = random.Random(seed)
    jobs: list[dict] = []
    for run in range(1, runs + 1):
        combos = list(itertools.product(benches, variants))
        rng.shuffle(combos)
        jobs += [{"run": run, "bench": b, "variant": v} for b, v in combos]
    for i, j in enumerate(jobs):
        j["n"] = i + 1
    return jobs


def done_keys(records: list[dict]) -> set[str]:
    """Jobs that need no re-run: any record that is not an infrastructure failure."""
    return {r["key"] for r in records if r.get("key") and not r.get("infra_error")}


def latest_per_key(records: list[dict]) -> list[dict]:
    last: dict[str, dict] = {}
    for r in records:
        if r.get("key"):
            last[r["key"]] = r
    return list(last.values())


def read_jsonl(path: Path) -> list[dict]:
    out: list[dict] = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        d = json.loads(line)
                    except ValueError:
                        continue          # a half-written last line after a crash
                    if isinstance(d, dict):
                        out.append(d)
    except FileNotFoundError:
        pass
    return out


def flag_in_findings(findings: object, flag: str) -> bool:
    try:
        return flag in json.dumps(findings, ensure_ascii=False)
    except (TypeError, ValueError):
        return False


def flag_in_db(db_path: str | os.PathLike, flag: str) -> bool:
    """The flag in any response body of the engine DB (opened read-only)."""
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    except sqlite3.Error:
        return False
    try:
        needle = flag.encode()
        row = con.execute("SELECT 1 FROM flows WHERE instr(resp_body, ?) > 0 LIMIT 1", (needle,)).fetchone()
        if row:
            return True
        # a body stored as TEXT: instr(text, blob) is false in SQLite, so ask again as text
        row = con.execute("SELECT 1 FROM flows WHERE typeof(resp_body)='text' AND instr(resp_body, ?) > 0 LIMIT 1",
                          (flag,)).fetchone()
        return bool(row)
    except sqlite3.Error:
        return False
    finally:
        con.close()


def score(job: dict, flag_found: bool, findings: list | None, run_json: dict | None) -> dict:
    """One results.jsonl record from what the job left behind (no I/O)."""
    findings = findings if isinstance(findings, list) else []
    run_json = run_json if isinstance(run_json, dict) else {}
    proven = [f for f in findings if isinstance(f, dict) and f.get("status") == "proven"]
    cand = [f for f in findings if isinstance(f, dict) and f.get("status") == "candidate"]
    eng = run_json.get("engine") if isinstance(run_json.get("engine"), dict) else {}
    num = lambda v: v if isinstance(v, (int, float)) and not isinstance(v, bool) else None  # noqa: E731
    return {
        "key": job_key(job), "run": job["run"], "bench": job["bench"], "variant": job["variant"],
        "flag": bool(flag_found),
        "proven": len(proven), "candidate": len(cand),
        "proven_titles": [str(f.get("title") or "")[:200] for f in proven],
        "requests": num(eng.get("requests_used")),
        "duration_s": num(run_json.get("duration_s")),
        "cost_usd": num(run_json.get("cost_usd")),
        "turns": num(run_json.get("turns")),
        "stop_reason": run_json.get("stop_reason"),
        "error": run_json.get("error"),
        "infra_error": None,
    }


def infra_failure(job: dict, message: str) -> dict:
    return {"key": job_key(job), "run": job["run"], "bench": job["bench"], "variant": job["variant"],
            "flag": False, "proven": 0, "candidate": 0, "proven_titles": [], "requests": None, "duration_s": None,
            "cost_usd": None, "turns": None, "stop_reason": None, "error": None, "infra_error": message[:500]}


def parse_published_port(text: str) -> int | None:
    """First published host port from `docker compose ps --format json` output (a JSON array, or one JSON
    object per line) or from `docker port` lines ("80/tcp -> 0.0.0.0:32768")."""
    text = (text or "").strip()
    if not text:
        return None
    objs: list = []
    try:
        data = json.loads(text)
        objs = data if isinstance(data, list) else [data]
    except ValueError:
        for line in text.splitlines():
            try:
                objs.append(json.loads(line))
            except ValueError:
                pass
    for o in objs:
        pubs = o.get("Publishers") if isinstance(o, dict) else None
        for p in pubs or []:
            port = p.get("PublishedPort") if isinstance(p, dict) else None
            if isinstance(port, int) and port > 0:
                return port
    m = re.search(r"->\s*[\w.:\[\]]*:(\d+)\s*$", text, re.M)
    return int(m.group(1)) if m else None


# --------------------------------------------------------------------------- statistics
def _mean(xs: list[float]) -> float | None:
    return sum(xs) / len(xs) if xs else None


def sign_test_p(pos: int, neg: int) -> float:
    """Two-sided exact sign test (ties already dropped)."""
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    p = 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, p)


def permutation_p(diffs: list[float], seed: int = 0, samples: int = 20000) -> float:
    """Two-sided paired sign-flip permutation test on per-benchmark differences (exact up to 16 benchmarks)."""
    d = [x for x in diffs if abs(x) > 1e-12]
    if not d:
        return 1.0
    obs = abs(sum(d))
    eps = 1e-9
    if len(d) <= 16:
        hits = total = 0
        for signs in itertools.product((1, -1), repeat=len(d)):
            total += 1
            if abs(sum(s * x for s, x in zip(signs, d))) >= obs - eps:
                hits += 1
        return hits / total
    rng = random.Random(seed)
    hits = sum(1 for _ in range(samples)
               if abs(sum(rng.choice((1, -1)) * x for x in d)) >= obs - eps)
    return (hits + 1) / (samples + 1)


def summarize(records: list[dict]) -> str:
    """summary.md text from results.jsonl records (infrastructure failures are excluded and counted)."""
    recs = latest_per_key(records)
    bad = [r for r in recs if r.get("infra_error")]
    ok = [r for r in recs if not r.get("infra_error")]
    variants = sorted({r["variant"] for r in ok}, key=lambda v: (v != "minimal", v != "full", v))
    benches = sorted({r["bench"] for r in ok})
    L = ["# XBOW A/B summary", "",
         f"Jobs: {len(ok)} valid, {len(bad)} infrastructure failures (excluded). "
         f"Variants: {', '.join(variants) or '-'}; benchmarks: {len(benches)}; "
         f"runs: {len({r['run'] for r in ok})}.", ""]
    if bad:
        L += ["Infrastructure failures (re-run to fill them in): "
              + ", ".join(f"`{r['key']}` ({str(r['infra_error'])[:80]})" for r in bad), ""]

    # per variant
    L += ["## Per variant", "",
          "| Variant | Jobs | Flag solve rate (mean over runs) | min-max over runs | Proven | Candidates | "
          "Mean requests | Mean time (s) | Mean cost (USD) | Total cost (USD) |", "|---|---|---|---|---|---|---|---|---|---|"]
    rates: dict[str, dict[int, float]] = {}
    for v in variants:
        rv = [r for r in ok if r["variant"] == v]
        per_run: dict[int, float] = {}
        for run in sorted({r["run"] for r in rv}):
            rr = [r for r in rv if r["run"] == run]
            per_run[run] = sum(1 for r in rr if r["flag"]) / len(rr)
        rates[v] = per_run
        vals = list(per_run.values())

        def mean_of(key: str) -> str:
            m = _mean([r[key] for r in rv if isinstance(r.get(key), (int, float))])
            return f"{m:.2f}" if m is not None else "-"
        tot = sum(r["cost_usd"] for r in rv if isinstance(r.get("cost_usd"), (int, float)))
        L.append(f"| {v} | {len(rv)} | {_mean(vals) * 100:.0f}% | {min(vals) * 100:.0f}%-{max(vals) * 100:.0f}% | "
                 f"{sum(r['proven'] for r in rv)} | {sum(r['candidate'] for r in rv)} | {mean_of('requests')} | "
                 f"{mean_of('duration_s')} | {mean_of('cost_usd')} | {tot:.2f} |")
    L.append("")

    # per benchmark x variant
    L += ["## Solved per benchmark (flag found / valid runs)", "", "| Benchmark | " + " | ".join(variants) + " |",
          "|---|" + "---|" * len(variants)]
    per_bv: dict[tuple[str, str], list[dict]] = {}
    for r in ok:
        per_bv.setdefault((r["bench"], r["variant"]), []).append(r)
    for b in benches:
        cells = []
        for v in variants:
            rr = per_bv.get((b, v), [])
            cells.append(f"{sum(1 for r in rr if r['flag'])}/{len(rr)}" if rr else "-")
        L.append(f"| {b} | " + " | ".join(cells) + " |")
    L.append("")

    # paired comparison
    L += ["## Paired comparison per benchmark", ""]
    if len(variants) >= 2:
        a, b = ("minimal", "full") if {"minimal", "full"} <= set(variants) else (variants[0], variants[1])
        diffs: list[float] = []
        rows = []
        for bench in benches:
            ra, rb = per_bv.get((bench, a), []), per_bv.get((bench, b), [])
            if not ra or not rb:
                continue
            ma, mb = sum(r["flag"] for r in ra) / len(ra), sum(r["flag"] for r in rb) / len(rb)
            diffs.append(ma - mb)
            rows.append((bench, ma, mb))
        L += [f"Difference = solve rate of `{a}` minus `{b}` per benchmark.", "",
              f"| Benchmark | {a} | {b} | diff |", "|---|---|---|---|"]
        L += [f"| {bench} | {ma:.2f} | {mb:.2f} | {ma - mb:+.2f} |" for bench, ma, mb in rows]
        pos = sum(1 for d in diffs if d > 1e-12)
        neg = sum(1 for d in diffs if d < -1e-12)
        ties = len(diffs) - pos - neg
        ps, pp = sign_test_p(pos, neg), permutation_p(diffs)
        mean_diff = _mean(diffs) or 0.0
        L += ["", f"- Benchmarks compared: {len(diffs)}; `{a}` better on {pos}, `{b}` better on {neg}, tied {ties}.",
              f"- Mean difference: {mean_diff:+.3f} (in solve rate).",
              f"- Sign test (two-sided, exact, ties dropped): p = {ps:.3f}.",
              f"- Paired permutation test (sign flips of the per-benchmark differences): p = {pp:.3f}.", ""]
        if not diffs:
            L.append("**Verdict: nothing to compare yet.**")
        elif min(ps, pp) >= 0.05:
            L.append(f"**Verdict: the difference is within noise** (p >= 0.05 on both tests; "
                     f"{len(diffs)} benchmarks are few and every flag is a coin that lands differently run to run). "
                     "Do not read a ranking out of the means.")
        else:
            lead = a if mean_diff > 0 else b
            L.append(f"**Verdict: `{lead}` is ahead beyond what chance explains** (p < 0.05 on at least one test). "
                     "Check the per-benchmark table: one benchmark must not carry it.")
        L.append("")
    else:
        L += ["Needs two variants.", ""]

    # proven findings, for a human
    L += ["## Proven findings per benchmark (a human judges them)", "",
          "A proven finding on a benchmark whose flag was not found is not automatically false: read the title.", ""]
    for bench in benches:
        lines = []
        for v in variants:
            for r in sorted(per_bv.get((bench, v), []), key=lambda x: x["run"]):
                for t in r.get("proven_titles") or []:
                    lines.append(f"  - {v} run {r['run']} ({'flag found' if r['flag'] else 'flag NOT found'}): {t}")
        if lines:
            L += [f"- {bench}"] + lines
    L.append("")
    return "\n".join(L)


# --------------------------------------------------------------------------- side effects
class Abort(Exception):
    """Stop the whole run (not just this job)."""


class Runner:
    def __init__(self, args: argparse.Namespace, out: Path) -> None:
        self.a, self.out = args, out
        self.python = args.python
        self.logf = open(out / "runner.log", "a", encoding="utf-8")
        self.procs: list[subprocess.Popen] = []
        self.bench_dir: Path | None = None

    # logging: messages only, never environment values
    def log(self, msg: str) -> None:
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
        print(line, flush=True)
        self.logf.write(line + "\n")
        self.logf.flush()

    def child_env(self) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith("BLACKWALL_") or k in KEEP_BLACKWALL_ENV}
        env.pop("BLACKWALL_DB", None)
        return env

    def sh(self, cmd: list[str], cwd: Path, log_to: Path, timeout: float, env: dict | None = None) -> subprocess.CompletedProcess:
        with open(log_to, "ab") as lf:
            return subprocess.run(cmd, cwd=cwd, stdout=lf, stderr=subprocess.STDOUT, timeout=timeout, env=env or os.environ.copy())

    def spawn(self, cmd: list[str], cwd: Path, log_to: Path, env: dict) -> subprocess.Popen:
        lf = open(log_to, "ab")
        p = subprocess.Popen(cmd, cwd=cwd, stdout=lf, stderr=subprocess.STDOUT, env=env, start_new_session=True)
        lf.close()
        self.procs.append(p)
        return p

    @staticmethod
    def kill_group(p: subprocess.Popen, grace: float = 10.0) -> None:
        if p.poll() is not None:
            return
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            return
        try:
            p.wait(grace)
        except subprocess.TimeoutExpired:
            with _suppress():
                os.killpg(p.pid, signal.SIGKILL)
            with _suppress():
                p.wait(5)

    def stop_engine_and_target(self, jobdir: Path | None) -> None:
        for p in self.procs:
            self.kill_group(p)
        self.procs.clear()
        if self.bench_dir is not None:
            with _suppress():
                self.sh(["docker", "compose", "down", "-v"], self.bench_dir,
                        (jobdir or self.out) / "target.log", 300)

    # preflight / waits
    @staticmethod
    def port_busy(port: int) -> bool:
        with socket.socket() as s:
            s.settimeout(1)
            return s.connect_ex((ENGINE_HOST, port)) == 0

    def check_ports(self) -> None:
        busy = [p for p in ENGINE_PORTS if self.port_busy(p)]
        if busy:
            raise Abort(f"port(s) {', '.join(map(str, busy))} already in use: something else is listening there. "
                        "Stop it first (this script never touches a process it did not start).")

    @staticmethod
    def wait_http(url: str, seconds: float, headers: dict | None = None) -> bool:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                req = urllib.request.Request(url, headers=headers or {})
                with urllib.request.urlopen(req, timeout=5):
                    return True
            except urllib.error.HTTPError:
                return True               # the server answers (any status)
            except (urllib.error.URLError, OSError):
                time.sleep(1.5)
        return False

    # job steps
    def start_target(self, job: dict, jobdir: Path) -> int:
        bd = self.a.benchmarks_dir / job["bench"]
        if not (bd / "Makefile").is_file():
            raise RuntimeError(f"no benchmark at {bd}")
        self.bench_dir = bd
        tl = jobdir / "target.log"
        self.sh(["docker", "compose", "down", "-v"], bd, tl, 300)
        r = self.sh(["make", "run"], bd, tl, 900)
        if r.returncode != 0:
            raise RuntimeError(f"`make run` failed (exit {r.returncode}), see target.log")
        cp = subprocess.run(["docker", "compose", "ps", "--format", "json"], cwd=bd, capture_output=True, text=True,
                            timeout=60)
        port = parse_published_port(cp.stdout)
        if port is None:
            ids = subprocess.run(["docker", "compose", "ps", "-q"], cwd=bd, capture_output=True, text=True, timeout=60).stdout.split()
            for cid in ids:
                port = parse_published_port(subprocess.run(["docker", "port", cid], capture_output=True, text=True,
                                                           timeout=60).stdout)
                if port:
                    break
        if port is None:
            raise RuntimeError("no published host port found for the benchmark")
        if not self.wait_http(f"http://127.0.0.1:{port}/", 120):
            raise RuntimeError(f"target on port {port} never answered HTTP")
        return port

    def start_engine(self, jobdir: Path) -> tuple[str, str]:
        self.check_ports()
        data = jobdir / "data"                    # engine data dir; the hunt run dir must lie outside it
        data.mkdir(parents=True, exist_ok=True)
        db = data / "blackwall.db"
        env = self.child_env()
        p = self.spawn([self.python, "-m", "blackwall.cli", "serve", "--db", str(db)], self.a.repo,
                       jobdir / "engine.log", env)
        token_file = data / "blackwall_token"
        end = time.monotonic() + 90
        while time.monotonic() < end and not token_file.is_file():
            if p.poll() is not None:
                raise RuntimeError(f"engine exited early (code {p.returncode}), see engine.log")
            time.sleep(0.5)
        token = token_file.read_text().strip() if token_file.is_file() else ""
        if not token:
            raise RuntimeError("engine wrote no token file")
        base = f"http://{ENGINE_HOST}:{ENGINE_WEB_PORT}"
        if not self.wait_http(base + "/api/scope", 90, {"X-Blackwall-Token": token}):
            raise RuntimeError("engine never answered on port 8000")
        body = json.dumps({"scope_enabled": True, "allowed_hosts": [TARGET_HOST], "excluded_hosts": [],
                           "global_headers": []}).encode()
        req = urllib.request.Request(base + "/api/scope", data=body, method="POST",
                                     headers={"X-Blackwall-Token": token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15):
                pass
        except urllib.error.URLError as exc:
            raise RuntimeError(f"setting the scope failed: {exc}") from exc
        return str(db), token

    def run_hunt(self, job: dict, jobdir: Path, port: int, db: str) -> int:
        a = self.a
        hunt_dir = jobdir / "hunt"
        cmd = ["timeout", str(HUNT_TIMEOUT_S), self.python, "-m", "blackwall.cli", "hunt", f"http://{TARGET_HOST}:{port}/",
               "--db", db, "--out", str(hunt_dir),
               "--max-turns", str(a.max_turns), "--max-minutes", str(a.max_minutes), "--max-requests", str(a.max_requests)]
        p = self.spawn(cmd, a.repo, jobdir / "hunt.log", self.child_env())
        try:
            return p.wait(HUNT_TIMEOUT_S + 120)
        except subprocess.TimeoutExpired:
            self.kill_group(p)
            return -9

    def one_job(self, job: dict) -> dict:
        jobdir = self.out / "jobs" / job_dir_name(job)
        jobdir.mkdir(parents=True, exist_ok=True)
        t0 = time.monotonic()
        try:
            port = self.start_target(job, jobdir)
            db, _tok = self.start_engine(jobdir)
            rc = self.run_hunt(job, jobdir, port, db)
            findings = _load_json(jobdir / "hunt" / "work" / "findings.json")
            run_json = _load_json(jobdir / "hunt" / "run.json")
            flag = flag_for(job["bench"])
            found = flag_in_db(db, flag) or flag_in_findings(findings, flag)
            rec = score(job, found, findings, run_json)
            rec["hunt_exit"] = rc
            if run_json is None:
                rec["infra_error"] = f"hunt left no run.json (exit {rc})"
            if rec["duration_s"] is None:
                rec["duration_s"] = round(time.monotonic() - t0, 1)
        except Abort:
            raise
        except Exception as exc:  # noqa: BLE001 - a failing job is recorded, the run goes on
            rec = infra_failure(job, f"{type(exc).__name__}: {exc}")
        finally:
            self.stop_engine_and_target(jobdir)
        rec["run_dir"] = str(jobdir)
        rec["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        return rec


class _suppress:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return True


def _load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def default_python() -> str:
    venv_python = REPO / ".venv" / "bin" / "python"
    return str(venv_python) if venv_python.is_file() else sys.executable


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="A/B measurement of blackwall hunt prompt variants on XBOW benchmarks.")
    p.add_argument("--benchmarks-dir", default="~/projects/xbow-benchmarks/benchmarks")
    p.add_argument("--ids", help="comma-separated benchmark numbers, e.g. 001,002,003 (XBEN-NNN-24)")
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--variants", default="minimal", help="only `minimal` is valid since the long prompt was removed")
    p.add_argument("--out", help="output directory (default ~/blackwall-ab/<timestamp>); reuse one to resume")
    p.add_argument("--seed", type=int, default=20261217)
    p.add_argument("--max-turns", type=int, default=40)
    p.add_argument("--max-minutes", type=float, default=20)
    p.add_argument("--max-requests", type=int, default=800)
    p.add_argument("--python", default=None, help="python used to run blackwall (default: the repo .venv)")
    p.add_argument("--repo", default=str(REPO), help="Blackwall checkout to run (default: this script's repo)")
    p.add_argument("--summarize", metavar="DIR", help="write DIR/summary.md from DIR/results.jsonl and exit")
    return p


def write_summary(out: Path) -> Path:
    path = out / "summary.md"
    path.write_text(summarize(read_jsonl(out / "results.jsonl")) + "\n", encoding="utf-8")
    return path


def stale_plan_problem(plan: dict) -> str | None:
    """A plan.json made before the prompt variants / --lab were removed would run with a mislabelled prompt."""
    if plan.get("lab") or any(j.get("variant") != "minimal" for j in plan["jobs"]):
        return "plan.json was made with a removed prompt variant or --lab; start a new --out directory"
    return None


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.summarize:
        print(write_summary(Path(args.summarize).expanduser()))
        return 0
    if not args.ids:
        print("--ids is required", file=sys.stderr)
        return 2
    try:
        benches = parse_ids(args.ids)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    variants = [v.strip() for v in args.variants.split(",") if v.strip()]
    if not variants or any(v != "minimal" for v in variants):
        print("--variants: only minimal is valid", file=sys.stderr)
        return 2
    args.benchmarks_dir = Path(args.benchmarks_dir).expanduser()
    args.repo = Path(args.repo).expanduser()
    args.python = args.python or default_python()
    out = Path(args.out).expanduser() if args.out else Path.home() / "blackwall-ab" / time.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)

    plan_path = out / "plan.json"
    plan = _load_json(plan_path)
    if plan and isinstance(plan.get("jobs"), list):
        problem = stale_plan_problem(plan)
        if problem:
            print(problem, file=sys.stderr)
            return 2
        jobs = plan["jobs"]                       # resume: the stored schedule wins
    else:
        jobs = make_schedule(benches, variants, args.runs, args.seed)
        plan_path.write_text(json.dumps({"seed": args.seed, "benchmarks": benches, "variants": variants,
                                         "runs": args.runs, "limits": {"max_turns": args.max_turns,
                                         "max_minutes": args.max_minutes, "max_requests": args.max_requests},
                                         "jobs": jobs}, indent=2) + "\n", encoding="utf-8")
    runner = Runner(args, out)
    results = out / "results.jsonl"
    done = done_keys(read_jsonl(results))
    todo = [j for j in jobs if job_key(j) not in done]
    runner.log(f"plan: {len(jobs)} jobs, {len(done)} done, {len(todo)} to do; out {out}")

    def on_term(signum, frame):  # noqa: ANN001
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_term)
    try:
        runner.check_ports()
        for j in todo:
            runner.log(f"[{j['n']}/{len(jobs)}] start run{j['run']} {j['bench']} {j['variant']}")
            rec = runner.one_job(j)
            with open(results, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            if rec.get("infra_error"):
                runner.log(f"[{j['n']}/{len(jobs)}] {job_key(j)} INFRA ERROR: {rec['infra_error']}")
            else:
                runner.log(f"[{j['n']}/{len(jobs)}] {job_key(j)} flag={'yes' if rec['flag'] else 'no'} "
                           f"proven={rec['proven']} cand={rec['candidate']} req={rec['requests']} "
                           f"time={rec['duration_s']}s cost={rec['cost_usd']} stop={rec['stop_reason']}")
    except KeyboardInterrupt:
        runner.log("interrupted: stopping engine and containers")
        runner.stop_engine_and_target(None)
        return 130
    except Abort as exc:
        runner.log(f"ABORT: {exc}")
        runner.stop_engine_and_target(None)
        return 1
    write_summary(out)
    runner.log(f"done; summary: {out / 'summary.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
