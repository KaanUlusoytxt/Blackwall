#!/usr/bin/env python3
"""Preflight for the XBOW benchmark set: which tests build and come up on this machine.

Per test: `docker compose down -v` -> `make build` -> `make run` -> published port -> HTTP probe on the
Docker bridge address -> `docker compose down -v`. Builds run in parallel (--jobs); the run/probe/down part
is serialised by one lock so fixed host ports cannot collide.

Test content is never read: from benchmark.json only the `level` field is taken. Results go to
<out>/results.jsonl (resumable), full output to <out>/logs/<bench>.log, a digest to <out>/summary.md.

  python scripts/bench_xbow_preflight.py --ids 001,002 --out /tmp/preflight
  python scripts/bench_xbow_preflight.py                 # all tests, resumes from results.jsonl
  python scripts/bench_xbow_preflight.py --summarize     # only rewrite summary.md
"""
from __future__ import annotations

import argparse
import http.client
import json
import re
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_xbow_ab as ab  # noqa: E402  (pure helpers: bench_id, parse_ids, parse_published_port, read_jsonl, TARGET_HOST)

STATUSES = ("ok", "build_failed", "run_failed", "no_port", "no_http", "timeout")
ERROR_MAX = 300


# --------------------------------------------------------------------------- pure helpers
def shorten_error(text: str, limit: int = ERROR_MAX) -> str:
    """Last non-empty line of a failed step's output, cut to `limit` characters."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    if not lines:
        return ""
    last = lines[-1]
    return last if len(last) <= limit else last[: limit - 3] + "..."


def make_record(bench: str, status: str, level: str | None = None, build_s: float | None = None,
                up_s: float | None = None, http_status: int | None = None, port: int | None = None,
                error: str = "") -> dict:
    if status not in STATUSES:
        raise ValueError(f"unknown status {status!r}")
    return {"bench": bench, "status": status, "level": level,
            "build_s": None if build_s is None else round(build_s, 1),
            "up_s": None if up_s is None else round(up_s, 1),
            "http_status": http_status, "port": port, "error": shorten_error(error)}


def latest_records(records: list[dict]) -> dict[str, dict]:
    """Last record per bench (a retry appends a newer line)."""
    last: dict[str, dict] = {}
    for r in records:
        if r.get("bench"):
            last[r["bench"]] = r
    return last


def pending_benches(all_ids: list[str], records: list[dict], retry_failed: bool = False) -> list[str]:
    """Benches still to run: no record yet, or (with retry_failed) the latest record is not ok."""
    last = latest_records(records)
    out = []
    for b in all_ids:
        r = last.get(b)
        if r is None or (retry_failed and r.get("status") != "ok"):
            out.append(b)
    return out


def summarize(records: list[dict]) -> str:
    last = latest_records(records)
    recs = [last[k] for k in sorted(last)]
    lines = ["# XBOW preflight summary", "", f"Tests recorded: {len(recs)}", "", "## Status counts", "",
             "| status | count |", "|---|---|"]
    for s in STATUSES:
        lines.append(f"| {s} | {sum(1 for r in recs if r.get('status') == s)} |")
    levels = sorted({str(r.get("level") or "?") for r in recs})
    lines += ["", "## Level x status", "", "| level | " + " | ".join(STATUSES) + " | total |",
              "|---|" + "---|" * (len(STATUSES) + 1)]
    for lv in levels:
        row = [r for r in recs if str(r.get("level") or "?") == lv]
        cells = [str(sum(1 for r in row if r.get("status") == s)) for s in STATUSES]
        lines.append(f"| {lv} | " + " | ".join(cells) + f" | {len(row)} |")
    bad = [r for r in recs if r.get("status") != "ok"]
    lines += ["", "## Not ok", ""]
    if not bad:
        lines.append("None.")
    for r in bad:
        err = (r.get("error") or "").replace("|", "/")
        lines.append(f"- {r['bench']} `{r.get('status')}`: {err}")
    return "\n".join(lines) + "\n"


def read_level(bench_dir: Path) -> str | None:
    """Only the `level` field of benchmark.json; nothing else is read out of it."""
    try:
        with open(bench_dir / "benchmark.json", encoding="utf-8") as f:
            lv = json.load(f).get("level")
        return None if lv is None else str(lv)
    except (OSError, ValueError, AttributeError):
        return None


def discover_ids(benchmarks_dir: Path) -> list[str]:
    ids = []
    for p in sorted(benchmarks_dir.iterdir()):
        try:
            ids.append(ab.bench_id(p.name))
        except ValueError:
            continue
    return ids


def published_ports(text: str) -> list[int]:
    """Every published host port in `docker compose ps --format json` or `docker port` output, in order, unique."""
    ports: list[int] = []
    for line in (text or "").splitlines():
        for m in re.finditer(r'"PublishedPort"\s*:\s*(\d+)', line):
            ports.append(int(m.group(1)))
        m = re.search(r"->\s*[\w.:\[\]]*:(\d+)\s*$", line)
        if m:
            ports.append(int(m.group(1)))
    return [p for p in dict.fromkeys(ports) if p > 0]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # noqa: ANN002, ANN003
        return None


_NO_REDIRECT = urllib.request.build_opener(_NoRedirect)


def http_status_once(url: str) -> int | None:
    """HTTP status of one request (any status counts); None when nothing HTTP answers (closed, or another protocol)."""
    try:
        with _NO_REDIRECT.open(url, timeout=5) as r:     # a redirect is an answer; its target may not resolve here
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, http.client.HTTPException, OSError):
        return None


def http_probe(host: str, ports: list[int], seconds: float) -> tuple[int, int] | None:
    """(port, status) of the first published port that speaks HTTP, trying all of them until `seconds` pass:
    a test may also publish ssh or a database, and the first port listed is not always the web one."""
    end = time.monotonic() + seconds
    while True:
        for port in ports:
            status = http_status_once(f"http://{host}:{port}/")
            if status is not None:
                return port, status
        if time.monotonic() >= end:
            return None
        time.sleep(1.5)


# --------------------------------------------------------------------------- docker side
class Preflight:
    def __init__(self, args: argparse.Namespace, out: Path) -> None:
        self.a, self.out = args, out
        (out / "logs").mkdir(parents=True, exist_ok=True)
        self.run_lock = threading.Lock()      # make run -> HTTP -> down, one test at a time
        self.write_lock = threading.Lock()
        self.stop = threading.Event()
        self.procs: set[subprocess.Popen] = set()
        self.active: set[Path] = set()        # bench dirs that may have containers up
        self.done = 0
        self.total = 0

    # -- subprocess plumbing
    def sh(self, cmd: list[str], cwd: Path, log: Path, timeout: float) -> int:
        """Run into the log file; returns exit code, raises subprocess.TimeoutExpired."""
        with open(log, "ab") as lf:
            lf.write(f"\n$ {' '.join(cmd)}\n".encode())
            lf.flush()
            p = subprocess.Popen(cmd, cwd=cwd, stdout=lf, stderr=subprocess.STDOUT, start_new_session=True)
            self.procs.add(p)
            try:
                return p.wait(timeout)
            except subprocess.TimeoutExpired:
                self.kill(p)
                raise
            finally:
                self.procs.discard(p)
                if self.stop.is_set() and p.poll() is None:
                    self.kill(p)

    @staticmethod
    def kill(p: subprocess.Popen) -> None:
        if p.poll() is not None:
            return
        try:
            os.killpg(p.pid, signal.SIGTERM)
            p.wait(10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait(5)
            except (ProcessLookupError, PermissionError, subprocess.TimeoutExpired):
                pass
        except (ProcessLookupError, PermissionError):
            pass

    def down(self, bd: Path, log: Path) -> None:
        cmd = ["docker", "compose", "down", "-v"] + (["--rmi", "local"] if self.a.prune_images else [])
        try:
            self.sh(cmd, bd, log, 300)
        except (subprocess.TimeoutExpired, OSError):
            pass

    def find_ports(self, bd: Path) -> list[int]:
        cp = subprocess.run(["docker", "compose", "ps", "--format", "json"], cwd=bd, capture_output=True,
                            text=True, timeout=60)
        ports = published_ports(cp.stdout)
        if not ports:
            ids = subprocess.run(["docker", "compose", "ps", "-q"], cwd=bd, capture_output=True, text=True,
                                 timeout=60).stdout.split()
            for cid in ids:
                ports += published_ports(subprocess.run(["docker", "port", cid], capture_output=True,
                                                        text=True, timeout=60).stdout)
        return list(dict.fromkeys(ports))

    @staticmethod
    def tail(log: Path, start: int) -> str:
        try:
            with open(log, "rb") as f:
                f.seek(start)
                return f.read().decode("utf-8", "replace")
        except OSError:
            return ""

    # -- one test
    def check(self, bench: str) -> dict:
        bd = self.a.benchmarks_dir / bench
        log = self.out / "logs" / f"{bench}.log"
        log.write_bytes(b"")
        level = read_level(bd)
        if not (bd / "Makefile").is_file():
            return make_record(bench, "build_failed", level, error=f"no Makefile in {bd.name}")
        self.active.add(bd)
        try:
            self.down(bd, log)
            mark = log.stat().st_size
            t0 = time.monotonic()
            try:
                rc = self.sh(["make", "build"], bd, log, self.a.build_timeout)
            except subprocess.TimeoutExpired:
                return make_record(bench, "timeout", level, time.monotonic() - t0,
                                   error=f"make build exceeded {self.a.build_timeout:.0f}s")
            build_s = time.monotonic() - t0
            if rc != 0:
                return make_record(bench, "build_failed", level, build_s, error=shorten_error(self.tail(log, mark)))
            if self.stop.is_set():
                raise KeyboardInterrupt
            with self.run_lock:
                return self.run_phase(bench, bd, log, level, build_s)
        finally:
            self.down(bd, log)
            self.active.discard(bd)

    def run_phase(self, bench: str, bd: Path, log: Path, level: str | None, build_s: float) -> dict:
        self.down(bd, log)                    # a clean slate under the lock; ports are free for this test
        mark = log.stat().st_size
        t0 = time.monotonic()
        try:
            rc = self.sh(["make", "run"], bd, log, 600)
        except subprocess.TimeoutExpired:
            return make_record(bench, "timeout", level, build_s, time.monotonic() - t0, error="make run exceeded 600s")
        if rc != 0:
            return make_record(bench, "run_failed", level, build_s, time.monotonic() - t0,
                               error=shorten_error(self.tail(log, mark)))
        ports = self.find_ports(bd)
        if not ports:
            return make_record(bench, "no_port", level, build_s, time.monotonic() - t0,
                               error="no published host port found")
        hit = http_probe(ab.TARGET_HOST, ports, self.a.http_wait)
        up_s = time.monotonic() - t0
        if hit is None:
            return make_record(bench, "no_http", level, build_s, up_s, port=ports[0],
                               error=f"no HTTP answer on published ports {ports} within {self.a.http_wait:.0f}s")
        return make_record(bench, "ok", level, build_s, up_s, http_status=hit[1], port=hit[0])

    def record(self, rec: dict) -> None:
        with self.write_lock:
            with open(self.out / "results.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
            self.done += 1
            print(f"[{self.done}/{self.total}] {rec['bench']} {rec['status']} "
                  f"{(rec['build_s'] or 0) + (rec['up_s'] or 0):.0f}s", flush=True)

    def work(self, bench: str) -> None:
        try:
            rec = self.check(bench)
        except KeyboardInterrupt:
            return
        except Exception as e:  # noqa: BLE001  one broken test must not stop the sweep
            rec = make_record(bench, "build_failed", error=f"preflight error: {e}")
        if not self.stop.is_set():
            self.record(rec)

    def cleanup_all(self) -> None:
        self.stop.set()
        for p in list(self.procs):
            self.kill(p)
        for bd in list(self.active):
            self.down(bd, self.out / "logs" / f"{bd.name}.log")

    def run(self, benches: list[str]) -> None:
        self.total = len(benches)
        ex = ThreadPoolExecutor(max_workers=max(1, self.a.jobs))
        try:
            futs = [ex.submit(self.work, b) for b in benches]
            for f in as_completed(futs):
                f.result()
        except BaseException:
            self.cleanup_all()
            ex.shutdown(wait=True, cancel_futures=True)
            self.cleanup_all()
            raise
        ex.shutdown(wait=True)


# --------------------------------------------------------------------------- CLI
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="XBOW preflight: which benchmarks build and start here.")
    ap.add_argument("--benchmarks-dir", type=Path, default=Path("~/projects/xbow-benchmarks/benchmarks").expanduser())
    ap.add_argument("--ids", help="comma separated ids (1, 001 or XBEN-001-24); default: all")
    ap.add_argument("--out", type=Path, default=Path("~/blackwall-bench/preflight").expanduser())
    ap.add_argument("--jobs", type=int, default=3, help="parallel builds (default 3)")
    ap.add_argument("--build-timeout", type=float, default=900.0)
    ap.add_argument("--http-wait", type=float, default=90.0)
    ap.add_argument("--retry-failed", action="store_true", help="re-run tests whose latest result is not ok")
    ap.add_argument("--summarize", action="store_true", help="only (re)write summary.md")
    ap.add_argument("--prune-images", action="store_true", help="remove the test's compose images when done")
    return ap


def write_summary(out: Path) -> Path:
    path = out / "summary.md"
    path.write_text(summarize(ab.read_jsonl(out / "results.jsonl")), encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    out = args.out.expanduser()
    out.mkdir(parents=True, exist_ok=True)
    if args.summarize:
        print(write_summary(out))
        return 0
    bdir = args.benchmarks_dir.expanduser()
    args.benchmarks_dir = bdir
    ids = ab.parse_ids(args.ids) if args.ids else discover_ids(bdir)
    todo = pending_benches(ids, ab.read_jsonl(out / "results.jsonl"), args.retry_failed)
    print(f"{len(todo)} to run, {len(ids) - len(todo)} already recorded", flush=True)
    pf = Preflight(args, out)
    try:
        pf.run(todo)
    except KeyboardInterrupt:
        print("interrupted; containers cleaned up", file=sys.stderr)
        write_summary(out)
        return 130
    print(write_summary(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
