"""Blackwall's active scanner and OWASP ZAP on the same OWASP Benchmark v1.2 requests, scored by its answer key.

    python scripts/bench_vs_zap.py --benchmark DIR --out DIR --tool blackwall|zap [--per-category 10]
    python scripts/bench_vs_zap.py --benchmark DIR --out DIR --report

Rules, fixed before the first measurement:
- No model is involved. Both tools get exactly the requests of data/benchmark-crawler-http.xml through their proxy.
- Both inject into query, body, cookies and headers (ZAP: also for requests without parameters, which is off by
  default and would cost it every header test). Everything else is the tool's default.
- A test counts as reported when the tool raises, on that test's own URL, an issue of the test's class (CWE).
- Scored: the classes visible from outside (CWE below). crypto, hash, weakrand and trustbound are left out for both:
  a black-box scanner cannot see them. ldapi and xpathi stayed in although Blackwall had no such check
  then (it has both since).
- securecookie is left out for both: scanners merge one cookie's finding per site, so it cannot be counted per test.
- ZAP's browser-driven DOM XSS rule (40026) is off: Blackwall's DOM scanner is a separate tool and does not run here
  either. The Benchmark's XSS tests are server-side reflections.
- Tools run one after the other, each against a NEW container of the target with /etc/passwd mounted read-only: some
  tests write to the file name they are given, so a scanner that tries /etc/passwd empties it and takes the proof away
  from every later path traversal test (a restart does not bring it back).
- Every seed request must reach the tested code; the run stops when one gets the test's form page instead.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
import socket
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import httpx

CWE = {"cmdi": 78, "ldapi": 90, "pathtraver": 22, "sqli": 89, "xpathi": 643, "xss": 79}
BLACKWALL_TYPES = {"cmdi": {"cmdi"}, "pathtraver": {"path-traversal"}, "sqli": {"sqli"}, "xss": {"xss"},
                   "ldapi": {"ldapi"}, "xpathi": {"xpathi"}}
ROOT = Path(__file__).resolve().parent.parent


def load(bench: Path, per_category: int, base: str) -> list[dict]:
    with open(bench / "expectedresults-1.2.csv") as fh:
        key = {r[0]: (r[1], r[2] == "true") for r in csv.reader(fh) if r and r[0].startswith("BenchmarkTest")}
    tests = []
    for t in ET.parse(bench / "data" / "benchmark-crawler-http.xml").getroot():
        name = t.get("tcName")
        cat, vuln = key[name]
        if cat not in CWE:
            continue
        def of(tag, t=t):
            return [(x.get("name"), x.get("value")) for x in t.findall(tag)]
        tests.append({"name": name, "cat": cat, "vuln": vuln, "url": base + urlsplit(t.get("URL")).path,
                      "query": of("getparam"), "form": of("formparam"), "cookie": of("cookie"), "header": of("header")})
    if per_category:
        rnd, picked = random.Random(20261222), []
        for cat in CWE:
            for vuln in (True, False):
                pool = [t for t in tests if t["cat"] == cat and t["vuln"] is vuln]
                picked += rnd.sample(pool, min(per_category // 2, len(pool)))
        tests = picked
    return tests


def seed(tests: list[dict], proxy: str) -> None:
    """Every request once through the tool's proxy; a target that does not answer stops the run."""
    with httpx.Client(proxy=proxy, verify=False, timeout=60, trust_env=False) as cl:
        for t in tests:
            headers = dict(t["header"])
            if t["cookie"]:
                headers["Cookie"] = "; ".join(f"{k}={httpx.QueryParams({'v': v})!s}".replace("=v=", "=") for k, v in t["cookie"])
            url = t["url"] + ("?" + urlencode(t["query"]) if t["query"] else "")
            if t["form"] or t["cookie"]:      # a cookie test only shows its form on GET; the tested code runs on POST
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                r = cl.post(url, content=urlencode(t["form"]), headers=headers)
            else:
                r = cl.get(url, headers=headers)
            if r.status_code in (404, 502, 503):
                raise SystemExit(f"target not ready: {r.status_code} for {t['name']}")
            if "Test it!" in r.text:          # the form page, not the tested code: the tools would scan nothing
                raise SystemExit(f"{t['name']}: the seed request does not reach the tested code")


class PeakMemory:
    """Peak resident memory (MB) of some processes and their children."""
    def __init__(self, pids):
        self.pids, self.peak, self._stop = pids, 0, threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self._stop.wait(2):
            out = subprocess.run(["ps", "-eo", "pid=,ppid=,rss="], capture_output=True, text=True).stdout
            rows = [tuple(map(int, line.split())) for line in out.splitlines()]
            tree = set(self.pids)
            for _ in range(6):
                tree |= {p for p, pp, _r in rows if pp in tree}
            self.peak = max(self.peak, sum(r for p, _pp, r in rows if p in tree) // 1024)

    def stop(self) -> int:
        self._stop.set()
        return self.peak


def run_blackwall(tests: list[dict], out: Path, parallel: int) -> dict:
    home = out / "blackwall-data"
    home.mkdir()
    proxy_port, web_port = 18080, 18000
    host = urlsplit(tests[0]["url"]).hostname
    env = dict(os.environ, BLACKWALL_HOME=str(home), BLACKWALL_DB=str(home / "b.db"), BLACKWALL_API_TOKEN="bench",
               BLACKWALL_CONFIG=str(home / "config.json"), BLACKWALL_TOKEN_FILE=str(home / "token"),
               BLACKWALL_PROJECT_DIR=str(home / "projects"))
    # the target's certificate is self-signed; this file is the run's own configuration
    (home / "config.json").write_text(json.dumps({"network": {"verify_upstream_tls": False}}))
    with open(out / "blackwall.log", "w") as log:
        proc = subprocess.Popen([sys.executable, "-m", "blackwall", "--headless", "--proxy-port", str(proxy_port),
                                 "--web-port", str(web_port)], cwd=ROOT, env=env, stdout=log, stderr=log)
    api = httpx.Client(base_url=f"http://127.0.0.1:{web_port}", headers={"X-Blackwall-Token": "bench"}, timeout=120,
                       trust_env=False, limits=httpx.Limits(max_connections=parallel + 4))
    try:
        for _ in range(60):
            try:
                if api.get("/api/scope").status_code == 200:
                    break
            except httpx.TransportError:
                pass
            time.sleep(0.5)
        else:
            raise SystemExit("Blackwall did not start, see blackwall.log")
        for _ in range(60):                     # the proxy listener comes up after the web UI
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", proxy_port)) == 0:
                    break
            time.sleep(0.5)
        api.post("/api/scope", json={"scope_enabled": True, "allowed_hosts": [host]}).raise_for_status()
        seed(tests, f"http://127.0.0.1:{proxy_port}")
        time.sleep(3)
        import sqlite3
        with sqlite3.connect(home / "b.db") as conn:
            flow = {p.split("?")[0]: i for i, p in conn.execute("SELECT id, path FROM flows WHERE source='proxy'")}
        mem, t0 = PeakMemory([proc.pid]), time.time()
        stats, lock = Counter(), threading.Lock()

        def scan(t: dict) -> None:
            r = api.post("/api/scan", json={"flow_ids": [flow[urlsplit(t["url"]).path]],
                                            "headers": [k for k, _v in t["header"]]})
            r.raise_for_status()
            job_id, last = r.json()["job_id"], {}
            while True:
                time.sleep(0.5)
                r = api.get(f"/api/scan/{job_id}")
                if r.status_code == 404:       # finished and dropped from the job list
                    last["state"] = "dropped"
                    break
                last = r.json()
                if last["state"] != "running":
                    break
            with lock:
                stats[last["state"]] += 1
                stats["requests"] += last.get("requests", 0)
                n = sum(stats[s] for s in ("done", "error", "dropped", "cancelled"))
                if n % 50 == 0:
                    print(f"blackwall {n}/{len(tests)} {time.time() - t0:.0f}s", flush=True)

        with ThreadPoolExecutor(parallel) as pool:
            list(pool.map(scan, tests))
        took = time.time() - t0
        time.sleep(3)                           # the passive scanner's queue
        with sqlite3.connect(home / "b.db") as conn:
            conn.row_factory = sqlite3.Row
            issues = [dict(r) for r in conn.execute("SELECT * FROM issues")]
        (out / "blackwall-issues.json").write_text(json.dumps(issues, default=str))
        hits = {(i["type"], urlsplit(i["url"]).path if "://" in i["url"] else i["url"].split("?")[0]) for i in issues}
        found = [t["name"] for t in tests
                 if any((ty, urlsplit(t["url"]).path) in hits for ty in BLACKWALL_TYPES[t["cat"]])]
        return {"found": found, "seconds": round(took), "peak_mb": mem.stop(), "stats": dict(stats),
                "issue_types": dict(Counter(i["type"] for i in issues))}
    finally:
        t_stop = time.time()
        proc.terminate()
        try:
            proc.wait(60)
        except subprocess.TimeoutExpired:
            proc.kill()
        print(f"blackwall stopped in {time.time() - t_stop:.0f}s", flush=True)


def run_zap(tests: list[dict], out: Path, port: int, pid: int) -> dict:
    """ZAP is already running (docker, host network) with its API on `port`; `pid` is its Java process."""
    base = f"http://127.0.0.1:{port}"
    api = httpx.Client(base_url=base, timeout=300, trust_env=False)

    def call(path: str, **params):
        r = api.get("/JSON/" + path, params=params)
        r.raise_for_status()
        return r.json()

    call("ascan/action/setOptionTargetParamsInjectable", Integer=1 | 2 | 4 | 8)      # query, body, cookies, headers
    call("ascan/action/setOptionScanHeadersAllRequests", Boolean="true")            # also when a request has no parameter
    call("ascan/action/disableScanners", ids="40026")      # DOM XSS in a real browser: see the rules above
    seed(tests, base)
    while int(call("pscan/view/recordsToScan")["recordsToScan"]):
        time.sleep(1)
    root = tests[0]["url"].split("/benchmark/")[0] + "/benchmark"
    mem, t0 = PeakMemory([pid]), time.time()
    scan_id = call("ascan/action/scan", url=root, recurse="true", inScopeOnly="false")["scan"]
    while True:
        time.sleep(5)
        pct = int(call("ascan/view/status", scanId=scan_id)["status"])
        if int(time.time() - t0) % 60 < 5:
            print(f"zap {pct}% {time.time() - t0:.0f}s", flush=True)
        if pct >= 100:
            break
    took = time.time() - t0
    while int(call("pscan/view/recordsToScan")["recordsToScan"]):
        time.sleep(1)
    alerts, start = [], 0
    while True:
        page = call("core/view/alerts", start=start, count=5000)["alerts"]
        alerts += page
        start += 5000
        if len(page) < 5000:
            break
    keep = ("alert", "cweid", "url", "param", "risk", "confidence", "pluginId")
    (out / "zap-alerts.json").write_text(json.dumps([{k: a.get(k) for k in keep} for a in alerts]))
    (out / "zap-progress.json").write_text(json.dumps(call("ascan/view/scanProgress", scanId=scan_id)))
    hits = {(int(a["cweid"] or 0), urlsplit(a["url"]).path) for a in alerts}
    found = [t["name"] for t in tests if (CWE[t["cat"]], urlsplit(t["url"]).path) in hits]
    return {"found": found, "seconds": round(took), "peak_mb": mem.stop(),
            "version": call("core/view/version")["version"],
            "issue_types": dict(Counter(a["alert"] for a in alerts))}


def score(tests: list[dict], found: set[str]) -> list[dict]:
    rows = []
    for cat in [*CWE, "total"]:
        mine = [t for t in tests if cat in (t["cat"], "total")]
        real, trap = [t for t in mine if t["vuln"]], [t for t in mine if not t["vuln"]]
        tp, fp = sum(t["name"] in found for t in real), sum(t["name"] in found for t in trap)
        rows.append({"cat": cat, "real": len(real), "trap": len(trap), "tp": tp, "fp": fp,
                     "tpr": tp / len(real) if real else 0, "fpr": fp / len(trap) if trap else 0})
    return rows


def report(tests: list[dict], out: Path) -> str:
    res = {k: json.loads((out / f"{k}.json").read_text()) for k in ("blackwall", "zap") if (out / f"{k}.json").exists()}
    lines = ["| Class | Real | Traps | " + " | ".join(f"{k}: found | {k}: false alarms" for k in res) + " |",
             "|---" * (3 + 2 * len(res)) + "|"]
    scored = {k: score(tests, set(r["found"])) for k, r in res.items()}
    for i, cat in enumerate([*CWE, "total"]):
        first = next(iter(scored.values()))[i]
        cells = [f"{s[i]['tp']} ({s[i]['tpr']:.0%}) | {s[i]['fp']} ({s[i]['fpr']:.0%})" for s in scored.values()]
        lines.append(f"| {cat} | {first['real']} | {first['trap']} | " + " | ".join(cells) + " |")
    lines += [""] + [f"{k}: {r['seconds']} s, peak {r['peak_mb']} MB, {r.get('stats') or r.get('version')}" for k, r in res.items()]
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--benchmark", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--tool", choices=("blackwall", "zap"))
    ap.add_argument("--report", action="store_true")
    ap.add_argument("--per-category", type=int, default=0, help="a small balanced sample for a trial; 0 = everything")
    ap.add_argument("--base", default="https://localhost:8443")
    ap.add_argument("--parallel", type=int, default=8, help="Blackwall scans at the same time")
    ap.add_argument("--zap-port", type=int, default=18090)
    ap.add_argument("--zap-pid", type=int, default=0)
    a = ap.parse_args()
    a.out = a.out.resolve()
    tests = load(a.benchmark, a.per_category, a.base)
    a.out.mkdir(parents=True, exist_ok=True)
    if a.tool:
        res = run_blackwall(tests, a.out, a.parallel) if a.tool == "blackwall" else run_zap(tests, a.out, a.zap_port, a.zap_pid)
        (a.out / f"{a.tool}.json").write_text(json.dumps(res, indent=1))
    print(report(tests, a.out))


if __name__ == "__main__":
    main()
