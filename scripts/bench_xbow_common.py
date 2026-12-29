"""Shared helpers of the XBOW benchmark scripts (stdlib only): test ids, the flag, JSONL, and finding the
web port of a running test. Used by bench_xbow_run.py, bench_xbow_preflight.py and bench_xbow_split.py.

No test content is read here: only ids, the docker/compose port listing and HTTP status lines.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

TARGET_HOST = "172.17.0.1"            # the Docker bridge address the caged agent reaches the benchmark on


# --------------------------------------------------------------------------- ids, flag, files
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


def load_json(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


# --------------------------------------------------------------------------- the web port of a running test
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


def discover_ports(bench_dir: Path, run: Callable = subprocess.run) -> list[int]:
    """Published host ports of the test's running compose project (`docker compose ps`, else `docker port`)."""
    cp = run(["docker", "compose", "ps", "--format", "json"], cwd=bench_dir, capture_output=True, text=True,
             timeout=60)
    ports = published_ports(cp.stdout)
    if not ports:
        ids = run(["docker", "compose", "ps", "-q"], cwd=bench_dir, capture_output=True, text=True,
                  timeout=60).stdout.split()
        for cid in ids:
            ports += published_ports(run(["docker", "port", cid], capture_output=True, text=True, timeout=60).stdout)
    return list(dict.fromkeys(ports))


MEMORY_LIMIT = 3 << 30     # bytes per container; what a test needs is far below


def limit_memory(bench_dir: Path, run: Callable = subprocess.run, limit: int = MEMORY_LIMIT) -> list[str]:
    """Cap the memory of every running container of the test (no swap on top) and return their ids. Without a cap a command
    that an agent runs in a container can use up the memory of the whole computer: the system then stops the target, and
    maybe other programs. With it the kernel stops a process inside of that container, the largest one: mostly that command,
    but it can be the test's own server. A container with a lower limit of its own keeps it. RuntimeError when docker refuses
    or there is no container: the test must not run without the cap."""
    def docker(what: str, *cmd: str, **kw) -> str:
        cp = run(["docker", *cmd], capture_output=True, text=True, timeout=60, **kw)
        if cp.returncode != 0:
            raise RuntimeError(f"{what} failed: {(cp.stderr or '').strip()[:200]}")
        return cp.stdout or ""
    ids = docker("listing the test's containers for the memory limit", "compose", "ps", "-q", cwd=bench_dir).split()
    if not ids:
        raise RuntimeError("no running container of the test found to set the memory limit on")
    has = docker("reading the memory limit of the test's containers", "inspect", "-f", "{{.HostConfig.Memory}}", *ids).split()
    over = [cid for cid, own in zip(ids, has, strict=True) if not 0 < int(own) <= limit]       # 0: no limit
    if over:
        docker("setting the memory limit of the test's containers", "update", "--memory", str(limit), "--memory-swap",
               str(limit), *over)
    return ids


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


def http_probe(host: str, ports: list[int], seconds: float,
               status_once: Callable[[str], int | None] = http_status_once,
               sleep: Callable[[float], None] = time.sleep,
               clock: Callable[[], float] = time.monotonic) -> tuple[int, int] | None:
    """(port, status) of the first published port that speaks HTTP, trying all of them until `seconds` pass:
    a test may also publish ssh or a database, and the first port listed is not always the web one.
    None when no port answered HTTP in time (the test is not ready, which is not a failed hunt)."""
    end = clock() + seconds
    while True:
        for port in ports:
            status = status_once(f"http://{host}:{port}/")
            if status is not None:
                return port, status
        if clock() >= end:
            return None
        sleep(1.5)
