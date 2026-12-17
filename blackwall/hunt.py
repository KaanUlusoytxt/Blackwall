"""``blackwall hunt URL``: an unattended agent run against ONE in-scope web target.

This is the launcher (outside the cage). It refuses to start unless the engine runs and the target's host
is already in the engine's strict scope (hunt never widens scope), mints a per-run agent token with the
hunt's own request/time budget (through ``blackwall cage``), creates the run directory (the cage's one
writable directory) and runs ``python -m blackwall.hunt_agent`` inside the cage with only the user's own
``ANTHROPIC_API_KEY`` passed in. When the cage exits it merges the agent's ``result.json`` into
``run.json`` and exits with the agent's exit code (0 done, 1 error, 2 budget, 3 max turns, 4 interrupted,
125 refused before the run started). See docs/plans/hunt.md.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

from blackwall import cage, config

EXIT_REFUSED = cage.EXIT_REFUSED
DEFAULT_MODEL = "claude-sonnet-5-5"
DEFAULT_MAX_TURNS = 60
DEFAULT_MAX_REQUESTS = 1500
DEFAULT_MAX_MINUTES = 60
AGENT_MODULE = "blackwall.hunt_agent"
# the agent SDK's bundled CLI must not wait on telemetry / update hosts the cage blocks
CLI_ENV = {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_TELEMETRY": "1"}
STOP_REASONS = ("done", "max_turns", "budget", "error", "interrupted")
_INTERRUPT_CODES = {4, 128 + signal.SIGINT, 128 + signal.SIGTERM, 128 + signal.SIGHUP,
                    -signal.SIGINT, -signal.SIGTERM, -signal.SIGHUP}


class _Interrupted(Exception):
    pass


def _positive(text: str) -> int:
    n = int(text)
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="blackwall hunt",
        description="Let a model agent test ONE in-scope web target, caged and budgeted; it writes "
                    "candidate findings (not proof) into a run directory.")
    p.add_argument("url", help="target URL (http or https); its host must already be in Blackwall's strict scope")
    p.add_argument("--model", default=DEFAULT_MODEL, help=f"model id (default {DEFAULT_MODEL})")
    p.add_argument("--max-turns", type=_positive, default=DEFAULT_MAX_TURNS, metavar="N",
                   help=f"agent turns before it is stopped (default {DEFAULT_MAX_TURNS})")
    p.add_argument("--max-requests", type=_positive, default=DEFAULT_MAX_REQUESTS, metavar="N",
                   help=f"request budget of this run's token (default {DEFAULT_MAX_REQUESTS}; never above the policy's)")
    p.add_argument("--max-minutes", type=_positive, default=DEFAULT_MAX_MINUTES, metavar="N",
                   help=f"wall-clock budget in minutes (default {DEFAULT_MAX_MINUTES}; never above the policy's)")
    p.add_argument("--out", metavar="DIR", help="run directory (default ./hunts/<time>-<host>/)")
    p.add_argument("--engine", help=f"engine API URL (default env BLACKWALL_URL or {cage.DEFAULT_ENGINE})")
    p.add_argument("--proxy-port", type=int, default=int(os.environ.get("PROXY_PORT", "8080") or 8080),
                   help="Blackwall's proxy port (default 8080, env PROXY_PORT)")
    p.add_argument("--db", metavar="PATH", help="SQLite database path (selects the data dir and token)")
    return p


def agent_command(url: str, model: str, max_turns: int, out: Path) -> list[str]:
    """The command run inside the cage (the interface part 2, ``hunt_agent``, implements)."""
    return [sys.executable, "-m", AGENT_MODULE, "--target", url, "--model", model,
            "--max-turns", str(max_turns), "--out", str(out)]


def check_target(url: str, scope: dict) -> str:
    """The URL's host if hunt may attack it, else CageError. Needs a strict scope the host is in."""
    u = urllib.parse.urlparse(url)
    try:
        host = (u.hostname or "").lower()
    except ValueError:
        host = ""
    if u.scheme not in ("http", "https") or not host:
        raise cage.CageError(f"not an http(s) URL: {url}")
    if not (scope.get("scope_enabled") and scope.get("allowed_hosts")):
        raise cage.CageError("no strict scope is defined (scope off or empty): hunt needs the target's host "
                             "in Blackwall's scope first.")
    if not config.host_in_scope(host, scope):
        raise cage.CageError(f"{host} is not in Blackwall's scope{config.out_of_scope_note(host, scope)}. "
                             "hunt never widens scope: add it in Blackwall first if you may test it.")
    return host


def _git_commit() -> str | None:
    try:
        r = subprocess.run(["git", "-C", str(Path(__file__).resolve().parent), "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    sha = r.stdout.strip()
    return sha if r.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", sha) else None


def make_run_dir(out: str | None, host: str) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    safe = re.sub(r"[^A-Za-z0-9.-]", "_", host)[:80]
    d = Path(out).expanduser() if out else Path.cwd() / "hunts" / f"{stamp}-{safe}"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    d.chmod(0o700)
    return d.resolve()


def _write_json(path: Path, data: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    os.replace(tmp, path)


def read_result(run_dir: Path) -> dict | None:
    """The agent's result.json, reduced to the documented keys. It is written by the caged agent, so
    nothing in it is trusted beyond its type. None when missing or unreadable."""
    try:
        raw = json.loads((run_dir / "result.json").read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    out: dict[str, Any] = {}
    sr = raw.get("stop_reason")
    out["stop_reason"] = sr if sr in STOP_REASONS else "error"
    for key, typ in (("turns", int), ("findings", int)):
        v = raw.get(key)
        out[key] = v if isinstance(v, typ) and not isinstance(v, bool) else None
    for key in ("cost_usd", "duration_s"):
        v = raw.get(key)
        out[key] = float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    out["usage"] = raw.get("usage") if isinstance(raw.get("usage"), dict) else {}
    err = raw.get("error")
    out["error"] = str(err)[:2000] if err else None
    return out


def finish(run: dict, run_dir: Path, rc: int, status: dict, interrupted: bool = False,
           error: str | None = None) -> dict:
    """Merge the agent's result and the engine's view of the token into run.json (rewritten from the
    launcher's own copy: the caged agent can write the directory but cannot forge it)."""
    res = read_result(run_dir)
    run["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    run["exit_code"] = rc
    if res is not None:
        run.update(res)
        if interrupted:
            run["stop_reason"] = "interrupted"
    else:
        run["stop_reason"] = "interrupted" if interrupted or rc in _INTERRUPT_CODES else "error"
        run["error"] = error or f"the agent left no result.json (exit code {rc})"
    req = status.get("requests") if isinstance(status, dict) else None
    if isinstance(req, dict):
        run["engine"] = {"requests_used": req.get("used"), "requests_limit": req.get("limit"),
                         "duration_s": (status.get("duration_s") or {}).get("used"),
                         "blocked": status.get("blocked")}
    _write_json(run_dir / "run.json", run)
    return run


def _exit_code(run: dict, rc: int) -> int:
    if rc == 0 and run.get("stop_reason") != "done":
        return 1                      # a clean exit that did not report "done" is not a success
    return rc if 0 <= rc < 256 else (4 if run.get("stop_reason") == "interrupted" else 1)


def run_hunt(args: argparse.Namespace) -> int:
    from blackwall import __version__, security

    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise cage.CageError("ANTHROPIC_API_KEY is not set. hunt uses your own API key (never a "
                             "subscription login); export it and run again.")
    engine = args.engine or os.environ.get("BLACKWALL_URL") or cage.DEFAULT_ENGINE
    scope = cage.engine_scope(engine, security.read_token_file())
    host = check_target(args.url, scope)

    run_dir = make_run_dir(args.out, host)
    limits = {"max_turns": args.max_turns, "max_requests": args.max_requests, "max_minutes": args.max_minutes}
    run: dict[str, Any] = {
        "target": args.url, "host": host, "model": args.model, "limits": limits,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "blackwall_version": __version__,
        "git_commit": _git_commit(), "engine": None, "stop_reason": None,
    }
    _write_json(run_dir / "run.json", run)

    cage_args = cage.build_parser().parse_args([
        "--engine", engine, "--proxy-port", str(args.proxy_port),
        "--workdir", str(run_dir), "--clean-env", "--env-keep", "ANTHROPIC_API_KEY",
        "--env-keep", "PYTHONPATH", "--ro", str(Path(__file__).resolve().parent.parent),
        *(a for k in CLI_ENV for a in ("--env-keep", k)),
        "--label", f"hunt-{host}-{time.strftime('%Y%m%d-%H%M%S')}",
        "--max-requests", str(args.max_requests), "--max-minutes", str(args.max_minutes),
        "--", *agent_command(args.url, args.model, args.max_turns, run_dir)])
    if cage_args.cmd[:1] == ["--"]:          # (cage.main strips it after parsing; launch() expects it gone)
        cage_args.cmd = cage_args.cmd[1:]

    status: dict = {}
    rc, interrupted, error = 1, False, None
    old_term = signal.signal(signal.SIGTERM, _raise_interrupted)
    # a source checkout is not installed: the caged `python -m blackwall.hunt_agent` finds the package here
    old_pp = os.environ.get("PYTHONPATH")
    old_cli = {k: os.environ.get(k) for k in CLI_ENV}
    os.environ.update(CLI_ENV)
    pkg_root = str(Path(__file__).resolve().parent.parent)
    os.environ["PYTHONPATH"] = pkg_root + (os.pathsep + old_pp if old_pp else "")
    try:
        rc = cage.launch(cage_args, status)
    except (KeyboardInterrupt, _Interrupted):
        interrupted, rc = True, 4
    except cage.CageError as exc:
        error, rc = f"the cage refused to start: {exc}", EXIT_REFUSED
        print(f"blackwall hunt: refusing to start: {exc}", file=sys.stderr)
    finally:
        signal.signal(signal.SIGTERM, old_term)
        for k, v in old_cli.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        if old_pp is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = old_pp
    finish(run, run_dir, rc, status, interrupted, error)
    if rc == EXIT_REFUSED and error:
        return EXIT_REFUSED
    _summary(run, run_dir)
    return _exit_code(run, rc)


def _raise_interrupted(signum, frame):   # noqa: ANN001
    raise _Interrupted()


def _summary(run: dict, run_dir: Path) -> None:
    eng = run.get("engine") or {}
    bits = [f"stop reason: {run['stop_reason']}", f"findings (candidates): {run.get('findings') if run.get('findings') is not None else '?'}"]
    if eng.get("requests_used") is not None:
        bits.append(f"requests: {eng['requests_used']}")
    if run.get("cost_usd") is not None:
        bits.append(f"cost: ${run['cost_usd']:.2f}")
    print("blackwall hunt: " + ", ".join(bits), file=sys.stderr)
    if run.get("error"):
        print(f"blackwall hunt: {run['error']}", file=sys.stderr)
    print(f"blackwall hunt: run directory {run_dir}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.db:
        os.environ["BLACKWALL_DB"] = os.path.abspath(os.path.expanduser(args.db))
    elif not os.environ.get("BLACKWALL_DB"):
        from blackwall import paths
        os.environ["BLACKWALL_DB"] = str(paths.data_dir() / "blackwall.db")
    try:
        return run_hunt(args)
    except cage.CageError as exc:
        print(f"blackwall hunt: refusing to start: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except KeyboardInterrupt:
        return 4
    finally:
        with contextlib.suppress(Exception):
            sys.stderr.flush()
