"""``blackwall hunt URL``: an unattended agent run against ONE in-scope web target.

This is the launcher (outside the cage). It refuses to start unless the engine runs and the target's host
is already in the engine's strict scope (hunt never widens scope), mints a per-run agent token with the
hunt's own request/time budget (through ``blackwall cage``), creates the run directory and runs ``python -m blackwall.hunt_agent`` inside the cage
with only the user's own ``ANTHROPIC_API_KEY`` passed in. Layout of a run::

    <run>/            launcher only (0700, never bound into the cage)
    <run>/run.json    the launcher's authoritative record
    <run>/work/       the cage's ONE writable directory: findings.json, report.md, transcript.jsonl, result.json

When the cage exits the launcher merges the agent's ``result.json`` (opened without following links,
size-capped, fields type-checked) into ``run.json`` and exits with the agent's exit code (0 done, 1 error, 2 budget, 3 max turns, 4 interrupted,
125 refused before the run started). See docs/plans/hunt.md.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any

from blackwall import cage

EXIT_REFUSED = cage.EXIT_REFUSED
DEFAULT_MODEL = "claude-sonnet-5-5"
DEFAULT_MAX_TURNS = 60          # one default: hunt_agent's own default is the same (a test pins it)
DEFAULT_MAX_USD = 5.0
AUTH_CHOICES = ("auto", "api-key")      # public surface: an API key. (see DEV_SUBSCRIPTION_ENV)
# Maintainer-only switch for local testing: enables the unlisted `--auth subscription` path (the Claude Code login
# copied into the cage). Not documented and not offered to users: third-party products may not offer claude.ai login.
DEV_SUBSCRIPTION_ENV = "BLACKWALL_HUNT_DEV_SUBSCRIPTION"
CREDENTIALS_REL = ".claude/.credentials.json"   # the Claude Code login: the ONLY file of ~/.claude the cage gets
RESULT_MAX_BYTES = 1 << 20      # result.json comes from the caged agent: never read more than this
DEFAULT_MAX_REQUESTS = 1500
DEFAULT_MAX_MINUTES = 60
AGENT_MODULE = "blackwall.hunt_agent"
PROMPT_VARIANTS = ("full", "minimal")   # same names as hunt_agent's (a test pins it)
DEFAULT_PROMPT_VARIANT = "minimal"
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


def _positive_float(text: str) -> float:
    n = float(text)
    if not n > 0 or n != n or n == float("inf"):
        raise argparse.ArgumentTypeError("must be a positive number")
    return n


def _positive_minutes(text: str) -> float:
    n = float(text)
    if not n >= 1 / 60 or n == float("inf"):
        raise argparse.ArgumentTypeError("must be at least 1 second (0.017 minutes)")
    return int(n) if n == int(n) else n


def _auth_choice(text: str) -> str:
    """``--auth`` value. The maintainer-only ``subscription`` is accepted here, outside argparse's
    ``choices``, so it never shows up in an error message or in --help."""
    if text in AUTH_CHOICES or text == "subscription":
        return text
    raise argparse.ArgumentTypeError(f"invalid choice: {text!r} (choose from {', '.join(AUTH_CHOICES)})")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="blackwall hunt",
        description="Let a model agent test ONE in-scope web target, caged and budgeted; it writes "
                    "proven findings (engine-verified) and candidates into a run directory.")
    p.add_argument("url", help="target URL (http or https); its host must already be in Blackwall's strict scope")
    p.add_argument("--model", default=DEFAULT_MODEL, help=f"model id (default {DEFAULT_MODEL})")
    p.add_argument("--max-turns", type=_positive, default=DEFAULT_MAX_TURNS, metavar="N",
                   help=f"agent turns before it is stopped (default {DEFAULT_MAX_TURNS})")
    p.add_argument("--max-requests", type=_positive, default=DEFAULT_MAX_REQUESTS, metavar="N",
                   help=f"request budget of this run's token (default {DEFAULT_MAX_REQUESTS}; never above the policy's)")
    p.add_argument("--max-minutes", type=_positive_minutes, default=DEFAULT_MAX_MINUTES, metavar="N",
                   help=f"wall-clock budget in minutes (default {DEFAULT_MAX_MINUTES}; never above the policy's); "
                        "also the agent's own timeout")
    p.add_argument("--auth", type=_auth_choice, default="auto", metavar="{auto,api-key}",
                   help="model credentials (default auto): your own ANTHROPIC_API_KEY")
    p.add_argument("--max-usd", type=_positive_float, default=DEFAULT_MAX_USD, metavar="USD",
                   help=f"model cost ceiling passed to the agent SDK (default {DEFAULT_MAX_USD})")
    p.add_argument("--out", metavar="DIR",
                   help="run directory; must not exist yet or be empty (default ~/blackwall-hunts/<time>-<host>-<id>/)")
    p.add_argument("--engine", help=f"engine API URL (default env BLACKWALL_URL or {cage.DEFAULT_ENGINE})")
    p.add_argument("--proxy-port", type=int, default=int(os.environ.get("PROXY_PORT", "8080") or 8080),
                   help="Blackwall's proxy port (default 8080, env PROXY_PORT)")
    p.add_argument("--db", metavar="PATH", help="SQLite database path (selects the data dir and token)")
    # measurement only (docs/plans/hunt.md): which system prompt the agent gets; not part of the public surface
    p.add_argument("--prompt-variant", choices=PROMPT_VARIANTS, default=DEFAULT_PROMPT_VARIANT, help=argparse.SUPPRESS)
    # deliberately vulnerable lab/CTF target only: escalates confirmed bugs to maximum impact; not part of
    # the public surface (bug-bounty programs forbid this by default)
    p.add_argument("--lab", action="store_true", default=False, help=argparse.SUPPRESS)
    return p


def agent_command(url: str, model: str, max_turns: int, out: Path, max_usd: float = DEFAULT_MAX_USD,
                  max_minutes: float = DEFAULT_MAX_MINUTES, auth: str = "api-key",
                  prompt_variant: str = DEFAULT_PROMPT_VARIANT, lab: bool = False) -> list[str]:
    """The command run inside the cage (the interface part 2, ``hunt_agent``, implements). ``out`` is the
    agent's writable work directory."""
    return [sys.executable, "-m", AGENT_MODULE, "--target", url, "--model", model,
            "--max-turns", str(max_turns), "--max-usd", str(max_usd), "--max-minutes", str(max_minutes),
            "--auth", auth, "--prompt-variant", prompt_variant, "--out", str(out)] + (["--lab"] if lab else [])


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
    from blackwall import config
    if not config.host_in_scope(host, scope):
        raise cage.CageError(f"{host} is not in Blackwall's scope{config.out_of_scope_note(host, scope)}. "
                             "hunt never widens scope: add it in Blackwall first if you may test it.")
    return host


def credentials_path() -> Path:
    return Path.home() / CREDENTIALS_REL


def resolve_auth(choice: str, environ: Any = None) -> str:
    """``api-key`` (the public path) or, only with ``BLACKWALL_HUNT_DEV_SUBSCRIPTION=1``, ``subscription``;
    CageError when the needed credentials are missing."""
    environ = os.environ if environ is None else environ
    have_key = bool(environ.get("ANTHROPIC_API_KEY"))
    dev_sub = environ.get(DEV_SUBSCRIPTION_ENV) == "1"
    need_key = ("an ANTHROPIC_API_KEY is required: hunt runs on your own API key. To use a Claude subscription "
                "agent instead, see the README: run your own agent in the cage with `blackwall cage -- claude` "
                "and the Blackwall MCP tools.")
    if choice == "subscription" and not dev_sub:
        raise cage.CageError(need_key)
    if choice == "auto":
        choice = "api-key" if have_key or not dev_sub else "subscription"
    if choice == "api-key" and not have_key:
        raise cage.CageError(need_key)
    if choice == "subscription" and not environ.get("CLAUDE_CODE_OAUTH_TOKEN") and not credentials_path().is_file():
        raise cage.CageError(f"(dev) ~/{CREDENTIALS_REL} does not exist: log in with Claude Code first.")
    return choice


def _warn_login_expiry(minutes: float) -> None:
    """The caged CLI refreshes an expiring login inside its private home; the rotated refresh token would be
    lost there and the real login could stop working. Warn when the access token will not last the run."""
    try:
        exp = json.loads(credentials_path().read_text())["claudeAiOauth"]["expiresAt"] / 1000
    except (OSError, ValueError, KeyError, TypeError):
        return
    if isinstance(exp, (int, float)) and exp < time.time() + minutes * 60:
        print("blackwall hunt: warning: your Claude Code access token expires before this run's time budget "
              "ends; a refresh inside the cage is lost afterwards and could invalidate your login. Run `claude` "
              "once first, or shorten --max-minutes.", file=sys.stderr)


def _git_commit() -> str | None:
    try:
        r = subprocess.run(["git", "-C", str(Path(__file__).resolve().parent), "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    sha = r.stdout.strip()
    return sha if r.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", sha) else None


def make_run_dir(out: str | None, host: str) -> Path:
    """Create a FRESH run directory ``<run>`` (0700, launcher only) with ``<run>/work`` (0700) for the cage.
    An explicit ``--out`` must not exist yet or be an empty directory; the default is a new random-suffixed
    directory under ``~/blackwall-hunts`` (outside Blackwall's data dir, so the cage accepts it)."""
    if out:
        d = Path(os.path.abspath(Path(out).expanduser()))
        if d.is_symlink():
            raise cage.CageError(f"--out {d} is a symlink; give a real directory")
        if d.exists() and d.is_dir() and d.stat().st_uid != os.getuid():
            raise cage.CageError(f"--out {d} belongs to another user; give a directory you own")
        if d.exists() and (not d.is_dir() or any(d.iterdir())):
            raise cage.CageError(f"--out {d} exists and is not an empty directory: a hunt needs a fresh run "
                                 "directory (an older result.json could be mistaken for this run's)")
    else:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        safe = re.sub(r"[^A-Za-z0-9.-]", "_", host)[:80]
        root = Path.home() / "blackwall-hunts"
        d = root / f"{stamp}-{safe}-{secrets.token_hex(3)}"
    cage.refuse_protected_path(d)
    try:
        if not out:
            d.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        d.chmod(0o700)
        (d / "work").mkdir(mode=0o700)
    except OSError as exc:
        raise cage.CageError(f"cannot prepare the run directory {d}: {exc.strerror or exc}") from exc
    return d.resolve()


def _write_json(path: Path, data: dict) -> None:
    """Write ``path`` atomically through a fresh O_EXCL temp file in the same (launcher-only) directory."""
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def read_result(work_dir: Path) -> dict | None:
    """The agent's ``result.json``, reduced to the documented keys. The caged agent can put anything at
    that path (a symlink, a FIFO, a huge file), so it is opened without following links and without
    blocking, must be a regular file of at most ``RESULT_MAX_BYTES`` and nothing in it is trusted beyond
    its type. None when missing or unusable."""
    try:
        dfd = os.open(work_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        fd = os.open("result.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    except OSError:
        return None
    finally:
        os.close(dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > RESULT_MAX_BYTES:
            return None
        chunks, total = [], 0
        while total <= RESULT_MAX_BYTES:
            b = os.read(fd, 65536)
            if not b:
                break
            chunks.append(b)
            total += len(b)
        if total > RESULT_MAX_BYTES:
            return None
        raw = json.loads(b"".join(chunks).decode("utf-8"))
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)
    if not isinstance(raw, dict):
        return None
    out: dict[str, Any] = {}
    sr = raw.get("stop_reason")
    out["stop_reason"] = sr if sr in STOP_REASONS else "error"
    for key, typ in (("turns", int), ("findings", int), ("findings_proven", int), ("findings_candidate", int)):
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
           error: str | None = None, ran: bool = True) -> dict:
    """Merge the agent's result and the engine's view of the token into ``<run>/run.json``, rewritten from
    the launcher's own copy in a directory the cage cannot write. ``ran`` False (the cage refused to start):
    no result.json is read."""
    res = read_result(run_dir / "work") if ran else None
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
    if run.get("stop_reason") == "interrupted":
        return 4
    if rc == 0 and run.get("stop_reason") != "done":
        return 1                      # a clean exit that did not report "done" is not a success
    return rc if 0 <= rc < 256 else (4 if run.get("stop_reason") == "interrupted" else 1)


def run_hunt(args: argparse.Namespace) -> int:
    from blackwall import __version__, security

    auth = resolve_auth(args.auth)
    engine = args.engine or os.environ.get("BLACKWALL_URL") or cage.DEFAULT_ENGINE
    scope = cage.engine_scope(engine, security.read_token_file())
    host = check_target(args.url, scope)

    run_dir = make_run_dir(args.out, host)
    work_dir = run_dir / "work"
    limits = {"max_turns": args.max_turns, "max_requests": args.max_requests, "max_minutes": args.max_minutes,
              "max_usd": args.max_usd}
    run: dict[str, Any] = {
        "target": args.url, "host": host, "model": args.model, "auth": auth, "prompt_variant": args.prompt_variant,
        "lab": bool(args.lab), "limits": limits, "work_dir": str(work_dir),
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "blackwall_version": __version__,
        "git_commit": _git_commit(), "engine": None, "stop_reason": None,
    }
    _write_json(run_dir / "run.json", run)

    # No --ro of the repo root: in a checkout that is also the data dir. The package and the venv are bound by
    # the cage itself; PYTHONPATH lets the caged python find `blackwall` through the bound package directory.
    cage_args = cage.build_parser().parse_args([
        "--engine", engine, "--proxy-port", str(args.proxy_port),
        "--workdir", str(work_dir), "--clean-env", "--env-keep", "PYTHONPATH",
        *(["--env-keep", "ANTHROPIC_API_KEY"] if auth == "api-key"
          # (dev) a long-lived `claude setup-token` token needs no refresh; else copy the login file only
          else ["--env-keep", "CLAUDE_CODE_OAUTH_TOKEN"] if os.environ.get("CLAUDE_CODE_OAUTH_TOKEN")
          else ["--home-from", str(Path.home()), "--home-keep", CREDENTIALS_REL]),
        *(a for k in CLI_ENV for a in ("--env-keep", k)),
        *(["--env-keep", DEV_SUBSCRIPTION_ENV] if auth == "subscription" else []),
        "--label", f"hunt-{host}-{time.strftime('%Y%m%d-%H%M%S')}",
        "--max-requests", str(args.max_requests), "--max-minutes", str(args.max_minutes),
        "--", *agent_command(args.url, args.model, args.max_turns, work_dir, args.max_usd, args.max_minutes, auth,
                                    args.prompt_variant, args.lab)])
    if cage_args.cmd[:1] == ["--"]:          # (cage.main strips it after parsing; launch() expects it gone)
        cage_args.cmd = cage_args.cmd[1:]

    if auth == "subscription" and not os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
        _warn_login_expiry(args.max_minutes)
    status: dict = {}
    signalled: list[int] = []
    rc, interrupted, error, ran = 1, False, None, True
    old_term = signal.signal(signal.SIGTERM, _raise_interrupted)
    # a source checkout is not installed: the caged `python -m blackwall.hunt_agent` finds the package here
    old_pp = os.environ.get("PYTHONPATH")
    old_cli = {k: os.environ.get(k) for k in CLI_ENV}
    os.environ.update(CLI_ENV)
    pkg_root = str(Path(__file__).resolve().parent.parent)
    os.environ["PYTHONPATH"] = pkg_root + (os.pathsep + old_pp if old_pp else "")
    try:
        rc = cage.launch(cage_args, status, signalled=signalled)
    except (KeyboardInterrupt, _Interrupted):
        interrupted, rc = True, 4
    except cage.CageError as exc:
        error, rc, ran = f"the cage refused to start: {exc}", EXIT_REFUSED, False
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
    if signalled:               # TERM/INT/HUP reached this launcher while the cage ran: an interrupt even if
        interrupted = True      # the cage had to be killed after its grace period (rc -9)
    finish(run, run_dir, rc, status, interrupted, error, ran)
    if rc == EXIT_REFUSED and error:
        return EXIT_REFUSED
    _summary(run, run_dir)
    return _exit_code(run, rc)


def _raise_interrupted(signum, frame):   # noqa: ANN001
    raise _Interrupted()


def _summary(run: dict, run_dir: Path) -> None:
    eng = run.get("engine") or {}
    def _n(key: str) -> str:
        return str(run[key]) if run.get(key) is not None else "?"
    bits = [f"stop reason: {run['stop_reason']}", f"proven {_n('findings_proven')}, candidates {_n('findings_candidate')}"]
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
