"""``blackwall hunt URL``: an unattended agent run against ONE in-scope web target.

This is the launcher (outside the cage). It refuses to start unless the engine runs and the target's host
is already in the engine's strict scope (hunt never widens scope), mints a per-run agent token with the
hunt's own request/time budget (through ``blackwall cage``), creates the run directory and runs ``python -m blackwall.hunt_agent`` inside the cage
with a placeholder for the user's own ``ANTHROPIC_API_KEY`` (``--provider``: that provider's key): the key stays with the model gate in this process,
which takes this run's model (and the one Claude Code falls back to) only and a limited number of requests. Layout of a run::

    <run>/            launcher only (0700, never bound into the cage)
    <run>/run.json    the launcher's authoritative record
    <run>/model-gate.log   one line per model request (no content)
    <run>/work/       the cage's ONE writable directory: findings.json, report.md, transcript.jsonl, result.json

When the cage exits the launcher merges the agent's ``result.json`` (opened without following links,
size-capped, fields type-checked) into ``run.json`` and exits with the agent's exit code (0 done, 1 error, 2 budget, 3 max turns, 4 interrupted,
125 refused before the run started). See docs/plans/hunt.md.
"""
from __future__ import annotations

import argparse
import contextlib
import http.client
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

from blackwall import cage, cli, providers
from blackwall.hunt_agent import (DEFAULT_ATTEMPTS, DEFAULT_MAX_TURNS, DEFAULT_MAX_USD, DEFAULT_MODEL, DEV_SUBSCRIPTION_ENV,
                                   MAX_ATTEMPTS, Redactor, _login_tokens, resolve_attempts, validate_goal, validate_goal_pattern)

EXIT_REFUSED = cage.EXIT_REFUSED
AUTH_CHOICES = ("auto", "api-key")      # public surface: an API key. (see DEV_SUBSCRIPTION_ENV)
# DEV_SUBSCRIPTION_ENV (hunt_agent): maintainer-only switch for local testing; enables the unlisted `--auth subscription`
# path (the Claude Code login, held by the model gate). Not documented and not offered to users: third-party products may not offer claude.ai login.
CREDENTIALS_REL = ".claude/.credentials.json"   # the Claude Code login: the ONLY file of ~/.claude the cage gets
RESULT_MAX_BYTES = 1 << 20      # result.json comes from the caged agent: never read more than this
GOAL_RESULT_MAX_CHARS = 4000    # the agent's goal evidence / notes in run.json, capped (untrusted length)
DEFAULT_MAX_REQUESTS = 1500
DEFAULT_MAX_MINUTES = 60
DEADLINE_GRACE_S = 180          # on top of --max-minutes: the agent stops by itself then and writes its report
# After Ctrl+C, TERM or the deadline, before the cage is killed: the SDK gives the CLI 5 s to end when a model request
# is open, then the agent fetches the findings (at most 15 s) and writes its report.
KILL_GRACE_S = 25.0
AGENT_MODULE = "blackwall.hunt_agent"
# Model requests of a run, at most: one per turn, plus what the CLI repeats when the API is busy and its side jobs
# (a summary of a long conversation). It bounds what other code in the cage can spend; --max-usd is the CLI's own limit.
GATE_REQUESTS_PER_TURN, GATE_REQUESTS_EXTRA = 4, 100
GATE_MAX_BYTES = 4 * 1024 ** 3      # and so much model input in all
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
    p.add_argument("--provider", choices=("anthropic", *providers.PROVIDERS), default="anthropic",
                   help="who serves the model (default anthropic). Another one needs --model and its own key: "
                        + ", ".join(f"{p.name}: {p.key_env}, models {' / '.join(p.prices)}" for p in providers.PROVIDERS.values()))
    p.add_argument("--max-turns", type=_positive, default=DEFAULT_MAX_TURNS, metavar="N",
                   help=f"agent turns before it is stopped (default {DEFAULT_MAX_TURNS})")
    p.add_argument("--max-requests", type=_positive, default=DEFAULT_MAX_REQUESTS, metavar="N",
                   help=f"request budget of this run's token (default {DEFAULT_MAX_REQUESTS}; never above the policy's)")
    p.add_argument("--max-minutes", type=_positive_minutes, default=DEFAULT_MAX_MINUTES, metavar="N",
                   help=f"wall-clock budget in minutes (default {DEFAULT_MAX_MINUTES}; never above the policy's); "
                        "also the agent's own timeout")
    p.add_argument("--auth", type=_auth_choice, default="auto", metavar="{auto,api-key}",
                   help="model credentials (default auto): your own ANTHROPIC_API_KEY, or the key of --provider")
    p.add_argument("--max-usd", type=_positive_float, default=None, metavar="USD",
                   help=f"model cost ceiling (default {DEFAULT_MAX_USD}); with --provider it is held against an estimate, and "
                        "refused for a model without a known price")
    p.add_argument("--out", metavar="DIR",
                   help="run directory; must not exist yet or be empty (default ~/blackwall-hunts/<time>-<host>-<id>/)")
    p.add_argument("--engine", help=f"engine API URL (default env BLACKWALL_URL or {cage.DEFAULT_ENGINE})")
    p.add_argument("--proxy-port", type=int, default=cli._env_int("PROXY_PORT", 8080),
                   help="Blackwall's proxy port (default 8080, env PROXY_PORT)")
    p.add_argument("--agent-proxy-port", type=int, default=None, metavar="N",
                   help="agent listener port (default: proxy port + 1, env AGENT_PROXY_PORT)")
    p.add_argument("--db", metavar="PATH", help="SQLite database path (selects the data dir and token)")
    p.add_argument("--goal", metavar="TEXT", help="an objective for the run, given to the agent as a trusted "
                   "instruction: the agent is pushed to reach it and the engine verifies the proof. Without "
                   "--goal the run behaves exactly as before. The goal never widens scope, budget or approvals.")
    p.add_argument("--goal-pattern", dest="goal_pattern", metavar="REGEX",
                   help="a regex the engine must match in the agent's goal evidence before the goal counts as "
                        "reached (optional; needs --goal)")
    p.add_argument("--attempts", type=int, default=None, metavar="N",
                   help=f"with --goal: when the agent ends without reaching it and enough of the budget is left, start again "
                        f"in a new conversation, up to N attempts in all (1 to {MAX_ATTEMPTS}, default {DEFAULT_ATTEMPTS}). "
                        "All limits are for the attempts together.")
    p.add_argument("--session", action="append", metavar="NAME=FLOW",
                   help="an account the agent may use, logged in by you: a short name and the number of a request in History that "
                        "you made with it (a GET of a page only a logged-in user gets). Give it up to three times: two users, and a third one "
                        "to prove that one reads the other's data. The agent "
                        "gets the name and the number, never the cookie. Use test accounts only.")
    return p


def agent_command(url: str, model: str, max_turns: int, out: Path, max_usd: float | None = DEFAULT_MAX_USD,
                  max_minutes: float = DEFAULT_MAX_MINUTES, auth: str = "api-key",
                  goal: str | None = None, goal_pattern: str | None = None,
                  attempts: int = DEFAULT_ATTEMPTS, provider: str = "", sessions: list[dict] | None = None) -> list[str]:
    """The command run inside the cage (the interface part 2, ``hunt_agent``, implements). ``out`` is the
    agent's writable work directory."""
    cmd = [sys.executable, "-m", AGENT_MODULE, "--target", url, "--model", model,
           "--max-turns", str(max_turns), *(["--max-usd", str(max_usd)] if max_usd is not None else []),
           "--max-minutes", str(max_minutes), "--auth", auth, "--out", str(out)]
    if provider:
        cmd += ["--provider", provider]
    if goal:
        cmd.append(f"--goal={goal}")               # (as one word: the text may begin with "-")
        cmd += ["--attempts", str(attempts)]
    if goal_pattern:
        cmd.append(f"--goal-pattern={goal_pattern}")
    for s in sessions or ():
        cmd.append(f"--session={s['name']}={s['flow_id']}")
    return cmd


def check_target(url: str, scope: dict) -> str:
    """The URL's host if hunt may attack it, else CageError. Needs a strict scope the host is in."""
    try:
        u = urllib.parse.urlparse(url)
        scheme, host = u.scheme, (u.hostname or "").lower()
    except ValueError:
        scheme = host = ""
    if scheme not in ("http", "https") or not host:
        raise cage.CageError(f"not an http(s) URL: {url}")
    try:
        port = u.port
    except ValueError:                  # not a number, or above 65535
        port = 0
    if port == 0:
        raise cage.CageError(f"the port is not one that can be requested: {url}")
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
                "agent instead, see docs/agent-safety.md: run your own agent in the cage with `blackwall cage -- claude` "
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


def resolve_provider(name: str, model: str, auth: str = "auto", max_usd: float | None = None,
                     environ: Any = None) -> providers.Provider | None:
    """The provider of ``--provider`` (None: Anthropic), or CageError for what cannot run there: a Claude model, a missing
    key, a cost limit without a price."""
    prov = providers.PROVIDERS.get(name)
    if prov is None:
        return None
    if problem := providers.model_problem(model):
        raise cage.CageError(f"--provider {name} needs --model with the full name of one of its models "
                             f"({', '.join(prov.prices)}): {problem}")
    name_sent = providers.bare_model(model)
    if other := next((m for m in prov.prices if m.lower() == name_sent.lower() and m != name_sent), ""):
        raise cage.CageError(f"--model {model}: the name is {other}")
    if auth not in ("auto", "api-key"):
        raise cage.CageError(f"--provider {name} takes an API key only")
    if not ((os.environ if environ is None else environ).get(prov.key_env) or "").strip():
        raise cage.CageError(f"{prov.key_env} is not set: --provider {name} runs on your own key for it, and takes no other")
    if max_usd is not None and not prov.price(model):
        raise cage.CageError(f"--max-usd: no price is known for {model}, so the cost cannot be limited. Leave the option out "
                             "(--max-turns, --max-minutes and the gate's request limit still hold), or use one of "
                             f"{', '.join(prov.prices)}")
    return prov


def gate_model(model: str) -> str | None:
    """The model name the gate is pinned to. ``[1m]`` is the CLI's own suffix and is not sent. An alias (``sonnet``)
    is resolved by the CLI, so there is nothing to pin: None."""
    name = providers.bare_model(model)
    return name if name.startswith("claude-") else None


# Where the CLI goes on by itself when the API declines a request for safety reasons (common in security work). The gate
# takes that model too. A model that is not listed here has no such step, or not one we know: then it is turned off, and
# the run ends with the reason. tests/test_cage_model.py checks this against the bundled CLI.
REFUSAL_FALLBACK = {**dict.fromkeys(("claude-fable-5-2", "claude-fable-5", "claude-opus-5-6", "claude-opus-5-5",
                                     "claude-opus-5"), "claude-opus-4-8"), "claude-sonnet-5-5": "claude-sonnet-5"}


def _warn_login_expiry(minutes: float) -> None:
    """The login is not renewed from inside the cage, nor by the gate: it only reads the file again. Warn when the
    access token will not last the run."""
    try:
        exp = json.loads(credentials_path().read_text())["claudeAiOauth"]["expiresAt"] / 1000
    except (OSError, ValueError, KeyError, TypeError):
        return
    if isinstance(exp, (int, float)) and exp < time.time() + minutes * 60:
        print("blackwall hunt: warning: your Claude Code access token expires before this run's time budget "
              "ends, and nothing in the cage can renew it. Run `claude` outside the cage before or during the "
              "run (the renewed login is picked up), or shorten --max-minutes.", file=sys.stderr)


def _note_approvals(engine: str, token: str) -> None:
    """Nobody may be there to approve: say before the run what will wait. (A note only: no answer, no note.)"""
    try:
        approval = cage._engine_call(engine, "GET", "/api/agent/policy", token)["approval"]
        mode, race, raw = approval["unsafe_methods"], approval.get("race"), approval.get("raw")
        rules = [what for key, what in (("password_guess", "many different passwords or codes at one login"),
                                        ("internal_address", "requests that point the target at an internal address"),
                                        ("account_change", "requests that log its session out or change the password or e-mail address of its account"))
                 if approval.get(key) == "ask"]
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
        return
    if mode == "ask":
        print("blackwall hunt: note: requests that change data (DELETE / PUT / PATCH, state-change proofs) or have an "
              "unusual form (Transfer-Encoding, two Host lines, a hand-set Content-Length) wait for your approval on the Agent and approvals screen. For a run without you, set DELETE / PUT / PATCH "
              "to Allow there first.", file=sys.stderr)
    if race == "ask":
        print("blackwall hunt: note: races (several requests at the same moment) wait for your approval there too.",
              file=sys.stderr)
    if raw == "ask":
        print("blackwall hunt: note: raw sends (send_raw, request smuggling tests) wait for your approval there too. On a "
              "site with other users they can disturb those users' requests.", file=sys.stderr)
    if rules:
        print(f"blackwall hunt: note: {' and '.join(rules)} wait for your approval there too.", file=sys.stderr)


def _git_commit() -> str | None:
    git = cage.system_tool("git")       # (not one that an earlier command left in a directory of PATH)
    if not git:
        return None
    try:
        r = subprocess.run([git, "-C", str(Path(__file__).resolve().parent), "rev-parse", "HEAD"],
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
        if Path(out).expanduser().is_symlink():
            raise cage.CageError(f"--out {out} is a symlink; give a real directory")
        places = cage._earlier_workdirs()
        d = Path(cage._vetted("--out", out, places))
        if any(cage._within(str(d), t) for t in places):    # (run.json is written there when the hunt ends)
            raise cage.CageError(f"--out {d} lies in {cage._place(str(d), places)}. The command could put another "
                                 "directory in its place while the hunt runs: give one outside of it.")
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
        # (a lone surrogate, which the caged side can put into any text, is written as its \udXXX escape)
        with os.fdopen(fd, "w", encoding="utf-8", errors="backslashreplace") as f:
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
        json.dumps(raw, indent=2)         # nested too deep to be written into run.json again: unusable
    except (OSError, ValueError, RecursionError):
        return None
    finally:
        os.close(fd)
    if not isinstance(raw, dict):
        return None
    out: dict[str, Any] = {}
    sr = raw.get("stop_reason")
    out["stop_reason"] = sr if sr in STOP_REASONS else "error"
    for key, typ in (("turns", int), ("continuations", int), ("findings", int), ("findings_proven", int), ("findings_candidate", int)):
        v = raw.get(key)
        out[key] = v if isinstance(v, typ) and not isinstance(v, bool) else None
    for key in ("cost_usd", "duration_s"):
        v = raw.get(key)
        try:
            out[key] = float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
        except OverflowError:
            out[key] = None
    for key in ("cost_incomplete", "target_down"):
        if raw.get(key) is True:
            out[key] = True
    out["usage"] = raw.get("usage") if isinstance(raw.get("usage"), dict) else {}
    err = raw.get("error")
    out["error"] = str(err)[:2000] if err else None
    # (the outcome of a goal comes from the engine, see _goal_outcome; these are the agent's own words)
    for key in ("goal_attempts", "goal_claim", "goal_claim_method") if raw.get("goal") is not None else ():
        v = raw.get(key)
        out[key] = v[:GOAL_RESULT_MAX_CHARS] if isinstance(v, str) else None
    if raw.get("goal") is not None:
        rows = raw.get("attempt_log") if isinstance(raw.get("attempt_log"), list) else []
        out["attempt_log"] = [_attempt_row(i, e) for i, e in enumerate(rows[:MAX_ATTEMPTS], 1) if isinstance(e, dict)]
        out["attempts"] = len(out["attempt_log"]) or None
        v = raw.get("no_new_attempt")
        out["no_new_attempt"] = v[:500] if isinstance(v, str) else None
    return out


def _attempt_row(n: int, e: dict) -> dict:
    """One attempt from the agent's result.json. Whether it reached the goal is not taken from there (``finish``)."""
    def num(key: str, *types: type) -> Any:
        v = e.get(key)
        return v if isinstance(v, types) and not isinstance(v, bool) and abs(v) < 1e12 else None
    return {"attempt": n, "stop_reason": e.get("stop_reason") if e.get("stop_reason") in STOP_REASONS else "error",
            "turns": num("turns", int), "continuations": num("continuations", int), "cost_usd": num("cost_usd", int, float),
            "duration_s": num("duration_s", int, float), "goal_reached": False,
            "note": str(e["note"])[:500] if e.get("note") else None}


def _redactor() -> Redactor:
    from blackwall import security
    env = [os.environ.get(k, "") for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN",
                                           *(p.key_env for p in providers.PROVIDERS.values()))]
    return Redactor([*env, security.read_token_file() or "", *_login_tokens()])


def _goal_outcome(status: dict, said: dict) -> dict:
    """run.json's goal fields. Reached or not, the evidence and an accepted claim are what the ENGINE holds for the
    run's token (``agentpolicy.goals``), never the agent's result.json (``said``): that gives only what it tried and a
    claim the engine never saw."""
    g, red = status.get("goal"), _redactor()
    known = isinstance(g, dict)
    g = g if known else {}
    reached = g.get("reached") is True
    claim = g.get("claim") if isinstance(g.get("claim"), dict) else None
    if claim is None and not reached and said.get("goal_claim"):
        claim = {"text": said["goal_claim"], "kind": "unconfirmed", "flow_ids": None}

    def text(v) -> str | None:
        return red.prose(v)[:GOAL_RESULT_MAX_CHARS] if isinstance(v, str) else None
    return {"goal_reached": reached, "goal_verified": reached,
            "goal_evidence_flow_id": g.get("flow_id") if reached else None,
            "goal_evidence": text(g.get("text")) if reached else None,
            "goal_note": text(g.get("note")) if known else "the engine's verdict could not be read",
            "goal_attempts": text(said.get("goal_attempts")),
            "goal_claim": text(claim["text"]) if claim else None, "goal_claim_kind": claim["kind"] if claim else None,
            "goal_claim_flow_ids": claim["flow_ids"] if claim else None,
            "goal_claim_method": text(said.get("goal_claim_method")) if claim else None,
            "refused_names": status.get("refused_names")}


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
                         "blocked": status.get("blocked"), "rules": status.get("rules")}
    if run.get("goal"):
        run.update(_goal_outcome(status if isinstance(status, dict) else {}, res or {}))
        if run["goal_reached"] and run.get("attempt_log"):
            run["attempt_log"][-1]["goal_reached"] = True       # (a reached goal ends the run)
    else:
        for key in ("attempts", "attempt_log", "no_new_attempt"):
            run.pop(key, None)
    if run.get("sessions") and isinstance(status, dict) and status.get("accounts"):
        run["sessions"] = status["accounts"]        # [{name, flow_id, state, at}]: the engine's word, not the agent's
    if isinstance(status, dict) and status.get("model_gate"):
        run["model_gate"] = status["model_gate"]
        other = {m: n for m, n in (status["model_gate"].get("models") or {}).items() if m != gate_model(run["model"])}
        if other and run.get("provider") not in providers.PROVIDERS:               # (not what was asked for: a result must not be put down to the wrong model)
            run["fallback_requests"] = other
    if run.get("provider") in providers.PROVIDERS:
        # what the gate counted, outside the cage: neither the agent's number nor the CLI's, which knows Claude's prices only
        usage = (run.get("model_gate") or {}).get("usage") or {}
        run["cost_usd"] = usage.get("cost_usd")
        run["cost_kind"] = "estimate" if run["cost_usd"] is not None else "unknown"
        run.pop("cost_incomplete", None)
    _write_json(run_dir / "run.json", run)
    return run


def _exit_code(run: dict, rc: int) -> int:
    if run.get("stop_reason") == "interrupted":
        return 4
    if rc == 0 and run.get("stop_reason") != "done":
        return 1                      # a clean exit that did not report "done" is not a success
    return rc if 0 <= rc < 256 else (4 if run.get("stop_reason") == "interrupted" else 1)


def _resolve_goal(args: argparse.Namespace) -> tuple[str | None, str | None]:
    """The validated (goal, goal_pattern). CageError (clean refusal, exit 125) when either is malformed, so a bad
    goal or pattern never starts the cage. ``--goal-pattern`` without ``--goal`` is refused."""
    goal = getattr(args, "goal", None)
    pattern = getattr(args, "goal_pattern", None)
    if pattern is not None and goal is None:
        raise cage.CageError("--goal-pattern needs --goal")
    if goal is None:
        return None, None
    try:
        goal = validate_goal(goal)
    except ValueError as exc:
        raise cage.CageError(f"--goal: {exc}")
    if pattern is not None:
        try:
            pattern = validate_goal_pattern(pattern)
        except ValueError as exc:
            raise cage.CageError(f"--goal-pattern: {exc}")
    return goal, pattern


def _resolve_sessions(args: argparse.Namespace) -> list[dict]:
    """``--session NAME=FLOW`` as [{name, flow_id}], or CageError. What the requests are worth is for the engine to check
    (``hunt_login.bind``). A wrong value is not repeated: it could be a pasted cookie."""
    from blackwall.agentpolicy.accounts import MAX_ACCOUNTS, NAME
    out: list[dict] = []
    for text in args.session or ():
        name, _, flow = text.partition("=")
        if not NAME.fullmatch(name) or not re.fullmatch(r"[1-9][0-9]{0,17}", flow):
            raise cage.CageError("--session needs NAME=FLOW: a name of up to 20 letters, digits, - or _ and the number of a request "
                                 "in History, such as A=1234")
        if any(s["name"] == name or s["flow_id"] == int(flow) for s in out):
            raise cage.CageError("--session: two accounts need two names and two requests")
        out.append({"name": name, "flow_id": int(flow)})
    if len(out) > MAX_ACCOUNTS:
        raise cage.CageError(f"--session: at most {MAX_ACCOUNTS} accounts")
    return out


def run_hunt(args: argparse.Namespace) -> int:
    from blackwall import __version__, security

    prov = resolve_provider(args.provider, args.model, args.auth, args.max_usd)
    auth = "api-key" if prov else resolve_auth(args.auth)
    price = prov.price(args.model) if prov else None
    max_usd = args.max_usd if args.max_usd is not None or prov and not price else DEFAULT_MAX_USD
    engine = args.engine or os.environ.get("BLACKWALL_URL") or cage.DEFAULT_ENGINE
    scope = cage.engine_scope(engine, security.read_token_file())
    host = check_target(args.url, scope)
    goal, goal_pattern = _resolve_goal(args)
    try:
        attempts = resolve_attempts(args.attempts, goal)
    except ValueError as exc:
        raise cage.CageError(str(exc))
    sessions = _resolve_sessions(args)
    _note_approvals(engine, security.read_token_file())

    run_dir = make_run_dir(args.out, host)
    work_dir = run_dir / "work"
    limits = {"max_turns": args.max_turns, "max_requests": args.max_requests, "max_minutes": args.max_minutes,
              "max_usd": max_usd} | ({"attempts": attempts} if goal else {})
    run: dict[str, Any] = {
        "target": args.url, "host": host, "provider": args.provider, "model": args.model, "auth": auth, "limits": limits, "work_dir": str(work_dir),
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "blackwall_version": __version__,
        "git_commit": _git_commit(), "engine": None, "stop_reason": None,
    }
    if price:
        run["prices"] = {"usd_per_million_tokens": vars(price), "as_of": prov.prices_as_of}
    if goal:
        red = _redactor()
        run |= {"goal": red.prose(goal), "goal_pattern": red.prose(goal_pattern) if goal_pattern else None}
    if sessions:
        run["sessions"] = sessions
    _write_json(run_dir / "run.json", run)

    # No --ro of the repo root: in a checkout that is also the data dir. The package and the venv are bound by
    # the cage itself; PYTHONPATH lets the caged python find `blackwall` through the bound package directory.
    cage_args = cage.build_parser().parse_args([
        "--engine", engine, "--proxy-port", str(args.proxy_port),
        *(["--agent-proxy-port", str(args.agent_proxy_port)] if args.agent_proxy_port else []),
        "--workdir", str(work_dir), "--clean-env", "--env-keep", "PYTHONPATH",
        *([] if prov            # (its key goes to the gate alone: cage_model.provider_env)
          else ["--env-keep", "ANTHROPIC_API_KEY"] if auth == "api-key"
          # (dev) a long-lived `claude setup-token` token needs no refresh; else the login file only
          else ["--env-keep", "CLAUDE_CODE_OAUTH_TOKEN"] if os.environ.get("CLAUDE_CODE_OAUTH_TOKEN")
          else ["--home-from", str(Path.home()), "--home-keep", CREDENTIALS_REL]),
        *(a for k in CLI_ENV for a in ("--env-keep", k)),
        *(["--env-keep", DEV_SUBSCRIPTION_ENV] if auth == "subscription" else []),
        "--label", f"hunt-{host}-{time.strftime('%Y%m%d-%H%M%S')}",
        "--max-requests", str(args.max_requests), "--max-minutes", str(args.max_minutes),
        "--", *agent_command(args.url, args.model, args.max_turns, work_dir, max_usd, args.max_minutes, auth,
                             goal, goal_pattern, attempts, prov.name if prov else "", sessions)])
    if cage_args.cmd[:1] == ["--"]:          # (cage.main strips it after parsing; launch() expects it gone)
        cage_args.cmd = cage_args.cmd[1:]
    cage_args.deadline_s = args.max_minutes * 60 + DEADLINE_GRACE_S     # an agent that hangs cannot stop itself
    cage_args.kill_grace_s = KILL_GRACE_S
    cage_args.gate_model = providers.bare_model(args.model) if prov else gate_model(args.model)
    cage_args.gate_provider = prov
    cage_args.gate_max_usd = max_usd if prov else None      # (Anthropic: the CLI's own limit)
    cage_args.gate_fallback = REFUSAL_FALLBACK.get(cage_args.gate_model or "")
    cage_args.gate_max_requests = args.max_turns * GATE_REQUESTS_PER_TURN + GATE_REQUESTS_EXTRA
    cage_args.gate_max_bytes = GATE_MAX_BYTES
    cage_args.goal_spec = {"target": args.url, "pattern": goal_pattern} if goal else None
    cage_args.session_spec = {"target": args.url, "accounts": sessions}     # (an empty list too: then it uses no session of the user's)
    cage_args.gate_log = str(run_dir / "model-gate.log")
    if cage_args.gate_model is None:
        print(f"blackwall hunt: {args.model} is an alias: the model gate cannot hold the run to one model "
              "(give the full name for that)", file=sys.stderr)

    if prov:
        print(f"blackwall hunt: warning: everything the agent reads goes to {prov.name} ({prov.host}): the target's answers, "
              "and sessions and personal data in them", file=sys.stderr)
        if not price:
            print(f"blackwall hunt: warning: no price is known for {args.model}: this run has no cost limit", file=sys.stderr)

    if sessions:
        print(f"blackwall hunt: warning: the agent acts as {' and '.join(s['name'] for s in sessions)} and can change or delete what "
              "these accounts can: use test accounts only. The pages it reads, with the personal data in them, go to the model.",
              file=sys.stderr)

    if auth == "subscription" and not os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
        _warn_login_expiry(args.max_minutes)
    status: dict = {}
    signalled: list[int] = []
    rc, interrupted, error, ran = 1, False, None, True
    # (HUP: a closed terminal must not end this launcher before run.json is written; ``nohup`` stays as it is)
    old = {s: signal.signal(s, _raise_interrupted) for s in (signal.SIGTERM, signal.SIGHUP)
           if signal.getsignal(s) is not signal.SIG_IGN or s == signal.SIGTERM}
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
        for s, h in old.items():
            signal.signal(s, h)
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
    if run.get("goal"):
        bits.append("goal reached (engine-verified)" if run.get("goal_reached")
                    else "goal claimed by the agent, not confirmed" if run.get("goal_claim") else "goal not reached")
        if (run.get("attempts") or 1) > 1:
            bits.append(f"attempts: {run['attempts']}")
    if eng.get("requests_used") is not None:
        bits.append(f"requests: {eng['requests_used']}")
    if run.get("cost_usd") is not None:
        bits.append(f"cost: ${run['cost_usd']:.2f}" + (" (estimate)" if run.get("cost_kind") == "estimate" else ""))
    elif run.get("cost_kind") == "unknown":
        bits.append("cost: unknown")
    bits.append(f"model: {run['model']} ({run['provider']})")
    print("blackwall hunt: " + ", ".join(bits), file=sys.stderr)
    for name, n in (run.get("fallback_requests") or {}).items():
        print(f"blackwall hunt: note: {n} model requests went to {name}: the API declined a request on {run['model']} "
              "and Claude Code went on with that model", file=sys.stderr)
    held = [f"{rule} ({', '.join(f'{n} {how}' for how, n in got.items() if n and how != 'allowed')})"
            for rule, got in (eng.get("rules") or {}).items() if got.get("asked") or got.get("refused")]
    if held:
        print(f"blackwall hunt: the agent policy held back: {', '.join(held)}", file=sys.stderr)
    names = run.get("refused_names") or []
    if names:
        print("blackwall hunt: the scope refused " + ", ".join(f"{r['name']} ({r['calls']}x)" for r in names[:5])
              + ": you can allow a name there, if you may test it (see report.md)", file=sys.stderr)
    if run.get("error"):
        print(f"blackwall hunt: {run['error']}", file=sys.stderr)
    for s in run.get("sessions") or ():
        if s.get("state") == "logged out":
            print(f"blackwall hunt: account {s['name']} was logged out at {s['at']}: what needs its login was not tested after that. "
                  "Log in again and choose a new request for the next run", file=sys.stderr)
    if run.get("target_down"):
        print("blackwall hunt: the target gave no answer at the end of the run: check that it is up", file=sys.stderr)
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
