# Contributing

## Set up

Linux, Python 3.12+ (mitmproxy 12 needs it). `gmpy2` may need the GMP / MPFR / MPC headers to build (Debian / Ubuntu:
`libgmp-dev libmpfr-dev libmpc-dev`).

```bash
git clone https://github.com/KaanUlusoytxt/Blackwall.git && cd Blackwall
python3 -m venv .venv
.venv/bin/pip install -e ".[dev,hunt]"       # what CI installs; or: -r requirements-dev.txt (adds the desktop window)
```

## Test

```bash
.venv/bin/python -m pytest -q -n 8 tests     # about 2 minutes; without -n 8 about 15
```

Wire tests start local HTTP/1.1 and TLS + HTTP/2 servers and check the exact bytes Blackwall sends. Where Chromium cannot create its sandbox (CI runners, containers), set
`BLACKWALL_CHROME_NO_SANDBOX=1`. Without the `hunt` extra (Claude Agent SDK) `tests/test_hunt_agent.py` is skipped.
The same command runs on every push and pull request on Python 3.12 and 3.13 (`.github/workflows/tests.yml`),
next to a lint job:

```bash
.venv/bin/ruff check blackwall tests          # pyflakes + syntax errors; settings in pyproject.toml
```

## Where things are

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) has the module map, the trust boundaries and where to add a route, an MCP tool, a scanner
check or a proof kind.

## What a change needs

- **A permanent test.** Every feature and every fix comes with a test in `tests/` that stays in the suite.
- **No weaker checks.** A change that loosens the scope, the strict scope for agents, the internal-address guard,
  the cage, the agent policy (budget, approvals, audit), password masking, proof rules or the local API protection
  is not accepted. `tests/test_agent_containment.py` must keep passing, and its assertions are not relaxed.
- **Docs that match the code.** If behaviour a user sees changes, update the README (or the file under `docs/`
  it points to) and add one line to the top, unreleased section of `CHANGELOG.md`. Write only what the code does.
- English for docs and commit messages; short commit subjects in the style of `git log`.

Security problems in Blackwall itself go through [SECURITY.md](SECURITY.md), not a public issue.
