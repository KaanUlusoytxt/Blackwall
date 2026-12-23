"""The agentpolicy package: its modules import each other in one direction, and it loads from every entry point.
(What tests may replace on the facade: ``test_module_boundaries.py``.)"""
import ast
import subprocess
import sys
from pathlib import Path

import pytest

from blackwall import agentpolicy

PKG = Path(agentpolicy.__file__).parent
MODULES = sorted(p.stem for p in PKG.glob("*.py") if p.stem != "__init__")
PREFIX = "blackwall.agentpolicy."


def _imports(source: str) -> dict[str, set[str]]:
    """{module of the package: names taken from it}, late imports included. Any other way to reach the package from
    inside it is refused: it would hide a cycle from this test."""
    out: dict[str, set[str]] = {}
    for n in ast.walk(ast.parse(source)):
        if isinstance(n, ast.Import):
            assert not [a.name for a in n.names if f"{a.name}.".startswith(PREFIX)], ast.unparse(n)
        elif isinstance(n, ast.ImportFrom):
            if (n.module or "").startswith(PREFIX):
                out.setdefault(n.module.removeprefix(PREFIX), set()).update(a.name for a in n.names)
            else:
                assert not n.level and not [a.name for a in n.names if f"{n.module}.{a.name}.".startswith(PREFIX)], \
                    ast.unparse(n)
    return out


def test_the_modules_import_each_other_in_one_direction():
    deps = {m: _imports((PKG / f"{m}.py").read_text("utf-8")) for m in MODULES}

    def walk(m: str, path: tuple) -> None:
        assert m not in path, " -> ".join((*path, m))
        for d in deps[m]:
            walk(d, (*path, m))
    for m in MODULES:
        walk(m, ())
    # set_job_lookup / set_job_canceller replace these: a copy in another module would keep the old function
    assert not [m for m in MODULES if {"_job_state", "_job_cancel"} & deps[m].get("runs", set())]


@pytest.mark.parametrize("line", ["from blackwall.agentpolicy import gate", "from blackwall import agentpolicy",
                                  "import blackwall.agentpolicy.gate", "from . import gate", "from .gate import handle"])
def test_other_ways_to_import_the_package_are_refused(line):
    with pytest.raises(AssertionError):
        _imports(f"def f():\n    {line}")


def test_the_package_loads_from_every_entry_point():
    """config, netguard and hostguard refer back to it: each process reaches it by another way. And the proxy, which
    loads it through config, must not load the web framework with it."""
    code = ("import importlib, sys\nimportlib.import_module(sys.argv[1])\nfrom blackwall import agentpolicy\n"
            "assert agentpolicy.handle\nassert sys.argv[1] != 'blackwall.agentpolicy' or 'fastapi' not in sys.modules")
    first = ["agentpolicy", "config", "netguard", "hostguard", "security", "session", "addon", "mcp_server", "web.app"]
    procs = [(m, subprocess.Popen([sys.executable, "-c", code, f"blackwall.{m}"], stderr=subprocess.PIPE, text=True))
             for m in first]
    failed = [(m, err) for m, p in procs for err in [p.communicate(timeout=60)[1]] if p.returncode]
    assert not failed, failed
