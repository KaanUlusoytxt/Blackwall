"""Validation patterns are anchored with ``^...$`` and were applied with ``re.match``: ``$`` also matches before a
trailing newline, so ``"A\\n"`` passed as a session / project name, a method token, a job id in a policy route.
They use ``fullmatch`` now."""
from __future__ import annotations

import pytest

from blackwall import agentbrowser, agentpolicy, h1scope, netcfg, project, rawrequest, recon


def test_agent_browser_session_name():
    assert agentbrowser._check_name("A") == "A"
    with pytest.raises(agentbrowser.AgentBrowserError):
        agentbrowser._check_name("A\n")


def test_project_name():
    # the name is stripped before the check (a trailing newline never reached the file name); the pattern refuses it
    assert project._path("good\n").name == "good.bwproj"
    assert project.NAME_RE.fullmatch("good") and not project.NAME_RE.fullmatch("good\n")


def test_policy_routes_and_job_ids():
    assert agentpolicy.route("GET", "/api/flows") is not None
    assert agentpolicy.route("GET", "/api/flows\n") is None
    assert agentpolicy.route("GET", "/api/tools/job/abc") is not None
    assert agentpolicy.route("GET", "/api/tools/job/abc\n") is None


def test_raw_request_header_name_token():
    assert rawrequest._TOKEN.fullmatch("X-A") and not rawrequest._TOKEN.fullmatch("X-A\n")


def test_netcfg_patterns():
    # entries are stripped before the check (not reachable); the patterns themselves refuse a trailing newline
    assert netcfg._REVERSE.fullmatch("https://t.example@8081") and not netcfg._REVERSE.fullmatch("https://t.example@8081\n")
    assert netcfg.normalize_settings({"reverse": ["https://t.example@8081"]})["reverse"] == ["https://t.example@8081"]


def test_recon_and_h1scope_names():
    with pytest.raises(recon.ReconError):
        recon.clean_domain("exa mple.com")
    assert recon._NAME_RE.fullmatch("a.example.com") and not recon._NAME_RE.fullmatch("a.example.com\n")
    assert recon.DOMAIN_RE.fullmatch("example.com") and not recon.DOMAIN_RE.fullmatch("example.com\n")
    assert h1scope._HOST_RE.fullmatch("a.example") and not h1scope._HOST_RE.fullmatch("a.example\n")


def test_no_dollar_anchored_pattern_is_applied_with_match():
    """Repository-wide: a compiled ``...$`` pattern (no MULTILINE) is never used with ``.match(`` / ``.search(``
    for validation. Listed exceptions are heuristics on already-split text."""
    import ast
    import pathlib
    import re
    root = pathlib.Path(agentbrowser.__file__).parent
    bad = []
    for f in sorted(root.rglob("*.py")):
        tree = ast.parse(f.read_text())
        anchored = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                c = node.value
                if (isinstance(c.func, ast.Attribute) and c.func.attr == "compile" and c.args
                        and isinstance(c.args[0], ast.Constant) and isinstance(c.args[0].value, str)
                        and re.search(r"(?<!\\)\$\)*$", c.args[0].value) and "(?m)" not in c.args[0].value
                        and re.match(r"(\(\?\w+\))?\^", c.args[0].value)        # ^...$: a whole-value check
                        and not any("M" in ast.unparse(a) for a in c.args[1:])):
                    anchored |= {t.id for t in node.targets if isinstance(t, ast.Name)}
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("match", "search") and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in anchored):
                bad.append(f"{f.name}:{node.lineno} {node.func.value.id}.{node.func.attr}")
    assert bad == []
