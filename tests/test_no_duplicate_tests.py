"""A test defined twice under the same name in one module (or class) silently replaces the first one: pytest
collects only the last, so the first never runs. ruff's F811 would catch it, but it is switched off for tests/
(shared fixtures imported from other test modules trip it), so this check stands in for it."""
from __future__ import annotations

import ast
import collections
from pathlib import Path

TESTS = Path(__file__).resolve().parent


def _duplicates(body, where):
    names = collections.Counter(n.name for n in body
                                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
    out = [f"{where}::{name} x{count}" for name, count in names.items() if count > 1]
    for n in body:
        if isinstance(n, ast.ClassDef):
            out += _duplicates(n.body, f"{where}::{n.name}")
    return out


def test_no_test_module_defines_the_same_name_twice():
    found = []
    for path in sorted(TESTS.rglob("*.py")):
        found += _duplicates(ast.parse(path.read_text(encoding="utf-8")).body, path.relative_to(TESTS).as_posix())
    assert not found, "defined twice, only the last one runs:\n" + "\n".join(found)
