"""Guards for the module boundaries: what must stay wired together when a big module is split into parts.

* Every endpoint an agent can call with a body has its request model in ``web.app.AGENT_MODELS``. A missing entry
  is silent otherwise: ``agentpolicy._read_model`` then takes the unvalidated body.
* The MCP tools are registered under fixed names, in a fixed order.
* Tests do not patch a facade. ``blackwall.agentpolicy``, ``blackwall.proof``, ``blackwall.web.app`` and
  ``blackwall.mcp_server`` only re-export names that live in other modules; replacing such a name on the facade
  changes nothing in the code under test, and the test stays green while it tests nothing. Patch the module that
  uses the name instead.
"""
from __future__ import annotations

import ast
import asyncio
import functools
import importlib
import re
import types
import typing
from pathlib import Path
from typing import NamedTuple, Optional

import pytest
from fastapi import routing
from starlette.routing import compile_path

from blackwall import agentpolicy, mcp_server
from blackwall.web import app as webapp

TESTS = Path(__file__).resolve().parent


# -- agent endpoints and their request models ------------------------------------------
# FindingIn is validated inside the endpoint, which takes a plain dict: an invalid finding gets the endpoint's own
# 400 text. The policy still validates with FindingIn, so the entry exists but is not the endpoint's body type.
OWN_VALIDATION = {"record_finding"}


def _app_routes():
    """(method, path template, APIRoute) of every endpoint, included routers too, in matching order."""
    contexts = getattr(routing, "iter_route_contexts", None)        # older FastAPI copies the routes into the app
    for r in contexts(webapp.app.routes) if contexts else webapp.app.routes:
        api_route = getattr(r, "original_route", r)
        if isinstance(api_route, routing.APIRoute):
            for method in sorted(r.methods):
                yield method, r.path, api_route


def _model(annotation):
    """The model of a body parameter; an optional body (``RetestIn | None``) counts as its model."""
    args = [a for a in typing.get_args(annotation) if a is not type(None)]
    return args[0] if len(args) == 1 and type(None) in typing.get_args(annotation) else annotation


def _agent_bodies() -> dict[str, list[tuple[str, list]]]:
    """tool -> [(endpoint, types of its body parameters)] for the agent-callable endpoints that take a body."""
    out: dict[str, list[tuple[str, list]]] = {}
    for method, path, api_route in _app_routes():
        allowed = agentpolicy.route(method, re.sub(r"\{[^}]*\}", "1", path))
        body = [_model(p.field_info.annotation) for p in api_route.dependant.body_params]
        if allowed and body:
            out.setdefault(allowed[0], []).append((f"{method} {path}", body))
    return out


def test_every_agent_endpoint_with_a_body_has_its_model():
    bodies = _agent_bodies()
    assert set(bodies) - set(webapp.AGENT_MODELS) == set(), "agent-callable, but the policy does not validate the body"
    assert set(webapp.AGENT_MODELS) - set(bodies) == set(), "a model for a tool without an endpoint that takes a body"


def test_agent_models_are_the_endpoints_own_models():
    wrong = [f"{tool}: {where} takes {body}, AGENT_MODELS has {webapp.AGENT_MODELS.get(tool)}"
             for tool, found in _agent_bodies().items() if tool not in OWN_VALIDATION
             for where, body in found if len(body) != 1 or body[0] is not webapp.AGENT_MODELS.get(tool)]
    assert not wrong, "\n".join(wrong)


def _sample_paths(pattern: str) -> list[str]:
    """Concrete paths for an ``agentpolicy._ROUTES`` pattern, one per alternative of its ``(a|b)`` group."""
    path = pattern.removeprefix("^").removesuffix("$").replace(r"[\w-]+", "1").replace(r"\d+", "1")
    group = re.search(r"\(([\w|]+)\)", path)
    paths = [path.replace(group[0], verb) for verb in group[1].split("|")] if group else [path]
    assert all(re.fullmatch(r"[\w/-]+", p) and re.fullmatch(pattern, p) for p in paths), pattern
    return paths


def test_every_policy_route_is_a_real_route():
    real = [(method, compile_path(path)[0]) for method, path, _ in _app_routes()]
    missing = [f"{method} {path}" for method, rx, _, _ in agentpolicy._ROUTES for path in _sample_paths(rx.pattern)
               if not any(m == method and r.match(path) for m, r in real)]
    assert not missing, "agents may call these, but the app has no such endpoint:\n" + "\n".join(missing)


# -- the web app's route modules ---------------------------------------------------------
WEB = Path(webapp.__file__).parent
ROUTE_MODULES = sorted(p.stem for p in WEB.glob("*_routes.py"))


@pytest.mark.parametrize("name", ROUTE_MODULES)
def test_every_router_is_part_of_the_app(name):
    router = importlib.import_module(f"blackwall.web.{name}").router
    served = {route.endpoint for _, _, route in _app_routes()}
    assert router.routes and {r.endpoint for r in router.routes} <= served, f"{name}.router is not included in the app"


@pytest.mark.parametrize("name", ["common", *ROUTE_MODULES])
def test_no_route_module_imports_the_app_at_import_time(name):
    tree = ast.parse((WEB / f"{name}.py").read_text(encoding="utf-8"))
    top = [f"{n.module}.{a.name}" if isinstance(n, ast.ImportFrom) else a.name
           for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names]
    assert not [t for t in top if f"{t}.".startswith("blackwall.web.app.")], "the app imports this module: a cycle"


@pytest.mark.parametrize("name, home", [("INTRUDER_JOBS", "intruder_routes"), ("TARGET_JOBS", "target_routes"),
                                        ("TOOL_JOBS", "tool_routes"), ("OAST_STATE", "oast_routes")])
def test_the_app_shares_the_state_of_its_route_modules(name, home):
    """The job hooks of the agent policy and the proofs read these through ``web.app``: a copy would hide jobs from
    the budget and from the cancel of a revoked token."""
    assert getattr(webapp, name) is getattr(importlib.import_module(f"blackwall.web.{home}"), name)


# -- MCP tools -------------------------------------------------------------------------
MCP_TOOLS = [
    "get_agent_status", "get_history", "get_flow", "get_ws_messages", "get_coverage",
    "send_request", "run_intruder", "run_race", "send_raw", "run_authz", "get_authz_job",
    "decode", "jwt_decode", "jwt_sign", "serialized_read", "serialized_build", "exploit_server", "check_oast",
    "record_finding", "list_findings", "verify_finding", "retest_finding",
    "browser_open", "browser_nav", "browser_eval", "browser_click", "browser_type", "browser_key",
    "browser_screenshot", "browser_text", "browser_list", "browser_close", "browser_forget", "browse_page",
    "find_subdomains", "probe_hosts", "get_probe_job",
    "get_sitemap", "crawl", "discover_content", "get_target_job", "cancel_target_job",
]


def test_mcp_tools_and_their_order():
    assert len(MCP_TOOLS) == 42
    assert [t.name for t in asyncio.run(mcp_server.mcp.list_tools())] == MCP_TOOLS


TOOL_MODULES = sorted(p.stem for p in (Path(mcp_server.__file__).parent / "mcp_tools").glob("*.py"))


@pytest.mark.parametrize("name", TOOL_MODULES)
def test_tool_modules_see_the_replaced_names_and_not_the_server(name):
    """The names tests replace are reached through their module, never copied by a from-import: a copy would keep the
    real engine client. And no part imports the facade, which ``python -m`` would then load a second time."""
    tree = ast.parse((Path(mcp_server.__file__).parent / "mcp_tools" / f"{name}.py").read_text(encoding="utf-8"))
    imported = [f"{n.module}.{a.name}" if isinstance(n, ast.ImportFrom) else a.name
                for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names]
    assert not [i for i in imported if f"{i}.".startswith("blackwall.mcp_server.")]
    assert not [i for i in imported if i.rpartition(".")[2] in {*FACADES["blackwall.mcp_server"].gone, "*"}]


def test_the_mcp_server_shares_the_tool_registry_and_the_run_id():
    from blackwall.mcp_tools import app, engine
    assert mcp_server.mcp is app.mcp and mcp_server.RUN_ID is engine.RUN_ID


# -- patches aimed at a facade ---------------------------------------------------------
class Rule(NamedTuple):
    """What tests may do to a facade.

    ``rebind``: names that may be replaced on the facade: it defines and uses them itself.
    ``through``: names that code outside the package reads on the facade when it runs (``agentpolicy.charge_extra()``):
    replacing one there reaches those callers, and only them.
    ``mutate``: containers that may be changed in place (the facade exports the very object the parts use).
    ``gone``: names the facade must not export, so that an old patch or read fails with AttributeError."""
    rebind: frozenset[str] = frozenset()
    mutate: frozenset[str] = frozenset()
    gone: frozenset[str] = frozenset()
    through: frozenset[str] = frozenset()


FACADES = {
    "blackwall.agentpolicy": Rule(
        mutate=frozenset({"_approvals", "DEFAULT_POLICY"}),
        gone=frozenset({"_job_state", "_job_cancel"}),
        # _plan_intruder has a reader inside as well (describing): a test that means both replaces both
        through=frozenset({"charge_extra", "refund_unsent", "audit_extra", "audit_host", "charge_verification",
                           "_plan_intruder"})),
    "blackwall.proof": Rule(
        mutate=frozenset({"_RUN"}),                                                 # it defines nothing itself: no rebind
        gone=frozenset({"_rng", "_engine_send", "_engine_slots"})),
    "blackwall.web.app": Rule(
        rebind=frozenset({"_plain_batch", "_passive_batch"}),                       # the passive loop stays in app.py
        mutate=frozenset({"INTRUDER_JOBS", "TARGET_JOBS", "TOOL_JOBS", "OAST_STATE"}),
        gone=frozenset({"_proxy_listening", "_SCAN_CHUNK_ROWS", "_SCAN_MAX_ROWS", "_intruder_flush",
                        "_run_subdomains"})),
    "blackwall.mcp_server": Rule(                                                   # no test replaces what it defines
        gone=frozenset({"_client", "_raise_for", "_check_blackwall_running", "_require_allowed", "_ab", "_ab_guard"})),
}

DYNAMIC = "<computed name>"       # setattr(facade, name, ...) with a name the scanner cannot read: never allowed


class Site(NamedTuple):
    line: int
    facade: str
    name: str
    kind: str            # "rebind": the facade's name points to something else; "mutate": its object is changed in place
    lenient: bool        # raising=False / create=True: a name that is not there is accepted silently


@functools.lru_cache(maxsize=None)
def _canonical(dotted: str) -> str:
    """``dotted`` with its module part replaced by that module's real name, so a facade reached through another
    module (``agent_routes.proof``) is recognised."""
    parts = dotted.split(".")
    if parts[0] != "blackwall":
        return dotted
    obj = importlib.import_module("blackwall")
    for i, part in enumerate(parts[1:], 1):
        nxt = getattr(obj, part, None)
        if nxt is None:
            try:
                nxt = importlib.import_module(f"{obj.__name__}.{part}")
            except ImportError:
                pass
        if not isinstance(nxt, types.ModuleType):
            return ".".join([obj.__name__, *parts[i:]])
        obj = nxt
    return obj.__name__


_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = (*_FUNCTIONS, ast.Lambda, ast.ClassDef)
_FIXTURE = object()       # a parameter without a default: can be what the fixture of that name (same file) returns


class _Scope:
    """The names one module, class or function binds, each with everything it is bound to: a dotted path (str), an
    expression to resolve in this scope, a function, ``_FIXTURE``, or None for a value that does not matter here."""

    def __init__(self, node: ast.AST, parent: Optional["_Scope"]) -> None:
        self.node, self.parent = node, parent
        self.names: dict[str, list] = {}
        self.globals: set[str] = set()
        self.nodes: list[ast.AST] = []            # in this scope, without those of nested scopes
        self.children: list[_Scope] = []
        if isinstance(node, (*_FUNCTIONS, ast.Lambda)):
            self._bind_arguments(node.args)
        body = node.body if isinstance(node.body, list) else [node.body]
        todo = list(body)
        while todo:
            n = todo.pop()
            self.nodes.append(n)
            if isinstance(n, _SCOPES):
                if not isinstance(n, ast.Lambda):
                    self.bind(n.name, n if isinstance(n, _FUNCTIONS) else None)
                    todo += n.decorator_list
                if isinstance(n, ast.ClassDef):
                    todo += [*n.bases, *n.keywords]
                else:
                    todo += [*n.args.defaults, *(d for d in n.args.kw_defaults if d)]
                self.children.append(_Scope(n, self))
                continue
            if isinstance(n, ast.Global):
                self.globals.update(n.names)
            todo += ast.iter_child_nodes(n)
        for n in self.nodes:
            self._bind_node(n)

    def bind(self, name: str, value) -> None:
        scope = self
        while name in self.globals and scope.parent:
            scope = scope.parent
        scope.names.setdefault(name, []).append(value)

    def _bind_arguments(self, args: ast.arguments) -> None:
        plain = [*args.posonlyargs, *args.args]
        defaults = dict(zip([a.arg for a in plain][len(plain) - len(args.defaults):], args.defaults))
        defaults |= {a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d}
        for a in [*plain, *args.kwonlyargs, *filter(None, (args.vararg, args.kwarg))]:
            self.bind(a.arg, defaults.get(a.arg, _FIXTURE))

    def _bind_node(self, n: ast.AST) -> None:
        if isinstance(n, ast.Import):
            for a in n.names:
                self.bind(a.asname or a.name.split(".")[0], a.name if a.asname else a.name.split(".")[0])
        elif isinstance(n, ast.ImportFrom):
            for a in n.names:
                self.bind(a.asname or a.name, f"{n.module}.{a.name}" if n.module and not n.level else None)
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                self._bind_target(t, n.value)
        elif isinstance(n, (ast.AnnAssign, ast.NamedExpr)):
            self._bind_target(n.target, n.value)
        elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
            for item in n.iter.elts if isinstance(n.iter, (ast.Tuple, ast.List, ast.Set)) else [None]:
                self._bind_target(n.target, item)
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                if item.optional_vars:
                    self._bind_target(item.optional_vars, None)

    def _bind_target(self, target: ast.AST, value: Optional[ast.AST]) -> None:
        if isinstance(target, ast.Name):
            self.bind(target.id, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            same = isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts)
            for i, t in enumerate(target.elts):
                self._bind_target(t, value.elts[i] if same else None)

    def lookup(self, name: str) -> list[tuple[object, "_Scope"]]:
        """What ``name`` can stand for here, each with the scope it was bound in. A class body is not visible from
        the methods in it."""
        scope: Optional[_Scope] = self
        while scope:
            if name in scope.names and (scope is self or not isinstance(scope.node, ast.ClassDef)):
                return [(v, scope) for v in scope.names[name]]
            scope = scope.parent
        return []

    def paths(self, e: Optional[ast.AST], seen: frozenset = frozenset()) -> set[str]:
        """The dotted paths an expression can stand for; empty when it is nothing imported."""
        if e is None or id(e) in seen:
            return set()
        seen |= {id(e)}
        if isinstance(e, ast.Name):
            out: set[str] = set()
            for value, scope in self.lookup(e.id):
                if isinstance(value, str):
                    out.add(value)
                elif isinstance(value, ast.expr):
                    out |= scope.paths(value, seen)
                elif value is _FIXTURE and scope.parent:
                    out |= scope.parent._result(e.id, seen)
            return out
        if isinstance(e, ast.Attribute):
            return {f"{p}.{e.attr}" for p in self.paths(e.value, seen)}
        if isinstance(e, ast.IfExp):
            return self.paths(e.body, seen) | self.paths(e.orelse, seen)
        if isinstance(e, ast.NamedExpr):
            return self.paths(e.value, seen)
        if isinstance(e, ast.Subscript) and "sys.modules" in self.paths(e.value, seen):
            return self._text(e.slice)
        if isinstance(e, ast.Call):
            name = _called(e)
            if name in ("import_module", "__import__") and e.args:
                return self._text(e.args[0])
            if name == "vars" and e.args:
                return {f"{p}.__dict__" for p in self.paths(e.args[0], seen)}
            if name == "getattr" and len(e.args) > 1:
                return {f"{p}.{a}" for p in self.paths(e.args[0], seen) for a in self._text(e.args[1])}
            if isinstance(e.func, ast.Name):                 # a helper or fixture that returns the module
                return self._result(e.func.id, seen)
        return set()

    def _result(self, function: str, seen: frozenset) -> set[str]:
        """What the function of that name returns or yields."""
        out: set[str] = set()
        for value, scope in self.lookup(function):
            for child in scope.children:
                if child.node is value and id(value) not in seen:
                    for n in child.nodes:
                        if isinstance(n, (ast.Return, ast.Yield)):
                            out |= child.paths(n.value, seen | {id(value)})
        return out

    def _text(self, e: ast.AST) -> set[str]:
        """The string an expression is: a literal, or a name bound to literals."""
        if isinstance(e, ast.Constant) and isinstance(e.value, str):
            return {e.value}
        if isinstance(e, ast.Name):
            values = [v for v, _ in self.lookup(e.id)]
            if values and all(isinstance(v, ast.Constant) and isinstance(v.value, str) for v in values):
                return {v.value for v in values}
        return set()

    def walk(self):
        yield self
        for c in self.children:
            yield from c.walk()


def _called(call: ast.Call) -> str:
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _argument(call: ast.Call, position: int, *names: str) -> Optional[ast.AST]:
    if len(call.args) > position:
        return call.args[position]
    return next((k.value for k in call.keywords if k.arg in names), None)


def _facade_name(path: str) -> Optional[tuple[str, str]]:
    """(facade, name) when ``path`` is a name on a facade (or an entry of its ``__dict__``)."""
    owner, _, name = _canonical(path).rpartition(".")
    owner = owner.removesuffix(".__dict__")
    return (owner, name) if owner in FACADES and name else None


def facade_patches(source: str) -> list[Site]:
    """Every place in ``source`` that replaces a name on a facade or changes one of its containers.

    Seen: ``setattr`` / ``delattr`` / ``setitem`` / ``delitem`` of any receiver (or the builtin), with the facade
    given as a module or in a string target; ``mock.patch`` with ``.object``, ``.dict`` and ``.multiple``; plain,
    augmented and annotated assignment, loop targets and ``del``. The facade may have any alias: an import (also one
    inside a function), another variable, a helper or fixture that returns it, or a module that imports it."""
    found: set[Site] = set()

    def names_of(scope: _Scope, e: Optional[ast.AST]) -> set[str]:
        return scope._text(e) or {DYNAMIC} if e is not None else {DYNAMIC}

    def add(node: ast.AST, path: str, kind: str = "rebind", lenient: bool = False) -> None:
        hit = _facade_name(path)
        if hit:
            found.add(Site(node.lineno, *hit, kind, lenient))

    def add_item(scope: _Scope, node: ast.AST, container: Optional[ast.AST], keys: set[str], lenient=False) -> None:
        """An entry of ``container`` is set or deleted: ``facade.X[...]``, or the facade's own ``__dict__``."""
        for path in scope.paths(container) | (scope._text(container) if isinstance(node, ast.Call) and container else set()):
            if _canonical(path).removesuffix(".__dict__") in FACADES:
                for key in keys:
                    add(node, f"{path}.{key}", lenient=lenient)
            else:
                add(node, path, "mutate", lenient)

    def visit_call(scope: _Scope, call: ast.Call) -> None:
        called = _called(call)
        receiver = _called(ast.Call(call.func.value, [], [])) if isinstance(call.func, ast.Attribute) else ""
        flags = {k.arg: k.value.value for k in call.keywords if isinstance(k.value, ast.Constant)}
        lenient = flags.get("raising") is False or flags.get("create") is True
        first = _argument(call, 0, "target", "dic", "in_dict", "obj")
        second = _argument(call, 1, "name", "attribute")
        if called in ("setattr", "delattr", "__setattr__", "__delattr__") or (called, receiver) == ("object", "patch"):
            if first is not None and not scope.paths(first):
                # String target. The two-argument setattr("a.b.x", value) and delattr("a.b.x") name it completely.
                for text in scope._text(first):
                    add(call, text, lenient=lenient)
            for path in scope.paths(first):
                for name in names_of(scope, second):
                    add(call, f"{path}.{name}", lenient=lenient)
        elif called in ("setitem", "delitem"):
            add_item(scope, call, first, names_of(scope, second), lenient)
        elif (called, receiver) == ("dict", "patch"):
            add_item(scope, call, first, {DYNAMIC}, lenient)
        elif (called, receiver) == ("multiple", "patch"):
            for path in scope.paths(first) | (scope._text(first) if first is not None else set()):
                for k in call.keywords:
                    if k.arg not in ("target", "spec", "create", "spec_set", "autospec", "new_callable"):
                        add(call, f"{path}.{k.arg or DYNAMIC}", lenient=lenient)
        elif called == "patch" or "unittest.mock.patch" in scope.paths(call.func):
            for text in scope._text(first) if first is not None else ():
                add(call, text, lenient=lenient)

    for scope in _Scope(ast.parse(source), None).walk():
        for n in scope.nodes:
            if isinstance(n, ast.Call):
                visit_call(scope, n)
            elif isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del)):
                for path in scope.paths(n):
                    add(n, path)
            elif isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del)):
                container = n.value
                while isinstance(container, ast.Subscript) and not scope.paths(container):
                    container = container.value                      # facade.X["a"]["b"] = ... changes X
                add_item(scope, n, container, names_of(scope, n.slice))
    return sorted(found)


def _refused(site: Site, rule: Rule) -> bool:
    return site.lenient or site.name not in (rule.rebind | rule.through if site.kind == "rebind" else rule.mutate)


def test_no_test_patches_a_facade():
    bad = []
    for path in sorted(TESTS.rglob("*.py")):
        for s in facade_patches(path.read_text(encoding="utf-8")):
            if _refused(s, FACADES[s.facade]):
                bad.append(f"{path.relative_to(TESTS)}:{s.line}: {s.kind} {s.facade}.{s.name}"
                           + (" (raising=False hides a missing name)" if s.lenient else ""))
    assert not bad, "patch the module that uses the name, not the facade:\n" + "\n".join(bad)


def test_facades_do_not_export_the_patched_names():
    left = [f"{facade}.{name}" for facade, rule in FACADES.items()
            for name in sorted(rule.gone) if hasattr(importlib.import_module(facade), name)]
    assert not left, "a patch of these on the facade would be accepted and do nothing: " + ", ".join(left)


def test_facade_rules_are_consistent():
    for facade, rule in FACADES.items():
        module = importlib.import_module(facade)
        assert not (rule.rebind | rule.mutate | rule.through) & rule.gone, facade
        assert [n for n in sorted(rule.rebind | rule.mutate | rule.through) if not hasattr(module, n)] == [], facade
        assert [n for n in sorted(rule.rebind) if getattr(module, n).__module__ != facade] == [], "moved to another module"
        if rule.through:
            package = Path(module.__file__).parent
            read = {n.attr for p in package.parent.rglob("*.py") if package not in p.parents
                    for n in ast.walk(ast.parse(p.read_text(encoding="utf-8")))
                    if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
                    and n.value.id == facade.rpartition(".")[2]}
            assert rule.through <= read, f"nobody outside {facade} reads these: {sorted(rule.through - read)}"


# Each sample patches a facade; the expected value is "facade's last part.name", with "[]" for a change in place.
BAD = {
    "monkeypatch": ("from blackwall import proof\ndef test(monkeypatch):\n    monkeypatch.setattr(proof, '_rng', 1)",
                    "proof._rng"),
    "any receiver": ("from blackwall import mcp_server\ndef f(mp):\n    mp.setattr(mcp_server, '_client', 1)",
                     "mcp_server._client"),
    "keywords": ("from blackwall import proof\nmp.setattr(target=proof, name='_rng', value=1)", "proof._rng"),
    "delattr": ("from blackwall import proof\nmp.delattr(proof, '_rng')", "proof._rng"),
    "builtin": ("from blackwall import proof\nsetattr(proof, '_rng', 1)", "proof._rng"),
    "string": ("mp.setattr('blackwall.web.app._proxy_listening', lambda p: True)", "app._proxy_listening"),
    "string delattr": ("mp.delattr('blackwall.web.app._proxy_listening')", "app._proxy_listening"),
    "string in a constant": ("T = 'blackwall.proof._rng'\ndef f(mp):\n    mp.setattr(T, 1)", "proof._rng"),
    "import as": ("import blackwall.mcp_server as m\nmp.setattr(m, '_ab', 1)", "mcp_server._ab"),
    "plain import": ("import blackwall.mcp_server\nmp.setattr(blackwall.mcp_server, '_ab', 1)", "mcp_server._ab"),
    "local import": ("def f(mp):\n    from blackwall.web import app as eng\n    mp.setattr(eng, 'MAX_JOBS', 1)",
                     "app.MAX_JOBS"),
    "import of an outer function": ("def f(mp):\n    from blackwall import proof as p\n    def g():\n        p.x = 1",
                                    "proof.x"),
    "second name": ("from blackwall import proof\nq = proof\nq._rng = 1", "proof._rng"),
    "unpacked": ("from blackwall import proof\nq, n = proof, 1\nq._rng = n", "proof._rng"),
    "loop": ("from blackwall import db, proof\nfor q in (db, proof):\n    mp.setattr(q, 'x', 1)", "proof.x"),
    "helper": ("def _mcp():\n    from blackwall import mcp_server\n    return mcp_server\n"
               "def f(mp):\n    m = _mcp()\n    mp.setattr(m, '_client', 1)", "mcp_server._client"),
    "fixture": ("def eng():\n    from blackwall.web import app\n    yield app\ndef test(eng):\n    eng.x = 1", "app.x"),
    "default argument": ("from blackwall import proof\ndef f(q=proof):\n    q._rng = 1", "proof._rng"),
    "global": ("def f():\n    global q\n    from blackwall import proof as q\ndef g():\n    q._rng = 1", "proof._rng"),
    "method": ("from blackwall import proof\nclass T:\n    def test(self):\n        proof._rng = 1", "proof._rng"),
    "through another module": ("from blackwall.web import agent_routes\nmp.setattr(agent_routes.proof, '_rng', 1)",
                               "proof._rng"),
    "import_module": ("import importlib\nimportlib.import_module('blackwall.proof')._rng = 1", "proof._rng"),
    "sys.modules": ("import sys\nmp.setattr(sys.modules['blackwall.proof'], '_rng', 1)", "proof._rng"),
    "assignment": ("from blackwall import proof\nproof._rng = 1", "proof._rng"),
    "tuple assignment": ("from blackwall import proof\nproof._rng, x = 1, 2", "proof._rng"),
    "augmented": ("from blackwall import proof\nproof.MAX_VERIFICATIONS += 1", "proof.MAX_VERIFICATIONS"),
    "annotated": ("from blackwall import proof\nproof._rng: int = 1", "proof._rng"),
    "del": ("from blackwall import proof\ndel proof._rng", "proof._rng"),
    "with": ("from blackwall import proof\nwith open('x') as proof._rng:\n    pass", "proof._rng"),
    "__dict__": ("from blackwall import proof\nmp.setitem(proof.__dict__, '_rng', 1)", "proof._rng"),
    "vars": ("from blackwall import proof\nvars(proof)['_rng'] = 1", "proof._rng"),
    "mock.patch": ("from unittest import mock\nwith mock.patch('blackwall.proof._rng', 1):\n    pass", "proof._rng"),
    "patch decorator": ("from unittest.mock import patch\n@patch('blackwall.proof._rng')\ndef test(m):\n    pass",
                        "proof._rng"),
    "patch renamed": ("from unittest.mock import patch as p\np('blackwall.proof._rng')", "proof._rng"),
    "patch.object": ("from unittest import mock\nfrom blackwall import proof\nmock.patch.object(proof, '_rng', 1)",
                     "proof._rng"),
    "patch.multiple": ("from unittest.mock import patch\npatch.multiple('blackwall.proof', _rng=1)", "proof._rng"),
    "computed name": ("from blackwall import proof\nfor n in names():\n    mp.setattr(proof, n, 1)",
                      f"proof.{DYNAMIC}"),
    "setitem": ("from blackwall import proof\nmp.setitem(proof._KINDS, 'oast', 1)", "proof._KINDS[]"),
    "string setitem": ("mp.setitem('blackwall.web.app.AGENT_MODELS', 'x', 1)", "app.AGENT_MODELS[]"),
    "patch.dict": ("from unittest.mock import patch\npatch.dict('blackwall.web.app.AGENT_MODELS', x=1)",
                   "app.AGENT_MODELS[]"),
    "item assignment": ("from blackwall.web import app as w\nw.AGENT_MODELS['a']['b'] = 1", "app.AGENT_MODELS[]"),
    "imported container": ("from blackwall.web.app import AGENT_MODELS\ndel AGENT_MODELS['x']", "app.AGENT_MODELS[]"),
    "allowed name, raising=False": ("from blackwall.web import app\nmp.setattr(app, '_plain_batch', 1, raising=False)",
                                    "app._plain_batch"),
    "moved into a module": ("from blackwall import agentpolicy as ap\nmp.setattr(ap, '_decide', 1)", "agentpolicy._decide"),
    "a replaced hook": ("from blackwall import agentpolicy\nmp.setattr(agentpolicy, '_job_state', 1, raising=False)",
                        "agentpolicy._job_state"),
    "re-exported name": ("from blackwall import proof\nmp.setattr(proof, 'run', 1)", "proof.run"),
}
GOOD = {
    "allowed name": "from blackwall.web import app\nmp.setattr(app, '_plain_batch', 1)",
    "read through the facade": "from blackwall import agentpolicy\nmp.setattr(agentpolicy, 'charge_extra', 1)",
    "the module that uses it": "from blackwall import agentpolicy\nmp.setattr(agentpolicy.gate, '_decide', 1)",
    "allowed container": "from blackwall import proof\nmp.setitem(proof._RUN, 'oast', 1)",
    "containers of the app": "from blackwall.web import app as w\nw.OAST_STATE['urls'] = []\ndel w.TOOL_JOBS['x']",
    "reads": "from blackwall import proof\nx = proof._rng\ngetattr(proof, '_rng')\nproof._busy_tokens.clear()",
    "another module": "from blackwall import db\nmp.setattr(db, 'connect', 1)\ndb.DB_PATH = 'x'",
    "a module the facade imports": "from blackwall.web import app as w\nmp.setattr(w.config, 'load', 1)",
    "string for another module": "mp.setattr('blackwall.db.connect', 1)\nmp.setattr('blackwall.web.application.x', 1)",
    "same name, other object": "def f():\n    from blackwall import proof as m\n    m.run()\ndef g(m):\n    m.x = 1",
    "shadowed import": "from blackwall import proof\ndef f():\n    proof = Thing()\n    proof.x = 1",
    "http client": "client.patch('/api/x', json={})\nclient.patch(url)",
    "binding the module itself": "from blackwall.web import agent_routes\nmp.setattr(agent_routes, 'proof', 1)",
}


@pytest.mark.parametrize("label", BAD)
def test_scanner_finds_a_patch_of_a_facade(label):
    source, expected = BAD[label]
    sites = facade_patches(source)
    assert [s.facade.rsplit(".", 1)[1] + "." + s.name + "[]" * (s.kind == "mutate") for s in sites] == [expected]
    assert _refused(sites[0], FACADES[sites[0].facade])
    assert sites[0].lenient == ("raising=False" in source)


@pytest.mark.parametrize("label", GOOD)
def test_scanner_accepts_what_is_no_patch_of_a_facade(label):
    assert [s for s in facade_patches(GOOD[label]) if _refused(s, FACADES[s.facade])] == []
