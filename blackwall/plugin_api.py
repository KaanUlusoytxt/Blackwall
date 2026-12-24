"""Blackwall plugin API — what a plugin file imports.

A plugin is a ``.py`` file in the plugins folder (``plugins/`` next to the database,
or ``BLACKWALL_PLUGINS``) that defines one or more ``Plugin`` subclasses::

    from blackwall.plugin_api import Plugin, Issue, Field

    class AddMarker(Plugin):
        id = "add-marker"                      # unique, stable
        name = "Add a marker header"
        description = "Adds X-Marker to every request."

        def on_request(self, req, ctx):        # proxy and tools
            req.set_header("X-Marker", "1")

Hooks (implement any subset; every call is isolated — an exception is logged and
the traffic continues unchanged):

* ``on_request(req: Request, ctx: Context)`` — before a request leaves the proxy
  (``ctx.tool == "proxy"``) or a tool (repeater, intruder, scanner, crawler, ...).
  Change it in place. ``req.body`` is bytes (``req.text`` is the same as a string); a
  string put there is sent as UTF-8, any other type is an error and the change is undone.
* ``on_response(req: Request, resp: Response, ctx: Context)`` — after the response.
  In the proxy the response can be changed in place; for tools it is read-only.
* ``passive_check(req, resp) -> list[Issue]`` — runs once per stored History flow,
  findings appear in the Issues tab.
* ``async active_check(point: ScanPoint)`` — runs for every insertion point during
  an active scan: ``await point.send(value)``, ``point.baseline``,
  ``point.report(Issue(...), resp)``.
* ``fields`` + ``run(params: dict) -> str | dict`` — a form in the Plugins tab;
  ``run`` gets the field values and its return value is shown.

Hooks must not block: the proxy runs them one after the other, and every other request
waits meanwhile. Give a network call in a hook a short timeout. A hook that takes longer
than a second is named in the plugin log.

Plugins run with your user rights: only put files you trust in the folder. They
are disabled until you enable them in the Plugins tab.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlsplit

SEVERITIES = ("high", "medium", "low", "info")
CONFIDENCES = ("certain", "firm", "tentative")


class _Headers:
    headers: list[list[str]]

    def header(self, name: str, default: str = "") -> str:
        n = name.lower()
        return next((v for k, v in self.headers if k.lower() == n), default)

    def set_header(self, name: str, value: str) -> None:
        self.remove_header(name)
        self.headers.append([name, str(value)])

    def add_header(self, name: str, value: str) -> None:
        self.headers.append([name, str(value)])

    def remove_header(self, name: str) -> None:
        n = name.lower()
        self.headers = [h for h in self.headers if h[0].lower() != n]

    @property
    def text(self) -> str:
        try:
            return (self.body or b"").decode("utf-8")
        except UnicodeDecodeError:
            return (self.body or b"").decode("latin-1")

    @text.setter
    def text(self, value: str) -> None:
        self.body = value.encode("utf-8")


@dataclass
class Request(_Headers):
    method: str
    url: str
    headers: list = field(default_factory=list)   # [[name, value], ...]
    body: bytes = b""

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""

    @property
    def path(self) -> str:
        sp = urlsplit(self.url)
        return (sp.path or "/") + (("?" + sp.query) if sp.query else "")


@dataclass
class Response(_Headers):
    status: int
    reason: str = ""
    headers: list = field(default_factory=list)
    body: bytes = b""


@dataclass
class Issue:
    name: str
    severity: str = "info"                # high | medium | low | info
    detail: str = ""
    evidence: str = ""
    confidence: str = "firm"              # certain | firm | tentative
    description: str = ""
    remediation: str = ""
    key: Optional[str] = None             # de-duplication key (default: name + host + path)


@dataclass
class Field:
    name: str
    label: str = ""
    type: str = "text"                    # text | textarea | checkbox
    default: Any = ""


class Context:
    """Passed to hooks: which tool is sending, and a logger."""

    def __init__(self, tool: str, plugin: "Plugin") -> None:
        self.tool = tool
        self._plugin = plugin

    def log(self, message: str) -> None:
        self._plugin.log(message)


class ScanPoint:
    """One insertion point during an active scan (built by the scanner)."""

    kind: str            # query | body | json | multipart | cookie | header | path | xml
    name: str
    value: str
    url: str             # the base request URL
    baseline: Any        # .status .text .headers .elapsed

    async def send(self, value: str, raw: bool = False) -> Any:   # -> response with .status .text .headers .elapsed
        raise NotImplementedError

    def report(self, issue: Issue, resp: Any = None) -> None:
        raise NotImplementedError


class Plugin:
    id: str = ""
    name: str = ""
    description: str = ""
    fields: list = []

    def __init__(self) -> None:
        self._log: list[str] = []

    def log(self, message: str) -> None:
        self._log.append(str(message)[:500])
        del self._log[:-100]

    # hooks — override the ones you need
    def on_request(self, req: Request, ctx: Context) -> None: ...
    def on_response(self, req: Request, resp: Response, ctx: Context) -> None: ...
    def passive_check(self, req: Request, resp: Response) -> list: return []
    async def active_check(self, point: ScanPoint) -> None: ...
    def run(self, params: dict) -> Any: return None
