"""Model providers ``blackwall hunt`` can use instead of Anthropic: one entry in ``PROVIDERS`` each.

A provider here serves the Anthropic Messages API under ``base`` and takes its key as ``Authorization: Bearer``. The
model gate (``model_gate.py``) sends the run there, and only there. Prices are the provider's published ones, at the
highest rate of the day; they are used for an estimate and for ``--max-usd``. Standard library only: the launcher,
the gate and the caged agent read this.
"""
from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field

TOKEN_KINDS = ("input", "cache_read", "output")


@dataclass(frozen=True)
class Price:
    """USD per million tokens. ``input`` also stands for tokens written to a cache."""
    input: float
    cache_read: float
    output: float

    def usd(self, tokens: dict[str, int]) -> float:
        return sum(tokens.get(k, 0) * getattr(self, k) for k in TOKEN_KINDS) / 1_000_000


@dataclass(frozen=True)
class Provider:
    name: str
    base: str                       # the Messages API is at <base>/v1/messages
    key_env: str                    # the only variable its key is read from
    prices: dict[str, Price] = field(default_factory=dict)
    prices_as_of: str = ""
    refusals: tuple[str, ...] = ()  # what an HTTP 400 says when the provider declines the content

    @property
    def host(self) -> str:
        return urllib.parse.urlsplit(self.base).hostname or ""

    def price(self, model: str) -> Price | None:
        return self.prices.get(bare_model(model))


PROVIDERS = {p.name: p for p in (
    # api-docs.deepseek.com. The peak rate, twice the other one: weekdays 01-04 and 06-10 UTC.
    Provider("deepseek", "https://api.deepseek.com/anthropic", "DEEPSEEK_API_KEY",
             {"deepseek-flash": Price(input=0.3, cache_read=0.006, output=1.2),
              "deepseek-v4-pro": Price(input=1.32, cache_read=0.044, output=3.96)},
             prices_as_of="2026-12-29", refusals=("Content Exists Risk",)),
)}

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}(?:\[1m\])?")
# A Claude name or an alias Claude Code turns into one. (DeepSeek answers to "claude-..." with a model of its own choice.)
_CLAUDE = re.compile(r"claude|anthropic|opus|sonnet|haiku|fable|mythos|^(?:default|best|inherit)$", re.IGNORECASE)


def bare_model(model: str) -> str:
    """The name that is sent: ``[1m]`` is Claude Code's own suffix."""
    return re.sub(r"\[[^\]]*\]$", "", model.strip())


def model_problem(model: str) -> str:
    """Why this name cannot be sent to a provider other than Anthropic ("" = it can)."""
    if not _NAME.fullmatch(model):
        return f"{model!r} is not a model name"
    if _CLAUDE.search(bare_model(model)):
        return f"{model} is a Claude model or an alias for one"
    return ""
