"""The goal of a hunt as the ENGINE holds it, per agent token: what the operator asked for (set with the token, human
only) and what ``proof.goal`` decided. ``blackwall hunt`` reads the outcome here, not from the caged agent's files.

Also what a run sent that History does not store (``UNSTORED``): ``proof.goal`` must know that text too."""
from __future__ import annotations

import json
import re
import time
from typing import Iterable, Optional

from blackwall.agentpolicy.runs import _lock, _runs, _running_jobs, current, owner_key

MAX_GOALS = 256
MAX_CHECKS = 25                         # goal checks of one token: each may read the whole History of the run
MAX_UNSTORED = 2 * 1024 * 1024          # characters of call bodies kept per token
# Calls whose requests (or served content) leave no row, or not every row, in History. A race is not one of them: an
# agent's race stores every request that left. What a sender puts on the wire beside its rows it hands over itself:
# ``note_sent`` (a TLS name, a part of the head no row has a place for), ``note_lost`` (rows that could not be written).
UNSTORED = frozenset({"exploit_server", "crawl", "discover_content", "probe_hosts"})
_goals: dict[str, dict] = {}
_unstored: dict[str, list[tuple[str, float, str]]] = {}      # key -> (owner, when, call body)
_sending: dict[str, int] = {}                                # key -> calls in progress that may send


def set_goal(key: str, target: str, pattern: Optional[str]) -> None:
    with _lock:
        while len(_goals) >= MAX_GOALS:
            _goals.pop(next(iter(_goals)))
        _goals[key] = {"target": target, "pattern": pattern, "reached": False, "flow_id": None, "text": None, "note": None,
                       "claim": None}


def goal(key: str) -> Optional[dict]:
    """A copy of the token's goal and outcome, or None when the operator set none."""
    with _lock:
        g = _goals.get(key)
        return dict(g) if g else None


def count_check(key: str) -> bool:
    """Count one goal check; False when the token has used them up."""
    with _lock:
        run = _runs.get(key)
        if run is None:
            return True
        run.goal_checks += 1
        return run.goal_checks <= MAX_CHECKS


def reached(key: str, flow_id: int, text: str, note: str) -> None:
    with _lock:
        if g := _goals.get(key):
            g.update(reached=True, flow_id=flow_id, text=text, note=note, claim=None)


def claimed(key: str, text: str, flow_ids: list[int], note: str, inferred: bool, fits: bool) -> None:
    """Keep a text the engine did not confirm. ``inferred``: it accepted it as a claim. A better one is not replaced:
    an accepted claim by a refused one, one that fits the pattern by one that does not."""
    with _lock:
        g = _goals.get(key)
        if g is None or g["reached"]:
            return
        g["note"] = note
        old = g["claim"]
        if old is None or (inferred, fits) >= (old["kind"] == "inferred", old["fits"]):
            g["claim"] = {"text": text, "kind": "inferred" if inferred else "unconfirmed", "flow_ids": flow_ids[:200], "fits": fits}


def note_call(key: str, owner: str, tool: str, body: bytes) -> None:
    """Before an agent call runs: keep what History will not hold."""
    if tool == "run_intruder":
        try:
            if json.loads(body).get("save_history", True):
                return
        except (ValueError, AttributeError):
            return
    elif tool not in UNSTORED:
        return
    note_unstored(key, owner, time.time(), [body.decode("utf-8", "replace")])


def note_unstored(key: str, owner: str, when: float, texts: list[str]) -> None:
    """Keep the text of requests begun at ``when`` that have no row in History."""
    with _lock:
        kept = _unstored.setdefault(key, [])
        size, lost = sum(len(t) for _o, _w, t in kept), (owner, 0.0, "")      # (a marker: not everything is known)
        full = lost in kept
        for text in texts:
            if size + len(text) <= MAX_UNSTORED:
                kept.append((owner, when, text))
                size += len(text)
            elif not full:
                kept.append(lost)
                full = True


def note_sent(texts: Iterable[str], when: float) -> None:
    """``note_unstored`` for the agent call in progress; nothing for a person's."""
    if (who := current.get()) and (texts := [t for t in dict.fromkeys(texts) if t]):
        note_unstored(who[0], owner_key(*who), when, texts)


def note_lost(flows: Iterable[dict], when: float) -> None:
    """The requests of ``flows`` (``db.insert_flow`` arguments), sent by the agent call in progress but not in History."""
    note_sent(("\n".join([f"{f['method']} {f['url']}", *(f"{k}: {v}" for k, v in f["req_headers"]), "",
                          (f["req_body"] or b"").decode("utf-8", "replace")]) for f in {id(f): f for f in flows}.values()), when)


_PLAIN_LINE = re.compile(rb"\S+ \S+ HTTP/1\.[0-9]")


def beside_row(wire: bytes) -> list[str]:
    """What of an HTTP/1.1 request sent as written its History row has no field for: a request line that is more than
    method, target and version, and header lines without a colon."""
    line, *headers = wire.partition(b"\r\n\r\n")[0].split(b"\r\n")
    rest = ([] if _PLAIN_LINE.fullmatch(line) else [line]) + [h for h in headers if b":" not in h]
    return [r.decode("utf-8", "replace") for r in rest]


def unstored(key: str, owner: str, before: float) -> tuple[list[str], bool]:
    """(the call bodies of ``owner`` begun before ``before``, whether some were too large to keep)."""
    with _lock:
        rows = [(w, t) for o, w, t in _unstored.get(key, ()) if o == owner]
    return [t for w, t in rows if w and w < before], any(not w for w, _t in rows)


def sending(key: str, by: int) -> None:
    with _lock:
        _sending[key] = max(0, _sending.get(key, 0) + by)
        if not _sending[key]:
            del _sending[key]


def busy(key: str) -> bool:
    """Is something of this token still being sent (so not in History yet)?"""
    with _lock:
        run = _runs.get(key)
        return bool(_sending.get(key)) or bool(run and _running_jobs(run))


def drop(key: str) -> None:
    with _lock:
        for d in (_goals, _unstored):
            d.pop(key, None)
