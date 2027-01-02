"""Sending stored flows again through the Repeater's send path, and reading, comparing and reporting the answers."""
from __future__ import annotations

import base64
import contextvars
import re
import sqlite3
import threading
import time
from collections import Counter
from typing import Callable, NamedTuple, Optional
from urllib.parse import urlsplit

from blackwall import active, db
from blackwall.agentpolicy import accounts
from blackwall.proof.base import MAX_BODY, REQUEST_TIMEOUT_S, Stop, TOTAL_CAP_S
from blackwall.proof.delay import control_param
from blackwall.proof.flows import (
    _params_of, _plain_values, _scrub, _session_identity, one_param_variant, state_param_diff, wire_path,
)
from blackwall.proof.planning import request_of


class _CapReached(Stop):
    """The time cap ended a replay that was already sent."""


class Rewritten(Stop):
    """A session rule or a global header changed the part of a replayed request the proof stands on."""


class Ended(Rewritten):
    """The agent this proof runs for may send no more: that says nothing about the proof."""


class Moved(Rewritten):
    """Another project was opened during the proof: its flows are gone, and nothing may be stored for it any more."""


MOVED = "another project was opened while this proof was being replayed; nothing was concluded"

REWRITTEN = ("a session rule or a global header changed the replayed request of flow {fid} ({what}), so the target did not "
             "get the proof's own request and nothing can be concluded. A human can switch that session rule off for "
             "Repeater (or that global header) and run this again")


def _other_target(row, sent) -> Optional[str]:
    """The path or the parameter of a replayed request that went out with another value; a CSRF-like token may."""
    from blackwall.proof.retesting import _fields, _is_token
    if wire_path(urlsplit(str(row["url"])).path) != wire_path(urlsplit(str(sent["url"])).path):
        return "its path"
    a, b = _fields(row), _fields(sent)
    diff = [k for k in sorted(a.keys() | b.keys()) if a.get(k) != b.get(k)]
    named = [k for k in diff if k != "body"]            # "body" is the whole of a multipart body: its fields say more
    k = next((k for k in named or diff if not _is_token(k.partition(":")[2], a.get(k, ()))), None)
    return k and f"the value of {_scrub(k)}"


def _guard(proof: Optional[dict], rows: dict) -> Callable:
    """(replayed row, request really sent) -> what a session rule or a global header changed in it that the proof stands
    on, else None: the parameter with the payload; in access mode who asks and for what; in a state_change what is
    changed and what is read; next to a bare delay the value its control changes. A refreshed session next to a
    payload, a new CSRF token or an extra header is no such change. (The other kinds replay an original or a control with the same other parameters: a page that a rule changed
    shows there.)"""
    kind = (proof or {}).get("kind")
    if kind == "replay_marker" and not proof.get("reflection"):
        ids = [_session_identity(rows[proof[k]]) for k in ("flow_id", "control_flow_id", "owner_flow_id") if proof.get(k)]

        def who(row, sent) -> Optional[str]:
            a, b = _session_identity(row), _session_identity(sent)
            for h in sorted(a.keys() | b.keys()):
                # the same in every stored flow (a global gateway key): it tells no identity from another
                if (a.get(h) or None) != (b.get(h) or None) and not (h not in a and all(i.get(h) == b[h] for i in ids)):
                    return f"its {h.title()} header"
            return _other_target(row, sent)
        return who
    if kind == "file_read":
        from blackwall.proof import fileread, fileread_local
        at = fileread.locate(rows[proof["flow_id"]]).param
        return lambda row, sent: (f"the value of {_scrub(at)}" if fileread_local.value_of(row, at) != fileread_local.value_of(sent, at)
                                  else _other_target(row, sent))
    if kind == "script_run":
        def number(row, sent) -> Optional[str]:
            text = str(row["_literal"])
            sent_text = f"{sent['url']} {sent['req_headers']} " + bytes(sent["req_body"] or b"").decode("latin-1")
            return "the payload" if text not in sent_text else _other_target(row, sent)
        return number
    param, other, read = None, None, _plain_values
    if kind == "state_change":
        ch, _ = state_param_diff(rows[proof["action_flow_id"]], rows[proof["control_action_flow_id"]])
        param, read = ch, lambda row, name: _params_of(row).get(name)
        ids = {proof["action_flow_id"], proof["control_action_flow_id"]}
    elif kind in ("differential", "timing", "replay_marker"):
        a, b = {"differential": lambda: (proof["original_flow_id"], proof["true_flow_ids"][0]),
                "timing": lambda: (proof["baseline_flow_id"], proof["flow_id"]),
                "replay_marker": lambda: (proof["flow_id"], proof["control_flow_id"])}[kind]()
        param, _ = one_param_variant(rows[a], rows[b], cookies=kind != "replay_marker") if b else (None, "")
        other = control_param(proof, rows)

    def payload(row, sent) -> Optional[str]:
        if param and (kind != "state_change" or abs(int(row["id"])) in ids) \
                and read(row, param[0]) != read(sent, param[0]):
            return f"the value of {_scrub(param[0])}"
        if other and read(row, other) != read(sent, other):
            return f"the value of {_scrub(other)}"
        return _other_target(row, sent) if kind == "state_change" else None
    return payload


# -- replays -------------------------------------------------------------------------
class Replayer:
    """Re-sends stored flows through the engine's Repeater endpoint, keeps the evidence, enforces the time cap."""

    stopped: Optional[Callable[[], str]] = None      # why the agent this proof runs for may send no more ("" = it may)

    def __init__(self, rows: dict[int, sqlite3.Row], send: Optional[Callable] = None, total_cap: float = TOTAL_CAP_S,
                 costs: Optional[dict[int, int]] = None, proof: Optional[dict] = None,
                 stopped: Optional[Callable[[], str]] = None):
        self.rows = rows
        self.proof = proof
        self.stopped = stopped
        self._changed: Optional[Callable] = None
        self.send = send or _engine_send
        self.cap = total_cap
        self.deadline = time.monotonic() + total_cap
        self.costs = costs or {}
        self.answers: list[dict] = []        # smuggling: a line per write for a retest's ``responses``
        self.flow_ids: list[int] = []        # the replays' own flow ids (History), in order
        self.sent = 0                        # replays made
        self.sent_cost = 0                   # requests they cost (what the gate would have charged)

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def _send_within(self, row, timeout: float, left: float) -> dict:
        """``send``, given up after ``left`` seconds. ``timeout`` limits each wait for bytes, not the whole answer: a
        target that drips one byte at a time would hold the verification and its slot for as long as it likes. A send
        given up ends on its own later (when the target closes, or at the size limit); its answer is not used."""
        box: dict = {}

        def work() -> None:
            try:
                box["detail"] = self.send(row, timeout)
            except BaseException as exc:  # noqa: BLE001 - raised again below, in the caller's thread
                box["exc"] = exc
        t = threading.Thread(target=contextvars.copy_context().run, args=(work,), name="proof-replay", daemon=True)
        t.start()
        t.join(left)
        if "exc" in box:
            raise box["exc"]
        if "detail" not in box:
            raise _CapReached(f"time cap of {self.cap:g} s reached during replay {self.sent + 1}: the target had not "
                              f"finished its answer")
        return box["detail"]

    def may_send(self) -> float:
        """The seconds left, or Moved / Ended / Stop: asked before anything is sent."""
        from blackwall import project
        if project.changed():
            self.flow_ids.clear()                    # they would name other requests now
            raise Moved(MOVED)
        if self.stopped is not None and (why := self.stopped()):
            raise Ended(f"{why}: stopped before replay {self.sent + 1}, nothing was concluded")
        left = self.remaining()
        if left < 1.0:
            raise Stop(f"time cap of {self.cap:g} s reached before replay {self.sent + 1}")
        return left

    def replay(self, flow_id: int, timeout: float = REQUEST_TIMEOUT_S, row=None) -> dict:
        left = self.may_send()
        r = row if row is not None else self.rows[flow_id]
        cost = self.costs.get(flow_id, 1)
        try:
            detail = self._send_within(r, min(timeout, left), left)
        except _CapReached:
            self.sent_cost += cost                   # it went out and is never answered in time
            raise
        except Stop:
            raise                                    # refused before anything was sent
        except Exception:
            self.sent_cost += cost                   # it may have gone out: count it
            raise
        self.sent += 1
        self.sent_cost += cost
        if detail.get("project_changed"):
            self.flow_ids.clear()
            raise Moved(MOVED)
        if detail.get("not_stored"):                # no evidence without its row
            raise Stop(f"the replay went out, but its answer could not be stored in History: {detail['not_stored']}")
        if detail.get("id"):
            self.flow_ids.append(int(detail["id"]))
        if detail.get("_sent") is not None and detail.get("status_code") is not None:
            self._changed = self._changed or _guard(self.proof, self.rows)
            if (what := self._changed(r, detail["_sent"])):
                raise Rewritten(REWRITTEN.format(fid=abs(int(r["id"])), what=what))
        return detail


def _engine_send(row, timeout: float, swap: Optional[tuple[str, str]] = None) -> dict:
    """The stored request, sent by ``POST /api/repeater/send`` (same function, same scope / netguard rules),
    then relabelled in History (source ``proof``)."""
    from fastapi import HTTPException
    from blackwall.web import app as eng
    from blackwall import hostguard, project
    req = request_of(row, timeout, swap)
    try:
        # a stored Host naming a host outside the scope is replayed only for this agent's own allow_foreign_host flow
        with hostguard.permitted(hostguard.replay_allow(row)):
            detail = eng.api_repeater_send(req)
    except HTTPException as exc:
        raise Stop(f"replay of flow {row['id']} refused: {exc.detail}")
    except Exception as exc:  # noqa: BLE001 — scope refusals etc. must not become a 500
        raise Stop(f"replay of flow {row['id']} failed: {type(exc).__name__}: {exc}")
    if detail.get("id"):
        with project.recording() as (conn, same):
            conn.execute("UPDATE flows SET source='proof' WHERE id=?", (detail["id"],))
            detail["_sent"] = db.get_flow_raw(conn, detail["id"])       # as it went out (session rules, global headers)
        if not same:
            detail |= {"id": None, "_sent": None, "project_changed": True}
        detail["source"] = "proof"
    return detail


def _body(detail: dict) -> bytes:
    b = detail.get("resp_body") or {}
    if b.get("text") is not None:
        return b["text"].encode("utf-8", "replace")
    if b.get("base64"):
        try:
            return base64.b64decode(b["base64"])
        except ValueError:
            return b""
    return b""


def _text(detail: dict) -> str:
    """The response BODY (headers are never searched)."""
    return _body(detail)[:MAX_BODY].decode("utf-8", "replace")


def _holds(detail: dict, marker: str) -> bool:
    """Is ``marker`` in the response body, as the agent gets it? (The marker is its choice: on the stored text the outcome would
    tell a hunt what is hidden from it.)"""
    return marker in accounts.shown(_text(detail), detail)


def _failed(detail: dict) -> Optional[str]:
    if detail.get("status_code") is None:
        return detail.get("error") or "no response"
    # Part of an answer (cut off by a reset, a timeout or a size limit) is no answer to compare with another one.
    if any(isinstance(n, str) and ("truncated" in n or "still open" in n) for n in detail.get("session_notes") or []):
        return "the answer was cut short (truncated)"
    return None


def _fail(reason: str, rp: Replayer) -> dict:
    return {"passed": False, "reason": reason, "replay_flow_ids": rp.flow_ids}


# Internal mark on a failed result: the target answered and the evidence the proof stands on was simply absent
# (marker not in the body, no interaction, no delay, no difference). Only these failures can make a retest "fixed";
# ``run`` drops the mark, so a verification's proof_result is unchanged.
GONE = {"gone": True}
# Mark on a failed result that says nothing about the proof: it could not start (no OAST session, ...) or its requests
# did not go out as stored. Never stored over a proven finding's evidence (agent_routes).
NOT_RUN = {"not_run": True}


def _ok(reason: str, rp: Replayer, **extra) -> dict:
    return {"passed": True, "reason": reason, "replay_flow_ids": rp.flow_ids, **extra}


def _len_close(a: int, b: int, tol: float) -> bool:
    return abs(a - b) <= tol * max(a, b)


# ... and its body must be the same page: the share of pieces (``active.chunks``: tags, text runs, lines, JSON items)
# both bodies have once dynamic values (tokens, numbers, timestamps) are masked (``active.mask_dynamic``), the
# masking the scanner and the authz test already use. A login / WAF page of about the same size shares little more
# than the site's frame with the page it stands in for; the same page answered again shares nearly every piece.
WITNESS_SIMILARITY = 0.8


def _pieces(x) -> Counter:
    text = x.decode("utf-8", "replace") if isinstance(x, (bytes, bytearray)) else str(x)
    return Counter(active.chunks(active.mask_dynamic(text)))


def _page_similarity(a, b) -> float:
    """Share (0..1, Dice) of the pieces two bodies have in common once dynamic values are masked: ``active.chunks``
    of ``active.mask_dynamic`` (the authz test's "missing content" pieces). Two empty bodies are the same page."""
    pa, pb = _pieces(a), _pieces(b)
    total = pa.total() + pb.total()
    return 2 * (pa & pb).total() / total if total else 1.0


def _still_there(was, now) -> float:
    """Share of the pieces of ``was`` that ``now`` still has: a list that has grown is the same page."""
    old = _pieces(was)
    return (old & _pieces(now)).total() / old.total() if old else float(not _pieces(now))


# Tags, and scripts and styles with what is in them. (A page can hold any number of "<": no form may search on from each.)
_MARKUP = re.compile(r"<(script|style)\b[^<>]*>.*?(?:</\1\s*>|\Z)|<[^<>]*>", re.I | re.S)


# The end of a JSON item whose value is a number, true, false or null (all masked as "\0" by then).
_NO_WORDS = re.compile(r'"\s*:[\s\0.eE+-]*\0[\s\0.eE+-]*[,}\]]?\s*\Z')


class Words(NamedTuple):
    page: str                       # the answer without the echo of what its request sent
    bare: str                       # ... and without markup
    text: list[tuple[str, bool]]    # its pieces, and whether one is only a JSON key with a number, true, false or null


def _words(body: bytes, sent: list[str]) -> Words:
    """The text of an answer, cut into lines, text runs and JSON items as by ``active.chunks``, without what pages of any two
    sites share (markup, brackets, numbers, true / false / null) and without the echo of ``sent``."""
    page = re.sub(r"\b(?:true|false|null)\b", "0", active.strip_reflections(body[:MAX_BODY].decode("utf-8", "replace"), sent))
    bare = _MARKUP.sub("\n", page)
    found = re.split(r"\n|(?<=[,{}\[\]])", active.mask_dynamic(bare))
    return Words(page, bare.strip(), [(c, bool(_NO_WORDS.search(x))) for x in found if (c := x.strip(" \t\r\"':,{}[]\0"))])


def _known_text(now: Words, before: list[Words]) -> float:
    """Share (0..1) of the text of an answer that one of the answers ``before`` has too. A JSON key that was there before counts
    for nothing when its value is no text ("code": 403). An answer without text passes when it is an empty JSON list or object
    and there was JSON before, or when it is the same page as one without text before (blank, a number, only a script)."""
    if not now.text:
        return float(any(now.bare[:1] in ("[", "{") and b.bare[:1] in ("[", "{")
                         or not b.text and _page_similarity(now.page, b.page) >= WITNESS_SIMILARITY for b in before))
    known = {c for b in before for c, _ in b.text}
    new = [c for c, no_words in now.text if not (no_words and c in known)]
    return sum(c in known for c in new) / len(new) if new else 1.0
