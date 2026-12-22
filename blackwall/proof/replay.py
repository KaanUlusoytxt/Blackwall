"""Sending stored flows again through the Repeater's send path, and reading, comparing and reporting the answers."""
from __future__ import annotations

import base64
import contextvars
import sqlite3
import threading
import time
from typing import Callable, Optional

from blackwall import active, db
from blackwall.proof.base import MAX_BODY, REQUEST_TIMEOUT_S, Stop, TOTAL_CAP_S
from blackwall.proof.planning import request_of


class _CapReached(Stop):
    """The time cap ended a replay that was already sent."""


# -- replays -------------------------------------------------------------------------
class Replayer:
    """Re-sends stored flows through the engine's Repeater endpoint, keeps the evidence, enforces the time cap."""

    def __init__(self, rows: dict[int, sqlite3.Row], send: Optional[Callable] = None, total_cap: float = TOTAL_CAP_S,
                 costs: Optional[dict[int, int]] = None):
        self.rows = rows
        self.send = send or _engine_send
        self.cap = total_cap
        self.deadline = time.monotonic() + total_cap
        self.costs = costs or {}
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

    def replay(self, flow_id: int, timeout: float = REQUEST_TIMEOUT_S, row=None) -> dict:
        left = self.remaining()
        if left < 1.0:
            raise Stop(f"time cap of {self.cap:g} s reached before replay {self.sent + 1}")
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
        if detail.get("id"):
            self.flow_ids.append(int(detail["id"]))
        return detail


def _engine_send(row, timeout: float, swap: Optional[tuple[str, str]] = None) -> dict:
    """The stored request, sent by ``POST /api/repeater/send`` (same function, same scope / netguard rules),
    then relabelled in History (source ``proof``)."""
    from fastapi import HTTPException
    from blackwall.web import app as eng
    from blackwall import hostguard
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
        conn = db.connect()
        try:
            conn.execute("UPDATE flows SET source='proof' WHERE id=?", (detail["id"],))
        finally:
            conn.close()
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


def _failed(detail: dict) -> Optional[str]:
    if detail.get("status_code") is None:
        return detail.get("error") or "no response"
    # Part of an answer (cut off by a reset, a timeout or a size limit) is no answer to compare with another one.
    if any(isinstance(n, str) and "truncated" in n for n in detail.get("session_notes") or []):
        return "the answer was cut short (truncated)"
    return None


def _fail(reason: str, rp: Replayer) -> dict:
    return {"passed": False, "reason": reason, "replay_flow_ids": rp.flow_ids}


# Internal mark on a failed result: the target answered and the evidence the proof stands on was simply absent
# (marker not in the body, no interaction, no delay, no difference). Only these failures can make a retest "fixed";
# ``run`` drops the mark, so a verification's proof_result is unchanged.
GONE = {"gone": True}


def _ok(reason: str, rp: Replayer, **extra) -> dict:
    return {"passed": True, "reason": reason, "replay_flow_ids": rp.flow_ids, **extra}


def _len_close(a: int, b: int, tol: float) -> bool:
    return abs(a - b) <= tol * max(a, b)


# ... and its body must be the same page: the share of pieces (``active.chunks``: tags, text runs, lines, JSON items)
# both bodies have once dynamic values (tokens, numbers, timestamps) are masked (``active.mask_dynamic``), the
# masking the scanner and the authz test already use. A login / WAF page of about the same size shares little more
# than the site's frame with the page it stands in for; the same page answered again shares nearly every piece.
WITNESS_SIMILARITY = 0.8


def _page_similarity(a, b) -> float:
    """Share (0..1, Dice) of the pieces two bodies have in common once dynamic values are masked: ``active.chunks``
    of ``active.mask_dynamic`` (the authz test's "missing content" pieces). Two empty bodies are the same page."""
    def pieces(x) -> dict[str, int]:
        text = x.decode("utf-8", "replace") if isinstance(x, (bytes, bytearray)) else str(x)
        out: dict[str, int] = {}
        for t in active.chunks(active.mask_dynamic(text)):
            out[t] = out.get(t, 0) + 1
        return out
    pa, pb = pieces(a), pieces(b)
    total = sum(pa.values()) + sum(pb.values())
    if not total:
        return 1.0
    return 2 * sum(min(n, pb.get(t, 0)) for t, n in pa.items()) / total
