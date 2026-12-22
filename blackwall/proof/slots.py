"""Concurrency of verifications: one per token, a few engine-wide."""
from __future__ import annotations

import contextlib
import threading
from typing import Callable

from blackwall.proof.base import Busy, MAX_PARALLEL_ENGINE

# -- concurrency ------------------------------------------------------------------------------------------------
_slot_lock = threading.Lock()
_busy_tokens: dict[str, str] = {}      # token key -> what it is verifying (for the busy message)
_engine_slots = 0


def acquire(key: str, what: str = "") -> Callable[[], None]:
    """Take a verification slot (one per token, a few engine-wide); never waits: raises Busy. Returns the release
    function (call it exactly once, when the verification has finished: a slot is held until then)."""
    global _engine_slots
    with _slot_lock:
        if key in _busy_tokens:
            running = _busy_tokens[key] or "another finding"
            raise Busy(f"verification busy (one verification per token runs at a time): {running} is still being "
                       "verified. Its result will appear in list_findings (status / proof_result) when it is done. "
                       "Keep testing other things meanwhile; do not retry verify_finding or record_finding until "
                       "that result is there.")
        if _engine_slots >= MAX_PARALLEL_ENGINE:
            raise Busy(f"verification busy (the engine is running its maximum of {MAX_PARALLEL_ENGINE} verifications "
                       "for all agents). Keep testing other things meanwhile and call verify_finding again later; "
                       "the finding stays in list_findings.")
        _busy_tokens[key] = what
        _engine_slots += 1
    released = False

    def release() -> None:
        global _engine_slots
        nonlocal released
        with _slot_lock:
            if released:
                return
            released = True
            _busy_tokens.pop(key, None)
            _engine_slots -= 1
    return release


@contextlib.contextmanager
def slot(key: str, what: str = ""):
    """``acquire`` as a context manager."""
    release = acquire(key, what)
    try:
        yield
    finally:
        release()
