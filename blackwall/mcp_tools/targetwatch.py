"""Does the target of an unattended run still answer? An agent whose target went down used to spend its turns on the same
request again and again. After a few requests in a row without any HTTP answer the tool itself asks the target's start
page for a while (that costs no turn) and says in its result, as ``target_state``, whether it answers.

Only for a run that names its one target in ``BLACKWALL_WATCH_TARGET`` (``blackwall hunt``); without it nothing is counted
or sent. Whether the target is down is never concluded from the agent's own requests: a time-based payload or a smuggling
test gets no answer on purpose. Only start pages count, and one answer ends the matter."""
from __future__ import annotations

import os
import threading
import time
from typing import Any, Iterable, Optional
from urllib.parse import urljoin, urlsplit

import httpx

from blackwall.mcp_tools import engine
from blackwall.mcp_tools.engine import _origin

SILENT = 3                      # requests in a row without an answer before the start page is asked
WAIT_S = 45.0                   # longest wait in one call (many MCP clients give a call up after 60 s)
PAUSES = (5.0, 10.0, 15.0)      # between two looks at the start page; the last one is repeated
LOOK_TIMEOUT = 20.0             # a slow page is not a dead one


class _Watch:
    def __init__(self) -> None:
        self.lock = threading.Lock()        # calls made at the same time wait once, together
        self.silent = 0                     # requests in a row without an answer
        self.down = False
        self.pages: dict[tuple, str] = {}   # origin -> start page: the target's own, and others of its host that answered
        self.told: set[tuple] = set()       # other origins the agent knows to be silent while the target itself answers
        self.looked = float("-inf")         # when a wait last ended without an answer


_watch = _Watch()


def unanswered(status: Any, error: Any) -> bool:
    """Did a request end without any HTTP answer, and not because Blackwall itself refused the connection?"""
    from blackwall import netguard
    return status is None and bool(error) and netguard.BLOCKED_PREFIX not in str(error)


def saw(out: dict, url: str, answered: Iterable[bool]) -> dict:
    """``out``, the result of a tool that sent requests to ``url``'s origin, with ``target_state`` when there is something
    to say. ``answered``: per request, in order, whether an HTTP answer came. A target often lives on another origin of its
    host than the one it was named by (http leads to https): one that has answered is watched as well (``_look`` says when
    its silence is the target's). A port that never answered says nothing, it may just be closed."""
    target, rows = os.environ.get("BLACKWALL_WATCH_TARGET", "").strip(), list(answered)
    at, own = _place(url), _place(target)
    if not target or not rows or at[1] != own[1]:
        return out
    began = time.monotonic()
    with _watch.lock:
        _watch.pages.setdefault(own, target)
        if any(rows):
            _watch.told.discard(at)
            _watch.pages.setdefault(at, _page_at(url, target))
        if at not in _watch.pages:
            return out
        tail = next((i for i, ok in enumerate(reversed(rows)) if ok), len(rows))
        _watch.silent = tail + (_watch.silent if tail == len(rows) else 0)
        if not tail:
            state = _answers_again() if _watch.down else None
        elif _watch.silent < SILENT:
            state = None
        elif _watch.down and _watch.looked > began:       # (another call waited while this one stood at the lock)
            state = _silent_note(0)
        else:
            state = _look(at, own)
    return {"target_state": state, **out} if state else out


def _place(url: str) -> tuple:
    """(scheme, host, port); ``app.test.`` is the same host as ``app.test``."""
    scheme, host, port = _origin(url)
    return scheme, host.rstrip("."), port


def _page_at(url: str, target: str) -> str:
    """The target's start page on the origin of ``url``."""
    return urlsplit(target)._replace(scheme=urlsplit(url).scheme, netloc=urlsplit(url).netloc.rpartition("@")[2], fragment="").geturl()


def _look(at: tuple, own: tuple) -> Optional[dict]:
    """Ask the start page at ``at`` until it answers or ``WAIT_S`` is over. None: it answered at once, or it cannot be told.
    When ``at`` is not the origin the target was named by (``own``), that one is asked too: the target is up when it answers,
    unless all it does is to send everybody to the silent one."""
    began, looks = time.monotonic(), 0
    while True:
        for place in dict.fromkeys((at, own)):
            got, leads_to = _ask(_watch.pages[place], max(1.0, min(LOOK_TIMEOUT, began + WAIT_S - time.monotonic())))
            if got is None:
                return None
            if got and (place == at or leads_to != at):
                if looks or _watch.down:
                    return _answers_again()
                _watch.silent = 0
                if place == at or at in _watch.told:
                    return None
                _watch.told.add(at)
                return _other_silent(at)
        looks += 1
        if (left := began + WAIT_S - time.monotonic()) <= 3:
            break
        time.sleep(min(PAUSES[min(looks, len(PAUSES)) - 1], left - 2))
    _watch.down, _watch.looked = True, time.monotonic()
    return _silent_note(round(time.monotonic() - began))


def _ask(target: str, timeout: float) -> tuple[Optional[bool], Optional[tuple]]:
    """Does the start page answer, and to which origin does it redirect? None when that says nothing: a proof is being replayed (its own delays keep the target
    busy, and a smuggling proof must not be disturbed), or the engine did not send the request (budget, policy)."""
    try:
        with engine._client() as c:
            r = c.get("/api/agent/findings", params={"run": engine.RUN_ID})
            if not r.is_success or any((f.get("proof_result") or {}).get("state") == "verifying" for f in r.json()["findings"]):
                return None, None
            r = c.post("/api/repeater/send", json={"method": "GET", "url": target, "use_jar": False, "timeout": timeout})
            if not r.is_success:
                return None, None
            d = r.json()
            to = next((v for k, v in d.get("resp_headers") or () if k.lower() == "location"), None)
            if d.get("status_code") is not None:
                return True, _place(urljoin(target, to)) if to and 300 <= d["status_code"] < 400 else None
    except (httpx.HTTPError, ValueError, KeyError, AttributeError, TypeError):
        return None, None
    return False if unanswered(None, d.get("error")) else None, None


def _answers_again() -> dict:
    _watch.silent, _watch.down = 0, False
    return {"answering": True, "note": "The target gave no answer for a while and answers again. If a request of yours was "
                                       "heavy, it may have been the cause: do not send it again."}


def _other_silent(at: tuple) -> dict:
    scheme, host, port = at
    return {"answering": True, "note": f"The target answers, but {scheme}://{host}:{port} gives no answer any more, perhaps because "
                                       "of a request of yours. Leave that port alone, and go on with the target itself."}


def _silent_note(waited: int) -> dict:
    return {"answering": False, "unanswered_in_a_row": _watch.silent, "note":
            f"The target gave no answer to the last {_watch.silent} requests"
            + (f", nor to its start page during a wait of {waited} s" if waited else "")
            + ". It may be down, perhaps because of a request of yours. Do not repeat requests. Record what you found so far "
              "with record_finding, try ONE plain request, and if that gets no answer too, call finish and say in the "
              "summary that the target stopped answering and after which request."}
