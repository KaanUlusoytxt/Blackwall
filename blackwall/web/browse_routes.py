"""``browse_page``: one page in the engine's own headless browser, for an agent that has no window (``blackwall hunt``)."""
from __future__ import annotations

import base64
import json
import threading
import time
from collections import Counter
from typing import Any, Callable, Literal, Optional

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from blackwall import agentbrowser, agentpolicy, browser, cdp, config, db, headless, httpsend, project, ratelimit
from blackwall.recon import host_allowed
from blackwall.web.browser_routes import _handoff_cookies
from blackwall.web.common import _in_scope, _require_scope, _target_url
from blackwall.web.repeater_routes import RepeaterRequest, send_for_page

router = APIRouter()

TOTAL_S = 75.0                  # one call, the browser's start included (the MCP client waits 150 s)
MAX_PAGE_REQUESTS = 80
MAX_STEPS = 10
MAX_ELEMENTS = 60
MAX_TEXT = 20000
MAX_OUT = 100_000               # characters of the whole answer
SEND_TIMEOUT_S = 20.0


class Step(BaseModel):
    action: Literal["click", "type", "wait"]
    selector: Optional[str] = Field(None, max_length=1000)
    text: Optional[str] = Field(None, max_length=20000)     # click: the element's text; type: what to write
    enter: bool = False                                     # type: press Enter afterwards
    seconds: float = Field(2.0, ge=0, le=15)                # wait: how long, or the longest wait for the selector


class BrowseIn(BaseModel):
    url: str = Field(..., max_length=20000)
    steps: list[Step] = Field(default_factory=list, max_length=MAX_STEPS)
    script: Optional[str] = Field(None, max_length=20000)
    session_from_flow_id: Optional[int] = None
    max_text: int = Field(3000, ge=0, le=MAX_TEXT)
    allowed_hosts: Optional[list[str]] = None               # extra allow-list (MCP): every request of the page must match


def answer_of(detail: dict) -> headless.Answer:
    """A sent request's detail (``repeater_routes``) as the browser gets it. Raises OSError without a whole answer."""
    if detail.get("status_code") is None or detail.get("error"):
        raise OSError(detail.get("error") or "no response")
    b = detail.get("resp_body") or {}
    if b.get("not_decoded"):
        raise OSError("the answer's Content-Encoding cannot be decoded")
    body = b["text"].encode("utf-8") if b.get("text") is not None else base64.b64decode(b.get("base64") or "")
    return headless.Answer(detail["status_code"], [(db.wire_bytes(k), db.wire_bytes(v)) for k, v in detail.get("resp_headers") or ()],
                           body, detail.get("id"))


def as_repeater(r: headless.Request, timeout: float) -> RepeaterRequest:
    headers = [(k, v) for k, v in r.headers if k.lower() not in ("content-length", "accept-encoding", "host")]
    return RepeaterRequest(method=r.method, url=r.url, headers=[*headers, ("Accept-Encoding", "gzip, deflate")],
                           body_base64=base64.b64encode(r.body).decode("ascii") if r.body else None,
                           use_jar=False, timeout=timeout)


class Tally:
    """How many requests of a page went out. Counted just before the send: the target has a request whose answer nobody waits for."""

    def __init__(self) -> None:
        self.sent = 0
        self._lock = threading.Lock()

    def __call__(self, n: int) -> None:
        with self._lock:
            self.sent += n


def page_fetch(allowed: Optional[list[str]], count: Callable[[int], None], over: Callable[[], str],
               paid: bool = False) -> Callable[[headless.Request], headless.Answer]:
    """Sends what a page asks for by the rules of ``send_request``, each request judged by itself, and at the pace of the
    automated tools (a page asks for many things at once). ``count`` gets 1 right before a send, -1 when that did certainly
    not go out. ``over``: a text when the page is gone and nothing more is sent.
    ``paid``: a proof's own page, judged and charged with the proof."""
    def fetch(r: headless.Request) -> headless.Answer:
        host = httpx.URL(r.url).host
        if allowed is not None and not host_allowed(config.canon_host(host), allowed):
            raise headless.Refused("not a host this run may reach")
        if not _in_scope(host):
            agentpolicy.note_out_of_scope()
            raise headless.Refused(f"{config.BLOCKED_REASON}: {host}{config.out_of_scope_note(host)}")
        ratelimit.should_send.set(lambda: not over())           # (both in the context of this one request)
        httpsend.head_came.set(r.answering)
        ratelimit.wait_sync(host, "agent-page")
        if why := over():
            raise headless.Refused(why)
        m = as_repeater(r, SEND_TIMEOUT_S)
        m.headers = agentpolicy.accounts.dressed(m.url, m.headers, typed=False)
        key = (agentpolicy.current.get() or ("", ""))[0]
        why, give_back = (None, lambda: None) if paid else agentpolicy.charge_page_request(m.model_dump_json().encode())
        if why:
            raise headless.Refused(why)
        if key:
            agentpolicy.goals.sending(key, 1)
        count(1)
        r.sending()
        try:
            detail = send_for_page(m)
        except HTTPException as exc:
            if exc.status_code in (403, 404):       # before anything was sent
                give_back()
                count(-1)
            raise headless.Refused(str(getattr(exc, "detail_en", "") or exc.detail)) from exc
        finally:
            if key:
                agentpolicy.goals.sending(key, -1)
        return answer_of(detail)

    def guarded(r: headless.Request) -> headless.Answer:
        try:
            return fetch(r)
        except HTTPException as exc:
            raise headless.Refused(str(getattr(exc, "detail_en", "") or exc.detail)) from exc
        except (agentpolicy.BadArgs, httpx.InvalidURL) as exc:
            raise headless.Refused(f"Blackwall cannot send this request: {exc}") from exc
    return guarded


def _step(h: headless.Headless, s: Step) -> dict:
    if s.action == "click":
        if not (s.selector or s.text):
            raise headless.HeadlessError("a click needs a selector or a text")
        return h.click(s.selector or "", "" if s.selector else s.text or "")
    if s.action == "type":
        return h.type(s.text or "", s.selector or "", s.enter)
    return h.wait(s.seconds, s.selector or "")


def _grouped(rows: list[dict]) -> tuple[list[dict], int]:
    """Refused requests by host and reason; the addresses themselves are the page's choice and can be many."""
    n: Counter = Counter()
    first: dict[tuple, str] = {}
    for r in rows:
        at = headless.host_of(r["url"])[:255] or r["url"][:60], r["reason"]
        n[at] += 1
        first.setdefault(at, r["url"])
    most = sorted(n.items(), key=lambda x: (x[0][0] != "", -x[1]))         # (no host: that requests were lost, always told)
    out = [{"host": h, "requests": k, "reason": why[:600], "url": first[h, why][:300]} for (h, why), k in most[:15]]
    return out, max(0, len(n) - 15)


@router.post("/api/agent/browse")
def api_browse(b: BrowseIn):
    """Open ``url`` in a new, empty headless browser, do the steps, run the script, say what is there; then the browser and
    its profile are gone. What the page wants to load is sent by the engine (``page_fetch``)."""
    u = _opened(b.url)
    if b.allowed_hosts is not None and not host_allowed(config.canon_host(u.host), b.allowed_hosts):
        raise HTTPException(403, f"'{u.host}' is not in the allow-list")
    if browser.find_browser() is None:
        raise HTTPException(409, "No Chromium/Chrome found on Blackwall's machine: browse_page does not work here. Everything "
                                 "else does; go on with send_request.")
    cookies: Any = None
    out: dict[str, Any] = {}
    if b.session_from_flow_id is not None:
        origin, pairs, skipped, insecure = _handoff_cookies(b.session_from_flow_id, u)
        bad = [n for n, v in pairs if agentbrowser.cookie_problem(n, v, origin.startswith("https:"))]
        cookies = origin, [(n, v) for n, v in pairs if n not in bad]
        out["cookies_set"] = sorted(n for n, _ in cookies[1])
        if skipped or insecure or bad:
            out["cookies_skipped"] = sorted({*skipped, *insecure, *bad})
    key = (agentpolicy.current.get() or ("", ""))[0]

    def stopped() -> str:
        return "another project was opened" if project.changed() else agentpolicy.over(key) if key else ""
    count = Tally()
    try:
        with project.bound():
            h = headless.Headless(page_fetch(b.allowed_hosts, count, lambda: h.over()), total_s=TOTAL_S, max_requests=MAX_PAGE_REQUESTS, stopped=stopped)
            began = time.monotonic()
            with h:
                _visit(h, b, cookies, out)
            out |= _seen(h, out)
            out["seconds"] = round(time.monotonic() - began, 1)
    except headless.HeadlessError as exc:
        raise HTTPException(503, str(exc))
    except cdp.CDPError as exc:
        raise HTTPException(502, f"Browser error: {exc}")
    finally:
        agentpolicy.audit_page(b.url, count.sent)
    out["requests_sent"] = count.sent
    mine = agentpolicy.accounts.mine()
    if mine:                                    # (before it is cut: half a value would not be recognised)
        out = agentpolicy.accounts.hidden(mine, out, "…")
        if "text" in out:
            out["text"] = out["text"][:b.max_text]
    return _bounded(_masked(out))


def _bounded(out: dict) -> dict:
    """At most ``MAX_OUT`` characters: the longest list or text gives up its end, and ``cut`` says how many rows or characters."""
    cut: Counter = Counter()
    while len(json.dumps(out, ensure_ascii=False, default=str)) > MAX_OUT:
        name = max((k for k, v in out.items() if isinstance(v, (list, str)) and v), default="",
                   key=lambda k: len(json.dumps(out[k], ensure_ascii=False, default=str)))
        if not name:
            break
        keep = len(out[name]) * 3 // 4
        cut[name] += len(out[name]) - keep
        out[name] = out[name][:keep]
    return out | ({"cut": dict(cut)} if cut else {})


def _masked(out: dict) -> dict:
    """The addresses a page shows, without the passwords in them (as everywhere an agent reads one)."""
    def shown(url: Any) -> str:
        return str(agentpolicy.mask_url(str(url)))[:500]
    if out.get("url"):
        out["url"] = shown(out["url"])
    for k in ("popups", "frames", "connections_refused"):
        if out.get(k):
            out[k] = [shown(u) for u in out[k]]
    for k, name in (("requests", "url"), ("blocked", "url"), ("dialogs", "url"), ("elements", "href")):
        if out.get(k):
            out[k] = [{**r, name: shown(r[name])} if r.get(name) else r for r in out[k]]
    return out


def _opened(url: str):
    """The address must be one the caller may send to; every later request is judged again."""
    if not headless.web_url(url):
        raise HTTPException(400, "only http and https addresses are opened (no file:, data:, javascript:, chrome: ...)")
    u = _target_url(url)
    _require_scope(u.host)
    return u


def _visit(h: headless.Headless, b: BrowseIn, cookies: Any, out: dict) -> None:
    """Everything the call asks for. What goes wrong on the way is part of the result: the page is still read."""
    problem: Optional[str] = None
    if cookies and cookies[1]:
        h.set_cookies(*cookies)
    try:
        if err := h.open(b.url):
            why = next((r["reason"] for r in h.blocked if r["kind"] == "Document"), "") or \
                next((r["error"] for r in h.requests if r.get("error")), "")
            out["error"] = f"the page did not open: {why or err}"
            return
        for n, s in enumerate(b.steps, 1):
            try:
                out.setdefault("steps", []).append(_step(h, s))
            except headless.HeadlessError as exc:
                problem = f"step {n} ({s.action}): {exc}; the steps after it were not done"
                break
        if b.script and problem is None:
            try:
                value = h.script(b.script)
                text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
                out["script_value"] = value if len(text) <= MAX_TEXT else f"{agentpolicy.accounts.shown(text, None)[:MAX_TEXT]}\n\n...[cut: {len(text)} characters; return less from the script]"
            except (headless.HeadlessError, cdp.CDPError) as exc:       # (a promise that never ends, a value that is no JSON)
                out["script_error"] = str(exc)
        out |= h.state(2 * MAX_TEXT if agentpolicy.accounts.mine() else b.max_text, MAX_ELEMENTS)
    except (headless.HeadlessError, cdp.CDPError) as exc:
        out["error"] = h.ended or f"the page does not answer: {exc}"
    if problem:
        out["error"] = problem


def _seen(h: headless.Headless, out: dict) -> dict:
    rows, more = _grouped(h.blocked)
    asked = [a for a in dict.fromkeys(h.dead_end.asked)]
    got: dict[str, Any] = {"requests": [*h.requests, *({**w, "error": "no answer when the page was closed"} for w in h.waiting())], "blocked": rows, "console": h.console, "dialogs": h.dialogs, "popups": h.popups}
    if more:
        got["blocked_more"] = more
    if asked:
        got["connections_refused"] = asked[:10]
    if h.ended and "error" not in out:
        got["error"] = h.ended
    return got
