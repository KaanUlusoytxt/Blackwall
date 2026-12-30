"""Running a ``script_run`` proof: the engine opens the page in a browser of its own and sees its number called.

Every look is a new, empty, headless browser (``headless``) whose requests the engine sends, only reads and only to the host of
the finding. A hook, set before the first script of every document, wraps ``alert``, ``confirm`` and ``prompt`` and tells
the engine the argument and the origin of the document; the browser itself tells the origin of the calling context. Proven when
- the payload with a fresh number makes the call with the decimal value of that number, in the origin of the page, twice;
- in the second round whatever the engine did not send stays without an answer: no refusal of ours can start an error handler;
- neither control does (the number alone; the payload without its punctuation), and at least one was taken like the payload;
- all without any session: what only the sender's own login shows stays a candidate."""
from __future__ import annotations

import json
import secrets
import time
from collections import Counter
from typing import Any, NamedTuple, Optional

from blackwall.proof import scriptrun
from blackwall.proof.flows import _col, _origin_of
from blackwall.proof.replay import (
    GONE, NOT_RUN, Replayer, Stop, WITNESS_SIMILARITY, _body, _fail, _failed, _ok, _page_similarity,
)
from blackwall.proof.scriptrun import Visit

LOOK_S = 40.0                   # one look at the page, the browser's start included
LOAD_S = 12.0
DWELL_S = 3.0                   # after the page is quiet: timers
MAX_PAGE_REQUESTS = 80
READS = ("GET", "HEAD", "OPTIONS")
HOOK_JS = """(() => {
  const name = %s, tell = globalThis[name];
  delete globalThis[name];
  if (typeof tell !== "function" || typeof window === "undefined") return;
  const text = String, pack = JSON.stringify, origin = self.origin, top = window === window.top;
  for (const fn of ["alert", "confirm", "prompt"]) {
    const value = { [fn](message) { try { tell(pack({ fn, value: text(message), origin, top })); } catch (e) { } return fn === "prompt" ? "" : fn === "confirm" ? true : undefined; } }[fn];
    Object.defineProperty(window, fn, { value, writable: true, configurable: true, enumerable: true });
  }
})()"""


class Look(NamedTuple):
    call: Optional[dict]        # {fn, top} of the call with the right number in the right origin
    other: str                  # ... of one in another origin: which
    status: Optional[int]       # of the page itself
    body: bytes
    stored: Optional[dict]      # the answer of the storing request
    echoed: bool                # an answer of this look held the literal
    trouble: str                # why a silence says nothing ("" = it does)
    seconds: float


def _origin(url: str) -> str:
    scheme, host, port, _path = _origin_of(url)
    host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host}" + ("" if port == {"http": 80, "https": 443}.get(scheme) else f":{port}")


def _calls(h, visit: Visit, origin: str) -> tuple[Optional[dict], str]:
    other = ""
    for c in list(h.calls):
        try:
            got = json.loads(c["payload"])
        except ValueError:
            continue
        if not isinstance(got, dict) or got.get("value") != visit.decimal:
            continue
        if got.get("origin") == origin and c["origin"] == origin:
            return {"function": str(got.get("fn")), "frame": "page" if got.get("top") else "frame"}, ""
        other = str(got.get("origin") if got.get("origin") != origin else c["origin"])[:200]
    return None, other


def _look(rp: Replayer, p: dict, visit: Visit, count: Counter, *, hold: bool = False, cookies: Any = None, store: bool = True,
          dwell: float = DWELL_S) -> Look:
    """Store the text (when there is something to store), open the page, wait for the call."""
    from blackwall import cdp, config, headless
    from blackwall.web import browse_routes
    fid, page_id = p["flow_id"], p.get("view_flow_id") or p["flow_id"]
    stored = None
    if visit.store is not None and store:
        stored = rp.replay(fid, row=visit.store)
        rp.answers.append({"of": fid, "built": visit.store["_label"], "flow_id": stored.get("id"), "status": stored.get("status_code"),
                           "bytes": len(_body(stored))})
        if (why := _failed(stored)):
            raise Stop(f"the storing request (flow {fid}) got no answer: {why}")
    left = rp.may_send()
    origin, host = _origin(visit.url), config.canon_host(_origin_of(visit.url)[1])
    page: dict[str, Any] = {}
    trouble: list[str] = []
    began = time.monotonic()

    def over() -> str:
        return h.over() or (rp.stopped() if rp.stopped is not None else "")

    def fetch(r: headless.Request) -> headless.Answer:
        if r.method.upper() not in READS:
            trouble.append(f"the page wanted to send a {r.method} request, which a proof does not do")
            raise headless.Refused("only reads are sent during a proof")
        first = "asked" not in page and r.kind == "Document"
        if first:
            page["asked"] = True
        elsewhere = config.canon_host(headless.host_of(r.url)) != host
        try:
            a = send(r, first)
        except headless.Refused as exc:
            if not elsewhere:
                trouble.append(f"a request of the page was not sent: {exc}")
            raise
        except OSError as exc:
            trouble.append(f"a request of the page got no answer: {exc}")
            raise
        if visit.literal.encode() in a.body:
            page["echoed"] = True
        if first:
            page["answer"] = a
        return a

    def send(r: headless.Request, first: bool) -> headless.Answer:
        if not first:
            return browse_routes.page_fetch([host], count, over)(r)
        mine: Counter = Counter()           # the page itself is in the plan: judged, approved and charged already
        try:
            return browse_routes.page_fetch([host], mine, over, paid=True)(r)
        finally:
            rp.sent += mine["sent"]
            rp.sent_cost += mine["sent"] * rp.costs.get(-page_id, 1)

    name = "_" + secrets.token_hex(8)
    try:
        h = headless.Headless(fetch, total_s=min(LOOK_S, left), max_requests=MAX_PAGE_REQUESTS, stopped=rp.stopped or (lambda: ""),
                              skip=(), frame_script=HOOK_JS % json.dumps(name), binding=name, hold=hold)
        with h:
            def called() -> bool:
                return _calls(h, visit, origin)[0] is not None
            if cookies:
                h.set_cookies(*cookies)
            err = h.open(visit.url, LOAD_S, called)
            end = time.monotonic() + dwell
            while not err and not called() and not h.ended and time.monotonic() < end:
                time.sleep(0.05)
        seconds = time.monotonic() - began
        call, other = _calls(h, visit, origin)
        if err:
            trouble.append(f"the page did not open ({err})")
        if h.ended:
            trouble.append(f"the page was broken off: {h.ended}")
        if h.asked > MAX_PAGE_REQUESTS:
            trouble.append(f"the page wanted more than {MAX_PAGE_REQUESTS} requests")
    except (headless.HeadlessError, cdp.CDPError) as exc:
        raise Stop(f"the engine's browser failed: {exc}")
    a = page.get("answer")
    if a is not None and a.flow_id:
        rp.flow_ids.append(int(a.flow_id))
    rp.answers.append({"of": page_id, "built": visit.page["_label"], "flow_id": a and a.flow_id, "status": a and a.status,
                       "bytes": len(a.body) if a else 0})
    rp.may_send()                           # another project, or the token ended meanwhile: nothing is concluded
    return Look(call, other, a and a.status, a.body if a else b"", stored, bool(page.get("echoed")),
                trouble[0] if trouble else ("" if a else "the page was not answered"), seconds)


def _cls(status: Any) -> Optional[int]:
    return status // 100 if isinstance(status, int) else None


def _taken(control: Look, payload: Look) -> bool:
    """The control was answered like the payload, so its silence says something."""
    return _cls(control.status) == _cls(payload.status) and (
        payload.stored is None or control.stored is not None
        and _cls(control.stored.get("status_code")) == _cls(payload.stored.get("status_code")))


def _with_session(p: dict, rp: Replayer, visit: Visit, count: Counter) -> bool:
    """The payload runs when the page is opened with the cookies of its flow."""
    from fastapi import HTTPException
    import httpx
    from blackwall import agentbrowser
    from blackwall.web.browser_routes import _handoff_cookies
    try:
        origin, pairs, _skipped, _insecure = _handoff_cookies(p.get("view_flow_id") or p["flow_id"], httpx.URL(visit.url))
    except HTTPException:
        return False
    pairs = [(n, v) for n, v in pairs if not agentbrowser.cookie_problem(n, v, origin.startswith("https:"))]
    return bool(pairs) and _look(rp, p, visit, count, cookies=(origin, pairs), store=False).call is not None


def run_script_run(p: dict, rp: Replayer, every: bool = False) -> dict:
    """``every`` (a retest): all four looks, also when the payload is silent, and ``gone`` only with a witness."""
    from blackwall import agentpolicy, browser
    if browser.find_browser() is None:
        return _fail("no Chromium/Chrome on Blackwall's machine: the engine cannot open the page", rp) | NOT_RUN
    count: Counter = Counter()
    first, value, words, second = scriptrun.build(p, rp.rows, scriptrun._rng)
    extra: dict[str, Any] = {"mode": "script_run", "stored": bool(p.get("view_flow_id")), "origin": _origin(first.url)}
    try:
        res = _run(p, rp, every, count, first, value, words, second)
    finally:
        agentpolicy.audit_page(first.url, count["sent"])
    return res | extra | {"page_requests": count["sent"]}


def _run(p: dict, rp: Replayer, every: bool, count: Counter, first: Visit, value: Visit, words: Visit, second: Visit) -> dict:
    a = _look(rp, p, first, count)
    if a.call is None and not every:
        if a.other:
            return _fail(f"the payload runs, but in the origin {a.other}, not in that of the page: a sandboxed or foreign frame gives "
                         f"no access to the site", rp)
        if scriptrun.has_session(p, rp.rows) and _with_session(p, rp, first, count):
            return _fail("the payload runs, but only when the page is opened with the session of the flow: the engine cannot tell "
                         "whether anybody but the sender ever gets this page. A human confirms it", rp) | {"with_session": True}
        why = f" ({a.trouble})" if a.trouble else ""
        return _fail(f"the payload did not call with the engine's number{why}. Supported: alert, confirm or prompt with a plain "
                     f"number, without a click, in a page that needs no login", rp)
    controls = [value, words]
    scriptrun._rng.shuffle(controls)
    looks = [_look(rp, p, c, count, dwell=max(DWELL_S, min(10.0, 1.5 * a.seconds))) for c in controls]
    for c, got in zip(controls, looks):
        if got.call is not None or got.other:
            return _fail(f"the control also makes the call ({scriptrun.WHAT[c.what]}): the page evaluates what it is given, or the "
                         f"payload is not what runs", rp)
    b = _look(rp, p, second, count, hold=True)
    if a.call is not None and b.call is not None:
        if not any(_taken(c, a) for c in looks):
            return _fail("neither control was answered like the payload (another status), so their silence says nothing", rp)
        return _ok(f"a fresh random number of the engine's, put in the payload, was called with {a.call['function']}() in the origin of "
                   f"the page, twice, in an empty browser without a session; the number alone and the payload without its "
                   f"punctuation did nothing. Whether the page may run scripts of its users by design is for a human to judge", rp,
                   function=a.call["function"], frame=a.call["frame"])
    if a.call is not None:
        return _fail("the payload ran in the first round and not in the second, in which requests to other hosts stay without an answer"
                     + (f" ({b.trouble})" if b.trouble else ""), rp)
    if b.call is not None:
        return _fail("the payload ran in one of two rounds", rp)
    why = _no_witness(p, rp, [a, *looks, b], looks)
    return _fail(why or "the payload did not run in two rounds, and the page and the controls are answered as before", rp) | (
        {} if why else GONE)


def _no_witness(p: dict, rp: Replayer, looks: list[Look], controls: list[Look]) -> str:
    """Why the silence of a retest may be something else than a fix ("" = nothing found)."""
    page, store = rp.rows[p.get("view_flow_id") or p["flow_id"]], rp.rows[p["flow_id"]]

    def before(row) -> bytes:
        b = _col(row, "resp_plain")
        return bytes((b if b is not None else _col(row, "resp_body")) or b"")
    for x in looks:
        if x.trouble or x.other:
            return x.trouble or f"the payload runs in the origin {x.other}"
        if _cls(x.status) != _cls(page["status_code"]):
            return f"the page answered {x.status} (stored: {page['status_code']})"
        if x.stored is not None and _cls(x.stored.get("status_code")) != _cls(store["status_code"]):
            return f"the storing request was answered {x.stored.get('status_code')} (stored: {store['status_code']})"
    if max(_page_similarity(x.body, before(page)) for x in controls) < WITNESS_SIMILARITY:
        return "the page is not the one it was when the flow was stored (a login or block page, or other content)"
    if p.get("view_flow_id") and not any(x.echoed for x in controls):
        return "the harmless control text does not show on the page either: nothing was stored, or it is shown elsewhere now"
    return ""
