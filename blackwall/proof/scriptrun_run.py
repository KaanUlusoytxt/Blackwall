"""Running a ``script_run`` proof: the engine opens the page in a browser of its own and sees its number called.

Every look is a new, empty, headless browser (``headless``) whose requests the engine sends, only reads and only to the host of
the finding. A hook, set before the first script of every document, wraps ``alert``, ``confirm`` and ``prompt`` and tells
the engine the argument and the origin of the document; the browser itself tells the origin of the calling context. Proven when
- the payload with a fresh number makes the call with the decimal value of that number, in the origin of the page, twice;
- no refusal of ours can have led to the call. Either nothing had been refused, had failed or had been kept waiting before it; the second
  round then leaves whatever the engine does not send without an answer. Or, when something had (a script of another host in the
  head is enough), the second round is stricter: a Content-Security-Policy of the engine lets only those scripts of the page's own markup
  run that are, whole, a piece of what the finding's request sent. No script of the page runs then, so none can react to a refusal.
  Pictures of other hosts are an empty picture there, so that the page can finish loading;
- neither control does (the number alone; the payload without its punctuation), and at least one was taken like the payload;
- all without any session, a global header that carries one included: what only the sender's own login shows stays a candidate.

How the page loaded when it was proven (``_page_state``) is kept: a retest may call a silent payload "fixed" only when the page
still loads that way and the number and the payload still come back wherever they did (``_no_witness``)."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import html
import json
import re
import secrets
import time
from typing import Any, NamedTuple, Optional
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit

from blackwall.proof import scriptrun
from blackwall.proof.flows import SESSION_HEADERS, _col, _headers_of, _origin_of
from blackwall.proof.replay import (
    GONE, NOT_RUN, Replayer, Stop, WITNESS_SIMILARITY, _body, _fail, _failed, _ok, _still_there,
)
from blackwall.proof.scriptrun import Visit

LOOK_S = 40.0                   # one look at the page, the browser's start included
LOAD_S = 12.0
DWELL_S = 3.0                   # after the page is quiet: timers
RETEST_DWELL_S = 10.0           # ... of a retest, whose silence means "fixed"
MAX_PAGE_REQUESTS = 80
EMPTY_PICTURE = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
READS = ("GET", "HEAD", "OPTIONS")
THE_PAGE = "the page itself"
_IDENTITY = re.compile("auth|token|key|jwt|session", re.I)
HOOK_JS = """(() => {
  const name = %s, tell = globalThis[name];
  delete globalThis[name];
  if (typeof tell !== "function" || typeof window === "undefined") return;
  const text = String, pack = JSON.stringify, origin = self.origin, top = window === window.top;
  for (const fn of ["alert", "confirm", "prompt"]) {
    const value = { [fn](message) { try { tell(pack({ fn, value: text(message), origin, top })); } catch (e) { } return fn === "prompt" ? "" : fn === "confirm" ? true : undefined; } }[fn];
    Object.defineProperty(window, fn, { value, writable: true, configurable: true, enumerable: true });
  }
  const make = Reflect.construct;
  for (const rtc of ["RTCPeerConnection", "webkitRTCPeerConnection"])
    if (window[rtc]) window[rtc] = new Proxy(window[rtc], { construct(t, args, made) { tell("WebRTC"); return make(t, args, made); } });
})()"""


class Look(NamedTuple):
    call: Optional[dict]        # {fn, top} of the call with the right number in the right origin
    other: str                  # ... of one in another origin: which
    status: Optional[int]       # of the page itself
    body: str                   # ... without the text that was put there
    stored: Optional[dict]      # the answer of the storing request
    asked: list[dict]           # what the page asked its own host for: {at, page, status, why, echo, whole}; status None: no answer (``why``)
    drawn: int                  # no call: how often the literal is in the page as the browser shows it
    trouble: str                # why a silence says nothing ("" = it does)
    seconds: float
    doubt: str = ""             # what the engine did not send before the call: the call may come from that

    @property
    def echoed(self) -> bool:
        """An answer of this look held the literal."""
        return any(r["echo"] for r in self.asked)


def _sent_texts(row: dict) -> list[str]:
    """What the finding's request sent, as a page may show it: as it is, decoded once and twice, with entities resolved."""
    body = bytes(row.get("req_body") or b"").decode("utf-8", "replace")
    texts = [str(row["url"]), body, *(v for _k, v in _headers_of(row))]

    def strings(v: Any) -> None:
        if isinstance(v, dict):
            v = list(v.values())
        if isinstance(v, list):
            for e in v:
                strings(e)
        elif isinstance(v, str):
            texts.append(v)
    try:
        strings(json.loads(body))
    except (ValueError, RecursionError):
        pass
    for _ in range(2):
        texts += [f(t) for t in texts for f in (unquote, unquote_plus)]
        texts = list(dict.fromkeys(texts))
    return list(dict.fromkeys(texts + [html.unescape(t) for t in texts]))


def _only_the_payload(codes: list[str], visit: Visit) -> str:
    """A policy under which only those of ``codes`` run that the sender wrote whole. ``onerror="show('` + payload + `')"`` is not one:
    the page's own part of it could be what reacts to a refusal."""
    lines = lambda t: t.replace("\r\n", "\n").replace("\r", "\n")         # noqa: E731 - (as the HTML parser reads them)
    sent = [lines(t) for t in _sent_texts(visit.store or {**visit.page, "url": visit.url})]
    own = [c for c in codes if any(lines(c).strip() in t for t in sent)]
    allowed = ["'sha256-" + base64.b64encode(hashlib.sha256(lines(c).encode()).digest()).decode() + "'" for c in own]
    allowed = [*allowed, "'unsafe-hashes'", "'unsafe-eval'"] if own else ["'none'"]
    return f"script-src {' '.join(allowed)}; style-src 'unsafe-inline'; font-src 'none'; frame-src 'none'; worker-src 'none'; object-src 'none'"


def _identity_headers() -> list[str]:
    """The user's global headers that log somebody in: with one, no look is a visitor's."""
    from blackwall import config
    return sorted({k for k, v in config.active_headers() if str(v).strip() and (k.strip().lower() in SESSION_HEADERS or _IDENTITY.search(k))})


def _origin(url: str) -> str:
    scheme, host, port, _path = _origin_of(url)
    host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host}" + ("" if port == {"http": 80, "https": 443}.get(scheme) else f":{port}")


def _address(method: str, url: str, literal: str) -> str:
    """What a page asks for, the same for each text it is given and from one visit to the next: no id, of the query only names and
    plain words (``?action=search&q={text}``)."""
    from blackwall import coverage
    u = urlsplit(url)
    path = "/".join("{text}" if literal in s else s for s in coverage.normalize_path(u.path).split("/"))
    query = "&".join("=".join("{text}" if literal in s else s if re.fullmatch("[A-Za-z_.-]{0,40}", s) else "{v}" for s in pair)
                     for pair in parse_qsl(u.query, keep_blank_values=True))
    return ("" if method == "GET" else f"{method} ") + path[:100] + (f"?{query[:100]}" if query else "")


def _as_shown(text: str) -> re.Pattern:
    """``text`` in an answer: as it is, or with its signs escaped for HTML (more than once, too), a script, JSON or an address."""
    def one(c: str) -> str:
        if re.fullmatch(r"\w", c, re.A):
            return c
        coded = rf"&(?:amp;){{0,3}}#?\w{{1,8}};|\\u\w{{4}}|\\x\w\w|(?:%\w\w){{{len(c.encode('utf-8', 'surrogatepass'))}}}"
        return rf"(?:\s|\+|{coded})" if c.isspace() else rf"(?:\\?{re.escape(c)}|{coded})"
    return re.compile("".join(map(one, text)))


def _without(body: bytes, text: str) -> str:
    return _as_shown(text).sub("", body.decode("utf-8", "replace"))


def _calls(h, visit: Visit, origin: str) -> tuple[Optional[dict], str]:
    """(the first call with the right number in the right origin, the origin of one elsewhere)."""
    other = ""
    for c in list(h.calls):
        try:
            got = json.loads(c["payload"])
        except ValueError:
            continue
        if not isinstance(got, dict) or got.get("value") != visit.decimal:
            continue
        if got.get("origin") == origin and c["origin"] == origin:
            return {"function": str(got.get("fn")), "frame": "page" if got.get("top") else "frame", "at": c["at"]}, ""
        other = str(got.get("origin") if got.get("origin") != origin else c["origin"])[:200]
    return None, other


def _look(rp: Replayer, p: dict, visit: Visit, count: Any, *, hold: bool = False, alone: bool = False, cookies: Any = None,
          store: bool = True, dwell: float = 0.0) -> Look:
    """Store the text (when there is something to store), open the page, wait for the call. ``hold``: what is not sent stays without
    an answer. ``alone``: and only the payload's own script may run."""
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
    shown = _as_shown(visit.text)
    page: dict[str, Any] = {}
    asked: list[dict] = []
    trouble: list[str] = []
    began = time.monotonic()

    def over() -> str:
        return h.over() or (rp.stopped() if rp.stopped is not None else "")

    def fetch(r: headless.Request) -> headless.Answer:
        first = not asked and r.kind == "Document"
        elsewhere = config.canon_host(headless.host_of(r.url)) != host
        row = {"at": THE_PAGE if first else _address(r.method.upper(), r.url, visit.literal), "page": r.kind == "Document",
               "status": None, "why": "had no answer yet when the look ended", "echo": 0, "whole": 0, "since": time.monotonic()}
        if not elsewhere:
            asked.append(row)
        if r.method.upper() not in READS:
            row["why"] = "is no read, and a proof only sends reads"
            raise headless.Refused("only reads are sent during a proof")
        if alone and elsewhere and r.kind == "Image":           # loaded whatever the page asks of it (crossorigin, its policy)
            who = next((v for k, v in r.headers if k.lower() == "origin"), "*")
            return headless.Answer(200, [(b"Content-Type", b"image/gif"), (b"Access-Control-Allow-Origin", who.encode("latin-1", "replace")),
                                         (b"Access-Control-Allow-Credentials", b"true"), (b"Cross-Origin-Resource-Policy", b"cross-origin")],
                                   EMPTY_PICTURE)
        try:
            a = send(r, first)
        except headless.Refused as exc:
            if not elsewhere and not over():
                trouble.append(f"a request of the page was not sent: {exc}")
            raise
        except OSError as exc:
            row["why"] = f"got no whole answer ({exc})"
            raise
        if len(a.body) > headless.MAX_PAGE_BODY:
            row["why"] = f"got an answer larger than {headless.MAX_PAGE_BODY} bytes, which the page was not given"
        else:
            n = a.body.count(visit.literal.encode())
            row |= {"status": a.status, "echo": n, "whole": n and len(shown.findall(a.body.decode("utf-8", "replace")))}
        if first:
            page["answer"] = a
        if alone and r.kind == "Document" and _cls(a.status) != 3:
            kind = next((v.decode("latin-1") for k, v in a.headers if k.lower() == b"content-type"), "")
            policy = _only_the_payload(h.spots(a.body, kind, visit.literal), visit)
            a = a._replace(headers=[*a.headers, (b"Content-Security-Policy", policy.encode())])
        return a

    def send(r: headless.Request, first: bool) -> headless.Answer:
        if not first:
            return browse_routes.page_fetch([host], count, over)(r)

        def note(n: int) -> None:           # the page itself is in the plan: judged, approved and charged already
            rp.sent += n
            rp.sent_cost += n * rp.costs.get(-page_id, 1)
        return browse_routes.page_fetch([host], note, over, paid=True)(r)

    name = "_" + secrets.token_hex(8)
    try:
        h = headless.Headless(fetch, total_s=min(LOOK_S, left), max_requests=MAX_PAGE_REQUESTS, stopped=rp.stopped or (lambda: ""),
                              skip=(), frame_script=HOOK_JS % json.dumps(name), binding=name, hold=hold or alone)
        with h:
            def called() -> bool:
                return _calls(h, visit, origin)[0] is not None
            if cookies:
                h.set_cookies(*cookies)
            err = h.open(visit.url, LOAD_S, called)
            end = time.monotonic() + max(dwell, DWELL_S)
            while not err and not called() and not h.ended and time.monotonic() < end:
                time.sleep(0.05)
            if called():
                time.sleep(2 * headless.NEAR_S)         # (a refusal reported a moment after the call may have come before it)
            loaded, end, drawn = h.loaded, time.monotonic(), 0
            rows = [dict(r) for r in asked]                     # (what is answered from here on, the page never saw)
            if not err and not called():
                with contextlib.suppress(headless.HeadlessError, cdp.CDPError):
                    drawn = h.shows(visit.literal)
        seconds = time.monotonic() - began
        call, other = _calls(h, visit, origin)
        if err:
            trouble.append(f"the page did not open ({err})")
        if h.ended:
            trouble.append(f"the page was broken off: {h.ended}")
        elif not loaded:
            trouble.append("the page did not finish loading in time")
        if h.lost:
            trouble.append("the page made the browser say more than the engine can read, so a request may have been missed")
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
    # a page that asks again and again is always just asking
    rows = [r for r in rows if r["status"] is not None or end - r["since"] > headless.LATE_S
            or not any(x["at"] == r["at"] and x["status"] is not None for x in rows)]
    return Look(call, other, a and a.status, _without(a.body, visit.text) if a else "", stored, rows, drawn,
                trouble[0] if trouble else ("" if a else "the page was not answered"), seconds,
                h.doubt(call["at"]) if call else "")


def _cls(status: Any) -> Optional[int]:
    return status // 100 if isinstance(status, int) else None


def _taken(control: Look, payload: Look) -> bool:
    """The control was answered like the payload and its number came back too, so its silence says something. (A refusal, of a
    GraphQL query that the control broke for example, may have status 200.)"""
    return _cls(control.status) == _cls(payload.status) and (control.echoed or not payload.echoed and payload.stored is None)


def _with_session(p: dict, rp: Replayer, visit: Visit, count: Any) -> bool:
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


_LOGGED_IN = ("a global header of the user carries an identity ({}): every page would be opened with it, and this proof is about a "
              "visitor without a session. The user can switch that header off for the proof")


def run_script_run(p: dict, rp: Replayer, before: Optional[dict] = None) -> dict:
    """``before`` (a retest): the ``page_state`` of the proof, {} without one. All four looks then, also when the payload is
    silent, and ``gone`` only with a witness."""
    from blackwall import agentpolicy, browser
    from blackwall.web.browse_routes import Tally
    if browser.find_browser() is None:
        return _fail("no Chromium/Chrome on Blackwall's machine: the engine cannot open the page", rp) | NOT_RUN
    if (names := _identity_headers()):
        return _fail(_LOGGED_IN.format(", ".join(names)), rp) | NOT_RUN
    count = Tally()
    first, value, words, second = scriptrun.build(p, rp.rows, scriptrun._rng)
    extra: dict[str, Any] = {"mode": "script_run", "stored": bool(p.get("view_flow_id")), "origin": _origin(first.url)}
    try:
        res = _run(p, rp, before, count, first, value, words, second)
    finally:
        agentpolicy.audit_page(first.url, count.sent)
    return res | extra | {"page_requests": count.sent}


def _run(p: dict, rp: Replayer, before: Optional[dict], count: Any, first: Visit, value: Visit, words: Visit, second: Visit) -> dict:
    patience = 0.0 if before is None else RETEST_DWELL_S
    a = _look(rp, p, first, count, dwell=patience)
    if a.call is None and before is None:
        if a.other:
            return _fail(f"the payload runs, but in the origin {a.other}, not in that of the page: a sandboxed or foreign frame gives "
                         f"no access to the site", rp)
        if scriptrun.has_session(p, rp.rows) and _with_session(p, rp, first, count):
            return _fail("the payload runs, but only when the page is opened with the session of the flow: the engine cannot tell "
                         "whether anybody but the sender ever gets this page. A human confirms it", rp) | {"with_session": True}
        lacks = a.trouble or next((f"{r['at']} {r['why']}" for r in a.asked if r["status"] is None), "")
        why = f" ({lacks})" if lacks else ""
        return _fail(f"the payload did not call with the engine's number{why}. Supported: alert, confirm or prompt with a plain "
                     f"number, without a click, in a page that needs no login", rp)
    controls = [value, words]
    scriptrun._rng.shuffle(controls)
    again = min(10.0, 1.5 * a.seconds)          # what the payload needed, and some more
    looks = [_look(rp, p, c, count, dwell=again) for c in controls]
    for c, got in zip(controls, looks):
        if got.call is not None or got.other:
            return _fail(f"the control also makes the call ({scriptrun.WHAT[c.what]}): the page evaluates what it is given, or the "
                         f"payload is not what runs", rp)
    # a silent payload (a retest) is looked at once more as it was; one that ran is asked whether it ran because of us
    b = _look(rp, p, second, count, hold=a.call is not None and not a.doubt, alone=bool(a.doubt),
              dwell=max(patience, again))
    if a.call is not None and b.call is not None:
        if not any(_taken(c, a) for c in looks):
            return _fail("neither control was answered like the payload (another status, or its number did not come back as the "
                         "payload's did), so their silence says nothing", rp)
        if (names := _identity_headers()):              # switched on meanwhile
            return _fail(_LOGGED_IN.format(", ".join(names)), rp)
        return _ok(f"a fresh random number of the engine's, put in the payload, was called with {a.call['function']}() in the origin of "
                   f"the page, twice, in an empty browser without a session; the number alone and the payload without its "
                   f"punctuation did nothing" + ("; the second time no script but the payload's own could run" if a.doubt else "")
                   + ". Whether the page may run scripts of its users by design is for a human to judge", rp,
                   function=a.call["function"], frame=a.call["frame"], page_state=_page_state(a, looks))
    if a.call is not None:
        more = f" ({b.trouble})" if b.trouble else ""
        if a.doubt:
            return _fail(f"the payload ran in the first round, but only after {a.doubt}, and not in the second, in which only a script "
                         f"that the payload brings along whole could run{more}: the page may have run it because of what the engine "
                         f"did not send. A human checks it in a browser", rp)
        return _fail(f"the payload ran in the first round and not in the second, in which requests to other hosts stay without an "
                     f"answer{more}", rp)
    if b.call is not None:
        return _fail("the payload ran in one of two rounds", rp)
    why = _no_witness(p, rp, before or {}, [a, b], looks, first.text.replace(first.literal, str(p["number"])))
    return _fail(why or "the payload did not run in two rounds, the page loads as it did when the finding was proven, and the payload's "
                 "number comes back wherever it did then", rp) | ({} if why else GONE)


def _back(x: Look, what: str) -> dict[str, int]:
    """Where the number (``echo``) or all of the text (``whole``) came back, and how often in one answer."""
    out: dict[str, int] = {}
    for r in x.asked:
        if r[what]:
            out[r["at"]] = max(out.get(r["at"], 0), r[what])
    return out


def _page_state(a: Look, controls: list[Look]) -> dict:
    """How the page loaded when the payload ran. ``without``: what gave it not only good answers (the classes of the answers, None:
    there was none), so the payload runs with that; ``echo``, ``whole``: where its number and all of it came back, and how often at
    least; ``opens``: the documents (these three only as far as a control asked for them too: the rest came with the payload);
    ``draws``: how often at least the page shows the number of a control."""
    own = {r["at"].split("?")[0] for c in controls for r in c.asked}
    came: dict[str, set] = {}
    for r in [*a.asked, *(r for c in controls for r in c.asked if _cls(r["status"]) != 2)]:
        came.setdefault(r["at"], set()).add(_cls(r["status"]))

    def least(what: str) -> dict[str, int]:
        return {at: min([n, *(m for c in controls if (m := _back(c, what).get(at)))]) for at, n in _back(a, what).items() if at.split("?")[0] in own}
    return {"without": {at: sorted(got, key=str) for at, got in came.items() if got != {2}}, "echo": least("echo"), "whole": least("whole"),
            "opens": sorted({r["at"] for r in a.asked if r["page"] and r["at"].split("?")[0] in own}),
            "draws": min((c.drawn for c in controls if c.drawn), default=0)}


def _no_witness(p: dict, rp: Replayer, before: dict, silent: list[Look], controls: list[Look], payload: str) -> str:
    """Why the silence of a retest may be something else than a fix ("" = nothing found): the payload may never have reached the
    page, or the page may not have come as far as it did when it was proven (``before``, its ``_page_state``)."""
    if "echo" not in before:
        return "how the page loaded when the finding was proven is not known, so the engine cannot compare: record it again as a new finding"
    for x in [*silent, *controls]:
        if x.trouble or x.other:
            return x.trouble or f"the payload runs in the origin {x.other}"
    for x in silent:
        good = {r["at"] for r in x.asked if _cls(r["status"]) == 2}
        for r in x.asked:
            now, then = _cls(r["status"]), before["without"].get(r["at"], [2])
            if (r["at"] not in good or now not in then) if 2 in then else (now not in then and None not in then):
                return (f"{r['at']} {r['why'] if now is None else 'is answered ' + str(r['status'])}, and it was answered "
                        f"{' or '.join(f'{c}xx' if c else 'not at all' for c in then)} when the finding was proven: what the payload needs may be missing")
        if (gone := [d for d in before["opens"] if not any(r["at"] == d and r["page"] for r in x.asked)]):
            return f"the page does not lead to {gone[0]} any more (a login or block page?), where it did when the finding was proven"
    row = rp.rows[p.get("view_flow_id") or p["flow_id"]]
    was = _col(row, "resp_plain")
    was = _without(bytes((was if was is not None else _col(row, "resp_body")) or b""), payload)
    like = [was, *(c.body for c in controls if _still_there(was, c.body) >= WITNESS_SIMILARITY)]
    if any(max(_still_there(b, x.body) for b in like) < WITNESS_SIMILARITY for x in silent):
        return ("the payload is answered with another page than the stored one (a filter's block page?): another payload may still run"
                if len(like) > 1 else "the page is not the one it was when the flow was stored (a login or block page, or other content)")
    if not (before["echo"] or before["draws"]):
        return ("the page never showed the payload's number, also when the finding was proven (it went to a place like eval or a javascript: "
                "address), so nothing tells a fix from a page that does not come that far any more. A human looks at the page")
    for x in silent:
        lost, cut = ([d for d, n in before[what].items() if _back(x, what).get(d, 0) < n] for what in ("echo", "whole"))
        if x.drawn < before["draws"]:
            lost.append("the page as the browser shows it")
        if lost:
            more = "" if x.stored is None else f" (storing it was answered {x.stored.get('status_code')})"
            return (f"the payload's number does not come back in {lost[0]} as often as a number did when the finding was proven{more}: "
                    f"a filter refuses this payload and another one may still run, something the page needs is missing, or the "
                    f"site now removes the whole payload, which would be a fix. A human looks at the page")
        if cut:
            return (f"the payload comes back in {cut[0]} with a part of it missing: a filter takes that part out, and another payload may "
                    f"still run. A human looks at the page")
    return ""
