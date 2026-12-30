"""One page in a throw-away headless Chromium, for the engine itself: ``browse_page`` (web/browse_routes.py) and the
``script_run`` proof (proof/scriptrun_run.py).

The browser never touches the network. Every request it wants to make (pages, redirect hops, frames, scripts, fetch, workers,
service workers, beacons, prefetch) is paused (CDP ``Fetch``, for the whole browser, switched on before the first page
exists) and handed to ``fetch``, a function of the caller, which sends it by the engine's own rules and gives the answer
back, or raises ``Refused``. A redirect goes back to the browser, so its next hop is paused and judged like any request.
What CDP cannot pause (WebSocket, a preconnect, whatever a later Chromium adds) goes to the browser's proxy, and that is
``DeadEnd``: a socket of ours that answers 403 and never connects anywhere. ``cdp.Browser`` keeps names from being looked up
and WebRTC from sending around the proxy. So a request the caller did not send does not leave the machine.

The profile is new and empty each time and deleted with the browser; no person's or agent browser's profile is opened."""
from __future__ import annotations

import base64
import contextlib
import contextvars
import json
import socket
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, wait
from typing import Any, Callable, NamedTuple, Optional
from urllib.parse import urlsplit

from blackwall import cdp
from blackwall.agentbrowser import _FIND_JS, _FOCUS_FN, _KEYS, _PICK_JS
from blackwall.jscrawl import _Page

MAX_AT_ONCE = 3                 # browsers of this kind the engine runs at the same time
WORKERS = 6                     # requests of one page sent at the same time, as a browser does per host
MAX_PAGE_BODY = 8 * 1024 * 1024
QUIET_S = 6.0                   # the longest wait for a page to stop asking for things, after its load and after each step
HOLD_S = 5.0                    # after the deadline: the browser is killed, whatever it is doing
SKIPPED_TYPES = ("Font", "Media")           # they show nothing to a reader of text and cost a request each
_NOT_PASSED = frozenset({"content-length", "content-encoding", "transfer-encoding", "connection", "keep-alive"})
_slots = threading.BoundedSemaphore(MAX_AT_ONCE)


class Refused(Exception):
    """The caller did not send this request; the text says why and may be shown."""


class HeadlessError(Exception):
    """The browser could not do what was asked (no such element, not started, out of time)."""


class Request(NamedTuple):
    method: str
    url: str
    headers: list[tuple[str, str]]
    body: Optional[bytes]
    kind: str                   # CDP resource type: Document, Script, XHR, ...


class Answer(NamedTuple):
    status: int
    headers: list[tuple[bytes, bytes]]
    body: bytes
    flow_id: Optional[int] = None


class DeadEnd:
    """The proxy of the browser. It answers 403 to everything and notes what was asked for."""

    def __init__(self) -> None:
        self.asked: list[str] = []
        self._free = threading.BoundedSemaphore(32)
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(64)
        self.address = "http://127.0.0.1:%d" % self._sock.getsockname()[1]
        threading.Thread(target=self._serve, name="headless-dead-end", daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            if not self._free.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn: socket.socket) -> None:
        try:
            with conn, contextlib.suppress(OSError):
                conn.settimeout(5)
                words = conn.recv(4096).split(b"\r\n", 1)[0].decode("latin-1").split(" ")
                if len(words) > 1 and len(self.asked) < 50:     # (an idle preconnect says nothing)
                    self.asked.append(" ".join(words[:2])[:300])
                conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        finally:
            self._free.release()

    def close(self) -> None:
        with contextlib.suppress(OSError):          # accept() of the other thread returns only after a shutdown
            self._sock.shutdown(socket.SHUT_RDWR)
        self._sock.close()


def web_url(url: str) -> bool:
    """Only http(s) with a host is a page to open: no file:, data:, javascript:, chrome:, view-source: ..."""
    try:
        u = urlsplit(url)
        return u.scheme.lower() in ("http", "https") and bool(u.hostname)
    except ValueError:
        return False


def host_of(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


# What is on the page, read in a world of its own: the page's scripts cannot have changed the functions used here.
STATE_JS = r"""
((maxText, maxItems) => {
  const cut = (s, n) => { s = String(s || "").replace(/\s+/g, " ").trim(); return s.length > n ? s.slice(0, n) + "…" : s; };
  const one = (s) => { try { return document.querySelectorAll(s).length === 1; } catch (e) { return false; } };
  const path = (e) => {
    if (e.id && one("#" + CSS.escape(e.id))) return "#" + CSS.escape(e.id);
    const name = e.getAttribute("name"), tag = e.localName;
    if (name && one(`${tag}[name=${JSON.stringify(name)}]`)) return `${tag}[name=${JSON.stringify(name)}]`;
    const parts = [];
    for (let n = e; n && n.nodeType === 1 && parts.length < 12; n = n.parentElement) {
      if (n.id && one("#" + CSS.escape(n.id))) { parts.unshift("#" + CSS.escape(n.id)); break; }
      const same = n.parentElement ? [...n.parentElement.children].filter((c) => c.localName === n.localName) : [n];
      parts.unshift(CSS.escape(n.localName) + (same.length > 1 ? `:nth-of-type(${same.indexOf(n) + 1})` : ""));
    }
    return parts.join(" > ");
  };
  const all = document.querySelectorAll("a[href], button, input:not([type=hidden]), select, textarea, [onclick], [role=button], [role=link], [role=tab], [contenteditable]");
  const items = [];
  let more = 0;
  for (const e of all) {
    const r = e.getBoundingClientRect(), cs = getComputedStyle(e);
    if (!r.width || !r.height || cs.visibility === "hidden") continue;
    if (items.length >= maxItems) { more++; continue; }
    const o = { tag: e.localName, selector: path(e) };
    for (const k of ["type", "name", "placeholder", "href"]) { const v = e.getAttribute(k); if (v) o[k] = cut(v, 200); }
    const text = cut(e.innerText || e.getAttribute("aria-label") || e.getAttribute("title"), 80);
    if (text) o.text = text;
    if (e.disabled) o.disabled = true;
    items.push(o);
  }
  const text = document.body ? document.body.innerText : "";
  return { url: location.href, title: cut(document.title, 200), text: text.slice(0, maxText), chars: text.length,
           elements: items, more, frames: [...document.querySelectorAll("iframe, frame")].slice(0, 20).map((f) => cut(f.src || "(srcdoc)", 300)) };
})(%d, %d)
"""


class Headless:
    """Use as a context manager. ``fetch`` is called in worker threads, each in a copy of the context of the thread that
    made this object. ``stopped``: asked again and again; a text ends the visit. ``frame_script``: runs first in every
    document, with the function ``binding`` in its window; what it is called with is in ``calls``. ``hold``: a request that is
    not sent or failed stays without an answer, so that nothing on the page can take our refusal for an error of the site."""

    def __init__(self, fetch: Callable[[Request], Answer], *, total_s: float, max_requests: int,
                 stopped: Callable[[], str] = lambda: "", skip: tuple[str, ...] = SKIPPED_TYPES,
                 frame_script: str = "", binding: str = "", hold: bool = False) -> None:
        self.fetch, self.max_requests, self.stopped, self.skip = fetch, max_requests, stopped, skip
        self.frame_script, self.binding, self.hold = frame_script, binding, hold
        self.deadline = time.monotonic() + total_s
        self.requests: list[dict] = []          # what was sent, in the order of the answers
        self.blocked: list[dict] = []           # what was not: {url, kind, reason}
        self.console: list[dict] = []
        self.dialogs: list[dict] = []
        self.popups: list[str] = []
        self.calls: list[dict] = []             # of the binding: {payload, origin}, the origin as the browser says it
        self.ended = ""                         # why the visit was broken off
        self.asked = 0
        self._context = contextvars.copy_context()
        self._lock = threading.Lock()
        self._done = threading.Event()
        self._work: set[Future] = set()
        self._worlds: dict[tuple, str] = {}
        self.b: Any = None

    # -- life ----------------------------------------------------------------------
    def __enter__(self) -> "Headless":
        if not _slots.acquire(timeout=max(0.0, min(20.0, self.left()))):
            raise HeadlessError(f"{MAX_AT_ONCE} headless pages are open already; try again in a moment")
        try:
            self.dead_end = DeadEnd()
            try:
                self._start()
            except BaseException:
                self.close()
                raise
        except BaseException:
            _slots.release()
            raise
        return self

    def _start(self) -> None:
        self.b = cdp.Browser(self.dead_end.address, timeout=max(5.0, self.left()), dismiss_dialogs=True)
        self._killer = threading.Timer(max(0.0, self.left()) + HOLD_S, self._kill)
        self._killer.daemon = True
        self._killer.start()
        self._pool = ThreadPoolExecutor(WORKERS, thread_name_prefix="headless-fetch")
        self.b.call("Fetch.enable", {"patterns": [{"urlPattern": "*"}]})        # before there is a page
        self.b.call("Target.setDiscoverTargets", {"discover": True})
        self.session = self.b.new_page()
        self.target = self.b.call("Target.getTargetInfo", {}, self.session)["targetInfo"]["targetId"]
        self.page = _Page(self.b, self.session)
        self._prepare(self.session)
        threading.Thread(target=self._context.copy().run, args=(self._pump, self.b.mark()), name="headless-pump",
                         daemon=True).start()

    def _prepare(self, session: str) -> None:
        """A page or a frame that runs in a process of its own, before its first script."""
        self.b.call("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True}, session, timeout=5)
        if self.binding:
            self.b.call("Runtime.addBinding", {"name": self.binding}, session, timeout=5)
        if self.frame_script:
            self.b.call("Page.addScriptToEvaluateOnNewDocument", {"source": self.frame_script}, session, timeout=5)

    def _kill(self) -> None:
        self.ended = self.ended or "out of time"
        if self.b is not None:
            with contextlib.suppress(OSError):
                self.b.proc.kill()

    def close(self) -> None:
        self._done.set()
        with contextlib.suppress(AttributeError):       # (it did not get that far)
            self._killer.cancel()
        with contextlib.suppress(AttributeError):
            self._pool.shutdown(wait=False, cancel_futures=True)
        try:
            if self.b is not None:
                self.b.close()
        finally:
            self.dead_end.close()

    def __exit__(self, *exc) -> None:
        try:
            self.close()
            with self._lock:
                work = set(self._work)
            wait(work, timeout=3)                       # what is on the wire: its row and its charge belong to this call
        finally:
            _slots.release()

    def over(self) -> str:
        """Why nothing more may be sent for this page ("" = it is still open)."""
        return self.ended or ("the page was closed" if self._done.is_set() else "")

    def left(self) -> float:
        return self.deadline - time.monotonic()

    def _within(self, most: float) -> float:
        """At most ``most`` seconds, and no longer than the visit may last. Raises when it is over."""
        if self.ended:
            raise HeadlessError(self.ended)
        if self.left() <= 0.2:
            self.ended = "out of time"
            raise HeadlessError(self.ended)
        return min(most, self.left())

    # -- what the browser says -----------------------------------------------------------
    def _pump(self, mark: int) -> None:
        """The one reader of the browser's events. A request it does not get to stays paused: nothing is sent."""
        while not self._done.is_set():
            evs, mark = self.b.wait_events(mark, 0.25)
            if not self.ended and (why := self.stopped()):
                self.ended = why
            for e in evs:
                with contextlib.suppress(cdp.CDPError):         # its page or frame is gone
                    self._event(e.get("method") or "", e.get("params") or {}, e.get("sessionId"))
            if not self.b.alive():
                self.ended = self.ended or "the browser ended"
                return

    def _event(self, method: str, p: dict, session: Optional[str]) -> None:
        if method == "Fetch.requestPaused":
            self._paused(p, session)
        elif method == "Target.attachedToTarget":
            self._attached(p)
        elif method == "Target.targetCreated":
            t = p.get("targetInfo") or {}
            if t.get("type") == "page" and t.get("openerId"):       # a window a click opened: reported, not followed
                self.b.call("Target.closeTarget", {"targetId": t["targetId"]}, timeout=3)
        elif method == "Page.windowOpen":
            self._keep(self.popups, str(p.get("url") or ""), 10)
        elif method == "Page.javascriptDialogOpening":
            self._keep(self.dialogs, {"type": p.get("type"), "message": str(p.get("message") or "")[:500], "url": p.get("url")}, 20)
        elif method == "Runtime.consoleAPICalled":
            words = [str(a.get("value", a.get("description", a.get("unserializableValue", a.get("type"))))) for a in p.get("args") or ()]
            self._keep(self.console, {"level": p.get("type"), "text": " ".join(words)[:500]}, 40)
        elif method == "Runtime.exceptionThrown":
            d = p.get("exceptionDetails") or {}
            self._keep(self.console, {"level": "exception", "text": str((d.get("exception") or {}).get("description") or d.get("text"))[:500]}, 40)
        elif method == "Network.webSocketCreated":
            self._block(str(p.get("url")), "WebSocket", "WebSocket connections are not possible in this browser")
        elif method == "Runtime.executionContextCreated":
            c = p.get("context") or {}
            self._worlds[session, c.get("id")] = str(c.get("origin"))
        elif method == "Runtime.bindingCalled" and p.get("name") == self.binding:
            self._keep(self.calls, {"payload": str(p.get("payload")), "origin": self._worlds.get((session, p.get("executionContextId")))}, 200)

    @staticmethod
    def _keep(rows: list, row: Any, most: int) -> None:
        if len(rows) < most:
            rows.append(row)

    def _attached(self, p: dict) -> None:
        new, kind = p["sessionId"], (p.get("targetInfo") or {}).get("type")
        try:
            for domain in ("Runtime", "Network") + (("Page",) if kind == "iframe" else ()):
                with contextlib.suppress(cdp.CDPError):
                    self.b.call(f"{domain}.enable", {}, new, timeout=3)
            if kind == "iframe":
                self._prepare(new)
        finally:
            self.b.call("Runtime.runIfWaitingForDebugger", {}, new, timeout=3)

    def _block(self, url: str, kind: str, reason: str) -> None:
        with self._lock:
            self._keep(self.blocked, {"url": url, "kind": kind, "reason": reason}, 200)

    def _paused(self, p: dict, session: Optional[str]) -> None:
        r, rid, kind = p["request"], p["requestId"], str(p.get("resourceType"))
        url = r["url"] + (r.get("urlFragment") or "")
        if kind == "Other" and urlsplit(url).path == "/favicon.ico":      # the browser's own wish, for a tab nobody sees
            return self._fail(rid, session)
        why = "" if web_url(url) else "only http and https are loaded"
        if not why and kind in self.skip:
            why = f"{kind.lower()} files are not loaded"
        if not why and self.ended:
            why = self.ended
        if not why:
            self.asked += 1
            if self.asked > self.max_requests:
                why = f"the limit of {self.max_requests} requests for one call is reached"
        if why:
            self._block(url, kind, why)
            return self._refuse(rid, session)
        body: Optional[bytes] = (r.get("postData") or "").encode("utf-8", "surrogatepass") or None
        parts = r.get("postDataEntries") or []
        if parts and all(x.get("bytes") for x in parts):
            body = b"".join(base64.b64decode(x["bytes"]) for x in parts)
        elif r.get("hasPostData") and (parts or body is None):
            self._block(url, kind, "its body is a file or a stream, which cannot be read here")
            return self._refuse(rid, session)
        req = Request(str(r["method"]), url.split("#", 1)[0], [(str(k), str(v)) for k, v in (r.get("headers") or {}).items()], body, kind)
        try:
            job = self._pool.submit(self._context.copy().run, self._serve, req, rid, session)
        except RuntimeError:                    # closing
            return None
        with self._lock:
            self._work.add(job)
        job.add_done_callback(self._work.discard)

    def _refuse(self, rid: str, session: Optional[str], reason: str = "BlockedByClient") -> None:
        if not self.hold:
            self._fail(rid, session, reason)

    def _fail(self, rid: str, session: Optional[str], reason: str = "BlockedByClient") -> None:
        with contextlib.suppress(cdp.CDPError):
            self.b.call("Fetch.failRequest", {"requestId": rid, "errorReason": reason}, session, timeout=5)

    def _serve(self, req: Request, rid: str, session: Optional[str]) -> None:
        row = {"method": req.method, "url": req.url, "kind": req.kind}
        try:
            if why := self.over():
                raise Refused(why)
            a = self.fetch(req)
        except Refused as exc:
            self._block(req.url, req.kind, str(exc))
            return self._refuse(rid, session)
        except Exception as exc:  # noqa: BLE001 - whatever went wrong, the browser gets no answer and the page goes on
            with self._lock:
                self.requests.append(row | {"error": f"{type(exc).__name__}: {exc}"[:300]})
            return self._refuse(rid, session, "Failed")
        with self._lock:
            self.requests.append(row | {"status": a.status, "flow_id": a.flow_id})
        if len(a.body) > MAX_PAGE_BODY:
            self._block(req.url, req.kind, f"its answer is larger than {MAX_PAGE_BODY} bytes")
            return self._refuse(rid, session)
        lines = [k + b": " + v for k, v in a.headers if k.lower().decode("latin-1") not in _NOT_PASSED]
        with contextlib.suppress(cdp.CDPError):         # the page does not wait for it any more
            self.b.call("Fetch.fulfillRequest", {
                "requestId": rid, "responseCode": a.status, "body": base64.b64encode(a.body).decode("ascii"),
                **({"binaryResponseHeaders": base64.b64encode(b"\0".join(lines)).decode("ascii")} if lines else {})}, session, timeout=15)
        return None

    # -- what the caller does --------------------------------------------------------------
    def set_cookies(self, origin: str, cookies: list[tuple[str, str]]) -> None:
        secure = origin.lower().startswith("https:")
        self.b.call("Storage.setCookies", {"cookies": [
            {"name": n, "value": v, "url": origin.rstrip("/") + "/", "path": "/", "secure": secure} for n, v in cookies]})

    def open(self, url: str, load_s: float = 30.0, until: Callable[[], Any] = lambda: False) -> str:
        """Open the page and wait until it is quiet, or ``until`` is true. Returns why it did not open ("" = it did)."""
        if not web_url(url):
            raise HeadlessError("only http and https addresses are opened")
        mark = self.b.mark()
        res = self.b.call("Page.navigate", {"url": url}, self.session, timeout=self._within(load_s))
        self.page.frame = res.get("frameId") or self.target
        if res.get("errorText"):
            return str(res["errorText"])
        end = time.monotonic() + self._within(load_s)
        while res.get("loaderId") and time.monotonic() < end and not self.ended and not until() \
                and not self.b.wait_event("Page.loadEventFired", self.session, mark, 0.5):
            pass
        if not until():
            self.settle(mark, load=False)
        return ""

    def settle(self, mark: int, load: Optional[bool] = None) -> None:
        """Until no request is on its way; a page that never stops asking (it polls) is taken as it is after ``QUIET_S``."""
        self.page.settle(mark, self._within(QUIET_S), load=load)

    def _world(self) -> int:
        """A script world of ours in the open document."""
        frame = self.b.call("Page.getFrameTree", {}, self.session, timeout=self._within(10))["frameTree"]["frame"]["id"]
        return self.b.call("Page.createIsolatedWorld", {"frameId": frame, "worldName": "bw"}, self.session, timeout=self._within(10))["executionContextId"]

    def _run(self, expression: str, most: float = 10.0, *, world: Optional[int] = None, by_value: bool = True) -> dict:
        most = self._within(most)
        res = self.b.call("Runtime.evaluate", {
            "expression": expression, "returnByValue": by_value, "awaitPromise": True, "userGesture": world is not None,
            "timeout": int(most * 1000), **({"contextId": world} if world else {})}, self.session, timeout=most + 1)
        if "exceptionDetails" in res:
            d = res["exceptionDetails"]
            raise HeadlessError("JS error: " + str((d.get("exception") or {}).get("description") or (d.get("exception") or {}).get("value")
                                                   or d.get("text"))[:500])
        return res.get("result") or {}

    def script(self, expression: str, most: float = 15.0) -> Any:
        """The value of an expression in the page's own world (a promise is awaited)."""
        mark = self.b.mark()
        r = self._run(expression, most)
        self.settle(mark)
        return r.get("value", r.get("unserializableValue"))

    def state(self, max_text: int, max_items: int) -> dict:
        return self._run(STATE_JS % (max_text, max_items), world=self._world()).get("value") or {}

    def click(self, selector: str = "", text: str = "") -> dict:
        what = f"selector {selector!r}" if selector else f"text {text!r}"
        pos = self._run(_FIND_JS % (json.dumps(selector), json.dumps(text)), world=self._world()).get("value")
        if not pos:
            raise HeadlessError(f"no element found for {what}")
        if pos.get("error"):
            raise HeadlessError(f"nothing clicked: {pos['error']} for {what}")
        mark = self.b.mark()
        for kind, extra in (("mouseMoved", {}), ("mousePressed", {"button": "left", "clickCount": 1}),
                            ("mouseReleased", {"button": "left", "clickCount": 1})):
            self.b.call("Input.dispatchMouseEvent", {"type": kind, "x": pos["x"], "y": pos["y"], **extra}, self.session, timeout=self._within(10))
        self.settle(mark)
        return {"clicked": pos["tag"]} | ({"warning": f"<{str(pos['covered_by'])[:120]}> lies on it and got the click"} if pos.get("covered_by") else {})

    def type(self, text: str, selector: str = "", enter: bool = False) -> dict:
        """Replace what is in the field with ``text``."""
        el = self._run(_PICK_JS % json.dumps(selector), world=self._world(), by_value=False)
        if el.get("type") != "object" or not el.get("objectId"):
            raise HeadlessError(f"nothing typed: {el.get('value') or 'no element'}" + (f" for selector {selector!r}" if selector else ""))
        got = self.b.call("Runtime.callFunctionOn", {
            "objectId": el["objectId"], "functionDeclaration": _FOCUS_FN, "returnByValue": True, "userGesture": True,
            "arguments": [{"value": True}]}, self.session, timeout=self._within(10)).get("result", {}).get("value") or {}
        if not got.get("focused"):
            raise HeadlessError("nothing typed: the field could not be focused")
        mark = self.b.mark()
        self.b.call("Input.insertText", {"text": text}, self.session, timeout=self._within(10))
        if enter:
            self.press("enter")
        self.settle(mark)
        return {"typed": len(text), "into": got.get("tag")}

    def press(self, name: str) -> None:
        key, code, number, text = _KEYS[name]
        base = {"key": key, "code": code, "windowsVirtualKeyCode": number}
        self.b.call("Input.dispatchKeyEvent", {"type": "keyDown", **base, **({"text": text} if text else {})}, self.session, timeout=self._within(10))
        self.b.call("Input.dispatchKeyEvent", {"type": "keyUp", **base}, self.session, timeout=self._within(10))

    def wait(self, seconds: float = 0.0, selector: str = "") -> dict:
        """``seconds`` long, or until an element for ``selector`` is there."""
        end = time.monotonic() + self._within(seconds)
        while time.monotonic() < end:
            if selector:
                world = self._world()
                if self._run(f"!!document.querySelector({json.dumps(selector)})", world=world).get("value"):
                    return {"found": True}
            elif self.ended:
                break
            time.sleep(min(0.2, max(0.01, end - time.monotonic())))
        return {"found": False} if selector else {"waited_s": seconds}
