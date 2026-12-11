"""A visible Chromium window the user and an AI agent share.

The user watches (and types passwords / captchas / mail codes themself) while the
agent navigates, reads, clicks and types through CDP in the same window. It is the
headed mode of ``cdp.Browser`` (``--remote-debugging-pipe``, no debugging port), all
traffic goes through Blackwall's proxy, and every named session ("A", "B", ...) has its
own persistent profile under the data dir, so logins survive restarts.

Sessions live in this (web) process; ``AgentSession`` methods are serialized per session.
"""
from __future__ import annotations

import base64
import json
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Any, Optional

from blackwall import browser, cdp, config, paths

DEFAULT_VIEWPORT = (1400, 900)
NAV_TIMEOUT = 30.0
MAX_TEXT = 20000
MAX_SIDE = 4000            # viewport / full-page screenshot width limit (px)
MAX_FULL_HEIGHT = 12000    # full-page screenshot height limit (px)
CLIP = 200                 # page-controlled url/title/dialog text is clipped to this
LIST_LOCK_WAIT = 2.0       # Manager.list does not wait longer than this behind a running action

_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")

# key name -> (key, code, windowsVirtualKeyCode, text)
_KEYS: dict[str, tuple[str, str, int, str]] = {
    "enter": ("Enter", "Enter", 13, "\r"),
    "tab": ("Tab", "Tab", 9, ""),
    "escape": ("Escape", "Escape", 27, ""),
    "esc": ("Escape", "Escape", 27, ""),
    "backspace": ("Backspace", "Backspace", 8, ""),
    "delete": ("Delete", "Delete", 46, ""),
    "space": (" ", "Space", 32, " "),
    "arrowup": ("ArrowUp", "ArrowUp", 38, ""),
    "arrowdown": ("ArrowDown", "ArrowDown", 40, ""),
    "arrowleft": ("ArrowLeft", "ArrowLeft", 37, ""),
    "arrowright": ("ArrowRight", "ArrowRight", 39, ""),
    "home": ("Home", "Home", 36, ""),
    "end": ("End", "End", 35, ""),
    "pageup": ("PageUp", "PageUp", 33, ""),
    "pagedown": ("PageDown", "PageDown", 34, ""),
}


class AgentBrowserError(Exception):
    """A user-facing failure (bad selector, no such session, ...)."""


# Resolve the click target in the page: scroll it into view, return its centre in viewport px.
_FIND_JS = r"""
(function (sel, text) {
  function visible(e) {
    var r = e.getBoundingClientRect(), cs = getComputedStyle(e);
    return r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none';
  }
  var el = null;
  if (sel) { el = document.querySelector(sel); }
  else {
    var want = text.trim().toLowerCase(), best = null, bestLen = 1e9;
    var all = document.querySelectorAll('a,button,input,select,textarea,label,summary,[role=button],[role=link],[onclick],*');
    for (var i = 0; i < all.length; i++) {
      var e = all[i];
      if (!visible(e)) continue;
      var t = ((e.innerText || e.value || e.getAttribute('aria-label') || e.title || e.placeholder || '') + '').trim().toLowerCase();
      if (t.indexOf(want) < 0) continue;
      if (t.length < bestLen) { best = e; bestLen = t.length; }
    }
    el = best;
  }
  if (!el) return null;
  el.scrollIntoView({block: 'center', inline: 'center'});
  var r = el.getBoundingClientRect();
  return {x: r.left + r.width / 2, y: r.top + r.height / 2, tag: el.tagName.toLowerCase(), visible: visible(el)};
})(%s, %s)
"""

_FOCUS_JS = r"""
(function (sel, clear) {
  var el = document.querySelector(sel);
  if (!el) return false;
  el.scrollIntoView({block: 'center'});
  el.focus();
  if (clear && typeof el.select === 'function') el.select();
  else if (clear && el.isContentEditable) document.execCommand('selectAll');
  return true;
})(%s, %s)
"""


def sessions_root() -> Path:
    return paths.data_dir() / "agent-browser"


def _clip(value: Any, n: int = CLIP) -> Any:
    if isinstance(value, str) and len(value) > n:
        return value[:n] + "…"
    return value


def check_viewport(w: int, h: int) -> tuple[int, int]:
    if not (100 <= w <= MAX_SIDE and 100 <= h <= MAX_SIDE):
        raise AgentBrowserError(f"Viewport must be between 100 and {MAX_SIDE} px per side.")
    return int(w), int(h)


def _check_name(name: str) -> str:
    if not _NAME_RE.match(name or ""):
        raise AgentBrowserError("Session name must be 1-40 chars of letters, digits, '-' or '_'.")
    return name


class AgentSession:
    def __init__(self, name: str, proxy: Optional[str], viewport: tuple[int, int] = DEFAULT_VIEWPORT,
                 profile: Optional[Path] = None) -> None:
        self.name = name
        self.proxy = proxy
        self.viewport = viewport
        self.profile = profile or sessions_root() / name
        self.lock = threading.RLock()
        # Trust only the mitmproxy CA (SPKI pin); ignore all certificate errors only if there is none.
        spki = browser._ca_spki_hash(browser._mitm_ca())
        self.b = cdp.Browser(proxy, headless=False, profile_dir=str(self.profile),
                             isolate_services=False, timeout=30.0, spki=spki,
                             extra_args=["--disable-session-crashed-bubble", "--hide-crash-restore-bubble"])
        self.target: Optional[str] = None
        self.sid: Optional[str] = None
        self._recent: list[str] = []          # page targets, oldest -> newest attached/created
        self._dialogs: list[dict] = []        # JS dialogs auto-handled since the last report
        self._dlock = threading.Lock()
        try:
            self._tag_all()
            self._attach_first()
        except Exception:
            self.b.close()
            raise
        threading.Thread(target=self._watch, daemon=True, name=f"agentbrowser-{name}").start()

    # -- containment: tag every request of this browser ------------------------------
    def _tag(self, sid: str) -> None:
        """Make every request of this target carry the marker header: the proxy then keeps
        it off loopback / Blackwall's UI and requires a strict scope (see addon.py)."""
        for method, params in (("Network.enable", {}),
                               ("Network.setBypassServiceWorker", {"bypass": True}),
                               ("Network.setExtraHTTPHeaders", {"headers": {config.AGENT_HEADER: "1"}})):
            try:
                self.b.call(method, params, sid)
            except cdp.CDPError:
                if method == "Network.setExtraHTTPHeaders":
                    raise

    def _tag_all(self) -> None:
        """Auto-attach to every new tab, frame and worker (paused until tagged)."""
        self.b.call("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True})

    def _watch(self) -> None:
        """Tag auto-attached targets (new tabs, iframes, workers) and auto-handle JS dialogs."""
        mark = 0
        while self.b.alive():
            try:
                evs, mark = self.b.wait_events(mark, 1.0)
            except Exception:  # noqa: BLE001
                return
            for ev in evs:
                try:
                    self._on_event(ev)
                except Exception:  # noqa: BLE001 - one bad event must not stop the watcher
                    pass

    def _on_event(self, ev: dict) -> None:
        method, params = ev.get("method"), ev.get("params") or {}
        if method == "Target.attachedToTarget":
            sid = params["sessionId"]
            info = params.get("targetInfo") or {}
            try:
                try:
                    self._tag(sid)
                    self.b.call("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True,
                                                         "flatten": True}, sid)
                    if info.get("type") == "page":
                        self.b.call("Page.enable", {}, sid)
                        self._note_page(info.get("targetId", ""))
                except cdp.CDPError:
                    pass
            finally:
                if params.get("waitingForDebugger"):
                    try:
                        self.b.call("Runtime.runIfWaitingForDebugger", {}, sid)
                    except cdp.CDPError:
                        pass
        elif method == "Page.javascriptDialogOpening":
            kind = params.get("type", "alert")
            # alert/beforeunload are accepted (they only inform / allow leaving); confirm and
            # prompt are dismissed so a page cannot make the agent "agree" to something.
            accept = kind in ("alert", "beforeunload")
            try:
                self.b.call("Page.handleJavaScriptDialog", {"accept": accept}, ev.get("sessionId"))
            except cdp.CDPError:
                return    # already handled through another session of the same tab
            with self._dlock:
                self._dialogs.append({"type": kind, "message": _clip(params.get("message", "")),
                                      "action": "accepted" if accept else "dismissed"})
                del self._dialogs[:-10]

    def take_dialogs(self) -> list[dict]:
        with self._dlock:
            out, self._dialogs = self._dialogs, []
        return out

    def _note_page(self, target: str) -> None:
        if target:
            if target in self._recent:
                self._recent.remove(target)
            self._recent.append(target)

    # -- tabs ----------------------------------------------------------------------
    def _pages(self) -> list[dict]:
        infos = self.b.call("Target.getTargets").get("targetInfos", [])
        return [t for t in infos if t.get("type") == "page" and not t.get("url", "").startswith("devtools:")]

    def _attach(self, target: str) -> None:
        self.sid = self.b.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        self.target = target
        self._note_page(target)
        self._tag(self.sid)
        for domain in ("Page", "Runtime"):
            self.b.call(f"{domain}.enable", {}, self.sid)
        self._apply_viewport()
        try:
            self.b.call("Target.activateTarget", {"targetId": target})
        except cdp.CDPError:
            pass

    def _attach_first(self) -> None:
        pages = self._pages()
        if pages:
            self._attach(pages[0]["targetId"])
        else:
            self._attach(self.b.call("Target.createTarget", {"url": "about:blank"})["targetId"])

    def _ensure_page(self) -> str:
        """Session id of the current tab; re-attach if the tab was closed."""
        if not self.b.alive():
            raise AgentBrowserError(f"Session '{self.name}' browser window was closed; open it again.")
        pages = {t["targetId"] for t in self._pages()}
        if self.target not in pages:
            if pages:
                newest = [t for t in self._recent if t in pages]
                self._attach(newest[-1] if newest else sorted(pages)[-1])
            else:
                self._attach(self.b.call("Target.createTarget", {"url": "about:blank"})["targetId"])
        assert self.sid
        return self.sid

    def _follow_new_tab(self, before: set[str]) -> None:
        """A click may open a tab (target=_blank / window.open): follow it."""
        deadline = time.monotonic() + 0.6
        while time.monotonic() < deadline:
            new = [t["targetId"] for t in self._pages() if t["targetId"] not in before]
            if new:
                self._attach(new[-1])
                return
            time.sleep(0.1)

    def _apply_viewport(self) -> None:
        w, h = self.viewport
        self.b.call("Emulation.setDeviceMetricsOverride",
                    {"width": w, "height": h, "deviceScaleFactor": 1, "mobile": False}, self.sid)

    # -- primitives ----------------------------------------------------------------
    def _eval(self, expr: str, *, await_promise: bool = True) -> Any:
        sid = self._ensure_page()
        res = self.b.call("Runtime.evaluate", {"expression": expr, "returnByValue": True,
                                               "awaitPromise": await_promise, "userGesture": True}, sid)
        if "exceptionDetails" in res:
            d = res["exceptionDetails"]
            msg = (d.get("exception") or {}).get("description") or d.get("text", "script error")
            raise AgentBrowserError(f"JS error: {msg}")
        r = res.get("result", {})
        if r.get("subtype") == "error":
            raise AgentBrowserError(f"JS error: {r.get('description')}")
        return r.get("value")

    def info(self) -> dict:
        try:
            sid = self._ensure_page()
            url = self._eval("location.href")
            title = self._eval("document.title")
        except (cdp.CDPError, AgentBrowserError) as exc:
            return {"name": self.name, "alive": False, "error": str(exc)}
        out = {"name": self.name, "alive": True, "url": _clip(url), "title": _clip(title),
               "viewport": list(self.viewport), "profile": str(self.profile), "tabs": len(self._pages()),
               "target": self.target if sid else None}
        dialogs = self.take_dialogs()
        if dialogs:
            out["dialogs"] = dialogs   # JS dialogs that opened and were auto-handled (text is untrusted)
        return out

    # -- actions -------------------------------------------------------------------
    def nav(self, url: str, timeout: float = NAV_TIMEOUT) -> dict:
        with self.lock:
            sid = self._ensure_page()
            mark = self.b.mark()
            res = self.b.call("Page.navigate", {"url": url}, sid)
            if res.get("errorText"):
                return {**self.info(), "error": res["errorText"]}
            if not res.get("isDownload") and res.get("loaderId"):
                self.b.wait_event("Page.loadEventFired", sid, mark, timeout)
            return self.info()

    def evaluate(self, expression: str) -> Any:
        with self.lock:
            return self._eval(expression)

    def click(self, selector: Optional[str] = None, text: Optional[str] = None,
              x: Optional[float] = None, y: Optional[float] = None, double: bool = False) -> dict:
        with self.lock:
            sid = self._ensure_page()
            if selector or text:
                pos = self._eval(_FIND_JS % (json.dumps(selector or ""), json.dumps(text or "")))
                if not pos:
                    raise AgentBrowserError(f"No element found for {'selector ' + repr(selector) if selector else 'text ' + repr(text)}.")
                x, y = pos["x"], pos["y"]
            elif x is None or y is None:
                raise AgentBrowserError("Give a selector, text, or both x and y.")
            before = {t["targetId"] for t in self._pages()}
            n = 2 if double else 1
            for typ, extra in (("mouseMoved", {}), ("mousePressed", {"button": "left", "clickCount": n}),
                               ("mouseReleased", {"button": "left", "clickCount": n})):
                self.b.call("Input.dispatchMouseEvent", {"type": typ, "x": x, "y": y, **extra}, sid)
            self._follow_new_tab(before)
            time.sleep(0.15)
            return {"clicked": {"x": round(x, 1), "y": round(y, 1)}, **self.info()}

    def type(self, text: str, selector: Optional[str] = None, clear: bool = False,
             submit: bool = False) -> dict:
        with self.lock:
            sid = self._ensure_page()
            if selector:
                if not self._eval(_FOCUS_JS % (json.dumps(selector), "true" if clear else "false")):
                    raise AgentBrowserError(f"No element found for selector {selector!r}.")
            elif clear:
                self._eval("document.activeElement && document.activeElement.select && document.activeElement.select()")
            if clear and text == "":
                self.b.call("Input.dispatchKeyEvent", {"type": "keyDown", "key": "Backspace", "code": "Backspace",
                                                       "windowsVirtualKeyCode": 8}, sid)
                self.b.call("Input.dispatchKeyEvent", {"type": "keyUp", "key": "Backspace", "code": "Backspace",
                                                       "windowsVirtualKeyCode": 8}, sid)
            elif text:
                self.b.call("Input.insertText", {"text": text}, sid)
            if submit:
                self.key("Enter")
            return {"typed": len(text), **self.info()}

    def key(self, name: str) -> dict:
        with self.lock:
            sid = self._ensure_page()
            spec = _KEYS.get(name.lower())
            if spec is None:
                if len(name) != 1:
                    raise AgentBrowserError(f"Unknown key {name!r}; use one of {sorted(set(_KEYS))} or a single character.")
                spec = (name, "Key" + name.upper() if name.isalpha() else "", ord(name.upper()), name)
            key, code, vk, text = spec
            base = {"key": key, "code": code, "windowsVirtualKeyCode": vk, "nativeVirtualKeyCode": vk}
            self.b.call("Input.dispatchKeyEvent", {"type": "keyDown", **base, **({"text": text} if text else {})}, sid)
            self.b.call("Input.dispatchKeyEvent", {"type": "keyUp", **base}, sid)
            time.sleep(0.1)
            return {"key": key, **self.info()}

    def screenshot(self, width: Optional[int] = None, height: Optional[int] = None,
                   full_page: bool = False) -> dict:
        with self.lock:
            sid = self._ensure_page()
            if width or height:
                w = int(width or self.viewport[0])
                h = int(height or self.viewport[1])
                self.viewport = check_viewport(w, h)
                self._apply_viewport()   # persists for the session (re-applied on tab changes)
            params: dict[str, Any] = {"format": "png"}
            if full_page:
                m = self.b.call("Page.getLayoutMetrics", {}, sid)
                cs = m.get("cssContentSize") or m.get("contentSize") or {}
                params.update(captureBeyondViewport=True, clip={
                    "x": 0, "y": 0, "width": min(cs.get("width", self.viewport[0]), MAX_SIDE),
                    "height": min(cs.get("height", self.viewport[1]), MAX_FULL_HEIGHT), "scale": 1})
            data = self.b.call("Page.captureScreenshot", params, sid)["data"]
            return {"png_base64": data, "viewport": list(self.viewport), "bytes": len(base64.b64decode(data))}

    def text(self, selector: Optional[str] = None, max_chars: int = MAX_TEXT) -> dict:
        with self.lock:
            expr = ("(document.querySelector(%s)||{}).innerText" % json.dumps(selector)
                    if selector else "document.body ? document.body.innerText : ''")
            value = self._eval(expr)
            if value is None:
                raise AgentBrowserError(f"No element found for selector {selector!r}.")
            total = len(value)
            if max_chars > 0 and total > max_chars:
                value = value[:max_chars]
            return {"text": value, "chars": total, "truncated": max_chars > 0 and total > max_chars, **self.info()}

    def close(self) -> None:
        with self.lock:
            self.b.close()


class Manager:
    def __init__(self) -> None:
        self._sessions: dict[str, AgentSession] = {}
        self._lock = threading.Lock()

    def open(self, name: str, url: Optional[str], proxy: Optional[str],
             viewport: Optional[tuple[int, int]] = None) -> dict:
        _check_name(name)
        if not browser.find_browser():
            raise browser.BrowserNotFound("No Chromium/Chrome found on the system (install chromium or google-chrome).")
        with self._lock:
            s = self._sessions.get(name)
            if s is not None and not s.b.alive():
                self._sessions.pop(name, None)
                try:
                    s.b.close()      # reap the process, close pipes and the log
                except Exception:  # noqa: BLE001
                    pass
                s = None
            if s is None:
                if viewport:
                    check_viewport(*viewport)
                try:
                    s = AgentSession(name, proxy, viewport or DEFAULT_VIEWPORT)
                except cdp.CDPError as exc:
                    raise AgentBrowserError(f"Could not start the browser: {exc}")
                self._sessions[name] = s
        if url:
            return s.nav(url)
        with s.lock:
            return s.info()

    def get(self, name: str) -> AgentSession:
        s = self._sessions.get(name)
        if s is None or not s.b.alive():
            raise AgentBrowserError(f"No open agent browser named '{name}'. Open it first.")
        return s

    def list(self) -> list[dict]:
        out = []
        for name, s in list(self._sessions.items()):
            if not s.b.alive():
                out.append({"name": name, "alive": False})
                continue
            if not s.lock.acquire(timeout=LIST_LOCK_WAIT):
                out.append({"name": name, "alive": True, "busy": True})   # an action is still running
                continue
            try:
                out.append(s.info())
            finally:
                s.lock.release()
        return out

    def close(self, name: str) -> bool:
        with self._lock:
            s = self._sessions.pop(name, None)
        if s is None:
            return False
        s.close()
        return True

    def forget(self, name: str) -> dict:
        """Close the session and delete its persistent profile (logins, cookies, history)."""
        _check_name(name)
        closed = self.close(name)
        prof = sessions_root() / name
        existed = prof.exists()
        if existed:
            shutil.rmtree(prof, ignore_errors=True)
        return {"closed": closed, "profile_deleted": existed and not prof.exists()}

    def close_all(self) -> None:
        for name in list(self._sessions):
            try:
                self.close(name)
            except Exception:  # noqa: BLE001
                pass


manager = Manager()
