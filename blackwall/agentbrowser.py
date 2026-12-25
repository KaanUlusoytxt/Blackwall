"""A visible Chromium window the user and an AI agent share.

The user watches (and types passwords / captchas / mail codes themself) while the
agent navigates, reads, clicks and types through CDP in the same window. It is the
headed mode of ``cdp.Browser`` (``--remote-debugging-pipe``, no debugging port), all
traffic goes through Blackwall's proxy, and every named session ("A", "B", ...) has its
own persistent profile under the data dir, so logins survive restarts.

Containment: the window is started with ``--proxy-server`` pointing at Blackwall's dedicated
AGENT proxy listener (``AGENT_PROXY_PORT``, default proxy port + 1; mitmproxy ``regular@<port>``).
The proxy classifies by listener, not by a header: everything this browser loads on that port
- navigations, fetch/XHR, iframes, workers, service-worker scripts, CORS preflights, restored
tabs - is refused for loopback / Blackwall's own UI and needs a STRICT scope (no scope = nothing
goes out). The browser adds no header, so pages see no extra CORS preflight and no fingerprint; the
proxy still applies the configured global (researcher) headers to in-scope requests, as on the normal listener.
Consequence of the strict scope: out-of-scope third parties (captcha, SSO / identity provider,
CDNs, analytics) are blocked too and show as BLOCKED in History; add the hosts a login really
needs to the scope first. The window refuses to open when the agent listener is not up.

Sessions live in this (web) process; ``AgentSession`` methods are serialized per session.
"""
from __future__ import annotations

import base64
import contextlib
import json
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Any, Optional

import httpx

from blackwall import browser, cdp, launch, netguard, paths
from blackwall.tools import HTTP_WS

DEFAULT_VIEWPORT = (1400, 900)
NAV_TIMEOUT = 30.0
CDP_TIMEOUT = 30.0         # default wait for one CDP call (an evaluate included)
EVAL_TIMEOUT_MAX = 120.0   # longest wait browser_eval may ask for (timeout_s)
MAX_TEXT = 20000
MAX_SIDE = 4000            # viewport / full-page screenshot width limit (px)
MAX_FULL_HEIGHT = 12000    # full-page screenshot height limit (px)
CLIP = 200                 # page-controlled url/title/dialog text is clipped to this
LIST_LOCK_WAIT = 2.0       # Manager.list does not wait longer than this behind a running action
RENDER_WAIT = 3.0          # after the load event: how long nav waits for a scripted page to show its first text
DRAW_WAIT = 1.0            # how long a click or key waits at most for the page to have drawn
DIALOG_GRACE = 3.0         # JS dialogs are auto-handled during an agent action and this long after it

_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")

# Bot-check cookies (Cloudflare, DataDome, PerimeterX/HUMAN, Akamai, Imperva/Incapsula, DDoS-Guard, AWS WAF,
# Kasada): never handed over (agent window, send_request(session_from_flow_id)). The check the human passed is
# not carried over to the automated client; if the site challenges it again, the agent stops there. Matched
# case-insensitively.
BOT_CHECK_COOKIES = frozenset({"cf_clearance", "__cf_bm", "_cfuvid", "__cflb", "datadome", "_abck", "ak_bmsc",
                               "bm_sv", "bm_sz", "bm_mi", "bm_s", "bm_so", "bm_lso", "sbsd", "reese84", "pxcts",
                               "aws-waf-token"})
BOT_CHECK_PREFIXES = ("cf_chl_", "_px", "incap_ses_", "visid_incap_", "nlbi_", "__ddg", "kp_uidz")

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


# Resolve the click target in the page: scroll it into view, return the point to click in viewport px.
# Where browser_click(selector= / text=) clicks. By text: the innermost visible element carrying the text
# (shortest text; on a tie the element inside the current best wins, since ancestors come first in document
# order and a wide wrapper with the same text is not what was meant), then its clickable ancestor if any.
# The click goes to the middle of the text itself (a Range over it) when that point lands on the element,
# else to the middle of the element's box: a link at the edge of a wide block is hit, not the block's middle.
# By selector: the first match that is visible (non-zero box, not display:none / visibility:hidden) and not
# disabled (:disabled, aria-disabled="true"), as browser_type picks its field; ``matches`` (how many) and
# ``match_index`` (0-based, document order) say which one. Matches but none fits: {error} naming why.
# The scroll is instant: a page with ``scroll-behavior: smooth`` would still be moving when the point is read.
# A point that is outside the viewport even then can hit nothing, so it is an {error} too.
_FIND_JS = r"""
(function (sel, text) {
  var CLICKABLE = 'a,button,[role=button],[role=link],input[type=submit],input[type=button],label,summary';
  // offsets in the folded text are used in the original: U+0130 is the one letter toLowerCase() makes longer
  function fold(s) { return s.replace(/\u0130/g, 'i').toLowerCase(); }
  function visible(e) {
    var r = e.getBoundingClientRect(), cs = getComputedStyle(e);
    return r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none';
  }
  function firstRect(range) {
    var rs = range.getClientRects();
    for (var i = 0; i < rs.length; i++) { if (rs[i].width > 0 && rs[i].height > 0) return rs[i]; }
    return null;
  }
  function textBox(e, want) {
    var w = document.createTreeWalker(e, NodeFilter.SHOW_TEXT), n, range = document.createRange();
    while ((n = w.nextNode())) {
      var k = fold(n.data).indexOf(want);
      if (k >= 0) {
        range.setStart(n, k); range.setEnd(n, Math.min(k + want.length, n.data.length));
        var r = firstRect(range);
        if (r) return r;
      }
    }
    range.selectNodeContents(e);       // the text spans several nodes: the first line box of the element's text
    return firstRect(range);
  }
  function why(e) {               // '' = clickable, else why not (selector path)
    var r = e.getBoundingClientRect(), cs = getComputedStyle(e);
    if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse') return 'hidden';
    if (!(r.width > 0 && r.height > 0)) return 'zero size';
    if ((e.matches && e.matches(':disabled')) || e.getAttribute('aria-disabled') === 'true') return 'disabled';
    return '';
  }
  function covering(e, x, y) {     // what gets a click at x,y instead of e ('' = e, its label or the button it is in)
    var top = document.elementFromPoint(x, y);
    if (!top || e.contains(top) || e.control === top) return '';
    var label = top.closest('label');
    if (label && (label.control === e || label.contains(e))) return '';
    if (top.contains(e) && top.matches(CLICKABLE)) return '';
    // a part that takes no pointer events (icon, text) of a menu item, tab or div: the click is its parent's. A link
    // or button that takes none is switched off: that click is still reported.
    if (top.contains(e) && !e.matches(CLICKABLE) && getComputedStyle(e).pointerEvents === 'none') return '';
    var cls = (top.getAttribute('class') || '').trim().split(/\s+/)[0];
    return top.tagName.toLowerCase() + (top.id ? '#' + top.id : '') + (cls ? '.' + cls : '');
  }
  var el = null, hit = null, want = '', matches = 0, index = -1;
  if (sel) {
    var found = document.querySelectorAll(sel), seen = {};
    matches = found.length;
    if (!matches) return null;
    for (var j = 0; j < found.length; j++) {
      var w = why(found[j]);
      if (!w) { el = found[j]; index = j; break; }
      seen[w] = (seen[w] || 0) + 1;
    }
    if (!el) {
      var parts = [];
      for (var k in seen) parts.push(seen[k] + ' ' + k);
      return {error: matches + ' element(s) match but none is visible and enabled: ' + parts.join(', ')};
    }
  }
  else {
    want = fold(text.trim());
    var best = null, bestLen = 1e9;
    var all = document.querySelectorAll('*');
    for (var i = 0; i < all.length; i++) {
      var e = all[i];
      if (!visible(e)) continue;
      var t = fold(((e.innerText || e.value || e.getAttribute('aria-label') || e.title || e.placeholder || '') + '').trim());
      if (t.indexOf(want) < 0) continue;
      if (t.length < bestLen || (t.length === bestLen && best.contains(e))) { best = e; bestLen = t.length; }
    }
    hit = best;
    el = best && (best.closest(CLICKABLE) || best);
  }
  if (!el) return null;
  el.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'});
  var r = el.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2, on = 'element';
  var box = hit && want ? textBox(hit, want) : null;
  if (box) {
    var tx = box.left + box.width / 2, ty = box.top + box.height / 2, at = document.elementFromPoint(tx, ty);
    if (at && (at === el || el.contains(at))) { x = tx; y = ty; on = 'text'; }
  }
  if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) {
    return {error: 'the ' + el.tagName.toLowerCase() + ' found is outside the viewport and cannot be scrolled into it'};
  }
  var out = {x: x, y: y, tag: el.tagName.toLowerCase(), visible: visible(el), on: on, covered_by: covering(el, x, y)};
  if (sel) { out.matches = matches; out.match_index = index; }
  return out;
})(%s, %s)
"""

# browser_type target. A selector matching several elements (``input`` on a form that starts with a Rails
# ``authenticity_token`` hidden input) used to take the first one: focus() on a hidden input does nothing, the
# text went nowhere and ``typed`` still said it was typed. Now the first VISIBLE, EDITABLE match is taken
# (hidden / disabled / readonly / zero-size / non-text inputs skipped); returns that element, or a string
# saying why none fits. Without a selector: the focused element.
_PICK_JS = r"""
(function (sel) {
  var NOT_TEXT = ['hidden','button','submit','reset','image','checkbox','radio','file','range','color'];
  function why(e) {
    var tag = e.tagName, t = (e.getAttribute('type') || 'text').toLowerCase();
    if (tag === 'INPUT' && NOT_TEXT.indexOf(t) >= 0) return t === 'hidden' ? 'hidden' : 'not a text field';
    var r = e.getBoundingClientRect(), cs = getComputedStyle(e);
    if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse') return 'hidden';
    if (!(r.width > 0 && r.height > 0)) return 'zero size';
    if (tag === 'INPUT' || tag === 'TEXTAREA') {
      if (e.disabled) return 'disabled';
      if (e.readOnly) return 'readonly';
      return '';
    }
    if (e.isContentEditable) return '';
    var role = (e.getAttribute('role') || '').toLowerCase();
    if (role === 'textbox' || role === 'searchbox' || role === 'combobox') {
      if (e.getAttribute('aria-disabled') === 'true') return 'disabled';
      if (e.getAttribute('aria-readonly') === 'true') return 'readonly';
      return '';
    }
    return 'not editable (' + tag.toLowerCase() + ')';
  }
  if (!sel) {
    var a = document.activeElement;
    if (!a || a === document.body || a === document.documentElement) return 'no element has focus';
    while (a.shadowRoot && a.shadowRoot.activeElement) a = a.shadowRoot.activeElement;   // the field, not its host
    return a;
  }
  var all = document.querySelectorAll(sel), seen = {};
  if (!all.length) return 'no element matches';
  for (var i = 0; i < all.length; i++) {
    var w = why(all[i]);
    if (!w) return all[i];
    seen[w] = (seen[w] || 0) + 1;
  }
  var parts = [];
  for (var k in seen) parts.push(seen[k] + ' ' + k);
  return all.length + ' element(s) match but none is a visible, editable field: ' + parts.join(', ');
})(%s)
"""

# Called on the picked element: focus it (selecting its content for ``clear``) and describe it.
_FOCUS_FN = r"""function (clear) {
  this.scrollIntoView({block: 'center', behavior: 'instant'});
  this.focus();
  var active = this.getRootNode().activeElement;      // inside a shadow root document.activeElement is the host
  var focused = !!active && (active === this || this.contains(active));
  if (focused && clear) {
    if (typeof this.select === 'function') this.select();
    else if (this.isContentEditable) document.execCommand('selectAll');
  }
  var field = this.tagName === 'INPUT' || this.tagName === 'TEXTAREA';
  return {focused: focused, tag: this.tagName.toLowerCase(),
          password: this.tagName === 'INPUT' && (this.type || '').toLowerCase() === 'password',
          length: field ? this.value.length : (this.innerText || '').replace(/\n$/, '').length};
}"""

# Called on the element after typing: the length of its value (never the value itself).
_LENGTH_FN = r"""function () {
  if (!this.isConnected) return -1;
  var field = this.tagName === 'INPUT' || this.tagName === 'TEXTAREA';
  return field ? this.value.length : (this.innerText || '').replace(/\n$/, '').length;
}"""


def _listening(proxy: str) -> bool:
    """Is something accepting connections on ``host:port``?"""
    host, _, port = (proxy or "").rpartition(":")
    try:
        return launch.port_open(host or "127.0.0.1", int(port))
    except ValueError:
        return False


def sessions_root() -> Path:
    return paths.data_dir() / "agent-browser"


def _clip(value: Any, n: int = CLIP) -> Any:
    if isinstance(value, str) and len(value) > n:
        return value[:n] + "…"
    return value


def _shown_url(url: str, n: int) -> str:
    """A page address for an error text: a password in its query masked (before clipping, which could hide the name)."""
    from blackwall import agentpolicy
    return _clip(agentpolicy.mask_url(url), n)


def check_viewport(w: int, h: int) -> tuple[int, int]:
    if not (100 <= w <= MAX_SIDE and 100 <= h <= MAX_SIDE):
        raise AgentBrowserError(f"Viewport must be between 100 and {MAX_SIDE} px per side.")
    return int(w), int(h)


def is_bot_check_cookie(name: str) -> bool:
    n = name.lower()
    return n in BOT_CHECK_COOKIES or n.startswith(BOT_CHECK_PREFIXES)


def handoff_cookies(cookie_headers: list[str]) -> tuple[list[tuple[str, str]], list[str]]:
    """Split the ``Cookie`` request header(s) of a recorded flow into (cookies to hand to the agent window,
    names of the bot-check cookies left out). The first value of a repeated name wins (the browser sends
    the most specific path first); a part without a name is dropped."""
    keep: list[tuple[str, str]] = []
    skipped: list[str] = []
    seen: set[str] = set()
    for header in cookie_headers:
        for part in header.split(";"):
            name, eq, value = part.strip(HTTP_WS).partition("=")
            name = name.strip(HTTP_WS)
            if not eq or not name or name in seen:
                continue
            seen.add(name)
            if is_bot_check_cookie(name):
                skipped.append(name)
            else:
                keep.append((name, value.strip(HTTP_WS)))
    return keep, sorted(skipped)


# Cookie name prefixes Chrome accepts only on a Secure cookie (matched case-insensitively, as Chrome does);
# __Host- also needs Path=/ and no Domain, which every handed-over cookie has (set_cookies).
SECURE_PREFIXES = ("__secure-", "__host-")
SECURE_PREFIX_REASON = ("a __Secure- / __Host- cookie must be Secure, which a browser accepts only from https; this "
                        "hand-over is to an http url, so it was left out (only a hand-over to an https url, from a flow "
                        "on that https origin, carries it)")
_COOKIE_CTL = re.compile(r"[\x00-\x1f\x7f;]")
MAX_COOKIE = 4096          # Chrome's limit for name + value (bytes)


def split_secure_prefixed(origin: str, cookies: list[tuple[str, str]]) -> tuple[list[tuple[str, str]], list[str]]:
    """(cookies to set, names left out): on an http ``origin`` the __Secure- / __Host- cookies, which Chrome
    refuses without Secure (and Storage.setCookies then sets none of the batch). https keeps them all."""
    if origin.lower().startswith("https:"):
        return list(cookies), []
    keep = [(n, v) for n, v in cookies if not n.lower().startswith(SECURE_PREFIXES)]
    return keep, sorted(n for n, _ in cookies if n.lower().startswith(SECURE_PREFIXES))


def cookie_problem(name: str, value: str, secure: bool) -> Optional[str]:
    """Why Chrome would refuse this cookie as set_cookies sets it, or None. Never quotes the value."""
    if name.lower().startswith(SECURE_PREFIXES) and not secure:
        return "a __Secure- / __Host- name needs a Secure cookie, which only an https url gets"
    if _COOKIE_CTL.search(name) or _COOKIE_CTL.search(value):
        return "its name or value holds a control character or ';'"
    if len(name.encode()) + len(value.encode()) > MAX_COOKIE:
        return f"name + value are longer than {MAX_COOKIE} bytes"
    if not name and not value:
        return "empty name and value"
    return None


_HANDOFF_ALT = ("send_request(session_from_flow_id=...) still works: it sends the flow's session headers as they "
                "are, without a browser")


MAX_BLOCKED_HOSTS = 10     # blocked sub-resource hosts named in a nav result
BLOCKED_NOTE = ("The agent listener blocked requests to these hosts (outside the strict scope) while the page "
                "loaded; the page may be incomplete (blank, unstyled, scripts missing) without them. Do not work "
                "around the block: ask the user to add the hosts they trust to the scope, or (captcha / SSO / CDN) "
                "to Network -> TLS pass-through.")
# How a request the agent listener refused looks to Chromium: a refused CONNECT (403 before the tunnel)
# fails with this error; a plain-http request gets the listener's own 403 with this header.
_TUNNEL_REFUSED = "net::ERR_TUNNEL_CONNECTION_FAILED"
_BLOCK_HEADER = ("x-blackwall", "blocked-out-of-scope")


def blocked_hosts(events: list[dict], block_reason=None) -> tuple[list[dict], int]:
    """Hosts whose sub-resources the agent listener refused, from one tab's CDP Network events.

    A request counts when Chromium got the listener's blocked answer (``X-Blackwall: blocked-out-of-scope``),
    or its tunnel was refused (``ERR_TUNNEL_CONNECTION_FAILED``) and the host is one the agent rules block
    (``config.agent_block_reason``; so an upstream failure of an in-scope host is not reported).
    Returns ([{"host", "requests"}] most requests first, at most MAX_BLOCKED_HOSTS; number of hosts left out).
    Only names hosts: nothing is opened or allowed here."""
    if block_reason is None:
        from blackwall import config
        block_reason = config.agent_block_reason
    from urllib.parse import urlsplit
    urls: dict[str, str] = {}
    counts: dict[str, int] = {}
    seen: set[str] = set()

    def host_of(rid: str) -> str:
        try:
            return (urlsplit(urls.get(rid, "")).hostname or "").lower()
        except ValueError:
            return ""

    def hit(rid: str, host: str) -> None:
        if host and rid not in seen:
            seen.add(rid)
            counts[host] = counts.get(host, 0) + 1

    for ev in events:
        m, p = ev.get("method"), ev.get("params") or {}
        rid = p.get("requestId", "")
        if m == "Network.requestWillBeSent":
            urls[rid] = (p.get("request") or {}).get("url", "")
        elif m == "Network.responseReceived":
            resp = p.get("response") or {}
            if not urls.get(rid):
                urls[rid] = resp.get("url", "")
            hdrs = {str(k).lower(): str(v).lower() for k, v in (resp.get("headers") or {}).items()}
            if resp.get("status") == 403 and hdrs.get(_BLOCK_HEADER[0]) == _BLOCK_HEADER[1]:
                hit(rid, host_of(rid))
        elif m == "Network.loadingFailed":
            if p.get("errorText") == _TUNNEL_REFUSED:
                host = host_of(rid)
                try:
                    blocked = bool(host) and block_reason(host) is not None
                except Exception:  # noqa: BLE001 - a config problem must not break the nav result
                    blocked = False
                if blocked:
                    hit(rid, host)
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return ([{"host": _clip(h, 120), "requests": n} for h, n in ranked[:MAX_BLOCKED_HOSTS]],
            max(len(ranked) - MAX_BLOCKED_HOSTS, 0))


def _check_name(name: str) -> str:
    if not _NAME_RE.fullmatch(name or ""):
        raise AgentBrowserError("Session name must be 1-40 chars of letters, digits, '-' or '_'.")
    return name


# true: the page has scripts but shows no text (yet)
_BLANK_JS = ("!!document.scripts.length && !(document.body && document.body.innerText || '').trim() "
             "&& !document.querySelector('frameset, embed')")

# waits until the page has drawn (two frames), at most half a second; a hidden tab draws nothing
_DRAWN_JS = ("document.visibilityState === 'hidden' || new Promise(done => { setTimeout(done, 500); "
             "requestAnimationFrame(() => requestAnimationFrame(() => done(true))); })")


class AgentSession:
    def __init__(self, name: str, proxy: str, viewport: tuple[int, int] = DEFAULT_VIEWPORT,
                 profile: Optional[Path] = None) -> None:
        if not proxy:
            raise AgentBrowserError("The agent browser only runs through Blackwall's agent proxy listener.")
        self.name = name
        self.proxy = proxy
        self.viewport = viewport
        self.profile = profile or sessions_root() / name
        self.lock = threading.RLock()
        # Trust only the mitmproxy CA (SPKI pin); ignore all certificate errors only if there is none.
        spki = browser._ca_spki_hash(browser._mitm_ca())
        self.b = cdp.Browser(proxy, headless=False, profile_dir=str(self.profile),
                             isolate_services=False, timeout=CDP_TIMEOUT, spki=spki,
                             extra_args=["--disable-session-crashed-bubble", "--hide-crash-restore-bubble"])
        self.target: Optional[str] = None
        self.sid: Optional[str] = None
        self._recent: list[str] = []          # page targets, oldest -> newest attached/created
        self._tlock = threading.Lock()        # guards _recent (watcher thread + action threads)
        self._dialogs: list[dict] = []        # JS dialogs seen since the last report
        self._open_dialogs: dict[str, dict] = {}   # target -> the JS dialog left open there for the user
        self._dialog_sid: dict[str, str] = {}      # target -> the CDP session that reported its open dialog first
        self._sid_target: dict[str, str] = {}      # CDP session -> its page target (dialog events name the session)
        self._watched: dict[str, str] = {}         # page target -> the session the watcher turned Page events on for
        self._dlock = threading.Lock()        # guards the dialog state above and the action window below
        self._acting_n = 0                    # agent actions in progress
        self._grace_until = 0.0               # monotonic time until which dialogs are still auto-handled
        self._own_frames: set[str] = set()    # iframe targets attached by _frame_eval (the watcher keeps them)
        try:
            self._track_targets()
            self._attach_first()
        except Exception:
            self.b.close()
            raise
        threading.Thread(target=self._watch, daemon=True, name=f"agentbrowser-{name}").start()

    @contextlib.contextmanager
    def _acting(self):
        """Marks an agent action: JS dialogs that open now (or shortly after) are the agent's."""
        with self._dlock:
            self._acting_n += 1
        try:
            yield
        finally:
            with self._dlock:
                self._acting_n -= 1
                self._grace_until = time.monotonic() + DIALOG_GRACE

    def _agent_is_acting(self) -> bool:
        with self._dlock:
            return self._acting_n > 0 or time.monotonic() < self._grace_until

    # -- tab tracking (containment is done by the proxy listener, not here) ----------
    def _track_targets(self) -> None:
        """Auto-attach (browser level, once) to new tabs so their JS dialogs and the newest-tab
        order are seen. No Network domain here, no per-target recursion (``nav`` turns Network on for the
        agent's own tab only while it navigates, to name blocked hosts)."""
        self.b.call("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True})

    def _watch(self) -> None:
        """Follow auto-attached tabs and handle JS dialogs."""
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
            if info.get("type") == "page" and info.get("targetId"):
                with self._dlock:
                    self._sid_target[sid] = info["targetId"]
                    # A second session of a tab already followed (``_attach``): its dialogs are reported here anyway,
                    # and Page.enable would wait for a dialog that only this thread answers.
                    if info["targetId"] in self._watched:
                        return
            try:
                if info.get("type") == "page":
                    self.b.call("Page.enable", {}, sid)
                    with self._dlock:
                        self._watched[info.get("targetId", "")] = sid
                    # A window.open popup stays frozen (no navigation, no paint, and its opener's
                    # window.open blocks) until the debugger that auto-attached resumes it, even though
                    # the event says waitingForDebugger=false. A no-op for an ordinary tab.
                    self.b.call("Runtime.runIfWaitingForDebugger", {}, sid)
                    self._note_page(info.get("targetId", ""))
                else:
                    with self._tlock:
                        ours = info.get("targetId") in self._own_frames
                    if not ours:      # workers/frames nobody asked for: nothing to read
                        self.b.call("Target.detachFromTarget", {"sessionId": sid})
            except cdp.CDPError:
                pass
        elif method == "Page.javascriptDialogOpening":
            kind = params.get("type", "alert")
            rec = {"type": kind, "message": _clip(params.get("message", ""))}
            sid = ev.get("sessionId") or ""
            with self._dlock:
                tid = self._sid_target.get(sid)
                if tid:
                    # Every session of the tab reports the same dialog, and a tab has one open at a time. Act on
                    # the first report only: by the time the second one is read, the page may already show its
                    # next dialog, and accepting "the alert" again would accept that confirm.
                    if self._dialog_sid.get(tid, sid) != sid:
                        return
                    self._dialog_sid[tid] = sid
                    self._open_dialogs.pop(tid, None)
            if not self._agent_is_acting():
                # The user triggered it (or it has nothing to do with the agent): theirs to answer.
                with self._dlock:
                    if tid:
                        self._open_dialogs[tid] = rec
                    self._dialogs.append({**rec, "action": "left open for the user"})
                    del self._dialogs[:-10]
                return
            # alert/beforeunload are accepted (they only inform / allow leaving); confirm and
            # prompt are dismissed so a page cannot make the agent "agree" to something.
            accept = kind in ("alert", "beforeunload")
            try:
                self.b.call("Page.handleJavaScriptDialog", {"accept": accept}, ev.get("sessionId"))
            except cdp.CDPError:
                return    # already gone (the user answered it, the tab closed)
            with self._dlock:
                self._dialogs.append({**rec, "action": "accepted" if accept else "dismissed"})
                del self._dialogs[:-10]

        elif method == "Page.javascriptDialogClosed":
            with self._dlock:
                tid = self._sid_target.get(ev.get("sessionId") or "", "")
                self._open_dialogs.pop(tid, None)
                self._dialog_sid.pop(tid, None)
        elif method == "Target.detachedFromTarget":
            with self._dlock:
                sid = params.get("sessionId", "")
                tid = self._sid_target.pop(sid, "")
                if self._watched.get(tid) == sid:
                    self._watched.pop(tid)

    def _open_dialog(self, target: Optional[str]) -> str:
        """Description of the JS dialog left open for the user in ``target`` ("" = none). Until it is answered
        the tab's scripts do not run: every evaluate there would wait for its whole timeout."""
        with self._dlock:
            d = self._open_dialogs.get(target or "")
        return f"a JS {d['type']} dialog ({d['message']!r}) is open and waits for the user" if d else ""

    def take_dialogs(self) -> list[dict]:
        with self._dlock:
            out, self._dialogs = self._dialogs, []
        return out

    def _note_page(self, target: str) -> None:
        if target:
            with self._tlock:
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
        with self._dlock:
            self._sid_target[self.sid] = target
        self._note_page(target)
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
                with self._tlock:
                    newest = [t for t in self._recent if t in pages]
                self._attach(newest[-1] if newest else sorted(pages)[-1])
            else:
                self._attach(self.b.call("Target.createTarget", {"url": "about:blank"})["targetId"])
        assert self.sid
        return self.sid

    def _answering_page(self) -> str:
        """``_ensure_page``, but fails at once when an open dialog keeps the tab from answering."""
        sid = self._ensure_page()
        why = self._open_dialog(self.target)
        if why:
            raise AgentBrowserError(f"This tab cannot answer: {why}. Ask the user to answer it, or call browser_list: "
                                    "it moves this session to another tab that answers, if there is one.")
        return sid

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
    def _eval(self, expr: str, *, await_promise: bool = True, frame: Optional[str] = None,
              timeout: Optional[float] = None) -> Any:
        """``timeout``: seconds to wait for the evaluation itself (None = the CDP default)."""
        sid = self._answering_page()
        params = {"expression": expr, "returnByValue": True, "awaitPromise": await_promise, "userGesture": True}
        if frame:
            return self._frame_eval(sid, frame, params, timeout)
        return self._result(self.b.call("Runtime.evaluate", params, sid, timeout=timeout))

    def _frames(self, sid: str) -> list[dict]:
        """Frames of the current tab, top frame first: ``{"url", "id", "target"}``. Same-process frames come
        from the tab's frame tree (``target`` None); cross-origin out-of-process iframes (OOPIF) are separate
        CDP targets whose parent chain leads to this tab (``target`` = their target id). Same-process frames
        inside an OOPIF are not listed."""
        out: list[dict] = []

        def walk(node: dict) -> None:
            f = node.get("frame") or {}
            out.append({"url": f.get("url", ""), "id": f.get("id"), "target": None})
            for child in node.get("childFrames") or []:
                walk(child)
        walk(self.b.call("Page.getFrameTree", {}, sid).get("frameTree") or {})
        iframes = [t for t in self.b.call("Target.getTargets").get("targetInfos", []) if t.get("type") == "iframe"]
        owners, grew = {self.target}, True
        while grew:
            grew = False
            for t in iframes:
                if t["targetId"] not in owners and t.get("parentId") in owners:
                    owners.add(t["targetId"])
                    out.append({"url": t.get("url", ""), "id": t["targetId"], "target": t["targetId"]})
                    grew = True
        return out

    def _frame_eval(self, sid: str, frame: str, params: dict, timeout: Optional[float] = None) -> Any:
        """Evaluate in the one child frame whose URL contains ``frame`` (plain text), in its page's own JS
        world. Nothing here navigates: the frame's traffic still goes through the agent listener."""
        frames = self._frames(sid)
        hits = [f for f in frames[1:] if frame in f["url"]]
        if len(hits) != 1:
            listing = "; ".join(_shown_url(f["url"], 120) for f in frames[1:21]) or "none"
            more = f" (+{len(frames) - 21} more)" if len(frames) > 21 else ""
            raise AgentBrowserError(f"{'No' if not hits else len(hits)} frame{'s' if len(hits) > 1 else ''} "
                                    f"of this tab match {_clip(frame, 80)!r}; child frames: {listing}{more}")
        f = hits[0]
        if f["target"]:
            tid = f["target"]
            with self._tlock:
                self._own_frames.add(tid)
            fsid = None
            try:
                fsid = self.b.call("Target.attachToTarget", {"targetId": tid, "flatten": True})["sessionId"]
                return self._result(self.b.call("Runtime.evaluate", params, fsid, timeout=timeout))
            finally:
                if fsid:
                    with contextlib.suppress(cdp.CDPError):
                        self.b.call("Target.detachFromTarget", {"sessionId": fsid})
                with self._tlock:
                    self._own_frames.discard(tid)
        # same-process frame: re-enabling Runtime lists every frame's contexts; take its main world
        mark = self.b.mark()
        self.b.call("Runtime.disable", {}, sid)
        self.b.call("Runtime.enable", {}, sid)
        evs, _ = self.b.events_since(mark, sid)
        ctx = next((e["params"]["context"]["id"] for e in evs
                    if e.get("method") == "Runtime.executionContextCreated"
                    and ((e.get("params") or {}).get("context") or {}).get("auxData", {}).get("frameId") == f["id"]
                    and e["params"]["context"]["auxData"].get("isDefault")), None)
        if ctx is None:
            raise AgentBrowserError(f"Frame {_shown_url(f['url'], 120)!r} has no script context (not loaded yet?).")
        return self._result(self.b.call("Runtime.evaluate", {**params, "contextId": ctx}, sid, timeout=timeout))

    def _result(self, res: dict) -> Any:
        if "exceptionDetails" in res:
            d = res["exceptionDetails"]
            exc = d.get("exception") or {}
            msg = exc.get("description") or d.get("text", "script error")
            if not exc.get("description") and "value" in exc:      # throw "text" / a promise rejected with it
                msg += f": {_clip(exc['value'] if isinstance(exc['value'], str) else json.dumps(exc['value']), 1000)}"
            raise AgentBrowserError(f"JS error: {msg}")
        r = res.get("result", {})
        if r.get("subtype") == "error":
            raise AgentBrowserError(f"JS error: {r.get('description')}")
        if "unserializableValue" in r:       # a number JSON does not have: "10n", "NaN", "Infinity", "-0"
            return 0 if r["unserializableValue"] == "-0" else r["unserializableValue"]
        return r.get("value")

    def _leave_stuck_tab(self, exc: Exception) -> tuple[str, Any]:
        """The current tab does not answer: move to another tab that does, so one frozen tab cannot
        leave the whole session dead. If none answers, name the stuck tab(s) in the error. A tab also does not
        answer while an address it was sent to (a link, a form) does not: that loading is stopped first."""
        stuck = []
        first = self.target
        order = [self.target] + [t["targetId"] for t in reversed(self._pages()) if t["targetId"] != self.target]
        urls = {t["targetId"]: t.get("url", "") for t in self._pages()}
        for tid in order:
            if self._open_dialog(tid):       # known not to answer: do not wait for it
                stuck.append(tid)
                continue
            if tid != self.target:
                try:
                    self._attach(tid)
                except cdp.CDPError:
                    stuck.append(tid)
                    continue
            try:
                if tid == first:
                    self.b.call("Page.stopLoading", {}, self.sid, timeout=3)
                self.b.call("Runtime.evaluate", {"expression": "1"}, self.sid, timeout=3)
                return self.sid, self._eval("location.href")
            except cdp.CDPError:
                stuck.append(tid)
        if self.target != first:     # nothing answers (e.g. a dialog left open for the user): stay on the agent's tab
            with contextlib.suppress(cdp.CDPError):
                self._attach(first)
        raise AgentBrowserError(f"{exc}; unresponsive tab(s): " +
                                ", ".join(f"{t} ({_shown_url(urls.get(t, ''), 80)})"
                                          + (f": {self._open_dialog(t)}" if self._open_dialog(t) else "") for t in stuck))

    def info(self) -> dict:
        stopped = False
        try:
            sid = self._ensure_page()
            if self._open_dialog(self.target):
                sid, url = self._leave_stuck_tab(AgentBrowserError("the current tab does not answer"))
            else:
                try:
                    url = self._eval("location.href")
                except cdp.CDPError as exc:
                    if "timeout" not in str(exc):
                        raise
                    was = self.target
                    sid, url = self._leave_stuck_tab(exc)   # raises AgentBrowserError if nothing answers
                    stopped = self.target == was
            title = self._eval("document.title")
        except (cdp.CDPError, AgentBrowserError) as exc:
            return {"name": self.name, "alive": False, "error": str(exc)}
        masked: list[str] = []
        if netguard.agent_ctx.get():     # a password the user's login put in the address; the user's own list keeps it
            from blackwall import agentpolicy
            url, masked = agentpolicy.mask_url_fields(url)
        out = {"name": self.name, "alive": True, "url": _clip(url), "title": _clip(title),
               "viewport": list(self.viewport), "profile": str(self.profile), "tabs": len(self._pages()),
               "target": self.target if sid else None}
        if masked:
            out["masked_fields"] = masked
        if stopped:
            out["load_note"] = (f"The tab did not answer for {self.b.timeout:g} s, most likely because the address it was "
                                "going to did not. That loading was stopped; the tab shows the page named here.")
        dialogs = self.take_dialogs()
        if dialogs:
            out["dialogs"] = dialogs   # JS dialogs that opened and were auto-handled (text is untrusted)
        return out

    # -- actions -------------------------------------------------------------------
    def set_cookies(self, origin: str, cookies: list[tuple[str, str]]) -> list[str]:
        """Put session cookies into this window's profile for ``origin`` (``scheme://host[:port]``) only:
        host-only (no domain), path "/", ``secure`` on https, no expiry, not httpOnly. Chrome sets the batch
        all or none, so a cookie it would refuse is named (with the reason) before anything is set. Errors
        carry no value. Older cookies of the same names that this host would also get (a parent domain's, another
        path's) are deleted afterwards: the browser would send both, and the server could stay with the old
        account. Returns the names replaced that way."""
        secure = origin.lower().startswith("https:")
        bad = [(n, why) for n, v in cookies if (why := cookie_problem(n, v, secure))]
        if bad:
            raise AgentBrowserError("Could not hand over the session: the browser would refuse "
                                    + "; ".join(f"cookie {n!r} ({why})" for n, why in bad)
                                    + f". No cookie was set. {_HANDOFF_ALT}.")
        params = [{"name": n, "value": v, "url": origin.rstrip("/") + "/", "path": "/", "secure": secure}
                  for n, v in cookies]
        with self.lock:
            if not self.b.alive():
                raise AgentBrowserError(f"Session '{self.name}' browser window was closed; open it again.")
            try:
                self.b.call("Storage.setCookies", {"cookies": params})
            except cdp.CDPError as exc:
                raise AgentBrowserError(f"Could not set the handed-over cookies ({', '.join(n for n, _ in cookies)}): "
                                        f"{exc}. The browser sets them all or none and does not say which one it "
                                        f"refused; none was set. {_HANDOFF_ALT}.") from None
            try:
                return self._drop_shadowing_cookies(origin, {n for n, _ in cookies}, secure)
            except cdp.CDPError as exc:
                raise AgentBrowserError(f"The handed-over cookies were set, but older cookies of the same names could "
                                        f"not be checked ({exc}): the window may still be in another account. "
                                        f"{_HANDOFF_ALT}.") from None

    def _drop_shadowing_cookies(self, origin: str, names: set[str], secure: bool) -> list[str]:
        host = httpx.URL(origin).raw_host.decode("ascii").lower()      # punycode, as the browser stores it
        dropped = set()
        for c in self.b.call("Storage.getCookies").get("cookies", []):
            domain = c.get("domain", "").lower()
            sent = domain.strip("[]") == host or (domain.startswith(".") and f".{host}".endswith(domain))
            if c.get("name") not in names or not sent or (c.get("secure") and not secure):
                continue
            if not domain.startswith(".") and c.get("path") == "/" and not c.get("partitionKey"):
                continue        # the one just set
            ident = {k: c[k] for k in ("name", "domain", "path", "partitionKey") if c.get(k)}
            self.b.call("Network.deleteCookies", ident, self._ensure_page())
            dropped.add(c["name"])
        return sorted(dropped)

    def nav(self, url: str, timeout: float = NAV_TIMEOUT) -> dict:
        """Navigate the current tab and wait for its load event. The result names the hosts whose
        requests the agent listener refused during this navigation (``blocked_hosts`` + ``blocked_note``):
        a page whose scripts / styles come from an out-of-scope CDN otherwise just looks blank. The
        Network domain is on only for this navigation (requests of out-of-process iframes and those
        made after the load event are not counted)."""
        with self.lock, self._acting():
            sid = self._answering_page()
            net, blank = True, False
            try:
                self.b.call("Network.enable", {}, sid)
            except cdp.CDPError:
                net = False
            mark = self.b.mark()
            try:
                try:
                    res = self.b.call("Page.navigate", {"url": url}, sid)
                except cdp.CDPError as exc:
                    if "timeout" not in str(exc):
                        raise
                    # Until it is stopped, the tab answers nothing else
                    try:
                        self.b.call("Page.stopLoading", {}, sid)
                    except cdp.CDPError:
                        raise exc from None
                    why = self._open_dialog(self.target) or f"the server did not answer within {self.b.timeout:g} s"
                    raise AgentBrowserError(f"Not loaded: {why}. The loading was stopped; the tab still shows the page "
                                            "it had before.") from exc
                if not res.get("errorText") and not res.get("isDownload") and res.get("loaderId"):
                    if self.b.wait_event("Page.loadEventFired", sid, mark, timeout):
                        blank = not self._wait_first_text()
                evs = self.b.events_since(mark, sid)[0] if net else []
            finally:
                if net:
                    with contextlib.suppress(cdp.CDPError):
                        self.b.call("Network.disable", {}, sid)
            out = self.info()
            if res.get("errorText"):
                out["error"] = res["errorText"]
            if blank:
                out["render_note"] = (f"The page shows no text {RENDER_WAIT:g} s after loading. It may still be drawing "
                                      "(read it again with browser_text), or a script it needs was blocked.")
            hosts, more = blocked_hosts(evs)
            if hosts:
                out["blocked_hosts"] = hosts
                if more:
                    out["blocked_hosts_more"] = more
                out["blocked_note"] = BLOCKED_NOTE
            return out

    def _wait_first_text(self) -> bool:
        """A single-page app is an empty shell at its load event and draws its content a moment later. Wait (at
        most RENDER_WAIT) until the page shows any text. False: a page with scripts that is still blank. A page
        that already has text, or has no script to add any, costs one evaluate."""
        deadline = time.monotonic() + RENDER_WAIT
        while True:
            try:
                blank = self._eval(_BLANK_JS, timeout=RENDER_WAIT)
            except (cdp.CDPError, AgentBrowserError):
                return True       # a dialog, another navigation: info() reports the state
            if blank is not True:
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.1)

    def _wait_drawn(self) -> None:
        """Until a new page has drawn for the first time (for a moment after the window opened), Chromium drops
        a press of the mouse or a key without a word."""
        with contextlib.suppress(cdp.CDPError, AgentBrowserError):
            self._eval(_DRAWN_JS, timeout=DRAW_WAIT)

    def evaluate(self, expression: str, frame: Optional[str] = None, timeout: Optional[float] = None) -> Any:
        """``frame``: plain text found in the URL of one child frame (iframe) of the tab; None = the top frame.
        ``timeout``: seconds to wait for the result (None = CDP_TIMEOUT, at most EVAL_TIMEOUT_MAX)."""
        if timeout is not None and not 0 < timeout <= EVAL_TIMEOUT_MAX:
            raise AgentBrowserError(f"timeout_s must be between 0 and {EVAL_TIMEOUT_MAX:g} seconds.")
        with self.lock, self._acting():
            try:
                return self._eval(expression, frame=frame, timeout=timeout)
            except cdp.CDPError as exc:
                if str(exc) != "timeout waiting for Runtime.evaluate":
                    raise
                raise AgentBrowserError(
                    f"timeout waiting for Runtime.evaluate: the expression did not finish within "
                    f"{timeout or CDP_TIMEOUT:g} s; pass timeout_s (up to {EVAL_TIMEOUT_MAX:g} s) to wait longer. "
                    f"If the tab itself is frozen, browser_list moves this session to a tab that answers.") from exc

    def click(self, selector: Optional[str] = None, text: Optional[str] = None,
              x: Optional[float] = None, y: Optional[float] = None, double: bool = False) -> dict:
        with self.lock, self._acting():
            sid = self._ensure_page()
            self._wait_drawn()
            on = None
            picked: dict = {}
            covered = ""
            if selector or text:
                what = f"selector {selector!r}" if selector else f"text {text!r}"
                pos = self._eval(_FIND_JS % (json.dumps(selector or ""), json.dumps(text or "")))
                if not pos:
                    raise AgentBrowserError(f"No element found for {what}.")
                if pos.get("error"):
                    raise AgentBrowserError(f"Nothing clicked: {pos['error']} for {what}.")
                x, y, on = pos["x"], pos["y"], pos.get("on")
                covered = pos.get("covered_by") or ""
                if selector:
                    picked = {"matches": pos.get("matches"), "match_index": pos.get("match_index")}
            elif x is None or y is None:
                raise AgentBrowserError("Give a selector, text, or both x and y.")
            before = {t["targetId"] for t in self._pages()}
            n = 2 if double else 1
            # Behind another tab Chromium drops mouse events or leaves them unanswered; while the tab counts as
            # focused it takes them, and the user's tab stays in front.
            hidden = self._eval("document.visibilityState") == "hidden"
            if hidden:
                self.b.call("Emulation.setFocusEmulationEnabled", {"enabled": True}, sid)
            try:
                for typ, extra in (("mouseMoved", {}), ("mousePressed", {"button": "left", "clickCount": n}),
                                   ("mouseReleased", {"button": "left", "clickCount": n})):
                    self.b.call("Input.dispatchMouseEvent", {"type": typ, "x": x, "y": y, **extra}, sid)
            except cdp.CDPError as exc:
                if not hidden or "timeout" not in str(exc):
                    raise
                raise AgentBrowserError(f"{exc}: this tab is behind another tab or its window is hidden, and the click may "
                                        "not have arrived; ask the user to bring the tab to the front.") from exc
            finally:
                if hidden:
                    with contextlib.suppress(cdp.CDPError):
                        self.b.call("Emulation.setFocusEmulationEnabled", {"enabled": False}, sid)
            self._follow_new_tab(before)
            time.sleep(0.15)
            if covered:
                picked["warning"] = (f"the click went to <{_clip(covered, 120)}>, not to the {pos['tag']} for {what}: that "
                                     "element is what the page has at this point. If it is a banner, dialog or loading "
                                     "layer, deal with it first; else click by x,y.")
            return {"clicked": {"x": round(x, 1), "y": round(y, 1), **({"on": on} if on else {})}, **picked,
                    **self.info()}

    def type(self, text: str, selector: Optional[str] = None, clear: bool = False,
             submit: bool = False) -> dict:
        """Type ``text`` into ``selector`` (the first visible, editable match) or the focused element.

        ``clear`` selects the existing content first, so the text REPLACES it through the browser's own
        editing (Input.insertText): a React controlled input gets its normal input event and keeps the
        new value (the value is never set from script). After typing the element's value is read back:
        ``value_length`` (a length only, also for passwords; never the value), and a ``warning`` when it
        is not the expected length (masking, maxlength, or the page reset the field). ``submit`` presses
        Enter in that element afterwards."""
        with self.lock, self._acting():
            sid = self._answering_page()
            picked = self.b.call("Runtime.evaluate", {"expression": _PICK_JS % json.dumps(selector or ""),
                                                      "returnByValue": False, "userGesture": True}, sid)
            if "exceptionDetails" in picked:
                d = picked["exceptionDetails"]
                raise AgentBrowserError(f"Bad selector {selector!r}: "
                                        f"{(d.get('exception') or {}).get('description') or d.get('text', '')}")
            res = picked.get("result") or {}
            oid = res.get("objectId")
            if res.get("type") != "object" or not oid:
                why = res.get("value") or "no element"
                raise AgentBrowserError(f"Nothing typed: {why}" + (f" for selector {selector!r}." if selector else
                                        "; give a selector (or click the field first)."))
            try:
                def on_el(fn: str, *args) -> Any:
                    return self._result(self.b.call("Runtime.callFunctionOn", {
                        "objectId": oid, "functionDeclaration": fn, "returnByValue": True, "userGesture": True,
                        "arguments": [{"value": a} for a in args]}, sid))
                el = on_el(_FOCUS_FN, bool(clear)) or {}
                if not el.get("focused"):
                    raise AgentBrowserError(f"Nothing typed: the {el.get('tag', 'element')} "
                                            + (f"for selector {selector!r} " if selector else "")
                                            + "could not be focused.")
                before = int(el.get("length") or 0)
                if clear and text == "":
                    for typ in ("keyDown", "keyUp"):
                        self.b.call("Input.dispatchKeyEvent", {"type": typ, "key": "Backspace", "code": "Backspace",
                                                               "windowsVirtualKeyCode": 8}, sid)
                elif text:
                    self.b.call("Input.insertText", {"text": text}, sid)
                time.sleep(0.05)       # let the page's input handlers (React state) run
                after = on_el(_LENGTH_FN)
                # counted as the page counts: UTF-16 units (an emoji is 2), a line break is one "\n"
                units = len(re.sub(r"\r\n?", "\n", text).encode("utf-16-le", "surrogatepass")) // 2
                expected = units if clear or before == 0 else before + units
                out: dict[str, Any] = {"typed": len(text), "value_length": after}
                if el.get("password"):
                    out["password_field"] = True
                if after == -1:
                    out["value_length"] = None
                    out["warning"] = "the field left the page while typing; check the page."
                elif after != expected:
                    out["warning"] = (f"the field holds {after} characters, expected {expected}"
                                      + (" (the field was not empty and clear=False)" if not clear and before else "")
                                      + ": the page changed or refused the input (mask, maxlength, reset); check it.")
            finally:
                with contextlib.suppress(cdp.CDPError):
                    self.b.call("Runtime.releaseObject", {"objectId": oid}, sid)
            if submit:
                self.key("Enter")
            return {**out, **self.info()}

    def key(self, name: str) -> dict:
        with self.lock, self._acting():
            sid = self._ensure_page()
            spec = _KEYS.get(name.lower())
            if spec is None:
                if len(name) != 1 or "\ud800" <= name <= "\udfff":
                    raise AgentBrowserError(f"Unknown key {name!r}; use one of {sorted(set(_KEYS))} or a single character.")
                # A character code is a key code only for ASCII letters, digits, space and controls. Elsewhere it
                # names another key ("." is 46 = Delete, "%" is 37 = Left), so those go out as text with no code.
                plain = name.isascii() and (name.isalnum() or name <= " ")
                spec = (name, "Key" + name.upper() if name.isascii() and name.isalpha() else "",
                        ord(name.upper()) if plain else 0, name)
            key, code, vk, text = spec
            self._wait_drawn()
            base = {"key": key, "code": code, "windowsVirtualKeyCode": vk, "nativeVirtualKeyCode": vk}
            self.b.call("Input.dispatchKeyEvent", {"type": "keyDown", **base, **({"text": text} if text else {})}, sid)
            self.b.call("Input.dispatchKeyEvent", {"type": "keyUp", **base}, sid)
            time.sleep(0.1)
            return {"key": key, **self.info()}

    def _capture_hidden(self, params: dict, sid: str) -> dict:
        """Capture a tab while the user has another one in front (it stays there). Chromium then does not answer
        every second capture; setting the viewport anew makes it draw the tab. On a busy machine that drawing can
        be over before the capture waits for it, so a capture without an answer is asked again, each time with
        more patience, within the usual time limit."""
        deadline = time.monotonic() + self.b.timeout
        wait = 2.0
        while True:
            self.b.call("Emulation.clearDeviceMetricsOverride", {}, sid)
            self._apply_viewport()
            left = deadline - time.monotonic()
            last = left <= wait * 1.5
            try:
                return self.b.call("Page.captureScreenshot", params, sid, timeout=max(left, 0.1) if last else wait)
            except cdp.CDPError as exc:
                if last or "timeout" not in str(exc):
                    raise
            wait *= 2

    def resize(self, width: Optional[int] = None, height: Optional[int] = None) -> None:
        """Set the viewport; a side not given keeps its value. Persists for the session (re-applied on tab changes)."""
        if not (width or height):
            return
        with self.lock:
            size = check_viewport(int(width or self.viewport[0]), int(height or self.viewport[1]))
            self._answering_page()
            self.viewport = size
            self._apply_viewport()

    def screenshot(self, width: Optional[int] = None, height: Optional[int] = None,
                   full_page: bool = False) -> dict:
        with self.lock, self._acting():
            sid = self._answering_page()
            self.resize(width, height)
            params: dict[str, Any] = {"format": "png"}
            size: dict[str, Any] = {}
            if full_page:
                m = self.b.call("Page.getLayoutMetrics", {}, sid)
                cs = m.get("cssContentSize") or m.get("contentSize") or {}
                pw, ph = cs.get("width", self.viewport[0]), cs.get("height", self.viewport[1])
                w, h = min(pw, MAX_SIDE), min(ph, MAX_FULL_HEIGHT)
                params.update(captureBeyondViewport=True, clip={"x": 0, "y": 0, "width": w, "height": h, "scale": 1})
                size = {"page_size": [pw, ph], "image_size": [w, h], "truncated": (w, h) != (pw, ph)}
            state = self.b.call("Runtime.evaluate", {"expression": "document.visibilityState", "returnByValue": True}, sid)
            hidden = self._result(state) == "hidden"
            try:
                data = (self._capture_hidden(params, sid) if hidden
                        else self.b.call("Page.captureScreenshot", params, sid))["data"]
            except cdp.CDPError as exc:
                if not hidden or "timeout" not in str(exc):
                    raise
                raise AgentBrowserError(f"{exc}: this tab is behind another tab or its window is hidden; ask the user "
                                        "to bring it to the front, or read it with browser_text.") from exc
            return {"png_base64": data, "viewport": list(self.viewport), "bytes": len(base64.b64decode(data)),
                    **size}

    def text(self, selector: Optional[str] = None, max_chars: int = MAX_TEXT, frame: Optional[str] = None) -> dict:
        with self.lock, self._acting():
            expr = ("(document.querySelector(%s)||{}).innerText" % json.dumps(selector)
                    if selector else "document.body ? document.body.innerText : ''")
            value = self._eval(expr, frame=frame)
            if value is None:
                raise AgentBrowserError(f"No element found for selector {selector!r}.")
            total = len(value)
            if max_chars > 0 and total > max_chars:
                value = value[:max_chars]
            return {"text": value, "chars": total, "truncated": max_chars > 0 and total > max_chars, **self.info()}

    def close(self) -> None:
        """Does not wait for the session lock: a running action ends with "browser exited"."""
        self.b.close()


class Manager:
    def __init__(self) -> None:
        self._sessions: dict[str, AgentSession] = {}
        self._name_locks: dict[str, threading.Lock] = {}
        self._lock = threading.Lock()         # guards _name_locks

    def _name_lock(self, name: str) -> threading.Lock:
        """Held while a session of this name is opened, closed or forgotten; other names are not held up."""
        with self._lock:
            return self._name_locks.setdefault(name, threading.Lock())

    def open(self, name: str, url: Optional[str], proxy: str,
             viewport: Optional[tuple[Optional[int], Optional[int]]] = None,
             cookies: Optional[tuple[str, list[tuple[str, str]]]] = None) -> dict:
        """``cookies``: (origin, [(name, value)]) set in the window before it navigates to ``url``
        (the session hand-over; the caller checked the origin and dropped the bot-check cookies).
        ``viewport``: (width, height), None = keep that side; also applied to a session that is already open.
        ``cookies_replaced`` in the result: names of older cookies that would have been sent next to them."""
        _check_name(name)
        if cookies and not url:
            raise AgentBrowserError("Handed-over cookies need a url to open.")
        if not _listening(proxy):
            raise AgentBrowserError(
                f"The agent proxy listener {proxy} is not up: the agent browser refuses to run without it "
                "(it is what blocks loopback and out-of-scope hosts). Start Blackwall normally "
                "(AGENT_PROXY_PORT, default proxy port + 1).")
        if not browser.find_browser():
            raise browser.BrowserNotFound("No Chromium/Chrome found on the system (install chromium or google-chrome).")
        with self._name_lock(name):
            s = self._sessions.get(name)
            if s is not None and not s.b.alive():
                self._sessions.pop(name, None)
                try:
                    s.b.close()      # reap the process, close pipes and the log
                except Exception:  # noqa: BLE001
                    pass
                s = None
            reused = s is not None
            if s is None:
                size = DEFAULT_VIEWPORT
                if viewport:
                    size = check_viewport(viewport[0] or size[0], viewport[1] or size[1])
                try:
                    s = AgentSession(name, proxy, size)
                except cdp.CDPError as exc:
                    raise AgentBrowserError(f"Could not start the browser: {exc}")
                self._sessions[name] = s
        if reused and viewport:
            s.resize(*viewport)
        replaced = s.set_cookies(*cookies) if cookies else []
        if url:
            out = s.nav(url)
            return {**out, "cookies_replaced": replaced} if replaced else out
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

    def close(self, name: str) -> dict:
        """Close a session's window; idempotent. ``{"closed": True}`` when a live window was
        closed, else ``{"closed": False, "reason": ...}`` (never open, or its window / browser
        process was already gone, e.g. closed by the user). Either way the name is free again.
        An action still running in the session is ended, not waited for."""
        with self._name_lock(name):
            return self._close_locked(name)

    def _close_locked(self, name: str) -> dict:
        s = self._sessions.pop(name, None)
        if s is None:
            return {"closed": False, "reason": "not open"}
        alive = s.b.alive()
        s.close()           # also reaps a dead process and closes its pipes and log
        if not alive:
            return {"closed": False, "reason": "already closed (the window or browser had exited); session cleared"}
        return {"closed": True}

    def forget(self, name: str) -> dict:
        """Close the session and delete its persistent profile (logins, cookies, history).
        Under the lock of this name, so a concurrent ``open`` cannot start a browser on the profile
        while it is being removed."""
        _check_name(name)
        with self._name_lock(name):
            closed = self._close_locked(name)["closed"]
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
