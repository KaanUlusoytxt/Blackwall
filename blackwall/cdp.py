"""A small Chrome DevTools Protocol client over ``--remote-debugging-pipe``.

The browser is the system Chromium/Chrome (``browser.find_browser``), started
headless with a throwaway profile and Blackwall's proxy, so everything it loads
lands in History and goes through scope, global headers and Match & Replace —
like Burp's browser-powered crawl. The pipe transport opens no debugging port
(nothing else on the machine can attach to it).

Protocol: JSON messages separated by a NUL byte; the browser reads fd 3 and
writes fd 4.
"""
from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from typing import Any, Optional

from blackwall import browser, paths


MAX_EVENTS = 5000             # kept events; marks are absolute sequence numbers, so trimming is safe
MAX_EVENT_BYTES = 64 * 1024 * 1024      # ... and what they may weigh together, as the browser wrote them
MAX_PAGE_WORDS = 20000        # characters kept of one text a page says by itself (console, exception, dialog)
MAX_SENT_BODY = 1024 * 1024     # what a page may send in one request: more is not kept (the rules for changes read no more either)
_PAGE_WORDS = frozenset({"Runtime.consoleAPICalled", "Runtime.exceptionThrown", "Page.javascriptDialogOpening"})
COLD_START_TIMEOUT = 90.0     # seconds the first answer may take (cold start)


class CDPError(Exception):
    pass


# Hosts the browser itself talks to (sign-in, autofill, leak check, updates, …).
_SERVICE_HOSTS = (
    "accounts.google.com", "www.google.com", "clients1.google.com", "clients2.google.com",
    "clients3.google.com", "clients4.google.com", "clients5.google.com", "clients6.google.com",
    "clientservices.googleapis.com", "content-autofill.googleapis.com", "passwordsleakcheck-pa.googleapis.com",
    "optimizationguide-pa.googleapis.com", "safebrowsing.googleapis.com", "update.googleapis.com",
    "www.googleapis.com", "android.clients.google.com", "redirector.gvt1.com", "edgedl.me.gvt1.com",
)


# Canary hosts of the DOM scanner (``domscan``): a navigation or script load to one of
# them is the evidence, so they never reach the proxy and never resolve.
CANARY_DOMAIN = "bw-canary.invalid"


_DISABLED_FEATURES = (
    "AutofillServerCommunication", "PasswordLeakDetection", "OptimizationHints",
    "OptimizationGuideModelDownloading", "OptimizationHintsFetching", "Translate", "MediaRouter",
    "InterestFeedContentSuggestions", "SafeBrowsingEnhancedProtection", "NetworkTimeServiceQuerying",
    "CertificateTransparencyComponentUpdater", "AccountConsistency", "DiceWebSigninInterception",
    "SigninInterceptBubble", "PrivacySandboxSettings4", "HttpsUpgrades", "LensOverlay",
    "GlobalMediaControls", "DialMediaRouteProvider", "SegmentationPlatform",
)


# Profile preferences set on every launch (merged into an existing profile's Preferences).
_WEBRTC_POLICY = "disable_non_proxied_udp"


def _seed_prefs(profile: str) -> None:
    """Write the WebRTC IP-handling policy (same effect as the switch; the second layer) and a download
    directory inside the profile into ``<profile>/Default/Preferences`` before Chromium starts (a
    persistent profile keeps its other settings)."""
    path = os.path.join(profile, "Default", "Preferences")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    prefs: dict = {}
    try:
        with open(path, encoding="utf-8") as f:
            loaded = json.load(f)
        if isinstance(loaded, dict):
            prefs = loaded
    except (OSError, ValueError):
        pass
    webrtc = prefs.get("webrtc")
    if not isinstance(webrtc, dict):
        webrtc = prefs["webrtc"] = {}
    webrtc.update(ip_handling_policy=_WEBRTC_POLICY, multiple_routes_enabled=False,
                  nonproxied_udp_enabled=False)
    # Second layer behind Browser.setDownloadBehavior(deny): should a download still happen, it lands
    # in the profile, never in the user's ~/Downloads.
    download = prefs.get("download")
    if not isinstance(download, dict):
        download = prefs["download"] = {}
    download.update(default_directory=os.path.join(profile, "downloads-refused"), prompt_for_download=False,
                    directory_upgrade=True)
    savefile = prefs.get("savefile")
    if not isinstance(savefile, dict):
        savefile = prefs["savefile"] = {}
    savefile["default_directory"] = os.path.join(profile, "downloads-refused")
    tmp = path + ".bw-tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(prefs, f)
    os.replace(tmp, path)


def _whole_text(value: Any) -> Any:
    """``value`` with every lone surrogate replaced by U+FFFD. A page can cut an emoji in half
    (``title.slice(0, 12)``); such a string cannot be encoded, so no JSON answer could carry it."""
    if isinstance(value, str):
        return value.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    if isinstance(value, list):
        return [_whole_text(v) for v in value]
    if isinstance(value, dict):
        return {_whole_text(k): _whole_text(v) for k, v in value.items()}
    return value


def _short_texts(value: Any) -> Any:
    """``value`` with every text in it cut to ``MAX_PAGE_WORDS``."""
    if isinstance(value, str):
        return value[:MAX_PAGE_WORDS]
    if isinstance(value, list):
        return [_short_texts(v) for v in value]
    if isinstance(value, dict):
        return {k[:MAX_PAGE_WORDS]: _short_texts(v) for k, v in value.items()}
    return value


def _drop_long_body(request: dict) -> None:
    """A request of a page whose body is longer than ``MAX_SENT_BODY`` loses it and is marked ``bodyDropped``."""
    parts = [p.get("bytes") or "" for p in request.get("postDataEntries") or []]        # base64
    if max(len(request.get("postData") or ""), sum(len(b) * 3 // 4 - b[-2:].count("=") for b in parts)) > MAX_SENT_BODY:
        request.pop("postData", None)
        request.pop("postDataEntries", None)
        request["bodyDropped"] = True


def _delete_profile(path: str) -> None:
    """Helper processes of a browser that was killed go on writing for a moment, and put a folder back that was just deleted.
    A killed one also leaves the folder of its lock, which it made beside the profile."""
    with contextlib.suppress(OSError):
        lock = os.path.dirname(os.readlink(os.path.join(path, "SingletonSocket")))
        if os.path.basename(lock).startswith(("org.chromium.", "com.google.Chrome.")):
            shutil.rmtree(lock, ignore_errors=True)
    end = time.monotonic() + 5
    while True:
        shutil.rmtree(path, ignore_errors=True)
        time.sleep(0.05)
        if not os.path.lexists(path) or time.monotonic() > end:
            return
        time.sleep(0.1)


def _proxy_host(proxy: str) -> str:
    """Host part of a ``--proxy-server`` value (``[scheme://]host:port``)."""
    hostport = proxy.split("://", 1)[-1].split("/", 1)[0]
    if hostport.startswith("["):
        return hostport[1:].split("]", 1)[0]
    return hostport.rsplit(":", 1)[0] if hostport.count(":") == 1 else hostport


_running: "set[Browser]" = set()


def close_all() -> None:
    """Shutdown: end every browser that still runs and delete its temporary profile. A call that waits for one fails."""
    for b in list(_running):
        with contextlib.suppress(Exception):        # still starting, or its own thread closes it right now
            b.close()


class Browser:
    dismiss_dialogs = False

    def __init__(self, proxy: Optional[str] = None, *, binary: Optional[str] = None,
                 extra_args: Optional[list[str]] = None, timeout: float = 20.0,
                 headless: bool = True, profile_dir: Optional[str] = None,
                 isolate_services: bool = True, spki: Optional[str] = None, dismiss_dialogs: bool = False,
                 start_timeout: Optional[float] = None) -> None:
        """``headless=False`` opens a visible window (user and agent share it); ``profile_dir``
        makes the profile persistent (kept on close); ``isolate_services=False`` sends the
        browser's Google service hosts through the proxy too instead of blocking them.
        ``spki`` (base64 SHA-256 of the mitmproxy CA's public key) trusts only that CA instead
        of ignoring every certificate error. ``dismiss_dialogs`` answers every JavaScript dialog at once
        (nobody sits in front of a scan; an open dialog freezes the page until it is answered).
        ``start_timeout``: the longest wait for the browser's first answer (else ``COLD_START_TIMEOUT`` or more)."""
        self.dismiss_dialogs = dismiss_dialogs
        self.binary = binary or browser.find_browser()
        if not self.binary:
            raise CDPError("No Chromium/Chrome found on the system (install chromium or google-chrome).")
        self.timeout = timeout
        self.persistent = profile_dir is not None
        if profile_dir:
            os.makedirs(profile_dir, exist_ok=True)
            paths.make_private(profile_dir)            # logins, cookies, Chromium's log
            self.profile = str(profile_dir)
        else:
            self.profile = tempfile.mkdtemp(prefix="blackwall-crawl-")
        _seed_prefs(self.profile)
        args = [
            self.binary, "--headless=new", "--remote-debugging-pipe",
            f"--user-data-dir={self.profile}", "--no-first-run", "--no-default-browser-check",
            "--disable-gpu", "--disable-extensions", "--disable-background-networking",
            "--disable-component-update", "--disable-sync", "--metrics-recording-only",
            "--mute-audio", "--ignore-certificate-errors", "--window-size=1280,900",
            # No traffic of the browser's own (Google services): it would leave the
            # machine and clutter History during a test.
            "--disable-client-side-phishing-detection", "--disable-domain-reliability",
            "--disable-default-apps", "--disable-breakpad", "--no-pings", "--no-service-autorun",
            "--password-store=basic", "--use-mock-keychain", "--disable-search-engine-choice-screen",
            "--allow-browser-signin=false",
            # No UDP (WebRTC STUN/TURN, ICE host candidates) around the proxy. Chromium 159 ignores
            # the --force- switch; the plain switch and the profile preference (_seed_prefs) both work.
            # All three are kept: a later Chromium may drop any one of them.
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--disable-features=" + ",".join(_DISABLED_FEATURES),
            "about:blank",
        ]
        if spki:
            args[args.index("--ignore-certificate-errors")] = f"--ignore-certificate-errors-spki-list={spki}"
        if proxy:
            # Everything, localhost included, goes through Blackwall's proxy — except the
            # browser's own Google service endpoints, sent to a closed port (they never
            # leave the machine even if a flag above stops working).
            # They bypass the proxy and their names cannot be resolved, so they fail locally.
            unresolved = (_SERVICE_HOSTS if isolate_services else ()) + (f"*.{CANARY_DOMAIN}",)
            # The proxy resolves every name the browser loads, so the browser itself resolves none:
            # a local lookup would leave the machine (the system resolver) with a page-chosen name,
            # outside scope and History (seen: a TURN-over-TCP server name in an ICE config is looked
            # up locally before the proxied CONNECT). Only the proxy's own host is left resolvable.
            rules = [f"MAP {h} ~NOTFOUND" for h in unresolved] + ["MAP * ~NOTFOUND", f"EXCLUDE {_proxy_host(proxy)}"]
            args[1:1] = [f"--proxy-server={proxy}",
                         "--proxy-bypass-list=" + ";".join(("<-loopback>",) + unresolved),
                         "--host-resolver-rules=" + ", ".join(rules)]
        else:
            args[1:1] = ["--host-resolver-rules=" + ", ".join(
                f"MAP {h} ~NOTFOUND" for h in (_SERVICE_HOSTS if isolate_services else ()) + (f"*.{CANARY_DOMAIN}",))]
        if not headless:
            # A real window: no headless flag, keep the GPU, hide the "unsupported flag" bar.
            args.remove("--headless=new")
            args.remove("--disable-gpu")
            args.insert(1, "--test-type")
        # Chromium refuses to run as root with its sandbox; some CI machines cannot
        # create the sandbox either (BLACKWALL_CHROME_NO_SANDBOX=1). Otherwise it stays on.
        if os.geteuid() == 0 or os.environ.get("BLACKWALL_CHROME_NO_SANDBOX") == "1":
            args.insert(1, "--no-sandbox")
        args[1:1] = extra_args or []
        to_child_r, to_child_w = os.pipe()     # we write, browser reads on fd 3
        from_child_r, from_child_w = os.pipe() # browser writes on fd 4, we read

        def child_fds() -> None:
            # Copy first: the pipes may already sit on fd 3/4 (dup2(3, 3) would keep
            # close-on-exec), or crosswise. Then make 3 and 4 inheritable explicitly.
            r, w = os.dup(to_child_r), os.dup(from_child_w)
            os.dup2(r, 3)
            os.dup2(w, 4)
            os.set_inheritable(3, True)
            os.set_inheritable(4, True)

        # close_fds would close fds 3/4 after preexec_fn has set them; with it off, only
        # fds 3/4 are inherited (Python's own fds are non-inheritable, PEP 446).
        # Chromium's own output goes to a file in the profile: its tail explains a failed start.
        self._log_path = os.path.join(self.profile, "chromium.log")
        self._log = open(self._log_path, "wb")
        env = dict(os.environ)
        if headless and (nothing := shutil.which("true")):
            # A page's mailto: or other link of an outside program makes Chromium run xdg-open, headless without asking:
            # it would open on the user's desktop. (A link, not a script: the profile may be on a noexec file system.)
            tools = os.path.join(self.profile, "no-programs")
            os.makedirs(tools, exist_ok=True)
            for name in ("xdg-open", "xdg-email"):
                if not os.path.lexists(os.path.join(tools, name)):
                    os.symlink(nothing, os.path.join(tools, name))
            env["PATH"] = tools + os.pathsep + env.get("PATH", os.defpath)
        # A browser of ours alone is a process group of its own: a page's process that is busy in a loop outlives it otherwise.
        self._group = headless and not self.persistent
        try:
            self.proc = subprocess.Popen(args, env=env, close_fds=False, preexec_fn=child_fds, start_new_session=self._group,
                                         stdin=subprocess.DEVNULL, stdout=self._log, stderr=self._log)
        except BaseException as exc:            # not a program, no memory, ...: nothing of it stays
            for fd in (to_child_r, to_child_w, from_child_r, from_child_w):
                os.close(fd)
            self._log.close()
            if not self.persistent:
                shutil.rmtree(self.profile, ignore_errors=True)
            if isinstance(exc, (OSError, subprocess.SubprocessError)):
                raise CDPError(f"browser did not start: {exc}") from exc
            raise
        _running.add(self)
        os.close(to_child_r)
        os.close(from_child_w)
        self._w = os.fdopen(to_child_w, "wb", buffering=0)
        self._r = os.fdopen(from_child_r, "rb", buffering=0)
        self._next = 0
        self._lock = threading.Lock()
        self._pending: dict[int, dict] = {}
        self._waiting: set[int] = set()     # calls someone still waits for; a later answer is dropped
        self._events: list[dict] = []
        self._sizes: list[int] = []         # of the events, in bytes
        self._weight = 0                    # their sum
        self._base = 0      # absolute sequence number of _events[0]: marks stay valid after trimming
        self._cond = threading.Condition()
        self._closed = False
        self._reader_thread = threading.Thread(target=self._reader, daemon=True)
        self._reader_thread.start()
        # A cold start can take a while: the very first launch on a fresh machine took 19 s
        # on a CI runner (0.4 s afterwards) and over 30 s under load. Wait for the browser
        # to answer before the first real command, and say why if it does not.
        started = time.monotonic()
        try:
            self.call("Browser.getVersion", timeout=start_timeout or max(COLD_START_TIMEOUT, timeout))
            # No downloads: a page (or the agent's browser_eval) could otherwise write files into the
            # user's ~/Downloads without asking (<a download> on a Blob / data: URL, an attachment).
            # Browser-wide, so every tab and popup of this browser is covered. A browser that cannot
            # deny downloads is not used.
            self.call("Browser.setDownloadBehavior", {"behavior": "deny"})
        except CDPError as exc:
            tail = self.log_tail()
            alive = self.proc.poll() is None
            if self._group:
                self.kill()             # it does not answer: nothing to ask it
            self.close()
            raise CDPError(f"browser did not start after {time.monotonic() - started:.0f}s "
                           f"({'still running' if alive else f'exited {self.proc.returncode}'}): {exc}"
                           + (f" — {tail}" if tail else ""))

    # -- transport ------------------------------------------------------------------
    def _reader(self) -> None:
        parts: list[bytes] = []                 # of a message whose end has not come
        while True:
            try:
                chunk = self._r.read(65536)
            except (OSError, ValueError):     # ValueError: close() closed our end between two reads
                chunk = b""
            if not chunk:
                with self._cond:
                    self._closed = True
                    self._cond.notify_all()
                return
            *whole, rest = chunk.split(b"\0")
            for piece in whole:
                raw = b"".join([*parts, piece])
                parts = []
                try:
                    msg = json.loads(raw)
                except ValueError:
                    continue
                size = len(raw)
                if size > MAX_PAGE_WORDS and msg.get("method") in _PAGE_WORDS:
                    msg = _short_texts(msg)
                    size = min(size, len(json.dumps(msg)))
                elif size > MAX_SENT_BODY and msg.get("method") in ("Fetch.requestPaused", "Network.requestWillBeSent"):
                    _drop_long_body(msg["params"].get("request") or {})
                    size = min(size, len(json.dumps(msg)))
                if b"\\ud" in raw.lower():       # an escaped surrogate: a half emoji, or a whole one
                    msg = _whole_text(msg)
                self._push(msg, size)
                if self.dismiss_dialogs and msg.get("method") == "Page.javascriptDialogOpening":
                    self._dismiss(msg)
            if rest:
                parts.append(rest)

    def _dismiss(self, ev: dict) -> None:
        """Answer a dialog without waiting for the reply: this runs in the thread that reads the replies. "Leave
        this page?" gets a yes (the navigation is ours), everything else a no."""
        accept = (ev.get("params") or {}).get("type") == "beforeunload"
        with self._lock:
            self._next += 1
            msg = {"id": self._next, "method": "Page.handleJavaScriptDialog", "params": {"accept": accept},
                   "sessionId": ev.get("sessionId")}
            with contextlib.suppress(OSError, ValueError):       # the browser is gone
                self._w.write(json.dumps(msg).encode("utf-8") + b"\0")

    def _push(self, msg: dict, size: int = 0) -> None:
        with self._cond:
            if "id" in msg:
                if msg["id"] in self._waiting:
                    self._pending[msg["id"]] = msg
            else:
                self._events.append(msg)
                self._sizes.append(size)
                self._weight += size
                drop = max(0, len(self._events) - MAX_EVENTS)
                left = self._weight - sum(self._sizes[:drop])
                while left > MAX_EVENT_BYTES and drop < len(self._events) - 1:      # (the newest one always stays)
                    left -= self._sizes[drop]
                    drop += 1
                if drop:
                    self._weight = left
                    del self._events[:drop], self._sizes[:drop]
                    self._base += drop
            self._cond.notify_all()

    def call(self, method: str, params: Optional[dict] = None, session: Optional[str] = None,
             timeout: Optional[float] = None) -> dict:
        with self._lock:
            self._next += 1
            mid = self._next
            msg: dict[str, Any] = {"id": mid, "method": method, "params": params or {}}
            if session:
                msg["sessionId"] = session
            with self._cond:
                self._waiting.add(mid)
            try:
                self._w.write(json.dumps(msg).encode("utf-8") + b"\0")
            except (OSError, ValueError) as exc:
                # BrokenPipeError: the browser exited (e.g. the user closed its window);
                # ValueError: our end of the pipe was already closed by close()
                with self._cond:
                    self._waiting.discard(mid)
                raise CDPError(f"browser exited before {method} ({type(exc).__name__})") from exc
        deadline = time.monotonic() + (timeout or self.timeout)
        with self._cond:
            try:
                while mid not in self._pending:
                    if self._closed:
                        raise CDPError(f"browser exited during {method}")
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise CDPError(f"timeout waiting for {method}")
                    self._cond.wait(left)
                res = self._pending.pop(mid)
            finally:
                self._waiting.discard(mid)
        if "error" in res:
            raise CDPError(f"{method}: {res['error'].get('message')}")
        return res.get("result", {})

    def events_since(self, mark: int, session: Optional[str] = None) -> tuple[list[dict], int]:
        """Events received after position ``mark`` (optionally for one session)."""
        with self._cond:
            evs = self._events[max(mark - self._base, 0):]
            new_mark = self._base + len(self._events)
        if session:
            evs = [e for e in evs if e.get("sessionId") == session]
        return evs, new_mark

    def wait_events(self, mark: int, timeout: float) -> tuple[list[dict], int]:
        """Block until events newer than ``mark`` exist (or ``timeout``); returns (events, new mark)."""
        deadline = time.monotonic() + timeout
        with self._cond:
            while self._base + len(self._events) <= mark and not self._closed:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                self._cond.wait(left)
            evs = self._events[max(mark - self._base, 0):]
            return evs, self._base + len(self._events)

    def mark(self) -> int:
        with self._cond:
            return self._base + len(self._events)

    def wait_event(self, method: str, session: Optional[str], mark: int, timeout: float) -> Optional[dict]:
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                for e in self._events[max(mark - self._base, 0):]:
                    if e.get("method") == method and (session is None or e.get("sessionId") == session):
                        return e
                left = deadline - time.monotonic()
                if left <= 0 or self._closed:
                    return None
                self._cond.wait(left)

    # -- pages ---------------------------------------------------------------------
    def new_page(self) -> str:
        """Open a tab and return its CDP session id (Page/Runtime/Network enabled)."""
        target = self.call("Target.createTarget", {"url": "about:blank"})["targetId"]
        session = self.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        for domain in ("Page", "Runtime", "Network"):
            self.call(f"{domain}.enable", {}, session)
        return session

    def log_tail(self, n: int = 4000) -> str:
        try:
            with open(self._log_path, "rb") as f:
                data = f.read()[-n:]
            return data.decode("utf-8", "replace").strip().replace("\n", " | ")
        except OSError:
            return ""

    def close(self) -> None:
        if self.alive():
            try:
                self.call("Browser.close", {}, timeout=3)
            except CDPError:      # exited meanwhile: nothing left to ask
                pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                self.proc.wait(timeout=5)
        if self._group:
            self.kill()             # what is left of it
        # The browser is gone, so the reader sees the end of the pipe: let it finish before its file is closed.
        self._reader_thread.join(timeout=2)
        with self._lock:      # not under a call() of another thread that is writing right now
            with contextlib.suppress(OSError):
                self._w.close()
        for f in (self._r, self._log):
            with contextlib.suppress(OSError):
                f.close()
        if not self.persistent:
            _delete_profile(self.profile)
        _running.discard(self)

    def kill(self) -> None:
        with contextlib.suppress(OSError):          # nothing is left
            if self._group:
                os.killpg(self.proc.pid, signal.SIGKILL)
            else:
                self.proc.kill()

    def alive(self) -> bool:
        return self.proc.poll() is None and not self._closed

    def __enter__(self) -> "Browser":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
