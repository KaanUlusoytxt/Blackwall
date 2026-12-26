"""Browser-powered crawler (Burp: "browser-powered scanning" crawl).

A headless Chromium (``cdp.Browser``) renders every page through Blackwall's proxy,
so all traffic — XHR/fetch calls made by JavaScript included — lands in History
(source ``crawler-js``) and goes through scope, global headers and Match & Replace.

Per page it waits for the network to settle, then collects:

* links (``a``/``area``/``iframe``/``frame``), URLs the app routes to on its own
  (``history.pushState`` / ``replaceState``, ``location.hash`` routes, ``window.open``),
* forms — GET forms are always followed with filled-in values; POST forms are
  submitted only when ``submit_post_forms`` is on (they can change state),
* a limited click pass over buttons / ``[onclick]`` / ``[role=button]`` elements
  that are not links, recording where they lead. After a click that opens another page
  the page is loaded again (a few times at most) for the ones not clicked yet.

Login: with ``username`` / ``password`` it opens ``login_url`` (or the start page),
fills the login form (one user name, one password) and submits it before crawling;
the same form met later (the session ended) is filled again. Other forms with a
password field (change password, close account) are POST forms like any other. The
browser keeps its cookies for the whole crawl. Links and forms matching ``exclude``
(logout, delete, …; a button by its text, label or title) are never used, and no
POST form that goes to another host is submitted.
"""
from __future__ import annotations

import json
import re
import time
from typing import Optional
from urllib.parse import urldefrag, urlsplit

from blackwall import cdp, config

# Installed before any page script: records where the app navigates by itself.
HOOK_JS = r"""
(() => {
  if (window.__bw) return;
  window.__bw = { urls: [] };
  const rec = (u) => { try { window.__bw.urls.push(new URL(u, location.href).href); } catch (e) {} };
  for (const k of ["pushState", "replaceState"]) {
    const orig = history[k];
    history[k] = function (s, t, u) { if (u != null) rec(u); return orig.apply(this, arguments); };
  }
  const open = window.open;
  window.open = function (u) { if (u) rec(u); return null; };
  addEventListener("hashchange", () => rec(location.href));
})();
"""

# What a control calls itself, for the exclusion: text, value, label, title, also of an icon in it. Twice, the second
# time with "-" for spaces: the default exclusion knows "log-out".
NAMES_JS = r"""
((e) => {
  const get = Element.prototype.getAttribute, out = [];
  const add = (x, keys) => { for (const k of keys) out.push(get.call(x, k) || ""); };
  for (const v of [e.innerText, e.value]) if (typeof v === "string") out.push(v);
  add(e, ["onclick", "aria-label", "title", "alt", "id", "name"]);
  for (const c of Element.prototype.querySelectorAll.call(e, "[alt], [title], [aria-label], title")) {
    add(c, ["alt", "title", "aria-label"]);
    if (c.tagName.toLowerCase() === "title") out.push(c.textContent);
  }
  const s = out.join(" ");
  return s + " " + s.replace(/\s+/g, "-");
})
"""

# The controls of a form. Not form.elements: a field with that name takes its place.
ELEMENTS_JS = '((f) => [...Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "elements").get.call(f)])'

# Does a field ask for the user name?
USER_JS = """((el) => ["text", "email", "tel"].includes(el.type) &&
  /user|login|e-?mail|name|account|kullan|e-?posta/i.test([el.name, el.id, el.type, el.autocomplete, el.placeholder].join(" ")))"""

# Collects links, forms and the recorded URLs of the current page. ``login``: one empty user name field, one password.
EXTRACT_JS = r"""
(() => {
  const names = NAMES, elements = ELEMENTS, isUser = USER, get = Element.prototype.getAttribute;
  const abs = (u) => { try { return new URL(u, document.baseURI).href; } catch (e) { return null; } };
  const links = [];
  for (const a of document.querySelectorAll("a[href], area[href]")) links.push(abs(a.getAttribute("href")));
  for (const f of document.querySelectorAll("iframe[src], frame[src]")) links.push(abs(f.getAttribute("src")));
  const forms = [];
  document.querySelectorAll("form").forEach((f, i) => {
    const fields = [], all = elements(f).filter((e) => !e.disabled);
    const pw = all.filter((e) => e.type === "password"), who = all.filter(isUser);
    const buttons = all.filter((e) => e.type === "submit")
      .concat([...Element.prototype.querySelectorAll.call(f, "input[type=image]")]);
    for (const el of all) {
      if (!el.name) continue;
      fields.push({ name: el.name, type: (el.type || el.tagName).toLowerCase(), value: el.value || "",
                    options: el.tagName === "SELECT" ? [...el.options].map((o) => o.value) : null });
    }
    forms.push({ index: i, action: abs(get.call(f, "action") || location.href),
                 method: (get.call(f, "method") || "GET").toUpperCase(), fields,
                 passwords: pw.length, buttons: buttons.map(names).join(" "),
                 login: pw.length === 1 && pw[0].autocomplete !== "new-password" && who.length === 1 && !who[0].value });
  });
  return { title: document.title, url: location.href, links: links.filter(Boolean),
           forms, routed: (window.__bw && window.__bw.urls) || [] };
})()
""".replace("NAMES", NAMES_JS.strip()).replace("ELEMENTS", ELEMENTS_JS).replace("USER", USER_JS)

# Finds up to ``max`` clickable non-link elements and keeps them in the page for CLICK_JS. Returns what tells each of
# them again after the page was loaded anew: its HTML, its place among all of them, its id. ``left``: only these, as an
# earlier call gave them. One that changed or moved is left out: it could be one that was clicked already. So is one
# that has the same name as another (``alone``): numbered ids and attributes go to other elements when the page has one more.
CONTROLS_JS = r"""
((max, left) => {
  const seen = new Set(), get = Element.prototype.getAttribute, out = [], found = [];
  // a click on a submit button, or on an icon in one, sends its form
  const submits = (e) => { const b = e.closest("button, input"); return b && b.form && ["submit", "image"].includes(b.type); };
  const all = [...document.querySelectorAll("button, [onclick], [role=button], [role=link], [role=tab]")], alike = new Map();
  const bare = (e) => JSON.stringify([e.tagName, e.textContent, get.call(e, "aria-label"), get.call(e, "title"), get.call(e, "value"),
                                      (get.call(e, "onclick") || "").replace(/\d+/g, "")]);
  for (const e of all) alike.set(bare(e), (alike.get(bare(e)) || 0) + 1);
  all.forEach((e, place) => {
    if (e instanceof HTMLFormElement || e.closest("a[href]") || submits(e)) return;
    const html = e.outerHTML.slice(0, 200), id = get.call(e, "id") || "", alone = alike.get(bare(e)) === 1;
    if (seen.has(html) || out.length >= max) return;
    seen.add(html);
    if (left && !left.some((c) => c.html === html && c.id === id && alone && c.alone && (id || c.place === place))) return;
    out.push({ html, place, id, alone });
    found.push(e);
  });
  window.__bw = window.__bw || { urls: [] };
  window.__bw.controls = found;
  return out;
})
"""

# Clicks control ``i`` of CONTROLS_JS. False: the exclusion matches it; null: another page is open by now.
CLICK_JS = r"""
((i) => {
  const names = NAMES, e = window.__bw && window.__bw.controls && window.__bw.controls[i];
  if (!e) return null;
  const around = e.closest("button, [role=button]");
  if (EXCLUDE.test(names(e) + (around && around !== e ? " " + names(around) : ""))) return false;
  try { e.click(); } catch (x) {}
  return true;
})
""".replace("NAMES", NAMES_JS.strip())

# [is it still the page CONTROLS_JS ran in, the URLs recorded by HOOK_JS]
CLICKED_JS = "[!!(window.__bw && window.__bw.controls), (window.__bw && window.__bw.urls) || []]"
CLICK_WAIT = 0.12             # s a click gets to have its effect
MAX_RELOADS = 5               # times a page is loaded again because a click left it, for the controls not clicked yet

# Where a form of the open page would be sent now: [method, URL].
FORM_TARGET_JS = r"""
((index) => {
  const f = document.forms[index], get = Element.prototype.getAttribute;
  if (!f) return null;
  try {
    return [(get.call(f, "method") || "GET").toUpperCase(),
            new URL(get.call(f, "action") || location.href, document.baseURI).href];
  } catch (e) { return null; }
})
"""

# Fills form ``index`` and submits it, if it still goes to ``want`` ([method, URL]); checked in the same script as the
# submit, because another page may have been opened since the form was read. Values are set the way typing does (the
# native setter, then input and change events): React and Vue keep what those events tell them, not el.value.
# True, false (it changed) or the name of the field whose value the browser refuses: then nothing is sent.
FILL_JS = r"""
((index, user, pass, want) => {
  const f = document.forms[index];
  const same = () => JSON.stringify((TARGET)(index)) === JSON.stringify(want);
  if (!f || !same()) return false;
  const all = (ELEMENTS)(f), isUser = USER;
  const texts = all.filter((e) => !e.disabled && ["text", "email", "tel"].includes(e.type));
  // the only text field beside one password asks for the user, whatever its name
  const only = texts.length === 1 && all.filter((e) => e.type === "password").length === 1 ? texts[0] : null;
  const kinds = { INPUT: HTMLInputElement, TEXTAREA: HTMLTextAreaElement, SELECT: HTMLSelectElement };
  const put = (el, v) => {
    Object.getOwnPropertyDescriptor(kinds[el.tagName].prototype, "value").set.call(el, v);
    for (const t of ["input", "change"]) el.dispatchEvent(new Event(t, { bubbles: true }));
  };
  const pick = (el) => {
    if (!kinds[el.tagName]) return;
    const t = (el.type || el.tagName).toLowerCase();
    if (t === "hidden" || t === "submit" || t === "button" || t === "file" || el.disabled) return;
    if (t === "password") { put(el, pass); return; }
    if (t === "checkbox" || t === "radio") { if (!el.checked) el.click(); return; }
    if (el.tagName === "SELECT") { const o = [...el.options].find((o) => o.value); if (o) put(el, o.value); return; }
    if (el.value) return;
    if (user && (el === only || isUser(el))) { put(el, user); return; }
    put(el, t === "email" ? "blackwall@example.com" : t === "number" || t === "range" ? "1"
      : t === "tel" ? "5550000" : t === "url" ? "https://example.com/" : t === "date" ? "2024-01-01"
      : "blackwall");
  };
  for (const el of all) pick(el);
  if (!same()) return false;            // the page's own handlers sent the form somewhere else
  const bad = Element.prototype.hasAttribute.call(f, "novalidate") ? null : all.find((e) => e.willValidate && !e.validity.valid);
  if (bad) return bad.name || bad.id || bad.type;
  HTMLFormElement.prototype.requestSubmit.call(f);
  return true;
})
""".replace("TARGET", FORM_TARGET_JS.strip()).replace("ELEMENTS", ELEMENTS_JS).replace("USER", USER_JS)


def _js_regex(rx: Optional["re.Pattern"]) -> str:
    """A JavaScript RegExp for a Python pattern: inline (?i) becomes the "i" flag
    (JavaScript rejects inline flags, which would break the whole click pass)."""
    if rx is None:
        return "/$^/"
    pattern, flags = rx.pattern, "i" if rx.flags & re.IGNORECASE else ""
    m = re.match(r"^\(\?([aiLmsux]+)\)", pattern)
    if m:
        pattern = pattern[m.end():]
        flags = "i" if "i" in m.group(1) else flags
    return f"new RegExp({json.dumps(pattern)}, {json.dumps(flags)})"


def _fill_value(field: dict) -> str:
    t = field["type"]
    if field["value"]:
        return field["value"]
    if field["options"]:
        return next((o for o in field["options"] if o), "")
    return {"email": "blackwall@example.com", "number": "1", "range": "1", "tel": "5550000",
            "url": "https://example.com/", "date": "2024-01-01"}.get(t, "blackwall")


def get_form_url(form: dict) -> Optional[str]:
    """The URL a GET form submits to, with every field filled in."""
    from urllib.parse import urlencode
    pairs = [(f["name"], _fill_value(f)) for f in form["fields"]
             if f["type"] not in ("submit", "button", "file", "reset", "image")]
    if not pairs or not form["action"]:       # EXTRACT_JS gives no action for one that is not a URL
        return None
    return form["action"].split("#", 1)[0].split("?", 1)[0] + "?" + urlencode(pairs)


SUBMIT_GRACE = 0.6            # s a submitted form gets to start its first request, on top of the quiet time


def _no_query(url: Optional[str]) -> str:
    return re.split(r"[?#]", url or "", maxsplit=1)[0]


class _Page:
    def __init__(self, b: cdp.Browser, session: str) -> None:
        self.b, self.s = b, session
        self.frame: Optional[str] = None      # the tab's top frame
        self.doc_mark = 0                     # where the load of the last whole document began
        self.status: Optional[int] = None     # and its HTTP status

    def settle(self, mark: int, timeout: float, quiet: float = 0.4, load: Optional[bool] = True) -> None:
        """Wait until the page has loaded and no request has been in flight for ``quiet`` s. ``load=False``: no
        document is loaded (a hash route), wait only for its requests. ``load=None``: unknown (a submitted form may
        load a page or only call fetch); the load is waited for once a document is asked for."""
        deadline = time.monotonic() + timeout
        if load:
            self.b.wait_event("Page.loadEventFired", self.s, mark, max(0.1, timeout))
        loading = False
        inflight: set = set()
        last = time.monotonic()
        if load is None:
            last += SUBMIT_GRACE              # the submit itself is a task of its own: give it time to start
        while time.monotonic() < deadline:
            evs, mark = self.b.events_since(mark, self.s)
            for e in evs:
                m, p = e.get("method"), e.get("params", {})
                if m in ("Page.loadEventFired", "Page.navigatedWithinDocument"):
                    loading = False
                    last = time.monotonic()
                elif m in ("Page.frameRequestedNavigation", "Network.requestWillBeSent") and load is None \
                        and p.get("frameId") == self.frame and p.get("type", "Document") == "Document":
                    loading = True
                if m == "Network.requestWillBeSent" and p.get("type") != "EventSource":      # (a stream never ends)
                    inflight.add(p.get("requestId"))
                    last = time.monotonic()
                elif m in ("Network.loadingFinished", "Network.loadingFailed"):
                    inflight.discard(p.get("requestId"))
                    last = time.monotonic()
            if not inflight and not loading and time.monotonic() - last >= quiet:
                return
            time.sleep(0.05)

    def goto(self, url: str, timeout: float) -> tuple[Optional[int], Optional[str]]:
        """Navigate; returns (document status, error)."""
        mark = self.b.mark()
        try:
            res = self.b.call("Page.navigate", {"url": url}, self.s, timeout=timeout)
        except cdp.CDPError as exc:
            return None, str(exc)
        if res.get("errorText"):
            return None, res["errorText"]
        self.frame = res.get("frameId") or self.frame
        loader = res.get("loaderId")           # none: only the fragment changed, the document stays
        self.settle(mark, timeout, load=bool(loader))
        if loader:
            self.doc_mark, self.status = mark, None
        evs, _ = self.b.events_since(self.doc_mark, self.s)
        for e in evs:
            p = e.get("params", {})
            # (an iframe's document has the same type, but another frame and loader)
            if e.get("method") == "Network.responseReceived" and p.get("type") == "Document" \
                    and (p.get("loaderId") == loader if loader else p.get("frameId") == self.frame):
                self.status = p.get("response", {}).get("status")
        return self.status, None

    def eval(self, expr: str, timeout: float = 10.0, await_promise: bool = False):
        res = self.b.call("Runtime.evaluate", {"expression": expr, "returnByValue": True,
                                               "awaitPromise": await_promise}, self.s, timeout=timeout)
        if "exceptionDetails" in res:
            raise cdp.CDPError(res["exceptionDetails"].get("text", "script error"))
        return res.get("result", {}).get("value")

    def leaves(self, mark: int, deadline: float) -> int:
        """If the page began to load another one since ``mark``, wait until that is open (or did not come: a download,
        an answer without a page). Returns the new mark."""
        going = False
        while True:
            evs, mark = self.b.events_since(mark, self.s)
            for e in evs:
                m, p = e.get("method"), e.get("params", {})
                if m == "Page.frameNavigated" and p.get("frame", {}).get("id") == self.frame:
                    going = False
                elif m == "Page.navigatedWithinDocument" and p.get("frameId") == self.frame:
                    going = False
                elif m == "Network.loadingFailed" and p.get("type") == "Document":
                    going = False
                elif m in ("Page.frameRequestedNavigation", "Network.requestWillBeSent") \
                        and p.get("frameId") == self.frame and p.get("type", "Document") == "Document":
                    going = True
            if not going or time.monotonic() >= deadline:
                return mark
            time.sleep(0.02)

    def navigated_urls(self, mark: int) -> list[str]:
        evs, _ = self.b.events_since(mark, self.s)
        out = []
        for e in evs:
            if e.get("method") == "Page.frameNavigated":
                u = e.get("params", {}).get("frame", {}).get("url")
                if u:
                    out.append(u)
            elif e.get("method") == "Page.navigatedWithinDocument":
                u = e.get("params", {}).get("url")
                if u:
                    out.append(u)
        return out


def crawl(job: dict, proxy: Optional[str]) -> None:
    """Run the crawl described by ``job`` (blocking; run it in a worker thread)."""
    from blackwall import db, target

    start = job["start_url"]
    host = urlsplit(start).hostname
    exclude = re.compile(job["exclude"]) if job.get("exclude") else None      # for the buttons' texts
    excluded = target.exclude_matcher(job.get("exclude"))
    timeout = float(job.get("timeout") or 15)
    # The password is kept under "_password" so the job status API never returns it.
    user, password = job.get("username") or "", job.get("_password") or ""
    own_hosts = {host, urlsplit(job.get("login_url") or start).hostname}
    login_form: Optional[tuple[str, str]] = None      # (method, address) of the login form that was submitted
    unsent: set[tuple[str, str]] = set()              # password forms named in the log
    seen: set[str] = set()
    queue: list[tuple[str, int]] = []

    def key(u: str) -> str:
        base, frag = urldefrag(u)
        # Hash routes (#/path) are pages of a single-page app; plain anchors are not.
        return base + ("#" + frag if frag.startswith(("/", "!")) else "")

    def push(u: str, depth: int, kind: str) -> None:
        if not u or not u.startswith(("http://", "https://")):
            return
        sp = urlsplit(u)
        k = key(u)
        if sp.hostname != host or k in seen:
            return
        if excluded(u):
            job["skipped"] += 1
            return
        if not config.host_in_scope(sp.hostname or ""):
            job["skipped"] += 1
            return
        seen.add(k)
        if depth <= job["max_depth"]:
            queue.append((k, depth))
            job["queued"] = len(queue)

    fill = f"({FILL_JS})"
    conn = db.connect()
    target.init(conn)

    def running() -> bool:
        return job["state"] == "running"

    def submit(b, page: _Page, form: dict, guard: bool = True) -> bool:
        """Fill and submit ``form`` (as EXTRACT_JS read it) on the open page. False, and nothing is sent, when the
        page changed so that its place is taken by another form, when the form now leads to an excluded address, or
        when the crawl was cancelled."""
        mark = b.mark()
        now = page.eval(f"({FORM_TARGET_JS.strip()})({form['index']})")
        # the query may differ (a token made for each load); the exclusion looks at the one it has now
        if not now or now[0] != form["method"] or _no_query(now[1]) != _no_query(form["action"]) \
                or (guard and excluded(now[1])):
            job["log"].append(f"form {form['action']}: not submitted, the page changed")
            return False
        if not running():
            return False
        sent = page.eval(f"{fill}({form['index']}, {json.dumps(user)}, {json.dumps(password or 'Blackwall1!')}, "
                         f"{json.dumps(now)})")
        if sent is not True:
            job["log"].append(f"form {form['action']}: not submitted, " +
                              (f"the browser refuses the value of the field {sent!r}" if sent else "the page changed"))
            return False
        page.settle(mark, timeout, load=None)
        return True

    def refused(form: dict) -> bool:
        """Does the exclusion match the form's address or one of its buttons?"""
        return excluded(form["action"] or "") or bool(exclude and exclude.search(form["buttons"]))

    def address(form: dict) -> tuple[str, str]:
        return form["method"], _no_query(form["action"])

    def leaves(form: dict) -> bool:
        """Does the form go to another host than the crawl's (and the login page's)?"""
        sp = urlsplit(form["action"] or "")
        return sp.scheme in ("http", "https") and sp.hostname not in own_hosts and address(form) != login_form

    def submittable(form: dict) -> bool:
        """May this POST form be submitted? One with a password field that stays unsent is named in the log, once."""
        is_login = bool(form["login"] and user and password and login_form in (None, address(form)))
        why = "it goes to another host" if leaves(form) else "it is not the login form, and POST forms are off"
        if (is_login or job.get("submit_post_forms")) and not leaves(form):
            return True
        if (is_login or job.get("submit_post_forms") or (form["passwords"] and user and password)) \
                and address(form) not in unsent:
            unsent.add(address(form))
            job["log"].append(f"form {form['action']}: not submitted, {why}")
        return False

    def click_all(b, page: _Page, url: str) -> list[str]:
        """Click the controls of the open page, each at most once; returns the URLs its scripts led to. A click that
        opens another page ends the page: it is loaded again for the rest, at most MAX_RELOADS times."""
        deadline = time.monotonic() + timeout
        urls: dict[str, None] = {}

        def left() -> float:
            return max(0.5, deadline - time.monotonic())

        def look() -> bool:
            """Note the recorded URLs. Is the page still open?"""
            try:
                here, found = page.eval(CLICKED_JS, timeout=left())
            except cdp.CDPError:            # it is just being replaced
                return False
            if isinstance(found, list):     # (the page can put anything there)
                urls.update(dict.fromkeys(u for u in found if isinstance(u, str)))
            return bool(here)

        mark = b.mark()
        todo = page.eval(f"({CONTROLS_JS.strip()})({int(job.get('max_clicks', 15))}, null)", timeout=left()) or []
        address = _no_query(page.eval("location.href", timeout=left()))
        for reloads in range(MAX_RELOADS + 1):
            here = True
            for i, control in enumerate(list(todo)):
                if not running() or time.monotonic() >= deadline:
                    return list(urls)
                todo.remove(control)        # before the click: whatever comes of it, there is no second one
                try:
                    did = page.eval(f"({click_fn.strip()})({i})", timeout=left())
                except cdp.CDPError:
                    did = True              # unknown
                if did is False:
                    continue
                if did is None:             # a click before this one opened another page late
                    todo.insert(0, control)
                    here = False
                    break
                time.sleep(CLICK_WAIT)
                look()
                mark = page.leaves(mark, deadline)
                here = look()
                if not here:
                    break
            if here or not todo or reloads == MAX_RELOADS or not running() or time.monotonic() >= deadline:
                break
            if job.get("delay_ms"):
                time.sleep(job["delay_ms"] / 1000.0)
                if not running():
                    break
            try:
                if "#" in url:              # (see follow)
                    page.goto("about:blank", left())
                _, err = page.goto(url, left())
                # another page now (the session ended, say): its controls are not these
                if err or not running() or _no_query(page.eval("location.href", timeout=left())) != address:
                    break
                mark = b.mark()
                todo = page.eval(f"({CONTROLS_JS.strip()})({len(todo)}, {json.dumps(todo)})", timeout=left()) or []
            except cdp.CDPError:
                break
        return list(urls)

    def follow(b, page: _Page, info: dict, clicked: list[str], mark: int, rec: dict) -> None:
        """Queue what the open page leads to: links, routes, navigations and forms."""
        nonlocal login_form
        url, depth = rec["url"], rec["depth"]
        found: list[tuple[str, str]] = [(u, "link") for u in info.get("links", [])]
        found += [(u, "route") for u in info.get("routed", []) + clicked]
        found += [(u, "navigation") for u in dict.fromkeys(page.navigated_urls(mark))]
        for f in info.get("forms", []):
            if job["state"] != "running":
                return
            if refused(f):
                job["skipped"] += 1
                continue
            if f["method"] == "GET":
                gu = get_form_url(f)
                if gu:
                    found.append((gu, "form"))
            elif submittable(f):
                # back to the page first: a click or the form before this one may have opened another
                if "#" in url:                # else only the fragment "changes" and the page stays as it is; not a
                    page.goto("about:blank", timeout)       # reload: that could send the form before this one again
                _, err = page.goto(url, timeout)
                if err:
                    job["log"].append(f"form {f['action']}: not submitted, {url} did not load again: {err}")
                    continue
                try:
                    if submit(b, page, f):
                        if f["login"] and user and password:
                            login_form = login_form or address(f)
                        job["forms_submitted"] = job.get("forms_submitted", 0) + 1
                        found.append((page.eval("location.href"), "form-post"))
                except cdp.CDPError as exc:
                    job["log"].append(f"form {f['action']}: {exc}")
        if job["state"] != "running":
            return
        rec["found"] = len(found)
        target.record_links(conn, [(u, k) for u, k in found if u.startswith(("http://", "https://"))], None)
        for u, kind in found:
            push(u, depth + 1, kind)

    try:
        with cdp.Browser(proxy, timeout=timeout + 10, dismiss_dialogs=True) as b:
            s = b.new_page()
            if proxy:
                b.call("Network.setExtraHTTPHeaders", {"headers": {"X-Blackwall-Source": "crawler-js"}}, s)
            b.call("Page.addScriptToEvaluateOnNewDocument", {"source": HOOK_JS}, s)
            page = _Page(b, s)
            click_fn = CLICK_JS.replace("EXCLUDE", _js_regex(exclude))

            if user and password:
                login_url = job.get("login_url") or start
                _, err = page.goto(login_url, timeout)
                info = page.eval(EXTRACT_JS) if not err and running() else None
                forms = (info or {}).get("forms", [])
                # the page the user names is taken as it is; on the start page the exclusion counts
                form = next((f for f in forms if f["login"] and (job.get("login_url") or not refused(f))), None)
                if form is None and job.get("login_url"):      # the user says it is the login page
                    form = next((f for f in forms if f["passwords"] == 1), None)
                if not running():            # cancelled while the login page loaded: the credentials stay here
                    pass
                elif form is None:
                    job["log"].append(f"login: no login form (a user name and one password) at {login_url}" +
                                      ("" if job.get("login_url") else "; enter the address of the login page"))
                elif not job.get("login_url") and leaves(form):
                    job["log"].append(f"login: the form at {login_url} goes to another host ({form['action']}); to send "
                                      "the login there, enter this address as the login page")
                elif submit(b, page, form, guard=False):
                    login_form = address(form)
                    job["logged_in_at"] = page.eval("location.href")
                    job["log"].append(f"login submitted at {login_url} → {job['logged_in_at']}")

            if not exclude:
                job["log"].append("no exclusion pattern: logout / delete links are followed too")
            push(target.with_path(start), 0, "start")
            while queue and job["state"] == "running" and job["done"] < job["max_pages"]:
                url, depth = queue.pop(0)
                job["queued"] = len(queue)
                if job.get("delay_ms"):
                    time.sleep(job["delay_ms"] / 1000.0)
                    if job["state"] != "running":
                        break
                mark = b.mark()
                status, err = page.goto(url, timeout)
                rec = {"url": url, "status": status, "length": None, "depth": depth, "flow_id": None,
                       "error": err, "title": None, "found": 0}
                job["done"] += 1
                job["pages"].append(rec)
                if err:
                    continue
                try:
                    info = page.eval(EXTRACT_JS) or {}
                except cdp.CDPError as exc:
                    info = {}
                    job["log"].append(f"{url}: {exc}")
                clicked: list[str] = []
                if job.get("click", True) and running():
                    try:
                        clicked = click_all(b, page, url)
                    except cdp.CDPError:
                        pass                          # the page did not answer: what it opened is seen below
                    except Exception as exc:  # noqa: BLE001 - (see follow below)
                        job["log"].append(f"{url}: controls not clicked: {type(exc).__name__}: {exc}")
                rec["title"] = info.get("title")
                if job["state"] != "running":     # cancelled while the page was open: nothing more is sent or recorded
                    break
                try:
                    follow(b, page, info, clicked, mark, rec)
                except cdp.CDPError:
                    raise
                except Exception as exc:  # noqa: BLE001 - one page with odd links or forms never ends the crawl
                    rec["error"] = f"links not read: {type(exc).__name__}: {exc}"
    except cdp.CDPError as exc:
        job["state"], job["error"] = "error", str(exc)
    finally:
        conn.close()
        if job["state"] == "running":
            job["state"] = "done"
