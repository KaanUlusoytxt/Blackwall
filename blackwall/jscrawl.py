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
  that are not links, recording where they lead.

Login: with ``username`` / ``password`` it opens ``login_url`` (or the start page),
fills the first form with a password field and submits it before crawling; any
login form met later is filled the same way. The browser keeps its cookies for
the whole crawl. Links matching ``exclude`` (logout, delete, …) are never opened.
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

# Collects links, forms and the recorded URLs of the current page.
EXTRACT_JS = r"""
(() => {
  const abs = (u) => { try { return new URL(u, document.baseURI).href; } catch (e) { return null; } };
  const links = [];
  for (const a of document.querySelectorAll("a[href], area[href]")) links.push(abs(a.getAttribute("href")));
  for (const f of document.querySelectorAll("iframe[src], frame[src]")) links.push(abs(f.getAttribute("src")));
  const forms = [];
  document.querySelectorAll("form").forEach((f, i) => {
    const fields = [];
    for (const el of f.elements) {
      if (!el.name || el.disabled) continue;
      fields.push({ name: el.name, type: (el.type || el.tagName).toLowerCase(), value: el.value || "",
                    options: el.tagName === "SELECT" ? [...el.options].map((o) => o.value) : null });
    }
    forms.push({ index: i, action: abs(f.getAttribute("action") || location.href),
                 method: (f.getAttribute("method") || "GET").toUpperCase(), fields,
                 login: !!f.querySelector("input[type=password]") });
  });
  return { title: document.title, url: location.href, links: links.filter(Boolean),
           forms, routed: (window.__bw && window.__bw.urls) || [] };
})()
"""

# Clicks up to N clickable non-link elements; navigation they cause is recorded by HOOK_JS
# (SPA routes) or by the frame-navigation events (full page loads).
CLICK_JS = r"""
(async (max) => {
  const seen = new Set();
  const cands = [...document.querySelectorAll("button, [onclick], [role=button], [role=link], [role=tab]")]
    .filter((e) => !e.closest("a[href]") && !(e.form && (e.type || "").toLowerCase() === "submit"))
    .filter((e) => { const k = e.outerHTML.slice(0, 200); if (seen.has(k)) return false; seen.add(k); return true; })
    .slice(0, max);
  let n = 0;
  for (const e of cands) {
    if (EXCLUDE.test((e.innerText || "") + " " + (e.getAttribute("onclick") || ""))) continue;
    try { e.click(); n++; } catch (x) {}
    await new Promise((r) => setTimeout(r, 120));
  }
  return n;
})
"""

FILL_JS = r"""
((index, user, pass, submit) => {
  const f = document.forms[index];
  if (!f) return false;
  const pick = (el) => {
    const t = (el.type || el.tagName).toLowerCase(), n = (el.name || "").toLowerCase();
    if (t === "hidden" || t === "submit" || t === "button" || t === "file" || el.disabled) return;
    if (t === "password") { el.value = pass; return; }
    if (t === "checkbox" || t === "radio") { el.checked = true; return; }
    if (el.tagName === "SELECT") { const o = [...el.options].find((o) => o.value); if (o) el.value = o.value; return; }
    if (el.value) return;
    if (user && /user|login|email|name|account/.test(n + " " + t)) { el.value = user; return; }
    el.value = t === "email" ? "blackwall@example.com" : t === "number" || t === "range" ? "1"
      : t === "tel" ? "5550000" : t === "url" ? "https://example.com/" : t === "date" ? "2024-01-01"
      : "blackwall";
  };
  for (const el of f.elements) pick(el);
  if (submit) { if (f.requestSubmit) f.requestSubmit(); else f.submit(); }
  return true;
})
"""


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


class _Page:
    def __init__(self, b: cdp.Browser, session: str) -> None:
        self.b, self.s = b, session

    def settle(self, mark: int, timeout: float, quiet: float = 0.4) -> None:
        """Wait until the page has loaded and no request has been in flight for ``quiet`` s."""
        deadline = time.monotonic() + timeout
        self.b.wait_event("Page.loadEventFired", self.s, mark, max(0.1, timeout))
        inflight: set = set()
        last = time.monotonic()
        while time.monotonic() < deadline:
            evs, mark = self.b.events_since(mark, self.s)
            for e in evs:
                m, p = e.get("method"), e.get("params", {})
                if m == "Network.requestWillBeSent":
                    inflight.add(p.get("requestId"))
                    last = time.monotonic()
                elif m in ("Network.loadingFinished", "Network.loadingFailed"):
                    inflight.discard(p.get("requestId"))
                    last = time.monotonic()
            if not inflight and time.monotonic() - last >= quiet:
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
        self.settle(mark, timeout)
        evs, _ = self.b.events_since(mark, self.s)
        status = None
        for e in evs:
            p = e.get("params", {})
            if e.get("method") == "Network.responseReceived" and p.get("type") == "Document":
                status = p.get("response", {}).get("status")
        return status, None

    def eval(self, expr: str, timeout: float = 10.0, await_promise: bool = False):
        res = self.b.call("Runtime.evaluate", {"expression": expr, "returnByValue": True,
                                               "awaitPromise": await_promise}, self.s, timeout=timeout)
        if "exceptionDetails" in res:
            raise cdp.CDPError(res["exceptionDetails"].get("text", "script error"))
        return res.get("result", {}).get("value")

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
    exclude = re.compile(job["exclude"]) if job.get("exclude") else None
    timeout = float(job.get("timeout") or 15)
    # The password is kept under "_password" so the job status API never returns it.
    user, password = job.get("username") or "", job.get("_password") or ""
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
        if exclude and exclude.search(u):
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

    def follow(b, page: _Page, info: dict, clicked: list[str], mark: int, rec: dict) -> None:
        """Queue what the open page leads to: links, routes, navigations and forms."""
        url, depth = rec["url"], rec["depth"]
        found: list[tuple[str, str]] = [(u, "link") for u in info.get("links", [])]
        found += [(u, "route") for u in info.get("routed", []) + clicked]
        found += [(u, "navigation") for u in page.navigated_urls(mark)]
        for f in info.get("forms", []):
            if job["state"] != "running":
                return
            if exclude and exclude.search(f["action"] or ""):
                continue
            if f["method"] == "GET":
                gu = get_form_url(f)
                if gu:
                    found.append((gu, "form"))
            elif job.get("submit_post_forms") or (f["login"] and user and password):
                fmark = b.mark()
                try:
                    page.eval(f"{fill}({f['index']}, {json.dumps(user)}, {json.dumps(password or 'Blackwall1!')}, true)")
                    page.settle(fmark, timeout)
                    found.append((page.eval("location.href"), "form-post"))
                    job["forms_submitted"] = job.get("forms_submitted", 0) + 1
                except cdp.CDPError as exc:
                    job["log"].append(f"form {f['action']}: {exc}")
                page.goto(url, timeout)          # back to the page for the next form
        if job["state"] != "running":
            return
        rec["found"] = len(found)
        target.record_links(conn, [(u, k) for u, k in found if u.startswith(("http://", "https://"))], None)
        for u, kind in found:
            push(u, depth + 1, kind)

    try:
        with cdp.Browser(proxy, timeout=timeout + 10) as b:
            s = b.new_page()
            if proxy:
                b.call("Network.setExtraHTTPHeaders", {"headers": {"X-Blackwall-Source": "crawler-js"}}, s)
            b.call("Page.addScriptToEvaluateOnNewDocument", {"source": HOOK_JS}, s)
            page = _Page(b, s)
            click_fn = CLICK_JS.replace("EXCLUDE", _js_regex(exclude))
            clicks = f"({click_fn.strip()})({int(job.get('max_clicks', 15))})"

            if user and password:
                login_url = job.get("login_url") or start
                _, err = page.goto(login_url, timeout)
                info = page.eval(EXTRACT_JS) if not err else None
                form = next((f for f in (info or {}).get("forms", []) if f["login"]), None)
                if form is None:
                    job["log"].append(f"login: no form with a password field at {login_url}")
                else:
                    mark = b.mark()
                    page.eval(f"{fill}({form['index']}, {json.dumps(user)}, {json.dumps(password)}, true)")
                    page.settle(mark, timeout)
                    job["logged_in_at"] = page.eval("location.href")
                    job["log"].append(f"login submitted at {login_url} → {job['logged_in_at']}")

            if not exclude:
                job["log"].append("no exclusion pattern: logout / delete links are followed too")
            push(start, 0, "start")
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
                if job.get("click", True):
                    try:
                        page.eval(clicks, await_promise=True, timeout=timeout)
                        clicked = page.eval("(window.__bw && window.__bw.urls) || []") or []
                    except cdp.CDPError:
                        pass                          # a click loaded another page: seen below as a navigation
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
