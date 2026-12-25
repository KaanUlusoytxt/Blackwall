"""DOM XSS monitor (like DOM Invader, without a browser extension).

When enabled for a host, the proxy injects a small script at the top of every
HTML page (not into the answer to a fetch or XHR). The script wraps DOM XSS sinks (innerHTML/outerHTML, document.write,
insertAdjacentHTML, setTimeout/setInterval with strings, Function, script/
iframe/anchor src/href, setAttribute of on*/src/href, jQuery html/append/... and
$(html)) and reports a call when the value contains the canary or a piece of a
DOM source (location.search / hash, window.name, document.referrer). postMessage
traffic is reported too. Reports go to ``<page scheme>://blackwall.invalid/__dom``
via ``navigator.sendBeacon``; the proxy answers that host itself and stores the
event, so nothing leaves the machine. The page's CSP (header and ``<meta>``) is
removed on injected responses (optional) so the inline script can run and report.
While the monitor is on, a page request is sent without ``If-None-Match`` /
``If-Modified-Since`` (a 304 would show the browser's copy without the script) and an
injected page is not cached.

``eval`` is deliberately not wrapped: JavaScript treats ``eval(x)`` as a direct eval
(with the caller's local scope) only when it calls the original eval function, so a
wrapper would make every page eval indirect and break code such as
``function f(){ var a = 1; return eval("a"); }``. The monitor must not change what
the page does; the DOM scanner (domscan) still covers eval sinks in its own runs.
"""
from __future__ import annotations

import json
import re
import time
from typing import Optional

from blackwall import intercept

REPORT_HOST = "blackwall.invalid"
REPORT_PATH = "/__dom"
# A report is one small JSON object (value <= 3000 chars, a few stack lines); anything
# bigger is not from the injected script and is not read.
MAX_REPORT_BODY = 64 * 1024

SCHEMA = """
CREATE TABLE IF NOT EXISTS dom_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at REAL NOT NULL,
    page       TEXT NOT NULL,
    host       TEXT,
    sink       TEXT NOT NULL,
    source     TEXT,
    value      TEXT,
    stack      TEXT,
    UNIQUE (page, sink, value)
);
"""


def normalize_settings(data) -> dict:
    data = data if isinstance(data, dict) else {}
    return {
        "enabled": bool(data.get("enabled", False)),
        "hosts": intercept.host_list(data.get("hosts")),
        "canary": str(data.get("canary") or "bwdom").strip()[:40] or "bwdom",
        "strip_csp": bool(data.get("strip_csp", True)),
        "postmessage": bool(data.get("postmessage", True)),
    }


SCRIPT = r"""
(function(){
if (window.__bwdom) return; window.__bwdom = 1;
var CANARY = %CANARY%, PM = %PM%;
var EP = location.protocol + "//blackwall.invalid/__dom";
var seen = {};
function srcs(){
  var q = location.search;      // twice: a form writes a space as "+", but a "+" may be meant too
  var s = [["search", q], ["search", q.replace(/\+/g, " ")], ["hash", location.hash], ["name", window.name || ""],
           ["referrer", document.referrer || ""]];
  for (var i = 0; i < s.length; i++) { try { s[i][1] = decodeURIComponent(s[i][1]); } catch(e) {} }
  return s;
}
function hit(v){
  if (v == null) return null;
  v = String(v);
  if (v.length < 3) return null;
  if (CANARY && v.indexOf(CANARY) !== -1) return "canary";
  var s = srcs();
  for (var k = 0; k < s.length; k++) {
    var parts = s[k][1].split(/[?&#=\/;]/);
    for (var i = 0; i < parts.length; i++) {
      if (parts[i].length >= 5 && v.indexOf(parts[i]) !== -1) return "location." + s[k][0];
    }
  }
  return null;
}
function send(sink, v, src){
  v = String(v);
  var key = sink + "|" + v.slice(0, 300);
  if (seen[key]) return; seen[key] = 1;
  var st = ""; try { st = (new Error()).stack.split("\n").slice(3, 9).join("\n"); } catch(e) {}
  var ev = JSON.stringify({page: location.href, sink: sink, source: src, value: v.slice(0, 3000), stack: st});
  try { navigator.sendBeacon(EP, ev); } catch(e) {}
}
function chk(sink, v){ var s = hit(v); if (s) send(sink, v, s); }
function prop(proto, name, sink){
  try {
    var d = Object.getOwnPropertyDescriptor(proto, name);
    if (!d || !d.set) return;
    Object.defineProperty(proto, name, {configurable: true, enumerable: d.enumerable, get: d.get,
      set: function(v){ chk(sink, v); return d.set.call(this, v); }});
  } catch(e) {}
}
function fn(obj, name, sink, idx){
  try {
    var o = obj[name]; if (typeof o !== "function") return;
    obj[name] = function(){ chk(sink, arguments[idx || 0]); return o.apply(this, arguments); };
  } catch(e) {}
}
prop(Element.prototype, "innerHTML", "innerHTML");
prop(Element.prototype, "outerHTML", "outerHTML");
prop(HTMLScriptElement.prototype, "src", "script.src");
prop(HTMLScriptElement.prototype, "text", "script.text");
prop(HTMLIFrameElement.prototype, "src", "iframe.src");
prop(HTMLIFrameElement.prototype, "srcdoc", "iframe.srcdoc");
prop(HTMLAnchorElement.prototype, "href", "a.href");
prop(HTMLFormElement.prototype, "action", "form.action");
fn(document, "write", "document.write"); fn(document, "writeln", "document.writeln");
fn(Element.prototype, "insertAdjacentHTML", "insertAdjacentHTML", 1);
try {
  var sa = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function(n, v){
    var l = String(n).toLowerCase();
    if (l.indexOf("on") === 0 || l === "src" || l === "href" || l === "srcdoc" || l === "action") chk("setAttribute(" + l + ")", v);
    return sa.apply(this, arguments);
  };
} catch(e) {}
// eval is NOT wrapped: a call is a direct eval (sees the caller's local variables) only when it
// reaches the original eval function, so any wrapper turns the page's eval(...) into an indirect,
// global-scope eval and breaks pages that eval local names. String timers and Function are watched.
["setTimeout", "setInterval"].forEach(function(n){
  try { var o = window[n]; window[n] = function(h){ if (typeof h === "string") chk(n + "(string)", h); return o.apply(this, arguments); }; } catch(e) {}
});
try {
  var F = window.Function;
  var W = function(){ chk("Function", Array.prototype.join.call(arguments, ",")); return F.apply(this, arguments); };
  W.prototype = F.prototype; window.Function = W;
} catch(e) {}
if (PM) window.addEventListener("message", function(e){
  var d = typeof e.data === "string" ? e.data : (function(){ try { return JSON.stringify(e.data); } catch(x) { return String(e.data); } })();
  send("postMessage", d, "message from " + e.origin);
}, true);
var jq = setInterval(function(){
  var $ = window.jQuery; if (!$ || $.__bw) return; $.__bw = 1;
  ["html", "append", "prepend", "after", "before", "replaceWith", "wrap"].forEach(function(m){
    var o = $.fn[m]; if (typeof o !== "function") return;
    $.fn[m] = function(v){ if (typeof v === "string") chk("jQuery." + m, v); return o.apply(this, arguments); };
  });
  var ph = $.parseHTML;   // $(html) builds its nodes through jQuery.parseHTML
  if (typeof ph === "function") $.parseHTML = function(d){ if (typeof d === "string") chk("jQuery(html)", d); return ph.apply(this, arguments); };
}, 200);
setTimeout(function(){ clearInterval(jq); }, 15000);
})();
"""


def host_enabled(settings: dict, host: str) -> bool:
    if not settings.get("enabled"):
        return False
    return intercept._host_match(host, settings.get("hosts") or [])


def script(settings: dict) -> str:
    return SCRIPT.replace("%CANARY%", json.dumps(settings.get("canary") or "")) \
                 .replace("%PM%", "true" if settings.get("postmessage", True) else "false")


_HEAD_OPEN = re.compile(r"<head\b", re.I | re.A)
_HTML_OPEN = re.compile(r"<html\b", re.I | re.A)
# a doctype at the start (after a BOM, white space and comments); every step has one way to match, so it is linear
_DOCTYPE = re.compile(r"\ufeff?(?:\s|<!--(?:(?!-->).)*-->)*<!doctype\b[^>]*>", re.I | re.S)


_META_NEXT = re.compile(r"<(?:(!--)|(script)\b|(meta)\b|/head\b|body\b)", re.I | re.A)
_META_CSP = re.compile(r"""([\s/"']http-equiv\s*=\s*["']?\s*)(?=content-security-policy\b)""", re.I | re.A)
_SCRIPT_END = re.compile(r"</script\b", re.I | re.A)


def drop_meta_csp(html: str) -> str:
    """The page with the ``<meta http-equiv=Content-Security-Policy>`` tags of its head made void (renamed): such a
    policy would stop the monitor's reports. Text in comments and scripts stays. Every step moves forward: linear."""
    out, done, pos = [], 0, 0
    while m := _META_NEXT.search(html, pos):
        if m.group(1):
            end = html.find("-->", m.end())
        elif m.group(2):
            close = _SCRIPT_END.search(html, m.end())
            end = close.start() if close else -1
        elif m.group(3):
            end = html.find(">", m.end())
            if end != -1:
                tag = html[m.start():end]
                out += [html[done:m.start()], _META_CSP.sub(r"\1x-removed-", tag, count=1)]
                done = end
        else:
            break                   # the end of the head: a policy further down does not count
        if end == -1:
            break
        pos = end
    return "".join(out) + html[done:]


def inject(html: str, settings: dict) -> str:
    """The page with the monitor script right after its ``<head …>`` (else ``<html …>``) tag;
    without either (both tags are optional) after the doctype, which only counts when nothing comes before it.
    The tag is searched in the page text itself, not in a lower-cased copy: ``str.lower()`` can
    change the length ("İ" becomes two characters), so an index from the copy would point past
    the tag, possibly into the page's own <script>."""
    tag = "<script>" + script(settings) + "</script>"
    head = html[:5000]
    for pat in (_HEAD_OPEN, _HTML_OPEN):
        m = pat.search(head)
        if m:
            j = html.find(">", m.end())
            if j != -1:
                return html[: j + 1] + tag + html[j + 1:]
    m = _DOCTYPE.match(head)
    at = m.end() if m else 0
    return html[:at] + tag + html[at:]


def init(conn) -> None:
    conn.executescript(SCHEMA)


def store(conn, raw: Optional[bytes], settings: Optional[dict] = None) -> bool:
    """Store one report. ``raw`` is the request body as it came over the wire (no
    Content-Encoding is undone). With ``settings`` the report is only kept while the
    monitor is enabled for the reporting page's host. Returns True when a row was offered."""
    from urllib.parse import urlsplit
    if not raw or len(raw) > MAX_REPORT_BODY:
        return False
    try:
        ev = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return False
    if not isinstance(ev, dict) or not ev.get("sink"):
        return False
    # half an emoji (the value is cut at 3000 characters) is no text SQLite can hold
    ev = {k: str(ev.get(k) or "").encode("utf-8", "replace").decode() for k in ("page", "sink", "source", "value", "stack")}
    page = str(ev.get("page") or "")[:2000]
    if settings is not None:
        page_host = urlsplit(page).hostname or ""
        # a page without a host (about:srcdoc, about:blank frames of a monitored page) is kept while the monitor is on
        if not settings.get("enabled") or (page_host and not host_enabled(settings, page_host)):
            return False
    init(conn)
    conn.execute("INSERT OR IGNORE INTO dom_events (created_at, page, host, sink, source, value, stack)"
                 " VALUES (?,?,?,?,?,?,?)",
                 (time.time(), page, urlsplit(page).hostname or "", str(ev["sink"])[:100],
                  str(ev.get("source") or "")[:200], str(ev.get("value") or "")[:3000],
                  str(ev.get("stack") or "")[:2000]))
    return True


def list_events(conn, host: Optional[str] = None, limit: int = 500) -> list[dict]:
    init(conn)
    if host:
        rows = conn.execute("SELECT * FROM dom_events WHERE host=? ORDER BY id DESC LIMIT ?", (host, limit))
    else:
        rows = conn.execute("SELECT * FROM dom_events ORDER BY id DESC LIMIT ?", (limit,))
    return [dict(r) for r in rows]
