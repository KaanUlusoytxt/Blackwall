"""A small fake DOM lab for the DOM scanner tests: one page per flaw (our own code)."""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

FAKE_JQUERY = """
<script>
(function () {
  function J(sel) { return new J.fn.init(sel); }
  J.fn = J.prototype = {
    html: function (v) { this.el && (this.el.innerHTML = v); return this; },
  };
  J.fn.init = function (sel) {
    if (typeof sel === "string" && sel.indexOf("<") >= 0) {
      var d = document.createElement("div");
      d.innerHTML = sel.slice(sel.indexOf("<"));
      document.body.appendChild(d);
    }
    return this;
  };
  J.fn.init.prototype = J.fn;
  window.jQuery = window.$ = J;
})();
</script>
"""

PARSE_QUERY = """
function deep(target, key, value) {
  var parts = key.replace(/\\]/g, "").split(/[\\[.]/);
  var o = target;
  for (var i = 0; i < parts.length - 1; i++) { o = o[parts[i]] = o[parts[i]] || {}; }
  o[parts[parts.length - 1]] = value;
}
"""

PAGES = {
    "/innerhtml": """<div id="out"></div><script>
var term = new URLSearchParams(location.search).get("search");
if (term) document.getElementById("out").innerHTML = "Results for " + term;
</script>""",
    "/docwrite-select": """<form><script>
var store = new URLSearchParams(location.search).get("storeId");
document.write("<select name=s>");
if (store) document.write("<option selected>" + store + "</option>");
document.write("<option>London</option></select>");
</script></form>""",
    "/hash-jq": FAKE_JQUERY + """<h2>First post</h2><script>
addEventListener("hashchange", function () {
  $("h2:contains(" + decodeURIComponent(location.hash.slice(1)) + ")");
});
</script>""",
    # the payload's image (src=x, so /slow/x) fails only after SLOW_IMAGE seconds: like a busy machine or a slow target
    "/slow/hash": """<div id="out"></div><script>
addEventListener("hashchange", function () {
  document.getElementById("out").innerHTML = decodeURIComponent(location.hash.slice(1));
});
</script>""",
    "/webmsg": """<div id="ads"></div><script>
addEventListener("message", function (ev) { document.getElementById("ads").innerHTML = ev.data; });
</script>""",
    "/webmsg-js": """<script>
addEventListener("message", function (ev) {
  var target = ev.data;
  if (target.indexOf("http:") > -1 || target.indexOf("https:") > -1) { location.href = target; }
});
</script>""",
    "/webmsg-json": """<script>
addEventListener("message", function (ev) {
  var frame = document.createElement("iframe"), msg;
  document.body.appendChild(frame);
  try { msg = JSON.parse(ev.data); } catch (x) { return; }
  if (msg.action === "open-video") { frame.src = msg.link; }
  else if (msg.action === "resize") { frame.height = msg.size; }
});
</script>""",
    "/redirect": """<a id="back" href="#" onclick="var m = /next=(https?:\\/\\/.+)/.exec(location); location.href = m ? m[1] : '/'; return false;">Back</a>""",
    "/cookie": """<script>document.cookie = "lastViewed=" + location.href + "; path=/";</script>""",
    "/name": """<div id="o"></div><script>document.getElementById("o").innerHTML = "Hi " + window.name;</script>""",
    "/pp": """<script>""" + PARSE_QUERY + """
var cfg = {};
new URLSearchParams(location.search).forEach(function (v, k) { deep(cfg, k, v); });
var opts = {};
if (opts.loaderUrl) { var s = document.createElement("script"); s.src = opts.loaderUrl; document.body.appendChild(s); }
</script>""",
    "/pp-sanitized": """<script>""" + PARSE_QUERY + """
function clean(k) { return k.replace("__proto__", "").replace("constructor", "").replace("prototype", ""); }
var cfg = {};
new URLSearchParams(location.search).forEach(function (v, k) { deep(cfg, clean(k), v); });
var settings = {};
if (settings.counterStart) { eval("var counter = " + settings.counterStart + ";"); }
</script>""",
    "/pp-api": """<script>""" + PARSE_QUERY + """
var cfg = {};
new URLSearchParams(location.search).forEach(function (v, k) { deep(cfg, k, v); });
var feed = {};
Object.defineProperty(feed, "endpointUrl", { configurable: false, writable: false });
if (feed.endpointUrl) { var s = document.createElement("script"); s.src = feed.endpointUrl; document.body.appendChild(s); }
</script>""",
    "/pp-hash": """<script>""" + PARSE_QUERY + """
var state = {};
location.hash.slice(1).split("&").forEach(function (pair) {
  var i = pair.indexOf("=");
  if (i > 0) deep(state, decodeURIComponent(pair.slice(0, i)), decodeURIComponent(pair.slice(i + 1)));
});
var tracker = {};
if (tracker.onDone) { setTimeout(tracker.onDone, 10); }
</script>""",
    "/safe": """<div id="out"></div><script>
var term = new URLSearchParams(location.search).get("search");
if (term) document.getElementById("out").textContent = term;
</script>""",
    "/escaped": """<div id="out"></div><script>
var term = new URLSearchParams(location.search).get("search") || "";
document.getElementById("out").innerHTML = term.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
</script>""",
    "/clobber": """<script>var appConfig = window.appConfig || { avatar: "/a.png" };</script>""",
    # Like PortSwigger's product page: without a valid productId the server answers 400 and
    # no script runs, so the scanner must keep the page's own parameters while probing.
    "/product": """<form><script>
var store = new URLSearchParams(location.search).get("storeId");
document.write("<select name=s>");
if (store) document.write("<option selected>" + store + "</option>");
document.write("<option>London</option></select>");
</script></form>""",
}
# Same gadget page behind a server that refuses long URLs (PortSwigger "browser APIs" lab:
# a 45-name gadget batch in the query string came back 400 and nothing ran).
PAGES["/pp-api-short"] = PAGES["/pp-api"]
SLOW_IMAGE = 0.8
MAX_QUERY = 1500

# Query strings the scan starts from (the page's own parameters).
START_QUERY = {"/product": "productId=1"}


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        path = u.path
        body = PAGES.get(path)
        if path == "/slow/x":
            time.sleep(SLOW_IMAGE)
        if path == "/product" and "productId=1" not in u.query.split("&"):
            body, status = '"Invalid product ID"', 400
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if path == "/pp-api-short" and len(u.query) > MAX_QUERY:
            body = None
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if body is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = f"<!doctype html><html><body>{body}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def start() -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
