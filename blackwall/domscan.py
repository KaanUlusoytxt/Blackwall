"""DOM scanner (Burp's DOM Invader, driven instead of clicked).

A headless Chromium (``cdp.Browser``) opens the page through Blackwall's proxy with
a hook installed before any page script. The hook wraps DOM sinks (HTML, script,
URL, cookie and jQuery sinks), records ``message`` listeners and reports to Python
over a CDP binding — nothing is sent over the network.

Sources tried, each with its own canary token so a sink hit names its source:

* URL: every query parameter, common extra parameter names, the fragment (on load
  and as a ``hashchange``), ``window.name``; each once more per inline ``onclick`` element
  (the first ``MAX_CLICKS``), which is then clicked (fragment and ``window.name`` together).
* Web messages: a message from another origin — a string, and JSON objects / strings
  built from the property names and string literals in the recorded listeners.
* Client-side prototype pollution: ``__proto__`` / ``constructor.prototype`` in the
  query string and the fragment, including sanitizer-bypass spellings; for a working
  technique, a gadget scan pollutes many property names (built-in list + names read
  from the page's scripts) and watches which ones reach a sink.

A canary that reaches a sink is a *flow*. Each flow is then confirmed with payloads
for its sink type (HTML, JavaScript, URL); a payload counts only when it really
runs (it calls back through the binding). Navigations to a canary host are DOM open
redirects; canaries written to ``document.cookie`` are cookie manipulation. Global
fallbacks such as ``window.x || {}`` in the page's scripts are listed as DOM
clobbering candidates.

Canary hosts live under ``cdp.CANARY_DOMAIN``: the browser never resolves them and
never sends them to the proxy.
"""
from __future__ import annotations

import json
import random
import re
import string
import time
from typing import Optional
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from blackwall import cdp, passive
from blackwall.jscrawl import _Page

BINDING = "__bwReport"
TOKEN_PREFIX = "bwc"
TOKEN_RX = re.compile(TOKEN_PREFIX + r"[a-z0-9]{6}")

passive.CATALOG.update({
    "dom-xss": {"sev": "high", "name": ("DOM tabanlı XSS (doğrulandı)", "DOM-based XSS (confirmed)"),
        "desc": ("Tarayıcıda kontrol edilebilen bir kaynak (URL, mesaj, prototype) bir sink'e ulaşıyor ve gönderilen payload sayfada çalıştı.",
                 "A browser-controlled source (URL, message, prototype) reaches a sink, and the injected payload ran in the page."),
        "fix": ("Kaynağı sink'e vermeden önce bağlamına göre kodlayın; HTML için textContent, URL için şema izin listesi kullanın.",
                "Encode the value for the sink's context before use; use textContent for text and allow-list URL schemes.")},
    "dom-open-redirect": {"sev": "medium", "name": ("DOM tabanlı açık yönlendirme", "DOM-based open redirection"),
        "desc": ("Sayfa, kontrol edilebilen bir değere göre dış bir adrese gidiyor.", "The page navigates to an attacker-controlled address."),
        "fix": ("Yönlendirme hedefini izin listesine göre doğrulayın.", "Validate navigation targets against an allow-list.")},
    "dom-cookie": {"sev": "medium", "name": ("DOM tabanlı cookie manipülasyonu", "DOM-based cookie manipulation"),
        "desc": ("Kontrol edilebilen bir değer document.cookie'ye yazılıyor; sonraki sayfalarda kullanılırsa XSS veya oturum sabitlemeye varabilir.",
                 "A controllable value is written to document.cookie; where later pages use it, this can lead to XSS or session fixation."),
        "fix": ("Cookie'ye yalnız doğrulanmış değer yazın.", "Only write validated values to cookies.")},
    "dom-flow": {"sev": "low", "name": ("Kaynaktan sink'e veri akışı", "Source-to-sink data flow"),
        "desc": ("Kontrol edilebilen bir değer bir DOM sink'ine ulaşıyor; payload çalıştırılamadı, elle inceleyin.",
                 "A controllable value reaches a DOM sink; no payload ran, review it by hand."),
        "fix": ("Değeri sink'e vermeden önce kodlayın ya da doğrulayın.", "Encode or validate the value before it reaches the sink.")},
    "proto-pollution": {"sev": "medium", "name": ("İstemci tarafı prototype pollution kaynağı", "Client-side prototype pollution source"),
        "desc": ("URL'deki bir değer Object.prototype'a özellik ekliyor; uygun bir gadget ile XSS'e varabilir.",
                 "A value in the URL adds a property to Object.prototype; with a gadget this can lead to XSS."),
        "fix": ("Anahtarları ayrıştırırken __proto__, constructor ve prototype'ı reddedin; Object.create(null) kullanın.",
                "Reject __proto__, constructor and prototype keys when parsing; use Object.create(null) maps.")},
    "web-message": {"sev": "info", "name": ("postMessage dinleyicisi", "Web message listener"),
        "desc": ("Sayfa message olaylarını dinliyor; dinleyici kaynağı (origin) kontrol etmiyorsa her site mesaj gönderebilir.",
                 "The page listens for message events; without an origin check any site can send it messages."),
        "fix": ("event.origin'i izin listesine göre kontrol edin.", "Check event.origin against an allow-list.")},
    "dom-clobbering": {"sev": "info", "name": ("DOM clobbering adayı", "DOM clobbering candidate"),
        "desc": ("Script, tanımsız olabilecek bir global değişkene varsayılanla başvuruyor; aynı id/name'li HTML eklenebiliyorsa değeri ele geçirilebilir.",
                 "A script reads a possibly undefined global with a fallback; where HTML with that id/name can be injected, its value can be clobbered."),
        "fix": ("Global yerine yerel/modül değişkeni kullanın; kullanıcı HTML'inde id/name'i temizleyin.",
                "Use local or module variables; strip id/name from user HTML.")},
})

# ---------------------------------------------------------------------------------------
# In-page hook. ``R`` is the CDP binding captured before any page script can replace it.
HOOK_JS = r"""
(() => {
  if (window.__bwDom) return;
  const R = window.__bwReport;
  if (typeof R !== "function") return;
  Object.defineProperty(window, "__bwDom", { value: 1 });
  const send = (o) => { try { R(JSON.stringify(o)); } catch (e) {} };
  const str = (v) => { try { return v == null ? "" : String(v); } catch (e) { return ""; } };
  const seen = new Set();
  const hit = (sink, v) => {
    const s = str(v);
    if (!sink || s.indexOf("bwc") < 0) return;
    const k = sink + "|" + s.slice(0, 300);
    if (seen.has(k) || seen.size > 400) return;
    seen.add(k);
    send({ t: "sink", sink, value: s.slice(0, 800), url: location.href,
           stack: str(new Error().stack).split("\n").slice(2, 7).join("\n") });
  };
  Object.defineProperty(window, "__bwFire", { value: (id) => send({ t: "fire", id: String(id), url: location.href }) });

  const setter = (proto, prop, name) => {
    const d = proto && Object.getOwnPropertyDescriptor(proto, prop);
    if (!d || !d.set) return;
    Object.defineProperty(proto, prop, Object.assign({}, d, { set(v) {
      hit(typeof name === "function" ? name(this) : name, v); return d.set.call(this, v); } }));
  };
  const method = (obj, prop, name, pick) => {
    const o = obj && obj[prop];
    if (typeof o !== "function") return;
    obj[prop] = function (...a) { try { const r = pick(a); if (r) hit(r[0] || name, r[1]); } catch (e) {} return o.apply(this, a); };
  };
  setter(Element.prototype, "innerHTML", "innerHTML");
  setter(Element.prototype, "outerHTML", "outerHTML");
  setter(HTMLScriptElement.prototype, "src", "script.src");
  setter(HTMLScriptElement.prototype, "text", "script.text");
  setter(Node.prototype, "textContent", (el) => el && el.tagName === "SCRIPT" ? "script.text" : null);
  setter(HTMLIFrameElement.prototype, "src", "iframe.src");
  setter(HTMLIFrameElement.prototype, "srcdoc", "iframe.srcdoc");
  setter(HTMLAnchorElement.prototype, "href", "a.href");
  setter(HTMLFormElement.prototype, "action", "form.action");
  setter(HTMLEmbedElement.prototype, "src", "embed.src");
  setter(HTMLObjectElement.prototype, "data", "object.data");
  setter(Document.prototype, "cookie", "document.cookie");
  method(Element.prototype, "insertAdjacentHTML", "insertAdjacentHTML", (a) => [0, a[1]]);
  method(Document.prototype, "write", "document.write", (a) => [0, a.join("")]);
  method(Document.prototype, "writeln", "document.writeln", (a) => [0, a.join("")]);
  method(Range.prototype, "createContextualFragment", "createContextualFragment", (a) => [0, a[0]]);
  method(DOMParser.prototype, "parseFromString", "DOMParser", (a) => [0, a[0]]);
  method(window, "eval", "eval", (a) => [0, a[0]]);
  method(window, "setTimeout", "setTimeout", (a) => typeof a[0] === "string" && [0, a[0]]);
  method(window, "setInterval", "setInterval", (a) => typeof a[0] === "string" && [0, a[0]]);
  method(window, "open", "window.open", (a) => [0, a[0]]);
  method(Element.prototype, "setAttribute", "setAttribute", (a) => {
    const n = str(a[0]).toLowerCase();
    return (/^on/.test(n) || /^(src|href|srcdoc|action|formaction|data|xlink:href)$/.test(n)) && ["setAttribute(" + n + ")", a[1]];
  });
  const F = window.Function;
  window.Function = new Proxy(F, {
    apply(t, self, args) { hit("Function", args.join(",")); return Reflect.apply(t, self, args); },
    construct(t, args) { hit("Function", args.join(",")); return Reflect.construct(t, args); },
  });

  // jQuery sinks, hooked when the library assigns itself to window.
  const hookJq = ($) => {
    if (!$ || !$.fn || $.fn.__bw) return;
    $.fn.__bw = 1;
    for (const m of ["html", "append", "prepend", "after", "before", "replaceWith", "wrap", "wrapAll"]) {
      const o = $.fn[m];
      if (o) $.fn[m] = function (v) { if (typeof v === "string") hit("jQuery." + m, v); return o.apply(this, arguments); };
    }
    const attr = $.fn.attr;
    if (attr) $.fn.attr = function (n, v) {
      if (typeof n === "string" && v !== undefined && (/^on/i.test(n) || /^(src|href|srcdoc|action|formaction)$/i.test(n)))
        hit("jQuery.attr(" + n.toLowerCase() + ")", v);
      return attr.apply(this, arguments);
    };
    const init = $.fn.init;
    if (init) {
      const I = function (sel, ctx, root) { if (typeof sel === "string") hit("jQuery()", sel); return init.call(this, sel, ctx, root); };
      I.prototype = init.prototype;
      $.fn.init = I;
    }
  };
  for (const name of ["jQuery", "$"]) {
    let v;
    try {
      Object.defineProperty(window, name, { configurable: true, enumerable: true,
        get() { return v; }, set(x) { v = x; try { hookJq(x); } catch (e) {} } });
    } catch (e) {}
  }

  // Web message listeners (their source is sent once, for building messages).
  const listen = (fn) => { try { send({ t: "listener", src: str(fn && (fn.handleEvent || fn)).slice(0, 8000), url: location.href }); } catch (e) {} };
  const add = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, fn) {
    if (type === "message" && this === window && fn) listen(fn);
    return add.apply(this, arguments);
  };
  for (const o of [window, Window.prototype]) {
    const d = Object.getOwnPropertyDescriptor(o, "onmessage");
    if (d && d.set) {
      Object.defineProperty(o, "onmessage", Object.assign({}, d, { set(fn) { if (fn) listen(fn); return d.set.call(this, fn); } }));
      break;
    }
  }
})();
"""

# Text of the page's scripts (inline + same-origin src), for gadget and clobbering names.
SCRIPTS_JS = r"""
(async () => {
  const out = [];
  for (const s of document.scripts) {
    if (!s.src) { out.push(s.textContent || ""); continue; }
    try {
      const u = new URL(s.src, location.href);
      if (u.origin === location.origin) out.push(await (await fetch(u.href)).text());
    } catch (e) {}
  }
  return out.join("\n;\n").slice(0, 2000000);
})()
"""

CLICKABLE_JS = r"""
[...document.querySelectorAll('[onclick], a[href^="#"], a[href^="javascript:"]')].length
"""

CLICK_JS = r"""
((i) => { const e = [...document.querySelectorAll('[onclick], a[href^="#"], a[href^="javascript:"]')][i]; if (e) e.click(); return !!e; })
"""

# After a confirmation load: click anchors whose href is one of our javascript: payloads.
CLICK_PAYLOAD_LINKS_JS = r"""
(() => { let n = 0; for (const a of document.querySelectorAll("a[href]"))
  if (a.getAttribute("href").indexOf("__bwFire") >= 0) { try { a.click(); n++; } catch (e) {} } return n; })()
"""

MAX_CLICKS = 10              # elements clicked per source, one load each
MAX_OWN_PARAMS = 10          # the page's own query parameters, one load each

EXTRA_PARAMS = ("q", "search", "query", "s", "keyword", "id", "url", "redirect", "redirect_uri", "return",
                "returnUrl", "returnPath", "next", "goto", "dest", "target", "callback", "page", "name",
                "lang", "ref", "productId", "storeId", "message", "msg", "error", "path", "file", "view")

# Prototype pollution sources: (label, key template with {p} = property name).
PP_TECHNIQUES = (
    ("__proto__[x]", "__proto__[{p}]"),
    ("__proto__.x", "__proto__.{p}"),
    ("constructor[prototype][x]", "constructor[prototype][{p}]"),
    ("constructor.prototype.x", "constructor.prototype.{p}"),
    ("__pro__proto__to__[x]", "__pro__proto__to__[{p}]"),
    ("__pro__proto__to__.x", "__pro__proto__to__.{p}"),
    ("constructor[protoprototypetype][x]", "constructor[protoprototypetype][{p}]"),
)

GADGET_NAMES = (
    "transport_url", "sequence", "hitCallback", "value", "src", "href", "url", "html", "innerHTML", "srcdoc",
    "data", "template", "content", "script", "scriptSrc", "callback", "onload", "onerror", "handler", "jsonp",
    "path", "source", "text", "title", "description", "message", "body", "action", "formaction", "test",
    "debug", "config", "baseUrl", "base_url", "cdn", "apiUrl", "endpoint", "redirect", "returnUrl", "next",
    "template_url", "image", "img", "imgSrc", "icon", "logo", "avatar", "link", "target", "location",
    "selector", "el", "element", "container", "tag", "attrs", "attributes", "style", "class", "className",
    "nonce", "integrity", "crossorigin", "async", "defer", "type", "language", "srcset", "sanitize",
    "allowedTags", "ALLOWED_TAGS", "allowTags", "whitelist", "escape", "parse", "format", "render",
)
# Never polluted: would break the page's JavaScript rather than reveal a gadget.
_NOT_GADGETS = frozenset({
    "length", "prototype", "constructor", "__proto__", "call", "apply", "bind", "toString", "valueOf",
    "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable", "toLocaleString", "then", "catch", "finally",
    "push", "pop", "shift", "unshift", "slice", "splice", "concat", "join", "map", "forEach", "filter",
    "reduce", "indexOf", "includes", "keys", "values", "entries", "get", "set", "has", "add", "delete",
    "size", "next", "done", "return", "throw", "name", "message", "stack", "caller", "arguments",
    "nodeType", "nodeName", "tagName", "parentNode", "childNodes", "ownerDocument", "addEventListener",
    "removeEventListener", "preventDefault", "stopPropagation", "target", "currentTarget", "toJSON",
    "Symbol", "iterator", "default", "exports", "module", "require", "define", "amd", "window", "document",
})
PP_BATCH = 45
MAX_PARAM_LOADS = 16        # page loads for EXTRA_PARAMS (one, unless the site answers them with an error)
_DESCRIPTOR = frozenset({"value", "writable", "get", "set", "enumerable", "configurable"})

# Confirmation payloads by sink family; "ID" is replaced by the payload's id.
_FIRE = "top.__bwFire('ID')"
HTML_PAYLOADS = (f"<img src=x onerror={_FIRE}>", f"\"><img src=x onerror={_FIRE}>", f"'><img src=x onerror={_FIRE}>",
                 f"</select><img src=x onerror={_FIRE}>", f"</script><img src=x onerror={_FIRE}>",
                 f"<svg onload={_FIRE}>")
JS_PAYLOADS = (f"{_FIRE}", f"{_FIRE}-", f"{_FIRE};//", f"';{_FIRE}//", f"\";{_FIRE}//", f"'-{_FIRE}-'", f"\"-{_FIRE}-\"")
URL_PAYLOADS = (f"javascript:{_FIRE}", f"javascript:{_FIRE}//https:", f"javascript:{_FIRE}//http:")
SCRIPT_SRC_PAYLOADS = (f"data:,{_FIRE}", f"data:text/javascript,{_FIRE}")
SELECTOR_PAYLOADS = (f"<img src=x onerror={_FIRE}>", f")<img src=x onerror={_FIRE}>")

HTML_SINKS = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "document.writeln",
              "createContextualFragment", "DOMParser", "iframe.srcdoc", "setAttribute(srcdoc)", "jQuery.html",
              "jQuery.append", "jQuery.prepend", "jQuery.after", "jQuery.before", "jQuery.replaceWith",
              "jQuery.wrap", "jQuery.wrapAll")
JS_SINKS = ("eval", "setTimeout", "setInterval", "Function", "script.text")


def _rand(n: int = 6) -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def new_token() -> str:
    return TOKEN_PREFIX + _rand(6)


def canary_url(token: str) -> str:
    """A value that is a canary token and an absolute URL at once."""
    return f"https://{token}.{cdp.CANARY_DOMAIN}/{token}"


def canary_host(url: str) -> str:
    """The canary token if ``url`` goes to a canary host, else ""."""
    try:
        h = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    if h.endswith("." + cdp.CANARY_DOMAIN):
        m = TOKEN_RX.fullmatch(h[: -len(cdp.CANARY_DOMAIN) - 1])
        return m.group(0) if m else ""
    return ""


def payloads_for(sink: str) -> tuple[str, ...]:
    if sink in HTML_SINKS:
        return HTML_PAYLOADS
    if sink in JS_SINKS or sink.startswith(("setAttribute(on", "jQuery.attr(on")):
        return JS_PAYLOADS
    if sink in ("script.src", "setAttribute(src)", "jQuery.attr(src)", "embed.src", "object.data"):
        return SCRIPT_SRC_PAYLOADS + URL_PAYLOADS
    if sink == "jQuery()":
        return SELECTOR_PAYLOADS
    if sink == "document.cookie":
        return ()
    return URL_PAYLOADS                          # a.href, iframe.src, form.action, window.open, navigation, …


# -- message building --------------------------------------------------------------------
_PROP_RX = re.compile(r"\.([A-Za-z_$][\w$]{0,40})")
_LIT_RX = re.compile(r"""(?:case\s+|[=!]==?\s*)(['"])([^'"\\\n]{1,60})\1""")
_LISTENER_SKIP = frozenset({"data", "origin", "source", "length", "innerHTML", "outerHTML", "src", "href", "log",
                            "parse", "stringify", "indexOf", "includes", "startsWith", "getElementById",
                            "querySelector", "createElement", "appendChild", "body", "document", "location",
                            "contentWindow", "postMessage", "addEventListener", "style", "split", "replace",
                            "match", "test", "slice", "substring", "toLowerCase", "toUpperCase", "trim", "push",
                            "call", "apply", "then", "preventDefault", "setAttribute", "getAttribute", "value",
                            "textContent", "insertAdjacentHTML", "write", "console", "error", "warn", "info"})


_CMP_RX = re.compile(r"""\.([A-Za-z_$][\w$]{0,40})\s*[!=]==?\s*(['"])([^'"\\\n]{1,60})\2""")
_SWITCH_RX = re.compile(r"switch\s*\(\s*[\w$]+(?:\.[\w$]+)*\.([A-Za-z_$][\w$]{0,40})\s*\)\s*\{")
_CASE_RX = re.compile(r"""case\s+(['"])([^'"\\\n]{1,60})\1""")


_NAME = r"[A-Za-z_$][\w$]{0,40}"
_ASSIGN_RX = re.compile(rf"(?<![\w$.])({_NAME})\s*=(?![=>])\s*(?=([^;,\n]{{1,200}}))")
_UNPACK_RX = re.compile(r"\{([^{}]{1,400})\}\s*=(?![=>])\s*(?=([^;,\n]{1,200}))")
_UNPACK_DATA_RX = re.compile(r"\bdata\s*:\s*\{([^{}]{1,400})\}")
_FIELD_RX = re.compile(rf"^\s*({_NAME})\s*(?::\s*({_NAME})\s*)?(?:=[^=].*)?$", re.S)


def message_fields(src: str) -> tuple[list[str], dict[str, str]]:
    """Names a listener reads from the message itself, whatever they are called (``e.data.value``,
    ``const {type, html: h} = e.data``, ``m = JSON.parse(e.data); m.src``), and the local names of the unpacked
    ones ({local: field})."""
    holders = {"data"} if re.search(r"^[^)=]{0,200}\{[^{}]*\bdata\b", src) else set()      # ({origin, data}) => ...

    def from_message(rhs: str) -> bool:
        return re.search(r"\.data\b|JSON\.parse\s*\(", rhs) is not None or \
            any(re.match(rf"\s*{re.escape(h)}\b", rhs) for h in holders)
    for m in _ASSIGN_RX.finditer(src):
        if from_message(m.group(2)):
            holders.add(m.group(1))
    local: dict[str, str] = {}
    fields: list[str] = []
    unpacked = [m.group(1) for m in _UNPACK_RX.finditer(src) if from_message(m.group(2))]
    for part in ",".join(unpacked + [m.group(1) for m in _UNPACK_DATA_RX.finditer(src)]).split(","):
        f = _FIELD_RX.match(part)
        if f:
            fields.append(f.group(1))
            local[f.group(2) or f.group(1)] = f.group(1)
    names = "|".join(re.escape(h) for h in sorted(holders, key=len, reverse=True))
    read = rf"(?:\.data|JSON\.parse\s*\([^()]{{0,100}}\){rf'|(?<![\w$.])(?:{names})' if names else ''})\s*\??\.({_NAME})(\s*\()?"
    for m in re.finditer(read, src):
        if m.group(1) != "length" and not (m.group(2) and m.group(1) in _LISTENER_SKIP):      # (.split( is a method)
            fields.append(m.group(1))
    return list(dict.fromkeys(fields)), local


def message_shapes(listener_srcs: list[str], limit: int = 24) -> list[dict]:
    """Objects to post, built from the listeners: every property name the listener reads
    gets a canary slot; a string literal compared with a property (``m.type === "x"``,
    ``switch (m.type) { case "x": … }``) is tried in that property. Literals with no
    known property are tried in every slot."""
    keys: list[str] = []
    pairs: list[tuple[str, str]] = []
    loose: list[str] = []
    for src in listener_srcs:
        fields, local = message_fields(src)
        keys += [k for k in fields if k not in keys]
        for name, field in local.items():
            n = rf"(?<![\w$.]){re.escape(name)}"
            for m in re.finditer(rf"""{n}\s*[!=]==?\s*(['"])([^'"\\\n]{{1,60}})\1""", src):
                if (field, m.group(2)) not in pairs:
                    pairs.append((field, m.group(2)))
            for sw in re.finditer(rf"switch\s*\(\s*{re.escape(name)}\s*\)\s*\{{", src):
                for c in _CASE_RX.finditer(src[sw.end():sw.end() + 4000]):
                    if (field, c.group(2)) not in pairs:
                        pairs.append((field, c.group(2)))
        for m in _PROP_RX.finditer(src):
            k = m.group(1)
            if k not in _LISTENER_SKIP and k not in keys:
                keys.append(k)
        for m in _CMP_RX.finditer(src):
            if (m.group(1), m.group(3)) not in pairs:
                pairs.append((m.group(1), m.group(3)))
        for sw in _SWITCH_RX.finditer(src):
            body = src[sw.end():sw.end() + 4000]
            for c in _CASE_RX.finditer(body):
                if (sw.group(1), c.group(2)) not in pairs:
                    pairs.append((sw.group(1), c.group(2)))
        paired = {lit for _, lit in pairs}
        for m in _LIT_RX.finditer(src):
            if m.group(2) not in paired and m.group(2) not in loose:
                loose.append(m.group(2))
    keys = keys[:12]
    if not keys:
        return []
    blank = {k: None for k in keys}
    shapes: list[dict] = [dict(blank)]
    tries = [(k, lit) for k, lit in pairs if k in blank] + [(k, lit) for lit in loose[:6] for k in keys]
    for k, lit in tries:
        shapes.append({**blank, k: lit})
        if len(shapes) >= limit:
            break
    return shapes


def clobbering_candidates(scripts: str) -> list[str]:
    names = []
    for rx in (r"window\.([A-Za-z_$][\w$]{0,40})\s*\|\|", r"\b(?:var|let|const)\s+([A-Za-z_$][\w$]{0,40})\s*=\s*window\.\1\b",
               r"typeof\s+window\.([A-Za-z_$][\w$]{0,40})\s*[!=]==?\s*['\"]undefined['\"]"):
        for m in re.finditer(rx, scripts):
            if m.group(1) not in names and m.group(1) not in ("__bwDom", "__bwFire", "__bwReport"):
                names.append(m.group(1))
    return names[:20]


def gadget_names(scripts: str, limit: int = 300) -> list[str]:
    out = [n for n in GADGET_NAMES]
    for m in re.finditer(r"\.([A-Za-z_$][\w$]{2,30})\b", scripts):
        n = m.group(1)
        if n not in out and n not in _NOT_GADGETS and not n.startswith("__"):
            out.append(n)
        if len(out) >= limit:
            break
    return [n for n in out if n not in _NOT_GADGETS]


def origin_check(src: str) -> tuple[str, str]:
    """(what a listener's text says about an origin check, confidence that there is none)."""
    if re.search(r"\{\s*\[native code\]\s*\}\s*$", src):         # fn.bind(...): the browser does not show its text
        return "the listener's code cannot be read (a bound function); check whether it tests the origin", "tentative"
    if re.search(r"\borigin\b", re.sub(r"\blocation\s*\.\s*origin\b", "", src)):      # e.origin, ({origin, data}) => ...
        return "the listener reads the origin (check how it compares it)", "tentative"
    return "no origin check seen", "tentative" if re.search(r"\borigin\b", src) else "firm"


# Where test messages come from: another site. The page posting to itself would pass a check for its own origin.
MESSAGE_ORIGIN = f"https://sender.{cdp.CANARY_DOMAIN}"


# The sender's window: an empty frame of an opaque origin, so a listener can answer it but not look into it. In a
# shadow tree, where neither window.frames nor the page's selectors find it.
MESSAGE_JS = r"""
((data, origin, framed) => {
  let f = window.__bwSender;
  if (!f || !f.contentWindow) {
    const host = document.createElement("div");
    f = document.createElement("iframe");
    f.setAttribute("sandbox", "");
    host.style.display = "none";
    host.attachShadow({ mode: "closed" }).appendChild(f);
    document.documentElement.appendChild(host);
    Object.defineProperty(window, "__bwSender", { value: f, configurable: true });
  }
  const source = f.contentWindow, own = Object.getOwnPropertyDescriptor(window, "parent");
  if (framed) Object.defineProperty(window, "parent", { value: source, configurable: true });
  try { window.dispatchEvent(new MessageEvent("message", { data, origin, source })); }
  finally { if (framed) Object.defineProperty(window, "parent", own); }
})
"""
_PARENT_RX = re.compile(r"\b(?:window|self)\s*\.\s*parent\b|(?<![\w$.])parent\b")


def message_js(data: str, framed: bool = False) -> str:
    """Script that delivers ``data`` (a JavaScript literal) to the page's listeners as a message from another site;
    ``framed``: from the site that has the page in a frame (``window.parent``)."""
    return f"({MESSAGE_JS.strip()})({data}, {json.dumps(MESSAGE_ORIGIN)}, {json.dumps(framed)})"


def with_params(url: str, pairs: list[tuple[str, str]], keep: bool = True) -> str:
    sp = urlsplit(url)
    base = parse_qsl(sp.query, keep_blank_values=True) if keep else []
    # ':' '/' and brackets stay literal, as an attacker's link would carry them.
    q = urlencode(base + pairs, safe=":/[]") if pairs or base else ""
    return urlunsplit((sp.scheme, sp.netloc, sp.path, q, sp.fragment))       # (a hash route is part of the page)


def _text(v, limit: int) -> str:
    """A field of a page's report as text. The page can call the binding itself with any JSON: other types, any
    length, and lone surrogates, which neither SQLite nor a JSON answer can hold."""
    return ("" if v is None else str(v))[:limit].encode("utf-8", "replace").decode("utf-8")


# Resolves when the tasks queued so far (a hashchange, a message, an onerror) have run.
TASKS_JS = "new Promise((r) => setTimeout(() => setTimeout(() => r(1), 0), 0))"
QUIET_MAX = 1.5             # s to wait at most for a busy page, on top of the fixed waits
QUIET_TYPES = ("Document", "Image", "Script", "Stylesheet")      # what payloads load; not a page's own polling


# -- one observation ---------------------------------------------------------------------
class Obs:
    def __init__(self) -> None:
        self.sinks: list[dict] = []
        self.fires: set[str] = set()
        self.listeners: list[str] = []
        self.navs: list[str] = []
        self.status: Optional[int] = None    # HTTP status of the first document response
        self.framable = False                # no header of that response forbids another site to frame it
        self.error = ""                      # why the page did not load; "" when the target answered


def _proxy_answer(resp: dict) -> str:
    """Why the proxy answered instead of the target ("" for the target's own answer, whatever its status)."""
    h = {str(k).lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
    if h.get("x-blackwall") == "blocked-out-of-scope":
        return "out of scope"
    if resp.get("status") == 502 and h.get("server", "").startswith("mitmproxy"):
        return "the target could not be reached (502 from the proxy)"
    return ""


class DomScanner:
    def __init__(self, b: cdp.Browser, session: str, job: dict, timeout: float) -> None:
        self.b, self.s, self.job, self.timeout = b, session, job, timeout
        self.page = _Page(b, session)
        self.found: list[dict] = []
        self.confirmed: set[str] = set()        # sources already proven to give XSS
        self.main_frame = self._main_frame()
        self.lost = 0                           # page loads the target did not answer

    def _main_frame(self) -> Optional[str]:
        """Id of the tab's top frame (stable across its navigations); None if Chrome won't say."""
        try:
            return (self.b.call("Page.getFrameTree", {}, self.s).get("frameTree") or {}).get("frame", {}).get("id")
        except cdp.CDPError:
            return None

    # transport ------------------------------------------------------------------------
    def _collect(self, mark: int, obs: Obs) -> None:
        evs, _ = self.b.events_since(mark, self.s)
        for e in evs:
            m, p = e.get("method"), e.get("params", {})
            if m == "Runtime.bindingCalled" and p.get("name") == BINDING:
                try:
                    d = json.loads(p.get("payload") or "{}")
                except (ValueError, RecursionError):
                    continue
                if not isinstance(d, dict):
                    continue
                if d.get("t") == "sink" and _text(d.get("url"), 10).startswith(("http:", "https:")):
                    obs.sinks.append({"sink": _text(d.get("sink"), 100), "value": _text(d.get("value"), 800),
                                      "stack": _text(d.get("stack"), 2000)})   # (not the browser's own error page)
                elif d.get("t") == "fire":
                    obs.fires.add(_text(d.get("id"), 100))
                elif d.get("t") == "listener":
                    src = _text(d.get("src"), 8000)
                    if src and src not in obs.listeners:
                        obs.listeners.append(src)
            elif m == "Network.responseReceived":
                if p.get("type") == "Document" and obs.status is None:
                    obs.status = (p.get("response") or {}).get("status")
                    h = {str(k).lower(): str(v) for k, v in ((p.get("response") or {}).get("headers") or {}).items()}
                    obs.framable = "x-frame-options" not in h and \
                        "frame-ancestors" not in h.get("content-security-policy", "").lower()
                    obs.error = obs.error or _proxy_answer(p.get("response") or {})
            elif m in ("Network.requestWillBeSent", "Page.frameRequestedNavigation"):
                if m == "Network.requestWillBeSent" and p.get("type") != "Document":
                    continue                     # a script/image load is not a navigation
                if not self.main_frame or p.get("frameId") != self.main_frame:
                    continue                     # an iframe load is not a redirect (and unknown top frame: no claim)
                u = p.get("request", {}).get("url", "") if m == "Network.requestWillBeSent" else p.get("url", "")
                if canary_host(u) and u not in obs.navs:
                    obs.navs.append(u)

    def _loading(self, mark: int) -> bool:
        """Is a request that a payload can wait for (an image whose onerror runs it) still open?"""
        open_: set[str] = set()
        for e in self.b.events_since(mark, self.s)[0]:
            p = e.get("params", {})
            if e.get("method") == "Network.requestWillBeSent" and p.get("type") in QUIET_TYPES:
                open_.add(p.get("requestId", ""))
            elif e.get("method") in ("Network.loadingFinished", "Network.loadingFailed"):
                open_.discard(p.get("requestId", ""))
        return bool(open_)

    def quiet(self, mark: int) -> None:
        """Wait until the page has done what was set off since ``mark``, at most ``QUIET_MAX``. The fixed waits
        alone are too short on a busy machine: the sink or the payload then ran after the look at the page. What
        the page reported before the answer to the evaluation is received before it."""
        end = time.monotonic() + QUIET_MAX
        while (left := end - time.monotonic()) > 0:
            loading = self._loading(mark)
            try:
                self.page.eval(TASKS_JS, await_promise=True, timeout=max(left, 0.1))
            except cdp.CDPError:            # navigating away, or busy for too long
                loading = True
            if not loading and not self._loading(mark):
                return
            time.sleep(0.03)

    def blank(self) -> None:
        """Leave the page (so the next load is a full one, even for a fragment change)."""
        m = self.b.mark()
        try:
            self.b.call("Page.navigate", {"url": "about:blank"}, self.s, timeout=self.timeout)
        except cdp.CDPError:
            return
        self.b.wait_event("Page.loadEventFired", self.s, m, 3.0)

    def load(self, url: str, actions: Optional[list[str]] = None, name: Optional[str] = None,
             click: Optional[int] = None, wait: float = 0.15) -> Obs:
        """Fresh load of ``url`` (always a full load, even for a fragment-only change)."""
        obs = Obs()
        mark = self.b.mark()
        self.blank()
        if name is not None:
            # window.name survives a same-tab navigation: set it on the target origin first.
            sp = urlsplit(url)
            self.page.goto(f"{sp.scheme}://{sp.netloc}/", self.timeout)
            m2 = self.b.mark()
            try:
                # "/" -> "/#/home" would only change the fragment: that document has to be loaded again
                self.page.eval(f"window.name = {json.dumps(name)}; (() => {{ const u = new URL({json.dumps(url)});"
                               " if (u.href.split('#')[0] !== location.href.split('#')[0]) { location.href = u.href; return; }"
                               " history.replaceState(null, '', u.href); location.reload(); })(); 1")
            except cdp.CDPError:
                pass
            self.page.settle(m2, self.timeout)
        else:
            obs.error = self.page.goto(url, self.timeout)[1] or ""
        time.sleep(wait)
        self.quiet(mark)
        if click is not None:
            try:
                self.page.eval(f"({CLICK_JS.strip()})({click})")
            except cdp.CDPError:
                pass
            time.sleep(0.4)
            self.quiet(mark)
        for a in actions or []:
            try:
                self.page.eval(a)
            except cdp.CDPError:
                pass
            time.sleep(0.2)
            self.quiet(mark)
        try:
            if self.page.eval(CLICK_PAYLOAD_LINKS_JS):
                time.sleep(0.3)
                self.quiet(mark)
        except cdp.CDPError:
            pass
        self._collect(mark, obs)
        self.lost += bool(obs.error)
        self.job["loads"] = self.job.get("loads", 0) + 1
        return obs

    def running(self) -> bool:
        return self.job["state"] == "running"

    # findings ---------------------------------------------------------------------------
    def report(self, kind: str, url: str, source: str, sink: str, evidence: str, confidence: str,
               payload: str = "") -> None:
        key = f"{kind}|{passive.key_host(url)}|{urlsplit(url).path}|{source}|{sink}"
        if any(f["key"] == key for f in self.found):
            return
        rec = {"key": key, "type": kind, "name": passive.CATALOG[kind]["name"][0], "url": url,
               "source": source, "sink": sink, "payload": payload, "evidence": evidence[:1500],
               "confidence": confidence}
        self.found.append(rec)
        self.job["found"].append({k: v for k, v in rec.items() if k != "key"})

    # the scan of one page ---------------------------------------------------------------
    def scan(self, url: str) -> None:
        job = self.job
        self.confirmed = set()                  # per page: a source proven on one page says nothing of another
        job["current"] = f"{url} · baseline"
        self.lost, loads = 0, job.get("loads", 0)
        base = self.load(url)
        if base.error:
            job["log"].append(f"{url}: not scanned: {base.error}")
            return
        scripts = ""
        try:
            scripts = self.page.eval(SCRIPTS_JS, await_promise=True, timeout=self.timeout) or ""
        except cdp.CDPError:
            pass
        try:
            clickable = int(self.page.eval(CLICKABLE_JS) or 0)
        except (cdp.CDPError, TypeError, ValueError):
            clickable = 0
        listeners = list(base.listeners)
        flows: list[dict] = []          # {source, sink, value, stack, make(payload)->(url, actions, name)}

        def note(obs: Obs, tokens: dict[str, dict], click: Optional[int] = None) -> None:
            for l in obs.listeners:
                if l not in listeners:
                    listeners.append(l)
            for s in obs.sinks:
                toks = [t for t in dict.fromkeys(TOKEN_RX.findall(s["value"])) if t in tokens]
                query = [t for t in toks if tokens[t]["src"][0] == "query"]
                if len(query) >= 3:
                    # The whole URL reached the sink (location.href): one flow, not one per parameter.
                    toks = [t for t in toks if t not in query[1:]]
                for tok in toks:
                    info = dict(tokens[tok])
                    if len(query) >= 3 and tok == query[0]:
                        info["source"] = "location (whole URL)"
                    flows.append({**info, "sink": s["sink"], "value": s["value"],
                                  "stack": s["stack"], "kind": "sink", "click": click})
            for n in obs.navs:
                for tok in {canary_host(n)}:
                    if tok in tokens:
                        flows.append({**tokens[tok], "sink": "navigation", "value": n, "stack": "", "kind": "nav",
                                      "click": click})

        def clicked(tokens: dict[str, dict], load_url: str, **kw) -> None:
            """The same source again, once per element that is clicked."""
            for i in range(min(clickable, MAX_CLICKS)):
                if not self.running():
                    return
                note(self.load(load_url, click=i, **kw), tokens, click=i)

        checks = job["checks"]
        # 1. URL sources --------------------------------------------------------------------
        if "url" in checks and self.running():
            job["current"] = f"{url} · URL sources"
            if clickable > MAX_CLICKS:
                job["log"].append(f"{url}: only the first {MAX_CLICKS} of {clickable} clickable elements were clicked")
            tokens: dict[str, dict] = {}
            existing = parse_qsl(urlsplit(url).query, keep_blank_values=True)
            # The page's own parameters keep their values here: a page often needs them to
            # render at all (productId=1 → a canary there gives "Invalid product ID" and no
            # script runs). Extra names get canaries alongside; each existing parameter is
            # then tried on its own, the others untouched.
            loads_left = [MAX_PARAM_LOADS]

            def extra_params(names: list[str]) -> None:
                if not self.running():
                    return
                if not loads_left[0]:
                    job["log"].append(f"{url}: not tried, the site refuses unknown parameters: {', '.join(names)}")
                    return
                loads_left[0] -= 1
                found, pairs = {}, []
                for n in names:
                    t = new_token()
                    found[t] = {"source": f"query:{n}", "src": ("query", n)}
                    pairs.append((n, canary_url(t)))
                tokens.update(found)
                qurl = with_params(url, pairs)
                obs = self.load(qurl)
                if obs.status and obs.status >= 400 and not (base.status and base.status >= 400) and len(names) > 1:
                    # the server refuses one of the names (page=... -> 404): the page's scripts did not run
                    mid = len(names) // 2
                    extra_params(names[:mid])
                    extra_params(names[mid:])
                    return
                note(obs, found)
                clicked(found, qurl)
            extra_params([p for p in EXTRA_PARAMS if p not in dict(existing)])
            for name in list(dict(existing))[:MAX_OWN_PARAMS]:
                if not self.running():
                    break
                t = new_token()
                one = {t: {"source": f"query:{name}", "src": ("query", name)}}
                tokens.update(one)
                own = with_params(url, [(k, canary_url(t) if k == name else v) for k, v in existing], keep=False)
                note(self.load(own), one)
                clicked(one, own)
            # fragment on load, then a hashchange
            t1, t2 = new_token(), new_token()
            tokens[t1] = {"source": "location.hash", "src": ("hash", None)}
            tokens[t2] = {"source": "location.hash (hashchange)", "src": ("hashchange", None)}
            hurl = url.split("#", 1)[0] + "#" + canary_url(t1)
            note(self.load(hurl, actions=[f"location.hash = {json.dumps(canary_url(t2))}; 1"]), tokens)
            t3 = new_token()
            tokens[t3] = {"source": "window.name", "src": ("name", None)}
            note(self.load(url, name=canary_url(t3)), tokens)
            clicked(tokens, hurl, name=canary_url(t3))          # both at once: each load costs about a second

        # 2. web messages ---------------------------------------------------------------------
        if "messages" in checks and self.running() and listeners:
            job["current"] = f"{url} · web messages"
            msgs: list[tuple[str, dict]] = []      # (js expression posting it, token info)
            # A listener may accept messages of the framing page only (no such page exists where framing is forbidden).
            as_parent = base.framable and _PARENT_RX.search("\n".join([scripts, *listeners]))
            for framed in (False, True) if as_parent else (False,):
                tok = new_token()
                msgs.append((message_js(json.dumps(canary_url(tok)), framed),
                             {tok: {"source": "postMessage (string)", "src": ("msg", framed), "framed": framed}}))
                for shape in message_shapes(listeners):
                    for as_json in (False, True):
                        info, obj = {}, {}
                        for k, v in shape.items():
                            if v is None:
                                t = new_token()
                                info[t] = {"source": f"postMessage ({'JSON' if as_json else 'object'}) .{k}",
                                           "src": ("msgobj", (shape, k, as_json, framed)), "framed": framed}
                                obj[k] = canary_url(t)
                            else:
                                obj[k] = v
                        data = json.dumps(json.dumps(obj)) if as_json else json.dumps(obj)
                        msgs.append((message_js(data, framed), info))
            pending = msgs
            while pending and self.running():
                tokens = {}
                for _, info in pending:
                    tokens.update(info)
                obs = Obs()
                mark = self.b.mark()
                self.blank()
                self.page.goto(url, self.timeout)
                sent = 0
                for expr, _ in pending:
                    try:
                        self.page.eval(expr + "; 1")
                    except cdp.CDPError:
                        break                        # the page navigated away
                    sent += 1
                    time.sleep(0.15)
                time.sleep(0.4)
                self.quiet(mark)
                self._collect(mark, obs)
                note(obs, tokens)
                pending = pending[max(1, sent):]
            for src in listeners:
                says, confidence = origin_check(src)
                self.report("web-message", url, "postMessage", "message listener", f"{says}:\n{src[:800]}", confidence)

        # 3. prototype pollution ---------------------------------------------------------------
        if "proto" in checks and self.running():
            job["current"] = f"{url} · prototype pollution"
            techniques = []
            for where in ("query", "hash"):
                probes = {f"bwpp{_rand(5)}": tech for tech in PP_TECHNIQUES}
                parts = [(tmpl.format(p=prop), "1") for prop, (_, tmpl) in probes.items()]
                u = self._pp_url(url, where, parts)
                self.load(u)
                try:
                    polluted = self.page.eval(f"{json.dumps(list(probes))}.filter((p) => ({{}})[p] !== undefined)") or []
                except cdp.CDPError:
                    polluted = []
                for prop in polluted:
                    label, tmpl = probes[prop]
                    techniques.append((where, label, tmpl))
                    self.report("proto-pollution", url, f"{where}: {label}", "Object.prototype",
                                f"{u}\n→ Object.prototype.{prop} is set", "certain")
            if techniques and self.running():
                where, label, tmpl = techniques[0]
                names = gadget_names(scripts)
                job["current"] = f"{url} · gadget scan ({len(names)} names)"
                def gadget_batch(batch: list[str]) -> None:
                    if not self.running() or not batch:
                        return
                    tokens = {}
                    parts = []
                    for n in batch:
                        t = new_token()
                        tokens[t] = {"source": f"prototype pollution ({where}: {label}) → {n}",
                                     "src": ("pp", (where, tmpl, n))}
                        parts.append((tmpl.format(p=n), canary_url(t)))
                    obs = self.load(self._pp_url(url, where, parts))
                    if obs.status and obs.status >= 400 and len(batch) > 1:
                        # The server refused the whole page (URL too long, a name it rejects):
                        # nothing ran, so split the batch instead of losing every name in it.
                        mid = len(batch) // 2
                        gadget_batch(batch[:mid])
                        gadget_batch(batch[mid:])
                        return
                    note(obs, tokens)

                # apart: with one of these set, every Object.defineProperty with a getter throws ("Invalid property
                # descriptor") and the page's scripts stop before the gadgets of the same batch
                for group in ([n for n in names if n not in _DESCRIPTOR], [n for n in names if n in _DESCRIPTOR]):
                    for i in range(0, len(group), PP_BATCH):
                        gadget_batch(group[i:i + PP_BATCH])

        # 4. DOM clobbering candidates (static) ---------------------------------------------------
        if "clobbering" in checks:
            for n in clobbering_candidates(scripts):
                self.report("dom-clobbering", url, f"window.{n}", "global fallback",
                            f"a script reads window.{n} with a fallback; try injecting e.g. "
                            f"<a id={n}><a id={n} name=… href=…>", "tentative")

        # 5. confirm each flow --------------------------------------------------------------------
        done: set[tuple[str, str, bool]] = set()
        for f in flows:
            if not self.running():
                break
            k = (f["source"], f["sink"], f.get("framed", False))
            if k in done or f["source"] in self.confirmed:
                continue
            done.add(k)
            job["current"] = f"{url} · confirm {f['source']} → {f['sink']}"
            self._confirm(url, f)
        if self.lost and self.running():
            job["log"].append(f"{url}: not fully scanned: {self.lost} of {job['loads'] - loads} page loads got no answer")

    def _pp_url(self, url: str, where: str, parts: list[tuple[str, str]]) -> str:
        if where == "query":
            return with_params(url, parts)
        q = "&".join(f"{k}={quote(v, safe=':/')}" for k, v in parts)
        return url.split("#", 1)[0] + "#" + q

    def _source_load(self, url: str, f: dict, value: str) -> Obs:
        kind, arg = f["src"]
        if kind == "query":
            pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
            if arg in dict(pairs):
                pairs = [(k, value if k == arg else v) for k, v in pairs]
            else:
                pairs.append((arg, value))
            return self.load(with_params(url, pairs, keep=False), click=f.get("click"))
        if kind == "hash":
            return self.load(url.split("#", 1)[0] + "#" + value, click=f.get("click"))
        if kind == "hashchange":
            return self.load(url.split("#", 1)[0], actions=[f"location.hash = {json.dumps(value)}; 1"])
        if kind == "name":
            return self.load(url, name=value, click=f.get("click"))
        if kind == "msg":
            return self.load(url, actions=[message_js(json.dumps(value), arg) + "; 1"])
        if kind == "msgobj":
            shape, key, as_json, framed = arg
            obj = {k: (value if k == key else (v if v is not None else "x")) for k, v in shape.items()}
            data = json.dumps(json.dumps(obj)) if as_json else json.dumps(obj)
            return self.load(url, actions=[message_js(data, framed) + "; 1"])
        if kind == "pp":
            where, tmpl, name = arg
            return self.load(self._pp_url(url, where, [(tmpl.format(p=name), value)]))
        return Obs()

    def _confirm(self, url: str, f: dict) -> None:
        sink, source = f["sink"], f["source"]
        trace = f"value at sink: {f['value'][:300]}" + (f"\nstack:\n{f['stack']}" if f.get("stack") else "")
        if f.get("framed"):
            trace = "sent as the page that frames this one (event.source is window.parent)\n" + trace
        for tmpl in payloads_for(sink):
            if not self.running():
                return
            pid = _rand(8)
            payload = tmpl.replace("ID", pid)
            obs = self._source_load(url, f, payload)
            if pid in obs.fires:
                self.report("dom-xss", url, source, sink, f"payload ran: {payload}\n{trace}", "certain", payload)
                self.confirmed.add(source)
                return
        if f["kind"] == "nav":
            self.report("dom-open-redirect", url, source, "navigation", f"navigated to {f['value']}", "firm")
        elif sink == "document.cookie":
            self.report("dom-cookie", url, source, sink, trace, "firm")
        else:
            self.report("dom-flow", url, source, sink, trace, "tentative")


def _store(found: list[dict]) -> None:
    from blackwall import db
    conn = db.connect()
    try:
        passive.init(conn)
        for f in found:
            sp = urlsplit(f["url"])
            passive.record(conn, {"type": f["type"], "key": f["key"], "path": sp.path or "/",
                                  "confidence": f["confidence"],
                                  "evidence": (f"payload: {f['payload']}\n" if f["payload"] else "") + f["evidence"],
                                  "detail": f"source: {f['source']}; sink: {f['sink']}"},
                           {"host": sp.hostname, "url": f["url"], "id": None}, origin="dom")
    finally:
        conn.close()


def run(job: dict, proxy: Optional[str]) -> None:
    """Scan ``job["urls"]`` (blocking; run it in a worker thread)."""
    timeout = float(job.get("timeout") or 15)
    try:
        with cdp.Browser(proxy, timeout=timeout + 10, dismiss_dialogs=True) as b:
            s = b.new_page()
            b.call("Runtime.addBinding", {"name": BINDING}, s)
            if proxy:
                b.call("Network.setExtraHTTPHeaders", {"headers": {"X-Blackwall-Source": "dom-scan"}}, s)
            b.call("Page.addScriptToEvaluateOnNewDocument", {"source": HOOK_JS}, s)
            sc = DomScanner(b, s, job, timeout)
            try:
                for url in job["urls"]:
                    if job["state"] != "running":
                        break
                    try:
                        sc.scan(url)
                    except cdp.CDPError as exc:
                        job["log"].append(f"{url}: {exc}")
                    except Exception as exc:  # noqa: BLE001 - one odd (or hostile) page must not end the scan
                        job["log"].append(f"{url}: scan of this page stopped early: {type(exc).__name__}: {exc}")
                    if not b.alive() and job["state"] == "running":
                        raise cdp.CDPError(f"the browser ended while {url} was scanned; "
                                           f"{job['done']} of {len(job['urls'])} pages are done")
                    job["done"] += 1
            finally:
                _store(sc.found)
    except cdp.CDPError as exc:
        job["state"], job["error"] = "error", str(exc)
    finally:
        job["current"] = ""
        if job["state"] == "running":
            job["state"] = "done"
