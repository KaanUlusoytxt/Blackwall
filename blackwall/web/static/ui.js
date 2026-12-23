"use strict";
// The shell: menu, command palette, start screen, message bar, signal, and the reading aids of the request views.
// Loads after app.js, which calls window.bwUi where the page changes and works the same without it.
// Traffic, findings and agent data come from the tested site: they reach the page through textContent only.
window.bwUi = (() => {
  const $ = (s) => document.querySelector(s), $$ = (s, r) => [...(r || document).querySelectorAll(s)];
  const store = {
    get(k, d) { try { const v = JSON.parse(localStorage.getItem(k)); return v == null ? d : v; } catch { return d; } },
    set: bwPrefs.set,
  };
  const icon = (n) => el("i", { class: "i i-" + n, "aria-hidden": "true" });
  const go = (pane) => { const b = $(`.tab[data-pane="${pane}"]`); if (b) b.click(); };
  const active = (pane) => $("#pane-" + pane).classList.contains("active");
  const getJson = (url) => ssJson(url).then((r) => (r.ok ? r.data : null)).catch(() => null);
  const tell = (s) => { $("#live").textContent = ""; $("#live").textContent = s; };      // read out by a screen reader
  const loc = () => (getLang() === "en" ? "en-GB" : "tr-TR");
  const num = (n) => Number(n || 0).toLocaleString(loc());
  const bytes = (n) => (n == null ? "—" : n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB");

  const heading = () => $("#page > .pane.active h1");
  const lostFocus = () => { const a = document.activeElement; return !a || a === document.body || !a.getClientRects().length; };

  // ---- messages ------------------------------------------------------------
  // `pane`: the screen the message leads to. opt: { short: goes by itself, stay: never does, label and fn: a button of its own }
  let noticeTimer = 0, before = null, server = "";
  function hush() {
    const box = $("#bw-notice"), had = box.contains(document.activeElement);
    clearTimeout(noticeTimer);
    box.hidden = true; server = "";
    if (had && !(before && before.isConnected && before.getClientRects().length && focusOn(before))) focusOn(heading());
  }
  function notice(msg, pane, opt) {
    const box = $("#bw-notice"), o = opt || {};
    if (!msg) { hush(); return; }           // what it said is no longer true
    clearTimeout(noticeTimer);
    if (box.contains(document.activeElement)) focusOn(heading());
    box.textContent = ""; server = "";
    box.append(icon("warn"), el("span", { text: String(msg) }));
    if (o.label) box.append(el("button", { text: o.label, onclick: o.fn }));
    if (pane) box.append(el("button", { text: pane === "scope" ? t("sc.goScope") : t("nav." + pane), onclick: () => { hush(); go(pane); } }));
    box.append(el("button", { class: "icb", title: t("ui.close"), "aria-label": t("ui.close"), onclick: hush }, icon("x")));
    box.hidden = false;
    // it waits while it is being used
    const gone = () => { if (box.contains(document.activeElement) || box.matches(":hover")) noticeTimer = setTimeout(gone, 3000); else hush(); };
    if (o.short || (!pane && !o.stay)) noticeTimer = setTimeout(gone, 12000);
  }
  $("#bw-notice").addEventListener("focusin", (e) => { const from = e.relatedTarget; if (from && !$("#bw-notice").contains(from)) before = from; });
  // "down": nothing answers; "": it answers. "ended": the session is over (Blackwall was started again), which has a bar of
  // its own: no message takes its place and it cannot be closed; "back": the session works again.
  function serverState(now) {
    const bar = $("#bw-ended");
    if (now === "ended") {
      const had = bar.contains(document.activeElement), b = el("button", { text: t("js.reload"), onclick: () => location.reload() });
      if (server) hush();
      bar.textContent = "";
      bar.append(icon("warn"), el("span", { text: t("js.sessionEnded") }), b);
      bar.hidden = false;
      if (had) focusOn(b);
    } else if (now === "back") {
      const had = bar.contains(document.activeElement);
      bar.hidden = true;
      if (had) focusOn(heading());
    } else if (now) { if (bar.hidden) { notice(t("js.down"), null, { stay: true }); server = now; } }
    else if (server === "down") hush();
  }

  // ---- lists ---------------------------------------------------------------
  // Same nodes, same order: nothing is touched. The first visible row stays where it is on the screen.
  function place(parent, nodes) {
    const sc = parent.closest(".scroll"), top = sc ? sc.scrollTop : 0;
    let anchor = null, was = 0;
    if (top > 0) {
      const y = sc.getBoundingClientRect().top + 30;
      anchor = [...parent.children].find((r) => r.getBoundingClientRect().bottom > y && nodes.includes(r)) || null;
      if (anchor) was = anchor.getBoundingClientRect().top;
    }
    const keep = new Set(nodes);
    for (const c of [...parent.children]) if (!keep.has(c)) c.remove();
    let at = parent.firstElementChild;
    for (const n of nodes) { if (at === n) at = at.nextElementSibling; else parent.insertBefore(n, at); }
    if (anchor) sc.scrollTop += anchor.getBoundingClientRect().top - was;
  }
  // Rows that react to a click are reachable with the keyboard too. A list is one Tab stop: the row in use, else the selected
  // one, else the first; the arrows, Home and End move inside it.
  const rowsOf = (list) => [...list.children].filter((r) => r.onclick);
  function rove(list) {
    const rows = rowsOf(list);
    if (!rows.length) return;
    const now = rows.find((r) => r === document.activeElement) || rows.find((r) => r.classList.contains("sel")) || rows.find((r) => r.tabIndex === 0) || rows[0];
    for (const r of rows) { const n = r === now ? 0 : -1; if (r.getAttribute("tabindex") !== String(n)) r.tabIndex = n; }
  }
  new MutationObserver((ms) => { for (const n of new Set(ms.map((m) => m.target))) if (n.matches("tbody, ul")) rove(n); })
    .observe($("#page"), { childList: true, subtree: true });
  $("#page").addEventListener("focusin", (e) => {
    const r = e.target;
    if (r.matches("tr, li") && r.onclick) rove(r.parentNode);
    else if (r.closest("div.tw")) r.scrollIntoView({ block: "nearest", inline: "nearest" });      // a button at the far end of a wide table
  });
  let pick = 0;
  $("#page").addEventListener("keydown", (e) => {
    const r = e.target;
    if (!r.matches || !r.matches("tr[tabindex], li[tabindex]")) return;
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); r.click(); return; }
    const rows = rowsOf(r.parentNode), at = rows.indexOf(r), to = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: rows.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    const n = rows[to];
    if (!n || n === r) return;
    n.focus();
    // in a small window the detail covers the list: there only Enter opens it
    if (n.parentNode.id === "flows-body" && !small700.matches) { clearTimeout(pick); pick = setTimeout(() => n.click(), 120); }
  });

  // ---- a detail that lies over its list (small windows) -----------------------
  // The focus goes in, what is behind cannot be reached, and closing gives the focus back to the row it came from.
  const small700 = window.matchMedia("(max-width: 700px)"), small1000 = window.matchMedia("(max-width: 1000px)");
  const isBox = $("#is-detail");
  const sheets = [
    { box: $("#his-detail"), x: "#his-close", small: small700, open: () => active("history") && $("#his-detail").classList.contains("open"),
      behind: "#his > .list, #his-divider, #pane-history > .ph", list: "#flows-body", key: () => "flow:" + selectedId },
    { box: isBox, x: "#is-close", small: small1000, open: () => active("issues") && !isBox.hidden,
      behind: "#is-layout > .list, #is-counts, #pane-issues > .ph", list: "#is-list", key: () => "issue:" + iss.shown },
  ];
  function sheetSync() {
    for (const s of sheets) {
      const open = s.open(), over = open && s.small.matches;
      for (const n of $$(s.behind)) n.inert = over;
      if (over && !s.over) $(s.x).focus();
      else if (s.was && !open && (lostFocus() || s.box.contains(document.activeElement))) {
        const rows = rowsOf($(s.list));
        focusOn(rows.find((r) => r.dataset.key === s.key()) || rows.find((r) => r.tabIndex === 0) || heading());
      }
      s.was = open; s.over = over;
    }
  }
  small700.addEventListener("change", sheetSync); small1000.addEventListener("change", sheetSync);

  // ---- request and response views -------------------------------------------
  const HTTP = /^(?:# .*\n)*\n?(?:HTTP\/[\d.]+ |\S+ .*HTTP\/[\d.]+\r?(?:\n|$))/;
  // Fill `box` with the text line by line; textContent stays exactly the text (copy and save read it).
  function lines(box, text) {
    box.textContent = "";
    const all = text.split("\n"), start = all.findIndex((l) => /HTTP\/[\d.]+/.test(l));
    let blank = all.findIndex((l, i) => i > start && !l.trim());
    if (blank < 0) blank = all.length;
    const head = el("span", { class: "hd" }), rest = el("span", { class: "bd" });
    all.forEach((line, i) => {
      const s = el("span", { class: "l" + (i === start ? " f1" : "") }), c = line.indexOf(":");
      if (i > start && i < blank && c > 0) s.append(el("span", { class: "k", text: line.slice(0, c) }), line.slice(c));
      else s.textContent = line;
      (i <= blank ? head : rest).append(s, i < all.length - 1 ? "\n" : "");
    });
    box.append(head, rest);
  }
  // A long answer is not coloured line by line, only split where the headers end (for the header and body views).
  function halves(box, text) {
    const at = text.search(/HTTP\/[\d.]+/), m = /\r?\n\r?\n/.exec(text.slice(at)), cut = m ? at + m.index + m[0].length : text.length;
    box.textContent = "";
    box.append(el("span", { class: "hd", text: text.slice(0, cut) }), el("span", { class: "bd", text: text.slice(cut) }));
  }
  const small = (s) => s.length < 120000 && s.split("\n").length < 2500;
  const painted = new WeakMap();
  function paint(box) {
    const text = box.textContent;
    const http = HTTP.test(text);
    if (painted.get(box) === text && (box.querySelector(".bd") || !http)) return;
    const on = http && small(text);
    box.classList.toggle("lined", on);
    if (on) lines(box, text); else if (http) halves(box, text);
    box.classList.toggle("nobody", http && !box.querySelector(".bd").textContent);
    painted.set(box, text);
    watch.takeRecords();
  }
  const watch = new MutationObserver((ms) => { for (const b of new Set(ms.map((m) => m.target.closest ? m.target.closest(".http") : null))) if (b && b.id !== "rep-hl") paint(b); });
  for (const id of ["#req-view", "#resp-view", "#rep-resp"]) { watch.observe($(id), { childList: true }); paint($(id)); }

  const ed = $("#rep-raw"), hl = $("#rep-hl");
  function paintEditor() {
    const on = small(ed.value) && ed.value.length < 60000 && HTTP.test(ed.value);
    hl.classList.toggle("lined", on);
    if (on) { lines(hl, ed.value); hl.append("\n"); } else hl.textContent = "";
    hl.scrollTop = ed.scrollTop;
  }
  ed.addEventListener("input", paintEditor);
  ed.addEventListener("scroll", () => { hl.scrollTop = ed.scrollTop; });
  ed.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); if (!$("#rep-send").disabled) $("#rep-send").click(); } });
  function repShown(tab) {
    paintEditor();
    const m = tab && tab.meta, box = $("#rep-meta");
    box.textContent = "";
    $("#rep-resp").dataset.empty = t("rep.none");
    $("#rep-resp").dataset.nobody = t("rep.noBody");
    if (!m || !tab.resp) { box.textContent = "—"; return; }
    const st = el("span", { class: "st " + statusClass(m.status), text: `${m.status ?? ""} ${m.reason || ""}`.trim() });
    const pair = (k, v) => el("span", {}, t(k) + " ", el("b", { text: v }));
    box.append(st, pair("rep.time", m.ms == null ? "—" : Math.round(m.ms) + " ms"), pair("rep.size", bytes(m.size)));
  }
  for (const b of $$("#rep-view button")) b.onclick = () => {
    for (const x of $$("#rep-view button")) x.setAttribute("aria-pressed", String(x === b));
    $("#rep-resp").classList.toggle("v-head", b.dataset.v === "head");
    $("#rep-resp").classList.toggle("v-body", b.dataset.v === "body");
  };

  // ---- History ---------------------------------------------------------------
  function flowShown(f) {
    $("#req-view").dataset.empty = t("req.empty");
    const st = $("#his-status"), meta = $("#his-meta");
    st.hidden = !f;
    $("#his-line").textContent = f ? vis(`${f.method} ${f.path}`) : "";
    $("#his-line").title = f ? vis(f.url) : "";
    $("#his-note-dot").hidden = !(f && (f.note || f.highlight));
    for (const id of ["#req-to-repeater", "#req-scan"]) $(id).classList.toggle("dimmed", !f);
    meta.textContent = "";
    if (!f) { sheet(false); scanPick(); return; }
    st.className = "st " + (f.error ? "s-err" : statusClass(f.status_code));
    st.textContent = f.error ? "ERR" : String(f.status_code ?? "—");
    st.title = f.error ? "" : vis(f.reason);
    const n = iss.items.filter((i) => Number(i.flow_id) === Number(f.id)).length;
    const facts = [f.duration_ms == null ? "" : Math.round(f.duration_ms) + " ms", f.resp_body ? bytes(f.resp_body.size) : ""].filter(Boolean);
    if (facts.length) meta.append(el("span", { class: "tm" }, ...facts.map((x) => el("span", { text: x }))));
    if (n) { const said = t("his.nIssues", { n }); meta.append(el("span", { class: "ni", title: said }, icon("issues"), el("span", { "aria-hidden": "true", text: num(n) }), el("span", { class: "sr", text: said }))); }
    setTimeout(scanPick, 0);
  }
  // On small screens the detail is a sheet: every choice of a request opens it, the same one again too.
  function sheet(open) { $("#his-detail").classList.toggle("open", open); sheetSync(); }
  function flowPicked() { rove($("#flows-body")); if (active("history")) sheet(true); }
  $("#his-close").onclick = () => sheet(false);
  let scanLast = 0;
  function flows(list) {
    const filtered = $("#search").value.trim() !== "" || !$("#hf-reset").hidden, none = !list.length;
    $("#his-count").textContent = none ? "" : t("his.count", { n: num(list.length) + (list.length >= HIST_LIMIT ? "+" : "") });
    $("#his-empty").hidden = !none;
    $("#flows").hidden = none;
    if (none) {
      $("#his-empty-t").textContent = t(filtered ? "his.none" : "his.empty");
      $("#his-empty-d").textContent = t(filtered ? "his.noneD" : "his.emptyD");
      const b = $("#his-empty-b");
      b.textContent = t(filtered ? "his.clearAll" : "topbar.openBrowser");
      b.onclick = () => { if (filtered) { $("#search").value = ""; $("#hf-reset").click(); } else $("#open-browser").click(); };
    }
    if (!filtered) signal.feed(list);
    const last = list.reduce((m, f) => Math.max(m, f.id), 0);
    if (active("scanner") && last !== scanLast) { scanLast = last; scanHosts(); }      // a site that was just visited can be picked
  }
  // Escape closes the small menus (note, compare); so does a click outside.
  document.addEventListener("click", (e) => {
    for (const d of $$("details.pop[open]")) {
      const chosen = d.contains(e.target) && e.target.closest(".ghost");      // a menu entry: done, back to its button
      if (chosen) focusOn(d.querySelector("summary"));
      if (chosen || !d.contains(e.target)) d.open = false;
    }
  });
  // The divider between the list and the detail: pointer or arrow keys.
  const his = $("#his"), div = $("#his-divider");
  function split(p) {
    p = Math.min(80, Math.max(20, Math.round(p)));
    his.style.setProperty("--top", p + "%");
    div.setAttribute("aria-valuenow", p);
    return p;
  }
  let top = split(store.get("bw-his-split", 50));
  bwPrefs.onFill("bw-his-split", () => { top = split(store.get("bw-his-split", 50)); });
  div.addEventListener("pointerdown", (e) => {
    e.preventDefault(); div.setPointerCapture(e.pointerId);
    const move = (ev) => { const r = his.getBoundingClientRect(); top = split(((ev.clientY - r.top) / r.height) * 100); };
    const end = () => { div.removeEventListener("pointermove", move); store.set("bw-his-split", top); };
    div.addEventListener("pointermove", move);
    div.addEventListener("pointerup", end, { once: true });
    div.addEventListener("pointercancel", end, { once: true });
  });
  div.addEventListener("keydown", (e) => {
    const d = { ArrowUp: -5, ArrowDown: 5 }[e.key];
    if (d) { e.preventDefault(); top = split(top + d); store.set("bw-his-split", top); }
  });

  // ---- menu -------------------------------------------------------------------
  const app = $("#app"), side = $("#side");
  const narrow = () => window.innerWidth < 1008;
  function menu() { app.classList.toggle("mini", narrow() || store.get("bw-nav-mini", false)); navState(); }
  function navState() {
    const wide = app.classList.contains("drawer") || (!app.classList.contains("mini") && window.innerWidth > 700);
    $("#nav-toggle").setAttribute("aria-expanded", String(wide));
  }
  function drawer(open) {
    app.classList.toggle("drawer", open);
    side.classList.toggle("over-in", open);
    $(".main").inert = open;
    navState();
    if (open) ($(".item.active") || $(".item")).focus();
  }
  $("#nav-toggle").onclick = () => {
    if (narrow()) { drawer(true); return; }
    store.set("bw-nav-mini", !store.get("bw-nav-mini", false));
    menu();
  };
  $("#scrim").onclick = () => { drawer(false); $("#nav-toggle").focus(); };
  window.addEventListener("resize", () => { if (!narrow() && app.classList.contains("drawer")) drawer(false); menu(); });
  const closed = new Set(store.get("bw-nav-closed", ["convert", "project"]));
  bwPrefs.onFill("bw-nav-mini", menu);
  bwPrefs.onFill("bw-nav-closed", () => { closed.clear(); for (const g of store.get("bw-nav-closed", [])) closed.add(g); groups(); });
  function groups() { for (const h of $$(".grp-h")) h.setAttribute("aria-expanded", String(!closed.has(h.dataset.group))); }
  for (const h of $$(".grp-h")) h.onclick = () => {
    const g = h.dataset.group;
    if (closed.has(g)) closed.delete(g); else closed.add(g);
    store.set("bw-nav-closed", [...closed]);
    groups();
  };
  groups(); menu();
  $("#scope-foot").onclick = () => go("scope");
  let cfg = null;
  const scoped = () => !!(cfg && cfg.scope_enabled && (cfg.allowed_hosts || []).length);
  function scope(c) {
    cfg = c;
    const hosts = c.allowed_hosts || [];
    $("#scope-foot-t").textContent = scoped() ? hosts[0] : t(hosts.length ? "nav.scopeOff" : "nav.scopeNone");
    $("#scope-foot-n").textContent = scoped() ? (hosts.length > 1 ? t("nav.scopeMore", { n: hosts.length - 1 }) : t("nav.scopeOn")) : "";
    $("#scope-foot").title = t("nav.scope") + (hosts.length ? ": " + hosts.join(", ") : "");
    $("#sc-scope-note").hidden = scoped();
    limits(); soon();
  }

  // ---- moving between screens -----------------------------------------------------
  function paneShown(main, name) {
    if (app.classList.contains("drawer")) drawer(false);
    const item = $(`.item[data-pane="${main}"]`), h = item && item.closest(".grp").querySelector(".grp-h");
    if (h && closed.has(h.dataset.group)) { closed.delete(h.dataset.group); store.set("bw-nav-closed", [...closed]); groups(); }
    if (item) item.scrollIntoView({ block: "nearest" });
    if (name === main) $("#page").scrollTop = 0;
    if (main !== "history") sheet(false);
    // the button that led here is in a menu that closed or on a screen that is no longer shown: the new screen starts at its name
    if (!$("#pane-" + main).contains(document.activeElement)) focusOn(heading());
    sheetSync();
    if (main === "home") refresh();
    if (main === "scanner") scanHosts();
    if (main === "repeater") repTabs();
    if (main === "agent") agRelease();
    signal.measure();
  }
  document.addEventListener("click", (e) => {
    const g = e.target.closest("[data-go]");
    if (g) go(g.dataset.go);
    const c = e.target.closest("[data-copy]");
    if (c) {
      const src = $(c.dataset.copy), part = src.classList.contains("v-head") ? ".hd" : src.classList.contains("v-body") ? ".bd" : "";
      const from = (part && src.querySelector(part)) || src;      // what the view shows
      Promise.resolve(copyText(from.value !== undefined ? from.value : from.textContent)).then(() => {
        tell(t("ui.copied"));
        c.firstElementChild.className = "i i-check";
        setTimeout(() => { c.firstElementChild.className = "i i-copy"; }, 1200);
      });
    }
  });
  // Open the closed sections around an element and bring it into view.
  function reveal(n) {
    for (let d = n.closest("details"); d; d = d.parentElement.closest("details")) d.open = true;
    n.scrollIntoView({ block: "center" });
  }
  $("#tg-use-crawl").addEventListener("click", () => { if ($("#cr-url").value) reveal($("#cr-url")); });
  $("#tg-use-disc").addEventListener("click", () => { if ($("#ds-url").value) reveal($("#ds-url")); });
  // Sections stay as the user left them.
  const secs = store.get("bw-sections", {}), cards = [];
  for (const d of $$("details.card")) {
    const k = d.id || (d.querySelector("summary [data-i18n], summary[data-i18n]") || { dataset: {} }).dataset.i18n;
    if (!k) continue;
    const c = { d, k, was: d.open };
    cards.push(c);
    // the browser also reports how a section stood at the start: only a change is kept
    d.addEventListener("toggle", () => { if (d.open === c.was) return; c.was = secs[k] = d.open; store.set("bw-sections", secs); });
  }
  const sections = () => { for (const c of cards) if (typeof secs[c.k] === "boolean") c.was = c.d.open = secs[c.k]; };
  sections();
  bwPrefs.onFill("bw-sections", () => { Object.assign(secs, store.get("bw-sections", {})); sections(); });
  const isSync = () => { $("#is-layout").classList.toggle("open", !isBox.hidden); sheetSync(); };
  new MutationObserver(isSync).observe(isBox, { attributes: true, attributeFilter: ["hidden"] });

  // ---- Scanner ----------------------------------------------------------------------
  function scanPick() {
    const f = current, b = $("#sc-sel-go");
    $("#sc-sel").textContent = f ? vis(`#${f.id} ${f.method} ${f.url}`) : t("sc.selNone");
    b.textContent = t(f ? "sc.scanThis" : "sc.openHistory");
    b.className = "bi " + (f ? "i-scanner" : "i-history");
    b.onclick = () => { if (current) $("#req-scan").click(); else go("history"); };
  }
  async function scanHosts() {
    scanPick();
    const d = await getJson("/api/sitemap"), s = $("#sc-host");
    if (!d) return;
    // a scan goes to the scope only: a site outside it is shown, named so, and cannot be picked
    const list = [["", t("sc.pickSite"), false], ...d.hosts.filter((h) => h.requests).map((h) => {
      const out = scoped() && !scopeCovers(h.host, cfg);
      return [h.host, `${vis(h.host)} (${h.requests})` + (out ? " · " + t("sc.outOfScope") : ""), out];
    })];
    const sig = JSON.stringify(list), had = s.value;
    if (sig === scanSig && s.options.length) return;      // an open list is not redrawn for nothing
    scanSig = sig;
    s.textContent = "";
    for (const [value, text, disabled] of list) s.append(el("option", { value, text, disabled }));
    s.value = list.some((o) => o[0] === had && !o[2]) ? had : "";
  }
  let scanSig = "";
  $("#sc-host").addEventListener("focus", scanHosts);
  $("#sc-start").onclick = () => {
    const host = $("#sc-host").value;
    if (!host) { notice(t("sc.pickFirst")); $("#sc-host").focus(); return; }
    scStart({ host, path_prefix: $("#sc-prefix").value.trim() || "/" });
  };

  // ---- Agent --------------------------------------------------------------------------
  let policy = null, waiting = [], asked = false;      // asked: the approvals have been read at least once
  function limits() {
    const box = $("#ag-limits");
    box.textContent = "";
    if (!policy) return;
    const b = policy.budget, v = (n, k) => (n ? (k ? t(k, { n: num(n) }) : num(n)) : t("ag.unlimited"));
    const row = (k, val, d) => box.append(el("div", {}, el("b", { text: t(k) }), el("small", { text: d }), el("span", { class: "v", text: val })));
    row("ag.lReq", v(b.max_requests), t("ag.lStop"));
    row("ag.lTime", v(b.max_duration_s, "ag.sec"), t("ag.lStop"));
    row("ag.lJobs", v(b.max_concurrent_jobs), t("ag.lWait"));
    if (scoped()) row("ag.lScope", num(cfg.allowed_hosts.length), t("ag.lScopeOn") + ": " + cfg.allowed_hosts.join(", "));
    else row("ag.lScope", "—", t("ag.lScopeOff"));
  }
  function approvals(list) {
    if (list.length > waiting.length) tell(t("ag.waitingN", { n: list.length }));
    waiting = list; asked = true; soon();
  }

  // ---- Start --------------------------------------------------------------------------
  const home = { url: store.get("bw-target", ""), add: true, edit: false, err: "", opened: false, busy: false, hosts: null, recent: null, tried: false, sig: "" };
  // Another project: its own target, its own first steps.
  function projectChanged() {
    for (const k of ["bw-target", "bw-home-skip"]) { try { localStorage.removeItem(k); } catch {} }
    Object.assign(home, { url: "", add: true, edit: false, err: "", opened: false, busy: false, hosts: null, recent: null, tried: false, sig: "" });
    refresh();
  }
  async function saveTarget() {
    const fail = (m) => { home.err = m; home.busy = false; draw(); const i = $("#home-url"); if (i) i.focus(); };
    const raw = home.url.trim();
    if (!raw) return fail(t("home.eEmpty"));
    if (!/^https?:\/\//i.test(raw)) return fail(t("home.eScheme"));
    if (/\s/.test(raw)) return fail(t("home.eUrl"));
    let host = "";
    try { host = scopeHost(new URL(raw).hostname); } catch {}
    if (!host) return fail(t("home.eUrl"));
    if (home.add) {
      home.busy = true; draw();
      // the engine adds it to what is saved, and refuses a host that an exclusion keeps out
      const r = await ssJson("/api/scope/hosts", "POST", { host, scope_enabled: true }).catch(() => null);
      if (!r) return fail(t("js.down"));
      if (!r.ok) return fail(agDetail(r.data) || t("js.errorWord"));
      applyScope(r.data.config);
      tell(t(r.data.added ? "home.scopeAdded" : "home.scopeHad", { host, by: vis(r.data.covered_by) }));
    }
    Object.assign(home, { err: "", busy: false, edit: false });
    store.set("bw-target", raw);
    draw();
    const n = $("#home-open"); if (n) n.focus();
  }
  async function openBrowser() {
    home.busy = true; draw();
    const r = await ssJson("/api/browser/open", "POST", home.url ? { url: home.url } : {}).catch(() => ({ ok: false, data: {} }));
    home.busy = false;
    if (r.ok) home.opened = true;
    else notice(typeof r.data.detail === "string" ? r.data.detail : t("js.browserFailed"));
    draw();
  }
  function steps() {
    const target = home.url && !home.edit && store.get("bw-target", "") === home.url;
    const step = (n, k, state, ...kids) => el("section", { class: "card step " + state },
      el("div", { class: "no" }, state === "done" ? icon("check") : null, t("home.step", { n }) + (state === "done" ? " · " + t("home.done") : "")),
      el("h2", { text: t(k) }), el("p", { text: t(k + "d") }), el("div", { class: "do" }, ...kids));
    const s1 = [];
    if (target) {
      let h = ""; try { h = new URL(home.url).hostname; } catch {}
      const inside = scoped() && scopeCovers(h, cfg);
      s1.push(el("span", { class: "mono", text: vis(home.url) }), el("span", { class: "hint", text: t(inside ? "home.inScope" : "home.notInScope") }),
        el("button", { class: "ghost", text: t("home.change"), onclick: () => { home.edit = true; draw(); $("#home-url").focus(); } }));
    } else {
      const inp = el("input", { type: "text", id: "home-url", value: home.url, placeholder: "https://site.com", spellcheck: "false", autocomplete: "off", "aria-describedby": "home-err" });
      inp.oninput = () => { home.url = inp.value; };
      inp.onkeydown = (e) => { if (e.key === "Enter") saveTarget(); };
      if (home.err) inp.setAttribute("aria-invalid", "true");
      const cb = el("input", { type: "checkbox", checked: home.add });
      cb.onchange = () => { home.add = cb.checked; draw(); };
      s1.push(el("label", { class: "f" }, t("home.url"), inp), el("p", { class: "err", id: "home-err", role: "alert", hidden: !home.err, text: home.err }),
        el("label", { class: "inline" }, cb, t("home.addScope")), el("p", { class: "hint", hidden: !home.add, text: t("home.scopeNote") }),
        el("button", { class: "pri", id: "home-save", disabled: home.busy, text: t("home.save"), onclick: saveTarget }));
    }
    const s2 = !target ? [el("button", { class: "bi i-browser", disabled: true, text: t("home.first") })]
      : [home.opened ? el("span", { class: "hint", text: t("home.opened") }) : null,
        el("button", { class: (home.opened ? "" : "pri ") + "bi i-browser", id: "home-open", disabled: home.busy, text: t(home.opened ? "home.reopen" : "home.open"), onclick: openBrowser })].filter(Boolean);
    const next = (pane, k) => el("button", { class: "rowb lead-i", onclick: () => go(pane) }, icon(pane), el("b", { text: t("nav." + pane) }), el("small", { text: t(k) }), icon("chevron"));
    return [el("div", { class: "steps" },
      step(1, "home.s1", target ? "done" : "now", ...s1), step(2, "home.s2", !target ? "" : home.opened ? "done" : "now", ...s2),
      step(3, "home.s3", home.opened ? "now" : "", home.opened ? el("span", { class: "wait", text: t("home.wait") }) : el("button", { class: "bi i-play", disabled: true, text: t("home.waitB") }))),
      el("section", { class: "card" }, el("div", { class: "ch" }, el("h2", { text: t("home.next") })),
        el("div", { class: "rows" }, next("history", "home.nHistory"), next("repeater", "home.nRepeater"), next("issues", "home.nIssues"), next("agent", "home.nAgent")))];
  }
  function overview() {
    // a request that the scope stopped never left: it is no error of the site, and a site with nothing else was not visited
    const rec = home.recent, blocked = rec.filter((f) => f.source === "blocked");
    const bad = rec.filter((f) => f.source !== "blocked" && (f.error || (f.status_code || 0) >= 400 || !f.status_code)).length;
    const hosts = (home.hosts || []).filter((h) => !h.requests || h.discovered || blocked.filter((f) => f.host === h.host).length < h.requests);
    const sum = (k) => hosts.reduce((a, h) => a + (h[k] || 0), 0);
    const c = iss.counts || {}, open = iss.items.filter((i) => i.status !== "false_positive");
    const stat = (k, v, d, pane) => el("button", { class: "stat", "data-key": "stat:" + k, onclick: () => go(pane) }, el("span", { class: "k", text: t(k) }), el("span", { class: "v", text: typeof v === "number" ? num(v) : v }), el("span", { class: "d", text: d }));
    const card = (k, more, ...kids) => el("section", { class: "card" }, el("div", { class: "ch" }, el("h2", { text: t(k) }), more), ...kids);
    const all = (pane) => el("button", { class: "ghost mini", "data-key": "all:" + pane, text: t("home.all"), "aria-label": t("home.all") + ": " + t("nav." + pane), onclick: () => go(pane) });
    const none = (s) => el("p", { class: "cb hint", text: s });
    // findings
    const topIss = [...open].sort((a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity)).slice(0, 5);
    const ib = el("tbody");
    for (const i of topIss) {
      const tr = el("tr", { "data-key": "issue:" + i.id }, el("td", {}, sevBadge(i.severity)), el("td", {}, el("b", { text: i.name }), el("div", { class: "hint mono", text: vis(i.host + i.path) })), el("td", {}, confBadge(i.confidence)));
      tr.onclick = () => { go("issues"); $("#is-sev").value = $("#is-host").value = $("#is-q").value = ""; iss.sel = i.id; issRender(); issShow(i); };
      ib.append(tr);
    }
    // recent traffic
    const rb = el("tbody");
    for (const f of rec.slice(0, 8)) {
      const st = f.source === "blocked" ? "BLOCKED" : f.error ? "ERR" : String(f.status_code ?? "—");
      const tr = el("tr", { "data-key": "flow:" + f.id }, el("td", { text: fmtTime(f.created_at) }), el("td", { class: "m-" + f.method, text: vis(f.method) }), el("td", { text: vis(f.host + f.path), title: vis(f.host + f.path) }),
        el("td", { class: f.source === "blocked" ? "s-blocked" : f.error ? "s-err" : statusClass(f.status_code), text: st }), el("td", { class: "num", text: f.duration_ms == null ? "—" : String(Math.round(f.duration_ms)) }));
      tr.onclick = () => tgOpenFlow(f.id);
      rb.append(tr);
    }
    const th = (...k) => el("thead", {}, el("tr", {}, ...k.map((x) => el("th", { text: t(x), class: x === "th.ms" ? "num" : "" }))));
    // what waits for the user
    const w = [], wait = (txt, d, pane, act) => w.push(el("button", { class: "rowb", "data-key": "wait:" + pane + d, onclick: act || (() => go(pane)) }, el("b", { text: txt }), el("small", { text: d }), icon("chevron")));
    if (waiting.length) wait(t("home.wAp", { n: waiting.length }), t("home.cApD"), "agent");
    if (ic.pending.length) wait(t("home.wIc", { n: ic.pending.length }), t("home.wIcD"), "intercept");
    if (cfg && !scoped()) wait(t("home.wScope"), t("home.wScopeD"), "scope");
    if (c.high) wait(t("home.wHigh", { n: c.high }), t("nav.issues"), "issues", () => { go("issues"); $("#is-sev").value = "high"; issRender(); });
    // status of the latest answers
    const cls = [["home.st2", (f) => f.status_code >= 200 && f.status_code < 300], ["home.st3", (f) => f.status_code >= 300 && f.status_code < 400], ["home.st4", (f) => f.status_code >= 400 && f.status_code < 500],
      ["home.st5", (f) => f.status_code >= 500], ["home.stE", (f) => !(f.status_code >= 200) && f.source !== "blocked"], ["home.stB", (f) => f.source === "blocked"]];
    const bars = el("div", { class: "bars" }, el("p", { class: "hint", text: t("home.statN", { n: num(rec.length) }) }));
    for (const [k, is] of cls) {
      const n = rec.filter(is).length;
      if (!n) continue;
      const fill = el("b"); fill.style.width = Math.max(1.5, (n / rec.length) * 100) + "%";
      bars.append(el("div", { class: "barl" }, el("span", { text: t(k) }), el("span", { class: "num", text: num(n) }), el("i", {}, fill)));
    }
    return [
      el("div", { class: "stats" },
        // the list is cut at HIST_LIMIT and the site map leaves Intruder out: past the limit only "at least" is known
        stat("home.cReq", rec.length < HIST_LIMIT ? rec.length : num(Math.max(sum("requests"), rec.length)) + "+", rec.length ? t("home.cErr", { n: bad, m: rec.length }) + (blocked.length ? " · " + t("home.cBlocked", { n: blocked.length }) : "") : t("his.empty"), "history"),
        stat("home.cHost", hosts.length, t("home.cHostD", { n: num(sum("discovered")) }), "target"),
        iss.counts ? stat("home.cIss", SEVS.reduce((a, s) => a + (c[s] || 0), 0), t("home.cIssD", { h: c.high || 0, m: c.medium || 0 }), "issues")
          : stat("home.cIss", "?", t("home.unread"), "issues"),
        !asked ? stat("home.cAp", "?", t("home.unread"), "agent") : stat("home.cAp", waiting.length, t(waiting.length ? "home.cApD" : "home.cAp0"), "agent")),
      el("div", { class: "over" },
        el("div", { class: "stack" },
          card("home.top", all("issues"), topIss.length ? el("table", { class: "homeiss" }, th("is.sev", "is.name", "is.conf"), ib) : none(t(!iss.counts ? "home.unread" : $("#is-passive").checked ? "home.noIss" : "home.noIssOff"))),
          card("home.recent", all("history"), rec.length ? el("table", { class: "dense rec" }, th("th.time", "th.method", "th.path", "th.status", "th.ms"), rb) : none(t("home.noFlows")))),
        el("div", { class: "stack" },
          card("home.wait4", null, w.length ? el("div", { class: "rows" }, ...w) : none(t(asked && iss.counts ? "home.nothing" : "home.unread"))),
          rec.length ? card("home.stat", null, bars) : null))];
  }
  const isNew = () => !store.get("bw-home-skip", false) && home.hosts && !home.hosts.some((h) => h.requests) && !home.recent.length;
  function draw() {
    if (!active("home")) return;
    const picked = window.getSelection();
    if (picked && !picked.isCollapsed && $("#home-body").contains(picked.anchorNode)) return;      // the text being copied stays; the next round draws
    if (!home.hosts || !home.recent) {                // not read yet; a failed read is said, never shown as zero
      if (home.tried) { home.sig = ""; $("#home-body").replaceChildren(el("p", { class: "hint", role: "status", text: t("home.noRead") })); }
      return;
    }
    const first = isNew();
    const sig = getLang() + JSON.stringify(first
      ? [1, home.add, home.edit, home.err, home.opened, home.busy, store.get("bw-target", ""), cfg && [cfg.scope_enabled, cfg.allowed_hosts]]
      : [2, home.hosts, home.recent.map((f) => [f.id, f.status_code, f.error]), iss.items.map((i) => [i.id, i.status]), iss.counts, waiting.length, ic.pending.length, scoped(), $("#is-passive").checked, asked]);
    if (sig === home.sig) return;
    home.sig = sig;
    $("#home-desc").textContent = t(first ? "d.homeNew" : "d.home");
    const acts = $("#home-acts"), box = $("#home-body");
    keepFocus($("#pane-home"), () => {
      acts.textContent = ""; box.textContent = "";
      acts.append(first ? el("button", { text: t("home.skip"), onclick: () => { store.set("bw-home-skip", true); draw(); } })
        : el("button", { class: "pri bi i-browser", text: t("home.open"), onclick: () => $("#open-browser").click() }));
      box.append(...(first ? steps() : overview()).filter(Boolean));
    });
    signal.measure();
  }
  let timer = 0;
  function soon() { clearTimeout(timer); timer = setTimeout(draw, 60); }
  async function refresh() {
    if (!active("home")) return;
    const [m, f] = await Promise.all([getJson("/api/sitemap"), getJson("/api/flows?limit=" + HIST_LIMIT)]);
    if (m) home.hosts = m.hosts;
    if (f) home.recent = f.flows;
    home.tried = true;
    draw();
  }
  setInterval(() => { if (!document.hidden) refresh(); }, 4000);

  // ---- command palette -------------------------------------------------------------------
  const pal = $("#pal");
  const fold = (s) => s.toLocaleLowerCase("tr").normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/ı/g, "i");
  function commands() {
    const on = ic.settings && ic.settings.requests;
    const act = (k, i, fn) => ({ group: "pal.actions", name: t(k), icon: i, fn });
    return [
      ...$$(".item").map((b) => {
        const g = b.closest(".grp").querySelector(".grp-h span");
        return { group: "pal.screens", name: b.querySelector(".tx").textContent, more: g ? g.textContent : "", icon: b.dataset.pane === "websocket" ? "ws" : b.dataset.pane === "target" ? "map" : b.dataset.pane, alias: b.dataset.pane, fn: () => b.click() };
      }),
      { group: "pal.screens", name: "Inspector", more: t("nav.history"), icon: "history", fn: () => go("inspector") },
      act("pal.browser", "browser", () => $("#open-browser").click()),
      act("pal.newRep", "plus", () => { go("repeater"); repNewTab(null); $("#rep-raw").focus(); }),
      act(on ? "pal.icReqOff" : "pal.icReqOn", "intercept", () => { go("intercept"); $("#ic-toggle-req").click(); }),
      ...(current ? [act("pal.selRep", "repeater", () => $("#req-to-repeater").click()), act("pal.selScan", "scanner", () => $("#req-scan").click())] : []),
      act("pal.refresh", "history", () => { go("history"); loadFlows(); }),
      act("pal.report", "report", () => { go("report"); $("#rp-view").click(); }),
      act("pal.lang", "globe", () => setLang(getLang() === "tr" ? "en" : "tr")),
    ];
  }
  function openPalette() {
    if (pal.open) return;
    const cmds = commands();
    let hits = [], at = 0;
    const list = el("div", { class: "pal-l", id: "pal-l", role: "listbox", "aria-label": t("pal.results") });
    const q = el("input", { type: "text", role: "combobox", "aria-expanded": "true", "aria-controls": "pal-l", "aria-label": t("top.find"), placeholder: t("top.find"), autocomplete: "off", spellcheck: "false" });
    const mark = () => {
      $$(".pal-o", list).forEach((o, i) => { o.setAttribute("aria-selected", String(i === at)); if (i === at) { q.setAttribute("aria-activedescendant", o.id); o.scrollIntoView({ block: "nearest" }); } });
    };
    const run = (c) => { pal.close(); c.fn(); };
    const show = () => {
      const want = fold(q.value.trim()).split(/\s+/).filter(Boolean);
      hits = cmds.filter((c) => { const s = fold(`${c.name} ${c.more || ""} ${c.alias || ""}`); return want.every((w) => s.includes(w)); });
      at = 0; list.textContent = ""; q.removeAttribute("aria-activedescendant");
      let g = "";
      hits.forEach((c, i) => {
        if (c.group !== g) { g = c.group; list.append(el("div", { class: "pal-g", text: t(g) })); }
        const o = el("div", { class: "pal-o", role: "option", id: "pal-o" + i }, icon(c.icon), c.name, c.more ? el("small", { text: c.more }) : null);
        o.onclick = () => run(c);
        o.onpointermove = () => { if (at !== i) { at = i; mark(); } };
        list.append(o);
      });
      if (!hits.length) list.append(el("div", { class: "empty", text: t("pal.none") }));
      mark();
    };
    q.oninput = show;
    q.onkeydown = (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); if (hits.length) { at = (at + (e.key === "ArrowDown" ? 1 : hits.length - 1)) % hits.length; mark(); } }
      else if (e.key === "Enter" && hits[at]) { e.preventDefault(); run(hits[at]); }
    };
    const key = (k, w) => el("span", {}, el("kbd", { text: k }), " " + t(w));
    pal.textContent = "";
    pal.setAttribute("aria-label", t("pal.title"));
    pal.append(el("div", { class: "pal-q" }, icon("search"), q), list, el("div", { class: "pal-f" }, key("↑ ↓", "pal.move"), key("Enter", "pal.open"), key("Esc", "pal.close")));
    pal.showModal();
    show(); q.focus();
  }
  pal.addEventListener("click", (e) => { if (e.target === pal) pal.close(); });
  $("#pal-open").onclick = openPalette;
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") { e.preventDefault(); if (pal.open) pal.close(); else openPalette(); }
    if (e.key !== "Escape" || pal.open) return;
    const p = $("details.pop[open]");
    if (p) { p.open = false; p.querySelector("summary").focus(); }
    else if (app.classList.contains("drawer")) { drawer(false); $("#nav-toggle").focus(); }
    else if ($("#his-detail").classList.contains("open") && window.innerWidth <= 700) $("#his-close").click();
    else if (isBox.contains(document.activeElement)) $("#is-close").click();
  });

  // ---- signal ------------------------------------------------------------------------------
  // One peak per recent request, the newest on the right: taller = a larger response, brighter = an error.
  // It stands behind everything and leaves the title, the buttons and the search box free.
  const signal = (() => {
    const cv = $("#bw-horizon"), ctx = cv.getContext("2d");
    const still = window.matchMedia("(prefers-reduced-motion: reduce)");
    const BASE = 52, UP = 38, DOWN = 60, STEP = 5;
    let w = 0, peaks = [], h = [], hot = [], level = 0, raf = 0, last = 0, upA = 0, upB = 0, downA = 0, downB = 0;
    function measure() {
      const r = cv.getBoundingClientRect(), dpr = Math.min(window.devicePixelRatio || 1, 2);
      w = r.width;
      if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(r.height * dpr)) { cv.width = Math.round(w * dpr); cv.height = Math.round(r.height * dpr); }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const x = (n, side) => n.getBoundingClientRect()[side] - r.left;
      upA = x($("#pal-open"), "right"); upB = x($(".lang"), "left");
      const ph = $("#page > .pane.active > .ph");
      downA = 0; downB = w;
      if (ph) {
        const range = document.createRange();
        for (const n of $$("h1, p", ph)) { range.selectNodeContents(n); downA = Math.max(downA, range.getBoundingClientRect().right - r.left); }
        const acts = ph.querySelector(".acts");
        if (acts && acts.children.length) downB = x(acts, "left");
        if (!$("#bw-notice").hidden || !$("#bw-ended").hidden) downB = 0;
      }
      wake();
    }
    // 0 outside a..b, 1 inside, soft over 50 px
    const gate = (x, a, b) => Math.max(0, Math.min(1, (x - a - 12) / 50, (b - 12 - x) / 50));
    function goal(x, now) {
      let y = 0, e = 0;
      const grain = 0.3 + 0.7 * Math.abs(Math.sin(x * 12.9898) * 43758.5453 % 1);      // neighbouring bars differ, as in a sound wave
      for (const p of peaks) {
        const d = (x - p.x * w) / p.s;
        if (d > 3 || d < -3) continue;
        const v = p.a * Math.exp(-d * d);
        y = Math.max(y, v); if (p.hot) e = Math.max(e, v);
      }
      return [Math.min(1, y * grain * (1 + level * 0.5) + 0.03 + 0.02 * Math.sin(now / 900 + x / 38)), e];
    }
    function draw(now) {
      raf = 0;
      if (document.hidden) return;
      if (!still.matches) { raf = requestAnimationFrame(draw); if (now - last < 33) return; }
      last = now;
      level *= 0.95;
      const scroll = Math.max(0, 1 - $("#page").scrollTop / 30), ease = still.matches ? 1 : 0.12;
      ctx.clearRect(0, 0, w, 200);
      for (let i = 0, x = 2; x < w; i++, x += STEP) {
        const [y, e] = goal(x, still.matches ? 0 : now);
        h[i] = (h[i] || 0) + (y - (h[i] || 0)) * ease; hot[i] = (hot[i] || 0) + (e - (hot[i] || 0)) * ease;
        const up = gate(x, upA, upB), down = gate(x, downA, downB) * scroll, a = 0.22 + h[i] * 0.5 + level * 0.15;
        ctx.fillStyle = hot[i] > 0.12 ? `rgba(255,120,152,${Math.min(1, a + 0.25)})` : `rgba(179,20,63,${Math.min(1, a)})`;
        if (up > 0) { ctx.globalAlpha = up; ctx.fillRect(x, BASE - h[i] * UP, 3.5, h[i] * UP); }
        if (down > 0) { ctx.globalAlpha = down * 0.8; ctx.fillRect(x, BASE, 3.5, h[i] * DOWN); }
      }
      ctx.globalAlpha = 1;
      const g = ctx.createLinearGradient(0, 0, w, 0);
      for (const [s, c] of [[0, "rgba(255,88,128,0)"], [.25, "rgba(255,88,128,.7)"], [.62, "rgba(255,227,234,.95)"], [.85, "rgba(255,88,128,.7)"], [1, "rgba(255,88,128,0)"]]) g.addColorStop(s, c);
      ctx.fillStyle = g; ctx.shadowColor = "rgba(255,88,128,.8)"; ctx.shadowBlur = 6 + level * 12;
      ctx.fillRect(0, BASE - 0.5, w, 1);
      ctx.shadowBlur = 0;
    }
    function wake() { if (!raf && !document.hidden) raf = requestAnimationFrame(draw); }
    function feed(list) {
      const f = list.slice(0, 40);
      peaks = f.map((r, i) => ({ x: 0.96 - (i / 40) * 0.92, s: 7 + (r.id % 4) * 5, hot: !!r.error || (r.status_code || 0) >= 500,
        a: Math.min(1, 0.25 + Math.log10(1 + (r.resp_size || 0)) / 5) * (0.55 + 0.45 * Math.abs(Math.sin(r.id * 7.3))) }));
      wake();
    }
    window.addEventListener("resize", () => setTimeout(measure, 0));
    document.addEventListener("visibilitychange", wake);
    $("#page").addEventListener("scroll", () => { if (still.matches) wake(); });
    for (const n of $$("#bw-notice, #bw-ended")) new MutationObserver(measure).observe(n, { attributes: true, attributeFilter: ["hidden"] });
    if (window.ResizeObserver) {      // a status text beside the buttons makes them wider
      const ro = new ResizeObserver(measure);
      for (const n of [cv, ...$$("#page > .pane > .ph > *")]) ro.observe(n);
    }
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(measure);
    window.bwHorizon = { pulse(n) { level = Math.min(1, level + 0.3 + Math.min(n, 20) * 0.04); wake(); } };
    return { feed, measure };
  })();

  function lang() {
    for (const [s, k] of [["#raw-results", "raw.none"], ["#intr-payloads", "intr.noPos"], ["#ic-list", "ic.empty"], ["#oast-urls", "oast.noUrls"], ["#tg-nodes", "tg.noNodes"], ["#dec-result", "dec.none"], ["#jwt-out", "jwt.noOut"], ["#ws-messages", "ws.noMsgs"], ["#wsr-messages", "ws.noMsgs"]]) $(s).dataset.empty = t(k);
    for (const r of $$("tr.none")) r.firstChild.textContent = t(r.dataset.why);
    if (!$("#bw-notice").hidden) { if (server) serverState(server); else hush(); }      // it was written in the other language
    if (!$("#bw-ended").hidden) serverState("ended");
    if (cfg) scope(cfg);
    flowShown(current); repShown(repActive()); scanHosts(); limits();
    home.sig = ""; draw(); signal.measure();
  }
  // Result tables: before the first run they say what to do.
  const NO_ROWS = {
    "#oast-tbody": [7, "oast.noHits"], "#intr-tbody": [6, "intr.noRes"], "#race-tbody": [8, "race.noRes"], "#tg-flows": [6, "tg.noPick"],
    "#ds-hits": [4, "tg.noHits"], "#rc-rows": [6, "rc.noRows"], "#fd-items": [2, "tg.noFind"], "#pm-found": [3, "pm.noRows"],
    "#az-rows": [6, "az.noRows"], "#ds-found": [5, "ds.noRows"],
  };
  for (const [sel, [cols, key]] of Object.entries(NO_ROWS)) {
    const fill = () => { if (!$(sel).children.length) noRows(sel, cols, key); };
    new MutationObserver(fill).observe($(sel), { childList: true });
    fill();
  }
  // A result box is there only when it shows something.
  for (const d of $$(".det")) {
    const p = d.querySelector("pre"), sync = () => { d.hidden = !p.textContent; };
    new MutationObserver(sync).observe(p, { childList: true, characterData: true });
    sync();
  }
  // The open tab is in view; tabs beyond an edge fade out there. On a screen that is not shown nothing can be scrolled:
  // paneShown calls again.
  const tabs = $("#rep-tabs");
  function repEdges() {
    const end = tabs.scrollWidth - tabs.clientWidth;
    tabs.classList.toggle("more-l", tabs.scrollLeft > 2);
    tabs.classList.toggle("more-r", tabs.scrollLeft < end - 2);
  }
  function repTabs() {
    const a = $("#rep-tabs .active");
    if (a) a.scrollIntoView({ block: "nearest", inline: "nearest" });
    repEdges();
  }
  tabs.addEventListener("scroll", repEdges);
  if (window.ResizeObserver) new ResizeObserver(repTabs).observe(tabs);
  $(".skip").onclick = (e) => { e.preventDefault(); focusOn(heading()); };
  setTimeout(() => { lang(); for (const n of $$("tbody, ul", $("#page"))) rove(n); isSync(); refresh(); loadScope(); loadFlows(); agLoadApprovals(); }, 0);      // answers that came before this file loaded
  return { notice, serverState, tell, place, flows, flowShown, flowPicked, repShown, repTabs, projectChanged, paneShown, browserOpened() { home.opened = true; soon(); }, scope, badges: soon, issues: soon, approvals, agentLimits(p) { policy = p; limits(); }, lang, reveal };
})();
