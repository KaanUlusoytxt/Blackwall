"use strict";

const $ = (sel) => document.querySelector(sel);

// ui.js (the shell) loads after this file and sets window.bwUi; everything here also works without it.
// A message for the user: in the page, or as a dialog when the shell is not there. `go` = a pane the message links to.
function say(msg, go, opt) { if (window.bwUi) window.bwUi.notice(msg, go, opt); else alert(msg); }
// Put `nodes` in `parent` in this order. The shell moves only what changed, so scroll, focus and clicks survive a refresh.
function placeRows(parent, nodes) {
  if (window.bwUi) { window.bwUi.place(parent, nodes); return; }
  parent.innerHTML = "";
  for (const n of nodes) parent.appendChild(n);
}
// Give an element the focus, also one that is no Tab stop (a row, a heading).
function focusOn(n) {
  if (!n) return false;
  if (n.tabIndex < 0 && !n.hasAttribute("tabindex")) n.tabIndex = -1;
  n.focus({ preventScroll: true });
  return true;
}
// Redraw a list without losing the keyboard position in it. The focus goes back to the same item (its data-key), never
// to the one that took its place; when the item is gone, to what `lost` returns.
function keepFocus(box, draw, lost) {
  const act = document.activeElement;
  if (!act || act === document.body || !box.contains || !box.contains(act)) { draw(); return; }
  const inside = (r) => [r, ...r.querySelectorAll("button, input, select, textarea, a, summary, tr, li")];
  const item = act.closest("[data-key]"), key = item && box.contains(item) ? item.dataset.key : null;
  const at = inside(key == null ? box : item).indexOf(act), id = act.id;
  draw();
  if (box.contains(document.activeElement)) return;      // nothing was replaced
  const again = key == null ? null : [...box.querySelectorAll("[data-key]")].find((n) => n.dataset.key === key);
  if (key != null) { const n = again && (inside(again)[at] || again); if (n && !n.disabled ? focusOn(n) : focusOn(again)) return; }
  else if (id && box.querySelector("#" + id) ? focusOn(box.querySelector("#" + id)) : focusOn(inside(box)[at])) return;
  focusOn(lost ? lost() : null);
}
// A status line written by a script: kept as a function, so a language switch can say it again. Only while it still stands
// there: what was written over it, or cleared, is not undone.
const stateLines = {};
function stateLine(sel, say) { $(sel).textContent = say(); stateLines[sel] = { say, text: $(sel).textContent }; }
// A status poll that failed says nothing about the job: Cancel stays usable and the poll goes on. Two answers end it: 404
// (the engine does not know the job) and 401 (the engine was started again, and its jobs ended with it).
const POLL_RETRY_MS = 3000;
const jobOver = (status) => status === 404 || status === 401;
const jobGone = (status, d) => "⚠ " + ((status === 404 && agDetail(d)) || t("js.jobGone"));      // 401: the bar on top says why
const jobRetry = (d) => "⚠ " + (agDetail(d) ? agDetail(d) + " · " : "") + t("js.jobRetry");
// A number field as typed: digits, with `dec` also a decimal point or comma. null for anything else: "2h" or "5.000" is
// refused, never cut to the digits before the sign.
function numText(v, dec) {
  const s = String(v).trim();
  return (dec ? /^\d+([.,]\d+)?$/ : /^\d+$/).test(s) ? Number(s.replace(",", ".")) : null;
}
// A whole number that may be below zero.
function intText(v) { const s = String(v).trim(), n = numText(s.replace(/^-/, "")); return n != null && s[0] === "-" ? -n : n; }
function fieldName(n) {
  const l = n.closest && n.closest("label"), s = l && l.querySelector("span");
  return ((s && s.textContent) || n.getAttribute("aria-label") || n.placeholder || "").trim();
}
// The first of these fields (selectors or elements) that holds something else gets the focus, and what to say about it is
// returned (a function, for stateLine); null when all can be read. An empty field means its default. `neg`: also below zero.
function badNum(ids, dec, neg) {
  for (const id of ids) {
    const f = typeof id === "string" ? $(id) : id, v = String(f.value).trim();
    const broken = !!(f.validity && f.validity.badInput);      // a number field shows "2e" and gives "": not an empty one
    if (!broken && (v === "" || (neg ? intText(v) : numText(v, dec)) != null)) continue;
    f.focus();
    return () => "⚠ " + (fieldName(f) ? fieldName(f) + ": " : "") + t(dec ? "js.badDec" : "js.badInt", { v: broken ? "…" : vis(v) });
  }
  return null;
}
const sayBad = (bad, go) => say(bad().replace(/^⚠ /, ""), go);
// For a message that goes by itself: it takes only its own text away, never a newer one. `then` runs when it did.
const sayTurn = {};
function sayFor(sel, text, ms, then) {
  const n = sayTurn[sel] = (sayTurn[sel] || 0) + 1;
  $(sel).textContent = text;
  setTimeout(() => {
    if (sayTurn[sel] !== n || $(sel).textContent !== text) return;
    $(sel).textContent = "";
    if (then) then();
  }, ms);
}
// A text with a number in it; "<key>1" is the text for exactly one.
function many(k, n, shown) { return t(n === 1 ? k + "1" : k, { n: shown ?? n }); }
// Forms filled from the engine. formBase[name]: what the fields held when they were last filled or saved (selector -> text,
// or on/off for a checkbox); missing: nothing was read yet, so nothing may be saved from the form. Filling it again leaves
// the fields the user has changed; a changed list of hosts (`lists`) takes over what was added or removed elsewhere.
const formBase = {};
function fieldGet(sel, like) {
  if (sel === "#scope-headers") return JSON.stringify(scopeHeaderList());
  return typeof like === "boolean" ? $(sel).checked : $(sel).value;
}
function fieldSet(sel, v) {
  if (sel === "#scope-headers") renderScopeHeaders(JSON.parse(v));
  else if (typeof v === "boolean") $(sel).checked = v;
  else $(sel).value = v;
}
function formNow(name) { return Object.fromEntries(Object.entries(formBase[name]).map(([sel, v]) => [sel, fieldGet(sel, v)])); }
function formFill(name, next, lists) {
  const old = formBase[name], base = {}, words = (s) => s.split(/[\s,]+/).filter(Boolean);
  for (const [sel, v] of Object.entries(next)) {
    const now = fieldGet(sel, v);
    if (!old || now === old[sel]) {
      if (!old || now !== v) fieldSet(sel, v);
      base[sel] = fieldGet(sel, v);
      continue;
    }
    base[sel] = typeof v === "string" ? v.replace(/\r\n?/g, "\n") : v;
    if (!(lists || []).includes(sel)) continue;
    const was = words(old[sel]), is = words(v), typed = words(now);
    const kept = typed.filter((x) => is.includes(x) || !was.includes(x)), added = is.filter((x) => !was.includes(x) && !typed.includes(x));
    if (added.length || kept.length < typed.length) fieldSet(sel, [...kept, ...added].join("\n"));
  }
  formBase[name] = base;
}
// A note that a language switch says again, but only while it still stands there: other messages use the same line.
const stateNotes = {};
function noteLine(state, say) { $(state).textContent = say(); stateNotes[state] = { say, text: $(state).textContent }; }
function notesAgain() { for (const [state, n] of Object.entries(stateNotes)) if ($(state).textContent === n.text) noteLine(state, n.say); }
const unreadNote = () => "⚠ " + t("js.unread");
// Say in `state` that the form holds unsaved edits, or that its settings could not be read; take it back when neither is so.
function formNote(name, state) {
  const base = formBase[name];
  if (!base) noteLine(state, unreadNote);
  else if (JSON.stringify(base) !== JSON.stringify(formNow(name))) noteLine(state, () => t("js.unsaved"));
  else if (stateNotes[state] && $(state).textContent === stateNotes[state].text) $(state).textContent = "";
}
// The line that names what is open; "off": nothing is, and the line says what to do.
function headLine(sel, text, off) { $(sel).textContent = text; $(sel).classList.toggle("off", !!off); }
// The selected row: a colour, and the same said to a screen reader.
function markRow(r, on) {
  if (on) { r.classList.add("sel"); r.setAttribute("aria-current", "true"); }
  else { r.classList.remove("sel"); if (r.getAttribute("aria-current")) r.removeAttribute("aria-current"); }
}
// A table without results says why. The text it has before the first run is ui.js's (NO_ROWS), this is for a reason of its own.
function noRows(sel, cols, key) {
  $(sel).innerHTML = "";
  $(sel).appendChild(el("tr", { class: "none", "data-why": key }, el("td", { colspan: String(cols), class: "empty", text: t(key) })));
}
// Why a job has no row: it still runs, broke off, was cancelled before its end, or found nothing.
const noneWhy = (state) => ({ running: "tg.looking", error: "az.failed", cancelled: "js.cancelledNone" })[state] || "is.none";
// Characters of the target that cannot be seen or that turn the reading direction are written out (\u202e) where a value
// stands on one line of the page: they could make it read as another address. Copied and sent text is never changed.
const UNSEEN = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g;
// Combining marks after the fourth on one character, too: a stack of them is drawn over the lines above (approvalview.MAX_MARKS).
const STACKED = /([\p{Mn}\p{Me}]{4})([\p{Mn}\p{Me}]+)/gu;
const hexed = (c) => { const n = c.codePointAt(0).toString(16); return n.length > 4 ? "\\U" + n.padStart(8, "0") : "\\u" + n.padStart(4, "0"); };
function vis(s) { return String(s ?? "").replace(UNSEEN, hexed).replace(STACKED, (m, a, b) => a + [...b].map(hexed).join("")); }
// The same for a text of several lines: its line ends and tabs stay.
function visText(s) { return String(s ?? "").replace(/\r\n/g, "\n").split(/([\n\t])/).map((x) => (x === "\n" || x === "\t" ? x : vis(x))).join(""); }

// Every request of the page passes here: a server that cannot be reached, and a session that ended (the API token is new
// at every start), are said once. The page is not reloaded by itself: what the user typed would be lost.
(() => {
  const origFetch = window.fetch.bind(window);
  let failed = 0, ended = false;
  window.fetch = async (...args) => {
    let res;
    try { res = await origFetch(...args); }
    catch (e) {
      if (!(e && e.name === "AbortError") && ++failed === 2 && window.bwUi) window.bwUi.serverState("down");
      throw e;
    }
    if (failed) { failed = 0; if (window.bwUi) window.bwUi.serverState(""); }
    if (res.status === 401 && !ended && window.bwUi) { ended = true; window.bwUi.serverState("ended"); }
    else if (ended && res.ok) { ended = false; window.bwUi.serverState("back"); }      // signed in again in another tab
    return res;
  };
})();
const body = $("#flows-body");
let selectedId = null;
let current = null; // detail of the selected flow
// The project this window shows: the engine's id for it (null: not known yet), and a count that tells an answer asked for
// before a change from one after it.
const project = { id: null, gen: 0 };

// ---- History ----------------------------------------------------------
const HIST_LIMIT = 300;
let flowSeq = 0, flowBusy = false, flowErr = "";      // flowErr: the list that could not be read (said once)
async function loadFlows() {
  const q = $("#search").value.trim();
  const url = `/api/flows?limit=${HIST_LIMIT}` + (q ? "&q=" + encodeURIComponent(q) : "") + histFilterQuery();
  const n = ++flowSeq, { gen } = project;
  flowBusy = true;
  let res, data;
  try {
    res = await fetch(url);
    data = await res.json().catch(() => ({}));
  } finally { if (n === flowSeq) flowBusy = false; }
  if (n !== flowSeq || gen !== project.gen) return;      // a newer search was started, or the project changed, meanwhile
  if (!res.ok) {
    if (res.status !== 401 && flowErr !== url) say(t("js.listFailed") + (agDetail(data) || t("ag.error", { n: res.status })));
    flowErr = url;
    return;
  }
  flowErr = "";
  if (!projectSame(data.project)) return;      // the rows of the project that was open before
  renderFlows(data.flows || []);
  $("#flows-store").textContent = storageText(data.storage);
  $("#flows-store").hidden = !data.storage;
  $("#flows-cap").hidden = (data.flows || []).length < HIST_LIMIT;   // older rows exist but are not listed
}

// What the engine says about an answer that is not in History: another project was opened, or the database took no write.
const notStoredTail = (d) => d.project_changed ? " — " + t("js.notStored")
  : d.not_stored ? " — " + t("js.notWritten", { why: d.not_stored }) : "";

// The disk is nearly full, or the proxy could not store something: History would only stop growing.
function storageText(s) {
  if (!s) return "";
  const out = [];
  if (s.lost) out.push(t("hist.lost", { n: s.lost.count, from: fmtTime(s.lost.since), to: fmtTime(s.lost.until), why: s.lost.error }));
  if (s.free != null) out.push(t("hist.lowDisk", { size: fmtSize(s.free) }));
  return "⚠ " + out.join(" ");
}

function fmtTime(ts) {
  return new Date(ts * 1000).toLocaleTimeString(getLang() === "en" ? "en-GB" : "tr-TR");
}
function fmtDateTime(ts) {
  return new Date(ts * 1000).toLocaleString(getLang() === "en" ? "en-GB" : "tr-TR");
}
function statusClass(code) {
  if (!code) return "s-err";
  return "s-" + String(code)[0];
}

// The highlight colours the engine accepts. A project file can hold anything else: such a value gets no class.
const HIGHLIGHTS = ["red", "orange", "yellow", "green", "blue", "purple"];
let bwLastFlowId = null;   // newest id already shown: newer rows get the detection sweep
let flowRows = new Map();  // id -> { sig, tr }: an unchanged row keeps its element between refreshes
function flowRow(f) {
  const tr = document.createElement("tr");
  const blocked = f.source === "blocked";
  const status = blocked ? "BLOCKED" : (f.error ? "ERR" : (f.status_code ?? "—"));
  const statusCls = blocked ? "s-blocked" : (f.error ? "s-err" : statusClass(f.status_code));
  const srcCls = blocked ? "src-blocked" : (f.source === "repeater" ? "src-repeater" : "");
  tr.innerHTML = `
      <td class="num">${escapeHtml(f.id)}</td>
      <td>${escapeHtml(fmtTime(f.created_at))}</td>
      <td class="${srcCls}">${escapeHtml(f.source)}</td>
      <td class="m-${escapeHtml(f.method)}">${escapeHtml(vis(f.method))}</td>
      <td title="${escapeHtml(vis(f.host))}">${escapeHtml(vis(f.host))}</td>
      <td title="${escapeHtml(vis(f.note ? f.note + " — " + f.path : f.path))}">${escapeHtml(vis(f.path))}${f.note ? '<span class="note-mark">✎</span>' : ""}</td>
      <td class="${statusCls}" title="${blocked ? escapeHtml(t("his.blocked")) : ""}">${escapeHtml(status)}</td>
      <td class="num">${escapeHtml(f.resp_size ?? "—")}</td>
      <td class="num">${f.duration_ms != null ? Math.round(f.duration_ms) : "—"}</td>`;
  tr.dataset.key = "flow:" + f.id;
  tr.setAttribute("aria-label", `${vis(f.method)} ${vis(f.host + f.path)}, ${status}`);
  tr.onclick = () => selectFlow(f.id);
  return tr;
}
function renderFlows(flows) {
  const top = flows.reduce((m, f) => Math.max(m, f.id), 0);
  const rows = new Map();
  for (const f of flows) {
    const sig = getLang() + JSON.stringify(f);
    let r = flowRows.get(f.id);
    if (!r || r.sig !== sig) r = { sig, tr: flowRow(f) };
    const cls = [];
    if (bwLastFlowId != null && f.id > bwLastFlowId) cls.push("bw-new");
    if (f.id === selectedId) cls.push("sel");
    if (f.source === "blocked") cls.push("blocked");
    if (HIGHLIGHTS.includes(f.highlight)) cls.push("hl-" + f.highlight);
    if (r.tr.className !== cls.join(" ")) { r.tr.className = cls.join(" "); markRow(r.tr, f.id === selectedId); }
    rows.set(f.id, r);
  }
  flowRows = rows;
  keepFocus(body, () => placeRows(body, [...rows.values()].map((r) => r.tr)), () => (rows.get(selectedId) || {}).tr || body.lastElementChild);
  if (top > (bwLastFlowId || 0)) bwLastFlowId = top;
  else if (bwLastFlowId == null) bwLastFlowId = top;
  if (window.bwUi) window.bwUi.flows(flows);
}

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// ---- Detail ------------------------------------------------------------
// Empty the detail panel; `current` must not keep a flow that is no longer shown (or exists).
function clearDetail(msg) {
  current = null;
  $("#ann-hl").value = "";
  $("#ann-note").value = "";
  $("#req-view").textContent = msg || "";
  $("#resp-view").textContent = "";
  renderInspector(null);
  if (window.bwUi) window.bwUi.flowShown(null);
}

// An answer that arrives after another flow was selected (or History / the project changed) is dropped:
// the screen and `current` always belong to `selectedId`.
async function selectFlow(id) {
  selectedId = id;
  const res = await fetch("/api/flows/" + id).catch(() => null);
  if (selectedId !== id) return;
  if (!res || !res.ok) {
    clearDetail(res ? t("js.flowGone", { id }) : t("js.down"));
    for (const tr of body.querySelectorAll("tr")) markRow(tr, false);
    return;
  }
  const flow = await res.json();
  if (selectedId !== id) return;
  current = flow;
  $("#ann-hl").value = flow.highlight || "";      // here, not in renderDetail: a language switch draws the detail again
  $("#ann-note").value = flow.note || "";
  renderDetail(current);
  for (const [k, r] of flowRows) markRow(r.tr, k === id);
  renderInspector(current);
  if (window.bwUi) window.bwUi.flowPicked();
}

function headersToText(headers) {
  return headers.map(([k, v]) => `${k}: ${v}`).join("\n");
}

function bodyToText(b) {
  if (!b || b.size === 0) return "";
  if (b.text != null) return b.text;
  return t("js.binaryData", { size: b.size }) + "\n" + (b.base64 || "");
}

function renderDetail(f) {
  if (window.bwUi) window.bwUi.flowShown(f);
  const reqLine = `${f.method} ${f.path} ${f.http_version || "HTTP/1.1"}`;
  $("#req-view").textContent =
    reqLine + "\n" + headersToText(f.req_headers) + "\n\n" + bodyToText(f.req_body);

  if (f.error && f.status_code == null) {
    $("#resp-view").textContent = t("js.errPrefix") + f.error;
  } else {
    const statusLine = `${f.http_version || "HTTP/1.1"} ${f.status_code ?? ""} ${f.reason ?? ""}`;
    $("#resp-view").textContent = (f.error ? "# " + f.error + "\n\n" : "") +
      statusLine + "\n" + headersToText(f.resp_headers) + "\n\n" + bodyToText(f.resp_body);
  }
}

// Global cookie-jar tool list (Session settings): the default of every per-request jar checkbox.
const jarGlobal = { repeater: false, intruder: false, race: false };
function jarGlobalSet(tools) {
  for (const k of Object.keys(jarGlobal)) jarGlobal[k] = (tools || []).includes(k);
  // untouched checkboxes follow the global setting
  if (!$("#intr-jar").dataset.touched) $("#intr-jar").checked = jarGlobal.intruder;
  if (!$("#race-jar").dataset.touched) $("#race-jar").checked = jarGlobal.race;
  const a = repActive();
  if (a && typeof a.useJar !== "boolean") $("#rep-jar").checked = jarGlobal.repeater;
}
fetch("/api/session").then((r) => (r.ok ? r.json() : null)).then((d) => { if (d) jarGlobalSet(d.cookie_jar.tools); }).catch(() => {});

// ---- Repeater (tabbed) -------------------------------------------------
// project, rev: what the stored tabs were read with; base: key -> content of each tab as last read or saved (repMerge);
// loaded: they were read, so they may be written; loads: counts the reads, an older one is dropped.
const rep = { tabs: [], activeId: null, seq: 0, switching: false, project: null, rev: 0, base: new Map(), loaded: false, loads: 0,
              retry: null, saving: false, again: false, sending: null };

// Tabs are kept in the DB, and so in .bwproj project files (like Burp);
// saved shortly after any change.
// The stored copy keeps at most this many characters of each tab's response / sent request
// (the tab in memory keeps all of it); 16 tabs of large responses went over the engine's limit
// and every later change was lost without a word.
const REP_PERSIST_BODY_MAX = 256 * 1024;
function repPersistCopy(tab) {
  const c = { ...tab };
  for (const k of ["resp", "sent"]) {
    if (typeof c[k] === "string" && c[k].length > REP_PERSIST_BODY_MAX)
      // (not half of an emoji: the engine cannot store it)
      c[k] = c[k].slice(0, REP_PERSIST_BODY_MAX).replace(/[\ud800-\udbff]$/, "") + "\n" + t("js.repTruncated", { n: c[k].length });
  }
  return c;
}
const repPersist = debounce(repSave, 500);
async function repSave() {
  if (rep.saving) { rep.again = true; return; }      // one at a time: the next needs the revision this one gets
  // while switching the tabs belong to the project being closed; tabs never read must not be replaced
  if (rep.switching || !rep.loaded) return;
  rep.saving = true;
  let msg = "";
  do {
    rep.again = false;
    try { msg = await repSaveNow(); } catch (e) { msg = () => "⚠ " + t("js.repSaveFail") + " " + (e && e.message ? e.message : ""); }
  } while (rep.again && !rep.switching && rep.loaded);
  rep.saving = false;
  if (rep.loaded) stateLine("#rep-save-state", msg || (() => ""));
}
// Returns the message to show (for stateLine), "" when all is well. The engine refuses (409) tabs of another project, and a list another
// window has saved since: that one is merged and saved again.
async function repSaveNow() {
  for (let n = 0; n < 5; n++) {
    repSaveActive();
    const { loads } = rep, base = repContents(rep.tabs);
    const res = await fetch("/api/repeater/tabs", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tabs: rep.tabs.map(repPersistCopy), active_id: rep.activeId, seq: rep.seq, project: rep.project, rev: rep.rev }),
    });
    const data = await res.json().catch(() => ({}));
    if (loads !== rep.loads) return "";      // other tabs were loaded meanwhile
    if (res.ok) { rep.rev = data.rev ?? rep.rev; rep.base = base; return ""; }
    if (res.status !== 409) return () => "⚠ " + t("js.repSaveFail") + " " + (data.detail || "HTTP " + res.status);
    const st = await repRead();
    if (loads !== rep.loads || rep.switching) return "";
    if (!st) return () => "⚠ " + t("js.repSaveFail") + " " + (data.detail || "HTTP " + res.status);
    if (st.project !== rep.project) { projectElsewhere(st.project); return ""; }
    repMerge(st);
  }
  return () => "⚠ " + t("js.repSaveFail") + " " + t("js.repSaveBusy");
}

// What a tab holds, to tell whether it changed. Not its number, nor a name the page gave it: each window has its own.
function repContent(tab) {
  const s = (v) => String(v || "").replace(/\r\n?/g, "\n"), long = (v) => s(String(v || "").slice(0, REP_PERSIST_BODY_MAX - 2));
  return JSON.stringify([tab.auto ? "" : s(tab.name), s(tab.target), s(tab.raw), !!tab.verify, !!tab.follow, !!tab.http2, tab.updateCl !== false,
    typeof tab.useJar === "boolean" ? tab.useJar : null, long(tab.resp), long(tab.sent)]);
}
function repContents(tabs) { return new Map(tabs.map((x) => [x.key, repContent(x)])); }
function repBlank(tab) { return !!tab.auto && !tab.target && !tab.raw && !tab.resp && !tab.sent; }
// The number of a tab is counted by each window, so it does not tell which tab of another window it is: the key does.
function repKey() { return [0, 0].map(() => Math.random().toString(36).slice(2)).join("-"); }

// The stored tabs, or null when they could not be read.
async function repRead() {
  try {
    const r = await fetch("/api/repeater/tabs");
    if (!r.ok) return null;
    const st = await r.json(), seen = new Set();
    st.tabs = (Array.isArray(st.tabs) ? st.tabs : []).filter((x) => x && Number.isInteger(x.id));
    for (const x of st.tabs) {
      if (typeof x.key !== "string" || seen.has(x.key)) x.key = "id" + x.id;      // stored by an older version
      seen.add(x.key);
    }
    return st;
  } catch { return null; }
}

// Another window saved the list since this one read it. Nobody's work is dropped: a tab changed on one side only is taken
// from there, one changed on both sides is kept twice.
function repMerge(st) {
  repSaveActive();
  const { base } = rep, stored = new Map(st.tabs.map((x) => [x.key, x])), now = repContents(st.tabs), was = rep.activeId;
  const add = (x, key) => rep.tabs.push({ ...x, id: ++rep.seq, key });
  let shown = false;
  for (const tab of [...rep.tabs]) {
    const mine = repContent(tab) !== base.get(tab.key), other = stored.get(tab.key);
    stored.delete(tab.key);
    if (!other) {                 // closed there; or new here, or an answer is on its way to it
      if (!mine && tab !== rep.sending) rep.tabs.splice(rep.tabs.indexOf(tab), 1);
    } else if (now.get(tab.key) !== base.get(tab.key) && now.get(tab.key) !== repContent(tab)) {
      if (mine) { if (!repBlank(other)) add(other, repKey()); continue; }
      Object.assign(tab, other, { id: tab.id });      // the same object: an answer may be on its way to it
      shown = shown || tab.id === was;
    }
  }
  for (const [key, x] of stored) {      // new there; or closed here, and then only what was changed there comes back
    if (now.get(key) !== base.get(key) && !repBlank(x)) add(x, key);
  }
  rep.base = now; rep.rev = st.rev;
  if (!rep.tabs.length) { repNewTab(null); return; }
  if (!repActive()) { rep.activeId = rep.tabs[0].id; shown = true; }
  if (shown) repFieldsToDom(repActive());
  renderRepTabs();
}

async function repLoadTabs() {
  const load = ++rep.loads;
  clearTimeout(rep.retry);
  rep.loaded = false;
  const st = await repRead();
  if (load !== rep.loads) return;
  rep.tabs = []; rep.activeId = null; rep.seq = 0;
  if (st) { repShowStored(st); return; }
  // Not "no tabs": nothing is saved until they were read, or one empty tab would replace them all.
  repNewTab(null);
  stateLine("#rep-save-state", () => "⚠ " + t("js.repLoadFail"));
  rep.retry = setTimeout(() => repReadAgain(load), 2000);
}
async function repReadAgain(load) {
  const st = await repRead();
  if (load !== rep.loads) return;
  if (st) repShowStored(st);
  else rep.retry = setTimeout(() => repReadAgain(load), 2000);
}
// The stored tabs, and after them what was written here before they could be read.
function repShowStored(st) {
  repSaveActive();
  const own = rep.tabs.filter((x) => !repBlank(x)), shown = own.includes(repActive()) ? repActive() : null;
  Object.assign(rep, { project: st.project, rev: st.rev, base: repContents(st.tabs), loaded: true, tabs: st.tabs, activeId: null });
  $("#rep-save-state").textContent = "";
  rep.seq = Math.max(st.seq || 0, 0, ...st.tabs.map((x) => x.id));
  for (const x of own) { x.id = ++rep.seq; rep.tabs.push(x); }
  if (!rep.tabs.length) { repNewTab(null); return; }
  rep.activeId = shown ? shown.id : rep.tabs.some((x) => x.id === st.active_id) ? st.active_id : rep.tabs[0].id;
  repFieldsToDom(repActive());
  renderRepTabs();
}

function repFieldsFromDom() {
  return {
    target: $("#rep-target").value,
    raw: $("#rep-raw").value,
    verify: $("#rep-verify").checked,
    follow: $("#rep-follow").checked,
    http2: $("#rep-h2").checked,
    updateCl: $("#rep-updcl").checked,
    resp: $("#rep-resp").textContent,
    sent: $("#rep-sent").textContent,
  };
}

function repFieldsToDom(t) {
  $("#rep-target").value = t.target || "";
  $("#rep-raw").value = t.raw || "";
  $("#rep-verify").checked = !!t.verify;
  $("#rep-follow").checked = !!t.follow;
  $("#rep-h2").checked = !!t.http2;
  $("#rep-updcl").checked = t.updateCl !== false;
  // useJar unset = the tab never chose: follow the global cookie-jar setting
  $("#rep-jar").checked = typeof t.useJar === "boolean" ? t.useJar : jarGlobal.repeater;
  $("#rep-resp").textContent = t.resp || "";
  $("#rep-sent").textContent = t.sent || "";
  if (window.bwUi) window.bwUi.repShown(t);
}

// Split an absolute URL into origin ("https://host:port") and the request-target
// exactly as written — no URL() parsing, which would collapse "../" and re-encode.
function repSplitUrl(url) {
  const m = /^([a-z][a-z0-9+.-]*:\/\/[^\/?#]*)(.*)$/i.exec(url || "");
  if (!m) return { origin: "", path: url || "/" };
  let path = m[2] || "/";
  if (path[0] === "?" || path[0] === "#") path = "/" + path;
  return { origin: m[1], path };
}

// Build a Burp-style raw request (request line, headers, blank line, body).
// A Host header is added from the URL when the headers have none.
function repRawRequest(method, url, headersText, body) {
  const { origin, path } = repSplitUrl(url);
  const lines = (headersText || "").split("\n").filter((l) => l.trim());
  if (!lines.some((l) => /^host\s*:/i.test(l)) && origin) {
    lines.unshift("Host: " + origin.replace(/^[a-z]+:\/\//i, ""));
  }
  return `${method || "GET"} ${path} HTTP/1.1\n${lines.join("\n")}\n\n${body || ""}`;
}

function repActive() { return rep.tabs.find((t) => t.id === rep.activeId) || null; }

function repSaveActive() {
  const a = repActive();
  if (a) Object.assign(a, repFieldsFromDom());
}

function repSwitch(id) {
  repSaveActive();
  rep.activeId = id;
  const t = repActive();
  if (t) repFieldsToDom(t);
  renderRepTabs();
}

function repNewTab(init, name) {
  repSaveActive();
  const id = ++rep.seq;
  const tab = Object.assign(
    { id, key: repKey(), name: name || t("js.tabName", { id }), auto: !(name || (init && init.name)), target: "", raw: "", verify: false, follow: false, http2: false, resp: "", sent: "" },
    init || {},
  );
  rep.tabs.push(tab);
  rep.activeId = id;
  repFieldsToDom(tab);
  renderRepTabs();
  return tab;
}

function repCloseTab(id) {
  const i = rep.tabs.findIndex((t) => t.id === id);
  if (i === -1) return;
  const wasActive = rep.activeId === id;
  rep.tabs.splice(i, 1);
  if (rep.tabs.length === 0) { repNewTab(null); return; }
  if (wasActive) {
    const next = rep.tabs[Math.max(0, i - 1)];
    rep.activeId = next.id;
    repFieldsToDom(next);
  }
  renderRepTabs();
}

function repRename(id) {
  const t2 = rep.tabs.find((x) => x.id === id);
  if (!t2) return;
  const name = prompt(t("js.tabRenamePrompt"), t2.name);
  if (name != null && name.trim()) { t2.name = name.trim(); t2.auto = false; renderRepTabs(); }
}

function renderRepTabs() {
  const bar = $("#rep-tabs");
  keepFocus(bar, () => repDrawTabs(bar), () => bar.querySelector(".active .rt"));
  if (window.bwUi) window.bwUi.repTabs();
  repPersist();
}
function repDrawTabs(bar) {
  bar.innerHTML = "";
  for (const tab of rep.tabs) {
    // Auto-named (not user-renamed) tabs should update when the language changes.
    if (tab.auto) tab.name = t("js.tabName", { id: tab.id });
    const el = document.createElement("div");
    el.className = "rep-tab" + (tab.id === rep.activeId ? " active" : "");
    el.title = t("js.tabDblRename");
    const label = document.createElement("button");
    label.className = "rt"; label.textContent = tab.name;
    label.setAttribute("aria-pressed", String(tab.id === rep.activeId));
    label.dataset.key = "tab:" + tab.id;
    label.title = tab.name + " · " + t("js.tabTip");
    label.onclick = () => repSwitch(tab.id);
    label.onkeydown = (e) => { if (e.key === "F2") { e.preventDefault(); repRename(tab.id); } };
    el.ondblclick = () => repRename(tab.id);
    const x = document.createElement("button");
    x.className = "x"; x.textContent = "×"; x.title = t("js.close"); x.setAttribute("aria-label", t("js.close") + " " + tab.name);
    x.dataset.key = "x:" + tab.id;
    x.onclick = (e) => { e.stopPropagation(); repCloseTab(tab.id); };
    el.appendChild(label); el.appendChild(x);
    bar.appendChild(el);
  }
  const add = document.createElement("button");
  add.className = "rep-tab-add"; add.textContent = "+"; add.title = t("js.newTab"); add.setAttribute("aria-label", t("js.newTab"));
  add.dataset.key = "add";
  add.onclick = () => repNewTab(null);
  bar.appendChild(add);
}

// Binary request bodies in the text editor: readable runs stay text, binary runs
// become {{hex:...}} markers that the server turns back into bytes when sending.
// A textarea turns CRLF into LF. The server repairs that in a multipart body only, so in any other body a CRLF
// is a marker (in text: bodyForEditor), and so is a line break at the very end of a binary one.
// `verbatim`: a request sent byte for byte, where every line break of the editor becomes CRLF: only a lone CR or LF is a marker.
function bytesToEditorText(bytes, multipart, verbatim) {
  const printable = (i) => {
    const b = bytes[i];
    if (b === 0x0d) return (multipart || verbatim) && bytes[i + 1] === 0x0a;
    if (b === 0x0a && verbatim) return bytes[i - 1] === 0x0d;
    if (b === 0x0a) return multipart || (bytes[i - 1] !== 0x0d && i < bytes.length - 1);
    return (b >= 0x20 && b < 0x7f) || b === 0x09;
  };
  const segs = [];               // [isText, start, end]
  for (let i = 0; i < bytes.length; i++) {
    const tx = printable(i);
    const last = segs[segs.length - 1];
    if (last && last[0] === tx) last[2] = i + 1; else segs.push([tx, i, i + 1]);
  }
  // Short readable islands inside binary data are part of the data.
  for (let k = 1; k < segs.length - 1; k++) {
    if (segs[k][0] && segs[k][2] - segs[k][1] < 8 && !segs[k - 1][0] && !segs[k + 1][0]) segs[k][0] = false;
  }
  let out = "", hex = "";
  for (const [tx, a, b] of segs) {
    if (tx) {
      if (hex) { out += "{{hex:" + hex + "}}"; hex = ""; }
      // in chunks: a long run spread into one call is more arguments than the engine takes
      for (let i = a; i < b; i += 0x8000) out += String.fromCharCode(...bytes.subarray(i, Math.min(b, i + 0x8000)));
    } else {
      for (let i = a; i < b; i++) hex += bytes[i].toString(16).padStart(2, "0");
    }
  }
  if (hex) out += "{{hex:" + hex + "}}";
  return out;
}

function bodyForEditor(b, headers, verbatim) {
  if (!b || b.size === 0) return "";
  const type = (headers || []).find(([k]) => k.toLowerCase() === "content-type");
  const multipart = !!type && /multipart\//i.test(type[1]);
  // A whole CRLF is one marker: a CR marker before a real line break would become CR CR LF in a byte-for-byte send.
  if (b.text != null && verbatim) return b.text.replace(/\r\n|\r|\n/g, (m) => ({ "\r": "{{hex:0d}}", "\n": "{{hex:0a}}" }[m] || m));
  if (b.text != null) return b.text.replace(multipart ? /\r(?!\n)/g : /\r\n?/g, (m) => (m === "\r" ? "{{hex:0d}}" : "{{hex:0d0a}}"));
  if (!b.base64) return "";
  return bytesToEditorText(Uint8Array.from(atob(b.base64), (c) => c.charCodeAt(0)), multipart, verbatim);
}

// The proxy stores a chunked request body decoded: its Transfer-Encoding no longer fits (Content-Length is computed).
// Proxy-Authorization is a password of a proxy on the way, not for the target (an older version stored the upstream's).
// A request of the Repeater (a proof's replay too) is stored as it was written, a chunked body included, and keeps the header.
function editorHeaders(f) {
  return ["repeater", "proof"].includes(f.source) ? f.req_headers : f.req_headers.filter(([k]) => !["transfer-encoding", "proxy-authorization"].includes(k.trim().toLowerCase()));
}

// Initial fields for a new tab from a History/flow record.
function repInitFromFlow(f) {
  let name = t("js.requestWord");
  try { name = f.method + " " + new URL(f.url).pathname.slice(0, 18); } catch { name = f.method + " " + (f.path || "").slice(0, 18); }
  // An agent's raw send: its body is all the bytes, request line and headers included.
  if (f.source === "raw") return { name, target: flowTargetUrl(f), raw: bodyForEditor(f.req_body, [], true), http2: false };
  const headers = editorHeaders(f);
  // With this header Repeater sends byte for byte (rawrequest.raw_reasons). Intruder and Race never do.
  const verbatim = headers.some(([k]) => k.toLowerCase() === "transfer-encoding");
  return {
    name,
    // The server that was contacted; the URL carries the name of the Host header, which stays in the text ("OPTIONS *" is
    // stored with the URL "*": it names no origin).
    target: f.host && f.port ? flowTargetUrl(f) : repSplitUrl(f.url).origin,
    raw: repRawRequest(f.method, f.url, headersToText(headers), bodyForEditor(f.req_body, f.req_headers, verbatim)),
    http2: /^HTTP\/2/i.test(f.http_version || ""),
  };
}

async function sendRepeater() {
  const btn = $("#rep-send");
  btn.disabled = true;
  btn.textContent = t("js.sending");
  // The answer belongs to the tab that sent it, even if another tab is open when it arrives.
  repSaveActive();
  // Compared as an object too: tab ids start again in every project.
  const tabId = rep.activeId;
  const from = rep.sending = repActive();
  let resp = null, sent = null, meta = null;
  try {
    const payload = {
      target: $("#rep-target").value.trim() || null,
      raw: $("#rep-raw").value,
      verify_tls: $("#rep-verify").checked,
      follow_redirects: $("#rep-follow").checked,
      http2: $("#rep-h2").checked,
      update_content_length: $("#rep-updcl").checked,
      use_jar: $("#rep-jar").checked,
    };
    const res = await fetch("/api/repeater/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const f = await res.json().catch(() => ({ detail: "HTTP " + res.status }));
    if (!res.ok) {
      resp = t("js.requestFailed") + (agDetail(f) || JSON.stringify(f));
      sent = "";                 // nothing was sent: the box must not keep the request before
      return;
    }
    sent = f.sent_raw || "";
    const failed = f.error && f.status_code == null;     // else: part of the response came, session_notes says why
    if (!failed) meta = { status: f.status_code, reason: f.reason || "", ms: f.duration_ms, size: f.resp_body ? f.resp_body.size : null };
    if (failed) {
      resp = t("js.errPrefix") + f.error;
    } else {
      const statusLine = `${f.http_version || "HTTP/1.1"} ${f.status_code ?? ""} ${f.reason ?? ""}`;
      const notes = (f.session_notes || []).map((n) => "# " + n).join("\n");
      resp = (notes ? notes + "\n\n" : "") +
        statusLine + "\n" + headersToText(f.resp_headers) + "\n\n" + bodyToText(f.resp_body);
    }
    if (notStoredTail(f)) resp = "# " + notStoredTail(f).slice(3) + "\n" + resp;
    loadFlows();
  } catch (e) {
    resp = t("js.requestFailed") + (e && e.message ? e.message : String(e));
    sent = sent || "";
  } finally {
    rep.sending = null;
    const tab = rep.tabs.find((x) => x.id === tabId);
    if (tab && tab === from && resp != null) {
      tab.resp = resp;
      if (sent != null) tab.sent = sent;
      tab.meta = meta;
      if (rep.activeId === tabId) {
        $("#rep-resp").textContent = resp;
        if (sent != null) $("#rep-sent").textContent = sent;
        if (window.bwUi) window.bwUi.repShown(tab);
      }
      repPersist();
    }
    btn.disabled = false;
    btn.textContent = t("rep.send");
  }
}

$("#req-to-repeater").onclick = () => {
  if (!current) { say(t("js.selectFlowFirst")); return; }
  repNewTab(repInitFromFlow(current));
  const t2 = document.querySelector('.tab[data-pane="repeater"]');
  if (t2) t2.click();
};

// ---- Tabs & events -----------------------------------------------------
// "req", "resp" and "inspector" are views inside the History screen; every other name is a screen of its own.
const SUB_PANES = { req: "history", resp: "history", inspector: "history" };
function showPane(name) {
  const main = SUB_PANES[name] || name;
  const mark = (n, on) => { if (on) n.classList.add("active"); else n.classList.remove("active"); };
  for (const tab of document.querySelectorAll(".tab")) {
    const p = tab.dataset.pane, sub = !!SUB_PANES[p];
    if (sub && main === name) continue;                       // the menu leaves History's own view as it was
    const on = p === name || p === main;
    mark(tab, on);
    if (sub) tab.setAttribute("aria-pressed", String(on));
    else tab.setAttribute("aria-current", on ? "page" : "false");
  }
  for (const pane of document.querySelectorAll(".pane")) {
    const p = pane.id.slice(5);
    if (!SUB_PANES[p]) mark(pane, p === main);
    else if (main !== name) mark(pane, p === name || (name === "req" && p === "resp"));   // request and response side by side
  }
  if (window.bwUi) window.bwUi.paneShown(main, name);
}
for (const tab of document.querySelectorAll(".tab")) {
  tab.onclick = () => {
    showPane(tab.dataset.pane);
    if (tab.dataset.pane === "websocket") { wsLoadFlows(); startWsPolling(); }
    else stopWsPolling();
    if (tab.dataset.pane === "scope") loadScope();
    if (tab.dataset.pane === "oast") oastShow();      // another window may have started or ended the session
    if (tab.dataset.pane === "agent") agLoad();
    if (tab.dataset.pane === "report") rpHosts();
  };
}

$("#refresh").onclick = loadFlows;
$("#search").oninput = debounce(loadFlows, 250);
$("#rep-send").onclick = sendRepeater;
$("#clear").onclick = async () => {
  if (!confirm(t("js.confirmClear"))) return;
  const res = await fetch("/api/flows", { method: "DELETE" }).catch(() => null);
  if (!res || !res.ok) {
    say(t("js.clearFailed") + (res ? agDetail(await res.json().catch(() => ({}))) || t("ag.error", { n: res.status }) : t("js.down")));
    return;
  }
  selectedId = null;
  clearDetail("");
  loadFlows();
};

$("#open-browser").onclick = async () => {
  const btn = $("#open-browser");
  btn.disabled = true;
  btn.textContent = t("js.opening");
  try {
    const res = await fetch("/api/browser/open", { method: "POST" });
    const data = await res.json();
    if (!res.ok) {
      say(data.detail || t("js.browserFailed"));
      return;
    }
    if (window.bwUi) window.bwUi.browserOpened();
    const name = (data.browser || "").split("/").pop();
    const cert = data.cert_method === "spki"
      ? t("js.browserCertNss")
      : t("js.browserCertIgnore");
    say(t("js.browserOpened", { name, cert }));
  } catch (e) {
    say(t("js.browserFailedPrefix") + e);
  } finally {
    btn.disabled = false;
    btn.textContent = t("topbar.openBrowser");
  }
};

function debounce(fn, ms) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

// ---- Inspector ---------------------------------------------------------
function findHeader(headers, name) {
  const low = name.toLowerCase();
  return headers.filter(([k]) => k.toLowerCase() === low).map(([, v]) => v);
}

function kvRows(tbodySel, pairs) {
  const tbody = document.querySelector(tbodySel + " tbody");
  tbody.innerHTML = "";
  if (!pairs.length) {
    tbody.innerHTML = `<tr><td class="empty" colspan="2">—</td></tr>`;
    return;
  }
  for (const [k, v] of pairs) {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td class="k">${escapeHtml(vis(k))}</td><td>${escapeHtml(vis(v))}</td>`;
    tbody.appendChild(tr);
  }
}

function parseQuery(url) {
  try {
    const u = new URL(url);
    return [...u.searchParams.entries()];
  } catch { return []; }
}

function parseCookies(headers) {
  const out = [];
  for (const raw of findHeader(headers, "cookie")) {
    for (const part of raw.split(";")) {
      const t = part.trim();
      if (!t) continue;
      const idx = t.indexOf("=");
      if (idx === -1) out.push([t, ""]);
      else out.push([t.slice(0, idx).trim(), t.slice(idx + 1).trim()]);
    }
  }
  return out;
}

function renderInspector(f) {
  const empty = $("#insp-empty"), content = $("#insp-content");
  if (!f) { empty.hidden = false; content.hidden = true; return; }
  empty.hidden = true; content.hidden = false;
  $("#insp-line").textContent = vis(`${f.method} ${f.url}`);
  kvRows("#insp-query", parseQuery(f.url));
  kvRows("#insp-cookies", parseCookies(f.req_headers));
  kvRows("#insp-headers", f.req_headers);
}

// ---- Decoder -----------------------------------------------------------
let decPipeline = [];

function renderPipeline(steps) {
  const ol = $("#dec-pipeline");
  ol.innerHTML = "";
  decPipeline.forEach((op, i) => {
    const step = steps && steps[i];
    const li = document.createElement("li");
    const out = step ? (step.error ? step.error : step.output) : "";
    li.innerHTML = `
      <span class="idx">${i + 1}.</span>
      <span class="op">${escapeHtml(op)}</span>
      <span class="out ${step && step.error ? "err" : ""}" title="${escapeHtml(out)}">${escapeHtml(truncate(out, 120))}</span>
      <button data-i="${i}">✕</button>`;
    li.querySelector("button").onclick = () => { decPipeline.splice(i, 1); runDecoder(); };
    ol.appendChild(li);
  });
}

function truncate(s, n) { s = String(s ?? ""); return s.length > n ? s.slice(0, n) + "…" : s; }

let decSeq = 0;
async function runDecoder() {
  const seq = ++decSeq;
  const res = await fetch("/api/decoder/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ input: $("#dec-input").value, ops: decPipeline }),
  }).catch(() => null);
  const data = res ? await res.json().catch(() => ({})) : {};
  if (seq !== decSeq) return;      // the input or the layers changed meanwhile: a newer request shows its own result
  if (!res || !res.ok || !Array.isArray(data.steps)) {
    stateLine("#dec-result", () => t("js.errPrefix") + (data.detail ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail))
                                                                    : res ? "HTTP " + res.status : t("js.errorWord")));
    return;
  }
  renderPipeline(data.steps);
  const last = data.steps[data.steps.length - 1];
  stateLine("#dec-result", () =>
    data.result != null ? data.result : (last && last.error ? t("js.errPrefix") + last.error : ""));
}

$("#dec-add").onclick = () => { decPipeline.push($("#dec-op").value); runDecoder(); };
$("#dec-clear").onclick = () => { decPipeline = []; runDecoder(); };
$("#dec-input").oninput = debounce(runDecoder, 200);
$("#dec-copy").onclick = () => copyText($("#dec-result").textContent);

// ---- Serialized data (Decoder tab) --------------------------------------
// Everything shown here can come from the target: textContent only.
const ser = { data: null, at: null };      // the last reading and its selected row

async function serPost(path, body, state) {
  const res = await fetch("/api/serialized/" + path, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  }).catch(() => null);
  const data = res ? await res.json().catch(() => ({})) : {};
  if (res && res.ok) return data;
  stateLine(state, () => t("js.errPrefix") + (agDetail(data) || (res ? "HTTP " + res.status : t("js.errorWord"))));
  return null;
}

function serForms(sel, forms) {
  const box = $(sel);
  box.textContent = "";
  for (const k of ["wrapped", "raw", "base64", "base64url", "url"]) {
    if (!forms || !(k in forms)) continue;
    const wrap = document.createElement("div"), head = document.createElement("div"), pre = document.createElement("pre");
    wrap.className = "ser-form"; head.className = "lbl"; pre.className = "raw";
    pre.textContent = forms[k] == null ? t("ser.notText") : visText(forms[k]);
    head.append({ wrapped: t("ser.wrapped"), raw: t("ser.raw"), base64: "Base64", base64url: "Base64url", url: "URL" }[k] + " ");
    if (forms[k] != null && !forms[k].includes("\0")) {      // a clipboard cuts the text at a NUL
      const copy = document.createElement("button");
      copy.className = "mini"; copy.textContent = t("dec.copy");
      copy.onclick = () => copyText(forms[k]);
      head.append(copy);
    }
    wrap.append(head, pre);
    box.append(wrap);
  }
}

function serSummary(d) {
  const out = [[d.format_name, d.version, d.layers.length ? t("ser.inside") + " " + d.layers.join(" → ") : ""].filter(Boolean).join(" · ")];
  if (d.error) out.push("⚠ " + (getLang() === "tr" ? d.error_tr : d.error));
  if (d.classes.length) out.push(t("ser.classes") + ": " + d.classes.join(", "));
  for (const c of d.calls || []) out.push(t("ser.calls") + ": " + c.callable + "(" + c.args.join(", ") + ")");
  for (const n of d.notes) out.push(t("ser.n." + n.code));
  if (d.rows_left_out) out.push(t("ser.cut"));
  return visText(out.join("\n"));
}

function serSelect(i) {
  ser.at = i;
  [...$("#ser-rows").children].forEach((tr, n) => tr.classList.toggle("sel", n === i));
  const row = ser.data.rows[i], holds = "count" in row;
  $("#ser-path").textContent = t("ser.selected") + ": " + vis(row.path.join(" > ") || t("ser.root"));
  $("#ser-type").value = holds ? "json" : ["string", "int", "float", "bool", "null"].includes(row.type) ? row.type : "string";
  $("#ser-value").value = holds || row.cut ? "" : row.value ?? "";      // a cut text must not be written back
  $("#ser-add").disabled = !holds;
  $("#ser-class").disabled = !row.class;
  $("#ser-del").disabled = !row.path.length;
}

function serDraw() {
  const d = ser.data, body = $("#ser-rows");
  $("#ser-view").hidden = !d;
  if (!d) return;
  body.textContent = "";
  d.rows.forEach((r, i) => {
    const tr = document.createElement("tr"), name = document.createElement("td"), type = document.createElement("td"), value = document.createElement("td");
    name.style.paddingLeft = 16 + 16 * Math.min(r.path.length, 12) + "px";
    name.textContent = vis(r.path.length ? r.name : t("ser.root"));
    type.className = "ty";
    type.textContent = vis([r.visibility, r.type, r.class].filter(Boolean).join(" ") + ("count" in r ? ` (${r.count})` : ""));
    value.textContent = vis(r.value ?? "");
    tr.append(name, type, value);
    if (d.format === "php") {
      tr.tabIndex = 0;
      tr.onclick = () => serSelect(i);
      tr.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); serSelect(i); } };
    }
    body.append(tr);
  });
  $("#ser-tree").hidden = !d.rows.length;
  $("#ser-edit").hidden = d.format !== "php" || !d.rows.length;
  serForms("#ser-forms", d.forms);
}

let serSeq = 0;
async function serRead(edit) {
  const seq = ++serSeq, row = edit && ser.data.rows[ser.at];
  const d = await serPost("read", { input: $("#ser-input").value, edits: edit ? [edit] : [] }, "#ser-state");
  if (seq !== serSeq) return;
  if (!d) { if (!edit) { ser.data = null; serDraw(); } return; }      // an edit that is refused leaves the reading as it is
  ser.data = d;
  // The box takes the new value, so that the next edit goes on from it. A NUL does not survive a copy and a CR not this box: then as URL text.
  if (edit) $("#ser-input").value = d.forms.wrapped ?? (d.forms.raw != null && !/[\0\r]/.test(d.forms.raw) ? d.forms.raw : d.forms.url);
  stateLine("#ser-state", () => serSummary(d));
  serDraw();
  if (d.format === "php" && d.rows.length) {
    const key = JSON.stringify(row ? row.path : []);
    serSelect(Math.max(0, d.rows.findIndex((r) => JSON.stringify(r.path) === key)));
  }
}

const serValue = () => ({ type: $("#ser-type").value, value: $("#ser-value").value });
const serPath = () => ser.data.rows[ser.at].path;
$("#ser-read").onclick = () => serRead();
$("#ser-input").oninput = () => { ser.data = null; serSeq++; serDraw(); stateLine("#ser-state", () => ""); };      // the rows belong to the text before
$("#ser-set").onclick = () => serRead({ path: serPath(), ...serValue() });
$("#ser-del").onclick = () => serRead({ path: serPath(), remove: true });
$("#ser-class").onclick = () => serRead({ path: serPath(), class_name: $("#ser-value").value || " " });
$("#ser-add").onclick = () => {
  const name = $("#ser-name").value;
  if (!name) { stateLine("#ser-state", () => t("js.errPrefix") + t("ser.needName")); return; }
  const path = [...serPath(), name], key = JSON.stringify(path);
  if (ser.data.rows.some((r) => JSON.stringify(r.path) === key)) { stateLine("#ser-state", () => t("js.errPrefix") + t("ser.nameUsed")); return; }
  serRead({ path, ...serValue() });
};

function serBuildForm() {
  const f = $("#ser-b-format").value, p = $("#ser-b-proof").value, php = f === "php";
  $("#ser-b-class").hidden = !php;
  $("#ser-b-proof").hidden = php;
  $("#ser-b-fieldbox").hidden = !php && f !== "node";
  $("#ser-b-seconds").hidden = php || p !== "delay";
  $("#ser-b-callback").hidden = php || p !== "callback";
  $("#ser-b-command").hidden = php || p !== "command";
}
$("#ser-b-format").onchange = $("#ser-b-proof").onchange = serBuildForm;
let serBuilt = null;
$("#ser-build").onclick = async () => {
  const format = $("#ser-b-format").value, php = format === "php";
  const body = { format, proof: $("#ser-b-proof").value, callback: $("#ser-b-callback").value, command: $("#ser-b-command").value };
  serBuilt = null; serForms("#ser-b-forms", null);
  try {
    if (php) body.class_name = $("#ser-b-class").value.trim();
    body.seconds = numText($("#ser-b-seconds").value);
    if (body.seconds == null) { if (!php && body.proof === "delay") throw Object.assign(new Error(), { say: () => t("ser.badSeconds") }); body.seconds = 5; }
    const fields = php || format === "node" ? jsonField("#ser-b-fields", t("ser.fieldsShort"), "{}") : "null";
    // the fields as typed: JavaScript would change an integer above 2^53
    const res = await fetch("/api/serialized/build", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body).slice(0, -1) + `,"fields":${fields}}` });
    const d = await res.json();
    if (!res.ok) { stateLine("#ser-b-state", () => t("js.errPrefix") + (agDetail(d) || "HTTP " + res.status)); return; }
    serBuilt = d.forms;
    stateLine("#ser-b-state", () => d.callback ? t("ser.asks") + " " + d.callback : t("ser.built"));
    serForms("#ser-b-forms", serBuilt);
  } catch (e) { stateLine("#ser-b-state", () => t("js.errPrefix") + errSay(e)); }
};

// ---- JWT ---------------------------------------------------------------
const jwtShown = {};      // what the last decode wrote into the boxes
async function jwtDecode() {
  const token = $("#jwt-token").value.replace(/\s+/g, "");      // copied from a terminal or a mail it holds line breaks
  if (!token) return;
  $("#jwt-out").textContent = "";
  // The claims of the token before must not stay under this one when it cannot be decoded; text the user wrote stays.
  for (const id of ["#jwt-header", "#jwt-payload"]) if ($(id).value === jwtShown[id]) $(id).value = "";
  const res = await fetch("/api/jwt/decode", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
  }).catch(() => null);
  const data = res ? await res.json().catch(() => ({})) : {};
  if (token !== $("#jwt-token").value.replace(/\s+/g, "")) return;      // another token was entered meanwhile
  if (!res || !res.ok) { stateLine("#jwt-out", () => t("js.errPrefix") + (agDetail(data) || (res ? "HTTP " + res.status : t("js.errorWord")))); return; }
  // Shown from the token's own text: a number above 2^53 changes when JavaScript parses it.
  const [h, p] = token.split(".");
  $("#jwt-header").value = jwtSegmentText(h) ?? pretty(data.header);
  $("#jwt-payload").value = jwtSegmentText(p) ?? pretty(data.payload);
  for (const id of ["#jwt-header", "#jwt-payload"]) jwtShown[id] = $(id).value;
  stateLine("#jwt-out", () => t("js.jwtOut", {
    alg: data.alg,
    parts: data.parts,
    sig: data.signature || t("js.noneParen"),
  }));
}

function pretty(v) {
  if (typeof v === "string") return v;
  try { return JSON.stringify(v, null, 2); } catch { return String(v); }
}

// JSON text indented like JSON.stringify(v, null, 2), with every number and key order as written.
function jsonIndent(text) {
  JSON.parse(text);      // throws when it is not JSON
  const toks = text.match(/"(?:[^"\\]|\\.)*"|[{}[\],:]|[^\s{}[\],:"]+/g);
  let out = "", depth = 0;
  const nl = () => "\n" + "  ".repeat(depth);
  toks.forEach((tok, i) => {
    if (tok === "{" || tok === "[") { depth++; out += tok + (/[}\]]/.test(toks[i + 1][0]) ? "" : nl()); }
    else if (tok === "}" || tok === "]") { depth--; out += (/[{[]/.test(toks[i - 1][0]) ? "" : nl()) + tok; }
    else if (tok === ",") out += tok + nl();
    else if (tok === ":") out += ": ";
    else out += tok[0] === '"' ? JSON.stringify(JSON.parse(tok)) : tok;
  });
  return out;
}

// JSON text without the white space between its parts; everything else as written (repeated keys, 1e999, escapes).
function jsonMinify(text) {
  JSON.parse(text);
  return text.match(/"(?:[^"\\]|\\.)*"|[{}[\],:]|[^\s{}[\],:"]+/g).join("");
}

// The text of a token segment: indented when it is JSON, else null.
function jwtSegmentText(seg) {
  try {
    const bin = atob(seg.replace(/-/g, "+").replace(/_/g, "/"));
    return jsonIndent(new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0))));
  } catch { return null; }
}

// The JSON text of a box, checked but not converted (the engine parses it, large integers included).
// `empty` is used for an empty box; without it an empty box is an error.
function jsonField(sel, label, empty) {
  const txt = $(sel).value.trim() || empty || "";
  try { JSON.parse(txt); return txt; }
  catch (e) {
    const say = () => t("js.invalidJson", { label, msg: e.message });
    throw Object.assign(new Error(say()), { say });
  }
}
const errSay = (e) => e.say ? e.say() : e.message;

// A request body whose payload and header are the JSON texts as typed. payload_text is what the engine signs.
function jwtBody(fields, payload, header) {
  fields = { ...fields, payload_text: jsonMinify(payload) };
  return JSON.stringify(fields).slice(0, -1) + `,"payload":${payload},"header":${header}}`;
}

async function jwtSign(alg, opts = {}) {
  try {
    const payload = jsonField("#jwt-payload", "Payload");
    const header = jsonField("#jwt-header", "Header", "{}");
    const body = { alg, secret: $("#jwt-secret").value };
    // RS256: send the private key already in the box so repeated signs reuse it.
    if (alg === "RS256") {
      body.private_key_pem = $("#jwt-privkey").value.trim();
      if (opts.jku) {
        const jku = $("#jwt-jku").value.trim();
        if (!jku) { stateLine("#jwt-out", () => t("js.errPrefix") + t("js.jwtJkuNeeded")); return; }
        body.jku = jku;
      }
    }
    const res = await fetch("/api/jwt/sign", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: jwtBody(body, payload, header),
    });
    const data = await res.json();
    if (!res.ok) { stateLine("#jwt-out", () => t("js.errPrefix") + (agDetail(data) || JSON.stringify(data))); return; }
    $("#jwt-out").textContent = data.token;
    $("#jwt-token").value = data.token;
    if (data.private_key) $("#jwt-privkey").value = data.private_key;
    if (data.jwks) $("#jwt-jwks").value = JSON.stringify(data.jwks, null, 2);
  } catch (e) {
    stateLine("#jwt-out", () => t("js.errPrefix") + errSay(e));
  }
}

// JWK -> PEM (algorithm confusion): paste the server's JWK/JWK Set, get the RSA
// public key as PEM to use as the HS256 HMAC key.
async function jwkToPem() {
  const txt = $("#jwt-jwk-in").value.trim();
  if (!txt) { $("#jwt-pem").value = ""; return; }
  try {
    const res = await fetch("/api/jwt/jwk2pem", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jwk: txt }),
    });
    const data = await res.json();
    if (!res.ok) { $("#jwt-pem").value = t("js.errPrefix") + (agDetail(data) || JSON.stringify(data)); return; }
    $("#jwt-pem").value = data.pem;
  } catch (e) {
    $("#jwt-pem").value = t("js.errPrefix") + e.message;
  }
}

// Modulus recovery (no exposed key): recover the server's RSA public key from
// two RS256 JWTs (sig2n), then show PEM candidates + a demo HS256 token for each.
function mrCandidateBlock(cand, index) {
  const wrap = document.createElement("div");
  wrap.className = "mr-cand";

  const head = document.createElement("div");
  head.className = "lbl";
  head.textContent = t("js.mrCand", { i: index + 1, bits: cand.bits, e: cand.e });
  wrap.appendChild(head);

  const pemLabel = document.createElement("div");
  pemLabel.className = "lbl";
  const pemCopy = document.createElement("button");
  pemCopy.className = "mini";
  pemCopy.textContent = t("jwt.copy");
  pemCopy.onclick = () => copyText(cand.pem);
  pemLabel.append(t("jwt.pem") + " ", pemCopy);
  wrap.appendChild(pemLabel);

  const pem = document.createElement("textarea");
  pem.rows = 6; pem.readOnly = true; pem.spellcheck = false; pem.value = cand.pem;
  wrap.appendChild(pem);

  const tokLabel = document.createElement("div");
  tokLabel.className = "lbl";
  const tokCopy = document.createElement("button");
  tokCopy.className = "mini";
  tokCopy.textContent = t("jwt.copy");
  tokCopy.onclick = () => copyText(cand.test_token);
  tokLabel.append(t("js.mrTest") + " ", tokCopy);
  wrap.appendChild(tokLabel);

  const tok = document.createElement("textarea");
  tok.rows = 3; tok.readOnly = true; tok.spellcheck = false; tok.value = cand.test_token;
  wrap.appendChild(tok);

  return wrap;
}

let mrShown = [];
function mrDraw(cands) {
  mrShown = cands;
  $("#jwt-mr-results").innerHTML = "";
  cands.forEach((c, i) => $("#jwt-mr-results").appendChild(mrCandidateBlock(c, i)));
}
async function recoverModulus() {
  const t1 = $("#jwt-mr-1").value.trim(), t2 = $("#jwt-mr-2").value.trim();
  if (!t1 || !t2) { stateLine("#jwt-mr-state", () => t("js.mrNeedTwo")); return; }
  let payload, header;
  try { payload = jsonField("#jwt-payload", "Payload", "{}"); header = jsonField("#jwt-header", "Header", "{}"); }
  catch (e) { stateLine("#jwt-mr-state", () => t("js.errPrefix") + errSay(e)); return; }
  mrDraw([]);
  stateLine("#jwt-mr-state", () => t("js.mrComputing"));
  const btn = $("#jwt-mr-go"); btn.disabled = true;
  try {
    const res = await fetch("/api/jwt/recover-modulus", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: jwtBody({ token1: t1, token2: t2 }, payload, header),
    });
    const data = await res.json();
    if (!res.ok) { stateLine("#jwt-mr-state", () => t("js.errPrefix") + (agDetail(data) || JSON.stringify(data))); return; }
    if (!data.candidates || !data.candidates.length) { stateLine("#jwt-mr-state", () => t("js.mrNone")); return; }
    stateLine("#jwt-mr-state", () => t("js.mrFound", { count: data.candidates.length, e: data.e }));
    mrDraw(data.candidates);
  } catch (e) {
    stateLine("#jwt-mr-state", () => t("js.errPrefix") + errSay(e));
  } finally {
    btn.disabled = false;
  }
}

$("#jwt-decode").onclick = jwtDecode;
$("#jwt-jwk2pem").onclick = jwkToPem;
$("#jwt-pem-copy").onclick = () => copyText($("#jwt-pem").value);
$("#jwt-mr-go").onclick = recoverModulus;

// ---- Scope & global headers --------------------------------------------
function scopeHeaderRow(h) {
  h = h || { name: "", value: "", enabled: true };
  const row = document.createElement("div");
  row.className = "rep-row scope-hrow";
  const en = document.createElement("input");
  en.type = "checkbox"; en.className = "scope-h-en"; en.setAttribute("aria-label", t("ss.on")); en.checked = h.enabled !== false;
  const name = document.createElement("input");
  name.type = "text"; name.className = "scope-h-name"; name.placeholder = "Header-Name";
  name.value = h.name || ""; name.style.flex = "1";
  const val = document.createElement("input");
  val.type = "text"; val.className = "scope-h-val"; val.placeholder = "value";
  val.value = h.value || ""; val.style.flex = "1";
  const del = document.createElement("button");
  del.className = "mini danger"; del.textContent = "✕";
  del.onclick = () => row.remove();
  row.append(en, name, val, del);
  return row;
}

function renderScopeHeaders(list) {
  const box = $("#scope-headers");
  box.innerHTML = "";
  (list && list.length ? list : [{ name: "", value: "", enabled: true }])
    .forEach((h) => box.appendChild(scopeHeaderRow(h)));
}

// The header rows as they stand, a half-written one included.
function scopeHeaderList() {
  return [...$("#scope-headers").querySelectorAll(".scope-hrow")].map((row) => ({
    name: row.querySelector(".scope-h-name").value,
    value: row.querySelector(".scope-h-val").value,
    enabled: row.querySelector(".scope-h-en").checked,
  })).filter((h) => h.name || h.value);
}

function applyScope(cfg) {
  const rl = cfg.rate_limit || {};
  formFill("scope", {
    "#scope-enabled": !!cfg.scope_enabled,
    "#scope-hosts": (cfg.allowed_hosts || []).join("\n"),
    "#scope-excluded": (cfg.excluded_hosts || []).join("\n"),
    "#rl-enabled": !!rl.enabled,
    "#rl-rps": String(rl.rps ?? ""),
    "#rl-exempt": (rl.exempt_hosts || []).join("\n"),
    "#rl-perhost": Object.entries(rl.per_host || {}).map(([h, r]) => `${h} ${r}`).join("\n"),
    "#scope-headers": JSON.stringify((cfg.global_headers || []).map((h) => ({ name: h.name || "", value: h.value || "", enabled: h.enabled !== false }))),
  }, ["#scope-hosts", "#scope-excluded", "#rl-exempt"]);
  $("#scope-active").textContent = JSON.stringify(cfg, null, 2);
  if (window.bwUi) window.bwUi.scope(cfg);
}

async function loadScope() {
  const res = await fetch("/api/scope");
  if (res.ok) applyScope(await res.json());
  formNote("scope", "#scope-state");
}

function collectScope() {
  const hosts = $("#scope-hosts").value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  const headers = scopeHeaderList().map((h) => ({ ...h, name: h.name.trim() })).filter((h) => h.name);
  const excluded = $("#scope-excluded").value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  const perHost = {};
  for (const line of $("#rl-perhost").value.split("\n")) {
    const [h, r] = line.trim().split(/\s+/);
    if (h) perHost[h] = numText(r, true);      // rateProblem let it pass
  }
  const rps = numText($("#rl-rps").value, true);
  const rate_limit = { enabled: $("#rl-enabled").checked, exempt_hosts: $("#rl-exempt").value.split(/[\s,]+/).filter(Boolean),
    per_host: perHost };
  if (rps != null) rate_limit.rps = rps;
  return { scope_enabled: $("#scope-enabled").checked, allowed_hosts: hosts, excluded_hosts: excluded,
    global_headers: headers, rate_limit };
}

// What in the rate limit cannot be read, in words (a function, for stateLine), null when all can: a line left out or cut would let a host run at another rate than typed.
// An empty general rate stays as it is saved.
function rateProblem() {
  const rps = $("#rl-rps").value.trim();
  const outside = (v) => numText(v, true) < 0.1 || numText(v, true) > 1000;      // ratelimit.MIN_RPS, MAX_RPS: the engine would change it
  if (rps && numText(rps, true) == null) { $("#rl-rps").focus(); return () => t("rl.badRps", { v: vis(rps) }); }
  if (rps && outside(rps)) { $("#rl-rps").focus(); return () => t("rl.badRange", { v: vis(rps) }); }
  for (const line of $("#rl-perhost").value.split("\n").map((x) => x.trim()).filter(Boolean)) {
    const [h, r, more] = line.split(/\s+/);
    const noHost = /[/:]/.test(h) && !ipBits(h.split("/")[0]);      // a scheme, port or path; an IP network is fine
    if (noHost || more !== undefined || numText(r ?? "", true) == null) { $("#rl-perhost").focus(); return () => t("rl.badLine", { line: vis(line) }); }
    if (outside(r)) { $("#rl-perhost").focus(); return () => t("rl.badRange", { v: vis(line) }); }
  }
  return null;
}

// True when it was saved.
async function saveScope() {
  if (!formBase.scope) { formNote("scope", "#scope-state"); return false; }
  const bad = rateProblem();
  if (bad) { stateLine("#scope-state", () => "⚠ " + bad()); return false; }
  const sent = formNow("scope");
  stateLine("#scope-state", () => t("js.scopeSaving"));
  const { ok, data } = await ssJson("/api/scope", "POST", collectScope());
  if (!ok) { ssMsg("#scope-state", ok, data); return false; }
  formBase.scope = sent;      // what was typed while it was saved stays, as an unsaved edit
  applyScope(data);
  sayFor("#scope-state", t("js.scopeSaved"), 2500, () => formNote("scope", "#scope-state"));
  return true;
}

$("#scope-header-add").onclick = () => $("#scope-headers").appendChild(scopeHeaderRow());
$("#scope-save").onclick = saveScope;
$("#scope-import-file").onchange = async (e) => {
  const f = e.target.files[0];
  if (f) $("#scope-import-text").value = await f.text();
  e.target.value = "";
};
// The rate the imported program names, with a button that takes it; null: none.
let rlSuggested = null;
function rlSuggest(rps) {
  rlSuggested = rps || null;
  $("#rl-suggest").textContent = "";
  if (!rlSuggested) return;
  const use = el("button", { class: "mini", text: t("rl.use", { n: rps }) });
  use.onclick = async () => { $("#rl-rps").value = rps; $("#rl-enabled").checked = true; if (await saveScope()) rlSuggest(null); };
  $("#rl-suggest").append(t("rl.programSays", { n: rps }) + " ", use);
}
async function scopeImport(apply, replace) {
  const text = $("#scope-import-text").value;
  if (!text.trim()) { stateLine("#scope-import-state", () => t("scope.needText")); return; }
  const { ok, data } = await ssJson("/api/scope/import", "POST", { text, apply, replace });
  if (!ok) { stateLine("#scope-import-state", () => "⚠ " + (data.detail || "")); return; }
  const said = () => {
    const lines = [`format: ${data.format}`, "", `${t("scope.inScope")} (${data.allowed.length})`, ...data.allowed.map((h) => "  " + h),
      "", `${t("scope.outScope")} (${data.excluded.length})`, ...data.excluded.map((h) => "  " + h)];
    if ((data.conflicts || []).length) lines.push("", `${t("scope.conflicts")} (${data.conflicts.length})`,
      ...data.conflicts.map((c) => `  ${c.host} — ${c.rule}`));
    if ((data.paths || []).length) lines.push("", t("scope.paths"), ...data.paths.map((p) => `  ${p.identifier} → ${p.host}`));
    if (data.skipped.length) lines.push("", `${t("scope.skipped")} (${data.skipped.length})`,
      ...data.skipped.map((x) => `  ${x.identifier}${x.type ? " [" + x.type + "]" : ""} — ${x.reason}`));
    if (data.instructions.length) lines.push("", t("scope.instructions"),
      ...data.instructions.map((x) => `  ${x.identifier}: ${x.instruction.replace(/\s+/g, " ")}`));
    return lines.join("\n");
  };
  rlSuggest(data.suggested_rps);
  $("#scope-import-out").hidden = false;
  stateLine("#scope-import-out", said);
  if (apply && data.config) { applyScope(data.config); stateLine("#scope-import-state", () => t("js.scopeSaved")); }
  else stateLine("#scope-import-state", () => t("scope.previewed", { a: data.allowed.length, x: data.excluded.length, s: data.skipped.length }));
}
$("#scope-import-preview").onclick = () => scopeImport(false, false);
$("#scope-import-add").onclick = () => scopeImport(true, false);
$("#scope-import-replace").onclick = () => { if (confirm(t("scope.replaceConfirm"))) scopeImport(true, true); };
$("#jwt-none").onclick = () => jwtSign("none");
$("#jwt-hs256").onclick = () => jwtSign("HS256");
$("#jwt-rs256").onclick = () => jwtSign("RS256");
$("#jwt-rs256-jku").onclick = () => jwtSign("RS256", { jku: true });
$("#jwt-copy").onclick = () => copyText($("#jwt-out").textContent);
$("#jwt-privkey-copy").onclick = () => copyText($("#jwt-privkey").value);
$("#jwt-jwks-copy").onclick = () => copyText($("#jwt-jwks").value);

// ---- Intruder ----------------------------------------------------------
const INTR_ROWS = 1000;      // drawn at once: the layout of a longer table blocks the page at every change
const intr = { jobId: null, results: [], poll: null, sort: { key: "index", dir: 1 }, selIdx: null, trs: new Map(), selTr: null, shown: INTR_ROWS, grepTerms: [], grepFilter: {}, extract: [], detail: null };
const psetCache = [];

function rawFromFlow(f) {
  if (f.source === "raw") return bodyForEditor(f.req_body, []);
  const line = `${f.method} ${f.path} ${f.http_version || "HTTP/1.1"}`;
  const hdr = editorHeaders(f).map(([k, v]) => `${k}: ${v}`).join("\n");
  return line + "\n" + hdr + "\n\n" + bodyForEditor(f.req_body, f.req_headers);      // binary parts as {{hex:...}}
}

// A host as a URL writes it: an IPv6 literal in brackets.
function urlHost(h) { return h.includes(":") && !h.startsWith("[") ? `[${h}]` : h; }

// Derive the target from the flow's structural fields (same logic as Repeater:
// based on the flow's scheme/host/port, not the Host header).
function flowTargetUrl(f) {
  const defPort = (f.scheme === "https" && f.port === 443) || (f.scheme === "http" && f.port === 80);
  const netloc = urlHost(f.host) + (defPort ? "" : ":" + f.port);
  return `${f.scheme}://${netloc}`;
}

// Parse the target text into {scheme, host, port}; tolerates scheme/path/whitespace. Without a scheme it is https, as in
// Repeater. An IPv6 host comes back without its brackets, as the engine and the scope write it.
function parseTarget(t) {
  t = (t || "").trim();
  try {
    const u = new URL(t.includes("://") ? t : "https://" + t);
    return {
      scheme: u.protocol.replace(":", "") || "https",
      host: u.hostname.replace(/^\[(.*)\]$/, "$1"),
      port: u.port ? parseInt(u.port, 10) : 0,
    };
  } catch {
    return { scheme: "https", host: t.split("/")[0], port: 0 };
  }
}

function countPositions(text) {
  const m = text.match(/§[^§]*§/g);
  return m ? m.length : 0;
}

// Built-in payload lists (XSS tags/events, delimiters, upload extensions, ...).
let builtinListsCache = null;
async function builtinListsFill(sel, onItems) {
  if (!builtinListsCache) {
    try { builtinListsCache = (await (await fetch("/api/payload-lists")).json()).lists || []; }
    catch { builtinListsCache = []; }
  }
  for (const l of builtinListsCache) {
    sel.appendChild(el("option", { value: l.name, text: `${l.name} (${l.count})`, title: l.description }));
  }
  sel.onchange = async () => {
    const name = sel.value;
    sel.value = "";
    if (!name) return;
    const r = await fetch("/api/payload-lists/" + encodeURIComponent(name));
    if (!r.ok) return;
    let items = (await r.json()).items || [];
    if (items.some((i) => i.includes("{{collab}}"))) {     // fill the OAST host when a session is running
      try {
        const g = await fetch("/api/oast/generate", { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ note: "payload list " + name }) });
        if (g.ok) {
          const host = (await g.json()).url.replace(/^[a-z]+:\/\//i, "").split("/")[0];
          items = items.map((i) => i.split("{{collab}}").join(host));
        }
      } catch { /* keep the placeholder */ }
    }
    onItems(items);
  };
}

function linesOf(text) {
  const arr = (text || "").split("\n");
  if (arr.length && arr[arr.length - 1] === "") arr.pop();
  return arr;
}

function currentAttack() { return $("#intr-attack").value; }

function neededEditors() {
  const pos = countPositions($("#intr-req").value);
  if (currentAttack() === "sniper" || currentAttack() === "battering") return pos > 0 ? 1 : 0;
  return pos;
}

function rebuildPayloadEditors() {
  const container = $("#intr-payloads");
  const n = neededEditors();
  const sniper = currentAttack() === "sniper" || currentAttack() === "battering";
  // keep the current values (list text + type/params/processing)
  container.querySelectorAll(".pset").forEach((d) => {
    const i = +d.dataset.i;
    psetCache[i] = d.querySelector("textarea").value;
    psetState[i] = psetRead(d);
  });
  container.innerHTML = "";
  if (n === 0) {
    container.innerHTML = `<div class="hint">${escapeHtml(t("js.intrMarkHint"))}</div>`;
    updateEstimate();
    return;
  }
  for (let i = 0; i < n; i++) {
    const label = sniper ? t("js.intrSingleList") : t("js.intrPosition", { n: i + 1 });
    const div = document.createElement("div");
    div.className = "pset";
    div.dataset.i = i;
    div.innerHTML = `
      <div class="pset-head">${escapeHtml(label)}
        <select class="pset-type">
          <option value="list">${escapeHtml(t("pt.list"))}</option>
          <option value="numbers">${escapeHtml(t("pt.numbers"))}</option>
          <option value="brute">${escapeHtml(t("pt.brute"))}</option>
          <option value="null">${escapeHtml(t("pt.null"))}</option>
          <option value="recursive">${escapeHtml(t("pt.recursive"))}</option>
        </select>
        <input type="file" class="pset-file" accept=".txt,.lst,text/plain" title="${escapeHtml(t("pt.fileTitle"))}" />
        <select class="pset-builtin"><option value="">${escapeHtml(t("pt.builtin"))}</option></select>
      </div>
      <div class="spec-params" hidden>
        <span class="sp sp-numbers">${escapeHtml(t("js.intrFrom"))} <input type="number" aria-label="${escapeHtml(t("js.intrFrom"))}" class="n-from" value="0" />
          ${escapeHtml(t("js.intrTo"))} <input type="number" aria-label="${escapeHtml(t("js.intrTo"))}" class="n-to" value="99" />
          ${escapeHtml(t("js.intrStep"))} <input type="number" aria-label="${escapeHtml(t("js.intrStep"))}" class="n-step" value="1" />
          ${escapeHtml(t("pt.pad"))} <input type="number" aria-label="${escapeHtml(t("pt.pad"))}" class="n-pad" value="0" min="0" />
          <select class="n-base"><option value="dec">dec</option><option value="hex">hex</option></select></span>
        <span class="sp sp-brute">${escapeHtml(t("pt.charset"))} <input type="text" class="wide b-cs" value="abcdefghijklmnopqrstuvwxyz0123456789" />
          min <input type="number" aria-label="min" class="b-min" value="1" min="0" /> max <input type="number" aria-label="max" class="b-max" value="2" min="0" /></span>
        <span class="sp sp-null">${escapeHtml(t("pt.count"))} <input type="number" aria-label="${escapeHtml(t("pt.count"))}" class="z-count" value="20" min="1" /></span>
        <span class="sp sp-recursive">regex <input type="text" class="wide r-regex" placeholder="token=(\\w+)" />
          ${escapeHtml(t("pt.initial"))} <input type="text" class="r-init" />
          ${escapeHtml(t("pt.count"))} <input type="number" aria-label="${escapeHtml(t("pt.count"))}" class="r-count" value="20" min="1" /></span>
      </div>
      <textarea data-i="${i}" rows="4" spellcheck="false" placeholder="${escapeHtml(t("js.intrPayloadPh"))}"></textarea>
      <div class="gen">
        <span class="hint">${escapeHtml(t("js.intrNumber"))}</span>
        <input type="number" class="g-from" placeholder="${escapeHtml(t("js.intrFrom"))}" />
        <input type="number" class="g-to" placeholder="${escapeHtml(t("js.intrTo"))}" />
        <input type="number" class="g-step" placeholder="${escapeHtml(t("js.intrStep"))}" value="1" />
        <button class="mini g-num">${escapeHtml(t("js.addWord"))}</button>
        <span class="hint">${escapeHtml(t("js.intrCharset"))}</span>
        <input type="text" class="wide g-charset" placeholder="${escapeHtml(t("js.intrCharsetPh"))}" />
        <button class="mini g-char">${escapeHtml(t("js.addWord"))}</button>
        <span class="cnt"></span>
      </div>`;
    div.insertAdjacentHTML("beforeend", `
      <div class="proc-head"><span class="hint">${escapeHtml(t("pt.processing"))}</span>
        <button class="mini proc-add">${escapeHtml(t("pt.addRule"))}</button></div>
      <div class="proc-rows"></div>`);
    div.querySelector(".proc-add").onclick = () => { procAddRow(div, null); updateEstimate(); };
    div.querySelector(".pset-type").onchange = () => { psetApplyType(div); updateEstimate(); };
    div.querySelectorAll(".spec-params input, .spec-params select").forEach((x) => { x.oninput = updateEstimate; });
    builtinListsFill(div.querySelector(".pset-builtin"), (items) => appendLines(div.querySelector("textarea"), items));
    div.querySelector(".pset-file").onchange = async (e) => {
      const f = e.target.files[0];
      if (!f) return;
      const text = await f.text();
      appendLines(div.querySelector("textarea"), linesOf(text));
      e.target.value = "";
    };
    const ta = div.querySelector("textarea");
    ta.value = psetCache[i] || "";
    psetRestore(div, psetState[i]);
    ta.oninput = () => { psetCache[i] = ta.value; updateCount(div, ta); updateEstimate(); };
    div.querySelector(".g-num").onclick = () => {
      const f = [".g-from", ".g-to", ".g-step"].map((c) => div.querySelector(c)), bad = badNum(f, false, true);
      if (bad) { sayBad(bad); return; }
      const [a, b, s] = [intText(f[0].value), intText(f[1].value), intText(f[2].value) || 1];
      if (a == null || b == null) return;
      const out = [];
      if (a <= b) for (let v = a; v <= b; v += Math.abs(s)) out.push(v);
      else for (let v = a; v >= b; v -= Math.abs(s)) out.push(v);
      appendLines(ta, out);
    };
    div.querySelector(".g-char").onclick = () => {
      const chars = [...div.querySelector(".g-charset").value];
      appendLines(ta, chars);
    };
    container.appendChild(div);
    updateCount(div, ta);
  }
  updateEstimate();
}

// ---- payload types / processing (per payload set) ----
const psetState = [];
const PROC_OPS = ["prefix", "suffix", "replace", "transform", "url-encode-all", "upper", "lower", "reverse", "skip-if"];
const PROC_TRANSFORMS = ["url-encode", "url-decode", "base64-encode", "base64-decode", "base64url-encode",
  "html-encode", "html-dec-entities", "html-hex-entities", "html-decode", "unicode-escape", "js-hex-escape",
  "js-unescape", "hex-encode", "hex-decode", "md5", "sha1", "sha256", "sha512"];

function procAddRow(div, rule) {
  rule = rule || { op: "prefix" };
  const row = el("div", { class: "proc-row" });
  const op = elSelect(PROC_OPS.map((o) => [o, t("po." + o)]), rule.op, "po-op");
  const a = el("input", { type: "text", class: "po-a" });
  const b = el("input", { type: "text", class: "po-b" });
  const tr = elSelect(PROC_TRANSFORMS.map((x) => [x, x]), rule.name || "url-encode", "po-tr");
  const rx = el("label", { class: "inline" }, el("input", { type: "checkbox", class: "po-rx", checked: !!rule.regex }), " regex");
  const del = el("button", { class: "mini", text: "✕", onclick: () => { row.remove(); updateEstimate(); } });
  const sync = () => {
    const o = op.value;
    a.hidden = !["prefix", "suffix", "replace", "skip-if"].includes(o);
    b.hidden = o !== "replace";
    rx.hidden = o !== "replace";
    tr.hidden = o !== "transform";
    a.placeholder = o === "replace" ? t("ss.match") : (o === "skip-if" ? "regex" : t("pt.value"));
    b.placeholder = t("ss.replace");
  };
  op.onchange = sync;
  a.value = rule.op === "replace" ? (rule.match || "") : (rule.op === "skip-if" ? (rule.regex || "") : (rule.value || ""));
  b.value = rule.replace || "";
  row.append(op, a, b, tr, rx, del);
  sync();
  div.querySelector(".proc-rows").appendChild(row);
}

function procRead(div) {
  return [...div.querySelectorAll(".proc-row")].map((row) => {
    const op = row.querySelector(".po-op").value;
    const a = row.querySelector(".po-a").value;
    if (op === "prefix" || op === "suffix") return { op, value: a };
    if (op === "replace") return { op, match: a, replace: row.querySelector(".po-b").value, regex: row.querySelector(".po-rx").checked };
    if (op === "skip-if") return { op, regex: a };
    if (op === "transform") return { op, name: row.querySelector(".po-tr").value };
    return { op };
  });
}

function psetApplyType(div) {
  const type = div.querySelector(".pset-type").value;
  const params = div.querySelector(".spec-params");
  params.hidden = type === "list";
  params.querySelectorAll(".sp").forEach((x) => { x.hidden = !x.classList.contains("sp-" + type); });
  div.querySelector("textarea").hidden = type !== "list";
  div.querySelector(".gen").hidden = type !== "list";
  div.querySelector(".pset-file").hidden = type !== "list";
}

function psetRead(div) {
  const q = (c) => div.querySelector(c);
  return {
    type: q(".pset-type").value,
    numbers: { from: q(".n-from").value, to: q(".n-to").value, step: q(".n-step").value, pad: q(".n-pad").value, base: q(".n-base").value },
    brute: { charset: q(".b-cs").value, min_len: q(".b-min").value, max_len: q(".b-max").value },
    null: { count: q(".z-count").value },
    recursive: { regex: q(".r-regex").value, initial: q(".r-init").value, count: q(".r-count").value },
    processing: procRead(div),
  };
}

function psetRestore(div, st) {
  if (st) {
    const set = (c, v) => { if (v != null) div.querySelector(c).value = v; };
    set(".pset-type", st.type);
    set(".n-from", st.numbers.from); set(".n-to", st.numbers.to); set(".n-step", st.numbers.step);
    set(".n-pad", st.numbers.pad); set(".n-base", st.numbers.base);
    set(".b-cs", st.brute.charset); set(".b-min", st.brute.min_len); set(".b-max", st.brute.max_len);
    set(".z-count", st.null.count);
    set(".r-regex", st.recursive.regex); set(".r-init", st.recursive.initial); set(".r-count", st.recursive.count);
    (st.processing || []).forEach((r) => procAddRow(div, r));
  }
  psetApplyType(div);
}

const PSET_NUMS = { numbers: [".n-from", ".n-to", ".n-step", ".n-pad"], brute: [".b-min", ".b-max"], null: [".z-count"], recursive: [".r-count"] };
function psetBad() {
  for (const div of $("#intr-payloads").querySelectorAll(".pset")) {
    const type = div.querySelector(".pset-type").value;
    const bad = badNum((PSET_NUMS[type] || []).map((c) => div.querySelector(c)), false, type === "numbers");
    if (bad) return bad;
  }
  return null;
}
function psetSpec(div) {
  const st = psetRead(div);
  const num = (v, d) => intText(v) ?? d;
  let spec;
  if (st.type === "numbers") spec = { type: "numbers", from: num(st.numbers.from, 0), to: num(st.numbers.to, 0), step: num(st.numbers.step, 1), pad: num(st.numbers.pad, 0), base: st.numbers.base };
  else if (st.type === "brute") spec = { type: "brute", charset: st.brute.charset, min_len: num(st.brute.min_len, 1), max_len: num(st.brute.max_len, 1) };
  else if (st.type === "null") spec = { type: "null", count: num(st.null.count, 1) };
  else if (st.type === "recursive") spec = { type: "recursive", regex: st.recursive.regex, initial: st.recursive.initial, count: num(st.recursive.count, 1) };
  else spec = { type: "list", items: linesOf(div.querySelector("textarea").value) };
  spec.processing = st.processing;
  return spec;
}

function specCount(spec) {
  if (spec.type === "list") return spec.items.length;
  if (spec.type === "numbers") {
    if (!spec.step || (spec.to - spec.from) * spec.step < 0) return 0;
    return Math.floor(Math.abs(spec.to - spec.from) / Math.abs(spec.step)) + 1;
  }
  if (spec.type === "brute") {
    const cs = new Set([...spec.charset]).size;
    let n = 0;
    for (let l = spec.min_len; l <= spec.max_len; l++) n += Math.pow(cs, l);
    return n;
  }
  return Math.max(0, spec.count || 0);
}

function getPayloadSpecs() {
  return [...$("#intr-payloads").querySelectorAll(".pset")].map(psetSpec);
}

function appendLines(ta, items) {
  if (!items.length) return;
  const cur = ta.value.replace(/\n+$/, "");
  ta.value = (cur ? cur + "\n" : "") + items.join("\n");
  psetCache[+ta.dataset.i] = ta.value;
  const div = ta.closest(".pset");
  updateCount(div, ta);
  updateEstimate();
}

function updateCount(div, ta) {
  div.querySelector(".cnt").textContent = t("js.payloadCount", { n: linesOf(ta.value).length });
}

function getPayloadSets() {
  const tas = [...$("#intr-payloads").querySelectorAll("textarea")];
  return tas.map((ta) => linesOf(ta.value));
}

function updateEstimate() {
  const pos = countPositions($("#intr-req").value);
  $("#intr-poscount").textContent = pos;
  const sets = getPayloadSpecs().map((sp) => ({ length: specCount(sp) }));
  let est = 0;
  const attack = currentAttack();
  if (pos > 0 && sets.length) {
    if (attack === "sniper") est = pos * (sets[0] ? sets[0].length : 0);
    else if (attack === "battering") est = sets[0] ? sets[0].length : 0;
    else if (attack === "pitchfork") est = sets.length >= pos ? Math.min(...sets.slice(0, pos).map((s) => s.length)) : 0;
    else if (attack === "cluster") est = sets.length >= pos ? sets.slice(0, pos).reduce((a, s) => a * s.length, 1) : 0;
  }
  $("#intr-estimate").textContent = est;
}

$("#intr-load").onclick = () => {
  if (!current) { say(t("js.selectFlowFirst")); return; }
  $("#intr-req").value = rawFromFlow(current);
  // Take the target (scheme+host+port) from the flow automatically — no manual Host/https needed.
  $("#intr-target").value = flowTargetUrl(current);
  $("#intr-h2").checked = /^HTTP\/2/i.test(current.http_version || "");
  rebuildPayloadEditors();
};

$("#intr-mark").onclick = () => {
  const ta = $("#intr-req");
  const s = ta.selectionStart, e = ta.selectionEnd;
  if (s === e) { say(t("js.intrSelectText")); return; }
  const v = ta.value;
  ta.value = v.slice(0, s) + "§" + v.slice(s, e) + "§" + v.slice(e);
  rebuildPayloadEditors();
};

$("#intr-req").oninput = debounce(rebuildPayloadEditors, 200);
$("#intr-attack").onchange = rebuildPayloadEditors;

async function intruderStart() {
  const pos = countPositions($("#intr-req").value);
  if (pos === 0) { say(t("js.intrNeedPosition")); return; }
  const tgt = parseTarget($("#intr-target").value);
  if (!tgt.host) { say(t("js.intrTargetEmpty")); return; }
  const bad = badNum(["#intr-delay", "#intr-jitter", "#intr-conc"]) || badNum(["#intr-timeout"], true) || psetBad();
  if (bad) { sayBad(bad); return; }
  const { gen } = project;
  const payload = {
    request_text: $("#intr-req").value,
    scheme: tgt.scheme,
    host: tgt.host,
    port: tgt.port,
    attack: currentAttack(),
    payload_sets: getPayloadSets(),
    payload_specs: getPayloadSpecs(),
    grep_extract: linesOf($("#intr-extract").value),
    delay_ms: numText($("#intr-delay").value) || 0,
    jitter_ms: numText($("#intr-jitter").value) || 0,
    concurrency: numText($("#intr-conc").value) || 10,
    timeout: numText($("#intr-timeout").value, true) || 15,
    verify_tls: $("#intr-verify").checked,
    follow_redirects: $("#intr-follow").checked,
    http2: $("#intr-h2").checked,
    grep: linesOf($("#intr-grep").value),
    use_jar: $("#intr-jar").checked,
    save_history: $("#intr-hist").checked,
  };
  const res = await fetch("/api/intruder/start", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (startedElsewhere(gen)) return;
  if (!res.ok) { say(t("js.startFailedPrefix") + (agDetail(data) || JSON.stringify(data))); return; }
  intrFollow(data.job_id);
}

function intrFollow(id) {
  clearTimeout(intr.poll);      // also of a cancelled attack whose last answers were still awaited
  intr.jobId = id;
  intr.results = [];
  intr.selIdx = null;
  intr.shown = INTR_ROWS;
  $("#intr-detail").textContent = "";
  $("#intr-start").disabled = true;
  $("#intr-cancel").disabled = false;
  pollIntruder();
}

async function pollIntruder() {
  const id = intr.jobId;
  if (!id) return;
  const res = await fetch("/api/intruder/status/" + id).catch(() => null);
  const got = res ? await res.json().catch(() => null) : null;
  if (intr.jobId !== id) return;      // another attack was started meanwhile
  const data = res && res.ok ? got : null;
  if (!data && !(res && jobOver(res.status))) {
    stateLine("#intr-progress", () => jobRetry(got));
    intr.poll = setTimeout(pollIntruder, POLL_RETRY_MS);
    return;
  }
  if (!data) {      // the engine does not know the job any more: free the buttons instead of leaving them locked
    stateLine("#intr-progress", () => jobGone(res.status, got));
    $("#intr-start").disabled = false;
    $("#intr-cancel").disabled = true;
    return;
  }
  intr.results = data.results;
  ensureGrepUI(data.grep_terms || []);
  ensureExtractUI(data.extract || []);
  intrProgress(data);
  renderIntrTable();
  // a cancel stops new requests; the answers of those already sent still come
  if (data.state === "running" || data.finished === false) intr.poll = setTimeout(pollIntruder, 500);
  if (data.state !== "running") {
    $("#intr-start").disabled = false;
    $("#intr-cancel").disabled = true;
  }
}

function intrProgress(d) {
  stateLine("#intr-progress", () => `${t("istate." + d.state, null, d.state)} · ${d.done}/${d.total}` +
    (d.state !== "running" && d.in_flight ? " · " + t("js.intrInFlight", { n: d.in_flight }) : "") + (d.stopped ? " · " + d.stopped : ""));
}

$("#intr-start").onclick = intruderStart;
$("#intr-cancel").onclick = async () => {
  if (!intr.jobId) return;
  await fetch("/api/intruder/cancel/" + intr.jobId, { method: "POST" });
};

for (const th of document.querySelectorAll("#intr-table th")) {
  th.onclick = () => {
    const key = th.dataset.sort;
    if (intr.sort.key === key) intr.sort.dir *= -1;
    else intr.sort = { key, dir: 1 };
    renderIntrTable();
  };
}
["#intr-f-status", "#intr-f-min", "#intr-f-max"].forEach((s) => $(s).oninput = debounce(renderIntrTable, 150));
$("#intr-f-err").onchange = renderIntrTable;

function grepLabel(t2) {      // spaces at the ends count in a search: show them
  const s = t2.replace(/^\s+|\s+$/g, (m) => "␣".repeat(m.length));
  return s.length > 12 ? s.slice(0, 12) + "…" : s;
}

// Build dynamic column headers + filter dropdowns from the grep terms.
function ensureGrepUI(terms) {
  const same = terms.length === intr.grepTerms.length && terms.every((t2, i) => t2 === intr.grepTerms[i]);
  if (same) return;
  intr.grepTerms = terms.slice();
  intr.grepFilter = {};

  const headRow = document.querySelector("#intr-table thead tr");
  headRow.querySelectorAll("th.grep-col").forEach((th) => th.remove());
  terms.forEach((t2, i) => {
    const th = document.createElement("th");
    th.className = "grep-col";
    th.dataset.sort = "grep:" + i;
    th.title = t2;
    th.textContent = "" + grepLabel(t2);
    th.onclick = () => {
      const key = th.dataset.sort;
      if (intr.sort.key === key) intr.sort.dir *= -1;
      else intr.sort = { key, dir: 1 };
      renderIntrTable();
    };
    headRow.insertBefore(th, headRow.querySelector("th.ex-col"));      // the cells: grep first, then extract
  });

  const fc = $("#intr-grep-filters");
  fc.innerHTML = "";
  terms.forEach((t2, i) => {
    intr.grepFilter[i] = "all";
    const sel = document.createElement("select");
    sel.className = "grep-filt";
    sel.title = t2;
    const lbl = escapeHtml(grepLabel(t2));
    sel.innerHTML =
      `<option value="all">${lbl}: ${escapeHtml(t("js.grepAll"))}</option>` +
      `<option value="yes">${lbl}: ${escapeHtml(t("js.grepYes"))}</option>` +
      `<option value="no">${lbl}: ${escapeHtml(t("js.grepNo"))}</option>`;
    sel.onchange = () => { intr.grepFilter[i] = sel.value; renderIntrTable(); };
    fc.appendChild(sel);
  });
}

function ensureExtractUI(rxs) {
  const same = rxs.length === intr.extract.length && rxs.every((x, i) => x === intr.extract[i]);
  if (same) return;
  intr.extract = rxs.slice();
  const headRow = document.querySelector("#intr-table thead tr");
  headRow.querySelectorAll("th.ex-col").forEach((th) => th.remove());
  rxs.forEach((rx, i) => {
    const th = el("th", { class: "ex-col", title: rx, text: "⇲ " + grepLabel(rx) });
    th.dataset.sort = "ex:" + i;
    th.onclick = () => {
      const key = th.dataset.sort;
      if (intr.sort.key === key) intr.sort.dir *= -1;
      else intr.sort = { key, dir: 1 };
      renderIntrTable();
    };
    headRow.appendChild(th);
  });
}

function passFilter(r) {
  if ($("#intr-f-err").checked && !r.error) return false;
  const sf = $("#intr-f-status").value.trim();
  if (sf) {
    const prefixes = sf.split(",").map((x) => x.trim()).filter(Boolean);
    const s = r.status != null ? String(r.status) : "";
    if (!prefixes.some((p) => s.startsWith(p))) return false;
  }
  const len = (sel) => ($(sel).value === "" ? NaN : Number($(sel).value));      // a number field: "1e3" is 1000
  const mn = len("#intr-f-min"), mx = len("#intr-f-max");
  if (!Number.isNaN(mn) && (r.length == null || r.length < mn)) return false;
  if (!Number.isNaN(mx) && (r.length == null || r.length > mx)) return false;
  // grep column filters
  for (const gi in intr.grepFilter) {
    const mode = intr.grepFilter[gi];
    if (mode === "all") continue;
    const has = !!(r.grep && r.grep[gi]);
    if (mode === "yes" && !has) return false;
    if (mode === "no" && has) return false;
  }
  return true;
}

function renderIntrTable() {
  const tbody = $("#intr-tbody");
  const { key, dir } = intr.sort;
  const rows = intr.results.filter(passFilter).slice().sort((a, b) => {
    let x, y;
    if (typeof key === "string" && key.indexOf("grep:") === 0) {
      const gi = +key.slice(5);
      x = (a.grep && a.grep[gi]) ? 1 : 0;
      y = (b.grep && b.grep[gi]) ? 1 : 0;
    } else if (typeof key === "string" && key.indexOf("ex:") === 0) {
      const ei = +key.slice(3);
      x = (a.extract && a.extract[ei]) || "";
      y = (b.extract && b.extract[ei]) || "";
    } else {
      x = a[key]; y = b[key];
      if (key === "payloads") { x = (x || []).join(","); y = (y || []).join(","); }
      if (x == null) x = key === "error" ? "" : -Infinity;
      if (y == null) y = key === "error" ? "" : -Infinity;
    }
    if (x < y) return -1 * dir;
    if (x > y) return 1 * dir;
    return 0;
  });
  if (!rows.length) { if (intr.results.length) noRows("#intr-tbody", 6, "intr.noMatch"); else { tbody.innerHTML = ""; intr.trs = new Map(); } return; }
  keepFocus(tbody, () => intrDrawRows(tbody, rows), () => tbody.lastElementChild);
  intrMark();
}
// A click changes the marked row only, and a poll adds the new rows: drawing thousands again each time blocked the page.
function intrMark() {
  const row = intr.trs.get(intr.selIdx), tr = row ? row.tr : null;
  if (intr.selTr === tr) return;
  if (intr.selTr) markRow(intr.selTr, false);
  if (tr) markRow(tr, true);
  intr.selTr = tr;
}
function intrDrawRows(tbody, rows) {
  const had = intr.trs, trs = intr.trs = new Map(), cols = JSON.stringify([intr.grepTerms, intr.extract]);
  for (const r of rows.slice(0, intr.shown)) {      // a row that says the same keeps its node
    const was = had.get(r.index), sig = cols + JSON.stringify([r.payloads, r.status, r.length, r.duration_ms, r.error, r.grep, r.extract]);
    if (was && was.sig === sig) { trs.set(r.index, was); continue; }
    const tr = document.createElement("tr");
    tr.dataset.key = "r:" + r.index;
    const pl = (r.payloads || []).join(" | ");
    let grepCells = "";
    for (let i = 0; i < intr.grepTerms.length; i++) {
      const has = !!(r.grep && r.grep[i]);
      grepCells += `<td class="grep-cell ${has ? "g-yes" : "g-no"}" title="${escapeHtml(intr.grepTerms[i])}">${has ? "✓" : "✗"}</td>`;
    }
    tr.innerHTML = `
      <td>${escapeHtml(r.index)}</td>
      <td title="${escapeHtml(pl)}">${escapeHtml(pl)}</td>
      <td class="${r.error ? "s-err" : statusClass(r.status)}">${r.error ? "ERR" : escapeHtml(r.status ?? "—")}</td>
      <td class="num">${escapeHtml(r.length ?? "—")}</td>
      <td class="num">${r.duration_ms != null ? Math.round(r.duration_ms) : "—"}</td>
      <td title="${escapeHtml(r.error || "")}">${escapeHtml(r.error || "")}</td>${grepCells}${
        intr.extract.map((_, i) => {
          const v = r.extract ? r.extract[i] : null;
          return `<td class="ex-cell" title="${escapeHtml(v ?? "")}">${escapeHtml(v ?? "—")}</td>`;
        }).join("")}`;
    tr.onclick = () => showIntrDetail(r.index);
    trs.set(r.index, { sig, tr });
  }
  const nodes = [...trs.values()].map((x) => x.tr), left = rows.length - nodes.length;
  if (left > 0) {      // sorting and filtering work on all results, only the drawing stops here
    const more = el("button", { type: "button", text: t("js.intrMore", { n: Math.min(left, INTR_ROWS), left }) });
    more.onclick = () => { intr.shown += INTR_ROWS; renderIntrTable(); };
    nodes.push(el("tr", { "data-key": "more" }, el("td", { colspan: String(6 + intr.grepTerms.length + intr.extract.length) }, more)));
  }
  placeRows(tbody, nodes);
}

async function showIntrDetail(index) {
  intr.selIdx = index;
  intrMark();
  const job = intr.jobId;
  const res = await fetch(`/api/intruder/result/${job}/${index}`);
  if (!res.ok) return;
  const data = await res.json();
  if (intr.selIdx !== index || intr.jobId !== job) return;      // another row or attack was chosen meanwhile
  $("#intr-detail-idx").textContent = `#${index}`;
  intr.detail = data;
  intrDetail();
}
function intrDetail() {
  const data = intr.detail, row = (intr.results || []).find((r) => r.index === intr.selIdx);
  if (!data || intr.selIdx == null) return;
  const notes = row && row.session ? row.session.map((n) => "# session: " + n).join("\n") + "\n\n" : "";
  $("#intr-detail").textContent = notes +
    "=== " + t("js.reqSection") + " ===\n" + data.request + "\n\n=== " + t("js.respSection") + " ===\n" + data.response;
}

// ---- OAST --------------------------------------------------------------
const oast = { poll: null, selIdx: null, lastCount: 0, polling: false, last: null };

function setOastButtons(active, polling) {
  oast.polling = !!polling;
  $("#oast-start").disabled = active;
  $("#oast-stop").disabled = !active;
  $("#oast-gen").disabled = !active;
  $("#oast-pause").disabled = !active;
  $("#oast-pause").textContent = polling ? t("oast.pause") : t("oast.resume");
  $("#oast-server").disabled = active;
  $("#oast-token").disabled = active;
  $("#oast-backend").disabled = active;
}

// Switch the default server when the OOB backend changes (ignored while active).
$("#oast-backend").onchange = () => {
  $("#oast-server").value = $("#oast-backend").value === "collaborator" ? "oastify.com" : "oast.pro";
};

function renderOastUrls(urls) {
  const ul = $("#oast-urls");
  ul.innerHTML = "";
  for (const u of urls) {
    // Backwards tolerant: u may be a plain string or a {url, note, hits} record.
    const url = typeof u === "string" ? u : u.url;
    const note = typeof u === "string" ? "" : (u.note || "");
    const hits = typeof u === "string" ? 0 : (u.hits || 0);
    const li = document.createElement("li");
    li.textContent = url + (hits ? ` · ${hits}×` : "") + (note ? ` · ${note}` : "");
    li.onclick = () => {
      copyText(url);
      const s = document.createElement("span");
      s.className = "copied"; s.textContent = t("js.copied");
      li.appendChild(s);
      setTimeout(() => s.remove(), 1200);
    };
    ul.appendChild(li);
  }
}

function renderOastTable(interactions) {
  const tbody = $("#oast-tbody");
  if (!interactions.length) { tbody.innerHTML = ""; return; }
  keepFocus(tbody, () => oastDrawRows(tbody, interactions));
}
function oastDrawRows(tbody, interactions) {
  tbody.innerHTML = "";
  // newest on top
  for (const it of [...interactions].reverse()) {
    const tr = document.createElement("tr");
    tr.dataset.key = "hit:" + it.index;
    if (it.index === oast.selIdx) markRow(tr, true);
    if (it.matched) tr.classList.add("oast-matched");
    const t2 = it.timestamp ? it.timestamp.replace("T", " ").slice(0, 19) : "";
    tr.innerHTML = `
      <td>${escapeHtml(it.index)}</td>
      <td class="p-${escapeHtml(it.protocol)}">${escapeHtml(it.protocol)}</td>
      <td>${escapeHtml(it.q_type || "—")}</td>
      <td>${escapeHtml(it.remote_address || "—")}</td>
      <td>${escapeHtml(t2)}</td>
      <td title="${escapeHtml(it.full_id)}">${escapeHtml(it.token || "—")}</td>
      <td title="${escapeHtml(it.note || "")}">${escapeHtml(truncate(it.note || "—", 28))}</td>`;
    tr.onclick = () => showOastDetail(it.index);
    tbody.appendChild(tr);
  }
}

function applyOastStatus(data) {
  oast.last = data;
  setOastButtons(data.active, data.polling);
  if (data.backend) $("#oast-backend").value = data.backend;
  renderOastUrls(data.urls || []);
  renderOastTable(data.interactions || []);
  $("#oast-count").textContent = data.count || 0;
  let state = data.active ? (data.polling ? t("js.oastListening") : t("js.oastPaused")) : t("js.oastClosed");
  if (data.correlation_id) state += ` · ${data.backend || "interactsh"} · ${data.server}`;
  if (data.error) state += ` · ⚠ ${data.error}`;
  $("#oast-state").textContent = state;
  oast.lastCount = data.count || 0;
}

async function oastStatus() {
  const res = await fetch("/api/oast/status");
  if (res.ok) applyOastStatus(await res.json());
}

async function oastShow() {
  await oastStatus();
  if ($("#oast-stop").disabled === false) startOastPolling();
}

$("#oast-start").onclick = async () => {
  $("#oast-start").disabled = true;
  stateLine("#oast-state", () => t("js.oastRegistering"));
  const res = await fetch("/api/oast/start", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ backend: $("#oast-backend").value, server: $("#oast-server").value.trim(), token: $("#oast-token").value.trim() }),
  }).catch(() => null);
  const data = res ? await res.json().catch(() => ({})) : DOWN;
  if (!res || !res.ok) { stateLine("#oast-state", () => "⚠ " + (agDetail(data) || t("js.startFailed"))); $("#oast-start").disabled = false; return; }
  oast.selIdx = null; $("#oast-detail").textContent = "";
  applyOastStatus(data);
  startOastPolling();
};

$("#oast-stop").onclick = async () => {
  stopOastPolling();
  $("#oast-stop").disabled = true;
  stateLine("#oast-state", () => t("js.oastStopping"));
  const { data } = await ssJson("/api/oast/stop", "POST");
  await oastStatus();
  if (data.last_poll === false) stateLine("#oast-state", () => t("js.oastClosed") + " · ⚠ " + t("js.oastLastPollFailed"));
};

$("#oast-gen").onclick = async () => {
  const res = await fetch("/api/oast/generate", { method: "POST" });
  const data = await res.json();
  if (res.ok) { copyText(data.url); oastStatus(); }
};

$("#oast-pause").onclick = async () => {
  const polling = oast.polling;
  await fetch("/api/oast/" + (polling ? "pause" : "resume"), { method: "POST" });
  oastStatus();
};

function startOastPolling() {
  stopOastPolling();
  oast.poll = setInterval(oastStatus, 3000);
}
function stopOastPolling() {
  if (oast.poll) { clearInterval(oast.poll); oast.poll = null; }
}

async function showOastDetail(index) {
  oast.selIdx = index;
  const res = await fetch("/api/oast/interaction/" + index);
  if (!res.ok) return;
  const d = await res.json();
  if (oast.selIdx !== index) return;      // another row was chosen meanwhile
  $("#oast-detail-idx").textContent = `#${index} · ${d.protocol}`;
  let out = t("js.oastDProtocol") + `${d.protocol}\n`;
  if (d.q_type) out += t("js.oastDType") + `${d.q_type}\n`;
  out += t("js.oastDSrcip") + `${d.remote_address}\n` + t("js.oastDTime") + `${d.timestamp}\n` + t("js.oastDFullid") + `${d.full_id}\n`;
  out += t("js.oastDToken") + `${d.token || "—"}\n` + t("js.oastDMatched") + `${d.matched ? "✓" : "—"}\n`;
  if (d.note) out += t("js.oastDNote") + `${d.note}\n`;
  out += `\n=== ` + t("js.rawRequestSection") + ` ===\n${d.raw_request || t("js.noneParen")}`;
  if (d.raw_response) out += `\n\n=== ` + t("js.rawResponseSection") + ` ===\n${d.raw_response}`;
  $("#oast-detail").textContent = out;
  for (const tr of $("#oast-tbody").querySelectorAll("tr")) {
    markRow(tr, !!tr.firstElementChild && tr.firstElementChild.textContent === String(index));
  }
}

// Repeater "OOB payload" button: generate an OAST payload URL and inject it into
// the request at the cursor (the "header inject point"). The proxy/intercept flow
// is untouched; this only edits the Repeater request text and copies the payload.
// The OAST session (OAST tab) must be started first.

function insertAtCursor(ta, text) {
  ta.focus();
  const start = ta.selectionStart ?? ta.value.length;
  const end = ta.selectionEnd ?? ta.value.length;
  ta.value = ta.value.slice(0, start) + text + ta.value.slice(end);
  const pos = start + text.length;
  ta.selectionStart = ta.selectionEnd = pos;
  ta.dispatchEvent(new Event("input", { bubbles: true }));      // what listens to typing (the coloured layer, saving) sees it
}

$("#rep-oob").onclick = async () => {
  const note = `${$("#rep-target").value.trim()} ${($("#rep-raw").value.split("\n")[0] || "").trim()}`.trim() || "Repeater";
  const res = await fetch("/api/oast/generate", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ note }),
  });
  const data = await res.json();
  if (!res.ok) {
    sayFor("#rep-oob-state", "⚠ " + t("js.oastNoSession"), 5000);
    return;
  }
  const target = $("#rep-raw");
  insertAtCursor(target, data.url);
  repSaveActive();
  copyText(data.url);
  sayFor("#rep-oob-state", t("js.oastInserted") + " · " + data.url, 4000);
  if (oast.last) oastStatus();   // refresh the OAST payload list if it is open
};

// ---- Raw ---------------------------------------------------------------
function rawHints() {
  return {
    crlf: t("js.rawHintCrlf"),
    lf: t("js.rawHintLf"),
    escape: t("js.rawHintEscape"),
  };
}
function rawHint() { $("#raw-mode-hint").textContent = rawHints()[$("#raw-mode").value]; }
$("#raw-mode").onchange = rawHint;

function b64ToBytes(b64) {
  const bin = atob(b64 || "");
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}
function bytesToLatin1(arr) {
  let s = "";
  for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
  return s;
}
function bytesToHex(arr, per = 16) {
  let out = "";
  for (let off = 0; off < arr.length; off += per) {
    const slice = arr.subarray(off, off + per);
    const hex = [...slice].map((b) => b.toString(16).padStart(2, "0")).join(" ");
    const asc = [...slice].map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
    out += off.toString(16).padStart(8, "0") + "  " + hex.padEnd(per * 3 - 1) + "  " + asc + "\n";
  }
  return out;
}
function renderBytes(b64) {
  const arr = b64ToBytes(b64);
  return $("#raw-hex").checked ? bytesToHex(arr) : bytesToLatin1(arr);
}

async function rawSend() {
  const h2 = $("#raw-httpver").value === "2";      // the HTTP/2 boxes are hidden, not cleared, in HTTP/1.1 mode
  const rounds = h2 && $("#raw-smuggle").checked, again = !h2 && numText($("#raw-repeat").value) !== 1;
  const bad = badNum(["#raw-port", "#raw-delay", ...(rounds ? ["#raw-rounds"] : []), ...(h2 ? [] : ["#raw-pause", "#raw-repeat"]),
    ...(again ? ["#raw-repeat-delay", "#raw-after-wait"] : [])]) || badNum(["#raw-timeout", "#raw-idle", ...(again ? ["#raw-max-seconds"] : [])], true);
  if (bad) { stateLine("#raw-state", bad); return; }
  const btn = $("#raw-send"), { gen } = project;
  btn.disabled = true; stateLine("#raw-state", () => t("js.sending"));
  const payload = {
    host: $("#raw-host").value.trim(),
    port: numText($("#raw-port").value) || 80,
    tls: $("#raw-tls").checked,
    http_version: $("#raw-httpver").value,
    h2_malformed: h2 && $("#raw-malformed").checked,
    smuggle: h2 && $("#raw-smuggle").checked,
    rounds: numText($("#raw-rounds").value) || 1,
    mode: $("#raw-mode").value,
    request1: $("#raw-req1").value,
    request2: $("#raw-req2").value,
    timeout: numText($("#raw-timeout").value, true) || 10,
    read_idle: numText($("#raw-idle").value, true) || 1,
    delay_ms: numText($("#raw-delay").value) || 0,
    sni: $("#raw-sni").value.trim() || null,
    sequential: $("#raw-seq").checked,
    pause_ms: numText($("#raw-pause").value) || 0,
    pause_marker: $("#raw-pause-marker").value,
  };
  const repeat = h2 ? 1 : numText($("#raw-repeat").value) || 1;
  if (repeat > 1) {
    Object.assign(payload, {
      repeat,
      repeat_delay_ms: numText($("#raw-repeat-delay").value) || 0,
      max_seconds: numText($("#raw-max-seconds").value, true) || 0,
      stop_regex: $("#raw-stop-regex").value,
      stop_on: $("#raw-stop-on").value,
      stop_ignore_case: $("#raw-stop-icase").checked,
      stop_negate: $("#raw-stop-negate").checked,
      after_match_wait_ms: numText($("#raw-after-wait").value) || 0,
      continue_after_match: $("#raw-continue").checked,
      check_url: $("#raw-check-url").value.trim(),
      check_regex: $("#raw-check-regex").value,
    });
  }
  try {
    const res = await fetch("/api/raw/send", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }).catch(() => null);
    const data = res ? await res.json().catch(() => ({})) : DOWN;
    if (startedElsewhere(gen)) return;
    if (!res) { stateLine("#raw-state", () => "⚠ " + t("js.down")); return; }
    if (!res.ok) { stateLine("#raw-state", () => "⚠ " + (agDetail(data) || t("js.errorWord"))); return; }
    if (data.job_id) { await rawFollowJob(data.job_id); return; }
    renderRawResult(data);
    stateLine("#raw-state", () => data.error ? "⚠ " + data.error
      : t("js.rawConnOk", { tls: data.tls_version ? " · " + data.tls_version : "", n: data.requests.length }));
  } finally {
    if (gen === project.gen) btn.disabled = false;      // else projectChanged freed it, and it may be in use again
  }
}

let rawJobId = null;
async function rawFollowJob(jobId) {
  rawJobId = jobId;
  const cancel = $("#raw-cancel"), { gen } = project;
  cancel.hidden = false; cancel.disabled = false;
  let j = null;
  try {
    for (;;) {
      const res = await fetch("/api/raw/jobs/" + encodeURIComponent(jobId)).catch(() => null);
      const got = res ? await res.json().catch(() => null) : null;
      if (gen !== project.gen) return;      // another project: its screen does not show this job
      if (res && jobOver(res.status)) { stateLine("#raw-state", () => jobGone(res.status, got)); return; }
      if (!res || !res.ok || !got) {
        stateLine("#raw-state", () => jobRetry(got));
        await new Promise((r) => setTimeout(r, POLL_RETRY_MS));
        continue;
      }
      j = got;
      stateLine("#raw-state", () => t("js.rawRunning", {
        round: j.round, repeat: j.repeat, matches: j.matches, sec: Math.round(j.elapsed),
        wait: j.waiting ? t("js.rawWaiting") : "" }));
      renderRawJob(j);
      if (j.state !== "running") break;
      await new Promise((r) => setTimeout(r, 700));
    }
  } finally {
    if (rawJobId === jobId) { cancel.hidden = true; rawJobId = null; }
  }
  const key = j.error ? "js.rawDoneError" : j.solved ? "js.rawDoneSolved"
    : j.stopped === "matched" ? "js.rawDoneMatched" : j.stopped === "cancelled" ? "js.rawDoneCancelled"
    : j.stopped === "max_seconds" ? "js.rawDoneMax" : "js.rawDoneExhausted";
  stateLine("#raw-state", () => (j.error ? "⚠ " : "") + t(key, { round: j.round, matches: j.matches }) + (j.error ? ": " + j.error : "")
    + (j.stop_unsure ? " · ⚠ " + t("js.rawStopUnsure", { n: j.stop_unsure }) : "") + (j.check_url && j.check_matched === false ? " · " + t("js.rawCheckNo") : "") + (j.check_error ? " · " + t("js.rawCheckErr") + ": " + j.check_error : ""));
  // final: full round table
  try {
    const full = await (await fetch("/api/raw/jobs/" + encodeURIComponent(jobId) + "?full=true")).json();
    if (gen === project.gen) renderRawJob(full);
  } catch (e) { /* keep the last render */ }
}

let rawRedraw = null;      // draws what #raw-results shows again (hex toggle, language switch)
// Repeat job view: round table (textContent only) + the matched responses.
function renderRawJob(j) {
  rawRedraw = () => renderRawJob(j);
  const box = $("#raw-results");
  box.textContent = "";
  const tbl = document.createElement("table");
  const hr = tbl.insertRow();
  for (const h of [t("js.rawRoundsHead"), "#", t("js.respLabel"), "Content-Type", "B", "ms", t("js.rawMatchedWord")]) {
    const th = document.createElement("th"); th.textContent = h; hr.appendChild(th);
  }
  for (const row of j.rows) {
    const infos = row.responses.length ? row.responses : [null];
    for (const r of infos) {
      const tr = tbl.insertRow();
      const cells = [row.round, r ? r.index : "", (r && (r.status_line || r.error)) || row.error || "", r ? r.content_type : "",
        r ? r.size : "", r ? r.duration_ms : "", row.matched ? "✓" : row.stop_note ? "?" : ""];
      for (const c of cells) { const td = tr.insertCell(); td.textContent = String(c); }
      const code = r && /^HTTP\/[\d.]+ (\d{3})\b/.exec(r.status_line);
      if (code) tr.cells[2].className = statusClass(code[1]);
      if (row.stop_note) tr.cells[6].title = row.stop_note;
      if (row.matched) tr.className = "hit";
    }
  }
  box.appendChild(tbl);
  for (const m of j.match_results) {
    const div = document.createElement("div"); div.className = "raw-result";
    const h = document.createElement("div"); h.className = "rhead";
    h.textContent = t("js.rawMatchedWord") + " · " + t("js.rawRoundsHead") + " " + m.round;
    div.appendChild(h);
    m.responses_base64.forEach((b64, i) => {
      const pre = document.createElement("pre");
      const part = (m.responses_part || [])[i];
      pre.textContent = "# " + (i + 1) + (part ? " · " + t("js.respPart", { from: part[0], to: part[1], all: part[2] }) : "") + "\n" + renderBytes(b64);
      div.appendChild(pre);
    });
    box.appendChild(div);
  }
}

$("#raw-cancel").onclick = async () => {
  if (!rawJobId) return;
  $("#raw-cancel").disabled = true;
  const res = await fetch("/api/raw/jobs/" + encodeURIComponent(rawJobId) + "/cancel", { method: "POST" }).catch(() => null);
  if (!res || !res.ok) $("#raw-cancel").disabled = false;      // it still runs: it can be pressed again
};

function renderRawResult(data) {
  rawRedraw = () => renderRawResult(data);
  const box = $("#raw-results");
  box.innerHTML = "";
  if (data.error) {
    const d = document.createElement("div");
    d.className = "raw-result"; d.innerHTML = `<div class="rhead err">${escapeHtml(data.error)}</div>`;
    box.appendChild(d);
  }
  for (const r of data.requests) {
    const div = document.createElement("div");
    div.className = "raw-result";
    const title = r.label ? escapeHtml(r.label) : escapeHtml(t("js.requestHash", { n: r.index + 1 }));
    let head = `<span>${title}</span><span>${escapeHtml(t("js.sentLabel"))}${escapeHtml(r.sent_size)} B</span>` +
      `<span>${escapeHtml(t("js.respLabel"))}${escapeHtml(r.response_size)} B</span><span>${Math.round(r.duration_ms)} ms</span>`;
    if (r.response_truncated) head += `<span class="err">${escapeHtml(t("js.respPart", { from: 0, to: b64ToBytes(r.response_base64).length, all: r.response_size }))}</span>`;
    if (r.send_error) head += `<span class="err">${escapeHtml(t("js.sendErr"))}${escapeHtml(r.send_error)}</span>`;
    if (r.recv_error) head += `<span class="err">${escapeHtml(t("js.recvErr"))}${escapeHtml(r.recv_error)}</span>`;
    const pre = document.createElement("pre");
    pre.textContent = renderBytes(r.response_base64);
    const sent = document.createElement("details");
    sent.open = true;   // show the sent request visibly (readable; use the "hex dump" box for hex)
    sent.innerHTML = `<summary>${escapeHtml(t("js.rawSentSummary", { size: r.sent_size }))}</summary>`;
    const spre = document.createElement("pre");
    spre.className = "sent";
    spre.textContent = renderBytes(r.sent_base64);
    sent.appendChild(spre);
    const h = document.createElement("div"); h.className = "rhead"; h.innerHTML = head;
    div.appendChild(h); div.appendChild(pre); div.appendChild(sent);
    box.appendChild(div);
  }
}

$("#raw-send").onclick = rawSend;
$("#raw-httpver").onchange = () => {
  const h2 = $("#raw-httpver").value === "2";
  if (h2) $("#raw-tls").checked = true;      // h2 ALPN → TLS zorunlu
  $("#raw-tls").disabled = h2;
  $("#raw-malformed-wrap").style.display = h2 ? "" : "none";
  $("#raw-smuggle-wrap").style.display = h2 ? "" : "none";
  $("#raw-rounds-wrap").style.display = (h2 && $("#raw-smuggle").checked) ? "" : "none";
  stateLine("#raw-state", () => h2 ? t("js.rawH2State") : "");
  $("#raw-h1-opts").style.display = h2 ? "none" : "";   // pause / sequential: HTTP/1.1 only
  $("#raw-repeat-card").hidden = h2;   // repeat: HTTP/1.1 only
};
$("#raw-malformed").onchange = () => {
  stateLine("#raw-state", () => $("#raw-malformed").checked
    ? t("js.rawMalformedOn")
    : t("js.rawMalformedOff"));
};
$("#raw-smuggle").onchange = () => {
  const on = $("#raw-smuggle").checked;
  $("#raw-rounds-wrap").style.display = on ? "" : "none";
  stateLine("#raw-state", () => on ? t("js.rawSmuggleOn") : "");
};
$("#raw-hex").onchange = () => { if (rawRedraw) rawRedraw(); };
rawHint();

// ---- Race --------------------------------------------------------------
let lastRaceData = null;
const raceSel = { idx: null };

// Load the selected History/Repeater request: all headers + body verbatim,
// request line HTTP/1.1; target host/port/scheme from the flow (do not trust the Host line).
// In the body, a "---" line (it separates requests) and § (it marks a payload position) are written as byte markers.
function raceRawFromFlow(f) {
  if (f.source === "raw") return bodyForEditor(f.req_body, []);
  const line = `${f.method} ${f.path} HTTP/1.1`;
  const hdr = editorHeaders(f).map(([k, v]) => `${k}: ${v}`).join("\n");
  const body = bodyForEditor(f.req_body, f.req_headers)      // binary parts as {{hex:...}}
    .replace(/§/g, "{{hex:c2a7}}").replace(/^---(?=[ \t]*\r?$)/gm, "{{hex:2d}}--");
  return line + "\n" + hdr + "\n\n" + body;
}

builtinListsFill($("#race-builtin"), (items) => {
  const ta = $("#race-payloads");
  const cur = ta.value.replace(/\n+$/, "");
  ta.value = (cur ? cur + "\n" : "") + items.join("\n");
});

// Append the selected request to the group (requests are separated by "---").
$("#race-add").onclick = () => {
  if (!current) { say(t("js.selectFlowFirst")); return; }
  const cur = $("#race-req").value;            // as typed: line breaks at its end belong to the body
  $("#race-req").value = cur.trim() ? cur + "\n---\n" + raceRawFromFlow(current) : raceRawFromFlow(current);
  if (!$("#race-host").value.trim()) {
    $("#race-host").value = current.host;
    $("#race-port").value = current.port;
    $("#race-tls").checked = current.scheme === "https";
  }
};

$("#race-load").onclick = () => {
  if (!current) { say(t("js.selectFlowFirst")); return; }
  $("#race-req").value = raceRawFromFlow(current);
  $("#race-host").value = current.host;
  $("#race-port").value = current.port;
  $("#race-tls").checked = current.scheme === "https";
  $("#race-sni").value = "";
};

async function raceRun() {
  const bad = badNum(["#race-port", "#race-count", "#race-prefix"]) || badNum(["#race-timeout", "#race-idle"], true);
  if (bad) { stateLine("#race-state", bad); return; }
  const btn = $("#race-run"), { gen } = project;
  btn.disabled = true; stateLine("#race-state", () => t("js.raceRunning"));
  const payload = {
    host: $("#race-host").value.trim(),
    port: numText($("#race-port").value) || (($("#race-tls").checked) ? 443 : 80),
    tls: $("#race-tls").checked,
    sync_mode: $("#race-sync").value,
    request: $("#race-req").value,
    count: numText($("#race-count").value) || 20,
    payloads: $("#race-payloads").value.split("\n").map((x) => x.replace(/\r$/, "")).filter((x) => x !== ""),
    timeout: numText($("#race-timeout").value, true) || 10,
    read_idle: numText($("#race-idle").value, true) || 1,
    prefix_delay_ms: numText($("#race-prefix").value) || 0,
    sni: $("#race-sni").value.trim() || null,
    use_jar: $("#race-jar").checked,
  };
  try {
    const res = await fetch("/api/race/run", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }).catch(() => null);
    const data = res ? await res.json().catch(() => ({})) : {};
    if (gen !== project.gen) return;      // the run belongs to the project before
    if (!res) { stateLine("#race-state", () => "⚠ " + t("js.down")); return; }
    if (!res.ok) { stateLine("#race-state", () => "⚠ " + (agDetail(data) || t("js.errorWord"))); return; }
    lastRaceData = data;
    raceSel.idx = null;      // the open row belongs to the run before
    $("#race-detail").textContent = $("#race-detail-idx").textContent = "";
    renderRaceTable(data);
    raceSummary();
  } finally {
    if (gen === project.gen) btn.disabled = false;
  }
}
function raceSummary() {
  const data = lastRaceData;
  stateLine("#race-state", () => (data.error ? "⚠ " + data.error + " · " : "") + t("js.raceSummary", {
    count: data.count, majority: data.majority || "—", sync: data.sync_spread_ms.toFixed(2), distinct: data.results.filter((r) => r.distinct).length }));
}

function renderRaceTable(data) {
  const tbody = $("#race-tbody");
  tbody.innerHTML = "";
  for (const r of data.results) {
    const tr = document.createElement("tr");
    if (r.distinct) tr.classList.add("distinct");
    if (r.index === raceSel.idx) markRow(tr, true);
    tr.innerHTML = `
      <td>${escapeHtml(r.index)}</td>
      <td title="${escapeHtml(r.label || "")}">${escapeHtml((r.label || "").slice(0, 48))}</td>
      <td class="${r.error ? "s-err" : statusClass(r.status)}">${r.error ? "ERR" : escapeHtml(r.status ?? "—")}</td>
      <td class="num">${escapeHtml(r.response_size)}</td>
      <td class="num">${r.sent_offset_ms != null ? r.sent_offset_ms.toFixed(1) : "—"}</td>
      <td class="num">${r.arrival_ms != null ? r.arrival_ms.toFixed(1) : "—"}</td>
      <td>${r.distinct ? "★ " : ""}${escapeHtml(r.signature)}</td>
      <td title="${escapeHtml(r.error || r.note || "")}">${escapeHtml(r.error || r.note || "")}</td>`;
    tr.onclick = () => showRaceDetail(r.index);
    tbody.appendChild(tr);
  }
}

// What this row sent. A group or a payload list comes back as one text, its requests separated by a line; a text that does
// not split into exactly one part per request is shown whole and named so. The text has one character per byte.
const wireText = (s) => { try { return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(s, (c) => c.charCodeAt(0))); } catch { return s; } };
function raceSentOf(data, index, hex) {
  const n = data.group_size || 1, all = data.sent_request || "";
  if (n < 2) return [t(hex ? "js.raceSentHex" : "js.raceSent"), hex ? data.sent_request_hex || "" : wireText(all)];
  const parts = all.split("\r\n\r\n--- next request ---\r\n\r\n");
  if (parts.length !== n || !(index < n)) return [t("js.raceSentAll"), hex ? data.sent_request_hex || "" : wireText(all)];
  const own = parts[index];
  return [t("js.raceSentOwn"), hex ? bytesToHex(Uint8Array.from(own, (c) => (c.charCodeAt(0) > 255 ? 63 : c.charCodeAt(0)))) : wireText(own)];
}

function showRaceDetail(index) {
  raceSel.idx = index;
  const r = lastRaceData.results.find((x) => x.index === index);
  if (!r) return;
  $("#race-detail-idx").textContent =
    `#${index} · ${r.signature}` + (r.distinct ? t("js.raceDistinctSuffix") : "");
  const resp = r.response_base64
    ? bytesToLatin1(b64ToBytes(r.response_base64))
    : (r.error ? t("js.errPrefix") + r.error : t("js.noResponse"));
  const [label, sent] = raceSentOf(lastRaceData, index, $("#race-hex").checked);
  $("#race-detail").textContent =
    "=== " + label + " ===\n" + sent + "\n\n=== " + t("js.respSection") +
    (r.response_truncated ? " · " + t("js.respPart", { from: 0, to: b64ToBytes(r.response_base64).length, all: r.response_size }) : "") + " ===\n" + resp;
  for (const tr of $("#race-tbody").querySelectorAll("tr")) {
    markRow(tr, !!tr.firstElementChild && tr.firstElementChild.textContent === String(index));
  }
}

$("#race-run").onclick = raceRun;
$("#race-hex").onchange = () => { if (raceSel.idx != null) showRaceDetail(raceSel.idx); };
$("#race-sync").onchange = () => {
  const sp = $("#race-sync").value === "single-packet";
  if (sp) { $("#race-tls").checked = true; }   // h2 ALPN → TLS zorunlu
  $("#race-tls").disabled = sp;
  stateLine("#race-state", () => sp ? t("js.raceSpState") : "");
};

// ---- WebSocket ---------------------------------------------------------
const ws = { flowId: null, state: null, lastId: 0, gen: 0, poll: null };

async function wsLoadFlows() {
  const res = await fetch("/api/ws/flows");
  if (!res.ok) return;
  const data = await res.json();
  const ul = $("#ws-conn-list");
  const sig = getLang() + ws.flowId + ws.state + JSON.stringify(data.flows);
  if (sig === ws.sig) return;      // polled every 1.5 s: an unchanged list is left alone
  ws.sig = sig;
  keepFocus(ul, () => wsDrawFlows(ul, data));
}
function wsDrawFlows(ul, data) {
  ul.innerHTML = "";
  if (!data.flows.length) {
    ul.innerHTML = `<li class="hint" style="cursor:default;border:none">${escapeHtml(t("js.wsNone"))}</li>`;
  }
  for (const f of data.flows) {
    const li = document.createElement("li");
    li.dataset.key = "ws:" + f.flow_id;
    if (f.flow_id === ws.flowId) {
      markRow(li, true);
      if (f.state !== ws.state) { ws.state = f.state; wsShowState(); }      // closed since it was selected
    }
    const when = fmtTime(f.created_at);
    li.innerHTML = `
      <div class="host">${escapeHtml(vis(f.host))}:${escapeHtml(f.port)}${escapeHtml(vis(f.path))}</div>
      <div class="meta">
        <span class="ws-state-${escapeHtml(f.state)}">●</span> ${escapeHtml(f.state)} ·
        ${escapeHtml(many("js.wsMsgCount", f.msg_count))} · ${when}
      </div>`;
    li.onclick = () => { ws.url = f.url; wsSelect(f.flow_id, f.state); };
    ul.appendChild(li);
  }
}

function wsShowState() {
  $("#ws-send").disabled = ws.state !== "open";
  $("#ws-msg-head").classList.remove("off");
  $("#ws-msg-head").textContent =
    `${ws.flowId.slice(0, 8)}… · ${ws.state}` + (ws.state === "open" ? t("js.wsInjectActive") : t("js.wsConnClosed"));
}

function wsSelect(flowId, state) {
  const changed = flowId !== ws.flowId;
  ws.flowId = flowId;
  ws.state = state;
  if (changed) { ws.lastId = 0; ws.gen = (ws.gen || 0) + 1; $("#ws-messages").innerHTML = ""; }
  wsShowState();
  wsLoadFlows();
  wsLoadMessages(true);
}

async function wsLoadMessages(reset) {
  if (!ws.flowId) return;
  if (reset) { ws.lastId = 0; ws.gen = (ws.gen || 0) + 1; $("#ws-messages").innerHTML = ""; }
  // Polls overlap (timer, select, send): an answer may come back after another one already showed
  // its messages, after the list was cleared, or after another connection was selected.
  const flowId = ws.flowId, gen = ws.gen;
  const res = await fetch(`/api/ws/flows/${flowId}/messages?after_id=${ws.lastId}`).catch(() => null);
  if (!res || !res.ok || flowId !== ws.flowId || gen !== ws.gen) return;
  const data = await res.json().catch(() => null);
  if (!data || flowId !== ws.flowId || gen !== ws.gen) return;
  const box = $("#ws-messages"), sc = box.parentElement || box;      // the frame around the list scrolls
  const atBottom = sc.scrollHeight - sc.scrollTop - sc.clientHeight < 40;
  for (const m of data.messages || []) {
    if (m.id <= ws.lastId) continue;
    ws.lastId = m.id;
    const div = document.createElement("div");
    div.className = "ws-msg " + m.direction + (m.injected ? " injected" : "");
    div.say = () => wsDrawMessage(div, m);      // a language switch says it again
    div.say();
    box.appendChild(div);
  }
  if (atBottom) sc.scrollTop = sc.scrollHeight;
}
function wsDrawMessage(div, m) {
  const arrow = m.direction === "c2s" ? "▲" : "▼";
  const when = fmtTime(m.created_at);
  const bodyTxt = m.type === "text" && m.content.text != null
    ? m.content.text
    : t("js.wsBinary", { type: m.type, size: m.content.size, b64: m.content.base64 || "" });
  div.innerHTML = `<span class="dir">${arrow}</span>${escapeHtml(bodyTxt)}` +
    `<span class="t">${when}</span>` + (m.injected ? `<span class="inj">${escapeHtml(t("js.wsInjected"))}</span>` : "");
}

function isBase64(s) {
  s = s.replace(/\s+/g, "");
  return s.length % 4 === 0 && /^[A-Za-z0-9+/]*={0,2}$/.test(s);
}

$("#ws-refresh").onclick = wsLoadFlows;

$("#ws-send").onclick = async () => {
  if (!ws.flowId) return;
  const type = $("#ws-type").value;
  const payload = { flow_id: ws.flowId, direction: $("#ws-dir").value, type };
  const bodyVal = $("#ws-inject-body").value;
  // the engine drops what is not base64 and would send the rest: such a text is refused here
  if (type === "binary" && !isBase64(bodyVal)) { stateLine("#ws-inject-state", () => "⚠ " + t("js.badBase64")); return; }
  if (type === "binary") payload.content_base64 = bodyVal.replace(/\s+/g, "");
  else payload.content_text = bodyVal;
  stateLine("#ws-inject-state", () => t("js.sending"));
  const res = await fetch("/api/ws/inject", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }).catch(() => null);
  const data = res ? await res.json().catch(() => ({})) : {};
  if (!res || !res.ok) { stateLine("#ws-inject-state", () => "⚠ " + (agDetail(data) || t("js.errorWord"))); return; }
  // enjeksiyon durumunu yokla
  const id = data.inject_id;
  let tries = 0;
  const check = async () => {
    const r = await fetch("/api/ws/inject/" + id).catch(() => null);
    const s = r && r.ok ? await r.json().catch(() => ({ status: "error" })) : { status: "error", error: r ? "HTTP " + r.status : "" };
    if (s.status === "pending" && tries++ < 15) { setTimeout(check, 300); return; }
    stateLine("#ws-inject-state", () => ({
      done: t("js.wsSent"),
      gone: t("js.wsGone"),
      error: "⚠ " + (s.error || t("js.errorWord")),
      pending: t("js.wsTimeout"),
    }[s.status] || s.status));
    wsLoadMessages(false);
  };
  check();
  $("#ws-inject-body").value = "";
};

function startWsPolling() {
  stopWsPolling();
  ws.poll = setInterval(() => { wsLoadFlows(); wsLoadMessages(false); }, 1500);
}
function stopWsPolling() { if (ws.poll) { clearInterval(ws.poll); ws.poll = null; } }

// ---- Kopyalama ---------------------------------------------------------
async function copyText(text) {
  // Not in the desktop window: there navigator.clipboard asks QtWebEngine for a permission and pywebview's handler
  // of that request ends the whole app. execCommand asks nothing.
  const desktop = window.pywebview || /QtWebEngine/.test(navigator.userAgent);
  if (!desktop && navigator.clipboard && window.isSecureContext) {      // needs a secure context
    try { await navigator.clipboard.writeText(text); return; } catch {}
  }
  // execCommand on a temporary textarea.
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.focus(); ta.select();
  try { document.execCommand("copy"); } catch {}
  ta.remove();
}

// ---- Language switch: re-render the visible dynamic parts ---------------
window.onLangChange = () => {
  const lines = Object.entries(stateLines).filter(([sel, l]) => $(sel).textContent === l.text);      // first: what is drawn again below must not bring its status back over a newer message
  rawHint();
  renderRepTabs();
  if (current) { renderDetail(current); renderInspector(current); }
  rebuildPayloadEditors();      // keeps what was typed in them
  if (intr.results && intr.results.length) renderIntrTable();
  intrDetail();
  if (oast.last) applyOastStatus(oast.last);
  if (ser.data) { const at = ser.at; serDraw(); if (at != null && ser.data.format === "php" && ser.data.rows.length) { const v = $("#ser-value").value, ty = $("#ser-type").value; serSelect(at); $("#ser-value").value = v; $("#ser-type").value = ty; } }
  if (serBuilt) serForms("#ser-b-forms", serBuilt);
  if (rawRedraw) rawRedraw();
  for (const again of Object.values(tl.last)) if (again) again();
  if (rc.rows.length) rcRender();
  if ($("#pane-project").classList.contains("active")) { pjLoad(); nwLoad(); rpHosts(); }
  if ($("#pane-plugins").classList.contains("active")) plLoad();
  if ($("#pane-tools").classList.contains("active")) dmLoad();
  mrDraw(mrShown);
  rlSuggest(rlSuggested);
  for (const b of $("#h1-fields").querySelectorAll("button")) b.textContent = t("h1.copyOne");
  for (const [sel, l] of lines) stateLine(sel, l.say);
  if (lastRaceData) { renderRaceTable(lastRaceData); if (raceSel.idx != null) showRaceDetail(raceSel.idx); }
  loadFlows();
  icRenderToggles();
  icRenderHead(); icRenderList();      // not icSelect: it would reset an edit not yet forwarded
  if (typeof issLoad === "function") issLoad().then(issAgain);
  tgLang();
  if (typeof agLoadTables === "function") agLoadTables();
  if (ws.flowId && ws.state) wsShowState();
  for (const div of $("#ws-messages").children) if (div.say) div.say();
  ssRedraw();
  notesAgain();
  scPoll();
  if (window.bwUi) window.bwUi.lang();
};

// Auto refresh
// (not while an answer is on its way: a list that takes longer than one round would never be shown)
setInterval(() => { if ($("#autorefresh").checked && !flowBusy) loadFlows(); }, 2000);
loadFlows();

// On load, if there is an active OAST session, load it and resume polling
oastShow();

// Repeater: restore the saved tabs (one empty tab if there are none)
repLoadTabs();
for (const id of ["#rep-raw", "#rep-target"]) $(id).addEventListener("input", repPersist);
for (const id of ["#rep-verify", "#rep-follow", "#rep-h2", "#rep-updcl"]) $(id).addEventListener("change", repPersist);
// The jar checkbox is stored on the tab only once the user chooses (until then it follows the global setting).
$("#rep-jar").addEventListener("change", () => { const a = repActive(); if (a) a.useJar = $("#rep-jar").checked; repPersist(); });
$("#intr-jar").addEventListener("change", () => { $("#intr-jar").dataset.touched = "1"; });
$("#race-jar").addEventListener("change", () => { $("#race-jar").dataset.touched = "1"; });

// Load the scope / global-header config on startup.
loadScope();

// ---- Intercept ----------------------------------------------------------
// Polls the held-message queue; the editor only reloads when the selected item
// changes, so in-progress edits are never overwritten by a refresh.
// edits: held id -> { text, resp } of a message that was left with an unsent edit.
const ic = { settings: null, pending: [], selId: null, original: "", edits: new Map() };

async function icPost(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  let data = {};
  try { data = await res.json(); } catch {}
  return { ok: res.ok, data: res.status === 401 ? ENDED : data };
}

function icRenderToggles() {
  const s = ic.settings || {};
  const rq = $("#ic-toggle-req"), rs = $("#ic-toggle-resp");
  rq.textContent = t(s.requests ? "ic.reqOn" : "ic.reqOff");
  rs.textContent = t(s.responses ? "ic.respOn" : "ic.respOff");
  rq.classList.toggle("on", !!s.requests);
  rs.classList.toggle("on", !!s.responses);
  rq.setAttribute("aria-pressed", String(!!s.requests));
  rs.setAttribute("aria-pressed", String(!!s.responses));
}

function icRenderRules() {
  const s = ic.settings || {};
  $("#ic-hosts").value = (s.hosts || []).join("\n");
  $("#ic-methods").value = (s.methods || []).join(" ");
  $("#ic-skip").value = (s.skip_ext || []).join(" ");
}

function icItemLabel(it) {
  return it.phase === "request"
    ? `${it.method} ${it.url}`
    : `${it.status_code ?? ""} ← ${it.method} ${it.url}`;
}

function icRenderList() {
  const ul = $("#ic-list");
  const sig = getLang() + ic.selId + JSON.stringify(ic.pending.map((it) => [it.id, it.phase, icItemLabel(it), ic.edits.has(it.id)]));
  if (sig === ic.sig) return;      // polled every 600 ms: an unchanged queue is left alone
  ic.sig = sig;
  keepFocus(ul, icDrawList, () => ul.querySelector(".sel") || $("#ic-toggle-req"));
}
function icDrawList() {
  const ul = $("#ic-list");
  ul.innerHTML = "";
  for (const it of ic.pending) {
    const li = document.createElement("li");
    li.dataset.key = "held:" + it.id;
    if (it.id === ic.selId) markRow(li, true);
    li.innerHTML = `
      <div class="host">${escapeHtml(vis(icItemLabel(it)))}</div>
      <div class="meta"><span class="ic-phase-${escapeHtml(it.phase)}">●</span>
        ${escapeHtml(t(it.phase === "request" ? "ic.phaseReq" : "ic.phaseResp"))} · #${escapeHtml(it.id)} ·
        ${escapeHtml(fmtTime(it.created_at))}${ic.edits.has(it.id) ? " · ✎ " + escapeHtml(t("ic.unsent")) : ""}</div>`;
    li.onclick = () => icSelect(it.id);
    ul.appendChild(li);
  }
  const n = ic.pending.length;
  $("#ic-count").textContent = n ? `(${n})` : "";
  const badge = $("#ic-badge");
  badge.hidden = !n;
  badge.textContent = n;
  if (window.bwUi) window.bwUi.badges();
}

function icSelected() { return ic.pending.find((x) => x.id === ic.selId) || null; }

function icSelect(id) {
  const ed = $("#ic-editor"), left = icSelected();
  if (left && (ed.value !== ic.original || $("#ic-catch-resp").checked)) ic.edits.set(left.id, { text: ed.value, resp: $("#ic-catch-resp").checked });
  ic.selId = id;
  const it = icSelected(), edit = ic.edits.get(id);
  ic.edits.delete(id);      // it is in the editor again
  const on = !!it;
  for (const b of ["#ic-forward", "#ic-drop", "#ic-to-repeater", "#ic-revert"]) $(b).disabled = !on;
  ed.disabled = !on;
  $("#ic-catch-resp").disabled = !on || it.phase !== "request";
  $("#ic-catch-resp").checked = !!(edit && edit.resp);
  $("#ic-msg").textContent = "";
  if (!it) {
    ed.value = "";
    ic.original = "";
  } else {
    // textarea normalises CRLF to LF; keep the normalised form as the baseline.
    ed.value = it.text.replace(/\r\n/g, "\n");
    ic.original = ed.value;
    if (edit) ed.value = edit.text;
  }
  icRenderHead();
  icRenderList();
}
// The header line only (the language switch redraws this, never the editor and its unsaved edit).
function icRenderHead() {
  const it = icSelected();
  $("#ic-head").classList.toggle("off", !it);
  $("#ic-head").textContent = it
    ? `#${it.id} · ${t(it.phase === "request" ? "ic.phaseReq" : "ic.phaseResp")} · ${vis(icItemLabel(it))}`
    : t("ic.headEmpty");
}

async function icRefresh() {
  let data;
  try {
    const res = await fetch("/api/intercept");
    if (!res.ok) return;
    data = await res.json();
  } catch { return; }
  ic.settings = data.settings;
  ic.pending = data.pending || [];
  icRenderToggles();
  const held = new Set(ic.pending.map((x) => x.id));
  for (const id of new Set([ic.selId, ...ic.edits.keys()])) {
    if (id == null || held.has(id)) continue;
    if ((data.gone || []).includes(id)) say(t("ic.gone", { id }));      // else: decided, here or in another window
    ic.edits.delete(id);
  }
  if (ic.selId != null && !icSelected()) ic.selId = null;   // decided elsewhere / connection gone
  if (ic.selId == null && ic.pending.length) icSelect(ic.pending[0].id);
  else if (ic.selId == null) icSelect(null);
  else icRenderList();
}

async function icSetSettings(patch) {
  const { ok, data } = await icPost("/api/intercept/settings", patch);
  if (!ok) { stateLine("#ic-state", () => "⚠ " + (data.detail || t("js.errorWord"))); return null; }
  $("#ic-state").textContent = "";
  ic.settings = data;
  icRenderToggles();
  return data;
}

async function icDecide(action) {
  const it = icSelected();
  if (!it) return;
  let body = {};
  if (action === "forward") {
    const val = $("#ic-editor").value;
    body = {
      edited: val === ic.original ? null : val,
      intercept_response: it.phase === "request" && $("#ic-catch-resp").checked,
    };
  }
  const { ok, data } = await icPost(`/api/intercept/${it.id}/${action}`, body);
  const moved = ic.selId !== it.id;      // a slow answer: another message is open by now, its editor is left alone
  if (!ok) {
    const why = () => "⚠ " + (data.detail || t("js.errorWord"));
    if (moved) say(`#${it.id}: ${why()}`); else stateLine("#ic-msg", why);
    return;
  }
  if (moved) { icRefresh(); return; }
  // Move to the next held message straight away.
  const idx = ic.pending.findIndex((x) => x.id === it.id);
  ic.pending.splice(idx, 1);
  ic.selId = null;
  icSelect(ic.pending.length ? ic.pending[Math.min(idx, ic.pending.length - 1)].id : null);
  icRefresh();
}

// The textarea made every line end of the body \n: give an edited body its own back (intercept._restore_line_ends).
function icLineEnds(original, edited, multipart) {
  const old = original.split(/(\r\n|\r|\n)/), now = edited.split("\n"), text = old.filter((x, i) => i % 2 === 0), end = old.filter((x, i) => i % 2);
  const crlf = multipart || (end.length > 0 && end.every((x) => x === "\r\n")) ? "\r\n" : "\n";
  const common = Math.min(text.length, now.length), shift = text.length - now.length;
  let head = 0, tail = 0;
  while (head < common && text[head] === now[head]) head++;
  while (tail < common - head && text[text.length - 1 - tail] === now[now.length - 1 - tail]) tail++;
  return now.map((x, i) => x + (i === now.length - 1 ? "" : i < head || !shift ? end[i] ?? crlf : i >= now.length - tail ? end[i + shift] : crlf)).join("");
}
// The body of a held request as History -> Repeater writes it. `encoding` latin-1: one character is one byte, and a
// character latin-1 lacks was typed and goes as UTF-8 (intercept.encode_body).
function icBodyForEditor(it, text, headers) {
  const all = it.text || "", was = all.slice(all.indexOf("\r\n\r\n") + 4);
  const body = icLineEnds(was, text, headers.some(([k, v]) => k.toLowerCase() === "content-type" && /multipart\//i.test(v)));
  const verbatim = headers.some(([k]) => k.toLowerCase() === "transfer-encoding");
  if (it.encoding !== "latin-1") return bodyForEditor({ text: body, size: body.length }, headers, verbatim);
  const bytes = body.replace(/[^\x00-\xff]+/g, (s) => String.fromCharCode(...new TextEncoder().encode(s)));
  return bodyForEditor({ base64: btoa(bytes), size: bytes.length }, headers, verbatim);
}

function icToRepeater() {
  const it = icSelected();
  if (!it || it.phase !== "request") { stateLine("#ic-msg", () => t("ic.onlyRequests")); return; }
  const [head, ...rest] = $("#ic-editor").value.split("\n\n");
  const chunked = /^transfer-encoding[ \t]*:/im;      // typed into the edit it stays: a request to be sent as written
  const pair = (l) => { const i = l.indexOf(":"); return i < 0 ? [l, ""] : [l.slice(0, i).trim(), l.slice(i + 1).trim()]; };
  const [first, ...all] = head.split("\n");
  const lines = all.filter((l) => !chunked.test(ic.original.split("\n\n")[0]) || pair(l)[0].toLowerCase() !== "transfer-encoding");
  const parts = first.split(/\s+/), h2 = /\sHTTP\/2(\.0)?\s*$/i;
  repNewTab({
    name: `${parts[0] || it.method} ${(parts[1] || "").slice(0, 18)}`,
    // the server it goes to, as from History; the URL names the Host header (all an older version stored)
    target: it.scheme && it.port ? flowTargetUrl(it) : repSplitUrl(it.url).origin,
    raw: [first.replace(h2, " HTTP/1.1"), ...lines].join("\n") + "\n\n" + icBodyForEditor(it, rest.join("\n\n"), lines.map(pair)),
    http2: h2.test(first),
  });
  const tab = document.querySelector('.tab[data-pane="repeater"]');
  if (tab) tab.click();
}

$("#ic-toggle-req").onclick = () => icSetSettings({ requests: !(ic.settings && ic.settings.requests) }).then(icRefresh);
$("#ic-toggle-resp").onclick = () => icSetSettings({ responses: !(ic.settings && ic.settings.responses) }).then(icRefresh);
$("#ic-forward").onclick = () => icDecide("forward");
$("#ic-drop").onclick = () => icDecide("drop");
$("#ic-to-repeater").onclick = icToRepeater;
$("#ic-revert").onclick = () => { $("#ic-editor").value = ic.original; };
$("#ic-forward-all").onclick = async () => {
  const { ok, data } = await icPost("/api/intercept/forward-all");
  stateLine("#ic-state", () => ok ? t("ic.released", { n: data.released }) : "⚠ " + (data.detail || ""));
  ic.selId = null;
  icRefresh();
};
$("#ic-rules-save").onclick = async () => {
  $("#ic-rules-state").textContent = "";
  const s = await icSetSettings({
    hosts: $("#ic-hosts").value,
    methods: $("#ic-methods").value,
    skip_ext: $("#ic-skip").value,
  });
  if (s) { icRenderRules(); stateLine("#ic-rules-state", () => t("ic.rulesSaved")); }
  else stateLine("#ic-rules-state", stateLines["#ic-state"].say);       // next to the button: the top may be out of view
};
$("#ic-editor").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); icDecide("forward"); }
});

setInterval(icRefresh, 600);
icRefresh().then(icRenderRules);

// ---- Session tab: Match & Replace, cookie jar, macros, session rules -----
// Inputs are built with the DOM API (values set as properties), never as HTML.
function el(tag, props, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n[k] = v;
    else if (k === "checked" || k === "value" || k === "disabled" || k === "hidden") n[k] = v;
    else n.setAttribute(k, v);
  }
  for (const c of kids) if (c != null) n.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  return n;
}
function elSelect(options, value, cls) {
  const s = el("select", cls ? { class: cls } : {});
  for (const [v, label] of options) s.appendChild(el("option", { value: v, text: label }));
  s.value = value;
  return s;
}
// The `data` of an answer that never came, and of a 401 (the engine was started again: its own words name a token no user
// knows). Read when it is shown, so in the language of then.
const DOWN = { get detail() { return t("js.down"); } }, ENDED = { get detail() { return t("js.sessionEnded"); } };
async function ssJson(url, method, body) {
  const res = await fetch(url, {
    method: method || "GET",
    headers: body !== undefined ? { "Content-Type": "application/json" } : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data = {};
  try { data = await res.json(); } catch {}
  if (!res.ok && data && Array.isArray(data.detail)) data.detail = agDetail(data);      // a value the engine refused (422): a list
  if (res.status === 401) data = ENDED;
  return { ok: res.ok, status: res.status, data };
}
// The same for a request whose screen says "running" meanwhile: an engine that cannot be reached is an answer too.
const tryJson = (...a) => ssJson(...a).catch(() => ({ ok: false, status: 0, data: DOWN }));
function ssMsg(id, ok, data) {
  stateLine(id, () => ok ? t("ic.rulesSaved") : "⚠ " + (data.detail || t("js.errorWord")));
}

// -- Match & Replace
const MR_TYPES = ["req_header", "req_body", "req_first_line", "resp_header", "resp_body", "resp_first_line"];
function mrRow(r) {
  r = r || { enabled: true, type: "req_header", match: "", replace: "", regex: false, comment: "" };
  const row = el("div", { class: "ss-row" },
    el("input", { type: "checkbox", class: "mr-en", checked: !!r.enabled, title: t("ss.enabled") }),
    elSelect(MR_TYPES.map((x) => [x, t("mr." + x)]), r.type, "mr-type"),
    el("input", { type: "text", class: "mr-match", value: r.match, placeholder: t("ss.match") }),
    el("input", { type: "text", class: "mr-replace", value: r.replace, placeholder: t("ss.replace") }),
    el("label", { class: "inline" }, el("input", { type: "checkbox", class: "mr-regex", checked: !!r.regex }), " regex"),
    el("input", { type: "text", class: "mr-comment ss-narrow", value: r.comment, placeholder: t("ss.comment") }),
    el("button", { class: "mini", text: "✕", onclick: () => row.remove() }));
  return row;
}
function mrRules() {
  return [...document.querySelectorAll("#mr-rows .ss-row")].map((row) => ({
    enabled: row.querySelector(".mr-en").checked,
    type: row.querySelector(".mr-type").value,
    match: row.querySelector(".mr-match").value,
    replace: row.querySelector(".mr-replace").value,
    regex: row.querySelector(".mr-regex").checked,
    comment: row.querySelector(".mr-comment").value,
  }));
}
// What each Session editor held when it was last loaded or saved (JSON; null: not loaded yet). An editor that
// still holds it is loaded again on every click of the tab, so rules saved in another window are not overwritten
// by an old list; one with unsaved edits is left alone.
const ssSaved = { mr: null, jar: null, sr: null };
function ssDirty(key, now) { return ssSaved[key] != null && ssSaved[key] !== JSON.stringify(now); }

async function mrLoad() {
  const { ok, data } = await ssJson("/api/match-replace");
  if (!ok || ssDirty("mr", mrRules())) return;
  const box = $("#mr-rows");
  box.innerHTML = "";
  for (const r of data.rules) box.appendChild(mrRow(r));
  ssSaved.mr = JSON.stringify(mrRules());
}
$("#mr-add").onclick = () => $("#mr-rows").appendChild(mrRow());
$("#mr-save").onclick = async () => {
  if (ssSaved.mr == null) { noteLine("#mr-state", unreadNote); return; }
  const rules = mrRules();
  const { ok, data } = await ssJson("/api/match-replace", "POST", { rules });
  ssMsg("#mr-state", ok, data);
  if (ok) { ssSaved.mr = JSON.stringify(rules); mrLoad(); }
};

// -- Session settings (cookie jar flags + rules)
let ssSettings = null;
let ssMacros = [];
function jarForm() {
  return { enabled: $("#jar-enabled").checked, from_proxy: $("#jar-proxy").checked,
    tools: ["repeater", "intruder", "race"].filter((x) => $("#jar-" + x).checked) };
}
async function ssLoadSettings() {
  const { ok, data } = await ssJson("/api/session");
  if (!ok) return;
  const j = data.cookie_jar;
  jarGlobalSet(j.tools);
  if (!ssDirty("jar", jarForm())) {
    $("#jar-enabled").checked = !!j.enabled;
    $("#jar-proxy").checked = !!j.from_proxy;
    for (const x of ["repeater", "intruder", "race"]) $("#jar-" + x).checked = j.tools.includes(x);
    ssSaved.jar = JSON.stringify(jarForm());
  }
  if (!ssDirty("sr", srRules())) { ssSettings = data; srRender(); }
}
$("#jar-save").onclick = async () => {
  if (ssSaved.jar == null) { noteLine("#jar-state", unreadNote); return; }
  const jar = jarForm();
  const { ok, data } = await ssJson("/api/session", "POST", { cookie_jar: jar });
  ssMsg("#jar-state", ok, data);
  if (ok) { ssSaved.jar = JSON.stringify(jar); jarGlobalSet(jar.tools); }
};
async function jarLoad() {
  const { ok, data } = await ssJson("/api/cookies");
  if (!ok) return;
  const tb = $("#jar-body");
  tb.innerHTML = "";
  for (const c of data.cookies) {
    tb.appendChild(el("tr", {},
      el("td", { text: (c.host_only ? "" : ".") + vis(c.domain) }),
      el("td", { text: vis(c.path) }),
      el("td", { text: vis(c.name) }),
      el("td", { text: vis(c.value), title: vis(c.value) }),
      el("td", {}, el("button", { class: "mini", text: "✕",
        onclick: async () => { await ssJson("/api/cookies?cookie_id=" + c.id, "DELETE"); jarLoad(); } }))));
  }
  if (!data.cookies.length) tb.appendChild(el("tr", {}, el("td", { colspan: "5", class: "empty", text: "—" })));
}
$("#jar-refresh").onclick = jarLoad;
$("#jar-clear").onclick = async () => {
  if (!confirm(t("ss.jarClearConfirm"))) return;
  await ssJson("/api/cookies", "DELETE");
  jarLoad();
};
$("#jar-add").onclick = async () => {
  const { ok, data } = await ssJson("/api/cookies", "POST", {
    domain: $("#jar-new-domain").value, name: $("#jar-new-name").value, value: $("#jar-new-value").value,
  });
  ssMsg("#jar-state", ok, data);
  if (ok) { $("#jar-new-name").value = ""; $("#jar-new-value").value = ""; jarLoad(); }
};

// -- Macros
let macroCur = null;   // {id|null, name, steps}
function macroStepBox(step, i) {
  step = step || { scheme: "https", host: "", port: 0, request_text: "", follow_redirects: false, extracts: [] };
  const exBox = el("div", { class: "ss-rows" });
  const addEx = (e) => {
    const r = el("div", { class: "ss-row" },
      el("input", { type: "text", class: "ex-name ss-narrow", value: (e && e.name) || "", placeholder: t("ss.varName") }),
      el("input", { type: "text", class: "ex-regex", value: (e && e.regex) || "", placeholder: 'name="csrf" value="([^"]+)"' }),
      el("button", { class: "mini", text: "✕", onclick: () => r.remove() }));
    exBox.appendChild(r);
  };
  (step.extracts || []).forEach(addEx);
  const box = el("div", { class: "ss-step" },
    el("div", { class: "ss-step-head", text: t("ss.step", { n: i + 1 }) }),
    el("div", { class: "ss-row" },
      elSelect([["https", "https"], ["http", "http"]], step.scheme, "st-scheme"),
      el("input", { type: "text", class: "st-host", value: step.host, placeholder: t("ss.hostFromHeader") }),
      el("input", { type: "text", class: "st-port ss-narrow", value: step.port ? String(step.port) : "", placeholder: "port" }),
      el("label", { class: "inline" }, el("input", { type: "checkbox", class: "st-follow", checked: !!step.follow_redirects }), " " + t("ss.follow")),
      el("label", { class: "inline", title: t("ss.jsonFallbackHint") }, el("input", { type: "checkbox", class: "st-jsonfb", checked: !!step.json_fallback }), " " + t("ss.jsonFallback")),
      el("button", { class: "mini danger", text: t("ss.removeStep"), onclick: () => { box.remove(); macroRenumber(); } })),
    el("textarea", { class: "st-req", rows: "7", spellcheck: "false", value: step.request_text.replace(/\r\n/g, "\n"),
      placeholder: "POST /login HTTP/1.1\nHost: target\n\ncsrf={{csrf}}&username=wiener&password=peter" }),
    el("div", { class: "ss-step-head", text: t("ss.extracts") }),
    exBox,
    el("button", { class: "mini", text: t("ss.addExtract"), onclick: () => addEx() }));
  return box;
}
function macroRenumber() {
  document.querySelectorAll("#macro-steps .ss-step").forEach((s, i) => {
    s.querySelector(".ss-step-head").textContent = t("ss.step", { n: i + 1 });
  });
}
let macroBase = "";      // what the editor held when the macro was drawn: Run runs the saved one
function macroShow(m) {
  macroCur = m;
  $("#macro-editor").hidden = !m;
  $("#macro-result").hidden = true;
  $("#macro-state").textContent = "";
  if (!m) return;
  $("#macro-name").value = m.name;
  const box = $("#macro-steps");
  box.innerHTML = "";
  m.steps.forEach((s, i) => box.appendChild(macroStepBox(s, i)));
  macroBase = JSON.stringify(macroFromDom(true));
}
const macroBadPort = () => badNum(document.querySelectorAll("#macro-steps .st-port"));
function macroFromDom(incomplete) {      // incomplete: keep half-filled extract rows (a redraw, not a save)
  return {
    name: $("#macro-name").value,
    steps: [...document.querySelectorAll("#macro-steps .ss-step")].map((s) => ({
      scheme: s.querySelector(".st-scheme").value,
      host: s.querySelector(".st-host").value.trim(),
      port: numText(s.querySelector(".st-port").value) ?? (incomplete ? s.querySelector(".st-port").value : 0),
      request_text: s.querySelector(".st-req").value.replace(/\n/g, "\r\n"),
      follow_redirects: s.querySelector(".st-follow").checked,
      json_fallback: s.querySelector(".st-jsonfb").checked,
      extracts: [...s.querySelectorAll(".ss-rows .ss-row")].map((r) => ({
        name: r.querySelector(".ex-name").value.trim(), regex: r.querySelector(".ex-regex").value,
      })).filter((e) => incomplete || (e.name && e.regex)),
    })),
  };
}
async function macroLoad(selectId) {
  const { ok, data } = await ssJson("/api/macros");
  if (!ok) return;
  ssMacros = data.macros;
  const sel = $("#macro-select");
  sel.innerHTML = "";
  sel.appendChild(el("option", { value: "", text: ssMacros.length ? t("ss.pickMacro") : t("ss.noMacros") }));
  for (const m of ssMacros) sel.appendChild(el("option", { value: String(m.id), text: `#${m.id} ${m.name}` }));
  if (selectId != null) { sel.value = String(selectId); macroShow(ssMacros.find((m) => m.id === selectId) || null); }
  else if (macroCur && macroCur.id) sel.value = String(macroCur.id);      // still open in the editor
  srMacroOptionsUpdate();
}
$("#macro-select").onchange = () => {
  const id = parseInt($("#macro-select").value, 10);
  macroShow(ssMacros.find((m) => m.id === id) || null);
};
$("#macro-new").onclick = () => {
  $("#macro-select").value = "";
  macroShow({ id: null, name: t("ss.newMacroName"), steps: [] });
  $("#macro-steps").appendChild(macroStepBox(null, 0));
};
$("#macro-add-step").onclick = () => {
  const n = document.querySelectorAll("#macro-steps .ss-step").length;
  $("#macro-steps").appendChild(macroStepBox(null, n));
};
$("#macro-add-flow").onclick = async () => {
  if (selectedId == null) { stateLine("#macro-state", () => t("js.selectFlowFirst")); return; }
  const { ok, data } = await ssJson(`/api/flows/${selectedId}/as-step`);
  if (!ok) { ssMsg("#macro-state", ok, data); return; }
  const n = document.querySelectorAll("#macro-steps .ss-step").length;
  $("#macro-steps").appendChild(macroStepBox(data, n));
};
const macroBusy = new Set();      // macros being saved or run: a double click acts once, another macro is not held up
async function macroOnce(key, act) {
  if (macroBusy.has(key)) return;
  macroBusy.add(key);
  try { await act(); } finally { macroBusy.delete(key); }
}
$("#macro-save").onclick = () => macroCur && macroOnce(macroCur, macroSave);
async function macroSave() {
  const bad = macroBadPort();
  if (bad) { stateLine("#macro-state", () => bad()); return; }
  const body = macroFromDom(), cur = macroCur, held = JSON.stringify(macroFromDom(true)), { gen } = project;
  const r = await tryJson(...(cur.id ? [`/api/macros/${cur.id}`, "PUT", body] : ["/api/macros", "POST", body]));
  if (gen !== project.gen) return;
  if (macroCur !== cur) { if (r.ok) await macroLoad(); return; }      // another macro was opened meanwhile: it stays open
  if (r.ok && JSON.stringify(macroFromDom(true)) !== held) {      // typed on while it was saved: that stays, as an unsaved edit
    macroCur = r.data; macroBase = held;
    await macroLoad();
  } else if (r.ok) await macroLoad(r.data.id);   // macroShow empties the status line: show the result after it
  ssMsg("#macro-state", r.ok, r.data);
}
$("#macro-delete").onclick = async () => {
  if (!macroCur || !macroCur.id || !confirm(t("ss.deleteMacroConfirm"))) return;
  await ssJson(`/api/macros/${macroCur.id}`, "DELETE");
  macroShow(null);
  macroLoad();
};
$("#macro-run").onclick = () => macroOnce(`${project.gen}:${macroCur && macroCur.id}`, macroRun);
async function macroRun() {
  if (!macroCur || !macroCur.id) { stateLine("#macro-state", () => t("ss.saveFirst")); return; }
  if (JSON.stringify(macroFromDom(true)) !== macroBase) { stateLine("#macro-state", () => "⚠ " + t("ss.saveEdits")); return; }
  const { id } = macroCur, { gen } = project;
  stateLine("#macro-state", () => t("ss.running"));
  const tgt = $("#macro-target").value.trim();
  const { ok, data } = await tryJson(`/api/macros/${id}/run` + (tgt ? `?target=${encodeURIComponent(tgt)}` : ""), "POST", {});
  if (gen !== project.gen) return;
  if (!macroCur || macroCur.id !== id) { jarLoad(); return; }      // another macro is open now: this is not its result
  if (!ok) { ssMsg("#macro-state", ok, data); return; }
  stateLine("#macro-state", () => data.ok ? "✓" : "⚠ " + t("ss.macroIncomplete"));
  stateLine("#macro-result", () => [...data.steps.map((s) =>
    `#${s.index + 1} ${s.status ?? "ERR"} ${s.url || ""}` + (s.error ? `\n   ${s.error}` : "") +
    Object.entries(s.extracted).map(([k, v]) => `\n   ${k} = ${v === null ? "✗ " + t("ss.noMatch") : v}`).join("")),
    "", "cookies: " + (Object.keys(data.cookies).join(", ") || "—")].join("\n"));
  $("#macro-result").hidden = false;
  jarLoad();
}

// -- Session rules
function srRow(r) {
  r = r || { enabled: true, name: "", tools: ["repeater", "intruder"], hosts: [], macro_id: null,
             when: "always", invalid_where: "any", invalid_regex: "", update_params: true };
  const macroOpts = srMacroOpts();
  const row = el("div", { class: "ss-row" },
    el("input", { type: "checkbox", class: "sr-en", checked: !!r.enabled, title: t("ss.enabled") }),
    el("input", { type: "text", class: "sr-name ss-narrow", value: r.name, placeholder: t("ss.ruleName") }),
    el("label", { class: "inline" }, el("input", { type: "checkbox", class: "sr-rep", checked: r.tools.includes("repeater") }), " Repeater"),
    el("label", { class: "inline" }, el("input", { type: "checkbox", class: "sr-intr", checked: r.tools.includes("intruder") }), " Intruder"),
    el("input", { type: "text", class: "sr-hosts", value: r.hosts.join(" "), placeholder: t("ss.hostsAll") }),
    srMacroSelect(macroOpts, r.macro_id != null ? String(r.macro_id) : ""),
    elSelect([["always", t("ss.whenAlways")], ["invalid", t("ss.whenInvalid")]], r.when, "sr-when"),
    elSelect([["any", t("ss.whereAny")], ["body", t("ss.whereBody")], ["status", t("ss.whereStatus")], ["location", "Location"]], r.invalid_where, "sr-where"),
    el("input", { type: "text", class: "sr-regex", value: r.invalid_regex, placeholder: t("ss.invalidRegexPh") }),
    el("label", { class: "inline" }, el("input", { type: "checkbox", class: "sr-upd", checked: !!r.update_params }), " " + t("ss.updateParams")),
    el("button", { class: "mini", text: "✕", onclick: () => row.remove() }));
  // tools without a box here (set through the API): kept as they are
  row.dataset.tools = r.tools.filter((x) => x !== "repeater" && x !== "intruder").join(" ");
  return row;
}
function srMacroOpts() {
  return [["", t("ss.pickMacro")]].concat(ssMacros.map((m) => [String(m.id), `#${m.id} ${m.name}`]));
}
// The chosen macro id is kept on the element too: a rule drawn before the macro list arrived
// has no option for its macro yet, so its select cannot hold the value by itself.
function srMacroSelect(opts, value) {
  const s = elSelect(opts, value, "sr-macro");
  s.dataset.macro = value;
  s.addEventListener("change", () => { s.dataset.macro = s.value; });
  return s;
}
// Refresh only the macro choices of the rule rows on screen: re-rendering them from the last
// saved settings threw away rules the user had added or edited but not saved yet.
function srMacroOptionsUpdate() {
  const opts = srMacroOpts();
  for (const s of document.querySelectorAll("#sr-rows .sr-macro")) {
    const v = s.dataset.macro != null ? s.dataset.macro : s.value;
    s.innerHTML = "";
    for (const [val, label] of opts) s.appendChild(el("option", { value: val, text: label }));
    s.value = v;
  }
}
function srRender() {
  if (!ssSettings) return;
  const box = $("#sr-rows");
  box.innerHTML = "";
  for (const r of ssSettings.rules) box.appendChild(srRow(r));
  ssSaved.sr = JSON.stringify(srRules());
}
$("#sr-add").onclick = () => $("#sr-rows").appendChild(srRow());
function srRules() {
  return [...document.querySelectorAll("#sr-rows .ss-row")].map((row) => {
    const tools = [];
    if (row.querySelector(".sr-rep").checked) tools.push("repeater");
    if (row.querySelector(".sr-intr").checked) tools.push("intruder");
    tools.push(...(row.dataset.tools || "").split(" ").filter(Boolean));
    return {
      enabled: row.querySelector(".sr-en").checked,
      name: row.querySelector(".sr-name").value,
      tools,
      hosts: row.querySelector(".sr-hosts").value,
      macro_id: row.querySelector(".sr-macro").dataset.macro || null,      // set before its option exists
      when: row.querySelector(".sr-when").value,
      invalid_where: row.querySelector(".sr-where").value,
      invalid_regex: row.querySelector(".sr-regex").value,
      update_params: row.querySelector(".sr-upd").checked,
    };
  });
}
$("#sr-save").onclick = async () => {
  if (ssSaved.sr == null) { noteLine("#sr-state", unreadNote); return; }
  const rules = srRules();
  const { ok, data } = await ssJson("/api/session", "POST", { rules });
  ssMsg("#sr-state", ok, data);
  if (!ok) return;
  ssSaved.sr = JSON.stringify(rules);
  if (!ssDirty("sr", srRules())) { ssSettings = data; srRender(); }      // not over an edit made meanwhile
};

function ssLoadAll() { mrLoad(); ssLoadSettings(); jarLoad(); macroLoad(); }
document.querySelector('.tab[data-pane="session"]').addEventListener("click", ssLoadAll);

// Language switch: the rows are drawn again from what they hold, unsaved edits included.
function ssRedraw() {
  const redraw = (sel, rows) => { const box = $(sel); box.innerHTML = ""; for (const r of rows) box.appendChild(r); };
  redraw("#mr-rows", mrRules().map(mrRow));
  redraw("#sr-rows", srRules().map((r) => srRow({ ...r, hosts: [r.hosts] })));
  if (macroCur) redraw("#macro-steps", macroFromDom(true).steps.map(macroStepBox));
  if (ssSaved.mr != null) macroLoad();      // the "pick a macro" choices
}


// ---- Comparer ----------------------------------------------------------
function cmpSet(side, text) {
  $("#cmp-" + side).value = text || "";
  stateLine("#cmp-state", () => t("cmp.loaded", { side: side.toUpperCase() }));
  if (window.bwUi) window.bwUi.notice(t("cmp.loaded", { side: side.toUpperCase() }), "comparer", { short: true });
}
function cmpRender(target, segs) {
  const out = $(target);
  out.textContent = "";
  for (const [tag, text] of segs) {
    if (tag === "eq") out.appendChild(document.createTextNode(text));
    else out.appendChild(el("span", { class: "d-" + tag, text }));
  }
}
async function cmpRun() {
  const btn = $("#cmp-run");
  btn.disabled = true;
  $("#cmp-state").textContent = "…";
  const { ok, data } = await ssJson("/api/compare", "POST", {
    a: $("#cmp-a").value, b: $("#cmp-b").value, mode: $("#cmp-mode").value,
  }).catch(() => ({ ok: false, data: {} }));
  btn.disabled = false;
  if (!ok) { stateLine("#cmp-state", () => "⚠ " + (data.detail || t("js.errorWord"))); return; }
  cmpRender("#cmp-out-a", data.a);
  cmpRender("#cmp-out-b", data.b);
  $("#cmp-result").hidden = false;
  stateLine("#cmp-state", () => (data.identical ? t("cmp.identical")
    : t("cmp.summary", { n: data.changes, a: data.len_a, b: data.len_b, r: Math.round(data.ratio * 100) })) +
    (data.fallback_from ? " · " + t("cmp.fellBack", { mode: t("cmp." + data.fallback_from), n: data.fallback_limit }) : ""));
}
$("#cmp-run").onclick = cmpRun;
$("#cmp-swap").onclick = () => { const a = $("#cmp-a").value; $("#cmp-a").value = $("#cmp-b").value; $("#cmp-b").value = a; if (!$("#cmp-result").hidden) return cmpRun(); };
$("#cmp-clear").onclick = () => { $("#cmp-a").value = ""; $("#cmp-b").value = ""; $("#cmp-result").hidden = true; $("#cmp-state").textContent = ""; };
function cmpFromFlow(side, part) {
  if (!current) { say(t("js.selectFlowFirst")); return; }
  cmpSet(side, $(part === "req" ? "#req-view" : "#resp-view").textContent);
}
$("#req-cmp-a").onclick = () => cmpFromFlow("a", "req");
$("#req-cmp-b").onclick = () => cmpFromFlow("b", "req");
$("#resp-cmp-a").onclick = () => cmpFromFlow("a", "resp");
$("#resp-cmp-b").onclick = () => cmpFromFlow("b", "resp");
$("#intr-cmp-a").onclick = () => { if (intr.detail) cmpSet("a", intr.detail.response); };
$("#intr-cmp-b").onclick = () => { if (intr.detail) cmpSet("b", intr.detail.response); };


// ---- History filters + annotations --------------------------------------
const HF_KEY = "bw-hist-filters";
function histFilterState() {
  return {
    status: [...document.querySelectorAll(".hf-st:checked")].map((x) => x.value),
    methods: $("#hf-methods").value.trim(),
    sources: $("#hf-sources").value.trim(),
    body: $("#hf-body").value.trim(),
    hide_static: $("#hf-static").checked,
    scope_only: $("#hf-scope").checked,
    params_only: $("#hf-params").checked,
    highlighted_only: $("#hf-hl").checked,
  };
}
function histFilterQuery() {
  const f = histFilterState();
  const csv = (v) => v.split(/[\s,]+/).filter(Boolean).join(",");
  let q = "";
  if (f.status.length) q += "&status=" + encodeURIComponent(f.status.join(","));
  if (f.methods) q += "&methods=" + encodeURIComponent(csv(f.methods));
  if (f.sources) q += "&sources=" + encodeURIComponent(csv(f.sources));
  if (f.body) q += "&body_q=" + encodeURIComponent(f.body);
  for (const k of ["hide_static", "scope_only", "params_only", "highlighted_only"]) if (f[k]) q += `&${k}=true`;
  const active = q !== "";
  $("#hf-toggle").classList.toggle("on", active);
  $("#hf-reset").hidden = !active;
  return q;
}
function histFilterSave() {
  bwPrefs.set(HF_KEY, histFilterState());
  loadFlows();
}
function histFilterLoad() {
  const f = bwPrefs.get(HF_KEY);
  if (!f) return;
  document.querySelectorAll(".hf-st").forEach((x) => { x.checked = (f.status || []).includes(x.value); });
  $("#hf-methods").value = f.methods || "";
  $("#hf-sources").value = f.sources || "";
  $("#hf-body").value = f.body || "";
  $("#hf-static").checked = !!f.hide_static;
  $("#hf-scope").checked = !!f.scope_only;
  $("#hf-params").checked = !!f.params_only;
  $("#hf-hl").checked = !!f.highlighted_only;
}
$("#hf-toggle").onclick = () => {
  const open = $("#hist-filters").hidden;
  $("#hist-filters").hidden = !open;
  $("#hf-toggle").setAttribute("aria-expanded", String(open));
};
document.querySelectorAll(".hf-st, #hist-filters input[type=checkbox]").forEach((x) => { x.onchange = histFilterSave; });
["#hf-methods", "#hf-sources", "#hf-body"].forEach((sel) => { $(sel).oninput = debounce(histFilterSave, 300); });
$("#hf-reset").onclick = () => {
  document.querySelectorAll(".hf-st, #hist-filters input[type=checkbox]").forEach((x) => { x.checked = false; });
  ["#hf-methods", "#hf-sources", "#hf-body"].forEach((sel) => { $(sel).value = ""; });
  histFilterSave();
};
histFilterLoad();
histFilterQuery();
bwPrefs.onFill(HF_KEY, () => { histFilterLoad(); loadFlows(); });

$("#ann-save").onclick = async () => {
  if (!current) { say(t("js.selectFlowFirst")); return; }
  const f = current, highlight = $("#ann-hl").value || null, note = $("#ann-note").value;
  const { ok, data } = await ssJson(`/api/flows/${f.id}/annotate`, "POST", { highlight, note, project: project.id });
  if (!ok) { say(data.detail || t("js.errorWord")); loadFlows(); return; }
  Object.assign(f, { highlight, note });
  if (current === f) $("#his-note-dot").hidden = !(note || highlight);
  loadFlows();
};

// ---- Scope: is a host in it? ---------------------------------------------
// The engine's rules (config.host_in_scope) for the lists of a scope answer: a host, *.host for it and the names below it, a
// pattern with * anywhere, an IP network. Used to say what a host is and to refuse adding one that the user excluded; the
// engine alone decides what may be sent.
function scopeHost(h) { return String(h || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, ""); }
function ipBits(s) {      // [bits as a string, 32 | 128], or null for a name
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  const bin = (n, w) => n.toString(2).padStart(w, "0");
  if (v4) { const p = v4.slice(1).map(Number); return p.every((n) => n < 256) ? [p.map((n) => bin(n, 8)).join(""), 32] : null; }
  if (!/^[0-9a-f:.]+$/.test(s) || !s.includes(":")) return null;
  const last = s.slice(s.lastIndexOf(":") + 1), tail = last.includes(".") ? ipBits(last) : null;
  if (last.includes(".") && !tail) return null;
  const cut = tail ? s.slice(0, -last.length) + parseInt(tail[0].slice(0, 16), 2).toString(16) + ":" + parseInt(tail[0].slice(16), 2).toString(16) : s;
  const halves = cut.split("::").map((x) => (x ? x.split(":") : []));
  const have = halves.flat().length;
  if (halves.length > 2 || (halves.length === 1 ? have !== 8 : have > 7) || halves.flat().some((x) => !/^[0-9a-f]{1,4}$/.test(x))) return null;
  const all = halves.length === 1 ? halves[0] : [...halves[0], ...Array(8 - have).fill("0"), ...halves[1]];
  return [all.map((x) => bin(parseInt(x, 16), 16)).join(""), 128];
}
function scopeMatch(host, entry, excluding) {
  const p = String(entry).toLowerCase();
  if (p === host) return true;
  if (p.includes(":") && host.includes(":")) { const a = ipBits(host), b = ipBits(p); if (a && b) return a[0] === b[0]; }   // two spellings of one IPv6 address
  if ((p.startsWith("*.") ? p.slice(2) : p).includes("*")) {
    // the host is known here in its xn-- spelling only: a Unicode exclusion that may mean it counts as a match
    if (/[^\x00-\x7f]/.test(p)) return !!excluding && host.includes("xn--");
    const rx = p.replace(/\[(!?)([^\]]+)\]|[\s\S]/g, (c, no, set) => (set ? `[${no ? "^" : ""}${set.replace(/[\\\]^]/g, "\\$&")}]`
      : c === "*" ? "[^]*" : c === "?" ? "[^]" : c.replace(/[.+^${}()|[\]\\/]/g, "\\$&")));
    return new RegExp("^" + rx + "$").test(host);
  }
  if (p.startsWith("*.")) return host === p.slice(2) || host.endsWith(p.slice(1));
  if (p.includes("/")) {
    const [net, len] = p.split("/"), a = ipBits(host), b = ipBits(net);
    return !!a && !!b && a[1] === b[1] && /^\d+$/.test(len) && +len <= a[1] && a[0].slice(0, +len) === b[0].slice(0, +len);
  }
  return false;
}
// Only to say what is in scope. Whether a host may be added is decided by the engine (/api/scope/hosts).
function scopeCovers(host, cfg) {
  host = scopeHost(host);
  const allowed = cfg.allowed_hosts || [], hits = (cfg.excluded_hosts || []).filter((e) => scopeMatch(host, e, true));
  // a name in the allowed list beats a pattern in the excluded one
  if (hits.length && !(allowed.some((a) => String(a).toLowerCase() === host) && hits.every((e) => String(e).includes("*")))) return false;
  return allowed.some((e) => scopeMatch(host, e));
}

// ---- Target: site map, crawler, discovery, engagement tools -------------
const tg = { host: null, nodes: [], sel: null, collapsed: new Set(), crawlJob: null, discJob: null, poll: null };

// Responses whose links are not in the map yet (a big import).
function tgUnread(n) {
  tg.unread = n || 0;
  $("#tg-unread").hidden = !tg.unread;
  $("#tg-unread").textContent = tg.unread ? t("tg.unread", { n: tg.unread }) : "";
}
async function tgLoadHosts() {
  const { ok, data } = await ssJson("/api/sitemap");
  if (!ok) return;
  tgUnread(data.unanalyzed);
  const sel = $("#tg-host");
  const prev = tg.host || sel.value;
  sel.innerHTML = "";
  sel.appendChild(el("option", { value: "", text: data.hosts.length ? t("tg.pickHost") : t("tg.noHosts") }));
  for (const h of data.hosts) {
    sel.appendChild(el("option", { value: h.host, text: `${vis(h.host)}  (${h.requests} / +${h.discovered})` }));
  }
  if (prev && data.hosts.some((h) => h.host === prev)) { sel.value = prev; await tgLoadHost(prev); }
  else await tgLoadHost(null);
}
// Without a host these have nothing to work on.
function tgButtons() {
  for (const id of ["#tg-scope-add", "#tg-scan"]) $(id).disabled = !tg.host;
  for (const id of ["#tg-use-crawl", "#tg-use-disc"]) $(id).disabled = !tg.host || !tg.nodes.length;      // the scheme and port are the nodes'
}
// Language switch: what the site map wrote itself.
function tgLang() {
  tgUnread(tg.unread);
  if (tg.host) tgRenderTree();
  if (tg.node) tgHead(); else headLine("#tg-node-head", t("tg.pickNode"), true);
  const h = $("#tg-host").options, w = $("#ds-wordlist").options;
  if (h && h.length) h[0].textContent = t(h.length > 1 ? "tg.pickHost" : "tg.noHosts");
  for (const o of w || []) o.textContent = o.value ? t("tg.wordlist", { name: o.value }) : t("tg.onlyExtra");
}

async function tgLoadHost(host) {
  const other = tg.host !== (host || null);
  tg.host = host || null;
  if (other) {      // the old site's tree must not stand under the new name, not even while it loads
    Object.assign(tg, { nodes: [], sel: null, node: null });
    $("#tg-nodes").innerHTML = $("#tg-flows").innerHTML = "";
    headLine("#tg-node-head", t(host ? "tg.loading" : "tg.pickNode"), true);
  }
  tgButtons();
  if (!host) { $("#tg-nodes").innerHTML = ""; return; }
  const { ok, data } = await ssJson("/api/sitemap?host=" + encodeURIComponent(host)).catch(() => ({ ok: false, data: DOWN }));
  if (tg.host !== host) return;      // another host was chosen meanwhile
  if (!ok) {
    const why = () => "⚠ " + t("tg.loadFailed", { host: vis(host) }) + (agDetail(data) || t("js.errorWord"));
    if (tg.node) stateLine("#tg-state", why); else headLine("#tg-node-head", why(), true);
    return;
  }
  tg.nodes = data.nodes || [];
  tgUnread(data.unanalyzed);
  if (!tg.node) headLine("#tg-node-head", t("tg.pickNode"), true);
  tgButtons();
  tgRenderTree();
}

function tgBuildTree() {
  const root = { name: "/", path: "/", children: new Map(), node: null };
  for (const n of tg.nodes) {
    const segs = n.path.split("/").filter(Boolean);
    let cur = root;
    let acc = "";
    segs.forEach((seg, i) => {
      acc += "/" + seg;
      if (!cur.children.has(seg)) cur.children.set(seg, { name: seg, path: acc, children: new Map(), node: null });
      cur = cur.children.get(seg);
      if (i === segs.length - 1) cur.node = tgMergeNode(cur.node, n);
    });
    if (!segs.length) root.node = tgMergeNode(root.node, n);
  }
  return root;
}

// one tree entry per path: the same path on several origins (http:80, https:443, another port) is one entry
// whose methods / statuses / params are the union; requested when any origin's node is
function tgMergeNode(a, b) {
  if (!a) return b;
  const uni = (x, y) => [...new Set([...(x || []), ...(y || [])])];
  return { ...a, requested: a.requested || b.requested, methods: uni(a.methods, b.methods),
           statuses: uni(a.statuses, b.statuses), params: uni(a.params, b.params),
           count: (a.count || 0) + (b.count || 0) };
}

function tgOrigin(n) {
  const scheme = (n && n.scheme) || "https";
  const port = n && n.port && !((scheme === "https" && n.port === 443) || (scheme === "http" && n.port === 80)) ? ":" + n.port : "";
  return `${scheme}://${urlHost(tg.host)}${port}`;
}

function tgRenderTree() {
  const ul = $("#tg-nodes");
  if (!tg.nodes.length) { ul.innerHTML = ""; return; }      // not read yet
  keepFocus(ul, () => tgDrawTree(ul), () => ul.querySelector("li"));
}
function tgDrawTree(ul) {
  ul.innerHTML = "";
  const showDisc = $("#tg-show-disc").checked;
  const hasReq = (t2) => (t2.node && t2.node.requested) || [...t2.children.values()].some(hasReq);
  const walk = (tn, depth) => {
    if (!showDisc && !hasReq(tn)) return;
    const kids = [...tn.children.values()].sort((a, b) => a.name.localeCompare(b.name));
    const n = tn.node;
    const li = el("li", { title: vis(tn.path), "data-key": "node:" + tn.path });
    if (n && !n.requested) li.classList.add("disc");
    if (tg.sel === tn.path) markRow(li, true);
    li.style.paddingLeft = (4 + depth * 14) + "px";
    const open = !tg.collapsed.has(tn.path);
    li.appendChild(el("span", { class: "tw", text: kids.length ? (open ? "▾" : "▸") : "" }));
    li.appendChild(document.createTextNode(vis(depth === 0 ? tg.host : tn.name + (kids.length ? "/" : ""))));
    if (n && n.requested) {
      const meta = [n.methods.join(","), n.statuses.join(","), n.params.length ? "?" + n.params.join("&") : ""].filter(Boolean).join(" ");
      li.appendChild(el("span", { class: "st", text: vis(meta) }));
    }
    li.onclick = (e) => {
      if (e.target.classList.contains("tw") && kids.length) {
        if (open) tg.collapsed.add(tn.path); else tg.collapsed.delete(tn.path);
        tgRenderTree();
        return;
      }
      tg.sel = tn.path;
      tgRenderTree();
      tgShowNode(tn);
    };
    ul.appendChild(li);
    if (open) for (const k of kids) walk(k, depth + 1);
  };
  walk(tgBuildTree(), 0);
}

// A node's path as the tree writes it (no trailing or doubled slashes).
function tgTreePath(path) { return "/" + path.split("/").filter(Boolean).join("/"); }

function tgNodeUrl(path) {
  // a requested origin of the path first, else any node of it, else (a folder without a node of its own)
  // the origin of a node below it, else the host's first node
  const pick = (nodes) => nodes.find((x) => x.requested) || nodes[0];
  const own = pick(tg.nodes.filter((x) => tgTreePath(x.path) === path));
  if (own) return tgOrigin(own) + own.path;
  return tgOrigin(pick(tg.nodes.filter((x) => tgTreePath(x.path).startsWith(path + "/"))) || pick(tg.nodes)) + path;
}

function tgHead() {
  const tn = tg.node;
  const origins = [...new Set(tg.nodes.filter((x) => tgTreePath(x.path) === tn.path).map(tgOrigin))];
  headLine("#tg-node-head", vis(tgNodeUrl(tn.path)) + (tn.node && !tn.node.requested ? "  · " + t("tg.notRequested") : "")
    + (origins.length > 1 ? "  · " + vis(origins.join(" ")) : ""));
}
async function tgShowNode(tn) {
  tg.node = tn;
  tgHead();
  const q = `/api/flows?limit=200&host=${encodeURIComponent(tg.host)}&path_segment=true&path_prefix=${encodeURIComponent(tn.path)}`;
  const tb = $("#tg-flows");
  tb.innerHTML = "";
  const { host, sel } = tg;
  const { ok, status, data } = await ssJson(q);
  if (tg.host !== host || tg.sel !== sel) return;      // another node or host was chosen meanwhile
  tb.innerHTML = "";
  if (!ok) { tb.appendChild(el("tr", { class: "none" }, el("td", { colspan: "6", class: "empty", text: "⚠ " + (data.detail || `HTTP ${status}`) }))); return; }
  for (const f of data.flows) {
    const tr = el("tr", {},
      el("td", { text: String(f.id) }), el("td", { class: "m-" + f.method, text: vis(f.method) }), el("td", { text: vis(f.path) }),
      el("td", { class: f.error ? "s-err" : statusClass(f.status_code), text: f.error ? "ERR" : String(f.status_code ?? "—") }), el("td", { class: "num", text: String(f.resp_size ?? "—") }),
      el("td", { text: f.source }));
    tr.onclick = () => tgOpenFlow(f.id);
    tb.appendChild(tr);
  }
  if (!data.flows.length) noRows("#tg-flows", 6, "tg.noFlows");
}

function tgOpenFlow(id) {
  selectFlow(id);
  const tab = document.querySelector('.tab[data-pane="req"]');
  if (tab) tab.click();
}

$("#tg-host").onchange = () => {
  Object.assign(tg, { sel: null, node: null });
  tg.collapsed.clear();
  $("#tg-flows").innerHTML = "";
  headLine("#tg-node-head", t("tg.pickNode"), true);
  tgLoadHost($("#tg-host").value);
};
$("#tg-refresh").onclick = tgLoadHosts;
$("#tg-show-disc").onchange = tgRenderTree;
$("#tg-scope-add").onclick = async () => {
  if (!tg.host) return;
  const host = tg.host;
  const { ok, data } = await ssJson("/api/scope/hosts", "POST", { host }).catch(() => ({ data: DOWN }));
  if (ok) applyScope(data.config);
  stateLine("#tg-state", () => ok ? t(data.added ? "tg.scopeAdded" : "tg.scopeHad", { host: vis(host), by: vis(data.covered_by) }) : "⚠ " + (agDetail(data) || t("js.errorWord")));
};
$("#tg-use-crawl").onclick = () => { if (tg.host) $("#cr-url").value = tgNodeUrl(tg.sel || "/"); };
$("#tg-use-disc").onclick = () => {
  if (!tg.host) return;
  const u = tgNodeUrl(tg.sel || "/");
  $("#ds-url").value = u.endsWith("/") ? u : u + "/";
};

function tgNum(sel, d) { return numText($(sel).value) ?? d; }      // badNum let it pass

function tgGone(p, status, data) {
  $(p + "-start").disabled = false; $(p + "-cancel").disabled = true;
  stateLine(p + "-state", () => jobGone(status, data));
}
async function tgPoll() {
  clearTimeout(tg.poll);
  let running = false, failed = false;
  const { crawlJob, discJob } = tg;
  const stale = () => tg.crawlJob !== crawlJob || tg.discJob !== discJob;      // a new job polls by itself
  if (crawlJob) {
    const { ok, status, data } = await ssJson("/api/target/job/" + crawlJob).catch(() => ({ ok: false }));
    if (stale()) return;
    if (!ok && !jobOver(status)) { running = failed = true; stateLine("#cr-state", () => jobRetry(data)); }
    else if (!ok) tgGone("#cr", status, data);
    if (ok) {
      stateLine("#cr-state", () => `${t("istate." + data.state, null, data.state)} — ${data.done}/${data.max_pages} · ${t("tg.queued")}: ${data.queued}` +
        (data.skipped ? ` · ${t("tg.skipped")}: ${data.skipped}` : "") + (data.error ? " · ⚠ " + data.error : "") +
        (data.log && data.log.length ? " · " + data.log[data.log.length - 1] : ""));
      running = running || data.state === "running";
      $("#cr-start").disabled = data.state === "running";
      $("#cr-cancel").disabled = data.state !== "running";
    }
  }
  if (discJob) {
    const { ok, status, data } = await ssJson("/api/target/job/" + discJob).catch(() => ({ ok: false }));
    if (stale()) return;
    if (!ok && !jobOver(status)) { running = failed = true; stateLine("#ds-state", () => jobRetry(data)); }
    else if (!ok) tgGone("#ds", status, data);
    if (ok) {
      stateLine("#ds-state", () => `${t("istate." + data.state, null, data.state)} — ${data.done}/${data.total} · ${t("tg.hits")}: ${data.hits.length}` +
        (data.error_count ? ` · ${t("intr.th.error")}: ${data.error_count}` : "") + (data.error ? " · ⚠ " + data.error : ""));
      const tb = $("#ds-hits");
      if (!data.hits.length) noRows("#ds-hits", 4, noneWhy(data.state));
      else keepFocus(tb, () => {
        tb.innerHTML = "";
        for (const h of data.hits) {
          const tr = el("tr", { "data-key": "hit:" + h.url }, el("td", { text: vis(h.url) }), el("td", { class: statusClass(h.status), text: String(h.status) }),
            el("td", { class: "num", text: String(h.length) }), el("td", { text: vis(h.location) }));
          tr.onclick = () => tgOpenFlow(h.flow_id);
          tb.appendChild(tr);
        }
      });
      running = running || data.state === "running";
      $("#ds-start").disabled = data.state === "running";
      $("#ds-cancel").disabled = data.state !== "running";
    }
  }
  if (running) tg.poll = setTimeout(tgPoll, failed ? POLL_RETRY_MS : 700);
  else tgLoadHosts();
}

$("#cr-start").onclick = async () => {
  const bad = badNum(["#cr-max", "#cr-depth", "#cr-conc", "#cr-delay"]);
  if (bad) { stateLine("#cr-state", bad); return; }
  const { gen } = project;
  const { ok, data } = await ssJson("/api/target/crawl", "POST", {
    start_url: $("#cr-url").value.trim(), max_pages: tgNum("#cr-max", 200), max_depth: tgNum("#cr-depth", 5),
    concurrency: tgNum("#cr-conc", 4), delay_ms: tgNum("#cr-delay", 0), exclude: $("#cr-exclude").value,
    fetch_resources: $("#cr-res").checked, submit_get_forms: $("#cr-forms").checked,
    js: $("#cr-js").checked, click: $("#cr-click").checked, submit_post_forms: $("#cr-post").checked,
    login_url: $("#cr-login-url").value.trim() || null, username: $("#cr-user").value, password: $("#cr-pass").value,
  });
  if (startedElsewhere(gen)) return;
  if (!ok) { stateLine("#cr-state", () => "⚠ " + (data.detail || t("js.errorWord"))); return; }
  tg.crawlJob = data.job_id;
  tgPoll();
};
$("#ds-start").onclick = async () => {
  const bad = badNum(["#ds-rec", "#ds-conc", "#ds-delay"]);
  if (bad) { stateLine("#ds-state", bad); return; }
  const { gen } = project;
  const { ok, data } = await ssJson("/api/target/discover", "POST", {
    base_url: $("#ds-url").value.trim(), wordlist: $("#ds-wordlist").value || null,
    words: linesOf($("#ds-words").value), extensions: $("#ds-ext").value.split(/[\s,]+/).filter(Boolean),
    recursion: tgNum("#ds-rec", 0), concurrency: tgNum("#ds-conc", 10), delay_ms: tgNum("#ds-delay", 0),
  });
  if (startedElsewhere(gen)) return;
  if (!ok) { stateLine("#ds-state", () => "⚠ " + (data.detail || t("js.errorWord"))); return; }
  tg.discJob = data.job_id;
  tgPoll();
};
$("#cr-cancel").onclick = () => tg.crawlJob && ssJson(`/api/target/job/${tg.crawlJob}/cancel`, "POST", {});
function crJsToggle() {
  document.querySelectorAll(".cr-js-opt").forEach((x) => { x.hidden = !$("#cr-js").checked; });
}
$("#cr-js").onchange = crJsToggle;
crJsToggle();
$("#ds-cancel").onclick = () => tg.discJob && ssJson(`/api/target/job/${tg.discJob}/cancel`, "POST", {});

$("#fd-run").onclick = async () => {
  if (!tg.host) { stateLine("#fd-state", () => t("tg.pickHost")); return; }
  const host = tg.host, n = tg.find = (tg.find || 0) + 1;
  const { ok, data } = await ssJson(`/api/target/find?host=${encodeURIComponent(host)}&kind=${$("#fd-kind").value}`);
  if (n !== tg.find || host !== tg.host) return;      // asked again, or another host was chosen, meanwhile
  const tb = $("#fd-items");
  tb.innerHTML = "";
  if (!ok) { stateLine("#fd-state", () => "⚠ " + (data.detail || "")); return; }
  stateLine("#fd-state", () => many("tg.found", data.items.length));
  for (const it of data.items) {
    const tr = el("tr", {}, el("td", { text: vis(it.value) }), el("td", { text: vis(it.url) }));
    tr.onclick = () => tgOpenFlow(it.flow_id);
    tb.appendChild(tr);
  }
  if (!data.items.length) noRows("#fd-items", 2, "is.none");
};

// -- Recon: subdomains + host probe
const rc = { rows: [], poll: null, job: null, find: null };
function rcRender() {
  const tb = $("#rc-rows");
  tb.innerHTML = "";
  const rows = rc.rows.filter((r) => !$("#rc-live").checked || r.status != null);
  for (const r of rows) {
    const err = r.skipped ? t("rc.skipped") : r.error || r.redirect_refused;
    tb.appendChild(el("tr", {}, el("td", { text: r.host }), el("td", { class: r.status == null ? "" : statusClass(r.status), text: r.status == null ? "" : String(r.status) }),
      el("td", { text: r.server || "" }), el("td", { text: r.title || "" }), el("td", { text: r.location || "" }),
      el("td", { text: err || "" })));
  }
  if (!rows.length && rc.rows.length) noRows("#rc-rows", 6, "rc.noLive");
  else if (!rows.length && rc.state) noRows("#rc-rows", 6, noneWhy(rc.state));
}
function rcCsvCell(v) {
  let s = v == null ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;          // keep spreadsheets from running a formula
  return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}
function rcCsv() {
  const cols = ["host", "scheme", "status", "server", "title", "location", "length", "time_ms", "error", "skipped", "ips"];
  const lines = [cols.join(",")];
  for (const r of rc.rows) lines.push(cols.map((c) => rcCsvCell(c === "ips" ? (r.ips || []).join(" ") : r[c])).join(","));
  const a = el("a", { href: URL.createObjectURL(new Blob([lines.join("\n") + "\n"], { type: "text/csv" })), download: "probe.csv" });
  document.body.appendChild(a); a.click(); a.remove();
}
async function rcPollFind(id) {
  const { ok, status, data } = await ssJson("/api/recon/subdomains/" + id).catch(() => ({ ok: false }));
  if (rc.find !== id) return;      // the project changed meanwhile
  if (!ok) {
    const gone = jobOver(status);
    stateLine("#rc-find-state", () => gone ? jobGone(status, data) : jobRetry(data));
    if (gone) $("#rc-find").disabled = false; else setTimeout(() => rcPollFind(id), POLL_RETRY_MS);
    return;
  }
  if (data.state === "running") { setTimeout(() => rcPollFind(id), 800); return; }
  $("#rc-find").disabled = false;
  if (data.state === "error") { stateLine("#rc-find-state", () => "⚠ " + (data.log.slice(-1)[0] || t("js.errorWord"))); return; }
  // the list it replaces is the one that stood there at the start: what was typed since stays
  const now = linesOf($("#rc-hosts").value).map((x) => x.trim()).filter(Boolean);
  $("#rc-hosts").value = ($("#rc-hosts").value === rc.had ? data.hosts : [...now, ...data.hosts.filter((h) => !now.includes(h))]).join("\n");
  stateLine("#rc-find-state", () => many("rc.found", data.hosts.length));
}
async function rcPollProbe() {
  if (!rc.job) return;
  const id = rc.job;
  const { ok, status, data } = await ssJson("/api/recon/probe/" + id).catch(() => ({ ok: false }));
  if (rc.job !== id) return;
  if (!ok) {
    const gone = jobOver(status);
    stateLine("#rc-state", () => gone ? jobGone(status, data) : jobRetry(data));
    if (gone) { $("#rc-probe").disabled = false; $("#rc-cancel").disabled = true; }
    else rc.poll = setTimeout(rcPollProbe, POLL_RETRY_MS);
    return;
  }
  rc.rows = data.rows; rc.state = data.state;
  stateLine("#rc-state", () => `${t("istate." + data.state, null, data.state)} — ` +
    t("rc.progress", { done: data.done, total: data.total, live: data.rows.filter((r) => r.status != null).length, skipped: data.skipped.length }) +
    (data.truncated ? " " + t("rc.truncated", { n: data.truncated }) : "") + (data.state === "error" ? " ⚠ " + (data.log.slice(-1)[0] || "") : ""));
  rcRender();
  if (data.state === "running") rc.poll = setTimeout(rcPollProbe, 700);
  else { $("#rc-probe").disabled = false; $("#rc-cancel").disabled = true; tgLoadHosts(); }
}
$("#rc-find").onclick = async () => {
  const { gen } = project, had = $("#rc-hosts").value;
  const { ok, data } = await ssJson("/api/recon/subdomains", "POST", { domain: $("#rc-domain").value.trim() });
  if (gen !== project.gen) return;
  if (!ok) { stateLine("#rc-find-state", () => "⚠ " + (data.detail || t("js.errorWord"))); return; }
  $("#rc-find").disabled = true; stateLine("#rc-find-state", () => t("rc.running"));
  rc.find = data.job_id; rc.had = had;
  rcPollFind(data.job_id);
};
$("#rc-probe").onclick = async () => {
  const hosts = linesOf($("#rc-hosts").value).map((x) => x.trim()).filter(Boolean);
  const domain = $("#rc-domain").value.trim();
  if (!hosts.length && !domain) { stateLine("#rc-state", () => t("rc.noHosts")); return; }
  const bad = badNum(["#rc-max"]) || badNum(["#rc-rps"], true);
  if (bad) { stateLine("#rc-state", bad); return; }
  const { gen } = project;
  const schemes = [$("#rc-https").checked && "https", $("#rc-http").checked && "http"].filter(Boolean);
  const { ok, data } = await ssJson("/api/recon/probe", "POST", {
    hosts, domain: hosts.length ? null : domain, schemes, follow_redirects: $("#rc-follow").checked,
    max_hosts: tgNum("#rc-max", 500), rps: numText($("#rc-rps").value, true) || 0,
  });
  if (startedElsewhere(gen)) return;
  if (!ok) { stateLine("#rc-state", () => "⚠ " + (data.detail || t("js.errorWord"))); return; }
  rcFollow(data.job_id);
};
function rcFollow(id) {
  rc.job = id; rc.rows = [];
  $("#rc-probe").disabled = true; $("#rc-cancel").disabled = false;
  clearTimeout(rc.poll);
  rcPollProbe();
}
$("#rc-cancel").onclick = () => rc.job && ssJson(`/api/recon/probe/${rc.job}/cancel`, "POST", {});
$("#rc-csv").onclick = rcCsv;
$("#rc-live").onchange = rcRender;

async function tgInit() {
  const { ok, data } = await ssJson("/api/target/wordlists");
  const sel = $("#ds-wordlist");
  if (ok && !sel.options.length) {
    for (const w of data.wordlists) sel.appendChild(el("option", { value: w, text: t("tg.wordlist", { name: w }) }));
    sel.appendChild(el("option", { value: "", text: t("tg.onlyExtra") }));
  }
  tgLoadHosts();
}
document.querySelector('.tab[data-pane="target"]').addEventListener("click", tgInit);


// ---- Issues (scanner findings) ------------------------------------------
// seq: an answer that is not the newest one's is dropped; changing: a change is on its way, an answer may be from before it.
const iss = { items: [], sel: null, poll: null, seq: 0, loading: false, changing: 0 };
const SEVS = ["high", "medium", "low", "info"];

// Severity and confidence are always shown as a sign and a word, never by colour alone.
const sevLabel = (s) => (SEVS.includes(s) ? t("is.sev" + s[0].toUpperCase() + s.slice(1)) : String(s));
function sevBadge(s) { return el("span", { class: "bdg " + (SEVS.includes(s) ? s : "info") }, el("i", { class: "sv", "aria-hidden": "true" }), sevLabel(s)); }
function confBadge(c) {
  const n = { tentative: 1, firm: 2, certain: 3 }[c] || 0;
  const bars = el("i", { class: "cf cf" + n, "aria-hidden": "true" }, el("b"), el("b"), el("b"));
  return el("span", { class: "conf" }, bars, n ? t("is.conf" + c[0].toUpperCase() + c.slice(1)) : String(c));
}
// The summary cards double as the severity filter.
function issCounts() {
  const c = $("#is-counts"), counts = iss.counts || {};
  if (c.children.length !== SEVS.length) {
    c.textContent = "";
    for (const sv of SEVS) {
      const b = el("button", { class: "stat sev-" + sv }, el("span", { class: "k" }), el("span", { class: "v" }));
      b.onclick = () => { $("#is-sev").value = $("#is-sev").value === sv ? "" : sv; issRender(); };
      c.appendChild(b);
    }
  }
  SEVS.forEach((sv, i) => {
    const b = c.children[i];
    b.children[0].textContent = "";
    b.children[0].append(el("i", { class: "sv", "aria-hidden": "true" }), sevLabel(sv));
    b.children[1].textContent = String(counts[sv] || 0);
    b.title = t("is.only");
    b.setAttribute("aria-pressed", String($("#is-sev").value === sv));
  });
}

// A change of the findings: a list asked for before it, or while it runs, would bring the old state back.
async function issChange(url, method, body) {
  iss.seq++; iss.changing++;
  try { return await ssJson(url, method, body); } finally { iss.seq++; iss.changing--; iss.loading = false; }
}
async function issLoad() {
  const q = new URLSearchParams();
  if ($("#is-fp").checked) q.set("include_fp", "true");
  const n = ++iss.seq;
  iss.loading = true;
  const { ok, data } = await ssJson("/api/issues?" + q.toString()).finally(() => { if (n === iss.seq) iss.loading = false; });
  if (!ok || n !== iss.seq || iss.changing) return;
  iss.items = data.issues;
  $("#is-passive").checked = data.passive;
  iss.counts = data.counts;
  issCounts();
  const badge = $("#is-badge");
  const urgent = (data.counts.high || 0) + (data.counts.medium || 0);
  const total = SEVS.reduce((n, s) => n + (data.counts[s] || 0), 0);      // the number the screen itself adds up to
  badge.hidden = !total;
  // A new high/medium finding tears the Issues tab once (~150 ms).
  if (iss.urgent != null && urgent > iss.urgent) {
    const tab = document.querySelector('.tab[data-pane="issues"]');
    if (tab) { tab.classList.remove("bw-tear"); void tab.offsetWidth; tab.classList.add("bw-tear");
      setTimeout(() => tab.classList.remove("bw-tear"), 200); }
  }
  iss.urgent = urgent;
  badge.textContent = total > 999 ? "999+" : total;
  badge.title = t("home.cIssD", { h: data.counts.high || 0, m: data.counts.medium || 0 });
  $("#is-progress").textContent = !data.passive && data.scanned_upto < data.last_flow
    ? t("is.off", { a: data.scanned_upto, b: data.last_flow }) : data.scanned_upto < data.last_flow
    ? t("is.scanning", { a: data.scanned_upto, b: data.last_flow }) : t("is.upToDate", { n: data.last_flow });
  const hs = $("#is-host");
  const cur = hs.value;
  const hosts = [...new Set(data.issues.map((i) => i.host))].sort();
  hs.innerHTML = "";
  hs.appendChild(el("option", { value: "", text: t("is.allHosts") }));
  for (const h of hosts) hs.appendChild(el("option", { value: h, text: vis(h) }));
  hs.value = hosts.includes(cur) ? cur : "";
  issRender();
}

// Upper and lower case of both languages: "ilginç" finds "İlginç", "kapali" finds "Kapalı"
function searchFold(s) { return s.toLowerCase().replace(/\u0307/g, "").replace(/ı/g, "i"); }

function issRender() {
  issCounts();
  const sev = $("#is-sev").value, host = $("#is-host").value, q = searchFold($("#is-q").value.trim());
  const tb = $("#is-list");
  const rows = iss.items.filter((i) => (!sev || i.severity === sev) && (!host || i.host === host)
    && (!q || searchFold(`${i.name} ${i.host} ${i.path}`).includes(q)));
  $("#is-shown").textContent = many("is.shown", rows.length);
  if (window.bwUi) window.bwUi.issues(iss);
  const lang = getLang(), sig = lang + iss.items.length + JSON.stringify(rows);
  if (sig !== iss.sig) {      // polled every 4 s: an unchanged list is left alone
    iss.sig = sig;
    const had = iss.trs, trs = iss.trs = new Map();
    for (const it of rows) {      // a row that says the same keeps its node
      const was = had && had.get(it.id), s = lang + JSON.stringify(it);
      trs.set(it.id, was && was.s === s ? was : { s, tr: issRow(it) });
    }
    const nodes = rows.map((it) => trs.get(it.id).tr);
    if (!nodes.length) nodes.push(el("tr", {}, el("td", { colspan: "6", class: "empty", text: t(iss.items.length ? "is.noneF" : "home.noIss") })));
    keepFocus(tb, () => { if (window.bwUi) window.bwUi.place(tb, nodes); else { tb.innerHTML = ""; for (const n of nodes) tb.appendChild(n); } }, () => tb.querySelector("tr"));
  }
  issMark();
}
// A click changes the marked row only: drawing a list of thousands again made every click slow.
function issMark() {
  const row = iss.trs.get(iss.sel), tr = row ? row.tr : null;
  if (iss.selTr !== tr) {
    if (iss.selTr) markRow(iss.selTr, false);
    if (tr) markRow(tr, true);
    iss.selTr = tr;
    if (window.bwUi) window.bwUi.rove($("#is-list"));
  }
}
function issRow(it) {
  const tr = el("tr", { "data-key": "issue:" + it.id, "aria-label": `${it.name}, ${sevLabel(it.severity)}, ${vis(it.host + it.path)}` },
    el("td", { class: "sev-" + it.severity }, sevBadge(it.severity)), el("td", { class: "nm", text: it.name }),
    el("td", { text: vis(it.host) }), el("td", { class: "mono", text: vis(it.path), title: vis(it.url) }),
    el("td", {}, confBadge(it.confidence)), el("td", { class: "num", text: String(it.count) }));
  if (it.status === "false_positive") tr.classList.add("is-fp");
  tr.onclick = () => { iss.sel = it.id; issMark(); issShow(it); };
  return tr;
}

// Language switch: the open finding again, from the list read in the new language.
function issAgain() {
  const it = iss.items.find((x) => x.id === iss.shown);
  if (it && !$("#is-detail").hidden) issShow(it, true);
}
function issShow(it, again) {
  iss.shown = it.id;
  $("#is-detail").hidden = false;
  $("#is-d-title").textContent = it.name;
  $("#is-d-title").className = "is-title sev-" + it.severity;
  $("#is-d-sev").textContent = ""; $("#is-d-sev").appendChild(sevBadge(it.severity));
  $("#is-d-conf").textContent = ""; $("#is-d-conf").appendChild(confBadge(it.confidence));
  const org = { active: "is.orgActive", passive: "is.orgPassive" }[it.origin];
  $("#is-d-meta").textContent = `${vis(it.url)} · ${org ? t(org) : it.origin} · ${many("is.seen", it.count)}`;
  $("#is-d-desc").textContent = it.description;
  $("#is-d-detail").textContent = visText(it.detail) || "—";
  $("#is-d-evidence").textContent = it.evidence || "—";
  $("#is-d-fix").textContent = it.remediation;
  $("#is-fp-toggle").textContent = t(it.status === "false_positive" ? "is.reopen" : "is.markFp");
  $("#is-fp-toggle").onclick = async () => {
    await issChange(`/api/issues/${it.id}/status`, "POST", { status: it.status === "false_positive" ? "open" : "false_positive" });
    await issLoad();
    if (iss.shown !== it.id || $("#is-detail").hidden) return;      // another finding was opened, or this one closed, meanwhile
    const again = iss.items.find((x) => x.id === it.id);
    if (again) issShow(again); else $("#is-detail").hidden = true;
  };
  $("#is-open").onclick = () => { if (it.flow_id) tgOpenFlow(it.flow_id); };
  if (!again) { $("#h1-box").hidden = true; h1.id = null; }
  $("#is-h1").onclick = () => h1Load(it.id);
  $("#is-repeater").onclick = async () => {
    if (!it.flow_id) return;
    await selectFlow(it.flow_id);
    if (selectedId !== it.flow_id) return;      // the user picked another request meanwhile
    if (!current || Number(current.id) !== Number(it.flow_id)) { say(t("js.flowGone", { id: it.flow_id })); return; }
    repNewTab(repInitFromFlow(current));
    const tab = document.querySelector('.tab[data-pane="repeater"]');
    if (tab) tab.click();
  };
}

$("#is-sev").onchange = issRender;
$("#is-q").oninput = issRender;
$("#is-close").onclick = () => { iss.sel = null; $("#is-detail").hidden = true; issRender(); };
$("#is-to-report").onclick = () => document.querySelector('.tab[data-pane="report"]').click();
$("#is-host").onchange = issRender;
$("#is-fp").onchange = issLoad;
$("#is-passive").onchange = async () => { await issChange("/api/scanner/settings", "POST", { passive: $("#is-passive").checked }); issLoad(); };
async function issClear(ask, url) {
  if (!confirm(t(ask))) return;
  const { ok, data } = await issChange(url, "DELETE");
  if (!ok) { say(agDetail(data)); return; }
  iss.sel = null;
  $("#is-detail").hidden = true;
  await issLoad();
}
$("#is-clear").onclick = () => issClear("is.clearConfirm", "/api/issues");
$("#is-rescan").onclick = () => issClear("is.rescanConfirm", "/api/issues?rescan=true");
// Keep the badge fresh; refresh the list only while the tab is visible.
setInterval(() => { if (!document.hidden && !iss.loading && !iss.changing) issLoad(); }, 4000);
issLoad();

// ---- Active scanner -----------------------------------------------------
const SC_KEY = "bw-scan-settings";
const SC_OAST_CHECKS = ["ssrf", "bxss", "sqli", "cmdi", "xxe"];      // checks with an out-of-band part (active.py)
const sc = { poll: null, running: false, starting: false };      // running: a job was, at the last answer

const SC_NUMS = { concurrency: ["#sc-conc", 4], delay_ms: ["#sc-delay", 0], sleep_s: ["#sc-sleep", 5], oast_wait: ["#sc-oast", 20] };

function scSettings() {
  return {
    checks: [...document.querySelectorAll(".sc-chk:checked")].map((x) => x.value),
    check_kinds: [...document.querySelectorAll(".sc-chk")].map((x) => x.value),
    insertion_points: [...document.querySelectorAll(".sc-ip:checked")].map((x) => x.value),
    ip_kinds: [...document.querySelectorAll(".sc-ip")].map((x) => x.value),
    headers: $("#sc-headers").value.split(/[\s,]+/).filter(Boolean),
    time_checks: $("#sc-time").checked,
    ...Object.fromEntries(Object.entries(SC_NUMS).map(([k, [sel, d]]) => [k, numText($(sel).value) ?? d])),
  };
}
// A number that cannot be read is not stored: the one before it stays.
function scSave() {
  const s = scSettings(), old = bwPrefs.get(SC_KEY) || {};
  for (const [k, [sel, d]] of Object.entries(SC_NUMS)) if (String($(sel).value).trim() && numText($(sel).value) == null) s[k] = numText(old[k]) ?? d;
  bwPrefs.set(SC_KEY, s);
}
function scLoad() {
  const s = bwPrefs.get(SC_KEY);
  if (!s || !Array.isArray(s.checks) || !Array.isArray(s.insertion_points)) return;
  // Settings saved before a check existed keep that check at its default.
  const knownChecks = s.check_kinds || ["sqli", "xss", "bxss", "ssti", "cmdi", "traversal", "xxe", "ssrf", "redirect", "crlf"];
  document.querySelectorAll(".sc-chk").forEach((x) => {
    x.checked = knownChecks.includes(x.value) ? s.checks.includes(x.value) : x.checked;
  });
  // Settings saved before a kind existed keep that kind on (its default).
  const known = s.ip_kinds || ["query", "body", "cookie", "header", "path"];
  document.querySelectorAll(".sc-ip").forEach((x) => {
    x.checked = known.includes(x.value) ? s.insertion_points.includes(x.value) : x.checked;
  });
  if (typeof s.time_checks === "boolean") $("#sc-time").checked = s.time_checks;
  for (const [k, [sel, d]] of Object.entries(SC_NUMS)) $(sel).value = numText(s[k]) ?? d;      // stored before the field existed, or damaged
  $("#sc-headers").value = (s.headers || []).join(", ");
}
scLoad();
bwPrefs.onFill(SC_KEY, scLoad);
document.querySelectorAll("#sc-sec input").forEach((x) => x.addEventListener("change", scSave));

async function scStart(target) {
  if (sc.starting) return;      // a double click is one scan
  sc.starting = true;
  try { await scRequest(target); } finally { sc.starting = false; }
}
async function scRequest(target) {
  const bad = badNum(Object.values(SC_NUMS).map(([sel]) => sel));
  if (bad) { sayBad(bad, "scanner"); return; }
  const settings = scSettings();
  delete settings.ip_kinds;   // UI bookkeeping only
  const { ok, status, data } = await ssJson("/api/scan", "POST", Object.assign(settings, target)).catch(() => ({ status: 0, data: {} }));
  if (!status) { say(t("js.down")); return; }
  if (!ok) {
    // the engine refuses without a scope: say what to do, next to the button that leads there
    const cfg = await ssJson("/api/scope").catch(() => null);
    const noScope = cfg && cfg.ok && !(cfg.data.scope_enabled && (cfg.data.allowed_hosts || []).length);
    say(noScope ? t("sc.needScope") : t("sc.startFailed") + agDetail(data), noScope || status === 403 ? "scope" : null, { stay: true });      // the reason can be long: it stays until it is closed
    return;
  }
  if (window.bwUi) window.bwUi.notice("");       // the refusal of an earlier try
  const tab = document.querySelector('.tab[data-pane="scanner"]');
  if (tab) tab.click();
  // in its own place, until the next start: the issue list refresh rewrites #is-progress at once
  $("#sc-no-oast").hidden = !!data.oast || !settings.checks.some((c) => SC_OAST_CHECKS.includes(c));
  sc.running = true;
  scPoll();
}

// Requests that say nothing about the target: a scan of a dead or blocking one must not read as a clean result.
function scLost(j) {
  return (j.no_answer ? ` · ${j.no_answer} ${t("sc.noAnswer")}` : "") + (j.limited ? ` · ${j.limited} ${t("sc.limited")}` : "")
    + (j.not_fully_tested ? ` · ⚠ ${t("sc.notFully", { n: j.not_fully_tested })}` : "");
}

async function scPoll() {
  clearTimeout(sc.poll);
  const { ok, status, data } = await ssJson("/api/scan").catch(() => ({ ok: false, data: {} }));
  clearTimeout(sc.poll);      // set by a call beside this one: one chain of polls, not two
  $("#sc-state").hidden = ok || !sc.running;
  if (!ok) {
    const over = jobOver(status);
    stateLine("#sc-state", () => over ? jobGone(status, data) : jobRetry(data));
    if (over) sc.running = false;
    if (sc.running) sc.poll = setTimeout(scPoll, POLL_RETRY_MS);
    return;
  }
  const tb = $("#sc-jobs");
  const running = sc.running = data.jobs.some((j) => j.state === "running");
  keepFocus(tb, () => {
    tb.innerHTML = "";
    for (const j of data.jobs) {
      const pct = j.points_total ? Math.round((j.points_done / j.points_total) * 100) : 0;
      const tr = el("tr", { "data-key": "job:" + j.id },
        el("td", { text: j.id }),
        el("td", { text: t("istate." + j.state, null, j.state) }),
        el("td", {}, scTiles(j), el("div", { class: "hint", text: `${j.requests_done}/${j.requests_total} ${t("sc.reqShort")} · ${j.points_done}/${j.points_total} ${t("sc.pointsShort")} (${pct}%) · ${j.requests} ${t("sc.sent")}${j.blocked ? ` · ${j.blocked} ${t("sc.blocked")}` : ""}${j.timing_skipped ? ` · ${t("sc.timingSkipped")}` : ""}${scLost(j)}` })),
        el("td", { class: j.found.length ? "sev-high" : "", text: String(j.found.length) }),
        el("td", { text: j.current || "" }),
        el("td", {}, j.state === "running"
          ? el("button", { class: "mini danger", text: t("intr.cancel"), onclick: () => ssJson(`/api/scan/${j.id}/cancel`, "POST", {}).then(scPoll) })
          : el("button", { class: "mini", text: t("sc.log"), onclick: () => {
              $("#sc-log").hidden = false;
              $("#sc-log").textContent = [...j.targets.map((x) => "→ " + x), ...j.found.map((f) => `★ ${f.name} — ${f.point} — ${f.url}`), ...j.log].join("\n") || "—";
            } })));
      tb.appendChild(tr);
    }
    if (!data.jobs.length) tb.appendChild(el("tr", {}, el("td", { colspan: "6", class: "empty", text: t("sc.noJobs") })));
  });
  issLoad();
  if (running) sc.poll = setTimeout(scPoll, 1200);
}

$("#req-scan").onclick = () => {
  if (!current) { say(t("js.selectFlowFirst")); return; }
  scStart({ flow_ids: [current.id] });
};
$("#tg-scan").onclick = () => {
  if (!tg.host) return;
  scStart({ host: tg.host, path_prefix: tg.sel || "/", path_segment: true });
};
document.querySelector('.tab[data-pane="issues"]').addEventListener("click", scPoll);
document.querySelector('.tab[data-pane="scanner"]').addEventListener("click", scPoll);

// ---- Tools: Param Miner, authorization tester, DOM monitor ----
const tl = { pmJob: null, azJob: null, poll: {}, last: {} };      // last: draws a job's newest answer again (language switch)

function tlNum(sel, d) { return numText($(sel).value) ?? d; }      // badNum let it pass
// The answer to a start that comes when another project is open already: that screen shows only what still runs.
function startedElsewhere(gen) {
  if (gen === project.gen) return false;
  resumeJobs();
  return true;
}

// Start / cancel / status of each tool job: freed when the engine does not know the job any more (jobOver). After any
// other failure the job may still run, so Cancel stays and the poll goes on.
const TL_CTRL = { pm: "#pm", ds: "#dsc", az: "#az" };
async function tlPollJob(kind, id, render) {
  clearTimeout(tl.poll[kind]);
  tl.last[kind] = null;
  const { ok, status, data } = await ssJson("/api/tools/job/" + id).catch(() => ({ ok: false, data: {} }));
  if (tl[kind + "Job"] !== id) return;      // another job was started, or the project changed, meanwhile
  if (!ok) {
    const p = TL_CTRL[kind];
    if (!jobOver(status)) {
      stateLine(p + "-state", () => jobRetry(data));
      tl.poll[kind] = setTimeout(() => tlPollJob(kind, id, render), POLL_RETRY_MS);
    } else {
      $(p + "-start").disabled = false; $(p + "-cancel").disabled = true;
      stateLine(p + "-state", () => jobGone(status, data));
    }
    return;
  }
  render(data);
  tl.last[kind] = () => render(data, true);
  if (data.state === "running") tl.poll[kind] = setTimeout(() => tlPollJob(kind, id, render), 800);
}
function tlFollow(kind, id) {
  const p = TL_CTRL[kind];
  tl[kind + "Job"] = id;
  $(p + "-start").disabled = true; $(p + "-cancel").disabled = false;
  tlPollJob(kind, id, { pm: pmShow, ds: dsShow, az: azShow }[kind]);
}

// Param Miner
$("#pm-start").onclick = async () => {
  if (selectedId == null) { stateLine("#pm-state", () => t("js.selectFlowFirst")); return; }
  const bad = badNum(["#pm-batch"]);
  if (bad) { stateLine("#pm-state", bad); return; }
  const { gen } = project;
  const { ok, data } = await ssJson("/api/paramminer", "POST", {
    flow_id: selectedId, params: $("#pm-params").checked, headers: $("#pm-headers").checked,
    batch: tlNum("#pm-batch", 30), extra_params: $("#pm-extra").value.split(/[\s,]+/).filter(Boolean) });
  if (startedElsewhere(gen)) return;
  if (!ok) { stateLine("#pm-state", () => "⚠ " + (data.detail || "")); return; }
  tlFollow("pm", data.job_id);
};
function pmShow(j, again) {
  stateLine("#pm-state", () => `${t("istate." + j.state, null, j.state)} — ${j.done}/${j.total} · ${j.requests} ${t("sc.sent")}` +
    (j.log.length ? " · " + j.log[j.log.length - 1] : ""));
  const tb = $("#pm-found");
  tb.innerHTML = "";
  for (const f of j.found) tb.appendChild(el("tr", {}, el("td", { text: f.name }), el("td", { text: f.point }), el("td", { text: f.evidence })));
  if (!j.found.length) noRows("#pm-found", 3, noneWhy(j.state));
  if (!again && j.state !== "running") { $("#pm-start").disabled = false; $("#pm-cancel").disabled = true; issLoad(); }
}
$("#pm-cancel").onclick = () => tl.pmJob && ssJson(`/api/tools/job/${tl.pmJob}/cancel`, "POST", {});

// DOM scanner
$("#dsc-start").onclick = async () => {
  let urls = $("#ds-urls").value.split("\n").map((x) => x.trim()).filter(Boolean);
  if (!urls.length && current && current.url) urls = [current.url];
  if (!urls.length) { stateLine("#dsc-state", () => t("js.selectFlowFirst")); return; }
  const checks = [...document.querySelectorAll(".ds-chk:checked")].map((x) => x.value), { gen } = project;
  const { ok, data } = await ssJson("/api/tools/domscan", "POST", { urls, checks });
  if (startedElsewhere(gen)) return;
  if (!ok) { stateLine("#dsc-state", () => "⚠ " + (data.detail || "")); return; }
  $("#ds-detail").hidden = true;
  tlFollow("ds", data.job_id);
};
function dsShow(j, again) {
  stateLine("#dsc-state", () => `${t("istate." + j.state, null, j.state)} — ${j.done}/${j.total} · ${j.loads || 0} ${t("ds.loads")}` +
    (j.current ? " · " + j.current : "") + (j.error ? " · ⚠ " + j.error : "") +
    (j.log && j.log.length ? " · ⚠ " + j.log[j.log.length - 1] + (j.log.length > 1 ? ` (+${j.log.length - 1})` : "") : ""));
  const tb = $("#ds-found");
  tb.innerHTML = "";
  for (const f of j.found) {
    const tr = el("tr", { class: f.type === "dom-xss" ? "sev-high" : "" },
      el("td", { text: f.name }), el("td", { text: f.source }), el("td", { text: f.sink }),
      el("td", { text: f.confidence }), el("td", { text: f.url }));
    tr.onclick = () => { $("#ds-detail").hidden = false; $("#ds-detail").textContent = (f.payload ? "payload: " + f.payload + "\n" : "") + f.evidence; };
    tb.appendChild(tr);
  }
  if (!j.found.length) noRows("#ds-found", 5, noneWhy(j.state));
  if (!again && j.state !== "running") { $("#dsc-start").disabled = false; $("#dsc-cancel").disabled = true; issLoad(); }
}
$("#dsc-cancel").onclick = () => tl.dsJob && ssJson(`/api/tools/job/${tl.dsJob}/cancel`, "POST", {});

// Authorization tester
function azCell(x, base) {      // base: the same session's read of the original ids, in a run with swapped ones
  if (!x) return el("td", { text: "—" });
  return el("td", { class: "az-" + x.verdict, title: (x.reason || "") + (base && base.member ? "\n" + base.reason : "") + (x.snippet ? "\n" + x.snippet : ""),
    text: x.status == null && x.verdict === "unknown"      // not sent: the original gave nothing to compare
      ? `— · ${t("az.v." + x.verdict, null, x.verdict)}`
      : `${x.status ?? "ERR"} · ${x.len} B · ${t("az.v." + x.verdict, null, x.verdict)}` + ((x.member || (base && base.member)) ? ` · ${t("az.member")}` : "") +
        (x.state_changed ? " · ⚠" : "") });
}
// why a request was not tested (the engine's skip_code); an unknown code shows the engine's own text
const AZ_SKIP = { no_session: "az.skipped", no_response: "az.skipNoResponse", own_request: "az.skipOwn" };
// what a run left out and why it stopped: "done 200/200" alone reads as full coverage
function azLeftOut(j) {
  const parts = [["not_tested", "az.notTested"], ["merged_duplicates", "az.merged"], ["rows_not_examined", "az.notExamined"]]
    .filter(([k]) => j[k]).map(([k, key]) => t(key, { n: j[k] }));
  if (j.state === "error" && j.log && j.log.length) parts.push("⚠ " + j.log[j.log.length - 1]);
  return parts.map((p) => " · " + p).join("");
}
// one result row; a state-changing request whose replay as another identity got a (non-refusal) 2xx is marked:
// it may have changed the target (the engine's state_changed_as_low / state_change_note)
function azRow(r) {
  const url = el("td", {}, el("span", { class: "m-" + r.method, text: r.method }), ` ${r.url}`);
  if (r.state_changed_as_low)
    url.appendChild(el("div", { class: "az-write", title: r.state_change_note || "", text: "⚠ " + t("az.stateChanged") }));
  const skipped = r.skipped && (AZ_SKIP[r.skip_code] ? t(AZ_SKIP[r.skip_code]) : r.skipped);
  return el("tr", {}, el("td", { text: String(r.flow_id) }), url,
    r.skipped ? el("td", { title: skipped, text: skipped })
      : r.error ? el("td", { title: r.error, text: `${t("az.v.error")}: ${r.error}` }) : el("td", {}, el("span", { class: statusClass(r.orig_status), text: String(r.orig_status ?? "ERR") }), ` · ${r.orig_len} B`), azCell(r.low, r.low_baseline), azCell(r.unauth), azCell(r.swap));
}
// Lines of "id => value". [pairs, the first line that is none]; `alone`: a line may also be an id without a value.
function azPairs(sel, alone) {
  const out = [];
  for (const line of $(sel).value.split("\n").map((x) => x.trim()).filter(Boolean)) {
    const at = line.indexOf("=>"), id = (at < 0 ? line : line.slice(0, at)).trim();
    if (!id || (at < 0 && !alone) || (alone && /\s/.test(id))) return [out, line];
    out.push([id, at < 0 ? "" : line.slice(at + 2).trim()]);
  }
  return [out, null];
}
$("#az-start").onclick = async () => {
  const [repl, badRepl] = azPairs("#az-repl"), [members, badMember] = azPairs("#az-member", true);
  for (const [line, sel, key] of [[badMember, "#az-member", "az.badMember"], [badRepl, "#az-repl", "az.badRepl"]]) {
    if (line === null) continue;
    $(sel).focus();
    stateLine("#az-state", () => "⚠ " + t(key, { line: vis(line) }));
    return;
  }
  const body = { low_headers: $("#az-low").value, unauth: $("#az-unauth").checked, enforce_regex: $("#az-rx").value.trim(),
    swap_with_privileged: $("#az-swap").checked,
    replace: repl.map(([from, to]) => ({ from, to })) };
  if (members.length) body.low_member_of = Object.fromEntries(members);
  const lf = $("#az-lowflow").value.trim(), badFlow = badNum(["#az-lowflow"]), { gen } = project;
  if (badFlow) { stateLine("#az-state", badFlow); return; }
  if (lf) { body.low_from_flow_id = numText(lf); if (!(body.low_from_flow_id > 0)) { stateLine("#az-state", () => t("az.needFlow")); return; } }
  if ($("#az-target").value === "flow") {
    if (selectedId == null) { stateLine("#az-state", () => t("js.selectFlowFirst")); return; }
    body.flow_ids = [selectedId];
  } else {
    if (!tg.host) { stateLine("#az-state", () => t("tg.pickHost")); return; }
    body.host = tg.host; body.path_prefix = tg.sel || "/"; body.path_segment = true;
  }
  const { ok, data } = await ssJson("/api/authz", "POST", body);
  if (startedElsewhere(gen)) return;
  if (!ok) { stateLine("#az-state", () => "⚠ " + (data.detail || "")); return; }
  tlFollow("az", data.job_id);
};
function azShow(j, again) {
  const writes = j.rows.filter((r) => r.state_changed_as_low).length;
  stateLine("#az-state", () => `${t("istate." + j.state, null, j.state)} — ${j.done}/${j.total}` + (j.found.length ? ` · ★ ${j.found.length}` : "") +
    (writes ? ` · ⚠ ${t("az.stateChangedN", { n: writes })}` : "") + azLeftOut(j));
  const tb = $("#az-rows");
  tb.innerHTML = "";
  for (const r of j.rows) {
    const tr = azRow(r);
    tr.onclick = () => tgOpenFlow(r.flow_id);
    tb.appendChild(tr);
  }
  if (!j.rows.length) noRows("#az-rows", 6, noneWhy(j.state));
  if (!again && j.state !== "running") { $("#az-start").disabled = false; $("#az-cancel").disabled = true; issLoad(); }
}
$("#az-cancel").onclick = () => tl.azJob && ssJson(`/api/tools/job/${tl.azJob}/cancel`, "POST", {});

// A start button does nothing while its own request is under way: a double click is one job.
function oneClick(...buttons) { for (const s of buttons) {
  const run = $(s).onclick;
  let busy = false;
  $(s).onclick = async () => {
    if (busy) return;
    busy = true;
    try { await run(); } finally { busy = false; }
  };
} }
oneClick("#intr-start", "#pm-start", "#dsc-start", "#az-start", "#cr-start", "#ds-start", "#rc-probe", "#rc-find", "#rep-oob");

// The user's jobs that run while this page is loaded (a reload, a window that was closed): each screen follows its job
// again and can cancel it. The scanner lists its own jobs.
async function resumeJobs() {
  const { ok, status, data } = await ssJson("/api/jobs/running").catch(() => ({ ok: false }));
  if (!ok) { if (!jobOver(status)) setTimeout(resumeJobs, POLL_RETRY_MS); return; }
  const newest = {};
  for (const j of data.jobs) newest[j.kind] = newest[j.kind] || j.id;
  if (newest.intruder && !intr.jobId) intrFollow(newest.intruder);
  if (newest.raw && !rawJobId && !$("#raw-send").disabled) {
    $("#raw-send").disabled = true;
    rawFollowJob(newest.raw).finally(() => { $("#raw-send").disabled = false; });
  }
  for (const [kind, name] of [["pm", "paramminer"], ["ds", "domscan"], ["az", "authz"]]) {
    if (newest[name] && !tl[kind + "Job"]) tlFollow(kind, newest[name]);
  }
  if (newest.probe && !rc.job) rcFollow(newest.probe);
  if ((newest.crawl && !tg.crawlJob) || (newest.discover && !tg.discJob)) {
    tg.crawlJob = tg.crawlJob || newest.crawl; tg.discJob = tg.discJob || newest.discover;
    tgPoll();
  }
}
resumeJobs();

// DOM monitor
async function dmLoad() {
  const s = await ssJson("/api/dom/settings");
  if (s.ok) {
    formFill("dm", { "#dm-enabled": !!s.data.enabled, "#dm-hosts": (s.data.hosts || []).join(" "), "#dm-canary": String(s.data.canary ?? ""),
      "#dm-csp": !!s.data.strip_csp, "#dm-pm": !!s.data.postmessage });
  }
  formNote("dm", "#dm-state");
  const { ok, data } = await ssJson("/api/dom/events");
  if (!ok) return;
  const tb = $("#dm-events");
  tb.innerHTML = "";
  for (const e of data.events) {
    const tr = el("tr", {}, el("td", { text: e.sink }), el("td", { text: e.source }),
      el("td", { text: e.value.slice(0, 140), title: e.value }), el("td", { text: e.page.slice(0, 80), title: e.page }));
    tr.onclick = () => { $("#dm-detail").hidden = false; $("#dm-detail").textContent = `${e.sink}  ←  ${e.source}\n${e.page}\n\n${e.value}\n\n${e.stack}`; };
    tb.appendChild(tr);
  }
  if (!data.events.length) tb.appendChild(el("tr", {}, el("td", { colspan: "4", class: "empty", text: t("dm.none") })));
}
$("#dm-save").onclick = async () => {
  if (!formBase.dm) { formNote("dm", "#dm-state"); return; }
  const sent = formNow("dm");
  const { ok, data } = await ssJson("/api/dom/settings", "POST", { enabled: $("#dm-enabled").checked, hosts: $("#dm-hosts").value,
    canary: $("#dm-canary").value, strip_csp: $("#dm-csp").checked, postmessage: $("#dm-pm").checked });
  ssMsg("#dm-state", ok, data);
  if (ok) formBase.dm = sent;
};
$("#dm-refresh").onclick = dmLoad;
$("#dm-clear").onclick = async () => { await ssJson("/api/dom/events", "DELETE"); dmLoad(); };
document.querySelector('.tab[data-pane="tools"]').addEventListener("click", dmLoad);

// ---- Project: files, export/import, report, network ----------------------
function fmtSize(n) { return n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.ceil(n / 1024) + " KB"; }

// Another project is live: flow, issue and macro ids start again, so an id kept from the old project names
// something else now (a scan started from the old request went to the new project's host).
async function projectChanged() {
  selectedId = null;
  clearDetail("");
  bwLastFlowId = null;
  iss.sel = null; iss.urgent = null;
  Object.assign(h1, { id: null, loaded: null, seq: h1.seq + 1, title: "", text: $("#h1-md").value = "" });      // the draft goes too
  $("#is-detail").hidden = true;
  poc.flow = null;
  // ids, addresses and sessions of the old target typed on the tool screens: a new target must not get them
  for (const id of ["#az-lowflow", "#az-low", "#az-member", "#az-repl", "#ds-urls", "#csrf-fields", "#csrf-action", "#csrf-prestep", "#csrf-refq",
    "#cj-url", "#ex-server", "#ex-html", "#ex-head", "#mcp-endpoint", "#mcp-headers", "#cr-url", "#cr-login-url", "#cr-user", "#cr-pass", "#ds-url",
    "#rc-domain", "#rc-hosts", "#macro-target", "#wsr-url", "#wsr-headers", "#intr-req", "#intr-target", "#raw-host", "#raw-port", "#raw-sni",
    "#raw-req1", "#raw-req2", "#raw-check-url", "#race-host", "#race-port", "#race-sni", "#race-req", "#jwt-token", "#jwt-secret", "#jwt-header",
    "#jwt-payload"]) $(id).value = $(id).defaultValue || "";
  rebuildPayloadEditors();
  for (const id of ["#csrf-state", "#cj-state", "#exs-state", "#ex-notes", "#mcp-state", "#jwt-out", "#raw-results", "#race-detail", "#race-detail-idx"])
    $(id).textContent = "";
  for (const id of ["#ds-detail", "#mcp-result", "#ex-log", "#sc-log", "#raw-cancel"]) $(id).hidden = true;
  for (const id of ["#pm-state", "#dsc-state", "#rc-state", "#rc-find-state", "#fd-state", "#jwt-crack-state", "#raw-state", "#race-state"]) stateLine(id, () => "");
  mcp.last = null;
  rawRedraw = rawJobId = lastRaceData = raceSel.idx = null;
  $("#raw-send").disabled = $("#race-run").disabled = false;
  // the engine ended the jobs of the old project
  for (const kind of ["pm", "ds"]) {
    clearTimeout(tl.poll[kind]);
    tl[kind + "Job"] = tl.last[kind] = null;
    $(TL_CTRL[kind] + "-start").disabled = false; $(TL_CTRL[kind] + "-cancel").disabled = true;
  }
  clearTimeout(rc.poll);
  Object.assign(rc, { rows: [], job: null, find: null, state: null });
  $("#rc-find").disabled = $("#rc-probe").disabled = false; $("#rc-cancel").disabled = true;
  delete agRows.findings;      // finding ids start again: nothing typed for the old ones may stay
  // its rows name requests of the old project: they go, and so does a job nobody could see or stop any more
  if (tl.azJob && !$("#az-cancel").disabled) ssJson(`/api/tools/job/${tl.azJob}/cancel`, "POST", {}).catch(() => {});
  clearTimeout(tl.poll.az);
  tl.azJob = tl.last.az = null;
  $("#az-start").disabled = false; $("#az-cancel").disabled = true; stateLine("#az-state", () => "");
  // crawl and content discovery: the same
  for (const [id, p] of [[tg.crawlJob, "#cr"], [tg.discJob, "#ds"]]) {
    if (id) ssJson(`/api/target/job/${id}/cancel`, "POST", {}).catch(() => {});
    $(p + "-start").disabled = false; $(p + "-cancel").disabled = true; stateLine(p + "-state", () => "");
  }
  clearTimeout(intr.poll);
  Object.assign(intr, { jobId: null, results: [], selIdx: null, detail: null });
  renderIntrTable();
  $("#intr-detail").textContent = $("#intr-detail-idx").textContent = "";
  stateLine("#intr-progress", () => "");
  $("#intr-start").disabled = false; $("#intr-cancel").disabled = true;
  clearTimeout(tg.poll);
  Object.assign(tg, { host: null, nodes: [], sel: null, node: null, crawlJob: null, discJob: null });
  tg.collapsed.clear();
  tgButtons();
  if (window.bwUi) window.bwUi.projectChanged();
  $("#tg-host").value = "";
  headLine("#tg-node-head", t("tg.pickNode"), true);
  for (const id of ["#tg-nodes", "#tg-flows", "#fd-items", "#ds-hits", "#az-rows", "#pm-found", "#ds-found", "#rc-rows", "#race-tbody", "#ag-findings"]) $(id).innerHTML = "";
  Object.assign(ws, { flowId: null, state: null, lastId: 0, gen: ws.gen + 1, url: null });
  if (wsr.id) { wsr.id = null; wsrSetState({ state: "closed" }); $("#wsr-messages").innerHTML = ""; }      // closed by the switch
  $("#ws-messages").innerHTML = "";
  $("#ws-send").disabled = true;
  headLine("#ws-msg-head", t("ws.headEmpty"), true);
  macroShow(null);
  Object.assign(ssSaved, { mr: null, jar: null, sr: null });      // edits of the old project go too
  for (const k of ["scope", "dm"]) delete formBase[k];
  ssLoadAll();
  icRefresh().then(icRenderRules);
  loadFlows(); issLoad(); loadScope(); dmLoad(); rpHosts();
  await repLoadTabs();
}

// Is this the project the window shows? If not, another window opened one: this window follows.
function projectSame(id) {
  if (!id || id === project.id) return true;
  if (project.id === null) { project.id = id; return true; }
  projectElsewhere(id);
  return false;
}
async function projectElsewhere(id) {
  if (rep.switching) return;      // this window is changing the project itself
  rep.switching = true;
  project.id = id; project.gen++;
  $("#pj-name").value = "";
  try { await projectChanged(); } finally { rep.switching = false; }
  say(t("pj.elsewhere"), null, { stay: true });
}

async function projectSwitch(url, body) {
  rep.switching = true;      // a save of the old tabs still waiting would land in the new project
  const r = await ssJson(url, "POST", body).catch(() => ({ ok: false, data: {} }));
  // 4xx: refused, nothing changed. After a 5xx the data may be the new project's already.
  const changed = r.ok || r.status >= 500;
  if (changed) { project.id = null; project.gen++; await projectChanged(); }
  rep.switching = false;
  if (!changed) repPersist();
  return r;
}

// The question before another project: it also says that an edited report draft goes.
const pjAsk = (text) => confirm($("#h1-md").value !== h1.text ? text + "\n\n" + t("h1.discard") : text);

async function pjLoad() {
  const { ok, data } = await ssJson("/api/project");
  if (!ok) return;
  $("#pj-dir").textContent = data.dir;
  const tb = $("#pj-list");
  tb.innerHTML = "";
  for (const p of data.projects) {
    const actions = el("td", {},
      el("button", { class: "mini", text: t("pj.open"), onclick: async () => {
        if (!pjAsk(t("pj.openConfirm", { name: p.name }))) return;
        const r = await projectSwitch("/api/project/open", { name: p.name });
        stateLine("#pj-state", () => r.ok ? t("pj.opened", { name: p.name, n: r.data.rows.flows || 0 }) : "⚠ " + (r.data.detail || t("js.errorWord")));
        if (r.ok) $("#pj-name").value = p.name;
      } }),
      el("a", { class: "btn-link", href: `/api/project/${encodeURIComponent(p.name)}/download`, text: t("pj.download") }),
      el("button", { class: "mini danger", text: t("ss.delete"), onclick: async () => {
        if (!confirm(t("pj.deleteConfirm", { name: p.name }))) return;
        await ssJson(`/api/project/${encodeURIComponent(p.name)}`, "DELETE"); pjLoad();
      } }));
    tb.appendChild(el("tr", {}, el("td", { text: p.name }), el("td", { text: fmtSize(p.size) }),
      el("td", { text: fmtDateTime(p.modified) }), actions));
  }
  if (!data.projects.length) tb.appendChild(el("tr", {}, el("td", { colspan: "4", class: "empty", text: t("pj.none") })));
}
$("#pj-save").onclick = async () => {
  const name = $("#pj-name").value.trim();
  if (!name) { stateLine("#pj-state", () => t("pj.needName")); return; }
  const btn = $("#pj-save"), save = (overwrite) => ssJson("/api/project/save", "POST", { name, overwrite });
  btn.disabled = true;
  stateLine("#pj-state", () => t("pj.saving"));
  try {
    let r = await save(false);
    if (r.status === 409 && confirm(t("pj.overwriteConfirm", { name }))) r = await save(true);
    stateLine("#pj-state", () => r.ok ? t("pj.saved", { name: r.data.name, size: fmtSize(r.data.size) }) : "⚠ " + (r.data.detail || t("js.errorWord")));
  } catch { stateLine("#pj-state", () => "⚠ " + t("js.down")); }
  finally { btn.disabled = false; }
  pjLoad();
};
$("#pj-new").onclick = async () => {
  const keep = $("#pj-keep").checked;
  if (!pjAsk(t(keep ? "pj.newConfirm" : "pj.newConfirmReset"))) return;
  const r = await projectSwitch("/api/project/new", { keep_config: keep });
  if (r.ok) $("#pj-name").value = "";      // it names the project that was open before
  stateLine("#pj-state", () => r.ok ? t("pj.cleared") : "⚠ " + (r.data.detail || t("js.errorWord")));
};
$("#pj-upload").onchange = async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  const name = f.name.replace(/\.bwproj$/i, "");
  const send = (more) => fetch("/api/project/upload?name=" + encodeURIComponent(name) + more, { method: "POST", body: f });
  let res = await send("");
  if (res.status === 409 && confirm(t("pj.overwriteConfirm", { name }))) res = await send("&overwrite=true");
  const data = await res.json().catch(() => ({}));
  stateLine("#pj-state", () => res.ok ? t("pj.uploaded", { name }) : "⚠ " + (agDetail(data) || t("js.errorWord")));
  e.target.value = "";
  pjLoad();
};
async function exSave(body, stateSel) {
  const { ok, data } = await ssJson("/api/export/save", "POST", body);
  stateLine(stateSel, () => ok ? t("pj.written", { path: data.path }) : "⚠ " + (data.detail || ""));
}
document.querySelectorAll(".ex-save").forEach((b) => { b.onclick = () => exSave({ kind: b.dataset.kind }, "#ex-state"); });
$("#ex-har-in").onchange = async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  const res = await fetch("/api/import/har", { method: "POST", body: await f.text() });
  const data = await res.json().catch(() => ({}));
  stateLine("#ex-state", () => res.ok
    ? t("pj.imported", { n: data.imported }) + (data.skipped ? " · ⚠ " + t("pj.importSkipped", {
      n: data.skipped, why: (data.skipped_entries || []).slice(0, 3).map((s) => `#${s.entry}: ${s.reason}`).join("; ") }) : "")
      + (data.without_body ? " · ⚠ " + t("pj.importNoBody", { n: data.without_body,
        which: data.without_body_entries.map((n) => "#" + n).join(", ") }) : "")
    : "⚠ " + agDetail(data));
  e.target.value = "";
  loadFlows();
};
function rpQuery(download) {
  const q = new URLSearchParams({ min_sev: $("#rp-sev").value, title: $("#rp-title").value, requests: $("#rp-req").checked });
  if ($("#rp-host").value) q.set("host", $("#rp-host").value);
  if (download) q.set("download", "true");
  return "/api/report?" + q.toString();
}
$("#rp-view").onclick = () => { window.open(rpQuery(false), "_blank"); };
$("#rp-download").onclick = (e) => { e.currentTarget.href = rpQuery(true); };
$("#rp-save").onclick = () => exSave({ kind: "report", min_sev: $("#rp-sev").value, host: $("#rp-host").value || null,
  title: $("#rp-title").value, requests: $("#rp-req").checked }, "#rp-state");
async function rpHosts() {
  const { ok, data } = await ssJson("/api/issues");
  if (!ok) return;
  const sel = $("#rp-host");
  const cur = sel.value;
  sel.innerHTML = "";
  sel.appendChild(el("option", { value: "", text: t("is.allHosts") }));
  for (const h of [...new Set(data.issues.map((i) => i.host))].sort()) sel.appendChild(el("option", { value: h, text: vis(h) }));
  sel.value = cur;
}
async function nwLoad(quiet) {      // quiet: a newer message stands in #nw-state
  const { ok, data } = await ssJson("/api/network");
  if (!ok) { if (!formBase.nw) formNote("nw", "#nw-state"); return; }
  const s = data.settings;
  formFill("nw", { "#nw-up": String(s.upstream ?? ""), "#nw-auth": String(s.upstream_auth ?? ""), "#nw-verify": !!s.verify_upstream_tls,
    "#nw-cert": String(s.client_cert ?? ""), "#nw-reverse": s.reverse.join("\n"), "#nw-pass": s.passthrough.join("\n") });
  if (quiet !== true) formNote("nw", "#nw-state");
  const st = data.status;
  $("#nw-status").textContent = (data.storage ? storageText(data.storage) + "\n" : "") + (st
    ? (st.error ? "⚠ " + st.error + "\n" : "✓ " + t("nw.applied") + "\n") + `listen: ${st.listen}\n` + JSON.stringify(st.options, null, 1)
    : t("nw.noProxy"));
}
$("#nw-save").onclick = async () => {
  if (!formBase.nw) { formNote("nw", "#nw-state"); return; }
  const sent = formNow("nw");
  const { ok, data } = await ssJson("/api/network", "POST", {
    upstream: $("#nw-up").value.trim(), upstream_auth: $("#nw-auth").value.trim(), verify_upstream_tls: $("#nw-verify").checked,
    client_cert: $("#nw-cert").value.trim(), reverse: linesOf($("#nw-reverse").value), passthrough: linesOf($("#nw-pass").value) });
  stateLine("#nw-state", () => ok ? t("ic.rulesSaved") : "⚠ " + (data.detail || ""));
  if (!ok) return;
  formBase.nw = sent;
  const said = $("#nw-state").textContent;
  setTimeout(() => nwLoad($("#nw-state").textContent !== said), 1600);      // by then the proxy has said whether it took them
};
document.querySelector('.tab[data-pane="project"]').addEventListener("click", () => { pjLoad(); rpHosts(); nwLoad(); });

// ---- Plugins -------------------------------------------------------------
const plForms = {};      // plugin id -> its form on the page
async function plLoad() {
  const { ok, data } = await ssJson("/api/plugins");
  const tb = $("#pl-files");
  if (!ok) {
    tb.innerHTML = "";
    tb.appendChild(el("tr", {}, el("td", { colspan: "5", class: "pl-err", text: "⚠ " + t("pl.loadFailed") + (data.detail ? " " + data.detail : "") })));
    plLog();
    return;
  }
  $("#pl-dir").textContent = data.dir;
  tb.innerHTML = "";
  for (const f of data.files) {
    const names = f.plugins.map((p) => p.name).join(", ") || "—";
    const hooks = [...new Set(f.plugins.flatMap((p) => p.hooks))].join(", ") || "—";
    const status = f.error ? "⚠ " + f.error : (f.load_error ? "⚠ " + f.load_error : (f.enabled ? t("pl.loaded") : t("pl.off")));
    const cb = el("input", { type: "checkbox", checked: f.enabled, onchange: async (e) => {
      const r = await ssJson("/api/plugins/enable", "POST", { file: f.file, enabled: e.target.checked });
      stateLine("#pl-state", () => r.ok ? (r.data.error ? "⚠ " + r.data.error : t("ic.rulesSaved")) : "⚠ " + (r.data.detail || ""));
      plLoad();
    } });
    if (f.error) cb.disabled = true;
    tb.appendChild(el("tr", {}, el("td", {}, cb), el("td", { text: f.file + ".py" }),
      el("td", { text: names, title: f.plugins.map((p) => p.description).join("\n") }), el("td", { text: hooks }),
      el("td", { class: (f.error || f.load_error) ? "pl-err" : "", text: status })));
  }
  if (!data.files.length) tb.appendChild(el("tr", {}, el("td", { colspan: "5", class: "empty", text: t("pl.none") })));
  const forms = [];
  for (const p of data.loaded) {
    if (!p.fields.length) continue;
    // the form of a plugin that did not change stays, with what was typed in it and its last answer
    const sig = JSON.stringify([p.name, p.fields]);
    if (plForms[p.id] && plForms[p.id].sig === sig) { plForms[p.id].run.textContent = t("pl.run"); forms.push(plForms[p.id].box); continue; }
    const box = el("div", { class: "pl-form" }, el("div", { class: "pl-title", text: p.name }));
    const inputs = {};
    for (const fd of p.fields) {
      let inp;
      if (fd.type === "checkbox") inp = el("input", { type: "checkbox", checked: !!fd.default });
      else if (fd.type === "textarea") inp = el("textarea", { rows: "3", spellcheck: "false", value: String(fd.default || "") });
      else inp = el("input", { type: "text", value: String(fd.default || "") });
      inputs[fd.name] = inp;
      box.appendChild(el("label", { class: "lbl", text: fd.label }));
      box.appendChild(inp);
    }
    const out = el("pre", { class: "raw", hidden: true });
    const run = el("button", { text: t("pl.run"), onclick: async () => {
      const params = {};
      for (const [k, inp] of Object.entries(inputs)) params[k] = inp.type === "checkbox" ? inp.checked : inp.value;
      run.disabled = true;
      const r = await tryJson(`/api/plugins/${encodeURIComponent(p.id)}/run`, "POST", { params });
      run.disabled = false;
      out.hidden = false;
      out.textContent = r.ok ? (typeof r.data.result === "string" ? r.data.result : JSON.stringify(r.data.result, null, 2)) : "⚠ " + (r.data.detail || "");
      plLog();
    } });
    box.appendChild(el("div", { class: "rep-row" }, run));
    box.appendChild(out);
    plForms[p.id] = { sig, box, run };
    forms.push(box);
  }
  placeRows($("#pl-forms"), forms);
  plLog();
}
async function plLog() {
  const { ok, data } = await ssJson("/api/plugins/log?limit=200");
  if (!ok) return;
  $("#pl-log").textContent = data.log.map((l) =>
    `${fmtTime(l.created_at)}  ${l.process.padEnd(5)}  ${l.level.padEnd(5)}  ${l.plugin}: ${l.message}`).join("\n") || "—";
}
$("#pl-refresh").onclick = plLoad;
$("#pl-examples").onclick = async () => {
  const { ok, data } = await ssJson("/api/plugins/install-examples", "POST", {});
  stateLine("#pl-state", () => ok ? t("pl.copied", { n: data.copied.length }) : "⚠ " + (data.detail || ""));
  plLoad();
};
$("#pl-log-clear").onclick = async () => { await ssJson("/api/plugins/log", "DELETE"); plLog(); };
document.querySelector('.tab[data-pane="plugins"]').addEventListener("click", plLoad);


// ---- Infection: scan progress as a strip of tiles ------------------------
// Tiles stay the same elements between polls so newly reached ones turn red
// in a wave (staggered transitions); a tile flares where a finding appeared.
const SC_TILE_N = 40;
const scTileState = {};
function scTiles(j) {
  let st = scTileState[j.id];
  if (!st) {
    const box = el("div", { class: "sc-tiles", title: `${j.points_done}/${j.points_total}` });
    for (let i = 0; i < SC_TILE_N; i++) box.appendChild(el("i"));
    st = scTileState[j.id] = { box, on: 0, found: 0 };
  }
  const target = j.points_total ? Math.round((j.points_done / j.points_total) * SC_TILE_N) : 0;
  const tiles = st.box.children;
  for (let i = st.on; i < target; i++) {
    tiles[i].style.transitionDelay = ((i - st.on) * 35) + "ms";
    tiles[i].classList.add("on");
  }
  if (j.found.length > st.found && target > 0) tiles[Math.max(0, target - 1)].classList.add("hit");
  st.on = Math.max(st.on, target);
  st.found = j.found.length;
  st.box.title = `${j.points_done}/${j.points_total}`;
  return st.box;
}

// ---- MCP discovery -------------------------------------------------------
// Everything shown here comes from the target server: only textContent is used.
const mcp = { last: null, at: "" };      // at: the endpoint that gave `last`, and with it the session id

function mcpHeaderLines() {
  return $("#mcp-headers").value.split("\n").map((l) => l.trim()).filter((l) => l.includes(":"));
}

// A Repeater tab with a JSON-RPC POST to the endpoint (session id + extra headers).
function mcpToRepeater(name, message) {
  const endpoint = $("#mcp-endpoint").value.trim();
  const { origin, path } = repSplitUrl(endpoint);
  const lines = [`POST ${path} HTTP/1.1`, "Host: " + origin.replace(/^[a-z]+:\/\//i, ""),
    "Content-Type: application/json", "Accept: application/json, text/event-stream"];
  // a session belongs to the server that opened it, and "initialize" opens a new one
  if (mcp.last && mcp.last.session_id && mcp.at === endpoint && message.method !== "initialize") lines.push("Mcp-Session-Id: " + mcp.last.session_id);
  lines.push(...mcpHeaderLines());
  repNewTab({ target: origin, raw: lines.join("\n") + "\n\n" + JSON.stringify(message, null, 0) }, name);
  const tab = document.querySelector('.tab[data-pane="repeater"]');
  if (tab) tab.click();
}

// Argument skeleton from a JSON schema (optional arguments included: they are attack surface).
function mcpSkeleton(schema) {
  const out = {};
  for (const [k, v] of Object.entries((schema && schema.properties) || {})) {
    const p = v || {};
    const t = Array.isArray(p.type) ? p.type[0] : p.type;
    out[k] = p.default !== undefined ? p.default
      : t === "number" || t === "integer" ? 0 : t === "boolean" ? false
      : t === "array" ? [] : t === "object" ? {} : "";
  }
  return out;
}

let mcpSeq = 10;
function mcpList(title, items, toMessage, describe) {
  const box = el("div", { class: "mcp-list" }, el("h4", { text: `${title} (${items.length})` }));
  for (const it of items) {
    const row = el("div", { class: "mcp-item" },
      el("button", { class: "mini", text: "→ Repeater", onclick: () => mcpToRepeater(it.name || it.uri || it.uriTemplate, toMessage(it)) }),
      el("code", { text: it.name || it.uri || it.uriTemplate || "?" }),
      el("span", { class: "hint", text: " " + (describe(it) || "") }));
    box.appendChild(row);
  }
  return box;
}

// the server writes what it likes there
function mcpArgs(x) { return Array.isArray(x.arguments) ? x.arguments.filter((a) => a && typeof a === "object") : []; }

function mcpRender(d) {
  mcp.last = d;
  $("#mcp-result").hidden = false;
  const info = d.server_info ? `${d.server_info.name || "?"} ${d.server_info.version || ""}` : "—";
  stateLine("#mcp-server", () => `${info} · protocol ${d.protocol_version || "?"} · ${t("mcp.session")}: ${d.session_id || t("mcp.none")}`);
  $("#mcp-instructions").hidden = !d.instructions;
  $("#mcp-instructions").textContent = d.instructions || "";
  // "<method>: no JSON-RPC response (HTTP <status>)" is the engine's own sentence (mcpclient.discover); other errors are the server's
  stateLine("#mcp-errors", () => (d.errors || []).map((x) => {
    const m = /^([\w/]+): no JSON-RPC response \(HTTP (\d+)\)$/.exec(x);
    return m ? t("mcp.noJsonRpc", { method: m[1], status: m[2] }) : x;
  }).join(" · ") + (d.www_authenticate ? " · WWW-Authenticate: " + d.www_authenticate : ""));
  const lists = $("#mcp-lists");
  lists.innerHTML = "";
  lists.appendChild(mcpList("tools", d.tools || [],
    (x) => ({ jsonrpc: "2.0", id: ++mcpSeq, method: "tools/call", params: { name: x.name, arguments: mcpSkeleton(x.inputSchema) } }),
    (x) => [x.description, x.inputSchema && x.inputSchema.properties ? "(" + Object.keys(x.inputSchema.properties).join(", ") + ")" : ""].filter(Boolean).join(" ")));
  lists.appendChild(mcpList("resources", d.resources || [],
    (x) => ({ jsonrpc: "2.0", id: ++mcpSeq, method: "resources/read", params: { uri: x.uri } }),
    (x) => [x.name !== x.uri ? x.name : "", x.mimeType, x.description].filter(Boolean).join(" · ")));
  lists.appendChild(mcpList("resource templates", d.resource_templates || [],
    (x) => ({ jsonrpc: "2.0", id: ++mcpSeq, method: "resources/read", params: { uri: x.uriTemplate } }),
    (x) => [x.name, x.description].filter(Boolean).join(" · ")));
  lists.appendChild(mcpList("prompts", d.prompts || [],
    (x) => ({ jsonrpc: "2.0", id: ++mcpSeq, method: "prompts/get",
              params: { name: x.name, arguments: Object.fromEntries(mcpArgs(x).map((a) => [a.name, ""])) } }),
    (x) => [x.description, mcpArgs(x).length ? "(" + mcpArgs(x).map((a) => a.name).join(", ") + ")" : ""].filter(Boolean).join(" ")));
}

$("#mcp-discover").onclick = async () => {
  const endpoint = $("#mcp-endpoint").value.trim();
  if (!endpoint) { stateLine("#mcp-state", () => t("mcp.needEndpoint")); return; }
  const headers = mcpHeaderLines().map((l) => { const i = l.indexOf(":"); return [l.slice(0, i).trim(), l.slice(i + 1).trim()]; });
  const { gen } = project;
  $("#mcp-discover").disabled = true;
  stateLine("#mcp-state", () => t("mcp.running"));
  try {
    const { ok, data } = await tryJson("/api/mcp/discover", "POST", { endpoint, headers });
    if (gen !== project.gen) return;
    if (!ok) { stateLine("#mcp-state", () => "⚠ " + (data.detail || "")); return; }
    mcp.at = endpoint;
    mcpRender(data);
    stateLine("#mcp-state", () => t("mcp.done", { tools: data.tools.length, resources: data.resources.length,
      templates: data.resource_templates.length, prompts: data.prompts.length })
      + notStoredTail(data));
    loadFlows();
  } finally {
    $("#mcp-discover").disabled = false;
  }
};

$("#mcp-init").onclick = () => {
  if (!$("#mcp-endpoint").value.trim()) { stateLine("#mcp-state", () => t("mcp.needEndpoint")); return; }
  mcpToRepeater("initialize", { jsonrpc: "2.0", id: 1, method: "initialize",
    params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "repeater", version: "1.0" } } });
};

// ---- JWT: weak HMAC secret search ----------------------------------------
$("#jwt-crack-file").onchange = async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  const ta = $("#jwt-crack-words");
  const cur = ta.value.replace(/\n+$/, "");
  ta.value = (cur ? cur + "\n" : "") + (await f.text()).replace(/\r/g, "");
  e.target.value = "";
};
$("#jwt-crack").onclick = async () => {
  const token = $("#jwt-token").value.trim();
  const words = $("#jwt-crack-words").value.split("\n").filter((w) => w !== ""), { gen } = project;
  $("#jwt-crack").disabled = true;
  stateLine("#jwt-crack-state", () => t("jwt.cracking"));
  try {
    const { ok, data } = await tryJson("/api/jwt/crack", "POST",
      { token, wordlist: words, builtin: $("#jwt-crack-builtin").checked });
    if (gen !== project.gen) return;
    if (!ok) { stateLine("#jwt-crack-state", () => "⚠ " + (data.detail || "")); return; }
    if (data.secret !== null) {
      if ($("#jwt-token").value.trim() === token) $("#jwt-secret").value = data.secret;      // else it is not this token's
      stateLine("#jwt-crack-state", () => t("jwt.cracked", { alg: data.alg, secret: data.secret === "" ? "(empty)" : data.secret, tried: data.tried }));
    } else {
      stateLine("#jwt-crack-state", () => t("jwt.notCracked", { alg: data.alg, tried: data.tried }));
    }
  } finally {
    $("#jwt-crack").disabled = false;
  }
};

// ---- Repeater: insert a file as {{b64:...}} at the cursor ----------------
$("#rep-file").onchange = async (e) => {
  const f = e.target.files[0];
  e.target.value = "";
  if (!f) return;
  if (f.size > 10 * 1024 * 1024) { say(t("rep.fileTooBig")); return; }
  const bytes = new Uint8Array(await f.arrayBuffer());
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  insertAtCursor($("#rep-raw"), "{{b64:" + btoa(bin) + "}}");
  repSaveActive();
  repPersist();
};

// ---- WebSocket Repeater ----------------------------------------------------
// Messages come from the target: rendered with textContent only.
const wsr = { id: null, seen: 0, timer: null };
const WSR_SKIP = /^(upgrade|connection|sec-websocket-key|sec-websocket-version|sec-websocket-extensions|content-length)$/i;

function wsrSetState(d) {
  const st = d.state + (d.status ? ` (${d.status})` : "") + (d.error ? " — " + d.error : "");
  stateLine("#wsr-state", () => t("wsr.state", { state: st, status: "" }));
  const open = d.state === "open";
  $("#wsr-send").disabled = !open;
  $("#wsr-close").disabled = !open;
  $("#wsr-open").disabled = open;
  if (!open && wsr.timer) { clearInterval(wsr.timer); wsr.timer = null; }
}

function wsrAppend(msgs) {
  const box = $("#wsr-messages");
  for (const m of msgs) {
    const arrow = m.dir === "out" ? "▲" : "▼";
    const body = m.text != null ? m.text : "[" + m.type + "] " + (m.base64 || "");
    box.appendChild(el("div", { class: "ws-msg " + (m.dir === "out" ? "c2s" : "s2c") },
      el("span", { class: "dir", text: arrow }),
      (m.type === "text" || m.type === "binary") ? body : `[${m.type}] ${body}`,
      el("span", { class: "t", text: fmtTime(m.t) })));
  }
  const sc = box.parentElement || box;
  sc.scrollTop = sc.scrollHeight;
}

async function wsrPoll() {
  if (!wsr.id) return;
  const id = wsr.id;
  const r = await fetch(`/api/wsrep/${id}?since=${wsr.seen}`);
  if (r.status === 404 && id === wsr.id) wsrSetState({ state: "closed" });      // another project was opened: it is gone
  if (!r.ok) return;
  const d = await r.json();
  if (id !== wsr.id) return;
  // Polls overlap (timer, send): another answer may have shown the first of these messages already.
  const fresh = d.total - wsr.seen;
  if (fresh > 0) { wsr.seen = d.total; wsrAppend(d.messages.slice(-fresh)); }
  wsrSetState(d);
}

$("#wsr-from-history").onclick = () => {
  if (!current) { say(t("js.selectFlowFirst")); return; }
  const scheme = current.scheme === "https" ? "wss" : "ws";
  const def = (current.scheme === "https" && current.port === 443) || (current.scheme === "http" && current.port === 80);
  $("#wsr-url").value = `${scheme}://${urlHost(current.host)}${def ? "" : ":" + current.port}${current.path}`;
  $("#wsr-headers").value = editorHeaders(current)
    .filter(([k]) => !WSR_SKIP.test(k)).map(([k, v]) => `${k}: ${v}`).join("\n");
};
$("#wsr-from-conn").onclick = () => {
  if (ws.url) $("#wsr-url").value = ws.url.replace(/^http/i, "ws");
};
$("#wsr-open").onclick = async () => {
  const url = $("#wsr-url").value.trim();
  if (!url) { stateLine("#wsr-state", () => t("wsr.needUrl")); return; }
  const headers = $("#wsr-headers").value.split("\n").map((l) => l.trim()).filter((l) => l.includes(":"))
    .map((l) => { const i = l.indexOf(":"); return [l.slice(0, i).trim(), l.slice(i + 1).trim()]; });
  $("#wsr-open").disabled = true;
  stateLine("#wsr-state", () => t("wsr.connecting"));
  const { ok, data } = await ssJson("/api/wsrep/open", "POST", { url, headers });
  if (!ok) { stateLine("#wsr-state", () => "⚠ " + (data.detail || "")); $("#wsr-open").disabled = false; return; }
  wsr.id = data.id; wsr.seen = data.total;
  $("#wsr-messages").innerHTML = "";
  wsrAppend(data.messages);
  wsrSetState(data);
  if (notStoredTail(data)) { const { say } = stateLines["#wsr-state"]; stateLine("#wsr-state", () => say() + notStoredTail(data)); }
  if (data.state === "open" && !wsr.timer) wsr.timer = setInterval(wsrPoll, 700);
  loadFlows();
};
$("#wsr-send").onclick = async () => {
  const binary = $("#wsr-type").value === "binary";
  const val = $("#wsr-body").value;
  const { ok, data } = await ssJson(`/api/wsrep/${wsr.id}/send`, "POST", binary ? { base64: val.trim() } : { text: val });
  if (!ok) stateLine("#wsr-state", () => "⚠ " + (data.detail || ""));
  wsrPoll();
};
$("#wsr-close").onclick = async () => {
  if (!wsr.id) return;
  const { data } = await ssJson(`/api/wsrep/${wsr.id}/close`, "POST");
  await wsrPoll();
  if (data) wsrSetState(data);
};

// ---- PoC generators: CSRF, clickjacking, exploit server -------------------
const poc = { flow: null };
function pocShow(out) {
  $("#ex-html").value = out.html;
  if (window.bwUi) window.bwUi.reveal($("#ex-html"));
  $("#ex-head").value = out.head;
  $("#ex-notes").textContent = (out.notes || []).map((n) => "· " + n).join("  ");
}
// One field per line: a line break in it is written \n (or \r), a backslash \\ and a "=" in the name \=.
const csrfEsc = (s) => s.replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/\r/g, "\\r");
const csrfUnesc = (s) => s.replace(/\\([\\nr=])/g, (_, c) => ({ n: "\n", r: "\r" })[c] || c);
function csrfFieldLines() {
  return $("#csrf-fields").value.split("\n").filter((l) => l !== "").map((l) => {
    const name = /^(?:[^\\=]|\\.|\\$)*/.exec(l)[0];
    return [csrfUnesc(name), csrfUnesc(l.slice(name.length + 1))];
  });
}
async function csrfGenerate(fields) {
  if (poc.flow == null) { stateLine("#csrf-state", () => t("js.selectFlowFirst")); return; }
  const flow = poc.flow, { gen } = project;
  const { ok, data } = await ssJson("/api/poc/csrf", "POST", {
    flow_id: flow, fields, method: $("#csrf-method").value, encoding: $("#csrf-encoding").value,
    delivery: $("#csrf-delivery").value, auto_submit: $("#csrf-auto").checked,
    action: $("#csrf-action").value.trim(), prestep_url: $("#csrf-prestep").value.trim(),
    referrer: $("#csrf-referrer").value, referrer_query: $("#csrf-refq").value.trim() });
  if (poc.flow !== flow || gen !== project.gen) return;      // another request was chosen meanwhile
  if (!ok) { stateLine("#csrf-state", () => "⚠ " + (data.detail || "")); return; }
  $("#csrf-fields").value = data.fields.map(([n, v]) => csrfEsc(n).replace(/=/g, "\\=") + "=" + csrfEsc(v)).join("\n");
  $("#csrf-state").textContent = `#${poc.flow} · ${data.method} · ${data.encoding}`;
  pocShow(data);
}
$("#csrf-gen").onclick = () => {
  if (selectedId == null) { stateLine("#csrf-state", () => t("js.selectFlowFirst")); return; }
  poc.flow = selectedId;
  csrfGenerate(null);
};
$("#csrf-regen").onclick = () => csrfGenerate(csrfFieldLines());

$("#cj-from-sel").onclick = async () => {
  if (selectedId == null) { stateLine("#cj-state", () => t("js.selectFlowFirst")); return; }
  const id = selectedId, { ok, data } = await ssJson(`/api/flows/${id}`);
  if (ok && id === selectedId) $("#cj-url").value = data.url;
};
$("#cj-gen").onclick = async () => {
  const decoys = [], { gen } = project;
  for (const line of $("#cj-decoys").value.split("\n").filter((l) => l.trim())) {
    const [top, left, ...text] = line.split(",");
    if (intText(top) == null || (left ?? "").trim() && intText(left) == null) {
      $("#cj-decoys").focus();
      stateLine("#cj-state", () => "⚠ " + t("cj.badDecoy", { line: vis(line) }));
      return;
    }
    decoys.push({ top: intText(top), left: intText(left ?? "") || 0, text: text.join(",").trim() || "Click me" });
  }
  const bad = badNum(["#cj-w", "#cj-h"]) || badNum(["#cj-op"], true);
  if (bad) { stateLine("#cj-state", () => bad()); return; }
  const op = numText($("#cj-op").value, true);
  const { ok, data } = await ssJson("/api/poc/clickjacking", "POST", {
    url: $("#cj-url").value.trim(), decoys, width: tlNum("#cj-w", 1000), height: tlNum("#cj-h", 700),
    opacity: op ?? 0.1, sandbox: $("#cj-sandbox").checked });
  if (gen !== project.gen) return;
  stateLine("#cj-state", () => ok ? t("cj.done", { n: decoys.length }) : "⚠ " + (data.detail || ""));
  if (ok) pocShow(data);
};

async function exSend(action) {
  const server = $("#ex-server").value.trim();
  if (!server) { stateLine("#exs-state", () => t("ex.needServer")); return; }
  $("#exs-state").textContent = "…";
  const { gen } = project;
  const { ok, data } = await tryJson("/api/poc/exploit-server", "POST", {
    server, html: $("#ex-html").value, head: $("#ex-head").value, path: $("#ex-path").value.trim() || "/exploit", action });
  if (gen !== project.gen) return null;
  if (!ok) { stateLine("#exs-state", () => "⚠ " + (data.detail || "")); return null; }
  stateLine("#exs-state", () => `${data.ok ? "✓" : "⚠"} ${t("ex.act." + action)} · HTTP ${data.status} · ${data.exploit_url}`
    + notStoredTail(data));
  const logBox = $("#ex-log");
  logBox.hidden = action !== "ACCESS_LOG";
  if (action === "ACCESS_LOG") stateLine("#ex-log", () => data.log_text || t("ex.logEmpty"));
  loadFlows();
  return data;
}
$("#ex-store").onclick = () => exSend("STORE");
$("#ex-view").onclick = async () => {
  const d = await exSend("STORE");
  if (d && d.ok) window.open(d.exploit_url, "_blank", "noopener");
};
$("#ex-deliver").onclick = () => exSend("DELIVER_TO_VICTIM");   // the POST carries the page; the server hop is followed in one call
$("#ex-log-btn").onclick = () => exSend("ACCESS_LOG");
oneClick("#ex-store", "#ex-view", "#ex-deliver");
$("#ex-copy").onclick = async () => { await copyText($("#ex-html").value); stateLine("#exs-state", () => t("ex.copied")); };

// ---- Bug bounty report draft (HackerOne form) ------------------------------
// text: the draft as loaded, to notice edits; loaded (issue), title, lang, redact: what it was loaded with.
const h1 = { id: null, seq: 0, text: "", loaded: null, title: "", lang: "en", redact: true };
async function h1Load(id) {
  if ($("#h1-md").value !== h1.text) {
    // back from another issue: the edited draft is only hidden
    const back = h1.id == null && id === h1.loaded && $("#h1-lang").value === h1.lang && $("#h1-redact").checked === h1.redact;
    if (back || !confirm(t("h1.discard"))) {
      $("#h1-lang").value = h1.lang; $("#h1-redact").checked = h1.redact;
      if (id === h1.loaded) { h1.id = id; $("#h1-box").hidden = false; }
      return;
    }
  }
  h1.id = id;
  const seq = ++h1.seq;
  const q = new URLSearchParams({ lang: $("#h1-lang").value, redact: $("#h1-redact").checked });
  const { ok, data } = await ssJson(`/api/issues/${id}/h1-report?${q}`);
  if (h1.id !== id || h1.seq !== seq) return;      // another issue, language, redaction or project was chosen meanwhile
  $("#h1-box").hidden = false;
  if (!ok) {
    $("#h1-md").value = h1.text = "";      // not the draft of the issue before
    stateLine("#h1-state", () => "⚠ " + (data.detail || "")); return;
  }
  $("#h1-state").textContent = "";
  const tb = $("#h1-fields");
  tb.innerHTML = "";
  for (const [k, v] of [["Title", data.title], ["Asset", data.asset], ["Weakness", data.weakness || "—"], ["Severity", data.severity]]) {
    const copy = el("button", { class: "mini", text: t("h1.copyOne") });
    copy.onclick = async () => { await copyText(v); stateLine("#h1-state", () => t("ex.copied")); };
    const tr = el("tr", {});
    tr.append(el("td", { class: "hint", text: k }), el("td", { class: "mono", text: v }), el("td", {}));
    tr.lastChild.appendChild(copy);
    tb.appendChild(tr);
  }
  $("#h1-md").value = data.markdown;
  Object.assign(h1, { text: $("#h1-md").value, loaded: id, title: data.title, lang: q.get("lang"), redact: q.get("redact") === "true" });
}
$("#h1-lang").onchange = () => h1.id != null && h1Load(h1.id);
$("#h1-redact").onchange = () => h1.id != null && h1Load(h1.id);
$("#h1-copy").onclick = async () => { await copyText($("#h1-md").value); stateLine("#h1-state", () => t("ex.copied")); };
$("#h1-download").onclick = () => {
  if (h1.id == null) return;
  const text = `# ${h1.title}\n\n` + $("#h1-md").value;      // the box, with the user's edits
  // The desktop window has no downloads: the file goes to exports/ there.
  if (window.pywebview || /QtWebEngine/.test(navigator.userAgent)) return exSave({ kind: "draft", text }, "#h1-state");
  const a = el("a", { href: URL.createObjectURL(new Blob([text], { type: "text/markdown" })), download: `report-${h1.id}.md` });
  document.body.appendChild(a); a.click(); a.remove();
};


// ---- Agent policy: budget, approvals, audit -------------------------------------------
const AG_MODES = ["allow", "ask", "deny"];
const AG_CATS = ["large_job", "unsafe_methods", "race", "raw", "exploit_write", "foreign_host", "password_guess", "internal_address", "account_change"];
for (const k of AG_CATS) {
  $("#ag-" + k).innerHTML = AG_MODES.map((m) => `<option value="${m}" data-i18n="ag.m.${m}">${escapeHtml(t("ag.m." + m))}</option>`).join("");
}

function agCell(tr, text, cls) {
  const td = document.createElement("td");
  td.textContent = text;
  if (cls) td.className = cls;
  tr.appendChild(td);
  return td;
}

function agBtn(label, cls, fn) {
  const b = document.createElement("button");
  b.className = "mini " + (cls || "");
  b.textContent = label;
  b.onclick = fn;
  return b;
}

// One validation error with the field it is about ("replace.0.to: String should ...").
function agWrong(e) {
  const at = (e.loc || []).slice(1).join(".");
  return e.msg ? (at ? at + ": " : "") + e.msg : JSON.stringify(e);
}
// An HTTP error's `detail`: a string, or FastAPI's list of validation errors.
function agDetail(d) {
  const x = d && d.detail;
  if (!x) return "";
  if (x === "Missing or invalid Blackwall API token") return ENDED.detail;      // security.check_request, in an answer read without ssJson
  return typeof x === "string" ? x : Array.isArray(x) ? x.map(agWrong).join("; ") : JSON.stringify(x);
}

async function agDecide(id, verb) {
  const res = await fetch(`/api/agent/approvals/${id}/${verb}`, { method: "POST" }).catch(() => null);
  if (!res || !res.ok) {
    const d = res ? await res.json().catch(() => ({})) : {};
    stateLine("#ag-state", () => `⚠ ${id}: ${agDetail(d) || t("ag.error", { n: res ? res.status : "—" })}`);
  }
  return agLoadTables();
}
// Why the engine asks, in the user's language; an unknown reason in the engine's own words.
function agWhy(a) {
  const own = (a.categories || []).map((c) => t("ag.cat." + c, null, ""));
  return own.length && own.every(Boolean) ? own.join("; ") : a.why || "—";
}

async function agLoadApprovals() {
  const res = await fetch("/api/agent/approvals");
  if (!res.ok) return [];
  const list = (await res.json()).approvals || [];
  const pending = list.filter((a) => a.status === "pending");
  const badge = $("#ag-badge");
  badge.hidden = !pending.length;
  badge.textContent = pending.length;
  $("#ag-pend-count").textContent = pending.length ? `(${pending.length})` : "";
  if (window.bwUi) window.bwUi.approvals(pending);
  const sig = getLang() + JSON.stringify(list);
  if (sig === agSig) return list;      // polled every 4 s: nothing moves under the pointer unless something changed
  agSig = sig;
  agDrawPending(pending, list);
  const tb = $("#ag-approvals"), done = list.filter((a) => a.status !== "pending").slice(0, 50);
  keepFocus(tb, () => agDrawDone(tb, done));
  return list;
}
let agSig = null;
const agOpen = new Set();      // decisions whose whole text is shown
// A decision is one row: the request and the tool. Its button opens the whole text of the action in a row below.
function agDrawDone(tb, done) {
  tb.innerHTML = "";
  for (const a of done) {
    const r = agRequestLine(a.what), tool = a.tool || "—";
    const full = el("tr", { class: "ag-full", id: "ag-full-" + a.id, hidden: !agOpen.has(a.id) },
      el("td", { colspan: "5" }, el("p", { class: "hint ag-more", text: [a.id, a.run_id, agWhy(a)].join(" · ") }), el("pre", { class: "ask-what", text: visText(a.what), tabindex: "0", role: "region", "aria-label": t("ag.whatFull") + " " + a.id })));
    const btn = el("button", { class: "ag-row", "aria-expanded": String(agOpen.has(a.id)), "aria-controls": "ag-full-" + a.id, onclick: () => {
      full.hidden = agOpen.has(a.id);
      if (full.hidden) agOpen.delete(a.id); else agOpen.add(a.id);
      btn.setAttribute("aria-expanded", String(!full.hidden));
    } }, el("i", { class: "i i-chevron", "aria-hidden": "true" }),
      el("span", { class: "ag-req" }, el("span", { class: "mono", text: r ? vis(agAddress(r)) : tool }),
        r && r.more > 0 ? el("b", { text: t("ag.moreN", { n: r.more }) }) : null, r ? el("small", { text: tool }) : null));
    const tr = el("tr", { "data-key": "done:" + a.id });
    agCell(tr, a.id); agCell(tr, a.run_id); agCell(tr, "").appendChild(btn); agCell(tr, agWhy(a)); agCell(tr, t("ag.ap." + a.status, null, a.status));
    tb.append(tr, full);
  }
  if (!done.length) tb.appendChild(el("tr", {}, el("td", { colspan: "5", class: "empty", text: t("ag.noDec") })));
}
// The cards of #ag-pending by approval id. While the pointer is over the list no card moves: a decided or expired one stays
// where it is, at its height and without buttons, so the next click cannot land on another request.
const agCards = new Map();      // id -> { box, foot, done }
let agList = [[], []], agQuiet = 0;
// One card per waiting request, the oldest first so a new one never pushes a card away from the pointer.
function agDrawPending(pending, list) {
  const box = $("#ag-pending");
  agList = [pending, list || []];
  const open = new Map(pending.map((a) => [a.id, a])), lang = getLang();
  const hover = !!box.matches && box.matches(":hover");
  const top = (c) => (c.box.getBoundingClientRect ? c.box.getBoundingClientRect().top : 0);
  const before = new Map([...agCards].map(([id, c]) => [id, top(c)]));
  let held = null, moved = false;      // held: the control of a card that is drawn again (language switch); moved: the card with the focus goes
  for (const [id, c] of agCards) {
    if (open.has(id) && c.lang === lang && c.sig === JSON.stringify(open.get(id))) continue;
    if (c.unwatch) c.unwatch();
    if (open.has(id)) { if (c.box.contains(document.activeElement)) held = document.activeElement.dataset.key; agCards.delete(id); continue; }
    if (!c.done) agSettle(c, (agList[1].find((a) => a.id === id) || {}).status || "expired");
    if (hover) continue;
    // decided with the keyboard: it waits until the focus moves on. With the mouse: the pointer has left, the focus goes on.
    const has = c.box.contains(document.activeElement);
    if (!has || c.mouse) { agCards.delete(id); moved = moved || has; }
  }
  for (const a of [...pending].sort((x, y) => (x.created || 0) - (y.created || 0))) if (!agCards.has(a.id)) agCards.set(a.id, agCard(a, lang));
  for (const id of agSeen.keys()) if (!agCards.has(id)) agSeen.delete(id);
  const cards = [...agCards.values()].sort((x, y) => x.created - y.created);
  const calm = el("section", { class: "card calm" }, el("h2", { text: t("ag.noPending") }), el("p", { text: t("ag.noPendingD") }));
  placeRows(box, cards.length ? cards.map((c) => c.box) : [calm]);
  // cards moved: a click aimed at the old picture is not taken for a moment
  if ([...agCards].some(([id, c]) => before.has(id) && Math.abs(top(c) - before.get(id)) > 4)) {
    agHold(1000);
  }
  if (held) for (const b of [...box.querySelectorAll("button"), ...box.querySelectorAll("summary")]) if (b.dataset.key === held) focusOn(b);
  if (moved) focusOn((cards.length ? cards[0].box : calm).querySelector("h2"));      // the name of the next request, never its button
}
function agHold(ms) {
  const box = $("#ag-pending");
  agQuiet = Math.max(agQuiet, Date.now() + ms);
  box.classList.add("quiet");
  setTimeout(() => { if (Date.now() >= agQuiet) box.classList.remove("quiet"); }, ms + 50);
}
// The buttons stick to the bottom of the window: with several cards, scrolling puts those of another card under the pointer.
$("#page").addEventListener("scroll", () => { if (agCards.size > 1 && Date.now() + 300 > agQuiet) agHold(400); });
// The request line of the action, when its summary names requests (agentpolicy._render); the whole summary stays below it.
function agRequestLine(what) {
  const rows = [...String(what).matchAll(/^ {2}\[(\d+)x\] (.*?) {2}-> {2}(\S+)/gm)];
  if (!rows.length) return null;
  // the list is cut when there are many; the headings carry the full number
  const sum = (all) => all.reduce((n, r) => n + Number(r[1]), 0), heads = [...String(what).matchAll(/^(?:STATE-CHANGING OR NON-STANDARD|OTHER) REQUESTS \((\d+)\):$/gm)];
  return { line: rows[0][2], to: rows[0][3], more: Math.max(sum(rows), sum(heads)) - 1 };
}
// Method and address of that line. A target that is no plain path stays as it is, beside the server it goes to.
function agAddress(r) {
  const m = /^(\S+) (\/\S*)(?: HTTP\/[\d.]+)?$/.exec(r.line);
  return m ? `${m[1]} ${r.to}${m[2]}` : `${r.line} → ${r.to}`;
}
function agCard(a, lang) {
  const c = { lang, sig: JSON.stringify(a), created: a.created || 0, done: false };
  const btn = (key, cls, verb) => {
    // the second click of a double click could land on the next card
    const b = el("button", { class: cls, text: t(key), onclick: (e) => {
      if ((e && e.detail > 1) || (e && e.detail && Date.now() < agQuiet) || c.done || c.busy) return;
      if (verb === "approve" && !c.kept.seen) { if (window.bwUi) window.bwUi.tell(t("ag.seeFirst")); return; }
      c.busy = true; c.mouse = !!(e && e.detail);
      agDecide(a.id, verb).finally(() => { c.busy = false; });
    } });
    b.dataset.key = verb + ":" + a.id;
    return b;
  };
  const fact = (k, v) => el("div", {}, el("dt", { text: t(k) }), el("dd", { text: v }));
  const time = (s) => (s ? fmtTime(s) : "—"), r = agRequestLine(a.what), d = a.request_details || {}, reqs = d.requests || [];
  const kept = agSeen.get(a.id) || { seen: false, open: new Set() };      // what was looked at, also after a language switch
  agSeen.set(a.id, kept);
  Object.assign(c, { kept, closed: new Set(), left: el("div", { class: "ask-l" }), allow: btn("ag.allowOnce", "strong", "approve") });
  c.foot = el("div", { class: "ask-f" }, c.left, c.allow, btn("ag.denyBtn", "danger", "deny"));
  c.id = a.id; c.icon = el("i", { class: "i i-warn", "aria-hidden": "true" }); c.name = el("span", { class: "ask-k", text: t("ag.waiting") });
  c.end = el("div", { class: "ask-end" });
  const shown = reqs.reduce((n, q) => n + (q.times || 1), 0), total = Math.max(d.requests_total || 0, shown), one = reqs.length === 1 && total === 1;
  const warn = d.truncated ? (reqs.length ? t("ag.partial", { n: total, m: shown }) : d.requests_total ? t("ag.unknownReqs", { n: d.requests_total }) : "") : "";
  const raw = el("pre", { class: "ask-what", text: visText(a.what), tabindex: "0", role: "region", "aria-label": t(reqs.length ? "ag.raw" : "ag.whatFull") });
  const title = one ? agLine(reqs[0]) : reqs.length ? t("ag.nReq", { tool: a.tool || "—", n: total }) : r ? vis(r.line) : a.tool || "—";
  c.box = el("section", { class: "card ask", "aria-label": t("ag.waiting") + " " + a.id },
    el("div", { class: "ask-h" }, c.icon, c.name, el("span", { class: "hint mono", text: a.id })),
    el("h2", { class: "ask-t", text: title }),
    r && !reqs.length ? el("p", { class: "hint mono", text: "→ " + vis(r.to) + (r.more > 0 ? " · " + t("ag.moreReq", { n: r.more }) : "") }) : null,
    warn ? el("p", { class: "ask-n" }, el("i", { class: "i i-warn", "aria-hidden": "true" }), el("b", { text: warn })) : null,
    el("h3", { text: t("ag.whyT") }), el("p", { class: "ask-why", text: agWhy(a) }),
    d.max_requests > total ? el("p", { class: "hint", text: t("ag.charged", { n: d.max_requests }) }) : null,
    ...(reqs.length ? reqs.map((q, i) => agRequest(c, q, i, one)) : [el("h3", { text: t("ag.whatFull") }), raw]),
    c.end,
    reqs.length ? el("details", { class: "fold" }, el("summary", { text: t("ag.raw") }), raw) : null,
    el("dl", { class: "facts" }, fact("ag.tool", a.tool || "—"), fact("ag.runL", a.run_id || "—"), fact("ag.asked", time(a.created)), fact("ag.expires", time(a.expires))),
    c.foot);
  // The buttons stay in view, so a long request could be allowed unread: "allow" waits until its end was on the screen.
  if (!window.IntersectionObserver) kept.seen = true;
  if (!kept.seen) {
    // It has to stay there: while the screen is being built (the map above grows) the end can flash by.
    let timer = 0, stayed = 0;
    c.unwatch = () => { clearInterval(timer); c.watch.disconnect(); };      // a card that is drawn again must not go on counting for the new one
    const look = () => {
      if (document.hidden || agCards.get(a.id) !== c) { stayed = 0; return; }
      const e = c.end.getBoundingClientRect ? c.end.getBoundingClientRect() : null, f = e && c.foot.getBoundingClientRect();
      stayed = window.bwMapDrawn !== false && (!e || e.bottom <= f.top + 1) ? stayed + 1 : 0;
      if (stayed >= 4) { c.unwatch(); kept.seen = true; agFoot(c); }
    };
    c.watch = new IntersectionObserver((es) => { clearInterval(timer); stayed = 0; if (es[es.length - 1].isIntersecting) timer = setInterval(look, 150); }, { rootMargin: "0px 0px -64px 0px" });
    c.watch.observe(c.end);
  }
  agFoot(c);
  return c;
}
const agSeen = new Map();      // id -> { seen: its end was on the screen, open: the parts that were opened }
const AG_OPEN = 3, AG_LINES = 16, AG_CHARS = 1200;      // requests that start open; how much of a body
const agSize = (n) => Number(n || 0).toLocaleString(getLang() === "en" ? "en-GB" : "tr-TR") + " B";
const agLine = (q) => vis(q.method) + " " + vis((q.url || {}).text);
// The left end of the buttons: the way on while the end was not seen, then what the decision covers.
function agFoot(c) {
  if (c.done) return;
  const had = c.left.contains && c.left.contains(document.activeElement), k = c.kept;
  if (k.seen) { c.allow.removeAttribute("aria-disabled"); c.allow.removeAttribute("title"); }
  else { c.allow.setAttribute("aria-disabled", "true"); c.allow.setAttribute("title", t("ag.seeFirst")); }
  c.left.textContent = "";
  if (!k.seen) {
    const b = el("button", { class: "bi i-down", text: t("ag.seeRest"), title: t("ag.seeFirst"), onclick: () => { const p = $("#page"); p.scrollTop += Math.max(120, p.clientHeight - 200); } });
    b.dataset.key = "rest:" + c.id;
    c.left.appendChild(b);
    return;
  }
  const p = el("p", { class: "hint", text: (c.closed.size ? t("ag.unopened", { n: c.closed.size }) + " " : "") + t("ag.once") });
  c.left.appendChild(p);
  if (had) focusOn(p);      // never the button beside it
}
function agPart(c, key, open) {
  if (open) { c.closed.delete(key); c.kept.open.add(key); } else if (!c.kept.open.has(key)) c.closed.add(key);
}
// What was changed or left out of a value (approvalview.py), in words. `text`: what is shown of it.
function agMarks(f, text, bytes) {
  const n = agSize(f.size), out = [];
  if (f.masked) out.push(f.size ? t("ag.masked", { n }) : t("ag.maskedName"));
  // an escaped or masked text has another length than its original
  if (f.truncated) out.push(bytes == null && (f.masked || /\\u[0-9a-f]{4}/i.test(text)) ? t("ag.cutSome", { n }) : t("ag.cut", { n, m: agSize(bytes ?? new TextEncoder().encode(text).length) }));
  if (f.rewritten) out.push(t("ag.rewritten"));
  return out.map((x) => el("span", { class: "mark", text: x }));
}
// A long text shows its beginning and how much is left.
function agLong(c, key, text, cls) {
  const cut = text.split("\n").slice(0, AG_LINES).join("\n").slice(0, AG_CHARS).replace(/[\ud800-\udbff]$/, "");
  const pre = el("pre", { class: "ask-what" + (cls || "") });
  if (text.length - cut.length < 200) { pre.textContent = text; return [pre]; }
  const b = el("button", { class: "mini ag-rest" });
  b.dataset.key = key + ":" + c.id;
  const show = (all) => {
    pre.textContent = all ? text : cut;
    b.textContent = all ? t("ag.showLess") : t("ag.showRest", { n: Number(text.length - cut.length).toLocaleString(getLang() === "en" ? "en-GB" : "tr-TR") });
    b.setAttribute("aria-expanded", String(all));
    agPart(c, key, all);
  };
  let all = c.kept.open.has(key);
  b.onclick = () => { all = !all; show(all); agFoot(c); };
  show(all);
  return [pre, b];
}
// One request as it will be sent. Its line, the engine's notes and what is missing are always there; of many requests
// only the first show their headers and body at once.
function agRequest(c, q, i, one) {
  const url = q.url || {}, body = q.body || {}, heads = q.headers || [], key = "req" + i;
  const tags = [q.times > 1 ? t("ag.times", { n: q.times }) : "", q.state_changing ? t("ag.changes") : ""].filter(Boolean).map((x) => el("span", { class: "tag", text: x }));
  const at = String(q.connect || ""), text = String(url.text || "");
  const same = [at, at.replace(/^(http:.*):80$|^(https:.*):443$/, "$1$2")].some((s) => s && text.startsWith(s) && /^(?:[/?#]|$)/.test(text.slice(s.length)));
  const binary = body.encoding === "base64", bytes = binary ? b64ToBytes(body.base64) : null;
  const inside = q.raw ? [
    el("h3", {}, `${t("ag.rawBytes")} · ${agSize(body.size)}`, ...agMarks(body, body.text || "", null)),
    el("p", { class: "hint", text: t("ag.rawHint") }),
    ...agLong(c, key + "b", visText(body.text || ""), ""),
  ] : [
    el("h3", { text: heads.length || q.headers_total ? t("ag.headers", { n: q.headers_total ?? heads.length }) : t("ag.noHeaders") }),
    q.headers_truncated ? el("p", { class: "ask-n" }, el("b", { text: t("ag.headersCut", { n: q.headers_total, m: heads.length }) })) : null,
    heads.length ? el("ul", { class: "rq-hs" }, ...heads.map((h) => el("li", {}, el("b", { text: vis(h.name) }), h.value ? ": " + vis(h.value) : null,
      ...(h.value || h.masked || h.truncated ? agMarks(h, h.value) : [el("span", { class: "mark", text: t("ag.noValue") })])))) : null,
    el("h3", {}, body.size ? `${t("ag.body")} · ${agSize(body.size)}` : t("ag.bodyNone"), binary ? el("span", { class: "mark", text: t("ag.binary") }) : null, ...agMarks(body, body.text || "", binary ? bytes.length : null)),
    ...(body.size ? agLong(c, key + "b", binary ? bytesToHex(bytes, window.innerWidth > 700 ? 16 : 8) : visText(body.text), binary ? " hex" : "") : []),
  ];
  const notes = (q.notes || []).map((n) => el("li", {}, el("i", { class: "i i-warn", "aria-hidden": "true" }), el("span", { text: agNote(n) })));
  const head = [
    !one || tags.length ? el("div", { class: "rq-h" }, one ? null : el("span", { class: "hint", text: `#${i + 1}` }), ...tags) : null,
    one ? null : el("p", { class: "rq-l", text: agLine(q) }),
    url.masked || url.truncated ? el("p", {}, ...agMarks(url, text)) : null,
    same ? null : el("p", { class: "ask-n" }, el("i", { class: "i i-warn", "aria-hidden": "true" }), el("span", { text: t("ag.connects", { to: vis(at) || "—" }) })),
    notes.length ? el("ul", { class: "rq-n" }, ...notes) : null,
  ];
  if (one) return el("div", { class: "rq one" }, ...head, ...inside);
  const open = i < AG_OPEN || c.kept.open.has(key);
  const sum = el("summary", { text: q.raw ? `${t("ag.rawBytes")} · ${agSize(body.size)}` : t("ag.parts", { h: q.headers_total ?? heads.length, n: agSize(body.size) }) });
  sum.dataset.key = key + ":" + c.id;
  const more = el("details", { class: "fold", ontoggle: () => { if (more.open) { agPart(c, key, true); agFoot(c); } } }, sum, ...inside);
  if (open) more.setAttribute("open", "");
  agPart(c, key, open);
  return el("div", { class: "rq" }, ...head, more);
}
// The engine's notes are English. The known ones in the user's language, any other as it is.
const AG_NOTES = [
  [/^raw bytes: what is left of them on a shared server can be put in front of another user's request$/, "ag.n.raw"],
  [/^(\d+) requests can be read in these bytes$/, "ag.n.rawMany"],
  [/^smuggling proof, the attack: up to (\d+) times\. (\S+) stands for a random path, new each time; the second write goes out once the first is answered$/, "ag.n.smAttack"],
  [/^smuggling proof, the attack the other way round \(the ordinary page is hidden, the random path follows\): up to (\d+) times$/, "ag.n.smReverse"],
  [/^smuggling proof, the same without the ambiguity: up to (\d+) times$/, "ag.n.smControl"],
  [/^smuggling proof, the other way round without the ambiguity: up to (\d+) times$/, "ag.n.smControlRev"],
  [/^smuggling proof, both readings agree, one more request in the same write, then the ordinary one: once$/, "ag.n.smAgree"],
  [/^smuggling proof, two ordinary requests in one write: up to (\d+) times$/, "ag.n.smTwo"],
  [/^smuggling proof, an unknown path: up to (\d+) times$/, "ag.n.smUnknown"],
  [/^smuggling proof, the ordinary request: up to (\d+) times$/, "ag.n.smOwn"],
  [/^file_read proof: a file that does not exist \((\S+) stands for a random name\)$/, "ag.n.frNone"],
  [/^file_read proof: reads (.+), which holds another random value at every read$/, "ag.n.frLive"],
  [/^file_read proof: reads (.+) again, written another way$/, "ag.n.frAgain"],
  [/^file_read proof: reads (.+)$/, "ag.n.frRead"],
  [/^script_run proof: stores ([^]*)$/, "ag.n.srStore"], [/^script_run proof: opens the page in an empty browser, ([^]*)$/, "ag.n.srOpen"],
  [/^script_run proof: opens the page once more with the session of the flow, when the payload did not run without it$/, "ag.n.srAgain"],
  [/^ends the session it carries \(logout\)$/, "ag.n.acLogout"], [/^changes the password of the session's account$/, "ag.n.acPassword"],
  [/^changes the e-mail address of the session's account$/, "ag.n.acEmail"], [/^changes the phone number of the session's account$/, "ag.n.acPhone"],
  [/^changes or turns off the two-step login of the session's account$/, "ag.n.acTwoStep"], [/^deletes, closes or disables an account$/, "ag.n.acClose"],
  [/^was not read whole: it could change the session's account$/, "ag.n.acUnread"],
  [/^bytes that are not text: what they say to the server is not known$/, "ag.n.rawUnread"],
  [/^starts in the middle of a line: a server that ends the request before it there reads it$/, "ag.n.rawGlued"],
  [/^only seen after decoding the body$/, "ag.n.rawDecoded"],
  [/^the global headers were added to the first request head only$/, "ag.n.rawHeads"],
  [/^the global headers are NOT in it: these bytes have no plain end of a request head$/, "ag.n.rawNoHeads"],
  [/^History flow (\d+)$/, "ag.n.flow"], [/^History flow (\d+); its OAST label is replaced by a fresh one when sent$/, "ag.n.oast"],
  [/^recursive grep: later payloads come from the response$/, "ag.n.grepFrom"],
  [/^recursive grep: only the first of (\d+) requests is known; the target's answers decide what the others carry at the marked position$/, "ag.n.grep"],
  [/^sent byte for byte \(verbatim path\): ([^]*)$/, "ag.n.verbatim"], [/^Transfer-Encoding header \(the body can carry another request\)$/, "ag.n.te"],
  [/^line break inside a header \(a server can read more headers or another request\)$/, "ag.n.break"],
  [/^method override header \(([^]*)\)$/, "ag.n.override"], [/^unparseable request \(the engine refuses it\)$/, "ag.n.bad"],
  [/^exploit server write \(([^]*)\)$/, "ag.n.exploit"], [/^then up to 3 redirects on the same host are followed \(GET\)$/, "ag.n.redirects"],
  [/^the page is delivered to the victim: GET ([^]*)$/, "ag.n.victim"], [/^state_change proof: this replay changes state on the target$/, "ag.n.state"],
  [/^request line as sent: ([^]*)$/, "ag.n.line"], [/^request line as sent \(cut\): ([^]*)$/, "ag.n.lineCut"],
  [/^cookies of the cookie jar are added when it is sent$/, "ag.n.jar"], [/^cookies of the cookie jar are added when it is sent, now: none$/, "ag.n.jarNone"],
  [/^cookies of the cookie jar are added when it is sent, now: ([^]*)$/, "ag.n.jarNow"],
  [/^session rule '([^]*)': macro '([^]*)' \((\d+) requests\) runs first; its values and cookies go into this request$/, "ag.n.ruleFirst"],
  [/^session rule '([^]*)': if the answer looks logged out, macro '([^]*)' \((\d+) requests\) runs and this request is sent again$/, "ag.n.ruleAgain"],
  [/^plugins may change it before it is sent: ([^]*)$/, "ag.n.plugins"], [/^TLS SNI: ([^]*)$/, "ag.n.sni"],
  [/^up to (\d+) redirects are followed, to addresses in the scope that the target names$/, "ag.n.follow"],
  [/^engine probe:? ?([^]*) \(shown as ([^]*): picked at random when sent\)$/, "ag.n.probe"],
];
const AG_REASONS = [
  [/^absolute-form or unusual request target$/, "ag.r.target"], [/^request line is not 'METHOD target HTTP\/1\.1'$/, "ag.r.line"],
  [/^header line kept as written: ([^]*)$/, "ag.r.header"], [/^folded header line kept as written$/, "ag.r.folded"], [/^more than one Host header$/, "ag.r.hosts"],
  [/^Transfer-Encoding body sent as written$/, "ag.r.te"], [/^Content-Length left as written$/, "ag.r.cl"],
];
function agSay(list, s) {
  for (const [rx, key] of list) { const m = rx.exec(s); if (m) return t(key, m); }
  return s;
}
function agNote(n) {
  const s = String(n), m = /^(sent byte for byte \(verbatim path\): )([^]*)$/.exec(s);
  return vis(agSay(AG_NOTES, m ? m[1] + m[2].split("; ").map((x) => agSay(AG_REASONS, x)).join("; ") : s));
}
// The decision (or the end of the waiting time) as the card's name and in place of the buttons; the card keeps its height.
function agSettle(c, status) {
  const had = c.box.contains(document.activeElement);
  if (c.box.offsetHeight) c.box.style.minHeight = c.box.offsetHeight + "px";
  c.done = true;
  if (c.unwatch) c.unwatch();
  c.box.classList.add("done");
  const result = t("ag.res." + status, null, t("ag.ap." + status, null, status)), yes = status === "approved" || status === "used";
  c.name.textContent = result;
  c.icon.className = "i " + (yes ? "i-check" : "i-x");
  c.box.setAttribute("aria-label", result + " " + c.id);
  const said = el("p", { class: "ask-r", text: t("ag.did." + status, null, result) });
  c.foot.textContent = "";
  c.foot.appendChild(said);
  if (window.bwUi) window.bwUi.tell(result + ". " + said.textContent);
  if (had) focusOn(said);
}
// The pointer or the focus left the list: the finished cards go.
function agRelease() { if ([...agCards.values()].some((c) => c.done)) setTimeout(() => agDrawPending(...agList), 0); }
$("#ag-pending").onpointerleave = agRelease;
if ($("#ag-pending").addEventListener) $("#ag-pending").addEventListener("focusout", agRelease);

async function agSetFinding(id, status) {
  await fetch(`/api/agent/findings/${id}/status`, { method: "POST", headers: { "content-type": "application/json" },
                                                    body: JSON.stringify({ status }) });
  agLoadTables();
}

// The tables of this screen are read again every few seconds. A row whose data did not change stays the same element, so
// what is open, typed or marked in it stays. agRows: table -> (row key -> { sig, tr, more the next row of that key takes over }).
const agRows = {};
function agPlace(tb, name, list, keyOf, make, none) {
  const old = agRows[name] || new Map(), now = new Map(), lang = getLang();
  const put = (key, sig, row) => { const was = old.get(key); now.set(key, was && was.sig === sig ? was : { ...row(was), sig }); };
  for (const x of list) {
    let key = keyOf(x);
    while (now.has(key)) key += "'";
    put(key, lang + JSON.stringify(x), (was) => make(x, was));
  }
  if (!list.length) put("", lang, () => ({ tr: el("tr", {}, el("td", { colspan: none[0], class: "empty", text: t(none[1]) })) }));
  agRows[name] = now;
  placeRows(tb, [...now.values()].map((r) => r.tr));
}
let agFindSeq = 0;
async function agLoadFindings() {
  const n0 = ++agFindSeq, res = await fetch("/api/agent/findings");
  if (!res.ok) return;
  const list = (await res.json()).findings || [];
  if (n0 !== agFindSeq) return;      // asked again meanwhile: that answer is newer
  const n = (s) => list.filter((f) => f.status === s).length;
  $("#ag-find-count").textContent = list.length ? t("ag.count", { p: n("proven"), c: n("candidate") }) : "";
  const tb = $("#ag-findings");
  keepFocus(tb, () => agDrawFindings(tb, list), () => $("#ag-findings-h"));
}
// The retest of a finding: its field and button go from row to row, with what was typed and whether it runs.
function agRetestShow(kept) {
  kept.b.disabled = kept.busy;
  kept.b.textContent = t(kept.busy ? "ag.retesting" : "ag.retest");
}
function agDrawFindings(tb, list) {
  agPlace(tb, "findings", list.slice(0, 200), (f) => "found:" + f.id, (f, was) => {
    const kept = (was && was.kept) || { open: false, busy: false, sess: null, b: null };
    const tr = document.createElement("tr");
    tr.dataset.key = "found:" + f.id;
    agCell(tr, t("ag.st." + f.status, null, f.status), f.status === "proven" ? "bad" : "hint");
    agCell(tr, vis(`${f.title} [${f.vuln_class}, ${f.confidence}]`), "ag-what");
    agCell(tr, vis(f.host), "ag-host"); agCell(tr, f.run_label || f.token_id);
    const pr = f.proof_result || {};
    // the proof's reason can be several hundred characters: shortened in the row (full text in the
    // tooltip, a click opens / closes it) so a narrow panel does not stack it one word per line
    const proofText = vis(`${f.proof ? f.proof.kind : t("ag.noProof")}: ${pr.reason || ""}`);
    const proofShort = proofText.length > 80 ? proofText.slice(0, 77) + "…" : proofText;
    const pc = agCell(tr, proofShort, "ag-proof");
    pc.title = proofText;
    if (proofShort !== proofText) {
      pc.classList.add("ag-toggle");
      if (kept.open) pc.textContent = proofText;
      pc.onclick = () => { kept.open = !kept.open; pc.textContent = kept.open ? proofText : proofShort; };
    }
    const rp = document.createElement("td");
    for (const id of pr.replay_flow_ids || []) {
      const a = document.createElement("a");
      a.href = "#"; a.textContent = "#" + id;
      a.onclick = (e) => { e.preventDefault(); document.querySelector('.tab[data-pane="req"]')?.click(); selectFlow(id); };
      rp.appendChild(a);
    }
    tr.appendChild(rp);
    // retest of a proven finding: the newest result (verdict, when, reason); the proof's own status stays
    const rt = document.createElement("td");
    const last = (f.retests || []).slice(-1)[0];
    if (last) {
      const v = document.createElement("div");
      v.textContent = `${t("ag.rt." + last.verdict, null, last.verdict)} · ${fmtDateTime(last.at)}`;
      rt.className = last.verdict === "fixed" ? "" : last.verdict === "still_vulnerable" ? "bad" : "hint";
      v.title = last.reason || "";
      rt.appendChild(v);
    }
    if (f.status === "proven") {
      // optional fresh session: an access (IDOR) or OAST proof that carries a session needs one for "fixed"
      const sess = kept.sess = kept.sess || document.createElement("input");
      sess.type = "text"; sess.className = "ag-rt-sess"; sess.inputMode = "numeric";
      sess.placeholder = t("ag.rtSessPh"); sess.title = t("ag.rtSessTitle");
      const b = agBtn(t("ag.retest"), "", async () => {
        const typed = sess.value.trim().replace(/^#/, ""), n = numText(typed), { gen } = project;
        // without it the retest would run with the old session, and say so about another question than the one asked
        if (typed && !(n > 0)) { sess.focus(); stateLine("#ag-state", () => "⚠ " + t("ag.badSess", { v: vis(typed) })); return; }
        kept.busy = true; agRetestShow(kept);
        const res = await fetch(`/api/agent/findings/${f.id}/retest`, { method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(n > 0 ? { session_from_flow_id: n } : {}) }).catch(() => null);
        const d = res ? await res.json().catch(() => ({})) : {};
        kept.busy = false; agRetestShow(kept);
        if (gen !== project.gen) return;      // the same number is another finding there
        stateLine("#ag-state", () => res && res.ok
          ? `#${f.id}: ${t("ag.rt." + d.verdict, null, d.verdict || "")}${d.project_changed ? " — " + t("js.notStored") : (d.recorded ? "" : " (" + t("ag.rtNotRecorded") + ")") + " — " + (d.reason || "")}`
          : `⚠ #${f.id}: ${agDetail(d) || t("ag.error", { n: res ? res.status : "—" })}`);
        agLoadFindings();
      });
      kept.b = b; agRetestShow(kept);
      rt.append(sess, b);
    }
    tr.appendChild(rt);
    const td = document.createElement("td");
    if (f.status === "false_positive") td.appendChild(agBtn(t("ag.reopen"), "", () => agSetFinding(f.id, "open")));
    else td.appendChild(agBtn(t("ag.fp"), "", () => agSetFinding(f.id, "false_positive")));
    tr.appendChild(td);
    return { tr, kept };
  }, ["8", "ag.noFind"]);
}

async function agLoad() {
  const pr = await fetch("/api/agent/policy").catch(() => null), p = pr && pr.ok ? await pr.json().catch(() => null) : null;
  if (p) {
    const form = { "#ag-max-requests": p.budget.max_requests, "#ag-max-duration": p.budget.max_duration_s,
      "#ag-max-jobs": p.budget.max_concurrent_jobs, "#ag-thr": p.approval.large_job_threshold,
      "#ag-guess-thr": p.approval.password_guess_threshold };
    for (const k of AG_CATS) form["#ag-" + k] = p.approval[k];
    formFill("ag", Object.fromEntries(Object.entries(form).map(([sel, v]) => [sel, String(v ?? "")])));
    if (window.bwUi) window.bwUi.agentLimits(p);
  }
  $("#ag-save").disabled = !formBase.ag;
  if (p || !formBase.ag) formNote("ag", "#ag-state");
  await agLoadTables();
}

// Tables only: what an action in them or a language change redraws, so unsaved policy fields are left alone.
async function agLoadTables() {
  await agLoadApprovals();
  await agReadTables();
}
let agTabSeq = 0;
async function agReadTables() {
  const n = ++agTabSeq;
  await agLoadFindings();
  const rr = await fetch("/api/agent/runs");
  if (rr.ok) {
    const tb = $("#ag-runs"), runs = (await rr.json()).runs;
    if (n === agTabSeq) keepFocus(tb, () => agDrawRuns(tb, runs));
  }
  const ar = await fetch("/api/agent/audit?limit=200");
  if (ar.ok) {
    const tb = $("#ag-audit"), rows = (await ar.json()).audit;
    if (n === agTabSeq) agPlace(tb, "audit", rows, (a) => JSON.stringify(a), (a) => {
      const tr = document.createElement("tr");
      agCell(tr, fmtTime(a.ts));
      agCell(tr, a.run_id); agCell(tr, a.tool);
      agCell(tr, JSON.stringify(a.summary) + (a.reason ? " - " + a.reason : ""));
      agCell(tr, a.decision, a.decision === "allowed" ? "" : a.decision === "pending" ? "sev-medium" : "bad");
      agCell(tr, a.requests, "num");
      return { tr };
    }, ["6", "ag.noAudit"]);
  }
}
function agDrawRuns(tb, runs) {
  agPlace(tb, "runs", runs, (r) => "run:" + r.run_id, (r, was) => {
    const lim = (x) => `${x.used}/${x.limit ?? t("ag.unlimited")}`, lang = getLang();
    const cells = [r.label && r.label !== r.run_id ? `${r.run_id} (${r.label})` : r.run_id, lim(r.requests), lim(r.duration_s), lim(r.concurrent_jobs), r.blocked];
    if (was && was.lang === lang) {      // its seconds go on: the same row with new numbers, so a click on its button is not lost
      cells.forEach((v, i) => { const td = was.tr.children[i]; if (td.textContent !== String(v)) td.textContent = v; });
      return { tr: was.tr, lang };
    }
    const tr = document.createElement("tr");
    tr.dataset.key = "run:" + r.run_id;
    cells.forEach((v, i) => agCell(tr, v, i ? "num" : ""));
    const td = document.createElement("td");
    td.appendChild(agBtn(t("ag.resetBudget"), "", async () => {
      await fetch(`/api/agent/runs/${encodeURIComponent(r.run_id)}/reset`, { method: "POST" });
      agLoadTables();
    }));
    tr.appendChild(td);
    return { tr, lang };
  }, ["6", "ag.noRuns"]);
}

$("#ag-save").disabled = true;      // until the policy was read: the lists start on "Allow", the budget fields empty
$("#ag-save").onclick = async () => {
  if (!formBase.ag) { formNote("ag", "#ag-state"); return; }
  // 0 is "unlimited", so only a typed 0 may become one
  for (const [id, name] of [["#ag-max-requests", "ag.maxReq"], ["#ag-max-duration", "ag.seconds"], ["#ag-max-jobs", "ag.maxJobs"], ["#ag-thr", "ag.largeJob"], ["#ag-guess-thr", "ag.guessThr"]]) {
    if (numText($(id).value) != null) continue;
    stateLine("#ag-state", () => "⚠ " + t("ag.badNum", { name: t(name) }));
    $(id).focus();
    return;
  }
  const num = (id) => numText($(id).value), sent = formNow("ag");
  const body = {
    budget: { max_requests: num("#ag-max-requests"), max_duration_s: num("#ag-max-duration"),
              max_concurrent_jobs: num("#ag-max-jobs") },
    approval: { large_job_threshold: Math.max(1, num("#ag-thr")), password_guess_threshold: Math.max(1, num("#ag-guess-thr")) },
  };
  for (const k of AG_CATS) body.approval[k] = $("#ag-" + k).value;
  const res = await fetch("/api/agent/policy", { method: "POST", headers: { "content-type": "application/json" },
                                                  body: JSON.stringify(body) }).catch(() => null);
  if (!res || !res.ok) {
    const data = res ? await res.json().catch(() => ({})) : {};
    stateLine("#ag-state", () => "⚠ " + (res ? agDetail(data) || t("ag.error", { n: res.status }) : t("js.down")));
    return;
  }
  formBase.ag = sent;
  stateLine("#ag-state", () => t("ag.saved"));
  agLoad();
};
$("#ag-refresh").onclick = agLoad;
setInterval(() => { if (!document.hidden) agLoadApprovals(); }, 4000);
// The tables too, while they are on screen. (Not while an answer is on its way: with slow answers none would be shown.)
let agReading = false;
setInterval(async () => {
  if (document.hidden || agReading || !$("#pane-agent").classList.contains("active")) return;
  agReading = true;
  try { await agReadTables(); } catch { /* the bar on top says that the engine is away */ } finally { agReading = false; }
}, 4000);
tgButtons();
