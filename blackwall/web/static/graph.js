// The agent's map: every line is a real row of the audit log, an approval or a finding. The wall in the middle is
// Blackwall itself: allowed calls cross it, a call that waits for a decision or was refused ends there.
(function () {
  const $ = (s) => document.querySelector(s), box = $("#gm-body");
  if (!box) return;
  const LOG = 2000, ENDS = 5, HELD = 3, FINDS = 6, H = 48, GAP = 10, TOP = 44, NS = "http://www.w3.org/2000/svg";
  let data = null, run = "", picked = false, seen = null, busy = false, last = "";
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const clean = (s) => String(s == null ? "" : s).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, "\ufffd");
  function place(url) {
    try { const u = new URL(url); return /^https?:$/.test(u.protocol) ? { host: u.host, path: u.pathname } : null; } catch { return null; }
  }
  const NAMES = { run_intruder: "Intruder", race_run: "Race", raw_send: "Raw", crawl: "Crawler", discover_content: "gm.tDisc", run_authz: "gm.tAuthz", probe_hosts: "gm.tProbe", exploit_server: "Exploit server", verify_finding: "gm.tProof", retest_finding: "gm.tProof", proof_replay: "gm.tProof" };
  const label = (tool) => { const n = NAMES[tool]; return n ? (n.startsWith("gm.") ? t(n) : n) : clean(tool); };
  function where(a) {      // the address a call was about, whatever its tool calls it; null when the log names none
    const s = a.summary && typeof a.summary === "object" ? a.summary : {};
    if (a.tool === "host_header" && s.foreign_host) return { host: clean(s.foreign_host), path: "", method: "" };
    // The request line first: for a raw request, "url" names only the server. The host is the one that is connected to.
    const m = /^(\S+) (\S+)(?: HTTP\/[\d.]+)? -> (\S+)$/.exec((Array.isArray(s.request_lines) && s.request_lines[0]) || ""), to = m && place(m[3]);
    if (to) { const p = place(m[2].startsWith("/") ? m[3] + m[2] : m[2]); if (p) return { host: to.host, path: p.path, method: m[1] }; }
    for (const k of ["url", "start_url", "base_url", "server"]) if (s[k]) { const p = place(s[k]); if (p) return { ...p, method: s.method || "" }; }
    if (s.host) return { host: String(s.host), path: s.path_prefix || "", method: "" };
    return (s.connect && place(s.connect)) ? { ...place(s.connect), method: "" } : null;
  }
  const waiting = (d, r) => d.approvals.filter((a) => a.status === "pending" && (r == null || a.run_id === r));
  const runOf = (f) => f.run_label || f.token_id;
  function shape(d) {
    const rows = d.audit.filter((a) => a.run_id === run).reverse(), out = { rows: rows.length, sent: 0, max: false, ends: new Map(), held: [], finds: [], refused: 0 };
    const state = new Map(d.approvals.map((a) => [a.id, a.status])), refused = new Map(), byApproval = new Map();
    for (const a of rows) {
      const p = where(a), tool = a.tool === "send_request" ? "" : label(a.tool);
      if (a.decision === "pending") { byApproval.set(a.approval_id, { p, tool }); if (state.get(a.approval_id) !== "denied") continue; }
      if (a.decision === "allowed") {
        if (!a.requests || a.tool === "proof_replay") continue;      // a read, or the engine's own replay: not a request of the agent
        const s = a.summary || {}, exact = a.tool === "send_request" && !s.follow_redirects;      // for a job the log holds the most it may send
        out.sent += a.requests; out.max = out.max || !exact;
        const k = p ? p.host + p.path : "tool:" + a.tool;
        if (!out.ends.has(k)) out.ends.set(k, { key: k, host: p ? p.host : "", path: p ? p.path : tool, methods: new Set(), tools: new Set(), n: 0, max: false, asked: 0, finds: 0, proven: false });
        const e = out.ends.get(k); e.n += a.requests; e.max = e.max || !exact; if (p && p.method) e.methods.add(p.method); if (tool && p) e.tools.add(tool); if (a.approval_id) e.asked++;
        continue;
      }
      if (a.decision === "denied" && a.status === 400 && !(a.summary || {}).rule) continue;      // an argument the engine could not read: no request, and no rule stopped it
      const by = a.decision === "pending" ? "you" : a.decision, k = a.approval_id ? "d" + a.approval_id : [by, a.tool, p && p.method + p.host + p.path].join("|");
      if (!refused.has(k)) refused.set(k, { key: "x" + k, kind: "x", p, tool: tool || (p ? "" : label(a.tool)), why: a.approval_id && by !== "blocked-scope" ? "you" : by, n: 0 });
      const h = refused.get(k); if (!(a.approval_id && h.n)) { h.n++; out.refused++; }
    }
    for (const a of waiting(d, run).sort((x, y) => (x.created || 0) - (y.created || 0))) {
      const b = byApproval.get(a.id) || {}, q = agRequestLine(a.what), m = q && /^(\S+) (\/\S*)/.exec(q.line);
      const p = b.p || (m && place(q.to + m[2]) && { ...place(q.to + m[2]), method: m[1] }) || null;
      out.held.push({ key: "w" + a.id, kind: "w", id: a.id, p, tool: b.tool || (a.tool && a.tool !== "send_request" ? label(a.tool) : p ? "" : label(a.tool || "send_request")), n: 1 });
    }
    out.wait = out.held.length; out.no = [...refused.values()].reverse();
    for (const f of d.findings) {
      if (runOf(f) !== run || f.status === "false_positive") continue;
      const p = place(f.url), e = p && out.ends.get(p.host + p.path), proven = f.status === "proven";
      if (e) { e.finds++; e.proven = e.proven || proven; }
      out.finds.push({ key: "f" + f.id, id: f.id, title: f.title, proven, end: e ? e.key : null });
    }
    return out;
  }
  // The end of a path tells addresses apart, so a long one loses its middle.
  const short = (s, max) => { if (s.length <= max) return s; const cut = s.slice(-(max - 1)), i = cut.indexOf("/"); return "\u2026" + (i > 0 && i < cut.length - 4 ? cut.slice(i) : cut); };
  function node(o, x, y, w) {
    const n = el(o.go ? "button" : "div", "gm-n " + (o.cls || "")); if (o.go) { n.type = "button"; n.onclick = o.go; }
    n.style.cssText = `left:${x}px;top:${y}px;width:${w}px`; n.dataset.key = o.key; n.title = clean(o.title || o.name) + "\n" + clean(o.sub);
    const ic = el("span", "ic"); ic.setAttribute("aria-hidden", "true"); ic.appendChild(el("i", "i " + o.icon));
    n.append(ic, el("b", o.mono ? "m" : "", clean(o.name)), el("small", "", clean(o.sub)));
    return n;
  }
  const svg = (tag, at) => { const n = document.createElementNS(NS, tag); for (const k in at) n.setAttribute(k, at[k]); return n; };
  const curve = (x1, y1, x2, y2) => { const m = (x1 + x2) / 2; return `M${x1} ${y1}C${m} ${y1} ${m} ${y2} ${x2} ${y2}`; };
  // The focus lands on the name of what was opened, never on a button that decides something.
  function open(box, name) { if (!box) return; box.scrollIntoView({ block: "start" }); focusOn(name || box.querySelector("h2") || box); }
  const openCall = (id) => { const c = agCards.get(id); open(c ? c.box : $("#ag-pending"), c && c.box.querySelector("h2")); };
  function openFind(id) {
    const row = $(`#ag-findings tr[data-key="found:${id}"]`); if (!row) return open($("#ag-find-card"));
    row.scrollIntoView({ block: "center" }); focusOn(row); row.classList.add("gm-hit"); setTimeout(() => row.classList.remove("gm-hit"), 2500);
  }
  // A saved History filter would hide the requests the card stands for.
  function unfilter() { const r = $("#hf-reset"); if (r.hidden) return; r.click(); say(t("gm.unfiltered")); }
  const openLog = () => open($("#ag-audit-card"));
  function draw(fresh) {
    const runs = [...new Set([...data.audit.map((a) => a.run_id), ...data.approvals.filter((a) => a.status === "pending").map((a) => a.run_id), ...data.findings.map(runOf)].filter(Boolean))];
    if (!runs.includes(run)) picked = false;
    if (!picked) { const r = waiting(data)[0], next = (r && !waiting(data, run).length ? r.run_id : waiting(data, run).length ? run : runs[0]) || ""; if (next !== run) { run = next; seen = null; } }      // the run that waits for the user, else the newest
    const pick = $("#gm-run"), marks = runs.map((r) => r + ":" + waiting(data, r).length).join("|") + run + getLang(); pick.hidden = runs.length < 2;
    if (pick.dataset.sig !== marks) { pick.dataset.sig = marks; pick.replaceChildren(...runs.map((r) => { const o = el("option", "", clean(r) + (waiting(data, r).length ? " (" + t("gm.runWait", { n: waiting(data, r).length }) + ")" : "")); o.value = r; o.selected = r === run; return o; })); }
    const keep = document.activeElement && box.contains(document.activeElement) ? document.activeElement.dataset.key : null;
    const g = run ? shape(data) : null, ends = g ? [...g.ends.values()] : [];
    const count = (n, v) => { $(n).textContent = v; };
    count("#gm-n-ok", ends.filter((e) => e.host).length); count("#gm-n-w", g ? g.wait : 0); count("#gm-n-x", g ? g.refused : 0); count("#gm-n-p", g ? g.finds.filter((f) => f.proven).length : 0);
    $("#gm-cut").hidden = data.audit.length < LOG;
    box.closest(".gm").classList.toggle("waits", !!(g && g.wait));
    if (!g || (!ends.length && !g.held.length && !g.no.length && !g.finds.length)) { const e = el("div", "gm-e"), k = g && g.rows ? "gm.idle" : "gm.none"; e.append(el("b", "", t(k)), el("span", "", t("gm.noneD"))); box.replaceChildren(e); box.style.height = ""; return; }
    ends.sort((a, b) => b.proven - a.proven || b.finds - a.finds || b.n - a.n);
    const moreE = ends.length > ENDS ? ends.splice(ENDS - 1) : [], calls = g.held.length > 3 ? [...g.held.slice(0, 2), { key: "+w", kind: "w", more: g.held.length - 2 }] : [...g.held];
    const room = Math.max(1, HELD - calls.length), no = g.no.length > room ? [...g.no.slice(0, room - 1), { key: "+x", kind: "x", more: g.no.slice(room - 1).reduce((n, h) => n + h.n, 0) }] : g.no, shownH = [...calls, ...no];
    const finds = g.finds.sort((a, b) => (a.end == null) - (b.end == null) || ends.findIndex((e) => e.key === a.end) - ends.findIndex((e) => e.key === b.end) || b.proven - a.proven);
    if (finds.length > FINDS) finds.sort((a, b) => b.proven - a.proven);
    const moreF = finds.length > FINDS ? finds.splice(FINDS - 1) : [];
    const W = Math.max(940, box.parentElement.clientWidth), pad = 20, u = (W - pad * 2) / 1000;
    const c = { a: [pad, 168 * u], h: [pad + 216 * u, 226 * u], e: [pad + 522 * u, 206 * u], f: [pad + 758 * u, 242 * u] }, wall = pad + 485 * u;
    const nH = shownH.length, nE = ends.length + !!moreE.length, nF = finds.length + !!moreF.length, step = H + GAP;
    const inner = Math.max(nH + nE, nF, 3) * step - GAP, height = TOP + inner + 24;
    // What was held stands above (a call that waits for the user is seen first), what was let through below: no line crosses a card.
    const hY = (i) => TOP + (inner - (nE + nH) * step + GAP) / 2 + i * step, eY = (i) => hY(nH + i);
    const s = svg("svg", { "aria-hidden": "true", viewBox: `0 0 ${W} ${height}` }), nodes = [], lines = [], dots = [];
    const aY = TOP + inner / 2 - H / 2, aX = c.a[0] + c.a[1], mid = (y) => y + H / 2;
    nodes.push(node({ key: "agent", icon: "i-agent", name: run.replace(/^main:/, ""), sub: t(g.max ? "gm.sentMax" : g.sent === 1 ? "gm.sent1" : "gm.sent", { n: g.sent }), title: run }, c.a[0], aY, c.a[1]));
    const line = (d, cls, key) => { lines.push([cls === "p" ? 2 : cls ? 1 : 0, svg("path", { d, class: "gm-l " + cls }), d, key]); };
    const tail = (y) => `L${c.e[0]} ${y}`;
    const chars = (w) => Math.floor((w - 60) / 7.7);
    shownH.forEach((h, i) => {
      const y = hY(i), m = mid(y), k = h.kind;
      line(curve(aX, mid(aY), c.h[0], m), k, h.key + h.n); line(`M${c.h[0] + c.h[1]} ${m}L${wall} ${m}`, k, ""); dots.push(svg("circle", { cx: wall, cy: m, r: 4, class: "gm-g " + k }));
      if (h.more) { nodes.push(node({ key: h.key, cls: "more " + k, icon: "i-more", name: many(k === "w" ? "gm.moreW" : "gm.moreX", h.more), sub: t(k === "w" ? "gm.moreWS" : "gm.moreLog"), go: k === "w" ? () => openCall("") : openLog }, c.h[0], y, c.h[1])); return; }
      const p = h.p, path = p && (p.path.length > 1 && h.why !== "blocked-scope" ? p.path : p.host), pre = h.tool ? h.tool + (p ? " " : "") : p && p.method ? p.method + " " : "";
      nodes.push(node({ key: h.key, cls: k, icon: k === "w" ? "i-warn" : "i-x", mono: !!p, name: pre + (p ? short(path, chars(c.h[1]) - pre.length) : ""), title: pre + (p ? p.host + p.path : ""),
        sub: (k === "w" ? t("gm.wait") : t({ "blocked-scope": "gm.scope", "blocked-budget": "gm.budget", you: "gm.you" }[h.why] || "gm.denied")) + (h.n > 1 ? " \u00b7 " + h.n + "\u00d7" : ""), go: k === "w" ? () => openCall(h.id) : openLog }, c.h[0], y, c.h[1]));
    });
    [...ends, ...(moreE.length ? [{ key: "+e", more: moreE }] : [])].forEach((e, i) => {
      const y = eY(i), m = mid(y), hot = e.proven ? "p" : "";
      line(curve(aX, mid(aY), c.h[0] + 40, m) + tail(m), hot, "e" + e.key + (e.n || 0)); dots.push(svg("circle", { cx: wall, cy: m, r: 4, class: "gm-g " + hot }));
      if (e.more) nodes.push(node({ key: e.key, cls: "more", icon: "i-more", name: many("gm.moreE", e.more.length), sub: t("gm.moreLog"), go: openLog }, c.e[0], y, c.e[1]));
      else {
        const via = [...e.tools].join(", "), ms = [...e.methods], pre = ms.length === 1 ? ms[0] + " " : "", n = e.max ? t("gm.reqsMax", { n: e.n }) : many("gm.reqs", e.n);
        nodes.push(node({ key: "e" + e.key, icon: "i-globe", mono: !!e.host, name: pre + short(e.path, chars(c.e[1]) - pre.length), title: ms.join(", ") + " " + e.host + e.path, sub: [n, e.asked ? t("gm.asked", { n: e.asked }) : "", via || (ms.length > 1 ? ms.join(", ") : e.host)].filter(Boolean).join(" \u00b7 "),
          go: e.host ? () => { const q = $("#search"); showPane("history"); q.value = e.host + e.path; unfilter(); q.dispatchEvent(new Event("input", { bubbles: true })); q.focus(); } : openLog }, c.e[0], y, c.e[1]));
      }
    });
    const fY = (i) => { const first = nE ? eY(0) : TOP; return Math.max(TOP, Math.min(first, height - 24 - (nF * step - GAP))) + i * step; };
    [...finds, ...(moreF.length ? [{ key: "+f", more: moreF }] : [])].forEach((f, i) => {
      const y = fY(i);
      if (f.more) { nodes.push(node({ key: f.key, cls: "more", icon: "i-more", name: many("gm.moreF", f.more.length), sub: t("gm.moreFS"), go: () => open($("#ag-find-card")) }, c.f[0], y, c.f[1])); return; }
      let j = f.end == null ? -2 : ends.findIndex((e) => e.key === f.end); if (j === -1) j = ends.length;
      if (j >= 0) line(curve(c.e[0] + c.e[1], mid(eY(j)), c.f[0], mid(y)), f.proven ? "p" : "c", f.key + f.proven);
      nodes.push(node({ key: f.key, cls: f.proven ? "p" : "", icon: "i-issues", name: f.title, sub: t(f.proven ? "gm.proven" : "gm.cand") + (j < 0 ? " \u00b7 " + t("gm.noReq") : ""), go: () => openFind(f.id) }, c.f[0], y, c.f[1]));
    });
    lines.sort((a, b) => a[0] - b[0]); for (const l of lines) s.appendChild(l[1]);
    const now = new Set(lines.map((l) => l[3]).filter(Boolean)), w = el("div", "gm-w"); w.style.left = wall + "px"; w.setAttribute("aria-hidden", "true");
    const heads = [["gm.hAgent", c.a[0]], ["gm.hWall", wall], ["gm.hTarget", c.e[0]], ["gm.hFound", c.f[0]]].map(([k, x]) => { const h = el("span", "gm-h", t(k)); h.style.left = x + "px"; if (k === "gm.hWall") h.style.transform = "translateX(-50%)"; return h; });
    box.style.height = height + "px"; box.replaceChildren(w, s, ...heads, ...nodes); for (const d of dots) s.appendChild(d);
    if (fresh && seen) for (const l of lines) if (l[3] && !seen.has(l[3])) { const r = svg("path", { d: l[2], class: "gm-run" }); s.appendChild(r); r.style.setProperty("--to", -r.getTotalLength()); r.addEventListener("animationend", () => r.remove()); }
    seen = now;
    if (keep) { const n = nodes.find((x) => x.dataset.key === keep); if (n) n.focus({ preventScroll: true }); }
  }
  window.bwMapDrawn = false;      // the approval card below waits for its final place (app.js, agCard)
  async function load() {
    if (busy) return; busy = true;
    try {
      const r = await Promise.all(["audit?limit=" + LOG, "approvals", "findings"].map((p) => fetch("/api/agent/" + p)));
      if (!r.every((x) => x.ok)) return;
      const [a, b, c] = await Promise.all(r.map((x) => x.json())), sig = JSON.stringify([a.audit.map((x) => [x.id, x.decision, x.requests]), b.approvals.map((x) => [x.id, x.status]), c.findings.map((x) => [x.id, x.status])]);
      if (sig === last) return;
      last = sig; data = { audit: a.audit, approvals: b.approvals, findings: c.findings }; draw(true);
    } catch { /* the connection line at the top tells */ } finally { busy = false; window.bwMapDrawn = true; }
  }
  const shown = () => !document.hidden && $("#pane-agent").classList.contains("active");
  $("#gm-run").onchange = (e) => { run = e.target.value; picked = true; seen = null; draw(); };
  new MutationObserver(() => { if (shown()) load(); }).observe($("#pane-agent"), { attributes: true, attributeFilter: ["class"] });
  let width = 0; new ResizeObserver(() => { const w = box.parentElement.clientWidth; if (data && w && w !== width) { width = w; draw(); } }).observe(box.parentElement);
  new MutationObserver(() => { if (data) draw(); }).observe(document.documentElement, { attributes: true, attributeFilter: ["lang"] });
  setInterval(() => { if (shown()) load(); }, 2000);
  if (shown()) load();
})();
