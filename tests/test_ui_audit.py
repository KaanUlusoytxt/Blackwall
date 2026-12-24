"""Behaviour of the new interface that six independent audits found broken: scope, approvals, focus, language, messages."""
from __future__ import annotations

import json
import re
from html.parser import HTMLParser

import pytest
from test_hunt_ui import STATIC, _page
from test_ui_shell import _dicts, needs_node

from blackwall import active, config

HTML = (STATIC / "index.html").read_text(encoding="utf-8")
UI = (STATIC / "ui.js").read_text(encoding="utf-8")

HOSTS = ["a.test", "www.a.test", "pay.a.test", "canli-odeme.a.test", "b.test", "10.1.2.3", "192.168.1.5", "11.0.0.1", "fd00::5", "::1", "2001:db8::7"]
LISTS = [
    (["a.test"], []), (["*.a.test"], []), (["*.a.test"], ["pay.a.test"]), (["*.a.test", "b.test"], ["*odeme*.a.test"]),
    (["10.0.0.0/8", "fd00::/8"], ["10.1.0.0/16"]), (["192.168.0.0/16"], []), (["::1", "2001:db8::/32"], ["fd00::/8"]),
    (["*"], ["*.a.test"]), (["pay.a.test", "*.a.test"], ["*pay*"]), (["pay.a.test"], ["pay.a.test"]), (["[::1]"], ["1?.*"]), (["www.[ab].test"], []),
]


def test_the_page_reads_a_scope_like_the_engine():
    """The page uses its own copy of the rules to say what is in scope and to refuse an excluded target."""
    cases = [{"allowed_hosts": a, "excluded_hosts": x} for a, x in LISTS]
    got = _page(f"done({json.dumps(cases)}.map((c) => {json.dumps(HOSTS)}.map((h) => scopeCovers(h, c))));")
    for (allowed, excluded), row in zip(LISTS, got, strict=True):
        cfg = {"scope_enabled": True, "allowed_hosts": allowed, "excluded_hosts": excluded}
        assert row == [config.host_in_scope(h, cfg) for h in HOSTS], (allowed, excluded)


def test_adding_a_target_never_undoes_an_exclusion(api):
    """A name in the allowed list beats a pattern in the engine: the one call both screens use refuses to add such a name."""
    before = config.load()
    try:
        config.save(dict(before, scope_enabled=False, allowed_hosts=["www.a.test"], excluded_hosts=["*odeme*.a.test", "10.0.0.0/8", "fd00::/8", "*.b.test"]))
        got = [api.post("/api/scope/hosts", json={"host": h, "scope_enabled": True}).status_code for h in
               ("canli-odeme.a.test", "10.1.2.3", "fd00::5", "b.test", "x.B.test")]
        assert got == [409] * 5 and config.load()["allowed_hosts"] == ["www.a.test"] and config.load()["scope_enabled"] is False
        assert api.post("/api/scope/hosts", json={"host": "c.test"}).status_code == 200
    finally:
        config.save(before)


_REFUSED = "'pay.a.test' was not added to the scope: the exclusion '*pay*' blocks it"


def test_the_site_map_does_not_add_an_excluded_host():
    out = _page(f"""tg.host = "pay.a.test"; engine = (m, u) => u === "/api/scope/hosts" ? [409, {{ detail: {json.dumps(_REFUSED)} }}] : undefined;
      await $("#tg-scope-add").onclick(); done([calls.map((c) => [c.method, c.url, c.body]), $("#tg-state").textContent]);""")
    assert out == [[["POST", "/api/scope/hosts", {"host": "pay.a.test"}]], "⚠ " + _REFUSED]      # one call: no list is read and written back


def test_the_site_map_says_what_the_engine_did():
    out = _page("""tg.host = "x.a.test"; const cfg = { scope_enabled: true, allowed_hosts: ["*.a.test"] }, say = async (r) => {
        engine = (m, u) => u === "/api/scope/hosts" ? r : undefined; await $("#tg-scope-add").onclick(); return $("#tg-state").textContent; };
      done([await say({ added: true, covered_by: null, config: cfg }), await say({ added: false, covered_by: "*.a.test", config: cfg }), $("#scope-hosts").value,
        await say([400, { detail: "Not a valid host" }])]);""")
    assert out == ["x.a.test added to scope", "x.a.test is already in the scope (*.a.test)", "*.a.test", "⚠ Not a valid host"]


_ASK = """const ask = (id, extra = {}) => ({ id, status: "pending", created: +id.slice(1), expires: 9e9, tool: "send_request", run_id: "r", categories: ["unsafe_method"],
    why: "state-changing", what: 'send_request {}\\nSTATE-CHANGING OR NON-STANDARD REQUESTS (1):\\n  [2x] DELETE /o/' + id + ' HTTP/1.1  ->  http://a.test  | body 3 B', ...extra });
  El.prototype.contains = function (n) { return n === this || this.all().includes(n); };
  El.prototype.removeAttribute = function (k) { delete this.attrs[k]; };
  const field = (text, extra = {}) => ({ text, size: text.length, masked: false, truncated: false, ...extra });
  const hd = (name, value, extra = {}) => { const { text, ...f } = field(value, extra); return { name, value: text, ...f }; };
  const req = (extra = {}) => ({ times: 1, method: "PUT", url: field("http://a.test/o"), connect: "http://a.test:80", state_changing: true, notes: [], headers: [], headers_total: 0,
    headers_truncated: false, body: { encoding: "text", rewritten: false, ...field("") }, ...extra });
  const det = (requests, extra = {}) => { const n = requests.reduce((s, q) => s + q.times, 0); return { request_details: { requests, requests_total: n, max_requests: n, truncated: false, ...extra } }; };
  const card = (id, ...d) => { agDrawPending([ask(id, det(...d))], []); return box.children[0]; }, marks = (n) => n.querySelectorAll(".mark").map((m) => m.textContent);
  const box = $("#ag-pending"), buttons = (c) => c.querySelectorAll("button").length;
"""


def test_a_decided_card_stays_until_the_pointer_leaves():
    """The next card moved under the pointer and a second click approved another request."""
    out = _page(_ASK + """let over = true; box.matches = () => over; const a = ask("a1"), b = ask("a2");
      agDrawPending([a, b], [a, b]); const before = box.children.map(buttons);
      const after = { ...a, status: "approved" }; agDrawPending([b], [after, b]);
      const held = [box.children.map(buttons), box.children[0].textContent.includes(t("ag.did.approved"))];
      over = false; agRelease(); await sleep(); done([before, held, box.children.map(buttons)]);""")
    assert out == [[2, 2], [[0, 2], True], [2]]


def test_a_click_right_after_the_cards_moved_is_not_taken():
    out = _page(_ASK + """agDrawPending([ask("a1")], []); calls.length = 0; agQuiet = Date.now() + 500;
      const allow = box.children[0].querySelectorAll("button")[0]; allow.onclick({ detail: 1 }); await sleep(); const quiet = calls.length;
      agQuiet = 0; allow.onclick({ detail: 1 }); allow.onclick({ detail: 1 }); await sleep(); done([quiet, calls.filter((c) => c.method === "POST").length]);""")
    assert out == [0, 1]      # and a second click while the first is on its way is not sent


def test_an_approval_card_without_details_shows_the_engines_text():
    out = _page(_ASK + """const a = ask("a1"), look = (a) => { agDrawPending([], []); agDrawPending([a], []); const c = box.children[0];
        return [c.querySelector("h2").textContent, c.querySelectorAll("details").length, c.textContent.includes(a.what), c.textContent.includes(t("ag.cat.unsafe_method")), c.textContent.includes(t("ag.moreReq", { n: 1 }))]; };
      const crawl = ask("a1", { tool: "crawl", what: "crawl {}", ...det([], { requests_total: 41, max_requests: 41, truncated: true }) });
      done([look(a), look(crawl), box.children[0].textContent.includes(t("ag.unknownReqs", { n: 41 })), agWhy(ask("a2", { categories: ["new_one"] }))]);""")
    assert out == [["DELETE /o/a1 HTTP/1.1", 0, True, True, True], ["crawl", 0, True, True, False], True, "state-changing"]


def test_an_approval_card_shows_the_whole_request():
    out = _page(_ASK + r"""const c = card("a1", [req({ notes: ["History flow 12", "a new note"], headers: [hd("X-Role", "super-admin"), hd("Authorization", "[redacted]", { size: 19, masked: true }),
          hd(" [redacted]", "", { masked: true }), hd("X-Empty", "")], headers_total: 4,
          body: { encoding: "text", ...field('{"a":1}', { size: 37, masked: true }), rewritten: true } })]);
      done([c.querySelector("h2").textContent, c.querySelectorAll(".rq-hs li").length, c.querySelectorAll("li").map((x) => x.textContent), marks(c), c.querySelectorAll("pre").map((x) => x.textContent)[0],
        c.querySelectorAll("details").length, c.textContent.includes(t("ag.connects", { to: "" }))]);""")
    assert out[0] == "PUT http://a.test/o" and out[1] == 4
    assert out[2] == ["History request 12", "a new note", "X-Role: super-admin", "Authorization: [redacted]masked, the real size is 19 B",
                      " [redacted]masked", "X-Emptyno value"]
    assert out[3][-2:] == ["masked, the real size is 37 B", "formatted again, not exactly as sent"]
    assert out[4:] == ['{"a":1}', 1, False]      # the engine's own text is in the one closed part


def test_an_approval_card_says_what_is_missing():
    out = _page(_ASK + r"""const c = card("a1", [req({ times: 2, connect: "http://b.test:80", url: field("http://a.test/x", { size: 9000, truncated: true }), headers: [hd("X", "v")], headers_total: 80, headers_truncated: true,
          body: { encoding: "text", rewritten: false, ...field("abc", { size: 50000, truncated: true }) } })], { requests_total: 9, max_requests: 18, truncated: true });
      const has = (k, v) => c.textContent.includes(t(k, v));
      done([c.querySelector("h2").textContent, has("ag.partial", { n: 9, m: 2 }), has("ag.charged", { n: 18 }), has("ag.times", { n: 2 }), has("ag.connects", { to: "http://b.test:80" }), has("ag.headersCut", { n: 80, m: 1 }), marks(c),
        agMarks(field("a\\u202e", { size: 90, truncated: true }), "a\\u202e").map((m) => m.textContent)]);""")
    assert out == ["send_request: 9 requests", True, True, True, True, True, ["cut: the first 15 B of 9,000 B are shown", "cut: the first 3 B of 50,000 B are shown"],
                   ["cut: only the beginning of 90 B is shown"]]


@pytest.mark.parametrize("url, connect, same", [
    ("http://a.test/x", "http://a.test:80", True), ("https://a.test?x", "https://a.test:443", True), ("http://a.test:81/x", "http://a.test:81", True),
    ("http://a.test:81/x", "http://a.test:80", False), ("http://a.test.evil/x", "http://a.test:80", False), ("http://a.test@b.test/", "http://a.test:80", False),
    ("http://b.test/", "http://a.test:80", False), ("/x", "?", False), ("https://a.test/", "http://a.test:80", False)])
def test_an_approval_card_names_another_server(url, connect, same):
    out = _page(_ASK + f"""done(card("a1", [req({{ url: field({json.dumps(url)}), connect: {json.dumps(connect)} }})]).textContent.includes(t("ag.connects", {{ to: {json.dumps(connect)} }})));""")
    assert out is not same


def test_a_binary_body_is_shown_as_hex():
    out = _page(_ASK + """const c = card("a1", [req({ body: { encoding: "base64", base64: "iVBORw0K", size: 50006, masked: false, rewritten: false, truncated: true } })]);
      done([c.querySelector("pre").textContent.startsWith("00000000  89 50 4e 47 0d 0a"), marks(c)]);""")
    assert out == [True, ["binary data, shown as hex", "cut: the first 6 B of 50,006 B are shown"]]


def test_hostile_text_on_an_approval_card_stays_text():
    out = _page(_ASK + r"""const evil = "<img src=x>\u202e\u200b", c = card("a1", [req({ method: "PUT" + evil, url: field("http://a.test/" + evil), notes: [evil, "method override header (" + evil + ")"], headers: [hd("X" + evil, evil)],
          headers_total: 1, body: { encoding: "text", rewritten: false, ...field("a\r\nb\tc\rd" + evil) } })]);
      done([c.querySelectorAll("img").length, /[\u202e\u200b\r]/.test(c.textContent), c.querySelector("pre").textContent, c.querySelectorAll("li").every((x) => x.textContent.includes("<img src=x>\\u202e\\u200b"))]);""")
    assert out == [0, False, "a\nb\tc\\u000dd<img src=x>\\u202e\\u200b", True]


def test_many_requests_keep_their_line_and_notes_in_view():
    out = _page(_ASK + """const c = card("a1", Array.from({ length: 6 }, (_, i) => req({ url: field("http://a.test/" + i), notes: ["note " + i] }))), rq = c.querySelectorAll(".rq");
      const outside = rq.map((r) => r.children.filter((k) => k.tag !== "details").map((k) => k.textContent).join());
      const left = () => c.querySelector(".ask-l").textContent, first = left(), more = rq[4].querySelector("details"); more.open = true; more.ontoggle();
      done([rq.map((r) => "open" in r.querySelector("details").attrs), outside.every((s, i) => s.includes("PUT http://a.test/" + i) && s.includes("note " + i)),
        first.includes(t("ag.unopened", { n: 3 })), left().includes(t("ag.unopened", { n: 2 }))]);""")
    assert out == [[True] * 3 + [False] * 3, True, True, True]


def test_a_long_body_says_how_much_is_left():
    out = _page(_ASK + """const text = Array.from({ length: 400 }, (_, i) => "line " + i).join("\\n"), c = card("a1", [req({ body: { encoding: "text", rewritten: false, ...field(text) } })]);
      const pre = c.querySelector("pre"), b = c.querySelector(".ag-rest"), cut = pre.textContent, label = b.textContent; b.onclick(); const all = pre.textContent === text;
      engine = (m, u) => u === "/api/agent/approvals" ? { approvals: agList[0] } : undefined; setLang("tr"); await sleep(20); const again = box.children[0].querySelector("pre").textContent === text;
      done([text.startsWith(cut) && cut.length < 300, label, (text.length - cut.length).toLocaleString("en-GB"), all, again]);""")
    assert out[0] and out[2] in out[1] and out[3:] == [True, True]      # a language switch keeps it open


def test_allow_waits_until_the_end_of_the_request_was_on_the_screen():
    out = _page(_ASK + """let seen; globalThis.setInterval = (f, ms) => { const id = { on: true }; (async () => { for (;;) { await sleep(ms); if (!id.on) return; f(); } })(); return id; }; globalThis.clearInterval = (id) => { if (id) id.on = false; };
      window.IntersectionObserver = class { constructor(f) { seen = f; } observe() {} disconnect() {} };
      const c = card("a1", [req()]), [rest, allow, deny] = c.querySelectorAll("button"), posts = () => calls.filter((x) => x.method === "POST").map((x) => x.url.split("/").pop());
      calls.length = 0; allow.onclick({ detail: 1 }); allow.onclick({ detail: 0 }); await sleep(); const early = [posts(), allow.attrs["aria-disabled"], rest.textContent === t("ag.seeRest")];
      seen([{ isIntersecting: false }]); allow.onclick({ detail: 1 }); await sleep(); early.push(posts());
      seen([{ isIntersecting: true }]); await sleep(200); seen([{ isIntersecting: false }]); await sleep(700); early.push(allow.attrs["aria-disabled"]);      // it only flashed by
      window.bwMapDrawn = false; seen([{ isIntersecting: true }]); await sleep(800); early.push(allow.attrs["aria-disabled"]); window.bwMapDrawn = true; await sleep(800);
      const after = "aria-disabled" in allow.attrs; allow.onclick({ detail: 1 }); await sleep(20); const allowed = posts();
      agDrawPending([], []); calls.length = 0; const d = card("a2", [req()]).querySelectorAll("button"); d[2].onclick({ detail: 1 }); await sleep(); done([early, after, allowed, posts()]);""")
    assert out == [[[], "true", True, [], "true", "true"], False, ["approve"], ["deny"]]      # a refusal never waits


_LOCK = _ASK + """globalThis.setInterval = (f, ms) => { const id = { on: true }; (async () => { for (;;) { await sleep(ms); if (!id.on) return; f(); } })(); return id; }; globalThis.clearInterval = (id) => { if (id) id.on = false; };
  let seen, end = 0; window.IntersectionObserver = class { constructor(f) { seen = f; } observe() {} disconnect() {} };
  El.prototype.getBoundingClientRect = function () { return this.classList.contains("ask-end") ? { top: end, bottom: end } : { top: 500, bottom: 560 }; };
  const a = ask("a1", det([req()])), locked = () => "aria-disabled" in box.children[0].querySelectorAll("button").find((b) => b.dataset.key === "approve:a1").attrs;
  const press = async () => { calls.length = 0; box.children[0].querySelectorAll("button").find((b) => b.dataset.key === "approve:a1").onclick({ detail: 0 }); await sleep(20); return calls.filter((c) => c.method === "POST").length; };
"""


def test_allow_stays_locked_while_the_end_is_behind_the_buttons():
    out = _page(_LOCK + """end = 507; agDrawPending([a], []); seen([{ isIntersecting: true }]); await sleep(900); const behind = [locked(), await press()];
      end = 480; await sleep(900); done([behind, locked()]);""")
    assert out == [[True, 0], False]


def test_a_card_that_is_drawn_again_does_not_go_on_counting():
    """The old card has left the page: its positions are all 0, which must not pass for "the end is above the buttons"."""
    out = _page(_LOCK + """engine = (m, u) => u === "/api/agent/approvals" ? { approvals: [a] } : undefined; end = 507; agDrawPending([a], []); seen([{ isIntersecting: true }]); await sleep(200); setLang("tr"); agDrawPending([a], []); end = 0; await sleep(900);
      const again = [locked(), await press()]; seen([{ isIntersecting: true }]); doc.hidden = true; await sleep(900); const hidden = locked(); doc.hidden = false; await sleep(900); done([again, hidden, locked()]);""")
    assert out == [[True, 0], True, False]


def test_an_unchanged_approval_is_not_drawn_again():
    out = _page(_ASK + """const a = () => ask("a1", det([req()])), b = ask("a1", det([req({ method: "DELETE" })])); agDrawPending([a()], []); const n = box.children[0]; agDrawPending([a()], []); const same = box.children[0] === n;
      agDrawPending([b], []); done([same, box.children[0] === n, box.children[0].querySelector("h2").textContent]);""")
    assert out == [True, False, "DELETE http://a.test/o"]


def test_the_notes_of_the_engine_have_a_turkish_text():
    """Each known note as the engine writes it (agentpolicy, proof/planning): a changed wording there shows up here."""
    known = ["History flow 12", "History flow 12; its OAST label is replaced by a fresh one when sent", "recursive grep: later payloads come from the response",
             "recursive grep: only the first of 3 requests is known; the target's answers decide what the others carry at the marked position",
             "sent byte for byte (verbatim path): more than one Host header; Content-Length left as written", "Transfer-Encoding header (the body can carry another request)",
             "method override header (x-http-method-override: DELETE)", "unparseable request (the engine refuses it)", "exploit server write (DELIVER_TO_VICTIM)",
             "then up to 3 redirects on the same host are followed (GET)", "the page is delivered to the victim: GET /deliver-to-victim",
             "state_change proof: this replay changes state on the target"]
    out = _page(f"setLang('tr'); done([{json.dumps(known)}.map(agNote), agNote('something new'), agNote('sent byte for byte (verbatim path): other; more than one Host header')]);")
    assert not set(out[0]) & set(known) and out[1] == "something new"
    assert "3 istekten" in out[0][3] and out[0][4].endswith("birden çok Host başlığı; Content-Length yazıldığı gibi kalır")
    assert out[2].endswith(": other; birden çok Host başlığı")
    root = STATIC.parent.parent
    src = "".join((root / f).read_text(encoding="utf-8") for f in (
        "agentpolicy/facts.py", "agentpolicy/send_plan.py", "agentpolicy/describing.py", "proof/planning.py", "rawrequest.py"))
    for part in ("History flow {", "; its OAST label is replaced by a fresh one when sent", "recursive grep: later payloads come from the response", "requests is known; the target's answers decide ",
                 "sent byte for byte (verbatim path): ", "Transfer-Encoding header (the body can carry another request)", "method override header (", "unparseable request (the engine refuses it)",
                 "exploit server write (", "then up to 3 redirects on the same host are followed (GET)", "the page is delivered to the victim: GET ", "state_change proof: this replay changes state on the target",
                 "picked at random when sent)", "more than one Host header", "Content-Length left as written", "Transfer-Encoding body sent as written", "absolute-form or unusual request target"):
        assert part in src, part


def test_a_decided_card_is_named_after_the_result():
    out = _page(_ASK + """box.matches = () => true; const a = ask("a1"), b = ask("a2"), c = ask("a3"); agDrawPending([a, b, c], [a, b, c]);
      agDrawPending([c], [{ ...a, status: "approved" }, { ...b, status: "denied" }, c]);
      done(box.children.map((x) => [x.querySelector(".ask-k").textContent, x.querySelector(".i").className, x.attrs["aria-label"]]));""")
    assert out == [["Allowed", "i i-check", "Allowed a1"], ["Denied", "i i-x", "Denied a2"],
                   ["Request waiting for approval", "i i-warn", "Request waiting for approval a3"]]


@pytest.mark.parametrize("detail, left, focus", [(1, 1, "DELETE /o/a2 HTTP/1.1"), (0, 2, "The request was not sent.")])
def test_the_focus_holds_a_decided_card_only_for_the_keyboard(detail, left, focus):
    """A click leaves the focus in the card, so it stayed after the pointer had gone. detail 0: Enter or Space."""
    out = _page(_ASK + f"""let over = true; box.matches = () => over; const a = ask("a1"), b = ask("a2");
      El.prototype.hasAttribute = () => true; El.prototype.focus = function () {{ document.activeElement = this; }};
      agDrawPending([a, b], [a, b]); const deny = box.children[0].querySelectorAll("button")[1]; deny.focus();
      engine = (m, u) => u === "/api/agent/approvals" ? {{ approvals: [{{ ...a, status: "denied" }}, b] }} : undefined;
      deny.onclick({{ detail: {detail} }}); await sleep(30); const held = box.children.length; over = false; agRelease(); await sleep();
      done([held, box.children.length, document.activeElement.textContent, document.activeElement.tag === "button"]);""")
    assert out == [2, left, focus, False]      # never a button of the next request


def test_a_decision_is_one_line_that_opens_to_the_whole_text():
    out = _page(_ASK + """const rows = (n) => "OTHER REQUESTS (" + n + "):\\n  [1x] GET /a HTTP/1.1  ->  http://a.test  | body 0 B\\n  ... and 9 more harmless request(s)";
      const evil = "<img src=x onerror=1>", list = [ask("a1", { status: "denied" }), ask("a2", { status: "used", tool: "run_intruder", what: "run_intruder {}\\n" + rows(10) }),
        ask("a3", { status: "denied", tool: "crawl", what: 'crawl {"start_url": "' + evil + '"}' })];
      const tb = $("#ag-approvals"), look = () => { const [r, f] = tb.children, b = r.querySelector("button"); return [b.attrs["aria-expanded"], f.hidden, b.attrs["aria-controls"] === f.attrs.id]; };
      agDrawDone(tb, list); const shut = look(); tb.children[0].querySelector("button").onclick(); const open = look(); agDrawDone(tb, list); const again = look();
      tb.children[0].querySelector("button").onclick();
      done([shut, open, again, look(), [0, 2, 4].map((i) => tb.children[i].querySelector("button").textContent),
        [1, 3, 5].every((i, n) => tb.children[i].querySelector("pre").textContent === list[n].what)]);""")
    assert out[:4] == [["false", True, True], ["true", False, True], ["true", False, True], ["false", True, True]]      # a redraw keeps it open
    assert out[4] == ["DELETE http://a.test/o/a1+1 moresend_request", "GET http://a.test/a+9 morerun_intruder", "crawl"]
    assert out[5] is True


def test_a_request_target_that_is_no_path_is_not_joined_to_the_server():
    out = _page("""done(["GET /a HTTP/1.1", "GET http://b.test/ HTTP/1.1", "OPTIONS * HTTP/1.1", "GET /a b HTTP/1.1"].map((line) => agAddress({ line, to: "http://a.test" })));""")
    assert out == ["GET http://a.test/a", "GET http://b.test/ HTTP/1.1 → http://a.test", "OPTIONS * HTTP/1.1 → http://a.test", "GET /a b HTTP/1.1 → http://a.test"]


def test_every_reason_of_the_engine_has_a_text():
    from blackwall import agentpolicy
    app = _page(f"done({json.dumps(sorted(agentpolicy.CATEGORIES))}.map((c) => t('ag.cat.' + c, null, '')));")
    assert app and all(app)


def test_inserted_text_reaches_what_listens_to_typing():
    got = _page("""const seen = [], ta = { value: "ab", selectionStart: 1, selectionEnd: 1, focus() {}, dispatchEvent: (e) => seen.push([e.type, e.bubbles, ta.value]) };
      insertAtCursor(ta, "X"); done(seen);""")
    assert got == [["input", True, "aXb"]]


def test_a_race_row_shows_its_own_request():
    out = _page(r"""const sep = "\r\n\r\n--- next request ---\r\n\r\n", d = { group_size: 2, sent_request: "GET /a" + sep + "GET /b", sent_request_hex: "00" };
      done([raceSentOf(d, 1, false)[1], raceSentOf(d, 1, true)[1] === bytesToHex(new TextEncoder().encode("GET /b")), raceSentOf({ ...d, group_size: 3 }, 1, false), raceSentOf({ group_size: 1, sent_request: "GET /" }, 4, false), t("js.raceSentAll"), t("js.raceSent")]);""")
    assert out[0] == "GET /b" and out[1] is True
    assert out[2][0] == out[4] and out[3] == [out[5], "GET /"]


def test_a_race_rerun_closes_the_old_detail():
    out = _page("""const r = { count: 1, majority: "", sync_spread_ms: 0, sent_request: "x", results: [{ index: 0, label: "a", status: 200, response_size: 1, signature: "s", response: "OLD" }] };
      engine = (m, u) => u === "/api/race/run" ? r : undefined; $("#race-req").value = "GET / HTTP/1.1"; $("#race-host").value = "a.test";
      raceSel.idx = 0; $("#race-detail").textContent = "OLD"; $("#race-detail-idx").textContent = "#0"; await $("#race-run").onclick();
      done([lastRaceData !== null, raceSel.idx, $("#race-detail").textContent, $("#race-detail-idx").textContent]);""")
    assert out == [True, None, "", ""]


@pytest.mark.parametrize("text, ok", [("aGk=", True), ("aG\nk=", True), ("!!no!!", False), ("aGk", False), ("aGk=x", False)])
def test_a_binary_websocket_message_must_be_base64(text, ok):
    out = _page(f"""ws.flowId = "abcdefgh"; ws.state = "open"; $("#ws-type").value = "binary"; $("#ws-inject-body").value = {json.dumps(text)};
      calls.length = 0; await $("#ws-send").onclick(); done([calls.some((c) => c.url === "/api/ws/inject"), $("#ws-inject-state").textContent]);""")
    assert out[0] is ok and (ok or "base64" in out[1])


def test_a_language_switch_keeps_the_unsaved_note():
    out = _page("""engine = (m, u) => u === "/api/flows/2" ? flow(2, undefined, { note: "old", highlight: "red" }) : undefined; await selectFlow(2);
      const first = [$("#ann-note").value, $("#ann-hl").value]; $("#ann-note").value = "typed"; $("#ann-hl").value = "blue"; setLang("tr"); await sleep();
      done([first, $("#ann-note").value, $("#ann-hl").value]);""")
    assert out == [["old", "red"], "typed", "blue"]


def test_a_status_line_follows_the_language():
    out = _page("""intrProgress({ state: "done", done: 1, total: 2 }); const en = $("#intr-progress").textContent; setLang("tr"); done([en, $("#intr-progress").textContent]);""")
    assert out[0] != out[1] and out[0].endswith("1/2") and out[1].endswith("1/2")


def test_invisible_characters_of_the_target_are_written_out():
    out = _page(r"""renderFlows([flow(1, undefined, { host: "a\u202etset.b", path: "/x\u200by\u0007" })]); done([body.children[0].innerHTML, vis("çığ 漢字 é"), vis(null)]);""")
    assert "a\\u202etset.b" in out[0] and "/x\\u200by\\u0007" in out[0] and not re.search("[\u202e\u200b\u0007]", out[0])
    assert out[1:] == ["çığ 漢字 é", ""]


def test_a_server_that_is_gone_is_said_once_and_taken_back():
    out = _page("""const said = []; window.bwUi = new Proxy({ serverState: (s) => said.push(s) }, { get: (o, k) => o[k] || (() => {}) });
      const down = () => { throw new TypeError("Failed to fetch"); }; let reloaded = 0; location.reload = () => { reloaded++; };
      engine = down; for (let i = 0; i < 4; i++) await window.fetch("/api/x").catch(() => {}); engine = () => ({}); await window.fetch("/api/x");
      engine = down; await window.fetch("/api/x").catch(() => {}); engine = () => [401, {}]; await window.fetch("/api/x"); await window.fetch("/api/x");
      done([said, reloaded]);""")
    assert out == [["down", "", "", "ended"], 0]      # one failure alone is not reported; the page is never reloaded by itself


def test_a_flow_that_could_not_be_read_is_not_called_deleted():
    out = _page("""engine = () => { throw new TypeError("Failed to fetch"); }; await selectFlow(7); const down = $("#req-view").textContent;
      engine = () => [404, {}]; await selectFlow(7); done([down === t("js.down"), $("#req-view").textContent === t("js.flowGone", { id: 7 })]);""")
    assert out == [True, True]


def test_repeating_is_offered_for_http_1_only():
    out = _page("""const v = []; for (const x of ["2", "1.1"]) { $("#raw-httpver").value = x; $("#raw-httpver").onchange(); v.push($("#raw-repeat-card").hidden); } done(v);""")
    assert out == [True, False]


_FOCUS = """class N { constructor(tag, key, kids = []) { this.tag = tag; this.dataset = key ? { key } : {}; this.kids = kids; for (const k of kids) k.up = this; this.tabIndex = 0; this.disabled = false; this.id = ""; }
    all() { return this.kids.flatMap((k) => [k, ...k.all()]); }
    contains(n) { return n === this || this.all().includes(n); }
    closest() { for (let n = this; n; n = n.up) if (n.dataset.key) return n; return null; }
    querySelectorAll(s) { return this.all().filter((n) => s === "[data-key]" ? n.dataset.key : ["tr", "button"].includes(n.tag)); }
    querySelector() { return null; } hasAttribute() { return true; }
    focus() { document.activeElement = this; } }
  const box = new N("tbody"), row = (k) => new N("tr", k, [new N("button"), new N("button")]);
  const fill = (...keys) => { box.kids = keys.map(row); for (const k of box.kids) k.up = box; };
  const redraw = (lost, ...keys) => { keepFocus(box, () => { fill(...keys); document.activeElement = document.body; }, lost); const a = document.activeElement;
    return a === document.body ? "body" : [(a.closest() || {}).dataset?.key, a.tag]; };
"""


def test_a_redraw_keeps_the_focus_on_the_same_row():
    """It went by position: a new row on top moved the focus to another row, whose button was then pressed."""
    out = _page(_FOCUS + """fill("a", "b"); box.kids[1].focus(); const r1 = redraw(null, "new", "a", "b");
      box.kids[2].kids[1].focus(); const r2 = [redraw(null, "b", "a"), box.kids[0].kids.indexOf(document.activeElement)];
      const r3 = redraw(null, "a"); fill("a", "b"); box.kids[1].focus(); const r4 = redraw(() => box.kids[0], "a"); done([r1, r2, r3, r4]);""")
    assert out == [["b", "tr"], [["b", "button"], 1], "body", ["a", "tr"]]


class _Names(HTMLParser):
    """Form controls without a name of their own."""
    def __init__(self):
        super().__init__()
        self.labels, self.controls, self.depth = set(), [], 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "label":
            self.depth += 1
            self.labels.add(a.get("for"))
        if tag in ("input", "select", "textarea") and "hidden" not in a:
            self.controls.append((a.get("id") or a.get("class"), self.depth > 0 or bool(a.get("aria-label") or a.get("title") or a.get("placeholder"))))

    def handle_endtag(self, tag):
        if tag == "label":
            self.depth -= 1


def test_every_control_has_a_name():
    p = _Names()
    p.feed(HTML)
    assert len(p.controls) > 100
    assert not [i for i, named in p.controls if not named and i not in p.labels]


@needs_node
def test_texts_use_the_names_of_the_menu_and_one_form_of_address():
    d = _dicts()
    for lang in ("tr", "en"):
        assert not {k: v for k, v in d[lang].items() if "\u2014" in v}
    bad = r"\b(?:History|Intercept|Target)\b|\b(?:seçin|girin|işaretleyin|alın|kullanın|yazın|başlatın|kaydedin|ekleyin|gezin|gezinin|koyun)\b"
    assert not {k: v for k, v in d["tr"].items() if re.search(bad, v)}


def test_the_text_in_the_file_is_the_turkish_text():
    """The file's own text is what stands on the page until the script ran."""
    d = _dicts()["tr"]
    import html
    pairs = re.findall(r'data-i18n="([\w.-]+)"[^<>]*>([^<>]+)<', HTML)
    assert len(pairs) > 300
    assert not [(k, v) for k, v in pairs if v.strip() and html.unescape(v) != d[k]]


_SAVE = """const home = { url: "", add: true, busy: false, err: "" }, kept = [], store = { set: (k, v) => kept.push([k, v]) }, draw = () => {}, tell = () => {};
""" + UI[UI.index("  async function saveTarget()"):UI.index("  async function openBrowser()")] + """
  const posts = () => calls.map((c) => [c.method, c.url, c.body]), save = async (url, answer) => { calls.length = kept.length = 0; Object.assign(home, { url, err: "" });
    engine = (m, u) => { if (u !== "/api/scope/hosts") return undefined; if (!answer) throw new TypeError("Failed to fetch"); return answer; }; await saveTarget(); return [posts(), home.err, home.busy, kept.length]; };
"""


def test_start_adds_the_target_in_one_step_and_keeps_an_excluded_one_out():
    out = _page(_SAVE + f"""const cfg = {{ scope_enabled: true, allowed_hosts: ["b.test", "a.test"] }};
      done([await save("https://a.test/x y"), await save("https://A.test:8443/x", {{ host: "a.test", added: true, covered_by: null, config: cfg }}), $("#scope-hosts").value,
        await save("https://pay.a.test/", [409, {{ detail: {json.dumps(_REFUSED)} }}]), await save("https://a.test/", null)]);""")
    assert out[0] == [[], out[0][1], False, 0] and out[0][1]
    assert out[1] == [[["POST", "/api/scope/hosts", {"host": "a.test", "scope_enabled": True}]], "", False, 1] and out[2] == "b.test\na.test"
    assert out[3][1:] == [_REFUSED, False, 0]      # the engine's reason on the screen, no target saved
    assert out[4][1] and out[4][2:] == [False, 0]      # nothing answers: the button works again


def test_a_session_that_works_again_is_noticed():
    out = _page("""const said = []; window.bwUi = new Proxy({ serverState: (s) => said.push(s) }, { get: (o, k) => o[k] || (() => {}) });
      engine = () => [401, {}]; await window.fetch("/api/x"); engine = () => [500, {}]; await window.fetch("/api/x"); engine = () => ({}); await window.fetch("/api/x");
      engine = () => [401, {}]; await window.fetch("/api/x"); done(said);""")
    assert out == ["ended", "back", "ended"]


def test_no_message_takes_the_place_of_the_ended_session():
    part = UI[UI.index("  let noticeTimer = 0"):UI.index("  // ---- lists ---")]
    out = _page("""const icon = () => null, heading = () => $("h1"), go = () => {}; El.prototype.contains = function (n) { return n === this || this.all().includes(n); };
      El.prototype.append = function (...cs) { for (const c of cs) if (c) this.appendChild(c); };
""" + part + """
      const bar = $("#bw-ended"), box = $("#bw-notice"), look = () => [!bar.hidden && bar.textContent.includes(t("js.sessionEnded")), !box.hidden && box.textContent];
      bar.hidden = box.hidden = true; serverState("down"); serverState("ended"); const r = [look()];
      notice("other"); r.push(look()); hush(); r.push(look()); serverState("down"); r.push(look()); serverState(""); r.push(look()); serverState("back"); r.push(look()); done(r);""")
    assert out == [[True, False], [True, "other"], [True, False], [True, False], [True, False], [False, False]]


def test_the_open_repeater_tab_is_brought_into_view_when_the_screen_opens():
    """Scrolling did nothing while the screen was hidden, which is when History adds the tab."""
    shown = UI[UI.index("function paneShown("):UI.index('document.addEventListener("click"', UI.index("function paneShown("))]
    assert 'if (main === "repeater") repTabs();' in shown
    css = (STATIC / "style.css").read_text(encoding="utf-8")
    assert ".rep-tabs.more-l" in css and ".rep-tabs.more-r" in css and "scrollbar-width: none" not in css


def test_buttons_that_lose_their_words_keep_a_name():
    for i in ("req-to-repeater", "req-scan"):
        tag = re.search(rf'<button id="{i}"[^>]*>', HTML)[0]
        assert "data-i18n-aria=" in tag and "data-i18n-title=" in tag


@needs_node
def test_units_and_plurals_are_written_out():
    d = _dicts()
    assert not {k: v for lang in ("tr", "en") for k, v in d[lang].items() if re.search(r"\w\((?:s|ms|lar|ler)\)|·\s*$", v)}
    assert "Turn Requests on" in d["en"]["ic.headEmpty"] and d["en"]["ic.reqOff"].startswith("Requests")


# -- settings of the page: localStorage and the engine's copy ----------------------------------------------------------

def test_a_choice_is_kept_by_the_engine_too():
    out = _page(r"""const sent = () => calls.filter((c) => c.url === "/api/ui/prefs").map((c) => c.body.prefs); engine = (m, u, b) => u === "/api/ui/prefs" ? { prefs: { ...b.prefs } } : undefined;
      setLang("tr"); for (let i = 0; i < 5; i++) bwPrefs.set("bw-his-split", 50 + i); bwPrefs.set("bw-target", "http://a.test"); bwPrefs.set("bw-home-skip", true); bwPrefs.set("bw-x", { body: "a\ud83d" });
      const now = sent().length; await sleep(400); const first = sent(); setLang("tr"); bwPrefs.set("bw-his-split", 54); await sleep(400); done([now, first, sent().length, store["bw-target"], store["bw-lang"]]);""")
    assert out == [0, [{"bw-lang": "tr", "bw-his-split": 54, "bw-x": {"body": "a\ufffd"}}], 1, '"http://a.test"', "tr"]      # what belongs to the project is not sent


def test_one_refused_setting_does_not_hold_back_the_others():
    out = _page("""const sent = []; engine = (m, u, b) => { if (u !== "/api/ui/prefs") return undefined; sent.push(b.prefs); return "bw-bad" in b.prefs ? [400, { detail: "x" }] : { prefs: b.prefs }; };
      bwPrefs.set("bw-bad", 1); bwPrefs.set("bw-good", 2); await sleep(400); engine = () => { throw new TypeError("Failed to fetch"); }; bwPrefs.set("bw-later", 3); await sleep(400);
      engine = (m, u, b) => { if (u === "/api/ui/prefs") sent.push(b.prefs); return { prefs: {} }; }; bwPrefs.set("bw-next", 4); await sleep(400); done([sent, dialogs, store["bw-later"]]);""")
    assert out == [[{"bw-bad": 1, "bw-good": 2}, {"bw-bad": 1}, {"bw-good": 2}, {"bw-later": 3, "bw-next": 4}], [], "3"]


def _window(local: dict, copy, cookie: str = "", lang: str = "de-DE", more: str = "") -> dict:
    """The page's settings after it loaded in a window that has ``local`` in localStorage, with ``copy`` as the engine's answer."""
    from test_ui_shell import _node
    return _node("const window = globalThis, sent = [], store = Object.assign(Object.create({ getItem(k) { return this[k] ?? null; }, setItem(k, v) { this[k] = String(v); } }), " + json.dumps(local) + ");"
                 "Object.defineProperty(globalThis, 'navigator', { value: { language: " + json.dumps(lang) + " } }); globalThis.window = globalThis; globalThis.localStorage = store;"
                 "globalThis.document = { cookie: " + json.dumps(cookie) + ", documentElement: {}, querySelectorAll: () => [], getElementById: () => null };"
                 "globalThis.fetch = async (u, o) => { if (o) sent.push(JSON.parse(o.body).prefs); const c = " + json.dumps(copy) + "; if (c === null) throw new TypeError('x'); return { ok: c !== 0, status: c === 0 ? 409 : 200, json: async () => c }; };"
                 "(0,eval)(require('fs').readFileSync(" + json.dumps(str(STATIC / "i18n.js")) + ",'utf-8')); const first = getLang(), wrote = document.cookie;" + more +
                 "setTimeout(() => console.log(JSON.stringify({ first, wrote, lang: getLang(), local: { ...store }, sent })), 450);")


def test_a_window_that_starts_empty_gets_its_settings_back():
    got = _window({}, {"prefs": {"bw-lang": "tr", "bw-nav-mini": True, "bw-target": "http://old.test", "other": 1}}, "x=1; lang=tr")
    assert got["first"] == got["lang"] == "tr" and got["local"] == {"bw-lang": "tr", "bw-nav-mini": "true"} and got["sent"] == []
    assert "max-age" in got["wrote"]
    late = _window({}, {"prefs": {"bw-lang": "tr"}})      # no cookie either: the copy decides
    assert (late["first"], late["lang"]) == ("en", "tr") and "max-age" not in late["wrote"]      # a guess is not kept as a choice
    assert _window({}, {"prefs": {"bw-lang": "xx"}})["lang"] == "en"


def test_what_is_set_here_wins_and_fills_the_copy():
    got = _window({"bw-lang": "en", "bw-nav-mini": "false", "bw-his-split": "30", "bw-home-skip": "true"}, {"prefs": {"bw-lang": "tr", "bw-nav-mini": True}}, "lang=tr")
    assert got["lang"] == "en" and got["local"]["bw-nav-mini"] == "false" and got["sent"] == [{"bw-his-split": 30}]
    # a choice made before the answer came is not overwritten by it
    assert _window({}, {"prefs": {"bw-lang": "tr"}}, more="setLang('en');")["lang"] == "en"


@pytest.mark.parametrize("copy", [None, 0, {}, {"prefs": None}, {"prefs": "x"}])
def test_without_the_engines_copy_the_page_works_alone(copy):
    got = _window({"bw-lang": "tr"}, copy)
    assert got["lang"] == "tr" and got["local"] == {"bw-lang": "tr"} and got["sent"] == []


def test_filled_settings_reach_the_screen():
    out = _page("""$("#sc-conc").value = "4"; store["bw-hist-filters"] = JSON.stringify({ body: "abc" }); histFilterLoad(); store["bw-scan-settings"] = JSON.stringify({ checks: ["xss"], insertion_points: [], concurrency: 9 });
      scLoad(); const r = [$("#hf-body").value, $("#sc-conc").value]; store["bw-scan-settings"] = "{}"; scLoad(); store["bw-scan-settings"] = "broken"; scLoad(); done([...r, $("#sc-conc").value]);""")
    assert out == ["abc", 9, 9]      # damaged settings change nothing
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    filled = set(re.findall(r'bwPrefs\.onFill\("?([\w-]+)', app + UI + (STATIC / "i18n.js").read_text(encoding="utf-8")))
    assert filled == {"HF_KEY", "SC_KEY", "bw-lang", "bw-his-split", "bw-nav-mini", "bw-nav-closed", "bw-sections"}
    assert not re.search(r"localStorage\.setItem", app + UI)


def test_scan_settings_saved_before_a_check_existed_leave_it_on():
    # one box per check of the engine: the API refuses the whole scan when it does not know one of them
    assert sorted(re.findall(r'class="sc-chk" value="(\w+)"', HTML)) == sorted(active.CHECKS)
    out = _page("""const kinds = ["sqli", "nosqli", "ldapi", "xpathi", "sspp"].map((value) => Object.assign(new El("input"), { value, checked: value !== "sspp" })), all = document.querySelectorAll;
      document.querySelectorAll = (s) => s === ".sc-chk" ? kinds : s === ".sc-chk:checked" ? kinds.filter((k) => k.checked) : all(s);
      store["bw-scan-settings"] = JSON.stringify({ checks: ["sqli"], check_kinds: ["sqli", "nosqli", "sspp"], insertion_points: [] }); scLoad(); const old = kinds.map((k) => k.checked);
      kinds[2].checked = false; scSave(); kinds[2].checked = true; scLoad(); done([old, kinds.map((k) => k.checked)]);""")
    assert out == [[True, False, True, True, False], [True, False, False, True, False]]      # and one switched off by the user stays off


def test_the_reason_a_scan_was_refused_is_shown_whole():
    why = "No request found to scan: 1 blocked as out of scope; 1 tool traffic (intruder); 1 static file; 1 not in History"
    out = _page(f"""const said = []; window.bwUi = new Proxy({{ notice: (...a) => said.push(a) }}, {{ get: (o, k) => o[k] || (() => {{}}) }});
      let detail = {json.dumps(why)}; engine = (m, u) => u === "/api/scan" && m === "POST" ? [400, {{ detail }}] : u === "/api/scope" ? {{ scope_enabled: true, allowed_hosts: ["a.test"] }} : undefined;
      await scStart({{ flow_ids: [1] }}); detail = [{{ msg: "bad field" }}]; await scStart({{ flow_ids: [1] }}); done(said);""")
    assert out == [["Could not start the scan: " + why, None, {"stay": True}], ["Could not start the scan: bad field", None, {"stay": True}]]


@needs_node
@pytest.mark.parametrize("where, web", [("", 1), ("window.pywebview = { api: {} };", 0)])
def test_copy_never_uses_the_web_clipboard_in_the_desktop_window(where, web):
    # there it asks for a permission, and pywebview's Qt handler of that request ends the whole app
    out = _page(f"""{where} El.prototype.select = () => {{}}; let web = 0; const cmds = []; window.isSecureContext = true;
      Object.defineProperty(globalThis, "navigator", {{ configurable: true, value: {{ userAgent: "x", clipboard: {{ writeText: async () => {{ web++; }} }} }} }});
      document.execCommand = (c) => cmds.push(c); await copyText("abc"); done([web, cmds]);""")
    assert out == [web, [] if web else ["copy"]]
