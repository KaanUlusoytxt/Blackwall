"""A retest and a filter that stops only the payload with a page of its own and status 200: the site is not repaired, another
payload may still work, so that is never "fixed". The witness carries no payload and is answered as always, it does not show it.
A real fix stays "fixed", also when the page with the payload looks different from the one of the proof."""
from __future__ import annotations

import html
import json
import time
from urllib.parse import quote

import pytest

from blackwall import db, proof
from test_proof_file_read import BASE, FS, NO_PROC, _get, _ordinary, _page, _proven, site  # noqa: F401
from test_proof_file_read import _record as _record_file, _retest
from test_retest import _row, fake_oast  # noqa: F401

BLOCK = ("<!doctype html><html><head><title>Blocked</title></head><body><h1>Request blocked by the firewall</h1>"
         "<p>Your request looks like an attack. Reference 123</p></body></html>")
CHALLENGE = "<html><head><script>var _0x1 = document.cookie; setTimeout(function () { location.reload() }, 900)</script></head><body></body></html>"
LIST = "".join(f"<li><a href=\"/p/{n}\">{w}</a> 5 EUR</li>" for n, w in enumerate(("Book", "Lamp", "Pen", "Chair", "Cup", "Plate", "Desk", "Clock")))
XSS = "<script>zq17()</script>"
MARK = "role: administrator"


STYLE = "<style>\n" + "\n".join(("body {", "margin: 0;", "padding: 0;", "color: #333;", "text-align: center;", "font-family: sans-serif;", "}")) + "\n</style>"


def _shop(x):
    return f"<html><head><title>Shop</title></head><body><nav><a href=\"/\">Home</a></nav><h1>Search</h1>{x}</body></html>"


def _searched(v):
    return _shop(f"<p>You searched for: {v}</p>")


def _get_row(i, value, body, **kw):
    return _row(i, quote(value), body=body, **kw)


def _answers(rows, now):
    """``now``: flow id -> its body after the fix; the others answer as stored."""
    return lambda row, t: {"id": 100, "status_code": 200, "duration_ms": 5, "resp_headers": [],
                           "resp_body": {"text": now.get(row["id"], bytes(rows[abs(row["id"])]["resp_body"] or b"").decode())}}


def _judge(r, verdict):
    assert r["verdict"] == verdict, r
    assert verdict == "fixed" or "block page" in r["reason"] and "human should look" in r["reason"], r


# -- one proof of each kind: (what the site answers to the payload now, verdict) -----------------------------------------------
def _reflection(before, now):
    rows = {1: _get_row(1, XSS, before(XSS)), 2: _get_row(2, "benign", before("benign"))}
    p = {"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": XSS, "reflection": True}
    return proof.retest(p, rows, _answers(rows, {1: now(XSS)}))


@pytest.mark.parametrize("before,now,verdict", [
    (_searched, lambda v: BLOCK, "inconclusive"),
    (_searched, lambda v: "", "inconclusive"),
    (lambda v: STYLE + _searched(v), lambda v: STYLE + BLOCK, "inconclusive"),        # every page's styles say nothing
    (_searched, lambda v: '{"status":403,"message":"Forbidden"}', "inconclusive"),
    (_searched, lambda v: _searched(html.escape(v)), "fixed"),
    (_searched, lambda v: _searched(""), "fixed"),                                    # the value is left out
    (lambda v: f"hello {v}", lambda v: f"hello {html.escape(v)}", "fixed"),           # a page of one line
    (lambda v: f"hello {v}", lambda v: "hello " + v.replace("<", "\\u003c"), "fixed"),
    (lambda v: f"hello {v}", lambda v: "blocked", "inconclusive"),
])
def test_reflection(before, now, verdict):
    _judge(_reflection(before, now), verdict)


def _timing(before, now, base=None):
    vals = ("a", "a' AND SLEEP(2)-- ", "a' AND SLEEP(4)-- ")
    rows = {i: _get_row(i, v, base if i == 1 and base else before) for i, v in enumerate(vals, 1)}
    p = {"kind": "timing", "flow_id": 2, "double_flow_id": 3, "baseline_flow_id": 1, "min_delay_s": 2.0}
    return proof.retest(p, rows, _answers(rows, {2: now, 3: now}))


NONE = _shop("<p>No results</p>")
ITEMS = json.dumps({"results": [{"id": 1, "name": "Book"}], "total": 1})


@pytest.mark.parametrize("before,now,base,verdict", [
    (_shop(LIST), BLOCK, None, "inconclusive"),
    (NONE, BLOCK, _shop(LIST), "inconclusive"),
    ("ok", "Blocked", None, "inconclusive"),
    (ITEMS, '{"error":"Request blocked"}', None, "inconclusive"),
    ('{"status":200,"message":"Saved"}', '{"status":403,"message":"Forbidden"}', None, "inconclusive"),    # half of it is known
    (ITEMS, "403", None, "inconclusive"),
    (_shop(LIST), NONE, None, "fixed"),                        # a parameterised query finds nothing for the whole value ...
    (NONE, _shop(LIST), _shop(LIST), "fixed"),                 # ... or the value is taken as the number in front of it
    (ITEMS, '{"results":[],"total":0}', None, "fixed"),
    ('[{"id":1,"name":"Book"}]', "[]", None, "fixed"),
    ('{"found":true}', '{"found":false}', None, "fixed"),
    ("3", "0", None, "fixed"),
])
def test_timing(before, now, base, verdict):
    _judge(_timing(before, now, base), verdict)


@pytest.mark.parametrize("saved,control,now,verdict", [
    (_shop("<p>Saved</p>"), None, BLOCK, "inconclusive"),
    ('{"name":"a","role":"admin"}', '{"name":"a","role":"user"}', '{"code":1020,"error":"Request blocked"}', "inconclusive"),
    ('{"ok":true}', None, '{"error":"role is not allowed"}', "inconclusive"),   # a polite refusal looks the same from outside
    ("", None, "Blocked", "inconclusive"),
    ("", None, CHALLENGE, "inconclusive"),                                      # a page without a word is not a blank one
    ("<script>alert('Saved');location='/me'</script>", None, CHALLENGE, "inconclusive"),
    ("", None, '<meta http-equiv="refresh" content="0;url=/check">', "inconclusive"),
    ('{"success":true,"code":200,"message":"Saved"}', None, '{"success":false,"code":403,"message":"Request blocked"}', "inconclusive"),
    ('{"success":true,"code":200,"message":"Saved"}', None, '{"success":true,"code":200,"message":"Saved"}', "fixed"),
    ("<script>alert('Saved');location='/me'</script>", None, "<script>alert('Saved');location='/me'</script>", "fixed"),
    (_shop("<p>Saved</p>"), None, "{}", "inconclusive"),                        # no JSON of this site
    (_shop("<p>Saved</p>"), None, _shop("<p>Saved</p>"), "fixed"),              # the extra field is ignored
    ('{"name":"a","role":"admin"}', '{"name":"a","role":"user"}', '{"name":"a","role":"user"}', "fixed"),
    ("", None, "", "fixed"),
])
def test_state_change(saved, control, now, verdict):
    form = [["Content-Type", "application/x-www-form-urlencoded"]]
    post = lambda i, b, t: dict(_row(i, "x", cookie="sid=a", headers=form, body=t), method="POST", req_body=b)      # noqa: E731
    rows = {1: post(1, b"name=a&role=admin", saved), 2: post(2, b"name=a", control or saved), 3: _row(3, "me", cookie="sid=a", body=_shop("<p>Your profile</p>"))}
    p = {"kind": "state_change", "marker": MARK, "action_flow_id": 1, "control_action_flow_id": 2, "check_flow_id": 3, "reset_flow_id": None}
    _judge(proof.retest(p, rows, _answers(rows, {1: now})), verdict)


@pytest.mark.parametrize("now,verdict", [
    (BLOCK, "inconclusive"),
    ('{"error":"this address is not allowed"}', "inconclusive"),                # a polite refusal looks the same from outside
    (_shop("<p>This address is not allowed</p>"), "fixed"),                     # ... unless it is a page of the site
    (_shop("<p>Preview of http://{}.oast.example/</p>"), "fixed"),              # nothing is fetched any more
])
def test_oast_with_a_session(fake_oast, now, verdict):        # noqa: F811
    mine = fake_oast["mine"]
    rows = {1: _get_row(1, f"http://{mine}.oast.example/", _shop(f"<p>Preview of http://{mine}.oast.example/</p>"), cookie="sid=a")}
    sess = _row(9, "orders", cookie="sid=a", body="<h2>Your orders</h2>")

    def send(row, t):
        text = {9: "<h2>Your orders</h2>", -9: "please log in"}.get(row["id"], now.replace("{}", fake_oast["fake"].issued[-1]) if "Preview" in now else now)
        return {"id": 100, "status_code": 200, "duration_ms": 5, "resp_headers": [], "resp_body": {"text": text}}
    _judge(proof.retest({"kind": "oast", "flow_id": 1, "oast_id": mine}, rows, send, sess_row=sess), verdict)


@pytest.mark.parametrize("now,verdict", [(BLOCK, "inconclusive"), (None, "fixed")])
def test_differential_and_a_block_page_of_the_same_size(now, verdict):
    """With another size it never was: the true variants must be answered like the original."""
    full = _shop(LIST)
    now = now + " " * (len(full) - len(now)) if now else full
    vals = ("a", "a' AND 1=1-- ", "a' AND 2=2-- ", "a' AND 1=2-- ", "a' AND 2=3-- ")
    rows = {i: _get_row(i, v, full if i < 4 else NONE) for i, v in enumerate(vals, 1)}
    p = {"kind": "differential", "original_flow_id": 1, "true_flow_ids": [2, 3], "false_flow_ids": [4, 5]}
    _judge(proof.retest(p, rows, _answers(rows, dict.fromkeys((2, 3, 4, 5), now))), verdict)


def test_an_access_proof_has_no_payload_a_filter_could_stop():
    """The usual fix refuses with a page of another text: still "fixed", the owner sees the data and the control its page."""
    secret = "bobs-secret-7731"
    rows = {1: _row(1, "2", body=f"order 2 of bob: {secret}"), 2: _row(2, "2", cookie="sid=c", body="none"),
            3: _row(3, "me", cookie="sid=b", body=f"my orders: {secret}")}
    p = {"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": secret, "reflection": False, "owner_flow_id": 3}
    assert proof.retest(p, rows, _answers(rows, {1: "no such order"}))["verdict"] == "fixed"


def test_a_page_that_changes_every_time_is_still_the_page():
    news = [f"News about {w} and more" for w in ("rivers", "trees", "stones", "clouds", "wolves", "ships", "bridges", "towers", "mirrors")]
    page = lambda n, x: _shop("".join(f"<p>{t}</p>" for t in news[n:n + 3]) + f"<ul>{LIST}</ul><i>{n * 7919}</i>{x}")       # noqa: E731
    rows = {1: _get_row(1, "a", page(0, "")), 2: _get_row(2, "a' AND SLEEP(2)-- ", page(3, "")), 3: _get_row(3, "a' AND SLEEP(4)-- ", page(3, ""))}
    p = {"kind": "timing", "flow_id": 2, "double_flow_id": 3, "baseline_flow_id": 1, "min_delay_s": 2.0}
    _judge(proof.retest(p, rows, _answers(rows, {1: page(1, ""), 2: page(6, "<p>No results</p>"), 3: page(6, "")})), "fixed")


# -- file_read: the proof itself asked for names that do not exist, so the site's own words for that are known -----------------
def _raw(fs):
    return lambda v: fs.read(BASE + v) or "No such file"


def _named(v):
    return FS.read(BASE + v) or f"File {html.escape(v)} not found"


def _no_proc(v):
    return BLOCK if "proc" in v else _raw(NO_PROC)(v)


@pytest.mark.parametrize("before,now,verdict", [
    (lambda v: _page(FS.read(BASE + v)), lambda v: BLOCK, "inconclusive"),
    (_raw(FS), lambda v: "Blocked", "inconclusive"),
    (_raw(FS), lambda v: "", "inconclusive"),
    (_no_proc, lambda v: BLOCK, "inconclusive"),               # the filter's page was there at the proof: no name that does not exist got it
    (_raw(FS), lambda v: "No such file", "fixed"),
    (_named, lambda v: f"File {html.escape(v)} not found", "fixed"),
    (lambda v: FS.read(BASE + v) or "", lambda v: "", "fixed"),
    (_raw(FS), lambda v: _raw(FS)("logo.png"), "fixed"),       # always the picture
])
def test_file_read(agent_api, site, before, now, verdict):        # noqa: F811
    site.fixed = lambda v: (200, before(v))
    f = _proven(_record_file(agent_api, site, _get(agent_api, site, "joined", "../../etc/passwd"), _get(agent_api, site, "joined", "logo.png")))
    site.fixed, n = lambda v: (200, before(v) if _ordinary(v) else now(v)), len(site.seen)
    r = _retest(agent_api, f["id"])
    _judge(r, verdict)
    assert len(site.seen) - n == 7                             # not one request more than before


def test_file_read_without_the_proofs_own_answers_in_history(agent_api, site):        # noqa: F811
    site.fixed = lambda v: (200, _raw(FS)(v))
    f = _proven(_record_file(agent_api, site, _get(agent_api, site, "joined", "../../etc/passwd"), _get(agent_api, site, "joined", "logo.png")))
    conn = db.connect()
    conn.execute("DELETE FROM flows WHERE source='proof'")
    conn.commit()
    conn.close()
    site.fixed = lambda v: (200, _raw(FS)(v) if _ordinary(v) else "No such file")
    _judge(_retest(agent_api, f["id"]), "inconclusive")


def test_a_page_full_of_open_tags_is_cut_quickly():
    """The search for the end of a tag stops at the next "<", not at the end of the page: 2 MB of them took minutes."""
    from blackwall import active
    began = time.process_time()
    assert len(active.chunks("<a " * 700_000)) == 1
    assert time.process_time() - began < 10
    assert active.chunks("<p>one <b>two</b>\nthree") == ["<p>", "one", "<b>", "two", "</b>", "three"]
