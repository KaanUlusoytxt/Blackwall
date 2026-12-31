"""The script_run proof: what only looks like a payload that runs, or runs only for its sender, stays a candidate."""
from __future__ import annotations

import html
import json
import re
from urllib.parse import quote

import pytest

from blackwall import config
from test_proof_script_run import (  # noqa: F401 - fixtures
    IMG, N, PAGE, Site, _board, _clean_history, _echo, _foreground, _reflected, _set_scope, _short_waits, chromium, site,
)


@chromium
@pytest.mark.parametrize("page", [
    lambda r: PAGE % html.escape(r.q["q"]),
    lambda r: (200, {"Content-Type": "text/plain", "X-Content-Type-Options": "nosniff"}, r.q["q"]),
    lambda r: (200, {"Content-Security-Policy": "default-src 'self'"}, PAGE % r.q["q"]),
    lambda r: (200, {"Content-Security-Policy": "sandbox allow-scripts allow-modals"}, PAGE % r.q["q"]),
    lambda r: PAGE % f'<iframe sandbox="allow-scripts allow-modals" srcdoc="{html.escape(r.q["q"])}"></iframe>',
    lambda r: PAGE % f"<textarea>{r.q['q']}</textarea>",
    # the page's own script reads the number and calls with it
    lambda r: PAGE % "<script>alert(new URLSearchParams(location.search).get('q').match(/0x[0-9a-f_]+|[0-9]+/)[0])</script>",
    lambda r: PAGE % "<script>const m = location.search.match(/0x[0-9a-f_]+|[0-9]+/g).pop(); alert(Number(m)); alert(parseInt(m)); alert(+m)</script>",
    # ... or evaluates any number it is given
    lambda r: PAGE % "<script>alert(eval(decodeURIComponent(location.search).match(/0x[0-9a-f_]+/) + ''))</script>",
    lambda r: PAGE % f"<script>alert({(re.search('0x[0-9a-f_]+|[0-9]+', r.q['q']) or ['0'])[0]})</script>",
], ids=["escaped", "plain_text", "csp", "csp_sandbox", "sandbox_frame", "textarea", "copies", "parses", "evals", "server_evals"])
def test_what_only_looks_like_it_stays_a_candidate(site, page):
    f = _reflected(site, page)
    assert f["status"] == "candidate" and f["proof_result"]["passed"] is False, f["proof_result"]


@chromium
def test_a_frame_of_another_host_or_port_is_not_the_page(site):
    other = Site()
    try:
        other.pages["/s"] = _echo
        f = _reflected(site, lambda r: PAGE % f'<iframe src="{other.origin}/s?q={quote(r.q["q"])}"></iframe>')
        assert f["status"] == "candidate" and other.origin in f["proof_result"]["reason"], f["proof_result"]
        far = other.origin.replace("127.0.0.1", "127.0.0.2")
        f = _reflected(site, lambda r: PAGE % f'<iframe src="{far}/s?q={quote(r.q["q"])}"></iframe>', path="/t")
        assert f["status"] == "candidate", f["proof_result"]
    finally:
        other.srv.shutdown()
        other.srv.server_close()


JSON = {"Content-Type": "application/json"}


@chromium
@pytest.mark.parametrize("name, status", [("Cookie", "candidate"), ("X-Api-Key", "candidate"), ("Api-Key", "candidate"), ("Token", "candidate"),
                                          ("X-Auth", "candidate"), ("X-Jwt-Assertion", "candidate"), ("X-Bug-Bounty", "proven")])
def test_a_global_header_with_an_identity_is_a_session(site, name, status):
    site.pages["/s"] = _echo
    fid = site.send("/s?q=" + quote(IMG))
    config.save(dict(config.load(), global_headers=[{"name": name, "value": "sid=somebody", "enabled": True}]))
    try:
        f = site.record(fid, "/s").json()
    finally:
        config.save(dict(config.load(), global_headers=[]))
    assert f["status"] == status, f["proof_result"]
    if status == "candidate":
        assert name in f["proof_result"]["reason"] and "somebody" not in f["proof_result"]["reason"] and site.hits["GET /s"] == 1


@chromium
@pytest.mark.parametrize("no", ['{"errors": ["syntax"]}', '[{"errors": ["syntax"]}]', '{"ok": false}'], ids=["graphql", "batched", "ok_false"])
def test_a_control_that_is_refused_with_status_200_is_no_control(site, no):
    _board(site)
    v = site.send("/board")

    def graphql(r):
        m = re.search(r'text: "([^"]*)"', json.loads(r.body)["query"])
        if m:
            r.store.append(m[1])
        return 200, JSON, '{"data": {}}' if m else no
    site.pages["/graphql"] = graphql
    a = site.api.post("/api/repeater/send", json={"method": "POST", "url": site.origin + "/graphql", "headers": [["Content-Type", "application/json"]],
                                                  "body_text": json.dumps({"query": 'mutation { add(text: "%s") }' % IMG})}).json()["id"]
    f = site.record(a, "/graphql", view_flow_id=v).json()
    assert f["status"] == "candidate" and "control" in f["proof_result"]["reason"], f["proof_result"]


@chromium
def test_a_link_that_would_have_to_be_clicked_is_not_clicked(site):
    f = _reflected(site, lambda r: PAGE % f'<a href="{html.escape(r.q["q"])}">x</a>', payload=f"javascript:alert({N})")
    assert f["status"] == "candidate", f["proof_result"]


@chromium
def test_what_needs_the_senders_session_stays_a_candidate(site):
    f = _reflected(site, lambda r: _echo(r) if "sid=me" in r.cookie else PAGE % "please log in", cookie="sid=me")
    assert f["status"] == "candidate" and f["proof_result"]["with_session"], f["proof_result"]
    _board(site, guard=lambda r: "sid=me" in r.cookie)
    a, v = site.send("/add", "POST", "text=" + quote(IMG), cookie="sid=me"), site.send("/board", cookie="sid=me")
    f = site.record(a, "/add", view_flow_id=v).json()
    assert f["status"] == "candidate" and "session" in f["proof_result"]["reason"], f["proof_result"]


@chromium
def test_the_page_may_only_read_and_only_from_its_host(site):
    f = _reflected(site, lambda r: PAGE % (r.q["q"] + "<script>fetch('/del', {method: 'POST'}); fetch('/more')</script>"))
    assert f["status"] == "proven", f["proof_result"]
    assert site.hits["POST /del"] == 0 and site.hits["GET /more"] == f["proof_result"]["page_requests"] - site.hits["GET /x"] > 0
