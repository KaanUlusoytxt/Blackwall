"""A body the browser never draws (a redirect with Location, a Content-Disposition: attachment download) is no XSS:
the scanner reports nothing and a reflection proof fails. Fake ``send`` everywhere: no network.
"""
import asyncio
from urllib.parse import parse_qs, quote, urlsplit

from blackwall import active, proof

PAGE = "<p>you searched: {}</p>"


# -- the shared rule ----------------------------------------------------------------------------
def test_not_rendered_rule():
    nr = active.not_rendered
    assert nr(302, [("Location", "/home")]) and nr(301, [("location", "https://x/")]) and nr(307, [("LOCATION", "/")])
    assert nr(200, [("Content-Disposition", "attachment; filename=r.html")])
    assert nr(200, [("content-disposition", "Attachment")])
    assert not nr(300, [])                                                           # 3xx without Location
    assert all(nr(s, [("Content-Type", "text/html")]) for s in (204, 205, 304, 407))
    assert not nr(302, [("Location", "")])
    assert not nr(200, [("Content-Disposition", "inline; filename=r.html")])
    assert not nr(200, [("Location", "/x")])                                         # Location without 3xx
    assert not nr(200, []) and not nr(None, None)


# -- active: check_xss ------------------------------------------------------------------------
def _xss_hits(status, extra):
    url = "http://t.example/p?q=x"

    async def send(u, headers, body):
        q = parse_qs(urlsplit(u).query, keep_blank_values=True).get("q", [""])[0]
        return active.Resp(status, PAGE.format(q), [("Content-Type", "text/html")] + extra, 0.01)
    base = active.Base(method="GET", url=url, headers=[], body=b"")
    hits = []

    def report(itype, ip, payload, evidence, r, confidence="firm"):
        hits.append((itype, confidence))
    b1, b2 = asyncio.run(send(url, [], b"")), asyncio.run(send(url, [], b""))
    c = active.Ctx(base=base, send=send, report=report, oast_new=lambda n: None, baseline=b1, baseline2=b2,
                   stable=active.similar(b1, b2))
    ip = active.insertion_points(base, ("query",))[0]
    asyncio.run(active.check_xss(c, ip))
    return [h for h in hits if h[0] == "xss"]


def test_xss_in_a_redirect_or_download_body_is_no_finding():
    assert _xss_hits(302, [("Location", "/home")]) == []
    assert _xss_hits(301, [("location", "/home")]) == []
    assert _xss_hits(200, [("Content-Disposition", "attachment; filename=r.html")]) == []
    assert _xss_hits(200, [("CONTENT-DISPOSITION", "Attachment")]) == []


def test_xss_in_a_drawn_page_is_still_found():
    for status, extra in ((200, []), (200, [("Content-Disposition", "inline")]), (300, [])):
        h = _xss_hits(status, extra)
        assert h and h[0][1] == "firm", (status, extra)


# -- proof: replay_marker in reflection mode --------------------------------------------------
PAYLOAD = "<b onclick=ZQ7x1ab()>"


def _reflect(status, extra):
    rows = {i: {"id": i, "method": "GET", "scheme": "http", "host": "127.0.0.1", "port": 80,
                "url": "http://127.0.0.1/s?q=" + quote(q), "req_headers": "[]", "req_body": b""}
            for i, q in ((1, PAYLOAD), (2, "benign"))}

    def send(row, timeout):
        q = parse_qs(urlsplit(row["url"]).query)["q"][0]
        return {"status_code": status, "resp_body": {"text": PAGE.format(q), "base64": None},
                "resp_headers": [["Content-Type", "text/html"]] + [list(h) for h in extra], "duration_ms": 5, "id": None}
    return proof.run({"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": PAYLOAD,
                      "reflection": True}, rows, send)


def test_reflection_proof_fails_for_a_redirect_or_download():
    for status, extra in ((302, [("Location", "/home")]), (200, [("content-disposition", "attachment; filename=r.html")])):
        r = _reflect(status, extra)
        assert not r["passed"] and "never renders" in r["reason"], r
    assert not proof._is_html({"status_code": 302, "resp_headers": [["Content-Type", "text/html"], ["Location", "/"]]})


def test_reflection_proof_still_passes_for_a_drawn_page():
    for status, extra in ((200, []), (200, [("Content-Disposition", "inline")]), (300, [])):
        r = _reflect(status, extra)
        assert r["passed"] and r["mode"] == "reflection", (status, extra, r)
