"""Blind / stored XSS via OAST.

Real case (PortSwigger "Scanning non-standard data structures"): the username part
of the session cookie (``wiener:token``) is stored and later rendered in the admin's
browser. Nothing is reflected, so only an out-of-band interaction proves it.
"""
import asyncio

from blackwall import active


def _ctx(sent, oast=True):
    async def send(url, headers, body):
        sent.append((url, headers, body))
        return active.Resp(500, "Integrity violation detected", [], 0.01)
    base = active.Base(method="GET", url="https://lab.example/my-account",
                       headers=[("Cookie", "session=wiener%3aabc123")], body=b"")
    return active.Ctx(base=base, send=send, report=lambda *a, **k: None,
                      oast_new=(lambda note: "x1.oast.example") if oast else (lambda note: None),
                      baseline=active.Resp(200, "ok", [], 0.01), stable=True)


def test_blind_xss_payload_goes_into_the_nested_cookie_part():
    sent = []
    c = _ctx(sent)
    pts = [p for p in active.insertion_points(c.base, ["cookie", "nested"]) if p.kind == "cookie" and p.layers]
    user = next(p for p in pts if p.value == "wiener")
    asyncio.run(active.check_bxss(c, user))
    assert len(sent) == 1                       # one payload: the next probe would overwrite it
    for _url, headers, _b in sent:
        h = dict(headers)
        assert "x1.oast.example" in h["Cookie"] and "abc123" in h["Cookie"]   # token part kept
        assert h["X-Blackwall-Keep-Cookie"] == "session"                      # the jar will not undo it
        assert "%3Cimg" in h["Cookie"] and "%3Cscript" in h["Cookie"]          # img survives innerHTML
        user_part = h["Cookie"].split("=", 1)[1].rsplit("%3A", 1)[0]
        assert "%3A" not in user_part and ":" not in user_part                 # no colon to split on


def test_no_oast_no_requests():
    sent = []
    c = _ctx(sent, oast=False)
    ip = active.InsertionPoint("cookie", "session", "wiener%3aabc123", 0)
    asyncio.run(active.check_bxss(c, ip))
    assert sent == []


def test_blind_xss_is_a_default_check():
    assert "bxss" in active.CHECKS and active.CHECK_FUNCS["bxss"] is active.check_bxss


def test_scan_only_selected_insertion_point():
    """Probing the token part after the username part reset the stored username to
    "wiener" before the admin viewed it; Burp scans only the selected point."""
    sent = []

    async def send(url, headers, body):
        sent.append(dict(headers).get("Cookie"))
        return active.Resp(200, "ok", [], 0.01)
    base = active.Base(method="GET", url="https://lab.example/my-account",
                       headers=[("Cookie", "session=wiener%3aabc123")], body=b"")
    label = "cookie:session [url → split ':' #0]"
    job = {"state": "running", "log": [], "checks": ["bxss"], "insertion_points": ["cookie", "nested"],
           "headers": [], "points": [label], "sleep_s": 5, "time_checks": False, "concurrency": 2,
           "points_total": 0, "points_done": 0, "plugins": []}
    asyncio.run(active.scan_request(job, base, send, lambda *a, **k: None, lambda note: "x1.oast.example"))
    probes = sent[2:]                               # after the two baselines
    assert len(probes) == 1 and probes[0].endswith("%3Aabc123") and "x1.oast.example" in probes[0]
