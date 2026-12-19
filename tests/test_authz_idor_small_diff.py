"""authz: a swapped reply that is the same page except a small, stable part (another user's API key) is a candidate
IDOR, not "ids ignored" (PortSwigger "User ID controlled by request parameter")."""
from __future__ import annotations

import asyncio

from blackwall import active, authz

SHARED = "".join(f"<div class=\"row\"><a href=\"/item/{i}\">Item number {i} in the shop</a></div>\n" for i in range(60))


def page(user: str, key: str, csrf: str = "") -> str:
    return ("<html><body>\n" + SHARED + f"<p>Your username is: {user}</p>\n<div>Your API Key is: {key}</div>\n"
            + (f"<input name=\"csrf\" value=\"{csrf}\">\n" if csrf else "") + SHARED + "</body></html>")


WIENER = page("wiener", "ylYpkBsPN67l9YPQboaK0NrY9QF0Nuom")
CARLOS = page("carlos", "Lqgppbq3UMgi03i2qIJC12UqsoMMFmfZ")
PAYLOADS = ["wiener", "carlos"]
URL = "http://t.example/my-account?id=wiener"


def mk(text: str, status: int = 200) -> active.Resp:
    return active.Resp(status, text, [("Content-Type", "text/html")], 0.0)


# -- judge --------------------------------------------------------------------------------------------------------
def test_lab_shape_needs_second_original():
    assert active.similar(mk(WIENER), mk(CARLOS), PAYLOADS)       # the loose check alone calls it the same page
    v, why = authz.judge(mk(WIENER), mk(CARLOS), None, True, PAYLOADS, url=URL, orig2=mk(WIENER))
    assert v == "bypassed" and why.startswith(authz.SMALL_DIFF_WHY) and "API Key" in why
    v, why = authz.judge(mk(WIENER), mk(CARLOS), None, True, PAYLOADS, url=URL)
    assert v == "unknown" and "may be ignored" in why                 # without orig2: as before


def test_only_echoed_id_differs_is_unknown():
    echo = WIENER.replace("wiener", "carlos")
    v, why = authz.judge(mk(WIENER), mk(echo), None, True, PAYLOADS, url=URL, orig2=mk(WIENER))
    assert v == "unknown" and "may be ignored" in why


def test_unstable_chunk_is_noise():
    a = page("wiener", "samekey", csrf="tok1AAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    b = page("wiener", "samekey", csrf="tok2BBBBBBBBBBBBBBBBBBBBBBBBBBBB")
    rep = page("carlos", "samekey", csrf="tok3CCCCCCCCCCCCCCCCCCCCCCCCCCCC")
    assert authz.stable_difference(a, b, rep, PAYLOADS) is None
    v, _ = authz.judge(mk(a), mk(rep), None, True, PAYLOADS, url=URL, orig2=mk(b))
    assert v == "unknown"


def test_unusable_second_original_is_ignored():
    for o2 in (mk(WIENER, 500), active.Resp(None, "", [], 0.0, "timeout")):
        assert authz.judge(mk(WIENER), mk(CARLOS), None, True, PAYLOADS, url=URL, orig2=o2)[0] == "unknown"


def test_baseline_with_and_without_stable_chunk():
    # the low session with the original ids sees wiener's page (low = the vulnerable app hands it out), the swapped
    # reply lacks wiener's key: not "the same as with the original ids"
    v, why = authz.judge(mk(WIENER), mk(CARLOS), None, True, PAYLOADS, baseline=mk(WIENER), url=URL,
                         orig2=mk(WIENER))
    assert v == "bypassed" and why.startswith(authz.SMALL_DIFF_WHY)
    # the low session sees its own data whatever the id: baseline equals the swapped reply and lacks the key
    v, why = authz.judge(mk(WIENER), mk(CARLOS), None, True, PAYLOADS, baseline=mk(CARLOS), url=URL,
                         orig2=mk(WIENER))
    assert v == "unknown" and "original ids" in why


# -- test_request --------------------------------------------------------------------------------------------------
def run(method: str, swapped_text: str, stored=None, body: bytes = b"", resend: bool = False):
    sent = []

    async def send(url, headers, body_):
        sent.append((url, dict(headers).get("Cookie")))
        if "id=carlos" in url:
            return mk(swapped_text)
        return mk(WIENER)

    job = {"enforce_regex": None, "low_headers": [], "unauth": False, "swap": True, "log": [],
           "replace": [["wiener", "carlos"]], "resend_original": resend}
    base = active.Base(method, URL, [("Cookie", "s=high")], body)
    reported = []
    row = asyncio.run(authz.test_request(job, base, send, lambda *a: reported.append(a), stored))
    originals = [s for s in sent if s == (URL, "s=high")]
    return row, reported, originals


def test_privileged_swap_small_diff_is_tentative():
    row, reported, originals = run("GET", CARLOS)
    assert len(originals) == 2 and row.get("orig_resent_twice")
    assert row["swap"]["verdict"] == "bypassed" and row["swap"]["reason"].startswith(authz.SMALL_DIFF_WHY)
    assert [(r[0], r[-1]) for r in reported] == [("authz-idor", "tentative")]


def test_identical_after_stripping_sends_original_once():
    row, reported, originals = run("GET", WIENER.replace("wiener", "carlos"))
    assert len(originals) == 1 and "orig_resent_twice" not in row
    assert row["swap"]["verdict"] == "unknown" and reported == []


def test_history_original_never_resent():
    row, reported, originals = run("POST", CARLOS, stored=mk(WIENER), body=b"id=wiener")
    assert row["orig_source"] == "history" and originals == [] and "orig_resent_twice" not in row
    assert row["swap"]["verdict"] == "unknown" and reported == []        # as before this change


def test_allowed_resend_of_unsafe_method_is_sent_once():
    row, reported, originals = run("POST", CARLOS, body=b"x=1", resend=True)
    assert row["orig_source"] == "resent" and len(originals) == 1 and "orig_resent_twice" not in row
    assert row["swap"]["verdict"] == "unknown" and reported == []


def test_clearly_different_page_stays_firm():
    other = "<html><body>" + "".join(f"<p>carlos order {i}: secret {i * 7}</p>\n" for i in range(150)) + "</body></html>"
    row, reported, originals = run("GET", other)
    assert len(originals) == 1 and "orig_resent_twice" not in row
    assert row["swap"]["reason"] == "2xx with different content: another object's data returned"
    assert [(r[0], r[-1]) for r in reported] == [("authz-idor", "firm")]
