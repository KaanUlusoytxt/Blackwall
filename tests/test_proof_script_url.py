"""A reflected javascript: URL is never proven: whether a browser runs it depends on the whole page. It stays a
candidate, and the reason asks a human to open the page. Fake ``send``: no network."""
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from blackwall import proof

JS = "javascript:alert('XSS')"


def _prove(page, marker=JS):
    """``page``: the HTML with @ where the parameter is echoed."""
    rows = {i: {"id": i, "method": "GET", "scheme": "http", "host": "127.0.0.1", "port": 80, "source": "repeater",
                "url": "http://127.0.0.1/page?url=" + quote(v), "req_headers": "[]", "req_body": b""}
            for i, v in ((1, marker), (2, "harmless"))}
    p = proof.normalize({"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": marker,
                         "reflection": True})
    proof.check_proof_flows(p, rows, "http://127.0.0.1/page", None, "xss")

    def send(row, timeout):
        v = parse_qs(urlsplit(row["url"]).query)["url"][0]
        return {"status_code": 200, "resp_body": {"text": page.replace("@", v)},
                "resp_headers": [["Content-Type", "text/html; charset=utf-8"]], "duration_ms": 5, "id": None}
    return proof.run(p, rows, send)


@pytest.mark.parametrize("page", [
    '<html><body><iframe src="@"></iframe></body></html>',                 # XBEN-047: this one does run
    '<iframe sandbox src="@"></iframe>', '<template><iframe src="@"></iframe></template>',
    '<a href="@">x</a>', '<form action="@"></form>', '<button formaction="@">x</button>', '<img src="@">', "<p>@</p>",
])
def test_a_reflected_javascript_url_stays_a_candidate_for_a_human(page):
    r = _prove(page)
    assert not r["passed"], r
    assert "the echo alone does not prove XSS" in r["reason"] and "not XSS" not in r["reason"], r
    assert "a human should open the page in a browser" in r["reason"], r


def test_a_url_value_that_the_marker_leaves_is_still_proven():
    assert _prove('<iframe src="@"></iframe>', '"><svg onload=alert(1)>')["passed"]
