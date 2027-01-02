"""timing: a target that waits because it RUNS the payload is proven, a page with a delay setting (?delay=3) is not. When the
number stands in a payload the engine sends the bare number in its place; a bare number needs the agent's own control
(control_flow_id: another value changed, the payload without effect). Stored rows and a fake sender: no real waiting."""
from __future__ import annotations

import base64
import html
import json
import pickle
import re
from urllib.parse import parse_qs, quote, unquote, urlsplit

import pytest

from blackwall import proof

FORM = [["Content-Type", "application/x-www-form-urlencoded"]]
JSON = [["Content-Type", "application/json"]]
XML = [["Content-Type", "application/xml"]]
TEXT = [["Content-Type", "text/plain"]]
MULTI = [["Content-Type", "multipart/form-data; boundary=XB"]]
P = {"kind": "timing", "baseline_flow_id": 1, "flow_id": 2, "double_flow_id": 3, "min_delay_s": 3}
B = P | {"control_flow_id": 4}


def _part(text, name="f", file="a.txt"):
    return f'--XB\r\nContent-Disposition: form-data; name="{name}"; filename="{file}"\r\n\r\n{text}\r\n--XB--\r\n'


def _row(i, query="", body=None, headers=(), cookie=None):
    hs = [*headers, *([["Cookie", cookie]] if cookie is not None else [])]
    return {"id": i, "method": "GET" if body is None else "POST", "scheme": "http", "host": "h", "port": 80, "url": "http://h/p" + query,
            "req_headers": json.dumps(hs), "req_body": (body or "").encode(), "source": "repeater", "owner": None,
            "status_code": 200, "resp_headers": "[]", "resp_body": b"the page"}


def _rows(where, values):
    make = {"query": lambda v: {"query": "?x=1&q=" + quote(v, safe="")},
            "form": lambda v: {"body": "x=1&q=" + quote(v, safe=""), "headers": FORM},
            "cookie": lambda v: {"cookie": f"sid=s1; q={quote(v, safe='')}; z=1"},
            "json": lambda v: {"body": json.dumps({"x": 1, "q": v}), "headers": JSON},
            "xml": lambda v: {"body": f"<r a='1'><x>1</x><q>{html.escape(v)}</q></r>", "headers": XML},
            "attribute": lambda v: {"body": f'<r><q x="1" v="{html.escape(v)}"/></r>', "headers": XML},
            "text": lambda v: {"body": v, "headers": TEXT},
            "multipart": lambda v: {"body": _part(v), "headers": MULTI}}[where]
    return {i: _row(i, **make(v)) for i, v in enumerate(values, 1)}


def _read(row, where):
    """What the page of ``_rows`` gets as its one value."""
    body, hs = row["req_body"].decode(), {k.lower(): v for k, v in json.loads(row["req_headers"])}
    if where == "query":
        return parse_qs(urlsplit(row["url"]).query, keep_blank_values=True)["q"][0]
    if where == "form":
        return parse_qs(body, keep_blank_values=True)["q"][0]
    if where == "cookie":
        return unquote(re.search(r"(?:^|; )q=([^;]*)", hs["cookie"])[1])
    if where == "json":
        return json.loads(body)["q"]
    if where in ("xml", "attribute"):
        return html.unescape(re.search(r"<q>(.*)</q>" if where == "xml" else r' v="([^"]*)"', body, re.S)[1])
    return body if where == "text" else body.split("\r\n\r\n", 1)[1].rpartition("\r\n--XB--")[0]


def _sender(wait, log=None, code=lambda row: 200):
    """``wait``: row -> the seconds it takes, or None for a target that does not answer in time."""
    def send(row, timeout):
        (log if log is not None else []).append(row)
        s = wait(row)
        if s is None or s > timeout:
            return {"id": None, "status_code": None, "error": "ReadTimeout", "duration_ms": timeout * 1000}
        return {"id": None, "status_code": code(row), "duration_ms": 1000 * s + 20, "resp_headers": [], "resp_body": {"text": "the page"}}
    return send


def _judge(rows, wait, p=P, **kw):
    """(verdict, reason) as the engine gives it: refused before anything is sent, or the run."""
    try:
        p = proof.normalize(p)
        proof.check_proof_flows(p, rows, "http://h/p", None, "sqli")
        proof.plan(p, rows)
    except proof.ProofError as exc:
        return "refused", str(exc)
    res = proof.run(p, rows, send=_sender(wait, **kw))
    return "proven" if res["passed"] else "candidate", res["reason"]


def _seconds(text):
    """A delay setting read as loosely as any page reads one: the seconds in 3, 3s, 00:00:03, PT3S."""
    m = re.fullmatch(r"\s*\"?\+?(?:PT)?(?:0+:0+:)?0*(\d+(?:\.\d+)?)\s*(?:s|S|seconds)?\"?\s*", str(text))
    return float(m[1]) if m else 0


def _strict(unit):
    """... and one that takes only its own format: the bare number of a control would be refused, so it would not wait."""
    return lambda text: float(m[1]) if (m := re.fullmatch(unit, str(text))) else 0


# -- a harmless delay setting is never proven ---------------------------------------------------------------------------
@pytest.mark.parametrize("where", ["query", "form", "cookie", "json", "xml", "attribute", "text", "multipart"])
@pytest.mark.parametrize("form,read", [
    ("{}", _seconds), ("{}.0", _seconds), ("+{}", _seconds), ("{}s", _strict(r"(\d+)s")), ("{} seconds", _strict(r"(\d+) seconds")),
    ("00:00:0{}", _strict(r"00:00:0(\d)")), ("PT{}S", _strict(r"PT(\d)S")), ('"{}"', _strict(r'"(\d)"')), ("0m{}s", _strict(r"0m(\d)s"))])
def test_a_delay_setting_is_not_proven(where, form, read):
    rows = _rows(where, [form.format(n) for n in (0, 3, 6)])
    verdict, why = _judge(rows, lambda r: read(_read(r, where)))
    assert verdict == "refused" and "control_flow_id" in why and "sleep(3)" in why, why


@pytest.mark.parametrize("where", ["query", "form", "cookie", "json", "text", "multipart"])
@pytest.mark.parametrize("wrap,read", [
    ('{"n": 1, "delay": %d}', lambda t: json.loads(t)["delay"]),
    ('{"n": 1, "o": [{"delay": "%ds"}]}', lambda t: _strict(r"(\d)s")(json.loads(t)["o"][0]["delay"])),
    ("a=x&delay=%d&b=y", lambda t: float(parse_qs(t)["delay"][0])),
    ("delay=%d", lambda t: float(t.split("=")[1])),
    ("a=1;delay=%d", lambda t: float(t.split("delay=")[1])),
    ("delay: %d", lambda t: float(t.split(": ")[1])),
    ("name: a\ndelay: %d\nlast: b", lambda t: float(re.search("delay: (.*)", t)[1])),
    ("[main]\r\ndelay = %d\r\n", lambda t: float(re.search("delay = (.*)", t)[1])),
    ("<c><delay>%d</delay></c>", lambda t: float(re.search("<delay>(.*)</delay>", t)[1])),
])
def test_a_delay_setting_inside_a_structure_is_not_proven(where, wrap, read):
    """The bare number in place of the WHOLE value would break the structure, and a page that then does not wait looks like one
    that ran a payload."""
    rows = _rows(where, [wrap % n for n in (0, 3, 6)])

    def wait(r):
        try:
            return read(_read(r, where))
        except (ValueError, LookupError, TypeError):
            return 0
    verdict, why = _judge(rows, wait)
    assert verdict == "refused" and "control_flow_id" in why, why


@pytest.mark.parametrize("where", ["query", "json", "multipart"])
@pytest.mark.parametrize("wrap,rx", [
    ("{ slow(delay: %d) { ok } }", r"\(delay: (\d)\)"), ("query{slow(seconds:%d)}", r"\(seconds:(\d)\)"), ("/api/slow?delay=%d", r"\?delay=(\d)"),
    ("http://h/slow?a=b&delay=%ds", r"&delay=(\d)s"), ("{delay:%d}", r"\{delay:(\d)\}"), ("{'delay': %d, 'a': 1}", r"'delay': (\d),"),
    ("a: {delay: %d}", r"\{delay: (\d)\}"), ("private, max-age=%d", r"max-age=(\d)$"), ("{wait: '00:00:0%d'}", r"'00:00:0(\d)'"),
    ("{ slow(delay: %d, max: %d) }", r"delay: (\d),")])
def test_a_named_delay_setting_inside_other_text_is_not_proven(where, wrap, rx):
    rows = _rows(where, [wrap.replace("%d", str(n)) for n in (0, 3, 6)])
    verdict, why = _judge(rows, lambda r: float(m[1]) if (m := re.search(rx, str(_read(r, where)))) else 0)
    assert verdict == "refused" and "control_flow_id" in why, why


@pytest.mark.parametrize("value", [
    "1;WAITFOR DELAY '0:0:{}'--", 'O:4:"Evil":1:{{s:1:"d";i:{};}}', "x; t={}; sleep $t", "1' AND SLEEP({0})='{0}", "pg_sleep(secs=>{})",
    "!!python/object/apply:time.sleep [{}]", "url=http://x/$(sleep {})", "1;delay=SLEEP({})", "--opt=x;sleep {}", "{{{{sleep,{}}}}}"])
def test_a_number_without_a_name_in_front_is_in_a_payload(value):
    rows = _rows("json", [value.format(n) for n in (0, 3, 6)])
    assert _judge(rows, lambda r: {1: 0, 2: 3, 3: 6, -3: 0}[r["id"]])[0] == "proven"


def test_the_delay_is_read_where_the_payloads_differ():
    """3 and 6 stand in the value, but what changes asks for 5 and 9."""
    rows = _rows("form", ['{"a": 3, "b": 6, "c": ";sleep %d"}' % n for n in (0, 5, 9)])
    verdict, why = _judge(rows, lambda r: _shell(str(_read(r, "form")).replace('"', "'")))
    assert verdict == "refused" and "where the payload and the double-delay payload differ" in why, why


def test_a_delay_setting_as_a_json_number_is_not_proven():
    rows = {i: _row(i, body=json.dumps({"id": 7, "opts": {"delay": n}}), headers=JSON) for i, n in enumerate((0, 3, 6), 1)}
    assert _judge(rows, lambda r: json.loads(r["req_body"])["opts"]["delay"])[0] == "refused"


@pytest.mark.parametrize("where", ["query", "form", "cookie", "json", "xml", "text", "multipart"])
@pytest.mark.parametrize("form", ["3;", "x3", "3'", "3--", "3 # comment", "delay=3; path=/"])
def test_a_page_that_picks_the_number_out_of_anything_waits_for_the_engines_control_too(where, form):
    rows = _rows(where, [form.replace("3", str(n)) for n in (0, 3, 6)])
    verdict, why = _judge(rows, lambda r: float((re.findall(r"\d+", str(_read(r, where))) or [0])[0]))
    assert verdict == "refused" or "waits for the number itself" in why, why
    assert verdict != "proven"


# -- real payloads are proven -------------------------------------------------------------------------------------------
def _shell(text):
    """Seconds a shell would sleep: ``sleep N`` as a command of its own, with its variables."""
    for k, v in re.findall(r"(?:^|;)(\w+)=(\w*)", text):
        text = text.replace("$" + k, v)
    return sum(float(x) for x in re.findall(r"(?:^|[;|&\n'])\s*sleep (\d+)", text))


def _sql(text):
    return sum(float(a or b) for a, b in re.findall(r"sleep\((\d+)\)|DELAY '0:0:(\d+)'", text, re.I))


@pytest.mark.parametrize("where", ["query", "form", "cookie", "json", "xml", "attribute", "text", "multipart"])
@pytest.mark.parametrize("value,run", [
    ("x;sleep {}", _shell), ("x=1;echo;sleep {}", _shell), ("a={};sleep $a;echo;echo ok", _shell), ("127.0.0.1\nsleep {}", _shell),
    ("-t custom 'sleep {}'", _shell), ("admin' AND SLEEP({})-- -", _sql), ("zz' UNION SELECT sleep({})-- -", _sql),
    ("{}' AND SLEEP({})-- ", _sql), ("zed'+(select 1 from (select sleep({}))x)+'", _sql), ("1';WAITFOR DELAY '0:0:{}'--", _sql),
    ("{{{{_self.env.registerUndefinedFilterCallback('system')}}}}{{{{_self.env.getFilter('sleep {}')}}}}", _shell),
    ('{{"n": 1, "cmd": ";sleep {}"}}', _shell), ("cmd=x;sleep {}&a=b", _shell), ("sleep({})", _sql), ("1 AND 2>1 AND SLEEP({})", _sql)])
def test_a_payload_that_runs_is_proven(where, value, run):
    if where == "cookie" and "\n" in value:
        value = value.replace("\n", ";")
    rows = _rows(where, [value.format(*[n] * 2) for n in (0, 3, 6)])
    log = []
    verdict, why = _judge(rows, lambda r: run(str(_read(r, where))), log=log)
    assert verdict == "proven", why
    assert len(log) == 10 and log[-1]["id"] == -3 and "only the number 6" in log[-1]["_label"]
    sent = str(_read(log[-1], where))
    assert "6" in sent and "sleep" not in sent.lower().replace("sleep $a", "") and "DELAY" not in sent, sent


def test_the_control_is_the_double_request_with_only_the_number_in_place_of_the_payload():
    def last(rows):
        log = []
        assert _judge(rows, lambda r: _shell(unquote(r["url"]).replace("+", " ") + ";" + r["req_body"].decode("latin-1")), log=log)[0] == "proven"
        return log[-1]
    vals = ("x;sleep 0", "x;sleep 3", "x;sleep 6")
    assert last({i: _row(i, f"?a=%2f&q={quote(v)}&b=c+d") for i, v in enumerate(vals, 1)})["url"] == "http://h/p?a=%2f&q=6&b=c+d"
    assert last({i: _row(i, f"?q=1&q={quote(v)}") for i, v in enumerate(vals, 1)})["url"] == "http://h/p?q=1&q=6"
    got = last({i: _row(i, body=json.dumps({"l": [1, "a", v], "é": "ü"}), headers=JSON + [["Content-Length", "999"]]) for i, v in enumerate(vals, 1)})
    assert json.loads(got["req_body"]) == {"l": [1, "a", "6"], "é": "ü"} and ["Content-Length", str(len(got["req_body"]))] in json.loads(got["req_headers"])


def test_a_pickle_in_a_file_field_is_proven():
    def load(r):
        data = _read(r, "multipart").replace("\r\n", "\n")
        m = re.fullmatch(r"ctime\nsleep\n\(I(\d)\ntR\.", data)
        return float(m[1]) if m else 0
    log = []
    verdict, why = _judge(_rows("multipart", [f"ctime\nsleep\n(I{n}\ntR." for n in (0, 3, 6)]), load, log=log,
                          code=lambda r: 200 if load(r) or "(I0" in _read(r, "multipart") else 500)
    assert verdict == "proven" and "answered 500" in why, why            # a broken payload may end in an error
    with pytest.raises(Exception):  # noqa: B017 - any: the control is no pickle any more
        pickle.loads(_read(log[-1], "multipart").encode())


@pytest.mark.parametrize("fmt", ["pickle", "yaml"])
@pytest.mark.parametrize("where", ["form", "multipart", "json"])
def test_what_serialized_build_makes_needs_no_control_of_the_agent(fmt, where):
    from blackwall import serialized
    rows = _rows(where, [serialized.build(fmt, seconds=n)["forms"]["raw"] for n in (0, 3, 6)])
    assert _judge(rows, lambda r: {1: 0, 2: 3, 3: 6, -3: 0}[r["id"]])[0] == "proven"


@pytest.mark.parametrize("name", ["a.txt", "b"])
def test_multipart_flows_with_a_boundary_of_their_own(name):
    rows = {}
    for i, n in enumerate((0, 3, 6), 1):
        rows[i] = _row(i, body=_part(f";sleep {n}", file=name).replace("XB", f"b{i}q"), headers=[["Content-Type", f"multipart/form-data; boundary=b{i}q"]])
    log = []
    assert _judge(rows, lambda r: _shell(r["req_body"].decode()), log=log)[0] == "proven"
    assert log[-1]["req_body"].decode() == _part("6", file=name).replace("XB", "b3q")


def test_a_payload_in_a_header_of_a_part():
    part = lambda v: _part("x").replace("\r\n\r\n", f"\r\nContent-Type: {v}\r\n\r\n", 1)          # noqa: E731
    rows = {i: _row(i, body=part(f"image/png;sleep {n}"), headers=MULTI) for i, n in enumerate((0, 3, 6), 1)}
    log = []
    assert _judge(rows, lambda r: _shell(r["req_body"].decode()), log=log)[0] == "proven"
    assert log[-1]["req_body"].decode() == part("6")


@pytest.mark.parametrize("code", ["<?php sleep({});?>", "<?php\nsleep({});\n", '<!--#exec cmd="sleep {}" -->', "<% sleep({}) %>", "<p>${{sleep({})}}</p>"])
def test_code_that_starts_like_markup_is_one_payload(code):
    rows = _rows("multipart", [code.format(n) for n in (0, 3, 6)])
    assert _judge(rows, lambda r: sum(map(float, re.findall(r"sleep[( ](\d)", r["req_body"].decode()))))[0] == "proven"


def test_a_payload_encoded_twice_is_proven_and_a_setting_encoded_twice_is_not():
    rows = lambda *v: {i: _row(i, "?q=" + quote(quote(x, safe=""), safe="")) for i, x in enumerate(v, 1)}        # noqa: E731
    read = lambda r: unquote(unquote(r["url"].split("q=")[1]))                     # noqa: E731
    assert _judge(rows("x;sleep 0", "x;sleep 3", "x;sleep 6"), lambda r: _shell(read(r)))[0] == "proven"
    assert _judge(rows("0s", "3s", "6s"), lambda r: _strict(r"(\d)s")(read(r)))[0] == "refused"
    assert _judge(rows('{"d":0}', '{"d":3}', '{"d":6}'), lambda r: json.loads(read(r))["d"])[0] == "refused"


def test_the_two_payloads_may_differ_in_the_delay_only():
    rows = _rows("form", ['{"n": 0, "delay": 0}', '{"n": 3, "delay": 3}', '{"n": 6, "delay": 6}'])
    verdict, why = _judge(rows, lambda r: json.loads(_read(r, "form"))["delay"])
    assert verdict == "refused" and "same text apart from the delay" in why, why


# -- the engine's control: hiccup, timeout, status ------------------------------------------------------------------------
def _hiccup(slow, then=0):
    """A real injection; the engine's controls take ``slow`` seconds, one after the other."""
    left = list(slow)
    return lambda r: (left.pop(0) if left else then) if r["id"] == -3 else _sql(_read(r, "query"))


SQLI = _rows("query", ["1", "1' AND SLEEP(3)-- ", "1' AND SLEEP(6)-- "])


@pytest.mark.parametrize("slow,verdict,said,sent", [
    ([0], "proven", "only the number 6", 10), ([2.9], "proven", "", 10), ([6, 0], "proven", "", 11), ([6, 6], "candidate", "waits for the number itself", 11),
    ([3.1, 3.1], "candidate", "waits for the number itself", 11), ([None], "candidate", "no complete response", 10), ([6, None], "candidate", "no complete response", 11)])
def test_the_engines_control(slow, verdict, said, sent):
    log = []
    got, why = _judge(SQLI, _hiccup(slow), log=log)
    assert got == verdict and said in why and len(log) == sent, why


def test_no_control_is_sent_when_the_payload_does_not_hold():
    log = []
    assert _judge(SQLI, lambda r: 0, log=log)[0] == "candidate" and len(log) == 9


# -- a bare number: the agent's own control -------------------------------------------------------------------------------
EVIL, GOOD = (base64.b64encode(x).decode().rstrip("=") for x in (b"- !!python/object/apply:eval [sleep(d)]", b"- https://example.test/"))


def _listed(ck, d):
    return _row(0, f"?d={d}", cookie=f"lang=en; bookmarks={ck}")


def _numbered(*rows):
    return {i: dict(r, id=i) for i, r in enumerate(rows, 1)}


COOKIE = _numbered(_listed(EVIL, 0), _listed(EVIL, 3), _listed(EVIL, 6), _listed(GOOD, 6))
runs = lambda r: float(r["url"].split("d=")[1]) if EVIL in r["req_headers"] else 0      # noqa: E731


def test_a_bare_number_with_a_control_that_drops_the_payload_is_proven():
    log = []
    verdict, why = _judge(COOKIE, runs, B, log=log)
    assert verdict == "proven" and "cookie:bookmarks" in why and EVIL not in why and len(log) == 10 and log[-1]["id"] == 4, why
    rows = {i: _row(i, f"?id={f}&d={d}") for i, (f, d) in enumerate([("../../access.log", 0), ("../../access.log", 3), ("../../access.log", 6), ("1.txt", 6)], 1)}
    assert _judge(rows, lambda r: float(r["url"][-1]) if "access" in r["url"] else 0, B)[0] == "proven"


def test_a_bare_number_whose_control_waits_too_is_not_proven():
    log = []
    verdict, why = _judge(COOKIE, lambda r: float(r["url"].split("d=")[1]), B, log=log)
    assert verdict == "candidate" and "waits" in why and "control flow 4" in why and len(log) == 11, why
    left = [6, 0]
    assert _judge(COOKIE, lambda r: left.pop(0) if r["id"] == 4 else runs(r), B)[0] == "proven"            # one hiccup
    assert "no complete response" in _judge(COOKIE, lambda r: None if r["id"] == 4 else runs(r), B)[1]


def test_the_control_of_a_bare_number_answers_the_same_status():
    verdict, why = _judge(COOKIE, runs, B, code=lambda r: 200 if EVIL in r["req_headers"] else 404)
    assert verdict == "candidate" and "404" in why, why


@pytest.mark.parametrize("control,said", [
    (_listed(EVIL, 6), "0 parameters differ"), (_listed(EVIL, 0), "ANOTHER"), (_listed(GOOD, 3), "2 parameters differ"),
    (dict(_listed(GOOD, 6), url="http://h/other?d=6"), "path"), (_row(0, "?d=6", cookie=f"lang=tr; bookmarks={GOOD}"), "2 parameters differ")])
def test_what_is_no_control_of_a_bare_number(control, said):
    verdict, why = _judge({**COOKIE, 4: dict(control, id=4)}, runs, B)
    assert verdict == "refused" and said in why, why


def test_a_control_flow_is_refused_where_the_engine_builds_its_own():
    verdict, why = _judge({**SQLI, 4: dict(_rows("query", ["6"])[1], id=4)}, lambda r: _sql(_read(r, "query")), B)
    assert verdict == "refused" and "leave control_flow_id out" in why, why
    with pytest.raises(proof.ProofError, match="four different flows"):
        proof.normalize(P | {"control_flow_id": 3})
    with pytest.raises(proof.ProofError, match="control_flow_id must be a flow id"):
        proof.normalize(P | {"control_flow_id": "4"})


# -- cost, approval text, time cap ----------------------------------------------------------------------------------------
def test_cost_and_approval_text_name_the_controls():
    secret = "s3cr3tvalue"
    rows = _rows("cookie", [secret, f"{secret}' AND SLEEP(3)-- ", f"{secret}' AND SLEEP(6)-- "])
    p = proof.normalize(P)
    pl = proof.plan(p, rows)
    own = [f for f in pl["facts"] if "only the number 6" in f["line"]]
    assert pl["cost"] == len(pl["facts"]) == 11 and len(own) == 2 and "cookie:q" in own[0]["label"] and "flow 3" in own[0]["label"]
    notes = " ".join(proof.approval_notes(p, rows))
    assert "at most twice" in notes and "flow 3" in notes and secret not in notes + own[0]["line"]
    p = proof.normalize(B)
    pl = proof.plan(p, COOKIE)
    assert pl["cost"] == len(pl["facts"]) == 11 and [f["label"] for f in pl["facts"]].count("History flow 4") == 2
    notes = " ".join(proof.approval_notes(p, COOKIE))
    assert "at most twice" in notes and "flow 4" in notes and EVIL not in notes
    assert proof.schedule(p)[-2:] == [4, 4] and proof.proof_flow_ids(p) == [2, 4, 1, 3] and len(proof.retest_schedule(p)) == 11


def test_the_time_cap_has_room_for_the_controls():
    from blackwall import mcp_server
    for d in (1.0, 8.0):
        page = min(2.0, 0.9 * d)               # what the page takes without a delay
        assert proof.cap_for(P | {"min_delay_s": d}) >= 3 * (page + (d + page) + (2 * d + page)) + 2 * (2 * d + page)
    assert proof.cap_for(P | {"min_delay_s": 8.0}) < mcp_server.HTTP_TIMEOUT


# -- retest ---------------------------------------------------------------------------------------------------------------
OLD = {i: COOKIE[i] for i in (1, 2, 3)}                # recorded before control_flow_id existed


@pytest.mark.parametrize("rows,p,wait,verdict,said", [
    (SQLI, P, lambda r: _sql(_read(r, "query")), "still_vulnerable", "only the number 6"),
    (SQLI, P, lambda r: 0, "fixed", "none of the 6"),
    (SQLI, P, _hiccup([6, 6]), "inconclusive", "waits for the number itself"),
    (SQLI, P, _hiccup([None]), "inconclusive", "no response"),
    (COOKIE, B, runs, "still_vulnerable", "cookie:bookmarks"),
    (COOKIE, B, lambda r: 0, "fixed", "none of the 6"),
    (COOKIE, B, lambda r: float(r["url"].split("d=")[1]), "inconclusive", "waits"),
    (OLD, P, lambda r: 0, "fixed", "none of the 6"),
    (OLD, P, runs, "inconclusive", "control_flow_id"),
])
def test_retest(rows, p, wait, verdict, said):
    p = proof.normalize(p)
    proof.check_proof_flows(p, rows, "http://h/p", None, "sqli", recorded=True)
    assert proof.plan(p, rows)["cost"] == (9 if rows is OLD else 11)
    res = proof.retest(p, rows, _sender(wait))
    assert res["verdict"] == verdict and said in res["reason"], res


def test_an_old_proof_without_a_control_is_not_proven_again():
    with pytest.raises(proof.ProofError, match="control_flow_id"):
        proof.check_proof_flows(proof.normalize(P), OLD, "http://h/p", None, "sqli", again=True)
    res = proof.run(proof.normalize(P), OLD, send=_sender(runs))
    assert not res["passed"] and "control_flow_id" in res["reason"]


def test_a_fresh_session_keeps_the_payload_cookie_of_every_flow():
    """The payload is in another cookie than the delay: replaced with the fresh session it would be gone, a false "fixed"."""
    p = proof.normalize(B)
    sess = _row(9, "", cookie=f"lang=de; bookmarks={GOOD}")
    rows, _names = proof.with_session(p, COOKIE, sess)
    assert [proof._cookies_of(rows[i]) for i in (1, 2, 3, 4)] == [[("lang", "de"), ("bookmarks", x)] for x in (EVIL, EVIL, EVIL, GOOD)]
    assert proof.retest(p, rows, _sender(runs), fresh_session=True, sess_row=sess)["verdict"] == "still_vulnerable"
    rows, _names = proof.with_session(p, COOKIE, _row(9, "", cookie="lang=de"))
    assert dict(proof._cookies_of(rows[4])) == {"lang": "de", "bookmarks": GOOD} and dict(proof._cookies_of(rows[2]))["bookmarks"] == EVIL
    with pytest.raises(proof.ProofError, match="no session besides"):
        proof.with_session(p, COOKIE, _row(9, "", cookie=f"bookmarks={GOOD}"))


def _with_control(row):
    """The flows of ?d=0, 3, 6 and a control; ``row``: (id, delay, "old" / "junk") -> request."""
    return {i: row(i, d, x) for i, (d, x) in enumerate([(0, "old"), (3, "old"), (6, "old"), (6, "junk")], 1)}


@pytest.mark.parametrize("name", ["sid", "PHPSESSID", "auth_token", "XSRF-TOKEN", ".AspNetCore.Antiforgery.x1",
                                  ".AspNetCore.Identity.Application", "SSO_TICKET", "uid", "login", "account", "access_key"])
def test_the_session_or_token_cookie_is_no_control_and_gives_no_false_fix(name):
    """Without its session the page is quick: that says nothing about a payload. And each flow would keep that cookie in a retest:
    an expired session then looks like a fix."""
    rows = _with_control(lambda i, d, x: _row(i, f"?d={d}", cookie=f"lang=en; {name}={x}SESSION1234"))
    wait = lambda r: float(r["url"][-1]) if "junk" not in r["req_headers"] else 0          # noqa: E731
    verdict, why = _judge(rows, wait, B)
    assert verdict == "refused" and f"cookie:{name}" in why and "session or a token" in why, why
    p, log = proof.normalize(B), []
    with pytest.raises(proof.ProofError, match="session or a token"):
        proof.with_session(p, rows, _row(9, "", cookie=f"lang=en; x=1; {name}=freshSESSION99"))
    res = proof.retest(p, rows, _sender(lambda r: 0, log=log))
    assert res["verdict"] == "inconclusive" and "session or a token" in res["reason"] and not log, res


@pytest.mark.parametrize("name", ["csrf_token", "_wpnonce", "RequestVerificationToken", "state", "sid", "jsessionid", "auth", "jwt",
                                  "api_key", "apikey", "ticket"])
@pytest.mark.parametrize("where", ["query", "form"])
def test_a_token_parameter_is_no_control_and_gives_no_false_fix(name, where):
    def row(i, d, x):
        value = "x" if x == "junk" else "abcdef0123456789abcdef"
        return _row(i, f"?d={d}&{name}={value}") if where == "query" else _row(i, f"?d={d}", body=f"{name}={value}", headers=FORM)
    rows = _with_control(row)
    verdict, why = _judge(rows, lambda r: float(r["url"].split("d=")[1][0]) if "abcdef" in r["url"] + r["req_body"].decode() else 0, B)
    assert verdict == "refused" and name in why and "session or a token" in why, why
    res = proof.retest(proof.normalize(B), rows, _sender(lambda r: 0), fresh_session=True)
    assert res["verdict"] == "inconclusive" and "session or a token" in res["reason"], res


@pytest.mark.parametrize("name", ["author", "file", "estate_id", "state", "user", "account", "ticket_id", "lesson"])
def test_an_ordinary_parameter_is_a_control(name):
    rows = {i: _row(i, f"?d={d}&{name}={x}") for i, (d, x) in enumerate([(0, "evil"), (3, "evil"), (6, "evil"), (6, "good")], 1)}
    assert _judge(rows, lambda r: float(r["url"].split("d=")[1][0]) if "evil" in r["url"] else 0, B)[0] == "proven"


def test_a_retest_whose_control_is_no_control_any_more_sends_nothing():
    for control in (COOKIE[3], dict(_listed(EVIL, 5), id=4)):
        log = []
        res = proof.retest(proof.normalize(B), {**COOKIE, 4: control}, _sender(lambda r: 0, log=log))
        assert res["verdict"] == "inconclusive" and "flow 4 is no longer" in res["reason"] and not log, res


def test_a_session_rule_that_changes_the_payload_next_to_a_bare_number_ends_the_proof():
    def send(row, timeout):
        sent = dict(row, req_headers=row["req_headers"].replace(EVIL, GOOD))
        return _sender(runs)(sent, timeout) | {"_sent": sent}
    res = proof.run(proof.normalize(B), COOKIE, send=send)
    assert not res["passed"] and res.get("not_run") and "cookie:bookmarks" in res["reason"], res
    assert proof.retest(proof.normalize(B), COOKIE, send)["verdict"] == "inconclusive"
