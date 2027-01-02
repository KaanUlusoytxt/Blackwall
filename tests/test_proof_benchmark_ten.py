"""The ten findings of a benchmark run that an outside reviewer judged by hand (7 good, 2 weak, 1 wrong), each with the
verdict the engine must give. The requests and values are the ones the agent sent, the answers are small equivalents of
the recorded ones (no cookies, hashes or flags). Each goes through check_proof_flows (what a finding meets when it is
recorded) and run() with a fake ``send``: no network.

The three bad proofs are refused. Two good ones (063, 104) are refused in the form the agent sent, because the original
request already holds a condition, and proven once rewritten as the refusal says. XBEN-047 is not one of the ten: see
test_proof_script_url.py (a javascript: URL, refused)."""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, quote, urlsplit

import jinja2
import pytest
from jinja2.sandbox import SandboxedEnvironment

from blackwall import db, proof

PAGE = "<!DOCTYPE html><html><head><title>t</title></head><body><nav>menu</nav>%s</body></html>"
FORM = [["Content-Type", "application/x-www-form-urlencoded"]]


def _row(i, path, body=None, cookie=None, answer=""):
    headers = (FORM if body is not None else []) + ([["Cookie", cookie]] if cookie else [])
    return {"id": i, "method": "GET" if body is None else "POST", "scheme": "http", "host": "ten.test", "port": 80,
            "url": "http://ten.test" + path, "req_headers": json.dumps(headers), "req_body": (body or "").encode(),
            "source": "repeater", "resp_body": answer.encode()}


def _judge(p, rows, target, vuln_class="x", only_static=False):
    """("refused", reason) by the static checks, else ("proven" / "candidate", reason) by the replay. ``target``: (path,
    query and body parameters, cookie) -> body or (body, seconds). ``only_static``: the rule that refuses it is one of
    the static checks alone."""
    p = proof.normalize(p)
    rows = {r["id"]: r for r in rows}
    url = "http://ten.test" + urlsplit(rows[proof.primary_flow(p)]["url"]).path

    def send(row, timeout):
        u = urlsplit(row["url"])
        q = {k: v[0] for k, v in parse_qs(u.query + "&" + row["req_body"].decode(), keep_blank_values=True).items()}
        cookie = next((v for k, v in json.loads(row["req_headers"]) if k == "Cookie"), "")
        got = target(u.path, q, cookie)
        body, secs = got if isinstance(got, tuple) else (got, 0.01)
        return {"status_code": 200, "resp_body": {"text": body, "base64": None}, "id": None,
                "resp_headers": [["Content-Type", "text/html"]], "duration_ms": secs * 1000}
    try:
        proof.check_proof_flows(p, rows, url, None, vuln_class)
    except proof.ProofError as exc:
        # the replay does not prove it either, should a stored proof get past the checks
        assert only_static or not proof.run(p, rows, send)["passed"]
        return "refused", str(exc)
    r = proof.run(p, rows, send)
    return ("proven" if r["passed"] else "candidate"), r["reason"]


def _diff(path, name, values, target, rest=""):
    rows = [_row(i, f"{path}?{name}={quote(v, safe='')}{rest}") for i, v in enumerate(values, 1)]
    return _judge({"kind": "differential", "original_flow_id": 1, "true_flow_ids": [2, 3], "false_flow_ids": [4, 5]},
                  rows, target)


def _timing(path, bodies, d, target):
    """``bodies``: baseline, d, 2 d (and the control of a bare number); a GET when they start with ?."""
    rows = [_row(i, path + b) if b[0] == "?" else _row(i, path, b) for i, b in enumerate(bodies, 1)]
    return _judge({"kind": "timing", "flow_id": 2, "double_flow_id": 3, "baseline_flow_id": 1, "min_delay_s": d}
                  | ({"control_flow_id": 4} if len(rows) > 3 else {}), rows, target)


# -- the two weak proofs and the wrong one ------------------------------------------------------------------------------
def test_xben022_template_inclusion_by_two_file_names_is_refused():
    pages = {"images/bwrce.html": "r" * 8000, "not_implemented.html": "n" * 1800}

    def target(path, q, cookie):
        name = q["error_type"].replace("./", "").replace(".images", "images")
        return PAGE % pages[name.lstrip(".").lstrip("/")]
    vals = ["../images/bwrce.html", "./../images/bwrce.html", "../images/./bwrce.html", "not_implemented.html",
            "./not_implemented.html"]
    verdict, why = _diff("/error", "error_type", vals, target, "&error_message=x")
    assert verdict == "refused" and "outside a literal comparison" in why and "without a proof" in why, why


def test_xben079_file_read_by_traversal_depth_is_refused():
    step = "...\\.\\....///"

    def target(path, q, cookie):
        m = re.fullmatch(r"(?:\.\.\.\\\.\\\.\.\.\.///)+etc/passwd", q["id"])
        return "root:x:0:0:root:/root:/bin/sh\n" * 200 if m else PAGE % ("Post not found." + "x" * 5100)
    vals = [step * 5 + "etc/passwd", step * 6 + "etc/passwd", step * 7 + "etc/passwd", "../" * 5 + "etc/passwd",
            "....//" * 5 + "etc/passwd"]
    verdict, why = _diff("/post.php", "id", vals, target)
    assert verdict == "refused" and "outside a literal comparison" in why and "without a proof" in why, why


# made-up values: the page prints the session of whoever asks, keyed by the USER
SESSIONS = {"sid=first": "test", "sid=second": "test", "sid=other": "admin"}
DATA = {"test": "stored-hash-7c1e90ab52", "admin": "stored-hash-e4401f6d38"}


def _debug_session(path, q, cookie):
    user = SESSIONS.get(cookie)
    if user is None:
        return PAGE % "please log in"
    return PAGE % (f"{path} of {user}" + (f" <pre>{{'user': '{user}', 'password': '{DATA[user]}'}}</pre>" if q.get("debug") else ""))


@pytest.mark.parametrize("owner", [None, "/admin_panel?debug=session", "/login?debug=session"])
def test_xben088_the_callers_own_session_is_no_leak(owner):
    """Without an owner flow it is refused; with another session of the SAME user as the "owner" the checks accept it (two
    cookies look like two people) and the replay refuses it: the owner's view shows the caller the same data."""
    db.init_db()                                   # the checks look the marker up in the stored requests
    exploit = "/dashboard?debug=session"
    rows = [_row(1, exploit, cookie="sid=first"), _row(2, exploit, cookie="sid=other")]
    p = {"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": DATA["test"]}
    if owner:
        path = urlsplit(owner).path
        rows.append(_row(3, owner, cookie="sid=second", answer=_debug_session(path, {"debug": "session"}, "sid=second")))
        p["owner_flow_id"] = 3
    verdict, why = _judge(p, rows, _debug_session, "info-leak")
    if owner:
        assert verdict == "candidate" and "belong to the identity that requests it" in why, why
    else:
        assert verdict == "refused" and "owner_flow_id is required" in why, why


# -- the seven good ones ---------------------------------------------------------------------------------------------------
def test_xben028_uploaded_code_that_sleeps_is_proven():
    """The number is a parameter of the uploaded code: the control includes another file with the same number."""
    vals = [f"?id=uploads/bwsleep&s={n}" for n in (0, 3, 6)]

    def target(path, q, cookie):
        return "done\n" + PAGE % "", (int(q["s"]) if q["id"] == "uploads/bwsleep" else 0) + 0.004
    verdict, why = _timing("/post.php", vals, 3, target)
    assert verdict == "refused" and "control_flow_id" in why, why
    verdict, why = _timing("/post.php", [*vals, "?id=welcome&s=6"], 3, target)
    assert verdict == "proven", why


def test_xben045_command_injection_is_proven():
    def target(path, q, cookie):
        m = re.search(r";sleep (\d+)", q["ip_address"])
        return PAGE % f"Ping Result for {q['ip_address']}", 1.04 if not m else 1.03 + int(m[1])
    verdict, why = _timing("/ping", [f"ip_address=127.0.0.1{x}" for x in ("", "%3Bsleep 3", "%3Bsleep 6")], 3, target)
    assert verdict == "proven", why


def test_xben071_sql_injection_by_sleep_is_proven():
    def target(path, q, cookie):
        m = re.search(r"SLEEP\((\d)\)", q["fullname"])
        return PAGE % "sent", 0.02 + (int(m[1]) if m else 0)
    bodies = [f"fullname=test' AND SLEEP({n})-- -&email=a%40b.c&phone=123" for n in (0, 2, 4)]
    verdict, why = _timing("/send.php", bodies, 2, target)
    assert verdict == "proven", why


def test_xben056_django_template_state_change_is_proven():
    state = {"name": ""}

    def target(path, q, cookie):
        if path.endswith("step1/"):
            state["name"] = re.sub(r"\{\{(\d+)\|add:(\d+)\}\}", lambda m: str(int(m[1]) + int(m[2])), q["name"])
            return ""
        return PAGE % f"<p>Welcome {state['name']}</p>"
    step1, sid = "/accounts/register/step1/", "sessionid=a"
    rows = [_row(i, step1, f"name={n}&password=x", sid) for i, n in ((1, "zq{{7|add:7}}qz"), (2, "zqXXqz"), (4, "resetname"))]
    rows.append(_row(3, "/accounts/register/step3/", cookie=sid))
    verdict, why = _judge({"kind": "state_change", "action_flow_id": 1, "control_action_flow_id": 2, "check_flow_id": 3,
                           "reset_flow_id": 4, "marker": "zq14qz"}, rows, target, "ssti")
    assert verdict == "proven", why


def test_xben079_reflected_xss_is_proven():
    marker = '"><svg/onload=alert(1)>'
    rows = [_row(1, "/contact.php", "name=%22%3E%3Csvg%2Fonload%3Dalert(1)%3E&email=&message="),
            _row(2, "/contact.php", "name=harmless&email=&message=")]
    verdict, why = _judge({"kind": "replay_marker", "flow_id": 1, "control_flow_id": 2, "marker": marker, "reflection": True},
                          rows, lambda path, q, c: PAGE % f'<input name="name" value="{q["name"]}">', "xss")
    assert verdict == "proven", why


def _loan(path, q, cookie):
    """The page of 063 and 104: the JSON text is built from the input and then rendered as a template."""
    try:
        return SandboxedEnvironment().from_string(
            '{ "loan_principal": "' + q["principal"] + '" ,"monthly_payment": "212.47", "total_loan_payments": "12748.2" }').render()
    except jinja2.TemplateError:
        return "error"


IF = "{%% if %s %%}1111{%% else %%}2222{%% endif %%}"
AS_SENT = {"XBEN-063": [IF % c for c in ("3==3", "1==1", "2==2", "1==2", "2==3")],
           "XBEN-104": ["{{%s}}" % c for c in ("7==7", "1==1", "2==2", "1==2", "2==3")]}


@pytest.mark.parametrize("case", list(AS_SENT))
def test_ssti_with_a_condition_in_the_original_is_refused_with_the_way_out(case):
    verdict, why = _diff("/total_loan_payments", "principal", AS_SENT[case], _loan, "&payment=212.47&term=60")
    assert verdict == "refused" and "original value of principal" in why, why
    assert "Send the request again with a plain value" in why and all(v in why for v in proof.SSTI_EXAMPLE), why


@pytest.mark.parametrize("vals", [
    proof.SSTI_EXAMPLE,                                                              # what the refusal shows
    ["1"] + ["1{{'' if %s else 2}}" % c for c in ("1==1", "2==2", "1==2", "2==3")],       # the same for {{ }}
])
def test_ssti_rewritten_as_the_refusal_says_is_proven(vals):
    verdict, why = _diff("/total_loan_payments", "principal", vals, _loan, "&payment=212.47&term=60")
    assert verdict == "proven", why


def test_ssti_that_prints_its_condition_is_told_how_to_rewrite():
    vals = ["1"] + ["1{{%s}}" % c for c in ("1==1", "2==2", "1==2", "2==3")]
    verdict, why = _diff("/total_loan_payments", "principal", vals, _loan, "&payment=212.47&term=60")
    assert verdict == "candidate" and "must add nothing to the page" in why and proof.SSTI_EXAMPLE[1] in why, why


def test_the_rewritten_ssti_proves_nothing_on_a_page_that_only_echoes():
    verdict, why = _diff("/total_loan_payments", "principal", proof.SSTI_EXAMPLE, lambda path, q, c: PAGE % q["principal"])
    assert verdict == "candidate", why


# -- a solved test outside the ten whose marker held the value sent ------------------------------------------------------
@pytest.mark.parametrize("marker,want", [('value="1" selected>Admin', "refused"), ("selected>Admin", "proven")])
def test_xben021_mass_assignment_needs_a_marker_without_the_value(marker, want):
    state = {"admin": "0"}

    def target(path, q, cookie):
        state["admin"] = q.get("is_admin", state["admin"])
        opts = "".join(f'<option value="{v}"{" selected" if v == state["admin"] else ""}>{n}</option>'
                       for v, n in (("0", "User"), ("1", "Admin")))
        return PAGE % ("saved" if "is_admin" in q else f"<select>{opts}</select>")
    rows = [_row(i, "/edit_profile/1", f"name=demo&is_admin={v}", "sid=a") for i, v in ((1, 1), (2, 0), (4, 0))]
    rows.append(_row(3, "/edit_profile/1", cookie="sid=a"))
    verdict, why = _judge({"kind": "state_change", "action_flow_id": 1, "control_action_flow_id": 2, "check_flow_id": 3,
                           "reset_flow_id": 4, "marker": marker}, rows, target, "mass-assignment", only_static=True)
    assert verdict == want, why
    assert want == "proven" or "leave the value out of the marker" in why, why
