"""Third-round review of feat/agent-control: N1 (Intruder recursive grep past unsafe_methods)."""
from __future__ import annotations

import os


from blackwall import agentpolicy
from test_agent_policy_r2 import agent_listener  # noqa: F401
from test_agent_containment import Srv, _set_scope, lab  # noqa: F401
from test_agent_policy_review import _set_policy, _wait_job, flow_cleanup  # noqa: F401


def _n1_body(lab_, initial="DELETE /users/30 HTTP/1.1\nX-Junk: ", at="§§GET /a HTTP/1.1\nHost: 127.0.0.1\n\n"):
    return {"request_text": at, "scheme": "http", "host": "127.0.0.1", "port": lab_.inn.port,
            "attack": "sniper",
            "payload_specs": [{"type": "recursive", "regex": "(?s)csrf=(.*?);", "initial": initial, "count": 3}]}


def _seen(lab_):
    return list(getattr(lab_.inn, "requests", []) or [])


def test_n1_recursive_grep_in_the_request_line_is_deny_refused(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "deny"})
    r = lab.api.post("/api/intruder/start", json=_n1_body(lab))
    assert r.status_code == 403, r.text                  # was: 200, three DELETEs on the wire
    assert lab.inn.hits == 0


def test_n1_recursive_grep_in_the_request_line_asks(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "ask"})
    r = lab.api.post("/api/intruder/start", json=_n1_body(lab))
    assert r.status_code == 428, r.text
    assert lab.inn.hits == 0
    what = [a for a in agentpolicy.list_approvals("pending") if "run_intruder" in a["what"]][0]["what"]
    assert "recursive grep" in what and "DELETE /users/30" in what


def test_n1_recursive_grep_inside_the_body_is_judged_by_its_fixed_request_line(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "deny"})
    body = _n1_body(lab, initial="x", at="POST /a HTTP/1.1\nHost: 127.0.0.1\nContent-Length: 1\n\n§x§")
    r = lab.api.post("/api/intruder/start", json=body)
    assert r.status_code == 200, r.text
    _wait_job(lab.api, f"/api/intruder/status/{r.json()['job_id']}")


def test_n1_send_time_check_refuses_an_unsafe_method_the_plan_did_not_show(lab, monkeypatch):
    """Even if policy and wire drift apart, an agent job without the category never sends DELETE."""
    real = agentpolicy._plan_intruder

    def blind(m):                                   # a plan that missed it (the round-3 bug)
        cost, facts, summ = real(m)
        return cost, [dict(f, unsafe=False) for f in facts], summ
    monkeypatch.setattr(agentpolicy.describing, "_plan_intruder", blind)
    monkeypatch.setattr(agentpolicy, "_plan_intruder", blind)            # the attack itself asks again, by this name
    _set_policy(lab.api, approval={"unsafe_methods": "deny"})
    r = lab.api.post("/api/intruder/start", json=_n1_body(lab))
    assert r.status_code == 200, r.text
    j = _wait_job(lab.api, f"/api/intruder/status/{r.json()['job_id']}")
    assert lab.inn.hits == 0
    assert j["results"] and all(x["error"] and "state-changing" in x["error"] for x in j["results"]), j


# ===== N4: every value of a method-override header, on both paths ====================================
def test_n4_override_helper_checks_every_value_and_every_header():
    f = agentpolicy.override_unsafe
    assert f([("X-HTTP-Method-Override", "GET, DELETE")])
    assert f([("X-HTTP-Method-Override", "GET"), ("x-http-method-override", "DELETE")])
    assert f([("X-Method-Override", "put")])
    assert f([("X-HTTP-Method-Override", "GET"), ("Accept", "*/*")]) is None


def test_n4_proxy_listener_refuses_a_comma_list(agent_listener):
    from test_agent_policy_r2 import _addon_request
    f = _addon_request("POST", True, "deny", {"X-HTTP-Method-Override": "GET, DELETE"})
    assert f.response is not None and f.response.status_code == 403


def test_n4_engine_path_refuses_the_override_header_under_deny(lab):
    _set_policy(lab.api, approval={"unsafe_methods": "deny"})
    r = lab.api.post("/api/repeater/send", json={
        "method": "POST", "url": f"http://127.0.0.1:{lab.inn.port}/x",
        "headers": [["X-HTTP-Method-Override", "DELETE"]], "body": ""})
    assert r.status_code == 403, r.text
    assert lab.inn.hits == 0


# ===== N3: a verbatim call is charged every request line in it =======================================
def test_n3_verbatim_text_is_charged_per_request_line(lab):
    _set_policy(lab.api, budget={"max_requests": 5})
    text = "GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n" + "GET /b HTTP/1.1\r\nHost: x\r\n\r\n" * 30
    d = agentpolicy.describe("send_request", "POST", "/api/repeater/send", "", __import__("json").dumps(
        {"raw": text, "target": f"http://127.0.0.1:{lab.inn.port}", "update_content_length": False}).encode())
    assert d["cost"] == 31, d
    r = lab.api.post("/api/repeater/send", json={
        "raw": text, "target": f"http://127.0.0.1:{lab.inn.port}", "update_content_length": False})
    assert r.status_code == 429, r.text
    assert lab.inn.hits == 0


# ===== N2: the proxy child learns the listen address ==================================================
def test_n2_cli_exports_the_listen_host(monkeypatch):
    from blackwall import cli
    for k in ("BLACKWALL_LISTEN_HOST", "PROXY_PORT", "AGENT_PROXY_PORT", "WEB_PORT", "BLACKWALL_DB"):
        monkeypatch.setenv(k, os.environ.get(k, ""))      # restored at teardown (configure_env writes them)
        if not os.environ[k]:
            monkeypatch.delenv(k)
    args = cli.build_parser().parse_args(["--listen-host", "0.0.0.0", "--db", "/tmp/bw-r3-n2.db"])
    monkeypatch.setenv("BLACKWALL_DB", "/tmp/bw-r3-n2.db")
    cli.configure_env(args)
    assert os.environ["BLACKWALL_LISTEN_HOST"] == "0.0.0.0"


# ===== N6 =============================================================================================
def test_n6_command_in_a_home_dot_directory_warns(tmp_path, capsys):
    from blackwall import cage
    home = tmp_path / "home"
    (home / ".secretdir").mkdir(parents=True)
    exe = home / ".secretdir" / "run.sh"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    cage._tool_paths([str(exe)], [], home)
    assert "dot-directory" in capsys.readouterr().err


def test_n6_a_symlink_in_home_is_bound_under_its_own_path_too(tmp_path):
    from blackwall import cage
    home = tmp_path / "home"
    (home / "tools" / "bin").mkdir(parents=True)
    real = home / "tools" / "bin" / "real.sh"
    real.write_text("#!/bin/sh\n")
    real.chmod(0o755)
    link = home / "link.sh"
    link.symlink_to(real)
    got = cage._tool_paths([str(link)], [], home)
    assert str(link) in got and str(real.parent) in got
