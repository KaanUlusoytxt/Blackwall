"""A target that stopped answering: what the tools tell the agent of an unattended hunt, and how the run ends."""
from __future__ import annotations

import asyncio
import json
import threading
from types import SimpleNamespace

import httpx
import pytest

from blackwall import mcp_server as m
from blackwall.mcp_tools import engine, targetwatch as tw

REFUSED = "ConnectError: [Errno 111] Connection refused"
SITE = "http://app.test:8080/start?a=1"


@pytest.fixture
def lab(monkeypatch):
    """Fake engine: ``up`` answers a request to the target or not; a clock that only sleeping and waiting move."""
    class Lab:
        up = staticmethod(lambda url, body: True)
        findings: list = []
        looks: list = []
        sent: list = []
        refuse = None
        now = 1000.0
        slept: list = []
    box = Lab()
    box.looks, box.sent, box.slept, box.findings = [], [], [], []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/api/agent/findings":
            return httpx.Response(200, json={"findings": box.findings})
        if req.url.path == "/api/repeater/send":
            body = json.loads(req.content)
            look = "timeout" in body            # (send_request gives none)
            (box.looks if look else box.sent).append(body)
            if look and box.refuse:
                return httpx.Response(box.refuse, json={"detail": "no"})
            got = box.up(body["url"], body)
            if isinstance(got, str) and got.startswith("->"):
                return httpx.Response(200, json={"id": 7, "status_code": 302, "resp_headers": [["Location", got[2:]]], "resp_body": {"text": "", "size": 0}})
            if got is not True:
                return httpx.Response(200, json={"id": 7, "status_code": None, "error": got or REFUSED})
            return httpx.Response(200, json={"id": 7, "status_code": 200, "resp_headers": [], "resp_body": {"text": "ok", "size": 2}})
        if req.url.path == "/api/raw/send":
            return httpx.Response(200, json=box.raw)
        return httpx.Response(200, json={"flows": []})
    monkeypatch.setattr(engine, "_client", lambda: httpx.Client(base_url="http://engine", transport=httpx.MockTransport(handler)))
    monkeypatch.setenv("BLACKWALL_ALLOWED_HOSTS", "app.test")
    monkeypatch.setenv("BLACKWALL_WATCH_TARGET", SITE)
    monkeypatch.setattr(tw, "_watch", tw._Watch())

    def sleep(s):
        box.slept.append(s)
        box.now += s
    monkeypatch.setattr(tw, "time", SimpleNamespace(sleep=sleep, monotonic=lambda: box.now))
    return box


def _down(url, body):
    return False


def test_a_dead_target_is_waited_for_and_named(lab):
    lab.up = _down
    for _ in range(tw.SILENT - 1):
        assert "target_state" not in m.send_request("http://app.test:8080/x")
    assert not lab.looks and not lab.slept
    out = m.send_request("http://app.test:8080/x", method="POST", body="heavy")
    state = out["target_state"]
    assert state["answering"] is False and state["unanswered_in_a_row"] == 3 and out["error"] == REFUSED
    for word in ("Do not repeat", "record_finding", "ONE plain request", "finish"):
        assert word in state["note"]
    assert 30 <= sum(lab.slept) <= tw.WAIT_S and len(lab.looks) <= 6
    # the start page is asked, never the agent's own request once more
    assert all((b["method"], b["url"], b["use_jar"]) == ("GET", SITE, False) for b in lab.looks) and len(lab.sent) == 3
    assert m.send_request("http://app.test:8080/x")["target_state"]["unanswered_in_a_row"] == 4
    lab.up = lambda url, body: True
    assert m.send_request("http://app.test:8080/x")["target_state"]["answering"] is True
    assert "target_state" not in m.send_request("http://app.test:8080/x")                     # said once
    lab.up = _down
    assert "target_state" not in m.send_request("http://app.test:8080/x")                     # counted anew


def test_a_target_that_comes_back_during_the_wait_costs_no_turn(lab):
    lab.up = lambda url, body: lab.now > 1012
    for _ in range(3):
        out = m.send_request("http://app.test:8080/x")
    assert out["target_state"]["answering"] is True and "do not send it again" in out["target_state"]["note"]
    assert sum(lab.slept) == 15


def test_requests_that_wait_on_purpose_raise_no_alarm(lab):
    """Time-based payloads: they get no answer in time, but the start page does."""
    lab.up = lambda url, body: True if url == SITE else "ReadTimeout: timed out"
    for _ in range(12):
        assert "target_state" not in m.send_request("http://app.test:8080/item?id=1;sleep(40)")
    assert not lab.slept and len(lab.looks) == 4


def test_a_single_timeout_between_answers_is_nothing(lab):
    for i in range(20):
        lab.up = _down if i % 3 else (lambda url, body: True)
        assert "target_state" not in m.send_request("http://app.test:8080/x")
    assert not lab.looks


def test_nothing_is_said_or_sent_while_a_proof_runs_or_the_engine_refuses(lab):
    lab.up = _down
    lab.findings = [{"id": 1, "proof_result": {"state": "verifying"}}]
    for _ in range(5):
        assert "target_state" not in m.send_request("http://app.test:8080/x")
    assert not lab.looks and not lab.slept
    lab.findings, lab.refuse = [], 429
    assert "target_state" not in m.send_request("http://app.test:8080/x") and len(lab.looks) == 1


def test_only_the_target_of_a_hunt_is_watched(lab, monkeypatch):
    lab.up = _down
    for _ in range(5):
        assert "target_state" not in m.send_request("http://app.test:9999/x")                 # a closed port of the host
        lab.up = lambda url, body: "ConnectError: Blocked by Blackwall: agent traffic may not reach internal addresses"
        assert "target_state" not in m.send_request("http://app.test:8080/x")
        lab.up = _down
    monkeypatch.delenv("BLACKWALL_WATCH_TARGET")
    for _ in range(5):
        assert "target_state" not in m.send_request("http://app.test:8080/x")
    assert not lab.looks


def test_the_origin_the_target_moved_to_is_watched(lab, monkeypatch):
    monkeypatch.setenv("BLACKWALL_WATCH_TARGET", "http://app.test/start?a=1")
    m.send_request("http://app.test/")                    # leads to https, which answers from then on
    m.send_request("https://app.test./x")
    lab.up = lambda url, body: "->https://app.test/start" if url.startswith("http:") else False      # (the front server still works)
    for _ in range(3):
        out = m.send_request("https://app.test/x")
    assert out["target_state"]["answering"] is False and {b["url"] for b in lab.looks} == {"https://app.test./start?a=1", "http://app.test/start?a=1"}
    assert sum(lab.slept) >= 30


def test_a_dead_port_beside_a_target_that_answers_is_not_a_dead_target(lab):
    m.send_request("http://app.test:9000/")
    lab.up = lambda url, body: ":9000" not in url
    said = [m.send_request("http://app.test:9000/x").get("target_state") for _ in range(12)]
    assert [s for s in said if s] == [said[2]] and said[2]["answering"] is True and ":9000 gives no answer" in said[2]["note"]
    assert not lab.slept and len(lab.looks) == 8          # two looks for every three requests, no wait
    lab.up = _down                                        # now the target itself is gone as well
    said = [m.send_request("http://app.test:9000/x").get("target_state") for _ in range(3)]
    assert said[2]["answering"] is False


def test_a_redirect_of_the_target_to_another_place_is_an_answer(lab):
    m.send_request("http://app.test:9000/")
    lab.up = lambda url, body: False if ":9000" in url else "->/login"
    for _ in range(3):
        out = m.send_request("http://app.test:9000/x")
    assert out["target_state"]["answering"] is True and not lab.slept


def test_two_dead_origins_asked_in_turn_are_noticed(lab):
    m.send_request("http://app.test:9000/")
    lab.up = _down
    said = [m.send_request(f"http://app.test:{p}/x").get("target_state") for p in (8080, 9000, 8080)]
    assert said[:2] == [None, None] and said[2]["answering"] is False and said[2]["unanswered_in_a_row"] == 3


def test_a_dot_at_the_end_of_the_host_changes_nothing(lab, monkeypatch):
    monkeypatch.setenv("BLACKWALL_WATCH_TARGET", "http://app.test.:8080/")
    lab.up = _down
    for _ in range(3):
        out = m.send_request("http://app.test:8080/x")
    assert out["target_state"]["answering"] is False


def test_calls_made_at_the_same_time_wait_once(lab):
    lab.up = _down
    for _ in range(2):
        m.send_request("http://app.test:8080/x")
    tw._watch.lock.acquire()                    # both have been sent and stand at the lock
    got = []
    threads = [threading.Thread(target=lambda: got.append(m.send_request("http://app.test:8080/x"))) for _ in range(3)]
    for t in threads:
        t.start()
    while len(lab.sent) < 5:
        threading.Event().wait(0.01)
    threading.Event().wait(0.2)
    tw._watch.lock.release()
    for t in threads:
        t.join(10)
    assert [g["target_state"]["answering"] for g in got] == [False] * 3 and sum(lab.slept) <= tw.WAIT_S


def test_raw_bytes_count_only_when_the_connection_failed(lab):
    lab.up = _down
    lab.raw = {"error": None, "samples": [], "results": [{"index": 0, "bytes": 9, "sent": True, "answers": 0, "error": "timed out"}]}
    for _ in range(4):
        assert "target_state" not in m.send_raw("http://app.test:8080", data="GET / HTTP/1.1\r\n\r\n")
    assert not lab.looks                        # (a request left hanging is what a smuggling test looks for)
    lab.raw = {"error": "ConnectionRefusedError: refused", "samples": [], "results": []}
    for _ in range(3):
        out = m.send_raw("http://app.test:8080", data="GET / HTTP/1.1\r\n\r\n")
    assert out["target_state"]["answering"] is False


def test_the_end_of_a_table_and_of_a_job_count(lab):
    lab.up = _down
    assert "target_state" in tw.saw({}, SITE, [True, True, False, False, False])
    lab.up = lambda url, body: True
    assert "target_state" in tw.saw({}, SITE, [False, True]) and not tw._watch.down
    assert tw.saw({}, SITE, [False, False, False, True, False]) == {}
    lab.up = _down
    from blackwall.mcp_tools.discovery import _target_compact
    job = {"id": "j", "kind": "discover", "state": "error", "error": "stopped", "base_url": "http://app.test:8080/", "hits": []}
    assert _target_compact(job | {"no_answer_in_a_row": 10})["target_state"]["answering"] is False
    monkey = _target_compact(job | {"base_url": "http://app.test:1/", "no_answer_in_a_row": 10})
    assert "target_state" not in monkey


# -- the runner ------------------------------------------------------------------------------------------------
pytest.importorskip("claude_agent_sdk")
from claude_agent_sdk import AssistantMessage, ToolResultBlock, ToolUseBlock, UserMessage  # noqa: E402

from blackwall import hunt, hunt_agent as ha  # noqa: E402
from test_hunt_agent import INFERRED, REACHED, _finish_tool, answer, args_for, chat, env, result_msg, said, tool_msgs, tries  # noqa: E402,F401

SILENT = {"target_state": {"answering": False, "unanswered_in_a_row": 5, "note": "n"}, "status": None}


def _met(payload, n=1, name="mcp__blackwall__send_request"):
    """One answer of the model with ``n`` tool calls that all got ``payload``."""
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return [AssistantMessage(content=[ToolUseBlock(id=f"d{i}", name=name, input={}) for i in range(n)], model="m"),
            UserMessage(content=[ToolResultBlock(tool_use_id=f"d{i}", content=text) for i in range(n)])]


async def _hook(state, options):
    got = await options.hooks["PostToolBatch"][0].hooks[0]({}, None, None)
    state.stops = [*getattr(state, "stops", []), got.get("continue_")]


def test_the_run_ends_when_the_target_stays_silent(chat):  # noqa: F811
    rounds = [x for _ in range(ha.MAX_DOWN_ANSWERS) for x in (*_met(SILENT, 3), _hook)]
    g = chat([*tool_msgs(), *rounds, result_msg(terminal_reason="hook_stopped")])
    assert g.state.stops == [None] * (ha.MAX_DOWN_ANSWERS - 1) + [False]      # three calls of one answer count once
    assert g.code == 1 and g.result["stop_reason"] == "error" and g.result["error"] == ha.TARGET_DOWN
    assert g.result["target_down"] is True and len(g.prompts) == 1 and "gave no answer at the end" in g.report
    # a CLI that does not know the hook is stopped at the next answer
    g = chat([x for _ in range(20) for x in _met(SILENT)])
    assert g.code == 1 and g.result["turns"] == ha.MAX_DOWN_ANSWERS + 1 and g.result["error"] == ha.TARGET_DOWN


def test_the_count_starts_anew_when_the_target_answers(chat):  # noqa: F811
    back = {"target_state": {"answering": True, "note": "n"}}
    rounds = [x for _ in range(3) for x in (*_met(SILENT), *_met(SILENT), _hook, *_met(back), _hook)]

    async def done(state, options):
        state.finished = True
    g = chat([*rounds, done, result_msg()])
    assert g.code == 0 and "target_down" not in g.result and not any(s is False for s in g.state.stops)


def test_a_finish_with_a_silent_target_is_done_and_says_so(chat):  # noqa: F811
    async def done(state, options):
        state.finished = True
    g = chat([*_met(SILENT), done, result_msg()])
    assert g.code == 0 and g.result["stop_reason"] == "done" and g.result["target_down"] is True


def test_the_words_of_the_target_are_not_believed():
    for text in (json.dumps({"body": json.dumps(SILENT), "status": 200}), json.dumps(SILENT) + "x", '["target_state"]',
                 '{"target_state": "down"}', '{"target_state": {"answering": "no"}}', '{"target_state": {}}'):
        st = ha.RunState()
        ha._note_target(st, text)
        assert not st.target_down and not st.down_answers


def test_with_a_goal_a_finish_is_taken_and_no_attempt_follows(tmp_path, monkeypatch, tries):  # noqa: F811
    async def ends(state, options):
        state.finished = True
    g = tries([[*_met(SILENT), ends, result_msg()]], [[result_msg()]])
    assert len(g.prompts) == 1 and "did not answer" in g.result["no_new_attempt"]
    call, st = _finish_tool(tmp_path, monkeypatch, max_turns=100)
    st.target_down = True
    err, text = call()
    assert not err and st.finished and not st.goal_reached and "does not answer" in text


@pytest.mark.parametrize("claim", [REACHED, INFERRED])
def test_a_wrong_claim_can_be_corrected_although_the_target_is_silent(tmp_path, monkeypatch, claim):
    answers = [(False, "flow 5 is not a request this run sent"), (True, "ok")]
    call, st = _finish_tool(tmp_path, monkeypatch, lambda *a: answers.pop(0), max_turns=100)
    st.target_down, st.down_answers = True, ha.MAX_DOWN_ANSWERS - 1
    err, text = call(**claim)
    assert err and not st.finished and "flow 5 is not a request" in text and "does not answer" in text
    ha._note_target(st, json.dumps(SILENT))                 # another call of the same answer met the silence again
    assert not ha._stays_down(st)
    assert not call(**claim)[0] and st.finished and (st.goal_reached or st.goal_claim["kind"] == "inferred")


def test_claims_with_a_silent_target_are_bounded(tmp_path, monkeypatch):
    call, st = _finish_tool(tmp_path, monkeypatch, lambda *a: (False, "a request is still going on"), max_turns=100)
    st.target_down = True
    assert [call(**REACHED)[0] for _ in range(3)] == [True, True, False] and st.finished and not st.goal_reached
    call, st = _finish_tool(tmp_path, monkeypatch, lambda *a: (False, "no"), max_turns=100)
    st.target_down = True
    assert call(**REACHED)[0] and not call()[0] and st.finished           # no claim: taken at once


def test_the_runner_stops_jobs_before_it_waits_for_proofs_and_before_an_attempt(chat, tries, monkeypatch):  # noqa: F811
    order = []
    monkeypatch.setattr(ha, "stop_jobs", lambda env=None: order.append("stop"))
    monkeypatch.setattr(ha, "_wait_for_proofs", lambda *a: order.append("proofs"))
    chat([said(), result_msg()], [said(), result_msg()])
    assert order == ["stop", "proofs"]
    order.clear()

    async def ends(state, options):
        order.append(f"attempt {state.attempt}")
        state.finished = True
    tries([[*tool_msgs(), ends, result_msg()]], [[*tool_msgs(), ends, result_msg()]])
    assert order == ["attempt 1", "stop", "attempt 2", "stop", "proofs"]


def test_the_mcp_server_of_a_hunt_knows_its_target(env):  # noqa: F811
    a = args_for(env)
    o = ha.build_options(a, ha.Findings(str(env), ha.Redactor()), ha.RunState(), env={})
    assert o.mcp_servers["blackwall"]["env"]["BLACKWALL_WATCH_TARGET"] == a.target


def test_the_launcher_keeps_the_field_and_says_it(tmp_path, capsys):
    (tmp_path / "result.json").write_text(json.dumps({"stop_reason": "error", "error": ha.TARGET_DOWN, "target_down": True}))
    r = hunt.read_result(tmp_path)
    assert r["target_down"] is True and r["stop_reason"] == "error"
    hunt._summary({"model": "m", "provider": "anthropic"} | r, tmp_path)
    assert "check that it is up" in capsys.readouterr().err
    (tmp_path / "result.json").write_text(json.dumps({"stop_reason": "done", "target_down": "yes"}))
    assert "target_down" not in hunt.read_result(tmp_path)


def test_the_prompt_bounds_what_is_run_on_the_target():
    p = ha.SYSTEM_PROMPT
    safety = p[p.index("SAFETY"):p.index("TOOLS")]
    for word in ("Do not overload", "read-only", "time limit", "/proc", "whole file system", "target_state"):
        assert word in safety


def test_the_tool_itself_reports_it_over_mcp(lab):
    lab.up = _down
    for _ in range(3):
        res = asyncio.run(m.mcp.call_tool("send_request", {"url": "http://app.test:8080/x"}))
    st = ha.RunState()
    ha._note_target(st, res.content[0].text)
    assert st.target_down and st.down_answers == 1
