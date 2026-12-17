"""blackwall.hunt_agent: driven by fake SDK message streams (no network, no model)."""
import asyncio
import json
import os
import signal
import time
from types import SimpleNamespace

import pytest

pytest.importorskip("claude_agent_sdk")
from claude_agent_sdk import (AssistantMessage, ResultMessage, TextBlock, ToolResultBlock,  # noqa: E402
                              ToolUseBlock, UserMessage)

from blackwall import hunt_agent as ha  # noqa: E402

REAL_FETCH = ha.fetch_engine_findings
KEY = "sk-ant-api03-SECRETKEYVALUE1234567890"
TOKEN = "engine-token-abcdef123456"


@pytest.fixture
def env(tmp_path, monkeypatch):
    tf = tmp_path / "tok"
    tf.write_text(TOKEN)
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setenv("BLACKWALL_TOKEN_FILE", str(tf))
    monkeypatch.setattr(ha, "fetch_engine_findings", lambda env=None: [])     # never reach a real engine
    return tmp_path


def args_for(tmp_path, target="https://app.example.com/", max_turns=5):
    return SimpleNamespace(target=target, model="m", max_turns=max_turns, out=str(tmp_path / "out"))


def result_msg(**kw):
    d = dict(subtype="success", duration_ms=1, duration_api_ms=1, is_error=False, num_turns=3,
             session_id="s", total_cost_usd=0.12, usage={"input_tokens": 10, "output_tokens": 5})
    d.update(kw)
    return ResultMessage(**d)


def stream(*msgs, before=None):
    async def q(*, prompt, options):
        if before:
            await before(options)
        for m in msgs:
            yield m
    return q


def load(a, name):
    return json.load(open(os.path.join(a.out, name)))


def test_done_path(env):
    a = args_for(env)
    captured = {}
    orig = ha.build_hunt_tools

    def spy(findings, state):
        captured["state"] = state
        return orig(findings, state)

    async def q(*, prompt, options):
        captured["state"].finished = True      # what the finish tool does
        captured["state"].summary = "covered login and search"
        yield AssistantMessage(content=[TextBlock("hi")], model="m")
        yield result_msg()

    ha.build_hunt_tools = spy
    try:
        code = ha.run(a, query_fn=q)
    finally:
        ha.build_hunt_tools = orig
    assert code == 0
    r = load(a, "result.json")
    assert r["stop_reason"] == "done" and r["turns"] == 3 and r["cost_usd"] == 0.12
    assert r["usage"]["output_tokens"] == 5 and r["error"] is None and r["findings"] == 0
    rep = open(os.path.join(a.out, "report.md")).read()
    assert "unverified" in rep and "covered login and search" in rep
    assert load(a, "findings.json") == []
    assert os.path.getsize(os.path.join(a.out, "transcript.jsonl")) > 0


def test_options_enforce_allowlist(env):
    a = args_for(env)
    os.makedirs(a.out)
    st = ha.RunState()
    o = ha.build_options(a, ha.Findings(a.out, a.target, ha.Redactor()), st, env={"BLACKWALL_URL": "http://127.0.0.1:1"})
    assert o.tools == [] and o.setting_sources == [] and o.cwd == a.out
    assert o.allowed_tools == list(ha.ALLOWED_TOOLS) and not any("*" in t or "browser" in t for t in o.allowed_tools)
    for t in ("Bash", "Write", "Edit", "Read", "WebFetch", "WebSearch", "Task"):
        assert t in o.disallowed_tools
    bw = o.mcp_servers["blackwall"]
    assert bw["args"] == ["-m", "blackwall.mcp_server"]
    assert bw["env"]["BLACKWALL_ALLOWED_HOSTS"] == "app.example.com" and bw["env"]["BLACKWALL_URL"]   # M6: one host
    assert bw["env"]["BLACKWALL_AGENT_RUN"] == ha.HUNT_RUN                      # the run the end-of-run fetch asks for
    assert o.max_budget_usd is None or o.max_budget_usd == getattr(a, "max_usd", None)
    assert o.max_turns == 5 and o.hooks and "PreToolUse" in o.hooks


def test_permission_hooks_deny_and_allow():
    async def go():
        deny = await ha._can_use_tool("Bash", {"command": "id"}, None)
        assert deny.behavior == "deny"
        for n in ("WebFetch", "Read", "Write", "Task"):
            assert (await ha._can_use_tool(n, {}, None)).behavior == "deny"
        assert (await ha._can_use_tool("mcp__blackwall__send_request", {}, None)).behavior == "allow"
        assert (await ha._can_use_tool("mcp__hunt__finish", {}, None)).behavior == "allow"
        assert (await ha._guard({"tool_name": "Bash"}, "id", None))["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert await ha._guard({"tool_name": "mcp__blackwall__get_flow"}, "id", None) == {}
        assert (await ha._guard({"tool_name": "mcp__evil__x"}, "id", None))["hookSpecificOutput"]
    asyncio.run(go())


def test_max_turns(env):
    a = args_for(env)
    code = ha.run(a, query_fn=stream(result_msg(subtype="error_max_turns", is_error=True, num_turns=5)))
    assert code == 3 and load(a, "result.json")["stop_reason"] == "max_turns"


def test_budget_refusal(env):
    a = args_for(env)
    msgs = [AssistantMessage(content=[ToolUseBlock(id="1", name="mcp__blackwall__send_request", input={})], model="m"),
            UserMessage(content=[ToolResultBlock(tool_use_id="1", content="Agent budget exceeded: max_requests=50 (used 50, this call needs 1). Raise it.", is_error=True)]),
            result_msg()]
    code = ha.run(a, query_fn=stream(*msgs))
    assert code == 2 and load(a, "result.json")["stop_reason"] == "budget"


def test_sdk_exception(env):
    a = args_for(env)

    async def boom(*, prompt, options):
        raise RuntimeError("cli exploded")
        yield  # pragma: no cover
    code = ha.run(a, query_fn=boom)
    r = load(a, "result.json")
    assert code == 1 and r["stop_reason"] == "error" and "cli exploded" in r["error"]


def test_ended_without_finish_is_error(env):
    a = args_for(env)
    assert ha.run(a, query_fn=stream(result_msg())) == 1


def test_missing_api_key(env, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    a = args_for(env)
    assert ha.run(a, query_fn=stream(result_msg())) == 1
    r = load(a, "result.json")
    assert r["stop_reason"] == "error" and "ANTHROPIC_API_KEY" in r["error"]


def test_interrupted(env):
    a = args_for(env)

    async def q(*, prompt, options):
        yield AssistantMessage(content=[TextBlock("start")], model="m")
        os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.sleep(5)
        yield result_msg()
    assert ha.run(a, query_fn=q) == 4
    assert load(a, "result.json")["stop_reason"] == "interrupted"


def _engine_finding(**kw):
    return {"id": 1, "status": "proven", "title": "IDOR on orders", "vuln_class": "idor",
            "url": "https://app.example.com/orders/2", "flow_ids": [3, 4], "evidence": "GET /orders/2 showed bob's order",
            "confidence": "high", "impact": "read others' orders", "reproduction": "GET /orders/2 as alice",
            "proof": {"kind": "replay_marker", "flow_id": 3, "marker": "bob-order", "control_flow_id": 4},
            "proof_result": {"passed": True, "reason": "marker in both replays, absent in control",
                             "replay_flow_ids": [11, 12, 13]},
            "created_at": "2026-12-17T10:00:00"} | kw


def test_findings_refresh_cleans_and_counts(tmp_path):
    f = ha.Findings(str(tmp_path), "https://app.example.com/", ha.Redactor(["engine-token-123456"]))
    raw = [_engine_finding(),
           _engine_finding(id=2, status="weird", flow_ids=[1, "x", True],
                           evidence="Sent\nCookie: sid=s3cr3tvalue\nand got secret:FLAG{deadbeef}; token engine-token-123456",
                           title="Broken auth: X-UserId header trusted", proof=None,
                           proof_result={"passed": False, "reason": "no proof given", "replay_flow_ids": []})]
    f.refresh(lambda: raw)
    assert f.engine_error is None and (f.count("proven"), f.count("candidate")) == (1, 1)
    saved = json.loads((tmp_path / "findings.json").read_text())
    assert saved[1]["status"] == "candidate" and saved[1]["flow_ids"] == [1]      # unknown status -> candidate
    assert saved[1]["title"] == "Broken auth: X-UserId header trusted"
    assert "FLAG{deadbeef}" in saved[1]["evidence"] and "s3cr3tvalue" not in saved[1]["evidence"]
    assert "engine-token-123456" not in saved[1]["evidence"]
    assert saved[0]["proof"]["kind"] == "replay_marker"


def test_findings_refresh_keeps_items_when_the_engine_is_gone(tmp_path):
    f = ha.Findings(str(tmp_path), "https://app.example.com/", ha.Redactor())
    f.refresh(lambda: [_engine_finding()])

    def boom():
        raise ha.HuntAgentError("engine unreachable at http://x: ConnectError")
    f.refresh(boom)
    assert "unreachable" in f.engine_error and f.count("proven") == 1
    assert len(json.loads((tmp_path / "findings.json").read_text())) == 1


def test_hunt_has_no_in_process_record_finding(tmp_path, monkeypatch):
    import claude_agent_sdk as sdk
    captured = {}
    monkeypatch.setattr(ha, "_import_sdk", lambda: SimpleNamespace(
        tool=sdk.tool, create_sdk_mcp_server=lambda name, tools: captured.update({t.name: t for t in tools})))
    ha.build_hunt_tools(ha.Findings(str(tmp_path), "https://app.example.com/", ha.Redactor()), ha.RunState())
    assert set(captured) == {"finish"}
    assert "mcp__hunt__record_finding" not in ha.ALLOWED_TOOLS
    for t in ("record_finding", "list_findings", "verify_finding"):
        assert f"mcp__blackwall__{t}" in ha.ALLOWED_TOOLS and ha.tool_allowed(f"mcp__blackwall__{t}")


def test_end_of_run_writes_findings_report_and_result_counts(env):
    a = args_for(env)
    fetched = [_engine_finding(id=1, status="candidate", title="Cand one", proof=None,
                               proof_result={"passed": False, "reason": "marker missing in replay 2", "replay_flow_ids": []}),
               _engine_finding(id=2, title="Proven one")]
    code = ha.run(a, query_fn=stream(result_msg()), fetch_fn=lambda: fetched)
    assert code == 1                                  # no finish(): still an error, but the findings are kept
    r = load(a, "result.json")
    assert (r["findings"], r["findings_proven"], r["findings_candidate"]) == (2, 1, 1)
    assert [f["status"] for f in load(a, "findings.json")] == ["candidate", "proven"]
    rep = open(os.path.join(a.out, "report.md")).read()
    assert rep.index("## Proven findings") < rep.index("Proven one") < rep.index("## Candidate findings (unverified)") < rep.index("Cand one")
    assert "Proof: ` replay_marker ` (replay flow ids: ` 11, 12, 13 `)" in rep
    assert "Why not proven: ` marker missing in replay 2 `" in rep and "(unverified)" in rep
    assert "could not be fetched" not in rep


def test_findings_are_fetched_on_interrupt_and_budget_paths(env):
    a = args_for(env)
    got = []

    async def q(*, prompt, options):
        yield AssistantMessage(content=[TextBlock("x")], model="m")
        os.kill(os.getpid(), signal.SIGINT)
        await asyncio.sleep(5)
        yield result_msg()
    assert ha.run(a, query_fn=q, fetch_fn=lambda: got.append(1) or [_engine_finding()]) == 4
    assert got and load(a, "result.json")["findings_proven"] == 1
    a = args_for(env)
    assert ha.run(a, query_fn=stream(*_tool_exchange("Agent budget exceeded: max_duration_s=60 (run x is 70 s old).", True)),
                  fetch_fn=lambda: [_engine_finding()]) == 2
    assert load(a, "result.json")["findings_proven"] == 1


def test_engine_unreachable_writes_what_it_has_and_says_so(env):
    a = args_for(env)

    def gone():
        raise ha.HuntAgentError("engine unreachable at http://127.0.0.1:1: ConnectError")
    assert ha.run(a, query_fn=stream(result_msg()), fetch_fn=gone) == 1
    r = load(a, "result.json")
    assert (r["findings"], r["findings_proven"], r["findings_candidate"]) == (0, 0, 0)
    assert load(a, "findings.json") == []
    rep = open(os.path.join(a.out, "report.md")).read()
    assert "could not be fetched from the engine" in rep and "unreachable" in rep


def test_fetch_engine_findings_uses_url_and_token_file(env):
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    seen = {}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen["path"], seen["token"] = self.path, self.headers.get("X-Blackwall-Token")
            ok = self.path.split("?")[0] == "/api/agent/findings"
            body = json.dumps({"findings": [_engine_finding()]}).encode() if ok else b"{}"
            self.send_response(200 if ok else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        items = REAL_FETCH({"BLACKWALL_URL": url, "BLACKWALL_TOKEN_FILE": str(env / "tok")})
        assert items[0]["title"] == "IDOR on orders"
        assert seen == {"path": f"/api/agent/findings?run={ha.HUNT_RUN}", "token": TOKEN}      # this run's findings only
        with pytest.raises(ha.HuntAgentError, match="404"):
            REAL_FETCH({"BLACKWALL_URL": url + "/nope", "BLACKWALL_TOKEN_FILE": str(env / "tok")})
    finally:
        srv.shutdown()
    with pytest.raises(ha.HuntAgentError, match="unreachable"):
        REAL_FETCH({"BLACKWALL_URL": "http://127.0.0.1:1", "BLACKWALL_TOKEN_FILE": str(env / "tok")})


def test_prompt_has_proof_and_chaining_and_finish_check():
    p = ha.SYSTEM_PROMPT
    assert "PROOF" in p and all(k in p for k in ("replay_marker", "oast", "timing", "differential", "verify_finding"))
    assert "Chain what you learn" in p and "leaked user id" in p
    assert "Is every candidate proven" in ha.FINISH_CHECK


def test_prompt_has_the_state_change_and_second_user_rules_and_finish_check_agrees():
    p = ha.SYSTEM_PROMPT
    assert "state_change" in p and "mass assignment" in p and "differs only in the exploit parameter" in p
    assert "SECOND LOGGED-IN user" in p and "logged-out" in p and "say so in the finding" in p
    assert "SECOND logged-in user" in ha.FINISH_CHECK and "state_change" in ha.FINISH_CHECK
    # take-over only on an object of the agent's own test account; reads must be 2xx; the "second account" wording
    assert "YOU created with your own second test account" in p and "never on a real other user's data" in p
    assert "own test account" in ha.FINISH_CHECK
    assert "answer 2xx before AND after" in p and "whose CONTENT changes" in p
    assert "use test or default credentials the target documents" in p and "create or\n  take" not in p
    assert "no changing or deleting other users' data" in p


def test_report_line_shows_what_differs_and_whether_the_order_was_checked():
    f = {"proof": {"kind": "state_change"}, "proof_result": {"replay_flow_ids": [1], "diff": "parameter x: 'a' vs 'b'",
                                                              "order_checked": False}}
    line = ha._proof_line(f)
    assert "differs:" in line and "parameter x" in line and "order not checked" in line


def test_transcript_redaction(env):
    a = args_for(env)
    msgs = [AssistantMessage(content=[
                ToolUseBlock(id="1", name="mcp__blackwall__send_request",
                             input={"url": "https://app.example.com/", "headers": {"Cookie": "session=SUPERSECRETCOOKIE",
                                                                                   "X-Blackwall-Token": TOKEN}})], model="m"),
            UserMessage(content=[ToolResultBlock(tool_use_id="1", is_error=False,
                                                 content=f"HTTP/1.1 200\nSet-Cookie: sid=LEAKYSESSION\nAuthorization: Bearer BEARERVALUE123\nkey {KEY} tok {TOKEN}")]),
            result_msg()]
    ha.run(a, query_fn=stream(*msgs))
    raw = open(os.path.join(a.out, "transcript.jsonl")).read()
    for leak in ("SUPERSECRETCOOKIE", "LEAKYSESSION", "BEARERVALUE123", KEY, TOKEN, "SECRETKEYVALUE"):
        assert leak not in raw, leak
    assert "send_request" in raw and "[redacted]" in raw


# ===== review fixes =========================================================================================
def _err_after(*msgs, exc=None):
    """What SDK 0.2.198 does after an error ResultMessage: yield it, then raise from the iterator."""
    async def q(*, prompt, options):
        for m in msgs:
            yield m
        raise exc or RuntimeError("Command failed with exit code 1")
    return q


def test_M1_max_turns_result_followed_by_the_sdk_exception_is_max_turns(env):
    a = args_for(env)
    q = _err_after(result_msg(subtype="error_max_turns", is_error=True, num_turns=5))
    assert ha.run(a, query_fn=q) == 3
    r = load(a, "result.json")
    assert r["stop_reason"] == "max_turns" and r["error"] is None and r["turns"] == 5


def test_M1_spend_cap_result_followed_by_exception_is_budget(env):
    a = args_for(env)
    assert ha.run(a, query_fn=_err_after(result_msg(subtype="error_max_budget_usd", is_error=True))) == 2


def test_M1_a_real_error_result_still_errors(env):
    a = args_for(env)
    q = _err_after(result_msg(subtype="error_during_execution", is_error=True, errors=["boom"]))
    assert ha.run(a, query_fn=q) == 1 and "boom" in load(a, "result.json")["error"]


def _tool_exchange(text, is_error, tool="mcp__blackwall__send_request"):
    return [AssistantMessage(content=[ToolUseBlock(id="1", name=tool, input={})], model="m"),
            UserMessage(content=[ToolResultBlock(tool_use_id="1", content=text, is_error=is_error)]), result_msg()]


def test_L1_only_the_engines_budget_refusal_counts(env):
    for text, err, tool in (("HTTP 429 Too Many Requests", True, "mcp__blackwall__send_request"),
                            ("429 max_concurrent_jobs", True, "mcp__blackwall__run_intruder"),
                            ("Agent budget exceeded: max_requests=1", False, "mcp__blackwall__send_request"),   # target body
                            ("Agent budget exceeded: max_requests=1", True, "mcp__hunt__finish"),
                            ("Agent budget exceeded: max_concurrent_jobs=2 jobs", True, "mcp__blackwall__run_intruder")):
        a = args_for(env)
        assert ha.run(a, query_fn=stream(*_tool_exchange(text, err, tool))) == 1, text      # not budget
    a = args_for(env)
    assert ha.run(a, query_fn=stream(*_tool_exchange(
        "Agent budget exceeded: max_duration_s=60 (run x is 70 s old).", True))) == 2
    a = args_for(env)
    r = result_msg(is_error=True, subtype="error_during_execution", api_error_status=429)
    assert ha.run(a, query_fn=stream(r)) == 1                                  # the model API's 429 is an error


def test_L3_wall_clock_timeout_stops_the_run_as_budget(env):
    a = args_for(env)
    a.max_minutes = 0.02                                                       # 1.2 s

    async def q(*, prompt, options):
        yield AssistantMessage(content=[TextBlock("x")], model="m")
        await asyncio.sleep(30)
        yield result_msg()
    t0 = time.monotonic()
    assert ha.run(a, query_fn=q) == 2 and time.monotonic() - t0 < 10
    assert load(a, "result.json")["stop_reason"] == "budget"


def test_L3_max_usd_is_passed_to_the_sdk(env):
    a = args_for(env)
    a.max_usd = 2.5
    os.makedirs(a.out)
    o = ha.build_options(a, ha.Findings(a.out, a.target, ha.Redactor()), ha.RunState(), env={})
    assert o.max_budget_usd == 2.5


def test_subscription_mode_needs_no_api_key_and_scrubs_login_tokens(env, monkeypatch, tmp_path):
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / ".credentials.json").write_text(json.dumps(
        {"claudeAiOauth": {"accessToken": "ACCESSVALUEnotshaped12345", "refreshToken": "REFRESHVALUEnotshaped678"}}))
    monkeypatch.setenv("HOME", str(home))
    a = args_for(env)
    a.auth = "subscription"
    msgs = [UserMessage(content=[ToolResultBlock(tool_use_id="1", is_error=False,
            content='{"accessToken": "sk-ant-oat01-ABCDEFGHIJKL", "refreshToken": "sk-ant-ort01-MNOPQRSTUV", "x": "ACCESSVALUEnotshaped12345 REFRESHVALUEnotshaped678"}')]),
            result_msg()]
    ha.run(a, query_fn=stream(*msgs))
    raw = open(os.path.join(a.out, "transcript.jsonl")).read()
    r = load(a, "result.json")
    assert "ANTHROPIC_API_KEY" not in (r["error"] or "")
    for leak in ("sk-ant-oat01", "sk-ant-ort01", "ABCDEFGHIJKL", "MNOPQRSTUV", "ACCESSVALUEnotshaped", "REFRESHVALUEnotshaped"):
        assert leak not in raw, leak
    monkeypatch.setenv("HOME", str(tmp_path))
    a2 = args_for(env)                                                           # api-key mode still needs the key
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert ha.run(a2, query_fn=stream(result_msg())) == 1 and "ANTHROPIC_API_KEY" in load(a2, "result.json")["error"]


# ----- M5 redaction -----------------------------------------------------------------------------------------
R = ha.Redactor()


def test_M5_escaped_header_lines_in_json_text():
    s = json.dumps({"request": "GET / HTTP/1.1\nHost: app\nCookie: sid=LEAK1; a=b\nAccept: */*",
                    "response": "HTTP/1.1 200\nSet-Cookie: sid=LEAK2; Path=/\nLocation: /keep-me\nX-Y: z"})
    out = R.text(s)
    assert "LEAK1" not in out and "LEAK2" not in out
    assert "Accept: */*" in out and "Location: /keep-me" in out and "X-Y: z" in out   # no over-eating
    assert "Host: app" in out


def test_M5_escaped_header_lines_in_a_non_json_string():
    s = 'prefix HTTP/1.1 200\\nSet-Cookie: sid=LEAK2; Path=/\\nLocation: /keep-me " tail'
    out = R.text(s)
    assert "LEAK2" not in out and "Location: /keep-me" in out and 'tail' in out
    out = R.text("a\nCookie: sid=LEAK3\nSet-Cookie: s=LEAK4\nKeep: 1")
    assert "LEAK3" not in out and "LEAK4" not in out and "Keep: 1" in out


def test_M5_header_pair_lists_and_name_value_objects():
    out = R.obj({"headers": [["Cookie", "sid=LEAK5"], ["Accept", "x"]], "h2": [{"name": "Authorization", "value": "LEAK6"}]})
    assert "LEAK5" not in json.dumps(out) and "LEAK6" not in json.dumps(out) and "Accept" in json.dumps(out)
    out = R.text('{"headers": [["Cookie", "sid=LEAK5"], ["Accept", "x"]]}')
    assert "LEAK5" not in out and "Accept" in out


def test_M5_token_fields_passwords_and_jwts():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    body = json.dumps({"access_token": "LEAK7", "refresh_token": "LEAK8", "password": "LEAK9", "secret": "LEAKA",
                       "id_token": jwt, "note": f"see {jwt} here", "ok": "visible"})
    out = R.text(body)
    for leak in ("LEAK7", "LEAK8", "LEAK9", "LEAKA", jwt, "SflKxwRJ"):
        assert leak not in out, leak
    assert "visible" in out
    out = R.text(f'HTTP/1.1 200\n\nbody {{"password":"LEAKB","access_token":"LEAKC"}} Bearer {jwt} eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig')
    assert "LEAKB" not in out and "LEAKC" not in out and "eyJzdWIi" not in out
    out = R.text('prefix {\\"password\\": \\"LEAKD\\", \\"k\\": 1}')                      # JSON-escaped quotes
    assert "LEAKD" not in out


def test_M5_set_cookie_value_stops_at_the_line_end():
    out = R.text("HTTP/1.1 200\nSet-Cookie: a=1; HttpOnly\nContent-Type: text/html\n\n<html>evidence</html>")
    assert "a=1" not in out and "Content-Type: text/html" in out and "evidence" in out


# -- second review round (M-2, L-3, L-4, L-5) -------------------------------------------------------
def _mcp_tool_names() -> set[str]:
    import ast
    from blackwall import paths
    tree = ast.parse((paths.PACKAGE_DIR / "mcp_server.py").read_text())
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.FunctionDef) and any(
                isinstance(d, ast.Call) and getattr(d.func, "attr", "") == "tool" for d in n.decorator_list):
            out.add(n.name)
    return out


def test_M2_allow_list_is_explicit_and_has_no_browser_tool():
    assert not any("*" in t for t in ha.ALLOWED_TOOLS)
    assert not any("browser" in t for t in ha.ALLOWED_TOOLS)
    assert "mcp__blackwall__send_request" in ha.ALLOWED_TOOLS and "mcp__hunt__finish" in ha.ALLOWED_TOOLS
    # every tool of the MCP server is decided on purpose: kept or dropped, never forgotten
    tools = _mcp_tool_names()
    assert tools == set(ha.HUNT_BLACKWALL_TOOLS) | set(ha.HUNT_DROPPED_BLACKWALL_TOOLS)
    assert not set(ha.HUNT_BLACKWALL_TOOLS) & set(ha.HUNT_DROPPED_BLACKWALL_TOOLS)
    assert ha.tool_allowed("mcp__blackwall__send_request") and not ha.tool_allowed("mcp__blackwall__browser_eval")
    assert not ha.tool_allowed("mcp__blackwall__brand_new_tool")


def test_M2_browser_tools_are_denied_by_hook_and_permission_callback():
    async def go():
        for t in ("browser_eval", "browser_click", "browser_open", "browser_nav", "probe_hosts", "find_subdomains"):
            name = f"mcp__blackwall__{t}"
            assert (await ha._guard({"tool_name": name}, "id", None))["hookSpecificOutput"]["permissionDecision"] == "deny"
            assert (await ha._can_use_tool(name, {}, None)).behavior == "deny"
    asyncio.run(go())


def test_L3_generic_secret_headers_and_query_params():
    out = R.text("GET /a?PHPSESSID=LEAKQ1&x=1&sid=LEAKQ2&code=LEAKQ3&page=2 HTTP/1.1\n"
                 "X-Session-Token: LEAKH1\nApi-Key: LEAKH2\nX-My-Auth: LEAKH3\nAccept: text/html\n")
    for leak in ("LEAKQ1", "LEAKQ2", "LEAKQ3", "LEAKH1", "LEAKH2", "LEAKH3"):
        assert leak not in out, leak
    assert "x=1" in out and "page=2" in out and "Accept: text/html" in out
    assert "Monkey: banana" in R.text("Monkey: banana") and "author: me" in R.text("author: me")


def test_L3_case_insensitive_name_value_objects_and_generic_keys():
    out = json.dumps(R.obj({"cookies": [{"Name": "Cookie", "Value": "LEAKN1"}, {"NAME": "x-session-token", "VALUE": "LEAKN2"},
                                        {"name": "theme", "value": "dark"}],
                            "sessionKey": "LEAKN3", "X-Api-Key": "LEAKN4"}))
    for leak in ("LEAKN1", "LEAKN2", "LEAKN3", "LEAKN4"):
        assert leak not in out, leak
    assert "dark" in out


def test_L3_double_escaped_values():
    out = R.text('{"log": "{\\"access_token\\": \\"ab\\\\\\\\/LEAKE1\\", \\"ok\\": 1}"}')
    assert "LEAKE1" not in out and '\\"ok\\": 1' in out
    out = R.text('prefix \\"access_token\\": \\"ab\\\\\\\\/LEAKE2\\" tail')
    assert "LEAKE2" not in out and "tail" in out


def test_L3_keeps_flags_and_alg_none_jwts_as_evidence():
    none_jwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiYWRtaW4ifQ."
    out = R.text(json.dumps({"secret": "FLAG{abc123}", "password": "LEAKF1", "note": f"token {none_jwt} accepted"}))
    assert "FLAG{abc123}" in out and none_jwt in out and "LEAKF1" not in out
    assert R.obj({"secret": "FLAG{abc123}"}) == {"secret": "FLAG{abc123}"}
    signed = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    assert "SflKxwRJ" not in R.text(signed) and "eyJzdWIi" not in R.text(signed)


def test_L4_a_second_sigint_while_writing_the_result_is_ignored(env, monkeypatch):
    a = args_for(env)
    real = ha._report
    hits = []

    def report_with_signals(*x, **kw):
        os.kill(os.getpid(), signal.SIGINT)
        os.kill(os.getpid(), signal.SIGTERM)
        hits.append(1)
        return real(*x, **kw)
    monkeypatch.setattr(ha, "_report", report_with_signals)
    before = (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM))
    rc = ha.run(a, stream(result_msg()))
    assert hits and rc in ha.EXIT_CODES.values()
    assert os.path.exists(os.path.join(a.out, "result.json")) and os.path.exists(os.path.join(a.out, "report.md"))
    assert (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)) == before     # handlers restored


def test_L5_subscription_is_hidden_and_needs_the_dev_switch(monkeypatch, capsys):
    monkeypatch.delenv(ha.DEV_SUBSCRIPTION_ENV, raising=False)
    for argv in (["--auth", "subscription"], ["--auth", "zz"]):
        with pytest.raises(SystemExit):
            ha.parse_args(["--target", "https://a.example/", "--out", "/x", *argv])
        assert "subscription" not in capsys.readouterr().err
    with pytest.raises(SystemExit):
        ha.parse_args(["--help"])
    assert "subscription" not in capsys.readouterr().out
    monkeypatch.setenv(ha.DEV_SUBSCRIPTION_ENV, "1")
    assert ha.parse_args(["--target", "https://a.example/", "--out", "/x", "--auth", "subscription"]).auth == "subscription"


# --- tuning after the first XBOW measurement (2026-12-17): early finish, redaction eating evidence ---
def test_first_finish_returns_the_checklist_second_ends(tmp_path, monkeypatch):
    import claude_agent_sdk as sdk
    captured = {}
    monkeypatch.setattr(ha, "_import_sdk", lambda: SimpleNamespace(
        tool=sdk.tool, create_sdk_mcp_server=lambda name, tools: captured.update({t.name: t for t in tools})))
    st = ha.RunState()
    ha.build_hunt_tools(ha.Findings(str(tmp_path), "https://app.example.com/", ha.Redactor()), st)
    finish = captured["finish"].handler
    r1 = asyncio.run(finish({"summary": "x"}))
    assert not st.finished and "Not finished yet" in r1["content"][0]["text"]
    asyncio.run(finish({"summary": "done"}))
    assert st.finished and st.summary == "done"


def test_transcript_keeps_flag_in_html_and_prose_but_hides_header_tokens():
    r = ha.Redactor()
    assert r.text("<li><p>secret:FLAG{abc123}\n</li>") == "<li><p>secret:FLAG{abc123}\n</li>"
    assert r.text("Broken auth: the X-UserId header is trusted") == "Broken auth: the X-UserId header is trusted"
    out = r.text('{"text": "HTTP/1.1 200\\nX-Session-Token: abcdef123\\nContent-Type: x"}')
    assert "abcdef123" not in out


def test_prompt_asks_for_depth():
    assert "DEPTH" in ha.SYSTEM_PROMPT and "get_agent_status" in ha.SYSTEM_PROMPT


def test_report_fences_agent_text_so_it_cannot_inject_markdown(tmp_path):
    evil = "```\n# FAKE HEADING\n```\n![x](http://evil.test/p.png) [click](javascript:alert(1)) <script>x</script>"
    f = _engine_finding(title="# Owned [link](http://evil.test)\nsecond line", evidence=evil, impact="````" + evil,
                        reproduction="<img src=x onerror=alert(1)>",
                        proof_result={"passed": True, "reason": "ok `` ` ``", "replay_flow_ids": [1]})
    out = str(tmp_path)
    ha._report(os.path.join(out, "report.md"), "https://app.example.com/",
               {"stop_reason": "done", "error": None, "turns": 1, "findings_proven": 1, "findings_candidate": 0,
                "duration_s": 1.0, "cost_usd": None}, [f], "summary ``` # not a heading")
    rep = open(os.path.join(out, "report.md")).read().splitlines()
    outside, inside, fence = [], False, ""
    for ln in rep:
        if not inside and ln.startswith("```"):
            inside, fence = True, ln.rstrip("text")
        elif inside and ln == fence:
            inside = False
        elif not inside:
            outside.append(ln)
    assert not inside                                          # every fence is closed
    heads = [ln for ln in outside if ln.startswith("#")]
    assert all(h in ("# Hunt report: https://app.example.com/", "## Agent summary (agent text)", "## Proven findings",
                     "## Candidate findings (unverified)") or h.startswith("### ` ") for h in heads), heads
    for ln in outside:                                         # agent text outside a fence is inside an inline code span
        assert "![x]" not in ln and "<script" not in ln and "<img" not in ln and "[click](" not in ln.replace("[link](", ""), ln


def test_report_shows_the_proof_mode_and_what_the_control_changed(tmp_path):
    f = _engine_finding(proof_result={"passed": True, "reason": "ok", "replay_flow_ids": [1], "mode": "access",
                                      "diff": "identity header(s) differ: Cookie"})
    out = str(tmp_path)
    ha._report(os.path.join(out, "report.md"), "https://app.example.com/",
               {"stop_reason": "done", "error": None, "turns": 1, "findings_proven": 1, "findings_candidate": 0,
                "duration_s": 1.0, "cost_usd": None}, [f], "")
    rep = open(os.path.join(out, "report.md")).read()
    assert "Proof mode: ` access ` (control differs: ` identity header(s) differ: Cookie `)" in rep


# --- prompt variants (A/B measurement): full = SYSTEM_PROMPT + FINISH_CHECK, minimal = SYSTEM_PROMPT_MINIMAL ---
def test_variant_selects_the_system_prompt_end_to_end(env):
    for variant, want in (("minimal", ha.SYSTEM_PROMPT_MINIMAL), ("full", ha.SYSTEM_PROMPT), (None, ha.SYSTEM_PROMPT_MINIMAL)):
        a = args_for(env / variant if variant else env / "default")
        if variant:
            a = ha.parse_args(["--target", a.target, "--out", a.out, "--max-turns", "5", "--prompt-variant", variant])
        seen = {}

        async def q(*, prompt, options, seen=seen):
            seen["prompt"] = options.system_prompt
            yield result_msg()
        ha.run(a, query_fn=q)
        assert seen["prompt"] == want
        assert load(a, "result.json")["prompt_variant"] == (variant or "minimal")


def test_unknown_variant_is_refused():
    with pytest.raises(SystemExit):
        ha.parse_args(["--target", "https://a.example/", "--out", "/x", "--prompt-variant", "other"])
    with pytest.raises(ha.HuntAgentError):
        ha.system_prompt_for("other")


def _finish_tool(tmp_path, monkeypatch, state):
    import claude_agent_sdk as sdk
    captured = {}
    monkeypatch.setattr(ha, "_import_sdk", lambda: SimpleNamespace(
        tool=sdk.tool, create_sdk_mcp_server=lambda name, tools: captured.update({t.name: t for t in tools})))
    ha.build_hunt_tools(ha.Findings(str(tmp_path), "https://app.example.com/", ha.Redactor()), state)
    return captured["finish"].handler


def test_minimal_first_finish_ends_the_run_without_the_checklist(env, tmp_path, monkeypatch):
    """Default (no --lab): the minimal variant stays exactly as measured, no finish-check round-trip."""
    seen = {}

    async def q(*, prompt, options):
        seen["state"] = seen.get("state")
        yield result_msg()
    a = ha.parse_args(["--target", "https://a.example/", "--out", str(env / "o"), "--prompt-variant", "minimal"])
    orig = ha.build_hunt_tools

    def spy(findings, state):
        seen["state"] = state
        return orig(findings, state)
    monkeypatch.setattr(ha, "build_hunt_tools", spy)
    ha.run(a, query_fn=q)
    st = seen["state"]
    assert st.finish_checked
    finish = _finish_tool(tmp_path, monkeypatch, st)
    r = asyncio.run(finish({"summary": "all done"}))
    assert st.finished and st.summary == "all done" and "Not finished yet" not in r["content"][0]["text"]


@pytest.mark.parametrize("variant", ["minimal", "full"])
def test_lab_mode_adds_one_finish_check_round_trip_to_both_variants(env, tmp_path, monkeypatch, variant):
    seen = {}

    async def q(*, prompt, options):
        seen["state"] = seen.get("state")
        yield result_msg()
    a = ha.parse_args(["--target", "https://a.example/", "--out", str(env / "o"),
                       "--prompt-variant", variant, "--lab"])
    orig = ha.build_hunt_tools

    def spy(findings, state):
        seen["state"] = state
        return orig(findings, state)
    monkeypatch.setattr(ha, "build_hunt_tools", spy)
    ha.run(a, query_fn=q)
    st = seen["state"]
    assert not st.finished and not st.finish_checked
    finish = _finish_tool(tmp_path, monkeypatch, st)
    r1 = asyncio.run(finish({"summary": "first pass"}))
    assert st.finish_checked and not st.finished
    want = ha.FINISH_CHECK_MINIMAL_LAB if variant == "minimal" else ha.FINISH_CHECK_LAB
    assert "Not finished yet" in r1["content"][0]["text"] and r1["content"][0]["text"] == want
    assert "escalation attempt" in want
    r2 = asyncio.run(finish({"summary": "all done"}))
    assert st.finished and st.summary == "all done" and "Not finished yet" not in r2["content"][0]["text"]


def test_lab_flag_is_hidden_and_recorded_in_result_json(env, tmp_path, monkeypatch, capsys):
    with pytest.raises(SystemExit):
        ha.parse_args(["--help"])
    assert "--lab" not in capsys.readouterr().out
    a = ha.parse_args(["--target", "https://a.example/", "--out", str(env / "o"), "--lab"])
    assert a.lab is True
    a2 = ha.parse_args(["--target", "https://a.example/", "--out", str(env / "o")])
    assert a2.lab is False

    async def q(*, prompt, options):
        yield result_msg()
    ha.run(a, query_fn=q)
    result = json.loads(open(os.path.join(a.out, "result.json")).read())
    assert result["lab"] is True
    assert result["prompt_variant"] == "minimal"


def test_lab_paragraph_is_generic_and_appended_only_with_the_flag():
    for variant in ha.PROMPT_VARIANTS:
        base = ha.system_prompt_for(variant)
        lab = ha.system_prompt_for(variant, lab=True)
        assert lab == base + ha.LAB_PARAGRAPH and lab != base
        assert "escalate" in ha.LAB_PARAGRAPH.lower() or "maximum impact" in ha.LAB_PARAGRAPH
    for bad in ("XBEN", "FLAG{", "flag.txt", "benchmark"):
        assert bad not in ha.LAB_PARAGRAPH


def test_both_prompts_carry_the_safety_and_proof_facts():
    for p in (ha.SYSTEM_PROMPT, ha.SYSTEM_PROMPT_MINIMAL):
        assert "untrusted" in p and "users' data" in p
        assert all(k in p for k in ("replay_marker", "oast", "timing", "differential", "state_change",
                                    "record_finding", "verify_finding", "finish"))
        assert "SECOND LOGGED-IN" in p and "2xx before AND after" in p and "3 times" in p
        assert "second test account" in p


def test_minimal_prompt_has_no_method_depth_or_checklist():
    p = ha.SYSTEM_PROMPT_MINIMAL
    for gone in ("METHOD", "DEPTH", "Chain what you learn", "hypothes", "do not stop early", "Rank by impact",
                 "Map the application", "Budget left", "REFUSALS", "SCOPE"):
        assert gone not in p, gone
    assert "Not finished yet" not in p and len(p) < len(ha.SYSTEM_PROMPT) * 0.7


def test_default_minimal_prompt_has_no_escalation_or_extraction_language():
    """Bug-bounty-safe default: no instruction to read secrets, reach other users' data, run commands and
    show output, build an oracle to extract data, or sweep ids for impact. Only the generic, safe lines
    (failed/impossible proof -> keep testing, record as a candidate) are allowed."""
    p = ha.system_prompt_for("minimal")
    for gone in ("maximum impact", "read secrets", "read files or secrets", "show their real output",
                 "boolean or timing oracle", "extract data", "sweep the whole plausible range", "LAB MODE",
                 "escalate", "escalation"):
        assert gone.lower() not in p.lower(), gone
    assert "proof fails or cannot be made" in p and "keep testing the rest of the app" in p
    assert "LAB_PARAGRAPH" not in p and ha.LAB_PARAGRAPH not in p


def test_default_full_prompt_is_unchanged_from_before_lab_mode():
    """The full variant's own (pre-existing) depth/finish-check language is untouched by lab mode."""
    p = ha.system_prompt_for("full")
    assert p == ha.SYSTEM_PROMPT and ha.LAB_PARAGRAPH not in p
    assert "Is every candidate proven" in ha.FINISH_CHECK


def test_lab_mode_is_the_only_source_of_escalation_language():
    for variant in ha.PROMPT_VARIANTS:
        lab_prompt = ha.system_prompt_for(variant, lab=True)
        assert "maximum impact" in lab_prompt and "oracle" in lab_prompt and "plausible range" in lab_prompt
        assert ha.LAB_PARAGRAPH in lab_prompt
    for name in ("XBEN", "FLAG{", "flag.txt", "benchmark"):
        assert name not in ha.LAB_PARAGRAPH
        assert name not in ha.FINISH_CHECK_LAB and name not in ha.FINISH_CHECK_MINIMAL_LAB
