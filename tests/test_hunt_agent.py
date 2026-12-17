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

KEY = "sk-ant-api03-SECRETKEYVALUE1234567890"
TOKEN = "engine-token-abcdef123456"


@pytest.fixture
def env(tmp_path, monkeypatch):
    tf = tmp_path / "tok"
    tf.write_text(TOKEN)
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setenv("BLACKWALL_TOKEN_FILE", str(tf))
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
    assert o.allowed_tools == ["mcp__blackwall__*", "mcp__hunt__*"]
    for t in ("Bash", "Write", "Edit", "Read", "WebFetch", "WebSearch", "Task"):
        assert t in o.disallowed_tools
    bw = o.mcp_servers["blackwall"]
    assert bw["args"] == ["-m", "blackwall.mcp_server"]
    assert bw["env"]["BLACKWALL_ALLOWED_HOSTS"] == "app.example.com" and bw["env"]["BLACKWALL_URL"]   # M6: one host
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


def test_record_finding_validation(tmp_path):
    f = ha.Findings(str(tmp_path), "https://app.example.com/", ha.Redactor())
    ok = dict(title="IDOR", vuln_class="idor", url="https://app.example.com/a/1", flow_ids=[3, 4],
              evidence="GET /a/2 returned other user", confidence="high")
    assert not f.add({**ok, "flow_ids": []})[0]
    assert not f.add({k: v for k, v in ok.items() if k != "flow_ids"})[0]
    assert not f.add({**ok, "url": "https://evil.com/a"})[0]
    assert not f.add({**ok, "url": "https://notapp.example.com.evil.com/"})[0]
    assert not f.add({**ok, "confidence": "certain"})[0]
    assert not f.add({**ok, "flow_ids": ["x"]})[0]
    assert f.items == []
    assert not f.add({**ok, "url": "https://api.app.example.com/x"})[0]      # one target: exactly that host
    assert f.add({**ok, "status": "proven"})[0]
    saved = json.load(open(tmp_path / "findings.json"))
    assert len(saved) == 1 and saved[0]["status"] == "candidate" and saved[0]["flow_ids"] == [3, 4]


def test_record_finding_tool_via_sdk_server(tmp_path):
    f = ha.Findings(str(tmp_path), "https://app.example.com/", ha.Redactor())
    st = ha.RunState()
    srv = ha.build_hunt_tools(f, st)
    assert srv["name"] == "hunt"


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
                            ("Agent budget exceeded: max_requests=1", True, "mcp__hunt__record_finding"),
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
