"""blackwall.hunt_agent: driven by fake SDK message streams (no network, no model)."""
import asyncio
import json
import os
import signal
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
    assert bw["env"]["BLACKWALL_ALLOWED_HOSTS"] == "@scope" and bw["env"]["BLACKWALL_URL"]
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
            UserMessage(content=[ToolResultBlock(tool_use_id="1", content="Agent budget exceeded: 50 requests", is_error=True)]),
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
    assert f.add({**ok, "status": "proven", "url": "https://api.app.example.com/x"})[0]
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
