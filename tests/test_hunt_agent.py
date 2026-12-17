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
    assert o.allowed_tools == list(ha.ALLOWED_TOOLS) and not any("*" in t or "browser" in t for t in o.allowed_tools)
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


def test_finding_prose_keeps_words_and_flags_but_not_credentials(tmp_path):
    f = ha.Findings(str(tmp_path), "https://app.example.com/", ha.Redactor(["engine-token-123456"]))
    ok, _ = f.add({"title": "Broken auth: X-UserId header trusted", "vuln_class": "auth",
                   "url": "https://app.example.com/dashboard?session=abcdef", "flow_ids": [1],
                   "evidence": "Sent\nCookie: sid=s3cr3tvalue\nand got secret:FLAG{deadbeef}; token engine-token-123456",
                   "confidence": "high"})
    assert ok
    item = json.loads((tmp_path / "findings.json").read_text())[0]
    assert item["title"] == "Broken auth: X-UserId header trusted"
    assert "FLAG{deadbeef}" in item["evidence"] and "s3cr3tvalue" not in item["evidence"]
    assert "engine-token-123456" not in item["evidence"] and "abcdef" not in item["url"]


def test_transcript_keeps_flag_in_html_and_prose_but_hides_header_tokens():
    r = ha.Redactor()
    assert r.text("<li><p>secret:FLAG{abc123}\n</li>") == "<li><p>secret:FLAG{abc123}\n</li>"
    assert r.text("Broken auth: the X-UserId header is trusted") == "Broken auth: the X-UserId header is trusted"
    out = r.text('{"text": "HTTP/1.1 200\\nX-Session-Token: abcdef123\\nContent-Type: x"}')
    assert "abcdef123" not in out


def test_prompt_asks_for_depth():
    assert "DEPTH" in ha.SYSTEM_PROMPT and "get_agent_status" in ha.SYSTEM_PROMPT
