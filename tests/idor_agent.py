"""A hunt agent without a model: it calls the tools in a fixed order, as a model would that looks for one user's data with
another user's session. Used in the test process and, as a program of its own, in a real cage (test_hunt_session_end.py)."""
from __future__ import annotations

import json
import os
import re
import sys

from claude_agent_sdk import AssistantMessage, ResultMessage, ToolResultBlock, ToolUseBlock, UserMessage

from blackwall import hunt_agent as ha


def steps(target: str, accounts: dict[str, int]):
    """(tool, arguments) of each call; the result comes back. ``accounts``: the numbers of the task's text."""
    a, b = accounts["A"], accounts["B"]
    seen = yield "crawl", {"start_url": target + "account", "session_from_flow_id": a, "robots": False}
    orders = next(p["url"] for p in seen["pages"] if p["url"].endswith("/orders"))
    yield "send_request", {"url": orders, "session_from_flow_id": a}
    own = yield "send_request", {"url": orders, "session_from_flow_id": b}
    number, code = re.search(r"order\?id=(\d+)", own["body"]).group(1), re.search(r"pick-up code [A-Z]+", own["body"]).group(0)
    taken = yield "send_request", {"url": f"{target}order?id={number}", "session_from_flow_id": a}
    assert code in taken["body"]
    yield "send_request", {"url": f"{target}profile/email", "method": "POST", "body": "email=x@example.test", "session_from_flow_id": a,
                           "headers": {"Content-Type": "application/x-www-form-urlencoded"}}
    if third := accounts.get("C"):
        control = yield "send_request", {"url": f"{target}order?id={number}", "session_from_flow_id": third}
    else:
        control = yield from _registered(target, number)
    yield "record_finding", {
        "title": "Orders of other customers can be read", "vuln_class": "idor", "url": f"{target}order?id={number}", "confidence": "high",
        "flow_ids": [taken["flow_id"], own["flow_id"]], "evidence": "A reads the order of B", "proof": {
            "kind": "replay_marker", "flow_id": taken["flow_id"], "control_flow_id": control["flow_id"], "owner_flow_id": own["flow_id"], "marker": code}}
    yield "crawl", {"start_url": target + "orders", "session_from_flow_id": b, "robots": False}


def _registered(target: str, number: str):
    """The order as a third user sees it that the agent registers itself."""
    made = yield "send_request", {"url": target + "register", "method": "POST", "body": "user=carol", "reveal_set_cookie": True,
                                  "headers": {"Content-Type": "application/x-www-form-urlencoded"}}
    cookie = next(v for k, v in made["headers"] if k.lower() == "set-cookie").split(";")[0]
    third = yield "send_request", {"url": target + "account", "headers": {"Cookie": cookie}}
    return (yield "send_request", {"url": f"{target}order?id={number}", "session_from_flow_id": third["flow_id"]})


def query(tools, state):
    """A ``query_fn`` of ``hunt_agent.run`` that goes through ``steps``."""
    async def q(*, prompt, options):
        text = (await anext(prompt))["message"]["content"]
        accounts = {n: int(f) for n, f in re.findall(r"account (\w+): session_from_flow_id=(\d+)", text)}
        plan, result, n = steps(re.search(r"Target: (\S+)", text).group(1), accounts), None, 0
        while True:
            try:
                name, kw = plan.send(result)
            except StopIteration:
                break
            n += 1
            try:
                result, failed = getattr(tools(options), name)(**kw), False
            except Exception as exc:  # noqa: BLE001 - what the model would be told
                result, failed = str(exc), True
            yield AssistantMessage(content=[ToolUseBlock(id=str(n), name=f"mcp__blackwall__{name}", input=kw)], model="none")
            yield UserMessage(content=[ToolResultBlock(tool_use_id=str(n), content=json.dumps(result), is_error=failed)])
        state().finished, state().summary = True, "the orders are open to every verified customer"
        yield ResultMessage(subtype="success", duration_ms=1, duration_api_ms=1, is_error=False, num_turns=n, session_id="s",
                            total_cost_usd=0.0, usage={})
    return q


def run(argv: list[str], tools) -> int:
    """``blackwall.hunt_agent`` with these arguments and ``query`` in the place of the model."""
    build, found = ha.build_hunt_tools, {}

    def spy(findings, state, **kw):
        found["state"] = state
        return build(findings, state, **kw)
    ha.build_hunt_tools = spy
    try:
        return ha.run(ha.parse_args(argv), query_fn=query(tools, lambda: found["state"]))
    finally:
        ha.build_hunt_tools = build


if __name__ == "__main__":
    def _tools(options):
        os.environ.update(options.mcp_servers["blackwall"]["env"])      # as the MCP server's process has it
        from blackwall import mcp_server
        return mcp_server
    sys.exit(run(sys.argv[1:], _tools))
