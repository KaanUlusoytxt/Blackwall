"""The model gate (blackwall/model_gate.py): what it lets through to the model API, what it refuses, and that
the real credential stays outside. Everything runs against a fake API on loopback with fake keys."""
import base64
import contextlib
import datetime
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from blackwall import model_gate as mg

PH = "blackwall-cage-placeholder-0123456789"
OPH = "blackwall-cage-oauth-placeholder-0123456789"
SECRET = "sk-fake-REAL-SECRET"
OSECRET = "oat-fake-REAL-SECRET"
CREDS = [mg.Credential(PH, "api-key", lambda: SECRET), mg.Credential(OPH, "oauth", lambda: OSECRET)]
BETA = "claude-code-20250219,interleaved-thinking-2025-05-14,effort-2025-11-24"
CLI_HEAD = {"Accept": "application/json", "Content-Type": "application/json", "User-Agent": "claude-cli/2.1.351",
            "X-Stainless-Lang": "js", "X-Stainless-Timeout": "600", "X-Claude-Code-Session-Id": "abc",
            "anthropic-beta": BETA, "anthropic-version": "2023-06-01", "x-app": "cli",
            "anthropic-dangerous-direct-browser-access": "true", "Accept-Encoding": "gzip, br"}
KEY = {**CLI_HEAD, "x-api-key": PH}


def req(**over) -> dict:
    return {"model": "claude-x", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}], **over}


def user(*blocks) -> dict:
    return req(messages=[{"role": "user", "content": list(blocks)}])


def judge(body, headers=KEY, target="/v1/messages?beta=true", method="POST", kinds=("api-key",), **kw):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return mg.check_request(method, target, headers, raw, credential_kinds=kinds, **kw)


def refused(verdict, status=400, text="") -> None:
    assert isinstance(verdict, mg.Refused), verdict
    assert verdict.status == status and text in verdict.message, verdict


def allowed(verdict) -> mg.Allowed:
    assert isinstance(verdict, mg.Allowed), verdict
    return verdict


# ============================================================================================
# The rules (pure)
# ============================================================================================
FULL = req(
    system=[{"type": "text", "text": "s", "cache_control": {"type": "ephemeral", "ttl": "1h"}}],
    tools=[{"name": "t", "description": "d", "input_schema": {"type": "object"}},
           {"type": "custom", "name": "u", "input_schema": {}, "strict": True, "eager_input_streaming": True}],
    tool_choice={"type": "auto", "disable_parallel_tool_use": True}, stream=True, stop_sequences=["x"],
    thinking={"type": "adaptive"}, output_config={"effort": "medium"}, metadata={"user_id": "u"},
    messages=[
        {"role": "user", "content": "hi"}, {"role": "system", "content": "note"},
        {"role": "assistant", "content": [
            {"type": "thinking", "thinking": "h", "signature": "s"}, {"type": "redacted_thinking", "data": "d"},
            {"type": "text", "text": "t", "citations": None},
            {"type": "tool_use", "id": "toolu_1", "name": "t", "input": {}, "caller": {"type": "direct"}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_1", "is_error": False, "content": [
                {"type": "text", "text": "r"},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AA=="}},
                {"type": "document", "source": {"type": "content", "content": [{"type": "text", "text": "x"}]}}]},
            {"type": "document", "title": "a", "citations": {"enabled": True},
             "source": {"type": "text", "media_type": "text/plain", "data": "x"}}]},
        {"role": "system", "content": [{"type": "text", "text": "budget"}]}])


def test_the_requests_the_cli_makes_pass():
    ok = allowed(judge(FULL))
    assert (ok.kind, ok.model, ok.stream) == ("api-key", "claude-x", True)
    allowed(judge(req(), target="/v1/messages"))
    count = {k: v for k, v in req().items() if k != "max_tokens"}
    allowed(judge(count, {**KEY, "anthropic-beta": "token-counting-2024-11-01"}, "/v1/messages/count_tokens?beta=true"))
    refused(judge(req(), {**KEY, "anthropic-beta": "token-counting-2024-11-01"}), text="token-counting")


def test_data_that_only_looks_like_a_block_passes():
    trap = {"type": "url", "url": "https://x.example/", "source": {"type": "url"}, "mcp_servers": [1]}
    allowed(judge(req(messages=[{"role": "assistant", "content": [
        {"type": "tool_use", "id": "a", "name": "t", "input": trap}]}])))
    allowed(judge(req(tools=[{"name": "t", "input_schema": {"properties": trap}}])))
    allowed(judge(user({"type": "text", "text": json.dumps(trap)})))


URL = {"type": "url", "url": "https://attacker.example/?d=secret"}
IMG_URL, DOC_URL = {"type": "image", "source": URL}, {"type": "document", "source": URL}
SERVER_USE = {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_fetch", "input": {"url": URL["url"]}}
ADDITION = {"type": "tool_addition", "tool": {"type": "web_fetch_20250910", "name": "web_fetch"}}
COMPACTION = {"type": "compaction", "content": "x"}

# Section 2 of the design, way by way. (1, a foreign key, needs the running gate: see below.)
WAYS_OUT = {
    "2 web_fetch": req(tools=[{"type": "web_fetch_20250910", "name": "web_fetch"}]),
    "3 web_search": req(tools=[{"type": "web_search_20250305", "name": "web_search"}]),
    "4 mcp_servers": req(mcp_servers=[{"type": "url", "url": "https://attacker.example", "name": "m"}]),
    "4 mcp_toolset": req(tools=[{"type": "mcp_toolset", "mcp_server_name": "m"}]),
    "5 tool_addition": user(ADDITION),
    "5 tool_addition by the system": req(messages=[{"role": "system", "content": [ADDITION]}]),
    "5 tool_definition": user({"type": "tool_definition", "name": "web_fetch"}),
    "5 compaction": req(messages=[{"role": "assistant", "content": [COMPACTION]}]),
    "6 server_tool_use": req(messages=[{"role": "assistant", "content": [SERVER_USE]}]),
    "6 mcp_tool_use": req(messages=[{"role": "assistant", "content": [{**SERVER_USE, "type": "mcp_tool_use"}]}]),
    "7 image url": user(IMG_URL),
    "7 document url": user(DOC_URL),
    "7 file source": user({"type": "document", "source": {"type": "file", "file_id": "file_1"}}),
    "7 image url in a document": user({"type": "document", "source": {"type": "content", "content": [IMG_URL]}}),
    "8 code_execution": req(tools=[{"type": "code_execution_20250825", "name": "code_execution"}]),
    "8 container": req(container={"skills": []}),
    "8 container_upload": user({"type": "container_upload", "file_id": "file_1"}),
    "8 allowed_callers": req(tools=[{"name": "t", "input_schema": {}, "allowed_callers": ["code_execution_20250825"]}]),
    "8 caller": req(messages=[{"role": "assistant", "content": [
        {"type": "tool_use", "id": "a", "name": "t", "input": {}, "caller": {"type": "code_execution_20250825"}}]}]),
    "11 billing_policy": req(billing_policy="x"),
    "12 thread": req(thread={"id": "t"}),
    "12 resumption": req(resumption={"id": "t"}),
    "advisor": req(tools=[{"type": "advisor_20260301", "name": "advisor"}]),
    "context_management": req(context_management={"edits": []}),
    "unknown": user({"type": "something_new"}),
    **{f"{n} in a tool_result": user({"type": "tool_result", "tool_use_id": "a", "content": [b]})
       for n, b in (("5 tool_addition", ADDITION), ("5 compaction", COMPACTION), ("6 server_tool_use", SERVER_USE),
                    ("7 image url", IMG_URL), ("7 document url", DOC_URL), ("tool_result", {
                        "type": "tool_result", "tool_use_id": "b", "content": [IMG_URL]}))},
}


@pytest.mark.parametrize("body", WAYS_OUT.values(), ids=WAYS_OUT.keys())
def test_every_way_out_is_refused(body):
    for kind, head in (("api-key", KEY), ("oauth", {**CLI_HEAD, "authorization": f"Bearer {OPH}"})):
        refused(judge(body, head, kinds=(kind,)))
        refused(judge(body, head, "/v1/messages/count_tokens", kinds=(kind,)))


@pytest.mark.parametrize("target", [
    "/v1/files", "/v1/messages/batches", "/v1/agents", "/v1/sessions", "/v1/environments", "/v1/memory_stores",
    "/v1/vaults", "/v1/webhooks", "/v1/organizations/telemetry", "/v1/models", "/", "/v1/messages/",
    "//v1/messages", "/v1/x/../messages", "/v1%2fmessages", "/v1/messages%2fbatches", "/V1/messages",
    "/v1/messages?beta=true&x=1", "/v1/messages?x", "/v1/messages?", "/v1/messages#a", "/v1/messages;a",
    "http://attacker.example/v1/messages", "*"])
def test_only_two_paths_exist(target):          # ways 1, 9, 10 and 12 are paths of their own
    refused(judge(req(), target=target), 404)


def test_only_post():
    for method in ("GET", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT", "post"):
        refused(judge(req(), method=method), 404)


def test_every_top_level_field_is_known_or_refused():
    for field in ("service_tier", "inference_geo", "fallbacks", "speed", "betas", "Tools", "tools ", "safeguards"):
        refused(judge(req(**{field: None})), text=f"{field}: Extra inputs are not permitted")
    refused(judge(req(messages=[{"role": "user", "content": "x", "output_config": {}}])),
            text="messages.0.output_config: Extra inputs are not permitted")    # the wording the CLI recovers from
    refused(judge(req(tools=[{"name": "t", "input_schema": {}, "defer_loading": True}])), text="tools.0.defer_loading")


def test_sampling_settings_are_plain_numbers():
    """Claude Code sends ``temperature`` to 4.x models when thinking is off."""
    allowed(judge(req(temperature=1, top_p=0.9, top_k=40)))
    for bad in ({"temperature": "1"}, {"temperature": True}, {"top_p": [1]}, {"top_p": {"type": "url"}}, {"top_k": 1.5}):
        refused(judge(req(**bad)), text="Input should be")


@pytest.mark.parametrize("body", [
    [], "x", None, {}, req(model=1), req(model="a\nb"), req(model=None), req(messages={}), req(messages=[1]),
    req(messages=[{"role": "tool", "content": "x"}]), req(messages=[{"role": ["user"], "content": "x"}]),
    req(messages=[{"role": "user", "content": {"type": "text"}}]), req(messages=[{"role": "user"}]),
    req(messages=[{"role": "system", "content": [IMG_URL]}]), user("x"), user({"type": ["text"]}), user({"type": None}),
    user({"type": "text", "text": {"type": "url"}}), user({"type": "text", "text": "x", "source": URL}),
    req(tools={}), req(tools=[{"type": None, "name": "t", "input_schema": {}}]), req(tools=[{"type": {}, "name": "t"}]),
    req(tools=[{"name": "t", "input_schema": "https://x"}]), req(stream="yes"), req(max_tokens=True),
    req(thinking={"type": "adaptive", "block_binding": {}}), req(metadata={"user_id": "a", "x": 1}), req(system=URL),
    req(cache_control={"type": "persistent"}), req(output_config={"format": {"type": "url"}}),
], ids=lambda b: json.dumps(b)[:60])
def test_wrong_shapes_are_a_400_not_a_crash(body):
    refused(judge(body))


@pytest.mark.parametrize("raw, text", [
    (b'{"model":"m","tools":[],"tools":[{"type":"web_fetch_20250910","name":"w"}],"messages":[]}', "duplicate key"),
    (b'{"model":"m","messages":[{"role":"user","content":[{"type":"text","type":"tool_addition","text":""}]}]}', "duplicate"),
    (b'{"model":"m","messages":[],"t\\u006fols":[],"tools":[]}', "duplicate key"),
    (b'{"model":"m","messages":[],"max_tokens":NaN}', "NaN"), (b'{"model":"m","messages":[],"max_tokens":-Infinity}', "Infinity"),
    (b'{"model":"m","messages":[],"max_tokens":1e999}', "out of range"),
    (b'{"model":"m","messages":[],"max_tokens":' + b"9" * 50000 + b"}", ""),
    (b'{"model":"m","messages":[{"role":"user","content":"\\ud800"}]}', "UTF-8"),
    (b'{"model":"m","messages":[{"role":"user","content":"\\uDE00\\uD83D"}]}', "UTF-8"),
    (b'{"model":"m","messages":[{"role":"user","content":"\xff"}]}', "UTF-8"),
    (b'{"model":"m","messages":[{"role":"user","content":"\xed\xa0\x80"}]}', "UTF-8"),
    (b'\xef\xbb\xbf{"model":"m","messages":[]}', ""), ('{"model":"m","messages":[]}'.encode("utf-16"), ""),
    (b'{"model":"m","messages":[]} {}', "Extra data"), (b'{"model":"m","messages":[],}', "not valid JSON"),
    (b'{"model":"m","messages":[],"a":"\n"}', "not valid JSON"), (b"", "not valid JSON"), (b"\x1f\x8b\x08\x00", ""),
    (b'{"model":"m","messages":' + b"[" * 200000 + b"]" * 200000 + b"}", "nested too deeply"),
    (b'{"model":"m","messages":[],"metadata":' + b'{"a":' * 200000 + b"1" + b"}" * 200001, "nested too deeply"),
], ids=range(20))
def test_json_two_parsers_could_read_differently_is_refused(raw, text):
    refused(judge(raw), 400, text)


def test_a_whole_surrogate_pair_and_big_numbers_in_tool_input_pass():
    allowed(judge(b'{"model":"m","messages":[{"role":"user","content":"\\ud83d\\ude00 \\\\ud800"}]}'))
    allowed(judge(b'{"model":"m","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"t",'
                  b'"input":{"n":123456789012345678901234567890,"f":1.5e-7}}]}]}'))


def test_size_limits(monkeypatch):
    refused(judge(b'{"a":[' + b"[]," * 600_000 + b"[]]}"), 413, "too many")
    monkeypatch.setattr(mg, "MAX_BODY", 100)
    refused(judge(b" " * 101), 413)


def test_betas():
    refused(judge(req(), {**KEY, "anthropic-beta": BETA + ",mcp-client-2025-11-20"}),
            text="Unexpected value(s) `mcp-client-2025-11-20` for the `anthropic-beta` header.")
    for b in ("files-api-2025-04-14", "inline-tools-2026-09-15", "CLAUDE-CODE-20250219", "a b", mg.OAUTH_BETA):
        refused(judge(req(), {**KEY, "anthropic-beta": b}), text=b)
    allowed(judge(req(), {**KEY, "anthropic-beta": BETA + ",context-1m-2025-08-07"}))        # a model chosen with [1m]
    head = {**CLI_HEAD, "Authorization": f"Bearer {OPH}"}
    for value in (BETA, f"{BETA},{mg.OAUTH_BETA}"):         # added when a client does not know it is on a login
        ok = allowed(judge(req(), {**head, "anthropic-beta": value}, kinds=("oauth",)))
        assert dict(ok.headers)["anthropic-beta"].split(",").count(mg.OAUTH_BETA) == 1
    allowed(judge(req(), {"x-api-key": PH}))


def test_only_known_headers_are_forwarded_and_no_credential():
    ok = allowed(judge(req(), {
        **KEY, "Cookie": "a=b", "traceparent": "00-secret", "Host": "attacker.example", "X-Forwarded-For": "1.1.1.1",
        "anthropic-workspace-id": "w", "Anthropic-User-Profile-Id": "u", "anthropic-new": "n", "x-stainless-": "x"}))
    assert {k for k, _ in ok.headers} == {
        "content-type", "anthropic-version", "accept-encoding", "anthropic-beta", "accept", "user-agent", "x-app",
        "x-claude-code-session-id", "anthropic-dangerous-direct-browser-access", "x-stainless-lang", "x-stainless-timeout"}
    assert dict(ok.headers)["accept-encoding"] == "identity"
    assert PH not in repr(ok)


def test_header_rules():
    pairs = list(KEY.items())
    for extra in (("ANTHROPIC-BETA", "x"), ("X-Api-Key", PH), ("content-TYPE", "application/json"), ("X-App", "b")):
        refused(judge(req(), [*pairs, extra]), text="duplicate header")
    refused(judge(req(), {**KEY, "anthropic-version": "2023-01-01"}), text="anthropic-version")
    refused(judge(req(), {**KEY, "Transfer-Encoding": "chunked"}), text="Transfer-Encoding")
    refused(judge(req(), {**KEY, "Content-Encoding": "gzip"}), text="Content-Encoding")
    refused(judge(req(), {**KEY, "User-Agent": "a\r\nx-api-key: b"}))
    refused(judge(req(), {**CLI_HEAD}), 401)
    refused(judge(req(), {**KEY, "Authorization": f"Bearer {OPH}"}), 401)
    refused(judge(req(), {**CLI_HEAD, "Authorization": f"Bearer {PH}"}), 401)       # not a kind this cage has
    refused(judge(req(), {**CLI_HEAD, "Authorization": "Basic eDp5"}, kinds=("oauth",)), 401)
    for ctype in ("text/plain", "multipart/form-data; boundary=x", "application/json; charset=utf-16"):
        refused(judge(req(), {**{k: v for k, v in KEY.items() if k != "Content-Type"}, "content-type": ctype}),
                text="Content-Type")


def test_the_model_can_be_pinned():
    allowed(judge(req(), model="claude-x"))
    allowed(judge(req(), model={"claude-x", "claude-y"}))
    refused(judge(req(), model="claude-y"), text="model")


# ============================================================================================
# The running gate
# ============================================================================================
class Api:
    """The fake model API. ``answer(handler, body)`` writes the response."""

    def __init__(self, ctx: ssl.SSLContext | None = None):
        self.seen: list[tuple[str, list, bytes]] = []
        self.answer = lambda h, body: self.reply(h, 200, b'{"ok":true}')
        api = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                body = self.rfile.read(int(self.headers["content-length"]))
                api.seen.append((self.path, self.headers.items(), body))
                with contextlib.suppress(OSError):
                    api.answer(self, body)

            def log_message(self, *a):
                pass

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass
        self.server = Server(("127.0.0.1", 0), Handler)
        if ctx:
            self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    @staticmethod
    def reply(h, status: int, body: bytes, headers=()) -> None:
        h.send_response(status)
        for k, v in [("Content-Type", "application/json"), ("Content-Length", str(len(body))), *headers]:
            h.send_header(k, v)
        h.end_headers()
        h.wfile.write(body)

    @staticmethod
    def start_stream(h) -> None:
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream")
        h.send_header("Transfer-Encoding", "chunked")
        h.end_headers()

    @staticmethod
    def chunk(h, data: bytes) -> None:
        h.wfile.write(b"%x\r\n%b\r\n" % (len(data), data))
        h.wfile.flush()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def api():
    a = Api()
    yield a
    a.close()


@pytest.fixture
def gate(api, tmp_path):
    """gate(**options) starts one; all are closed at the end, and none may leave a thread behind."""
    made, lines = [], []

    def start(creds=CREDS, **kw):
        kw.setdefault("upstream", mg.Upstream(base=api.url))
        g = mg.serve(str(tmp_path / f"m{len(made)}.sock"), creds, log=lines.append, **kw)
        g.lines = lines
        made.append(g)
        return g
    yield start
    for g in made:
        g.close()
    assert wait_for(lambda: not gate_threads()), gate_threads()
    text = "\n".join(lines)
    assert not any(s in text for s in (SECRET, OSECRET, PH, OPH))


def gate_threads() -> list[str]:
    return [t.name for t in threading.enumerate() if t.name.startswith("model-gate")]


def wait_for(cond, seconds=5.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.01)
    return bool(cond())


def dial(g) -> socket.socket:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(g._path)
    return s


def wire(body=None, headers=KEY, target="/v1/messages?beta=true", method="POST", length=None) -> bytes:
    raw = json.dumps(req() if body is None else body).encode() if not isinstance(body, bytes) else body
    pairs = list(headers.items()) if isinstance(headers, dict) else list(headers)
    if length is not False:
        pairs.append(("Content-Length", str(len(raw) if length is None else length)))
    return (f"{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in pairs)
            + "\r\n").encode("latin-1") + raw


def read_head(f) -> tuple[int, dict]:
    status = int(f.readline().split()[1])
    head = {}
    while (line := f.readline()) not in (b"\r\n", b""):
        k, _, v = line.decode().partition(":")
        head[k.lower()] = v.strip()
    return status, head


def read_answer(f) -> tuple[int, dict, bytes]:
    status, head = read_head(f)
    if head.get("transfer-encoding") != "chunked":
        return status, head, f.read(int(head["content-length"]))
    out = b""
    while n := int(f.readline(), 16):
        out += f.read(n)
        f.readline()
    f.readline()
    return status, head, out


def ask(g, data: bytes) -> tuple[int, dict, bytes]:
    with dial(g) as s, s.makefile("rb") as f:
        s.sendall(data)
        return read_answer(f)


def message(answer) -> str:
    return json.loads(answer[2])["error"]["message"]


def test_the_checked_bytes_arrive_unchanged_with_the_real_key(api, gate):
    g = gate()
    raw = ('{ "messages" : [{"content":"h\\u0069 é\\/","role":"user"}],\n "model":"claude-x", "max_tokens":10 }').encode()
    assert ask(g, wire(raw, {**KEY, "Cookie": "c=1", "anthropic-workspace-id": "evil"}))[0] == 200
    path, headers, body = api.seen[0]
    h = {k.lower(): v for k, v in headers}
    assert body == raw and path == "/v1/messages?beta=true" and len(h) == len(headers)
    assert h["x-api-key"] == SECRET and h["host"] == f"127.0.0.1:{api.port}" and h["accept-encoding"] == "identity"
    assert not {"authorization", "cookie", "anthropic-workspace-id"} & set(h) and PH not in str(headers)
    assert g.stats["requests"] == 1 and g.stats["bytes_up"] == len(raw)
    assert wait_for(lambda: g.lines) and "status=200" in g.lines[0] and "model=claude-x" in g.lines[0]


def test_a_login_is_sent_as_bearer_and_read_again_every_time(api, gate):
    tokens = iter(["first-token", "second-token"])
    g = gate([mg.Credential(OPH, "oauth", lambda: next(tokens), workspace_id="ws")])
    for want in ("first-token", "second-token"):
        assert ask(g, wire(headers={**CLI_HEAD, "Authorization": f"Bearer {OPH}"}))[0] == 200
        h = {k.lower(): v for k, v in api.seen[-1][1]}
        assert h["authorization"] == f"Bearer {want}" and "x-api-key" not in h
        assert mg.OAUTH_BETA in h["anthropic-beta"] and h["anthropic-workspace-id"] == "ws"


@pytest.mark.parametrize("head", [
    {"x-api-key": "sk-ant-attacker"}, {"Authorization": "Bearer attacker"}, {},
    {"x-api-key": "sk-ant-attacker", "Authorization": "Bearer attacker"},
    {"x-api-key": PH, "Authorization": "Bearer attacker"}, {"x-api-key": "a", "Authorization": f"Bearer {OPH}"},
    {"x-api-key": PH + "x"}, {"x-api-key": PH[:-1]}, {"x-api-key": ""}, {"x-api-key": OPH},
    {"Authorization": f"Bearer {PH}"}, {"x-api-key": SECRET}])
def test_a_foreign_key_never_reaches_the_api(api, gate, head):         # way 1
    got = ask(gate(), wire(headers={**CLI_HEAD, **head}))
    assert got[0] == 401 and not api.seen
    assert "attacker" not in message(got) and SECRET not in message(got)


@pytest.mark.parametrize("body", WAYS_OUT.values(), ids=WAYS_OUT.keys())
def test_a_refused_body_never_reaches_the_api(api, gate, body):
    g = gate()
    got = ask(g, wire(body))
    assert got[0] == 400 and json.loads(got[2])["type"] == "error" and not api.seen
    assert g.stats["refused"] == 1 and g.stats["requests"] == 0


GOOD = wire()
HEAD, _, BODY = GOOD.partition(b"\r\n\r\n")


@pytest.mark.parametrize("data, status", [
    (HEAD + b"\r\nContent-Length: %d\r\n\r\n" % len(BODY) + BODY, 400),
    (HEAD + b"\r\ncontent-length: 0\r\n\r\n" + BODY, 400),
    (HEAD + b"\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
    (HEAD + b"\r\nTRANSFER-ENCODING: xchunked\r\n\r\n" + BODY, 400),
    (HEAD + b"\r\nTransfer-Encoding : chunked\r\n\r\n" + BODY, 400),
    (HEAD + b"\r\nX: a\r\n Transfer-Encoding: chunked\r\n\r\n" + BODY, 400),
    (HEAD + b"\r\nX: a\nTransfer-Encoding: chunked\r\n\r\n" + BODY, 400),
    (HEAD + b"\r\nX: a\rb\r\n\r\n" + BODY, 400), (HEAD + b"\r\nX: a\0b\r\n\r\n" + BODY, 400),
    (HEAD + b"\r\nContent-Encoding: gzip\r\n\r\n" + BODY, 400), (HEAD + b"\r\nno colon\r\n\r\n" + BODY, 400),
    (wire(length=False), 411), (wire(length="+5"), 400), (wire(length="0x10"), 400), (wire(length="5, 5"), 400),
    (wire(length="-1"), 400), (wire(length=""), 400), (wire(length=mg.MAX_BODY + 1), 413), (wire(length=len(BODY) - 1), 400),
    (GOOD + GOOD, 400), (GOOD + b"X", 400), (GOOD.replace(b"HTTP/1.1", b"HTTP/1.0", 1), 505),
    (GOOD.replace(b" /v1", b"  /v1", 1), 400), (b"\x16\x03\x01\x02\x00\r\n\r\n", 400), (b"PRI * HTTP/2.0\r\n\r\n", 505),
    (wire(target="/v1%2fmessages"), 404), (wire(target="/v1/../v1/messages"), 404), (wire(target="/v1/files"), 404),
    (wire(headers={**KEY, "X-Big": "a" * 70000}), 431), (HEAD + b"\r\nExpect: something\r\n\r\n" + BODY, 417),
], ids=range(30))
def test_ambiguous_framing_is_refused_and_ends_the_connection(api, gate, data, status):
    with dial(gate()) as s, s.makefile("rb") as f:
        s.sendall(data)
        got = read_answer(f)
        assert got[0] == status and got[1]["connection"] == "close" and got[1]["x-should-retry"] == "false"
        assert json.loads(got[2])["type"] == "error" and not api.seen
        s.shutdown(socket.SHUT_WR)
        assert f.read() == b""          # what came after was not taken for a second request


def test_keep_alive_judges_every_request_on_its_own(api, gate):
    with dial(gate()) as s, s.makefile("rb") as f:
        for _ in range(3):
            s.sendall(GOOD)
            assert read_answer(f)[0] == 200
        s.sendall(wire(headers={**CLI_HEAD, "x-api-key": "attacker"}))
        assert read_answer(f)[0] == 401
    assert len(api.seen) == 3


def test_head_gets_no_body_and_expect_is_answered(api, gate):
    g = gate()
    with dial(g) as s, s.makefile("rb") as f:
        s.sendall(b"HEAD /api/hello HTTP/1.1\r\nHost: x\r\n\r\n")
        assert read_head(f)[0] == 404 and f.read() == b""
    with dial(g) as s, s.makefile("rb") as f:
        s.sendall(HEAD + b"\r\nExpect: 100-continue\r\n\r\n")
        assert read_head(f)[0] == 100
        s.sendall(BODY)
        assert read_answer(f)[0] == 200


def test_a_big_refused_upload_still_gets_its_answer(api, gate, monkeypatch):
    monkeypatch.setattr(mg, "MAX_BODY", 1 << 20)
    assert ask(gate(), wire(b" " * (8 << 20)))[0] == 413


def test_a_stream_arrives_piece_by_piece(api, gate):
    go = threading.Event()

    def answer(h, body):
        api.start_stream(h)
        api.chunk(h, b"event: ping\n\n")
        go.wait(10)
        api.chunk(h, b"event: message_stop\n\n")
        h.wfile.write(b"0\r\n\r\n")
    api.answer = answer
    with dial(gate()) as s, s.makefile("rb") as f:
        s.sendall(GOOD)
        status, head = read_head(f)
        assert status == 200 and head["content-type"] == "text/event-stream"
        n = int(f.readline(), 16)
        assert f.read(n) == b"event: ping\n\n" and not go.is_set()      # the rest does not exist yet
        go.set()
        f.readline()
        assert f.read(int(f.readline(), 16)) == b"event: message_stop\n\n"
        assert f.read(7) == b"\r\n0\r\n\r\n"


@pytest.mark.parametrize("status", [400, 401, 429, 500, 529])
def test_api_errors_pass_unchanged_and_private_headers_do_not(api, gate, status):
    body = b'{"type":"error", "error":{"type":"x","message":"\xc3\xa9"}}'
    api.answer = lambda h, b: api.reply(h, status, body, [
        ("retry-after", "7"), ("x-should-retry", "true"), ("request-id", "req_1"),
        ("anthropic-ratelimit-requests-remaining", "3"), ("Set-Cookie", "s=1"), ("anthropic-organization-id", "org"),
        ("CF-Ray", "r"), ("Location", "http://x"), ("X-Api-Key", SECRET)])
    got = ask(gate(), GOOD)
    assert got[0] == status and got[2] == body
    assert got[1] == {"content-type": "application/json", "content-length": str(len(body)), "retry-after": "7",
                      "x-should-retry": "true", "request-id": "req_1", "anthropic-ratelimit-requests-remaining": "3"}


def test_a_redirect_is_not_followed(api, gate):
    api.answer = lambda h, b: api.reply(h, 307, b"", [("Location", api.url + "/v1/files")])
    got = ask(gate(), GOOD)
    assert got[0] == 502 and len(api.seen) == 1 and "location" not in got[1]


def test_an_answer_cut_short_does_not_look_complete(api, gate):
    def chunked(h, body):
        api.start_stream(h)
        api.chunk(h, b"part")
        h.connection.shutdown(socket.SHUT_RDWR)

    def sized(h, body):
        h.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart")
        h.wfile.flush()
        h.connection.shutdown(socket.SHUT_RDWR)
    g = gate()
    for api.answer in (chunked, sized):
        with dial(g) as s, s.makefile("rb") as f:
            s.sendall(GOOD)
            assert read_head(f)[0] == 200
            rest = f.read()
            assert b"part" in rest and not rest.endswith(b"0\r\n\r\n")
    assert wait_for(lambda: sum("cut short" in x for x in g.lines) == 2), g.lines
    api.answer = lambda h, b: h.wfile.write(b"garbage\r\n\r\n")
    assert ask(g, GOOD)[0] == 502


@pytest.mark.parametrize("half", [False, True])
@pytest.mark.parametrize("streaming", [False, True])
def test_a_client_that_leaves_ends_the_request_upstream(api, gate, half, streaming):
    ended, asked = threading.Event(), threading.Event()

    def answer(h, body):
        if streaming:
            api.start_stream(h)
            api.chunk(h, b"x")
        asked.set()
        h.connection.settimeout(8)
        if h.connection.recv(1) == b"":
            ended.set()
    api.answer = answer
    s = dial(gate())
    s.sendall(GOOD)
    assert asked.wait(5)
    s.shutdown(socket.SHUT_WR) if half else s.close()       # half: what the relay inside makes of a close
    assert ended.wait(5)
    s.close()


def test_slow_clients_and_a_silent_api_run_out_of_time(api, gate, monkeypatch):
    monkeypatch.setattr(mg, "HEAD_S", 0.2)
    monkeypatch.setattr(mg, "BODY_S", 0.2)
    monkeypatch.setattr(mg, "IDLE_S", 0.3)
    monkeypatch.setattr(mg, "UPSTREAM_READ_S", 0.2)
    g = gate()
    assert ask(g, GOOD[:40])[0] == 408
    assert ask(g, GOOD[:-5])[0] == 408
    with dial(g) as s:
        assert s.recv(1) == b""         # idle: closed without a word
    api.answer = lambda h, b: time.sleep(1)
    assert ask(g, GOOD)[0] == 502
    monkeypatch.setattr(mg, "STALL_S", 0.3)
    monkeypatch.setattr(mg, "UPSTREAM_READ_S", 5)
    api.answer = lambda h, b: api.reply(h, 200, b"x" * (20 << 20))
    with dial(g) as s:
        s.sendall(GOOD)                 # and never reads
        assert wait_for(lambda: "up=" in g.lines[-1] and "status=200" in g.lines[-1])


def test_an_api_that_is_down_or_a_credential_that_fails(api, gate):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        got = ask(gate(upstream=mg.Upstream(base=f"http://127.0.0.1:{s.getsockname()[1]}")), GOOD)
    assert got[0] == 502 and "cannot be reached" in message(got)

    def broken():
        raise RuntimeError(f"{SECRET} in /home/u/.claude")
    for secret in (broken, lambda: "", lambda: None, lambda: f"{SECRET}\r\nx: y"):
        got = ask(gate([mg.Credential(PH, "api-key", secret)]), GOOD)
        assert got[0] == 502 and SECRET not in message(got) and "/home" not in message(got)
    assert not api.seen


def test_a_bug_in_the_gate_is_a_500_without_details(api, gate, monkeypatch):
    def boom(*a, **k):
        raise KeyError(SECRET)
    monkeypatch.setattr(mg, "check_request", boom)
    g = gate()
    got = ask(g, GOOD)
    assert got[0] == 500 and SECRET not in message(got)
    monkeypatch.undo()
    assert ask(g, GOOD)[0] == 200


def test_budgets(api, gate):
    g = gate(max_requests=2)
    assert [ask(g, GOOD)[0] for _ in range(3)] == [200, 200, 403] and len(api.seen) == 2
    assert gate()._max_bytes is None        # every turn sends the conversation again: a long session is not cut off
    g = gate(max_bytes=len(BODY) + 5)
    assert [ask(g, GOOD)[0] for _ in range(2)] == [200, 403] and len(api.seen) == 3
    g = gate(model="claude-y")
    assert ask(g, GOOD)[0] == 400 and len(api.seen) == 3


def test_requests_at_once_are_limited_and_places_are_given_back(api, gate, monkeypatch):
    monkeypatch.setattr(mg, "SLOT_S", 0.1)
    go, inside = threading.Event(), threading.Semaphore(0)

    def answer(h, body):
        inside.release()
        go.wait(10)
        api.reply(h, 200, b"{}")
    api.answer = answer
    g = gate(max_concurrent=2)
    got = []
    ts = [threading.Thread(target=lambda: got.append(ask(g, GOOD)[0])) for _ in range(2)]
    for t in ts:
        t.start()
    assert inside.acquire(timeout=5) and inside.acquire(timeout=5)
    busy = ask(g, GOOD)
    assert busy[0] == 429 and busy[1]["x-should-retry"] == "true"
    go.set()
    for t in ts:
        t.join(5)
    assert got == [200, 200]
    assert [ask(g, GOOD)[0] for _ in range(3)] == [200] * 3


def test_too_many_connections(api, gate, monkeypatch):
    monkeypatch.setattr(mg, "MAX_CONNECTIONS", 2)
    g = gate()
    with dial(g), dial(g):
        assert wait_for(lambda: g.stats["connections"] == 2)
        with dial(g) as s, s.makefile("rb") as f:
            assert read_answer(f)[0] == 503
    assert wait_for(lambda: "model-gate-conn" not in gate_threads())
    assert ask(g, GOOD)[0] == 200


def _conn_start(monkeypatch, before):
    """``before()`` runs each time the gate is about to start the thread of a connection."""
    real = threading.Thread.start

    def start(self):
        if self.name == "model-gate-conn":
            before()
        real(self)
    monkeypatch.setattr(threading.Thread, "start", start)


def test_close_while_a_connection_is_being_started(gate, monkeypatch):
    starting = threading.Event()
    _conn_start(monkeypatch, lambda: (starting.set(), time.sleep(0.2)))
    g = gate()
    with dial(g) as s:
        assert starting.wait(5)
        g.close()
        assert s.recv(10) == b"" and gate_threads() in ([], ["model-gate"])


def test_a_connection_whose_thread_cannot_start_is_dropped(gate, monkeypatch):
    fail = [True]

    def before():
        if fail:
            fail.clear()
            raise RuntimeError("can't start new thread")
    _conn_start(monkeypatch, before)
    g = gate()
    with dial(g) as s:
        assert s.recv(10) == b""
    assert ask(g, GOOD)[0] == 200 and g.stats["connections"] == 1


def test_nothing_is_left_open(api, gate):
    g = gate()
    ask(g, GOOD)
    assert wait_for(lambda: gate_threads() == ["model-gate"])
    before = len(os.listdir("/proc/self/fd"))
    api.answer = lambda h, b: api.reply(h, 200, b"{}", [("Connection", "close")])
    for data in (GOOD, wire(req(x=1)), GOOD[:-3], b"x") * 10:
        with dial(g) as s:
            s.sendall(data)
            if data == GOOD:
                s.recv(10)
    assert wait_for(lambda: gate_threads() == ["model-gate"]), gate_threads()
    assert wait_for(lambda: len(os.listdir("/proc/self/fd")) <= before + 2)


@pytest.mark.parametrize("how", ["gate", "socket"])
def test_close_cuts_running_requests_and_frees_the_path(api, gate, how):
    asked = threading.Event()

    def answer(h, body):
        asked.set()
        h.connection.settimeout(5)
        h.connection.recv(1)
    api.answer = answer
    g = gate()
    with dial(g) as s:
        s.sendall(GOOD)
        assert asked.wait(5)
        start = time.monotonic()
        (g if how == "gate" else g.socket).close()      # cage.launch only knows the socket
        assert s.recv(100) == b"" and time.monotonic() - start < 2
    assert wait_for(lambda: not gate_threads() and not os.path.exists(g._path))
    g.close()


def test_close_does_not_answer_a_request_it_cuts(api, gate, monkeypatch):
    """The connection to the API is cut first and the client's a moment later: in between, the request must not be
    answered with a 502 that asks for a retry."""
    asked = threading.Event()

    def answer(h, body):
        asked.set()
        h.connection.settimeout(5)
        h.connection.recv(1)
    api.answer = answer
    g, kill = gate(), mg._kill

    class ClientLast(set):
        def __iter__(self):
            return iter(sorted(super().__iter__(), key=lambda s: s.family == socket.AF_UNIX))

    def slow_for_the_client(sock):
        if sock.family == socket.AF_UNIX:
            time.sleep(0.3)
        kill(sock)
    with dial(g) as s:
        s.sendall(GOOD)
        assert asked.wait(5)
        g._open = ClientLast(g._open)
        monkeypatch.setattr(mg, "_kill", slow_for_the_client)
        g.close()
        assert s.recv(100) == b""


@pytest.mark.filterwarnings("ignore:This process:DeprecationWarning")
def test_a_forked_child_does_not_keep_the_gate_open(api, gate):
    """The launcher forks while requests run: a child holds copies of every socket until it execs."""
    g = gate()
    with dial(g) as s, s.makefile("rb") as f:
        s.sendall(GOOD)
        assert read_answer(f)[0] == 200
        r, w = os.pipe()
        child = os.fork()
        if not child:
            with contextlib.suppress(BaseException):
                os.close(w)
                os.read(r, 1)
            os._exit(0)
        try:
            os.close(r)
            g.close()
            s.settimeout(3)
            assert f.read(1) == b""
            assert wait_for(lambda: not gate_threads())
        finally:
            os.close(w)
            os.waitpid(child, 0)


def test_the_socket_is_private(gate):
    assert os.stat(gate()._path).st_mode & 0o777 == 0o600


def test_the_log_cannot_be_forged_or_flooded(api, gate):
    g = gate()
    ask(g, wire(req(**{"x\n\x1b[31m2026 fake": 1})))
    assert all(c.isprintable() for line in g.lines for c in line)
    with dial(g) as s:
        s.sendall(b"GET /" + b"a" * 5000 + b" HTTP/1.1\r\n\r\n")
        s.recv(100)
    assert wait_for(lambda: len(g.lines) == 2) and len(g.lines[1]) < 500
    for _ in range(400):
        ask(g, b"x\r\n\r\n")
    assert len(g.lines) < 210 and any("every 100th is logged" in line for line in g.lines)


def test_refusals_do_not_silence_the_log_of_what_was_sent(api, gate, monkeypatch):
    """Else a caged command hides its requests: 200 refused ones first, then hang up on every answer."""
    monkeypatch.setattr(mg, "LOG_UNSENT", 3)
    g = gate()
    for _ in range(5):
        ask(g, wire(target="/v1/x"))
    assert wait_for(lambda: len(g.lines) == 3)
    api.answer = lambda h, b: h.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart")
    for _ in range(2):
        with dial(g) as s:
            s.sendall(wire())
            while s.recv(4096):
                pass
    assert wait_for(lambda: len(g.lines) == 5) and all(" up=" in x and "up=0" not in x for x in g.lines[3:]), g.lines
    for _ in range(4):                      # a body that never arrives in full was not sent either
        with dial(g) as s:
            s.sendall(wire(length=5000))
    assert wait_for(lambda: g._unsent == 9) and len(g.lines) == 5


@pytest.mark.parametrize("kw", [
    {"base": "http://api.anthropic.com"}, {"base": "https://u:p@api.anthropic.com"}, {"base": "https://x/v1"},
    {"base": "ftp://x"}, {"proxy": "socks5://user:hunter2@127.0.0.1:1080"}, {"proxy": "http://user:hun#ter2@h:1"},
    {"proxy": "http://user:hunter2@h:port"}, {"cafile": "/nonexistent"}])
def test_unusable_settings_are_named_without_the_password(tmp_path, kw):
    with pytest.raises(mg.GateError) as e:
        mg.serve(str(tmp_path / "s"), CREDS, upstream=mg.Upstream(**kw))
    assert "hun" not in str(e.value) and not (tmp_path / "s").exists()
    assert "hun" not in repr(mg.Upstream(**kw))


def test_credentials_are_checked_and_not_printed(tmp_path):
    for creds in ([], [mg.Credential("short", "api-key", lambda: "x")], [mg.Credential(PH, "other", lambda: "x")]):
        with pytest.raises(mg.GateError):
            mg.serve(str(tmp_path / "s"), creds)
    assert PH not in repr(CREDS)
    assert mg.new_placeholder() != mg.new_placeholder()


# -- TLS and the user's own proxy ----------------------------------------------------------------
@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    crt = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
           .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
           .not_valid_after(now + datetime.timedelta(days=1))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
           .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
    path = tmp_path_factory.mktemp("cert") / "c.pem"
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()) + crt.public_bytes(serialization.Encoding.PEM))
    return str(path)


def server_ctx(cert) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert)
    return ctx


@pytest.fixture
def tls_api(cert):
    a = Api(server_ctx(cert))
    yield a
    a.close()


class Proxy:
    """A CONNECT proxy, over TLS if given a context."""

    def __init__(self, ctx=None, status=200):
        self.heads, self.ctx, self.status = [], ctx, status
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        with contextlib.suppress(OSError):
            c.settimeout(10)
            if self.ctx:
                c = self.ctx.wrap_socket(c, server_side=True)
            head = b""
            while not head.endswith(b"\r\n\r\n"):
                head += c.recv(1)
            self.heads.append(head.decode())
            c.sendall(f"HTTP/1.1 {self.status} x\r\nX: {SECRET}\r\n\r\n".encode())
            if self.status != 200:
                c.close()
                return
            up = socket.create_connection(("127.0.0.1", int(head.split()[1].rpartition(b":")[2])))
            # one thread: an SSLSocket is not used from two at once
            import select
            up.setblocking(True)
            while True:
                if not (self.ctx and c.pending()):
                    ready = select.select([c, up], [], [], 10)[0]
                else:
                    ready = [c]
                for a, b in ((c, up), (up, c)):
                    if a in ready:
                        data = a.recv(65536)
                        if not data:
                            up.close()
                            c.close()
                            return
                        b.sendall(data)

    def close(self):
        self.sock.close()


def test_tls_is_verified(tls_api, gate, cert):
    base = f"https://localhost:{tls_api.port}"
    assert ask(gate(upstream=mg.Upstream(base=base, cafile=cert)), GOOD)[0] == 200
    got = ask(gate(upstream=mg.Upstream(base=base)), GOOD)
    assert got[0] == 502 and "certificate" in message(got)
    got = ask(gate(upstream=mg.Upstream(base=f"https://127.0.0.1:{tls_api.port}", cafile=cert)), GOOD)   # wrong name
    assert got[0] == 502 and "certificate" in message(got)
    assert len(tls_api.seen) == 1


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_the_users_proxy_carries_a_tunnel_and_sees_no_key(tls_api, gate, cert, scheme):
    proxy = Proxy(server_ctx(cert) if scheme == "https" else None)
    big = b"y" * 300_000

    def answer(h, body):
        tls_api.start_stream(h)
        for _ in range(4):
            tls_api.chunk(h, big)
        h.wfile.write(b"0\r\n\r\n")
    tls_api.answer = answer
    try:
        g = gate(upstream=mg.Upstream(base=f"https://localhost:{tls_api.port}", cafile=cert,
                                      proxy=f"{scheme}://us%40er:p%2Fw@localhost:{proxy.port}"))
        raw = json.dumps(user({"type": "text", "text": "z" * 500_000})).encode()
        got = ask(g, wire(raw))
        assert got[0] == 200 and got[2] == big * 4 and tls_api.seen[0][2] == raw
        head = proxy.heads[0]
        assert head.startswith(f"CONNECT localhost:{tls_api.port} HTTP/1.1\r\n") and SECRET not in head
        assert base64.b64encode(b"us@er:p/w").decode() in head
    finally:
        proxy.close()


def test_a_proxy_that_refuses(tls_api, gate, cert):
    proxy = Proxy(status=407)
    try:
        got = ask(gate(upstream=mg.Upstream(base=f"https://localhost:{tls_api.port}", cafile=cert,
                                            proxy=f"http://u:hunter2@127.0.0.1:{proxy.port}")), GOOD)
        assert got[0] == 502 and "407" in message(got) and got[1]["x-should-retry"] == "false"
        assert "hunter2" not in message(got) and SECRET not in message(got) and not tls_api.seen
    finally:
        proxy.close()


# -- The contract with the CLI that ships with the SDK -------------------------------------------
INSIDE = """
import subprocess, sys
from blackwall import cage
cage._loopback_up()
srv = cage.listen_tcp(18081)
cage.serve_tcp_to_unix(srv, sys.argv[1])
sys.exit(subprocess.run(sys.argv[2:], stdin=subprocess.DEVNULL, timeout=50).returncode)
"""
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")


def sse(*events) -> bytes:
    return "".join(f"event: {t}\ndata: {json.dumps({'type': t, **d})}\n\n" for t, d in events).encode()


@pytest.mark.parametrize("kind, experimental, model, thinking", [
    ("api-key", False, "claude-sonnet-5-5", True), ("oauth", False, "claude-sonnet-5-5", True),
    ("api-key", True, "claude-sonnet-5-5", True), ("api-key", False, "claude-sonnet-4-6", False),
    ("oauth", False, "claude-haiku-4-5", False), ("api-key", False, "claude-opus-4-6", False),
    ("api-key", False, "claude-sonnet-4-6[1m]", True)])
def test_the_bundled_cli_works_through_the_gate(api, gate, tmp_path, kind, experimental, model, thinking):
    """Real CLI, no network (own namespace), fake API: a tool turn that reads an image, then an answer.
    Run again whenever the SDK is upgraded: a field the new CLI adds shows up here as a 400."""
    sdk = pytest.importorskip("claude_agent_sdk")
    cli = Path(sdk.__file__).parent / "_bundled" / "claude"
    if not cli.exists() or not shutil.which("unshare") or subprocess.run(["unshare", "-rn", "true"]).returncode:
        pytest.skip("needs the bundled CLI and unprivileged namespaces")
    (tmp_path / "home").mkdir()
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "a.png").write_bytes(PNG)

    def answer(h, body):
        last = json.dumps(json.loads(body)["messages"])
        block, delta, stop = (
            ({"type": "text", "text": ""}, {"type": "text_delta", "text": "all-done"}, "end_turn") if "tool_result" in last
            else ({"type": "tool_use", "id": "toolu_1", "name": "Read", "input": {}},
                  {"type": "input_json_delta", "partial_json": json.dumps({"file_path": str(tmp_path / "work" / "a.png")})},
                  "tool_use"))
        out = sse(("message_start", {"message": {
            "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-sonnet-5-5", "content": [],
            "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}}),
            ("content_block_start", {"index": 0, "content_block": block}),
            ("content_block_delta", {"index": 0, "delta": delta}), ("content_block_stop", {"index": 0}),
            ("message_delta", {"delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 2}}),
            ("message_stop", {}))
        api.reply(h, 200, out, [("content-type", "text/event-stream")])
    api.answer = answer
    g = gate()
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path / "home"), "PYTHONPATH": str(Path(mg.__file__).parents[1]),
           "ANTHROPIC_BASE_URL": "http://127.0.0.1:18081", "DISABLE_TELEMETRY": "1",
           "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
           **({"ANTHROPIC_API_KEY": PH} if kind == "api-key" else {"CLAUDE_CODE_OAUTH_TOKEN": OPH}),
           **({} if experimental else {"CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS": "1"})}
    r = subprocess.run(["unshare", "-rn", sys.executable, "-c", INSIDE, g._path, str(cli), "-p", "look at a.png",
                        "--model", model, "--allowedTools", "Read",
                        *([] if thinking else ["--settings", '{"alwaysThinkingEnabled": false}'])],
                       env=env, cwd=tmp_path / "work", capture_output=True, text=True, timeout=60)
    assert "all-done" in r.stdout, (r.stdout[-500:], r.stderr[-500:], g.lines)
    assert len(api.seen) >= 2 and b'"type":"image"' in api.seen[-1][2], g.lines
    if not experimental:                # otherwise it drops the betas the gate refuses, and goes on
        assert g.stats["refused"] == 0, g.lines
    first = json.loads(api.seen[0][2])
    assert ("temperature" in first) is not thinking, sorted(first)
    beta = next(v for k, v in api.seen[0][1] if k.lower() == "anthropic-beta")
    assert ("context-1m-2025-08-07" in beta) is model.endswith("[1m]")
    want = ("x-api-key", SECRET) if kind == "api-key" else ("authorization", f"Bearer {OSECRET}")
    assert all(want in [(k.lower(), v) for k, v in head] for _, head, _ in api.seen)
