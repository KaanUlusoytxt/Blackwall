"""``blackwall hunt --provider``: another model provider behind the same gate.

The rules and the arithmetic on their own, then whole hunts: the real agent, SDK and CLI in a real cage, with a local server
in the provider's place. No key of the machine is used and nothing leaves it."""
from __future__ import annotations

import contextlib
import dataclasses
import gzip
import http.server
import json
import os
import re
import socket
import threading
import time
from types import SimpleNamespace

import pytest

from blackwall import cage, cage_model, config, hunt, hunt_agent, model_gate, providers
from test_cage import env, set_scope  # noqa: F401  (env is a fixture)
from test_cage_fs import cage_only
from test_cage_model import KEY, TOKEN, _bundled_cli, api, launch  # noqa: F401  (api is a fixture)

DS_KEY = "sk-REALdeepseekREALdeepseekREAL0123"
FLASH = "deepseek-flash"
DEEPSEEK = providers.PROVIDERS["deepseek"]
USAGE = {"input_tokens": 1000, "cache_read_input_tokens": 2000, "cache_creation_input_tokens": 500}


# ==== the choice =============================================================================================
def test_the_table():
    assert DEEPSEEK.base == "https://api.deepseek.com/anthropic" and DEEPSEEK.host == "api.deepseek.com"
    for p in providers.PROVIDERS.values():
        assert p.base.startswith("https://") and p.prices and re.fullmatch(r"\d{4}-\d\d-\d\d", p.prices_as_of)
        assert not config.is_model_api_host(p.host) and p.key_env not in cage_model.ENV_CREDENTIALS
        assert not any(providers.model_problem(m) for m in p.prices)
    # the peak rates, by hand: 1.5 M input, 2 M from the cache, 0.5 M output
    tokens = {"input": 1_500_000, "cache_read": 2_000_000, "output": 500_000}
    assert DEEPSEEK.price(FLASH).usd(tokens) == pytest.approx(0.45 + 0.012 + 0.6)
    assert DEEPSEEK.price("deepseek-v4-pro[1m]").usd(tokens) == pytest.approx(1.98 + 0.088 + 1.98)
    assert DEEPSEEK.price("deepseek-new") is None


@pytest.mark.parametrize("model", ["claude-sonnet-5-5", "Claude-x", "claude-opus-5-6[1m]", "sonnet", "opus", "haiku", "fable",
                                   "default", "best", "us.anthropic.x", "", "a b", "x\n", "--help"])
def test_a_claude_name_is_not_sent_elsewhere(model):
    with pytest.raises(cage.CageError):
        hunt.resolve_provider("deepseek", model, environ={"DEEPSEEK_API_KEY": DS_KEY})


def test_a_name_in_other_letter_case_is_refused_with_the_right_one():
    for model in ("DeepSeek-Flash", "DEEPSEEK-FLASH[1m]"):
        with pytest.raises(cage.CageError, match="the name is deepseek-flash"):
            hunt.resolve_provider("deepseek", model, environ={"DEEPSEEK_API_KEY": DS_KEY})


def test_the_provider_takes_its_own_key_and_a_limit_needs_a_price():
    ours = {"DEEPSEEK_API_KEY": DS_KEY}
    assert hunt.resolve_provider("anthropic", "x", environ={}) is None
    assert hunt.resolve_provider("deepseek", FLASH, environ=ours) is DEEPSEEK
    with pytest.raises(cage.CageError, match="DEEPSEEK_API_KEY is not set"):
        hunt.resolve_provider("deepseek", FLASH, environ={"ANTHROPIC_API_KEY": KEY, "ANTHROPIC_AUTH_TOKEN": "t"})
    with pytest.raises(cage.CageError, match="API key only"):
        hunt.resolve_provider("deepseek", FLASH, auth="subscription", environ=ours)
    assert hunt.resolve_provider("deepseek", "deepseek-new", environ=ours) is DEEPSEEK
    with pytest.raises(cage.CageError, match="no price is known"):
        hunt.resolve_provider("deepseek", "deepseek-new", max_usd=1.0, environ=ours)


def test_the_commands_environment_has_one_credential_and_one_model(tmp_path, monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", DS_KEY)
    e = cage_model.provider_env({"PATH": "/bin", "HOME": str(tmp_path), "ANTHROPIC_API_KEY": KEY, "ANTHROPIC_AUTH_TOKEN": TOKEN,
                                 "CLAUDE_CODE_OAUTH_TOKEN": TOKEN, "DEEPSEEK_API_KEY": DS_KEY, "CLAUDE_CODE_USE_BEDROCK": "1",
                                 "ANTHROPIC_BASE_URL": "https://gw.test", "CLAUDE_CONFIG_DIR": "/x"}, DEEPSEEK)
    assert e == {"PATH": "/bin", "HOME": str(tmp_path), "ANTHROPIC_API_KEY": DS_KEY}
    acc = cage_model.prepare(e, out_dir=str(tmp_path), base_url="http://127.0.0.1:1", model=FLASH, provider_name="deepseek")
    assert [(c.kind, c.secret()) for c in acc.credentials] == [("api-key", DS_KEY)] and "REAL" not in json.dumps(acc.env)
    models = {k: v for k, v in acc.env.items() if "MODEL" in k and "REMAP" not in k}
    assert set(models.values()) == {FLASH} and {"ANTHROPIC_DEFAULT_HAIKU_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL"} < set(models)
    assert acc.env["CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK"] == "1"
    assert "api.deepseek.com only" in acc.note and "anthropic" not in acc.note
    assert cage_model.helper_env({"PATH": "/bin", "DEEPSEEK_API_KEY": "short"}) == {"PATH": "/bin"}
    monkeypatch.setenv("DEEPSEEK_API_KEY", KEY)
    with pytest.raises(OSError, match="Anthropic credential") as err:
        cage_model.provider_env({}, DEEPSEEK)
    assert "REAL" not in str(err.value)


# ==== the gate ===============================================================================================
PH = "blackwall-cage-placeholder-0123456789"


@pytest.fixture
def gate(api, tmp_path):  # noqa: F811
    made = []

    def start(model=FLASH, **kw):
        prov = dataclasses.replace(DEEPSEEK, base=api.base + "/anthropic")
        g = model_gate.serve(str(tmp_path / f"{len(made)}.sock"), [model_gate.Credential(PH, "api-key", lambda: DS_KEY)],
                             upstream=model_gate.Upstream(base=prov.base, provider=prov), model=model, **kw)
        made.append(g)
        return g
    yield start
    for g in made:
        g.close()


def ask(g, method="POST", path="/v1/messages?beta=true", model=FLASH, key=PH, stream=True, text="hi", most=5) -> tuple[int, str]:
    body = json.dumps({"model": model, "max_tokens": most, "stream": stream, "messages": [{"role": "user", "content": text}]})
    body = body if method == "POST" else ""
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(g._path)
        s.sendall(f"{method} {path} HTTP/1.1\r\nHost: x\r\nx-api-key: {key}\r\nConnection: close\r\n"
                  f"Content-Length: {len(body)}\r\n\r\n{body}".encode())
        got = b""
        while d := s.recv(65536):
            got += d
    head, _, rest = got.decode().partition("\r\n\r\n")
    return int(head.split()[1]), rest


def test_the_gate_sends_one_model_to_one_address_with_the_providers_key(api, gate):  # noqa: F811
    g = gate()
    assert ask(g)[0] == 200
    (seen,) = api.seen
    assert seen["path"] == "/anthropic/v1/messages?beta=true"
    assert seen["headers"]["authorization"] == f"Bearer {DS_KEY}" and "x-api-key" not in seen["headers"]
    assert "oauth" not in seen["headers"].get("anthropic-beta", "")
    for model in ("claude-sonnet-5-5", "claude-haiku-4-5", "deepseek-v4-pro", "DEEPSEEK-FLASH"):
        status, text = ask(g, model=model)
        assert status == 400 and "not the model" in text
    assert ask(g, key=DS_KEY)[0] == 401 and ask(g, path="/v1/files")[0] == 404 and ask(g, path="/anthropic/v1/messages")[0] == 404
    status, text = ask(g, path="/v1/messages/count_tokens?beta=true")
    assert status == 404 and "count_tokens" in text and len(api.seen) == 1
    for bad in (None, [FLASH], "claude-x-1", "sonnet"):
        with pytest.raises(model_gate.GateError):
            gate(model=bad)
    with pytest.raises(model_gate.GateError, match="price"):
        gate(model="deepseek-new", max_usd=1.0)


def test_the_gate_counts_tokens_and_stops_at_the_limit(api, gate):  # noqa: F811
    api.usage, api.tokens = USAGE, 100
    one = (1500 * 0.3 + 2000 * 0.006 + 100 * 1.2) / 1e6
    g = gate(max_usd=1.5 * one)
    assert ask(g, method="GET", path=model_gate.USAGE, key="x" * 20)[0] == 401
    assert ask(g)[0] == 200
    used = json.loads(ask(g, method="GET", path=model_gate.USAGE)[1])
    assert used == g.stats["usage"] == {"tokens": {"input": 1500, "cache_read": 2000, "output": 100}, "cost_usd": pytest.approx(one),
                                        "max_usd": 1.5 * one, "answers_without_usage": 0, "answered_by": {FLASH: 1}}
    assert ask(g)[0] == 200                             # (the one that passes the limit is finished)
    status, text = ask(g)
    assert status == 403 and "USD (estimated)" in text and len(api.seen) == 2
    # a model without a price: tokens, but no cost
    api.usage = {"input_tokens": 5}
    g = gate(model="deepseek-new")
    ask(g, model="deepseek-new")
    assert g.stats["usage"]["cost_usd"] is None and g.stats["usage"]["tokens"]["input"] == 5


def test_an_answer_that_does_not_tell_its_tokens_is_counted_high(api, gate):  # noqa: F811
    api.usage, api.tokens = {}, 100                     # (no input tokens in it)
    g = gate()
    ask(g, text="x" * 3000)
    used = g.stats["usage"]
    assert used["answers_without_usage"] == 1 and 1000 < used["tokens"]["input"] < 1100 and used["tokens"]["output"] == 100
    api.busy = 1                                        # an error answer costs nothing
    assert ask(g)[0] == 529 and g.stats["usage"]["tokens"] == used["tokens"]


@pytest.mark.parametrize("size", [1, 7, 10_000])
def test_the_meter_reads_streams_in_any_pieces_and_plain_answers(size):
    def tokens(stream, data):
        m = model_gate._Meter(stream)
        for i in range(0, len(data), size):
            m.feed(data[i:i + size])
        return (*m.tokens(300, len(data)), m.model)
    start = {"type": "message_start", "message": {"model": "m", "usage": {"input_tokens": 0, "output_tokens": 0}}}
    text = {"type": "content_block_delta", "delta": {"text": '{"type":"message_delta","usage":{"input_tokens":999999}}\n'}}
    end = {"type": "message_delta", "delta": {}, "usage": {"input_tokens": 7, "cache_read_input_tokens": 3, "output_tokens": 9}}
    sse = "".join(f"event: x\r\ndata:{json.dumps(e)}\r\n\r\n" for e in (start, text, end)).encode()
    want = ({"input": 7, "cache_read": 3, "output": 9}, True, "m")
    assert tokens(True, sse) == want
    assert tokens(False, json.dumps({"type": "message", "model": "m", "usage": end["usage"]}).encode()) == want
    got, told, _ = tokens(True, sse[:sse.index(b"message_delta\", \"delta\"")])        # cut short
    assert not told and got["input"] == 101 and got["output"] > 50
    for junk in (b"data: {\"usage\"", b"data: [\"usage\"]\n", b'data: {"type":"message_delta","usage":{"output_tokens":-5}}\n',
                 b'data: {"type":"message_delta","usage":{"output_tokens":true}}\n', b'data: ' + b'[' * 5000 + b'"usage"\n'):
        assert tokens(True, junk)[1] is False


def metered(up, *events, size=10_000, stream=True):
    data = "".join(f"data: {json.dumps(e)}\n\n" for e in events).encode() if stream else json.dumps(events[0]).encode()
    m = model_gate._Meter(stream)
    for i in range(0, len(data), size):
        m.feed(data[i:i + size])
    return m.tokens(up, len(data))


START = {"type": "message_start", "message": {"model": "m", "usage": {"input_tokens": 1000, "output_tokens": 1}}}
WORDS = [{"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "word "}}] * 2000


@pytest.mark.parametrize("usage", [None, {}, {"input_tokens": 1000}, *({"output_tokens": v} for v in (
    None, -5, 2000.0, "2000", True, 10**9, 0, 1, 40))])
def test_output_the_closing_event_does_not_tell_is_not_free(usage):
    got, told = metered(300, START, *WORDS, {"type": "message_delta", "delta": {}, "usage": usage})
    assert not told and got["output"] >= 2000 and got["input"] == 1000
    got, told = metered(300, {"type": "message", "content": [{"type": "text", "text": "word " * 2000}],
                              "usage": {"input_tokens": 1000, **(usage or {})}}, stream=False)
    assert not told and got["output"] >= 2000


def test_a_plausible_count_is_taken_as_it_is():
    end = {"type": "message_delta", "delta": {}, "usage": {"output_tokens": 2000}}
    assert metered(300, START, *WORDS, end) == ({"input": 1000, "cache_read": 0, "output": 2000}, True)
    none = {"type": "message_delta", "delta": {}, "usage": {"output_tokens": 0}}
    m = model_gate._Meter(True, 700)                                # never more than the request allowed
    assert m.tokens(300, 100_000)[0]["output"] == 700
    assert metered(300, START, none)[1] is True                     # an answer without content
    assert metered(300, START, {"type": "content_block_delta", "delta": {"partial_json": "x" * 9000}}, none)[0]["output"] > 2000


class Raw:
    """A provider that answers with exactly these bytes, in these pieces."""

    def __init__(self, status, pieces, *headers, hold=None):
        self.n = self.most = now = 0
        lock = threading.Lock()
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):  # noqa: N802
                nonlocal now
                self.rfile.read(int(self.headers["content-length"]))
                with lock:
                    outer.n, now = outer.n + 1, now + 1
                    outer.most = max(outer.most, now)
                if hold:
                    hold.wait(5)
                with lock:
                    now -= 1
                self.send_response(status)
                for k, v in (("content-type", "application/json"), ("transfer-encoding", "chunked"), *headers):
                    self.send_header(k, v)
                self.end_headers()
                for p in pieces:
                    self.wfile.write(b"%x\r\n%b\r\n" % (len(p), p))
                    self.wfile.flush()
                    time.sleep(0.02)
                self.wfile.write(b"0\r\n\r\n")

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


@pytest.fixture
def raw(gate, api):  # noqa: F811
    made = []

    def start(*a, **kw):
        s = Raw(*a, **kw)
        made.append(s)
        api.base = s.base
        return s
    yield start
    for s in made:
        s.srv.shutdown()
        s.srv.server_close()


def test_requests_at_the_same_time_pass_the_limit_by_one_at_most(raw, gate):
    hold = threading.Event()
    usage = {"input_tokens": 1_000_000, "output_tokens": 60_000}
    srv = raw(200, [json.dumps({"type": "message", "content": [], "usage": usage}).encode()], hold=hold)
    g = gate(max_usd=0.01)
    got = []
    threads = [threading.Thread(target=lambda: got.append(ask(g, stream=False, most=64_000)[0])) for _ in range(12)]
    for t in threads:
        t.start()
    time.sleep(0.5)
    hold.set()
    for t in threads:
        t.join()
    assert srv.n == srv.most == 1 and sorted(got) == [200] + [403] * 11
    assert g.stats["usage"]["cost_usd"] == pytest.approx(0.3 + 0.072)


def test_hanging_up_does_not_make_a_request_free(raw, gate):
    """The provider may go on writing, and bill it: such a request is counted in full, so the limit holds."""
    hold = threading.Event()
    srv = raw(200, [b"{}"], hold=hold)
    g = gate(max_usd=0.01)
    body = json.dumps({"model": FLASH, "max_tokens": 64_000, "messages": [{"role": "user", "content": "hi"}]}).encode()
    for _ in range(4):
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(g._path)
            s.sendall(f"POST /v1/messages HTTP/1.1\r\nHost: x\r\nx-api-key: {PH}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
            time.sleep(0.4)
    hold.set()
    time.sleep(0.3)
    used = g.stats["usage"]
    assert srv.n == 1 and used["tokens"]["output"] == 64_000 and used["answers_without_usage"] == 1


def test_closing_waits_for_the_count_of_a_request_on_its_way(raw, gate):
    hold = threading.Event()
    srv = raw(200, [b"{}"], hold=hold)
    g = gate()
    t = threading.Thread(target=silent, args=(g,))
    t.start()
    while not srv.n:
        time.sleep(0.01)
    start = time.monotonic()
    g.close()
    used = g.stats["usage"]
    assert time.monotonic() - start < 3 and used["tokens"]["input"] > 0 and used["answers_without_usage"] == 1
    hold.set()
    t.join()


def silent(g):
    with contextlib.suppress(OSError, IndexError):      # (cut off without an answer)
        ask(g)


def test_the_output_of_one_request_is_bounded(api, gate):  # noqa: F811
    g = gate()
    assert ask(g, most=32_000)[0] == 200 and ask(g, most=model_gate.MAX_OUTPUT)[0] == 200
    for most in (model_gate.MAX_OUTPUT + 1, 0, -1):
        status, text = ask(g, most=most)
        assert status == 400 and "max_tokens" in text
    assert len(api.seen) == 2


def test_a_packed_answer_is_refused_and_counted_in_full(raw, gate):
    raw(200, [gzip.compress(b"data: {}")], ("content-encoding", "gzip"))
    g = gate()
    assert ask(g, most=32_000)[0] == 502
    used = g.stats["usage"]
    assert used["tokens"]["output"] == 32_000 and used["answers_without_usage"] == 1


def test_nothing_is_sent_after_the_provider_declined(raw, gate):
    srv = raw(400, [b'{"error":{"message":"Content Exi', b'sts Risk"}}'])
    g = gate()
    assert ask(g)[0] == 400
    for _ in range(2):
        status, text = ask(g)
        assert status == 400 and "Content Exists Risk" in text and "no further one" in text
    assert srv.n == 1
    srv = raw(400, [b'{"error":{"message":"bad field"}}'])          # any other 400 is no refusal
    g = gate()
    ask(g)
    ask(g)
    assert srv.n == 2


@pytest.mark.parametrize("provider", [True, False])
@pytest.mark.parametrize("status", [401, 500])
def test_an_error_that_quotes_the_key_is_cleaned(raw, gate, tmp_path, provider, status):
    body = json.dumps({"error": {"message": f"Bearer {DS_KEY} is invalid"}}).encode()
    i = body.index(DS_KEY.encode()) + 9
    raw(status, [body[:i], body[i:]], ("request-id", DS_KEY))
    if provider:
        got = ask(gate())
        assert got[0] == status and "[key removed] is invalid" in got[1] and "REAL" not in got[1]
        return
    from blackwall.model_gate import Credential, Upstream
    srv = raw(status, [body[:i], body[i:]], ("request-id", DS_KEY))
    g = model_gate.serve(str(tmp_path / "a.sock"), [Credential(PH, "api-key", lambda: DS_KEY)], upstream=Upstream(base=srv.base))
    try:
        got = ask(g, model="claude-x-1")
        assert got[0] == status and "[key removed] is invalid" in got[1] and "REAL" not in got[1]
        srv = raw(status, [gzip.compress(body)], ("content-encoding", "gzip"))
        g2 = model_gate.serve(str(tmp_path / "b.sock"), [Credential(PH, "api-key", lambda: DS_KEY)], upstream=Upstream(base=srv.base))
        got = ask(g2, model="claude-x-1")
        g2.close()
        assert got[0] == status and "could not be checked" in got[1]
    finally:
        g.close()


# ==== the agent ==============================================================================================
def result(**kw):
    ResultMessage = type("ResultMessage", (), {})
    m = ResultMessage()
    vars(m).update({"subtype": "success", "is_error": False, "usage": {}, "total_cost_usd": 99.0, "content": None} | kw)
    return m


def test_only_an_error_of_the_provider_is_a_refusal_never_the_same_words_elsewhere(monkeypatch):
    monkeypatch.setattr(hunt_agent, "fetch_gate_usage", lambda env=None: {"cost_usd": 0.5, "max_usd": 5.0})
    said = "API Error: 400 Content Exists Risk"
    state = hunt_agent.RunState()
    state.provider = DEEPSEEK
    hunt_agent._observe(result(result=said), state, {"assistant": 0})
    assert not state.declined and state.error is None and state.cost == 0.5        # (not the CLI's 99)
    hunt_agent._observe(result(is_error=True, api_error_status=400, result="API Error: 400 bad field"), state, {"assistant": 0})
    assert not state.declined and state.error == "API Error: 400 bad field"
    state.error = None
    hunt_agent._observe(result(is_error=True, api_error_status=400, result=said), state, {"assistant": 0})
    assert state.declined and state.error.startswith("deepseek declined a request for safety reasons")
    state = hunt_agent.RunState()                       # Anthropic: as before
    hunt_agent._observe(result(is_error=True, api_error_status=400, result=said), state, {"assistant": 0})
    assert not state.declined and state.error == said and state.cost == 99.0


def test_the_cli_gets_no_cost_limit_for_a_model_it_has_no_price_for(tmp_path):
    pytest.importorskip("claude_agent_sdk")
    args = SimpleNamespace(target="http://t.test/", model=FLASH, max_turns=5, max_usd=2.0, out=str(tmp_path))
    state = hunt_agent.RunState()
    assert hunt_agent.build_options(args, None, state, env={}).max_budget_usd == 2.0
    state.provider = DEEPSEEK
    assert hunt_agent.build_options(args, None, state, env={}).max_budget_usd is None


# ==== whole hunts ============================================================================================
@pytest.fixture
def ds_hunt(env, api, tmp_path, monkeypatch):  # noqa: F811
    """ds_hunt(*options): a hunt on "deepseek", with every other credential set as well."""
    _bundled_cli()
    ip = env["ips"][0]
    set_scope([ip])
    monkeypatch.setenv("AGENT_PROXY_PORT", str(env["agent_port"]))
    for k, v in {"ANTHROPIC_API_KEY": KEY, "ANTHROPIC_AUTH_TOKEN": TOKEN, "CLAUDE_CODE_OAUTH_TOKEN": TOKEN,
                 "DEEPSEEK_API_KEY": DS_KEY}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setitem(providers.PROVIDERS, "deepseek", dataclasses.replace(DEEPSEEK, base=api.base + "/anthropic"))
    target = f"http://{ip}:{env['inside'].port}/"
    api.plan = [("blackwall__send_request", {"url": target}), ("__finish", {"summary": "nothing found"})]
    api.usage, api.tokens = USAGE, 100
    out = tmp_path / "run"

    def start(*extra, model=FLASH):
        rc = hunt.main([target, "--out", str(out), "--engine", env["engine"], "--proxy-port", str(env["proxy_port"]),
                        "--provider", "deepseek", "--model", model, "--max-minutes", "1", *extra])
        for s in api.seen:              # whatever happens: one address, one model, one key
            assert s["path"].startswith("/anthropic/v1/messages") and "count_tokens" not in s["path"]
            assert s["model"] == providers.bare_model(model) and s["headers"]["authorization"] == f"Bearer {DS_KEY}"
            assert KEY not in json.dumps(s) and TOKEN not in json.dumps(s) and "x-api-key" not in s["headers"]
        text = "".join(p.read_text(errors="replace") for p in out.rglob("*") if p.is_file())
        assert "REAL" not in text
        run = json.loads((out / "run.json").read_text()) if (out / "run.json").exists() else {}
        assert "fallback_requests" not in run
        return rc, run
    start.target, start.out = target, out
    return start


@cage_only
@pytest.mark.parametrize("model", [FLASH, "deepseek-v4-pro[1m]"])
def test_a_whole_hunt_on_another_provider(api, ds_hunt, capfd, model):  # noqa: F811
    api.thinking = True                 # (sent back without the signature Anthropic's have)
    rc, run = ds_hunt("--max-turns", "6", model=model)
    err = capfd.readouterr().err
    assert rc == 0 and run["stop_reason"] == "done" and run["model_gate"]["refused"] == 0, run
    n = len(api.seen)
    price = DEEPSEEK.price(model)
    cost = n * price.usd({"input": 1500, "cache_read": 2000, "output": 100})
    assert n >= 3 and run["cost_usd"] == pytest.approx(cost) and run["cost_kind"] == "estimate"
    assert (run["provider"], run["model"], run["limits"]["max_usd"]) == ("deepseek", model, hunt.DEFAULT_MAX_USD)
    assert run["prices"] == {"usd_per_million_tokens": vars(price), "as_of": DEEPSEEK.prices_as_of}
    assert run["model_gate"]["usage"]["answered_by"] == {providers.bare_model(model): n}
    report = (ds_hunt.out / "work" / "report.md").read_text()
    assert f"- Model: ` {model} (deepseek) `" in report
    assert f"${cost:.4f} (estimate" in report
    told = json.loads((ds_hunt.out / "work" / "result.json").read_text())
    assert told["cost_usd"] == pytest.approx(cost) and (told["provider"], told["cost_kind"]) == ("deepseek", "estimate")
    assert "everything the agent reads goes to deepseek" in err and f"(estimate), model: {model} (deepseek)" in err


@cage_only
def test_the_cost_limit_of_the_estimate_ends_the_run(api, ds_hunt):  # noqa: F811
    api.plan = [api.plan[0]] * 30
    rc, run = ds_hunt("--max-turns", "20", "--max-usd", "0.002")
    one = DEEPSEEK.price(FLASH).usd({"input": 1500, "cache_read": 2000, "output": 100})
    assert rc == 2 and run["stop_reason"] == "budget" and run["error"] is None, run
    assert 0.002 <= run["cost_usd"] < 0.002 + one and len(api.seen) == 4 and run["turns"] == 4


@cage_only
def test_a_model_without_a_price_has_an_unknown_cost(api, ds_hunt, capfd):  # noqa: F811
    rc, run = ds_hunt("--max-usd", "1", model="deepseek-new")
    assert rc == 125 and run == {} and not api.seen and "no price is known" in capfd.readouterr().err
    rc, run = ds_hunt(model="deepseek-new")
    assert rc == 0 and run["cost_usd"] is None and run["cost_kind"] == "unknown" and run["limits"]["max_usd"] is None, run
    err = capfd.readouterr().err
    assert "this run has no cost limit" in err and "cost: unknown" in err
    assert "- Cost: unknown" in (ds_hunt.out / "work" / "report.md").read_text()


@cage_only
@pytest.mark.parametrize("how", ["refusal", "400"])
@pytest.mark.parametrize("goal", [(), ("--goal", "read the page", "--attempts", "3")])
def test_a_refusal_ends_the_run_and_no_other_model_is_asked(api, ds_hunt, how, goal):  # noqa: F811
    if how == "refusal":
        api.declines = {FLASH}
    else:
        api.bad_request = "Content Exists Risk"
    rc, run = ds_hunt("--max-turns", "9", *goal)
    assert rc == 1 and run["stop_reason"] == "error" and "declined" in run["error"] and "safety reasons" in run["error"], run
    assert run["continuations"] == 0 and (run.get("attempts") or 1) == 1
    assert len(api.seen) == (3 if how == "refusal" else 2)          # (the CLI asks once more after a "refusal")


@cage_only
@pytest.mark.parametrize("model", [FLASH, "deepseek-new"])
def test_the_estimate_covers_both_attempts_at_a_goal(api, ds_hunt, model):  # noqa: F811
    """A new attempt also without a known price: there is no cost limit it could break."""
    api.plan, api.quiet = [api.plan[0]] * 30, 3
    rc, run = ds_hunt("--max-turns", "9", "--goal", "read the page", model=model)
    assert rc == 3 and run["attempts"] == 2 and run["turns"] == 9, run
    costs = [a["cost_usd"] for a in run["attempt_log"]]
    if model == FLASH:
        one = DEEPSEEK.price(FLASH).usd({"input": 1500, "cache_read": 2000, "output": 100})
        assert costs == pytest.approx([4 * one, (len(api.seen) - 4) * one]) and run["cost_usd"] == pytest.approx(sum(costs))
    else:
        assert costs == [None, None] and run["cost_usd"] is None


@cage_only
def test_a_long_answer_of_a_tool_needs_no_count_tokens(env, api, ds_hunt):  # noqa: F811
    """The CLI may want an exact count then: the gate says there is none, and the run goes on."""
    api.plan = [("blackwall__decode", {"data": "word " * 30_000})] + api.plan
    rc, run = ds_hunt("--max-turns", "9")
    assert rc == 0 and run["stop_reason"] == "done", run


@cage_only
def test_neither_key_is_in_the_cage_and_no_tunnel_leads_to_the_provider(env, api, tmp_path, monkeypatch, capfd):  # noqa: F811
    set_scope([env["ips"][0]])
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setenv("DEEPSEEK_API_KEY", DS_KEY)
    prov = dataclasses.replace(DEEPSEEK, base=api.base + "/anthropic")
    look = """
    import glob, json, os, urllib.error, urllib.request
    data = b""
    for p in glob.glob("/proc/[0-9]*/environ") + glob.glob("/proc/[0-9]*/cmdline"):
        try: data += open(p, "rb").read()
        except OSError: pass
    def ask(model, key):
        req = urllib.request.Request(os.environ["ANTHROPIC_BASE_URL"] + "/v1/messages", method="POST",
            data=json.dumps({"model": model, "max_tokens": 5, "messages": []}).encode(), headers={"content-type": "application/json", "x-api-key": key})
        try: return urllib.request.urlopen(req, timeout=10).status
        except urllib.error.HTTPError as e: return e.code
    key = os.environ["ANTHROPIC_API_KEY"]
    json.dump({"real": b"REAL" in data, "names": [k for k in os.environ if "DEEPSEEK" in k], "key": key,
        "asks": [ask("deepseek-flash", key), ask("claude-x-1", key), ask("deepseek-flash", "sk-somebody-elses-key-0123")]}, open("seen.json", "w"))
    """
    rc, seen, _ = launch(env, tmp_path, "--clean-env", script=look, gate_model=FLASH, gate_provider=prov)
    assert rc == 0 and not seen["real"] and seen["names"] == [] and seen["key"].startswith("blackwall-cage-")
    assert seen["asks"] == [200, 400, 401] and [s["model"] for s in api.seen] == [FLASH]
    # a tunnel to the provider would take anybody's key: no cage then
    out = {"allow": ["*.deepseek.com"], "network": {}, "scope": {}}
    with pytest.raises(cage.CageError, match="opens a tunnel to api.deepseek.com"):
        cage._no_tunnel_to(DEEPSEEK.host, out)
    with pytest.raises(cage.CageError, match="opens a tunnel"):
        cage._no_tunnel_to(DEEPSEEK.host, {"allow": [], "network": {"passthrough": ["api.deepseek.com"]}, "scope": {}})
    cage._no_tunnel_to(DEEPSEEK.host, {"allow": ["cdn.test"], "network": {}, "scope": {}})
    # and Anthropic's side never gets the provider's key
    api.seen.clear()
    rc, seen, _ = launch(env, tmp_path, "--clean-env", "--env-keep", "ANTHROPIC_API_KEY", script=look, gate_model="claude-x-1")
    assert seen["asks"] == [400, 200, 401] and not seen["real"] and seen["names"] == []
    assert api.seen[0]["headers"]["x-api-key"] == KEY and DS_KEY not in json.dumps(api.seen) and os.environ["DEEPSEEK_API_KEY"] == DS_KEY


@cage_only
def test_a_plain_cage_gets_a_providers_key_only_when_asked(env, api, tmp_path, monkeypatch, capfd):  # noqa: F811
    set_scope([env["ips"][0]])
    monkeypatch.setenv("DEEPSEEK_API_KEY", DS_KEY)
    look = "import json, os\njson.dump({'key': os.environ.get('DEEPSEEK_API_KEY')}, open('seen.json', 'w'))"
    assert launch(env, tmp_path, script=look)[1] == {"key": None}
    assert "DEEPSEEK_API_KEY is not passed into the cage" in capfd.readouterr().err
    assert launch(env, tmp_path, "--env-keep", "DEEPSEEK_API_KEY", script=look)[1] == {"key": DS_KEY}


@cage_only
def test_a_request_cut_short_at_the_end_is_in_the_count(env, api, tmp_path, monkeypatch):  # noqa: F811
    """The gate is closed before its numbers are read."""
    set_scope([env["ips"][0]])
    monkeypatch.setenv("DEEPSEEK_API_KEY", DS_KEY)
    order, stats, close = [], model_gate.Gate.stats, model_gate.Gate.close
    monkeypatch.setattr(model_gate.Gate, "stats", property(lambda g: order.append("stats") or stats.fget(g)))
    monkeypatch.setattr(model_gate.Gate, "close", lambda g: order.append("close") or close(g))
    prov = dataclasses.replace(DEEPSEEK, base=api.base + "/anthropic")
    _rc, _seen, status = launch(env, tmp_path, "--clean-env", script="pass", gate_model=FLASH, gate_provider=prov)
    assert order.index("close") < order.index("stats") and status["model_gate"]["usage"]["cost_usd"] == 0


def test_the_default_run_is_anthropics(monkeypatch):
    args = hunt.build_parser().parse_args(["https://t.test/"])
    assert (args.provider, args.model) == ("anthropic", hunt.DEFAULT_MODEL)
    cmd = hunt.agent_command("u", "m", 1, "o")
    assert "--provider" not in cmd and cmd[cmd.index("--max-usd") + 1] == str(hunt.DEFAULT_MAX_USD)
