"""Small open items of the engine: the address given with --listen-host, patterns that are slow to compile, a retest
that outlives its agent's budget, long MCP answers."""
from __future__ import annotations

import contextlib
import json
import re
import socket
import time

import pytest

from blackwall import addon, agentpolicy, authz, config, db, hostguard, matchreplace, netcfg, netguard, payloads, proof
from blackwall import mcp_server
from blackwall.mcp_tools import engine as mcp_engine
from test_retest import ALICE, SECRET, _clean, _flow, _idor, _used, tgt  # noqa: F401

EN = {"Cookie": "lang=en"}


# -- --listen-host ---------------------------------------------------------------------------------------------------
def _status(api, host, **headers):
    return api.get("/api/match-replace", headers={"Host": host, **headers}).status_code


@pytest.mark.parametrize("given, host", [("192.0.2.7", "192.0.2.7:8000"), ("192.0.2.7", "192.0.2.7"),
                                         ("BW-ui.test", "bw-ui.test:8000"), ("127.0.0.2", "127.0.0.2:8000")])
def test_the_address_of_listen_host_is_let_in(api, monkeypatch, given, host):
    assert _status(api, host) == 421
    monkeypatch.setenv("BLACKWALL_LISTEN_HOST", given)
    assert _status(api, host) == 200
    assert _status(api, "127.0.0.1:8000") == 200
    for other in ("192.0.2.8:8000", "evil.test:8000", "x.bw-ui.test", "192.0.2.7.evil.test"):
        assert _status(api, other) == 421, other
    own = {"Host": host, "Origin": f"http://{host}"}
    assert api.post("/api/match-replace", json={"rules": []}, headers=own).status_code == 200
    assert api.post("/api/match-replace", json={"rules": []}, headers=own | {"Origin": "http://evil.test"}).status_code == 403


@pytest.mark.parametrize("given", ["", " ", "0.0.0.0", "0", "0x0", "::", "[::]", "::ffff:0.0.0.0", "*"])
def test_every_interface_adds_no_name(api, monkeypatch, given):
    monkeypatch.setenv("BLACKWALL_LISTEN_HOST", given)
    assert config.ui_hosts() == []
    for host in ("0.0.0.0:8000", "[::]:8000", "192.0.2.7:8000", "0:8000", "*", "evil.test"):
        assert _status(api, host) == 421, host


def test_an_agent_is_kept_from_the_listen_name(monkeypatch):
    monkeypatch.setenv("BLACKWALL_LISTEN_HOST", "bw-ui.test")
    monkeypatch.setenv("WEB_PORT", "8000")
    data = dict(config.load(), scope_enabled=True, allowed_hosts=["*.test", "bw-ui.test"], excluded_hosts=[],
                cage_allow_hosts=["bw-ui.test:443"])
    assert "own UI" in config.agent_block_reason("bw-ui.test", data)
    assert not config.cage_tunnel_allowed("bw-ui.test", 443, data)
    assert hostguard.hard_reason("bw-ui.test:8000", data)
    assert netcfg.reaches_loopback("*.test") and not netcfg.reaches_loopback("*.example")
    assert not netcfg.passthrough_tunnel_allowed("bw-ui.test", 443, {"passthrough": ["bw-ui.test"]})
    from mitmproxy.test import tflow, tutils
    f = tflow.tflow(req=tutils.treq(host="bw-ui.test", port=8000))
    assert addon.BlackwallAddon._to_own_ui(f)


def test_the_address_behind_the_listen_name_is_the_engine(monkeypatch):
    real = socket.getaddrinfo

    def look(host, *a, **k):
        if host == "bw-ui.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.7", 0))]
        return real(host, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", look)
    monkeypatch.setenv("BLACKWALL_LISTEN_HOST", "bw-ui.test")
    monkeypatch.setenv("WEB_PORT", "8000")
    ip = netguard.parse_ip("192.0.2.7")
    assert netguard.is_own_endpoint(ip, 8000) and not netguard.is_own_endpoint(ip, 9)


# -- patterns that are slow to compile -------------------------------------------------------------------------------
LONG = "(?i)" + "[!-\uffff]" * 7500            # 30 000 characters: 12 s and more
SHORT = "(?i)" + "[!-\uffff]" * 400            # 1 600 characters: about a second
ESCAPED = "(?i)" + r"[!-\uffff]" * 400
SLOW = pytest.mark.parametrize("pattern", [LONG, SHORT, ESCAPED, "a" * 30_000], ids=["long", "short", "escaped", "plain"])


def _rule(match, kind="req_header", replace="x"):
    return {"enabled": True, "type": kind, "match": match, "replace": replace, "regex": True, "comment": ""}


@pytest.fixture
def compiled(monkeypatch):
    """The patterns this process compiles; a slow one is only noted, so that a failing test does not hang."""
    seen, real = [], re.compile

    def compile_(pattern, flags=0):
        if isinstance(pattern, str) and len(pattern) > 1000:
            seen.append(pattern)
            return real("x")
        return real(pattern, flags)
    monkeypatch.setattr(re, "compile", compile_)
    return seen


@SLOW
def test_a_costly_rule_of_a_project_is_kept_and_told(compiled, pattern):
    good = _rule("^User-Agent: .*", replace="User-Agent: b")
    rules = config._normalize({"match_replace": [_rule(pattern), good]})["match_replace"]
    assert [r["match"] for r in rules] == [pattern, good["match"]]
    skipped: list = []
    _s, headers, _b, _c = matchreplace.apply(rules, "req", "GET / HTTP/1.1", [("User-Agent", "a")], None, skipped)
    assert headers == [("User-Agent", "b")] and len(skipped) == 1
    assert "not applied: the pattern is too long" in skipped[0] and len(skipped[0]) < 500
    assert compiled == []


@SLOW
def test_a_costly_rule_is_refused_in_both_languages(api, compiled, pattern):
    for headers, text in ((EN, "too long"), ({"Cookie": "lang=tr"}, "desen çok uzun")):
        r = api.post("/api/match-replace", json={"rules": [_rule(pattern)]}, headers=headers)
        assert r.status_code == 400 and text in r.json()["detail"] and len(r.json()["detail"]) < 600, r.text
    assert compiled == []


def test_many_costly_rules_do_not_add_up():
    rules = [_rule("(?i)" + "[!-\uffff]" * 15 + str(i)) for i in range(60)]
    began = time.monotonic()
    assert matchreplace.normalize_rules(rules) == rules
    assert time.monotonic() - began < 1.5         # was about 3 s (each is allowed on its own)


@pytest.mark.parametrize("bad", ["(", "a{99999999999999999999}", "(" * 5000 + ")" * 5000])
def test_an_invalid_pattern_is_an_invalid_pattern(api, bad):
    assert matchreplace.normalize_rules([_rule(bad), _rule("ok")]) == [_rule("ok")]
    r = api.post("/api/match-replace", json={"rules": [_rule(bad)]}, headers=EN)
    assert r.status_code == 400 and r.json()["detail"].startswith("Invalid rule: invalid regex")
    with pytest.raises(re.error):
        payloads.regex_search(bad, "a")


def test_reasonable_patterns_stay(api):
    words = "|".join(f"word-{i}" for i in range(700))
    names = "".join(rf"\u{i:04x}-\u{i + 40:04x}" for i in range(0x1000, 0x9000, 64))       # letters of many scripts
    rules = [_rule(p) for p in (words, f"[{names}]+", r"[\u4e00-\u9fff]+", "(?:(?:a{1,1000}){1,1000}){1,1000}b", "[^-ÿ]")]
    assert matchreplace.normalize_rules(rules) == rules
    for r in rules:
        assert api.post("/api/match-replace", json={"rules": [r]}).json()["rules"] == [r]
        assert payloads.regex_search(r["match"], "word-5 \u4e01") is not None
    assert api.post("/api/match-replace", json={"rules": []}).status_code == 200


@SLOW
def test_the_other_places_take_no_costly_pattern(api, compiled, pattern):
    assert netcfg.normalize_settings({"passthrough": [pattern, "a.test"]})["passthrough"] == ["a.test"]
    with pytest.raises(netcfg.SettingsError):
        netcfg.normalize_settings({"passthrough": [pattern]}, strict=True)
    with pytest.raises(re.error):
        payloads.regex_search(pattern, "x")
    with pytest.raises(re.error):
        authz.TimedRegex(pattern)
    with pytest.raises(ValueError):
        payloads.validate_rules([{"op": "skip-if", "regex": pattern}])
    for path, body in (("/api/target/crawl", {"start_url": "http://127.0.0.1:9/", "exclude": pattern}),
                       ("/api/raw/send", {"host": "127.0.0.1", "port": 9, "raw": "x", "repeat": 2, "stop_regex": pattern})):
        r = api.post(path, json=body, headers={"Cookie": "lang=tr"})
        assert r.status_code == 400 and "desen çok uzun" in r.json()["detail"], (path, r.text[:300])
    assert compiled == []


def test_a_costly_scope_glob_opens_nothing():
    glob = "*" + "[!-\uffff]" * 7000
    data = config._normalize({"scope_enabled": True, "allowed_hosts": [glob, "a.test"], "excluded_hosts": []})
    began = time.monotonic()
    assert config.host_in_scope("a.test", data) and not config.host_in_scope("b.test", data)
    data = config._normalize({"scope_enabled": True, "allowed_hosts": ["*.a.test"], "excluded_hosts": [glob]})
    assert data["excluded_hosts"] == ["*"] and not config.host_in_scope("x.a.test", data)
    with pytest.raises(ValueError):
        config.scope_entry(glob)
    assert time.monotonic() - began < 1


# -- a retest and its agent's budget ---------------------------------------------------------------------------------
@pytest.mark.usefixtures("changes_allowed")
def test_a_retest_stops_when_the_time_budget_is_over(agent_api, tgt, monkeypatch):  # noqa: F811
    fid = _idor(agent_api, tgt)
    used = _used(agent_api)
    sent, real = [], proof.replay._engine_send

    def send(row, timeout):
        sent.append(row["id"])
        if len(sent) == 2:
            next(iter(agentpolicy._runs.values())).started -= 10 ** 6
        return real(row, timeout)
    monkeypatch.setattr(proof.replay, "_engine_send", send)
    r = agent_api.post(f"/api/agent/findings/{fid}/retest", json={}).json()
    assert len(sent) == 2, "it went on after the time budget was over"
    assert r["verdict"] == "inconclusive" and "time budget" in r["reason"] and r["requests_sent"] == 2
    assert r["recorded"] is True and proof.get(fid)["status"] == "proven"
    assert _used(agent_api) == used + 2                      # what was not sent is given back
    sent.clear()                                             # a human's retest has no such limit
    r = agent_api.human.post(f"/api/agent/findings/{fid}/retest", json={}).json()
    assert r["verdict"] == "still_vulnerable" and len(sent) == 10


# -- long MCP answers ------------------------------------------------------------------------------------------------
@pytest.fixture
def mcp_agent(agent_api, monkeypatch):
    monkeypatch.setattr(mcp_engine, "_client", lambda: contextlib.nullcontext(agent_api))
    config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["long.test"]))
    yield agent_api
    with contextlib.closing(db.connect()) as conn:
        conn.execute("DELETE FROM flows WHERE host='long.test'")
        conn.commit()


def _store(path, body=b"ok"):
    with contextlib.closing(db.connect()) as conn:
        fid = db.insert_flow(conn, source="proxy", method="GET", scheme="https", host="long.test", port=443, path=path,
                             url=f"https://long.test{path}", http_version="HTTP/1.1", req_headers=[], req_body=b"",
                             status_code=200, reason="OK", resp_headers=[["Content-Type", "text/plain"]],
                             resp_body=body, duration_ms=1.0)
        conn.commit()
    return fid


def test_a_long_body_is_read_in_slices(mcp_agent):
    body = "".join(f"{i:07d}\n" for i in range(15_000))      # 120 000 characters
    fid = _store("/long", body.encode())
    got, at = "", 0
    for _ in range(10):
        out = mcp_server.get_flow(fid, parts=["response_body"], max_body_chars=40_000, body_offset=at)["response_body"]
        assert len(json.dumps(out)) < 50_000
        if at:
            head, _, out = out.partition("\n")
            assert head == f"[from character {at} of 120000]"
        part, _, note = out.partition("\n\n...[")
        got += part
        if not note:
            break
        at = int(re.search(r"body_offset=(\d+)", note)[1])
    assert got == body and at == 80_000
    whole = mcp_server.get_flow(fid)["response"]
    assert whole.startswith("HTTP/1.1 200 OK") and "body_offset=3000" in whole
    assert mcp_server.get_flow(fid, parts=["response_body"], body_offset=10 ** 6)["response_body"] == \
        "[from character 1000000 of 120000]\n"


def test_the_site_map_can_be_paged(mcp_agent):
    for i in range(5):
        _store(f"/p{i}")
    whole = [n["path"] for n in mcp_server.get_sitemap("long.test")["nodes"]]
    got, at = [], 0
    for _ in range(5):
        out = mcp_server.get_sitemap("long.test", max_nodes=2, offset=at)
        got += [n["path"] for n in out["nodes"]]
        if "hint" not in out:
            break
        at = int(re.search(r"offset=(\d+)", out["hint"])[1])
    assert got == whole and len(got) >= 5 and "more" not in out
