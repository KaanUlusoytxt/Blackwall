"""Serialized objects are read, edited and built as text and never loaded; an agent's rules see what is inside them."""
from __future__ import annotations

import ast
import base64
import datetime
import gzip
import json
import pickle
import random
import shutil
import subprocess
import time
import tracemalloc
import types
import zlib
from pathlib import Path
from urllib.parse import quote, quote_plus, unquote_plus

import pytest

from blackwall import mcp_server, serialized
from blackwall.agentpolicy import conduct
from blackwall.serialized import SerialError, build, inner, read
from blackwall.web import oast_routes
from test_agent_policy import _audit, _set_policy, scope  # noqa: F401
from test_hunt_ui import _page

USER = 'O:4:"User":4:{s:4:"name";s:5:"çağ";s:8:"\0User\0pin";i:7;s:8:"\0*\0admin";b:0;s:4:"list";a:2:{i:0;d:0.10;s:1:"k";N;}}'.replace(
    's:8:"\0User\0pin"', 's:9:"\0User\0pin"')
JAVA = b"\xac\xed\0\5sr\0\x11java.util.HashMap" + b"\x05\x07\xda\xc1\xc3\x16\x60\xd1\3\0\2F\0\nloadFactorI\0\tthresholdxp"
DOTNET = (b"\0\1\0\0\0\xff\xff\xff\xff\1\0\0\0\0\0\0\0\x0c\2\0\0\0\x21App.Data, Version=1.0.0.0, Cultur\5\1\0\0\0\x0dApp.Data.User"
          b"\1\0\0\0\2Id\0\x08\2\0\0\0\1\0\0\0\x0b")
RUBY = base64.b64decode("BAhbCG86CEZvbwY6B0BhewY6BmJpBm86C006OkJhcgY7BnsGOwdpBmMLU3RyaW5n")


def _b64(b) -> str:
    return base64.b64encode(b if isinstance(b, bytes) else b.encode()).decode()


def _rows(d) -> dict:
    return {tuple(r["path"]): r for r in d["rows"]}


# -- nothing is loaded --------------------------------------------------------------------------------
class _Touches:
    def __init__(self, path):
        self.path = path

    def __reduce__(self):
        return Path.touch, (self.path,)


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
def test_reading_a_pickle_does_not_run_it(tmp_path, protocol):
    mark = tmp_path / "ran"
    data = pickle.dumps(_Touches(mark), protocol)
    d = read(_b64(data))
    assert d["format"] == "pickle" and any("touch" in c["callable"] for c in d["calls"]) and [n["code"] for n in d["notes"]] == ["calls"]
    inner(_b64(data))
    assert not mark.exists()
    pickle.loads(data)              # it would have: the test is about the reader, not about a pickle that does nothing
    assert mark.exists()


def test_the_module_has_no_way_to_load_anything():
    tree = ast.parse(Path(serialized.__file__).read_text("utf-8"))
    imported = {a.name.partition(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} \
        | {(n.module or "").partition(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not imported & {"pickle", "_pickle", "marshal", "yaml", "shelve", "importlib", "subprocess", "os", "socket", "copyreg"}
    called = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert not called & {"eval", "exec", "compile", "__import__"}


# -- recognising and reading ---------------------------------------------------------------------------
def test_php_is_read_as_a_tree():
    d = read(USER)
    rows = _rows(d)
    assert d["format"] == "php" and d["classes"] == ["User"] and not d["layers"]
    assert rows["name",]["value"] == "çağ" and rows["name",]["bytes"] == 5
    assert rows["pin",]["visibility"] == "private" and rows["admin",] == {
        "path": ["admin"], "name": "admin", "type": "bool", "visibility": "protected", "value": "false"}
    assert rows["list", "0"]["value"] == "0.10" and rows["list", "k"]["type"] == "null"


@pytest.mark.parametrize("wrap, layers", [
    (_b64, ["base64"]), (lambda s: quote(s, safe=""), ["url"]), (lambda s: quote(_b64(s), safe=""), None),
    (lambda s: base64.urlsafe_b64encode(gzip.compress(s.encode())).decode().rstrip("="), None), (lambda s: quote_plus(s + " "), None)])
def test_wrappings_are_taken_off_and_put_back(wrap, layers):
    d = read(wrap(USER), [{"path": ["admin"], "value": True}])
    assert layers in (None, d["layers"]) and d["layers"]
    again = read(d["forms"]["wrapped"])
    assert again["layers"] == d["layers"] and _rows(again)["admin",]["value"] == "true"


def test_a_plus_is_a_space_unless_spaces_are_written_otherwise():
    assert _rows(read(quote_plus('a:1:{i:0;s:3:"a b";}')))["0",]["value"] == "a b"
    assert _rows(read(quote('a:1:{i:0;s:5:"a+b c";}', safe="+")))["0",]["value"] == "a+b c"
    java = _b64(JAVA + b"\xfb\xef\xbe" * 3)
    assert "+" in java and read(java.replace("=", "%3D") + "%0A")["size"] == len(JAVA) + 9


def test_pickles_of_every_protocol_show_their_content():
    value = {"user": "wiener", "when": datetime.date(2020, 1, 2), "n": [1, 2.5, None, True]}
    for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
        d = read(_b64(pickle.dumps(value, protocol)))
        rows = _rows(d)
        assert rows["user",]["value"] == "wiener" and rows["when",]["class"] == "datetime.date" and rows["n", "3"]["value"] == "true"
        assert "datetime.date" in d["classes"] and d["version"] == f"protocol {protocol if protocol > 1 else 0}" and not d["error"]


@pytest.mark.parametrize("data, fmt, name", [
    (JAVA, "java", "java.util.HashMap"), (DOTNET, "dotnet", "App.Data.User"), (b"\xff\1\x32" + bytes([len(DOTNET)]) + DOTNET, "viewstate", "App.Data.User"),
    (RUBY, "ruby", "M::Bar"), (b'{"a":"_$$ND_FUNC$$_function(){return 1}()"}', "node", None),
    (b"user: !!python/object:app.User\n  name: x\n", "yaml", "!!python/object:app.User"),
    (b"- !ruby/object:Gem::Installer\n  i: x\n", "yaml", "!ruby/object:Gem::Installer"),
    (b"!!javax.script.ScriptEngineManager []", "yaml", "!!javax.script.ScriptEngineManager")])
def test_the_other_formats_are_recognised_with_their_class_names(data, fmt, name):
    d = read(_b64(data))
    assert d["format"] == fmt and d["layers"] == ["base64"] and (name is None or name in d["classes"])
    if fmt == "node":
        assert _rows(d)["a",]["type"] == "function" and _rows(d)["a",]["called"]
    with pytest.raises(SerialError, match="only PHP serialize can be edited"):
        read(_b64(data), [{"path": [], "value": 1}])


@pytest.mark.parametrize("text", ["", "hello", "password1234", '{"a": 1}', "eyJhbGciOiJIUzI1NiJ9", "a: b", "user: !!python/str x", "c.", "100%", "%%%", "(((", "//79"])
def test_ordinary_text_is_not_taken_for_serialized_data(text):
    with pytest.raises(SerialError, match="no serialized data"):
        read(text)
    assert inner(text)[:2] == ([], True)


@pytest.mark.parametrize("text", ["cool product\nI love it\nVery nice 10.0.0.5\n", "cool\nnice\nReally good 10.0.0.5", "(see below)\n(I1\nl.", "Very\nNice\n(tR 10.0.0.5",
                                  "return !!user.isAdmin", "x = !!a.b && !!window.React;", "a: !config.items", "KGfoo bar, Y2 K. eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"])
def test_plain_text_and_code_are_not_taken_for_a_pickle_or_yaml(text):
    assert inner(text)[:2] == ([], True) and serialized.unwrap(text.encode())[0] is None


@pytest.mark.parametrize("before", [b"", b"N0", b"Vx\n0", b"\x80\0", b"\x80\1", b"I1\n", b"K\1", b"]"])
def test_a_pickle_is_recognised_whatever_value_it_begins_with(before):
    call, plain = pickle.dumps(_Touches("curl 10.0.0.5"), 0), pickle.dumps({"url": "10.0.0.5"}, 0)
    assert isinstance(pickle.loads(before + plain), dict)           # Python reads it so
    for data in (call, plain, plain + b"tail"):
        assert "10.0.0.5" in "".join(v for _n, v in inner(_b64(before + data))[0])


# -- broken and huge input ------------------------------------------------------------------------------
def test_broken_input_never_raises_anything_else():
    samples = [USER.encode(), pickle.dumps({"a": [datetime.date(2020, 1, 1)] * 3}, 2), pickle.dumps([_Touches("x")], 0), JAVA, DOTNET, RUBY]
    for raw in samples:
        for cut in range(len(raw)):
            for data in (raw[:cut], raw[:cut] + b"\xff" + raw[cut + 1:], raw[:cut] + b"9" + raw[cut:]):
                try:
                    json.dumps(read(_b64(data)))
                except SerialError as exc:
                    assert exc.tr
                inner(data)


def test_a_wrong_length_is_named_with_its_place():
    d = read('O:4:"User":1:{s:4:"name";s:9:"x";}')
    assert "at byte" in d["error"] and "length 9" in d["error"] and "9 uzunluğu" in d["error_tr"] and d["classes"] == ["User"] and not d["rows"]


def test_a_pickle_that_breaks_after_its_call_still_shows_the_call():
    d = read(_b64(b"cos\nsystem\n(S'id'\ntR\xff"))
    assert d["error"] and d["calls"] == [{"callable": "os.system", "args": ["id"]}]


@pytest.mark.parametrize("make", [
    lambda: "a:1:{i:0;" * 100_000, lambda: "a:999999999:{", lambda: "a:30000:{" + "".join(f"i:{i};N;" for i in range(30_000)) + "}",
    lambda: _b64(gzip.compress(b"a" * 50_000_000)), lambda: _b64(b"\x80\x02" + b"(" * 700_000), lambda: _b64(b"\x80\x04]\x94" + b"h\0" * 300_000 + b"."),
    lambda: "[" * 900_000, lambda: "%25" * 300_000, lambda: "x" * (serialized.MAX_INPUT + 1), lambda: '{"a":"_$$ND_FUNC$$_",' + '"b":[' * 5000,
    lambda: 'i:' + '9' * 100_000 + ';', lambda: _b64(b"\x80\x02\x8b\xff\xff\x07\0" + b"\x11" * 524287 + b".")])
def test_huge_input_ends_soon_and_stays_small(make):
    text, start = make(), time.monotonic()
    try:
        assert len(json.dumps(read(text))) < 8_000_000
    except SerialError:
        pass
    inner(text)
    assert time.monotonic() - start < 10


def _names(n: int, size: int) -> bytes:
    big = b"X" + size.to_bytes(4, "little") + b"A" * size
    return b"\x80\x04" + big + b"q\0" + b"".join(b"h\0\x8c\x04%04x\x930" % i for i in range(n)) + b"N."


_BIG = b"X\x40\x0d\3\0" + b"A" * 200_000 + b"q\0"
_ARGS = b"cos\nsystem\nq\1(" + b"N" * 90_000 + b"tq\0"


def _cheap(run, seconds: float = 5, quarter=None):
    """What ``run`` gives, when it takes little time and memory. Two runs: tracing the memory makes it up to ten times slower.
    ``quarter``: the same with a quarter of the data, for a slow machine. What has one budget takes up to 1.6 times as long for all of it
    (without one: four times), so a longer time passes when it grew by less than 2.5."""
    start = time.process_time()
    out = run()
    took = time.process_time() - start
    if took >= seconds and quarter and took < 4 * seconds:
        start = time.process_time()
        quarter()
        seconds = 2.5 * (time.process_time() - start)
    assert took < seconds
    tracemalloc.start()
    try:
        run()
        assert tracemalloc.get_traced_memory()[1] < 120_000_000
    finally:
        tracemalloc.stop()
    return out


@pytest.mark.parametrize("data", [
    _names(11_000, 150_000), b"\x80\x04" + _BIG + b"(h\0h\0h\0h\0h\0tq\1" + b"h\1h\1R0" * 60_000 + b"N.", b"\x80\x04" + _ARGS + b"h\1h\0R0" * 20_000 + b"N.",
    b"\x80\x04" + _ARGS + b"h\1h\0\x81" * 20_000 + b".", b"\x80\x04" + _BIG + b"}(" + b"".join(b"\x8c\x04%04xh\0" % i for i in range(20_000)) + b"u.",
    b"\x80\x04B\x80\x1a\6\0" + b"\xff" * 400_000 + b"q\0](" + b"h\0" * 3000 + b"e.", b"\x80\x04B\x80\x1a\6\0" + b"\xff" * 400_000 + b"q\0}(" + b"h\0N" * 3000 + b"u.",
    b"\x80\x04B\x80\x1a\6\0" + b"\xff" * 400_000 + b"q\0(" + b"h\0" * 20 + b"tq\1cos\nsystem\nq\2" + b"h\2h\1R0" * 3000 + b"N.",
    b"\x80\x04](" + b"N" * 50_000 + b"eq\0}(" + b"".join(b"\x8c\x04%04xh\0" % i for i in range(20_000)) + b"u."])
def test_a_small_pickle_cannot_use_much_memory_or_time(data):
    """One large value named again and again in two bytes: 31 KB of text took 1.6 GB."""
    text = _b64(gzip.compress(data))
    _cheap(lambda: (read(text), conduct.inspect("POST", "http://app.test:80", ("http://app.test/", [], data))))


def test_a_pickle_that_grows_when_it_is_drawn_is_cut():
    bomb = b"\x80\x04]\x94" + b"".join(b"](" + b"h%c" % n * 10 + b"e\x94" for n in range(20)) + b"."        # 10^20 values
    d = read(_b64(bomb))
    assert len(d["rows"]) == serialized.MAX_ROWS and d["rows_left_out"]
    itself = []
    itself.append(itself)
    assert read(_b64(pickle.dumps(itself)))["rows"][-1]["value"] == "(a value that holds itself)"


# -- editing --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("raw", [
    USER, "N;", "b:1;", "i:-5;", "d:1.0E+25;", 'E:11:"Suit:Hearts";', 'C:3:"Abc":5:{x:"y}}', 'S:2:"\\41b";', 'O:+4:"User":0:{}',
    'a:3:{i:0;O:1:"A":0:{}i:1;r:2;i:2;R:3;}', "i:1;tail"])
def test_what_is_not_edited_stays_byte_for_byte(raw):
    root, rest = serialized._php_read(raw.encode())
    assert serialized._php_write(root) + rest == raw.encode()


def test_edits_correct_lengths_and_counts_with_multibyte_text():
    d = read(USER, [
        {"path": ["admin"], "type": "bool", "value": "true"}, {"path": ["name"], "value": "şifreli 😀"}, {"path": ["pin"], "type": "string", "value": "7"},
        {"path": ["list", "yeni"], "value": [1, {"@class": "B", "protected:é": None}]}, {"path": ["role"], "value": "x", "visibility": "protected"},
        {"path": ["list", "0"], "remove": True}, {"path": [], "class_name": "Yönetici"}])
    assert d["edited"] == ["changed", "changed", "changed", "added", "added", "removed", "renamed"]
    assert d["forms"]["raw"] == (
        'O:9:"Yönetici":5:{s:4:"name";s:13:"şifreli 😀";s:14:"\0Yönetici\0pin";s:1:"7";s:8:"\0*\0admin";b:1;s:4:"list";a:2:{s:1:"k";N;'
        's:4:"yeni";a:2:{i:0;i:1;i:1;O:1:"B":1:{s:5:"\0*\0é";N;}}}s:7:"\0*\0role";s:1:"x";}')
    assert base64.b64decode(d["forms"]["base64"]).decode() == unquote_plus(d["forms"]["url"]) == d["forms"]["raw"]


def test_edits_that_nest_ever_deeper_are_refused(api):
    deep, path, edits = json.loads("[" * 95 + "]" * 95), [], []
    for _ in range(20):
        edits.append({"path": path + ["0"], "value": deep})
        path = path + ["0"] * 95
    with pytest.raises(SerialError, match="nested too deeply"):
        read("a:0:{}", edits)
    assert api.post("/api/serialized/read", json={"input": "a:0:{}", "edits": edits}).status_code == 400


def test_references_follow_their_value():
    raw = 'a:3:{s:1:"x";a:0:{}s:1:"o";O:1:"A":0:{}s:1:"r";R:3;}'
    assert read(raw, [{"path": ["x", "0"], "value": 1}])["forms"]["raw"].endswith("R:4;}")
    with pytest.raises(SerialError, match="reference"):
        read(raw, [{"path": ["o"], "remove": True}])


@pytest.mark.parametrize("edit, why", [
    ({"path": ["nope", "x"], "value": 1}, "no field at nope"), ({"path": ["nope"], "remove": True}, "no field"), ({"path": ["name", "x"], "value": 1}, "holds no fields"),
    ({"path": ["pin"], "type": "int", "value": "x"}, "no int"), ({"path": ["pin"], "value": 1 << 63}, "64 bits"), ({"path": [], "remove": True}, "outermost"),
    ({"path": ["list"], "class_name": "X"}, "only an object"), ({"path": [], "class_name": 'A":0:{}'}, "not a PHP class name"), ({"path": ["a"], "type": "json", "value": "{"}, "no json")])
def test_an_edit_that_cannot_be_done_says_why(edit, why):
    with pytest.raises(SerialError, match=why):
        read(USER, [edit])


def test_two_fields_of_one_name_need_the_exact_path():
    raw = 'O:1:"B":2:{s:1:"x";i:1;s:4:"\0A\0x";i:2;}'
    paths = [r["path"] for r in read(raw)["rows"][1:]]
    assert paths == [["x"], ["\0A\0x"]] and read(raw)["rows"][2]["declared_by"] == "A"
    assert read(raw, [{"path": paths[1], "value": 9}])["forms"]["raw"].endswith("i:1;s:4:\"\0A\0x\";i:9;}")


# -- building --------------------------------------------------------------------------------------------
def test_a_built_php_object():
    out = build("php", class_name="App\\Log", fields={"file": "é", "private:x": True, "protected:y": 1.0, "o": {"@class": "B"}, "a": [None]})
    assert out["forms"]["raw"] == ('O:7:"App\\Log":5:{s:4:"file";s:2:"é";s:10:"\0App\\Log\0x";b:1;s:4:"\0*\0y";d:1;s:1:"o";O:1:"B":0:{}s:1:"a";a:1:{i:0;N;}}')
    assert "proof" not in out and read(out["forms"]["url"])["classes"] == ["App\\Log", "B"]


def test_a_built_pickle_loads_as_it_says(monkeypatch):
    """Loaded in this test only, with the functions replaced."""
    import os
    import socket
    got = []
    monkeypatch.setattr(time, "sleep", lambda s: got.append(("sleep", s)))
    monkeypatch.setattr(socket, "gethostbyname", lambda h: got.append(("name", h)))
    monkeypatch.setattr(os, "system", lambda c: got.append(("command", c)))
    command = "id; echo 'é\\n😀' \n # \\u0041"
    for kw in ({"proof": "delay", "seconds": 4}, {"proof": "callback", "callback": "https://abc.oast.pro/x"}, {"proof": "command", "command": command}):
        raw = build("pickle", **kw)["forms"]["raw"]
        assert raw.isascii() and pickle.loads(raw.encode()) is None
    assert got == [("sleep", 4), ("name", "abc.oast.pro"), ("command", command)]


def test_built_yaml_loads_as_it_says(monkeypatch):
    yaml = pytest.importorskip("yaml")
    import os
    got = []
    monkeypatch.setattr(os, "system", got.append)
    command = 'id "a" \\ é😀\n#'
    yaml.load(build("yaml", proof="command", command=command)["forms"]["raw"], yaml.UnsafeLoader)
    assert got == [command]


def test_built_node_data_runs_as_node_serialize_runs_it():
    if not shutil.which("node"):
        pytest.skip("node is not installed")
    raw = [build("node", fields={"user": "a"}, **kw)["forms"]["raw"] for kw in (
        {"seconds": 0}, {"proof": "command", "command": "echo 'a\"b'"})]
    js = ("const m='_$$ND_FUNC$$_';console.log(JSON.stringify(JSON.parse(process.argv[1]).map(r=>{const o=JSON.parse(r);"
          "return [o.user, eval('('+o.x.substring(m.length)+')')]})))")        # what node-serialize's unserialize() does
    out = subprocess.run(["node", "-e", js, json.dumps(raw)], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == [["a", None], ["a", 'a"b\n']]


@pytest.mark.parametrize("fmt, kw, why", [
    ("java", {}, "Only recognised here"), ("dotnet", {}, "tool of your own"), ("x", {}, "cannot build"), ("pickle", {"seconds": 21}, "0 to 20"), ("pickle", {"proof": "x"}, "proof must be"),
    ("yaml", {"proof": "command"}, "1 to 4000"), ("node", {"proof": "callback", "callback": "a'b.com"}, "OAST host"), ("php", {}, "class name"), ("pickle", {"fields": {"a": 1}}, "fields are for")])
def test_what_cannot_be_built_says_why(fmt, kw, why):
    with pytest.raises(SerialError, match=why):
        build(fmt, **kw)


# -- routes and tools ------------------------------------------------------------------------------------
@pytest.fixture
def agent(agent_api, scope):  # noqa: F811
    _set_policy(agent_api, approval={"password_guess_threshold": 3})
    return agent_api


@pytest.fixture
def oast(monkeypatch):
    def session(*urls):
        monkeypatch.setitem(oast_routes.OAST_STATE, "client", types.SimpleNamespace(correlation_id="c"))
        monkeypatch.setitem(oast_routes.OAST_STATE, "urls", [
            {"url": u, "label": u.split(".")[0], "note": "", "hits": 0, "plain": True, "created_at": 0} for u in urls])
    monkeypatch.setitem(oast_routes.OAST_STATE, "client", None)
    return session


def test_routes_for_a_person(api, oast):
    d = api.post("/api/serialized/read", json={"input": USER, "edits": [{"path": ["admin"], "value": True}]}).json()
    assert d["edited"] == ["changed"] and "b:1;" in d["forms"]["raw"]
    r = api.post("/api/serialized/read", json={"input": "hello"})
    assert r.status_code == 400 and r.json()["detail"].startswith("serileştirilmiş veri tanınmadı")
    r = api.post("/api/serialized/read", json={"input": "hello"}, headers={"Accept-Language": "en"})
    assert r.json()["detail"].startswith("no serialized data")
    assert api.post("/api/serialized/build", json={"format": "pickle", "proof": "callback"}).status_code == 400
    oast("one.oast.pro", "two.oast.pro")
    assert api.post("/api/serialized/build", json={"format": "pickle", "proof": "callback"}).json()["callback"] == "two.oast.pro"
    assert api.post("/api/serialized/build", json={"format": "yaml", "proof": "callback", "callback": "mine.example"}).status_code == 200


def test_an_agent_reads_and_builds_and_sends_nothing(agent, scope, oast):  # noqa: F811
    sent = len(scope.requests)
    assert agent.post("/api/serialized/read", json={"input": USER}).status_code == 200
    r = agent.post("/api/serialized/build", json={"format": "pickle", "proof": "command", "command": "id"})
    assert r.status_code == 200 and "cos\nsystem" in r.json()["forms"]["raw"]
    row = next(a for a in _audit(agent) if a["tool"] == "serialized_build")
    assert row["summary"]["command"] == "id" and row["requests"] == 0 and len(scope.requests) == sent
    # a callback only to the running session
    oast("one.oast.pro")
    assert agent.post("/api/serialized/build", json={"format": "yaml", "proof": "callback", "callback": "ONE.oast.pro"}).status_code == 200
    r = agent.post("/api/serialized/build", json={"format": "yaml", "proof": "callback", "callback": "evil.example"})
    assert r.status_code == 400 and "check_oast" in r.json()["detail"]


@pytest.mark.parametrize("path, body", [
    ("build", {"format": "pickle", "proof": "command", "command": "curl http://169.254.169.254/latest"}),
    ("build", {"format": "node", "proof": "command", "command": "nc 10.0.0.5 80"}),
    ("build", {"format": "php", "class_name": "A", "fields": {"o": {"url": "http://10.0.0.5/"}}}),
    ("build", {"format": "php", "class_name": "A", "fields": {"x": _b64("cos\nsystem\n(S'curl 10.0.0.5'\ntR.")}}),
    ("read", {"input": USER, "edits": [{"path": ["name"], "value": "http://10.0.0.5/"}]})])
def test_an_internal_address_asks_already_when_it_is_put_in(agent, path, body):
    r = agent.post(f"/api/serialized/{path}", json=body)
    assert r.status_code == 428 and "INTERNAL ADDRESS" in _audit(agent)[0]["reason"] + json.dumps(agent.human.get("/api/agent/approvals").json())
    _set_policy(agent, approval={"internal_address": "deny"})
    assert agent.post(f"/api/serialized/{path}", json=body).status_code == 403


COMMAND = "curl http://10.0.0.5:8080/x"


@pytest.mark.parametrize("wrap", [
    lambda: build("pickle", proof="command", command=COMMAND)["forms"]["base64"], lambda: _b64(build("yaml", proof="command", command=COMMAND)["forms"]["raw"]),
    lambda: build("node", proof="command", command=COMMAND)["forms"]["base64url"], lambda: _b64(gzip.compress(pickle.dumps({"a": COMMAND}))),
    lambda: _b64(pickle.dumps([COMMAND], 4)), lambda: build("php", class_name="A", fields={"private:u": COMMAND})["forms"]["base64"],
    lambda: _b64(f'O:1:"A":9:{{s:1:"u";s:{len(COMMAND)}:"{COMMAND}";'), lambda: _b64(JAVA + b"t\0" + bytes([len(COMMAND)]) + COMMAND.encode()),
    lambda: _b64(b"\xff\1\5" + bytes([len(COMMAND)]) + COMMAND.encode()), lambda: _b64(b'\4\x08I"' + bytes([len(COMMAND) + 5]) + COMMAND.encode()),
    lambda: _b64(b"cos\nsystem\n(S'" + COMMAND.encode() + b"'\ntR\xff\xff"),
    lambda: build("php", class_name="A", fields={"d": build("pickle", proof="command", command=COMMAND)["forms"]["base64"]})["forms"]["base64"]])
@pytest.mark.parametrize("place", ["query", "form", "json", "cookie", "header", "body", "path"])
def test_an_internal_address_inside_serialized_data_is_seen_when_it_is_sent(wrap, place):
    v = wrap()
    q = quote(v, safe="")
    url, headers, body = {
        "query": (f"/?d={q}", [], b""), "form": ("/", [("Content-Type", "application/x-www-form-urlencoded")], f"a=1&d={q}".encode()),
        "json": ("/", [("Content-Type", "application/json")], json.dumps({"d": v}).encode()), "cookie": ("/", [("Cookie", f"a=1; d={q}")], b""),
        "header": ("/", [("X-Data", v)], b""), "path": (f"/x/{base64.urlsafe_b64encode(base64.b64decode(v + '==', b'-_' if '_' in v or '-' in v else None)).decode()}", [], b""),
        "body": ("/", [("Content-Type", "application/octet-stream")], base64.b64decode(v + "==", b"-_" if "_" in v or "-" in v else None))}[place]
    fact = {"found": conduct.inspect("POST", "http://app.test:80", ("http://app.test" + url, headers, body)), "connect": "http://app.test:80"}
    assert "10.0.0.5" in "".join(conduct.internal([fact]))


def test_a_harmless_object_is_sent_without_a_question(agent, scope):  # noqa: F811
    for form in build("pickle", seconds=5)["forms"].values():
        assert agent.post("/api/repeater/send", json={"method": "GET", "url": f"{scope.origin}/", "headers": [["Cookie", f"s={quote(form)}"]]}).status_code == 200
    bad = build("pickle", proof="command", command="curl http://10.1.2.3/")["forms"]["base64"]
    r = agent.post("/api/repeater/send", json={"method": "GET", "url": f"{scope.origin}/", "headers": [["Cookie", f"s={quote(bad)}"]]})
    assert r.status_code == 428


def test_passwords_in_serialized_data_count_as_guesses(agent, scope):  # noqa: F811
    def login(n):
        v = build("php", class_name="Login", fields={"user": "a", "private:password": f"pw{n}"})["forms"]["base64"]
        return agent.post("/api/repeater/send", json={"method": "GET", "url": f"{scope.origin}/login", "headers": [["Cookie", f"s={quote(v)}"]]}).status_code
    assert [login(n) for n in (1, 2, 3, 1, 4)] == [200, 200, 200, 200, 428]


def _look(url="/", headers=(), body=b""):
    found = conduct.inspect("POST", "http://app.test:80", ("http://app.test" + url, list(headers), body))
    return found, "".join(conduct.internal([{"found": found, "connect": "http://app.test:80"}]))


FORM = [("Content-Type", "application/x-www-form-urlencoded")]


def test_what_unpacks_to_too_much_is_not_taken_as_read():
    for data in (b'a:1:{i:0;s:3000000:"' + b"a" * 3_000_000 + b'";}', b"\x80\4" + b"N0" * 200_000, b"X\0\0\x20\0" + b"a" * (1 << 21) + b"0cos\nsystem\n(S'id'\ntR."):
        assert _look(body=b"d=" + quote(_b64(gzip.compress(data))).encode())[0].unread
    many = "a:15000:{" + "".join(f"i:{i};N;" for i in range(15_000)) + "}"
    assert "serialized data too large" in _look(body=_b64(many).encode())[0].unread


@pytest.mark.parametrize("data", [json.dumps(["x" * 100] * 4000).encode(), json.dumps(["x" * 100] * 40_000).encode(), b"plain text. " * 90_000])
def test_large_packed_data_that_is_seen_to_be_something_else_asks_nothing(data):
    for body in (gzip.compress(data), b"d=" + quote(_b64(gzip.compress(data))).encode()):
        assert not _look(body=body)[0].unread
    if len(data) < conduct.MAX_BODY:
        assert not _look(headers=[("Content-Encoding", "gzip")], body=gzip.compress(data))[0].unread


def test_ordinary_large_objects_ask_nothing():
    def php(n: int) -> bytes:
        return ("a:%d:{" % n + "".join(f's:5:"k{i:04}";s:5:"abcde";' for i in range(n)) + "}").encode()
    assert not _look(body=b"d=" + quote(_b64(php(4000))).encode())[0].unread
    for data in (php(2000), pickle.dumps([str(i) for i in range(6000)]), pickle.dumps(list(range(9000)))):
        assert not _look(body=data)[0].unread and not _look(body=b"d=" + quote(_b64(data)).encode())[0].unread


BROKEN_PHP = ['O:4:"User":1:{s:4:"name";s:3:"wiener";}', 'O:4:"User":2:{s:8:"username";s:6:"wiener";s:12:"access_token";s:32:"FUZZ";}', 'a:1:{s:4:"name";s:6:"wie',
              "i:1;i:2;i:3;i:4;i:5;", "N;N;N;N;N;"]


@pytest.mark.parametrize("text", BROKEN_PHP)
def test_php_that_cannot_be_read_asks_nothing_by_itself(agent, scope, text):  # noqa: F811
    for v in (text, _b64(text), build("php", class_name="A", fields={"x": _b64(text)})["forms"]["base64"]):
        r = agent.post("/api/repeater/send", json={"method": "GET", "url": f"{scope.origin}/", "headers": [["Cookie", f"s={quote(v)}"]]})
        assert r.status_code == 200, v


def test_an_internal_address_in_php_that_cannot_be_read_still_asks(agent, scope):  # noqa: F811
    inside = build("pickle", proof="command", command="curl http://10.1.2.3/")["forms"]["base64"]
    for text in ('O:4:"User":1:{s:3:"url";s:3:"http://10.1.2.3/";}', 'a:1:{s:4:"addr";s:99:"nc 10.1.2.3 80', f'O:4:"User":1:{{s:1:"d";s:3:"{inside}";}}',
                 f'N;s:{len(inside)}:"{inside}";', f"!!python/object:a.B\nd: {inside}\n"):
        r = agent.post("/api/repeater/send", json={"method": "GET", "url": f"{scope.origin}/", "headers": [["Cookie", f"s={quote(_b64(text))}"]]})
        assert r.status_code == 428, text


def test_what_follows_a_php_value_is_read_too():
    for text in ('N;a:1:{s:8:"password";s:1:"z";}', 'N;i:1;i:2;i:3;i:4;a:1:{s:8:"password";s:1:"z";}tail', "N;" + _b64('a:1:{s:8:"password";s:1:"z";}')):
        assert _look(headers=FORM, body=b"d=" + quote(_b64(text)).encode())[0].guesses, text
        assert inner(text)[0] == inner(_b64(text))[0]


def test_base64_with_padding_in_a_body_of_no_declared_type_is_no_form():
    for n in range(3):
        value = _b64(pickle.dumps({"a": "x" * n, "u": "http://10.0.0.5/"}, 4))
        for body in (value, f"{value} and more", f"x: {value} {value}"):
            assert "10.0.0.5" in _look(headers=[], body=body.encode())[1]


def test_more_than_50_further_php_values_are_not_taken_as_read():
    tail = 'a:1:{s:4:"host";S:8:"\\31\\30.0.0.5";}'
    assert "10.0.0.5" in _look(headers=FORM, body=b"d=" + quote(_b64("N;" * 50 + tail)).encode())[1]
    for n in (51, 200):
        assert _look(headers=FORM, body=b"d=" + quote(_b64("N;" * n + tail)).encode())[0].unread
    assert not _look(headers=FORM, body=b"d=" + quote(_b64("N;" * 51)).encode())[0].unread


HEAVY = {"pickle": lambda i: b"\x80\4" + b"N0" * 90_000 + b"I%d\n." % i, "php": lambda i: b"N;" * 130_000 + b"i:%d;" % i,
         "array": lambda i: b"a:9000:{" + b"".join(b"i:%d;i:1;" % (i + n) for n in range(9000)) + b"}", "broken": lambda i: b'a:1:{i:%d;s:3:"' % i + b"KGa " * 60_000}


@pytest.mark.parametrize("kind", HEAVY)
def test_all_serialized_data_of_a_request_shares_one_budget(kind):
    """Each piece is within the limits: 900 KB of them took 151 seconds and 1.2 GB."""
    values = [_b64(gzip.compress(HEAVY[kind](i))) for i in range(28)]
    for body, headers in ((lambda vs: b'O:1:"A":1:{' + " ".join(vs).encode(), []), (lambda vs: json.dumps(vs).encode(), []),
                          (lambda vs: "&".join(f"a{i}={quote(v)}" for i, v in enumerate(vs)).encode(), FORM)):
        assert _cheap(lambda: _look(headers=headers, body=body(values)),
                      quarter=lambda: _look(headers=headers, body=body(values[:7])))[0].unread


def test_a_gzip_of_many_members_costs_what_it_unpacks_to():
    text = gzip.compress(b" !!a.b" * 36_000) + gzip.compress(b"") * 21
    start = time.process_time()
    assert _look(headers=[], body=" ".join(["x:"] + [_b64(text + bytes(i % 3)) for i in range(300)]).encode())[0].unread
    assert time.process_time() - start < 5


def test_what_is_built_from_too_much_is_not_taken_as_read():
    heavy = [("a", _b64(gzip.compress(HEAVY["pickle"](i)))) for i in range(6)]
    assert conduct.handed([*heavy, ("b", _b64(pickle.dumps({"u": "10.0.0.5"})))]).unread
    assert not conduct.handed(heavy[:1]).unread


def test_the_budget_says_the_same_whatever_was_read_before(monkeypatch):
    def body(*numbers) -> tuple:
        values = "&".join(f"a{n}={quote(_b64(gzip.compress(HEAVY['pickle'](n))))}" for n in numbers)
        return "http://app.test/", FORM, f"{values}&u=http://10.0.0.5/".encode()
    light, heavy, seen = body(1), body(*range(5)), conduct.Seen()
    for request, asks in ((light, False), (heavy, True), (heavy, True), (light, False), (body(3), False), (heavy, True)):
        for s in (seen, None):
            found = conduct.inspect("POST", "http://app.test:80", request, s)
            assert bool(found.unread) == asks and "10.0.0.5" in "".join(p[1] for p in found.places)      # what is plain is read all the same
    # requests add up only to the much larger budget of the call
    seen = conduct.Seen()
    assert not any(conduct.inspect("POST", "http://app.test:80", body(n), seen).unread for n in range(6))
    monkeypatch.setattr(conduct, "MAX_COST_CALL", conduct.MAX_COST)
    assert conduct.inspect("POST", "http://app.test:80", body(7), seen).unread


def test_a_large_packed_value_that_begins_with_another_wrapping_asks():
    noise = random.Random(1).randbytes(300_000)
    data = pickle.dumps({"a": noise, "u": "10.0.0.5"}, 4)
    php = b'a:1:{s:1:"u";s:300008:"10.0.0.5' + b"a" * 300_000 + b'";}'
    for packed in (base64.b64encode(data), base64.encodebytes(data), gzip.compress(data), zlib.compress(data), quote(data).encode(), base64.b64encode(php), quote(php).encode()):
        assert _look(body=b"d=" + quote(_b64(gzip.compress(packed))).encode())[0].unread and _look(body=gzip.compress(packed))[0].unread


P4 = pickle.dumps(_Touches("curl 10.0.0.5"), 4)
LONG = pickle.dumps(_Touches("curl 10.0.0.5 #" + "a" * 4000), 4)


def _multipart(data: bytes) -> dict:
    return {"headers": [("Content-Type", "multipart/form-data; boundary=BB")],
            "body": b'--BB\r\nContent-Disposition: form-data; name="f"; filename="a"\r\n\r\n' + data + b"\r\n--BB--\r\n"}


@pytest.mark.parametrize("data", [P4, pickle.dumps(_Touches("curl 10.0.0.5"), 2), gzip.compress(P4, mtime=0x6B4F572F), JAVA + b"t\0\x0dcurl 10.0.0.5", P4[:-1] + b"0\x8c\2\r\n."],
                         ids=["p4", "p2", "gzip", "java", "crlf"])
def test_raw_binary_data_keeps_its_bytes(data):
    q = quote(data, safe="")
    for kw in ({"url": f"/?d={q}"}, {"headers": FORM, "body": f"d={q}".encode()}, {"headers": [("Cookie", f"d={q}")]}, {"url": f"/x/{q}"}, _multipart(data)):
        assert "10.0.0.5" in _look(**kw)[1], kw
    for inside in (pickle.dumps({"d": data}), b'a:1:{i:0;s:%d:"%s";}' % (len(data), data)):         # raw bytes in a string of another object
        assert "10.0.0.5" in _look(headers=FORM, body=b"d=" + quote(_b64(inside)).encode())[1]


def test_a_password_in_raw_binary_data_counts_and_its_bytes_reach_no_text():
    pw = quote(pickle.dumps({"password": "hunter2"}, 4), safe="")
    assert _look(headers=FORM, body=f"d={pw}".encode())[0].guesses and _look(headers=[("Cookie", f"d={pw}")])[0].guesses
    found, inside = _look(url="/%ff?%fe=http://10.0.0.5%80/", headers=FORM, body=b"u=http://10.0.0.5\xff/&\xfd=1")
    json.dumps([found.places, inside], ensure_ascii=False).encode()          # (half a surrogate pair would raise)


@pytest.mark.parametrize("kw", [
    {"headers": FORM, "body": b"d=" + quote(base64.encodebytes(LONG)).encode()}, {"body": base64.encodebytes(LONG)},
    {"headers": [("Content-Type", "application/json")], "body": json.dumps({"d": base64.encodebytes(LONG).decode()}).encode()},
    {"headers": [("Content-Type", "text/xml")], "body": b"<a><d>\r\n  " + base64.encodebytes(LONG).replace(b"\n", b"\r\n  ") + b"</d></a>"},
    {"headers": [("Content-Type", "text/xml")], "body": b"<a><d>" + base64.b64encode(LONG) + b"</d></a>"},
    {"headers": [("Authorization", f"Bearer {_b64(P4)}")]}, {"headers": [("Cookie", f's="{_b64(P4)}"')]}, {"headers": [("Cookie", f"s={_b64(P4)}.c2lnbmF0dXJl")]},
    {"headers": [("Cookie", "s=" + quote(json.dumps({"d": _b64(P4)})))]}, {"headers": [("Cookie", "s=" + _b64(b'\4\x08I"\x1bcurl http://10.0.0.5') + "--0a1b2c3d")]},
    {"headers": FORM, "body": b"d=" + quote(_b64(gzip.compress(b"") + gzip.compress(P4))).encode()},
    {"headers": FORM, "body": b"d=" + quote(_b64('a:1:{s:16:"http://10.0.0.5/";i:1;}')).encode()}],
    ids=["mime-form", "mime-body", "mime-json", "mime-xml", "long-xml", "bearer", "quoted", "signed", "json-cookie", "rails", "two-gzips", "php-key"])
def test_base64_in_lines_and_inside_a_longer_text(kw):
    assert "10.0.0.5" in _look(**kw)[1]


def test_base64_in_lines_is_read_in_a_time_that_grows_with_its_size():
    for text in (base64.encodebytes(b"\1" * 700_000), base64.encodebytes(b"\1" * 700_000) + b"!", b"abcd efgh " * 100_000 + b"!", b"!, " + b"KGa " * 250_000,
                 b"a" * 12 + b"=" * 900_000 + b"x", b"!, KG" + b"aaaaaaaaa\n" * 90_000 + b"!"):
        start = time.process_time()
        inner(text)
        assert time.process_time() - start < 5


def test_a_field_named_host_in_a_header_s_object_is_no_host_header():
    v = 'O:1:"A":1:{s:4:"host";s:8:"10.0.0.5";}'
    assert "10.0.0.5" in _look(headers=[("X-Data", _b64(v))])[1] and "10.0.0.5" in _look(headers=[("X-Data", v)])[1]


@pytest.mark.parametrize("data", [
    pickle.dumps({"pin": 1234}), pickle.dumps({"password": ["a", "b"]}), b'{"pin":1234,"x":"_$$ND_FUNC$$_function(){}()"}', b'{"password":{"$in":["a"]},"x":"_$$ND_FUNC$$_function(){}()"}',
    b'a:1:{s:3:"pin";i:1234;}', b'a:1:{s:8:"password";a:1:{s:3:"$in";a:1:{i:0;s:1:"x";}}}'])
def test_numbers_and_lists_count_as_guesses_too(data):
    assert _look(headers=FORM, body=b"d=" + quote(_b64(data)).encode())[0].guesses


def test_harmless_yaml_and_node_data_and_code_ask_nothing(agent, scope):  # noqa: F811
    texts = [*build("yaml", seconds=5)["forms"].values(), *build("node", seconds=1)["forms"].values(), "x = !user.isAdmin\nreturn !!user.isAdmin",
             "--- !ruby/object:Gem::Installer\ni: x\n", "a: !!com.app.User\n  name: !!com.app.Name [x]\n"]
    for text in texts:
        r = agent.post("/api/repeater/send", json={"method": "GET", "url": f"{scope.origin}/", "headers": [["Cookie", f"s={quote(text)}"]]})
        assert r.status_code == 200, text
    nested = build("php", class_name="A", fields={"y": build("yaml", proof="command", command="curl 10.0.0.5")["forms"]["base64"]})["forms"]["base64"]
    assert "10.0.0.5" in _look(headers=FORM, body=b"d=" + quote(nested).encode())[1]


def test_a_large_viewstate_asks_nothing():
    label = b"\5\x1fProduct No. 1: 12.50 EUR / piece."
    v = _b64(b"\xff\1" + label * 6000 + b"\5\x14http://shop.example/" + b"\x32\x40System.Web, Version=10.0.0.0, Culture=neutral")
    found = conduct.inspect("POST", "http://app.test:80", ("http://app.test/", [], f"__VIEWSTATE={quote(v)}&a=1".encode()))
    assert not found.unread and not found.changes and not conduct.internal([{"found": found, "connect": "http://app.test:80"}])


def test_objects_deep_inside_each_other_are_not_taken_as_read():
    v = "x"
    for _ in range(5):
        v = build("php", class_name="A", fields={"a": v})["forms"]["base64"]
    assert conduct.inspect("GET", "http://app.test:80", (f"http://app.test/?d={quote(v)}", [], b"")).unread


def test_many_requests_are_judged_quickly():
    seen, start = conduct.Seen(), time.monotonic()
    for n in range(3000):
        v = build("pickle", proof="command", command=f"id {n}")["forms"]["base64"]
        conduct.inspect("GET", "http://app.test:80", (f"http://app.test/?d={quote(v)}", [], b""), seen)
    assert time.monotonic() - start < 10


def test_mcp_tools(agent_api, monkeypatch):
    class Client:
        def __enter__(self):
            return agent_api

        def __exit__(self, *_):
            pass
    from blackwall.mcp_tools import engine
    monkeypatch.setattr(engine, "_check_blackwall_running", lambda: None)
    monkeypatch.setattr(engine, "_client", Client)
    d = mcp_server.serialized_read(USER, [{"path": ["admin"], "value": True}], max_rows=2)
    assert len(d["rows"]) == 2 and d["rows_left_out"] and "b:1;" in d["forms"]["raw"]
    assert mcp_server.serialized_read(_b64(JAVA))["notes"][0].startswith("Only recognised")
    assert mcp_server.serialized_build("pickle", seconds=0)["forms"]["raw"] == "ctime\nsleep\n(I0\ntR."
    agent_api.cookies.set("lang", "en")             # as the MCP server's client does
    with pytest.raises(RuntimeError, match="cannot build 'java'"):
        mcp_server.serialized_build("java")


# -- the screen --------------------------------------------------------------------------------------------
def _screen(main: str):
    return _page("const answers = " + json.dumps({"read": read(USER), "edit": read(USER, [{"path": ["admin"], "value": True}]),
                                                  "evil": read('a:1:{s:28:"<img src=x onerror=alert(1)>";s:9:"<b>hi</b>";}'),
                                                  "built": build("pickle")}) + ";" + main)


def test_ui_reads_selects_and_edits_a_php_field():
    out = _screen("""engine = (m, u, b) => u.endsWith("/read") ? (b.edits.length ? answers.edit : answers.read) : undefined;
      $("#ser-input").value = "x"; await $("#ser-read").onclick(); const rows = $("#ser-rows").children;
      const shown = rows.map((tr) => tr.children.map((c) => c.textContent));
      rows[3].onclick(); const picked = [$("#ser-type").value, $("#ser-value").value, $("#ser-add").disabled, $("#ser-class").disabled];
      $("#ser-value").value = "true"; await $("#ser-set").onclick();
      const last = calls.filter((c) => c.url.endsWith("/read")).pop().body;
      $("#ser-input").oninput();
      done([shown, picked, last, $("#ser-input").value, $("#ser-forms").textContent, $("#ser-view").hidden]);""")
    shown, picked, last, box, forms, hidden = out
    assert shown[0] == ["(outermost)", "object User (4)", ""] and shown[3] == ["admin", "protected bool", "false"]
    assert picked == ["bool", "false", True, True]
    assert last == {"input": "x", "edits": [{"path": ["admin"], "type": "bool", "value": "true"}]}
    assert box.startswith("O%3A4") and "Base64url" in forms and hidden       # (raw holds a NUL: the box takes the URL form)


def test_ui_shows_the_target_s_text_as_text():
    out = _screen("""engine = (m, u) => u.endsWith("/read") ? answers.evil : undefined;
      $("#ser-input").value = "x"; await $("#ser-read").onclick();
      const cells = $("#ser-rows").children[1].children; done(cells.map((c) => [c.textContent, c.children.length]));""")
    assert out[0] == ["<img src=x onerror=alert(1)>", 0] and out[2] == ["<b>hi</b>", 0]
    app = (Path(serialized.__file__).parent / "web" / "static" / "app.js").read_text("utf-8")
    part = app[app.index("// ---- Serialized data"):app.index("// ---- JWT ---")]
    assert "innerHTML" not in part and "insertAdjacentHTML" not in part


def test_ui_builds_and_says_what_is_wrong():
    out = _screen("""engine = (m, u) => u.endsWith("/build") ? answers.built : undefined;
      $("#ser-b-format").value = "pickle"; $("#ser-b-proof").value = "delay"; $("#ser-b-format").onchange();
      const hidden = ["class", "proof", "seconds", "callback", "command", "fieldbox"].map((k) => $("#ser-b-" + k).hidden);
      $("#ser-b-seconds").value = "2h"; await $("#ser-build").onclick(); const bad = $("#ser-b-state").textContent;
      $("#ser-b-seconds").value = "5"; await $("#ser-build").onclick(); const raw = $("#ser-b-forms").textContent;
      $("#ser-b-format").value = "php"; $("#ser-b-fields").value = '{"id":9007199254740993}'; await $("#ser-build").onclick();
      done([hidden, bad, raw, calls.pop().raw]);""")
    assert out[0] == [True, False, False, True, True, True] and "whole number" in out[1] and "ctime" in out[2] and "9007199254740993" in out[3]
