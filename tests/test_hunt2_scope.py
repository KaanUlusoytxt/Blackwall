"""Scope entries that nobody could match, scope imports, network settings and the listen address (second hunt, 2026-12)."""
from __future__ import annotations

import argparse
import json
import logging
import os
import threading
import types

import pytest
from conftest import _self_signed
from test_hunt_ui import _page

from blackwall import browser, cli, config, desktop, h1scope, launch, netcfg, ratelimit

EN = {"Cookie": "lang=en"}


@pytest.fixture
def scope():
    before = dict(config.load())

    def put(allowed, excluded=(), on=True):
        config.save(dict(config.load(), scope_enabled=on, allowed_hosts=list(allowed), excluded_hosts=list(excluded)))
    yield put
    config.save(before)


def _cfg(allowed, excluded=()):
    return {"scope_enabled": True, "allowed_hosts": list(allowed), "excluded_hosts": list(excluded)}


def _import(api, text, **kw):
    return api.post("/api/scope/import", json={"text": text, "apply": True, **kw}, headers=EN)


def _lists():
    c = config.load()
    return c["scope_enabled"], c["allowed_hosts"], c["excluded_hosts"]


# -- entries typed on the Scope screen ------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["admin.a.test:8443", "http://admin.a.test", "admin.a.test/panel", "10.0.0.1-10.0.0.20",
                                 "10.0.0.30-40", "10.0.0.300", "*.", "http://faß.de"])
@pytest.mark.parametrize("field", ["allowed_hosts", "excluded_hosts"])
def test_an_entry_that_matches_no_host_is_refused_and_named(api, scope, bad, field):
    scope(["*.a.test"], ["old.a.test"])
    r = api.post("/api/scope", json={field: ["ok.a.test", bad]}, headers=EN)
    assert r.status_code == 400 and f"'{bad}'" in r.json()["detail"] and "ok.a.test" not in r.json()["detail"]
    assert api.post("/api/scope", json={field: bad}, headers={"Cookie": "lang=tr"}).json()["detail"].startswith("Geçerli bir host değil")
    assert _lists() == (True, ["*.a.test"], ["old.a.test"])


@pytest.mark.parametrize("text, named", [("10.0.0.1 - 10.0.0.20", "-"), ("10.0.0.1 -20", "-20"), ("10.0.0.1 \u2013 20", "\u2013"),
                                         ("_ --", "--"), ("*.-", "*.-"), ("10.0.0.5-3rd", "10.0.0.5-3rd")])
@pytest.mark.parametrize("split", [False, True])
def test_a_range_with_spaces_is_not_saved_as_its_two_ends(api, scope, text, named, split):
    scope(["10.0.0.0/24"])                       # the page sends the pieces, an API client may send the string
    r = api.post("/api/scope", json={"excluded_hosts": text.split() if split else text}, headers=EN)
    assert r.status_code == 400 and f"'{named}'" in r.json()["detail"]
    assert _lists() == (True, ["10.0.0.0/24"], [])
    assert config.scope_entry("_dmarc.a.test") == "_dmarc.a.test" and config.scope_entry("10.0.0.5-3rd.a.test") == "10.0.0.5-3rd.a.test"


def _xn(label):
    return "xn--" + label.encode("punycode").decode()


@pytest.mark.parametrize("entry, host", [
    ("*हिन्दी*.test", _xn("xहिन्दी")), ("*ที่*.test", _xn("ที่x")), ("*col·legi*.test", _xn("col·legi")),
    ("*😀*.test", _xn("a😀")), ("😀.test", _xn("😀")), ("faß.test", _xn("faß")), ("faß.test", "fass"), ("*.faß.test", "www.fass")])
def test_an_excluded_unicode_name_or_pattern_is_kept_and_counts(api, scope, caplog, monkeypatch, entry, host):
    monkeypatch.setattr(config, "_told_entries", set())
    scope(["*.test"])
    assert config.host_in_scope(f"{host}.test")
    with caplog.at_level(logging.WARNING, "blackwall.config"):
        assert api.post("/api/scope", json={"excluded_hosts": [entry]}).status_code == 200
    assert not config.host_in_scope(f"{host}.test") and config.host_in_scope("xn--mller-kva.test")
    assert "matches nothing" not in caplog.text
    assert h1scope.parse(f"! {entry}")["excluded"] == [entry]


@pytest.mark.parametrize("bad", ["*ü/x*.test", "*ü:80*", "*ü@*.test", "*ü%*.test", "*ü\u3002*", "*ü\u00a0x*.test"])
def test_a_unicode_pattern_no_host_can_match_is_refused(bad):
    assert h1scope.to_glob("*ü%*.test") is h1scope.to_glob("*ü\u3002*.test") is None
    with pytest.raises(ValueError):
        config.scope_entry(bad, exclusion=True)


def test_the_rate_of_a_host_counts_in_every_spelling():
    n = ratelimit.normalize({"rps": 10, "per_host": {"2001:db8:0::1": 1, "[2001:db8::2]": 2, "*.münchen.test": 3, "A.test": 4, "a.test.": 5, " ": 6}})
    assert n["per_host"] == {"2001:db8::1": 1, "2001:db8::2": 2, "*.xn--mnchen-3ya.test": 3, "a.test": 4}      # of two the slower
    cfg = {"rate_limit": n}
    for host, rps in (("2001:db8:0::1", 1), ("[2001:db8::1]:443", 1), ("2001:db8::2", 2), ("www.münchen.test", 3), ("b.test", 10)):
        assert ratelimit.rate_for(host, "intruder", cfg) == rps, host


def test_an_exclusion_with_a_trailing_dot_or_brackets_counts(api, scope):
    scope(["*.a.test", "::/0"])
    r = api.post("/api/scope", json={"excluded_hosts": "admin.a.test., [::1] *test*.a.test. faß.de *t[0-9]?.a.test"})
    assert r.status_code == 200
    assert r.json()["excluded_hosts"] == ["admin.a.test", "::1", "*test*.a.test", "faß.de", "*t[0-9]?.a.test"]
    assert not any(config.host_in_scope(h) for h in ("admin.a.test", "::1", "xtest1.a.test", "t1x.a.test"))
    assert config.host_in_scope("www.a.test")
    assert api.post("/api/scope", json={"allowed_hosts": ["faß.de"]}).status_code == 400     # allowed: nobody knows which name is dialled


def test_a_stored_exclusion_that_matched_nothing_is_read_as_its_host(caplog, monkeypatch):
    monkeypatch.setattr(config, "_told_entries", set())
    raw = {"scope_enabled": True, "allowed_hosts": ["*.a.test", "10.0.0.0/24", "b.test:80"],
           "excluded_hosts": ["http://admin.a.test/x", "pay.a.test:8443", "dot.a.test.", "10.0.0.1-10.0.0.3", "10.0.0.9-1"]}
    with caplog.at_level(logging.WARNING, "blackwall.config"):
        c = config._normalize(raw)
        config._normalize(raw)
    assert c["excluded_hosts"] == ["admin.a.test", "pay.a.test", "dot.a.test", "10.0.0.1", "10.0.0.2/31", "10.0.0.9-1"]
    assert c["allowed_hosts"] == raw["allowed_hosts"]                  # an allowed one keeps a host closed: not touched
    said = [r.getMessage() for r in caplog.records]
    assert len(said) == 5 and any("'10.0.0.9-1'" in m and "matches nothing" in m for m in said)     # each once


def test_one_address_has_one_spelling():
    assert config.canon_host("2606:4700:0::1111") == config.canon_host("2606:4700::1111") == "2606:4700::1111"
    assert config.canon_entry("[2001:DB8:0::1]") == "2001:db8::1" and config.canon_entry("[x]") == "[x]"
    assert config.canon_entry("*.") == "*."
    net = _cfg(["2606:4700::/32"], ["2606:4700::1111"])
    assert not config.host_in_strict_scope("2606:4700:0::1111", net) and config.host_in_strict_scope("2606:4700::1112", net)
    for host, rule in (("16843009", "1.1.1.0/24"), ("::ffff:1.1.1.1", "1.1.1.1"), ("0x1.1.1.1", "1.1.1.*"), ("1.1.1.1", "16843009")):
        assert config.excluded_by(host, _cfg(["*"], [rule])) == rule, host
    assert config.host_in_scope("1.1.2.1", _cfg(["*"], ["1.1.1.0/24"]))
    assert not config.host_in_scope("16843009", _cfg(["1.1.1.0/24"]))            # the allow-list does not get wider


def test_the_page_knows_two_spellings_of_an_ipv6_address():
    got = _page("""const c = { allowed_hosts: ["2001:db8::/32"], excluded_hosts: ["2001:db8::1"] };
      done(["2001:db8:0::1", "2001:db8::1", "2001:db8::2"].map((h) => scopeCovers(h, c)));""")
    assert got == [False, False, True]


# -- a config file that disappears ----------------------------------------------------------------------

def test_a_config_file_that_disappears_does_not_open_the_scope(monkeypatch, tmp_path, caplog):
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "c.json")
    monkeypatch.setattr(config, "_cache", {"mtime": None, "data": None})
    monkeypatch.setattr(config, "_unreadable_seen", set())
    assert config.load()["allowed_hosts"] == []                         # the first start still seeds
    config.save(dict(config.load(), **_cfg(["a.test"]), global_headers=[{"name": "X-Me", "value": "1"}]))
    config.CONFIG_PATH.unlink()
    with caplog.at_level(logging.WARNING, "blackwall.config"):
        assert not config.host_in_scope("b.test")
    assert "is gone" in caplog.text
    on_disk = json.loads(config.CONFIG_PATH.read_text("utf-8"))
    assert on_disk["allowed_hosts"] == ["a.test"] and on_disk["global_headers"][0]["name"] == "X-Me"


@pytest.mark.parametrize("when", ["before the check", "before the save"])
def test_a_file_the_other_process_wrote_back_is_not_called_damaged(monkeypatch, tmp_path, caplog, when):
    path = tmp_path / "c.json"
    monkeypatch.setattr(config, "CONFIG_PATH", path)
    monkeypatch.setattr(config, "_cache", {"mtime": None, "data": None})
    monkeypatch.setattr(config, "_unreadable_seen", set())
    config.save(dict(config.load(), **_cfg(["a.test"])))
    theirs = path.read_text("utf-8").replace("a.test", "b.test")
    kept = tmp_path / "c.json.damaged"
    kept.write_text("an earlier one")
    path.unlink()
    if when == "before the check":
        class Late(type(path)):                  # gone at the first look, there right after it
            looked = False

            def stat(self, **kw):
                if not Late.looked:
                    Late.looked = True
                    path.write_text(theirs, "utf-8")
                    raise FileNotFoundError(str(self))
                return super().stat(**kw)
        monkeypatch.setattr(config, "CONFIG_PATH", Late(path))
    else:
        save = config.save
        monkeypatch.setattr(config, "save", lambda data: (path.write_text(theirs, "utf-8"), save(data))[1])
    with caplog.at_level(logging.WARNING, "blackwall.config"):
        got = config.load()["allowed_hosts"]
    assert kept.read_text() == "an earlier one" and "could not be read" not in caplog.text
    if when == "before the check":
        assert got == ["b.test"] and json.loads(path.read_text("utf-8"))["allowed_hosts"] == ["b.test"]


def test_the_missing_file_is_told_once_until_it_is_there_again(monkeypatch, tmp_path, caplog):
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "c.json")
    monkeypatch.setattr(config, "_cache", {"mtime": None, "data": None})
    monkeypatch.setattr(config, "_unreadable_seen", set())
    config.save(dict(config.load(), **_cfg(["a.test"])))
    write = config._write

    def full(text):
        raise OSError(28, "No space left on device")
    with caplog.at_level(logging.WARNING, "blackwall.config"):
        monkeypatch.setattr(config, "_write", full)
        config.CONFIG_PATH.unlink()
        assert [config.load()["allowed_hosts"] for _ in range(3)] == [["a.test"]] * 3
        assert caplog.text.count("is gone") == 1
        monkeypatch.setattr(config, "_write", write)
        config.load()
        config.CONFIG_PATH.unlink()
        config.load()
    assert caplog.text.count("is gone") == 2 and config.CONFIG_PATH.exists()


# -- scope import -----------------------------------------------------------------------------------------

def test_an_excluded_host_family_keeps_its_pattern():
    r = h1scope.parse("*.a.test\n! *-staging.a.test\n! https://*test.a.test:8443/x\n! **.dev.a.test\n")
    assert r["excluded"] == ["*-staging.a.test", "*test.a.test", "*.dev.a.test"] and not r["skipped"]
    c = _cfg(r["allowed"], r["excluded"])
    assert not any(config.host_in_strict_scope(h, c) for h in ("api-staging.a.test", "mytest.a.test", "x.dev.a.test"))
    assert config.host_in_strict_scope("api.a.test", c)


def test_an_allowed_host_family_is_skipped_not_turned_into_a_dead_pattern():
    r = h1scope.parse("*-api.a.test\n*b.test")
    assert r["allowed"] == ["*.b.test"] and [s["identifier"] for s in r["skipped"]] == ["*-api.a.test"]


def test_non_ascii_names_are_imported():
    r = h1scope.parse("*.münchen.test\n! https://admin.münchen.test/\n! *müller*.test\n! faß.de\nfaß.de")
    assert r["allowed"] == ["*.xn--mnchen-3ya.test"]
    assert r["excluded"] == ["admin.xn--mnchen-3ya.test", "*müller*.test", "faß.de"]
    assert [(s["identifier"], "xn--" in s["reason"]) for s in r["skipped"]] == [("faß.de", True)]
    c = _cfg(["*"], r["excluded"])
    assert not config.host_in_scope("admin.münchen.test", c) and not config.host_in_scope("xn--mllerei-n2a.test", c)


def test_ip_ranges_become_networks_or_are_skipped():
    r = h1scope.parse("10.0.0.0/24\n! 10.0.0.1-10.0.0.20\n! 10.0.0.30 - 40\n! 10.0.0.9-10.0.0.2\n! 10.0.0-5.1\n! 10.0.0.0/33\n! 10-0-0-1.a.test")
    c = _cfg(r["allowed"], r["excluded"])
    shut = {n for n in range(256) if not config.host_in_strict_scope(f"10.0.0.{n}", c)}
    assert shut == {*range(1, 21), *range(30, 41)} and "10-0-0-1.a.test" in r["excluded"]
    assert [s["identifier"] for s in r["skipped"]] == ["10.0.0.9-10.0.0.2", "10.0.0-5.1", "10.0.0.0/33"]


@pytest.mark.parametrize("line, excluded", [
    ("10.0.0.5 - 3rd party", ["10.0.0.5"]), ("10.0.0.5 - 24/7 production", ["10.0.0.5"]), ("10.0.0.5 - 2 servers", ["10.0.0.5"]),
    ("10.0.0.5 - 300", ["10.0.0.5"]), ("10.0.0.5 - 2024 only", ["10.0.0.5"]), ("10.0.0.5-3rd", []), ("10.0.0.4 - 5 servers", ["10.0.0.4/31"]),
    ("10.0.0.4 - 5, 10.0.0.8 \u2013 10.0.0.9", ["10.0.0.4/31", "10.0.0.8/31"])])
def test_a_remark_after_an_address_does_not_take_its_exclusion_away(line, excluded):
    r = h1scope.parse(f"10.0.0.0/24\n! {line}")
    assert r["excluded"] == excluded
    assert excluded or [s["identifier"] for s in r["skipped"]] == [line]


def test_a_remark_does_not_widen_what_is_in_scope():
    assert h1scope.parse("10.0.0.4 - 7 servers")["allowed"] == ["10.0.0.4"]
    assert h1scope.parse("10.0.0.4 - 7, a.test")["allowed"] == ["10.0.0.4/30", "a.test"]


@pytest.mark.parametrize("text, replace", [("! http://a.test/blog", False), ("a.test\n! https://a.test/blog", True), ("! b.test", True)])
def test_an_import_that_would_open_the_scope_is_refused(api, scope, text, replace):
    scope(["a.test"])
    r = _import(api, text, replace=replace)
    assert r.status_code == 409 and "lets every host through" in r.json()["detail"]
    assert ("/blog" in r.json()["detail"]) == ("/blog" in text)          # it names the line to take out
    assert _lists() == (True, ["a.test"], [])


def test_exclusions_alone_can_be_imported_without_a_scope(api, scope):
    scope([], on=False)
    assert _import(api, "! b.test").status_code == 200
    assert _lists() == (False, [], ["b.test"])


def test_an_import_says_which_hosts_an_exclusion_keeps_out(api, scope):
    scope(["x.test", "y.test"], ["api.a.test", "*.c.test"])
    text = "api.a.test\n*.b.test\nz.c.test\n! www.b.test\n! https://y.test/admin"
    want = [{"host": "api.a.test", "rule": "api.a.test"}, {"host": "y.test", "rule": "y.test"}]       # www.b.test is no conflict
    preview = api.post("/api/scope/import", json={"text": text}).json()
    assert preview["conflicts"] == want and _lists()[1] == ["x.test", "y.test"]
    got = _import(api, text).json()
    assert got["conflicts"] == want
    assert "api.a.test" not in got["allowed"] and "*.b.test" in got["allowed"]
    assert got["paths"] == [{"identifier": "https://y.test/admin", "host": "y.test"}]
    # listed by name now, z.c.test wins over the pattern: in scope, so no conflict
    assert config.host_in_scope("z.c.test") and "z.c.test" in got["allowed"]


def test_the_import_result_shows_conflicts_and_whole_hosts():
    out = _page("""engine = (m, u) => u === "/api/scope/import" ? { format: "text", allowed: [], excluded: ["y.test"], skipped: [], instructions: [],
        conflicts: [{ host: "api.a.test", rule: "*.a.test" }], paths: [{ identifier: "https://y.test/admin", host: "y.test" }] } : undefined;
      $("#scope-import-text").value = "x"; await scopeImport(false, false); done($("#scope-import-out").textContent);""")
    assert "api.a.test — *.a.test" in out and "https://y.test/admin → y.test" in out


@pytest.mark.parametrize("note, rps", [
    ("Do not send more than 1,000 requests per minute", 16.667), ("1,000,000 requests per minute", 16666.667), ("1.500 req/min", 25.0),
    ("1.500 rps", 1.5), ("0.125 rps", 0.125), ("0,250 requests per second", 0.25), ("2,5 rps", 2.5), ("1,200 rps", 1200.0), ("300 req/min", 5.0)])
def test_the_suggested_rate_reads_thousands(note, rps):
    assert h1scope.suggested_rps(note) == rps


# -- network settings ------------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [{"upstream": "http://127.0.0.1:99999"}, {"upstream": "http://127.0.0.1:0"},
                                 {"reverse": ["https://a.test:70000@8081"]}])
def test_a_port_that_cannot_be_is_refused(api, bad):
    before = config.load()["network"]
    r = api.post("/api/network", json=bad, headers=EN)
    assert r.status_code == 400 and "65535" in r.json()["detail"] and config.load()["network"] == before
    assert "olmalı" in api.post("/api/network", json=bad, headers={"Cookie": "lang=tr"}).json()["detail"]


def test_a_stored_reverse_listener_with_an_impossible_port_does_not_stop_the_others():
    s = netcfg.normalize_settings({"reverse": ["https://a.test@99999", "https://b.test@8082"], "upstream": "http://p.test:99999"})
    assert s["reverse"] == ["https://b.test@8082"]
    assert s["upstream"]                     # dropped, the tools would go to the target without the proxy


def test_a_pass_through_regex_keeps_its_case():
    s = netcfg.normalize_settings({"passthrough": [r"^\D+\.Pin\.test:443$", "PIN.Example", "*.B.test"]}, strict=True)
    assert s["passthrough"] == [r"^\D+\.Pin\.test:443$", "pin.example", "*.b.test"]


def test_a_client_certificate_that_cannot_be_used_is_refused(tmp_path, monkeypatch, caplog):
    from cryptography.hazmat.primitives import serialization
    cert, key = (open(p, "rb").read() for p in _self_signed(tmp_path))
    enc = serialization.load_pem_private_key(key, None).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"secret"))
    folder = tmp_path / "certs"
    folder.mkdir()
    files = {"both.pem": key + cert, "certfirst.pem": cert + key, "certonly.pem": cert, "keyonly.pem": key, "enc.pem": enc + cert, "text": b"host\n"}
    for name, data in files.items():
        (folder / name).write_bytes(data)
    monkeypatch.chdir(tmp_path)
    for name in ("certonly.pem", "keyonly.pem", "enc.pem", "text"):
        with pytest.raises(ValueError, match="private key") as e:
            netcfg.normalize_settings({"client_cert": f"certs/{name}"}, strict=True)
        assert "özel anahtar" in e.value.tr
    for name in ("both.pem", "certfirst.pem"):          # stored absolute: the proxy runs in another directory
        assert netcfg.normalize_settings({"client_cert": f"certs/{name}"}, strict=True)["client_cert"] == str(folder / name)
    with caplog.at_level(logging.WARNING, "blackwall.netcfg"):       # a folder may hold other files; they are named
        assert netcfg.normalize_settings({"client_cert": "certs"}, strict=True)["client_cert"] == str(folder)
    assert "certonly.pem" in caplog.text and "both.pem" not in caplog.text


def test_a_certificate_folder_that_cannot_be_listed_is_refused(api, monkeypatch, tmp_path):
    before = config.load()["network"]
    real = os.listdir

    def listdir(path="."):
        if str(path) == str(tmp_path):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path)
    monkeypatch.setattr(os, "listdir", listdir)
    for lang, text in (("en", "cannot be used"), ("tr", "kullanılamıyor")):
        r = api.post("/api/network", json={"client_cert": str(tmp_path)}, headers={"Cookie": f"lang={lang}"})
        assert r.status_code == 400 and text in r.json()["detail"] and "Permission denied" in r.json()["detail"]
    assert config.load()["network"] == before


# -- listen address and exit status ------------------------------------------------------------------------

@pytest.mark.parametrize("value", ["", "  "])
def test_an_empty_listen_host_is_not_every_interface(monkeypatch, value):
    monkeypatch.setenv("BLACKWALL_LISTEN_HOST", value)
    assert cli.build_parser().parse_args([]).listen_host == "127.0.0.1"
    args = cli.build_parser().parse_args(["--listen-host", value, "--agent-proxy-port", "8081"])
    with pytest.raises(SystemExit, match="--listen-host is empty"):
        cli._check_listen(args)


def test_the_desktop_window_warns_about_an_open_listener(monkeypatch, capsys):
    monkeypatch.setattr(launch, "wait_port", lambda *a, **k: True)
    monkeypatch.setattr(launch, "login_url", lambda *a: "http://x.test/")
    window = types.SimpleNamespace(events=types.SimpleNamespace(closed=set()))

    class Closed:
        def __iadd__(self, f):
            return self
    window.events.closed = Closed()
    webview = types.SimpleNamespace(create_window=lambda *a, **k: window, start=lambda *a, **k: None, settings={})
    args = argparse.Namespace(listen_host="0.0.0.0", web_port=1, proxy_port=2, agent_proxy_port=3)
    desktop._show_window(args, webview, "127.0.0.1", lambda: None)
    assert "listening on 0.0.0.0" in capsys.readouterr().err


def test_without_pywebview_the_message_names_the_login_url(monkeypatch, capsys):
    monkeypatch.setitem(__import__("sys").modules, "webview", None)
    monkeypatch.setattr(cli, "run_headless", lambda args: 0)
    assert desktop.run(argparse.Namespace(web_port=8000)) == 0
    err = capsys.readouterr().err
    assert "Login URL" in err and "http://127.0.0.1:8000" not in err


@pytest.mark.parametrize("stopped, status", [(False, 1), (True, 0)])
def test_the_exit_status_tells_a_crashed_proxy_from_a_stop(monkeypatch, stopped, status):
    monkeypatch.setattr(launch, "wait_port", lambda *a, **k: True)
    monkeypatch.setattr(launch, "login_url", lambda *a: "http://x.test/")
    done = threading.Event()
    waits = []

    def wait(t):                             # the first look finds the proxy dead; a Ctrl-C may be seen just after
        waits.append(t)
        if stopped and len(waits) > 1:
            done.set()
        return done.is_set()
    fake = types.SimpleNamespace(is_set=done.is_set, wait=wait)
    args = argparse.Namespace(listen_host="127.0.0.1", web_port=1, proxy_port=2, agent_proxy_port=3)
    assert cli._serve(args, types.SimpleNamespace(poll=lambda: -9), fake) == status


def test_both_browsers_use_the_address_the_proxy_listens_on(api, monkeypatch):
    from blackwall import agentbrowser
    from blackwall.web import browser_routes, common
    monkeypatch.setenv("BLACKWALL_LISTEN_HOST", "127.0.0.2")
    monkeypatch.setenv("PROXY_PORT", "8080")
    monkeypatch.setenv("AGENT_PROXY_PORT", "8081")
    dialled, opened = [], []

    def dial(addr, timeout=None):
        dialled.append(addr)
        raise OSError
    monkeypatch.setattr("socket.create_connection", dial)
    assert common._proxy_listening(8080) is False and dialled == [("127.0.0.2", 8080)]
    monkeypatch.setattr(browser, "open_browser", lambda **k: opened.append((k["proxy_host"], k["proxy_port"])) or {"pid": 1})
    monkeypatch.setattr(agentbrowser.manager, "open", lambda name, url, proxy, *a: opened.append(proxy) or {})
    monkeypatch.setattr(browser_routes, "_proxy_listening", lambda port: False)
    r = api.post("/api/browser/open", headers=EN)
    assert r.status_code == 409 and "127.0.0.2:8080" in r.json()["detail"] and not opened
    assert "127.0.0.2:8081" in api.post("/api/agent-browser/open", json={}).json()["detail"]
    monkeypatch.setattr(browser_routes, "_proxy_listening", lambda port: True)
    assert api.post("/api/browser/open").status_code == api.post("/api/agent-browser/open", json={}).status_code == 200
    assert opened == [("127.0.0.2", 8080), "127.0.0.2:8081"]
    monkeypatch.setenv("BLACKWALL_LISTEN_HOST", "0.0.0.0")
    assert launch.proxy_host() == "127.0.0.1"


def test_the_docs_describe_the_browsers_certificate_handling():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for name in ("install.md", "features.md"):
        with open(os.path.join(root, "docs", name), encoding="utf-8") as f:
            assert "certutil" not in f.read()
