"""``host_name_grants``: a person lets agents send one Host name to one ip:port. Only the header is free: no other port,
address, redirect, DNS name, SNI, request line or body profits from it, and an agent cannot write it."""
from __future__ import annotations

import pytest

from blackwall import config, hostguard, netguard, project
from test_agent_containment import Srv, _allow_race, _clean_history, _intruder, lab  # noqa: F401

pytestmark = pytest.mark.usefixtures("changes_allowed")
NAMES = ["localhost", "0.0.0.0"]


def _grant(lab, *names, to=None, **scope):
    r = lab.api.human.post("/api/scope", json={"host_name_grants": [{"name": n, "to": to or f"127.0.0.1:{lab.inn.port}"} for n in names],
                                               **scope})
    assert r.status_code == 200, r.text


def _send(lab, host, url=None, **kw):
    return lab.api.post("/api/repeater/send", json={"url": url or f"http://127.0.0.1:{lab.inn.port}/", "headers": [["Host", host]], **kw})


def _raw(lab, raw, **kw):
    return lab.api.post("/api/repeater/send", json={"raw": raw, "target": f"http://127.0.0.1:{lab.inn.port}", **kw})


def _race(lab, host, **kw):
    return lab.api.post("/api/race/run", json={"host": "127.0.0.1", "port": lab.inn.port, "count": 2, "timeout": 5, "read_idle": 0.3,
                                               "request": f"GET / HTTP/1.1\nHost: {host}\n\n", **kw})


@pytest.fixture
def other():
    srv = Srv("127.0.0.1")
    yield srv
    srv.close()


@pytest.mark.parametrize("name", NAMES)
def test_the_granted_name_goes_to_its_target_on_every_send_path(lab, name):
    _allow_race(lab.api)
    assert _send(lab, name).status_code == 403                                      # not without the grant
    assert lab.inn.hits == 0
    _grant(lab, *NAMES)
    for value in (name, f"{name}:{lab.inn.port}", f"{name}:80"):
        r = _send(lab, value)
        assert r.status_code == 200 and "in-scope-ok" in r.text, r.text
        assert f"host: {value}".encode() in lab.inn.requests[-1].lower()
    assert "in-scope-ok" in _raw(lab, f"GET / HTTP/1.1\nHost: {name}\n\n").text
    r = _race(lab, name)
    assert r.status_code == 200 and lab.inn.hits == 6, r.text
    _r, job = _intruder(lab.api, "GET / HTTP/1.1\nHost: §x§\n\n", [name, "localhost.", "127.0.0.2"], host="127.0.0.1", port=lab.inn.port)
    assert lab.inn.hits == 8 and len(job["results"]) == 3 and not any(b"127.0.0.2" in x for x in lab.inn.requests), job["results"]


def test_no_other_port_address_or_url_profits(lab, other, resolver_names):
    _grant(lab, *NAMES)
    for name in NAMES:
        assert _send(lab, name, url=f"http://127.0.0.1:{other.port}/").status_code == 403          # another port
        assert _send(lab, name, url=f"http://127.0.0.2:{lab.inn.port}/").status_code == 403        # another address
        r = _send(lab, name, url=f"http://{name}:{lab.inn.port}/")                                  # the name as the address
        assert r.status_code == 403 or r.json().get("error"), r.text
    config.save(dict(config.load(), allowed_hosts=["127.0.0.1", "app.test"]))
    assert _send(lab, "localhost", url=f"http://app.test:{lab.inn.port}/").status_code == 403       # dialled through DNS
    assert lab.inn.hits == other.hits == lab.out.hits == 0


@pytest.fixture
def resolver_names(monkeypatch):
    import socket
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, *a, **k: real("127.0.0.1" if h == "app.test" else h, *a, **k))


def test_a_redirect_does_not_carry_it(lab, other):
    _grant(lab, *NAMES)
    for to in (f"http://127.0.0.1:{other.port}/", f"http://localhost:{other.port}/", f"http://localhost:{lab.inn.port}/again",
               f"http://0.0.0.0:{lab.inn.port}/again", f"http://127.0.0.2:{lab.out.port}/"):
        lab.inn.requests.clear()
        lab.inn.respond = lambda req, to=to: Srv.reply(b"", "302 Found", f"Location: {to}\r\n")
        _send(lab, "localhost", follow_redirects=True)
        assert lab.inn.hits == 1, to
        assert not any(b"localhost" in r.lower() for r in other.requests) and lab.out.hits == 0, to


@pytest.mark.parametrize("raw", [
    "GET http://localhost/ HTTP/1.1\nHost: localhost\n\n", "CONNECT localhost:80 HTTP/1.1\nHost: localhost\n\n",
    "GET / HTTP/1.1\nHost: localhost\nHost: localhost\n\n", "GET / HTTP/1.1\nHost: localhost, x\n\n", "GET / HTTP/1.1\nHost: x@localhost\n\n",
    "GET / HTTP/1.1\nHost: %6cocalhost\n\n", "GET / HTTP/1.1\nHost: localhost\n junk\n\n", "GET / HTTP/1.1\nHost: a.localhost\n\n",
    "GET / HTTP/1.1\nHost: 127.0.0.2\n\n", "GET / HTTP/1.1\nHost: 169.254.169.254\n\n", "GET / HTTP/1.1\nHost: localhost:8000\n\n",
    "GET / HTTP/1.1\nHost: localhost\nContent-Length: 0\n\nGET /admin HTTP/1.1\nHost: localhost\n\n",
    "POST / HTTP/1.1\nHost: 127.0.0.1\nContent-Length: 17\n\nHost: localhost\n\n"])
def test_only_one_well_formed_host_header_is_free(lab, raw):
    _grant(lab, *NAMES)
    for extra in ({}, {"allow_foreign_host": True}):
        r = _raw(lab, raw, **extra)          # names in a body are judged on the wire: the refusal is the send's error
        assert r.status_code == 403 or "no parameter allows it" in (r.json().get("error") or ""), r.text
    assert lab.inn.hits == 0


def test_sni_and_authority_are_not_free(lab):
    _allow_race(lab.api)
    _grant(lab, *NAMES)
    assert _race(lab, "127.0.0.1", tls=True, sni="localhost").status_code == 403
    assert _race(lab, "localhost", tls=True, sync_mode="single-packet").status_code == 403
    names = [("Host header", "localhost")]
    data = config.load()
    assert not hostguard.judge(names, "127.0.0.1", data=data, port=lab.inn.port).refused
    assert hostguard.judge(names, "127.0.0.1", data=data).refused                                    # port not known
    for label in (":authority", "TLS SNI", "request line"):
        assert hostguard.judge([(label, "localhost")], "127.0.0.1", data=data, port=lab.inn.port).refused


def test_exclusion_own_ui_own_port_and_upstream_proxy_win(lab, monkeypatch):
    _grant(lab, "localhost", "bw-ui.test", excluded_hosts=["localhost"])
    port, names = lab.inn.port, [("Host header", "localhost")]
    assert _send(lab, "localhost").status_code == 403
    _grant(lab, "localhost", "bw-ui.test", excluded_hosts=[])
    monkeypatch.setenv("BLACKWALL_UI_HOSTS", "bw-ui.test")
    assert _send(lab, "bw-ui.test").status_code == 403
    data = config.load()
    up = dict(data, network=dict(data["network"], upstream="http://127.0.0.1:9"))
    assert hostguard.judge(names, "127.0.0.1", data=up, port=port).refused
    assert not hostguard.judge(names, "127.0.0.1", data=data, port=port).refused
    monkeypatch.setattr(netguard, "own_ports", lambda: {port})
    assert hostguard.judge(names, "127.0.0.1", data=data, port=port).refused
    assert lab.inn.hits == 0


def test_it_does_not_put_the_name_in_the_scope(lab):
    _grant(lab, *NAMES)
    data = config.load()
    assert data["allowed_hosts"] == ["127.0.0.1"]
    for n in NAMES:
        assert not config.host_in_strict_scope(n, data) and config.agent_block_reason(n, data)
    _grant(lab, *NAMES, to="127.0.0.2:%d" % lab.out.port)                 # a grant for an address outside the scope opens nothing
    assert _send(lab, "localhost", url=f"http://127.0.0.2:{lab.out.port}/").status_code == 403 and lab.out.hits == 0


def test_an_agent_cannot_write_it(lab):
    grant = [{"name": "localhost", "to": f"127.0.0.1:{lab.inn.port}"}]
    assert lab.api.post("/api/scope", json={"host_name_grants": grant}).status_code == 403
    assert config.load()["host_name_grants"] == []
    assert "host_name_grants" in project.MACHINE_KEYS                      # a project file from someone else brings none


@pytest.mark.parametrize("bad", [{"name": "*", "to": "127.0.0.1:80"}, {"name": "*.test", "to": "127.0.0.1:80"}, {"name": "", "to": "127.0.0.1:80"},
                                 {"name": "a b", "to": "127.0.0.1:80"}, {"name": "localhost:80", "to": "127.0.0.1:80"},
                                 {"name": "localhost", "to": "127.0.0.1"}, {"name": "localhost", "to": "app.test:80"},
                                 {"name": "localhost", "to": "127.0.0.0/8:80"}, {"name": "localhost", "to": "127.0.0.1:0"},
                                 {"name": "localhost", "to": "127.0.0.1:70000"}, {"name": "localhost", "to": "::1:80"},
                                 {"name": "localhost"}, "localhost", None])
def test_a_wide_or_broken_grant_is_not_saved(lab, bad):
    r = lab.api.human.post("/api/scope", json={"host_name_grants": [bad]})
    assert r.status_code == 400 and config.load()["host_name_grants"] == []
    assert config._normalize({"host_name_grants": [bad]})["host_name_grants"] == []


def test_other_scope_saves_keep_it(lab):
    _grant(lab, "LOCALHOST")
    assert lab.api.human.post("/api/scope", json={"allowed_hosts": ["127.0.0.1", "x.test"]}).status_code == 200
    assert config.load()["host_name_grants"] == [{"name": "localhost", "to": f"127.0.0.1:{lab.inn.port}"}]
    assert config.host_name_grant({"name": "app", "to": "[::1]:80"}) == {"name": "app", "to": "[::1]:80"}
