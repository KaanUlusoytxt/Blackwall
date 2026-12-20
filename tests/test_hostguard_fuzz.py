"""Property test of the agent's Host rule (``blackwall/hostguard.py``), as an attacker would probe it.

Values are built from names (hard, in-scope, foreign), ports and separators. A front end reads a host out of a Host
value in many ways; for every value the judge lets through, every modelled reading must be:

* never a hard name (excluded, loopback, Blackwall's own, internal IP) - with or without ``allow_foreign_host``;
* in the scope, when the judge let it through WITHOUT the parameter (no silent foreign name).

Deterministic (fixed seed); ``BLACKWALL_FUZZ_N`` raises the number of values for a longer local run.
"""
from __future__ import annotations

import os
import random
import unicodedata
from urllib.parse import unquote

import pytest

from blackwall import config, hostguard, netguard

DATA = {"scope_enabled": True, "allowed_hosts": ["a.test", "*.corp.test", "127.0.0.1"],
        "excluded_hosts": ["admin.corp.test", "*.secret.corp.test"]}
CONNECT = "a.test"

HARD = ["admin.corp.test", "ADMIN.corp.test", "x.secret.corp.test", "localhost", "app.localhost", "127.0.0.2",
        "127.2", "2130706434", "0x7f.0.0.2", "0177.0.0.2", "0", "10.0.0.1", "169.254.169.254", "bw-ui.test", "::1",
        "[::1]", "[::ffff:10.0.0.1]", "ａｄｍｉｎ.corp.test", "ad\u00admin.corp.test",
        "%61dmin.corp.test", "admin%2ecorp.test", "127.0.0.1:8000", "[::]", "0.0.0.0", "LOCALHOST",
        "[0:0:0:0:0:ffff:a00:1]", "0x0a000001", "%5b::1%5d", "fd00:ec2::254"]
SCOPED = ["a.test", "x.corp.test", "y.corp.test", "127.0.0.1"]
FOREIGN = ["evil.example", "evil.example.", "other.test"]
PORTS = ["1", "80", "443", "8000", "65535", "99999"]
SEPS = [":", ";", ",", ", ", " ", "\t", "@", "/", "\\", "?", "#", "%", "&", "|", '"', "'", "<", ">", "[", "]",
        "\x00", "%00", "%20", "%3a", "%2c", "%40", "：", "，", "。", ".", "..", "_", "-", "%25", "\u2024",
        "\r", "\x0b", "\x0c", "+", "!", "=", "*", "~", "$", "(", "{", "\ufe55", "\u200b", "．", "%2e", "%5b", "%5d"]


def _readings(value: str) -> set[str]:
    """Host strings a front end might take out of ``value`` (before its own canonicalisation)."""
    out: set[str] = set()
    bases = {value, unquote(value), unquote(unquote(value)), unicodedata.normalize("NFKC", value)}
    for b in list(bases):
        bases.add(unicodedata.normalize("NFKC", unquote(b)))
    for b in bases:
        s = b.strip()
        forms = {s, s.lower(), s.rstrip("."), s.lstrip(".")}
        forms |= {s.split(":", 1)[0], s.rsplit(":", 1)[0]}                 # up to the first / last ':'
        forms |= {s.split(None, 1)[0] if s.split() else "", s.split(",")[0].strip(), s.split(",")[-1].strip()}
        forms |= {s.rsplit("@", 1)[-1], s.split("@", 1)[0], s.split("/", 1)[0], s.split(";", 1)[0]}
        if s.startswith("[") and "]" in s:
            forms.add(s[1:s.index("]")])
        cut = ""
        for ch in s:                                                       # up to the first non-name character
            if ch.isascii() and (ch.isalnum() or ch in "._-"):
                cut += ch
            else:
                break
        forms.add(cut)
        for f in list(forms):
            forms.add(f.split(":", 1)[0] if not f.startswith("[") else f)
            forms.add(f.strip(".").replace("..", "."))
        out |= {f for f in forms if f}
    return out


def _names_of(reading: str) -> list[str]:
    """The canonical host(s) a front end would route by for one reading ([] when it names none)."""
    h = config.bare_host(reading)
    if h:
        return [h]
    r = reading.strip().lower().rstrip(".")
    if r.startswith("[") and r.endswith("]"):
        r = r[1:-1]
    try:
        r = r.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return []
    return [r] if config.valid_host(r) else []


def _hard(h: str, value: str) -> bool:
    if h.isdigit() and len(h) <= 5 and int(h):
        return False                    # a port piece ("1"), not an address a front end would route by
    ports = (None, 8000) if "8000" in unquote(unquote(value)) else (None,)
    return any(hostguard._hard_reason(h, p, DATA) for p in ports)


def _value(rng: random.Random) -> str:
    parts = []
    for _ in range(rng.randint(1, 4)):
        pool = rng.choice((HARD, SCOPED, FOREIGN, PORTS))
        parts.append(rng.choice(pool))
        parts.append(rng.choice(SEPS))
    if rng.random() < 0.6:
        parts.pop()
    v = "".join(parts)
    if rng.random() < 0.2:                       # percent-encode one character
        i = rng.randrange(len(v))
        v = v[:i] + "".join(f"%{b:02x}" for b in v[i].encode()) + v[i + 1:]
    return v


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("BLACKWALL_UI_HOSTS", "bw-ui.test")
    monkeypatch.setattr(netguard, "own_ports", lambda: {8000})


def test_fuzz_no_reading_of_an_allowed_value_is_hard_or_silently_foreign():
    rng = random.Random(20261220)
    n = int(os.environ.get("BLACKWALL_FUZZ_N", "4000"))
    bad = []
    for _ in range(n):
        value = _value(rng)
        for label in ("Host header", "request line", ":authority"):
            for allow in (True, False):
                v = hostguard.judge([(label, value)], CONNECT, allow, DATA)
                if v.refused:
                    continue
                for reading in _readings(value):
                    for h in _names_of(reading):
                        if _hard(h, value):
                            bad.append((value, label, allow, reading, h, "hard"))
                        elif not allow and not config.host_in_strict_scope(h, DATA) and h != CONNECT:
                            bad.append((value, label, allow, reading, h, "foreign without the parameter"))
        if len(bad) > 20:
            break
    assert not bad, bad[:20]


def test_fuzz_the_known_bypasses_are_refused():
    for value in ("admin.corp.test:1:x.corp.test", "localhost:1:x.corp.test", "169.254.169.254:80:x.corp.test",
                  "%61dmin.corp.test", "admin.corp.test;x.corp.test", "127.0.0.1:8000:1", "evil.example:1:x.corp.test"):
        assert hostguard.judge([("Host header", value)], CONNECT, False, DATA).refused, value
    # and the ordinary ones are not
    assert hostguard.judge([("Host header", "x.corp.test:8443")], CONNECT, False, DATA).vhost == ["x.corp.test"]
    assert hostguard.judge([("Host header", "evil.example:1:x")], CONNECT, True, DATA).foreign == ["evil.example:1:x"]


def test_fuzz_a_smuggled_request_anywhere_in_the_bytes_is_judged():
    """A second request (Host line or absolute-form line naming a hard host) after the first head: any line ending,
    any header-name spacing / case, raw or split across chunks, gzip / deflate wrapped, in a TE or CL body."""
    import gzip
    import zlib
    rng = random.Random(7)
    hard = ["admin.corp.test", "localhost", "127.0.0.2", "169.254.169.254", "[::1]", "x.secret.corp.test"]
    misses = []
    for _ in range(int(os.environ.get("BLACKWALL_FUZZ_N", "4000")) // 4):
        eol = rng.choice(["\r\n", "\n", "\r"])
        name = rng.choice(hard)
        line = rng.choice([f"{rng.choice(['Host', 'host', 'HOST', ' Host', 'Host '])}:{rng.choice(['', ' '])}{name}",
                           f"GET http://{name}/ HTTP/1.1", f"CONNECT {name}:443 HTTP/1.1"])
        inner = f"GET /x HTTP/1.1{eol}{line}{eol}{eol}".encode() if not line.startswith(("GET", "CONNECT")) \
            else f"{line}{eol}{eol}".encode()
        wrap = rng.choice(["raw", "chunked", "gzip", "deflate", "chunked+gzip"])
        body = inner
        if "gzip" in wrap:
            body = gzip.compress(body)
        elif wrap == "deflate":
            body = zlib.compress(body)
        if "chunked" in wrap:
            k = rng.randint(1, 9)
            body = b"".join(b"%x\r\n%s\r\n" % (len(body[i:i + k]), body[i:i + k]) for i in range(0, len(body), k))
            body += b"0\r\n\r\n"
        frame = "Transfer-Encoding: chunked" if "chunked" in wrap else rng.choice(["Content-Length: 0",
                                                                                   f"Content-Length: {len(body)}"])
        wire = f"POST / HTTP/1.1{eol}Host: a.test{eol}{frame}{eol}{eol}".encode() + body
        v = hostguard.judge(hostguard.wire_names(wire), CONNECT, True, DATA)
        if not v.refused or "no parameter allows it" not in v.refused:
            misses.append((wrap, repr(wire[:160])))
    assert not misses, misses[:10]
