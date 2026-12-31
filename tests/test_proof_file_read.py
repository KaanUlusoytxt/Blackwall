"""The file_read proof: the engine reads files of its own choice through the agent's request.

``Files`` is a small machine: it walks a path piece by piece as a kernel does (a missing folder in the middle fails). The
honest pages open what they are asked for in many ways; the deceptive ones only look like it and must stay candidates."""
from __future__ import annotations

import base64
import gzip
import html
import json
import posixpath
import re
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

import pytest

from blackwall import config, db, hunt_agent, proof
from blackwall.mcp_tools import findings
from blackwall.proof import fileread
from test_agent_policy_review import _set_policy

PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
nobody:x:65534:65534:nobody & "co":/nonexistent:/usr/sbin/nologin
"""
GROUP = "root:x:0:\ndaemon:x:1:\ntty:x:5:www-data,sync\nwww-data:x:33:\nnogroup:x:65534:\n"
RELEASE = ('PRETTY_NAME="Example Linux 12 (test)"\nNAME="Example Linux"\nVERSION_ID="12"\n# a comment\nID=example\n'
           'HOME_URL="https://example.org/"\n')
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
SYSTEM_INI = ("; for 16-bit app support\r\n[386Enh]\r\nwoafont=dosapp.fon\r\nEGA80WOA.FON=EGA80WOA.FON\r\n\r\n[drivers]\r\n"
              "wave=mmdrv.dll\r\ntimer=timer.drv\r\n\r\n[mci]\r\n")
PROTOCOL = ("# Copyright (c) 1993-2006 Microsoft Corp.\r\n#\r\n# <protocol name>  <assigned number>  [aliases...]   [#<comment>]\r\n\r\n"
            "ip       0     IP           # Internet protocol\r\nicmp     1     ICMP\r\ntcp      6     TCP\r\nudp      17    UDP\r\n")


class Files:
    """The machine behind an honest page."""

    def __init__(self, proc=True, twin=True):
        self.files = {"/etc/passwd": PASSWD, "/etc/group": GROUP, "/etc/os-release": RELEASE, "/srv/img/logo.png": "an ordinary picture " * 9}
        if twin:
            self.files["/usr/lib/os-release"] = RELEASE
        self.proc = proc
        self.dirs = {"/"}
        for f in [*self.files, "/proc/sys/kernel/random/uuid"]:
            while (f := posixpath.dirname(f)) not in self.dirs:
                self.dirs.add(f)

    def read(self, path: str):
        path, at = path.split("\0")[0], "/"
        parts = [p for p in path.split("/")]
        for n, p in enumerate(parts):
            if p in ("", "."):
                continue
            at = posixpath.dirname(at) if p == ".." else posixpath.join(at, p)
            if n < len(parts) - 1 and at not in self.dirs:
                return None
        if at == "/proc/sys/kernel/random/uuid":
            return f"{uuid.uuid4()}\n" if self.proc else ""
        return self.files.get(at) if not path.endswith("/") else None

    @staticmethod
    def windows(path: str):
        """Case, slashes and a dot behind a folder make no difference."""
        out = []
        for p in re.sub(r"^[A-Za-z]:", "", path.replace("\\", "/")).split("/"):
            if p == "..":
                del out[-1:]
            elif p.strip(". "):
                out.append(p.rstrip(". ").lower())
        return {"windows/win.ini": WIN_INI, "windows/system.ini": SYSTEM_INI,
                "windows/system32/drivers/etc/protocol": PROTOCOL}.get("/".join(out))


FS, NO_PROC, BARE = Files(), Files(proc=False), Files(proc=False, twin=False)
NONE = "<p>No such file.</p>"
BASE = "/srv/img/"


def _page(text):
    return NONE if text is None else f"<html><h1>View</h1><pre>{text}</pre><i>end</i></html>"


def _or(text, other="not found"):
    return other if text is None else text


def _php(v: str, fs=FS):
    m = re.fullmatch(r"php://filter/(?:read=)?convert\.base64-encode/resource=(.*)", v, re.S)
    text = fs.read(m[1] if m else v)
    return text and (base64.b64encode(text.encode()).decode() if m else text)


def _url(v: str, fs=FS):
    u = urlsplit(v)
    return fs.read(u.path) if u.scheme == "file" else None


XINCLUDE = '<foo xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></foo>'
HONEST = {              # page -> (what it does with the value, the agent's value)
    "plain": (lambda v: _or(FS.read(v)), "/etc/passwd"),
    "joined": (lambda v: _page(FS.read(BASE + v)), "../../etc/passwd"),
    "stripped": (lambda v: _page(FS.read(BASE + v.replace("../", ""))), "....//....//etc/passwd"),
    "twice": (lambda v: _page(FS.read(BASE + unquote(v))) if "/" not in v else "no slashes", "..%2f..%2fetc%2fpasswd"),
    "nullbyte": (lambda v: _page(FS.read(v)) if v.endswith(".png") else "pictures only", "../../../etc/passwd\0.png"),
    "prefix": (lambda v: _page(FS.read(v)) if v.startswith("/srv/img") else "no", "/srv/img/../../etc/passwd"),
    "normalised": (lambda v: _page(FS.read(posixpath.normpath(BASE + v))), "../../etc/passwd"),
    "escaped": (lambda v: _page(html.escape(_or(FS.read(v))).replace(":", "&#x3a;")), "/etc/passwd"),
    "br": (lambda v: _page(html.escape(_or(FS.read(v), "")).replace("\n", "<br />\n")), "/etc/passwd"),
    "json": (lambda v: json.dumps({"name": v, "size": len(_or(FS.read(v))), "content": FS.read(v), "ok": True}), "/etc/group"),
    "json_html": (lambda v: json.dumps({"html": _page(html.escape(_or(FS.read(v))))}), "/etc/os-release"),
    "titled": (lambda v: f"<h1>File {html.escape(v)}</h1>{_page(FS.read(v))}", "/etc/passwd"),
    "request_id": (lambda v: f"<!-- request {uuid.uuid4()} -->{_page(FS.read(v))}", "/etc/passwd"),
    "php": (lambda v: _page(_php(v)), "php://filter/convert.base64-encode/resource=/etc/passwd"),
    "ssrf": (lambda v: _or(_url(v)), "file:///etc/passwd"),
    "packed": (lambda v: _page(FS.read(base64.b64decode(v + "==").decode())), base64.b64encode(b"../../etc/passwd").decode()),
    "encoded_letters": (lambda v: "blocked" if "etc" in v else _page(FS.read(unquote(v))), "/%65%74%63/%70%61%73%73%77%64"),
    "no_proc": (lambda v: _page(NO_PROC.read(v)), "/etc/passwd"),
    "no_proc_normalised": (lambda v: _or(NO_PROC.read(posixpath.normpath(BASE + v))), "../../etc/passwd"),
    "no_passwd": (lambda v: "blocked" if "passwd" in v else _page(FS.read(v)), "/etc/group"),
    "php_read": (lambda v: _page(_php(v)), "php://filter/read=convert.base64-encode/resource=/etc/passwd"),
    "dotted_folder": (lambda v: _page(FS.read(BASE + re.sub(r"^img\.v2/", "", v))), "img.v2/../../etc/passwd"),
    "xinclude": (lambda v: _page(FS.read(re.search(r'href="file://([^"]*)"', v)[1])), XINCLUDE),
    "win": (lambda v: _page(Files.windows(v)), "..\\..\\windows\\win.ini"),
    "win_drive": (lambda v: _or(Files.windows(v)), "C:/Windows/win.ini"),
}

KNOWN = {"/etc/passwd": PASSWD, "/etc/group": GROUP, "/etc/hosts": "127.0.0.1 localhost\n", "/etc/os-release": RELEASE,
         "/proc/version": "Linux version 6.1.0\n"}
FIXED_ID = str(uuid.UUID(int=0x1234, version=4))


def _hopeful(v):            # an incident number where /proc is asked for, in the place of the content
    if "/proc" in v:
        return _page(str(uuid.uuid4()))
    return _page(KNOWN.get(posixpath.normpath(v)))


def _by_word(v):
    return next((t for w, t in (("passwd", PASSWD), ("group", GROUP), ("release", RELEASE), ("uuid", f"{uuid.uuid4()}\n")) if w in v), None)


DECEPTIVE = {
    "fixed": lambda v: PASSWD,
    "word_passwd": lambda v: _page(PASSWD if "passwd" in v else None),
    "word_each": lambda v: _page(_by_word(v)),
    "by_basename": lambda v: _page(_by_word(posixpath.basename(v)) if posixpath.basename(v) in ("passwd", "group", "os-release", "uuid") else None),
    "known_list": lambda v: _page(KNOWN.get(v)),
    "known_list_normalised": lambda v: _page(KNOWN.get(posixpath.normpath(v))),
    "known_list_fixed_uuid": lambda v: _page({**KNOWN, "/proc/sys/kernel/random/uuid": FIXED_ID}.get(posixpath.normpath(v))),
    "incident_number": _hopeful,
    "uuid_elsewhere": lambda v: _page(KNOWN.get(posixpath.normpath(v))) if "/proc" not in v else f"<b>Blocked.</b> Incident {uuid.uuid4()}.",
    "echo": lambda v: _page(html.escape(v)),
    "missing_too": lambda v: _page(FS.read(v) or PASSWD),
    "manual": lambda v: f"<h1>Help on {html.escape(v)}</h1><p>The file looks like this:</p><pre>{PASSWD}</pre><p>and</p><pre>{GROUP}</pre>",
    "manual_topics": lambda v: f"<h2>{html.escape(v)}</h2>" + "".join(
        f"<p>Example of {k}:</p><pre>{t}</pre>" for k, t in KNOWN.items() if posixpath.basename(k) in v),
    "one_line": lambda v: _page("root:x:0:0:root:/root:/bin/bash" if v == "/etc/passwd" else None),
    "only_passwd": lambda v: _page(PASSWD if posixpath.normpath(v) == "/etc/passwd" else None),
    "same_for_all": lambda v: _page(PASSWD if FS.read(v) else None),
    "other_machine": lambda v: _page({**KNOWN, "/usr/lib/os-release": RELEASE, "/etc/group": "root:x:0:\na:x:71:\nb:x:72:\n"}.get(posixpath.normpath(v))),
    "other_release": lambda v: _page({**KNOWN, "/usr/lib/os-release": RELEASE.replace("12", "11")}.get(posixpath.normpath(v))),
    "no_twin": lambda v: _page(BARE.read(v)),                   # a real read, but nothing tells it from a list of texts
    "win_list": lambda v: _page({"windows/win.ini": WIN_INI, "windows/system.ini": SYSTEM_INI, "windows/system32/drivers/etc/protocol": PROTOCOL}
                                .get(posixpath.normpath(v.replace("\\", "/").lower()).lstrip("./"))),
}


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _go(self):
        srv = self.server
        path, _, query = self.path.partition("?")
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        srv.seen.append((self.command, self.path, self.headers.get("Cookie"), body))
        q = parse_qs(query, keep_blank_values=True)
        name, code = path.strip("/"), 200
        v = q.get("f", [""])[0]
        if srv.fixed:
            code, text = srv.fixed(v)
        elif name in HONEST:
            text = HONEST[name][0](v)
        elif name in DECEPTIVE:
            text = DECEPTIVE[name](v)
        elif name == "form":
            text = _page(FS.read(parse_qs(body.decode())["doc"][0]))
        elif name == "api":
            text = _page(FS.read(json.loads(body)["a"]["path"]))
        elif name == "xml":
            m = re.search(rb'SYSTEM\s+"file://([^"]*)"', body)
            text = _page(FS.read(m[1].decode()) if m else None)
        elif name == "cookie":
            m = re.search(r"tpl=([^;]*)", self.headers.get("Cookie") or "")
            text = _page(FS.read(unquote(m[1]))) if m else "no"
        elif name == "header":
            text = _page(FS.read(self.headers.get("X-Template") or ""))
        elif name == "private":
            text = _page(FS.read(v)) if self.headers.get("Cookie") == "sid=good" else "<p>Please log in to see this page.</p>"
        elif name == "me":
            text = "<h1>Your profile</h1><p>orders, address, invoices</p>" if self.headers.get("Cookie") == "sid=good" else "log in"
        elif path.startswith("/static/"):
            text = _or(NO_PROC.read(BASE + unquote(path[8:])))
        elif name == "store":                           # gives back what was put in under that name
            if self.command == "POST":
                srv.store[v] = gzip.decompress(body).decode() if body[:2] == b"\x1f\x8b" else body.decode()
            text = _page(srv.store.get(posixpath.normpath(v)) if v != "/proc/sys/kernel/random/uuid" else None)
        else:
            text = "home"
        data = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = _go


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    srv.seen, srv.store, srv.fixed = [], {}, None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.origin = f"http://127.0.0.1:{srv.server_address[1]}"
    proof._busy_tokens.clear()
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield srv
    config.save(before)
    srv.shutdown()


def _send(c, site, path, method="GET", headers=None, body=None):
    r = c.post("/api/repeater/send", json={"method": method, "url": site.origin + path, "headers": headers or [],
                                                 "body_base64": base64.b64encode((body or "").encode()).decode() or None})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _get(c, site, page, value, **kw):
    return _send(c, site, f"/{page}?f={quote(value, safe='')}", **kw)


def _record(c, site, fid, cid=None, vuln="path traversal", url=None):
    conn = db.connect()
    row = db.get_flow_raw(conn, fid)
    conn.close()
    p = {"kind": "file_read", "flow_id": fid} | ({"control_flow_id": cid} if cid else {})
    return c.post("/api/agent/findings", json={
        "title": "t", "vuln_class": vuln, "url": url or str(row["url"]).split("?")[0], "flow_ids": [fid], "evidence": "e",
        "confidence": "high", "proof": p})


def _proven(r):
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text
    return r.json()


def _used(c):
    return c.get("/api/agent/status").json()["requests"]["used"]


# -- real reads ---------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("page", list(HONEST))
def test_a_real_read_is_proven(agent_api, site, page):
    d = _proven(_record(agent_api, site, _get(agent_api, site, page, HONEST[page][1])))
    pr = d["proof_result"]
    assert pr["mode"] == "file_read" and len(pr["files"]) >= 3 and pr["parameter"] == "query:f"
    assert len(pr["replay_flow_ids"]) == (14 if page.startswith("win") else 17)
    assert ("/proc/sys/kernel/random/uuid" in pr["files"]) == (not page.startswith(("no_proc", "win")))
    assert len(pr["reason"]) <= 400                         # the report cuts it there
    assert "daemon" not in json.dumps(pr) and "Example Linux" not in json.dumps(pr)         # names of files, no content


@pytest.mark.parametrize("kind", ["form", "api", "xml", "cookie", "header"])
def test_the_file_may_be_named_in_a_body_a_cookie_or_a_header(agent_api, site, kind):
    if kind == "form":
        fid = _send(agent_api, site, "/form", "POST", [["Content-Type", "application/x-www-form-urlencoded"]], "x=1&doc=..%2F..%2Fetc%2Fpasswd&y=2")
    elif kind == "api":
        fid = _send(agent_api, site, "/api", "POST", [["Content-Type", "application/json"]], '{"a": {"path": "..\\/..\\/etc\\/passwd"}, "n": 1}')
    elif kind == "xml":
        fid = _send(agent_api, site, "/xml", "POST", [["Content-Type", "application/xml"]],
                    '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r xmlns="http://example.org/r">&x;</r>')
    elif kind == "cookie":
        fid = _send(agent_api, site, "/cookie", headers=[["Cookie", "sid=1; tpl=..%2F..%2Fetc%2Fpasswd; lang=en"]])
    else:
        fid = _send(agent_api, site, "/header", headers=[["X-Template", "/etc/passwd"]])
    _proven(_record(agent_api, site, fid, vuln="xxe" if kind == "xml" else "LFI"))
    if kind == "form":
        assert all(b.startswith(b"x=1&doc=..%2F..%2F") and b.endswith(b"&y=2") for m, p, _c, b in site.seen if p == "/form")
    if kind == "cookie":
        assert all(c.startswith("sid=1; tpl=") and c.endswith("; lang=en") for _m, p, c, _b in site.seen if p == "/cookie")


def test_the_file_may_be_named_in_the_path(agent_api, site):
    _set_policy(agent_api, approval={"unsafe_methods": "allow"})                    # a path sent byte for byte asks by default
    fid = _send(agent_api, site, "/static/..%2f..%2fetc%2fpasswd")
    cid = _send(agent_api, site, "/static/logo.png")
    _proven(_record(agent_api, site, fid, cid))


# -- pages that only look like it ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("page", list(DECEPTIVE))
def test_a_page_that_only_looks_like_a_read_stays_a_candidate(agent_api, site, page):
    value = "..\\..\\windows\\win.ini" if page == "win_list" else "/etc/passwd"
    r = _record(agent_api, site, _get(agent_api, site, page, value))
    if page in ("echo", "one_line"):
        assert r.status_code == 400 and "does not show" in r.text
        return
    assert r.status_code == 200 and r.json()["status"] == "candidate", r.text


@pytest.mark.parametrize("packed", ["plain", "gzip", "base64", "hex", "utf-16", "base64 twice"])
def test_what_the_agent_wrote_itself_is_no_file(agent_api, site, packed):
    """A store that gives back what was put in, with the whole set of files that fit together."""
    for path, text in (*KNOWN.items(), ("/usr/lib/os-release", RELEASE)):
        if packed == "base64":              # (the site unpacks it: here it is just put in)
            _send(agent_api, site, "/", "POST", body=json.dumps({"n": path, "data": base64.b64encode(b"x" + text.encode()).decode()[:-4]}))
            site.store[path] = text
        elif packed in ("hex", "utf-16", "base64 twice"):
            raw = text.encode()
            body = {"hex": raw.hex().encode(), "utf-16": text.encode("utf-16"), "base64 twice": base64.b64encode(base64.b64encode(raw))}[packed]
            assert agent_api.post("/api/repeater/send", json={"method": "POST", "url": f"{site.origin}/", "body_base64": base64.b64encode(body).decode()}).status_code == 200
            site.store[path] = text
        else:
            body = text.encode() if packed == "plain" else gzip.compress(text.encode())
            r = agent_api.post("/api/repeater/send", json={"method": "POST", "url": f"{site.origin}/store?f={quote(path)}",
                                                           "body_base64": base64.b64encode(body).decode(),
                                                           "headers": [["Content-Encoding", "gzip"]] if packed == "gzip" else []})
            assert r.status_code == 200, r.text
    r = _record(agent_api, site, _get(agent_api, site, "store", "/etc/passwd"))
    assert r.json()["status"] == "candidate" and "was sent to this host before" in r.json()["proof_result"]["reason"], r.text


def test_the_search_for_own_text_keeps_to_the_time_limit(agent_api, site):
    from blackwall.proof.markers import lines_sent
    conn = db.connect()
    row = db.get_flow_raw(conn, _get(agent_api, site, "plain", "/etc/passwd"))
    conn.close()
    with pytest.raises(proof.base.Stop):
        lines_sent({"root:x:0:0:root"}, row, row["owner"], [], 0.0)


def test_the_same_store_filled_by_nobody_known_is_the_documented_limit(agent_api, site):
    site.store.update({**KNOWN, "/usr/lib/os-release": RELEASE})
    _proven(_record(agent_api, site, _get(agent_api, site, "store", "/etc/passwd")))


# -- refused before anything is sent ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("value", [
    "http://files.example/etc/passwd", "HTTPS://files.example/a/../etc/passwd", "//files.example/etc/passwd", "\\\\files\\etc\\passwd",
    "files.example/etc/passwd", "10.0.0.9:8000/etc/passwd", "@files.example/etc/passwd", "file://files.example/etc/passwd",
    "ftp://files.example/etc/passwd", "http%3A%2F%2Ffiles.example%2Fetc%2Fpasswd", "jar:file:///etc/passwd", "curl files.example/etc/passwd",
    "data:text/plain,/etc/passwd", "php://input/etc/passwd", "php://filter/convert.iconv.UTF8.UTF7/resource=/etc/passwd",
    "expect://cat /etc/passwd", "http://files.example/ /etc/passwd",
])
def test_a_file_from_elsewhere_is_refused(agent_api, site, value):
    _set_policy(agent_api, approval={"internal_address": "allow"})
    site.fixed = lambda v: (200, _page(PASSWD))
    fid = _get(agent_api, site, "plain", value)
    n = len(site.seen)
    r = _record(agent_api, site, fid)
    assert r.status_code == 400 and len(site.seen) == n, r.text


@pytest.mark.parametrize("path,why", [
    ("/plain?f=/etc/passwd&base=http://files.example/", "another server"), ("/plain?f=/etc/passwd&backend=files.example:81", "another server"), ("/plain?f=/etc/passwd&g=/etc/passwd", "in 2 places"),
    ("/plain?f=/etc/shadow", "finds no known file"), ("/plain?f=/etc/passwd-", "finds no known file"), ("/plain?f=/etc/passwdx", "finds no known file"),
    ("/plain?f=/fetc/passwd", "finds no known file"),
])
def test_an_unclear_request_is_refused(agent_api, site, path, why):
    site.fixed = lambda v: (200, _page(PASSWD))
    r = _record(agent_api, site, _send(agent_api, site, path))
    assert r.status_code == 400 and why in r.text, r.text


def test_class_control_and_fields_are_checked(agent_api, site):
    fid = _get(agent_api, site, "plain", "/etc/passwd")
    for vuln in ("xss", "sqli", "remote file inclusion", "rfi"):
        assert _record(agent_api, site, fid, vuln=vuln).status_code == 400
    for vuln in ("Path Traversal", "directory-traversal", "LFI", "local_file_inclusion", "arbitrary file read", "ssrf", "XXE"):
        assert fileread.is_file_read(vuln), vuln
    assert _record(agent_api, site, fid, fid).status_code == 400
    assert "names a known file too" in _record(agent_api, site, fid, _get(agent_api, site, "plain", "/etc/group")).text
    assert _record(agent_api, site, fid, _send(agent_api, site, "/plain?f=a&x=1")).status_code == 400
    assert _record(agent_api, site, fid, _get(agent_api, site, "plain", "a", headers=[["X-A", "1"]])).status_code == 400
    human = agent_api.human.post("/api/repeater/send", json={"method": "GET", "url": f"{site.origin}/plain?f=/etc/passwd"}).json()["id"]
    assert "sent yourself" in _record(agent_api, site, human).text
    _proven(_record(agent_api, site, fid, _get(agent_api, site, "plain", "logo.png")))


FORM, XML, JSON = ([("Content-Type", t)] for t in ("application/x-www-form-urlencoded", "application/xml", "application/json"))
PARTS = [("Content-Type", "multipart/form-data; boundary=BB")]
PART = '--BB\r\nContent-Disposition: form-data; name="{}"\r\n\r\n{}\r\n'
ENTITY = '<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
SVG = ('<?xml version="1.0"?><!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd" [<!ENTITY x SYSTEM '
       '"file:///etc/passwd">]><svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><text>&x;</text></svg>')


def _asks(value):
    return _row("http://a.example/x?f=" + quote(value, safe=""))


@pytest.mark.parametrize("value", [
    "http://files.example/?p=" + base64.b64encode(b"/etc/passwd").decode(), "[::1]:81/etc/passwd", "10.0.0.9:81?/etc/passwd", "10.0.0.9/?x=/etc/passwd",
    "///files.example/etc/passwd", "/\t/files.example/etc/passwd", "files.example./etc/passwd", ".files.example/etc/passwd", "files\u3002example/etc/passwd",
    "2130706433/etc/passwd", "0x7f000001/etc/passwd", "127.1/etc/passwd", "x=//files.example/etc/passwd", "file:///\\files.example/etc/passwd",
    "https:files.example/etc/passwd", "php://filter/resource=//files.example/etc/passwd", "/etc/passwd#@files.example/", "a/files.example/etc/passwd",
    "files.e../xample/etc/passwd", "files.example/../../etc/passwd", "127.2:81/etc/passwd", "files\u00ad.example/etc/passwd",
    'http://files.example/?<!ENTITY x SYSTEM "file:///etc/passwd">', "<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r><To>http://files.example/</To>&x;</r>",
    "http://files.example/" + XINCLUDE, "cat\u200b /etc/passwd", "\\\\.\\UNC\\files\\windows\\win.ini", "file:///./UNC/files/windows/win.ini",
    '<!ENTITY x "file:///etc/passwd"><host>files.example</host>', "x; rm a; cat /etc/passwd", "a >> /etc/passwd", "a > /etc/passwd", "tee\t/etc/passwd",
    "tee '/etc/passwd'", "/etc/passwd; rm a", "/etc/passwd&rm a", "x INTO OUTFILE '/etc/passwd'", "put('/etc/passwd', 1)", "data:text/plain,'/etc/passwd'",
])
def test_only_a_path_of_the_same_machine_may_stand_around_the_file(value):
    with pytest.raises(proof.ProofError):
        fileread.locate(_asks(value))


@pytest.mark.parametrize("row", [
    dict(url="/x?target=10.0.0.9:81&f=/etc/passwd"), dict(url="/x?ip=[::1]:81&f=/etc/passwd"), dict(url="/x?u=//files.example&f=/etc/passwd"),
    dict(url="/x?host=files&f=/etc/passwd"), dict(url="/x?u=2130706433&f=/etc/passwd"), dict(url="/x?f=files.example&f=/etc/passwd"),
    dict(url="/x?u=%2568ttp%253a%252f%252ffiles&f=/etc/passwd"), dict(url="/proxy/10.0.0.9:81?f=/etc/passwd"), dict(url="/proxy/http://files/?f=/etc/passwd"),
    dict(url="/proxy/files.example/etc/passwd"), dict(url="/x?f=/etc/passwd", headers=[("Cookie", "a=1; backend=10.0.0.9:81")]),
    dict(url="/etc/passwd", headers=[("Host", "files.example")]), dict(url="/x?f=/etc/passwd", headers=[("X-Forwarded-Host", "files.example")]),
    dict(headers=XML, body="<r><host>10.0.0.9:81</host><path>/etc/passwd</path></r>"), dict(headers=XML, body="<r><host>files</host><path>/etc/passwd</path></r>"),
    dict(headers=PARTS, body=PART.format("host", "10.0.0.9:81") + PART.format("path", "/etc/passwd") + "--BB--\r\n"),
    dict(headers=PARTS, body=PART.format("to", "http://files.example/") + PART.format("doc", ENTITY + "<r>&x;</r>") + "--BB--\r\n"),
    dict(url="/proxy/2130706434:81?f=/etc/passwd"), dict(url="/proxy/2130706434/a?f=/etc/passwd"), dict(url="/x?u=2130706434:81/&f=/etc/passwd"),
    dict(url="/x?u=2130706433/&f=/etc/passwd"), dict(url='/x?u=["2130706433"]&f=/etc/passwd'), dict(url='/x?u={"ip":2130706433}&f=/etc/passwd'),
    dict(url="/x?u=http:2130706433&f=/etc/passwd"), dict(url="/x?u=127.2:81&f=/etc/passwd"), dict(url="/x?u=10.2:81&f=/etc/passwd"), dict(url="/x?u=127.1&f=/etc/passwd"),
    dict(url="/x?u=files.ex%C2%ADample&f=/etc/passwd"), dict(url="/x?u=files.e%E2%80%8Bxample&f=/etc/passwd"), dict(url="/x?u=files.e%09xample&f=/etc/passwd"),
    dict(url="/x?host=1767000000&f=/etc/passwd"), dict(url="/x?t=1767200000&f=/etc/passwd"), dict(url="/x?v=20261330&f=/etc/passwd"), dict(url="/x?v=20261230/&f=/etc/passwd"),
    dict(url="/files.do/a?f=/etc/passwd"), dict(url="/a.files.do?f=/etc/passwd"), dict(url="/files.do:81?f=/etc/passwd"), dict(url="/a" "@files.do?f=/etc/passwd"), dict(url="/files.sh?f=/etc/passwd"),
    dict(url="/proxy/http://files.pl?f=/etc/passwd"), dict(url="/proxy//files.pl?f=/etc/passwd"), dict(url="/proxy/https:/files.py?f=/etc/passwd"),
    dict(headers=XML, body=ENTITY + "<r><To>http://10.0.0.9:81/</To><a>&x;</a></r>"), dict(headers=XML, body=ENTITY + "<r><host>files</host><a>&x;</a></r>"),
    dict(headers=XML, body=ENTITY + "<r><link>https://shop.example/a</link>&x;</r>"),
    dict(headers=XML, body='<!DOCTYPE r SYSTEM "http://10.0.0.9:81/" [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'),
    dict(headers=XML, body='<!DOCTYPE r PUBLIC "a" "http://files.example/" [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'),
    dict(headers=XML, body=XINCLUDE.replace("</foo>", "<To>http://files.example/</To></foo>")), dict(headers=FORM, body="x=" + quote("<r><host>2130706433</host><p>/etc/passwd</p></r>")),
    dict(headers=JSON, body='{"u": "files\\u3002example", "f": "/etc/passwd"}'), dict(headers=JSON, body='{"ip": 2130706433, "f": "/etc/passwd"}'), dict(headers=[], body="f=php://filter/convert.iconv.UTF8.UTF7/resource=/etc/passwd"),
])
def test_no_other_value_may_name_another_server(row):
    with pytest.raises(proof.ProofError, match="another server"):
        fileread.locate(_row("http://a.example" + row.get("url", "/x"), "POST" if "body" in row else "GET", row.get("headers", ()), row.get("body", "").encode()))


def test_a_target_that_is_an_ipv6_address_is_not_another_server():
    row = dict(_row("http://[2001:db8::1]:81/x?f=/etc/passwd&next=http://[2001:db8::1]:81/", headers=[("Host", "[2001:db8::1]:81")]), host="2001:db8::1", port=81)
    assert fileread.locate(row).param == "query:f"


@pytest.mark.parametrize("row,param", [
    (dict(url="/index.php?v=1.2.3&name=report.pdf&email=a@b.example&next=https://a.example/x&d=a.example&n=12&s=GA1.1.1234567890.17&f=/etc/passwd"), "query:f"),
    (dict(url="/x?f=/etc/passwd", headers=[("Host", "a.example"), ("Referer", "http://a.example/"), ("User-Agent", "Mozilla/5.0 Chrome/120.0.0.0"),
                                           ("Cookie", "PHPSESSID=0a1b2c3d; jwt=eyJhIjoxfQ.eyJiIjoyfQ.c2lnbmF0dXJlMTIz; lang=en-US")]), "query:f"),
    (dict(headers=XML, body=SVG), "body"), (dict(headers=XML, body=ENTITY + "<r><name>report</name>&x;</r>"), "body"),
    (dict(url="/download.do?f=/etc/passwd"), "query:f"), (dict(url="/a/view.pl?f=/etc/passwd"), "query:f"), (dict(url="/view.py?f=/etc/passwd"), "query:f"),
    (dict(url="/cgi-bin/view.sh?f=/etc/passwd"), "query:f"), (dict(url="/x?_=1767000900&v=20261230&f=/etc/passwd"), "query:f"),
    (dict(headers=JSON, body='{"ts": 1766999000, "f": "/etc/passwd"}'), "body:f"), (dict(url="/x?f=0 UNION SELECT pg_read_file('/etc/passwd')"), "query:f"),
    (dict(headers=XML, body='<e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/"><f>/etc/passwd</f></e:Envelope>'), "body"),
    (dict(headers=PARTS, body=PART.format("n", "a.txt") + PART.format("doc", SVG) + "--BB--\r\n"), "body"),
    (dict(headers=FORM, body="id=1&xml=" + quote(SVG)), "body:xml"), (dict(headers=FORM, body="id=" + quote(XINCLUDE)), "body:id"),
    (dict(url="/@fs/etc/passwd"), "path"), (dict(url="/assets/app.js/..%2f..%2fetc/passwd"), "path"), (dict(url="/lib/jquery-3.7.1/..%2f..%2fetc/passwd"), "path"),
    (dict(url="/static../etc/passwd"), "path"), (dict(url="/cgi-bin/.%2e/.%2e/etc/passwd"), "path"), (dict(url="/icons/.%%32%65/.%%32%65/etc/passwd"), "path"),
    (dict(url="/x?f=load_file('/etc/passwd')"), "query:f"), (dict(url="/x?f=..;/..;/etc/passwd"), "query:f"),
    (dict(headers=JSON, body='{"a":' + "[" * 5000 + '"/etc/passwd"' + "]" * 5000 + "}"), "body"),
])
def test_ordinary_requests_are_accepted(row, param):
    r = _row("http://a.example" + row.get("url", "/x"), "POST" if "body" in row else "GET", row.get("headers", ()), row.get("body", "").encode())
    assert fileread.locate(r).param == param


# -- what goes out -------------------------------------------------------------------------------------------------------------
def test_only_the_listed_files_are_asked_for(agent_api, site):
    fid = _get(agent_api, site, "no_proc", "/etc/passwd")
    site.seen.clear()
    assert "/usr/lib/os-release" in _proven(_record(agent_api, site, fid))["proof_result"]["files"]
    known = {"/etc/passwd", "/etc/group", "/etc/os-release", "/usr/lib/os-release", "/proc/sys/kernel/random/uuid"}
    asked = [parse_qs(p.split("?")[1])["f"][0] for _m, p, _c, _b in site.seen]
    others = {a for a in asked if posixpath.normpath(a) not in known}
    assert len(asked) <= 22 and all(NO_PROC.read(a) is None and re.search(r"[b-z2-9]{12}", a) for a in others) and len(others) >= 5
    first, asked_first = asked[:5], None
    for _ in range(6):                      # another order and other names each time
        site.seen.clear()
        _record(agent_api, site, fid)
        asked_first = asked_first or [parse_qs(p.split("?")[1])["f"][0] for _m, p, _c, _b in site.seen][:5] != first
    assert asked_first


def test_the_requests_are_charged_and_what_is_not_sent_is_given_back(agent_api, site):
    fid = _get(agent_api, site, "plain", "/etc/passwd")
    before, n = _used(agent_api), len(site.seen)
    _proven(_record(agent_api, site, fid))
    assert _used(agent_api) - before == len(site.seen) - n <= 22
    fake = _get(agent_api, site, "fixed", "/etc/passwd")
    before, n = _used(agent_api), len(site.seen)
    assert _record(agent_api, site, fake).json()["status"] == "candidate"
    assert _used(agent_api) - before == len(site.seen) - n == 5
    _set_policy(agent_api, budget={"max_requests": _used(agent_api) + 10})
    n = len(site.seen)
    r = _record(agent_api, site, fid).json()
    assert r["status"] == "candidate" and "budget" in r["proof_result"]["reason"] and len(site.seen) == n


def test_the_approval_says_what_is_read_and_holds_for_the_second_call(agent_api, site):
    _set_policy(agent_api, approval={"unsafe_methods": "allow"})
    fid = _send(agent_api, site, "/form", "PUT", [["Content-Type", "application/x-www-form-urlencoded"]], "doc=/etc/passwd")
    _set_policy(agent_api, approval={"unsafe_methods": "ask"})
    n = len(site.seen)
    r = _record(agent_api, site, fid).json()
    assert "needs approval" in r["proof_result"]["reason"] and len(site.seen) == n
    a = agent_api.human.get("/api/agent/approvals", params={"status": "pending"}).json()["approvals"][0]
    text = json.dumps(a)
    for path in ("/etc/group", "/etc/os-release", "/usr/lib/os-release", "/proc/sys/kernel/random/uuid", "a file that does not exist"):
        assert path in text
    assert agent_api.human.post(f"/api/agent/approvals/{a['id']}/approve").status_code == 200
    r = agent_api.post(f"/api/agent/findings/{r['id']}/verify").json()
    assert r["status"] == "proven", r


def test_every_label_has_its_words_in_both_languages():
    root = Path(fileread.__file__).parents[1] / "web/static"
    js, i18n = (root / "app.js").read_text(), (root / "i18n.js").read_text()
    known = [(re.compile(x.replace("\\/", "/")), key) for x, key in re.findall(r'\[/(\^file_read proof.*?\$)/, "([\w.]+)"\]', js)]
    for label in (fileread.READS, fileread.AGAIN, fileread.LIVE_LABEL, fileread.MISSING):
        key = next(k for rx, k in known if rx.match(label.format("/etc/group")))
        assert i18n.count(f'"{key}"') == 2
    assert len({next(k for rx, k in known if rx.match(x.format("/a"))) for x in (fileread.READS, fileread.AGAIN, fileread.LIVE_LABEL)}) == 3


def test_a_session_rule_that_changes_the_file_concludes_nothing(agent_api, site, monkeypatch):
    fid = _get(agent_api, site, "plain", "/etc/passwd")
    real = proof.replay._engine_send

    def send(row, timeout):
        d = real(row, timeout)
        d["_sent"] = dict(d["_sent"], url=str(d["_sent"]["url"]).replace("etc", "tmp"))
        return d
    monkeypatch.setattr(proof.replay, "_engine_send", send)
    r = _record(agent_api, site, fid).json()
    assert r["status"] == "candidate" and "a session rule or a global header changed" in r["proof_result"]["reason"]


# -- retest --------------------------------------------------------------------------------------------------------------------
def _retest(c, fid, **kw):
    r = c.post(f"/api/agent/findings/{fid}/retest", json=kw)
    assert r.status_code == 200, r.text
    return r.json()


def _ordinary(v):
    return "logo.png" in v


@pytest.mark.parametrize("after,verdict", [
    (None, "still_vulnerable"),
    (lambda v: (200, _page(FS.read(BASE + v) if _ordinary(v) else None)), "fixed"),
    (lambda v: (200, _page(FS.read(BASE + v) if _ordinary(v) or "group" in v else None)), "inconclusive"),      # only one name is blocked
    (lambda v: (200 if _ordinary(v) else 403, _page(FS.read(BASE + v) if _ordinary(v) else None)), "inconclusive"),
    (lambda v: (200 if _ordinary(v) else 500, _page(FS.read(BASE + v) if _ordinary(v) else None)), "inconclusive"),
    (lambda v: (200, "<h1>Down for maintenance</h1>"), "inconclusive"),
    (lambda v: (200 if _ordinary(v) or v.endswith("etc/passwd") else 503, _page(FS.read(BASE + v) if _ordinary(v) else None)), "inconclusive"),
])
def test_retest(agent_api, site, after, verdict):
    fid = _get(agent_api, site, "joined", "../../etc/passwd")
    cid = _get(agent_api, site, "joined", "logo.png")
    f = _proven(_record(agent_api, site, fid, cid))
    site.fixed = after
    before, n = _used(agent_api), len(site.seen)
    r = _retest(agent_api, f["id"])
    assert r["verdict"] == verdict, r
    assert _used(agent_api) - before == len(site.seen) - n


@pytest.mark.parametrize("shown", [
    lambda t: "<ol>" + "".join(f"<li>{x}</li>\n" for x in t.split("\n")) + "</ol>", lambda t: "\n".join(t.split("\n")[:2]) + "...",
    lambda t: "<table>" + "".join("<tr><td>" + x.replace(":", "</td><td>") + "</td></tr>" for x in t.split("\n")) + "</table>",
    lambda t: json.dumps(t.split("\n")), lambda t: base64.encodebytes(t.encode()).decode(), lambda t: t.encode().hex(" "), lambda t: t.encode("utf-16").decode("latin-1"),
])
def test_a_file_shown_in_another_form_is_not_gone(agent_api, site, shown):
    f = _proven(_record(agent_api, site, _get(agent_api, site, "joined", "../../etc/passwd"), _get(agent_api, site, "joined", "logo.png")))

    def after(v):
        t = FS.read(BASE + v)
        return 200, _page(t if t is None or _ordinary(v) else shown(t))
    site.fixed = after
    r = _retest(agent_api, f["id"])
    assert r["verdict"] == "inconclusive" and "traces" in r["reason"], r


MANUAL = "<pre>#!/bin/bash</pre><p>first line: root 0, VERSION_ID</p><p>an ordinary paragraph of this template</p><pre>#!/bin/sh</pre>"


@pytest.mark.parametrize("after,verdict", [
    (lambda v: _page(FS.read(BASE + v) if _ordinary(v) else None) + MANUAL, "fixed"),
    (lambda v: _page(FS.read(BASE + v)) + MANUAL if _ordinary(v) else MANUAL + "denied", "fixed"),
    (lambda v: _page(FS.read(BASE + v) if _ordinary(v) else "root:x:0:0:root:/root:/bin/bash") + MANUAL, "inconclusive"),
    (lambda v: _page(FS.read(BASE + v) if _ordinary(v) else None) + MANUAL * (1 if _ordinary(v) else 2), "inconclusive"),
    (lambda v: _page(FS.read(BASE + v) if _ordinary(v) else None) + MANUAL + "<i>root:x:0:0:</i>", "inconclusive"),         # new on every page
])
def test_what_the_control_shows_too_is_no_trace(agent_api, site, after, verdict):
    site.fixed = lambda v: (200, _page(FS.read(BASE + v)) + MANUAL)
    f = _proven(_record(agent_api, site, _get(agent_api, site, "joined", "../../etc/passwd"), _get(agent_api, site, "joined", "logo.png")))
    site.fixed = lambda v: (200, after(v))
    r = _retest(agent_api, f["id"])
    assert r["verdict"] == verdict, r


def test_without_a_control_a_retest_never_says_fixed(agent_api, site):
    f = _proven(_record(agent_api, site, _get(agent_api, site, "joined", "../../etc/passwd")))
    site.fixed = lambda v: (200, _page(None))
    r = _retest(agent_api, f["id"])
    assert r["verdict"] == "inconclusive" and "control_flow_id" in r["reason"]


def test_a_session_flow_is_the_witness_when_there_is_no_control(agent_api, site):
    ck = [["Cookie", "sid=good"]]
    f = _proven(_record(agent_api, site, _get(agent_api, site, "private", "/etc/passwd", headers=ck)))
    me = _send(agent_api, site, "/me", headers=ck)
    assert _retest(agent_api, f["id"], session_from_flow_id=me)["verdict"] == "still_vulnerable"
    files = FS.files
    try:
        FS.files = {"/srv/img/logo.png": "x"}
        FS.proc = False
        r = _retest(agent_api, f["id"], session_from_flow_id=me)
        assert r["verdict"] == "fixed", r
        r = _retest(agent_api, f["id"])
        assert r["verdict"] == "inconclusive" and "session_from_flow_id" in r["reason"]
    finally:
        FS.files, FS.proc = files, True


def test_a_fresh_session_leaves_the_cookie_with_the_file_alone(agent_api, site):
    fid = _send(agent_api, site, "/cookie", headers=[["Cookie", "sid=1; tpl=/etc/passwd"]])
    f = _proven(_record(agent_api, site, fid))
    site.seen.clear()
    r = _retest(agent_api, f["id"], session_from_flow_id=_send(agent_api, site, "/me", headers=[["Cookie", "sid=2"]]))
    assert r["verdict"] == "still_vulnerable", r
    assert all("sid=2" in c and "sid=1" not in c for _m, p, c, _b in site.seen if p == "/cookie")


# -- the pieces ------------------------------------------------------------------------------------------------------------------
def _row(url="http://a.example/x", method="GET", headers=(), body=None):
    return {"id": 1, "source": "repeater", "method": method, "url": url, "scheme": "http", "host": "a.example", "port": 80,
            "req_headers": json.dumps([list(h) for h in headers]), "req_body": body, "status_code": 200, "created_at": 1767000000.5}


@pytest.mark.parametrize("written,group", [
    ("../../etc/passwd", "../../etc/group"), ("..%2f..%2fetc%2fpasswd", "..%2f..%2fetc%2fgroup"),
    ("..%252f..%252fetc%252fpasswd", "..%252f..%252fetc%252fgroup"), ("..%c0%af..%c0%afetc%c0%afpasswd", "..%c0%af..%c0%afetc%c0%afgroup"),
    ("/etc/passwd%00.png", "/etc/group%00.png"), ("/%65tc/passwd", "/%65%74%63/%67%72%6f%75%70"),
    ("file:///etc/passwd%3Fx", "file:///etc/group%3Fx"), ("....%5c/etc/passwd", "....%5c/etc/group"),
])
def test_only_the_name_of_the_file_changes(written, group):
    row = _row(f"http://a.example/x?a=1&f={written}&b=2")
    at = fileread.locate(row)
    assert at.param == "query:f" and fileread._write(row, at, fileread.FILES["group"])["url"] == f"http://a.example/x?a=1&f={group}&b=2"


def test_the_plan_is_the_same_every_time_and_the_run_is_not():
    row = _row("http://a.example/x?f=/etc/passwd")
    assert [r["url"] for r in fileread.planned(row)] == [r["url"] for r in fileread.planned(row)]
    import random
    urls = {s.row["url"] for n in range(2) for r in fileread.build(row, random.Random(n))[2] for s in r if not s.want}
    assert len(urls) == 2 * 2 * 3


def test_a_content_length_header_fits_the_new_body():
    row = _row(method="POST", headers=[("Content-Type", "application/x-www-form-urlencoded"), ("Content-Length", "13")], body=b"f=/etc/passwd")
    for r in fileread.planned(row):
        assert ["Content-Length", str(len(r["req_body"]))] in json.loads(r["req_headers"])


def _reading_time(text: bytes) -> float:
    import time
    t = time.process_time()
    for o in ("posix", "windows"):
        fileread.contents(text, o, ("etc", "passwd"))
        fileread.traces(text)
    return time.process_time() - t


def test_large_and_odd_answers_are_read_quickly():
    for text in (b"a:" * 1_000_000, b"A=b\n" * 500_000, b"root:x:0:0:" * 180_000, b"a:b:1:\n" * 280_000, b"\\n&lt;<br>" * 200_000, b"A" * 2_000_000,
                 b"/bin/sh " * 250_000, b"; for 16-bit app support\n" * 80_000, b"x:x:1:1:x:/x:/x\n" * 120_000):
        took = _reading_time(text)
        # a slow machine may need longer, but not much more than four times as long as for a quarter (16 times: quadratic)
        assert took < 10 or took < 8 * _reading_time(text[:len(text) // 4]), text[:20]


def test_large_requests_are_read_quickly():
    import time
    xml = [("Content-Type", "application/xml")]
    for row in (_row(method="POST", headers=xml, body=b"a." * 40_000 + b" /etc/passwd"), _row("http://a.example/x?f=/etc/passwd&host=" + "a." * 40_000),
                _row(method="POST", headers=xml, body=b"\n xmlns:a=" * 8_000 + b'"/etc/passwd"'), _row("http://a.example/x?f=" + "../" * 26_000 + "etc/passwd"),
                _row(method="POST", headers=xml, body=b"<a " * 26_000 + b'>"/etc/passwd"'), _row("http://a.example/x?f=" + "%25" * 26_000 + "2fetc%2fpasswd"),
                _row("http://a.example/x?f=/etc/passwd&host=[" + ":" * 80_000), _row("http://a.example/x?f=/etc/passwd&host=" + "a" * 80_000 + "!"),
                _row(method="POST", headers=xml, body=b'name=""\n' * 10_000 + b'"/etc/passwd"')):
        t = time.process_time()
        try:
            fileread.locate(row)
        except proof.ProofError:
            pass
        assert time.process_time() - t < 5, row["url"][:60]


def test_the_report_names_the_files_and_not_their_content(agent_api, site):
    fid = _proven(_record(agent_api, site, _get(agent_api, site, "no_proc", "/etc/passwd")))["id"]
    f = next(x for x in agent_api.get("/api/agent/findings").json()["findings"] if x["id"] == fid)
    text = "\n".join(hunt_agent._finding_lines(f, True))
    assert "Proof: ` file_read `" in text and "/usr/lib/os-release" in text and "daemon" not in text and "human to judge" in text


# -- the texts the agent reads -----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("shown,page,value", [
    ("``../``", "joined", "../../etc/passwd"), ("``....//``", "stripped", "....//....//etc/passwd"), ("``..%252f``", "twice", "..%2f..%2fetc%2fpasswd"),
    ("``file:///``", "ssrf", "file:///etc/passwd"), ("``%00.png``", "nullbyte", "/etc/passwd\0.png"),
    ("``php://filter/convert.base64-encode/resource=``", "php", "php://filter/convert.base64-encode/resource=/etc/passwd")])
def test_the_documented_spellings_are_proven(agent_api, site, shown, page, value):
    assert shown in findings.record_finding.__doc__
    _proven(_record(agent_api, site, _get(agent_api, site, page, value)))


def test_all_texts_name_the_same_files():
    root = Path(fileread.__file__).parents[2]
    texts = [findings.record_finding.__doc__, (root / "docs/agent-safety.md").read_text()]
    for t in texts:
        for segs in (*(fileread.FILES[f] for f in fileread.SETS["posix"]), fileread.LIVE, fileread.TWIN):
            assert fileread.shown(segs) in t
        assert '"kind": "file_read"' in t and "22" in t
    assert "- file_read: {flow_id, control_flow_id?}" in hunt_agent.SYSTEM_PROMPT
    assert not any("shadow" in f or "log" in f for f in map("/".join, fileread.FILES.values()))
