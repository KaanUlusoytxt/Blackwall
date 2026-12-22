"""Every boolean example the agent is shown is one the engine proves, from the original value to the engine's own probes,
on local targets that really evaluate it: an SQL query (sqlite) and a template (Jinja2)."""
from __future__ import annotations

import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

import jinja2
import pytest
from jinja2.sandbox import SandboxedEnvironment

from blackwall import config, hunt_agent, proof
from blackwall.mcp_tools import findings


def _sql(v: str) -> str:
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE t (name TEXT, info TEXT)")
    db.execute("INSERT INTO t VALUES ('a', ?)", ("i" * 300,))
    try:
        rows = db.execute(f"SELECT info FROM t WHERE name = '{v}'").fetchall()
    except sqlite3.Error:
        return "error"
    finally:
        db.close()
    return "found " + rows[0][0] if rows else "nothing found"


def _template(v: str) -> str:
    try:
        return SandboxedEnvironment(autoescape=True).from_string(f"<p>Welcome {v}!</p>").render()
    except jinja2.TemplateError:
        return "error"


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        data = {"/sql": _sql, "/tpl": _template}[u.path](parse_qs(u.query)["q"][0]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def origin():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    config.save(before)
    srv.shutdown()


def _record(c, origin, path, values):
    ids = []
    for v in values:
        r = c.post("/api/repeater/send", json={"method": "GET", "url": f"{origin}{path}?q={quote(v, safe='')}"})
        assert r.status_code == 200, r.text
        ids.append(r.json()["id"])
    return c.post("/api/agent/findings", json={
        "title": "t", "vuln_class": "injection", "url": origin + path, "flow_ids": ids[:1], "evidence": "e",
        "confidence": "high", "proof": {"kind": "differential", "original_flow_id": ids[0], "true_flow_ids": ids[1:3],
                                        "false_flow_ids": ids[3:]}})


EXAMPLES = {
    "a' AND 1=1--": ("/sql", ["a", "a' AND 1=1--", "a' AND 2=2--", "a' AND 1=2--", "a' AND 2=3--"]),
    "'a'='a'": ("/sql", ["a", "a' AND 'a'='a'--", "a' AND 'b'='b'--", "a' AND 'a'='b'--", "a' AND 'b'='c'--"]),
    "7*7==49": ("/sql", ["a", "a' AND 7*7==49--", "a' AND 3*3==9--", "a' AND 7*7==50--", "a' AND 3*3==10--"]),
    "1 == 1": ("/tpl", list(proof.SSTI_EXAMPLE)),
}


@pytest.mark.parametrize("shown", list(EXAMPLES))
def test_a_documented_example_is_proven(agent_api, origin, shown):
    assert shown in proof.BOOLEAN_HOWTO
    path, values = EXAMPLES[shown]
    r = _record(agent_api, origin, path, values)
    assert r.status_code == 200 and r.json()["status"] == "proven", r.text


def test_the_documented_counterexample_really_fails(agent_api, origin):
    assert "1{{1==1}} prints True and fails" in proof.BOOLEAN_HOWTO
    r = _record(agent_api, origin, "/tpl", ["1", "1{{1==1}}", "1{{2==2}}", "1{{1==2}}", "1{{2==3}}"])
    assert r.status_code == 200 and r.json()["status"] == "candidate", r.text
    assert "must add nothing to the page" in r.json()["proof_result"]["reason"]


def test_all_three_texts_show_the_same_template_example():
    for v in proof.SSTI_EXAMPLE:
        assert v in proof.BOOLEAN_HOWTO and v in hunt_agent.SYSTEM_PROMPT
    doc = findings.record_finding.__doc__
    assert proof.SSTI_EXAMPLE[1] in doc and "original ``1``" in doc
    assert all(f"``{c}``" in doc for c in ("2 == 2", "1 == 2", "2 == 3"))
