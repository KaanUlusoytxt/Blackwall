"""Passive body checks: each one still fires behind its cheap pre-check, and quiet pages stay quiet."""
from __future__ import annotations

import pytest

from blackwall import passive


def _flow(body: str, path: str = "/p", ctype: str = "text/html") -> dict:
    return {"id": 1, "url": "https://t.test" + path, "scheme": "https", "host": "t.test", "path": path,
            "method": "GET", "source": "proxy", "req_headers": [("Host", "t.test")], "req_body": None,
            "status_code": 200, "resp_headers": [("Content-Type", ctype)], "resp_text": body}


def _types(body: str, **kw) -> set[str]:
    return {i["type"] for i in passive.check_flow(_flow(body, **kw))}


@pytest.mark.parametrize("err", [
    "You have an error in your SQL syntax; check the manual",
    "SQLSTATE[42000]: Syntax error",
    "ORA-00933: SQL command not properly ended",
    "PostgreSQL query failed: ERROR: syntax",
    "Warning: pg_query(): Query failed",
    "Unterminated quoted string at or near",
    "SQLite3::query(): unrecognized token",
    "sqlite3.OperationalError: near",
    "Microsoft OLE DB Provider for SQL Server error",
    "Unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "ERROR: syntax error at or near \"x\"",
    "Warning: mysqli_fetch_array() expects",
    "WARNING: MYSQL_query",
])
def test_sql_errors_still_found(err):
    assert "sql-error" in _types(f"<html><body>{err}</body></html>")


def test_other_body_checks():
    assert "directory-listing" in _types("<html><title> Index of /backup</title></html>")
    assert "directory-listing" in _types("<h1>Directory listing for /</h1>")
    assert "private-ip" in _types("<p>upstream 10.0.3.7 down</p>")
    assert "private-ip" in _types("<p>node 172.20.1.1</p>")
    assert "email-disclosure" in _types("<p>mail ops@t.test</p>")


def test_quiet_page_has_no_body_findings():
    found = _types("<html><body>" + "<p>catalogue of 12.5 products, version 1.2</p>" * 2000 + "</body></html>")
    assert not found & {"sql-error", "directory-listing", "private-ip", "email-disclosure", "stack-trace"}


# Real case (PortSwigger "Information disclosure in error messages"): a plain-text
# 500 page with a Java 9+ stack trace and the framework version at the bottom.
JAVA_500 = ('Internal Server Error: java.lang.NumberFormatException: For input string: ""x""\n'
            "\tat java.base/java.lang.NumberFormatException.forInputString(NumberFormatException.java:67)\n"
            "\tat lab.y.z.q.s.h(Unknown Source)\n"
            "\tat java.base/java.lang.Thread.run(Thread.java:1583)\n\nApache Struts 2 2.3.31\n")


def _plain_500(body: str) -> list[dict]:
    f = _flow(body, ctype="")
    f["status_code"] = 500
    f["resp_headers"] = [("Content-Length", str(len(body)))]
    return passive.check_flow(f)


def test_java_module_stack_trace_and_body_version():
    found = {i["type"]: i for i in _plain_500(JAVA_500)}
    assert "stack-trace" in found
    assert found["version-disclosure"]["evidence"] == "Apache Struts 2 2.3.31"


@pytest.mark.parametrize("frame", ["at a.b.C.d(Unknown Source)", "at sun.misc.Unsafe.park(Native Method)",
                                   "at com.x.Y.z(Y.java:12)"])
def test_java_frames(frame):
    assert "stack-trace" in _types(f"<pre>{frame}</pre>")


def test_body_versions_need_a_known_banner():
    assert "version-disclosure" in _types("<address>Apache Tomcat/9.0.41</address>")
    assert "version-disclosure" not in _types("<p>struts are cool, release 2.3 is out</p>")
