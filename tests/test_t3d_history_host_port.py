"""get_history(host="name:port") filters on host AND port (the form coverage / probe rows show)."""
from __future__ import annotations

import pytest

from blackwall import db, mcp_server
from test_field_gaps import engine  # noqa: F401


@pytest.fixture
def port_flows():
    conn = db.connect()
    ids = {}
    for port, scheme in ((18740, "http"), (80, "http"), (8443, "https")):
        ids[port] = db.insert_flow(
            conn, source="proxy", method="GET", scheme=scheme, host="portfilter.test", port=port,
            path=f"/p{port}", url=f"{scheme}://portfilter.test:{port}/p{port}", http_version="HTTP/1.1",
            req_headers=[], req_body=None, status_code=200, resp_body=b"ok", duration_ms=1.0)
    ids["v6"] = db.insert_flow(
        conn, source="proxy", method="GET", scheme="http", host="::1", port=18741,
        path="/v6", url="http://[::1]:18741/v6", http_version="HTTP/1.1",
        req_headers=[], req_body=None, status_code=200, resp_body=b"ok", duration_ms=1.0)
    conn.close()
    yield ids
    conn = db.connect()
    conn.execute(f"DELETE FROM flows WHERE id IN ({','.join('?' * len(ids))})", list(ids.values()))
    conn.close()


def test_host_with_port_filters_host_and_port(engine, port_flows):  # noqa: F811
    rows = mcp_server.get_history(host="portfilter.test:18740")
    assert [r["id"] for r in rows] == [port_flows[18740]]
    assert rows[0]["port"] == 18740


def test_bare_host_still_returns_every_port(engine, port_flows):  # noqa: F811
    rows = mcp_server.get_history(host="portfilter.test")
    assert {r["id"] for r in rows} == {port_flows[18740], port_flows[80], port_flows[8443]}


def test_default_port_written_out_and_ipv6(engine, port_flows):  # noqa: F811
    assert [r["id"] for r in mcp_server.get_history(host="portfilter.test:80")] == [port_flows[80]]
    assert [r["id"] for r in mcp_server.get_history(host="[::1]:18741")] == [port_flows["v6"]]


def test_port_filter_keeps_after_id_paging(engine, port_flows):  # noqa: F811
    rows = mcp_server.get_history(host="portfilter.test:8443", after_id=0, limit=1)
    assert [r["id"] for r in rows] == [port_flows[8443]] and "more" not in rows[0]
