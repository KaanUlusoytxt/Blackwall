"""An id past SQLite's 64-bit INTEGER is a bad request (422) or simply absent, never a 500."""
from __future__ import annotations

BIG = "99999999999999999999999"


def test_huge_flow_id_is_not_a_server_error(api):
    for path in (f"/api/flows/{BIG}", "/api/flows/9223372036854775808", f"/api/flows/{BIG}/as-step"):
        r = api.get(path)
        assert r.status_code in (404, 422), (path, r.status_code)
    assert api.post(f"/api/flows/{BIG}/annotate", json={"note": "x"}).status_code in (404, 422)
    assert api.get("/api/flows/9223372036854775807").status_code == 404


def test_export_ignores_an_out_of_range_id(api):
    r = api.get(f"/api/export/history?fmt=json&flow_ids={BIG}")
    assert r.status_code == 200
