"""History body search sees inside compressed responses (new rows and backfilled old ones)."""
from __future__ import annotations

import gzip
import zlib

from blackwall import db


def _insert(conn, body: bytes, enc: str | None) -> int:
    hdrs = [("Content-Type", "text/html")] + ([("Content-Encoding", enc)] if enc else [])
    return db.insert_flow(conn, source="proxy", method="GET", scheme="https", host="z.test", port=443,
                          path="/", url="https://z.test/", http_version="HTTP/1.1", req_headers=[("Host", "z.test")],
                          req_body=None, status_code=200, reason="OK", resp_headers=hdrs, resp_body=body)


def _found(conn, text: str) -> set[int]:
    return {r["id"] for r in db.list_flows(conn, body_q=text, limit=1000)}


def test_compressed_bodies_are_searchable(api):
    db.init_db()
    conn = db.connect()
    try:
        page = b"<html>needle-7f3a in a gzip page</html>"
        g = _insert(conn, gzip.compress(page), "gzip")
        d = _insert(conn, zlib.compress(b"<p>needle-7f3a deflated</p>"), "deflate")
        p = _insert(conn, b"<p>needle-7f3a plain</p>", None)
        bad = _insert(conn, b"not really gzip needle-7f3a", "gzip")      # undecodable: raw bytes still searched
        assert {g, d, p, bad} <= _found(conn, "needle-7f3a")
        detail = api.get(f"/api/flows/{g}").json()                       # the search copy stays internal
        assert "resp_plain" not in detail and "needle-7f3a" in detail["resp_body"]["text"]
    finally:
        conn.close()


def test_backfill_for_rows_from_older_versions():
    db.init_db()
    conn = db.connect()
    try:
        db.backfill_plain(conn)                       # creates the bookmark table (also when this test runs alone)
        old = _insert(conn, gzip.compress(b"<html>legacy-91c2 page</html>"), "gzip")
        conn.execute("UPDATE flows SET resp_plain = NULL WHERE id = ?", (old,))   # as an old DB / project had it
        conn.execute("DELETE FROM scan_meta WHERE key = 'plain_upto'")
        assert old not in _found(conn, "legacy-91c2")
        while db.backfill_plain(conn, batch=50):
            pass
        assert old in _found(conn, "legacy-91c2")
        assert db.backfill_plain(conn) == 0                               # bookmark: nothing left to walk
    finally:
        conn.close()
