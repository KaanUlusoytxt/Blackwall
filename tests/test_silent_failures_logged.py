"""Failures that used to be swallowed without a trace (``except Exception: pass``) are now logged, so a missing
passive finding or a stopped background scanner is visible in the engine log. Behaviour is otherwise unchanged."""
from __future__ import annotations

import asyncio
import logging

import pytest

from blackwall import db, passive
from blackwall.web import app as appmod


def test_a_flow_whose_passive_checks_raise_is_logged_and_skipped(monkeypatch, caplog):
    db.init_db()
    conn = db.connect()
    try:
        passive.init(conn)
        fid = db.insert_flow(
            conn, source="proxy", method="GET", scheme="https", host="odd.test", port=443, path="/",
            url="https://odd.test/", http_version="HTTP/1.1", req_headers=[("Host", "odd.test")], req_body=None,
            status_code=200, reason="OK", resp_headers=[("Content-Type", "text/html")], resp_body=b"x")
        conn.execute("INSERT INTO scan_meta (key, value) VALUES ('passive_upto', ?)"     # scan just this flow
                     " ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(fid - 1),))
        conn.commit()

        def boom(f):
            raise ValueError("odd response")
            yield  # pragma: no cover
        monkeypatch.setattr(passive, "check_flow", boom)
        with caplog.at_level(logging.WARNING, logger="blackwall.passive"):
            assert passive.scan_new(conn) >= 1                    # the scanner goes on
        assert any(f"flow {fid}" in r.getMessage() and "odd response" in r.getMessage() for r in caplog.records)
    finally:
        conn.close()


def test_background_passive_loop_logs_a_failing_batch_once(monkeypatch, caplog):
    calls = {"n": 0}

    def failing():
        calls["n"] += 1
        if calls["n"] >= 3:
            raise asyncio.CancelledError          # end the endless loop after three rounds
        raise RuntimeError("no such table: scan_meta")

    async def no_sleep(_s):
        return None
    monkeypatch.setattr(appmod, "_plain_batch", lambda: 0)
    monkeypatch.setattr(appmod, "_passive_batch", failing)
    monkeypatch.setattr(appmod.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(appmod.config, "load", lambda: {"scanner": {"passive": True}})
    with caplog.at_level(logging.ERROR, logger="blackwall.passive"), pytest.raises(asyncio.CancelledError):
        asyncio.run(appmod._passive_loop())
    hits = [r for r in caplog.records if "no such table: scan_meta" in r.getMessage()]
    assert len(hits) == 1                         # logged, and only once while the same error repeats
