"""Locked host mounts (Docker overlays) that the helper may not remount read-only."""
from __future__ import annotations

import errno
import os

import pytest

from blackwall import cage


def _setup(monkeypatch, mounts, fail):
    monkeypatch.setattr(cage, "_mountinfo", lambda: mounts)

    def remount(mp):
        if mp in fail:
            raise PermissionError(errno.EPERM, "Operation not permitted")
    monkeypatch.setattr(cage, "_remount_ro", remount)


def test_unreachable_locked_mount_is_skipped(monkeypatch):
    _setup(monkeypatch, [("/", "ext4"), ("/var/lib/docker/x/merged", "overlay")], {"/var/lib/docker/x/merged"})
    cage._make_readonly(set(), "/work", frozenset({"/var/lib/docker/x/merged"}))


def test_reachable_locked_mount_still_fails_closed(monkeypatch):
    _setup(monkeypatch, [("/", "ext4"), ("/home/u/mnt", "overlay")], {"/home/u/mnt"})
    with pytest.raises(OSError, match="read-only"):
        cage._make_readonly(set(), "/work", frozenset({"/var/lib/docker/x/merged"}))


def test_unreachable_checks_ancestor_search_permission(tmp_path):
    locked = tmp_path / "locked"
    (locked / "inner").mkdir(parents=True)
    os.chmod(locked, 0o600)
    try:
        if os.access(locked, os.X_OK):
            pytest.skip("running with privileges that ignore permissions")
        assert cage._unreachable(str(locked / "inner" / "mp"))
        assert not cage._unreachable(str(tmp_path / "mp"))
    finally:
        os.chmod(locked, 0o700)
