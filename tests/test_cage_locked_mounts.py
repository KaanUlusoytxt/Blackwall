"""Locked host mounts (Docker overlays) that the helper may not remount read-only."""
from __future__ import annotations

import errno
import contextlib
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


def test_L1_signals_during_cleanup_are_held_back_even_with_a_live_thread():
    """A thread blocked in accept() (the relays) takes a process-directed signal away from a main thread that
    only masks it: the handlers themselves must be swapped."""
    import signal
    import socket
    import threading
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    path = f"/tmp/bw-l1-{os.getpid()}.sock"
    srv.bind(path)
    srv.listen(1)

    def blocked():
        with contextlib.suppress(OSError):      # the socket is closed under it at the end of the test
            srv.accept()
    threading.Thread(target=blocked, daemon=True).start()
    done = []
    prev = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        with pytest.raises(KeyboardInterrupt):
            with cage._deferred_interrupts():
                for _ in range(20):                 # (give the kernel several chances to pick the thread)
                    os.kill(os.getpid(), signal.SIGINT)
                done.append(1)                       # still running: no KeyboardInterrupt inside
        assert done
        assert signal.getsignal(signal.SIGINT) is signal.default_int_handler
    finally:
        signal.signal(signal.SIGINT, prev)
        srv.close()
        os.unlink(path)


def test_M1_cover_dirs_outside_home_and_tmp(tmp_path):
    from pathlib import Path
    home = Path("/home/u")
    got = cage._cover_dirs(["/home/u/.local/share/bw", "/tmp/x", "/srv/bw", "/srv/bw/plugins", "/opt/Blackwall",
                            "/etc/ssl/certs", "/var/tmp/y"], home, keep=["/etc/ssl/certs"])   # the CA cert's dir
    assert sorted(got) == ["/opt/Blackwall", "/srv/bw"]
    with pytest.raises(cage.CageError, match="system directory"):
        cage._cover_dirs(["/var"], home)
    assert cage._cover_dirs(["/srv/bw"], Path("/nonexistent-home")) == ["/srv/bw"]
