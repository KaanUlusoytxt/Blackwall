"""Launch a Chromium/Chrome pre-configured with the proxy, in its own throwaway profile.

Equivalent to Burp's "Open Browser" feature:
  * `--proxy-server=127.0.0.1:8080` routes all traffic through the Blackwall proxy.
  * `--user-data-dir=<temp>` leaves the user's normal browser profile untouched.
  * The mitmproxy CA is trusted via `--ignore-certificate-errors-spki-list` (no HOME
    override, no NSS DB), so HTTPS browsing works with no setup and the traffic shows
    up in History. If the CA is missing, it falls back to `--ignore-certificate-errors`.

Launched processes are tracked; `close_all()` (on app shutdown) closes them all
and deletes the temporary profiles.
"""
from __future__ import annotations

import atexit
import os
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

# Browser binaries to look for (Chromium-based). The first one found is used.
_CANDIDATES = [
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "google-chrome-unstable",
    "chrome",
    "brave",
    "brave-browser",
    "microsoft-edge",
    "microsoft-edge-stable",
    "ungoogled-chromium",
    "thorium-browser",
    "vivaldi-stable",
    "vivaldi",
]

_procs: list[tuple[subprocess.Popen, Path]] = []
_lock = threading.Lock()


class BrowserNotFound(Exception):
    """No Chromium/Chrome found on the system."""


class BrowserLaunchError(Exception):
    """Chromium started but died right away."""


def find_browser() -> str | None:
    """Return the path of the first Chromium-based browser found on PATH."""
    for name in _CANDIDATES:
        path = shutil.which(name)
        if path:
            return path
    return None


def _mitm_ca() -> Path | None:
    """Find mitmproxy's PEM CA certificate (created once the proxy has run)."""
    ca = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"
    return ca if ca.exists() else None


def _ca_spki_hash(ca_path: Path | None) -> str | None:
    """Base64 SHA-256 of the CA's SubjectPublicKeyInfo (for --ignore-certificate-errors-spki-list)."""
    if ca_path is None:
        return None
    try:
        import base64
        import hashlib

        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        cert = x509.load_pem_x509_certificate(ca_path.read_bytes())
        spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(hashlib.sha256(spki).digest()).decode()
    except Exception:  # noqa: BLE001 - unreadable/odd CA: caller falls back to ignoring errors
        return None


def build_args(binary: str, user_data: Path, proxy_host: str, proxy_port: int,
               spki: str | None) -> tuple[list[str], str]:
    """Chromium command line for "Open Browser" and how its HTTPS trust is arranged.

    The mitmproxy CA is trusted through `--ignore-certificate-errors-spki-list` (a
    chain containing that CA key is accepted), so neither HOME nor the NSS store is
    touched and the desktop environment (Wayland, dbus, fontconfig, XDG dirs) stays
    intact. Without a CA, all certificate errors are ignored. Returns (args, cert_method).
    """
    args = [
        binary,
        f"--proxy-server={proxy_host}:{proxy_port}",
        # route everything through the proxy including loopback (Burp behavior; localhost captured too).
        "--proxy-bypass-list=<-loopback>",
        f"--user-data-dir={user_data}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-sync",
        "--disable-background-networking",
        "--no-service-autorun",
        "--password-store=basic",
    ]
    if spki:
        args += [f"--ignore-certificate-errors-spki-list={spki}", "--test-type"]
        method = "spki"
    else:
        args += ["--ignore-certificate-errors", "--test-type"]
        method = "ignore"
    args.append("about:blank")
    return args, method


LOG_MAX_BYTES = 512 * 1024


def _rotate_log(path: Path, limit: int = LOG_MAX_BYTES) -> None:
    """Keep one previous generation (browser.log.1) once the log passes ``limit`` bytes."""
    try:
        if path.exists() and path.stat().st_size > limit:
            os.replace(path, path.with_name(path.name + ".1"))
    except OSError:
        pass


def log_path() -> Path:
    from blackwall import paths
    d = paths.data_dir()
    d.mkdir(parents=True, exist_ok=True)
    return d / "browser.log"


def _log_tail(path: Path, n: int = 1500) -> str:
    try:
        return path.read_bytes()[-n:].decode("utf-8", "replace").strip().replace("\n", " | ")
    except OSError:
        return ""


def open_browser(proxy_host: str = "127.0.0.1", proxy_port: int = 8080,
                 settle: float = 1.5) -> dict:
    """Launch a browser pre-configured with the proxy and a throwaway profile.

    The environment is passed through unchanged. Chromium's output goes to
    `browser.log` in the data dir; if the process dies within `settle` seconds a
    BrowserLaunchError carries the reason instead of a fake success.

    Returns: {browser, pid, cert_method, ca_found, profile, log}
    Raises BrowserNotFound if no browser is available.
    """
    binary = find_browser()
    if not binary:
        raise BrowserNotFound(
            "No Chromium/Chrome found on the system. "
            "Please install chromium or google-chrome."
        )

    profile_dir = Path(tempfile.mkdtemp(prefix="blackwall-browser-"))
    user_data = profile_dir / "chrome"
    user_data.mkdir(parents=True, exist_ok=True)

    ca = _mitm_ca()
    args, cert_method = build_args(binary, user_data, proxy_host, proxy_port, _ca_spki_hash(ca))

    logf = log_path()
    _rotate_log(logf)
    with open(logf, "ab") as out:
        out.write(f"\n--- {time.strftime('%F %T')} launching {' '.join(args)}\n".encode())
        out.flush()
        proc = subprocess.Popen(
            args,
            env=dict(os.environ),
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=out,
            start_new_session=True,
        )

    deadline = time.monotonic() + settle
    while time.monotonic() < deadline:
        code = proc.poll()
        if code is not None:
            shutil.rmtree(profile_dir, ignore_errors=True)
            tail = _log_tail(logf)
            raise BrowserLaunchError(
                f"{os.path.basename(binary)} exited immediately (code {code}); see {logf}"
                + (f" — {tail}" if tail else ""))
        time.sleep(0.05)

    with _lock:
        _procs.append((proc, profile_dir))

    return {
        "browser": binary,
        "pid": proc.pid,
        "cert_method": cert_method,
        "ca_found": ca is not None,
        "profile": str(profile_dir),
        "log": str(logf),
    }


def close_all() -> None:
    """Close all launched browsers and delete the temporary profiles."""
    with _lock:
        procs = list(_procs)
        _procs.clear()
    for proc, profile_dir in procs:
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        except Exception:
            pass
        shutil.rmtree(profile_dir, ignore_errors=True)


atexit.register(close_all)
