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

from blackwall import paths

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
               spki: str | None, url: str = "about:blank",
               extra: list[str] | None = None) -> tuple[list[str], str]:
    """Chromium command line for "Open Browser" and how its HTTPS trust is arranged.

    The mitmproxy CA is trusted through `--ignore-certificate-errors-spki-list` (a
    chain containing that CA key is accepted), so neither HOME nor the NSS store is
    touched and the desktop environment (Wayland, dbus, fontconfig, XDG dirs) stays
    intact. Without a CA, all certificate errors are ignored. ``extra`` flags (e.g.
    ``--ozone-platform=x11``) go before the start ``url``. Returns (args, cert_method).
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
    args += list(extra or [])
    args.append(url)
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
    d = paths.data_dir()
    d.mkdir(parents=True, exist_ok=True)
    return d / "browser.log"


def _log_tail(path: Path, n: int = 1500, start: int = 0) -> str:
    """Last ``n`` bytes of the log written after offset ``start`` (one line, ``|`` separated)."""
    try:
        data = path.read_bytes()[start:]
        return data[-n:].decode("utf-8", "replace").strip().replace("\n", " | ")
    except OSError:
        return ""


# Chromium's message when its Wayland backend cannot use Vulkan. The browser may die
# right away or stay alive without a usable window; either way an X11 (XWayland)
# start works on such machines. The message comes only after the window is up, so waiting for it shows the user a
# window that closes and opens again: where XWayland is there, the first start uses it.
WAYLAND_VULKAN_MARK = b"'--ozone-platform=wayland' is not compatible with Vulkan"
X11_FLAG = "--ozone-platform=x11"


def is_wayland_session(env: dict | None = None) -> bool:
    env = os.environ if env is None else env
    return bool(env.get("WAYLAND_DISPLAY")) or env.get("XDG_SESSION_TYPE", "").lower() == "wayland"


def check_url(url: str | None) -> str:
    """Start page for Open Browser: ``about:blank`` by default, otherwise an absolute
    http(s) URL with a host (no other scheme, no whitespace / control characters, so the
    value can never be read by Chromium as a flag or a local file)."""
    if url is None or url == "":
        return "about:blank"
    from urllib.parse import urlsplit
    if not isinstance(url, str) or len(url) > 4096 or any(c.isspace() or ord(c) < 32 for c in url):
        raise ValueError("url must be an absolute http(s) URL")
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError("url must be an absolute http(s) URL")
    return url


def _stop(proc) -> None:
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    except Exception:  # noqa: BLE001
        pass


def _launch(args: list[str], logf: Path):
    """Start Chromium with its output appended to ``logf``; returns (proc, log offset)."""
    _rotate_log(logf)
    paths.create_private(logf)             # the command line below holds the URL that is opened
    paths.make_private(logf)
    with open(logf, "ab") as out:
        out.write(f"\n--- {time.strftime('%F %T')} launching {' '.join(args)}\n".encode())
        out.flush()
        start = out.tell()
        proc = subprocess.Popen(
            args,
            env=dict(os.environ),
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=out,
            start_new_session=True,
        )
    return proc, start


def _settle(proc, logf: Path, start: int, settle: float) -> tuple[int | None, bool]:
    """Watch the new process for ``settle`` seconds: (exit code or None, Wayland/Vulkan mark seen)."""
    deadline = time.monotonic() + settle
    while True:
        code = proc.poll()
        if code is not None:
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(0.05)
    try:
        with open(logf, "rb") as f:
            f.seek(start)
            mark = WAYLAND_VULKAN_MARK in f.read()
    except OSError:
        mark = False
    return code, mark


def open_browser(proxy_host: str = "127.0.0.1", proxy_port: int = 8080,
                 settle: float = 1.5, url: str | None = None) -> dict:
    """Launch a browser pre-configured with the proxy and a throwaway profile.

    The environment is passed through unchanged. Chromium's output goes to
    `browser.log` in the data dir. After the start the process is watched for
    `settle` seconds. In a Wayland session it starts with `--ozone-platform=x11` when there
    is an X display (XWayland), otherwise natively. If the native start died or logged Chromium's
    "--ozone-platform=wayland is not compatible with Vulkan" error (the browser can
    then stay alive without a usable window), or the X11 one died, it is stopped and started
    ONCE more the other way in a fresh profile directory: a second Chromium
    on the same profile would hand over to the first process and ignore its own flags.
    If the (last) start died, a BrowserLaunchError carries the log's last lines
    instead of a fake success.

    `url` (optional, absolute http/https only) is opened instead of `about:blank`.

    Returns: {browser, pid, cert_method, ca_found, profile, log, url, ozone_x11_retry}
    (ozone_x11_retry: the native start failed and the X11 one is running)
    Raises BrowserNotFound if no browser is available, ValueError for a bad `url`.
    """
    start_url = check_url(url)
    binary = find_browser()
    if not binary:
        raise BrowserNotFound(
            "No Chromium/Chrome found on the system. "
            "Please install chromium or google-chrome."
        )

    ca = _mitm_ca()
    spki = _ca_spki_hash(ca)
    logf = log_path()
    wayland = is_wayland_session()
    x11 = wayland and bool(os.environ.get("DISPLAY"))
    retried = False

    while True:
        profile_dir = Path(tempfile.mkdtemp(prefix="blackwall-browser-"))
        user_data = profile_dir / "chrome"
        user_data.mkdir(parents=True, exist_ok=True)
        args, cert_method = build_args(binary, user_data, proxy_host, proxy_port, spki,
                                       start_url, [X11_FLAG] if x11 else [])
        proc, start = _launch(args, logf)
        code, mark = _settle(proc, logf, start, settle)
        if (code is not None or mark and not x11) and wayland and not retried:
            # This backend failed (died, or the Vulkan error that leaves no usable
            # window): stop this one completely and try the other once.
            _stop(proc)
            shutil.rmtree(profile_dir, ignore_errors=True)
            x11 = not x11
            retried = True
            continue
        if code is not None:
            shutil.rmtree(profile_dir, ignore_errors=True)
            tail = _log_tail(logf, start=start)
            raise BrowserLaunchError(
                f"{os.path.basename(binary)} exited immediately (code {code})"
                + (f" after a retry {'with' if x11 else 'without'} {X11_FLAG}" if retried else "")
                + f"; see {logf}" + (f" — {tail}" if tail else ""))
        break

    with _lock:
        _procs.append((proc, profile_dir))

    return {
        "browser": binary,
        "pid": proc.pid,
        "cert_method": cert_method,
        "ca_found": ca is not None,
        "profile": str(profile_dir),
        "log": str(logf),
        "url": start_url,
        "ozone_x11_retry": retried and x11,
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
