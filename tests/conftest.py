"""Shared test setup.

Every test run gets its own DB, config and API token in a temp directory, set
before any ``blackwall`` module is imported (they read these paths at import).
The servers below record the exact bytes they receive, so tests can assert what
Blackwall really puts on the wire.
"""
from __future__ import annotations

import datetime
import itertools
import os
import random
import re
import socket
import ssl
import tempfile
import threading
import types
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="blackwall-test-"))
os.environ["BLACKWALL_DB"] = str(_TMP / "blackwall.db")
os.environ["BLACKWALL_CONFIG"] = str(_TMP / "blackwall_config.json")
os.environ["BLACKWALL_TOKEN_FILE"] = str(_TMP / "blackwall_token")
os.environ["BLACKWALL_API_TOKEN"] = "test-token"
for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
    os.environ.pop(var, None)

import pytest  # noqa: E402

TOKEN = "test-token"


@pytest.fixture(scope="module")
def changes_allowed():
    """For modules about what comes after the approval (scope, cost, proofs): state-changing requests do not ask unless
    a test says so. That they ask by default is tested in test_ask_and_private_files.py and test_agent_policy.py."""
    from blackwall import agentpolicy, config
    mp = pytest.MonkeyPatch()
    mp.setitem(agentpolicy.DEFAULT_POLICY["approval"], "unsafe_methods", "allow")
    # Saved, not deleted: a job of an earlier module that reads the settings at that moment would write the old ones back.
    config.save(config._seed())
    yield
    mp.undo()
    config.save(config._seed())


class WireServer:
    """HTTP/1.1 server on 127.0.0.1 that records each raw request.

    ``responses`` maps a substring of the request line to a raw response; the
    default is a small 200.
    """

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.requests: list[bytes] = []
        self.completed_at: list[float] = []   # monotonic time each request was fully read
        self.responses: dict[bytes, bytes] = {}
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def _read_request(self, conn: socket.socket) -> bytes:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(65536)
            if not chunk:
                return data
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        length = 0
        for line in head.split(b"\r\n")[1:]:
            k, _, v = line.partition(b":")
            if k.strip().lower() == b"content-length":
                length = int(v.strip())
        while len(body) < length:
            chunk = conn.recv(65536)
            if not chunk:
                break
            body += chunk
        return head + b"\r\n\r\n" + body

    def _serve(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            # One thread per connection, so concurrent (race) requests are seen as such.
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        import time
        with conn:
            req = self._read_request(conn)
            self.completed_at.append(time.monotonic())
            self.requests.append(req)
            line = req.split(b"\r\n", 1)[0]
            resp = next((r for k, r in self.responses.items() if k in line),
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            conn.sendall(resp)

    def close(self) -> None:
        self._stop = True
        self.sock.close()


@pytest.fixture
def wire():
    srv = WireServer()
    yield srv
    srv.close()


def _self_signed(tmp: Path) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp / "cert.pem", tmp / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return str(cert_path), str(key_path)


class H2Server:
    """TLS server offering ALPN h2 that records each request's header list."""

    def __init__(self, tmp: Path) -> None:
        cert, key = _self_signed(tmp)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.ctx.set_alpn_protocols(["h2"])
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.requests: list[list[tuple[bytes, bytes]]] = []
        self.bodies: dict[bytes, bytes] = {}          # :path -> request body
        self.end_stream_reads: list[int] = []         # which recv() delivered each END_STREAM
        self.max_streams: int | None = None           # MAX_CONCURRENT_STREAMS of its SETTINGS
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        import h2.config
        import h2.connection
        import h2.events
        import h2.settings

        while True:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            try:
                conn_sock = self.ctx.wrap_socket(raw, server_side=True)
            except (ssl.SSLError, OSError):
                raw.close()
                continue
            # Inbound validation off: tests send deliberately malformed headers.
            h2c = h2.connection.H2Connection(h2.config.H2Configuration(
                client_side=False, validate_inbound_headers=False, normalize_inbound_headers=False))
            if self.max_streams is not None:
                h2c.local_settings = h2.settings.Settings(client=False, initial_values={
                    h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: self.max_streams})
            h2c.initiate_connection()
            conn_sock.sendall(h2c.data_to_send())
            paths: dict[int, bytes] = {}
            reads = 0
            try:
                while True:   # keep the connection open: clients reuse it for more streams
                    data = conn_sock.recv(65536)
                    if not data:
                        break
                    reads += 1
                    for ev in h2c.receive_data(data):
                        if isinstance(ev, h2.events.RequestReceived):
                            hdrs = [(bytes(k), bytes(v)) for k, v in ev.headers]
                            self.requests.append(hdrs)
                            paths[ev.stream_id] = dict(hdrs).get(b":path", b"")
                        if isinstance(ev, h2.events.DataReceived):
                            key = paths.get(ev.stream_id, b"")
                            self.bodies[key] = self.bodies.get(key, b"") + ev.data
                            h2c.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                        if isinstance(ev, h2.events.StreamEnded):
                            self.end_stream_reads.append(reads)
                            h2c.send_headers(ev.stream_id, [(":status", "200"), ("content-length", "2")])
                            h2c.send_data(ev.stream_id, b"h2", end_stream=True)
                    conn_sock.sendall(h2c.data_to_send())
            except (ssl.SSLError, OSError, Exception):
                pass
            finally:
                conn_sock.close()

    def close(self) -> None:
        self.sock.close()


@pytest.fixture
def h2server(tmp_path):
    srv = H2Server(tmp_path)
    yield srv
    srv.close()


# Files whose tests mostly wait (time-based proofs, slow targets) and share nothing: in a parallel run
# (`pytest -n 8`, see pytest.ini) each of their tests may go to any worker. Every other file stays in one piece.
_SPLIT_FILES = {"test_proof.py", "test_scanner_active.py", "test_retest.py", "test_agent_listener_fronting.py",
                "test_proof_cookie.py", "test_agent_listener_connect.py"}


def pytest_collection_modifyitems(items):
    for item in items:
        if item.path.name not in _SPLIT_FILES:
            item.add_marker(pytest.mark.xdist_group(item.path.name))


@pytest.fixture(scope="module", autouse=True)
def _module_leaves_no_state():
    """A module's config changes (scope!), minted agent tokens, findings (a token may have 100), cookie jar and the
    requests of pages in the headless browser end with it, so any subset of the test files passes in any order (the suite can
    be split and run in parallel)."""
    from blackwall import config, db, security
    before = dict(config.load())
    yield
    config.save(before)
    for t in security.list_minted():
        security.revoke_minted(t["id"])
    conn = db.connect()
    try:
        made = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}      # (some modules need no database)
        for table, which in (("agent_findings", "1"), ("cookie_jar", "1"), ("flows", "source='agent-page'")):
            if table in made:
                conn.execute(f"DELETE FROM {table} WHERE {which}")
        conn.commit()
    finally:
        conn.close()


def patch_agent_routes_proof(monkeypatch, **names):
    """Replace names of ``blackwall.proof`` for ``agent_routes``, their only reader. The package's own names stay as
    they are: it only re-exports them, and tests/test_module_boundaries.py refuses a patch there."""
    from blackwall import proof
    from blackwall.web import agent_routes
    assert not set(names) - set(vars(proof)), "no such name in blackwall.proof"
    monkeypatch.setattr(agent_routes, "proof", types.SimpleNamespace(**{**vars(proof), **names}))


@pytest.fixture
def api():
    """FastAPI test client authenticated like a local client (MCP)."""
    from fastapi.testclient import TestClient
    from blackwall.web.app import app

    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        client.headers["X-Blackwall-Token"] = TOKEN
        yield client


@pytest.fixture
def scan_scope():
    """Scope = 127.0.0.1 (the active scanner refuses to run without one); restored after."""
    from blackwall import config
    before = dict(config.load())
    config.save(dict(before, scope_enabled=True, allowed_hosts=["127.0.0.1"]))
    yield
    config.save(before)


# -- a real Blackwall proxy (mitmdump + addon) for browser tests ----------------------
import subprocess  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


_PORTS_PER_WORKER = 400
_ports = None
_port_locks: dict = {}


def _claim(port: int) -> bool:
    """Whether this process now holds the port's lock file (no lock on Windows: one run at a time there)."""
    try:
        import fcntl
    except ImportError:
        return True
    where = Path(tempfile.gettempdir()) / f"blackwall-test-ports-{os.getuid()}"
    where.mkdir(mode=0o700, exist_ok=True)
    fh = open(where / str(port), "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return False
    _port_locks[port] = fh
    return True


def _free_port() -> int:
    """A port nothing listens on and nothing else will take before the caller does.

    Asking the OS for one (bind to 0) is not enough when test files run in parallel: between closing it and the
    start of the process it is meant for, another worker's server can be handed the same port. So every worker has
    its own range below the ephemeral ports (32768 up), where bind-to-0 servers and outgoing connections live.
    A second pytest run on the same machine has the same ranges: a lock file per port, held until this process ends,
    keeps the two apart."""
    global _ports
    if _ports is None:
        worker = int(re.sub(r"\D", "", os.environ.get("PYTEST_XDIST_WORKER", "")) or 0) % 30
        first = 20000 + worker * _PORTS_PER_WORKER
        start = random.randrange(_PORTS_PER_WORKER)
        _ports = itertools.cycle([first + (start + i) % _PORTS_PER_WORKER for i in range(_PORTS_PER_WORKER)])
    for _ in range(_PORTS_PER_WORKER):
        port = next(_ports)
        if port not in _port_locks and not _claim(port):
            continue
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    raise RuntimeError("no free port in this worker's range")


def start_mitm(confdir, port: int, agent_port: int):
    """mitmdump with Blackwall's addon: the normal listener on ``port`` and the agent browser's
    on ``agent_port`` (the addon learns it from AGENT_PROXY_PORT, as in launch.start_proxy)."""
    for p in (port, agent_port):          # a server that already answers there would pass for the proxy below
        with socket.socket() as s:
            assert s.connect_ex(("127.0.0.1", p)) != 0, f"port {p} is taken by another process"
    mitmdump = Path(sys.executable).with_name("mitmdump")
    env = dict(os.environ, PYTHONPATH=str(ROOT), AGENT_PROXY_PORT=str(agent_port))
    proc = subprocess.Popen([str(mitmdump), "-q", "-s", str(ROOT / "blackwall" / "addon.py"),
                             "--listen-host", "127.0.0.1", "--listen-port", str(port),
                             "--mode", "regular", "--mode", f"regular@{agent_port}",
                             "--set", "connection_strategy=lazy",
                             "--set", f"confdir={confdir}"], cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for p in (port, agent_port):
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", p), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            proc.kill()
            pytest.skip("mitmdump did not start")
    # whatever answered on the port must be this process: it exits when it cannot listen
    assert proc.poll() is None, f"mitmdump exited with {proc.returncode}: port {port} or {agent_port} was taken"
    return proc


def stop_mitm(proc) -> None:
    """End it as launch.py does: under load mitmdump can take long to close its connections."""
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)


@pytest.fixture(scope="session")
def proxy(tmp_path_factory):
    """mitmdump with Blackwall's addon (normal + agent listener), writing to the test DB."""
    port, agent_port = _free_port(), _free_port()
    proc = start_mitm(tmp_path_factory.mktemp("mitm"), port, agent_port)
    old = {k: os.environ.get(k) for k in ("PROXY_PORT", "AGENT_PROXY_PORT")}
    os.environ["PROXY_PORT"] = str(port)
    os.environ["AGENT_PROXY_PORT"] = str(agent_port)
    yield port
    stop_mitm(proc)
    for k, v in old.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


@pytest.fixture
def agent_api():
    """Client authenticated with the AGENT token (what the MCP server uses), run id 'test-run'.

    Policy/budget/approval state is reset around each test."""
    from fastapi.testclient import TestClient
    from blackwall import agentpolicy, config, security
    from blackwall.web.app import app

    from blackwall import db
    before = dict(config.load())
    agentpolicy._runs.clear()
    agentpolicy._approvals.clear()
    security._minted.clear()
    conn = db.connect()
    conn.executescript(agentpolicy.AUDIT_SCHEMA)
    conn.execute("DELETE FROM agent_audit")
    conn.close()
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        client.headers["X-Blackwall-Token"] = security.agent_token()
        client.headers["X-Blackwall-Agent-Run"] = "test-run"
        client.human = TestClient(app, base_url="http://127.0.0.1:8000")
        client.human.headers["X-Blackwall-Token"] = TOKEN
        yield client
    config.save(before)
    agentpolicy._runs.clear()
    agentpolicy._approvals.clear()
    security._minted.clear()


@pytest.fixture(autouse=True)
def _oast_state_isolated():
    """The OAST session and the scans' payloads end with the test: an error a fake client left behind made a later
    retest "inconclusive", and a made-up payload of one scan was looked at by the next."""
    if (routes := sys.modules.get("blackwall.web.oast_routes")) is None:
        yield
        return
    state, payloads = dict(routes.OAST_STATE), dict(routes.SCAN_PAYLOADS)
    yield
    for now, before in ((routes.OAST_STATE, state), (routes.SCAN_PAYLOADS, payloads)):
        now.clear()
        now.update(before)


@pytest.fixture(autouse=True)
def _own_endpoints_isolated():
    """Blackwall's own listener ports (netguard.own_ports: registered endpoints + WEB_PORT / PROXY_PORT /
    AGENT_PROXY_PORT) must not leak from one test into the next: a later test's local server can be handed the
    same ephemeral port by the OS, and agent traffic to it is then refused as "traffic to Blackwall itself"."""
    from blackwall import netguard
    names = ("WEB_PORT", "PROXY_PORT", "AGENT_PROXY_PORT")
    env = {k: os.environ.get(k) for k in names}
    registered = set(netguard._own_registered)
    yield
    netguard._own_registered.clear()
    netguard._own_registered.update(registered)
    for k, v in env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
