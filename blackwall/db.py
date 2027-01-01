"""SQLite storage layer.

Both the mitmproxy addon (writer) and the FastAPI app (reader/writer) open the
same file. WAL mode is used for concurrent cross-process access.
"""
from __future__ import annotations

import contextlib
import contextvars
import json
import logging
import math
import os
import re
import shutil
import sqlite3
import sys
import time
import uuid
import zlib
from pathlib import Path
from itertools import islice
from typing import Callable, Iterator, Optional

from blackwall import paths

# The DB path can be overridden via an env var (addon and web must use the same value).
DB_PATH = paths.default_db()

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at    REAL NOT NULL,          -- unix epoch (saniye)
    source        TEXT NOT NULL DEFAULT 'proxy',  -- 'proxy' | 'repeater'
    method        TEXT NOT NULL,
    scheme        TEXT NOT NULL,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL,
    path          TEXT NOT NULL,          -- query dahil
    url           TEXT NOT NULL,
    http_version  TEXT,
    req_headers   TEXT NOT NULL,          -- JSON: [[name, value], ...]
    req_body      BLOB,
    status_code   INTEGER,
    reason        TEXT,
    resp_headers  TEXT,                   -- JSON: [[name, value], ...]
    resp_body     BLOB,
    duration_ms   REAL,                   -- request-response time
    error         TEXT
);
CREATE INDEX IF NOT EXISTS idx_flows_created_at ON flows (created_at);
CREATE INDEX IF NOT EXISTS idx_flows_host ON flows (host);

-- WebSocket connections (one row per upgraded HTTP flow)
CREATE TABLE IF NOT EXISTS ws_flows (
    flow_id      TEXT PRIMARY KEY,
    created_at   REAL NOT NULL,
    host         TEXT,
    port         INTEGER,
    path         TEXT,
    url          TEXT,
    state        TEXT NOT NULL DEFAULT 'open',  -- open | closed | error
    closed_at    REAL,
    close_code   INTEGER,
    close_reason TEXT
);

-- WebSocket messages
CREATE TABLE IF NOT EXISTS ws_messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id    TEXT NOT NULL,
    created_at REAL NOT NULL,
    direction  TEXT NOT NULL,   -- c2s (client→server) | s2c (server→client)
    type       TEXT NOT NULL,   -- text | binary
    content    BLOB,
    injected   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ws_messages_flow ON ws_messages (flow_id, id);

-- Injection queue: the web process writes, the addon (mitmproxy process) consumes
CREATE TABLE IF NOT EXISTS ws_inject (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id      TEXT NOT NULL,
    direction    TEXT NOT NULL,  -- c2s | s2c
    type         TEXT NOT NULL,  -- text | binary
    content      BLOB,
    created_at   REAL NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending',  -- pending | done | gone | error
    error        TEXT,
    processed_at REAL
);
CREATE INDEX IF NOT EXISTS idx_ws_inject_status ON ws_inject (status, id);

-- Intercept queue: the addon holds a message and writes it here; the web UI decides.
CREATE TABLE IF NOT EXISTS intercepts (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at         REAL NOT NULL,
    phase              TEXT NOT NULL,              -- request | response
    flow_key           TEXT NOT NULL,              -- mitmproxy flow id
    method             TEXT,
    url                TEXT,
    host               TEXT,
    scheme             TEXT,                       -- with host: the server it is dialled to (url names the Host header)
    port               INTEGER,
    status_code        INTEGER,                    -- response phase
    head               TEXT NOT NULL,              -- original start line + headers (CRLF)
    body               BLOB,                       -- original (decoded) body
    encoding           TEXT NOT NULL DEFAULT 'utf-8',
    state              TEXT NOT NULL DEFAULT 'pending',  -- pending | forward | drop | done | gone | expired | error
    edited             TEXT,                       -- edited full text (NULL = forward unchanged)
    intercept_response INTEGER NOT NULL DEFAULT 0, -- also hold the response to this request
    error              TEXT,
    decided_at         REAL
);
CREATE INDEX IF NOT EXISTS idx_intercepts_state ON intercepts (state, id);

-- Cookie jar (session handling): fed by Set-Cookie from proxy, tools and macros
CREATE TABLE IF NOT EXISTS cookie_jar (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    domain     TEXT NOT NULL,
    host_only  INTEGER NOT NULL DEFAULT 1,
    path       TEXT NOT NULL DEFAULT '/',
    name       TEXT NOT NULL,
    value      TEXT NOT NULL,
    expires    REAL,
    updated_at REAL NOT NULL,
    path_default INTEGER NOT NULL DEFAULT 0,   -- Set-Cookie had no Path (stored at "/")
    secure     INTEGER NOT NULL DEFAULT 0,     -- never sent over plain http
    UNIQUE (domain, path, name)
);

-- Plugin messages from both processes (load errors, hook exceptions, plugin logs)
CREATE TABLE IF NOT EXISTS plugin_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at REAL NOT NULL,
    process    TEXT NOT NULL,
    plugin     TEXT NOT NULL,
    level      TEXT NOT NULL,
    message    TEXT NOT NULL
);

-- UI state that belongs to the project (e.g. Repeater tabs), one JSON value per key
CREATE TABLE IF NOT EXISTS ui_state (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at REAL NOT NULL
);

-- Session macros: a JSON list of request steps with regex extractions
CREATE TABLE IF NOT EXISTS macros (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    steps      TEXT NOT NULL,
    updated_at REAL NOT NULL
);
"""


def connect(any_thread: bool = False) -> sqlite3.Connection:
    """Open a connection in WAL mode. Each caller manages its own connection. ``any_thread``: it may move from
    thread to thread (a streamed answer runs each step in some worker thread), never two at a time."""
    paths.create_private(DB_PATH)          # (SQLite gives its -wal and -shm files the mode of the database)
    conn = sqlite3.connect(str(DB_PATH), timeout=15, isolation_level=None, check_same_thread=not any_thread)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=15000;")
    return conn


@contextlib.contextmanager
def write_if(conn: sqlite3.Connection, same: Callable[[], bool]) -> Iterator[bool]:
    """One transaction for what a request brought: yields ``same()`` (is the project it was sent in still open?), asked
    under the write lock, so that no project switch comes between the answer and the write. False: everything written
    in the block is undone."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        ok = same()
        yield ok
        conn.execute("COMMIT" if ok else "ROLLBACK")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def scratch() -> sqlite3.Connection:
    """An empty database in memory: what cannot be stored is brought into the form of a stored row there."""
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.row_factory = sqlite3.Row
    init_db(conn)
    return conn


def try_write(conn: sqlite3.Connection) -> None:
    """Raises when the database takes no write now (locked, read-only); changes nothing."""
    conn.execute("BEGIN IMMEDIATE")     # (alone it does not notice a read-only file)
    try:
        conn.execute(f"PRAGMA user_version = {conn.execute('PRAGMA user_version').fetchone()[0]}")
    finally:
        if conn.in_transaction:
            conn.execute("ROLLBACK")


LOW_DISK = 32 * 1024 * 1024         # below this, new rows may not be stored any more


def storage_state(conn: sqlite3.Connection) -> Optional[dict]:
    """What the user has to know about stored traffic, None when all is well: ``free`` (bytes left on a disk that is
    nearly full) and ``lost`` (what the proxy could not store in the project that is open: count, error, since, until)."""
    out: dict = {}
    try:
        free = shutil.disk_usage(os.path.dirname(os.path.realpath(DB_PATH))).free
        if free < LOW_DISK:
            out["free"] = free
    except OSError:
        pass
    try:
        row = conn.execute("SELECT value FROM proxy_status WHERE key = 'storage'").fetchone()
        lost = json.loads(row["value"]) if row else None
        if lost and lost.get("project") in (None, project_load(conn)):
            out["lost"] = {k: lost[k] for k in ("count", "error", "since", "until")}
    except (sqlite3.Error, ValueError, KeyError):
        pass                    # no proxy has written to this database yet
    return out or None


def init_db(conn: Optional[sqlite3.Connection] = None) -> None:
    """Create and update the tables of the database (or of ``conn``)."""
    own = conn is None
    for suffix in ("", "-wal", "-shm") if own else ():      # a database from before 0600 was the rule
        paths.make_private(Path(os.path.realpath(DB_PATH) + suffix))        # SQLite keeps them next to the real file
    conn = connect() if own else conn
    try:
        conn.executescript(SCHEMA)
        # Additive migrations for databases created by older versions. The proxy and the web app may both start on such
        # a database: the second one waits here, and then sees the columns.
        conn.execute("BEGIN IMMEDIATE")
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(flows)")}
        if "highlight" not in cols:
            conn.execute("ALTER TABLE flows ADD COLUMN highlight TEXT")
        if "note" not in cols:
            conn.execute("ALTER TABLE flows ADD COLUMN note TEXT")
        jcols = {r["name"] for r in conn.execute("PRAGMA table_info(cookie_jar)")}
        if jcols and "path_default" not in jcols:
            conn.execute("ALTER TABLE cookie_jar ADD COLUMN path_default INTEGER NOT NULL DEFAULT 0")
            jar_flag_legacy_defaults(conn)
        if jcols and "secure" not in jcols:
            conn.execute("ALTER TABLE cookie_jar ADD COLUMN secure INTEGER NOT NULL DEFAULT 0")
        if "resp_plain" not in cols:
            # decoded copy of a compressed response body, for History body search
            conn.execute("ALTER TABLE flows ADD COLUMN resp_plain BLOB")
        if "owner" not in cols:
            # the agent token that sent the flow (NULL: a human, the human proxy listener, an import)
            conn.execute("ALTER TABLE flows ADD COLUMN owner TEXT")
        if "foreign_host" not in cols:
            # names outside the scope an agent addressed with allow_foreign_host (hostguard.flow_marker), one per line
            conn.execute("ALTER TABLE flows ADD COLUMN foreign_host TEXT")
        icols = {r["name"] for r in conn.execute("PRAGMA table_info(intercepts)")}
        if "scheme" not in icols:
            conn.execute("ALTER TABLE intercepts ADD COLUMN scheme TEXT")
        if "port" not in icols:
            conn.execute("ALTER TABLE intercepts ADD COLUMN port INTEGER")
        conn.execute("COMMIT")              # (an error: closing the connection rolls back)
    finally:
        if own:
            conn.close()


def jar_flag_legacy_defaults(conn: sqlite3.Connection, schema: str = "main") -> None:
    """One-time cleanup: a name stored under several paths is the old per-request-path
    pile-up. Flag those rows so the next Path-less Set-Cookie collapses them. (A lone stale
    row cannot be told apart; jar_cookies_for lets the newest row win instead.)"""
    t = f"{schema}.cookie_jar"
    conn.execute(f"UPDATE {t} SET path_default=1 WHERE EXISTS (SELECT 1 FROM {t} j2"
                 f" WHERE j2.domain={t}.domain AND j2.name={t}.name AND j2.id<>{t}.id)")


# Which agent token a flow written by this request/task belongs to. The engine's middleware sets it for an agent
# call (it follows asyncio tasks and worker threads that copy the context); None for everything a human does.
flow_owner: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("blackwall_flow_owner", default=None)


# -- message bytes as text ----------------------------------------------------------------
# One rule for header bytes, for the proxy, History, Intercept, the cookie jar and every sender:
#   bytes -> text (``header_text``): UTF-8. A byte that is not UTF-8 is one private character, U+EF80 .. U+EFFF
#     (0xEF00 + the byte), so it is told apart from a letter somebody typed.
#   text -> bytes (``wire_bytes``): such a character is its byte again, everything else is UTF-8. UTF-8 bytes that
#     were written one character per byte (``GÃ¼rkan``: how several tools read a header) are those bytes.
# So what nobody touched goes out as it came, and typed text goes out as UTF-8 whatever stands next to it.
_ESCAPED_TO_SHOWN = {0xDC00 + b: 0xEF00 + b for b in range(0x80, 0x100)}
_SHOWN_TO_ESCAPED = {v: k for k, v in _ESCAPED_TO_SHOWN.items()}
_CHAR_PER_BYTE = re.compile("[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}")


def header_text(raw: bytes) -> str:
    """Header bytes as text that can be shown, edited and stored; ``wire_bytes`` gives the same bytes back."""
    text = raw.decode("utf-8", "surrogateescape").translate(_ESCAPED_TO_SHOWN)
    if text.isascii() or wire_bytes(text) == raw:
        return text
    # text that itself looks like one character per byte, or uses the private characters: every byte on its own
    return raw.decode("ascii", "surrogateescape").translate(_ESCAPED_TO_SHOWN)


def wire_bytes(s: str) -> bytes:
    """The bytes of a header text (the rule above). The lone surrogates of mitmproxy's texts are bytes as well."""
    if not s.isascii():
        s = _CHAR_PER_BYTE.sub(lambda m: m.group().encode("latin-1").decode("ascii", "surrogateescape"), s)
        s = s.translate(_SHOWN_TO_ESCAPED)
    return s.encode("utf-8", "surrogateescape")


def wire_text(s: str) -> str:
    """A header text as mitmproxy gives it (UTF-8, a byte that is not UTF-8 is a lone surrogate) as ``header_text``.
    SQLite, and every UTF-8 encoder after it, refuses lone surrogates."""
    return header_text(s.encode("utf-8", "surrogateescape"))


_ESCAPED_BYTES = re.compile("[\udc80-\udcff]+")
_SURROGATES = re.compile("[\ud800-\udfff]")


def _storable(s):
    """Last guard before SQLite: a string with lone surrogates as text that can be encoded, anything else as is."""
    if not isinstance(s, str) or not _SURROGATES.search(s):
        return s
    try:
        return wire_text(s)
    except UnicodeEncodeError:           # not escaped bytes: half of a surrogate pair (cut JSON text)
        return _SURROGATES.sub("\ufffd", s)


def _storable_header(s):
    """A header name or value in its one stored form (``header_text``), whichever form the writer read it in."""
    if not isinstance(s, str) or s.isascii():
        return s
    try:
        return header_text(wire_bytes(s))
    except UnicodeEncodeError:
        return _SURROGATES.sub("\ufffd", s)


def _storable_url(s):
    """The same for a path or URL: a byte that is not UTF-8 is percent-encoded, as the tools send it."""
    if not isinstance(s, str):
        return s
    return _storable(_ESCAPED_BYTES.sub(
        lambda m: "".join(f"%{b:02X}" for b in m.group(0).encode("utf-8", "surrogateescape")), s))


def _dumps(headers) -> str:
    return json.dumps([[_storable_header(k), _storable_header(v)] for k, v in headers], ensure_ascii=False)


_FLOW_INSERT = (
    "INSERT INTO flows (created_at, source, method, scheme, host, port, path, url, http_version,"
    " req_headers, req_body, status_code, reason, resp_headers, resp_body, duration_ms, error,"
    " resp_plain, owner, foreign_host, note) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")


def _flow_values(r: dict) -> tuple:
    """The values of ``_FLOW_INSERT`` for one flow given as insert_flow's keyword arguments."""
    method, host = _storable(r["method"]), _storable(r["host"])
    path, req_headers, resp_headers = _storable_url(r["path"]), r["req_headers"], r.get("resp_headers")
    return (
        r["created_at"] if r.get("created_at") is not None else time.time(),
        r["source"], method, _storable(r["scheme"]), host, r["port"], path, _storable_url(r["url"]),
        _storable(r.get("http_version")), _dumps(req_headers), r.get("req_body"), r.get("status_code"),
        _storable(r.get("reason")), _dumps(resp_headers) if resp_headers is not None else None,
        r.get("resp_body"), r.get("duration_ms"), _storable(r.get("error")),
        _plain(r.get("resp_body"), resp_headers),
        r["owner"] if r.get("owner") is not None else flow_owner.get(),
        _foreign_marker(host, path, method, req_headers), r.get("note"))


def insert_flow(
    conn: sqlite3.Connection,
    *,
    source: str,
    method: str,
    scheme: str,
    host: str,
    port: int,
    path: str,
    url: str,
    http_version: Optional[str],
    req_headers: list[tuple[str, str]],
    req_body: Optional[bytes],
    status_code: Optional[int] = None,
    reason: Optional[str] = None,
    resp_headers: Optional[list[tuple[str, str]]] = None,
    resp_body: Optional[bytes] = None,
    duration_ms: Optional[float] = None,
    error: Optional[str] = None,
    created_at: Optional[float] = None,
    owner: Optional[str] = None,
    note: Optional[str] = None,
) -> int:
    cur = conn.execute(_FLOW_INSERT, _flow_values(dict(
        source=source, method=method, scheme=scheme, host=host, port=port, path=path, url=url,
        http_version=http_version, req_headers=req_headers, req_body=req_body, status_code=status_code,
        reason=reason, resp_headers=resp_headers, resp_body=resp_body, duration_ms=duration_ms, error=error,
        created_at=created_at, owner=owner, note=note)))
    return int(cur.lastrowid)


def _foreign_marker(host: str, path: str, method: str, req_headers) -> Optional[str]:
    """``flows.foreign_host`` for a flow written by an agent call that may address names outside the scope."""
    from blackwall import hostguard           # (lazy: hostguard needs config, which needs this module)
    return hostguard.flow_marker(host, path, method, req_headers)


def insert_flows(conn: sqlite3.Connection, rows: list[dict]) -> int:
    """Bulk insert_flow (same kwargs per row) in ONE transaction: big Intruder attacks
    write hundreds of flows per commit instead of one fsync each."""
    if not rows:
        return 0
    data = [_flow_values(r) for r in rows]
    if conn.in_transaction:             # the caller's (``write_if``)
        conn.executemany(_FLOW_INSERT, data)
        return len(data)
    conn.execute("BEGIN")
    try:
        conn.executemany(_FLOW_INSERT, data)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return len(data)


# Content types whose decoded copy is kept in resp_plain (body search, passive checks). Binary
# media (images, fonts, audio, video, archives) is searched as stored: no second, decoded copy.
_TEXTLIKE = ("json", "xml", "javascript", "ecmascript", "html", "x-www-form-urlencoded",
             "graphql", "yaml", "csv")


def _textlike(headers) -> bool:
    ctype = next((str(v).lower() for k, v in headers if str(k).lower() == "content-type"), "").strip()
    return not ctype or ctype.startswith("text/") or any(t in ctype for t in _TEXTLIKE)


def _plain(body: Optional[bytes], headers) -> Optional[bytes]:
    """Decoded body when the response is compressed (else None: resp_body is already plain).

    None as well for binary media and when the decoded body would exceed MAX_DECODED_BODY:
    readers fall back to resp_body (and decode it on demand, within the same limit)."""
    if not body or not headers:
        return None
    if not any(str(k).lower() == "content-encoding" for k, _ in headers):
        return None
    if not _textlike(headers):
        return None
    decoded, removed, too_large = decode_body(body, headers)
    if too_large:
        return None
    return decoded if removed else body


def backfill_plain(conn: sqlite3.Connection, batch: int = 300) -> int:
    """Fill resp_plain for compressed flows stored before it existed (old DBs, old projects).

    Walks ids upwards from a bookmark in scan_meta; returns how many rows it looked at."""
    conn.execute("CREATE TABLE IF NOT EXISTS scan_meta (key TEXT PRIMARY KEY, value TEXT)")
    row = conn.execute("SELECT value FROM scan_meta WHERE key='plain_upto'").fetchone()
    upto = int(row["value"]) if row else 0
    rows = conn.execute(
        "SELECT id, created_at, resp_headers, resp_body, resp_plain IS NULL AS missing FROM flows"
        " WHERE id > ? ORDER BY id LIMIT ?", (upto, batch)).fetchall()
    if not rows:
        return 0
    for r in rows:
        if r["missing"] and r["resp_body"] and r["resp_headers"] and "content-encoding" in r["resp_headers"].lower():
            plain = _plain(r["resp_body"], json.loads(r["resp_headers"]))
            if plain is not None:
                conn.execute("UPDATE flows SET resp_plain = ? WHERE id = ? AND created_at = ?",
                             (plain, r["id"], r["created_at"]))
    # Another project may have been opened meanwhile (its ids start at 1 again): created_at tells its flow from the
    # one read above, and the bookmark is only written while the last flow read is still there.
    last = rows[-1]
    conn.execute("INSERT INTO scan_meta (key, value) SELECT 'plain_upto', ?"
                 " WHERE EXISTS (SELECT 1 FROM flows WHERE id = ? AND created_at = ?)"
                 " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                 (str(last["id"]), last["id"], last["created_at"]))
    return len(rows)


STATIC_EXT = {"js", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp",
              "woff", "woff2", "ttf", "otf", "eot", "map", "mp4", "webm", "mp3"}


def _ext(path: str) -> str:
    last = (path or "").split("?", 1)[0].rsplit("/", 1)[-1]
    return last.rsplit(".", 1)[-1].lower() if "." in last else ""


def _like(text: str) -> str:
    """``text`` found anywhere, as a LIKE pattern for ``ESCAPE '\\'``: its own % and _ are plain characters."""
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _finite(x):
    """A stored number JSON can carry: infinity (an odd HAR, a hand-made project file) stopped the whole list."""
    return None if isinstance(x, float) and not math.isfinite(x) else x


def list_flows(conn: sqlite3.Connection, *, limit: int = 200, offset: int = 0, **filters) -> list[dict]:
    """One page of ``iter_flows`` (same filters)."""
    return list(islice(iter_flows(conn, **filters), offset, offset + max(limit, 1)))


def path_filter(col: str, prefix: str, segment: bool = False) -> tuple[str, list]:
    """SQL condition and arguments for the paths under ``prefix``. By default the ones that start with this text (without
    case; not LIKE, SQLite refuses a pattern over 50,000 bytes). ``segment``: a node of the site map, so only that path
    itself and what is below it: /user, /user?id=1 and /user/1, not /users-admin."""
    if segment:
        p = prefix.rstrip("/")
        return f"({col} = ? OR substr({col}, 1, ?) IN (?, ?))", [p, len(p) + 1, p + "/", p + "?"]
    return f"substr(lower({col}), 1, length(?)) = lower(?)", [prefix, prefix]


def iter_flows(
    conn: sqlite3.Connection,
    *,
    q: Optional[str] = None,
    body_q: Optional[str] = None,
    methods: Optional[list[str]] = None,
    status: Optional[list[str]] = None,       # "2".."5" status classes, "err"
    sources: Optional[list[str]] = None,
    exclude_sources: Optional[list[str]] = None,
    hide_static: bool = False,
    params_only: bool = False,
    highlighted_only: bool = False,
    host_filter=None,                          # callable(host) -> bool (scope)
    row_filter=None,                           # callable(row dict) -> bool (agent: host AND url host readable)
    host: Optional[str] = None,
    port: Optional[int] = None,
    path_prefix: Optional[str] = None,
    path_segment: bool = False,                # path_prefix is a site map node (see path_filter)
    after_id: Optional[int] = None,
    exclude: Optional[list[str]] = None,       # plain-text substrings: rows whose path contains one are dropped
    mask_body=None,                            # callable(stored request body) -> text searched by body_q
    mask_url=None,                             # callable(url or path) -> text searched by q / path filters
    mask_headers=None,                         # callable(stored headers JSON) -> text searched by body_q
    view=None,                                 # a hunt's: what it may read of a text (agentpolicy.accounts.View)
) -> Iterator[dict]:
    """Summary rows for the History table (bodies excluded), with filters.

    ``mask_body`` / ``mask_url`` / ``mask_headers`` (agent callers): the searches and path filters run on what the
    caller is shown (password values masked), not on the stored text; they are SQLite functions,
    so limit / offset / after_id page exactly as without them. ``view``: the same for what a hunt may read: an outline of most of the
    user's requests, and no session in the others. It costs more, so body_q asks it only about what holds the text at all."""
    where, args = [], []
    body_col, url_col, path_col = "CAST(req_body AS TEXT)", "url", "path"
    req_hdr_col, resp_hdr_col = "req_headers", "resp_headers"
    if mask_headers is not None:
        conn.create_function("bw_mask_headers", 1, mask_headers, deterministic=True)
        req_hdr_col, resp_hdr_col = "bw_mask_headers(req_headers)", "bw_mask_headers(resp_headers)"
    if mask_body is not None:
        # LIKE ends at a NUL; the stored bytes behind it are not searched directly here (they are not masked)
        conn.create_function("bw_mask_body", 1, lambda b: (mask_body(b) or "").replace("\0", " "), deterministic=True)
        body_col = "bw_mask_body(req_body)"
    if mask_url is not None:
        conn.create_function("bw_mask_url", 1, mask_url, deterministic=True)
        url_col, path_col = "bw_mask_url(url)", "bw_mask_url(path)"
    if view is not None:
        for name, n, seen in (("open", 1, view.open), ("address", 2, view.address), ("names", 1, view.names), ("text", -1, view.text),
                              ("headers", 2, view.headers)):
            conn.create_function(f"bw_{name}", n, seen, deterministic=True)
        url_col, path_col = f"bw_address({url_col}, id)", f"bw_address({path_col}, id)"
    if q:
        like = _like(q)
        note = "note" if view is None else "(CASE WHEN bw_open(id) THEN note END)"
        where.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in (url_col, "host", "method", note)) + ")")
        args += [like, like, like, like]
    if body_q and view is not None:
        like, esc, resp = _like(body_q), "ESCAPE '\\'", "COALESCE(resp_plain, resp_body)"
        where.append("(CASE WHEN bw_open(id) THEN " + " OR ".join([
            f"{body_col} LIKE ? {esc} AND bw_text({body_col}) LIKE ? {esc}",
            f"(CAST({resp} AS TEXT) LIKE ? {esc} OR instr({resp}, CAST(? AS BLOB)) > 0) AND bw_text({resp}, status_code, note, error) LIKE ? {esc}",
            *(f"{raw} LIKE ? {esc} AND bw_headers({col}, id) LIKE ? {esc}"
              for raw, col in (("req_headers", req_hdr_col), ("resp_headers", resp_hdr_col)))]) + f" ELSE bw_names(id) LIKE ? {esc} END)")
        args += [like, like, like, body_q, like, like, like, like, like, like]
    elif body_q:
        like, esc = _like(body_q), "ESCAPE '\\'"
        # LIKE ends at the first NUL of a binary body; instr looks at all of its bytes (upper / lower case as typed)
        where.append(f"({body_col} LIKE ? {esc} OR CAST(COALESCE(resp_plain, resp_body) AS TEXT) LIKE ? {esc}"
                     f" OR {req_hdr_col} LIKE ? {esc} OR {resp_hdr_col} LIKE ? {esc}"
                     " OR instr(COALESCE(resp_plain, resp_body), CAST(? AS BLOB)) > 0"
                     + (" OR instr(req_body, CAST(? AS BLOB)) > 0" if mask_body is None else "") + ")")
        args += [like] * 4 + [body_q] * (2 if mask_body is None else 1)
    if methods:
        where.append(f"UPPER(method) IN ({','.join('?' * len(methods))})")
        args += [m.upper() for m in methods]
    if sources:
        where.append(f"source IN ({','.join('?' * len(sources))})")
        args += sources
    if exclude_sources:
        where.append(f"source NOT IN ({','.join('?' * len(exclude_sources))})")
        args += exclude_sources
    if status:
        parts = []
        for st in status:
            if st == "err":
                parts.append("(error IS NOT NULL OR status_code IS NULL)")
            elif st.isdigit() and len(st) == 1:
                parts.append("(status_code BETWEEN ? AND ?)")
                args += [int(st) * 100, int(st) * 100 + 99]
        if parts:
            where.append("(" + " OR ".join(parts) + ")")
    if params_only:
        where.append("(path LIKE '%?%' OR LENGTH(req_body) > 0)")
    if highlighted_only:
        where.append("(highlight IS NOT NULL AND highlight != '' OR note IS NOT NULL AND note != '')" + (" AND bw_open(id)" if view else ""))
    if host:
        # names compare without case; the rows keep the spelling they came with (and the index on it stays usable)
        where.append("host IN (SELECT DISTINCT host FROM flows WHERE host = ? COLLATE NOCASE)")
        args.append(host)
    if port is not None:
        where.append("port = ?")
        args.append(port)
    if path_prefix:
        cond, more = path_filter(path_col, path_prefix, path_segment)
        where.append(cond)
        args += more
    if after_id is not None:
        where.append("id > ?")
        args.append(after_id)
    for ex in exclude or ():
        if ex:
            where.append(f"{path_col} NOT LIKE ? ESCAPE '\\'")
            args.append("%" + ex.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    sql = ("SELECT id, created_at, source, method, scheme, host, port, path, url,"
           " status_code, reason, duration_ms, error, highlight, note,"
           " LENGTH(resp_body) AS resp_size FROM flows")
    if where:
        sql += " WHERE " + " AND ".join(where)
    # after_id pages forward (oldest first, no gaps); otherwise newest first (History table)
    sql += " ORDER BY id ASC" if after_id is not None else " ORDER BY id DESC"
    for r in conn.execute(sql, args):
        if hide_static and _ext(r["path"]) in STATIC_EXT:
            continue
        if host_filter is not None and not host_filter(r["host"]):
            continue
        if row_filter is not None and not row_filter(dict(r)):
            continue
        row = {**dict(r), "created_at": _finite(r["created_at"]), "duration_ms": _finite(r["duration_ms"])}
        yield row if view is None else view.row(row)


def annotate_flow(conn: sqlite3.Connection, flow_id: int, highlight: Optional[str],
                  note: Optional[str], load: Optional[str] = None) -> bool:
    """``load``: only while this project is open (``project_load``); in another one the id names another request."""
    cur = conn.execute("UPDATE flows SET highlight=?, note=? WHERE id=?"
                       " AND (? IS NULL OR EXISTS (SELECT 1 FROM ui_state WHERE key='project_load' AND value=?))",
                       (highlight or None, note or None, flow_id, load, json.dumps(load)))
    return cur.rowcount == 1


# --- bounded Content-Encoding decoding -----------------------------------------------------
# A small compressed body can expand to gigabytes (a "compression bomb"). Every decode here is
# incremental and stops once the output passes MAX_DECODED_BODY.
MAX_DECODED_BODY = 16 * 1024 * 1024
_INFLATE_STEP = 8 * 1024        # input per call: zlib copies what follows a gzip member, so keep that short
MAX_GZIP_MEMBERS = 10_000       # more (tiny or empty members) is a decoding bomb: cut there, as over the size limit


def _inflate(data: bytes, wbits: int, limit: int) -> tuple[bytes, bool]:
    out = bytearray()
    view, pos, members = memoryview(data), 0, 1        # pos: input handed to zlib so far
    d, buf = zlib.decompressobj(wbits), b""
    while True:
        if not buf:
            if pos >= len(view):     # input used up before the end of the stream: keep what decoded
                return bytes(out), False
            buf = view[pos:pos + _INFLATE_STEP]
            pos += len(buf)
        try:
            out += d.decompress(buf, limit + 1 - len(out))
        except zlib.error as exc:
            raise ValueError(f"inflate failed: {exc}") from None
        if len(out) > limit:
            return bytes(out[:limit]), True
        buf = d.unconsumed_tail
        if d.eof:
            pos -= len(d.unused_data)
            if wbits != 47 or view[pos:pos + 2] != b"\x1f\x8b":
                return bytes(out), False
            members += 1             # another gzip member follows
            if members > MAX_GZIP_MEMBERS:
                return bytes(out), True
            d, buf = zlib.decompressobj(wbits), b""


def _gunzip(data: bytes, limit: int) -> tuple[bytes, bool]:
    return _inflate(data, 47, limit)        # 47: gzip or zlib header, auto-detected (as mitmproxy)


def _deflate(data: bytes, limit: int) -> tuple[bytes, bool]:
    try:
        return _inflate(data, 15, limit)    # zlib-wrapped, as the RFC says ...
    except ValueError:
        return _inflate(data, -15, limit)   # ... or raw deflate, as many servers send


def _unbrotli(data: bytes, limit: int) -> tuple[bytes, bool]:
    import brotli
    d = brotli.Decompressor()
    try:
        out = bytearray(d.process(data, output_buffer_limit=limit + 1))
        while len(out) <= limit and not d.can_accept_more_data():
            out += d.process(b"", output_buffer_limit=limit + 1 - len(out))
    except brotli.error as exc:
        raise ValueError(f"brotli failed: {exc}") from None
    return (bytes(out[:limit]), True) if len(out) > limit else (bytes(out), False)


def _unzstd(data: bytes, limit: int) -> tuple[bytes, bool]:
    if sys.version_info >= (3, 14):     # the module mitmproxy uses, so it is always there
        from compression import zstd
    else:
        from backports import zstd
    out = bytearray()
    view, pos, frames = memoryview(data), 0, 1         # pos: input handed over so far
    # a frame may ask for a window (memory) of its own choice; 8 MB is the most a web server may use (RFC 9659)
    window = {zstd.DecompressionParameter.window_log_max: 23}
    d = zstd.ZstdDecompressor(options=window)
    try:
        while True:
            buf = b""
            if d.needs_input:
                if pos >= len(view):     # input used up before the end of the frame: keep what decoded
                    return bytes(out), False
                buf = view[pos:pos + _INFLATE_STEP]
                pos += len(buf)
            out += d.decompress(buf, limit + 1 - len(out))
            if len(out) > limit:
                return bytes(out[:limit]), True
            if d.eof:
                pos -= len(d.unused_data)
                if not _ZSTD_MAGIC.match(view, pos):
                    return bytes(out), False
                frames += 1
                if frames > MAX_GZIP_MEMBERS:
                    return bytes(out), True
                d = zstd.ZstdDecompressor(options=window)
    except zstd.ZstdError as exc:
        raise ValueError(f"zstd failed: {exc}") from None


_ZSTD_MAGIC = re.compile(rb"\x28\xb5\x2f\xfd|[\x50-\x5f]\x2a\x4d\x18")        # another frame, or one to skip
_DECODERS = {"gzip": _gunzip, "x-gzip": _gunzip, "deflate": _deflate, "deflateraw": _deflate, "br": _unbrotli, "zstd": _unzstd}
SUPPORTED_ENCODINGS = frozenset(_DECODERS) | {"identity", "none"}


def decode_bounded(data: bytes, encoding: str, limit: Optional[int] = None) -> tuple[bytes, bool]:
    """Undo a Content-Encoding value ("gzip", "gzip, br", ...) without ever holding more than
    ``limit`` (default MAX_DECODED_BODY) decoded bytes.

    Returns (decoded, truncated): ``truncated`` means the output reached the limit and
    ``decoded`` is its first ``limit`` bytes. Raises ValueError for an unsupported encoding
    or data that is not what the encoding says."""
    limit = MAX_DECODED_BODY if limit is None else limit
    truncated = False
    for enc in reversed([e.strip().lower() for e in encoding.split(",") if e.strip()]):
        if enc in ("identity", "none"):
            continue
        fn = _DECODERS.get(enc)
        if fn is None:
            raise ValueError(f"unsupported Content-Encoding: {enc}")
        data, cut = fn(data, limit)
        truncated = truncated or cut
    return data, truncated


def decode_body(body: Optional[bytes], headers: list) -> tuple[Optional[bytes], Optional[str], bool]:
    """decode_content plus a third value, ``too_large``: True when the decoded body would
    exceed MAX_DECODED_BODY (the raw bytes are returned, encoding_removed is None)."""
    if not body:
        return body, None, False
    enc = next((str(v).strip().lower() for k, v in headers or [] if str(k).lower() == "content-encoding"), "")
    if not enc or enc == "identity":
        return body, None, False
    try:
        decoded, truncated = decode_bounded(body, enc)
    except Exception:  # noqa: BLE001 — unknown/invalid encoding: keep raw
        return body, None, False
    if truncated:
        return body, None, True
    return decoded, enc, False


def decode_content(body: Optional[bytes], headers: list) -> tuple[Optional[bytes], Optional[str]]:
    """Undo Content-Encoding (gzip/deflate/br/zstd) for display and analysis.

    Returns (body, encoding_removed). Falls back to the raw bytes, also when the decoded body
    would exceed MAX_DECODED_BODY (decode_body tells that case apart).
    """
    body, removed, _ = decode_body(body, headers)
    return body, removed


def flow_detail(row: sqlite3.Row) -> dict:
    d = dict(row)
    d.pop("resp_plain", None)            # search copy only; the UI decodes resp_body itself
    d.pop("foreign_host", None)          # bookkeeping (hostguard.replay_allow), not part of the flow
    d.pop("owner", None)                 # bookkeeping (which agent token sent the flow), not part of the flow
    d.update({k: _finite(d[k]) for k in ("created_at", "duration_ms") if k in d})
    d["req_headers"] = json.loads(d["req_headers"]) if d.get("req_headers") else []
    d["resp_headers"] = json.loads(d["resp_headers"]) if d.get("resp_headers") else []
    d["req_body"] = _decode_body(d.get("req_body"))
    resp_body, removed, too_large = decode_body(d.get("resp_body"), d["resp_headers"])
    d["resp_body"] = _decode_body(resp_body)
    if removed:
        d["resp_body"]["decoded_from"] = removed   # shown decoded; wire bytes were compressed
    elif too_large:                                 # shown as stored (compressed): decoding would exceed the limit
        d["resp_body"]["not_decoded"] = f"decoded body larger than {MAX_DECODED_BODY} bytes; raw (compressed) bytes shown"
    return d


def _decode_body(body: Optional[bytes]) -> dict:
    """Return the body safely for the UI: text if decodable, otherwise base64."""
    import base64

    if body is None:
        return {"text": None, "base64": None, "size": 0, "truncated": False}
    size = len(body)
    try:
        text = body.decode("utf-8")
        return {"text": text, "base64": None, "size": size, "truncated": False}
    except UnicodeDecodeError:
        return {
            "text": None,
            "base64": base64.b64encode(body).decode("ascii"),
            "size": size,
            "truncated": False,
        }


def get_flow(conn: sqlite3.Connection, flow_id: int) -> Optional[dict]:
    row = conn.execute("SELECT * FROM flows WHERE id = ?", (flow_id,)).fetchone()
    if row is None:
        return None
    return flow_detail(row)


# Flows whose body is stored as it was written, a hand-written chunked one included (a proof replays such a flow).
AS_WRITTEN_SOURCES = ("repeater", "proof")


def resend_headers(source: Optional[str], headers: list) -> list:
    """The stored request headers that fit the stored body, for whatever sends a flow again. The proxy stores a chunked
    body decoded, so its Transfer-Encoding is left out: the sender states the length. Proxy-Authorization was for a proxy
    on the way (older versions stored the upstream proxy's password here), never for the target. (``editorHeaders`` in
    app.js.)"""
    if source in AS_WRITTEN_SOURCES:
        return list(headers)
    return [h for h in headers if str(h[0]).strip().lower() not in ("transfer-encoding", "proxy-authorization")]


_CHUNK_SIZE = re.compile(rb"0*([0-9A-Fa-f]{1,8})[ \t]*(?:;[^\r\n]*)?\r\n")


def _unchunk(body: bytes) -> Optional[bytes]:
    """The data of a well-formed chunked body without trailers that ends where ``body`` ends; None for anything else (a
    smuggling payload, say)."""
    out, pos = [], 0
    while m := _CHUNK_SIZE.match(body, pos):
        size, pos = int(m[1], 16), m.end()
        end = pos + size
        if body[end:end + 2] != b"\r\n":
            return None
        if not size:
            return b"".join(out) if end + 2 == len(body) else None
        out.append(body[pos:end])
        pos = end + 2
    return None


def resend_decoded(source: Optional[str], headers: list, body: Optional[bytes]) -> tuple[list, bytes]:
    """(headers, body) of a stored flow for a sender that frames the body itself (httpx, curl): ``resend_headers``, and a
    body chunked by hand decoded, or it would be chunked twice. A body that is not well-formed stays as written."""
    headers, body = resend_headers(source, headers), body or b""
    te = [str(h[1]).strip().lower() for h in headers if str(h[0]).strip().lower() == "transfer-encoding"]
    data = _unchunk(body) if te == ["chunked"] else None
    if data is None:
        return headers, body
    return [(h[0], str(len(data))) if str(h[0]).strip().lower() == "content-length" else h for h in headers
            if str(h[0]).strip().lower() != "transfer-encoding"], data


def get_flow_raw(conn: sqlite3.Connection, flow_id: int) -> Optional[sqlite3.Row]:
    return conn.execute("SELECT * FROM flows WHERE id = ?", (flow_id,)).fetchone()


def clear_flows(conn: sqlite3.Connection) -> None:
    """Delete every flow, then give the space back to the disk: VACUUM (quick once the table is empty) and a
    WAL checkpoint(TRUNCATE). The clear itself never fails on the space step: a busy database or an open
    transaction skips it with a warning; the flows are gone either way."""
    conn.execute("DELETE FROM flows")
    log = logging.getLogger("blackwall.db")
    if conn.in_transaction:
        log.warning("History cleared; VACUUM skipped: the caller holds an open transaction")
        return
    old = conn.execute("PRAGMA busy_timeout").fetchone()[0]
    conn.execute("PRAGMA busy_timeout=2000")      # do not stall the proxy's writers for long
    try:
        conn.execute("VACUUM")
        busy = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
        if busy:
            log.warning("History cleared; WAL checkpoint incomplete (database busy)")
    except sqlite3.OperationalError as exc:
        log.warning("History cleared; VACUUM skipped: %s", exc)
    finally:
        conn.execute(f"PRAGMA busy_timeout={int(old)}")


# ---------------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------------
def ws_flow_start(
    conn: sqlite3.Connection,
    *,
    flow_id: str,
    created_at: float,
    host: str,
    port: int,
    path: str,
    url: str,
) -> None:
    conn.execute(
        """
        INSERT INTO ws_flows (flow_id, created_at, host, port, path, url, state)
        VALUES (?,?,?,?,?,?, 'open')
        ON CONFLICT(flow_id) DO UPDATE SET state='open', closed_at=NULL, close_code=NULL, close_reason=NULL
        """,
        (flow_id, created_at, _storable(host), port, _storable_url(path), _storable_url(url)),
    )


def ws_flow_known(conn: sqlite3.Connection, flow_id: str) -> bool:
    """False for a connection whose row must be written (again): another project was opened meanwhile, or the same one
    from its file (``ws_close_saved`` closed the row)."""
    return conn.execute("SELECT 1 FROM ws_flows WHERE flow_id=? AND COALESCE(close_reason, '') <> ?",
                        (flow_id, WS_SAVED_REASON)).fetchone() is not None


def ws_flow_end(
    conn: sqlite3.Connection,
    *,
    flow_id: str,
    closed_at: float,
    state: str = "closed",
    close_code: Optional[int] = None,
    close_reason: Optional[str] = None,
) -> None:
    conn.execute(
        """
        UPDATE ws_flows
        SET state=?, closed_at=?, close_code=?, close_reason=?
        WHERE flow_id=?
        """,
        (state, closed_at, close_code, _storable(close_reason), flow_id),
    )


WS_STALE_REASON = "proxy restarted: connection of a previous run"


def ws_close_stale(conn: sqlite3.Connection, *, before: float, now: Optional[float] = None) -> int:
    """At proxy start, a WebSocket row still ``open`` from a previous run (the proxy stopped or crashed without
    ``websocket_end``) is closed with :data:`WS_STALE_REASON`. Only rows created before ``before`` (this proxy's
    start) are touched, so a connection of this run is never closed. Returns the number of rows closed."""
    cur = conn.execute("UPDATE ws_flows SET state='closed', closed_at=?, close_reason=? "
                       "WHERE state='open' AND created_at < ?",
                       (time.time() if now is None else now, WS_STALE_REASON, before))
    return cur.rowcount


WS_SAVED_REASON = "project was saved while connected"


def ws_close_saved(conn: sqlite3.Connection) -> None:
    """After a project was opened: a connection that was open when the project was saved is closed. One that is still
    alive gets its row back with its next message (``ws_flow_known``)."""
    conn.execute("UPDATE ws_flows SET state='closed', closed_at=COALESCE(closed_at, ?), close_reason=? WHERE state='open'",
                 (time.time(), WS_SAVED_REASON))


def ws_insert_message(
    conn: sqlite3.Connection,
    *,
    flow_id: str,
    created_at: float,
    direction: str,
    type: str,
    content: Optional[bytes],
    injected: bool = False,
) -> int:
    cur = conn.execute(
        """
        INSERT INTO ws_messages (flow_id, created_at, direction, type, content, injected)
        VALUES (?,?,?,?,?,?)
        """,
        (flow_id, created_at, direction, type, content, 1 if injected else 0),
    )
    return int(cur.lastrowid)


def ws_list_flows(conn: sqlite3.Connection, host: Optional[str] = None,
                  limit: Optional[int] = None) -> list[dict]:
    rows = conn.execute(
        """
        SELECT f.*,
               (SELECT COUNT(*) FROM ws_messages m WHERE m.flow_id=f.flow_id) AS msg_count,
               (SELECT MAX(created_at) FROM ws_messages m WHERE m.flow_id=f.flow_id) AS last_msg_at
        FROM ws_flows f
        WHERE (? IS NULL OR f.host = ? COLLATE NOCASE)
        ORDER BY f.created_at DESC
        LIMIT ?
        """,
        (host, host, -1 if limit is None else limit),
    ).fetchall()
    return [dict(r) for r in rows]


def ws_list_messages(conn: sqlite3.Connection, flow_id: str, after_id: int = 0,
                     limit: Optional[int] = None, q: Optional[str] = None,
                     mask_c2s=None) -> list[dict]:
    """Messages of one WebSocket flow, oldest first; ``q`` is a plain-text match on the content.
    ``mask_c2s`` (agent callers): callable(stored content) -> text; ``q`` then matches a client
    message as the caller is shown it (password values masked), not the stored text."""
    like = None if not q else _like(q)
    col = "CAST(content AS TEXT)"
    # LIKE ends at the first NUL of a binary message; instr looks at all of its bytes (upper / lower case as typed)
    raw = "instr(content, CAST(? AS BLOB)) > 0"
    if mask_c2s is not None:
        conn.create_function("bw_mask_body", 1, lambda b: (mask_c2s(b) or "").replace("\0", " "), deterministic=True)
        col = "(CASE WHEN direction='c2s' THEN bw_mask_body(content) ELSE CAST(content AS TEXT) END)"
        raw = f"(direction='s2c' AND {raw})"        # never the stored bytes of a client message: a masked password
    rows = conn.execute(
        "SELECT * FROM ws_messages WHERE flow_id=? AND id>?"
        f" AND (? IS NULL OR {col} LIKE ? ESCAPE '\\' OR {raw})"
        " ORDER BY id ASC LIMIT ?",
        (flow_id, after_id, like, like, q or "", -1 if limit is None else limit),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["content"] = _decode_body(d.get("content"))
        d["injected"] = bool(d["injected"])
        out.append(d)
    return out


# -- Injection queue --------------------------------------------------------
def ws_enqueue_inject(
    conn: sqlite3.Connection,
    *,
    flow_id: str,
    direction: str,
    type: str,
    content: Optional[bytes],
    created_at: float,
) -> int:
    cur = conn.execute(
        """
        INSERT INTO ws_inject (flow_id, direction, type, content, created_at, status)
        VALUES (?,?,?,?,?, 'pending')
        """,
        (flow_id, direction, type, content, created_at),
    )
    return int(cur.lastrowid)


def ws_pending_injects(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM ws_inject WHERE status='pending' ORDER BY id ASC"
    ).fetchall()
    return [dict(r) for r in rows]


def ws_mark_inject(
    conn: sqlite3.Connection,
    inject_id: int,
    status: str,
    *,
    processed_at: float,
    error: Optional[str] = None,
) -> None:
    conn.execute(
        "UPDATE ws_inject SET status=?, error=?, processed_at=? WHERE id=?",
        (status, error, processed_at, inject_id),
    )


def ws_get_inject(conn: sqlite3.Connection, inject_id: int) -> Optional[dict]:
    row = conn.execute("SELECT id, flow_id, direction, type, status, error FROM ws_inject WHERE id=?", (inject_id,)).fetchone()
    return dict(row) if row else None


# -- Intercept queue -----------------------------------------------------------
def intercept_add(conn: sqlite3.Connection, *, phase: str, flow_key: str, method: str,
                  url: str, host: str, status_code: Optional[int], head: str,
                  body: bytes, encoding: str, scheme: Optional[str] = None, port: Optional[int] = None) -> int:
    cur = conn.execute(
        "INSERT INTO intercepts (created_at, phase, flow_key, method, url, host, status_code,"
        " head, body, encoding, scheme, port) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (time.time(), phase, flow_key, _storable(method), _storable_url(url), _storable(host), status_code,
         _storable(head), body, encoding, scheme, port),
    )
    return int(cur.lastrowid)


def intercept_get(conn: sqlite3.Connection, item_id: int) -> Optional[dict]:
    row = conn.execute("SELECT * FROM intercepts WHERE id=?", (item_id,)).fetchone()
    return dict(row) if row else None


def intercept_pending(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute("SELECT * FROM intercepts WHERE state='pending' ORDER BY id ASC").fetchall()
    return [dict(r) for r in rows]


def intercept_gone(conn: sqlite3.Connection) -> list[int]:
    """The last messages whose connection closed while they were held (the UI says why they left the queue)."""
    return [r[0] for r in conn.execute("SELECT id FROM intercepts WHERE state='gone' ORDER BY id DESC LIMIT 20")]


def intercept_decided(conn: sqlite3.Connection, ids: list[int]) -> list[dict]:
    """Rows among `ids` that the UI has decided (forward/drop)."""
    if not ids:
        return []
    q = ",".join("?" * len(ids))
    rows = conn.execute(
        f"SELECT * FROM intercepts WHERE id IN ({q}) AND state IN ('forward','drop')", ids
    ).fetchall()
    return [dict(r) for r in rows]


def intercept_missing(conn: sqlite3.Connection, ids: list[int]) -> list[int]:
    """The ids among `ids` that have no row any more (another project was opened: the queue was cleared)."""
    if not ids:
        return []
    q = ",".join("?" * len(ids))
    known = {r[0] for r in conn.execute(f"SELECT id FROM intercepts WHERE id IN ({q})", ids)}
    return [i for i in ids if i not in known]


def intercept_decide(conn: sqlite3.Connection, item_id: int, state: str, *,
                     edited: Optional[str] = None, intercept_response: bool = False) -> bool:
    """Record the UI decision. Only a pending item can be decided; returns success."""
    cur = conn.execute(
        "UPDATE intercepts SET state=?, edited=?, intercept_response=?, decided_at=?"
        " WHERE id=? AND state='pending'",
        (state, edited, 1 if intercept_response else 0, time.time(), item_id),
    )
    return cur.rowcount == 1


def intercept_release(conn: sqlite3.Connection, phase: Optional[str] = None) -> int:
    """Forward every pending item unchanged (intercept turned off / forward all)."""
    if phase:
        cur = conn.execute(
            "UPDATE intercepts SET state='forward', decided_at=? WHERE state='pending' AND phase=?",
            (time.time(), phase))
    else:
        cur = conn.execute(
            "UPDATE intercepts SET state='forward', decided_at=? WHERE state='pending'", (time.time(),))
    return cur.rowcount


def intercept_finish(conn: sqlite3.Connection, item_id: int, state: str,
                     error: Optional[str] = None) -> None:
    conn.execute("UPDATE intercepts SET state=?, error=? WHERE id=?", (state, error, item_id))


def intercept_expire_stale(conn: sqlite3.Connection) -> None:
    """At proxy start, nothing is held any more: close leftovers from a previous run."""
    conn.execute("UPDATE intercepts SET state='expired' WHERE state IN ('pending','forward','drop')")
    conn.execute("DELETE FROM intercepts WHERE created_at < ?", (time.time() - 86400,))


# -- Cookie jar ------------------------------------------------------------------
def jar_upsert(conn: sqlite3.Connection, c: dict) -> None:
    default = 1 if c.get("path_default") else 0
    if default:
        # a Path-less cookie is one row per domain+name: drop rows older versions
        # of Blackwall piled up per request path
        conn.execute("DELETE FROM cookie_jar WHERE domain=? AND name=? AND path_default=1 AND path<>'/'",
                     (c["domain"], c["name"]))
    conn.execute(
        "INSERT INTO cookie_jar (domain, host_only, path, name, value, expires, updated_at, path_default,"
        " secure) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(domain, path, name) DO UPDATE SET"
        " value=excluded.value, host_only=excluded.host_only, expires=excluded.expires,"
        " updated_at=excluded.updated_at, path_default=excluded.path_default, secure=excluded.secure",
        (c["domain"], 1 if c.get("host_only", True) else 0, c.get("path") or "/", c["name"],
         c["value"], c.get("expires"), time.time(), default, 1 if c.get("secure") else 0),
    )


def jar_delete_cookie(conn: sqlite3.Connection, domain: str, path: str, name: str,
                      path_default: bool = False) -> None:
    if path_default:   # expiry without Path: removes the Path-less cookie, whatever path it was stored at
        conn.execute("DELETE FROM cookie_jar WHERE domain=? AND name=? AND (path_default=1 OR path='/')",
                     (domain, name))
        return
    conn.execute("DELETE FROM cookie_jar WHERE domain=? AND path=? AND name=?",
                 (domain, path or "/", name))


def jar_list(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute("SELECT * FROM cookie_jar ORDER BY domain, path, name").fetchall()
    return [dict(r) for r in rows]


def jar_delete(conn: sqlite3.Connection, cookie_id: Optional[int] = None) -> int:
    if cookie_id is None:
        return conn.execute("DELETE FROM cookie_jar").rowcount
    return conn.execute("DELETE FROM cookie_jar WHERE id=?", (cookie_id,)).rowcount


# -- Macros -------------------------------------------------------------------------
def macro_list(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute("SELECT * FROM macros ORDER BY id").fetchall()
    return [{"id": r["id"], "name": r["name"], "steps": json.loads(r["steps"]),
             "updated_at": r["updated_at"]} for r in rows]


def macro_get(conn: sqlite3.Connection, macro_id: int) -> Optional[dict]:
    r = conn.execute("SELECT * FROM macros WHERE id=?", (macro_id,)).fetchone()
    if r is None:
        return None
    return {"id": r["id"], "name": r["name"], "steps": json.loads(r["steps"]),
            "updated_at": r["updated_at"]}


def macro_save(conn: sqlite3.Connection, macro: dict, macro_id: Optional[int] = None) -> int:
    steps = json.dumps(macro["steps"], ensure_ascii=False)
    if macro_id is None:
        cur = conn.execute("INSERT INTO macros (name, steps, updated_at) VALUES (?,?,?)",
                           (macro["name"], steps, time.time()))
        return int(cur.lastrowid)
    conn.execute("UPDATE macros SET name=?, steps=?, updated_at=? WHERE id=?",
                 (macro["name"], steps, time.time(), macro_id))
    return macro_id


def macro_delete(conn: sqlite3.Connection, macro_id: int) -> int:
    return conn.execute("DELETE FROM macros WHERE id=?", (macro_id,)).rowcount


def plugin_log(conn: sqlite3.Connection, process: str, plugin: str, level: str, message: str) -> None:
    conn.execute("INSERT INTO plugin_log (created_at, process, plugin, level, message) VALUES (?,?,?,?,?)",
                 (time.time(), process, plugin, level, _storable(message)))
    conn.execute("DELETE FROM plugin_log WHERE id < (SELECT MAX(id) - 1000 FROM plugin_log)")


# ---------------------------------------------------------------------------
# UI state (Repeater tabs, ...)
# ---------------------------------------------------------------------------
def project_load(conn: sqlite3.Connection) -> str:
    """Tells one opening of a project from the next, the same file opened twice included: a window that shows what was
    there before, or a request the proxy passed on before, must not write into what is there now. Kept in the database,
    so a restart does not change it."""
    load = get_ui_state(conn, "project_load")       # asked for every proxied message: no write when it is there
    if isinstance(load, str):
        return load
    conn.execute("INSERT OR IGNORE INTO ui_state (key, value, updated_at) VALUES ('project_load', ?, ?)",
                 (json.dumps(uuid.uuid4().hex), time.time()))
    return get_ui_state(conn, "project_load")


def get_ui_state(conn: sqlite3.Connection, key: str):
    row = conn.execute("SELECT value FROM ui_state WHERE key = ?", (key,)).fetchone()
    return json.loads(row[0]) if row else None


def set_ui_state(conn: sqlite3.Connection, key: str, value) -> None:
    conn.execute(
        "INSERT INTO ui_state (key, value, updated_at) VALUES (?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        (key, json.dumps(value, ensure_ascii=False), time.time()),
    )
