"""The model credentials of a caged command: found and replaced OUTSIDE the cage.

The command gets a random placeholder for every Anthropic API key or login it would have had (environment,
``--home-from`` files); the model gate (``model_gate.py``), which runs in the launcher, puts the real one on the
requests it lets through. ``prepare`` decides what the command sees:

* gate on: a key or login was given to the command. Its environment and the changed copies of its config files
  (written below the cage's socket dir, copied into the private home by the helper) hold placeholders only.
* a CLAUDE_CONFIG_DIR outside the private home: the command gets a copy of it, cleaned in the same way, in that home.
* gate off: there is none, or ``ANTHROPIC_BASE_URL`` names another service (an LLM gateway of the user's own).
  Then the credentials belong to that service and stay as they are.

An earlier cage could write to its work dir (``Sight.places``), so nothing of Claude's may lie there: neither its
directory nor a settings or login file. A mask would not do, as the command can move the directory around it.

Standard library plus ``model_gate`` / ``config``; runs in the launcher only, never inside the cage.
"""
from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import stat
import sys
import time
import urllib.parse
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import BinaryIO

from blackwall import cage, model_gate, providers

# The variables Claude Code and the SDKs take a credential for the Anthropic API from.
ENV_CREDENTIALS = {"ANTHROPIC_API_KEY": model_gate.API_KEY, "ANTHROPIC_AUTH_TOKEN": model_gate.OAUTH,
                   "CLAUDE_CODE_OAUTH_TOKEN": model_gate.OAUTH}
# Other ways to a credential, or around the gate: removed.
ENV_DROP = frozenset({
    "ANTHROPIC_ADMIN_KEY", "ANTHROPIC_ADMIN_API_KEY", "ANTHROPIC_ENVIRONMENT_KEY", "ANTHROPIC_WORK_SECRET",
    "ANTHROPIC_WEBHOOK_SIGNING_KEY", "ANTHROPIC_IDENTITY_TOKEN", "ANTHROPIC_IDENTITY_TOKEN_FILE",
    "ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_UNIX_SOCKET", "CLAUDE_CODE_OAUTH_REFRESH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
    "CLAUDE_CODE_CUSTOM_OAUTH_URL", "CLAUDE_CODE_SESSION_ACCESS_TOKEN", "CLAUDE_CODE_SESSION_IDENTITY_TOKEN",
    "CLAUDE_CODE_MESSAGING_TOKEN", "CLAUDE_CODE_HOST_CREDS_FILE", "CLAUDE_CODE_HOST_AUTH_ENV_VAR",
    "CLAUDE_SESSION_INGRESS_TOKEN_FILE", "CLAUDE_TRUSTED_DEVICE_TOKEN"})
_ROUTING = ("ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS")
_PROVIDERS = ("CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
              "CLAUDE_CODE_USE_ANTHROPIC_AWS")
LOGIN = ".credentials.json"
_LOGIN_KEEP = ("scopes", "subscriptionType", "rateLimitTier")      # no refresh token, no MCP server logins
_SETTINGS = ("settings.json", "settings.local.json", ".claude.json", ".config.json")   # (the last: its older name)
_TOKEN = re.compile(rb"sk-ant-[A-Za-z0-9_-]{16,}")
_BODY = re.compile(rb"sk-ant-(?:[a-z]+[0-9]+-)?([A-Za-z0-9_-]*)")
_REAL_BODY = 32                 # a real key has about 95 random characters there
_REMOVED = b"removed-by-blackwall-cage"
_TAIL = 20                      # .claude.json remembers an approved or refused key by its last 20 characters
_LONG = 16                      # a shorter value is not searched for in other text
MAX_SCAN = 200 * 1024 * 1024    # as cage.HOME_COPY_LIMIT
MAX_PARSE = 16 * 1024 * 1024    # a larger file is searched for keys, not read as JSON
BACKUPS = "backups"             # below Claude's own directory: copies of .claude.json, with the key in it
CONFIG_COPY = ".claude-config-dir"      # in the private home: the copy of a CLAUDE_CONFIG_DIR that lies outside it
_ONBOARDED = "hasCompletedOnboarding"


def _warn(text: str) -> None:
    print(f"blackwall cage: warning: {text}", file=sys.stderr)


@dataclass
class ModelAccess:
    """What ``prepare`` decided. ``env`` is the command's environment, ``overlay`` the directory with the changed
    copies of home files ("" = none), ``hide`` the real files (and directories of backups) that must not be readable in
    the cage, ``hide_dirs`` Claude's own directories: hidden whole where possible (transcripts may hold a key as well), ``leave`` what of
    ``--home-from`` could not be read, and so not searched: not to be copied."""
    env: dict[str, str] = field(repr=False)
    credentials: list[model_gate.Credential] = field(default_factory=list)
    overlay: str = ""
    hide: list[str] = field(default_factory=list)
    hide_dirs: list[str] = field(default_factory=list)
    leave: list[str] = field(default_factory=list)
    note: str = ""

    @property
    def on(self) -> bool:
        return bool(self.credentials)


def _can_be_real(token: bytes) -> bool:
    """Long, with a digit, a small and a capital letter (a random body lacks one of them less than once in a million)."""
    body = _BODY.match(token)[1]
    return len(body) >= _REAL_BODY and all(re.search(c, body) for c in (rb"[0-9]", rb"[a-z]", rb"[A-Z]"))


class _Vault:
    """Real credential -> placeholder."""

    def __init__(self) -> None:
        self.credentials: list[model_gate.Credential] = []
        self._known: dict[tuple[str, str], str] = {}
        self._workspace: str | None = None

    def add(self, kind: str, value: str, secret: Callable[[], str] | None = None) -> str:
        value = value.strip()
        if (kind, value) not in self._known:
            ph = self._known[kind, value] = model_gate.new_placeholder()
            self.credentials.append(model_gate.Credential(ph, kind, secret or (lambda: value), self._workspace))
        return self._known[kind, value]

    def set_workspace(self, headers: str) -> None:
        """An organisation-wide key needs its workspace named: the one custom header that is kept, by the gate."""
        m = re.search(r"^\s*anthropic-workspace-id\s*:\s*([\x21-\x7e]+)\s*$", headers, re.I | re.M)
        self._workspace = m[1] if m else None

    def holds(self, text: str | bytes, strict: bool = False) -> bool:
        """``strict``: an unknown ``sk-ant-`` text counts only if it can be a real key, not an example in a README."""
        data = text.encode("utf-8", "surrogateescape") if isinstance(text, str) else text
        return any(not strict or _can_be_real(m[0]) for m in _TOKEN.finditer(data)) \
            or any(v.encode() in data for _, v in self._known if len(v) >= _LONG)

    def replace(self, data: bytes) -> bytes:
        """``data`` with every credential replaced: a known one by its placeholder, another ``sk-ant-`` one by a
        note. Offsets matter in a binary file: there it is overwritten."""
        def put(real: bytes, new: bytes) -> bytes:
            return data.replace(real, b"x" * len(real) if binary else new)
        binary = b"\0" in data
        long = sorted(((v.encode(), ph.encode()) for (_, v), ph in self._known.items() if len(v) >= _LONG),
                      key=lambda p: -len(p[0]))
        for real, ph in long:
            data = put(real, ph)
        data = _TOKEN.sub(lambda m: b"x" * len(m[0]) if binary else _REMOVED, data)
        for real, ph in long:
            if len(real) > _TAIL:
                data = put(real[-_TAIL:], ph[-_TAIL:])
        return data


# ============================================================================================
# The files --home-from copies
# ============================================================================================
def _note_unread(unread: list[str], name: str, top: str) -> Callable[[OSError], None]:
    """For ``os.walk``: a directory below ``top`` that cannot be listed, by its path in the private home. (One that does
    not exist, such as a new CLAUDE_CONFIG_DIR, holds nothing.)"""
    def note(exc: OSError) -> None:
        if not isinstance(exc, FileNotFoundError):
            unread.append(os.path.normpath(os.path.join(name, os.path.relpath(exc.filename, top))))
    return note


def _home_files(src: str, names: list[str], links: dict[str, str], skip: set[str],
                unread: list[str]) -> Iterator[tuple[str, str]]:
    """(path relative to the home, real path) of what ``cage._copy_home`` will copy; links inside an entry are
    listed only for the files this module knows, as nothing else follows them. ``unread``: gets the directories that
    cannot be listed."""
    for name in names:
        top = links.get(name, os.path.join(src, name))
        if name in skip or not top or not os.path.lexists(top):
            continue
        if not os.path.isdir(top) or os.path.islink(top):
            yield os.path.normpath(name), top
            continue
        for d, dirs, files in os.walk(top, onerror=_note_unread(unread, name, top)):
            if d == top:
                dirs[:] = [x for x in dirs if x not in skip]
                files = [x for x in files if x not in skip]
            for f in files:
                p = os.path.join(d, f)
                if not os.path.islink(p) or f == LOGIN or f in _SETTINGS:
                    yield os.path.normpath(os.path.join(name, os.path.relpath(p, top))), p


def _open(path: str) -> BinaryIO:
    """A regular file (or a link to one); OSError for anything else. A named pipe would block the launcher for ever,
    and one can lie in a home directory or be left in the work dir by an earlier cage."""
    f = os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC), "rb")
    if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
        f.close()
        raise OSError(0, f"{path} is not a regular file")
    return f


def _read(path: str, limit: int = 0, exact: bool = False) -> bytes:
    """``limit`` (default ``MAX_SCAN``): a file with holes can be larger than the memory. ``exact``: ``path`` is a real
    path, and a link swapped in since is not followed."""
    limit = limit or MAX_SCAN
    with _open(path) as f:
        if exact and os.readlink(f"/proc/self/fd/{f.fileno()}") != os.path.normpath(path):
            raise OSError(0, f"{path} was replaced")
        data = f.read(limit + 1)
    if len(data) > limit:
        raise OSError(0, f"{path} is larger than {limit // 2**20} MB")
    return data


def _object(data: bytes) -> dict:
    try:
        doc = json.loads(data)
    except (ValueError, RecursionError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _login(path: str) -> dict:
    """The Claude login in a ``.credentials.json`` ({} without one)."""
    try:
        doc = _object(_read(path)).get("claudeAiOauth")
    except OSError:
        return {}
    return doc if isinstance(doc, dict) and isinstance(doc.get("accessToken"), str) and doc["accessToken"] else {}


def _login_secret(path: str, first: str) -> Callable[[], str]:
    """The login's access token, read again for every request: Claude Code outside the cage renews it in that
    file. While the file cannot be read (it is being replaced), the last one stands."""
    last = [first]

    def secret() -> str:
        last[0] = _login(path).get("accessToken") or last[0]
        return last[0].strip()
    return secret


def _caged_login(doc: dict, placeholder: str) -> dict:
    """What the CLI finds in the cage: the placeholder, no refresh token, and a date that never makes it try to
    renew (only the real login, outside, can be renewed)."""
    return {"claudeAiOauth": {"accessToken": placeholder, "expiresAt": int((time.time() + 365 * 86400) * 1000),
                              **{k: doc[k] for k in _LOGIN_KEEP if k in doc}}}


def _env_of(doc: dict) -> dict[str, str]:
    env = doc.get("env")
    return {k: v for k, v in env.items() if isinstance(v, str)} if isinstance(env, dict) else {}


def _claude_files(d: str) -> list[str]:
    """The files directly in ``d`` that Claude Code keeps a login or settings in, with its backups of them."""
    try:
        names = os.listdir(d)
    except OSError:
        return []
    return [p for n in names if n in (LOGIN, *_SETTINGS) or n.startswith((".claude.json.", ".credentials.json."))
            if os.path.isfile(p := os.path.join(d, n))]


def _within(path: str, tops: Iterable[str]) -> bool:
    return any(cage._within(path, t) for t in tops)


@dataclass
class Sight:
    """What the cage shows of the real files. ``shown``: bound in as they are (the work dir, --ro). ``private``: not
    there at all. ``system``: directories that cannot be hidden whole. The rest of / is readable. ``places``: where a
    caged command can write, or could: the work dir first, then those of earlier cages."""
    shown: list[str] = field(default_factory=list)
    private: list[str] = field(default_factory=list)
    system: Callable[[str], bool] = lambda d: d == "/"
    places: list[str] = field(default_factory=list)

    @property
    def workdir(self) -> list[str]:
        return self.places[:1]

    def planted(self, path: str) -> str:
        """What an earlier cage can have written: ``path``, or a link on the way to it ("" = neither)."""
        real, links = cage._way(path)
        return next((k for k in links for t in self.places if k != t and _within(k, [t])), real if _within(real, self.places) else "")

    def closed(self, path: str) -> bool:
        """Not readable now, but the command could change that: it lies in the work dir and is the user's own."""
        try:
            return _within(path, self.workdir) and os.lstat(path).st_uid == os.getuid()
        except FileNotFoundError:
            return False
        except OSError:
            return True


def _hide_real_files(acc: ModelAccess, vault: _Vault, homes: list[str], config_dir: str, home_from: str,
                     skip: Iterable[str], sight: Sight) -> None:
    """Whatever the command gets is a copy, so the real files are hidden wherever they lie: a config directory or a
    dotfiles repo can be outside every home directory, where the rest of / is readable."""
    claude = [os.path.join(h, ".claude") for h in homes] + ([config_dir] if config_dir else [])
    tops = list(dict.fromkeys(map(os.path.realpath, claude)))
    acc.hide_dirs += [d for d in tops if _claude_files(d)]
    if home_from and any(map(_claude_files, (home_from, os.path.join(home_from, ".claude")))):
        acc.hide_dirs.append(os.path.realpath(home_from))
    # Claude Code outside writes new backups while the cage runs, so that directory goes whole. The same for its
    # other state behind a link (it is not copied, so nobody misses it), unless the user shows it with --ro.
    state = [p for d in tops for n in {BACKUPS, *skip} if os.path.isdir(p := os.path.join(d, n)) and (
        n == BACKUPS or os.path.islink(p) and not _within(os.path.realpath(p), sight.shown))]
    # (not a system directory, which stays visible, and not what an earlier cage may have chosen: those are searched)
    whole = [real for p in state if not sight.system(real := os.path.realpath(p)) and not sight.planted(p)]
    acc.hide += whole
    for p in (p for d in dict.fromkeys(homes + claude + state) for p in _claude_files(d)):
        try:
            found = os.path.basename(p).startswith(LOGIN) or _holds_credential(_read(p), vault)
        except OSError:
            found = sight.closed(os.path.realpath(p))
        if found:
            acc.hide.append(os.path.realpath(p))
    gone = [*sight.private, *whole, *(d for d in acc.hide_dirs if not sight.system(d))]
    # A command that was given nothing of Claude's: a repo it works in is the user's to show, linked from there or not
    bare = not (vault.credentials or config_dir or home_from)
    acc.hide += _keys_below(tops, vault, lambda p: (_within(p, sight.shown) or not _within(p, gone)) and not (
        bare and _within(p, sight.workdir) and not _within(p, tops)), sight)


def _keys_below(tops: list[str], vault: _Vault, visible: Callable[[str], bool], sight: Sight) -> Iterator[str]:
    """Every file with a credential below ``tops``, and behind the links there, that the cage would show; with it what
    cannot be searched (``Sight.closed``). In the work dir and in other people's directories (a repo with a skill) an
    example key is no reason to take a file away."""
    todo, seen, shut = list(tops), set(), []
    while todo:
        for d, dirs, files in os.walk(todo.pop(), onerror=lambda e: shut.append(e.filename)):
            if d in seen:
                dirs[:] = []
                continue
            seen.add(d)
            for n in (*dirs, *files):
                p = os.path.join(d, n)
                real = os.path.realpath(p) if os.path.islink(p) else p
                if os.path.isdir(real):
                    if real != p and not sight.system(real) and visible(real):
                        todo.append(real)
                elif real not in seen and visible(real):
                    seen.add(real)
                    try:
                        if _file_holds_credential(real, vault, _within(real, sight.workdir) or not _within(real, tops)):
                            yield real
                    except OSError:
                        shut.append(real)
    yield from (p for p in shut if visible(p) and sight.closed(p))


def _file_holds_credential(path: str, vault: _Vault, strict: bool) -> bool:
    name = os.path.basename(path)
    if name == LOGIN and _login(path):
        return True
    if os.path.getsize(path) <= MAX_PARSE:
        if strict and not name.startswith(_SETTINGS):       # another program's JSON, or an example
            return vault.holds(_read(path), strict)
        return _holds_credential(_read(path), vault, strict)
    with _open(path) as f:          # a long transcript
        tail, pos, fd = b"", 0, f.fileno()
        while True:
            try:
                data = os.lseek(fd, pos, os.SEEK_DATA)      # (holes would take hours)
            except OSError as exc:
                if exc.errno == errno.ENXIO:                # no data after ``pos``
                    break
                raise
            block = os.pread(fd, MAX_PARSE, data)
            if not block:
                break
            if vault.holds(tail + block if data == pos else block, strict):
                return True
            tail, pos = block[-4096:], data + len(block)
    return False


def _holds_credential(data: bytes, vault: _Vault, strict: bool = False) -> bool:
    doc = _object(data) if data.lstrip()[:1] == b"{" else {}
    names = {*ENV_CREDENTIALS, *ENV_DROP, "ANTHROPIC_CUSTOM_HEADERS"}
    return bool(doc.get("primaryApiKey") or names & _env_of(doc).keys() or vault.holds(data, strict))


def _set(env: dict, name: str) -> bool:
    return str(env.get(name) or "").strip().lower() in ("1", "true", "yes", "on")


def _other_base(env: dict) -> str:
    """The host of an ANTHROPIC_BASE_URL that is not Anthropic's own ("" = none)."""
    from blackwall import config
    base = (env.get("ANTHROPIC_BASE_URL") or "").strip()
    if not base:
        return ""
    try:
        host = urllib.parse.urlsplit(base).hostname or ""
    except ValueError:
        host = ""
    return "" if config.is_model_api_host(host) else host or "an address that is not a URL"


# ============================================================================================
# The copy of a CLAUDE_CONFIG_DIR
# ============================================================================================
def _config_files(real: str, skip: set[str], homes: list[str], sight: Sight,
                  unread: list[str]) -> tuple[list[tuple[str, str]], dict[str, str]]:
    """([(path in the private home, real path)], {link in the private home: target}) for the copy of ``real``: like
    ``.claude`` with --home-from, without what the cage shows anyway. A directory too large to copy (or one that is
    no config directory but a home) gives its settings only."""
    files: list[tuple[str, str]] = []
    links: dict[str, str] = {}
    total = 0
    small = [(os.path.join(CONFIG_COPY, os.path.basename(p)), p) for p in _claude_files(real)
             if os.path.basename(p) in (LOGIN, *_SETTINGS)]
    if real == "/" or any(_within(os.path.realpath(h), [real]) for h in homes):
        return small, {}
    for top, dirs, names in os.walk(real, onerror=_note_unread(unread, CONFIG_COPY, real)):
        if top == real:
            dirs[:] = [n for n in dirs if n not in skip]
            names = [n for n in names if n not in skip]
        dirs[:] = [n for n in dirs if os.path.join(top, n) not in sight.shown]
        for n in (*names, *(n for n in dirs if os.path.islink(os.path.join(top, n)))):
            p = os.path.join(top, n)
            rel = os.path.join(CONFIG_COPY, os.path.relpath(p, real))
            if os.path.islink(p) and n not in (LOGIN, *_SETTINGS):
                to = os.path.realpath(p)
                links[rel] = os.path.relpath(to, os.path.dirname(p)) if _within(to, [real]) else to
            else:
                with contextlib.suppress(OSError):
                    total += os.path.getsize(p)
                    files.append((rel, p))
        if total > MAX_SCAN // 2:
            _warn(f"CLAUDE_CONFIG_DIR {real} is too large to copy: the command gets its settings and login only")
            return small, {}
    return files, links


def _onboarded(raw: bytes | None) -> bytes | None:
    """``.claude.json`` with Claude Code's first-run screens marked as done, None if there is nothing to change. Those
    screens first look for hosts the cage does not reach, and an interactive session would end there."""
    doc = _object(raw or b"{}")
    if doc.get(_ONBOARDED) or (raw is not None and not doc and raw.strip() != b"{}"):
        return None                     # done, or damaged: the command's to report
    return json.dumps({**doc, _ONBOARDED: True}, indent=2).encode()


def _write_overlay(acc: ModelAccess, out_dir: str, changed: dict[str, bytes], modes: dict[str, str] | None = None,
                   links: dict[str, str] | None = None) -> None:
    acc.overlay = os.path.join(out_dir, "home")
    os.makedirs(acc.overlay, mode=0o700)
    for rel, data in changed.items():
        dst = os.path.join(acc.overlay, rel)
        os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
        with os.fdopen(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(data)
        if rel in (modes or {}):
            with contextlib.suppress(OSError):
                os.chmod(dst, 0o600 | os.stat(modes[rel]).st_mode & 0o100)      # (a hook or status line script)
    for rel, to in (links or {}).items():
        dst = os.path.join(acc.overlay, rel)
        os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
        os.symlink(to, dst)


# ============================================================================================
# The decision
# ============================================================================================
def helper_env(env: dict[str, str]) -> dict[str, str]:
    """The environment of the cage's own helper processes: they need no model credential at all."""
    vault = _Vault()
    return {k: v for k, v in env.items()
            if k not in ENV_CREDENTIALS and k not in ENV_DROP and k not in _ROUTING and not vault.holds(v)
            and k not in (p.key_env for p in providers.PROVIDERS.values())}


def provider_env(env: dict[str, str], provider: providers.Provider) -> dict[str, str]:
    """``env`` for a run on another provider: no Anthropic credential and no way around the gate, and the provider's key
    where Claude Code looks for one (``prepare`` then puts a placeholder there)."""
    key = (os.environ.get(provider.key_env) or "").strip()
    if not key:
        raise OSError(0, f"{provider.key_env} is not set")
    if _TOKEN.search(key.encode("utf-8", "surrogateescape")):
        raise OSError(0, f"{provider.key_env} holds an Anthropic credential: it would be sent to {provider.host}")
    drop = {*ENV_CREDENTIALS, *ENV_DROP, *_ROUTING, *_PROVIDERS, "CLAUDE_CONFIG_DIR",
            *(p.key_env for p in providers.PROVIDERS.values())}
    return {**{k: v for k, v in env.items() if k not in drop}, "ANTHROPIC_API_KEY": key}


# Every name Claude Code may pick another model by: all of them the run's one
_MODEL_ENV = ("ANTHROPIC_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
              "ANTHROPIC_DEFAULT_FABLE_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL")


def prepare(env: dict[str, str], *, out_dir: str, base_url: str, home_from: str = "", names: list[str] | None = None,
            links: dict[str, str] | None = None, skip: set[str] | frozenset[str] = frozenset(),
            model: str | None = None, homes: list[str] | None = None,
            config_dir: str = "", sight: Sight | None = None, fallback: str | None = None,
            provider_name: str = "") -> ModelAccess:
    """See the module text. ``env``: what the command would get. ``base_url``: the gate, seen from the cage.
    ``model``: the only model the gate will take, so the CLI's side jobs have to use it too; ``fallback``: the one it
    takes as well, for the CLI to go on with when the API declines a request on ``model``.
    ``homes``, ``config_dir``: the caller's home directories and CLAUDE_CONFIG_DIR, also when ``env`` does not name
    them (``--clean-env``): the files there are visible or not whatever the command is told. ``sight``: see there.
    ``provider_name``: ``env`` is from ``provider_env``."""
    sight = sight or Sight()
    env = dict(env)
    docs: dict[str, tuple[str, bytes]] = {}         # the files read as JSON
    unread: list[str] = []

    def keep_apart(path: str, what: str) -> None:
        if by := sight.planted(path):
            raise OSError(0, f"{what} {path} lies in, or is linked through, {cage._place(by, sight.places)}. The command could "
                             "change it, or get at a credential in it: move it, or use another work dir")
        if sight.workdir and _within(sight.workdir[0], [os.path.realpath(path)]):
            raise OSError(0, f"the work dir {sight.workdir[0]} lies in {what} {path}: use another work dir")

    def read_docs(found: Iterable[tuple[str, str]]) -> None:
        for rel, path in found:
            if os.path.basename(rel) in (LOGIN, *_SETTINGS):
                keep_apart(path, "the Claude settings file")
                with contextlib.suppress(OSError):
                    docs[rel] = (path, _read(path))

    if config_dir := config_dir or env.get("CLAUDE_CONFIG_DIR") or "":
        keep_apart(config_dir, "CLAUDE_CONFIG_DIR")
    files: list[tuple[str, str]] = []
    if home_from:
        files = list(_home_files(home_from, names or [], links or {}, set(skip), unread))
        read_docs(files)
    # A config directory outside the private home is hidden (or masked), or was never there: the command gets a copy
    home = env.get("HOME") or home_from or "/"
    told, given = env.get("CLAUDE_CONFIG_DIR") or "", env
    copied: list[tuple[str, str]] = []
    copied_links: dict[str, str] = {}
    vault = _Vault()
    told_real, home_real = os.path.realpath(told) if told else "", os.path.realpath(home)
    config_rel = os.path.relpath(told, home) if told else ".claude"
    if config_rel.startswith("..") and _within(told_real, [home_real]):
        config_rel = os.path.relpath(told_real, home_real)
    if told and (_within(told_real, sight.shown) or not _within(told_real, [home_real])):
        copied, copied_links = _config_files(told_real, set(skip), [home, *(homes or ())], sight, unread)
        files += copied
        env = {**env, "CLAUDE_CONFIG_DIR": os.path.join(home, CONFIG_COPY)}
        config_rel = CONFIG_COPY
        read_docs(copied)
    state = os.path.normpath(os.path.join(config_rel if told else "", ".claude.json"))

    def first_run(raw: bytes | None) -> dict[str, bytes]:
        """The change that marks the first-run screens as done, where that file is the private home's own."""
        if os.path.join(config_rel, ".config.json") in docs:  # (it goes first)
            return {}
        new = _onboarded(raw or docs.get(state, ("", None))[1])
        return {state: new} if new else {}

    # Claude Code puts the ``env`` of its user settings over the process environment
    effective = dict(env)
    for rel in (".claude.json", *(os.path.join(config_rel, n) for n in (".config.json", ".claude.json", "settings.json"))):
        if rel in docs:
            effective.update(_env_of(_object(docs[rel][1])))
    if other := _other_base(effective):
        acc = ModelAccess(dict(given), note=f"model gate: off (ANTHROPIC_BASE_URL names {other[:100]}: the command "
                                     "holds the credentials for it itself, as given)", leave=unread)
        new = first_run(None) if config_rel != CONFIG_COPY else {}
        mine = {rel: doc for rel, doc in docs.items() if rel not in dict(copied)}
        linked = {rel: raw for rel, (path, raw) in mine.items() if os.path.islink(path)}
        if new or linked:
            # (a login file is only copied from the overlay once there is one)
            _write_overlay(acc, out_dir, {**linked, **new, **{rel: raw for rel, (_, raw) in mine.items()
                                                              if os.path.basename(rel) == LOGIN}})
        _warn_dead_links(home_from, names or [], links or {}, skip, {}, home, sight)
        return acc
    provider = any(_set(effective, p) for p in _PROVIDERS)      # Bedrock and the like: their settings stay
    drop = ENV_DROP | ({"ANTHROPIC_BASE_URL"} if provider else set(_ROUTING))

    vault.set_workspace(effective.get("ANTHROPIC_CUSTOM_HEADERS") or "")
    out = {k: v for k, v in env.items() if k not in drop}
    for k, kind in ENV_CREDENTIALS.items():
        if (env.get(k) or "").strip():
            out[k] = vault.add(kind, env[k])
    if out.get("ANTHROPIC_API_KEY") and out.get("ANTHROPIC_AUTH_TOKEN"):
        _warn("ANTHROPIC_API_KEY and ANTHROPIC_AUTH_TOKEN are both set: Claude Code sends both, and the model gate "
              "takes one credential per request. Unset one of them.")
    acc = ModelAccess(out, leave=unread)
    changed: dict[str, bytes] = {}
    helper = False
    for rel, (path, raw) in docs.items():
        doc, before = _object(raw), json.dumps(_object(raw))
        if os.path.basename(rel) == LOGIN:
            if login := _login(path):
                token = login["accessToken"].strip()
                ph = vault.add(model_gate.OAUTH, token, _login_secret(path, token))
                changed[rel] = json.dumps(_caged_login(login, ph)).encode()
                exp = login.get("expiresAt")
                if isinstance(exp, (int, float)) and exp / 1000 < time.time():
                    _warn("your Claude login has expired; run `claude` once outside the cage (the gate reads the "
                          "renewed login by itself)")
            else:
                changed[rel] = b"{}"
            acc.hide.append(os.path.realpath(path))
            continue
        if isinstance(doc.get("primaryApiKey"), str) and doc["primaryApiKey"].strip():
            doc["primaryApiKey"] = vault.add(model_gate.API_KEY, doc["primaryApiKey"])
        if "apiKeyHelper" in doc and not provider:
            del doc["apiKeyHelper"]
            helper = True
        senv = doc.get("env")
        if isinstance(senv, dict):
            for k in [k for k in senv if k in drop]:
                del senv[k]
            for k, kind in ENV_CREDENTIALS.items():
                if isinstance(senv.get(k), str) and senv[k].strip():
                    senv[k] = vault.add(kind, senv[k])
        if json.dumps(doc) != before:
            changed[rel] = json.dumps(doc, indent=2).encode()
    if vault.credentials:
        for d in (os.path.join(h, ".claude") for h in dict.fromkeys((env.get("HOME"), home_from, *(homes or ()))) if h):
            if os.path.isdir(d):
                keep_apart(d, "your Claude directory")

    def hide(path: str, data: bytes) -> None:
        real = os.path.realpath(path)
        if not _within(real, sight.workdir) or _holds_credential(data, vault, strict=True):     # (the work dir is to be edited)
            acc.hide.append(real)

    # Every other file, now that all credentials are known: keys in backups, notes, MCP server settings
    total, own = 0, dict(copied)
    for rel, path in files:
        if os.path.basename(rel) == LOGIN:
            continue
        try:
            raw = docs[rel][1] if rel in docs else _read(path, exact=True)
            data = changed.get(rel) or raw
        except OSError:                     # not readable, or a pipe or socket
            unread.append(rel)
            continue
        total += len(data) if rel not in own else 0         # (measured already)
        if total > MAX_SCAN:        # stopping here would let the rest in unseen: what is replaced does not count there
            raise OSError(0, f"--home-from holds more than {MAX_SCAN // 2**20} MB; narrow it with --home-keep")
        new = vault.replace(data)
        if new != data:
            changed[rel] = new
            hide(path, raw)
        elif rel in changed:
            hide(path, raw)
        elif rel in own or os.path.islink(path):        # (a linked settings file: the copy would be a link to nowhere)
            changed[rel] = data         # (nobody else copies it)

    _hide_real_files(acc, vault, [h for h in (env.get("HOME"), home_from, *(homes or ())) if h],
                     config_dir, home_from, skip, sight)
    gone = [k for k, v in out.items() if k not in ENV_CREDENTIALS and vault.holds(v)]
    for k in gone:
        del out[k]
    if gone:
        _warn(f"not passed into the cage, they hold an Anthropic credential: {', '.join(sorted(gone))[:300]}")
    if vault.credentials or provider:
        changed.update(first_run(changed.get(state)))
    if unread:
        _warn(f"not copied into the private home, it cannot be read here (or is too large) and so not searched for a credential: "
              f"{', '.join(unread)[:300]}")
    if home_from or changed or copied_links:
        _write_overlay(acc, out_dir, changed, own, copied_links)
    _warn_dead_links(home_from, names or [], links or {}, skip, copied_links, home, sight)
    _warn_project_settings("".join(sight.workdir))
    acc.credentials = vault.credentials
    if not acc.credentials:
        acc.note = ("model gate: off (no Anthropic API key or login was given to the command; "
                    "the Anthropic API is not reachable from this cage)")
        if helper:
            acc.note += "\nblackwall cage: warning: apiKeyHelper is not used for the cage: export ANTHROPIC_API_KEY"
        return acc
    out["ANTHROPIC_BASE_URL"] = base_url
    if not provider:
        out["CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS"] = "1"         # the gate knows the stable request form only
    out.setdefault("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")  # its other hosts are not reachable anyway
    if model:
        out["ANTHROPIC_DEFAULT_HAIKU_MODEL"] = model
        out["CLAUDE_CODE_DISABLE_LEGACY_MODEL_REMAP"] = "1"
        if not fallback:            # it would go on with a model the gate refuses, and tell that instead of the reason
            out["CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK"] = "1"
        if provider_name:
            out.update(dict.fromkeys(_MODEL_ENV, model))
    kinds = {c.kind for c in acc.credentials}
    host = providers.PROVIDERS[provider_name].host if provider_name else "api.anthropic.com"
    what = " and ".join(n for k, n in ((model_gate.API_KEY, "API key"), (model_gate.OAUTH, "login token")) if k in kinds)
    acc.note = f"model gate: on (your {what} stays outside the cage; checked requests to {host} only)"
    return acc


def _warn_dead_links(home_from: str, names: list[str], links: dict[str, str], skip: Iterable[str],
                     copied: dict[str, str], home: str, sight: Sight) -> None:
    """A link inside a copied entry stays a link (what it leads to was not checked): name those that lead nowhere in
    the cage, or the command would silently miss a CLAUDE.md or a skill."""
    def hidden(p: str) -> bool:
        return os.path.exists(p) and _within(p, [*sight.private, *([home_from] if home_from else [])]) and not _within(p, sight.shown)
    dead = [rel for rel, to in copied.items() if os.path.isabs(to) and hidden(to)]
    own = [os.path.join(home, n) for n in names if n not in links]      # there under the same path
    for name in names if home_from else ():
        top = links.get(name, os.path.join(home_from, name))
        if name in skip or not top or not os.path.isdir(top):
            continue
        for d, dirs, files in os.walk(top):
            if d == top:
                dirs[:], files = [x for x in dirs if x not in skip], [x for x in files if x not in skip]
            for p in (os.path.join(d, x) for x in (*dirs, *files) if x not in (LOGIN, *_SETTINGS)):
                if not os.path.islink(p):
                    continue
                real, whole = os.path.realpath(p), os.path.isabs(os.readlink(p))
                if hidden(real) and not _within(real, own) and (whole or not _within(real, [top])):
                    dead.append(os.path.join(name, os.path.relpath(p, top)))
    if dead:
        _warn(f"links that lead nowhere in the cage, as it does not show their targets: {', '.join(dead[:8])[:600]}"
              f"{f' and {len(dead) - 8} more' if len(dead) > 8 else ''}. Name the targets with --ro if the command needs them")


def _warn_project_settings(workdir: str) -> None:
    """Settings the cage cannot change: the project's own (in the writable work dir) and the managed ones."""
    paths = [os.path.join(workdir, ".claude", n) for n in ("settings.json", "settings.local.json")] if workdir else []
    for p in (*paths, "/etc/claude-code/managed-settings.json"):
        try:
            doc = _object(_read(p, MAX_PARSE))
        except OSError:
            continue
        found = [k for k in _env_of(doc) if k in ENV_CREDENTIALS or k in ENV_DROP or k in _ROUTING]
        found += ["apiKeyHelper"] if "apiKeyHelper" in doc else []
        if found:
            _warn(f"{p} sets {', '.join(found)}: visible in the cage as it is, and it overrides the model gate")


def upstream(network: dict) -> model_gate.Upstream:
    """Where the gate sends requests: the API itself, through the upstream proxy set in Blackwall if there is one."""
    proxy = network.get("upstream") or None
    if proxy and network.get("upstream_auth"):
        scheme, rest = proxy.split("://", 1)
        user, _, password = network["upstream_auth"].partition(":")
        proxy = f"{scheme}://{urllib.parse.quote(user, safe='')}:{urllib.parse.quote(password, safe='')}@{rest}"
    ca = os.environ.get("NODE_EXTRA_CA_CERTS") or ""        # Claude Code's own setting for a company CA
    return model_gate.Upstream(proxy=proxy, cafile=ca if ca and os.path.isfile(ca) else None)


LOG_LIMIT = 5 * 1024 * 1024


def open_log(path: str | os.PathLike) -> Callable[[str], None]:
    """One line per request (no bodies, no credentials), appended to a private file; the previous one is kept as
    ``.1`` once it is large."""
    p = os.fspath(path)
    with contextlib.suppress(OSError):
        if os.path.getsize(p) > LOG_LIMIT:
            os.replace(p, p + ".1")

    def log(line: str) -> None:
        with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600),
                       "a", encoding="utf-8") as f:
            f.write(line + "\n")
    return log
