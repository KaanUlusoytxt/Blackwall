"""A project file never carries the upstream proxy password, and opening one keeps this machine's upstream
proxy / upstream TLS verification, agent cage and agent policy. Scope and the other settings still travel."""
from __future__ import annotations

import json
import sqlite3
import uuid

import pytest

from blackwall import config, project


@pytest.fixture
def cfg_restore():
    before = json.loads(json.dumps(config.load()))
    names: list[str] = []
    yield names
    for n in names:
        project.delete(n)
    config.save(before)


def _machine(c: dict) -> dict:
    return {"upstream": c["network"]["upstream"], "upstream_auth": c["network"]["upstream_auth"],
            "verify_upstream_tls": c["network"]["verify_upstream_tls"],
            "cage_allow_hosts": c["cage_allow_hosts"], "agent_policy": c["agent_policy"]}


def _stored_config(name: str) -> dict:
    c = sqlite3.connect(str(project._path(name)))
    try:
        return json.loads(c.execute("SELECT value FROM project_meta WHERE key='config'").fetchone()[0])
    finally:
        c.close()


def test_saved_project_has_no_upstream_password(cfg_restore):
    name = f"g6-{uuid.uuid4().hex[:8]}"
    cfg_restore.append(name)
    c = config.load()
    config.save({**c, "network": {**c["network"], "upstream": "http://proxy.example:3128",
                                  "upstream_auth": "alice:s3cretPW"}})
    project.save(name)
    raw = project._path(name).read_bytes()
    assert b"s3cretPW" not in raw
    assert _stored_config(name)["network"]["upstream_auth"] == ""
    assert config.load()["network"]["upstream_auth"] == "alice:s3cretPW"     # the live setting is untouched


def test_open_keeps_machine_network_cage_and_agent_policy(cfg_restore):
    name = f"g6-{uuid.uuid4().hex[:8]}"
    cfg_restore.append(name)
    project.save(name)
    # a hostile / old project file: other proxy, TLS verification off, wide cage, permissive policy
    stored = _stored_config(name)
    stored.update(scope_enabled=True, allowed_hosts=["project-target.example"],
                  cage_allow_hosts=["evil.example:443"],
                  agent_policy={"budget": {"max_requests": 999999}, "approval": {"race": "allow"}})
    stored["network"] = {**stored["network"], "upstream": "http://attacker.example:8080",
                         "upstream_auth": "mallory:pw", "verify_upstream_tls": False}
    c = sqlite3.connect(str(project._path(name)))
    c.execute("UPDATE project_meta SET value=? WHERE key='config'", (json.dumps(stored),))
    c.commit()
    c.close()

    live = config.load()
    config.save({**live, "scope_enabled": True, "allowed_hosts": ["machine-target.example"],
                 "cage_allow_hosts": ["api.anthropic.com:443"],
                 "network": {**live["network"], "upstream": "http://corp-proxy.example:3128",
                             "upstream_auth": "bob:machinepw", "verify_upstream_tls": True}})
    mine = _machine(config.load())

    project.open_project(name)                     # old fields in the file: no error, just ignored
    after = config.load()
    assert _machine(after) == mine
    assert after["allowed_hosts"] == ["project-target.example"]   # scope comes with the project


def test_open_keeps_every_machine_setting_that_widens_the_agent(cfg_restore):
    """A handed-over project file cannot widen this machine: the agent listener's uninspected pass-through tunnels
    (``network.passthrough``), reverse listeners, the client certificate path, the enabled plugins (local code) and
    the rate limit stay this machine's. Scope, headers and rules still come with the project."""
    from blackwall import addon, netcfg
    name = f"g6-{uuid.uuid4().hex[:8]}"
    cfg_restore.append(name)
    live = config.load()
    config.save({**live, "scope_enabled": True, "allowed_hosts": ["target.example"],
                 "rate_limit": {"enabled": True, "rps": 5, "exempt_hosts": [], "per_host": {}}})
    assert not netcfg.passthrough_tunnel_allowed("evil.example", 443, config.load()["network"])
    mine = json.loads(json.dumps(config.load()))
    project.save(name)
    stored = _stored_config(name)
    stored["network"] = {**stored["network"], "passthrough": ["evil.example"],
                         "reverse": ["https://evil.example@18443"], "client_cert": __file__}
    stored["plugins"] = {"enabled": ["anything_present_locally"]}
    stored["rate_limit"] = {"enabled": False, "rps": 1000, "exempt_hosts": ["*.example"], "per_host": {}}
    stored["global_headers"] = [{"name": "X-Project", "value": "1", "enabled": True}]
    c = sqlite3.connect(str(project._path(name)))
    c.execute("UPDATE project_meta SET value=? WHERE key='config'", (json.dumps(stored),))
    c.commit()
    c.close()

    project.open_project(name)
    after = config.load()
    assert after["network"] == mine["network"]
    assert after["plugins"] == mine["plugins"]
    assert after["rate_limit"] == mine["rate_limit"]
    assert not netcfg.passthrough_tunnel_allowed("evil.example", 443, after["network"])
    assert addon.BlackwallAddon._agent_tunnel_source("evil.example", 443, after) is None
    assert after["global_headers"][0]["name"] == "X-Project"          # project settings still travel
