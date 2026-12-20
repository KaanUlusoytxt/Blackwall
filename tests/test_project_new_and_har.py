"""New project without its settings keeps this machine's settings."""
from __future__ import annotations

import json

from blackwall import config, db, project


def test_new_project_without_settings_keeps_the_machine_keys(api):
    """arayuz-2: "keep settings" off resets the project's settings (scope ...), never this machine's: the agent
    policy, rate limit, upstream proxy, cage and plugins stay as they are live (as when a project is opened)."""
    before = dict(config.load())
    try:
        cfg = json.loads(json.dumps(before))
        cfg["agent_policy"]["approval"].update(unsafe_methods="deny", foreign_host="deny")
        cfg["agent_policy"]["budget"]["max_requests"] = 50
        cfg["rate_limit"]["rps"] = 2.0
        cfg["network"]["upstream"] = "http://127.0.0.1:3128"
        cfg.update(scope_enabled=True, allowed_hosts=["shop.test"])
        config.save(cfg)
        live = config.load()
        assert api.post("/api/project/new", json={"keep_config": False}).status_code == 200
        after = config.load()
        for k in project.MACHINE_KEYS:
            assert after[k] == live[k], k
        assert after["agent_policy"]["approval"]["unsafe_methods"] == "deny"
        assert after["rate_limit"]["rps"] == 2.0 and after["network"]["upstream"] == "http://127.0.0.1:3128"
        assert after["allowed_hosts"] == [] and not after["scope_enabled"]        # the project's settings: reset
    finally:
        config.save(before)
