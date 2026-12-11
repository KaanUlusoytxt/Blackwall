"""Program scope import (HackerOne CSV / JSON / plain list) and scope exclusions."""
from __future__ import annotations

import json

import pytest

from blackwall import config, h1scope

CSV = """identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,availability_requirement,confidentiality_requirement,integrity_requirement,max_severity,system_tags,created_at,updated_at
*.shop.test,WILDCARD,"Use the X-Bug-Bounty header.
Max 5 req/s.",true,true,,,,critical,,2025-01-01,2025-01-01
https://api.shop.test/v2,URL,,true,true,,,,critical,,,
admin.shop.test,URL,Staff only,false,false,,,,none,,,
blog.shop.test,URL,,false,false,,,,none,,,
com.shop.android,GOOGLE_PLAY_APP_ID,,true,true,,,,high,,,
shop.*,WILDCARD,,true,true,,,,high,,,
10.20.0.0/16,CIDR,,true,true,,,,high,,,
"""


@pytest.fixture
def scope_restore():
    before = dict(config.load())
    yield
    config.save(before)


def test_to_pattern():
    cases = {
        "https://API.shop.test:8443/v1?x=1#y": "api.shop.test",
        "*.shop.test": "*.shop.test",
        "https://*.shop.test/": "*.shop.test",
        "*shop.test": "*.shop.test",
        "user@mail.shop.test": "mail.shop.test",
        "10.0.0.0/8": "10.0.0.0/8",
        "192.168.1.5": "192.168.1.5",
        "192.168.1.5/32": "192.168.1.5",
        "[::1]:8080": "::1",
    }
    for raw, want in cases.items():
        assert h1scope.to_pattern(raw) == (want, ""), raw
    for bad in ("shop.*", "*.shop.*.test", "localhost", "Mobile app", ""):
        pat, why = h1scope.to_pattern(bad)
        assert pat is None and why, bad


def test_hackerone_csv():
    r = h1scope.parse(CSV)
    assert r["format"] == "hackerone-csv"
    assert r["allowed"] == ["*.shop.test", "api.shop.test", "10.20.0.0/16"]
    assert r["excluded"] == ["admin.shop.test", "blog.shop.test"]
    assert {s["identifier"] for s in r["skipped"]} == {"com.shop.android", "shop.*"}
    assert r["instructions"][0]["identifier"] == "*.shop.test" and "X-Bug-Bounty" in r["instructions"][0]["instruction"]


def test_hackerone_json_and_text():
    doc = {"data": [
        {"type": "structured-scope", "attributes": {"asset_identifier": "app.shop.test", "asset_type": "URL",
                                                    "eligible_for_submission": True}},
        {"type": "structured-scope", "attributes": {"asset_identifier": "old.shop.test", "asset_type": "URL",
                                                    "eligible_for_submission": False}},
        {"type": "structured-scope", "attributes": {"asset_identifier": "github.com/shop/app", "asset_type": "SOURCE_CODE",
                                                    "eligible_for_submission": True}},
    ]}
    r = h1scope.parse(json.dumps(doc))
    assert (r["format"], r["allowed"], r["excluded"]) == ("hackerone-json", ["app.shop.test"], ["old.shop.test"])
    assert r["skipped"][0]["reason"] == "not a web asset"
    r = h1scope.parse("# program X\n*.shop.test, api.other.test\n- admin.shop.test\n!https://legacy.shop.test/\n")
    assert r["format"] == "text"
    assert r["allowed"] == ["*.shop.test", "api.other.test"]
    assert r["excluded"] == ["admin.shop.test", "legacy.shop.test"]


def test_exclusions_win_and_cidr():
    cfg = {"scope_enabled": True, "allowed_hosts": ["*.shop.test", "10.20.0.0/16"],
           "excluded_hosts": ["admin.shop.test", "10.20.5.0/24"]}
    assert config.host_in_scope("www.shop.test", cfg)
    assert config.host_in_scope("shop.test", cfg)
    assert not config.host_in_scope("admin.shop.test", cfg)
    assert config.host_in_scope("10.20.1.1", cfg)
    assert not config.host_in_scope("10.20.5.9", cfg)
    assert not config.host_in_scope("10.21.0.1", cfg)
    assert not config.host_in_scope("evil.test", cfg)
    # exclusions alone never turn the scope on
    assert config.host_in_scope("x.test", {"scope_enabled": True, "allowed_hosts": [], "excluded_hosts": ["x.test"]})


def test_merge():
    cfg = {"scope_enabled": False, "allowed_hosts": ["old.test", "admin.shop.test"], "excluded_hosts": []}
    parsed = h1scope.parse(CSV)
    m = h1scope.merge(cfg, parsed)
    assert m["scope_enabled"] and m["allowed_hosts"][0] == "old.test"
    assert "admin.shop.test" not in m["allowed_hosts"] and "admin.shop.test" in m["excluded_hosts"]
    m = h1scope.merge(cfg, parsed, replace=True)
    assert "old.test" not in m["allowed_hosts"]


def test_api_preview_apply_and_enforce(api, scope_restore):
    config.save(dict(config.load(), scope_enabled=False, allowed_hosts=[], excluded_hosts=[]))
    res = api.post("/api/scope/import", json={"text": CSV})
    assert res.status_code == 200 and "config" not in res.json()
    assert config.load()["allowed_hosts"] == []                 # preview saves nothing
    res = api.post("/api/scope/import", json={"text": CSV, "apply": True})
    cfg = res.json()["config"]
    assert cfg["scope_enabled"] and cfg["excluded_hosts"] == ["admin.shop.test", "blog.shop.test"]
    with pytest.raises(config.OutOfScope):
        config.enforce_scope("admin.shop.test")
    config.enforce_scope("www.shop.test")
    # the scope tab round-trips the exclusions
    saved = api.post("/api/scope", json={"excluded_hosts": "admin.shop.test"}).json()
    assert saved["excluded_hosts"] == ["admin.shop.test"]
    assert api.post("/api/scope/import", json={"text": "  "}).status_code == 400
    assert api.post("/api/scope/import", json={"text": "identifier,asset_type\ncom.app,GOOGLE_PLAY_APP_ID\n", "apply": True}).status_code == 400
    assert api.post("/api/scope/import", json={"text": "{not json"}).status_code == 400


def test_mid_wildcard_exclusions_are_kept_and_enforced():
    # Corporate Tools style scope: *.domain allowed, *test* / *api-v3* families out,
    # one test host listed by name as an exception. Before, the patterns were skipped
    # and *.corporatetools.com let every test/staging host through.
    from blackwall import config
    csv_text = (
        "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission\n"
        "*.corporatetools.com,WILDCARD,,true,true\n"
        "tokenizertest.corporatetools.com,URL,,true,true\n"
        "*test*.corporatetools.com,WILDCARD,,false,false\n"
        "*api-v3*.onlineaccount.*,WILDCARD,,false,false\n"
        "*.at.corporatetools.com,WILDCARD,,false,false\n"
        "*.onlineaccount.net,WILDCARD,,true,true\n"
    )
    parsed = h1scope.parse(csv_text)
    assert "*test*.corporatetools.com" in parsed["excluded"]
    assert "*api-v3*.onlineaccount.*" in parsed["excluded"]
    assert not [s for s in parsed["skipped"] if "test" in s["identifier"]]
    cfg = h1scope.merge({"scope_enabled": False}, parsed, replace=True)
    ok = lambda h: config.host_in_scope(h, cfg)  # noqa: E731
    assert ok("www.corporatetools.com") and ok("id.corporatetools.com")
    assert not ok("test3.corporatetools.com") and not ok("app-test.corporatetools.com")
    assert not ok("a.test.b.corporatetools.com")
    assert ok("tokenizertest.corporatetools.com")        # listed by name: exception
    assert not ok("x.at.corporatetools.com")
    assert not ok("my-api-v3.onlineaccount.net") and ok("www.onlineaccount.net")
    assert config.host_in_strict_scope("staging-test.corporatetools.com", cfg) is False
