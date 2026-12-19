"""POST /api/agent/policy with a budget / approval that is not an object is a 400, not a 500."""
import pytest


@pytest.mark.parametrize("body", [{"budget": "x"}, {"budget": [1, 2]}, {"approval": "deny"}, {"approval": 5}])
def test_policy_parts_must_be_objects(agent_api, body):
    before = agent_api.human.get("/api/agent/policy").json()
    r = agent_api.human.post("/api/agent/policy", json=body)
    assert r.status_code == 400, r.text
    assert "must be an object" in r.json()["detail"]
    assert agent_api.human.get("/api/agent/policy").json() == before


def test_policy_object_still_saves(agent_api):
    r = agent_api.human.post("/api/agent/policy", json={"budget": {"max_requests": 123}, "approval": None})
    assert r.status_code == 200 and r.json()["budget"]["max_requests"] == 123
