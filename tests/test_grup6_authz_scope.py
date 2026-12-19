"""run_authz with the AGENT token: an out-of-scope History flow answers exactly like a flow id that does not
exist (no host name, no "out of scope" distinction), via ``flow_ids`` and ``low_from_flow_id``. A human
caller keeps the explicit 403."""
from __future__ import annotations

from test_agent_containment import _history_flow, lab  # noqa: F401
from test_agent_policy_review import flow_cleanup  # noqa: F401

_MISSING = 987_654_321


def _authz(api, **body):
    return api.post("/api/authz", json={"low_headers": "Cookie: s=low", "unauth": True, **body})


def _same(a, b):
    assert (a.status_code, a.json()) == (b.status_code, b.json()), (a.text, b.text)


def test_agent_flow_ids_out_of_scope_looks_absent(lab, flow_cleanup):
    fid = _history_flow("127.0.0.2", lab.out.port)
    out, missing = _authz(lab.api, flow_ids=[fid]), _authz(lab.api, flow_ids=[_MISSING])
    _same(out, missing)
    assert "127.0.0.2" not in out.text
    assert lab.out.hits == 0


def test_agent_flow_ids_mixed_counts_only_in_scope(lab, flow_cleanup):
    inn = _history_flow("127.0.0.1", lab.inn.port)
    out = _history_flow("127.0.0.2", lab.out.port)
    a, b = _authz(lab.api, flow_ids=[inn, out]), _authz(lab.api, flow_ids=[inn, _MISSING])
    assert a.status_code == b.status_code == 200, (a.text, b.text)
    strip = lambda d: {k: v for k, v in d.items() if k != "job_id"}  # noqa: E731
    assert strip(a.json()) == strip(b.json())
    assert lab.out.hits == 0


def test_agent_low_from_flow_id_out_of_scope_looks_absent(lab, flow_cleanup):
    inn = _history_flow("127.0.0.1", lab.inn.port)
    fid = _history_flow("127.0.0.2", lab.out.port)
    out = _authz(lab.api, flow_ids=[inn], low_from_flow_id=fid)
    missing = _authz(lab.api, flow_ids=[inn], low_from_flow_id=_MISSING)
    _same(out, missing)
    assert "127.0.0.2" not in out.text
    assert lab.out.hits == 0


def test_agent_priv_from_flow_id_out_of_scope_looks_absent(lab, flow_cleanup):
    inn = _history_flow("127.0.0.1", lab.inn.port)
    fid = _history_flow("127.0.0.2", lab.out.port)
    out = _authz(lab.api, flow_ids=[inn], priv_from_flow_id=fid)
    missing = _authz(lab.api, flow_ids=[inn], priv_from_flow_id=_MISSING)
    _same(out, missing)
    assert "127.0.0.2" not in out.text
    assert lab.out.hits == 0


def test_human_out_of_scope_keeps_explicit_403(lab, flow_cleanup):
    fid = _history_flow("127.0.0.2", lab.out.port)
    inn = _history_flow("127.0.0.1", lab.inn.port)
    r = _authz(lab.api.human, flow_ids=[fid])
    assert r.status_code == 403 and "127.0.0.2" in r.text
    r = _authz(lab.api.human, flow_ids=[inn], low_from_flow_id=fid)
    assert r.status_code == 403 and "127.0.0.2" in r.text
    assert lab.out.hits == 0
