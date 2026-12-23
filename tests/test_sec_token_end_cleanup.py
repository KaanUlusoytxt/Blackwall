"""When a minted agent token ends (revoked / expired) every job it started is stopped. One job whose cancel
raises used to abort the loop silently: the token's other jobs kept sending requests after the human revoked it
(``security._ended`` swallowed the error, ``agentpolicy.cancel_jobs`` stopped at the first failure)."""
from __future__ import annotations

import logging

from blackwall import agentpolicy, security
from blackwall.web import app as appmod  # noqa: F401  (registers the real on_token_end cleanup)


def test_one_failing_cancel_does_not_leave_the_other_jobs_running(monkeypatch, caplog):
    jobs = {"j1": "running", "j2": "running", "j3": "running"}

    def cancel(kind, jid):
        if jid == "j1":
            raise RuntimeError("boom")
        jobs[jid] = "cancelled"

    monkeypatch.setattr(agentpolicy.runs, "_job_state", lambda kind, jid: jobs.get(jid))
    monkeypatch.setattr(agentpolicy.runs, "_job_cancel", cancel)
    t = security.mint_agent_token("cleanup-test")
    run = agentpolicy.get_run(t["id"], "cleanup-test")
    run.owned.update({"j1": "intruder", "j2": "target", "j3": "tool"})
    with caplog.at_level(logging.ERROR):
        assert security.revoke_minted(t["id"]) is True
    assert jobs == {"j1": "running", "j2": "cancelled", "j3": "cancelled"}
    assert t["id"] not in agentpolicy._runs                       # the run is dropped as before
    assert any("j1" in r.getMessage() and "could not be cancelled" in r.getMessage() for r in caplog.records)


def test_a_failing_cleanup_callback_is_logged_not_swallowed(monkeypatch, caplog):
    def broken(tid):
        raise RuntimeError("cleanup broke")
    monkeypatch.setattr(security, "_token_ended", [broken])
    t = security.mint_agent_token("cleanup-test-2")
    with caplog.at_level(logging.ERROR):
        assert security.revoke_minted(t["id"]) is True            # the revoke itself still succeeds
    assert any("cleanup broke" in r.getMessage() and t["id"] in r.getMessage() for r in caplog.records)
