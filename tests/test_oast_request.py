"""check_oast(interaction=...): an agent reads the request that came in, without passwords, notes or a proof's fresh label."""
from __future__ import annotations

import asyncio

import pytest

from blackwall import agentpolicy, collaborator, mcp_server, oast
from test_agent_containment import Srv, lab  # noqa: F401
from test_field_gaps import engine  # noqa: F401
from test_proof import fake_oast  # noqa: F401

HOOK = ("POST /hook?password=QUERYPW&a=1 HTTP/1.1\r\nHost: x.oast.example\r\nReferer: https://a.example/?pwd=REFPW\r\n"
        "Content-Type: application/json\r\nX-Signature: abc\r\n\r\n"
        '{"verification_token":"tok-1","password":"BODYPW"}')
SECRETS = ("QUERYPW", "REFPW", "BODYPW")


def _hit(index: int = 0, raw: str = HOOK, **extra) -> dict:
    return {"index": index, "protocol": "http", "q_type": "", "remote_address": "203.0.113.9", "timestamp": "t", "full_id": "x",
            "unique_id": "x", "received_at": 1.0, "token": "n1", "matched": True, "plain": True, "note": "HUMANNOTE", "raw_request": raw, "raw_response": "RESP", **extra}


def test_an_agent_reads_the_request_without_passwords_and_note(lab, fake_oast):
    fake_oast["interactions"] = [_hit()]
    r = lab.api.get("/api/oast/interaction/0")
    assert r.status_code == 200, r.text
    assert "tok-1" in r.text and "X-Signature: abc" in r.json()["raw_request"] and "HUMANNOTE" not in r.text
    assert not [s for s in SECRETS if s in r.text] and r.json()["masked_fields"] == ["password", "pwd"]
    human = lab.api.human.get("/api/oast/interaction/0").json()
    assert human["raw_request"] == HOOK and human["note"] == "HUMANNOTE"          # the user's record stays as it came
    assert "raw_request" not in lab.api.get("/api/oast/status").text              # the list stays short
    assert lab.api.get("/api/oast/interaction/7").status_code == 404


def test_no_request_is_shown_while_a_proof_is_verified(lab, fake_oast):
    fake_oast["interactions"] = [_hit(0), _hit(1, full_id="freshlabel")]
    fake_oast["hidden"] = {"freshlabel"}
    assert lab.api.get("/api/oast/interaction/0").status_code == 409      # its body may repeat the fresh label, encoded
    assert lab.api.get("/api/oast/interaction/1").status_code == 404
    assert lab.api.human.get("/api/oast/interaction/1").status_code == 200
    fake_oast["hidden"] = set()
    assert lab.api.get("/api/oast/interaction/1").status_code == 200


def test_only_a_payload_without_a_note_shows_what_came_in(lab, fake_oast):
    from blackwall.web import oast_routes
    client, plain = fake_oast["fake"], fake_oast["urls"][0]
    noted = oast_routes._oast_url_record(client, "GET https://other.example/")
    noted["nonce"] = plain["nonce"]                    # two Collaborator payloads can share the short token
    fake_oast["urls"].append(noted)
    client.poll = lambda: [{"protocol": "http", "full-id": i, "raw-request": HOOK} for i in (plain["label"], noted["label"], "zz")]

    def codes():
        fake_oast.update(interactions=[], next_index=0, normalize=None)
        assert asyncio.run(oast_routes._oast_poll(client))
        assert all(lab.api.human.get(f"/api/oast/interaction/{i}").status_code == 200 for i in range(3))
        got = [lab.api.get(f"/api/oast/interaction/{i}") for i in range(3)]
        assert not [r for r in got[1:] if "tok-1" in r.text]
        return [r.status_code for r in got]
    assert codes() == [200, 403, 403]
    oast_routes.forget_project()                       # it clears the note, but the payload is still out there
    assert codes() == [200, 403, 403]
    assert [u["readable"] for u in lab.api.get("/api/oast/status").json()["urls"]] == [True, False]


def test_the_list_leaves_out_what_arrived_since_a_proof_began(lab, fake_oast):
    from blackwall.web import oast_routes
    fresh = oast_routes._oast_url_record(fake_oast["fake"], "proof")
    fake_oast["urls"].append(fresh)
    fake_oast["interactions"] = [_hit(0), _hit(1, full_id="ENCODEDFRESH.x", received_at=fresh["created_at"] + 1)]
    fake_oast["hidden"] = {fresh["label"].lower()}
    assert [i["index"] for i in lab.api.get("/api/oast/status").json()["interactions"]] == [0]
    assert len(lab.api.human.get("/api/oast/status").json()["interactions"]) == 2
    fake_oast["hidden"] = set()
    assert len(lab.api.get("/api/oast/status").json()["interactions"]) == 2


@pytest.mark.parametrize("raw", [
    'POST /h HTTP/1.1\nHost: a\n\r\n{"password":"SECRET"}',
    "POST /h HTTP/1.1\r\nHost: a\n\npassword=SECRET",
    "POST /h HTTP/1.1\r\npassword=SECRET",
    'BROKEN\r\n\r\n{"password":"SECRET"}',
    "POST /h HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nc\r\npassword=abc\r\n6\r\nSECRET\r\n0\r\n\r\n",
    'POST /h HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n{"pass\r\nf\r\nword":"SECRET12\r\n2\r\n"}\r\n0\r\n\r\n',
])
def test_a_password_is_masked_in_unusual_requests_too(lab, fake_oast, raw):
    fake_oast["interactions"] = [_hit(raw=raw)]
    r = lab.api.get("/api/oast/interaction/0")
    assert r.status_code == 200 and "SECRET" not in r.text and r.json()["masked_fields"] == ["password"]


@pytest.mark.parametrize("raw", ["", "Query : a.example\nType  : A", "EHLO a\r\nMAIL FROM:<a@a.example>", "GET / HTTP/1.1",
                                 "GET / HTTP/1.1\r\nHost: a\r\n\r\n", "POST /a b?c=1 HTTP/1.1\nHost: a\n\nx=1\n\ny=2"])
def test_a_request_without_passwords_stays_as_it_is(raw):
    assert agentpolicy.mask_raw_request(raw) == (raw, [])


def test_the_mcp_tool_shows_one_request_and_reads_a_long_one_in_parts(engine, fake_oast):
    fake_oast["interactions"] = [_hit(), _hit(1, "POST / HTTP/1.1\r\nHost: a\r\n\r\n" + "A" * 500 + "END")]
    assert "request" not in mcp_server.check_oast()["interactions"][0]
    one = mcp_server.check_oast(interaction=0)
    assert '"verification_token"' in one["request"] and "tok-1" in one["request"] and one["masked_fields"] == ["password", "pwd"]
    assert not [s for s in SECRETS if s in str(one)] and "HUMANNOTE" not in str(one)
    first = mcp_server.check_oast(interaction=1, max_chars=100)["request"]
    assert "offset=100" in first and "END" not in first
    assert mcp_server.check_oast(interaction=1, max_chars=0, offset=100)["request"].endswith("END")


def test_both_backends_deliver_the_request():
    import base64
    raw = {"protocol": "http", "interactionString": "i", "data": {"request": base64.b64encode(HOOK.encode()).decode()}}
    assert collaborator.normalize_interaction(raw)["raw_request"] == HOOK
    assert oast.normalize_interaction({"protocol": "http", "raw-request": HOOK})["raw_request"] == HOOK
