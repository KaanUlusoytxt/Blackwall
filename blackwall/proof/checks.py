"""The static rules a proof must meet against its stored flows before anything is sent."""
from __future__ import annotations

import json
import os
import re
import sqlite3
from typing import Optional
from urllib.parse import urlsplit

from blackwall.agentpolicy import accounts
from blackwall.proof.base import MAX_BODY, ProofError
from blackwall.proof import delay, fileread, scriptrun, smuggling
from blackwall.proof.spec import _STATE_KEYS, primary_flow, proof_flow_ids
from blackwall.proof.flows import (
    _body_params, _col, _headers_of, _origin_of, _plain_value, _scrub, _session_identity, _shown, bind_reason,
    identity_only_variant, one_param_variant, own_browsers, plain_read, same_host, shared_login, state_param_diff, wire_path,
    without_browser,
)
from blackwall.proof.markers import (
    _MarkerText, _SENT_BY, marker_elsewhere, marker_in_request, marker_sent, marker_written, other_charset,
)
from blackwall.proof.boolean import _check_boolean

_PROOF_SOURCES = ("repeater", "intruder", "race", "proof")     # flows an agent's own request tools write


def _num_in(value: str, x: float) -> bool:
    """The decimal number ``x`` stands in ``value`` as a number of its own (SLEEP(3), 3, pg_sleep(3.0), '00:00:03', not
    13 / 3.5 / 0.03)."""
    t = str(int(x)) if x == int(x) else repr(x)
    return re.search(r"(?<![\d.])0*" + re.escape(t) + r"(?:\.0+)?(?![\d]|\.\d)", value) is not None


def _changed_part(base: str, value: str) -> str:
    """The part of ``value`` that differs from ``base``, widened to whole numbers (SLEEP(10) / SLEEP(12): 12, not 2)."""
    p = len(os.path.commonprefix([base, value]))
    s = len(os.path.commonprefix([base[p:][::-1], value[p:][::-1]]))
    end = len(value) - s
    while p > 0 and value[p - 1] in "0123456789.":
        p -= 1
    while end < len(value) and value[end] in "0123456789.":
        end += 1
    return value[p:end]


def check_proof_flows(proof: dict, rows: dict[int, sqlite3.Row], url: str = "", owner: Optional[str] = None,
                      vuln_class: str = "", again: bool = False, recorded: bool = False) -> None:
    """Kind-specific and binding checks against the stored flows. ``owner``: an agent token's ownership key (its
    proof flows must be flows that token / run sent with its own request tools), None for a human. ``again``: a human looks at a
    finding that was checked when it was recorded. ``recorded``: a retest, also of a timing proof from before its control was
    asked for (without one it can be "fixed", never pass again). Raises ProofError."""
    ids = proof_flow_ids(proof)
    prim = primary_flow(proof)
    raw_flow = proof["flow_id"] if proof["kind"] == "smuggling" else None        # the only flow of a proof that may be raw bytes
    if owner is not None:
        for i in ids:
            o = rows[i]["owner"] if "owner" in rows[i].keys() else None
            src = str(rows[i]["source"])
            if o == owner and src == "raw" and i != raw_flow:
                raise ProofError(f"flow {i} was sent with send_raw: which answer belongs to which request is not certain, and "
                                 f"the engine does not replay raw bytes. Use send_request / run_intruder / run_race flows "
                                 f"(only the smuggling proof takes a raw flow, as its flow_id)")
            if o == owner and src not in _PROOF_SOURCES and i != raw_flow and not (proof["kind"] == "script_run" and src == "agent-page"):
                raise ProofError(f"flow {i} was produced by an automated tool (source {src}), not sent by you with "
                                 f"send_request / run_intruder / run_race: resend it")
            if o != owner:
                what = ("captured by the human proxy listener" if o is None and src == "proxy"
                        else "not sent by this agent token / run")
                raise ProofError(f"flow {i} was {what}: a proof may only use flows you sent yourself "
                                 f"(send_request, run_intruder, run_race, ...)")
    if url:
        scheme, host, port, path = _origin_of(url)
        r = rows[prim]
        pu = urlsplit(str(r["url"]))
        got = (str(r["scheme"]).lower(), str(r["host"]).lower(), int(r["port"]), pu.path or "/")
        if (got[0], got[2], wire_path(got[3])) != (scheme, port, wire_path(path)) or not same_host(got[1], host):
            raise ProofError(f"flow {prim} is {got[0]}://{got[1]}:{got[2]}{got[3]}, the finding is "
                             f"{scheme}://{host}:{port}{path}: the proof must replay the finding's own request")
    kind = proof["kind"]
    if kind == "smuggling":
        return _check_smuggling(proof, rows, vuln_class)
    if kind == "file_read":
        return fileread.check(proof, rows, vuln_class)
    if kind == "script_run":
        return scriptrun.check(proof, rows, vuln_class)
    if kind in ("timing", "differential"):
        _check_one_param(proof, rows, recorded)      # stricter than the binding below, with the reason that fits
    if kind != "state_change":                       # state_change: its own binding (a read is not a variant of a POST)
        # the owner flow of an access proof is the OWNER's own view (another request): bound in _check_marker
        bound = [i for i in ids if i != proof.get("owner_flow_id")]
        # ... and there each identity may have a browser of its own: the replays look whether that made the difference. (``again``: a
        # human verifies a finding that was recorded; its accounts are no longer known.)
        if (again or accounts.mine()) and own_browsers(proof, rows):
            sent = {i: without_browser(rows[i]) for i in bound}
        else:
            sent = rows
        for n, a in enumerate(bound):
            for b in bound[n + 1:]:
                if (why := bind_reason(a, sent[a], b, sent[b])):
                    raise ProofError(why)
    if kind == "replay_marker":
        _check_marker(proof, rows, vuln_class, owner)
    elif kind == "state_change":
        _check_state(proof, rows)
    elif kind == "oast":
        r = rows[proof["flow_id"]]
        hay = " ".join([str(r["url"]), str(r["req_headers"] or ""), (r["req_body"] or b"").decode("utf-8", "replace")]).lower()
        if proof["oast_id"].lower() not in hay:
            raise ProofError(f"proof.oast_id {proof['oast_id']} does not appear in the request of flow {proof['flow_id']}")


def _check_smuggling(proof: dict, rows: dict, vuln_class: str) -> None:
    """The attack is a raw flow the engine can rebuild; the follow-up is an ordinary GET of the same origin."""
    if not smuggling.is_smuggling(vuln_class):
        raise ProofError("the smuggling proof is only for request smuggling findings (vuln_class containing 'request "
                         "smuggling'): it shows nothing about another class")
    fid, other = proof["flow_id"], proof.get("followup_flow_id")
    if str(rows[fid]["source"]) != "raw":
        raise ProofError(f"proof.flow_id: flow {fid} was not sent with send_raw. The smuggling proof needs the raw flow that "
                         f"holds the attack")
    if other:
        a, b = ((str(r["scheme"]).lower(), str(r["host"]).lower(), int(r["port"])) for r in (rows[fid], rows[other]))
        if a != b:
            raise ProofError(f"proof.followup_flow_id: flow {other} went to another origin than the attack")
        if str(rows[other]["source"]) == "raw":
            raise ProofError(f"proof.followup_flow_id: flow {other} is a raw flow; give an ordinary GET (send_request)")
    smuggling.build(proof, rows)


# A hunt reads every value of an account as one mark, so a comparison of what it reads is not enough
SESSION_CHANGED = ("they carry different values of an account where you read the same mark (the site renewed its session in between). Send "
                   "them again, one right after the other, or in one run_race where every answer renews it (the default policy lets a human "
                   "approve that first; without it, record the finding without a proof and go on)")


def _check_one_param(proof: dict, rows: dict, recorded: bool = False) -> None:
    """timing / differential: every variant is the base request with ONE value changed (query, body or a cookie)."""
    kind, sent, rows = proof["kind"], rows, {i: accounts.seen_row(r) for i, r in rows.items()}
    if kind == "timing":
        base, d = rows[proof["baseline_flow_id"]], proof["min_delay_s"]
        names = set()
        for key, mult, what in (("flow_id", 1, "payload"), ("double_flow_id", 2, "double-delay payload")):
            ch, why = one_param_variant(base, rows[proof[key]], cookies=True)
            if ch and not one_param_variant(sent[proof["baseline_flow_id"]], sent[proof[key]], cookies=True)[0]:
                ch, why = None, SESSION_CHANGED
            if not ch:
                raise ProofError(f"the {what} flow {proof[key]} must be the baseline flow {proof['baseline_flow_id']} "
                                 f"with ONE parameter value changed: {why}")
            ov, v = _plain_value(base, ch[0]), _plain_value(rows[proof[key]], ch[0])
            if ch[0] == "body":             # a number elsewhere in an XML / multipart / text body is not the delay
                v = _changed_part(ov, v)
            if not _num_in(v, d * mult):
                raise ProofError(f"the changed value of the {what} ({ch[0]} = {_scrub(_shown(ch[0], v, ov))[:80]!r}) must "
                                 f"contain the delay "
                                 f"{d * mult:g} (e.g. SLEEP({d * mult:g})): the claimed delay has to be what was asked for")
            names.add(ch[0])
        if len(names) != 1:
            raise ProofError("the payload and the double-delay payload must change the same parameter")
        if recorded:
            return
        field = delay.check(proof, rows)
        if proof.get("control_flow_id") and not delay.control_param(proof, sent):
            raise ProofError(f"the control flow {proof['control_flow_id']} must be the double-delay flow {proof['double_flow_id']} with "
                             f"ONE OTHER parameter value changed: {SESSION_CHANGED}")
        if not (_num_in(field.single, d) and _num_in(field.double, 2 * d)):
            raise ProofError(f"where the payload and the double-delay payload differ ({names.pop()}) they must contain the delay {d:g} and "
                             f"{2 * d:g}: the claimed delay has to be what was asked for")
    elif kind == "differential":
        orig = rows[proof["original_flow_id"]]
        seen: dict[str, str] = {}
        names = set()
        for grp, label in (("true_flow_ids", "true"), ("false_flow_ids", "false")):
            for i in proof[grp]:
                ch, why = one_param_variant(orig, rows[i], cookies=True)
                if ch and not one_param_variant(sent[proof["original_flow_id"]], sent[i], cookies=True)[0]:
                    ch, why = None, SESSION_CHANGED
                if not ch:
                    raise ProofError(f"the {label} flow {i} must be the original flow {proof['original_flow_id']} with "
                                     f"ONE parameter value changed: {why}")
                if label == "true" and str(rows[i]["url"]) == str(orig["url"]) and (rows[i]["req_body"] or b"") == (
                        orig["req_body"] or b"") and _headers_of(rows[i]) == _headers_of(orig):
                    raise ProofError(f"the true flow {i} is the original request again: it must differ")
                names.add(ch[0])
                if ch[2] in seen or ch[2] == ch[1]:
                    raise ProofError(f"the {label} flow {i} repeats a value ({_shown(ch[0], ch[2], ch[1])[:60]!r}): the "
                                     f"four variants need four "
                                     f"different values")
                seen[ch[2]] = label
        if len(names) != 1:
            raise ProofError("all four variants must change the same single parameter of the original request")
        _check_boolean(proof, rows, names.pop())


def _resp_headers(r) -> list:
    return json.loads(_col(r, "resp_headers") or "[]")


def _check_marker(proof: dict, rows: dict, vuln_class: str = "", owner_key: Optional[str] = None) -> None:
    fid, cid, marker = proof["flow_id"], proof.get("control_flow_id"), proof["marker"]
    a, b = rows[fid], (rows[cid] if cid else None)
    if proof["reflection"]:
        if "xss" not in (vuln_class or "").lower():
            raise ProofError("proof.reflection is only for XSS findings (vuln_class containing 'xss'): for other "
                             "classes the marker must be text only the response can contain")
        if not marker_in_request(a, marker):
            raise ProofError(f"proof.marker must be the payload that is in the request of flow {fid} (a reflection "
                             f"is an echo of that input)")
        if marker_in_request(b, marker):
            raise ProofError(f"proof.marker appears in the request of control flow {cid}: the control must not send it")
        ch, why = one_param_variant(a, b)
        if not ch:
            raise ProofError(f"the control flow {cid} must be flow {fid} with ONE parameter value changed: {why}")
        return
    oid = proof.get("owner_flow_id")
    used = [(i, accounts.accounts_of(rows[i])) for i in (fid, cid, oid) if i]
    for n, (i, who) in enumerate(used):
        if (j := next((j for j, other in used[:n] if who & other), None)):
            raise ProofError(f"flows {j} and {i} were both sent with account {min(who & dict(used)[j])} of this run: the exploit, the control "
                             "and the owner must be three different accounts")
    mine = _session_identity(a)
    people = [rows[i] for i in (fid, cid, oid) if i]
    if cid is None and mine:
        raise ProofError(f"proof.control_flow_id is required: flow {fid} carries a session, so the control is the same "
                         f"request sent with another identity that must NOT see the marker")
    for i in [x for x in (fid, cid, oid) if x]:
        if marker_in_request(rows[i], marker):
            raise ProofError(
                f"proof.marker appears in the request of flow {i} (raw, URL-decoded, JSON-unescaped or base64): an "
                f"echo of your own input proves nothing (pick text only the response can contain; for XSS use "
                f"reflection: true)")
    if cid is not None:
        desc, why = identity_only_variant(without_browser(a), without_browser(b))      # (see ``bind_reason`` above)
        if not desc:
            raise ProofError(f"the control flow {cid} must be the same request as flow {fid} with another identity: "
                             f"{why}")
    if mine:
        # the control is a THIRD logged-in identity: a guest control only shows the page is closed to guests (a
        # page every member may read would pass), the owner as control can never be "another identity"
        ctl = _session_identity(b)
        if not ctl:
            raise ProofError(f"the control flow {cid} carries no session: the control must be the same request sent "
                             f"with the session of a THIRD logged-in account (neither the exploit identity nor the "
                             f"data owner) that must NOT see the marker; a guest seeing nothing only shows that the page "
                             f"is closed to guests, not that it is closed to other members")
        if ctl == mine:
            raise ProofError(f"the control flow {cid} has the same session as the exploit flow {fid}: the control must "
                             f"be a third logged-in account")
        if (why := shared_login(a, b, people=people)):
            raise ProofError(f"the control flow {cid} carries {why} as the exploit flow {fid}, so it is the same login "
                             f"with other cookies / headers: the control must be a third logged-in account. "
                             + _SHARED_HINT)
    # Ownership witness: an access bug is "identity A sees data of identity B". Without B's own view of the data
    # the engine cannot tell it from A seeing A's own data (a profile, a debug page showing the caller's session).
    if not oid:
        raise ProofError(OWNER_REQUIRED)
    o = rows[oid]
    if (str(o["scheme"]).lower(), str(o["host"]).lower(), int(o["port"])) != (
            str(a["scheme"]).lower(), str(a["host"]).lower(), int(a["port"])):
        raise ProofError(f"the owner flow {oid} is not on the scheme / host / port of flow {fid}")
    if not plain_read(o):
        raise ProofError(f"the owner flow {oid} is a {o['method']}{' with a body' if o['req_body'] else ''}: it must be "
                         f"a plain read (GET or HEAD without a body), because the engine also sends it with the exploit "
                         f"identity's session. " + OWNER_HOWTO)
    owner = _session_identity(o)
    if not owner:
        raise ProofError(f"the owner flow {oid} carries no session (Cookie / Authorization / identity header): it must "
                         f"be the data owner's own logged-in view of the data. " + OWNER_HOWTO)
    if owner == mine:
        raise ProofError(f"the owner flow {oid} has the same identity as the exploit flow {fid}: this data appears to "
                         f"belong to the identity that requests it. " + OWNER_HOWTO)
    if mine and (why := shared_login(a, o, people=people)):
        raise ProofError(f"the owner flow {oid} carries {why} as the exploit flow {fid}, so it is the same login with "
                         f"other cookies / headers (a language, a workspace): this data appears to belong to the "
                         f"identity that requests it. {_SHARED_HINT}. " + OWNER_HOWTO)
    if str(o["method"]).upper() == str(a["method"]).upper() and str(o["url"]) == str(a["url"]) \
            and (o["req_body"] or b"") == (a["req_body"] or b""):
        raise ProofError(f"the owner flow {oid} is the exploit request itself sent with another identity: two "
                         f"identities that both see the data at the same address may share it or be the same user. "
                         + OWNER_HOWTO)
    if cid is not None and _session_identity(b) == owner:
        raise ProofError(f"the control flow {cid} has the session of the data owner (flow {oid}): the owner may see "
                         f"its own data; the control must be a third logged-in account")
    if cid is not None and (why := shared_login(b, o, people=people)):
        raise ProofError(f"the control flow {cid} carries {why} as the owner flow {oid}, so it is the owner's login: "
                         f"the control must be a third logged-in account. " + _SHARED_HINT)
    stored = _col(o, "resp_plain")
    if stored is None:
        stored = _col(o, "resp_body")
    if stored is None or marker not in accounts.shown(bytes(stored)[:MAX_BODY].decode("utf-8", "surrogateescape"), o):
        if (why := other_charset(marker, bytes(stored or b"")[:MAX_BODY], _resp_headers(o))):
            raise ProofError(f"the stored answer of the owner flow {oid} {why}, and text of the owner's")
        raise ProofError(f"the stored answer of the owner flow {oid} does not contain the marker: the owner's own view "
                         f"must show the data the exploit reveals. " + OWNER_HOWTO)
    # The marker was never SENT to this host (by this token / run; for a human, with an identity of this proof):
    # otherwise the "owner's data" may be text the tester wrote into an account of its own (a second account's
    # profile holding the first account's own session hash)
    sent = marker_sent(marker, a, owner_key, [_session_identity(rows[i]) for i in (fid, cid, oid) if i])
    if sent is not None:
        raise ProofError(f"proof.marker appears in the request of flow {sent}, which was sent to this host "
                         f"{_SENT_BY if owner_key is not None else 'with an identity of this proof'} "
                         f"(raw, URL-decoded, JSON-unescaped or base64): text written to the target by the tester "
                         f"cannot show whose data it is. Pick text of the owner's that was never sent")
    # Nor a PADDED echo of such a write: a value the tester sent (name=zzqq7731 into one account, city=zzqq7731
    # into another), shown back with a little page text around it ("zzqq7731</"), is still the tester's own text.
    written = marker_written(marker, a, owner_key, [_session_identity(rows[i]) for i in (fid, cid, oid) if i])
    if written is not None:
        raise ProofError(f"proof.marker contains {written[1][:40]!r}, a value sent to this host in flow {written[0]} "
                         f"{_SENT_BY if owner_key is not None else 'with an identity of this proof'} (in any cheap "
                         f"encoding): text the tester wrote to the target, with page text around it, cannot show whose "
                         f"data it is. Pick text of the owner's that contains no value you sent")
    for i in (fid, cid, oid):
        if i and accounts.mine() and marker_in_request(rows[i], marker, whole=True):
            raise ProofError(f"proof.marker is also in what the engine added to flow {i} for its account (a name or a number in a cookie): "
                             "an echo of that proves nothing. Pick other text of the owner's")
    if owner_key is not None and marker_elsewhere(marker, a):      # last, and without a word on which flow or value
        raise ProofError("proof.marker cannot be told from text sent to this host through a listener that stores no owner "
                         "(the agent browser, the proxy). Pick other text of the owner's")


_SHARED_HINT = ("If that value is no login (the same for every account), send the flows again without it. If "
                "the site refuses them then, record the finding without a proof: a human reads the evidence")
OWNER_HOWTO = ("Give owner_flow_id: a request you sent with the OWNER's session (another account than the exploit "
               "identity) to a page where the owner sees its OWN data by its session (its profile, its order list, its "
               "default page), whose answer holds the marker; the engine replays it as the owner (marker present) "
               "and with the exploit identity's session (marker must be absent: there the exploit identity sees its "
               "own data, not the owner's)")
OWNER_REQUIRED = ("proof.owner_flow_id is required in access mode: the marker must be shown to be ANOTHER identity's "
                  "data, otherwise this data may belong to the identity that requests it (a page that shows every user "
                  "their own session or profile is not an access bug). " + OWNER_HOWTO)


_TOKEN_PARAM = r"csrf|xsrf|token|nonce|authenticity|state|_wpnonce"


def _check_state(proof: dict, rows: dict) -> None:
    aid, cid, kid, rid = (proof.get(k) for k in _STATE_KEYS)
    marker = proof["marker"]
    a, c, k = rows[aid], rows[cid], rows[kid]
    for i in (aid, cid):
        ctype = next((v for h, v in _headers_of(rows[i]) if h.lower() == "content-type"), "")
        if _body_params(ctype, rows[i]["req_body"] or b"")[0] in ("multipart", "raw"):
            raise ProofError(f"flow {i} has an opaque body (multipart / XML / text): state_change compares named "
                             f"parameters, and an opaque body is one value that could differ in anything")
    ch, why = state_param_diff(accounts.seen_row(a), accounts.seen_row(c))
    if ch and not state_param_diff(a, c)[0]:
        ch, why = None, SESSION_CHANGED
    if not ch:
        raise ProofError(f"the control action flow {cid} must be the exploit action flow {aid} with exactly ONE "
                         f"parameter changed, added or removed: {why}")
    # The one differing parameter is no anti-CSRF / state token: a rejected control (403, or a 200 "invalid token"
    # page) would make an ordinary action look like an exploit.
    pname = ch[0].split(":", 1)[-1]
    if re.search(_TOKEN_PARAM, pname, re.I):
        raise ProofError(f"the one differing parameter {pname} looks like a token / nonce / state parameter "
                         f"(csrf, xsrf, token, nonce, authenticity, state): a control that differs in a token is "
                         f"simply rejected, which proves nothing about the action")
    # The read is a plain read: GET, no body, not one of the actions again, SAME identity as the actions
    # (otherwise "act as A, read as B" mixes identities: B may see a marker that A's action never caused).
    # A different identity for the read is refused, not allowed: no case needs it that a same-identity read
    # cannot show, and every exception is a way to read someone else's data and call it a consequence.
    # HEAD has no body, so no marker could ever be found in it.
    if str(k["method"]).upper() != "GET":
        raise ProofError(f"the check flow {kid} is a {k['method']}: the read that shows the consequence must be a "
                         f"GET (a safe read with a body)")
    if k["req_body"]:
        raise ProofError(f"the check flow {kid} has a request body: it must be a plain read")
    for i in (aid, cid):
        if str(rows[i]["method"]).upper() == str(k["method"]).upper() and str(rows[i]["url"]) == str(k["url"]):
            raise ProofError(f"the check flow {kid} is the same request as action flow {i}: it must be a separate read")
    # the read and the reset go to the actions' own origin, and the reset acts as the same identity (L3)
    for i, what in ((kid, "check"), (rid, "reset")):
        if i and (str(rows[i]["scheme"]).lower(), int(rows[i]["port"])) != (str(a["scheme"]).lower(), int(a["port"])):
            raise ProofError(f"the {what} flow {i} is not on the scheme / port of the action flows")
    if _session_identity(k) != _session_identity(a):
        raise ProofError(f"the check flow {kid} uses another identity than the action flows (Cookie / Authorization / "
                         f"identity headers must be the same): the consequence must be read by the identity that "
                         f"acted")
    if rid and _session_identity(rows[rid]) != _session_identity(a):
        raise ProofError(f"the reset flow {rid} uses another identity than the action flows: the reset restores the "
                         f"state of the identity that acted")
    for i in [x for x in (aid, cid, kid, rid) if x]:
        if marker_in_request(rows[i], marker):
            raise ProofError(
                f"proof.marker appears in the request of flow {i} (raw, URL-decoded, JSON-unescaped or base64): the "
                f"marker must be a consequence only a read can show, not an echo of what was sent")
    # The marker is no padded echo either: the value of the differing parameter (4+ characters anywhere, in any
    # cheap encoding; a shorter value or a word of the value as a whole word) may not be inside the marker
    # ("Profile of zzqq77" for name=zzqq77, "Profile of zq7" for name=zq7 are stored values shown back).
    mt = _MarkerText(marker)
    for v in (ch[1], ch[2]):
        pv = mt.echo_of(v)
        if pv is not None:
            raise ProofError(f"proof.marker contains the value of the differing parameter {pname} ({pv[:40]!r}): "
                             f"a stored value shown back is an echo, not a consequence (pick text the change "
                             f"causes, not text derived from the value: leave the value out of the marker)")
