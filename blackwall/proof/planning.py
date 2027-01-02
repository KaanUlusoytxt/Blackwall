"""What a verification will send: the requests built from the stored flows, their cost and the approval text."""
from __future__ import annotations

import base64
import json
import re
import sqlite3
from typing import Optional

from blackwall import agentpolicy
from blackwall.proof import fileread, scriptrun, smuggling
from blackwall.proof.base import CONTROL_TRIES, ProofError, REQUEST_TIMEOUT_S
from blackwall.proof.delay import control_param, engine_control
from blackwall.proof.spec import schedule
from blackwall.proof.flows import (
    IDENTITY_HEADERS, _headers_of, _plain_value, _scrub, _session_identity, _shown, browser_of, describe_state_diff, own_browsers,
)
from blackwall.proof.boolean import PROBE_ROUNDS, _diff_info, _probe_rows


def _as_identity(row, ident_row, label: str = "", browser=None) -> dict:
    """A copy of ``row`` sent as the identity of ``ident_row``: its Cookie / Authorization / identity headers replaced
    by those of ``ident_row`` (none when it has none, or when ``ident_row`` is None). Its id is the negative of the
    row's (a derived request with no stored answer of its own). ``browser``: with the User-Agent of this request (an
    empty one when it has none and ``ident_row`` has)."""
    d = dict(row)
    hs = [[k, v] for k, v in _headers_of(row) if k.lower() not in IDENTITY_HEADERS and (browser is None or k.lower() != "user-agent")]
    if browser is not None and (browser_of(browser) or ident_row is not None and browser_of(ident_row)):
        hs.append(["User-Agent", browser_of(browser)])
    if ident_row is not None:
        hs += [[k, v] for k, v in _headers_of(ident_row) if k.lower() in IDENTITY_HEADERS]
    d["req_headers"] = json.dumps(hs)
    d["id"] = -abs(int(row["id"]))
    d["_label"] = label or _OWNER_AS_EXPLOIT
    return d


def _owner_rows(proof: dict, rows: dict) -> list:
    """The owner-flow requests of one access verification, in the order of ``schedule``: None for the stored owner
    request itself, else the request the engine builds from it (as the exploit identity; in round 1 with a control
    also as the control identity and without any session)."""
    own, fid, cid = proof["owner_flow_id"], proof["flow_id"], proof.get("control_flow_id")
    each = own_browsers(proof, rows)        # (a session in the browser of another one may be ended by the site)
    oa = _as_identity(rows[own], rows[fid], _OWNER_AS_EXPLOIT, rows[fid] if each else None)
    first = [None, oa]
    if cid:
        control = rows[cid] if each else None
        first += [_as_identity(rows[own], rows[cid], _OWNER_AS_CONTROL, control), _as_identity(rows[own], None, _OWNER_AS_GUEST, control)]
    return first + [None, oa]


def _browser_rows(proof: dict, rows: dict) -> list[tuple[str, int, dict]]:
    """[(what it is, flow id, request)]: what an access proof sends last when its identities have different browsers, to see that the
    User-Agent is not what makes the difference. The session of the exploit identity stays in its browser, and the owner's leaves it
    only after the control's got its page in another one: a site that binds a session to its browser may end it.
    "alive": is the control still logged in there; "control": its request with the User-Agent of the exploit; "owner": the
    owner's view with that."""
    own, fid, cid = proof.get("owner_flow_id"), proof["flow_id"], proof.get("control_flow_id")
    if not cid or not own_browsers(proof, rows) or not _session_identity(rows[fid]):
        return []
    exploit, control, owner = (browser_of(rows[i]) for i in (fid, cid, own))
    if exploit == control == owner:
        return []
    out = [("alive", own, _as_identity(rows[own], rows[cid], _OWNER_AS_CONTROL + _ELSEWHERE, rows[own if exploit == control else fid]))]
    if exploit != control:
        out.append(("control", cid, _as_identity(rows[cid], rows[cid], "the control request" + _ELSEWHERE, rows[fid])))
    if exploit != owner:
        out.append(("owner", own, _as_identity(rows[own], rows[own], "the owner's view" + _ELSEWHERE, rows[fid])))
    return out


# -- cost / approval text: the SAME plan the send_request gate makes ------------------------------------------
def request_of(row, timeout: float = REQUEST_TIMEOUT_S, swap: Optional[tuple[str, str]] = None):
    """The RepeaterRequest that re-sends a stored flow (never the global cookie jar). ``swap`` (old, new) replaces a
    token in URL, header values and body (case-insensitive)."""
    from blackwall.web import app as eng
    headers = _headers_of(row)
    url, body = str(row["url"]), row["req_body"]
    if swap:
        rx = re.compile(re.escape(swap[0]), re.I)
        url = rx.sub(swap[1], url)
        headers = [(rx.sub(swap[1], k), rx.sub(swap[1], v)) for k, v in headers]
        if body:
            body = re.sub(re.escape(swap[0].encode()), swap[1].encode(), body, flags=re.I)
    return eng.RepeaterRequest(
        method=row["method"], url=url, headers=headers,
        body_base64=base64.b64encode(body).decode("ascii") if body else None,
        verify_tls=False, follow_redirects=False, timeout=timeout, use_jar=False)


_OWNER_AS_EXPLOIT = "the owner's view sent with the exploit identity's session (built by the engine)"
_OWNER_AS_CONTROL = "the owner's view sent with the control identity's session (built by the engine)"
_OWNER_AS_GUEST = "the owner's view sent without any session (built by the engine)"
_ELSEWHERE = ", with the User-Agent of another identity"
_WITNESS_AS_GUEST = "the session flow sent without any session (built by the engine)"


def _own_control(proof: dict, rows: dict) -> Optional[dict]:
    """The control the engine builds for a timing proof. None: the proof has its own, or (recorded before one was asked for) none,
    and then its run ends before it."""
    try:
        return engine_control(proof, rows)
    except ProofError:
        return None


def plan(proof: dict, rows: dict[int, sqlite3.Row]) -> dict:
    """``{cost, facts, unsafe_ids, costs}`` of one verification, from ``agentpolicy._plan_send_request`` (the function
    the send_request gate uses): TE / verbatim / method-override flows are unsafe and cost what the gate says. The
    requests the engine builds itself (the owner's view as the exploit identity, a differential's own probe) are
    planned from the request they send and get a line of their own in the approval text."""
    if proof["kind"] == "smuggling":
        return smuggling.plan(proof, rows)
    per: dict[int, tuple[int, dict]] = {}
    for fid in dict.fromkeys(schedule(proof)):
        try:
            c, facts, _summ = agentpolicy._plan_send_request(request_of(rows[fid]))
        except agentpolicy.BadArgs as exc:
            raise ProofError(f"flow {fid} cannot be replayed: {exc}")
        label = f"History flow {fid}"
        if proof["kind"] == "oast" and fid == proof["flow_id"]:
            label += "; its OAST label is replaced by a fresh one when sent"
        per[fid] = (c, dict(facts[0], label=label))
    if proof["kind"] == "state_change":
        # Replays that change state are unsafe whatever their HTTP method: they follow unsafe_methods (allow / ask /
        # deny) through the same decision as DELETE / PUT / PATCH. The read must really be a read.
        chk = proof["check_flow_id"]
        if per[chk][1]["unsafe"]:
            raise ProofError(f"the check flow {chk} is not a plain read ({'; '.join(per[chk][1]['why']) or 'unsafe method'})")
        for fid in (proof["action_flow_id"], proof["control_action_flow_id"], proof.get("reset_flow_id")):
            if fid:
                c, f = per[fid]
                per[fid] = (c, dict(f, unsafe=True, why=tuple(dict.fromkeys(
                    (*f["why"], "state_change proof: this replay changes state on the target")))))
    own = proof.get("owner_flow_id") if proof["kind"] == "replay_marker" and not proof.get("reflection") else None
    if own and per[own][1]["unsafe"]:
        # the owner's view is replayed with the exploit identity's session too: it must be a read
        raise ProofError(f"the owner flow {own} is not a plain read ({'; '.join(per[own][1]['why']) or 'unsafe method'})")

    def derived(row, label: str, key: int) -> tuple[int, dict]:
        try:
            c, facts, _summ = agentpolicy._plan_send_request(request_of(row))
        except agentpolicy.BadArgs as exc:
            raise ProofError(f"the request the engine builds from flow {key} cannot be sent: {exc}")
        return c, dict(facts[0], line=agentpolicy.clean_text(f"{facts[0]['line']}  [{label}]", 400),
                       label=agentpolicy.clean_text(label, 300))
    sched = schedule(proof)
    out = [per[f] for f in sched]
    if own:                     # the owner requests the engine builds itself (see _owner_rows)
        built = iter(_owner_rows(proof, rows))
        for n, f in enumerate(sched):
            if f == own and (r := next(built)) is not None:
                out[n] = derived(r, r["_label"], own)
        out += [derived(r, r["_label"], f) for _what, f, r in _browser_rows(proof, rows)]
    if proof["kind"] == "differential":
        t = proof["true_flow_ids"][0]
        info = _diff_info(proof, rows)
        ov = _plain_value(rows[proof["original_flow_id"]], info["pname"])
        shown = ""
        if info["pname"].startswith("cookie:"):          # the request line does not show the cookie the probe writes
            shown = "; " + info["pname"] + " = "
        probe = []
        for r in _probe_rows(rows, info, None):
            what = shown + _scrub(_shown(info["pname"], _plain_value(r, info["pname"]), ov))[:80] if shown else ""
            probe.append(derived(r, r["_label"] + what + " (shown as NNNNNN / MMMMMM, nnnnnn / mmmmmm in quotes: "
                                 "picked at random when sent)", t))
        out += probe * PROBE_ROUNDS
    if proof["kind"] == "timing" and (r := _own_control(proof, rows)):
        out += [derived(r, r["_label"] + " (built by the engine)", proof["double_flow_id"])] * CONTROL_TRIES
    if proof["kind"] == "file_read":
        fid = proof["flow_id"]
        built = [derived(r, r["_label"], fid) for r in fileread.planned(rows[fid])]
        out += built
        per[fid] = (max(c for c, _f in [per[fid], *built]), per[fid][1])
    if proof["kind"] == "script_run":        # nothing is replayed as it is stored
        out, unsafe = [], set()
        for fid, r in scriptrun.planned(proof, rows):
            out.append(one := derived(r, r["_label"], fid))
            if r["_label"] == scriptrun.AFTER:          # (the browser brings the cookies, the row shows none)
                one[1]["account"] = agentpolicy.account_change(one[1]["found"], (), True)
            unsafe |= {fid} if one[1]["unsafe"] else set()
            per[fid if r["id"] > 0 else -fid] = one
        return {"cost": sum(c for c, _f in out), "facts": [f for _c, f in out], "unsafe_ids": sorted(unsafe),
                "costs": {f: per[f][0] for f in per}}
    for i, r in rows.items():
        if i < 0:               # a retest's session witness asked without its session (retesting.with_session)
            out.append(derived(r, r["_label"], -i))
    return {"cost": sum(c for c, _f in out), "facts": [f for _c, f in out],
            "unsafe_ids": [f for f in per if per[f][1]["unsafe"]], "costs": {f: per[f][0] for f in per}}


def approval_notes(proof: dict, rows: dict) -> list[str]:
    """Extra lines for the approval text of a state_change proof: WHAT changes (the one parameter, control vs exploit
    value) and what the reset does. Scrubbed single lines."""
    if proof["kind"] == "smuggling":
        return smuggling.notes(smuggling.build(proof, rows))
    if proof["kind"] == "file_read":
        return ["file_read: the engine reads only the files listed here through the request, all harmless and readable by every "
                "user of the machine; what is not needed is not sent"]
    if proof["kind"] == "script_run":
        return ["script_run: the engine opens the page in an empty browser of its own; what the page then loads from the same host "
                "(reads only) is judged and counted request by request"]
    if proof["kind"] == "differential":
        return [f"differential: besides the five flows (twice), the engine sends flow {proof['true_flow_ids'][0]} again "
                f"with the flipping comparison's literals replaced by fresh random ones it picks when it sends them "
                f"(true: N=N, false: N=M; for two single numbers also N<M and M<N), {PROBE_ROUNDS} rounds, each with "
                f"literals of its own; the page must follow the truth of the condition every time"]
    if proof["kind"] == "timing":
        did, cid = proof["double_flow_id"], proof.get("control_flow_id")
        what = (f"the control flow {cid}, which has the delay of flow {did} and another {control_param(proof, rows)}" if cid else
                r["_label"].partition(": ")[2] if (r := _own_control(proof, rows)) else "")
        return [f"timing: after the three flows (three times each) the engine sends {what}, at most twice; it must not wait"] if what else []
    if proof["kind"] != "state_change":
        return []
    a, c = rows[proof["action_flow_id"]], rows[proof["control_action_flow_id"]]
    out = [f"state change under test: {describe_state_diff(a, c)}"]
    rid = proof.get("reset_flow_id")
    if rid:
        r = rows[rid]
        out.append(_scrub(f"reset: {str(r['method']).upper()} {r['url']}"))
    else:
        out.append("reset: none (the proof runs once, on fresh state only)")
    return out
