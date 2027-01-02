"""The proof object an agent claims: checking its fields, the flows it names, how often each is replayed and the time cap."""
from __future__ import annotations

import re
from typing import Any, Optional

from blackwall.proof.base import (
    CONTROL_TRIES, KINDS, MAX_DELAY_S, MAX_MARKER, MIN_DELAY_S, MIN_MARKER, ProofError, REFLECTION_CHARS, SCRIPT_CAP_S, SMUGGLING_CAP_S,
    TOTAL_CAP_S,
)
from blackwall.proof import scriptrun


# -- validation ----------------------------------------------------------------------
def _flow_id(p: dict, key: str, required: bool = True) -> Optional[int]:
    v = p.get(key)
    if v is None:
        if required:
            raise ProofError(f"proof.{key} is required")
        return None
    if isinstance(v, bool) or not isinstance(v, int) or v < 1:
        raise ProofError(f"proof.{key} must be a flow id (positive integer)")
    return v


_OAST_LABEL = re.compile(r"[A-Za-z0-9]{20,63}")


def normalize(proof: Any) -> dict:
    """The proof with every parameter checked for type and range. Raises ProofError."""
    if not isinstance(proof, dict):
        raise ProofError("proof must be an object with a 'kind'")
    kind = proof.get("kind")
    if kind not in KINDS:
        raise ProofError(f"proof.kind must be one of {', '.join(KINDS)}")
    out: dict = {"kind": kind}
    if kind == "replay_marker":
        if "regex" in proof:
            raise ProofError("proof.regex was removed: the marker is plain text")
        out["flow_id"] = _flow_id(proof, "flow_id")
        # access mode: the control is required unless the exploit carries no session (checked against the flows in
        # _check_marker); reflection mode: always required
        out["control_flow_id"] = _flow_id(proof, "control_flow_id", required=False)
        owner = _flow_id(proof, "owner_flow_id", required=False)
        marker = proof.get("marker")
        if not isinstance(marker, str) or not MIN_MARKER <= len(marker) <= MAX_MARKER:
            raise ProofError(f"proof.marker must be a string of {MIN_MARKER} to {MAX_MARKER} characters")
        refl = proof.get("reflection", False)
        if not isinstance(refl, bool):
            raise ProofError("proof.reflection must be true or false")
        if refl and not any(c in marker for c in REFLECTION_CHARS):
            raise ProofError("proof.reflection needs a marker with at least one of < > \" ' "
                             "(an echo only proves something when markup characters come back unencoded)")
        if refl and out["control_flow_id"] is None:
            raise ProofError("proof.control_flow_id is required")
        if refl and owner is not None:
            raise ProofError("proof.owner_flow_id is for access mode only (whose data the marker is); a reflection "
                             "proof has no owner")
        if owner is not None:
            if owner in (out["flow_id"], out["control_flow_id"]):
                raise ProofError("proof.owner_flow_id must be another flow than flow_id and control_flow_id")
            out["owner_flow_id"] = owner
        if out["control_flow_id"] is not None and out["control_flow_id"] == out["flow_id"]:
            raise ProofError("proof.control_flow_id must be another flow than flow_id")
        out.update(marker=marker, reflection=refl)
    elif kind == "oast":
        out["flow_id"] = _flow_id(proof, "flow_id")
        oid = proof.get("oast_id")
        if not isinstance(oid, str) or not _OAST_LABEL.fullmatch(oid):
            raise ProofError("proof.oast_id must be a full OAST payload label as issued by the running session "
                             "(the first DNS label of a URL from check_oast: 20-63 letters/digits)")
        out["oast_id"] = oid.lower()
    elif kind == "timing":
        for k in ("flow_id", "double_flow_id", "baseline_flow_id"):
            out[k] = _flow_id(proof, k)
        if len({out["flow_id"], out["double_flow_id"], out["baseline_flow_id"]}) != 3:
            raise ProofError("proof.flow_id, double_flow_id and baseline_flow_id must be three different flows")
        if (cid := _flow_id(proof, "control_flow_id", required=False)) is not None:        # needed or not: see delay.check
            if cid in out.values():
                raise ProofError("proof.flow_id, double_flow_id, baseline_flow_id and control_flow_id must be four different flows")
            out["control_flow_id"] = cid
        d = proof.get("min_delay_s")
        if isinstance(d, bool) or not isinstance(d, (int, float)) or not MIN_DELAY_S <= d <= MAX_DELAY_S:
            raise ProofError(f"proof.min_delay_s must be a number from {MIN_DELAY_S:g} to {MAX_DELAY_S:g}")
        out["min_delay_s"] = float(d)
    elif kind == "state_change":
        for k in ("action_flow_id", "control_action_flow_id", "check_flow_id"):
            out[k] = _flow_id(proof, k)
        out["reset_flow_id"] = _flow_id(proof, "reset_flow_id", required=False)
        given = [out[k] for k in _STATE_KEYS if out.get(k)]
        if len(set(given)) != len(given):
            raise ProofError("proof.action_flow_id, control_action_flow_id, check_flow_id and reset_flow_id must be "
                             "different flows")
        marker = proof.get("marker")
        if not isinstance(marker, str) or not MIN_MARKER <= len(marker) <= MAX_MARKER:
            raise ProofError(f"proof.marker must be a string of {MIN_MARKER} to {MAX_MARKER} characters")
        out["marker"] = marker
    elif kind == "smuggling":
        out["flow_id"] = _flow_id(proof, "flow_id")
        out["followup_flow_id"] = _flow_id(proof, "followup_flow_id", required=False)
        if out["followup_flow_id"] == out["flow_id"]:
            raise ProofError("proof.followup_flow_id must be another flow than flow_id (an ordinary GET)")
    elif kind == "file_read":
        out["flow_id"] = _flow_id(proof, "flow_id")
        out["control_flow_id"] = _flow_id(proof, "control_flow_id", required=False)
        if out["control_flow_id"] == out["flow_id"]:
            raise ProofError("proof.control_flow_id must be another flow than flow_id (the same request with an ordinary value)")
    elif kind == "script_run":
        out["flow_id"] = _flow_id(proof, "flow_id")
        out["view_flow_id"] = _flow_id(proof, "view_flow_id", required=False)
        if out["view_flow_id"] == out["flow_id"]:
            raise ProofError("proof.view_flow_id must be another flow than flow_id (the page where the stored payload shows)")
        n = proof.get("number")
        if isinstance(n, bool) or not isinstance(n, int) or not scriptrun.MIN_NUMBER <= n <= scriptrun.MAX_NUMBER:
            raise ProofError(f"proof.number must be a whole number of 5 to 9 digits: {scriptrun.HOWTO}")
        out["number"] = n
        frag = proof.get("fragment")
        if frag is not None:
            if not isinstance(frag, str) or not frag.lstrip("#") or len(frag) > scriptrun.MAX_FRAGMENT or not frag.isprintable():
                raise ProofError(f"proof.fragment must be one line of text of at most {scriptrun.MAX_FRAGMENT} characters (what stands "
                                 f"behind the # of the address)")
            if out["view_flow_id"]:
                raise ProofError("proof.fragment is for a payload in the address of the page; a stored XSS has view_flow_id instead")
            out["fragment"] = frag.removeprefix("#")
    else:
        out["original_flow_id"] = _flow_id(proof, "original_flow_id")
        for k in ("true_flow_ids", "false_flow_ids"):
            v = proof.get(k)
            if not isinstance(v, list) or len(v) != 2 or any(isinstance(x, bool) or not isinstance(x, int) or x < 1 for x in v):
                raise ProofError(f"proof.{k} must be a list of exactly two flow ids (two variants with different values)")
            out[k] = list(v)
        if len({out["original_flow_id"], *out["true_flow_ids"], *out["false_flow_ids"]}) != 5:
            raise ProofError("proof.original_flow_id, true_flow_ids and false_flow_ids must be five different flows")
    return out


STATE_READS = 3             # state_change without a reset: reads before and after the control; one more after the exploit
_STATE_KEYS = ("action_flow_id", "control_action_flow_id", "check_flow_id", "reset_flow_id")
_ID_KEYS = ("flow_id", "control_flow_id", "owner_flow_id", "baseline_flow_id", "double_flow_id",
            "original_flow_id", "followup_flow_id", "view_flow_id") + _STATE_KEYS


def proof_flow_ids(proof: dict) -> list[int]:
    ids = [proof[k] for k in _ID_KEYS if proof.get(k)]
    ids += list(proof.get("true_flow_ids") or []) + list(proof.get("false_flow_ids") or [])
    return list(dict.fromkeys(ids))


def primary_flow(proof: dict) -> int:
    if proof["kind"] == "state_change":
        return proof["action_flow_id"]                  # the exploit request is the finding's own request
    return proof["original_flow_id"] if proof["kind"] == "differential" else proof["flow_id"]


def schedule(proof: dict) -> list[int]:
    """The flows of one verification in the order they are replayed (one entry per request)."""
    k = proof["kind"]
    if k == "smuggling":
        return proof_flow_ids(proof)                    # not replayed as they are: see smuggling.exchanges
    if k == "script_run":
        return proof_flow_ids(proof)                    # not replayed as they are: see scriptrun.planned
    if k == "file_read":
        return proof_flow_ids(proof)                    # the requests the engine builds from them: fileread.planned
    if k == "replay_marker":
        # access mode, per round: exploit, control (when given), the owner's own view as the owner, then the same
        # view as the exploit identity (built from the owner flow: charged as one more owner request); in round 1
        # with a control also the owner's view as the control identity and without any session (the session
        # witness: both identities are really logged in). See _owner_rows.
        rnd = [proof["flow_id"]] + ([proof["control_flow_id"]] if proof.get("control_flow_id") else [])
        if proof.get("reflection") or not proof.get("owner_flow_id"):
            return rnd * 2
        own = proof["owner_flow_id"]
        extra = [own, own] if proof.get("control_flow_id") else []
        return rnd + [own, own] + extra + rnd + [own, own]
    if k == "oast":
        return [proof["flow_id"]]
    if k == "state_change":
        chk = proof["check_flow_id"]
        rid, act = proof.get("reset_flow_id"), proof["action_flow_id"]
        # round 1: reset? read, control, read, exploit, read, read. Round 2 (only with a reset, other order:
        # the exploit is the FIRST action): reset, read (marker gone), exploit, read (marker back). Without a reset
        # there is no second round, so a page that shows the marker by chance is met with more reads instead
        if not rid:
            return [chk] * STATE_READS + [proof["control_action_flow_id"]] + [chk] * STATE_READS + [act] + [chk] * (
                STATE_READS + 1)
        return [rid, chk, proof["control_action_flow_id"], chk, act, chk, chk,
                rid, chk, act, chk]
    if k == "timing":
        # then the control: the agent's own flow, or the one the engine builds (``plan`` adds that one)
        return [proof["baseline_flow_id"], proof["flow_id"], proof["double_flow_id"]] * 3 + [
            x for x in (proof.get("control_flow_id"),) if x] * CONTROL_TRIES
    return [proof["original_flow_id"], *proof["true_flow_ids"], *proof["false_flow_ids"]] * 2


def cap_for(proof: dict) -> float:
    """Wall-clock cap of one verification. Timing replays are legitimately slow (3 x (d + 2 d + base), then the
    control, twice at most and as slow as 2 d), so the cap follows the claimed delay; the per-request timeout (2 d + 5) always fits inside it."""
    if proof["kind"] == "timing":
        return 16 * proof["min_delay_s"] + 17        # with room; d = 8: 145 s (the MCP client waits 150 s)
    if proof["kind"] == "smuggling":
        return SMUGGLING_CAP_S
    if proof["kind"] == "script_run":
        return SCRIPT_CAP_S
    if proof["kind"] == "file_read" or proof["kind"] == "state_change" and not proof.get("reset_flow_id"):
        return 2 * TOTAL_CAP_S                       # 12 to 22 requests (the MCP client waits 150 s)
    return TOTAL_CAP_S
