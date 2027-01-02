"""Replaying a proven finding's proof after a fix: the session, the witness, the confirmation and the verdict."""
from __future__ import annotations

import json
import re
import time
from typing import Callable, Optional
from urllib.parse import unquote, urlsplit

from blackwall.agentpolicy import accounts
from blackwall.proof.base import OAST_WAIT_S, ProofError, REQUEST_TIMEOUT_S, SMUGGLING_RETEST_CAP_S, Stop
from blackwall.proof.spec import cap_for, primary_flow, schedule
from blackwall.proof.delay import control_param, session_control
from blackwall.proof.flows import (
    _body_params, _col, _cookies_of, _headers_of, _params_of, _scrub, _session_identity, _set_cookie,
    one_param_variant, plain_read, shared_login,
)
from blackwall.proof.planning import _WITNESS_AS_GUEST, _as_identity
from blackwall.proof import fileread, fileread_local, replay
from blackwall.proof.replay import Replayer, WITNESS_SIMILARITY, _body, _holds, _known_text, _len_close, _page_similarity, _words as _text_words
from blackwall.proof.boolean import TRUE_ADDS_NOTHING
from blackwall.proof.kinds import _RUN, _echoed, _oast_unpolled, _same_answer

# -- retest: replay a PROVEN finding's proof after a fix ------------------------------------------------------------
# Three verdicts. ``still_vulnerable``: the proof passes again. ``fixed`` needs all four of: (1) every replay answered
# with the status class its stored flow got (no error, no 5xx, no new 401 / 403, no redirect where there was a page, a
# redirect to the same place where there was one, no truncated answer); (2) the evidence the proof stands on cleanly
# gone, confirmed by a second observation (``_confirm``); (3) a WITNESS: a replay of a flow the fix does not touch that
# answers as it did when it was stored (same status, body length within 5 %, same Location, and the same page: at least
# ``WITNESS_SIMILARITY`` of its pieces once dynamic values are masked), so the session is alive and no login / WAF /
# rate-limit page stands in for the target (``_witness_problem``). No witness, no "fixed"; (4) the answer to the payload
# is a page of this site too, not one that a filter may give for this payload only (``_strange_answer``).
# ``inconclusive``: anything else. "fixed" means only that THIS proof no longer passes, not that the vulnerability
# class is closed on the target.
VERDICTS = ("still_vulnerable", "fixed", "inconclusive")
WITNESS_TOL = 0.05          # a witness's body length may differ this much from its stored answer (tokens, dates)


_NOTE_SESSION = ("the stored requests carry the session of the day the finding was proven; pass session_from_flow_id "
                 "(a fresh flow of the same origin whose Cookie / Authorization / CSRF headers replace the finding's "
                 "own session) and retest again")
_AUTH = ("cookie", "authorization")
_TRUE_READS_OTHERWISE = ("When the finding was proven it did match. Either the whole value is taken as plain text now (what a "
                         "parameterised query does: that is a fix) or a filter blocks the payload: the answers do not tell "
                         "which, so look at the code or at the page")


# Names that are always a token bound to a session (an anti-CSRF token, ViewState), matched against the words of the
# name (``_words``) joined with "_": state=open or max_tokens=5 must not keep a real fix from ever being "fixed"
_TOKEN_NAME = re.compile(r"csrf|xsrf|authenticity|nonce(?:_|$)|viewstate|view_state(?:_|$)|"
                         r"(?:^|_)(?:sess(?:ion)?_?key|form_?key|crumb)(?:_|$)")
# Session headers that session_from_flow_id does not replace
_KEPT_TOKENS = frozenset({"x-api-key", "x-auth-token", "x-access-token", "x-session-id", "x-session"})


def _words(name: str) -> list[str]:
    """The words of a parameter / header name, lower case: "RequestVerificationToken", "us_state", "meta.maxTokens"."""
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", name)]


def _random_looking(value: str) -> bool:
    """No word(s), number, date or other short value: 8 or more characters with letters and digits, or 16 or more
    letters in a row."""
    return bool(re.search(r"[A-Za-z]{16}", value)) or (
        len(value) >= 8 and bool(re.search(r"[A-Za-z]", value)) and bool(re.search(r"[0-9]", value)))


def _is_token(name: str, values, header: bool = False) -> bool:
    """A parameter (``header``: a header) that is likely bound to a session, by whole words of its name; where the
    name is an ordinary word too (state=open, token_count=5) also by its value. No known value: by the name alone."""
    words = _words(name)
    if _TOKEN_NAME.search("_".join(words)):
        return True
    if words and words[-1].endswith("token"):            # token=, access_token=, formtoken=; not token=BTC, token=500
        return not values or any(len(v) > 4 and v.lower() != "false" for v in values)
    if any("token" in w for w in words) or "state" in words or (header and "session" in words):
        return not values or any(_random_looking(v) for v in values)
    return False


def retest_schedule(proof: dict) -> list[int]:
    """The most replays one retest sends: the proof's schedule, twice for ``oast`` (two fresh-label rounds). The
    confirmations of the other kinds fit inside their schedule (the proof stops early when the evidence is gone);
    a session witness (``needs_session_witness``) is planned by the caller on top, the same request without its
    session by ``plan`` (``with_session`` puts it in the rows)."""
    return schedule(proof) * (2 if proof["kind"] == "oast" else 1)


def needs_session_witness(proof: dict, rows: dict) -> bool:
    """The proof has no flow of the finding's own identity that a fix leaves alone (an access-mode replay_marker, an
    oast) and that identity carries a session: the session flow of ``session_from_flow_id`` is the only witness."""
    k = proof["kind"]
    return (k == "oast" or (k == "file_read" and not proof.get("control_flow_id")) or (k == "replay_marker" and not proof.get("reflection"))) and bool(
        _session_identity(rows[primary_flow(proof)]))


def _changed_param(proof: dict, rows: dict) -> Optional[str]:
    """The one parameter a differential / timing proof changes (``query:id``, ``cookie:TrackingId``, ...), None for
    other kinds or when its flows no longer differ in exactly one value."""
    k = proof["kind"]
    if k == "file_read":
        at = fileread.locate(rows[proof["flow_id"]]).param
        return at if at.partition(":")[0] not in ("path", "header") else None
    if k == "differential":
        a, b = proof["original_flow_id"], proof["true_flow_ids"][0]
    elif k == "timing":
        a, b = proof["baseline_flow_id"], proof["flow_id"]
    else:
        return None
    ch, _ = one_param_variant(rows[a], rows[b], cookies=True)
    return ch[0] if ch else None


def _still_one_param(proof: dict, rows: dict) -> Optional[str]:
    """Why the flows of a differential / timing proof are no longer the base request with ONE value changed (a
    session replaced in a way that dropped the payload would make every variant the same request: the evidence
    would look gone, a false "fixed"). None when they are, or for other kinds."""
    k = proof["kind"]
    if k == "differential":
        base, others = proof["original_flow_id"], [*proof["true_flow_ids"], *proof["false_flow_ids"]]
    elif k == "timing":
        base, others = proof["baseline_flow_id"], [proof["flow_id"], proof["double_flow_id"]]
    elif k == "file_read":
        try:
            fileread.locate(rows[proof["flow_id"]])
        except ProofError as exc:
            return str(exc)
        return None
    else:
        return None
    names = set()
    for i in others:
        ch, why = one_param_variant(rows[base], rows[i], cookies=True)
        if not ch:
            return f"flow {i} is no longer flow {base} with one value changed ({why})"
        names.add(ch[0])
    if proof.get("control_flow_id") and control_param(proof, rows) in (None, *names):
        return f"flow {proof['control_flow_id']} is no longer the double-delay flow with one other value changed"
    if (why := session_control(proof, rows)):
        return why
    return None if len(names) == 1 else "the variants no longer change the same parameter"


def with_session(proof: dict, rows: dict, sess_row) -> tuple[dict, list[str]]:
    """``rows`` (copies) with a fresh session: every proof flow whose session identity is the primary flow's (the
    identity that showed the bug) gets the session headers of ``sess_row`` (Cookie, Authorization, CSRF/XSRF: the
    rule of send_request's / run_authz's session_from_flow_id) in place of ALL its own session headers. A flow of
    another identity (the control of an access proof) keeps its own. -> (rows, header names; never values). A row
    whose own CSRF / token headers have no fresh value carries their names as ``_stale`` (``_stale_token``). When
    ``sess_row`` will be the witness, the rows also hold it without its session, under its negative id.
    ``sess_row`` must be on the primary flow's origin (checked by the caller). Raises ProofError when it carries no
    Cookie / Authorization, when the finding's own request has no session to refresh, when it is the session of
    another identity of this proof (a control), or when it lacks a Cookie / Authorization the finding's requests
    carry (an old and a new session would be mixed)."""
    from blackwall import authz
    sid = _col(sess_row, "id")
    got = authz.extract_session_headers(_headers_of(sess_row))
    names = {k.lower() for k, _ in got}
    if not names & set(_AUTH):
        raise ProofError(f"session_from_flow_id={sid}: the flow carries no Cookie/Authorization header")
    # a differential / timing proof whose value is a COOKIE: that cookie is the parameter under test, not part of
    # the session. Every flow keeps its own value of it (else the payload is gone, all variants are the same request
    # and the evidence looks gone: a false "fixed"); only the other session headers / cookies are refreshed
    # (and the one the control of a bare delay changes: the payload is there)
    inj = [x.split(":", 1)[1] for x in (_changed_param(proof, rows), control_param(proof, rows)) if x and x.startswith("cookie:")]
    shown = ", ".join(inj)
    ident = _session_identity(rows[primary_flow(proof)], inj)
    if not ident:
        raise ProofError("the finding's own request carries no session (no Cookie / Authorization / identity header"
                         + (f" besides the cookie {shown} the payload is in" if inj else "") +
                         "): there is no session to refresh, retest without session_from_flow_id")
    mine = _session_identity(sess_row, inj)
    if inj and _cookies_of(sess_row) is None:
        raise ProofError(f"session_from_flow_id={sid}: its Cookie header cannot be split into plain name=value pairs "
                         f"(several Cookie headers, a cookie named twice, a piece without a name or a quoted value): "
                         f"the engine would have to rewrite it to keep the injected cookie {shown} in it. Give a flow "
                         f"with a plain Cookie header")
    if inj and not mine:
        raise ProofError(f"session_from_flow_id={sid} carries no session besides the cookie {shown}, which is the "
                         f"parameter this proof injects into (each flow keeps its own value of it): there is nothing "
                         f"to refresh, retest without session_from_flow_id")
    people = [sess_row, *(r for r in rows.values() if _session_identity(r, inj) not in (ident, {}))]
    for i, r in rows.items():
        other = _session_identity(r, inj)
        if other != ident and other and (other == mine or shared_login(r, sess_row, inj, people)):
            raise ProofError(f"session_from_flow_id={sid} carries the session of flow {i}, another identity of this "
                             f"proof (the control or the data owner): a retest as that identity would always look "
                             f"fixed. Give a flow of the identity that showed the bug")
    out = {}
    for i, r in rows.items():
        d = dict(r)
        if _session_identity(r, inj) == ident:
            own = authz.extract_session_headers(_headers_of(r))
            lack = sorted({k for k, _ in own if k.lower() in _AUTH and k.lower() not in names}, key=str.lower)
            if lack:
                raise ProofError(f"the finding's requests carry {', '.join(lack)} but session_from_flow_id={sid} does "
                                 f"not: an old and a new session would be mixed. Give a flow with the same session "
                                 f"headers")
            drop = {k.lower() for k, _ in own}
            hs = [[k, v] for k, v in _headers_of(r) if k.lower() not in drop and k.lower() not in names]
            new = [[k, v] for k, v in got]
            for name in inj:
                mine_val = next((v for k, v in (_cookies_of(r) or []) if k == name), None)
                ck = [n for n, (k, _v) in enumerate(new) if k.lower() == "cookie"]
                if mine_val is None or len(ck) != 1:
                    raise ProofError(f"flow {i} or session_from_flow_id={sid} has no single Cookie header to keep "
                                     f"the injected cookie {name} in")
                fresh = _set_cookie({"req_headers": json.dumps(new)}, name, mine_val)
                new = json.loads(fresh["req_headers"]) if fresh else \
                    [[k, (v + "; " if v.strip() else "") + f"{name}={mine_val}" if n == ck[0] else v]
                     for n, (k, v) in enumerate(new)]
            d["req_headers"] = json.dumps(hs + new)
            fresh_vals = {k.lower(): v for k, v in _headers_of(sess_row)}
            d["_stale"] = sorted({k for k, _ in own if k.lower() not in names} | {
                k for k, v in _headers_of(r) if k.lower() not in drop and fresh_vals.get(k.lower()) != v and (
                    k.lower() in _KEPT_TOKENS or _is_token(k, (v,), header=True))
                and not (proof["kind"] == "oast" and proof["oast_id"] in v.lower())})
        out[i] = d
    if (why := _still_one_param(proof, out)):
        raise ProofError(f"with the session of session_from_flow_id={sid} the proof would not test the same "
                         f"payload any more ({why}): retest without session_from_flow_id")
    if needs_session_witness(proof, out) and plain_read(sess_row):
        out[-int(sid)] = _as_guest(sess_row)
    return out, sorted(names)


def _as_guest(sess_row) -> dict:
    """The session flow without its session. An X-Api-Key next to a Cookie / Authorization stays: it is often the
    application's own key, the same for every visitor, and without it even a dead session is answered differently."""
    d = _as_identity(sess_row, None, _WITNESS_AS_GUEST)
    hs = _headers_of(sess_row)
    if any(k.lower() in _AUTH for k, _ in hs):
        d["req_headers"] = json.dumps(json.loads(d["req_headers"]) + [[k, v] for k, v in hs if k.lower() == "x-api-key"])
    return d


def _cls(code) -> Optional[int]:
    return None if code is None else int(code) // 100


def _location(headers) -> Optional[str]:
    if isinstance(headers, str):
        try:
            headers = json.loads(headers)
        except ValueError:
            headers = []
    for kv in headers or []:
        if len(kv) == 2 and str(kv[0]).lower() == "location":
            return urlsplit(str(kv[1])).path or "/"
    return None


def _answer_problem(seen: list[tuple[int, dict]], rows: dict, fresh_session: bool) -> Optional[str]:
    """Why the replays do not show a target that answered as it did when the finding was proven (None: they do).
    Compared per flow with the status its stored request got."""
    for fid, d in seen:
        code = d.get("status_code")
        if code is None:
            return (f"the replay of flow {abs(fid)} got no response ({_scrub(str(d.get('error') or 'no response'))}): the "
                    f"target was not reached, so nothing can be said about a fix")
        notes = [n for n in (d.get("session_notes") or []) if isinstance(n, str)]
        if any("truncated" in n or "still open" in n for n in notes):
            return f"the answer to the replay of flow {abs(fid)} was cut short (truncated): a partial body says nothing about a fix"
        if fid < 0:
            continue        # a request the proof builds itself (the owner's view as the exploit identity): no stored
                            # answer; the proof judges it (no response or another kind of answer is a failure there)
        before = _col(rows[fid], "status_code")
        if before is None:
            return (f"the stored request of flow {fid} has no answer to compare with: the engine cannot tell whether the "
                    f"target answers as it did")
        if code >= 500:
            return f"the replay of flow {fid} answered {code} (server error): an error page is not a fix"
        if code in (401, 403) and before not in (401, 403):
            if fresh_session:
                return (f"the replay of flow {fid} answered {code} even with the session of session_from_flow_id (the "
                        f"proven request got {before}): either access is now refused (a possible fix) or that session "
                        f"/ its CSRF token is not valid either; the engine does not tell these apart, check the replay "
                        f"by hand")
            return f"the replay of flow {fid} answered {code} (the proven request got {before}): " + _NOTE_SESSION
        if _cls(code) != _cls(before):
            what = "a redirect (often to a login page)" if _cls(code) == 3 else "another kind of answer"
            return (f"the replay of flow {fid} answered {code} where the proven request got {before}: {what} cannot be "
                    f"told apart from a fix (a changed or expired session, a WAF, another page); check the replay by "
                    f"hand" + ("" if fresh_session else ", or pass session_from_flow_id when the session may be stale"))
        if _cls(code) == 3:
            now, then = _location(d.get("resp_headers")), _location(_col(rows[fid], "resp_headers"))
            if now != then:
                return (f"the replay of flow {fid} redirects to {_scrub(str(now))} where the proven request redirected "
                        f"to {_scrub(str(then))}: another redirect (often a login page) cannot be told apart from a fix")
    return None


def _like_stored(d: dict, row) -> Optional[str]:
    """None when the replay answers as the stored flow did: same status, same Location for a redirect, body length
    within ``WITNESS_TOL``. Else what differs."""
    before = _col(row, "status_code")
    if before is None:
        return "has no stored answer"
    if d.get("status_code") != before:
        return f"answered {d.get('status_code')}, stored {before}"
    if _cls(before) == 3 and _location(d.get("resp_headers")) != _location(_col(row, "resp_headers")):
        return "redirects elsewhere than stored"
    stored = _col(row, "resp_plain")
    if stored is None:
        stored = _col(row, "resp_body")
    if stored is None:
        return "has no stored body to compare with"
    body = _body(d)
    a, b = len(body), len(stored)
    if not _len_close(a, b, WITNESS_TOL):
        return f"answered {a} bytes where it stored {b} (more than {WITNESS_TOL:.0%} apart)"
    sim = _page_similarity(body, stored)
    if sim < WITNESS_SIMILARITY:
        return (f"answered a body of about the stored size but another page: {sim:.0%} of its pieces match the stored "
                f"answer (at least {WITNESS_SIMILARITY:.0%} needed; a login / WAF page can have the same size)")
    return None


def _fields(row) -> dict[str, tuple]:
    """``_params_of`` with the fields of a multipart body too, and JSON strings without their quotes."""
    params = _params_of(row)
    ctype = next((v for k, v in _headers_of(row) if k.lower() == "content-type"), "")
    body = row["req_body"] or b""
    kind, _names = _body_params(ctype, body)
    if kind == "multipart":
        for part in re.split(r"(?:^|\r?\n)--", body.decode("utf-8", "replace")):
            head, _, value = part.replace("\r\n", "\n").partition("\n\n")
            if (m := re.search(r'[;\s]name="?([^";\n]+)', head)):
                params["body:" + m.group(1)] = (*params.get("body:" + m.group(1), ()), value)
    elif kind == "json":
        params = {k: tuple(v.strip('"') if k.startswith("body:") else v for v in vs) for k, vs in params.items()}
    return params


def _stale_token(p: dict, rows: dict) -> Optional[str]:
    """With a fresh session: the token of the OLD session that the finding's own request still carries (a CSRF field
    in its query / body, a token header), None when it has none. The target may refuse such a request with an ordinary
    page (200 "the form has expired", a redirect back), which looks exactly like a fix. A parameter that carries the
    payload is no token."""
    row = rows[primary_flow(p)]
    names = [f"header {k}" for k in _col(row, "_stale") or []]
    if p["kind"] == "replay_marker" and p.get("reflection"):
        ch, _ = one_param_variant(row, rows[p["control_flow_id"]])
        payload = ch[0] if ch else None
    else:
        payload = _changed_param(p, rows)
    names += [k for k, vs in _fields(row).items() if k != payload and _is_token(k.partition(":")[2], vs)
              and not (p["kind"] == "oast" and any(p["oast_id"] in v.lower() for v in vs))]
    return ", ".join(_scrub(n) for n in names) or None


def _token_accepted(p: dict, rows: dict, seen: list) -> bool:
    """A differential / timing proof: its original / baseline carries the same old token, and every replay of it is a
    page (no redirect, not empty) with exactly the stored pieces once dynamic values are masked. A refusal would show
    there, so the token does not matter. Exactly: "the form has expired" can be one line of a large page."""
    if p["kind"] not in ("differential", "timing"):
        return False
    fid = _witness_flows(p, rows)[0][0]
    stored = _col(rows[fid], "resp_plain")
    if stored is None:
        stored = _col(rows[fid], "resp_body")
    ds = [d for i, d in seen if i == fid]
    return bool(ds and stored) and all(_cls(d.get("status_code")) == 2 and _like_stored(d, rows[fid]) is None
                                       and _page_similarity(_body(d), stored) == 1.0 for d in ds)


def _shows_marker(p: dict, row) -> bool:
    """The stored answer of ``row`` holds the proof's marker (the check flow was read after the exploit)."""
    b = _col(row, "resp_plain")
    if b is None:
        b = _col(row, "resp_body")
    return p["marker"] in accounts.shown(bytes(b or b"").decode("utf-8", "replace"), row)


def _witness_flows(p: dict, rows: dict) -> list[tuple[int, bool]]:
    """[(flow, first replay only)] of the proof flows a fix does not touch, each of which must answer as stored (when
    the finding's identity needs no session witness, see ``needs_session_witness``)."""
    k = p["kind"]
    if k == "timing":
        return [(p["baseline_flow_id"], False)]
    if k == "differential":
        return [(p["original_flow_id"], False)]
    if k == "state_change":
        # the control action (a refused one, such as an expired form, is no action) and the first read, before any
        # action. A check flow stored AFTER the exploit shows the changed state: the first read is not like it
        kid, ctl = p["check_flow_id"], (p["control_action_flow_id"], False)
        return [ctl] if _shows_marker(p, rows[kid]) else [(kid, True), ctl]
    if k == "file_read":                         # the same request with an ordinary value; without one there is no witness
        return [(p["control_flow_id"], False)] if p.get("control_flow_id") else []
    if k == "replay_marker":                     # reflection: the benign control; access without a session: the
        if p.get("control_flow_id"):             # control, or (no control given) the owner's own view
            return [(p["control_flow_id"], False)]
        return [(p["owner_flow_id"], False)]
    return [(p["flow_id"], False)]        # oast without a session: its own request answers as before


def _replay_witness(p: dict, rows: dict, rp: Replayer, seen: list, sess_row) -> None:
    """Replay the witness once when the proof stopped before it (inside the planned cost: the proof's schedule has
    it, the session flow is planned by the caller)."""
    if needs_session_witness(p, rows):
        if sess_row is not None and plain_read(sess_row):
            sid = int(sess_row["id"])
            rp.replay(sid, row=sess_row)
            rp.replay(sid, row=rows.get(-sid) or _as_guest(sess_row))
        return
    done = {i for i, _d in seen}
    for fid, _first in _witness_flows(p, rows):
        if fid not in done:
            rp.replay(fid)


def _witness_problem(p: dict, rows: dict, seen: list, sess_row) -> Optional[str]:
    """None when a flow the fix does not touch answered as it did when it was stored (see the table in
    docs/plans/proof.md). Else why there is no witness."""
    pre = "no witness that the target still answers this identity as before (a login, WAF or rate-limit page "
    pre += "looks just like a fix): "
    if needs_session_witness(p, rows):
        if sess_row is None:
            return pre + ("this proof has no request of the finding's identity that a fix leaves alone; pass "
                          "session_from_flow_id (a fresh GET of the same user made with send_request) so the engine "
                          "can replay it as the witness")
        sid = int(sess_row["id"])
        ds = [d for i, d in seen if i == sid]
        if not ds:
            return pre + f"session_from_flow_id={sid} is not a GET without a body, so it is not replayed as a witness"
        if (why := _like_stored(ds[0], sess_row)):
            return pre + f"the session flow {sid} {why}"
        # the stored answer may itself be a login page (a dead session): a page a visitor gets shows no session
        guest = next((d for i, d in seen if i == -sid), None)
        if guest is None or guest.get("status_code") is None or guest["status_code"] >= 500:
            return pre + (f"the session flow {sid} sent without its session got no usable answer, so the engine cannot "
                          f"tell whether that session is logged in")
        if _same_answer(ds[0], guest):
            return pre + (f"the session flow {sid} is answered the same way without any session: that session is not "
                          f"logged in, or the page is public. Give a fresh GET, after a new login, of a page that "
                          f"only a logged-in user sees (its profile, its orders)")
        return None
    whys = []
    if not _witness_flows(p, rows):
        return pre + ("this proof was recorded without control_flow_id (the same request with an ordinary value), the only "
                      "request a fix leaves alone. Check the replays by hand")
    for fid, first in _witness_flows(p, rows):
        ds = [d for i, d in seen if i == fid][:1 if first else None]
        if not ds:
            whys.append(f"flow {fid} was not replayed")
            continue
        why = next((w for d in ds if (w := _like_stored(d, rows[fid]))), None)
        if why:
            whys.append(f"flow {fid} {why}")
    return pre + "; ".join(whys) if whys else None


def _strange_answer(p: dict, rows: dict, seen: list, proven: Optional[dict]) -> Optional[str]:
    """Why the answer to the payload is no sign of a fix: at most half of its text was in the answers stored with the finding
    or is in the witness's answer now. A filter that stops only this payload answers like that, and the witness, which carries
    no payload, does not show it. None for an access proof: its request is an ordinary one, there is no payload to stop."""
    k = p["kind"]
    if k == "replay_marker" and not p["reflection"]:
        return None
    pay = [*p["true_flow_ids"], *p["false_flow_ids"]] if k == "differential" else [
        p[x] for x in {"timing": ("flow_id", "double_flow_id"), "state_change": ("action_flow_id",)}.get(k, ("flow_id",))]
    base = rows.get(p.get({"timing": "baseline_flow_id", "differential": "original_flow_id", "replay_marker": "control_flow_id"}.get(k)))
    before = list(rows.values())
    if k == "file_read":
        at = fileread.locate(rows[p["flow_id"]]).param
        before += fileread.missing_before(rows[p["flow_id"]], (proven or {}).get("replay_flow_ids") or [])

    def sent(row) -> list[str]:
        """The payload in ``row``, which a page may repeat (escaped now, or for a file with another name)."""
        ch = one_param_variant(base, row, cookies=True)[0] if base is not None else None
        vals = fileread_local.value_of(row, at) if k == "file_read" else [_echoed(base, row, ch)[0]] if ch else []
        vals += [p["marker"]] if k == "replay_marker" else []
        return [x for x in dict.fromkeys(x for v in vals for x in (v, unquote(v))) if 4 <= len(x) <= 1000]
    known = [_text_words(fileread.stored_answer(r), sent(r)) for r in before]
    for fid, first in _witness_flows(p, rows):
        known += [_text_words(_body(d), []) for i, d in seen if i == fid and fid not in pay][:1 if first else None]
    for i, d in seen:
        if abs(i) in pay and (share := _known_text(_text_words(_body(d), sent(d["_row"])), known)) <= 0.5:
            return (f"the evidence is gone, but the payload gets another page now (flow {d.get('id')}, a replay of flow {abs(i)}). It "
                    f"may be the block page of a filter that stops only this payload: then another one may still work. A fix that "
                    f"refuses the value can look the same, so a human should look at that answer ({share:.0%} of its text was "
                    f"there when the finding was proven or is in the answer without the payload; more than half is needed)")
    return None


def _confirm(p: dict, rp: Replayer, seen: list, res: dict) -> tuple[str, str]:
    """The evidence was gone in the proof run: confirm it with a second observation of the same kind.
    -> (verdict, reason)."""
    kind = p["kind"]
    if kind == "replay_marker":
        fid, marker = p["flow_id"], p["marker"]
        if sum(1 for i, _d in seen if i == fid) < 2:
            rp.replay(fid)                                     # the proof stopped at the first miss: look once more
        mine = [d for i, d in seen if i == fid]
        if any(d.get("status_code") is not None and _holds(d, marker) for d in mine):
            return "inconclusive", (f"the marker was in {sum(_holds(d, marker) for d in mine)} of {len(mine)} replays "
                                    f"of flow {fid}: unstable, neither proven nor gone")
        what = "verbatim (unencoded) " if p["reflection"] else ""
        oid = None if p["reflection"] else p.get("owner_flow_id")
        if oid:
            # the marker is the owner's data: it may simply have changed (a new secret, a renamed order). Only when
            # the owner still sees it can its absence for the exploit identity mean a fix
            own = [d for i, d in seen if i == oid] or [rp.replay(oid)]
            o = own[-1]
            if o.get("status_code") is None or not _holds(o, marker):
                return "inconclusive", (f"the marker is no longer in the replays of flow {fid}, but the owner's own view "
                                        f"(flow {oid}) does not show it either: the owner's data changed (or the target "
                                        f"no longer answers the owner as before), the marker is no longer valid, so its "
                                        f"absence says nothing about a fix (record a new proof with the owner's current "
                                        f"data)")
        return "fixed", f"the marker is no longer {what}in the response body of {len(mine)} replays of flow {fid}"
    if kind == "oast":
        if (why := _oast_unpolled(seen[-1][1].get("_sent_at", 0.0))):
            return "inconclusive", why
        again = _RUN["oast"](p, rp, any_label=True)            # a second round with its own fresh label
        if again.get("passed"):
            return "still_vulnerable", ("an OAST interaction came for the second round's fresh label (none in the "
                                        f"first): {again['reason']}")
        if not again.get("gone"):
            return "inconclusive", f"second OAST round: {again['reason']}"
        if (why := _oast_unpolled(seen[-1][1].get("_sent_at", 0.0))):
            return "inconclusive", why
        return "fixed", (f"no OAST interaction in two rounds, each with its own fresh label, after re-sending flow "
                         f"{p['flow_id']} (it answered both times)")
    if kind == "timing":
        dur = lambda fid: [(d.get("duration_ms") or 0.0) / 1000.0 for i, d in seen if i == fid]   # noqa: E731
        base, pay = dur(p["baseline_flow_id"]), dur(p["flow_id"]) + dur(p["double_flow_id"])
        d = p["min_delay_s"]
        if len(base) < 3 or len(pay) < 6:
            return "inconclusive", res["reason"]
        gap = max(pay) - max(base)
        if gap >= 0.5 * d:
            return "inconclusive", (f"the slowest payload replay was {gap:.2f} s over the slowest baseline (proven needs "
                                    f">= {0.8 * d:.2f} s on every one, gone needs < {0.5 * d:.2f} s on every one): "
                                    f"unstable, neither proven nor gone")
        return "fixed", (f"none of the 6 payload / double-delay replays (3 rounds) was delayed: the slowest was "
                         f"{gap:+.2f} s against the slowest baseline ({max(base):.2f} s), under {0.5 * d:.2f} s "
                         f"(0.5 x {d:g} s)")
    if kind == "file_read":
        fid = p["flow_id"]
        at = fileread.locate(rp.rows[fid])
        d = rp.replay(fid)
        cid = p.get("control_flow_id")
        control = [fileread.stored_answer(rp.rows[cid]), *(_body(x) for i, x in seen if i == cid)] if cid else []
        if fileread.new_traces(_body(d), control) or any(
                v for k, v in fileread.contents(_body(d), at.os, fileread.FILES[at.file]).items() if k != "live"):
            return "inconclusive", f"the file was gone from one replay of flow {fid} and there in the next: neither proven nor gone"
        return "fixed", (f"two replays of flow {fid} no longer show {fileread.shown(fileread.FILES[at.file], at.os)}, and none of the "
                         f"other files the engine asked for came back")
    if kind == "differential":
        return "fixed", ("two stable rounds: the false variants now answer like the original and the true ones "
                         f"({res['reason']})")
    # state_change: the exploit action did not produce the marker on the first read after it; read once more
    kid = p["check_flow_id"]
    d = rp.replay(kid)
    if d.get("status_code") is not None and _holds(d, p["marker"]):
        return "inconclusive", ("the marker was not in the first read after the exploit action but showed in the next: "
                                "a late consequence, neither proven nor gone")
    return "fixed", (f"after the control action and the exploit action (flow {p['action_flow_id']}) two reads of flow "
                     f"{kid} do not show the marker")


def _summary(seen: list[tuple[int, dict]]) -> list[dict]:
    """A short, value-free summary of what the target answered: per replay the stored flow it re-sent, its own
    History flow id, the status, the body size and the time. No headers, no bodies."""
    out = []
    for fid, d in seen[:30]:
        e = {"of": abs(fid), "flow_id": d.get("id"), "status": d.get("status_code"),
             "bytes": len(_body(d)), "ms": round(float(d.get("duration_ms") or 0.0))}
        if fid < 0:                 # a request the engine built from that flow (not the stored request itself)
            e["built"] = d.get("_label") or "a request the engine built from this flow"
        out.append(e)
    return out


def _retest_smuggling(proof: dict, rows: dict, stopped: Optional[Callable[[], str]], built) -> dict:
    """``retest`` of a smuggling proof. Its own controls are the witness (an ordinary page, an unknown path and the same body
    without the ambiguity). "fixed": in all attack rounds the request behind got its own answer, no other answer was wrong at
    any time, and the attack itself got the very status it had when it was stored (else: a fix or a block page)."""
    rp = Replayer(rows, None, SMUGGLING_RETEST_CAP_S, {}, proof, stopped)
    try:
        res = _RUN["smuggling"](proof, rp, built=built, every=True)
        before = _col(rows[proof["flow_id"]], "status_code")
        if res.get("passed"):
            verdict, reason = "still_vulnerable", f"the proof passes again: {res['reason']}"
        elif not res.get("gone"):
            verdict, reason = "inconclusive", f"the proof did not pass, but not because its evidence is gone: {res['reason']}"
        elif any(s != before for s in res["outer_statuses"]):
            verdict, reason = "inconclusive", (f"no hidden request was answered, but the attack itself is answered "
                                               f"{', '.join(map(str, res['outer_statuses']))} now (stored: "
                                               f"{before}): a fix or a block page, check it by hand")
        else:
            verdict, reason = "fixed", (f"{res['reason']}. This proof no longer passes. Not seen, and not ruled out: a front end with "
                                        f"several connections to the back end that sent the next requests over other ones, a back "
                                        f"end that was not asked this time, another path, framing or spelling")
    except Stop as exc:
        verdict, reason = "inconclusive", f"the retest could not run to the end: {exc}"
    except Exception as exc:  # noqa: BLE001 - as in ``retest``
        verdict, reason = "inconclusive", f"the retest failed unexpectedly ({type(exc).__name__}); nothing was concluded"
    return {"verdict": verdict, "reason": reason, "replay_flow_ids": rp.flow_ids, "responses": rp.answers[:30],
            "requests_sent": rp.sent_cost}


def _retest_script(proof: dict, rows: dict, stopped: Optional[Callable[[], str]], costs, proven: Optional[dict]) -> dict:
    """``retest`` of a script_run proof: all looks again. The witness is the page: it loads as it did for the proof."""
    rp = Replayer(rows, None, cap_for(proof), costs, proof, stopped)
    try:
        res = _RUN["script_run"](proof, rp, before=(proven or {}).get("page_state") or {})
        if res.get("passed"):
            verdict, reason = "still_vulnerable", f"the proof passes again: {res['reason']}"
        elif res.get("gone"):
            verdict, reason = "fixed", (f"{res['reason']}. This proof no longer passes; another payload, parameter or page may still "
                                        f"work")
        else:
            verdict, reason = "inconclusive", f"the proof did not pass, but not because its evidence is gone: {res['reason']}"
    except Stop as exc:
        verdict, reason = "inconclusive", f"the retest could not run to the end: {exc}"
    except Exception as exc:  # noqa: BLE001 - as in ``retest``
        verdict, reason = "inconclusive", f"the retest failed unexpectedly ({type(exc).__name__}); nothing was concluded"
    return {"verdict": verdict, "reason": reason, "replay_flow_ids": rp.flow_ids, "responses": rp.answers[:30],
            "requests_sent": rp.sent_cost}


def retest(proof: dict, rows: dict, send: Optional[Callable] = None, costs: Optional[dict[int, int]] = None,
           fresh_session: bool = False, sess_row=None, stopped: Optional[Callable[[], str]] = None, built=None,
           proven: Optional[dict] = None) -> dict:
    """Replay a proven finding's proof (``rows``: already checked, a fresh session already in them) and judge it.
    ``proven``: the finding's proof result.
    ``sess_row``: the session_from_flow_id flow (replayed once as the witness when the proof needs it).
    ``stopped``: why the agent it runs for may send no more ("" = it may), asked before every replay.
    -> {verdict, reason, replay_flow_ids, responses, requests_sent}. Never raises for an expected failure."""
    if proof["kind"] == "smuggling":
        return _retest_smuggling(proof, rows, stopped, built)
    if proof["kind"] == "script_run":
        return _retest_script(proof, rows, stopped, costs, proven)
    seen: list[tuple[int, dict]] = []
    inner = send or replay._engine_send

    def rec(row, timeout):
        t = time.time()
        d = inner(row, timeout)
        d["_sent_at"], d["_row"] = t, row
        if isinstance(row, dict) and row.get("_label"):
            d["_label"] = row["_label"]
        seen.append((int(row["id"]), d))
        return d

    look = dict(rows)
    if sess_row is not None:
        look.setdefault(int(sess_row["id"]), sess_row)
    cap = cap_for(proof) + (OAST_WAIT_S + REQUEST_TIMEOUT_S if proof["kind"] == "oast" else 0)
    rp = Replayer(rows, rec, cap, costs, proof, stopped)
    if (why := _still_one_param(proof, rows)):           # never replay a proof whose payload is gone: false "fixed"
        return {"verdict": "inconclusive", "reason": f"the proof's flows no longer carry its payload: {why}",
                "replay_flow_ids": [], "responses": [], "requests_sent": 0}
    try:
        res = _RUN[proof["kind"]](proof, rp, **({"any_label": True} if proof["kind"] == "oast" else {}))
        if res.get("passed"):
            verdict, reason = "still_vulnerable", f"the proof passes again: {res['reason']}"
        elif (why := _answer_problem(seen, look, fresh_session)):
            verdict, reason = "inconclusive", why
        elif not res.get("gone"):
            # (how to write a payload is no advice for one that has passed)
            why = res["reason"].replace(TRUE_ADDS_NOTHING, _TRUE_READS_OTHERWISE)
            verdict, reason = "inconclusive", f"the proof did not pass, but not because its evidence is gone: {why}"
        else:
            verdict, reason = _confirm(proof, rp, seen, res)
            if verdict == "fixed" and fresh_session and (tok := _stale_token(proof, rows)) \
                    and not _token_accepted(proof, rows, seen):
                verdict, reason = "inconclusive", (
                    f"the evidence is gone, but the finding's own request (flow {primary_flow(proof)}) still carries a "
                    f"token of the old session ({tok}), which session_from_flow_id does not replace: the target may have "
                    f"refused the request for that token, which looks just like a fix. Send the request again with a "
                    f"token of the new session and check it by hand (or record a new proof)")
            if verdict == "fixed":
                _replay_witness(proof, rows, rp, seen, sess_row)
            if verdict != "still_vulnerable" and (why := _answer_problem(seen, look, fresh_session)):
                verdict, reason = "inconclusive", why
            elif verdict == "fixed" and (why := _witness_problem(proof, rows, seen, sess_row)
                                         or _strange_answer(proof, rows, seen, proven)):
                verdict, reason = "inconclusive", why
    except Stop as exc:
        verdict, reason = "inconclusive", f"the retest could not run to the end: {exc}"
    except Exception as exc:  # noqa: BLE001 — counted, refunded and audited by the caller, never a 500
        verdict, reason = "inconclusive", f"the retest failed unexpectedly ({type(exc).__name__}); nothing was concluded"
    if verdict == "fixed":
        if sess_row is not None:
            reason += (f"; the verdict rests on flow {sess_row['id']} (session_from_flow_id) belonging to the same user "
                       f"as the finding's own requests: the engine cannot tell users apart")
        reason += ("; this proof no longer passes, which does not mean the vulnerability class is closed on the "
                   "target (another parameter, path or payload may still work)")
    return {"verdict": verdict, "reason": reason, "replay_flow_ids": rp.flow_ids, "responses": _summary(seen),
            "requests_sent": rp.sent_cost}
