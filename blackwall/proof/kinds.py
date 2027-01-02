"""Running a proof: one function per proof kind, the table that selects it and ``run``."""
from __future__ import annotations

import html
import json
import random
import re
import sqlite3
import time
from typing import Any, Callable, Optional
from urllib.parse import quote, quote_plus, unquote_plus

from blackwall import active
from blackwall.proof.base import CONTROL_TRIES, MAX_BODY, OAST_WAIT_S, ProofError, Stop
from blackwall.proof.spec import _STATE_KEYS, STATE_READS, cap_for
from blackwall.proof.flows import (
    _body_params, _headers_of, _inserted, _params_of, _plain_value, _scrub, _session_identity, _shown, describe_diff,
    describe_state_diff, one_param_variant,
)
from blackwall.agentpolicy import accounts
from blackwall.proof.boolean import PROBE_ROUNDS, TRUE_ADDS_NOTHING, _diff_info, _probe_rows
from blackwall.proof.checks import OWNER_HOWTO, OWNER_REQUIRED
from blackwall.proof.delay import control_param, engine_control
from blackwall.proof.markers import other_charset
from blackwall.proof.planning import _browser_rows, _owner_rows
from blackwall.proof.replay import (
    GONE, NOT_RUN, REWRITTEN, Replayer, Rewritten, WITNESS_SIMILARITY, _body, _fail, _failed, _holds, _len_close, _ok, _page_similarity, _text,
)
from blackwall.proof.smuggle_run import run_smuggling
from blackwall.proof.fileread_run import run_file_read
from blackwall.proof.scriptrun_run import run_script_run

_rng: Any = random.SystemRandom()       # the literals of the engine's own probe (tests put a seeded Random here)


# -- the four proofs -----------------------------------------------------------------
def _is_html(d: dict) -> bool:
    """The answer declares a markup type a browser runs scripts in and is drawn at all, not a redirect or a download
    (both rules are shared with the active scanner). With several Content-Type headers each must be such a type: which
    one counts is the browser's choice."""
    hs = d.get("resp_headers") or []
    types = _content_types(d)
    return bool(types) and all(map(active.html_type, types)) and not active.not_rendered(d.get("status_code"), hs)


def _content_types(d: dict) -> list[str]:
    return [str(v) for k, v in d.get("resp_headers") or [] if str(k).lower() == "content-type"]


# Charsets in which every ASCII byte is the character the engine reads. In another one (UTF-16, ISO-2022-JP, Shift_JIS)
# the browser may see other markup.
_ASCII_CHARSET = re.compile(r"utf-?8|(?:us-)?ascii|iso-?8859-(?:[1-9]|1[0134-6])|latin-?1|(?:windows-|cp)125[0-8]|"
                            r"windows-874|tis-620|koi8-[ru]|ibm866|cp866|macintosh|x-mac-cyrillic", re.I | re.A)
_CHARSET = re.compile(r"charset\s*=[\s\"']*([^\s\"';]*)", re.I | re.A)


def _other_charset(d: dict) -> str:
    """Why the browser may read other characters than the engine ("" if not): a UTF-16 byte order mark (it wins over
    the header) or a charset in a Content-Type header that is not known to be ASCII-compatible. A charset named only
    in the page is not looked at."""
    if _body(d)[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "starts with a UTF-16 byte order mark"
    names = [n for t in _content_types(d) for n in _CHARSET.findall(t) if n]
    bad = next((n for n in names if not _ASCII_CHARSET.fullmatch(n)), None)
    return f"is in the charset {_scrub(bad)[:40]!r}" if bad else ""


def _no_breakout(text: str, marker: str) -> str:
    """Why the verbatim echo of ``marker`` proves no XSS ("" if it does): none of its occurrences changes how
    the page is parsed where it lands (shared with the active scanner's context parser). A javascript: URL is never
    proven: whether a browser runs it depends on the whole page, so a human opens it."""
    broke, ctxs = active.reflection_breaks_out(text, marker, runs=True)
    if broke or not ctxs:
        return ""
    if active.reflection_breaks_out(text, marker)[0]:
        if re.search(r"script:|\bsrcdoc\s*=", marker, re.I):
            return ("the marker came back verbatim, but in the text of the page it only brings a javascript: URL or an "
                    "iframe's srcdoc, which the engine does not judge: whether a browser runs it depends on the whole "
                    "page. A human should open the page in a browser, or use a marker with an event handler (<img src=x "
                    "onerror=alert(1)>) or a <script> element")
        return ("the marker came back verbatim, but in the text of the page it only brings a tag that runs nothing: a "
                "sanitizer may let harmless tags such as <b> through on purpose, so this does not prove XSS. Use a "
                "marker that can run script: a tag with an event handler (<img src=x onerror=alert(1)>) or a <script> "
                "element")
    where = "; ".join(f"{active.describe_xss_context(c)} (e.g. a marker ending in {active.xss_breakout_hint(c)!r})"
                      for c in ctxs)
    url = ""
    if "script:" in marker.lower() or any(c.attr in ("src", "href", "action", "formaction") for c in ctxs):
        url = (". A javascript: URL can run without leaving its place, but the engine does not judge that: record it "
               "without a proof (a candidate) and a human should open the page in a browser (and click, if it is a link)")
    return (f"the marker came back verbatim, but where it lands none of its characters changes how the page is "
            f"parsed, so the echo alone does not prove XSS: it lands in {where}. A quote only counts inside a value or "
            f"a JS string opened with the same quote (and not escaped with \\); < only where a tag can start (not in "
            f"<textarea>, <title>, <style>, <noscript>, a comment or a JS string). Use a marker that leaves the context it lands "
            f"in{url}")


def _in_other_charset(marker: str, d: dict) -> str:
    return other_charset(marker, _body(d)[:MAX_BODY], d.get("resp_headers"))


def _replay_marker(p: dict, rp: Replayer) -> dict:
    fid, cid, marker = p["flow_id"], p.get("control_flow_id"), p["marker"]
    oid = None if p["reflection"] else p.get("owner_flow_id")
    refl = p["reflection"]
    mode = "reflection" if refl else "access"
    diff = describe_diff(p, rp.rows)
    extra = {"mode": mode, "diff": diff}
    if not refl and not oid:                      # an old stored proof reaches here only past the checks: never
        return _fail(OWNER_REQUIRED, rp) | extra
    if refl and not cid:
        return _fail("proof.control_flow_id is required", rp) | extra
    if oid:
        extra["owner_flow_id"] = oid
    anon = not _session_identity(rp.rows[fid])
    built = _owner_rows(p, rp.rows) if oid else []
    for n in (1, 2):
        d = rp.replay(fid)
        if (err := _failed(d)):
            return _fail(f"replay {n} of flow {fid} got no complete response: {err}", rp) | extra
        if not _holds(d, marker):
            if (why := _in_other_charset(marker, d)):          # it is there: not GONE
                return _fail(f"the response of replay {n} of flow {fid} {why}", rp) | extra
            return _fail(f"marker not found in the response body of replay {n} of flow {fid}", rp) | extra | GONE
        if refl and active.not_rendered(d.get("status_code"), d.get("resp_headers")):
            return _fail(f"the response of flow {fid} is a redirect (3xx with Location), a download (a Content-Disposition "
                         f"that is not inline) or a status without a page (204, 205, 304, 407): a browser never renders that body, so an echo in it is not XSS", rp) | extra
        if refl and not _is_html(d):
            return _fail(f"the response of flow {fid} is not text/html: an echo in JSON / plain text is not XSS", rp) | extra
        if refl and (why := _other_charset(d)):
            return _fail(f"the response of flow {fid} {why}: a browser may read other markup than the engine, so the "
                         f"echo alone does not prove XSS; a human should open the page in a browser", rp) | extra
        if refl and (why := _no_breakout(_text(d), marker)):
            return _fail(f"replay {n} of flow {fid}: {why}", rp) | extra
        if cid:
            c = rp.replay(cid)
            if (err := _failed(c)):
                return _fail(f"control replay {n} of flow {cid} got no complete response: {err}", rp) | extra
            if _holds(c, marker):
                if refl:
                    return _fail(f"marker also found in the control flow {cid} replay {n}: it does not depend on the "
                                 f"payload", rp) | extra
                return _fail(f"marker also found in the control flow {cid} replay {n}: the control identity sees this "
                             f"data too. Either every logged-in user sees it (then there is no access bug to prove: "
                             f"it stays a candidate) or the control is an account that is meant to see it (the "
                             f"owner, an admin, a member of the same team): give a control identity that must not "
                             f"see it", rp) | extra
            if d["status_code"] // 100 != c["status_code"] // 100:
                return _fail(f"exploit and control answered {d['status_code']} and {c['status_code']}: a control must "
                             f"be the same kind of answer (a missing object or a login page proves nothing)", rp) | extra
        if oid:
            # (1) the marker is the OWNER's data: the owner's own view shows it; (3) it is not the exploit
            # identity's own data: the same view, asked with the exploit identity's session, does not show it
            o = rp.replay(oid)
            if (err := _failed(o)):
                return _fail(f"owner replay {n} of flow {oid} got no complete response: {err}", rp) | extra
            if not _holds(o, marker):
                if (why := _in_other_charset(marker, o)):
                    return _fail(f"replay {n} of the owner flow {oid} {why}", rp) | extra
                return _fail(f"marker not found in replay {n} of the owner flow {oid}: the owner's own view must show "
                             f"the data the exploit reveals. " + OWNER_HOWTO, rp) | extra
            oa = rp.replay(oid, row=built[1])
            if (err := _failed(oa)):
                return _fail(f"the owner flow {oid} sent with the exploit identity (round {n}) got no complete response: "
                             f"{err}", rp) | extra
            if _holds(oa, marker):
                return _fail(f"the owner flow {oid} sent with the exploit identity's session (round {n}) shows the "
                             f"marker too: this data appears to belong to the identity that requests it (its own view "
                             f"shows it), so seeing it is no access bug. " + OWNER_HOWTO, rp) | extra
            if not anon and oa["status_code"] // 100 != o["status_code"] // 100:
                return _fail(f"the owner flow {oid} answered the owner {o['status_code']} and the exploit identity "
                             f"{oa['status_code']} (round {n}): the exploit identity's own view must be the same kind "
                             f"of answer (a refusal or a login page shows nothing about whose data it is). "
                             + OWNER_HOWTO, rp) | extra
            if n == 1 and cid:
                # Session witness: a session header is not a session (sid=doesnotexist, Bearer x). The owner's view
                # asked as the control identity must be a page of its own (2xx, without the marker) and not the
                # page a visitor without any session gets; the same for the exploit identity.
                oc = rp.replay(oid, row=built[2])
                on = rp.replay(oid, row=built[3])
                for what, x in (("the control identity", oc), ("no session", on)):
                    if (err := _failed(x)):
                        return _fail(f"the owner flow {oid} sent with {what} got no complete response: {err}", rp) | extra
                if oc["status_code"] // 100 != 2:
                    return _fail(f"the owner flow {oid} sent with the control identity's session answered "
                                 f"{oc['status_code']}: " + CONTROL_NOT_LOGGED_IN, rp) | extra
                if _holds(oc, marker):
                    return _fail(f"the owner flow {oid} sent with the control identity's session shows the marker: the "
                                 f"control identity sees this data as its own; the control must be a third account",
                                 rp) | extra
                if _same_answer(oc, on):
                    return _fail(f"the owner flow {oid} answers the control identity's session as it answers a "
                                 f"request without any session: " + CONTROL_NOT_LOGGED_IN, rp) | extra
                if not anon and _same_answer(oa, on):
                    return _fail(f"the owner flow {oid} answers the exploit identity's session as it answers a request "
                                 f"without any session: the exploit identity does not appear to be logged in, so "
                                 f"its access shows nothing a visitor without a session would not get", rp) | extra
    if refl:
        return _ok(f"marker came back verbatim (unencoded, text/html) in both replays of flow {fid} and is absent from "
                   f"control flow {cid} ({diff})", rp, **extra)
    if anon:
        # Without a session there is no "other identity" the data is kept from: a public page (a blog naming its
        # author) shows the owner's data to everyone by design. The replay is recorded, the verdict stays a candidate.
        return _fail(f"the replay held (the marker came back without a session in both replays of flow {fid}, the "
                     f"owner's own view (flow {oid}) shows it and that view without a session does not), but this is "
                     f"access without a session: whether the data is meant to be public the engine cannot decide, a "
                     f"human confirms it. Not proven", rp) | extra | {"replay_held": True}
    for what, i, row in _browser_rows(p, rp.rows):
        x = rp.replay(i, row=row)
        if (err := _failed(x)):
            return _fail(f"flow {i} sent with another User-Agent got no complete response: {err}", rp) | extra
        if what != "owner" and _holds(x, marker):
            return _fail(f"flow {i} shows the marker to the control identity too when it is sent with the User-Agent of another one: the "
                         f"browser makes the difference, not the identity", rp) | extra
        if what == "alive" and not _same_answer(x, oc):
            return _fail(f"the identities have different User-Agents, and with another one the control identity gets another page (flow {oid}): "
                         f"the site may bind a session to its browser, or show each browser something else. So it is not known whether the "
                         f"identity or the User-Agent makes the difference. Not proven", rp) | extra
        if what == "owner" and not _holds(x, marker):
            return _fail(f"the owner flow {oid} sent with the User-Agent of the exploit flow {fid} does not show the marker to the owner "
                         f"either: that the exploit identity does not see it there says nothing about whose data it is", rp) | extra
    return _ok(f"marker seen by this identity in both replays of flow {fid}, absent for the control identity of flow "
               f"{cid} ({diff}); it is the owner's data: shown by the owner's own view (flow {oid}) and absent from "
               f"that view asked with the exploit identity's session; whether that data is private is for a human to "
               f"judge", rp, **extra)


CONTROL_NOT_LOGGED_IN = ("the control identity does not appear to be logged in (its session header is not a valid "
                         "session there). Give a control flow sent with the session of a valid THIRD account (neither "
                         "the exploit identity nor the data owner)")


def _same_answer(a: dict, b: dict) -> bool:
    """Two answers are the same page: the same status class and at least ``WITNESS_SIMILARITY`` of their pieces in
    common once dynamic values are masked (``_page_similarity``)."""
    return a["status_code"] // 100 == b["status_code"] // 100 and _page_similarity(_body(a), _body(b)) >= WITNESS_SIMILARITY


def _oast_hit(fresh: str, since: float) -> Optional[dict]:
    from blackwall.web import app as eng
    for i in list(eng.OAST_STATE["interactions"]):
        ts = i.get("received_at")
        if ts is not None and ts < since:
            continue
        for k in ("full_id", "unique_id"):
            x = str(i.get(k) or "").lower()
            if x and (x == fresh or x.endswith("." + fresh)):
                return i
    return None


def _oast_unpolled(since: float) -> Optional[str]:
    """Why no interaction could have been seen after ``since`` (the poll failed or did not run), else None."""
    from blackwall.web import app as eng
    st = eng.OAST_STATE
    if st.get("error"):
        return (f"the OAST session's poll reports an error ({_scrub(str(st['error']))}): an interaction could not have "
                f"been seen, so no interaction proves nothing")
    if (st.get("last_ok") or 0.0) < since:
        return "the OAST session has not polled successfully since the replay: no interaction proves nothing"
    return None


def _oast(p: dict, rp: Replayer, wait_s: float = OAST_WAIT_S, poll_s: float = 0.5, any_label: bool = False) -> dict:
    """``any_label`` (retest only): the stored label may come from an earlier OAST session; it is swapped for a
    fresh label of the running session all the same (the proof was proven with it)."""
    from blackwall.web import app as eng
    st = eng.OAST_STATE
    client = st["client"]
    if client is None:
        return _fail("no active OAST session: a human must start one in Blackwall's OAST tab (an agent cannot "
                     "start it)", rp) | NOT_RUN
    if not st["polling"]:
        return _fail("the OAST session is paused (not polling); resume it and verify again", rp) | NOT_RUN
    fid, mine = p["flow_id"], p["oast_id"].lower()
    if not any_label and mine not in {str(u.get("label", "")).lower() for u in st["urls"]}:
        return _fail(f"oast_id {mine} is not a payload label issued by the running OAST session (take the first DNS "
                     f"label of a URL from check_oast)", rp) | NOT_RUN
    rec = eng._oast_url_record(client, f"proof verification (flow {fid})", secret=True)
    fresh = str(rec["label"]).lower()
    st.setdefault("hidden", set()).add(fresh)          # the agent cannot read the label off check_oast meanwhile
    try:
        eng._oast_add_url(rec)                         # after it is hidden
        row = dict(rp.rows[fid])
        if not _swap_label(row, mine, fresh):
            return _fail(f"oast_id {mine} does not appear in the request of flow {fid}", rp)
        if row.get("foreign_host"):         # the names this agent may address again: with the fresh label in place of its own
            row["foreign_host"] = re.sub(re.escape(mine), fresh, str(row["foreign_host"]), flags=re.I)
        since = time.time()
        d = rp.replay(fid, row=row)
        if d.get("_sent") is not None and not _swap_label(dict(d["_sent"]), fresh, fresh):
            raise Rewritten(REWRITTEN.format(fid=fid, what="the OAST label is no longer in it"))
        note = f" (replay got no complete response: {_failed(d)})" if _failed(d) else ""
        end = min(time.monotonic() + wait_s, rp.deadline)
        while True:
            hit = _oast_hit(fresh, since)
            if hit:
                proto = str(hit.get("protocol", "?"))
                dns = " (DNS only: a resolver or WAF may have looked the name up without the target fetching it)" \
                    if proto.lower() == "dns" else ""
                return _ok(f"OAST interaction ({proto}) for this verification's own fresh label received after "
                           f"re-sending flow {fid}{dns}", rp, protocol=proto)
            if st["client"] is not client:
                return _fail("the OAST session was restarted during the verification", rp)
            if time.monotonic() >= end:
                break
            time.sleep(poll_s)
        if (why := _oast_unpolled(since)):
            return _fail(f"{why}. Verify again once the OAST tab shows no poll error", rp) | NOT_RUN
        return _fail(f"no OAST interaction for the fresh label within {wait_s:g} s of re-sending flow {fid}{note}",
                     rp) | ({} if note else GONE)
    finally:
        st["hidden"].discard(fresh)


def _swap_label(row: dict, old: str, new: str) -> bool:
    """Replace ``old`` by ``new`` in url / headers / body of a row copy; False when it was nowhere."""
    rx = re.compile(re.escape(old), re.I)
    hit = False
    url, n = rx.subn(new, str(row["url"]))
    hit |= n > 0
    headers, out = _headers_of(row), []
    for k, v in headers:
        v2, n = rx.subn(new, v)
        hit |= n > 0
        out.append([k, v2])
    body = row["req_body"]
    if body:
        body, n = re.subn(re.escape(old.encode()), new.encode(), body, flags=re.I)
        hit |= n > 0
    row.update(url=url, req_headers=json.dumps(out), req_body=body)
    return hit


def _timing(p: dict, rp: Replayer) -> dict:
    fid, did, bid, delay = p["flow_id"], p["double_flow_id"], p["baseline_flow_id"], p["min_delay_s"]
    tmo = 2 * delay + 5
    base: list[float] = []
    pay: list[float] = []
    dbl: list[float] = []
    codes: dict[int, set] = {bid: set(), fid: set(), did: set()}
    for n in (1, 2, 3):
        for name, flow, acc in (("baseline", bid, base), ("payload", fid, pay), ("double-delay payload", did, dbl)):
            d = rp.replay(flow, tmo)
            if (err := _failed(d)):
                return _fail(f"{name} replay {n} of flow {flow} got no complete response ({err}): a timeout or an error is "
                             f"never counted as a delay", rp)
            acc.append((d.get("duration_ms") or 0.0) / 1000.0)
            codes[flow].add(d.get("status_code"))
            if name == "baseline" and acc[-1] >= delay:
                return _fail(f"baseline too slow: flow {bid} took {acc[-1]:.2f} s, not below the claimed delay of "
                             f"{delay:g} s", rp)
    # the same kind of answer throughout: a slow error / login page for the payload is another code path, not a delay
    if len(set().union(*codes.values())) != 1:
        return _fail("the baseline, payload and double-delay replays answered different status codes ("
                     + ", ".join(f"flow {f}: {'/'.join(str(c) for c in sorted(codes[f], key=str))}" for f in (bid, fid, did))
                     + "): a delay is compared only between answers of the same kind", rp)
    slow = max(base)
    gap1, gap2 = min(pay) - slow, min(dbl) - slow
    if gap1 < 0.8 * delay:
        return _fail(f"payload not slow enough: fastest payload {min(pay):.2f} s - slowest baseline {slow:.2f} s = "
                     f"{gap1:.2f} s, needs >= {0.8 * delay:.2f} s (0.8 x {delay:g} s)", rp) | GONE
    if gap2 < 1.6 * delay:
        return _fail(f"double-delay payload not slow enough: fastest {min(dbl):.2f} s - slowest baseline {slow:.2f} s "
                     f"= {gap2:.2f} s, needs >= {1.6 * delay:.2f} s (1.6 x {delay:g} s): the delay must scale with "
                     f"the payload", rp) | GONE
    # ... and the double delay is really LONGER than the single one: a fixed penalty (a tarpit for an unknown session,
    # a slow lookup of any unknown value) makes both payloads equally slow, whatever delay they ask for. Not GONE:
    # the payloads ARE slow, so a retest must not read this as "fixed"
    step = min(dbl) - max(pay)
    if step < 0.5 * delay:
        return _fail(f"the delay does not grow with the requested time: fastest double-delay payload {min(dbl):.2f} s - "
                     f"slowest payload {max(pay):.2f} s = {step:.2f} s, needs >= {0.5 * delay:.2f} s (0.5 x {delay:g} "
                     f"s): it looks like a fixed penalty / delay for any unusual value, not the delay that was asked "
                     f"for", rp)
    held, quick = _timing_control(p, rp, slow, next(iter(codes[bid])))
    if not held:
        return _fail(quick, rp)
    return _ok(f"payload +{gap1:.2f} s and double-delay payload +{gap2:.2f} s over the slowest baseline "
               f"({slow:.2f} s), double-delay +{step:.2f} s over the slowest payload; needed >= {0.8 * delay:.2f} s, "
               f">= {1.6 * delay:.2f} s and >= {0.5 * delay:.2f} s. {quick}", rp)


def _timing_control(p: dict, rp: Replayer, slow: float, code: Any) -> tuple[bool, str]:
    """(passed, why): the double-delay request without what runs the payload must not wait. Never GONE: the payload IS slow.
    ``slow``: the slowest baseline; ``code``: the status of all replays before."""
    did, cid, asked = p["double_flow_id"], p.get("control_flow_id"), 2 * p["min_delay_s"]
    try:
        row = engine_control(p, rp.rows)
    except ProofError as exc:            # only a proof recorded before the control was asked for gets here
        return False, f"the payload waits, but the proof has no control that shows why: {exc}"
    what = f"the control flow {cid} ({control_param(p, rp.rows)} changed)" if cid else f"the {row['_label']}"
    for _ in range(CONTROL_TRIES):
        d = rp.replay(cid or did, asked + 5, row=row)
        if (err := _failed(d)):
            return False, f"{what} got no complete response ({err}): without it nothing shows that the payload makes the target wait"
        took, now = (d.get("duration_ms") or 0.0) / 1000.0 - slow, d.get("status_code")
        if cid and now != code:
            return False, (f"{what} answered {now} and the other replays {code}: a control must be the same kind of answer (a refusal or "
                           f"a missing page is quick for reasons of its own)")
        if took < 0.5 * asked:
            return True, (f"{what[0].upper()}{what[1:]} did not wait ({took:+.2f} s)" + (f" and answered {now}" if now != code else "")
                          + (". Whether that value is what runs the payload is for a human to judge" if cid else ""))
    return False, (f"{what} waits as well (+{took:.2f} s, sent {CONTROL_TRIES} times): the page waits for the number itself (a delay "
                   f"setting), " + ("whatever that other value is" if cid else "not because it runs the payload")
                   + ". If the payload does run, " + ("change the value it is in to one without effect" if cid else
                                                      "write the number into the command itself (sleep 3)"))


def _echo_forms(value: str) -> list[str]:
    """``value`` as a page may echo it: raw, URL-decoded / -encoded, HTML-escaped (every quote style), JSON-escaped.
    The order is fixed so that the n-th form of two values is the same encoding."""
    out = []
    for v in (value, unquote_plus(value)):
        h = html.escape(v)
        out += [v, h, html.escape(v, quote=False), h.replace("&#x27;", "&#39;"),
                h.replace("&quot;", "&#34;").replace("&#x27;", "&#39;"), h.replace("&quot;", "&#x22;"),
                json.dumps(v)[1:-1], json.dumps(v, ensure_ascii=False)[1:-1],
                quote(v, safe=""), quote_plus(v, safe="")]
    return out


def _uninject(body: str, value: str, orig_value: str, orig_body: str) -> tuple[str, bool]:
    """``body`` with every known encoding of the injected ``value`` put back to the same encoding of
    ``orig_value``: a page that only echoes the value then reads exactly like the original. -> (body, ambiguous);
    ambiguous: an echo form that also occurs in the original body was left as is (it cannot be told apart)."""
    if not value or value == orig_value:
        return body, False
    pairs = {}
    for fx, fo in zip(_echo_forms(value), _echo_forms(orig_value)):
        if fx and fx != fo:
            pairs.setdefault(fx, fo)
    ambiguous = False
    for fx in sorted(pairs, key=len, reverse=True):
        if fx not in body:
            continue
        if fx in orig_body:
            ambiguous = True
            continue
        body = body.replace(fx, pairs[fx])
    return body, ambiguous


def _echoed(a, b, ch: tuple[str, str, str]) -> tuple[str, str]:
    """(value, original value) of the changed parameter ``ch`` (``one_param_variant`` of requests ``a``, ``b``) as a page
    echoes them, for ``_uninject``: a JSON string without its quotes, the one value that changed of a parameter sent
    several times, and of an opaque body only the piece added to it."""
    name, orig, value = ch
    if name.startswith("cookie:"):
        return value, orig
    if name == "body":
        orig, value = _plain_value(a, name), _plain_value(b, name)
        piece = _inserted(orig, value)
        return (value, orig) if piece is None else (piece, "")
    changed = [(x, y) for x, y in zip(_params_of(a)[name], _params_of(b)[name]) if x != y]
    if len(changed) == 1:
        orig, value = changed[0]
    ctype = next((v for k, v in _headers_of(b) if k.lower() == "content-type"), "")
    if name.startswith("body:") and _body_params(ctype, b["req_body"] or b"")[0] == "json":
        orig, value = (json.loads(x) if x.startswith('"') and len(changed) == 1 else x for x in (orig, value))
    return value, orig


def _differs(a: list, b: list, content: bool) -> Optional[str]:
    """How two stable sides differ: body length > 5 %, or (``content``: both byte-stable, echo-free, the trues equal to
    the original) the body itself. Bodies are compared with the echo of the injected value undone. The status is
    never a difference."""
    la, lb = len(a[0][1]), len(b[0][1])
    if not _len_close(la, lb, 0.05):
        return f"length {la} vs {lb}"
    if content and a[0][1] == a[1][1] and b[0][1] == b[1][1] and a[0][1] != b[0][1]:
        return f"content (same length class {la} vs {lb}, different body)"
    return None


def _differential(p: dict, rp: Replayer) -> dict:
    oid, tids, fids = p["original_flow_id"], p["true_flow_ids"], p["false_flow_ids"]
    names = [("original", oid)] + [("true", i) for i in tids] + [("false", i) for i in fids]
    # per flow and replay: (status, body with the echo of the injected value undone)
    sides: dict[int, list] = {i: [] for _, i in names}
    ambiguous = False
    for n in (1, 2):
        orig_body = ""
        for side, flow in names:
            d = rp.replay(flow)
            if (err := _failed(d)):
                return _fail(f"{side} replay {n} of flow {flow} got no complete response: {err}", rp)
            body = _body(d).decode("utf-8", "replace")
            if flow == oid:
                orig_body = body
            else:
                ch, _ = one_param_variant(rp.rows[oid], rp.rows[flow], cookies=True)
                if ch:
                    body, amb = _uninject(body, *_echoed(rp.rows[oid], rp.rows[flow], ch), orig_body)
                    ambiguous |= amb
            sides[flow].append((d.get("status_code"), body))
    for side, flow in names:
        a, b = sides[flow]
        if a[0] != b[0]:
            return _fail(f"{side} side unstable: flow {flow} answered {a[0]} then {b[0]}", rp)
        if not _len_close(len(a[1]), len(b[1]), 0.02):
            return _fail(f"{side} side unstable: flow {flow} body length {len(a[1])} then {len(b[1])} (more than 2 % "
                         f"apart)", rp)
    codes = {sides[i][0][0] for _, i in names}
    if len(codes) != 1:
        return _fail(f"the five answers have different status codes ({', '.join(str(c) for c in sorted(codes))}): a "
                     f"status difference alone is never proof (an error page is not a false condition)", rp)
    o = sides[oid]
    for i in tids:
        if not _len_close(len(sides[i][0][1]), len(o[0][1]), 0.02):
            return _fail(f"the true flow {i} does not match the original flow {oid} (length {len(sides[i][0][1])} vs "
                         f"{len(o[0][1])}): a boolean test needs original ~ true. " + TRUE_ADDS_NOTHING, rp)
    f1, f2 = sides[fids[0]], sides[fids[1]]
    if not _len_close(len(f1[0][1]), len(f2[0][1]), 0.02):
        return _fail(f"the two false flows {fids[0]} and {fids[1]} do not answer alike (length {len(f1[0][1])} vs "
                     f"{len(f2[0][1])})", rp)
    # A content difference counts only when the echo could be undone everywhere and the trues then read exactly
    # like the (byte-stable) original: otherwise any changed value, echoed in some form, "differs".
    content = not ambiguous and all(s[0][1] == s[1][1] == o[0][1] for s in (o, *(sides[i] for i in tids)))
    for i in fids:
        if not _differs(sides[i], o, content) or any(not _differs(sides[i], sides[t], content) for t in tids):
            return _fail(f"no difference: the false flow {i} answers like the original flow {oid} (status "
                         f"{o[0][0]}, same length +-5 %, same content once the echo of the value is removed)", rp) | GONE
    # The engine's own probe: the same payload with literals it picks now (N=N, N=M). The page must follow the TRUTH
    # of the condition, not the characters the agent chose (a number read loosely, a search for the tokens, a filter
    # that blocks 3=3): the true probe answers like the trues, the false probe like the falses.
    # PROBE_ROUNDS times, each round with literals of its own: a safe page that splits values into two buckets by
    # some property of the text (a hash of the cookie, an A/B test) agrees with one round by chance (1 in 4 per pair)
    try:
        info = _diff_info(p, rp.rows)
        probes = [(n, r) for n in range(1, PROBE_ROUNDS + 1) for r in _probe_rows(rp.rows, info, _rng)]
    except ProofError as exc:
        return _fail(str(exc), rp)
    ov = _plain_value(rp.rows[oid], info["pname"])
    for (rnd, row), want in zip(probes, (True, False) * (2 * PROBE_ROUNDS)):
        d = rp.replay(tids[0], row=row)
        what = "true" if want else "false"
        if (err := _failed(d)):
            return _fail(f"the engine's own {what} probe (flow {tids[0]} with fresh literals) got no complete response: {err}", rp)
        body = _body(d).decode("utf-8", "replace")
        ch, _ = one_param_variant(rp.rows[oid], row, cookies=True)
        if ch:
            body, _amb = _uninject(body, *_echoed(rp.rows[oid], row, ch), orig_body)
        got = [(d.get("status_code"), body)] * 2
        like = (got[0][0] == o[0][0] and not _differs(got, o, content) and _len_close(len(body), len(o[0][1]), 0.02)
                if want else
                got[0][0] == o[0][0] and bool(_differs(got, o, content)) and _len_close(len(body), len(f1[0][1]), 0.02))
        if not like:
            return _fail(f"the engine's own {what} probe, round {rnd} of {PROBE_ROUNDS} ({row['_label'].split(':')[0]}: "
                         f"the same payload with fresh literals, "
                         f"{_scrub(repr(_shown(info['pname'], _plain_value(row, info['pname']), ov)))[:60]}) answered status "
                         f"{got[0][0]}, length {len(body)}, not like the {what} values (status {o[0][0]}, length "
                         f"~{len((o if want else f1)[0][1])}): the difference comes from the literal values themselves, "
                         f"not from whether the condition is true", rp)
    return _ok(f"two true variants ~ original (status {o[0][0]}, length ~{len(o[0][1])}), two false variants alike and "
               f"different from it: {_differs(sides[fids[0]], o, content)}; the engine's own probe with fresh "
               f"literals (true and false, {PROBE_ROUNDS} rounds) answered the same way", rp)


def _state_change(p: dict, rp: Replayer) -> dict:
    aid, cid, kid, rid = (p.get(k) for k in _STATE_KEYS)
    marker = p["marker"]
    extra: dict[str, Any] = {"mode": "state_change", "diff": describe_state_diff(rp.rows[aid], rp.rows[cid]),
                             "reset": bool(rid), "check_statuses": [], "marker_in_exploit_response": False,
                             "order_checked": bool(rid)}

    def act(flow: int, what: str):
        d = rp.replay(flow)                              # never retried: an action is sent once
        if (err := _failed(d)):
            return None, _fail(f"the {what} action (flow {flow}) got no complete response: {err}", rp) | extra
        return d, None

    def read(n: int):
        d = rp.replay(kid)
        if (err := _failed(d)):
            return None, _fail(f"check {n} (flow {kid}) got no complete response: {err}", rp) | extra
        extra["check_statuses"].append(d["status_code"])
        if d["status_code"] // 100 != 2:
            return None, _fail(f"check {n} answered {d['status_code']}: the consequence must be shown by a successful "
                               f"read (and every read must answer the same kind of answer: 2xx)", rp) | extra
        return d, None

    if rid:
        _d, bad = act(rid, "reset")
        if bad:
            return bad
    # With a reset the second round guards against a page that shows the marker by chance; without one, more reads do
    before, after = (1, 2) if rid else (STATE_READS, STATE_READS + 1)
    first_reads = []
    for n in range(1, before + 1):
        d, bad = read(n)
        if bad:
            return bad
        first_reads.append(accounts.shown(_text(d), d))
        if marker not in first_reads[-1]:
            continue
        if n > 1:
            return _fail(f"the marker came up before any action (check {n} shows it, the one before did not): the "
                         f"page shows it by itself (a rotating text, a time), it is no consequence", rp) | extra
        if rid:
            return _fail(f"the marker is already in the page after the reset flow {rid}: the reset did not restore "
                         f"the state", rp) | extra
        return _fail("state already changed; give a reset_flow_id or record fresh flows (the marker is already in "
                     "the check before any action: an earlier run changed the state, or the page always shows it)",
                     rp) | extra
    ctl, bad = act(cid, "control")
    if bad:
        return bad
    extra["action_statuses"] = {"control": ctl["status_code"]}
    # The control's own answer must not hold the marker either: then the action path itself prints it, with or
    # without the exploit parameter.
    if _holds(ctl, marker):
        return _fail(f"the marker is in the response of the control action (flow {cid}): it does not depend on "
                     f"the exploit parameter", rp) | extra
    for n in range(before + 1, 2 * before + 1):
        d, bad = read(n)
        if bad:
            return bad
        first_reads.append(accounts.shown(_text(d), d))
        if _holds(d, marker):
            return _fail(f"the control action (flow {cid}) also produces the marker: the read after it already shows it "
                         f"({extra['diff']})", rp) | extra
    exp, bad = act(aid, "exploit")
    if bad:
        return bad
    extra["action_statuses"]["exploit"] = exp["status_code"]
    if exp["status_code"] // 100 != ctl["status_code"] // 100:
        return _fail(f"the control action answered {ctl['status_code']} and the exploit {exp['status_code']}: a rejected "
                     f"control is no control (it must be the same kind of answer)", rp) | extra
    # Allowed, but recorded: the marker is not in any request (checked before), so it is not an echo of the input;
    # an exploit that answers with the new state (a profile JSON with the admin flag) is normal. The proof stands
    # on the separate reads below, and the human sees the flag.
    extra["marker_in_exploit_response"] = _holds(exp, marker)
    late = 2 * before + 1
    for n in range(late, late + after):
        d, bad = read(n)
        if bad:
            return bad
        if not _holds(d, marker):
            if (why := _in_other_charset(marker, d)):
                return _fail(f"check {n} (flow {kid}) {why}", rp) | extra
            return _fail(f"marker not found in check {n} (flow {kid}) after the exploit action (flow {aid})"
                         + ("" if n == late else f": the change is not stable (check {late} showed it)"), rp) | extra | (
                GONE if n == late else {})
    if rid:
        # Round 2, other order, to kill pages that follow the request COUNT or ORDER (a counter, a captcha after N
        # requests): reset -> read: gone -> exploit as the FIRST action -> read: back.
        _d, bad = act(rid, "reset (2nd round)")
        if bad:
            return bad
        d, bad = read(5)
        if bad:
            return bad
        if _holds(d, marker):
            return _fail("the marker is still there after the second reset (check 5): it is not caused by the exploit "
                         "(a reset that does not undo it, or a page that follows time / request count)", rp) | extra
        e2, bad = act(aid, "exploit (2nd round)")
        if bad:
            return bad
        if e2["status_code"] // 100 != exp["status_code"] // 100:
            return _fail("the exploit answered another kind of answer in the second round", rp) | extra
        d, bad = read(6)
        if bad:
            return bad
        if not _holds(d, marker):
            return _fail("the marker does not come back when the exploit is sent first (check 6): it follows the "
                         "request count / order, not the exploit", rp) | extra
    else:
        # One round only: a marker with digits ("have 2 saved", a time) may follow how many requests came before.
        norm = lambda t: re.sub(r"\d+", "#", t)      # noqa: E731
        nm = norm(marker)
        if "#" in nm and any(nm in norm(t) for t in first_reads):
            return _fail("the marker is a count or a time (its digits change, the rest of it is already on the page "
                         "before the exploit): give a reset_flow_id so the proof runs in a second order, or pick text "
                         "without numbers", rp) | extra
    note = " (the exploit action's own answer also holds the marker)" if extra["marker_in_exploit_response"] else ""
    return _ok(f"marker absent before and after the control action, present in {after} reads after the exploit action "
               f"{'and again in a second round in the other order ' if rid else ''}({extra['diff']}); checks answered {extra['check_statuses']}{note}; whether this change should have "
               f"been possible is for a human to judge", rp, **extra)


_RUN = {"replay_marker": _replay_marker, "oast": _oast, "timing": _timing, "differential": _differential,
        "state_change": _state_change, "smuggling": run_smuggling, "file_read": run_file_read, "script_run": run_script_run}


def run(proof: dict, rows: dict[int, sqlite3.Row], send: Optional[Callable] = None,
        total_cap: Optional[float] = None, costs: Optional[dict[int, int]] = None,
        stopped: Optional[Callable[[], str]] = None, built=None) -> dict:
    """Execute a normalized proof against flows that were already checked. Returns
    {passed, reason, replay_flow_ids, requests_sent}; never raises for an expected failure (it is a candidate with a
    reason). An unexpected error is a failed proof too, with the requests it already cost counted. ``built``: what
    ``plan`` made for a smuggling proof."""
    rp = Replayer(rows, send, total_cap if total_cap is not None else cap_for(proof), costs, proof, stopped)
    try:
        res = _RUN[proof["kind"]](proof, rp, **({"built": built} if built else {}))
    except Rewritten as exc:
        res = {"passed": False, "reason": str(exc), "replay_flow_ids": rp.flow_ids} | NOT_RUN
    except Stop as exc:
        res = {"passed": False, "reason": str(exc), "replay_flow_ids": rp.flow_ids}
    except Exception as exc:  # noqa: BLE001 — counted, refunded and audited by the caller, never a 500
        res = {"passed": False, "replay_flow_ids": rp.flow_ids,
               "reason": f"verification failed unexpectedly ({type(exc).__name__}); nothing was concluded"}
    res.pop("gone", None)
    res["requests_sent"] = rp.sent_cost
    return res
