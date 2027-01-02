"""Tools that record, list, verify and retest findings."""
from __future__ import annotations

import time
from typing import Any, Optional

from blackwall.mcp_tools import engine
from blackwall.mcp_tools.app import mcp
from blackwall.mcp_tools.engine import _url_host


# ---------------------------------------------------------------------------
# Findings: a finding is a CANDIDATE until the engine reproduces its proof (blackwall/proof/).
# ---------------------------------------------------------------------------
_FINDING_LIST_KEYS = ("id", "title", "vuln_class", "url", "status", "confidence", "flow_ids",
                      "proof", "proof_result")

WAIT_MAX_S, WAIT_POLL_S = 45.0, 1.0        # list_findings(wait_s=...); many MCP clients give a call up after 60 s


@mcp.tool()
def record_finding(
    title: str,
    vuln_class: str,
    url: str,
    flow_ids: list[int],
    evidence: str,
    confidence: str,
    proof: Optional[dict] = None,
    impact: Optional[str] = None,
    reproduction: Optional[str] = None,
) -> dict:
    """Record a vulnerability finding and have Blackwall PROVE it by replaying your own requests.

    A finding is only a CANDIDATE until the engine (code, not you) has reproduced its proof; only
    proven findings count. Returns ``{"id", "status": "proven"|"candidate", "proof_result":
    {"passed", "reason", "replay_flow_ids"}}``. Without a proof the finding stays a candidate
    ("no proof given"). If the proof fails, read ``proof_result.reason``, fix its cause (e.g. wait for
    an approval, retry when "verification busy") and call ``verify_finding(id)`` to re-run it; if the
    proof itself was wrong (wrong marker or flow), record the finding again with the corrected ``proof``.
    A slow proof (timing, smuggling) that takes more than ~25 s runs on the engine in the background and returns
    ``status: "verifying"`` at once: wait with ``list_findings(wait_s=45)`` for the result (``proven``, or ``candidate`` with a reason), or keep
    testing meanwhile (not while a smuggling proof runs: send that site nothing until it is through); do not call ``verify_finding`` again meanwhile (it answers "busy").
    A failed proof is not a reason to stop: keep testing the rest and leave
    the finding recorded as a candidate with your evidence.
    Replays are stored in History as normal flows and count against your budget. At most 100 findings
    per token.

    BINDING (all kinds): proof flows must be flows YOU sent yourself in this run (send_request /
    run_intruder / run_race, for ``smuggling`` send_raw; not browser, scanner, authz or human traffic). The primary flow must have the same
    scheme, host, port and path as ``url``. The flows of one proof must have the same method, parameter
    NAMES and headers, and differ only as each kind below says. Refusals name the exact difference.

    Args:
        title: short name of the bug.
        vuln_class: e.g. sqli, xss, idor, ssrf, xxe, path traversal, auth, info-leak.
        url: affected URL; its host must be the allowed target host.
        flow_ids: History flow ids (from your tool results) that demonstrate the bug.
        evidence: what you sent, what came back, why that is a vulnerability.
        confidence: "low", "medium" or "high".
        proof: object ``{"kind": ..., ...}``; pick the kind that fits the bug:
          - ``replay_marker`` (access control / IDOR / data exposure; XSS): ``{"kind": "replay_marker",
            "flow_id": N, "control_flow_id": M, "owner_flow_id": W, "marker": "<text>"}`` (marker:
            plain text, 6-300 characters, no regex). Access mode (default) proves "identity A sees
            data that belongs to identity B", so it needs three requests you sent yourself:
            ``flow_id``: A's exploit request (e.g. GET /order/2 with A's cookie). ``control_flow_id``:
            the SAME request (method, URL, body byte-identical) sent with the session of a THIRD
            logged-in account (neither A nor B, nor A's session with another language / workspace
            cookie; a logged-out control is refused) that gets the same
            kind of answer (same status class: a missing id or a login page is no control) without
            the marker; required when ``flow_id`` carries a session. When every logged-in user sees
            the data, the control sees it too: no proof. ``owner_flow_id``: B's OWN view of the
            data, a plain GET (no body) sent with B's session (another account than A): a page where
            B sees its own data by its session (its order list, profile, default page; NOT the
            exploit URL again), whose answer holds the marker. The engine replays, twice: the exploit (marker
            present), the control (marker absent), the owner's view as B (marker present) and the
            SAME owner request with A's session put in place of B's (marker must be ABSENT: there A
            sees A's own data; for a logged-in A it must also be the same kind of answer). So a page
            that shows every caller their own data (a debug page printing the caller's session, a
            profile) is refused: "this data appears to belong to the identity that requests it".
            Once, the engine also sends the owner's request with the control's session and with no
            session at all: the control's answer must be 2xx without the marker and differ from the
            no-session answer (and so must A's): a junk cookie or token is no logged-in account
            (10 requests with a control).
            Access WITHOUT a session (``flow_id`` without any session, no control): the same four
            steps are replayed and recorded, but the finding stays a CANDIDATE (the engine cannot
            tell private data from a public page); a human confirms it. The marker must be in the
            response BODY, never in any request you sent to the host (raw, URL-decoded,
            JSON-unescaped, base64: text you wrote into an account proves nothing), nor may it
            CONTAIN any value you sent to the host (a parameter, cookie or body value of 4+
            characters anywhere, e.g. the user name or id in the exploit URL; a shorter value you
            wrote, or a word of a value, as a whole word): pick B's data that the server made (a key,
            a token, an address it stores), and it must be in the stored answer of the owner flow.
            Whether the marker is private data, a human judges.
            XSS: add ``"reflection": true`` (only for vuln_class containing "xss"): the marker
            is the payload that is in the request of ``flow_id`` (contains one of ``< > " '``), the
            control is the same request with that one parameter value changed, and the marker must
            come back verbatim, unencoded, in a text/html response and not in the control. It must leave
            the place it lands in; in the text of the page it must bring an event handler or a script
            (``<img src=x onerror=alert(1)>``, ``<script>alert(1)</script>``; a plain ``<b>`` runs nothing).
          - ``oast`` (SSRF, blind injection, out-of-band): ``{"kind": "oast", "flow_id": N,
            "oast_id": "<label>"}``. A HUMAN must have started the OAST session (you cannot); take the
            first DNS label (33 chars) of a payload URL from ``check_oast`` ``subdomains`` and put it
            in the request of ``flow_id``. At verification the engine swaps that label for a fresh
            one, re-sends the flow and needs an interaction for the fresh label (the protocol is
            reported; DNS-only is weaker).
          - ``timing`` (time-based blind injection): ``{"kind": "timing", "flow_id": N,
            "double_flow_id": D, "baseline_flow_id": M, "min_delay_s": 3}`` (1 to 8). The three flows
            are the SAME request; only ONE parameter value differs (a query / body parameter, or ONE
            cookie's value: same cookie names in the same order, every other cookie and header identical;
            other headers such as User-Agent / Referer / X-Forwarded-For are not supported): ``flow_id`` asks for the delay
            (the value contains the number d, e.g. ``SLEEP(3)``), ``double_flow_id`` for twice that
            (``SLEEP(6)``), ``baseline_flow_id`` for none. Replayed in rounds, 3 times: payload must
            be slower than the slowest baseline by 0.8 x d and the double by 1.6 x d, the double
            slower than the slowest payload by 0.5 x d (a fixed penalty for any odd value does not
            grow with the delay asked for), and all nine answers the same status. Timeouts and
            errors never count. Then the engine sends the ``double_flow_id`` request with ONLY the number
            in place of the payload (``1' AND SLEEP(6)`` becomes ``6``), twice at most: it must not wait, or
            the page has a delay setting and no bug. So write the number into the payload itself
            (``sleep(3)``, ``;sleep 3``). On an endpoint that deletes or changes a record, that number may be the
            id of another one: pick another endpoint or other delays. Where the delay is a bare number, alone or behind a
            name (``?d=3``, ``3s``, ``{"delay": 3}``, ``slow(delay: 3)``), and the payload stands elsewhere, add ``"control_flow_id": C``: the
            ``double_flow_id`` request again, the same delay, with ONE OTHER parameter or cookie value
            changed so that the payload has no effect (another file, a harmless cookie; never a session or a
            token); same status, and
            it must not wait. Anywhere else control_flow_id is refused.
          - ``differential`` (boolean-based injection ONLY): ``{"kind": "differential",
            "original_flow_id": O, "true_flow_ids": [T1, T2], "false_flow_ids": [F1, F2]}``. All five
            are the same request (same path, headers, other parameters); only ONE parameter value
            differs, a query / body parameter or ONE cookie's value (``Cookie: TrackingId=abc' AND
            1=1--; session=x``: same cookie names in the same order, every other cookie and header
            identical, byte for byte outside the changed value; no double quotes; the engine's
            probes are written into that cookie; other headers are not supported), with four different values (e.g. ``a' AND 1=1-- ``, ``a' AND 2=2-- ``,
            ``a' AND 1=2-- ``, ``a' AND 2=3-- ``). The values must be ONE payload whose only change
            is ONE comparison of two literals that the engine evaluates itself: evidently true in the
            trues (``1=1``, ``'a'='a``, ``7*7==49``, ``5>3``) and evidently false in the falses
            (``1=2``, ``'a'='b``, ``7*7==50``); numbers without decimals or quoted strings of
            letters / digits. Each true needs a false twin that is the same text with that comparison
            flipped (any other comparison unchanged), the two trues (and the two falses) use
            DIFFERENT literals (``1=1`` and ``2=2``, not ``1=1`` and ``1==1``), the original value
            holds no comparison and each of the four values STARTS with it (XML / multipart: the same body
            with the condition added after the field's value; the payload is the original
            with the condition added: ``1`` / ``1 AND 1=1``; template injection: original ``1``, values
            ``1{% if 1 == 1 %}{% else %}2{% endif %}``, then ``2 == 2``, ``1 == 2``, ``2 == 3``: a true condition
            must add nothing to the page, so ``1{{1==1}}`` fails), and no two of the four values may differ in more than 24 characters
            (after their common start and end). Refused: two file names or pages, an existing vs a
            missing id, an empty vs a filled value, a flag (true / false), a padded payload,
            ``'a'='A'`` or ``1='1'`` (interpreter-dependent), constant conditions without literals
            (LDAP ``(&)`` / ``(|)``, XPath ``true()`` / ``false()``: for XPath use ``'a'='a``). Each
            is re-sent twice and must be stable; all answers must have the same status (a status
            difference is never proof), both trues must match the original (length within 2 %), both
            falses must match each other and differ from the original (length over 5 %, or different
            content on a page that does not just echo the value). Then the engine sends the first
            true payload again with literals of its own, picked at random (``N=N`` and ``N=M``;
            for two single numbers also the same two numbers in both orders, ``N<M`` and ``M<N``),
            in 3 rounds, each with fresh literals (+12 requests: 22 in all; quoted strings +6: 16):
            every round must answer like the trues and like the falses, so
            a page that reacts to the characters (a loosely parsed number, a search for the tokens
            or their count, a filter) is not proven.
          - ``file_read`` (path traversal, LFI, any file read; also SSRF and XXE that read ``file://``):
            ``{"kind": "file_read", "flow_id": N, "control_flow_id": M?}``. ``N``: your request that reads
            ``/etc/passwd``, ``/etc/group`` or ``/etc/os-release`` (Windows: ``windows/win.ini``,
            ``windows/system.ini``), whose answer shows whole lines of it (as text, HTML, JSON or base64).
            It names that file ONCE, in a query / body parameter, a cookie, a header or the path; what is
            before and after it stays (``../``, ``....//``, ``..%252f``, ``file:///``,
            ``php://filter/convert.base64-encode/resource=``, ``%00.png``; a base64 value is unpacked).
            The engine puts files of its own choice there: ``/etc/passwd``, ``/etc/group``,
            ``/etc/os-release``, ``/usr/lib/os-release``, ``/proc/sys/kernel/random/uuid`` (another value at
            every read), the same in other spellings (``/etc/./group``), and names that do not exist, which
            must show nothing. Proven when your file and another come back at the same place of the page and
            the random value is new each time, or, where ``/proc`` cannot be read, when all of them come
            back and fit together. Up to 22 requests, what is not sent is refunded. ``M`` (give it: without
            it a retest cannot say ``fixed``): the SAME request with an ordinary value (``file=logo.png``).
            Refused: anything in front of the file but ``/``, ``../``, ``file:///`` and plain folder names
            (``http://``, ``host.example/``, ``data:``, ``php://input``, other PHP filters, a command such as
            ``cat``), and any other server named elsewhere in the request (a parameter, cookie, header, the
            body): leave out what is not needed. For XXE and XInclude write ``file:///``. No line of the files may ever have been sent to the host by you (an upload
            read back is no file read). It proves the read, not its impact: put what else can be read in
            ``evidence``.
          - ``script_run`` (XSS that really runs; vuln_class containing "xss"): ``{"kind": "script_run", "flow_id": N,
            "number": 31337, "view_flow_id": V?, "fragment": "<text>"?}``. The payload calls ``alert``, ``confirm`` or
            ``prompt`` with a plain number of 5 to 9 digits that stands ONCE in the request
            (``<img src=x onerror=alert(31337)>``; not in quotes, base64 or backticks). The engine puts a random number of its
            own there, opens the page in a new, empty browser without any session and must see the call in the origin of
            the page, in two rounds; the number alone and the payload without its punctuation must do nothing.
            In a string of a script use ``</script><img src=x onerror=alert(31337)>`` where ``<`` gets through:
            ``'-alert(31337)-'`` is not proven on a page with files of other hosts.
            Reflected or DOM XSS: ``N`` is a GET (send_request or browse_page) with the payload in its query or path; a payload behind the
            ``#`` goes into ``fragment`` and ``N`` is the page. Stored: ``N`` is the request that stores it (the payload in a form,
            JSON or multipart field, the URL or a header), ``V`` the GET of the page that shows it; four texts are stored.
            Stays a candidate: a page that needs a login, a click, a payload in a POST answer, a header or a cookie of the
            victim's own request, a sandboxed or foreign frame.
          - No proof kind exists for template or code include that shows no file, a read limited to one
            folder, LDAP injection, or access without a session: record those
            WITHOUT a proof (a candidate), put what you saw in ``evidence``; a human confirms them.
            Do not spend verifications on them.
          - ``state_change`` (mass assignment, privilege change, taking over an object, then reading the
            consequence): ``{"kind": "state_change", "action_flow_id": X, "control_action_flow_id": C,
            "check_flow_id": R, "marker": "<text>", "reset_flow_id": S?}``. ``X`` is the exploit request;
            ``C`` the same action without the exploit: same method, path, headers and identity, differing
            in exactly ONE parameter (a value changed, or the one extra parameter left out: mass
            assignment; not a csrf / token / nonce / state parameter). ``R`` is a separate GET, no body,
            same identity as the actions and the reset, answering 2xx before AND after (pick a page whose
            CONTENT changes). ``S`` (optional) restores your own change. Sequence: reset -> read ->
            control -> read -> exploit -> read -> read, and with a reset a second round (reset -> read
            -> exploit -> read); without a reset one round with more reads (3, 3 and 4: 12 requests). The marker (6+ characters) must be absent from the early reads and
            present in the late ones, and control and exploit must answer the same status class. The
            marker must be a CONSEQUENCE: it may not appear (raw, URL-decoded, JSON-unescaped, base64) in
            any request, may not contain the value (4+ characters) of the differing parameter, and may
            not be in the control action's answer (in the exploit's answer it is allowed and reported). A
            marker with digits without a reset flow stays a candidate when its text is already on the
            page ("a count or a time"). Not idempotent: when the first read already shows the marker
            and there is no reset flow the finding stays a candidate ("state already changed"). Prove a
            take-over on an object YOU created with your own second test account, never on real users'
            data: every verification re-sends the exploit (at most 3 verifications per finding). Every
            state_change replay changes state on the target, so it ALWAYS follows the unsafe_methods
            policy (allow/ask/deny), whatever the HTTP method.
          - ``smuggling`` (HTTP request smuggling found with send_raw; vuln_class "request smuggling"):
            ``{"kind": "smuggling", "flow_id": N, "followup_flow_id": F?}``. ``N``: your raw flow that holds the
            WHOLE attack in one write: one plain Content-Length and one Host, Transfer-Encoding in any
            spelling (CL.TE, TE.CL) or none (CL.0: the body is the hidden request), no ``Connection: close``.
            ``F``: a plain GET you sent with send_request, whose status differs from an unknown path's
            (default ``GET /``; only its path is used). The engine never sends your hidden request, your cookies or
            your Authorization: it takes the method, path, Host, framing headers and a few plain ones and hides
            a GET of its own in the body. In 3 rounds that is a random path and the ordinary request behind it
            must get its answer; in 3 more it is the ordinary page and a random path behind it must get that.
            One round, control or plain answer that does not fit ends it as a candidate. Do not attack the
            site in the minute before. Needs the ``raw`` approval (one for the whole set of at most 77
            writes, charged as up to 101 requests; what is not sent is refunded). It waits for the server to recover after every attack, so it can take
            four minutes: send the site nothing meanwhile and wait with ``list_findings(wait_s=45)``. It proves the smuggling, not the page you reached with it:
            put that in ``evidence``. Not covered: HTTP/2 downgrade, 0.CL, two Content-Length lines, attacks
            in several writes.
          State-changing or non-standard requests (DELETE/PUT/PATCH, Transfer-Encoding, verbatim path)
          follow the agent policy exactly as send_request does: the finding stays a candidate with
          "verification needs approval <id>" until a human approves; the approval shows each request.
        impact: what an attacker gains.
        reproduction: short steps to reproduce.
    """
    engine._require_allowed(_url_host(url))
    body: dict[str, Any] = {
        "title": title, "vuln_class": vuln_class, "url": url, "flow_ids": flow_ids,
        "evidence": evidence, "confidence": confidence,
    }
    for key, val in (("proof", proof), ("impact", impact), ("reproduction", reproduction)):
        if val is not None:
            body[key] = val
    engine._check_blackwall_running()
    with engine._client() as c:
        r = c.post("/api/agent/findings", json=body)
    engine._raise_for(r)
    return _shown(r.json())


@mcp.tool()
def list_findings(status: Optional[str] = None, run: Optional[str] = None, wait_s: float = 0) -> dict:
    """List the findings you recorded in this run, with their status and proof result.

    ``status`` filters: "proven", "candidate" or "false_positive" (default: all). ``run``: your run id
    (``BLACKWALL_AGENT_RUN``); only needed on a shared token, whose older runs' findings would otherwise
    be listed too. Reading findings is free (no budget, still works when the run's time is up). Every candidate
    carries ``proof_result.reason`` saying why it is not proven yet; ``proof_result.state == "verifying"``
    means the engine is still replaying the proof in the background. ``wait_s`` (up to 45): answer once no proof
    is being replayed any more (whatever ``status`` asks for), at the latest after so many seconds; use it instead of asking again and again. Call this before
    finishing: each candidate should be proven (fix the proof, then ``verify_finding``) or left recorded
    with your evidence.
    """
    engine._check_blackwall_running()
    params = {k: v for k, v in (("status", status), ("run", run)) if v}
    end = time.monotonic() + min(max(float(wait_s), 0.0), WAIT_MAX_S)       # (NaN: no wait)
    every = {k: v for k, v in params.items() if k != "status"}       # a proof that runs is a candidate: "proven" would hide it
    while (left := end - time.monotonic()) > 0 and any(
            (f.get("proof_result") or {}).get("state") == "verifying" for f in _fetch_findings(every)):
        time.sleep(min(left, WAIT_POLL_S))
    return {"findings": [_finding_row(f) for f in _fetch_findings(params)]}


def _fetch_findings(params: dict) -> list[dict]:
    with engine._client() as c:
        r = c.get("/api/agent/findings", params=params or None)
    engine._raise_for(r)
    d = r.json()
    return [f for f in (d.get("findings", []) if isinstance(d, dict) else []) if isinstance(f, dict)]


def _shown(f: dict) -> dict:
    """A finding without what only the engine reads: how the page of a script_run proof loaded, and the result it keeps while it verifies again."""
    got = f.get("proof_result")
    return f | {"proof_result": {k: v for k, v in got.items() if k not in ("page_state", "previous")}} if isinstance(got, dict) else f


def _finding_row(f: dict) -> dict:
    """A finding for list_findings: the listed keys and, once it was retested, ``last_retest`` (the newest retest:
    at, verdict, reason, by) and ``retests`` (how many there are)."""
    row = _shown({k: f[k] for k in _FINDING_LIST_KEYS if k in f})
    hist = f.get("retests") if isinstance(f.get("retests"), list) else []
    if hist and isinstance(hist[-1], dict):
        row["last_retest"] = {k: hist[-1][k] for k in ("at", "verdict", "reason", "by") if k in hist[-1]}
        row["retests"] = len(hist)
    return row


def _require_finding_allowed(c, finding_id: int) -> None:
    """The host a stored finding is replayed to must be in the allow-list, as when it was recorded (the list may be
    another one now). A finding that is not listed is refused: its host is not known."""
    r = c.get("/api/agent/findings")
    engine._raise_for(r)
    d = r.json()
    items = d.get("findings", []) if isinstance(d, dict) else []
    f = next((f for f in items if isinstance(f, dict) and f.get("id") == finding_id), None)
    if f is None:
        raise ValueError(f"finding {finding_id} is not one of your findings (see list_findings); nothing was sent")
    engine._require_allowed(f.get("host") or _url_host(f.get("url") or ""))


@mcp.tool()
def verify_finding(id: int) -> dict:
    """Re-run the proof of one of your findings (after fixing a failing proof, or after a human
    approved a pending replay) and return ``{"id", "status", "proof_result"}``.

    A finding becomes "proven" only when the engine's replay passes; a failing result returns the
    reason to act on. ``status: "verifying"`` means a slow (timing, smuggling) proof runs on the engine in the
    background: its result will appear in ``list_findings`` (``wait_s=45`` waits for it); do not call this again meanwhile
    ("verification busy" means a verification of yours is still running, not that it is stuck). The
    proof is the one stored with the finding; to change it, record the finding again with the
    corrected ``proof``. Every verification applies today's rules: a finding proven under older ones
    (an access-mode replay_marker without ``owner_flow_id`` or without a session, a differential whose
    values do not flip a literal comparison) becomes a candidate with the reason; record it again with
    the proof asked for. A proven finding whose verification could not start (approval, budget, policy, another
    run's flows, scope, verification limit, busy, proof flows gone from History, no OAST session), or whose requests a
    session rule / global header changed on their way, stays proven: ``proof_result.passed`` is false there and ``reason`` says why. A proof flow whose Host header names a host outside the scope is replayed only
    when you sent it yourself with send_request(allow_foreign_host=True) (excluded / local names never).
    The finding's host must be in ``BLACKWALL_ALLOWED_HOSTS``.
    """
    engine._check_blackwall_running()
    with engine._client() as c:
        _require_finding_allowed(c, int(id))
        r = c.post(f"/api/agent/findings/{int(id)}/verify")
    engine._raise_for(r)
    return _shown(r.json())


@mcp.tool()
def retest_finding(id: int, session_from_flow_id: Optional[int] = None) -> dict:
    """Retest one of your PROVEN findings after its owner says it is fixed: the engine replays the
    finding's stored proof (the same requests, the same rules) and tells you whether it still holds.

    Returns ``{"id", "status", "verdict", "reason", "replay_flow_ids", "responses", "recorded", ...}``.
    ``verdict`` is one of:
      - ``still_vulnerable``: the proof passed again.
      - ``fixed``: all four hold. (1) Every replay answered as its stored request did: same
        status class, no error, no 5xx, no new 401/403, no redirect where there was a page, a
        redirect to the same path where there was one, no truncated answer. (2) The evidence is
        cleanly gone, seen twice: the marker missing from two replays of the exploit
        (replay_marker; access mode: while the owner's own view still shows it, else the owner's
        data changed and the verdict is inconclusive), no interaction in two rounds with fresh labels while the OAST session
        polls without error (oast), none of the six payload replays delayed (timing: each under
        0.5 x the delay over the slowest baseline), the false variants answering like the original
        in two stable rounds (differential), two reads after the exploit action without the marker
        (state_change), two replays without the file and none of the engine's other files either (file_read), a silent payload in two rounds while its number still comes back in the page (script_run; a site that now removes the payload or a part of it is ``inconclusive``: look at the page), the request behind the attack getting its own answer in 6 attack rounds and no other request a wrong one (smuggling: its own controls are the witness, for script_run the page is, compared with how it loaded for the proof). (3) A WITNESS: a request the fix does not touch answers exactly as it did
        when stored (same status, body length within 5 %, the same page once tokens / numbers are
        masked, same redirect target), so the session is
        alive and no login, WAF or rate-limit page stands in for the target. The witness is the
        baseline (timing), the original (differential), the first read and the control action
        (state_change), the control (reflection XSS; file_read, only when it was given; an access proof whose exploit carries no
        session; without a control: the owner flow), the request itself (oast without a session). An access-mode replay_marker or an
        oast whose request carries a session has no such request: there ``fixed`` needs
        ``session_from_flow_id`` (a GET without a body of a page only a logged-in user sees: replayed
        with and without its session, +2 requests, and the two answers must differ). (4) The payload is answered with a page of
        this site (its text was there before or is in the witness's answer), not with one a filter may give for this payload only.
        ``fixed`` means only that THIS proof no longer passes. It does NOT mean the vulnerability
        class is closed: another parameter, path, payload or identity may still work, so do not
        report "the bug is gone" beyond what the proof covered.
      - ``inconclusive``: nothing can be said. The target was not reached or timed out, answered
        5xx, 401/403 or a redirect where the proven request got a page, redirected elsewhere,
        answered a truncated body, the stored request has no answer to compare with, there is no
        witness or it answered differently (a 200 login / WAF page after a session expired lands
        here), the OAST poll failed, the host is no longer in scope, the retest needs a human's
        approval or was refused (budget, policy, busy, no OAST session), the evidence was only
        partly gone (unstable), the request still carries a CSRF / session token of the old session,
        or a ``state_change`` finding without a reset flow still shows its
        old change ("state already changed"), or the payload gets another page now (perhaps a filter's block page).
        The reason says which and what to do. A real fix
        can also land here (an access fix that answers 403/404, an input fix that answers 400 or refuses with a text of its own, a
        page whose witness changed size): check the replays by hand.
    Stale session: the stored requests carry the cookies of the day the finding was proven. Pass
    ``session_from_flow_id``: a History flow on the SAME origin (scheme + host + port), made with
    ``send_request`` after logging in again as the SAME user that showed the bug. Its Cookie,
    Authorization and CSRF/XSRF headers replace all session headers of every proof request made by
    the finding's identity (the control and the owner flow of an access proof keep their own
    identity). Refused (400): a flow without Cookie/Authorization, a finding whose own request has
    no session, the session of the control or the owner identity, or a flow that lacks a Cookie/Authorization the finding's requests carry
    (no mix of old and new). The engine cannot tell users apart: a ``fixed`` with a borrowed
    session says it rests on that flow being the same user. Header names are returned in
    ``session_headers``, never their values. Even with a fresh session a 401/403 stays
    ``inconclusive`` (a refused access and a bad session look the same).

    The finding's status and ``proof_result`` never change: it stays proven with its proof date. A
    retest that sent requests is appended to the finding's retest history (``list_findings`` shows
    the newest as ``last_retest``); one that sent nothing (approval, budget, scope, busy, no OAST
    session) records nothing and does not count (``recorded: false``). Only proven findings can be retested (a candidate: prove it first with
    ``verify_finding``). Every check of ``verify_finding`` applies: your own findings only, the
    ``BLACKWALL_ALLOWED_HOSTS`` allow-list, strict scope, the replays are charged to your budget up front (the unused part is refunded), follow the
    agent policy (state-changing replays may need approval; ``state_change`` replays change state on
    the target again), one verification or retest at a time, audited. At most 3 retests per finding
    for an agent; a human can retest any finding from Blackwall's Agent and approvals screen (there the reason names the
    UI way, a History flow number in the retest's flow # box, not send_request). ``responses`` is a
    short summary (status, size, time per replay); read a replay with ``get_flow`` if needed.
    """
    engine._check_blackwall_running()
    body = {"session_from_flow_id": int(session_from_flow_id)} if session_from_flow_id is not None else {}
    with engine._client() as c:
        _require_finding_allowed(c, int(id))
        r = c.post(f"/api/agent/findings/{int(id)}/retest", json=body)
    engine._raise_for(r)
    return r.json()
