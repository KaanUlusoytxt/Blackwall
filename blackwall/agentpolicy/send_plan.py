"""Cost and approval text of ``send_request``, ``run_intruder`` and the race tool, from the requests the engine builds."""
from __future__ import annotations

import itertools
import re
import uuid
from typing import Optional
from urllib.parse import urlsplit

from blackwall.agentpolicy.account import carries_session
from blackwall.agentpolicy.accounts import Loan, lend, mine, with_session
from blackwall.agentpolicy.base import BadArgs, RuleRefused, clean_text
from blackwall.agentpolicy.conduct import _REQUEST_LINE, Seen, concealed, hide, inspect, secrets_of
from blackwall.agentpolicy.facts import (
    _as_sent, _connect, _engine, _fact, _fact_from_text, _full_url, _hops, _split_breaks, _url_target, account_change,
)
from blackwall.agentpolicy.masking import _url_summary, redact

_FOLDED = re.compile(r"""^header line kept as written: ['"](?: |\\t).*""", re.S)


def _reason(text: str) -> str:
    """A reason of ``rawrequest.raw_reasons`` for the approval text. It quotes the header line: a folded one can be the
    value of the ``Authorization`` line above it, so it is not quoted; any other follows ``redact``."""
    return redact(_FOLDED.sub("folded header line kept as written", text))


class _Extras:
    """What the engine adds to the requests of one call when they go out, for the approval: session rules, cookie jar
    (names only), plugins, followed redirects, and the session a job was lent (``loan``). The global headers are among the
    headers shown (``facts._as_sent``)."""

    def __init__(self, tool: str, jar, follow: bool = False, plugins_run: bool = True, loan: Optional[Loan] = None) -> None:
        from blackwall import config, db, plugins, session
        if jar and mine() is not None:
            raise RuleRefused("use_jar: a hunt does not use the cookies of Blackwall's cookie jar, they are the user's. Use "
                              "session_from_flow_id")
        self.tool, self.follow, self.cfg, self.loan = tool, follow, config.load(), loan
        self.rows, self.jar = [], session.jar_applies(self.cfg, tool, jar)
        if self.jar:
            conn = db.connect()
            try:
                self.rows = db.jar_list(conn)
            finally:
                conn.close()
        self.macros: dict = {}
        self.plugins = [p.id for p in plugins.current() if plugins._implements(p, "on_request")] if plugins_run else []

    def _rules(self, host: str) -> list[str]:
        from blackwall import session
        out = []
        for r in session.active_rules(self.cfg, self.tool, host) if self.tool != "race" else ():
            if r["macro_id"] not in self.macros:
                self.macros[r["macro_id"]] = session._macro_for(r)
            macro = self.macros[r["macro_id"]]
            if macro is not None:
                what = f"macro '{clean_text(macro['name'], 60)}' ({len(macro.get('steps') or ())} requests)"
                out.append(f"session rule '{clean_text(r['name'], 60)}': " + (
                    f"{what} runs first; its values and cookies go into this request" if r["when"] == "always" else
                    f"if the answer looks logged out, {what} runs and this request is sent again"))
        return out

    def session(self, url: str) -> bool:
        """Does the engine put a session on a request to ``url``: a cookie of the jar, a global header, what a macro brings, or the
        one the call named?"""
        import httpx
        from blackwall import config, session
        try:
            u = httpx.URL(url)
        except (httpx.InvalidURL, TypeError):
            return False
        jar = session.pick_for_url(self.rows, u) if self.jar else {}
        return self.loan is not None and self.loan.fits(url) or bool(self._rules(u.host)) or carries_session(
            [*config.active_headers(self.cfg), ("Cookie", "; ".join(f"{n}={c['value']}" for n, c in jar.items()))])

    def judge(self, fact: dict) -> dict:
        """``fact``, with what it does to the account of a session that the engine adds."""
        found = fact["found"]
        if (found.account or found.unread) and self.session(fact["raw"][0]):
            fact["account"] = account_change(found, (), True)
        return fact

    def notes(self, url: str, headers, names: bool = True) -> tuple[str, ...]:
        """For one request. ``names`` False: without the names of the cookies (one of thousands, not shown itself)."""
        import httpx
        from blackwall import session
        try:
            u = httpx.URL(url)
        except (httpx.InvalidURL, TypeError):
            return ()                       # the engine refuses it
        out = self._rules(u.host)
        if self.loan is not None and self.loan.fits(url):
            whose = f" (account {self.loan.account.name})" if self.loan.account else ""
            out.append(f"the session of request {self.loan.flow_id}{whose} is added when it is sent")
        if self.jar:
            now = ""
            if names:
                typed = {p.strip().partition("=")[0] for k, v in headers if str(k).lower() == "cookie" for p in str(v).split(";")}
                got = [clean_text(n, 60) for n in session.pick_for_url(self.rows, u) if n not in typed]
                now = ", now: " + (", ".join(got[:20]) + (f" and {len(got) - 20} more" if len(got) > 20 else "") or "none")
            out.append(f"cookies of the cookie jar are added when it is sent{now}")
        if self.plugins:
            out.append("plugins may change it before it is sent: " + clean_text(", ".join(self.plugins), 200))
        if self.follow:
            out.append(f"up to {_hops(True) - 1} redirects are followed, to addresses in the scope that the target names")
        return tuple(out)


def _names(fact: dict, m, extra=()) -> Optional[str]:
    """Why ``hostguard`` will refuse this request of a call for a name it addresses, or None. Known before a human is
    asked: no approval changes it."""
    from blackwall import hostguard
    to = urlsplit(fact["connect"] if "://" in fact["connect"] else "")
    host = to.hostname or ""
    with hostguard.permitted(bool(m.allow_foreign_host)):
        v = hostguard.check([*fact.get("names", ()), *extra], host, to.port or (443 if to.scheme == "https" else 80), audit=False) if host else None
    return redact(v.refused, 600) if v is not None and v.refused else None


def _header_names(method: str, target: str, headers) -> list:
    from blackwall import hostguard
    try:
        return hostguard.header_names(method, target, headers)
    except UnicodeError:            # a lone surrogate: cannot be sent; the card shows it written out
        return []


def name_refusal(tool: str, m, facts: list[dict]) -> Optional[str]:
    """The refusal the engine's endpoint will give this call for a Host header, request line or SNI (``_names``)."""
    from fastapi import HTTPException
    from blackwall import hostguard, tools
    from blackwall.web import intruder_routes
    if tool == "run_intruder":
        try:
            with hostguard.permitted(bool(m.allow_foreign_host)):
                intruder_routes._intruder_template_names(m, *tools.parse_positions(m.request_text))
        except HTTPException as exc:
            return redact(exc.detail, 600)
        return None
    seen = {id(f["raw"]): f for f in facts if f.get("raw")}
    return next((why for f in seen.values() if (why := _names(f, m))), None)


def _line_note(line: str, named) -> str:
    from blackwall import approvalview
    shown = approvalview._visible(redact(approvalview._mask_line(line, named), 1000))
    return f"request line as sent{' (cut)' if len(line) > 1000 else ''}: {shown}"


def _plan_send_request(m) -> tuple[int, list[dict], dict]:
    """(cost, facts, summary) of a Repeater call, from the engine's own plan (verbatim path or httpx)."""
    from fastapi import HTTPException
    from blackwall import config, db, hostguard, httpsend, rawrequest
    eng, session_flow = _engine(), m.session_from_flow_id
    m, _ = with_session(m, m.url or "", use=False)
    try:
        plan = eng._repeater_plan(m)
    except HTTPException as exc:
        raise BadArgs(str(exc.detail))
    cost = _hops(m.follow_redirects)
    if plan["verbatim"]:
        rq = plan["reqdata"]
        # Everything shown is read from the bytes that go out: the global headers are in, {{hex:}} / {{b64:}} markers
        # in the body are expanded, and a lone CR has become the line end it is on the wire.
        wire = rawrequest.build_wire(config.inject_into_raw_text(rq.raw), rq.update_content_length, plan.get("body"))
        head, _, sent_body = wire.partition(b"\r\n\r\n")
        line, *lines = [db.header_text(ln) for ln in head.split(b"\r\n")]
        loose = eng._raw_loose_headers(rq.raw)
        try:
            scheme, host, port = eng._repeater_target(rq.target, loose)
            connect = _connect(scheme, host, port)
        except ValueError as exc:
            raise BadArgs(str(exc))
        parts = line.split()
        if len(parts) < 2:
            raise BadArgs(f"invalid request line: {clean_text(line, 100)!r} (expected 'METHOD target [HTTP/x]')")
        why = ["sent byte for byte (verbatim path): " + "; ".join(list(dict.fromkeys(map(_reason, plan["reasons"])))[:4])]
        target = rawrequest.line_target(line)
        # the verbatim path never follows redirects, but the text can carry more than one request (pipelined
        # in the body or after a zero Content-Length): charge every request line found in it, and every place where one
        # can begin when it is not clear where the body ends
        try:
            within = hostguard.requests_within(wire)
        except hostguard.TooMuchPacked as exc:
            raise RuleRefused(f"it is not clear where this request ends (Transfer-Encoding, or a Content-Length that is not the "
                              f"length of the body), and a server could read very much in it: {exc}. Send less, or with the right length")
        cost = max(1, within, len(_REQUEST_LINE.findall(wire.decode("latin-1").replace("\r\n", "\n"))))
        fact = _fact(parts[0], line, connect, len(sent_body),
                     [(k, v) for k, c, v in (h.partition(":") for h in lines) if c], why,
                     # every line as it is, one without a colon too
                     (_full_url(connect, target), [h.partition(":")[::2] for h in lines], sent_body))
        fact["names"] = hostguard.wire_names(wire)
        if line.split(" ") != [parts[0].upper(), target, "HTTP/1.1"]:        # the card's title does not say it
            fact["why"] += (_line_note(line, secrets_of(fact["found"])),)
        if not hostguard._ordinary_wire(wire):
            _read_widely(fact, wire, connect)
        fact["unsafe"] = True                          # whatever the method says: the wire may carry more
        facts = [fact]
    else:
        headers = _as_sent(plan["headers"], plan["body"])
        import httpx
        try:
            httpx.URL(plan["url"])
        except (httpx.InvalidURL, TypeError):
            cost = 0                    # the engine's own first check: it answers 400 and sends nothing
        try:
            u = urlsplit(plan["url"])
            line = f"{plan['method']} {u.path or '/'}" + (f"?{u.query}" if u.query else "") + " HTTP/1.1"
        except ValueError:
            line = f"{plan['method']} ?"
        shown_h, why = _split_breaks(headers) if m.http2 else (headers, ())
        facts = [_fact(plan["method"], line, _url_target(plan["url"]), len(plan["body"] or b""), shown_h, why,
                       raw=(plan["url"], shown_h, plan["body"] or b""))]
        extras = _Extras("repeater", m.use_jar, m.follow_redirects)
        extras.judge(facts[0])["adds"] = extras.notes(plan["url"], headers)
        facts[0]["names"] = _header_names(
            plan["method"], httpsend.raw_target(plan["url"]).decode("ascii", "replace"), headers)
        if len(plan["body"] or b"") > hostguard.LARGE:
            hostguard.body_names(plan["body"])          # judged at the send; read here, where a token has one large call at a time
    f0 = facts[0]
    summ = {"connect": f0["connect"], "method": f0["method"], "url": _url_summary(m.url or m.target or ""),
            "headers": sorted({str(h[0]) for h in (m.headers or []) if h})[:20], "body_bytes": f0["body"],
            "verbatim": bool(plan["verbatim"]), "follow_redirects": m.follow_redirects,
            **({"use_jar": True} if m.use_jar and not plan["verbatim"] else {}),
            **({"session_from_flow_id": session_flow} if session_flow is not None else {})}
    return cost, facts, summ


_WIDE_BYTES = 1 << 19        # what is read again for the requests that can begin inside another one


def _read_widely(fact: dict, wire: bytes, connect: str) -> None:
    """Adds to ``fact`` what every request says that a server could begin to read somewhere in ``wire``: it is not clear where
    the first one ends (``hostguard._ordinary``)."""
    from blackwall import approvalview, hostguard
    found, seen, room, lines = fact["found"], Seen(each=True), _WIDE_BYTES, []
    guesses, places, unread, does = set(found.guesses), list(found.places), found.unread, list(found.account)
    try:
        for n, (part, r, decoded) in enumerate(hostguard.stream_requests(wire)):
            headers, body = hostguard.raw_head(part, r.end)
            body = "" if not n and body.encode("latin-1") == fact["raw"][2] else body        # (read already)
            room -= len(body)
            if n >= AGENT_MAX_RAW_REQUESTS or room < 0:
                raise hostguard.TooMuchPacked("too many requests can be read in these bytes")
            f = inspect(r.method, connect, (_full_url(connect, r.target), headers, body.encode("latin-1")), seen)
            guesses |= f.guesses
            places += f.places
            does += f.account
            unread = unread or f.unread
            if n:
                lines.append(clean_text(redact(hide(approvalview.request_text(part, r, wire if decoded else b""), secrets_of(f)), 300)))
    except hostguard.TooMuchPacked as exc:
        unread = unread or f"not read whole: {exc}"
    fact["found"] = found._replace(guesses=frozenset(guesses), places=tuple(dict.fromkeys(places)), unread=unread,
                                   account=tuple(dict.fromkeys(does)))
    fact["account"] = account_change(fact["found"], fact["raw"][1])
    fact["why"] = tuple(dict.fromkeys([*fact["why"], *([unread] if unread else ()),
                                       *(f"can be read as another request: {x}" for x in lines[:5]),
                                       *([f"... and {len(lines) - 5} more"] if len(lines) > 5 else ())]))


_BODY_START = re.compile(r"\r?\n\r?\n")      # the blank line that ends the headers


AGENT_MAX_RANGE = 2000        # most values one numeric payload spec may produce for an agent (MCP caps it too)


def _plan_intruder(m) -> tuple[int, list[dict], dict]:
    from blackwall import payloads, tools
    from blackwall.web.intruder_routes import _not_as_written
    eng = _engine()
    for name, ms in (("delay_ms", m.delay_ms), ("jitter_ms", m.jitter_ms)):
        if ms > AGENT_MAX_DELAY_MS:
            raise RuleRefused(f"{name}={ms}: an agent attack may wait at most {AGENT_MAX_DELAY_MS} ms between requests")
    for spec in (m.payload_specs or []):          # before anything is generated or multiplied
        try:
            if isinstance(spec, dict) and spec.get("type") == "numbers" and payloads.count(spec) > AGENT_MAX_RANGE:
                raise RuleRefused(f"a numeric range may have at most {AGENT_MAX_RANGE} values for an agent")
        except RuleRefused:
            raise
        except (ValueError, TypeError) as exc:
            raise BadArgs(str(exc))
    try:
        segments, defaults, rec, cases = eng._intruder_cases(m)
    except (ValueError, TypeError, AttributeError, re.error) as exc:
        raise BadArgs(str(exc))
    if not cases:
        raise BadArgs("no requests to generate (the payload lists may be empty)")
    if len(cases) > eng.MAX_REQUESTS:
        raise BadArgs(f"{len(cases)} requests; the limit is {eng.MAX_REQUESTS}")
    from blackwall.web import intruder_routes
    if intruder_routes._half_character([m.request_text, *m.grep, *m.grep_extract, *(v for c in cases for v in c)]):
        raise BadArgs(intruder_routes.HALF_CHARACTER)
    in_body = intruder_routes._body_positions(segments)
    rec_why: tuple = ()
    varies = None
    if rec:
        # Recursive grep: the engine sends the (processed) ``initial`` first and whatever the regex takes from
        # the previous response after it. Judge the first request as it will really go out, and treat the
        # rest as unknown unless the position lies wholly inside the body (then method and target are fixed).
        from blackwall import payloads
        try:
            first = payloads.process_one(rec.get("initial") or "", rec.get("processing") or [], binary=in_body == [True]) or ""
        except (ValueError, TypeError, re.error) as exc:
            raise BadArgs(str(exc))
        cases = [[first] for _ in cases]
        if not _BODY_START.search((segments[0] if segments else "").lstrip("\r\n")):
            rec_why = ("recursive grep: later payloads come from the response",)
        if len(cases) > 1:          # wherever the position is, the first request says nothing about the others
            varies = (f"recursive grep: only the first of {len(cases)} requests is known; the target's answers decide "
                      f"what the others carry at the marked position")
    from blackwall import approvalview
    facts = []
    shown: dict = {True: set(), False: set()}
    loan = lend(m.session_from_flow_id, use=False) if m.session_from_flow_id is not None else None
    extras, adds, elsewhere = _Extras("intruder", m.use_jar, m.follow_redirects, loan=loan), {}, None
    refused: Optional[list] = None if rec else []
    salt, seen = uuid.uuid4().hex, Seen()
    for n, values in enumerate(cases):
        concrete = intruder_routes._concrete(segments, values, in_body)
        if refused is not None:             # until one request can be sent
            refused = _not_as_written(concrete) or None
        connect = "?"
        try:
            _method, path, headers, _body = tools.parse_request(concrete)
            connect = _url_target(eng._intruder_url(m.scheme, m.host.strip(), m.port, headers, path))
        except ValueError:
            pass
        fact = extras.judge(_fact_from_text(concrete, connect, rec_why, extras.cfg, breaks=m.http2, seen=seen))
        if loan and elsewhere != "":                # until one request goes where the session belongs
            elsewhere = "" if loan.fits(fact["raw"][0]) else elsewhere or fact["raw"][0]
        if rec:
            if n == 0:      # does the target's answer decide the password or code? Then every request tries another one
                one, two = (_fact_from_text(intruder_routes._concrete(segments, [v], in_body), connect)["found"].guesses
                            for v in ("1111", "2222"))
                guessing = {value for _login, value in one} != {value for _login, value in two}
            if guessing:
                fact["found"] = fact["found"]._replace(guesses=frozenset((login, f"{salt}:{n}") for login, _value in one))
        # thousands of requests: only those a human will be shown keep their body, the others just their identity
        fact["same"] = approvalview.digest(fact)
        fact["varies"] = varies
        kept = shown[fact["unsafe"] or bool(fact["account"])]
        if fact["same"] not in adds:
            adds[fact["same"]] = extras.notes(*fact["raw"][:2], names=len(kept) < approvalview.MAX_REQUESTS)
        fact["adds"] = adds[fact["same"]]
        if fact["same"] in kept or len(kept) >= approvalview.MAX_REQUESTS:
            fact["raw"] = None
        else:
            kept.add(fact["same"])
        facts.append(fact)
    if refused:         # every row would end in this error: nobody is asked to approve it
        raise BadArgs("Intruder cannot send any of these requests as written (" + "; ".join(map(_reason, refused[:4]))
                      + ")" + (" over HTTP/2" if m.http2 else ". send_request can send one byte for byte"))
    if loan and elsewhere:
        lend(loan.flow_id, False, elsewhere)        # (says why not)
    per = _hops(m.follow_redirects)
    cost = len(cases) * per
    sizes = ([len(x) for x in m.payload_sets] if m.payload_specs is None else ["spec"] * len(m.payload_specs))
    summ = {"attack": m.attack, "payload_count": len(cases), "payload_sets": sizes[:10], "concurrency":
            max(1, min(m.concurrency, eng.MAX_CONCURRENCY)), "follow_redirects": m.follow_redirects,
            **({"use_jar": True} if m.use_jar else {}),
            **({"session_from_flow_id": m.session_from_flow_id} if loan else {})}
    return cost, facts, summ


AGENT_MAX_RACE_TIMEOUT = 30.0  # seconds an agent's race may wait for a connection, and for an answer
AGENT_MAX_RACE_IDLE = 10.0    # ... and for more of an answer that has begun
AGENT_MAX_RACE = 30           # most requests an agent's race sends at once, copies counted


def _plan_race(m) -> tuple[int, list[dict], dict]:
    from blackwall.web import raw_routes
    eng, sessions = _engine(), sorted({i.session_from_flow_id for i in m.requests or () if i.session_from_flow_id is not None})
    m, _ = raw_routes._race_sessions(m, use=False)
    try:
        texts, _parsed, single, copies = eng._race_plan(m)
    except (ValueError, TypeError, AttributeError) as exc:
        raise BadArgs(str(exc))
    scheme, host, port = eng._race_target(m)
    connect = _connect(scheme, host or "?", port)
    single_packet, sni = m.sync_mode == "single-packet", (m.sni or "").strip()
    extras = _Extras("race", m.use_jar, plugins_run=not single_packet)
    facts = [_fact_from_text(t, connect, cfg=extras.cfg) for t in texts]
    for f, text, (method, path, _h, _b) in zip(facts, texts, _parsed):
        url, headers, _body = f["raw"]
        extras.judge(f)["adds"] = extras.notes(url, headers) + ((f"TLS SNI: {clean_text(sni, 200)}",) if sni else ())
        line = text.lstrip("\r\n").split("\n", 1)[0].strip()
        if not single_packet and re.search(r"[ \t]HTTP/1\.[02-9]$", line):        # the card's title does not say it
            f["adds"] += (_line_note(line, secrets_of(f["found"])),)
        f["names"] = _header_names(method, path, headers) + ([("TLS SNI", sni)] if sni else [])
    cost = len(texts) * copies
    if cost > AGENT_MAX_RACE:
        raise RuleRefused(f"{cost} requests at once; an agent's race may send at most {AGENT_MAX_RACE}")
    for name, value, least, most in (("timeout", m.timeout, 0.1, AGENT_MAX_RACE_TIMEOUT),
                                     ("read_idle", m.read_idle, 0.01, AGENT_MAX_RACE_IDLE),
                                     ("prefix_delay_ms", m.prefix_delay_ms, 0, AGENT_MAX_DELAY_MS)):
        if not least <= value <= most:                  # (NaN is refused too)
            raise RuleRefused(f"{name}={value:g}: an agent's race takes {least:g} to {most:g}")
    if copies > 1:                                      # the single request is sent ``copies`` times
        facts = [dict(f) for f in facts for _ in range(copies)]
    summ = {"connect": connect, "groups": len(texts), "copies": copies, "sync_mode": m.sync_mode,
            "payload_count": len([v for v in m.payloads if v != ""]), **({"use_jar": True} if m.use_jar else {}),
            **({"session_from_flow_id": sessions} if sessions else {})}
    return cost, facts, summ
AGENT_MAX_DELAY_MS = 5000         # longest pause an agent crawl / discovery / intruder may ask between requests (more is refused)


AGENT_MAX_RAW_WRITES = 5            # most pieces one raw send writes to its connection
AGENT_MAX_RAW_BYTES = 16 * 1024     # ... their bytes together: so much is always shown whole for approval (approvalview)
AGENT_MAX_RAW_REQUESTS = 20         # most requests that may be readable in them
AGENT_MAX_RAW_UNPACKED = 1 << 20    # ... and most bytes they may have once chunked / gzip / deflate data in them is decoded
AGENT_MAX_RAW_NAMES = 100           # ... and most different names (Host lines, full URLs)
AGENT_MAX_RAW_SECONDS = 60.0        # all waits for answers and between writes together
_NOT_TEXT = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _plan_raw(m) -> tuple[int, list[dict], dict]:
    """(cost, facts, summary) of an agent's raw send. No parser here knows where the target ends one request and begins the
    next, so every place where one can begin is a request of its own: judged, shown and charged as one."""
    from blackwall import approvalview, hostguard
    from blackwall.web import raw_routes
    if closed := raw_routes.not_for_agents(m):
        raise RuleRefused(f"{', '.join(closed)}: not open to an agent, which sends payloads_base64 over HTTP/1.1, once")
    try:
        scheme, host, port = raw_routes.raw_target(m)
        payloads, note = raw_routes.agent_payloads(m)
    except ValueError as exc:
        raise BadArgs(str(exc))
    wire = b"".join(payloads)
    if len(payloads) > AGENT_MAX_RAW_WRITES or len(wire) > AGENT_MAX_RAW_BYTES:
        raise RuleRefused(f"{len(payloads)} writes with {len(wire)} bytes; an agent's raw send may have at most "
                          f"{AGENT_MAX_RAW_WRITES} writes and {AGENT_MAX_RAW_BYTES} bytes together")
    for name, value, least, most in (("timeout", m.timeout, 0.1, AGENT_MAX_RACE_TIMEOUT),
                                     ("read_idle", m.read_idle, 0.01, AGENT_MAX_RACE_IDLE),
                                     ("delay_ms", m.delay_ms, 0, AGENT_MAX_DELAY_MS)):
        if not least <= value <= most:                  # (NaN is refused too)
            raise RuleRefused(f"{name}={value:g}: an agent's raw send takes {least:g} to {most:g}")
    waits = m.timeout * (len(payloads) if m.sequential else 1) + m.delay_ms / 1000 * (len(payloads) - 1)
    if waits > AGENT_MAX_RAW_SECONDS:
        raise RuleRefused(f"it could wait {waits:g} s; an agent's raw send may wait {AGENT_MAX_RAW_SECONDS:g} s in all "
                          "(timeout for each answer, delay_ms between writes)")
    try:
        parts = list(hostguard.decoded_parts(wire, AGENT_MAX_RAW_UNPACKED))
    except hostguard.TooMuchPacked as exc:
        raise RuleRefused(f"{exc}: too much to be judged")
    if any(hostguard.HTTP2_PREFACE in p for p in (wire, *parts)):
        raise RuleRefused("these bytes switch to HTTP/2, whose frames cannot be judged")
    try:
        found = list(itertools.islice(hostguard.stream_requests(wire), AGENT_MAX_RAW_REQUESTS + 1))
        heads = [hostguard.raw_head(part, r.end) for part, r, _decoded in found]
    except hostguard.TooMuchPacked as exc:
        raise RuleRefused(f"{exc}: too much to be judged")
    if not found:
        raise RuleRefused("no HTTP request line can be read in these bytes")
    if len(found) > AGENT_MAX_RAW_REQUESTS:
        raise RuleRefused(f"more than {AGENT_MAX_RAW_REQUESTS} requests can be read in these bytes; that is the most an agent's "
                          "raw send may hold")
    try:
        text = wire.decode("utf-8")
    except UnicodeDecodeError:
        text = "\0"
    unread = "bytes that are not text: what they say to the server is not known" if _NOT_TEXT.search(text) else None
    names = hostguard.stream_names(wire)
    if len(names) > AGENT_MAX_RAW_NAMES or sum(len(v) for _label, v in names) > AGENT_MAX_RAW_BYTES // 2:
        raise RuleRefused(f"more than {AGENT_MAX_RAW_NAMES} names, or too long ones, in Host lines and URLs")
    connect, seen, facts = _connect(scheme, host, port), Seen(each=True), []
    for (part, r, decoded), (headers, body) in zip(found, heads):
        why = [w for w in ("starts in the middle of a line: a server that ends the request before it there reads it" if r.glued else "",
                           "only seen after decoding the body" if decoded else "", unread) if w]
        fact = _fact(r.method, approvalview.request_text(part, r, wire if decoded else b""), connect, len(body), headers, why,
                     (_full_url(connect, r.target), headers, body.encode("latin-1")), seen)
        if approvalview.secret_method(part, r, wire if decoded else b""):
            fact["method"] = fact["sent_method"] = approvalview.REDACTED
        fact["unsafe"] = True                           # as for a request sent byte for byte: it may carry more
        if unread:
            fact["found"] = fact["found"]._replace(unread=unread)
            fact["account"] = account_change(fact["found"], headers)
        facts.append(fact)
    sni = (m.sni or "").strip()
    facts[0]["names"] = names + ([("TLS SNI", sni)] if sni else [])
    facts[0]["wire"] = payloads
    facts[0]["hides"] = next((n for f in facts if (n := secrets_of(f["found"])) is not concealed), concealed)       # (one card for all)
    facts[0]["adds"] = tuple(a for a in (
        "raw bytes: what is left of them on a shared server can be put in front of another user's request",
        f"{len(found)} requests can be read in these bytes" if len(found) > 1 else "",
        note, f"TLS SNI: {clean_text(sni, 200)}" if sni else "") if a)
    return max(len(found), len(payloads)), facts, {
        "connect": connect, "writes": len(payloads), "bytes": len(wire), "sequential": m.sequential}
