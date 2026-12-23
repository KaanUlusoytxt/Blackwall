"""Cost and approval text of ``send_request``, ``run_intruder`` and the race tool, from the requests the engine builds."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from blackwall.agentpolicy.base import BadArgs, clean_text
from blackwall.agentpolicy.facts import _connect, _engine, _fact, _fact_from_text, _full_url, _hops, _url_target
from blackwall.agentpolicy.masking import _url_summary, redact

_FOLDED = re.compile(r"""^header line kept as written: ['"](?: |\\t).*""", re.S)


def _reason(text: str) -> str:
    """A reason of ``rawrequest.raw_reasons`` for the approval text. It quotes the header line: a folded one can be the
    value of the ``Authorization`` line above it, so it is not quoted; any other follows ``redact``."""
    return redact(_FOLDED.sub("folded header line kept as written", text))


def _plan_send_request(m) -> tuple[int, list[dict], dict]:
    """(cost, facts, summary) of a Repeater call, from the engine's own plan (verbatim path or httpx)."""
    from fastapi import HTTPException
    from blackwall import rawrequest
    eng = _engine()
    try:
        plan = eng._repeater_plan(m)
    except HTTPException as exc:
        raise BadArgs(str(exc.detail))
    cost = _hops(m.follow_redirects)
    if plan["verbatim"]:
        rq = plan["reqdata"]
        norm = rq.raw.replace("\r\n", "\n").lstrip("\n")
        line = norm.split("\n", 1)[0]
        head = norm.partition("\n\n")[0]
        # the bytes that go out: {{hex:}} / {{b64:}} markers in the body are expanded there
        wire = rawrequest.build_wire(rq.raw, rq.update_content_length, plan.get("body"))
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
        sent_body = wire.partition(b"\r\n\r\n")[2]
        fact = _fact(parts[0] if parts else "", line, connect, len(sent_body),
                     [(k, v) for k, c, v in (h.partition(":") for h in head.split("\n")[1:]) if c], why,
                     # every line as it is, one without a colon too
                     (_full_url(connect, parts[1]), [h.partition(":")[::2] for h in head.split("\n")[1:]], sent_body))
        fact["unsafe"] = True                          # whatever the method says: the wire may carry more
        facts = [fact]
        # the verbatim path never follows redirects, but the text can carry more than one request (pipelined
        # in the body or after a zero Content-Length): charge every request line found in it
        cost = max(1, len(_REQUEST_LINE.findall(wire.decode("latin-1").replace("\r\n", "\n"))))
    else:
        headers = plan["headers"]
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
        facts = [_fact(plan["method"], line, _url_target(plan["url"]), len(plan["body"] or b""), headers,
                       raw=(plan["url"], headers, plan["body"] or b""))]
    f0 = facts[0]
    summ = {"connect": f0["connect"], "method": f0["method"], "url": _url_summary(m.url or m.target or ""),
            "headers": sorted({str(h[0]) for h in (m.headers or []) if h})[:20], "body_bytes": f0["body"],
            "verbatim": bool(plan["verbatim"]), "follow_redirects": m.follow_redirects}
    return cost, facts, summ


_REQUEST_LINE = re.compile(r"^[ \t]*[A-Za-z!#$%&'*+.^_`|~-]+[ \t]+[^ \t\r\n]+[ \t]+HTTP/\d(?:\.\d)?[ \t]*$", re.M)
_BODY_START = re.compile(r"\r?\n\r?\n")      # the blank line that ends the headers


AGENT_MAX_RANGE = 2000        # most values one numeric payload spec may produce for an agent (MCP caps it too)


def _plan_intruder(m) -> tuple[int, list[dict], dict]:
    from blackwall import payloads, tools
    eng = _engine()
    for name, ms in (("delay_ms", m.delay_ms), ("jitter_ms", m.jitter_ms)):
        if ms > AGENT_MAX_DELAY_MS:
            raise BadArgs(f"{name}={ms}: an agent attack may wait at most {AGENT_MAX_DELAY_MS} ms between requests")
    for spec in (m.payload_specs or []):          # before anything is generated or multiplied
        try:
            if isinstance(spec, dict) and spec.get("type") == "numbers" and payloads.count(spec) > AGENT_MAX_RANGE:
                raise BadArgs(f"a numeric range may have at most {AGENT_MAX_RANGE} values for an agent")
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
    rec_why: tuple = ()
    varies = None
    if rec:
        # Recursive grep: the engine sends the (processed) ``initial`` first and whatever the regex takes from
        # the previous response after it. Judge the first request as it will really go out, and treat the
        # rest as unknown unless the position lies wholly inside the body (then method and target are fixed).
        from blackwall import payloads
        try:
            first = payloads.process_one(rec.get("initial") or "", rec.get("processing") or []) or ""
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
    for values in cases:
        concrete = tools.build_request(segments, values)
        connect = "?"
        try:
            _method, path, headers, _body = tools.parse_request(concrete)
            connect = _url_target(eng._intruder_url(m.scheme, m.host.strip(), m.port, headers, path))
        except ValueError:
            pass
        fact = _fact_from_text(concrete, connect, rec_why)
        # thousands of requests: only those a human will be shown keep their body, the others just their identity
        fact["same"] = approvalview.digest(fact)
        fact["varies"] = varies
        kept = shown[fact["unsafe"]]
        if fact["same"] in kept or len(kept) >= approvalview.MAX_REQUESTS:
            fact["raw"] = None
        else:
            kept.add(fact["same"])
        facts.append(fact)
    per = _hops(m.follow_redirects)
    cost = len(cases) * per
    sizes = ([len(x) for x in m.payload_sets] if m.payload_specs is None else ["spec"] * len(m.payload_specs))
    summ = {"attack": m.attack, "payload_count": len(cases), "payload_sets": sizes[:10], "concurrency":
            max(1, min(m.concurrency, eng.MAX_CONCURRENCY)), "follow_redirects": m.follow_redirects}
    return cost, facts, summ


def _plan_race(m) -> tuple[int, list[dict], dict]:
    from blackwall import tools
    eng = _engine()
    try:
        texts, _parsed, single, copies = eng._race_plan(m)
    except (ValueError, TypeError, AttributeError) as exc:
        raise BadArgs(str(exc))
    host, port = tools.clean_host(m.host, m.port)
    scheme = "https" if (m.tls or m.sync_mode == "single-packet") else "http"
    connect = _connect(scheme, host or "?", port or (443 if scheme == "https" else 80))
    facts = [_fact_from_text(t, connect) for t in texts]
    cost = len(texts) * copies
    if copies > 1:                                      # the single request is sent ``copies`` times
        facts = [dict(f) for f in facts for _ in range(copies)]
    summ = {"connect": connect, "groups": len(texts), "copies": copies, "sync_mode": m.sync_mode,
            "payload_count": len([v for v in m.payloads if v != ""])}
    return cost, facts, summ
AGENT_MAX_DELAY_MS = 5000         # longest pause an agent crawl / discovery / intruder may ask between requests (more is refused)
