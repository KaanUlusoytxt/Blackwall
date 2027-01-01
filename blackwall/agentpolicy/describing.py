"""``describe``: what a call would do (cost, categories, approval text), whatever the tool."""
from __future__ import annotations
import hashlib

from typing import Optional

from blackwall import config
from blackwall.agentpolicy.authz_plan import _plan_authz
from blackwall.agentpolicy.base import BadArgs, clean_text, policy
from blackwall.agentpolicy.conduct import handed, internal
from blackwall.agentpolicy.discovery import _plan_target
from blackwall.agentpolicy.facts import _as_sent, _fact, _hops, _read_model, _render, _url_target, account_change, changing
from blackwall.agentpolicy.masking import _url_summary, redact
from blackwall.agentpolicy.routes import _JOB_TOOLS
from blackwall.agentpolicy.send_plan import _Extras, _plan_intruder, _plan_race, _plan_raw, _plan_send_request, name_refusal


def _check_exploit(b: dict, action: str) -> None:
    """What the engine refuses about an exploit-server call before it sends anything, as BadArgs: a 400 it answers
    after this check may come after the POST (``_nothing_sent``)."""
    import httpx
    from blackwall import pocgen
    path = str(b.get("path") or "")
    try:
        u = httpx.URL(str(b.get("server") or "").strip())
        if action == "VIEW_EXPLOIT" and not str(b.get("html") or "").strip():       # else the path is only a form field
            u.copy_with(path=path if path.startswith("/") else "/" + path)
    except (httpx.InvalidURL, ValueError, TypeError) as exc:
        raise BadArgs(f"exploit server URL / path: {exc}")
    if u.scheme not in ("http", "https") or not u.host:
        raise BadArgs("exploit server must be an http(s) URL")
    if action not in pocgen.ACTIONS:
        raise BadArgs(f"unknown action: {clean_text(action, 40)}")
    if action in ("STORE", "DELIVER_TO_VICTIM") and not str(b.get("html") or "").strip():
        raise BadArgs(f"{action} needs a non-empty html body")


def _exploit_fact(m, action: str) -> dict:
    """The first request ``pocgen.send_to_exploit_server`` makes for a call that writes: the form POST, or the GET of
    the stored page (VIEW_EXPLOIT without html)."""
    import httpx
    from blackwall import pocgen
    u = httpx.URL(m.server.strip())
    path = m.path if m.path.startswith("/") else "/" + m.path
    if action == "VIEW_EXPLOIT" and not m.html.strip():
        method, url, headers, body = "GET", str(u.copy_with(path=path, query=None, fragment=None)), [], b""
    else:
        method, url = "POST", str(u.copy_with(path="/", query=None, fragment=None))
        headers = [("Content-Type", "application/x-www-form-urlencoded")]
        body = pocgen.exploit_form(path, m.head, m.html, action, u.scheme == "https")
    why = []
    if method == "POST":
        why.append(f"exploit server write ({action})")
        if action != "STORE":
            why.append("then up to 3 redirects on the same host are followed (GET)")
        if action in pocgen._ACTION_PATH:
            why.append(f"the page is delivered to the victim: GET {pocgen._ACTION_PATH[action]}")
    return _fact(method, "", _url_target(url), len(body), headers, why, (url, headers, body))


def _put_in(b: dict) -> list[tuple[str, str]]:
    """[(name, text)] of what a call puts into serialized data: the command, the fields, the new values of an edit."""
    todo = [("command", b.get("command")), ("", b.get("fields"))] + [((e["path"] or [""])[-1], e.get("value")) for e in b.get("edits") or ()]
    out = []
    while todo:
        name, v = todo.pop(0)
        if isinstance(v, (dict, list)):
            todo += [(str(k), x) for k, x in (v.items() if isinstance(v, dict) else ((name, x) for x in v))]
        elif v is not None and not isinstance(v, bool) and str(v):
            out.append((name, str(v)))
    return out


def _sent(facts: list[dict]) -> dict:
    """What an approval is for besides the arguments: the requests on its card (raw bytes: each write). Global headers that a
    person changes later ask again; what is only known when it is sent (cookie jar, macros) is not in it."""
    from blackwall import approvalview
    parts = facts[0].get("wire") or [(f.get("same") or approvalview.digest(f)).encode() for f in facts]
    return {"sent": hashlib.sha256(b"".join(hashlib.sha256(p).digest() for p in parts)).hexdigest()}


def _describe(tool: str, method: str, path: str, query: str, body: bytes) -> dict:
    m, b = (None, {}) if method == "GET" else _read_model(tool, body)
    cost, cats, summ, facts = 0, [], {}, None
    planned: list[dict] = []                    # the requests of a crawl / discovery known before it runs
    shown: Optional[list[dict]] = None          # concrete requests of a call without ``facts``, for the human's view
    detail: list[str] = []
    refused: Optional[str] = None               # why the engine will refuse the call, known before a human is asked
    judged: Optional[tuple[frozenset, int]] = None
    outside = False                             # a part of the call that the engine will leave out: not in the scope
    if tool == "send_request":
        cost, facts, summ = _plan_send_request(m)
    elif tool == "run_intruder":
        cost, facts, summ = _plan_intruder(m)
    elif tool == "race_run":
        cost, facts, summ = _plan_race(m)
        cats.append("race")
    elif tool == "raw_send":
        cost, facts, summ = _plan_raw(m)
        cats.append("raw")
        shown = facts[:1]                       # one card with all bytes; the text names every request found in them
    elif tool == "run_authz":
        cost, detail, summ, unsafe, writes, shown, refused = _plan_authz(b)
        if unsafe:
            cats.append("unsafe_method")        # replays of state-changing flows (low / no / privileged session)
        judged = (writes, summ["flows"])
        b = {**b, "state_changing_flows": sorted(writes)}       # part of the fingerprint: another selection asks again
    elif tool == "probe_hosts":
        from blackwall import recon
        max_hosts = max(1, min(int(b["max_hosts"]), recon.MAX_HOSTS))
        try:
            f = recon.new_probe_fields(b["hosts"], b["schemes"] or ["https", "http"], bool(b["follow_redirects"]),
                                       max_hosts, recon.DEFAULT_RPS, 10, 10.0, allow_empty=True)
        except (TypeError, ValueError, AttributeError):
            raise BadArgs("'hosts' / 'schemes' must be lists of strings")
        outside = any(not config.host_in_strict_scope(recon.split_host(h)[0]) for h in f["entries"])
        hosts = len(f["entries"]) or max_hosts
        cost = hosts * len(f["schemes"]) * _hops(bool(b["follow_redirects"]))   # a redirect hop is a request too
        summ = {"hosts": hosts, "domain": b.get("domain"), "schemes": f["schemes"], "max_requests_est": cost}
        shown = [_fact("GET", "", _url_target(u), 0, (), raw=(u, [], b""))
                 for u in (f"{s}://{h}/" for h in f["entries"][:20] for s in f["schemes"])]
    elif tool in ("crawl", "discover_content"):
        cost, summ, planned, loan = _plan_target(tool, m, b)
        extras = _Extras("crawler" if tool == "crawl" else "discovery", None, loan=loan)
        planned = [extras.judge(f) for f in planned]
        shown = [f for f in planned if f["found"].guesses or f["found"].unread or f["found"].places[1:] or f["account"]]     # what there is to judge
        shown = sorted(shown, key=lambda f: not f["account"])[:20] or (planned[:1] if internal(planned[:1]) else [])
        names = [clean_text(k, 60) for k, _ in config.active_headers(extras.cfg)]
        detail = [f"  + {n}" for n in extras.notes(str(b.get("start_url") or b.get("base_url") or "").strip(), ())
                  + ((f"global headers are added: {', '.join(names)}",) if names else ())]
    elif tool == "exploit_server":
        action = str(b.get("action", "STORE"))
        _check_exploit(b, action)
        # STORE / ACCESS_LOG: one request. VIEW_EXPLOIT / DELIVER_TO_VICTIM: the POST, up to 3 redirect hops
        # (pocgen.send_to_exploit_server) and the action's own GET.
        cost = 5 if action in ("DELIVER_TO_VICTIM", "VIEW_EXPLOIT") else 1
        summ = {"server": _url_summary(b.get("server") or ""), "action": action, "path": b.get("path"),
                "html_bytes": len(b.get("html") or "")}
        if action in ("STORE", "DELIVER_TO_VICTIM", "VIEW_EXPLOIT"):     # VIEW_EXPLOIT posts the form too
            cats.append("exploit_write")
            shown = [_exploit_fact(m, action)]
    elif tool in ("browser_open", "browser_nav"):
        cost = 1 if b.get("url") else 0           # the page navigation; sub-resources are not counted
        summ = {"url": _url_summary(b.get("url") or ""), "session": b.get("name")}
        if cost:
            shown = [_fact("GET", "", _url_target(b["url"]), 0, (), raw=(b["url"], [], b""))]
            shown[0]["account"] = account_change(shown[0]["found"], (), True)          # (the window keeps its cookies)
        if b.get("session_from_flow_id") is not None:     # the flow id only, never its cookies
            summ["session_from_flow_id"] = b["session_from_flow_id"]
    elif tool == "browse_page":
        # nothing is charged here: each request of the page is judged and charged when it is made (``charge_page_request``)
        summ = {"url": _url_summary(b.get("url") or ""), "steps": [s.get("action") for s in b.get("steps") or ()],     # (never what is typed)
                **({"script_chars": len(b["script"])} if b.get("script") else {}),
                **({"session_from_flow_id": b["session_from_flow_id"]} if b.get("session_from_flow_id") is not None else {})}
    elif tool.startswith("browser_"):
        summ = {"session": b.get("name")}
        if tool == "browser_eval":
            summ["expression_chars"] = len(b.get("expression") or "")
        elif tool == "browser_type":
            summ["text_chars"] = len(b.get("text") or "")   # never the text (may be a password)
    elif tool in ("decode", "jwt_decode", "jwt_sign"):
        summ = {"chars": len(body or b"")}
    elif tool in ("serialized_read", "serialized_build"):
        # sends nothing; once wrapped, what is in the data is hard to see, so its command is on the record here
        summ = {"chars": len(body or b""), **({"edits": len(b["edits"])} if b.get("edits") else {}),
                **{k: b[k] for k in ("format", "proof") if b.get(k)}}
        summ |= {k: redact(clean_text(b[k]), 300) for k in ("class_name", "command", "callback") if b.get(k)}
        planned = [{"found": handed(_put_in(b)), "connect": ""}]
    elif tool == "find_subdomains":
        summ = {"domain": b.get("domain")}          # third-party lookups only: not target requests
    elif tool == "record_finding":
        pr = b.get("proof") if isinstance(b.get("proof"), dict) else {}
        summ = {"title": clean_text(b.get("title"), 100), "vuln_class": clean_text(b.get("vuln_class"), 40),
                "url": _url_summary(b.get("url") or ""), "proof_kind": clean_text(pr.get("kind") or "none", 20)}
    elif tool in ("get_history", "get_flow", "get_ws_messages", "check_oast", "job_status", "scope_read", "get_agent_status",
                  "list_findings", "verify_finding"):
        summ = {"query": redact(query, 120)} if query else {}
    elif tool == "retest_finding":
        summ = {"session_from_flow_id": b.get("session_from_flow_id")} if b.get("session_from_flow_id") else {}
    elif tool in ("get_coverage", "get_sitemap", "target_job", "target_wordlists"):   # reads: nothing charged
        summ = {"query": redact(query, 120)} if query else {}
    else:
        summ = {}
    if facts is not None:
        detail, counts = _render(facts)
        lines_ = list(dict.fromkeys(f"{f['line']} -> {f['connect']}" for f in sorted(facts, key=lambda f: not (f["unsafe"] or f["account"]))))
        summ = {**summ, **counts, "request_lines": lines_[:5]}
        if counts["unsafe_requests"]:
            cats.append("unsafe_method")
    if tool in ("send_request", "run_intruder", "race_run", "raw_send") and isinstance(b, dict) and b.get("allow_foreign_host"):
        # the call asks to address names outside the scope (Host header injection test): its own category
        cats.append("foreign_host")
        summ = {**summ, "allow_foreign_host": True}
    # what the requests themselves do (``conduct``); a probe and the exploit server carry nothing to the target
    conduct = facts if facts is not None else shown if tool == "run_authz" or tool.startswith("browser_") else planned
    if tool == "run_authz":
        extras = _Extras(tool, False)
        conduct = shown = [extras.judge(f) for f in shown]
    if any(f["found"].unread for f in conduct or ()):
        cats += ["password_guess", "internal_address"]
    guesses = frozenset().union(*(f["found"].guesses for f in conduct or ()))         # judged with the earlier ones (``_decide``)
    if inside := internal(conduct or ()):
        cats.append("internal_address")
        detail = [f"INTERNAL ADDRESS: {'; '.join(inside[:20])}" + (f" and {len(inside) - 20} more" if len(inside) > 20 else ""),
                  *detail]
    does, kinds = changing(f for f in conduct or () if f.get("account"))
    if does:
        cats.append("account_change")
        summ = {**summ, "account_change": kinds}
        detail = [f"ACCOUNT CHANGE: {'; '.join(does[:20])}" + (f" and {len(does) - 20} more" if len(does) > 20 else ""), *detail]
    cats = list(dict.fromkeys(cats))
    thr = policy()["approval"]["large_job_threshold"]
    if tool in ("run_intruder", "run_authz", "probe_hosts") and cost > thr:
        cats.append("large_job")
    if tool in ("crawl", "discover_content") and cost > thr:
        cats.append("large_job")
    if shown and facts is None:     # authz, probe, exploit server: the same send path adds the global headers and runs the plugins
        extras = _Extras(tool, False)
        shown = [dict(f, raw=(f["raw"][0], _as_sent(f["raw"][1], f["raw"][2], extras.cfg), f["raw"][2]),
                      adds=extras.notes(f["raw"][0], ())) for f in shown]
    if facts and (cats or guesses):
        refused = name_refusal(tool, m, facts)
    return {"cost": cost, "refused": refused, "categories": cats, "summary": summ, "job": tool in _JOB_TOOLS, "detail": detail,
            "canon": b | _sent(facts) if facts and isinstance(b, dict) else b if m is not None else None, "authz_judged": judged,
            "guesses": guesses, "outside": outside,
            "shown": facts if facts is not None and shown is None else shown or [],
            "count": len(shown or facts) if facts is not None else len(shown or ()) if tool == "run_authz" else cost}


def describe(tool: str, method: str, path: str, query: str, body: bytes) -> dict:
    """What the call would do: {"cost": target requests, "categories": [...], "summary": {...}, "job": bool,
    "detail": approval text lines}. The summary is safe to store (no header/cookie/body values). The cost and the
    text come from the concrete requests the engine will build. Raises BadArgs for anything unreadable (never
    another exception: the caller answers HTTP 400)."""
    try:
        return _describe(tool, method, path, query, body)
    except BadArgs:
        raise
    except Exception as exc:  # noqa: BLE001 — a malformed argument must be a 400 + audit row, never a 500
        raise BadArgs(f"the arguments could not be read ({type(exc).__name__}: {clean_text(exc, 120)})")
