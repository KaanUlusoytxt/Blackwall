"""Limits and cost of an agent's ``crawl`` and ``discover_content``."""
from __future__ import annotations

import re
import time
from typing import Any, Optional

from blackwall.agentpolicy.accounts import Loan, lend
from blackwall.agentpolicy.base import BadArgs, CATEGORIES, OUT_OF_SCOPE, RuleRefused, policy
from blackwall.agentpolicy.conduct import Seen, internal, over_limit
from blackwall.agentpolicy.facts import _engine, _fact, _url_target, account_change
from blackwall.agentpolicy.masking import _url_summary
from blackwall.agentpolicy.runs import _lock, current, get_run, note
from blackwall.agentpolicy.send_plan import AGENT_MAX_DELAY_MS, _Extras

# The rules below hold for AGENT callers only (a human's crawl / discovery is unchanged). They are checked
# twice: here, before anything is charged or sent (400 + audit row), and again by the engine endpoint
# (``web.app.api_crawl`` / ``api_discover``, agent context), which also applies the exclude pattern.
AGENT_MAX_CRAWL_PAGES = 300       # most pages one agent crawl may fetch (more is refused, never clipped)
AGENT_MAX_DISCOVERY = 2000        # most tries (words x extensions) one agent content discovery may send
AGENT_MAX_EXTRA_WORDS = 200       # most words an agent may add to a built-in wordlist
AGENT_MAX_WORD_LEN = 100          # longest extra word / extension an agent may give
AGENT_MAX_EXCLUDE_TERMS = 20
_EXCLUDE_TERM = re.compile(r"[A-Za-z0-9_\-./%=~]{1,64}")


def agent_crawl_exclude(value: Any) -> str:
    """The exclude pattern of an AGENT crawl: the default one (logout / sign-out / delete ...) ALWAYS, plus the
    literal terms the agent gave ('|'-separated, matched case-insensitively anywhere in the URL). An agent can
    add exclusions but never remove the default; its terms are escaped, so no regex of its own runs in the engine
    (no catastrophic backtracking). Empty / missing / the default itself: the default only. ValueError if a term
    is not a plain word."""
    from blackwall import target
    raw = "" if value is None else str(value)
    if raw.strip() in ("", target.DEFAULT_EXCLUDE):
        return target.DEFAULT_EXCLUDE
    terms = [t for t in raw.split("|")]
    if len(terms) > AGENT_MAX_EXCLUDE_TERMS or not all(_EXCLUDE_TERM.fullmatch(t) for t in terms):
        raise ValueError(f"exclude: an agent gives at most {AGENT_MAX_EXCLUDE_TERMS} literal terms separated by '|' "
                         "(letters, digits and - _ . / % = ~ only; no regex). They are added to the default "
                         "exclusion (logout, sign-out, delete ...), which always applies.")
    return target.DEFAULT_EXCLUDE + "|" + "|".join(re.escape(t) for t in dict.fromkeys(terms))


def _delay_refusal(b: dict) -> Optional[str]:
    """An agent's background job may not be stretched without end by a huge ``delay_ms`` (it would keep a
    max_concurrent_jobs slot and keep sending long after the agent stopped looking)."""
    if int(b.get("delay_ms") or 0) > AGENT_MAX_DELAY_MS:
        return f"delay_ms={b.get('delay_ms')}: an agent crawl / discovery may wait at most {AGENT_MAX_DELAY_MS} ms between requests"
    return None


def crawl_refusal(b: dict) -> Optional[str]:
    """Why an AGENT may not start this crawl (``b``: the validated CrawlIn as a dict), or None."""
    from blackwall import target
    if b.get("js"):
        return ("the browser crawler (js=true) is not available to an agent: its Chromium sends through the "
                "proxy listener, outside the agent's send limits. Use the plain crawler (js=false).")
    if b.get("submit_post_forms"):
        return "an agent crawl never submits POST forms (submit_post_forms must be false)"
    if b.get("login_url") or b.get("username") or b.get("password"):
        return "login_url / username / password belong to the browser crawler, which an agent cannot use"
    if int(b.get("max_pages") or 0) > AGENT_MAX_CRAWL_PAGES:
        return f"max_pages={b.get('max_pages')}: an agent crawl may fetch at most {AGENT_MAX_CRAWL_PAGES} pages"
    why = _delay_refusal(b)
    if why:
        return why
    try:
        exclude = agent_crawl_exclude(b.get("exclude"))
    except ValueError as exc:
        return str(exc)
    start = str(b.get("start_url") or "").strip()
    if target.exclude_matcher(exclude, whole_url=True)(start):   # the start page too, not only queued links
        origin = re.match(r"[^:/]*://[^/?#]*", start)
        if origin and re.search(exclude, origin.group()):
            return ("start_url matches the crawl exclusion (logout / sign-out / delete ... or one of your terms) in its "
                    "host name: an agent cannot crawl this host. Use send_request, or ask the user to crawl it.")
        return ("start_url matches the crawl exclusion (logout / sign-out / delete ... or one of your terms): an "
                "agent crawl never fetches such a URL. Start from another page.")
    return None


def crawl_cost(b: dict) -> int:
    """Requests one crawl can send: ``max_pages`` (the engine never fetches more) plus robots.txt itself (its
    paths are pages and count against ``max_pages``; it is not fetched at max_depth 0)."""
    pages = max(1, min(int(b.get("max_pages") or 0), 5000))
    return pages + (1 if b.get("robots") and max(0, min(int(b.get("max_depth") or 0), 20)) > 0 else 0)


def discover_refusal(b: dict, words: list, exts: list) -> Optional[str]:
    """Why an AGENT may not start this content discovery (``b``: the validated DiscoverIn as a dict; ``words`` /
    ``exts``: what the engine will try, from ``web.app._discover_words``), or None."""
    from blackwall import target
    if b.get("wordlist") and b["wordlist"] not in target.wordlists():
        return f"wordlist: an agent may use only the built-in wordlists ({', '.join(target.wordlists())})"
    extra = b.get("words") or []
    if len(extra) > AGENT_MAX_EXTRA_WORDS:
        return f"an agent may add at most {AGENT_MAX_EXTRA_WORDS} extra words (got {len(extra)})"
    if any(len(str(w)) > AGENT_MAX_WORD_LEN for w in extra) or \
            any(len(str(e)) > AGENT_MAX_WORD_LEN for e in (b.get("extensions") or [])):
        return f"extra words and extensions may be at most {AGENT_MAX_WORD_LEN} characters long"
    why = _delay_refusal(b)
    if why:
        return why
    if int(b.get("recursion") or 0) != 0:
        return "recursion is not available to an agent (its request count is not known in advance): use 0"
    if b.get("robots"):
        return ("robots=true is not available to an agent (robots.txt decides how many paths are fetched): "
                "use robots=false")
    total = len(words) * len(exts)
    if total > AGENT_MAX_DISCOVERY:
        return (f"{len(words)} words x {len(exts)} (without an extension and with each) = {total} tries; an agent content discovery may "
                f"send at most {AGENT_MAX_DISCOVERY}")
    return None


def _gets(urls: list[str], loan: Optional[Loan] = None) -> list[dict]:
    seen = Seen()
    facts = [_fact("GET", f"GET {re.sub(r'^[^/]*//[^/?#]*', '', u) or '/'} HTTP/1.1", _url_target(u), 0, (), raw=(u, [], b""), seen=seen) for u in urls]
    if loan is not None:
        extras = _Extras("crawler", None, plugins_run=False, loan=loan)
        for f in facts:
            extras.judge(f)["adds"] = extras.notes(f["raw"][0], ())
    return facts


def without_account_words(base: str, words: list[str], exts: list[str]) -> tuple[list[str], list[str]]:
    """(``words``, the ones left out) of a content discovery that goes with a session: it guesses addresses, and must not guess
    the ones that log the account out, change it or delete something (``logout``, ``delete``), whatever the policy allows."""
    from blackwall import target
    excluded = target.exclude_matcher(target.DEFAULT_EXCLUDE)
    urls = [target.try_url(base, w, e) for w in words for e in exts]
    costly = {u for u, f in zip(urls, _gets(urls)) if excluded(u) or account_change(f["found"], (), True)}
    left = [w for w in words if any(target.try_url(base, w, e) in costly for e in exts)]
    return [w for w in words if w not in set(left)], left


NO_WORDS = ("with a session no word is left to try below base_url: each address looks like a logout, a deletion or a change of the "
            "account. Use another base_url, or leave the session out")


def page_refusal(url: str, loan: Optional[Loan] = None) -> Optional[str]:
    """The category for which ``send_request`` would not send this ``GET`` without a human (or not at all; ``out_of_scope``:
    the host was taken out of the scope meanwhile), None when it would. For the pages a crawl finds: the target writes their
    addresses, so a link to ``/fetch?url=http://10.0.0.5/`` must not do what the agent itself may not. A password or code in
    the URL counts as tried, as for every call. ``loan``: the session it would go with."""
    from blackwall import config
    fact, cur = _gets([url])[0], current.get()
    if not config.host_in_strict_scope(config.bare_host(fact["connect"].rpartition("://")[2])):     # taken out while the crawl runs
        note(get_run(*cur) if cur else None, [OUT_OF_SCOPE], "refused")
        return OUT_OF_SCOPE
    found, appr = fact["found"], policy()["approval"]
    if found.account or found.unread:
        _Extras("crawler", None, plugins_run=False, loan=loan).judge(fact)
    cats = ["unsafe_method"] * fact["unsafe"] + ["password_guess"] * bool(found.unread)
    cats += ["internal_address"] * bool(found.unread or internal([fact])) + ["account_change"] * bool(fact["account"])
    run = get_run(*cur) if cur else None
    with _lock:
        now = time.time()
        if found.guesses and (run is None or over_limit(run.tried, found.guesses, appr["password_guess_threshold"], now)):
            cats.append("password_guess")
        why = next((c for c in cats if appr[CATEGORIES[c][0]] != "allow"), None)
        if found.guesses and run and not why:
            run.tried.append((now, found.guesses))
    note(run, [why] if why else cats, "refused" if why else "allowed")
    return why


def _plan_target(tool: str, m, b: dict) -> tuple[int, dict, list[dict]]:
    """(cost, summary, the requests known now) of an agent crawl / content discovery; RuleRefused if the agent rules refuse
    it. Known are the first page of a crawl and every try of a discovery; the links a crawl finds are judged one by one
    (``page_refusal``)."""
    sess = {"session_from_flow_id": m.session_from_flow_id} if m.session_from_flow_id is not None else {}
    if tool == "crawl":
        why = crawl_refusal(b)
        if why:
            raise RuleRefused(why)
        cost, start = crawl_cost(b), str(b.get("start_url") or "").strip()
        return cost, {"start_url": _url_summary(b.get("start_url") or ""), "max_pages": b.get("max_pages"),
                      "max_depth": b.get("max_depth"), "robots": bool(b.get("robots")),
                      "submit_get_forms": bool(b.get("submit_get_forms")), "max_requests_est": cost} | sess, _gets(
                          [start], lend(m.session_from_flow_id, False, start) if sess else None)
    import httpx
    from blackwall import target
    try:
        words, exts = _engine()._discover_words(m)
    except ValueError as exc:
        raise BadArgs(str(exc))
    why = discover_refusal(b, words, exts)
    if why:
        raise RuleRefused(why)
    from blackwall.web.target_routes import discover_base
    try:
        base = discover_base(b.get("base_url") or "")
    except (httpx.InvalidURL, ValueError) as exc:
        raise BadArgs(f"base_url: {exc}")
    loan = lend(m.session_from_flow_id, False, base) if sess else None
    if loan and not (words := without_account_words(base, words, exts)[0]):
        raise RuleRefused(NO_WORDS)
    cost = len(words) * len(exts) + len(exts)       # + one "not found" baseline per extension
    return cost, {"base_url": _url_summary(b.get("base_url") or ""), "wordlist": b.get("wordlist"),
                  "words": len(words), "extensions": exts[:10], "max_requests_est": cost} | sess, _gets(
                      [target.try_url(base, w, e) for e in exts for w in words], loan)
