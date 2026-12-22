"""Build docs/lab-coverage.md from portswigger-labs.tsv and the rules below.

    python3 docs/labs/build_coverage.py

The status of a lab is an assessment from Blackwall's code (what each lab needs vs.
what the tool can do), not a record of solving it. The "solved" column is filled in
by hand once a lab has been solved by an AI model driving Blackwall, with no other testing tool (SOLVED below).
"""
from __future__ import annotations

import re
from collections import Counter, OrderedDict
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "lab-coverage.md"

OK, WORK, MISSING, CHECK = "ok", "workaround", "missing", "check"
ICON = {OK: "✅", WORK: "🟡", MISSING: "❌", CHECK: "❓"}
LEVEL = {"A": "Apprentice", "P": "Practitioner", "E": "Expert"}

# Gaps: what is missing, and which labs it holds back. Phase = roadmap phase.
GAPS = OrderedDict([
    ("G1", ("**Closed (Faz 13):** Repeater sends duplicate `Host`, absolute-form targets, hand-written "
            "`Transfer-Encoding` bodies, obfuscated header lines and Content-Length as written "
            "(byte for byte over a socket, Burp's *Update Content-Length* option).", "13 ✓")),
    ("G2", ("**Closed (Faz 13):** the Race tab sends a group of *different* requests (separated by `---`) "
            "or one request per payload (Turbo-Intruder style) in one single-packet / last-byte burst.", "13 ✓")),
    ("G3", ("**Closed (Faz 13):** Raw HTTP/2 (malformed) decodes `\\r\\n`/`\\xHH` escapes in header names "
            "and values, and pseudo-header lines (`:path: ...`) override the request line — request tunnelling.", "13 ✓")),
    ("G4", ("**Closed (Faz 13):** Raw HTTP/1.1 pauses request 1 after a marker (default: end of headers) and "
            "can send request 2 only after response 1 on the same connection — pause-based desync.", "13 ✓")),
    ("G5", ("**Closed (Faz 13):** the scanner unpacks nested data in parameter and cookie values "
            "(URL-encoded, base64, JSON, `:`/`|` separated, three layers deep) and re-encodes around the payload.", "13 ✓")),
    ("G6", ("**Closed (Faz 13):** built-in payload lists in Intruder and Race (XSS tags, event handlers, "
            "delimiters, upload extensions, traversal sequences, JWT secrets).", "13 ✓")),
    ("G7", ("**Closed (Faz 16):** Tools → CSRF PoC builds the attack page from a History request (form or "
            "top-level navigation, urlencoded / multipart / text/plain JSON trick, dropped or edited fields, "
            "pre-step image for cookie injection, Referer suppression or pushState query); Tools → Clickjacking "
            "frames the target over multistep decoys (sandbox against frame busters); one click stores or "
            "delivers either on the exploit server.", "16 ✓")),
    ("G8", ("**Closed (Faz 13):** JWT tab cracks weak HS256/384/512 secrets offline (built-in list + wordlist).", "13 ✓")),
    ("G9", ("**Closed (Faz 15):** Tools → DOM scanner drives a headless Chromium: canaries in URL parameters, "
            "the fragment, `window.name`, web messages (built from the page's listeners) and prototype pollution "
            "sources (with sanitizer bypasses and a gadget scan); every sink hit is confirmed with a payload that must run.", "15 ✓")),
    ("G10", ("**Closed (Faz 13):** Repeater carries binary data as `{{hex:…}}` / `{{b64:…}}` markers (sent as bytes); "
             "binary History bodies open with readable parts as text; *Insert file* adds a file at the cursor.", "13 ✓")),
    ("G11", ("**Closed (Faz 13):** WebSocket Repeater opens new connections with an edited handshake "
             "(X-Forwarded-For, Origin, Cookie) and sends text/binary messages; injection into live proxied "
             "connections stays in the WebSocket tab.", "13 ✓")),
    ("G12", ("**Closed (Faz 13):** event-stream answers are read up to the JSON-RPC response (no hang on open "
             "streams), and Tools → MCP discovers a server (initialize, session id, tools / resources / templates / "
             "prompts) and turns each into a Repeater request.", "13 ✓")),
    ("G13", ("**Closed (Faz 13):** Decoder and Intruder processing have every-character entities "
             "(`&#NN;`, `&#xHH;`), `\\uXXXX` / `\\xHH` escapes and their decoding, every-byte URL encoding.", "13 ✓")),
    ("G14", ("DOM clobbering: the DOM scanner lists the clobberable globals (`window.x || …`), but the "
             "clobbering markup is written by hand.", "—")),
    ("G15", ("Cross-site WebSocket hijacking: the CSRF PoC navigates to the sibling-domain XSS, but the "
             "WebSocket script inside it is written by hand.", "—")),
    ("EXT", ("Needs an external tool, as with Burp (ysoserial, PHPGGC, hashcat, git-dumper).", "—")),
])

# (topic prefix or None, title regex or None, status, tools, gaps). First match wins.
RULES = [
    # --- specific labs first -------------------------------------------------
    (None, r"filter bypass via XML encoding", OK, "Repeater, Decoder (&#xHH; entities)", []),
    (None, r"most tags and attributes blocked|all tags blocked except custom|some SVG markup allowed|event handlers and href attributes blocked",
     OK, "Intruder (built-in XSS tag / event lists), exploit server", []),
    (None, r"Exploiting cross-site scripting to (steal cookies|capture passwords)", OK, "Repeater, OAST (Collaborator)", []),
    (None, r"Bypassing access controls via HTTP/2 request tunnelling|Web cache poisoning via HTTP/2 request tunnelling",
     OK, "Raw (HTTP/2 malformed: escapes in names, `:path` override)", []),
    (None, r"pause-based", OK, "Raw (pause after headers, sequential)", []),
    (None, r"^0\.CL request smuggling", CHECK, "Raw (sequential, pause), Repeater (verbatim)", []),
    (None, r"Client-side desync", WORK, "Raw, exploit server, browser", []),
    (None, r"Response queue poisoning|H2\.CL|HTTP/2 request (smuggling|splitting) via CRLF", OK, "Raw (HTTP/2, malformed)", []),
    (None, r"Web shell upload via race condition", OK, "Race (request group: upload + fetch)", []),
    (None, r"polyglot web shell", OK, "Repeater (binary markers / insert file)", []),
    (None, r"weak signing key", OK, "JWT tab (secret search)", []),
    (None, r"Offline password cracking", WORK, "Repeater, OAST", ["EXT"]),
    (None, r"Scanning non-standard data structures", OK, "Active scanner (nested insertion points), OAST", []),
    (None, r"targeted scanning", OK, "Active scanner (XInclude)", []),
    (None, r"Limit overrun race conditions", OK, "Race (single-packet)", []),
    (None, r"Bypassing rate limits via race conditions", OK, "Race (payload list)", []),
    (None, r"web cache poisoning via ambiguous requests|SSRF via flawed request parsing",
     OK, "Repeater (verbatim: duplicate Host / absolute-form)", []),
    (None, r"connection state attack", OK, "Raw (two requests on one connection, sequential)", []),
    (None, r"Manipulating the WebSocket handshake", OK, "WebSocket Repeater (edited handshake)", []),
    (None, r"Information disclosure in version control history", WORK, "Content discovery", ["EXT"]),
    (None, r"Apache Commons|pre-built gadget chain|documented gadget chain|custom gadget chain|PHAR deserialization",
     WORK, "Decoder, Repeater", ["EXT"]),
    (None, r"File path traversal|path delimiters|normalization|URL normalization|Parameter cloaking",
     OK, "Repeater, Intruder (verbatim request-target since Faz 11)", []),
    # --- whole topics --------------------------------------------------------
    ("sql-injection", None, OK, "Repeater, Intruder, OAST (Collaborator)", []),
    ("cross-site-scripting/dom-based", None, OK, "DOM scanner, DOM XSS monitor, browser", []),
    ("cross-site-scripting", None, OK, "Repeater, exploit server", []),
    ("csrf", r"sibling domain", WORK, "CSRF PoC (navigation), Repeater, exploit server", ["G15"]),
    ("csrf", None, OK, "CSRF PoC, Repeater, exploit server", []),
    ("clickjacking", None, OK, "Clickjacking generator, exploit server", []),
    ("dom-based", r"(?i)clobber", WORK, "DOM scanner (clobbering candidates), Repeater, exploit server", ["G14"]),
    ("dom-based", None, OK, "DOM scanner (web messages, open redirect, cookie sinks; confirmed payloads), exploit server", []),
    ("cors", None, OK, "Repeater, exploit server", []),
    ("xxe", None, OK, "Repeater, OAST, exploit server", []),
    ("ssrf", None, OK, "Repeater, Intruder, OAST", []),
    ("request-smuggling", None, OK, "Repeater (verbatim, Update Content-Length off), Raw (two requests on one socket)", []),
    ("os-command-injection", None, OK, "Repeater, OAST", []),
    ("server-side-template-injection", None, OK, "Repeater", []),
    ("access-control", None, OK, "Repeater, Match & Replace", []),
    ("authentication", None, OK, "Intruder (pitchfork, grep, timing), session macros", []),
    ("websockets", None, OK, "WebSocket history + inject, exploit server, OAST", []),
    ("web-cache-poisoning", None, OK, "Repeater, Param Miner", []),
    ("deserialization", None, OK, "Decoder, Repeater", []),
    ("information-disclosure", None, OK, "Repeater, content discovery, find comments", []),
    ("logic-flaws", None, OK, "Repeater, Intruder, session macros", []),
    ("host-header", None, OK, "Repeater, Intruder (Host payloads), OAST", []),
    ("oauth", None, OK, "Proxy, Repeater, exploit server", []),
    ("file-upload", None, OK, "Repeater (multipart)", []),
    ("jwt", None, OK, "JWT tab", []),
    ("prototype-pollution/client-side", None, OK, "DOM scanner (pollution sources, gadget scan, confirmed payloads), exploit server", []),
    ("prototype-pollution", None, OK, "Repeater, OAST", []),
    ("graphql", None, OK, "Repeater, Intruder", []),
    ("race-conditions", None, OK, "Race (request groups)", []),
    ("nosql-injection", None, OK, "Repeater, Intruder", []),
    ("api-testing", None, OK, "Repeater, content discovery", []),
    ("llm-attacks/ai-powered-scanner-vulnerabilities", None, OK, "Repeater / browser (stored injection), OAST, exploit server — the lab runs the AI scanner", []),
    ("llm-attacks", None, OK, "Browser, exploit server", []),
    ("web-cache-deception", None, OK, "Repeater, Intruder", []),
    ("mcp", None, OK, "Tools → MCP discovery, Repeater (event streams), Intruder (session ids), exploit server", []),
]

# Labs solved end to end with an AI model driving Blackwall and no other testing tool (title -> date). Filled in during Faz 17.
SOLVED: dict[str, str] = {
    "CSRF vulnerability with no defenses": "2026-12-04",
    "CSRF where token validation depends on request method": "2026-12-05",
    "CSRF where token validation depends on token being present": "2026-12-05",
    "CSRF where token is not tied to user session": "2026-12-05",
    "CSRF where token is tied to non-session cookie": "2026-12-05",
    "CSRF where token is duplicated in cookie": "2026-12-05",
    "SameSite Lax bypass via method override": "2026-12-05",
    "SameSite Strict bypass via client-side redirect": "2026-12-05",
    "CSRF where Referer validation depends on header being present": "2026-12-05",
    "CSRF with broken Referer validation": "2026-12-05",
    "Basic clickjacking with CSRF token protection": "2026-12-05",
    "Clickjacking with form input data prefilled from a URL parameter": "2026-12-05",
    "Clickjacking with a frame buster script": "2026-12-05",
    "SQL injection vulnerability in WHERE clause allowing retrieval of hidden data": "2026-12-05",
    "SQL injection attack, querying the database type and version on Oracle": "2026-12-05",
    "Reflected XSS into HTML context with nothing encoded": "2026-12-05",
    "DOM XSS in document.write sink using source location.search inside a select element": "2026-12-05",
    "DOM XSS using web messages": "2026-12-05",
    "Exploiting DOM clobbering to enable XSS": "2026-12-05",
    "CORS vulnerability with basic origin reflection": "2026-12-05",
    "Exploiting XXE using external entities to retrieve files": "2026-12-05",
    "Blind XXE with out-of-band interaction": "2026-12-05",
    "Exploiting XXE to retrieve data by repurposing a local DTD": "2026-12-05",
    "Basic SSRF against the local server": "2026-12-05",
    "Blind SSRF with out-of-band detection": "2026-12-05",
    "Blind SSRF with Shellshock exploitation": "2026-12-05",
    "HTTP request smuggling, confirming a CL.TE vulnerability via differential responses": "2026-12-05",
    "OS command injection, simple case": "2026-12-05",
    "Blind OS command injection with time delays": "2026-12-05",
    "Basic server-side template injection": "2026-12-05",
    "File path traversal, simple case": "2026-12-05",
    "File path traversal, traversal sequences blocked with absolute path bypass": "2026-12-05",
    "Unprotected admin functionality": "2026-12-05",
    "URL-based access control can be circumvented": "2026-12-05",
    "Username enumeration via different responses": "2026-12-08",
    "Username enumeration via subtly different responses": "2026-12-08",
    "Broken brute-force protection, multiple credentials per request": "2026-12-08",
    "Manipulating WebSocket messages to exploit vulnerabilities": "2026-12-08",
    "Cross-site WebSocket hijacking": "2026-12-08",
    "Web cache poisoning with an unkeyed header": "2026-12-08",
    "Web cache poisoning to exploit a DOM vulnerability via a cache with strict cacheability criteria": "2026-12-08",
    "Modifying serialized objects": "2026-12-08",
    "Modifying serialized data types": "2026-12-08",
    "Developing a custom gadget chain for Java deserialization": "2026-12-08",
    "Information disclosure in error messages": "2026-12-08",
    "Information disclosure in version control history": "2026-12-08",
    "Excessive trust in client-side controls": "2026-12-08",
    "Low-level logic flaw": "2026-12-08",
    "Bypassing access controls using email address parsing discrepancies": "2026-12-08",
    "Basic password reset poisoning": "2026-12-08",
    "Password reset poisoning via dangling markup": "2026-12-08",
    "Authentication bypass via OAuth implicit flow": "2026-12-08",
    "SSRF via OpenID dynamic client registration": "2026-12-08",
    "Stealing OAuth access tokens via a proxy page": "2026-12-08",
    "Remote code execution via web shell upload": "2026-12-08",
    "Web shell upload via path traversal": "2026-12-08",
    "Web shell upload via race condition": "2026-12-08",
    "JWT authentication bypass via unverified signature": "2026-12-08",
    "JWT authentication bypass via weak signing key": "2026-12-08",
    "JWT authentication bypass via algorithm confusion": "2026-12-08",
    "Discovering vulnerabilities quickly with targeted scanning": "2026-12-08",
    "Scanning non-standard data structures": "2026-12-08",
    "Client-side prototype pollution via browser APIs": "2026-12-08",
    "Exfiltrating sensitive data via server-side prototype pollution": "2026-12-08",
    "Accessing private GraphQL posts": "2026-12-09",
    "Accidental exposure of private GraphQL fields": "2026-12-09",
    "Limit overrun race conditions": "2026-12-09",
    "Bypassing rate limits via race conditions": "2026-12-09",
    "Partial construction race conditions": "2026-12-09",
    "Detecting NoSQL injection": "2026-12-09",
    "Exploiting an API endpoint using documentation": "2026-12-09",
    "Exploiting server-side parameter pollution in a REST URL": "2026-12-09",
    "Exploiting LLM APIs with excessive agency": "2026-12-09",
    "Exploiting path mapping for web cache deception": "2026-12-09",
    "Exploiting path delimiters for web cache deception": "2026-12-09",
    "Exploiting exact-match cache rules for web cache deception": "2026-12-09",
    "SQL injection in an MCP server tool": "2026-12-09",
    "MCP server authentication fails open": "2026-12-09",
    "0.CL request smuggling": "2026-12-11",
    "Exploiting NoSQL operator injection to bypass authentication": "2026-12-11",
    "DOM XSS in AngularJS expression with angle brackets and double quotes HTML-encoded": "2026-12-11",
}


def load() -> list[dict]:
    labs = []
    for line in (HERE / "portswigger-labs.tsv").read_text("utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        level, topic, title = line.split("\t")
        labs.append({"level": level, "topic": topic, "title": title})
    return labs


def classify(lab: dict) -> tuple[str, str, list[str]]:
    for prefix, rx, status, tools, gaps in RULES:
        if prefix and not (lab["topic"] == prefix or lab["topic"].startswith(prefix + "/")):
            continue
        if rx and not re.search(rx, lab["title"], re.I):
            continue
        return status, tools, gaps
    raise ValueError(f"no rule for {lab}")


# Faz 17 field sample: 2-3 labs per topic (Apprentice, Practitioner, Expert where there is
# one), chosen 2026-12-05. One title per line in field-sample.txt.
SAMPLE = {t.strip() for t in (Path(__file__).with_name("field-sample.txt")).read_text("utf-8").splitlines() if t.strip()}


def main() -> None:
    labs = load()
    unknown = SAMPLE - {l["title"] for l in labs}
    if unknown:
        raise ValueError(f"field-sample.txt names labs not in the list: {sorted(unknown)}")
    for lab in labs:
        lab["status"], lab["tools"], lab["gaps"] = classify(lab)
    count = Counter(l["status"] for l in labs)
    gap_labs = Counter(g for l in labs for g in l["gaps"])
    topics: "OrderedDict[str, list]" = OrderedDict()
    for lab in labs:
        topics.setdefault(lab["topic"].split("/")[0], []).append(lab)

    o = ["# PortSwigger lab coverage",
         "",
         "Every Web Security Academy lab, mapped to the Blackwall features it needs. Generated by "
         "`docs/labs/build_coverage.py` from `docs/labs/portswigger-labs.tsv` — edit those, not this file.",
         "",
         "The status is an assessment from the code, **not** a record of solving the lab. "
         "The *Solved* column is filled in only after a lab is solved end to end with an AI model driving "
         "Blackwall and no other testing tool.",
         "",
         f"**{len(labs)} labs** — "
         f"{ICON[OK]} ready: **{count[OK]}** · {ICON[WORK]} solvable with a workaround: **{count[WORK]}** · "
         f"{ICON[MISSING]} blocked by a missing feature: **{count[MISSING]}** · {ICON[CHECK]} needs checking: **{count[CHECK]}** · "
         f"solved: **{len(SOLVED)}**",
         "",
         f"**Field sample (Faz 17):** {len(SAMPLE & set(SOLVED))} of {len(SAMPLE)} solved — 2–3 labs per topic, "
         "marked ◆ below (`docs/labs/field-sample.txt`).",
         "",
         "- ✅ every feature the lab needs exists",
         "- 🟡 solvable today, but through the Raw tab, by hand, or with an external tool (see gap)",
         "- ❌ a feature the lab needs is missing",
         "- ❓ not enough is known yet (new lab type, or untested path)",
         "",
         "## Gaps",
         "",
         "| Gap | What is missing | Labs held back | Phase |",
         "|---|---|---|---|"]
    for gid, (desc, phase) in GAPS.items():
        o.append(f"| {gid} | {desc} | {gap_labs.get(gid, 0)} | {phase} |")
    o += ["", "## By topic", "", "| Topic | Labs | ✅ | 🟡 | ❌ | ❓ |", "|---|---|---|---|---|---|"]
    for t, ls in topics.items():
        c = Counter(l["status"] for l in ls)
        o.append(f"| [{t}](#{t}) | {len(ls)} | {c[OK]} | {c[WORK]} | {c[MISSING]} | {c[CHECK]} |")
    for t, ls in topics.items():
        o += ["", f"### {t}", "", "| Level | Lab | Status | Blackwall | Gap | Solved |", "|---|---|---|---|---|---|"]
        for l in ls:
            o.append(f"| {LEVEL[l['level']]} | {l['title']} | {ICON[l['status']]} | {l['tools']} | "
                     f"{', '.join(l['gaps'])} | {SOLVED.get(l['title'], '')}{' ◆' if l['title'] in SAMPLE else ''} |")
    OUT.write_text("\n".join(o) + "\n", "utf-8")
    print(f"{len(labs)} labs: " + ", ".join(f"{k}={v}" for k, v in count.items()))
    print("gaps: " + ", ".join(f"{k}={v}" for k, v in gap_labs.most_common()))


if __name__ == "__main__":
    main()
