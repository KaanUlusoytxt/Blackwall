# Changelog

Short notes per release; the full text of each is on the
[GitHub Releases](https://github.com/KaanUlusoytxt/Blackwall/releases) page.

## Unreleased
- Installable package: `pipx install git+https://github.com/KaanUlusoytxt/Blackwall.git`, commands `blackwall` (desktop window; `--headless`, `--proxy-port`, `--web-port`, `--db`, `--version`) and `blackwall-mcp`. `pyproject.toml` is the single source of dependencies; the desktop window is the optional `desktop` extra.
- Per-user data directory when installed (`~/.local/share/blackwall` on Linux); a source checkout keeps using the repo root, so `./run.sh` / `python app.py` see the same DB and config as before.
- Dockerfile (headless, non-root, Chromium included) and `docker-compose.yml`.
- Example plugins moved to `blackwall/examples/plugins/` (shipped inside the package).

## 0.14.0 — 2026-12-11
- Raw: repeat-until — run an HTTP/1.1 send or the two-request group as a background job with a stop regex, quiet wait after a match and a solved check.
- Two fixes found by solving labs with 0.13.0. 306 tests.

## 0.13.0 — 2026-12-10
- Scanner: NoSQL injection, server-side prototype pollution (off by default) and AngularJS client-side template injection checks.
- Intruder requests are saved to History; Race and Repeater can apply the cookie jar; cookies without `Path` no longer pile up.
- Fixes from solving 81 PortSwigger labs with Blackwall alone.

## 0.12.0 — 2026-12-04
- Bug-bounty workflow: CSRF PoC and clickjacking generators with one-click exploit-server upload, report drafts, program scope import (HackerOne) and a per-host rate limit shared by all automated tools.

## 0.11.0 — 2026-12-04
- DOM scanner (Tools → DOM scanner): headless Chromium through the proxy, sink hooks, web messages, client-side prototype pollution with gadget scan, confirmed vs. tentative findings.

## 0.10.1 — 2026-12-04
- Active scanner is fail-closed on scope (will not start without one; the scope is captured at start and checked against URL host and `Host`).
- Extra headers as insertion points; context-checked reflected XSS.

## 0.10.0 — 2026-12-04
- Browser-powered crawl (headless Chromium through the proxy, SPA routes, clicks, login).
- Tools → MCP: discover an MCP endpoint and turn every tool/resource/prompt into a Repeater request.
- WebSocket Repeater, binary request bodies.

## 0.9.0 — 2026-12-03
- Repeater sends exactly what you write (verbatim target, no injected headers, byte-for-byte for smuggling shapes, HTTP/2, saved tabs).
- Intruder improvements; every Web Security Academy lab mapped to the features it needs.

## 0.8.0 — 2026-12-03
- New visual language: black ground, one red scale, bundled fonts, effects that follow the work (traffic horizon, detection sweep).

## 0.7.0 — 2026-12-03
- Plugin API: `on_request` / `on_response`, `passive_check`, `active_check`, plugin forms; discovered statically, imported only when enabled. Three example plugins.

## 0.6.0 — 2026-12-02
- Active scanner (SQLi, XSS, SSTI, command injection, traversal, XXE, SSRF, open redirect, CRLF) with OAST attribution.
- Tools tab (Sequencer, Param Miner, …), project files (`.bwproj`), HTML report, network settings.

## 0.5.0 — 2026-12-02
- Intercept, Match & Replace, session handling (cookie jar, macros, session rules), full Intruder, Comparer, Target and a passive scanner.

## 0.4.0 — 2026-12-02
- Local API hardening: Host allow-list, CSRF check, per-launch API token, strict CSP.
- Bug-bounty scope allow-list and global researcher headers, enforced on every send path.
- MCP server; a desktop stability fix.
