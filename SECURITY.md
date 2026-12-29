# Security policy

## Reporting a vulnerability in Blackwall

Please report a vulnerability in Blackwall itself **privately**, through GitHub's private vulnerability
reporting: on the repository page open **Security → Advisories → Report a vulnerability**. Do not open a
public issue or pull request for it.

Useful in a report: the Blackwall version (`blackwall --version`) or commit, how you ran it (desktop,
headless, Docker, `blackwall cage`, `blackwall hunt`), the steps to reproduce, and what you expected the
engine to refuse.

## What counts

Blackwall is meant to be run against targets you are authorized to test, and to hold an AI agent to limits
enforced in code. Reports that matter most:

- an agent call or agent traffic that reaches a host outside a defined strict scope, Blackwall itself, or an
  internal address the internal-address guard should refuse;
- a way out of `blackwall cage` (network, filesystem, tokens, terminal);
- a way for the agent token to change scope, policy or approvals, to get past the request budget or an `ask`
  approval on the engine API, or to read values the tools mask;
- a finding marked `proven`, or a retest marked `fixed`, that the engine's own replay does not support;
- a way for another web page or local user to use the UI / API without the per-launch token or login link.

The known limits are documented and are not vulnerabilities by themselves: the request budget and approvals
cover engine API calls only, not agent-browser or caged proxy traffic ([Agent policy](docs/agent-safety.md#agent-policy)); TLS
pass-through and `cage_allow_hosts` hosts are uninspected tunnels you choose; the cage is network isolation plus
the model gate: what a caged agent writes to the model reaches Anthropic (or the provider of `hunt --provider`) under your account, code in the cage can spend
through the gate, and an Anthropic API that you put in the scope is reachable as a target ([Agent cage](docs/agent-safety.md#agent-cage)). A request
that gets past the gate's rules (a provider-run tool, a URL the provider fetches, somebody else's API key), or a real
credential for the model readable in the cage, **is** a vulnerability, except where you set `ANTHROPIC_BASE_URL` to another service
or the project's own files hold the key. So is anything a caged command leaves in its work dir that gives a later cage your
credential or a file from outside the work dir, or that the launcher runs, except in work dirs Blackwall cannot know
("What an earlier cage left" in [Agent cage](docs/agent-safety.md#agent-cage)); an agent call that passes `allow_foreign_host=True` (send_request,
run_intruder, run_race, send_raw) may send a `Host` naming a host outside the scope to the in-scope target (Host header injection
test), and a shared front end (CDN, virtual hosts) that routes by `Host` can then answer for another site: it is
off unless asked for, audited, reported in the result and can be set to `ask` / `deny` in the agent policy
("Host header on the engine's agent send paths" in [Agent policy](docs/agent-safety.md#agent-policy)); excluded, loopback, internal and Blackwall-own names are
refused on every agent path whatever the agent asks, in any reading of a malformed value and in any Host line or
absolute request line anywhere in the bytes sent (body included, also chunk- and gzip/deflate-decoded). Not covered:
a name that only DNS maps to an internal address (`localtest.me`, `ip6-localhost`) is judged as a name, not
resolved; a body compressed another way (brotli, zstd, nested encodings beyond chunked+gzip) or encoded by the
application (base64, multipart parts transfer-encoded) is searched as sent only, and only the first 8 MiB of a
decoded body; a streamed request body (not built in memory) is not searched; the cage's listed known limits
([Agent cage](docs/agent-safety.md#agent-cage)). In Docker, Chromium runs without its sandbox unless you give the container a seccomp profile that
allows user namespaces, and the container's proxy is reachable by every container on the same Docker network
([Install and run](docs/install.md): run it on a network of its own).

## Supported versions

Report against the latest release or `main`; older releases do not get separate fixes.
