<div align="center">
  <img src="docs/images/wordmark.png" width="460" alt="Blackwall" />

  **Web security testing for you and your AI agent. The engine sets the limits, not the model.**

  [Install](#install) · [First 5 minutes](#first-5-minutes) · [Connect an AI agent](#connect-an-ai-agent) · [Results](#measured-so-far) · [Documentation](#documentation)
</div>

---

Blackwall is an intercepting proxy with the tools to test a web application from start to finish: History, Repeater, Intruder,
active and passive scanners, out-of-band checks, JWT attacks, request smuggling and race conditions. Use it by hand, or let an
AI agent such as Claude Code work through it over MCP. The agent gets many of these tools, but not the active scanner, the
DOM scanner, Param Miner, race attacks or the raw sender.

When an agent works, the engine (Blackwall itself, not the model) decides what its tools may send, how much, and what needs
your approval. A finding counts as proven only after the engine has reproduced it.

<p align="center">
  <img src="docs/images/agent-approval.png" alt="The Agent and approvals screen: the agent wants to send a DELETE request and waits for Allow once or Deny; above it, a map shows what the agent reached and what Blackwall stopped" width="900" />
</p>
<p align="center"><sub>The agent wants to delete an order. Nothing is sent until you decide. (Screenshots use a made-up shop.)</sub></p>

> ⚠️ Use Blackwall **only** on systems you own or have explicit permission to test. It sends raw and sometimes malformed
> requests on purpose. See [Legal](#legal--responsible-use).

## What the engine enforces

| Limit | How it works |
|---|---|
| **Scope** | An agent reaches only the hosts you list. With no scope set, it sends nothing. Every redirect is checked too. |
| **Budget** | Requests, time and parallel jobs are capped for each agent (5,000 requests and 2 hours by default). |
| **Approval** | Jobs over 1,000 requests, race attacks, raw bytes (request smuggling tests), `DELETE`, `PUT` or `PATCH` requests and requests of an unusual form (they can carry another one) wait for your yes. A plain `POST` does not. The agent's own tools cannot approve anything. |
| **Evidence** | The engine replays the agent's requests and checks the result. Without that proof, a finding stays a candidate. |

These limits hold for Blackwall's tools. An agent with its own shell can go around them: it can send requests without
Blackwall, or read your token file and approve its own requests. On Linux, `blackwall cage -- claude` closes that way: the
agent has no network except through Blackwall, and your token does not work from inside. Add `--home-from ~` to use your
Claude login.

The budget counts tool calls, not the traffic of the agent browser or of a caged agent; that traffic is still held to the
scope. The exact rules and known limits are in [Agent safety](docs/agent-safety.md).

<p align="center">
  <img src="docs/images/proven-finding.png" alt="Agent findings: one candidate without a proof, and one proven finding with links to the engine's own replays" width="900" />
</p>
<p align="center"><sub>One finding was reproduced by the engine, with links to its replays. The other has no proof yet.</sub></p>

## Measured so far

| Test | Result |
|---|---|
| XBOW benchmarks, unattended agent (`blackwall hunt` with `claude-opus-5-5`) | **32 of 42** solved; 2 more could not run |
| PortSwigger Web Security Academy sample, solved during development with an AI model (which one was not recorded) and no other testing tool | **79 of 88** labs solved |
| Active scanner on the OWASP Benchmark, no AI | First run: **58 %** found (OWASP ZAP 67 %), **0** false alarms on 753 traps (ZAP 9). After fixing the gaps this test showed, so no longer a blind result: 66 %, still 0 |

The first two rows measure Blackwall together with an AI model, so another model can give other numbers. XBOW now calls its set
outdated and says that scores near 100 % are normal for current models. Methods, limits and
per-test tables are in [Evidence](docs/evidence.md). AI agents did the security reviews named in the changelog; no outside
person has audited Blackwall yet.

## Install

You need Python 3.12 or newer, [pipx](https://pipx.pypa.io/stable/installation/), git, and Chromium or Chrome for the built-in
browser button. Blackwall is developed and tested on Linux. On Kali, Ubuntu 24.04 or
Debian 13 (or newer): `sudo apt install pipx git`.

```bash
pipx install git+https://github.com/KaanUlusoytxt/Blackwall.git
blackwall --headless
```

If the shell does not find `blackwall`, run `pipx ensurepath` and open a new terminal. Open the `Login` address it prints. It
works once.

For a desktop window instead of the browser, install the larger `desktop` version and run `blackwall`:

```bash
pipx install --force 'blackwall[desktop] @ git+https://github.com/KaanUlusoytxt/Blackwall.git'
```

`--force` replaces an existing install.

Docker, running from source, ports and the data directory: [Install and run](docs/install.md).

## First 5 minutes

The interface follows your browser's language, Turkish or English. You can switch at the top right.

1. **Enter the target** on the Start screen, and leave "Add to scope" on. From then on, Blackwall blocks hosts that are not
   in the scope. For subdomains, add `*.example.com` on the Scope screen.
2. **Open the browser** from the same screen. It is a separate Chromium, already set up for HTTPS; your own profile is untouched.
3. **Browse the site.** Every request appears in **History**. Click one to read it.
4. **Send it to Repeater** to change it and send it again, or **scan it** for vulnerabilities.
5. **Open Findings** to see the issues by severity, and **Report** to write them up.

<p align="center">
  <img src="docs/images/history.png" alt="History: the list of requests, with the selected request and its response below" width="49%" />
  <img src="docs/images/findings.png" alt="Findings: issues sorted by severity, with path and confidence; the selected issue is open on the right with its evidence and fix" width="49%" />
</p>

### No target yet?

Use [ginandjuice.shop](https://ginandjuice.shop/). PortSwigger made it with holes on purpose, for testing web scanners. It needs
no account.

1. Enter `https://ginandjuice.shop` as the target and open the browser.
2. Open **Products** and click a category.
3. In History, select the request to `/catalog?category=...` and scan it. This takes about two minutes.
4. Open **Findings**. You should see an SQL injection, a header injection and a template injection. Compare with the
   site's own [list of its vulnerabilities](https://ginandjuice.shop/vulnerabilities).

An app on your own machine, such as OWASP Juice Shop, works too (not from the Docker image). Enter it as `http://127.0.0.1:3000`, not as `localhost`, if an
agent should test it. The scope has no ports: the agent can then reach every web service on your machine, except Blackwall
itself. The agent's browser window never opens `127.0.0.1` or `localhost`.

**Got stuck, or missed something?** [Tell me where](https://github.com/KaanUlusoytxt/Blackwall/issues/new?template=first-try.yml).
Two sentences are enough, also if you gave up halfway.

## Connect an AI agent

With Blackwall running and a scope set, add it to Claude Code:

```bash
claude mcp add blackwall --env BLACKWALL_ALLOWED_HOSTS=@scope -- blackwall-mcp
```

The agent now has Blackwall's MCP tools, inside your scope and limits. Requests that need your approval wait on the **Agent and
approvals** screen. If the agent has a shell, run it in the [cage](docs/agent-safety.md#agent-cage). Other clients and the full tool list: [MCP server](docs/mcp.md).

To let a model test one target unattended, use [`blackwall hunt`](docs/agent-safety.md#hunt). It needs Linux, a running
Blackwall with the target in scope, an Anthropic API key and the [`hunt` extra](docs/install.md#ways-to-install).

**Behind a login:** log in yourself, then `blackwall hunt URL --session A=1234`, where 1234 is the number of a request in History that
you made with that account. Use test accounts only.

**Another model than Claude:** `blackwall hunt URL --provider deepseek --model deepseek-flash`, with your key in `DEEPSEEK_API_KEY`.
What the agent reads from the target then goes to DeepSeek. Not yet tried against the real service:
[what differs](docs/agent-safety.md#another-model-provider).

## What it does not do

- **It does not get past bot checks or captchas.** You type passwords, captchas and mail codes yourself in the visible window.
- **It is not a load or denial-of-service tester.** Its automated tools share a limit per host, 10 requests a second by default.
- **It does not decide that a finding matters.** `proven` means the engine reproduced it. Impact, and whether to report it, are your call.

The full list is in [Agent safety](docs/agent-safety.md#what-it-does-not-do).

## Documentation

| Page | What is in it |
|---|---|
| [Install and run](docs/install.md) | Docker, source, ports, data directory, HTTPS certificate, local API protection |
| [Features](docs/features.md) | Every tool in detail |
| [MCP server](docs/mcp.md) | Agent setup and the tool list |
| [Agent safety](docs/agent-safety.md) | Policy, cage, hunts, proven findings and their known limits |
| [Evidence](docs/evidence.md) | What was measured and how |
| [Architecture](docs/ARCHITECTURE.md) | Module map, data flow and trust boundaries |
| [Dependencies](docs/dependencies.md) | Libraries and their licenses |

[CONTRIBUTING.md](CONTRIBUTING.md) explains how changes are accepted, [SECURITY.md](SECURITY.md) how to report a vulnerability
in Blackwall itself, and [CHANGELOG.md](CHANGELOG.md) what changed.

## Legal & responsible use

**Blackwall is for authorized security testing and education only.**

Use it **only** against systems you own or for which you have explicit, written permission to test — for example [PortSwigger Web Security Academy](https://portswigger.net/web-security) labs, your own lab environments, or engagements with a signed scope. Sending the kind of traffic this tool generates (request smuggling, malformed HTTP/2, race salvos, payload brute-forcing) to systems you are not authorized to test may be **illegal** and is your responsibility alone.

The author provides this software "as is", without warranty, and accepts no liability for misuse or any damage resulting from its use. By using Blackwall you agree you are solely responsible for complying with all applicable laws.

## License

[MIT](LICENSE) © 2026 Kaan Ulusoy
