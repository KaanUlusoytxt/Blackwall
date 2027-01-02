# Plan: proven findings (roadmap step 5)

Rule: a finding an agent reports is a **candidate** until the ENGINE (code, not the model) has reproduced its proof.
Only proven findings count as findings (reports, hunt summary, benchmarks). Candidates stay visible, marked unverified.

## Proof kinds (verified by the engine, budget charged to the reporting agent's token)
| kind | params | proven when |
|---|---|---|
| `replay_marker` | `flow_id`, `control_flow_id` (required except in access mode with a session-less exploit, which is never proven), `owner_flow_id` (access mode, required), `marker` (plain text, 6-300 chars; no regex), `reflection` (bool, xss only) | **Access mode** (default, `mode: access`) proves "identity A sees data that belongs to identity B". Per round, two rounds: the exploit (A), the control, the owner flow (B) and the owner flow sent with A's identity headers in place of B's (Cookie / Authorization / identity headers of the exploit; none when it has none). Proven when the marker is in the response BODY (never headers) of both exploit replays, in neither control body, in both owner replays, in neither owner-as-A replay, and in no request (raw, URL-decoded up to 3x, JSON-unescaped, base64). **Session witness** (round 1, with a control): the engine also sends the owner flow with the CONTROL's identity headers (owner-as-C) and with no identity header at all (owner-as-guest). Owner-as-C must answer 2xx, without the marker, and differ from owner-as-guest (another status class, or under 80 % of page pieces in common, `_page_similarity`); a logged-in exploit's owner-as-A must differ from owner-as-guest too. **One login is one identity:** exploit, control and owner flow may not carry the same login (`shared_login`: the same Authorization / `X-Auth-Token` / `X-Access-Token` / `X-Session(-Id)` value, or the same value in a cookie named like a session: sess, sid, auth, token, jwt, logged_in, remember, ...; HTTP Basic credentials, an `X-Api-Key` / `Proxy-Authorization` and a header that names a user count only when no login cookie or header differs; not counted: a well-known visitor cookie such as `visid_incap_*`, `ai_session`, `_hjSession*`, `__stripe_sid`, and, when exploit, control and owner ALL carry the same value while each has a value of its own in another login cookie, a cookie named after a device or visitor; the same for a Basic / `X-Api-Key` gate, where a cookie or header that names the user, `user=2`, also tells them apart): the same `sid` with another language or workspace cookie is the same user, refused at record time with the name of the header / cookie. A session header is not a session: `Cookie: sid=doesnotexist`, `Bearer x` or a junk `X-Api-Key` makes the target answer as it answers a visitor, and that "third account" is refused ("the control identity does not appear to be logged in ... give a control flow sent with the session of a valid THIRD account"). An access proof with a control is 10 requests (2 x exploit, control, owner, owner-as-A, plus owner-as-C and owner-as-guest once). The **control** is the SAME request as the exploit (method, URL, body byte-identical) differing only in Cookie / Authorization / identity headers, answering the same status class as the exploit (a missing id or a login page is no control); it is required when the exploit carries a session and must then carry the session of a THIRD identity (not empty, not the exploit's, not the owner's: a guest control only shows the page is closed to guests); optional when the exploit carries none. **Access without a session is never proven**: the four steps are replayed and recorded (`replay_held: true`), the result stays a candidate ("whether the data is meant to be public the engine cannot decide, a human confirms it"); there is no status for a human approval, a human reads the candidate. The **owner flow** (ownership witness) is the data owner's own view of its data: on the exploit's scheme / host / port, any path, a plain read (GET / HEAD without a body, and the send gate's plan must not mark it unsafe), with a session identity that is not empty and not the exploit's, not the exploit request itself (same method + URL + body), and its stored answer must already hold the marker (all refused at record time). The marker must be in no request of ANY flow sent to the exploit's host / port by the agent's token / run (`flows.owner`), nor of any flow there stored WITHOUT an owner (the agent listener: agent browser, a caged agent's curl, and human proxy traffic; the listener has no token, so its writes cannot be told apart and all count; this can only refuse more); for a human, the flows with a session identity of the proof: text the tester wrote into an account of its own (a second account's profile holding the first account's own hash) is not the owner's data. Cost: one scan of those flows at record / verify / retest, about 0.3 s for 50 000 flows. When the exploit carries a session, the owner-as-A answer must be the same status class as the owner's (a refusal or a login page says nothing about whose data it is); for a session-less exploit any answer without the marker passes (a private view asked without a session is a login page). Failing owner-as-A: "this data appears to belong to the identity that requests it". **Reflection mode** (`mode: reflection`): only for vuln_class containing `xss`; no owner flow; the marker is the payload that is in the exploit request (contains one of `< > " '`), the control is the same request with ONE parameter value changed (marker not in it), and the marker comes back verbatim, unencoded, in a `text/html` response and is absent from the control. **Context:** in each replay at least one occurrence of the marker must change how the page is parsed where it lands (`active.reflection_breaks_out`, the active scanner's context parser, `htmlread.py`): the context (HTML text, comment, raw text such as `<title>` / `<textarea>` / `<style>` / `<noscript>`, quoted / unquoted attribute value, JS string / code / comment inside `<script>`) at some point inside the marker differs from the one where it starts. So a quote counts only inside an attribute value or a JS string opened with the same quote and not escaped; `<` only where a tag can start (followed by a tag name, outside raw text, comments and JS strings); `>` only in an unquoted attribute value or to close a raw text / script element after `</tag`; a marker that lands in the page's TEXT must also bring something that runs script (`active._brings_script`: a `<script>` element that is run, or a tag with a filled `on...` attribute): a sanitizer that lets `<b>` through on purpose is safe, so `<b>x</b>` there stays a candidate ("it only brings a tag that runs nothing"), and a `javascript:` URL or an iframe's `srcdoc` is not judged (a candidate for a human); moving only into an HTML or JS comment does not count, nor does a place that browsers may read differently, nor a JS string in a script that is not run (`type` of a data block, `src`, `<template>`, no `</script>`). JS comments (`//`, `/* */`, legacy `<!--` / `-->`), regex literals and `${ }` are followed when finding the open JS string. Otherwise the result is a candidate naming the context and an example marker that leaves it ("the marker came back verbatim, but where it lands none of its characters changes how the page is parsed") |
| `oast` | `flow_id`, `oast_id` (a full payload label of the running OAST session: first DNS label of a URL from `check_oast`) | the engine issues a FRESH label from the session, swaps it for `oast_id` in url / headers / body of the replayed request (a `Host` header too: the agent's own `allow_foreign_host` permission for that name then covers the name with the fresh label, nothing else) (fails if `oast_id` is nowhere in it) and only an interaction whose full id equals the fresh label (or ends with `.<label>`) that arrived after the replay counts; `proof_result.protocol` says dns / http / ... (DNS-only is flagged). While the verification runs the fresh label is hidden from the agent: `/api/oast/status` and its History (`/api/flows`, `/api/flows/{id}`). A human must have started the OAST session: an agent cannot |
| `timing` | `flow_id` (payload asking delay d), `double_flow_id` (asking 2 d), `baseline_flow_id`, `min_delay_s` d (1 to 8), `control_flow_id` (only when the delay is a bare number) | the three flows are the same request (same path, identical headers) with exactly ONE parameter value changed: the payload's value contains the number d (`SLEEP(3)`), the double's contains 2 d (`SLEEP(6)`), same parameter (values read as for `differential`; of an XML / multipart / text body only the part that differs from the baseline counts). Baseline / payload / double replayed 3x in rounds. Any timeout or error is a failure, never a delay. min(payload) - max(baseline) >= 0.8 d and min(double) - max(baseline) >= 1.6 d; each baseline must be below d. And min(double) - max(payload) >= 0.5 d: the delay grows with what was asked for (a safe target that answers any unusual value, e.g. an unknown session cookie, with a fixed tarpit of ~1.7 s passed the first two with `SLEEP(1)` / `SLEEP(2)`); this failure is not "gone", so a retest says `inconclusive`, never `fixed`. All nine answers must have the same status (a slow error page is another code path). Then a **control** must not wait (see [below](#timing-the-control)). Per-request timeout 2 d + 5; total cap 16 d + 17 s (145 s at d = 8; the MCP client waits 150 s) |
| `differential` | `original_flow_id`, `true_flow_ids` [a, b], `false_flow_ids` [c, d] | **Boolean injection only.** All five flows are the same request (same path, identical headers) and differ only in ONE parameter value (four different values; the trues differ from the original byte-wise). The one value may be a query / body parameter or ONE cookie's value (`cookie:<name>`, `one_param_variant(cookies=True)`, differential and timing only): one Cookie header of plain `name=value` pairs (no name twice, no piece without a name, no double quote: a quoted value may hold `;`), the same cookie names in the same order, every byte of the header outside the changed value identical (spaces and separators included), every other cookie and every other header identical, all query / body parameters identical (a cookie and a parameter changed together, or two cookies, is refused); other headers (User-Agent, Referer, X-Forwarded-For) are out of scope ("the changed value must be in a cookie or in the query / body"). A cookie value is read percent-decoded ONCE, `+` kept (what PHP / Express / Rails read; no framework decodes a cookie twice). Every rule below holds for it unchanged; the engine probes replace only characters inside that cookie's value (every other byte of the Cookie header and every other header stays). A replay_marker control is never read as a cookie parameter (a session cookie there is an identity). The four values are ONE payload in which a comparison of two literals flips (`_check_boolean`, at record and every verify / retest): values are read as the application reads them (query / form URL-decoded, a JSON string unquoted, an opaque XML / text body with entities decoded, then leftover percent-escapes decoded up to twice); every comparison of two literals (numbers or `+ - *` arithmetic of up to four numbers; quoted strings up to 32 chars, the last one may be left open for the application's own quote at the end of the value, before `<` or before the line break and `--` of a multipart boundary) with `= == === != !== <> < > <= >=`, around whitespace or short `/* */` comments, is evaluated by the engine (the constants LDAP `(&)` / `(|)` and XPath `true()` / `false()` are recognised and refused: they have no literals for the engine's probe); a comparison whose truth depends on the interpreter (number vs string, strings equal but for case) is left as text. Each true value must have its own false twin (t1/f1 and t2/f2, or crossed) that is the same text with exactly ONE evaluable comparison true in the true and false in the false and every other comparison unchanged, and any two of the four values may differ in at most 24 characters (`DIFF_MAX_SPAN`) once their common start and end are taken away. Refused: two file names or pages, an existing / a missing id, an empty / a filled value, a flag (`true` / `false`), a changed operator outside a comparison (`OR 1=1` / `AND 1=2`), a padded payload, labels swapped (the "trues" are evidently false). Also refused: the two trues (or the two falses) comparing the same literals (`1=1` / `1==1`: a value read as a number reads 1 both times), and an original value that already holds a comparison (a filter answering to `3=3`), and any of the four values that does not START with the original value (compared decoded; free when the original is empty; an opaque XML / multipart / text body, where a closing tag or a boundary follows the field: the original body with ONE piece added at the same place in all four): the payload is the original with the condition added (`1` / `1 AND 1=1`), so an unrelated original (`<script>`, `5 union`) that a filter blocks like the tautologies is not taken for "true". The reason names what is missing and how to build the pair, and says that content-revealing bugs (file read, path traversal, include) have no proof kind: a candidate with evidence, for a human. No vuln_class gate: the class is the agent's label and cannot be verified, the value rule holds whatever the label. Replay: each flow re-sent 2x and stable (same status, length within 2 %). All answers have the SAME status (a status difference alone is never proof: a validation error is not a false condition). Both trues ~ original (length within 2 %), both falses alike (within 2 %) and different from the original (length > 5 %, or a different body when both are byte-stable AND the page does not just echo the changed value). **Engine probe:** then the first true flow is sent again with the flipping comparison's literals replaced by the engine's own random ones (`_probe_rows`): numbers by 6-digit numbers (3 digits inside a product), the other side computed so the comparison is true (`N=N`) and false (`N=M`) with the proof's own operator; quoted strings by 6 random letters in the same quotes. The replaced characters are letters / digits, which no encoding changes, so the same characters are replaced in the raw request where they decode to the right value. The true probe must answer like the trues (status, length within 2 %, same body in content mode), the false probe like the falses (status, length within 2 % of a false, different from the original); otherwise "the difference comes from the literal values themselves". **Engine probe 2** (comparisons of two single numbers, mandatory there): `N=N` carries one distinct token and `N=M` two, so a safe page that reacts to the NUMBER of distinct terms (a search API listing them) passes the first pair; the engine then sends the same two fresh numbers N < M in both orders, `N<M` (true) and `M<N` (false), with the proof's own operator when it is an ordering one (`< > <= >=`), else `<`. Both carry the same tokens, only order (and the operator) changes, which no token-based page tells apart; `<` is evaluated by every SQL dialect, NoSQL `$where`, template and expression language the engine accepts. The operator is written in the raw request in the encoding found there (as is, `%3C`, double-encoded; `&lt;` in XML / HTML text, but `<` in a CDATA section, plain text or a plain multipart field; `%3C` in a URL that holds no raw `<` / `>`: strict servers refuse one), checked by decoding. Built at record time with placeholders (`NNNNNN` / `MMMMMM`: refused when it cannot be built: an empty string, a decimal, both sides sums), planned, charged and listed in the approval text on lines of their own. Both probes run `PROBE_ROUNDS` = 3 times, each round with fresh literals, and every round must hold: a safe page that buckets values by a property of the text (an A/B split by a hash of the cookie) agrees with one round by chance (1 in 16 for two pairs, ~6 % proven), with three 1 in 4096. Requests: 10 + 3 x 4 = 22 for two single numbers, 10 + 3 x 2 = 16 otherwise; the randomness is `proof.kinds._rng`, fixed in tests. For a `cookie:` parameter the reasons and the approval line show the value with the part it shares with the original replaced by `…` (the original may be a session token); the probe's approval line names `cookie:<name> = …<condition with placeholders>` |
| `state_change` | `action_flow_id` (exploit), `control_action_flow_id`, `check_flow_id`, `marker` (6-300 chars), `reset_flow_id` (optional) | **Round 1:** reset (if given) -> read -> control action -> read -> exploit action -> read -> read. Proven when the marker is absent from every read before the exploit and present in every read after it (bodies only) and every read answered 2xx. **Round 2 (only with a reset, other order):** reset -> read (marker gone) -> exploit as the FIRST action -> read (marker back): a page that follows the request count or order (a counter, a captcha after N requests) fails here. **Without a reset** there is one round with more reads (3 before the control, 3 after it, 4 after the exploit: a page that shows the marker by chance in half of its answers passes about once in 1000 times, not once in 16): a marker with digits whose text (digits normalised to `#`) is already on the page in a read before the exploit is a candidate ("a count or a time"), and `proof_result.order_checked` is `false` (shown in the report). Control and exploit actions must answer the same status class ("a rejected control is no control"). The control is the exploit action with ONE parameter changed, added or removed (mass assignment: the extra parameter is absent in the control): same method, path and ALL headers (identity included); named parameters only (multipart / XML / text bodies are refused); the one parameter may not look like a token (case-insensitive substring `csrf`, `xsrf`, `token`, `nonce`, `authenticity`, `state`, `_wpnonce`: refused at record time). The read is a GET with no body (HEAD has no body to search), not an action again, on the actions' scheme / host / port, with the SAME session identity as the actions (Cookie / Authorization / identity headers; CSRF tokens excepted); the reset has the same identity and origin. The marker must be a CONSEQUENCE: it may not appear (raw, URL-decoded up to 3x, JSON-unescaped, base64) in the check, either action or the reset request, nor in the control action's answer, and it may not CONTAIN the value (4+ characters, same encodings, either side) of the one differing parameter (a stored value shown back inside page text is an echo: refused at record time). In the exploit action's answer the marker is allowed (it is in no request, so it is not an echo; an exploit that answers with the new state is normal) and reported as `marker_in_exploit_response`. Not idempotent: when read 1 already shows the marker the finding is a candidate "state already changed; give a reset_flow_id or record fresh flows" (with a reset: "the reset did not restore the state"). No retries. `proof_result`: `mode: state_change`, `diff` (the one parameter, shown in the report), `check_statuses`, `action_statuses`, `reset`, `order_checked`, `marker_in_exploit_response` |
| `file_read` | `flow_id`, `control_flow_id` (optional, the same request with an ordinary value) | File read, path traversal, LFI, SSRF / XXE with `file://`. The request names a known harmless file once; the engine puts others of its own choice in that place, in other spellings, and names that do not exist. Needs two files at one place of the page plus a fresh value from the kernel's random file at each of three reads, or, without `/proc`, three files plus `/usr/lib/os-release` that fit together. Steps and limits: [agent-safety.md](../agent-safety.md#the-file-read-proof). Code: `fileread.py`, `fileread_local.py`, `fileread_run.py`. |
| `script_run` | `flow_id`, `number` (5 to 9 digits), `view_flow_id` (stored) or `fragment` (DOM) | XSS only. The engine puts a random JavaScript literal in the place of the number the payload calls `alert` with, opens the page in an empty headless browser without a session and needs the call with the decimal value in the origin of the page, in two rounds, and in neither control. The only kind that also takes `agent-page` flows. Its store and view flows are not bound to each other (another method and path by nature), only to the host. Steps and limits: [agent-safety.md](../agent-safety.md#the-script-run-proof). Code: `scriptrun.py`, `scriptrun_run.py`. |
| `smuggling` | `flow_id` (a raw flow), `followup_flow_id` (optional, an ordinary GET of the same origin) | Request smuggling only. The one kind that takes a raw flow; the engine sends its own version of the attack. Steps and limits: [agent-safety.md](../agent-safety.md#the-smuggling-proof). Bytes: `proof/smuggling.py`, run: `proof/smuggle_run.py`. |

### Binding (every kind)
(`state_change` has its own binding, see its row: a read is not a variant of a POST, so the generic same-method / same-parameter-names check among all its flows does not apply; the control binds to the exploit action, the read to their identity. The `owner_flow_id` of an access proof is another request too, the owner's own view: it is left out of the generic check and bound by the access-mode rules in its row.)
- The primary flow (`flow_id`, `original_flow_id`) has the same scheme, host, **port** and path as the finding URL (either
  spelling of a non-ASCII host name or path: as typed or `xn--` / percent-encoded).
- All flows of one proof have the same method, the same query / body parameter NAMES (form, JSON key paths, multipart
  names; any other body is one opaque value) and the same headers; Cookie / Authorization / identity header values
  (`x-api-key`, `x-auth-token`, `x-csrf-token`, ...) and one path segment may differ in the generic check, then each
  kind narrows it as above. Refusals (HTTP 400 at record time, a candidate reason at verify time) name the difference.
- Ownership (agent callers): every proof flow is a flow the agent's own token sent in this run (`flows.owner` = token id;
  for the shared tokens `token|run label`, so runs do not borrow each other's flows), written by the repeater /
  intruder / proof paths (`source` repeater, intruder, proof). Human-captured proxy flows, flows of humans / other
  tokens / other runs, and flows of automated tools (authz, scanner, crawler: they carry human-defined sessions) are
  refused for agents; humans may use any flow. Traffic of the agent proxy listener (agent browser, a caged agent's
  curl) cannot be attributed to a token (the listener has no token), so its flows have no owner and an agent cannot use
  them as proof either; resend them with send_request. The column is added by an idempotent migration.
- Replays are exactly the stored requests (never the global cookie jar). Session rules (login macros) and global headers of
  the Repeater still apply, so after each replay the request that really went out is compared with the replayed one in what
  the proof stands on (`replay._guard`): the value of the parameter with the payload, the OAST label, and in access mode the
  session identity (a header with the same value in every stored flow is no identity) and the path and every parameter
  (a rule may write another object id); in a `state_change` the path and every parameter of the actions and the reads. A
  CSRF-like token (`_is_token`) may differ. A difference ends the run: "a
  session rule or a global header changed the replayed request" (retest: `inconclusive`, never `fixed`; a proven finding
  stays proven). A refreshed session next to a payload or an extra header is no difference.

### What a proof does and does not show
A replay proves only what it replays. `replay_marker` access mode: "identity A gets X, a control identity does not, the
owner identity gets X on its own view and A does not get X on that same view". The engine now ENFORCES that the data is
shown to another identity as its own (the owner flow) and is not the exploit identity's own (its own view of the owner's
request lacks it), so "A sees A's own data" (a debug page printing the caller's session, a profile) is no longer proven.
`differential`: "a literal comparison the engine evaluated as true and as false, with nothing else changed, gives two
stable answers"; the engine decides which values are true and false, not the agent. `state_change`: "after this request
the read shows X, after the control request it does not"; whether the read page and the marker are related to the claimed
bug is for a human.

What the engine still cannot know (shown next to the finding, judged by the human reading the report):
- **Who is a person.** Identities are Cookie / Authorization / identity header values. Two accounts of the same person
  are two identities. One person logged in twice is two identities too, but the owner-as-A replay catches it whenever
  the owner's view is keyed by the USER (both sessions see the same data there); only data keyed by the session itself
  would slip through, or one user with two sessions AND another preference cookie (language, workspace) that changes the
  page, or one session in a cookie whose name does not look like one. The other way round, three accounts behind one
  Basic / `X-Api-Key` gate whose own session cookie has an unknown name are refused: a human confirms that finding. Whether the exploit identity should have seen the data (an administrator, a shared object) is a
  policy question.
- **Whether the marker is private.** A marker that is public elsewhere (a user name shown on a public profile) passes
  when the exploit page shows it to A and the third identity of the control does not see it. A session-less exploit is
  never proven for this reason (a public page naming its author passes every replay step).
- **Real access bugs it can no longer prove**: the owner's data is reachable ONLY at the exploit address (no own view of
  the owner shows the marker), the owner's own view shows it to every logged-in user too (then it is not the owner's own
  data to the engine), or the identity is carried in the query string or an unlisted header (no session identity on the
  owner flow), or every logged-in user reads every record (the classic IDOR: the third identity of the control sees it
  too). Such findings stay candidates.
- **Bugs no proof kind covers at present** (a candidate with evidence; a human confirms): a file or
  template include that shows no file, a read limited to one folder, access
  without a session (replayed, the verdict stays candidate), LDAP injection and XPath written with `true()` / `false()`
  (no literals for the engine probe; XPath written with `'a'='a` is fine).
- **A reflected `javascript:` URL** (`<iframe src>`, `<a href>`, `<form action>`, ...): it can run without leaving its
  place, but whether it does depends on the whole page (nesting, sandbox, policy, scripts, a click). Never proven; the
  reason says that the echo alone is no proof and that a human should open the page in a browser.
- **Boolean injections it can no longer prove with `differential`**: a condition that is not a comparison of two
  literals the engine can evaluate (blind extraction `ASCII(SUBSTRING(...))>64`, `AND 1` / `AND 0`, `LIKE`, a NoSQL
  operator injection that changes a parameter NAME such as `password[$ne]`), a payload hidden by an encoding other than
  URL / JSON / XML entities (base64, hex), a quoted literal over 32 characters, a quoted literal that is empty or holds
  other characters than letters / digits, a decimal, a comparison of two sums (no probe), or a case-insensitive string
  comparison. Prove those with `timing` or `oast`. Also: an injection whose application mangles `<` before it reaches
  the interpreter (HTML-escapes the input first) fails engine probe 2 and stays a candidate.

Documented remaining limits (replay cannot close them; a human reads the candidate or the proven finding):
- **Data open to A by design but closed to C** (a friend, a team mate, the same tenant): A sees B's data, the third
  account does not, the owner's view shows it, A's own view of it does not: proven. Whether that data is private is a
  human's call (the reason says so).
- **Endpoints that evaluate expressions by design** (a calculator, a filter or query language the user is meant to
  write): `1 AND 1=1` / `1 AND 1=2` really are evaluated there, so a `differential` passes; that it is an injection is
  for a human.
- **A marker written piece by piece across several requests** (half in one profile field, half in another; the page
  joins them): no single request holds it, so the planted-marker check does not see it.
- **A non-ASCII marker on a page that is not UTF-8** (windows-1254, ISO-8859-9) is refused ("does not contain the
  marker"): bodies are read as UTF-8, and so are the requests the marker is looked for in. Decoding only the answers
  would open a false proof: text the tester wrote in that charset (`name=%DE%FCkr%FC`) would come back as "the owner's
  data" and not be recognised as its own. Pick an ASCII piece of the data as the marker.
- **Quoted strings and the number of distinct terms**: engine probe 2 is built only for two single numbers; for quoted
  strings (`'aaaaaa'='aaaaaa'` one term, `'aaaaaa'='bbbbbb'` two) a safe page answering by the number of distinct terms
  can still pass. No language-independent ordering of quoted strings exists (collations differ), so this stays.

Accepted limits of `state_change` (replay-based proof cannot close them; `diff` is shown next to the
finding so a human judges): (1) **a non-existent-object control against your own object** (exploit `id=1`, own order;
control `id=99`; marker = own order text) is proven: the engine does not know whose object it is (unlike access mode,
`state_change` has no owner flow). (2) **Action selector parameters** (`action=delete` vs `action=view`): "delete works"
is proven; whether the differing parameter is a vulnerability is a human judgement. (3) **Log lines derived from the
parameter** ("Upgrade requested" vs "Downgrade requested" on an activity page): the request only lands in a log but looks
like a consequence. (4) **One round without a reset**: a page that follows the request order / count and whose marker has
no digits (a captcha after N requests) can still pass; `order_checked: false` marks it, a reset flow closes it. A page that
shows the text at random passes by chance in about 1 of 1000 runs without a reset and 1 of 64 with one. (5) **A GET
read that itself counts or changes state.** (6) The identity comparison covers only the listed identity headers
(`IDENTITY_HEADERS`): a token in the query string or an unlisted custom header is not compared, so "act as A, read as B"
by such means is not detected (the early reads run in sequence before the exploit, so it cannot fake a consequence by
itself). Whether a copied cookie was legitimately the agent's own is NOT decided by the engine. `proof_result` and
`report.md` show the mode and what differs between exploit and control (`parameter q: 'a' -> 'b'`, `identity header(s)
differ: Cookie`) and, for access mode, `owner_flow_id`.

**What counts as a page (reflection mode).** An echo is proven only when the marker leaves the place it lands in, in an
answer a browser draws as markup and reads in the same characters as the engine. Refused: a Content-Type header that is
not a markup type (each of several must be one); a redirect; a `Content-Disposition` header other than `inline`, empty or
only a parameter (each of several); status 204, 205, 304 or 407; a body that starts with a UTF-16 byte order mark; a
charset in the header other than UTF-8 and the ASCII-compatible single-byte ones (us-ascii, ISO-8859-x, Windows-125x, ...).
Not looked at: a charset named only in the page (`<meta>`, `<?xml ...?>`). The check takes time linear in the page.

**Template injection with `differential`.** The original is a plain value and a true condition adds nothing to the page:
`1` / `1{% if 1 == 1 %}{% else %}2{% endif %}` / ... `2 == 2`, `1 == 2`, `2 == 3`. `1{{1==1}}` prints `True` and fails the
"original ~ true" step. An original that already holds a condition (`{{7==7}}`) stays refused: a filter that reacts to
the characters of a comparison would answer it like the trues.

**Stored proofs from before these rules** keep their status: nothing re-judges them by itself. A verification of one
(`verify_finding`) applies today's rules and makes it a candidate with the reason ("proof.owner_flow_id is required ...",
"a differential proves a BOOLEAN injection ..."); a retest answers `inconclusive` "the proof cannot be replayed now: ..."
and records nothing. The replay itself (`proof.run`) refuses an access-mode proof without an owner flow before sending.

### Limits and policy
- Cost, the "unsafe" decision and the approval text of the replays come from the function the `send_request` gate uses
  (`agentpolicy._plan_send_request`): DELETE/PUT/PATCH, Transfer-Encoding, verbatim (byte for byte) and method-override
  flows are unsafe and cost what the gate would charge. The approval lists method + full target of every request.
- `state_change` replays change state on the target, so reset, control and exploit actions are ALWAYS unsafe (whatever
  the method, even a GET) and go through the policy's unsafe path (`unsafe_methods` allow / ask / deny, same decision
  function); the approval text starts "this proof will change state on the target: <method URL> x1, ..." for each of
  them, followed by `state change under test: <parameter, exploit vs control value>` and `reset: <method URL>`. The
  read must be a plain read: a read the plan marks unsafe (method override, Transfer-Encoding, verbatim) is refused.
  Cost: the sum of the plan (with a reset 11: 2 resets + 6 reads + 3 actions; without 12: 10 reads + 2 actions); the usual refund on an exception.
- At most 3 replaying verifications per finding for an agent (every kind; the record counts as the first when it has a
  proof; `proof_result.attempts`): then "verification limit reached", with the finding's status as it was. A pending
  approval, a refusal or a busy slot sends nothing and does not count. A human verifying is not limited and is not counted.
- A proven finding stays proven, with its stored evidence, when a verification says nothing about the proof: the limit,
  approval, budget, policy, scope, another run's flows, a busy slot, proof flows that are gone from History, no running OAST
  session (or another one than the label's), an OAST poll that fails, a request changed by a session rule, an engine that stopped meanwhile (while
  a background verification runs the row is a candidate and holds the earlier result under `proof_result.previous`).
- At most 1 verification at a time per token (per token + run on the shared tokens) and 4 engine-wide: otherwise the
  finding keeps its status with "verification busy, retry". At most 100 findings per agent token (per token + run on
  the shared tokens; HTTP 429 after). The OAST payload URL list keeps the last 200 entries.
- The time cap holds during a replay too: a target that drips its answer is given up at the cap (candidate / `inconclusive`,
  the request counted, the slot freed). That one send ends on its own later; its answer is not used.
- A result that arrives after a human marked the finding `false_positive` is stored without changing the status; reopening
  restores the status from it.
- An unexpected error during a verification is a candidate with a reason; the requests it cost are kept, the rest is
  refunded and one `proof_replay` audit row is written.
- `GET /api/agent/findings` sends nothing and is exempt from the budget and duration limits (so the end-of-run fetch
  works after the run's time is up). On a shared token an agent passes `run` (its run id) to see only that run's findings.

Replays are stored in History as normal flows (source `proof`) and returned as the proof's evidence. The flows must be on
an in-scope host; a state-changing method follows the agent policy (`unsafe_methods` allow/ask/deny): pending → the
finding stays a candidate with reason "verification needs approval <id>".

### `timing`: the control

Time alone does not tell a target that runs the payload from a page with a delay setting (`?delay=3`), which waits d and 2 d
too. `delay.py` finds the **field** the number stands in (the one place where the payload and the double differ): the whole
parameter value; in a JSON object / array the leaf; in XML the text node, CDATA section or attribute value; in a multipart body
the part; in text of several lines the line; in a text that is nothing but `k=v` (joined with `&`, `;` or `,`) or `k: v` that
`v`; these one inside the other. A quote inside a value is no border: `WAITFOR DELAY '0:0:3'` is a payload.

- **The field holds more than the number** (`1' AND SLEEP(3)-- `, `;sleep 3`): after the three rounds the engine sends the
  double flow with only the number 2 d in that field. It waits when it is d or more over the slowest baseline (half of what was
  asked for). One that waits is sent once more; two that wait, or one without a complete answer: no proof. Its status may be
  another one (a broken payload may end in a 500), the reason says so.
- **The field is a bare number** (`3`, `+3.0`, `3s`, `3 seconds`, `00:00:03`, `PT3S`), or the number in it is the value of a name of two
  letters or more (`{ slow(delay: 3) }`, `/slow?delay=3`, `{delay:3}`, `private, max-age=3`): `control_flow_id` is required: the double
  flow, the delay unchanged, with one other parameter or cookie value changed. Sent twice at most like the engine's own, and it
  must have the status of the others. The value it changes may not be a session or a token (`session_control`): without those a page is
  quick by itself. It is read from the name: a session under an unknown name passes, can prove a harmless page and make its retest say
  `fixed`. Without a control, or with it where the number stands in a payload, the proof is refused.

A control that fails is never "gone", so a retest says `inconclusive`. A bare-number proof recorded before this rule has no
control: its retest can still be `fixed`; while the page waits it is `inconclusive`; verifying it again sends nothing and leaves it as it is. `session_from_flow_id` leaves the cookie that
the control changes as it is in every flow, like an injected cookie.

Limits: a harmless setting that carries its number in another way (`action=slow3`, `wait 3`, `delay/3`, `3,x`, `0 days 00:00:03`) and
does not take the bare number can still be proven. On an endpoint that deletes or changes a record, the number in place of the
payload may be the id of another record. What the other value of `control_flow_id` does is for a human to judge: a control that only leads to another page
(an unknown id) is quick too. A payload whose number is a line or a named value of its own (`a=3` on one line and
`sleep $a` on the next, `sleep(seconds=3)`) is refused: write the number into the command.

## API contract (engine)
- `POST /api/agent/findings` (agents allowed; humans too) body:
  `{title, vuln_class, url, flow_ids: [int], evidence, confidence: low|medium|high, impact?, reproduction?, proof?: {kind, ...}}`
  → `200 {id, status: "proven"|"candidate", proof_result: {passed: bool, reason: str, replay_flow_ids: [int]}}`.
  No proof → candidate, reason "no proof given". Validation errors → 400 with a reason.
- `GET /api/agent/findings?run=<token id | agent run id>&status=` → `{findings: [...]}` (an agent sees only its own token's findings; its `run` narrows a shared token to one run).
- `POST /api/agent/findings/{id}/status` human-only: `{status: "false_positive"|"open"}`.
- `POST /api/agent/findings/{id}/verify` (agent: own findings only) re-runs the proof (e.g. after an approval).
- Table `agent_findings`: id, token_id, run_label, title, vuln_class, host, url, flow_ids (JSON), evidence, impact,
  reproduction, confidence, status (proven|candidate|false_positive), proof (JSON), proof_result (JSON), created_at,
  updated_at. Audit row per record/verify.

## MCP (any agent: hunt or Claude Code in the cage)
- `record_finding(...)` (same fields as the API; `proof` object) → returns status + reason, so the agent can fix a
  failing proof and call `verify_finding(id)`.
- `list_findings(status?, run?)`, `verify_finding(id)`.

## Retest (after a fix)
`POST /api/agent/findings/{id}/retest` body `{session_from_flow_id?}` (MCP `retest_finding`) replays a **proven** finding's
proof (`proof.retest`; candidate / false_positive: 409) and answers `verdict`: `still_vulnerable` (the proof passes),
`fixed`, `inconclusive`. `fixed` needs all of:
1. every replay answered with the status class its stored flow got (no error, no 5xx, no new 401 / 403, no redirect
   where there was a page, the same Location path where there was a redirect, no truncated body); a stored flow
   without a status is `inconclusive`;
2. the proof failing only because its evidence is absent, seen twice (`replay_marker` two exploit replays without the
   marker, and in access mode the owner's own view replayed and still showing it: otherwise the owner's data changed and
   the verdict is `inconclusive`; `oast` two rounds with fresh labels and a successful, error-free OAST poll after each replay, cost x2;
   `timing` all three rounds and every payload / double replay under max(baseline) + 0.5 d; `differential` "no
   difference" after two stable rounds; `file_read` two replays without the file, and no other file of the engine's list in
   any answer, nor a trace of one; `state_change` two reads after the exploit action without the marker);
3. a **witness**: a flow the fix does not touch, replayed (once more if the proof stopped before it, inside the plan)
   and answering as stored: same status, same Location for a 3xx, body length within 5 %, and the same page: at least
   80 % (`WITNESS_SIMILARITY`) of the pieces (`active.chunks`: tags, text runs, lines, JSON items) of both bodies match
   once dynamic values are masked (`active.mask_dynamic`, Dice share), so a login / WAF page of the same size is no
   witness;
4. the answer to the **payload** is a page of this site (`_strange_answer`; not `script_run` and `smuggling`, which have rules of
   their own). The witness carries no payload, so it does not show a filter that stops only this payload with a 200 page of its own
   while another payload still works. More than half of the text of every answer to the payload must be in an answer stored with
   the finding (payload, control, baseline, reads) or in the witness's answer now (`_known_text`: text runs, lines and JSON items, without tags,
   scripts, styles, brackets, numbers and true / false / null, and without the echo of the payload in any encoding). A JSON key that was there
   before counts for nothing when its value is a number, true, false or null (`"code":403` in the envelope every answer of an API has).
   An empty JSON list or object passes when there was JSON before; an answer without any text (a blank page, a lone number, only a
   script) only when it is the same page as one before. Half of the text, not the 80 % of rule 3: "no results"
   in the frame of the site, or the ordinary list, is what a parameterised query gives. For `file_read` the answers of the proof's
   own replays that asked for names that do not exist count too (`fileread.missing_before`, read from History, no request more).
   An access-mode `replay_marker` is left out: its request is an ordinary one, there is no payload to stop.

   Limits, all seen from outside: a fix that refuses the value with status 200 and a text of its own (`{"error":"invalid value"}`,
   "address not allowed") looks like a block page and is `inconclusive`; so is a site's "no results" that comes without anything
   else of the page, or as the only text in the envelope of an API, when no stored answer had it, and a small JSON answer whose id is new each time, and a bare "no such file" when History no longer holds the proof's replays. The other
   way round, a filter inside the application that answers in the site's own page ("invalid search term" under its menu) looks like
   "no results" there and is still `fixed`.

| kind | witness |
|---|---|
| `timing` | every baseline replay |
| `differential` | both original replays |
| `file_read` | the control (`control_flow_id`); without one, and with a session, the `session_from_flow_id` flow; with neither no `fixed` |
| `script_run` | the page itself, compared with how it loaded for the proof (`proof_result.page_state`: what failed, where the number and the whole payload came back and how often, which documents opened, how often the page showed the number): nothing fails that did not fail then, the same documents open, the number and the payload come back wherever they did and as often, and the stored page is still there. A proof without that record, or whose number never came back, is never `fixed` |
| `smuggling` | its own controls between the attack rounds, and no wrong answer at any time, and the attack answered with the stored status |

Retest of a differential / timing proof whose value is a cookie: `session_from_flow_id` refreshes every session header and cookie EXCEPT that cookie, whose value each flow keeps (it is the parameter under test; the session identities are compared without it). A session flow carrying nothing besides that cookie, or whose Cookie header is not plain `name=value` pairs (a quoted value, a name twice, a piece without a name), is refused. Before any replay a retest checks that the flows are still the base request with one value changed (`_still_one_param`); if not (the payload would be gone, every variant the same request, the evidence "gone"), `inconclusive` with no request sent: never a false `fixed`.
| `state_change` | the control action and the first read (the read is left out when the stored check flow already showed the marker: it was read after the exploit) |
| `replay_marker` reflection | the control replays |
| `replay_marker` access, `oast` | primary without a session: the control (access; without a control the owner flow, the owner's own view) / the request itself (oast); with a session: the `session_from_flow_id` flow (GET / HEAD, no body), replayed once with its session and once without any (an `X-Api-Key` next to a Cookie / Authorization stays: it may be the application's own key; both planned and charged up front, for `oast` the second one twice, the unused one refunded); the two answers must differ (`_same_answer`), else that session is not logged in or the page is public: `inconclusive`; without a session flow no `fixed`. The owner-as-A request has no stored answer: the retest's answer checks skip it (the proof judges it) |

`session_from_flow_id`: a History flow on the primary flow's origin (in scope; else 404) whose
`authz.extract_session_headers` replace ALL session headers of every proof flow with the primary flow's session
identity (the access-mode control and owner flow keep their own). 400 when the flow has no Cookie / Authorization, the
primary flow has no session identity, the flow has the session identity or the login (`shared_login`) of the control or the
owner (another identity of the proof), or the
proof flows carry a Cookie / Authorization the flow lacks (no old / new mix). Names only in the answer; a `fixed`
with it notes that it rests on the flow being the same user.
**No `fixed` with a token of the old session** (`_stale_token`): with `session_from_flow_id` only headers are replaced.
When the finding's own request still carries a CSRF-like parameter (in the query or a form / JSON / multipart body, not
the parameter with the payload), a CSRF header the session flow has no value for, or a token header (`X-Api-Key`,
`X-Session(-Id)`, or named like a token: `RequestVerificationToken`, `X-WP-Nonce`) of another value, gone evidence is
`inconclusive`: a target refuses such a request with a 200 page or a redirect back, which looks like a fix. Names are
compared by whole words (`_is_token`): csrf, xsrf, authenticity, nonce, view state, session key, form key, crumb always
count; a name ending in "token" counts with a value of 5 or more characters; "state", "token" elsewhere in the name and,
for headers, "session" only with a random-looking value (`state=open`, `max_tokens=5`, `estate_id=7` are ordinary
parameters). Exception (`_token_accepted`): a `differential` / `timing` proof whose original / baseline, which carries the
same token, is answered with exactly the stored page (dynamic values masked; not empty, no redirect). Limits: a token
under another name is not recognised; without `session_from_flow_id` a token that expired by itself is noticed only when
the control action's answer changes.
The finding's status, proof_result and updated_at are never written; a retest that sent requests (`requests_sent`, also
one given up at the time cap before its first answer) is appended to the `retests` column (JSON list, newest 50; added by an idempotent migration; non-object
entries are ignored when read). Agents: the checks of a verification through the same functions (ownership, strict
scope, `charge_verification` as tool `retest_finding`, slot, `proof_replay` audit row), at most 3 retests per finding
that sent requests (counted and stored while the slot is held); refusals record nothing (`recorded: false`).

## hunt
- The in-process `record_finding` is removed; hunt uses Blackwall's MCP tool. `findings.json` in the run dir is written
  from `GET /api/agent/findings?run=<hunt run id>` at the end (proven + candidates, labelled). `report.md` lists proven first; agent text in it (title, evidence, impact, reproduction, summary) sits in code fences / inline code so it cannot inject Markdown or HTML.
- `run.json`/`result.json`: `findings_proven`, `findings_candidate`.
- Prompt: proof kinds and how to pick one (the single short system prompt has no chaining rule or finish check).
