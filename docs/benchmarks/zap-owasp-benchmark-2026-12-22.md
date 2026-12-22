# Active scanner next to OWASP ZAP, 2026-12-22

Blackwall's active scanner (v1.0.3 plus test-only changes and one browser shutdown fix, `69f59d4`) and OWASP ZAP 2.17.1 on the same requests of the OWASP Benchmark v1.2
(`owasp/benchmark` image), scored by the Benchmark's own answer key. No AI model is involved. Script and rules:
[`scripts/bench_vs_zap.py`](../../scripts/bench_vs_zap.py); names of the reported tests: [`data/`](data/).

**ZAP found more: 549 of 819 real vulnerabilities (67 %) against Blackwall's 472 (58 %). Blackwall raised no false alarm
on the 753 traps, ZAP 9 (1 %).** Everything Blackwall found, ZAP found too.

| Class | Real | Traps | Blackwall found | Blackwall false alarms | ZAP found | ZAP false alarms |
|---|---|---|---|---|---|---|
| OS command injection | 126 | 125 | 79 (63 %) | 0 | 100 (79 %) | 0 |
| LDAP injection | 27 | 32 | 0 (no such check) | 0 | 0 | 0 |
| Path traversal | 133 | 135 | 0 | 0 | 22 (17 %) | 0 |
| SQL injection | 272 | 232 | 207 (76 %) | 0 | 241 (89 %) | 9 (4 %) |
| XPath injection | 15 | 20 | 0 (no such check) | 0 | 0 | 0 |
| XSS | 246 | 209 | 186 (76 %) | 0 | 186 (76 %) | 0 |
| **Total** | **819** | **753** | **472 (58 %)** | **0** | **549 (67 %)** | **9 (1 %)** |

| | Blackwall | ZAP |
|---|---|---|
| Scan time | 322 s | 510 s |
| Requests | 529,455 | 1,826,824 |
| Peak memory | 230 MB | 13.3 GB (Java heap limit set to 12 GB) |

## What Blackwall missed and ZAP found (77)

- **Path traversal, 22:** the file is returned HTML-encoded (`root&#x3a;x&#x3a;0`); Blackwall only looks for the plain text.
- **Command injection, 21:** the value is split into the program and its arguments without a shell. Blackwall only appends
  to the value with shell separators and never replaces it with a command.
- **SQL injection, 34:** 31 are stored procedure calls whose page prints the database's syntax error; Blackwall did not know
  that database's (HSQLDB's) messages. The other 3 inject through the parameter's name.

## After fixing those gaps

The three gaps are general, so they were fixed (`614adb7`) and Blackwall alone was measured again the same day, against a new
container. **This is no longer a blind result: the fixes were written after looking at what this same test set showed.** The
table above stays the fair comparison.

| Class | Before | After | ZAP (same run as above) |
|---|---|---|---|
| OS command injection | 79 | 100 | 100 |
| Path traversal | 0 | 18 | 22 |
| SQL injection | 207 | 238 | 241 |
| XSS | 186 | 186 | 186 |
| LDAP, XPath injection | 0 | 0 | 0 |
| **Total of 819** | **472 (58 %)** | **542 (66 %)** | **549 (67 %)** |
| **False alarms on 753 traps** | **0** | **0** | **9** |

372 s, 543,182 requests, peak 230 MB. Nothing found before was lost.

## Limits

- One target, one run per tool. The Benchmark is synthetic Java code; it says little about sessions, logins, large sites or
  real bug bounty targets, and does not cover most of what either tool checks.
- Not scored for either tool: crypto, hash, weakrand, trustbound (not visible from outside) and securecookie (merged per site).
- ZAP ran with its default policy, except: headers and cookies are injected too, also on requests without parameters
  (otherwise it misses every header test), and its browser-driven DOM XSS rule is off (Blackwall's DOM scanner is a
  separate tool and did not run). With its default heap (7.8 GB here) ZAP stopped itself near the end of an earlier run.
- Two earlier full runs were discarded, not picked from: cookie tests were requested with GET, which never reaches the
  tested code, and tests that write files had emptied the target's `/etc/passwd`. Both errors hit both tools.
- Written by the author of one of the two tools. The script is there to repeat it.
