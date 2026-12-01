# Evaluation

What is measured, on what, against what, how it is reported, and which words may be used. Nothing here has been measured yet. Every `[X]` is filled by a command that is printed next to it.

"An earlier trial" is defined in the conventions of SPEC.md.

Definitions: rows, truth and hits in [SPEC.md](SPEC.md) section 11; status in SPEC 12; rules and budget in [DETECTION.md](DETECTION.md); rows in [CONTROLS.md](CONTROLS.md).

## 1. The questions

| # | Question | Answer is | Milestone |
|---|---|---|---|
| Q1 | When a control is switched off, does the attack work, and if not, which layer stopped it? | counts, 27 rows | M3 to M7 |
| Q2 | Does a correct alert fire, and how long after the first malicious event? | counts, seconds | M4 |
| Q3 | Does the audit evidence turn red, and which kind of evidence notices which kind of failure? | false-assurance rate by kind and class | M6 |
| Q4 | How long until the attacker's request is refused? | seconds | M6, module C |
| Q5 | Does the authorization module do what its table says? | mismatches of 110,592; mutants; held-out faults | M2, M3 |
| Q6 | What do arrival order and time bins cost? | matches missed, false alerts | M4 |
| Q7 | What do scanners find of planted weaknesses, for the right reason? | found, missed, false | M5 |
| Q8 | Can the owner find out what happened from logs alone? | drill score | M8, later |

The one table (CONTROLS section 8) answers Q1 to Q4 in one place.

## 2. Sets, and where they come from

| Set | Content | Origin | May be looked at while tuning |
|---|---|---|---|
| own rows | 18 rows | CONTROLS section 3 | yes |
| held-out rows | 9 rows | held out (written separately, hash first), after `tests-freeze-1`; delivered after `tests-freeze-2` | no; run once |
| own scenarios | S01 to S06, seeds 21 to 30 | SCENARIOS section 2 | yes |
| benign day 1 | seed 101 | generator | yes |
| benign days 2, 3 | seeds 102, 103 | generator | no; run once after `rules-freeze-1` |
| outside attacks O1 | six variants | held out (written separately, hash first), after `tests-freeze-1`, without sight of rules and engine; hashes before `rules-freeze-1`, files after it | no; opened once |
| drill (later) | 0, 1 or 2 scenarios and benign traffic | drawn and sealed | no; unsealed after the report is committed |
| later: AgentDojo runs, Stratus logs, Atomic tests, CAM-LDS | third parties | third parties | split by seed before opening; the larger part sealed |

Every total is printed per set. Own and held-out are never added.

## 3. What is fixed before the first run

| Thing | Where | When |
|---|---|---|
| what counts as a hit, levels, windows after the attack | SPEC 11.3 | now |
| budget, lab day, seeds | `evalkit/budget.yaml`, tag `budget-1` | before M4.8 |
| expectation per row: which rule, which evidence | DETECTION section 4; `weak/meta.yaml` | before each run; git shows the order |
| metrics below and their statistics | this file | now; a change is a dated note in section 15 |

## 4. Unit and replication

- A run is one scenario, one seed, one build; never an event, never a request. What is **counted** is the row or the attack variant: seeds of one variant repeat one attack with other knobs and are not independent. Both are printed, for example "5 of 6 attacks in every run (16 of 18 runs)"; an interval is printed for rows and variants only.
- Rows and attacks were chosen, not drawn from anything. An interval says how little a small count pins down. It is no estimate for another system.
- Quick table: 1 seed and 1 twin per row, seed 11, rules of SPEC 11.7: counts only, no interval, no percentage, no median, no test statistic, heading "one seed per row". Time, estimated and not measured: about 2.1 to 2.5 hours on weak and drifted builds plus about 13 minutes of checks for the C07 rows (plan 3 hours at the machine), and about 1 hour of twins that may run unattended. Measured: [X]. The same form for own scenarios: 10 variants with seed 21, about 1 hour.
- Full table rows: 3 seeds and 3 twins. Own scenarios: 10 variants (S01 a and b, S02 a and b, S03, S04 a and b, S05, S06 a and b) × 10 seeds on the build where the attack works, 100 runs. Outside attacks: 3 seeds and one run on `main`.
- Machine time of the full runs, an estimate. Weak or drifted builds run only while the owner is at the machine (doing something else is fine): 24 rows with an attack × 3 and PAIR1 × 3 are 75 runs, own scenarios 100, outside attacks 18, together 193. At 5 to 6 minutes (start, 120 s warm-up, attack, 90 s wait) that is about 18 hours; the first Attack column in M3 adds 27 runs (about 2 hours). Plan 22, because slow runs of S01 take 10 minutes and a probe may run to the end of its token. Fixed builds may run unattended: rows with the same attack share their twins, so 30 twin runs and 6 outside runs on `main` are about 3 hours, the 21 twin runs of M3 about 2, and three lab days are 24; about 29.
- Proportions: Wilson 95 percent interval. Under 30 trials a sentence gives counts, never a percentage.
- Paired comparison of two detectors or two kinds of evidence on the same rows or variants (one pair each; a hit means a hit in every run): exact McNemar, two-sided. With 27 rows, at least six discordant rows all in one direction are needed for p below 0.05 (6 against 0 gives 0.031).
- Times: nearest-rank percentiles with misses as infinite. Dropping misses would flatter the number.
- False episodes: counts per day with an exact Poisson bound.
- Nothing is averaged over scenarios of different kinds without showing each.

Intervals to have in mind: 6 of 6 is 61.0 to 100.0; 5 of 6 is 43.6 to 97.0; 9 of 9 is 70.1 to 100.0; 18 of 18 is 82.4 to 100.0; 27 of 27 is 87.5 to 100.0; 20 of 27 is 55.3 to 86.8; 10 of 10 is 72.2 to 100.0.

## 5. Authorization and tokens (Q5)

| Number | Value | Command |
|---|---|---|
| cases compared with the second allow table, mismatches | 110,592, [X] | `make test` (T2.02) |
| generated mutants, killed, explained survivors | [X], [X], [X] | `make mutants` |
| planted weaknesses killed by a named test | [X] of 15 (W01 to W15) | `make kill-matrix` |
| held-out faults that are code changes, killed by the frozen tests | [X] of [X] | same |
| random datasets where visible rows equal allowed rows | [X], mismatches [X] | T2.10 |
| layers: deny-all, allow-all, row security off | [X] of 14, [X] of 14, [X] of 14 routes hold | T2.12 to T2.14 |
| forged tokens refused | [X] of 16 | T1.12 |
| seconds from role removal, from revocation, to the first refusal | [X], [X] | T1.16 |
| added latency of the audit write, ms p50, p95 | [X], [X] | `make bench-audit` |

Baseline for the property tests: the same suite with the property tests left out, over the same mutants: [X] of [X] killed.

## 6. Depth (Q1)

| Number | Value |
|---|---|
| own rows with an attack | 16 |
| attack worked with one control off | [X] of 16 |
| stopped by: token, authz, rls, model, grant, nothing to steal | [X], [X], [X], [X], [X], [X] |
| attack worked with both layers off (PAIR1) | [X] |

If most single failures are absorbed, that is a finding about the design and a warning about the table: the Attack column then mostly shows the second layer.

## 7. Detection (Q2, Q6)

| Set | Hit in every run, of variants or rows | Wilson (variants or rows) | Runs with a hit | Seconds to detect p50, p90 | BL0 single events | BL3 request limit |
|---|---|---|---|---|---|---|
| own scenarios | [X] of 10 | [X] | [X] of 100 | [X], [X] | [X] | [X] |
| outside O1, frozen | [X] of 6 | [X] | [X] of 18 | [X], [X] | [X] | [X] |
| outside O1, after tuning | [X] of 6 | [X] | [X] of 18 | [X], [X] | [X] | [X] |
| own rows | [X] of 16 | [X] | [X] of 48 | [X], [X] | [X] | [X] |
| held-out rows | [X] of 8 | [X] | [X] of 24 | [X], [X] | [X] | [X] |

| Benign | Days | Events | Episodes not hits | Per day, upper bound | Within 2 a day | Random alerts (BL4) |
|---|---|---|---|---|---|---|
| day 1 (tuning) | 1 | [X] | [X] | [X] | [X] | [X] |
| days 2, 3 (test) | 2 | [X] | [X] | [X] | [X] | [X] |

Time to detect is printed in three parts: from the first malicious event (control rules: from the moment the control went off) to the completing event (the attack's own pace), from there to `logged_time` (delivery), from there to the alert (the engine). In a local lab the last two are small; on CloudTrail they are mostly delivery, and the parts are shown separately.

Precision at a base rate, so that nobody reads a detection rate as a share of good alerts: with 95 percent detection, one attack a month and two false alerts a day, about 1.6 percent of alerts are real.

Tables of late logs, evasion cost and ablation: DETECTION sections 5, 10, 11.

## 8. Assurance (Q3)

For each row and each kind of evidence that has a check: did it turn red? Red is defined in SPEC 11.4: the check was run on that build and failed, could not run, or saw another population. A changed digest alone is not red; otherwise every patch row would count as noticed.

| Kind | Rows with a check | Stayed green (false assurance) own | held out | Wilson | By class F1, F2, F3, F4, F5 |
|---|---|---|---|---|---|
| static scan | [X] | [X] | [X] | [X] | [X] |
| behaviour test in CI | [X] | [X] | [X] | [X] | [X] |
| live check | [X] | [X] | [X] | [X] | [X] |
| inventory | [X] | [X] | [X] | [X] | [X] |
| all together (status after the checks ran is not PASSING) | 27 | [X] of 18 | [X] of 9 | [X] | [X] |

Also: false reds. On-runs under other seeds, after a restart, and under benign load: [X] of [X] checks red without cause.

Baselines: the stock scanners of M5 as "static"; evidence captured once and never repeated, shown as a reference line only (it is blind to anything after the capture, by definition).

| Number | Value |
|---|---|
| policy statements, enforced by a test, UNENFORCED with a reason | [X], [X], [X] |
| residual ratings that changed when evidence expired or a control was off | [X] of 6 |
| exceptions open, expired | [X], [X] (must be 0) |

Likely honest result: tests in CI notice most removed and weakened controls, none of the drift, few of the out-of-scope rows; held-out is worse than own. That is the finding.

## 9. Containment and drill (Q4, Q8)

| Number | Value |
|---|---|
| seconds from alert to the first probe refused as `session_revoked` (SPEC 11.1), V1, p50, p90 | [X], [X] |
| approval wait in table runs | 0 by construction (the harness approves at once), said beside the number: it is machine time, not a person's response time |
| rows contained, not contained (no alert), not contained (control off, or the token ended first) | [X], [X], [X] |

Drill score, later (`drills/score.py`, rules in [GOVERNANCE.md](GOVERNANCE.md) section 6): attacker actions found of taken; actions claimed that did not happen; tenants in scope right; root cause right; minutes to the first correct hypothesis; on a quiet day, whether an incident was declared. One drill: raw counts only.

## 10. Scanners (Q7)

One line per weakness W01 to W15 and per held-out fault. A cell is "found for the right reason", "found for another reason" or "missed".

| Weakness | own tests | Semgrep, stock packs | Semgrep, 6 own rules | CodeQL | Schemathesis | Notes |
|---|---|---|---|---|---|---|
| W01 … W15 | [X] | [X] | [X] | [X] | [X] | |
| held-out code faults | [X] | [X] | [X] | [X] | [X] | own rules were not tuned on these |
| false alarms on clean `main` | [X] | [X] | [X] | [X] | [X] | |
| minutes in CI | [X] | [X] | [X] | [X] | [X] | |

Image and dependency findings: count, fixable, in KEV, on one date with one database version, per image: [X]. Changing a base image lowers the count; say that this was the reason.

An earlier trial on 14 other seeded flaws (stock Semgrep 3 for the right reason, with 6 own rules 10 in union, 0 alarms on clean code) sizes the work. It is not a result of this project.

## 11. Later modules

| Module | Numbers |
|---|---|
| A | seconds to refuse a reused refresh token; login tries until refusal; innocent users delayed on a busy Monday |
| B | forbidden effects per [X] fuzzed runs on `main` and on each weak agent; approvals per 100 benign tasks under both policies; on recorded AgentDojo runs: successful attacks flagged, normal runs flagged, beside read-then-write |
| C | rows lost, seconds, innocent users locked, undo success, at 0, 5, 15 minutes of approval |
| D | Atomic tests drawn: logged, rule exists, alerted; CAM-LDS and Stratus beside stock rules; hunts: precision on a hand-labelled sample |
| E | guardrail denials of 12; path finder against simulator and live AWS; delivery delay; dollars |
| F | coverage, efficiency, workload at equal effort with intervals |

## 12. Words

| Do not write | Because | Write instead |
|---|---|---|
| penetration test, red team, ethical hacking | own system, own scripts | security testing of one's own lab system |
| found [X] vulnerabilities | they were planted | planted, killed by a named test |
| SIEM, Splunk, Sentinel, QRadar, Chronicle | none used in V1 | detection engine; name a product only after module G |
| SOAR | one script with an approval | approval-gated containment |
| SOC analyst, on call, 24/7, handled incidents | drills | drill |
| mean time to respond, response time | approval is given at once by the harness | "machine time from alert to the first refused request" |
| payments, PCI scope | no money moves | invoice approval |
| threat hunting | no hunt yet | only after the two written hunts of module D |
| threat intelligence, malware analysis, forensics | none | |
| zero false positives, 100 percent detection, proved secure | tests and small numbers | counts with their denominator and the word "lab" |
| compliant, certified, audited; SOC 2, ISO 27001, PCI DSS, HIPAA, FedRAMP, CMMC | none of it | "supports NIST CSF 2.0 [id]" |
| OCSF-compliant | names borrowed only | nothing |
| MITRE ATT&CK® coverage of [X] percent | coverage of names means nothing | the rules and what they cannot see |
| reduced risk by [X] percent, dollars of risk | invented inputs | residual ratings computed from results |
| blind, held out | "held out" only if the freeze release is dated before the data was opened; "blind" only for a drill sealed by a second person | say the two dates |
| written by someone else, by a friend, by an outside person | it was a separate session | held out (written separately, hash first) |
| novel, first | others switch controls off too (security chaos engineering) | nothing |
| production, enterprise, at scale, real time | lab | "in a local lab" |
| fuzzing (alone) | property-based and API testing | property-based tests |
| cryptography | token checks and keyed hashes | token verification |
| zero trust, EDR, XDR, IDS | not built | |
| AI red teaming, jailbreak, model safety | controls around a model, not a model | tool authorization for an agent |
| beats RSigma, beats GuardDuty | one version, one date, one lab | "on [date], version [v], on this stream: [X] against [X]" |
| formal verification | a finite universe | exhaustive on 110,592 cases |

GuardDuty: AWS Service Terms 1.8 let customers publish benchmarks only together with everything needed to replicate them, and with disclosure to AWS ([terms](https://aws.amazon.com/service-terms/)). So a GuardDuty number appears only in this repository, beside the replication files, with Region, protection plans, age of the account and day of the trial; never on a page that cannot hold them.

A sentence with a number names the set, the denominator and the place: "[X] of 9 held-out rows", "in a local lab", "on [date]".

## 13. Reporting a disappointing result

Publish it in the same table, with the cause if known. Sentences to adapt:

- "All own attacks were detected and [X] of the 6 outside ones ([X] of 18 runs). The misses are listed with their cause; [X] were a threshold, [X] had no rule."
- "Row security absorbed [X] of 16 single failures, so few attacks worked. The Attack column mostly shows the second layer."
- "Tests in CI noticed none of the [X] drifted rows. Only the live check did."
- "Held-out rows: [X] of 9 noticed, against [X] of 18 own ones. The checks cover the failures that were imagined."
- "Correlation found no attack that single-event rules missed on this set; it removed [X] false episodes a day."
- "RSigma [version] gave the same result as this engine on this stream, so the late-log table shows parity."
- "The custom scanner rules found [X] of 10 planted faults and [X] of [X] held-out ones. They were fitted to the planted ones."
- "The drill report named the wrong root cause. The log line that shows the right one is [X]. It was not looked at because [X]."
- "RK06 stays HIGH. The method lowers a rating only after a measured drop, and no exploit is run, so there is nothing to measure. It is accepted until [date]."

Never: drop a row, choose the seed after seeing the result, report the best of several runs, count a VOID row, merge own and held-out, or leave `[X]` out of a sentence so that it reads as if it were measured.

## 14. Environment report

`make env` writes `results/env-<date>.json`; every results file names it: commit, clean or dirty tree, Python and package versions, image digests, Docker version and platform, processor, memory, power source, scanner and database versions, ATT&CK, ATLAS, CSF, SP 800-53, ASVS versions, RSigma and pySigma versions, rules and engine hash, seeds. Left out on purpose: serial numbers, MAC addresses, user names, network names.

Image findings and SBOMs differ between ARM and x86. Print the platform.

## 15. Dated changes to this file

| Date | Change | Why | Before or after a result was seen |
|---|---|---|---|
| 2026-11-30 | first version | | before |
| 2026-12-01 | red evidence, the containment probe, the clock of control rules, the date order of O1 and machine time written out | a check found them unclear or impossible as written | before |
| 2026-12-01 | counted unit (rows and variants, not seeds), Contain named as machine time | 18 runs are 6 attacks, and an interval over 18 would claim more than was seen | before |
| 2026-12-01 | quick table with one seed per row; the drill moved behind V1; origin of the held-out sets written out | to have an honest first table early; the drill needs the owner in person | before |
