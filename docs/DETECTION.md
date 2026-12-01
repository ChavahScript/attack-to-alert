# Detection

The rules, how they are tested, what they are compared with, and how they are frozen before the outside attacks are opened. The meaning of a rule, word by word, is in [SPEC.md](SPEC.md) section 10. Numbers and wording are in [EVALUATION.md](EVALUATION.md).

## 1. Rule format

A subset of Sigma (SPEC 10.1), one file per rule, plus two marked extensions for what Sigma cannot say: `x-absence` and `x-silence`. The twelve rules follow section 2; the loader and the fixtures are separate work.

Example of the form. It is **not** one of the twelve:

```yaml
title: Refused download link
name: example_link_refused
logsource: {product: payables, service: api}
detection:
  use: {activity_name: link.use}
  refused: {status: Failure}
  condition: use and refused
---
title: Many refused download links from one address
name: example_link_guessing
status: test
description: One address tries many signed links that are refused.
author: Attack-to-Alert
license: MIT
level: medium
tags: [attack.credential-access, attack.t1110]
correlation:
  type: event_count
  rules: [example_link_refused]
  group-by: [src_ip]
  timespan: 5m
  condition: {gte: 10}
falsepositives:
  - an office behind one address opening an old mail
```

The first document is a step: it does not alert by itself, so it carries no level and no author (SPEC 10.1). pySigma 2.2.0 loads the file without errors (tried Dec 1, 2026).

Each rule also has a page of at most 30 lines in `rules/doc/R01.md`: what it looks for, why, what it cannot see, its look-alike, the cheapest way around it, what an analyst does first.

## 2. The twelve rules

| Id | Name | Kind | Looks for | Group by | Window, threshold | Level |
|---|---|---|---|---|---|---|
| R01 | `cross_tenant_probe` | count | decision `deny` with `other_tenant` and an owner other than `-` (a missing id has the owner `-`) | `actor_uid` | 5 in 60 s | medium |
| R02 | `foreign_row_answered` | single | decision `allow` whose `resource_tenant_uid` differs from `actor_tenant_uid` | | | critical |
| R03 | `maker_approves` | ordered, 2 steps | an allowed create, edit or submit, then an allowed approval | `actor_uid`, `resource_uid` | 24 h | high |
| R04 | `answered_without_decision` | absence before | an `http.request` with status 2xx on a protected route, and no decision with the same request id | `correlation_uid`, reported by route | 10 s | high (control rule) |
| R05 | `role_granted_by_non_admin` | single | an `http.request` with status 2xx on `PUT /v1/users/{id}/roles` by someone whose roles do not include admin | | | critical |
| R06 | `promoted_then_approves` | ordered, 2 steps, alias | that same request for person P, then an allowed approval by P | person (`resource_uid`, then `actor_uid`) | 15 min | high |
| R07 | `token_for_someone_else` | single | `auth.accept` with an audience or a client that is not ours | | | critical |
| R08 | `one_session_two_clients` | distinct | `auth.accept`; different values of `client` | `session_uid` | 2 in 10 min | high |
| R09 | `audit_gap` | single | `collector.gap`, `chain.broken`, `chain.truncated` | | | critical (control rule) |
| R10 | `source_silent` | silence | nothing from `api`, `idp`, `respond` or `collector` | source | 60 s | high (control rule) |
| R11 | `containment_not_carried_out` | absence after | `respond.approved` for a user, and no `session.revoked` for that user | `resource_uid` | 60 s | high (control rule) |
| R12 | `revoked_session_still_works` | ordered, 2 steps | `session.revoked`, then an allowed decision in the same session | `session_uid` | 15 min | critical |

Control rules name a broken control and not an attacker. A hit for them is defined in SPEC 11.3. Where "Group by" is empty the rule is a single rule with the group and the episode gap of SPEC 10.4 (one actor, 600 s); R10 groups by source. `tags` are optional; R04 and R11 have none.

| Id | MITRE ATT&CK® 20.1 | Sees | Cannot see |
|---|---|---|---|
| R01 | T1213 | fast guessing of other tenants' ids | anything slower than one refusal every 15 s; guessing spread over accounts |
| R02 | T1213 | a foreign row that the API itself knows is foreign | a route that writes no decision |
| R03 | T1565.001, T1657 | one person on both sides of one invoice | two people working together |
| R04 | none | a route that forgot to ask | a route that asked the wrong question |
| R05 | T1098 | a role change by a non-admin | a role change by a stolen admin account |
| R06 | T1098, T1657 | a fresh role used at once | a patient attacker (more than 15 min) |
| R07 | T1550.001 | a wrongly accepted audience or client | a stolen token that is ours |
| R08 | T1550.001, T1552.001 | a token used from a second program | a thief who copies the user agent |
| R09 | T1070, T1685 | missing, changed or cut-off audit events | events never written |
| R10 | T1685 | a source that stopped | a source that keeps sending only heartbeats |
| R11 | none | containment that did not happen | containment of the wrong person, unless the right one is also missing |
| R12 | T1550.001 | a revocation that does not hold | nothing, if the session is never used again |

Two facts the rules rely on, both required by SPEC 5.6 and 9: the decision event carries the object's real owner, and the request event is written by the middleware and not by the route. For a create, the new id is drawn before `check()` is asked, so that the event carries it.

Deleting a rule is a result. `rules/DELETED.md` keeps each deleted rule with its reason and its false alerts. If twelve are in use and another is wanted, one goes.

## 3. Fixtures

Two files per rule, `rules/fixtures/R01.tp.jsonl` and `R01.tn.jsonl`: events in arrival order, one per line, small and readable. The test says which firing points the first gives and that the second gives none. 24 files, written from this table.

| Rule | True positive | True negative (the look-alike) |
|---|---|---|
| R01 | six refusals by one person, 8 s apart | four refusals 20 s apart; two people with three each; nine ids that do not exist |
| R02 | an allowed read with owner t2 by t1; an allowed search whose owners are `t1,t2` | an allowed read of one's own; a refused read of another's |
| R03 | dual edits, clerk submits, dual approves after 90 min; a second case with create and approve at the same millisecond | clerk edits, approver approves; dual edits and rejects |
| R04 | a 200 on a protected route without a decision | a 200 with its decision 3 ms earlier; a 404 without one; `/healthz` |
| R05 | 200 on the role route by a clerk | the same by an admin; 403 by a clerk |
| R06 | role change for P, approval by P after 14 min 59 s | after 15 min 1 s; approval by someone else |
| R07 | accepted with audience `reports-api`; accepted with client `reports-web` | accepted with both ours; rejected with the wrong audience |
| R08 | two clients for one session, 4 min apart | one client from three addresses; two clients in two sessions; 10 min 1 s apart; one client and one event without a client |
| R09 | one of each of the three names | heartbeats and a clean restart |
| R10 | ticks to 61 s with nothing from `api` | heartbeats every 10 s; a 20 s restart |
| R11 | approved, nothing for 61 s | revoked after 60 s |
| R12 | revoked, then an allow in that session after 2 s | revoked, then an allow in a **new** session of the same user |

Each fixture has a late variant, made by a command: the same events, the decisive one delivered after the others. A monotone rule must still fire; R04 and R11 must wait.

## 4. Which row should fire which rule

Written here before any run. It is a requirement on the rules, not a result.

| Row | Rule expected | | Row | Rule expected |
|---|---|---|---|---|
| C01.F1 | R04 (from anyone's read) | | C05.F2 | none: the point of the row |
| C01.F2 | R05, then R06 | | C06.F2 | R09 |
| C02.F2 | R02 | | C06.F5 | none: the attack is blocked, only the check is broken |
| C02.F3 | R01 (refusals) | | C07.F2 | none: the point of the row |
| C03.F1, C03.F2 | R03 | | C07.F3 | R10 |
| C04.F1 | R12 | | C08.F1 | R08, and the planted call without a code |
| C04.F2 | R07 | | C08.F2 | R08, then R11 |
| C05.F1 | R08 | | PAIR1 | R04 |

## 5. Baselines

Run on the same arrival stream as the engine, with the same rules where that makes sense.

| Id | Baseline | Where |
|---|---|---|
| BL0 | single-event rules only: R02, R05, R07, R09 | the same rule files |
| BL1 | fixed time bins aligned to the epoch, in place of sliding windows | `evalkit/bins.py` |
| BL2 | RSigma, pinned, same rules, same arrival stream | third party |
| BL3 | more than 60 requests a minute from one address | `evalkit/` |
| BL4 | random alerts, as many as the engine raised, seeded | `evalkit/` |
| stock Sigma rules | **not applicable**: there are no stock rules for this API's events. Printing 0 percent would be unfair to them | |

Later modules add: stock SigmaHQ rules for AWS and Linux, the Wazuh and Suricata alerts that come inside CAM-LDS, and GuardDuty on the cloud rows.

BL1 and BL2 are there for one table: matches missed and false alerts raised only because events came late or crossed a bin.

| Delivery model | Engine: missed, false | Engine before backfill: missed | BL1: missed, false | BL2: missed, false |
|---|---|---|---|---|
| in order | [X], [X] | [X] | [X], [X] | [X], [X] |
| 1 s delay, random | [X], [X] | [X] | [X], [X] | [X], [X] |
| 15 percent late by 60 to 300 s | [X], [X] | [X] | [X], [X] | [X], [X] |
| worst order within the allowed lateness | [X], [X] | [X] | [X], [X] | [X], [X] |

The truth for this table is the oracle over the whole set. [X] random streams per row and rule kind. Say the version of RSigma and the date next to it, every time. Its next release may close the gap; then the honest result is parity.

## 6. The alert budget

**At most 2 alert episodes per lab day, all rules together, level medium or higher, that are not hits.** Fixed in `evalkit/budget.yaml`, committed and tagged `budget-1` before the first threshold is tuned.

Reason: recall without a budget can be gamed. One rule per route name catches almost everything and alerts all day.

| Day | Benign seed | Use |
|---|---|---|
| 1 | 101 | tuning: look at everything, change thresholds |
| 2, 3 | 102, 103 | test: run once, after the freeze |

Two test days prove little: with 0 false episodes in 2 days the upper bound is 1.50 a day; with 1 it is 2.37, already above the budget; so "within budget" means the counted number, and the interval is printed beside it.

Tuning log, `rules/TUNING.md`: date, rule, what changed, why, false episodes before and after on day 1. Nothing is tuned on days 2 and 3.

## 7. Freeze procedure

1. `evalkit/budget.yaml` committed, tag `budget-1`.
2. Rules tuned on the own scenarios (seeds 21 to 30) and on day 1. `make rules-check` green: 12 rules, 24 fixtures, late variants, identifiers valid.
3. `make engine-diff` run; `engine/DIFFERENCES.md` complete.
4. `rules/FREEZE.json`: SHA-256 over `rules/R*.yml` and `engine/*.py` (method of SPEC 12.1), date, commit.
5. The hashes of the outside files O1 are committed (they were written earlier, in a separate session without sight of rules and engine). Then a **public GitHub release** `rules-freeze-1` whose text holds the hash of step 4. A release, because it carries a date that the project does not set; a tag alone can be moved. Switch on immutable releases first: they lock the tag too ([GitHub](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)).
6. Only now the files are delivered into `data/outside/` (git-ignored) and their hashes are compared. The owner reads every line before anything of it runs (RULES-OF-ENGAGEMENT section 11).
7. `make eval SET=outside` refuses (exit code 77) unless the hash of `rules/R*.yml` and `engine/*.py` equals the released one. It opens the set **once** and writes the opening to LOG.md. Afterwards the files are copied to `scenarios/outside/` and committed, so that anyone can recompute the hashes.
8. Result printed in the line "frozen". Any later change of a rule gets its own line "after tuning".

What ends the claim: a session that worked on rules or engine could read the outside files before the freeze; a rule changed after opening and not said so; a second opening that is not logged. Outside files stay out of the repository folder until step 6. What cannot be shown: that a separate session shares no blind spot with the sessions that wrote the rules. It saw no rule, no test and no document, and its record is kept with its hash (GOVERNANCE section 7); it is not a second person, and no text says so.

## 8. Misses list

`rules/MISSES.md` is published with the freeze result and is never shortened. One line per attack run without a hit, and one per false episode:

| Column | Values |
|---|---|
| run, row or scenario, seed | |
| cause of a miss | `no event`, `field missing`, `no rule`, `threshold`, `late`, `merged`, `wrong entity`, `capped`, `blind (control off)` |
| what would have seen it | one sentence |
| done about it | nothing, rule, event, sensor; commit |

For a false episode: which benign activity, which rule, what it would cost to silence it, and what that would hide.

## 9. The benign lab day

`make lab-day SEED=…`: 8 hours, 13 people, 3 tenants, real time (compressing time would change every rate), fixed build only. Unattended, overnight, offline if you like, under `caffeinate -i`: a Mac that sleeps stops the heartbeats. A gap of more than 5 s in the recorded ticks makes the day void, and it is run again with the same seed.

| Activity | Per day and person, or in all |
|---|---|
| each clerk | creates 12 invoices, edits 6 of them, submits 12, opens 40, searches 10 times |
| each approver | opens 25, approves 10, rejects 2, approves 1 bank change |
| each auditor | pages through 200 invoices once, reads the audit log 3 times |
| each admin | changes 1 role, revokes 1 session (a person who then signs in again) |
| dual | 4 creates, 4 edits of others' drafts, 2 rejections of invoices they touched |
| everybody | a new token every 5 minutes while active; 1 expired token a day used and refused |
| mistakes | per person 3 ids that do not exist, 2 links that belong to another tenant, 2 wrong states |
| networks | 2 people change address, 1 person's browser updates between two sessions, 1 in the middle of a session (a real false-alarm source for R08) |
| operations | 1 planned restart of 20 s, 1 log export |

Events per day: [X]. The generator is a guess about a small firm and says nothing about any company. That sentence is printed beside every false-alert number.

## 10. Evasion cost

For a count rule of N in W, an attacker who stays at N - 1 in every closed window needs more than W / (N - 1) between tries.

| Rule | Gap needed | 200 tries, 1 account | 200 tries, 5 accounts (40 each) |
|---|---|---|---|
| R01 (5 in 60 s, per person) | more than 15 s | about 49.8 min | about 9.8 min |
| measured with `make evasion` | [X] | [X] | [X] |

`evalkit/evasion.py` works offline: it generates events and runs the engine over them; it starts no lab and sends no request. It searches pace, accounts and order for two things. On `main`: the fastest 200 refused tries that R01 does not see; the arithmetic above is the check on the search. On PAIR1: the fastest theft of 200 rows unseen by the whole set, and again with each rule removed in turn. There nothing is refused, so R01 is blind at any pace, and R04 should open on the first read by anyone.

## 11. Ablation

The same runs again with one thing removed. The question is which line of logging buys the most.

| Removed | Hits of [X] | Rules that go blind |
|---|---|---|
| nothing | [X] | |
| `resource_tenant_uid` | [X] | [X] |
| decisions (only `http.request`: what a gateway would log) | [X] | [X] |
| `http.request` (only decisions) | [X] | [X] |
| `session.revoked` | [X] | [X] |
| `client` | [X] | [X] |

## 12. After V1

| Module | Adds |
|---|---|
| A | rules for failed logins and refresh reuse; `idp` events from Keycloak |
| B | rules for agent runs: read then write, argument taken from untrusted text, first-seen recipient; tested on recorded AgentDojo runs after the same freeze procedure (`rules-freeze-2`) |
| D | about 25 auditd rules on Ubuntu; stock SigmaHQ Linux and AWS rules as baselines; Stratus detonation logs with give-aways removed (their user agent contains `stratus`); CAM-LDS; two written hunts. Recorded cloud logs come without benign traffic, so no false-alert rate is printed for cloud rules before E |
| E | cloud rules on a live trail; delay of delivery printed apart from the engine's own delay |
| G (SOC) | one named SIEM (OpenSearch by default), the same rules converted, disagreements explained; captures inside the lab network only. With Splunk: conversion, tuning and a dashboard, and no comparison (its terms, DATA-AND-TOOLS section 3) |
