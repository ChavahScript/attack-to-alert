# Plan

Milestones with done-when checks and stop lines. Read first: [../RULES-OF-ENGAGEMENT.md](../RULES-OF-ENGAGEMENT.md) (what may be attacked), [SPEC.md](SPEC.md) (what it must do), [TESTING.md](TESTING.md) (test names such as T1.12), [AGENT-WORKFLOW.md](AGENT-WORKFLOW.md) (how the work is divided and checked).

## 1. The shape of it

Version 1 is local only and public. It is one table with more columns at each stop line.

| Milestone | What exists at the end | Stop line | Columns of the table |
|---|---|---|---|
| M0 | guard and interlock, pinned standards, repository with CI, signed rules of engagement | | |
| M1 | fixed target: 14 routes, forced row security, seeded tenants with canaries, tokens, audit events | | |
| M2 | authorization module, threat model | | |
| M3 | weaknesses, kill matrix, six attacks with twins and oracles, tests frozen | **1** | Attack (rows of C01 to C04) |
| M4 | detection engine, 12 rules, baselines, public rules freeze | **2** | + Alert |
| M5 | pipeline in which every scanner proves that it scanned something | | |
| M6 | assurance: 9 controls, 27 rows, computed risks, two policies | **3** | + Evidence, + Contain |
| M7 | README with results, fresh-clone check, notices, release | **4 = V1** | all |
| M8 | later: one blind drill by the owner in person, its score and report | | |
| A to G | later, optional modules (section 7) | | more rows |

Rules:

1. A stop line counts when it is public with green CI and its sentences are true. Code of a later milestone may exist before that; a result of it may not be printed.
2. M0 is never shortened.
3. No weak build runs before the checks of SPEC 4.6 have passed on that machine. Weak builds, drift and attack runs are started by the owner only.
4. If something does not get done, stop at the last true stop line and write it into section 11. A smaller true table beats a larger half-filled one.

## 2. Before the first lab run (owner)

Step by step, with minutes: [LAB-RUNBOOK.md](LAB-RUNBOOK.md).

- [ ] Docker Engine 28 or newer, 4 GB memory and 20 GB disk for Docker, at least 10 GB free
- [ ] RULES-OF-ENGAGEMENT read; `roe/scope.yaml` typed, signed and in its window
- [ ] `gov/agents/settings.json` read and copied to `.claude/settings.json` (T0.14)
- [ ] Wi-Fi off, no cable

## 3. Milestones

### M0. Rules, guard, interlock, pins

Work: M0.1 scope signed (owner); M0.2 scaffold, pins, CI; M0.3 `roe/guard.py`; M0.4 `lab/interlock.py`; M0.5 `make verify-sources`; M0.6 log.

A ticked box means: the command ran on this machine on Dec 1, 2026 and the line is in LOG.md. A box that also asks for CI is ticked only with the id of a green run; the runs of 2dc5f84 are the first of both workflows, `ci` and `scan` (LOG.md). The owner declares a milestone done.

Done when:

- [x] T0.01 to T0.10 and T0.13 to T0.15 pass (T0.14 on the file the owner is to put in place).
- [ ] `roe/scope.yaml` exists on this machine, typed and dated by the owner; RULES-OF-ENGAGEMENT section 1 and LOG.md say so. (Needed before the first lab run, not for building.)
- [x] CI is green; every action is pinned to 40 hex characters (T5.03 passes in the job `workflows`). At 2dc5f84: `ci` run 46784261222, `scan` run 46784261166. `nightly` has not run yet.

### M1. Target

Work: M1.1 schema, roles, row security, catalog test on PostgreSQL 18; M1.2 14 routes, models, transaction helper, answers (no decision code: routes call `check()`, which refuses everything until M2); M1.3 `payables/tokens.py`; M1.4 seed, canaries, lab profile, `make lab-up`, watchdog, the checks of SPEC 4.6 with the fixed build (owner); M1.5 audit events, chain, anchor, collector, V1 containment; M1.6 log.

Done when:

- [x] T1.01 to T1.24 pass. The halves of T1.09, T1.16 and T1.18 that need an allowed request carry the marker `needs_authz` and are due in M2, like T1.25.
- [x] The row-security table of SPEC 5.4 was reproduced on PostgreSQL 18 and the CHECK removed.
- [ ] Started by the owner: T0.11, T0.12, T0.16; checks 1, 2 and 4 of SPEC 4.6 gave "no" and are in LOG.md (check 3 is optional).

### M2. Authorization and threat model

Work: M2.1 allow table and refusals; M2.2 `payables/authz.py`; M2.3 second allow table and exhaustive test; M2.4 property tests; M2.5 layers L1 to L3, call-site inventory, mutants; M2.6 threat model checked against the code; M2.7 log.

Done when:

- [x] T2.01 to T2.18 pass, and the `needs_authz` halves of M1; T1.25 ran once and its findings are fixed or listed; 110,592 cases, 0 mismatches, 480 allowed.
- [x] Every generated mutant is dead or named in `results/mutants.md`.
- [x] Every threat row names a test that exists.

### M3. Weaknesses, attacks, oracles: stop line 1

Work: M3.1 patches W01 to W13; M3.2 killers T3.01 to T3.15, W14, W15, DR1 and DR2 with their undo; M3.3 scenario steps, oracles, twins for S01 to S06; M3.4 witness, markers, truth files; M3.5 `evalkit/score.py`, first half; M3.6 tag `tests-freeze-1`, held-out sessions (hashes first), first Attack column for the 8 own rows of C01 to C04 and PAIR1 (owner starts the runs), repository public, tag `stop-1`.

Done when:

- [x] T3.01 to T3.18 and T3.21 to T3.24 pass; `results/kill-matrix.csv` has no empty killer.
- [ ] Started by the owner: T3.19, T3.20; each of the six attacks worked on its weak build, was blocked on `main` by the layer named in SCENARIOS, and its twin was clean.
- [ ] 8 rows and PAIR1 have an Attack cell made by a command (a quick table is enough, labelled).
- [x] Before the repository was made public: the search of T5.07 over every file and the whole history, commit addresses included; private vulnerability reporting on. History is not rewritten here. Done on 2026-12-22: `uv run pytest tests/ci/test_tracked.py -q` -> 15 passed (every tracked file); the `secrets` job of the scan workflow over the whole history, run of 2026-12-20 -> passed; a search of `git log --all -p` for home paths, key ids, 12-digit numbers and the owner's own address and number -> none (the hits are the `/Users/somebody` test value and hashes); every author and committer address is a `noreply.github.com` one. Then `gh repo edit --visibility public`, and private vulnerability reporting turned on right after (`PUT .../private-vulnerability-reporting`, 204).
- [x] SECURITY.md is linked at the top of the public page; no image exists in any registry. Done on 2026-12-22: README line 5 links SECURITY.md, and GitHub shows it as the repository's security policy; GitHub's container registry holds 0 packages for the account and 0 for the esque-tech organization (GraphQL `packages.totalCount`); no workflow of this repository logs in to or pushes to a registry (`grep -l 'docker/login-action\|docker push\|ghcr.io' .github/workflows/*.yml` -> none). Other registries were not checked; no workflow of this repository ever pushed to one.

True at stop line 1: a multi-tenant API whose authorization was checked on 110,592 cases and against planted faults that each fail a named test; six attacks with state oracles. Not true: detection, evidence, anything about companies.

### M4. Detection engine: stop line 2

Work: M4.1 `engine/oracle.py`, before anything else; M4.2 `engine/window.py`; M4.3 `engine/absence.py`; M4.4 `engine/match.py`; M4.5 `engine/cond.py`; M4.6 twelve rules, their pages, 24 fixtures; M4.7 `evalkit/score.py`, second half; M4.8 tag `budget-1`, lab day 1, tuning, baselines, late-log table; M4.9 hashes of O1 committed, public release `rules-freeze-1`, O1 delivered and opened once, lab days 2 and 3, tag `stop-2`.

Done when:

- [x] T4.01 to T4.24 and T4.26 pass; at least 12 of 13 engine mutants die (13).
- [x] The oracle's first commit is older than the first commit of any other engine file (467ee9e before 27a5fdb).
- [ ] The budget tag is older than the first tuning commit; the hashes of O1 are older than the release, the release is older than the delivery and opening of O1.
- [ ] Alert columns filled for the rows of stop line 1; MISSES.md published.

True at stop line 2: an event-time engine that agrees with an oracle, 12 rules with fixtures, results on held-out attacks at a budget fixed first. Not true: SIEM, SOC, threat hunting, first of its kind.

### M5. Pipeline

Work: M5.1 jobs, permissions, pins; M5.2 planted findings and the "0 scanned" failure for each scanner; M5.3 six own Semgrep rules; M5.4 scanner comparison on W01 to W15; M5.5 triage of every finding: decision, reason, expiry.

Done when:

- [ ] T5.01 to T5.07 pass; every scanner job is red on an empty target; only own tests, own rules and `triage` block. (Here: the unit tests pass; the planted and the empty target ran with the real Semgrep, gitleaks, zizmor and pip-audit, and in `scan` run 46784261166 also with osv-scanner, Grype, Syft and the stock packs. CodeQL is GitHub's default setup of code scanning, a repository setting and no job; it is not switched on and has not run.)
- [x] No job has a secret; `permissions: {}` at the top of every workflow.
- [ ] Every finding has a dated decision; accepted ones are accepted by the owner.

### M6. Assurance: stop line 3

Work: M6.1 `assurance/status.py`; M6.2 `assurance/residual.py`; M6.3 `assurance/trace.py`; M6.4 checks, inventories, matrix generator, identifier check; M6.5 patches EB1 to EB3, remaining rows; M6.6 six risk statements, policies P1 and P2, exceptions; M6.7 tag `tests-freeze-2`, the three F5 rows, held-out files delivered and opened, all 27 rows and PAIR1 (owner starts the runs), tag `stop-3`; M6.8 log.

Done when:

- [x] T6.01 to T6.16 and T6.20 pass; all 13 status mutants die. (T6.13 on written results; the real rows need the lab.)
- [ ] Started by the owner: T6.17 to T6.19.
- [ ] 27 rows filled, VOID rows printed, own and held out apart; the hashes of the held-out files are younger than `tests-freeze-1`, their delivery younger than `tests-freeze-2`. A quick table (one seed) is a true first form, labelled; the full table has three seeds.
- [x] `out/` equals its rebuild (T6.09).
- [ ] At least one UNENFORCED statement in each policy; exception EX01 is open and dated; acceptances are the owner's.

True at stop line 3: what evidence noticed and what it did not, by class, with held-out rows. Not true: compliance, audit experience.

### M7. Release: stop line 4, V1

Work: M7.1 README with results from commands; M7.2 fresh-clone check; M7.3 re-performance of five checks (T7.07); M7.4 notices, licences, words; M7.5 release `v1.0`.

Done when:

- [ ] T7.04 to T7.06 pass; T7.07 done or said to be missing. (T7.04 to T7.06 pass; T7.07 needs a session of its own, section 11.)
- [x] Every number in the README equals `results/` and names its command.
- [ ] Section 11 is complete.

### M8. Drill (later, not claimed)

Needs the owner in person, about two hours, and better a second person who seals it ([GOVERNANCE.md](GOVERNANCE.md) section 6). No report exists before a real drill.

Done when:

- [ ] T7.01 to T7.03 pass. The report's commit is older than the unsealing commit; the score, misses included, is printed.

## 4. Order of work

M0 to M7 in order for `main`. Building may overlap where nothing depends on it: the engine (M4) and the status function (M6.1 to M6.3) are pure and need no target; the pipeline (M5) can grow with the first commit. Freezes keep their order: `tests-freeze-1`, `budget-1`, `rules-freeze-1`, `tests-freeze-2`.

## 5. Go / no-go tests

| When | Test | If it fails |
|---|---|---|
| before any weak build | checks 1, 2 and 4 of SPEC 4.6 say "no", on this machine | no weak build runs. Weak trees are then tested in-process only; the Attack column comes from in-process runs and says so; fix the network first |
| end of M1 | 16 forged tokens refused; row security reproduced on 18 | cut file links and `GET /v1/audit`; never the token work |
| M2.2 | `authorize()` passes AX01 to AX23 | start again from the allow table |
| M4 | matcher and parser pass T4.13 to T4.15 | RSigma fallback (SPEC 10.12) |
| before M6.7 | held-out files there, session records clean | repeat with a new session once, else reserve rows, counted as own |
| M6.7 | 27 rows in one or more owner-started sittings | quick table (SPEC 11.7), labelled |

## 6. Reduced scope (marked)

The same table with fewer rows, taken as a whole and said so in section 11. Nothing here weakens M0.

| Milestone | What is left out |
|---|---|
| M1 | 10 routes: no reject, vendor read, bank-change approval, file link |
| M2 | 12 threat rows; mutants of guards only |
| M3 | 5 attacks: no S06 |
| M4 | RSigma as matcher and parser; 8 rules: R01 to R05, R07, R08, R12; baselines BL0 and BL1 |
| M5 | own rules, dependencies, secrets and workflow checks only; no scanner comparison |
| M6 | 6 controls (C01 to C05, C09), 18 rows of which 6 held out; 4 risks (RK01, RK02, RK03, RK06); policy P1 only; no trace |

Counts in SPEC and TESTING that follow from the full size (14 routes, 110,592 cases, 480 allowed, 28 decisions, 12 rules) are recomputed and written into LOG.md before any test is changed.

## 7. Modules after V1

All later. Each is optional and ends with its own stop line: the same table with more rows.

| Module | Adds | Done when | True afterwards | Not true |
|---|---|---|---|---|
| A identity | Keycloak realm as code, TOTP, refresh rotation, login limits; C10, C11; S07, S08 | TA.01 to TA.06; if Keycloak does not run, keep the static issuer | OAuth 2.0, OIDC, MFA with a named product | SSO, SAML, SCIM, Okta, Entra |
| B agent | two tools, obedient model, fuzzer, confirmations; AgentDojo runs; C12, C13; S09 to S11 | TB.01 to TB.08; [X] fuzzed runs, 0 violations on `main` | tool authorization for an agent, judged by effects | model safety, red teaming of models |
| C respond | tiers, limits, undo, harm to innocents; C14; S12 | TC.01 to TC.05; three runbooks executed from the page alone | approval-gated containment, measured | SOAR, on call |
| D host and recorded cloud logs | auditd on Ubuntu, 20 Atomic tests (filtered, then drawn) in a throwaway VM, CAM-LDS, Stratus logs, two written hunts; C15; S13 | TD.01 to TD.05; every miss has one cause; freeze before opening | Linux telemetry, threat hunting (two hunts), recorded CloudTrail | live cloud, EDR |
| E AWS | guardrails, path finder, three live scenarios; C16 to C18; S14 to S16 | AWS-STAGE sections 9 and 10: zero resources, bill recorded | IAM, SCP, RCP, CloudTrail, OpenTofu in a lab account | production AWS, other clouds |
| F vulnerability study | CVSS, EPSS, KEV, BOD 26-04 at equal effort, as of each month; P3 | TF.01 to TF.04; at least 10 landmarks; two pages | leakage-proof comparison with intervals | "EPSS is better" |
| G one add-on | **SOC** one named SIEM (OpenSearch by default: terms in DATA-AND-TOOLS section 3) plus captures inside the lab network; **defense** Ubuntu STIG with OpenSCAP and Ansible in a VM; **bank or identity** access review with planted excess grants | written when chosen | that product, that profile, that review | the other two |

## 8. What to cut first

1. Module G, then F, then E, then D, C, B, A.
2. The optional crash test (EP10), the ablation, the evasion search.
3. The scanner comparison (keep the blocking jobs).
4. Policy P2, then risks RK04 and RK05.
5. Controls C06, C07, C08 with their rows; S06.
6. `match.py` and `cond.py` (RSigma instead).

Never cut: M0; the authorization and its exhaustive check; the state oracles; twins and VOID; the oracle before the engine; the freeze before outside attacks; held-out rows kept apart from own; LOG.md.

## 9. Risks

| Risk | Sign | Guard |
|---|---|---|
| Scope grows | a new tool appears in a commit | nothing is added without removing something; stop lines |
| The project grades its own exam | everything is found | held-out rows, outside attacks, two lines in every total; later the drill |
| Code and tests share one misreading | tests pass at once and no mutant survives | tests by another session, second implementations, outside engines |
| A session reads sealed files | outside files appear in the working folder early | files stay outside the repository until the release or the tag; session records |
| It reads like paperwork | a matrix or register written by hand | generated or cut |
| Words that were not earned | SIEM, SOC, pentest, compliant | EVALUATION section 12; T7.06 |
| The lab leaks | a listener on the Mac, a tunnel, a route out | offline by default, guard, lint, interlock, the checks of SPEC 4.6, lab-up refusals, watchdog |
| Something runs that nobody asked for | a command without a question | deny rules; weak builds, questions, codes and signatures are the owner's |
| Held-out code does something else | a patch or command outside the fixed forms | read line by line after the freeze, otherwise "not usable" (CONTROLS section 4) |
| Other projects on the Mac | a volume or a port is gone | project names and labels, no `prune`, ports 5432 and 5433 never touched |
| Docker Desktop differs from the Linux documents | `isolated` is ignored | SPEC 4.6 decides; go / no-go |
| A quick table is read as the full one | an interval or a percent in it | SPEC 11.7, T6.20 |
| Wrong AWS account (module E) | another profile | preflight; never-list |
| Public code of weak patches draws reports | issues titled "SQL injection" | SECURITY.md, banner, patches only |
| Standards move (MITRE ATT&CK® in April and October, ATLAS monthly, RSigma weekly) | verify-sources fails | pin, date, and say which version |
| Leaks in a public repository | account ids, host names, home addresses | environment report leaves them out; secret scan; CI refuses 12-digit account ids and key-id patterns |

## 10. Definition of done for V1

A stranger can read one table and see, for 27 ways of switching a control off, whether the attack worked, whether an alert fired and when, whether the evidence noticed, and how long it took to stop it; own and held out apart, misses included. They can clone the repository, run three commands without Docker and see the guard, the authorization, the engine and the status function pass their tests; run two more with Docker and reproduce one row. They can read [../RULES-OF-ENGAGEMENT.md](../RULES-OF-ENGAGEMENT.md) and know what was never done.

## 11. Not done

What was cut or left open, with the date and the reason. Every entry stays.

| Date | What | Why |
|---|---|---|
| 2026-12-01 | the blind drill and its incident report are no longer part of V1 (M8) | they need the owner in person |
| 2026-12-01 | the check from a second machine (SPEC 4.6, check 3) is optional | offline is the default; without it the lab runs on no network |
| 2026-12-01 | a check of five controls by a second person is replaced by T7.07 in a separate session; a person may do it later | no person is assigned |
| 2026-12-01 | benign lab days on a second machine | the Mac is enough |
| 2026-12-01 | modules A to G | after V1 |
| 2026-12-01 | the lab: not started; T0.12, T0.16, T3.19, T3.20, T3.23, T6.17 to T6.19, every row, lab days, all lab evidence | only the owner starts it, with a signed scope |
| 2026-12-01 | `make evasion` and `make ablate` (DETECTION 10, 11), T4.25 | section 8, item 2; the targets were removed from the Makefile instead of failing |
| 2026-12-01 | CodeQL, stock Semgrep packs, Schemathesis on W01 to W15, osv-scanner, Grype: `[X]` in the scanner comparison | they belong to CI, which has not run |
| 2026-12-01 | the row above, later that evening: osv-scanner and Grype ran in `scan` run 46784261166; stock packs, Schemathesis and CodeQL on W01 to W15 are still `[X]` | the stock packs run in the job `scanner-compare` of `nightly`, which has not run yet; no job runs Schemathesis on the patched trees; CodeQL needs code scanning switched on, a repository setting that only the owner changes |
| 2026-12-01 | T7.07, five checks performed again from the written procedure | needs a session that has not seen the check code |
| 2026-12-01 | adversarial review | next; first `harness/`, `tools/heldout.py`, `evalkit/table.py`, `lab/lab_up.sh`, `lab/weak.sh` (AGENT-WORKFLOW 5.4) |
| 2026-12-01 | the row above, later that evening: a first review of the code and a review of the claims ran (LOG.md; AGENT-WORKFLOW 5.5); 7 items of the first and 3 of the second are open | they need the owner, a lab script or a decision |
| 2026-12-01 | the tags `tests-freeze-1`, `budget-1`, `rules-freeze-1`, `tests-freeze-2` and the held-out sessions | after the review; the commands exist (`tools.heldout`, `evalkit.freeze`) |
| 2026-12-01 | networks and log export of the lab day (DETECTION 9): people who change address, a browser that updates itself | the generator has one address; the day then shows fewer false alerts of R08 than the text promises, and must say so |
| 2026-12-01 | size guides of SPEC 1.3: the single modules have 1,315 lines against 900 (`make loc`) | correctness first; the guides stay as a wish, and the pure modules can still be read in one sitting each |
| 2026-12-01 | the shared request count across containers (a file lock on a bind mount of Docker Desktop), isolated gateway mode, the routes a container sees | can only be seen in the lab |
| 2026-12-01 | shellcheck on `lab/*.sh` | not installed here; `bash -n` is clean |
| 2026-12-02 | the Helm chart and the kind smoke run: the lab (collector, engine, harness, respond, witness) and every weak build are not in the chart; no ingress, no TLS, one node; job `kind` of `ci` has not run on GitHub yet, so its time is `[X]` | Kubernetes is for the fixed build only (CLAUDE.md 3, RULES-OF-ENGAGEMENT) |
