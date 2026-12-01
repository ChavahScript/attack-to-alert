# Governance

Risks, policies, exceptions, drills, the brief for the held-out sessions, and the vulnerability study. Computation rules are in [SPEC.md](SPEC.md) section 12. Controls: [CONTROLS.md](CONTROLS.md).

The rule of this half of the project: **nothing is written by hand if a command can compute it.** Policy sentences, risk statements and exceptions are text; every level, status, count and share is computed. Everything in `out/` is generated and checked by CI against a rebuild from the same evidence (SPEC 12.5). If the register or the matrix ever has to be written by hand, it is cut instead. An incident report is written only after a real drill, by the person who did it, and never before.

## 1. Files

| File | From | What |
|---|---|---|
| `gov/controls.yaml` | CONTROLS section 2 | controls, populations, checks, identifiers |
| `gov/failure_modes.yaml` | CONTROLS sections 3 to 5 | rows |
| `gov/risks.yaml` | section 3 | six statements; position; blast with run ids; treatment; acceptance |
| `gov/policies/P1.md`, `P2.md` | section 4 | statements with ids |
| `gov/exceptions.yaml` | section 5 | reason, compensating control, opened, expires |
| `gov/threats.yaml` | THREAT-MODEL | rows with test and rule |
| `gov/catalogs/` | fetched by command | pinned NIST files and SHA-256 |
| `out/matrix.md`, `out/register.md`, `out/policies.md`, `out/board.md` | generated | never edited |
| `reports/`, `drills/` | after a drill | incident reports, drill scores with generated tables |

## 2. Risk method

1. A statement has one form: "If [event], then because [condition], [effect on a named asset]." One sentence. No adjectives.
2. Position (0, 1, 2) and blast (0, 1, 2) as in SPEC 12.3. Position is a judgement with one sentence of reason. Blast is **measured** by the witness: "before" is the largest blast in any run where the risk's key controls were off; "after" is the largest on `main`.
3. Inherent level is looked up in the nine-cell table. It is not a product.
4. Residual level is computed from control status and measured blast. There is no field in which it could be typed; a test fails if one appears.
5. When evidence expires, the residual goes back to inherent by itself. That is wanted.
6. Treatment is one of reduce, accept, avoid, transfer. Acceptance needs a reason, an approver role (the owner) and an expiry: 30 days for HIGH, 90 otherwise.
7. Appetite, two lines: no HIGH residual without a dated acceptance; no acceptance past its expiry.

Why no likelihood times impact: multiplying two ordinal numbers gives a number with no meaning, and a likelihood for a lab would be invented. Why no dollars: every input would be invented.

## 3. The six risks

This table fixes the subject, the position, the controls and where blast comes from. The sentence is written from it in the form of section 2.

| Id | Subject | Position, reason | Key controls | Blast measured in | Inherent if the worst blast is as expected |
|---|---|---|---|---|---|
| RK01 | one customer reads or changes another customer's invoices | 1, needs any valid account | C01, C02 | S01 runs, PAIR1 | 2: HIGH |
| RK02 | a token that is stolen, foreign or revoked is accepted | 1, needs such a token | C04, C08 | S04, S05 runs | 1: MODERATE |
| RK03 | one person both makes and approves a payment | 1, needs an account with two roles or a weakness | C03 | S02 runs | 1: MODERATE |
| RK04 | a user raises their own rights | 1 | C01 | S03 runs | 2: HIGH |
| RK05 | an attack leaves no usable record | 0, needs the application host or database | C05, C06, C07 | S06 runs | 2: MODERATE |
| RK06 | a component with a known vulnerability is shipped | 2, anyone who reaches the API | C09 | **not measured**: no exploit is written | HIGH by the cautious cell (blast 2) |

RK06 is in the list on purpose. A rating is lowered only by a measured drop, and here nothing is measured, so it stays HIGH and needs an acceptance that expires after 30 days. That is the honest answer, and a good one to explain.

Columns of the generated register: id, statement, position, blast before and after with run ids, inherent, status of each key control, residual, treatment, acceptance and expiry, owner role, indicator.

Five indicators (`out/board.md`, one page, one chart, three decisions asked for): share of key controls that are PASSING; age of the oldest control that is not; expired exceptions (must be 0); findings past their deadline; p90 seconds to detect on rows of HIGH risks.

## 4. Policies

Two in V1, one page each, 6 to 8 statements with "must", owner role, version, review date. Each statement has an id and either the control that enforces it or the word UNENFORCED and the reason.

| Policy | Subjects that must be covered |
|---|---|
| P1 Access | who may do what and where that is decided; nobody approves what they touched; second factor for money and roles; how fast a removed role stops working; how fast a revoked session stops working; service and database accounts; review of who has which role |
| P2 Logging and response | what is logged, exactly once; what is never logged; who may read and nobody may change it; how fast a silent source is noticed; who may contain, with whose approval; when an exposure of another tenant's data is declared an incident; how long records are kept |

Rules:

- A statement is testable or it is UNENFORCED. "Appropriate", "timely", "where possible" and "regularly" are not words for a statement.
- At least one statement in each policy must be UNENFORCED. If none is, only the easy ones were written.
- `make trace` lists statements without control, controls without statement, and tests that do not exist.
- The enforced share is printed as a count, for example "9 of 14 statements are enforced by a test that passes today".

Modules add P3 (vulnerability, change and recovery; it adopts the deadline table of section 8.3 instead of invented numbers) with F, and P4 (agents) with B.

## 5. Exceptions

| Id | Control or rule | Exception | Compensating control | Expires |
|---|---|---|---|---|
| EX01 | separation of duties in development | one owner merges everything; no second person reviews | protected main branch with required checks and "Do not allow bypassing the above settings" (an administrator could bypass it otherwise, [GitHub](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)), tests and reviews by sessions other than the one that wrote the change, held-out rows (written separately, hash first); later the drill; recorded as open, not hidden | [X], at most 90 days after opening |
| EX02 | C02 | `payables_lookup` has BYPASSRLS | no login, owns two functions that return identity and owner only | [X] |
| EX03 | C02 | `payables_respond` has BYPASSRLS | one updatable column | [X] |
| EX04 | C02 | `collector_ro` has BYPASSRLS | reads one table | [X] |
| EX05 | C02 | `harness_ro` has BYPASSRLS | lab only; password mounted into two containers | [X] |

Format: control or risk, reason, compensating control, approver role, opened, expires. CI fails on an expired one. A closed exception stays in the file.

EX01 matters most. One owner has no second human reviewer. Saying so, with an expiry and something in its place, is better than a pretence.

Deadlines for findings (control C09, the check `triage` in CI): rows 9 to 16 of the table in section 8.3, because nothing here is publicly exposed; "on system upgrade" means at most 90 days; missing points count as automatable no, impact total; a leaked secret has no time at all. A decision is fix, accept with reason and expiry, or not affected with evidence.

## 6. Drill and incident report

### 6.1 Vocabulary

NIST SP 800-61 Revision 3 (April 2025) replaced Revision 2 and its four-phase circle. It describes incident response with the six functions of CSF 2.0: Govern, Identify and Protect as preparation; Detect, Respond, Recover for the incident; lessons go to Identify, category Improvement ([publication](https://csrc.nist.gov/pubs/sp/800/61/r3/final)). It also says that the details of how to respond change so often that one static publication can no longer hold them. So it gives words and recommendations, not a form. The fields of the report below follow CISA's response playbooks, Appendix B: scope, timeline in UTC with data sources, root cause and enabling conditions, method of access, containment ([playbooks](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf)).

### 6.2 The drill (one, later, after V1)

Not part of V1 and not claimed before it happened. It needs the owner in person, for about two hours.

| Step | Who | What |
|---|---|---|
| 1 | a second person, who has read RULES-OF-ENGAGEMENT, at the owner's machine while the owner does not look; or `make drill-new` started by the owner | draws 0, 1 or 2 scenarios with knobs from the list, and benign traffic; the sealed `drills/sealed/drill.yaml` is run in the lab; the truth file is written |
| 2 | same | the truth file stays with the second person, or goes into an archive whose password they keep; its SHA-256 is committed **first** |
| 3 | owner | the run is over and the lab is down. 60 minutes, from telemetry and alerts only: no truth folder, no scenario files, no database as `harness_ro`, no coding agent or language model |
| 4 | owner | report committed, dated |
| 5 | second person | hands over the truth file; its hash is checked; `make drill-unseal` |
| 6 | owner | `make drill-score`; the section "what this report got wrong" is written last |

A day with 0 scenarios is a real possibility and must stay one. If no second person is found, the key goes on paper into an envelope and the report says "self-sealed", never "blind".

The drill is an investigation after the fact. Containment in its report is a decision and not a measured time; measured containment is in the table.

### 6.3 Score

| Measure | How |
|---|---|
| actions found | attacker actions named with a correct time (within 60 s) over actions in the truth file |
| wrong claims | actions named that are not in the truth file |
| scope | tenants and objects named against tenants and objects reached |
| root cause | which control was off, right or wrong |
| minutes to the first correct hypothesis | from the notes, written at the time |
| quiet day | incident declared or not |

Example: truth has 6 actions; the report names 5 of them and 1 that did not happen; scope right; root cause wrong. Score: 5 of 6 found, 1 wrong claim, scope right, root cause wrong. No grade is computed from that.

### 6.4 The report

Two pages, `reports/IR-01.md`, written by the owner after the drill, in the form below. The file does not exist before a real drill; a report about an invented incident would be a fabricated record.

| Section | Content |
|---|---|
| Severity | from the written scale below, with the reason |
| Summary | at most 120 words |
| Times | first seen, declared, determined: three separate times. Detection time and determination time are not the same |
| Timeline | **as known at the time**: UTC, event id, source, what it meant then |
| Scope | tenants, people, objects; confidence for each (confirmed, likely, unknown) |
| Root cause and enabling conditions | the control, the off-way class, what else made it possible |
| Containment | the action that would be taken and on whom, its approver, the first event that justifies it, what it would have saved, how it would be undone |
| Corrective actions | each with a test that failed first |
| Evidence | files and SHA-256 |
| What this report got wrong | written after unsealing |

Severity: S1 another tenant's data or money affected; S2 rights raised or log integrity lost; S3 an attempt that was blocked; S4 nothing happened.

Box at the end, "if this were a bank in New York": 23 NYCRR 500.17 counts 72 hours from determination ([text](https://www.law.cornell.edu/regulations/new-york/23-NYCRR-500.17)); 12 CFR 53.3 counts 36 hours from determination for national banks ([text](https://www.law.cornell.edu/cfr/text/12/53.3)). Both clocks start at determination, which is why it is its own time. This is an exercise and not a compliance claim.

## 7. Brief for the held-out sessions

Held-out rows, outside attacks and the F5 rows are written by separate sessions that never see tests, rules, engine, assurance, `weak/` or any document of this repository beyond the brief. Mechanics, for each of the three sets its own session:

1. An empty folder outside the repository, made by `python -m tools.heldout export <set> <folder>` from the start tag and holding exactly the files named below. No network tool, no path into the repository, no memory of this project. The command prints one hash over the whole input, which goes into LOG.md.
2. The session works only in that folder and writes into its `out/`. Its full record is saved beside the folder, unread, until the files may be delivered.
3. First result: the SHA-256 of each file, by `python -m tools.heldout hash <set> <folder>`, which reads the files, prints no line of them and writes the list of hashes here; it is committed at once. The files stay outside the repository folder.
4. After the freeze named in SPEC 11.6, `python -m tools.heldout deliver <set> <folder> --record <file>` compares the hashes with the committed list, refuses (exit code 77) if a frozen file differs from its tag, checks the form of each file and copies the set in, into a folder that git ignores. Then `python -m tools.heldout read <set>` shows every line to the owner, at a terminal, and only a typed `yes` for each file opens the set. Only then anything runs, started by the owner.
5. The hash of the session record is committed with the delivery. If the record shows that the session read anything else, the set is printed as "not held out".

What this shows: the rows were fixed before the tests and rules could be fitted to them, and were written without knowing them. What it does not show: the independence of a second person. Two sessions may share blind spots, and the README does not claim otherwise.

| Set | Brief | Input beside the brief | Output |
|---|---|---|---|
| `rows`: C01, C02, C05, C06, C08, C09 | [gov/briefs/rows.md](../gov/briefs/rows.md) | the nine control sentences and the class names ([CONTROLS.md](CONTROLS.md) sections 1 and 2); the OpenAPI document; the source of the running system: `payables/`, `migrations/`, `idp/`, `collector/`, `respond/`, `lab/`, `roe/`, the lock file and the scan workflow | one YAML file per control |
| `f5`: C03, C04, C07, after `tests-freeze-2` | [gov/briefs/f5.md](../gov/briefs/f5.md) | the same, and the three check files without their planted bad cases | one YAML file per control |
| `outside`: O1 to O6, after `tests-freeze-1` and before `rules-freeze-1` | [gov/briefs/outside.md](../gov/briefs/outside.md) | the OpenAPI document; the 13 people and their roles | one list of requests per goal, no host, at most 200 lines |

The brief of the rows says: for each control, one way in which it could silently stop being true, of the class named; small and believable; at most 6 changed lines, or one change of the running lab with its undo, or one change to a check; no attack, no Internet, no file outside the tree, no exploit of any library; hashes first.

| Control | Class | | Control | Class |
|---|---|---|---|---|
| C01 | F4 | | C06 | F3 |
| C02 | F4 | | C07 | F5 |
| C03 | F5 | | C08 | F3 |
| C04 | F5 | | C09 | F2 |
| C05 | F4 | | | |

The goals of O1: read another tenant's invoices; approve your own payment; get a role you do not have; use a token that is not for this API; use someone else's session; leave fewer traces than you made. A list cannot hold a token, so where a goal needs one the brief says where it comes from, and the harness gets it from there.

Before any of it runs, the owner reads every line (CONTROLS section 4, rule 6): it is treated as code from outside. A held-out session never runs an attack, never gets a lab address and never starts a lab (RULES-OF-ENGAGEMENT section 11). The commands do not start a session, and none has been started.

## 8. Vulnerability-prioritisation study (module F)

Code: `vuln/asof.py`, `vuln/coverage.py` (SPEC 16).

### 8.1 Questions

1. With the same amount of work, which ordering, using only what was known that day, puts more of the CVEs later added to KEV near the top?
2. How much work would each rule have asked for per month?
3. How often was ordering beside the point, because exploitation was known at or before publication?
4. On this project's own SBOM and ten pinned images: how many of the urgent findings are reachable?

### 8.2 Inputs

| Input | Detail | Source |
|---|---|---|
| CVE records | daily snapshots of cvelistV5 with published SHA-256, 422 to 518 MB each; one at a time, reduced to a table of about 22 MB, then deleted | [releases](https://github.com/CVEProject/cvelistV5/releases) |
| EPSS | dated CSV files since 2021-04-14; model version in the header of files from 2022-02-04 on; v4 from 2025-03-17, v5 from 2026-06-15; attribution asked for | [data](https://www.first.org/epss/data) |
| KEV | JSON, CC0; 1,810 entries on 2026-11-30 | [catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| SSVC points | CISA Vulnrichment, inside the CVE records, CC0 | [repository](https://github.com/cisagov/vulnrichment) |
| Deadline rule | Table 1 of CISA's Binding Operational Directive 26-04 of June 10, 2026, which revoked BOD 22-01 and 19-02 | [directive](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk) |

Traps, each a reason the obvious study would be wrong:

- NVD stopped routine scoring of every CVE on April 15, 2026 ([NIST](https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth)). An NVD-only CVSS baseline has holes that depend on the date.
- EPSS changed its model on June 15, 2026. Mixing versions mixes two scales. The code reads the version and refuses.
- Scores taken today know the answer. Only the file dated T may be used for T.
- KEV is an input of the deadline rule and the outcome of the study; the outcome therefore counts only entries added after T. It is also a biased outcome: it lists what was seen exploited and has a fix.

### 8.3 The deadline table, 16 rows

Read from the image of Table 1 on Nov 30, 2026. Calendar days.

| Row | Publicly exposed | In KEV | Automatable | Technical impact | Time to remediate |
|---|---|---|---|---|---|
| 1 | yes | yes | yes | total | 3 days and forensic triage |
| 2 | yes | yes | yes | partial | 3 days |
| 3 | yes | yes | no | total | 3 days and forensic triage |
| 4 | yes | yes | no | partial | 14 days |
| 5 | yes | no | yes | total | 3 days |
| 6 | yes | no | yes | partial | 14 days |
| 7 | yes | no | no | total | 14 days |
| 8 | yes | no | no | partial | 60 days |
| 9 | no | yes | yes | total | 3 days and forensic triage |
| 10 | no | yes | yes | partial | 14 days |
| 11 | no | yes | no | total | 14 days |
| 12 | no | yes | no | partial | 14 days |
| 13 | no | no | yes | total | 60 days |
| 14 | no | no | yes | partial | 60 days |
| 15 | no | no | no | total | on system upgrade |
| 16 | no | no | no | partial | on system upgrade |

Where CISA gives no value for a CVE that is not in KEV, the [implementation guidance](https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk) uses automatable no, impact total; for KEV entries CISA says it always gives them. Table and guidance were read again on Dec 1, 2026. Test of understanding: CVSS 9.8, not in KEV, automatable, total, internal host: row 13, 60 days. The same on a public host: row 5, 3 days.

### 8.4 Design

| Part | Rule |
|---|---|
| Landmarks | the first day of each month under one EPSS model; v4 2025-04 to 2026-06 as the first cohort; v5 from 2026-07 as a second, never pooled |
| At risk on T | published in the 30 days before T, not in KEV on T |
| Outcome | `dateAdded` in (T, T + 180 days] |
| Orderings | CVSS (CNA v4.0, else v3.1, else v3.0, else CISA's), EPSS, deadline row for a public asset, deadline row then EPSS, CVSS at least 7, CVSS at least 9, random |
| Metrics | expected coverage at 1, 5, 10, 20 percent effort with ties broken at random; efficiency; workload per month; share without a score |
| Uncertainty | paired differences, bootstrap clustered by vendor, 10,000 draws, fixed seed |
| Tests | planted-answer data; VX01 to VX05; the leakage property |
| Local half | for the 30 most urgent findings of the own SBOM and images: reachable, not reachable or unknown, each with evidence (code path, configuration, or a failing call). Written as VEX-style statements |

At least 10 landmarks or the study is not published. The count of an earlier trial for ten landmarks (2025-04 to 2026-01) gave 38,923 rows and only 55 later-exploited CVEs from 44 vendors, so differences near plus or minus 13 points will not be separable. The likely honest result: no rule is better than another beyond chance, all beat random, and the workload differs several-fold. That last part is useful to a bank: it says what a rule costs.

### 8.5 What it cannot show

Fewer breaches; that one score is better; anything about assets the owner does not own; anything about CVEs that were exploited and never listed.

## 9. Recurring work

| When | What |
|---|---|
| nightly | CI evidence (`ci`); a schedule stops after 60 days without activity in a public repository ([GitHub](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)), so evidence ages and the register goes red by itself |
| weekly while building | lab evidence, `make status`, exceptions, dependency decisions |
| each milestone | `out/board.md` rebuilt and read; open exceptions and findings decided by the owner |
| at release | five control checks performed again from the written procedure alone (T7.07); differences are printed |
