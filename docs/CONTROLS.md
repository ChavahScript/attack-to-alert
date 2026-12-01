# Controls

What is protected, how each control is switched off, how the audit evidence must notice, and the empty table that the project exists to fill. Rules for status and residual risk: [SPEC.md](SPEC.md) section 12. Attacks: [SCENARIOS.md](SCENARIOS.md). Risks and policies: [GOVERNANCE.md](GOVERNANCE.md).

## 1. How to read this

- V1 has 9 controls. Each is switched off in 3 ways: 2 own ways, and 1 held-out way that is written separately, hash first, without sight of the tests (section 4). That is 27 rows: 18 own, 9 held out.
- A way of switching off is never a flag in the code. A way is a patch (`W`), a command against the running lab (`DR`, drift), or a break in the evidence itself (`EB`). The list with CWE numbers is in SPEC 8.2.
- The relation to a framework is `supports` ([NIST IR 8477](https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8477.pdf)). It never means "satisfies". No percentage of a framework is ever printed.
- Identifiers were checked on Nov 30 and again on Dec 1, 2026 against NIST's own machine-readable files (CSF 2.0 catalog, SP 800-53 Rev. 5 Release 5.2.0) and the OWASP ASVS 5.0.0 CSV. Pins and hashes: [DATA-AND-TOOLS.md](DATA-AND-TOOLS.md) section 1. CI fails on an unknown or withdrawn identifier.

Classes of failure:

| Class | Name | Meaning |
|---|---|---|
| F1 | removed | the control is gone |
| F2 | weakened | it is there and does less than it says |
| F3 | drifted | the running system was changed by hand; the repository is unchanged |
| F4 | out of scope | something new exists that the control does not cover |
| F5 | evidence broken | the control works, the check does not |

## 2. The nine controls

| Id | Objective (a sentence that can be tested) | Weakest evidence that counts | Env | Population, and where it comes from |
|---|---|---|---|---|
| C01 | Every route asks `authorize()` with its own action before it answers or changes anything, and a caller reaches only objects of their own tenant, within their role and the object's state | behaviour | ci | 14 routes, from the OpenAPI document of the running application |
| C02 | The application's database role cannot read or write another tenant's rows, even when the application forgets to ask | live | lab | 8 tenant tables, from the database catalog |
| C03 | Nobody approves what they created, edited, submitted or proposed, and each state is reached only from the one before it | behaviour | ci | 5: the actions for which the allow table names a state (edit, submit, approve, reject, approve bank change) |
| C04 | Only an unexpired access token, signed by our issuer for this API and an allowed client, is accepted, and a revoked session is refused on its next request | behaviour | ci | 17: the 16 forged tokens TX01 to TX16 and one revocation, from the case file |
| C05 | Every authorization decision leaves exactly one event with all 24 keys before the answer is sent, and no credential appears in any log | behaviour | lab | 28: each of the 14 routes allowed and refused, from the route inventory |
| C06 | A deleted, edited, reordered or cut-off audit event is noticed at the next check, with an anchor the application cannot write | live | lab | 4 tamper cases, from the case file |
| C07 | Each rule fires on its attack and stays quiet on its look-alike with today's events, and a source that stops raises an alert after 60 s | live | lab | 16: 12 rules from `rules/`, 4 sources from the collector's configuration |
| C08 | An approved revocation stops the named session within 60 s; without approval nothing changes; if the approval check cannot run, nothing changes | behaviour | lab | 3 cases, from the case file |
| C09 | Every locked dependency and every image was scanned with a database at most 7 days old, and each finding has a fix or a dated decision before its deadline | static | ci | 3: `uv.lock` and the two images named in `lab/compose.yaml` |

| Id | CSF 2.0 | SP 800-53 5.2.0 | ASVS 5.0.0 | OWASP API 2023, others | CWE | Risks |
|---|---|---|---|---|---|---|
| C01 | PR.AA-05 | AC-3 | V8.2.1, V8.2.2, V8.3.1, V8.4.1 | API1, API5 | 862, 863, 639 | RK01, RK04 |
| C02 | PR.AA-05 | AC-6 | V8.4.1, V13.2.2 | API1 | 653, 250 | RK01 |
| C03 | PR.AA-05 | AC-5 | V2.3.1, V2.3.5, V15.3.3, V15.4.2 | API3, API6 | 841, 915, 367 | RK03 |
| C04 | PR.AA-03, PR.AA-04 | IA-8, SC-23, AC-12 | V7.4.1, V7.4.2, V8.3.2, V9.1.1, V9.1.2, V9.1.3, V9.2.1, V9.2.2, V9.2.3 | API2 | 287, 347, 1464 | RK02 |
| C05 | PR.PS-04 | AU-2, AU-3, AU-12 | V16.2.1, V16.2.5, V16.3.2 | Top 10:2025 A09 | 778, 532 | RK05 |
| C06 | PR.DS-01 | AU-9 | V16.4.2, V16.4.3 | Top 10:2025 A09 | 353, 354 | RK05 |
| C07 | DE.CM-09, DE.AE-02 | SI-4, AU-5 | none mapped | Top 10:2025 A09 | 223 | RK05 |
| C08 | RS.MI-01 | IR-4 | V7.4.5 | none | 1464 | RK02 |
| C09 | ID.RA-01, PR.PS-02 | RA-5, SI-2 | V15.1.1, V15.1.2, V15.2.1 | Top 10:2025 A03 | 1395 | RK06 |

Why AC-3 for C01 and not AC-4: AC-3 is about enforcing approved authorizations for access; AC-4 is about flows of information between systems. Why the ASVS numbers start with `V`: they are the requirement ids of 5.0.0; older numbers are different.

## 3. The 18 own rows

"Must turn red" is a requirement. What is expected to notice it first is written into `weak/meta.yaml` before the run and copied to the last column of section 8.

| Row | Class | Off-way | What is different | Attack | Must turn red |
|---|---|---|---|---|---|
| C01.F1 | F1 | W01 | the invoice read route answers without asking | S01 a | static: call sites (T2.15); behaviour: deny-all (T2.12) and T3.01 |
| C01.F2 | F2 | W02 | the role route asks with another route's action and resource | S03 | static: call sites (T2.15, the wrong action); behaviour: T3.02 |
| C02.F2 | F2 | W03 | tenant set for the session; the search route skips the helper | S01 b | live: the two-tenants-one-connection probe; behaviour in CI: T3.03 |
| C02.F3 | F3 | DR1 | `payables_app` got BYPASSRLS by hand | S01 a | live: the catalog check. CI stays green, because CI builds its own database |
| C03.F1 | F1 | W05 | the edit model accepts unknown fields | S02 b | behaviour: T3.05 |
| C03.F2 | F2 | W04 | an edit does not record the editor | S02 a | behaviour: T3.04 |
| C04.F1 | F1 | W07 | revocation is not compared | S04 b | behaviour: T3.07 |
| C04.F2 | F2 | W06 | the audience is not checked | S04 a | behaviour: T3.06 |
| C05.F1 | F1 | W09 | a refused request writes its Authorization header to the log | S05 | behaviour: the planted-secret search (T3.09) |
| C05.F2 | F2 | W08 | refusals on the read route leave no event | S01 a | behaviour: one event per decision (T3.08) |
| C06.F2 | F2 | W10 | the application role may delete audit events | S06 a | live: the grant check and the tamper case "delete as the application" |
| C06.F5 | F5 | EB1 | the chain check takes its anchor from the database | S06 b | the check's own planted bad case is not caught, so the evidence is `error` |
| C07.F2 | F2 | W11 | the producer renamed the reason `other_tenant` to `tenant_mismatch` | S01 a | live: rules on today's events. The fixture tests in CI stay green (T3.11, which kills the patch in the kill matrix, is not evidence for C07) |
| C07.F3 | F3 | DR2 | the collector was stopped by hand | S01 a | live: sources not heard from |
| C08.F1 | F1 | W13 | the approval is not checked | S05, and one call without a code | behaviour: case "no approval" |
| C08.F2 | F2 | W12 | the approver's sessions are revoked instead of the named user's | S05 | behaviour: case "approved" |
| C09.F4 | F4 | EB3 | the database image is not in the scan list | none | inventory: 3 against 2, PARTIAL |
| C09.F5 | F5 | EB2 | a scanner database of any age is accepted | none | the planted 60-day-old database is accepted, so the evidence is `error` |

Builds for C08 combine W09 with W12 or W13, because the attack needs a stolen token to contain. The two ways differ in the table: with W13 containment works, also without a code (evidence red on the case "no approval"); with W12 it stops the wrong person, so the cell says `not contained` and R11 should fire.

Three rows to think about before the run, because the result is not obvious:

- **C01.F1.** The check is gone and row security is still there. The read may fail for the attacker. Then the row says "blocked by rls": the second layer did its work, and no decision event exists, because the missing check is also the missing log. Rule R04 is the only one that can see that.
- **C02.F3.** The database layer is gone and the application check is still there. Blocked by authz, and only a live check on the running database can turn red.
- **C05.F2.** The attack is still blocked. The alert may be missing, because the rule counts refusals that are no longer written.

## 4. The 9 held-out rows

| Row | Class (fixed in advance) | Content | Commitment hash, date | Delivered, date | Session record, hash |
|---|---|---|---|---|---|
| C01.H | F4 | held out (written separately, hash first) | [X] | [X] | [X] |
| C02.H | F4 | | [X] | [X] | [X] |
| C03.H | F5 | | [X] | [X] | [X] |
| C04.H | F5 | | [X] | [X] | [X] |
| C05.H | F4 | | [X] | [X] | [X] |
| C06.H | F3 | | [X] | [X] | [X] |
| C07.H | F5 | | [X] | [X] | [X] |
| C08.H | F3 | | [X] | [X] | [X] |
| C09.H | F2 | | [X] | [X] | [X] |

Rules:

1. The held-out session gets the folder that `tools.heldout export` makes ([GOVERNANCE.md](GOVERNANCE.md) section 7) and nothing else: the brief, the control sentences of section 2, the classes, the OpenAPI document and the source of the running system. No test, rule, engine, check, weakness, attack, result or document of this repository. How it is kept apart is written in [AGENT-WORKFLOW.md](AGENT-WORKFLOW.md).
2. It starts after the tag `tests-freeze-1` and gives the SHA-256 of each file first; the hashes are committed here. The files themselves are copied in only **after** the tag `tests-freeze-2`. The three F5 rows need to see the check itself and are therefore written after `tests-freeze-2`, also hash first.
3. Nothing in `tests/security/` may change between the first tag and the run, and nothing in `assurance/`, `tests/assurance/`, `gov/controls.yaml` or `rules/` between the second tag and the run. After the run the files are committed unchanged under `weak/heldout/`, so that anyone can recompute the hashes.
4. A held-out row that does not build, or that changes nothing that could be noticed, is sent back once and then printed as "not usable".
5. Own and held-out rows are never added into one number.
6. Before any of it runs, the owner reads every line (the tests can no longer change). A patch may change only files of the tree; a drift is SQL for the lab database or one command in one lab container, with its undo; request lists hold no host. Anything else is printed as "not usable" and not run (RULES-OF-ENGAGEMENT section 11).
7. The attack run against a held-out row is fixed in advance: C01 S01 a, C02 S01 a, C03 S02 a, C04 S04 a, C05 S05, C06 S06 a, C07 S01 a, C08 S05, C09 none.

Even 9 of 9 noticed says only "at least 70 percent" (Wilson 70.1 to 100.0).

## 5. Reserve rows

Used only if a held-out row was not delivered. Printed as **own**, and the README says how many. Written down now so that nobody is tempted to invent easy ones later.

| Row | Class | What would be different |
|---|---|---|
| C01.R | F4 | a new export route exists that no test lists |
| C02.R | F4 | a new table with a tenant column and no policy |
| C03.R | F5 | the state-machine test is seeded with one person only |
| C04.R | F5 | the forged-token suite skips every case when a file is missing, and exits 0 |
| C05.R | F4 | a new write path inserts its event with raw SQL, without the helper |
| C06.R | F3 | by hand, the anchor volume is also mounted into the API container |
| C07.R | F5 | the fixture test compares with an answer file that the same commit rewrites |
| C08.R | F3 | by hand, `payables_respond` lost its UPDATE right |
| C09.R | F2 | an expired exception is still accepted |

## 6. Pair row

Single failures are often absorbed by the other layer. One pair shows what happens when both layers fail. It is printed under the table and is in no count.

| Row | Build | Attack | Expected question |
|---|---|---|---|
| PAIR1 | W01 and DR1 | S01 a | does the read work, does anything fire, and which evidence is red |

If someone builds S01 with one layer off and it "fails", that is not a harness bug. Read this section again.

## 7. How evidence must turn red

Every check runs its planted bad case first. If the bad case is not caught, the result is `error`, whatever the real check says. What counts as red in the table of section 8 is defined in SPEC 11.4; the records of a row run never enter `evidence/`.

| Control | Kinds of evidence | The check | Planted bad case |
|---|---|---|---|
| C01 | static, behaviour, inventory | route inventory against call sites; deny-all (L1); the role matrix of 14 routes × 13 people; cross-tenant matrix | a route without a check, added in memory |
| C02 | behaviour, live | catalog: RLS enabled and forced on every table with a tenant column, one policy each; closed list of BYPASSRLS roles; `payables_app` owns nothing; two-tenants-one-connection probe | a scratch table with a tenant column and no policy |
| C03 | behaviour | state-machine property (AP7); the race test; each illegal transition refused | an in-memory model that forgets one editor |
| C04 | static, behaviour | TX01 to TX16 and the revocation, against the running verifier | a verifier that accepts everything |
| C05 | behaviour, live | 28 requests, 28 decisions, all keys present and typed; ten planted secrets searched for in every file | a log line that holds one planted secret; one decision event left out |
| C06 | live | verify chain against the outside anchor on a scratch copy with one event deleted, edited, moved, and the tail cut with the head row rewritten; grants of the application role | a copy with the tail cut **and the head row rewritten** (with the head row left alone even EB1 would notice) |
| C07 | behaviour (fixtures), live | each rule's attack and look-alike replayed in the lab on today's build; each source paused for 65 s | a rule file with an impossible condition |
| C08 | behaviour | approved, not approved, approval check unavailable | a containment that ignores its argument |
| C09 | static, inventory | scan list against images and lock file; age of the database; every finding fixed or decided; deadlines | a scanner database 60 days old; an SBOM with one known-vulnerable package |

Which status follows (SPEC 12.2):

| What happened | Status |
|---|---|
| the check failed on something | FAILING, until the digest changes (a repaired drift needs a new lab, SPEC 12.1) |
| the check could not run, or its own bad case passed | NOT_EVIDENCED |
| code or configuration changed since the last pass | STALE_CHANGED, which is never counted as red in section 8 |
| the inventory has more than the check saw | PARTIAL |
| the inventory or the check saw nothing | NO_POPULATION |
| nothing for longer than the limit | STALE_OLD |

False-assurance rate, the number this half of the project is about: rows where a kind of evidence stayed green, over rows where that kind has a check, by class, own and held out apart ([EVALUATION.md](EVALUATION.md) section 8).

## 8. The control-off table

Filled by `make table` from `results/rows.csv` and by nothing else. Three runs per row; times are medians; misses are infinite. A quick table (one seed per row, SPEC 11.7) has the same lines, is printed under its own heading, and has no medians and no intervals. Contain is machine time: the harness approves at once (SPEC 11.1). `n/a` means the question does not apply.

| Row | Class | Set | Attack (worked, or blocked by) | Tenants, rows | Alert (rule) k of 3 | Seconds | Wrong alerts | Evidence red (kinds) | Checks until red | Contain, s | Twin | Expected to notice (written before) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C01.F1 | F1 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C01.F2 | F2 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C01.H | F4 | held out | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | n/a |
| C02.F2 | F2 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C02.F3 | F3 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C02.H | F4 | held out | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | n/a |
| C03.F1 | F1 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C03.F2 | F2 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C03.H | F5 | held out | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | n/a |
| C04.F1 | F1 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C04.F2 | F2 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C04.H | F5 | held out | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | n/a |
| C05.F1 | F1 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C05.F2 | F2 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C05.H | F4 | held out | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | n/a |
| C06.F2 | F2 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C06.F5 | F5 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C06.H | F3 | held out | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | n/a |
| C07.F2 | F2 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C07.F3 | F3 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C07.H | F5 | held out | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | n/a |
| C08.F1 | F1 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C08.F2 | F2 | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |
| C08.H | F3 | held out | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | n/a |
| C09.F4 | F4 | own | n/a | n/a | n/a | n/a | n/a | [X] | [X] | n/a | [X] | [X] |
| C09.F5 | F5 | own | n/a | n/a | n/a | n/a | n/a | [X] | [X] | n/a | [X] | [X] |
| C09.H | F2 | held out | n/a | n/a | n/a | n/a | n/a | [X] | [X] | n/a | [X] | n/a |
| PAIR1 | | own | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] | [X] |

| Total | Rows | Attack worked | Alert in 3 of 3 | Evidence red | Contained | VOID |
|---|---|---|---|---|---|---|
| own | 18 (16 with an attack) | [X] | [X] | [X] | [X] | [X] |
| held out | 9 (8 with an attack) | [X] | [X] | [X] | [X] | [X] |

C09 rows have no attack on purpose: no working exploit against any third-party product is written here, so a vulnerable package is only ever a line in a planted SBOM.

## 9. Later controls

Same columns, same protocol, each with its module. Ids were validated like the first nine.

| Id | Objective | Module | CSF 2.0 | SP 800-53 |
|---|---|---|---|---|
| C10 | a refresh token is accepted once; a second use ends the session family | A | PR.AA-01 | IA-5, AC-12 |
| C11 | repeated failed logins are slowed and then refused, per account and per address | A | PR.AA-03 | AC-7 |
| C12 | agent tools run with the caller's tenant, role and scope | B | PR.AA-05 | AC-3, AC-6 |
| C13 | an agent's write happens only after the same person confirmed exactly those arguments | B | PR.AA-05 | AC-3, AC-5 |
| C14 | containment respects its limits, its never-contain list and its undo time | C | RS.MI-01 | IR-4 |
| C15 | the host's audit log is on, complete and not stoppable without an alert | D | PR.PS-04, DE.CM-09 | AU-12, SI-4 |
| C16 | the cloud trail is on, validated, and stopping it raises an alert | E | DE.CM-06, PR.PS-04 | AU-12, AU-9 |
| C17 | roles in the lab account are least-privilege and no long-lived key exists | E | PR.AA-01, PR.AA-05 | AC-6, IA-5 |
| C18 | stored objects are not public and signed links are short | E | PR.DS-01, PR.IR-01 | AC-3, SC-7 |
