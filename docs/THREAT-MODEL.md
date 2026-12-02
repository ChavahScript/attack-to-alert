# Threat model

What could go wrong with the payables API and with the project itself, and which test shows that it does not. Method: one data-flow diagram, STRIDE per element, each row tied to a test. First version Nov 30, 2026; every row is checked against the built code in task M2.6.

A row without a test is not a row. `gov/threats.yaml` mirrors this table, and CI fails if a row names a test that does not exist.

## 1. Scope

| In | Out |
|---|---|
| the API, its database, the token step, the audit path, the collector, the engine, containment, the pipeline, the lab itself | browsers, TLS, passwords (until module A), the operating system, Docker's own code, people, physical access |

Assets: other tenants' invoices and bank details; the rule that nobody approves what they touched; administrator rights; the audit trail; tokens; the owner's machine and accounts (the lab must not become the problem).

Attackers: someone outside with network reach to the API (position 2); a person with an account, or a stolen token (1); someone on the application host or with the database password (0); someone who can change a dependency or a build step; and the developer making a mistake.

## 2. Data-flow diagram

```mermaid
flowchart LR
  U["person or client"] -- "1 request, bearer token" --> A
  subgraph tb1["trust boundary: lab network"]
    A["payables API"] -- "2 public keys" --> I["issuer"]
    A -- "3 SQL as payables_app, tenant set per transaction" --> D[("PostgreSQL")]
    D -- "4 audit events by sequence" --> C["collector"]
    C -- "5 JSON lines" --> F[("telemetry files")]
    C -- "6 anchor" --> N[("anchor volume")]
    F -- "7 events" --> E["engine"]
    E -- "8 alerts" --> R["containment"]
    R -- "9 one column, as payables_respond" --> D
    R -- "own events, spool file" --> C
    H["harness, guard"] -- "10 scenario requests" --> A
    W["witness"] -- "11 read all, as harness_ro" --> D
    W -- "12 truth" --> T[("truth folder")]
  end
  P["person who approves"] -- "13 typed code" --> R
  G["GitHub Actions"] -- "14 code, packages, images" --> B["build"]
  B -- "15 image" --> A
```

Trust boundaries: person to API (1); API to database (3): the application is not trusted with other tenants' rows; database to collector (4, 6): the application is not trusted with its own history; containment (9, 13): the engine may propose and a person decides; build (14): third-party code; lab to the rest of the world: nothing crosses.

## 3. Rows

S spoofing, T tampering, R repudiation, I information disclosure, D denial of service, E elevation of privilege.

| Id | Flow or element | STRIDE | Threat | Answer | Control | Test | Rule |
|---|---|---|---|---|---|---|---|
| TM01 | 1, token | S | a forged token (none, HS256 with the public key, other key) | one algorithm, our keys only, checks in a fixed order | C04 | T1.12 | none needed (refused) |
| TM02 | 1, token | S | a genuine token for another API or client | audience and client checked | C04 | T1.12, T3.06 | R07 |
| TM03 | 1, token | S | an ID token or refresh token used as access token | `typ` must be `at+jwt` | C04 | T1.12 | none needed |
| TM04 | 1, token | S | a stolen token used by a thief | short life, revocation on the next request; detection by client change | C04, C08 | T1.16, T3.09 | R08, R12 |
| TM05 | 2, keys | D | unknown key ids make the API fetch on every request | at most one fetch a minute, one at a time | C04 | T1.14 | none |
| TM06 | 2, keys | S, T | the key answer redirects or is huge, or carries a weak key | no redirect, 64 KB, EC P-256 only | C04 | T1.14 | none |
| TM07 | 1, invoice id | I | read another tenant's object by id | `authorize()` on the real owner, then row security | C01, C02 | T2.12, T2.13, T2.14, T3.01 | R01, R02, R04 |
| TM08 | 3, pool | I | a pooled connection still carries another tenant | tenant is local to the transaction | C02 | T1.04, T3.03 | R02 |
| TM09 | 3, role | I, E | the application role could bypass row security, or owns a table | catalog check; closed list | C02 | T1.01, T1.02 | none (live check) |
| TM10 | 1, 404 | I | existence of an object leaks through different answers, or through a duplicate-key error | same answer; (tenant, id) keys | C01 | T1.05, T1.09 | none |
| TM11 | 1, body | T | an edit carries fields it should not (`state`, `touched_by`) | models forbid unknown fields | C03 | T1.08, T3.05 | R03 |
| TM12 | 1, approve | T, E | the maker is the checker | `touched_by` in the decision and in the update | C03 | T2.09, T3.04 | R03 |
| TM13 | 3, race | T | approve and edit at the same time slip between check and write | conditions repeated in the update, version | C03 | T2.16 | none |
| TM14 | 1, roles | E | a user raises their own role, or an admin grants themselves money rights | allow table, `self_role_change`, second factor | C01 | T2.01, T3.02 | R05, R06 |
| TM15 | 1, removed role | E | a removed role works until the token ends | roles from the database on each request | C04 | T1.16 | none |
| TM16 | route | E | a new route forgets to ask | route inventory; deny-all test; request events from the middleware | C01 | T2.12, T2.15 | R04 |
| TM17 | 1, search | T, I | SQL in the search text; NUL that crashes the query | parameters; input rule | C01 | T1.10, T3.14 | none |
| TM18 | 11, file link | S, I | a link is altered, or used for a long time | MAC over tenant, user, file and end; 300 s; each use logged | C01 | T1.17, T3.15 | none |
| TM19 | 3, audit | R | an action leaves no event | same transaction; request fails if the event fails | C05 | T1.18, T1.21, T3.08 | R04 |
| TM20 | 5, log | I | a credential is written to a log | redaction; planted-secret search | C05 | T1.20, T3.09 | R08 |
| TM21 | 4, 6, audit table | T, R | events are deleted, edited, reordered or cut off | insert-only grant, chain, outside anchor | C06 | T1.07, T1.19, T3.10, T6.16 | R09 |
| TM22 | 4, collector | D, R | the collector or a source is stopped | heartbeats, silence in processing time, dead source cannot freeze absence rules | C07 | T4.10, T4.12 | R10 |
| TM23 | 7, time | T | one event dated next year moves the watermark and blinds absence rules | future limit, quarantine | C07 | T4.11 | none (counter) |
| TM24 | 7, flood | D | many fake groups push real state out of memory | caps on live groups, dirty groups, backfill from the store | C07 | T4.09 | `state_flood` record |
| TM25 | 7, text | T | log text breaks a line, or is followed by a program | JSON lines, control characters escaped, never given to an agent that can act (also not to a coding agent as an instruction) | C05 | T1.18 | none |
| TM26 | 7, rule change | R, T | a renamed reason or a changed event silences a rule while its fixtures stay green | live replay of each rule on today's build | C07 | T3.11, T6.17 | none |
| TM27 | 9, 13 | E, D | anyone triggers containment, or it hits the wrong person | typed code bound to the plan; one column; verify step | C08 | T3.12, T3.13 | R11 |
| TM28 | 14, packages | T, E | a vulnerable or malicious package enters the image | hash-locked packages, scans that prove they scanned, deadlines | C09 | T5.01, T5.02, T5.06 | none |
| TM29 | 14, build step | T, E | a third-party action is replaced under its tag, or a stranger's pull request runs on a machine of the owner | full commit SHA, no secrets, read-only token, hosted runners only | C09 | T5.03 | none |
| TM30 | 10, guard | E | a scenario leaves the lab: redirect, second address, proxy, look-alike host | guard, pinned address, challenge | (lab) | T0.01 to T0.07 | none |
| TM31 | 15, weak image | E, I | a weak build is reachable from outside, reaches out, is pushed, or is left running | interlock, lint, no registry name, the checks of SPEC 4.6, watchdog, kill file | (lab) | T0.09 to T0.12, T0.16 | none |
| TM32 | 12, truth | T | the engine, or a session that builds it, sees the answers | truth folder not mounted; freeze hash; outside files kept out of the repository folder | (method) | T4.24 | none |

32 rows. STRIDE letters covered: S 6 rows, T 12, R 4, I 8, D 4, E 10 (a row can have two). The count is written here; `make threats` recounts it from the table and fails on a difference.

## 4. What is deliberately not modelled

| Not modelled | Why |
|---|---|
| floods and resource exhaustion (API4) | the rules of engagement ban flooding, also locally; only small limits exist |
| an attacker with root on the host | can stop everything; nothing here claims otherwise |
| an administrator of PostgreSQL | superusers bypass row security and can rewrite a table; the outside anchor shows it afterwards |
| a malicious collector | it holds the anchor; a second collector is out of scope |
| collusion of two people | maker-checker does not stop it; R03 does not see it |
| side channels in response time | not measured; `CHECK:` one day |
| the model of module B | its output is treated as hostile; nothing is claimed about the model |

## 5. Keeping it honest

1. Each row's test was written before or with the answer, and fails on at least one weak build, drift, generated mutant, engine mutant or planted bad case. For TM05, TM06, TM10, TM13, TM15, TM25 and TM30 V1 has none: there the line is broken once in a temporary copy and the failing test is logged (point 3).
2. When a held-out row or an outside attack succeeds in a way no row describes, a row is added with the date and the words "found by [held-out row, outside attack]". Those rows are the most useful ones in the file.
3. Once per milestone three rows are drawn at random and the test is shown failing on a broken tree; command and output go into LOG.md.
