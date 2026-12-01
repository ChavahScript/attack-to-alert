# Attack-to-Alert

A small invoice-approval API whose security controls are switched off one at a time, in several ways. Each broken build is attacked, and four things are measured per row: did the attack work, did an alert fire and how fast, did the audit evidence notice, and how long did it take to contain.

> **This repository contains deliberately weak code in `weak/`. Do not deploy it.** See [SECURITY.md](SECURITY.md) and [RULES-OF-ENGAGEMENT.md](RULES-OF-ENGAGEMENT.md).

**Status, Dec 1, 2026: specification and test list only. Nothing is built, nothing is measured, the rules of engagement are not signed.** Milestones: [docs/PLAN.md](docs/PLAN.md). Log: [LOG.md](LOG.md).

## Why it exists

Most security demonstrations show that a tool was installed, or that a set of rules catches the attacks it was written for. This one asks a different question: **when a control stops working, who notices?**

1. **Known truth.** The target is small and built for the purpose. The fixed build is always `main`; a weakness is a patch of at most six lines. Whether an attack worked is read from the database, not from a status code.
2. **Four columns, one run.** Prevention, detection, audit evidence and containment come from the same run, so they can be compared.
3. **Held-out rows.** A third of the rows and one set of attacks are written separately, without sight of tests and rules, with their hashes committed first, and are opened only after those are frozen. Own and held-out results are never added together. Misses are printed.

## The table

One line is one control switched off in one way. 9 controls × 3 ways = 27 lines. Example of the form, with no results:

| Row | What is off | Attack | Alert | Evidence | Contain |
|---|---|---|---|---|---|
| C02.F3 | the database role got the right to bypass row security, by hand, on the running system | [X], blocked by [X] | rule [X], [X] s | [X] turned red after [X] checks | [X] s |
| 26 more | [docs/CONTROLS.md](docs/CONTROLS.md) section 8 | | | | |

## Three ways to read it

| You work on | Read the column | Start here, ten minutes | Then |
|---|---|---|---|
| application security | Attack | the decision order and allow table, [SPEC](docs/SPEC.md) section 7; the weaknesses, SPEC 8 | [THREAT-MODEL](docs/THREAT-MODEL.md), `payables/authz.py`, `results/kill-matrix.csv` |
| security operations, detection | Alert (and Contain) | what a rule means and what happens to late events, SPEC 10.4 and 10.10; the twelve rules and what each cannot see, [DETECTION](docs/DETECTION.md) section 2 | `rules/MISSES.md`, `engine/window.py` |
| governance, risk, audit | Evidence | when evidence counts, SPEC 12.2; how evidence must turn red, and the rows to think about before the run, [CONTROLS](docs/CONTROLS.md) sections 3 and 7 | `out/matrix.md`, `out/register.md`, [GOVERNANCE](docs/GOVERNANCE.md), `gov/policies/` |

Paths that do not exist yet belong to later milestones.

## What it does not claim

- Not a penetration test, a red team or a bug hunt. The only system attacked is the owner's own, with attacks written for it.
- Not a SIEM and not SOC experience. The engine runs over files in a lab. No incident was handled; a drill is a later step and has not happened.
- Not the first engine that runs Sigma rules; others do. What is measured is what late events, ties and time bins cost on the same stream, for a named version on a named date.
- Not compliance with anything. Controls **support** NIST CSF 2.0 and SP 800-53 identifiers. No percentage of a framework is printed.
- Not evidence about a company. Traffic is synthetic and numbers are small.
- Not graded by outside people. Held-out rows are written separately from the tests; that is not the same as an independent person.
- Not a response time. In the table the harness approves containment at once; the Contain column is machine time.
- Nothing is run against a third party, and there is no exploit for any product here.

## How it works

```mermaid
flowchart LR
  H["harness + guard"] --> A["payables API<br/>fixed, or one control off"]
  A --> D[("PostgreSQL 18<br/>forced row security, audit chain")]
  D --> C["collector"] --> E["event-time engine<br/>12 rules"] --> L["alerts"]
  L --> R["containment<br/>with typed approval"] --> D
  W["witness"] --> D
  W --> T["truth"]
  V["checks: static, behaviour,<br/>live, inventory"] --> S["status, residual risk"]
  T --> P["the one table"]
  L --> P
  R --> P
  S --> P
```

- The API has 14 routes, three tenants and a maker-checker rule. Authorization is one pure function; PostgreSQL row security is a second layer. Each is tested with the other switched off.
- Every decision leaves one event that names the caller's tenant and the object's owner. Events are chained by hash, with an anchor the application cannot write, and the whole chain is walked again every minute.
- The engine has a meaning for late events, equal times and absence, and is compared with a slow oracle that is written first.
- Evidence can fail: it ages, it is tied to a digest of what it checked (and, for live checks, to the running lab), its population comes from a separate inventory, a re-run cannot clear a failure, and nothing on an empty population is ever green.
- Residual risk is computed from control status and measured blast.

Full rules, examples and test vectors: [docs/SPEC.md](docs/SPEC.md).

## Quick start

**None of these commands works yet.** The column says from which stop line they do ([docs/PLAN.md](docs/PLAN.md)).

| From | Command | Needs |
|---|---|---|
| 1 | `make setup` (uv installs Python 3.13 and locked packages) | uv |
| 1 | `make test` | nothing else |
| 1 | `make verify-sources` | network once, 62 MB |
| 1 | `make dev-up && make test-db && make dev-down` | Docker Engine 28 or newer |
| 1 | `make kill-matrix` | the database of `make dev-up` |
| 2 | `make rules-check` and `make engine-diff` | RSigma, pinned |
| 2 | `make row ROW=C03.F2 QUICK=1` | a signed `roe/scope.yaml` of your own, Docker, Wi-Fi off; a person starts it |
| 3 | `make status`, `make matrix`, `make trace` | |
| 3 | `make rows QUICK=1`, then `make table QUICK=1` | as `make row`; one seed per row, about 3 hours at the machine (estimate; measured: [X]) |
| 3 | `make rows`, then `make table` | as above; three seeds per row |

Lab commands refuse to start unless the interlocks pass ([docs/SPEC.md](docs/SPEC.md) section 4). Whoever clones this repository signs a scope for their own machine. The quick table prints counts only and no intervals (SPEC 11.7).

## Results

Filled only by commands; [docs/EVALUATION.md](docs/EVALUATION.md) says how, and what each number does not mean. `[X]` is not measured.

| Result | Own | Held out (written separately, hash first) | Stop line |
|---|---|---|---|
| Authorization cases compared, mismatches | 110,592, [X] | | 1 |
| Weaknesses killed by a named test; held-out code faults killed | [X] of 15 | [X] of [X] | 1, 3 |
| Forged tokens refused | [X] of 16 | | 1 |
| Rows where the attack worked | [X] of 16 | [X] of 8 | 1, 3 |
| Attacks with a correct alert in every run, at 2 alerts a lab day (runs in brackets) | [X] of 10 ([X] of 100) | [X] of 6 ([X] of 18) | 2 |
| False alert episodes on two test days | [X] | | 2 |
| Matches missed and false alerts when 15 percent of events come late: engine, time bins, RSigma [version] | [X], [X], [X] | | 2 |
| Rows where the evidence turned red | [X] of 18 | [X] of 9 | 3 |
| of these drifted by hand (F3), seen by tests in CI, by live checks | [X], [X] | [X], [X] | 3 |
| Machine seconds from alert to the first request refused because the session was revoked, approval given at once, median | [X] | | 3 |
| Policy statements enforced by a passing test | [X] of [X] | | 3 |

Lab: [X]. Commit: [X]. Rules frozen: [X]. Outside set opened: [X]. Seeds per row: [X].

## Repository map

| Path | What |
|---|---|
| `roe/`, `lab/` | guard that refuses attempts outside the scope; lab files, boot interlock, compose lint |
| `payables/`, `migrations/`, `idp/` | API, authorization, token verifier, database, test issuer |
| `weak/`, `tests/security/` | weaknesses as patches, and the tests that kill them (`weak/heldout/`: held-out rows) |
| `engine/`, `rules/` | detection engine and oracle; rules, their pages, fixtures |
| `scenarios/`, `harness/`, `witness/`, `collector/`, `respond/` | attacks and benign look-alikes, running, truth, shipping, containment (`scenarios/outside/`: outside attacks) |
| `evalkit/`, `assurance/`, `gov/` | scoring; control status, residual risk, trace; controls, risks, policies, exceptions |
| `tests/` | tests written from the specification |
| `docs/` | [SPEC](docs/SPEC.md), [TESTING](docs/TESTING.md), [PLAN](docs/PLAN.md), [THREAT-MODEL](docs/THREAT-MODEL.md), [CONTROLS](docs/CONTROLS.md), [SCENARIOS](docs/SCENARIOS.md), [DETECTION](docs/DETECTION.md), [EVALUATION](docs/EVALUATION.md), [GOVERNANCE](docs/GOVERNANCE.md), [DATA-AND-TOOLS](docs/DATA-AND-TOOLS.md), [AWS-STAGE](docs/AWS-STAGE.md) |
| `out/`, `results/`, `evidence/` | produced by commands |

Engineering workflow: [docs/AGENT-WORKFLOW.md](docs/AGENT-WORKFLOW.md).

## Data, standards, licences

- All data is generated. No breach data, no real person, no real company.
- Identifiers: MITRE ATT&CK® 20.1, MITRE ATLAS 2026.11, OWASP API Security Top 10 2023, OWASP Top 10:2025, OWASP ASVS 5.0.0, CWE 4.21, NIST CSF 2.0, NIST SP 800-53 5.2.0. Versions, hashes and licences: [docs/DATA-AND-TOOLS.md](docs/DATA-AND-TOOLS.md).
- "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation." ATT&CK is a registered trademark of The MITRE Corporation; it is not part of this project's name.
- Rule format: Sigma specification 2.1.0. Alerts keep the rule's author (Detection Rule License 1.1).
- Event field names borrowed from OCSF 1.10.0; no claim of conformance.
- Code: MIT, see [LICENSE](LICENSE).
