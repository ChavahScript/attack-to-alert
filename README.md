# Attack-to-Alert: Security Control Testbed

A small invoice-approval API whose security controls are switched off one at a time, in several ways. Each broken build is attacked, and four things are measured per row: did the attack work, did an alert fire and how fast, did the audit evidence notice, and how long did it take to contain.

> **This repository contains deliberately weak code in `weak/`. Do not deploy it.** See [SECURITY.md](SECURITY.md) and [RULES-OF-ENGAGEMENT.md](RULES-OF-ENGAGEMENT.md).

**Status, Dec 1, 2026: built and tested without the lab. The rules of engagement are not signed and no lab was started, so every column of [the table](#the-table) is still `[X]`.** What was measured without a lab follows right below; each number names the command that made it, and the commands of [Quick start](#quick-start) run from a fresh clone. Milestones: [docs/PLAN.md](docs/PLAN.md). Log: [LOG.md](LOG.md). The owner's runbook for the lab: [docs/LAB-RUNBOOK.md](docs/LAB-RUNBOOK.md).

## Results

Filled only by commands; [docs/EVALUATION.md](docs/EVALUATION.md) says how, and what each number does not mean. `[X]` is not measured. The rows after "Whole runs in one process" wait for the lab, for evidence of CI, or for a quiet machine.

<!-- results: made by `make readme` -->

| Result | Own | Held out (written separately, hash first) | Command |
|---|---|---|---|
| Authorization against a second table | 110,592 cases, 0 mismatches, 480 allowed |  | `make measure` (T2.02) |
| Planted weaknesses W01 to W15 killed by their named test | 15 of 15 | [X] | `make kill-matrix` |
| Planted breaks of the evidence EB1 to EB3 killed | 3 of 3 |  | `make kill-matrix` |
| Generated mutants of the authorization killed | 319 of 324; 5 of 5 survivors explained |  | `make mutants` |
| Guard rows as specified | 60 of 60 |  | `make measure` (T0.01) |
| Forged tokens refused | 16 of 16 |  | `make measure` (T1.12) |
| Engine against its oracle, four ways of delivery | 0 differences in 60,000 streams, 128,256 points |  | `make engine-oracle` |
| Differences of RSigma and of pySigma's SQLite backend, streams in order | 0 and 0 in 3,000 streams; 196 of SQLite on equal times |  | `make engine-diff` |
| Missed, false, when 15 percent of events come 60 to 300 s late | of 3,524 matches: engine 0, 0; before backfill 204, 0; time bins 301, 0; RSigma 0.28.0 119, 95 |  | `make engine-diff` |
| Planted mutants of the engine, of the status function, killed | 13 of 13, 13 of 13 |  | `make measure` (T4.20, T6.03) |
| Own patch rows whose checks turn red, in process | 15 of 15 |  | `make measure` |
| What the six own Semgrep rules find of W01 to W15 | 5 of 15 for the right reason, 0 on clean `main` | [X] | `uv run python -m tools.scanner_compare` |
| Whole runs in one process, no lab | 16 of 17 rows as `weak/meta.yaml` expects |  | `make rehearse` |
| Smoke checks of the fixed build in a kind cluster, installed from the Helm chart | 10 of 10 checks, Kubernetes v1.37.0 |  | `make kind-smoke` |
| Rows where the attack worked | [X] of 16 | [X] of 8 | `make rows QUICK=1`, `make table QUICK=1` |
| Rows with a correct alert | [X] of 16 | [X] of 8 | `make rows QUICK=1`, `make table QUICK=1` |
| Rows where the evidence turned red | [X] of 18 | [X] of 9 | `make rows QUICK=1`, `make table QUICK=1` |
| Machine seconds from alert to the first request refused as revoked | [X] | [X] | `make rows QUICK=1`, `make table QUICK=1` |
| Attacks with a correct alert in every run, at 2 alerts a lab day | [X] of 10 ([X] of 100 runs) | [X] of 6 ([X] of 18 runs) | `make eval SET=own`, `make eval SET=outside SCORE=1` |
| False alert episodes on two test days | [X] |  | `make lab-day SEED=102` |
| Policy statements enforced by a passing check | [X] |  | `make trace` |
| Audit write, added milliseconds p50, p95 | [X] |  | `make bench-audit` |

Counted at commit f29ff82fc7ae; the commits of the other files of `results/` are in LOG.md. Seeds per row: [X]. Lab: not started.

<!-- end of results -->

What these numbers are not: the authorization check is exhaustive on a finite universe and says nothing outside it. The streams are synthetic and the comparison holds for the named versions on the named date. The own scanner rules were fitted to this code. A rehearsal has a simulated clock, no containers and no network.

How three rows are counted:

- "Differences ... streams in order" are firing points that one engine has and the other has not. Apart from them, both other engines repeat an ordered alert at an earlier step once the chain is complete: RSigma 219 times, SQLite 126 ([results/engine-diff.json](results/engine-diff.json); [engine/DIFFERENCES.md](engine/DIFFERENCES.md)).
- "As `weak/meta.yaml` expects" compares the attack's outcome, the rules that opened and containment. Alerts scored false are not part of it: C02.F2 had 4 and C04.F1 had 3 ([results/rehearsal.csv](results/rehearsal.csv), column `wrong_alerts`). The row that differs is C01.F2: containment came before the step that R06 waits for.
- "Own patch rows" are 15 of the 16 own rows whose way off is a patch. C09.F4 (EB3) is left out because its evidence is meant to turn PARTIAL, not red ([docs/CONTROLS.md](docs/CONTROLS.md) section 3); the kill matrix covers EB3.

## What it does not claim

- Not a penetration test, a red team or a bug hunt. The only system attacked is the owner's own, with attacks written for it.
- Not a SIEM and not SOC experience. The engine runs over files in a lab. No incident was handled; a drill is a later step and has not happened.
- Not the first engine that runs Sigma rules; others do. What is measured is what late events, ties and time bins cost on the same stream, for a named version on a named date.
- Not compliance with anything. Controls **support** NIST CSF 2.0 and SP 800-53 identifiers. No percentage of a framework is printed.
- Not evidence about a company. Traffic is synthetic and numbers are small.
- Not graded by outside people. Held-out rows are written separately from the tests; that is not the same as an independent person.
- Not a response time. In the table the harness approves containment at once; the Contain column is machine time.
- Nothing is run against a third party, and there is no exploit for any product here.

## Quick start

Without a lab, from a fresh clone. Needs [uv](https://docs.astral.sh/uv/); the second half also Docker Engine 28 or newer. `uv run python -m tools.fresh_clone FOLDER` clones the repository into an empty folder and runs both blocks there (T7.04).

```sh
make setup                  # uv installs Python 3.13 and the locked packages
make verify-sources         # once, 62 MB: pinned standards, by hash; the identifier tests need them
make test                   # guard, tokens, authorization, engine, score, assurance: no Docker
make lint && make types && make threats
make rules-check            # 12 rules, 24 fixtures, identifiers in force
```

In a fresh clone `make test` skips a few dozen tests (`uv run pytest -q -m unit -rs` says why): most compare with RSigma and pySigma and run after `make engine-diff` has fetched them; the others need a scanner, the database or the nightly profile.

```sh
make dev-up                 # the fixed build on 127.0.0.1:8000, its database on 127.0.0.1:5434
make row-security           # the table of SPEC 5.4, on this PostgreSQL
make test-db                # database, API, layers, killers
make kill-matrix            # every planted weakness must be killed by its named test, in process
make rehearse               # whole runs in one process, nothing listens; writes results/rehearsal.csv
make dev-down
```

More: `make mutants`, `make engine-oracle`, `make measure`, `make status`, `make matrix`, `make trace`; `make engine-diff` after `uv sync --group engine-diff`.

With the lab, only by the owner, at a terminal, offline, with a scope signed for their own machine: [docs/LAB-RUNBOOK.md](docs/LAB-RUNBOOK.md). `make row ROW=C03.F2 QUICK=1` is one row, `make rows QUICK=1` and `make table QUICK=1` are the quick table (one seed per row, about 3 hours at the machine, an estimate; measured: [X]), `make rows` and `make table` the full one. Lab commands refuse unless the interlocks pass ([docs/SPEC.md](docs/SPEC.md) section 4). The quick table prints counts only and no intervals (SPEC 11.7).

## Kubernetes

Only the fixed build runs there. `deploy/helm/a2a-payables/` is a Helm chart for the API, its token issuer and its PostgreSQL: every container runs as a non-root user with a read-only root file system, no capability and the default seccomp profile, nothing is exposed outside the cluster, and network policies let only the API open the database and the issuer. The database image is the one of `lab/compose.yaml`, by digest. Its first start loads `migrations/` and a seed made by the image's own `payables.seed`.

```sh
make chart-test             # helm lint and the rendered chart, nothing installed; needs helm
make kind-smoke             # needs Docker, kind, helm, kubectl; writes results/k8s_smoke.json
make kind-clean             # only if a failed run left the cluster a2a-smoke behind
```

`make kind-smoke` builds `lab/Dockerfile` as `make dev-up` does, creates a one-node kind cluster whose API server listens on 127.0.0.1, installs the chart into a namespace that enforces the restricted Pod Security Standard, waits for readiness, runs the checks of `tools/k8s_smoke.py` through a port-forward bound to 127.0.0.1 (each names the test of `tests/` that states the expectation, or the chart file), then uninstalls the release and deletes the cluster. No host port is used for the database. The number of checks and the versions are in the table above and in `results/k8s_smoke.json`; CI runs the chart tests in job `chart` and the cluster run in job `kind`.

What it does not show: a cluster of more than one node, an ingress, TLS, a managed Kubernetes service, or the lab (the lab's attacks, collector and engine are not part of the chart).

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

`out/` is generated; it says `NOT_EVIDENCED` until the first evidence of CI and lab is there.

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
- The engine has a meaning for late events, equal times and absence, and is compared with a slow oracle that was written first.
- Evidence can fail: it ages, it is tied to a digest of what it checked (and, for live checks, to the running lab), its population comes from a separate inventory, a re-run cannot clear a failure, and nothing on an empty population is ever green.
- Residual risk is computed from control status and measured blast.

Full rules, examples and test vectors: [docs/SPEC.md](docs/SPEC.md).

## Repository map

| Path | What |
|---|---|
| `deploy/`, `scripts/` | Helm chart of the fixed build, kind config; the script of `make kind-smoke` |
| `roe/`, `lab/` | guard that refuses attempts outside the scope; lab files, boot interlock, compose lint |
| `payables/`, `migrations/`, `idp/` | API, authorization, token verifier, database, test issuer |
| `weak/`, `tests/security/` | weaknesses as patches, and the tests that kill them (`weak/heldout/`: held-out rows) |
| `engine/`, `rules/` | detection engine and oracle; rules, their pages, fixtures |
| `scenarios/`, `harness/`, `witness/`, `collector/`, `respond/` | attacks and benign look-alikes, running, truth, shipping, containment (`scenarios/outside/`: outside attacks) |
| `evalkit/`, `assurance/`, `gov/` | scoring and the one table; control status, residual risk, trace; controls, risks, policies, exceptions, briefs |
| `tests/`, `tools/` | tests written from the specification; kill matrix, mutants, rehearsal, held-out sets, sources |
| `docs/` | [SPEC](docs/SPEC.md), [TESTING](docs/TESTING.md), [PLAN](docs/PLAN.md), [THREAT-MODEL](docs/THREAT-MODEL.md), [CONTROLS](docs/CONTROLS.md), [SCENARIOS](docs/SCENARIOS.md), [DETECTION](docs/DETECTION.md), [EVALUATION](docs/EVALUATION.md), [GOVERNANCE](docs/GOVERNANCE.md), [DATA-AND-TOOLS](docs/DATA-AND-TOOLS.md), [AWS-STAGE](docs/AWS-STAGE.md), [LAB-RUNBOOK](docs/LAB-RUNBOOK.md) |
| `out/`, `results/`, `evidence/` | produced by commands |

Engineering workflow: [docs/AGENT-WORKFLOW.md](docs/AGENT-WORKFLOW.md).

## Data, standards, licences

- All data is generated. No breach data, no real person, no real company.
- Identifiers: MITRE ATT&CK® 20.1, MITRE ATLAS 2026.11, OWASP API Security Top 10 2023, OWASP Top 10:2025, OWASP ASVS 5.0.0, CWE 4.21, NIST CSF 2.0, NIST SP 800-53 5.2.0. Versions, hashes and licences: [docs/DATA-AND-TOOLS.md](docs/DATA-AND-TOOLS.md).
- "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation." ATT&CK is a registered trademark of The MITRE Corporation; it is not part of this project's name.
- Rule format: Sigma specification 2.1.0. Alerts keep the rule's author (Detection Rule License 1.1).
- Event field names borrowed from OCSF 1.10.0; no claim of conformance.
- Code: MIT, see [LICENSE](LICENSE).
