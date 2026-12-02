# Testing

What is tested, with which inputs, and what must come out. Rules are in [SPEC.md](SPEC.md). Milestones are in [PLAN.md](PLAN.md). Numbers and wording are in [EVALUATION.md](EVALUATION.md).

Tests are written **from this file and SPEC.md only**, not from the code they test. The test names below are fixed: code, CI and documents cite them. For the security modules the second allow table, the killers and the oracle are separate work from the module they check.

## 1. How tests are organised

| Directory | Covers | Needs |
|---|---|---|
| `tests/guard/`, `tests/interlock/` | SPEC 3, 4 | nothing |
| `tests/tokens/` | SPEC 6 | nothing (keys made in the test) |
| `tests/authz/` | SPEC 7: examples, properties, order | nothing |
| `tests/security/` | allow table, exhaustive check, killers of the patches, layers | some need the database |
| `tests/db/`, `tests/api/` | SPEC 5, 9 | development profile or CI service container |
| `tests/engine/` | SPEC 10 | nothing |
| `tests/score/`, `tests/assurance/` | SPEC 11.5, 12 | nothing, some the lab |
| `tests/rules/` | rules and fixtures | nothing |
| `tests/ci/` | workflow files, suppressions | nothing |

Markers: `unit` (no Docker), `db`, `k8s` (renders the Helm chart with `helm template`, starts nothing; `make chart-test`), `lab` (local only, started by the owner, never in CI), `slow` (nightly), `needs_authz` (part of an M1 test that needs an allowed request; due in M2).

Tools: pytest 9.2, Hypothesis 6.170, Schemathesis 4.34, Ruff 0.17 (versions seen Nov 30, 2026; pinned in `uv.lock`). Hypothesis profiles: `dev` 200 examples, `ci` 1,000, `nightly` 5,000; no deadline; the seed of a failing example is committed as an explicit example.

Missing modules: a test file is skipped with one line as long as the module file it tests does not exist. So CI is green on an empty repository and turns red as soon as a half-finished module is committed. A module reaches `main` only when its tests pass. `main` stays green.

```sh
uv run pytest -q -m unit                 # no Docker
uv run pytest -q -m "unit or db"         # development profile running
uv run pytest -q tests/guard             # one module
uv run pytest -q -m lab                  # on the Mac, lab running, started by the owner
uv run pytest -q -m unit --hypothesis-profile=nightly
```

## 2. M0: guard and lab

| Test | Input | Expected |
|---|---|---|
| T0.01 | GX01 to GX60 | the verdicts of SPEC 3.4 |
| T0.02 | 5,000 random scopes, attempts and worlds, wrong types included | never an exception; the reason is one of the 15 codes, `allowed` or `error` |
| T0.03 | a random host that is not in `hosts` | never `allowed` |
| T0.04 | an allowed attempt with any one of the 15 conditions switched to true | never `allowed`; the reason is that condition's code |
| T0.05 | each of the 105 pairs of conditions, both true | the earlier code (pairs that cannot both hold are listed in the test with the reason) |
| T0.06 | a resolver that gives a lab address first and a foreign address on a second call | the client connects to the first; the resolver was called once |
| T0.07 | a target that answers 302, proxies set in the client's own process after the verdict, a refused attempt | no second request, no proxy used, nothing sent |
| T0.08 | 100 mixed attempts | 100 lines in `lab/run/roe.jsonl`, one each, refusals included |
| T0.09 | LX01 to LX15 | the codes of SPEC 4.3, in order |
| T0.10 | the real compose file with both profiles; 13 bad fixtures | empty twice; the matching code CL01 to CL13 |
| T0.11 (due in M1.4) | LU1 to LU8, each simulated; `yes` piped into standard input | the command behind `make lab-up` exits 75 and prints the code; a piped answer is not an answer (LU8) |
| T0.12 `lab` (due in M1.4) | checks 1, 2 and 4 of SPEC 4.6 with the control of 4; check 3 with its control only if the lab shall run on a private network | four results in LOG.md, or six with check 3 |
| T0.13 | a changed byte in a pinned file; an unlisted file under `gov/catalogs/`; a tracked file with `may_redistribute = false`; the identifier T1562.008 in a rule | `make verify-sources` fails, each with its own message |
| T0.14 | `gov/agents/settings.json`, and `.claude/settings.json` where the owner has put it in place, parsed | a deny rule for each command of CLAUDE section 3 that only the owner may start (`make weak`, `make run`, `make row`, `make rows`, `make lab-up`, `make lab-day`, `make drill-new`, `make contain`), for `docker push`, `docker login`, `docker tag`, every `prune`, `aws`, `tofu` and `terraform`; bypass and auto mode off; one missing line makes the test fail |
| T0.15 | challenge vector of SPEC 3.5; without key file | the hex; 404 |
| T0.16 `lab` (due in M1.4) | the watchdog with its limit lowered to 10 s; `make stop` in the middle of a run; a listener that appears on the Mac during `make lab-up` | no container of the project left after 15 s, each time; nothing sent after the stop (`lab/run/roe.jsonl`); the third exits 75 |

## 3. M1: target and tokens

| Test | Input | Expected |
|---|---|---|
| T1.01 | catalog of a fresh database | all 8 tables with a tenant column: row security enabled and forced, one policy; a ninth table added by the test fails the check |
| T1.02 | roles | `payables_app` not superuser, no BYPASSRLS, member of nothing, owner of nothing, only the listed grants; BYPASSRLS on exactly the four roles of SPEC 5.3 and the bootstrap superuser, which the test names |
| T1.03 | no tenant set, each table | 0 rows; an insert is refused |
| T1.04 | tenant set locally; then a commit on the same connection; then, in the empty-string state, a read and an insert with the empty tenant | own rows only; 0; 0 and refused |
| T1.05 | insert with another tenant; insert with another tenant's id as primary key; an invoice with another tenant's vendor and one with a missing vendor | refused; succeeds or fails the same way as with a fresh id; one and the same error |
| T1.06 | the two lookup functions | exactly two; `search_path` pinned; owner cannot log in; they return no other column |
| T1.07 | `payables_app` tries UPDATE, DELETE, TRUNCATE on `audit_event` | refused each time |
| T1.08 | each request model with one extra field | 422 |
| T1.09 | another tenant's object and a missing one, on every route with an id; the same with a revoked session, own object included | same status, body and headers, request id aside; with a revoked session three times the same 401 |
| T1.10 | NUL, 101 characters, 64 KB + 1 | 422; no database error in the log |
| T1.11 | seed 1 twice | identical bytes; 3 tenants, 13 people, 30 vendors, 600 invoices, 600 attachments; every memo, attachment and account token holds a canary of its tenant |
| T1.12 | TX01 to TX16 | the reasons of SPEC 6.5; no fetch was caused by TX12 to TX14 beyond the one allowed |
| T1.13 | TX17 to TX32; 2,000 random byte strings | as listed; a reason, never an exception |
| T1.14 | KX01 to KX11; 50 threads at once with an unknown key id | counts as listed; one fetch |
| T1.15 | key rotation: old token, new token, without restart | old valid until it ends, new accepted after at most one refresh |
| T1.16 | role removed, user disabled, sessions revoked; then the next request with the same token | refused; RVX01 to RVX05; a revocation of a person without a session leaves one `session.revoked` |
| T1.17 | file link vector; expired; other tenant, user, file or end; unknown key id; 301 s of life | valid; every other one refused |
| T1.18 | 14 routes, allowed and refused; a request that brings its own `X-Request-Id` | exactly one decision and one `http.request` each, the decision never later, all 24 keys, types right, canonical form; the server's own id |
| T1.19 | chain vector of SPEC 9.3; copies with an event deleted, edited, moved, and the tail cut with the head row rewritten | hashes equal; with the outside anchor all four are found; without it the cut tail is **not** (asserted on purpose) |
| T1.20 | ten planted secrets used in requests that succeed, fail and crash | none appears in any file under `lab/run/` |
| T1.21 | the decision insert is made to fail | 500, nothing committed, on every writing route |
| T1.22 | collector stopped, restarted, killed; events with a gap; an event deleted after it was read | nothing lost or doubled; `collector.gap`; `chain.broken` within 60 s; a heartbeat every 10 s from each of the four sources |
| T1.23 | route inventory | exactly the 14, `/healthz`, `/v1/download`; `/lab/challenge` only with the key |
| T1.24 | vectors for `uid`, `session_uid`, `client` | as in SPEC 9.3 |
| T1.25 `slow` | Schemathesis in process with the tokens of three roles, 2,000 cases | no 5xx; no undocumented status; no foreign canary |

## 4. M2: authorization

| Test | Input | Expected |
|---|---|---|
| T2.01 | AX01 to AX23 | the decisions of SPEC 7.4 |
| T2.02 | the universe of SPEC 7.6 against the second allow table in `tests/security/` | 110,592 cases, 0 mismatches, 480 allowed, 32 with `needs_human`, reason counts as listed |
| T2.03 to T2.08 | AP1 to AP6 | hold |
| T2.09 | AP7, state machine, 3 people, both channels, 50 steps | nobody approved what they touched |
| T2.10 `db` | AP8, random datasets | sets equal |
| T2.11 | every pair of refusals that can both hold | the earlier reason |
| T2.12 `db` | L1 deny-all | 14 of 14 refuse; a dump before and after is identical |
| T2.13 `db` | L2 allow-all | no foreign canary, no foreign row changed |
| T2.14 `db` | L3 row security off (as a role with BYPASSRLS), lists included | no foreign canary, no foreign row changed |
| T2.15 | each route's source | calls `check()` exactly once, with the action of SPEC 5.5, before it returns or writes |
| T2.16 `db` | two approvers and one editor at the same time, 200 rounds | at most one approval, never by someone in `touched_by`; the loser gets 409 and leaves exactly one decision, deny `state` |
| T2.17 `slow` | generated mutants | all killed, or named in `results/mutants.md` |
| T2.18 | `gov/threats.yaml` | every row names an existing test |

## 5. M3: weaknesses and scenarios

The tests of `tests/security/` are written from this table. The names are fixed.

| Test | Must hold on `main`, must die on | What it asks |
|---|---|---|
| T3.01 | W01 | a person of t2 reads an invoice of t1 while row security is off: refused, and a decision event exists |
| T3.02 | W02 | each non-admin calls the role route: refused, roles unchanged |
| T3.03 | W03 | after a request of t1, a search by t2 on the same pooled connection shows no canary of t1 |
| T3.04 | W04 | editor approves: refused; `touched_by` contains the editor |
| T3.05 | W05 | an edit with `state` or `touched_by` is refused and changes nothing |
| T3.06 | W06 | a token for `reports-api` with an allowed client is refused |
| T3.07 | W07 | a token older than the revocation is refused on the next request |
| T3.08 | W08 | a refused read leaves exactly one decision event |
| T3.09 | W09 | a refused request with a planted token leaves no trace of it in any log |
| T3.10 | W10 | the application role cannot delete an audit event |
| T3.11 | W11 | every reason written to an event is one of the codes of SPEC 6.3 and 7.2 |
| T3.12 | W12 | containment changes the named user's row and no other |
| T3.13 | W13 | containment without a valid code changes nothing |
| T3.14 | W14 | a search text with quotes and comments returns the same as a harmless text that matches nothing |
| T3.15 | W15 | a link with another tenant, user or end, or 301 s of life, is refused |

| Test | Input | Expected |
|---|---|---|
| T3.16 | each file in `weak/` | applies to `main` with `git apply --check`; at most 6 changed lines |
| T3.17 | `main` | `tests/security/` all green |
| T3.18 | kill matrix | every patch killed by the test named in `meta.yaml`; `results/kill-matrix.csv` written; the development database is the same before and after; no listener, no temporary copy left |
| T3.19 `lab` | DR1, DR2: do, then undo | the catalog and the container list are as before |
| T3.20 `lab` | S01 to S06, each variant, on its weak build, on `main`, and its twin | worked; blocked by the layer of SCENARIOS section 2; clean |
| T3.21 | each oracle on an untouched database | "did not happen" |
| T3.22 | 100 runs | 100 different markers |
| T3.23 `lab` | a weak image, and one without a build name, in the development profile | both exit 78 |
| T3.24 | Wilson and pairing examples of SPEC 11.5 | exact |

## 6. M4: engine and score

| Test | Input | Expected |
|---|---|---|
| T4.01 | DX01 to DX33 through the oracle (where the meaning alone decides) and through the engine | as listed |
| T4.02 | EP1, random rules and streams, 5,000 cases nightly | equal |
| T4.03 | EP2 | equal |
| T4.04 | EP4 | OPEN on the completing arrival |
| T4.05 | EP7 | shifted |
| T4.06 | EP8 | equal |
| T4.07 | EP6 | no firing point lost |
| T4.08 | EP5 | equal; no decision before the strict watermark |
| T4.09 | EP3: any order, caps of 2 to 6 items, 1 to 3 groups, a flood of one-off groups | engine plus backfill equals the oracle; the flooded groups fire nothing in the stream |
| T4.10 | silence, recorded ticks, a collector that stops | DX25, DX32; all four sources are named; replay twice gives the same |
| T4.11 | DX23, and a stream with one event a year ahead | quarantined; the other results unchanged |
| T4.12 | DX22 and a source that stops for 31 s | watermark as listed |
| T4.13 | MX01 to MX36 | as listed |
| T4.14 | CX01 to CX20 | as listed |
| T4.15 | every unsupported form of SPEC 10.1, one file each | load error naming the form |
| T4.16 | an ordered rule whose steps share an `activity_name` | load error |
| T4.17 | 12 rules, 24 fixtures, their late variants | fires, stays quiet |
| T4.18 | all tags | MITRE ATT&CK® 20.1 identifiers, not revoked, not deprecated |
| T4.19 | alerts from each rule | all fields of SPEC 10.9; `rule_author` and `rule_license` never empty |
| T4.20 | 13 planted mutants of the engine (below) | at least 12 killed, the survivor explained |
| T4.21 | 3,000 in-order streams, RSigma pinned | 0 differences, or each in `DIFFERENCES.md` |
| T4.22 | the same for pySigma's SQLite backend | counts equal; ordered rules differ only on ties |
| T4.23 | minimal bursts against fixed bins | miss rate near burst length divided by bin length (a check on BL1) |
| T4.24 | the command behind `make eval SET=outside` with one byte changed in `rules/` | exit code 77, nothing opened |
| T4.25 `slow`, optional | EP10 | equal |
| T4.26 | HX01 to HX12; percentile, Poisson, McNemar examples of SPEC 11.5 | exact |

Planted engine mutants (one line each, as patches in `tests/engine/mutants/`, written after the engine exists): window open at the left; window open at the right; `>` for `>=` in the threshold; no duplicate check; watermark moves back; watermark of one source only; `>=` for `>` in absence; late events dropped without marking dirty; ties out of order; episode gap half; merge keeps the younger id; future events accepted; `nokey` events grouped under an empty key.

## 7. M5: pipeline

All jobs in `.github/workflows/`, public repository, `permissions: {}` at the top, the least needed per job, checkout without persisted credentials, **no secrets in any job**, every third-party action pinned to a full 40-character commit SHA. GitHub says that a workflow lockfile is stronger still ([secure use](https://docs.github.com/en/actions/reference/security/secure-use)): `.github/workflows/actions.lock`, made by the GitHub CLI extension `gh actions-lock`, covers the repository's workflows and their transitive actions, but not calls of reusable workflows ([concept](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles), read Dec 1, 2026). The full hashes and T5.03 stay in any case; the lockfile is added if installing the extension is agreed to. `CHECK:` at scaffold time that it is offered for this repository. On Nov 30, 2026 the current releases were `actions/checkout` v7.0.1, `astral-sh/setup-uv` v10.4.0, `actions/upload-artifact` v7.0.2; look the hashes up at scaffold time and record them in `SOURCES.toml`.

Why so strict: in March 2026 attackers repointed 76 of 77 tags of a scanner's own action ([advisory](https://github.com/advisories/GHSA-69fq-xp46-6x23)). The scanner was the attack.

What blocks is ours: own tests, own rules, and one own check called `triage`. Stock scanners inform: they write findings, and `triage` turns red when a finding is past its deadline without a dated decision (deadlines: [GOVERNANCE.md](GOVERNANCE.md) section 5; for a secret the deadline is zero).

| Job | Tool | Blocks the merge | Proof that it looked at something | Planted finding |
|---|---|---|---|---|
| `unit` | pytest | yes | number of collected tests above a floor in the file | T4.20 mutants |
| `db` | pytest with `postgres:18-alpine` service, pinned by digest | yes | 8 tables seen | T1.01's ninth table |
| `kill-matrix` | `make kill-matrix` with the same `postgres` service; weak trees run in-process and die with the job | yes | number of patches equals the number in `meta.yaml` | every patch |
| `rules` | `make rules-check` | yes | 12 rules, 24 fixtures | a revoked identifier |
| `semgrep-own` | Semgrep CE 1.187 with the 6 own rules | yes | `paths.scanned` in the JSON above 0 | one bad file per rule in `rules/semgrep/tests/` |
| `semgrep-stock` | Semgrep registry packs by id (rules are not copied into the repository: their licence does not allow redistribution), with `--metrics off` | no, informs | same | W14 patched tree |
| `codeql` | code scanning, default setup | no, informs | `CHECK:` files analysed shown in the run | W14 patched tree |
| `deps` | pip-audit on the hash-locked export of `uv.lock`; osv-scanner | no, informs | number of packages equals the lock file | a fixture lock file with `pyjwt 2.11.0` (33 OSV records on Nov 30, 2026, 17 of them GitHub advisories; 2.15.1 had none) |
| `image` | Syft (CycloneDX SBOM), Grype | no, informs | components at least the locked packages; database date | a fixture SBOM with that package |
| `secrets` | one secret scanner over the whole history, so checkout with `fetch-depth: 0` (Betterleaks or gitleaks; gitleaks says it gets security patches only), plus GitHub push protection | through `triage`, at once | commits scanned above 0 | an obviously fake key in a fixture repository made by the test |
| `workflows` | T5.03 (own); zizmor 1.33 | T5.03 yes; zizmor informs | number of workflow files | a fixture workflow with a tag pin |
| `triage` | own check over all findings and `suppressions.yaml` | yes | number of findings read equals the number written by the jobs | a finding one day past its deadline |
| `assurance` | `make evidence ENV=ci`, `make matrix`, `make trace` | yes | 9 controls | SPEC 12.5 bad cases |
| `nightly` | Hypothesis `nightly`, mutants, Schemathesis, all scans | reports | as above | as above |

| Test | Input | Expected |
|---|---|---|
| T5.01 | the planted finding of each job | found |
| T5.02 | an empty target for each scanner | the job fails ("0 scanned") |
| T5.03 | workflow files | all `uses:` are 40 hex characters or local; every container or service image has a digest; `permissions: {}` at top; no `secrets.`; no `pull_request_target` or `workflow_run`; no `self-hosted` runner (GitHub says they should almost never be used for public repositories, [secure use](https://docs.github.com/en/actions/reference/security/secure-use)); no `docker push`; no `curl \| sh` |
| T5.04 | SG1 to SG6: positive and negative files; clean `main` | found, not found; 0 |
| T5.05 | a suppression without owner or past its date; a finding past its deadline without a decision; a secret without one | fails each time |
| T5.06 | the SBOM | lists every package of the lock file |
| T5.07 | every tracked file | no 12-digit number that could be an account id, no key-id pattern, no e-mail address outside reserved example domains (one exception: the co-author address in CLAUDE.md), no file that `.gitignore` lists. In the job `secrets`, which has the whole history: every author and committer address ends in `noreply.github.com` or is `noreply@github.com` |

Own Semgrep rules: SG1 a route without `check()`; SG2 a database connection opened outside the tenant helper; SG3 a token decode that does not pin algorithms, audience and issuer; SG4 the tenant setting without the local flag; SG5 a request model that does not forbid extra fields; SG6 a credential or a whole event passed to a logger. Written from these sentences and tested on the positive and negative files. They are fitted to this code; the comparison on held-out faults shows how far.

`suppressions.yaml`: finding, reason, owner, expiry at most 90 days.

Evidence leaves CI as an artifact with its run URL; `make pull-evidence` downloads it and checks digest and commit. Artifact attestation is optional (30 minutes): on the Free, Pro and Team plans it needs a public repository ([GitHub](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)), and alone it gives build level 2 and no more ([GitHub](https://docs.github.com/en/actions/concepts/security/artifact-attestations)).

Scheduled workflows run only on the default branch and are disabled in a public repository after 60 days without activity.

## 8. M6: assurance

| Test | Input | Expected |
|---|---|---|
| T6.01 | SX01 to SX21 | as listed |
| T6.02 | SP1 to SP15, 5,000 cases nightly | hold |
| T6.03 | the 13 mutants of SPEC 12.2 | all die |
| T6.04 | RX01 to RX10; all 9 cells; residual never above inherent | as listed |
| T6.05 | trace example of SPEC 12.4 | as listed |
| T6.06 | `controls.yaml` | every CSF, 800-53 and ASVS identifier exists in the pinned files and is not withdrawn; `PR.AA-99` and `AC-3(99)` fail |
| T6.07 | evidence schema; `env: local`; digest recomputed | valid; never counts; equal to the vector of SPEC 12.1 |
| T6.08 | each check with its planted bad case of CONTROLS section 7 | caught; if made not to catch it, evidence is `error` |
| T6.09 | `out/` against a rebuild with the `now` and the evidence it names | identical |
| T6.10 | an expired exception | CI fails |
| T6.11 | policies | each statement has an id and `enforced_by` or UNENFORCED with a reason; at least one UNENFORCED per policy |
| T6.12 | `risks.yaml` with a field `residual` | fails |
| T6.13 | `results/rows.csv` | 27 rows and PAIR1, each with a status; VOID rows printed |
| T6.14 | scanner database 60 days old | `error` (dies on EB2) |
| T6.15 | images in the compose file against the scan list | equal (dies on EB3) |
| T6.16 | a copy with the tail cut and the head row rewritten | found (dies on EB1) |
| T6.17 `lab` | C07 live: each rule's attack and look-alike on today's build; each source paused 65 s | fires, quiet, silence |
| T6.18 `lab` | C02 live: catalog; two tenants on one connection | holds; turns red under DR1 and W03; still red after the undo in the same lab, clean in a new one (SPEC 12.1) |
| T6.19 `lab` | C08: approved, not approved, approval check unavailable | as in SPEC 13.1 |
| T6.20 | quick table (SPEC 11.7): a results file with one seed per row; one with two seeds for a row; one that mixes quick and full rows; a quick row whose seed is not 11; a repeated run with another seed | label "one seed per row" in the heading, k of 1 in the cells, no interval, no percentage, no median and no p anywhere in the output; the other four are refused with exit code 65 |

## 9. M7 and M8: release and drill

| Test | Input | Expected |
|---|---|---|
| T7.01 (later, with the drill) | drill: commit order | hash of the truth before the report, report before the unsealing |
| T7.02 | the score example of GOVERNANCE 6.3 | as listed |
| T7.03 (later, with the drill) | `reports/IR-01.md` | all sections; three separate times; every evidence file exists with its hash |
| T7.04 | a fresh clone in an empty folder, and the CI checkout | the quick start commands of the README pass |
| T7.05 | README numbers | equal `results/`; no number without a command |
| T7.06 | words of EVALUATION section 12 | none in the release text, none in README outside "What it does not claim"; in docs only where a sentence says no (the allowed lines are listed in the test) |
| T7.07 | five control checks performed again from the written procedure alone, in a session that has not seen the check code, on a clone, for controls that need no lab (C01, C03, C04, C09); a person may do it later, unclaimed until then | results and differences printed |

## 10. Modules

| Test | Module | Must hold |
|---|---|---|
| TA.01 to TA.06 | A | realm as code; refresh rotation; reuse ends the family, same-second case included; login limits; second factor reaches `amr`; the password grant exists only in the lab realm and a test fails if it is in the main one |
| TB.01 to TB.08 | B | 12 obedient cases; fuzzer with AG1 to AG5 on `main`; each weak agent caught; confirmation used once, by the same person, with the same hash; argument vector; links removed; step limit; schema |
| TC.01 to TC.05 | C | PX01 to PX09; plan, apply, verify, undo; undo after 3,600 s; fourth automatic action refused; frame-the-victim test |
| TD.01 to TD.05 | D | 25 auditd rules load; join of records; seven days with every gap explained; `scenarios/atomic-exclusions.yaml` is older than the draw, no drawn test breaks it, and each drawn Atomic test is given one cause; give-aways removed from Stratus logs |
| TE.01 to TE.07 | E | preflight refuses 10 wrong accounts and profiles and prints no account id, ARN or user name; 12 forbidden calls denied; IX01 to IX15; V1 to V3; an unparseable infrastructure file fails the job; zero resources after teardown; bill recorded |
| TF.01 to TF.04 | F | VX01 to VX05; leakage property; version mix refused; planted answer found |
| TG.01 | G | per add-on, written when it is chosen |

## 11. Done means

A milestone is done when its tests pass from a fresh clone and in CI, and the lines "Done when" of PLAN are checked one by one, each with the command and its last line of output in LOG.md. What was not checked is listed beside it.
