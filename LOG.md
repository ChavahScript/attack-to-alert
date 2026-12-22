# Engineering log

Newest entry at the bottom. Written on the day. Only what is true. A number stands with the command that printed it. No personal details, serial numbers, network names or account ids.

## Template

```text
### YYYY-MM-DD  task Mx.y
Changed:
Ran (command -> last line of output):
Numbers (value, command):
Found and fixed:
Not checked:
Open questions:
```

Session line, written by the owner when a lab was started:

```text
ROE  YYYY-MM-DD  window ok: yes|no  network: offline|private  tunnels: none|...  weak build: none|row  stopped by: time|owner|rule ...
```

Freezes and openings:

```text
FREEZE   YYYY-MM-DD  name: tests-freeze-1 | budget-1 | rules-freeze-1 | tests-freeze-2  hash:  where:
HELDOUT  YYYY-MM-DD  set:  hashes:  session record hash:
OPENED   YYYY-MM-DD  set:  hash of rules and engine:  by command:
```

Faults found by fuzzing, comparison, review, a held-out row or an outside attack:

```text
FAULT  YYYY-MM-DD  found by:  smallest input:  cause:  fixed in:  test added:
```

## Entries

### 2026-12-01  before M0

Changed: first repository state. The specification and its companion documents were drafted on Nov 30, 2026. On Dec 1 they were checked against primary sources and the worked examples were recomputed. The documents were then put into their public form; the quick table (SPEC 11.7) was added and offline became the default for lab runs.

Recomputed and equal, with separate scratch programs outside this repository: GX01 to GX60, LX01 to LX12, TX01 to TX32, KX01 to KX09, HX01 to HX12, the authorization counts (110,592 cases, 480 allowed), all MAC, hash and digest vectors, DX01 to DX21 and DX25 to DX28, the MX and CX rows, SX, RX, VX and trace examples, the statistics of SPEC 11.5, the sums of rows. The hashes of DATA-AND-TOOLS section 1 from new downloads (RSigma: the release page and an earlier copy). Every ATT&CK, ATLAS, CWE, CSF, SP 800-53, ASVS and OWASP identifier. Row security on a throwaway PostgreSQL 16.13. RSigma 0.28.0 and pySigma on the matcher, condition and window rows.

Found and fixed, first check: the scaffold (`uv sync` failed with `--package`); exit codes through make; a token of the wrong client in S04 a; a containment measure that counted any refusal; a changed digest counted as noticed evidence; a drift that could never be cleared; control alerts before the attack counted as false; sources without a place for their events; an audit deletion after reading that nobody would see; a contradiction between list queries and row security; a planted bad case that could not tell EB1 from a working check; an evasion measure on a build that refuses nothing; an insert with an empty tenant; one shared group on a flood; a bucket-policy call and an RCP in the AWS stage; a presigned-link scenario AWS already stops; the order of the outside attacks and the freeze; weak builds said to run unattended.

Found and fixed, second check (safety, law, wording): a signed scope could name any private network, any limit and any window (now ceilings, GX53 to GX60); an image without a build name passed the interlock; the development profile had no lint (CL13); nothing tested the way out of the lab, the watchdog or the kill file; the network question could be answered by a pipe; 18 runs of the outside attacks are 6 attacks, so intervals count attacks.

Checked by a scratch script: every relative link, anchor, section reference and test id of the public files resolves (0 broken); every row of the guard, interlock, token, key, authorization, matcher, condition, engine, hit, status, residual, path-finder, policy and coverage tables is byte for byte the one that was recomputed (LU2 lost a remark about this machine).

Not checked by anyone: anything that needs Docker (Docker Desktop's isolated gateway mode, the database container with all capabilities dropped, the volume path of version 18); row security on PostgreSQL 18; DX22 to DX24, LX13 to LX15, KX10 and KX11 by a second program; CAM-LDS sizes; the AgentDojo counts; the list in docs/DATA-AND-TOOLS.md section 9; the time estimate of the quick table; anything in AWS or on GitHub's side.

Built: nothing. Measured: nothing. The rules of engagement are not signed, so nothing may be attacked.

Open questions: whether the deny rules of T0.14 are in place before the first build session; docs/DATA-AND-TOOLS.md section 9.

### 2026-12-01  M0 to M7, the parts that need no lab

Changed: everything below `payables/`, `engine/`, `assurance/`, `harness/` and the rest was built on this day from the specification, by separate sessions ([docs/AGENT-WORKFLOW.md](docs/AGENT-WORKFLOW.md) section 2), and integrated. The rules of engagement are not signed. No lab, no weak build and no drift was started; patched trees ran in process, in temporary copies, on databases that were dropped again.

Ran on this Mac, shared with other work (load average 15 to 50, so no time is a measurement):

| Command | Last line |
|---|---|
| `make test` | 2677 passed, 9 skipped (the scanners and pySigma are not in the default environment) |
| `uv run pytest -q -m "db and not slow"` with `make dev-up` | 503 passed |
| `uv run pytest -q -m "slow and db" --hypothesis-profile=ci` (T1.25 with 2,000 cases, whole runs in one process) | 22 passed, 1 skipped (it needs the tree of a row) |
| `make lint`, `make types` | All checks passed; no issues found in 141 source files |
| `make threats` | 32 rows; S 6, T 12, R 4, I 8, D 4, E 10; 0 problems |
| `make kill-matrix` at d895d0d | 18 of 18 patches killed by their named tests; 43 test functions on each of 19 trees; no database, copy or listener left |
| `make mutants` at 2acd692 | 324 mutants; 319 killed, 5 survived (all explained) |
| `make engine-oracle` at a8368e8 | 60,000 streams, 128,256 firing points, 0 differences; 3,198 points known only after backfill |
| `uv run pytest -q tests/engine/test_properties.py --hypothesis-profile=nightly --hypothesis-show-statistics` at 1940a0f | 16 passed; 13 properties with 5,000 passing cases each, 0 failing |
| `make engine-diff` | `results/engine-diff.json` made again byte for byte |
| `uv run --group engine-diff pytest -q tests/engine/test_others.py` | 25 passed |
| `make measure` at f29ff82 | 110,592 cases, 0 mismatches, 480 allowed; engine mutants 13 of 13, status mutants 13 of 13; 2,686 unit and 526 database tests collected; 137 of 143 test ids of TESTING carried by a test |
| `make rehearse` at f29ff82 | 17 of 17 rows ran in one process, 16 as weak/meta.yaml expects |
| `python -m tools.scanner_compare` at 2acd692 | own rules: 5 for the right reason, 10 missed of 15; 0 findings on the clean tree |
| `python -m assurance.scan self-test` and `run` for semgrep-own, secrets, workflows, deps-pip-audit | planted finding found and empty target refused, four times; 45 files 0 findings, 95 commits 6 findings (three decided), 3 workflow files 0, 61 packages 0 |
| `python -m assurance.triage` on these | 3 documents, 6 of 6 findings read, 0 problems |
| `uv run pytest -q -m lab tests/interlock/test_lab_up.py` (T0.11, with `docker` replaced by a program of the test) | 22 passed |
| `bash lab/weak.sh C01.F1`, `make row ROW=C03.F2 QUICK=1`, `bash lab/lab_up.sh`, each without scope or terminal | exit codes 75, 78, 75 (LU5) |
| the lab probes of C01, C02, C05, C07 in the container of the fixed development build | facts as expected, no row of another tenant |
| `python -m tools.fresh_clone` (T7.04), from an empty folder at 00119f3 and again at 94eda22 | 11 of 11 commands exit 0: setup; test 2642 passed, 39 skipped (no catalogs yet); lint, types, threats; verify-sources 12 sources, 0 problems; rules-check 309 passed; dev-up; row-security; test-db 524 passed, 2 skipped; kill-matrix 18 of 18; rehearse 17 rows, 16 as expected; dev-down |

Found and fixed at the integration:

FAULT  2026-12-01  found by: T1.15, a test of another session  smallest input: a key made 600 s ago, one token, a rotation  cause: old keys were dropped before the last one got its end  fixed in: bac490c  test added: was there, expected to fail
FAULT  2026-12-01  found by: T0.10  smallest input: a development service with `build` and no build name  cause: only named builds were compared with `main`  fixed in: 06f2681  test added: was there, expected to fail
FAULT  2026-12-01  found by: T1.14  smallest input: a key set answered one byte each half second  cause: the timeout was for each read  fixed in: 5828aa1  test added: was there, expected to fail
FAULT  2026-12-01  found by: the database tests with `make dev-up`, as the README says  smallest input: any row of T6.08 in a copy  cause: the copy had no way to the development database  fixed in: 93be33e  test added: the test itself
FAULT  2026-12-01  found by: `make types` without the group engine-diff  smallest input: the module `sigma`  cause: six of fifteen folders were checked, and one import was optional  fixed in: f575bfd
FAULT  2026-12-01  found by: reading  smallest input: the second run of `make rows`  cause: `weak.sh` wants a clean tree, and the first run writes results  fixed in: 554eea6
FAULT  2026-12-01  found by: reading  smallest input: the twin of C05.F1  cause: the checks of a row run in a copy that has no `lab/run`, so C05 and C07 were red on the fixed build and every such row VOID  fixed in: 554eea6, 0569c95  test added: test_the_checks_of_a_copy_see_what_the_lab_writes
FAULT  2026-12-01  found by: reading  smallest input: the check of C07 while people work  cause: a paused API fails the challenge, which the rules treat as a reason to stop  fixed in: 554eea6 (SPEC 11.1: people stop before the checks)  test added: test_the_people_stop_after_the_result_and_before_the_checks
FAULT  2026-12-01  found by: reading  smallest input: people that end after one request  cause: nobody looked at their exit code  fixed in: 554eea6  test added: test_benign_traffic_that_broke_makes_the_run_void
FAULT  2026-12-01  found by: whole runs in one process  smallest input: the look-alike of S03, two hours  cause: more than 2,000 requests in one run  fixed in: 5be16cd (SCENARIOS S03: 20 minutes; the actor is the clerk of t1, as the steps always had it)
FAULT  2026-12-01  found by: whole runs in one process  smallest input: the probe after C03.F2  cause: the probe had another user agent than the attack, which is what R08 looks for  fixed in: 7d76425  test added: test_the_probe_is_one_fixed_request_every_two_seconds
FAULT  2026-12-01  found by: reading  smallest input: C06.F2  cause: the database makes its schema from files of the host and not of the weak image, so W10 was never there  fixed in: d1c9b20 (SPEC 4.1, 4.6)
FAULT  2026-12-01  found by: reading  smallest input: `make stop` in the middle of `make rows`  cause: the next run began  fixed in: 545f4bf  test added: test_rows_stop_at_the_kill_file
FAULT  2026-12-01  found by: reading  smallest input: C09.F4  cause: nothing ran rows without a lab, and the age of a finding cannot be read in an export without history  fixed in: 554eea6  test added: test_the_rows_without_an_attack_run_their_checks_only
FAULT  2026-12-01  found by: `make rehearse`, one run of C04.F1 in eight ended with a wrong exit code  smallest input: a run that cannot be contained, twice at once  cause: the probe of the rehearsal was still waiting when the program ended  fixed in: "End every process of a rehearsal"; not seen again in 12 runs
FAULT  2026-12-01  found by: reading  smallest input: a drift row on a Mac that has slept  cause: the time of a drift is read on the machine and the time of an alert in Docker's virtual machine  fixed in: "Refuse a run when the containers have another clock" (SPEC 11.1)  test added: test_a_run_needs_one_clock
FAULT  2026-12-01  found by: `make verify-sources` after the tests  smallest input: a file below `scenarios/__pycache__/`  cause: every file of a folder was read as text  fixed in: with this entry  test added: test_t0_13_files_that_python_writes_by_itself_are_no_fault

Specification changed, with the reason beside it in the commit: SPEC 4.1 and 4.6 (a row that changes the schema, checks made again after a weak start), 11.1 (people stop before the checks; rows without a lab), 17 (commands that exist); SCENARIOS S03; GOVERNANCE 7 and CONTROLS 4 (what a held-out session gets is now a positive list, shorter than before); TESTING T0.14 (the deny rules are a file that the owner puts in place).

Not checked: everything in [docs/LAB-RUNBOOK.md](docs/LAB-RUNBOOK.md) section 10, last line. Nothing has run on GitHub. osv-scanner, Grype, Syft in a job, the stock Semgrep packs and CodeQL did not run here. `make bench-audit` was not run: the machine was busy.

Open: the lab, the review, the freezes and the held-out sessions, in the order of docs/PLAN.md section 11.

### 2026-12-01  review of the code: correctness and safety

A session that did not build the code read SPEC beside the guard, the interlock, the token verifier, the authorization, the engine, the status function and the held-out commands, and tried to break them. In process and on throwaway git folders only; no lab, weak build, drift or attack run was started. Each fault below got a test that failed first.

FAULT  2026-12-01  found by: review  smallest input: a correlation whose alias names the field as a list, `aliases: {person: {step_1: [actor_uid], step_2: actor_uid}}`  cause: the field of an alias was not checked to be a text, so `load_rules` stopped on a TypeError instead of refusing one rule (SPEC 10.1)  fixed in: "Refuse an alias whose field is not a text"  test added: test_t4_15[alias-field-list], [alias-field-map]
FAULT  2026-12-01  found by: review  smallest input: a held-out patch whose header reads `--- "a/roe/guard.py"`, or `--- x/roe/guard.py`, or `--- a/ROE/guard.py`; `git apply --check` applies each of them to `roe/guard.py` on this Mac  cause: the form check took the paths with a pattern of its own, while git drops the first part of a name whatever it is, reads a quoted name as C text, and the file system does not tell capitals apart; the same pattern read a removed line `-- x` as the name of a file and did not count it  fixed in: "Read the paths of a held-out patch as git reads them"  test added: test_a_patch_that_is_not_usable (eight cases), test_a_removed_line_with_two_dashes_is_one_change_and_no_name
FAULT  2026-12-01  found by: review  smallest input: a held-out patch of `payables/boot.py`  cause: the file that asks the boot interlock and watches the kill file in every container (SPEC 4.3, 3.5) was open to held-out patches; it is now closed like `lab/` and `roe/`, and the brief of the rows says so  fixed in: "Read the paths of a held-out patch as git reads them"  test added: test_a_patch_that_is_not_usable[payables/boot.py]
FAULT  2026-12-01  found by: review  smallest input: `tools.heldout hash outside` before `rules-freeze-1`, the tag, then the list committed, or written again for a changed file and committed, after the tag; `deliver outside` copied the set in  cause: delivery checked that the list was committed and unchanged since HEAD, not that it was in the release, although SPEC 11.6 has the hash of the outside attacks committed before it  fixed in: "Deliver the outside set only against the list in the release"  test added: test_the_outside_list_is_in_the_release_before_its_files_come_in, test_an_outside_list_written_again_after_the_release_is_refused, test_an_outside_list_committed_before_the_release_is_delivered

Ran (command -> last line of output): `uv run pytest -q -m unit` -> 2693 passed, 9 skipped; `make lint`, `make types` -> all checks passed, no issues in 141 source files. The database, lab and owner-only tests were not run.

Open after the review, not changed because a test of them needs the owner, a lab script or a decision: `lab/dev_up.sh` and `lab/lab_up.sh` build `a2a-app:main` from the working tree, clean or not, so a patch left in the tree would run as `main` on 127.0.0.1:8000; `lab/lab_up.sh` takes `A2A_IMAGE` and `A2A_MIGRATIONS` from the calling shell for the start that should be the fixed build; LU5 in `lab/lab_up.sh` takes an owner of spaces and does not ask the guard's own rule 1 (GX60); `lab/weak.sh` builds with the `lab/Dockerfile` of the patched tree, which a held-out C09 row may change, and C09 rows need no image; a held-out patch of `migrations/` is not held to the words that a `sql` row may not use; `evalkit/opening.py` reads `scenarios/outside.sha256` from the working tree and not as committed; the brief of the rows lets C09 change `uv.lock`, the form check does not.

### 2026-12-01  review of claims, reproducibility and presentation

A session that had built nothing read the repository as pushed (2dc5f84), this log, the history and the CI runs, and none of the records of the building sessions ([docs/AGENT-WORKFLOW.md](docs/AGENT-WORKFLOW.md) section 5.5). No lab, weak build, drift or attack run was started. The fixed build ran on 127.0.0.1 from clones in a folder outside the repository and was stopped each time: at 2dc5f84, and at aefafa4 and 7d76425 to run a number of section 5.2 again.

Changed: README (results, what is not claimed and the quick start come first; the catalogs are fetched before the tests; three counts say what they leave out; the scanner command runs through `uv run`), `tools/readme.py` and `tests/ci/test_readme.py` (a command beside a number is a target of the Makefile or starts with `uv run`), docs/AGENT-WORKFLOW.md (the owner's part as it is, both reviews, isolation and its limits, section 5.5), docs/PLAN.md (the CI runs, CodeQL, the reviews), docs/THREAT-MODEL.md and `.github/workflows/ci.yml` (two sentences that read as manual work). Nothing in `results/` was written again.

Ran on this Mac, shared with other work (load average 5 to 48, so no time is a measurement), in fresh clones of 2dc5f84:

| Command | Last line |
|---|---|
| `uv run python -m tools.fresh_clone FOLDER` (T7.04) | 11 of 11 commands exit 0: test 2647 passed, 39 skipped (no catalogs yet); lint, types, threats; verify-sources 12 sources, 0 problems; rules-check 309 passed; dev-up; row-security; test-db 524 passed, 2 skipped; kill-matrix 18 of 18; rehearse 17 rows, 16 as expected; dev-down; changed files in the clone: `results/rehearsal.csv` |
| `make test` after `make verify-sources` and `make engine-diff` (catalogs, RSigma and pySigma there) | 2677 passed, 9 skipped |
| `uv run python -m tools.fresh_clone FOLDER` at fe63304, the quick start without Docker, catalogs first | test 2669 passed, 33 skipped (24 need RSigma or pySigma, 6 a scanner, 2 the database, 1 the nightly profile); rules-check 312 passed; changed files in the clone: none. The message of 3556381 gives 2677 passed, 9 skipped for this order: that run had RSigma and pySigma already |
| `make engine-oracle` | 60,000 streams, 128,256 firing points, 0 differences; `results/engine-oracle.json` equal but for its commit |
| `make engine-diff` (RSigma fetched by the command) | `results/engine-diff.json` equal byte for byte, at 2dc5f84 |
| `uv run --locked --group engine-diff pytest -q tests/engine/test_others.py` | 25 passed |
| `uv run --locked pytest -q tests/engine/test_properties.py --hypothesis-profile=nightly --hypothesis-show-statistics` | 16 passed; 13 properties with 5,000 passing cases each, 0 failing |
| `make kill-matrix` | 18 of 18 patches killed by their named tests; `results/kill-matrix.csv` the same lines |
| `make rehearse` | `results/rehearsal.csv` equal but for its commit column |
| `make mutants` | 324 mutants; 319 killed, 5 survived; `results/mutants.md` the same |
| `make measure` with `make dev-up` | `results/measured.json` equal but for its commit and date |
| `make loc` | sum of the single modules 1315 |
| `make rehearse` at aefafa4, the commit before 7d76425 | 17 of 17 rows ran in one process, 9 as weak/meta.yaml expects; R08 opened beyond the expectation in C01.F2, C02.F2, C02.F3, C03.F1, C03.F2, C04.F1, C04.F2 |
| `uv run python -m tools.rehearse --only C02.F2,PAIR1,C01.F2` at 7d76425 | 3 of 3 rows ran in one process, 2 as weak/meta.yaml expects (C01.F2 as at 2dc5f84) |

CI on GitHub. The entry above says that nothing had run there; two runs had: `ci` 46749927785 at 7d7d40f failed (0 tests collected against a floor of 1, before any test file existed) and `ci` 46751445920 at dda0a86 was green. At 2dc5f84 (pushed Dec 1, 20:04): `ci` 46784261222 green: unit 2647 passed, 39 skipped, 2686 collected against a floor of 2500; db 503 passed; kill-matrix "commit 2dc5f843a6bd, 43 test functions on each tree", "18 of 18 patches killed by their named tests"; rules 309 passed; lint, types (141 source files), threats clean. `scan` 46784261166 green; triage "9 documents, 339 of 339 findings read, 0 problems": semgrep-own 45 files, 0 findings; semgrep-stock 298 files, 6; gitleaks 8.30.1 109 commits, 6; zizmor 3 workflow files, 0; pip-audit 2.10.1 and osv-scanner 2.7.1 61 packages, 0 each; Grype 0.122.1 (database of Dec 1) 226 findings over 113 components of `a2a-app:main`, 101 over 58 of `postgres:18-alpine`, 0 on `uv.lock`. `nightly` has not run.

Searched: tracked files with `git grep` for names, e-mail addresses, home paths, host names, account ids and the owner's other products: none (the one home path is the test value `/Users/somebody` of CL12). The whole history with `git log -p --all` for keys, tokens, private keys, JWTs and 12-digit numbers: none outside the planted test values, which are what gitleaks reports and `suppressions.yaml` decides. Every author and committer address is a GitHub noreply address; the author field comes from the repository's git config, and only a rewrite of history, the owner's decision, could change it. Commit messages and tracked files for words about who wrote what: none.

FAULT  2026-12-01  found by: review of claims  smallest input: `python -m tools.scanner_compare`, pasted from the results table  cause: `tools/readme.py` printed a bare python, which is whatever comes first on the path  fixed in: bbeffac  test added: test_t7_05_every_command_runs_as_written

Found and fixed in the documents: section 5.5 of docs/AGENT-WORKFLOW.md, items 2 to 10. Among them: a fresh clone skipped 30 identifier tests because `make test` came before `make verify-sources`; the owner was said to decide merges; "7 of 17 rows" had no command; `results/engine-diff.json` had no commit in this log (it is 2dc5f84 now, above).

Not checked: `uv run python -m tools.scanner_compare` (needs Semgrep in `scratch/scanners`); the nightly workflow; CodeQL (code scanning is not switched on); `make bench-audit`; anything of the lab.

Open: `results/measured.json` writes `"of": "14 routes", "passed": 1` for the three layer tests, which reads as 1 of 14 (the label is made by `tools/measure.py`); the decisions of `suppressions.yaml` and the Grype findings wait for the owner; the author field of the commits.

CI at 1fbac03, with the commits of both reviews: `ci` 46789048571 green (unit 2663 passed, 39 skipped, 2702 collected against a floor of 2500; db 503 passed; kill-matrix "commit 1fbac03b05a6, 43 test functions on each tree", "18 of 18 patches killed by their named tests"); `scan` 46789048396 green (gitleaks 123 commits, 6 findings; Grype 226 and 101 as before; triage "9 documents, 339 of 339 findings read, 0 problems").

### 2026-12-02  Kubernetes for the fixed build (Helm chart, kind smoke run)
Changed: `deploy/helm/a2a-payables/` (API, token issuer, PostgreSQL; copies of `migrations/` in `files/`), `deploy/kind/kind-config.yaml`, `scripts/k8s_smoke.sh`, `tools/k8s_smoke.py`, `tests/deploy/`, the marker `k8s`, the targets `chart-test`, `kind-smoke`, `kind-clean`, the jobs `chart` and `kind` of `ci`, one row of the results table. The answer keys are the existing tests of `tests/api` and `tests/security` and the existing programs (`payables.seed`, `lab/Dockerfile`, `lab/compose.yaml`); the tests of `tests/deploy/` were written for this change by the same session as the chart, there is no separate test writer for this work.
Not started: any weak build, drift, lab or attack run, or any AWS command. The cluster is the script's own (`kind create cluster --kubeconfig` into a temporary file, so that no other kube context is touched) and is deleted by the script; host ports 5432 and 5434 are not used.
Ran (command -> last line of output):
- `make chart-test` -> 12 passed, 3304 deselected (after `helm lint --strict`: 1 chart(s) linted, 0 chart(s) failed)
- `make test` -> 2704 passed, 9 skipped; `make test-db` with `make dev-up` -> 526 passed, 2 skipped; `make lint`, `make types` clean
- `make kind-smoke` -> 10 of 10 checks passed (first run, with image and node downloads: 105 s; later runs about 55 s wall); `results/k8s_smoke.json` is the run at 450d37f
- the same script with `K8S_SMOKE_HELM_ARGS="--set networkPolicy.enabled=false"` -> 9 of 10 checks passed: K10 failed with "api pod connects: True; issuer pod connects: True" (the check can fail; kept here, not in `results/`)
Found and fixed on the way: a first run of the script died on `--release` (an argument added to the script and not to the tool); fixed before the committed run. The image prints `interlock: build main: no_lab_key, route_v4` in the pods, as in the development profile: the build file says `main`, so the interlock lets it start (lab/interlock.py `must_exit`).
Not done / open: the jobs `chart` and `kind` have not run on GitHub (nothing was pushed), so CI time of the kind job is `[X]`; its timeout is 12 minutes. kubectl 1.34 on this machine against the node of Kubernetes 1.37 is more than one minor version apart (works, outside the supported skew). The kind job relies on kind, helm and kubectl that the runner image carries.

### 2026-12-02  Review of the Kubernetes work (450d37f, 5b1162f), separate session
Ran (command -> last line of output):
- `K8S_SMOKE_OUT=<scratch>/k8s_smoke.json make kind-smoke` -> 10 of 10 checks passed, same observations as `results/k8s_smoke.json`; 60.25 s wall (`time -p`), image already built
- the same with `K8S_SMOKE_HELM_ARGS="--set networkPolicy.enabled=false"` -> 9 of 10 checks passed, K10 "api pod connects: True; issuer pod connects: True", exit code 2
- `make chart-test` -> 12 passed, 3304 deselected; `make test` -> 2704 passed, 9 skipped; `make lint`, `make types` clean; `pytest tests/ci` -> 127 passed, 6 skipped; `python -m tools.readme --check` -> exit 0
- `pytest -m db tests/deploy` with `make dev-up` -> 2 passed; `make dev-down` afterwards
Fixed: `docs/AGENT-WORKFLOW.md` did not say that `tests/deploy/` comes from the same session as the chart (its rule 3.2 says tests come from another session); a row now says so.
Open: both commits carry a `Co-Authored-By` trailer, which the commit rule of the build contract no longer allows; history is not rewritten here. The wall time "about 55 s" above is a rough figure; this run took 60 s. The upgrade path of the generated secret (`lookup`) was not run: the smoke run installs once. After the run, the images `a2a-app:k8s-smoke` and `kindest/node` (1.3 GB) stay in Docker; no container or cluster runs.

### 2026-12-02  Commit messages edited
Changed: commit messages were edited on 2026-12-02 (message text only: every tree, date and author is unchanged), so every commit id changed. Commit ids cited before that date, in this log, docs/ and results files, map to their new ids in [docs/commit-map.csv](docs/commit-map.csv) (old,new; full ids). CLAUDE.md now says commit messages carry no co-author line. This closes the open trailer item of the Kubernetes review above.
Ran: `git filter-repo --message-callback` (message text only) -> HEAD tree identical before and after.

### 2026-12-22  repository made public (M3, the two boxes before publication)
Changed: docs/PLAN.md, the two boxes of M3 that had to be done before publication are ticked, each with what was checked. The visibility of the repository changed to public; private vulnerability reporting is on.
Ran (command -> last line of output): `uv run pytest tests/ci/test_tracked.py -q` -> `15 passed in 0.69s`; the `secrets` job of `scan`, run of 2026-12-20, over the whole history -> passed; `gh api graphql` with `packages(first:1){ totalCount }` for the account and the esque-tech organization -> 0 and 0; `gh repo edit ChavahScript/attack-to-alert --visibility public --accept-visibility-change-consequences` -> done; `gh api -X PUT repos/ChavahScript/attack-to-alert/private-vulnerability-reporting` -> `HTTP/2.0 204 No Content`.
Numbers (value, command): 15 tests (T5.07, every tracked file); 0 container packages (GraphQL `packages.totalCount`, account and organization); 0 workflows that log in to or push to a registry (`grep -l` over `.github/workflows/*.yml`).
Found and fixed: nothing.
Not checked: registries other than GitHub's; the lab (RULES-OF-ENGAGEMENT section 1 is not signed, no lab was started, the table is still `[X]`).
Open questions: none.
