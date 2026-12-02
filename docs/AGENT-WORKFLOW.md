# Engineering workflow

How this repository is made: by separate coding-agent sessions with narrow tasks, a specification they all work from, and checks that do not depend on any single session being right. The repository's owner specified the work, decides what is merged and answers for the code. This file says which parts of the method have been used, what they found, and which are still planned. State: Dec 1, 2026, after the first integration; no lab has been started.

## 1. Why separate sessions

A single session that writes the rule, the code and the test makes the same mistake three times and reports green. The method here puts something between every claim and the session that makes it: a written rule, a test by another session, a second implementation, a planted fault, or a set it has never seen. Sessions share a model family, so they can share a blind spot. That limit is named in section 6 and not argued away.

## 2. Roles

| Role | Gets | Must not see | Delivers | State |
|---|---|---|---|---|
| Specification | the idea, public sources | | [SPEC](SPEC.md) and its companions, with vectors | done, Nov 30 |
| Source and vector checker | the documents, primary sources | | vectors recomputed with its own programs, corrections | done, Dec 1 |
| Safety, law and wording checker | the documents | | corrections, new refusal rows | done, Dec 1 |
| Implementer: target, lab files, collector, containment | SPEC, the published interfaces | `tests/`; held-out files | modules with scratch checks | done, Dec 1 |
| Implementer: guard, interlock, tokens, authorization | the same | `tests/` | four pure modules | done, Dec 1 |
| Second implementer: oracle, rules, fixtures, matcher and parser tests | SPEC 10 | every streaming module of `engine/` | the meaning of a rule without state, 12 rules, 24 fixtures | done, Dec 1, committed before any other file of the engine |
| Implementer: engine | SPEC 10, the interface of the oracle | `engine/oracle.py` | matcher, parser, windows, absence, stream, replay | done, Dec 1 |
| Test writer | SPEC, TESTING, the interfaces | the code under test | tests of guard, interlock, tokens, authorization (with the second allow table), target, events | done, Dec 1 |
| Weakness and scenario writer | SPEC 8 and 11, CONTROLS, SCENARIOS | | 18 patches with expectations written first, killers, kill matrix, attacks with twins, harness, witness | done, Dec 1 |
| Assurance writer | SPEC 12, CONTROLS, GOVERNANCE | | checks with planted bad cases, status, matrix, scanner jobs | done, Dec 1 |
| Integrator | everything above, all reports | held-out files; the signed scope | one green tree, whole runs in one process, the owner's runbook, what is missing | done, Dec 1 (this state) |
| Held-out sessions: rows, F5 rows, outside attacks | the folder that `tools.heldout export` makes ([GOVERNANCE](GOVERNANCE.md) section 7) | tests, rules, engine, assurance, `weak/`, every document | files, hash first | planned; the commands exist and are tested, no session was started |
| Adversarial reviewer | a diff and the specification | the implementer's reasoning | at most ten findings with a failing input each | planned |
| Owner | everything | held-out files before a freeze | scope and signature, every weak build, drift and attack run, risk acceptance, merges | continuous |

A session that reviews did not write what it reviews. Instructions to all of them: [../CLAUDE.md](../CLAUDE.md).

## 3. Rules that keep the checks independent

1. **Specification first.** Every rule has a number, every number an example with an expected value. Code and tests cite it. A disagreement is decided in the specification, in the same commit as the fix.
2. **Tests by another session than the code.** Written from SPEC and TESTING. A test may not be derived from what the code happens to return. What the code did not do was kept as a test that is expected to fail, with the section it breaks, until somebody had decided who was wrong.
3. **Independent second implementations.** The streaming engine against a slow oracle that was written first and has no state (SPEC 10.6); the authorization function against a table of 110,592 cases that was written separately (SPEC 7.6); RSigma and pySigma as engines by others.
4. **Mutation checks.** A weakness is a patch and must be killed by a named test (SPEC 8.3); generated mutants of the authorization module, 13 planted mutants of the engine, 13 of the status function. A survivor is explained in writing or is a missing test.
5. **Checks that must fail once.** Every evidence check first meets a planted bad case; every scanner must prove that it looked at something (SPEC 12.5, TESTING 7).
6. **Held-out sets, hash first.** Section 4.
7. **Adversarial review.** A finding needs a file, a line, an input and the rule it breaks. A finding without a failing input is a question. Each accepted finding becomes a test that fails before the fix.
8. **Frozen numbers.** Budget, seeds and the meaning of a hit are fixed before the first run. Failed and VOID runs stay in the results.
9. **Safety is not delegated.** Guard, interlocks and lint are code with their own tests; starting anything weak stays with the owner ([../RULES-OF-ENGAGEMENT.md](../RULES-OF-ENGAGEMENT.md)).

## 4. Held-out sets: mechanics

| Set | Session starts after | Input | Hash committed | Files copied in | Opened |
|---|---|---|---|---|---|
| nine held-out rows, six of them | `tests-freeze-1` | brief, control sentences, class names, OpenAPI document, the source of the running system and nothing else | before delivery | after `tests-freeze-2` | once, in the row run |
| the three F5 rows | `tests-freeze-2` | the same, and the three check files without their planted bad cases | before delivery | after the hash | once, in the row run |
| outside attacks O1 | `tests-freeze-1` | brief with one sentence of goal per attack, OpenAPI document, people and roles | before `rules-freeze-1` | after that release | once, by `make eval SET=outside`, which refuses when a frozen file changed |

Each set has its own session, in an empty folder outside the repository, without network and without memory of this project. The folder holds only the exported input. `python -m tools.heldout` makes the folder, takes the hashes, refuses early or changed files (exit code 77), checks their form and shows them to the owner; `tests/weak/test_heldout.py` tests the refusals. The session record is kept, and its hash is committed with the files. If the record shows that anything else was read, the set is printed as "not held out". Before anything runs, the owner reads every line. The result is called "held out (written separately, hash first)".

## 5. Evidence

### 5.1 Done: the specification was attacked before any code existed

| What | Result | Where to look |
|---|---|---|
| expected values recomputed by programs written separately from the first ones | guard rows GX01 to GX60 with 0 differences; authorization counts equal in three programs (110,592 cases, 480 allowed); every MAC, hash and digest vector equal | [SPEC](SPEC.md) 3.4, 7.6, 9.3, 12.1; [LOG](../LOG.md) Dec 1 |
| engine rows run through two engines by others | DX01 to DX05, DX08 to DX13 and DX31 through RSigma 0.28.0 (same answers); part of them through pySigma's SQLite backend (same, except the tie DX10); every difference found in matching and parsing is written down | SPEC 10.10, 10.11 |
| first check | 18 entries in the log, among them a measure that counted a changed file as noticed evidence, a drift that could never be cleared, a bad case that could not fail, and an insert with an empty tenant that row security accepts | LOG Dec 1; SPEC 5.2, 11.4, 12.1 |
| second check | a signed scope could widen its own limits; an unlabelled image passed the interlock; a question for a person could be answered by a pipe; 18 runs were about to be reported as 18 attacks | SPEC 3.2, 4.3, 4.5; EVALUATION 4 |
| links, section references and anchors | checked by script | LOG Dec 1 |

The recomputing programs were scratch work and are not in this repository. Every value they confirmed is in SPEC and becomes a test, so it can be computed again from a clone.

### 5.2 Done: two sessions did not agree, or a check found something

Each line is in [LOG](../LOG.md) under Dec 1 with its smallest input, its cause and the commit of the fix.

| What found it | What it found |
|---|---|
| tests of another session, kept as expected failures until the integration | a signing key was dropped at a rotation while its last token was still valid; a development service built without a build name passed the lint; a key fetch had three seconds for each read and not for the whole answer |
| running the database tests as the README says, instead of as the builders had | the checks of patched copies found no database |
| `make types` over every module in a fresh environment | it failed without an optional group, and half of the modules were not looked at |
| whole runs in one process (`make rehearse`) | the probe of the harness was itself an alert (R08), in 7 of 17 rows; the look-alike of S03 needed more requests than a run may have; once in eight runs a probe outlived its run (a fault of the rehearsal itself) |
| reading lab scripts and harness against the specification, line by line | the schema patch of C06.F2 never reached the lab's database; after the first row no weak image could be built, because the results had made the tree dirty; the checks of a row looked for the lab's files in a copy that had none, so every twin with C05 or C07 would have been VOID; people kept asking the guard while a check paused the API, which the rules treat as a reason to stop; people who had died were not noticed; `make stop` did not stop `make rows`; rows of C09 had no way to run; the time of a drift is read on the Mac and that of an alert in Docker's virtual machine, whose clock may lag |

The last line is the one to think about: none of it was found by a test, because a test of it needs the lab. What the first lab run will find is open.

### 5.3 Counted

| Claim | Command | Value |
|---|---|---|
| test ids of TESTING that a test function carries | `make measure` | 136 of 143. The others: T3.17 (the unpatched row of the kill matrix, which checks it), T4.25 (optional), T7.01 to T7.03 (the drill), T7.07 (a separate session) |
| authorization against the second table | `make measure` (T2.02) | 0 mismatches of 110,592, 480 allowed |
| engine against the oracle, random streams in four ways of delivery | `make engine-oracle` | 0 differences in 60,000 streams with 128,256 firing points |
| the same as properties, absence and caps included | `uv run pytest tests/engine/test_properties.py --hypothesis-profile=nightly` | 13 properties, 5,000 cases each, 0 failing |
| engine mutants killed | `make measure` (T4.20) | 13 of 13 |
| status mutants killed | `make measure` (T6.03) | 13 of 13 |
| weaknesses killed by their named test | `make kill-matrix` | 18 of 18 (W01 to W15, EB1 to EB3), 43 test functions on each of 19 trees |
| generated authorization mutants killed | `make mutants` | 319 of 324; the 5 survivors are explained in `results/mutants.md` |
| other engines, streams in order | `make engine-diff` | RSigma 0.28.0 and pySigma 2.2.0: 0 differences in firing points beside ties, [engine/DIFFERENCES.md](../engine/DIFFERENCES.md); the file was made again byte for byte by the integrator |
| rows whose runs in one process came out as expected beforehand | `make rehearse` | 16 of 17; in C01.F2 containment came before the step that R06 waits for |
| own patch rows whose evidence turns red, in process | `make measure` | 15 of 15 |
| review findings: raised, accepted, with a test | FAULT lines of LOG.md | [X], [X], [X] (no review session yet) |
| faults found by a test of another session before merge | FAULT lines of LOG.md | 3 that were still open at the integration; those fixed earlier by the sessions themselves were not counted |
| held-out rows noticed; own rows noticed | `make table` | [X] of 9; [X] of 18 |
| outside attacks caught at the fixed budget | `make eval SET=outside` | [X] of 6 |
| held-out set whose session record was clean | hashes in LOG.md | [X] of 3 |
| commands of the README from a fresh clone | `python -m tools.fresh_clone` (T7.04) | 11 of 11 commands exit 0 (LOG Dec 1) |

### 5.4 Where the method was not kept

- Commit 9b7154c holds two files of another session (`payables/authz.py`, `payables/tokens.py`): a folder was added instead of single files. The content is unchanged, the history is not rewritten, and `git log` shows the wrong topic for them.
- The integrator fixed code and wrote the tests of these fixes in one session, and wrote `evalkit/table.py`, `tools/heldout.py` and `tools/rehearse.py` with their tests. An adversarial review of exactly these files is the next step.
- The patches and the tests that kill them were written by one session, from the sentences of SPEC 8.2 and TESTING 5. The second allow table, the exhaustive check and the layers were written by another one.
- The engine session was told not to read the oracle. That it did not is a matter of its record, not of a sandbox.

## 6. What this method does not show

- The lab has not been started. What only a lab can show (routes, mounts, the shared request count, stop and watchdog, times) is unchecked, and section 5.2 says how much was found by reading alone.
- Separate sessions are not separate people. They can misread a sentence of the specification in the same way. Outside engines, PostgreSQL itself and arithmetic by hand are the checks against that.
- Nobody outside has reviewed this repository. A blind drill and a check by a second person are open to-dos and are not claimed.
- A specification written by the same kind of session as the code can be wrong in a way that everything agrees with. Faults found later are logged with the smallest input and stay visible.
- Isolation is kept by task instructions, folders, hashes and records. It is not a sandbox that could be proved.

## 7. Reproducing a number

Every number in a document names its command. Clone, `make setup`, run the command at the commit in the results file; `make env` writes the environment report (EVALUATION 14). Numbers that need the lab also need a scope signed for your own machine, and a person who starts them. A number that cannot be reproduced this way is removed.
