# Engineering workflow

How this repository is made: by separate coding-agent sessions with narrow tasks, a specification they all work from, and checks that do not depend on any single session being right. The repository's owner specified the work, decides what is merged and answers for the code. This file says which parts of the method have been used and which are planned. State: Dec 1, 2026, before the first line of code.

## 1. Why separate sessions

A single session that writes the rule, the code and the test makes the same mistake three times and reports green. The method here puts something between every claim and the session that makes it: a written rule, a test by another session, a second implementation, a planted fault, or a set it has never seen. Sessions share a model family, so they can share a blind spot. That limit is named in section 6 and not argued away.

## 2. Roles

| Role | Gets | Must not see | Delivers | State |
|---|---|---|---|---|
| Specification | the idea, public sources | | [SPEC](SPEC.md) and its companions, with vectors | done, Nov 30 |
| Source and vector checker | the documents, primary sources | | vectors recomputed with its own programs, corrections | done, Dec 1 |
| Safety, law and wording checker | the documents | | corrections, new refusal rows | done, Dec 1 |
| Implementer | SPEC, the published interfaces | tests of the module while writing it; held-out files | one module at a time | planned |
| Test writer | SPEC, TESTING, the interfaces | the code under test | tests, fixtures, the second allow table | planned |
| Second implementer | SPEC | the first implementation | the engine oracle; scratch recomputations | planned (scratch: done) |
| Held-out sessions: rows, F5 rows, outside attacks | the brief of [GOVERNANCE](GOVERNANCE.md) section 7 and an exported tree | tests, rules, engine, assurance, `weak/`, every document | files, hash first | planned |
| Adversarial reviewer | a diff and the specification | the implementer's reasoning | at most ten findings with a failing input each | planned |
| Owner | everything | held-out files before a freeze | scope and signature, every weak build, drift and attack run, risk acceptance, merges | continuous |

A session that reviews did not write what it reviews. Instructions to all of them: [../CLAUDE.md](../CLAUDE.md).

## 3. Rules that keep the checks independent

1. **Specification first.** Every rule has a number, every number an example with an expected value. Code and tests cite it. A disagreement is decided in the specification, in the same commit as the fix.
2. **Tests by another session than the code.** Written from SPEC and TESTING. A test may not be derived from what the code happens to return.
3. **Independent second implementations.** The streaming engine against a slow oracle that is written first and has no state (SPEC 10.6); the authorization function against a table of 110,592 cases that is written separately (SPEC 7.6); RSigma and pySigma as engines by others.
4. **Mutation checks.** A weakness is a patch and must be killed by a named test (SPEC 8.3); generated mutants of the authorization module, 13 planted mutants of the engine, 13 of the status function. A survivor is explained in writing or is a missing test.
5. **Checks that must fail once.** Every evidence check first meets a planted bad case; every scanner must prove that it looked at something (SPEC 12.5, TESTING 7).
6. **Held-out sets, hash first.** Section 4.
7. **Adversarial review.** A finding needs a file, a line, an input and the rule it breaks. A finding without a failing input is a question. Each accepted finding becomes a test that fails before the fix.
8. **Frozen numbers.** Budget, seeds and the meaning of a hit are fixed before the first run. Failed and VOID runs stay in the results.
9. **Safety is not delegated.** Guard, interlocks and lint are code with their own tests; starting anything weak stays with the owner ([../RULES-OF-ENGAGEMENT.md](../RULES-OF-ENGAGEMENT.md)).

## 4. Held-out sets: mechanics

| Set | Session starts after | Input | Hash committed | Files copied in | Opened |
|---|---|---|---|---|---|
| nine held-out rows, six of them | `tests-freeze-1` | control sentences, class names, OpenAPI document, exported tree without tests, rules, engine, assurance, `weak/`, `docs/`, `gov/` | before delivery | after `tests-freeze-2` | once, in the row run |
| the three F5 rows | `tests-freeze-2` | the same, and the check file without its planted bad case | before delivery | after the hash | once, in the row run |
| outside attacks O1 | `tests-freeze-1` | OpenAPI document, people and roles, one sentence of goal per attack | before `rules-freeze-1` | after that release | once, by `make eval SET=outside`, which refuses when a frozen file changed |

Each set has its own session, in an empty folder outside the repository, without network and without memory of this project. The folder holds only the exported input. The session record is kept, and its hash is committed with the files. If the record shows that anything else was read, the set is printed as "not held out". Before anything runs, the owner reads every line. The result is called "held out (written separately, hash first)".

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

### 5.2 Planned: filled by commands, in this form

| Claim | Command | Value |
|---|---|---|
| specification rows that have a test | `make test`, collected tests by id | [X] of [X] |
| authorization against the second table | `make test` (T2.02) | [X] mismatches of 110,592 |
| engine against the oracle | T4.02 to T4.09, profile `nightly` | [X] differences in [X] streams |
| engine mutants killed | T4.20 | [X] of 13 |
| status mutants killed | T6.03 | [X] of 13 |
| weaknesses killed by their named test | `make kill-matrix` | [X] of 15 |
| generated authorization mutants killed | `make mutants` | [X] of [X], survivors in `results/mutants.md` |
| review findings: raised, accepted, with a test | FAULT lines of LOG.md | [X], [X], [X] |
| faults found by a test of another session before merge | FAULT lines of LOG.md | [X] |
| held-out rows noticed; own rows noticed | `make table` | [X] of 9; [X] of 18 |
| outside attacks caught at the fixed budget | `make eval SET=outside` | [X] of 6 |
| held-out set whose session record was clean | hashes in LOG.md | [X] of 3 |
| commands of the README from a fresh clone | T7.04 | [X] of [X] pass |

## 6. What this method does not show

- Separate sessions are not separate people. They can misread a sentence of the specification in the same way. Outside engines, PostgreSQL itself and arithmetic by hand are the checks against that.
- Nobody outside has reviewed this repository. A blind drill and a check by a second person are open to-dos and are not claimed.
- A specification written by the same kind of session as the code can be wrong in a way that everything agrees with. Faults found later are logged with the smallest input and stay visible.
- Isolation is kept by task instructions, folders, hashes and records. It is not a sandbox that could be proved.

## 7. Reproducing a number

Every number in a document names its command. Clone, `make setup`, run the command at the commit in the results file; `make env` writes the environment report (EVALUATION 14). Numbers that need the lab also need a scope signed for your own machine, and a person who starts them. A number that cannot be reproduced this way is removed.
