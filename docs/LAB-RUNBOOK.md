# Lab runbook

For the owner, at the owner's own terminal. It says how the lab is signed, started, looked at, used for the quick table and taken down, and what to do when something refuses. Nobody else starts any of this, and no program does (RULES-OF-ENGAGEMENT section 6, SPEC 4.5).

Minutes are the time at the machine. They are **estimates until the first run**; section 9 has the line in which the measured ones are written. State of this page: the commands were checked as far as they go without a lab (section 10); the lab itself has never been started.

| Step | What | Minutes | Wi-Fi |
|---|---|---|---|
| 1 | read the rules, sign the scope | 25 | on or off |
| 2 | put the deny rules for coding agents in place | 5 | on or off |
| 3 | build and test while online | 20, mostly waiting | on |
| 4 | go offline | 5 | off from here |
| 5 | first start with the fixed build, the four checks | 15 | off |
| 6 | one row | 15 | off |
| 7 | the quick table | about 180, staying at the machine; a `yes` at each start | off |
| 8 | the rows of C09 | 10 | on |
| 9 | read the table, write the log, clean up | 20 | on |

Steps 1 to 5 once per milestone, steps 6 to 9 in as many sittings as wanted: `make rows` goes on where it stopped.

## 1. Read the rules, sign the scope (25 minutes)

1. Read [../RULES-OF-ENGAGEMENT.md](../RULES-OF-ENGAGEMENT.md), all of it. Sections 2, 5, 6 and 8 again before each later session.
2. Make the scope file. Git ignores it; it stays on this machine.

   ```sh
   cp roe/scope.example.yaml roe/scope.yaml
   date -u +%s              # the start of the window
   date -u -v+30d +%s       # the end: at most 90 days later
   ```

3. Type three values into `roe/scope.yaml` and change nothing else: `owner`, `signed_on` (`"YYYY-MM-DD"`), `window: [start, end]`. The guard refuses a longer window, another network and higher limits, whatever is written there.
4. Fill in section 1 of RULES-OF-ENGAGEMENT.md: `yes`, the date, the window. No name is needed there. Change its status line. Commit that file.
5. Check the form without starting anything:

   ```sh
   uv run python -c "from harness.gate import signed; print(signed('HEALTH'))"
   ```

   | Answer | Meaning |
   |---|---|
   | `allowed` | signed, inside the window |
   | `no_scope` | a value is missing, or a ceiling is broken |
   | `outside_window` | the window has not begun or is over |
   | `stopped` | `lab/run/STOP` is there, see section 11 |
   | `cloud_credentials`, `proxy_set` | a variable of that kind is set in this shell: open a new one without it |
   | a sentence about the file | the form of `roe/scope.example.yaml` was changed |

## 2. Deny rules for coding agents (5 minutes)

`gov/agents/settings.json` lists the commands that a coding agent may not run here. Read it, then:

```sh
mkdir -p .claude && cp gov/agents/settings.json .claude/settings.json
uv run pytest -q tests/guard/test_settings.py      # T0.14, also for the copy
```

It also switches bypass and auto mode off for sessions in this folder. Commit the copy if it shall hold for every clone.

## 3. Build and test while online (20 minutes)

Docker Desktop: Engine 28 or newer, 4 GB memory, 20 GB disk for Docker, 10 GB free on the Mac.

```sh
make setup
make test                 # no Docker
make dev-up               # fixed build: API 127.0.0.1:8000, database 127.0.0.1:5434
make test-db
make rehearse             # the 17 rows in one process: nothing listens, no lab
```

Leave the development profile running: **the checks of a row need its database beside the lab.** `make rehearse` prints for each row what came out beside what `weak/meta.yaml` expects. One row differs on purpose: in C01.F2 the containment comes before the second step, so R06 has nothing to see.

The images and packages are now on the machine, and nothing of the lab needs a network.

## 4. Go offline (5 minutes)

1. Wi-Fi off, cable out. This is the default and the simplest true answer to the question of `make lab-up`.
2. Stop tunnels (`cloudflared`, `ngrok`, `tailscaled`, `zrok`, any `ssh -R`).
3. Quit programs that open ports now and then (development servers, sync tools, meeting tools). `make lab-up` compares the list of listening ports before and after, and any program that opens one in that half minute makes check 1 fail. That is an inconvenience and not a danger: run it again.
4. A new terminal in the project folder, without cloud or proxy variables.

## 5. First start with the fixed build: the four checks (15 minutes)

```sh
make lab-up
```

It asks: `Offline (Wi-Fi off, no cable) or on a private network of your own: yes or no?` Type `yes` only if it is so. The answer is taken from the terminal and nowhere else.

What must be printed:

```text
check 1: no new listening port on this machine
check 2: this machine cannot reach the API in the lab
check 4: control reached the API
check 4: no route out
check 4: no name resolves
lab <16 hex> is up, build main, the watchdog stops it after 32400 s
```

| Check of SPEC 4.6 | Here |
|---|---|
| 1, listening ports before and after | made by `make lab-up` itself; to see it again: `lsof -nP -iTCP -sTCP:LISTEN` |
| 2, this machine cannot reach the lab | made by `make lab-up` and by `make outside-in` |
| 3, from a second machine | **not done, offline**; only for a lab on a private network of the owner's own. Without it no weak build runs on any network |
| 4, inside-out, with its control | made by `make lab-up` and by `make outside-in` |

Then look at the lab with the fixed build, and stop it:

```sh
make outside-in                     # checks 2 and 4 once more
docker compose -f lab/compose.yaml -p a2a --profile lab ps
docker compose -f lab/compose.yaml -p a2a --profile lab logs api collector engine | tail -30
make stop                           # the kill file; every container is gone within 15 s
make lab-down
```

A line `interlock: build main: ...` in the logs names what a weak image would refuse on. **It must not be there.** If it is (for example `route_v4`), no weak build will start on this machine (exit code 78): write it into LOG.md and stop here.

Go or no-go: if check 1, 2 or 4 does not hold, no weak build is started (PLAN section 5). Write the result into LOG.md either way, for example:

```text
ROE  2026-12-05  window ok: yes  network: offline  tunnels: none  weak build: none  stopped by: owner
check 1 no new port; check 2 not reachable; check 3 not done, offline; check 4 control ok, no route, no name
```

Optional, 10 minutes more, each begins with `make lab-up`: T0.12 and T0.16.

```sh
uv run pytest -q -s -m lab tests/interlock/test_lab.py::test_t0_12_outside_in_and_inside_out
uv run pytest -q -s -m lab tests/interlock/test_lab.py::test_t0_16_stop_in_the_middle_of_a_run
uv run pytest -q -s -m lab tests/interlock/test_lab.py::test_t0_16_the_watchdog
uv run pytest -q -s -m lab tests/interlock/test_lab.py::test_t0_16_a_listener_that_appears_during_lab_up   # after make lab-down
uv run pytest -q -s -m lab tests/interlock/test_lab_up.py                                                  # T0.11, simulated
```

## 6. One row (15 minutes)

The smallest honest run: one weak build, attacked once, and its twin on `main`.

```sh
git status --short                  # must be empty, apart from results/ and LOG.md
make row ROW=C03.F2 QUICK=1
```

It builds the weak image (20 to 60 s), starts the lab (fixed build and checks first), lets 13 people work for 2 minutes, attacks, contains at the first correct alert, waits 90 s, runs the checks of the control, stops everything, and does the same on `main`. Type `yes` at each of the two starts.

Look at `results/quick/rows.csv` (one line per run) and `results/rows/<run>/run.json`. Then:

```sh
make table QUICK=1
```

Rows that were not run say so. If the row is `VOID`, read the reasons under the table before going on.

## 7. The quick table (about 180 minutes)

```sh
make rows QUICK=1
```

17 runs on weak or drifted builds and 10 twins on `main`, one after another, seed 11, each with its own start and its own `yes`. Stay at the machine (RULES-OF-ENGAGEMENT section 6); doing something else on it is fine as long as nothing opens a port at a start.

- **Interrupt**: Ctrl-C. The drift is undone and the lab goes down. Then `make lab-down`, and later `make rows QUICK=1` again: what is done is not repeated.
- **A run that failed for a technical reason** is kept with its error, and repeated once with the same seed, by itself. Never repeat a run because of its result.
- **Slow runs**: the two rows that cannot be contained (C04.F1, C08.F2) probe until the token ends, 5 minutes; every run that checks C07 pauses four sources for 65 s each.
- **It stops by itself** at the first refusal of the guard, the interlock or `make lab-up`, and prints the code (section 11).

What each run is and what it should show was written before: `weak/meta.yaml` (`expect`), copied into the last column of the table.

## 8. The rows of C09 (10 minutes, online)

They need no lab. They need scan documents, which the jobs of `.github/workflows/scan.yml` write:

```sh
gh run list --workflow scan --limit 3
gh run download <run id> --pattern "findings-*" --dir scratch/findings
make row ROW=C09.F4 QUICK=1 FINDINGS=scratch/findings
make row ROW=C09.F5 QUICK=1 FINDINGS=scratch/findings
```

The scanner database must be at most 7 days old, or the twin is not PASSING and the rows are VOID.

## 9. Read the table, write the log, clean up (20 minutes)

```sh
make table QUICK=1                  # also written to results/quick/table.md
make lab-down
make dev-down
git status --short                  # results/, LOG.md
```

How to read it:

| Column | Read it as |
|---|---|
| Attack | `worked (1 of 1)`: the database says so. `blocked by rls (0 of 1)`: the named layer stopped it; with one control off, that is the second layer at work |
| Alert | `1 of 1 (R01)`: a correct alert opened. `0 of 1` is a miss and stays in the table |
| Seconds | from the first malicious request; for R04, R09, R10, R11 from the moment the control went off |
| Wrong alerts | alerts of level medium or higher that name somebody or something else |
| Evidence red | the kinds that turned red, and the status after the checks. `none (PASSING)` on a row with a control off is false assurance: that is what the project is about |
| Contain | machine time from the alert to the first request refused as `session_revoked`; the harness approves at once. `no actor`: the alert names nobody to contain |
| Twin | `clean`, or `VOID` with the reasons under the table; a VOID row is in no count |
| last column | what was expected, written before the run. A difference is a result, and neither is changed afterwards |

Counts only: one run per row shows nothing about how a row varies. The three-seed table (`make rows`, `make table`) keeps the runs of seed 11 if the commit and the rules are the same.

Into LOG.md, the same day: the ROE line, the commit, what was VOID and why, anything that did not behave as this page says, and the measured minutes:

```text
minutes at the machine: one quick row [X], quick table [X] for [X] runs, checks of a C07 row [X]
```

Then commit `results/` and LOG.md, and fill README and the table of AGENT-WORKFLOW from `results/` only.

Evidence of the fixed build for the register (20 minutes, offline, a clean tree): `make lab-up`, `make evidence ENV=lab`, `make lab-down`, commit `evidence/`, then `make status` and `make matrix`.

## 10. What was checked without a lab

| Command | How far |
|---|---|
| `make lab-up` | T0.11: LU1 to LU8 with `docker`, `ps` and `df` replaced by programs of the test; exit code 75 each time; a piped `yes` is not an answer. The compose file gives two empty lint lists, also with the folder of a row that changes the schema |
| `make weak`, `make run`, `make row`, `make rows`, `make lab-day` | without a signed scope: exit code 78 and nothing written; without a terminal: exit code 75 |
| a whole run | `make rehearse`: the real harness, guard, people, attack steps, collector, engine, witness, probe and containment in one process, on a throwaway database |
| the checks inside containers | the probes of C01, C02, C05 and C07 in the container of the fixed development build |
| `make table QUICK=1` | on written results (T6.20) |
| not checked | everything that needs the lab's containers and network: isolated gateway mode on Docker Desktop, the routes a container sees, mounts of the eight services, the shared request count across containers, `make stop`, the watchdog, a weak image's start, building a weak image offline, times |

## 11. When something refuses

| What is printed | What it means | What to do |
|---|---|---|
| `lab-up refused: LU1` | Docker Engine older than 28, or a Docker endpoint that is not a Unix socket | update Docker Desktop; `docker context use desktop-linux` |
| `LU2` | a tunnel runs | stop it |
| `LU3` | a cloud variable is set | a new shell without it |
| `LU4` | the compose lint found something; the codes stand above | undo the change to `lab/compose.yaml`; never change the lint |
| `LU5` | no signed scope, or not in its window | section 1 |
| `LU6` | less than 5 GB free | free space (nothing of another project, no prune) |
| `LU7` | a weak build runs already | `make lab-down` |
| `LU8` | the question was not answered `yes` at a terminal | run it in a real terminal; answer truthfully |
| `a check of SPEC 4.6 failed` | check 1: some program opened a port meanwhile (compare the lists), or the lab did. Check 2 or 4: the lab is not closed | check 1 by a known program: again. Anything else: section 8 of the rules, no weak build |
| exit code 78 after the weak start | the boot interlock of the weak image refused; `docker compose ... logs api` before the next start names the reason | no weak build on this machine until it is understood |
| `refused: no_scope` and the like, exit code 78 | the guard (section 1, step 5) | |
| `stopped: ... Refused: address_not_allowed` or `challenge_failed` | a name in the lab led somewhere else, or the target is not the lab | `make stop`, `make lab-down`, write it into LOG.md before anything else (rules, section 8) |
| `Refused: run_budget` in a run | more than 2,000 requests in one run | the run is void and repeated once; if again, say so in LOG.md |
| `refused: stopped` | the kill file of an earlier `make stop` | `make lab-down`, then remove `lab/run/STOP` |
| `the tree is not clean` | a weak image is built from a commit | commit or undo; `results/` and LOG.md may differ |
| `the containers' clock is ... ms off` | the virtual machine's clock lags, usually after the Mac slept | restart Docker Desktop, `make dev-up`, again |
| `make dev-up first` | the checks need the development database | `make dev-up` |
| `make weak ROW=... first` | `make lab-up ROW=...` was typed without its image | `make weak ROW=...`, or use `make row` |
| `a2a.weak` image build fails offline | a base image or a package is not in Docker's cache | Wi-Fi on, `make dev-up`, Wi-Fi off, again |
| `VOID: the benign traffic ended early` | people could not work (a 5xx, a timeout) | it is repeated once; twice in a row: look into `lab/run/past/<lab id>/log/` |
| exit code 77 on a row `C01.H` | a held-out row that is not delivered, not read, or a frozen file changed | `python -m tools.heldout status` |
| nothing happens for 2 minutes | the warm-up of a run | wait |
| the lab does not go down | | `make stop`; then `docker compose -f lab/compose.yaml -p a2a --profile lab down --volumes`. Only this project's containers have the label `a2a.project` |

Emergency: `make stop`. It writes the kill file (every process of the lab checks it once a second) and takes the containers down.
