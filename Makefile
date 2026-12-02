# Every target is one command (docs/SPEC.md section 17). The exit codes there belong to the command:
# make itself returns 2 whenever a recipe fails. Works with GNU Make 3.81.
#
# Only the owner starts, at a terminal: weak, run, row, rows, lab-up, lab-day, contain.

UV   := uv run --locked
PY   := $(UV) python -m
MODULES := assurance collector engine evalkit harness idp lab migrations payables respond roe \
	scenarios tools witness
LAB  := docker compose -f lab/compose.yaml -p a2a --profile lab
ROW  ?=
SEED ?=
S    ?=
SET  ?=
SCORE ?=
OUTSIDE ?=
HELDOUT ?=
ENV  ?=
ALERT ?=
APPROVER ?= u-t1-admin
QUICK ?=
FINDINGS ?=
QUICK_FLAG := $(if $(QUICK),--quick,)
FINDINGS_FLAG := $(if $(FINDINGS),--findings $(FINDINGS),)

.DEFAULT_GOAL := help
.PHONY: engine-oracle measure readme rehearse help setup test test-db lint types verify-sources loc env threats dev-up dev-down lab-up \
	lab-down stop outside-in weak run row rows table kill-matrix mutants rules-check engine-diff \
	lab-day bench-audit chart-test kind-smoke kind-clean eval evidence pull-evidence status matrix trace contain row-security

help:
	@grep -E '^[a-z-]+:' Makefile | cut -d: -f1 | sort | tr '\n' ' '; echo

setup:
	uv sync --locked && $(UV) python -V && uv --version

test:
	$(UV) pytest -q -m unit

test-db:
	$(UV) pytest -q -m db

lint:
	$(UV) ruff check . && $(UV) ruff format --check .

types:
	$(UV) mypy $(MODULES)

verify-sources:
	$(PY) tools.verify_sources

loc:
	$(PY) tools.loc

env:
	$(PY) tools.env_report

threats:
	$(PY) tools.threats

row-security:
	$(PY) migrations.row_security_table

dev-up:
	bash lab/dev_up.sh

dev-down:
	bash lab/dev_down.sh

lab-up:
	bash lab/lab_up.sh $(ROW)

lab-down:
	bash lab/lab_down.sh

stop:
	bash lab/stop.sh

outside-in:
	bash lab/outside_in.sh

weak:
	bash lab/weak.sh $(ROW)

run:
	$(PY) harness.run $(if $(S),--scenario $(S),) $(if $(ROW),--row $(ROW),) \
		$(if $(OUTSIDE),--outside $(OUTSIDE),) --seed $(SEED)

row:
	$(PY) harness.rows --row $(ROW) $(QUICK_FLAG) $(FINDINGS_FLAG)

rows:
	$(PY) harness.rows --all $(QUICK_FLAG) $(FINDINGS_FLAG)

table:
	$(PY) evalkit.table $(QUICK_FLAG)

kill-matrix:
	$(PY) tools.kill_matrix $(if $(HELDOUT),--heldout,)

mutants:
	$(PY) tools.mutate_authz

rehearse:
	$(PY) tools.rehearse

rules-check:
	$(PY) tools.rules_check

engine-diff:
	uv run --locked --group engine-diff python -m evalkit.engine_diff

engine-oracle:
	$(PY) evalkit.oracle_runs --streams 5000 --out results/engine-oracle.json

measure:
	$(PY) tools.measure

readme:
	$(PY) tools.readme

lab-day:
	$(PY) harness.lab_day --seed $(SEED)

bench-audit:
	$(PY) payables.bench_audit

chart-test:
	helm lint --strict deploy/helm/a2a-payables
	$(UV) pytest -q -m k8s

kind-smoke:
	bash scripts/k8s_smoke.sh

kind-clean:
	kind delete cluster --name a2a-smoke

eval:
	$(PY) evalkit.evaluate --set $(SET) $(if $(SCORE),--score,)

evidence:
	$(PY) assurance.collect --env $(ENV)

pull-evidence:
	$(PY) assurance.pull

status:
	$(PY) assurance.report

matrix:
	$(PY) assurance.matrix

trace:
	$(PY) assurance.trace_report

contain:
	$(LAB) exec respond python -m respond.contain --alert $(ALERT) --approver $(APPROVER)
