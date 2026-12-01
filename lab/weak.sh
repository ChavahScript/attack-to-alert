#!/bin/bash
# Builds the weak image of a row, for the owner, at a terminal: weak.sh C01.F1
# Copies the tree to a temporary folder, applies the patches of the row, builds a local image that
# has no registry name. Nothing is started here.
. "$(dirname "$0")/common.sh"
row=${1:-}
case "$row" in '' | *[!A-Z0-9.]*) echo "usage: weak.sh C01.F1" >&2; exit 2 ;; esac
{ : </dev/tty; } 2>/dev/null || { echo "weak builds are started at a terminal" >&2; exit 75; }
docker_reachable
# What the runs before this one wrote is no change of the tree that is built.
[ -z "$(git status --porcelain -- . ':!results' ':!LOG.md')" ] || { echo "the tree is not clean" >&2; exit 65; }
case "$row" in
    *.H)
        # A held-out row: delivered, with its committed hash, read line by line by the owner.
        uv run --quiet --locked python -m harness.heldout ready "$row" || exit 77
        files="$PWD/data/heldout/$row.patch"
        [ -f "$files" ] || { echo "$row has no patch to build" >&2; exit 65; }
        ;;
    *)
        patches=$(uv run --quiet --locked python -c '
import sys
import yaml
rows = yaml.safe_load(open("weak/meta.yaml", encoding="utf-8"))
entries = rows.get("patches", rows) if isinstance(rows, dict) else rows
items = entries.items() if isinstance(entries, dict) else ((e["id"], e) for e in entries)
wanted = sys.argv[1]
found = [i for i, e in items if wanted == i or wanted in ([e["row"]] if isinstance(e.get("row"), str) else e.get("row") or [])]
print(" ".join(found))' "$row") || exit 65
        [ -n "$patches" ] || { echo "no patch for $row in weak/meta.yaml" >&2; exit 65; }
        files=""
        for patch in $patches; do
            # A drift is a command against the running lab, not a patch.
            [ -f "weak/$patch.patch" ] && files="$files $PWD/weak/$patch.patch"
        done
        ;;
esac
work=$(mktemp -d "${TMPDIR:-/tmp}/a2a-weak.XXXXXX") || exit 1
trap 'find "$work" -delete' EXIT
git archive HEAD | tar -x -C "$work" || exit 1
for file in $files; do
    (cd "$work" && git apply --check "$file" && git apply "$file") || exit 65
done
# The database makes its schema from files of this machine and not of the image.
[ -d "$RUN/weak" ] && find "$RUN/weak" -type f -delete
if ! diff -rq -x __pycache__ migrations "$work/migrations" >/dev/null; then
    mkdir -p "$RUN/weak/$row/migrations"
    cp "$work"/migrations/* "$RUN/weak/$row/migrations/" || exit 1
fi
docker build --quiet --build-arg "A2A_BUILD=weak:$row" --label a2a.project=a2a \
    --label a2a.weak=true --label "a2a.build=weak:$row" \
    --file "$work/lab/Dockerfile" --tag "a2a-weak:$(printf '%s' "$row" | tr 'A-Z' 'a-z')" "$work"
