#!/bin/bash
# Makes the folders, keys, passwords and the seed that the containers mount: prepare.sh lab|dev
# Secrets are made here and nowhere else. A file is readable inside its box; the box is not
# readable for other people of this machine.
. "$(dirname "$0")/common.sh"
set -e
umask 022
profile=${1:-}
case "$profile" in
    lab) base=$RUN ;;
    dev) base=$RUN/dev ;;
    *) echo "usage: prepare.sh lab|dev" >&2; exit 2 ;;
esac
mkdir -p "$RUN"
chmod 700 "$RUN"

if [ "$profile" = lab ]; then
    # What an earlier lab wrote belongs to its own lab id (SPEC 1.2).
    if [ -s "$RUN/lab_id" ]; then
        past="$RUN/past/$(cat "$RUN/lab_id")"
        mkdir -p "$past"
        for item in telemetry spool anchors alerts truth log roe.jsonl ticks.jsonl lab_id; do
            [ -e "$RUN/$item" ] && mv "$RUN/$item" "$past/"
        done
    fi
fi
[ -d "$base/box" ] && find "$base/box" "$base/secrets" -type f -delete 2>/dev/null

mkdir -p "$base/secrets" "$base/box"/{db/secrets,api/secrets,api/log,idp/spool}
for role in postgres payables_app payables_respond collector_ro harness_ro; do
    random_hex 24 > "$base/secrets/$role.password"
done
head -c 32 /dev/urandom > "$base/secrets/lab.key"
head -c 32 /dev/urandom > "$base/secrets/hash.key"
head -c 32 /dev/urandom > "$base/secrets/link.key"

password() { mkdir -p "$base/box/$1/secrets"; cp "$base/secrets/$2.password" "$base/box/$1/secrets/"; }
key() { cp "$base/secrets/lab.key" "$base/box/$1/lab.key"; }

for role in postgres payables_app payables_respond collector_ro harness_ro; do password db "$role"; done
password api payables_app
cp "$base/secrets/hash.key" "$base/secrets/link.key" "$base/box/api/secrets/"
key api
key idp

uv run --quiet --locked python -m payables.seed --seed "${A2A_SEED:-1}" \
    --sql "$base/box/db/seed.sql" --canaries "$base/canaries.txt"

if [ "$profile" = lab ]; then
    mkdir -p "$RUN"/{telemetry,spool,anchors,alerts,truth,log}
    mkdir -p "$RUN/box"/{collector,respond,witness,harness,engine}
    mkdir -p "$RUN/box/collector"/{spool,telemetry,anchors} "$RUN/box/respond"/{spool,alerts}
    mkdir -p "$RUN/box/witness"/{telemetry,truth} "$RUN/box/harness"/{alerts,log}
    mkdir -p "$RUN/box/engine"/{telemetry,alerts}
    touch "$RUN"/spool/{idp,respond,collector}.jsonl "$RUN"/{roe,ticks}.jsonl
    # Places where a single file is mounted into a read-only box.
    touch "$RUN/box/idp/spool/idp.jsonl" "$RUN/box/respond/spool/respond.jsonl"
    touch "$RUN/box/harness/roe.jsonl" "$RUN/box/engine/ticks.jsonl"
    password collector collector_ro
    password respond payables_respond
    password witness harness_ro
    password harness harness_ro
    for box in collector respond witness harness engine; do key "$box"; done
    cp "$RUN/canaries.txt" "$RUN/box/harness/canaries.txt"
    cp "$RUN/canaries.txt" "$RUN/box/witness/canaries.txt"
    random_hex 8 > "$RUN/lab_id"
    for box in harness witness engine; do cp "$RUN/lab_id" "$RUN/box/$box/lab_id"; done
    rm -f "$RUN/STOP"
fi
