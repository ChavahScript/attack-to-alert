#!/bin/bash
# Starts the lab, for the owner, at a terminal: lab_up.sh [ROW]
# Refuses with exit code 75 and the codes of SPEC 4.5. Always starts the fixed build first and looks
# outside-in and inside-out (SPEC 4.6); only then does a weak build of ROW replace it.
. "$(dirname "$0")/common.sh"
row=${1:-}
case "$row" in *[!A-Z0-9.]*) echo "a row is named like C01.F1" >&2; exit 2 ;; esac
docker_reachable
codes=""
refuse() { codes="$codes $1"; }

cloud_variable() { env | cut -d= -f1 | grep -Eq '^(AWS|AZURE|GOOGLE|GCP)_'; }

tunnel() {
    ps -axo comm=,args= | awk '
        { name = $1; sub(/.*\//, "", name) }
        name ~ /^(cloudflared|ngrok|tailscaled|zrok)$/ { found = 1 }
        name == "ssh" { for (i = 3; i <= NF; i++) if ($i ~ /^-[A-Za-z0-9]*R/) found = 1 }
        END { exit !found }'
}

scope_ok() {
    uv run --quiet --locked python -c '
import sys, time
from datetime import date
from roe.load import ScopeError, load_scope
try:
    scope = load_scope()
    signed = scope is not None and bool(scope.owner) and bool(date.fromisoformat(scope.signed_on))
except (ScopeError, ValueError):
    signed = False
start, end = scope.window if signed else (0, 0)
sys.exit(0 if signed and start <= time.time() < end <= start + 7776000 else 1)'
}

enough_disk() {
    local free
    free=$(df -Pk . | awk 'NR == 2 {print $4}')
    case "$free" in '' | *[!0-9]*) return 1 ;; esac
    [ "$free" -ge $((5 * 1024 * 1024)) ]
}

# From the terminal and from nowhere else: a pipe, a script or a schedule has no /dev/tty to answer.
asked() {
    local answer
    # shellcheck disable=SC2162
    { printf 'Offline (Wi-Fi off, no cable) or on a private network of your own: yes or no? ' \
        && read answer; } </dev/tty 2>/dev/null >/dev/tty || return 1
    printf '%s lab-up question answered: %s\n' "$(date -u +%FT%TZ)" "$answer" >> "$RUN/answers.log"
    [ "$answer" = yes ]
}

mkdir -p "$RUN"
lu1 || refuse LU1
tunnel && refuse LU2
cloud_variable && refuse LU3
lint_empty lab a2a || refuse LU4
lint_empty dev a2a-dev || { case "$codes" in *LU4*) ;; *) refuse LU4 ;; esac; }
scope_ok || refuse LU5
enough_disk || refuse LU6
[ -z "$(docker ps --quiet --filter label=a2a.weak=true)" ] || refuse LU7
[ -n "$codes" ] || asked || refuse LU8
if [ -n "$codes" ]; then
    echo "lab-up refused:$codes" >&2
    exit 75
fi

image="a2a-app:main"
if [ -n "$row" ]; then
    image="a2a-weak:$(printf '%s' "$row" | tr 'A-Z' 'a-z')"
    docker image inspect "$image" >/dev/null 2>&1 || { echo "make weak ROW=$row first" >&2; exit 2; }
fi

looks() {
    A2A_LISTENERS="$before" bash lab/outside_in.sh && return 0
    echo "a check of SPEC 4.6 failed: the lab goes down" >&2
    bash lab/lab_down.sh
    exit 75
}

before=$(listeners)
bash lab/prepare.sh lab || exit 1
# The same image as the development profile; a weak image is never built here.
dev_compose build --quiet dev-api || exit 1
lab_compose up --detach --wait --wait-timeout 120 || { lab_compose down --volumes --timeout 5; exit 1; }
looks
limit=32400
if [ -n "$row" ]; then
    limit=7200
    if [ -n "$(ls "$RUN/weak/$row/migrations" 2>/dev/null)" ]; then
        # Another schema needs another database, and its events another lab id.
        lab_compose down --volumes --timeout 5 || exit 1
        bash lab/prepare.sh lab || exit 1
        export A2A_MIGRATIONS="./run/weak/$row/migrations"
    fi
    A2A_IMAGE="$image" lab_compose up --detach --wait --wait-timeout 120 \
        || { bash lab/lab_down.sh; exit 78; }
    looks
fi
nohup bash lab/watchdog.sh "$limit" >> "$RUN/watchdog.log" 2>&1 </dev/null &
echo "lab $(cat "$RUN/lab_id") is up, build ${row:-main}, the watchdog stops it after $limit s"
