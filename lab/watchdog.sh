#!/bin/bash
# Stops the lab after its time, or as soon as the kill file is there: watchdog.sh <seconds>
# A2A_WATCHDOG_SECONDS can lower the limit and never raise it.
. "$(dirname "$0")/common.sh"
limit=${1:-7200}
wanted=${A2A_WATCHDOG_SECONDS:-$limit}
case "$limit$wanted" in *[!0-9]*) echo "seconds, please" >&2; exit 2 ;; esac
[ "$wanted" -lt "$limit" ] && limit=$wanted
id=$(cat "$RUN/lab_id" 2>/dev/null)
end=$((SECONDS + limit))
while [ "$SECONDS" -lt "$end" ]; do
    [ -e "$RUN/STOP" ] && break
    # Another lab has begun, or this one is gone: not this watchdog's any more.
    [ "$(cat "$RUN/lab_id" 2>/dev/null)" = "$id" ] || exit 0
    [ -n "$(lab_compose ps -q 2>/dev/null)" ] || exit 0
    sleep 1
done
echo "$(date -u +%FT%TZ) watchdog stops lab $id"
exec bash lab/stop.sh
