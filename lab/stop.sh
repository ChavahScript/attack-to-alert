#!/bin/bash
# The kill file: every process of the lab checks it once a second and ends (SPEC 3.5). Then the
# containers that check nothing, the database among them, are stopped.
. "$(dirname "$0")/common.sh"
mkdir -p "$RUN"
touch "$RUN/STOP"
for box in "$RUN"/box/*/; do
    [ -d "$box" ] && touch "${box}STOP"
done
docker_reachable
lab_compose down --timeout 5
