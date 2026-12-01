#!/bin/bash
# The fixed build on 127.0.0.1:8000, its database on 127.0.0.1:5434. Refuses on LU1 and CL13.
. "$(dirname "$0")/common.sh"
docker_reachable
bad=0
lu1 || { echo "LU1" >&2; bad=1; }
lint_empty dev a2a-dev || bad=1
[ "$bad" = 0 ] || exit 75
if [ -n "$(dev_compose ps -q 2>/dev/null)" ]; then
    echo "the development profile is already up"
    exit 0
fi
bash lab/prepare.sh dev || exit 1
dev_compose up --detach --build --wait --wait-timeout 120 || exit 1
echo "API on http://127.0.0.1:8000, database on 127.0.0.1:5434"
echo "token: docker compose -f lab/compose.yaml -p a2a-dev exec dev-idp python -m idp.mint u-t1-clerk"
