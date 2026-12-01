#!/bin/bash
# Stops the development profile and removes its containers, network, volume and generated keys.
. "$(dirname "$0")/common.sh"
docker_reachable
dev_compose down --volumes --timeout 5 || exit 1
[ -d "$RUN/dev" ] && find "$RUN/dev" -type f -delete
exit 0
