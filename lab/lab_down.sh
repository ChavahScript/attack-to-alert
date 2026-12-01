#!/bin/bash
# Stops the lab; removes its containers, network, volume, weak images and keys. Telemetry stays.
. "$(dirname "$0")/common.sh"
docker_reachable
lab_compose down --volumes --timeout 5 || exit 1
weak=$(docker images --quiet --filter label=a2a.project=a2a --filter label=a2a.weak=true | sort -u)
if [ -n "$weak" ]; then
    # shellcheck disable=SC2086
    docker rmi --force $weak >/dev/null || exit 1
fi
for folder in "$RUN/box" "$RUN/secrets" "$RUN/weak"; do
    [ -d "$folder" ] && find "$folder" -type f -delete
done
rm -f "$RUN/canaries.txt"
exit 0
