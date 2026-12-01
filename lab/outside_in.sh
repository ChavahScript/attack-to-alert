#!/bin/bash
# Checks 1, 2 and 4 of SPEC 4.6 against the running lab. Exit code 0 only if each gave its "no" and
# the control of check 4 succeeded. Nothing is scanned: two addresses and one name, all named here.
. "$(dirname "$0")/common.sh"
docker_reachable
bad=0
say() { echo "$1"; case "$1" in *FAILED*) bad=1 ;; esac; }

if [ -n "${A2A_LISTENERS+set}" ]; then
    if [ "$A2A_LISTENERS" = "$(listeners)" ]; then
        say "check 1: no new listening port on this machine"
    else
        say "check 1: FAILED, the list of listening ports changed"
    fi
else
    say "check 1: not done here, it needs the list from before the lab started"
fi

if curl --silent --noproxy '*' -m 2 http://172.30.77.10:8000/healthz >/dev/null 2>&1; then
    say "check 2: FAILED, this machine reached the API in the lab"
else
    say "check 2: this machine cannot reach the API in the lab"
fi

inside() { lab_compose exec -T harness python -c "$1" 2>&1; }
control=$(inside 'import socket; socket.create_connection(("api", 8000), 3).close(); print("ok")')
way_out=$(inside '
import errno, socket
try:
    socket.create_connection(("192.0.2.1", 443), 3).close()
    print("connected")
except OSError as error:
    print("unreachable" if error.errno == errno.ENETUNREACH else f"other: {error}")')
name=$(inside '
import socket
try:
    print(socket.getaddrinfo("example.com", 443))
except socket.gaierror:
    print("none")')
[ "$control" = ok ] && say "check 4: control reached the API" || say "check 4: control FAILED"
[ "$way_out" = unreachable ] && say "check 4: no route out" || say "check 4: FAILED, $way_out"
[ "$name" = none ] && say "check 4: no name resolves" || say "check 4: FAILED, a name resolved"
exit "$bad"
