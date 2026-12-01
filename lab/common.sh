# Shared by the scripts of this folder. Sourced, not run.
# Exit codes: SPEC 17. Nothing here prunes, and nothing is removed by a name pattern.
set -u
cd "$(dirname "$0")/.." || exit 2
RUN=lab/run
export A2A_UID="${A2A_UID:-$(id -u)}" A2A_GID="${A2A_GID:-$(id -g)}"

lab_compose() { docker compose -f lab/compose.yaml -p a2a --profile lab "$@"; }
dev_compose() { docker compose -f lab/compose.yaml -p a2a-dev --profile dev "$@"; }

docker_reachable() {
    docker version --format '{{.Server.Version}}' >/dev/null 2>&1 && return 0
    echo "Docker is not reachable" >&2
    exit 69
}

# LU1: Engine 28 or newer, on a Unix socket of this machine.
lu1() {
    local version major endpoint
    version=$(docker version --format '{{.Server.Version}}' 2>/dev/null) || return 1
    major=${version%%.*}
    case "$major" in '' | *[!0-9]*) return 1 ;; esac
    [ "$major" -ge 28 ] || return 1
    endpoint=${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null)}
    case "$endpoint" in unix://*) return 0 ;; *) return 1 ;; esac
}

# Prints the lint codes of one profile. A lint that cannot run is not an empty list.
lint() {
    local config
    config=$(docker compose -f lab/compose.yaml -p "$2" --profile "$1" config --format json) || return 1
    printf '%s' "$config" | uv run --quiet --locked python -c '
import json, sys
from lab.interlock import lint_compose
print(" ".join(lint_compose(json.load(sys.stdin), sys.argv[1])))' "$1"
}

lint_empty() {
    local codes
    codes=$(lint "$1" "$2") || { echo "compose lint could not run" >&2; return 1; }
    [ -z "$codes" ] && return 0
    echo "compose lint, profile $1: $codes" >&2
    return 1
}

listeners() { lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR > 1 {print $1, $9}' | sort -u; }

random_hex() { head -c "$1" /dev/urandom | od -An -v -tx1 | tr -d ' \n'; }
