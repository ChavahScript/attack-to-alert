#!/bin/bash
# make kind-smoke: the fixed build in a throwaway kind cluster, a smoke suite against it, then
# nothing left behind. Only the fixed build is deployed (RULES-OF-ENGAGEMENT, CLAUDE.md 3).
#
#   1. builds lab/Dockerfile with A2A_BUILD=main, as `make dev-up` does, under the tag a2a-app:k8s-smoke
#   2. kind create cluster (one node, API server on 127.0.0.1, its own kubeconfig file)
#   3. loads the image, installs deploy/helm/a2a-payables into a namespace that enforces the
#      "restricted" Pod Security Standard, waits for readiness
#   4. tools.k8s_smoke through `kubectl port-forward` on 127.0.0.1 only; tokens from the issuer pod
#   5. helm uninstall, kind delete cluster. No host port is used for the database.
#
# K8S_SMOKE_OUT   results file (default results/k8s_smoke.json)
# K8S_SMOKE_PORT  loopback port of the forward (default 18000)
# K8S_SMOKE_HELM_ARGS  more arguments for helm install, to see a check fail: "--set networkPolicy.enabled=false"
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER=a2a-smoke
NS=a2a
RELEASE=a2a
IMAGE=a2a-app:k8s-smoke
CHART=deploy/helm/a2a-payables
PORT=${K8S_SMOKE_PORT:-18000}
OUT=${K8S_SMOKE_OUT:-results/k8s_smoke.json}
KIND_CONFIG=deploy/kind/kind-config.yaml

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing $1: $2" >&2; exit 69; }; }
need docker "install Docker Desktop (Engine 28 or newer)"
need kind "brew install kind"
need helm "brew install helm"
need kubectl "brew install kubectl"
need uv "brew install uv"
docker version --format '{{.Server.Version}}' >/dev/null 2>&1 || { echo "Docker is not reachable" >&2; exit 69; }
if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
    echo "a cluster named $CLUSTER exists; remove it with: make kind-clean" >&2
    exit 75
fi
if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "port $PORT on this machine is taken; set K8S_SMOKE_PORT" >&2
    exit 75
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/a2a-k8s.XXXXXX")
export KUBECONFIG="$work/kubeconfig"
forward=""
cleaned=0

diagnose() {
    echo "--- pods" >&2
    kubectl -n "$NS" get pods -o wide >&2 || true
    for pod in $(kubectl -n "$NS" get pods -o name 2>/dev/null); do
        echo "--- $pod" >&2
        kubectl -n "$NS" logs "$pod" --all-containers --tail=15 >&2 || true
    done
}

cleanup() {
    [ "$cleaned" = 1 ] && return 0
    cleaned=1
    if [ -n "$forward" ]; then
        kill "$forward" 2>/dev/null || true
        wait "$forward" 2>/dev/null || true
    fi
    if [ -f "$KUBECONFIG" ]; then
        helm uninstall "$RELEASE" -n "$NS" --wait >/dev/null 2>&1 || true
        # A StatefulSet leaves its claim behind; the cluster goes next, this keeps the order honest.
        kubectl -n "$NS" delete pvc --all --wait=true >/dev/null 2>&1 || true
    fi
    kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
    rm -f "$work/kubeconfig" "$work/facts.json" "$work/forward.log"
    rmdir "$work" 2>/dev/null || true
}
trap cleanup EXIT

now() { date +%s; }

t=$(now)
docker build -q -f lab/Dockerfile \
    --build-arg A2A_BUILD=main \
    --label a2a.project=a2a --label a2a.build=main --label a2a.weak=false \
    -t "$IMAGE" . >/dev/null
t_build=$(( $(now) - t ))

t=$(now)
kind create cluster --config "$KIND_CONFIG" --kubeconfig "$KUBECONFIG" --wait 180s
t_cluster=$(( $(now) - t ))

t=$(now)
kind load docker-image "$IMAGE" --name "$CLUSTER"
t_load=$(( $(now) - t ))

kubectl create namespace "$NS"
kubectl label namespace "$NS" pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=latest

t=$(now)
if ! helm upgrade --install "$RELEASE" "$CHART" -n "$NS" --set "image.tag=${IMAGE#*:}" --wait --timeout 300s ${K8S_SMOKE_HELM_ARGS:-}; then
    diagnose
    exit 1
fi
t_install=$(( $(now) - t ))

kubectl -n "$NS" port-forward --address 127.0.0.1 "svc/${RELEASE}-api" "$PORT:8000" >"$work/forward.log" 2>&1 &
forward=$!
for _ in $(seq 1 30); do
    curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break
    sleep 1
done

node_image=$(grep -o 'kindest/node:[^ ]*' "$KIND_CONFIG" | head -1)
cat >"$work/facts.json" <<JSON
{
 "tools": {
  "kind": "$(kind version | awk '{print $2}')",
  "helm": "$(helm version --short)",
  "kubectl_client": "$(kubectl version --client -o json | uv run --no-project --quiet python -c 'import json,sys; print(json.load(sys.stdin)["clientVersion"]["gitVersion"])')"
 },
 "cluster": {
  "node_image": "$node_image",
  "kubelet": "$(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.kubeletVersion}')",
  "pod_security": "restricted"
 },
 "image": {"tag": "$IMAGE", "id": "$(docker image inspect --format '{{.Id}}' "$IMAGE")"},
 "timings_seconds": {"image_build": $t_build, "cluster_create": $t_cluster, "image_load": $t_load, "helm_install_ready": $t_install}
}
JSON

rc=0
uv run --locked python -m tools.k8s_smoke --base-url "http://127.0.0.1:$PORT" --namespace "$NS" \
    --release "$RELEASE" --facts "$work/facts.json" --out "$OUT" || rc=$?
[ "$rc" = 0 ] || diagnose

cleanup
if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
    echo "cluster $CLUSTER is still there" >&2
    exit 1
fi
exit "$rc"
