#!/usr/bin/env bash
# bin/acceptance-k8s.sh: the Kubernetes deployment suite (REQ-DEPLOY-003-AC1). CANDIDATE_LOCAL is the candidate's local
# tag. kind, kubectl and yq come from the runner image (REQ-CHAIN-006-AC14).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/acceptance-err-trap.sh"
export CLIENT_LOCAL=fscache-client:accept

# the cluster, the node image by digest (kind v0.33.0 release notes)
create_cluster() (
kind create cluster --name fscache-accept \
  --image kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
)

# the candidate bin/check-acceptance.sh loaded and tagged as $CANDIDATE_LOCAL
load_candidate() (
kind load docker-image "$CANDIDATE_LOCAL" --name fscache-accept
)

write_manifests() (
python3 bin/acceptance-k8s-manifests.py
yq -i '(select(.kind == "Deployment").spec.template.spec.containers[] | select(.image == "ghcr.io/fosterstack/cache:vX.Y.Z"))
  |= (.image = strenv(CANDIDATE_LOCAL) | .imagePullPolicy = "Never")' /tmp/fscache-k8s.yaml
cat /tmp/fscache-k8s.yaml
)

apply_manifests() (
kubectl apply -f /tmp/fscache-k8s.yaml
kubectl rollout status deploy/fscache --timeout=180s \
  || {
    kubectl describe pods -l app.kubernetes.io/name=fscache
    kubectl logs -l app.kubernetes.io/name=fscache --tail=50
    exit 1
  }
)

write_runner_pod() (
cat > /tmp/runner-pod.yaml <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: fscache-runner
  labels:
    app.kubernetes.io/name: fscache-runner
spec:
  restartPolicy: Never
  containers:
    - name: runner
      image: $CLIENT_LOCAL
      imagePullPolicy: Never
      command: ["sleep", "3600"]
YAML
yq -i '.spec.containers[0].env = load("/tmp/runner-spec.yaml").spec.containers[0].env' /tmp/runner-pod.yaml
cat /tmp/runner-pod.yaml
)

load_client_image() (
client=curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69
docker pull -q "$client" && docker tag "$client" "$CLIENT_LOCAL"
kind load docker-image "$CLIENT_LOCAL" --name fscache-accept
)

start_runner_pod() (
kubectl apply -f /tmp/runner-pod.yaml
kubectl wait --for=condition=Ready pod/fscache-runner --timeout=90s \
  || { kubectl describe pod fscache-runner; exit 1; }
)

check_runner_env() (
# Assert the NAMES the settings.gradle.kts reads are defined and
# non-empty inside the pod; never echo the values. A regressed
# mapping (wrong names, or an envFrom shortcut) leaves these unset.
# shellcheck disable=SC2016
kubectl exec fscache-runner -- sh -c '
  [ -n "$FSCACHE_USERNAME" ] || { echo "FSCACHE_USERNAME is empty or unset in the runner pod" >&2; exit 1; }
  [ -n "$FSCACHE_PASSWORD" ] || { echo "FSCACHE_PASSWORD is empty or unset in the runner pod" >&2; exit 1; }'
)

wait_for_cluster_dns() (
kubectl exec fscache-runner -- timeout 90 sh -c 'until getent hosts fscache >/dev/null; do sleep 1; done' \
  || { echo "cluster DNS did not answer for the name fscache within 90 seconds" >&2; exit 1; }
)

check_runner_roundtrip() (
# Use ONLY the credentials the documented env block injected (never
# read out-of-band from the Secret) against the cluster-internal
# Service. A broken mapping yields empty creds -> 401 -> failure.
# shellcheck disable=SC2016
kubectl exec fscache-runner -- sh -c \
  'curl -sf -u "$FSCACHE_USERNAME:$FSCACHE_PASSWORD" -X PUT --data-binary runner-roundtrip \
    http://fscache/runnerkey123 -o /dev/null'
got=$(kubectl exec fscache-runner -- sh -c \
  'curl -sf -u "$FSCACHE_USERNAME:$FSCACHE_PASSWORD" http://fscache/runnerkey123')
[ "$got" = runner-roundtrip ] || { echo "runner-pod authenticated round-trip failed (got: $got)" >&2; exit 1; }
)

check_documented_smoke() (
python3 bin/acceptance-k8s-smoke.py
echo "REQ-DEPLOY-003-AC1: manifests + runner env block + smoke commands from docs/kubernetes.md pass"
)

# The cluster listens on loopback: leave none behind, pass or fail (the personas refuse to start with one up).
trap 'kind delete cluster --name fscache-accept' EXIT
create_cluster
load_candidate
write_manifests
apply_manifests
write_runner_pod
load_client_image
start_runner_pod
check_runner_env
wait_for_cluster_dns
check_runner_roundtrip
check_documented_smoke
echo 'results=[{"ac":"REQ-DEPLOY-003-AC1","result":"pass"}]' >> "$GITHUB_OUTPUT"
