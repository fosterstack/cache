#!/usr/bin/env bash
# bin/acceptance-serve.sh SUITE main|capped|stop   (SUITE: gradle | maven); gradle also takes pq: TLS with post-quantum key exchange only
# Starts the candidate image IMAGE_REF the way the suite's own server step starts it (same container name, port,
# environment and health wait; no registry login: Check loads the candidate from Build's tarball), or removes every
# suite container. Used by the Check acceptance wrapper (REQ-CHAIN-006-AC5). The Maven password below is the suite's
# fixture credential, the one its settings.xml step writes; it protects nothing.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/acceptance-err-trap.sh"
LGROOT=$PWD
# every request to the cache under test goes through the loopback helper (REQ-SUP-001-AC24)
lg() { (cd "$LGROOT" && sh bin/loopback-get.sh "$@"); }
suite=${1:-} what=${2:-}
mounts=()
case "$suite:$what" in
  gradle:main) name=fscache-acc port=18095 envs=(FSCACHE_ANONYMOUS_LEVEL=readwrite) ;;
  gradle:capped) name=fscache-capped port=18096 envs=(FSCACHE_ANONYMOUS_LEVEL=readwrite FSCACHE_MAX_BYTES=49152) ;;
  maven:main) name=fscache-mvn-acc port=18098 envs=(FSCACHE_USERNAME=mvn FSCACHE_PASSWORD=acceptance-secret) ;;
  maven:capped)
    name=fscache-mvn-capped port=18099
    envs=(FSCACHE_MAX_BYTES=262144 FSCACHE_USERNAME=mvn FSCACHE_PASSWORD=acceptance-secret) ;;
  gradle:pq)
    name=fscache-pq port=18097
    envs=(FSCACHE_ANONYMOUS_LEVEL=readwrite FSCACHE_TLS_POST_QUANTUM_ONLY=1 FSCACHE_TLS_CERT=/tls/cert.pem FSCACHE_TLS_KEY=/tls/key.pem)
    [ -d "${PQ_TLS_DIR:-}" ] || { echo "acceptance-serve: PQ_TLS_DIR names no directory" >&2; exit 2; }
    mounts=(-v "$PQ_TLS_DIR:/tls:ro") ;;
  gradle:stop|maven:stop)
    docker rm -f fscache-acc fscache-capped fscache-mvn-acc fscache-mvn-capped fscache-pq > /dev/null 2>&1 || true
    exit 0 ;;
  *) echo "acceptance-serve: unknown suite or action: $suite $what" >&2; exit 2 ;;
esac
[ -n "${IMAGE_REF:-}" ] || { echo "acceptance-serve: IMAGE_REF is unset" >&2; exit 2; }
hex=${IMAGE_REF#sha256:}
if [ "$hex" = "$IMAGE_REF" ] || [ "${#hex}" -ne 64 ] ||
  [ "$(printf %s "$hex" | tr -cd 0123456789abcdef | wc -c)" -ne 64 ]; then
  printf 'acceptance-serve: IMAGE_REF must be content-addressed' >&2
  printf ' (an image ID sha256:<64 hex>), got: %q\n' "$IMAGE_REF" >&2
  exit 2
fi
# Only the inspected image ID is tagged to the fixed local name (a fixed name, so no variable image is run); right
# before the container starts the name must still resolve to exactly that ID
id=$(docker image inspect --format '{{.Id}}' "$IMAGE_REF") || {
  echo "acceptance-serve: docker could not inspect $IMAGE_REF" >&2
  exit 2
}
[[ "$id" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  printf 'acceptance-serve: docker named no image ID for %q\n' "$IMAGE_REF" >&2
  exit 2
}
docker tag "$id" localhost/fscache-serve-candidate
docker image inspect --format '{{.Id}}' localhost/fscache-serve-candidate | grep -qxF "$id" || {
  echo "acceptance-serve: localhost/fscache-serve-candidate no longer resolves to $id (re-tagged)," \
    "nothing is started" >&2
  exit 1
}
if [ "$what" = pq ] && [ ! -e "$PQ_TLS_DIR/cert.pem" ]; then
  # a test certificate for this run, readable by the image's own user
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -keyout "$PQ_TLS_DIR/key.pem" -out "$PQ_TLS_DIR/cert.pem" 2> /dev/null
  chmod 644 "$PQ_TLS_DIR/key.pem" "$PQ_TLS_DIR/cert.pem"
fi
# the suite's NAME=value words, one per line
docker run --pull=never -d --name "$name" --env-file /dev/stdin -p "127.0.0.1:$port:8080" \
  "${mounts[@]}" localhost/fscache-serve-candidate <<< "$(printf '%s\n' "${envs[@]}")"
for _ in $(seq 1 20); do
  if [ "$what" = pq ]; then
    # the port speaks only TLS: a refused or reset connection is no health answer, so ready is a listening port
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2> /dev/null && exit 0
  else
    lg -sf "http://localhost:$port/healthz" && exit 0
  fi
  sleep 0.5
done
echo "candidate $name never became healthy" >&2
docker logs "$name" >&2 || true
exit 1
