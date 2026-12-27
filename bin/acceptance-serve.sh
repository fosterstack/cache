#!/usr/bin/env bash
# bin/acceptance-serve.sh SUITE main|capped|stop   (SUITE: gradle | maven)
# gradle also takes pq: TLS with post-quantum key exchange only
# Starts the candidate image IMAGE_REF the way the suite's own server step starts it (same container name, port,
# environment and health wait; no registry login: Check loads the candidate from Build's tarball), or removes every
# suite container. Used by the Check acceptance wrapper (REQ-CHAIN-006-AC5). The Maven password below is the suite's
# fixture credential; it protects nothing.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/acceptance-err-trap.sh"
suite=${1:-} what=${2:-}
mounts=()
case "$suite:$what" in
  gradle:main) name=fscache-acc port=18095 envs=(-e FSCACHE_ANONYMOUS_LEVEL=readwrite) ;;
  gradle:capped)
    name=fscache-capped port=18096
    envs=(-e FSCACHE_ANONYMOUS_LEVEL=readwrite -e FSCACHE_MAX_BYTES=49152) ;;
  maven:main)
    name=fscache-mvn-acc port=18098
    envs=(-e FSCACHE_USERNAME=mvn -e FSCACHE_PASSWORD=acceptance-secret) ;;
  maven:capped)
    name=fscache-mvn-capped port=18099
    envs=(-e FSCACHE_MAX_BYTES=262144 -e FSCACHE_USERNAME=mvn -e FSCACHE_PASSWORD=acceptance-secret) ;;
  gradle:pq)
    name=fscache-pq port=18097
    envs=(-e FSCACHE_ANONYMOUS_LEVEL=readwrite -e FSCACHE_TLS_POST_QUANTUM_ONLY=1
      -e FSCACHE_TLS_CERT=/tls/cert.pem -e FSCACHE_TLS_KEY=/tls/key.pem)
    [ -d "${PQ_TLS_DIR:-}" ] || { echo "acceptance-serve: PQ_TLS_DIR names no directory" >&2; exit 2; }
    mounts=(-v "$PQ_TLS_DIR:/tls:ro") ;;
  gradle:stop|maven:stop)
    docker rm -f fscache-acc fscache-capped fscache-mvn-acc fscache-mvn-capped fscache-pq > /dev/null 2>&1 || true
    exit 0 ;;
  *) echo "acceptance-serve: unknown suite or action: $suite $what" >&2; exit 2 ;;
esac
# matches sha256: and 64 lowercase hex digits; refuses a tag such as fscache:latest
[[ "${IMAGE_REF:-}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  printf 'acceptance-serve: IMAGE_REF must be content-addressed' >&2
  printf ' (an image ID sha256:<64 hex>), got: %q\n' "${IMAGE_REF:-}" >&2
  exit 2
}
if [ "$what" = pq ] && [ ! -e "$PQ_TLS_DIR/cert.pem" ]; then
  # a test certificate for this run, readable by the image's own user
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -keyout "$PQ_TLS_DIR/key.pem" \
    -out "$PQ_TLS_DIR/cert.pem" 2> /dev/null
  chmod 644 "$PQ_TLS_DIR/key.pem" "$PQ_TLS_DIR/cert.pem"
fi
docker run --pull=never -d --name "$name" "${envs[@]}" -p "127.0.0.1:$port:8080" "${mounts[@]}" "$IMAGE_REF"
for _ in $(seq 1 20); do
  if [ "$what" = pq ]; then
    # the port speaks only TLS: a refused or reset connection is no health answer, so ready is a listening port
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2> /dev/null && exit 0
  else
    curl -sf "http://localhost:$port/healthz" && exit 0
  fi
  sleep 0.5
done
echo "candidate $name never became healthy" >&2
docker logs "$name" >&2 || true
exit 1
