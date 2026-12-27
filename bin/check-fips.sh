#!/usr/bin/env bash
# bin/check-fips.sh --digests FILE --images DIR --out DIR
# The FIPS start check (REQ-CHAIN-006-AC6, AC19) on each candidate image, DIR/production and DIR/fips: its /statusz
# must report exactly the posture of its variant, and over TLS 1.2 only the -fips image may refuse a handshake without
# the Extended Master Secret (RFC 7627). Writes OUT/fips-result.json: booleans and the module version only; the
# certificate number is a documented mapping, not something a binary reports, so it is never written.
set -euo pipefail
# an OCI layout directory; a docker-save tarball or any other directory is refused
is_layout() { [ -d "$1" ] && [ -f "$1/oci-layout" ] && [ -f "$1/index.json" ]; }
usage() { echo "usage: check-fips.sh --digests FILE --images DIR --out DIR" >&2; exit 2; }
fail() { echo "check-fips: $*" >&2; exit 1; }
digests="" images="" out=""
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || usage
  case "$1" in
    --digests) digests=$2 ;;
    --images) images=$2 ;;
    --out) out=$2 ;;
    *) usage ;;
  esac
  shift 2
done
[ -n "$digests" ] && [ -n "$images" ] && [ -n "$out" ] || usage
[ -f "$digests" ] || fail "the digest list $digests does not exist"
[ -d "$images" ] || fail "the image directory $images does not exist"
for v in production fips; do
  d=$(jq -r --arg k "image-$v" '.[$k] // empty' "$digests")
  hex=${d#sha256:}
  [[ $d == "sha256:$hex" && ${#hex} -eq 64 && $hex != *[!0123456789abcdef]* ]] ||
    fail "the digest list has no image-$v digest"
  is_layout "$images/$v" ||
    fail "the $v image $images/$v is missing or not an OCI layout directory (oci-layout and index.json)"
done
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT   # no docker has run yet: the container cleanup below is installed once the bind has passed
# the images are the ones Build recorded, bound to digests.json before any load or start (REQ-SUP-001-AC39)
python3 bin/check-bind.py --digests "$digests" --images "$images" || exit 1
cleanup() {
  rm -rf "$tmp"
  for v in production fips; do docker rm -f "fscache-check-$v" "fscache-check-$v-tls" > /dev/null 2>&1 || true; done
}
trap cleanup EXIT

# The note is compared WHOLE and with its boolean: a longer version (v1.26.01), another suffix, a note without the
# certificate line or a contradiction between the two is not the validated-module posture.
FIPS_NOTE="active (Go validated module v1.26.0, CMVP cert #5581)"
arch=$(uname -m); arch=${arch/x86_64/amd64}; arch=${arch/aarch64/arm64}   # the chip's own image
failed=0
results="[]"
for v in production fips; do
  d=$(jq -r --arg k "image-$v" '.[$k]' "$digests")
  name="fscache-check-$v"
  bash bin/layout-archive.sh "$images/$v" "$arch" "$tmp/$v.tar" "fscache:$v" > /dev/null &&
    loaded=$(docker load -i "$tmp/$v.tar") ||
    { echo "check-fips: $v: the image could not be loaded" >&2; failed=1; continue; }
  ref=$(sed -n 's/^Loaded image: //p; s/^Loaded image ID: //p' <<< "$loaded" | tail -1)
  [ -n "$ref" ] || { echo "check-fips: $v: docker load named no image" >&2; failed=1; continue; }
  docker tag "$ref" "localhost/fscache-$v-image"   # a fixed name per image, run with --pull=never
  if [ "$v" = fips ]; then
    docker run --pull=never -d --name "$name" -e FSCACHE_ANONYMOUS_LEVEL=readwrite -p 127.0.0.1::8080 \
      localhost/fscache-fips-image > /dev/null
  else
    docker run --pull=never -d --name "$name" -e FSCACHE_ANONYMOUS_LEVEL=readwrite -p 127.0.0.1::8080 \
      localhost/fscache-production-image > /dev/null
  fi || {
    echo "check-fips: $v: the image did not start" >&2; failed=1; continue
  }
  port=$(docker port "$name" 8080/tcp | sed -n '1s/.*://p')
  status=""
  for _ in $(seq 20); do
    if status=$(curl -sf --max-time 5 "http://127.0.0.1:${port}/statusz"); then break; fi
    status=""; sleep 0.5
  done
  if [ -z "$status" ]; then
    echo "check-fips: $v: no readable /statusz (no silent pass)" >&2
    docker logs "$name" >&2 || true; failed=1; continue
  fi
  if ! jq -e 'type == "object" and (.fips140 | type) == "boolean"' <<< "$status" > /dev/null 2>&1; then
    echo "check-fips: $v: /statusz is not JSON with a boolean fips140 field" >&2; failed=1; continue
  fi
  fips=$(jq -r '.fips140' <<< "$status"); note=$(jq -r '.fips140_note // ""' <<< "$status")
  module=null
  # the note is compared as the JSON string itself (a shell variable would drop a trailing newline of the note)
  jq -e --arg n "$FIPS_NOTE" '.fips140 == true and .fips140_note == $n' <<< "$status" > /dev/null 2>&1 &&
    module='"v1.26.0"'
  jq -e '.fips140 == false and .fips140_note == "off"' <<< "$status" > /dev/null 2>&1 && prod_ok=1 || prod_ok=0
  case "$v" in
    fips)
      if [ "$fips" != true ] || [ "$module" = null ]; then
        echo "check-fips: fips: the -fips image must report the FIPS mode active with the validated module v1.26.0;" \
          "it reports fips140=$fips, note: $note" >&2
        failed=1
      fi ;;
    production)
      if [ "$prod_ok" != 1 ]; then
        echo "check-fips: production: the production image must report the FIPS mode off with the note off, exactly;" \
          "it reports fips140=$fips, note: $note" >&2
        failed=1
      fi ;;
  esac
  results=$(jq -c --arg n "$v" --arg d "$d" --argjson f "$fips" --argjson m "$module" \
    '. + [{name: $n, digest: $d, fips140: $f, validated_module: $m}]' <<< "$results")
done

# ---- TLS 1.2 with and without EMS (REQ-CHAIN-006-AC19) ----
# The test certificate is thrown away with $tmp. The image runs as another user, so the files are made readable to all.
mkdir "$tmp/tls" && chmod 755 "$tmp/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout "$tmp/tls/key.pem" \
  -out "$tmp/tls/cert.pem" -subj /CN=localhost -days 1 > /dev/null 2>&1 ||
  fail "the test certificate could not be made"
chmod 644 "$tmp/tls/key.pem" "$tmp/tls/cert.pem"
printf '%s\n' 'openssl_conf = openssl_init' '[openssl_init]' 'ssl_conf = ssl_sect' '[ssl_sect]' \
  'system_default = system_default_sect' '[system_default_sect]' 'Options = -ExtendedMasterSecret' > "$tmp/no-ems.cnf"
# hs IMAGE CASE PORT: one TLS 1.2 handshake, with EMS (the client's default) or without it: accepted, refused or
# failed. refused is only the server's fatal alert in the trace (a Received Record holding Level=fatal); any other exit
# (EOF, reset, a time limit, an alert the client sent) is failed: no proof the server rejected anything.
hs() {
  if [ "$2" = with ]; then
    openssl s_client -connect "127.0.0.1:$3" -tls1_2 -trace < /dev/null > "$tmp/$1-$2.trace" 2>&1 &&
      { echo accepted; return; }
  else
    OPENSSL_CONF="$tmp/no-ems.cnf" openssl s_client -connect "127.0.0.1:$3" -tls1_2 -trace < /dev/null \
      > "$tmp/$1-$2.trace" 2>&1 && { echo accepted; return; }
  fi
  awk '/^Sent Record/ {r = 0} /^Received Record/ {r = 1} r && /Level=fatal/ {f = 1} END {exit !f}' "$tmp/$1-$2.trace" &&
    echo refused || echo failed
}
# trace_ok IMAGE CASE: the trace shows the ClientHello, so a refusal is not a client that never spoke, and the EMS
# extension is in the hello exactly when it should be.
trace_ok() {
  local want=0 n
  [ "$2" = with ] && want=1
  grep -q ClientHello "$tmp/$1-$2.trace" || return 1
  n=$(grep -c 'extended_master_secret' "$tmp/$1-$2.trace" || true)
  if [ "$want" = 1 ]; then [ "$n" -ge 1 ]; else [ "$n" = 0 ]; fi
}
tls="{}"
for v in production fips; do
  name="fscache-check-$v-tls"
  if [ "$v" = fips ]; then
    docker run --pull=never -d --name "$name" -e FSCACHE_ANONYMOUS_LEVEL=readwrite -p 127.0.0.1::8080 \
      -v "$tmp/tls:/tls:ro" -e FSCACHE_TLS_CERT=/tls/cert.pem -e FSCACHE_TLS_KEY=/tls/key.pem \
      localhost/fscache-fips-image > /dev/null
  else
    docker run --pull=never -d --name "$name" -e FSCACHE_ANONYMOUS_LEVEL=readwrite -p 127.0.0.1::8080 \
      -v "$tmp/tls:/tls:ro" -e FSCACHE_TLS_CERT=/tls/cert.pem -e FSCACHE_TLS_KEY=/tls/key.pem \
      localhost/fscache-production-image > /dev/null
  fi || {
    echo "check-fips: $v: the image did not start with TLS" >&2; failed=1; continue
  }
  port=$(docker port "$name" 8080/tcp | sed -n '1s/.*://p')
  with=refused
  for _ in $(seq 20); do   # the first handshake with EMS also waits for the server to listen
    with=$(hs "$v" with "$port"); [ "$with" = accepted ] && break; sleep 0.5
  done
  without=refused
  if [ "$with" = accepted ]; then
    without=$(hs "$v" without "$port")
  fi
  if [ "$with" != accepted ]; then
    echo "check-fips: $v: tls12-with-ems: a TLS 1.2 handshake with EMS must be accepted; it was not" >&2
    docker logs "$name" >&2 || true; failed=1
  elif ! trace_ok "$v" with; then
    echo "check-fips: $v: tls12-with-ems: the trace of the handshake shows no ClientHello with the EMS extension," \
      "so the case proves nothing" >&2; failed=1
  elif ! trace_ok "$v" without; then
    echo "check-fips: $v: tls12-without-ems: the trace of the handshake shows no ClientHello, or one that still" \
      "offers the EMS extension, so the case proves nothing" >&2; failed=1
  elif [ "$without" = failed ]; then
    echo "check-fips: $v: tls12-without-ems: the handshake ended with no fatal alert from the server (EOF, reset" \
      "or an error), so it is neither accepted nor refused" >&2; failed=1
  elif [ "$v" = fips ] && [ "$without" != refused ]; then
    echo "check-fips: fips: tls12-without-ems: the -fips image must refuse a TLS 1.2 handshake without EMS;" \
      "it accepted it" >&2; failed=1
  elif [ "$v" = production ] && [ "$without" != accepted ]; then
    echo "check-fips: production: tls12-without-ems: the production image must accept a TLS 1.2 handshake without" \
      "EMS; it refused it" >&2; failed=1
  fi
  tls=$(jq -c --arg n "$v" --arg a "$with" --arg b "$without" \
    '. + {($n): {tls12_with_ems: $a, tls12_without_ems: $b}}' <<< "$tls")
done
jq -n --argjson i "$results" --argjson t "$tls" '{images: ($i | map(. + ($t[.name] // {})))}' > "$out/fips-result.json"
[ "$failed" = 0 ] || exit 1
echo "check-fips: the -fips image runs the validated module v1.26.0 and the production image reports FIPS off"
