#!/usr/bin/env bash
# proves: REQ-REL-017-AC9
# bin/release-candidate-compare.sh CANDIDATE.json DIGESTS.json IMAGES_DIR: the release image Build made must be the
# candidate CI built
# and the personas tested, bit for bit, and then it is the candidate registry's copy by digest. Nothing is pushed unless
# both digests
# equal the candidate's; then each layout (IMAGES_DIR/production and IMAGES_DIR/fips) is pushed by digest, with no tag,
# and read back.
# Exit 1 and the stderr lines of the notes otherwise. `crane` (push) and `skopeo` (inspect, manifest-digest) are fakes first on PATH that log its calls and keeps the
# "registry" in
# a folder. Each refusal is proved for the reason named. Needs jq.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/release-candidate-compare.sh"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
d() { printf 'sha256:%s' "$(printf '%s' "$1" | sha256sum | cut -d' ' -f1)"; }
P=$(d prod) F=$(d fips) P2=$(d prod-other) F2=$(d fips-other)
reg=ghcr.io/fosterstack/cache-candidates
dest=docker://$reg

# fake crane: `push LAYOUT_DIR REF@DIGEST` stores the layout's one blob under the destination digest (the folder
# $work/reg stands for the registry). Every call is logged. $work/copy-fails names the variants whose push fails;
# $work/tampered names the variants the registry stores other bytes for.
# fake skopeo: `inspect --raw REF@DIGEST` prints what is stored, `manifest-digest FILE` prints the sha256 of the file.
mkdir "$work/fakebin" "$work/reg"
cat > "$work/fakebin/crane" <<'EOF'
#!/usr/bin/env bash
echo "crane $*" >> "$WORK/calls.log"
cmd=${1:-}; shift || true
case "$cmd" in
  push)
    [ $# = 2 ] || { echo "fake crane: push takes a layout and a destination: $*" >&2; exit 99; }
    src=$1 dst=$2
    variant=$(basename "$src")
    if grep -qx "$variant" "$WORK/copy-fails" 2> /dev/null; then echo "fake crane: push failed" >&2; exit 1; fi
    case "$dst" in
      ghcr.io/fosterstack/cache-candidates@sha256:*) hex=${dst##*sha256:} ;;
      *) echo "fake crane: the destination must be the registry plus @sha256:<digest>: $dst" >&2; exit 99 ;;
    esac
    if grep -qx "$variant" "$WORK/tampered" 2> /dev/null; then printf tampered > "$WORK/reg/$hex"
    else cp "$src"/blobs/sha256/* "$WORK/reg/$hex"; fi ;;
  *) echo "fake crane: not faked: $cmd" >&2; exit 99 ;;
esac
EOF
cat > "$work/fakebin/skopeo" <<'EOF'
#!/usr/bin/env bash
echo "skopeo $*" >> "$WORK/calls.log"
cmd=${1:-}; shift || true
case "$cmd" in
  inspect)
    ref=${*: -1}
    [ "${1:-}" = --raw ] || { echo "fake skopeo: inspect needs --raw: $*" >&2; exit 99; }
    f="$WORK/reg/${ref##*sha256:}"
    [ -f "$f" ] || { echo "manifest unknown" >&2; exit 1; }
    cat "$f" ;;
  manifest-digest) printf 'sha256:%s\n' "$(sha256sum < "${1:-/dev/stdin}" | cut -d' ' -f1)" ;;
  *) echo "fake skopeo: not faked: $cmd" >&2; exit 99 ;;
esac
EOF
chmod +x "$work/fakebin/crane" "$work/fakebin/skopeo"
export WORK="$work"

# cand PROD FIPS -> candidate.json as verify writes it (the other keys are there too and must not matter)
cand() {
  jq -n --arg p "$1" --arg f "$2" \
    '{tag: "v1.2.0", commit: "0123456789012345678901234567890123456789", version: "1.2.0", production: $p, fips: $f}' \
    > "$work/candidate.json"
}
# digs PROD FIPS -> Build's digests.json with the other items it carries (apks, archives)
digs() {
  jq -n --arg p "$1" --arg f "$2" --arg o "$(d apk)" \
    '{"image-production": $p, "image-fips": $f, "apk-standard-amd64": $o, "archive-linux-amd64": $o}' \
    > "$work/digests.json"
}
# layouts: IMAGES_DIR with one OCI layout per variant; the one blob of each is the string whose sha256 is the digest P
# or F
layouts() {
  local v
  rm -rf "$work/images"
  for v in production fips; do
    mkdir -p "$work/images/$v/blobs/sha256"
    printf '{"imageLayoutVersion": "1.0.0"}' > "$work/images/$v/oci-layout"
    printf '{"schemaVersion": 2, "manifests": []}' > "$work/images/$v/index.json"
  done
  printf prod > "$work/images/production/blobs/sha256/$(d prod | cut -d: -f2)"
  printf fips > "$work/images/fips/blobs/sha256/$(d fips | cut -d: -f2)"
}
run() {
  rc=0; rm -rf "$work/reg"/* "$work/calls.log" "$work/copy-fails" "$work/tampered"
  [ -z "${copy_fails:-}" ] || echo "$copy_fails" > "$work/copy-fails"
  [ -z "${tampered:-}" ] || echo "$tampered" > "$work/tampered"
  PATH="$work/fakebin:$PATH" bash "$script" "$work/candidate.json" "$work/digests.json" "$work/images" \
    > "$work/out" 2> "$work/err" || rc=$?
}
nothing_pushed() { [ ! -s "$work/calls.log" ]; }
copy_line() { echo "crane push $work/images/$1 $reg@$2"; }

accept() { run; if [ "$rc" = 0 ]; then ok "$1"; else bad "$1: exit $rc, wanted 0: $(head -c 200 "$work/err")"; fi; }
# differs NAME VARIANT BUILD CANDIDATE: exit 1 and the one line of the notes, exactly, and nothing pushed
differs() {
  local want="release-candidate-compare: $2 differs: build $3, candidate $4"
  run
  if [ "$rc" = 1 ] && [ "$(cat "$work/err")" = "$want" ] && nothing_pushed; then ok "$1"
  else bad "$1: exit $rc, stderr '$(head -c 300 "$work/err")', wanted exit 1 and '$want' and no crane or skopeo call"; fi
}
# refused NAME WORD...: exit 1, a first stderr line that starts with the tool's name and holds every WORD, nothing
# pushed
refused() {
  local name=$1 w; shift
  run
  if [ "$rc" != 1 ]; then bad "$name: exit $rc, wanted 1"; return; fi
  if [ "$(head -1 "$work/err" | cut -c1-25)" != 'release-candidate-compare' ]; then
    bad "$name: stderr does not start with 'release-candidate-compare': $(head -c 200 "$work/err")"; return
  fi
  for w in "$@"; do
    if ! head -1 "$work/err" | grep -qF -- "$w"
    then bad "$name: the line does not name '$w': $(head -1 "$work/err")"
    return
    fi
  done
  if ! nothing_pushed; then bad "$name: crane or skopeo was called: $(cat "$work/calls.log")"; return; fi
  ok "$name -> refused naming $*"
}

layouts
cand "$P" "$F"; digs "$P" "$F"
accept "both digests equal: exit 0 (the other items of digests.json and candidate.json do not matter)"
if [ ! -s "$work/out" ]
then ok "exit 0 prints nothing on stdout"
else bad "stdout is not empty: $(head -c 200 "$work/out")"
fi
want=$(printf '%s\n%s\n' "$(copy_line production "$P")" "$(copy_line fips "$F")")
if grep -qxF "$(copy_line production "$P")" "$work/calls.log" \
  && grep -qxF "$(copy_line fips "$F")" "$work/calls.log"
then
  ok "each layout is pushed by crane push to the candidate registry, by digest"
else bad "the pushes are not the two lines of the notes: wanted '$want', got '$(cat "$work/calls.log")'"; fi
if grep -F "$reg:" "$work/calls.log" > /dev/null; then bad "a destination carries a tag: $(cat "$work/calls.log")"
else ok "no destination carries a tag (the candidate's own tag never moves)"; fi
if grep -qF 'inspect --raw' "$work/calls.log" && grep -qF 'manifest-digest' "$work/calls.log"; then
  ok "each pushed digest is read back with inspect --raw and manifest-digest"
else bad "the read back is missing from the calls: $(cat "$work/calls.log")"; fi
if [ "$(grep -c "inspect --raw $dest@" "$work/calls.log")" = 2 ] \
  && grep -qF "inspect --raw $dest@$P" "$work/calls.log" \
  && grep -qF "inspect --raw $dest@$F" "$work/calls.log"; then ok "the read back asks for the candidate's two digests"
else bad "the read back is not for the two candidate digests: $(cat "$work/calls.log")"; fi

cand "$P" "$F"; digs "$P2" "$F"
differs "production differs: exit 1 and the line names production, Build's digest and the candidate's" \
  production "$P2" "$P"

cand "$P" "$F"; digs "$P" "$F2"
differs "fips differs: exit 1 and the line names fips, Build's digest and the candidate's" fips "$F2" "$F"

cand "$P" "$F"; digs "$F" "$P"
run
if [ "$rc" = 1 ] \
  && grep -qxF "release-candidate-compare: production differs: build $F, candidate $P" "$work/err" \
  && nothing_pushed
then
  ok "the two digests swapped between the variants differ (a digest must match its own variant)"
else bad "swapped digests: exit $rc, $(head -c 300 "$work/err")"; fi

cand "$P" "$F"; digs "$P2" "$F2"
run
if [ "$rc" = 1 ] && [ "$(wc -l < "$work/err")" = 2 ] && nothing_pushed \
  && grep -qxF "release-candidate-compare: production differs: build $P2, candidate $P" "$work/err" \
  && grep -qxF "release-candidate-compare: fips differs: build $F2, candidate $F" "$work/err"; then
  ok "both differ: exit 1, one line per variant, nothing pushed"
else bad "both differ: exit $rc, stderr '$(head -c 300 "$work/err")'"; fi

# a missing digest: the variant is named
cand "$P" "$F"
digs "$P" "$F"
jq 'del(.["image-fips"])' "$work/digests.json" > "$work/x" \
  && mv "$work/x" "$work/digests.json"
refused "image-fips missing from digests.json" fips
cand "$P" "$F"
digs "$P" "$F"
jq 'del(.["image-production"])' "$work/digests.json" > "$work/x" \
  && mv "$work/x" "$work/digests.json"
refused "image-production missing from digests.json" production
cand "$P" "$F"
digs "$P" "$F"
jq 'del(.fips)' "$work/candidate.json" > "$work/x" \
  && mv "$work/x" "$work/candidate.json"
refused "fips missing from candidate.json" fips
cand "$P" "$F"
digs "$P" "$F"
jq 'del(.production)' "$work/candidate.json" > "$work/x" \
  && mv "$work/x" "$work/candidate.json"
refused "production missing from candidate.json" production
cand "$P" ""; digs "$P" ""
refused "an empty fips digest on both sides (equal, but not a digest)" fips

# a malformed digest is refused even when both sides say the same thing, and the line names the variant and both digests
a64=$(printf 'a%.0s' $(seq 64))
for m in "sha256:abc" "sha256:${a64^^}" "md5:$a64" "$a64" "sha256:${a64:1}g"; do
  cand "$m" "$F"; digs "$m" "$F"
  refused "a malformed production digest on both sides ($m)" production "$m"
  cand "$P" "$m"; digs "$P" "$F"
  refused "a malformed fips digest in candidate.json ($m)" fips "$m" "$F"
  cand "$P" "$F"; digs "$m" "$F"
  refused "a malformed production digest in Build's digests.json ($m)" production "$m" "$P"
done

# unusable inputs
cand "$P" "$F"; digs "$P" "$F"; printf '{not json' > "$work/digests.json"
refused "digests.json is not JSON"
cand "$P" "$F"; digs "$P" "$F"; printf '{not json' > "$work/candidate.json"
refused "candidate.json is not JSON"
cand "$P" "$F"; digs "$P" "$F"; rm "$work/digests.json"
refused "digests.json does not exist"
cand "$P" "$F"; digs "$P" "$F"; rm "$work/candidate.json"
refused "candidate.json does not exist"

# the push: a failing push and a read back that differs
cand "$P" "$F"; digs "$P" "$F"
copy_fails=fips run; copy_fails=
if [ "$rc" = 1 ] && grep -qxF "release-candidate-compare: cannot push fips to the candidate registry" "$work/err"; then
  ok "a failing crane push of fips: exit 1 and the line names fips"
else bad "failing copy of fips: exit $rc, stderr '$(head -c 300 "$work/err")'"; fi
copy_fails=production run; copy_fails=
if [ "$rc" = 1 ] \
  && grep -qxF "release-candidate-compare: cannot push production to the candidate registry" "$work/err"
then
  ok "a failing crane push of production: exit 1 and the line names production"
else bad "failing copy of production: exit $rc, stderr '$(head -c 300 "$work/err")'"; fi
tampered=fips run; tampered=
if [ "$rc" = 1 ] && grep -qxF "release-candidate-compare: fips read back $(d tampered), candidate $F" "$work/err"; then
  ok "a registry that returns other bytes for fips: exit 1 and the line names the read back digest and the candidate's"
else bad "tampered fips: exit $rc, stderr '$(head -c 300 "$work/err")'"; fi
tampered=production run; tampered=
if [ "$rc" = 1 ] \
  && grep -qxF "release-candidate-compare: production read back $(d tampered), candidate $P" "$work/err"
then
  ok "a registry that returns other bytes for production: exit 1, the read back digest and the candidate's are named"
else bad "tampered production: exit $rc, stderr '$(head -c 300 "$work/err")'"; fi

# the argument count: the old two-argument form, none and four are a usage line
cand "$P" "$F"; digs "$P" "$F"
for args in "" "$work/candidate.json $work/digests.json" "$work/candidate.json $work/digests.json $work/images extra"
do
  rc=0; rm -f "$work/calls.log"
  # shellcheck disable=SC2086 # the words are paths without spaces
  PATH="$work/fakebin:$PATH" bash "$script" $args > "$work/out" 2> "$work/err" || rc=$?
  if [ "$rc" = 1 ] \
    && [ "$(wc -l < "$work/err")" = 1 ] \
    && head -1 "$work/err" | grep -qF 'release-candidate-compare: usage' \
    && nothing_pushed; then ok "$(echo "$args" | wc -w) arguments: a usage line, exit 1, nothing pushed"
  else bad "$(echo "$args" | wc -w) arguments: exit $rc, stderr '$(head -c 300 "$work/err")'"; fi
done

echo "release-candidate-compare: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
