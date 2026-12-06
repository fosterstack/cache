#!/usr/bin/env bash
# proves: REQ-REL-017-AC9
# bin/release-candidate-compare.sh CANDIDATE.json DIGESTS.json: the release image Build made must be the candidate CI built and the personas tested, bit for bit.
# Exit 0 only when image-production and image-fips of Build's digests.json equal production and fips of candidate.json; otherwise exit 1 and one stderr line
# "release-candidate-compare: <variant> differs: build <digest>, candidate <digest>". Each refusal is proved for the reason named. Needs jq.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/release-candidate-compare.sh"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
d() { printf 'sha256:%s' "$(printf '%s' "$1" | sha256sum | cut -d' ' -f1)"; }
P=$(d prod) F=$(d fips) P2=$(d prod-other) F2=$(d fips-other)

# cand PROD FIPS -> candidate.json as verify writes it (the other keys are there too and must not matter)
cand() { jq -n --arg p "$1" --arg f "$2" '{tag: "v1.2.0", commit: "0123456789012345678901234567890123456789", version: "1.2.0", production: $p, fips: $f}' > "$work/candidate.json"; }
# digs PROD FIPS -> Build's digests.json with the other items it carries (apks, archives)
digs() { jq -n --arg p "$1" --arg f "$2" --arg o "$(d apk)" '{"image-production": $p, "image-fips": $f, "apk-standard-amd64": $o, "archive-linux-amd64": $o}' > "$work/digests.json"; }
run() { rc=0; bash "$script" "$work/candidate.json" "$work/digests.json" > "$work/out" 2> "$work/err" || rc=$?; }

accept() { run; if [ "$rc" = 0 ]; then ok "$1"; else bad "$1: exit $rc, wanted 0: $(head -c 200 "$work/err")"; fi; }
# differs NAME VARIANT BUILD CANDIDATE: exit 1 and the one line of the notes, exactly
differs() {
  local want="release-candidate-compare: $2 differs: build $3, candidate $4"
  run
  if [ "$rc" = 1 ] && [ "$(cat "$work/err")" = "$want" ]; then ok "$1"; else bad "$1: exit $rc, stderr '$(head -c 300 "$work/err")', wanted exit 1 and '$want'"; fi
}
# refused NAME WORD...: exit 1 and a first stderr line that starts with the tool's name and holds every WORD
refused() {
  local name=$1; shift
  run
  if [ "$rc" != 1 ]; then bad "$name: exit $rc, wanted 1"; return; fi
  if ! head -1 "$work/err" | grep -q '^release-candidate-compare: '; then bad "$name: stderr does not start with 'release-candidate-compare: ': $(head -c 200 "$work/err")"; return; fi
  local w; for w in "$@"; do
    if ! head -1 "$work/err" | grep -qF -- "$w"; then bad "$name: the line does not name '$w': $(head -1 "$work/err")"; return; fi
  done
  ok "$name -> refused naming $*"
}

cand "$P" "$F"; digs "$P" "$F"
accept "both digests equal: exit 0 (the other items of digests.json and candidate.json do not matter)"

cand "$P" "$F"; digs "$P2" "$F"
differs "production differs: exit 1 and the line names production, Build's digest and the candidate's" production "$P2" "$P"

cand "$P" "$F"; digs "$P" "$F2"
differs "fips differs: exit 1 and the line names fips, Build's digest and the candidate's" fips "$F2" "$F"

cand "$P" "$F"; digs "$F" "$P"
run
if [ "$rc" = 1 ] && grep -q "^release-candidate-compare: production differs: build $F, candidate $P\$" "$work/err"; then ok "the two digests swapped between the variants differ (a digest must match its own variant)"; else bad "swapped digests: exit $rc, $(head -c 300 "$work/err")"; fi

cand "$P" "$F"; digs "$P2" "$F2"
run
lines=$(grep -c '^release-candidate-compare: \(production\|fips\) differs: build sha256:[0-9a-f]\{64\}, candidate sha256:[0-9a-f]\{64\}$' "$work/err" || true)
if [ "$rc" = 1 ] && [ "$lines" -ge 1 ] && [ "$lines" = "$(wc -l < "$work/err")" ]; then ok "both differ: exit 1, every stderr line is a line of the notes"; else bad "both differ: exit $rc, stderr '$(head -c 300 "$work/err")'"; fi

# a missing digest: the variant is named
cand "$P" "$F"; digs "$P" "$F"; jq 'del(.["image-fips"])' "$work/digests.json" > "$work/x" && mv "$work/x" "$work/digests.json"
refused "image-fips missing from digests.json" fips
cand "$P" "$F"; digs "$P" "$F"; jq 'del(.["image-production"])' "$work/digests.json" > "$work/x" && mv "$work/x" "$work/digests.json"
refused "image-production missing from digests.json" production
cand "$P" "$F"; digs "$P" "$F"; jq 'del(.fips)' "$work/candidate.json" > "$work/x" && mv "$work/x" "$work/candidate.json"
refused "fips missing from candidate.json" fips
cand "$P" "$F"; digs "$P" "$F"; jq 'del(.production)' "$work/candidate.json" > "$work/x" && mv "$work/x" "$work/candidate.json"
refused "production missing from candidate.json" production
cand "$P" ""; digs "$P" ""
refused "an empty fips digest on both sides (equal, but not a digest)" fips

# a malformed digest is refused even when both sides say the same thing, and the line names the variant and both digests
for m in "sha256:abc" "sha256:$(printf 'A%.0s' $(seq 64))" "md5:$(printf 'a%.0s' $(seq 64))" "$(printf 'a%.0s' $(seq 64))" "sha256:$(printf 'a%.0s' $(seq 63))g"; do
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

echo "release-candidate-compare: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
