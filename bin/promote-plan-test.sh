#!/usr/bin/env bash
# proves: REQ-PROMOTE-001-AC2
# Tests of bin/promote-plan.sh (the first step of Promote): it names the candidate CI built for the commit Promote runs on.
# Every case runs in a throwaway git repository with a fake skopeo first on PATH, so nothing here needs the network or a token.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d -t promote-plan.XXXXXX); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
ok()  { pass=$((pass+1)); }
bad() { failn=$((failn+1)); echo "FAIL $1"; }
export HOME="$work/home" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.test GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.test
mkdir -p "$HOME" "$work/bin"
# the fake skopeo: prints fixed bytes for the manifest (no trailing newline, a CR and a space inside, which a shell variable or here-string would change),
# fails for the name in SKOPEO_FAIL_ON; logs its arguments
cat > "$work/bin/skopeo" <<'S'
#!/bin/bash
echo "$*" >> "$SKOPEO_LOG"
for a in "$@"; do
  case "$a" in docker://*) ref=$a ;; esac
done
if [ -n "${SKOPEO_FAIL_ON:-}" ] && [[ "$ref" == *"$SKOPEO_FAIL_ON" ]]; then echo "unauthorized" >&2; exit 1; fi
printf '{"ref":"%s",\r\n "x": 1}  ' "$ref"
S
chmod +x "$work/bin/skopeo"
export PATH="$work/bin:$PATH" SKOPEO_LOG="$work/skopeo.log"

# repo NTAGS: a git repository holding VERSION 1.4.0 with NTAGS candidate tags 1.4.0-g<hash> on its one commit
repo() {
  local d="$work/repo-$1" i
  rm -rf "$d"; mkdir -p "$d"; git -C "$d" init -q -b develop
  echo 1.4.0 > "$d/VERSION"; git -C "$d" add VERSION; git -C "$d" commit -q -m v
  for ((i=1; i<=$1; i++)); do git -C "$d" tag "1.4.0-gabc12$i"; done
  git -C "$d" tag v0.0.1   # an owner tag on the same commit is no candidate
  echo "$d"
}
# run NAME NTAGS START REF [FAIL_ON]: runs the script in the repository, leaves rc in $rc, stdout+stderr in $out, outputs in $work/out-NAME
run() {
  local d; d=$(repo "$2"); : > "$work/out-$1"; : > "$SKOPEO_LOG"
  out=$(cd "$d" && START=$3 REF=$4 COMMIT=$(git rev-parse HEAD) GITHUB_ACTOR=bot GH_TOKEN=SECRETTOKEN \
        GITHUB_OUTPUT="$work/out-$1" SKOPEO_FAIL_ON="${5:-}" bash "$root/bin/promote-plan.sh" 2>&1) && rc=0 || rc=$?
  rundir=$d
}
expect_ok()  { if [ "$rc" = 0 ]; then ok; else bad "$1: wanted success, rc=$rc: $out"; fi; }
expect_bad() { if [ "$rc" != 0 ] && grep -Fq -- "$2" <<<"$out"; then ok; else bad "$1: wanted a refusal containing '$2', rc=$rc: $out"; fi; }
has() { grep -Fxq -- "$2" "$work/out-$1" && ok || bad "$1: output lacks '$2': $(cat "$work/out-$1")"; }

run minor 1 minor refs/heads/develop
expect_ok minor
has minor version=1.4.0
has minor release_branch=release/v1.4
has minor candidate=ghcr.io/fosterstack/cache-candidates:1.4.0-gabc121
has minor candidate_fips=ghcr.io/fosterstack/cache-candidates:1.4.0-gabc121-fips
# the digests are the sha256 of the bytes skopeo printed, exactly
want=$(printf '{"ref":"%s",\r\n "x": 1}  ' docker://ghcr.io/fosterstack/cache-candidates:1.4.0-gabc121 | sha256sum | cut -d' ' -f1)
want_fips=$(printf '{"ref":"%s",\r\n "x": 1}  ' docker://ghcr.io/fosterstack/cache-candidates:1.4.0-gabc121-fips | sha256sum | cut -d' ' -f1)
has minor "digest=sha256:$want"
has minor "digest_fips=sha256:$want_fips"
[ "$want" != "$want_fips" ] && ok || bad "digest test cannot tell the two candidates apart"
grep -Fq -- "SECRETTOKEN" "$work/out-minor" && bad "minor: the token reached the outputs" || ok

run major 1 major refs/heads/develop;            expect_ok major
run main 1 main refs/heads/release/v1.4;         expect_ok main
has main release_branch=release/v1.4
run personas 1 personas refs/heads/release/v1.4; expect_ok personas

run minor-on-release 1 minor refs/heads/release/v1.4;  expect_bad minor-on-release "starts from develop"
run major-on-main 1 major refs/heads/main;             expect_bad major-on-main "starts from develop"
run main-on-develop 1 main refs/heads/develop;         expect_bad main-on-develop "runs on a release branch"
run personas-on-develop 1 personas refs/heads/develop; expect_bad personas-on-develop "runs on a release branch"
run unknown 1 hotfix refs/heads/develop;               expect_bad unknown "the start is minor, major, personas or main"
run empty 1 "" refs/heads/develop;                     expect_bad empty "the start is minor, major, personas or main"
[ ! -s "$SKOPEO_LOG" ] && ok || bad "a refused start still called skopeo"
run no-tag 0 minor refs/heads/develop;  expect_bad no-tag "exactly one candidate tag"
run two-tags 2 minor refs/heads/develop; expect_bad two-tags "exactly one candidate tag"
[ ! -s "$SKOPEO_LOG" ] && ok || bad "a tag refusal still called skopeo"
run skopeo-candidate 1 minor refs/heads/develop "1.4.0-gabc121"
expect_bad skopeo-candidate "cache-candidates:1.4.0-gabc121 is not in the registry"
[ ! -s "$work/out-skopeo-candidate" ] && ok || bad "skopeo-candidate: wrote outputs after failing"
run skopeo-fips 1 minor refs/heads/develop "-fips"
expect_bad skopeo-fips "cache-candidates:1.4.0-gabc121-fips is not in the registry"
[ ! -s "$work/out-skopeo-fips" ] && ok || bad "skopeo-fips: wrote outputs after failing"

echo "promote-plan: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
