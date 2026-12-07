#!/usr/bin/env bash
# proves: REQ-IMAGE-001-AC21
# Tests that .github/scripts/build.sh `image` hands the commit it builds to bin/assemble-image.sh as FSCACHE_REVISION (the full git rev-parse HEAD, the
# value the image's org.opencontainers.image.revision label is made from) and changes nothing else about the call. The script runs from a COPY inside a
# fixture git repository whose helper tools (every bin/ script the file names) are recording stand-ins; nothing real runs, nothing is fetched.
# The other calls of build.sh image must stay as they were: they are compared with the same fixture run through the committed (HEAD) build.sh, apart from the version.
# R1 (the fix round of cache#1149): the bytes are built with the version x.y.z alone (version.sh's value without its -g<12 hex>), so a rebuild of the same commit by Release is the same bytes: in `apk` mode the
# version of both apk scripts, the local git tag (which Go stamps into the binary) and --tag of build-version-check.py; in `image` mode the image's version label and build-archives.py. Each check is also run
# against a build.sh broken in one way, since a check that cannot fail proves nothing.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d -t image-labels-wiring.XXXXXX)
trap '[ -d "$work" ] && rm -rf -- "$work"' EXIT
pass=0; failn=0
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
r=$work/repo; log=$work/calls
mkdir -p "$r/.github/scripts" "$r/bin" "$r/apk/x86_64" "$r/apk/aarch64" "$r/archive/keys" "$r/build/keys" "$r/.vex"
cp "$root/.github/scripts/build.sh" "$r/.github/scripts/build.sh"
printf '#!/bin/bash\necho 0.4.0-g0123456789ab\n' >"$r/.github/scripts/version.sh"
for h in $(grep -oE 'bin/[A-Za-z0-9_-]+\.(sh|py)' "$r/.github/scripts/build.sh" | sort -u); do   # every helper the script names
  case $h in
    bin/assemble-image.sh) printf '#!/bin/bash\necho "assemble FSCACHE_REVISION=${FSCACHE_REVISION-unset} $*" >>"$CALLS"\n' >"$r/$h";;
    *.sh) printf '#!/bin/bash\necho "%s $*" >>"$CALLS"\necho 1789952380\n' "$h" >"$r/$h";;
    *.py) printf 'import os, sys\nopen(os.environ["CALLS"], "a").write("%s " + " ".join(sys.argv[1:]) + "\\n")\n' "$h" >"$r/$h";;
  esac
done
printf '#!/bin/bash\necho 0.4.0-g0123456789ab\n' >"$r/.github/scripts/version.sh"
chmod +x "$r"/bin/*.sh "$r"/.github/scripts/*.sh
: >"$r/archive/keys/wolfi-signing.rsa.pub"; : >"$r/build/keys/assembly.rsa.pub"; : >"$r/.vex/fosterstack-cache.openvex.json"
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.test GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.test HOME="$work"
commit() { git -C "$r" init -q . 2>/dev/null; echo "$1" >"$r/marker"; git -C "$r" add -A; git -C "$r" commit -q -m "$1" >/dev/null; git -C "$r" rev-parse HEAD; }
mode=image
run() { : >"$log"; git -C "$r" tag -l | while read -r tg; do git -C "$r" tag -d "$tg" >/dev/null; done
  ( cd "$r" && CALLS="$log" GITHUB_ACTIONS=true "$@" bash .github/scripts/build.sh "$mode" ) >"$work/out" 2>&1 && echo 0 >"$work/rc" || echo $? >"$work/rc"; }
args() { printf -- '--variant %s --version 0.4.0 --archive archive --melange-repo melange-repo --keyring-dir keyring --out out' "$1"; }

h1=$(commit one)
run env
[ "$(cat "$work/rc")" = 0 ] && ok "AC21 build.sh image runs to its end against the stand-ins" || { bad "AC21 build.sh image failed: $(tail -3 "$work/out")"; }
[ "$(grep -c '^assemble ' "$log")" = 2 ] && ok "AC21 assemble-image.sh is called twice, once per variant" || bad "AC21 assemble-image.sh is not called twice: $(cat "$log")"
for v in production fips; do
  if grep -qxF "assemble FSCACHE_REVISION=$h1 $(args "$v")" "$log"; then ok "AC21 [$v] the call carries FSCACHE_REVISION=<git rev-parse HEAD> and exactly the old arguments"
  else bad "AC21 [$v] wanted 'assemble FSCACHE_REVISION=$h1 $(args "$v")', got: $(grep "$v" "$log" | head -2)"; fi
done
grep -v '^assemble ' "$log" >"$work/others"
base=$work/base; rm -rf "$base"; cp -R "$r" "$base"; git -C "$root" show HEAD:.github/scripts/build.sh >"$base/.github/scripts/build.sh"
( cd "$base" && CALLS="$work/calls-base" GITHUB_ACTIONS=true bash .github/scripts/build.sh image ) >"$work/out-base" 2>&1 || true
grep -v '^assemble ' "$work/calls-base" | sed 's/0\.4\.0-g0123456789ab/0.4.0/g' >"$work/others-base" || true   # the committed script passed version.sh's full value: only that part of the call is meant to change
[ -s "$work/others" ] && cmp -s "$work/others" "$work/others-base" && ok "AC21 every other call of build.sh image is the same as before" \
  || bad "AC21 the other calls of build.sh image changed: $(diff "$work/others-base" "$work/others" | head -4)"
run env FSCACHE_REVISION=0000000000000000000000000000000000000bad
grep -qxF "assemble FSCACHE_REVISION=$h1 $(args production)" "$log" && ok "AC21 a FSCACHE_REVISION already in the environment does not win over the commit being built" \
  || bad "AC21 an outer FSCACHE_REVISION reached assemble-image.sh: $(head -1 "$log")"
h2=$(commit two)
run env
if [ "$h1" != "$h2" ] && grep -qxF "assemble FSCACHE_REVISION=$h2 $(args production)" "$log"; then ok "AC21 a new commit gives its own hash"
else bad "AC21 the revision does not follow HEAD: $(head -1 "$log")"; fi

# ---- R1: the bytes carry x.y.z alone ----------------------------------------------------------------------------------------------------
# r1 <label> <FAKE_VERSION> <x.y.z>: runs both modes of the build.sh now in the fixture; prints each way the -g<hash> reached a program, or a way x.y.z did not; no output means R1 holds
fake=$work/version-fake
r1() { local out="" v=$2 want=$3 variant cmd
  printf '#!/bin/bash\necho %s\n' "$v" >"$r/.github/scripts/version.sh"
  mode=image; run env
  [ "$(cat "$work/rc")" = 0 ] || out+="image mode failed: $(tail -2 "$work/out"); "
  for variant in production fips; do
    grep -qxF "assemble FSCACHE_REVISION=$(git -C "$r" rev-parse HEAD) --variant $variant --version $want --archive archive --melange-repo melange-repo --keyring-dir keyring --out out" "$log" || out+="the image version label of $variant is not $want; "
  done
  grep -qE "^bin/build-archives.py .*--version $want( |$)" "$log" || out+="build-archives.py is not given --version $want; "
  grep -q -- '-g[0-9a-f]\{6,\}' "$log" && out+="image mode hands the -g<hash> form to a program: $(grep -- '-g[0-9a-f]\{6,\}' "$log" | head -1); "
  mode=apk; run env
  [ "$(cat "$work/rc")" = 0 ] || out+="apk mode failed: $(tail -2 "$work/out"); "
  for variant in standard fips; do
    grep -qE "^bin/build-apk.sh --variant $variant .*--version $want( |$)" "$log" || out+="build-apk.sh ($variant) is not given --version $want; "
    grep -qE "^bin/build-version-check.py .*--variant $variant .*--tag v$want( |$)" "$log" || out+="build-version-check.py ($variant) is not given --tag v$want; "
  done
  grep -qE "^bin/build-baselayout-apk.sh .*--version $want( |$)" "$log" || out+="build-baselayout-apk.sh is not given --version $want; "
  grep -q -- '-g[0-9a-f]\{6,\}' "$log" && out+="apk mode hands the -g<hash> form to a program: $(grep -- '-g[0-9a-f]\{6,\}' "$log" | head -1); "
  [ "$(git -C "$r" tag -l)" = "v$want" ] || out+="the local tags are '$(git -C "$r" tag -l | tr '\n' ' ')', want exactly v$want (Go stamps the binary from it); "
  mode=image
  printf '%s' "$out"; }
for case in "0.4.0-g0123456789ab 0.4.0" "0.0.0-gabcdefabcdef 0.0.0" "1.12.3-g000000000000 1.12.3" "0.4.0 0.4.0"; do
  set -- $case
  res=$(r1 x "$1" "$2")
  [ -z "$res" ] && ok "R1 version.sh says $1: both modes build with $2, no -g<hash> reaches a program, the local tag is v$2" || bad "R1 version.sh says $1: $res"
done
# the same commit built under two different hashes gives the same calls: that is what lets Release's rebuild match
r1 x 0.4.0-gaaaaaaaaaaaa 0.4.0 >/dev/null; mode=apk; run env; cp "$log" "$work/apk-a"; mode=image; run env; cp "$log" "$work/img-a"
r1 x 0.4.0-gbbbbbbbbbbbb 0.4.0 >/dev/null; mode=apk; run env; cp "$log" "$work/apk-b"; mode=image; run env; cp "$log" "$work/img-b"
mode=image
cmp -s "$work/apk-a" "$work/apk-b" && cmp -s "$work/img-a" "$work/img-b" && ok "R1 two builds of one commit under different -g hashes make the same calls" || bad "R1 the calls differ with the -g hash: $(diff "$work/apk-a" "$work/apk-b" | head -2)"
# able to fail: the committed script is tried with R1 broken in one way each; every one must be named
cp "$r/.github/scripts/build.sh" "$work/build.good"
broken() { local label=$1 from=$2 to=$3 res
  python3 - "$work/build.good" "$r/.github/scripts/build.sh" "$from" "$to" <<'PY'
import sys
s = open(sys.argv[1]).read()
if sys.argv[3] not in s: sys.exit("anchor not in build.sh: " + sys.argv[3])
open(sys.argv[2], "w").write(s.replace(sys.argv[3], sys.argv[4], 1))
PY
  res=$(r1 x 0.4.0-g0123456789ab 0.4.0)
  [ -n "$res" ] && ok "R1 a build.sh that $label is refused" || bad "R1 a build.sh that $label passed"
  cp "$work/build.good" "$r/.github/scripts/build.sh"; }
broken "keeps the -g<hash> in the version" 'version=${version%%-g*}' ':'
broken "strips the -g<hash> only after the tag is named" $'version=${version%%-g*}\ntag=v$version' $'tag=v$version\nversion=${version%%-g*}'
broken "passes the full version to build-archives.py" 'build-archives.py --melange-repo melange-repo --version "$version"' 'build-archives.py --melange-repo melange-repo --version "$(bash .github/scripts/version.sh)"'
broken "passes the full version to the baselayout apk" 'build-baselayout-apk.sh --arch "$arch" --version "$version"' 'build-baselayout-apk.sh --arch "$arch" --version "$(bash .github/scripts/version.sh)"'
broken "passes the full version to the apk scripts" '--variant "$variant" --arch "$arch" --version "$version"' '--variant "$variant" --arch "$arch" --version "$(bash .github/scripts/version.sh)"'
broken "checks the build against the full tag" '--tag "$tag"' '--tag "v$(bash .github/scripts/version.sh)"'
broken "labels the image with the full version" 'assemble-image.sh --variant "$variant" --version "$version"' 'assemble-image.sh --variant "$variant" --version "$(bash .github/scripts/version.sh)"'
broken "leaves a local tag of the full version beside the short one" 'git tag --force "$tag" HEAD' 'git tag --force "$tag" HEAD; git tag --force "v$(bash .github/scripts/version.sh)" HEAD'
echo "image-labels-wiring-test: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
