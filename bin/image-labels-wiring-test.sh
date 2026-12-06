#!/usr/bin/env bash
# proves: REQ-IMAGE-001-AC21
# Tests that .github/scripts/build.sh `image` hands the commit it builds to bin/assemble-image.sh as FSCACHE_REVISION (the full git rev-parse HEAD, the
# value the image's org.opencontainers.image.revision label is made from) and changes nothing else about the call. The script runs from a COPY inside a
# fixture git repository whose helper tools (every bin/ script the file names) are recording stand-ins; nothing real runs, nothing is fetched.
# The other calls of build.sh image must stay as they were: they are compared with the same fixture run through the committed (HEAD) build.sh.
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
run() { : >"$log"; ( cd "$r" && CALLS="$log" GITHUB_ACTIONS=true "$@" bash .github/scripts/build.sh image ) >"$work/out" 2>&1 && echo 0 >"$work/rc" || echo $? >"$work/rc"; }
args() { printf -- '--variant %s --version 0.4.0-g0123456789ab --archive archive --melange-repo melange-repo --keyring-dir keyring --out out' "$1"; }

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
grep -v '^assemble ' "$work/calls-base" >"$work/others-base" || true
[ -s "$work/others" ] && cmp -s "$work/others" "$work/others-base" && ok "AC21 every other call of build.sh image is the same as before" \
  || bad "AC21 the other calls of build.sh image changed: $(diff "$work/others-base" "$work/others" | head -4)"
run env FSCACHE_REVISION=0000000000000000000000000000000000000bad
grep -qxF "assemble FSCACHE_REVISION=$h1 $(args production)" "$log" && ok "AC21 a FSCACHE_REVISION already in the environment does not win over the commit being built" \
  || bad "AC21 an outer FSCACHE_REVISION reached assemble-image.sh: $(head -1 "$log")"
h2=$(commit two)
run env
if [ "$h1" != "$h2" ] && grep -qxF "assemble FSCACHE_REVISION=$h2 $(args production)" "$log"; then ok "AC21 a new commit gives its own hash"
else bad "AC21 the revision does not follow HEAD: $(head -1 "$log")"; fi
echo "image-labels-wiring-test: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
