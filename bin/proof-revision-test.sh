#!/usr/bin/env bash
# proves: REQ-IMAGE-001-AC21
# lock-proof.sh and sealed-proof.sh set FSCACHE_REVISION (40 lowercase hex) for each assemble-image.sh call
# themselves, since CI exports none. Run with it unset against a stand-in assembler that refuses as the real one does
# and records each call: lock-proof.sh runs whole on a fixture and must exit 0 with one ok call per assembly; the one
# call of sealed-proof.sh (it needs sudo and a namespace) is cut out and run alone. Each check is also run on a copy
# with the assignment removed, since a check that cannot fail proves nothing.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d -t proof-revision.XXXXXX)
trap '[ -d "$work" ] && rm -rf -- "$work"' EXIT
pass=0; failn=0
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
# the stand-in: the revision refusal of the real script, a record of every call, and (when the fixture sets ORIGAPK)
# the refusals lock-proof.sh's own negative cases need: a missing package, a missing index, a changed package, a
# config naming a live repository (each exit 2 with the message the proof looks for)
cat >"$work/assemble-image.sh" <<'SH'
#!/bin/bash
rev=${FSCACHE_REVISION-unset}
[[ $rev =~ ^[0-9a-f]{40}$ ]] || {
  echo "assemble-image.sh: FSCACHE_REVISION must be the 40 lowercase hex digits of the commit hash" >&2
  echo "refused $rev" >>"$CALLS"; exit 2; }
echo "ok $rev" >>"$CALLS"
[ -n "${ORIGAPK:-}" ] || exit 0
while [ $# -gt 0 ]; do [ "$1" = --archive ] && archive=$2; shift; done
refuse() { echo "assemble-image.sh: $1" >&2; exit 2; }
[ -f "$archive/pkg-1.0-r0.apk" ] || refuse "pkg-1.0-r0.apk is not in the archive $archive"
[ -f "$archive/APKINDEX.tar.gz" ] || refuse "$archive/APKINDEX.tar.gz is missing"
cmp -s "$archive/pkg-1.0-r0.apk" "$ORIGAPK" || refuse "pkg-1.0-r0.apk: sha256 does not match the lock"
! grep -qF 'https://packages.wolfi.dev/os' build/apko.yaml build/apko-fips.yaml ||
  refuse "the config names a live repository"
SH
chmod +x "$work/assemble-image.sh"

allok() {   # allok <calls> <count>: exactly <count> lines, each "ok " and 40 lowercase hex digits
  local n=0 l
  while IFS= read -r l; do
    [[ $l == "ok "* && ${#l} -eq 43 && ${l#ok } != *[!0-9a-f]* ]] || return 1
    n=$((n + 1))
  done <<<"$1"
  [ "$n" -eq "$2" ]
}

# ---- lock-proof.sh, whole, from a fixture root ----
fixture() {   # fixture <dir> <lock-proof.sh to use>
  local f=$1
  mkdir -p "$f/bin" "$f/build/locks" "$f/archive" "$f/mel" "$f/key"
  cp "$2" "$f/bin/lock-proof.sh"; cp "$work/assemble-image.sh" "$f/bin/assemble-image.sh"
  printf '#!/usr/bin/env python3\nprint("pkg-1.0-r0.apk")\n' >"$f/bin/oci-digest.py"
  chmod +x "$f/bin/"*
  echo "repository: /work/archive" >"$f/build/apko.yaml"; echo "repository: /work/archive" >"$f/build/apko-fips.yaml"
  : >"$f/build/locks/apko.base.lock.json"; : >"$f/build/locks/apko-fips.base.lock.json"
  : >"$f/build/locks/archive-index.sha256"; : >"$f/build/locks/archive-keys.sha256"
  echo "the victim package" >"$f/orig.apk"; cp "$f/orig.apk" "$f/archive/pkg-1.0-r0.apk"
  : >"$f/archive/APKINDEX.tar.gz"
}
lockrun() {   # lockrun <dir>: the proof, with no FSCACHE_REVISION in the caller's environment; prints the calls
  : >"$1/calls"
  ( cd "$1" && env -u FSCACHE_REVISION CALLS="$1/calls" ORIGAPK="$1/orig.apk" \
      bash bin/lock-proof.sh --out "$1/out" --archive "$1/archive" -- \
      --variant production --version 1.0.0 --melange-repo "$1/mel" --keyring-dir "$1/key" ) >"$1/log" 2>&1 &&
    echo 0 >"$1/rc" || echo $? >"$1/rc"
  cat "$1/calls"
}
assemblies=5   # lock-proof.sh runs the assembler for its positive control and for its four negative cases
fixture "$work/lock" "$root/bin/lock-proof.sh"
calls=$(lockrun "$work/lock")
rc=$(cat "$work/lock/rc")
if [ "$rc" = 0 ]; then ok "R6 lock-proof.sh exits 0 on the fixture (control assembled, four bad inputs refused)"
else bad "R6 lock-proof.sh exits $rc on the fixture: $(tail -3 "$work/lock/log")"; fi
if allok "$calls" "$assemblies"; then
  ok "R6 lock-proof.sh gives each of its $assemblies assemble-image.sh calls a 40-hex FSCACHE_REVISION"
else bad "R6 lock-proof.sh: want $assemblies calls, each ok with a 40-hex revision: ${calls:-no call recorded}"; fi
! grep -qF refused <<<"$calls" || bad "R6 lock-proof.sh: the assembler refused a revision: $calls"
sed 's/FSCACHE_REVISION=[0-9a-f]\{40\} //' "$root/bin/lock-proof.sh" >"$work/lock-proof.broken"
cmp -s "$work/lock-proof.broken" "$root/bin/lock-proof.sh" &&
  bad "R6 the broken copy of lock-proof.sh is the same file: the check cannot fail"
fixture "$work/lockb" "$work/lock-proof.broken"
calls=$(lockrun "$work/lockb")
if [ "$(cat "$work/lockb/rc")" != 0 ] || grep -qxF 'refused unset' <<<"$calls"; then
  ok "R6 a lock-proof.sh that does not set the revision is caught (the proof fails or the assembler refuses)"
else bad "R6 a lock-proof.sh without the revision passed the check: $calls"; fi

# ---- sealed-proof.sh: its one call of the real assembler ----
cutcall() {   # cutcall <sealed-proof.sh> <archive word>: that assemble-image.sh call, to the end of its continuation
  awk -v w="$2" 'f==0 && index($0, "bin/assemble-image.sh --variant \"$variant\" --version \"$version\" " \
      "--archive " w) {f=1}
    f==1 {print} f==1 && !/\\$/ {exit}' "$1"
}
sealedrun() {   # sealedrun <sealed-proof.sh> <dir> <archive word> [tail]: that call alone ([tail] closes an "if")
  local d=$2 call
  mkdir -p "$d/bin" "$d/tmp" "$d/imgdir"; cp "$work/assemble-image.sh" "$d/bin/assemble-image.sh"; : >"$d/calls"
  call=$(cutcall "$1" "$3")
  [ -n "$call" ] || { echo "no assemble-image.sh call found in $1"; return 1; }
  call="$call${4:-}"
  ( cd "$d" && env -u FSCACHE_REVISION CALLS="$d/calls" bash -c \
      'BASHBIN=bash; variant=production; version=1.0.0; archive=a; melrepo=m; keydir=k; imgdir=imgdir; tmp=tmp
      die() { echo "die: $*" >&2; exit 1; }
      '"$call" ) >"$d/log" 2>&1 || true
  cat "$d/calls"
}
calls=$(sealedrun "$root/bin/sealed-proof.sh" "$work/sealed" '"$archive"')
if allok "$calls" 1; then ok "R6 sealed-proof.sh gives its assemble-image.sh call a 40-hex FSCACHE_REVISION"
else bad "R6 sealed-proof.sh: no valid FSCACHE_REVISION: ${calls:-no call recorded; $(tail -3 "$work/sealed/log")}"; fi
sed 's/FSCACHE_REVISION=[0-9a-f]\{40\} //' "$root/bin/sealed-proof.sh" >"$work/sealed-proof.broken"
cmp -s "$work/sealed-proof.broken" "$root/bin/sealed-proof.sh" &&
  bad "R6 the broken copy of sealed-proof.sh is the same file: the check cannot fail"
calls=$(sealedrun "$work/sealed-proof.broken" "$work/sealedb" '"$archive"')
if grep -qxF 'refused unset' <<<"$calls"; then
  ok "R6 a sealed-proof.sh that does not set the revision is caught (the assembler refuses it)"
else bad "R6 a sealed-proof.sh without the revision passed the check: $calls"; fi
# the negative call (the archive with one package deleted): cut at "; then", so it is closed with ":; fi"
neg='"$tmp/arch-nopkg"'; negtail=$'\n:\nfi'
calls=$(sealedrun "$root/bin/sealed-proof.sh" "$work/sealedn" "$neg" "$negtail")
if allok "$calls" 1; then
  ok "R6 sealed-proof.sh gives its negative assemble-image.sh call (arch-nopkg) a 40-hex FSCACHE_REVISION"
else bad "R6 sealed-proof.sh: the negative call had no valid FSCACHE_REVISION: ${calls:-no call recorded}"; fi
sed 's/FSCACHE_REVISION=[0-9a-f]\{40\} //' "$root/bin/sealed-proof.sh" >"$work/sealed-proof.broken2"
calls=$(sealedrun "$work/sealed-proof.broken2" "$work/sealednb" "$neg" "$negtail")
if grep -qxF 'refused unset' <<<"$calls"; then
  ok "R6 a sealed-proof.sh whose negative call does not set the revision is caught (the assembler refuses it)"
else bad "R6 a sealed-proof.sh whose negative call has no revision passed the check: $calls"; fi
echo "proof-revision-test: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
