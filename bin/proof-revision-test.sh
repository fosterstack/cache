#!/usr/bin/env bash
# proves: REQ-IMAGE-001-AC21
# R6 (the fix round of cache#1149): bin/assemble-image.sh refuses a run without FSCACHE_REVISION (the commit's 40 lowercase hex digits), and CI no longer exports it for the two proofs
# that call it: bin/lock-proof.sh (its run(), every assembly, the positive control included) and bin/sealed-proof.sh (the real assembly of rule 39). So each proof sets the revision for
# that one call itself, and works from a shell that has not exported it. Shown by running them with FSCACHE_REVISION unset in the caller's environment and a stand-in assemble-image.sh that
# refuses exactly as the real one does and records what it was given. lock-proof.sh runs whole, from a fixture repository root; sealed-proof.sh needs sudo and a network namespace, so its
# one assemble-image.sh call is cut out of the script (from the call to the end of its continuation lines) and run alone. Each check is also run on a copy of the proof with the assignment
# taken out, since a check that cannot fail proves nothing.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d -t proof-revision.XXXXXX)
trap '[ -d "$work" ] && rm -rf -- "$work"' EXIT
pass=0; failn=0
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
cat >"$work/assemble-image.sh" <<'SH'
#!/bin/bash
# the stand-in: the real script's own refusal of a missing or malformed revision, and a record of what it was given
[[ ${FSCACHE_REVISION:-} =~ ^[0-9a-f]{40}$ ]] || { echo "assemble-image.sh: FSCACHE_REVISION must be the 40 lowercase hex digits of the commit hash" >&2; echo "refused ${FSCACHE_REVISION-unset}" >>"$CALLS"; exit 2; }
echo "ok $FSCACHE_REVISION" >>"$CALLS"
SH
chmod +x "$work/assemble-image.sh"

# ---- lock-proof.sh, whole, from a fixture root ----
fixture() {   # fixture <dir> <lock-proof.sh to use>
  local f=$1
  mkdir -p "$f/bin" "$f/build/locks" "$f/archive" "$f/mel" "$f/key"
  cp "$2" "$f/bin/lock-proof.sh"; cp "$work/assemble-image.sh" "$f/bin/assemble-image.sh"
  printf '#!/usr/bin/env python3\nprint("pkg-1.0-r0.apk")\n' >"$f/bin/oci-digest.py"
  chmod +x "$f/bin/"*; : >"$f/build/apko.yaml"; : >"$f/build/apko-fips.yaml"; : >"$f/build/locks/apko.base.lock.json"; : >"$f/build/locks/apko-fips.base.lock.json"
  : >"$f/build/locks/archive-index.sha256"; : >"$f/build/locks/archive-keys.sha256"
}
lockrun() {   # lockrun <dir>: the proof run with the caller's environment holding no FSCACHE_REVISION; prints the recorded calls
  : >"$1/calls"
  ( cd "$1" && env -u FSCACHE_REVISION CALLS="$1/calls" bash bin/lock-proof.sh --out "$1/out" --archive "$1/archive" -- \
      --variant production --version 1.0.0 --melange-repo "$1/mel" --keyring-dir "$1/key" ) >"$1/log" 2>&1 || true
  cat "$1/calls"
}
fixture "$work/lock" "$root/bin/lock-proof.sh"
calls=$(lockrun "$work/lock")
if [ -n "$calls" ] && ! grep -qv '^ok [0-9a-f]\{40\}$' <<<"$calls"; then ok "R6 lock-proof.sh gives every assemble-image.sh call a 40-hex FSCACHE_REVISION when the caller exported none ($(grep -c . <<<"$calls") calls)"
else bad "R6 lock-proof.sh: assemble-image.sh was called without a valid FSCACHE_REVISION: ${calls:-no call recorded; $(tail -3 "$work/lock/log")}"; fi
# the proof's positive control is the first call: it must have been accepted, or the proof stops at "positive control failed"
grep -q 'positive control failed' "$work/lock/log" && bad "R6 lock-proof.sh stops at its positive control: $(grep 'positive control' "$work/lock/log" | head -1)" || ok "R6 lock-proof.sh gets past its positive control (the stand-in accepts it only with a valid revision)"
sed 's/FSCACHE_REVISION=[0-9a-f]\{40\} //' "$root/bin/lock-proof.sh" >"$work/lock-proof.broken"
cmp -s "$work/lock-proof.broken" "$root/bin/lock-proof.sh" && bad "R6 the broken copy of lock-proof.sh is the same file: the check cannot fail"
fixture "$work/lockb" "$work/lock-proof.broken"
calls=$(lockrun "$work/lockb")
if grep -q '^refused unset$' <<<"$calls" || grep -q 'positive control failed' "$work/lockb/log"; then ok "R6 a lock-proof.sh that does not set the revision is caught (the assembler refuses, the proof stops at its control)"
else bad "R6 a lock-proof.sh without the revision passed the check: $calls"; fi

# ---- sealed-proof.sh: its one call of the real assembler ----
cutcall() {   # cutcall <sealed-proof.sh> <archive word>: the lines of the assemble-image.sh call whose --archive is that word, to the end of its continuation lines
  awk -v w="$2" 'f==0 && index($0, "bin/assemble-image.sh --variant \"$variant\" --version \"$version\" --archive " w) {f=1} f==1 {print} f==1 && !/\\$/ {exit}' "$1"
}
sealedrun() {   # sealedrun <sealed-proof.sh> <dir> <archive word> [tail]: runs that call alone ([tail] closes the negative's "if ...; then"), with the proof's variables, from a directory holding bin/assemble-image.sh
  local d=$2 call
  mkdir -p "$d/bin" "$d/tmp" "$d/imgdir"; cp "$work/assemble-image.sh" "$d/bin/assemble-image.sh"; : >"$d/calls"
  call=$(cutcall "$1" "$3")
  [ -n "$call" ] || { echo "no assemble-image.sh call found in $1"; return 1; }
  call="$call${4:-}"
  ( cd "$d" && env -u FSCACHE_REVISION CALLS="$d/calls" bash -c 'BASHBIN=bash; variant=production; version=1.0.0; archive=a; melrepo=m; keydir=k; imgdir=imgdir; tmp=tmp
      die() { echo "die: $*" >&2; exit 1; }
      '"$call" ) >"$d/log" 2>&1 || true
  cat "$d/calls"
}
calls=$(sealedrun "$root/bin/sealed-proof.sh" "$work/sealed" '"$archive"')
if [ "$calls" != "" ] && ! grep -qv '^ok [0-9a-f]\{40\}$' <<<"$calls"; then ok "R6 sealed-proof.sh gives its assemble-image.sh call a 40-hex FSCACHE_REVISION when the caller exported none"
else bad "R6 sealed-proof.sh: assemble-image.sh was called without a valid FSCACHE_REVISION: ${calls:-no call recorded; $(tail -3 "$work/sealed/log")}"; fi
sed 's/FSCACHE_REVISION=[0-9a-f]\{40\} //' "$root/bin/sealed-proof.sh" >"$work/sealed-proof.broken"
cmp -s "$work/sealed-proof.broken" "$root/bin/sealed-proof.sh" && bad "R6 the broken copy of sealed-proof.sh is the same file: the check cannot fail"
calls=$(sealedrun "$work/sealed-proof.broken" "$work/sealedb" '"$archive"')
if grep -q '^refused unset$' <<<"$calls"; then ok "R6 a sealed-proof.sh that does not set the revision is caught (the assembler refuses it)"
else bad "R6 a sealed-proof.sh without the revision passed the check: $calls"; fi
# the negative call (the archive with one package deleted): the same two checks, on its own call, closed with ":; fi" because the cut ends at "; then"
neg='"$tmp/arch-nopkg"'; negtail=$'\n:\nfi'
calls=$(sealedrun "$root/bin/sealed-proof.sh" "$work/sealedn" "$neg" "$negtail")
if [ "$calls" != "" ] && ! grep -qv '^ok [0-9a-f]\{40\}$' <<<"$calls"; then ok "R6 sealed-proof.sh gives its negative assemble-image.sh call (arch-nopkg) a 40-hex FSCACHE_REVISION when the caller exported none"
else bad "R6 sealed-proof.sh: the negative assemble-image.sh call had no valid FSCACHE_REVISION: ${calls:-no call recorded; $(tail -3 "$work/sealedn/log")}"; fi
sed 's/FSCACHE_REVISION=[0-9a-f]\{40\} //' "$root/bin/sealed-proof.sh" >"$work/sealed-proof.broken2"
calls=$(sealedrun "$work/sealed-proof.broken2" "$work/sealednb" "$neg" "$negtail")
if grep -q '^refused unset$' <<<"$calls"; then ok "R6 a sealed-proof.sh whose negative call does not set the revision is caught (the assembler refuses it)"
else bad "R6 a sealed-proof.sh whose negative call has no revision passed the check: $calls"; fi
echo "proof-revision-test: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
