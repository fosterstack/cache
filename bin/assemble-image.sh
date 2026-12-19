#!/usr/bin/env bash
# assemble-image.sh --variant production|fips --version V --archive DIR --melange-repo DIR --keyring-dir DIR --out DIR
# Assembles one image with apko from the archive alone, with the network cut for every apko call.
# Exit codes: 0 ok | 1 a tool failed or the image layout is unusable | 2 refused (a full-lock check too, before apko
# build) | 4 a network attempt inside a sealed apko call (the probe in the same kind of namespace exits 101).
set -euo pipefail

# every tool is called by a fixed absolute path held in a variable (REQ-IMAGE-001-AC12); the tests substitute these
PY3=/usr/bin/python3                 # TEST-SUBST
SUDO=/usr/bin/sudo                   # TEST-SUBST
UNSHARE=/usr/bin/unshare             # TEST-SUBST
BASHBIN=/bin/bash                    # TEST-SUBST
APKO=/usr/local/bin/apko             # TEST-SUBST (the chain installs it there)
ENVBIN=/usr/bin/env                  # TEST-SUBST
WORKDIR=/work                        # TEST-SUBST (the fixed path the config and the locks name, rule 31)

# ---- 1. refusals: the shell alone first (no tool runs before the host, the directory and the version are judged) ----
here_=${BASH_SOURCE[0]%/*}; [ "$here_" != "${BASH_SOURCE[0]}" ] || here_=.
cd -P "$here_/.."
root=$PWD
[ $# -eq 12 ] && [ "$1" = --variant ] && [ "$3" = --version ] && [ "$5" = --archive ] && [ "$7" = --melange-repo ] \
  && [ "$9" = --keyring-dir ] && [ "${11}" = --out ] \
  || { echo "assemble-image.sh: unknown argument or missing value" >&2; exit 2; }
variant=$2; version=$4; archive=$6; melrepo=$8; keydir=${10}; out=${12}
render=   # empty: a private temporary directory (the test copy sets its own)
[ "$variant" = production ] || [ "$variant" = fips ] \
  || { echo "assemble-image.sh: --variant must be production or fips" >&2; exit 2; }
# the version grammar first, with the shell alone: a bad --version is refused before any tool, python included
# accepts: X.Y.Z or X.Y.Z-rcN (numbers without leading zeros), or the snapshot 0.0.0-rc.1
# refuses: 0.3 (two numbers), 01.2.3 (a leading zero), 0.3.0-rc.1 (a dot in the suffix), v0.3.0 (a leading v)
[[ $version =~ ^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)(-rc[1-9][0-9]*)?$ \
  || $version = 0.0.0-rc.1 ]] \
  || { echo "assemble-image.sh: --version must be X.Y.Z or X.Y.Z-rcN" \
    "or the snapshot version 0.0.0-rc.1 (numbers without leading zeros; not '$version')" >&2; exit 2; }
# accepts: the 40 lowercase hex digits of the commit the image is built from
# refuses: unset, empty, 39 or 41 characters, uppercase, a trailing space or newline
[[ ${FSCACHE_REVISION:-} =~ ^[0-9a-f]{40}$ ]] \
  || { echo "assemble-image.sh: FSCACHE_REVISION must be the 40 lowercase hex digits of the commit hash" >&2; exit 2; }
case $variant in
  production) pkg=fscache config=build/apko.yaml baselock=build/locks/apko.base.lock.json ;;
  fips) pkg=fscache-fips config=build/apko-fips.yaml baselock=build/locks/apko-fips.base.lock.json ;;
esac
# a symlink as a ROOT (archive, melange repo, keyring directory, out) is refused: copies and writes would go through it
"$PY3" -I -B bin/oci-digest.py check-roots "$archive" "$melrepo" "$keydir" "$out" "$render"
# absolute paths from here on: the sealed calls run with the render directory as their working directory
# a name that is not a directory stays as typed: check-inputs refuses it with its own words (an address, a file)
[ ! -d "$archive" ] || archive=$(realpath -- "$archive")
[ ! -d "$melrepo" ] || melrepo=$(realpath -- "$melrepo")
[ ! -d "$keydir" ] || keydir=$(realpath -- "$keydir")
baselock=$(realpath -- "$baselock")
config=$(realpath -- "$config")
[ -z "$render" ] || render=$(realpath -m -- "$render")   # -m: prepare-render makes it, parents too
apkver=${version/-rc/_rc}   # 0.3.0-rc1 -> 0.3.0_rc1, 0.0.0-rc.1 -> 0.0.0_rc1
apkver=${apkver/_rc./_rc}
# accepts: 1 to 12 digits, the commit time
# refuses: an empty value, 1.5 (not only digits), 1234567890123 (13 digits)
epoch=${SOURCE_DATE_EPOCH:-}
case $epoch in ''|*[!0-9]*) epoch= ;; esac
[ -n "$epoch" ] && [ "${#epoch}" -le 12 ] \
  || { echo "assemble-image.sh: SOURCE_DATE_EPOCH must hold digits (the commit time, at most 12 digits)" >&2; exit 2; }
build_date=$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ)
"$PY3" -I -B bin/oci-digest.py check-inputs "$archive" "$melrepo" "$keydir" "$config" "$baselock"
"$PY3" -I -B bin/oci-digest.py check-config "$config" || exit 2
# the keyring directory is pinned by digest: exactly the two recorded keys, with the recorded bytes
keyrec=build/locks/archive-keys.sha256
[ -f "$keyrec" ] || { echo "assemble-image.sh: the key record $keyrec is missing:" \
  "cannot tell which keys the keyring directory must hold" >&2; exit 2; }
"$PY3" -I -B bin/oci-digest.py check-keys "$keyrec" "$keydir" || exit 2
# the archive's package index must be the one the repository recorded (one "<arch> sha256:<hex>" line per architecture,
# written by the refresh job), so an old commit never silently resolves against a newer index (rules 31, 47)
idxrec=build/locks/archive-index.sha256
[ -f "$idxrec" ] || { echo "assemble-image.sh: the index record $idxrec is missing:" \
  "cannot tell which package index the archive must hold" >&2; exit 2; }
"$PY3" -I -B bin/oci-digest.py check-index "$idxrec" "$archive" >/dev/null || exit 2
"$BASHBIN" bin/apko-lock.sh verify-archive --lock "$baselock" --archive "$archive" --index-record "$idxrec" \
  || { echo "assemble-image.sh: the archive does not satisfy the base lock $baselock (see above)" >&2; exit 2; }
"$PY3" -I -B bin/oci-digest.py check-melrepo "$melrepo" "$pkg" "$apkver"
"$PY3" -I -B bin/oci-digest.py check-melrepo "$melrepo" fscache-baselayout "$apkver"
workdir=$WORKDIR
lock=$workdir/.assemble.lock

# ---- 2. render ----
tmp=$(mktemp -d)
made=()
trap 'rm -rf "$tmp" 2>/dev/null || "$SUDO" rm -rf "$tmp" >/dev/null 2>&1 || true' EXIT
rdir=$("$PY3" -I -B bin/oci-digest.py prepare-render "$render" "$tmp")
rendered=$rdir/$(basename "$config")
"$PY3" -I -B bin/oci-digest.py render-config "$config" "$rendered" "$apkver" "$version" "$FSCACHE_REVISION" \
  || { echo "assemble-image.sh: cannot render the config $config" >&2; exit 1; }
# --out may already hold the OTHER variant's result (the chain assembles production and fips into one OUT)
"$PY3" -I -B bin/oci-digest.py check-out "$out" "$variant"
mkdir -p "$out"
out=$(realpath -- "$out")

# the archive as apko sees it: every apk of the archive, and as APKINDEX.tar.gz exactly the recorded index
view=$rdir/archive-view
"$PY3" -I -B bin/oci-digest.py make-view "$idxrec" "$archive" "$view" || exit 2
"$SUDO" mkdir -p "$workdir" || { echo "assemble-image.sh: cannot create $workdir" >&2; exit 2; }
"$SUDO" mkdir "$lock" || { echo "assemble-image.sh: another assembly is in progress" \
  "(could not take $lock)" >&2; exit 2; }
# made grows as each link is made
cleanup() {
  "$SUDO" rm -f "${made[@]}"
  "$SUDO" rmdir "$lock"
  rm -rf "$tmp" 2>/dev/null || "$SUDO" rm -rf "$tmp"
}
trap 'cleanup || true' EXIT
# no -f: a link that is already there (another run's, or a leftover) is an error
"$SUDO" ln -sT "$view" "$workdir/archive" || { echo "assemble-image.sh: cannot make the link $workdir/archive" \
  "(it exists: another assembly?); stopping" >&2; exit 2; }
made+=("$workdir/archive")
"$SUDO" ln -sT "$melrepo" "$workdir/melange-repo" || { echo "assemble-image.sh: cannot make the link" \
  "$workdir/melange-repo (it exists: another assembly?); stopping" >&2; exit 2; }
made+=("$workdir/melange-repo")
"$SUDO" ln -sT "$keydir" "$workdir/keyring" || { echo "assemble-image.sh: cannot make the link $workdir/keyring" \
  "(it exists: another assembly?); stopping" >&2; exit 2; }
made+=("$workdir/keyring")
mkdir -p "$tmp/apko-cache"
# the apko calls get the same closed environment as the melange call (build/sealed-env.json), nothing inherited
mapfile -d '' -t sealed < <("$PY3" -I -B bin/build-apk-helper.py sealed-env build/sealed-env.json)
[ "${#sealed[@]}" -ge 4 ] || { echo "assemble-image.sh: the sealed environment could not be made" \
  "(build/sealed-env.json, SOURCE_DATE_EPOCH)" >&2; exit 1; }

# ---- 3. the full lock ----
# A sealed apko call: network cut with unshare -n, the render directory as the working directory (apko records the
# config path as typed, in the lock and in the image: a random temp path would make two builds differ). A failure that
# shows a network error is checked with the probe (rule 40).
apko_verdict() {   # KIND (lock or build): judge the sealed call's $rc and its output in $tmp/apko.err
  local probe
  [ "$rc" != 0 ] && grep -Fqi -f build/network-errors.txt "$tmp/apko.err" 2>/dev/null && probe=0 || probe=
  [ -z "$probe" ] || "$SUDO" "$UNSHARE" -n "$PY3" -I -B bin/net-probe.py >/dev/null 2>&1 || probe=$?
  "$PY3" -I -B bin/oci-digest.py apko-verdict "$1" "$rc" "$probe"
}
full=$tmp/$variant.full.lock.json
cd "$rdir"
"$SUDO" "$ENVBIN" -i "${sealed[@]}" "$UNSHARE" -n "$APKO" lock "$(basename "$rendered")" \
  --cache-dir "$tmp/apko-cache" --output "$full" >"$tmp/apko.err" 2>&1 && rc=0 || rc=$?
cd "$root"
cat "$tmp/apko.err" >&2
apko_verdict lock

# ---- 4. the full lock must be the base lock plus our apk ----
"$BASHBIN" bin/apko-lock.sh compare "$baselock" "$full" --apk "$pkg,fscache-baselayout" \
  || { echo "assemble-image.sh: the full lock's package entries differ from the base lock (see above);" \
    "not building" >&2; exit 2; }
"$BASHBIN" bin/apko-lock.sh arch-check "$full" \
  || { echo "assemble-image.sh: the full lock resolves different versions per architecture (see above);" \
    "not building" >&2; exit 2; }
"$BASHBIN" bin/apko-lock.sh verify-archive --lock "$full" --archive "$archive" --melange-repo "$melrepo" \
  --index-record "$idxrec" \
  || { echo "assemble-image.sh: the full lock does not verify against the archive and the melange repository" \
    "(see above)" >&2; exit 2; }
cp "$full" "$out/$variant.full.lock.json"

# ---- 5. one offline build for both architectures ----
mkdir -p "$tmp/sbom"   # apko renames its SBOMs into --sbom-path and does not create it (real-run finding)
cd "$rdir"
"$SUDO" "$ENVBIN" -i "${sealed[@]}" "$UNSHARE" -n "$APKO" build "$(basename "$rendered")" \
  "$pkg:$version" "$tmp/$variant.tar" --offline --cache-dir "$tmp/apko-cache" --lockfile "$full" --vcs=false \
  --sbom-path "$tmp/sbom" --build-date "$build_date" >"$tmp/apko.err" 2>&1 && rc=0 || rc=$?
cd "$root"
cat "$tmp/apko.err" >&2
apko_verdict build

# ---- 6. the layout directory, the digests and the SBOM ----
"$PY3" -I -B bin/oci-digest.py unpack "$tmp/$variant.tar" "$out/$variant" "$out/$variant.digest" \
  "$out/$variant.manifests" \
  || { echo "assemble-image.sh: the image layout is unusable (see above)" >&2; exit 1; }
# one SBOM per chip, the one that lists the image's packages; apko's index SBOM lists none and is not kept
mkdir -p "$out/$variant-sbom"
cp "$tmp/sbom/sbom-x86_64.spdx.json" "$out/$variant-sbom/amd64.spdx.json"
cp "$tmp/sbom/sbom-aarch64.spdx.json" "$out/$variant-sbom/arm64.spdx.json"
echo "assembled $variant $version: $(cat "$out/$variant.digest")"
