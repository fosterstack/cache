#!/usr/bin/env bash
# Put the release key's signatures on the released apks (the one-key rule: no stored apk key exists). This step holds no
# key: the signatures were made by the Sign job's signing step, each with its Rekor entry.
#
#   release-sign-apks.sh --build-dir A --signatures S
#
# A is the output directory of Build (<dir>/<arch>/<name>-<version>.apk, signed with the non-secret assembly key). S
# holds, for each apk, <arch>/<apk>.bundle: the release key's signature of the apk's control stream, with its Rekor
# entry. cosign verifies the bundle under the committed build/keys/release.rsa.pub, and the apk tool puts the signature
# in front of the unchanged control and data streams as the one .SIGN.RSA256.release.rsa.pub member. The bundle of each
# signature is kept beside the apk as <apk>.bundle. Nothing a customer trusts is ever signed with the assembly key.
# Rebuild's apks never reach this job (the job that holds the signing role receives no build
# output but the artifacts it signs). The compare job checks Build's apks against Rebuild's, without a key, and the
# release job needs that job.
#
# Only files named *.apk are signed. An APKINDEX.tar.gz in Build keeps its assembly-key signature, so the release
# workflow must not ship it as it is.
# Exit codes: 0 all signed | 1 a check failed (nothing in Build's directory was changed) |
# 2 refused: a missing or unknown argument, a missing file, a symlink, build/keys/release.rsa.pub is not a readable
# public key (the committed placeholder, until a human commits the real half: every release is refused) or is the
# assembly public key, or Build carries a signature other than the assembly key's (no tool run).
set -euo pipefail
root_dir=$PWD

die() { echo "release-sign-apks.sh: $1" >&2; exit "${2:-2}"; }
# Run from the repository root only: bin/apk-tool.py is named by its literal repo-relative path, as build-apk.sh
# names its helpers.
[ -f bin/release-sign-apks.sh ] && [ -f bin/apk-tool.py ] ||
  die "run bin/release-sign-apks.sh from the repository root (bin/apk-tool.py is named by its repo-relative path)"
# Fixed locations, no test hook in this file.
PY3=/usr/bin/python3            # TEST-SUBST
OPENSSL=/usr/bin/openssl        # TEST-SUBST
TRUSTED_ROOT=$PWD/.github/policy/rekor-trusted-root.json   # TEST-SUBST
KEYS_DIR=$PWD/build/keys        # TEST-SUBST

build_dir=
signatures=
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || die "missing value for $1"
  case $1 in
    --build-dir) build_dir=$2;;
    --signatures) signatures=$2;;
    *) die "unknown argument: $1";;
  esac
  shift 2
done
kept="nothing in $build_dir was changed"
[ -d "$build_dir" ] || die "--build-dir is not a directory: $build_dir"
[ -d "$signatures" ] || die "--signatures is not a directory: $signatures"
# Everything below reads PRIVATE COPIES (a 0700 temp directory): Build's apks are copied once, and the checks and
# the signing all use those copies, so nothing can be swapped between a check and its use. Only the final replace
# touches Build.
tmp=$(mktemp -d)
staged=()
cleanup() { local rc=$?; set +e; for f in "${staged[@]}"; do rm -f "$f"; done; rm -rf "$tmp" 2>/dev/null; exit $rc; }
trap cleanup EXIT
cp -RP "$build_dir" "$tmp/build" || die "cannot copy --build-dir to the private area"
copy=$tmp/build

# the release public key: readable, and not the assembly public key
relpub=$("$OPENSSL" rsa -pubin -in "$KEYS_DIR/release.rsa.pub" -pubout 2>/dev/null) ||
  die "$KEYS_DIR/release.rsa.pub is not a readable public key (the committed placeholder, until a human commits "\
"the real public half of the release key); no release can be signed yet"
asmpub=$("$OPENSSL" rsa -pubin -in "$KEYS_DIR/assembly.rsa.pub" -pubout 2>/dev/null) ||
  die "the committed $KEYS_DIR/assembly.rsa.pub cannot be read"
[ "$relpub" != "$asmpub" ] ||
  die "$KEYS_DIR/release.rsa.pub is the assembly public key: nothing a customer trusts is signed with the assembly key"

# fail closed on anything but plain files: a symlink anywhere, and an apk that is not a regular file
link=$(find "$copy" -type l -print -quit)
[ -z "$link" ] || die "$link is a symlink; refusing (only regular files are signed or compared)"
ctl=$(LC_ALL=C find "$copy" -name '*[[:cntrl:]]*' -print -quit | LC_ALL=C tr '\001-\037\177' '?')
name=${ctl#"$copy"/}
[ -z "$ctl" ] ||
  die "a file name under $copy holds a control character (newline or other): $name; "\
"refusing (a name is never split into two)"
odd=$(find "$copy" -name '*.apk' ! -type f -print -quit)
[ -z "$odd" ] || die "$odd is not a regular file; refusing"
apks=()
while read -r f; do apks+=("$f"); done < <(cd "$copy" && LC_ALL=C find . -name '*.apk' -type f | sort)
[ ${#apks[@]} -gt 0 ] || die "no apk in $build_dir"
for rel in "${apks[@]}"; do   # Build's apks come from the assembly-key build: anything else was signed by somebody else
  sg=$("$PY3" -I -B bin/apk-tool.py signer "$copy/$rel") || die "cannot read the signer of ${rel#./}"
  [ "$sg" = assembly.rsa.pub ] ||
    die "${rel#./} is signed by '$sg', not assembly.rsa.pub: Build must carry the assembly key's signature"
  "$PY3" -I -B bin/apk-tool.py verify "$copy/$rel" "$KEYS_DIR/assembly.rsa.pub" >/dev/null ||
    die "the signature of ${rel#./} does not verify against the committed assembly.rsa.pub: "\
"a signature name is not a signature"
done
for rel in "${apks[@]}"; do
  for left in "$build_dir/$rel.bundle" "$build_dir/$rel.new" "$build_dir/$rel.bundle.new"; do
    [ ! -e "$left" ] || die "$left already exists (a leftover or a planted file); refusing, $kept"
  done
done
# Sign the private copies, and only when every one succeeded replace the originals: a failure leaves Build's directory
# untouched.
n=0
for rel in "${apks[@]}"; do
  w=$tmp/work/$n; mkdir -p "$w"
  "$PY3" -I -B bin/apk-tool.py control "$copy/$rel" "$w/control.gz" ||
    die "cannot read the control stream of ${rel#./}; $kept" 1
  bun=$signatures/${rel#./}.bundle
  [ -f "$bun" ] && [ ! -L "$bun" ] || die "Sign made no bundle for ${rel#./} ($bun); $kept" 1
  cp "$bun" "$w/sig.bundle" || die "cannot copy the bundle of ${rel#./}; $kept" 1
  cosign verify-blob --key "$KEYS_DIR/release.rsa.pub" --trusted-root "$TRUSTED_ROOT" --bundle "$w/sig.bundle" \
    "$w/control.gz" || die "the bundle of ${rel#./} is not the release key's signature with its Rekor entry; $kept" 1
  jq -er .messageSignature.signature "$w/sig.bundle" | base64 -d > "$w/kms.sig" ||
    die "the bundle of ${rel#./} holds no signature; $kept" 1
  "$PY3" -I -B bin/apk-tool.py attach-signature "$copy/$rel" "$w/kms.sig" "$w/signed.apk" ||
    die "cannot attach the signature to ${rel#./}; $kept" 1
  mv -f "$w/signed.apk" "$copy/$rel" || die "cannot place the signed ${rel#./}; $kept" 1
  n=$((n + 1))
done
# Stage every replacement next to its original FIRST (any failure here leaves the originals alone), then rename them.
n=0
for rel in "${apks[@]}"; do
  cp "$copy/$rel" "$build_dir/$rel.new" || die "cannot stage the signed ${rel#./} in $build_dir; $kept" 1
  staged+=("$build_dir/$rel.new")
  cp "$tmp/work/$n/sig.bundle" "$build_dir/$rel.bundle.new" ||
    die "cannot stage the bundle of ${rel#./} in $build_dir; $kept" 1
  staged+=("$build_dir/$rel.bundle.new")
  n=$((n + 1))
done
for rel in "${apks[@]}"; do
  mv -f "$build_dir/$rel.bundle.new" "$build_dir/$rel.bundle" ||
    die "cannot place the bundle of ${rel#./} in $build_dir: the directory may now hold a MIX of signed and "\
"unsigned apks; discard it and rebuild" 1
  mv -f "$build_dir/$rel.new" "$build_dir/$rel" ||
    die "cannot replace ${rel#./} in $build_dir: the directory may now hold a MIX of signed and "\
"unsigned apks; discard it and rebuild" 1
done
staged=()
echo "signed ${#apks[@]} apk(s) with the release key"
