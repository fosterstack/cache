#!/usr/bin/env bash
# Build the fscache apk with melange, sealed from the network (v0.3.0 rules 11-17, 19, 20, 23, 24, 38a, 40, 62).
#
#   build-apk.sh --variant standard|fips --arch x86_64|aarch64 --version X.Y.Z|X.Y.Z-rcN|0.0.0-rc.1 --source-dir DIR
#                --repo DIR --keyring FILE --go-archive DIR --melange-lock FILE --out DIR
#   build-apk.sh --print-source-date-epoch --source-dir DIR
#                (prints the commit time of DIR's HEAD, for SOURCE_DATE_EPOCH)
#
# Run it from the repository root: it names its helpers by literal repo-relative paths.
#
# Environment: SOURCE_DATE_EPOCH (digits) is required. Refused:
# GOPROXY other than off, HTTP(S)_PROXY / ALL_PROXY defined. There is no --signing-key:
# the apk is signed with the committed, non-secret assembly key build/keys/assembly.rsa and nothing else.
#
# In this order (the tests fix it):
#   1. refusals, before any build tool runs (exit 2, the message names the thing);
#   2. render the recipe (build/melange.yaml, or build/melange-fips.yaml for --variant fips) with @VERSION@ replaced;
#   3. pre-seed the Go tarball from the archive into melange's cache dir as sha256:<hex>, after checking its sha256
#      against the recipe's pin, so the recipe's go.dev fetch step finds it offline;
#   4. sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 (Ubuntu runners), then
#      sudo env -i <sealed items> unshare -n melange build ... --runner bubblewrap: melange runs directly on the VM with
#      the network cut at the kernel and with exactly the environment of build/sealed-env.json;
#   5. checks of the apk: signed by assembly.rsa.pub, the binary's go version -m is not (devel) and not modified, and
#      GOFIPS140= is the module build/locks/fips-module.txt names, recorded exactly in the fips variant;
#   6. writes OUT/<arch>/<pkg>-<version>-r0.apk (+ APKINDEX.tar.gz, from melange), OUT/fscache-modules.spdx.json
#      (bin/go-module-sbom.py) and OUT/inputs-manifest.json (bin/apk-tool.py); the fips variant
#      writes OUT/fscache-modules-fips.spdx.json and OUT/inputs-manifest-fips.json (both variants share one OUT).
#
# Exit codes: 0 ok | 1 the build or a post-build check failed
#   | 2 refused (the message names the reason; no build tool was run)
#   | 4 a network attempt was made inside the sealed melange call (melange failed, its output shows a network
#     error, AND bin/net-probe.py run in the same kind of namespace exits 101 = ENETUNREACH). If the probe says the
#     namespace is not sealed the exit is 1, not 4.
set -euo pipefail

# Fixed locations (REQ-BUILDAPK-001-AC3): a production call never resolves python3, git, sudo, unshare or melange
# through the caller's search path. There is no test hook in this file.
PY3=/usr/bin/python3            # TEST-SUBST
GIT=/usr/bin/git                # TEST-SUBST
SUDO=/usr/bin/sudo              # TEST-SUBST
UNSHARE=/usr/bin/unshare        # TEST-SUBST
MELANGE=/usr/local/bin/melange  # TEST-SUBST (the chain installs it there)
GO_TOOL=$(command -v go || true)  # TEST-SUBST (the job's Go; none found is verdict 127)
SHA256SUM=/usr/bin/sha256sum    # TEST-SUBST
ENVBIN=/usr/bin/env             # TEST-SUBST
SEALED_ENV=build/sealed-env.json  # TEST-SUBST
RECIPE_STANDARD=$PWD/build/melange.yaml  # TEST-SUBST
RECIPE_FIPS=$PWD/build/melange-fips.yaml  # TEST-SUBST
FIPS_MODULE=$PWD/build/locks/fips-module.txt  # TEST-SUBST (the module the FIPS build uses; the daily refresh sets it)

[ -f bin/build-apk.sh ] && [ -f bin/apk-common.sh ] && [ -f bin/build-apk-helper.py ] && [ -f build/sealed-env.json ] \
  || { echo "build-apk.sh: run bin/build-apk.sh from the repository root" \
    "(its helpers are named by repo-relative paths)" >&2; exit 2; }
NAME=build-apk.sh
. bin/apk-common.sh

# ---- 1. refusals ----
read_options "$@"
[ -n "$src" ] || die "--source-dir is required"
if [ -n "$sde" ]; then
  [ -e "$src/.git" ] || die "$src has no .git; there is no commit time to print"
  # accepts: the digits of a commit time, nothing else
  "$GIT" -C "$src" log -1 --format=%ct 2>/dev/null | grep -E '^[0-9]+$' || die "$src has no git history"
  exit 0
fi
[ "$variant" = standard ] || [ "$variant" = fips ] || die "--variant must be standard or fips"
check_arch_version
check_environment
check_shared_inputs "; a cache alone is not an input"
[ -n "$goarch_dir" ] || die "--go-archive DIR is required"
[ -d "$src/vendor" ] || die "$src/vendor is missing: the build uses only vendored Go code"
[ -e "$src/.git" ] || die "$src has no .git: the binary's stamp would say (devel)"
absolute_paths
[ ! -d "$goarch_dir" ] || goarch_dir=$(realpath -s -- "$goarch_dir")
if [ "$arch" = aarch64 ]; then goarch=arm64; else goarch=amd64; fi
assembly_key=$PWD/build/keys/assembly.rsa
[ -f "$assembly_key" ] || die "the committed assembly key $assembly_key is missing"
if [ "$variant" = fips ]; then recipe=$RECIPE_FIPS; else recipe=$RECIPE_STANDARD; fi
[ -f "$recipe" ] || die "recipe not found: $recipe"
mkdir -p "$out"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp" 2>/dev/null || "$SUDO" rm -rf "$tmp" >/dev/null 2>&1 || true' EXIT

# recipe facts: the package name, this arch's Go tarball and pin, and the pinned build environment
"$PY3" -I -B bin/build-apk-helper.py recipe-facts "$recipe" "$goarch" "$tmp/recipe.facts" \
  || die "cannot read the recipe $recipe"
pkg=$(sed -n 's/^name=//p' "$tmp/recipe.facts")
gofile=$(sed -n 's/^file=//p' "$tmp/recipe.facts")
gosha=$(sed -n 's/^sha=//p' "$tmp/recipe.facts")

[ -f "$goarch_dir/$gofile" ] || die "the Go archive $goarch_dir has no $gofile (Go comes from the archive)"
[ -x "$SHA256SUM" ] || die "sha256sum is not installed at $SHA256SUM" 1
# hash the copy that melange will use, so the archive cannot change between the check and the use
mkdir -p "$tmp/cache"; cp "$goarch_dir/$gofile" "$tmp/cache/go-archive"
got=$("$SHA256SUM" "$tmp/cache/go-archive" | cut -d' ' -f1)
[ "$got" = "$gosha" ] || die "sha256 checksum of $gofile ($got) differs from the recipe's pin ($gosha)"
check_pins

# ---- 3. pre-seed Go ----
mv "$tmp/cache/go-archive" "$tmp/cache/sha256:$gosha"

# ---- 4. the sealed call ----
# tree-exclude begin
# The job's own directories and files are untracked in the checkout melange copies, and Go stamps vcs.modified=true for
# any untracked file. The helper adds eight paths, anchored at the root, to the exclude file of the checkout (never
# committed): archive/, host-tools/, out/, witness-apk/, build-in/, witness-build/, witness-rapk/ and
# policy.json. Every other untracked or modified
# file still makes the tree dirty, and the dirty-tree checks below stay.
excl=$("$GIT" -C "$src" rev-parse --path-format=absolute --git-path info/exclude 2>/dev/null) \
  || die "cannot locate the exclude file of $src (git rev-parse failed)" 1
exdir=${excl%/*}
mkdir -p "$exdir" 2>/dev/null || true   # a checkout made with an empty template has no info/ directory
"$PY3" -I -B bin/build-apk-helper.py exclude-file "$excl" "$exdir"
# tree-exclude end
sealed_melange

# ---- 5. checks on the apk ----
apk=$out/$arch/$pkg-$apkver-r0.apk
vsfx=; [ "$variant" = fips ] && vsfx=-fips   # standard and fips build into ONE --out: the fips files must not overwrite
check_signer
"$PY3" -I -B bin/apk-tool.py cat "$apk" usr/share/fscache/buildinfo.txt >"$tmp/buildinfo.txt" \
  || die "$apk has no usr/share/fscache/buildinfo.txt" 1
# Not (devel), not modified, and the main module carries exactly the version being built
"$PY3" -I -B bin/build-apk-helper.py check-buildinfo "$tmp/buildinfo.txt" "$version"
headrev=$("$GIT" -C "$src" rev-parse HEAD 2>/dev/null) \
  || die "cannot read the source HEAD of $src" 1
# the revision is the source's HEAD; the fips variant records exactly the module build/locks/fips-module.txt names (AC4)
"$PY3" -I -B bin/build-apk-helper.py check-revision "$tmp/buildinfo.txt" "$headrev" "$variant" "$FIPS_MODULE"
# buildinfo.txt is checked against the packaged binary itself when a Go toolchain is found
"$PY3" -I -B bin/apk-tool.py cat "$apk" usr/bin/fscache >"$tmp/fscache.bin" \
  || die "$apk has no usr/bin/fscache" 1
gorc=127; gov=
[ ! -x "$GO_TOOL" ] || gorc=0
[ "$gorc" != 0 ] || gov=$("$ENVBIN" GOTOOLCHAIN=local GOFLAGS= GOENV=off "$GO_TOOL" version -m "$tmp/fscache.bin" \
  2>"$tmp/go.err") || gorc=$?
printf '%s\n' "$gov" >"$tmp/go.out"
"$PY3" -I -B bin/build-apk-helper.py go-verdict "$gorc" "$tmp/go.out" "$tmp/buildinfo.txt" "$tmp/go.err"

# ---- 6. the module SBOM and the inputs manifest ----
"$PY3" -I -B bin/go-module-sbom.py --modules "$src/vendor/modules.txt" --provenance "$src/dependency-provenance.json" \
  --buildinfo "$tmp/buildinfo.txt" --name "$pkg" --version "$apkver" \
  --out "$out/fscache-modules$vsfx.spdx.json" \
  || die "the Go module list does not match the binary (see above)" 1
"$PY3" -I -B bin/apk-tool.py inputs-manifest --apk "$apk" --melange-lock "$mlock" \
  --out "$out/inputs-manifest$vsfx.json" \
  || die "the inputs manifest could not be made (see above)" 1
echo "built $apk"
