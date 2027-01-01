#!/usr/bin/env bash
# build-baselayout-apk.sh --arch x86_64|aarch64 --version V --source-dir DIR --repo DIR --keyring FILE
#                         --melange-lock FILE --out DIR
# Builds the fscache-baselayout apk with melange, with the network cut; run it from the repository root.
# Exit codes: 0 ok | 1 the build or a check of the apk failed | 2 refused before any build tool ran | 4 a network
# attempt inside the sealed melange call.
set -euo pipefail

# fixed locations: nothing is resolved through the caller's search path; the tests replace the TEST-SUBST lines
PY3=/usr/bin/python3            # TEST-SUBST
SUDO=/usr/bin/sudo              # TEST-SUBST
UNSHARE=/usr/bin/unshare        # TEST-SUBST
MELANGE=/usr/local/bin/melange  # TEST-SUBST (the chain installs it there)
ENVBIN=/usr/bin/env             # TEST-SUBST
SEALED_ENV=build/sealed-env.json  # TEST-SUBST
RECIPE=$PWD/build/melange-baselayout.yaml  # TEST-SUBST

[ -f bin/build-baselayout-apk.sh ] && [ -f bin/apk-common.sh ] && [ -f bin/build-apk-helper.py ] \
  && [ -f build/sealed-env.json ] \
  || { echo "build-baselayout-apk.sh: run bin/build-baselayout-apk.sh from the repository root" \
    "(its helpers are named by repo-relative paths)" >&2; exit 2; }
NAME=build-baselayout-apk.sh
. bin/apk-common.sh

# ---- 1. refusals ----
read_options "$@"
[ -z "$sde" ] || die "unknown argument: --print-source-date-epoch"
[ -z "$variant" ] || die "unknown argument: --variant"
[ -z "$goarch_dir" ] || die "unknown argument: --go-archive"
[ -n "$src" ] || die "--source-dir is required"
check_arch_version
check_environment
check_shared_inputs ""
[ -e "$src/.git" ] || die "$src has no .git: the files of the package are read from a checkout"
absolute_paths
assembly_key=$PWD/build/keys/assembly.rsa
[ -f "$assembly_key" ] || die "the committed assembly key $assembly_key is missing"
recipe=$RECIPE
[ -f "$recipe" ] || die "recipe not found: $recipe"
mkdir -p "$out"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp" 2>/dev/null || "$SUDO" rm -rf "$tmp" >/dev/null 2>&1 || true' EXIT

# the recipe is the base-layout package and only copies files; the files it copies must be regular files in real
# folders (a link would be followed by cp and by the checks alike)
helper baselayout-source "$src"
helper baselayout-facts "$recipe" "$tmp/recipe.facts"
pkg=$(sed -n 's/^name=//p' "$tmp/recipe.facts")
check_pins

# ---- 2. render and the sealed call ----
sealed_melange

# ---- 3. checks on the apk ----
apk=$out/$arch/$pkg-$apkver-r0.apk
check_signer
for f in group hosts nsswitch.conf os-release passwd protocols services; do
  "$PY3" -I -B bin/apk-tool.py cat "$apk" etc/$f | cmp -s - "$src/build/baselayout/etc/$f" \
    || die "etc/$f in $apk differs from build/baselayout/etc/$f" 1
done
"$PY3" -I -B bin/apk-tool.py members "$apk" >"$tmp/members.raw" \
  || die "cannot list the entries of $apk" 1
LC_ALL=C sort "$tmp/members.raw" >"$tmp/members"
sed "s/@VERSION@/$apkver/g" "$src/build/baselayout/members.txt" | LC_ALL=C sort >"$tmp/members.want"
diff "$tmp/members.want" "$tmp/members" >&2 \
  || die "the entries of $apk (>) differ from build/baselayout/members.txt (<)" 1

# ---- 4. the inputs manifest ----
"$PY3" -I -B bin/apk-tool.py inputs-manifest --apk "$apk" --melange-lock "$mlock" \
  --out "$out/inputs-manifest-baselayout.json" \
  || die "the inputs manifest could not be made (see above)" 1
echo "built $apk"
