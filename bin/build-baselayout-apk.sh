#!/usr/bin/env bash
# build-baselayout-apk.sh --arch x86_64|aarch64 --version V --source-dir DIR --repo DIR --keyring FILE
#                         --melange-lock FILE --out DIR [--render-dir DIR] [--apk-cache-dir DIR]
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

[ -f bin/build-baselayout-apk.sh ] && [ -f bin/build-apk-helper.py ] && [ -f build/sealed-env.json ] \
  || { echo "build-baselayout-apk.sh: run bin/build-baselayout-apk.sh from the repository root" \
    "(its helpers are named by repo-relative paths)" >&2; exit 2; }
root_=$PWD

# ---- 1. refusals ----
"$PY3" -I -B bin/build-apk-helper.py baselayout-check-args "$(uname -s)" "$(uname -m)" "$@" >/dev/null
src=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg src "$@")
arch=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg arch "$@")
apkver=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg apkver "$@")
build_date=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg build-date "$@")
repo=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg repo "$@")
keyring=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg keyring "$@")
mlock=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg melange-lock "$@")
out=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg out "$@")
render=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg render-dir "$@")
apkcache=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg apk-cache-dir "$@")
assembly_key=$PWD/build/keys/assembly.rsa
[ -f "$assembly_key" ] \
  || { echo "build-baselayout-apk.sh: the committed assembly key $assembly_key is missing" >&2; exit 2; }
[ -f "$RECIPE" ] || { echo "build-baselayout-apk.sh: recipe not found: $RECIPE" >&2; exit 2; }
recipe=$("$PY3" -I -B bin/build-apk-helper.py abs-file "$RECIPE")
mkdir -p "$out"
[ -z "$render" ] || mkdir -p "$render"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp" 2>/dev/null || "$SUDO" rm -rf "$tmp" >/dev/null 2>&1 || true' EXIT

# the recipe is the base-layout package and only copies files; its pinned build environment must be in the melange lock
# (rule 15), name for name and version for version, and the lock must hold nothing else; the files it copies must be
# regular files in real folders (a link would be followed by cp and by the checks alike)
"$PY3" -I -B bin/build-apk-helper.py baselayout-source "$src"
"$PY3" -I -B bin/build-apk-helper.py baselayout-facts "$recipe" "$tmp/recipe.facts"
pkg=$(sed -n 's/^name=//p' "$tmp/recipe.facts")
sed -n 's/^pin=//p' "$tmp/recipe.facts" | LC_ALL=C sort >"$tmp/pins"
sed '/^$/d' "$mlock" | LC_ALL=C sort | diff "$tmp/pins" - >&2 \
  || { echo "build-baselayout-apk.sh: the recipe pins (<) and the melange lock $mlock (>) must agree" >&2; exit 2; }

# ---- 2. render ----
rdir=${render:-$tmp/render}; mkdir -p "$rdir"
rendered=$rdir/$(basename "$recipe")
sed "s/@VERSION@/$apkver/g" "$recipe" >"$rendered"

# ---- 3. the sealed call ----
mkdir -p "$tmp/cache"
margs=(build "$(basename "$rendered")" --arch "$arch" --runner bubblewrap --namespace fosterstack
  --signing-key "$assembly_key"
  --keyring-append "$keyring" --repository-append "$repo" --build-date "$build_date"
  --cache-dir "$tmp/cache" --source-dir "$src" --out-dir "$out")
[ -z "$apkcache" ] || margs+=(--apk-cache-dir "$apkcache")
melange_bin=$MELANGE; [ -x "$melange_bin" ] \
  || { echo "build-baselayout-apk.sh: melange is not installed (the chain installs it before this step)" >&2; exit 1; }
mapfile -d '' -t sealed < <("$PY3" -I -B bin/build-apk-helper.py sealed-env "$SEALED_ENV")
[ "${#sealed[@]}" -ge 4 ] \
  || { echo "build-baselayout-apk.sh: the sealed environment could not be made" \
    "(build/sealed-env.json, SOURCE_DATE_EPOCH)" >&2; exit 1; }
call=("$ENVBIN" -i "${sealed[@]}" "$UNSHARE" -n "$melange_bin" "${margs[@]}")
why=$("$PY3" -I -B bin/build-apk-helper.py sealed-call --sealed-env "$SEALED_ENV" "${call[@]}" 2>&1) \
  || { echo "build-baselayout-apk.sh: refusing the melange call: $why" >&2; exit 2; }
"$SUDO" sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 ||
  echo "build-baselayout-apk.sh: warning: could not relax kernel.apparmor_restrict_unprivileged_userns" \
    "(not needed off Ubuntu 24.04)" >&2
cd "$rdir"
"$SUDO" "${call[@]}" 2>"$tmp/melange.err" && rc=0 || rc=$?
cd "$root_"
cat "$tmp/melange.err" >&2
probe=
[ "$rc" != 0 ] && grep -Fqi -f build/network-errors.txt "$tmp/melange.err" 2>/dev/null && probe=0 || probe=
[ -z "$probe" ] || "$SUDO" "$UNSHARE" -n "$PY3" -I -B bin/net-probe.py >/dev/null 2>&1 || probe=$?
"$PY3" -I -B bin/build-apk-helper.py melange-verdict "$rc" "$probe"

# ---- 4. checks on the apk ----
apk=$out/$arch/$pkg-$apkver-r0.apk
[ -f "$apk" ] || { echo "build-baselayout-apk.sh: melange did not produce $apk" >&2; exit 1; }
signer=$("$PY3" -I -B bin/apk-tool.py signer "$apk") \
  || { echo "build-baselayout-apk.sh: cannot read the signer of $apk" >&2; exit 1; }
[ "$signer" = assembly.rsa.pub ] \
  || { echo "build-baselayout-apk.sh: $apk is signed by '$signer', not assembly.rsa.pub:" \
  "the assembly key is the only build signer" >&2; exit 1; }
"$PY3" -I -B bin/apk-tool.py verify "$apk" build/keys/assembly.rsa.pub >/dev/null \
  || { echo "build-baselayout-apk.sh: the signature of $apk does not verify against the committed" \
    "build/keys/assembly.rsa.pub: the apk is not signed with the assembly key" >&2; exit 1; }
for f in group hosts nsswitch.conf os-release passwd protocols services; do
  "$PY3" -I -B bin/apk-tool.py cat "$apk" etc/$f | cmp -s - "$src/build/baselayout/etc/$f" \
    || { echo "build-baselayout-apk.sh: etc/$f in $apk differs from build/baselayout/etc/$f" >&2; exit 1; }
done
"$PY3" -I -B bin/apk-tool.py members "$apk" >"$tmp/members.raw" \
  || { echo "build-baselayout-apk.sh: cannot list the entries of $apk" >&2; exit 1; }
LC_ALL=C sort "$tmp/members.raw" >"$tmp/members"
sed "s/@VERSION@/$apkver/g" "$src/build/baselayout/members.txt" | LC_ALL=C sort >"$tmp/members.want"
diff "$tmp/members.want" "$tmp/members" >&2 \
  || { echo "build-baselayout-apk.sh: the entries of $apk (>) differ from build/baselayout/members.txt (<)" >&2; exit 1; }

# ---- 5. the inputs manifest ----
"$PY3" -I -B bin/apk-tool.py inputs-manifest --apk "$apk" --melange-lock "$mlock" \
  --out "$out/inputs-manifest-baselayout.json" \
  || { echo "build-baselayout-apk.sh: the inputs manifest could not be made (see above)" >&2; exit 1; }
echo "built $apk"
