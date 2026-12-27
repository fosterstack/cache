#!/usr/bin/env bash
# Sourced by bin/build-apk.sh and bin/build-baselayout-apk.sh. The caller sets NAME, the tool paths and tmp.

die() { echo "$NAME: $1" >&2; exit "${2:-2}"; }
helper() { "$PY3" -I -B bin/build-apk-helper.py "$@"; }

read_options() {
  [ "$(uname -s)" = Linux ] || die "refusing to run on $(uname -s): this script uses sudo, unshare and the sealed\
 build tools, which run on Linux only (inside a Linux container or on a GitHub runner), never on the Mac itself"
  sde= variant= arch= version= src= repo= keyring= goarch_dir= mlock= out=
  while [ $# -gt 0 ]; do
    case $1 in
      --print-source-date-epoch) sde=1; shift; continue;;
      --signing-key) die "--signing-key is not accepted: the apk is signed with the committed assembly key only";;
      --variant|--arch|--version|--source-dir|--repo|--keyring|--go-archive|--melange-lock|--out) ;;
      *) die "unknown argument: $1";;
    esac
    [ $# -ge 2 ] || die "missing value for $1"
    case $1 in
      --variant) variant=$2;;
      --arch) arch=$2;;
      --version) version=$2;;
      --source-dir) src=$2;;
      --repo) repo=$2;;
      --keyring) keyring=$2;;
      --go-archive) goarch_dir=$2;;
      --melange-lock) mlock=$2;;
      --out) out=$2;;
    esac
    shift 2
  done
}

apk_version() {
  # accepts: 0.3.0-rc1 (printed in the apk spelling, 0.3.0_rc1); refuses: 0.3.00, v0.3.0
  [[ $1 =~ ^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)(-rc[1-9][0-9]*)?$ || $1 = 0.0.0-rc.1 ]] || return 1
  local spelled=${1/-rc/_rc}
  echo "${spelled/_rc./_rc}"
}

check_arch_version() {
  local host
  [ "$arch" = x86_64 ] || [ "$arch" = aarch64 ] \
    || die "--arch must be an apk architecture name: x86_64 or aarch64 (not '$arch')"
  host=$(uname -m)
  case $host in amd64) host=x86_64;; arm64) host=aarch64;; esac
  [ "$arch" = "$host" ] \
    || die "refusing to build $arch on a $host host: each architecture builds natively on its own runner, no emulation"
  apkver=$(apk_version "$version") \
    || die "--version must be X.Y.Z, X.Y.Z-rcN or the snapshot version 0.0.0-rc.1 \
(numbers without leading zeros; not '$version')"
}

check_environment() {
  local epoch=${SOURCE_DATE_EPOCH:-} name
  case $epoch in *[!0-9]*) epoch=;; esac
  [ -n "$epoch" ] && [ "${#epoch}" -le 12 ] \
    && build_date=$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) \
    || die "SOURCE_DATE_EPOCH ${SOURCE_DATE_EPOCH:-} is not a date (the commit time in seconds: at most 12 digits)"
  [ "${GOPROXY-off}" = off ] \
    || die "GOPROXY must be off or unset (its value is not printed: it can carry a credential)"
  for name in HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy; do
    [ -z "${!name:-}" ] || die "a proxy is defined in the environment ($name); the sealed build has no network"
  done
}

check_shared_inputs() {
  [ -n "$repo" ] || die "--repo DIR (the local package repository melange installs the build tools from) is required$1"
  [[ $repo != *://* ]] || die "--repo must be a local directory, not an address ($repo)"
  [ -d "$repo" ] || die "--repo $repo is not a directory"
  [ -f "$keyring" ] || die "--keyring file not found: $keyring"
  [ -f "$mlock" ] || die "--melange-lock file not found: $mlock"
  [ -n "$out" ] || die "--out DIR is required"
}

absolute_paths() {
  [ ! -d "$src" ] || src=$(realpath -s -- "$src")
  repo=$(realpath -s -- "$repo")
  keyring=$(realpath -s -- "$keyring")
  mlock=$(realpath -s -- "$mlock")
  out=$(realpath -s -m -- "$out")
}

check_pins() {
  sed -n 's/^pin=//p' "$tmp/recipe.facts" | LC_ALL=C sort >"$tmp/pins"
  sed '/^$/d' "$mlock" | LC_ALL=C sort | diff "$tmp/pins" - >&2 \
    || die "the recipe pins (<) and the melange lock $mlock (>) must agree"
}

sealed_melange() {
  local rdir=$tmp/render rendered sealed margs probe= rc=0
  mkdir -p "$rdir" "$tmp/cache"
  rendered=$rdir/$(basename "$recipe")
  sed "s/@VERSION@/$apkver/g" "$recipe" >"$rendered"
  [ -x "$MELANGE" ] || die "melange is not installed (the chain installs it before this step)" 1
  mapfile -d '' -t sealed < <(helper sealed-env "$SEALED_ENV")
  [ "${#sealed[@]}" -ge 4 ] \
    || die "the sealed environment could not be made (build/sealed-env.json, SOURCE_DATE_EPOCH)" 1
  margs=(build "$(basename "$rendered")" --arch "$arch" --runner bubblewrap --namespace fosterstack
    --signing-key "$assembly_key"
    --keyring-append "$keyring" --repository-append "$repo" --build-date "$build_date"
    --cache-dir "$tmp/cache" --source-dir "$src" --out-dir "$out")
  "$SUDO" sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 \
    || echo "$NAME: warning: could not relax kernel.apparmor_restrict_unprivileged_userns" \
      "(not needed off Ubuntu 24.04)" >&2
  # The recipe is a bare file name in the working directory: melange records the path as typed in the apk's SBOM, and
  # a random temp path there would make two builds of the same inputs differ.
  (cd "$rdir" && "$SUDO" "$ENVBIN" -i "${sealed[@]}" "$UNSHARE" -n "$MELANGE" "${margs[@]}") 2>"$tmp/melange.err" \
    || rc=$?
  cat "$tmp/melange.err" >&2
  [ "$rc" != 0 ] && grep -Fqi -f build/network-errors.txt "$tmp/melange.err" 2>/dev/null && probe=0
  [ -z "$probe" ] || "$SUDO" "$UNSHARE" -n "$PY3" -I -B bin/net-probe.py >/dev/null 2>&1 || probe=$?
  helper melange-verdict "$rc" "$probe"
}

# the signer's name is only a label: the signature itself must verify against the committed public key
check_signer() {
  local signer
  [ -f "$apk" ] || die "melange did not produce $apk" 1
  signer=$("$PY3" -I -B bin/apk-tool.py signer "$apk") || die "cannot read the signer of $apk" 1
  [ "$signer" = assembly.rsa.pub ] \
    || die "$apk is signed by '$signer', not assembly.rsa.pub: the assembly key is the only build signer" 1
  "$PY3" -I -B bin/apk-tool.py verify "$apk" build/keys/assembly.rsa.pub >/dev/null \
    || die "the signature of $apk does not verify against the committed build/keys/assembly.rsa.pub:\
 the apk is not signed with the assembly key" 1
}
