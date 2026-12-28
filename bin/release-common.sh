APKS=(ubuntu-24.04:x86_64:amd64:standard ubuntu-24.04:x86_64:amd64:fips
  ubuntu-24.04-arm:aarch64:arm64:standard ubuntu-24.04-arm:aarch64:arm64:fips)
repo="fosterstack/cache"
pub=build/keys/release.rsa.pub
trusted_root=.github/policy/rekor-trusted-root.json

die() { echo "$(basename "$0" .sh): $*" >&2; exit 1; }
is_digits() { [[ -n $1 && $1 != *[!0123456789]* ]]; }
is_digest() { local hex=${1#sha256:}; [[ $1 == "sha256:$hex" && ${#hex} -eq 64 && $hex != *[!0123456789abcdef]* ]]; }

attested_apk() {
  local runner arch short variant pattern files got want
  IFS=: read -r runner arch short variant <<< "$2"
  case "$variant" in standard) pattern='fscache-[0-9]*-r0.apk' ;; fips) pattern='fscache-fips-*-r0.apk' ;; esac
  shopt -s nullglob
  files=("$1/$runner/$arch"/$pattern)
  [ "${#files[@]}" = 1 ] || die "${#files[@]} $variant apks for $arch in $1/$runner, Build attested exactly one"
  [ -f "${files[0]}" ] && [ ! -L "${files[0]}" ] || die "${files[0]} is not a regular file"
  got=$(python3 -I -B bin/apk-tool.py digest "${files[0]}")
  want=$(jq -r --arg k "apk-$variant-$short" '.[$k] // empty' witness-build/digests.json)
  [ -n "$want" ] && [ "$got" = "$want" ] ||
    die "${files[0]} ($got) is not the apk Build attested for apk-$variant-$short"
  printf '%s\n' "${files[0]}"
}
