#!/usr/bin/env bash
# Release, third witnessed step (rules 56 and 64): publishes the exact image bytes Build made, with no rebuild: by
# digest from the private candidate registry, where compare pushed them, to ghcr.io first and then to the Docker Hub
# mirror. Each registry is read back; every digest read back must equal the attested one, else the release stops on
# the first difference and names the image and both digests. Credentials are passed by standard input only. A version
# tag that already shows another digest is refused before anything is pushed. The images get vX.Y.Z and vX.Y.Z-fips,
# and the floating tags: vX.Y every time, vX and latest only when this is the highest released version. Releases made
# before the v was added carry a plain X.Y.Z tag and count as released versions too.
set -euo pipefail
for name in DOCKERHUB_USERNAME DOCKERHUB_TOKEN GH_TOKEN; do
  if [ -z "${!name:-}" ]; then echo "release-publish: $name is unset" >&2; exit 2; fi
done
ver="${RELEASE_TAG#v}"
repo="fosterstack/cache"
candidates="ghcr.io/fosterstack/cache-candidates"
# accepts: sha256:<64 lowercase hex>; refuses: sha256:ABC, a bare hex string
rx='^sha256:[0-9a-f]{64}$'
prod=$(jq -r '."image-production" // empty' witness-build/digests.json)
fips=$(jq -r '."image-fips" // empty' witness-build/digests.json)
[[ "$prod" =~ $rx ]] || { echo "release-publish: the attested image-production digest is missing or malformed" >&2; \
    exit 1; }
[[ "$fips" =~ $rx ]] || { echo "release-publish: the attested image-fips digest is missing or malformed" >&2; exit 1; }
# Every signature made earlier in this job must verify before any login or push (bin/release-sign-verify.sh exits 1
# and names the file when one does not).
bash bin/release-sign-verify.sh

# The logins live in a private auth file of this step, removed when it ends (round 1 F2): skopeo would otherwise save
# credentials in the runner's
# shared auth file, where a later step without the secret could still use them.
private=$(mktemp -d)
[ -n "$private" ] && [ -d "$private" ] || { echo \
    "release-publish: no private credential directory: refusing to log in" >&2; exit 1; }
export REGISTRY_AUTH_FILE="$private/auth.json"
trap 'rm -rf "$private"' EXIT
digest_of() {
  local err
  if err=$(skopeo inspect --raw "docker://$1" 2>&1 > "$private/manifest"); then
    skopeo manifest-digest "$private/manifest"
  elif [[ "$err" == *"manifest unknown"* || "$err" == *"name unknown"* ]]; then echo none
  else echo "release-publish: cannot read $1: $err" >&2; return 1; fi
}
skopeo login ghcr.io -u "${GITHUB_ACTOR:-fosterstack}" --password-stdin <<< "$GH_TOKEN"
skopeo login docker.io -u "$DOCKERHUB_USERNAME" --password-stdin <<< "$DOCKERHUB_TOKEN"

# The highest released version, as x.y.z: ghcr.io's X.Y.Z and vX.Y.Z tags with this version counted as released
# (highest_now), or only those of one X.Y line (highest_now X.Y.). It is read again right before the floating tags are
# pushed (release review R3, Oct 22): a higher release published meanwhile must never lose :vX and :latest to this
# older one. The window that remains between a reading and a push is closed by the release job's concurrency group
# (release.yml, job sign-and-publish); what is left of a lost race, a retry or a diverged mirror is caught by
# verify_end_state below, which every run ends with.
highest_now() {
  local existing
  if existing=$(skopeo list-tags "docker://ghcr.io/$repo" 2>&1); then existing=$(jq -r '.Tags[]' <<< "$existing")
  elif [[ "$existing" == *"name unknown"* ]]; then existing=""
  else echo "release-publish: cannot list the tags of ghcr.io/$repo: $existing" >&2; return 1; fi
  # accepts: 0.3.0, v0.4.1; refuses: v0.4, 0.4.1-fips, latest
  printf '%s\n' "$existing" | jq -R -s -r --arg cur "$ver" --arg pre "${1:-}" '
    split("\n") | map(select(test("^v?[0-9]+\\.[0-9]+\\.[0-9]+$")) | ltrimstr("v")) + [$cur]
    | map(select(startswith($pre))) | map({s: ., k: (split(".") | map(tonumber))}) | max_by(.k) | .s'
}
# The end state of a run, in BOTH registries (audit ruling, Oct 22; a retry or a diverged mirror must never pass over
# a rolled-back floating tag): the highest vX.Y.Z on ghcr.io exists on each registry with ghcr.io's digest; :latest
# and :v<its major> and :v<its X.Y> carry that same digest; and :v<this version's X.Y> carries the digest of that
# line's highest release (so the rollback of :vX.Y by a resumed older patch, which is pushed on purpose, is never
# silent). Digests are only read: nothing is retagged.
verify_end_state() {
  local hi hl gd gl host t d xy bad=0
  xy=${ver%.*}
  hi=$(highest_now) || return 1
  hl=$(highest_now "$xy.") || return 1
  gd=$(digest_of "ghcr.io/$repo:v$hi") || return 1
  gl=$(digest_of "ghcr.io/$repo:v$hl") || return 1
  if [ "$gd" = none ]; then
    echo "release-publish: end state: ghcr.io/$repo:v$hi, the highest release, does not exist; publish v$hi again" >&2
    return 1
  fi
  for host in ghcr.io docker.io; do
    for t in "v$hi" latest "v${hi%%.*}" "v${hi%.*}"; do
      d=$(digest_of "$host/$repo:$t") || return 1
      if [ "$d" != "$gd" ]; then
        echo "release-publish: end state: $host/$repo:$t shows $d, the highest release v$hi shows $gd on ghcr.io;" \
          "publish v$hi again to restore it" >&2
        bad=1
      fi
    done
    d=$(digest_of "$host/$repo:v$xy") || return 1
    if [ "$d" != "$gl" ]; then
      echo "release-publish: end state: $host/$repo:v$xy shows $d, the highest release of that line, v$hl, shows $gl" \
        "on ghcr.io; publish v$hl again to restore it" >&2
      bad=1
    fi
  done
  return $bad
}
highest_now > /dev/null || exit 1       # an unreadable tag list stops the release before any push, as before
plan=("production:v$ver" "fips:v$ver-fips" "production:v${ver%.*}")

for host in ghcr.io docker.io; do
  for entry in "${plan[@]:0:2}"; do
    ref="$host/$repo:${entry#*:}"
    want="$prod"; [ "${entry%%:*}" = fips ] && want="$fips"
    have=$(digest_of "$ref")
    if [ "$have" != none ] && [ "$have" != "$want" ]; then echo \
        "release-publish: $ref already shows another digest ($have, attested $want):" \
        "an exact release tag is never moved" \
        >&2; exit 1; fi
  done
done

for host in ghcr.io docker.io; do
  for entry in "${plan[@]}"; do
    ref="$host/$repo:${entry#*:}"
    want="$prod"; [ "${entry%%:*}" = fips ] && want="$fips"
    skopeo copy --all --preserve-digests "docker://$candidates@$want" "docker://$ref"
    got=$(digest_of "$ref")
    if [ "$got" != "$want" ]; then echo \
        "release-publish: $ref differs: the registry shows $got, Build attested $want" >&2; exit 1; fi
  done
  # decided again now, not from the reading made before the exact tags were pushed
  if ! highest=$(highest_now); then exit 1; fi
  if [ "$highest" = "$ver" ]; then
    for fl in "v${ver%%.*}" latest; do
      ref="$host/$repo:$fl"
      skopeo copy --all --preserve-digests "docker://$candidates@$prod" "docker://$ref"
      got=$(digest_of "$ref")
      if [ "$got" != "$prod" ]; then echo \
          "release-publish: $ref differs: the registry shows $got, Build attested $prod" >&2; exit 1; fi
    done
  fi
done
verify_end_state || exit 1
