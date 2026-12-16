#!/usr/bin/env bash
# Publish: the annotated tag of a hotfix, made and signed by the sign job with the release key, pushed by back-merge.
#   bin/release-tag.sh find TAG COMMIT   prints have=true when origin already holds the tag (an earlier try of this
#                                        run made it), have=false when it does not
#   bin/release-tag.sh push TAG COMMIT   pushes the local tag with the job's token (GH_TOKEN) or the clone's own
#                                        credential, unless origin holds it
# Run in a clone with remote origin. The tag must be an annotated tag object of COMMIT, named TAG, that verifies
# against .github/policy/release_tag_signer (the release key's public half); anything else exits 1 with one line
# "release-tag: <what>" and pushes nothing. A tag pushed by the back-merge app starts Release, which does nothing for it.
set -euo pipefail
die() { echo "release-tag: $*" >&2; exit 1; }
[ $# = 3 ] && { [ "$1" = find ] || [ "$1" = push ]; } || die "usage: release-tag.sh find|push TAG COMMIT"
mode=$1 tag=$2 commit=$3
# the local tag is an annotated tag object of the commit, signed by the release key
check_tag() {
  [ "$(git cat-file -t "refs/tags/$tag" 2> /dev/null)" = tag ] || die "$tag is not an annotated tag"
  [ "$(git cat-file tag "refs/tags/$tag" | sed -n 1p)" = "object $commit" ] ||
    die "$tag does not name the commit $commit"
  [ "$(git cat-file tag "refs/tags/$tag" | sed -n 3p)" = "tag $tag" ] || die "the tag object of $tag names another tag"
  git -c gpg.ssh.allowedSignersFile=.github/policy/release_tag_signer verify-tag "$tag" > /dev/null 2>&1 \
    || die "$tag is not signed by the release key"
}
# the token, when there is one, goes in a header for https only: never in the remote's URL and never printed
auth=()
case "$(git remote get-url origin)" in
  https://*)
    if [ -n "${GH_TOKEN:-}" ]; then
      token=$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)
      echo "::add-mask::$token"
      auth=(-c "http.extraheader=AUTHORIZATION: basic $token")
    fi ;;
esac
git_net() { git ${auth[@]+"${auth[@]}"} "$@"; }
# an origin that cannot be read is no answer for find; push finds out by pushing
held=$(git_net ls-remote --tags origin "refs/tags/$tag") || { [ "$mode" = push ] || die "cannot read origin"; held=; }
if [ "$mode" = find ]; then
  [ -n "$held" ] || { echo have=false; exit 0; }
  git_net fetch -q origin "+refs/tags/$tag:refs/tags/$tag"
  check_tag
  echo have=true
  exit 0
fi
check_tag
if [ -n "$held" ]; then
  [ "${held%%[[:space:]]*}" = "$(git rev-parse "refs/tags/$tag")" ] || die "origin holds another tag $tag"
  exit 0
fi
git_net push -q origin "refs/tags/$tag" || die "origin refused the tag"
