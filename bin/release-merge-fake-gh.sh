#!/usr/bin/env bash
# The fake `gh` of the merge tests (release-merge-test.sh, release-merge-hotfix-test.sh): put a copy on PATH named gh.
# It knows only these api calls and exits 99 on anything else; every call is logged to $FAKE_GH_LOG:
#   POST repos/$GITHUB_REPOSITORY/git/commits       fields message, tree, parents[]; no author or committer
#   PATCH repos/$GITHUB_REPOSITORY/git/refs/heads/B  fields sha, force=false
#   GET  repos/$GITHUB_REPOSITORY/commits/SHA/check-runs   both ci runs and candidate green
# Env: FAKE_GH_ORIGIN (the bare origin it acts on), FAKE_GH_GNUPGHOME and FAKE_GH_KEY (the key standing in for
# GitHub's web-flow key), FAKE_GH_UNVERIFIED=1 (commit is unsigned, answer says not verified),
# FAKE_GH_PROTECTED="branch ..." (a PATCH of these refs is refused).
set -euo pipefail
echo "gh $*" >> "$FAKE_GH_LOG"
die() { echo "fake gh: $*" >&2; exit 99; }
fail() { echo "gh: $* (HTTP 422)" >&2; exit 1; }
og() { git --git-dir="$FAKE_GH_ORIGIN" "$@"; }
[ "${1:-}" = api ] || die "only api is faked: $*"
shift
method=GET path="" jq_expr="" msg="" tree="" sha="" force="" parents=()
while [ $# -gt 0 ]; do
  case "$1" in
    -X|--method) method=$2; shift 2 ;;
    --jq|-q) jq_expr=$2; shift 2 ;;
    -f|-F|--field|--raw-field)
      case "${2%%=*}" in
        message) msg=${2#*=} ;;
        tree) tree=${2#*=} ;;
        'parents[]') parents+=("${2#*=}") ;;
        sha) sha=${2#*=} ;;
        force) force=${2#*=} ;;
        *) die "unexpected field: ${2%%=*}" ;;
      esac
      shift 2 ;;
    -*) die "unexpected flag: $1" ;;
    *) path=${1#/}; shift ;;
  esac
done
path=${path%%\?*}
repo=repos/$GITHUB_REPOSITORY
answer() { if [ -n "$jq_expr" ]; then jq -r "$jq_expr" <<< "$1"; else echo "$1"; fi; }

case "$method $path" in
  "POST $repo/git/commits")
    [ -n "$msg" ] && [ "${#parents[@]}" -gt 0 ] || die "message and parents[] are needed"
    og cat-file -e "$tree^{tree}" 2> /dev/null || fail "the tree $tree is not in the repository"
    args=()
    for p in "${parents[@]}"; do
      og cat-file -e "$p^{commit}" 2> /dev/null || fail "the parent $p is not in the repository"
      args+=(-p "$p")
    done
    sign=()
    [ "${FAKE_GH_UNVERIFIED:-}" = 1 ] || sign=("-S$FAKE_GH_KEY")
    c=$(GNUPGHOME=$FAKE_GH_GNUPGHOME GIT_AUTHOR_NAME=GitHub GIT_AUTHOR_EMAIL=noreply@github.com \
        GIT_COMMITTER_NAME=GitHub GIT_COMMITTER_EMAIL=noreply@github.com \
        og commit-tree "${sign[@]}" "$tree" "${args[@]}" -m "$msg")
    verified=true; [ "${FAKE_GH_UNVERIFIED:-}" != 1 ] || verified=false
    answer "{\"sha\":\"$c\",\"verification\":{\"verified\":$verified}}" ;;
  "PATCH $repo/git/refs/heads/"*)
    branch=${path#"$repo/git/refs/heads/"}
    [ "$force" = false ] && [ -n "$sha" ] || die "PATCH needs sha and force=false"
    for p in ${FAKE_GH_PROTECTED:-}; do
      [ "$p" != "$branch" ] || fail "Protected branch update failed for refs/heads/$branch"
    done
    old=$(og rev-parse -q --verify "refs/heads/$branch^{commit}") || fail "Reference does not exist"
    og cat-file -e "$sha^{commit}" 2> /dev/null || fail "Object does not exist"
    og merge-base --is-ancestor "$old" "$sha" || fail "Update is not a fast forward"
    og update-ref "refs/heads/$branch" "$sha" "$old"
    answer "{\"ref\":\"refs/heads/$branch\",\"object\":{\"sha\":\"$sha\"}}" ;;
  "GET $repo/commits/"*"/check-runs")
    answer '{"total_count":3,"check_runs":[
      {"name":"ci (amd64)","status":"completed","conclusion":"success"},
      {"name":"ci (arm64)","status":"completed","conclusion":"success"},
      {"name":"candidate","status":"completed","conclusion":"success"}]}' ;;
  *) die "unexpected call: $method $path" ;;
esac
