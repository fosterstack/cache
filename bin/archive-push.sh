#!/usr/bin/env bash
# Push the archive directory to ghcr.io as one OCI artifact, by digest (REQ-ARCHIVE-001).
#
#   archive-push.sh --dir DIR
#
# One layer per regular file. Prints the artifact digest (sha256:<hex>) and nothing else on stdout.
# Exit codes: 0 ok, 1 the push failed or skopeo wrote another digest than the one computed, 2 refused (bad input).
set -euo pipefail

SELF=archive-push.sh
die() { echo "$SELF: $1" >&2; exit "${2:-2}"; }

dir=
while [ $# -gt 0 ]; do
  case $1 in
    --dir) [ $# -ge 2 ] || die "usage: $SELF --dir DIR"; dir=$2; shift 2;;
    *) die "unknown argument: $1";;
  esac
done
[ -n "$dir" ] || die "usage: $SELF --dir DIR"
[ -d "$dir" ] || die "--dir must be an existing directory"

tmp=$(/usr/bin/mktemp -d)
cleanup() { /bin/rm -rf "$tmp"; }
trap cleanup EXIT

ref=$(/usr/bin/python3 -I -B bin/archive-verify.py pack --dir "$dir" --layout "$tmp/layout") || exit $?
digest=${ref#*@}

/usr/bin/skopeo copy --digestfile "$tmp/digest" "oci:$tmp/layout" "docker://$ref" >&2 \
  || die "skopeo copy to $ref failed" 1
[ "$(<"$tmp/digest")" = "$digest" ] \
  || die "skopeo wrote another digest than the one computed from the layout ($digest)" 1
echo "$digest"
