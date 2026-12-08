#!/usr/bin/env bash
# Push the archive directory to GHCR as one OCI artifact, by digest (REQ-ARCHIVE-001; rules 27, 29, 44).
#
#   archive-push.sh --dir DIR
#
# One layer per regular file, annotated with name, version and sha256. Prints the artifact digest (sha256:<hex>) and nothing else on stdout.
# This is the only writer of the archive store and only the refresh job calls it, with the workflow's own credential (packages: write),
# which skopeo finds itself: this script reads no token and no variable of the caller.
# Exit codes: 0 ok, 1 the push failed or skopeo wrote another digest than the one computed, 2 refused (bad input).
set -euo pipefail

# ---- fixed locations (REQ-ARCHIVE-001-AC9): no tool is resolved through the caller's search path, and there is no test hook in this file:
# every call names its tool by the literal fixed path (/usr/bin/python3, /usr/bin/mktemp, /bin/rm, /usr/bin/skopeo); bin/archive-test.sh runs a COPY that differs
# only in occurrences of those four paths, each replaced one for one by a dispatcher.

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

/usr/bin/skopeo copy --digestfile "$tmp/digest" "oci:$tmp/layout" "docker://$ref" >&2 || die "skopeo copy to $ref failed" 1
[ "$(<"$tmp/digest")" = "$digest" ] || die "skopeo wrote another digest than the one computed from the layout ($digest)" 1
echo "$digest"
