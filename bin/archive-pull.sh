#!/usr/bin/env bash
# Pull the archive from GHCR by the digest committed in build/archive.json, into a new directory.
#
#   archive-pull.sh --pointer build/archive.json --out DIR
#
# Nothing is pulled by tag. The files are staged beside DIR and renamed to DIR only when every check passed.
# An existing DIR is refused.
# GHCR sometimes drops a blob read (EOF), so skopeo retries the copy 3 times; the digest stays the committed one.
# Exit codes: 0 ok, 1 the artifact or a file did not match, 2 refused (bad input).
set -euo pipefail

SELF=archive-pull.sh
die() { echo "$SELF: $1" >&2; exit "${2:-2}"; }


pointer= out=
while [ $# -gt 0 ]; do
  case $1 in
    --pointer) [ $# -ge 2 ] || die "usage: $SELF --pointer FILE --out DIR"; pointer=$2; shift 2;;
    --out) [ $# -ge 2 ] || die "usage: $SELF --pointer FILE --out DIR"; out=$2; shift 2;;
    *) die "unknown argument: $1";;
  esac
done
[ -n "$pointer" ] && [ -n "$out" ] || die "usage: $SELF --pointer FILE --out DIR"

art=$(/usr/bin/python3 -I -B bin/archive.py artifact --pointer "$pointer") || exit $?

[ ! -e "$out" ] && [ ! -L "$out" ] || die "$out exists; the archive is pulled into a new directory"

tmp=$(/usr/bin/mktemp -d "$out.partial.XXXXXX")
cleanup() { /bin/rm -rf "$tmp"; }
trap cleanup EXIT

/usr/bin/skopeo copy --retry-times 3 "docker://$art" "oci:$tmp/layout" || die "skopeo copy of $art failed" 1
/usr/bin/python3 -I -B bin/archive.py unpack --pointer "$pointer" --layout "$tmp/layout" --out "$out" || exit $?
