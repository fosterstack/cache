#!/usr/bin/env bash
# The daily input refresh (REQ-REFRESH-001): rewrites the lock files in a working tree against live Wolfi and saves
# new packages to the package archive. It is the only updater of image recipes, apk packages and lock files.
# Shared by the Wolfi refresh workflow and create-hotfix.sh.
#
#   refresh.sh --repo-dir DIR [--go-root DIR] [--summary FILE]
#
# It never branches, commits or pushes: the caller does. --summary FILE gets the pull request text when something
# changed. Run it with the repository root as the working directory.
#
# Exit codes: 0 ok (changed or not), 1 verification or the archive push failed, 2 refused (bad input), 3 the Wolfi
# signing key changed.
set -euo pipefail

WOLFI=https://packages.wolfi.dev/os
SELF=refresh.sh
here=$(cd "${0%/*}" && pwd)

# Every tool is called by its fixed path, so the caller's PATH cannot change what runs; bin/refresh-test.sh runs a
# copy of this file with those paths swapped for test doubles.
die() { echo "$SELF: $1" >&2; exit "${2:-2}"; }
fetch() {   # fetch URL OUT MAXSIZE MAXTIME
  /usr/bin/curl -q -fsSL -g --max-filesize "$3" --max-time "$4" --proto =https --tlsv1.2 -o "$2" "$1"
}
usage() { die "usage: $SELF --repo-dir DIR [--go-root DIR] [--summary FILE]"; }

repo= goroot= summary=
while [ $# -gt 0 ]; do
  case $1 in
    --repo-dir) [ $# -ge 2 ] || usage; repo=$2; shift 2;;
    --go-root) [ $# -ge 2 ] || usage; goroot=$2; shift 2;;
    --summary) [ $# -ge 2 ] || usage; summary=$2; shift 2;;
    *) die "unknown argument: $1";;
  esac
done
[ -n "$repo" ] || usage
[ -d "$repo" ] || die "--repo-dir must be an existing directory"
[ -x /usr/bin/openssl ] \
  || die "openssl is required to verify the package index signature and was not found (/usr/bin/openssl)"

tmp=$(/usr/bin/mktemp -d)
cleanup() { /bin/rm -rf "$tmp"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
archive=$tmp/archive
archived_key=$archive/keys/wolfi-signing.rsa.pub

# the lists and locks are read whole before the first network call of the run
for f in build/apko.yaml build/apko-fips.yaml build/melange.yaml build/melange-fips.yaml \
         build/locks/apko.base.lock.json build/locks/apko-fips.base.lock.json build/locks/melange.lock \
         build/melange.yaml.tmpl build/locks/fips-module.txt build/host-tools.yaml build/locks/host-tools.lock; do
  [ -f "$repo/$f" ] || die "missing $f in $repo"
done
/bin/mkdir -p "$tmp/host" "$tmp/production" "$tmp/fips" "$tmp/melange" "$tmp/dl/go"
/usr/bin/python3 -I -B "$here/refresh.py" prepare "$repo" "$tmp" || exit $?

# rules 32 and 46: every run, before anything else, the live key must be the pinned one
# (build/locks/archive-keys.sha256)
fetch "$WOLFI/wolfi-signing.rsa.pub" "$tmp/live-key.pub" 65536 60 || die "could not fetch the live Wolfi signing key" 1
/usr/bin/python3 -I -B "$here/refresh.py" pinned-key "$repo" "$tmp/live-key.pub" || exit $?

# the archive: by the committed digest, or, when the repository has no pointer, seeded with the pinned key (no trust
# on first use)
if [ -e "$repo/build/archive.json" ]; then
  "$here/../../bin/archive-pull.sh" --pointer "$repo/build/archive.json" --out "$archive" || exit $?
else
  /usr/bin/python3 -I -B "$here/refresh.py" bootstrap "$repo" "$tmp/live-key.pub" "$archive" || exit $?
fi
[ -s "$archived_key" ] || die "the archive has no Wolfi signing key at keys/wolfi-signing.rsa.pub; a human must look" 3
if ! /usr/bin/cmp -s "$tmp/live-key.pub" "$archived_key"; then
  echo "$SELF: the live Wolfi signing key differs from the archived one; stopping, a human must decide whether to" \
    "trust the new key" >&2
  exit 3
fi

# configs that resolve against live Wolfi: no local repositories or keys, and not our own apk (the base lock holds none)
/usr/bin/python3 -I -B "$here/refresh.py" configs "$repo" "$tmp"
lock() {   # lock ARCHS CONFIG OUTPUT
  /usr/local/bin/apko lock --arch "$1" --repository-append "$WOLFI" --keyring-append "$archived_key" --output "$3" "$2"
}
lock x86_64,aarch64 "$tmp/production/apko.yaml" "$tmp/production.lock.json"
lock x86_64,aarch64 "$tmp/fips/apko-fips.yaml" "$tmp/fips.lock.json"
lock x86_64,aarch64 "$tmp/melange/melange-env.yaml" "$tmp/melange.lock.json"
lock x86_64,aarch64 "$tmp/host/host-tools-env.yaml" "$tmp/host-tools.lock.json"

# Exit 75 means "download what TMP/want-* lists, then run me again": only the shell downloads, so the program
# starts from the same state each pass. Four passes cover packages, Go and the index.
for _pass in 1 2 3 4; do
  _rc=0; /usr/bin/python3 -I -B "$here/refresh.py" refresh "$repo" "$archive" "$tmp" || _rc=$?
  [ "$_rc" = 75 ] || break
  if [ -s "$tmp/want-packages" ]; then
    while read -r p f; do
      echo "refresh.sh: fetching $p"
      fetch "$WOLFI/$p" "$tmp/dl/$f" 536870912 900 || die "could not download a package from live Wolfi" 1
    done <"$tmp/want-packages"
    /bin/rm -f "$tmp/want-packages"
  elif [ -s "$tmp/want-go" ]; then
    while read -r f; do
      echo "refresh.sh: fetching the Go toolchain $f"
      fetch "https://go.dev/dl/$f" "$tmp/dl/go/$f" 268435456 900 \
        || die "could not download a Go toolchain from go.dev" 1
    done <"$tmp/want-go"
    /bin/rm -f "$tmp/want-go"
  elif [ -s "$tmp/want-index" ]; then
    while read -r p f; do
      fetch "$WOLFI/$p" "$tmp/dl/$f" 268435456 600 || die "could not download the live package index" 1
    done <"$tmp/want-index"
    /bin/rm -f "$tmp/want-index"
  else
    die "the refresh program asked for downloads and named none" 1
  fi
done
[ "$_rc" = 0 ] || exit "$_rc"
[ -s "$tmp/changed" ] && changed=1 || changed=

# the FIPS module check reads the pinned toolchain's own certified-module file; it edits the same working tree
fips=
if [ -n "$goroot" ]; then
  modfile=$repo/build/locks/fips-module.txt
  /usr/bin/python3 -I -B "$here/refresh.py" fips-module "$repo" "$goroot" "$modfile" "$tmp" || exit $?
  [ -s "$tmp/new" ] && fips=1
fi

# the archive is stored only when it no longer matches the pointer (or there is none), after every check passed; the
# pointer then names the stored digest. verify exits 1 on a mismatch and 2 on an error: an error stops the run.
store=1
if [ -e "$repo/build/archive.json" ]; then
  store=
  /usr/bin/python3 -I -B "$here/../../bin/archive-verify.py" verify \
    --pointer "$repo/build/archive.json" --dir "$archive" \
    || { rc=$?; [ "$rc" = 1 ] || exit "$rc"; store=1; }
fi
if [ -n "$store" ]; then
  digest=$("$here/../../bin/archive-push.sh" --dir "$archive") || exit $?
  /usr/bin/python3 -I -B "$here/../../bin/archive-verify.py" make-pointer \
    --dir "$archive" --digest "$digest" --out "$repo/build/archive.json" \
    || die "the pointer for $digest could not be made" 1
  echo "the archive changed and was stored at $digest"
  stored=$digest
fi

if [ -n "$summary" ] && { [ -n "$changed" ] || [ -n "$fips" ] || [ -n "${stored:-}" ]; }; then
  [ ! -s "$tmp/body" ] || printf '%s\n\n' "$(<"$tmp/body")" >"$summary"
  [ -z "${stored:-}" ] \
    || printf '%s\n\n' "The archive was stored in our registry at $stored; build/archive.json names it." >>"$summary"
  echo "This pull request goes through all the normal checks and the rebuild-from-archive test before anyone" \
    "merges it." >>"$summary"
  if [ -n "$fips" ]; then
    { IFS= read -r newest; IFS= read -r cur; } <"$tmp/new"
    {
      echo "The daily check found $newest in Go's own certified-module file; the FIPS build used $cur."
      echo "The recipes now build $newest."
      echo "A new certificate number is a human fact that no tool can read from Go, so this change cannot pass the"
      echo "release checks until a person also changes the files that name the module and its certificate:"
      echo "bin/check-artifacts.sh (the GOFIPS140 value it requires), bin/check-fips.sh,"
      echo "internal/buildinfo/buildinfo.go and internal/buildinfo/buildinfo_test.go, the GOFIPS140 value of the"
      echo "fips140-only step in .github/workflows/ci.yml, bin/check-govulncheck.py, docs/install.md,"
      echo "docs/offline-install.md and docs/docker-deploy.md. The requirement text that names the certificate"
      echo "(requirements/requirements.yaml, REQ-FIPS-001) is an owner-ratified rule, so a change to its words goes"
      echo "to the owner. Search the tree for the current module and certificate number and review every hit."
    } >>"$summary"
  fi
fi
