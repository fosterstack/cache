#!/usr/bin/env bash
# The daily input refresh (REQ-REFRESH-001; rules 44-49 and 73 of the v0.3.0 rules), shared by the Wolfi refresh
# workflow and create-hotfix.sh.
#
#   refresh.sh --repo-dir DIR [--go-root DIR] [--summary FILE]
#
# Rewrites the lock files in the working tree of DIR and saves the new packages to our archive; it never branches,
# commits, pushes or opens a pull request: the caller does. This job is the only updater of image recipes, apk
# packages and lock files: Dependabot does not watch them (rule 45).
#
# Every run, in this order: the live Wolfi signing key must be the pinned one (rules 32, 46: a difference stops the
# run for a human, exit 3); the archive is pulled by the digest in build/archive.json (a repository with no pointer
# seeds it with the pinned key instead); the image lock files are re-made and melange's and the host tools' build
# tools re-resolved against live Wolfi; each NEW package is checked against the lock's checksums before it is kept
# (rule 48: no waiting period, signature and checksum checks still apply); the base locks (archive paths), the melange
# lock and recipe pins and the host-tool locks are updated. An old version that disappears from live Wolfi is noted,
# not an error: the archive is the source of truth (rule 47). With --go-root, Go's own lib/fips140/certified.txt is
# read too (rule 73): when it names a newer certified module than build/melange-fips.yaml builds, the recipe moves to
# it. When the archive gained files it is stored with bin/archive-push.sh and build/archive.json names the stored
# digest. --summary FILE gets the pull request text, only when something changed.
#
# The checks and the files are made by refresh.py next to this script; this script runs the tools and the downloads.
# Run it with the repository root as the working directory.
#
# Exit codes: 0 ok (changed or not), 1 verification or the archive push failed, 2 refused (bad input), 3 the Wolfi
# signing key changed.
set -euo pipefail

WOLFI=https://packages.wolfi.dev/os
SELF=refresh.sh
here=$(cd "${0%/*}" && pwd)

# ---- fixed locations (REQ-REFRESH-001-AC23): every call names its tool by the literal fixed path (curl,
# /usr/local/bin/apko, /usr/bin/openssl, /usr/bin/python3, /usr/bin/cmp, /usr/bin/mktemp, /bin/rm, /bin/mkdir), never
# through the caller's search path, and there is no test hook in this file: bin/refresh-test.sh runs a COPY that
# differs from this file only in occurrences of those paths, each replaced one for one by a dispatcher.
die() { echo "$SELF: $1" >&2; exit "${2:-2}"; }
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
cleanup() { local rc=$?; /bin/rm -rf "$tmp" 2>/dev/null || true; exit $rc; }   # cleanup never changes the exit status
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
archive=$tmp/archive
archived_key=$archive/keys/wolfi-signing.rsa.pub

# the lists, locks and the kernel row are read whole before the first network call of the run (REQ-REFRESH-001-AC39 to
# AC42)
for f in build/apko.yaml build/apko-fips.yaml build/melange.yaml build/melange-fips.yaml \
         build/locks/apko.base.lock.json build/locks/apko-fips.base.lock.json build/locks/melange.lock \
         build/melange.yaml.tmpl build/locks/fips-module.txt build/host-tools.yaml build/locks/host-tools.lock \
         build/vm-host.yaml build/vm-guest.yaml build/locks/vm-host.lock build/locks/vm-guest.lock \
         build/locks/vm-kernel.lock build/vm-keys/kernel-key-6165ee59.rsa.pub; do
  [ -f "$repo/$f" ] || die "missing $f in $repo"
done
/bin/mkdir -p "$tmp/host" "$tmp/vm-host" "$tmp/vm-guest" "$tmp/production" "$tmp/fips" "$tmp/melange"
/usr/bin/python3 -I -B "$here/refresh.py" prepare "$repo" "$tmp" || exit $?

# rules 32 and 46: every run, before anything else, the live key must be the pinned one
# (build/locks/archive-keys.sha256)
/usr/bin/curl -q -fsSL -g --max-filesize 65536 --max-time 60 --proto =https --tlsv1.2 -o "$tmp/live-key.pub" \
  https://packages.wolfi.dev/os/wolfi-signing.rsa.pub || die "could not fetch the live Wolfi signing key" 1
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
lock x86_64 "$tmp/vm-host/vm-host-env.yaml" "$tmp/vm-host.lock.json"
lock x86_64 "$tmp/vm-guest/vm-guest-env.yaml" "$tmp/vm-guest.lock.json"

# Exit 75 means "download what TMP/want-* lists, then run me again": only the shell downloads, so the program
# starts from the same state each pass. Five passes cover packages, kernel, Go and the index.
for _pass in 1 2 3 4 5; do
  _rc=0; /usr/bin/python3 -I -B "$here/refresh.py" refresh "$repo" "$archive" "$tmp" || _rc=$?
  [ "$_rc" = 75 ] || break
  if [ -s "$tmp/want-packages" ]; then
    while read -r p f; do
      echo "refresh.sh: fetching $p"
      /usr/bin/curl -q -fsSL -g --max-filesize 536870912 --max-time 900 --proto =https --tlsv1.2 -o "$tmp/dl/$f" \
        "https://packages.wolfi.dev/os/$p" \
        || die "could not download a package from live Wolfi" 1
    done <"$tmp/want-packages"
    /bin/rm -f "$tmp/want-packages"
  elif [ -s "$tmp/want-kernel" ]; then
    while read -r f; do
      echo "refresh.sh: fetching the kernel package $f"
      /usr/bin/curl -q -fsSL -g --max-filesize 268435456 --max-time 900 --proto =https --tlsv1.2 \
        -o "$tmp/dl/x86_64/$f" "https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/$f" \
        || die "could not download the kernel package from the Alpine mirror" 1
    done <"$tmp/want-kernel"
    /bin/rm -f "$tmp/want-kernel"
  elif [ -s "$tmp/want-go" ]; then
    while read -r f; do
      echo "refresh.sh: fetching the Go toolchain $f"
      /usr/bin/curl -q -fsSL -g --max-filesize 268435456 --max-time 900 --proto =https --tlsv1.2 -o "$tmp/dl/go/$f" \
        "https://go.dev/dl/$f" \
        || die "could not download a Go toolchain from go.dev" 1
    done <"$tmp/want-go"
    /bin/rm -f "$tmp/want-go"
  elif [ -s "$tmp/want-index" ]; then
    while read -r p f; do
      /usr/bin/curl -q -fsSL -g --max-filesize 268435456 --max-time 600 --proto =https --tlsv1.2 -o "$tmp/dl/$f" \
        "https://packages.wolfi.dev/os/$p" \
        || die "could not download the live package index" 1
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
