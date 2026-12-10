#!/usr/bin/env bash
# proves: REQ-BUILDAPK-001-AC10
set -uo pipefail
cd "$(dirname "$0")/.."
SCRIPT=./bin/check-file-allowlist.sh

pass=0; fail=0
gp() { echo "ok:   $1"; pass=$((pass+1)); }
gf() { echo "FAIL: $1 — $2"; fail=$((fail+1)); }
# judge <pass|fail> <description>: the path list is on stdin; ALLOWLIST_NUL comes from the caller's environment
judge() {
  local expect="$1" desc="$2" out rc
  out="$("$SCRIPT" 2>&1)"; rc=$?
  if { [ "$expect" = pass ] && [ "$rc" -eq 0 ]; } || { [ "$expect" = fail ] && [ "$rc" -ne 0 ]; }; then
    echo "ok:   $desc"; pass=$((pass+1))
  else
    echo "FAIL: $desc (expected $expect, rc=$rc)"; echo "$out" | sed 's/^/      /'; fail=$((fail+1))
  fi
}
run() {
  local expect="$1" desc="$2"; shift 2
  judge "$expect" "$desc" < <(printf '%s\n' "$@")
}
# runeach <expect> <desc> <paths...>: judge EACH path on its own (a multi-path `run fail` only proves
# that one of them is refused); the description names the path, so a failure says which one was wrongly admitted
runeach() {
  local expect="$1" desc="$2" p; shift 2
  for p in "$@"; do run "$expect" "$desc [$p]" "$p"; done
}
# passfam <desc> <paths...>: each path is admitted ALONE, and each one's mechanical near-misses are
# refused ALONE: a leading segment (x/P), a trailing segment (P/x), a trailing slash (P/), and P with each '.' (and
# each '-') replaced by X in turn, the leading dot of .github included. These kill a dropped ^, a dropped $, an
# unescaped dot, and an unescaped/wildcarded separator in any pattern that admits the path.
passfam() {
  local desc="$1" p i c q; shift 1
  runeach pass "$desc" "$@"
  for p in "$@"; do
    runeach fail "$desc: leading segment" "x/$p"
    runeach fail "$desc: trailing segment" "$p/x"
    runeach fail "$desc: trailing slash" "$p/"
    for ((i=0; i<${#p}; i++)); do
      c="${p:i:1}"
      if [ "$c" = . ] || [ "$c" = - ]; then
        q="${p:0:i}X${p:i+1}"
        runeach fail "$desc: '$c' at $i replaced" "$q"
      fi
    done
  done
}
# every ALLOW_PATTERNS entry is anchored at both ends (parsed from the script itself)
# the awk tests each entry: it accepts '^a\.sh$' and prints UNANCHORED for 'a\.sh$' (no ^)
anch="$(awk '/^ALLOW_PATTERNS=\(/{f=1;next} f&&/^\)/{f=0} f&&/^ *\x27/{n++; if ($0 !~ /^ *\x27\^/ || $0 !~ /\$\x27( '\
'+#.*)?$/) print "UNANCHORED: " $0} END{print "count=" n}' bin/check-file-allowlist.sh)"
case "$anch" in *UNANCHORED*) gf "every pattern is anchored with ^ and \$" "$anch";; *) gp \
    "every allowlist pattern starts with ^ and ends with \$ ($anch)";; esac
# Scanner ignore files are blocked on every branch (the published OpenVEX is the only exception).
run fail ".snyk is blocked"            ".snyk"
run fail "osv-scanner.toml is blocked" "osv-scanner.toml"
# The private-content guard.
run fail "ops/brief content is blocked" "ops/runbook.md"
run fail "arbitrary root files are blocked" "secrets.txt"
# Ordinary product files pass.
run pass "product Go source is allowed" "internal/cache/store.go"
runeach fail "root file names are not widened" "LICENSEX" "LICENSE.md" "go.modx" "README.mdx" ".gitignorex"

# ALLOWLIST_NUL=1 (git ls-tree -z): a path with a newline is one path, not two
ALLOWLIST_NUL=1 judge pass "nul: ordinary NUL-delimited list passes" < <(printf 'internal/a.go\0README.md\0')
ALLOWLIST_NUL=1 judge pass "nul: last record without a terminator passes" < <(printf 'internal/a.go\0README.md')
ALLOWLIST_NUL=1 judge fail "nul: one path with an embedded newline is one (blocked) path" \
    < <(printf 'internal/a.go\nREADME.md\0')
ALLOWLIST_NUL= judge pass "no ALLOWLIST_NUL: the same bytes split on newlines as before" \
    < <(printf 'internal/a.go\nREADME.md\n')
ALLOWLIST_NUL=1 judge fail "nul: a disallowed path in the list is blocked" < <(printf 'internal/a.go\0ops/runbook.md\0')

TMPROOT="$(mktemp -d)"; trap 'rm -rf "$TMPROOT"' EXIT

# --- The local pre-commit hook judges only what THIS commit introduces ------------------------------
# Normal commit: the staged diff against HEAD. Merge commit (MERGE_HEAD present): only files that differ
# from HEAD AND from every MERGE_HEAD parent, so content that merely came from the other parent (already
# on main, already judged) is not re-judged, while anything the merge itself adds or changes still is.
# These cases run the REAL .githooks/pre-commit and bin/check-file-allowlist.sh from a temp repo.
HOOKSRC="$(pwd)/.githooks"; ALLOWSRC="$(pwd)/bin/check-file-allowlist.sh"
HK="$TMPROOT/hk"
hk() { git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c core.hooksPath="$HK/.githooks" "$@"
}
nohk() { git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null "$@"; }
hook_repo() {
  rm -rf "$HK"; mkdir -p "$HK/bin" "$HK/.githooks"; cp "$HOOKSRC/pre-commit" "$HK/.githooks/"; cp "$ALLOWSRC" "$HK/bin/"
  ( cd "$HK" && nohk init -q -b main . && echo 'package x' > internal.go && nohk add -A && nohk commit -q -m base \
    && nohk update-ref refs/remotes/origin/main HEAD && nohk checkout -q -b feature/x )
}
hkexpect() {  # hkexpect <expect> <desc> <command string run in $HK>
  local expect="$1" desc="$2" out rc
  out="$(cd "$HK" && eval "$3" 2>&1)"; rc=$?
  if { [ "$expect" = pass ] && [ "$rc" -eq 0 ]
  } || { [ "$expect" = fail ] && [ "$rc" -ne 0 ] && [[ $out == *blocked* ]]; }; then
    echo "ok:   $desc"; pass=$((pass+1))
  else
    echo "FAIL: $desc (expected $expect with the allowlist's 'blocked' message, rc=$rc)"
    echo "$out" | sed 's/^/      /'; fail=$((fail+1))
  fi
}
# on branch <name> from the base, commit a file with the hook disabled
hkbranch() { ( cd "$HK" && nohk checkout -q -b "$1" main && mkdir -p "$(dirname "$2")" && echo "$3" > "$2" && nohk add \
    -A && nohk commit -q -m "$1" && nohk checkout -q feature/x )
}

hook_repo
hkexpect pass "hook: normal commit adding an allowed file passes" \
    'mkdir -p internal && echo "package y" > internal/y.go && hk add -A && hk commit -q -m ok'
hook_repo
hkexpect fail "hook: normal commit adding .env is rejected" 'echo S=1 > .env && hk add -f .env && hk commit -q -m bad'

# (c) other parent carries a tracked, unlisted file that is already on main
hook_repo; hkbranch other ops/notes.md main-side
( cd "$HK" && nohk checkout -q main && nohk merge -q other && nohk update-ref refs/remotes/origin/main HEAD && nohk \
    checkout -q feature/x && echo 'package f' > f.go && nohk add -A && nohk commit -q -m feat )
hkexpect pass "hook: merge bringing in a file already tracked on the other parent (not allowlisted) passes" \
    'hk merge -q --no-ff --no-commit main && hk commit -q -m merge'
# (d) the resolution itself adds a new disallowed file
hook_repo; hkbranch other ops/notes.md main-side
( cd "$HK" && nohk checkout -q main && nohk merge -q other && nohk checkout -q feature/x && echo 'package f' > f.go && \
    nohk add -A && nohk commit -q -m feat )
hkexpect fail "hook: merge whose resolution ADDS a disallowed file is rejected" \
    'hk merge -q --no-ff --no-commit main && echo S=1 > .env && hk add -f .env && hk commit -q -m merge'
# (e) the feature branch LACKS the unlisted file; it exists only on the other parent, so the merge adds it
# to HEAD's side but it is identical to MERGE_HEAD: it came from that parent, passes (old hook rejects)
hook_repo; hkbranch other ops/shared.md same
( cd "$HK" && echo 'package f' > f.go && nohk add -A && nohk commit -q -m feat )
hkexpect pass "hook: merge adding a file present identically in the other parent only passes" \
    'hk merge -q --no-ff --no-commit other && hk commit -q -m merge'
# (e2) the resolution modifies a file differently from both parents: introduced by the merge, judged
hook_repo; hkbranch other ops/shared.md theirs
( cd "$HK" && nohk checkout -q main && nohk merge -q other && nohk checkout -q feature/x && mkdir -p ops && echo mine \
    > ops/shared.md && nohk add -A && nohk commit -q -m feat )
hkexpect fail "hook: merge resolution that writes a third version of an unlisted file is rejected" \
    'hk merge -q --no-ff --no-commit main; echo resolved > ops/shared.md && hk add ops/shared.md && hk commit -q -m '\
'merge'
# stale/leftover MERGE_HEAD: a normal commit with MERGE_HEAD present is a merge commit by git's own logic;
# the hook must not crash and must still reject a disallowed file staged in it
hook_repo; hkbranch other ops/notes.md x
( cd "$HK" && git rev-parse other > .git/MERGE_HEAD )
hkexpect fail "hook: leftover MERGE_HEAD, disallowed file staged: rejected by the allowlist (not a crash)" \
    'echo S=1 > .env && hk add -f .env && out=$(hk commit -q -m stale 2>&1); rc=$?; echo "$out"; '\
'[[ $out == *blocked* ]] && exit $rc'
# type / mode changes: the other parent's diff reports T (or M), which must still count as "differs from
# that parent". The feature branch lacks ops/x, so against HEAD the path is an addition.
hkbranch_link() { ( cd "$HK" && nohk checkout -q -b "$1" main && mkdir -p ops && ln -s target ops/x && nohk add -A && \
    nohk commit -q -m "$1" && nohk checkout -q feature/x )
}
hook_repo; hkbranch_link other; ( cd "$HK" && echo 'package f' > f.go && nohk add -A && nohk commit -q -m feat )
hkexpect fail "hook: merge replacing the other parent's symlink with a regular file is rejected (type change)" \
    'hk merge -q --no-ff --no-commit other && rm ops/x && echo data > ops/x && hk add ops/x && hk commit -q -m merge'
hook_repo; hkbranch other ops/x data; ( cd "$HK" && echo 'package f' > f.go && nohk add -A && nohk commit -q -m feat )
hkexpect fail "hook: merge replacing the other parent's regular file with a symlink is rejected (type change)" \
    'hk merge -q --no-ff --no-commit other && rm ops/x && ln -s target ops/x && hk add ops/x && hk commit -q -m merge'
hook_repo; hkbranch other ops/x data; ( cd "$HK" && echo 'package f' > f.go && nohk add -A && nohk commit -q -m feat )
hkexpect fail "hook: merge replacing the other parent's file with a submodule gitlink is rejected" \
    'hk merge -q --no-ff --no-commit other && hk rm -q --cached ops/x && hk update-index --add --cacheinfo 160000,'\
'"$(git rev-parse HEAD)",ops/x && hk commit -q -m merge'
hook_repo; hkbranch other ops/x data; ( cd "$HK" && echo 'package f' > f.go && nohk add -A && nohk commit -q -m feat )
hkexpect fail "hook: merge changing only the mode (100644 to 100755) of the other parent's file is rejected" \
    'hk merge -q --no-ff --no-commit other && chmod +x ops/x && hk add ops/x && hk commit -q -m merge'
# HEAD side: a type change staged in a PLAIN commit is judged too (T in the HEAD-side filter)
hook_repo; ( cd "$HK" && mkdir -p ops && ln -s target ops/x && nohk add -A && nohk commit -q -m link )
hkexpect fail "hook: plain commit turning a tracked symlink into a regular file (type change) is rejected" \
    'rm ops/x && echo data > ops/x && hk add ops/x && hk commit -q -m tc'
hook_repo; ( cd "$HK" && mkdir -p ops && echo data > ops/x && nohk add -A && nohk commit -q -m file )
hkexpect fail "hook: plain commit turning a tracked regular file into a symlink (type change) is rejected" \
    'rm ops/x && ln -s target ops/x && hk add ops/x && hk commit -q -m tc'
# diff.ignoreSubmodules=all must not hide gitlink differences
hook_repo; ( cd "$HK" && git config diff.ignoreSubmodules all )
hkexpect fail \
    "hook: plain commit adding a gitlink at an unlisted path is rejected even with diff.ignoreSubmodules=all" \
    'hk update-index --add --cacheinfo 160000,"$(git rev-parse HEAD)",ops/g && hk commit -q -m gl'
hook_repo; hkbranch other ops/x data
( cd "$HK" && echo 'package f' > f.go && nohk add -A && nohk commit -q -m feat && git config diff.ignoreSubmodules all )
hkexpect fail \
    "hook: merge replacing the other parent's file with a gitlink is rejected even with diff.ignoreSubmodules=all" \
    'hk merge -q --no-ff --no-commit other && hk rm -q --cached ops/x && hk update-index --add --cacheinfo 160000,'\
'"$(git rev-parse HEAD)",ops/x && hk commit -q -m merge'
# non-ASCII paths, UTF-8 locale, unquoted names: the merge still judges the right paths
NA=$(printf 'ops/caf\303\251.md')
NI=$(printf 'ops/na\303\257ve.md')
hook_repo; hkbranch other "$NA" x
( cd "$HK" && echo 'package f' > f.go && nohk add -A && nohk commit -q -m feat && git config core.quotePath false )
hkexpect pass \
    "hook: merge bringing a non-ASCII unlisted path from the other parent passes (UTF-8 locale, quotePath=false)" \
    'export LC_ALL=en_US.UTF-8; hk merge -q --no-ff --no-commit other && hk commit -q -m merge'
hook_repo; hkbranch other "$NA" x
( cd "$HK" && echo 'package f' > f.go && nohk add -A && nohk commit -q -m feat && git config core.quotePath false )
hkexpect fail "hook: merge resolution adding a non-ASCII unlisted path is rejected (UTF-8 locale, quotePath=false)" \
    'export LC_ALL=en_US.UTF-8; hk merge -q --no-ff --no-commit other && printf z > "$NI" && hk add -A && hk commit '\
'-q -m merge'

# fail closed when the list cannot be produced: a PATH-shadowed tool that fails must make the merge commit
# fail (non-zero, no merge commit created), never an empty list that accepts everything
hkfault() {  # hkfault <desc> <tool to shadow with a failing stub>
  local desc="$1" tool="$2" out rc
  hook_repo; hkbranch other ops/notes.md x
  ( cd "$HK" && echo 'package f' > f.go && nohk add -A && nohk commit -q -m feat )
  mkdir -p "$TMPROOT/stub"; printf '#!/bin/sh\nexit 1\n' > "$TMPROOT/stub/$tool"; chmod +x "$TMPROOT/stub/$tool"
  out="$(cd "$HK" && hk merge -q --no-ff --no-commit other >/dev/null 2>&1; PATH="$TMPROOT/stub:$PATH" hk commit -q -m \
      merge 2>&1)"
  rc=$?
  if [ "$rc" -ne 0 ] && ! ( cd "$HK" && git rev-parse -q --verify HEAD^2 >/dev/null ); then
    echo "ok:   $desc"; pass=$((pass+1))
  else
    echo "FAIL: $desc (rc=$rc, merge commit created or hook accepted)"; echo "$out" | sed 's/^/      /'
    fail=$((fail+1))
  fi
  rm -rf "$TMPROOT/stub"
}
hkfault "hook: merge fails closed when sort fails (list cannot be produced)" sort
hkfault "hook: merge fails closed when mktemp fails" mktemp
hkfault "hook: merge fails closed when comm fails" comm

# (f) octopus: two other parents, each carrying an unlisted file
hook_repo; hkbranch m1 ops/one.md 1; hkbranch m2 ops/two.md 2
( cd "$HK" && echo 'package f' > f.go && nohk add -A && nohk commit -q -m feat )
hkexpect pass "hook: octopus merge of two parents carrying unlisted files passes" \
    'hk merge -q --no-ff --no-commit m1 m2 && hk commit -q -m octo'
hook_repo; hkbranch m1 ops/one.md 1; hkbranch m2 ops/two.md 2
( cd "$HK" && echo 'package f' > f.go && nohk add -A && nohk commit -q -m feat )
hkexpect fail "hook: octopus merge whose resolution adds a disallowed file is rejected" \
    'hk merge -q --no-ff --no-commit m1 m2 && echo S=1 > .env && hk add -f .env && hk commit -q -m octo'
# no MERGE_HEAD: cherry-pick and squash judge the staged diff against HEAD as before
hook_repo; hkbranch other ops/notes.md x
hkexpect fail "hook: cherry-pick of a commit adding an unlisted file is rejected (no MERGE_HEAD)" \
    'hk cherry-pick -n other && hk commit -q -m cp'
hook_repo; hkbranch other ops/notes.md x
hkexpect fail "hook: squash merge adding an unlisted file is rejected (no MERGE_HEAD)" \
    'hk merge -q --squash other && hk commit -q -m sq'

# --- v0.3.0 build-chain paths: one exact pattern per path family (PR 1 of the v0.3.0 plan) ----------------
# Each family: the intended path(s) pass; near-misses (extra segment, other extension, uppercase, traversal,
# one directory up, a sibling name) are refused. vendor/ has its own subtree pattern, tested below (REQ-VEND-001).
passfam "v030: dependency-provenance.json at the repo root" "dependency-provenance.json"
runeach fail "v030: dependency-provenance.json nested is refused"        "tools/dependency-provenance.json"
runeach fail "v030: dependency-provenance.json uppercase is refused"     "Dependency-Provenance.json"
runeach fail "v030: dependency-provenance.yaml (other extension) refused" "dependency-provenance.yaml"
runeach fail "v030: dependency-provenance.json.bak refused"              "dependency-provenance.json.bak"
runeach fail "v030: other root json refused"                             "provenance.json" \
    "dependency-provenanceXjson" "dependency-provenance-json" "dependency-provenance.json "

# The vendor/ subtree pattern (REQ-VEND-001): names only; each admitted path alone, and each near-miss refused alone
runeach pass "vendor: a vendored path is admitted" "vendor/modules.txt" \
    "vendor/github.com/prometheus/client_golang/prometheus/counter.go" \
    "vendor/golang.org/x/sys/unix/zerrors_linux_amd64.go" "vendor/github.com/Azure/x/y_test.go" \
    "vendor/gopkg.in/yaml.v3/LICENSE" "vendor/go.etcd.io/bbolt/internal/common/a.s" "vendor/a/b+c~d@e/f"
runeach fail "vendor: the directory alone, a trailing slash, an empty component" "vendor" "vendor/" \
    "vendor//a" "vendor/a//b" "vendor/a/"
runeach pass "vendor: a dot-leading FILE name (the final component only) is admitted" \
    "vendor/a/.gitignore" "vendor/.hidden" "vendor/go.etcd.io/bbolt/.gitattributes" "vendor/a/.golangci.yml" \
    "vendor/a/.go-version"
runeach fail "vendor: a dot DIRECTORY or any other dot component is refused" "vendor/.git/x" \
    "vendor/.github/workflows/w.yml" "vendor/a/.git/config" "vendor/a/.hidden/x" "vendor/.a/b" "vendor/." "vendor/.." \
    "vendor/a/.." "vendor/../x" "vendor/a/../b" "vendor/./a" "vendor/a/./b" "vendor/..a/b" "vendor/a/..b" "vendor/a/." \
    "vendor/a/.." "vendor/a/..." "vendor/a/.b/.c"
runeach fail "vendor: not at the top, or another case, is refused" "x/vendor/a" "Vendor/a" "VENDOR/a" \
    "vendors/a" "vendor-x/a" "pkg/vendor/a/b.go" "../vendor/a"
runeach fail "vendor: a space, a backslash, a colon or a glob character is refused" "vendor/a b" \
    "vendor/a\\b" "vendor/a:b" "vendor/a*b" "vendor/a?b" "vendor/a[b]" "vendor/a;b" "vendor/a\$b"
passfam "v030: the vendoring scripts and their test" "bin/vendor-check.sh" "bin/vendor-provenance.py" \
    "bin/vendoring-test.sh" "bin/vendor-provenance-test.sh"
runeach fail "v030: bin/vendor-check.sh nested refused"        "bin/x/vendor-check.sh"
runeach fail "v030: bin/vendor-check.py (other extension) refused" "bin/vendor-check.py"
runeach fail "v030: bin/vendor-provenance.sh (swapped extension) refused" "bin/vendor-provenance.sh"
runeach fail "v030: bin/Vendor-check.sh uppercase refused"     "bin/Vendor-check.sh"
runeach fail "v030: bin/vendor-other.sh (sibling name) refused" "bin/vendor-other.sh"
runeach fail "v030: bin/../vendor-check.sh traversal refused"  "bin/../vendor-check.sh"
runeach fail "v030: vendor-check.sh one directory up refused"  "vendor-check.sh"
runeach fail "v030: bin/vendoring-test.py refused"             "bin/vendoring-test.py"

passfam "v030: the four melange and apko configs" "build/melange.yaml" "build/melange-fips.yaml" \
    "build/apko.yaml" "build/apko-fips.yaml"
runeach fail "v030: build/melange.yml (other extension) refused"   "build/melange.yml"
runeach fail "v030: build/melange-FIPS.yaml uppercase refused"     "build/melange-FIPS.yaml"
runeach fail "v030: build/apko-other.yaml (unnamed suffix) refused" "build/apko-other.yaml"
runeach fail "v030: build/apko-debug.yaml (dropped image) refused" "build/apko-debug.yaml"
runeach fail "v030: build/apko-fips-fips.yaml (two suffixes) refused" "build/apko-fips-fips.yaml"
runeach fail "v030: build/sub/apko.yaml (extra segment) refused"   "build/sub/apko.yaml"
runeach fail "v030: build/docker/apko.yaml refused"                "build/docker/apko.yaml"
runeach fail "v030: apko.yaml one directory up refused"            "apko.yaml"
runeach fail "v030: build/../apko.yaml traversal refused"          "build/../apko.yaml"
runeach fail "v030: build/other.yaml refused"                      "build/other.yaml" \
    "build/melange-debug.yaml" "build/melange-fips-fips.yaml" "build/melange-x.yaml" "build/melangeXyaml" \
    "build/apkoXyaml"

passfam "v030: the three lock files" "build/locks/apko.base.lock.json" \
    "build/locks/apko-fips.base.lock.json" "build/locks/melange.lock"
runeach fail "v030: other lock names refused" "build/locks/other.lock" \
    "build/locks/apko-debug.base.lock.json" "build/locks/apko.lock.json" "build/locks/apko.base.lock.yaml" \
    "build/locks/apko-fips.base.lockXjson" "build/locks/melangeXlock" "build/locks/melange.lock.json" \
    "build/locks/apko.lock"
runeach fail "v030: nested lock refused"      "build/locks/x/melange.lock" \
    "build/locks/sub/apko.base.lock.json"
runeach fail "v030: uppercase lock refused"   "build/locks/Melange.lock" "build/locks/apko.base.LOCK.json"
runeach fail "v030: lock one directory up refused" "build/melange.lock" "melange.lock" \
    "build/apko.base.lock.json"
runeach fail "v030: lock traversal refused"   "build/locks/../melange.lock"
runeach fail "v030: lock with a suffix refused" "build/locks/melange.lock.bak" \
    "build/locks/apko.base.lock.json.orig"

passfam "v030: the owner's public release-key root and its signed manifest" \
    ".github/policy/release-key-root.pub" ".github/policy/release-key-manifest.sig"
runeach fail "v030: a near-miss release-key name is refused" ".github/policy/release-key-root.pubx" \
    ".github/policy/release-key-manifest.sigx"
passfam "v030: the assembly key pair and the release public key" "build/keys/assembly.rsa" \
    "build/keys/assembly.rsa.pub" "build/keys/release.rsa.pub"
runeach fail "v030: other key names refused" "build/keys/other.rsa" "build/keys/other.rsa.pub" \
    "build/keys/release.rsa" "build/keys/Assembly.rsa" "build/keys/assemblyXrsa" "build/keys/release.rsa.pub.pem" \
    "build/keys/assembly.rsa.pubx" "build/keys/assembly.pem"
runeach fail "v030: nested key refused"      "build/keys/x/assembly.rsa" "build/keys/sub/release.rsa.pub"
runeach fail "v030: uppercase key refused"   "build/keys/Assembly.rsa" "build/keys/assembly.RSA.pub"
runeach fail "v030: key one directory up refused" "build/assembly.rsa" "assembly.rsa" \
    "keys/assembly.rsa.pub"
runeach fail "v030: key traversal refused"   "build/keys/../assembly.rsa"
runeach fail "v030: key with a suffix refused" "build/keys/assembly.rsa.bak" \
    "build/keys/assembly.rsa.pub.old"
passfam "v030: a retired release key public half under the day it was retired (SECURITY.md)" \
    "build/keys/retired/2027-11-01/release.rsa.pub"
runeach fail "v030: a retired key outside a dated directory refused" "build/keys/retired/release.rsa.pub" \
    "build/keys/retired/x/release.rsa.pub" "build/keys/retired/27-11-01/release.rsa.pub" \
    "build/keys/retired/2027-11-01-extra/release.rsa.pub"
runeach fail "v030: only release.rsa.pub is admitted in a retired directory" \
    "build/keys/retired/2027-11-01/other.rsa.pub" "build/keys/retired/2027-11-01/release.rsa" \
    "build/keys/retired/2027-11-01/assembly.rsa.pub" "build/keys/retired/2027-11-01/release.rsa.pub.bak"
runeach fail "v030: nothing nested below a dated retired directory" \
    "build/keys/retired/2027-11-01/sub/release.rsa.pub" "build/keys/retired/2027-11-01/release.rsa.pub/x"
runeach fail "v030: retired traversal refused" "build/keys/retired/../release.rsa" \
    "build/keys/retired/2027-11-01/../x.rsa"

passfam "v030: the recipe template" "build/melange.yaml.tmpl"
runeach fail "v030: other template names refused" "build/melange-fips.yaml.tmpl" "build/apko.yaml.tmpl" \
    "build/melange.yaml.tmpl.bak" "build/x/melange.yaml.tmpl" "melange.yaml.tmpl" "build/Melange.yaml.tmpl" \
    "build/../melange.yaml.tmpl"
passfam "v030: the archive keyring digest and index record" "build/locks/archive-keys.sha256" \
    "build/locks/archive-index.sha256"
passfam "v030: the archive pointer the refresh pull request moves (build/archive.json)" "build/archive.json"
runeach fail "v030: near-miss archive pointer names refused" "build/archive.json.bak" "build/Archive.json" \
    "build/x/archive.json" "archive.json" "build/archive.jsonl" "build/locks/archive.json" "build/archive.yaml" \
    "build/../archive.json" "build/archive-json"
passfam "v030: the FIPS module data file" "build/locks/fips-module.txt"
runeach fail "v030: near-miss FIPS module file names refused" "build/locks/fips-module.txt.bak" \
    "build/locks/fips-module.json" "build/locks/x/fips-module.txt" "build/fips-module.txt" \
    "build/locks/Fips-module.txt" "build/locks/../fips-module.txt" "build/locks/fips-modules.txt"
runeach fail "v030: the two archive record names are literal, not a group (no mixed or merged name)" \
    "build/locks/archive-keysindex.sha256" "build/locks/archive-(keys|index).sha256" "build/locks/archive-.sha256" \
    "build/locks/archive-keys.sha256x" "build/locks/archive-index.sha2561"
runeach fail "v030: other archive record names refused" "build/locks/archive-other.sha256" \
    "build/locks/archive-keys.sha256.bak" "build/locks/x/archive-keys.sha256" "build/locks/archive-keys.sha512" \
    "build/locks/../archive-keys.sha256"
runeach fail "queue gate: the merge queue judge script is no longer admitted, nor are near-miss names" \
  ".github/agent/bin/queue-gate-judge.sh" ".github/agent/bin/queue-gate-judge.sh.bak" \
  ".github/agent/bin/queue-gate-judgeX.sh" \
  ".github/agent/bin/queue-gate-judge.shx" ".github/agent/bin/Queue-gate-judge.sh" \
  ".github/agent/bin/x/queue-gate-judge.sh" "bin/queue-gate-judge.sh" ".github/agent/queue-gate-judge.sh" \
  ".github/agent/bin/queue-gate-judge-test.sh"
runeach fail "v030: the removed recipe comparer is no longer admitted" "bin/compare-recipes.py"
passfam "v030: the token wrapper of the release steps" "bin/with-aws-token.sh"
passfam "v030: the build-chain scripts" "bin/build-apk.sh" "bin/assemble-image.sh" "bin/apko-lock.sh" \
    "bin/install-build-tools.sh" "bin/release-sign-apks.sh" "bin/sealed-proof.sh" "bin/lock-proof.sh" \
    ".github/scripts/refresh.sh" ".github/scripts/create-hotfix.sh"
passfam "v030: the build-chain Python tools" "bin/apk-tool.py" "bin/gen-recipes.py" \
  "bin/go-module-sbom.py" \
  "bin/install-host-bwrap.py" ".github/scripts/refresh.py"
runeach fail "v030: bin/build-apk.py (other extension) refused"   "bin/build-apk.py"
runeach fail "v030: bin/apk-tool.sh (swapped extension) refused"  "bin/apk-tool.sh"
runeach fail "v030: bin/Build-apk.sh uppercase refused"           "bin/Build-apk.sh"
runeach fail "v030: bin/x/assemble-image.sh (extra segment) refused" "bin/x/assemble-image.sh" \
    "bin/x/go-module-sbom.py"
runeach fail "v030: assemble-image.sh one directory up refused"   "assemble-image.sh" "gen-recipes.py"
runeach fail "v030: suffixed script names refused"                "bin/assemble-image.sh.orig" \
    "bin/apk-tool.py.bak"
runeach fail "v030: sibling names refused" "bin/sealed-proof-test.sh" "bin/build-apk-lib.sh" \
  "bin/melange-apko-test.sh" ".github/scripts/refresh.pl" "bin/lock-proof.py"
runeach fail "v030: bin/../build-apk.sh traversal refused"        "bin/../build-apk.sh"

passfam "v030: the split build-chain test files and library" \
  "bin/melange-apko-lib.sh" "bin/build-helpers-test.sh" \
  "bin/refresh-test.sh" "bin/create-hotfix-test.sh" "bin/build-apk-test.sh" "bin/assemble-image-test.sh"
passfam "REQ-CHAIN-001-AC5: the sandbox wall probe, its offline test and its six recipe templates" \
    "bin/chain-sandbox-probe.sh" "bin/build-sandbox-hostile-test.sh" "build/probe/control.yaml.tmpl" \
    "build/probe/read-record.yaml.tmpl" "build/probe/write-record.yaml.tmpl" "build/probe/read-keydir.yaml.tmpl" \
    "build/probe/read-token.yaml.tmpl" "build/probe/network.yaml.tmpl"
runeach fail "REQ-CHAIN-001-AC5: sandbox probe near-miss siblings refused" "bin/chain-sandbox-probe.py" \
    "bin/chain-sandbox-probes.sh" "bin/build-sandbox-hostile-test.py" "bin/build-sandbox-hostile-tests.sh" \
    "build/probe/other.yaml.tmpl" "build/probe/control.yaml" "build/probe/control.yaml.tmpl.bak" \
    "build/probe/sub/control.yaml.tmpl"
runeach fail "acceptance-gradle: the removed lib path is refused" "bin/acceptance-gradle-lib.sh"
passfam "v030: the OCI digest, lock check and network probe tools" "bin/oci-digest.py" \
    "bin/apko-lock-check.py" "bin/net-probe.py"
runeach fail "apko-lock-check near-miss siblings refused" "bin/apko-lock-check.sh" \
    "bin/apko-lock-checks.py" "bin/Apko-Lock-Check.py"
runeach fail "the deleted build-version check and its test are refused" \
    "bin/build-version-check.py" "bin/build-version-check-test.sh"
passfam "REQ-BUILDAPK-001: the build-apk helper, the sealed environment list and the network-error list" \
    "bin/build-apk-helper.py" "build/sealed-env.json" "build/network-errors.txt"
runeach fail "REQ-BUILDAPK-001: near-miss siblings refused" "bin/build-apk-helper.sh" \
    "bin/build-apk-helpers.py" "bin/Build-Apk-Helper.py" "build/sealed-env.yaml" "build/sealed-env.json.bak" \
    "build/locks/sealed-env.json" "build/sealed_env.json" "bin/sealed-env.json" "build/network-errors.md" \
    "build/other/network-errors.txt"
passfam "REQ-TEST-001: the suite guard and its test" "bin/suite-guard.sh" "bin/suite-guard-test.sh"
passfam "version-script test: bin/version-script-test.sh is admitted" "bin/version-script-test.sh"
runeach fail "REQ-TEST-001: near-miss siblings refused" "bin/suite-guard.py" "bin/suite-guard-run.sh" \
    "bin/suite-guard-run.pyc" "bin/suite-guard-run-other.py" "bin/suite-guard-other.sh" "bin/suite-guard-run-test.sh" \
    "bin/Suite-Guard.sh" "bin/suite-guards.sh"
runeach fail "the deleted one-suite runner and its near-miss siblings are refused" \
  "bin/run-ci-suite.py" "bin/run-ci-suite.sh" "bin/run-ci-suite-test.py" \
  "bin/run-ci-suite.pyc" "bin/run-ci-suite-other.py" \
  "bin/Run-Ci-Suite.py" "bin/run-ci-suite-test.sh"
passfam "v030: the archive scripts and their test" "bin/archive-push.sh" "bin/archive-pull.sh" \
    "bin/archive.py" "bin/archive-test.sh"
passfam "v030: the secret-scanning config" ".github/secret_scanning.yml"
runeach fail "v030: near-miss siblings refused" "bin/melange-apko-test.sh" "bin/archive-push.py" \
    "bin/archive.sh" "bin/archive-pull.py" "bin/archive-test.py" "bin/oci-digest.sh" "bin/net-probe.sh" \
    "bin/build-helpers.sh" "bin/archive-list.sh" ".github/secret_scanning.yaml" ".github/secret-scanning.yml" \
    ".github/Secret_Scanning.yml" "secret_scanning.yml"
passfam "REQ-REL-009: .github/release-identity.json" ".github/release-identity.json"
runeach fail "REQ-REL-009: release-identity near-miss refused" ".github/release-identity.json.bak" \
    ".github/Release-Identity.json" ".github/release-identity.yaml" ".github/other.json" \
    ".github/nested/release-identity.json" ".github/x/release-identity.json" "release-identity.json" \
    ".github/release-identity.json " ".github/release-identityXjson" ".github/policy/../release-identity.json"
passfam \
    "REQ-UAT-001: the persona UAT driver, agent, provider, decrypt script, tests, recipient key, tool list and \
requirements" "bin/persona-uat.py" "bin/persona-uat-agent.py" "bin/persona-uat-provider.py" "bin/persona-uat-test.sh" \
"bin/persona-uat-agent-test.sh" "bin/persona-uat-decrypt-test.sh" "bin/persona-uat-decrypt.sh" \
    "bin/persona-uat-recipient.pem" "bin/persona-uat-tools.json" "bin/persona-uat-requirements.txt"
runeach fail "REQ-UAT-001: near-miss siblings refused" "bin/persona-uat.sh" "bin/persona-uat-other.py" \
    "bin/persona-uat-provider-test.sh" "bin/persona-uat-agent.sh" "bin/persona-uat-decrypt.py" \
    "bin/persona-uat-recipient.key" "bin/persona-uat-recipient.pem.bak" "bin/persona-uat-tools.yaml" \
    "bin/persona-uat-requirements.in" "bin/Persona-UAT.py" "bin/persona-uat-agent-wiring-test.sh"
# REQ-UAT-001 must be defined where the six bin/persona-uat* patterns are admitted
for ac in "" -AC1 -AC3 -AC4 -AC5; do
  if grep -q "^ *- id: REQ-UAT-001$ac\$" requirements/requirements.yaml; then gp \
      "REQ-UAT-001$ac is defined in requirements/requirements.yaml"
  else gf "REQ-UAT-001$ac is defined in requirements/requirements.yaml" "missing"; fi
done

passfam "REQ-SUP-001: the Gradle wrapper pins test" ".github/agent/bin/tests/test_pin_plain_forms.py"
runeach fail "REQ-SUP-001: pin-plain-forms test near-miss refused" \
    ".github/agent/bin/tests/test_pin_plain_forms.pyx" ".github/agent/bin/tests/other/test_pin_plain_forms.py"
passfam "v030: the supply-chain harness manifest" ".github/agent/supply-chain/harness-manifest.json"
runeach fail "v030: sibling name in supply-chain/ refused" \
    ".github/agent/supply-chain/harness-manifest2.json" ".github/agent/supply-chain/other.json"
runeach fail "v030: nested harness-manifest.json refused" \
    ".github/agent/supply-chain/x/harness-manifest.json"
runeach fail "v030: harness-manifest other extension refused" \
    ".github/agent/supply-chain/harness-manifest.yaml" ".github/agent/supply-chain/harness-manifest.json.bak"
runeach fail "v030: Harness-Manifest.json uppercase refused" \
    ".github/agent/supply-chain/Harness-Manifest.json"
runeach fail "v030: harness-manifest.json one directory up refused" ".github/agent/harness-manifest.json"
runeach fail "v030: supply-chain/../ traversal refused" \
    ".github/agent/supply-chain/../harness-manifest.json"

# REQ-GUIDE-001: the v0.3.0 customer verification guide, its cannot-run list and its page checker. The page and the
# list are ALSO admitted by the older generic '^docs/[A-Za-z0-9._-]+\.(md|json)$' patterns, so their near-misses that
# stay inside docs/*.md or docs/*.json (a case variant, a '-' or '.' replaced) are admitted by those patterns and are
# not listed here; the exact lines pin the names in the region.
run pass "REQ-GUIDE-001: the customer guide page" "docs/verify-release.md"
runeach fail "REQ-GUIDE-001: verify-release.md near-miss refused" "docs/verify-release.md.bak" \
    "docs/verify-release.mdx" "docs/x/verify-release.md" "./docs/verify-release.md" "verify-release.md" \
    "docs/verify-releaseXmd" "docs/verify-release.md/" "x/docs/verify-release.md" "docs/../verify-release.md" \
    "docs/verify-release.md "
run pass "REQ-GUIDE-001: the cannot-run list" "docs/verify-release.cannot-run.json"
runeach fail "REQ-GUIDE-001: verify-release.cannot-run.json near-miss refused" \
    "docs/verify-release.cannot-run.json.bak" "docs/verify-release.cannot-run.jsonx" \
    "docs/verify-release.cannot-run.yaml" "docs/x/verify-release.cannot-run.json" \
    "./docs/verify-release.cannot-run.json" "verify-release.cannot-run.json" "docs/verify-release.cannot-runXjson" \
    "docs/verify-release.cannot-run.json/" "x/docs/verify-release.cannot-run.json" \
    "docs/../verify-release.cannot-run.json" "docs/verify-release.cannot-run.json "
passfam "REQ-GUIDE-001: the guide page checker" "bin/verify-release-guide-test.sh"
runeach fail "REQ-GUIDE-001: verify-release-guide-test near-miss refused" \
    "bin/verify-release-guide-test.sh.bak" "bin/verify-release-guide-test.shx" "bin/Verify-Release-Guide-Test.sh" \
    "bin/VERIFY-RELEASE-GUIDE-TEST.SH" "bin/sub/verify-release-guide-test.sh" "./bin/verify-release-guide-test.sh" \
    "bin/verify-release-guide-test.py" "bin/verify-release-guide.sh" "verify-release-guide-test.sh" \
    "bin/../verify-release-guide-test.sh" "bin/verify-release-guide-test.sh "
passfam "REQ-CHAIN-008: the key page checker" "bin/verify-key-page-test.sh"
runeach fail "REQ-CHAIN-008: verify-key-page-test near-miss refused" "bin/verify-key-page-test.sh.bak" \
    "bin/verify-key-page-test.shx" "bin/Verify-Key-Page-Test.sh" "bin/VERIFY-KEY-PAGE-TEST.SH" \
    "bin/sub/verify-key-page-test.sh" "./bin/verify-key-page-test.sh" "bin/verify-key-page-test.py" \
    "bin/verify-key-page.sh" "verify-key-page-test.sh" "bin/../verify-key-page-test.sh" "bin/verify-key-page-test.sh "

passfam "REQ-CHAIN-007: the Release scripts and helpers" \
  "bin/release-verify.sh" "bin/release-apks.sh" "bin/release-publish.sh" "bin/release-sign.sh" \
  "bin/release-assets.sh" \
  "bin/release-metadata.py" "bin/release-layout.py" "bin/release-gate.py"
runeach fail "REQ-CHAIN-007: Release helper near-misses refused" "bin/release-layout.py.bak" \
    "bin/release-layout.pyx" "bin/Release-Layout.py" "bin/release-other.py" "bin/sub/release-layout.py" \
    "./bin/release-layout.py"
passfam "REQ-CHAIN-007: the sign verifier and the referrer verifier suite" "bin/release-sign-verify.sh" \
    "bin/release-referrer-verify-test.sh"
runeach fail "REQ-CHAIN-007: sign-verify and referrer-verify-test near-misses refused" \
    "bin/release-sign-verify.py" "bin/release-sign-verify.sh.bak" "bin/Release-Sign-Verify.sh" \
    "bin/sub/release-sign-verify.sh" "bin/release-referrer-verify.sh" "bin/release-referrer-verify-test.py" \
    "bin/release-referrer-verify-test.sh.bak" "bin/sub/release-referrer-verify-test.sh"



passfam "REQ-REL-009: the patch tag signer, the tag jobs judge and their tests" \
  "bin/tag-sign.py" "bin/tag-sign-test.sh" "bin/chain-tag-jobs-judge.py" \
  "bin/chain-tag-jobs-test.sh"
runeach fail "REQ-REL-009: tag signer near-miss siblings refused" \
  "bin/tag-sign.sh" "bin/tag-sign-test.py" "bin/tag-sign.py.bak" \
  "bin/chain-tag-jobs-judge.sh" "bin/chain-tag-jobs-test.py" "bin/patch-tag-texts-test.py" \
  "bin/patch-tag-texts-test.sh"
passfam "REQ-REL-009: the sign-tag step scripts and the patch decision script" \
  "bin/tag-sign-prepare.sh" "bin/tag-sign-kms.sh" "bin/patch-decide.py"
runeach fail \
  "REQ-REL-009: near-miss siblings of the sign-tag step scripts and the patch decision script refused" \
  "bin/tag-sign-prepare.py" "bin/tag-sign-kms.py" "bin/tag-sign-other.sh" \
  "bin/tag-sign-prepare.sh.bak" "bin/Tag-Sign-Kms.sh" "bin/patch-decide.sh" \
  "bin/patch-decide-test.py" "bin/patch-decide-test.sh" "bin/patch-decide.py.bak" \
  "bin/patch-decides.py" "bin/sub/patch-decide.py" "bin/patch-decide-other-test.sh"

# the hotfix merge flow (v0.4): the release-merge scripts with their tests, the VERSION file and the tag signer's key
passfam "v0.4: the release tag, candidate and merge scripts and their tests" \
  "bin/release-tag-verify.sh" "bin/release-candidate-compare.sh" "bin/release-merge.sh" "bin/release-merge-hotfix.sh" \
  "bin/release-tag.sh" "bin/release-tag-verify-test.sh" "bin/release-candidate-compare-test.sh" \
  "bin/release-merge-test.sh" "bin/release-merge-hotfix-test.sh" "bin/release-tag-test.sh" \
  "bin/release-verify-test-lib.sh"
passfam "v0.4: the VERSION file at the repo root" "VERSION"
passfam "v0.4: the release tag signer's public key" ".github/policy/release_tag_signer"
# .gitattributes is deleted from the repository (VERSION merges in the merge script) and must not come back
runeach fail "v0.4: .gitattributes is not admitted" ".gitattributes"
runeach fail "v0.4: VERSION in a subfolder is refused" "x/VERSION" "bin/VERSION" "build/VERSION"

hook_repo
hkexpect pass "hook: a commit that changes only VERSION is accepted" \
    'printf "0.4.1\n" > VERSION && hk add VERSION && hk commit -q -m v'

echo "check-file-allowlist: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
