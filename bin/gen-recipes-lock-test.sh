#!/usr/bin/env bash
# proves: REQ-REFRESH-001-AC29
# bin/gen-recipes.py reads the melange lock: a Wolfi package name may hold capital letters (PQC-MLDSA); what is no
# package name, and a name listed twice, is still refused. GEN_RECIPES names another copy of the script to try.
set -uo pipefail
cd "$(dirname "$0")/.."
GEN=${GEN_RECIPES:-./bin/gen-recipes.py}
work="$(mktemp -d -t gen-recipes-lock.XXXXXX)"
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/out"

pass=0; fail=0
# judge <pass|fail> <description> <lock lines...>: the lock is those lines, each ending in a newline
judge() {
  local expect="$1" desc="$2" out rc; shift 2
  printf '%s\n' "$@" > "$work/lock"
  out="$(LC_ALL=C python3 "$GEN" --template build/melange.yaml.tmpl --baselayout-template build/melange-baselayout.yaml.tmpl --fips-module build/locks/fips-module.txt --melange-lock "$work/lock" --emit "$work/out" 2>&1)"; rc=$?
  if { [ "$expect" = pass ] && [ "$rc" -eq 0 ]; } || { [ "$expect" = fail ] && [ "$rc" -eq 1 ]; }; then
    echo "ok:   $desc"; pass=$((pass+1))
  else
    echo "FAIL: $desc (expected $expect, rc=$rc)"; echo "$out" | sed 's/^/      /'; fail=$((fail+1))
  fi
}

judge pass "a lowercase lock is accepted" busybox=1.37.0-r5
judge pass "a capital-letter name is accepted (PQC-MLDSA)" busybox=1.37.0-r5 PQC-MLDSA=1-r0
judge fail "a name starting with a dash is refused" busybox=1.37.0-r5 -bad=1-r0
judge fail "a name starting with a dot is refused" busybox=1.37.0-r5 .bad=1-r0
judge fail "a name with a space is refused" busybox=1.37.0-r5 "ba d=1-r0"
judge fail "a line with no =version is refused" busybox=1.37.0-r5 PQC-MLDSA
judge fail "a version not starting with a digit is refused" busybox=1.37.0-r5 PQC-MLDSA=r0
judge fail "a name listed twice is refused" busybox=1.37.0-r5 busybox=1.37.0-r6
judge fail "a capital-letter name listed twice is refused" PQC-MLDSA=1-r0 PQC-MLDSA=1-r1

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
