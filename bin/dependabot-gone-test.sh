#!/usr/bin/env bash
# Dependabot is lane work like any feature: its pull requests target develop (cache's default branch) and no workflow handles
# them. So: dependabot-auto-merge.yml and dependabot-reviewer.yml are gone, with the files only they used (the screen script
# and the records sweep); .github/dependabot.yml keeps exactly its five update entries, names no target-branch but develop and
# no longer claims a deleted workflow; no workflow file names either deleted workflow. What the audit-record gate still uses
# (the reviewer program, its version script, its prompt) stays.
set -uo pipefail
cd "$(dirname "$0")/.."
pass=0; fail=0
ok() { echo "ok:   $1"; pass=$((pass+1)); }
no() { echo "FAIL: $1"; fail=$((fail+1)); }

for f in .github/workflows/dependabot-auto-merge.yml .github/workflows/dependabot-reviewer.yml \
    bin/dependabot-screen.sh .github/agent/bin/auditor-vendor-records.py .github/agent/bin/auditorlib/vendor_records.py \
    .github/agent/bin/tests/test_vendor_records.py .github/agent/bin/tests/test_vendor_records_cli.py; do
  if [ -e "$f" ]; then no "$f still exists"; else ok "$f is gone"; fi
done
for f in bin/dependabot-reviewer.py bin/dependabot-reviewer-version.sh .github/policy/dependabot-reviewer-prompt.txt; do
  if [ -f "$f" ]; then ok "$f stays (the audit-record gate uses it)"; else no "$f is missing: the audit-record gate still uses it"; fi
done

if grep -rIlE 'dependabot-reviewer|dependabot-auto-merge' .github/workflows | grep . >/dev/null; then
  no "a workflow file names dependabot-reviewer or dependabot-auto-merge: $(grep -rIlE 'dependabot-reviewer|dependabot-auto-merge' .github/workflows | tr '\n' ' ')"
else ok "no workflow file names dependabot-reviewer or dependabot-auto-merge"; fi

if out=$(python3 - <<'PY' 2>&1
import re, sys, yaml
text = open(".github/dependabot.yml").read()
d = yaml.safe_load(text)
bad = []
got = sorted((u.get("package-ecosystem"), u.get("directory")) for u in d.get("updates", []))
want = sorted([("github-actions", "/"), ("gomod", "/"), ("gomod", "/tools/requirements"), ("gomod", "/tools/govulncheck"),
               ("pip", "/.github/agent")])
if got != want:
    bad.append("update entries are %s, want %s" % (got, want))
for u in d.get("updates", []):
    if u.get("target-branch", "develop") != "develop":
        bad.append("%s %s targets %s, not develop" % (u.get("package-ecosystem"), u.get("directory"), u["target-branch"]))
for l in text.splitlines():
    if re.match(r"\s*target-branch\s*:", l) and l.split(":", 1)[1].strip().strip("\"'") != "develop":
        bad.append("target-branch line: " + l.strip())
for l in text.splitlines():
    if re.search(r"auto-merge|dependabot-reviewer|vendor-records|records sweep", l):
        bad.append("a comment names a deleted workflow or job: " + l.strip())
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
); then ok "dependabot.yml: the five update entries, target-branch only develop, no claim of a deleted workflow"
else no "dependabot.yml: $out"; fi

# the policy and record files no longer point at a deleted file
if grep -q 'dependabot-reviewer\.yml' .github/policy/id-token-jobs.json; then no "id-token-jobs.json still has an entry for dependabot-reviewer.yml"
else ok "id-token-jobs.json has no entry for dependabot-reviewer.yml"; fi
if grep -q 'dependabot-reviewer\.yml' .github/policy/chain-scripts.json; then no "chain-scripts.json still lists .github/workflows/dependabot-reviewer.yml"
else ok "chain-scripts.json does not list the deleted workflow"; fi
for f in requirements/requirements.yaml docs/quality/traceability.md; do
  if grep -E '^[[:space:]]*(source:|\*Introduced.*source:)' "$f" | grep -E 'dependabot-(auto-merge|reviewer)\.yml' >/dev/null; then
    no "$f names a deleted workflow as the source (place) a requirement is met: retire the requirement as the file does for retired ones"
  else ok "$f names no deleted workflow as a source"; fi
done
if grep -qE 'test_vendor_records|auditor-vendor-records|vendor_records\.py|dependabot-screen' test-evidence/mappings.yaml .github/agent/coverage-exclusions.txt .github/agent/supply-chain/pin-inventory.py bin/check-file-allowlist.sh .github/agent/bin/tests/test_reviewed_inputs.py; then
  no "a list still names a deleted file of the records sweep or the screen: $(grep -lE 'test_vendor_records|auditor-vendor-records|vendor_records\.py|dependabot-screen' test-evidence/mappings.yaml .github/agent/coverage-exclusions.txt .github/agent/supply-chain/pin-inventory.py bin/check-file-allowlist.sh .github/agent/bin/tests/test_reviewed_inputs.py | tr '\n' ' ')"
else ok "no list (mappings, coverage-exclusions, pin-inventory, allowlist, reviewed-inputs test) names a deleted file"; fi

echo "----"
echo "dependabot-gone: ${pass} passed, ${fail} failed"
[ "$fail" -eq 0 ]
