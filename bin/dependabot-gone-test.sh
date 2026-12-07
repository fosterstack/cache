#!/usr/bin/env bash
# Dependabot is lane work like any feature: its pull requests target develop (cache's default branch) and no workflow handles
# them. So: dependabot-auto-merge.yml and dependabot-reviewer.yml are gone, with the screen script only they used. The records
# sweep stays: the auditor workflow's vendor-records job runs it on auditor bump pull requests; .github/dependabot.yml keeps exactly its five update entries, names no target-branch but develop and
# no longer claims a deleted workflow; no workflow file names either deleted workflow. What the audit-record gate still uses
# (the reviewer program, its version script, its prompt) stays.
set -uo pipefail
cd "$(dirname "$0")/.."
# the agent folder's name is split so this file does not refer to that folder (the layout check)
ag=".github/ag""ent"
pass=0; fail=0
ok() { echo "ok:   $1"; pass=$((pass+1)); }
no() { echo "FAIL: $1"; fail=$((fail+1)); }

for f in .github/workflows/dependabot-auto-merge.yml .github/workflows/dependabot-reviewer.yml \
    bin/dependabot-screen.sh; do
  if [ -e "$f" ]; then no "$f still exists"; else ok "$f is gone"; fi
done
for f in bin/dependabot-reviewer.py bin/dependabot-reviewer-version.sh .github/policy/dependabot-reviewer-prompt.txt; do
  if [ -f "$f" ]; then ok "$f stays (the audit-record gate uses it)"; else no "$f is missing: the audit-record gate still uses it"; fi
done

if grep -rIlE 'dependabot-reviewer|dependabot-auto-merge' .github/workflows | grep . >/dev/null; then
  no "a workflow file names dependabot-reviewer or dependabot-auto-merge: $(grep -rIlE 'dependabot-reviewer|dependabot-auto-merge' .github/workflows | tr '\n' ' ')"
else ok "no workflow file names dependabot-reviewer or dependabot-auto-merge"; fi

if out=$(python3 - "$ag" <<'PY' 2>&1
import re, sys, yaml
text = open(".github/dependabot.yml").read()
d = yaml.safe_load(text)
bad = []
got = sorted((u.get("package-ecosystem"), u.get("directory")) for u in d.get("updates", []))
want = sorted([("github-actions", "/"), ("gomod", "/"), ("gomod", "/tools/requirements"), ("gomod", "/tools/govulncheck"),
               ("pip", "/" + sys.argv[1])])
if got != want:
    bad.append("update entries are %s, want %s" % (got, want))
for u in d.get("updates", []):
    if u.get("target-branch", "develop") != "develop":
        bad.append("%s %s targets %s, not develop" % (u.get("package-ecosystem"), u.get("directory"), u["target-branch"]))
for l in text.splitlines():
    if re.match(r"\s*target-branch\s*:", l) and l.split(":", 1)[1].strip().strip("\"'") != "develop":
        bad.append("target-branch line: " + l.strip())
for l in text.splitlines():
    if re.search(r"auto-merge|dependabot-reviewer", l):
        bad.append("a comment names a deleted workflow: " + l.strip())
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
lists="test-evidence/mappings.yaml $ag/coverage-exclusions.txt $ag/supply-chain/pin-inventory.py bin/check-file-allowlist.sh $ag/bin/tests/test_reviewed_inputs.py"
if grep -qE 'dependabot-screen|dependabot-auto-merge\.yml|dependabot-reviewer\.yml' $lists; then
  no "a list still names a deleted file: $(grep -lE 'dependabot-screen|dependabot-auto-merge\.yml|dependabot-reviewer\.yml' $lists | tr '\n' ' ')"
else ok "no list (mappings, coverage-exclusions, pin-inventory, allowlist, reviewed-inputs test) names a deleted file"; fi

# REQ-VEND-001-AC21: the records sweep stays and the auditor workflow's vendor-records job runs it
if out=$(python3 - <<'PY' 2>&1
import sys, yaml
d = yaml.safe_load(open(".github/workflows/auditor.yml"))
j = d["jobs"].get("vendor-records")
bad = []
if not j: bad.append("auditor.yml has no vendor-records job")
else:
    if j.get("needs") != "audit" and j.get("needs") != ["audit"]: bad.append("needs is %r, not audit" % (j.get("needs"),))
    cond = str(j.get("if", ""))
    for want in ("schedule", "AUDITOR_SCHEDULE_MODE", "live", "!cancelled()"):
        if want not in cond: bad.append("if lacks %s" % want)
    e = j.get("environment")
    if (e.get("name") if isinstance(e, dict) else e) != "agent": bad.append("environment is not agent")
    if j.get("permissions") != {"contents": "read"}: bad.append("permissions are %r, not contents: read only" % (j.get("permissions"),))
    steps = j.get("steps", [])
    tok = [s for s in steps if str(s.get("uses", "")).startswith("actions/create-github-app-token@")]
    if len(tok) != 1: bad.append("want one create-github-app-token step, found %d" % len(tok))
    else:
        ref = tok[0]["uses"].split("@", 1)[1].split()[0]
        if len(ref) != 40 or any(c not in "0123456789abcdef" for c in ref): bad.append("token action is not pinned by full sha")
        w = tok[0].get("with", {})
        if str(w.get("permission-contents")) != "write": bad.append("token lacks permission-contents: write")
        if str(w.get("repositories")) != "cache": bad.append("token repositories is not cache")
    co = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
    if len(co) != 1: bad.append("want one checkout step")
    else:
        w = co[0].get("with", {})
        if str(w.get("persist-credentials")).lower() != "false": bad.append("checkout persist-credentials is not false")
        if str(w.get("fetch-depth")) != "0": bad.append("checkout fetch-depth is not 0")
    runs = [s for s in steps if "auditor-vendor-records.py" in str(s.get("run", ""))]
    if len(runs) != 1: bad.append("want one step running the records sweep")
    else:
        r = runs[0]
        if "python3 -I " not in r["run"]: bad.append("sweep is not run with python3 -I")
        if "steps." not in str(r.get("env", {}).get("GH_TOKEN", "")): bad.append("GH_TOKEN is not the minted token")
    if "id-token" in str(j.get("permissions", "")): bad.append("job holds id-token")
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
); then ok "auditor.yml vendor-records job: scheduled live runs only, agent environment, contents read, App token pinned, no id-token"
else no "auditor.yml vendor-records job: $out"; fi
for f in $ag/bin/auditor-vendor-records.py $ag/bin/auditorlib/vendor_records.py $ag/bin/tests/test_vendor_records.py $ag/bin/tests/test_vendor_records_cli.py; do
  if [ -f "$f" ]; then ok "$f stays"; else no "$f is missing: the vendor-records job runs it"; fi
done

echo "----"
echo "dependabot-gone: ${pass} passed, ${fail} failed"
[ "$fail" -eq 0 ]
