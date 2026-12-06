#!/usr/bin/env bash
# proves: REQ-REL-008-AC1, REQ-REL-008-AC2, REQ-REL-008-AC3, REQ-REL-014-AC1, REQ-CI-007-AC1
# The ratified workflow consolidation (owner, Oct 2): go-freshness.yml keeps the freshness check on its daily schedule (and on a
# dispatch) and nothing else. No workflow file has a persona cron any more (REQ-UAT-001-AC6): the persona tests run only at code promotion, called by
# release.yml, never on a timer; persona-uat.yml has no schedule trigger at all. The real workflow must pass; each mutated copy must be caught.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
judge() { python3 - "$1" "$root" <<'PY'
import os, subprocess, sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
root = sys.argv[2]
bad = []
crons = [c.get("cron") for c in (d.get("on") or {}).get("schedule") or []]
daily = "23 6 * * *"
if crons != [daily]:
    bad.append("the schedule is not exactly the daily freshness cron: %s" % crons)
if sorted((d.get("jobs") or {}) ) != ["check", "refresh"]:
    bad.append("go-freshness.yml keeps only its freshness jobs (check, refresh), no persona job: %s" % sorted(d.get("jobs") or {}))
if "workflow_dispatch" not in (d.get("on") or {}):
    bad.append("no workflow_dispatch")
c = (d.get("jobs") or {}).get("check")
if not c:
    bad.append("no freshness check job")
else:
    ci = str(c.get("if", "")).replace(" ", "")
    if "github.event.schedule=='%s'" % daily.replace(" ", "") not in ci or "github.event_name=='workflow_dispatch'" not in ci:
        bad.append("the freshness check is not guarded to the daily schedule (or dispatch)")
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}
case_() {
  local f="$work/$1.yml"
  cp "$root/.github/workflows/go-freshness.yml" "$f"
  if [ -n "$3" ]; then python3 - "$f" "$3" <<'PY'
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False)
PY
  fi
  if out=$(judge "$f"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS $1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL $1 → $got, want $2 ($out)"; fi
}
J='d["jobs"]'
case_ real                    ok  ""
case_ weekly-cron-back       bad "d['on']['schedule'].append({'cron': '43 6 * * 1'})"
case_ daily-cron-gone        bad "d['on']['schedule'] = []"
case_ persona-job-back       bad "$J['persona-uat'] = {'runs-on': 'ubuntu-24.04', 'steps': []}"
case_ check-unguarded         bad "$J['check'].pop('if')"
case_ no-dispatch             bad "d['on'].pop('workflow_dispatch')"

# ---------------------------------------------------------------------------------------------------------------------
# PR 2 of 4: ci.yml absorbed hygiene.yml and requirements.yml (REQ-REL-008-AC2), and in v0.4 all of its jobs became steps of the one job ci. That job
# keeps its check name, no environment, no needs and its one condition; ci.yml's
# top-level permissions stay read-only and its one concurrency block is the reviewed one (judge_conc). This suite does not read
# .github/policy/required-checks.json: only the release decide job reads it, and the GitHub ruleset is the only required list.
# dependabot-auto-merge.yml does NOT move: its events (pull_request only) differ from ci.yml's (advisor, 0051 check 3).
judge_ci() { python3 - "$1" "$root" <<'PY'
import os, sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
root = sys.argv[2]
bad = []
# v0.4: the jobs hygiene and requirements brought in are steps of the one job ci (one per chip); its check names are ci (amd64) and ci (arm64).
jobs = d.get("jobs") or {}
if list(jobs) != ["ci"]:
    bad.append("ci.yml's jobs are not exactly ci: %s" % list(jobs))
j = jobs.get("ci")
if j is not None:
    if j.get("name") != "ci (${{ matrix.chip }})":
        bad.append("job ci changed its check name: %s" % j.get("name"))
    if (j.get("environment"), j.get("needs")) != (None, None):
        bad.append("job ci gained an environment or needs")
    if j.get("if") != "join(github.event.commits.*.id, '') != ''":
        bad.append("job ci's condition changed: %s" % j.get("if"))
    if "uses" in j:
        bad.append("job ci is reached through uses: (its check would be renamed)")
if d.get("permissions") != {"contents": "read"}:
    bad.append("ci.yml's top-level permissions changed: %s" % d.get("permissions"))
if any(j.get("concurrency") for j in jobs.values()):
    bad.append("ci.yml gained a job-level concurrency setting")   # the one top-level block is judged by judge_conc
if d.get("on") != {"push": {"branches": ["**"]}}:
    bad.append("ci.yml's events changed: %s" % d.get("on"))
for gone in ("hygiene.yml", "requirements.yml", "dependency-review.yml"):
    if os.path.exists(os.path.join(root, ".github/workflows", gone)):
        bad.append("%s still exists" % gone)
if not os.path.exists(os.path.join(root, ".github/workflows/dependabot-auto-merge.yml")):
    bad.append("dependabot-auto-merge.yml was moved, but its events differ from ci.yml's")
fs = yaml.load(open(os.environ.get("FULL_SUITE", os.path.join(root, ".github/workflows/full-suite.yml"))), Loader=yaml.BaseLoader)
on = fs.get("on") or {}
events = set(on) if isinstance(on, dict) else {on}
if events != {"schedule", "workflow_dispatch"}:
    bad.append("full-suite.yml's events are not schedule and workflow_dispatch alone (REQ-CI-007-AC1): %s" % sorted(events))
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}
case_ci() {
  local f="$work/ci-$1.yml"
  cp "$root/.github/workflows/ci.yml" "$f"
  if [ -n "$3" ]; then python3 - "$f" "$3" <<'PY'
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False)
PY
  fi
  if out=$(judge_ci "$f"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS ci:$1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL ci:$1 → $got, want $2 ($out)"; fi
}
case_ci real                     ok  ""
case_ci ci-renamed               bad "d['jobs']['ci']['name'] = 'file allowlist'"
case_ci allowlist-job-back       bad "d['jobs']['allowlist'] = {'name': 'allowlist', 'runs-on': 'x', 'steps': []}"
case_ci requirements-job-back    bad "d['jobs']['requirements'] = {'name': 'requirements', 'runs-on': 'x', 'steps': []}"
case_ci ci-dropped               bad "d['jobs'].pop('ci')"
case_ci ci-condition-gone        bad "d['jobs']['ci'].pop('if', None)"
case_ci ci-if-always             bad "d['jobs']['ci']['if'] = 'always()'"
case_ci top-level-widened        bad "d['permissions']['contents'] = 'write'"
case_ci top-level-pr-write       bad "d['permissions']['pull-requests'] = 'write'"
case_ci concurrency-job-level    bad "d['jobs']['ci']['concurrency'] = {'group': 'x', 'cancel-in-progress': 'false'}"
case_ci ci-needs                 bad "d['jobs']['ci']['needs'] = 'other'"
case_ci merge-group-back         bad "d['on']['merge_group'] = ''"
case_ci pull-request-back        bad "d['on']['pull_request'] = ''"
case_ci events-changed           bad "d['on']['push']['branches'] = ['main']"
case_ci ruleset-check-renamed    bad "d['jobs']['ci']['name'] = 'lint-go'"   # the check names ci (amd64) and ci (arm64) are the required list
# full-suite.yml's events: the same judge over a copy edited by python (FULL_SUITE)
case_full() {
  local f="$work/full-$1.yml"
  cp "$root/.github/workflows/full-suite.yml" "$f"
  python3 - "$f" "$3" <<'PY' || :
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False)
PY
  if out=$(FULL_SUITE="$f" judge_ci "$root/.github/workflows/ci.yml"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS full:$1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL full:$1 → $got, want $2 ($out)"; fi
}
case_full real                      ok  "pass"
case_full push-added                bad "d['on']['push'] = {'branches': ['main']}"
case_full pull-request-added        bad "d['on']['pull_request'] = ''"

# ---------------------------------------------------------------------------------------------------------------------
# PR 3 of 4: main-candidate-rescan.yml absorbs daily-rescan.yml under its ONE schedule (the auditor finds its run by this
# file's name and must never pick a run that lacks the candidate); rescan-v010.yml (a one-shot) is deleted and
# SECURITY.md links its historical run instead of the vanished workflow page (REQ-REL-008-AC2).
judge_rescan() { python3 - "$1" "$root" <<'PY'
import os, sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
root = sys.argv[2]
bad = []
jobs = d.get("jobs") or {}
crons = [c.get("cron") for c in (d.get("on") or {}).get("schedule") or []]
if crons != ["41 7 * * *"]:
    bad.append("main-candidate-rescan.yml must keep exactly its one 07:41 schedule: %s" % crons)
m, r = jobs.get("manifests") or {}, jobs.get("rescan") or {}
if m.get("name") != "enumerate release manifests" or m.get("needs") or m.get("if"):
    bad.append("the manifests job changed: %s" % {k: m.get(k) for k in ("name", "needs", "if")})
if (r.get("needs"), r.get("if"), r.get("permissions")) != ("manifests", "needs.manifests.outputs.any == 'true'",
                                                           {"contents": "read", "issues": "write", "packages": "read"}):
    bad.append("the rescan job changed: %s" % {k: r.get(k) for k in ("needs", "if", "permissions")})
if not r.get("strategy") or "fromJSON(needs.manifests.outputs.targets)" not in str(r.get("strategy")).replace(" ", ""):
    bad.append("the rescan matrix no longer comes from the manifests job")
for gone in ("daily-rescan.yml", "rescan-v010.yml"):
    if os.path.exists(os.path.join(root, ".github/workflows", gone)):
        bad.append("%s still exists" % gone)
# REQ-CHAIN-004-AC14 / REQ-CHAIN-003-AC5: the one build path. Its job build calls release.yml with exactly `with: mode: snapshot` (no other input, secrets, if or needs),
# under the called file's permission set as a static ceiling; no job calls a stage-*.yml file
b = jobs.get("build") or {}
CEILING = {"contents": "write", "packages": "write", "id-token": "write", "issues": "write", "actions": "read", "checks": "read"}
if b.get("uses") != "./.github/workflows/release.yml" or b.get("with") != {"mode": "snapshot"}:
    bad.append("the build job is not a snapshot call of release.yml: %s" % {k: b.get(k) for k in ("uses", "with")})
if b.get("permissions") != CEILING:
    bad.append("the build call's permissions are not exactly the called file's set (the ceiling): %s" % b.get("permissions"))
if set(b) - {"permissions", "uses", "with"}:
    bad.append("the build call carries a key beyond permissions, uses and with (secrets, if, needs, continue-on-error): %s" % sorted(set(b) - {"permissions", "uses", "with"}))
if any(str(v.get("uses", "")).split("/")[-1].startswith("stage-") for v in jobs.values()):
    bad.append("a job calls a stage-*.yml file (no stage file exists)")
# Codex #160 pin pass (B78-01): release-manifest data must never become shell source. Every matrix value is checked for
# its exact shape before the matrix is emitted (the collector's TARGET_SHAPE, run here against hostile targets), and no
# run: script interpolates ${{ matrix.* }} or ${{ needs.* }} (they arrive through env, quoted)
import json, re, subprocess
mrun = "\n".join(st.get("run") or "" for st in m.get("steps") or [])
shape = re.search(r"TARGET_SHAPE='([^']*)'", mrun)
if not shape or 'jq -e "$TARGET_SHAPE"' not in mrun:
    bad.append("the manifests job does not check every target's shape before emitting the matrix")
else:
    def ok(t):
        return subprocess.run(["jq", "-e", shape.group(1)], input=json.dumps([t]), capture_output=True, text=True).returncode == 0
    good = {"release": "v0.2.1", "variant": "production", "digest": "sha256:" + "a" * 64, "scanner": "grype"}
    if not ok(good):
        bad.append("TARGET_SHAPE refuses a well-formed target")
    hostile = [dict(good, digest=good["digest"] + "$(docker run alpine:latest true)"),
               dict(good, variant="production'$(docker run alpine:latest true)'"),
               dict(good, release="v0.2.1$(id)"), dict(good, release="v0.3.0-rc.1"), dict(good, release="v0.3.0-rc1"), dict(good, release="v02.1.0"), dict(good, scanner="grype;id"), dict(good, digest=None),
               dict(good, digest="sha256:" + "A" * 64), {k: v for k, v in good.items() if k != "variant"}]
    for t in hostile:
        if ok(t):
            bad.append("TARGET_SHAPE accepts %r" % t)
for job in (m, r):
    for st in job.get("steps") or []:
        if re.search(r"\$\{\{\s*(matrix|needs)\.", st.get("run") or ""):
            bad.append("a run: script interpolates matrix/needs data: %s" % (st.get("name") or st.get("id")))
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}
case_rescan() {
  local f="$work/mcr-$1.yml"
  cp "$root/.github/workflows/main-candidate-rescan.yml" "$f"
  if [ -n "$3" ]; then python3 - "$f" "$3" <<'PY'
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False)
PY
  fi
  if out=$(judge_rescan "$f"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS rescan:$1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL rescan:$1 → $got, want $2 ($out)"; fi
}
case_rescan real                  ok  ""
case_rescan second-cron           bad "d['on']['schedule'].append({'cron': '11 7 * * *'})"
case_rescan manifests-renamed     bad "d['jobs']['manifests']['name'] = 'manifests'"
case_rescan rescan-widened        bad "d['jobs']['rescan']['permissions']['contents'] = 'write'"
case_rescan rescan-unconditional  bad "d['jobs']['rescan'].pop('if')"
case_rescan matrix-lost           bad "d['jobs']['rescan'].pop('strategy')"
case_rescan shape-check-dropped   bad "s=[x for x in d['jobs']['manifests']['steps'] if 'TARGET_SHAPE' in (x.get('run') or '')][0]; s['run'] = s['run'].replace('jq -e \"\$TARGET_SHAPE\"', 'true')"
case_rescan shape-digest-loose    bad "s=[x for x in d['jobs']['manifests']['steps'] if 'TARGET_SHAPE' in (x.get('run') or '')][0]; s['run'] = s['run'].replace('{64}\$', '{64}')"
case_rescan build-release-mode    bad "d['jobs']['build']['with'] = {'mode': 'release'}"
case_rescan build-calls-stage     bad "d['jobs']['build']['uses'] = './.github/workflows/stage-build.yml'"
case_rescan build-extra-input     bad "d['jobs']['build']['with']['hostile'] = 'true'"
case_rescan build-secrets         bad "d['jobs']['build']['secrets'] = 'inherit'"
case_rescan build-if              bad "d['jobs']['build']['if'] = \"github.event_name == 'schedule'\""
case_rescan build-ceiling-short   bad "d['jobs']['build']['permissions'].pop('id-token')"
case_rescan build-ceiling-issues-gone bad "d['jobs']['build']['permissions'].pop('issues')"
case_rescan build-ceiling-wide    bad "d['jobs']['build']['permissions']['actions'] = 'write'"
case_rescan rebuild-stage-job     bad "d['jobs']['rebuild'] = {'needs': 'build', 'uses': './.github/workflows/stage-reproducibility.yml', 'with': {'mode': 'snapshot'}}"
case_rescan digest-interpolated   bad "s=[x for x in d['jobs']['rescan']['steps'] if x.get('name') == 'enumerate platform children'][0]; s['run'] = s['run'] + '\necho \${{ matrix.target.digest }}'"

# ---------------------------------------------------------------------------------------------------------------------
# PR 4 of 4: acceptance-gradle.yml + acceptance-maven.yml -> acceptance.yml (REQ-REL-008-AC2), later one job `acceptance` that runs
# the Gradle suite, then the Maven suite once per extension version (1.2.0, 1.2.3); maven's scenario environment sits on the step that
# runs it. The workflow is called only, by full-suite.yml (release.yml does not call it, see REQ-CHAIN-006-AC10 below), and has no outputs.
judge_acc() { python3 - "$1" "$root" <<'PY'
import os, sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
root = sys.argv[2]
bad = []
on = d.get("on") or {}
if set(on) != {"workflow_call"}:
    bad.append("acceptance.yml's events are not workflow_call only (REQ-REL-014-AC1): %s" % list(on))
jobs = d.get("jobs") or {}
a = jobs.get("acceptance") or {}
if list(jobs) != ["acceptance"] or a.get("name") != "acceptance" or a.get("permissions") != {"contents": "read"} or "strategy" in a or "outputs" in a:
    bad.append("acceptance is not the one job named acceptance with contents: read, no matrix and no outputs: %s" % list(jobs))
steps = a.get("steps") or []
maven = [s for s in steps if "bin/acceptance-maven.sh" in (s.get("run") or "")]
if len(maven) != 1 or "for v in 1.2.0 1.2.3; do" not in maven[0]["run"] or (maven[0].get("env") or {}) != {"COLD_LOOKUPS": "2", "COLD_UPLOADS": "5", "MODULES": "2"} or d.get("env"):
    bad.append("the Maven suite is not one step over both extension versions with its scenario environment")
if any("id" in s or "docker " in (s.get("run") or "") for s in steps):
    bad.append("acceptance has a results id or a docker command (it starts no container)")
if d.get("permissions") != {"contents": "read"}:
    bad.append("top-level permissions changed")
for gone in ("acceptance-gradle.yml", "acceptance-maven.yml"):
    if os.path.exists(os.path.join(root, ".github/workflows", gone)):
        bad.append("%s still exists" % gone)
rel = yaml.load(open(os.path.join(root, ".github/workflows/release.yml")), Loader=yaml.BaseLoader)["jobs"]
# REQ-CHAIN-006-AC10 (PR 3): the release chain no longer calls acceptance.yml (Check runs the shared suite scripts itself); the workflow stays for the PR gate
calls = [j for j, v in rel.items() if "acceptance" in str(v.get("uses", ""))]
if calls:
    bad.append("release.yml still calls an acceptance workflow (Check runs the suites): %s" % calls)
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}
case_acc() {
  local f="$work/acc-$1.yml"
  cp "$root/.github/workflows/acceptance.yml" "$f" 2>/dev/null || : > "$f"
  if [ -n "$3" ]; then python3 - "$f" "$3" <<'PY'
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False)
PY
  fi
  if out=$(judge_acc "$f" 2>&1); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS acc:$1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL acc:$1 → $got, want $2 ($out)"; fi
}
case_acc real                  ok  ""
case_acc renamed               bad "d['jobs']['acceptance']['name'] = 'gradle'"
case_acc maven-version-cut     bad "[s.__setitem__('run', s['run'].replace('1.2.0 1.2.3', '1.2.3')) for s in d['jobs']['acceptance']['steps'] if 'bin/acceptance-maven.sh' in (s.get('run') or '')]"
case_acc env-at-top            bad "d['env'] = {'COLD_LOOKUPS': '2'}"
case_acc no-workflow-call      bad "d['on'].pop('workflow_call', None)"
case_acc push-trigger-back     bad "d['on']['push'] = {'branches': ['main']}"
case_acc merge-group-back      bad "d['on']['merge_group'] = ''"
case_acc results-id-back       bad "d['jobs']['acceptance']['steps'][-2]['id'] = 'results'"
case_acc job-split-again       bad "d['jobs']['acceptance-gradle'] = d['jobs']['acceptance']"
case_acc pr-trigger-back       bad "d['on']['pull_request'] = ''"
case_acc dispatch-added        bad "d['on']['workflow_dispatch'] = ''"

# ---------------------------------------------------------------------------------------------------------------------
# PR 5: release-chain-pr.yml -> scan.yml (REQ-REL-008-AC2; advisor read-back 0062). One build feeds both: scan's own
# assembly (which uploads oci-candidate) is assembly A, a verify-only assembly B uploads nothing (stage-image's artifact
# name stays unique); the required check `reproducibility` stays a top-level job with its exact name (since PR 2: `if: always()`, see below) and no
# token beyond contents read; release.yml's own Rebuild jobs are the ones the release relies on (the one build path: scan.yml calls release.yml in snapshot mode).
judge_scan() { python3 - "$1" "$root" <<'PY'
import os, re, subprocess, sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
root = sys.argv[2]
bad = []
on = d.get("on") or {}
# exactly: an unfiltered pull_request (no types, branches, paths filter), pushes to main and v* tags (Codex #162 pin, R78-B1), one nightly
# schedule and workflow_dispatch (REQ-CI-007-AC1: a release-candidate commit's scan is a schedule or dispatch run)
if sorted(on) != ["pull_request", "push", "schedule", "workflow_dispatch"] or on["pull_request"] != "" or on["push"] != {"branches": ["main"], "tags": ["v*"]} \
        or on["workflow_dispatch"] != "" or len(on["schedule"]) != 1 or not str(on["schedule"][0].get("cron", "")).strip():
    bad.append("scan.yml's events changed (pull requests, pushes to main and v* tags, one schedule, workflow_dispatch): %s" % on)
jobs = d.get("jobs") or {}
builds = [j for j, v in jobs.items() if v.get("uses") == "./.github/workflows/release.yml"]
if builds != ["build"]:
    bad.append("not exactly one call of release.yml feeds both: %s" % builds)
if any(str(v.get("uses", "")).split("/")[-1].startswith("stage-") for v in jobs.values()):
    bad.append("a job still calls a stage-*.yml file (REQ-REL-008-AC1: no stage file exists, the release is one file)")
# PR 2 of the v0.3.0 chain (REQ-CHAIN-004-AC14, REQ-CHAIN-005-AC7): stage-image.yml is gone. The one build runs in SNAPSHOT mode and a snapshot Rebuild rebuilds
# everything on fresh runners and FAILS on any differing item (rule 31 is kept, in the Rebuild stage); the required check `reproducibility` keeps its exact name and
# no token beyond contents read, runs under exactly `if: always()` (a job that needs a failed job is SKIPPED, and a skipped required check counts as passing) and
# its one step fails unless ${{ needs.rebuild.result }} is exactly success. The old inline comparison of two assemblies' digests is replaced by that stage
# (bin/chain-rebuild-test.sh proves the comparison itself).
if (jobs.get("build") or {}).get("with") != {"mode": "snapshot"}:
    bad.append("the one build is not a snapshot call: %s" % (jobs.get("build") or {}).get("with"))
# REQ-CHAIN-004-AC14 (the one build path, docs/ratify/2026-11-13-one-build-path-kvm-postponed.md:7): release.yml in snapshot mode runs its Build AND Rebuild jobs, so scan.yml has no `rebuild` job of its own
if "rebuild" in jobs:
    bad.append("scan.yml still has a rebuild job: release.yml's Rebuild jobs run in the one snapshot call")
# the call's permissions are the STATIC CEILING of the called file's set, in both directions (REQ-CHAIN-004-AC14)
CEILING = {"contents": "write", "packages": "write", "id-token": "write", "issues": "write", "actions": "read", "checks": "read"}
if (jobs.get("build") or {}).get("permissions") != CEILING:
    bad.append("the build call's permissions are not exactly the called file's set (the ceiling): %s" % (jobs.get("build") or {}).get("permissions"))
r = jobs.get("reproducibility") or {}
REPRO_IF = "always() && (github.event_name == 'push' || github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')"
# `if: REPRO_IF` and nothing else: when `rebuild` FAILS, GitHub SKIPS a job that needs it, and branch protection counts a skipped required check as passing, so
# the required check must run in every case and fail unless rebuild succeeded (the pattern of the `scan` aggregate below; step-8 B1, Opus)
if r.get("name") != "reproducibility" or r.get("if") != REPRO_IF or r.get("needs") != "build":
    bad.append("reproducibility must be named reproducibility, need build (the one call that holds Build and Rebuild) and carry exactly `if: %s` (it runs on push, schedule and workflow_dispatch, never on a pull request, REQ-REL-014-AC1): %s" % (REPRO_IF, {k: r.get(k) for k in ("name", "if", "needs")}))
# the committed if is evaluated per event name (always() is true on a finished run, so the event test decides): push, schedule and workflow_dispatch run it, a pull request does not
def runs_on(cond, event):
    names = re.findall(r"github\.event_name == '([a-z_]+)'", str(cond))
    return bool(re.fullmatch(r"always\(\) && \((github\.event_name == '[a-z_]+'( \|\| )?)+\)", str(cond))) and event in names
for ev, want in (("schedule", True), ("workflow_dispatch", True), ("push", True), ("pull_request", False)):
    if runs_on(r.get("if"), ev) != want:
        bad.append("reproducibility's if %s on a %s run (schedule, workflow_dispatch and push run it, pull_request does not): %r" % ("does not run" if want else "runs", ev, r.get("if")))
if r.get("permissions") not in (None, {"contents": "read"}):
    bad.append("reproducibility's token is wider than contents read: %s" % r.get("permissions"))
# fail closed (continue-on-error also hides a failure): the jobs the check rests on carry exactly the keys reviewed here
KEYS = {"build": {"permissions", "uses", "with"},
        "reproducibility": {"name", "needs", "if", "runs-on", "steps"}}
for j, keys in KEYS.items():
    if set(jobs.get(j) or {}) - keys:
        bad.append("%s carries a key that can skip or soften it: %s" % (j, sorted(set(jobs.get(j) or {}) - keys)))
# what the job inherits: the workflow's token and shell (Codex #162 pin r2, R78-B4/B5)
if d.get("permissions") != {"contents": "read"} or set(d) - {"concurrency"} != {"name", "on", "permissions", "jobs"}:
    # fail closed: env (a PATH that fakes jq), defaults, concurrency … — every top-level key is reviewed (Sonnet #162
    # pin r3, NEW-B6 / R2)
    bad.append("the workflow's inherited settings changed: keys %s, permissions %s" % (sorted(d), d.get("permissions")))
if (jobs.get("reproducibility") or {}).get("runs-on") != "ubuntu-latest":
    bad.append("reproducibility runs elsewhere than a GitHub-hosted ubuntu runner: %s" % (jobs.get("reproducibility") or {}).get("runs-on"))
steps = r.get("steps") or []
RESULT = "${{ needs.build.result }}"
if len(steps) != 1 or set(steps[0]) != {"name", "run"}:
    bad.append("the reproducibility job is not one plain step (name + run): %s" % [sorted(st) for st in steps])
else:
    run = steps[0]["run"]
    if run.count(RESULT) != 1 or "${{" in run.replace(RESULT, ""):
        bad.append("the reproducibility step must test ${{ needs.build.result }} once and carry no other expression")
    else:
        # proven by running it: only the result `success` passes; failure, skipped and cancelled (and an empty result) fail
        def verdict(result):
            return subprocess.run(["bash", "-c", run.replace(RESULT, result)], capture_output=True, text=True).returncode
        if verdict("success") != 0:
            bad.append("the reproducibility step fails when the build call succeeded")
        for result in ("failure", "skipped", "cancelled", ""):
            if verdict(result) == 0:
                bad.append("the reproducibility step passes when the build call's result is %r" % result)
if "artifact-acceptance" in jobs:
    bad.append("scan.yml still has artifact-acceptance (REQ-CHAIN-006-AC10: its stage is gone; Check checks the Linux-only archive set)")
if os.path.exists(os.path.join(root, ".github/workflows/release-chain-pr.yml")):
    bad.append("release-chain-pr.yml still exists")
rel = yaml.load(open(os.path.join(root, ".github/workflows/release.yml")), Loader=yaml.BaseLoader)["jobs"]
if not {"rebuild-apk", "rebuild-assemble"} <= set(rel) or any(v.get("uses", "./.github/workflows/persona-uat.yml") != "./.github/workflows/persona-uat.yml" for v in rel.values()):
    bad.append("release.yml's Rebuild jobs (rebuild-apk, rebuild-assemble) are missing or release.yml calls a workflow file other than persona-uat.yml")
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}
case_scan() {
  local f="$work/scan-$1.yml"
  cp "$root/.github/workflows/scan.yml" "$f"
  if [ -n "$3" ]; then python3 - "$f" "$3" <<'PY'
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False)
PY
  fi
  if out=$(judge_scan "$f" 2>&1); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS scan:$1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL scan:$1 → $got, want $2 ($out)"; fi
}
case_scan real                   ok  ""
case_scan tags-dropped           bad "d['on']['push'].pop('tags')"
case_scan event-added            bad "d['on']['merge_group'] = ''"
case_scan second-build           bad "d['jobs']['build-b'] = dict(d['jobs']['build'])"
case_scan build-release-mode     bad "d['jobs']['build']['with'] = {'mode': 'release'}"
case_scan build-second-input     bad "d['jobs']['build']['with']['hostile'] = 'true'"
case_scan build-calls-stage      bad "d['jobs']['build']['uses'] = './.github/workflows/stage-build.yml'"
case_scan stage-image-back       bad "d['jobs']['assemble'] = {'needs': 'build', 'uses': './.github/workflows/stage-image.yml'}"
case_scan rebuild-job-back       bad "d['jobs']['rebuild'] = {'needs': 'build', 'uses': './.github/workflows/release.yml', 'with': {'mode': 'snapshot'}}"
case_scan rebuild-stage-back     bad "d['jobs']['rebuild'] = {'needs': 'build', 'uses': './.github/workflows/stage-reproducibility.yml', 'with': {'mode': 'snapshot'}}"
case_scan build-ceiling-id-token-gone bad "d['jobs']['build']['permissions'].pop('id-token')"
case_scan build-ceiling-attestations-added bad "d['jobs']['build']['permissions']['attestations'] = 'write'"
case_scan build-ceiling-issues-gone bad "d['jobs']['build']['permissions'].pop('issues')"
case_scan build-ceiling-widened  bad "d['jobs']['build']['permissions']['actions'] = 'write'"
case_scan build-ceiling-checks-write bad "d['jobs']['build']['permissions']['checks'] = 'write'"
case_scan build-has-if           bad "d['jobs']['build']['if'] = \"github.event_name == 'pull_request'\""
case_scan build-has-secrets      bad "d['jobs']['build']['secrets'] = 'inherit'"
case_scan build-has-needs        bad "d['jobs']['build']['needs'] = 'reproducibility'"
case_scan repro-if-always-only   bad "d['jobs']['reproducibility']['if'] = 'always()'"
case_scan repro-if-push-only     bad "d['jobs']['reproducibility']['if'] = \"github.event_name == 'push'\""
case_scan repro-if-always-pr     bad "d['jobs']['reproducibility']['if'] = \"always() && github.event_name == 'pull_request'\""
case_scan repro-if-pull-request-allowed bad "d['jobs']['reproducibility']['if'] = \"always() && (github.event_name == 'push' || github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' || github.event_name == 'pull_request')\""
case_scan repro-runs-on-schedule bad "d['jobs']['reproducibility']['if'] = \"always() && (github.event_name == 'push' || github.event_name == 'workflow_dispatch')\""
case_scan repro-if-removed       bad "d['jobs']['reproducibility'].pop('if')"
case_scan repro-if-success       bad "d['jobs']['reproducibility']['if'] = \"\${{ success() }}\""
case_scan repro-only-echoes      bad "d['jobs']['reproducibility']['steps'][0]['run'] = 'echo identical'"
case_scan repro-tests-rebuild    bad "s = d['jobs']['reproducibility']['steps'][0]; s['run'] = s['run'].replace('needs.build.result', 'needs.rebuild.result')"
case_scan repro-ignores-result   bad "s = d['jobs']['reproducibility']['steps'][0]; s['run'] += ' || true'"
case_scan repro-accepts-skipped  bad "s = d['jobs']['reproducibility']['steps'][0]; s['run'] = s['run'].replace('= \"success\" ]', '!= \"failure\" ]')"
case_scan repro-result-twice     bad "s = d['jobs']['reproducibility']['steps'][0]; s['run'] += '; echo \${{ needs.build.result }}'"
case_scan repro-extra-expression bad "s = d['jobs']['reproducibility']['steps'][0]; s['run'] += '; echo \${{ github.sha }}'"
case_scan repro-renamed          bad "d['jobs']['reproducibility']['name'] = 'reproducible'"
case_scan repro-widened          bad "d['jobs']['reproducibility']['permissions'] = {'contents': 'read', 'packages': 'write'}"
case_scan repro-not-after-build  bad "d['jobs']['reproducibility']['needs'] = 'rebuild'"
case_scan pr-types-closed        bad "d['on']['pull_request'] = {'types': ['closed']}"
case_scan pr-branches-ignore     bad "d['on']['pull_request'] = {'branches-ignore': ['main']}"
case_scan pr-paths               bad "d['on']['pull_request'] = {'paths': ['never/**']}"
case_scan compare-step-off       bad "d['jobs']['reproducibility']['steps'][0]['if'] = '\${{ false }}'"
case_scan step-continue-on-error  bad "d['jobs']['reproducibility']['steps'][0]['continue-on-error'] = 'true'"
case_scan job-continue-on-error   bad "d['jobs']['reproducibility']['continue-on-error'] = 'true'"
case_scan build-coe               bad "d['jobs']['build']['continue-on-error'] = 'true'"
case_scan repro-matrix            bad "d['jobs']['reproducibility']['strategy'] = {'matrix': {'x': ['1']}}"
case_scan defaults-shell-true    bad "d['defaults'] = {'run': {'shell': 'true {0}'}}"
case_scan workflow-token-write   bad "d['permissions']['contents'] = 'write'"
case_scan workflow-env-path      bad "d['env'] = {'PATH': '/tmp/evil:/usr/bin:/bin'}"
case_scan repro-self-hosted      bad "d['jobs']['reproducibility']['runs-on'] = 'self-hosted'"

# ---------------------------------------------------------------------------------------------------------------------
# REQ-REL-008-AC1 (owner RATIFIED Oct 2; amended by the owner rule workflow-grouped-by-purpose, Nov 13): the workflow directory holds exactly the 15 ratified files and
# nothing else, so no workflow sprawls. The release is the one file release.yml: no stage-*.yml file exists. persona-uat.yml holds the persona UAT jobs (one purpose);
# codeql.yml is deleted in v0.4 (its job is a step of ci.yml).
ratified="acceptance.yml agent-review-gate.yml auditor.yml ci.yml dependabot-auto-merge.yml
dependabot-reviewer.yml full-suite.yml go-freshness.yml main-candidate-rescan.yml persona-uat.yml release.yml reserved-branch-guard.yml scan.yml
scorecard.yml supply-chain.yml"
judge_set() {  # $1: the directory's entries as a JSON list (every entry, not only *.yml)
  python3 - "$1" "$ratified" <<'PY'
import json, sys
got, want = json.loads(sys.argv[1]), sys.argv[2].split()
if len(want) != 15:
    print("the ratified list is not 15 files (owner rule workflow-grouped-by-purpose, Nov 13)")
    sys.exit(1)
odd = [n for n in got if "\n" in n or "/" in n]
extra, missing = sorted(set(got) - set(want)), sorted(set(want) - set(got))
stage = sorted(n for n in got if n.startswith("stage-"))
if odd or extra or missing or stage or len(got) != len(set(got)):
    print("extra: %s missing: %s odd names: %s stage files: %s (the list is REQ-REL-008-AC1: 15 files, no stage-*.yml, "
          "owner rule workflow-grouped-by-purpose of Nov 13)" % (extra, missing, odd, stage)); sys.exit(1)
print("ok")
PY
}
case_set() {
  if out=$(judge_set "$3"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS set:$1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL set:$1 → $got, want $2 ($out)"; fi
}
case_cites() { # case_cites NAME SET: the refusal names the owner rule workflow-grouped-by-purpose and its date (Nov 13)
  out=$(judge_set "$2") || true
  if [[ "$out" == *"workflow-grouped-by-purpose"* && "$out" == *"Nov 13"* ]]; then pass=$((pass+1)); echo "PASS cites:$1 ($out)"
  else failn=$((failn+1)); echo "FAIL cites:$1 → the refusal does not name the owner rule workflow-grouped-by-purpose and Nov 13 ($out)"; fi
}
# every entry of the directory, unfiltered: a non-YAML file or a name with a newline is a difference (Codex #162 pin, R78-B3)
real_set=$(python3 -c 'import json, os, sys; print(json.dumps(sorted(os.listdir(sys.argv[1]))))' "$root/.github/workflows")
edit_set() { python3 -c 'import json, sys; s = json.loads(sys.argv[1]); exec(sys.argv[2]); print(json.dumps(s))' "$real_set" "$1"; }
case_set real          ok  "$real_set"
case_set a-new-file    bad "$(edit_set 's.append("sprawl.yml")')"
case_set a-third-new-file bad "$(edit_set 's.append("stage-extra.yml")')"
case_cites a-third-new-file "$(edit_set 's.append("stage-extra.yml")')"
case_set a-non-yaml    bad "$(edit_set 's.append("README.txt")')"
case_set one-missing   bad "$(edit_set 's.remove("go-freshness.yml")')"
case_set newline-name  bad "$(edit_set 's.remove("go-freshness.yml"); s.remove("scorecard.yml"); s.append("go-freshness.yml\nscorecard.yml")')"
case_set codeql-back bad "$(edit_set 's.append("codeql.yml")')"
case_set ci-missing bad "$(edit_set 's.remove("ci.yml")')"
case_set persona-uat-missing bad "$(edit_set 's.remove("persona-uat.yml")')"
case_set full-suite-missing bad "$(edit_set 's.remove("full-suite.yml")')"
case_set back-to-old   bad "$(edit_set 's.remove("acceptance.yml"); s.append("acceptance-gradle.yml")')"
for stage in stage-build.yml stage-sign.yml stage-verify.yml stage-promote.yml stage-reproducibility.yml; do
  case_set "$stage-back" bad "$(edit_set "s.append('$stage')")"
  case_cites "$stage-back" "$(edit_set "s.append('$stage')")"
done
# the five stage files are all gone from the real directory
for stage in stage-build.yml stage-sign.yml stage-verify.yml stage-promote.yml stage-reproducibility.yml; do
  if [ -e "$root/.github/workflows/$stage" ]; then echo "FAIL: $stage still exists"; failn=$((failn+1)); else pass=$((pass+1)); echo "PASS no $stage"; fi
done

# ---------------------------------------------------------------------------------------------------------------------
# PR concurrency (advisor, Oct 22: superseded pull-request runs starved the merge train). ci, scan, supply-chain and acceptance each carry ONE
# top-level concurrency block: a pull request's FIRST run attempt of a workflow shares a group with that pull request's other first attempts, so a newer push cancels its older
# run; NOTHING ELSE is ever cancelled or replaced: every other run (a re-run of any head, a push to main, a tag, a schedule, a manual dispatch, a workflow_call, a merge_group)
# gets a group of its own per run and attempt. The prefix is a literal per workflow (not github.workflow), so no workflow name can collide with another's group. Supply-chain's
# daily-audit job keeps its own job-level group; no other job has one. A duplicate YAML key anywhere is refused (GitHub rejects it, so a required check would never run).
judge_conc() {  # $1: a workflow file, $2: its key (ci scan supply-chain acceptance)
  python3 - "$1" "$2" <<'PY'
import sys, yaml
text = open(sys.argv[1]).read()
key = sys.argv[2]
bad = []
dups = []
def walk(n, path):
    if isinstance(n, yaml.MappingNode):
        seen = set()
        for k, v in n.value:
            kk = k.value if isinstance(k, yaml.ScalarNode) else None
            if kk in seen:
                dups.append(path + "/" + str(kk))
            seen.add(kk)
            walk(v, path + "/" + str(kk))
    elif isinstance(n, yaml.SequenceNode):
        for i, v in enumerate(n.value):
            walk(v, path + "/" + str(i))
walk(yaml.compose(text, Loader=yaml.BaseLoader), "")
if dups:
    bad.append("duplicate YAML key(s): " + ", ".join(dups[:5]))
d = yaml.load(text, Loader=yaml.BaseLoader)
pfx = key
if key == "ci":   # v0.4 (C9): one group per ref; only develop, main, release/* and hotfix/* runs are never cancelled
    grp = "ci-${{ github.ref }}"
    cancel = "${{ github.ref_name != 'develop' && github.ref_name != 'main' && !startsWith(github.ref_name, 'release/') && !startsWith(github.ref_name, 'hotfix/') }}"
else:
    cancel = "${{ github.event_name == 'pull_request' }}"
grp = grp if key == "ci" else "${{ github.event_name == 'pull_request' && github.run_attempt == '1' && format('%s-pr-{0}', github.event.pull_request.number) || format('%s-{0}-{1}', github.run_id, github.run_attempt) }}" % (pfx, pfx)
want = {"group": grp, "cancel-in-progress": cancel}
if d.get("concurrency") != want:
    bad.append("%s's top-level concurrency is not the reviewed block: %s" % (key, d.get("concurrency")))
jobs = d.get("jobs") or {}
for jid, j in jobs.items():
    c = j.get("concurrency")
    if key == "supply-chain" and jid == "daily-audit":
        if c != {"group": "supply-chain-daily", "cancel-in-progress": "false"}:
            bad.append("supply-chain daily-audit's own group changed: %s" % c)
    elif c:
        bad.append("job %s carries a concurrency setting: %s" % (jid, c))
if key == "supply-chain" and "daily-audit" not in jobs:
    bad.append("supply-chain lost its daily-audit job")
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}
case_conc() {  # name want key edit   (edit: python on the parsed workflow d; empty = the real file)
  local k="$3" f="$work/conc-$1.yml"
  cp "$root/.github/workflows/$k.yml" "$f"
  if [ -n "$4" ]; then python3 - "$f" "$4" <<'PY' || true   # a mutation that cannot apply leaves the file as it is
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False, width=10000)
PY
  fi
  if out=$(judge_conc "$f" "$k"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS conc:$1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL conc:$1 → $got, want $2 ($out)"; fi
}
case_conc_raw() {  # name want key python-on-the-text (a string edit of the raw file: duplicate keys cannot survive a parse)
  local k="$3" f="$work/conc-$1.yml"
  cp "$root/.github/workflows/$k.yml" "$f"
  python3 - "$f" "$4" <<'PY'
import sys
p, edit = sys.argv[1], sys.argv[2]
t = open(p).read()
exec(edit)
open(p, "w").write(t)
PY
  if out=$(judge_conc "$f" "$k"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS conc:$1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL conc:$1 → $got, want $2 ($out)"; fi
}
for k in scan supply-chain acceptance; do
  case_conc "$k-real"                 ok  "$k" ""
  case_conc "$k-missing"              bad "$k" "d.pop('concurrency', None)"
  case_conc "$k-cancels-every-event"  bad "$k" "d['concurrency']['cancel-in-progress'] = 'true'"
  case_conc "$k-not-main-only"        bad "$k" "d['concurrency']['cancel-in-progress'] = \"\${{ github.ref != 'refs/heads/main' }}\""
  case_conc "$k-shared-ref-group"     bad "$k" "d['concurrency']['group'] = '\${{ github.workflow }}-\${{ github.event.pull_request.number || github.ref }}'"
  case_conc "$k-fixed-group"          bad "$k" "d['concurrency']['group'] = '$k'"
  case_conc "$k-never-cancels"        bad "$k" "d['concurrency']['cancel-in-progress'] = 'false'"
  case_conc "$k-rerun-shares-group"   bad "$k" "d['concurrency']['group'] = d['concurrency']['group'].replace(\" && github.run_attempt == '1'\", '')"
  case_conc "$k-workflow-name-prefix" bad "$k" "d['concurrency']['group'] = d['concurrency']['group'].replace(\"'$k-pr-{0}', \", \"'{0}-pr-{1}', github.workflow, \").replace(\"'$k-{0}-{1}', \", \"'{0}-{1}-{2}', github.workflow, \")"
  case_conc "$k-other-workflows-prefix" bad "$k" "d['concurrency']['group'] = d['concurrency']['group'].replace('$k-', 'other-')"
  case_conc "$k-job-level-added"      bad "$k" "list(d['jobs'].values())[0]['concurrency'] = {'group': 'x', 'cancel-in-progress': 'true'}"
  case_conc_raw "$k-duplicate-key"    bad "$k" "t = t.replace('\nconcurrency:\n', '\nconcurrency: {group: shared, cancel-in-progress: true}\nconcurrency:\n', 1)"
done
case_conc ci-real                 ok  ci ""
case_conc ci-missing              bad ci "d.pop('concurrency', None)"
case_conc ci-cancels-every-ref    bad ci "d['concurrency']['cancel-in-progress'] = 'true'"
case_conc ci-never-cancels        bad ci "d['concurrency']['cancel-in-progress'] = 'false'"
case_conc ci-cancels-develop      bad ci "d['concurrency']['cancel-in-progress'] = d['concurrency']['cancel-in-progress'].replace(\"github.ref_name != 'develop' && \", '')"
case_conc ci-cancels-hotfix       bad ci "d['concurrency']['cancel-in-progress'] = d['concurrency']['cancel-in-progress'].replace(\" && !startsWith(github.ref_name, 'hotfix/')\", '')"
case_conc ci-run-group            bad ci "d['concurrency']['group'] = 'ci-\${{ github.run_id }}'"
case_conc ci-fixed-group          bad ci "d['concurrency']['group'] = 'ci'"
case_conc ci-other-prefix         bad ci "d['concurrency']['group'] = 'other-\${{ github.ref }}'"
case_conc ci-job-level-added      bad ci "list(d['jobs'].values())[0]['concurrency'] = {'group': 'x', 'cancel-in-progress': 'true'}"
case_conc_raw ci-duplicate-key    bad ci "t = t.replace('\nconcurrency:\n', '\nconcurrency: {group: shared, cancel-in-progress: true}\nconcurrency:\n', 1)"
case_conc supply-chain-daily-group-dropped bad supply-chain "d['jobs']['daily-audit'].pop('concurrency')"
case_conc supply-chain-daily-cancels bad supply-chain "d['jobs']['daily-audit']['concurrency']['cancel-in-progress'] = 'true'"
case_conc ci-live-test-group-back bad ci "d['jobs']['ci']['concurrency'] = {'group': 'vex-live-test', 'cancel-in-progress': 'false'}"

# REQ-UAT-001-AC6 (owner decision: persona tests run only at code promotion, never on a timer): no workflow file has the Monday persona cron, and persona-uat.yml has no
# `schedule` trigger of any kind (its only trigger is workflow_call).
judge_persona_cron() {  # $1: a directory of workflow files
  python3 - "$1" <<'PY'
import glob, os, sys, yaml
bad = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.y*ml"))):
    w = yaml.load(open(f), Loader=yaml.BaseLoader) or {}
    on = w.get("on") if isinstance(w.get("on"), dict) else {}
    name = os.path.basename(f)
    sch = on.get("schedule")
    if "43 6 * * 1" in [c.get("cron") for c in (sch or []) if isinstance(c, dict)]:
        bad.append("%s has the Monday persona cron: no file has a persona cron any more" % name)
    if name == "persona-uat.yml" and "schedule" in on:
        bad.append("persona-uat.yml has a schedule trigger: the persona tests run only at code promotion, never on a timer")
    if name == "persona-uat.yml" and sorted(on) != ["workflow_call"]:
        bad.append("persona-uat.yml's only trigger is not workflow_call: %s" % sorted(on))
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}
case_cron() {  # case_cron NAME want FILE EDIT
  local t="$work/cron-$1"; rm -rf "$t"; mkdir -p "$t"; cp "$root"/.github/workflows/*.y*ml "$t/"
  if [ -n "${4:-}" ]; then python3 - "$t/$3" "$4" <<'PY'
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False, width=100000)
PY
  fi
  if out=$(judge_persona_cron "$t"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS cron:$1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL cron:$1 → $got, want $2 ($out)"; fi
}
case_cron real                       ok  "" ""
case_cron persona-gets-the-cron-back bad persona-uat.yml "d['on']['schedule'] = [{'cron': '43 6 * * 1'}]"
case_cron persona-gets-any-cron      bad persona-uat.yml "d['on']['schedule'] = [{'cron': '5 4 * * *'}]"
case_cron persona-gets-empty-schedule bad persona-uat.yml "d['on']['schedule'] = []"
case_cron persona-gets-dispatch      bad persona-uat.yml "d['on']['workflow_dispatch'] = ''"
case_cron freshness-gets-the-cron    bad go-freshness.yml "d['on']['schedule'].append({'cron': '43 6 * * 1'})"
case_cron release-gets-the-cron      bad release.yml "d['on']['schedule'].append({'cron': '43 6 * * 1'})"
case_cron ci-gets-the-cron           bad ci.yml "d['on']['schedule'] = [{'cron': '43 6 * * 1'}]"

# The fixer is retired (row 76): no job in ci.yml dispatches it.
if grep -q "drift-fixer-dispatch" "$root/.github/workflows/ci.yml"; then
  echo "FAIL: ci.yml holds the retired drift-fixer-dispatch job"; failn=$((failn+1))
else echo "ok: ci.yml has no drift-fixer-dispatch job"; pass=$((pass+1)); fi

echo "workflow-consolidation: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
