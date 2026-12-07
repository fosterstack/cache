#!/usr/bin/env bash
# proves: REQ-REFRESH-001-AC5
# proves: REQ-REFRESH-001-AC15
# proves: REQ-REFRESH-001-AC24
# proves: REQ-REFRESH-001-AC25
# proves: REQ-REFRESH-001-AC26
# proves: REQ-REFRESH-001-AC27
# proves: REQ-REFRESH-001-AC28
# proves: REQ-REFRESH-001-AC29
# proves: REQ-REFRESH-001-AC30
# proves: REQ-REFRESH-001-AC31
# proves: REQ-REFRESH-001-AC34
# proves: REQ-REFRESH-001-AC44
# proves: REQ-UAT-001-AC6
# wolfi-refresh.yml is the daily refresh of the build inputs (it took the refresh job over from go-freshness.yml, which v0.4 retired with its Go check).
# It runs one job, `refresh`, in the main-only agent environment, on a daily schedule or by hand and on nothing else. It looks for an open
# refresh pull request first and stops with success when there is one; otherwise it installs the pinned tools, logs in to our registry with its
# own token, runs .github/scripts/refresh.sh once, and when files changed pushes a branch feature/wolfi-refresh-<date>, makes ONE commit through
# the GraphQL API (GitHub signs it), checks it is verified and opens a pull request into develop. Only that last step gets the auditor App's token.
# The job never merges, never arms auto-merge, never names a merge type, never approves and never pushes anywhere but its own branch.
# The real workflow must pass; each mutated copy must be caught. The judge reads steps by what they run, never by their names.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
judge() { python3 - "$1" "${2:-$root}" "${3:-t}" <<'PY'
import glob, json, os, sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
tree, kind = sys.argv[2], sys.argv[3]
bad = []
summary = None
# Repository-wide: the jobs that may reach the agent environment, the App's secrets, the token action, every secret (toJSON) or inherited
# secrets are exactly these (or fewer: other work may delete one); a new consumer must come through review and be listed here.
ALLOWED = {("auditor.yml", "audit"), ("auditor.yml", "panel-probe"),
           ("wolfi-refresh.yml", "refresh"), ("main-candidate-rescan.yml", "panel-scout"),
           ("main-candidate-rescan.yml", "panel-google"),
           # the records sweep, moved from the removed dependabot-reviewer.yml with the same power: records sweep, schedule only,
           # default branch, contents write on this repository
           ("auditor.yml", "vendor-records"),
           ("release.yml", "merge"), ("release.yml", "cut"),
           # scans in the environment agent because Google is reached only through the workload identity from main and the
           # environment agent (docs/ratify/2026-10-02-scanner-panel-rules.md rule 2; docs/ratify/2026-12-06-scanners-by-stage.md;
           # REQ-REL-017-AC18)
           ("release.yml", "scan"), ("promote.yml", "cut")}
def text_of(o):     # the raw strings (keys and values): json.dumps would escape tabs and newlines
    if isinstance(o, dict):
        return " ".join(text_of(k) + " " + text_of(v) for k, v in o.items())
    if isinstance(o, list):
        return " ".join(text_of(x) for x in o)
    return str(o)
found = set()
files = sorted(glob.glob(os.path.join(tree, ".github/workflows/*.y*ml")))
loaded = {f: (d if os.path.basename(f) == "wolfi-refresh.yml" else yaml.load(open(f), Loader=yaml.CBaseLoader if hasattr(yaml, "CBaseLoader") else yaml.BaseLoader))
          for f in files}   # the judged copy stands in for the real wolfi-refresh.yml
for f in files:
    name = os.path.basename(f)
    w = loaded[f]
    wf_text = " " + text_of({k: (w or {}).get(k) for k in ("env", "defaults")})
    for j, v in ((w or {}).get("jobs") or {}).items():
        t = text_of(v) + wf_text + " " + json.dumps(v)
        env = v.get("environment")
        env_name = env.get("name") if isinstance(env, dict) else env
        low = t.lower()
        squeezed = "".join(low.split())
        if (isinstance(env_name, str) and env_name.strip().lower() == "agent") or (isinstance(env_name, str) and "${{" in env_name) \
                or "auditor_app" in low or "create-github-app-token" in t or "tojson(secrets)" in squeezed or "secrets[" in squeezed \
                or v.get("secrets") == "inherit":
            found.add((name, j))
if not found <= ALLOWED:
    bad.append("the App's credential consumers changed: added %s" % sorted(found - ALLOWED))
if ("wolfi-refresh.yml", "refresh") not in found:
    bad.append("AC31: the refresh job is not listed as a consumer of the auditor App's credential")
# AC24: one workflow, one job
names = [os.path.basename(f) for f in files]
if "wolfi-refresh.yml" not in names:
    bad.append("AC24: .github/workflows/wolfi-refresh.yml is missing")
for f in files:
    n = os.path.basename(f)
    if n == "wolfi-refresh.yml":
        continue
    other = loaded[f] or {}
    if "refresh" in (other.get("jobs") or {}):
        bad.append("AC24: %s has a refresh job: the refresh job lives in wolfi-refresh.yml alone" % n)
    if "archive-push.sh" in open(f).read():
        bad.append("AC27: %s calls archive-push.sh: only refresh.sh does" % n)
if d.get("name") != "Wolfi refresh":
    bad.append("AC24: the workflow is not named Wolfi refresh: %s" % d.get("name"))
jobs = d.get("jobs") or {}
if sorted(jobs) != ["refresh"]:
    bad.append("AC24/AC31: the jobs of wolfi-refresh.yml are not exactly refresh: %s" % sorted(jobs))
R = jobs.get("refresh") or {}
steps = R.get("steps") or []
# AC25: triggers
trig = d.get("on") or d.get(True) or {}
if sorted(trig) != ["schedule", "workflow_dispatch"]:
    bad.append("AC25: the triggers are not schedule and workflow_dispatch only: %s" % sorted(trig))
sched = trig.get("schedule") if isinstance(trig, dict) else None
cron = sched[0].get("cron", "").split() if isinstance(sched, list) and len(sched) == 1 and isinstance(sched[0], dict) else []
if len(cron) != 5 or not (cron[0].isdigit() and cron[1].isdigit()) or cron[2:] != ["*", "*", "*"]:
    bad.append("AC25: the schedule is not exactly one daily cron: %s" % sched)
if d.get("env") or d.get("defaults"):
    bad.append("a workflow-level env or defaults reaches the privileged job")
if d.get("permissions") != {"contents": "read"}:
    bad.append("AC28: the top-level permissions are not contents: read: %s" % d.get("permissions"))
# AC28: the job's own token, the environment
if R.get("permissions") != {"contents": "read", "packages": "write", "pull-requests": "read"}:
    bad.append("AC28: the job's own token is not exactly contents: read, packages: write, pull-requests: read: %s" % R.get("permissions"))
env = R.get("environment")
if (env.get("name") if isinstance(env, dict) else env) != "agent":
    bad.append("AC28: the refresh job is not in the main-only agent environment")
# AC25 / W8: one run at a time (the block may sit on the job or on the workflow)
conc = [c for c in (R.get("concurrency"), d.get("concurrency")) if c is not None]
if not conc or any(not isinstance(c, dict) or c.get("group") != "wolfi-refresh" or str(c.get("cancel-in-progress")).lower() != "false"
                   or sorted(c) != ["cancel-in-progress", "group"] for c in conc):
    bad.append("AC25: the runs are not serialized (concurrency group wolfi-refresh, cancel-in-progress false): %s" % conc)
# W7 / AC30: nothing is allowed to continue past a failure, and no later step runs after one
if str(R.get("continue-on-error", "false")).lower() != "false" or [s for s in steps if str(s.get("continue-on-error", "false")).lower() not in ("false", "")]:
    bad.append("AC30: the job or a step is allowed to continue on error")
for s in steps:
    cond = "".join(str(s.get("if", "")).lower().split())
    if "always(" in cond or "failure(" in cond or "cancelled(" in cond:
        bad.append("AC30: a step runs after a failure (%s)" % s.get("if"))
runs = [str(s.get("run", "")) for s in steps]
alltext = "\n".join(runs)
def idx(sub):
    return [k for k, r in enumerate(runs) if sub in r]
# the checkout
co = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
if not co or any((c.get("with") or {}).get("persist-credentials") != "false" for c in co):
    bad.append("AC28: a checkout keeps a credential")
if not co or any((c.get("with") or {}).get("ref") != "develop" for c in co):
    bad.append("AC25: a checkout does not name develop (scheduled runs use the default branch)")
# the App token: minted exactly as the auditor scopes it, handed to one step only
want = {"app-id": "${{ secrets.AUDITOR_APP_ID }}", "private-key": "${{ secrets.AUDITOR_APP_PRIVATE_KEY }}",
        "repositories": "cache", "permission-contents": "write", "permission-pull-requests": "write"}
mint = [s for s in steps if str(s.get("uses", "")).startswith("actions/create-github-app-token@")]
if len(mint) != 1 or mint[0].get("with") != want or mint[0].get("id") != "app-token":
    bad.append("AC28: the App token is not minted exactly as the auditor scopes it: %s" % [s.get("with") for s in mint])
users = [k for k, s in enumerate(steps) if "steps.app-token.outputs.token" in str(s)]
if len(users) != 1 or "gh pr create" not in runs[users[0]]:
    bad.append("AC28: the App token does not reach exactly the one step that opens the pull request: %s" % users)
mk = users[0] if len(users) == 1 else -1
# AC27: the workflow never calls the archive tools itself
if "archive-push.sh" in alltext or "archive-pull.sh" in alltext:
    bad.append("AC27: the workflow calls archive-push.sh or archive-pull.sh (refresh.sh does)")
# W4: the tools, the login, the one refresh.sh call
inst = {n: idx(n) for n in ("bin/install-build-tools.sh apko", "bin/install-scanner.sh go")}
if "crane" in alltext or "aws-cli" in alltext:
    bad.append("R5: the workflow names crane or the aws CLI: it uses the runner's skopeo")
for n, k in inst.items():
    if not k:
        bad.append("AC44: %s is not run" % n)
if "curl " in alltext or "wget " in alltext or any(str(s.get("uses", "")).startswith("actions/setup-go@") for s in steps):
    bad.append("AC44: a tool is installed by hand with curl or wget, or by a floating action")
login = [k for k, r in enumerate(runs) if "skopeo login ghcr.io" in r]
if len(login) != 1 or "github.token" not in str(steps[login[0]].get("env")) or "steps.app-token" in str(steps[login[0]]):
    bad.append("AC44: the registry login is not done once with the job's own token, handed in through env:")
elif "${{" in runs[login[0]] or '--username "$GITHUB_ACTOR"' not in runs[login[0]] or "--password-stdin" not in runs[login[0]]:
    bad.append("R5: the login is not `skopeo login ghcr.io --username \"$GITHUB_ACTOR\" --password-stdin` "
               "with the token only in env (never in the script text)")
calls = idx(".github/scripts/refresh.sh")
if len(calls) != 1 or alltext.count(".github/scripts/refresh.sh") != 1:
    bad.append("AC44: refresh.sh is not run exactly once")
    ri = -1
else:
    ri = calls[0]
    line = [l for l in runs[ri].split("\n") if ".github/scripts/refresh.sh" in l][0]
    words = line.split()
    if "--go-root" not in words or words.index("--go-root") + 1 >= len(words) or "--summary" not in words or words.index("--summary") + 1 >= len(words) \
            or "--repo-dir" not in words:
        bad.append("AC44: refresh.sh is not run with --repo-dir, --go-root and --summary: %s" % line.strip())
        summary = None
    else:
        summary = words[words.index("--summary") + 1]
    if "||" in line or line.strip().startswith("if !") or "set +e" in alltext or "go env" in alltext:
        bad.append("AC30: the refresh.sh call can be swallowed (|| , if !, set +e) or asks `go env`")
    if len(login) == 1 and not (login[0] < ri):
        bad.append("AC44: the registry login does not come before refresh.sh")
    for n, k in inst.items():
        if k and not (k[0] < ri):
            bad.append("AC44: %s does not come before refresh.sh" % n)
    if mk != -1 and not mk > ri:
        bad.append("AC29: the pull request step does not come after refresh.sh")
    if mint and mk != -1 and steps.index(mint[0]) > mk:
        bad.append("AC28: the App token is minted after the step that uses it")
# W3 / AC15: an open refresh pull request stops the run with success, before anything is installed or stored; an unreadable list fails the job
look = idx("gh pr list")
if len(look) != 1 or alltext.count("gh pr list") != 1:
    bad.append("AC15: the open pull requests are not looked up exactly once (gh pr list)")
else:
    j = look[0]; lt = runs[j]
    if "feature/wolfi-refresh-" not in lt or "--state open" not in lt or "--limit" not in lt or "GITHUB_STEP_SUMMARY" not in lt or "number" not in lt:
        bad.append("AC15: the lookup does not ask for open pull requests on feature/wolfi-refresh- branches, with a limit, and write the number to the job summary")
    if "isCrossRepository" not in lt or lt.count("isCrossRepository") < 2 or not any(m in lt for m in ("isCrossRepository|not", "isCrossRepository | not", "isCrossRepository==false", "isCrossRepository == false", "isCrossRepository|not", "!.isCrossRepository", "isCrossRepository) | not", "isCrossRepository)|not")):
        bad.append("AC15/AC44: the lookup does not request isCrossRepository and filter out pull requests from other repositories")
    if "pipefail" not in lt or any("||" in l for l in lt.split("\n") if "gh pr list" in l) or str(steps[j].get("continue-on-error", "false")).lower() != "false":
        bad.append("AC15: an unreadable list does not fail the job (no pipefail, || on the lookup, or continue-on-error)")
    if ri != -1:
        if j > ri:
            bad.append("AC15: the lookup comes after refresh.sh")
        elif j == ri:
            if not lt.index("gh pr list") < lt.index(".github/scripts/refresh.sh") or "exit 0" not in lt[lt.index("gh pr list"):lt.index(".github/scripts/refresh.sh")]:
                bad.append("AC15: the lookup shares the refresh step but does not end it with success before refresh.sh")
        else:
            sid = steps[j].get("id")
            later = [s for s in steps[j + 1:] if not str(s.get("uses", "")).startswith("actions/checkout@")]
            if not sid or any("steps.%s." % sid not in str(s.get("if", "")) for s in later):
                bad.append("AC15: a step after the lookup is not skipped when an open pull request was found")
# W5: nothing changed -> the job ends; otherwise branch, one commit through the API, verified, a pull request into develop
if mk != -1:
    ct = runs[mk]
    por = idx("git status --porcelain")
    guard_ok = False
    if por:
        p = por[0]
        if p == mk and "gh api graphql" in ct:
            at = ct.index("git status --porcelain")
            guard_ok = at < ct.index("gh api graphql") and "exit 0" in ct[at:ct.index("gh api graphql")]
        elif p < mk and steps[p].get("id") and "steps.%s." % steps[p].get("id") in str(steps[mk].get("if", "")) and (ri == -1 or p > ri):
            guard_ok = True
    if not guard_ok:
        bad.append("AC29: the job does not end, before any branch or commit, when git status --porcelain shows no change")
    if "feature/wolfi-refresh-" not in ct or "date -u" not in ct:
        bad.append("AC29: the branch is not named feature/wolfi-refresh-<date from date -u>")
    dl = [l for l in ct.split("\n") if "date -u" in l]
    if not dl or not all(("%S" in l or "%T" in l or "%s" in l) and ("%H" in l or "%T" in l or "%s" in l) for l in dl):
        bad.append("AC5/AC29/AC44: the branch name does not carry the UTC date and time to the second (a rerun on the same day meets an earlier branch)")
    if "python3 -I -B .github/scripts/refresh.py commit-input" not in ct or ct.count("gh api graphql") != 1 or "--input" not in ct:
        bad.append("AC34: the one commit is not made by gh api graphql from refresh.py commit-input (python3 -I -B)")
    if "verified" not in ct:
        bad.append("AC34: the commit is not checked for a verified signature before the pull request")
    pushes = [l for r in runs for l in r.split("\n") if "git push" in l]
    if not pushes or not any("HEAD" in l for l in pushes) and "rev-parse HEAD" not in ct:
        bad.append("AC34: the branch is not created at the checked-out commit")
    for l in pushes:
        words = l.replace('"', " ").replace("'", " ").replace(":", " ").replace("/", " ").split()
        if "main" in words or "develop" in words or ("feature/wolfi-refresh-" not in l and "$" not in l):
            bad.append("AC29: a push goes somewhere but a feature/wolfi-refresh- branch: %s" % l.strip())
    pc = [l for l in ct.split("\n") if "gh pr create" in l]
    cont = ct[ct.index("gh pr create"):] if "gh pr create" in ct else ""
    if ct.count("gh pr create") != 1 or "--base develop" not in cont or "--head" not in cont \
            or (summary is not None and "--body-file %s" % summary not in cont and '--body-file "%s"' % summary.strip('"') not in cont):
        bad.append("AC29: the pull request is not one gh pr create into develop on the branch, whose body is the summary file")
    if not any(m in ct for m in ("--delete", "refs/heads/$", "-X DELETE", "--method DELETE", ":refs/heads")) or "exit 1" not in ct:
        bad.append("AC34: a failed commit or pull request does not delete the branch and fail the job")
# W6: never merges, never arms auto-merge, never names a merge type, never approves
for w in ("gh pr merge", "--auto", "--admin", "--squash", "--rebase", "--merge", "merge-method", "mergePullRequest", "enablePullRequestAutoMerge",
          "gh pr review", "--approve", "approvePullRequest"):
    if w in alltext:
        bad.append("AC29: the job merges, arms auto-merge, names a merge type or approves (%s)" % w)
# REQ-UAT-001-AC6: no file has the weekly persona cron, persona-uat.yml has no schedule
for f in files:
    w_ = loaded[f] or {}
    on_ = w_.get("on") if isinstance(w_.get("on"), dict) else {}
    if "43 6 * * 1" in [c.get("cron") for c in (on_.get("schedule") or []) if isinstance(c, dict)]:
        bad.append("AC25: %s has the Monday persona cron: no file has a persona cron any more" % os.path.basename(f))
    if os.path.basename(f) == "persona-uat.yml" and "schedule" in on_:
        bad.append("AC25: persona-uat.yml has a schedule trigger: the persona tests run only at code promotion, never on a timer")
# AC31: every action reference is a commit digest; a comment names the exact version (the loader drops comments: a re-dumped copy is judged on the digest only)
for label, path, need_comment in (("judged copy", sys.argv[1], kind == "t"), ("tree file", os.path.join(tree, ".github/workflows/wolfi-refresh.yml"), False)):
    if not os.path.exists(path):
        continue
    for line in open(path).read().splitlines():
        if line.lstrip().startswith("#") or "uses:" not in line:
            continue
        ref = line.split("uses:", 1)[1].split("#", 1)[0].strip().strip("\"'")
        sha = ref.split("@", 1)[1] if "@" in ref else ""
        if len(sha) != 40 or any(c not in "0123456789abcdef" for c in sha):
            bad.append("AC31: an action reference (%s) is not a commit digest: %s" % (label, line.strip()))
        elif need_comment:
            tag = line.split("#", 1)[1].strip().split()[0] if "#" in line else ""
            parts = tag[1:].split(".")
            if not tag.startswith("v") or len(parts) != 3 or not all(p.isdigit() for p in parts):
                bad.append("AC31: an action reference (%s) has no exact version comment: %s" % (label, line.strip()))
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}
# case_ NAME EXPECT KIND EDIT [TREE]: KIND y edits the parsed workflow with the python EDIT (comments are lost), t replaces text in it (old|new)
case_() {
  local f="$work/$1.yml" t="${5:-$root}" out got
  cp "$root/.github/workflows/wolfi-refresh.yml" "$f"
  if [ -n "$4" ]; then
    if [ "$3" = y ]; then
      if ! out=$(python3 - "$f" "$4" <<'PY' 2>&1
import sys, yaml
class Skip(Exception): pass
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
R = d["jobs"]["refresh"]; ST = R["steps"]
def S(sub):       # the first step whose script holds sub
    for s in ST:
        if sub in str(s.get("run", "")):
            return s
    raise Skip("no step runs " + sub)
def rep(sub, a, b):     # in the step that holds sub, replace a with b
    s = S(sub)
    if a not in s["run"]:
        raise Skip(a + " is not in that step")
    s["run"] = s["run"].replace(a, b)
def addline(sub, a, extra):       # append extra to every line of that step holding a
    s = S(sub)
    if a not in s["run"]:
        raise Skip(a + " is not in that step")
    s["run"] = "\n".join(l + extra if a in l else l for l in s["run"].split("\n"))
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False, width=100000)
PY
      ); then
        case $out in *Skip*) echo "SKIP $1 (the mutation does not apply to this form: ${out##*Skip: })"; return;; esac
        failn=$((failn+1)); echo "FAIL $1 -> the mutation itself failed: $out"; return
      fi
    else
      if ! out=$(python3 - "$f" "$4" <<'PY' 2>&1
import sys
p, edit = sys.argv[1], sys.argv[2]
lines = open(p).read().split("\n")
uses = [k for k, l in enumerate(lines) if "uses:" in l and not l.lstrip().startswith("#") and "actions/" in l]
if not uses:
    print("Skip: no action reference"); sys.exit(1)
k = uses[0]; before, ref = lines[k].split("uses:", 1)
sha = ref.split("@", 1)[1].split("#", 1)[0].strip()
name = ref.split("@", 1)[0].strip()
if edit == "tag-pin":
    lines[k] = before + "uses: " + name + "@v7"
elif edit == "no-comment":
    lines[k] = before + "uses: " + name + "@" + sha
elif edit == "loose-comment":
    lines[k] = before + "uses: " + name + "@" + sha + " # v3"
elif edit == "short-digest":
    lines[k] = before + "uses: " + name + "@" + sha[:7] + " # v1.0.0"
else:
    raise SystemExit("unknown edit " + edit)
open(p, "w").write("\n".join(lines))
PY
      ); then
        case $out in *Skip*) echo "SKIP $1 ($out)"; return;; esac
        failn=$((failn+1)); echo "FAIL $1 -> the mutation itself failed: $out"; return
      fi
    fi
  fi
  if out=$(judge "$f" "$t" "$3"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS $1 -> $got ($out)"
  else failn=$((failn+1)); echo "FAIL $1 -> $got, want $2 ($out)"; fi
}
mk_tree() { local t="$work/tree-$1"; mkdir -p "$t/.github/workflows"; cp "$root"/.github/workflows/*.yml "$t/.github/workflows/"; echo "$t"; }
TOK='${{ steps.app-token.outputs.token }}'
case_ real                      ok  t ""
# AC24: one workflow, one job
case_ job-added                 bad y "d['jobs']['check'] = {'runs-on': 'ubuntu-latest', 'steps': []}"
case_ job-renamed               bad y "d['jobs']['refresh-inputs'] = d['jobs'].pop('refresh')"
case_ workflow-renamed          bad y "d['name'] = 'Go toolchain freshness'"
t=$(mk_tree no-wolfi-file); rm -f "$t/.github/workflows/wolfi-refresh.yml"
case_ wolfi-file-missing        bad t "" "$t"
# AC25: triggers, schedule, develop, one at a time
case_ trigger-pull-request      bad y "d['on']['pull_request'] = {}"
case_ trigger-push              bad y "d['on']['push'] = {'branches': ['main']}"
case_ trigger-no-dispatch       bad y "d['on'].pop('workflow_dispatch')"
case_ schedule-emptied          bad y "d['on']['schedule'] = []"
case_ schedule-two-crons        bad y "d['on']['schedule'].append({'cron': '5 4 * * *'})"
case_ schedule-weekly           bad y "d['on']['schedule'] = [{'cron': '23 6 * * 1'}]"
case_ checkout-no-ref           bad y "[s['with'].pop('ref') for s in ST if str(s.get('uses','')).startswith('actions/checkout@')]"
case_ checkout-main             bad y "[s['with'].__setitem__('ref', 'main') for s in ST if str(s.get('uses','')).startswith('actions/checkout@')]"
case_ checkout-keeps-cred       bad y "[s['with'].__setitem__('persist-credentials', 'true') for s in ST if str(s.get('uses','')).startswith('actions/checkout@')]"
case_ second-checkout-cred      bad y "ST.append({'uses': 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1', 'with': {'token': '$TOK', 'persist-credentials': 'true', 'ref': 'develop'}})"
case_ concurrency-removed       bad y "R.pop('concurrency', None); d.pop('concurrency', None)"
case_ concurrency-cancels       bad y "R.pop('concurrency', None); d['concurrency'] = {'group': 'wolfi-refresh', 'cancel-in-progress': True}"
case_ concurrency-other-group   bad y "R.pop('concurrency', None); d['concurrency'] = {'group': 'wolfi-refresh-\${{ github.run_id }}', 'cancel-in-progress': False}"
# AC28: permissions, environment, the App token
case_ job-token-writes-contents bad y "R['permissions']['contents'] = 'write'"
case_ job-token-more            bad y "R['permissions']['pull-requests'] = 'write'"
case_ job-token-pr-write        bad y "R['permissions']['pull-requests'] = 'write'; R['permissions']['contents'] = 'read'"
case_ job-token-no-pr-read      bad y "R['permissions'].pop('pull-requests')"
case_ job-token-extra-issues    bad y "R['permissions']['issues'] = 'read'"
case_ job-token-no-packages     bad y "R['permissions'].pop('packages')"
case_ top-permissions-write     bad y "d['permissions']['contents'] = 'write'"
case_ no-environment            bad y "R.pop('environment')"
case_ other-environment         bad y "R['environment'] = 'other'"
case_ workflow-env              bad y "d['env'] = {'INPUT_PERMISSION-checks': 'write'}"
case_ app-widened-checks        bad y "[s['with'].__setitem__('permission-checks', 'write') for s in ST if str(s.get('uses','')).startswith('actions/create-github-app-token@')]"
case_ app-all-repos             bad y "[s['with'].pop('repositories') for s in ST if str(s.get('uses','')).startswith('actions/create-github-app-token@')]"
case_ app-packages-write        bad y "[s['with'].__setitem__('permission-packages', 'write') for s in ST if str(s.get('uses','')).startswith('actions/create-github-app-token@')]"
case_ token-to-lookup           bad y "S('gh pr list').setdefault('env', {})['GH_TOKEN'] = '$TOK'"
case_ token-to-refresh-step     bad y "S('.github/scripts/refresh.sh').setdefault('env', {})['GH_TOKEN'] = '$TOK'"
case_ token-to-extra-step       bad y "ST.append({'name': 'x', 'env': {'GH_TOKEN': '$TOK'}, 'run': 'true'})"
case_ token-to-login            bad y "S('skopeo login').setdefault('env', {})['T'] = '$TOK'"
case_ login-with-app-token      bad y "s = S('skopeo login'); s['env'] = {k: '\${{ steps.app-token.outputs.token }}' for k in s['env']}"
case_ login-token-in-script     bad y "s = S('skopeo login'); s['run'] = s['run'].replace('\"\$REGISTRY_TOKEN\"', '\"\${{ github.token }}\"'); s['env'] = {}"
case_ login-password-on-argv    bad y "rep('skopeo login', '--password-stdin', '--password x')"
case_ app-token-never-minted    bad y "ST[:] = [s for s in ST if not str(s.get('uses','')).startswith('actions/create-github-app-token@')]"
# AC15 / W3: the open pull request stops the run with success; an unreadable list fails it
case_ lookup-removed            bad y "rep('gh pr list', 'gh pr list', 'echo list')"
case_ lookup-wrong-prefix       bad y "rep('gh pr list', 'feature/wolfi-refresh-', 'refresh/')"
case_ lookup-ignores-origin     bad y "rep('gh pr list', 'isCrossRepository', 'isDraft')"
case_ lookup-no-origin-filter     bad y "import re; s = S('gh pr list'); s['run'] = re.sub(r'\\|\\s*not\\b|==\\s*false', '|true', s['run'])"
case_ lookup-no-state           bad y "rep('gh pr list', '--state open', '')"
case_ lookup-no-summary         bad y "rep('gh pr list', 'GITHUB_STEP_SUMMARY', 'GITHUB_OUTPUT')"
case_ lookup-or-true            bad y "addline('gh pr list', 'gh pr list', ' || true')"
case_ lookup-no-pipefail        bad y "rep('gh pr list', 'pipefail', 'nounset')"
case_ lookup-continues          bad y "S('gh pr list')['continue-on-error'] = 'true'"
case_ lookup-after-refresh      bad y "a = [s for s in ST if 'gh pr list' in str(s.get('run',''))]; b = S('.github/scripts/refresh.sh')
if a[0] is b: raise Skip('one step')
ST.remove(a[0]); ST.insert(ST.index(b) + 1, a[0])"
case_ later-steps-not-guarded   bad y "a = S('gh pr list'); b = S('.github/scripts/refresh.sh')
if a is b: raise Skip('one step')
[s.pop('if', None) for s in ST[ST.index(a) + 1:]]"
# W4: the tools, the login, one refresh.sh call
case_ crane-installed           bad y "ST.insert(2, {'name': 'crane', 'run': 'bash bin/install-scanner.sh crane'})"
case_ login-by-crane            bad y "rep('skopeo login', 'skopeo login', 'crane auth login')"
case_ apko-by-wget              bad y "rep('install-build-tools.sh apko', 'bin/install-build-tools.sh apko', 'wget -O /usr/local/bin/apko https://example.invalid/apko; true')"
case_ go-not-pinned             bad y "rep('install-scanner.sh go', 'bin/install-scanner.sh go', 'true')"
case_ setup-go-action           bad y "ST.insert(2, {'uses': 'actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e', 'with': {'go-version': '1.27'}})"
case_ login-removed             bad y "rep('skopeo login', 'skopeo login ghcr.io', 'true')"
case_ refresh-run-twice         bad y "s = S('.github/scripts/refresh.sh'); s['run'] = s['run'] + '\n./.github/scripts/refresh.sh --repo-dir . --go-root /x --summary /y\n'"
case_ refresh-no-go-root        bad y "rep('.github/scripts/refresh.sh', '--go-root', '--no-go-root')"
case_ refresh-no-summary        bad y "rep('.github/scripts/refresh.sh', '--summary', '--no-summary')"
case_ go-env-root               bad y "rep('.github/scripts/refresh.sh', '--go-root ', '--go-root \$(go env GOROOT) #')"
case_ refresh-before-installs   bad y "a = S('install-scanner.sh go'); b = S('.github/scripts/refresh.sh')
if a is b: raise Skip('one step')
ST.remove(a); ST.insert(ST.index(b) + 1, a)"
# W7 / AC30: a failed refresh.sh fails the job and nothing after it runs
case_ refresh-continues         bad y "S('.github/scripts/refresh.sh')['continue-on-error'] = 'true'"
case_ refresh-or-true           bad y "addline('.github/scripts/refresh.sh', '.github/scripts/refresh.sh', ' || true')"
case_ refresh-set-plus-e        bad y "s = S('.github/scripts/refresh.sh'); s['run'] = 'set +e\n' + s['run']"
case_ later-step-always         bad y "[s.__setitem__('if', '\${{ always() }}') for s in ST if 'gh pr create' in str(s.get('run',''))]"
case_ later-step-failure-space  bad y "[s.__setitem__('if', '\${{ failure () }}') for s in ST if 'gh pr create' in str(s.get('run',''))]"
case_ later-step-always-upper   bad y "[s.__setitem__('if', '\${{ ALWAYS() }}') for s in ST if 'gh pr create' in str(s.get('run',''))]"
case_ pr-step-continues         bad y "S('gh pr create')['continue-on-error'] = 'true'"
# W5: nothing changed -> the job ends; the branch, the one API commit, the verification, the pull request into develop
case_ porcelain-removed         bad y "rep('git status --porcelain', 'git status --porcelain', 'git status')"
case_ branch-wrong-prefix       bad y "rep('gh pr create', 'feature/wolfi-refresh-', 'refresh/')"
case_ branch-local-date         bad y "rep('gh pr create', 'date -u', 'date')"
case_ branch-date-only          bad y "import re; s = S('gh pr create'); s['run'] = re.sub(r'date -u[^)\\n\"]*', 'date -u +%Y-%m-%d', s['run'])"
case_ branch-minutes-only       bad y "import re; s = S('gh pr create'); s['run'] = re.sub(r'date -u[^)\\n\"]*', 'date -u +%Y%m%d-%H%M', s['run'])"
case_ no-api-commit             bad y "rep('gh pr create', 'gh api graphql', 'git commit -m x; git push origin HEAD; true')"
case_ commit-input-not-isolated bad y "rep('gh pr create', 'python3 -I -B .github/scripts/refresh.py commit-input', 'python3 .github/scripts/refresh.py commit-input')"
case_ commit-input-removed      bad y "rep('gh pr create', 'refresh.py commit-input', 'refresh.py other')"
case_ unverified-accepted       bad y "rep('gh pr create', 'verified', 'oid')"
case_ pr-into-main              bad y "rep('gh pr create', '--base develop', '--base main')"
case_ pr-body-not-summary       bad y "rep('gh pr create', '--body-file', '--body')"
case_ pr-created-twice          bad y "s = S('gh pr create'); s['run'] = s['run'] + '\ngh pr create --base develop --head x --title t --body-file b\n'"
case_ cleanup-removed           bad y "s = S('gh pr create'); [s.__setitem__('run', s['run'].replace(m, 'true')) for m in ('--delete', ':refs/heads', '-X DELETE', '--method DELETE')]"
# W6: no merge, no auto-merge, no merge type, no approval, no push but the job's own branch
case_ merge-added               bad y "s = S('gh pr create'); s['run'] = s['run'] + '\ngh pr merge --auto --squash\n'"
case_ auto-merge-graphql        bad y "s = S('gh pr create'); s['run'] = s['run'] + '\ngh api graphql -f query=enablePullRequestAutoMerge\n'"
case_ merge-type-named          bad y "s = S('gh pr create'); s['run'] = s['run'] + '\ngh pr merge 1 --squash\n'"
case_ approve-added             bad y "s = S('gh pr create'); s['run'] = s['run'] + '\ngh pr review --approve\n'"
case_ push-develop              bad y "s = S('gh pr create'); s['run'] = s['run'] + '\ngit push origin HEAD:develop\n'"
case_ push-main                 bad y "s = S('gh pr create'); s['run'] = s['run'] + '\ngit push origin HEAD:refs/heads/main\n'"
case_ push-other-branch         bad y "s = S('gh pr create'); s['run'] = s['run'] + '\ngit push origin HEAD:refs/heads/hotfix/x\n'"
# AC27: the archive tools are refresh.sh's alone
case_ archive-push-in-workflow  bad y "s = S('gh pr create'); s['run'] = s['run'] + '\n./bin/archive-push.sh --dir x\n'"
t=$(mk_tree archive-push-elsewhere); printf 'on: push\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./bin/archive-push.sh --dir x\n' > "$t/.github/workflows/other.yml"
case_ archive-push-other-file   bad t "" "$t"
# AC31: action references are commit digests with an exact version comment
case_ action-by-tag             bad t "tag-pin"
case_ action-comment-missing    bad t "no-comment"
case_ action-comment-not-exact  bad t "loose-comment"
case_ action-short-digest       bad t "short-digest"
# the credential consumers of the whole repository: a new one must come through review
t=$(mk_tree sidecar); printf 'on: workflow_dispatch\njobs:\n  x:\n    runs-on: ubuntu-latest\n    environment: agent\n    steps:\n      - uses: actions/create-github-app-token@bcd2ba49218906704ab6c1aa796996da409d3eb1\n        with:\n          app-id: ${{ secrets.AUDITOR_APP_ID }}\n          permission-checks: write\n' > "$t/.github/workflows/probe-sidecar.yml"
case_ sidecar-workflow          bad t "" "$t"
case_ another-agent-job         bad y "d['jobs']['x'] = {'runs-on': 'ubuntu-latest', 'environment': 'agent', 'steps': [{'uses': 'actions/create-github-app-token@bcd2ba49218906704ab6c1aa796996da409d3eb1', 'with': {'permission-checks': 'write'}}]}"
t=$(mk_tree third-release-job); printf '\n  third-app-job:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo "$ID"\n        env:\n          ID: ${{ secrets.AUDITOR_APP_ID }}\n' >> "$t/.github/workflows/release.yml"
case_ third-release-job-app-id  bad t "" "$t"
t=$(mk_tree tojson); printf 'on: push\njobs:\n  y:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n        env:\n          S: ${{ toJSON(secrets) }}\n' > "$t/.github/workflows/dump.yml"
case_ secrets-dump-elsewhere    bad t "" "$t"
t=$(mk_tree expr-env); printf 'on: workflow_dispatch\njobs:\n  x:\n    runs-on: ubuntu-latest\n    environment:\n      name: ${{ '"'"'agent'"'"' }}\n    steps:\n      - run: echo hi\n        env:\n          S: ${{ toJson(secrets) }}\n' > "$t/.github/workflows/probe-sidecar.yml"
case_ expr-env-tojson           bad t "" "$t"
t=$(mk_tree secrets-index); printf 'on: push\njobs:\n  y:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n        env:\n          K: ${{ SECRETS['"'"'AUDITOR_APP_ID'"'"'] }}\n' > "$t/.github/workflows/idx.yml"
case_ secrets-index-upper       bad t "" "$t"
t=$(mk_tree env-upper); printf 'on: workflow_dispatch\njobs:\n  x:\n    runs-on: ubuntu-latest\n    environment: AGENT\n    steps:\n      - run: echo hi\n' > "$t/.github/workflows/probe-sidecar.yml"
case_ env-name-upper            bad t "" "$t"
t=$(mk_tree tojson-tab); printf 'on: push\njobs:\n  y:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n        env:\n          S: "${{ toJson\t(secrets) }}"\n' > "$t/.github/workflows/dump3.yml"
case_ tojson-tab                bad t "" "$t"
# REQ-UAT-001-AC6: a persona cron in any file of the tree, or a schedule on persona-uat.yml, is refused (the tree's own files are judged)
for pc in "persona-uat.yml|d['on']['schedule'] = [{'cron': '43 6 * * 1'}]|persona-cron-back-in-persona-file" "persona-uat.yml|d['on']['schedule'] = [{'cron': '5 4 * * *'}]|persona-file-any-schedule" \
          "release.yml|d['on'].setdefault('schedule', []).append({'cron': '43 6 * * 1'})|persona-cron-in-release"; do
  IFS='|' read -r pf pe pn <<< "$pc"
  t=$(mk_tree "$pn")
  python3 - "$t/.github/workflows/$pf" "$pe" <<'PY'
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False, width=100000)
PY
  case_ "$pn" bad t "" "$t"
done
echo "wolfi-refresh-wiring: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
