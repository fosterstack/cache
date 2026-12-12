#!/usr/bin/env bash
# proves: REQ-CI-007-AC2, REQ-CI-005-AC2, REQ-CI-005-AC5
# Promote's job promote runs every tracked suite that ci.yml does not run, once, as one step after the one acceptance
# step (gradle, maven, egress, k8s in a loop, each once, the first failing suite stops the job):
#   - the step is in the job promote, after the acceptance step and after the tool install,
#     is skipped on a start of personas and runs on every other start (its if is exactly
#     `${{ inputs.start != 'personas' }}`), and has no continue-on-error and no `|| true`;
#   - its own script, run in a scratch copy of the repository with `bash` shadowed (recorded, not executed), runs
#     exactly the tracked *-test.sh files directly under bin/ and .github/agent/tests/ minus those ci.yml runs as
#     `run: bash PATH`,
#     each once; a suite that fails stops the loop and is named by its ::error:: line; no ::group::, no run summary;
#   - the tool-install step installs exactly grype, cosign and crane through bin/install-scanner.sh, before the
#     suites (it installs no go); the runner's own Go is selected before it by one step
#     `uses: actions/setup-go@<ref>` with exactly `go-version-file: go.mod`, under the same condition; no step puts
#     fscache-go or $GOROOT_*_X64 on the path.
#   - the step "take both candidates" installs crane, logs in and runs `crane pull --format oci` on each digest.
# Judged from the PARSED workflows and the script's behaviour; the real tree must pass, each mutated copy must be
# refused FOR THE REASON NAMED. Needs python3 with PyYAML and git. No network, no secrets.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL python3 needs PyYAML (python3-yaml package)"; exit 1; }
git -C "$root" ls-files --cached --others --exclude-standard > "$work/files"
cat > "$work/judge.py" <<'PY'
import copy, os, re, subprocess, sys, tempfile, yaml
root, files_list, work = sys.argv[1], sys.argv[2], sys.argv[3]
REAL_BASH = subprocess.check_output(["bash", "-c", "command -v bash"], text=True).strip()
SUITE = re.compile(r"^(bin|\.github/agent/tests)/[^/]+-test\.sh$")
ACCEPT = ["gradle", "maven", "egress", "k8s"]
COND = "${{ inputs.start != 'personas' }}"
TOOLS = ["cosign", "crane", "grype"]
TAKE = "take both candidates"
STUB = ('#!%s\nprintf \'%%s\\n\' "$*" >> "$RECORD"\n'
        '[ -z "${FAIL_ON:-}" ] || [ "$*" != "$FAIL_ON" ] || exit 1\n') % REAL_BASH
bad, passed = [], []
def load(p): return yaml.safe_load(open(p))
def tracked(tree):
    names = open(files_list).read().split("\n")
    return sorted(f for f in names if SUITE.match(f) and os.path.isfile(os.path.join(tree, f)))
def ci_runs(ci):
    out = []
    for j in (ci.get("jobs") or {}).values():
        for s in j.get("steps") or []:
            m = re.match(r"^bash (\S+)$", (s.get("run") or "").strip())
            if m:
                out.append(m.group(1))
    return out
def run_step(step, cwd, record, env_extra=None):
    """run the step's script with bash shadowed by a recorder; returns (rc, output)"""
    stub = tempfile.mkdtemp(dir=work)
    open(os.path.join(stub, "bash"), "w").write(STUB); os.chmod(os.path.join(stub, "bash"), 0o755)
    open(os.path.join(cwd, ".script"), "w").write(step["run"])
    env = dict(os.environ, PATH=stub + ":" + os.environ["PATH"], RECORD=record,
               GITHUB_PATH=os.path.join(stub, "gh_path"))
    env.update(env_extra or {})
    p = subprocess.run([REAL_BASH, "-e", ".script"], cwd=cwd, env=env, capture_output=True, text=True)
    os.remove(os.path.join(cwd, ".script"))
    return p.returncode, p.stdout + p.stderr
def calls(record):
    return open(record).read().split("\n")[:-1] if os.path.exists(record) else []
def is_take(s): return str(s.get("name") or "").startswith(TAKE)
def oci_dir_problems(steps):
    take = [s for s in steps if str(s.get("name") or "").startswith(TAKE)]
    if len(take) != 1:
        return ["the job promote has %d steps named %r, wanted one" % (len(take), TAKE)]
    lines = [l.strip() for l in take[0]["run"].replace("\\\n", " ").split("\n")]
    want = ["bash bin/install-scanner.sh crane",
            'crane auth login ghcr.io -u "$GITHUB_ACTOR" --password-stdin <<< "$GH_TOKEN"',
            'crane pull --format oci "${CANDIDATE%:*}@${DIGEST}" images/production',
            'crane pull --format oci "${CANDIDATE_FIPS%:*}@${DIGEST_FIPS}" images/fips']
    pos = [lines.index(w) if w in lines else -1 for w in want]
    if -1 in pos or pos != sorted(pos):
        return ["the step %r does not run, in this order, the lines %s" % (take[0]["name"], want)]
    if "skopeo" in "\n".join(lines) or "mkdir" in "\n".join(lines) or "creds" in "\n".join(lines):
        return ["the step %r uses skopeo, makes the folder images or sets a creds variable: crane does it all"
                % take[0]["name"]]
    return []
def judge(tree, fail_on=None):
    wf = os.path.join(tree, ".github/workflows")
    pr, ci = load(os.path.join(wf, "promote.yml")), load(os.path.join(wf, "ci.yml"))
    jobs = pr.get("jobs") or {}
    if list(jobs) != ["promote", "personas"]:
        return ["promote.yml has jobs %s: Promote is two jobs, promote and personas" % list(jobs)]
    suite_words = ("check-acceptance.sh", "-test.sh", "install-scanner.sh", "actions/setup-go@")
    personas_text = str(jobs["personas"]).replace("bash bin/install-scanner.sh crane", "")
    if any(w in personas_text for w in suite_words):
        return ["the job personas runs acceptance, suites or tool installs: those are the job promote's"]
    steps = jobs["promote"].get("steps") or []
    run = lambda s: s.get("run") or ""
    acc_ix = [i for i, s in enumerate(steps) if "check-acceptance.sh" in run(s)]
    if len(acc_ix) != 1:
        return ["the job promote has %d steps that run bin/check-acceptance.sh, wanted one step for the four suites"
                % len(acc_ix)]
    acs = steps[acc_ix[0]]
    suite_ix = [i for i, s in enumerate(steps) if "-test.sh" in run(s)]
    if len(suite_ix) != 1:
        return ["the job promote has %d steps that run the tracked suites, wanted one" % len(suite_ix)]
    inst_ix = [i for i, s in enumerate(steps) if "install-scanner.sh" in run(s) and not is_take(s)]
    if len(inst_ix) != 1:
        return ["the job promote has %d steps that run bin/install-scanner.sh, wanted one" % len(inst_ix)]
    si, ii = suite_ix[0], inst_ix[0]
    ss, ins = steps[si], steps[ii]
    out = oci_dir_problems(steps)
    if si < acc_ix[0]:
        out.append("the suites step is before the acceptance step: it is one step after the four suites")
    first_go = [i for i, s in enumerate(steps) if str(s.get("uses") or "").startswith("actions/setup-go@")]
    if (first_go and acc_ix[0] > min(first_go)) or acc_ix[0] > ii:
        out.append("the acceptance step is after setup-go or the tool install: it is before them")
    if acs.get("if") != COND:
        out.append("the acceptance step is not skipped on a start of personas: its if is %r, wanted %s"
                   % (acs.get("if"), COND))
    if "continue-on-error" in acs:
        out.append("the acceptance step has continue-on-error: a suite that fails must fail the job")
    ACC_CALL = lambda n: "bin/check-acceptance.sh %s --digests digests.json --images images" % n
    ascratch = tempfile.mkdtemp(dir=work); arec = os.path.join(ascratch, "rec")
    rc, o = run_step(acs, ascratch, arec)
    if rc != 0 or calls(arec) != [ACC_CALL(n) for n in ACCEPT]:
        out.append("the acceptance step runs %s (rc=%s), wanted the four suites gradle, maven, egress, k8s in that "
                   "order, once each" % (calls(arec), rc))
    for n in ACCEPT:
        arec2 = os.path.join(ascratch, "rec-" + n)
        rc, o = run_step(acs, ascratch, arec2, {"FAIL_ON": ACC_CALL(n)})
        want_ran = [ACC_CALL(m) for m in ACCEPT[:ACCEPT.index(n) + 1]]
        if rc == 0 or calls(arec2) != want_ran:
            out.append("the acceptance step with %s failing must stop the job at it: rc=%s, ran %s"
                       % (n, rc, calls(arec2)))
    if ii > si:
        out.append("the tool install step is after the suites step: the suites need the tools")
    for what, s in (("suites", ss), ("tool install", ins)):
        if s.get("if") != COND:
            out.append("the %s step is not skipped on a start of personas: its if is %r, wanted %s"
                       % (what, s.get("if"), COND))
        if "continue-on-error" in s or "continue-on-error" in jobs["promote"]:
            out.append("the %s step has continue-on-error: a suite that fails must fail the job" % what)
        if re.search(r"\|\|\s*true\b", run(s)):
            out.append("the %s step has `|| true`: a failure must fail the job" % what)
    # the install step, run for real with bash shadowed
    scratch = tempfile.mkdtemp(dir=work); rec = os.path.join(scratch, "rec")
    rc, o = run_step(ins, scratch, rec)
    got = sorted(c.split("bin/install-scanner.sh ")[1] for c in calls(rec) if c.startswith("bin/install-scanner.sh "))
    if rc != 0 or len(calls(rec)) != len(got) or got != TOOLS:
        out.append("the tool install step installs %s (rc=%s), wanted exactly grype, cosign and crane once each"
                   % (got, rc))
    sg = [s for s in steps if str(s.get("uses") or "").startswith("actions/setup-go@")]
    if len(sg) != 1 or steps.index(sg[0]) > si or steps.index(sg[0]) > ii:
        out.append("the job promote has %d actions/setup-go steps, wanted one before the tool install and the suites"
                   % len(sg))
    else:
        g = sg[0]
        if set(g) - {"uses", "if", "with"} \
                or g.get("with") != {"go-version-file": "go.mod"}:
            out.append("the setup-go step is not actions/setup-go with exactly "
                       "go-version-file: go.mod (no check-latest, go-version or other key): %r" % g)
        if g.get("if") != COND:
            out.append("the setup-go step is not skipped on a start of personas: its if is %r" % g.get("if"))
    if any(re.search(r"fscache-go|GOROOT_|GITHUB_PATH", run(s)) for s in steps):
        out.append("a step puts a Go on the path (fscache-go, GOROOT_*_X64 or GITHUB_PATH)")
    # the suites step, run in a scratch copy of the tracked tree
    sc = tempfile.mkdtemp(dir=work)
    allf = tracked(tree)
    for f in allf:
        os.makedirs(os.path.dirname(os.path.join(sc, f)), exist_ok=True); open(os.path.join(sc, f), "w").close()
    os.makedirs(os.path.join(sc, ".github/workflows"))
    open(os.path.join(sc, ".github/workflows/ci.yml"), "w").write(open(os.path.join(wf, "ci.yml")).read())
    in_ci = [f for f in allf if ci_runs(ci).count(f) >= 1]
    want = [f for f in allf if f not in in_ci]
    rec = os.path.join(sc, "rec")
    rc, o = run_step(ss, sc, rec, {"FAIL_ON": fail_on} if fail_on else None)
    ran = calls(rec)
    if fail_on:
        if rc == 0 or not ran or ran[-1] != fail_on or len(set(ran)) != len(ran) or not set(ran) <= set(want) \
                or "::error::the suite %s failed" % fail_on not in o or "::group::" in o:
            out.append("a failing suite must stop the loop and be named: rc=%s, ran %d, last %s, names it: %s"
                       % (rc, len(ran), ran[-1:], fail_on in o))
        return out
    if "::group::" in o or "::endgroup::" in o or "::group::" in run(ss) or "STEP_SUMMARY" in run(ss):
        out.append("the suites step writes ::group:: lines or to the run summary: it prints only the suites' own "
                   "output and its ::error:: line")
    if rc != 0:
        out.append("the suites step fails with every suite passing (rc=%s): %s" % (rc, o[-200:]))
    if sorted(ran) != want or len(set(ran)) != len(ran):
        out.append("the suites step runs the wrong set: missing %s, extra %s, repeated %s" % (
            sorted(set(want) - set(ran)), sorted(set(ran) - set(want)), sorted({r for r in ran if ran.count(r) > 1})))
    twice = sorted(f for f in allf if ci_runs(ci).count(f) > 1)
    if twice:
        out.append("ci.yml runs a tracked suite more than once: %s" % twice)
    if set(in_ci) & set(ran) or set(in_ci) | set(ran) != set(allf):
        out.append("every tracked suite runs once, in ci.yml or in Promote: not so for %s"
                   % sorted(set(allf) ^ (set(in_ci) | set(ran))))
    return out
def case(name, want, mutate=None, fail_on=None, files_extra=()):
    tree = tempfile.mkdtemp(dir=work)
    os.makedirs(os.path.join(tree, ".github/workflows"))
    for n in ("ci.yml", "promote.yml"):
        src = os.path.join(root, ".github/workflows", n)
        open(os.path.join(tree, ".github/workflows", n), "w").write(open(src).read())
    for f in open(files_list).read().split("\n"):
        if SUITE.match(f) and os.path.isfile(os.path.join(root, f)):
            os.makedirs(os.path.dirname(os.path.join(tree, f)), exist_ok=True); open(os.path.join(tree, f), "w").close()
    for f in files_extra:
        open(os.path.join(tree, f), "w").close()
    if mutate:
        for n in ("ci.yml", "promote.yml"):
            p = os.path.join(tree, ".github/workflows", n)
            d = yaml.safe_load(open(p)); mutate(n, d); yaml.safe_dump(d, open(p, "w"), sort_keys=False, width=100000)
    problems = judge(tree, fail_on)
    if want == "ok":
        ok = not problems
    else:
        ok = any(want in p for p in problems)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else " -> %s (wanted %s)" % (problems, want)))
    return ok
def steps_of(d): return d["jobs"]["promote"]["steps"]
def suites_step(d): return next(s for s in steps_of(d) if "-test.sh" in (s.get("run") or ""))
def install_step(d):
    return next(s for s in steps_of(d) if "install-scanner.sh" in (s.get("run") or "") and not is_take(s))
def m_if(n, d):
    if n == "promote.yml": del suites_step(d)["if"]
def m_coe(n, d):
    if n == "promote.yml": suites_step(d)["continue-on-error"] = True
def m_true(n, d):
    if n == "promote.yml":
        suites_step(d)["run"] = suites_step(d)["run"].replace('bash "$suite" ||', 'bash "$suite" || true ||')
def m_ci_runs(n, d):
    if n == "ci.yml": d["jobs"]["extra"] = {"runs-on": "x", "steps": [{"run": "bash bin/promote-plan-test.sh"}]}
def m_first(n, d):
    if n == "promote.yml":
        s = steps_of(d); i = s.index(suites_step(d)); s.insert(0, s.pop(i))
def m_tool(n, d):
    if n == "promote.yml": install_step(d)["run"] += "\nbash bin/install-scanner.sh osv-scanner\n"
def m_notool(n, d):
    if n == "promote.yml": install_step(d)["run"] = install_step(d)["run"].replace(" crane", "")
def setup_go(d): return next(s for s in steps_of(d) if str(s.get("uses") or "").startswith("actions/setup-go@"))
def m_nosetupgo(n, d):
    if n == "promote.yml": steps_of(d).remove(setup_go(d))
def m_checklatest(n, d):
    if n == "promote.yml": setup_go(d)["with"]["check-latest"] = True
def m_goversion(n, d):
    if n == "promote.yml": setup_go(d)["with"] = {"go-version": "1.27.5"}
def m_gonocond(n, d):
    if n == "promote.yml": del setup_go(d)["if"]
def m_gopath(n, d):
    if n == "promote.yml": install_step(d)["run"] += '\necho "$GOROOT_1_27_X64/bin" >> "$GITHUB_PATH"\n'
def m_gotool(n, d):
    if n == "promote.yml": install_step(d)["run"] += "\nbash bin/install-scanner.sh go\n"
def m_two(n, d):
    if n == "promote.yml": d["jobs"]["acceptance"] = {"runs-on": "ubuntu-24.04", "steps": [{"run": "true"}]}
def m_nopersonas(n, d):
    if n == "promote.yml": del d["jobs"]["personas"]
def m_personas_suites(n, d):
    if n == "promote.yml": d["jobs"]["personas"]["steps"].append({"run": "bash bin/check-acceptance.sh gradle"})
def m_personas_tool(n, d):
    if n == "promote.yml": d["jobs"]["personas"]["steps"].append({"run": "bash bin/install-scanner.sh grype"})
def m_personas_crane(n, d):
    if n == "promote.yml": d["jobs"]["personas"]["steps"].append({"run": "bash bin/install-scanner.sh crane"})
def m_afterinstall(n, d):
    if n == "promote.yml":
        s = steps_of(d); i = s.index(suites_step(d)); j = s.index(install_step(d)); s.insert(i, s.pop(j))
def acc_step(d): return next(s for s in steps_of(d) if "check-acceptance.sh" in (s.get("run") or ""))
def m_acc_four(n, d):
    if n == "promote.yml":
        s = steps_of(d); i = s.index(acc_step(d))
        s.pop(i)
        for k, name in enumerate(ACCEPT):
            s.insert(i + k, {"name": name, "if": COND, "run":
                             "bash bin/check-acceptance.sh %s --digests digests.json --images images" % name})
def m_acc_order(n, d):
    if n == "promote.yml": acc_step(d)["run"] = acc_step(d)["run"].replace("gradle maven", "maven gradle")
def m_acc_nostop(n, d):
    if n == "promote.yml":
        acc_step(d)["run"] = acc_step(d)["run"].replace('bash bin/check-acceptance.sh "$s"', 'bash bin/check-acceptance.sh "$s" ||:')
def m_acc_nocond(n, d):
    if n == "promote.yml": del acc_step(d)["if"]
def m_acc_after(n, d):
    if n == "promote.yml":
        s = steps_of(d); a = acc_step(d); s.remove(a); s.insert(s.index(suites_step(d)), a)
def m_glob(n, d):
    if n == "promote.yml": suites_step(d)["run"] = "set -e\nfor s in bin/*-test.sh; do bash $s; done\n"
def take_step(d): return next(s for s in steps_of(d) if str(s.get("name") or "").startswith(TAKE))
def m_take_skopeo(n, d):
    if n == "promote.yml":
        take_step(d)["run"] = take_step(d)["run"] + "\nskopeo copy --all a b\n"
def m_take_mkdir(n, d):
    if n == "promote.yml": take_step(d)["run"] = "mkdir images\n" + take_step(d)["run"]
def m_take_nologin(n, d):
    if n == "promote.yml":
        take_step(d)["run"] = "\n".join(l for l in take_step(d)["run"].split("\n") if "crane auth login" not in l)
def m_take_noinstall(n, d):
    if n == "promote.yml":
        take_step(d)["run"] = "\n".join(l for l in take_step(d)["run"].split("\n") if "install-scanner.sh" not in l)
res = [case("real tree", "ok")]
res.append(case("a skopeo copy in the take step", "uses skopeo, makes the folder images", m_take_skopeo))
res.append(case("a mkdir of images in the take step", "uses skopeo, makes the folder images", m_take_mkdir))
res.append(case("the crane login removed", "does not run, in this order, the lines", m_take_nologin))
res.append(case("the crane install removed", "does not run, in this order, the lines", m_take_noinstall))
first = tracked(root)
ci0 = load(os.path.join(root, ".github/workflows/ci.yml"))
want0 = [f for f in first if f not in ci_runs(ci0)]
res.append(case("a failing suite stops the loop and is named", "ok", fail_on=want0[len(want0) // 2]))
res.append(case("the first suite failing stops it", "ok", fail_on=want0[0]))
res.append(case("a new tracked suite runs", "ok", files_extra=["bin/zz-new-test.sh"]))
res.append(case("a suite ci.yml runs is not run again", "ok", mutate=m_ci_runs))
res.append(case("no skip on personas", "not skipped on a start of personas", m_if))
res.append(case("continue-on-error", "continue-on-error", m_coe))
res.append(case("|| true", "|| true", m_true))
res.append(case("suites before the acceptance suites", "suites step is before the acceptance step", m_first))
res.append(case("tool install after the suites", "install step is after the suites step", m_afterinstall))
res.append(case("an extra tool", "wanted exactly grype, cosign and crane", m_tool))
res.append(case("a tool missing", "wanted exactly grype, cosign and crane", m_notool))
res.append(case("setup-go missing", "wanted one before the tool install", m_nosetupgo))
res.append(case("setup-go with check-latest", "exactly go-version-file: go.mod", m_checklatest))
res.append(case("setup-go with go-version", "exactly go-version-file: go.mod", m_goversion))
res.append(case("setup-go not skipped on personas", "setup-go step is not skipped", m_gonocond))
res.append(case("a Go put on the path", "puts a Go on the path", m_gopath))
res.append(case("go installed again", "wanted exactly grype, cosign and crane", m_gotool))
res.append(case("a third job", "Promote is two jobs", m_two))
res.append(case("the personas job dropped", "Promote is two jobs", m_nopersonas))
res.append(case("the personas job runs the suites", "those are the job promote's", m_personas_suites))
res.append(case("the personas job installs another tool", "those are the job promote's", m_personas_tool))
res.append(case("the personas job installs crane for its own copy", "ok", m_personas_crane))
res.append(case("four acceptance steps", "has 4 steps that run bin/check-acceptance.sh", m_acc_four))
res.append(case("acceptance suites out of order", "wanted the four suites gradle, maven, egress, k8s in that", m_acc_order))
res.append(case("acceptance step swallows a failure", "must stop the job", m_acc_nostop))
res.append(case("acceptance step not skipped on personas", "acceptance step is not skipped", m_acc_nocond))
res.append(case("acceptance step after the install", "acceptance step is after setup-go or the tool install", m_acc_after))
res.append(case("a glob that skips the agent tests", "runs the wrong set", m_glob))
sys.exit(0 if all(res) else 1)
PY
out=$(python3 "$work/judge.py" "$root" "$work/files" "$work" 2>&1) && rc=0 || rc=$?
echo "$out"
n=$(grep -c '^PASS' <<< "$out" || true); f=$(grep -c '^FAIL' <<< "$out" || true)
echo "promote-suites: $n passed, $f failed"
[ "$rc" -eq 0 ]
