#!/usr/bin/env bash
# proves: REQ-CHAIN-001-AC1, REQ-CHAIN-001-AC9, REQ-CHAIN-003-AC5
# Static half of the Sign boundary, three judges, each shown to pass the real tree and to fail a copy of it with one change:
#   signers: which tools sign (the table bin/chain-test-signers.json, shared with chain-records-test.sh) and where: provenance only in
#            the job sign-and-publish of release.yml; every other signing call listed with its reason in
#            .github/policy/chain-signers.json;
#   id-token: the job sign-and-publish holds id-token write (it also writes contents and packages, as ruled).
#            The cloud trust policy (ops Terraform) is the
#            control that admits a job to the signing role, and the environment-sign list is judged by
#            bin/agent-credential-wiring-test.sh;
#   calls:   no workflow calls release.yml or a stage-*.yml file.
#   compare: the job compare of release.yml (which also scans) checks out the verified commit beside its own
#            tree; its gate reads that commit's OpenVEX.
# Needs python3 with PyYAML.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL python3 needs PyYAML (install the python3-yaml package)"; exit 1; }
export CHAIN_SIGNER_TABLE="$root/bin/chain-test-signers.json" CHAIN_ROOT="$root"
out=$(mktemp -d -t chain-sign-wiring.XXXXXX); trap 'rm -rf "$out"' EXIT
rc=0
python3 -I -B - "$out" > "$out/log" <<'PY' || rc=$?
import importlib.util, json, yaml, os, re, shutil, subprocess, sys
root, tmp = os.environ["CHAIN_ROOT"], sys.argv[1]
spec = importlib.util.spec_from_file_location("chain_test_signers", root + "/bin/chain-test-signers.py")
cts = importlib.util.module_from_spec(spec); spec.loader.exec_module(cts)
TABLE, yload = cts.load_table(), cts.yload
SIGN_JOBS = ("sign-and-publish",)

def decoded_text(d):
    """The step text GitHub runs, as YAML decodes it (folded scalars, escapes and tags resolved), in the step-line shape the table expects."""
    out = []
    for j in (d.get("jobs") or {}).values():
        for st in [x for x in (j.get("steps") or []) if isinstance(x, dict)] + ([{"uses": j["uses"]}] if isinstance(j.get("uses"), str) else []):
            if isinstance(st.get("uses"), str): out.append("- uses: " + st["uses"])
            if isinstance(st.get("run"), str): out.append("- run: " + st["run"])
            for k, v in (st.get("with") or {}).items(): out.append("  %s: %s" % (k, v if isinstance(v, str) else json.dumps(v)))
    runs = d.get("runs")
    for st in (runs.get("steps") or []) if isinstance(runs, dict) else []:
        if isinstance(st.get("uses"), str): out.append("- uses: " + st["uses"])
        if isinstance(st.get("run"), str): out.append("- run: " + st["run"])
    return "\n".join(out) + "\n"

def file_calls(f, rel, bad):
    """[(table row, signs provenance, command)] of one file; in release.yml the job sign-and-publish may sign
    provenance, so their text is left out of the file scan."""
    text = open(f).read()
    try: d = yload(text) or {}
    except Exception as ex: bad.append("%s does not parse, so it cannot be scanned for signers (%s)" % (rel, type(ex).__name__)); return []
    if rel == "release.yml":
        for jn in SIGN_JOBS: text = re.sub(r"\n  " + re.escape(jn) + r":\n(?:(?!  \S).*\n)*", "\n", text)
        found = cts.signer_calls(text, TABLE)
        for jn, j in (d.get("jobs") or {}).items():
            found += [c for c in cts.signer_calls(decoded_text({"jobs": {jn: j}}), TABLE) if jn not in SIGN_JOBS or not c[1]]
        return found
    return cts.signer_calls(text, TABLE) + cts.signer_calls(decoded_text(d), TABLE)

def judge_signers(base):
    bad = [x + " is not valid UTF-8" for x in cts.non_utf8_yaml(base)]
    if bad: return bad
    try: rows = cts.jload(base + "/.github/policy/chain-signers.json")["signers"]
    except Exception as ex: return ["chain-signers.json cannot be read (%s)" % ex]
    allowed = {}
    for r in rows:
        if not str(r.get("reason") or "").strip(): bad.append("signer row without a reason: %s" % r)
        allowed.setdefault(r.get("file"), set()).add(r.get("tool"))
    wfdir, called, judged = base + "/.github/workflows/", set(), set()
    for f in cts.signing_files(base, bad):
        rel = f[len(wfdir):] if f.startswith(wfdir) else os.path.relpath(f, base)
        judged.add(rel)
        for e, prov, line in file_calls(f, rel, bad):
            called.add((rel, e["name"]))
            if prov:
                bad.append("%s signs provenance (%s: %s); only the job %s of release.yml may"
                           % (rel, e["name"], line[:80], ", ".join(SIGN_JOBS)))
            elif e["name"] not in allowed.get(rel, set()): bad.append("%s calls %r, which is not listed with a reason in chain-signers.json" % (rel, e["name"]))
    for rel, tools in sorted(allowed.items(), key=str):
        if rel not in judged: bad.append("chain-signers.json lists %s, which is not a file this judge reads (stale)" % rel)
        else: bad += ["chain-signers.json lists %r for %s, but that file makes no such call (stale)" % (t, rel) for t in sorted(tools, key=str) if (rel, t) not in called]
    return bad

def judge_id_token(base):
    try: d = yload(open(base + "/.github/workflows/release.yml").read())
    except Exception as ex: return ["release.yml cannot be judged (%s)" % ex]
    jobs, bad = d.get("jobs") or {}, []
    for jn in SIGN_JOBS:
        perm = (jobs.get(jn) or {}).get("permissions")
        if not isinstance(perm, dict) or perm.get("id-token") != "write":
            bad.append("job %s must hold id-token: write: %s" % (jn, perm))
    return bad

def judge_calls(base):
    bad, wd = [], base + "/.github/workflows"
    for fn in sorted(os.listdir(wd)):
        if not fn.endswith((".yml", ".yaml")): continue
        try: d = yload(open(os.path.join(wd, fn)).read()) or {}
        except Exception as e: bad.append("%s does not parse (%s)" % (fn, e)); continue
        for jn, j in (d.get("jobs") or {}).items():
            for r in [str(j.get("uses", ""))] + [str(s.get("uses", "")) for s in (j.get("steps") or [])]:
                if re.search(r"\.github/workflows/stage-[^@\s]*\.ya?ml", r): bad.append("%s job %s calls %s; no stage-*.yml file exists" % (fn, jn, r))
                if re.search(r"\.github/workflows/release\.ya?ml", r): bad.append("%s job %s calls %s; no workflow calls release.yml" % (fn, jn, r))
    return bad

RC_VEX = "release-commit/.vex/fosterstack-cache.openvex.json"
CHECKOUT = "actions/checkout@"
def judge_compare(base):
    """The job compare: the workflow's own tree and the verified commit side by side; the gate reads its OpenVEX."""
    try: d = yload(open(base + "/.github/workflows/release.yml").read())
    except Exception as ex: return ["release.yml cannot be judged (%s)" % ex]
    jobs, bad = d.get("jobs") or {}, []
    job = jobs.get("compare") or {}
    needs = job.get("needs") or []
    if "verify" not in (needs if isinstance(needs, list) else [needs]):
        bad.append("compare does not need verify: %s" % needs)
    steps = [s for s in (job.get("steps") or []) if isinstance(s, dict)]
    checkouts = [s for s in steps if str(s.get("uses", "")).startswith(CHECKOUT)]
    own = [c for c in checkouts if not (c.get("with") or {}).get("path") and not (c.get("with") or {}).get("ref")]
    other = [c for c in checkouts if (c.get("with") or {}).get("path") == "release-commit"]
    if len(own) != 1: bad.append("compare has %d checkouts of the workflow's own tree, not one" % len(own))
    if len(other) != 1: bad.append("compare has %d checkouts into release-commit, not one" % len(other))
    for c in other:
        w = c.get("with") or {}
        if w.get("ref") != "${{ needs.verify.outputs.commit }}":
            bad.append("the release-commit checkout has no ref of the verified commit: %s" % w.get("ref"))
        if str(w.get("persist-credentials")).lower() != "false":
            bad.append("the release-commit checkout keeps credentials")
    shas = {str(c.get("uses")) for j in jobs.values() for c in (j.get("steps") or [])
            if str(c.get("uses", "")).startswith(CHECKOUT)}
    if len(shas) != 1: bad.append("the checkouts of release.yml are not all one pinned sha: %s" % sorted(shas))
    gates = [s for s in steps if "panel.py tally" in str(s.get("run", ""))]
    if len(gates) != 1: bad.append("compare has %d gate steps, not one" % len(gates))
    for g in gates:
        run = str(g.get("run"))
        toks = run.split()
        if "python3 bin/panel.py tally" not in run:
            bad.append("the gate program is not bin/panel.py of the workflow's own tree")
        if toks.count("--vex") != 1 or toks[toks.index("--vex") + 1:][:1] != [RC_VEX]:
            bad.append("the gate --vex is not %s" % RC_VEX)
        if ".github/policy/scanners.json" not in run:
            bad.append("the gate does not read the scanners list of the workflow's own tree")
    for s in steps:
        for t in str(s.get("run", "")).replace('"', " ").replace("'", " ").split():
            if t.startswith("release-commit") and t != RC_VEX:
                bad.append("a compare step uses %s from release-commit/" % t)
        if "release-commit" in str(s.get("working-directory", "")) \
                or str(s.get("uses", "")).startswith("./release-commit"):
            bad.append("a compare step runs from release-commit/")
    return bad

JUDGES = {"compare": judge_compare, "signers": judge_signers, "id-token": judge_id_token, "calls": judge_calls}
# one copy of the tracked YAML files and the signer list of the real tree; every case edits a fresh copy of it
snap = os.path.join(tmp, "snap")
for f in subprocess.check_output(["git", "-C", root, "ls-files", "-z", "--", ".github", ":(icase,glob)**/*.yml", ":(icase,glob)**/*.yaml"]).decode().split("\0"):
    if f and os.path.isfile(os.path.join(root, f)):
        os.makedirs(os.path.dirname(os.path.join(snap, f)), exist_ok=True); shutil.copy(os.path.join(root, f), os.path.join(snap, f))
n = [0]
def case(judge, label, edit=None, want=None):
    """No edit: the judge must pass the real tree. An edit (a function of the copy's directory): the judge must fail and name `want`."""
    d = os.path.join(tmp, "c%d" % n[0]); n[0] += 1
    shutil.copytree(snap, d)
    if edit:
        try: edit(d)
        except Exception as ex: print("FAIL %s -> the mutation did not apply (%s)" % (label, type(ex).__name__)); return
    bad = JUDGES[judge](d)
    if want is None and not bad: print("ok   %s" % label)
    elif want is not None and any(want in b for b in bad): print("ok   %s (caught: %s)" % (label, bad[0][:120]))
    else: print("FAIL %s -> %s" % (label, bad[:2]))

def sub(rel, old, new, job=None):
    """Replace `old` (once, it must be there) in a workflow file, or only inside the one job `job`."""
    def go(d):
        p = d + "/" + rel
        s = open(p).read()
        seg = re.search(r"\n  " + re.escape(job) + r":\n(?:(?!  \S).*\n)*", s) if job else None
        a, b = (seg.start(), seg.end()) if seg else (0, len(s))
        assert old in s[a:b], "the edit does not apply: " + old
        open(p, "w").write(s[:a] + s[a:b].replace(old, new, 1) + s[b:])
    return go
def add(rel, text):
    def go(d): open(d + "/" + rel, "a").write(text)
    return go
def edit_compare(fn):
    """Change the parsed compare job with fn(job) and write release.yml back (plain strings, as the judges read it)."""
    def go(d):
        p = d + "/.github/workflows/release.yml"
        doc = yload(open(p).read())
        fn(doc["jobs"]["compare"])
        open(p, "w").write(yaml.safe_dump(doc, sort_keys=False, width=100000))
    return go
def drop_rc_checkout(job):
    job["steps"] = [s for s in job["steps"] if (s.get("with") or {}).get("path") != "release-commit"]
def rc_checkout(job): return [s for s in job["steps"] if (s.get("with") or {}).get("path") == "release-commit"][0]
def gate(job): return [s for s in job["steps"] if "panel.py tally" in str(s.get("run", ""))][0]
def gate_sub(old, new): return lambda job: gate(job).update(run=gate(job)["run"].replace(old, new))
def newfile(rel, text):
    def go(d):
        os.makedirs(os.path.dirname(d + "/" + rel), exist_ok=True); open(d + "/" + rel, "w").write(text)
    return go

ATTEST = "      - uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.0.0\n        with:\n          subject-path: x\n"
JOB = "  extra:\n    runs-on: ubuntu-24.04\n%s    steps:\n"
# signers: the table says which calls sign provenance
for label, cmd, prov in [("cosign attest of a provenance type", "cosign attest --type slsaprovenance --predicate p.json img", True),
                         ("cosign attest of a vulnerability report", "cosign attest --type vuln --predicate p.json img", False),
                         ("witness run with the slsa attestor", "witness run -a slsa -s build -- make", True),
                         ("witness run with the product attestor only", "witness run -a product -s build -- make", False),
                         ("a cosign blob signature of a provenance file", "cosign sign-blob --key k provenance.intoto.jsonl", True),
                         ("cosign sign of an image", "cosign sign img", False)]:
    got = [c[1] for c in cts.signer_calls("- run: " + cmd + "\n", TABLE)]
    if got == [prov]: print("ok   the table reads %s as %s" % (label, "provenance" if prov else "not provenance"))
    else: print("FAIL the table reads %s wrongly: %s" % (label, got))
case("signers", "the real tree: provenance is signed only by the sign jobs, every other signing call is listed")
case("signers", "a provenance signer job in ci.yml", add(".github/workflows/ci.yml", "\n" + JOB % "    permissions:\n      id-token: write\n" + ATTEST), "ci.yml signs provenance")
case("signers", "a provenance signer job in release.yml beside the sign jobs", add(".github/workflows/release.yml", "\n" + JOB % "" + ATTEST), "release.yml signs provenance")
case("signers", "a provenance signer in a new composite action", newfile(".github/actions/probe/action.yml", "name: probe\nruns:\n  using: composite\n  steps:\n" + ATTEST), "signs provenance")
case("signers", "an unlisted signing call (cosign sign) in ci.yml", add(".github/workflows/ci.yml", "\n" + JOB % "" + "      - run: cosign sign img\n"), "not listed")
case("signers", "a stale row in chain-signers.json", lambda d: open(d + "/.github/policy/chain-signers.json", "w").write(json.dumps({"signers": [{"file": "ci.yml", "tool": "cosign sign", "reason": "x"}]})), "no such call")
case("signers", "a row in chain-signers.json with no reason", lambda d: open(d + "/.github/policy/chain-signers.json", "w").write(json.dumps({"signers": [{"file": "ci.yml", "tool": "cosign sign"}]})), "without a reason")
# id-token: the two sign jobs
case("id-token", "the real tree: sign-and-publish holds id-token: write")
case("id-token", "the sign-and-publish job without id-token: write",
     sub(".github/workflows/release.yml", "      id-token: write", "      id-token: read", "sign-and-publish"),
     "must hold id-token")
# calls: who may call release.yml
case("calls", "the real tree: no workflow calls release.yml or a stage file")
case("calls", "a workflow calls release.yml", add(".github/workflows/ci.yml", "\n  caller:\n    uses: ./.github/workflows/release.yml\n"), "calls ./.github/workflows/release.yml")
case("calls", "a step references release.yml by repository path and digest", add(".github/workflows/ci.yml", "\n  caller:\n    steps:\n      - uses: fosterstack/cache/.github/workflows/release.yml@" + "a" * 40 + "\n"), "calls fosterstack")
case("calls", "a workflow calls a stage-*.yml file", add(".github/workflows/ci.yml", "\n  caller:\n    uses: ./.github/workflows/stage-sign.yml\n"), "stage-*.yml")
# compare: the gate uses the verified commit's OpenVEX; the program and the scanners list stay the workflow's own
case("compare", "the real tree: compare gate uses the verified commit's OpenVEX, the rest stays on the workflow's tree")
case("compare", "the second checkout missing", edit_compare(drop_rc_checkout), "checkouts into release-commit")
case("compare", "the release-commit checkout without the commit ref",
     edit_compare(lambda j: rc_checkout(j)["with"].pop("ref")), "no ref of the verified commit")
case("compare", "the release-commit checkout keeps credentials",
     edit_compare(lambda j: rc_checkout(j)["with"].update({"persist-credentials": "true"})), "keeps credentials")
case("compare", "the release-commit checkout on another pinned sha",
     edit_compare(lambda j: rc_checkout(j).update(uses=CHECKOUT + "b" * 40 + " # v7")), "not all one pinned sha")
case("compare", "the gate --vex reads .vex of the workflow's tree",
     edit_compare(gate_sub(" release-commit/.vex/", " .vex/")), "--vex is not")
case("compare", "the gate program path points into release-commit",
     edit_compare(gate_sub("python3 bin/panel.py", "python3 release-commit/bin/panel.py")), "gate program")
case("compare", "the scanners list is read from release-commit",
     edit_compare(gate_sub(" .github/policy/scanners.json", " release-commit/.github/policy/scanners.json")),
     "from release-commit/")
case("compare", "a compare step runs a script of release-commit",
     edit_compare(lambda j: j["steps"].append({"run": "bash release-commit/bin/x.sh"})), "from release-commit/")
case("compare", "a compare step works in release-commit",
     edit_compare(lambda j: j["steps"].append({"run": "true", "working-directory": "release-commit"})),
     "runs from release-commit/")
case("compare", "verify missing from the needs of compare",
     edit_compare(lambda j: j.update(needs=["assemble"])), "does not need verify")
PY
pass=$(grep -c '^ok' "$out/log" || true); failn=$(grep -c '^FAIL' "$out/log" || true)
cat "$out/log"
[ "$rc" = 0 ] || { echo "FAIL the judge runner exited $rc"; failn=$((failn + 1)); }
[ $((pass + failn)) -gt 0 ] || { echo "FAIL the judge printed no case (it did not run)"; failn=$((failn + 1)); }
echo "pass=$pass fail=$failn"
[ "$failn" = 0 ]
