#!/usr/bin/env bash
# proves: REQ-CHAIN-001-AC1, REQ-CHAIN-001-AC9, REQ-CHAIN-003-AC5
# Static half of the Sign boundary, three judges, each shown to pass the real tree and to fail a copy of it with one change:
#   signers: which tools sign (the table bin/chain-test-signers.json, shared with chain-records-test.sh) and where: provenance only in
#            the jobs sign and sign-check of release.yml; every other signing call listed with its reason in .github/policy/chain-signers.json;
#   id-token: the jobs of release.yml that hold id-token: write (their own permissions, or the workflow's), and the jobs in the environment
#            sign; the two sign jobs hold id-token write and no other write. The cloud trust policy (ops Terraform) is the control that
#            admits a job to the signing role; this judge only says which jobs can ask;
#   calls:   no workflow calls release.yml or a stage-*.yml file, and sign, sign-check and release carry the guard that skips them in
#            snapshot mode and under workflow_call.
# Needs python3 with PyYAML.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL python3 needs PyYAML (install the python3-yaml package)"; exit 1; }
export CHAIN_SIGNER_TABLE="$root/bin/chain-test-signers.json" CHAIN_ROOT="$root"
out=$(mktemp -d -t chain-sign-wiring.XXXXXX); trap 'rm -rf "$out"' EXIT
python3 -I -B - "$out" > "$out/log" <<'PY' || true
import importlib.util, json, os, re, shutil, subprocess, sys
root, tmp = os.environ["CHAIN_ROOT"], sys.argv[1]
spec = importlib.util.spec_from_file_location("chain_test_signers", root + "/bin/chain-test-signers.py")
cts = importlib.util.module_from_spec(spec); spec.loader.exec_module(cts)
TABLE, yload = cts.load_table(), cts.yload
SIGN_JOBS = ("sign", "sign-check")
ID_TOKEN_JOBS = {"sign", "sign-check", "sign-tag", "scan", "live-test-release"}   # sign-tag signs the hotfix tag, scan and live-test-release federate to other clouds
SIGN_ENV_JOBS = {"sign", "sign-check", "sign-tag"}
SIGN_GUARD = "inputs.mode!='snapshot'&&github.event_name=='push'&&startsWith(github.ref,'refs/tags/v')&&startsWith(github.workflow_ref,format('{0}/.github/workflows/release.yml@',github.repository))"
GUARDED = {"sign": SIGN_GUARD, "sign-check": SIGN_GUARD, "release": SIGN_GUARD}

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
    """[(table row, signs provenance, command)] of one file; in release.yml the jobs sign and sign-check may sign provenance, so their text is left out of the file scan."""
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
            if prov: bad.append("%s signs provenance (%s: %s); only the jobs %s of release.yml may" % (rel, e["name"], line[:80], ", ".join(SIGN_JOBS)))
            elif e["name"] not in allowed.get(rel, set()): bad.append("%s calls %r, which is not listed with a reason in chain-signers.json" % (rel, e["name"]))
    for rel, tools in sorted(allowed.items(), key=str):
        if rel not in judged: bad.append("chain-signers.json lists %s, which is not a file this judge reads (stale)" % rel)
        else: bad += ["chain-signers.json lists %r for %s, but that file makes no such call (stale)" % (t, rel) for t in sorted(tools, key=str) if (rel, t) not in called]
    return bad

def holds(perm):
    """Does a permissions value grant id-token: write (write-all counts; case-insensitive)?"""
    if isinstance(perm, str): return perm.strip().lower() == "write-all"
    return isinstance(perm, dict) and any(str(k).strip().lower() == "id-token" and str(v).strip().lower() == "write" for k, v in perm.items())

def judge_id_token(base):
    try: d = yload(open(base + "/.github/workflows/release.yml").read())
    except Exception as ex: return ["release.yml cannot be judged (%s)" % ex]
    jobs, bad = d.get("jobs") or {}, []
    held = {jn for jn, j in jobs.items() if holds(j["permissions"] if "permissions" in j else d.get("permissions"))}
    if held != ID_TOKEN_JOBS: bad.append("the jobs of release.yml that hold id-token: write are %s, expected %s" % (sorted(held), sorted(ID_TOKEN_JOBS)))
    in_env = {jn for jn, j in jobs.items() if j.get("environment") == "sign"}
    if in_env != SIGN_ENV_JOBS: bad.append("the jobs of release.yml in the environment sign are %s, expected %s" % (sorted(in_env), sorted(SIGN_ENV_JOBS)))
    for jn in SIGN_JOBS:
        perm = (jobs.get(jn) or {}).get("permissions")
        if not isinstance(perm, dict) or perm.get("id-token") != "write" or any(v == "write" for k, v in perm.items() if k != "id-token"):
            bad.append("job %s must hold id-token: write and no other write permission: %s" % (jn, perm))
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
        if fn == "release.yml":
            for jn, want in GUARDED.items():
                cond = re.sub(r"\s+", "", str((d.get("jobs") or {}).get(jn, {}).get("if", "")).replace("${{", "").replace("}}", ""))
                if cond != want: bad.append("release.yml job %s does not carry the guard that skips it in snapshot mode and under workflow_call" % jn)
    return bad

JUDGES = {"signers": judge_signers, "id-token": judge_id_token, "calls": judge_calls}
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
    if edit: edit(d)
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
# id-token: who can ask for the identity token
case("id-token", "the real tree: id-token: write sits on sign, sign-check, sign-tag, scan and live-test-release; the environment sign on the first three")
case("id-token", "another job of release.yml holding id-token: write", add(".github/workflows/release.yml", "\n" + JOB % "    permissions:\n      id-token: write\n" + "      - run: echo x\n"), "hold id-token")
case("id-token", "write-all on a job of release.yml", sub(".github/workflows/release.yml", "    permissions:\n      contents: write\n      packages: write\n", "    permissions: write-all\n", "release"), "hold id-token")
case("id-token", "a job with no permissions key under a workflow that grants id-token", lambda d: (sub(".github/workflows/release.yml", "permissions: {}\n", "permissions:\n  id-token: write\n")(d), add(".github/workflows/release.yml", "\n" + JOB % "" + "      - run: echo x\n")(d)), "hold id-token")
case("id-token", "the sign job without id-token: write", sub(".github/workflows/release.yml", "      id-token: write\n", "", "sign"), "must hold id-token")
case("id-token", "the sign-check job with contents: write", sub(".github/workflows/release.yml", "      contents: read\n", "      contents: write\n", "sign-check"), "no other write")
case("id-token", "another job in the environment sign", sub(".github/workflows/release.yml", "    environment: release\n", "    environment: sign\n", "release"), "environment sign")
case("id-token", "the sign job outside the environment sign", sub(".github/workflows/release.yml", "    environment: sign\n", "", "sign"), "environment sign")
# calls: who may call release.yml, and the guard
case("calls", "the real tree: no workflow calls release.yml or a stage file; sign, sign-check and release carry the guard")
case("calls", "a workflow calls release.yml", add(".github/workflows/ci.yml", "\n  caller:\n    uses: ./.github/workflows/release.yml\n"), "calls ./.github/workflows/release.yml")
case("calls", "a step references release.yml by repository path and digest", add(".github/workflows/ci.yml", "\n  caller:\n    steps:\n      - uses: fosterstack/cache/.github/workflows/release.yml@" + "a" * 40 + "\n"), "calls fosterstack")
case("calls", "a workflow calls a stage-*.yml file", add(".github/workflows/ci.yml", "\n  caller:\n    uses: ./.github/workflows/stage-sign.yml\n"), "stage-*.yml")
for jn in GUARDED:
    case("calls", "the %s job without its guard" % jn, sub(".github/workflows/release.yml", "inputs.mode != 'snapshot' && ", "", jn), "job %s does not carry the guard" % jn)
case("calls", "the sign job guard without the workflow_ref clause", sub(".github/workflows/release.yml", " && startsWith(github.workflow_ref, format('{0}/.github/workflows/release.yml@', github.repository))", "", "sign"), "job sign does not carry the guard")
PY
pass=$(grep -c '^ok' "$out/log" || true); failn=$(grep -c '^FAIL' "$out/log" || true)
cat "$out/log"
[ "$pass" -gt 0 ] || { echo "FAIL the judge printed no case (it did not run)"; failn=$((failn + 1)); }
echo "pass=$pass fail=$failn"
[ "$failn" = 0 ]
