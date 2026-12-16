#!/usr/bin/env bash
# proves: the provenance names the Release run that built the image, not the Publish run that signs it
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

python3 -I - <<'PY'
import importlib.util, json, os, sys

sys.dont_write_bytecode = True
sys.path.insert(0, "bin")  # the helper modules sit beside chain-verify.py; -I drops the script directory
spec = importlib.util.spec_from_file_location("chain_verify", "bin/chain-verify.py")
cv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cv)

REPO = "fosterstack/cache"
COMMIT = "a" * 40
POL = {"repository": REPO, "tag": "v0.5.0"}
OBJ = {"cache:v0.5.0": "sha256:" + "b" * 64}
BYPRODUCTS = [{"name": "x"}]
BASE = {
    "GITHUB_WORKFLOW_REF": "%s/.github/workflows/publish.yml@refs/heads/main" % REPO,
    "GITHUB_RUN_ID": "111",
    "GITHUB_SERVER_URL": "https://github.com",
    "RELEASE_COMMIT": COMMIT,
    "RELEASE_REF": "refs/tags/v0.5.0",
    "RELEASE_RUN": "222",
}
fails = 0


def run(**env):
    """The statement, or the string 'refused' when the function refuses."""
    saved = dict(os.environ)
    os.environ.clear()
    os.environ.update({k: v for k, v in dict(BASE, **env).items() if v is not None})
    try:
        return cv.provenance_statement(POL, OBJ, BYPRODUCTS)
    except (cv.Refuse, SystemExit):
        return "refused"
    finally:
        os.environ.clear()
        os.environ.update(saved)


def check(name, got, want):
    global fails
    if got == want:
        print("PASS: " + name)
    else:
        fails += 1
        print("FAIL: %s (got %s; want %s)" % (name, json.dumps(got), json.dumps(want)))


def run_details(**env):
    st = run(**env)
    return st["predicate"]["runDetails"] if isinstance(st, dict) else {}


rel = "https://github.com/%s/.github/workflows/release.yml@" % REPO
check("R1 builder.id names Release at a tag",
      run_details().get("builder", {}).get("id"), rel + "refs/tags/v0.5.0")
check("R1 builder.id names Release at a hotfix branch",
      run_details(RELEASE_REF="refs/heads/hotfix/x").get("builder", {}).get("id"), rel + "refs/heads/hotfix/x")
check("R2 invocationId is the Release run, not Publish's",
      run_details().get("metadata", {}).get("invocationId"), "https://github.com/%s/actions/runs/222" % REPO)
check("R2 invocationId follows GITHUB_SERVER_URL",
      run_details(GITHUB_SERVER_URL="https://ghe.example").get("metadata", {}).get("invocationId"),
      "https://ghe.example/%s/actions/runs/222" % REPO)
for label, val in (("missing", None), ("empty", ""), ("letters", "12a"), ("path", "../x"), ("space", " 5")):
    got = run(RELEASE_RUN=val)
    check("R3 RELEASE_RUN %s is refused" % label, got if got == "refused" else "a statement", "refused")

check("R4 a workflow ref other than publish on main is refused",
      run(GITHUB_WORKFLOW_REF="%s/.github/workflows/publish.yml@refs/heads/other" % REPO), "refused")
st = run()
params = st["predicate"]["buildDefinition"]["externalParameters"] if isinstance(st, dict) else {}
check("R4 externalParameters.ref is main", params.get("ref"), "refs/heads/main")
check("R4 externalParameters.workflow is Publish on main", params.get("workflow"),
      "https://github.com/%s/.github/workflows/publish.yml@refs/heads/main" % REPO)
deps = st["predicate"]["buildDefinition"]["resolvedDependencies"] if isinstance(st, dict) else None
check("R4 source and commit", deps,
      [{"uri": "git+https://github.com/%s@refs/tags/v0.5.0" % REPO, "digest": {"gitCommit": COMMIT}}])
check("R4 subjects", st.get("subject") if isinstance(st, dict) else None,
      [{"name": "cache:v0.5.0", "digest": {"sha256": "b" * 64}}])
check("R4 byproducts", run_details().get("byproducts"), BYPRODUCTS)

# R5: the verifier's own record check accepts the statement
try:
    if isinstance(st, dict):
        cv.check_record_type("sign", dict(POL, ref="refs/tags/v0.5.0"), cv.DSSE_STMT, json.dumps(st).encode())
        got = "accepted"
    else:
        got = "no statement"
except (cv.Refuse, SystemExit) as e:
    got = "refused: %s" % e
check("R5 check_record_type accepts the statement", got, "accepted")

print("%d failed" % fails if fails else "all passed")
sys.exit(1 if fails else 0)
PY
