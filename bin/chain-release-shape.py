"""Test infrastructure (not product code) for PR 4 "Release", shared by bin/chain-release-wiring-test.sh. Judges for the shape of the Release
stage file, who may hold which credential, the job graph, the one script that verifies, the plainness of the other release scripts, the
list of scripts and the Witness record. Each judge prints `ok` or the list of faults and exits 1 on a fault. The test first proves every
judge on a known-good fixture and on mutated copies (a judge that cannot fail proves nothing), then applies it to the real repository,
which is RED until PR 4 is implemented. Finite grammars and allowlists only, no shell analysis (final PR 1 design, advisor decision b).

  stage FILE          REQ-CHAIN-007-AC1, REQ-REL-017-AC10, AC15  the Release jobs of release.yml are an ALLOWLIST: compare, release-verify, release and merge. compare: contents read only, no
                      secret, checkout, downloads, one plain step (bin/release-candidate-compare.sh). release-verify: no Rebuild record, no apk comparison. release (environment release,
                      contents and packages write, a timeout of 1 to 120 minutes, no id-token, no KMS role and no AWS name: Sign makes every signature in sign-check, Release checks and
                      pushes them), the six witnessed steps, postverify before assets. merge: environment release-merge, contents read, the release-merge App's token the only credential.
  credentials FILE    REQ-CHAIN-007-AC2  no env up to and including the release job's release-verify; each credential only in the steps listed in WHO; no federation env in the
                      release job or on any of its steps; the merge job holds no secret but the release-merge App's two and no token but the App's.
  others ROOT         REQ-CHAIN-007-AC3, REQ-REL-017-AC11  nothing outside the release job holds packages write, a registry credential or the release environment; the release job holds
                      no id-token; only sign and sign-check are in the environment sign and hold id-token write (and live-test-release, which keeps its own federation).
  graph FILE          REQ-CHAIN-007-AC11, REQ-REL-017-AC2, AC10, AC11  release.yml: verify needs nothing and every other job needs it, directly or through the jobs it needs; compare needs
                      verify and build-assemble, release-verify needs compare, sign and sign-check, release needs verify, compare, release-verify and hostile-verdict, merge needs release and verify;
                      rebuild-apk needs build-assemble only; the guard S is the if of release; no skip on a failed predecessor, no secrets, no tag.
  verify FILE         REQ-CHAIN-007-AC4  bin/release-verify.sh is `set -euo pipefail` and then EXACTLY the commands of VERIFY, in order.
  scan FILE JSON      REQ-CHAIN-007-AC6..AC10  a release script is plain: only its listed tools, no other script, no build command, no tag
                      creation, no PATH-like setting, no credential printed (text scan, comments and quotes included; it over-reports).
  listed JSON ROOT    REQ-CHAIN-007-AC10 each release script is a row of chain-scripts.json with its tools and its signs value.
  record FILE [VAL..] REQ-CHAIN-007-AC12 no credential name or value, no JWT, no token variable in a Witness envelope (payload decoded).
  metadata FILE       REQ-CHAIN-007-AC13  bin/release-sign.sh makes the metadata in order: the image input, the OpenVEX copy, vex-forms, the manifest (which records the VEX files'
                      sha256 and checks every digest against Build's verified digests.json and items.json), the list, and only then the first signature; every signature is a file
                      (cosign sign-blob and cosign attest-blob, never a login, never an image reference), for both registry hosts.
  removed ROOT        REQ-CHAIN-007-AC13 the old authorization machinery is gone.
Modelled on: in-toto-witness docs/attestors/environment.md (what the environment attestor records and what a filter removes) and
docs/tutorials/artifact-policy.md:58-70 (the envelope: base64 payload); PR 3's bin/chain-check-shape.py (the same stage grammar, the same
fixtures); PR 1's chain-scripts.json rows (tools, runs, signs)."""
import base64, json, os, re, sys, yaml

# a stored secret or the job token read in any expression syntax (dotted or bracket), or a credential name; used by the credential judges (fail closed on the bracket form too)
CRED_RE = re.compile(r"secrets\s*(\.|\[)|github\s*(\.\s*token|\[\s*['\"]?\s*token)|GH_TOKEN|DOCKERHUB", re.I)
PIN = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
# the release job's witnessed steps: postverify before assets, because the GitHub release is made only after release-postverify passed
STEPS = ["release-verify", "release-apks", "release-publish", "release-sign", "release-postverify", "release-assets"]
INSTALLS = ["witness", "cosign", "crane"]   # Release checks and pushes only: no aws CLI, because it holds no key
AWS_NAME = re.compile(r"AWS_ROLE_ARN|AWS_REGION|RELEASE_KMS_KEY_REF|arn:aws|aws-cli")   # none may appear in the release job
RECORD_ENV_VERIFY_LOCAL = "python3 -I bin/chain-verify.py record-env --record witness-release-verify/release-verify-collection.local.json"      # the verify job runs the local script: its record is unsigned and local
CHECK_RUNNERS = ["ubuntu-24.04"]   # REQ-REL-017-AC12: Check is one job on the amd64 runner, one record
S_GUARD = ("inputs.mode != 'snapshot' && github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') && "
           "startsWith(github.workflow_ref, format('{0}/.github/workflows/release.yml@', github.repository))")   # guard S: a push of a version tag, in release mode, in release.yml itself
RELEASE_IF = "${{ %s }}" % S_GUARD   # the job if of release: exactly guard S
BUILD_PAIRS = {"signed-witness-build": "witness-build", "digests": "witness-build", "items": "witness-build", "provenance": "provenance"}   # no Rebuild record: release-verify no longer verifies one (REQ-REL-017-AC10)
CHECK_PAIRS = dict([("signed-witness-check-" + r, "witness-check/" + r) for r in CHECK_RUNNERS] + [("check-results-" + r, "check-results/" + r) for r in CHECK_RUNNERS])   # Check's two chips, each under its runner's name
# Build's signed apk records fed only the apk comparison, which is gone (REQ-REL-017-AC10): the spec does not say whether the jobs keep downloading them, so they are allowed, not required
APK_RECORD_PAIRS = {"signed-witness-apk-ubuntu-24.04": "witness-apk-ubuntu-24.04", "signed-witness-apk-ubuntu-24.04-arm": "witness-apk-ubuntu-24.04-arm"}
VERIFY_PAIRS = dict(BUILD_PAIRS, **CHECK_PAIRS)   # what release-verify reads, and where: Build's records, the one Check record and its results, Sign's provenance
RELEASE_PAIRS = dict(VERIFY_PAIRS, **{"dist": "dist", "images": "images", "apk-ubuntu-24.04": "apks/ubuntu-24.04", "apk-ubuntu-24.04-arm": "apks/ubuntu-24.04-arm",
                                      "release-signed": "release-signed"})   # the release job: the verified records, what the later steps use (Build's artifacts only, never a rapk), and Sign's release-signed
# the one job after release-verify: what it may hold, run and upload (REQ-CHAIN-007-AC1, AC2, AC3)
JOBS = {
    "release": dict(needs={"verify", "compare", "release-verify", "hostile-verdict"}, environment="release", perm={"contents": "write", "packages": "write"}, installs=INSTALLS, steps=STEPS,
                    helper="witnessed.sh", local=".local", pairs=RELEASE_PAIRS, optional=APK_RECORD_PAIRS, concurrency={"group": "release-publish", "cancel-in-progress": "false"}, env=None,
                    ups=[("release-evidence", "release-evidence"), ("witness-release", "\n".join("witness-" + x for x in STEPS))]),
}
DIGESTS_RUN = "printf '%s' \"$DIGESTS\" > digests.json"
DIGESTS_ENV = {"DIGESTS": "${{ needs.build-assemble.outputs.digests }}"}
PRE_RUNS = {"digests": DIGESTS_RUN}
COMPARE_RUN = re.compile(r"bash bin/release-candidate-compare\.sh (\S*candidate\.json) (\S*digests\.json)")   # the compare job's one plain step: the candidate file the verify job wrote, and Build's digest list
# the merge job (REQ-REL-017-AC15): the auditor App's installation token is the only credential it holds, minted for this repository alone, contents write only
APP_TOKEN_USES = "actions/create-github-app-token"
APP_SECRETS = {"app-id": "${{ secrets.RELEASE_MERGE_APP_ID }}", "private-key": "${{ secrets.RELEASE_MERGE_APP_PRIVATE_KEY }}"}
REGISTRY = ("DOCKERHUB_USERNAME", "DOCKERHUB_TOKEN", "GH_TOKEN")
# release-postverify holds no token and no registry credential: the listed commands read the published image and the
# downloaded assets only (rule 66)
WHO = {"release-apks": set(), "release-publish": set(REGISTRY), "release-sign": set(REGISTRY), "release-assets": {"GH_TOKEN"},
       "release-postverify": set()}
CREDS = {"DOCKERHUB_USERNAME", "DOCKERHUB_TOKEN", "GH_TOKEN"}
# W1 (#822 round 1): every witnessed step of the release job signs its record through the one signing function (bin/chain-verify.py sign-record), so the release job carries the three
# non-secret federation entries as its own job env, literals, and no step repeats them: the AWS role of the release Sign identity (ops/terraform/aws-apply/main.tf), its region, and the release key's reference, which must be
# the verifier's own RELEASE_KEY_REF. They are not credentials: the identity token the role is assumed with is fetched by the helper just before each signing call.
FED_ROLE = "arn:aws:iam::821302803867:role/fosterstack-cache-release-signing"
FED_REGION = "us-east-1"


def fed_env():
    """The exact job env of the release job: the key reference is read from bin/chain-verify.py next to this file (a literal in the workflow that differs from it is refused)."""
    try:
        m = re.search(r'^RELEASE_KEY_REF = "([^"]+)"$', open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "chain-verify.py")).read(), re.M)
    except OSError:
        m = None
    return {"AWS_ROLE_ARN": FED_ROLE, "AWS_REGION": FED_REGION, "RELEASE_KMS_KEY_REF": m.group(1) if m else "<RELEASE_KEY_REF not found in bin/chain-verify.py>"}
# the jobs of the chain by their needs (REQ-CHAIN-007-AC11, REQ-REL-017-AC2, AC10, AC12; rulings 1, 2 and 8 of cache#921): job -> exactly the jobs it needs. verify needs nothing (judged apart);
# build-apk needs nothing (GitHub skips every job after a skipped one and verify is skipped in snapshot mode, so Build runs beside verify; REQ-REL-017-AC2 amended), check-govulncheck needs verify,
# sign needs build-assemble, verify, compare and scan (the identity token is held only after compare), rebuild-apk (snapshot mode only) needs only build-assemble
NEEDS_OF = {"build-apk": set(), "check-govulncheck": {"verify"}, "build-assemble": {"build-apk"}, "sign": {"build-assemble", "compare", "scan", "verify"}, "rebuild-apk": {"build-assemble"}, "rebuild-assemble": {"rebuild-apk"},
            "check": {"check-govulncheck", "build-assemble"}, "sign-check": {"build-assemble", "check", "sign"}, "compare": {"verify", "build-assemble"}, "release-verify": {"compare", "sign", "sign-check"},
            "release": {"verify", "compare", "release-verify", "hostile-verdict"}, "merge": {"release", "verify"}, "scan": {"build-assemble", "compare"}}
CHAIN_JOBS = ["verify"] + list(NEEDS_OF)
NEEDS_SKIPPED = re.compile(r"always\(\)|cancelled\(\)|failure\(\)|success\(\)")   # a status function in an if lets a job run after a failed predecessor
# G1: the one line with which bin/release-signatures.sh makes policy.json (the same command as release-verify.sh's), so that the file it signs exists
POLICY_MAKE = ('python3 -I -B bin/chain-verify.py policy make --template .github/policy/release-policy.template.json '
               '--tag "$GITHUB_REF_NAME" --out policy.json')
VERIFY = [   # bin/release-verify.sh after `set -euo pipefail`: rule 69's order, nothing else
    # B-F22: the signed key manifest, its signature and the root key exist before any later step
    r'for f in release-key-manifest\.json release-key-manifest\.sig release-key-root\.pub; do \[ -f "\.github/policy/\$f" \] && \[ ! -L "\.github/policy/\$f" \] \|\| \{ echo "release-verify: \.github/policy/\$f is missing: the release is refused before any credential step" >&2; exit 1; \}; done',
    r'python3 -I -B bin/chain-verify\.py policy make --template \.github/policy/release-policy\.template\.json --tag "\$GITHUB_REF_NAME" --out policy\.json',
    r"python3 -I -B bin/chain-verify\.py stage-start --stage release --previous build --record witness-build/build-collection\.json --digests witness-build/digests\.json --policy policy\.json",
    r"python3 -I -B bin/chain-verify\.py bind-items --policy policy\.json --record witness-build/build-collection\.json --items witness-build/items\.json",
    r"python3 -I -B bin/chain-verify\.py stage-start --stage release --previous sign --record provenance/provenance\.json --digests witness-build/digests\.json --policy policy\.json --rekor-entries provenance/provenance\.rekor\.json",
    r"python3 -I -B bin/chain-verify\.py check-list --policy policy\.json --digests witness-build/digests\.json --dir witness-check",
    # ruling G (advisor Oct 12) and ruling 7 of cache#921: check-results/ubuntu-24.04/govulncheck.json, the file release-sign hands the evidence step, is a product (named check-results/govulncheck.json) of the scanners record of the
    # ubuntu-24.04 runner, the only one that runs govulncheck
    r"python3 -I -B bin/chain-verify\.py bind-check --policy policy\.json --record witness-check/ubuntu-24\.04/witness-scanners/scanners-collection\.json --digests witness-build/digests\.json --file check-results/ubuntu-24\.04/govulncheck\.json --product check-results/govulncheck\.json",
]
# what each release script may use; `signs` says whether it signs anything; `runs` the other scripts it may start (the chain-scripts.json row)
ROWS = {
    "bin/release-verify.sh":  {"tools": ["python3"], "signs": False, "runs": ["bin/chain-verify.py"]},
    "bin/release-apks.sh":    {"tools": ["bash", "jq", "python3"], "signs": False, "runs": ["bin/apk-tool.py", "bin/release-postverify.py", "bin/release-sign-apks.sh"]},   # S2: Release holds no key; the script it calls only checks Sign's signatures and attaches them
    "bin/release-compare.sh": {"tools": ["python3"], "signs": False, "runs": ["bin/apk-tool.py", "bin/release-compare.py"]},   # no longer a job's step (REQ-REL-017-AC10: the Rebuild comparison is gone from release.yml); the script stays until the snapshot callers go
    "bin/release-compare.py": {"tools": ["make"], "signs": False, "runs": ["bin/apk-tool.py", "bin/chain-verify.py"]},   # no key, no signing, no network: it reads the two apk trees, binds Rebuild's apks to the signed rapk records (chain-verify.py verify and bind) and writes the result file; `make` is the word of `policy make`
    "bin/release-publish.sh": {"tools": ["bash", "skopeo", "jq", "python3", "trap"], "signs": False, "runs": ["bin/release-layout.py", "bin/release-sign-verify.sh"]},   # round 1 B4: the layout is checked first
    "bin/release-layout.py":  {"tools": [], "signs": False, "runs": []},
    "bin/release-sign.sh":    {"tools": ["bash", "cosign", "crane", "skopeo", "git", "jq", "python3", "sha256sum", "trap"], "signs": False, "runs": ["bin/chain-verify.py", "bin/release-sign-verify.sh"]},
    "bin/release-sign-verify.sh": {"tools": ["jq", "python3", "sha256sum", "trap"], "signs": False, "runs": ["bin/chain-verify.py"]},   # row 2: every signature is checked before release-publish logs in   # S2: Release checks Sign's signatures (bundle-check) and pushes them (cosign login, attach, verify); it signs nothing
    "bin/release-signatures.sh": {"tools": ["bash", "git", "jq", "python3", "sha256sum", "trap"], "signs": "other", "runs": ["bin/chain-verify.py", "bin/release-metadata.py", "bin/vendor-provenance.py", "bin/vex-forms.py", "bin/apk-tool.py", "bin/with-aws-token.sh"]},   # S2: the Sign job's release step: the one place the release KMS key is reached
    "bin/release-gate.py":    {"tools": [], "signs": False, "runs": []},   # AC20: the coverage gate alone, so release-assets.sh (a secret holder) runs nothing else
    "bin/release-stage.sh":   {"tools": ["git", "python3"], "signs": False, "runs": ["bin/patch-decide.py", "bin/release-gate.py", "bin/release-metadata.py"]},   # B-F22: gathers the release's files before release-postverify and writes the release notes (a generated patch tag's, via patch-decide.py tag-notes, REQ-REL-009-AC8); no credential, no gh
    "bin/release-assets.sh":  {"tools": ["gh", "jq", "python3"], "signs": False, "runs": ["bin/release-gate.py"]},   # B-F22: creates the release after release-postverify has passed
    "bin/release-postverify.sh": {"tools": ["bash", "python3"], "signs": False, "runs": ["bin/release-postverify.py", "bin/release-stage.sh"]},   # rule 79 amended; runs the staging first
    "bin/release-postverify.py": {"tools": ["at", "command", "cosign", "exec", "gh", "jq", "just"], "signs": False, "runs": ["bin/chain-verify.py", "bin/guide_plan_judge.py"]},   # runs only verify forms, judged first
}
# commands a plain release script must not use unless its row lists them
DENY = ("curl wget nc ncat ssh scp rsync git docker podman buildah buildx kaniko make xargs find eval source trap sudo bash sh dash zsh "
        "python python3 perl ruby node npm yarn pnpm go apko melange cosign crane gh witness jq skopeo oras ko goreleaser tar").split()
ID_TOKEN_JOBS = ("sign", "sign-check", "sign-tag", "scan", "live-test-release")   # REQ-REL-017-AC11 (live-test-release keeps its own federation in the environment live-test)
CALLERS = ("main-candidate-rescan.yml",)   # the workflow file whose every job calls release.yml (in snapshot mode)
OLD = ["bin/authorize-acceptance-check.py", "bin/authorize-acceptance-check-test.sh"]


class DuplicateKey(Exception):
    pass


class _NoDuplicateKeys(yaml.BaseLoader):
    """The one load of a workflow: a loader keeps the LAST of two equal mapping keys, so a second env: (or any key) would hide the first from every judge below. A repeated key refuses the file."""
    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                raise DuplicateKey("duplicate key %r at line %d of %s (the loader keeps the last one, so the first would be hidden)" % (key, key_node.start_mark.line + 1, key_node.start_mark.name))
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def load(path):
    return yaml.load(open(path), Loader=_NoDuplicateKeys)


def has_expression(obj):
    """True when any decoded string (a key or a value, however nested) holds a GitHub expression opener. The protected steps (the whole verify job and every release step up to and
    including release-verify) carry NO expression at all: that closes every spelling of a read of a secret or of the job token (dotted, bracket, whole-context, function-wrapped)
    instead of matching spellings."""
    if isinstance(obj, str):
        return "${{" in obj
    if isinstance(obj, dict):
        return any(has_expression(k) or has_expression(v) for k, v in obj.items())
    if isinstance(obj, list):
        return any(has_expression(x) for x in obj)
    return False


def run_of(step):
    return (step.get("run") or "").strip()


def pairs_ok(got, required, optional):
    """got: the (name, path) pairs a job downloads. Every required pair once, no pair twice, nothing else but the optional pairs."""
    return len(got) == len(set(got)) and set(required.items()) <= set(got) <= set(required.items()) | set(optional.items())


def verify_job(j):
    """REQ-CHAIN-007-AC1 (Astra R6; handoff 0713 P2): the verify job holds contents read ONLY (it runs release-verify under the local Witness script with a throwaway key,
    so it has no identity token and cannot assume the signing role), no environment, no secret, no env, no condition: checkout, the Witness install, the downloads
    release-verify reads, release-verify under the local Witness script, then uploads."""
    bad = []
    if set(j) - {"runs-on", "permissions", "steps", "name", "timeout-minutes", "needs"}:
        bad.append("verify job: job keys not allowed: %s" % sorted(set(j) - {"runs-on", "permissions", "steps", "name", "timeout-minutes", "needs"}))
    nd = j.get("needs")
    if (set([nd]) if isinstance(nd, str) else set(nd or [])) != NEEDS_OF["release-verify"]:
        bad.append("verify job: must need exactly compare, sign and sign-check (the image is the candidate, and every signed record it reads exists), got %r" % nd)
    if j.get("runs-on") != "ubuntu-24.04":
        bad.append("verify job: must run on the GitHub-hosted ubuntu-24.04 runner, got %r" % j.get("runs-on"))
    if j.get("permissions") != {"contents": "read"}:
        bad.append("verify job: permissions must be exactly contents read (no id-token): %s" % j.get("permissions"))
    kinds = []
    for s in j.get("steps") or []:
        if set(s) - {"name", "uses", "with", "run"}:
            bad.append("verify job: step keys not allowed (no env, no if): %s" % sorted(set(s) - {"name", "uses", "with", "run"}))
        u, r = s.get("uses", ""), run_of(s)
        if u.startswith("actions/checkout@"):
            kinds.append("checkout")
            if not PIN.match(u.split(" ")[0]) or s.get("with") != {"persist-credentials": "false"}:
                bad.append("verify job: checkout must be digest-pinned with persist-credentials: false only")
        elif u.startswith("actions/download-artifact@"):
            kinds.append("down"); w = s.get("with") or {}
            if not PIN.match(u.split(" ")[0]) or w.get("name") not in dict(VERIFY_PAIRS, **APK_RECORD_PAIRS) or set(w) != {"name", "path"} or re.match(r"^(bin|\.github|\.|/|\.\.)(/|$)", w.get("path", ".")):
                bad.append("verify job: download-artifact must be digest-pinned, name in the allowlist, an explicit path outside bin/ and .github/ (a signed apk record or rapk record comes from this run only: no run-id, token or repository): %s" % w)
        elif u.startswith("actions/upload-artifact@"):
            kinds.append("up"); w = s.get("with") or {}
            if not PIN.match(u.split(" ")[0]):
                bad.append("verify job: upload-artifact must be digest-pinned: %s" % w)
        elif u:
            bad.append("verify job: uses not allowed: %s" % u)
        elif r == "bash bin/install-scanner.sh witness":
            kinds.append("install:witness")
        elif r == "bash bin/witnessed-local.sh release-verify bin/release-verify.sh":
            kinds.append("W:release-verify")
        elif r == RECORD_ENV_VERIFY_LOCAL:
            kinds.append("RE")          # rc-2 R4 (Fable): the verify job holds id-token write and uploads its Witness record, so it checks it for a token first, with no if
        else:
            bad.append("verify job: a step that is none of checkout, the Witness install, download, release-verify, its record check or upload: %r" % (r or s.get("name")))
    ds = [i for i, k in enumerate(kinds) if k == "down"]
    ws = [i for i, k in enumerate(kinds) if k == "W:release-verify"]
    ups = [i for i, k in enumerate(kinds) if k == "up"]
    if kinds[:2] != ["checkout", "install:witness"] or not ds or ds != list(range(2, 2 + len(ds))):
        bad.append("verify job: the steps must start with checkout and the install of witness, then the downloads: got %s" % kinds[:4])
    if len(ws) != 1 or ws[0] != 2 + len(ds):
        bad.append("verify job: exactly one release-verify under Witness must follow the downloads directly: %s" % kinds)
    dl = {(x.get("with") or {}).get("name"): (x.get("with") or {}).get("path") for x in j.get("steps") or [] if str(x.get("uses", "")).startswith("actions/download-artifact@")}
    for nm, want in sorted(CHECK_PAIRS.items()):
        if dl.get(nm) != want:
            bad.append("verify job: artifact %s must be downloaded to %s (where release-verify reads it), got %r" % (nm, want, dl.get(nm)))
    res = [i for i, k in enumerate(kinds) if k == "RE"]
    if len(ws) != 1 or res != [ws[0] + 1]:
        bad.append("verify job: right after release-verify the job must check its own Witness record for a token (%s, no if), exactly once: %s" % (RECORD_ENV_VERIFY_LOCAL, kinds))
    if not ups or ups != list(range(len(kinds) - len(ups), len(kinds))):
        bad.append("verify job: only uploads may follow the record check, and there must be at least one")
    upl = [(x.get("with") or {}) for x in j.get("steps") or [] if str(x.get("uses", "")).startswith("actions/upload-artifact@")]
    if upl != [{"name": "witness-release-verify", "path": "witness-release-verify", "if-no-files-found": "error"}, {"name": "release-policy", "path": "policy.json", "if-no-files-found": "error"}]:
        bad.append("verify job: its uploads must be exactly name witness-release-verify, path witness-release-verify and if-no-files-found error (the Witness record of release-verify; a missing record fails the job; the release job's own upload is witness-release), then release-policy holding policy.json, which release-evidence reads: %s" % upl)
    got = sorted((((x.get("with") or {}).get("name")), ((x.get("with") or {}).get("path"))) for x in j.get("steps") or [] if str(x.get("uses", "")).startswith("actions/download-artifact@"))
    if not pairs_ok(got, VERIFY_PAIRS, APK_RECORD_PAIRS):
        bad.append("verify job: its downloads must be exactly these artifact/path pairs (Build's records, the one Check record and its results, the provenance; no Rebuild record, no apk comparison, no rapk record; Build's signed apk records may stay), each once and spelled exactly (the action trims whitespace from a path, so nothing else may reach the uploaded directory): %s" % got)
    if has_expression(j.get("steps")):
        bad.append("verify job: no step may hold an expression (${{ }}): a protected step carries no expression and no explicit credential binding; the checkout action's default token use and Witness's identity token are token uses that no expression or binding in these steps accounts for")
    return bad


def compare_job(j):
    """REQ-REL-017-AC10: the compare job holds contents read ONLY (no id-token, no environment, no secret), needs exactly verify and build-assemble and has no condition. Its steps are exactly
    a digest-pinned checkout (persist-credentials false and nothing else), digest-pinned downloads of the verify job's candidate file and of Build's digest list (two, a name and a path each; the spec
    leaves the artifact names to the workflow) and ONE plain step `bash bin/release-candidate-compare.sh <candidate.json> <digests.json>` (not under Witness: a Witness record is signed with the release
    KMS key, which needs the identity token this job must not hold). It installs no tool (REQ-REL-017-AC17), builds nothing and signs nothing."""
    bad = []
    allowed = {"runs-on", "permissions", "steps", "name", "timeout-minutes", "needs"}
    if set(j) - allowed:
        bad.append("compare job: job keys not allowed (no environment, no env, no if, no container): %s" % sorted(set(j) - allowed))
    nd = j.get("needs")
    if (set([nd]) if isinstance(nd, str) else set(nd or [])) != NEEDS_OF["compare"]:
        bad.append("compare job: must need exactly verify and build-assemble (the candidate and Build's digests exist), got %r" % nd)
    if j.get("runs-on") != "ubuntu-24.04":
        bad.append("compare job: must run on the GitHub-hosted ubuntu-24.04 runner, got %r" % j.get("runs-on"))
    if j.get("permissions") != {"contents": "read"}:
        bad.append("compare job: permissions must be exactly contents read (no id-token, no write): %s" % j.get("permissions"))
    kinds, downs = [], []
    for st in j.get("steps") or []:
        if set(st) - {"name", "uses", "with", "run"}:
            bad.append("compare job: step keys not allowed (no env, no if): %s" % sorted(set(st) - {"name", "uses", "with", "run"}))
        u, r, w = st.get("uses", ""), run_of(st), st.get("with") or {}
        if u.startswith("actions/checkout@"):
            kinds.append("checkout")
            if not PIN.match(u.split(" ")[0]) or w != {"persist-credentials": "false"}:
                bad.append("compare job: checkout must be digest-pinned with persist-credentials: false only")
        elif u.startswith("actions/download-artifact@"):
            kinds.append("down"); downs.append((w.get("name"), w.get("path")))
            if not PIN.match(u.split(" ")[0]) or set(w) != {"name", "path"}:
                bad.append("compare job: download-artifact must be digest-pinned with a name and a path only: %s" % w)
        elif u:
            bad.append("compare job: uses not allowed: %s" % u)
        elif COMPARE_RUN.fullmatch(r):
            kinds.append("compare")
        else:
            bad.append("compare job: a step that is none of checkout, download or `bash bin/release-candidate-compare.sh CANDIDATE.json DIGESTS.json` (no install, no build script, no Witness, no secret): %r" % (r or st.get("name")))
    if kinds != ["checkout", "down", "down", "compare"]:
        bad.append("compare job: the steps must be exactly the checkout, two downloads (the candidate and Build's digest list) and the comparison, got %s" % kinds)
    if len(downs) == 2 and (len(set(downs)) != 2 or "digests" not in [d[0] for d in downs]):
        bad.append("compare job: its two downloads must be two different artifacts, one of them Build's digest list (digests): %s" % sorted(downs, key=str))
    if has_expression(j.get("steps")):
        bad.append("compare job: no step may hold an expression (${{ }}): it holds no secret, no token and no condition")
    return bad


def merge_job(j):
    """REQ-REL-017-AC15: the merge job needs release and verify only (verify says whether the tag is a hotfix) and runs in the environment release-merge with contents read. Its steps are a digest-pinned checkout, the mint of the release-merge App's token
    (a pinned create-github-app-token with the App's two secrets, this repository alone and contents write alone) and the steps that merge with bin/release-merge.sh. The App's installation
    token is its only credential: no key, no identity token, no registry credential, no AWS name, no job env."""
    bad = []
    allowed = {"runs-on", "permissions", "steps", "name", "timeout-minutes", "needs", "if", "environment"}
    if set(j) - allowed:
        bad.append("merge job: job keys not allowed: %s" % sorted(set(j) - allowed))
    nd = j.get("needs")
    if (set([nd]) if isinstance(nd, str) else set(nd or [])) != NEEDS_OF["merge"]:
        bad.append("merge job: must need release and verify only, got %r" % nd)
    if j.get("environment") != "release-merge":
        bad.append("merge job: must be in the environment release-merge (the release-merge App's secrets live there), got %r" % j.get("environment"))
    if j.get("runs-on") != "ubuntu-24.04":
        bad.append("merge job: must run on the GitHub-hosted ubuntu-24.04 runner, got %r" % j.get("runs-on"))
    if j.get("permissions") != {"contents": "read"}:
        bad.append("merge job: permissions must be exactly contents read (the write comes from the App's token, not the job's): %s" % j.get("permissions"))
    blob = yaml.dump(j)
    if AWS_NAME.search(blob) or re.search(r"DOCKERHUB|APK_RELEASE_SIGNING_KEY|id-token", blob):
        bad.append("merge job: it holds no key, no identity token and no registry credential, but one is named: %s" % (AWS_NAME.search(blob) or re.search(r"DOCKERHUB|APK_RELEASE_SIGNING_KEY|id-token", blob)).group(0))
    tok, ran, ids = 0, 0, []
    for s in j.get("steps") or []:
        u, r, w, env = s.get("uses", ""), run_of(s), s.get("with") or {}, s.get("env") or {}
        if u.startswith("actions/checkout@"):
            if not PIN.match(u.split(" ")[0]) or w.get("persist-credentials") != "false" or set(w) - {"persist-credentials", "fetch-depth"}:
                bad.append("merge job: checkout must be digest-pinned with persist-credentials: false (and at most a fetch-depth)")
        elif u.startswith(APP_TOKEN_USES + "@"):
            tok += 1; ids.append(s.get("id"))
            repos = str(w.get("repositories", ""))
            if not PIN.match(u.split(" ")[0]) or not s.get("id"):
                bad.append("merge job: the App token step must be digest-pinned and carry an id")
            if {k: w.get(k) for k in APP_SECRETS} != APP_SECRETS:
                bad.append("merge job: the App token step must read the release-merge App's id and private key as whole secrets %s" % APP_SECRETS)
            if repos not in ("cache", "${{ github.event.repository.name }}") or w.get("permission-contents") != "write" or {k for k in w if k.startswith("permission-")} != {"permission-contents"}:
                bad.append("merge job: the App token must be for this repository alone (repositories: cache) with contents write alone: %s" % w)
            if set(w) - set(APP_SECRETS) - {"repositories", "permission-contents"}:
                bad.append("merge job: the App token step takes no other input: %s" % sorted(w))
        elif u:
            bad.append("merge job: uses not allowed: %s" % u)
        else:
            if "release-merge.sh" in r:
                ran += 1
            if re.search(r"install-scanner|install-build-tools|apt-get|pip install|npm install|curl |wget ", r):
                bad.append("merge job: it installs no tool (REQ-REL-017-AC17): %r" % r[:80])
            for k, v in env.items():
                if k == "GH_TOKEN":
                    if v not in ["${{ steps.%s.outputs.token }}" % i for i in ids]:
                        bad.append("merge job: GH_TOKEN must be the App token step's output and nothing else, got %r" % v)
                elif k == "HOTFIX":
                    if v != "${{ needs.verify.outputs.hotfix }}":
                        bad.append("merge job: env HOTFIX must be verify's hotfix output and nothing else, got %r" % v)
                elif "${{" in str(v) and not re.fullmatch(r"\$\{\{ github\.(ref_name|sha) \}\}", str(v)):
                    bad.append("merge job: env %s reads %r (only the tag name and the commit)" % (k, v))
    if tok != 1:
        bad.append("merge job: it must mint the release-merge App's token once, found %d" % tok)
    if ran < 1:
        bad.append("merge job: it must run bin/release-merge.sh")
    if re.search(r"secrets\.(?!RELEASE_MERGE_APP_ID\b|RELEASE_MERGE_APP_PRIVATE_KEY\b)|github\.token", blob):
        bad.append("merge job: no secret but the release-merge App's two and no job token (the App's installation token is its only credential)")
    return bad


def release_job(name, j):
    """REQ-CHAIN-007-AC1 to AC3 for the release job: an allowlist of steps, in this order: the checkout, its installs, the downloads (Sign's release-signed among them),
    its six witnessed steps (all through bin/witnessed.sh, a throwaway key: the job holds no key), the check of each record for a token, the uploads."""
    spec, bad, lab = JOBS[name], [], "the %s job" % name
    nd = j.get("needs")
    if (set([nd]) if isinstance(nd, str) else set(nd or [])) != spec["needs"]:
        bad.append("%s must need exactly %s (needs), got %r" % (lab, sorted(spec["needs"]), nd))
    if j.get("if") != RELEASE_IF:
        bad.append("%s must carry exactly the job-level if %s (guard S), got %r" % (lab, RELEASE_IF, j.get("if")))
    allowed = {"runs-on", "permissions", "steps", "name", "timeout-minutes", "needs", "if"} | ({"environment"} if spec["environment"] else set()) | ({"concurrency"} if spec["concurrency"] else set()) | ({"env"} if spec["env"] else set())
    if set(j) - allowed:
        bad.append("%s: job keys not allowed: %s" % (lab, sorted(set(j) - allowed)))
    if j.get("runs-on") != "ubuntu-24.04":
        bad.append("%s must run on the GitHub-hosted ubuntu-24.04 runner, got %r" % (lab, j.get("runs-on")))
    limit = j.get("timeout-minutes")
    if not (isinstance(limit, str) and limit.isascii() and limit.isdigit() and 1 <= int(limit) <= 120):
        bad.append("%s must carry timeout-minutes, an integer from 1 to 120, got %r" % (lab, limit))
    if AWS_NAME.search(yaml.dump(j)):
        bad.append("%s: an AWS name appears (%s): the release job holds no key, role or aws CLI" % (lab, AWS_NAME.search(yaml.dump(j)).group(0)))
    if j.get("environment") != spec["environment"]:
        bad.append("%s must be in the environment %s, got %r" % (lab, spec["environment"] or "(none)", j.get("environment")))
    if j.get("permissions") != spec["perm"]:
        bad.append("%s: permissions must be exactly %s: %s" % (lab, spec["perm"], j.get("permissions")))
    if spec["concurrency"] and j.get("concurrency") != spec["concurrency"]:
        bad.append("%s must carry exactly the concurrency %s (one publication at a time, never cancelled), got %r" % (lab, spec["concurrency"], j.get("concurrency")))
    kinds, ups, early, wrun = [], [], [], r"bash bin/%s (release-[a-z]+) bin/\1\.sh" % re.escape(spec["helper"])
    for s in j.get("steps") or []:
        nk = len(kinds)
        if set(s) - {"name", "uses", "with", "run", "env", "if"}:
            bad.append("%s: step keys not allowed: %s" % (lab, sorted(set(s) - {"name", "uses", "with", "run", "env", "if"})))
        u, r, w = s.get("uses", ""), run_of(s), s.get("with") or {}
        if u.startswith("actions/checkout@"):
            kinds.append("checkout")
            if not PIN.match(u.split(" ")[0]) or w != {"persist-credentials": "false"}:
                bad.append("%s: checkout must be digest-pinned with persist-credentials: false only" % lab)
        elif u.startswith("actions/download-artifact@"):
            kinds.append("down")
            if not PIN.match(u.split(" ")[0]) or w.get("name") not in dict(spec["pairs"], **spec["optional"]) or set(w) != {"name", "path"} or (w.get("path") != w.get("path", ".").strip()) or (
                    re.match(r"^(bin|\.github|\.|/|\.\.)(/|$)", w.get("path", ".").strip())):
                bad.append("%s: download-artifact must be digest-pinned (a signed apk record or rapk record comes from this run only: no run-id, token or repository), name in %s, an explicit path with no surrounding whitespace (the action trims it) outside bin/ and .github/: %s" % (lab, sorted(spec["pairs"]), w))
        elif u.startswith("actions/upload-artifact@"):
            if any(k.startswith("W:") for k in kinds):
                kinds.append("up"); ups.append((w.get("name"), w.get("path")))
            else:
                kinds.append("up:early"); early.append((w.get("name"), w.get("path")))      # an upload before the first witnessed step
            if not PIN.match(u.split(" ")[0]) or set(w) != {"name", "path"}:
                bad.append("%s: upload-artifact must be digest-pinned with a name and a path only: %s" % (lab, w))
        elif u:
            bad.append("%s: uses not allowed in the Release stage: %s" % (lab, u))
        elif r in ["bash bin/install-scanner.sh " + t for t in INSTALLS]:   # the form the closed stage grammar accepts (bash PATH ARGS), as Build, Sign and Check run it
            kinds.append("install:" + r.split()[-1])
        elif r in PRE_RUNS.values() and spec.get("pre"):
            pk = [k for k, v in PRE_RUNS.items() if v == r][0]
            kinds.append("pre:" + pk)
            if (s.get("env") or None) != (DIGESTS_ENV if pk == "digests" else None):
                bad.append("%s: the %s step must carry %s as its env and nothing else" % (lab, pk, DIGESTS_ENV if pk == "digests" else "no env"))
        elif re.fullmatch(wrun, r):
            kinds.append("W:" + r.split()[2])
        elif re.fullmatch(r"python3 -I bin/chain-verify\.py record-env --record witness-(release-[a-z]+)/\1-collection%s\.json" % re.escape(spec["local"]), r):   # the job checks each of its own Witness records for a token before they are uploaded (REQ-CHAIN-007-AC12)
            kinds.append("RE:" + r.split()[-1].split("/")[0][len("witness-"):])
        else:
            bad.append("%s: a step that is none of checkout, install, download, witnessed (bin/%s) or upload: %r" % (lab, spec["helper"], r or s.get("name")))
        if len(kinds) > nk and "if" in s:   # only a step that was classified is judged; the job-level if decides for the whole job
            bad.append("%s: step %r must carry no if (the job-level if decides for the whole job)" % (lab, r or u))
    head = ["checkout"] + ["install:" + t for t in spec["installs"]]
    ds = [i for i, k in enumerate(kinds) if k == "down"]
    ws = [k for k in kinds if k.startswith("W:")]
    pre = ["pre:" + k for k in spec.get("pre", [])]
    if [k for k in kinds if k.startswith("pre:")] != pre or (pre and ds and kinds[ds[-1] + 1:ds[-1] + 1 + len(pre)] != pre):
        bad.append("%s: right after the downloads it must run exactly %s (Build's digest list written to a file; no record is checked or signed here), in this order, before any witnessed step: got %s" % (lab, pre, kinds))
    if early:
        bad.append("%s: no upload may come before the witnessed steps (found %s): got %s" % (lab, early, kinds))
    if kinds[:len(head)] != head:
        bad.append("%s: steps must start with checkout and the installs of %s, in this order: got %s" % (lab, ", ".join(spec["installs"]), kinds[:len(head)]))
    if not ds or ds != list(range(len(head), len(head) + len(ds))):
        bad.append("%s: the downloads must follow the installs directly and all come before Witness starts (rule 68)" % lab)
    pairs = sorted((s["with"].get("name"), s["with"].get("path")) for s in j.get("steps") or [] if str(s.get("uses", "")).startswith("actions/download-artifact@"))
    if not pairs_ok(pairs, spec["pairs"], spec["optional"]):
        bad.append("%s: its downloads must be exactly these %d artifact/path pairs (Build's artifacts, both chips' apks, the one Check record and Sign's release-signed; no rapk, no apk comparison; Build's signed apk records may stay), each once and spelled exactly (the action trims whitespace from a path, and the uploads hold the Witness record directories): %s" % (lab, len(spec["pairs"]), pairs))
    if ws != ["W:" + s for s in spec["steps"]]:
        bad.append("%s: the witnessed steps must be exactly %s, in this order, found %s" % (lab, spec["steps"], [w[2:] for w in ws]))
    last_w = max((i for i, k in enumerate(kinds) if k.startswith("W:")), default=-1)
    first_w = min((i for i, k in enumerate(kinds) if k.startswith("W:")), default=-1)
    if first_w >= 0 and any(not k.startswith("W:") for k in kinds[first_w:last_w + 1]):
        bad.append("%s: between the first and the last Witness step there must be Witness steps only (an install, a download or an upload in between is refused): %s" % (lab, kinds[first_w:last_w + 1]))
    if any(k.startswith("install:") for k in kinds[len(head):]):
        bad.append("%s: between the checkout and the downloads exactly the installs of %s are allowed, and no install after them: %s" % (lab, ", ".join(spec["installs"]), kinds))
    after = kinds[last_w + 1:]
    if after[:len(spec["steps"])] != ["RE:" + s for s in spec["steps"]]:
        bad.append("%s: right after the witnessed steps it must check each of its own Witness records for a token (python3 -I bin/chain-verify.py record-env --record witness-STEP/STEP-collection%s.json, REQ-CHAIN-007-AC12), exactly %s in this order, found %s"
                   % (lab, spec["local"], spec["steps"], [k[3:] for k in after if k.startswith("RE:")]))
    if any(k != "up" for k in after[len(spec["steps"]):]) or not ups:
        bad.append("%s: only uploads may follow the witnessed steps and their record checks, and there must be at least one" % lab)
    if sorted(ups) != sorted(spec["ups"]):
        bad.append("%s: upload-artifact must upload exactly these names and paths (in any order): %s, got %s" % (lab, spec["ups"], ups))
    if re.search(r"docker\s+login|build-push|buildx|goreleaser|\bgo build\b", yaml.dump(j)):
        bad.append("%s: a registry login or a build command appears" % lab)
    return bad


def stage(path):
    jobs, bad = load(path).get("jobs") or {}, []
    for n in ("compare", "release-verify", "merge") + tuple(JOBS):
        if n not in jobs:
            bad.append("release.yml has no job %s" % n)
    if bad:
        return bad
    bad += compare_job(jobs["compare"])
    bad += verify_job(jobs["release-verify"])
    bad += merge_job(jobs["merge"])
    for n in JOBS:
        bad += release_job(n, jobs[n])
    for n, j in jobs.items():
        if n not in JOBS and n != "release-verify" and re.search(r"witnessed(-local)?\.sh release-", yaml.dump(j)):
            bad.append("job %s runs a release step: only release-verify and release do" % n)
    return bad


def j_names_credential(j):
    blob = yaml.dump(j.get("steps") or [])
    return any(st.get("env") is not None for st in (j.get("steps") or [])) or bool(CRED_RE.search(blob) or re.search(r"environment", blob + " " + str(j.get("environment") or "")))


def credentials(path):
    jobs = load(path).get("jobs") or {}
    bad = []
    vj = jobs.get("release-verify")
    if vj is None:
        bad.append("no verify job found")
    elif j_names_credential(vj) or has_expression(vj.get("steps")):
        bad.append("a step up to release-verify has an env or names a secret or token: the verify job must hold no credential (it holds contents read only)")
    cj = jobs.get("compare")
    if cj is None:
        bad.append("no compare job found")
    elif j_names_credential(cj) or has_expression(cj.get("steps")) or (cj.get("permissions") or {}).get("id-token"):
        bad.append("compare job: it must hold no credential, no environment and no identity token (the comparison of the images with the candidate runs without a key)")
    mj = jobs.get("merge")
    if mj is None:
        bad.append("no merge job found")
    elif mj.get("env") is not None or (mj.get("permissions") or {}).get("id-token") or AWS_NAME.search(yaml.dump(mj)) or re.search(r"DOCKERHUB|APK_RELEASE_SIGNING_KEY", yaml.dump(mj)):
        bad.append("merge job: the release-merge App's token is its only credential: no job env, no identity token, no key, no registry credential")
    else:
        for s in mj.get("steps") or []:
            blob = yaml.dump(s)
            if re.search(r"secrets\s*(\.|\[)", blob) and not str(s.get("uses", "")).startswith(APP_TOKEN_USES + "@"):
                bad.append("merge job: a secret is read outside the App token step: %s" % (run_of(s) or s.get("uses", ""))[:80])
            if "github.token" in blob.replace(" ", "") or re.search(r"github\s*\[", blob):
                bad.append("merge job: the job token is read (the App's token is the only one): %s" % (run_of(s) or s.get("uses", ""))[:80])
    for n, spec in JOBS.items():
        j = jobs.get(n)
        if j is None:
            bad.append("no job %s found" % n)
            continue
        if j.get("env") is not None:
            bad.append("the %s job must carry no job env (no federation entry: the release job holds no key; no credential, no expression), found %s" % (n, j.get("env")))
        seen = False
        for s in j.get("steps") or []:
            r, env = run_of(s), s.get("env")
            m = re.fullmatch(r"bash bin/%s (release-[a-z]+) bin/\1\.sh" % re.escape(spec["helper"]), r)
            name = m.group(1) if m else None
            blob = yaml.dump(s)
            if not seen and name is None:
                if env is not None or CRED_RE.search(blob) or has_expression(s):
                    bad.append("a step up to %s has an env or names a secret or token: %s" % ("release-verify" if n == "release" else "the first witnessed step of " + n, r or s.get("uses", "")))
                continue
            seen = True
            if name is None:
                if env is not None or CRED_RE.search(blob):
                    bad.append("only the witnessed steps may carry an env or a secret: %s" % (r or s.get("uses", "")))
                continue
            want, got = WHO.get(name, set()), set((env or {}).keys())
            if got != want:
                bad.append("%s must get exactly the credentials %s as step env (no federation entry: the release job holds no key), got %s" % (name, sorted(want), sorted(got)))
            if not want and (CRED_RE.search(blob) or has_expression(s)):
                bad.append("%s must carry no credential and no expression" % name)
            for k, v in (env or {}).items():
                ok = v == ("${{ github.token }}" if k == "GH_TOKEN" else "${{ secrets.%s }}" % k)
                if k in CREDS and not ok:
                    bad.append("%s in %s must be one whole read of its own secret, got %r" % (k, name, v))
        if not seen:
            bad.append("no witnessed step found in %s" % n)
    return bad


def others(root):
    bad = []
    wd = os.path.join(root, ".github/workflows")
    for f in sorted(os.listdir(wd)):
        if not f.endswith((".yml", ".yaml")) or f == "release.yml":
            continue
        t = open(os.path.join(wd, f)).read()
        for pat, what in ((r"DOCKERHUB_TOKEN\b", "a release credential"), (r"APK_RELEASE_SIGNING_KEY\b", "the apk signing key"), (r"environment:\s*release\b", "the release environment")):
            if re.search(pat, t):
                bad.append("%s names %s" % (f, what))
        if f in CALLERS:   # the callers of release.yml grant packages write only to the call itself: the called file's permission set is the ceiling (REQ-CHAIN-004-AC13)
            for n, j in (load(os.path.join(wd, f)).get("jobs") or {}).items():
                p = j.get("permissions")
                if isinstance(p, dict) and p.get("packages") == "write" and j.get("uses") != "./.github/workflows/release.yml":
                    bad.append("%s job %s grants packages write: only the release job of release.yml may" % (f, n))
    rp = os.path.join(wd, "release.yml")
    if os.path.exists(rp):
        d = load(rp)
        wp = d.get("permissions")
        if isinstance(wp, dict) and any(v == "write" and k in ("packages", "id-token", "contents") for k, v in wp.items()):
            bad.append("release.yml grants write at the workflow level: %s" % wp)
        for n, j in (d.get("jobs") or {}).items():
            p = j.get("permissions") or {}
            p = p if isinstance(p, dict) else {}
            blob = yaml.dump(j)
            if "secrets" in j:
                bad.append("job %s passes secrets to a call" % n)
            if p.get("packages") == "write" and n != "release":
                bad.append("job %s grants packages write: only the release job may" % n)
            if p.get("contents") == "write" and n != "release":
                bad.append("job %s grants contents write: only the release job may" % n)
            if p.get("id-token") and n in ("release", "compare", "release-verify", "merge"):
                bad.append("job %s holds an identity token: the release job holds no KMS role and no id-token, and neither do the jobs around it" % n)
            if p.get("id-token") == "write" and n not in ID_TOKEN_JOBS:     # REQ-REL-017-AC11
                bad.append("job %s holds id-token write: only sign, sign-check and sign-tag do (and scan, for the AWS Inspector role and Google, and live-test-release, with its own federation)" % n)
            if j.get("environment") == "sign" and n not in ("sign", "sign-check", "sign-tag"):
                bad.append("job %s is in the environment sign: only sign, sign-check and sign-tag are" % n)
            if (re.search(r"DOCKERHUB_TOKEN\b|APK_RELEASE_SIGNING_KEY\b", blob) or (n not in ("live-test-release", "scan") and re.search(r"DOCKERHUB_USERNAME\b", blob))) and n != "release":      # scan holds the read-only Scout token and its user (REQ-REL-017-AC18); live-test-release is a read-only probe holder (REQ-REL-011-AC3 (b)) with their own test credentials
                bad.append("job %s names a release credential: only the release job holds it" % n)
            if j.get("environment") == "release" and n != "release":
                bad.append("job %s is in the release environment: only the release job is" % n)
    return bad


def needs_of(j):
    nd = j.get("needs", [])
    return {nd} if isinstance(nd, str) else set(nd or [])


def graph(path):
    d, bad = load(path), []
    jobs = d.get("jobs") or {}
    for n in CHAIN_JOBS:
        if n not in jobs:
            bad.append("release.yml has no job %s" % n)
    if bad:
        return bad
    if needs_of(jobs["verify"]):
        bad.append("verify must need nothing (it is the first job), found %s" % sorted(needs_of(jobs["verify"])))
    for who, want in NEEDS_OF.items():
        got = needs_of(jobs[who])
        if got != want:
            bad.append("%s must need exactly %s, found %s (a failed predecessor stops the release)" % (who, ", ".join(sorted(want)), sorted(got)))
    if "compare" not in needs_of(jobs["sign"]):
        bad.append("sign must need compare: compare stops the run when the release images are not the candidate, and sign holds the identity token and the KMS key")
    def _reach(n, seen=()):
        return {m for x in needs_of(jobs.get(n) or {}) if x in jobs and x not in seen for m in (x, *_reach(x, seen + (n,)))}
    for n in ("sign", "sign-check"):
        if "compare" not in _reach(n):
            bad.append("%s is reachable from the start without passing compare: sign and sign-check run only after compare" % n)
    for n in CHAIN_JOBS:
        j, cond = jobs[n], str(jobs[n].get("if", "")).strip()
        if n in JOBS:
            if cond != RELEASE_IF:
                bad.append("job %s must carry exactly the if %s, found %r" % (n, RELEASE_IF, j.get("if")))
        elif n in ("compare", "release-verify"):
            if cond:
                bad.append("job %s must carry no if, found %r" % (n, j.get("if")))
        elif NEEDS_SKIPPED.search(cond):
            bad.append("job %s has a status function in its if (it would run after a failed predecessor): %r" % (n, j.get("if")))
        if n == "build-apk" and not ("inputs.mode == 'snapshot'" in cond and "startsWith(github.ref, 'refs/tags/v')" in cond and not re.search(r"needs\.|github\.event_name|refs/heads|dispatch|dry-run", cond)):
            bad.append("job build-apk must run in snapshot mode or on a version tag and name no needs.verify, no branch push, no dispatch and no dry run in its if, found %r" % j.get("if"))
        if "continue-on-error" in j or "secrets" in j:
            bad.append("job %s has continue-on-error or secrets" % n)
    # REQ-REL-017-AC2: every job of the tag path needs verify, directly or through the jobs it needs (release-failed too, which needs them all)
    def reaches(n, seen=()):   # Build (build-apk, build-assemble) runs beside verify and holds nothing: exempt
        return "verify" in needs_of(jobs[n]) or any(m in jobs and m not in seen and reaches(m, seen + (n,)) for m in needs_of(jobs[n]))
    for n in jobs:
        if n not in ("verify", "build-apk", "build-assemble", "rebuild-apk", "rebuild-assemble", "hotfix-check", "sign-tag", "cut") and not reaches(n):   # rebuild runs in snapshot mode only; the hotfix start runs on the dispatch only (REQ-REL-018-AC1)
            bad.append("job %s does not need verify, directly or through the jobs it needs (no job may start before verify has passed)" % n)
    # matches `gh api repos/o/r/git/refs -f ref=refs/tags/v9.9.9` (the refs API makes a tag); refuses nothing in
    # `gh api repos/o/r/git/commits/abc` (reading a commit makes no tag). No job of release.yml tags: the owner's tag starts the run, and the release itself is made by the scripts
    for n, j in jobs.items():
        if n != "cut" and re.search(r"git tag|git push|git/(refs|tags)|create-release|gh release create", json.dumps(j)):     # cut pushes the hotfix tag (REQ-REL-018-AC3), the one job that does
            bad.append("job %s of release.yml creates a tag or a release (git tag, git push, the refs API or gh release create): no job's own steps do (the owner's tag starts the run)" % n)
    return bad


def verify(path):
    bad = []
    text = re.sub(r" ?\\\n\s*", " ", open(path).read())   # "a \<newline>  b" is the one command "a b"
    lines = [l.rstrip() for l in text.split("\n") if l.strip() and not l.strip().startswith("#")]
    if lines and lines[0].startswith("#!"):
        lines = lines[1:]
    if not lines or lines[0].strip() != "set -euo pipefail":
        bad.append("the script must start with set -euo pipefail")
    lines = lines[1:] if lines else []
    if len(lines) != len(VERIFY):
        bad.append("the script has %d commands, %d are required: tag, policy, build, sign, check (rule 69's order; no Rebuild record and no apk comparison since REQ-REL-017-AC10)" % (len(lines), len(VERIFY)))
    for i, rx in enumerate(VERIFY):
        if i < len(lines) and not re.fullmatch(rx, lines[i].strip()):
            bad.append("command %d is not the pinned form: %s" % (i + 1, lines[i].strip()[:110]))
    return bad


def scan(path, jsonpath):
    if not os.path.exists(path):
        return ["missing: %s" % path]
    rel = "bin/" + os.path.basename(path)
    row = ROWS.get(rel, {"tools": [], "runs": []})
    rows = {r["path"]: r for r in json.load(open(jsonpath)).get("scripts", [])} if os.path.exists(jsonpath) else {}
    tools = set(rows.get(rel, row).get("tools", row["tools"]))
    runs = set(rows.get(rel, row).get("runs", row["runs"]))
    text, bad = open(path).read(), []
    for n, l in enumerate(text.split("\n"), 1):
        if n == 1 and l.startswith("#!"):
            continue
        bare = re.sub(r"\b(docker\.io|ghcr\.io)\b|docker://|\bpolicy make\b|cosign container image signature", " ", l)   # registry host names, the docker:// transport and the one subcommand are not commands
        for w in DENY:
            if w not in tools and re.search(r"(?<![\w./$-])" + re.escape(w) + r"(?![\w-])", bare):
                bad.append("%s:%d uses %r which the row does not list" % (os.path.basename(path), n, w))
        for m in re.finditer(r"(?<![\w.$-])((?:\./)?(?:[\w.-]+/)+[\w.-]+\.(?:sh|py))\b", l):
            p = m.group(1).lstrip("./")
            if p != rel and p not in runs:
                bad.append("%s:%d starts another script: %s" % (os.path.basename(path), n, p))
        if re.search(r"\b(PATH|BASH_ENV|ENV|LD_[A-Z_]+|PYTHON[A-Z_]*|NODE_OPTIONS)=", l):
            bad.append("%s:%d sets a PATH-like variable" % (os.path.basename(path), n))
        if re.search(r"\bset\s+-\w*x|xtrace", l):
            bad.append("%s:%d turns on tracing (it would print credentials)" % (os.path.basename(path), n))
        if re.search(r"\b(echo|printf|cat|tee)\b[^;&|]*\$\{?(%s)\b" % "|".join(sorted(CREDS)), l):
            bad.append("%s:%d prints a credential" % (os.path.basename(path), n))
        if re.search(r"melange\s+build|apko\s+build|go\s+build|docker\s+build|buildx", l):
            bad.append("%s:%d is a build command: Release builds nothing" % (os.path.basename(path), n))
        if re.search(r"git\s+(tag|push)|git/(refs|tags)", l) or (re.search(r"gh\s+release\s+create", l) and "--verify-tag" not in l):
            bad.append("%s:%d creates a tag (a release only with --verify-tag)" % (os.path.basename(path), n))
        if re.search(r"tlog-upload=false|--insecure-ignore-tlog|--skip-confirmation=false", l):
            bad.append("%s:%d turns the transparency log off" % (os.path.basename(path), n))
        if "cosign" in tools and "cosign" in row:   # a script that lists cosign only to verify or attach never signs: only bin/release-sign.sh signs
            for m in re.finditer(r"(?<![\w./$-])cosign\s+([a-z][\w-]*)", bare):
                if m.group(1) in ("sign", "sign-blob", "attest", "attest-blob", "login") and m.group(1) not in row["cosign"]:
                    bad.append("%s:%d runs cosign %s: only bin/release-sign.sh signs (this script may run cosign %s only)" % (os.path.basename(path), n, m.group(1), " and ".join(row["cosign"])))
    return bad


def listed(jsonpath, root):
    if not os.path.exists(jsonpath):
        return ["missing: %s" % jsonpath]
    rows, bad = {r["path"]: r for r in json.load(open(jsonpath)).get("scripts", [])}, []
    for p, want in list(ROWS.items()) + [("bin/witnessed.sh", None), ("bin/witnessed-local.sh", None)]:
        r = rows.get(p)
        if r is None:
            bad.append("%s is not listed in chain-scripts.json" % p); continue
        f = os.path.join(root, p)
        if not os.path.exists(f):
            bad.append("%s is listed but missing" % p); continue
        if want is None:
            continue
        if not set(want["tools"]) <= set(r.get("tools", [])) <= set(want["tools"]) | set(want.get("optional", [])) or len(r.get("tools", [])) != len(set(r.get("tools", []))):
            bad.append("%s must list exactly the tools %s (and at most %s besides), lists %s" % (p, want["tools"], want.get("optional", []), r.get("tools")))
        if r.get("signs") != want["signs"]:
            bad.append("%s must be listed with signs: %s, is %r" % (p, want["signs"], r.get("signs")))
        if want["signs"] == "other" and not r.get("reason"):
            bad.append("%s signs and must carry a reason" % p)
        if sorted(r.get("runs", [])) != sorted(want["runs"]):
            bad.append("%s may start exactly %s, lists %s" % (p, want["runs"], r.get("runs")))
    return bad


def record(path, values):
    bad, raw = [], open(path).read()
    try:
        env = json.loads(raw)
        payload = base64.b64decode(env["payload"]).decode("utf8")
        json.loads(payload)
        text = raw + "\n" + payload
    except Exception:
        return ["not a DSSE envelope with a base64 payload"]
    for n in sorted(CREDS | {"ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_RUNTIME_TOKEN", "SIGSTORE_ID_TOKEN"}):
        if n in text:
            bad.append("the record names %s" % n)
    for v in values:
        if v and v in text:
            bad.append("the record holds a credential value")
    if re.search(r"eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*", text):
        bad.append("the record holds a compact JWT")
    return bad


# the words of one line of bin/release-sign.sh as the judge reads them: a path, a variable, a quoted word (variable names are the script's own)
TOK = r'[\w./${}"-]+'
KEYRE = r'--key "?\$\{?RELEASE_KMS_KEY_REF\}?"?'
SIGCFG = r'--signing-config \.github/policy/cosign-signing-config\.json'
SIGN_BLOB_RE = re.compile(r"cosign sign-blob --yes " + KEYRE + " " + SIGCFG + " --bundle (" + TOK + ") (" + TOK + ")")
ATTEST_BLOB_RE = re.compile(r"cosign attest-blob --yes " + KEYRE + " " + SIGCFG + r" --hash " + TOK + r" --predicate release-metadata/release-manifest\.json --type https://fosterstack\.com/attestations/release-manifest/v1 --bundle (" + TOK + r") (" + TOK + ")")


def metadata(path):
    """REQ-CHAIN-007-AC13 (advisor 0386 item 2, cache-ce), S2: bin/release-signatures.sh (the Sign job's release signing step) makes the metadata: the VEX and CSAF files are generated BEFORE the signed manifest and before
    release-files.sha256, the manifest records their sha256, the vex-forms input is made from Build's verified digests and items, and nothing is signed before all of it exists. Every signature is one
    `bash bin/with-aws-token.sh kms-sign` call (R1: no cosign, no registry, no push in this script); every python3 line is `python3 -I -B` (R4)."""
    lines = [l.strip() for l in open(path).read().split("\n") if l.strip() and not l.strip().startswith("#")]
    def at(pat, start=0):
        return next((i for i in range(start, len(lines)) if re.search(pat, lines[i])), None)
    def first_call():      # the first signing CALL: a line that runs the wrapper outside a function body, or the first call of a helper function that does (a definition is not a call)
        helpers, depth = set(), None
        for i, l in enumerate(lines):
            m = re.match(r"(\w+)\(\) \{", l)
            if m and depth is None:
                depth = (m.group(1), False)
            if depth is not None:
                if "bash bin/with-aws-token.sh kms-sign " in l:
                    depth = (depth[0], True)
                if l == "}":
                    if depth[1]: helpers.add(depth[0])
                    depth = None
                continue
            if "bash bin/with-aws-token.sh kms-sign " in l or any(re.match(h + r" ", l) for h in helpers):
                return i
        return None
    marks = {"images": at(r"release-metadata\.py images "), "cp": at(r"^cp \.vex/fosterstack-cache\.openvex\.json "), "vex": at(r"python3 -I -B bin/vex-forms\.py "),
             "baseline": at(r"release-metadata\.py baseline "), "manifest": at(r"release-metadata\.py manifest "), "list": at(r"release-metadata\.py list "), "first": first_call()}
    bad = ["release-signatures.sh has no %s step" % k for k, v in marks.items() if v is None]
    if bad:
        return bad
    # G1: policy.json is made after the key-reference check and before the first signature; a failure of the command stops the script (set -e), so no `|| ...` may follow it
    made = [i for i, l in enumerate(lines) if "policy make" in l]
    key_at = at(r"bin/chain-verify\.py key-ref-check")
    if [lines[i] for i in made] != [POLICY_MAKE]:
        bad.append("release-signatures.sh must run exactly once, as one whole line, `%s` (policy.json is the file it signs as release-policy.bundle), found %s" % (POLICY_MAKE, [lines[i] for i in made]))
    elif key_at is None or not key_at < made[0] < marks["first"]:
        bad.append("the policy make line must come after the key-reference check and before the first signature")
    order = ["images", "cp", "vex", "baseline", "manifest", "list", "first"]
    for a, b in zip(order, order[1:]):
        if not marks[a] < marks[b]:
            bad.append("the %s step must come before the %s step (the VEX and CSAF files are generated before the manifest and the list, and nothing is signed before them)" % (a, b))
    for k, need in (("images", ["--items witness-build/items.json", "--digests witness-build/digests.json", "--images-dir images"]),
                    ("vex", ["--openvex .vex/fosterstack-cache.openvex.json", "release-metadata/vex-images.json", '--version "$GITHUB_REF_NAME"']),
                    ("baseline", ['--tag "$GITHUB_REF_NAME"']),
                    ("manifest", ["--items witness-build/items.json", "--vex-dir ", "--digests witness-build/digests.json", '--baseline-version "$baseline"',
                                  "--modules-dir apks/ubuntu-24.04 "])):
        for n in need:
            if n not in lines[marks[k]]:
                bad.append("the %s step must carry %s" % (k, n))
    # R1: every signature of the release is one KMS call through the token wrapper, with the pinned aws CLI, the job's key reference, the signing config and the release public key
    kms = re.compile(r'bash bin/with-aws-token\.sh kms-sign --aws /usr/local/bin/aws --key-ref "\$RELEASE_KMS_KEY_REF" --signing-config (?:"\$cfg"|\.github/policy/cosign-signing-config\.json) '
                     r'--public-key (?:"\$pub"|build/keys/release\.rsa\.pub) --(?:digest|dsse-statement) ')
    odd = [l for l in lines if "kms-sign" in l and not kms.match(l)]
    if odd:
        bad.append("every kms-sign line must be exactly `bash bin/with-aws-token.sh kms-sign --aws /usr/local/bin/aws --key-ref \"$RELEASE_KMS_KEY_REF\" --signing-config ... --public-key ... --digest|--dsse-statement ...`: %r" % odd[:2])
    if any(re.search(r"(?:^|[;&|(]\s*|\$\()(cosign|skopeo|gh)\s", l) for l in lines):
        bad.append("release-signatures.sh runs no cosign, skopeo or gh: it only makes files in release-signed/ (R1: Release pushes)")
    py = [l for l in lines if re.search(r"(?<![\w./-])python3(?![\w-])", l) and not re.search(r"python3 -I -B ", l)]
    if py:
        bad.append("every python3 line must be `python3 -I -B` (R4): %r" % py[:2])
    return bad


def removed(root):
    bad = [f"{f} still exists" for f in OLD if os.path.exists(os.path.join(root, f))]
    rp = os.path.join(root, ".github/workflows/release.yml")
    if os.path.exists(rp) and re.search(r"release-authori[sz]ation|authorize-acceptance-check", open(rp).read()):
        bad.append("release.yml still reads or writes a release-authorization predicate")
    if os.path.exists(rp) and "authorization" in (load(rp).get("jobs") or {}):
        bad.append("release.yml still has an authorization job")
    return bad


if __name__ == "__main__":
    cmd, a = sys.argv[1], sys.argv[2:]
    if cmd in ("stage", "credentials", "graph", "verify", "metadata") and not os.path.exists(a[0]):
        print("missing file: %s" % a[0]); sys.exit(1)
    fn = {"stage": lambda: stage(a[0]), "credentials": lambda: credentials(a[0]), "others": lambda: others(a[0]),
          "graph": lambda: graph(a[0]), "verify": lambda: verify(a[0]), "scan": lambda: scan(a[0], a[1]),
          "listed": lambda: listed(a[0], a[1]), "metadata": lambda: metadata(a[0]), "record": lambda: record(a[0], a[1:]), "removed": lambda: removed(a[0])}[cmd]
    try:
        bad = fn()
    except DuplicateKey as e:
        bad = [str(e)]
    print("; ".join(bad) or "ok")
    sys.exit(1 if bad else 0)
