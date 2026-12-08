#!/usr/bin/env bash
# proves: REQ-CHAIN-004-AC2, REQ-CHAIN-004-AC3, REQ-CHAIN-004-AC6, REQ-CHAIN-004-AC8, REQ-CHAIN-004-AC9, REQ-CHAIN-004-AC12, REQ-CHAIN-005-AC2, REQ-CHAIN-005-AC7
# proves: REQ-CHAIN-008-AC6
# What the real stage scripts do when run against fake cache scripts and fake tools: bin/build-stage-*.sh, the local Witness helper, the
# record-env check, the key rotation cutover and two release scripts. The shape of release.yml and of the scripts is not judged here.
# Runs on ubuntu-24.04 with: bash, timeout(1), python3 + PyYAML (apt: python3-yaml), jq, shasum.
# No network, no secrets, no keys.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
harness="$root/bin/chain-test-harness.py"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL PyYAML is required (apt: python3-yaml)"; exit 1; }
command -v jq > /dev/null || { echo "FAIL jq is required"; exit 1; }
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
# ---- behaviour of the real local helper against a stub witness (no network, no identity token) -----------------------------------------------
wl="$work/wl"; mkdir -p "${wl:?}/bin" "${wl:?}/stub" "${wl:?}/keep"
cp "$root/bin/witnessed-local.sh" "$wl/bin/witnessed-local.sh" 2>/dev/null || : > "$wl/bin/witnessed-local.sh"
cat > "$wl/stub/witness" <<'STUB'
#!/usr/bin/env bash
# a stand-in for Witness: records its arguments, checks the key it was handed, writes a record at the -o path
printf '%s\n' "$@" > "$STUB_KEEP/argv"
key=""; out=""; prev=""
for a in "$@"; do
  [ "$prev" = --signer-file-key-path ] && key=$a
  [ "$prev" = -o ] && out=$a
  prev=$a
done
[ -f "$key" ] || { echo "stub: no key file" >&2; exit 41; }
{ stat -c '%a' "$key" 2>/dev/null || stat -f '%Lp' "$key"; } > "$STUB_KEEP/keymode" 2>/dev/null
{ stat -c '%a' "$(dirname "$key")" 2>/dev/null || stat -f '%Lp' "$(dirname "$key")"; } > "$STUB_KEEP/dirmode" 2>/dev/null
cp "$key" "$STUB_KEEP/keycopy"; echo "$key" > "$STUB_KEEP/keypath"; env | grep -E '^(ACTIONS_|AWS_WEB_IDENTITY|AWS_ROLE)' > "$STUB_KEEP/envtokens" || true
case "${STUB_MODE:-ok}" in
  fail) exit 3 ;;
  sleep) echo $$ > "$STUB_KEEP/stubpid"; echo $PPID > "$STUB_KEEP/helperpid"; trap 'exit 143' TERM; : > "$STUB_KEEP/started"; sleep 30 & wait; exit 0 ;;
esac
mkdir -p "$(dirname "$out")"; printf '{"stub":"record"}\n' > "$out"
STUB
chmod +x "$wl/stub/witness"
wclean() { find "${wl:?}/tmp" "${wl:?}/keep" -mindepth 1 -delete 2>/dev/null || true; rm -rf "${wl:?}/witness-apk" "${wl:?}/witness-rebuild"; mkdir -p "${wl:?}/tmp" "${wl:?}/keep"; }
wrun() { # wrun STEP MODE  -> sets wl_rc; the helper runs in $wl with a clean runner temp folder
  wclean; wl_rc=0
  ( cd "$wl" && env -i PATH="$wl/stub:$PATH" HOME="$wl" RUNNER_TEMP="$wl/tmp" STUB_KEEP="$wl/keep" STUB_MODE="$2" \
      ACTIONS_ID_TOKEN_REQUEST_TOKEN=leak-token ACTIONS_ID_TOKEN_REQUEST_URL=https://example.invalid/t AWS_WEB_IDENTITY_TOKEN_FILE=leak-file AWS_ROLE_ARN=leak-role \
      bash bin/witnessed-local.sh "$1" true > "$wl/out.log" 2>&1 ) || wl_rc=$?; }
wrun apk ok
if [ "$wl_rc" = 0 ] && [ -f "$wl/witness-apk/apk-collection.local.json" ] && [ ! -e "$wl/witness-apk/apk-collection.json" ]; then ok "WIT2 a building step writes its record as <step>-collection.local.json and never the signed name"; else bad "WIT2 the record is not at witness-apk/apk-collection.local.json (rc=$wl_rc): $(ls "$wl" | tr '\n' ' ')"; fi
if [ "$wl_rc" = 0 ] && [ -z "$(ls -A "$wl/tmp")" ]; then ok "WIT2 the key directory is gone after a successful run (runner temp folder empty)"; else bad "WIT2 the runner temp folder still holds: $(ls -A "$wl/tmp" | tr '\n' ' ')"; fi
if [ "$(cat "$wl/keep/keymode" 2>/dev/null)" = 600 ] && [ "$(cat "$wl/keep/dirmode" 2>/dev/null)" = 700 ]; then ok "WIT2 the key file was 0600 in a 0700 directory while Witness ran (hygiene)"; else bad "WIT2 key modes: file $(cat "$wl/keep/keymode" 2>/dev/null) dir $(cat "$wl/keep/dirmode" 2>/dev/null)"; fi
if grep -q 'BEGIN PRIVATE KEY' "$wl/keep/keycopy" 2>/dev/null; then ok "WIT2 the key handed to Witness is a PEM private key made in the job"; else bad "WIT2 no PEM key reached Witness"; fi
if ! grep -qE -- '--signer-fulcio|^-t$|timestamp|audience' "$wl/keep/argv" && grep -qx -- '--signer-file-key-path' "$wl/keep/argv"; then ok "WIT2 Witness gets a file key and no Fulcio, timestamp or token flag"; else bad "WIT2 unexpected Witness arguments: $(tr '\n' ' ' < "$wl/keep/argv")"; fi
if [ -f "$wl/keep/envtokens" ] && [ ! -s "$wl/keep/envtokens" ]; then ok "WIT2 the identity-token variables are not in the environment Witness (and so the build) sees"; else bad "WIT2 the wrapped environment still holds: $(cat "$wl/keep/envtokens" 2>/dev/null)"; fi
kb=$(grep -v -- '-----' "$wl/keep/keycopy" 2>/dev/null | tr -d '\n') || kb=""
if [ -n "$kb" ] && ! grep -rqF -- "$kb" "$wl/witness-apk" "$wl/out.log"; then ok "WIT2 the key bytes appear in no record, no upload directory and no log"; else bad "WIT2 the key bytes are in a record, an upload directory or the log (or no key was made)"; fi
wrun apk fail
if [ "$wl_rc" = 3 ] && [ -z "$(ls -A "$wl/tmp")" ]; then ok "WIT2 a failing Witness run keeps its exit status (3) and the key is still destroyed"; else bad "WIT2 failure case: rc=$wl_rc, temp: $(ls -A "$wl/tmp" | tr '\n' ' ')"; fi
wrun release-sign ok
if [ "$wl_rc" = 2 ] && [ ! -e "$wl/keep/argv" ]; then ok "WIT2 a non-building step (release-sign) is refused with exit 2 before anything runs"; else bad "WIT2 release-sign was not refused (rc=$wl_rc)"; fi
wrun snapshot-rebuild ok
if [ "$wl_rc" = 0 ] && [ -f "$wl/witness-rebuild/snapshot-rebuild-collection.local.json" ]; then ok "WIT2 a snapshot step records under its release directory with the snapshot- name inside the file name"; else bad "WIT2 snapshot-rebuild record missing (rc=$wl_rc): $(ls "$wl" | tr '\n' ' ')"; fi
# a TERM signal while Witness runs: the trap destroys the key directory
wclean
( cd "$wl" && env -i PATH="$wl/stub:$PATH" HOME="$wl" RUNNER_TEMP="$wl/tmp" STUB_KEEP="$wl/keep" STUB_MODE=sleep bash bin/witnessed-local.sh apk true > "$wl/sig.log" 2>&1 ) &
wl_pid=$!; for _ in $(seq 40); do [ -e "$wl/keep/started" ] && break; sleep 0.25; done
if [ -s "$wl/keep/helperpid" ]; then kill -TERM "$(cat "$wl/keep/helperpid")" 2>/dev/null || true; fi
if [ -s "$wl/keep/stubpid" ]; then kill -TERM "$(cat "$wl/keep/stubpid")" 2>/dev/null || true; fi
for _ in $(seq 40); do { [ -s "$wl/keep/helperpid" ] && kill -0 "$(cat "$wl/keep/helperpid")" 2>/dev/null; } || break; sleep 0.25; done
wait "$wl_pid" 2>/dev/null || true
if [ -e "$wl/keep/started" ] && [ -z "$(ls -A "$wl/tmp")" ]; then ok "WIT2 a TERM signal while Witness runs still destroys the key directory (trap)"; else bad "WIT2 after TERM the runner temp folder holds: $(ls -A "$wl/tmp" | tr '\n' ' ')"; fi
# ---- the Witness record never holds the token variables (REQ-CHAIN-004-AC8); the consumer is `chain-verify.py verify` of the next stage --------
python3 - "$work" <<'PY'
import base64, json, sys
w = sys.argv[1]
def dsse(statement):
    return {"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(json.dumps(statement).encode()).decode(), "signatures": []}
def collection(variables, extra=None):
    attestations = [{"type": "https://witness.dev/attestations/environment/v0.1", "attestation": {"os": "linux", "variables": variables}},
                    {"type": "https://witness.dev/attestations/command-run/v0.1", "attestation": {"cmd": ["./bin/build-stage-apk.sh"], "exitcode": 0}}]
    if extra: attestations.append(extra)
    return {"_type": "https://in-toto.io/Statement/v0.1", "predicateType": "https://witness.testifysec.com/attestation-collection/v0.1",
            "subject": [{"name": "https://witness.dev/attestations/product/v0.1/file:digests.json", "digest": {"sha256": "a" * 64}}],
            "predicate": {"name": "apk", "attestations": attestations}}
clean = {"GITHUB_SHA": "abc", "GITHUB_REF_NAME": "v0.3.0", "RUNNER_TEMP": "/home/runner/work/_temp"}
jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvIn0.c2lnbmF0dXJl"
cases = {"clean": collection(clean),
         "masked": collection(dict(clean, ACTIONS_ID_TOKEN_REQUEST_TOKEN="masked-by-the-runner")),
         "value": collection(dict(clean, ACTIONS_ID_TOKEN_REQUEST_TOKEN="abcdef0123456789")),
         "url": collection(dict(clean, ACTIONS_ID_TOKEN_REQUEST_URL="https://pipelines.actions.githubusercontent.com/x?api-version=2.0")),
         "runtime": collection(dict(clean, ACTIONS_RUNTIME_TOKEN="masked-by-the-runner")),
         "ghtoken": collection(dict(clean, GH_TOKEN="masked-by-the-runner")),
         "githubtoken": collection(dict(clean, GITHUB_TOKEN="masked-by-the-runner")),
         "ghs": collection(dict(clean, SOMETHING="ghs_" + "A" * 36)),
         "jwt": collection(dict(clean, SOMETHING=jwt)),
         "githubatt": collection(clean, {"type": "https://witness.dev/attestations/github/v0.1", "attestation": {"jwt": {"raw": jwt}}})}
for name, statement in cases.items():
    json.dump(dsse(statement), open("%s/env_%s.json" % (w, name), "w"))          # every record is a DSSE envelope: the names sit inside base64
json.dump(cases["clean"], open(w + "/env_bare.json", "w"))                        # a bare Statement is not what Witness -o writes
assert "ACTIONS_ID_TOKEN_REQUEST_TOKEN" not in open(w + "/env_masked.json").read(), "fixture: the name must be hidden inside the base64 payload"
PY
CV="$root/bin/chain-verify.py"
# record_env ok|refuse LABEL WORD NAME   the product check: `chain-verify.py record-env` is what `verify` runs on a build, rebuild or check record
record_env() {
  local want=$1 label=$2 word=$3 f="$work/env_$4.json" rc=0
  python3 "$CV" record-env --record "$f" > /dev/null 2> "$work/cv.err" || rc=$?
  if grep -q Traceback "$work/cv.err" 2> /dev/null; then bad "$label -> a Python traceback is a crash, not a refusal"
  elif [ "$want" = ok ]; then if [ "$rc" = 0 ]; then ok "$label"; else bad "$label -> exit $rc: $(head -c 140 "$work/cv.err" | tr '\n' ' ')"; fi
  elif [ "$rc" = 1 ] && grep -Eq '^refused at (build|rebuild): ' < <(head -1 "$work/cv.err") && grep -Fq -- "$word" "$work/cv.err"; then ok "$label"
  else bad "$label -> exit $rc, wanted 1 'refused at <stage>:' naming '$word': $(head -c 140 "$work/cv.err" | tr '\n' ' ')"; fi
}
[ -f "$CV" ] && ok "bin/chain-verify.py exists" || bad "bin/chain-verify.py does not exist"
record_env ok     "AC8 record-env: a clean DSSE record is accepted" "" clean
record_env refuse "AC8 record-env: a masked ACTIONS_ID_TOKEN_REQUEST_TOKEN inside the base64 payload is refused and named" ACTIONS_ID_TOKEN_REQUEST_TOKEN masked
record_env refuse "AC8 record-env: a real-looking value is refused and named" ACTIONS_ID_TOKEN_REQUEST_TOKEN value
record_env refuse "AC8 record-env: ACTIONS_ID_TOKEN_REQUEST_URL" ACTIONS_ID_TOKEN_REQUEST_URL url
record_env refuse "AC8 record-env: ACTIONS_RUNTIME_TOKEN" ACTIONS_RUNTIME_TOKEN runtime
record_env refuse "AC8 record-env: GH_TOKEN" GH_TOKEN ghtoken
record_env refuse "AC8 record-env: a GitHub token value" "GitHub token" ghs
record_env refuse "AC8 record-env: a compact JWT in a variable value" JWT jwt
record_env refuse "AC8 record-env: the github attestor's raw token" JWT githubatt
rc=0; python3 "$CV" record-env --record "$work/does-not-exist.json" > /dev/null 2>&1 || rc=$?
if [ -f "$CV" ] && [ "$rc" = 2 ]; then
  ok "AC8 a missing record is a usage error (exit 2), not a clean pass"
else
  bad "AC8 a missing record: exit $rc, wanted 2 (and the script must exist)"
fi
# ---- the stage scripts RUN against fake cache scripts (REQ-CHAIN-004-AC3, AC6, AC9; REQ-CHAIN-005-AC2) ---------------------------------------
# bin/chain-test-harness.py builds a throw-away tree; the expected digests.json and items.json come from its ORACLE, never from anything the
# implementation wrote. The scripts run with the REAL items-apk and items-merge (MODE real); the version-from-STEP
# cases below use the fake chain-verify.py (MODE oracle). Each function below covers one kind, so a wrong script fails its cases and the summary still prints.
# the four assemble kinds (assemble, rebuild-assemble, snapshot-assemble, snapshot-rebuild-assemble)
# are the one script run with its STEP
file_of() { case "$1" in *assemble) echo assemble;; *) echo "$1";; esac; }
script_of() { echo "$root/bin/build-stage-$(file_of "$2").sh"; }
step_of() {
  case "$1" in assemble) echo apk;; rebuild-assemble) echo rapk;; snapshot-assemble) echo snapshot-apk;;
    snapshot-rebuild-assemble) echo snapshot-rapk;; esac
}
mk() { python3 "$harness" mktree "$1" "$2" "$3" "$4" "$5" > /dev/null; }       # mk DIR KIND SCRIPT MODE TAG
# with_timeout SECONDS COMMAND...: a stuck stage fails its case, and one that ignores TERM is killed
with_timeout() { timeout -k 2 "$@"; }
rc=0; with_timeout 1 bash -c "trap '' TERM; sleep 30" || rc=$?
if [ "$rc" = 137 ]; then
  ok "with_timeout kills a child that ignores TERM"
else
  bad "with_timeout left a child that ignores TERM alive (exit $rc)"
fi
# run_stage DIR KIND MODE TAG [ENV=VAL...] -> the exit status (124 or 137 if it hangs)
run_stage() {
  local dir=$1 kind=$2 mode=$3 tag=$4 words=() ref; shift 4
  # the assemble script takes the STEP only; its version comes from GITHUB_REF_NAME (tag minus v)
  # or is 0.0.0-rc.1 in a snapshot
  if [ -n "$(step_of "$kind")" ]; then
    words=("$(step_of "$kind")")
  fi
  ( cd "$dir" && if with_timeout 120 env GITHUB_ACTIONS=true "$@" GITHUB_REF_NAME="${REF_NAME:-$tag}" TAG="$tag" ITEMS_MODE="$mode" \
        HARNESS_DIR="$root/bin" REAL_CV="$CV" \
        GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 PATH="$dir/bin:$PATH" \
        bash "./bin/build-stage-$(file_of "$kind").sh" ${words[@]+"${words[@]}"} \
          > stage.out 2> stage.err; then echo 0; else echo $?; fi )
}
n_calls() { grep -c -- "$1" "$2/calls.log" 2> /dev/null || true; }                         # n_calls REGEX DIR
line_of() { grep -n -- "$1" "$2/calls.log" 2> /dev/null | head -1 | cut -d: -f1 || true; }  # line_of REGEX DIR
# 0710: the base-layout apk is built once, after the last fscache build, with the same date; none of --variant,
# --go-archive, --signing-key, --recipe
bl_check() { # bl_check LABEL DIR VERSION
  local label=$1 d=$2 v=$3 nb nl
  nb=$(grep -n -- '^apk ' "$d/calls.log" 2> /dev/null | tail -1 | cut -d: -f1 || true); nl=$(line_of '^baselayout ' "$d")
  if [ "$(n_calls '^baselayout ' "$d")" = 1 ] && [ -n "$nb" ] && [ -n "$nl" ] && [ "$nb" -lt "$nl" ] \
     && grep -Eq -- "^baselayout --arch [^ ]+ --version $v --source-dir \. --repo archive --keyring archive/keys/wolfi-signing\.rsa\.pub --melange-lock build/locks/melange\.lock --out out SDE=1700000000$" "$d/calls.log" \
     && ! grep -Eq -- '^baselayout .*(--variant|--go-archive|--signing-key|--recipe)' "$d/calls.log"; then
    ok "0710 $label: the base-layout apk is built once, after both fscache builds, with the same date and none of --variant, --go-archive, --signing-key, --recipe"
  else
    bad "0710 $label: the base-layout build call: $(grep '^baselayout ' "$d/calls.log" 2> /dev/null | tr '\n' '|' | cut -c1-200)"
  fi
}
json_of() { python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1])), sort_keys=True))' "$1" 2> /dev/null || true; }
oracle() { python3 "$harness" "$@" 2> /dev/null || true; }
fails() { # fails DIR SCRIPT MODE TAG LABEL ENVVAR NOT-CALLED-REGEX   a stage that is made to fail must exit non-zero, leave no fragment, and not go on
  local d=$1 rc calls; mk "$d" apk "$2" "$3" "$4"; rc=$(run_stage "$d" apk "$3" "$4" "$6"); calls=$(cat "$d/calls.log" 2> /dev/null || true)
  if [ "$rc" != 0 ] && [ ! -e "$d/out/items-apk.json" ] && { [ -z "$7" ] || ! grep -Eq -- "$7" <<< "$calls"; }; then
    ok "AC6 apk: $5"
  else
    bad "AC6 apk: $5 -> rc=$rc calls=$(tr '\n' '|' <<< "$calls" | cut -c1-160)"
  fi
}
beh_apk() { # beh_apk TAGNAME SCRIPT MODE VERSIONTAG
  local t=$1 s=$2 mode=$3 v=$4 d="$work/b-apk-$1-$4" rc calls pk
  pk=$(oracle apkname standard "$v"); pk=${pk#fscache-}; pk=${pk%-r0.apk}
  mk "$d" apk "$s" "$mode" "$v"; rc=$(run_stage "$d" apk "$mode" "$v"); calls=$(cat "$d/calls.log" 2> /dev/null || true)
  if [ "$rc" = 0 ] && [ "$(n_calls '^apk ' "$d")" = 2 ] && [ "$(n_calls '^version ' "$d")" = 2 ]; then
    ok "AC3 $t apk $v: both variants build, then both version checks"
  else
    bad "AC3 $t apk $v: exit $rc, calls: $(tr '\n' '|' <<< "$calls" | cut -c1-200)"
  fi
  if grep -Fq "version standard $(oracle apkname standard "$v")" <<< "$calls" && grep -Fq "version fips $(oracle apkname fips "$v")" <<< "$calls" \
     && [ "$(n_calls "--version ${v#v} " "$d")" = 3 ]; then
    ok "AC3 $t apk $v: --version is the tag minus v (${v#v}) and the version check finds fscache-$pk-r0.apk and the fips apk (PROPOSED names)"
  else
    bad "AC3 $t apk $v: version or apk names: $(tr '\n' '|' <<< "$calls" | cut -c1-200)"
  fi
  if [ "$(n_calls 'SDE=1700000000' "$d")" = 3 ] && ! grep -q 'SDE=unset' "$d/calls.log"; then
    ok "AC6 $t apk $v: SOURCE_DATE_EPOCH (the tagged commit's time from cache's script) reaches both builds and the base-layout build"
  else
    bad "AC6 $t apk $v: SOURCE_DATE_EPOCH not exported to both builds"
  fi
  bl_check "$t apk $v" "$d" "${v#v}"
  if [ -f "$d/env-apk.txt" ] && ! grep -Eq '^(GH_TOKEN|RELEASE_KMS_KEY_REF|GOPROXY|HTTPS_PROXY|HTTP_PROXY|https_proxy)=' "$d/env-apk.txt" \
     && ! grep -q 'SENTINEL-GH-TOKEN' "$d/env-apk.txt"; then
    ok "AC6 $t apk $v: cache's script sees no GH_TOKEN (not the name, not the value) and none of the variables it refuses"
  else
    bad "AC6 $t apk $v: GH_TOKEN or a refused variable reached build-apk.sh"
  fi
  if [ "$(json_of "$d/out/items-apk.json")" = "$(oracle fragment "$(uname -m)" "$v")" ]; then
    ok "AC9 $t apk $v: out/items-apk.json (inside the uploaded directory) is exactly the oracle's fragment"
  else
    bad "AC9 $t apk $v: out/items-apk.json differs from the oracle"
  fi
  if [ "$v" = v0.3.0 ]; then
    fails "$d" "$s" "$mode" "$v" "a failing --print-source-date-epoch stops the job before any build (the export cannot mask it)" FAKE_SDE_RC=1 '^apk '
    fails "$d" "$s" "$mode" "$v" "build-apk.sh exit 2 (a named refusal) stops before the version checks" FAKE_APK_RC=2 '^version '
    fails "$d" "$s" "$mode" "$v" "build-apk.sh exit 4 (a network attempt in the sealed call) stops before the version checks" FAKE_APK_RC=4 '^version '
    fails "$d" "$s" "$mode" "$v" "a refused version check fails the job and leaves no items fragment" FAKE_VERSION_RC=1 ''
  fi
}
beh_assemble() { # beh_assemble TAGNAME SCRIPT MODE VERSIONTAG
  local t=$1 s=$2 mode=$3 v=$4 d="$work/b-asm-$1-$4" rc calls nv nb ni gd gi
  mk "$d" assemble "$s" "$mode" "$v"; rc=$(run_stage "$d" assemble "$mode" "$v"); calls=$(cat "$d/calls.log" 2> /dev/null || true)
  nv=$(line_of 'verify verify ' "$d"); nb=$(line_of 'verify bind ' "$d"); ni=$(line_of '^image ' "$d")
  if [ "$rc" = 0 ] && [ -z "$nv" ] && [ "$(n_calls 'verify bind --local --step apk' "$d")" = 2 ] \
     && [ -n "$nb" ] && [ -n "$ni" ] && [ "$nb" -lt "$ni" ]; then
    ok "AC3 $t assemble $v: no verify (the apk records are local, unsigned), both artifact directories are bound to them, then the repo is built, then the images"
  else
    bad "AC3 $t assemble $v: rc=$rc verify=$nv bind=$nb image=$ni"
  fi
  if [ "$(n_calls 'SDE=1700000000' "$d")" = 3 ] && ! grep -q 'SDE=unset' "$d/calls.log"; then
    ok "AC6 $t assemble $v: SOURCE_DATE_EPOCH reaches both image builds and the archives"
  else
    bad "AC6 $t assemble $v: SOURCE_DATE_EPOCH missing on an image build or the archives"
  fi
  if [ -f "$d/melange-repo/x86_64/$(oracle apkname standard "$v")" ] && [ -d "$d/melange-repo/aarch64" ]; then
    ok "AC3 $t assemble $v: the melange repo holds both architectures' apks, each from its own verified directory"
  else
    bad "AC3 $t assemble $v: the melange repo is incomplete"
  fi
  gd=$(json_of "$d/digests.json"); gi=$(json_of "$d/items.json")
  if [ "$rc" = 0 ] && [ "$gd" = "$(oracle expect "$d" assemble digests "$v")" ] && [ -n "$gd" ]; then
    ok "AC9 $t assemble $v: digests.json is exactly the oracle's (2 images, 4 apks by apk-tool digest, 4 archives)"
  else
    bad "AC9 $t assemble $v: rc=$rc digests.json differs from the oracle (got '${gd:0:100}')"
  fi
  if [ "$rc" = 0 ] && [ "$gi" = "$(oracle expect "$d" assemble items "$v")" ] && [ -n "$gi" ]; then
    ok "AC9 $t assemble $v: items.json is exactly the oracle's 32 items"
  else
    bad "AC9 $t assemble $v: rc=$rc items.json differs from the oracle (got '${gi:0:100}')"
  fi
  if [ -n "$gd" ] && python3 - "$d" <<'PY'
import json, re, sys
digests = json.load(open(sys.argv[1] + "/digests.json")); items = json.load(open(sys.argv[1] + "/items.json"))
assert len(digests) == 10, "digests.json must hold exactly the ten digests"
for name, value in digests.items():             # PR 1's schema (REQ-CHAIN-001-AC2): names [a-z0-9-]+, values sha256 and 64 lower-case hex
    assert re.fullmatch(r"[a-z0-9-]+", name) and re.fullmatch(r"sha256:[0-9a-f]{64}", value), name
    item = name.replace("-amd64", "-x86_64").replace("-arm64", "-aarch64") if name.startswith("apk-") else name
    assert items[item] == value, name
PY
  then ok "AC9 $t assemble $v: digests.json passes PR 1's schema and equals items.json for the same names"
  else bad "AC9 $t assemble $v: digests.json off-schema or unequal to items.json"
  fi
  mk "$d" assemble "$s" "$mode" "$v"; rc=$(run_stage "$d" assemble "$mode" "$v")
  if [ "$rc" = 0 ] && python3 - "$d" "$harness" "$v" <<'PY'
import importlib.util, json, os, subprocess, sys
d, harness, tag = sys.argv[1], sys.argv[2], sys.argv[3]
spec = importlib.util.spec_from_file_location("h", harness); h = importlib.util.module_from_spec(spec); spec.loader.exec_module(h)
vex = ".vex/fosterstack-cache.openvex.json"
items = json.load(open(d + "/items.json"))
for image in ("production", "fips"):
    base = h.image_outputs(image, tag)["digest"]                      # the built index, from the oracle
    layout = "out/" + image
    r = subprocess.run([sys.executable, "bin/vex-index.py", "verify-layout", "--layout", layout, "--vex", vex, "--base-digest", base], cwd=d, capture_output=True, text=True)
    assert r.returncode == 0, "%s: verify-layout: %s" % (image, r.stderr)           # AC1: exactly one attestation child per platform carrying the file; AC3: the rest unchanged
    top = json.load(open("%s/%s/index.json" % (d, layout)))
    final = top["manifests"][0]["digest"]
    assert final != base and items["image-" + image] == final == open("%s/out/%s.digest" % (d, image)).read().strip(), image   # the digest Build records is the final index's
    fb = open("%s/%s/blobs/sha256/%s" % (d, layout, final.split(":")[1]), "rb").read()
    kids = json.loads(fb)["manifests"]
    atts = [k for k in kids if (k.get("annotations") or {}).get("vnd.docker.reference.type") == "attestation-manifest"]
    assert len(kids) == 4 and len(atts) == 2, image                                  # two platforms, one attestation child each
    assert kids[:2] == json.loads(open("%s/%s/blobs/sha256/%s" % (d, layout, base.split(":")[1]), "rb").read())["manifests"], image   # AC3: the original entries first and unchanged
    # "content" cannot drift into "roughly the same" (advisor, Oct 16): every attestation's statement holds the VEX document in Scout's form, and a copy of the file with ONE value changed
    # (a statement's impact text, then the document's version) is refused by the layout check
    doc = json.load(open(d + "/" + vex))
    IMG = "pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache"
    def scout_form(vex):   # REQ-REL-010-AC1: the image's own product with subcomponents is replaced by them (once each, in order); any other product is unchanged
        out = json.loads(json.dumps(vex))
        for st in out["statements"]:
            products = []
            for p in st["products"]:
                for q in (p["subcomponents"] if IMG in (p.get("@id"), (p.get("identifiers") or {}).get("purl")) and p.get("subcomponents") else [p]):
                    if q not in products:
                        products.append(q)
            st["products"] = products
        return out
    blob = lambda dg: open("%s/%s/blobs/sha256/%s" % (d, layout, dg.split(":")[1]), "rb").read()
    for att in atts:
        manifest = json.loads(blob(att["digest"]))
        statement = json.loads(blob(manifest["layers"][0]["digest"]))
        assert statement["predicate"] == scout_form(doc), "%s: an attestation does not hold the VEX document in the form Docker Scout applies" % image
    for label, edit in (("impact text", lambda x: x["statements"][0].__setitem__("impact_statement", str(x["statements"][0].get("impact_statement", "")) + " changed")),
                        ("document version", lambda x: x.__setitem__("version", x["version"] + 1))):
        other = json.loads(json.dumps(doc)); edit(other)
        json.dump(other, open(d + "/other-vex.json", "w"))
        r = subprocess.run([sys.executable, "bin/vex-index.py", "verify-layout", "--layout", layout, "--vex", "other-vex.json", "--base-digest", base], cwd=d, capture_output=True, text=True)
        assert r.returncode == 2, "%s: a VEX file with a changed %s was accepted by verify-layout" % (image, label)
PY
  then ok "REQ-REL-010-AC1/AC3 $t assemble $v: each image's index is the final index (one attestation child per platform, the rest as built), and Build records its digest"
  else bad "REQ-REL-010-AC1/AC3 $t assemble $v: rc=$rc, the final index is not what the VEX attach must leave"
  fi
  if [ "$v" = v0.3.0 ]; then
    for what in missing empty notjson; do
      mk "$d" assemble "$s" "$mode" "$v"
      case "$what" in missing) rm "$d/.vex/fosterstack-cache.openvex.json" ;; empty) printf '{}' > "$d/.vex/fosterstack-cache.openvex.json" ;;
                      notjson) printf 'not json' > "$d/.vex/fosterstack-cache.openvex.json" ;; esac
      rc=$(run_stage "$d" assemble "$mode" "$v")
      if [ "$rc" != 0 ] && [ ! -e "$d/digests.json" ] && [ ! -e "$d/items.json" ]; then
        ok "REQ-REL-010-AC1 $t assemble: a VEX file that is $what stops Build before digests.json is written"
      else
        bad "REQ-REL-010-AC1 $t assemble: a VEX file that is $what -> rc=$rc digests=$([ -e "$d/digests.json" ] && echo written || echo absent)"
      fi
    done
  fi
  if [ "$v" = v0.3.0 ]; then
    mk "$d" assemble "$s" "$mode" "$v"; rc=$(run_stage "$d" assemble "$mode" "$v" FAKE_BIND_RC=1); calls=$(cat "$d/calls.log" 2> /dev/null || true)
    if [ "$rc" != 0 ] && ! grep -q '^image ' <<< "$calls" && [ ! -e "$d/digests.json" ]; then
      ok "AC3 $t assemble: a refused apk record stops the job before any image"
    else
      bad "AC3 $t assemble: refused record -> rc=$rc"
    fi
    mk "$d" assemble "$s" "$mode" "$v"
    printf 'tampered' >> "$d/apk/ubuntu-24.04-arm/aarch64/fscache-0.3.0-r0.apk"
    rc=$(run_stage "$d" assemble "$mode" "$v")
    calls=$(cat "$d/calls.log" 2> /dev/null || true)
    if [ "$rc" != 0 ] && ! grep -q '^image ' <<< "$calls" && [ ! -e "$d/digests.json" ]; then
      ok "AC3 $t assemble: an apk whose bytes differ from the verified record stops the job before any image (rule 58)"
    else
      bad "AC3 $t assemble: tampered apk -> rc=$rc"
    fi
    mk "$d" assemble "$s" "$mode" "$v"; printf 'extra' > "$d/apk/ubuntu-24.04/x86_64/smuggled.apk"; rc=$(run_stage "$d" assemble "$mode" "$v")
    if [ "$rc" != 0 ] && [ ! -e "$d/digests.json" ]; then
      ok "AC3 $t assemble: a file in the artifact that the record does not hold stops the job"
    else
      bad "AC3 $t assemble: smuggled file -> rc=$rc"
    fi
    mk "$d" assemble "$s" "$mode" "$v"; rc=$(run_stage "$d" assemble "$mode" "$v" FAKE_IMAGE_RC=4)
    if [ "$rc" != 0 ] && [ ! -e "$d/digests.json" ] && [ ! -e "$d/items.json" ]; then
      ok "AC6 $t assemble: assemble-image.sh failing (exit 4) leaves no digests.json"
    else
      bad "AC6 $t assemble: image failure -> rc=$rc"
    fi
  fi
}
beh_rebuild_apk() { # beh_rebuild_apk TAGNAME SCRIPT MODE VERSIONTAG
  local t=$1 s=$2 mode=$3 v=$4 d="$work/b-rba-$1-$4" rc nb
  mk "$d" rebuild-apk "$s" "$mode" "$v"; rc=$(run_stage "$d" rebuild-apk "$mode" "$v")
  nb=$(line_of '^apk ' "$d")
  if [ "$rc" = 0 ] && [ -n "$nb" ] && [ "$(n_calls 'SDE=1700000000' "$d")" = 3 ] \
     && [ -f "$d/out/items-apk.json" ]; then
    ok "005-AC2 $t rebuild-apk $v: the same builds with the same date, then the fragment"
  else
    bad "005-AC2 $t rebuild-apk $v: rc=$rc build=$nb"
  fi
  bl_check "$t rebuild-apk $v" "$d" "${v#v}"
}
beh_rebuild_assemble() { # beh_rebuild_assemble TAGNAME SCRIPT MODE VERSIONTAG
  local t=$1 s=$2 mode=$3 v=$4 d="$work/b-rbs-$1-$4" rc calls n3 n4 n5 n6
  mk "$d" rebuild-assemble "$s" "$mode" "$v"
  printf '{"image-fips":"sha256:%s","image-production":"sha256:%s"}' "$(printf f | sha256sum | cut -c1-64)" "$(printf p | sha256sum | cut -c1-64)" > "$d/build-in/digests.json"   # the digest list Build attested, not the harness' empty one
  rc=$(run_stage "$d" rebuild-assemble "$mode" "$v"); calls=$(cat "$d/calls.log" 2> /dev/null || true)
  # REQ-CHAIN-005-AC2 (Astra R2): Rebuild's own record must carry the product file:digests.json with Build's bytes, because Release's stage-start for Rebuild compares the sha256 of Build's digest file with it
  if [ "$rc" = 0 ] && [ -f "$d/digests.json" ] && [ ! -L "$d/digests.json" ] && cmp -s "$d/digests.json" "$d/build-in/digests.json" && [ -s "$d/digests.json" ]; then
    ok "005-AC2 $t rebuild-assemble $v: digests.json at the repository root is Build's digest list byte for byte (the product Release's stage-start asks Rebuild's record for)"
  else
    bad "005-AC2 $t rebuild-assemble $v: no byte-identical root digests.json (rc=$rc, $(ls "$d" 2> /dev/null | tr '\n' ' ' | head -c 120))"
  fi
  n3=$(line_of 'verify bind ' "$d")
  n4=$(line_of '^image ' "$d")
  n5=$(line_of 'verify items-merge' "$d")
  n6=$(line_of 'verify rebuild-compare' "$d")
  if [ "$rc" = 0 ] && [ -n "$n3" ] && [ -n "$n4" ] && [ -n "$n5" ] && [ -n "$n6" ] \
     && [ "$n3" -lt "$n4" ] && [ "$n4" -lt "$n5" ] && [ "$n5" -lt "$n6" ]; then
    ok "005-AC2 $t rebuild-assemble $v: local binds, images, merge, compare in that order"
  else
    bad "005-AC2 $t rebuild-assemble $v: rc=$rc order=$n3 $n4 $n5 $n6"
  fi
  if [ "$rc" = 0 ] && jq -e '.equal == true' "$d/witness-rebuild/verdict.json" > /dev/null 2>&1; then
    ok "005-AC3 $t rebuild-assemble $v: an identical rebuild writes an equal verdict"
  else
    bad "005-AC3 $t rebuild-assemble $v: rc=$rc verdict=$(head -c 100 "$d/witness-rebuild/verdict.json" 2> /dev/null)"
  fi
  if [ "$v" = v0.3.0 ]; then
    mk "$d" rebuild-assemble "$s" "$mode" "$v"
    python3 - "$d/build-in/items.json" <<'PY'
import json, sys
p = sys.argv[1]; items = json.load(open(p)); k = "image-fips"; items[k] = items[k][:-1] + ("0" if items[k][-1] != "0" else "1"); json.dump(items, open(p, "w"))
PY
    rc=$(run_stage "$d" rebuild-assemble "$mode" "$v")
    if [ "$rc" != 0 ] && jq -e '.equal == false' "$d/witness-rebuild/verdict.json" > /dev/null 2>&1 && grep -q 'image-fips' "$d/stage.err"; then
      ok "005-AC3 $t rebuild-assemble: a differing Build item blocks the job and the verdict names it"
    else
      bad "005-AC3 $t rebuild-assemble: differing item -> rc=$rc"
    fi
    mk "$d" rebuild-assemble "$s" "$mode" "$v"
    python3 - "$d/.vex/fosterstack-cache.openvex.json" <<'PY'
import json, sys
p = sys.argv[1]; doc = json.load(open(p)); doc["version"] = doc["version"] + 1; json.dump(doc, open(p, "w"))
PY
    rc=$(run_stage "$d" rebuild-assemble "$mode" "$v")
    if [ "$rc" != 0 ] && jq -e '.equal == false' "$d/witness-rebuild/verdict.json" > /dev/null 2>&1 && grep -q 'image-production' "$d/stage.err"; then
      ok "REQ-REL-010-AC2 $t rebuild-assemble: a VEX file that differs from Build's changes the final index and Rebuild's comparison blocks on the image digest"
    else
      bad "REQ-REL-010-AC2 $t rebuild-assemble: a different VEX file -> rc=$rc"
    fi
    mk "$d" rebuild-assemble "$s" "$mode" "$v"
    rc=$(run_stage "$d" rebuild-assemble "$mode" "$v" FAKE_BIND_RC=1)
    calls=$(cat "$d/calls.log" 2> /dev/null || true)
    if [ "$rc" != 0 ] && ! grep -q '^image ' <<< "$calls"; then
      ok "005-AC2 $t rebuild-assemble: a refused record stops the job before any image"
    else
      bad "005-AC2 $t rebuild-assemble: refused record -> rc=$rc"
    fi
  fi
}
# ---- the snapshot scripts RUN against the same fakes (REQ-CHAIN-004-AC12): no tag, no version check, no policy, no verify ---------------
# The run is a pull request's: GITHUB_REF_NAME is 123/merge, which is no tag, so a snapshot script that read the tag would fail or pass a wrong version.
# The version cache's scripts get is the fixed snapshot one; the oracle is computed for the tag v0.0.0-rc.1 that names it.
SNAP_TAG=v0.0.0-rc.1
# tag_cases KIND AC TAGNAME SCRIPT MODE DIR: what the snapshot apk scripts do with the tags at HEAD (two cases).
# Go stamps the HIGHEST semver tag at HEAD, so every other
# local v* tag is deleted first (git tag -d, never pushed or fetched), then v0.0.0-rc.1 is made, then any tag left over (a non-v* tag) is refused by name.
tag_cases() {
  local kind=$1 ac=$2 t=$3 s=$4 mode=$5 d=$6 rc calls del forced firstbuild
  mk "$d" "$kind" "$s" "$mode" "$SNAP_TAG"
  rc=$(run_stage "$d" "$kind" "$mode" "$SNAP_TAG" "FAKE_TAGS_AT_HEAD=v0.3.0 v0.2.9"); calls=$(cat "$d/calls.log" 2> /dev/null || true)
  del=$(line_of 'git tag -d v0.3.0' "$d"); forced=$(line_of 'git tag --force v0.0.0-rc.1 HEAD' "$d"); firstbuild=$(line_of '^apk ' "$d")
  if [ "$rc" = 0 ] && [ -n "$del" ] && [ -n "$forced" ] && [ -n "$firstbuild" ] && [ "$del" -lt "$forced" ] && [ "$forced" -lt "$firstbuild" ] \
     && [ "$(n_calls 'git tag -d v0.2.9' "$d")" = 1 ] && [ "$(n_calls 'git tag -d v0.3.0' "$d")" = 1 ] && ! grep -q 'git tag -d v0.0.0-rc.1' <<< "$calls" \
     && [ "$(cat "$d/fake-tags.txt")" = v0.0.0-rc.1 ] && ! grep -Eq 'git (push|fetch)' <<< "$calls" \
     && [ "$(n_calls "--version ${SNAP_TAG#v} " "$d")" = 3 ]; then
    ok "$ac $t $kind: the other local v* tags at HEAD (v0.3.0, v0.2.9) are deleted BEFORE v0.0.0-rc.1 is made and before any build; nothing pushed or fetched"
  else
    bad "$ac $t $kind: v0.3.0 v0.2.9 at HEAD -> rc=$rc, tags left: $(tr '\n' ' ' < "$d/fake-tags.txt" 2> /dev/null)," \
        "calls: $(tr '\n' '|' <<< "$calls" | cut -c1-200)"
  fi
  # the GUARD (advisor, Oct 9 night): outside GitHub Actions the script refuses BEFORE any git tag, so nothing is deleted on a developer's clone
  local v ok_all=yes
  for v in "" false FALSE TRUE 1 "true "; do
    mk "$d" "$kind" "$s" "$mode" "$SNAP_TAG"
    rc=$(run_stage "$d" "$kind" "$mode" "$SNAP_TAG" "GITHUB_ACTIONS=$v" "FAKE_TAGS_AT_HEAD=v0.3.0 keep-me"); calls=$(cat "$d/calls.log" 2> /dev/null || true)
    if [ "$rc" = 0 ] || ! grep -q 'outside GitHub Actions' "$d/stage.err" || grep -q 'git tag' <<< "$calls" || grep -q '^apk ' <<< "$calls" \
       || [ -e "$d/fake-tags.txt" ]; then      # the fake git creates the tag list on its first use: no file means git was never run
      ok_all=no
      bad "$ac $t $kind: GITHUB_ACTIONS='$v' -> rc=$rc, err: $(head -c 100 "$d/stage.err" 2> /dev/null), calls: $(tr '\n' '|' <<< "$calls" | cut -c1-120)"
    fi
  done
  if [ "$ok_all" = yes ]; then
    ok "$ac $t $kind: with GITHUB_ACTIONS unset, false, FALSE, TRUE, 1 or 'true ' the script exits non-zero naming the reason before any git tag"
  fi
  mk "$d" "$kind" "$s" "$mode" "$SNAP_TAG"
  rc=$(run_stage "$d" "$kind" "$mode" "$SNAP_TAG" "FAKE_TAGS_AT_HEAD=v0.3.0 keep-me"); calls=$(cat "$d/calls.log" 2> /dev/null || true)
  if [ "$rc" != 0 ] && grep -q 'keep-me' "$d/stage.err" && ! grep -q '^apk ' <<< "$calls" && ! grep -q 'git tag -d keep-me' <<< "$calls" \
     && ! grep -Eq 'git tag (--force )?v0.3.0|git (push|fetch)' <<< "$calls" \
     && grep -qx keep-me "$d/fake-tags.txt" && ! grep -qx v0.3.0 "$d/fake-tags.txt"; then
    ok "$ac $t $kind: a tag that is not a v* tag (keep-me) at HEAD fails the job naming it, before any build; it is not deleted and nothing is restored"
  else
    bad "$ac $t $kind: keep-me at HEAD -> rc=$rc, err: $(head -c 120 "$d/stage.err" 2> /dev/null), tags: $(tr '\n' ' ' < "$d/fake-tags.txt" 2> /dev/null)"
  fi
}
beh_snapshot_apk() { # beh_snapshot_apk TAGNAME SCRIPT MODE
  local t=$1 s=$2 mode=$3 d="$work/b-sapk-$1" rc calls
  REF_NAME=123/merge; mk "$d" snapshot-apk "$s" "$mode" "$SNAP_TAG"
  rc=$(run_stage "$d" snapshot-apk "$mode" "$SNAP_TAG"); calls=$(cat "$d/calls.log" 2> /dev/null || true)
  tagline=$(line_of 'git tag --force v0.0.0-rc.1 HEAD' "$d"); firstbuild=$(line_of '^apk ' "$d")
  if [ "$rc" = 0 ] && [ "$(n_calls 'git tag --force' "$d")" = 1 ] && [ -n "$tagline" ] && [ -n "$firstbuild" ] && [ "$tagline" -lt "$firstbuild" ] \
     && ! grep -q 'git push' "$d/calls.log"; then
    ok \
        "AC12 $t snapshot-apk: a LOCAL tag v0.0.0-rc.1 is made at HEAD before the first build (cache's driver wants the stamp v<version>); nothing is pushed"
  else
    bad "AC12 $t snapshot-apk: tag line $tagline, first build $firstbuild, calls: $(tr '\n' '|' <<< "$calls" | cut -c1-200)"
  fi
  tag_cases snapshot-apk AC12 "$t" "$s" "$mode" "$d"
  mk "$d" snapshot-apk "$s" "$mode" "$SNAP_TAG"
  rc=$(run_stage "$d" snapshot-apk "$mode" "$SNAP_TAG" RELEASE_KMS_KEY_REF=SENTINEL-RELEASE-KEY)
  if [ "$rc" != 0 ] && [ ! -e "$d/out/items-apk.json" ]; then
    ok "AC12 $t snapshot-apk: a runner that holds the release signing key makes cache's driver refuse (exit 2): the stage never passes or uses it"
  else
    bad "AC12 $t snapshot-apk: release key in the environment -> rc=$rc"
  fi
  mk "$d" snapshot-apk "$s" "$mode" "$SNAP_TAG"; run_stage "$d" snapshot-apk "$mode" "$SNAP_TAG" > /dev/null
  if [ "$(head -1 "$d/out/$(uname -m)/$(oracle apkname standard "$SNAP_TAG")" 2> /dev/null)" = "SIG:assembly" ] \
     && [ "$(head -1 "$d/out/$(uname -m)/$(oracle apkname fips "$SNAP_TAG")" 2> /dev/null)" = "SIG:assembly" ] && ! grep -q -- '--signing-key' \
         "$d/calls.log";
     then
    ok "AC12 $t snapshot-apk: both snapshot apks are signed with the assembly key only (no --signing-key; Build never holds the release key)"
  else
    bad "AC12 $t snapshot-apk: the apks are not signed with the assembly key alone"
  fi
  mk "$d" snapshot-apk "$s" "$mode" "$SNAP_TAG"; rc=$(run_stage "$d" snapshot-apk "$mode" "$SNAP_TAG"); calls=$(cat "$d/calls.log" 2> /dev/null || true)
  if [ "$rc" = 0 ] && [ "$(n_calls '^version ' "$d")" = 0 ] && [ "$(n_calls '^apk ' "$d")" = 2 ] \
     && [ "$(n_calls "--version ${SNAP_TAG#v} " "$d")" = 3 ]; then
    ok "AC12 $t snapshot-apk: no version check, both variants build with --version ${SNAP_TAG#v} although the ref is a pull request's"
  else
    bad "AC12 $t snapshot-apk: exit $rc, calls: $(tr '\n' '|' <<< "$calls" | cut -c1-200)"
  fi
  if [ ! -s "$d/gh.log" ]; then
    ok "AC12 $t snapshot-apk: the run makes ZERO gh calls"
  else
    bad "AC12 $t snapshot-apk: gh was called: $(head -c 120 "$d/gh.log")"
  fi
  if [ "$(n_calls 'SDE=1700000000' "$d")" = 3 ] && ! grep -q 'SDE=unset' "$d/calls.log"; then
    ok "AC12 $t snapshot-apk: SOURCE_DATE_EPOCH reaches both builds"
  else
    bad "AC12 $t snapshot-apk: SOURCE_DATE_EPOCH not exported to both builds"
  fi
  bl_check "$t snapshot-apk" "$d" "${SNAP_TAG#v}"
  if [ "$(json_of "$d/out/items-apk.json")" = "$(oracle fragment "$(uname -m)" "$SNAP_TAG")" ]; then
    ok "AC12 $t snapshot-apk: out/items-apk.json is exactly the oracle's fragment"
  else
    bad "AC12 $t snapshot-apk: out/items-apk.json differs from the oracle"
  fi
  mk "$d" snapshot-apk "$s" "$mode" "$SNAP_TAG"
  rc=$(run_stage "$d" snapshot-apk "$mode" "$SNAP_TAG" FAKE_APK_RC=4)
  if [ "$rc" != 0 ] && [ ! -e "$d/out/items-apk.json" ]; then
    ok "AC12 $t snapshot-apk: a build that attempts the network (exit 4) fails the job and leaves no fragment"
  else
    bad "AC12 $t snapshot-apk: build exit 4 -> rc=$rc"
  fi
  REF_NAME=
}
beh_snapshot_assemble() { # beh_snapshot_assemble TAGNAME SCRIPT MODE
  local t=$1 s=$2 mode=$3 d="$work/b-sasm-$1" rc calls tampered
  REF_NAME=123/merge; mk "$d" snapshot-assemble "$s" "$mode" "$SNAP_TAG"
  rc=$(run_stage "$d" snapshot-assemble "$mode" "$SNAP_TAG"); calls=$(cat "$d/calls.log" 2> /dev/null || true)
  if [ "$rc" = 0 ] && ! grep -Eq '^verify (policy|verify|stage-start)' <<< "$calls" && [ "$(n_calls 'verify bind --local --step snapshot-apk' "$d")" = 2 ] \
     && [ "$(n_calls "--version ${SNAP_TAG#v} " "$d")" -ge 3 ]; then
    ok \
        "AC12 $t snapshot-assemble: no policy, no verify, no stage-start (a snapshot record is refused by them); both directories bound as snapshot-apk"
  else
    bad "AC12 $t snapshot-assemble: exit $rc, calls: $(tr '\n' '|' <<< "$calls" | cut -c1-240)"
  fi
  if [ ! -s "$d/gh.log" ]; then
    ok "AC12 $t snapshot-assemble: the run makes ZERO gh calls"
  else
    bad "AC12 $t snapshot-assemble: gh was called: $(head -c 120 "$d/gh.log")"
  fi
  if [ "$(json_of "$d/digests.json")" = "$(oracle expect "$d" snapshot-assemble digests "$SNAP_TAG")" ] \
     && [ "$(json_of "$d/items.json")" = "$(oracle expect "$d" snapshot-assemble items "$SNAP_TAG")" ]; then
    ok "AC12 $t snapshot-assemble: digests.json and items.json are exactly the oracle's (the same files as a release writes)"
  else
    bad "AC12 $t snapshot-assemble: digests.json or items.json differs from the oracle"
  fi
  mk "$d" snapshot-assemble "$s" "$mode" "$SNAP_TAG"
  tampered=$(oracle apkname standard "$SNAP_TAG"); printf 'tampered' >> "$d/apk/ubuntu-24.04-arm/aarch64/$tampered"
  rc=$(run_stage "$d" snapshot-assemble "$mode" "$SNAP_TAG"); calls=$(cat "$d/calls.log" 2> /dev/null || true)
  if [ "$rc" != 0 ] && ! grep -q '^image ' <<< "$calls" && [ ! -e "$d/digests.json" ]; then
    ok "AC12 $t snapshot-assemble: an apk whose bytes differ from the record stops the job before any image"
  else
    bad "AC12 $t snapshot-assemble: tampered apk -> rc=$rc"
  fi
  mk "$d" snapshot-assemble "$s" "$mode" "$SNAP_TAG"
  rc=$(run_stage "$d" snapshot-assemble "$mode" "$SNAP_TAG" FAKE_IMAGE_RC=4)
  if [ "$rc" != 0 ] && [ ! -e "$d/digests.json" ] && [ ! -e "$d/items.json" ]; then
    ok "AC12 $t snapshot-assemble: assemble-image.sh failing (exit 4) leaves no digests.json and no items.json"
  else
    bad "AC12 $t snapshot-assemble: assemble-image exit 4 -> rc=$rc"
  fi
  REF_NAME=
}
beh_snapshot_rebuild_apk() { # beh_snapshot_rebuild_apk TAGNAME SCRIPT MODE
  local t=$1 s=$2 mode=$3 d="$work/b-srba-$1" rc calls tagline firstbuild
  REF_NAME=123/merge; mk "$d" snapshot-rebuild-apk "$s" "$mode" "$SNAP_TAG"
  rc=$(run_stage "$d" snapshot-rebuild-apk "$mode" "$SNAP_TAG"); calls=$(cat "$d/calls.log" 2> /dev/null || true)
  tagline=$(line_of 'git tag --force v0.0.0-rc.1 HEAD' "$d"); firstbuild=$(line_of '^apk ' "$d")
  if [ "$rc" = 0 ] && [ -n "$tagline" ] && [ -n "$firstbuild" ] && [ "$tagline" -lt "$firstbuild" ] && ! grep -q 'git push' "$d/calls.log" \
     && ! grep -Eq '^verify (policy|verify|stage-start)' <<< "$calls" && [ "$(n_calls "--version ${SNAP_TAG#v} " "$d")" = 3 ]; then
    ok \
        "005-AC7 $t snapshot-rebuild-apk: the local v0.0.0-rc.1 tag, then both builds with --version ${SNAP_TAG#v}; no policy, stage-start or push"
  else
    bad "005-AC7 $t snapshot-rebuild-apk: exit $rc, calls: $(tr '\n' '|' <<< "$calls" | cut -c1-200)"
  fi
  bl_check "$t snapshot-rebuild-apk" "$d" "${SNAP_TAG#v}"
  if [ "$(json_of "$d/out/items-apk.json")" = "$(oracle fragment "$(uname -m)" "$SNAP_TAG")" ]; then
    ok "005-AC7 $t snapshot-rebuild-apk: out/items-apk.json is exactly the oracle's fragment"
  else
    bad "005-AC7 $t snapshot-rebuild-apk: out/items-apk.json differs from the oracle"
  fi
  if [ ! -s "$d/gh.log" ]; then ok "005-AC7 $t snapshot-rebuild-apk: ZERO gh calls"; else bad "005-AC7 $t snapshot-rebuild-apk: gh was called"; fi
  tag_cases snapshot-rebuild-apk 005-AC7 "$t" "$s" "$mode" "$d"
  REF_NAME=
}
beh_snapshot_rebuild_assemble() { # beh_snapshot_rebuild_assemble TAGNAME SCRIPT MODE
  local t=$1 s=$2 mode=$3 d="$work/b-srbs-$1" rc calls n1 n2 n3 n4
  REF_NAME=123/merge; mk "$d" snapshot-rebuild-assemble "$s" "$mode" "$SNAP_TAG"
  rc=$(run_stage "$d" snapshot-rebuild-assemble "$mode" "$SNAP_TAG"); calls=$(cat "$d/calls.log" 2> /dev/null || true)
  n1=$(line_of 'verify bind --local --step snapshot-rapk' "$d"); n2=$(line_of '^image ' "$d"); n3=$(line_of 'verify items-merge' "$d")
  n4=$(line_of 'verify rebuild-compare --snapshot --build-record witness-build/snapshot-build-collection.local.json' "$d")
  if [ "$rc" = 0 ] && [ -n "$n1" ] && [ -n "$n2" ] && [ -n "$n3" ] && [ -n "$n4" ] && [ "$n1" -lt "$n2" ] && [ "$n2" -lt "$n3" ] && [ "$n3" -lt "$n4" ] \
     && [ "$(n_calls 'verify bind --local --step snapshot-rapk' "$d")" = 2 ] && ! grep -Eq '^verify (policy|verify|stage-start)' <<< "$calls"; then
    ok \
        "005-AC7 $t snapshot-rebuild-assemble: bind (twice), images, merge, then the --snapshot compare with Build's snapshot-build record; no policy or verify"
  else
    bad "005-AC7 $t snapshot-rebuild-assemble: exit $rc, order $n1 $n2 $n3 $n4, calls: $(tr '\n' '|' <<< "$calls" | cut -c1-200)"
  fi
  if [ "$rc" = 0 ] && jq -e '.verdict == "identical" and .items_differing == []' "$d/witness-rebuild/snapshot-verdict.json" > /dev/null 2>&1 \
     && [ ! -e "$d/witness-rebuild/verdict.json" ]; then
    ok "005-AC7 $t snapshot-rebuild-assemble: an identical rebuild writes witness-rebuild/snapshot-verdict.json (equal) and never a release verdict.json"
  else
    bad "005-AC7 $t snapshot-rebuild-assemble: rc=$rc files: $(ls "$d/witness-rebuild" 2> /dev/null | tr '\n' ' ')"
  fi
  if [ ! -s "$d/gh.log" ]; then ok "005-AC7 $t snapshot-rebuild-assemble: ZERO gh calls"; else bad "005-AC7 $t snapshot-rebuild-assemble: gh was called"; fi
  mk "$d" snapshot-rebuild-assemble "$s" "$mode" "$SNAP_TAG"
  python3 - "$d/build-in/items.json" <<'PY'
import json, sys
p = sys.argv[1]; items = json.load(open(p)); k = "image-fips"; items[k] = items[k][:-1] + ("0" if items[k][-1] != "0" else "1"); json.dump(items, open(p, "w"))
PY
  rc=$(run_stage "$d" snapshot-rebuild-assemble "$mode" "$SNAP_TAG")
  if [ "$rc" != 0 ] && jq -e '.verdict == "differs" and .images[1].equal == false and .items_differing == ["image-fips"]' \
        "$d/witness-rebuild/snapshot-verdict.json" > /dev/null 2>&1 \
     && grep -q 'image-fips' "$d/stage.err"; then
    ok "005-AC7 $t snapshot-rebuild-assemble: a differing Build item blocks the job and the snapshot verdict names it (rule 31 is not weakened)"
  else
    bad "005-AC7 $t snapshot-rebuild-assemble: differing item -> rc=$rc"
  fi
  REF_NAME=
}
for kind in snapshot-apk snapshot-assemble snapshot-rebuild-apk snapshot-rebuild-assemble; do
  "beh_$(tr - _ <<< "$kind")" real "$(script_of real "$kind")" real
done
cases_of() { case "$1" in apk) echo 10;; assemble) echo 14;; rebuild-apk) echo 2;; rebuild-assemble) echo 6;; esac; }    # cases one kind runs for the version v0.3.0 (the rc version was deleted with rc tags)
for kind in apk assemble rebuild-apk rebuild-assemble; do
  n=$(cases_of "$kind"); before=$((pass + failn))
  "beh_$(tr - _ <<< "$kind")" real "$(script_of real "$kind")" real v0.3.0
  [ $((pass + failn - before)) = "$n" ] || bad "the $kind behaviour cases ran $((pass + failn - before)) cases, cases_of says $n"
done
# The one assemble script derives its version from its STEP (REQ-CHAIN-004-AC3): the tag minus v for apk and rapk,
# 0.0.0-rc.1 for the snapshot steps
# whatever GITHUB_REF_NAME is; a release branch named release/v9.9.9 (its tag is v9.9.9) shows which one reaches both image builds and the archives
for kind in assemble rebuild-assemble snapshot-assemble snapshot-rebuild-assemble; do
  vd="$work/ver-$kind"; vtag=v9.9.9; want=9.9.9; case "$kind" in snapshot-*) vtag=$SNAP_TAG; want=0.0.0-rc.1;; esac
  mk "$vd" "$kind" "$(script_of real "$kind")" oracle "$vtag"
  REF_NAME=release/v9.9.9 run_stage "$vd" "$kind" oracle "$vtag" > /dev/null
  if [ "$(n_calls "^image .*--version $want " "$vd")" = 2 ] && \
     [ "$(n_calls "^archives .*--version $want " "$vd")" = 1 ]; then
    ok "AC3 $kind: with GITHUB_REF_NAME release/v9.9.9 both image builds and the archives get version $want"\
      " (STEP $(step_of "$kind"))"
  else
    bad "AC3 $kind: the version did not reach the images and the archives as $want: "\
      "$(grep -E '^(image|archives) ' "$vd/calls.log" 2> /dev/null | tr '\n' '|' | cut -c1-200)"
  fi
done
# Codex A r1 F6: the guard script judges the raw string, case-sensitively (an `if` in a workflow cannot: GitHub compares strings without regard to case)
GS="$root/bin/build-stage-refuse-mode.sh"
guard() { # guard WANT-EXIT LABEL [MODE]
  local rc=0; bash "$GS" "${@:3}" > /dev/null 2>&1 || rc=$?
  if [ "$rc" = "$1" ]; then ok "AC12 guard: $2"; else bad "AC12 guard: $2 (exit $rc, wanted $1)"; fi; }
guard 0 "release passes" release
guard 0 "snapshot passes" snapshot
guard 1 "Release (mixed case) is refused" Release
guard 1 "SNAPSHOT is refused" SNAPSHOT
guard 1 "releasE is refused" releasE
guard 1 "release with a trailing space is refused" "release "
guard 1 "an empty mode is refused" ""
guard 1 "no argument is refused"
# REQ-CHAIN-004 (the binary says neither (devel) nor vcs.modified=true): the job's own directories (archive/, host-tools/, out/, witness-apk/)
# are untracked in the checkout melange copies, and Go stamps vcs.modified=true for any untracked file. the marked block of bin/build-apk.sh keeps
# exactly those eight paths out of git's view (Build: archive/ host-tools/ out/ witness-apk/;
# Rebuild: build-in/ witness-build/ witness-rapk/ policy.json) (the job-local .git/info/exclude, never committed); the
# recipe check and build-apk.sh stay strict.
TREE=$(mktemp -d -p "$work")/tree.sh
{ echo 'GIT=git; set -eu'; echo 'die() { echo "$1" >&2; exit "${2:-1}"; }'; echo 'src=$1'; echo 'PY3=/usr/bin/python3'
  sed -n '/^# tree-exclude begin$/,/^# tree-exclude end$/p' bin/build-apk.sh; } > "$TREE"
tree_repo() { local d; d=$(mktemp -d -p "$work"); ( cd "$d" && git init -q && git config user.email t@t && git config user.name t && echo a > tracked && git add tracked && git commit -qm i
  mkdir archive host-tools out witness-apk && for f in archive host-tools out witness-apk; do echo x > \
    "$f/f"; done ); echo "$d"; }
d=$(tree_repo)
[ -n "$(git -C "$d" status --porcelain)" ] && ok "REQ-BUILDAPK-001-AC4 tree: the job's directories make the tree dirty without the block (the cause of vcs.modified=true)" || bad "REQ-BUILDAPK-001-AC4 tree: the cause did not reproduce"
trc=127; if [ -f "$TREE" ]; then trc=0; bash "$TREE" "$d" > /dev/null 2>&1 || trc=$?; fi
[ "$trc" = 0 ] && ok "REQ-BUILDAPK-001-AC4 tree: the block runs in a git checkout (exit 0)" || bad "REQ-BUILDAPK-001-AC4 tree: the block did not run (exit $trc)"
[ -z "$(git -C "$d" status --porcelain)" ] && ok "REQ-BUILDAPK-001-AC4 tree: with the block the job paths no longer dirty the tree" || bad "REQ-BUILDAPK-001-AC4 tree: the tree is still dirty after the block: $(git -C "$d" status --porcelain | tr '\n' ' ')"
if [ -f "$TREE" ]; then bash "$TREE" "$d" > /dev/null 2>&1; fi
[ "$(grep -c . "$d/.git/info/exclude")" = "$(sort -u "$d/.git/info/exclude" | grep -c .)" ] && ok "REQ-BUILDAPK-001-AC4 tree: running the block twice adds no line twice" || bad "REQ-BUILDAPK-001-AC4 tree: the block is not idempotent"
echo s > "$d/stray.go"; [ -n "$(git -C "$d" status --porcelain)" ] && ok "REQ-BUILDAPK-001-AC4 tree: a stray untracked file still makes the tree dirty" || bad "REQ-BUILDAPK-001-AC4 tree: a stray file is hidden"
rm "$d/stray.go"; mkdir -p "$d/pkg/archive" && echo s > "$d/pkg/archive/x.go"; [ -n "$(git -C "$d" status --porcelain)" ] && ok "REQ-BUILDAPK-001-AC4 tree: a nested archive/ below the root still makes the tree dirty (the exclusions are anchored)" || bad "REQ-BUILDAPK-001-AC4 tree: a nested archive/ is hidden"
rm -r "$d/pkg"; echo b >> "$d/tracked"; [ -n "$(git -C "$d" status --porcelain)" ] && ok "REQ-BUILDAPK-001-AC4 tree: a modified tracked file still makes the tree dirty" || bad "REQ-BUILDAPK-001-AC4 tree: a modified tracked file is hidden"
n=$(mktemp -d -p "$work"); nrc=0; if [ -f "$TREE" ]; then bash "$TREE" "$n" > /dev/null 2>&1 || nrc=$?; fi
[ "$nrc" = 1 ] && [ -z "$(ls -A "$n")" ] && ok "REQ-BUILDAPK-001-AC4 tree: outside a git checkout the block refuses (exit 1) and writes nothing" || bad "REQ-BUILDAPK-001-AC4 tree: outside a git checkout the block did not refuse with exit 1 and write nothing (exit $nrc)"
r=$(mktemp -d -p "$work"); ( cd "$r" && git init -q && git config user.email t@t && git config user.name t && echo a > tracked && git add tracked && git commit -qm i
  mkdir build-in witness-build witness-rapk && for f in build-in witness-build witness-rapk; do echo x > "$f/f"; done; echo '{}' > policy.json; mkdir archive out witness-apk host-tools; echo x > archive/f; echo x > out/f; echo x > witness-apk/f; echo x > host-tools/f )
[ -n "$(git -C "$r" status --porcelain)" ] && bash "$TREE" "$r" > /dev/null 2>&1 && [ -z "$(git -C "$r" status --porcelain)" ] && ok "REQ-BUILDAPK-001-AC4 tree: a Rebuild-shaped checkout (build-in/, witness-build/, witness-rapk/, policy.json beside the Build paths) is clean after the block" || bad "REQ-BUILDAPK-001-AC4 tree: a Rebuild-shaped checkout is still dirty after the block: $(git -C "$r" status --porcelain | tr '\n' ' ')"
f=$(mktemp -d -p "$work"); ( cd "$f" && git init -q && git config user.email t@t && git config user.name t && echo a > tracked && git add tracked && git commit -qm i && mkdir archive && echo x > archive/f && printf '# local excludes' > .git/info/exclude )
bash "$TREE" "$f" > /dev/null 2>&1; [ -z "$(git -C "$f" status --porcelain)" ] && [ "$(head -1 "$f/.git/info/exclude")" = "# local excludes" ] && ok "REQ-BUILDAPK-001-AC4 tree: an exclude file with no final newline keeps its last line and still takes the patterns" || bad "REQ-BUILDAPK-001-AC4 tree: an exclude file with no final newline swallowed a pattern: $(head -3 "$f/.git/info/exclude" | tr '\n' '|')"
g=$(mktemp -d -p "$work"); ( cd "$g" && git init -q && git config user.email t@t && git config user.name t && echo a > tracked && git add tracked && git commit -qm i && mkdir out && echo x > out/f && printf ' /out/\n' > .git/info/exclude )
bash "$TREE" "$g" > /dev/null 2>&1; [ -z "$(git -C "$g" status --porcelain)" ] && ok "REQ-BUILDAPK-001-AC4 tree: an exclude holding ' /out/' (a different pattern to git) is not taken for /out/, and the tree ends clean" || bad "REQ-BUILDAPK-001-AC4 tree: an exclude holding ' /out/' left the tree dirty: $(git -C "$g" status --porcelain | tr '\n' ' ')"
m=$(mktemp -d -p "$work"); ( cd "$m" && git init -q && git config user.email t@t && git config user.name t && echo a > tracked && git add tracked && git commit -qm i && mkdir archive && echo x > archive/f && rm -rf .git/info )
bash "$TREE" "$m" > /dev/null 2>&1; [ -z "$(git -C "$m" status --porcelain)" ] && ok "REQ-BUILDAPK-001-AC4 tree: with .git/info removed the block makes it and the tree ends clean" || bad "REQ-BUILDAPK-001-AC4 tree: with .git/info removed the tree is dirty or the block failed: $(git -C "$m" status --porcelain | tr '\n' ' ')"
n=$(mktemp -d -p "$work"); ( cd "$n" && git init -q && rm -rf .git/info && echo x > .git/info )
nrc=0; nerr=$(bash "$TREE" "$n" 2>&1 >/dev/null) || nrc=$?
[ "$nrc" = 1 ] && case "$nerr" in *"the exclude file"*) true ;; *) false ;; esac && ok "REQ-BUILDAPK-001-AC4 tree: with .git/info a regular file the block exits 1 and names the exclude file" || bad "REQ-BUILDAPK-001-AC4 tree: with .git/info a regular file the block did not exit 1 naming the exclude file (rc=$nrc: $nerr)"
# ---- REQ-CHAIN-008-AC6: key rotation cutover ---------------------------------------------------------------------------------------------------
# One root key signs two manifests, each for its own release key: the old one's window ended in the past, the new one's is open. The windows are
# dates in the past and the future, so the real clock decides and no test hook is needed. A record is signed by each key; the policy is made
# from each manifest the way Rebuild and Check make it.
mkdir -p "$work/rot"
python3 - "$work/rot" > "$work/rot/fixture.out" 2>&1 <<'PY' || bad "AC6 key rotation cutover: the fixture could not be made: $(head -c 300 "$work/rot/fixture.out")"
import base64, datetime as dt, hashlib, json, os, subprocess, sys
W = sys.argv[1]
def p(*n): return os.path.join(W, *n)
def sh(*a): return subprocess.run(a, check=True, capture_output=True).stdout
def b64(b): return base64.b64encode(b).decode()
def day(n): return (dt.datetime.now(dt.timezone.utc).replace(microsecond=0) + dt.timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%SZ")
def genkey(name, *opts):
    sh("openssl", "genpkey", *opts, "-out", p(name + ".key")); sh("openssl", "pkey", "-in", p(name + ".key"), "-pubout", "-out", p(name + ".pub"))
def der_sha(name): return hashlib.sha256(sh("openssl", "pkey", "-pubin", "-in", p(name + ".pub"), "-outform", "DER")).hexdigest()
def sign(key, data):
    open(p("data.tmp"), "wb").write(data)
    return sh("openssl", "dgst", "-sha256", "-sign", p(key + ".key"), p("data.tmp"))
genkey("root", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
genkey("rekor", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
for k in ("oldrel", "newrel"): genkey(k, "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096")
json.dump({"rekor_sha256": der_sha("rekor")}, open(p("sigstore-trust.json"), "w"))
json.dump({"repository": "fosterstack/cache", "stages": ["build", "sign", "rebuild", "check", "release"]}, open(p("template.json"), "w"))
def keys_dir(d, rel, **window):
    """A policy folder: the root key, a manifest of `rel` with the given window signed by the root key, and the files that sit beside the template."""
    os.makedirs(p(d))
    m = dict({"public_key": open(p(rel + ".pub")).read(), "key_id": der_sha(rel)}, **window)
    body = json.dumps(m, sort_keys=True, indent=1).encode() + b"\n"
    open(p(d, "release-key-root.pub"), "w").write(open(p("root.pub")).read())
    open(p(d, "release-key-manifest.json"), "wb").write(body)
    open(p(d, "release-key-manifest.sig"), "w").write(b64(sign("root", body)) + "\n")
    for n in ("template.json", "sigstore-trust.json"): open(p(d, n), "w").write(open(p(n)).read())
    open(p(d, "rekor.pub"), "w").write(open(p("rekor.pub")).read())
keys_dir("keys-old", "oldrel", valid_from=day(-400), valid_to=day(-30))
keys_dir("keys-new", "newrel", valid_from=day(-31))
# the Rekor entry every record carries: a v1 dsse entry for the payload and signature, signed by this run's Rekor key, with an inclusion proof
def mh(l, r): return hashlib.sha256(b"\x01" + l + r).digest()
def mroot(ls):
    if len(ls) == 1: return ls[0]
    k = 1
    while k * 2 < len(ls): k *= 2
    return mh(mroot(ls[:k]), mroot(ls[k:]))
def mpath(m, ls):
    if len(ls) == 1: return []
    k = 1
    while k * 2 < len(ls): k *= 2
    return mpath(m, ls[:k]) + [mroot(ls[k:])] if m < k else mpath(m - k, ls[k:]) + [mroot(ls[:k])]
def rekor_entry(payload, sig, rel):
    body = {"apiVersion": "0.0.1", "kind": "dsse", "spec": {"envelopeHash": {"algorithm": "sha256", "value": "0" * 64},
            "payloadHash": {"algorithm": "sha256", "value": hashlib.sha256(payload).hexdigest()},
            "signatures": [{"signature": b64(sig), "verifier": b64(open(p(rel + ".pub")).read().encode())}]}}
    cb = b64(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    log_id = der_sha("rekor")
    canon = json.dumps({"body": cb, "integratedTime": 1761800000, "logID": log_id, "logIndex": 7}, sort_keys=True, separators=(",", ":")).encode()
    leaf = hashlib.sha256(b"\x00" + base64.b64decode(cb)).digest()
    leaves = [hashlib.sha256(b"\x00" + bytes([i]) * 8).digest() for i in range(5)]
    leaves[2] = leaf
    root = mroot(leaves)
    note = "rekor.sigstore.dev - 1193050959916656506\n5\n%s\n" % b64(root)
    log_der = sh("openssl", "pkey", "-pubin", "-in", p("rekor.pub"), "-outform", "DER")
    note_sig = hashlib.sha256(log_der).digest()[:4] + sign("rekor", note.encode())
    return {"logIndex": "7", "integratedTime": "1761800000", "logId": {"keyId": b64(bytes.fromhex(log_id))}, "kindVersion": {"kind": "dsse", "version": "0.0.1"},
            "canonicalizedBody": cb, "inclusionPromise": {"signedEntryTimestamp": b64(sign("rekor", canon))},
            "inclusionProof": {"logIndex": "2", "rootHash": b64(root), "treeSize": "5", "hashes": [b64(h) for h in mpath(2, leaves)],
                               "checkpoint": {"envelope": note + "\n— rekor.sigstore.dev " + b64(note_sig) + "\n"}}}
def record(name, rel):
    """Sign's provenance for the tag, signed by `rel` over the DSSE PAE, with its Rekor entries file beside it"""
    site, ref = "https://github.com/fosterstack/cache", "refs/tags/v0.3.0"
    predicate = {"buildDefinition": {"buildType": site + "/release-chain/v0.3.0", "externalParameters": {"ref": ref, "workflow": site + "/.github/workflows/release.yml@" + ref},
                                     "internalParameters": {}, "resolvedDependencies": [{"uri": "git+" + site + "@" + ref, "digest": {"gitCommit": "f" * 40}}]},
                 "runDetails": {"builder": {"id": site + "/.github/workflows/stage-sign.yml@" + ref}, "metadata": {"invocationId": site + "/actions/runs/1"}}}
    payload = json.dumps({"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1", "predicate": predicate,
                          "subject": [{"name": "image-production", "digest": {"sha256": "a" * 64}}]}).encode()
    kind = "application/vnd.in-toto+json"
    pae = b"DSSEv1 %d %s %d %s" % (len(kind), kind.encode(), len(payload), payload)
    sig = sign(rel, pae)
    json.dump({"payloadType": kind, "payload": b64(payload), "signatures": [{"keyid": "awskms:///alias/fosterstack-release-signing", "sig": b64(sig)}]}, open(p(name + ".json"), "w"))
    json.dump({"entries": [rekor_entry(payload, sig, rel)]}, open(p(name + ".rekor.json"), "w"))
record("rec-new", "newrel")
record("rec-old", "oldrel")
PY
if [ -f "$work/rot/rec-old.json" ]; then
  rm -f "$work/rot/policy-old.json" "$work/rot/policy-new.json"; rc=0
  python3 "$CV" policy make --template "$work/rot/keys-old/template.json" --tag v0.3.0 --out "$work/rot/policy-old.json" > /dev/null 2> "$work/rot/old.err" || rc=$?
  l1=$(head -n 1 "$work/rot/old.err" | tr 'A-Z' 'a-z')
  if [ "$rc" = 1 ] && [[ "$l1" == "refused at manifest: "*expired* ]] && [ ! -e "$work/rot/policy-old.json" ]; then ok "AC6 key rotation cutover: the old manifest, its window ended, is refused as expired and no policy holds its key"
  else bad "AC6 key rotation cutover: the old manifest was not refused as expired (exit $rc: $l1)"; fi
  rc=0; python3 "$CV" policy make --template "$work/rot/keys-new/template.json" --tag v0.3.0 --out "$work/rot/policy-new.json" > /dev/null 2> "$work/rot/new.err" || rc=$?
  if [ "$rc" = 0 ] && [ -s "$work/rot/policy-new.json" ]; then ok "AC6 key rotation cutover: the new manifest, its window open, is accepted"
  else bad "AC6 key rotation cutover: the new manifest was refused (exit $rc: $(head -c 200 "$work/rot/new.err" | tr '\n' ' '))"; fi
  rc=0; python3 "$CV" verify --policy "$work/rot/policy-new.json" --stage sign --record "$work/rot/rec-new.json" > /dev/null 2> "$work/rot/rn.err" || rc=$?
  if [ "$rc" = 0 ]; then ok "AC6 key rotation cutover: a record signed by the new key passes under the new manifest's policy"
  else bad "AC6 key rotation cutover: a record signed by the new key was refused (exit $rc: $(head -c 200 "$work/rot/rn.err" | tr '\n' ' '))"; fi
  rc=0; python3 "$CV" verify --policy "$work/rot/policy-new.json" --stage sign --record "$work/rot/rec-old.json" > /dev/null 2> "$work/rot/ro.err" || rc=$?
  if [ "$rc" = 1 ] && grep -q "signature" "$work/rot/ro.err"; then ok "AC6 key rotation cutover: a record signed by the old key is refused after the old valid_to"
  else bad "AC6 key rotation cutover: a record signed by the old key was not refused (exit $rc: $(head -c 200 "$work/rot/ro.err" | tr '\n' ' '))"; fi
fi
# ---- the release scripts the chain relies on, run for real against fakes
# (a switched-off guard must turn a case red) ----
DA="sha256:$(printf 'a%.0s' $(seq 64))"
DB="sha256:$(printf 'b%.0s' $(seq 64))"
DF="sha256:$(printf 'f%.0s' $(seq 64))"
# bin/witness-sign-staged.sh signs each planned record through bin/with-aws-token.sh sign-record
wss="$work/wss"; mkdir -p "$wss/bin" "$wss/staged/witness-build"
cp "$root/bin/witness-sign-staged.sh" "$wss/bin/"
printf '%s\n' '#!/usr/bin/env bash' 'echo "$*" >> "$FAKE_LOG"' > "$wss/bin/with-aws-token.sh"
: > "$wss/bin/chain-verify.py"
printf 'payload' > "$wss/staged/witness-build/build-collection.payload"
printf '%s\t%s\n' staged/witness-build/build-collection.payload \
  signed/witness-build/build-collection.json > "$wss/staged/plan.txt"
rc=0; out=$(cd "$wss" && FAKE_LOG="$wss/log" AWS_ROLE_ARN=arn AWS_REGION=r RELEASE_KMS_KEY_REF=k \
  GITHUB_REF=refs/tags/v0.3.0 ACTIONS_ID_TOKEN_REQUEST_TOKEN=t ACTIONS_ID_TOKEN_REQUEST_URL=u \
  bash bin/witness-sign-staged.sh staged signed 2>&1) || rc=$?
want="sign-record --payload staged/witness-build/build-collection.payload"
want="$want --out signed/witness-build/build-collection.json"
if [ "$rc" = 0 ] \
   && grep -Fxq "$want --template .github/policy/release-policy.template.json" "$wss/log" 2> /dev/null; then
  ok "AC2 witness-sign-staged.sh signs the planned record through with-aws-token.sh sign-record"
else bad "AC2 witness-sign-staged.sh: exit $rc, sign calls: $(cat "$wss/log" 2> /dev/null), ${out:0:100}"; fi
# bin/release-publish.sh stops on the first pushed tag whose registry digest is not the attested one
rp="$work/rp"; mkdir -p "$rp/bin" "$rp/witness-build" "$rp/fake"
cp "$root/bin/release-publish.sh" "$rp/bin/"; : > "$rp/bin/release-layout.py"; : > "$rp/bin/release-sign-verify.sh"
printf '{"image-production": "%s", "image-fips": "%s"}\n' "$DA" "$DB" > "$rp/witness-build/digests.json"
for v in production fips; do
  mkdir -p "$rp/images/$v"; : > "$rp/images/$v/oci-layout"; : > "$rp/images/$v/index.json"
done
printf '%s\n' "$DA" > "$rp/images/production.digest"; printf '%s\n' "$DB" > "$rp/images/fips.digest"
# the registry knows no tag until the first copy; after it every tag answers with the same wrong manifest (whose sha256 is $DF)
printf '%s\n' '#!/usr/bin/env bash' 'echo "$*" >> "$FAKE_LOG"' \
  'case "$1" in login) cat > /dev/null ;; copy) : > "$FAKE_STATE" ;;' \
  '  inspect) if [ -e "$FAKE_STATE" ]; then printf "wrong manifest"; else echo "manifest unknown" >&2; exit 1; fi ;;' \
  '  manifest-digest) echo "sha256:$(sha256sum < "$2" | cut -d" " -f1)" ;;' \
  '  list-tags) echo "name unknown" >&2; exit 1 ;; esac' \
  > "$rp/fake/skopeo"
chmod +x "$rp/fake/skopeo"
DF="sha256:$(printf 'wrong manifest' | sha256sum | cut -d' ' -f1)"
printf '%s\n' '#!/usr/bin/env bash' 'echo "cosign $*" >> "$FAKE_LOG.cosign"' 'exit 0' > "$rp/fake/cosign"; chmod +x "$rp/fake/cosign"
rc=0; out=$(cd "$rp" && PATH="$rp/fake:$PATH" FAKE_LOG="$rp/log" FAKE_STATE="$rp/pushed" WRONG="$DF" \
  DOCKERHUB_USERNAME=u DOCKERHUB_TOKEN=t GH_TOKEN=g GITHUB_REF_NAME=v1.2.3 bash bin/release-publish.sh 2>&1) || rc=$?
# the log line of a copy is `copy --all --preserve-digests oci:images/production docker://ghcr.io/fosterstack/cache:1.2.3`; grep -c exits 1 at 0
pushes=$(grep -c '^copy --all --preserve-digests oci:images/' "$rp/log" || true)
if [ "$rc" = 1 ] \
   && grep -Fq "ghcr.io/fosterstack/cache:1.2.3 differs: the registry shows $DF, Build attested $DA" <<< "$out" \
   && [ "$pushes" = 1 ]; then
  ok "AC7 release-publish.sh stops at the first pushed tag whose registry digest differs from the attested one"
else
  bad "AC7 release-publish.sh with a wrong registry digest: exit $rc, pushes $pushes: ${out:0:140}"
fi
echo "pass=$pass fail=$failn"
[ "$failn" = 0 ]
