#!/usr/bin/env bash
# proves: REQ-CHAIN-004-AC2, REQ-CHAIN-004-AC3, REQ-CHAIN-004-AC6, REQ-CHAIN-004-AC7
# proves: REQ-CHAIN-004-AC8, REQ-CHAIN-004-AC9, REQ-CHAIN-004-AC12
# proves: REQ-CHAIN-005-AC2, REQ-CHAIN-005-AC7
# proves: REQ-CHAIN-008-AC6
# What the real helpers do against fake tools: the local Witness helper, the record-env check, the tree-exclude block
# of bin/build-apk.sh, the key rotation cutover and two release scripts.
# record-env check, the key rotation cutover and two release scripts. The shape of release.yml and of the scripts is not judged here.
# Runs on ubuntu-24.04 with: bash, timeout(1), python3 + PyYAML (apt: python3-yaml), jq, shasum.
# No network, no secrets, no keys.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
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
  RELEASE_TAG=v0.3.0 GITHUB_REF=refs/tags/v0.3.0 ACTIONS_ID_TOKEN_REQUEST_TOKEN=t ACTIONS_ID_TOKEN_REQUEST_URL=u \
  bash bin/witness-sign-staged.sh staged signed 2>&1) || rc=$?
want="sign-record --payload staged/witness-build/build-collection.payload"
want="$want --out signed/witness-build/build-collection.json"
if [ "$rc" = 0 ] \
   && grep -Fxq "$want --template .github/policy/release-policy.template.json" "$wss/log" 2> /dev/null; then
  ok "AC2 witness-sign-staged.sh signs the planned record through with-aws-token.sh sign-record"
else bad "AC2 witness-sign-staged.sh: exit $rc, sign calls: $(cat "$wss/log" 2> /dev/null), ${out:0:100}"; fi
# bin/release-publish.sh stops on the first pushed tag whose registry digest is not the attested one
rp="$work/rp"; mkdir -p "$rp/bin" "$rp/witness-build" "$rp/fake"
cp "$root/bin/release-publish.sh" "$rp/bin/"; : > "$rp/bin/release-sign-verify.sh"
printf '{"image-production": "%s", "image-fips": "%s"}\n' "$DA" "$DB" > "$rp/witness-build/digests.json"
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
  DOCKERHUB_USERNAME=u DOCKERHUB_TOKEN=t GH_TOKEN=g RELEASE_TAG=v1.2.3 bash bin/release-publish.sh 2>&1) || rc=$?
# the log line of a copy is `copy --all --preserve-digests docker://ghcr.io/fosterstack/cache-candidates@sha256:...
# docker://ghcr.io/fosterstack/cache:v1.2.3`; grep -c exits 1 at 0
pushes=$(grep -c '^copy --all --preserve-digests docker://ghcr.io/fosterstack/cache-candidates@' "$rp/log" || true)
if [ "$rc" = 1 ] \
   && grep -Fq "ghcr.io/fosterstack/cache:v1.2.3 differs: the registry shows $DF, Build attested $DA" <<< "$out" \
   && [ "$pushes" = 1 ]; then
  ok "AC7 release-publish.sh stops at the first pushed tag whose registry digest differs from the attested one"
else
  bad "AC7 release-publish.sh with a wrong registry digest: exit $rc, pushes $pushes: ${out:0:140}"
fi
# ---- the build-version check is part of build-apk-helper.py now: the shared build calls no separate script ------
if ! grep -q 'build-version-check' "$root/.github/scripts/build.sh"; then
  ok "AC7 .github/scripts/build.sh does not call bin/build-version-check.py"
else bad "AC7 .github/scripts/build.sh still names build-version-check"; fi
if [ ! -e "$root/bin/build-version-check.py" ] && [ ! -e "$root/bin/build-version-check-test.sh" ]; then
  ok "AC7 bin/build-version-check.py and its test are gone"
else bad "AC7 bin/build-version-check.py or its test is still there"; fi
echo "pass=$pass fail=$failn"
[ "$failn" = 0 ]
