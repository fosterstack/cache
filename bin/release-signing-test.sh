#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
src=$PWD
tmp=$(mktemp -d)
trap '[ -d "$tmp" ] && rm -rf -- "$tmp"' EXIT
failed=0
ok() {
  local name=$1; shift
  if "$@" > /dev/null 2>&1; then echo "PASS: $name"; else echo "FAIL: $name"; failed=1; fi
}

export CALLS=$tmp/calls KEY=$tmp/release.key RUNNER_TEMP=$tmp/runner
export FAIL_ON='' FAIL_TIMES=999 FAIL_RC=1 FAIL_ERR=boom
mkdir -p "$tmp/fake" "$RUNNER_TEMP"
openssl genrsa -out "$KEY" 2048 2> /dev/null

cat > "$tmp/fake/cosign" << 'EOF'
n=$(($(cat "$CALLS/n" 2> /dev/null || echo 0) + 1)); echo "$n" > "$CALLS/n"; n=$(printf %04d "$n")
printf '%s\n' "$@" > "$CALLS/$n"
env > "$CALLS/$n.env"
[ -z "${AWS_WEB_IDENTITY_TOKEN_FILE:-}" ] || cat "$AWS_WEB_IDENTITY_TOKEN_FILE" > "$CALLS/$n.tok"
cmd=$1 all="$*"; shift
bundle='' sigout='' statement='' file='' old=''
while [ $# -gt 0 ]; do
  case $1 in
    --bundle) bundle=$2; shift;;
    --output-signature) sigout=$2; shift;;
    --statement) statement=$2; shift;;
    --key|--signing-config|--trusted-root|--type|--payload|--signature|--rekor-response|-u) shift;;
    --new-bundle-format=false) old=1;;
    -*) ;;
    *) file=$1;;
  esac
  shift
done
target=${statement:-$file}
[ ! -f "$target" ] || sha256sum < "$target" > "$CALLS/$n.sha"
[ "$cmd" != login ] || cat > /dev/null
if [ -n "$FAIL_ON" ] && [[ "$all" == $FAIL_ON ]]; then
  k=$(($(cat "$CALLS/failures" 2> /dev/null || echo 0) + 1)); echo "$k" > "$CALLS/failures"
  if [ "$k" -le "$FAIL_TIMES" ]; then echo "$FAIL_ERR" >&2; exit "$FAIL_RC"; fi
fi
case $cmd in sign-blob|attest-blob) ;; *) exit 0;; esac
sig=$(openssl dgst -sha256 -sign "$KEY" "$target" | base64 -w0)
entry='{"logIndex":"7","integratedTime":"1700000000","logId":{"keyId":"wNI9"},"canonicalizedBody":"e30=",
  "inclusionPromise":{"signedEntryTimestamp":"c2V0"}}'
media=application/vnd.dev.sigstore.bundle.v0.3+json
if [ "$cmd" = attest-blob ]; then
  jq -n --arg m "$media" --argjson e "$entry" --arg p "$(base64 -w0 < "$statement")" --arg s "$sig" \
    '{mediaType: $m, verificationMaterial: {publicKey: {hint: "h"}, tlogEntries: [$e]},
      dsseEnvelope: {payloadType: "application/vnd.in-toto+json", payload: $p, signatures: [{sig: $s}]}}' > "$bundle"
elif [ -n "$old" ]; then
  jq -n --arg s "$sig" '{base64Signature: $s, cert: "", rekorBundle: {SignedEntryTimestamp: "c2V0"}}' > "$bundle"
else
  jq -n --arg m "$media" --argjson e "$entry" --arg s "$sig" \
    '{mediaType: $m, verificationMaterial: {publicKey: {hint: "h"}, tlogEntries: [$e]},
      messageSignature: {signature: $s}}' > "$bundle"
fi
[ -z "$sigout" ] || printf %s "$sig" > "$sigout"
EOF
printf '#!/bin/sh\necho "$1" >> "$CALLS/sleeps"\n' > "$tmp/fake/sleep"
printf '#!/bin/sh\necho "{\\"value\\":\\"the-token\\"}"\n' > "$tmp/fake/curl"
for t in crane skopeo; do printf '#!/bin/sh\necho %s >> "$CALLS/forbidden"\nexit 1\n' "$t" > "$tmp/fake/$t"; done
chmod +x "$tmp/fake/"*
export PATH=$tmp/fake:$PATH
export AWS_ROLE_ARN=arn:aws:iam::1:role/r AWS_REGION=us-east-1
export ACTIONS_ID_TOKEN_REQUEST_TOKEN=request-secret ACTIONS_ID_TOKEN_REQUEST_URL='https://token.invalid/?a=1'

fresh() {
  mkdir -p "$tmp/$1/.github" "$tmp/$1/build/keys"
  cp -r "$src/bin" "$tmp/$1/"
  cp -r "$src/.github/policy" "$tmp/$1/.github/"
  cd "$tmp/$1"
  openssl pkey -in "$KEY" -pubout -out build/keys/release.rsa.pub
  reset
}
reset() { [ ! -d "$CALLS" ] || rm -rf -- "$CALLS"; mkdir "$CALLS"; }
calls() {
  local f line n prefix=$1; shift
  for f in "$CALLS"/[0-9][0-9][0-9][0-9]; do
    [ -f "$f" ] || continue
    line=" $(tr '\n' ' ' < "$f")"
    [[ $line == " $prefix "* ]] || continue
    for n in "$@"; do [[ $line == *" $n "* ]] || continue 2; done
    echo "${f##*/}"
  done
}
count() { calls "$@" | wc -l; }
sleeps() { if [ -f "$CALLS/sleeps" ]; then tr '\n' ' ' < "$CALLS/sleeps"; fi; }
sum() { sha256sum < "$1"; }

root=.github/policy/rekor-trusted-root.json
key_args=(--yes --key awskms:///alias/fosterstack-release-signing
  --signing-config .github/policy/cosign-signing-config.json --trusted-root "$root")

openssl pkey -pubin -in .github/policy/rekor.pub -outform DER > "$tmp/rekor.der"
jq -r '.tlogs[].publicKey.rawBytes' "$root" | base64 -d > "$tmp/root.der" || true
ok "trusted root: its one log key is rekor.pub" cmp "$tmp/rekor.der" "$tmp/root.der"
ok "trusted root: one log, no CA, ct log or TSA" jq -e '(.tlogs | length) == 1 and
  ([.certificateAuthorities, .ctlogs, .timestampAuthorities] | all(. == null or . == []))' "$root"

fresh sign
echo data > f
for c in sign-blob attest-blob; do
  reset
  rc=0; bash bin/cosign-sign.sh "$c" --bundle b.json f 2> err || rc=$?
  printf '%s\n' "$c" "${key_args[@]}" --bundle b.json f > want
  ok "cosign-sign $c: exit 0, one call" test "$rc:$(count "$c")" = 0:1
  ok "cosign-sign $c: exact arguments, no algorithm, no keyless" cmp want "$CALLS/0001"
done
retry() {
  reset
  local rc=0
  FAIL_ON='*' FAIL_ERR=$2 FAIL_TIMES=$3 FAIL_RC=7 bash bin/cosign-sign.sh sign-blob --bundle b.json f 2> err || rc=$?
  ok "$1: $4 calls, exit $6" test "$(count sign-blob):$rc" = "$4:$6"
  ok "$1: waits '$5'" test "$(sleeps)" = "$5"
  ok "$1: cosign's stderr reaches the caller" grep -qF "$2" err
}
retry "Rekor outage" "error: Rekor is down" 999 7 "1 2 4 8 16 32 " 7
retry "log entries error, then success" "POST /api/v1/log/entries: 502" 2 3 "1 2 " 0
retry "REKOR in capitals" "REKOR timeout" 1 2 "1 " 0
retry "other failure" "AccessDeniedException: kms:Sign" 999 1 "" 7

fresh token
echo data > f
for c in sign-blob attest-blob; do
  reset
  rc=0; bash bin/with-aws-token.sh "$c" --bundle b.json f > out 2> err || rc=$?
  printf '%s\n' "$c" "${key_args[@]}" --bundle b.json f > want
  ok "with-aws-token $c: exit 0 through cosign-sign.sh" test "$rc:$(cmp want "$CALLS/0001" && echo same)" = 0:same
  ok "with-aws-token $c: cosign gets the identity token file" grep -qx the-token "$CALLS/0001.tok"
  ok "with-aws-token $c: the request token and URL are not in cosign's environment" \
    bash -c '[ -f "$1" ] && ! grep -qE "ACTIONS_ID_TOKEN_REQUEST|request-secret|token\.invalid" "$1"' _ \
    "$CALLS/0001.env"
done
printf 'import sys\nopen("argv", "w").write("\\n".join(sys.argv) + "\\n")\n' > bin/chain-verify.py
for c in sign sign-record; do
  reset
  rm -f argv
  rc=0; bash bin/with-aws-token.sh "$c" --out x > out 2> err || rc=$?
  printf '%s\n' bin/chain-verify.py "$c" --out x > want
  ok "with-aws-token $c: chain-verify.py with no added argument" test "$rc:$(cmp want argv && echo same)" = 0:same
done
for c in kms-sign verify-blob ""; do
  reset
  rm -f argv
  rc=0; bash bin/with-aws-token.sh "$c" x > out 2> err || rc=$?
  ok "with-aws-token '$c': exit 2, nothing run" test "$rc:$(count "$c"):$(ls argv 2> /dev/null)" = 2:0:
done

fresh record
printf '{"_type": "https://in-toto.io/Statement/v0.1",\n  "predicate":{ "x":"\303\251" }}' > p.json
record() { python3 -I -B bin/chain-verify.py sign-record --payload p.json --out R.json > out 2> err; }
rc=0; record || rc=$?
n=$(calls attest-blob "--trusted-root $root")
ok "sign-record: exit 0, one attest-blob with the pinned root" test "$rc:$(wc -w <<< "$n")" = 0:1
ok "sign-record: cosign signs the payload's bytes unchanged" test "$(cat "$CALLS/$n.sha")" = "$(sum p.json)"
ok "sign-record: the record is the bundle's DSSE envelope, keyid empty" jq -e --arg p "$(base64 -w0 < p.json)" \
  --arg s "$(openssl dgst -sha256 -sign "$KEY" p.json | base64 -w0)" \
  '. == {payloadType: "application/vnd.in-toto+json", payload: $p, signatures: [{keyid: "", sig: $s}]}' R.json
ok "sign-record: R.rekor.json holds the bundle's entries" jq -e \
  'keys == ["entries"] and (.entries | length) == 1 and .entries[0].logIndex == "7"
   and .entries[0].inclusionPromise.signedEntryTimestamp == "c2V0"' R.rekor.json
for f in R.json R.rekor.json; do
  rm -f R.json R.rekor.json
  echo old > "$f"
  reset
  rc=0; record || rc=$?
  ok "sign-record: an existing $f is refused before cosign" test "$((rc != 0)):$(count attest-blob):$(cat "$f")" \
    = 1:0:old
done
rm -f R.json R.rekor.json
reset
rc=0; FAIL_ON='attest-blob *' record || rc=$?
ok "sign-record: a failing cosign leaves neither file" \
  test "$((rc != 0)):$(count attest-blob):$(ls R.json R.rekor.json 2> /dev/null)" = 1:1:

export RELEASE_TAG=v1.2.3 RELEASE_REF=refs/tags/v1.2.3 GITHUB_SERVER_URL=https://github.invalid
export GITHUB_REPOSITORY=fosterstack/cache GITHUB_RUN_ID=1 GITHUB_RUN_ATTEMPT=1 GITHUB_WORKFLOW_REF=w@r
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t.invalid
fresh all
cat > "$tmp/stub.py" << 'EOF'
import hashlib, os, sys
name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
opt = {a: b for a, b in zip(args, args[1:]) if a.startswith("--")}
def put(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    open(path, "w").write(text)
if name == "apk-tool.py":
    head, body = open(args[1]).read().split("\n", 1)
    if args[0] == "signer":
        print(head)
    if args[0] == "digest":
        print("sha256:" + hashlib.sha256(body.encode()).hexdigest())
    if args[0] == "control":
        put(args[2], "control of " + body)
    if args[0] == "attach-signature":
        put(args[3], "release.rsa.pub\n" + body)
        put(os.environ["CALLS"] + "/attached-" + body.strip(), open(args[2], "rb").read().hex())
elif "baseline" in args:
    print("1.0.0")
elif name == "vendor-provenance.py":
    put(opt["--out"] + "/vendor-evidence.json", "{}\n")
elif name == "vex-forms.py":
    put(opt["--out-dir"] + "/fosterstack-cache-v1.2.3.csaf.json", "{}\n")
else:
    put(opt["--out"], '{"made-by":"%s %s"}\n' % (name, args[0]))
EOF
for f in chain-verify release-metadata vendor-provenance vex-forms apk-tool; do cp "$tmp/stub.py" "bin/$f.py"; done
mk() { mkdir -p "$(dirname "$1")"; printf '%s\n' "${2:-$1}" > "$1"; }
for v in production fips; do mk "images/$v.full.lock.json"; for a in amd64 arm64; do mk "images/$v-sbom/$a.spdx.json"
done; done
mk apks/ubuntu-24.04/fscache-modules.spdx.json
mk apks/ubuntu-24.04/fscache-modules-fips.spdx.json
mk check-results/govulncheck.json
mk dependency-provenance.json
mk .vex/fosterstack-cache.openvex.json
mk witness-build/items.json
prod=sha256:$(printf 'a%.0s' {1..64}) fips=sha256:$(printf 'b%.0s' {1..64})
digests="{\"image-production\":\"$prod\",\"image-fips\":\"$fips\""
for row in ubuntu-24.04:x86_64:amd64 ubuntu-24.04-arm:aarch64:arm64; do
  IFS=: read -r runner arch short <<< "$row"
  for p in standard:fscache-1.0-r0.apk fips:fscache-fips-1.0-r0.apk; do
    body=$short-${p%%:*}
    mk "apks/$runner/$arch/${p#*:}" "assembly.rsa.pub"$'\n'"$body"
    digests+=",\"apk-${p%%:*}-$short\":\"sha256:$(echo "$body" | sha256sum | cut -d' ' -f1)\""
  done
done
echo "$digests}" > witness-build/digests.json
git init -q
git add bin
git commit -qm c
git tag -a -m reason "$RELEASE_TAG"
RELEASE_COMMIT=$(git rev-parse HEAD); export RELEASE_COMMIT
rc=0; bash bin/release-signatures.sh > out 2> err || rc=$?
ok "release-signatures: exit 0" test "$rc" = 0
[ "$rc" = 0 ] || tail -n 3 err
files=(images/{production,fips}-sbom/{amd64,arm64}.spdx.json apks/ubuntu-24.04/fscache-modules{,-fips}.spdx.json
  images/{production,fips}.full.lock.json policy.json release-signed/checksums.txt
  release-signed/release-metadata/release-files.sha256
  release-signed/release-evidence/{vendor-evidence,dependency-list}.json
  release-signed/images/{ghcr.io,docker.io}/{production,fips}.payload)
signed_shas=$(for n in $(calls sign-blob "--trusted-root $root"); do cat "$CALLS/$n.sha"; done)
missing=''
for f in "${files[@]}"; do grep -qxF "$(sum "$f" 2> /dev/null)" <<< "$signed_shas" || missing+=" $f"; done
ok "release-signatures: every file is signed by sign-blob (missing:$missing)" test -z "$missing"
for r in ghcr.io docker.io; do for v in production fips; do
  p=release-signed/images/$r/$v.payload b=release-signed/images/$r/$v.bundle a=release-attach/$r/$v
  new=$(calls sign-blob "--bundle $b")
  two=$(calls sign-blob --new-bundle-format=false "--bundle $a.rekor.json" "--output-signature $a.sig")
  ok "$r $v: a new-format bundle of the payload" test "$(wc -w <<< "$new"):$(
    grep -c new-bundle "$CALLS/$new"):$(cat "$CALLS/$new.sha")" = "1:0:$(sum "$p")"
  ok "$r $v: the same payload signed again for attach" test "$(cat "$CALLS/$two.sha")" = "$(sum "$p")"
  ok "$r $v: the manifest attestation is attest-blob's" test "$(count attest-blob \
    "--bundle release-signed/images/$r/$v.attestation.bundle")" = 1
done; done
ok "release-signatures: no .sig or .rekor.json under release-signed/" \
  test -d release-signed -a -z "$(find release-signed -name '*.sig' -o -name '*.rekor.json')"
apk_bundles=$(cd release-signed/apks && find . -type f | sort | tr '\n' ' ') || apk_bundles=''
ok "release-signatures: one bundle per apk and nothing else" test "$apk_bundles" = \
  "./aarch64/fscache-1.0-r0.apk.bundle ./aarch64/fscache-fips-1.0-r0.apk.bundle \
./x86_64/fscache-1.0-r0.apk.bundle ./x86_64/fscache-fips-1.0-r0.apk.bundle "

rm -rf -- "$tmp/all/release-signed" "$tmp/all/release-attach"
signed() { mkdir -p "$(dirname "$2")"; cosign sign-blob --bundle "$2" "$1"; }
s=release-signed
mk policy.json
for f in checksums.txt release-evidence/{vendor-evidence,dependency-list}.json \
  release-metadata/{release-manifest,fosterstack-cache.openvex}.json release-metadata/release-files.sha256; do
  mk "$s/$f" '{}'
done
for f in checksums.txt release-evidence/{vendor-evidence,dependency-list}.json release-metadata/release-files.sha256
do signed "$s/$f" "$s/$f.bundle"; done
for v in production fips; do
  for a in amd64 arm64; do signed "images/$v-sbom/$a.spdx.json" "$s/release-evidence/$v-$a.sbom.json.bundle"; done
  signed "images/$v.full.lock.json" "$s/release-evidence/$v.full.lock.json.bundle"
done
for m in fscache-modules fscache-modules-fips; do
  signed "apks/ubuntu-24.04/$m.spdx.json" "$s/release-evidence/$m.spdx.json.bundle"
done
signed policy.json "$s/release-evidence/release-policy.bundle"
mkdir -p dist
for r in ghcr.io docker.io; do
  mkdir -p "$s/images/$r" "release-attach/$r"
  for pair in "production:$prod" "fips:$fips"; do
    v=${pair%%:*} d=${pair#*:}
    jq -cj -n --arg ref "$r/fosterstack/cache" --arg d "$d" '{critical: {identity: {"docker-reference": $ref},
      image: {"docker-manifest-digest": $d}, type: "cosign container image signature"}, optional: null}' \
      > "$s/images/$r/$v.payload"
    signed "$s/images/$r/$v.payload" "$s/images/$r/$v.bundle"
    cosign sign-blob --new-bundle-format=false --bundle "release-attach/$r/$v.rekor.json" \
      --output-signature "release-attach/$r/$v.sig" "$s/images/$r/$v.payload"
    jq -n --arg d "${d#sha256:}" '{subject: [{digest: {sha256: $d}}], predicate: {}}' > st.json
    cosign attest-blob --statement st.json --bundle "$s/images/$r/$v.attestation.bundle"
  done
done
cp -a . "$tmp/signed"

verify() { bash bin/release-sign-verify.sh > out 2> err; }
reset
rc=0; verify || rc=$?
ok "release-sign-verify: exit 0 on a fully signed tree" test "$rc" = 0
[ "$rc" = 0 ] || tail -n 3 err
want=$(for f in "${files[@]}"; do sum "$f"; done | sort)
got=$(for n in $(calls verify-blob "--key build/keys/release.rsa.pub" "--trusted-root $root"); do
  cat "$CALLS/$n.sha"; done | sort)
ok "release-sign-verify: verify-blob under the key and pinned root, over develop's set of files" test "$got" = "$want"
ok "release-sign-verify: each call names a bundle" test "$(count verify-blob)" = "$(
  grep -lx -- --bundle "$CALLS"/[0-9]*[0-9] 2> /dev/null | wc -l)"
f=$s/release-evidence/vendor-evidence.json
rc=0; FAIL_ON="verify-blob *$f" verify || rc=$?
ok "release-sign-verify: a failing verify exits 1" test "$rc" = 1
ok "release-sign-verify: a failing verify names the file" grep -qF "$f" err out
mv "$f.bundle" held
rc=0; verify || rc=$?
ok "release-sign-verify: a missing bundle exits 1" test "$rc" = 1
ok "release-sign-verify: a missing bundle is named" grep -qF "$f" err out
mv held "$f.bundle"
sed -i "s/$fips/$prod/" "$s/images/docker.io/fips.payload"
rc=0; verify || rc=$?
ok "release-sign-verify: a payload naming another digest exits 1" test "$rc" = 1

export DOCKERHUB_USERNAME=u DOCKERHUB_TOKEN=t GH_TOKEN=g GITHUB_ACTOR=a
pub=build/keys/release.rsa.pub
push() {
  cd "$tmp"; [ ! -d "$tmp/push" ] || rm -rf -- "$tmp/push"; cp -a "$tmp/signed" "$tmp/push"; cd "$tmp/push"
  reset
  rc=0; FAIL_ON=$1 bash bin/release-sign.sh > out 2> err || rc=$?
}
push ''
ok "release-sign: exit 0" test "$rc" = 0
[ "$rc" = 0 ] || tail -n 3 err
for r in ghcr.io docker.io; do for pair in "production:$prod" "fips:$fips"; do
  v=${pair%%:*} ref=$r/fosterstack/cache@${pair#*:} a=release-attach/$r/${pair%%:*}
  ok "$r $v: the image signature is attached with its Rekor response" test "$(count "attach signature" \
    "--payload $s/images/$r/$v.payload" "--signature $a.sig" "--rekor-response $a.rekor.json" "$ref")" = 1
  ok "$r $v: the signature is verified" test "$(count verify "--key $pub" --new-bundle-format=false "$ref")" = 1
  ok "$r $v: the manifest attestation is attached" test "$(count "attach signature" \
    "--payload $s/images/$r/$v.attestation.bundle" "$ref")" = 1
  ok "$r $v: the manifest attestation is verified" test "$(count verify-attestation "--key $pub" \
    "--type https://fosterstack.com/attestations/release-manifest/v1" "$ref")" = 1
done; done
last=$(calls verify-blob | tail -n 1) login=$(calls login | sed -n 1p)
ok "release-sign: every verify-blob comes before the first login" test -n "$last" -a -n "$login" -a "$last" \< "$login"
ok "release-sign: neither crane nor skopeo" test "$rc" = 0 -a ! -e "$CALLS/forbidden"
push 'verify-blob *'
ok "release-sign: a failing verify-blob stops before any login" test "$((rc != 0)):$(count login)" = 1:0
for g in 'attach signature *ghcr.io/*.payload *' 'verify-attestation *ghcr.io/*'; do
  push "$g"
  ok "release-sign: a ghcr.io ${g%% \**} failure stops the step" test "$((rc != 0))" = 1
done
for g in 'attach signature *images/docker.io/*.attestation.bundle *' 'verify-attestation *docker.io/*'; do
  push "$g"
  ok "release-sign: a docker.io manifest ${g%% \**} failure does not stop the step" test "$rc" = 0
  ok "release-sign: a docker.io manifest ${g%% \**} failure warns" grep -q '::warning::' out err
done

fresh apks
cp "$tmp/all/bin/apk-tool.py" bin/
sed -i "/TEST-SUBST/s|/usr/local/bin/cosign|$tmp/fake/cosign|" bin/release-sign-apks.sh
openssl genrsa 2048 2> /dev/null | openssl pkey -pubout -out build/keys/assembly.rsa.pub
apks=(x86_64/fscache-1.0-r0.apk aarch64/fscache-fips-1.0-r0.apk)
for f in "${apks[@]}"; do
  mk "A/$f" "assembly.rsa.pub"$'\n'"${f%%/*}"
  echo "control of ${f%%/*}" > control
  mkdir -p "S/${f%/*}"
  cosign sign-blob --bundle "S/$f.bundle" control
done
cp -a A A.orig
apks_run() { bash bin/release-sign-apks.sh --build-dir A --signatures S > out 2> err; }
reset
rc=0; FAIL_ON='verify-blob *' apks_run || rc=$?
ok "apks: a failing verify exits 1 and changes nothing" test "$rc:$(diff -r A A.orig && echo same)" = 1:same
mv "S/${apks[1]}.bundle" held
rc=0; apks_run || rc=$?
ok "apks: a missing bundle exits 1 and changes nothing" test "$rc:$(diff -r A A.orig && echo same)" = 1:same
mv held "S/${apks[1]}.bundle"
reset
rc=0; apks_run || rc=$?
ok "apks: exit 0 with bundles alone in S" test "$rc" = 0
[ "$rc" = 0 ] || tail -n 3 err
for f in "${apks[@]}"; do
  echo "control of ${f%%/*}" > control
  got=none
  for n in $(calls verify-blob); do
    [ "$(cat "$CALLS/$n.sha")" != "$(sum control)" ] || got=$n
  done
  ok "apks $f: verify-blob over the control stream, release key and pinned root" \
    bash -c 'grep -q "build/keys/release.rsa.pub$" "$1" && grep -q "rekor-trusted-root.json$" "$1"' _ "$CALLS/$got"
  ok "apks $f: the bundle's signature is attached" test "$(cat "$CALLS/attached-${f%%/*}" 2> /dev/null)" = \
    "$(jq -r .messageSignature.signature "S/$f.bundle" | base64 -d | od -An -tx1 | tr -d ' \n')"
  ok "apks $f: the bundle is kept beside the apk" cmp "S/$f.bundle" "A/$f.bundle"
done

exit "$failed"
