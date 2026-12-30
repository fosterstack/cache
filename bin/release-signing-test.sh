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
bundle='' sigout='' statement='' file='' old='' key='' root='' payload='' signature='' response=''
while [ $# -gt 0 ]; do
  case $1 in
    --bundle) bundle=$2; shift;;
    --output-signature) sigout=$2; shift;;
    --statement) statement=$2; shift;;
    --key) key=$2; shift;;
    --trusted-root) root=$2; shift;;
    --payload) payload=$2; shift;;
    --signature) signature=$2; shift;;
    --rekor-response) response=$2; shift;;
    --signing-config|--type|-u) shift;;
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
check() {
  printf %s "$1" | base64 -d > "$CALLS/$n.raw" &&
    openssl dgst -sha256 -verify "$key" -signature "$CALLS/$n.raw" "$2" > /dev/null
}
at=$CALLS/at${file//[^a-z0-9]/_}
case $cmd in
  sign-blob|attest-blob) ;;
  verify-blob)
    [ -f "$root" ] && jq -e '.verificationMaterial.tlogEntries | length == 1' "$bundle" > /dev/null &&
      check "$(jq -r .messageSignature.signature "$bundle")" "$file"
    exit;;
  attach)
    if [ -n "$signature" ]; then
      jq -e --arg s "$(cat "$signature")" '.base64Signature == $s and has("rekorBundle")' "$response" > /dev/null &&
        cp "$payload" "$at.payload" && cp "$signature" "$at.sig"
    else
      jq -e .dsseEnvelope "$payload" > /dev/null && cp "$payload" "$at.dsse"
    fi
    exit;;
  verify) check "$(cat "$at.sig")" "$at.payload"; exit;;
  verify-attestation)
    jq -r .dsseEnvelope.payload "$at.dsse" | base64 -d > "$at.statement" &&
      check "$(jq -r '.dsseEnvelope.signatures[0].sig' "$at.dsse")" "$at.statement"
    exit;;
  *) exit 0;;
esac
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
mkdir dist
openssl genrsa 2048 2> /dev/null | openssl pkey -pubout -out build/keys/assembly.rsa.pub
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

s=release-signed
copy() { cd "$tmp"; [ ! -d case ] || rm -rf -- "$tmp/case"; cp -a all case; cd case; reset; }
verify() { bash bin/release-sign-verify.sh > out 2> err; }
copy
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
copy
rc=0; FAIL_ON="verify-blob *$f" verify || rc=$?
ok "release-sign-verify: a failing verify exits 1" test "$rc" = 1
ok "release-sign-verify: a failing verify names the file" grep -qF "$f" err out
copy
rm "$f.bundle"
rc=0; verify || rc=$?
ok "release-sign-verify: a missing bundle exits 1" test "$rc" = 1
ok "release-sign-verify: a missing bundle is named" grep -qF "$f" err out
copy
p=$s/images/docker.io/fips.payload
sed -i "s/$fips/$prod/" "$p"
cosign sign-blob --bundle "$s/images/docker.io/fips.bundle" "$p"
rc=0; verify || rc=$?
ok "release-sign-verify: a payload naming another digest exits 1" test "$rc" = 1
ok "release-sign-verify: a payload naming another digest is said so" grep -q "$p does not name" err

export DOCKERHUB_USERNAME=u DOCKERHUB_TOKEN=t GH_TOKEN=g GITHUB_ACTOR=a
pub=build/keys/release.rsa.pub
push() {
  copy
  rc=0; FAIL_ON=$1 bash bin/release-sign.sh > out 2> err || rc=$?
}
push ''
ok "release-sign: exit 0" test "$rc" = 0
[ "$rc" = 0 ] || tail -n 3 err
for r in ghcr.io docker.io; do for pair in "production:$prod" "fips:$fips"; do
  v=${pair%%:*} ref=$r/fosterstack/cache@${pair#*:}
  ok "$r $v: release-sign attaches no image signature" test "$rc:$(count "attach signature" \
    "--payload $s/images/$r/$v.payload" "$ref")" = 0:0
  ok "$r $v: release-sign verifies no image signature" test "$rc:$(count verify "$ref")" = 0:0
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
for g in 'attach signature *ghcr.io/*.attestation.bundle *' 'verify-attestation *ghcr.io/*'; do
  push "$g"
  ok "release-sign: a ghcr.io ${g%% \**} failure stops the step" test "$((rc != 0))" = 1
done
for g in 'attach signature *images/docker.io/*.attestation.bundle *' 'verify-attestation *docker.io/*'; do
  push "$g"
  ok "release-sign: a docker.io manifest ${g%% \**} failure does not stop the step" test "$rc" = 0
  ok "release-sign: a docker.io manifest ${g%% \**} failure warns" grep -q '::warning::' out err
done

mkdir "$tmp/registry"
cat > "$tmp/registry/record" << 'EOF'
n=$(($(cat "$CALLS/n" 2> /dev/null || echo 0) + 1)); echo "$n" > "$CALLS/n"
printf '%s\n' "${0##*/}" "$@" > "$CALLS/$(printf %04d "$n")"
EOF
cat > "$tmp/registry/crane" << 'EOF'
. "${0%/*}/record"
if [ "$1:$2" = auth:login ]; then cat > /dev/null; exit 0; fi
digest_at() {
  local host=${1%%/*}
  case $1 in
    */cache-candidates@*) echo "${1##*@}";;
    */fosterstack/cache@*) [ -f "$REG/$host/manifests/${1##*@}" ] && echo "${1##*@}";;
    */fosterstack/cache:*) cat "$REG/$host/tags/${1##*:}" 2> /dev/null;;
    *) return 1;;
  esac
}
case $1 in
  copy) src=$2 dst=$3;;
  tag) src=$2 dst=${2%@*}; [[ ${dst##*/} != *:* ]] || dst=${dst%:*}; dst=$dst:$3;;
  *) echo "crane: unexpected $*" >&2; exit 1;;
esac
if [ -n "$CRANE_FAIL" ] && [[ $dst == $CRANE_FAIL ]]; then echo "crane: push refused" >&2; exit 1; fi
[ -z "$CRANE_LOSE" ] || [[ $dst != $CRANE_LOSE ]] || exit 0
d=$(digest_at "$src") || { echo "crane: manifest unknown: $src" >&2; exit 1; }
host=${dst%%/*}
mkdir -p "$REG/$host/manifests" "$REG/$host/tags"
case $dst in
  */fosterstack/cache@*) [ "${dst##*@}" = "$d" ] || { echo "crane: digest mismatch" >&2; exit 1; };;
  */fosterstack/cache:*) echo "$d" > "$REG/$host/tags/${dst##*:}";;
  *) echo "crane: unexpected destination $dst" >&2; exit 1;;
esac
: > "$REG/$host/manifests/$d"
EOF
cat > "$tmp/registry/skopeo" << 'EOF'
. "${0%/*}/record"
case $1 in
  manifest-digest) cat "$2";;
  list-tags)
    ref=${2#docker://}; host=${ref%%/*}
    [ -d "$REG/$host/tags" ] || { echo "name unknown" >&2; exit 1; }
    ls "$REG/$host/tags" | jq -R . | jq -s '{Tags: .}';;
  inspect)
    ref=${3#docker://}; host=${ref%%/*}
    case $ref in
      *@*) [ -f "$REG/$host/manifests/${ref##*@}" ] && echo "${ref##*@}";;
      *) cat "$REG/$host/tags/${ref##*:}" 2> /dev/null;;
    esac || { echo "manifest unknown" >&2; exit 1; };;
  *) echo "skopeo: unexpected $*" >&2; exit 1;;
esac
EOF
chmod +x "$tmp/registry/crane" "$tmp/registry/skopeo"
export REG=$tmp/reg CRANE_FAIL='' CRANE_LOSE=''

empty_registry() { [ ! -d "$REG" ] || rm -rf -- "$REG"; mkdir "$REG"; }
tags() { (cd "$REG" && grep -r . ./*/tags 2> /dev/null | sort | tr '\n' ' ') || true; }
publish() {
  rc=0; PATH=$tmp/registry:$PATH bash bin/release-publish.sh > out 2> err || rc=$?
}
tag_calls() {
  local f
  for f in $(calls "crane copy") $(calls "crane tag"); do
    case $(tail -n 1 "$CALLS/$f") in *@sha256:*) ;; *) echo "$f";; esac
  done | sort
}

copy
empty_registry
publish
ok "release-publish: exit 0" test "$rc" = 0
[ "$rc" = 0 ] || tail -n 3 err
want_tags=''
for r in docker.io ghcr.io; do
  for t in "latest:$prod" "v1.2.3-fips:$fips" "v1.2.3:$prod" "v1.2:$prod" "v1:$prod"; do
    want_tags+="./$r/tags/$t "
  done
done
want_tags=$(tr ' ' '\n' <<< "$want_tags" | sed '/^$/d' | sort | tr '\n' ' ')
ok "release-publish: both registries end with the release's tags on the attested digests" \
  test "$(tags)" = "$want_tags"
first_tag=$(tag_calls | sed -n 1p)
for r in ghcr.io docker.io; do for pair in "production:$prod" "fips:$fips"; do
  v=${pair%%:*} d=${pair#*:} a=release-attach/$r/${pair%%:*}
  ref=$r/fosterstack/cache@$d
  pushed=$(calls "crane copy ghcr.io/fosterstack/cache-candidates@$d $ref" | sed -n 1p)
  attached=$(calls "attach signature" "--payload $s/images/$r/$v.payload" \
    "--signature $a.sig" "--rekor-response $a.rekor.json" "$ref")
  verified=$(calls verify "--key $pub" --new-bundle-format=false "$ref")
  read_back=''
  for n in $(calls "skopeo inspect --raw docker://$ref"); do
    [[ -n $pushed && -n $attached && $n > $pushed && $n < $attached ]] && read_back=$n
  done
  ok "$r $v: the image is pushed by digest" test -n "$pushed"
  ok "$r $v: the push by digest is read back before the attach" test -n "$read_back"
  ok "$r $v: the image signature is attached with its Rekor response" test "$(wc -w <<< "$attached")" = 1
  ok "$r $v: the signature is verified after the attach" test "$(wc -w <<< "$verified")" = 1 -a \
    -n "$attached" -a "$attached" \< "$verified"
  ok "$r $v: verified before any tag in either registry" test -n "$verified" -a -n "$first_tag" -a \
    "$verified" \< "$first_tag"
done; done

stops_untagged() {
  ok "release-publish: $1 exits non-zero" test "$rc" != 0
  ok "release-publish: $1 leaves no tag in either registry" test -z "$(tags)"
}
for r in ghcr.io docker.io; do for pair in "production:$prod" "fips:$fips"; do
  for g in 'attach signature' 'verify --key'; do
    copy
    empty_registry
    FAIL_ON="$g *$r/fosterstack/cache@${pair#*:}" publish
    stops_untagged "a failed ${g%% -*} of ${pair%%:*} on $r"
  done
done; done
copy
empty_registry
CRANE_FAIL="docker.io/*@$fips" publish
stops_untagged "a failed push by digest to docker.io"
copy
empty_registry
CRANE_LOSE="docker.io/*@$fips" publish
stops_untagged "a push by digest that docker.io does not show"

for r in ghcr.io docker.io; do
  copy
  empty_registry
  mkdir -p "$REG/$r/tags"
  echo "sha256:$(printf 'c%.0s' {1..64})" > "$REG/$r/tags/v1.2.3-fips"
  publish
  ok "release-publish: a version tag with another digest on $r is refused before any push" \
    test "$((rc != 0)):$(count "crane copy"):$(count "crane tag"):$(count "attach signature")" = 1:0:0:0
done

apks_copy() {
  local arch short
  copy
  for row in ubuntu-24.04:x86_64 ubuntu-24.04-arm:aarch64; do
    IFS=: read -r arch short <<< "$row"
    mkdir -p "A/$short"
    cp "apks/$arch/$short/"*.apk "A/$short/"
  done
  cp -a A A.orig
}
apks_run() { bash bin/release-sign-apks.sh --build-dir A --signatures "$s/apks" > out 2> err; }
apks_copy
rc=0; FAIL_ON='verify-blob *' apks_run || rc=$?
ok "apks: a failing verify exits 1 and changes nothing" test "$rc:$(diff -r A A.orig && echo same)" = 1:same
apks_copy
rm "$s/apks/aarch64/fscache-fips-1.0-r0.apk.bundle"
rc=0; apks_run || rc=$?
ok "apks: a missing bundle exits 1 and changes nothing" test "$rc:$(diff -r A A.orig && echo same)" = 1:same
apks_copy
rc=0; apks_run || rc=$?
ok "apks: exit 0 on release-signatures' bundles" test "$rc" = 0
[ "$rc" = 0 ] || tail -n 3 err
for row in x86_64:amd64 aarch64:arm64; do for p in standard:fscache-1.0-r0.apk fips:fscache-fips-1.0-r0.apk; do
  f=${row%%:*}/${p#*:} body=${row#*:}-${p%%:*}
  echo "control of $body" > control
  got=none
  for n in $(calls verify-blob); do
    [ "$(cat "$CALLS/$n.sha")" != "$(sum control)" ] || got=$n
  done
  ok "apks $f: verify-blob over the control stream, release key and pinned root" \
    bash -c 'grep -q "build/keys/release.rsa.pub$" "$1" && grep -q "rekor-trusted-root.json$" "$1"' _ "$CALLS/$got"
  ok "apks $f: the bundle's signature is attached" test "$(cat "$CALLS/attached-$body" 2> /dev/null)" = \
    "$(jq -r .messageSignature.signature "$s/apks/$f.bundle" | base64 -d | od -An -tx1 | tr -d ' \n')"
  ok "apks $f: the bundle is kept beside the apk" cmp "$s/apks/$f.bundle" "A/$f.bundle"
done; done

exit "$failed"
