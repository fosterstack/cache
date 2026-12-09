#!/usr/bin/env bash
# bin/witnessed.sh STEP SCRIPT...  --  run one stage script under Witness (REQ-CHAIN-004-AC2); the command is the
# plain `bash SCRIPT`.
# The record is witness-STEP/STEP-collection.local.json. It is made under a throwaway ed25519 key and carries no trust:
# Sign re-signs the checked payload with the release key, and verifiers refuse a record signed only by this key.
# The key sits in a mode 0700 directory under RUNNER_TEMP, is handed to Witness by path only and is removed on exit.
# No attestor github (its record embeds the raw token) and none of slsa (Sign's alone). Witness runs with no identity
# token or AWS name in its environment, and the sensitive-key list keeps every credential name out of the record.
set -euo pipefail
step="$1"
shift
case "$step" in
  apk|build|scanners|release-verify|release-apks|release-publish|release-sign|release-postverify|release-assets) ;;
  *) echo "witnessed: unknown step $step" >&2; exit 2 ;;
esac
mkdir -p "witness-$step"
unset ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL ACTIONS_RUNTIME_TOKEN ACTIONS_RUNTIME_URL \
  AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN
umask 077
kd=$(mktemp -d "${RUNNER_TEMP:?}/witness-key.XXXXXX")
trap 'rm -rf "$kd"' EXIT HUP INT TERM
openssl genpkey -algorithm ed25519 -out "$kd/key.pem"
rc=0
witness run --step "$step" --signer-file-key-path "$kd/key.pem" \
  -a environment,git,material,product \
  --env-filter-sensitive-vars \
  --env-add-sensitive-key 'ACTIONS_ID_TOKEN_REQUEST*' \
  --env-add-sensitive-key ACTIONS_RUNTIME_TOKEN \
  --env-add-sensitive-key GH_TOKEN \
  --env-add-sensitive-key GITHUB_TOKEN \
  --env-add-sensitive-key DOCKERHUB_USERNAME \
  --env-add-sensitive-key DOCKERHUB_TOKEN \
  --env-add-sensitive-key AWS_WEB_IDENTITY_TOKEN_FILE \
  --env-add-sensitive-key AWS_ROLE_ARN \
  -o "witness-$step/$step-collection.local.json" -- bash "$@" || rc=$?
exit "$rc"
