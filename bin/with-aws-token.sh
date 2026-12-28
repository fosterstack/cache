#!/usr/bin/env bash
# bin/with-aws-token.sh sign-record|sign|sign-blob|attest-blob [ARG...]  --  one signing call with a fresh identity
# token, which reaches curl through a mode 0600 header file, never in a process's arguments.
set -euo pipefail
case "${1:-}" in
  sign-record|sign) signer=(python3 -I -B bin/chain-verify.py) ;;
  sign-blob|attest-blob) signer=(bash bin/cosign-sign.sh) ;;
  *) echo "with-aws-token: the first argument must be sign-record, sign, sign-blob or attest-blob" >&2; exit 2 ;;
esac
: "${AWS_ROLE_ARN:?with-aws-token: AWS_ROLE_ARN is missing}"
: "${AWS_REGION:?with-aws-token: AWS_REGION is missing}"
umask 077
td=$(mktemp -d "${RUNNER_TEMP:?}/witness-aws.XXXXXX")
trap 'rm -rf "$td"' EXIT HUP INT TERM
req_tok=$ACTIONS_ID_TOKEN_REQUEST_TOKEN req_url=$ACTIONS_ID_TOKEN_REQUEST_URL
unset ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL ACTIONS_RUNTIME_TOKEN ACTIONS_RUNTIME_URL
printf 'Authorization: bearer %s\n' "$req_tok" > "$td/req-header"
curl -sSf -H "@$td/req-header" \
  "${req_url}&audience=sts.amazonaws.com" | jq -r .value > "$td/token"
tok=$(cat "$td/token")
[ -n "$tok" ] && [ "$tok" != null ] || { echo "with-aws-token: no identity token" >&2; exit 1; }
echo "::add-mask::$tok"
rc=0
AWS_WEB_IDENTITY_TOKEN_FILE="$td/token" "${signer[@]}" "$@" || rc=$?
exit "$rc"
