#!/usr/bin/env bash
# bin/with-aws-token.sh sign-record|sign|kms-sign [ARG...]  --  run one signing call of bin/chain-verify.py with a fresh
# identity token, for that one call only; for sign-record and sign the wrapper adds the runner's AWS CLI and the release
# public key and refuses a caller that passes either. Sign's one copy of the token fetch.
# The request token reaches the loopback helper through a mode 0600 header file (-H @file), never in a process's
# arguments. The request variables are plain shell variables, never exported, so the call cannot ask for another token.
# The token file's directory is removed when the script ends, whatever the call's result (the trap); its exit status is
# the call's. A job that lacks the role, the region or the key reference, a missing RUNNER_TEMP or a failed, empty or
# null token stops here, before the call runs.
set -euo pipefail
case "${1:-}" in sign-record|sign|kms-sign) ;; *) echo "with-aws-token: the first argument must be sign-record, sign or kms-sign" >&2; exit 2 ;; esac
# KA-2: for sign-record and sign the wrapper alone names the AWS CLI and the public key; a caller that passes either option (also in its = form) is refused here, before any call
case "$1" in sign-record|sign)
  for a in "$@"; do
    case "$a" in --aws|--aws=*|--public-key|--public-key=*) echo "with-aws-token: $1 takes no $a from the caller; the wrapper passes --aws and --public-key itself" >&2; exit 2 ;; esac
  done ;;
esac
: "${AWS_ROLE_ARN:?with-aws-token: AWS_ROLE_ARN is missing}"
: "${AWS_REGION:?with-aws-token: AWS_REGION is missing}"
: "${RELEASE_KMS_KEY_REF:?with-aws-token: RELEASE_KMS_KEY_REF is missing}"
umask 077
td=$(mktemp -d "${RUNNER_TEMP:?}/witness-aws.XXXXXX")
trap 'rm -rf "$td"' EXIT HUP INT TERM
req_tok=$ACTIONS_ID_TOKEN_REQUEST_TOKEN req_url=$ACTIONS_ID_TOKEN_REQUEST_URL
unset ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL ACTIONS_RUNTIME_TOKEN ACTIONS_RUNTIME_URL
printf 'Authorization: bearer %s\n' "$req_tok" > "$td/req-header"
ACTIONS_ID_TOKEN_REQUEST_URL=$req_url sh bin/loopback-get.sh -sSf -H "@$td/req-header" "${req_url}&audience=sts.amazonaws.com" | jq -r .value > "$td/token"
tok=$(cat "$td/token")
[ -n "$tok" ] && [ "$tok" != null ] || { echo "with-aws-token: no identity token" >&2; exit 1; }
echo "::add-mask::$tok"
rc=0
# KA-2: sign-record and sign sign through kms-sign, which runs the runner's own AWS CLI and compares the release public key with the KMS key
extra=()
case "$1" in sign-record|sign) extra=(--aws aws --public-key build/keys/release.rsa.pub) ;; esac
AWS_WEB_IDENTITY_TOKEN_FILE="$td/token" python3 -I -B bin/chain-verify.py "$@" ${extra[@]+"${extra[@]}"} || rc=$?
exit "$rc"
