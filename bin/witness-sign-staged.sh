#!/usr/bin/env bash
# bin/witness-sign-staged.sh STAGED SIGNED  --  Sign's signing step for the Build jobs' records: signs each staged
# payload that `chain-verify.py sign-records` listed in STAGED/plan.txt (payload path, TAB, signed record path) with the
# release KMS key, one fresh identity token per record (bin/with-aws-token.sh), then checks it with
# `chain-verify.py verify`.
set -euo pipefail
staged="$1"
signed="$2"
plan="$staged/plan.txt"
[ -f "$plan" ] && [ ! -L "$plan" ] || { echo "witness-sign-staged: no plan.txt in $staged" >&2; exit 1; }
mapfile -t plan_lines < "$plan"
[ "${#plan_lines[@]}" -gt 0 ] || { echo "witness-sign-staged: the plan is empty" >&2; exit 1; }
payloads=() finals=()
for line in "${plan_lines[@]}"; do
  payloads+=("$(printf '%s' "$line" | cut -f1)") finals+=("$(printf '%s' "$line" | cut -f2 -s)")
done
# the AWS role, region and key reference come from the job's step environment; a job that lacks one stops here,
# before any token is asked for
: "${AWS_ROLE_ARN:?witness-sign-staged: AWS_ROLE_ARN is missing}"
: "${AWS_REGION:?witness-sign-staged: AWS_REGION is missing}"
: "${RELEASE_KMS_KEY_REF:?witness-sign-staged: RELEASE_KMS_KEY_REF is missing}"
umask 077
req_tok=$ACTIONS_ID_TOKEN_REQUEST_TOKEN req_url=$ACTIONS_ID_TOKEN_REQUEST_URL
unset ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL ACTIONS_RUNTIME_TOKEN ACTIONS_RUNTIME_URL
python3 -I -B bin/chain-verify.py policy make --template .github/policy/release-policy.template.json \
  --tag "$RELEASE_TAG" --ref "$GITHUB_REF" --out policy.json
for i in "${!payloads[@]}"; do
  payload=${payloads[$i]} final=${finals[$i]}
  dir=$(dirname "$payload")
  name=$(basename "$dir")
  mkdir -p "$signed/$name"
  for f in "$dir"/*; do case "$f" in *.payload) ;; *) cat "$f" > "$signed/$name/$(basename "$f")" ;; esac; done
  ACTIONS_ID_TOKEN_REQUEST_TOKEN=$req_tok ACTIONS_ID_TOKEN_REQUEST_URL=$req_url \
    bash bin/with-aws-token.sh sign-record --payload "$payload" --out "$final" \
    --template .github/policy/release-policy.template.json
  python3 -I -B bin/chain-verify.py verify --policy policy.json --stage build --record "$final"
done
