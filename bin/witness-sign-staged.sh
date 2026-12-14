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
[ -s "$plan" ] || { echo "witness-sign-staged: the plan is empty" >&2; exit 1; }
umask 077
req_tok=$ACTIONS_ID_TOKEN_REQUEST_TOKEN req_url=$ACTIONS_ID_TOKEN_REQUEST_URL
unset ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL ACTIONS_RUNTIME_TOKEN ACTIONS_RUNTIME_URL
python3 -I -B bin/chain-verify.py policy make --template .github/policy/release-policy.template.json \
  --tag "$RELEASE_TAG" --ref "$RELEASE_REF" --out policy.json
while IFS=$'\t' read -r payload final <&3 || [ -n "$payload" ]; do
  dir=$(dirname "$payload")
  name=$(basename "$dir")
  mkdir -p "$signed/$name"
  for f in "$dir"/*; do case "$f" in *.payload) ;; *) cat "$f" > "$signed/$name/$(basename "$f")" ;; esac; done
  ACTIONS_ID_TOKEN_REQUEST_TOKEN=$req_tok ACTIONS_ID_TOKEN_REQUEST_URL=$req_url \
    bash bin/with-aws-token.sh sign-record --payload "$payload" --out "$final" \
    --template .github/policy/release-policy.template.json
  python3 -I -B bin/chain-verify.py verify --policy policy.json --stage build --record "$final"
done 3< "$plan"
