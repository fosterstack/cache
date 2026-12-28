#!/usr/bin/env bash
set -euo pipefail
command=$1
shift
err=$(mktemp)
trap 'rm -f "$err"' EXIT
for wait in 1 2 4 8 16 32 last; do
  rc=0
  cosign "$command" --yes --key awskms:///alias/fosterstack-release-signing \
    --signing-config .github/policy/cosign-signing-config.json \
    --trusted-root .github/policy/rekor-trusted-root.json "$@" 2> "$err" || rc=$?
  cat "$err" >&2
  if [ "$rc" = 0 ] || [ "$wait" = last ] || ! grep -qiF -e rekor -e /api/v1/log/entries "$err"; then exit "$rc"; fi
  sleep "$wait"
done
