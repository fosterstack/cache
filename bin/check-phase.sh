#!/usr/bin/env bash
# bin/check-phase.sh scanners  --  Check's one script, run by the one witnessed step of the Check job of release.yml (REQ-REL-017-AC12, REQ-CHAIN-006-AC1).
# What stays of Check in a release is govulncheck, whose stream the signed dependency evidence holds; it reads the Go code, not the chip, so it runs on the amd64 runner only.
# The scanners, the acceptance suites and the runtime checks ran in CI and Promote on the candidate the release must equal (job compare). Every phase runs only that phase's checks, named by a literal path.
set -euo pipefail
case "$1" in
  scanners)
    python3 -I -B bin/check-govulncheck.py --scanners .github/policy/scanners.json --out check-results
    ;;
  *) echo "unknown phase: $1" >&2; exit 2 ;;
esac
