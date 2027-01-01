#!/usr/bin/env bash
# The PR gate's Grype verdict for one target: the table to the log, the verdict from bin/inspector-gate.py.
# Blocks at any severity, UNKNOWN included; the published VEX document is the only exception, enforced three ways:
#   1. grype runs with an EMPTY config file (-c), so no repository, home or XDG config can drop a finding;
#   2. any GRYPE_* variable but GRYPE_DB_CACHE_DIR and GRYPE_DB_AUTO_UPDATE stops the script with exit 2 (names only);
#   3. every `ignoredMatches` entry must come from a VEX rule.
# Usage: grype-scan.sh <grype-target> <label>   (EXPECT_IMAGE_ID=<config digest>: grype's image ID must equal it)
# Exit: see bin/inspector-gate.py.
set -uo pipefail
target="${1:?usage: grype-scan.sh <target> <label>}"; label="${2:?usage: grype-scan.sh <target> <label>}"
here="$(cd "$(dirname "$0")" && pwd)"
vex="${here}/../.vex/fosterstack-cache.openvex.json"   # the published document only: there is no override

bad_env=""
for v in "${!GRYPE_@}"; do
  case "$v" in GRYPE_DB_CACHE_DIR|GRYPE_DB_AUTO_UPDATE) ;; *) bad_env="${bad_env}${v} " ;; esac
done
if [ -n "$bad_env" ]; then
  echo "::error::grype ${label}: ${bad_env}set in the environment: only the VEX document may hide a finding," \
    "and these settings can; refusing to run (names only, values are never printed)" >&2
  exit 2
fi

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
cdx="$tmp/result.cdx.json"; js="$tmp/result.json"
cfg="$tmp/empty.yaml"; : > "$cfg"   # stays empty: the one config grype reads (grype needs the extension)

grype "$target" -c "$cfg" --fail-on negligible --vex "$vex" -o table \
  -o "cyclonedx-json=${cdx}" -o "json=${js}"
python3 "$here/inspector-gate.py" "$label" "$js" "$cdx" "$vex" "$?"
