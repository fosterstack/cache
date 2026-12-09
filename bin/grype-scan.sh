#!/usr/bin/env bash
# The PR gate's Grype verdict for one target: the table to the log, CycloneDX and grype's JSON to files for the verdict.
# Blocks at any severity, UNKNOWN included; the published VEX document is the only exception, enforced three ways:
#   1. grype runs with an EMPTY config file (-c), so no repository, home or XDG config can drop a finding;
#   2. any GRYPE_* variable but GRYPE_DB_CACHE_DIR and GRYPE_DB_AUTO_UPDATE stops the script with exit 2 (names only);
#   3. every `ignoredMatches` entry must come from a VEX rule; any other exits 1 and is named.
# A zero-package inventory is "did not run" (row 53) and fails, never a clean pass.
# Usage: grype-scan.sh <grype-target> <label>   (EXPECT_IMAGE_ID=<config digest>: grype's image ID must equal it)
# Appends "- <label>: N packages, M finding(s)" to $GITHUB_STEP_SUMMARY when set.
# Exit: grype's status; 1 when findings survive the VEX or something other than the VEX hid one; 2 on zero packages,
# a GRYPE_* setting, an image ID that differs, or an output that cannot be read.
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
  -o "cyclonedx-json=${cdx}" -o "json=${js}"; rc=$?
# grype's --vex does not drop an `affected` statement's matches: findings that all have a VEX partner
# (affected while no fix is reported) are clean.
partnered=0
if [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ]; then
  python3 "$here/inspector-gate.py" grype "$label" "$js" "$vex" > /dev/null 2>&1 && { partnered=1; rc=0; }
fi
# EXPECT_IMAGE_ID (optional): the config digest of the image the caller built the scanned tar from
# (bin/layout-archive.sh). A tar's image ID is its config
# digest, so grype's report must name it: the image scanned is then the one we ship, not another tar in its place.
if [ -n "${EXPECT_IMAGE_ID:-}" ] && jq -e . "$js" >/dev/null 2>&1; then
  got=$(jq -r '.source.target.imageID // empty' "$js" 2>/dev/null) || got=""
  if [ "$got" != "$EXPECT_IMAGE_ID" ]; then
    echo "::error::grype ${label}: image ID '${got:-none}', expected '${EXPECT_IMAGE_ID}': not the image we ship" >&2
    exit 2
  fi
fi
# A grype that failed before writing leaves an empty or incomplete JSON file: that is 0 packages here ("did not run").
if jq -e . "$cdx" >/dev/null 2>&1; then
  # packages are the components that carry a package URL (pkg:deb/debian/glibc@2.36); grype also lists every file it
  # catalogued as a component (946 of 965 on a real image), and a file-only inventory is not a scan that ran (row 53)
  is_package='(.purl | type) == "string" and (.purl | startswith("pkg:"))'
  has_name='(.purl[4:] | index("/")) as $i | $i != null and $i > 0 and $i < (.purl | length) - 5'
  n=$(jq -e "[.components[]? | select(($is_package) and ($has_name))] | length" "$cdx" 2>/dev/null) || n=0
  f=$(jq -e 'if .vulnerabilities == null then 0
    elif (.vulnerabilities | type) == "array" then (.vulnerabilities | length)
    else error("vulnerabilities is not a list") end' "$cdx" 2>/dev/null) || f="?"
else
  n=0; f="?"
fi
case $n in ''|*[!0-9]*) n=0 ;; esac
case $f in ''|*[!0-9]*) f="?" ;; esac
echo "grype ${label}: ${n} packages, ${f} finding(s)"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && echo "- ${label}: ${n} packages, ${f} finding(s)" >> "$GITHUB_STEP_SUMMARY"
if [ "${n}" -eq 0 ]; then
  echo "::error::grype inventoried 0 packages in ${label} — did not run (row 53), not a clean pass" >&2
  exit 2
fi
# Grype's own non-zero status already blocks. The judgment below is for a grype that exited 0.
if [ "$rc" -eq 0 ]; then
  # --fail-on negligible does not fire on UNKNOWN severity, so the findings that survived --vex are judged here.
  # Grype leaves VEX-covered findings out of both files, so these counts never hold one. Unreadable findings exit 2.
  if [ "$f" = "?" ]; then
    echo "::error::grype ${label}: the findings in its CycloneDX output cannot be read;" \
      "nothing is judged behind a result that cannot be read" >&2
    exit 2
  fi
  if ! jq -e . "$js" >/dev/null 2>&1; then
    echo "::error::grype ${label}: its JSON output is not one complete JSON document;" \
      "nothing is judged behind a result that cannot be read" >&2
    exit 2
  fi
  m=$(jq -e 'if (.matches | type) == "array" then (.matches | length)
    else error("matches is not a list") end' "$js" 2>/dev/null) || m="?"
  case $m in ''|*[!0-9]*) m="?" ;; esac
  if [ "$m" = "?" ]; then
    echo "::error::grype ${label}: its JSON output has no readable matches list;" \
      "nothing is judged behind a result that cannot be read" >&2
    exit 2
  fi
  if [ "$partnered" -eq 0 ] && { [ "$f" -gt 0 ] || [ "$m" -gt 0 ]; }; then
    echo "::error::grype ${label}: ${f} finding(s) in the CycloneDX output and ${m} in the matches list," \
      "of any severity, UNKNOWN included, that the VEX document does not except" >&2
    exit 1
  fi
  # Everything grype left out must have been left out by the VEX: absent or null is none; otherwise a list whose
  # entries each have a non-empty list of rule objects, every one with namespace "vex" and a vex-status of
  # not_affected or fixed. Known limit, pending the owner's ruling: grype's own distro exclusions (for example of some
  # Debian findings) drop matches before results are built, so they are not in ignoredMatches and cannot be seen here;
  # the images are assembled from Wolfi packages, where this has no known effect.
  nonvex=$(jq -r '
    def no_rules: ((.appliedIgnoreRules | type) != "array") or ((.appliedIgnoreRules | length) == 0);
    def vex_status_ok: .["vex-status"] | IN("not_affected", "fixed");
    def non_vex_rule: (type != "object") or (.namespace != "vex") or (vex_status_ok | not);
    def not_from_vex: (type != "object") or no_rules or (.appliedIgnoreRules | any(non_vex_rule));
    def describe: "\(.vulnerability.id // "?") \(.artifact.name // "?")@\(.artifact.version // "?")";
    if .ignoredMatches == null then empty
    elif (.ignoredMatches | type) == "array" then
      .ignoredMatches[] | select(not_from_vex) | if type == "object" then describe else "a malformed entry" end
    else error("ignoredMatches is not a list") end' "$js" 2>/dev/null); jqrc=$?
  if [ "$jqrc" -ne 0 ]; then
    echo "::error::grype ${label}: its JSON output has no readable ignoredMatches list;" \
      "nothing is judged behind a result that cannot be read" >&2
    exit 2
  fi
  if [ -n "$nonvex" ]; then
    echo "::error::grype ${label}: finding(s) hidden by something other than the published VEX document" \
      "(not a VEX rule): ${nonvex//$'\n'/, }" >&2
    exit 1
  fi
fi
exit "$rc"
