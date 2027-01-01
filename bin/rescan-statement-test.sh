#!/usr/bin/env bash
# proves: REQ-REL-004-AC6, REQ-REL-004-AC7
set -euo pipefail
cd "$(dirname "$0")/.."

SCRIPT=bin/rescan-statement.py
REPO="ghcr.io/fosterstack/cache"
AMD="sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT

pass=0; fail=0
ok()  { pass=$((pass+1)); }
bad() { fail=$((fail+1)); echo "FAIL: $1"; }

VEX0=$D/vex-empty.json
printf '%s' '{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://fosterstack.com/vex/cache/openvex",'\
'"author":"FosterStack LLC","version":1,"statements":[]}' >"$VEX0"
STMT_EXTRA=(--vex "$VEX0")

child() {
  local mf="$1" no="$2" plat="$3" code="$4" body="$5" pk="${6:-5}"
  local rp="$D/report-${no}.json"
  printf '%s' "$body" > "$rp"
  if [ "$pk" = none ]; then
    jq -nc --arg p "$plat" --arg r "$REPO@x" --argjson e "$code" --arg f "$rp" \
      '{platform:$p, ref:$r, exit:$e, report:$f}' >> "$mf"
  else
    jq -nc --arg p "$plat" --arg r "$REPO@x" --argjson e "$code" --arg f "$rp" --argjson k "$pk" \
      '{platform:$p, ref:$r, exit:$e, report:$f, packages:$k}' >> "$mf"
  fi
}
assert_stmt() { # desc scanner manifest want_verdict want_hasfindings want_count
  local desc="$1" scanner="$2" mf="$3" wv="$4" whf="$5" wc="$6" out v hf c
  out=$(python3 "$SCRIPT" statement --scanner "$scanner" --children "$mf" --expect-children "$(grep -c . "$mf")" \
      "${STMT_EXTRA[@]}" \
        --raw-out "$D/raw.json" --out "$D/stmt.json" \
        --release v0.2.0 --variant production --digest "$AMD" \
        --image-ref "$REPO@$AMD" --scanned-at 2026-09-14T00:00:00+00:00) || {
    bad "$desc (script exited nonzero)"; return; }
  v=$(jq -r '.verdict' <<<"$out")
  hf=$(jq -r '.has_findings' <<<"$out")
  c=$(jq -r '.count' <<<"$out")
  if [ "$v" = "$wv" ] && [ "$hf" = "$whf" ] && [ "$c" = "$wc" ]; then
    ok
  else
    bad "$desc (got verdict=$v has_findings=$hf count=$c; want $wv/$whf/$wc)"
  fi
}

GRYPE_CLEAN='{"matches":[],"descriptor":{"name":"grype","version":"0.118.0"}}'
GRYPE_FIND='{"matches":[{"vulnerability":{"id":"CVE-2024-0002","severity":"High","fix":{"versions":["1.2.3"]}},'
GRYPE_FIND+='"artifact":{"name":"libfoo"}}],"descriptor":{"name":"grype"}}'
GRYPE_ERROBJ='{"errors":["db load failed"]}'
OSV_CLEAN='{"results":[]}'
OSV_FIND='{"results":[{"source":{"path":"go.mod","type":"lockfile"},"packages":[{"package":{"name":"golang.org/x/net",'
OSV_FIND+='"version":"0.1.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GO-2024-0001","aliases":["CVE-2024-9999"],'
OSV_FIND+='"database_specific":{"severity":"HIGH"}}]}]}]}'
OSV_ERROBJ='{"error":"could not resolve deps.dev"}'

# grype
mf=$D/m; : >"$mf"
child "$mf" 1 linux/amd64 0 "$GRYPE_CLEAN"
child "$mf" 2 linux/arm64 0 "$GRYPE_CLEAN"
assert_stmt "grype clean" grype "$mf" clean false 0

mf=$D/m; : >"$mf"
child "$mf" 1 linux/amd64 2 "$GRYPE_FIND"
child "$mf" 2 linux/arm64 0 "$GRYPE_CLEAN"
assert_stmt "grype finding (amd64, exit 2)" grype "$mf" findings true 1

mf=$D/m; : >"$mf"
child "$mf" 1 linux/amd64 0 "$GRYPE_CLEAN"
child "$mf" 2 linux/arm64 2 "$GRYPE_FIND"
assert_stmt "grype finding (arm64, exit 2)" grype "$mf" findings true 1

mf=$D/m; : >"$mf"
child "$mf" 1 linux/amd64 1 "$GRYPE_CLEAN"
child "$mf" 2 linux/arm64 0 "$GRYPE_CLEAN"
assert_stmt "grype operational exit 1 (valid JSON)" grype "$mf" error false 0

mf=$D/m; : >"$mf"
child "$mf" 1 linux/amd64 0 "$GRYPE_CLEAN"
child "$mf" 2 linux/arm64 3 "$GRYPE_CLEAN"
assert_stmt "grype operational exit 3 (clean-shaped JSON)" grype "$mf" error false 0

mf=$D/m; : >"$mf"
child "$mf" 1 linux/amd64 3 "$GRYPE_FIND"
child "$mf" 2 linux/arm64 0 "$GRYPE_CLEAN"
assert_stmt "grype operational exit 3 (a report that lists a finding is not read as exit 2)" grype "$mf" error false 0

mf=$D/m; : >"$mf"
child "$mf" 1 linux/amd64 1 "$GRYPE_FIND"
child "$mf" 2 linux/arm64 0 "$GRYPE_CLEAN"
assert_stmt "grype operational exit 1 (a report that lists a finding is not read as exit 2)" grype "$mf" error false 0

mf=$D/m; : >"$mf"
child "$mf" 1 linux/amd64 0 "$GRYPE_CLEAN"
child "$mf" 2 linux/arm64 137 "$GRYPE_CLEAN"
assert_stmt "grype operational exit 137" grype "$mf" error false 0

mf=$D/m; : >"$mf"
child "$mf" 1 linux/amd64 2 "$GRYPE_FIND"
child "$mf" 2 linux/arm64 1 "$GRYPE_CLEAN"
assert_stmt "grype finding/2 + operational/1" grype "$mf" error true 1

mf=$D/m; : >"$mf"
child "$mf" 1 linux/amd64 1 "$GRYPE_ERROBJ"
child "$mf" 2 linux/arm64 0 "$GRYPE_CLEAN"
assert_stmt "grype malformed report (exit 1)" grype "$mf" error false 0

# osv-scanner
mf=$D/m; : >"$mf"
child "$mf" 1 linux/amd64 0 "$OSV_CLEAN"
assert_stmt "osv-scanner clean" osv-scanner "$mf" clean false 0

mf=$D/m; : >"$mf"
child "$mf" 1 linux/amd64 1 "$OSV_FIND"
assert_stmt "osv-scanner finding (exit 1)" osv-scanner "$mf" findings true 1
python3 "$SCRIPT" statement --scanner osv-scanner --children "$mf" --expect-children 1 "${STMT_EXTRA[@]}" \
  --raw-out "$D/raw.json" --out "$D/stmt.json" --digest "$AMD" >/dev/null
if [ "$(jq -r '.findings[0].id' "$D/stmt.json")" = "CVE-2024-9999" ] \
   && [ "$(jq -r '.findings[0].package' "$D/stmt.json")" = "golang.org/x/net" ] \
   && [ "$(jq -r '.findings[0].target' "$D/stmt.json")" = "go.mod" ]; then ok; else
  bad "osv-scanner finding did not retain id/package/target"; fi

mf=$D/m; : >"$mf"
child "$mf" 1 linux/amd64 127 "$OSV_CLEAN"
assert_stmt "osv-scanner operational error (exit 127)" osv-scanner "$mf" error false 0

# VEX filter
vexdoc() { # file statements-json: an OpenVEX document of our author
  jq -nc --argjson s "$2" \
      '{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://fosterstack.com/vex/cache/openvex",'\
'"author":"FosterStack LLC","version":3,"statements":$s}' >"$1"
}
PROD_REPO='{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache"}'
PROD_OTHER='{"@id":"pkg:oci/other?repository_url=ghcr.io/example/other"}'
PROD_LOOKALIKE='{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache-evil"}'
PROD_GO='{"@id":"pkg:golang/github.com/fosterstack/cache"}'
vex_statement() { # vulnerability-name aliases-json status products-json [subcomponents]  -> a statement
  jq -nc --arg n "$1" --argjson al "$2" --arg s "$3" --argjson pr "$4" \
      '{"vulnerability":{"name":$n,"aliases":$al},"status":$s,"justification":"component_not_present","products":$pr}'
}
run_with_vex() { # scanner exit report vexfile [variant] [platform] [image-ref]
  local sc="$1" ex="$2" rep="$3" vf="$4" var="${5:-production}" plat="${6:-linux/amd64}" iref="${7:-$REPO@$AMD}" \
      mfv=$D/mv
  : >"$mfv"; child "$mfv" 9 "$plat" "$ex" "$rep"
  local args=(); [ -n "$vf" ] && args=(--vex "$vf")
  out=$(python3 "$SCRIPT" statement --scanner "$sc" --children "$mfv" --expect-children 1 "${args[@]}" --raw-out \
      "$D/rawv.json" --out "$D/stmtv.json" \
        --release v0.2.0 --variant "$var" --digest "$AMD" --image-ref "$iref" --scanned-at 2026-09-14T00:00:00+00:00 \
        2>"$D/run_with_vex.err") || { V=SCRIPT-FAILED
        HF=; C=; S=; return; }
  V=$(jq -r '.verdict' <<<"$out"); HF=$(jq -r '.has_findings' <<<"$out"); C=$(jq -r '.count' <<<"$out")
  S=$(jq -r '(.vex_suppressed // []) | length' "$D/stmtv.json")
}
expect() { # desc want-verdict want-has want-count want-suppressed
  if [ "$V" = "$2" ] && [ "$HF" = "$3" ] && [ "$C" = "$4" ] && [ "$S" = "$5" ]; then ok
  else bad "$1 (got verdict=$V has_findings=$HF count=$C suppressed=$S; want $2/$3/$4/$5)"; fi
}
mkdir -p "$D/v"
vexdoc "$D/v/by-cve.json" "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$PROD_REPO]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/by-cve.json"
expect "osv: a not_affected statement for the CVE removes the finding (clean, nothing counts, one suppressed)" clean \
    false 0 1
if [ "$(jq -r '.vex_suppressed[0].id' "$D/stmtv.json")" = "CVE-2024-9999" ] && [ \
    "$(jq -r '.vex_suppressed[0].package' "$D/stmtv.json")" = "golang.org/x/net" ] \
   && [ "$(jq -r '.vex_suppressed[0].vex.document' "$D/stmtv.json")" = "https://fosterstack.com/vex/cache/openvex" ] \
   && [ "$(jq -r '.vex_suppressed[0].vex.statement' "$D/stmtv.json")" = "CVE-2024-9999" ] && [ \
   "$(jq -r '.vex_suppressed[0].vex.status' "$D/stmtv.json")" = "not_affected" ] \
   && [ "$(jq -r '.findings | length' "$D/stmtv.json")" = "0" ]; then ok
   else bad "osv: vex_suppressed does not carry the finding and the statement identifier (document, statement, status)"
   fi
vexdoc "$D/v/by-alias.json" "[$(vex_statement CVE-2024-0000 '["GO-2024-0001"]' not_affected "[$PROD_REPO]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/by-alias.json"
expect "osv: a statement that lists the OSV id as an alias matches" clean false 0 1
OSV_GHSA='{"results":[{"source":{"path":"go.mod","type":"lockfile"},"packages":[{"package":{"name":"golang.org/x/net",'
OSV_GHSA+='"version":"0.1.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GHSA-aaaa-bbbb-cccc",'
OSV_GHSA+='"aliases":["GO-2024-0001"],"database_specific":{"severity":"HIGH"}}]}]}]}'
vexdoc "$D/v/by-ghsa.json" "[$(vex_statement GO-2024-0001 '[]' not_affected "[$PROD_GO]")]"
run_with_vex osv-scanner 1 "$OSV_GHSA" "$D/v/by-ghsa.json"
expect "osv: the report's alias (GO-2024-0001) matches the statement's name through the Go module product" clean false \
    0 1
vexdoc "$D/v/fixed.json" "[$(vex_statement CVE-2024-9999 '[]' fixed "[$PROD_REPO]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/fixed.json"
expect "osv: status fixed suppresses" clean false 0 1
vexdoc "$D/v/affected.json" "[$(vex_statement CVE-2024-9999 '[]' affected "[$PROD_REPO]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/affected.json"
expect "osv: status affected suppresses a finding with no fix (the partner of a CVE with no fix)" clean false 0 1
[ "$(jq -r '.vex_suppressed[0].vex.status' "$D/stmtv.json")" = affected ] && ok || bad \
    "osv: the suppressed finding carries the affected statement's status"
vexdoc "$D/v/under_investigation.json" "[$(vex_statement CVE-2024-9999 '[]' under_investigation "[$PROD_REPO]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/under_investigation.json"
expect "osv: status under_investigation does NOT suppress" findings true 1 0
vexdoc "$D/v/other-product.json" \
    "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$PROD_OTHER]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/other-product.json"
expect "osv: a statement for ANOTHER product does not suppress" findings true 1 0
vexdoc "$D/v/other-cve.json" "[$(vex_statement CVE-2024-1111 '[]' not_affected "[$PROD_REPO]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/other-cve.json"
expect "osv: a statement for ANOTHER vulnerability does not suppress" findings true 1 0
vexdoc "$D/v/lookalike.json" \
    "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$PROD_LOOKALIKE]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/lookalike.json"
expect "osv: a look-alike product (cache-evil) does not suppress" findings true 1 0
SC_PROD_AMD='{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache&variant=production&arch=amd64"}'
SC_FIPS_AMD='{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache&variant=fips&arch=amd64"}'
vexdoc "$D/v/sc-prod.json" "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$SC_PROD_AMD]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/sc-prod.json" production linux/amd64
expect "osv: a production/amd64-scoped statement suppresses the production amd64 finding" clean false 0 1
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/sc-prod.json" production linux/arm64
expect "osv: ...but not the same finding on arm64" findings true 1 0
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/sc-prod.json" fips linux/amd64
expect "osv: ...nor on the fips variant" findings true 1 0
vexdoc "$D/v/sc-fips.json" "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$SC_FIPS_AMD]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/sc-fips.json" production linux/amd64
expect "osv: a fips-scoped statement does not suppress a production finding" findings true 1 0
SUBP='{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache",'
SUBP+='"subcomponents":[{"@id":"pkg:golang/golang.org/x/net@0.1.0"}]}'
SUBP2='{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache",'
SUBP2+='"subcomponents":[{"@id":"pkg:golang/golang.org/x/net@9.9.9"}]}'
SUBP3='{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache",'
SUBP3+='"subcomponents":[{"@id":"pkg:golang/golang.org/x/text@0.1.0"}]}'
vexdoc "$D/v/sub-ok.json" "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$SUBP]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/sub-ok.json"
expect "osv: a subcomponent statement for this package and version suppresses" clean false 0 1
vexdoc "$D/v/sub-ver.json" "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$SUBP2]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/sub-ver.json"
expect "osv: a subcomponent statement for ANOTHER version does not suppress" findings true 1 0
vexdoc "$D/v/sub-pkg.json" "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$SUBP3]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/sub-pkg.json"
expect "osv: a subcomponent statement for ANOTHER package does not suppress" findings true 1 0
osv_std() { printf \
    '{"results":[{"source":{"path":"go.mod","type":"lockfile"},"packages":[{"package":{"name":"stdlib","version":"%s",'\
'"ecosystem":"Go"},"vulnerabilities":[{"id":"GO-2024-0001","aliases":["CVE-2024-9999"]}]}]}]}' "$1"
}
SUBSTD='{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache",'
SUBSTD+='"subcomponents":[{"@id":"pkg:golang/stdlib@1.27.2"}]}'
vexdoc "$D/v/sub-std.json" "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$SUBSTD]")]"
run_with_vex osv-scanner 1 "$(osv_std go1.27.2)" "$D/v/sub-std.json"
expect "R1 osv: a stdlib finding at go1.27.2 is covered by the pkg:golang/stdlib@1.27.2 statement" clean false 0 1
run_with_vex osv-scanner 1 "$(osv_std go1.27.3)" "$D/v/sub-std.json"
expect "R1 osv: a stdlib finding at go1.27.3 is not covered by the stdlib@1.27.2 statement" findings true 1 0
run_with_vex osv-scanner 1 "$(osv_std 1.27.2)" "$D/v/sub-std.json"
expect "R1 osv: a stdlib finding at 1.27.2 (no go prefix) is covered by the stdlib@1.27.2 statement" clean false 0 1
osv_eco() {
  local j='{"results":[{"source":{"path":"go.mod","type":"lockfile"},"packages":[{"package":'
  j+='{"name":"stdlib","version":"1.27.2","ecosystem":"%s"},"vulnerabilities":'
  j+='[{"id":"GO-2024-0001","aliases":["CVE-2024-9999"]}]}]}]}'
  printf -- "$j" "$1"
}
SUBGEN='{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache",'
SUBGEN+='"subcomponents":[{"@id":"pkg:generic/stdlib@go1.27.2"}]}'
vexdoc "$D/v/sub-gen.json" "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$SUBGEN]")]"
run_with_vex osv-scanner 1 "$(osv_eco PyPI)" "$D/v/sub-std.json"
expect "R6 osv: a stdlib finding of ecosystem PyPI is not covered by the golang statement" findings true 1 0
run_with_vex osv-scanner 1 "$(osv_std go1.27.2)" "$D/v/sub-gen.json"
expect "R6 osv: a stdlib finding of ecosystem Go is not covered by the generic statement" findings true 1 0
osv_noeco() { printf \
    '{"results":[{"source":{"path":"go.mod","type":"lockfile"},"packages":[{"package":{"name":"stdlib","version":"%s"}'\
',"vulnerabilities":[{"id":"GO-2024-0001","aliases":["CVE-2024-9999"]}]}]}]}' "$1"
}
run_with_vex osv-scanner 1 "$(osv_noeco go1.27.2)" "$D/v/sub-gen.json"
expect "R2 osv: a stdlib finding with no ecosystem is not covered by the generic statement" findings true 1 0
run_with_vex osv-scanner 1 "$(osv_noeco go1.27.2)" "$D/v/sub-std.json"
expect "R2 osv: a stdlib finding with no ecosystem is covered by the golang stdlib@1.27.2 statement" clean false 0 1
OSV_TWO='{"results":[{"source":{"path":"go.mod","type":"lockfile"},"packages":[{"package":{"name":"golang.org/x/net",'
OSV_TWO+='"version":"0.1.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GO-2024-0001","aliases":["CVE-2024-9999"]},'
OSV_TWO+='{"id":"GO-2024-0002","aliases":["CVE-2024-8888"]}]}]}]}'
run_with_vex osv-scanner 1 "$OSV_TWO" "$D/v/by-cve.json"
expect "osv: with two findings only the covered one is removed (verdict findings, one counts, one suppressed)" \
    findings true 1 1
if [ "$(jq -r '.findings[0].id' "$D/stmtv.json")" = "CVE-2024-8888" ]; then ok
else bad "osv: the remaining finding is not the uncovered one"; fi
vexdoc "$D/v/grype.json" "[$(vex_statement CVE-2024-0002 '[]' not_affected "[$PROD_REPO]")]"
run_with_vex grype 2 "$GRYPE_FIND" "$D/v/grype.json"
expect "grype: its own VEX handling stands; the pipeline filter does not apply (a finding it still reports counts)" \
    findings true 1 0
run_with_vex grype 2 "$GRYPE_FIND" ""; expect "grype: no --vex is fine (it reads the VEX itself)" findings true 1 0
printf 'not json' >"$D/v/garbage.json"; printf '[]' >"$D/v/array.json"
printf '{"statements":"x"}' >"$D/v/badstmts.json"; printf '{"statements":[5]}' >"$D/v/badstmt.json"
: >"$D/v/empty.json"
for f in garbage array badstmts badstmt empty; do
  run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/$f.json"
  expect "osv: an unreadable VEX ($f) is an operational error (verdict error); the finding is still counted, never \
silently dropped" error true 1 0
done
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/does-not-exist.json"
expect "osv: a VEX file that does not exist is an operational error" error true 1 0
run_with_vex osv-scanner 1 "$OSV_FIND" ""
expect "osv: no --vex at all is an operational error (the filter needs the document)" error true 1 0
run_with_vex osv-scanner 0 "$OSV_CLEAN" "$D/v/garbage.json"
expect "osv: a clean scan with an unreadable VEX is STILL an error (the document is part of the contract)" error false \
    0 0
run_with_vex osv-scanner 1 "$OSV_CLEAN" "$D/v/by-cve.json"
expect "osv: exit 1 but no finding in the report is still an error (nothing was suppressed)" error false 0 0
mfx=$D/mx; : >"$mfx"; child "$mfx" 7 linux/amd64 1 "$OSV_FIND"; child "$mfx" 8 linux/arm64 1 "$OSV_CLEAN"
out=$(python3 "$SCRIPT" statement --scanner osv-scanner --children "$mfx" --expect-children 2 --vex "$D/v/by-cve.json" \
    --raw-out "$D/rawx.json" --out "$D/stmtx.json" --variant production --digest "$AMD" --release v0.2.0 --image-ref \
    "$REPO@$AMD" --scanned-at 2026-09-14T00:00:00+00:00)
if [ "$(jq -r .verdict <<<"$out")" = error ]; then ok
else bad "osv: a child that exits 1 with no readable finding must keep the run an error even when another child's \
findings are all covered (got $(jq -r .verdict <<<"$out"))"
fi
if [ "$(jq -r '.vex.filtered_by_pipeline' "$D/stmtv.json")" != "null" ]; then ok
else bad "the statement does not record whether the pipeline filtered"; fi
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/by-cve.json"
if [ "$(jq -r '.vex.filtered_by_pipeline' "$D/stmtv.json")" = "true" ] && [ \
    "$(jq -r '.vex.sha256 | length' "$D/stmtv.json")" = "64" ]; then ok
else bad "osv statement: vex.filtered_by_pipeline must be true and the VEX sha256 recorded"; fi
run_with_vex grype 2 "$GRYPE_FIND" "$D/v/grype.json"
if [ "$(jq -r '.vex.filtered_by_pipeline' "$D/stmtv.json")" = "false" ]; then ok
else bad "grype statement: vex.filtered_by_pipeline must be false (it reads the VEX itself)"; fi
for s in $(jq -r '.scanners[]' .github/policy/scanners.json); do
  if python3 "$SCRIPT" classify --scanner "$s" >"$D/cls.out" 2>&1; then ok
  else bad "scanner $s of .github/policy/scanners.json is neither marked as reading the VEX natively nor covered by \
the pipeline filter ($(cat "$D/cls.out"))"
  fi
done
[ "$(python3 "$SCRIPT" classify --scanner grype)" = native ] && ok || bad "grype should classify as native"
[ "$(python3 "$SCRIPT" classify --scanner osv-scanner)" = filtered ] \
  && ok || bad "osv-scanner should classify as filtered"
for s in trivy snyk; do
  python3 "$SCRIPT" classify --scanner $s >/dev/null 2>&1 && bad "$s must not classify (retired from the panel)" || ok
done
for s in trivy snyk; do
  mf=$D/m; : >"$mf"; child "$mf" 1 linux/amd64 0 "{}"
  rc=0
  python3 "$SCRIPT" statement --scanner $s --children "$mf" --expect-children 1 "${STMT_EXTRA[@]}" \
    --raw-out "$D/raw.json" --out "$D/stmt.json" >"$D/refuse.out" 2>"$D/refuse.err" || rc=$?
  if [ "$rc" = 2 ] && grep -q "unknown scanner '$s'" "$D/refuse.err"; then ok
  else bad "$s statement must be refused as an unknown scanner (exit $rc: $(head -c 200 "$D/refuse.err"))"; fi
done
run_with_vex osv-scanner 1 "$OSV_FIND" ".vex/fosterstack-cache.openvex.json"
if [ "$V" != SCRIPT-FAILED ] && [ "$V" != error ]; then ok
else bad "the published VEX document was rejected by the filter ($V; $(cat "$D/run_with_vex.err"))"; fi

# find-issue
mkdir -p "$D/bin"
cat >"$D/bin/gh" <<'GH'
#!/bin/bash
echo "gh $*" >>"$GH_CALLS"
[ -z "${GH_FAIL:-}" ] || { echo "gh: HTTP 502" >&2; exit 1; }
[ "$1" = api ] || exit 0
shift; pag=0; url=
slurp=0
for a in "$@"; do case $a in --paginate) pag=1;; --slurp) slurp=1;; -*) ;; *) url=$a;; esac; done
[ $slurp = 0 ] || [ $pag = 1 ] || { echo '`--slurp` requires `--paginate`' >&2; exit 1; }
jq length "$GH_ISSUES" >/dev/null 2>&1 || { cat "$GH_ISSUES"; exit 0; }
per=30; case $url in *per_page=100*) per=100;; esac
total=$(jq length "$GH_ISSUES"); page=0
pages() { while :; do
  jq -c --argjson s $((page*per)) --argjson n "$per" '.[$s:$s+$n]' "$GH_ISSUES"
  page=$((page+1)); [ $pag = 1 ] || break; [ $((page*per)) -lt "$total" ] || break
done; }
if [ $slurp = 1 ]; then pages | jq -cs .; else pages; fi
GH
chmod +x "$D/bin/gh"
GH_CALLS=$D/gh.calls; export GH_CALLS
PLAIN="Daily scanner panel: findings on main"; PREF="auditor: $PLAIN"
fi_run() { # issues-file title : run find-issue with this one --title; leaves rc and the output in $rc and $D/found.out
  GH_ISSUES=$1 PATH="$D/bin:$PATH" GITHUB_REPOSITORY=fosterstack/cache python3 "$SCRIPT" find-issue --title "$2" \
      >"$D/found.out" 2>"$D/found.err" && rc=0 || rc=$?
}
fi_expect() { # message expected-output (empty for nothing): the last fi_run must exit 0 and print exactly this
  if [ $rc = 0 ] && [ "$(cat "$D/found.out")" = "$2" ]; then ok
  else bad "find-issue: $1 (rc=$rc, out='$(cat "$D/found.out")')"; fi
}
fi_err() { # message : the last fi_run must exit non-zero and print nothing
  if [ $rc != 0 ] && [ ! -s "$D/found.out" ]; then ok; else bad "find-issue: $1 (rc=$rc, out='$(cat "$D/found.out")')"
  fi
}
fi_issues() {
  python3 - "$@" <<'P'
import json, sys
out = sys.argv[1]
items = [{"number": 1000 - i, "title": "Daily rescan: findings in other %d" % i, "labels": [{"name": "daily-rescan"}]}
         for i in range(250)]
for spec in sys.argv[2:]:
    idx, _, title = spec.partition("=")
    items[int(idx)]["title"] = title
    if title.endswith("|pr"):
        items[int(idx)]["title"], items[int(idx)]["pull_request"] = title[:-3], {"url": "x"}
json.dump(items, open(out, "w"))
P
}
fi_issues "$D/fi-plain.json" "230=$PLAIN"
fi_issues "$D/fi-pref.json" "230=$PREF"
fi_run "$D/fi-plain.json" "$PLAIN"; fi_expect "the issue under the given title is found on a late page" "$((1000-230))"
if grep -q -- '--paginate' "$D/gh.calls" && grep -q 'per_page=100' "$D/gh.calls" && grep -q 'labels=daily-rescan' \
    "$D/gh.calls" && grep -q 'state=open' "$D/gh.calls"; then ok
else bad "find-issue must ask gh api --paginate for open issues with the label at 100 per page ($(cat "$D/gh.calls"))"
fi
if grep -q -- '--slurp' "$D/gh.calls"; then ok
else bad "find-issue must ask gh api --paginate --slurp ($(cat "$D/gh.calls"))"; fi
fi_run "$D/fi-pref.json" "$PLAIN"
fi_expect "the issue under the given title with the family prefix in front is found on a late page" "$((1000-230))"
for near in "$PLAIN and more" "$(printf '%s' "$PLAIN" | tr 'A-Z' 'a-z')" "$(printf '%s' "$PREF" | tr 'A-Z' 'a-z')" \
    "$PLAIN " "$PREF " " $PREF" \
  "auditor:$PLAIN" "auditor: Daily rescan: findings in other 1" "auditor: $PREF" "x$PREF" "$PREF and more"; do
  fi_issues "$D/fi-near.json" "10=$near"
  fi_run "$D/fi-near.json" "$PLAIN"; fi_expect "the title '$near' was taken for the tracking issue" ""
done
fi_issues "$D/fi-pr.json" "5=$PREF|pr" "6=$PLAIN|pr" "230=$PREF"
fi_run "$D/fi-pr.json" "$PLAIN"
fi_expect "a pull request carrying either form was taken for the tracking issue" "$((1000-230))"
fi_issues "$D/fi-two-a.json" "10=$PREF" "40=$PLAIN"
fi_run "$D/fi-two-a.json" "$PLAIN"
fi_expect "two tracking issues: the first in the list (prefixed form) must win" "$((1000-10))"
fi_issues "$D/fi-two-pages.json" "10=$PREF" "230=$PLAIN"
fi_run "$D/fi-two-pages.json" "$PLAIN"
fi_expect "two tracking issues on two pages: the first in the list must win" "$((1000-10))"
fi_issues "$D/fi-two-b.json" "10=$PLAIN" "40=$PREF"
fi_run "$D/fi-two-b.json" "$PLAIN"
fi_expect "two tracking issues: the first in the list (plain form) must win" "$((1000-10))"
fi_issues "$D/fi-none.json" "10=$PLAIN (old)"
fi_run "$D/fi-none.json" "$PLAIN";  fi_expect "no issue under either form prints nothing" ""
GH_FAIL=1 fi_run "$D/fi-pref.json" "$PLAIN"; fi_err "a gh failure must be an error for the prefixed form too"
printf 'not json at all' >"$D/garbage-issues.json"
fi_run "$D/garbage-issues.json" "$PLAIN";    fi_err "an unreadable reply must be an error for the prefixed form too"
mkdir -p "$D/bin-empty"; printf '#!/bin/bash\nexit 0\n' >"$D/bin-empty/gh"; chmod +x "$D/bin-empty/gh"
GH_ISSUES=$D/fi-pref.json PATH="$D/bin-empty:$PATH" GITHUB_REPOSITORY=fosterstack/cache python3 "$SCRIPT" find-issue \
    --title "$PLAIN" >"$D/found.out" 2>/dev/null && rc=0 || rc=$?
fi_err "an empty reply must be an error"

CAND_REPO="ghcr.io/fosterstack/cache-candidates"
P_CAND='{"@id":"pkg:oci/cache-candidates?repository_url=ghcr.io/fosterstack/cache-candidates&variant=production&'\
'arch=amd64"}'
P_CACHE='{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache&variant=production&arch=amd64"}'
vexdoc "$D/v/cand-only.json" "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$P_CAND]")]"
vexdoc "$D/v/cache-only.json" "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$P_CACHE]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/cand-only.json"
expect "osv: a cache-candidates-only statement does NOT suppress a finding in the published cache image" findings true \
    1 0
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/cache-only.json" production linux/amd64 "$CAND_REPO@$AMD"
expect "osv: a cache-only statement does NOT suppress a finding in the cache-candidates image" findings true 1 0
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/cand-only.json" production linux/amd64 "$CAND_REPO@$AMD"
expect "osv: a cache-candidates statement suppresses a finding in the cache-candidates image (exact product)" clean \
    false 0 1
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/cache-only.json"
expect "osv: a cache statement suppresses a finding in the cache image (exact product)" clean false 0 1
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/by-cve.json" production linux/amd64 "not-an-image-reference"
expect "osv: when the scanned image identity cannot be read, no OCI statement applies (only the repository-wide Go \
product could)" findings true 1 0
vexdoc "$D/v/go-only.json" "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$PROD_GO]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/go-only.json" production linux/amd64 "$CAND_REPO@$AMD"
expect "osv: the explicitly allowed repository-wide Go product covers every image" clean false 0 1
vexdoc "$D/v/go-versioned.json" \
    "[$(vex_statement CVE-2024-9999 '[]' not_affected '[{"@id":"pkg:golang/github.com/fosterstack/cache@v0.0.1"}]')]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/go-versioned.json"
expect "osv: a version-pinned golang product does not suppress (cannot be tied to this release)" findings true 1 0
badvex() { # name statement-json
  printf '{"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","version":1,"statements":[%s]}' "$2" >"$D/v/bad-$1.json"
  run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/bad-$1.json"
  expect "osv: a malformed VEX statement ($1) makes the VEX unreadable: operational error, finding still counted" \
      error true 1 0
}
PR='"products":[{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache","subcomponents":%s}]'
for sub in '"bad"' '[null]' '["pkg:golang/golang.org/x/net@0.1.0"]' '5' '{"a":1}' '[{"@id":5}]' '[{}]'; do
  badvex "subcomponents-$(printf '%s' "$sub" | tr -c 'A-Za-z0-9' '_')" \
      "{\"vulnerability\":{\"name\":\"CVE-2024-9999\"},\"status\":\"not_affected\",$(printf "$PR" "$sub")}"
done
badvex status-list \
    '{"vulnerability":{"name":"CVE-2024-9999"},"status":["not_affected"],"products":[{"@id":"pkg:oci/'\
'cache?repository_url=ghcr.io/fosterstack/cache"}]}'
badvex name-list \
    '{"vulnerability":{"name":["CVE-2024-9999"]},"status":"not_affected","products":[{"@id":"pkg:oci/'\
'cache?repository_url=ghcr.io/fosterstack/cache"}]}'
badvex aliases-int \
    '{"vulnerability":{"name":"CVE-2024-9999","aliases":5},"status":"not_affected","products":[{"@id":"pkg:oci/'\
'cache?repository_url=ghcr.io/fosterstack/cache"}]}'
badvex aliases-nonstr \
    '{"vulnerability":{"name":"CVE-2024-9999","aliases":[5]},"status":"not_affected","products":[{"@id":"pkg:oci/'\
'cache?repository_url=ghcr.io/fosterstack/cache"}]}'
badvex vulnerability-str \
    '{"vulnerability":"CVE-2024-9999","status":"not_affected","products":[{"@id":"pkg:oci/'\
'cache?repository_url=ghcr.io/fosterstack/cache"}]}'
badvex products-dict \
    '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":{"@id":"pkg:oci/'\
'cache?repository_url=ghcr.io/fosterstack/cache"}}'
badvex products-int '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":5}'
badvex products-str '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":"pkg:oci/cache"}'
badvex product-str '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":["pkg:oci/cache"]}'
badvex product-id-int '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":[{"@id":5}]}'
badvex identifiers-list \
    '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":[{"identifiers":["x"]}]}'
badvex vulnerability-missing \
    '{"status":"not_affected","products":[{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache"}]}'
badvex affected-malformed '{"vulnerability":{"name":"CVE-2024-1"},"status":"affected","products":5}'
for form in "variant=&arch=amd64" "Variant=debug" "variant=debug&variant=production" \
    "repository_url=ghcr.io/fosterstack/cache&repository_url=ghcr.io/evil/x" \
    "repository_url=ghcr.io/fosterstack/cache@sha256:00" "tag=latest" "arch=" "VARIANT=production"; do
  id="pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache&$form"
  case $form in repository_url=*) id="pkg:oci/cache?$form";; esac
  badvex "qualifier-$(printf '%s' "$form" | tr -c 'A-Za-z0-9' '_')" \
      "{\"vulnerability\":{\"name\":\"CVE-2024-9999\"},\"status\":\"not_affected\",\"products\":[{\"@id\":\"$id\"}]}"
done
printf '{"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","version":1,"statements":[%s]}' \
    '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":[{"@id":"pkg:oci/'\
'cache@sha256:00?repository_url=ghcr.io/fosterstack/cache"}]}' >"$D/v/ign-oci-version.json"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/ign-oci-version.json"
expect "osv: a product that only resembles ours (oci-version) is not ours: ignored, it suppresses nothing" findings \
    true 1 0
printf '{"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","version":1,"statements":[%s]}' \
    '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":[{"@id":"pkg:oci/'\
'cache?repository_url=ghcr.io/evil/cache"}]}' >"$D/v/ign-repo-evil.json"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/ign-repo-evil.json"
expect "osv: a product that only resembles ours (repo-evil) is not ours: ignored, it suppresses nothing" findings true \
    1 0
badvex variant-unknown \
    '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":[{"@id":"pkg:oci/'\
'cache?repository_url=ghcr.io/fosterstack/cache&variant=nope"}]}'
badvex variant-debug \
    '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":[{"@id":"pkg:oci/'\
'cache?repository_url=ghcr.io/fosterstack/cache&variant=debug"}]}'
vexdoc "$D/v/foreign.json" "[$(vex_statement CVE-2024-9999 '[]' not_affected '[{"@id":"pkg:npm/left-pad@1.0.0"}]')]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/foreign.json"
expect "osv: a statement for a product that is not ours is ignored (finding kept, no error)" findings true 1 0
mkdir -p "$D/bin2"
cat >"$D/bin2/gh" <<'GH'
#!/bin/bash
open= close=
case " $* " in *" --slurp "*) open='[' close=']';; esac
case "${GH_MODE}" in
  page-garbage) echo "$open"'[{"number":1,"title":"x"}]'; echo 'not json';;
  object) echo "$open"'{"message":"Not Found"}'"$close";;
  nonum) printf '%s[{"title":"%s"}]%s\n' "$open" "$GH_TITLE" "$close";;
  strnum) printf '%s[{"number":"5","title":"%s"}]%s\n' "$open" "$GH_TITLE" "$close";;
  nopage) echo '[]';;
esac
GH
chmod +x "$D/bin2/gh"
for mode in page-garbage object nonum strnum nopage; do
  GH_TITLE="$PLAIN" GH_MODE=$mode PATH="$D/bin2:$PATH" GITHUB_REPOSITORY=fosterstack/cache python3 "$SCRIPT" \
      find-issue --title "$PLAIN" >"$D/found.out" 2>"$D/found.err" && rc=0 || rc=$?
  if [ $rc = 1 ] && [ ! -s "$D/found.out" ]; then ok
  else bad "find-issue ($mode): must be an error (exit 1) with no output (rc=$rc)"; fi
done

for sub in '[{"@id":""}]' '[{"@id":"pkg:generic/@1.0"}]' '[{"@id":"   "}]'; do
  badvex "subcomponent-noname-$(printf '%s' "$sub" | tr -c 'A-Za-z0-9' '_')" \
      "{\"vulnerability\":{\"name\":\"CVE-2024-9999\"},\"status\":\"not_affected\",$(printf "$PR" "$sub")}"
done
OSV_NOPKG='{"results":[{"source":{"path":"go.mod","type":"lockfile"},"packages":[{"package":{},'
OSV_NOPKG+='"vulnerabilities":[{"id":"GO-2024-0001","aliases":["CVE-2024-9999"]}]}]}]}'
vexdoc "$D/v/sub-busybox.json" \
    "[$(vex_statement CVE-2024-9999 '[]' not_affected \
    '[{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache","subcomponents":[{"@id":"pkg:generic/'\
'busybox@1.37.0"}]}]')]"
run_with_vex osv-scanner 1 "$OSV_NOPKG" "$D/v/sub-busybox.json"
expect "osv: a finding with no package name or version is NOT removed by a statement that names packages" findings \
    true 1 0
run_with_vex osv-scanner 1 "$OSV_NOPKG" "$D/v/by-cve.json"
expect "osv: ...but a product-wide statement still covers it" clean false 0 1
badvex id-purl-conflict \
    '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":[{"@id":"pkg:oci/'\
'cache?repository_url=ghcr.io/fosterstack/cache","identifiers":{"purl":"pkg:oci/'\
'cache-candidates?repository_url=ghcr.io/fosterstack/cache-candidates"}}]}'
for suf in '/extra' '#sub' '&arch=arm64' '&x'; do
  badvex "go-suffix-$(printf '%s' "$suf" | tr -c 'A-Za-z0-9' _)" \
      "{\"vulnerability\":{\"name\":\"CVE-2024-9999\"},\"status\":\"not_affected\",\"products\":[{\"@id\":\"pkg:golang/\
github.com/fosterstack/cache$suf\"}]}"
done
badvex go-suffix-newline \
    '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":[{"@id":"pkg:golang/github.com/'\
'fosterstack/cache\n"}]}'
vexdoc "$D/v/nullid.json" \
    "[$(vex_statement CVE-2024-9999 '[]' not_affected \
    '[{"@id":null,"identifiers":{"purl":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache"}}]')]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/nullid.json"
expect "a null @id beside an identifiers.purl is that purl (suppressed)" clean false 0 1
badvex emptyid-purl \
    '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":[{"@id":"",'\
'"identifiers":{"purl":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache"}}]}'
badvex go-qualifier \
    '{"vulnerability":{"name":"CVE-2024-9999"},"status":"not_affected","products":[{"@id":"pkg:golang/github.com/'\
'fosterstack/cache?x=y"}]}'
OSV_BADID='{"results":[{"source":{"path":"go.mod","type":"lockfile"},'
OSV_BADID+='"packages":[{"package":{"name":"golang.org/x/net","version":"0.1.0"},"vulnerabilities":[{"id":["GO-1"],'
OSV_BADID+='"aliases":[]},{"id":"GO-2024-0002","aliases":["CVE-2024-8888"]}]}]}]}'
run_with_vex osv-scanner 1 "$OSV_BADID" "$D/v/by-cve.json"
expect "osv: a list-valued id is a malformed entry: verdict error, the valid finding still counted, has_findings \
written" error true 1 0
if [ -s "$D/stmtv.json" ]; then ok; else bad "osv: no statement was written for a report with a malformed entry"; fi
OSV_BADNAME='{"results":[{"source":{"path":"go.mod","type":"lockfile"},"packages":[{"package":{"name":5,'
OSV_BADNAME+='"version":"0.1.0"},"vulnerabilities":[{"id":"GO-2024-0001","aliases":["CVE-2024-9999"]}]},'
OSV_BADNAME+='{"package":{"name":"golang.org/x/text","version":"0.1.0"},"vulnerabilities":[{"id":"GO-2024-0003",'
OSV_BADNAME+='"aliases":["CVE-2024-7777"]}]}]}]}'
run_with_vex osv-scanner 1 "$OSV_BADNAME" "$D/v/by-cve.json"
expect "osv: a package name that is not a string is a malformed entry (error), the valid package's finding still \
counted" error true 1 0
python3 -c "import sys; sys.stdout.write('{\"statements\":' + '['*200000 + ']'*200000 + '}')" >"$D/v/deep.json"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/deep.json"
expect "osv: a 200000-deep VEX is an operational error, not a crash" error true 1 0
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/by-cve.json" production linux/amd64 "ghcr.io/fosterstack/cache@garbage"
expect "osv: an image reference with a digest that is not sha256:<64 hex> identifies no image (the OCI statement does \
not apply)" findings true 1 0
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/by-cve.json" production linux/amd64 "ghcr.io/fosterstack/cache/@$AMD"
expect "osv: ...a trailing slash in the repository identifies no image either" findings true 1 0
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/by-cve.json" production linux/amd64 "ghcr.io/fosterstack/cache:v0.3.0@$AMD"
expect "osv: a tag AND a valid digest is the cache image (suppressed)" clean false 0 1
osvrep() { jq -nc --arg n "$1" --arg p "$2" --arg v "$3" \
    '{"results":[{"source":{"path":"x","type":"lockfile"},"packages":[{"package":{"name":$p,"version":$v},'\
'"vulnerabilities":[{"id":$n,"aliases":[]}]}]}]}'
}
JWT_SUB='"subcomponents":[{"@id":"pkg:golang/github.com/golang-jwt/jwt/v4"}]'
JWT_PRODUCTS="[{\"@id\":\"pkg:golang/github.com/fosterstack/cache\",$JWT_SUB},"
JWT_PRODUCTS+="{\"@id\":\"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache\",$JWT_SUB}]"
JWT_VEX=$D/v/one-go-module.json
vexdoc "$JWT_VEX" "[$(vex_statement CVE-2024-51744 '[]' not_affected "$JWT_PRODUCTS")]"
run_with_vex osv-scanner 1 "$(osvrep CVE-2024-51744 github.com/golang-jwt/jwt/v4 v4.0.0)" "$JWT_VEX"
expect "a Go-module-scoped VEX: jwt/v4 at any version is suppressed" clean false 0 1
run_with_vex osv-scanner 1 "$(osvrep CVE-2024-51744 github.com/golang-jwt/jwt/v5 v5.2.1)" "$JWT_VEX"
expect "a Go-module-scoped VEX: jwt/v5 is another module, its finding counts" findings true 1 0
run_with_vex osv-scanner 1 "$(osvrep CVE-2024-51744 v4 v4.5.0)" "$JWT_VEX"
expect "a Go-module-scoped VEX: a bare package named v4 is not the jwt/v4 module, its finding counts" findings true 1 0
run_with_vex osv-scanner 1 "$(osvrep CVE-2024-51744 busybox 1.37.0)" "$JWT_VEX"
expect "a Go-module-scoped VEX: busybox is not the jwt/v4 module, its finding counts" findings true 1 0
BB_SUB='"subcomponents":[{"@id":"pkg:generic/busybox@1.37.0"}]'
BB_PRODUCTS="[{\"@id\":\"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache\",$BB_SUB},"
BB_PRODUCTS+="{\"@id\":\"pkg:oci/cache-candidates?repository_url=ghcr.io/fosterstack/cache-candidates\",$BB_SUB}]"
BB_VEX=$D/v/busybox.json
vexdoc "$BB_VEX" "[$(vex_statement CVE-2025-60876 '[]' not_affected "$BB_PRODUCTS")]"
run_with_vex osv-scanner 1 "$(osvrep CVE-2025-60876 evil/busybox 1.37.0)" "$BB_VEX"
expect "a busybox statement: evil/busybox 1.37.0 is NOT busybox (namespace kept, finding counts)" findings true 1 0
run_with_vex osv-scanner 1 "$(osvrep CVE-2025-60876 busybox 1.37.0)" "$BB_VEX"
expect "a busybox statement: busybox 1.37.0 is suppressed in the cache image" clean false 0 1
run_with_vex osv-scanner 1 "$(osvrep CVE-2025-60876 busybox 1.37.0)" "$BB_VEX" debug \
    linux/arm64 "$CAND_REPO@$AMD"
expect "a busybox statement: busybox 1.37.0 is suppressed in the candidates image" clean false 0 1
run_with_vex osv-scanner 1 "$(osvrep CVE-2025-60876 busybox 1.36.1)" "$BB_VEX"
expect "a busybox statement: busybox of another version still counts" findings true 1 0
vexdoc "$D/v/sub-alpine.json" \
    "[$(vex_statement CVE-2024-9999 '[]' not_affected \
    '[{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache","subcomponents":[{"@id":"pkg:apk/alpine/'\
'busybox@1.37.0"}]}]')]"
run_with_vex osv-scanner 1 "$(osvrep CVE-2024-9999 busybox 1.37.0)" "$D/v/sub-alpine.json"
expect "a namespaced subcomponent (alpine/busybox) does not cover a finding without a namespace (busybox)" findings \
    true 1 0
run_with_vex osv-scanner 1 "$(osvrep CVE-2024-9999 alpine/busybox 1.37.0)" "$D/v/sub-alpine.json"
expect "...but covers the same namespace (alpine/busybox)" clean false 0 1
vexdoc "$D/v/sub-npm.json" \
    "[$(vex_statement CVE-2024-9999 '[]' not_affected \
    '[{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache","subcomponents":[{"@id":"pkg:npm/pkg@1.0.0"}]}]'\
'')]"
run_with_vex osv-scanner 1 "$(osvrep CVE-2024-9999 @scope/pkg 1.0.0)" "$D/v/sub-npm.json"
expect "an npm @scope/pkg finding is NOT covered by a scope-less pkg:npm/pkg subcomponent" findings true 1 0
vexdoc "$D/v/sub-npm-scoped.json" \
    "[$(vex_statement CVE-2024-9999 '[]' not_affected \
    '[{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache","subcomponents":[{"@id":"pkg:npm/%40scope/'\
'pkg@1.0.0"}]}]')]"
run_with_vex osv-scanner 1 "$(osvrep CVE-2024-9999 @scope/pkg 1.0.0)" "$D/v/sub-npm-scoped.json"
expect "...but is covered by pkg:npm/%40scope/pkg@1.0.0" clean false 0 1
run_with_vex osv-scanner 1 "$(osvrep CVE-2024-9999 pkg 1.0.0)" "$D/v/sub-npm-scoped.json"
expect "...and a scope-less pkg finding is not covered by the scoped subcomponent" findings true 1 0
run_with_vex osv-scanner 1 "$(osvrep CVE-2025-60876 BusyBox 1.37.0)" "$BB_VEX"
expect "names compare case-sensitively (BusyBox is not busybox): kept" findings true 1 0
for sub in '[{"@id":"pkg:/busybox@1.37.0"}]' '[{"@id":"pkg:Generic/x@1"}]' '[{"@id":"pkg:1abc/x@1"}]' \
    '[{"@id":"pkg:generic/a//b@1"}]' '[{"@id":"pkg:generic/x@"}]' '[{"@id":"pkg:generic/x/@1"}]' \
    '[{"@id":"pkg:busybox@1.37.0"}]' '[{"@id":"pkg://generic/busybox@1.37.0"}]'; do
  badvex "subcomponent-purl-$(printf '%s' "$sub" | tr -c 'A-Za-z0-9' '_')" \
      "{\"vulnerability\":{\"name\":\"CVE-2024-9999\"},\"status\":\"not_affected\",$(printf "$PR" "$sub")}"
done
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/by-cve.json" production linux/amd64 "ghcr.io/fosterstack/cache:"
expect "an empty image tag is not the cache repository (no OCI statement applies)" findings true 1 0
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/by-cve.json" production linux/amd64 "ghcr.io/fosterstack/cache:@$AMD"
expect "...nor an empty tag with a digest" findings true 1 0
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/by-cve.json" production linux/amd64 "ghcr.io/fosterstack/cache:v0.3.0"
expect "a well-formed tag is still the cache repository" clean false 0 1
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/go-only.json" production linux/amd64 "not-an-image-reference"
expect "the Go product does not apply when the image reference cannot be read" findings true 1 0
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/go-only.json" production linux/amd64 "ghcr.io/evil/cache@$AMD"
expect "the Go product does not apply to a foreign image" findings true 1 0
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/go-only.json"
expect "the Go product applies to the cache image" clean false 0 1
for sub in '[{"@id":"pkg:generic/busybox@1.37.0?checksum=sha256:deadbeef"}]' '[{"@id":"pkg:generic/busybox@1.37.0?"}]' \
    '[{"@id":"pkg:generic/busybox@1.37.0?a=b&c=d"}]' '[{"@id":"pkg:generic/busybox@1.37.0#frag"}]' \
    '[{"@id":"pkg:generic/busybox@1.37.0#"}]'; do
  badvex "subcomponent-qualified-$(printf '%s' "$sub" | tr -c 'A-Za-z0-9' '_')" \
      "{\"vulnerability\":{\"name\":\"CVE-2024-9999\"},\"status\":\"not_affected\",$(printf "$PR" "$sub")}"
done
vexdoc "$D/v/sub-checksum.json" \
    "[$(vex_statement CVE-2024-9999 '[]' not_affected \
    '[{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache","subcomponents":[{"@id":"pkg:generic/'\
'busybox@1.37.0?checksum=sha256:deadbeef"}]}]')]"
run_with_vex osv-scanner 1 "$(osvrep CVE-2024-9999 busybox 1.37.0)" "$D/v/sub-checksum.json"
expect "a checksum-scoped subcomponent never suppresses a busybox finding without that checksum: the VEX is unreadable,\
 the finding counts" error true 1 0

mf=$D/pk1; : >"$mf"; child "$mf" 1 linux/amd64 0 "$GRYPE_CLEAN" 3; child "$mf" 2 linux/arm64 0 "$GRYPE_CLEAN" 3
assert_stmt "grype: every child inventoried packages and found nothing is clean" grype "$mf" clean false 0
mf=$D/pk2; : >"$mf"; child "$mf" 1 linux/amd64 0 "$GRYPE_CLEAN" 0; child "$mf" 2 linux/arm64 0 "$GRYPE_CLEAN" 3
assert_stmt "grype: one child with zero packages makes the whole rescan an error, not clean" grype "$mf" error false 0
mf=$D/pk3; : >"$mf"; child "$mf" 1 linux/amd64 0 "$GRYPE_CLEAN" none; child "$mf" 2 linux/arm64 0 "$GRYPE_CLEAN" 3
assert_stmt "grype: a completed child with no package count is an error" grype "$mf" error false 0
mf=$D/pk4; : >"$mf"; child "$mf" 1 linux/amd64 0 "$OSV_CLEAN" 0
assert_stmt "osv-scanner: an empty results list with zero packages is an error, not clean" osv-scanner "$mf" error \
    false 0
mf=$D/pk5; : >"$mf"; child "$mf" 1 linux/amd64 0 "$OSV_CLEAN" 4
assert_stmt "osv-scanner: packages inventoried and no finding is clean" osv-scanner "$mf" clean false 0
mf=$D/pk6; : >"$mf"; child "$mf" 1 linux/amd64 0 "$GRYPE_CLEAN" '"3"'
assert_stmt "grype: a package count that is not a number is an error" grype "$mf" error false 0
mf=$D/pk7; : >"$mf"; child "$mf" 1 linux/amd64 0 "$GRYPE_CLEAN" -1
assert_stmt "grype: a negative package count is an error" grype "$mf" error false 0
if python3 "$SCRIPT" statement --scanner grype --children "$D/pk2" --expect-children 1 "${STMT_EXTRA[@]}" --raw-out \
    "$D/raw.json" --out "$D/stmt.json" --release v0.2.0 --variant production \
     --digest "$AMD" --image-ref "$REPO@$AMD" --scanned-at 2026-09-14T00:00:00+00:00 2>&1 >/dev/null | grep -q \
     "inventoried no package"; then ok
     else bad "the zero-package error names what happened (inventoried no package)"; fi

stmt_expect() { # manifest expected-children  -> prints the verdict
  python3 "$SCRIPT" statement --scanner grype --children "$1" "${STMT_EXTRA[@]}" --expect-children "$2" --raw-out \
      "$D/raw.json" --out "$D/stmt.json" --release v0.2.0 \
    --variant production --digest "$AMD" --image-ref "$REPO@$AMD" --scanned-at 2026-09-14T00:00:00+00:00 2>/dev/null | \
    jq -r .verdict
}
mf=$D/ec1; : >"$mf"; child "$mf" 1 linux/amd64 0 "$GRYPE_CLEAN" 3
[ "$(stmt_expect "$mf" 2)" = error ] && ok || bad \
    "a manifest with one child where two were enumerated is an error, not clean (the second child's record is missing)"
mf=$D/ec2; : >"$mf"; child "$mf" 1 linux/amd64 0 "$GRYPE_CLEAN" 3; child "$mf" 2 linux/arm64 0 "$GRYPE_CLEAN" 3
[ "$(stmt_expect "$mf" 2)" = clean ] && ok || bad "a manifest with every enumerated child is clean"
[ "$(stmt_expect "$mf" 3)" = error ] && ok || bad "a manifest with fewer children than enumerated (3) is an error"
mf=$D/pk8; : >"$mf"; child "$mf" 1 linux/amd64 0 "$GRYPE_CLEAN" true
assert_stmt "grype: a package count of JSON true is an error, not 1" grype "$mf" error false 0
GRYPE_FIND_NO_FIX='{"matches":[{"vulnerability":{"id":"CVE-2099-0001","severity":"High","fix":{"versions":[],'
GRYPE_FIND_NO_FIX+='"state":"unknown"}},"artifact":{"name":"tzdata","version":"2026c","type":"deb",'
GRYPE_FIND_NO_FIX+='"purl":"pkg:deb/debian/tzdata@2026c"}}],"descriptor":{"name":"grype","version":"0.118.0"}}'
mf=$D/pk9; : >"$mf"; child "$mf" 1 linux/amd64 2 "$GRYPE_FIND_NO_FIX" 0
assert_stmt "grype: a finding in a child that inventoried no package still counts (verdict error, has_findings true)" \
    grype "$mf" error true 1

vexdoc "$D/v/retracted.json" "[$(vex_statement CVE-2024-9999 '[]' not_affected "[$PROD_REPO]"),
    $(vex_statement CVE-2024-9999 '[]' under_investigation "[$PROD_REPO]")]"
run_with_vex osv-scanner 1 "$OSV_FIND" "$D/v/retracted.json"
expect "osv: a later under_investigation statement retracts the earlier not_affected" findings true 1 0

raw_args=(--vex "$VEX0" --release v0.2.0 --variant production --digest "$AMD" --image-ref "$REPO@$AMD" --scanned-at \
    2026-09-14T00:00:00+00:00)
mf=$D/ev1; : >"$mf"; child "$mf" 1 linux/amd64 1 "$OSV_FIND"
rc=0
python3 "$SCRIPT" statement --scanner osv-scanner --children "$mf" --expect-children 1 "${raw_args[@]}" \
    --raw-out "$D/raw-ev.json" --out "$D/stmt-ev.json" >"$D/ev.out" 2>/dev/null || rc=$?
if [ $rc = 0 ] && [ "$(jq -r .verdict "$D/ev.out")" = findings ] \
    && [ "$(jq -S . "$D/raw-ev.json")" = "$(jq -S . "$D/report-1.json")" ]; then ok
else bad "osv-scanner: the raw evidence must hold the report that was read (rc=$rc)"; fi
if [ "$(jq -r .raw_report.sha256 "$D/stmt-ev.json")" = "$(sha256sum "$D/raw-ev.json" | cut -d' ' -f1)" ]; then ok
else bad "osv-scanner: raw_report.sha256 is not the hash of the raw file written"; fi
rc=0
err=$(python3 "$SCRIPT" statement --scanner osv-scanner --children "$mf" "${raw_args[@]}" --raw-out "$D/raw-ev.json" \
    --out "$D/stmt-ev.json" 2>&1 >/dev/null) || rc=$?
if [ $rc != 0 ] && grep -q expect-children <<<"$err"; then ok
else bad "a call without --expect-children must fail and name it (rc=$rc, got: $err)"; fi
mf=$D/ev2; : >"$mf"
jq -nc --arg p linux/amd64 --arg r "$REPO@x" --arg f "$D/report-1.json" '{platform:$p, ref:$r, report:$f, packages:5}' \
    >>"$mf"
printf '%s' "$GRYPE_CLEAN" >"$D/report-1.json"
assert_stmt "grype: a child with no exit code is a failure, never clean" grype "$mf" error false 0
mf=$D/ev3; : >"$mf"
jq -nc --arg p linux/amd64 --arg r "$REPO@x" --arg f "$D/report-1.json" \
    '{platform:$p, ref:$r, exit:null, report:$f, packages:5}' >>"$mf"
assert_stmt "grype: a child whose exit code is null is a failure, never clean" grype "$mf" error false 0
sec_adv() { # package events-json...
  local name="$1" r=() e; shift
  for e in "$@"; do r+=("{\"type\":\"SEMVER\",\"events\":$e}"); done
  local IFS=,
  printf '{"package":{"ecosystem":"Go","name":"%s"},"ranges":[%s]}' "$name" "${r[*]}"
}
NET=golang.org/x/net
EV_A='[{"introduced":"0"},{"fixed":"0.2.0"}]'
EV_B='[{"introduced":"0"}]'
EV_C='[{"introduced":"0"},{"last_affected":"0.1.0"}]'
sec_case() { # number status advisory-json want-verdict want-has want-count want-suppressed want-check-exit [report]
  local rep rc=0 line
  rep=$(jq -c --argjson a "$3" '.results[0].packages[0].vulnerabilities[0].affected=$a' <<<"${9:-$OSV_FIND}")
  vexdoc "$D/v/sec.json" "[$(vex_statement CVE-2024-9999 '[]' "$2" "[$PROD_REPO]")]"
  run_with_vex osv-scanner 1 "$rep" "$D/v/sec.json"
  expect "security fix $1: statement" "$4" "$5" "$6" "$7"
  printf '%s' "$rep" >"$D/sec-report.json"
  line=$(python3 bin/check-osv-vex.py --vex "$D/v/sec.json" --report "$D/sec-report.json" --variant production \
      --platform linux/amd64 2>/dev/null) || rc=$?
  if [ "$rc" = "$8" ] && [ "$(jq -r '"\(.findings) \(.excepted)"' <<<"$line")" = "1 $7" ]; then ok
  else bad "security fix $1: check-osv-vex (exit $rc, $line; want exit $8, excepted $7)"; fi
}
sec_case 1 affected "[$(sec_adv $NET "$EV_A")]" findings true 1 0 1
sec_case 2 affected "[$(sec_adv $NET "$EV_B")]" clean false 0 1 0
sec_case 3 affected "[$(sec_adv $NET "$EV_C")]" clean false 0 1 0
sec_case 4 affected "[$(sec_adv golang.org/x/text "$EV_A"),$(sec_adv $NET "$EV_B")]" clean false 0 1 0
sec_case 5 affected "[$(sec_adv $NET "$EV_B" "$EV_A")]" findings true 1 0 1
sec_case 6 affected "[$(sec_adv $NET "$EV_B"),$(sec_adv $NET "$EV_A")]" findings true 1 0 1
sec_case 7 not_affected "[$(sec_adv $NET "$EV_A")]" clean false 0 1 0
sec_case 8 fixed "[$(sec_adv $NET "$EV_A")]" clean false 0 1 0
EV_D='[{"introduced":"0"},{"fixed":"1.27.3"}]'
sec_case 9 affected "[$(sec_adv stdlib "$EV_D")]" findings true 1 0 1 "$(osv_noeco go1.27.2)"
sec_case 10 affected "[$(sec_adv stdlib "$EV_B" "$EV_D")]" findings true 1 0 1 "$(osv_noeco 1.27.2)"
sec_case 11 affected "[$(sec_adv stdlib "$EV_B")]" clean false 0 1 0 "$(osv_noeco go1.27.2)"
sec_case 12 affected "[$(sec_adv stdlib "$EV_D")]" findings true 1 0 1 "$(osv_std go1.27.2)"
sec_case 13 not_affected "[$(sec_adv stdlib "$EV_D")]" clean false 0 1 0 "$(osv_noeco go1.27.2)"

mf=$D/nr1; : >"$mf"; child "$mf" 1 linux/amd64 1 "$OSV_CLEAN"; child "$mf" 2 linux/arm64 1 "$OSV_FIND"
assert_stmt "osv: findings exit with nothing readable beside an uncovered finding is an error" osv-scanner "$mf" \
    error true 1
mf=$D/nr2; : >"$mf"; child "$mf" 1 linux/amd64 1 "$OSV_FIND"; child "$mf" 2 linux/arm64 1 "$OSV_CLEAN"
assert_stmt "osv: the same, the unreadable child last" osv-scanner "$mf" error true 1
mf=$D/nr3; : >"$mf"; child "$mf" 1 linux/amd64 2 "$GRYPE_CLEAN"; child "$mf" 2 linux/arm64 2 "$GRYPE_FIND"
assert_stmt "grype: findings exit with nothing readable beside a finding is an error" grype "$mf" error true 1

S_A=$(vex_statement CVE-2024-9999 '[]' not_affected "[$PROD_REPO]")
S_B=$(vex_statement CVE-2024-8888 '[]' not_affected "[$PROD_REPO]")
PROD_DIGEST="{\"@id\":\"pkg:oci/cache@$AMD?repository_url=ghcr.io/fosterstack/cache\"}"
S_C=$(vex_statement CVE-2024-1111 '[]' not_affected "[$PROD_DIGEST]")
S_G=$(vex_statement CVE-2024-0002 '[]' not_affected "[$PROD_REPO,$PROD_DIGEST]")
vexdoc "$D/v/applied.json" "[$S_B,$S_C,$S_A]"
vexdoc "$D/v/none-applied.json" "[$S_C]"
vexdoc "$D/v/native.json" "[$S_G]"
applied() { # desc scanner exit report vex want-statements-json: with --digest and without it
  local desc="$1" mfa=$D/applied-children digest got
  : >"$mfa"; child "$mfa" 11 linux/amd64 "$3" "$4"; child "$mfa" 12 linux/arm64 "$3" "$4"
  for digest in "$AMD" ""; do
    local extra=(); [ -z "$digest" ] || extra=(--digest "$digest")
    python3 "$SCRIPT" statement --scanner "$2" --children "$mfa" --expect-children 2 --vex "$5" "${extra[@]}" \
        --variant production --image-ref "$REPO@$AMD" --raw-out "$D/raw-a.json" --out "$D/stmt-a.json" >/dev/null
    got=$(jq -cS .vex.applicable_statements "$D/stmt-a.json")
    if [ "$got" = "$(jq -cS . <<<"$6")" ]; then ok
    else bad "applicable_statements: $desc (digest '${digest:+given}'; got $got)"; fi
  done
}
applied "the suppressing statements, each once, in document order" osv-scanner 1 "$OSV_TWO" "$D/v/applied.json" \
    "[$S_B,$S_A]"
applied "only the one that suppressed" osv-scanner 1 "$OSV_FIND" "$D/v/applied.json" "[$S_A]"
applied "none suppressed is an empty list" osv-scanner 1 "$OSV_FIND" "$D/v/none-applied.json" "[]"
applied "a scanner that applies the VEX itself has an empty list" grype 2 "$GRYPE_FIND" "$D/v/native.json" "[]"

# _vex_match
vm_rc=0
vm_out=$(python3 - "$SCRIPT" "$D" <<'PYV'
import importlib.util, json, sys
sp = importlib.util.spec_from_file_location("rs", sys.argv[1])
R = importlib.util.module_from_spec(sp)
sp.loader.exec_module(R)
D = sys.argv[2]
REPO = "pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache"
GO = "pkg:golang/github.com/fosterstack/cache"
IMG = "ghcr.io/fosterstack/cache"
FIXED = ["0.2.0"]
def stmt(status, product=REPO, timestamp=None, subcomponent=None, vulnerability=None):
    p = {"@id": product}
    if subcomponent:
        p["subcomponents"] = [{"@id": subcomponent}]
    s = {"vulnerability": vulnerability or {"name": "CVE-2024-9999"}, "status": status,
         "justification": "component_not_present", "products": [p]}
    if timestamp:
        s["timestamp"] = timestamp
    return s
def match(statements, finding):
    d = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://fosterstack.com/vex/cache/openvex",
         "author": "FosterStack LLC", "version": 1, "statements": statements}
    json.dump(d, open(D + "/vm.json", "w"))
    return R._vex_match(R._vex_load(D + "/vm.json"), finding, "production", IMG)
def finding(fixed, **kw):
    return dict({"id": "CVE-2024-9999", "ids": ["CVE-2024-9999"], "package": "golang.org/x/net", "version": "0.1.0",
                 "type": "golang", "fixed_in": fixed, "platform": "linux/amd64"}, **kw)
def stdlib(fixed):
    return finding(fixed, package="stdlib", version="go1.27.2")
def row(name, ok):
    print(("ok: " if ok else "FAIL: ") + name)
def matched(name, statements, finding):
    row(name + ": matched", match(statements, finding) is not None)
def not_matched(name, statements, finding):
    row(name + ": not matched", match(statements, finding) is None)
NA, AF, UI = stmt("not_affected"), stmt("affected"), stmt("under_investigation")
matched("affected, finding with fixed_in None", [AF], finding(None))
matched("affected, finding with fixed_in []", [AF], finding([]))
not_matched("affected, finding with fixed_in ['0.2.0']", [AF], finding(FIXED))
not_matched("affected, finding with fixed_in '0.2.0'", [AF], finding("0.2.0"))
matched("not_affected, finding with a fix", [NA], finding(FIXED))
matched("fixed, finding with a fix", [stmt("fixed")], finding(FIXED))
not_matched("under_investigation, unfixed finding", [UI], finding(None))
not_matched("under_investigation, fixed finding", [UI], finding(FIXED))
other = "pkg:oci/other?repository_url=ghcr.io/example/other"
not_matched("affected on another product", [stmt("affected", other)], finding(None))
scoped = REPO + "&variant=production&arch=amd64"
matched("affected, scoped to this image, unfixed finding", [stmt("affected", scoped)], finding(None))
arm64_finding = finding(None, platform="linux/arm64")
not_matched("affected, scoped to amd64, arm64 finding", [stmt("affected", scoped)], arm64_finding)
matched("affected on the Go product, unfixed finding", [stmt("affected", GO)], finding(None))
not_matched("affected on the Go product, fixed finding", [stmt("affected", GO)], finding(FIXED))
not_matched("later affected retracts earlier not_affected", [NA, AF], finding(FIXED))
matched("later affected is the winner, unfixed finding", [NA, AF], finding(None))
matched("later not_affected beats earlier affected", [AF, NA], finding(FIXED))
not_matched("later under_investigation retracts earlier not_affected", [NA, UI], finding(FIXED))
T1, T2 = "2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z"
not_matched("timestamps beat document order, affected later by time",
            [stmt("affected", timestamp=T2), stmt("not_affected", timestamp=T1)], finding(FIXED))
matched("timestamps beat document order, not_affected later by time",
        [stmt("not_affected", timestamp=T2), stmt("affected", timestamp=T1)], finding(FIXED))
not_matched("unparseable timestamp: document order, affected last",
            [stmt("not_affected", timestamp=T1), stmt("affected", timestamp="garbage")], finding(FIXED))
matched("unparseable timestamp: document order, not_affected last",
        [stmt("affected", timestamp=T1), stmt("not_affected", timestamp="garbage")], finding(FIXED))
matched("missing timestamp on one side: document order",
        [stmt("affected", timestamp=T2), stmt("not_affected")], finding(FIXED))
not_matched("equal timestamps: the later in the document wins",
            [stmt("not_affected", timestamp=T1), stmt("affected", timestamp=T1)], finding(FIXED))
matched("affected on another product does not retract",
        [NA, stmt("affected", GO)], finding(FIXED))
alias = {"name": "GO-2024-0001"}
not_matched("alias: later affected under the alias retracts",
            [stmt("not_affected", vulnerability={"name": "CVE-2024-9999", "aliases": ["GO-2024-0001"]}),
             stmt("affected", vulnerability=alias)], finding(FIXED, ids=["CVE-2024-9999", "GO-2024-0001"]))
GO_VER, PLAIN_VER = "pkg:golang/stdlib@go1.27.2", "pkg:golang/stdlib@1.27.2"
not_matched("stdlib@1.27.2 affected retracts the earlier stdlib@go1.27.2 not_affected",
            [stmt("not_affected", subcomponent=GO_VER), stmt("affected", subcomponent=PLAIN_VER)], stdlib(FIXED))
not_matched("stdlib@go1.27.2 affected retracts the earlier stdlib@1.27.2 not_affected",
            [stmt("not_affected", subcomponent=PLAIN_VER), stmt("affected", subcomponent=GO_VER)], stdlib(FIXED))
matched("stdlib@1.27.2 not_affected beats the earlier stdlib@go1.27.2 affected",
        [stmt("affected", subcomponent=GO_VER), stmt("not_affected", subcomponent=PLAIN_VER)], stdlib(FIXED))
PYV
) || vm_rc=$?
grep -v '^ok:' <<<"$vm_out" || true
pass=$((pass + $(grep -c '^ok:' <<<"$vm_out" || true)))
fail=$((fail + $(grep -c '^FAIL:' <<<"$vm_out" || true)))
[ $vm_rc = 0 ] || bad "the _vex_match section exited with $vm_rc"

echo "rescan-statement: ${pass} passed, ${fail} failed"
[ "$fail" -eq 0 ]
