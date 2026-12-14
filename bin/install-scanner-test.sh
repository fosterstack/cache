#!/usr/bin/env bash
# Failure-path suite for bin/install-scanner.sh. The success path pulls a
# real vendor binary and cannot run offline; what MUST hold offline is the
# contract the audit demanded: a scanner that cannot be installed or
# verified exits NON-ZERO and is LABELED a pipeline failure (never a silent
# clean pass, never mistaken for a finding). Every case here asserts both.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
sut="${here}/install-scanner.sh"
pass=0; fail=0
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
. "$(dirname "$0")/install-scanner-test-lib.sh"   # sutc: a copy of the installer with its TEST-SUBST lines set

check() { # name expected_rc regex -- run...
  local name="$1" want_rc="$2" re="$3"; shift 3
  local out rc
  out="$("$@" 2>&1)"; rc=$?
  if [ "$rc" -eq 0 ] && [ "$want_rc" -ne 0 ]; then
    echo "FAIL: ${name}: expected non-zero exit, got 0"; fail=$((fail+1)); return
  fi
  if ! grep -qiE "$re" <<<"$out"; then
    echo "FAIL: ${name}: output did not match /$re/"; echo "$out" | sed 's/^/    /'; fail=$((fail+1)); return
  fi
  echo "ok: ${name}"; pass=$((pass+1))
}

# 1. Unknown scanner is a labeled pipeline failure.
check "unknown scanner rejected" 1 "unknown scanner.*PIPELINE failure" \
  bash "$sut" bogus "$work/bin"

# 2. Unsupported architecture is a labeled pipeline failure.
check "unsupported arch rejected" 1 "unsupported architecture.*PIPELINE failure" \
  bash "$(sutc mips)" grype "$work/bin"

# 3. trivy, syft and snyk are gone: each is refused like any unknown tool.
for t in trivy syft snyk; do
  check "$t is refused as an unknown scanner" 1 "unknown scanner '$t'.*PIPELINE failure" \
    bash "$(sutc x86_64)" "$t" "$work/bin"
done

# 4. Download failure (asset absent) is a labeled pipeline failure.
check "grype download failure rejected" 1 "download failed.*PIPELINE failure" \
  bash "$(sutc x86_64 GRYPE_BASE=file://$work/does-not-exist)" grype "$work/bin"

# 4b. osv-scanner checksum mismatch is a labeled pipeline failure.
mkdir -p "$work/rel/v2.6.0"
echo "not the real osv-scanner binary" > "$work/rel/v2.6.0/osv-scanner_linux_amd64"
check "osv-scanner checksum mismatch rejected" 1 "checksum mismatch.*PIPELINE failure" \
  bash "$(sutc x86_64 OSV_BASE=file://$work/rel)" osv-scanner "$work/bin"

# 4c. osv-scanner download failure is a labeled pipeline failure.
check "osv-scanner download failure rejected" 1 "download failed.*PIPELINE failure" \
  bash "$(sutc x86_64 OSV_BASE=file://$work/nope)" osv-scanner "$work/bin"

# 4s. an older Scout version is not a pinned tool
for t in docker-scout-1.25.0 docker-scout-1.2.3; do
  check "$t is refused as an unknown scanner" 1 "unknown scanner '$t'.*PIPELINE failure" \
    bash "$(sutc x86_64)" "$t" "$work/bin"
done

# 4d. inspector-sbomgen checksum mismatch is a labeled pipeline failure.
mkdir -p "$work/sg/1.16.0/linux/amd64"
echo "not the real inspector-sbomgen zip" > "$work/sg/1.16.0/linux/amd64/inspector-sbomgen.zip"
check "inspector-sbomgen checksum mismatch rejected" 1 "checksum mismatch.*PIPELINE failure" \
  bash "$(sutc x86_64 SBOMGEN_BASE=file://$work/sg)" inspector-sbomgen "$work/bin"

# 4e. inspector-sbomgen download failure is a labeled pipeline failure.
check "inspector-sbomgen download failure rejected" 1 "download failed.*PIPELINE failure" \
  bash "$(sutc arm64 SBOMGEN_BASE=file://$work/nope)" inspector-sbomgen "$work/bin"

# 4g. crane (the chain's pinned tool for digest reads; the weekly persona job installs it, handoff 0490). It has a literal asset address and no base-URL hook (advisor 2b
#     ruling), so there is nothing to point at a local file: the contract is judged on the installer's text, and the shared verify() path is the one the cases above run.
crane_block=$(awk '/^  crane\)$/{f=1} f{print} f&&/^    ;;$/{exit}' "$sut")
if [ -n "$crane_block" ]; then echo "ok: the installer has a crane case"; pass=$((pass+1)); else echo "FAIL: the installer has no crane case"; fail=$((fail+1)); fi
urls=$(grep -o 'https://[^" ]*' <<<"$crane_block")
if [ "$(wc -l <<<"$urls" | tr -d ' ')" = 2 ] && ! grep -v -E '^https://github\.com/google/go-containerregistry/releases/download/v0\.22\.1/go-containerregistry_Linux_(x86_64|arm64)\.tar\.gz$' <<<"$urls" | grep -q .; then
  echo "ok: crane has two literal asset addresses, both of v0.22.1 on its release page, one per architecture"; pass=$((pass+1))
else echo "FAIL: crane addresses: $(tr '\n' ' ' <<<"$urls")"; fail=$((fail+1)); fi
v=$(grep -n 'verify "\$tmp/c.tgz"' <<<"$crane_block" | head -1 | cut -d: -f1); t=$(grep -n 'tar -xzf' <<<"$crane_block" | head -1 | cut -d: -f1)
if [ -n "$v" ] && [ -n "$t" ] && [ "$v" -lt "$t" ]; then echo "ok: crane is checked against the pinned sum before anything is extracted"; pass=$((pass+1)); else echo "FAIL: crane is not verified before extraction"; fail=$((fail+1)); fi
if grep -q 'CRANE_BASE' "$sut"; then echo "FAIL: crane has a base-URL hook"; fail=$((fail+1)); else echo "ok: crane has no base-URL hook"; pass=$((pass+1)); fi
if grep -q -F 'crane:x86_64|crane:amd64) SUM=0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0 ;;' "$sut" \
   && grep -q -F 'crane:aarch64|crane:arm64) SUM=898c0cff975f898a33e8c4580bdafb0e7c02c7faa33374e946762f97c4ab7110 ;;' "$sut"; then
  echo "ok: crane's two sums are the release tarballs' (amd64 0ab7a1d6..., arm64 898c0cff...)"; pass=$((pass+1)); else echo "FAIL: crane sums differ from the pinned release values"; fail=$((fail+1)); fi
if grep -q -E 'tar -xzf "\$tmp/c\.tgz" -C "\$DEST" crane \|\|' <<<"$crane_block" && ! grep -q -E -- ' -k |--insecure|--cacert|http://' <<<"$crane_block"; then
  echo "ok: crane extracts only its own member and the download keeps TLS verification"; pass=$((pass+1)); else echo "FAIL: crane extraction or TLS flags"; fail=$((fail+1)); fi
n=$(grep -c -E '^  crane:[a-z0-9_|:]+\) SUM=[0-9a-f]{64} ;;' "$sut")
if [ "$n" = 2 ]; then echo "ok: crane has exactly two pinned sums (amd64, arm64)"; pass=$((pass+1)); else echo "FAIL: crane sums found: $n"; fail=$((fail+1)); fi
check "crane on an unsupported architecture is a labeled pipeline failure" 1 "unsupported architecture.*PIPELINE failure" \
  bash "$(sutc mips)" crane "$work/bin"
# 4h. The old hooks are gone: the environment cannot change the architecture or a download address.
check "INSTALL_SCANNER_ARCH in the environment has no effect" 1 "download failed.*PIPELINE failure" \
  env INSTALL_SCANNER_ARCH=mips bash "$(sutc x86_64)" grype "$work/bin"
mkdir -p "$work/rel/v0.118.0"
echo "not the real grype tarball" > "$work/rel/v0.118.0/grype_0.118.0_linux_amd64.tar.gz"
for v in GRYPE_BASE_URL GRYPE_BASE; do
  check "$v in the environment has no effect (the bogus tarball it names is never fetched)" \
    1 "download failed.*PIPELINE failure" \
    env "$v=file://$work/rel" bash "$(sutc x86_64)" grype "$work/bin"
done
if ! grep -qE 'INSTALL_SCANNER_ARCH|_BASE_URL' "$sut"; then
  echo "ok: the installer names no environment hook"; pass=$((pass+1))
else echo "FAIL: the installer still names INSTALL_SCANNER_ARCH or a _BASE_URL"; fail=$((fail+1)); fi
# 4i. The usage line names every subcommand the installer accepts, and no docker-scout-<version> form.
usage=$(sed -n '/^# Usage: install-scanner\.sh </,/\[dest-dir\]$/p' "$sut" | sed 's/^# *//' | tr -d '\n' |
  sed -n 's/^Usage: install-scanner\.sh <\(.*\)> \[dest-dir\]$/\1/p')
unlisted=
# Reads 'case "$TOOL" in grype|go) ;;' as "grype go"; skips the bare 'case "$TOOL" in' of the arms.
accepted="$(grep -m1 '^case "\$TOOL" in [a-z]' "$sut" | sed 's/^case "\$TOOL" in //; s/) ;;.*//' | tr '|' ' ')"
for n in $accepted; do
  case "|$usage|" in *"|$n|"*) ;; *) unlisted="$unlisted $n" ;; esac
done
if [ -z "$accepted" ]; then echo "FAIL: the usage check read no subcommand names from the installer"; fail=$((fail+1))
elif [ -n "$usage" ] && [ -z "$unlisted" ]; then echo "ok: the usage line lists every subcommand"; pass=$((pass+1))
else echo "FAIL: the usage line lacks:${unlisted:- (no usage line found)}"; fail=$((fail+1)); fi
if ! grep -qF 'docker-scout-<version>' "$sut"; then
  echo "ok: no docker-scout-<version> in the installer"; pass=$((pass+1))
else echo "FAIL: the installer still offers docker-scout-<version>"; fail=$((fail+1)); fi
# 5. No arg is a labeled pipeline failure (empty tool).
check "missing scanner arg rejected" 1 "unknown scanner.*PIPELINE failure" \
  bash "$sut"

# 9. The aws CLI is the runner image's own (/usr/local/bin/aws): the installer no longer knows aws-cli, so asking for it is refused like any unknown tool,
#    before anything is downloaded, and no checksum row or download address is left.
mkdir -p "$work/awsfake"
printf '#!/usr/bin/env bash\necho "$*" >> "$AWSFAKE_LOG"\nexit 1\n' > "$work/awsfake/curl"; chmod +x "$work/awsfake/curl"
check "aws-cli is refused as an unknown scanner (the same labeled pipeline failure and exit as any unknown tool)" 1 "unknown scanner 'aws-cli'.*PIPELINE failure" \
  env PATH="$work/awsfake:$PATH" AWSFAKE_LOG="$work/awsfake/log" RUNNER_TEMP="$work/rt2" bash "$(sutc x86_64)" aws-cli
if [ ! -e "$work/awsfake/log" ] && [ ! -e "$work/rt2/aws-cli" ]; then
  echo "ok: asking for aws-cli downloads nothing and creates nothing"; pass=$((pass+1))
else echo "FAIL: aws-cli ran a download or left files: $(cat "$work/awsfake/log" 2>/dev/null)"; fail=$((fail+1)); fi
if ! grep -qE 'aws-cli|awscli|AWSCLI' "$sut"; then
  echo "ok: the installer holds no aws-cli case, checksum row, version or download address"; pass=$((pass+1))
else echo "FAIL: the installer still names aws-cli: $(grep -nE 'aws-cli|awscli|AWSCLI' "$sut" | head -2)"; fail=$((fail+1)); fi

# 5. One refusal only: the allowlist near the top. The second dispatch (the install `case`) holds no "unknown scanner"
#    arm of its own, and has an arm for every name the allowlist accepts.
sed -n '/^case "\$TOOL" in$/,/^esac$/p' "$sut" > "$work/dispatch2.sh"
if [ "$(grep -c 'unknown scanner' "$sut")" = 1 ] && ! grep -q 'unknown scanner' "$work/dispatch2.sh"; then
  echo "ok: the install case has no unknown-scanner arm (the allowlist is the one refusal)"; pass=$((pass+1))
else
  echo "FAIL: 'unknown scanner' is named $(grep -c 'unknown scanner' "$sut") times in the installer"
  fail=$((fail+1))
fi
names="$(grep -m1 '^case "\$TOOL" in [a-z]' "$sut" | sed 's/^case "\$TOOL" in //; s/) ;;.*//' | tr '|' '\n')"
arms="$(grep -E '^  [a-z][a-z0-9|.-]*\)$' "$work/dispatch2.sh" | tr -d ' )' | tr '|' '\n')"
missing="$(grep -vxFf <(echo "$arms") <<<"$names" | tr '\n' ' ')"
if [ -n "$names" ] && [ -z "$missing" ]; then
  echo "ok: every accepted scanner name has an arm in the second dispatch"; pass=$((pass+1))
else echo "FAIL: accepted names with no arm in the second dispatch: ${missing:-none read}"; fail=$((fail+1)); fi

# 6. cosign is pinned at v3.1.6: both download URLs name it, with the pinned sums.
cv=$(grep -c 'sigstore/cosign/releases/download/v3\.1\.6/cosign-linux-\(amd\|arm\)64"' "$sut" || true)
if [ "$cv" = 2 ] && ! grep -q 'sigstore/cosign/releases/download/v3\.1\.[0-5]/' "$sut" \
   && grep -q 'cosign:x86_64|cosign:amd64) SUM=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6' "$sut" \
   && grep -q 'cosign:aarch64|cosign:arm64) SUM=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334' "$sut"; then
  echo "ok: cosign is pinned at v3.1.6 in both URLs, with the pinned sha256 sums"; pass=$((pass+1))
else echo "FAIL: cosign is not pinned at v3.1.6 in both URLs with the pinned sums"; fail=$((fail+1)); fi

echo "----"
echo "install-scanner: ${pass} passed, ${fail} failed"
[ "$fail" -eq 0 ]
