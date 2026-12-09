#!/usr/bin/env bash
# proves: REQ-CHAIN-004-AC1, REQ-CHAIN-006-AC1, REQ-CHAIN-006-AC4 — the Witness install is pinned by checksum before Witness starts
# Failure paths and the success path of `./bin/install-scanner.sh witness [dest-dir]`, offline:
# a stub serves the release tarballs.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
sut="$root/bin/install-scanner.sh"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
. "$(dirname "$0")/install-scanner-test-lib.sh"   # sutc: a copy of the installer with its TEST-SUBST lines set
# the installer downloads from fixed https URLs: a stub on PATH serves the local layout STUB_REL
# (the URL after /download/ or /dl/), or fails like a refused download
stubbin="$work/stubbin"; mkdir -p "$stubbin"
cat > "$stubbin/curl" <<'STUB'
#!/usr/bin/env bash
out=""; u=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift ;; https://*) u="$1" ;; esac; shift; done
rel="${u#*/download/}"; [ "$rel" != "$u" ] || rel="${u#*/dl/}"
[ -n "$out" ] && [ -f "${STUB_REL:-/nonexistent}/$rel" ] && cp "${STUB_REL}/$rel" "$out" || exit 22
STUB
chmod +x "$stubbin/curl"
pass=0 failn=0
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
check() { # check LABEL EXPECTED_RC REGEX -- cmd...  (a failure must be non-zero AND match the label of a pipeline failure)
  local label=$1 want=$2 re=$3; shift 4; local out rc=0
  out=$("$@" 2>&1) || rc=$?
  if [ "$rc" -eq 0 ] && [ "$want" -ne 0 ]; then bad "$label: expected non-zero, got 0"; return; fi
  if [ "$rc" -ne 0 ] && [ "$want" -eq 0 ]; then bad "$label: expected 0, got $rc: ${out:0:160}"; return; fi
  if grep -qiE "$re" <<< "$out"; then ok "$label"; else bad "$label: output did not match /$re/: ${out:0:160}"; fi
}
# the pinned version is written only in the release URLs: read it from the first witness URL
VER=$(grep -o 'in-toto/witness/releases/download/v[0-9.]*' "$sut" | head -1 | sed 's|.*/download/v||')
mkdir -p "$work/rel/v${VER:-0.12.0}"
echo "not the real witness tarball" > "$work/rel/v${VER:-0.12.0}/witness_${VER:-0.12.0}_linux_amd64.tar.gz"
echo "not the real witness tarball either" > "$work/rel/v${VER:-0.12.0}/witness_${VER:-0.12.0}_linux_arm64.tar.gz"
# the version is written only in the literal release URLs of each arm (no version variable): one per architecture,
# and every URL of a tool names the same version
for tool_ in cosign witness crane; do
  pat_=$tool_; [ "$tool_" = crane ] && pat_=go-containerregistry/   # crane's URLs do not carry the word crane
  lines_=$(grep -i "$pat_" "$sut" | grep 'releases/download/')
  pinned_=$(grep -o 'releases/download/v[0-9.]*/' <<< "$lines_" | head -1 | sed 's|releases/download/v||; s|/||')
  total_=$(grep -c . <<< "$lines_")
  msg_=$pinned_   # only crane's failure message carries a version: it must be the URLs' one
  [ "$tool_" = crane ] && msg_=$(grep -o 'download failed: crane v[0-9.]*' "$sut" | sort -u | sed 's/.* v//')
  good_=$(grep -c "releases/download/v${pinned_}/" <<< "$lines_")
  if [ -n "$pinned_" ] && [ "$msg_" = "$pinned_" ] && [ "$total_" = 2 ] && [ "$total_" = "$good_" ]; then
    ok "$tool_: both release URLs (one per architecture) name the one pinned version $pinned_"
  else
    bad "$tool_: $good_ of $total_ release URLs name the pinned version '${pinned_}'"
  fi
done
if ! grep -qE 'COSIGN_VER|WITNESS_VER' "$sut"; then
  ok "no COSIGN_VER or WITNESS_VER: the URL is the only place of the version"
else bad "the installer still has $(grep -oE 'COSIGN_VER|WITNESS_VER' "$sut" | sort -u | tr '\n' ' ')"; fi
for t_ in cosign witness; do
  check "$t_ download failure names the tool (and at most the URL's version), in a pipeline failure" 1 \
    "download failed: $t_( v[0-9]+\.[0-9]+\.[0-9]+)? +\(PIPELINE failure" -- \
    env PATH="$stubbin:$PATH" STUB_REL="$work/nope" bash "$(sutc x86_64)" "$t_" "$work/bin"
done
check "an unknown tool is still refused" 1 "unknown scanner.*PIPELINE failure" -- bash "$sut" bogus "$work/bin"
check "witness checksum mismatch (amd64) is a pipeline failure" 1 "checksum mismatch.*PIPELINE failure" -- \
  env PATH="$stubbin:$PATH" STUB_REL="$work/rel" bash "$(sutc x86_64)" witness "$work/bin"
check "witness checksum mismatch (arm64) is a pipeline failure" 1 "checksum mismatch.*PIPELINE failure" -- \
  env PATH="$stubbin:$PATH" STUB_REL="$work/rel" bash "$(sutc aarch64)" witness "$work/bin"
check "a failed download is a pipeline failure" 1 "download failed.*PIPELINE failure" -- \
  env PATH="$stubbin:$PATH" STUB_REL="$work/nope" bash "$(sutc x86_64)" witness "$work/bin"
check "an unsupported architecture is a pipeline failure" 1 "unsupported architecture.*PIPELINE failure" -- \
  env PATH="$stubbin:$PATH" STUB_REL="$work/rel" bash "$(sutc mips)" witness "$work/bin"
if [ ! -e "$work/bin/witness" ]; then ok "a failed install leaves no witness binary"
else bad "a failed install left $work/bin/witness"; fi
# success path: a fixture tarball with a fake witness,
# and a COPY of the installer (arch x86_64) whose amd64 pin is the fixture's sum (the real script is not changed)
ok_rel="$work/ok-rel/v${VER:-0.12.0}"; ok_src="$work/ok-src"; mkdir -p "$ok_rel" "$ok_src" "$work/ok-bin"
printf '#!/bin/sh\necho "fake witness 0.0.0"\n' > "$ok_src/witness"; chmod +x "$ok_src/witness"
tar -czf "$ok_rel/witness_${VER:-0.12.0}_linux_amd64.tar.gz" -C "$ok_src" witness
ok_sum=$(sha256sum "$ok_rel/witness_${VER:-0.12.0}_linux_amd64.tar.gz" | cut -d' ' -f1)
sut_copy="$(sutc x86_64)"
sed -i -E "s/^(  witness:x86_64\|witness:amd64\) SUM=)[0-9a-f]{64}/\1${ok_sum}/" "$sut_copy"
if grep -q "witness:x86_64|witness:amd64) SUM=${ok_sum}" "$sut_copy"; then
  ok "the pinned witness sum was replaced in the copy"
else
  bad "the pinned witness sum was not replaced in the copy"
fi
# the regex matches "installed witness (pinned, checksum-verified) to /bin" and refuses "the installed witness binary does not start"
check "witness install succeeds when the download matches its pinned sum" 0 "^installed witness " -- \
  env PATH="$stubbin:$PATH" STUB_REL="$work/ok-rel" bash "$sut_copy" witness "$work/ok-bin"
if [ -x "$work/ok-bin/witness" ]; then ok "witness is installed and executable"
else bad "$work/ok-bin/witness is missing or not executable"; fi
if [[ "$("$work/ok-bin/witness" 2>&1)" == *"fake witness"* ]]; then ok "the installed witness runs"
else bad "the installed witness does not run"; fi
amd=$(grep -E 'witness:x86_64\|witness:amd64' "$sut" | grep -oE '[0-9a-f]{64}' | head -1)
arm=$(grep -E 'witness:aarch64\|witness:arm64' "$sut" | grep -oE '[0-9a-f]{64}' | head -1)
if [ "${VER:-}" = 0.12.0 ] \
  && [ "$amd" = 543d05898731fe5b9c176443ec596a0242bd27f0b327d73aff60f6f7398b7dd0 ] \
  && [[ "$arm" =~ ^[0-9a-f]{64}$ ]] && [ "$arm" != "$amd" ]; then
  ok "the pins: version 0.12.0, the amd64 sha256 the harness spike recorded, a different arm64 sha256"
else
  bad "the pins: version='${VER:-}' amd64='${amd:0:16}' arm64='${arm:0:16}'"
fi
if grep -Eq 'WITNESS_(SHA256|SUM|CHECKSUM)[^=]*[:-]|\$\{WITNESS_(SHA256|SUM|CHECKSUM)' "$sut"; then
  bad "the script lets the environment override the witness checksum"
else
  ok "there is no environment override of a checksum (the release URL is fixed in the script)"
fi
# ---- no Go toolchain of ours: the runner's Go is selected by actions/setup-go (go-version-file go.mod),
# so the installer has no `go` tool ----
check "go is not a tool of the installer: it is an unknown scanner (pipeline failure)" 1 \
  "unknown scanner.*PIPELINE failure" -- \
  bash "$sut" go "$work/bin"
check "the unknown-tool message lists exactly the remaining tools, and no go" 1 \
  "want grype\\|osv-scanner\\|inspector-sbomgen\\|docker-scout\\|cosign\\|witness\\|crane\\|govulncheck\\)" -- \
  bash "$sut" go "$work/bin"
if [ ! -e "$work/bin/fscache-go" ]; then ok "go: the refused tool installs no toolchain"
else bad "go: the refused tool left $work/bin/fscache-go"; fi
if ! grep -Eq 'GO_VER|go\.dev|fscache-go|go:x86_64|go:aarch64|go\) *$' "$sut"; then
  ok "go: the installer holds no Go version, no Go checksum, no go.dev download and no fscache-go directory"
else bad "go: the installer still holds a pinned Go: $(grep -En 'GO_VER|go\.dev|fscache-go' "$sut" | head -2)"; fi
# ---- govulncheck : `bash bin/install-scanner.sh govulncheck [dest-dir]` ------------------------------
# golang/vuln publishes no release binaries (its tags carry no assets), so the tool is a Go MODULE pinned by go.sum h1 hashes in the committed module
# tools/govulncheck (go.mod + go.sum), built with the Go on PATH (the job's actions/setup-go), under
# GOTOOLCHAIN=local, CGO_ENABLED=0 and the module proxy named in the script (never one from the caller's environment); the module has no vendor/ directory, so Go's own
# default (read-only modules) applies and the build sets no GOFLAGS at all, and none of the caller's reaches it. Offline: a fake go.
gv="$work/gv"; mkdir -p "$gv/dest" "$gv/gobin" "$gv/repo/tools/govulncheck" "$gv/repo-nosum/tools/govulncheck"
mkdir -p "$gv/repo-nomod/tools" "$gv/repo-vendor/tools/govulncheck/vendor"
cp "$root/tools/govulncheck/go.mod" "$root/tools/govulncheck/go.sum" "$gv/repo/tools/govulncheck/" 2> /dev/null || { printf 'module x\n' > "$gv/repo/tools/govulncheck/go.mod"; printf 'x\n' > "$gv/repo/tools/govulncheck/go.sum"; }
cp "$gv/repo/tools/govulncheck/go.mod" "$gv/repo-nosum/tools/govulncheck/"
cp "$gv/repo/tools/govulncheck/go.mod" "$gv/repo/tools/govulncheck/go.sum" "$gv/repo-vendor/tools/govulncheck/"
cat > "$gv/gobin/go" <<'EOF'
#!/usr/bin/env bash
# before .env: what the installer passed
{ echo "## go $*"; env | grep -vE '^(PWD|OLDPWD|SHLVL|_)=' | sort; } >> "$(dirname "$0")/.seenenv"
. "$(dirname "$0")/.env"      # the installer runs the build in a clean environment (env -i): the test's own settings come from this file
echo "go $* [pwd=${PWD##*/}] [GOFLAGS=${GOFLAGS:-}] [GOTOOLCHAIN=${GOTOOLCHAIN:-}] [GOPROXY=${GOPROXY:-}] [CGO_ENABLED=${CGO_ENABLED:-}] [GOWORK=${GOWORK:-}]" >> "$GV_LOG"
case "$1" in
  list) [ -z "${GV_LIST_RC:-}" ] || { echo "list failed" >&2; exit "$GV_LIST_RC"; }
        echo "${GV_LIST_OUT-$GV_PIN}" ;;
  build) [ -z "${GV_BUILD_RC:-}" ] || { echo "build failed" >&2; exit "$GV_BUILD_RC"; }
         while [ $# -gt 0 ]; do [ "$1" = -o ] && o=$2; shift; done
         # one write for the three lines (cat, not printf, which writes each line alone): the installer's `-version | grep -qx` under pipefail
         # fails when grep has left before the last line is written
         printf '#!/usr/bin/env bash\n[ "$1" = -version ] && cat <<EOT\nGo: go1.27.2\nScanner: govulncheck@%s\nDB: https://vuln.go.dev\nEOT\n' "${GV_REPORTS:-$GV_PIN}" > "$o"; chmod +x "$o" ;;
esac
EOF
chmod +x "$gv/gobin/go"
GV_PIN=$(sed -n 's/^[[:space:]]*golang.org\/x\/vuln \(v[0-9][0-9.]*\).*/\1/p' "$root/tools/govulncheck/go.mod" 2> /dev/null | head -1)
gvins() { # gvins LABEL REPO DEST REGEX ENV...: the installer run in REPO; a failure must be a labelled pipeline failure matching REGEX
  local label=$1 repo=$2 dest=$3 re=$4; shift 4; local out rc=0 a envs=()
  : > "$work/gvlog"; : > "$gv/gobin/.seenenv"
  { printf 'GV_LOG=%q\nGV_PIN=%q\n' "$work/gvlog" "${GV_PIN:-v0.0.0}"
    for a in "$@"; do case "$a" in GV_*) printf '%s\n' "$a" ;; esac; done; } > "$gv/gobin/.env"
  for a in "$@"; do case "$a" in GV_*) ;; *) envs+=("$a") ;; esac; done
  out=$(cd "$repo" && env PATH="$gv/gobin:$PATH" "${envs[@]+"${envs[@]}"}" bash "$sut" govulncheck "$dest" 2>&1) \
    || rc=$?
  if [ "$re" = OK ]; then
    if [ "$rc" = 0 ] && [ -x "$dest/govulncheck" ]; then ok "$label"; else bad "$label: exit $rc: ${out:0:170}"; fi
  elif [ "$rc" -ne 0 ] && grep -qiE "$re" <<< "$out" && [ ! -e "$dest/govulncheck" ]; then ok "$label"; else bad "$label: exit $rc: ${out:0:170}"; fi
}
gvins "govulncheck: built from tools/govulncheck with the Go on PATH, no GOFLAGS (read-only modules by default), \
a local toolchain and no cgo, and installed" "$gv/repo" "$gv/dest" OK
if grep -q 'build .* golang.org/x/vuln/cmd/govulncheck \[pwd=govulncheck\] \[GOFLAGS=\] \[GOTOOLCHAIN=local\] \[GOPROXY=https://proxy.golang.org\] \[CGO_ENABLED=0\]' "$work/gvlog" \
   && grep -q -- '-trimpath' "$work/gvlog"; then ok "govulncheck: the build line is go build -trimpath -o FILE golang.org/x/vuln/cmd/govulncheck in tools/govulncheck with that environment"
else bad "govulncheck: the build call is not the pinned one: $(grep '^go build' "$work/gvlog" | head -1)"; fi
rm -f "$gv/dest/govulncheck"
gvins "govulncheck: a GOFLAGS, GOTOOLCHAIN, GOPROXY, GOWORK or CGO_ENABLED of the caller's environment never reaches the build" "$gv/repo" "$gv/dest" OK \
  GOFLAGS=-mod=mod GOTOOLCHAIN=auto GOPROXY=https://evil.example GOWORK=/tmp/go.work CGO_ENABLED=1
gb=$(grep '^go build' "$work/gvlog" || true)
if grep -q 'GOFLAGS=\] \[GOTOOLCHAIN=local\] \[GOPROXY=https://proxy.golang.org\] \[CGO_ENABLED=0\] \[GOWORK=off\]' <<< "$gb"; then ok "govulncheck: the environment is fixed, workspace mode off"
else bad "govulncheck: the caller's Go environment reached the build: ${gb%%$'\n'*}"; fi
if [ ! -e "$root/tools/govulncheck/vendor" ] && ! git -C "$root" ls-files --error-unmatch tools/govulncheck/vendor > /dev/null 2>&1; then ok "govulncheck: tools/govulncheck holds no vendor/ directory, so the build with no GOFLAGS reads modules read-only (the Go default), as before"
else bad "govulncheck: tools/govulncheck/vendor exists: with no GOFLAGS the build would use it instead of the pinned go.sum"; fi
# Go's own default, proved with a real go when the machine has one: a module whose go.sum lacks an entry is refused and neither file is touched (the read-only behaviour the explicit flag used to name)
if command -v go > /dev/null 2>&1; then
  dm="$work/gomod-default"; mkdir -p "$dm"; printf 'module x\n\ngo 1.21\n\nrequire example.com/none v1.0.0\n' > "$dm/go.mod"; printf 'package main\nimport _ "example.com/none"\nfunc main() {}\n' > "$dm/m.go"
  before=$(cksum < "$dm/go.mod")
  if (cd "$dm" && env -u GOFLAGS GOPROXY=off GOTOOLCHAIN=local GOWORK=off GOENV=off GOCACHE="$work/gocache-default" GOMODCACHE="$work/gomodcache-default" go build ./... > "$work/gdlog" 2>&1); then bad "govulncheck: with no GOFLAGS Go built a module whose go.sum lacks an entry"
  elif grep -q 'missing go.sum entry' "$work/gdlog" && [ "$before" = "$(cksum < "$dm/go.mod")" ] && [ ! -e "$dm/go.sum" ]; then ok "govulncheck: with no GOFLAGS Go itself refuses a go.sum with a missing entry and leaves go.mod and go.sum alone (read-only by default)"
  else bad "govulncheck: Go's default for a missing go.sum entry is not read-only: $(head -c 160 "$work/gdlog")"; fi
else ok "govulncheck: (no go on this machine: Go's read-only default is not exercised here)"; fi
rm -f "$gv/dest/govulncheck"
gvins "govulncheck: a missing tools/govulncheck/go.sum is refused (the h1 hashes are the pin)" "$gv/repo-nosum" "$gv/dest" "go\\.sum.*PIPELINE failure|PIPELINE failure.*go\\.sum"
gvins "govulncheck: no tools/govulncheck module at all is refused" "$gv/repo-nomod" "$gv/dest" "tools/govulncheck.*PIPELINE failure|PIPELINE failure.*tools/govulncheck"
gvins "govulncheck: a tools/govulncheck/vendor directory is refused (vendor mode does not check contents against go.sum), and nothing is installed" "$gv/repo-vendor" "$gv/dest" "vendor.*PIPELINE failure|PIPELINE failure.*vendor"
gvins "govulncheck: a failing build is a pipeline failure and installs nothing" "$gv/repo" "$gv/dest" "build.*PIPELINE failure|PIPELINE failure.*build" GV_BUILD_RC=1
gvins "govulncheck: a built binary that reports another version than the module pins is refused" "$gv/repo" "$gv/dest" "version.*PIPELINE failure|PIPELINE failure.*version" GV_REPORTS=v9.9.9
# the build runs in a CLOSED environment (env -i with the allowed names only): nothing of the caller's reaches go,
# not even a name the installer never heard of; the fake go recorded the environment of each call it got
gvins "govulncheck: hostile Go variables of the caller never reach go (build or list), exactly the allowed names do" \
  "$gv/repo" "$gv/dest" OK GOFIPS140=bad GOARM64=v9 CGO_FFLAGS=-x GOFLAGS=-x GOOS=plan9 GOROOT=/nonexistent
names=$(grep -vE '^## ' "$gv/gobin/.seenenv" | cut -d= -f1 | sort -u | tr '\n' ' ')
want="CGO_ENABLED GOCACHE GOENV GOMODCACHE GOPROXY GOTOOLCHAIN GOWORK HOME PATH TMPDIR "
if [ "$names" = "$want" ] &&
   ! grep -qE '^(GOFIPS140|GOARM64|CGO_FFLAGS|GOFLAGS|GOOS|GOROOT)=' "$gv/gobin/.seenenv"; then
  ok "govulncheck: go sees exactly HOME TMPDIR GOCACHE GOMODCACHE GOTOOLCHAIN GOPROXY CGO_ENABLED GOWORK GOENV PATH"
else bad "govulncheck: go saw: $names"; fi
if grep -q 'env -i' "$sut" && ! grep -qE '^[[:space:]]*\( *unset |unset GOFLAGS' "$sut"; then
  ok "govulncheck: the build is run with env -i, not an unset list"
else bad "govulncheck: the installer has no env -i, or still unsets a list of names"; fi
rm -f "$gv/dest/govulncheck"
# the version it checks the built binary against is the output of go list -m,
# run in tools/govulncheck in that environment
gvins "govulncheck: the version checked is what go list -m prints (v8.8.8 reported by the binary: accepted)" \
  "$gv/repo" "$gv/dest" OK GV_LIST_OUT=v8.8.8 GV_REPORTS=v8.8.8
if grep -q '^go list -m -f {{.Version}} golang.org/x/vuln \[pwd=govulncheck\]' "$work/gvlog" \
   && grep -q '^## go list -m' "$gv/gobin/.seenenv"; then
  ok "govulncheck: go list -m -f '{{.Version}}' golang.org/x/vuln ran in tools/govulncheck"
else bad "govulncheck: no go list -m call: $(head -3 "$work/gvlog")"; fi
awk '/^## go list/{f=1;next} /^## /{f=0} f' "$gv/gobin/.seenenv" |
  cut -d= -f1 | sort -u | tr '\n' ' ' > "$work/listnames"
if [ "$(cat "$work/listnames")" = "$want" ]; then ok "govulncheck: go list ran in the same closed environment"
else bad "govulncheck: go list saw: $(cat "$work/listnames")"; fi
rm -f "$gv/dest/govulncheck"
gvins "govulncheck: a binary that does not report go list's version is refused" "$gv/repo" "$gv/dest" \
  "version.*PIPELINE failure|PIPELINE failure.*version" GV_LIST_OUT=v8.8.8
gvins "govulncheck: a failing go list is a pipeline failure and installs nothing" "$gv/repo" "$gv/dest" \
  "PIPELINE failure" GV_LIST_RC=1
gvins "govulncheck: a go list that prints nothing is a pipeline failure and installs nothing" "$gv/repo" "$gv/dest" \
  "PIPELINE failure" GV_LIST_OUT=
if ! grep -qE 'while read|< *tools/govulncheck/go\.mod' "$sut"; then
  ok "govulncheck: the installer does not read go.mod by hand"
else bad "govulncheck: the installer still reads go.mod with a loop"; fi
# the pin is ONE version in two places (tools/govulncheck/go.mod and go.sum, which Dependabot bumps; ci.yml builds the tool through bin/install-scanner.sh): the
# equality is a test, so a bump of either one alone is red
gvpin_ok() { # gvpin_ok GOMOD GOSUM: the module pins golang.org/x/vuln at a version, go.sum holds its h1, no replace/exclude
  local gm=$1 gs=$2 pin
  [ -f "$gm" ] && [ -f "$gs" ] || return 1
  pin=$(sed -n 's/^[[:space:]]*golang.org\/x\/vuln \(v[0-9][0-9.]*\).*/\1/p' "$gm" | head -1)
  [[ "$pin" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  grep -q "golang.org/x/vuln $pin h1:" "$gs" && ! grep -Eq '^[[:space:]]*(replace|exclude|retract)\b' "$gm"
}
# the pin is ONE version, in tools/govulncheck (go.mod and go.sum, which Dependabot moves together); every workflow builds it through the installer, none names a version
if gvpin_ok "$root/tools/govulncheck/go.mod" "$root/tools/govulncheck/go.sum"; then
  ok "govulncheck: the module pins golang.org/x/vuln $GV_PIN with an h1 hash in go.sum, and has no replace or exclude"
else bad "govulncheck: tools/govulncheck is missing or does not pin a version with its h1 hash ($GV_PIN)"; fi
mkdir -p "$gv/eq"
sed 's/golang.org\/x\/vuln v[0-9.]*/golang.org\/x\/vuln v9.9.9/' "$root/tools/govulncheck/go.mod" > "$gv/eq/go.mod"
if ! gvpin_ok "$gv/eq/go.mod" "$root/tools/govulncheck/go.sum"; then ok "govulncheck: a go.mod bumped without its go.sum hash is red"
else bad "govulncheck: a bumped go.mod alone was accepted"; fi
sed "s/golang.org\/x\/vuln $GV_PIN h1:/golang.org\/x\/vuln v9.9.9 h1:/" "$root/tools/govulncheck/go.sum" > "$gv/eq/go.sum"
if ! gvpin_ok "$root/tools/govulncheck/go.mod" "$gv/eq/go.sum"; then ok "govulncheck: a go.mod whose go.sum holds no h1 for the pin is red"
else bad "govulncheck: a go.sum without the pin's hash was accepted"; fi
if ! grep -q 'govulncheck@v' "$root/.github/workflows/ci.yml"; then ok "govulncheck: ci.yml names no govulncheck version (the installer reads the module's pin)"
else bad "govulncheck: ci.yml names a govulncheck version of its own"; fi
if ! grep -Eq '\$\{(GOPROXY|GOFLAGS|GOTOOLCHAIN|GOSUMDB|GONOSUMDB|GOPRIVATE|GOWORK)' "$sut" && [ "$(grep -c 'GOPROXY=https://proxy.golang.org' "$sut")" = 1 ] && ! grep -q 'GOSUMDB=off' "$sut"; then
  ok "govulncheck: the proxy is one literal in the script, no Go environment variable is read from the caller, and the checksum database stays on"
else bad "govulncheck: the installer reads the Go environment from the caller, names another proxy or turns the checksum database off"; fi
echo "pass=$pass fail=$failn"
[ "$failn" = 0 ]
