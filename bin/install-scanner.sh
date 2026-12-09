#!/usr/bin/env bash
# Install one pinned tool: the download's SHA256 must equal the sum written here, so the exact bytes are verified.
# Any failure exits non-zero with a ::error:: naming a PIPELINE failure: the caller treats it as red, never clean.
# Usage: install-scanner.sh <grype|osv-scanner|inspector-sbomgen|docker-scout|cosign|witness|crane|govulncheck> [dest-dir]
# govulncheck is a Go module (golang/vuln publishes no release archives): it is built from tools/govulncheck,
# whose go.sum hashes are the pin, with the Go on PATH, and installed as <dest-dir>/govulncheck.
set -euo pipefail

TOOL="${1:-}"
DEST="${2:-/usr/local/bin}"

# Pinned versions.
GRYPE_VER=0.118.0
OSV_VER=2.6.0
SBOMGEN_VER=1.16.0
SCOUT_VER=1.26.0
# cosign signs the release provenance; its sums were checked against the release's own signatures (Oct 9 2026).
COSIGN_VER=3.1.3
# witness signs every Build and Rebuild step; its sums equal the release's checksums.txt and signatures (Oct 9 2026).
WITNESS_VER=0.12.0
# crane copies the exact image bytes by digest in Release; its sums equal the release's checksums.txt (Oct 11 2026).
# Its version is written only in the two literal release URLs of the crane arm: the pin scan names those URLs.

pipeline_fail() { echo "::error::scanner installer: $*  (PIPELINE failure - not a scan finding)" >&2; exit 1; }

case "$TOOL" in grype|osv-scanner|inspector-sbomgen|docker-scout|cosign|witness|crane|govulncheck) ;;
  *) pipeline_fail "unknown scanner '${TOOL}' (want grype|osv-scanner|inspector-sbomgen|docker-scout|\
cosign|witness|crane|govulncheck)" ;;
esac

arch="$(uname -m)"   # TEST-SUBST
case "$arch" in
  x86_64|amd64)
    A_GRYPE=linux_amd64; A_OSV=osv-scanner_linux_amd64; A_SBOMGEN=amd64; A_SCOUT=linux_amd64 ;;
  aarch64|arm64)
    A_GRYPE=linux_arm64; A_OSV=osv-scanner_linux_arm64; A_SBOMGEN=arm64; A_SCOUT=linux_arm64 ;;
  *) pipeline_fail "unsupported architecture: $arch" ;;
esac

# Repo-pinned SHA256s (arch-specific). Update alongside the version pins.
case "${TOOL}:${arch}" in
  grype:x86_64|grype:amd64) SUM=1d444c5e7360471815f7158f71935fcecc68a3c417d85c7344f770854300bba2 ;;
  grype:aarch64|grype:arm64) SUM=32aceeb8ee837244775fcb522372c8b3a47914986385f3148f4ee2c930482a84 ;;
  osv-scanner:x86_64|osv-scanner:amd64) SUM=ca69b3d3cd08f889a49dc0a383122f71cc528b83803671df5fd874d97485b108 ;;
  osv-scanner:aarch64|osv-scanner:arm64) SUM=2c71403eb443d05891c4f268c3ad771cf4f16e5443463fd7851ef8f454d3c7e4 ;;
  inspector-sbomgen:x86_64|inspector-sbomgen:amd64) SUM=2aff31bd5f7f426020a5cdda7a58aaebde72e7dae9bc78f687978ad19ef487b4 ;;
  inspector-sbomgen:aarch64|inspector-sbomgen:arm64) SUM=c0ee096fe6e25123b8420bdd09a14d0dbd15333c017825c6cc815ce68e465d0d ;;
  docker-scout:x86_64|docker-scout:amd64) SUM=47daa9ac442816316c65389f516b847146bb9f45e8d6afdcbb9ce835c4e138bd ;;
  docker-scout:aarch64|docker-scout:arm64) SUM=34282a50d6787eec46e44a377a1ed9e70342adf078135cca8617c9199852725c ;;
  cosign:x86_64|cosign:amd64) SUM=4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71 ;;
  cosign:aarch64|cosign:arm64) SUM=c5d324e091826b0d7a78eb16fef316450b4eb9aaec045611c08ba06f5e73220a ;;
  witness:x86_64|witness:amd64) SUM=543d05898731fe5b9c176443ec596a0242bd27f0b327d73aff60f6f7398b7dd0 ;;
  witness:aarch64|witness:arm64) SUM=3043bba438276c4c2b1afff7deb97cf1c0301c77515a4b1cff15549b378d2aaf ;;
  crane:x86_64|crane:amd64) SUM=0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0 ;;
  crane:aarch64|crane:arm64) SUM=898c0cff975f898a33e8c4580bdafb0e7c02c7faa33374e946762f97c4ab7110 ;;
  govulncheck:*) SUM="" ;;   # a module: pinned by go.sum (tools/govulncheck), not by the sum of a download
  *) pipeline_fail "no pinned checksum for ${TOOL} on ${arch}" ;;
esac

GRYPE_BASE=https://github.com/anchore/grype/releases/download   # TEST-SUBST
OSV_BASE=https://github.com/google/osv-scanner/releases/download   # TEST-SUBST
SBOMGEN_BASE=https://amazon-inspector-sbomgen.s3.amazonaws.com   # TEST-SUBST
SCOUT_BASE=https://github.com/docker/scout-cli/releases/download   # TEST-SUBST

tmp=$(mktemp -d)
trap 'chmod -R u+w "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT   # a Go module cache is read-only: it is writable again before it is removed

verify() { # file
  local got
  got=$(sha256sum "$1" | cut -d' ' -f1)
  [ "$got" = "$SUM" ] || pipeline_fail "${TOOL} checksum mismatch (got ${got}, pinned ${SUM}) - refusing to run an unverified scanner"
}

case "$TOOL" in
  grype)
    # runner lists read 2026-12-09 (ubuntu-24.04 20261129.29.1, ubuntu-24.04-arm 20261129.199.1): no grype
    url="${GRYPE_BASE}/v${GRYPE_VER}/grype_${GRYPE_VER}_${A_GRYPE}.tar.gz"
    curl -fsSL -o "$tmp/g.tgz" "$url" || pipeline_fail "download failed: $url"
    verify "$tmp/g.tgz"
    tar -xzf "$tmp/g.tgz" -C "$tmp" grype || pipeline_fail "extract failed for grype"
    install -m 0755 "$tmp/grype" "${DEST}/grype" || pipeline_fail "install failed for grype"
    "${DEST}/grype" version >/dev/null || pipeline_fail "grype does not run after install"
    ;;
  osv-scanner)
    # runner lists read 2026-12-09 (ubuntu-24.04 20261129.29.1, ubuntu-24.04-arm 20261129.199.1): no osv-scanner
    url="${OSV_BASE}/v${OSV_VER}/${A_OSV}"
    curl -fsSL -o "$tmp/osv-scanner" "$url" || pipeline_fail "download failed: $url"
    verify "$tmp/osv-scanner"
    install -m 0755 "$tmp/osv-scanner" "${DEST}/osv-scanner" || pipeline_fail "install failed for osv-scanner"
    "${DEST}/osv-scanner" --version >/dev/null || pipeline_fail "osv-scanner does not run after install"
    ;;
  inspector-sbomgen)
    # runner lists read 2026-12-09 (ubuntu-24.04 20261129.29.1, ubuntu-24.04-arm 20261129.199.1): no inspector-sbomgen
    url="${SBOMGEN_BASE}/${SBOMGEN_VER}/linux/${A_SBOMGEN}/inspector-sbomgen.zip"
    curl -fsSL -o "$tmp/s.zip" "$url" || pipeline_fail "download failed: $url"
    verify "$tmp/s.zip"
    unzip -q -j "$tmp/s.zip" "inspector-sbomgen-${SBOMGEN_VER}/linux/${A_SBOMGEN}/inspector-sbomgen" -d "$tmp" || pipeline_fail "extract failed for inspector-sbomgen"
    install -m 0755 "$tmp/inspector-sbomgen" "${DEST}/inspector-sbomgen" || pipeline_fail "install failed for inspector-sbomgen"
    "${DEST}/inspector-sbomgen" --version >/dev/null || pipeline_fail "inspector-sbomgen does not run after install"
    ;;
  docker-scout)
    # runner lists read 2026-12-09 (ubuntu-24.04 20261129.29.1, ubuntu-24.04-arm 20261129.199.1): no docker-scout
    # a Docker CLI plugin: installed as DEST/docker-scout; the caller links it into ~/.docker/cli-plugins
    url="${SCOUT_BASE}/v${SCOUT_VER}/docker-scout_${SCOUT_VER}_${A_SCOUT}.tar.gz"
    curl -fsSL -o "$tmp/d.tgz" "$url" || pipeline_fail "download failed: $url"
    verify "$tmp/d.tgz"
    tar -xzf "$tmp/d.tgz" -C "$tmp" docker-scout || pipeline_fail "extract failed for docker-scout"
    install -m 0755 "$tmp/docker-scout" "${DEST}/docker-scout" || pipeline_fail "install failed for docker-scout"
    "${DEST}/docker-scout" docker-cli-plugin-metadata >/dev/null || pipeline_fail "docker-scout does not run after install"
    ;;
  cosign)
    # runner lists read 2026-12-09 (ubuntu-24.04 20261129.29.1, ubuntu-24.04-arm 20261129.199.1): no cosign
    # the release URL names the pinned version literally: the pin scan names a download from its URL
    case "$arch" in
      x86_64|amd64) curl -fsSL -o "$tmp/cosign" "https://github.com/sigstore/cosign/releases/download/v3.1.3/cosign-linux-amd64" || pipeline_fail "download failed: cosign v${COSIGN_VER}" ;;
      *) curl -fsSL -o "$tmp/cosign" "https://github.com/sigstore/cosign/releases/download/v3.1.3/cosign-linux-arm64" || pipeline_fail "download failed: cosign v${COSIGN_VER}" ;;
    esac
    verify "$tmp/cosign"
    install -m 0755 "$tmp/cosign" "${DEST}/cosign" || pipeline_fail "install failed for cosign"
    "${DEST}/cosign" version >/dev/null || pipeline_fail "cosign does not run after install"
    ;;
  witness)
    # runner lists read 2026-12-09 (ubuntu-24.04 20261129.29.1, ubuntu-24.04-arm 20261129.199.1): no witness
    # the release URL names the pinned version literally: the pin scan names a download from its URL
    case "$arch" in
      x86_64|amd64) curl -fsSL -o "$tmp/w.tgz" "https://github.com/in-toto/witness/releases/download/v0.12.0/witness_0.12.0_linux_amd64.tar.gz" || pipeline_fail "download failed: witness v${WITNESS_VER}" ;;
      *) curl -fsSL -o "$tmp/w.tgz" "https://github.com/in-toto/witness/releases/download/v0.12.0/witness_0.12.0_linux_arm64.tar.gz" || pipeline_fail "download failed: witness v${WITNESS_VER}" ;;
    esac
    verify "$tmp/w.tgz"
    tar -xzf "$tmp/w.tgz" -C "$tmp" witness || pipeline_fail "extract failed for witness"
    install -m 0755 "$tmp/witness" "${DEST}/witness" || pipeline_fail "install failed for witness"
    "${DEST}/witness" version >/dev/null || pipeline_fail "the installed witness binary does not start"
    ;;
  govulncheck)
    # built from a module, so there is no runner list to compare; the Go on PATH builds it in a closed environment:
    # read-only modules (go.sum is the pin), a local toolchain, no cgo, no workspace, fresh caches, one proxy
    [ -f tools/govulncheck/go.mod ] || pipeline_fail "tools/govulncheck/go.mod is missing: it holds the govulncheck pin"
    [ -s tools/govulncheck/go.sum ] || pipeline_fail "tools/govulncheck/go.sum is missing: its h1 hashes are the govulncheck pin"
    [ ! -e tools/govulncheck/vendor ] || pipeline_fail "tools/govulncheck/vendor exists: vendor mode does not check contents against go.sum, so the build refuses it (go.sum's h1 hashes are the pin)"
    pin=""
    while read -r key val rest; do
      [ "$key" != require ] || { key=$val; val=${rest%% *}; }
      [ "$key" != golang.org/x/vuln ] || { pin=$val; break; }
    done < tools/govulncheck/go.mod
    mkdir -p "$tmp/home" "$tmp/gocache" "$tmp/gomod"
    # nothing Go-related from the caller's environment reaches the build: those names are unset, the pinned ones exported
    ( unset GOFLAGS GOROOT GOPATH GOPRIVATE GONOPROXY GONOSUMDB GONOSUMCHECK GOSUMDB GOINSECURE GOVCS GOEXPERIMENT GODEBUG GOCACHEPROG GOAUTH GOTOOLDIR GOBIN GOTMPDIR GOMODCACHEPROG GOOS GOARCH GOAMD64 GOARM GO386 GOMIPS GOPPC64 GORISCV64 GOWASM CC CXX CGO_CFLAGS CGO_CPPFLAGS CGO_CXXFLAGS CGO_LDFLAGS
      export HOME="$tmp/home" TMPDIR="$tmp" GOCACHE="$tmp/gocache" GOMODCACHE="$tmp/gomod" GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org CGO_ENABLED=0 GOWORK=off GOENV=off
      cd tools/govulncheck && go build -trimpath -o "$tmp/govulncheck" golang.org/x/vuln/cmd/govulncheck ) ||
      pipeline_fail "go build of govulncheck ${pin} failed"
    "$tmp/govulncheck" -version 2>/dev/null | grep -qx "Scanner: govulncheck@${pin}" || pipeline_fail "the built govulncheck does not report version ${pin} (the module's pin)"
    install -m 0755 "$tmp/govulncheck" "${DEST}/govulncheck" || pipeline_fail "install failed for govulncheck"
    ;;
  crane)
    # runner lists read 2026-12-09 (ubuntu-24.04 20261129.29.1, ubuntu-24.04-arm 20261129.199.1): no crane
    # skopeo 1.13.3 is on the runner but does not push a referrer manifest's subject (bin/release-sign.sh), crane does
    # each release asset is written out in full, with its version: the pin scan names a literal release URL
    case "$arch" in
      x86_64|amd64) curl -fsSL -o "$tmp/c.tgz" "https://github.com/google/go-containerregistry/releases/download/v0.22.1/go-containerregistry_Linux_x86_64.tar.gz" || pipeline_fail "download failed: crane v0.22.1" ;;
      *) curl -fsSL -o "$tmp/c.tgz" "https://github.com/google/go-containerregistry/releases/download/v0.22.1/go-containerregistry_Linux_arm64.tar.gz" || pipeline_fail "download failed: crane v0.22.1" ;;
    esac
    verify "$tmp/c.tgz"
    tar -xzf "$tmp/c.tgz" -C "$DEST" crane || pipeline_fail "extract failed for crane"
    "${DEST}/crane" version >/dev/null || pipeline_fail "the installed crane binary does not start"
    ;;
  *)
    pipeline_fail "unknown scanner '${TOOL}' (want grype|osv-scanner|inspector-sbomgen|docker-scout|\
cosign|witness|crane|govulncheck)"
    ;;
esac
echo "installed ${TOOL} (pinned, checksum-verified) to ${DEST}"
