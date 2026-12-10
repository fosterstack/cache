#!/usr/bin/env bash
# Install melange or apko from its pinned release, verified against its sha256 before anything is unpacked.
#
#   install-build-tools.sh melange|apko [DEST]      DEST defaults to /usr/local/bin; the tool is installed as DEST/<tool>
#
# Each tool and arch has one literal download below: its version and sha256 on the first line, the release address
# after. To move a pin, change the version (in the address and in `pinned`) and the sha256 of each download of that tool
# together, from the release's checksums.txt.
# Exit codes: 0 installed | 1 download failed or sha256 mismatch (nothing installed) | 2 refused: unknown tool,
# unsupported architecture or operating system, bad arguments.
set -euo pipefail

die() { echo "install-build-tools.sh: $1" >&2; exit "${2:-2}"; }

tool=${1:-}; dest="${2:-/usr/local/bin}"
[ $# -le 2 ] || die "usage: install-build-tools.sh melange|apko [DEST]"
case $tool in
  melange|apko) ;;
  *) die "unknown tool '$tool' (melange or apko)";;
esac

[ "$(uname -s)" = Linux ] || die "unsupported operating system $(uname -s): the build tools are installed on Linux only"
case $(uname -m) in
  x86_64|amd64) arch=amd64;;
  aarch64|arm64) arch=arm64;;
  *) die "unsupported architecture $(uname -m) (x86_64 or aarch64)";;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp" || true' EXIT
pinned() { ver=$1; want=$2; file=${tool}_${ver}_linux_${arch}.tar.gz; }
case $tool-$arch in
  melange-amd64) pinned 0.61.2 9a78ee4bd5bd166b5d358b49249e0e6f25e10efede51cf407262218d8a65d78e
    curl -fsSL -o "$tmp/$file" \
      https://github.com/chainguard-dev/melange/releases/download/v0.61.2/melange_0.61.2_linux_amd64.tar.gz ||
      die "could not download $file" 1;;
  melange-arm64) pinned 0.61.2 5f880b955f2482452b901bda39add46548a747501363a65b9868fbb3c795927f
    curl -fsSL -o "$tmp/$file" \
      https://github.com/chainguard-dev/melange/releases/download/v0.61.2/melange_0.61.2_linux_arm64.tar.gz ||
      die "could not download $file" 1;;
  apko-amd64) pinned 1.4.6 bbe51cce228b70aef68f436da4fc11b5d235b06f8fc1d4c35b39116b86895271
    curl -fsSL -o "$tmp/$file" \
      https://github.com/chainguard-dev/apko/releases/download/v1.4.6/apko_1.4.6_linux_amd64.tar.gz ||
      die "could not download $file" 1;;
  apko-arm64) pinned 1.4.6 5a9344fa792fe1ab8454133233a34c044f15aafed03c6621880fb9a58e23674f
    curl -fsSL -o "$tmp/$file" \
      https://github.com/chainguard-dev/apko/releases/download/v1.4.6/apko_1.4.6_linux_arm64.tar.gz ||
      die "could not download $file" 1;;
esac

got=$(sha256sum "$tmp/$file" | cut -d' ' -f1)
[ "$got" = "$want" ] || die "sha256 mismatch for $file: got $got, the pin is $want; nothing installed" 1

mkdir -p "$tmp/x" "$dest"
tar -xzf "$tmp/$file" -C "$tmp/x"
bin=$(find "$tmp/x" -type f -name "$tool" | head -n 1)   # the release unpacks to <tool>_<version>_linux_<arch>/<tool>
[ -n "$bin" ] || die "$file has no $tool binary" 1
# literal destination names, so the action-pin checker can see which files a job overwrites
case $tool in
  melange) install -m 0755 "$bin" "$dest/melange";;
  apko) install -m 0755 "$bin" "$dest/apko";;
esac
echo "installed $tool $ver ($arch) to $dest/$tool"
