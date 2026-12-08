#!/usr/bin/env bash
# TRIAL (feature/one-build-both-chips, not for merge): can one amd64 job make the arm64 packages with no emulation?
#   trial-cross.sh cross    amd64 job: cross-compile fscache for linux/arm64 with the recipes' flags, into $OUT
#   trial-cross.sh try      amd64 job: run the real apk build for aarch64 here with the helper's host check lifted,
#                           and record what melange says and whether an emulator is registered
#   trial-cross.sh compare  the cross-built binaries against the ones inside the natively built arm64 apks
set -euo pipefail
OUT=${RUNNER_TEMP:-/tmp}/trial
mkdir -p "$OUT"
version=$(bash .github/scripts/version.sh)
version=${version%%-g*}
case $1 in
  cross)
    export GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOPROXY=off CGO_ENABLED=0 GOOS=linux GOARCH=arm64
    export GOPATH=/tmp/gopath GOCACHE=/tmp/gocache
    # the tag and the exclude file are the ones the apk build has just left, so Go stamps the same VCS fields
    go build -trimpath -o "$OUT/fscache" ./cmd/fscache
    GOFIPS140=v1.0.0 go build -trimpath -o "$OUT/fscache-fips" ./cmd/fscache
    for f in fscache fscache-fips; do go version -m "$OUT/$f" > "$OUT/$f.buildinfo.txt"; done
    go version > "$OUT/go-version.txt"
    git status --porcelain > "$OUT/git-status.txt" ;;
  try)
    {
      echo "== binfmt_misc registrations (an emulator would be listed) =="
      ls /proc/sys/fs/binfmt_misc/ || true
      echo "== qemu on PATH =="
      command -v qemu-aarch64 qemu-aarch64-static || echo none
      echo "== running an aarch64 program here =="
      GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o /tmp/arm64-probe ./cmd/fscache
      /tmp/arm64-probe --help 2>&1 | head -2 || true
    } > "$OUT/emulation.txt" 2>&1 || true
    sed -i 's/^    if arch != host:/    if False:/' bin/build-apk-helper.py
    sed -i 's/^    arch=\$(uname -m)/    arch=aarch64/' .github/scripts/build.sh
    git update-index --skip-worktree bin/build-apk-helper.py .github/scripts/build.sh
    rc=0
    bash .github/scripts/build.sh apk > "$OUT/melange-aarch64.log" 2>&1 || rc=$?
    echo "build.sh apk for aarch64 on this amd64 host: exit $rc" | tee -a "$OUT/melange-aarch64.log"
    ls -R out/aarch64 > "$OUT/aarch64-out.txt" 2>&1 || true ;;
  compare)
    : > "$OUT/result.md"
    for v in "" -fips; do
      apk=$(ls apk/aarch64/fscache$v-[0-9]*-r0.apk)
      python3 -I bin/apk-tool.py cat "$apk" usr/bin/fscache > "$OUT/native$v.bin"
      python3 -I bin/apk-tool.py cat "$apk" usr/share/fscache/buildinfo.txt > "$OUT/native$v.buildinfo.txt"
      cross=cross/fscache$v
      {
        echo "## variant: ${v:-standard} ($apk)"
        echo "native apk sha256: $(sha256sum "$apk" | cut -d' ' -f1)"
        echo "native fscache sha256: $(sha256sum "$OUT/native$v.bin" | cut -d' ' -f1)"
        echo "cross  fscache sha256: $(sha256sum "$cross" | cut -d' ' -f1)"
        if cmp -s "$OUT/native$v.bin" "$cross"; then echo "binary: SAME BYTES"; else
          echo "binary: DIFFERS, bytes that differ: $(cmp -l "$OUT/native$v.bin" "$cross" | wc -l)"; fi
        echo "buildinfo (go version -m), first line (the file name) left out, native against cross:"
        diff <(tail -n +2 "$OUT/native$v.buildinfo.txt") <(tail -n +2 "$cross.buildinfo.txt") && echo "  identical"
      } >> "$OUT/result.md" || true
    done
    cat "$OUT/result.md"
    cat "$OUT/result.md" >> "${GITHUB_STEP_SUMMARY:-/dev/null}" ;;
esac
