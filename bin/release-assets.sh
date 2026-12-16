#!/usr/bin/env bash
# Publish, back-merge job: creates the release as a draft, attaches release-upload/, compares the stored draft
# with it, and only then publishes. It never creates, moves or pushes a tag (--verify-tag).
set -euo pipefail
shopt -s nullglob
if [ -z "${GH_TOKEN:-}" ]; then echo "release-assets: GH_TOKEN is unset" >&2; exit 2; fi
rel="$RELEASE_TAG"
files=()
for f in release-upload/*.apk release-upload/*.json release-upload/*.txt release-upload/*.sha256 \
         release-upload/*.sig release-upload/*.bundle release-upload/*.gz; do
  files+=("$f")
done
if [ "${#files[@]}" = 0 ]; then echo "release-assets: nothing to attach" >&2; exit 1; fi
# A published release is done, so a re-run stops here without an error. A draft stops it with one: nothing is deleted.
state=$(gh release list --limit 1000 --json tagName,isDraft | jq -r --arg t "$rel" \
  '[.[] | select(.tagName == $t)] | if length == 0 then "none" elif .[0].isDraft then "draft" else "published" end')
[ "$state" != published ] || { echo "release-assets: $rel is already published"; exit 0; }
[ "$state" = none ] || { echo "release-assets: $rel has a draft: delete it by hand before a re-run" >&2; exit 1; }
[ -f release-notes.txt ] && [ ! -L release-notes.txt ] || {
  echo "release-assets: release-notes.txt, written by release-stage, is missing" >&2; exit 1
}
# a draft: nobody sees the release until what it stores has been compared with what was staged
gh release create "$rel" --draft --title "fscache $rel" --notes-file release-notes.txt --verify-tag
gh release upload "$rel" "${files[@]}"
rm -rf release-published
gh release download "$rel" -D release-published
python3 -I -B bin/release-gate.py --dir release-published --same-as release-upload
gh release edit "$rel" --draft=false
