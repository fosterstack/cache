#!/usr/bin/env bash
# The first step of a hotfix tag in sign and publish: the tag object of TAG on COMMIT and the digest the release key
# signs.
#   bin/tag-sign-prepare.sh TAG COMMIT
set -euo pipefail
[ $# = 2 ] || { echo "tag-sign-prepare: usage: tag-sign-prepare.sh TAG COMMIT" >&2; exit 1; }
tagger='fosterstack release <release@users.noreply.github.com>'
mkdir -p tag-work
printf 'Patch release %s\n' "$1" > tag-work/notes.md
python3 -I bin/tag-sign.py prepare --tag "$1" --commit "$2" --notes tag-work/notes.md --tagger "$tagger" \
  --time "$(date -u +%s)" --object tag-work/tag.object --digest tag-work/tag.digest
