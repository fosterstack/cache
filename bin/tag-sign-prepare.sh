#!/usr/bin/env bash
# The first step of a hotfix tag in sign and publish: the tag object of TAG on COMMIT and the digest the release key
# signs.
#   bin/tag-sign-prepare.sh TAG COMMIT
set -euo pipefail
[ $# = 2 ] || { echo "tag-sign-prepare: usage: tag-sign-prepare.sh TAG COMMIT" >&2; exit 1; }
tagger='fosterstack release <release@users.noreply.github.com>'
mkdir -p tag-work
# the notes: the first line, then CHANGELOG.md's entry for this version (the lines under "## TAG"), if there is one
{
  printf 'Patch release %s\n' "$1"
  on=0
  if [ -f CHANGELOG.md ] && [ ! -L CHANGELOG.md ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      case $line in
        "## "*) if [ "$line" = "## $1" ]; then on=1; else on=0; fi ;;
        *) if [ $on = 1 ]; then printf '%s\n' "$line"; fi ;;
      esac
    done < CHANGELOG.md
  fi
} > tag-work/notes.md
python3 -I bin/tag-sign.py prepare --tag "$1" --commit "$2" --notes tag-work/notes.md --tagger "$tagger" \
  --time "$(date -u +%s)" --object tag-work/tag.object --digest tag-work/tag.digest
# the reader of release-stage.sh, before anything signs: it reads a tag object that ends in a signature block, so the
# unsigned object is given a bare one; an entry it refuses stops the run before the tag exists
{ cat tag-work/tag.object; printf '%s\n' '-----BEGIN SSH SIGNATURE-----'; } |
  python3 -I -B bin/patch-decide.py tag-notes > /dev/null ||
  { echo "tag-sign-prepare: the CHANGELOG.md entry of $1 is refused" >&2; exit 1; }
