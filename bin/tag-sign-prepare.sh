#!/usr/bin/env bash
# The first step of sign-tag: the tag object the request asks for (its tag, commit, time and notes: the hotfix check wrote them) and the digest the release key signs.
set -euo pipefail
tag=$(cat tag-request/tag)
when=$(cat tag-request/time)
commit=$(cat tag-request/commit)
tagger='fosterstack release <release@users.noreply.github.com>'
python3 -I bin/tag-sign.py prepare --tag "$tag" --commit "$commit" --notes tag-request/notes.md --tagger "$tagger" --time "$when" --object tag-work/tag.object --digest tag-work/tag.digest
