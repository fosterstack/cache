#!/usr/bin/env python3
"""The notes of a generated patch tag (REQ-REL-009-AC8, AC14): `git cat-file tag` on stdin, the notes on stdout.
Exit 1: not a generated patch tag (an owner's release keeps the fixed release text). Exit 2: its notes hold a form
Markdown could hide text in, the line named, nothing written."""
import re, sys


# REQ-REL-009-AC14: a line holding one of these forms is refused outright, never decoded, escaped or rewritten.
# A link reference definition is read after any list or quote markers, and a '[' label left open at the line end is
# refused too, since a label may span lines: wider than CommonMark, fail closed.
# "[a]: x" and "> - [a]:" match; "a [b]" does not
REFDEF = re.compile(r"(?:[ \t]*(?:>|(?:[-+*]|\d{1,9}[.)])(?=[ \t]|$)))*[ \t]*\[(?:[^\]\\]|\\.)*(?:\]:|$)")
# "&amp;", "&#105;" and "&#x69;" match; "a & b" does not
CHARREF = re.compile(r"&(?:#[0-9]+|#[xX][0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]*);")
SIG_DELIM = "-----BEGIN "


def _refused_form(line):
    """Why REQ-REL-009-AC14 refuses this line, or None."""
    line = str(line)
    if any(c == "<" and i + 1 < len(line) and (line[i + 1] in "/!?" or line[i + 1].isalpha())
           for i, c in enumerate(line)):
        return "'<' before a letter, '/', '!' or '?'"
    if REFDEF.match(line):
        return "the shape of a link reference definition"
    if CHARREF.search(line):
        return "a character reference"
    if SIG_DELIM in line:
        return "the signature delimiter '-----BEGIN '"
    return None


def _refuse_text(text, name):
    for n, ln in enumerate(str(text).splitlines(), 1):
        why = _refused_form(ln)
        if why:
            raise ValueError("%s:%d: %s" % (name, n, why))



# the first line is the reason the release manifest quotes, so it stays inside plain characters:
# "Patch release v0.3.1" matches; "## v0.3.1 - patch release" does not
PATCH_HEAD = re.compile(r"^Patch release (v\d+\.\d+\.\d+)$")

RELEASE_TAGGER = "fosterstack release <release@users.noreply.github.com>"



def tag_notes(raw):
    """The notes a generated patch tag carries (`git cat-file tag` output), or None for any other tag. The heading
    must name the tag itself; the signature block is dropped. A refused form on any line raises ValueError naming
    the line of the tag message."""
    head, _, body = raw.partition("\n\n")
    tag = next((ln[4:] for ln in head.splitlines() if ln.startswith("tag ")), None)
    tagger = next((ln[7:] for ln in head.splitlines() if ln.startswith("tagger ")), "")
    cut = body.rfind(SIG_DELIM)
    if cut < 0:
        return None
    body, sig = body[:cut], body[cut + len(SIG_DELIM):]
    # only the release workflow's own tag: its tagger, and the release key's SSH signature (an x509 or PGP block
    # is no generated tag)
    if not tagger.startswith(RELEASE_TAGGER + " ") or not sig.startswith("SSH SIGNATURE-----"):
        return None
    # the generated heading ends in LF and nothing else: any other line break after it is refused
    head_, lf_, _ = body.partition("\n")
    m = PATCH_HEAD.fullmatch(head_) if lf_ else None
    if not (m and m.group(1) == tag):
        return None
    # a '-----BEGIN ' left in the notes (a second block, or a delimiter in a note line) is refused, never read
    _refuse_text(body, "tag message")
    return body


def main():
    try:
        t = tag_notes(sys.stdin.read())
    except ValueError as e:
        print("tag-notes: %s — no notes" % e, file=sys.stderr)
        return 2
    if t is None:
        return 1
    sys.stdout.write(t)
    return 0


if __name__ == "__main__":
    if sys.argv[1:] != ["tag-notes"]:
        sys.exit("usage: patch-decide.py tag-notes < git-cat-file-tag-output")
    sys.exit(main())
