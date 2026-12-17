#!/usr/bin/env python3
"""The notes of an unsigned patch tag (REQ-REL-018-AC17): `git cat-file tag` on stdin, its message on stdout.
Exit 1: a signed tag or no tag (a minor or major release keeps the fixed release text). Exit 2: the message holds a
form Markdown could hide text in, the line named, nothing written."""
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
    return None


def _refuse_text(text, name):
    for n, ln in enumerate(str(text).splitlines(), 1):
        why = _refused_form(ln)
        if why:
            raise ValueError("%s:%d: %s" % (name, n, why))



def tag_notes(raw):
    """The message of an unsigned annotated tag (`git cat-file tag` output), or None for a signed tag or no tag. A
    refused form on any line raises ValueError naming the line of the tag message."""
    head, _, body = raw.partition("\n\n")
    if not head.startswith("object ") or SIG_DELIM in body or not body.strip():
        return None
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
        sys.exit("usage: tag-notes.py tag-notes < git-cat-file-tag-output")
    sys.exit(main())
