#!/usr/bin/env python3
"""The notes of a generated patch tag (REQ-REL-009-AC8, AC14): `git cat-file tag` on stdin, the notes on stdout.
Exit 1: not a generated patch tag (an owner's release keeps the fixed release text). Exit 2: its notes hold a form
Markdown could hide text in (or a vendor or model name is redacted), the line named, nothing written."""
import re, sys


def _sep(*words):
    """An alternation of names in which - _ or . may split any two letters: open-ai, co_here and deep.seek are the same
    names."""
    return "|".join("[-_.]?".join(re.escape(c) for c in w) for w in words)


# A platform name that qualifies a model goes with it ("Google Gemini" leaves no "Google" behind).
# "Gemini-2.5" and "google gemini" match; "gem" does not
VENDOR = re.compile(r"(?i)((" + _sep("google", "microsoft", "amazon", "aws", "azure", "xai", "meta", "github")
                    + r"|x\.ai)\s+)?(chat[-_.\s]*gpt|"
                    + _sep("anthropic", "claude", "openai", "gpt", "codex", "gemini", "llama", "mistral", "mixtral",
                           "grok", "bedrock", "deepseek", "qwen", "copilot", "cohere", "bard", "sonnet", "opus",
                           "haiku", "xai")
                    + r")(?:[\w-]|\.(?=\w))*|\bo[1-9](-(mini|pro|preview))?\b")
# A company named alone is redacted wherever it stands, next to a hyphen or slash too ("AWS-reported").
# A camelCase boundary counts as a word boundary, an ordinary word does not.
# "providerGoogle.go" and "Me-ta" match; "laws" does not
_COMPANY = _sep("google", "microsoft", "amazon", "aws", "azure", "meta")
_BEFORE = r"(?:(?<![a-z0-9])|(?<=[a-z0-9])(?-i:(?=[A-Z])))"
_AFTER = r"(?-i:(?![a-z0-9]))"
VENDOR_ALONE = re.compile("(?i)" + _BEFORE + "(" + _COMPANY + ")" + _AFTER)
# only a wholly lowercase domain or module path stays readable:
# "github.com/aws/aws-sdk-go-v2" matches; "Google.com" does not
MODULE_PATH = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+(/[a-z0-9_.@~+-]+)*/?$")
MARKER = "(redacted)"
ESCAPED_MARKER = "\\(redacted\\)"                      # the marker after _clean_free escapes its line


def _alone(m, mark="<redacted>"):
    text, i, j = m.string, m.start(), m.end()
    while i > 0 and not text[i - 1].isspace() and text[i - 1] not in "([{\"'<,;":
        i -= 1
    while j < len(text) and not text[j].isspace() and text[j] not in ")]}\"'>,;":
        j += 1
    token = text[i:j].rstrip(".:")
    return m.group(0) if MODULE_PATH.match(token) else mark


def _clean(s):
    return VENDOR_ALONE.sub(_alone, VENDOR.sub("<redacted>", str(s)))


# one ASCII punctuation character, which CommonMark lets a backslash escape: "<" matches, "a" does not
ESC = re.compile(r"([!-/:-@\[-`{-~])")


def _prefix(line):
    """The '- ' of a bullet or the '#' run and space of a heading, which stay one when the line is escaped."""
    if line.startswith("- "):
        return "- "
    hashes = len(line) - len(line.lstrip("#"))
    return line[:hashes + 1] if 1 <= hashes <= 6 and line[hashes:hashes + 1] == " " else ""


def _clean_free(line):
    """A line cleaned for Markdown output. A line that then holds the marker has every punctuation character
    backslash-escaped, so no link, image, HTML or code span can take the marker into its syntax."""
    pre = _prefix(line)
    c = _clean(line[len(pre):]).replace("<redacted>", MARKER)
    return pre + (ESC.sub(r"\\\1", c) if MARKER in c else c)


def _clean_lines(s):
    """The text cleaned one line at a time, split at every line boundary str.splitlines() knows (LF, CR, VT, FF, NEL,
    LS ...) and written back with LF, so no redaction matches across a line break and merges two lines."""
    out = []
    for ln in str(s).splitlines(True):
        body = (ln.splitlines() or [""])[0]
        out.append(_clean_free(body) + ("\n" if len(body) < len(ln) else ""))
    return "".join(out)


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


def _no_dup_bullets(text, name):
    """Refuse two '- ' lines of one patch's notes that publish the same line. Lines are compared as published, so
    '- gpt' and '- claude' collide, and are named by their source line."""
    seen = {}
    for n, ln in enumerate(str(text).splitlines(), 1):
        c = _clean_free(ln)
        if PATCH_HEAD.match(c):
            seen = {}
        elif c.startswith("- "):
            k = c.rstrip()
            if k in seen:
                raise ValueError("%s:%d: %s:%d: two entries publish the same line" % (name, seen[k], name, n))
            seen[k] = n


# "## Title" and "#" match; "#tag" does not
ATX = re.compile(r"#{1,6}(?:[ \t]|$)")


def _refuse_continued_marker(text, name):
    """Refuse a cleaned line holding the marker that continues the line above it (neither a bullet nor a heading,
    right after a line that is neither blank nor a heading). A link title or destination opened on the line above can
    take such a line into its syntax, and escaping the line cannot stop that."""
    lines = str(text).splitlines()
    for n, ln in enumerate(lines):
        if _prefix(ln) or not (MARKER in ln or ESCAPED_MARKER in ln):
            continue
        prev = lines[n - 1] if n else ""
        if prev.strip() and not ATX.match(prev):
            raise ValueError("%s:%d: a line holding the marker continues the line above it (a construct spanning "
                             "lines could hide the marker)" % (name, n + 1))


# the first line is the reason the release manifest quotes, so it stays inside plain characters:
# "Patch release v0.3.1" matches; "## v0.3.1 - patch release" does not
PATCH_HEAD = re.compile(r"^Patch release (v\d+\.\d+\.\d+)$")

RELEASE_TAGGER = "fosterstack release <release@users.noreply.github.com>"


def tag_notes(raw):
    """The notes a generated patch tag carries (`git cat-file tag` output), or None for any other tag. The heading
    must name the tag itself; the signature block is dropped. A refused form on any line, or two bullets publishing
    the same line, raises ValueError naming the line of the tag message."""
    head, _, body = raw.partition("\n\n")
    tag = next((ln[4:] for ln in head.splitlines() if ln.startswith("tag ")), None)
    tagger = next((ln[7:] for ln in head.splitlines() if ln.startswith("tagger ")), "")
    cut = body.rfind(SIG_DELIM)                          # the signature is the last signature-shaped block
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
    _no_dup_bullets(body, "tag message")
    out = _clean_lines(body)
    _refuse_continued_marker(out, "tag message")
    return out


def main():
    try:
        t = tag_notes(sys.stdin.read())
    except ValueError as e:
        print("tag-notes: %s — no notes" % _clean(str(e)), file=sys.stderr)
        return 2
    if t is None:
        return 1
    sys.stdout.write(t)
    return 0


if __name__ == "__main__":
    if sys.argv[1:] != ["tag-notes"]:
        sys.exit("usage: patch-decide.py tag-notes < git-cat-file-tag-output")
    sys.exit(main())
