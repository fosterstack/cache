#!/usr/bin/env python3
"""The notes of a generated patch tag (REQ-REL-009-AC8, AC14): `git cat-file tag` on stdin, the notes on stdout.
Exit 1: not a generated patch tag (an owner's release keeps the fixed release text). Exit 2: its notes hold a form
Markdown could hide text in (or a vendor or model name is redacted), the line named, nothing written.
The patch decider that once lived here is gone with the release.yml patch path (REQ-REL-017); the hotfix flow replaces it."""
import html, re, sys

def _sep(*words):
    """An alternation of names in which - _ or . may split any two letters: open-ai, co_here, deep.seek are the same
    names (Sonnet #159 r2, BLOCKER-1)."""
    return "|".join("[-_.]?".join(re.escape(c) for c in w) for w in words)


# no vendor or model names in public text (row 48; Codex #158 r1, B06: the wider set)
# A platform name that qualifies a model goes with it (Codex #158 phase-2 r2, B06: "Google Gemini" left "Google").
VENDOR = re.compile(r"(?i)((" + _sep("google", "microsoft", "amazon", "aws", "azure", "xai", "meta", "github")
                    + r"|x\.ai)\s+)?(chat[-_.\s]*gpt|"
                    + _sep("anthropic", "claude", "openai", "gpt", "codex", "gemini", "llama", "mistral", "mixtral", "grok",
                           "bedrock", "deepseek", "qwen", "copilot", "cohere", "bard", "sonnet", "opus", "haiku", "xai")
                    + r")(?:[\w-]|\.(?=\w))*|\bo[1-9](-(mini|pro|preview))?\b")
# a vendor named alone (Sonnet #158 r3: rule 5 forbids vendor OR model names) is redacted wherever it stands, next to a
# hyphen or slash too (Sonnet #158 r3b, NEW-BLOCKER-2: "AWS-reported", "Google/Microsoft"); fail closed — only a whole token
# that is a wholly lowercase domain or module path stays readable (google.golang.org/protobuf, github.com/aws/aws-sdk-go-v2);
# a camelCase boundary counts as a word boundary (Codex #159 r1, B5: providerGoogle.go), an ordinary word (laws) does not;
# Meta too, with the separators every name takes (Codex #158 phase-2 r3, NEW-BLOCKER-4: Me-ta, providerMeta.go)
VENDOR_ALONE = re.compile(r"(?i)(?:(?<![a-z0-9])|(?<=[a-z0-9])(?-i:(?=[A-Z])))("
                          + _sep("google", "microsoft", "amazon", "aws", "azure", "meta") + r")(?-i:(?![a-z0-9]))")
MODULE_PATH = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+(/[a-z0-9_.@~+-]+)*/?$")   # every part lowercase (Sonnet r3c, NEW-BLOCKER-3)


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


def _visible(s):
    """Markdown output (notes, changelog, tag notes): the redaction marker as visible text — "<redacted>" parses as an
    HTML tag and renders as nothing (Codex #300 r4, B low). Lines only: a VEX value is never converted (_lit; Codex #300
    b11, B item 2: a value holding a marker form is refused, _marker_form)"""
    return s.replace("<redacted>", "(redacted)")


PUNCT = r"!-/:-@\[-`{-~"                         # every ASCII punctuation character (CommonMark: each may be escaped)
# one punctuation character, to be backslash-escaped
ESC = re.compile(r"([%s])" % PUNCT)
# "a\\<b" matches (every punctuation character escaped); "a<b" does not
ESCAPED = re.compile(r"(?:\\[%s]|[^%s])*\Z" % (PUNCT, PUNCT))
# "\\<" matches, giving "<"
UNESC = re.compile(r"\\([%s])" % PUNCT)
MARKS = ("(redacted)", "\\(redacted\\)")         # the marker as the notes print it, and as it renders after one escape
FREE_PRE = re.compile(r"- |#{1,6} ")             # a bullet or an ATX heading stays one

# "\\u0041" and "\\n" match
JSON_ESC = re.compile(r'\\(?:u([0-9A-Fa-f]{4})|(["\\/bfnrt]))')
JSON_CHAR = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def _json_body(s):
    """s read once as the body of a JSON string (the printer's quoted form): \\uXXXX and the two-character escapes"""
    return JSON_ESC.sub(lambda m: chr(int(m.group(1), 16)) if m.group(1) else JSON_CHAR[m.group(2)], s)


def _readings(s):
    """the one definition of the readings of a string (advisor (c), Codex #300 b13: the readers recognise exactly what the
    refusal refuses): as written, with the Markdown backslash escapes undone once, as a JSON string body, with its HTML
    character references decoded. _marker_form searches all four; _marked (the readers) uses the first two; each alone, once"""
    return (s, UNESC.sub(r"\1", s), _json_body(s), html.unescape(s))


def _marked(s):
    """s holds the marker, as written or read unescaped once (Codex #300 r8: the historical forms are cut back, advisor
    step 5: no published text ever held '<redacted>' or another form, and a source holding '<' before a letter is refused,
    REQ-REL-009-AC14; 'notredacted' is not the marker, r7 A medium)"""
    return any(m in t for m in MARKS for t in _readings(s)[:2])


def _own_form(body):
    """body is a line this printer wrote: every punctuation character escaped, and the marker in it, the line read ONCE
    (a second unescape would recognise a spelling the refusal does not cover; advisor (c), Codex #300 b13)"""
    return bool("\\" in body and ESCAPED.match(body) and _marked(body))


def _clean_free(line):
    """one line of free text (a fix line, a behavior entry, a VEX line, any line of a tag's own text) for
    Markdown output: the escape-whole-line rule (Codex #300 r5, A R4-4 / B F3; r8, advisor step 5). A line whose cleaned
    text holds the marker is written with every ASCII punctuation character backslash-escaped, the marker '\\(redacted\\)':
    no link, image, HTML, code span or other construct can take it into its syntax; any other line is _clean's output
    unchanged. A line already in that escaped form that holds the marker is read unescaped, cleaned and escaped again, so
    cleaning twice changes nothing; a line without the marker is never read as escaped ('google\\.com' is redacted as
    before round 5; r6, A (d) / B F6). A leading '- ' bullet or an ATX heading's '#... ' stays one."""
    m = FREE_PRE.match(line)
    pre = m.group(0) if m else ""
    body = line[len(pre):]
    own = _own_form(body)                       # this function's own form
    raw = UNESC.sub(r"\1", body) if own else body
    c = _visible(_clean(raw))
    return pre + (ESC.sub(r"\\\1", c) if _marked(c) else c)


def _clean_lines(s):
    """the notes text cleaned one line at a time, split at every line boundary str.splitlines() knows (LF, CR, CRLF, VT,
    FF, FS, GS, RS, NEL, LS, PS), each written back as LF: no redaction ever matches across a line break and merges two
    lines (Codex #300 r3 B1; r4 A R3-4, B low). Every line, a VEX line too, is written by _clean_free, the one function
    notes() prints each line with: the notes' own lines read back unchanged (advisor decision Oct 11: no VEX exemption)."""
    parts = str(s).splitlines(True)
    out = []
    for ln in parts:
        body = (ln.splitlines() or [""])[0]
        out.append(_clean_free(body) + ("\n" if len(body) < len(ln) else ""))
    return "".join(out)


# REQ-REL-009-AC14 (advisor step 5, Oct 11; owner rule 5): the notes sources are refused outright, never decoded, escaped or
# rewritten, when a line holds one of these forms. The reference-definition shape is read after any list or quote markers
# and indentation (a definition can open inside a list item, '-  [x]: /u', or after an item that starts blank,
# '-\n    [x]: /u'), and a '[' label left open at the line end is refused too (a label may span lines): wider than
# CommonMark, fail closed. 'Letter' after '<' is any Unicode letter (str.isalpha).
# "[a]: x" and "> - [a]:" match (a link reference definition, in a quote or list); "a [b]" does not
REFDEF = re.compile(r"(?:[ \t]*(?:>|(?:[-+*]|\d{1,9}[.)])(?=[ \t]|$)))*[ \t]*\[(?:[^\]\\]|\\.)*(?:\]:|$)")
# "&amp;", "&#105;" and "&#x69;" match; "a & b" does not
CHARREF = re.compile(r"&(?:#[0-9]+|#[xX][0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]*);")
SIG_DELIM = "-----BEGIN "


def _refused_form(line):
    """why REQ-REL-009-AC14 refuses this line, or None"""
    line = str(line)
    if any(c == "<" and i + 1 < len(line) and (line[i + 1] in "/!?" or line[i + 1].isalpha()) for i, c in enumerate(line)):
        return "'<' before a letter, '/', '!' or '?'"
    if REFDEF.match(line):
        return "the shape of a link reference definition"
    if CHARREF.search(line):
        return "a character reference"
    if SIG_DELIM in line:
        return "the signature delimiter '-----BEGIN '"
    return None


def _refuse_text(text, name):
    """refuse (ValueError naming name:line) a text any line of which holds a refused form: every line, a line of a
    '### VEX' section too (advisor decision Oct 11: no VEX exemption; _lit prints no refused form in a VEX line)"""
    for n, ln in enumerate(str(text).splitlines(), 1):
        why = _refused_form(ln)
        if why:
            raise ValueError("%s:%d: %s" % (name, n, why))


def _no_dup_bullets(text, name):
    """refuse (ValueError naming both name:line) two '- ' lines of one release block (from one '## ' heading or generated first line to the next)
    that publish the same line, trailing whitespace ignored (REQ-REL-009-AC14 (5) in the readers: a tag's notes, the
    changelog's notes, the history; Codex #300 r9, B 4). Each line is compared as it is published, cleaned by _clean_free
    ('- gpt' and '- claude' publish the same line; so do a marker line and its escaped spelling: Codex #300 r10, A medium /
    B 2), and named by its source line; the raw lines are checked for the refused forms by _refuse_text. The same line in
    two release blocks is a repetition across releases, not a collision."""
    seen = {}
    for n, ln in enumerate(str(text).splitlines(), 1):
        c = _clean_free(ln)                 # the line as published: compared cleaned, named by its source line (r10, A / B 2)
        if c.startswith("## ") or PATCH_HEAD.match(c):      # a patch's notes open with "Patch release vX.Y.Z"
            seen = {}
        elif c.startswith("- "):
            k = c.rstrip()
            if k in seen:
                raise ValueError("%s:%d: %s:%d: two entries publish the same line" % (name, seen[k], name, n))
            seen[k] = n


# "## Title" and "#" match; "#tag" does not
ATX = re.compile(r"#{1,6}(?:[ \t]|$)")


def _refuse_continued_marker(text, name):
    """refuse (ValueError naming name:line) a cleaned text in which a free-text line holding the marker continues the line
    above it — not a '- ' bullet or a heading, and right after a line that is neither blank nor a heading. Only a line
    that starts a block shows the marker as text: a link title, link destination or any other construct opened on the line
    above can take a continuation line into its syntax, and escaping that line cannot stop it (Codex #300 r8, B F5); a
    bullet or heading interrupts any paragraph, and no inline construct crosses a blank line. Refused, never rewritten."""
    lines = str(text).splitlines()
    for n, ln in enumerate(lines):
        if FREE_PRE.match(ln) or not _marked(ln):
            continue
        prev = lines[n - 1] if n else ""
        if prev.strip() and not ATX.match(prev):
            raise ValueError("%s:%d: a line holding the marker continues the line above it (a construct spanning lines could "
                             "hide the marker)" % (name, n + 1))


# the first line is the reason the release manifest quotes, so it stays inside plain
# characters: "Patch release v0.3.1" matches; the old "## v0.3.1 — patch release" does not
PATCH_HEAD = re.compile(r"^Patch release (v\d+\.\d+\.\d+)$")

RELEASE_TAGGER = "fosterstack release <release@users.noreply.github.com>"   # decide's git identity (release.yml)


def tag_notes(raw):
    """AC8: the notes a generated patch tag carries (`git cat-file tag` output), or None for any other tag (an owner's
    release keeps the fixed release text). The heading must name the tag itself; the signature block is dropped. A
    generated tag's notes holding a refused form on any line, or two bullets of one release block publishing the same
    line, are refused (ValueError naming the line of the
    tag message; REQ-REL-009-AC14, advisor step 5: tag-notes exits 2 like notes and changelog)."""
    head, _, body = raw.partition("\n\n")
    tag = next((ln[4:] for ln in head.splitlines() if ln.startswith("tag ")), None)
    tagger = next((ln[7:] for ln in head.splitlines() if ln.startswith("tagger ")), "")
    # the signature is the LAST signature-shaped block (Sonnet #159 r2b); everything before it is the notes region
    cut = body.rfind(SIG_DELIM)
    if cut < 0:
        return None
    body, sig = body[:cut], body[cut + len(SIG_DELIM):]
    # only the release workflow's own patch tag: its tagger and the release key's SSH signature (an x509 or PGP block
    # is no generated tag) and never carries notes, whatever its message (Sonnet #159 r2, BLOCKER-1)
    if not tagger.startswith(RELEASE_TAGGER + " ") or not sig.startswith("SSH SIGNATURE-----"):
        return None
    # the generated heading ends in LF and nothing else: CR, CRLF, VT, FF, FS, GS, RS, NEL, LS or PS after it is refused
    # (as in round 3; Codex #300 r5, B low)
    head_, lf_, _ = body.partition("\n")
    m = PATCH_HEAD.fullmatch(head_) if lf_ else None
    if not (m and m.group(1) == tag):
        return None
    # a generated patch tag from here. Exactly one signature-shaped block, genuinely last (Codex #159 fresh r2d): a
    # '-----BEGIN ' anywhere in the notes region — a second block, before or after a real one, or a delimiter in a note
    # line — is refused with the line named (exit 2, as notes and changelog; Codex #300 r8, A (c) / B F4), never read
    _refuse_text(body, "tag message")
    _no_dup_bullets(body, "tag message")
    out = _clean_lines(body)
    _refuse_continued_marker(out, "tag message")
    return out


def main():
    try:
        t = tag_notes(sys.stdin.read())
    except ValueError as e:             # a generated patch tag's notes holding a refused form (REQ-REL-009-AC14)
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
