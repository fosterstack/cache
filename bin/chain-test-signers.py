"""Shared by bin/chain-sign-wiring-test.sh and bin/chain-records-test.sh (test infrastructure, not product code).
The ONE table of signing tools (bin/chain-test-signers.json) with the direct-signer-call finder, so the two judges cannot
disagree about what a signer is (REQ-CHAIN-001-AC1, REQ-CHAIN-003-AC3). A direct call is found in comment-stripped text.
`prov` is: never | always | if:<regex on the command context> | unless:<regex> | fn:<resolver> (witness_run |
actions_attest | cosign_attest | sign_blob: look at the whole command, FAIL CLOSED when the type or attestor list cannot be
read literally). A trailing `# ...` goes only when the quotes before it are balanced on that line (`echo "step #1"; cosign
sign` keeps its signer). The rest is what the records judge needs: the duplicate-refusing loaders, the file discovery and the
list of scripts in .github/policy/chain-scripts.json."""
import bisect, codecs
import json, os, re, shlex

def jload(path):
    """json.load that REFUSES a repeated object key at any depth (round 1 (6)): a plain reader keeps only the last of two equal keys, so the
    judged value need not be the one a reviewer read. ValueError names the file and the key. The ONE loader of the policy JSON files."""
    def hook(pairs):
        d = {}
        for k, v in pairs:
            if k in d: raise ValueError("%s: duplicate key %r (a JSON reader keeps only one of them)" % (path, k))
            d[k] = v
        return d
    with open(path) as fh:
        return json.load(fh, object_pairs_hook=hook)

def read_script(path):
    """The text of a listed script with CR and LF kept exactly (no universal-newline translation: a CR is refused by scan_script)."""
    with open(path, "rb") as fh:
        return fh.read().decode("utf-8", "replace")

def load_table(path=None):
    return jload(path or os.environ["CHAIN_SIGNER_TABLE"])["signers"]

def strip_line(l):
    if l.lstrip().startswith("#"):
        return ""
    sq = dq = esc = prev_ws = False
    for i, ch in enumerate(l):
        if esc: esc = False; prev_ws = False; continue         # round 3 (8): a backslash outside single quotes escapes the next character
        if ch == "\\" and not sq: esc = True; prev_ws = False; continue
        if ch == "'" and not dq: sq = not sq
        elif ch == '"' and not sq: dq = not dq
        elif ch == "#" and not sq and not dq and i > 0 and prev_ws:
            return l[:i]
        prev_ws = ch.isspace()
    return l                                  # unbalanced quotes: do not guess where a comment starts

HEREDOC_WORD = re.compile(r"[ \t]*(?:'([A-Za-z_][A-Za-z0-9_]*)'|\"([A-Za-z_][A-Za-z0-9_]*)\"|\\([A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*))(?=[ \t;&|<>)]|$)")

def prev_ok(l, i, ch):
    """A shell word starts at i with ch c or e and ends at a blank, ; & | ) or the end (so `case` and `esac` are words, not parts of one)."""
    if ch == "c": return l[i:i + 4] == "case" and l[i + 4:i + 5] in (" ", "\t")
    if ch == "e": return l[i:i + 4] == "esac" and l[i + 4:i + 5] in ("", " ", "\t", ";", "&", "|", ")")
    return False


def boundary_scan(raw):
    """True when a $ < > is separated from a following ( or { only by quote or escape characters or by expansions of any form (they may be empty), or when an expansion is left unterminated or its closing delimiter is uncertain. A separate pass from shell_scan on purpose: it adds refusals and cannot loosen the data and compound checks. Walks the line with a stack of open expansions ($name, $1 $@ $* $# $? $! $$ $-, ${...} (only a nested ${ nests; a bare { or ) is literal), $(...) (a bare ( nests), $((...)), $[...]); each level holds one small state (0 nothing, 1 a $ < > just seen, 2 a $ < > then gaps), so the scan is linear; an expansion is ONE gap in its parent; quotes inside an expansion open their own context; a # or a case inside $(...) is uncertain; a backtick substitution is one gap whose inside is scanned on its own."""
    q, i, dollar = None, 0, -2
    ansi = False
    stack, st = [], [0]
    gap = False
    def put(ch):
        nonlocal gap
        if ch in "({" and st[-1] == 2: gap = True
        st[-1] = 1 if ch in "$<>" else 0
    def gaptok():
        st[-1] = 2 if st[-1] in (1, 2) else 0
    while i < len(raw):
        c = raw[i]
        if q is None and not stack and c in " \t":
            st[0] = 0; i += 1; continue
        if c == "\\" and (q != "'" or ansi) and i + 1 < len(raw):
            put(raw[i + 1]); i += 2; continue
        if q != "'" and c == "`":
            j = i + 1
            while j < len(raw) and raw[j] != "`":
                j += 2 if raw[j] == "\\" else 1
            if j >= len(raw): gap = True; i += 1; continue
            if boundary_scan(raw[i + 1:j]): gap = True
            gaptok(); i = j + 1; continue
        if q != "'" and c == "$":
            two = raw[i:i + 2]
            if two == "$$" and raw[i + 2:i + 3] in ("(", "{", "["): gap = True
            if two in ("${", "$(", "$["):
                stack.append(({"${": "}", "$(": ")", "$[": "]"}[two], q, ansi)); st.append(0); q = None; ansi = False; i += 2; continue
            m = re.match(r"\$(?:[0-9@*#?!$-]|[A-Za-z_][A-Za-z0-9_]*)", raw[i:])
            if m:
                gaptok(); i += m.end(); continue
        if q is None and stack:
            top = stack[-1][0]
            if c == top:
                _, q, ansi = stack.pop(); st.pop(); gaptok(); i += 1; continue
            if top == ")" and c == "(":
                if st[-1] == 2: gap = True
                stack.append((")", q, ansi)); st.append(0); i += 1; continue
            if top == ")" and c == "#":
                gap = True
            if top == ")" and raw.startswith("case", i) and (i == 0 or not (raw[i - 1].isalnum() or raw[i - 1] == "_")) and raw[i + 4:i + 5] in (" ", "\t"):
                gap = True
            if top == "]" and c == "[":
                stack.append(("]", q, ansi)); st.append(0); i += 1; continue
        if c == "$": dollar = i
        if q is None and c in "\"'":
            q = c; ansi = (c == "'" and dollar == i - 1)
        elif q == c:
            q = None; ansi = False
        else:
            put(c)
        i += 1
    if stack: gap = True
    return gap


OPENER = {"sq": "'", "dq": '"', "ansi": "$'", "cmd": "$(", "brace": "${", "bt": "`", "arith": "$((", "brk": "$["}

def strip_lines(lines, base=None, closers=None):
    """([code line], [error]) for the physical lines of a shell text, read as bash reads them (REQ-CHAIN-001-AC1, REQ-CHAIN-003-AC3). A stack of open
    contexts is carried across lines: a single quote, a double quote, an ANSI-C $'..', $( ), $(( )), ${ }, $[ ], a backtick pair and a ( ) group; inside
    $( ), a backtick pair and a ( ) group the text is read as shell again. A heredoc body is data and opens no quote. A heredoc is started only by a <<
    in plain shell text (not in a quote, ${ }, $(( )) or $[ ]) that names a plain delimiter (a word, or one in '..', "..", or after a backslash).
    A line that begins inside a quote, ${ }, $(( )) or $[ ] is kept whole (it is never read as a comment) and a `#` line there is an error. Errors
    (fail closed: what the check cannot read is refused, never guessed): a context or a heredoc still open at the end, a << inside $(( )) or $[ ], a <<
    whose delimiter is not plain, a heredoc started on a line that leaves a quote open, a single quote inside a ${ } that is inside double quotes."""
    out, errs = [], []
    st, hd = ([base] if base else []), None                                  # st = open contexts (innermost last); hd = [(delimiter, tab-indented, quoted)] still to be read inside a heredoc body
    DATA = ("sq", "dq", "ansi", "brace", "arith", "brk")
    asub = []                                          # context depth (len(st)) of each open [ of an ASSIGNMENT subscript; open [ of an ASSIGNMENT subscript NAME[ ... ]=: bash reads it across newlines and starts no comment in it
    cont = base == "hb"                                       # the previous line ends in a backslash: bash joins this line to it
    for n, l in enumerate(lines):
        if hd is not None:
            if hd[0][2]: out.append(strip_line(l))                           # a quoted delimiter: the body is data
            else:                                                            # an unquoted body still runs $( ) and backticks, # or no #: keep it whole, and refuse what runs on past the line
                out.append(l)
                if re.search(r"\$\{(?:[ \t|]|$)", l) and closers is not None: closers.append(("funsub", n))     # bash 5.3 ${ cmd; } runs in an unquoted body too
                if re.search(r"\$\(|\$\{|`", l) and re.search(r"['\"]", l) and closers is not None: closers.append(("hd", n))   # DEFAULT DENY: in an unquoted body bash reads ' and " as plain text outside a substitution and as quotes inside it; the reader cannot tell which a line means
                if strip_lines([l], "hb")[1] or re.search(r"(?<!\\)(?:\\\\)*\\$", l):
                    errs.append("line %d: an unquoted heredoc body line that opens a substitution it does not close, or ends in a backslash, is not resolved" % (n + 1))
            if (l.lstrip("\t") if hd[0][1] else l) == hd[0][0]: hd = hd[1:] or None
            continue
        if cont: pass                                  # a joined line: a # at its start is inside a word, and the line is kept whole
        elif st and st[-1] in DATA + ("bt",) and l.lstrip().startswith("#"):
            errs.append("line %d: a # line inside a quote or ${ } that is still open from an earlier line (bash reads it as part of the word, not as a comment)" % (n + 1))
        elif asub and l.lstrip().startswith("#"):
            if closers is not None: closers.append(("asub", n))                  # a # line inside an open assignment subscript is no comment (kept as code, refused)
        elif not (st and st[-1] in DATA + ("bt",)) and l.lstrip().startswith("#"):
            out.append(""); continue
        esc = prev_ws = False
        cut = skip = None
        start_st = list(st); minlen = len(st)          # the contexts carried into this line; the fewest still open during it
        pend = []                                      # heredocs opened on this line, in plain shell text
        bd = {}                                        # open [ on this line per context depth (a subscript pairs its own ], and only at its own level)
        for i, ch in enumerate(l):
            if skip == i: skip = None; prev_ws = False; continue            # the second character of a two-character opener
            if esc: esc = False; prev_ws = False; continue
            top, nxt = (st[-1] if st else None), l[i + 1:i + 2]
            if ch in "()" and top in ("cmd", "paren", "bt", "case", "brk", "arith") and (bd.get(len(st), 0) > 0 or top == "brk") and any(c in ("dq", "brace") for c in st) \
                    and any(c in ("cmd", "bt", "paren") for c in st[max(k for k, c in enumerate(st) if c in ("dq", "brace")):]):
                errs.append("line %d: a paren inside a bracket subscript or $[ ] inside a substitution inside double quotes or ${ } is not resolved (the command reader closes the substitution at it)" % (n + 1))
            if top in (None, "cmd", "paren", "bt", "case"):
                if ch == "[" and (asub or re.search(r"[A-Za-z_][A-Za-z0-9_]*$", l[:i]) or (i == 0 and cont)): asub.append(len(st))     # NAME[ whatever precedes NAME (fail closed), a [ that starts a continuation line (the name may end the previous one); any [ inside an open one
                elif ch == "]" and asub and asub[-1] == len(st): asub.pop()                                   # only a ] at the depth of its [ ends it: a ] inside a $( ) or backticks opened in the subscript does not
            if ch in "[]" and top in (None, "cmd", "paren", "bt", "case", "arith"): bd[len(st)] = max(0, bd.get(len(st), 0) + (1 if ch == "[" else -1))
            if ch == "c" and l[i:i + 5] == "case\\" and top in (None, "cmd", "paren", "bt", "case") and (i == 0 or l[i - 1] in " \t;&|(`{"):
                errs.append("line %d: case followed by a backslash is not resolved (bash reads case\\ + one character as an ordinary word, or joins the next line)" % (n + 1))
            if top in (None, "cmd", "paren", "bt", "case") and (i == 0 or l[i - 1] in " \t;&|(`{") and prev_ok(l, i, ch):
                if ch == "c":
                    last = max((k for k, c in enumerate(st) if c in ("dq", "brace")), default=None)
                    if (last is not None and any(c in ("cmd", "bt", "paren") for c in st[last:])) or any(c in ("cmd", "bt") for c in st):
                        errs.append("line %d: a case inside $( ) or backticks (or a ( ) group inside double quotes or ${ }) is not resolved (the command reader closes the group at the case arm's ))" % (n + 1))
                    st.append("case"); skip = i + 3; continue         # a case: its pattern ) is not the end of an enclosing group
                if l[i:i + 4] == "esac" and top == "case": st.pop(); skip = i + 3; continue
            if top == "sq":
                if ch == "'": st.pop()
            elif top == "ansi":
                if ch == "\\": esc = True
                elif ch == "'": st.pop()
            elif ch == "\\": esc = True
            elif top == "dq" and ch == '"': st.pop()
            elif top not in ("dq", "hb") and ch == "'":
                if top == "brace" and len(st) > 1 and st[-2] == "dq":
                    errs.append("line %d: a single quote inside ${ } inside double quotes is not resolved" % (n + 1))
                else: st.append("sq")
            elif top == "hb" and ch == '"': pass
            elif ch == '"': st.append("dq")
            elif ch == "$" and nxt == "'" and top not in ("dq", "hb"): st.append("ansi"); skip = i + 1
            elif ch == "$" and nxt == "(" and l[i + 2:i + 3] == "(": st.append("arith"); skip = i + 1
            elif ch == "$" and nxt == "(": st.append("cmd"); skip = i + 1
            elif ch == "$" and nxt == "{":
                st.append("brace"); skip = i + 1
                if (l[i + 2:i + 3] in ("", " ", "\t", "|") or (l[i + 2:] == "\\")) and closers is not None: closers.append(("funsub", n))     # bash 5.3 ${ cmd; } / ${| cmd; }: it ends at a } in command position, which the reader does not model
            elif ch == "$" and nxt == "[" and top not in ("dq", "hb"): st.append("brk"); skip = i + 1
            elif ch == "`":
                if top == "bt": st.pop()
                else: st.append("bt")
            elif top in ("dq", "hb"): pass
            elif ch == "}" and top == "brace": st.pop()
            elif ch == "]" and top == "brk": st.pop()
            elif ch == ")" and top == "arith" and nxt == ")": st.pop(); skip = i + 1
            elif ch == ")" and top == "case": pass
            elif ch == ")" and top in ("cmd", "paren", "bt"): st.pop()
            elif ch == "(" and nxt == "(" and top not in ("arith", "brk", "brace"): st.append("arith"); skip = i + 1
            elif ch == "(" and top not in ("arith", "brk", "brace"): st.append("paren")
            elif ch == "<" and nxt == "<" and l[i - 1:i] != "<" and l[i + 2:i + 3] != "<":
                in_sub_ = (bd.get(len(st), 0) > 0 or bool(asub)) and top in (None, "cmd", "paren", "bt", "case")       # an open [ : in an assignment subscript bash reads << as an arithmetic shift
                if in_sub_ and closers is not None: closers.append(("hdsubscript", n))
                if closers is not None and (any(c_ in ("cmd", "bt") for c_ in st) or "paren" in st[minlen:] or top == "brace") and top not in ("arith", "brk"):
                    closers.append(("hdsub", n))        # DEFAULT DENY: bash reads a heredoc inside a substitution, a ${ cmd; } or a ( ) group opened on this line before the heredocs of the enclosing line
                if top in ("arith", "brk"):
                    errs.append("line %d: a << inside $(( )) or $[ ] is a shift or a heredoc and is not resolved" % (n + 1))
                elif top != "brace" and "bt" not in st and not in_sub_:          # a heredoc in backticks has no body in bash: not queued, so the lines after it are read as code (a waiver cannot hide them)
                    tab = l[i + 2:i + 3] == "-"
                    m = HEREDOC_WORD.match(l, i + 2 + tab)
                    if m: pend.append((m.group(1) or m.group(2) or m.group(3) or m.group(4), tab, m.group(4) is None))
                    else: errs.append("line %d: a << whose delimiter is not a plain word is not resolved" % (n + 1))
                skip = i + 1
            elif ch == "#" and i > 0 and prev_ws and asub and top in (None, "cmd", "paren", "bt", "case"):
                if closers is not None: closers.append(("asub", n))               # a # inside an assignment subscript starts no comment in bash: kept as code, refused
            elif ch == "#" and i > 0 and prev_ws and top not in DATA and top != "bt":      # inside backticks bash ends the comment at the closing backtick: the line is kept whole
                cut = i; break
            prev_ws = ch.isspace()
            minlen = min(minlen, len(st))
        cont = esc and cut is None
        if asub and closers is not None: closers.append(("asub", n))          # an assignment subscript is still open at the end of the line
        if cont and l.endswith("$\\") and closers is not None: closers.append(("funsub", n))    # $ at the end of a continued line: the next line may start with { and a blank (bash 5.3 ${ cmd; })
        if minlen < len(start_st) and any(c in OPENER for c in start_st[minlen:]) and closers is not None: closers.append(("ctx", n))    # this line closes a quote or substitution carried from an earlier line
        out.append(l if cut is None else l[:cut])
        if len(pend) > 1 and closers is not None: closers.append(("hdmulti", n))      # DEFAULT DENY: the order in which bash reads several bodies is not modelled
        if pend:
            if cont: errs.append("line %d: a heredoc is started on a line that ends in a backslash and is not resolved (bash joins the next line first)" % (n + 1))
            if st and st[-1] in ("sq", "dq", "ansi"): errs.append("line %d: a heredoc is started on a line that leaves a quote open and is not resolved" % (n + 1))
            else: hd = pend
    if st[1:] if base else st: errs.append("a quote or a %s is still open at the end of the script" % st[-1])
    if hd is not None: errs.append("a heredoc is still open at the end of the script")
    return out, errs

def strip(text):
    return "\n".join(strip_lines(text.split("\n"))[0])

class DuplicateKey(Exception): pass

def yload(text):
    """YAML as plain strings (BaseLoader) refusing a mapping key that repeats another of the same mapping, trimmed and case-folded, at any
    depth, and a key that is not a plain scalar (Codex #249 r4 B3a): BaseLoader alone keeps only the LAST of two equal keys, so the judged
    value need not be the one GitHub runs. The ONE loader of the chain test judges (wiring and hostile); PyYAML is imported only here, so
    the records judge, which reads text only, still needs none. bin/chain-verify.py keeps its own copy (it is a sealed product script)."""
    import yaml
    class NoDuplicateKeys(yaml.BaseLoader):
        def construct_mapping(self, mnode, deep=False):
            first = {}
            for key, _value in mnode.value:
                if not isinstance(key, yaml.ScalarNode):
                    raise DuplicateKey("a mapping key at line %d is not a plain scalar" % (key.start_mark.line + 1))
                norm = key.value.strip().casefold()
                if norm in first:
                    raise DuplicateKey("duplicate key %r at line %d repeats %r at line %d (a YAML reader keeps only one of them)"
                                       % (key.value, key.start_mark.line + 1, first[norm].value, first[norm].start_mark.line + 1))
                first[norm] = key
            return super().construct_mapping(mnode, deep)
    return yaml.load(text, Loader=NoDuplicateKeys)

def logical(text):
    """Join backslash-newline continuations exactly as bash does: the two characters are removed and NOTHING is inserted
    (Sonnet #249: `cos\\<newline>ign sign` is `cosign sign` to bash; joining with a space would hide it from the signer scan)."""
    return re.sub(r"(\\+)\n", lambda m: m.group(1)[:-1] if len(m.group(1)) % 2 else m.group(0), text)      # round 3 (8): only an ODD run of backslashes escapes the newline

STEP_START = re.compile(r"^\s*-\s")
FLAG_START = re.compile(r"^\s*--?[A-Za-z]")
ENDS_FLAG = re.compile(r"(?:\s-[A-Za-z]|\s--[\w-]+|,)\s*$")

def context(lines, i, kind="shell"):
    """The command context of lines[i]: the line plus what continues it."""
    ctx = lines[i]
    if kind == "step":
        j = i + 1
        while j < len(lines) and not STEP_START.match(lines[j]) and j < i + 40:
            ctx += " " + lines[j].strip(); j += 1
        return ctx
    j = i + 1
    while j < len(lines) and j < i + 12 and (FLAG_START.match(lines[j]) or ENDS_FLAG.search(ctx)) and not STEP_START.match(lines[j]):
        ctx += " " + lines[j].strip(); j += 1
    return ctx

# ---- resolvers ---------------------------------------------------------------------------------------------------------
UNRESOLVED = re.compile(r"[$`]|\{\{")

def witness_attestors(ctx):
    """[(value, literal)] for every -a/--attestations/--attestor(s) in a witness run command, every flag form."""
    out = []
    for m in re.finditer(r"(?:^|\s)(?:-a[ =]?|--attestations?[ =]|--attestors?[ =])(\"[^\"]*\"|'[^']*'|[^\s]*)", ctx):
        v = m.group(1).strip("\"'")
        out.append((v, not (UNRESOLVED.search(m.group(1)) or v == "" or v.endswith(","))))
    return out

def witness_run_is_prov(ctx):
    if re.search(r"(?:^|\s)(?:-c[ =]|--config[ =])", ctx): return True      # a config file can list the slsa attestor
    for v, lit in witness_attestors(ctx):
        if not lit or "slsa" in v.lower(): return True
    return False

NONPROV_TYPES = {"spdx", "spdxjson", "cyclonedx", "vuln", "openvex", "link"}

def cosign_types(ctx):
    return [m.group(1).strip("\"'") for m in re.finditer(r"--type[ =]+(\"[^\"]*\"|'[^']*'|\S+)", ctx)]

def type_is_nonprov(v):
    if UNRESOLVED.search(v): return False
    if v in NONPROV_TYPES: return True
    return re.fullmatch(r"https?://(?!slsa\.dev/provenance)\S+", v) is not None

def cosign_attest_is_prov(ctx):
    ts = cosign_types(ctx)
    return not ts or not all(type_is_nonprov(t) for t in ts)             # no type, or ANY type that is not a literal non-provenance one

def attest_action_type(ctx):
    """predicate-type of an actions/attest step block: the literal, or None when absent or not literal."""
    m = re.search(r"predicate-type:\s*(\"[^\"]*\"|'[^']*'|\S+)", ctx)
    if not m: return None
    v = m.group(1).strip("\"'")
    return None if UNRESOLVED.search(v) or not re.fullmatch(r"https?://\S+", v) else v

def attest_action_is_prov(ctx):
    t = attest_action_type(ctx)
    return t is None or "slsa.dev/provenance" in t

def sign_blob_is_prov(ctx):
    return re.search(r"provenance|slsa|intoto|\.intoto", ctx, re.I) is not None

RESOLVERS = {"witness_run": witness_run_is_prov, "actions_attest": attest_action_is_prov,
             "cosign_attest": cosign_attest_is_prov, "sign_blob": sign_blob_is_prov}

def is_prov(e, ctx):
    p = e["prov"]
    if p == "always": return True
    if p == "never": return False
    if p.startswith("if:"): return re.search(p[3:], ctx, re.I) is not None
    if p.startswith("unless:"): return re.search(p[7:], ctx, re.I) is None
    if p.startswith("fn:"): return RESOLVERS[p[3:]](ctx)
    raise ValueError("bad prov " + p)

def calls(text, table, strip_comments=True):
    """[(entry, ctx)] for every signing call, ctx = the command context. Comments are stripped unless strip_comments is False (a
    LISTED script is scanned raw: a signer name inside a comment, quote or heredoc counts, the scan over-reports by design)."""
    base = strip(text) if strip_comments else text
    # A continuation is joined three ways and every reading is scanned (the scan over-reports by design; Sonnet #249): as bash joins a
    # script (nothing inserted), as bash joins a YAML block scalar read from the raw file (the next line's indentation is YAML's, so it
    # goes too), and with a space (the reading before this fix). A signer split across a continuation is seen whichever file it is in.
    res, seen = [], set()
    for joined in (logical(base), re.sub(r"\\\n[ \t]*", "", base), re.sub(r"\\\n\s*", " ", base)):
        lines = joined.splitlines()
        for i, line in enumerate(lines):
            for e in table:
                if re.search(e["regex"], line):
                    ctx = context(lines, i, e.get("kind", "shell"))
                    if (e["name"], ctx.strip()) not in seen:
                        seen.add((e["name"], ctx.strip())); res.append((e, ctx))
    return res

def signer_calls(text, table, strip_comments=True):
    """[(entry, is_provenance, command context)] for every signing call."""
    return [(e, is_prov(e, ctx), ctx.strip()) for e, ctx in calls(text, table, strip_comments)]

def action_files(base):
    """Every composite action file (action.yml / action.yaml, any case) anywhere in the tree (Opus #249 r6)."""
    out = []
    for dp, dirs, fs in os.walk(base):
        dirs[:] = [x for x in dirs if x != ".git"]
        out += [os.path.join(dp, x) for x in fs if x.lower() in ("action.yml", "action.yaml")]
    return sorted(out)

def non_utf8_yaml(base):
    """Every .yml/.yaml file anywhere (outside .git) whose bytes are not valid UTF-8, as relative paths (final batch R-f): the judges
    report each by name and stop, instead of reading it with a traceback (GitHub refuses such a workflow too)."""
    out = []
    for dp, dirs, fs in os.walk(base):
        dirs[:] = [x for x in dirs if x != ".git"]
        for x in fs:
            if not x.lower().endswith((".yml", ".yaml")): continue
            f = os.path.join(dp, x)
            try: open(f, "rb").read().decode("utf-8")
            except UnicodeDecodeError: out.append(os.path.relpath(f, base))
            except OSError: out.append(os.path.relpath(f, base))
    return sorted(out)

def signing_files(base, errs=None):
    """The ONE discovery routine of the chain judges (Codex #249 r7 B8, r8 B4; the wiring and records judges both use it, so they cannot
    drift): every .yml/.yaml under .github/workflows/ (any depth), every composite action file anywhere (any case), and every other
    .yml/.yaml anywhere (any case) whose PARSED root (duplicate-refusing loader: indentation, ---, comments, CRLF and flow style are the
    parser's business, not a text pattern's) is a mapping with a `jobs` or `runs` key. Fail closed: a candidate under .github/, or one
    whose text mentions a jobs:/runs: key, that does not parse is reported in `errs` (it cannot be classified, so it cannot be cleared)."""
    errs = [] if errs is None else errs
    wf = os.path.join(base, ".github", "workflows")
    gh = os.path.join(base, ".github")
    out = set(action_files(base))
    for dp, dirs, fs in os.walk(base):
        dirs[:] = [x for x in dirs if x != ".git"]
        for x in fs:
            if not x.lower().endswith((".yml", ".yaml")): continue
            f = os.path.join(dp, x)
            if os.path.commonpath([f, wf]) == wf: out.add(f); continue
            if f in out: continue
            try: text = open(f, errors="replace").read()
            except OSError: continue
            try: d = yload(text)
            except Exception as ex:
                if os.path.commonpath([f, gh]) == gh or re.search(r"[\"']?\b(?:jobs|runs)\b[\"']?\s*:", text):
                    errs.append("%s does not parse as one YAML mapping (%s), so it cannot be classified as a workflow or not (fail closed)" % (os.path.relpath(f, base), type(ex).__name__))
                continue
            if isinstance(d, dict) and ({"jobs", "runs"} & set(d)): out.add(f)
    return sorted(out)

KMS_REF = ("$RELEASE_KMS_KEY_REF", "${RELEASE_KMS_KEY_REF}")
SIGN_VALUE_FLAGS = {"--bundle", "--signing-config", "--output-signature", "--output-certificate", "--rekor-url", "--timestamp-server-url", "--identity-token"}

def without_kms_key(ctx):
    """The words of a sign-blob call with the one `--key "$RELEASE_KMS_KEY_REF"` taken out. Only an option before `--` counts, and not as the value of another option."""
    try: words = shlex.split(ctx)
    except ValueError: return ctx
    rest, seen, i = [], False, 0
    while i < len(words):
        w = words[i]
        if w == "--": rest += words[i:]; break
        if not seen and ((w == "--key" and words[i + 1:i + 2] and words[i + 1] in KMS_REF) or w in ["--key=" + r for r in KMS_REF]):
            seen = True; i += 2 if w == "--key" else 1; continue
        takes_value = w in SIGN_VALUE_FLAGS or w == "--key"
        rest += words[i:i + 2] if takes_value else [w]
        i += 2 if takes_value else 1
    return " ".join(rest)

def unresolved_signing(e, ctx, rel=""):
    """Why a signing call's record type cannot be resolved from its text, or None (Codex #249 r7 B7: an explicit error, never an
    assumption). witness run: a config file (-c/--config), a WITNESS_* environment setting, or any attestor value that is not a literal.
    cosign sign-blob and sigstore (python) sign: an argument that is a variable, substitution or glob (the blob, and so its type,
    is unknown). The type-bearing calls (cosign attest --type, witness sign -t, actions/attest predicate-type) are resolved by the
    records judge itself and refused there when not literal."""
    n = e["name"]
    if n == "witness run":
        if re.search(r"(?:^|\s)(?:-c[ =]?|--config[ =])", ctx) or re.search(r"(?:^|[\s;])WITNESS_[A-Z_]*=", ctx):
            return "witness run with an unresolved attestor list (a config file or WITNESS_ setting) (fail closed)"
        if any(not lit for _v, lit in witness_attestors(ctx)):
            return "witness run with an unresolved attestor list (fail closed)"
    if n == "cosign sign-blob" and rel == "bin/release-sign.sh":
        # the release KMS key is named by one pinned variable (handoff 0713 P3): as the value of --key it is the key, not the blob, so it does not make the blob unresolved
        ctx = without_kms_key(ctx)
    if n in ("cosign sign-blob", "sigstore python sign") and (UNRESOLVED.search(ctx) or re.search(r"[*?]", ctx)):
        return "%s with an unresolved argument (its blob, and so its type, cannot be known) (fail closed)" % n
    return None

def load_scripts(base):
    """(rows by path, [errors], set()) from .github/policy/chain-scripts.json: the scripts the records judge scans as raw text."""
    f = os.path.join(base, ".github/policy/chain-scripts.json")
    if not os.path.exists(f):
        return {}, ["missing .github/policy/chain-scripts.json"], set()
    try: data = jload(f)["scripts"]
    except Exception as e:
        return {}, ["chain-scripts.json does not parse: %s" % e], set()
    rows, errs = {}, []
    for r in data:
        p = r.get("path", "") if isinstance(r, dict) else ""
        if not isinstance(p, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]*", p) or ".." in p.split("/"):
            errs.append("chain-scripts.json: bad path %r (a plain relative literal)" % (p,))
        elif p in rows: errs.append("chain-scripts.json: %s listed twice" % p)
        elif not os.path.isfile(os.path.join(base, p)): errs.append("chain-scripts.json: %s is not a file in the tree" % p)
        else: rows[p] = r
    return rows, errs, set()
