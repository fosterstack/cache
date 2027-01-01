#!/usr/bin/env python3
"""Generate the melange recipes from their templates, and check that the committed ones are exactly that.

  gen-recipes.py [--template T] [--regular R] [--fips F] [--baselayout-template BT] [--baselayout B] [--melange-lock L]
                 [--fips-module M] (--check | --write | --emit DIR)

The defaults are the files under build/. --check exits 0 when the three committed recipes equal the generator's output
byte for byte and 1 when one differs (the diff is printed). --write writes the three recipes; --emit DIR writes them
into DIR instead. Exit 2: a file is missing or unreadable.
The daily refresh job edits only the two data files: the melange lock (the package pins of the build environment) and
the FIPS module file (the certified Go Cryptographic Module). Both have a closed line grammar.
A template is plain text with named placeholders: @NAME@, @DESCRIPTION@, a whole line @PACKAGES@, and in the FIPS recipe
alone the lines @FIPS_EXPORT@ (the GOFIPS140 setting) and @FIPS_PROOF@ (the proof that the binary records the module).
@VERSION@ is left for the build drivers.
"""
import argparse
import difflib
import itertools
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
# matches "busybox=1.37.0-r5"; refuses "-bad=1-r0"
LOCK_LINE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*=[0-9][A-Za-z0-9._+~-]*")
# matches "v1.0.0-0a1b2c3d"; refuses "v1.0-0a1b2c3d"
FIPS_MODULE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-[0-9a-f]{8}")


def read_data(path, what):
    """the lines of a data file the daily job rewrites: plain ASCII with a final newline"""
    try:
        raw = open(path, "rb").read()
    except OSError as e:
        bad("cannot read %s (%s): %s" % (what, path, e), 2)
    if not raw.endswith(b"\n") or b"\r" in raw or b"\0" in raw or any(c >= 0x80 for c in raw):
        bad("%s (%s) must be plain ASCII lines, each ending in a plain newline (no carriage return)"
            % (what, path))
    return raw.decode("ascii")[:-1].split("\n")


def read_packages(path):
    lines = read_data(path, "the melange lock")
    if not lines or lines == [""]:
        bad("the melange lock %s holds no package" % path)
    seen = set()
    for ln in lines:
        if not LOCK_LINE.fullmatch(ln):
            bad("the melange lock %s has a line that is not name=version: %r" % (path, ln))
        name = ln.split("=", 1)[0]
        if name in seen:
            bad("the melange lock %s names %s twice" % (path, name))
        seen.add(name)
    return lines


def read_fips_module(path):
    lines = read_data(path, "the FIPS module file")
    if len(lines) != 1 or not FIPS_MODULE.fullmatch(lines[0]):
        bad("the FIPS module file %s must hold exactly one line vMAJOR.MINOR.PATCH-<8 hex digits> (found %r)"
            % (path, lines))
    return lines[0]


def bad(msg, code=1):
    print("gen-recipes: " + msg, file=sys.stderr)
    sys.exit(code)


def read_template(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError) as e:
        bad("cannot read the template %s: %s" % (path, e), 2)


def generate_baselayout(text, packages):
    pins = "\n".join("      - " + p for p in packages)
    return "\n".join(pins if ln == "@PACKAGES@" else ln for ln in text.split("\n"))


def generate(text, variant, packages, module):
    """module is the FIPS module file's line, vX.Y.Z-<8 hex>"""
    fips = variant == "fips"
    name, desc = "fscache", "the cache server"
    if fips:
        name, desc = "fscache-fips", "the cache server, built with the Go FIPS 140-3 module"
    export = "      export GOFIPS140=" + module.split("-")[0]
    # the output goes to a file first: a pipe could end go early (SIGPIPE under pipefail) and fail a correct binary
    proof = ("      go version -m ${{targets.destdir}}/usr/bin/fscache > /tmp/fscache-gobuildinfo.txt\n"
             "      grep -Eqx '.build.GOFIPS140=%s' /tmp/fscache-gobuildinfo.txt" % module.replace(".", "\\."))
    out = []
    for ln in text.split("\n"):
        if ln == "@PACKAGES@":
            out.extend("      - " + p for p in packages)
        elif ln == "@FIPS_EXPORT@":
            if fips:
                out.append(export)
        elif ln == "@FIPS_PROOF@":
            if fips:
                out.append(proof)
        else:
            out.append(ln.replace("@NAME@", name).replace("@DESCRIPTION@", desc))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--template", default=os.path.join(ROOT, "build/melange.yaml.tmpl"))
    ap.add_argument("--regular", default=os.path.join(ROOT, "build/melange.yaml"))
    ap.add_argument("--fips", default=os.path.join(ROOT, "build/melange-fips.yaml"))
    ap.add_argument("--baselayout-template", default=os.path.join(ROOT, "build/melange-baselayout.yaml.tmpl"))
    ap.add_argument("--baselayout", default=os.path.join(ROOT, "build/melange-baselayout.yaml"))
    ap.add_argument("--melange-lock", default=os.path.join(ROOT, "build/locks/melange.lock"))
    ap.add_argument("--fips-module", default=os.path.join(ROOT, "build/locks/fips-module.txt"))
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--write", action="store_true")
    g.add_argument("--emit", metavar="DIR", help="write the three recipes into DIR and nothing else")
    a = ap.parse_args()
    text, bl_text = read_template(a.template), read_template(a.baselayout_template)
    flags = {"--regular": a.regular, "--fips": a.fips, "--baselayout": a.baselayout}
    for (flag1, path1), (flag2, path2) in itertools.combinations(flags.items(), 2):
        if os.path.abspath(path1) == os.path.abspath(path2):
            bad("%s %s and %s %s name the same file; refusing (one recipe would silently replace another)"
                % (flag1, path1, flag2, path2), 2)
    packages, module = read_packages(a.melange_lock), read_fips_module(a.fips_module)
    regular, fips = generate(text, "regular", packages, module), generate(text, "fips", packages, module)
    baselayout = generate_baselayout(bl_text, packages)
    want = {a.regular: regular, a.fips: fips, a.baselayout: baselayout}
    if a.emit:
        named = {"melange.yaml": regular, "melange-fips.yaml": fips, "melange-baselayout.yaml": baselayout}
        for fn, content in named.items():
            with open(os.path.join(a.emit, fn), "w", encoding="utf-8") as f:
                f.write(content)
        return
    if a.write:
        for path, content in want.items():
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
        return
    failed = False
    for path, content in want.items():
        try:
            have = open(path, "rb").read().decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:
            bad("cannot read %s: %s" % (path, e), 2)
        if have != content:
            failed = True
            print("gen-recipes: %s is not what the generator makes from the template:" % path, file=sys.stderr)
            diff = difflib.unified_diff(content.splitlines(), have.splitlines(), "generated", path, lineterm="", n=0)
            print("\n".join(diff), file=sys.stderr)
    if failed:
        sys.exit(1)


main()
