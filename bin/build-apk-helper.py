#!/usr/bin/env python3
"""The decisions of the apk and image build scripts (bin/build-apk.sh, bin/build-baselayout-apk.sh and
bin/assemble-image.sh) that are Python.

  build-apk-helper.py recipe-facts RECIPE GOARCH OUTFILE   the toolchain fetch and package pins of a recipe
  build-apk-helper.py sealed-env DATAFILE                  the closed environment list, NAME=value items ended by NUL
  build-apk-helper.py DECISION WORD...                     one decision of the build drivers (see DECISIONS below);
                                                           its answer goes to standard output, a refusal to
                                                           standard error as "<script name>: <reason>"

Exit codes: 0 ok | 1 failed | 2 usage.
"""
import json
import os
import re
import stat
import sys


def recipe_facts(recipe, goarch, outfile):
    import yaml
    try:
        d = yaml.safe_load(open(recipe))
        name = d["package"]["name"]
        fetches = [s["with"] for s in d.get("pipeline", [])
                   if s.get("uses") == "fetch" and ("linux-%s." % goarch) in s["with"]["uri"]]
        if len(fetches) != 1:
            return 1
        pins = [str(p) for p in d["environment"]["contents"]["packages"]]
        with open(outfile, "w") as f:
            fetch = fetches[0]
            f.write("name=%s\nfile=%s\nsha=%s\n" % (name, fetch["uri"].rsplit("/", 1)[1], fetch["expected-sha256"]))
            f.write("".join("pin=%s\n" % p for p in pins))
    except (OSError, KeyError, TypeError, AttributeError, yaml.YAMLError):
        return 1
    return 0


def sealed_env_items(datafile):
    """The NAME=value items of the closed list (None when the file is refused): the fixed items, then each named
    variable of the environment."""
    try:
        d = json.load(open(datafile))
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict) or set(d) != {"closed", "from_environment"}:
        return None
    fixed, names = d["closed"], d["from_environment"]
    if not isinstance(fixed, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in fixed.items()):
        return None
    if not isinstance(names, list) or not all(isinstance(x, str) for x in names):
        return None
    out = ["%s=%s" % kv for kv in fixed.items()]
    for name in names:
        if name not in os.environ:
            return None
        out.append("%s=%s" % (name, os.environ[name]))
    return out


def sealed_env(datafile):
    out = sealed_env_items(datafile)
    if out is None:
        return 1
    sys.stdout.buffer.write(b"".join(x.encode() + b"\0" for x in out))
    return 0


def read_fips_module(path):
    """GOFIPS140=<the module id> read from the file, or None when the file or its grammar is refused."""
    try:
        raw = open(path, encoding="ascii", newline="").read()   # newline="": a CRLF stays visible to the grammar
    except (OSError, UnicodeDecodeError):
        return None
    num = r"(?:0|[1-9][0-9]*)"
    # matches "v2.3.4-0a1b2c3d"; refuses "v2.3-0a1b2c3d"
    grammar = r"v%s\.%s\.%s-[0-9a-f]{8}" % (num, num, num)
    if not raw.endswith("\n") or raw.count("\n") != 1 or not re.fullmatch(grammar, raw[:-1]):
        return None
    return "GOFIPS140=" + raw[:-1]


# ---- the decisions of the build driver: each prints its answer, or raises Refused ----

PREFIX = "build-apk.sh: "
EXCLUDE_PATHS = ("/archive/", "/host-tools/", "/out/", "/witness-apk/", "/build-in/",
                 "/witness-build/", "/witness-rapk/", "/policy.json")


class Refused(Exception):
    def __init__(self, message, code=2):
        super().__init__(message)
        self.code = code


def exclude_file(excl, exdir):
    """Adds the job's own paths to the checkout's exclude file: each once, the lines already there kept in front."""
    if not os.path.isdir(exdir) or os.path.isdir(excl):
        raise Refused("the exclude file %s cannot be used: its directory %s is not a directory, "
                      "or the exclude path itself is a directory" % (excl, exdir), 1)
    old = b""
    try:
        if os.path.exists(excl):
            with open(excl, "rb") as f:
                old = f.read()
        lines = old.split(b"\n")
        missing = [path for path in EXCLUDE_PATHS if path.encode() not in lines]
        if missing:
            # a last line with no newline would swallow the pattern
            glue = b"\n" if old and not old.endswith(b"\n") else b""
            with open(excl, "ab") as f:
                f.write(glue + "".join(path + "\n" for path in missing).encode())
    except OSError as e:
        raise Refused("cannot update the exclude file %s: %s" % (excl, e.strerror), 1)


def melange_verdict(rc, probe):
    """rc: the exit status of the sealed melange call; probe: the exit status of the network probe, empty when it did
    not run."""
    if rc == "0":
        return
    if probe == "":
        raise Refused("melange build failed (exit %s)" % rc, 1)
    if probe == "101":
        raise Refused("a network attempt was made inside the sealed melange call (the probe confirms the namespace "
                      "has no route); the build must use only declared inputs", 4)
    raise Refused("melange failed with a network error, but the probe says the namespace is not sealed (exit %s); "
                  "fix the seal first" % probe, 1)


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            return f.read()
    except OSError as e:
        raise Refused("cannot read %s: %s" % (path, e.strerror), 1)


def build_values(text, prefix):
    """The values of the 'build' lines of buildinfo.txt (tab-separated: empty, build, KEY=value) that start with
    PREFIX."""
    fields = [line.split("\t") for line in text.split("\n")]
    return [f[2][len(prefix):] for f in fields if len(f) > 2 and f[1] == "build" and f[2].startswith(prefix)]


def check_buildinfo(path, version):
    text = read_text(path)
    if build_values(text, "vcs.modified=") != ["false"]:
        raise Refused("the binary's build lines must hold vcs.modified=false exactly once: a clean tree is recorded, "
                      "not assumed", 1)
    mainver = ""
    for f in [line.split("\t") for line in text.split("\n")]:   # the first module line is the main module
        if len(f) > 1 and f[1] == "mod":
            mainver = f[3] if len(f) > 3 else ""
            break
    if mainver != "v" + version:
        raise Refused("the binary's main module version is '%s', not v%s: the build is not stamped with the version "
                      "being built (a tag at the source HEAD is needed)" % (mainver or "none", version), 1)


def check_revision(path, head, variant, module_file):
    text = read_text(path)
    revisions = build_values(text, "vcs.revision=")
    binrev = revisions[0] if revisions else ""
    if not binrev or binrev != head:
        raise Refused("the binary's vcs.revision is '%s', not the source HEAD %s: the binary is not tied to this source"
                      % (binrev or "none", head), 1)
    recorded = "\n".join("GOFIPS140=" + v for v in build_values(text, "GOFIPS140="))
    if variant != "fips":
        if recorded:
            raise Refused("the standard binary records GOFIPS140 (%s); only the fips variant may" % recorded, 1)
        return
    # REQ-BUILDAPK-001-AC4: the module is the one build/locks/fips-module.txt names, read with the grammar the daily
    # refresh reads it with
    wanted = read_fips_module(module_file)
    if wanted is None:
        raise Refused("build/locks/fips-module.txt must hold exactly one line vMAJOR.MINOR.PATCH-<8 hex> and a plain "
                      "newline; refusing", 1)
    if recorded != wanted:
        raise Refused("the fips binary must record exactly one %s (the module build/locks/fips-module.txt names) "
                      "and nothing else (found: %s)" % (wanted, recorded or "none"), 1)


def split_first_line(text):
    first, _, rest = text.partition("\n")
    return first.split(": ", 1)[-1], rest.rstrip("\n")


def go_verdict(rc, go_out, buildinfo, go_err):
    """rc: the exit status of go version -m on the packaged binary (127: no Go toolchain found)."""
    if rc == "127":
        raise Refused("no Go toolchain found: the buildinfo.txt cross-check against the packaged binary cannot be "
                      "skipped; the build host must have Go installed", 1)
    if rc != "0":
        try:
            with open(go_err, "rb") as f:
                said = f.read(120).decode(errors="replace").rstrip("\n")
        except OSError:
            said = ""
        raise Refused("'go version -m' failed on the packaged binary (exit %s: %s); the build information cannot be "
                      "checked, refusing" % (rc, said), 1)
    go_first, go_rest = split_first_line(read_text(go_out).rstrip("\n"))
    info_first, info_rest = split_first_line(read_text(buildinfo))
    if go_first != info_first:
        raise Refused("the Go toolchain in buildinfo.txt (%s) differs from the one go version -m reports for the "
                      "packaged binary (%s)" % (info_first, go_first), 1)
    if go_rest != info_rest:
        raise Refused("buildinfo.txt in the apk differs from 'go version -m' of the packaged binary: "
                      "the recorded build information is not the binary's own", 1)


# ---- the base-layout driver ----

BASELAYOUT_PREFIX = "build-baselayout-apk.sh: "
BASELAYOUT_PACKAGE = "fscache-baselayout"


def baselayout_source(src):
    """The files the recipe copies must be what they look like: build, build/baselayout and build/baselayout/etc are
    real folders, and everything under build/baselayout is a regular file or a real folder (no link, no device)."""
    top = os.path.join(src, "build", "baselayout")
    try:
        for path in (os.path.join(src, "build"), top, os.path.join(top, "etc")):
            if not stat.S_ISDIR(os.lstat(path).st_mode):
                raise Refused("%s is not a real folder (it is a link or a file)" % path)
        for folder, names, files in os.walk(top):
            for name in names + files:
                mode = os.lstat(os.path.join(folder, name)).st_mode
                if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                    raise Refused("%s is not a regular file or a real folder" % os.path.join(folder, name))
    except OSError:
        raise Refused("cannot read the base-layout files under %s" % top)


def baselayout_facts(recipe, outfile):
    """Writes name= and one pin= line per build-environment package of the base-layout recipe. A recipe of another
    package, or of a shape that cannot be read, is a refusal and never a traceback."""
    import yaml
    try:
        d = yaml.safe_load(open(recipe, encoding="utf-8"))
        if not isinstance(d, dict) or not isinstance(d.get("package"), dict) \
                or d["package"].get("name") != BASELAYOUT_PACKAGE:
            raise Refused("the recipe %s is not for the package %s: this driver builds only the base layout"
                          % (recipe, BASELAYOUT_PACKAGE))
        pins = d["environment"]["contents"]["packages"]
    except (OSError, ValueError, RecursionError, KeyError, TypeError, yaml.YAMLError):
        raise Refused("cannot read the recipe %s" % recipe)
    with open(outfile, "w") as f:
        f.write("name=%s\n" % BASELAYOUT_PACKAGE)
        f.write("".join("pin=%s\n" % p for p in pins))


# name -> (function, fewest words, most words); the answer a function returns is printed
DECISIONS = {
    "exclude-file": (exclude_file, 2, 2),
    "melange-verdict": (melange_verdict, 2, 2),
    "check-buildinfo": (check_buildinfo, 2, 2),
    "check-revision": (check_revision, 4, 4),
    "go-verdict": (go_verdict, 4, 4),
    "baselayout-source": (baselayout_source, 1, 1),
    "baselayout-facts": (baselayout_facts, 2, 2),
}


def decide(name, words):
    function, fewest, most = DECISIONS[name]
    if len(words) < fewest or (most is not None and len(words) > most):
        print("usage: build-apk-helper.py %s: wrong number of words" % name, file=sys.stderr)
        return 2
    try:
        answer = function(*words)
    except Refused as e:
        print((BASELAYOUT_PREFIX if name.startswith("baselayout-") else PREFIX) + str(e), file=sys.stderr)
        return e.code
    if answer is not None:
        print(answer)
    return 0


def main(argv):
    if len(argv) >= 2 and argv[1] in DECISIONS:
        return decide(argv[1], argv[2:])
    if len(argv) == 5 and argv[1] == "recipe-facts":
        return recipe_facts(argv[2], argv[3], argv[4])
    if len(argv) == 3 and argv[1] == "sealed-env":
        return sealed_env(argv[2])
    print("usage: build-apk-helper.py recipe-facts RECIPE GOARCH OUTFILE | sealed-env DATAFILE | "
          "exclude-file | melange-verdict | check-buildinfo | check-revision | go-verdict",
        file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
