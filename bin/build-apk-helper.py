#!/usr/bin/env python3
"""The decisions of the apk and image build scripts (bin/build-apk.sh, bin/build-baselayout-apk.sh and
bin/assemble-image.sh) that are Python. A refusal goes to standard error as "<script name>: <reason>".

Exit codes: 0 ok | 1 failed | 2 usage.
"""
import argparse
import json
import os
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


def build_info(path):
    """(the main module's version, the build settings) from the output of `go version -m -json`"""
    try:
        with open(path, encoding="utf-8") as f:
            info = json.load(f)
        return info["Main"].get("Version", ""), [(s["Key"], s["Value"]) for s in info["Settings"]]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise Refused("cannot read the build information %s: %s" % (path, e), 1)


def values(settings, key):
    return [value for name, value in settings if name == key]


def check_buildinfo(path, version):
    mainver, settings = build_info(path)
    if values(settings, "vcs.modified") != ["false"]:
        raise Refused("the binary's build lines must hold vcs.modified=false exactly once: a clean tree is recorded, "
                      "not assumed", 1)
    if mainver != "v" + version:
        raise Refused("the binary's main module version is '%s', not v%s: the build is not stamped with the version "
                      "being built (a tag at the source HEAD is needed)" % (mainver or "none", version), 1)


def check_revision(path, head, variant, module_file):
    _, settings = build_info(path)
    revision = (values(settings, "vcs.revision") + [""])[0]
    if not revision or revision != head:
        raise Refused("the binary's vcs.revision is '%s', not the source HEAD %s: the binary is not tied to this source"
                      % (revision or "none", head), 1)
    recorded = values(settings, "GOFIPS140")
    if variant != "fips":
        if recorded:
            raise Refused("the standard binary records GOFIPS140 (%s); only the fips variant may"
                          % ", ".join(recorded), 1)
        return
    # REQ-BUILDAPK-001-AC4: the module is the one build/locks/fips-module.txt names; newline="" keeps a CR visible
    with open(module_file, encoding="ascii", newline="") as f:
        wanted = f.read().removesuffix("\n")
    if recorded != [wanted]:
        raise Refused("the fips binary must record exactly one GOFIPS140=%s (the module build/locks/fips-module.txt "
                      "names) and nothing else (found: %s)" % (wanted, ", ".join(recorded) or "none"), 1)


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


# name -> (function, its arguments); the answer a decision returns is printed
DECISIONS = {
    "exclude-file": (exclude_file, ("excl", "exdir")),
    "melange-verdict": (melange_verdict, ("rc", "probe")),
    "check-buildinfo": (check_buildinfo, ("path", "version")),
    "check-revision": (check_revision, ("path", "head", "variant", "module_file")),
    "baselayout-source": (baselayout_source, ("src",)),
    "baselayout-facts": (baselayout_facts, ("recipe", "outfile")),
}


def decide(name, words):
    try:
        answer = DECISIONS[name][0](*words)
    except Refused as e:
        print((BASELAYOUT_PREFIX if name.startswith("baselayout-") else PREFIX) + str(e), file=sys.stderr)
        return e.code
    if answer is not None:
        print(answer)
    return 0


def main(argv):
    parser = argparse.ArgumentParser(prog="build-apk-helper.py", allow_abbrev=False)
    commands = parser.add_subparsers(required=True, dest="command")
    plain = {"recipe-facts": (recipe_facts, ("recipe", "goarch", "outfile")),
             "sealed-env": (sealed_env, ("datafile",))}
    for name, (_, arguments) in {**plain, **DECISIONS}.items():
        command = commands.add_parser(name, allow_abbrev=False)
        for argument in arguments:
            command.add_argument(argument)
    args = vars(parser.parse_args(argv))
    name = args.pop("command")
    words = list(args.values())
    return plain[name][0](*words) if name in plain else decide(name, words)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
