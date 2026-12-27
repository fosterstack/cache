#!/usr/bin/env python3
"""bin/check-govulncheck.py --scanners FILE --out DIR
Scans the product module with `govulncheck -json` on linux/amd64 and linux/arm64 (`./...`, and the shipped main package
built with the FIPS recipe's GOFIPS140), with Go settings pinned so the scan reads the bytes the build uses. The
package, CGO_ENABLED and GOFIPS140 come from the two build recipes, because a package listing could be joined by a
decoy main package; a go.mod `ignore` directive hides packages from `./...`, so it is refused. The amd64 `./...`
stream is written to DIR/govulncheck.json. Exit 0 only when no finding reaches a called symbol; 1 on any other
outcome; 2 on usage."""
import argparse, importlib.util, json, os, re, shutil, subprocess, sys, yaml

DB = "https://vuln.go.dev"


def _load_vp():
    """bin/vendor-provenance.py beside this file, for its JSON stream reader, so that a scan that passes here is not
    refused when the release reads it for its evidence"""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor-provenance.py")
    spec = importlib.util.spec_from_file_location("vendor_provenance", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vp = _load_vp()


def fail(msg):
    print("check-govulncheck: " + msg, file=sys.stderr)
    sys.exit(1)


def pinned_env():
    # why: no Go setting of the caller (GOOS, GOFLAGS, GOENV...) may change what is scanned
    keep = ("HOME", "TMPDIR", "LANG", "LC_ALL", "TERM", "USER", "SSL_CERT_FILE", "SSL_CERT_DIR")
    tool_env = {k: v for k, v in os.environ.items() if k in keep and v}
    tool_env.update({"GOFLAGS": "-mod=vendor", "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOWORK": "off",
                     "GOENV": "off", "GOPACKAGESDRIVER": "off"})
    tool_env["PATH"] = os.environ.get("PATH", "")
    return tool_env


# matches "go build -trimpath -o ${{targets.destdir}}/usr/bin/fscache ./cmd/fscache"; refuses "go build ./cmd/fscache"
BUILD_LINE = re.compile(
    r"go build -trimpath -o \$\{\{targets\.destdir\}\}/usr/bin/fscache (\./[A-Za-z0-9_][A-Za-z0-9_./-]*)")
# matches "export GOFIPS140=v2.3.4"; refuses "export GOFIPS140="
GOFIPS_LINE = re.compile(r"export GOFIPS140=([A-Za-z0-9.-]+)")


class RecipeLoader(yaml.SafeLoader):
    """safe_load keeps the last of two equal keys, so a second CGO_ENABLED would pass unseen"""
    def construct_mapping(self, node, deep=False):
        keys = [k.value for k, _ in node.value]
        if len(set(keys)) != len(keys):
            raise yaml.YAMLError("a mapping holds a key twice")
        return super().construct_mapping(node, deep)


def run_lines(node):
    """the lines of every `runs` script anywhere in the recipe, without their indentation"""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "runs" and isinstance(value, str):
                yield from (line.strip() for line in value.splitlines())
            else:
                yield from run_lines(value)
    elif isinstance(node, list):
        for item in node:
            yield from run_lines(item)


def read_recipe(rec):
    """(the package path, CGO_ENABLED, GOFIPS140 or None) of one recipe: its one `go build` line, the CGO_ENABLED of its
    build environment and its `export GOFIPS140=` line if it has one. The rest of the template is guarded by the recipe
    generator's check."""
    try:
        with open(rec) as fh:
            doc = yaml.load(fh, Loader=RecipeLoader)
        cgo = doc["environment"]["environment"]["CGO_ENABLED"]
    except (OSError, yaml.YAMLError, KeyError, TypeError):
        fail("the build recipe %s cannot be read, or has no environment.environment.CGO_ENABLED: the shipped main "
             "package is not known" % rec)
    lines = list(run_lines(doc))
    builds = [l for l in lines if l.startswith("go build")]
    exports = [l for l in lines if l.startswith("export GOFIPS140")]
    fips = [m.group(1) for m in map(GOFIPS_LINE.fullmatch, exports) if m]
    build = BUILD_LINE.fullmatch(builds[0]) if len(builds) == 1 else None
    if not build or ".." in build.group(1):
        fail("%s holds %d `go build` lines and not exactly one of the form the build uses: the shipped main package "
             "is not known" % (rec, len(builds)))
    if cgo not in ("0", "1"):
        fail('%s must set CGO_ENABLED to "0" or "1"' % rec)
    if len(exports) > 1 or len(exports) != len(fips):
        fail("%s must hold at most one `export GOFIPS140=<module>` line, of a plain value" % rec)
    return build.group(1), cgo, fips[0] if fips else None


def recipe_facts():
    """(the shipped main package path, the build's CGO_ENABLED, the FIPS build's GOFIPS140) from the two recipes the
    build compiles from; the two must agree on the first two, and only the FIPS recipe sets GOFIPS140."""
    pkg_a, cgo_a, fips_a = read_recipe("build/melange.yaml")
    pkg_b, cgo_b, fips_b = read_recipe("build/melange-fips.yaml")
    if pkg_a != pkg_b or cgo_a != cgo_b:
        fail("the two build recipes do not agree on the package (%s, %s) and CGO_ENABLED (%s, %s)"
             % (pkg_a, pkg_b, cgo_a, cgo_b))
    if fips_a is not None or fips_b is None:
        fail("only build/melange-fips.yaml sets GOFIPS140, and it must set it: the FIPS scan needs the shipped "
             "module")
    return pkg_a, cgo_a, fips_b


def refuse_ignore(tool_env):
    """A go.mod `ignore` directive hides packages from `./...`: refuse it, naming the paths."""
    gocmd = shutil.which("go", path=tool_env["PATH"])
    if not gocmd:
        fail("Go is not on the search path: go.mod cannot be read for an ignore directive, so nothing is "
             "scanned")
    r = subprocess.run([gocmd, "mod", "edit", "-json"], env=tool_env, capture_output=True, text=True)
    if r.returncode != 0:
        fail("go mod edit -json failed (exit %d): go.mod cannot be read, so nothing is scanned"
             % r.returncode)
    try:
        mod = json.loads(r.stdout)
    except ValueError:
        fail("go mod edit -json did not print JSON: go.mod cannot be read, so nothing is scanned")
    if not isinstance(mod, dict):
        fail("go mod edit -json did not print an object: go.mod cannot be read for an ignore directive, so nothing "
             "is scanned")
    ign = mod.get("Ignore")
    if ign:
        fail("go.mod carries an ignore directive (%s): it hides packages from the scan of ./..., so the scan is "
             "refused" % (ign,))


def run_one(tool, tool_env, goarch, cgo, target, fips=None):
    """One govulncheck run: (the stream bytes, the sorted called advisories, the number of advisories)."""
    env = dict(tool_env)
    env.update({"GOOS": "linux", "GOARCH": goarch, "CGO_ENABLED": cgo})
    if fips:
        env["GOFIPS140"] = fips   # the FIPS recipe's only difference: the frozen module sources and the build tag
    r = subprocess.run([tool, "-json", target], env=env, capture_output=True)
    if r.returncode != 0:
        sys.stderr.write(r.stderr.decode("utf-8", "replace")[:2000])
        fail("govulncheck could not run on linux/%s %s%s (exit %d): nothing is clean behind a scan that did not run"
             % (goarch, target, " (FIPS)" if fips else "", r.returncode))
    try:
        msgs, why = vp.load_json_stream(r.stdout, "the stream"), "no config message of scanner govulncheck"
    except vp.Refused as e:
        msgs, why = [], str(e)
    cfg = [m["config"] for m in msgs if isinstance(m.get("config"), dict)]
    if len(cfg) != 1 or cfg[0].get("scanner_name") != "govulncheck" or cfg[0].get("db") != DB:
        fail("the output of linux/%s %s%s is not a govulncheck run on %s (%s): it did not run"
             % (goarch, target, " (FIPS)" if fips else "", DB, why))
    finds = [m["finding"] for m in msgs if isinstance(m.get("finding"), dict)]
    called = sorted({f.get("osv", "?") for f in finds if (f.get("trace") or [{}])[0].get("function")})
    return r.stdout, called, len({f.get("osv") for f in finds})


def main(argv):
    parser = argparse.ArgumentParser(prog="check-govulncheck.py", allow_abbrev=False)
    parser.add_argument("--scanners", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv[1:])
    lst, out = args.scanners, args.out
    if not lst or not out:
        parser.error("--scanners and --out each need a value")
    try:
        listed = json.load(open(lst)).get("source_scanners")
    except (OSError, ValueError, AttributeError):
        fail("the scanner list %s does not exist or is not JSON" % lst)
    if listed != ["govulncheck"]:
        fail('%s does not list exactly ["govulncheck"] as source_scanners: no other source scanner runs and none is '
             'skipped' % lst)
    tool_env = pinned_env()
    tool = shutil.which("govulncheck", path=tool_env["PATH"])
    if not tool:
        fail("govulncheck is listed but not installed (the pinned installer builds it from tools/govulncheck)")
    if not os.path.isfile("go.mod"):
        fail("there is no go.mod in the working directory: a source scan of nothing is not a scan")
    if not os.path.isdir("vendor"):
        fail("there is no vendor/ directory in the working directory: the scan reads the exact bytes the build uses, "
             "so a tree without vendor/ is not scanned")
    dest = os.path.join(out, "govulncheck.json")
    if os.path.lexists(dest):
        fail("%s exists already: a result file is never overwritten" % dest)
    refuse_ignore(tool_env)
    pkg, cgo, gofips = recipe_facts()
    ver = subprocess.run([tool, "-version"], env=tool_env, capture_output=True, text=True)
    version = next((l[len("Scanner: "):] for l in ver.stdout.splitlines() if l.startswith("Scanner: ")), "")
    if not version:
        fail("govulncheck reports no version")
    bad, first, imported = [], None, 0
    runs = [(a, "./...", None) for a in ("amd64", "arm64")] + [(a, pkg, gofips) for a in ("amd64", "arm64")]
    for goarch, target, fips in runs:
        stream, called, n = run_one(tool, tool_env, goarch, cgo, target, fips)
        if first is None:
            first, imported = stream, n          # the amd64 ./... run: the product the Release stage binds
            os.makedirs(out, exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(stream)
        if called:
            bad.append("linux/%s %s%s: %s" % (goarch, target, " (FIPS)" if fips else "", " ".join(called)))
    if bad:
        print("check-govulncheck: %s: findings that reach a called symbol: %s" % (version, "; ".join(bad)),
              file=sys.stderr)
        fail("a vulnerability is reachable from this module's code (%d run/s): see %s" % (len(bad), dest))
    print("check-govulncheck: %s: %d advisory/ies in imported packages (amd64 ./...), none reaches a called symbol on "
          "linux/amd64 or linux/arm64 in ./..., and none on the FIPS build of %s" % (version, imported, pkg))


if __name__ == "__main__":
    main(sys.argv)
