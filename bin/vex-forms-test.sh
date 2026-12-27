#!/usr/bin/env bash
# Runs bin/vex-forms.py from the command line and reads its two output files; offline.
set -euo pipefail
TMPDIR=$(mktemp -d); export TMPDIR; trap 'rm -rf "$TMPDIR"' EXIT
python3 - "$(cd "$(dirname "$0")/.." && pwd)" <<'PY'
import json, os, re, shutil, subprocess, sys, tempfile

ROOT = sys.argv[1]
VERSION = "v9.9.9"
OURS = "pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache"
OTHER = "pkg:oci/other?repository_url=ghcr.io/example/other"
BUSYBOX = "pkg:generic/busybox@1.37.0"
IMAGES = {v: {"index": "sha256:" + a * 64,
              "children": {"linux/amd64": "sha256:" + b * 64, "linux/arm64": "sha256:" + c * 64}}
          for v, a, b, c in (("production", "1", "2", "3"), ("fips", "7", "8", "9"))}
passed = failed = 0


def check(name, ok, got=""):
    global passed, failed
    if ok:
        passed += 1
    else:
        failed += 1
        print("FAIL: %s -> %s" % (name, str(got)[:600]))


def st(name, status="not_affected", subs=(BUSYBOX,), aliases=None, product=OURS):
    vulnerability = {"name": name}
    if aliases is not None:
        vulnerability["aliases"] = list(aliases)
    prod = {"@id": product}
    if subs:
        prod["subcomponents"] = [{"@id": s} if isinstance(s, str) else s for s in subs]
    return {"vulnerability": vulnerability, "status": status, "products": [prod],
            "justification": "component_not_present", "action_statement": "upgrade"}


def run(statements, root=ROOT):
    d = tempfile.mkdtemp()
    out = os.path.join(d, "out")
    os.mkdir(out)
    for name, doc in (("vex.json", {"statements": statements}), ("images.json", IMAGES)):
        with open(os.path.join(d, name), "w") as fh:
            json.dump(doc, fh)
    r = subprocess.run([sys.executable, os.path.join(root, "bin", "vex-forms.py"),
                        "--openvex", os.path.join(d, "vex.json"), "--images", os.path.join(d, "images.json"),
                        "--version", VERSION, "--out-dir", out], capture_output=True, text=True)
    docs = []
    for kind in ("inspector-filters", "csaf"):
        path = os.path.join(out, "fosterstack-cache-%s.%s.json" % (VERSION, kind))
        if os.path.exists(path):
            with open(path) as fh:
                docs.append(json.load(fh))
    rules = docs[0]["filters"] if len(docs) == 2 else []
    vulns = docs[1]["vulnerabilities"] if len(docs) == 2 else []
    return r.returncode, r.stderr, rules, vulns, sorted(os.listdir(out))


def rule_ids(rules):
    return [r["filterCriteria"]["vulnerabilityId"][0]["value"] for r in rules]


def refused(name, statements, word, root=ROOT):
    rc, err, _, _, written = run(statements, root)
    check(name, rc == 1 and not written and word in err and "Traceback" not in err, (rc, written, err))


CVE, CVE2, GO, GHSA = "CVE-2099-1", "CVE-2099-2", "GO-2099-0001", "GHSA-aaaa-bbbb-cccc"

for label, name, aliases, want in (
        ("a CVE name", CVE, [GHSA], CVE),
        ("a CVE name with another CVE alias", CVE, [CVE2], CVE),
        ("a GO name", GO, [CVE], CVE),
        ("a GHSA name", GHSA, [GO, CVE2], CVE2)):
    rc, err, rules, vulns, _ = run([st(name, aliases=aliases)])
    check(label + ": generated", rc == 0, err)
    check(label + ": the CSAF cve", [v["cve"] for v in vulns] == [want], vulns)
    check(label + ": the Inspector vulnerabilityId", rule_ids(rules) == [want], rules)
    check(label + ": the rule name", [r["name"] for r in rules] == ["fosterstack-cache-%s-%s" % (VERSION, want)],
          rules)
    check(label + ": the rule description",
          len(rules) == 1 and want in rules[0]["description"] and (name == want or name not in rules[0]["description"]),
          rules)

rc, err, rules, vulns, _ = run([st(CVE), st(GO, subs=["pkg:generic/zlib@1.3"], aliases=[CVE])])
check("one CVE under two names: two rules with distinct names",
      rc == 0 and rule_ids(rules) == [CVE, CVE] and len({r["name"] for r in rules}) == 2, (err, rules))

for label, statement in (
        ("a GO name with no alias", st(GO)),
        ("a GHSA name with only a GO alias", st(GHSA, aliases=[GO])),
        ("a GO name with two CVE aliases", st(GO, aliases=[CVE, CVE2])),
        ("no CVE id, listed in the CSAF file only", st(GO, "under_investigation"))):
    refused(label + " is refused", [st("CVE-2099-7", subs=["pkg:generic/zlib@1.3"]), statement],
            statement["vulnerability"]["name"])

for label, statement in (
        ("no CVE id", st(GO, product=OTHER)),
        ("two CVE aliases", st(GO, aliases=[CVE, CVE2], product=OTHER))):
    rc, err, rules, vulns, _ = run([st("CVE-2099-7"), statement])
    check(label + ", about no image of this release: not refused and appears nowhere",
          rc == 0 and rule_ids(rules) == ["CVE-2099-7"] and [v["cve"] for v in vulns] == ["CVE-2099-7"],
          (rc, err, vulns))

FIPS = OURS + "&variant=fips"
for label, statements in (
        ("the CVE statement suppresses, the alias statement does not",
         [st(CVE), st(GO, "affected", aliases=[CVE], product=FIPS)]),
        ("the alias statement suppresses, the CVE statement does not",
         [st(CVE, "affected"), st(GO, aliases=[CVE], product=FIPS)]),
        ("the alias statement names no package version",
         [st(CVE), st(GO, "under_investigation", subs=["pkg:generic/busybox"], aliases=[CVE])])):
    refused("contradiction by alias: " + label, statements, "contradict")

for label, statements in (
        ("both suppress", [st(CVE), st(GO, "fixed", aliases=[CVE], product=FIPS)]),
        ("another package", [st(CVE), st(GO, "affected", subs=["pkg:generic/zlib@1.3"], aliases=[CVE])])):
    rc, err, _, _, _ = run(statements)
    check("one CVE under two names, %s: no contradiction" % label, rc == 0, err)

with open(os.path.join(ROOT, "build", "melange.yaml")) as fh:
    REAL_GO = re.search(r"^\s*uri: https://go\.dev/dl/go(\d+\.\d+\.\d+)\.linux-", fh.read(), re.M).group(1)


def purl_only(purl):
    return {"identifiers": {"purl": purl}}


for label, earlier, later, count in (
        ("the same purl", BUSYBOX, BUSYBOX, 1),
        ("another version", BUSYBOX, "pkg:generic/busybox@1.36.1", 2),
        ("a generic name in another case", BUSYBOX, "pkg:generic/BusyBox@1.37.0", 2),
        ("another namespace", "pkg:golang/github.com/a/lib@v1.0.0", "pkg:golang/github.com/b/lib@v1.0.0", 2),
        ("another type", "pkg:golang/stdlib@" + REAL_GO, "pkg:generic/stdlib@go" + REAL_GO, 2),
        ("a module path in another case", "pkg:golang/github.com/Acme/Lib@v1.0.0",
         "pkg:golang/github.com/acme/lib@v1.0.0", 1),
        ("a module version in another case", "pkg:golang/github.com/a/lib@v1.0.0-RC1",
         "pkg:golang/github.com/a/lib@v1.0.0-rc1", 2),
        ("the later one by identifiers.purl", BUSYBOX, purl_only(BUSYBOX), 1),
        ("the earlier one by identifiers.purl", purl_only(BUSYBOX), BUSYBOX, 1),
        ("identifiers.purl of another version", BUSYBOX, purl_only("pkg:generic/busybox@1.36.1"), 2)):
    rc, err, rules, vulns, _ = run([st(CVE, subs=[earlier]), st(CVE, "fixed", subs=[later])])
    check("a later statement, %s: %d rule(s)" % (label, count),
          rc == 0 and len(rules) == count and len(vulns) == count and " is fixed in " in rules[-1]["description"],
          (err, [r["description"] for r in rules]))


def recipe(*lines):
    tree = tempfile.mkdtemp()
    shutil.copytree(os.path.join(ROOT, "bin"), os.path.join(tree, "bin"))
    os.mkdir(os.path.join(tree, "build"))
    with open(os.path.join(tree, "build", "melange.yaml"), "w") as fh:
        fh.write("package:\n  name: fscache\npipeline:\n")
        for arch, line in zip(("x86_64", "aarch64"), lines):
            fh.write("  - uses: fetch\n    if: ${{build.arch}} == '%s'\n    with:\n      %s\n"
                     "      expected-sha256: %s\n      delete: true\n" % (arch, line, "0" * 64))
        fh.write("  - runs: |\n      true\n")
    return tree


def uri(version, arch):
    return "uri: https://go.dev/dl/go%s.linux-%s.tar.gz" % (version, arch)


STDLIB = [st(CVE, subs=["pkg:golang/stdlib@9.8.7", "pkg:golang/stdlib@9.8.6"])]
for label, tree in (
        ("both fetch steps name one version", recipe(uri("9.8.7", "amd64"), uri("9.8.7", "arm64"))),
        ("a commented-out uri line beside the real one",
         recipe("# %s\n      %s" % (uri("9.8.6", "amd64"), uri("9.8.7", "amd64")), uri("9.8.7", "arm64")))):
    rc, err, rules, vulns, _ = run(STDLIB, tree)
    packages = [r["filterCriteria"]["vulnerablePackages"][0]["version"]["value"] for r in rules]
    check(label + ": only the shipped stdlib version is in the files",
          rc == 0 and packages == ["go9.8.7"] and "9.8.6" not in json.dumps([rules, vulns]), (rc, err, packages))
    check(label + ": the version left out is named on stderr", "left out" in err and "9.8.6" in err, err)

for label, tree in (
        ("two versions", recipe(uri("9.8.7", "amd64"), uri("9.8.6", "arm64"))),
        ("no go.dev uri", recipe("uri: https://example.com/a.tar.gz", "uri: https://example.com/b.tar.gz")),
        ("only commented-out uri lines", recipe("# " + uri("9.8.7", "amd64"), "# " + uri("9.8.7", "arm64")))):
    refused("melange.yaml with %s is refused" % label, STDLIB, "melange.yaml", tree)

print("vex-forms: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
PY
