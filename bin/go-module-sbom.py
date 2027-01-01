#!/usr/bin/env python3
"""Write the Go module list SBOM from the binary's own embedded module list.

  go-module-sbom.py --modules vendor/modules.txt --provenance FILE --buildinfo FILE --out FILE [--name N] [--version V]

--buildinfo is the output of `go version -m -json` for the binary. Every module it embeds must be in both
vendor/modules.txt and dependency-provenance.json at the same version (a subset check: a vendored module the binary
does not embed is in the dependency list, not here). Anything this tool cannot resolve (a replaced module, a missing
input) refuses with exit 2. The output has a fixed creation time, so two runs are byte-equal.

NTIA minimum elements: the root package (the binary) names its supplier, the document DESCRIBES the root package, the
root DEPENDS_ON each embedded module, and the creators are the organization and this tool. The supplier string is the
one melange writes for --namespace fosterstack (pkg/sbom/package.go), so both SBOMs of one package name one supplier.
A module names NOASSERTION: the binary's module list carries no supplier. The fixed creation time deviates from the NTIA
timestamp element on purpose: a real build time would give two builds of the same inputs different bytes.
"""
import argparse
import json
import sys

SUPPLIER = "Organization: Fosterstack"
NAMESPACE_BASE = "https://fosterstack.invalid/spdx/go-modules/"


def refuse(msg):
    print("go-module-sbom: " + msg, file=sys.stderr)
    sys.exit(2)


def read_vendored(path):
    mods = {}
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except OSError as e:
        refuse("cannot read %s: %s" % (path, e))
    for ln in lines:
        if not ln.startswith("# "):
            continue
        parts = ln[2:].split()
        if "=>" in parts:
            refuse("%s: a replace line cannot be resolved: %s" % (path, ln))
        if len(parts) != 2:
            refuse("%s: unparseable module line: %s" % (path, ln))
        mods[parts[0]] = parts[1]
    return mods


def read_provenance(path):
    try:
        d = json.load(open(path, encoding="utf-8"))
        return {m["path"]: m["version"] for m in d["modules"]}
    except (OSError, ValueError, KeyError, TypeError) as e:
        refuse("cannot read %s: %s" % (path, e))


def read_embedded(path):
    """{module path: version} of the modules the binary embeds"""
    try:
        with open(path, encoding="utf-8") as f:
            modules = json.load(f).get("Deps", [])
        replaced = [m["Path"] for m in modules if "Replace" in m]
        embedded = {m["Path"]: m["Version"] for m in modules}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        refuse("cannot read %s: %s" % (path, e))
    if replaced:
        refuse("%s: a replaced module cannot be resolved: %s" % (path, ", ".join(replaced)))
    return embedded


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--modules", required=True)
    ap.add_argument("--provenance", required=True)
    ap.add_argument("--buildinfo", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--name", default="fscache", help="the apk the binary ships in: fscache or fscache-fips")
    ap.add_argument("--version", help="its apk version, e.g. 0.3.0 or 0.3.0_rc1")
    a = ap.parse_args()
    vend, prov, emb = read_vendored(a.modules), read_provenance(a.provenance), read_embedded(a.buildinfo)
    bad = []
    for p, v in sorted(emb.items()):
        if vend.get(p) != v:
            bad.append("%s@%s is embedded but %s in %s" % (
                p, v, "not vendored" if p not in vend else "vendored as " + vend[p], a.modules))
        if prov.get(p) != v:
            bad.append("%s@%s is embedded but %s in %s" % (
                p, v, "absent" if p not in prov else "recorded as " + prov[p], a.provenance))
    if bad:
        refuse("module list does not match the binary:\n  " + "\n  ".join(bad))
    # one URI per document (SPDX 2.3); the recipes say epoch 0, so the apk is VERSION-r0
    ident = a.name if a.version is None else "%s@%s-r0" % (a.name, a.version)
    root = {"SPDXID": "SPDXRef-fscache", "name": a.name, "supplier": SUPPLIER,
            "downloadLocation": "NOASSERTION", "filesAnalyzed": False}
    if a.version is not None:
        full = a.version + "-r0"
        root["versionInfo"] = full
        root["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                 "referenceLocator": "pkg:apk/fosterstack/%s@%s" % (a.name, full)}]
    mods = [{"SPDXID": "SPDXRef-gomod-%d" % i, "name": p, "versionInfo": v, "supplier": "NOASSERTION",
             "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
             "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                               "referenceLocator": "pkg:golang/%s@%s" % (p, v)}]}
            for i, (p, v) in enumerate(sorted(emb.items()))]
    rels = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
             "relatedSpdxElement": "SPDXRef-fscache"}]
    rels += [{"spdxElementId": "SPDXRef-fscache", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": m["SPDXID"]}
             for m in mods]
    doc = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
           "name": "fscache-go-modules", "documentNamespace": NAMESPACE_BASE + ident,
           "creationInfo": {"created": "1970-01-01T00:00:00Z", "creators": [SUPPLIER, "Tool: go-module-sbom"]},
           "packages": [root] + mods, "relationships": rels}
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main()
