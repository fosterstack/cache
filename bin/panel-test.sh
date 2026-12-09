#!/usr/bin/env bash
# proves: REQ-REL-017-AC19, REQ-SCAN-003-AC1, REQ-SCAN-003-AC2, REQ-SCAN-003-AC3, REQ-SCAN-004-AC2, REQ-SCAN-005-AC1, REQ-SCAN-005-AC2, REQ-SCAN-006-AC1, REQ-SCAN-009-AC5, REQ-SCAN-010-AC3, REQ-REL-004-AC3
# The scanner panel's tally (bin/panel.py; scanner-panel rules 3-6, ratified Oct 2), offline: each scanner's
# real output shape per image, written as fixtures. Asserts the package counts (zero = did not run), the quorum
# per image, VEX filtering for Inspector and Google, the merge into one finding "seen by N of M", reporting
# only at two or more scanners, and that unique findings are only listed for the auditor (rule 9, Oct 3).
set -euo pipefail
TMPDIR=$(mktemp -d); export TMPDIR; trap 'rm -rf "$TMPDIR"' EXIT  # python tempfile and mktemp dirs all live under this one, removed on exit
here=$(cd "$(dirname "$0")" && pwd)
python3 - "$here/panel.py" "$here/../test-evidence/vex-scope/busybox.openvex.json" <<'PY'
import importlib.util, json, os, shutil, sys, tempfile
spec = importlib.util.spec_from_file_location("panel", sys.argv[1]); P = importlib.util.module_from_spec(spec); spec.loader.exec_module(P)
VEX = sys.argv[2]
passed = failed = 0
def check(name, ok, got=""):
    global passed, failed
    if ok: passed += 1; print("ok:", name)
    else: failed += 1; print("FAIL:", name, "->", got)

IMAGES = ["%s-%s" % (v, a) for v in ("production", "fips") for a in ("amd64", "arm64")]
def W(d, name, obj):
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "w") as f:
        f.write(obj if isinstance(obj, str) else json.dumps(obj))

def grype(d, pkgs, vulns):     # CycloneDX from `grype --vex ... -o cyclonedx-json` (VEX already applied by grype)
    comps = [{"bom-ref": "r%d" % i, "name": n, "version": v, "purl": "pkg:generic/%s@%s" % (n, v)} for i, (n, v) in enumerate(pkgs)]
    ref = {(c["name"], c["version"]): c["bom-ref"] for c in comps}
    files = [{"bom-ref": "f%d" % i, "type": "file", "name": "/usr/lib/f%d" % i} for i in range(5)] if pkgs else []
    W(d, "result.cdx.json", {"bomFormat": "CycloneDX", "components": comps + files,
      "vulnerabilities": [{"id": c, "affects": [{"ref": ref[(n, v)]}]} for c, n, v in vulns]})
def scout(d, pkgs, vulns):     # `docker scout sbom --format json` + `docker scout cves --format gitlab --vex-location`
    W(d, "sbom.json", {"artifacts": [{"name": n, "version": v, "purl": "pkg:generic/%s@%s" % (n, v)} for n, v in pkgs]})
    W(d, "cves.json", {"vulnerabilities": [{"identifiers": [{"type": "cve", "value": c}],
      "location": {"dependency": {"package": {"name": n}, "version": v}}} for c, n, v in vulns]})
def inspector(d, pkgs, vulns): # inspector-sbomgen CycloneDX + the ScanSbom answer (no VEX: our pipeline filters)
    kind = lambda n: "golang" if n == "stdlib" else "generic"   # the Go standard library is a Go package
    comps = [{"bom-ref": "c%d" % i, "name": n, "version": v, "purl": "pkg:%s/%s@%s" % (kind(n), n, v)} for i, (n, v) in enumerate(pkgs)]
    ref = {(c["name"], c["version"]): c["bom-ref"] for c in comps}
    W(d, "sbom.cdx.json", {"bomFormat": "CycloneDX", "components": comps})
    W(d, "scan.json", {"sbom": {"bomFormat": "CycloneDX", "components": comps,
      "vulnerabilities": [{"id": c, "affects": [{"ref": ref[(n, v)]}]} for c, n, v in vulns]}})
def google(d, pkgs, vulns):    # the package list gcloud sent + `list-vulnerabilities` (no VEX: our pipeline filters)
    W(d, "packages.json", [{"package": n, "version": v, "packageType": "OS"} for n, v in pkgs])
    W(d, "vulns.json", [{"noteName": "projects/goog-vulnz/notes/" + c, "vulnerability": {"shortDescription": c,
      "packageIssue": [{"affectedPackage": n, "affectedVersion": {"fullName": v}}]}} for c, n, v in vulns])
WRITE = {"grype": grype, "scout": scout, "inspector": inspector, "google": google}

BASE = [("tzdata", "2026c"), ("busybox", "1.37.0"), ("golang.org/x/sys", "0.47.0")]
def tree(spec=None, skip=()):
    """spec: {(scanner, image): [vulns]}; every expected (scanner, image) gets BASE packages unless skipped."""
    root = tempfile.mkdtemp()
    for s, imgs in P.EXPECTED.items():
        for img in imgs:
            if (s, img) in skip or s in skip:
                continue
            WRITE[s](os.path.join(root, s, img), BASE, (spec or {}).get((s, img), []))
    return root
def dirs_of(root):             # the direct tree is <root>/<scanner>/<image>; a skipped scanner's folder is simply not there
    return {s_: os.path.join(root, s_) for s_ in P.EXPECTED}
def judge(root):
    return P.tally(root, P.load_vex(VEX), dirs_of(root))

# --- rule 1 shape the judge expects (the workflow wiring test checks the jobs)
check("the expected set: Grype, Scout, Inspector on all four images (production and fips, each on both architectures); Google on the two amd64 images only",
      all(sorted(P.EXPECTED[s]) == sorted(IMAGES) for s in ("grype", "scout", "inspector"))
      and sorted(P.EXPECTED["google"]) == sorted(i for i in IMAGES if i.endswith("amd64")), P.EXPECTED)

# --- rule 3: package counts; zero / empty / unparsable = did not run
r = tree(); v = judge(r)
check("package counts are reported per scanner per image, packages only (Grype's file components are not packages)", v["images"]["production-amd64"]["counts"] == {"google": 3, "grype": 3, "inspector": 3, "scout": 3}, v["images"]["production-amd64"])
r = tree(); W(os.path.join(r, "grype", "production-amd64"), "result.cdx.json", {"bomFormat": "CycloneDX",
    "components": [{"bom-ref": "f1", "type": "file", "name": "/etc/passwd"}]})   # files but no package: did not run
W(os.path.join(r, "scout", "production-amd64"), "sbom.json", "")
W(os.path.join(r, "inspector", "production-amd64"), "scan.json", "{not json")
os.remove(os.path.join(r, "google", "production-amd64", "vulns.json"))
v = judge(r)
check("zero packages, an empty file, an unparsable file and a missing answer are 'did not run', never clean",
      sorted(v["images"]["production-amd64"]["did_not_run"]) == ["google", "grype", "inspector", "scout"], v["images"]["production-amd64"])
# --- rule 3: quorum
check("an amd64 image with no scanner left does not count", v["images"]["production-amd64"]["counts_for_day"] is False)
r = tree(skip={("google", "production-amd64")}); v = judge(r)
check("an amd64 image with 3 of 4 counts", v["images"]["production-amd64"]["counts_for_day"] is True)
check("a scanner that did not run fails the run (exit 2) even when the image keeps its quorum",
      v["exit"] == 2 and v["scanner_failures"] == ["google on production-amd64"] and not v["not_counted"], (v["exit"], v["scanner_failures"]))
r = tree(); W(os.path.join(r, "scout", "fips-amd64"), "cves.json", {})
W(os.path.join(r, "grype", "fips-amd64"), "result.cdx.json", {"components": [{"purl": "pkg:generic/a@1", "name": "a"}]})
W(os.path.join(r, "inspector", "fips-amd64"), "sbom.cdx.json", {"components": [{"purl": "pkg:generic/a@1", "name": "a"}]})
W(os.path.join(r, "google", "fips-amd64"), "packages.json", [{}, {"package": ""}])
v = judge(r)
check("structurally incomplete answers (no bomFormat, empty package records) are did not run",
      v["images"]["fips-amd64"]["did_not_run"] == ["google", "grype", "inspector", "scout"], v["images"]["fips-amd64"])
r = tree(); W(os.path.join(r, "scout", "fips-amd64"), "cves.json", {})
W(os.path.join(r, "grype", "fips-amd64"), "result.cdx.json", {"bomFormat": "CycloneDX", "components": [{"type": "file", "name": "/x", "purl": "not-a-purl"}, {"type": "library", "name": "b", "purl": "pkg:"}], "vulnerabilities": []})
W(os.path.join(r, "inspector", "fips-amd64"), "sbom.cdx.json", {"bomFormat": "CycloneDX", "components": [{"type": "file", "name": "/x", "purl": "not-a-purl"}], "vulnerabilities": []})
v = judge(r)
check("a CycloneDX inventory whose only purl strings are not package URLs (not-a-purl, pkg:) holds no package: grype and inspector did not run",
      "grype" in v["images"]["fips-amd64"]["did_not_run"] and "inspector" in v["images"]["fips-amd64"]["did_not_run"], v["images"]["fips-amd64"])
check("an incomplete Scout answer (no vulnerabilities list) is did not run", "scout" in v["images"]["fips-amd64"]["did_not_run"], v["images"]["fips-amd64"])
r = tree(skip={("scout", "production-arm64")}); v = judge(r)
check("an arm64 image with 2 of its 3 does not count (all three must run)", v["images"]["production-arm64"]["counts_for_day"] is False, v["images"]["production-arm64"])
check("an image that does not count fails the run (exit 2), never clean", v["exit"] == 2 and "production-arm64" in v["not_counted"], (v["exit"], v.get("not_counted")))
r = tree(); v = judge(r)
check("all four images counted and no finding -> clean (exit 0)", v["exit"] == 0 and not v["not_counted"], v["exit"])

# --- rule 4: Inspector and Google results are filtered against the VEX; Grype and Scout arrive filtered
covered = ("CVE-2025-60876", "busybox", "1.37.0")      # covered by our published VEX
r = tree({("inspector", "production-amd64"): [covered, ("CVE-2099-0001", "tzdata", "2026c")],
          ("google", "production-amd64"): [covered, ("CVE-2099-0001", "tzdata", "2026c")]}); v = judge(r)
ids = sorted((f["id"], f["seen_by"] and tuple(f["seen_by"])) for f in v["findings"])
check("Inspector's and Google's VEX-covered finding is dropped; the uncovered one remains, seen by both",
      ids == [("CVE-2099-0001", ("google", "inspector"))], ids)
check("the dropped finding is recorded as covered by the VEX", any(c["id"] == "CVE-2025-60876" for c in v["vex_covered"]), v["vex_covered"])

# --- REQ-AUD-13 AC7 (req13-ac7-covered-keeps-scanner-data): a sighting hidden by our statement keeps its scanner's own severity, fixed version and aliases
def inspector_one(d, vuln):    # one Inspector image whose only finding is `vuln` (the covered busybox), with what the scanner said about it
    comps = [{"bom-ref": "c%d" % i, "name": n, "version": v, "purl": "pkg:generic/%s@%s" % (n, v)} for i, (n, v) in enumerate(BASE)]
    W(d, "sbom.cdx.json", {"bomFormat": "CycloneDX", "components": comps})
    W(d, "scan.json", {"sbom": {"bomFormat": "CycloneDX", "components": comps, "vulnerabilities": [dict(vuln, id="CVE-2025-60876", affects=[{"ref": "c1"}])]}})
r = tree()
inspector_one(os.path.join(r, "inspector", "production-amd64"),
              {"ratings": [{"severity": "high"}], "references": [{"id": "GHSA-aaaa-bbbb-cccc"}],
               "properties": [{"name": "amazon:inspector:sbom_scanner:fixed_version:c1", "value": "1.37.1"}]})
inspector_one(os.path.join(r, "inspector", "fips-amd64"), {})
v = P.tally(r, P.load_vex(VEX), dirs_of(r))
by_img = {c["image"]: c for c in v["vex_covered"] if c["scanner"] == "inspector" and c["id"] == "CVE-2025-60876"}
rich, bare = by_img.get("production-amd64", {}), by_img.get("fips-amd64", {})
check("req13-ac7-covered-keeps-scanner-data: a hidden sighting carries its scanner's severity, fixed version and aliases",
      (rich.get("severity"), rich.get("fixed_version"), rich.get("aliases")) == ("high", "1.37.1", ["GHSA-aaaa-bbbb-cccc"]), rich)
check("req13-ac7-covered-keeps-scanner-data: a hidden sighting the scanner gave no severity or fix has none (null, never guessed)",
      "severity" in bare and "fixed_version" in bare and bare["severity"] is None and bare["fixed_version"] is None and not bare.get("aliases"), bare)

# --- rule 4 with the auditor's per-image statements: a statement scoped to one image filters only that image, and
# its encoded purl version (%2B) matches the decoded version the scanner reports
vexf = os.path.join(tempfile.mkdtemp(), "v.json")
json.dump({"@context": "x", "statements": [{"vulnerability": {"name": "CVE-2099-0009"}, "status": "not_affected",
    "products": [{"@id": "pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache&variant=production&arch=amd64",
                  "subcomponents": [{"@id": "pkg:deb/debian/tzdata@2026%63?arch=all"}]}]}]}, open(vexf, "w"))   # %63 = c
row = ("CVE-2099-0009", "tzdata", "2026c")
r = tree({(s_, img): [row] for s_ in ("inspector", "google") for img in ("production-amd64", "fips-amd64")})
v = P.tally(r, P.load_vex(vexf), dirs_of(r))
check("a per-image statement filters only its own image (Codex r2 B2) and matches the decoded version (r2 R9)",
      [f["image"] for f in v["findings"]] == ["fips-amd64"] and [c["image"] for c in v["vex_covered"]] == ["production-amd64", "production-amd64"],
      ([f["image"] for f in v["findings"]], v["vex_covered"]))

# a version written %2541 is the text %41 after ONE decode (not "A" after two); one statement whose product covers both
# images feeds both indexes, so a second decode applied per image over the shared statement shows in either
vexd = os.path.join(tempfile.mkdtemp(), "d.json")
json.dump({"@context": "x", "statements": [{"vulnerability": {"name": "CVE-2099-0010"}, "status": "not_affected",
    "products": [{"@id": "pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache",
                  "subcomponents": [{"@id": "pkg:generic/tzdata@%2541"}]}]}]}, open(vexd, "w"))
idx2 = P.load_vex(vexd)
got = {img: {k: [sorted(subs) for subs, _ in e] for k, e in idx2[img].items()}
       for img in ("production-amd64", "fips-amd64")}
check("a purl version written %2541 loads as the version %41 in both images' indexes, never decoded twice",
      all(g == {"CVE-2099-0010": [[("tzdata", "%41")]]} for g in got.values()), got)

# --- the same exact scope grammar as the PR gate (inspector-gate.py::scope_of; cache#548 rulings): a product whose qualifiers are not exactly
# repository_url/variant/arch, lower-case, once each, non-blank, with known values covers NO image, so the finding stays on every image
R = "pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache"
def scoped_vex(product, name):
    f = os.path.join(tempfile.mkdtemp(), name)
    json.dump({"@context": "x", "statements": [{"vulnerability": {"name": "CVE-2099-0009"}, "status": "not_affected",
        "products": [{"@id": product, "subcomponents": [{"@id": "pkg:generic/tzdata@2026c"}]}]}]}, open(f, "w"))
    return f
def covered_images(product, name):
    r = tree({(s_, img): [row] for s_ in ("inspector", "google") for img in ("production-amd64", "fips-amd64", "production-arm64", "fips-arm64")
              if s_ == "inspector" or img.endswith("amd64")})
    v = P.tally(r, P.load_vex(scoped_vex(product, name)), dirs_of(r))
    return sorted({c["image"] for c in v["vex_covered"]})
check("a well-formed variant+arch scope covers its image only", covered_images(R + "&variant=production&arch=amd64", "ok.json") == ["production-amd64"],
      covered_images(R + "&variant=production&arch=amd64", "ok.json"))
check("a variant-only scope covers both arches of that variant", covered_images(R + "&variant=fips", "v.json") == ["fips-amd64", "fips-arm64"],
      covered_images(R + "&variant=fips", "v.json"))
check("an unscoped repository product still covers every image", len(covered_images(R, "u.json")) == 4, covered_images(R, "u.json"))
for i, q in enumerate(["&VARIANT=production&ARCH=amd64", "&variant=production&ARCH=amd64", "&Arch=amd64", "&architecture=amd64", "&arch=amd64&arch=arm64",
                       "&arch=amd64&ARCH=arm64", "&variant=&arch=amd64", "&variant=%70roduction", "&arch=%61md64", "&variant=debug", "&arch=riscv64", "&arch",
                       "&color=red&arch=amd64", "&variant=production&variant=production"]):
    got = covered_images(R + q, "bad%d.json" % i)
    check("a malformed scope (%s) covers no image" % q, got == [], got)
for i, pid in enumerate([R + "@sha256:abc", "pkg:oci/cache?repository_url=ghcr.io/other/cache", "pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache-candidates&arch=amd64"]):
    got = covered_images(pid, "pin%d.json" % i)
    check("a pinned or foreign product (%s) covers no image" % pid, got == [], got)

def id_images(at, purl, name):
    f = os.path.join(tempfile.mkdtemp(), name)
    json.dump({"@context": "x", "statements": [{"vulnerability": {"name": "CVE-2099-0009"}, "status": "not_affected",
        "products": [{"@id": at, "identifiers": {"purl": purl}, "subcomponents": [{"@id": "pkg:generic/tzdata@2026c"}]}]}]}, open(f, "w"))
    r = tree({(s_, img): [row] for s_ in ("inspector", "google") for img in ("production-amd64", "fips-amd64", "production-arm64", "fips-arm64")
              if s_ == "inspector" or img.endswith("amd64")})
    return len({c["image"] for c in P.tally(r, P.load_vex(f), dirs_of(r))["vex_covered"]})
check("an empty @id beside an identifiers.purl of our image covers nothing (the @id that is present is the id, as the rescan reads it)", id_images("", R, "e1.json") == 0)
check("a null @id beside an identifiers.purl is that purl", id_images(None, R, "e2.json") == 4)

# --- the latest statement per vulnerability, product and subcomponent set wins (rc-5a, ruling cache-667 item 4): a later `affected` retracts an earlier `not_affected`
def lw_images(statuses, name):
    f = os.path.join(tempfile.mkdtemp(), name)
    sts = []
    for status, ts in statuses:
        st_ = {"vulnerability": {"name": "CVE-2099-0009"}, "status": status, "products": [{"@id": R, "subcomponents": [{"@id": "pkg:generic/tzdata@2026c"}]}]}
        if ts: st_["timestamp"] = ts
        sts.append(st_)
    json.dump({"@context": "x", "statements": sts}, open(f, "w"))
    r = tree({(s_, img): [row] for s_ in ("inspector", "google") for img in ("production-amd64", "fips-amd64", "production-arm64", "fips-arm64")
              if s_ == "inspector" or img.endswith("amd64")})
    return len({c["image"] for c in P.tally(r, P.load_vex(f), dirs_of(r))["vex_covered"]})
check("latest wins: not_affected alone covers every image", lw_images([("not_affected", None)], "lw0.json") == 4)
check("latest wins: a later affected retracts the earlier not_affected, and as the winner covers findings that have no fixed version (every image)", lw_images([("not_affected", None), ("affected", None)], "lw1.json") == 4)
check("latest wins: affected then not_affected covers", lw_images([("affected", None), ("not_affected", None)], "lw2.json") == 4)
check("latest wins: the timestamps decide when both parse", lw_images([("not_affected", "2026-02-01T00:00:00Z"), ("affected", "2026-01-01T00:00:00Z")], "lw3.json") == 4)

# --- the owner's rule: an affected statement is the partner of a CVE with no fix; once the scanner records a fixed version it covers nothing (not_affected and fixed cover either way)
def fx_covered(statuses, fixed, scanner="inspector"):
    """vex_covered / findings ids for production-amd64 where `scanner` reports CVE-2099-0009 on tzdata 2026c with the given fixed version (None = none)."""
    f = os.path.join(tempfile.mkdtemp(), "fx.json")
    sts = []
    for status, ts in statuses:
        st_ = {"vulnerability": {"name": "CVE-2099-0009"}, "status": status, "products": [{"@id": R, "subcomponents": [{"@id": "pkg:generic/tzdata@2026c"}]}]}
        if ts: st_["timestamp"] = ts
        sts.append(st_)
    json.dump({"@context": "x", "statements": sts}, open(f, "w"))
    r = tree()
    d = os.path.join(r, scanner, "production-amd64")
    comps = [{"bom-ref": "c%d" % i, "name": n, "version": v, "purl": "pkg:generic/%s@%s" % (n, v)} for i, (n, v) in enumerate(BASE)]
    if scanner == "inspector":
        vuln = {"id": "CVE-2099-0009", "affects": [{"ref": "c0"}]}
        if fixed: vuln["properties"] = [{"name": "amazon:inspector:sbom_scanner:fixed_version:c0", "value": fixed}]
        W(d, "scan.json", {"sbom": {"bomFormat": "CycloneDX", "components": comps, "vulnerabilities": [vuln]}})
    else:
        pi = {"affectedPackage": "tzdata", "affectedVersion": {"fullName": "2026c"}}
        if fixed: pi.update(fixedVersion={"fullName": fixed}, fixAvailable=True)
        W(d, "vulns.json", [{"noteName": "projects/goog-vulnz/notes/CVE-2099-0009", "vulnerability": {"shortDescription": "CVE-2099-0009", "packageIssue": [pi]}}])
    v = P.tally(r, P.load_vex(f), dirs_of(r))
    return sorted(c["id"] for c in v["vex_covered"] if c["scanner"] == scanner), sorted(x["id"] for x in v["findings"] if scanner in x["seen_by"])
AFF, NOT, FIX = [("affected", None)], [("not_affected", None)], [("fixed", None)]
for sc in ("inspector", "google"):
    check("%s: an affected statement covers a finding that has no fixed version" % sc, fx_covered(AFF, None, sc) == (["CVE-2099-0009"], []), fx_covered(AFF, None, sc))
    check("%s: an affected statement does NOT cover a finding that has a fixed version (it stays a finding)" % sc, fx_covered(AFF, "2026d", sc) == ([], ["CVE-2099-0009"]), fx_covered(AFF, "2026d", sc))
    check("%s: not_affected covers a finding that has a fixed version" % sc, fx_covered(NOT, "2026d", sc) == (["CVE-2099-0009"], []), fx_covered(NOT, "2026d", sc))
    check("%s: fixed covers a finding that has a fixed version" % sc, fx_covered(FIX, "2026d", sc) == (["CVE-2099-0009"], []), fx_covered(FIX, "2026d", sc))
    check("%s: a later affected retracts the not_affected: a finding with a fixed version stays" % sc, fx_covered(NOT + AFF, "2026d", sc) == ([], ["CVE-2099-0009"]), fx_covered(NOT + AFF, "2026d", sc))
    check("%s: a later affected is the winner and covers a finding with no fixed version" % sc, fx_covered(NOT + AFF, None, sc) == (["CVE-2099-0009"], []), fx_covered(NOT + AFF, None, sc))
    check("%s: under_investigation covers nothing, fixed version or not" % sc, fx_covered([("under_investigation", None)], None, sc) == ([], ["CVE-2099-0009"]), fx_covered([("under_investigation", None)], None, sc))

# --- post-merge rulings on cache#563 (P-1, P-2): a product known only by identifiers.purl is read like the gate's vex_index reads it, and the
# product's REPOSITORY must be this image's (cache), as rescan-statement.py::_vex_match requires
def vex_with_products(products, name):
    f = os.path.join(tempfile.mkdtemp(), name)
    json.dump({"@context": "x", "statements": [{"vulnerability": {"name": "CVE-2099-0009"}, "status": "not_affected", "products": products}]}, open(f, "w"))
    return f
def covered_by(products, name):
    r = tree({(s_, img): [row] for s_ in ("inspector", "google") for img in ("production-amd64", "fips-amd64", "production-arm64", "fips-arm64")
              if s_ == "inspector" or img.endswith("amd64")})
    sub = [{"@id": "pkg:generic/tzdata@2026c"}]
    v = P.tally(r, P.load_vex(vex_with_products([dict(p_, subcomponents=sub) for p_ in products], name)), dirs_of(r))
    return sorted({c["image"] for c in v["vex_covered"]})
CAND = "pkg:oci/cache-candidates?repository_url=ghcr.io/fosterstack/cache-candidates"
got = covered_by([{"identifiers": {"purl": R}}], "p1a.json")
check("a product known only by identifiers.purl, unscoped, covers all four images", len(got) == 4, got)
got = covered_by([{"identifiers": {"purl": R + "&variant=production&arch=amd64"}}], "p1b.json")
check("a purl-only product scoped to production/amd64 covers only that image", got == ["production-amd64"], got)
got = covered_by([{"@id": None, "identifiers": {"purl": R + "&variant=fips"}}], "p1c.json")
check('"@id": null with a purl behaves as the purl', got == ["fips-amd64", "fips-arm64"], got)
got = covered_by([{"identifiers": {"purl": R + "&arch=riscv64"}}], "p1d.json")
check("a malformed purl-only product still covers nothing", got == [], got)
got = covered_by([{"identifiers": "x"}], "p1e.json")
check("a product whose identifiers is not an object covers nothing (and does not crash the panel)", got == [], got)
got = covered_by([{"@id": CAND + "&variant=production&arch=amd64"}], "p2a.json")
check("a candidates-repository product scoped to production/amd64 covers no panel image", got == [], got)
got = covered_by([{"@id": CAND}], "p2b.json")
check("an unscoped candidates-repository product covers no panel image", got == [], got)
got = covered_by([{"@id": CAND}, {"@id": R + "&variant=fips&arch=arm64"}], "p2c.json")
check("a statement naming both repositories covers the real one only", got == ["fips-arm64"], got)
got = covered_by([{"@id": "pkg:golang/github.com/fosterstack/cache"}], "p2d.json")
check("the unversioned Go product still covers every image", len(got) == 4, got)
# Scanners spell the Go standard library with a go prefix; our statement does not
def go_covered(scanner, pkg, version, purl):
    root = tempfile.mkdtemp()
    WRITE[scanner](os.path.join(root, scanner, "production-amd64"), [(pkg, version)], [("CVE-2099-0027", pkg, version)])
    f = os.path.join(tempfile.mkdtemp(), "go.json")
    json.dump({"@context": "x", "statements": [{"vulnerability": {"name": "CVE-2099-0027"}, "status": "not_affected",
        "products": [{"@id": R + "&variant=production&arch=amd64", "subcomponents": [{"@id": purl}]}]}]}, open(f, "w"))
    v = P.tally(root, P.load_vex(f), {scanner: os.path.join(root, scanner)})
    return [c["id"] for c in v["vex_covered"]], [x["id"] for x in v["findings"]]
STD = "pkg:golang/stdlib@1.27.2"
check("AC1 a Google stdlib go1.27.2 finding is covered by the stdlib@1.27.2 statement",
      go_covered("google", "stdlib", "go1.27.2", STD) == (["CVE-2099-0027"], []), go_covered("google", "stdlib", "go1.27.2", STD))
check("AC2 a Google stdlib go1.27.3 finding is not covered by the stdlib@1.27.2 statement",
      go_covered("google", "stdlib", "go1.27.3", STD) == ([], ["CVE-2099-0027"]), go_covered("google", "stdlib", "go1.27.3", STD))
check("AC3 a go-prefixed version of another package is not covered",
      go_covered("google", "gopher", "go1.27.2", "pkg:generic/gopher@1.27.2") == ([], ["CVE-2099-0027"]),
      go_covered("google", "gopher", "go1.27.2", "pkg:generic/gopher@1.27.2"))
check("AC4 an Inspector stdlib 1.27.2 finding is covered by the stdlib@1.27.2 statement",
      go_covered("inspector", "stdlib", "1.27.2", STD) == (["CVE-2099-0027"], []), go_covered("inspector", "stdlib", "1.27.2", STD))
check("AC4 an Inspector stdlib go1.27.2 finding is covered by the stdlib@1.27.2 statement",
      go_covered("inspector", "stdlib", "go1.27.2", STD) == (["CVE-2099-0027"], []), go_covered("inspector", "stdlib", "go1.27.2", STD))
# R1: only the Go standard library loses the go prefix; any other package keeps its version as written
def purl_covered(finding_purl, name, version, stmt_purl):
    root = tempfile.mkdtemp()
    d = os.path.join(root, "inspector", "production-amd64")
    comps = [{"bom-ref": "c0", "name": name, "version": version, "purl": finding_purl}]
    W(d, "sbom.cdx.json", {"bomFormat": "CycloneDX", "components": comps})
    W(d, "scan.json", {"sbom": {"bomFormat": "CycloneDX", "components": comps,
                                "vulnerabilities": [{"id": "CVE-2099-0027", "affects": [{"ref": "c0"}]}]}})
    f = os.path.join(tempfile.mkdtemp(), "go.json")
    json.dump({"@context": "x", "statements": [{"vulnerability": {"name": "CVE-2099-0027"}, "status": "not_affected",
        "products": [{"@id": R + "&variant=production&arch=amd64", "subcomponents": [{"@id": stmt_purl}]}]}]}, open(f, "w"))
    v = P.tally(root, P.load_vex(f), {"inspector": os.path.join(root, "inspector")})
    return bool(v["vex_covered"]) and not v["findings"]
for what, fp, ver, sp, want in (
        ("R1 a golang stdlib finding at go1.27.2 is covered by the stdlib@1.27.2 statement", "pkg:golang/stdlib@go1.27.2", "go1.27.2", STD, True),
        ("R1 a golang stdlib finding at go1.27.3 is not covered by the stdlib@1.27.2 statement", "pkg:golang/stdlib@go1.27.3", "go1.27.3", STD, False),
        ("R1 a generic stdlib finding at go1.27.2 is NOT covered by a generic stdlib@1.27.2 statement", "pkg:generic/stdlib@go1.27.2", "go1.27.2", "pkg:generic/stdlib@1.27.2", False),
        ("R1 a generic stdlib finding at go1.27.2 is covered by a generic stdlib@go1.27.2 statement (exact)", "pkg:generic/stdlib@go1.27.2", "go1.27.2", "pkg:generic/stdlib@go1.27.2", True),
        ("R1 a generic stdlib finding at go1.27.2 whose purl the verdict refuses (a repeated qualifier) keeps its identity: NOT covered by a generic stdlib@1.27.2 statement", "pkg:generic/stdlib@go1.27.2?a=1&a=2", "go1.27.2", "pkg:generic/stdlib@1.27.2", False),
        ("R1 a generic stdlib finding at 1.27.2 is covered by a generic stdlib@1.27.2 statement", "pkg:generic/stdlib@1.27.2", "1.27.2", "pkg:generic/stdlib@1.27.2", True)):
    check(what, purl_covered(fp, "stdlib", ver, sp) == want, purl_covered(fp, "stdlib", ver, sp))
# a golang statement covers only a golang finding, and a golang finding only a golang statement
for what, fp, name, ver, sp in (
        ("R1 a generic stdlib finding at go1.27.2 is NOT covered by a golang stdlib@1.27.2 statement",
         "pkg:generic/stdlib@go1.27.2", "stdlib", "go1.27.2", "pkg:golang/stdlib@1.27.2"),
        ("R1 a golang stdlib finding at go1.27.2 is NOT covered by a generic stdlib@go1.27.2 statement",
         "pkg:golang/stdlib@go1.27.2", "stdlib", "go1.27.2", "pkg:generic/stdlib@go1.27.2"),
        ("R1 an apk busybox finding at 1.37.0 is NOT covered by a golang busybox@1.37.0 statement",
         "pkg:apk/alpine/busybox@1.37.0", "busybox", "1.37.0", "pkg:golang/busybox@1.37.0")):
    check(what, purl_covered(fp, name, ver, sp) is False, purl_covered(fp, name, ver, sp))
pub = P.load_vex(VEX)
want_ids = ["CVE-2024-51744", "CVE-2024-58251", "CVE-2025-46394", "CVE-2025-60876"]
check("the published VEX covers the same ids (the four CVEs and their aliases) on every one of the four images as before",
      len(pub) == 4 and len({tuple(sorted(pub[img])) for img in pub}) == 1 and set(want_ids) <= set(pub["production-amd64"]),
      {img: sorted(pub[img]) for img in pub})

# --- rules 5 and 6: merge, seen by N of M, report at two or more
r = tree({("inspector", "production-amd64"): [covered, ("CVE-2099-0001", "tzdata", "2026c")],
          ("google", "production-amd64"): [covered, ("CVE-2099-0001", "tzdata", "2026c")]}); v = judge(r)
f = v["findings"][0]
check("a finding carries the exact package identity a scanner gave (for a VEX statement scoped to it)",
      f["purls"] == ["pkg:generic/tzdata@2026c"], f.get("purls"))
check("one finding per CVE + package + version per image, 'seen by 2 of 4'", f["seen_by"] == ["google", "inspector"] and f["of"] == 4 and f["image"] == "production-amd64", f)
check("seen by two or more -> reported (the tracking issue), exit 1", f["status"] == "report" and v["exit"] == 1 and "CVE-2099-0001" in v["issue"], (f["status"], v["exit"]))
# the same package named the way each scanner names it is one finding: Grype's purl carries the distro
# namespace and an escaped version (pkg:deb/debian/libc-bin@2.36-9%2Bdeb12u1), Google names libc-bin 2.36-9+deb12u1
r = tree()
d = os.path.join(r, "grype", "production-amd64")
W(d, "result.cdx.json", {"bomFormat": "CycloneDX", "components": [
    {"bom-ref": "a", "name": "libc-bin", "version": "2.36-9+deb12u1", "purl": "pkg:deb/debian/libc-bin@2.36-9%2Bdeb12u1?arch=amd64&distro=debian-12"},
    {"bom-ref": "b", "name": "golang.org/x/net", "version": "v0.1.0", "purl": "pkg:golang/golang.org/x/net@v0.1.0"}],
    "vulnerabilities": [{"id": "CVE-2023-4911", "affects": [{"ref": "a"}]}, {"id": "GO-2099-0001", "affects": [{"ref": "b"}]}]})
google(os.path.join(r, "google", "production-amd64"), BASE, [("CVE-2023-4911", "libc-bin", "2.36-9+deb12u1"), ("go-2099-0001", "golang.org/x/net", "0.1.0")])
v = judge(r)
check("one finding across scanners' namings (distro namespace, escaped version, v-prefix, id case) -> seen by 2",
      sorted((f["id"], len(f["seen_by"])) for f in v["findings"]) == [("CVE-2023-4911", 2), ("GO-2099-0001", 2)], [(f["id"], f["package"], f["seen_by"]) for f in v["findings"]])
lib = [f for f in v["findings"] if f["id"] == "CVE-2023-4911"][0]
check("each scanner keeps its OWN package URL in its details; a scanner that reported none has none (handoff 0601: never borrowed)",
      lib["details"]["grype"].get("purl") == "pkg:deb/debian/libc-bin@2.36-9%2Bdeb12u1?arch=amd64&distro=debian-12" and "purl" not in lib["details"]["google"]
      and lib["purls"] == [lib["details"]["grype"]["purl"]], (lib["details"], lib["purls"]))
# one scanner naming one finding twice with two package URLs: its details keep the FIRST it reported, the finding keeps both
r = tree(); d = os.path.join(r, "grype", "fips-amd64")
W(d, "result.cdx.json", {"bomFormat": "CycloneDX", "components": [
    {"bom-ref": "a", "name": "libc-bin", "version": "2.36-9", "purl": "pkg:deb/debian/libc-bin@2.36-9?arch=amd64"},
    {"bom-ref": "b", "name": "libc-bin", "version": "2.36-9", "purl": "pkg:deb/debian/libc-bin@2.36-9?arch=all"}],
    "vulnerabilities": [{"id": "CVE-2023-4911", "affects": [{"ref": "a"}, {"ref": "b"}]}]})
v = judge(r); lib2 = [f for f in v["findings"] if f["id"] == "CVE-2023-4911"][0]
check("a scanner that names one finding with two package URLs keeps the first in its details; the finding lists both",
      lib2["details"]["grype"].get("purl") == "pkg:deb/debian/libc-bin@2.36-9?arch=amd64" and len(lib2["purls"]) == 2, (lib2["details"], lib2["purls"]))
# a scanner's package URL the verdict's grammar refuses is dropped (the finding still counts), so the tally never writes a verdict the auditor cannot read
r = tree(); d = os.path.join(r, "grype", "fips-amd64")
W(d, "result.cdx.json", {"bomFormat": "CycloneDX", "components": [
    {"bom-ref": "a", "name": "openssl", "version": "3.0.1", "purl": "pkg:deb/debian/openssl@3.0.1?arch="}],
    "vulnerabilities": [{"id": "CVE-2099-0777", "affects": [{"ref": "a"}]}]})
v = judge(r); bad = [f for f in v["findings"] if f["id"] == "CVE-2099-0777"][0]
check("a package URL outside the grammar is dropped from the finding and from the scanner's details; the finding is still reported",
      "purl" not in bad["details"]["grype"] and bad["purls"] == [] and bad["seen_by"] == ["grype"], (bad["details"], bad["purls"]))
BADPURL_ROOT = r
r = tree({("scout", "fips-arm64"): [("CVE-2099-0002", "tzdata", "2026c")]}); v = judge(r)
f = v["findings"][0]
check("a unique finding never reaches the issue; it is listed for the auditor, and alone does not fail the run",
      f["unique"] and f["of"] == 3 and f["status"] == "unique" and v["unique"] == [f] and not v["issue"] and v["exit"] == 0, (f, v["issue"], v["exit"]))
check("the rescan judges no unique finding (rule 9, owner Oct 3): no audit, no verdict, no history",
      not any(k in f for k in ("audits", "why", "path")) and not any(k in v for k in ("judgments", "misses", "log", "vex_proposals", "audit_errors")), sorted(v))

# --- rule 3 for Google: its package count is the list gcloud sent (from the --log-http request body)
log = """==== request start ====
uri: https://ondemandscanning.googleapis.com/v1/projects/p/locations/us/scans:analyzePackages?alt=json
Authorization: --- Token Redacted ---
== body start ==
{"packages": [{"os": "debian", "osVersion": "12", "package": "tzdata", "version": "2026c", "packageType": "OS"},
 {"package": "stdlib", "version": "go1.26.4", "packageType": "GO_STDLIB"}], "resourceUri": "x"}
== body end ==
==== request end ====
---- response start ----
{"name": "op"}
"""
got = P.google_packages(log)
check("Google's package count is read from the AnalyzePackages request it was sent", [p["package"] for p in got] == ["tzdata", "stdlib"], got)
check("a log with no request body gives no packages (did not run)", P.google_packages("==== request start ====\nnothing") == [], "")
import json as _gj
def _req(body):
    return "==== request start ====\n== body start ==\n" + body + "\n== body end ==\n==== request end ====\n"
_loc = [{"path": "/usr/lib/x"}]
_nested = _gj.dumps({"packages": [{"package": "libx", "version": "1", "fileLocation": _loc},
                                  {"package": "liby", "version": "2"}], "resourceUri": "x"})
got = P.google_packages(_req(_nested))
check("a package carrying a nested array (fileLocation) does not lose the body; both packages come back, field intact",
      [p.get("package") for p in got] == ["libx", "liby"] and got[0].get("fileLocation") == _loc, got)
got = P.google_packages(_req('{"packages": [{"package": "a"}]}')
                        + _req('{"packages": [{"package": "b"}, {"package": "c"}]}'))
check("two request bodies in one log give the packages of both, in order",
      [p.get("package") for p in got] == ["a", "b", "c"], got)
got = P.google_packages(_req("this is not json {") + _req('{"packages": [{"package": "ok"}]}'))
check("a body that is not JSON is skipped and a later good body is still read",
      [p.get("package") for p in got] == ["ok"], got)
_resp = "---- response start ----\n-- body start --\n" + '{"packages": [{"package": "resp"}]}' + "\n-- body end --\n"
got = P.google_packages(_req('{"packages": [{"package": "req"}]}') + _resp)
check("a response body holding a packages list is not read", [p.get("package") for p in got] == ["req"], got)
got = P.google_packages('{"packages": [{"package": "loose"}]}\n' + _resp)
check("a packages key outside any request body markers is not read", got == [], got)
_pp = {"packages": [{"package": "p1", "fileLocation": _loc}, {"package": "p2"}]}
got = P.google_packages(_req(_gj.dumps(_pp, indent=4)))
check("a multi-line pretty-printed request body is read", [p.get("package") for p in got] == ["p1", "p2"], got)
_mix = {"packages": [{"version": "1"}, "str", 7, None, {"package": ""}, {"package": "keep"}]}
got = P.google_packages(_req(_gj.dumps(_mix)))
check("entries without a package name and non-object entries are dropped",
      [p.get("package") for p in got] == ["keep"], got)
got = P.google_packages(_req("[1, 2]") + _req('{"resourceUri": "x"}') + _req('{"packages": "no"}')
                        + _req('{"packages": [{"package": "z"}]}'))
check("a body that is not an object or has no packages list is skipped without failing the others",
      [p.get("package") for p in got] == ["z"], got)

# --- 0600 option A (PR 2a): each scanner's own severity, fixed version and aliases travel in the verdict, per scanner, and a field the
# scanner does not report is ABSENT, never guessed. Shapes follow the vendors' documented schemas (CycloneDX 1.4+ ratings/references/
# affects.versions; GitLab dependency-scanning for Scout; Container Analysis PackageIssue for Google); no retained run has a finding, so
# the first real finding is the live proof of the key names.
check("severity names are normalised and an unknown one is absent", [P.norm_severity(x) for x in ("HIGH", "Critical", "moderate", "MINIMAL", "Info", "unknown", "", None, 3)]
      == ["high", "critical", "medium", "negligible", "negligible", None, None, None, None], "")
def put(d, name, obj):
    W(d, name, obj)
rich = {"id": "CVE-2099-0100", "ratings": [{"severity": "medium"}, {"severity": "high"}, {"severity": "info"}],
        "references": [{"id": "GHSA-aaaa-bbbb-cccc", "source": {"name": "GitHub"}}, {"id": "CVE-2099-0100"}],
        "affects": [{"ref": "r0", "versions": [{"version": "2026c", "status": "affected"}, {"version": "2026d", "status": "unaffected"}]}]}
bare = {"id": "CVE-2099-0101", "affects": [{"ref": "r0"}]}
gd = os.path.join(tempfile.mkdtemp(), "g")
put(gd, "result.cdx.json", {"bomFormat": "CycloneDX", "components": [{"bom-ref": "r0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}],
                            "vulnerabilities": [rich, bare]})
n_, found_ = P.read_grype(gd)
ex = {t[0]: t[4] for t in found_}
check("Grype's CycloneDX: highest rating and reference ids other than its own; a bare vulnerability has no details",
      ex["CVE-2099-0100"] == {"severity": "high", "aliases": ["GHSA-aaaa-bbbb-cccc"]} and ex["CVE-2099-0101"] == {}, ex)
check("Grype: a CycloneDX 'unaffected' version says which versions are not affected, not that it is the fix, so no fixed version is recorded",
      "fixed_version" not in ex["CVE-2099-0100"], ex)
idir = os.path.join(tempfile.mkdtemp(), "i")
put(idir, "sbom.cdx.json", {"bomFormat": "CycloneDX", "components": [{"bom-ref": "r0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}]})
put(idir, "scan.json", {"sbom": {"bomFormat": "CycloneDX", "components": [{"bom-ref": "r0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}],
                                 "vulnerabilities": [rich, bare]}})
kevv = {"id": "CVE-2099-0108", "ratings": [{"severity": "high"}, {"source": {"name": "CISA KEV Catalog", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}, "score": 1, "method": "other", "justification": "Listed in CISA KEV"}], "affects": [{"ref": "r0"}]}
negv = {"id": "CVE-2099-0109", "ratings": [{"severity": "none"}], "affects": [{"ref": "r0"}]}
nokev = {"id": "CVE-2099-0110", "ratings": [{"severity": "low"}, {"source": {"name": "CISA KEV Catalog"}, "method": "other", "justification": "something else"}], "affects": [{"ref": "r0"}]}
put(gd, "result.cdx.json", {"bomFormat": "CycloneDX", "components": [{"bom-ref": "r0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}],
                            "vulnerabilities": [rich, bare, kevv, negv, nokev]})
ex = {t[0]: t[4] for t in P.read_grype(gd)[1]}
check("Grype: its CISA KEV rating (method other, 'Listed in CISA KEV') is known-exploited; a different CISA justification is not; CycloneDX 'none' is negligible",
      ex["CVE-2099-0108"] == {"severity": "high", "known_exploited": True} and ex["CVE-2099-0109"] == {"severity": "negligible"}
      and ex["CVE-2099-0110"] == {"severity": "low"}, (ex["CVE-2099-0108"], ex["CVE-2099-0109"], ex["CVE-2099-0110"]))
misv = {"id": "CVE-2099-0111", "ratings": [{}, {"severity": None}, {"severity": "unknown"}, {"method": "EPSS", "score": 0.2}], "affects": [{"ref": "r0"}]}
negk = {"id": "CVE-2099-0112", "ratings": [{"severity": "low"}, {"source": {"name": "CISA KEV Catalog"}, "method": "other", "severity": "critical", "justification": "Not listed in CISA KEV"}], "affects": [{"ref": "r0"}]}
srck = {"id": "CVE-2099-0113", "ratings": [{"severity": "low"}, {"source": {"name": "someone"}, "method": "other", "severity": "critical", "justification": "Listed in CISA KEV"}], "affects": [{"ref": "r0"}]}
put(gd, "result.cdx.json", {"bomFormat": "CycloneDX", "components": [{"bom-ref": "r0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}],
                            "vulnerabilities": [rich, bare, kevv, negv, nokev, misv, negk, srck]})
ex = {t[0]: t[4] for t in P.read_grype(gd)[1]}
check("Grype: a missing, null or unknown severity (and an EPSS rating without one) is ABSENT, not negligible",
      ex["CVE-2099-0111"] == {}, ex["CVE-2099-0111"])
check("Grype: the KEV marker is exactly 'Listed in CISA KEV' from source 'CISA KEV Catalog' (Grype v0.118.0's emitter, read from its source); 'Not listed in CISA KEV' or another source is not a marker (its rating then counts as a rating)",
      ex["CVE-2099-0112"] == {"severity": "critical"} and ex["CVE-2099-0113"] == {"severity": "critical"}, (ex["CVE-2099-0112"], ex["CVE-2099-0113"]))
inspv = {"id": "CVE-2099-0106", "ratings": [{"severity": "high"}], "affects": [{"ref": "r0"}],
         "properties": [{"name": "amazon:inspector:sbom_scanner:fixed_version:r0", "value": "2026d"},
                        {"name": "amazon:inspector:sbom_scanner:fixed_version:other", "value": "9.9"},
                        {"name": "amazon:inspector:sbom_scanner:cisa_kev_date_added", "value": "2026-01-01"}]}
put(idir, "scan.json", {"sbom": {"bomFormat": "CycloneDX", "components": [{"bom-ref": "r0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}],
                                 "vulnerabilities": [rich, bare, inspv]}})
ex = {t[0]: t[4] for t in P.read_inspector(idir)[1]}
check("Inspector's documented properties: the fixed version scoped to the affected component (another component's is ignored) and the CISA KEV flag",
      ex["CVE-2099-0106"] == {"severity": "high", "fixed_version": "2026d", "known_exploited": True}, ex["CVE-2099-0106"])
check("Inspector's ScanSbom (CycloneDX) is read the same way", ex["CVE-2099-0100"]["severity"] == "high" and ex["CVE-2099-0101"] == {}, ex)
sd = os.path.join(tempfile.mkdtemp(), "s")
put(sd, "sbom.json", {"artifacts": [{"name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}]})
put(sd, "cves.json", {"vulnerabilities": [
    {"severity": "Medium", "identifiers": [{"type": "cve", "value": "CVE-2099-0102"}, {"type": "ghsa", "value": "GHSA-dddd-eeee-ffff"}],
     "location": {"dependency": {"package": {"name": "tzdata"}, "version": "2026c"}}},
    {"severity": "Unknown", "identifiers": [{"type": "cve", "value": "CVE-2099-0103"}],
     "location": {"dependency": {"package": {"name": "tzdata"}, "version": "2026c"}}}]})
sb = os.path.join(tempfile.mkdtemp(), "s")
put(sb, "sbom.json", {"artifacts": [{"name": "x", "version": "1", "purl": "not-a-purl"}, {"name": "y", "version": "2"}, {"name": "z", "purl": "pkg:"}, {"name": "ok", "version": "3", "purl": "pkg:generic/ok@3"}]})
put(sb, "cves.json", {"vulnerabilities": []})
check("Scout: only an artifact with a package-URL purl is a package (name + version + not-a-purl, a bare version and 'pkg:' are not)", P.read_scout(sb)[0] == 1, P.read_scout(sb)[0])
ex = {t[0]: t[4] for t in P.read_scout(sd)[1]}
check("Scout's GitLab-format report: severity and the other identifiers as aliases; Unknown severity is absent",
      ex["CVE-2099-0102"] == {"severity": "medium", "aliases": ["GHSA-dddd-eeee-ffff"]} and ex["CVE-2099-0103"] == {}, ex)
# rc-5a C round 2 (fix-round seats): the panel counts packages the same way the gates do: a component whose purl is a package URL (pkg:<type>/<name>)
pcd = {"components": [{"purl": "pkg:generic/a@1"}, {"purl": ""}, {"purl": None}, {"purl": 7}, {"purl": {"a": 1}}, {"purl": [1]}, {"purl": True}, {"purl": "not-a-purl"}, {"purl": "pkg:/"}, {"purl": "pkg:deb/"}, {"purl": "pkg:?q=/"}, {"name": "f"}, "x"]}
check("panel: only a component with a package-URL purl is a package (7, an object, a list, true, an empty string and not-a-purl are not)", len(P._cdx_packages(pcd)) == 1, P._cdx_packages(pcd))
# rc-5a B (Fable ruling on astra B2): Scout puts the package URL in dependency.package.name (scout-selfcheck.py:124); the reader names it as the other scanners do
sp = os.path.join(tempfile.mkdtemp(), "sp")
put(sp, "sbom.json", {"artifacts": [{"name": "tzdata", "version": "2026c", "purl": "pkg:deb/debian/tzdata@2026c"}]})
put(sp, "cves.json", {"vulnerabilities": [{"severity": "High", "identifiers": [{"type": "cve", "value": "CVE-2099-0110"}],
     "location": {"dependency": {"package": {"name": "pkg:deb/debian/tzdata@2026c"}, "version": "2026c"}}},
    {"severity": "High", "identifiers": [{"type": "cve", "value": "CVE-2099-0111"}],
     "location": {"dependency": {"package": {"name": "pkg:golang/golang.org/x/sys@v0.47.0"}, "version": "v0.47.0"}}}]})
sf = {t[0]: t for t in P.read_scout(sp)[1]}
check("Scout's package URL in the name field is read as name and version (tzdata 2026c), and the purl is kept", sf["CVE-2099-0110"][1:4] == ("tzdata", "2026c", "pkg:deb/debian/tzdata@2026c"), sf["CVE-2099-0110"])
check("Scout's Go purl name keeps the module path", sf["CVE-2099-0111"][1] == "golang.org/x/sys", sf["CVE-2099-0111"])
r = tree({("grype", "production-amd64"): [("CVE-2099-0112", "tzdata", "2026c")]}); sc = os.path.join(r, "scout", "production-amd64")
put(sc, "cves.json", {"vulnerabilities": [{"identifiers": [{"type": "cve", "value": "CVE-2099-0112"}],
     "location": {"dependency": {"package": {"name": "pkg:generic/tzdata@2026c"}, "version": "2026c"}}}]}); v = judge(r)
f0 = [f for f in v["findings"] if f["id"] == "CVE-2099-0112" and f["image"] == "production-amd64"]
check("a Scout finding named by purl corroborates Grype's finding for the same CVE and package (one finding, both scanners)", len(f0) == 1 and sorted(f0[0]["seen_by"]) == ["grype", "scout"], f0)
# rc-5a B (astra B5): a vulnerability with no affects, or an empty one, is a report nobody can attribute: did not run, never silence
for label, aff in (("missing", None), ("empty", [])):
    gdn = os.path.join(tempfile.mkdtemp(), "gn")
    vv = {"id": "CVE-2099-0113"}
    if aff is not None:
        vv["affects"] = aff
    put(gdn, "result.cdx.json", {"bomFormat": "CycloneDX", "components": [{"bom-ref": "r0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}], "vulnerabilities": [vv]})
    try:
        P.read_grype(gdn); got = None
    except ValueError as e_:
        got = str(e_)
    check("Grype's vulnerability with %s affects is a ValueError (did not run), not dropped" % label, got is not None and "CVE-2099-0113" in got, got)
    idn = os.path.join(tempfile.mkdtemp(), "in")
    put(idn, "sbom.cdx.json", {"bomFormat": "CycloneDX", "components": [{"bom-ref": "r0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}]})
    put(idn, "scan.json", {"sbom": {"bomFormat": "CycloneDX", "components": [], "vulnerabilities": [vv]}})
    try:
        P.read_inspector(idn); got = None
    except ValueError as e_:
        got = str(e_)
    check("Inspector's vulnerability with %s affects is a ValueError (did not run), not dropped" % label, got is not None and "CVE-2099-0113" in got, got)
# rc-5a B round 2 (advisor: tighten): an affects entry that names no component of the report cannot be attributed either: did not run
for label, aff in (("a ref that matches no component", [{"ref": "nope"}]), ("an entry with no ref", [{}]), ("only entries that are not objects", ["r0", 7])):
    gdr = os.path.join(tempfile.mkdtemp(), "gr")
    put(gdr, "result.cdx.json", {"bomFormat": "CycloneDX", "components": [{"bom-ref": "r0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}],
                                 "vulnerabilities": [{"id": "CVE-2099-0114", "affects": aff}]})
    try:
        P.read_grype(gdr); got = None
    except ValueError as e_:
        got = str(e_)
    check("Grype's vulnerability with affects holding %s is a ValueError (did not run)" % label, got is not None and "CVE-2099-0114" in got, got)
# a version that only the purl carries is read from the purl
spv = os.path.join(tempfile.mkdtemp(), "spv")
put(spv, "sbom.json", {"artifacts": []})
put(spv, "cves.json", {"vulnerabilities": [{"identifiers": [{"type": "cve", "value": "CVE-2099-0115"}],
     "location": {"dependency": {"package": {"name": "pkg:deb/debian/tzdata@2026c"}}}}]})
check("Scout: a version given only in the package URL is taken from it", P.read_scout(spv)[1][0][1:4] == ("tzdata", "2026c", "pkg:deb/debian/tzdata@2026c"), P.read_scout(spv)[1])
# rc-5a B round 3 (fix-round seat): any affects entry that is not an object is an incomplete report (not only when none are left); a component that has neither a
# purl nor a name cannot be attributed either; and Inspector's refs may live only in the request SBOM (sbom.cdx.json)
gdm = os.path.join(tempfile.mkdtemp(), "gm")
put(gdm, "result.cdx.json", {"bomFormat": "CycloneDX", "components": [{"bom-ref": "r0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}],
                             "vulnerabilities": [{"id": "CVE-2099-0116", "affects": [{"ref": "r0"}, "junk"]}]})
try:
    P.read_grype(gdm); got = None
except ValueError as e_:
    got = str(e_)
check("Grype's affects list holding a good entry and a non-object entry is a ValueError (did not run), not silently trimmed", got is not None and "CVE-2099-0116" in got, got)
gdn2 = os.path.join(tempfile.mkdtemp(), "gn2")
put(gdn2, "result.cdx.json", {"bomFormat": "CycloneDX", "components": [{"bom-ref": "r0", "type": "library"}], "vulnerabilities": [{"id": "CVE-2099-0117", "affects": [{"ref": "r0"}]}]})
try:
    P.read_grype(gdn2); got = None
except ValueError as e_:
    got = str(e_)
check("Grype's affects naming a component with neither a package URL nor a name is a ValueError (did not run), not a '?' finding", got is not None and "CVE-2099-0117" in got, got)
idr = os.path.join(tempfile.mkdtemp(), "ir")
put(idr, "sbom.cdx.json", {"bomFormat": "CycloneDX", "components": [{"bom-ref": "c0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}]})
put(idr, "scan.json", {"sbom": {"bomFormat": "CycloneDX", "components": [], "vulnerabilities": [{"id": "CVE-2099-0118", "affects": [{"ref": "c0"}]}]}})
rr_ = P.read_inspector(idr)
check("Inspector: a ref that exists only in the request SBOM (the scan answer repeats no components) still resolves to the package", rr_[0] == 1 and [t[1:3] for t in rr_[1]] == [("tzdata", "2026c")], rr_)
idu = os.path.join(tempfile.mkdtemp(), "iu")
put(idu, "sbom.cdx.json", {"bomFormat": "CycloneDX", "components": [{"bom-ref": "c0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}]})
put(idu, "scan.json", {"sbom": {"bomFormat": "CycloneDX", "components": [], "vulnerabilities": [{"id": "CVE-2099-0119", "affects": [{"ref": "nope"}]}]}})
try:
    P.read_inspector(idu); got = None
except ValueError as e_:
    got = str(e_)
check("Inspector: a ref that is in neither document is a ValueError (did not run)", got is not None and "CVE-2099-0119" in got, got)
gd2 = os.path.join(tempfile.mkdtemp(), "g2")
put(gd2, "packages.json", [{"package": "tzdata", "version": "2026c", "packageType": "OS"}])
put(gd2, "vulns.json", [{"noteName": "projects/goog-vulnz/notes/CVE-2099-0104", "vulnerability": {"shortDescription": "CVE-2099-0104", "severity": "CRITICAL",
    "packageIssue": [{"affectedPackage": "tzdata", "affectedVersion": {"fullName": "2026c"}, "fixedVersion": {"fullName": "2026d"}, "fixAvailable": True}]}},
    {"noteName": "projects/goog-vulnz/notes/CVE-2099-0105", "vulnerability": {"shortDescription": "CVE-2099-0105",
    "packageIssue": [{"affectedPackage": "tzdata", "affectedVersion": {"fullName": "2026c"}}]}}])
put(gd2, "vulns.json", [{"noteName": "projects/goog-vulnz/notes/CVE-2099-0104", "vulnerability": {"shortDescription": "CVE-2099-0104", "severity": "CRITICAL",
    "packageIssue": [{"affectedPackage": "tzdata", "affectedVersion": {"fullName": "2026c"}, "fixedVersion": {"fullName": "2026d"}, "fixAvailable": True}]}},
    {"noteName": "projects/goog-vulnz/notes/CVE-2099-0105", "vulnerability": {"shortDescription": "CVE-2099-0105",
    "packageIssue": [{"affectedPackage": "tzdata", "affectedVersion": {"fullName": "2026c"}}]}},
    {"noteName": "projects/goog-vulnz/notes/CVE-2099-0107", "vulnerability": {"shortDescription": "CVE-2099-0107", "severity": "CRITICAL", "risk": {"cisaKev": {}},
    "packageIssue": [{"affectedPackage": "tzdata", "affectedVersion": {"fullName": "2026c"}, "effectiveSeverity": "LOW"}]}}])
ex = {t[0]: t[4] for t in P.read_google(gd2)[1]}
check("Google: the package issue's effectiveSeverity wins over the occurrence severity (LOW, not CRITICAL), and risk.cisaKev is known-exploited",
      ex["CVE-2099-0107"] == {"severity": "low", "known_exploited": True}, ex["CVE-2099-0107"])
check("Google's PackageIssue: severity and the fixed version; no severity and no fix is absent",
      ex["CVE-2099-0104"] == {"severity": "critical", "fixed_version": "2026d"} and ex["CVE-2099-0105"] == {}, ex)
# the tally keeps each reporting scanner's own record; the same finding keeps both (the auditor takes the highest and the report shows each)
r = tree({("grype", "production-amd64"): [("CVE-2099-0200", "tzdata", "2026c")], ("google", "production-amd64"): [("CVE-2099-0200", "tzdata", "2026c")]})
W(os.path.join(r, "grype", "production-amd64"), "result.cdx.json", {"bomFormat": "CycloneDX",
  "components": [{"bom-ref": "r0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}] + [{"bom-ref": "p%d" % i, "name": "p%d" % i, "version": "1", "purl": "pkg:generic/p%d@1" % i} for i in range(3)],
  "vulnerabilities": [{"id": "CVE-2099-0200", "ratings": [{"severity": "high"}], "affects": [{"ref": "r0"}]}]})
W(os.path.join(r, "google", "production-amd64"), "vulns.json", [{"noteName": "projects/goog-vulnz/notes/CVE-2099-0200", "vulnerability": {"shortDescription": "CVE-2099-0200",
  "severity": "CRITICAL", "packageIssue": [{"affectedPackage": "tzdata", "affectedVersion": {"fullName": "2026c"}, "fixedVersion": {"fullName": "2026d"}}]}}])
v = judge(r)
f = [x for x in v["findings"] if x["id"] == "CVE-2099-0200"][0]
check("the verdict finding carries a details record per reporting scanner (Grype high, Google critical + fix), nothing for a scanner that did not report it; each scanner's own package URL where it reported one",
      f["details"] == {"grype": {"severity": "high", "purl": "pkg:generic/tzdata@2026c"}, "google": {"severity": "critical", "fixed_version": "2026d"}}, f.get("details"))
def rep(order):
    rr = tree({("grype", "production-amd64"): [("CVE-2099-0300", "tzdata", "2026c")]})
    comps = [{"bom-ref": "r0", "name": "tzdata", "version": "2026c", "purl": "pkg:generic/tzdata@2026c"}] + [{"bom-ref": "p%d" % i, "name": "p%d" % i, "version": "1", "purl": "pkg:generic/p%d@1" % i} for i in range(3)]
    vs = [{"id": "CVE-2099-0300", "ratings": [{"severity": sv}], "references": [{"id": al}], "affects": [{"ref": "r0"}]} for sv, al in order]
    W(os.path.join(rr, "grype", "production-amd64"), "result.cdx.json", {"bomFormat": "CycloneDX", "components": comps, "vulnerabilities": vs})
    return [x for x in judge(rr)["findings"] if x["id"] == "CVE-2099-0300"][0]["details"]["grype"]
a_ = rep([("low", "GHSA-1111-2222-3333"), ("critical", "GHSA-4444-5555-6666")]); b_ = rep([("critical", "GHSA-4444-5555-6666"), ("low", "GHSA-1111-2222-3333")])
check("a scanner that reports the same finding twice keeps the HIGHEST severity in either order and the union of its aliases",
      a_["severity"] == b_["severity"] == "critical" and a_["aliases"] == b_["aliases"] == ["GHSA-1111-2222-3333", "GHSA-4444-5555-6666"] or sorted(a_["aliases"]) == sorted(b_["aliases"]) == ["GHSA-1111-2222-3333", "GHSA-4444-5555-6666"] and a_["severity"] == b_["severity"] == "critical", (a_, b_))
check("every verdict finding has details for exactly its seen_by scanners", all(sorted(x["details"]) == sorted(x["seen_by"]) for x in v["findings"]), "")

# --- one folder per scanner artifact (the Witness adversarial pass): the rescan's panel job downloads panel-<scanner> artifacts WITHOUT merging, so each lands in <in>/panel-<scanner>/<scanner>/<image>/;
# the tally refuses a layout where one artifact holds another scanner's output, a second copy of an artifact, an artifact from an unexpected job, or a stray file
import shutil, subprocess
def as_artifacts(root, extra=None):
    """the tree() layout (<scanner>/<image>) as the download lays it out: <in>/panel-<scanner>/<scanner>/<image>"""
    out = tempfile.mkdtemp()
    for s in P.EXPECTED:
        if os.path.isdir(os.path.join(root, s)):
            shutil.copytree(os.path.join(root, s), os.path.join(out, "panel-" + s, s))
    os.makedirs(os.path.join(out, "panel-scout", "scout-diag"), exist_ok=True)      # what the scout job really uploads beside its results
    open(os.path.join(out, "panel-scout", "scout-diag", "report.json"), "w").write("{}")
    return out
def layout_error(d):
    try:
        P.scanner_dirs(d)
        return ""
    except P.LayoutError as e:
        return str(e)
def tally_cli(d):
    o = tempfile.mkdtemp()
    p = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(P.__file__)), "panel.py"), "tally", "--in", d, "--vex", VEX, "--out", o], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr
good = as_artifacts(tree())
check("artifact layout: the normal download (one panel-<scanner> folder each) is accepted", layout_error(good) == "", layout_error(good))
# rc-5a D1 round 2 (first look): a Scout step that fails on every image removes every image directory (so no partial report counts as ran); the artifact then holds
# only scout-diag. That is a scanner with no results, which the tally calls did-not-run; it is not a layout refusal (a refusal would discard the other scanners' results too)
nores = as_artifacts(tree(skip={("scout", "production-amd64"), ("scout", "production-arm64"), ("scout", "fips-amd64"), ("scout", "fips-arm64")}))
os.makedirs(os.path.join(nores, "panel-scout"), exist_ok=True)
check("artifact layout: a Scout artifact that holds only scout-diag (every image failed) is accepted as a scanner with no results", layout_error(nores) == "", layout_error(nores))
check("artifact layout: and Scout is then absent from the scanner folders", "scout" not in P.scanner_dirs(nores), sorted(P.scanner_dirs(nores)))
# a diagnostics entry that is a link or a plain file is still a layout refusal (the diag-only exemption checks every entry)
for kind in ("symlink", "file"):
    bad_ = as_artifacts(tree(skip={("scout", "production-amd64"), ("scout", "production-arm64"), ("scout", "fips-amd64"), ("scout", "fips-arm64")}))
    shutil.rmtree(os.path.join(bad_, "panel-scout", "scout-diag"))
    if kind == "symlink":
        os.symlink(os.path.join(bad_, "panel-grype"), os.path.join(bad_, "panel-scout", "scout-diag"))
    else:
        open(os.path.join(bad_, "panel-scout", "scout-diag"), "w").write("x")
    check("artifact layout: a diag-only Scout artifact whose scout-diag is a %s is refused" % kind, "scout-diag" in layout_error(bad_), layout_error(bad_))
rc_, o_ = tally_cli(nores)
check("artifact layout: the tally still runs and records Scout as did not run on all four images (the other scanners' results are kept)", rc_ == 2 and "scout" in o_ and "Traceback" not in o_, (rc_, o_[:200]))
dirs = P.scanner_dirs(good)
check("artifact layout: the tally of the downloaded layout equals the tally of the direct tree",
      json.dumps(P.tally(good, P.load_vex(VEX), dirs), sort_keys=True) == json.dumps(judge(tree()), sort_keys=True))
rc, out = tally_cli(good)
check("artifact layout: the tally command reads the download layout (exit 0 on a clean day)", rc == 0, "exit %s %s" % (rc, out[-200:]))
miss = as_artifacts(tree()); shutil.rmtree(os.path.join(miss, "panel-google"))
check("artifact layout: a scanner whose artifact is missing is not a layout refusal (the tally calls it did-not-run)", layout_error(miss) == "")
vm = P.tally(miss, P.load_vex(VEX), P.scanner_dirs(miss))
check("artifact layout: with the google artifact missing the tally records google as did-not-run on its images and exits 2", "google" in vm["images"]["production-amd64"]["did_not_run"] and vm["exit"] == 2, str(vm["images"]["production-amd64"]))
mix = as_artifacts(tree()); shutil.copytree(os.path.join(mix, "panel-scout", "scout"), os.path.join(mix, "panel-grype", "scout"))
e = layout_error(mix)
check("artifact layout: panel-grype that also holds scout's output is refused, naming the folder and the other scanner", "panel-grype" in e and "scout" in e, e)
rc, out = tally_cli(mix)
check("artifact layout: the tally command refuses it with exit 2 and an ::error:: line, never a clean result", rc == 2 and "::error::" in out, "exit %s %s" % (rc, out[-200:]))
twice = as_artifacts(tree()); shutil.copytree(os.path.join(twice, "panel-grype"), os.path.join(twice, "panel-grype-2"))
e = layout_error(twice)
check("artifact layout: a second copy of an artifact named for scanner A (panel-grype-2) is refused", "panel-grype-2" in e, e)
evil = as_artifacts(tree()); shutil.copytree(os.path.join(evil, "panel-grype"), os.path.join(evil, "panel-evil"))
e = layout_error(evil)
check("artifact layout: an artifact from an unexpected job (panel-evil) is refused", "panel-evil" in e, e)
wrongname = as_artifacts(tree()); os.rename(os.path.join(wrongname, "panel-scout", "scout"), os.path.join(wrongname, "panel-scout", "grype"))
e = layout_error(wrongname)
check("artifact layout: panel-scout holding a folder named grype (a scanner's output under another scanner's artifact) is refused", "panel-scout" in e and "grype" in e, e)
stray = as_artifacts(tree()); open(os.path.join(stray, "panel-grype", "note.txt"), "w").write("x")
e = layout_error(stray)
check("artifact layout: a stray file inside an artifact folder is refused", "note.txt" in e, e)
strayf = as_artifacts(tree()); open(os.path.join(strayf, "panel-evidence"), "w").write("x")
e = layout_error(strayf)
check("artifact layout: a plain file beside the artifact folders is refused", "panel-evidence" in e, e)
lnk = as_artifacts(tree()); shutil.rmtree(os.path.join(lnk, "panel-google")); os.symlink(os.path.join(lnk, "panel-grype"), os.path.join(lnk, "panel-google"))
e = layout_error(lnk)
check("artifact layout: a symlinked artifact folder is refused", "panel-google" in e, e)

lk = as_artifacts(tree()); shutil.rmtree(os.path.join(lk, "panel-scout", "scout")); os.symlink(os.path.join(lk, "panel-grype", "grype"), os.path.join(lk, "panel-scout", "scout"))
e = layout_error(lk)
check("artifact layout: panel-scout/scout that is a link is refused", "panel-scout/scout" in e, e)
fl = as_artifacts(tree()); shutil.rmtree(os.path.join(fl, "panel-google", "google")); open(os.path.join(fl, "panel-google", "google"), "w").write("x")
e = layout_error(fl)
check("artifact layout: panel-google/google that is a plain file is refused", "panel-google/google" in e, e)
dl = as_artifacts(tree()); shutil.rmtree(os.path.join(dl, "panel-scout", "scout-diag")); os.symlink(os.path.join(dl, "panel-grype"), os.path.join(dl, "panel-scout", "scout-diag"))
e = layout_error(dl)
check("artifact layout: scout-diag that is a link is refused", "scout-diag" in e, e)
nd = as_artifacts(tree()); shutil.copytree(os.path.join(nd, "panel-scout", "scout-diag"), os.path.join(nd, "panel-grype", "scout-diag"))
e = layout_error(nd)
check("artifact layout: scout's diagnostics folder inside panel-grype is refused (only scout's own artifact may carry it)", "panel-grype" in e and "scout-diag" in e, e)
# --- load_vex decodes the subcomponent ids from a copy, once, before the image loop
enc = os.path.join(tempfile.mkdtemp(), "enc.json")
doc = {"@context": "x", "statements": [{"vulnerability": {"name": "CVE-2099-0010"}, "status": "not_affected",
    "products": [{"@id": "pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache",
                  "subcomponents": [{"@id": "pkg:generic/tzdata@2026%252Bx"}]}]}]}      # %252B is %2B once decoded, + twice
json.dump(doc, open(enc, "w"))
idx = P.load_vex(enc)
check("two images reading one statement see identical ids", len({repr(x) for x in idx.values()}) == 1, [repr(x)[:80] for x in idx.values()])
check("%252B is decoded once: it ends as %2B, never as +", all("2026%2Bx" in repr(x) and "2026+x" not in repr(x) for x in idx.values()), [repr(x)[:80] for x in idx.values()])
check("the loaded document is left as it was read", doc["statements"][0]["products"][0]["subcomponents"][0]["@id"] == "pkg:generic/tzdata@2026%252Bx")
# --- the scan dirs are explicit: a scanner with no dir did not run, whatever the root holds
r = tree(); dirs = {s_: os.path.join(r, s_) for s_ in P.EXPECTED if s_ != "google"}
v = P.tally(r, P.load_vex(VEX), dirs)
check("a scanner missing from the dirs is marked did-not-run on its images, not caught as a crash",
      all("google" in v["images"][i]["did_not_run"] for i in P.EXPECTED["google"]) and v["exit"] == 2, str(v["images"]["production-amd64"]))
# --- input errors exit 2; any other crash is not rc 1 ("findings to report")
good_ = as_artifacts(tree())
def cli(args):
    p_ = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(P.__file__)), "panel.py")] + args, capture_output=True, text=True)
    return p_.returncode, p_.stdout + p_.stderr
bad_vex = os.path.join(tempfile.mkdtemp(), "bad.json"); open(bad_vex, "w").write("{not json")
for name, extra in (("a missing VEX file", ["--vex", "/nonexistent/vex.json"]), ("a VEX file that is not JSON", ["--vex", bad_vex]),
                    ("a VEX file with no statements list", ["--vex", enc.replace("enc.json", "none.json")])):
    if "none.json" in extra[1]:
        json.dump({"statements": 5}, open(extra[1], "w"))
    rc_, o_ = cli(["tally", "--in", good_] + extra + ["--out", tempfile.mkdtemp()])
    check("%s is an input error: exit 2, no traceback" % name, rc_ == 2 and "Traceback" not in o_, (rc_, o_[-200:]))
rc_, o_ = cli(["tally", "--in", "/nonexistent/in", "--vex", VEX, "--out", tempfile.mkdtemp()])
check("a missing artifacts folder is an input error: exit 2", rc_ == 2 and "Traceback" not in o_, (rc_, o_[-200:]))
crash = "import json, runpy, sys; json.dump = lambda *a, **k: 1 / 0; sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')"
p_ = subprocess.run([sys.executable, "-c", crash, P.__file__, "tally", "--in", good_, "--vex", VEX, "--out", tempfile.mkdtemp()], capture_output=True, text=True)
check("a crash that is not an input error exits 3, never 1", p_.returncode == 3, (p_.returncode, p_.stderr[-200:]))
# --- REQ-REL-017-AC19: the release gate, `tally --gate inspector,scout,google` (Grype is a CI scanner: its artifact is absent in a release)
GATE = ["--gate", "inspector,scout,google"]
def gate_cli(spec=None, skip=("grype",), args=GATE):
    d = as_artifacts(tree(spec, skip=skip))
    return cli(["tally", "--in", d, "--vex", VEX] + args + ["--out", tempfile.mkdtemp()])
rc_, o_ = gate_cli()
check("AC19: all three gated scanners ran on their images (Google on the two amd64 images only), no finding -> exit 0", rc_ == 0 and "Traceback" not in o_ and "unrecognized" not in o_, (rc_, o_[-200:]))
one = {("inspector", "production-amd64"): [("CVE-2099-0001", "tzdata", "2026c")]}
rc_, o_ = gate_cli(one)
check("AC19: a finding seen by one scanner only (unique), not covered by the VEX -> exit 1 with --gate", rc_ == 1 and "Traceback" not in o_ and "unrecognized" not in o_, (rc_, o_[-200:]))
rc_, o_ = gate_cli(one, skip=(), args=[])
check("AC19: the same unique finding without --gate keeps the old behaviour (exit 0 for a unique finding)", rc_ == 0, (rc_, o_[-200:]))
rc_, o_ = gate_cli({("inspector", "production-amd64"): [covered], ("google", "production-amd64"): [covered]})
check("AC19: the same finding covered by the VEX -> exit 0 with --gate", rc_ == 0, (rc_, o_[-200:]))
rc_, o_ = gate_cli({("scout", "fips-arm64"): [("CVE-2099-0002", "busybox", "1.37.0")]})
check("AC19: an uncovered finding on an arm64 image (Google not expected there) -> exit 1", rc_ == 1, (rc_, o_[-200:]))
d_ = as_artifacts(tree(skip=("grype",)))
check("AC19: Google scans the two amd64 images only: no google folder for an arm64 image, and that is not a failure",
      sorted(os.listdir(os.path.join(d_, "panel-google", "google"))) == ["fips-amd64", "production-amd64"] and gate_cli()[0] == 0)
d_ = as_artifacts(tree(skip=("grype", "google")))
rc_, o_ = cli(["tally", "--in", d_, "--vex", VEX] + GATE + ["--out", tempfile.mkdtemp()])
check("AC19: a gated scanner whose artifact is missing (google) -> exit 2", rc_ == 2 and "Traceback" not in o_ and "unrecognized" not in o_, (rc_, o_[-200:]))
rc_, o_ = gate_cli(skip=("grype", ("scout", "production-arm64")))
check("AC19: a gated scanner that did not run on one image it is expected on (scout on production-arm64) -> exit 2", rc_ == 2 and "unrecognized" not in o_, (rc_, o_[-200:]))
rc_, o_ = gate_cli(args=["--gate", "inspector,scout,google,trivy"])
check("AC19: --gate naming a scanner outside the panel (trivy) -> exit 2", rc_ == 2 and "Traceback" not in o_ and "unrecognized" not in o_, (rc_, o_[-200:]))
rc_, o_ = gate_cli(args=["--gate", "inspector,scout,trivy"])
check("AC19: --gate naming trivy in place of google is exit 2 as well", rc_ == 2 and "Traceback" not in o_ and "unrecognized" not in o_, (rc_, o_[-200:]))
rc_, o_ = gate_cli(skip=())
check("AC19: Grype's artifact present beside the gated three changes nothing (exit 0)", rc_ == 0, (rc_, o_[-200:]))
rc_, o_ = cli(["tally", "--in", as_artifacts(tree(skip=("grype", "google"))), "--vex", VEX, "--out", tempfile.mkdtemp()])
check("AC19: without --gate the tally behaves as before (a missing scanner artifact still exits 2)", rc_ == 2, (rc_, o_[-200:]))
# --- AC19: Scout applies no VEX to a local tar, so under --gate a Scout-only finding our OpenVEX covers is recorded as covered (exit 0)
scout_only = {("scout", "production-amd64"): [covered]}
d_ = as_artifacts(tree(scout_only, skip=("grype",))); out_ = tempfile.mkdtemp()
rc_, o_ = cli(["tally", "--in", d_, "--vex", VEX] + GATE + ["--out", out_])
vd_ = json.load(open(os.path.join(out_, "verdict.json"))) if os.path.exists(os.path.join(out_, "verdict.json")) else {}
check("AC19: a Scout-only finding that the VEX covers -> exit 0 with --gate", rc_ == 0 and "Traceback" not in o_, (rc_, o_[-200:]))
check("AC19: that Scout-only covered finding is listed in vex_covered with scanner scout",
      any(c.get("scanner") == "scout" and c.get("id") == covered[0] for c in vd_.get("vex_covered", [])), vd_.get("vex_covered"))
novex_ = os.path.join(tempfile.mkdtemp(), "novex.json"); json.dump({"@context": "x", "statements": []}, open(novex_, "w"))
rc_, o_ = cli(["tally", "--in", d_, "--vex", novex_] + GATE + ["--out", tempfile.mkdtemp()])
check("AC19: the same Scout-only finding with a VEX that does not cover it -> exit 1 with --gate", rc_ == 1 and "Traceback" not in o_, (rc_, o_[-200:]))
# --- AC19: a finding is covered when its id or any alias is covered (Scout lists a GHSA first and the CVE second)
def alias_vex(name, pkg, vid, ver="1.37.0"):
    f = os.path.join(tempfile.mkdtemp(), "alias.json")
    json.dump({"@context": "x", "statements": [{"vulnerability": {"name": vid}, "status": "not_affected",
        "justification": "component_not_present",
        "products": [{"@id": R + "&variant=production&arch=amd64",
                      "subcomponents": [{"@id": "pkg:generic/%s@%s" % (pkg, ver)}]}]}]}, open(f, "w"))
    return f
def alias_gate(scanner, ids, vexfile, pkg="busybox"):
    """gate exit, vex_covered ids, finding ids for a production-amd64 busybox finding of `scanner` with these ids"""
    r = tree(skip=("grype",)); d = os.path.join(r, scanner, "production-amd64")
    if scanner == "scout":
        W(d, "cves.json", {"vulnerabilities": [{"identifiers": [{"type": "x", "value": i} for i in ids],
            "location": {"dependency": {"package": {"name": pkg}, "version": "1.37.0"}}}]})
    else:
        inspector_one(d, {"references": [{"id": i} for i in ids[1:]]})
        s = json.load(open(os.path.join(d, "scan.json"))); s["sbom"]["vulnerabilities"][0]["id"] = ids[0]
        W(d, "scan.json", s)
    out = tempfile.mkdtemp()
    rc, o = cli(["tally", "--in", as_artifacts(r), "--vex", vexfile] + GATE + ["--out", out])
    vd = json.load(open(os.path.join(out, "verdict.json"))) if os.path.exists(os.path.join(out, "verdict.json")) else {}
    return rc, [c["id"] for c in vd.get("vex_covered", [])], [x["id"] for x in vd.get("findings", [])]
GHSA, CVE = "GHSA-aaaa-bbbb-cccc", "CVE-2099-0031"
for scanner in ("scout", "inspector"):
    got = alias_gate(scanner, [GHSA, CVE], alias_vex("a", "busybox", CVE))
    check("AC19: a %s finding listed GHSA first is covered by its CVE alias statement: exit 0, once" % scanner,
          got == (0, [GHSA], []), got)
    got = alias_gate(scanner, [GHSA, CVE], alias_vex("b", "tzdata", CVE, "2026c"))
    check("AC19: a %s alias statement for another package: still exit 1" % scanner,
          got[0] == 1 and got[1] == [], got)
    got = alias_gate(scanner, [GHSA, CVE], alias_vex("c", "busybox", CVE, "9.9.9"))
    check("AC19: a %s alias statement for another version: still exit 1" % scanner,
          got[0] == 1 and got[1] == [], got)
    got = alias_gate(scanner, [GHSA, CVE], alias_vex("d", "busybox", GHSA))
    check("AC19: a %s statement under the first id still covers it (exit 0, once)" % scanner,
          got == (0, [GHSA], []), got)
# Google's reader gives no aliases (a finding has the one id it reported): nothing to test there
# --- REQ-REL-017-AC19: what the gate prints. A not-counted image names the scanners that did not run on it; every
# blocking
# finding is one `::error::<id> <package>@<version> <image>` line; the daily run's quorum wording stays.
def lines_of(o):
    return o.split("\n")
rc_, o_ = gate_cli(skip=("grype", ("scout", "production-arm64")))
want_ = "::error::scanner panel: production-arm64 does not count today \u2014 did not run: scout"
check("AC19: --gate: an image that does not count names the scanner that did not run on it",
      want_ in lines_of(o_), o_[-300:])
check("AC19: --gate: the not-counted line does not say 'fewer than'", "fewer than" not in o_, o_[-300:])
rc_, o_ = gate_cli(skip=("grype", ("scout", "production-amd64"), ("google", "production-amd64")))
line_ = [l for l in lines_of(o_) if "production-amd64 does not count today" in l]
pre_ = "::error::scanner panel: production-amd64 does not count today \u2014 did not run: "
check("AC19: --gate: an image with two scanners missing names both after 'did not run: '",
      len(line_) == 1 and line_[0].startswith(pre_)
      and all(w in line_[0][len(pre_):] for w in ("scout", "google")), line_)
rc_, o_ = cli(["tally", "--in", as_artifacts(tree(skip=("grype", ("scout", "production-arm64")))), "--vex", VEX,
               "--out", tempfile.mkdtemp()])
check("the daily run (no --gate) keeps its quorum wording: 'fewer than 3 scanners ran on it'",
      "::error::scanner panel: production-arm64 does not count today \u2014 fewer than 3 scanners ran on it"
      in lines_of(o_), o_[-300:])
two = {("inspector", "production-amd64"): [("CVE-2099-0001", "tzdata", "2026c")],
       ("scout", "fips-arm64"): [("CVE-2099-0002", "busybox", "1.37.0")]}
out_ = tempfile.mkdtemp()
rc_, o_ = cli(["tally", "--in", as_artifacts(tree(two, skip=("grype",))), "--vex", VEX] + GATE + ["--out", out_])
errs_ = [l for l in lines_of(o_) if l.startswith("::error::CVE")]
check("AC19: --gate: each blocking finding prints one ::error::<id> <package>@<version> <image> line, exit 1",
      
      rc_ == 1 and sorted(errs_) == ["::error::CVE-2099-0001 tzdata@2026c production-amd64",
                                     "::error::CVE-2099-0002 busybox@1.37.0 fips-arm64"], (rc_, errs_))
smd_ = open(os.path.join(out_, "summary.md")).read() if os.path.exists(os.path.join(out_, "summary.md")) else ""
check("AC19: --gate: the summary says a single-scanner finding blocks", "block" in smd_, smd_[-300:])
rc_, o_ = gate_cli({("inspector", "production-amd64"): [covered], ("google", "production-amd64"): [covered]})
check("AC19: --gate: a finding the VEX covers prints no ::error:: finding line",
      "::error::CVE" not in o_ and rc_ == 0, o_[-300:])
rc_, o_ = gate_cli(one, skip=(), args=[])
check("without --gate a unique finding prints no ::error:: finding line", "::error::CVE" not in o_, o_[-300:])
rc_, o_ = gate_cli(skip=("grype", ("scout", "production-arm64")))
check("AC19: --gate: a scanner that did not run exits 2 and prints no finding line",
      rc_ == 2 and "::error::CVE" not in o_, (rc_, o_[-200:]))

# --- the API: `expected` alone makes the gate (tally has no gate parameter), the verdict keeps its keys, summary takes
# the flag
import inspect
check("tally(root, vexidx, dirs, expected=None) has no gate parameter",
      list(inspect.signature(P.tally).parameters) == ["root", "vexidx", "dirs", "expected"], inspect.signature(P.tally))
gated_ = {s_: P.EXPECTED[s_] for s_ in ("inspector", "scout", "google")}
r = tree(one, skip=("grype",)); v = P.tally(r, P.load_vex(VEX), dirs_of(r), gated_)
check("an `expected` map is the gate: a unique finding blocks (exit 1)",
      v["exit"] == 1 and len(v["findings"]) == 1, v["exit"])
r = tree(one); v_all = P.tally(r, P.load_vex(VEX), dirs_of(r), P.EXPECTED)
check("an `expected` map that is the whole panel is the gate as well: the unique finding blocks",
      v_all["exit"] == 1, v_all["exit"])
v_day = P.tally(r, P.load_vex(VEX), dirs_of(r))
check("no `expected` is the daily run: the unique finding is only listed (exit 0)",
      v_day["exit"] == 0 and len(v_day["unique"]) == 1,
      v_day["exit"])
keys_ = {"images", "not_counted", "scanner_failures", "findings", "unique", "vex_covered", "issue", "exit"}
check("the verdict keeps today's keys under the gate and without it",
      set(v) == keys_ and set(v_day) == keys_, (sorted(v), sorted(v_day)))
check("summary(v, gate=True) says a single-scanner finding blocks; summary(v) is today's text",
      "block" in P.summary(v, gate=True) and "block" not in P.summary(v_day)
      and "unique (for the auditor's audits)" in P.summary(v_day)
      and P.summary(v_day) == P.summary(v_day, gate=False), P.summary(v, gate=True)[-200:])
print("panel: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
PY
