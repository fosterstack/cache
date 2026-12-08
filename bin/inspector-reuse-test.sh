#!/usr/bin/env bash
# proves: REQ-REL-004-AC8
# Same-day reuse of Amazon Inspector results (REQ-REL-004-AC8). Offline; bash on macOS and Linux.
#   A. bin/inspector-reuse.py: key (the SBOM's package names and versions, never a timestamp, serial number, purl
#      qualifier or our own module's version; the full sha256), decide / store (the stored file must be Inspector's
#      ScanSbom ENVELOPE and its own inventory must equal the requested SBOM's; same UTC day; no links; atomic, fsync).
#   The call sites that reused a result on the same day (scan.yml, main-candidate-rescan.yml) are gone: the daily rescan left on
#   Dec 7 2026, so their simulated runs and wiring cases (B, C) left with them.
#   The release compare job (which scans) calls only `validate`.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
prog="$root/bin/inspector-reuse.py"
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
pass=0 failn=0
ok()   { pass=$((pass+1)); echo "PASS $1"; }
bad()  { failn=$((failn+1)); echo "FAIL $1"; }
expect() { # name want got
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (want '$2', got '$3')"; fi
}
is_root=0; [ "$(id -u)" = 0 ] && is_root=1

# ---------------------------------------------------------------------------------------------------------------
# A. the program
mksbom() { # out serial timestamp ourversion pkg@ver...
  python3 - "$@" <<'PY'
import json, sys
out, serial, ts, ours = sys.argv[1:5]
comps = []
for p in sys.argv[5:]:
    n, v = p.rsplit("@", 1)
    if n.startswith("go:"):   # a Go module: purl pkg:golang/<path>@<ver>, name = the full path
        comps.append({"type": "library", "name": n[3:], "version": v, "purl": "pkg:golang/%s@%s" % (n[3:], v), "bom-ref": "ref-%s-%s" % (n[3:], v)})
    elif n.startswith("np:"):   # a component with no purl (name@version is its identifier)
        comps.append({"type": "library", "name": n[3:], "version": v, "bom-ref": "ref-%s-%s" % (n[3:], v)})
    else:
        comps.append({"type": "library", "name": n, "version": v, "purl": "pkg:generic/%s@%s" % (n, v), "bom-ref": "ref-%s-%s" % (n, v)})
if ours != "-":
    comps.append({"type": "library", "name": "github.com/fosterstack/cache", "version": ours,
                  "purl": "pkg:golang/github.com/fosterstack/cache@" + ours})
doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": serial,
       "metadata": {"timestamp": ts, "component": {"name": "img", "version": ts}}, "components": comps}
json.dump(doc, open(out, "w"))
PY
}
# shape.py: the ScanSbom answer in the shape the real service gives (verified on CI run 37479078522): Go module names cut to
# their LAST path segment, bom-refs renumbered comp-N, a properties list added, a component that was not submitted added,
# the purl kept as it was. FAKE_VULN style argument CVE:pkgname adds one vulnerability affecting that package.
cat > "$w/shape.py" <<'PY'
import json, sys
sbom, vuln = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "")
comps = json.load(open(sbom))["components"]
out = []
for i, c in enumerate(comps):
    n = dict(c); n["bom-ref"] = "comp-%d" % (i + 1)
    if (c.get("purl") or "").startswith("pkg:golang/") and c.get("name"):
        n["name"] = c["name"].rsplit("/", 1)[-1]
    n["properties"] = [{"name": "amazon:inspector:sbom_scanner:info", "value": "Component skipped: no supported rules found."}]
    out.append(n)
out.append({"bom-ref": "comp-%d" % (len(out) + 1), "type": "library", "name": "extra", "version": None,
            "purl": "pkg:golang/example.com/only-in-the-response?unresolved=true"})
vs = []
if vuln:
    vid, pkg = vuln.split(":")
    vs = [{"id": vid, "ratings": [{"severity": "high"}], "affects": [{"ref": n["bom-ref"]} for n, c in zip(out, comps) if c.get("name") == pkg]}]
print(json.dumps({"sbom": {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": out, "vulnerabilities": vs}}))
PY
mkenv() { python3 "$w/shape.py" "$2" "${3:-}" > "$1"; }   # out sbom.json [CVE:pkgname]

mksbom "$w/a.json"  urn:uuid:1 2026-10-06T01:00:00Z v1 busybox@1.37.0 libc6@2.36 np:zlib@1.3
mksbom "$w/a2.json" urn:uuid:2 2026-10-07T09:00:00Z v2 np:zlib@1.3 libc6@2.36 busybox@1.37.0   # same inventory, other order
mksbom "$w/a3.json" urn:uuid:3 2026-10-08T09:00:00Z -  busybox@1.37.0 libc6@2.36 np:zlib@1.3  # no module component at all
mksbom "$w/b.json"  urn:uuid:1 2026-10-06T01:00:00Z v1 busybox@1.37.1 libc6@2.36 np:zlib@1.3  # a package version differs
ADDED_PKG=curl@8.0
mksbom "$w/c.json"  urn:uuid:1 2026-10-06T01:00:00Z v1 busybox@1.37.0 libc6@2.36 np:zlib@1.3 "$ADDED_PKG"  # a package added
mksbom "$w/d.json"  urn:uuid:1 2026-10-06T01:00:00Z v1 busybox@1.37.0 libc6@2.36 np:zlib@1.4  # name@version fallback differs
mksbom "$w/only-ours.json" urn:uuid:1 2026-10-06T01:00:00Z v1                                   # nothing but our own module

ka=$(python3 "$prog" key "$w/a.json") ; rc=$?
expect "key: exits 0" 0 "$rc"
if [[ "$ka" =~ ^[0-9a-f]{64}$ ]]; then ok "key: the full sha256 (64 hex)"; else bad "key: the full sha256 (64 hex) ('$ka')"; fi
expect "key: another serial number, timestamp, our module version and component order: same key" "$ka" "$(python3 "$prog" key "$w/a2.json")"
expect "key: no module component at all: same key (our module is excluded)" "$ka" "$(python3 "$prog" key "$w/a3.json")"
for n in b c d; do
  k=$(python3 "$prog" key "$w/$n.json"); [ -n "$k" ] && [ "$k" != "$ka" ] && ok "key: inventory $n differs: different key" || bad "key: inventory $n differs: different key"
done
# a sub-package of our module and the name form are also excluded; a look-alike module is NOT
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
def var(name, fn):
    d = json.load(open(w + "/a.json")); fn(d); json.dump(d, open(w + "/" + name, "w"))
def sub(d):
    d["components"].append({"type": "library", "name": "github.com/fosterstack/cache/internal/x", "version": "v9", "purl": "pkg:golang/github.com/fosterstack/cache/internal/x@v9"})
    d["components"].append({"type": "library", "name": "github.com/fosterstack/cache", "version": "v77"})
    d["components"].append({"type": "library", "name": "github.com/fosterstack/cache", "version": "v78", "purl": "pkg:golang/github.com/fosterstack/cache@v78?type=module"})
def look(d):
    d["components"].append({"type": "library", "name": "github.com/fosterstack/cache-other", "version": "v1", "purl": "pkg:golang/github.com/fosterstack/cache-other@v1"})
def generic(d, f):
    for c in d["components"]:
        if c.get("purl", "").startswith("pkg:generic/"):
            f(c)
def q(suffix):
    def f(d): generic(d, lambda c: c.__setitem__("purl", c["purl"] + suffix))
    return f
def ver(d): generic(d, lambda c: c.__setitem__("version", "9.9.9"))
def meta(d): d["metadata"] = "garbage"; d["serialNumber"] = 12; d["extra"] = {"timestamp": 1}
var("a-sub.json", sub); var("a-look.json", look); var("a-meta.json", meta)
var("a-amd64.json", q("?arch=amd64")); var("a-arm64.json", q("?arch=arm64"))
var("a-qual.json", q("?arch=amd64&distro=debian-12&epoch=1")); var("a-subpath.json", q("#usr/bin/x")); var("a-both.json", q("?arch=arm64#sub"))
var("a-ver.json", ver)   # the explicit version field changes, the purl does not
def retype(typ):
    def f(d): generic(d, lambda c: c.__setitem__("purl", c["purl"].replace("pkg:generic/", "pkg:%s/" % typ, 1)))
    return f
def nopurl(d): generic(d, lambda c: c.pop("purl"))
def ns(d): generic(d, lambda c: c.__setitem__("purl", c["purl"].replace("pkg:generic/", "pkg:deb/debian/", 1)))
var("a-apk.json", retype("apk")); var("a-deb.json", retype("deb")); var("a-nopurl.json", nopurl)
# purl-only components (no name, no version field): name and version come from the purl, whatever its type
def purlonly(typ, fmt="pkg:%s/%s@%s%s"):
    def f(d):
        for c in d["components"]:
            if c.get("purl", "").startswith("pkg:generic/"):
                n, v = c["name"], c["version"]
                c.pop("name"); c.pop("version"); c["purl"] = fmt % (typ, n, v, "?arch=arm64&distro=x#sub")
    return f
var("a-po-apk.json", purlonly("apk")); var("a-po-deb.json", purlonly("deb"))
var("a-po-enc.json", purlonly("deb", "pkg:%s/%s@%s%s"))
def vdiff(d):
    for c in d["components"]:
        if c["name"] == "busybox": c["version"] = "9.9.9"; c["purl"] = "pkg:generic/busybox@9.9.9"
def ndiff(d):
    for c in d["components"]:
        if c["name"] == "busybox": c["name"] = "busybox2"; c["purl"] = "pkg:generic/busybox2@1.37.0"
var("a-vdiff.json", vdiff); var("a-ndiff.json", ndiff)
PY
expect "key: our module's sub-package and a purl-less entry of it are excluded" "$ka" "$(python3 "$prog" key "$w/a-sub.json")"
[ "$(python3 "$prog" key "$w/a-look.json")" != "$ka" ] && ok "key: a look-alike module (cache-other) is an ordinary package" || bad "key: a look-alike module (cache-other) is an ordinary package"
expect "key: metadata and serialNumber are never read" "$ka" "$(python3 "$prog" key "$w/a-meta.json")"
expect "key: an arch-only purl qualifier (amd64 child vs arm64 child): the SAME key" "$(python3 "$prog" key "$w/a-amd64.json")" "$(python3 "$prog" key "$w/a-arm64.json")"
expect "key: a purl qualifier does not move the key" "$ka" "$(python3 "$prog" key "$w/a-amd64.json")"
expect "key: several qualifiers (distro, epoch, arch) do not move the key" "$ka" "$(python3 "$prog" key "$w/a-qual.json")"
expect "key: a purl subpath does not move the key" "$ka" "$(python3 "$prog" key "$w/a-subpath.json")"
expect "key: qualifier and subpath together do not move the key" "$ka" "$(python3 "$prog" key "$w/a-both.json")"
expect "key: the purl wins when there is one: the explicit name/version fields (which the real service rewrites) are not read" "$ka" "$(python3 "$prog" key "$w/a-ver.json")"
expect "key: the same name and version under purl type apk (pkg:apk/busybox@1 = pkg:generic/busybox@1): the same key" "$ka" "$(python3 "$prog" key "$w/a-apk.json")"
expect "key: the same name and version under purl type deb: the same key" "$ka" "$(python3 "$prog" key "$w/a-deb.json")"
expect "key: the same name and version with NO purl: the same key" "$ka" "$(python3 "$prog" key "$w/a-nopurl.json")"
expect "key: purl-only components (no name/version fields), type apk, with qualifiers and subpath: name and version parsed from the purl, the same key" "$ka" "$(python3 "$prog" key "$w/a-po-apk.json")"
expect "key: purl-only components, type deb: the same key as type apk" "$ka" "$(python3 "$prog" key "$w/a-po-deb.json")"
[ "$(python3 "$prog" key "$w/a-vdiff.json")" != "$ka" ] && ok "key: a different version differs" || bad "key: a different version differs"
[ "$(python3 "$prog" key "$w/a-ndiff.json")" != "$ka" ] && ok "key: a different name differs" || bad "key: a different name differs"
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
# our own module by purl alone (no name field) is still excluded
d = json.load(open(w + "/a.json")); d["components"].append({"purl": "pkg:golang/github.com/fosterstack/cache@v5?type=module"}); json.dump(d, open(w + "/a-ours-purl.json", "w"))
# a purl-only component with an encoded version (%2B) and a namespace
d = json.load(open(w + "/a.json")); d["components"].append({"purl": "pkg:deb/debian/tzdata@2026c%2Bdeb12?arch=all"}); json.dump(d, open(w + "/a-enc1.json", "w"))
d = json.load(open(w + "/a.json")); d["components"].append({"name": "debian/tzdata", "version": "2026c+deb12"}); json.dump(d, open(w + "/a-enc2.json", "w"))
PY
expect "key: our own module named only by a purl is excluded" "$ka" "$(python3 "$prog" key "$w/a-ours-purl.json")"
expect "key: a purl-only component's namespace/name and decoded version equal the explicit fields" "$(python3 "$prog" key "$w/a-enc2.json")" "$(python3 "$prog" key "$w/a-enc1.json")"
# malformed SBOMs exit non-zero and print no key
printf 'not json' > "$w/m1.json"; printf '[]' > "$w/m2.json"; printf '{}' > "$w/m3.json"; : > "$w/m4.json"
printf '{"components":{}}' > "$w/m5.json"; printf '{"components":[]}' > "$w/m6.json"; printf '{"components":[5]}' > "$w/m7.json"
printf '{"components":[{"type":"library"}]}' > "$w/m8.json"
cp "$w/only-ours.json" "$w/m9.json"
for n in m1 m2 m3 m4 m5 m6 m7 m8 m9 nonexistent; do
  out=$(python3 "$prog" key "$w/$n.json" 2>/dev/null); rc=$?
  if [ "$rc" -ne 0 ] && [ -z "$out" ]; then ok "key: malformed or empty inventory ($n) exits non-zero, prints no key"; else bad "key: malformed or empty inventory ($n) (rc=$rc out='$out')"; fi
done

D="2026-10-06"; Y="2026-10-05"; K="$ka"
kb=$(python3 "$prog" key "$w/b.json")
mkenv "$w/f.json" "$w/a.json"                       # the answer for inventory a
mkenv "$w/f-vuln.json" "$w/a.json" CVE-2099-0001:busybox
mkenv "$w/f-b.json" "$w/b.json"                     # the answer for inventory b (one version differs)
mkenv "$w/f-c.json" "$w/c.json"                     # the answer for inventory c (a package ADDED to a: a superset of a)
mkenv "$w/f-d.json" "$w/d.json"                     # the answer for inventory d (zlib 1.4 instead of 1.3: a different inventory)
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
d = json.load(open(w + "/f.json")); d["sbom"]["components"] = [c for c in d["sbom"]["components"] if c.get("name") != "libc6"]; json.dump(d, open(w + "/f-missing.json", "w"))
PY
cdir="$w/cache"
python3 "$prog" store "$cdir" "$D" "$w/a.json" "$w/f.json" > "$w/so.txt"; rc=$?
expect "store: the envelope for the requested inventory is stored (exit 0)" 0 "$rc"
expect "store: prints nothing on success" "" "$(cat "$w/so.txt")"
[ -f "$cdir/$D/$K.findings.json" ] && cmp -s "$w/f.json" "$cdir/$D/$K.findings.json" && ok "store: copied byte for byte to DIR/DATE/KEY.findings.json" || bad "store: copied byte for byte"
expect "store: no temp file left behind" "$K.findings.json" "$(ls -A "$cdir/$D")"
out=$(python3 "$prog" decide "$cdir" "$D" "$w/a.json"); rc=$?
expect "decide: a match reuses (exit 0)" 0 "$rc"
expect "decide: reuse, then the path as the second line" "reuse
$cdir/$D/$K.findings.json" "$out"
expect "decide: the same inventory, other serial/timestamp/order, reuses" reuse "$(python3 "$prog" decide "$cdir" "$D" "$w/a2.json" | head -1)"
expect "decide: the same inventory with other purl qualifiers reuses" reuse "$(python3 "$prog" decide "$cdir" "$D" "$w/a-arm64.json" | head -1)"
expect "decide: a different inventory (one version differs) calls" call "$(python3 "$prog" decide "$cdir" "$D" "$w/b.json")"
expect "decide: a different UTC day (an entry from yesterday) calls" call "$(python3 "$prog" decide "$cdir" "$Y" "$w/a.json")"
mkdir -p "$cdir/$Y"; cp "$cdir/$D/$K.findings.json" "$cdir/$Y/$K.findings.json"
expect "decide: yesterday's entry exists, tomorrow asked: calls" call "$(python3 "$prog" decide "$cdir" "2026-10-07" "$w/a.json")"
expect "decide: yesterday's entry is only reused for yesterday" reuse "$(python3 "$prog" decide "$cdir" "$Y" "$w/a.json" | head -1)"

# validate SBOM FILE: exit 0 only for the envelope bound to the SBOM's key; never writes
vtry() { # name want-nonzero(0|1) file
  python3 "$prog" validate "$w/a.json" "$3" > "$w/v.out" 2>/dev/null; rc=$?
  if [ "$2" = 0 ]; then expect "validate: $1 (exit 0, prints nothing)" "0|" "$rc|$(cat "$w/v.out")"; else [ "$rc" -ne 0 ] && ok "validate: $1 exits non-zero" || bad "validate: $1 exits non-zero"; fi
}
vtry "the envelope for this inventory" 0 "$w/f.json"
vtry "an envelope carrying findings" 0 "$w/f-vuln.json"
printf '%s' '{"bomFormat":"CycloneDX"}' > "$w/v-bare.json"
vtry "a bare CycloneDX marker" 1 "$w/v-bare.json"
vtry "the unscanned SBOM itself" 1 "$w/a.json"
vtry "an envelope for another inventory" 1 "$w/f-b.json"
vtry "an envelope missing one requested component" 1 "$w/f-missing.json"
vtry "a superset envelope (extra components are ignored)" 0 "$w/f-c.json"
vtry "a missing file" 1 "$w/nonexistent.json"
# fail-closed on a malformed findings field (Codex #188 r1): a "vulnerabilities" value that is not a list of objects with an id is refused, never read as "no findings"
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
f = json.load(open(w + "/f-vuln.json"))
for name, val in (("obj", {}), ("str", "x"), ("num", 0), ("null", None), ("items", ["x"]), ("noid", [{"severity": "high"}])):
    g = json.loads(json.dumps(f)); g["sbom"]["vulnerabilities"] = val
    json.dump(g, open("%s/v-bad-%s.json" % (w, name), "w"))
PY
for n in obj str num null items noid; do vtry "a findings field that is not a list of objects with an id ($n)" 1 "$w/v-bad-$n.json"; done
# each finding must name the components it affects the way both readers need (the gate reads affects[].ref, the panel drops a finding with no affects) and carry ratings as objects
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
f = json.load(open(w + "/f-vuln.json"))
vs = f["sbom"]["vulnerabilities"]
assert vs and isinstance(vs[0].get("affects"), list) and vs[0]["affects"], vs[0]
def put(name, mut):
    g = json.loads(json.dumps(f)); mut(g["sbom"]["vulnerabilities"][0])
    json.dump(g, open("%s/v-bad-%s.json" % (w, name), "w"))
put("aff-obj", lambda v: v.__setitem__("affects", {}))
put("aff-empty", lambda v: v.__setitem__("affects", []))
put("aff-missing", lambda v: v.pop("affects"))
put("aff-str", lambda v: v.__setitem__("affects", ["x"]))
put("aff-noref", lambda v: v.__setitem__("affects", [{"versions": []}]))
put("aff-emptyref", lambda v: v.__setitem__("affects", [{"ref": ""}]))
put("aff-numref", lambda v: v.__setitem__("affects", [{"ref": 5}]))
put("rat-str", lambda v: v.__setitem__("ratings", "high"))
put("rat-items", lambda v: v.__setitem__("ratings", ["high"]))
put("sev-num", lambda v: v.__setitem__("ratings", [{"severity": 5}]))
put("sev-list", lambda v: v.__setitem__("ratings", [{"severity": ["high"]}]))
put("sev-null", lambda v: v.__setitem__("ratings", [{"severity": None}]))
PY
for n in aff-obj aff-empty aff-missing aff-str aff-noref aff-emptyref aff-numref rat-str rat-items sev-num sev-list sev-null; do vtry "a finding whose affects or ratings are malformed ($n)" 1 "$w/v-bad-$n.json"; done
# reference integrity (Codex #188 r3): bom-refs of the answer's components are non-empty strings and unique, and every affected ref resolves to exactly one of them
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
f = json.load(open(w + "/f-vuln.json"))
comps = f["sbom"]["components"]; aff = f["sbom"]["vulnerabilities"][0]["affects"][0]["ref"]
assert any(c.get("bom-ref") == aff for c in comps), "the fixture's finding must resolve to a component"
def put(name, mut):
    g = json.loads(json.dumps(f)); mut(g["sbom"]); json.dump(g, open("%s/v-bad-%s.json" % (w, name), "w"))
def dup(s):
    other = [c for c in s["components"] if c.get("bom-ref") != aff]
    assert other, "need a second component"
    other[0]["bom-ref"] = aff
put("ref-dup", dup)
put("ref-dangling", lambda s: s["vulnerabilities"][0]["affects"][0].__setitem__("ref", "no-such-ref"))
put("ref-null", lambda s: [c.__setitem__("bom-ref", None) for c in s["components"] if c.get("bom-ref") == aff])
put("ref-empty", lambda s: [c.__setitem__("bom-ref", "") for c in s["components"] if c.get("bom-ref") == aff])
put("ref-num", lambda s: [c.__setitem__("bom-ref", 7) for c in s["components"] if c.get("bom-ref") == aff])
PY
# every component of the answer must be usable by both readers (Codex #188 r5): a purl that is not a string, a component with neither purl nor name, a non-object member
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
f = json.load(open(w + "/f-vuln.json"))
def put(name, mut):
    g = json.loads(json.dumps(f)); mut(g["sbom"]["components"]); json.dump(g, open("%s/v-bad-%s.json" % (w, name), "w"))
put("comp-purlnum", lambda cs: cs.append({"bom-ref": "extra1", "purl": 5, "name": "x"}))
put("comp-noident", lambda cs: cs.append({"bom-ref": "extra2"}))
put("comp-notobj", lambda cs: cs.append("extra3"))
put("comp-namenum", lambda cs: cs.append({"bom-ref": "extra4", "name": 7}))
PY
# the readers themselves are the judge (Codex #188 r6): an answer is reusable only if bin/inspector-gate.py and bin/panel.py consume it without an exception and
# keep every finding (a non-string fallback version, a non-string bom-ref even when there are no findings, ...)
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
f = json.load(open(w + "/f-vuln.json"))
def put(name, mut):
    g = json.loads(json.dumps(f)); mut(g["sbom"]); json.dump(g, open("%s/v-bad-%s.json" % (w, name), "w"))
def verdict(s):
    s["components"].append({"name": "audit-extra", "version": {"bad": 1}, "bom-ref": "audit-extra"})
    s["vulnerabilities"][0]["affects"].append({"ref": "audit-extra"})
put("rd-version-dict", verdict)
def nover(s):
    s["components"].append({"name": "audit-extra", "version": 3, "bom-ref": "audit-extra"})
    s["vulnerabilities"][0]["affects"].append({"ref": "audit-extra"})
put("rd-version-int", nover)
def badref(s):
    s.pop("vulnerabilities", None); s["components"].append({"name": "audit-extra", "version": "1", "bom-ref": ["bad"]})
put("rd-ref-list-nofind", badref)
PY
# text the readers print must be encodable (Codex #188 r7): a lone surrogate (\ud800) parses as JSON but cannot be written out
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
f = json.load(open(w + "/f-vuln.json"))
def put(name, mut):
    s = json.dumps(f); g = json.loads(s); mut(g["sbom"]); open("%s/v-bad-%s.json" % (w, name), "w").write(json.dumps(g))
def sur_name(s):
    s["components"].append({"name": "audit-\ud800-extra", "version": "1", "bom-ref": "audit-extra"})
    s["vulnerabilities"][0]["affects"].append({"ref": "audit-extra"})
put("sur-name", sur_name)
def sur_id(s):
    s["vulnerabilities"][0]["id"] = "CVE-\udfff-1"
put("sur-id", sur_id)
def sur_unused(s):
    s["metadata"] = {"note": "x\ud800y"}
put("sur-unused", sur_unused)
PY
# the REQUEST SBOM must pass the panel's own reading too (Codex #188 r8): a CycloneDX envelope and at least one component with a package URL, else the panel discards the findings
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
a = json.load(open(w + "/a.json"))
def put(name, mut):
    g = json.loads(json.dumps(a)); mut(g); json.dump(g, open("%s/req-bad-%s.json" % (w, name), "w"))
put("fmt-missing", lambda g: g.pop("bomFormat", None))
put("fmt-null", lambda g: g.__setitem__("bomFormat", None))
put("fmt-empty", lambda g: g.__setitem__("bomFormat", ""))
put("nopurl", lambda g: [c.pop("purl", None) for c in g["components"]])
put("emptypurl", lambda g: [c.__setitem__("purl", "") for c in g["components"]])
PY
rtry() { # name request-sbom ; the request is wrong, the answer is the good one
  python3 "$prog" validate "$2" "$w/f-vuln.json" > /dev/null 2>&1; rc=$?
  [ "$rc" -ne 0 ] && ok "validate: $1 exits non-zero" || bad "validate: $1 exits non-zero"
}
for n in fmt-missing fmt-null fmt-empty nopurl emptypurl; do rtry "a request SBOM the panel cannot read ($n)" "$w/req-bad-$n.json"; done
for n in sur-name sur-id sur-unused; do vtry "the answer holds text that cannot be written out ($n)" 1 "$w/v-bad-$n.json"; done
for n in rd-version-dict rd-version-int rd-ref-list-nofind; do vtry "the readers cannot consume the answer ($n)" 1 "$w/v-bad-$n.json"; done
for n in comp-purlnum comp-noident comp-notobj comp-namenum; do vtry "an answer carrying a component the readers cannot use ($n)" 1 "$w/v-bad-$n.json"; done
for n in ref-dup ref-dangling ref-null ref-empty ref-num; do vtry "an answer whose component references are not unique, not strings, or do not resolve ($n)" 1 "$w/v-bad-$n.json"; done
vtry "an empty file" 1 "$w/m4.json"
ls "$w" | grep -q "findings" && bad "validate: wrote something" || ok "validate: writes nothing"

# --- a TRIMMED REAL pair: nine components copied from inspector-sbomgen's SBOM and ScanSbom's answer for production-amd64
# (CI run 37479078522): the OS component without a purl, two deb packages with qualifiers, a generic purl without a version,
# Go modules whose NAME the service cut to the last path segment (perks, v2, sys), an unresolved module (no version), and
# our own module stamped with a commit-derived version. The response also renumbers bom-refs and adds properties.
cat > "$w/real-sbom.json" <<'REALSBOM'
{
 "bomFormat": "CycloneDX",
 "specVersion": "1.5",
 "serialNumber": "urn:uuid:real-trimmed",
 "metadata": {
  "timestamp": "2026-10-06T12:35:00Z"
 },
 "components": [
  {
   "bom-ref": "comp-2",
   "type": "operating-system",
   "name": "Debian GNU/Linux",
   "version": "13"
  },
  {
   "bom-ref": "comp-3",
   "type": "application",
   "name": "ca-certificates",
   "version": "20250419",
   "purl": "pkg:deb/debian/ca-certificates@20250419?arch=all&distro=13"
  },
  {
   "bom-ref": "comp-8",
   "type": "application",
   "name": "base-files",
   "version": "13.8+deb13u7",
   "purl": "pkg:deb/debian/base-files@13.8%2Bdeb13u7?arch=amd64&distro=13"
  },
  {
   "bom-ref": "comp-9",
   "type": "application",
   "name": "fscache",
   "hashes": [
    {
     "alg": "SHA-256",
     "content": "61ca2fc84cba1574c70481527c8c0dae6c6d716534add07a23e4a127ec5049a1"
    }
   ],
   "purl": "pkg:generic/fscache?distro=linux&go_toolchain=1.27.1",
   "properties": [
    {
     "name": "amazon:inspector:sbom_generator:source_path",
     "value": "/usr/local/bin/fscache"
    }
   ]
  },
  {
   "bom-ref": "comp-10",
   "type": "library",
   "name": "github.com/beorn7/perks",
   "version": "v1.0.1",
   "purl": "pkg:golang/github.com/beorn7/perks@v1.0.1",
   "properties": [
    {
     "name": "amazon:inspector:sbom_generator:source_path",
     "value": "/usr/local/bin/fscache"
    }
   ]
  },
  {
   "bom-ref": "comp-11",
   "type": "library",
   "name": "github.com/cespare/xxhash/v2",
   "version": "v2.3.0",
   "purl": "pkg:golang/github.com/cespare/xxhash/v2@v2.3.0",
   "properties": [
    {
     "name": "amazon:inspector:sbom_generator:source_path",
     "value": "/usr/local/bin/fscache"
    }
   ]
  },
  {
   "bom-ref": "comp-12",
   "type": "library",
   "name": "github.com/munnerz/goautoneg",
   "purl": "pkg:golang/github.com/munnerz/goautoneg?unresolved=true",
   "properties": [
    {
     "name": "amazon:inspector:sbom_generator:source_path",
     "value": "/usr/local/bin/fscache"
    },
    {
     "name": "amazon:inspector:sbom_generator:unresolved_version",
     "value": "v0.0.0-20191010083416-a7dc8b61c822"
    }
   ]
  },
  {
   "bom-ref": "comp-18",
   "type": "library",
   "name": "golang.org/x/sys",
   "version": "v0.47.0",
   "purl": "pkg:golang/golang.org/x/sys@v0.47.0",
   "properties": [
    {
     "name": "amazon:inspector:sbom_generator:source_path",
     "value": "/usr/local/bin/fscache"
    }
   ]
  },
  {
   "bom-ref": "comp-20",
   "type": "library",
   "name": "github.com/fosterstack/cache",
   "version": "v0.2.2-0.20261006123452-5d3616aa0907",
   "purl": "pkg:golang/github.com/fosterstack/cache@v0.2.2-0.20261006123452-5d3616aa0907",
   "properties": [
    {
     "name": "amazon:inspector:sbom_generator:source_path",
     "value": "/usr/local/bin/fscache"
    }
   ]
  }
 ]
}
REALSBOM
cat > "$w/real-scan.json" <<'REALSCAN'
{
 "sbom": {
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "serialNumber": "urn:uuid:real-trimmed-resp",
  "metadata": {
   "timestamp": "2026-10-06T12:36:00Z"
  },
  "components": [
   {
    "bom-ref": "comp-1",
    "name": "Debian GNU/Linux",
    "type": "operating-system",
    "version": "13"
   },
   {
    "bom-ref": "comp-2",
    "name": "ca-certificates",
    "purl": "pkg:deb/debian/ca-certificates@20250419?arch=all&distro=13",
    "type": "application",
    "version": "20250419",
    "properties": [
     {
      "name": "amazon:inspector:sbom_scanner:info",
      "value": "Component skipped: no supported rules found."
     }
    ]
   },
   {
    "bom-ref": "comp-7",
    "name": "base-files",
    "purl": "pkg:deb/debian/base-files@13.8%2Bdeb13u7?arch=amd64&distro=13",
    "type": "application",
    "version": "13.8+deb13u7",
    "properties": [
     {
      "name": "amazon:inspector:sbom_scanner:info",
      "value": "Component skipped: no supported rules found."
     }
    ]
   },
   {
    "bom-ref": "comp-8",
    "name": "fscache",
    "purl": "pkg:generic/fscache?distro=linux&go_toolchain=1.27.1",
    "type": "application",
    "properties": [
     {
      "name": "amazon:inspector:sbom_scanner:path",
      "value": "/usr/local/bin/fscache"
     },
     {
      "name": "amazon:inspector:sbom_scanner:info",
      "value": "Component scanned: no known vulnerabilities."
     }
    ]
   },
   {
    "bom-ref": "comp-9",
    "name": "perks",
    "purl": "pkg:golang/github.com/beorn7/perks@v1.0.1",
    "type": "library",
    "version": "v1.0.1",
    "properties": [
     {
      "name": "amazon:inspector:sbom_scanner:path",
      "value": "/usr/local/bin/fscache"
     },
     {
      "name": "amazon:inspector:sbom_scanner:info",
      "value": "Component skipped: no supported rules found."
     }
    ]
   },
   {
    "bom-ref": "comp-10",
    "name": "v2",
    "purl": "pkg:golang/github.com/cespare/xxhash/v2@v2.3.0",
    "type": "library",
    "version": "v2.3.0",
    "properties": [
     {
      "name": "amazon:inspector:sbom_scanner:path",
      "value": "/usr/local/bin/fscache"
     },
     {
      "name": "amazon:inspector:sbom_scanner:info",
      "value": "Component skipped: no supported rules found."
     }
    ]
   },
   {
    "bom-ref": "comp-11",
    "name": "goautoneg",
    "purl": "pkg:golang/github.com/munnerz/goautoneg?unresolved=true",
    "type": "library",
    "properties": [
     {
      "name": "amazon:inspector:sbom_scanner:path",
      "value": "/usr/local/bin/fscache"
     },
     {
      "name": "amazon:inspector:sbom_scanner:unresolved_version",
      "value": "v0.0.0-20191010083416-a7dc8b61c822"
     },
     {
      "name": "amazon:inspector:sbom_scanner:warning",
      "value": "Component skipped: unresolved version provided."
     }
    ]
   },
   {
    "bom-ref": "comp-17",
    "name": "sys",
    "purl": "pkg:golang/golang.org/x/sys@v0.47.0",
    "type": "library",
    "version": "v0.47.0",
    "properties": [
     {
      "name": "amazon:inspector:sbom_scanner:path",
      "value": "/usr/local/bin/fscache"
     },
     {
      "name": "amazon:inspector:sbom_scanner:info",
      "value": "Component scanned: no known vulnerabilities."
     }
    ]
   },
   {
    "bom-ref": "comp-19",
    "name": "cache",
    "purl": "pkg:golang/github.com/fosterstack/cache@v0.2.2-0.20261006123452-5d3616aa0907",
    "type": "library",
    "version": "v0.2.2-0.20261006123452-5d3616aa0907",
    "properties": [
     {
      "name": "amazon:inspector:sbom_scanner:path",
      "value": "/usr/local/bin/fscache"
     },
     {
      "name": "amazon:inspector:sbom_scanner:info",
      "value": "Component skipped: no supported rules found."
     }
    ]
   }
  ]
 }
}
REALSCAN
kr=$(python3 "$prog" key "$w/real-sbom.json"); rcr=$?
expect "real pair: the key of the real SBOM is computed (exit 0, 64 hex)" "0 64" "$rcr ${#kr}"
python3 "$prog" validate "$w/real-sbom.json" "$w/real-scan.json"; expect "real pair: validate passes (truncated Go names, renumbered refs, properties)" 0 "$?"
rd="$w/realcache"; python3 "$prog" store "$rd" "$D" "$w/real-sbom.json" "$w/real-scan.json"; expect "real pair: store accepts it" 0 "$?"
expect "real pair: decide reuses it" "reuse
$rd/$D/$kr.findings.json" "$(python3 "$prog" decide "$rd" "$D" "$w/real-sbom.json")"
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
s = json.load(open(w + "/real-sbom.json")); s["serialNumber"] = "urn:uuid:other"; s["metadata"] = {"timestamp": "2030-01-01T00:00:00Z"}
for c in s["components"]:
    if c["name"] == "github.com/fosterstack/cache": c["version"] = "v0.2.3-0.20271231000000-ffffffffffff"; c["purl"] = "pkg:golang/github.com/fosterstack/cache@v0.2.3-0.20271231000000-ffffffffffff"
s["components"].reverse(); json.dump(s, open(w + "/real-sbom-next.json", "w"))
r = json.load(open(w + "/real-scan.json")); r["sbom"]["components"] = [c for c in r["sbom"]["components"] if c["name"] != "perks"]; json.dump(r, open(w + "/real-scan-missing.json", "w"))
r = json.load(open(w + "/real-scan.json")); r["sbom"]["components"] = [c for c in r["sbom"]["components"] if c["name"] != "sys"]; json.dump(r, open(w + "/real-scan-missing2.json", "w"))
s = json.load(open(w + "/real-sbom.json"))
for c in s["components"]:
    if c["name"] == "github.com/beorn7/perks": c["purl"] = "pkg:golang/github.com/beorn7/perks@v1.0.2"; c["version"] = "v1.0.2"
json.dump(s, open(w + "/real-sbom-other.json", "w"))
PY
expect "real pair: the next commit's SBOM (new serial, timestamp, our module's stamp, other order) has the same key" "$kr" "$(python3 "$prog" key "$w/real-sbom-next.json")"
expect "real pair: ...and the stored answer is reused for it" reuse "$(python3 "$prog" decide "$rd" "$D" "$w/real-sbom-next.json" | head -1)"
python3 "$prog" validate "$w/real-sbom.json" "$w/real-scan-missing.json" 2>/dev/null; [ $? -ne 0 ] && ok "real pair: a response missing a requested Go module (perks) is refused" || bad "real pair: response missing perks"
python3 "$prog" validate "$w/real-sbom.json" "$w/real-scan-missing2.json" 2>/dev/null; [ $? -ne 0 ] && ok "real pair: a response missing another requested Go module (sys) is refused" || bad "real pair: response missing sys"
python3 "$prog" validate "$w/real-sbom-other.json" "$w/real-scan.json" 2>/dev/null; [ $? -ne 0 ] && ok "real pair: the response for another inventory (perks v1.0.1, asked v1.0.2) is refused" || bad "real pair: other inventory"
expect "real pair: ...and decide calls for that other inventory" call "$(python3 "$prog" decide "$rd" "$D" "$w/real-sbom-other.json")"
python3 "$prog" validate "$w/real-sbom.json" "$w/real-sbom.json" 2>/dev/null; [ $? -ne 0 ] && ok "real pair: the unscanned SBOM in place of the answer is refused" || bad "real pair: unscanned SBOM accepted"
# the real downloaded pairs of CI run 37479078522, when present locally (a local proof, not a CI dependency)
if ls /tmp/lbl3/insp/inspector/*/scan.json >/dev/null 2>&1; then
  nreal=0; nok=0
  for dd in /tmp/lbl3/insp/inspector/*/; do
    nreal=$((nreal+1)); python3 "$prog" validate "${dd}sbom.cdx.json" "${dd}scan.json" 2>/dev/null && nok=$((nok+1)) || echo "  real pair rejected: $dd"
  done
  expect "real pairs (/tmp/lbl3/insp/inspector/*): every one validates" "$nreal" "$nok"
else
  echo "NOTE: /tmp/lbl3/insp/inspector is absent: the local proof over the real pairs is skipped"
fi

# a name containing "@" cannot collide with another name/version split: identifiers are structured pairs
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
base = [{"name": "libc6", "version": "2.36", "purl": "pkg:generic/libc6@2.36"}]
def sb(name, filename, comp):
    json.dump({"bomFormat": "CycloneDX", "components": base + [comp]}, open("%s/%s" % (w, filename), "w"))
sb("c1", "col1.json", {"name": "alpha@beta", "version": "1"})
sb("c2", "col2.json", {"name": "alpha", "version": "beta@1"})
sb("c3", "col3.json", {"purl": "pkg:generic/alpha%40beta@1"})
sb("c4", "col4.json", {"purl": "pkg:generic/alpha@beta%401"})
PY
for n in 1 2 3 4; do mkenv "$w/fcol$n.json" "$w/col$n.json"; done
[ "$(python3 "$prog" key "$w/col1.json")" != "$(python3 "$prog" key "$w/col2.json")" ] && ok "collision: name 'alpha@beta' version '1' and name 'alpha' version 'beta@1' have DIFFERENT keys" || bad "collision: keys equal"
[ "$(python3 "$prog" key "$w/col3.json")" != "$(python3 "$prog" key "$w/col4.json")" ] && ok "collision: the same pair split differently inside a purl: different keys" || bad "collision: purl keys equal"
expect "collision: an explicit pair and its purl form (alpha%40beta@1) are the same identifier" "$(python3 "$prog" key "$w/col1.json")" "$(python3 "$prog" key "$w/col3.json")"
for pair in "1 2" "2 1" "3 4" "4 3"; do
  set -- $pair
  python3 "$prog" validate "$w/col$1.json" "$w/fcol$2.json" 2>/dev/null; [ $? -ne 0 ] && ok "collision: validate refuses the envelope of col$2 for col$1" || bad "collision: validate accepted col$2's envelope for col$1"
  cc="$w/colcache$1$2"; python3 "$prog" store "$cc" "$D" "$w/col$1.json" "$w/fcol$2.json" 2>/dev/null; [ $? -ne 0 ] && [ ! -e "$cc" ] && ok "collision: store refuses the envelope of col$2 for col$1 and writes nothing" || bad "collision: store accepted col$2 for col$1"
  mkdir -p "$cc/$D"; cp "$w/fcol$2.json" "$cc/$D/$(python3 "$prog" key "$w/col$1.json").findings.json"
  expect "collision: decide calls for col$1 when the stored answer is col$2's" call "$(python3 "$prog" decide "$cc" "$D" "$w/col$1.json")"
done
python3 "$prog" validate "$w/col1.json" "$w/fcol1.json"; expect "collision: ...while an envelope for its own inventory validates" 0 "$?"

# decide reads the stored file and keeps it only when it is Inspector's answer for THIS inventory
bd="$w/badcache"; mkdir -p "$bd/$D"
dec() { python3 "$prog" decide "$bd" "$D" "$w/a.json" 2>"$w/dec.err"; }
put() { rm -rf "$bd/$D/$K.findings.json"; printf '%s' "$1" > "$bd/$D/$K.findings.json"; }
rm -f "$bd/$D/$K.findings.json"
expect "decide: a missing file calls" call "$(dec)"
: > "$bd/$D/$K.findings.json";                 expect "decide: an empty file calls" call "$(dec)"
put '{"bomFormat":'; expect "decide: invalid JSON calls" call "$(dec)"
put '[]';            expect "decide: a JSON array calls" call "$(dec)"
put '"CycloneDX"';   expect "decide: a JSON string calls" call "$(dec)"
put '{"bomFormat":"CycloneDX"}'; expect "decide: a bare CycloneDX marker calls" call "$(dec)"
put '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[],"vulnerabilities":[]}'; expect "decide: a bare CycloneDX document with no envelope calls" call "$(dec)"
cp "$w/a.json" "$bd/$D/$K.findings.json";    expect "decide: the unscanned SBOM itself (no envelope) calls" call "$(dec)"
put '{"vulnerabilities":[]}'; expect "decide: a JSON object that is not CycloneDX calls" call "$(dec)"
put '{"sbom":{"bomFormat":"nope","components":[]}}'; expect "decide: an envelope around a non-CycloneDX object calls" call "$(dec)"
put '{"sbom":[]}';   expect "decide: an envelope around a non-object calls" call "$(dec)"
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
d = json.load(open(w + "/f.json"))
d["sbom"].pop("components"); json.dump(d, open(w + "/f-nocomp.json", "w"))
d = json.load(open(w + "/f.json")); d["sbom"]["components"] = []; json.dump(d, open(w + "/f-emptycomp.json", "w"))
d = json.load(open(w + "/f.json")); d["sbom"]["components"] = {}; json.dump(d, open(w + "/f-dictcomp.json", "w"))
PY
cp "$w/f-nocomp.json" "$bd/$D/$K.findings.json";    expect "decide: an envelope with no components calls" call "$(dec)"
cp "$w/f-emptycomp.json" "$bd/$D/$K.findings.json"; expect "decide: an envelope with an empty component list calls" call "$(dec)"
cp "$w/f-dictcomp.json" "$bd/$D/$K.findings.json";  expect "decide: an envelope whose components are not a list calls" call "$(dec)"
cp "$w/f-d.json" "$bd/$D/$K.findings.json";  expect "decide: an envelope for a DIFFERENT inventory (zlib 1.4 instead of 1.3) calls" call "$(dec)"
cp "$w/f-missing.json" "$bd/$D/$K.findings.json"; expect "decide: an envelope missing one requested component (libc6) calls" call "$(dec)"
cp "$w/f-c.json" "$bd/$D/$K.findings.json";  expect "decide: a SUPERSET envelope (the requested components plus one more) is reused" reuse "$(dec | head -1)"
cp "$w/f-b.json" "$bd/$D/$K.findings.json";  expect "decide: an envelope whose components differ by one version calls" call "$(dec)"
cp "$w/f.json" "$bd/$D/$kb.findings.json";   expect "decide: a valid envelope under a DIFFERENT key name (asked for b) calls" call "$(python3 "$prog" decide "$bd" "$D" "$w/b.json")"
cp "$w/f.json" "$bd/$D/$K.findings.json";    expect "decide: the valid envelope for this inventory reuses" reuse "$(dec | head -1)"
cp "$w/f-vuln.json" "$bd/$D/$K.findings.json"; expect "decide: an envelope carrying findings is reused as it is" reuse "$(dec | head -1)"
rm -f "$bd/$D/$K.findings.json"; mkdir "$bd/$D/$K.findings.json"; expect "decide: a directory in its place calls" call "$(dec)"
rmdir "$bd/$D/$K.findings.json"
cp "$w/f.json" "$w/target.json"; ln -s "$w/target.json" "$bd/$D/$K.findings.json"; expect "decide: a symbolic link (to a valid envelope) calls" call "$(dec)"
rm -f "$bd/$D/$K.findings.json"
printf '\377\376' > "$bd/$D/$K.findings.json"; expect "decide: unreadable bytes call" call "$(dec)"
expect "decide: unreadable bytes never raise" 0 "$(grep -c Traceback "$w/dec.err")"
if [ "$is_root" = 1 ]; then
  echo "NOTE: running as root, chmod 000 does not deny reads: the permission-denied cases are skipped"
else
  cp "$w/f.json" "$bd/$D/$K.findings.json"; chmod 000 "$bd/$D/$K.findings.json"
  expect "decide: a VALID envelope that is unreadable (chmod 000) calls" call "$(dec)"
  expect "decide: ...and never raises" 0 "$(grep -c Traceback "$w/dec.err")"
  chmod 600 "$bd/$D/$K.findings.json"
  expect "decide: ...readable again, the same file reuses (the denial was the only reason)" reuse "$(dec | head -1)"
  # a DATE directory that cannot be entered
  chmod 000 "$bd/$D"; expect "decide: an unreadable DATE directory calls" call "$(dec)"; chmod 700 "$bd/$D"
  # store into a read-only DIR: non-zero, never a traceback
  mkdir -p "$w/ro"; chmod 500 "$w/ro"
  python3 "$prog" store "$w/ro/c" "$D" "$w/a.json" "$w/f.json" 2>"$w/st.err"; rc=$?
  if [ "$rc" -ne 0 ] && ! grep -q Traceback "$w/st.err"; then ok "store: a DIR that cannot be written exits non-zero without a traceback"; else bad "store: unwritable DIR (rc=$rc)"; fi
  chmod 700 "$w/ro"
  # store of an unreadable answer
  cp "$w/f.json" "$w/f-denied.json"; chmod 000 "$w/f-denied.json"
  python3 "$prog" store "$w/cd2" "$D" "$w/a.json" "$w/f-denied.json" 2>"$w/st.err"; rc=$?
  if [ "$rc" -ne 0 ] && [ ! -e "$w/cd2" ] && ! grep -q Traceback "$w/st.err"; then ok "store: an unreadable answer exits non-zero, writes nothing, no traceback"; else bad "store: unreadable answer (rc=$rc)"; fi
  chmod 600 "$w/f-denied.json"
fi
rm -f "$bd/$D/$K.findings.json"
expect "decide: a DIR that does not exist calls" call "$(python3 "$prog" decide "$w/nope" "$D" "$w/a.json" 2>/dev/null)"
expect "decide: an SBOM that does not exist calls" call "$(python3 "$prog" decide "$cdir" "$D" "$w/nonexistent.json" 2>/dev/null)"
expect "decide: an SBOM with no inventory (only our module) calls" call "$(python3 "$prog" decide "$cdir" "$D" "$w/only-ours.json" 2>/dev/null)"
for d in "../x" "20261006" "" "2026-10-06
" "2026-10-6"; do
  expect "decide: a malformed date ($(printf %s "$d" | tr '\n' '$')) calls" call "$(python3 "$prog" decide "$cdir" "$d" "$w/a.json" 2>/dev/null)"
done
expect "decide: a 16-hex key argument is not an SBOM: calls" call "$(python3 "$prog" decide "$cdir" "$D" 0123456789abcdef 2>/dev/null)"
expect "decide: too few arguments calls (never raises)" call "$(python3 "$prog" decide 2>/dev/null)"
expect "decide: no arguments at all calls" call "$(python3 "$prog" decide "$cdir" 2>/dev/null)"
# links: DIR/DATE a symlink, an ancestor symlink: refused for decide and store
mkdir -p "$w/elsewhere" "$w/anc"; cp "$w/f.json" "$w/elsewhere/$K.findings.json"; ln -s "$w/elsewhere" "$w/anc/$D"
expect "decide: DIR/DATE is a symlink (to a directory holding a valid answer) calls" call "$(python3 "$prog" decide "$w/anc" "$D" "$w/a.json" 2>/dev/null)"
python3 "$prog" store "$w/anc" "$D" "$w/a.json" "$w/f-vuln.json" >/dev/null 2>&1; rc=$?
if [ "$rc" -ne 0 ] && cmp -s "$w/f.json" "$w/elsewhere/$K.findings.json" && [ "$(ls -A "$w/elsewhere")" = "$K.findings.json" ]; then ok "store: DIR/DATE is a symlink: refused, nothing written through it"; else bad "store: DIR/DATE is a symlink (rc=$rc)"; fi
mkdir -p "$w/anc2/$D"; ln -s "$w/target.json" "$w/anc2/$D/$K.findings.json"
python3 "$prog" store "$w/anc2" "$D" "$w/a.json" "$w/f-vuln.json" >/dev/null 2>&1; rc=$?
if [ "$rc" -ne 0 ] && [ -L "$w/anc2/$D/$K.findings.json" ] && cmp -s "$w/f.json" "$w/target.json"; then ok "store: the stored file is a symlink: refused, not followed or replaced"; else bad "store: the stored file is a symlink (rc=$rc)"; fi

# store refuses anything that is not Inspector's answer for the requested inventory, and writes nothing
sd="$w/storecache"
st() { python3 "$prog" store "$sd" "$D" "$w/a.json" "$1" > "$w/so.txt" 2>/dev/null; echo "$?"; }
tryinv() { # name content
  printf '%s' "$2" > "$w/inv.json"
  rc=$(st "$w/inv.json")
  if [ "$rc" -ne 0 ] && [ ! -e "$sd" ] && [ ! -s "$w/so.txt" ]; then ok "store: $1 exits non-zero and writes nothing"; else bad "store: $1 (rc=$rc, dir: $(ls -A "$sd" 2>&1))"; fi
}
tryfile() { # name file
  rc=$(st "$2")
  if [ "$rc" -ne 0 ] && [ ! -e "$sd" ] && [ ! -s "$w/so.txt" ]; then ok "store: $1 exits non-zero and writes nothing"; else bad "store: $1 (rc=$rc, dir: $(ls -A "$sd" 2>&1))"; fi
}
tryinv "an empty file" ""
tryinv "invalid JSON" '{"bomFormat":'
tryinv "a JSON array" '[]'
tryinv "a JSON object that is not CycloneDX" '{"vulnerabilities":[]}'
tryinv "a bare CycloneDX marker" '{"bomFormat":"CycloneDX"}'
tryinv "a bare CycloneDX document (no envelope)" '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[],"vulnerabilities":[]}'
tryfile "the unscanned SBOM itself" "$w/a.json"
tryfile "an envelope for a different inventory (zlib 1.4 instead of 1.3)" "$w/f-d.json"
tryfile "an envelope missing one requested component" "$w/f-missing.json"
tryfile "an envelope whose components differ by one version" "$w/f-b.json"
tryfile "an envelope with no components" "$w/f-nocomp.json"
tryfile "an envelope with an empty component list" "$w/f-emptycomp.json"
rc=$(st "$w/nonexistent.json")
if [ "$rc" -ne 0 ] && [ ! -e "$sd" ]; then ok "store: a missing file exits non-zero and writes nothing"; else bad "store: a missing file"; fi
python3 "$prog" store "$sd" "../x" "$w/a.json" "$w/f.json" >/dev/null 2>&1; rc=$?
if [ "$rc" -ne 0 ] && [ ! -e "$sd" ]; then ok "store: a malformed date exits non-zero and writes nothing"; else bad "store: a malformed date"; fi
python3 "$prog" store "$sd" "$D" "$w/only-ours.json" "$w/f.json" >/dev/null 2>&1; rc=$?
if [ "$rc" -ne 0 ] && [ ! -e "$sd" ]; then ok "store: an SBOM with no inventory exits non-zero and writes nothing"; else bad "store: an SBOM with no inventory"; fi
python3 "$prog" store "$sd" "$D" "$w/a.json" "$w/f.json" 0123456789abcdef >/dev/null 2>&1; rc=$?
[ "$rc" -ne 0 ] && ok "store: the old KEY-argument form (extra argument) is refused" || bad "store: the old form is refused"
# a bad store never damages an existing valid entry
python3 "$prog" store "$sd" "$D" "$w/a.json" "$w/f.json"
printf 'garbage' > "$w/inv.json"; rc=$(st "$w/inv.json")
[ "$rc" -ne 0 ] && cmp -s "$w/f.json" "$sd/$D/$K.findings.json" && ok "store: an invalid file leaves the existing valid entry intact" || bad "store: an invalid file leaves the existing entry intact"
rc=$(st "$w/f-d.json")
[ "$rc" -ne 0 ] && cmp -s "$w/f.json" "$sd/$D/$K.findings.json" && ok "store: another inventory's answer leaves the existing entry intact" || bad "store: another inventory's answer leaves the entry intact"
# a second store of the same key keeps a valid file
python3 "$prog" store "$sd" "$D" "$w/a.json" "$w/f-vuln.json"; rc=$?
expect "store: a second store of the same key exits 0" 0 "$rc"
cmp -s "$w/f-vuln.json" "$sd/$D/$K.findings.json" && ok "store: ...and holds the newer answer" || bad "store: ...and holds the newer answer"
expect "store: ...and the stored file is still reused" reuse "$(python3 "$prog" decide "$sd" "$D" "$w/a.json" | head -1)"
expect "store: ...no temp file left" "$K.findings.json" "$(ls -A "$sd/$D")"
# the write is flushed to disk: the file and its directory are fsynced
python3 - "$prog" "$w" "$D" <<'PY'
import os, runpy, sys
prog, w, day = sys.argv[1:4]
calls = []
real = os.fsync
def spy(fd):
    calls.append(os.fstat(fd).st_mode)
    return real(fd)
os.fsync = spy
sys.argv = [prog, "store", w + "/fsync-cache", day, w + "/a.json", w + "/f.json"]
try:
    runpy.run_path(prog, run_name="__main__")
except SystemExit as e:
    assert not e.code, e.code
import stat
kinds = {"file" if stat.S_ISREG(m) else "dir" if stat.S_ISDIR(m) else "other" for m in calls}
sys.exit(0 if kinds == {"file", "dir"} else 1)
PY
expect "store: fsyncs the file and its directory" 0 "$?"

echo "inspector-reuse: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
