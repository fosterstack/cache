#!/usr/bin/env bash
# proves: REQ-REL-004-AC8
# Amazon Inspector results (REQ-REL-004-AC8). Offline; bash on macOS and Linux.
#   bin/inspector-validate.py has one mode, `validate SBOM FILE`: exit 0 only if FILE is the ScanSbom envelope for the
#   inventory of SBOM, and nothing is written. The release compare job (which scans) calls only `validate`.
#   The modes key, decide and store are gone: they are usage errors now.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
prog="$root/bin/inspector-validate.py"
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
pass=0 failn=0
ok()   { pass=$((pass+1)); echo "PASS $1"; }
bad()  { failn=$((failn+1)); echo "FAIL $1"; }
expect() { # name want got
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (want '$2', got '$3')"; fi
}
D="2026-10-06"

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
python3 "$prog" validate "$w/real-sbom.json" "$w/real-scan.json"; expect "real pair: validate passes (truncated Go names, renumbered refs, properties)" 0 "$?"
python3 - "$w" <<'PY'
import json, sys
w = sys.argv[1]
r = json.load(open(w + "/real-scan.json")); r["sbom"]["components"] = [c for c in r["sbom"]["components"] if c["name"] != "perks"]; json.dump(r, open(w + "/real-scan-missing.json", "w"))
r = json.load(open(w + "/real-scan.json")); r["sbom"]["components"] = [c for c in r["sbom"]["components"] if c["name"] != "sys"]; json.dump(r, open(w + "/real-scan-missing2.json", "w"))
s = json.load(open(w + "/real-sbom.json"))
for c in s["components"]:
    if c["name"] == "github.com/beorn7/perks": c["purl"] = "pkg:golang/github.com/beorn7/perks@v1.0.2"; c["version"] = "v1.0.2"
json.dump(s, open(w + "/real-sbom-other.json", "w"))
PY
python3 "$prog" validate "$w/real-sbom.json" "$w/real-scan-missing.json" 2>/dev/null; [ $? -ne 0 ] && ok "real pair: a response missing a requested Go module (perks) is refused" || bad "real pair: response missing perks"
python3 "$prog" validate "$w/real-sbom.json" "$w/real-scan-missing2.json" 2>/dev/null; [ $? -ne 0 ] && ok "real pair: a response missing another requested Go module (sys) is refused" || bad "real pair: response missing sys"
python3 "$prog" validate "$w/real-sbom-other.json" "$w/real-scan.json" 2>/dev/null; [ $? -ne 0 ] && ok "real pair: the response for another inventory (perks v1.0.1, asked v1.0.2) is refused" || bad "real pair: other inventory"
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
for pair in "1 2" "2 1" "3 4" "4 3"; do
  set -- $pair
  python3 "$prog" validate "$w/col$1.json" "$w/fcol$2.json" 2>/dev/null; [ $? -ne 0 ] && ok "collision: validate refuses the envelope of col$2 for col$1" || bad "collision: validate accepted col$2's envelope for col$1"
done
python3 "$prog" validate "$w/col1.json" "$w/fcol1.json"; expect "collision: ...while an envelope for its own inventory validates" 0 "$?"

# the deleted modes are usage errors now, whatever their arguments
for args in "key $w/a.json" "decide $w/c $D $w/a.json" "store $w/c $D $w/a.json $w/f.json" "key" "decide" "store"; do
  # shellcheck disable=SC2086
  python3 "$prog" $args > "$w/u.out" 2> "$w/u.err"; rc=$?
  { [ "$rc" = 2 ] && [ ! -s "$w/u.out" ] && grep -q usage "$w/u.err"; } && ok "${args%% *} is an unknown subcommand: usage, exit 2, no output" || bad "${args%% *} -> exit $rc, out '$(head -c 60 "$w/u.out")'"
done
[ ! -e "$w/c" ] && ok "store wrote nothing" || bad "store wrote $w/c"
python3 "$prog" > "$w/u.out" 2> "$w/u.err"; rc=$?
{ [ "$rc" = 2 ] && grep -q 'validate SBOM FILE' "$w/u.err" && ! grep -Eq 'key|decide|store' "$w/u.err"; } \
  && ok "no subcommand: the usage names validate alone" || bad "no subcommand -> exit $rc: $(cat "$w/u.err")"
for args in "validate" "validate $w/a.json" "validate $w/a.json $w/f.json extra"; do
  # shellcheck disable=SC2086
  python3 "$prog" $args > /dev/null 2>&1; rc=$?
  [ "$rc" = 2 ] && ok "'$args' (wrong argument count): usage, exit 2" || bad "'$args' -> exit $rc, wanted 2"
done
for name in cmd_decide cmd_store stored_path fsync_dir DATE_RE KEY_RE _readers_consume _load_sibling; do
  grep -q "$name" "$prog" && bad "inspector-validate.py still holds $name" || ok "inspector-validate.py holds no $name"
done
grep -Eq 'def check_answer\([^)]*sbom_path' "$prog" && bad "check_answer still takes an sbom_path" || ok "check_answer takes no sbom_path"

echo "inspector-reuse: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
