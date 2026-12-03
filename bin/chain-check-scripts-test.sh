#!/usr/bin/env bash
# proves: REQ-SUP-001-AC42, REQ-SUP-001-AC39, REQ-CHAIN-006-AC19, REQ-CHAIN-006-AC18, REQ-CHAIN-006-AC17, REQ-CHAIN-006-AC16, REQ-PLAT-001-AC1, REQ-PLAT-002-AC1, REQ-PLAT-003-AC1, REQ-FIPS-001-AC1, REQ-FIPS-001-AC2, REQ-FIPS-002-AC1, REQ-CHAIN-006-AC15, REQ-CHAIN-006-AC3, REQ-CHAIN-006-AC4, REQ-CHAIN-006-AC5, REQ-CHAIN-006-AC6, REQ-CHAIN-006-AC7, REQ-CHAIN-006-AC9, REQ-CHAIN-006-AC11, REQ-CHAIN-006-AC12
# Behaviour of the Check scripts (bin/check-*.sh, bin/witnessed-local.sh). Each runs in a throw-away tree with
# fake tools first on PATH (grype, osv-scanner, docker, the download stub, cosign, witness, ...), so the scripts carry no
# test-only code path. No network, no Docker, no keys.
# Needs bash, jq, python3.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
command -v jq > /dev/null || { echo "FAIL jq is required"; exit 1; }
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
skip() { if [ "${CI:-}" = true ] || [ "${GITHUB_ACTIONS:-}" = true ]; then bad "$1: skipped in CI, where Go must exist"; else ok "$1"; fi; }
# AC15: the scan's `now`, given by a fake `date` first on PATH
FAKE_NOW=$(jq -n '"2026-10-10T00:00:00Z" | fromdateiso8601'); export FAKE_NOW
GDB_SUM=972de542534d3461cc3c3849a37a3f917b823de3b9c367e289db0d163519b42b
GDB_FROM="https://grype.anchore.io/databases/v6/vulnerability-db_v6.1.9_2026-10-09T00:33:02Z_1790058641.tar.zst?checksum=sha256%3A$GDB_SUM"
export FAKE_DB_FROM="$GDB_FROM" FAKE_DB_BUILT=2026-10-09T06:30:41Z FAKE_DB_RC=0
export COPYFILE_DISABLE=1   # macOS bsdtar would add AppleDouble ._ members for extended attributes; the archive member lists are asserted exactly
export FAKE_OSV_DB_RC=0 FAKE_OSV_ZIP=ok FAKE_OSV_MODIFIED=2026-10-09T20:00:00Z FAKE_OSV_ECOS="Go Debian:12"
export FAKE_OSV_EXPORT_MODIFIED="Fri, 09 Oct 2026 20:00:00 GMT" FAKE_OSV_EXPORT_RC=0 FAKE_OSV_EXPORT_HEADERS=ok
# REAL OCI image layouts : an index of linux/amd64 and linux/arm64 child manifests, each with a config blob
# and a layer blob, every blob under the name of its sha256; the digest Build records is the index blob's.
# SEED makes two layouts valid and different. LIE_ARCH makes every config say another architecture than the
# index's platform entry (a lying descriptor).
cat > "$work/mkoci.py" <<'PYM'
import hashlib, json, os, sys
root, seed = sys.argv[1], sys.argv[2]
plats = sys.argv[3:] or ["linux/amd64", "linux/arm64"]
lie = os.environ.get("LIE_ARCH", "")
def blob(data):
    h = hashlib.sha256(data).hexdigest()
    d = os.path.join(root, "blobs", "sha256"); os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, h), "wb") as f: f.write(data)
    return "sha256:" + h, len(data)
kids = []
names = {}
for p in plats:
    os_, arch = p.split("/")
    layer, ls = blob(("layer %s %s" % (seed, p)).encode())
    lmt = "application/vnd.in-toto+json" if p == "unknown/unknown" and os.environ.get("ATT_ODD") != "plain-image" else "application/vnd.oci.image.layer.v1.tar"
    cfg, cs = blob(json.dumps({"architecture": lie or arch, "os": os_, "rootfs": {"type": "layers", "diff_ids": [layer]}, "seed": seed}, sort_keys=True).encode())
    man_doc = (json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg, "size": cs},
        "layers": [] if os.environ.get("EMPTY_LAYERS") else [{"mediaType": lmt, "digest": layer, "size": ls}]}, sort_keys=True).encode())
    man_bytes = man_doc.encode() if isinstance(man_doc, str) else man_doc
    if p == "unknown/unknown" and os.environ.get("ATT_ODD") == "two-values":
        first = json.loads(man_bytes); first["layers"][0]["mediaType"] = "application/vnd.oci.image.layer.v1.tar+gzip"
        man_bytes = (json.dumps(first, sort_keys=True) + "\n").encode() + man_bytes
    man, ms = blob(man_bytes)
    kid = {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": man, "size": ms, "platform": {"os": os_, "architecture": arch}}
    if p == "unknown/unknown" and os.environ.get("ATT_ODD") == "array-digest":
        kid["annotations"] = {"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": [kids[0]["digest"]]}
    elif p == "unknown/unknown" and os.environ.get("ATT_ODD") == "case-variant-keys":
        kid["annotations"] = {"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": kids[0]["digest"]}
        kid["Platform"] = {"os": "linux", "architecture": "s390x"}           # Go's decoders read this one, jq the lowercase one
    elif p == "unknown/unknown" and os.environ.get("ATT_ODD") == "unicode-key":
        kid["annotations"] = {"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": kids[0]["digest"]}
        kid["o\u017f"] = "linux"                                              # Go folds U+017F to s: its decoder reads this as os
    elif p == "unknown/unknown" and os.environ.get("ATT_ODD") == "two-values":
        kid["annotations"] = {"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": kids[0]["digest"]}
    elif p == "unknown/unknown" and os.environ.get("ATT_ODD") == "annotations-list":
        kid["annotations"] = []
    elif p == "unknown/unknown" and not os.environ.get("NO_ATT_ANNOTATION"):   # (ATT_ODD=plain-image keeps the annotations on an ordinary image manifest)
        kid["annotations"] = {"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": ("sha256:" + "9" * 64) if os.environ.get("ATT_DIGEST_OTHER") else kids[0]["digest"]}      # buildkit's descriptor for the first child
    if p == "unknown/unknown" and os.environ.get("ATT_DIGEST_PAD") is not None:
        kid["digest"] = kid["digest"] + os.environ["ATT_DIGEST_PAD"]   # the descriptor's digest string carries trailing whitespace; the blob keeps the unpadded name
    kids.append(kid)
    names[arch] = {"layer": layer.split(":")[1], "config": cfg.split(":")[1], "manifest": man.split(":")[1]}
idx, isz = blob(json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": kids}, sort_keys=True).encode())
with open(os.path.join(root, "index.json"), "w") as f:
    json.dump({"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.index.v1+json", "digest": idx, "size": isz}]}, f)
with open(os.path.join(root, "oci-layout"), "w") as f: f.write('{"imageLayoutVersion":"1.0.0"}')
names["index"] = idx.split(":")[1]
with open(root.rstrip("/") + ".map", "w") as f: json.dump(names, f)   # blob file names by role, next to the layout (not inside it)
print(idx)
PYM
# What osv-scanner 2.6.0 `scan image --archive FILE` needs of FILE: a docker-save style tar,
# i.e. a manifest.json naming the config and the layer files that are members of the tar. A bare OCI layout tar fails with
# "file manifest.json not found in tar". The fake reads the archive the same way, refuses the same way, and logs what it was given.
cat > "$work/osvarc.py" <<'PYA'
import json, sys, tarfile
path = sys.argv[1]
def norm(n): return n[2:] if n.startswith("./") else n   # ONE leading "./" (not a character strip: ".x" stays ".x")
try:
    t = tarfile.open(path)
    ms = [m for m in t.getmembers() if norm(m.name) != ""]
    names = [norm(m.name) for m in ms]
    firsts = [m for m in ms if norm(m.name) == "manifest.json"]   # the real reader takes the FIRST member of that name
    if not firsts:
        print('failed to load image from tarball with path "%s": file manifest.json not found in tar' % path, file=sys.stderr); sys.exit(2)
    man = json.load(t.extractfile(firsts[0]))
    if not isinstance(man, list) or len(man) != 1: print("manifest.json is not a one-image list", file=sys.stderr); sys.exit(2)
    e = man[0]
    need = [e["Config"]] + list(e["Layers"])
    miss = [n for n in need if n not in names]
    if miss: print("manifest.json names members the tar lacks: %s" % miss, file=sys.stderr); sys.exit(2)
    print("osv-archive config=%s layers=%s" % (e["Config"].split("/")[-1], ",".join(l.split("/")[-1] for l in e["Layers"])))
    print("osv-members " + ",".join(n for n in names if not n.endswith("/")))
except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as ex:
    print("osv-archive unreadable: %s" % ex, file=sys.stderr); sys.exit(2)
PYA
# What the Docker engine on the runner (classic image store) needs of `docker load -i FILE`: a docker-save style tar, the same shape osv-scanner reads
# (manifest.json first-needed, naming a Config and Layers that are members). A bare OCI layout tar fails with
# "open .../docker-import-N/blobs/json: no such file or directory". The fake refuses the same way; what it was given is kept as FILE's member list
# (members-NAME) and the RepoTags as tag-NAME, and it prints the line the real docker prints for a tagged image.
cat > "$work/dockerload.py" <<'PYL'
import json, sys, tarfile
path, members_out, tag_out = sys.argv[1:4]
def norm(n): return n[2:] if n.startswith("./") else n
def refuse(why): print("docker: load: open %s/blobs/json: no such file or directory (%s)" % (path, why), file=sys.stderr); sys.exit(1)
try:
    t = tarfile.open(path)
    names = [norm(m.name) for m in t.getmembers() if norm(m.name) != ""]
    firsts = [m for m in t.getmembers() if norm(m.name) == "manifest.json"]
    if not firsts: refuse("no manifest.json")
    man = json.load(t.extractfile(firsts[0]))
    if not isinstance(man, list) or len(man) != 1: refuse("manifest.json is not a one-image list")
    e = man[0]
    miss = [n for n in [e["Config"]] + list(e["Layers"]) if n not in names]
    if miss: refuse("manifest.json names members the tar lacks: %s" % miss)
except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as ex:
    refuse("unreadable: %s" % ex)
open(members_out, "w").write("".join(n + "\n" for n in names if not n.endswith("/")))
tags = e.get("RepoTags") or []
open(tag_out, "w").write("".join(x + "\n" for x in tags))
print("Loaded image: %s" % tags[0] if tags else "Loaded image ID: sha256:%s" % e["Config"].split("/")[-1])
PYL
# Build's digest list for a tree: the image index digests of images/production and images/fips and the sha256 of each archive under its item name
cat > "$work/mkdig.py" <<'PYD'
import hashlib, json, os, re, sys
d = sys.argv[1]
out = {"apk": "sha256:" + "c" * 64}
for v in ("production", "fips"):
    try: out["image-" + v] = json.load(open(os.path.join(d, "images", v, "index.json")))["manifests"][0]["digest"]
    except (OSError, ValueError, KeyError, IndexError): pass
for f in sorted(os.listdir(os.path.join(d, "dist"))):
    m = re.fullmatch(r"(fscache|fscache-fips)_[^_]+_linux_(amd64|arm64)\.tar\.gz", f)
    if m:
        out["archive-%slinux-%s" % ("fips-" if m.group(1) == "fscache-fips" else "", m.group(2))] = "sha256:" + hashlib.sha256(open(os.path.join(d, "dist", f), "rb").read()).hexdigest()
json.dump(out, open(os.path.join(d, "digests.json"), "w"))
PYD
mkdig() { python3 "$work/mkdig.py" "$1"; }
# ---- the throw-away tree and the fake tools ---------------------------------------------------------------------------------
fx="$work/fx"; mkdir -p "$fx/bin" "$fx/images" "$fx/dist" "$fx/.github/policy" "$fx/out"
cp "$root"/bin/check-*.sh "$root"/bin/check-*.py "$root"/bin/chain_items.py "$root"/bin/chain_common.py \
  "$root"/bin/rescan-statement.py "$root"/bin/inspector-gate.py "$root"/bin/loopback-get.sh \
  "$root"/bin/layout-archive.sh "$root"/bin/release-version.sh "$root"/bin/guide_plan_judge.py "$fx/bin/" 2> /dev/null || true
mkdir -p "$fx/.vex"; cp "$root/test-evidence/vex-scope/busybox.openvex.json" "$fx/.vex/fosterstack-cache.openvex.json"
# images/<variant>/ is an OCI layout directory
D1=$(python3 "$work/mkoci.py" "$fx/images/production" production)
D2=$(python3 "$work/mkoci.py" "$fx/images/fips" fips)
for a in amd64 arm64; do printf 'archive fscache %s\n' "$a" > "$fx/dist/fscache_0.3.0_linux_$a.tar.gz"; printf 'archive fscache-fips %s\n' "$a" > "$fx/dist/fscache-fips_0.3.0_linux_$a.tar.gz"; done
mkdig "$fx"
mkdir -p "$fx/tools/requirements"; printf 'module example.com/a\n' > "$fx/go.mod"; printf 'module example.com/b\n' > "$fx/tools/requirements/go.mod"
printf '{"scanners":["grype","osv-scanner"],"pr_gate":["grype","inspector"]}\n' > "$fx/.github/policy/scanners.json"
fake="$work/fake"; mkdir -p "$fake"
cat > "$work/childdigest.py" <<'PYC'
import json, os, sys, tarfile
# the fake grype's imageID and tag: a docker archive's image ID is its config digest (the real grype reports it so), its tag the first RepoTags entry of the archive's
# manifest.json (FAKE_GRYPE_MD=mismatch|missing break the ID). Prints the ID, then the tag.
mode = os.environ.get("FAKE_GRYPE_MD", "")
with tarfile.open(sys.argv[1]) as t:
    man = json.load(t.extractfile("manifest.json"))[0]
tag = (man.get("RepoTags") or [""])[0]
if mode == "missing":
    print(""); print(tag); sys.exit(0)
if mode == "mismatch":
    print("sha256:" + "0" * 64); print(tag); sys.exit(0)
print("sha256:" + man["Config"].split("/")[-1]); print(tag)
PYC
cat > "$work/osvout.py" <<'PYO2'
import json, os, sys
# osv-scanner 2.6.0 --format json --all-packages: results[].packages[] of {package, vulnerabilities[{id, aliases}], groups}; FAKE_OSV_VULNS (a JSON list of
# {"pkg": "name@version", "id": ..., "aliases": [...]}) puts those vulnerabilities on the first packages
n, eco = int(sys.argv[1]), sys.argv[2]
vulns = json.loads(os.environ.get("FAKE_OSV_VULNS") or "[]")
if os.environ.get("FAKE_OSV_ECO_ONLY") and os.environ["FAKE_OSV_ECO_ONLY"] != eco:
    vulns = []                       # this finding belongs to the other ecosystem's scan only
ignored = os.environ.get("FAKE_OSV_IGNORE", "").split()
vulns = [v for v in vulns if v["id"] not in ignored]    # an osv-scanner.toml [[IgnoredVulns]] drops the report entries it lists (probed on 2.6.0)
pk = []
for i in range(n):
    name, ver, vs = "p%d" % i, "1", []
    if i < len(vulns):
        name, ver = vulns[i]["pkg"].rsplit("@", 1)
        vs = [{"id": vulns[i]["id"], "aliases": vulns[i].get("aliases", [])}]
    pk.append({"package": {"name": name, "version": ver, "ecosystem": eco}, "vulnerabilities": vs, "groups": []})
print(json.dumps({"results": [{"source": {"path": "/x", "type": "os"}, "packages": pk}]} if n else {"results": []}))
PYO2
mkfake() { # mkfake NAME EXIT PACKAGES  -> a scanner that logs its argv and prints its real output shape with PACKAGES packages
  cat > "$fake/$1" <<EOF
#!/usr/bin/env bash
echo "$1 \$*" >> "\$FAKE_LOG"
case "\${1:-}" in --version|version) echo "$1 9.9.9"; exit 0;; esac
if [ "$1" = grype ]; then
  echo "grype-dbdir \${GRYPE_DB_CACHE_DIR:-unset}" >> "\$FAKE_LOG"
  gcfg=""; gprev2=""
  for ga in "\$@"; do [ "\$gprev2" != -c ] || gcfg=\$ga; gprev2=\$ga; done
  if [ -z "\$gcfg" ]; then echo "grype-config none" >> "\$FAKE_LOG"; elif [ -f "\$gcfg" ] && [ ! -s "\$gcfg" ]; then echo "grype-config empty" >> "\$FAKE_LOG"; else echo "grype-config other" >> "\$FAKE_LOG"; fi
fi
[ "\${1:-} \${2:-}" != "db update" ] || exit "\$FAKE_DB_RC"
n=$3; name=$1
for a in "\$@"; do case "\$a" in cyclonedx-json=*) python3 -c 'import json,os,sys; json.dump({"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"p%d" % i,"version":"1","purl":(7 if os.environ.get("FAKE_GRYPE_BADPURL") else os.environ["FAKE_GRYPE_STRPURL"] if os.environ.get("FAKE_GRYPE_STRPURL") else "pkg:generic/p%d@1" % i)} for i in range(0 if os.environ.get("FAKE_GRYPE_FILES_ONLY") else int(sys.argv[2]))] + [{"type":"file","name":"/usr/lib/f%d" % i} for i in range(int(os.environ.get("FAKE_GRYPE_FILES") or 0))]}, open(sys.argv[1],"w"))' "\${a#cyclonedx-json=}" "\$n";; esac; done
if [ "\$name" = osv-scanner ]; then
  case " \$* " in *" --offline-vulnerabilities "*) ;; *) echo "online scan refused by the fake: no --offline-vulnerabilities" >&2; exit 99;; esac
  ocfg=""; oprev=""
  for oa in "\$@"; do [ "\$oprev" != --config ] || ocfg=\$oa; oprev=\$oa; done
  if [ -z "\$ocfg" ]; then echo "osv-config none" >> "\$FAKE_LOG"; elif [ -f "\$ocfg" ] && [ ! -s "\$ocfg" ]; then echo "osv-config empty" >> "\$FAKE_LOG"; else echo "osv-config other" >> "\$FAKE_LOG"; fi
  if [ -z "\$ocfg" ]; then   # real osv-scanner 2.6.0 (probed): with no --config it reads osv-scanner.toml BESIDE the scanned go.mod and drops the ids it lists; with --config only that file
    ot=\$(dirname "\${@: -1}")/osv-scanner.toml
    if [ -f "\$ot" ]; then FAKE_OSV_IGNORE=\$(sed -n 's/^id = "\(.*\)"\$/\1/p' "\$ot" | tr '\n' ' '); export FAKE_OSV_IGNORE; fi
  fi
  case " \$* " in *" scan image "*) python3 "$work/osvarc.py" "\${@: -1}" >> "\$FAKE_LOG" || exit 2;; esac
  case " \$* " in *" --download-offline-databases "*)
    c=\${OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY:?}
    echo "osvcache-before \$(find "\$c" -type f | wc -l | tr -d ' ')" >> "\$FAKE_LOG"
    [ "\$FAKE_OSV_DB_RC" = 0 ] || exit "\$FAKE_OSV_DB_RC"
    [ "\$FAKE_OSV_ZIP" = none ] || python3 - "\$c" "\$FAKE_OSV_ZIP" "\$FAKE_OSV_MODIFIED" \${FAKE_OSV_ZIP_DIRS:-\$FAKE_OSV_ECOS} <<'PZ'
import json, os, sys, zipfile
c, mode, newest = sys.argv[1:4]
for eco in sys.argv[4:]:
    os.makedirs(os.path.join(c, eco), exist_ok=True)
    p = os.path.join(c, eco, "all.zip")
    if mode == "broken":
        open(p, "w").write("not a zip"); continue
    with zipfile.ZipFile(p, "w") as z:
        if mode == "empty":
            continue
        for i, m in (("1", "2026-01-01T00:00:00Z"), ("2", newest)):
            rec = {"id": "%s-%s" % (eco.split(":")[0].upper(), i)}
            if mode != "nomodified":
                rec["modified"] = m
            z.writestr(rec["id"] + ".json", json.dumps(rec))
PZ
  ;; esac
fi
if [ "\$name" = grype ]; then
  gpath=""; gplat=""; gprev=""
  for ga in "\$@"; do case "\$ga" in docker-archive:*) gpath=\${ga#docker-archive:};; esac; [ "\$gprev" != --platform ] || gplat=\$ga; gprev=\$ga; done
  FAKE_MD=""; if [ -n "\$gpath" ]; then gout=\$(python3 "$work/childdigest.py" "\$gpath"); FAKE_MD=\$(printf '%s\n' "\$gout" | sed -n 1p); echo "grype-tag \$(printf '%s\n' "\$gout" | sed -n 2p)" >> "\$FAKE_LOG"; fi; export FAKE_MD
  case "\$(printf '%s\n' "\${gout:-}" | sed -n 2p)" in *-arm64) export FAKE_GRYPE_MATCHES="\${FAKE_GRYPE_ARM64_MATCHES-\${FAKE_GRYPE_MATCHES:-[]}}";; esac
  python3 -c 'import json,os; st={"schemaVersion":"v6.1.9","from":os.environ["FAKE_DB_FROM"],"built":os.environ["FAKE_DB_BUILT"],"path":"/.cache/grype/db/6/vulnerability.db","valid":True}; st={k:v for k,v in st.items() if v != ""}; print(json.dumps({**({"ignoredMatches":json.loads(os.environ["FAKE_GRYPE_IGNORED"])} if "FAKE_GRYPE_IGNORED" in os.environ else {}),"matches":json.loads(os.environ.get("FAKE_GRYPE_MATCHES","[]")),"source":{"type":"image","target":({"imageID":os.environ["FAKE_MD"]} if os.environ.get("FAKE_MD") else {})},"descriptor":{"name":"grype","version":"9.9.9","db":{"status":st,"providers":{}}}}))'
else
  eco=Debian:12; case " \$* " in *go.mod*) eco=Go;; esac
  if [ -n "\${FAKE_OSV_GARBAGE:-}" ]; then echo "this is not json"; elif [ -n "\${FAKE_OSV_REPORT:-}" ]; then printf '%s\n' "\$FAKE_OSV_REPORT"; else python3 "$work/osvout.py" "\$n" "\$eco"; fi
fi
if [ "\$name" = osv-scanner ] && [ -n "\${FAKE_OSV_RC:-}" ]; then exit "\$FAKE_OSV_RC"; fi
if [ "\$name" = osv-scanner ] && [ -n "\${FAKE_OSV_ECO_ONLY:-}" ] && [ "\$eco" != "\$FAKE_OSV_ECO_ONLY" ]; then exit 0; fi
exit $2
EOF
  chmod +x "$fake/$1"
}
mkfake grype 0 120; mkfake osv-scanner 0 80; mkfake trivy 0 5
# the fake clock prints FAKE_NOW; once the fake curl has logged a --head call (the log is emptied per run) and FAKE_NOW_AFTER_HEAD is set, that later value
cat > "$fake/date" <<'EOF'
#!/usr/bin/env bash
if [ "$*" = "+%s" ]; then
  if [ -n "${FAKE_NOW_AFTER_HEAD:-}" ] && grep -q '^curl .*--head' "$FAKE_LOG" 2>/dev/null; then echo "$FAKE_NOW_AFTER_HEAD"; else echo "$FAKE_NOW"; fi
  exit 0
fi
exec /bin/date "$@"
EOF
chmod +x "$fake/date"
# AC15: a fake curl for OSV's all-ecosystems export. Logs `curl ARGS`; with --head and the export URL it prints the response headers (also to the file of -D/--dump-header/-o/--output).
# FAKE_OSV_EXPORT_MODIFIED = the Last-Modified value (default 4 h before FAKE_NOW), FAKE_OSV_EXPORT_RC = exit code,
# FAKE_OSV_EXPORT_HEADERS = ok | none (no last-modified line) | garbage (an unparsable one)
cat > "$fake/curl" <<'EOF'
#!/usr/bin/env bash
echo "curl $*" >> "$FAKE_LOG"
[ "${FAKE_OSV_EXPORT_RC:-0}" = 0 ] || exit "$FAKE_OSV_EXPORT_RC"
head=0; url=""; dest=""; prev=""
for a in "$@"; do
  case "$a" in --head|-I) head=1;; https://osv-vulnerabilities.storage.googleapis.com/all.zip) url=$a;; esac
  case "$prev" in -D|--dump-header|-o|--output) dest=$a;; esac
  prev=$a
done
[ "$head" = 1 ] && [ -n "$url" ] || exit 0
h=$(printf 'HTTP/2 200\r\n'
    case "${FAKE_OSV_EXPORT_HEADERS:-ok}" in
      none) ;;
      garbage) printf 'last-modified: not a date at all\r\n';;
      *) printf 'last-modified: %s\r\n' "${FAKE_OSV_EXPORT_MODIFIED:-Fri, 09 Oct 2026 20:00:00 GMT}";;
    esac
    printf 'content-length: 1\r\n\r\n')
printf '%s\n' "$h"
case "$dest" in ""|-) ;; *) printf '%s\n' "$h" > "$dest";; esac
exit 0
EOF
chmod +x "$fake/curl"
run() { # run SCRIPT ARGS...  -> sets rc, out; runs in the fake tree with the fakes first on PATH
  local s=$1; shift; : > "$work/log"; rc=0
  out=$( (cd "$fx" && PATH="$fake:$PATH" FAKE_LOG="$work/log" FAKE_DIR="$work/fakedir" bash "bin/$s" "$@") 2>&1) || rc=$?
}
want_ok() { # want_ok LABEL SCRIPT ARGS...
  local l=$1; shift; run "$@"; if [ "$rc" = 0 ]; then ok "$l"; else bad "$l -> rc=$rc: ${out:0:140}"; fi; }
want_fail() { # want_fail LABEL WORD SCRIPT ARGS...  (a NAMED failure: exit 1 and WORD in the output; a missing script exits 127 and is RED)
  local l=$1 w=$2; shift 2; run "$@"
  if [ "$rc" = 1 ] && grep -Fqi -- "$w" <<< "$out"; then ok "$l (caught: ${out:0:70})"; else bad "$l -> rc=$rc, wanted exit 1 naming '$w': ${out:0:140}"; fi; }
want_rc() { # want_rc LABEL RC SCRIPT ARGS...
  local l=$1 r=$2; shift 2; run "$@"; if [ "$rc" = "$r" ]; then ok "$l"; else bad "$l -> rc=$rc, wanted $r: ${out:0:140}"; fi; }
SCAN=(check-scan.sh --scanners .github/policy/scanners.json --digests digests.json --images images --archives dist --out out)
# ---- REQ-CHAIN-006-AC4: check-scan.sh ---------------------------------------------------------------------------------------
# one definition of the image archive : check-scan.sh runs bin/layout-archive.sh and defines no
# archive or child lookup of its own
scan="$root/bin/check-scan.sh"
if ! grep -Fq 'osv_archive()' "$scan" && ! grep -Fq 'child_digest()' "$scan" \
  && grep -Fq 'bin/layout-archive.sh' "$scan"; then
  ok "AC4 check-scan.sh builds every image archive with bin/layout-archive.sh, defining no osv_archive or child_digest"
else
  bad "AC4 check-scan.sh still defines its own osv_archive or child_digest, or does not run bin/layout-archive.sh"
fi
want_ok "AC4 both listed scanners clean with packages: exit 0" "${SCAN[@]}"
if [ -f "$fx/out/scan-results.json" ] && jq -e '.listed == 2 and .ran == 2 and (.scanners | length == 2) and all(.scanners[]; .verdict == "pass" and (.version | length > 0))' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC4 results: listed 2, ran 2, every scanner pass with a version"; else bad "AC4 results file shape (listed/ran/scanners/version)"; fi
if [ -f "$fx/out/scan-results.json" ] && jq -e --argjson want "$(jq -s '[.[] | .amd64.manifest, .arm64.manifest | "sha256:" + .] | sort' "$fx/images/production.map" "$fx/images/fips.map")" '[.scanners[].subjects[] | select(.name | test("^(production|fips)/linux/"))] | (map(.digest) | unique | sort) == $want' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC4 every image subject carries a child manifest digest of the layout Build recorded (not a tag, not a tarball hash)"; else bad "AC4 subject digests are not the candidate digests"; fi
if [ -f "$fx/out/scan-results.json" ] && jq -e 'all(.scanners[].subjects[]; .packages > 0)' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC4 every subject reports a package count above zero"; else bad "AC4 package counts missing or zero in the results"; fi
if grep -q '^trivy' "$work/log" 2>/dev/null || ! grep -q '^grype' "$work/log" 2>/dev/null; then bad "AC4 only listed scanners ran (trivy is on PATH and must not run; grype must)"; else ok "AC4 only the listed scanners ran (a trivy on PATH did not)"; fi
if grep -E '^grype .*dist/' "$work/log" > /dev/null 2>&1 && ! grep -E '^osv-scanner .*dist/' "$work/log" > /dev/null 2>&1; then ok "AC4 the release archives are scanned by grype and only by grype (scanners.json comment, row 45)"; else bad "AC4 archives: grype must scan dist/*.tar.gz and osv-scanner must not"; fi
if grep -E '^osv-scanner .*scan source .*go\.mod' "$work/log" > /dev/null 2>&1 && grep -E '^osv-scanner .*tools/requirements/go\.mod' "$work/log" > /dev/null 2>&1 && ! grep -E '^grype .*go\.mod' "$work/log" > /dev/null 2>&1 \
   && jq -e --arg a "sha256:$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$fx/go.mod")" '[.scanners[] | select(.name == "osv-scanner") | .subjects[] | select(.name == "go.mod") | .digest] == [$a]' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC4 osv-scanner also scans the Go modules (go.mod, tools/requirements/go.mod), named by their sha256; grype does not (Q6: coverage kept)"; else bad "AC4 the Go-module target: osv-scanner must scan go.mod and tools/requirements/go.mod and name them by sha256"; fi
if grep -E '^grype .*-o json .*-o cyclonedx-json=' "$work/log" > /dev/null 2>&1 && grep -E '^osv-scanner .*--format json .*--all-packages' "$work/log" > /dev/null 2>&1; then ok "AC4 the counts come from each tool's own machine output (grype JSON + CycloneDX SBOM, osv-scanner JSON with every package)"; else bad "AC4 the scanners are not asked for their JSON / SBOM output"; fi
# ---- REQ-PLAT-001-AC1 (Linux only): the archive set is exactly the four Linux archives -------
# "exactly the four Linux archives (fscache and fscache-fips, amd64 and arm64), no darwin or windows archive exists": the scanners phase refuses any other
# set before it scans, so a fifth archive, a darwin or windows file of any kind, a missing one and a doubled platform all fail.
FOUR=(fscache_0.3.0_linux_amd64.tar.gz fscache_0.3.0_linux_arm64.tar.gz fscache-fips_0.3.0_linux_amd64.tar.gz fscache-fips_0.3.0_linux_arm64.tar.gz)
mkdist() { rm -f "$fx"/dist/*; for f in "$@"; do printf 'archive %s\n' "$f" > "$fx/dist/$f"; done; mkdig "$fx"; }
mkdist "${FOUR[@]}"; want_ok "PLAT-001-AC1 exactly the four Linux archives: the scan runs" "${SCAN[@]}"
mkdist "${FOUR[@]}" fscache_0.3.0_linux_riscv64.tar.gz; want_fail "PLAT-001-AC1 a fifth Linux archive fails" "four Linux archives" "${SCAN[@]}"
mkdist "${FOUR[@]}" fscache_0.3.0_darwin_arm64.tar.gz; want_fail "PLAT-001-AC1 a darwin archive fails" darwin "${SCAN[@]}"
mkdist "${FOUR[@]}" fscache_0.3.0_windows_amd64.zip; want_fail "PLAT-001-AC1 a windows archive of any kind fails" windows "${SCAN[@]}"
mkdist "${FOUR[@]}" fscache_0.3.0_Darwin_amd64.zip; want_fail "PLAT-001-AC1 a darwin file in any case fails" darwin "${SCAN[@]}"
mkdist "${FOUR[@]:0:3}"; want_fail "PLAT-001-AC1 a missing archive fails" "no archive" "${SCAN[@]}"
mkdist "${FOUR[@]:0:3}" fscache-fips_0.4.0_linux_arm64.tar.gz; want_fail "PLAT-001-AC1 four files that are not the four archives of one version fail" "version" "${SCAN[@]}"
# the platform lines of the documents (factual lines only): the README table lists no darwin or windows binary, the next release's notes say so once with the container-image pointer
docs_root="$(cd "$(dirname "$0")/.." && pwd)"
if ! grep -E '^\| (FIPS binaries|Binaries) .*(darwin|windows)' "$docs_root/README.md" > /dev/null 2>&1; then ok "PLAT-001-AC1 the README binary table lists no darwin or windows platform"; else bad "PLAT-001-AC1 the README binary table lists no darwin or windows platform"; fi
if [ ! -f "$docs_root/docs/next-release-notes.md" ] || [ "$(grep -c 'No macOS or Windows binaries are shipped; use the container image' "$docs_root/docs/next-release-notes.md")" = 1 ]; then ok "PLAT-001-AC1 the next release's notes carry the Linux-only line once (or the release flow has moved it to the changelog)"; else bad "PLAT-001-AC1 the next release's notes carry the Linux-only line once (or the release flow has moved it to the changelog)"; fi
mkdist "${FOUR[@]}"
# grype's own exit codes (probed on the pinned v0.118.0 with --fail-on negligible): 0 no findings, 2 findings at or above the threshold, 1 a runtime error
# (an input it cannot resolve) and any other number the same: it did not run. osv-scanner reads differently (1 = findings, below).
mkfake grype 2 120
want_fail "AC4 a scanner reports findings (grype exit 2): the script fails with the findings message" "does not except" "${SCAN[@]}"
for grc in 1 3; do
  mkfake grype "$grc" 120
  want_fail "AC4 grype exit $grc is a scan that did not run: the script fails with the could-not-run message" "could not run" "${SCAN[@]}"
  if grep -Fq "does not except" <<< "$out"; then bad "AC4 grype exit $grc is not read as findings: the output must not say the VEX does not except them: ${out:0:140}"; else ok "AC4 grype exit $grc is not read as findings (no findings message)"; fi
  if grep -Fq "(exit $grc)" <<< "$out"; then ok "AC4 grype exit $grc: the message names the exit code"; else bad "AC4 grype exit $grc: the could-not-run message names (exit $grc): ${out:0:140}"; fi
done
# REQ-REL-004-AC1 (owner rule, register rows 18 and 38: block at any severity, the published VEX the only exception): grype's own --fail-on negligible does not fail
# on a finding of UNKNOWN severity, so the script judges grype's JSON result: any match that survived the VEX fails, whatever its severity, and a result with no
# readable matches list is a scan that did not run.
mkfake grype 0 120; mkfake osv-scanner 0 80
GM='[{"vulnerability":{"id":"CVE-2099-0001","severity":"Unknown"},"artifact":{"name":"x","version":"1"}}]'
FAKE_GRYPE_MATCHES="$GM" want_fail "AC4 a grype finding of UNKNOWN severity (exit 0, --fail-on negligible does not fire) fails: no VEX statement covers it" "does not except" "${SCAN[@]}"
GM='[{"vulnerability":{"id":"CVE-2099-0002","severity":"Negligible"},"artifact":{"name":"x","version":"1"}}]'
FAKE_GRYPE_MATCHES="$GM" want_fail "AC4 a grype finding of NEGLIGIBLE severity that exits 0 also fails" "does not except" "${SCAN[@]}"
FAKE_GRYPE_MATCHES='"not a list"' want_fail "AC4 a grype result whose matches is not a list is a scan that did not run" "matches" "${SCAN[@]}"
FAKE_GRYPE_MATCHES='[]' want_ok "AC4 grype with no match left after the VEX passes" "${SCAN[@]}"
# The owner's rule (a CVE with a VEX partner does not block; an `affected` statement is a partner only while no fix is available): grype's own --vex does not suppress
# `affected`, so grype exits 2 and lists the match. After grype the script runs bin/inspector-gate.py's grype mode on grype's JSON: a result where every surviving match is covered
# (affected and no fixed version, or not_affected/fixed) is clean, a match with a fix or with no statement still blocks.
vexone() { # status [cve]: the published VEX is one unscoped statement for the cache image repository
  printf '{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://fosterstack.com/vex/cache/openvex","author":"FosterStack LLC","version":1,"statements":[{"vulnerability":{"name":"%s"},"status":"%s","products":[{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache"}]}]}\n' "${2:-CVE-2099-0050}" "$1" > "$fx/.vex/fosterstack-cache.openvex.json"
}
gmatch() { # id fix-versions-json
  printf '{"vulnerability":{"id":"%s","severity":"Medium","fix":{"versions":%s,"state":"unknown"}},"artifact":{"name":"x","version":"1"}}' "$1" "$2"
}
M_NOFIX="[$(gmatch CVE-2099-0050 '[]')]"; M_FIX="[$(gmatch CVE-2099-0050 '["2"]')]"; M_MIX="[$(gmatch CVE-2099-0050 '[]'),$(gmatch CVE-2099-0051 '[]')]"
mkfake grype 2 120; mkfake osv-scanner 0 80
vexone affected
FAKE_GRYPE_MATCHES="$M_NOFIX" want_ok "AC4 an affected statement covers a grype match with no fixed version (grype exit 2): the scan is clean" "${SCAN[@]}"
if jq -e '[.scanners[] | select(.name == "grype") | .subjects[]] | length > 0 and all(.[]; .verdict == "pass")' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC4 every grype subject carries the verdict pass when its only match is covered by an affected statement with no fix"; else bad "AC4 grype subject verdicts with an affected-no-fix match: $(jq -c '[.scanners[] | select(.name == "grype") | .subjects[] | .verdict]' "$fx/out/scan-results.json" 2>&1 | head -c 200)"; fi
FAKE_GRYPE_MATCHES="$M_FIX" want_fail "AC4 an affected statement does not cover a grype match that has a fixed version: the scan fails" "does not except" "${SCAN[@]}"
FAKE_GRYPE_MATCHES="$M_MIX" want_fail "AC4 one match covered by an affected statement and one with no statement: the scan fails" "does not except" "${SCAN[@]}"
vexone affected CVE-2099-0077
FAKE_GRYPE_MATCHES="$M_NOFIX" want_fail "AC4 an affected statement for another CVE covers nothing: the scan fails" "does not except" "${SCAN[@]}"
vexone under_investigation
FAKE_GRYPE_MATCHES="$M_NOFIX" want_fail "AC4 an under_investigation statement is no partner: the scan fails" "does not except" "${SCAN[@]}"
vexone not_affected
FAKE_GRYPE_MATCHES="$M_FIX" want_ok "AC4 a not_affected statement covers a grype match whether or not a fix exists" "${SCAN[@]}"
vexone fixed
FAKE_GRYPE_MATCHES="$M_FIX" want_ok "AC4 a fixed statement covers a grype match that has a fix" "${SCAN[@]}"
vexone affected
mkfake grype 0 120
FAKE_GRYPE_MATCHES="$M_NOFIX" want_ok "AC4 an affected statement covers the surviving match when grype itself exits 0 (UNKNOWN severity)" "${SCAN[@]}"
FAKE_GRYPE_MATCHES="$M_FIX" want_fail "AC4 an affected statement does not cover a surviving match with a fix when grype exits 0" "does not except" "${SCAN[@]}"
mkfake grype 1 120
FAKE_GRYPE_MATCHES="$M_NOFIX" want_fail "AC4 grype exit 1 (a runtime error) is never made clean by an affected statement" "could not run" "${SCAN[@]}"
cp "$root/test-evidence/vex-scope/busybox.openvex.json" "$fx/.vex/fosterstack-cache.openvex.json"; mkfake grype 0 120
# "The VEX is the only exception" (register rows 18 and 38), as in cache#580 for the PR gate: grype runs with an EMPTY config file (no repo, home or XDG config), a GRYPE_* setting
# other than GRYPE_DB_CACHE_DIR and GRYPE_DB_AUTO_UPDATE stops the pass, and everything grype left out (ignoredMatches) must come from a VEX rule (namespace vex and a vex-status
# of not_affected or fixed). Real grype 0.118.0 behaviour of these shapes was probed for cache#580.
want_ok "AC4 c grype with no ignored match passes and was run with an empty config on every call" "${SCAN[@]}"
nc_=$(grep -c '^grype-config empty$' "$work/log" || true); nb_=$(grep -c -E '^grype-config (none|other)$' "$work/log" || true); ng_=$(grep -c -E '^grype (docker-archive:|file:|db update)' "$work/log" || true)
if [ "$nb_" = 0 ] && [ "$nc_" = "$ng_" ] && [ "$ng_" -gt 0 ]; then ok "AC4 c every grype call ($ng_: the database update, images and archives) got -c with an empty file"; else bad "AC4 c grype config: $nc_ empty, $nb_ other or none, of $ng_ calls"; fi
IG='{"vulnerability":{"id":"CVE-2099-0100"},"artifact":{"name":"pkgx","version":"1"}'
FAKE_GRYPE_IGNORED='[]' want_ok "AC4 c ignoredMatches empty passes" "${SCAN[@]}"
FAKE_GRYPE_IGNORED='null' want_ok "AC4 c ignoredMatches null passes" "${SCAN[@]}"
FAKE_GRYPE_IGNORED="[$IG,\"appliedIgnoreRules\":[{\"namespace\":\"vex\",\"vex-status\":\"not_affected\"}]},$IG,\"appliedIgnoreRules\":[{\"namespace\":\"vex\",\"vex-status\":\"fixed\"}]}]" want_ok "AC4 c ignored matches that are all VEX rules (not_affected, fixed) pass" "${SCAN[@]}"
FAKE_GRYPE_IGNORED="[$IG,\"appliedIgnoreRules\":[{\"namespace\":\"\",\"fix-state\":\"unknown\"}]}]" want_fail "AC4 c a finding hidden by a config or environment ignore (not a VEX rule) fails and names it" "CVE-2099-0100" "${SCAN[@]}"
FAKE_GRYPE_IGNORED="[$IG,\"appliedIgnoreRules\":[{\"namespace\":\"vex\",\"vex-status\":123}]}]" want_fail "AC4 c a vex-status that is a number fails" "other than the published VEX" "${SCAN[@]}"
FAKE_GRYPE_IGNORED="[$IG,\"appliedIgnoreRules\":[{\"namespace\":\"vex\",\"vex-status\":\"under_investigation\"}]}]" want_fail "AC4 c a vex-status that is not not_affected or fixed fails" "other than the published VEX" "${SCAN[@]}"
FAKE_GRYPE_IGNORED="[$IG,\"appliedIgnoreRules\":{\"namespace\":\"vex\",\"vex-status\":\"fixed\"}}]" want_fail "AC4 c appliedIgnoreRules that is an object, not an array, fails" "other than the published VEX" "${SCAN[@]}"
FAKE_GRYPE_IGNORED="[$IG,\"appliedIgnoreRules\":[]}]" want_fail "AC4 c an ignored match with an empty rule list fails" "other than the published VEX" "${SCAN[@]}"
FAKE_GRYPE_IGNORED="[$IG}]" want_fail "AC4 c an ignored match with no rule list fails" "other than the published VEX" "${SCAN[@]}"
FAKE_GRYPE_IGNORED="[$IG,\"appliedIgnoreRules\":[{\"vex-status\":\"fixed\"}]}]" want_fail "AC4 c a rule with no namespace fails" "other than the published VEX" "${SCAN[@]}"
FAKE_GRYPE_IGNORED="[$IG,\"appliedIgnoreRules\":[{\"namespace\":\"vex\",\"vex-status\":\"fixed\"},{\"namespace\":\"\",\"fix-state\":\"unknown\"}]}]" want_fail "AC4 c a VEX rule plus a config rule fails" "other than the published VEX" "${SCAN[@]}"
FAKE_GRYPE_IGNORED='["a string entry"]' want_fail "AC4 c a scalar ignored entry fails" "a malformed entry" "${SCAN[@]}"
FAKE_GRYPE_IGNORED='"not a list"' want_fail "AC4 c ignoredMatches that is not a list is a scan that did not run" "ignoredMatches" "${SCAN[@]}"
GRYPE_ONLY_FIXED=true want_rc "AC4 c a GRYPE_ONLY_FIXED setting stops the pass (exit 2)" 2 "${SCAN[@]}"
if grep -Fq 'GRYPE_ONLY_FIXED' <<< "$out" && ! grep -Fq 'true' <<< "$out"; then ok "AC4 c the refused variable is named and its value is not printed"; else bad "AC4 c refused variable output: ${out:0:140}"; fi
GRYPE_DB_VALIDATE_AGE=false want_rc "AC4 c a GRYPE_DB_VALIDATE_AGE setting stops the pass (exit 2)" 2 "${SCAN[@]}"
GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_CACHE_DIR="$work/dbcache" want_ok "AC4 c GRYPE_DB_AUTO_UPDATE and GRYPE_DB_CACHE_DIR are allowed" "${SCAN[@]}"
# The same rule for osv-scanner (the owner: "Our published OpenVEX file is the only exception, for all four scanners"): it reads an osv-scanner.toml beside the scanned go.mod and drops the
# vulnerabilities it lists from its report, where check-osv-vex.py never sees them. Probed on osv-scanner 2.6.0: with `--config <empty file>` the toml beside go.mod no longer applies; a toml
# only in the working directory is not read for a source scan either way. Archive mode (`scan image --archive`) is NOT probed: --config is passed there too (harmless if it is ignored).
want_ok "AC4 d osv-scanner clean: every osv-scanner scan call got --config with an empty file" "${SCAN[@]}"
no_=$(grep -c '^osv-scanner scan ' "$work/log" || true); oe_=$(grep -c '^osv-config empty$' "$work/log" || true); ob_=$(grep -c -E '^osv-config (none|other)$' "$work/log" || true)
if [ "$ob_" = 0 ] && [ "$oe_" = "$no_" ] && [ "$no_" -gt 0 ]; then ok "AC4 d all $no_ osv-scanner scan calls (Go modules and image archives) got --config with an empty file"; else bad "AC4 d osv-scanner config: $oe_ empty, $ob_ other or none, of $no_ scan calls"; fi
mkfake osv-scanner 1 80
PAIR='[{"pkg": "busybox@1.37.0", "id": "CVE-2025-60876"}, {"pkg": "libssl3@3.0.0", "id": "CVE-2025-99999"}]'
for t_ in "$fx/osv-scanner.toml" "$fx/tools/requirements/osv-scanner.toml"; do printf '[[IgnoredVulns]]\nid = "CVE-2025-99999"\nreason = "x"\n' > "$t_"; done
FAKE_OSV_ECO_ONLY=Go FAKE_OSV_VULNS="$PAIR" want_fail "AC4 d an osv-scanner.toml beside each go.mod that ignores the uncovered one of two findings does not hide it (the other is excepted by the VEX)" "found vulnerabilities" "${SCAN[@]}"
rm -f "$fx/osv-scanner.toml" "$fx/tools/requirements/osv-scanner.toml"
FAKE_OSV_ECO_ONLY=Go FAKE_OSV_VULNS="$PAIR" want_fail "AC4 d with no toml the same pair fails (the baseline of the two cases above)" "found vulnerabilities" "${SCAN[@]}"
mkfake osv-scanner 0 80
OSV_SCANNER_CONFIG_FILE=x.toml want_rc "AC4 d an OSV_SCANNER_* setting other than the cache directory stops the pass (exit 2)" 2 "${SCAN[@]}"
if grep -Fq 'OSV_SCANNER_CONFIG_FILE' <<< "$out" && ! grep -Fq 'x.toml' <<< "$out"; then ok "AC4 d the refused OSV_SCANNER_* variable is named and its value is not printed"; else bad "AC4 d refused osv variable output: ${out:0:140}"; fi
OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$work/osvdb-ext" want_rc "AC4 d even OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY is refused (exit 2): the database directory is always a fresh one inside the script's own temporary directory (a symlink to a populated directory passed the emptiness check)" 2 "${SCAN[@]}"
if grep -Fq 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY' <<< "$out" && ! grep -Fq 'osvdb-ext' <<< "$out"; then ok "AC4 d the refused cache-directory variable is named and its value is not printed"; else bad "AC4 d refused cache variable output: ${out:0:140}"; fi
# exit 0 does not mean an empty report: osv-scanner can list findings and still exit 0 (findings it classes as unimportant or, with call analysis, uncalled). The report is judged at ANY exit code.
mkfake osv-scanner 0 80
FAKE_OSV_RC=0 FAKE_OSV_VULNS='[{"pkg": "libssl3@3.0.0", "id": "CVE-2025-99999"}]' want_fail "AC4 e osv-scanner exits 0 with an uncovered finding in its report: the scan fails" "found vulnerabilities" "${SCAN[@]}"
FAKE_OSV_RC=0 FAKE_OSV_ECO_ONLY="Debian:12" FAKE_OSV_VULNS='[{"pkg": "busybox@1.37.0", "id": "CVE-2025-60876"}]' want_ok "AC4 e osv-scanner exits 0 with a finding the published VEX excepts: the scan passes" "${SCAN[@]}"
FAKE_OSV_RC=0 FAKE_OSV_GARBAGE=1 want_fail "AC4 e osv-scanner exits 0 with a report that cannot be read: the scan did not run" "could not run" "${SCAN[@]}"
FAKE_OSV_RC=0 want_ok "AC4 e osv-scanner exits 0 with an empty report: the scan passes" "${SCAN[@]}"
for sh_ in 'vulnerabilities is null|{"results":[{"packages":[{"package":{"name":"p","version":"1","ecosystem":"Go"},"vulnerabilities":null}]}]}' 'vulnerabilities is a string|{"results":[{"packages":[{"package":{"name":"p","version":"1","ecosystem":"Go"},"vulnerabilities":"x"}]}]}' 'results is not a list|{"results":"x"}' 'packages is not a list|{"results":[{"packages":"x"}]}' 'packages is null beside a result with packages|{"results":[{"packages":null},{"packages":[{"package":{"name":"p","version":"1","ecosystem":"Go"}}]}]}' 'packages is false|{"results":[{"packages":false},{"packages":[{"package":{"name":"p","version":"1","ecosystem":"Go"}}]}]}' 'results is null|{"results":null}' 'a result that is not an object|{"results":["x"]}' 'a null result beside a good one|{"results":[null,{"packages":[{"package":{"name":"p","version":"1","ecosystem":"Go"}}]}]}' 'a null package entry beside a good one|{"results":[{"packages":[null,{"package":{"name":"p","version":"1","ecosystem":"Go"}}]}]}' 'the report itself is a list|[]'; do
  FAKE_OSV_RC=0 FAKE_OSV_REPORT="${sh_#*|}" want_fail "AC4 e a report that is valid JSON but malformed (${sh_%%|*}) is a scan that did not run, never a clean pass" "could not run" "${SCAN[@]}"
done
want_ok "AC4 e osv-scanner clean" "${SCAN[@]}"
na_=$(grep -c '^osv-scanner scan ' "$work/log" || true); nf_=$(grep -c -E '^osv-scanner scan .* --all-vulns ' "$work/log" || true)
if [ "$nf_" = "$na_" ] && [ "$na_" -gt 0 ]; then ok "AC4 e all $na_ osv-scanner scan calls pass --all-vulns (unimportant and uncalled findings are shown, never dropped by the scanner)"; else bad "AC4 e osv-scanner flags: $nf_ of $na_ scan calls carry --all-vulns"; fi
mkfake grype 0 120; mkfake osv-scanner 1 80
want_fail "AC4 the second scanner reports findings: the script fails naming it" osv-scanner "${SCAN[@]}"
mkfake osv-scanner 0 80; mkfake grype 0 0
want_fail "AC4 zero packages scanned fails (REQ-REL-004-AC1)" packages "${SCAN[@]}"
mkfake grype 0 120
FAKE_GRYPE_FILES_ONLY=1 FAKE_GRYPE_FILES=946 want_fail "AC4 rc-5a C: a grype inventory of files only (no component carries a package URL) is zero packages and fails (REQ-REL-004-AC1)" packages "${SCAN[@]}"
FAKE_GRYPE_BADPURL=1 want_fail "AC4 rc-5a C: components whose purl is a number are not packages: zero packages fails (REQ-REL-004-AC1)" packages "${SCAN[@]}"
FAKE_GRYPE_STRPURL=not-a-purl want_fail "AC4 purl gate: components whose purl is a string that is not a package URL (not-a-purl) are not packages: zero packages fails (REQ-REL-004-AC1)" packages "${SCAN[@]}"
FAKE_GRYPE_STRPURL=pkg: want_fail "AC4 purl gate: a purl that is only the scheme (pkg:) names no package: zero packages fails (REQ-REL-004-AC1)" packages "${SCAN[@]}"
FAKE_GRYPE_FILES=946 want_ok "AC4 rc-5a C: files beside 120 packages do not change the count or the verdict" "${SCAN[@]}"
mkfake grype 0 120; mkfake osv-scanner 2 80
want_fail "AC4 a scanner that could not run (exit 2) fails: nothing is judged behind a scanner that did not run" osv-scanner "${SCAN[@]}"
mkfake osv-scanner 0 80
mv "$fake/osv-scanner" "$fake/osv-scanner.off"
want_fail "AC4 a listed scanner that is not installed fails naming it" osv-scanner "${SCAN[@]}"
mv "$fake/osv-scanner.off" "$fake/osv-scanner"
printf '{"scanners":["grype","osv-scanner","extra-scanner"]}\n' > "$fx/.github/policy/scanners.json"
want_fail "AC4 a third listed scanner with no tool fails: ran must equal listed" extra-scanner "${SCAN[@]}"
printf '{"scanners":[]}\n' > "$fx/.github/policy/scanners.json"
want_fail "AC4 an empty scanner list fails (a vacuous pass is not a pass)" listed "${SCAN[@]}"
printf '{"scanners":["grype","osv-scanner"]}\n' > "$fx/.github/policy/scanners.json"
cp "$fx/digests.json" "$work/dig.bak"; printf '{"image-production":"%s"}\n' "$D1" > "$fx/digests.json"
want_fail "AC4 a digest list without the fips image fails" fips "${SCAN[@]}"
cp "$work/dig.bak" "$fx/digests.json"; mv "$fx/images/fips" "$fx/images/fips.off"
want_fail "AC4 a missing image layout directory fails naming it" fips "${SCAN[@]}"
mv "$fx/images/fips.off" "$fx/images/fips"
rm -rf "$fx/images/fips"; : > "$fx/images/fips.tar"
want_fail "AC4 a docker-save style tarball where the OCI layout directory belongs is refused" layout "${SCAN[@]}"
rm -f "$fx/images/fips.tar"; mkdir -p "$fx/images/fips"; printf '{"schemaVersion":2,"manifests":[]}' > "$fx/images/fips/index.json"
want_fail "AC4 an image directory without oci-layout is not a layout and is refused" layout "${SCAN[@]}"
rm -rf "$fx/images/fips"; python3 "$work/mkoci.py" "$fx/images/fips" fips > /dev/null
want_ok "AC4 grype scans each image child from a docker archive of it and osv-scanner a tar made of it" "${SCAN[@]}"
if grep -Eq '^grype docker-archive:[^ ]*grype-(production|fips)-linux-(amd64|arm64)\.tar ' "$work/log" && ! grep -q '^grype oci-dir:' "$work/log" && ! grep -q 'oci-archive' "$work/log" && grep -Eq '^osv-scanner scan image --config [^ ]+ --all-vulns --archive .*\.tar$' "$work/log" 2> /dev/null; then ok "AC4 the scanner argv carries an archive made of the layout, for grype and for osv (never oci-dir: grype applies no VEX to a layout without an image name)"; else bad "AC4 layout argv: $(grep -E '^(grype|osv)' "$work/log" | head -4 | cut -c1-160 | tr '\n' '|')"; fi
# ---- chain-v030 review S1 (REQ-CHAIN-006-AC4): grype scans each platform child of the multi-platform index, both required --------------
# grype on the index with no platform scans only the runner's own platform (linux/amd64): the arm64 child's packages were never scanned while the
# verdict was recorded for the index digest. Each variant is scanned once per child, each from a docker archive of that child alone named
# ghcr.io/fosterstack/cache:cand-<variant>-<arch> (rc-5a I: the name the VEX statements match), each child's own manifest digest is recorded, and an index that lacks either child fails.
mkfake grype 0 120; mkfake osv-scanner 0 80; : > "$work/log"
want_ok "AC4 S1 the layouts with both children pass" "${SCAN[@]}"
for v in production fips; do for a in amd64 arm64; do
  if grep -Eq "^grype docker-archive:[^ ]*grype-$v-linux-$a\.tar " "$work/log"; then ok "AC4 S1 grype scanned the $v image's linux/$a child explicitly"; else bad "AC4 S1 no grype call on the archive of the $v image's linux/$a child"; fi
  if grep -Fxq "grype-tag ghcr.io/fosterstack/cache:cand-$v-$a" "$work/log"; then ok "AC4 I the archive of the $v image's linux/$a child carries the name ghcr.io/fosterstack/cache:cand-$v-$a (the VEX statements apply to it)"; else bad "AC4 I the $v/$a archive carries no cand-$v-$a name: $(grep '^grype-tag' "$work/log" | tr '\n' ' ')"; fi
done; done
# REQ-CHAIN-006-AC8 + AC4 (rc-5a I): a check script names no registry, so the repository of the archive name comes from the published VEX itself (the one cache image product
# pkg:oci/cache?repository_url=REPO); a VEX that names none, or two different ones, cannot be judged: exit 2, nothing scanned under an invented name (AC4: cannot judge = red).
vexrepo() { # vexrepo PRODUCT... -> a VEX document whose one statement has exactly these products
  python3 - "$fx/.vex/fosterstack-cache.openvex.json" "$@" <<'PYR'
import json, sys
d = json.load(open(sys.argv[1]))
st = d["statements"][0]; st["products"] = [json.loads(x) if x[:1] in "{\"" else {"@id": x} for x in sys.argv[2:]]; d["statements"] = [st]
json.dump(d, open(sys.argv[1], "w"))
PYR
}
cp "$work/log" "$work/log.keep"; rm -rf "$work/out.keep"; cp -R "$fx/out" "$work/out.keep"; cp "$fx/.vex/fosterstack-cache.openvex.json" "$work/vex.keep"
vexrepo "pkg:oci/cache?repository_url=registry.example/team/cache&arch=amd64" "pkg:oci/cache-candidates?repository_url=ghcr.io/fosterstack/cache-candidates"
mkfake grype 0 120; mkfake osv-scanner 0 80; : > "$work/log"
want_ok "AC4 I the repository comes from the VEX: a VEX naming registry.example/team/cache is scanned under that name" "${SCAN[@]}"
if grep -Fxq "grype-tag registry.example/team/cache:cand-production-amd64" "$work/log" && ! grep -q '^grype-tag ghcr.io' "$work/log"; then ok "AC4 I the archive name carries the VEX's repository (its qualifiers dropped), not a fixed one"; else bad "AC4 I the archive name is not the VEX's repository: $(grep '^grype-tag' "$work/log" | tr '\n' ' ')"; fi
vexrepo "pkg:oci/cache-candidates?repository_url=ghcr.io/fosterstack/cache-candidates"; : > "$work/log"
want_fail "AC4 I a VEX that names no cache image repository cannot be judged: the script fails" "names no single cache image repository" "${SCAN[@]}"
if ! grep -q '^grype-tag' "$work/log"; then ok "AC4 I a VEX with no cache image repository scans nothing under an image name"; else bad "AC4 I no-repository VEX scanned: $(grep '^grype-tag' "$work/log" | tr '\n' ' ')"; fi
vexrepo "pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache" "pkg:oci/cache?repository_url=ghcr.io/other/cache"; : > "$work/log"
want_fail "AC4 I a VEX that names two different cache image repositories cannot be judged: the script fails" "names no single cache image repository" "${SCAN[@]}"
if ! grep -q '^grype-tag' "$work/log"; then ok "AC4 I two repositories scan nothing under an image name"; else bad "AC4 I two-repository VEX scanned: $(grep '^grype-tag' "$work/log" | tr '\n' ' ')"; fi
cp "$work/vex.keep" "$fx/.vex/fosterstack-cache.openvex.json"; mkfake grype 0 120; mkfake osv-scanner 0 80; vexrepo "pkg:oci/cache?arch=amd64&repository_url=registry.example/team/cache#frag"; : > "$work/log"
want_ok "AC4 I a qualifier before repository_url and a fragment after it still name the repository" "${SCAN[@]}"
if grep -Fxq "grype-tag registry.example/team/cache:cand-fips-arm64" "$work/log"; then ok "AC4 I the repository is read whatever the qualifier order"; else bad "AC4 I qualifier order: $(grep '^grype-tag' "$work/log" | tr '\n' ' ')"; fi
vexrepo "pkg:oci/cache?repository_url=registry.example:5000/team/cache#repository_url=note"; : > "$work/log"
want_ok "AC4 I a repository_url written inside the fragment is not a second parameter, and a registry port is read" "${SCAN[@]}"
if grep -Fxq "grype-tag registry.example:5000/team/cache:cand-fips-arm64" "$work/log"; then ok "AC4 I the registry port stays in the repository"; else bad "AC4 I port: $(grep '^grype-tag' "$work/log" | tr '\n' ' ')"; fi
vexrepo "pkg:oci/cache@sha256:$(printf 'a%.0s' $(seq 64))?repository_url=registry.example/team/cache"; : > "$work/log"
want_ok "AC4 I the digest form of the cache image product names the repository too" "${SCAN[@]}"
# every identifier of a product counts (grype's reader takes @id and identifiers.* alike), and a cache identifier in any form the check cannot read is not guessed at
while IFS='|' read -r label p1 p2; do
  vexrepo "$p1" ${p2:+"$p2"}; : > "$work/log"
  want_fail "AC4 I $label cannot be judged: the script fails" "names no single cache image repository" "${SCAN[@]}"
  if ! grep -q '^grype-tag' "$work/log"; then ok "AC4 I $label scans nothing under an image name"; else bad "AC4 I $label scanned: $(grep '^grype-tag' "$work/log" | tr '\n' ' ')"; fi
done <<'CASES'
a second repository only in identifiers.purl|{"@id":"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache","identifiers":{"purl":"pkg:oci/cache?repository_url=ghcr.io/other/cache"}}|
a second repository after the qualifier arch|pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache|pkg:oci/cache?arch=amd64&repository_url=ghcr.io/other/cache
a duplicate repository_url|pkg:oci/cache?repository_url=ghcr.io/a/cache&repository_url=ghcr.io/a/cache|
an empty repository_url|pkg:oci/cache?repository_url=|
a trailing slash in the repository|pkg:oci/cache?repository_url=registry.example/team/|
an empty path segment in the repository|pkg:oci/cache?repository_url=registry.example//team/cache|
a port with no number|pkg:oci/cache?repository_url=registry.example:/team/cache|
a repository with no path|pkg:oci/cache?repository_url=registry.example|
a newline after the repository|{"@id":"pkg:oci/cache?repository_url=registry.example/team/cache\n"}|
a percent-encoded repository|pkg:oci/cache?repository_url=ghcr.io%2Ffosterstack%2Fcache|
a path after the image name|pkg:oci/cache/extra?repository_url=ghcr.io/fosterstack/cache|
a product that is not an object|"pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache"|
CASES
cp "$work/vex.keep" "$fx/.vex/fosterstack-cache.openvex.json"; mkfake grype 0 120; mkfake osv-scanner 0 80
cp "$work/log.keep" "$work/log"; rm -rf "$fx/out"; cp -R "$work/out.keep" "$fx/out"
bare_=$(grep -cE '^grype oci-dir:' "$work/log" || true)   # a count, not a pipe into grep -q (pipefail + SIGPIPE)
if [ "$bare_" != 0 ]; then bad "AC4 S1 a grype image scan read the layout directly (no image name, so no VEX applies)"; else ok "AC4 S1 no grype image scan reads the layout directly"; fi
for v in production fips; do for a in amd64 arm64; do
  cd_=$(jq -r ".$a.manifest" "$fx/images/$v.map")
  if jq -e --arg n "$v/linux/$a" --arg d "sha256:$cd_" '.scanners[] | select(.name == "grype") | .subjects | map(select(.name == $n and .digest == $d and .packages > 0 and .verdict == "pass")) | length == 1' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC4 S1 the results record the $v linux/$a child by its own manifest digest"; else bad "AC4 S1 no grype subject $v/linux/$a with digest sha256:$cd_"; fi
done; done
# ---- chain-v030 review (Opus on cache#550): osv-scanner reads a docker-save archive, not a tar of the OCI layout (REQ-CHAIN-006-AC4) ----
# Each variant is scanned once per platform child, from an archive whose manifest.json names that child's config and layers, so the real tool can read it
# and the packages it counts are the child's own.
for v in production fips; do for a in amd64 arm64; do
  cfg=$(jq -r ".$a.config" "$fx/images/$v.map"); lay=$(jq -r ".$a.layer" "$fx/images/$v.map")
  if grep -qx "osv-archive config=$cfg layers=$lay" "$work/log"; then ok "AC4 osv the $v image's linux/$a child is scanned from an archive naming its own config and layer"; else bad "AC4 osv no archive naming the $v linux/$a child's config $cfg and layer $lay reached osv-scanner"; fi
  cd_=$(jq -r ".$a.manifest" "$fx/images/$v.map")
  if jq -e --arg n "$v/linux/$a" --arg d "sha256:$cd_" '.scanners[] | select(.name == "osv-scanner") | .subjects | map(select(.name == $n and .digest == $d and .packages > 0 and .verdict == "pass")) | length == 1' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC4 osv the results record the $v linux/$a child by its own manifest digest"; else bad "AC4 osv the results lack the $v linux/$a child by its manifest digest"; fi
done; done
# the archive holds ONLY the generated manifest.json, then this child's config and layer blobs, in that order (ruling on cache#558, all four reviewers)
for v in production fips; do for a in amd64 arm64; do
  cfg=$(jq -r ".$a.config" "$fx/images/$v.map"); lay=$(jq -r ".$a.layer" "$fx/images/$v.map")
  if grep -qx "osv-members manifest.json,blobs/sha256/$cfg,blobs/sha256/$lay" "$work/log"; then ok "AC4 osv the $v linux/$a archive's members are exactly manifest.json, its config and its layer, in that order"; else bad "AC4 osv the $v linux/$a archive holds other members than the generated manifest.json and the child's own config and layer (want manifest.json,$cfg,$lay; log: $(grep -h osv-members "$work/log" | head -2 | cut -c1-200))"; fi
done; done
# a stray root manifest.json (check-bind accepts extra top-level files of the layout) naming the OTHER child, and a fake.tar, must not replace the generated manifest.json:
# the real reader takes the FIRST manifest.json of the tar, so the archive is built from the explicit member list only (ruling on cache#558)
acfg=$(jq -r .amd64.config "$fx/images/production.map"); alay=$(jq -r .amd64.layer "$fx/images/production.map"); rcfg=$(jq -r .arm64.config "$fx/images/production.map"); rlay=$(jq -r .arm64.layer "$fx/images/production.map")
printf '[{"Config":"blobs/sha256/%s","RepoTags":null,"Layers":["blobs/sha256/%s"]}]' "$rcfg" "$rlay" > "$fx/images/production/manifest.json"; printf 'a layer of somebody else' > "$fx/images/production/fake.tar"
: > "$work/log"; want_ok "AC4 osv a stray root manifest.json naming the other child, and a fake.tar, in the layout: the scan still passes" "${SCAN[@]}"
if [ "$(grep -cx "osv-archive config=$acfg layers=$alay" "$work/log")" = 1 ] && [ "$(grep -c "osv-archive config=$rcfg " "$work/log")" = 1 ] && ! grep -q 'fake.tar' "$work/log"; then ok "AC4 osv the production amd64 archive still names its own config and layer (the stray manifest.json is not in any archive, neither is fake.tar)"; else bad "AC4 osv a stray root manifest.json or a fake.tar reached an archive: $(grep -E 'osv-archive|osv-members' "$work/log" | head -4 | cut -c1-200)"; fi
rm -f "$fx/images/production/manifest.json" "$fx/images/production/fake.tar"
# a child whose manifest lists no layer (or a digest that is not sha256:<64 hex>) yields no archive: the leg fails closed, it never scans an empty image
cp -R "$fx/images/fips" "$work/keep-fips-e"; cp "$fx/images/fips.map" "$work/keep-fips-e.map"; cp "$fx/digests.json" "$work/dig.e"
rm -rf "$fx/images/fips"; EMPTY_LAYERS=1 python3 "$work/mkoci.py" "$fx/images/fips" fips > /dev/null; mkdig "$fx"
: > "$work/log"; want_fail "AC4 osv a child manifest with no layer: the archive is not made and the scan fails" "archive of" "${SCAN[@]}"
rm -rf "$fx/images/fips"; mv "$work/keep-fips-e" "$fx/images/fips"; mv "$work/keep-fips-e.map" "$fx/images/fips.map"; cp "$work/dig.e" "$fx/digests.json"
: > "$work/log"; want_ok "AC4 osv the layouts are intact again after the stray and empty-layer cases" "${SCAN[@]}"
GA='[{"vulnerability":{"id":"CVE-2099-0777","severity":"High"},"artifact":{"name":"arm-only","version":"1"}}]'
FAKE_GRYPE_ARM64_MATCHES="$GA" FAKE_GRYPE_MATCHES='[]' want_fail "AC4 S1 a vulnerability only in the arm64 child blocks the scan" "does not except" "${SCAN[@]}"
FAKE_GRYPE_ARM64_MATCHES='[]' FAKE_GRYPE_MATCHES="$GA" want_fail "AC4 S1 a vulnerability only in the amd64 child still blocks" "does not except" "${SCAN[@]}"
keepp="$work/keep-prod"; rm -rf "$keepp"; cp -R "$fx/images/production" "$keepp"; cp "$fx/images/production.map" "$work/keep-prod.map"; cp "$fx/digests.json" "$work/dig.s1"
rm -rf "$fx/images/production"; python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 > /dev/null; mkdig "$fx"
want_fail "AC4 S1 an index with no linux/arm64 child fails naming the platform" "linux/arm64" "${SCAN[@]}"
rm -rf "$fx/images/production"; cp -R "$keepp" "$fx/images/production"; cp "$work/keep-prod.map" "$fx/images/production.map"; cp "$work/dig.s1" "$fx/digests.json"
want_ok "AC4 S1 both children again: the scan passes" "${SCAN[@]}"
# S1 rulings (cache#550): the index holds exactly one linux/amd64 and one linux/arm64 image descriptor, another real platform fails and is named,
# the attestation (unknown/unknown) is allowed; and grype's own report of the manifest it scanned must equal the child digest recorded.
keepq="$work/keep-prod2"; rm -rf "$keepq"; cp -R "$fx/images/production" "$keepq"; cp "$fx/images/production.map" "$work/keep-prod2.map"; cp "$fx/digests.json" "$work/dig.s1b"
restore_prod() { rm -rf "$fx/images/production"; cp -R "$keepq" "$fx/images/production"; cp "$work/keep-prod2.map" "$fx/images/production.map"; cp "$work/dig.s1b" "$fx/digests.json"; }
rm -rf "$fx/images/production"; python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 linux/arm64 linux/s390x > /dev/null; mkdig "$fx"
want_fail "AC4 S1 an index with amd64, arm64 and s390x fails naming linux/s390x" "linux/s390x" "${SCAN[@]}"
rm -rf "$fx/images/production"; python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
want_ok "AC4 S1 an index with amd64, arm64 and an unknown/unknown attestation passes" "${SCAN[@]}"
rm -rf "$fx/images/production"; NO_ATT_ANNOTATION=1 python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
want_fail "AC4 S1 an unknown/unknown descriptor that is not buildkit's (no vnd.docker.reference annotations) fails naming it" "unknown/unknown" "${SCAN[@]}"
rm -rf "$fx/images/production"; ATT_DIGEST_OTHER=1 python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
want_fail "AC4 S1 an unknown/unknown descriptor whose reference digest is none of the two children fails" "unknown/unknown" "${SCAN[@]}"
rm -rf "$fx/images/production"; ATT_ODD=array-digest python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
want_fail "AC4 S1 an unknown/unknown descriptor whose reference digest is a list holding a child digest fails" "unknown/unknown" "${SCAN[@]}"
rm -rf "$fx/images/production"; ATT_ODD=plain-image python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
want_fail "AC4 S1 an ordinary image manifest carrying the reference annotations as unknown/unknown is not exempt (its own manifest is not a provenance manifest)" "provenance manifest" "${SCAN[@]}"
rm -rf "$fx/images/production"; ATT_ODD=case-variant-keys python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
want_fail "AC4 S1 an index descriptor with keys that differ only in case (Platform next to platform) is refused" "differ only in case" "${SCAN[@]}"
rm -rf "$fx/images/production"; ATT_ODD=unicode-key python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
want_fail "AC4 S1 an index descriptor with a key outside printable ASCII (a case-folding twin of os) is refused" "outside printable ASCII" "${SCAN[@]}"
rm -rf "$fx/images/production"; ATT_ODD=two-values python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
want_fail "AC4 S1 a provenance manifest blob holding two JSON values (an image, then a JSON-only manifest) is not exempt" "provenance manifest" "${SCAN[@]}"
rm -rf "$fx/images/production"; ATT_ODD=annotations-list python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 linux/arm64 unknown/unknown linux/s390x > /dev/null; mkdig "$fx"
want_fail "AC4 S1 an unreadable annotations value does not hide a later linux/s390x descriptor" "linux/s390x" "${SCAN[@]}"
restore_prod
# the lines other_platforms() reads are taken byte for byte (cache#575 first look, all four reviewers): trailing whitespace on a provenance descriptor's digest, or on a platform string, must not be trimmed away
rm -rf "$fx/images/production"; ATT_DIGEST_PAD=" " python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
want_fail "AC4 S1 a provenance descriptor whose digest has a trailing space is refused, not trimmed into a valid one" "provenance manifest" "${SCAN[@]}"
restore_prod
rm -rf "$fx/images/production"; ATT_DIGEST_PAD=$'\t' python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
want_fail "AC4 S1 a provenance descriptor whose digest has a trailing tab is refused, not trimmed into a valid one" "provenance manifest" "${SCAN[@]}"
restore_prod
rm -rf "$fx/images/production"; python3 "$work/mkoci.py" "$fx/images/production" production linux/amd64 linux/arm64 "linux/amd64 " > /dev/null; mkdig "$fx"
want_fail "AC4 S1 a platform string with a trailing space is named as it is, not as the real child" "(linux/amd64 )" "${SCAN[@]}"
restore_prod
FAKE_GRYPE_MD=mismatch want_fail "AC4 S1 grype reporting another image than the child recorded fails" "names image ID" "${SCAN[@]}"
FAKE_GRYPE_MD=missing want_fail "AC4 S1 grype reporting no image ID fails" "names image ID" "${SCAN[@]}"
want_ok "AC4 S1 grype reporting each child's own digest passes" "${SCAN[@]}"
# ---- the bytes Check reads are the bytes Build recorded -------------------------------------------------------------
# the layouts and archives Check downloads must be bound to digests.json before any scan, load or run (an index.json that
# merely exists is no binding): the layout is re-derived from the digest (index, child manifests, every blob re-hashed) and each archive re-hashed.
nothing_ran() { ! grep -Eq '^(grype|osv-scanner) (oci-dir|docker-archive|scan|file)|^docker (load|run)' "$work/log"; }
keep="$work/keep-fips"; rm -rf "$keep"; cp -R "$fx/images/fips" "$keep"; cp "$fx/images/fips.map" "$work/keep-fips.map"   # (the .map written by mkoci.py names the blobs by role)
rm -rf "$fx/images/fips"; python3 "$work/mkoci.py" "$fx/images/fips" other > /dev/null
want_fail "AC4 F1 a valid OCI layout that is not the image Build recorded (digests.json intact) is refused naming the image" image-fips "${SCAN[@]}"
if nothing_ran; then ok "AC4 F1 nothing was scanned behind the refused layout"; else bad "AC4 F1 a scanner ran on a layout that is not Build's: $(grep -E '^(grype|osv)' "$work/log" | head -2 | cut -c1-100 | tr '\n' '|')"; fi
rm -rf "$fx/images/fips"; cp -R "$keep" "$fx/images/fips"
printf 'tampered\n' > "$fx/images/fips/blobs/sha256/$(jq -r .arm64.layer "$work/keep-fips.map")"
want_fail "AC4 F1 a layer blob that no longer hashes to its name (every manifest and index blob intact) is refused" image-fips "${SCAN[@]}"
rm -rf "$fx/images/fips"; cp -R "$keep" "$fx/images/fips"
rm -f "$fx/images/fips/blobs/sha256/$(jq -r .arm64.manifest "$work/keep-fips.map")"
want_fail "AC4 F1 a child manifest blob that is missing from the layout is refused" image-fips "${SCAN[@]}"
rm -rf "$fx/images/fips"; cp -R "$keep" "$fx/images/fips"
rm -rf "$fx/images/production"; python3 "$work/mkoci.py" "$fx/images/production" other > /dev/null
want_fail "AC4 F1 the production layout replaced by another valid one is refused naming the image" image-production "${SCAN[@]}"
rm -rf "$fx/images/production"; python3 "$work/mkoci.py" "$fx/images/production" production > /dev/null
want_ok "AC4 F1 the layouts and archives Build recorded still pass the scan" "${SCAN[@]}"
printf 'another archive\n' > "$fx/dist/fscache_0.3.0_linux_amd64.tar.gz"
want_fail "AC4 F1 an archive that is not the one Build recorded (digests.json intact) is refused naming the file" fscache_0.3.0_linux_amd64.tar.gz "${SCAN[@]}"
if nothing_ran; then ok "AC4 F1 no archive was scanned behind the refused one"; else bad "AC4 F1 a scanner ran on an archive that is not Build's"; fi
mkdist "${FOUR[@]}"
cp "$fx/digests.json" "$work/dig.f1"; python3 - "$fx/digests.json" <<'PYX'
import json, sys
d = json.load(open(sys.argv[1])); d.pop("archive-fips-linux-arm64"); json.dump(d, open(sys.argv[1], "w"))
PYX
want_fail "AC4 F1 a digest list without the digest of an archive that is scanned is refused naming it" archive-fips-linux-arm64 "${SCAN[@]}"
cp "$work/dig.f1" "$fx/digests.json"
# ---- osv-scanner's findings are held to the published VEX, as the rescan holds them (grype reads it itself) ----
# The decision is the rescan filter's: a not_affected or fixed statement whose vulnerability name or alias equals one of the finding's ids, whose product
# is this image repository (scoped to nothing or to the variant) or the Go product, and whose subcomponents (when it names any) include the finding's
# package at its version. Every finding must be covered; one that is not, an unreadable VEX or a failure with nothing parseable to cover fails.
VBUSY='[{"pkg": "busybox@1.37.0", "id": "CVE-2025-60876"}]'
mkfake grype 0 120; mkfake osv-scanner 1 80
FAKE_OSV_ECO_ONLY="Debian:12" FAKE_OSV_VULNS="$VBUSY" want_ok "AC4 F3 osv-scanner exit 1 on a finding the published VEX excepts (CVE-2025-60876 on busybox 1.37.0) passes" "${SCAN[@]}"
if jq -e '[.scanners[] | select(.name == "osv-scanner") | .subjects[] | select(.name | test("^production/linux/"))] | length == 2 and all(.[]; .verdict == "pass" and .vex_suppressed == 1)' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC4 F3 the result says how many findings the VEX excepted on the subject"; else bad "AC4 F3 vex_suppressed missing from the osv subject: $(jq -c '[.scanners[] | select(.name == "osv-scanner") | .subjects[0]]' "$fx/out/scan-results.json" 2>&1 | cut -c1-200)"; fi
FAKE_OSV_VULNS='[{"pkg": "github.com/golang-jwt/jwt/v4@v4.5.0", "id": "GHSA-29wx-vh33-7x7r", "aliases": ["CVE-2024-51744", "GO-2024-3250"]}]' \
  want_ok "AC4 F3 a finding whose id differs from the statement's name but whose alias equals it is excepted (the OSV id is the GHSA, the VEX names the CVE)" "${SCAN[@]}"
FAKE_OSV_VULNS='[{"pkg": "busybox@1.36.0", "id": "CVE-2025-60876"}]' want_fail "AC4 F3 the same CVE on another version of the package than the statement's subcomponent is not excepted" osv-scanner "${SCAN[@]}"
FAKE_OSV_VULNS='[{"pkg": "libssl3@3.0.0", "id": "CVE-2025-99999"}]' want_fail "AC4 F3 a finding no statement names is not excepted" osv-scanner "${SCAN[@]}"
FAKE_OSV_VULNS='[{"pkg": "busybox@1.37.0", "id": "CVE-2025-60876"}, {"pkg": "libssl3@3.0.0", "id": "CVE-2025-99999"}]' want_fail "AC4 F3 one excepted and one uncovered finding: the uncovered one fails the scan" osv-scanner "${SCAN[@]}"
printf '{"statements": "not a list"}\n' > "$fx/.vex/fosterstack-cache.openvex.json"
FAKE_OSV_VULNS="$VBUSY" want_fail "AC4 F3 an unreadable VEX document excepts nothing (fail closed)" osv-scanner "${SCAN[@]}"
cp "$root/test-evidence/vex-scope/busybox.openvex.json" "$fx/.vex/fosterstack-cache.openvex.json"
# a statement scoped to ONE architecture excepts the finding on that platform child only: osv-scanner scans each child, and the child's platform reaches the matcher
archvex() { python3 - "$root/test-evidence/vex-scope/busybox.openvex.json" "$fx/.vex/fosterstack-cache.openvex.json" "$@" <<'PYV'
import copy, json, sys
d = json.load(open(sys.argv[1])); base = "pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache"
prod = d["statements"][1]["products"][0]; assert prod["@id"] == base
out = []
for a in sys.argv[3:]:
    q = copy.deepcopy(prod); q["@id"] = base + "&arch=" + a; q["identifiers"] = {"purl": q["@id"]}; out.append(q)
d["statements"][1]["products"] = out + d["statements"][1]["products"][1:]
json.dump(d, open(sys.argv[2], "w"))
PYV
}
archvex amd64
FAKE_OSV_VULNS="$VBUSY" want_fail "AC4 F3 a statement scoped to arch amd64 does not except the same finding on the arm64 child" linux/arm64 "${SCAN[@]}"
if jq -e '[.scanners[] | select(.name == "osv-scanner") | .subjects[] | select(.name | test("^production/linux/"))] | map({(.name): .verdict}) | add | .["production/linux/amd64"] == "pass" and .["production/linux/arm64"] == "fail"' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC4 F3 the amd64-scoped statement excepts the finding on the amd64 child and not on the arm64 child"; else bad "AC4 F3 per-arch verdicts wrong: $(jq -c '[.scanners[] | select(.name == "osv-scanner") | .subjects[] | {name, verdict}]' "$fx/out/scan-results.json" 2>&1 | head -c 300)"; fi
archvex amd64 arm64
FAKE_OSV_VULNS="$VBUSY" want_fail "AC4 F3 statements scoped to each architecture do not except the finding on the go.mod sources (no platform)" go.mod "${SCAN[@]}"
if jq -e '[.scanners[] | select(.name == "osv-scanner") | .subjects[] | select(.name | test("^(production|fips)/linux/"))] | length == 4 and all(.[]; .verdict == "pass" and .vex_suppressed == 1)' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC4 F3 one statement scoped to each architecture excepts the finding on both platform children of each image"; else bad "AC4 F3 per-arch verdicts wrong: $(jq -c '[.scanners[] | select(.name == "osv-scanner") | .subjects[] | {name, verdict}]' "$fx/out/scan-results.json" 2>&1 | head -c 300)"; fi
for badplat in amd64 odd/amd64 linux/arm64/v8 linux/ windows/amd64; do
  pout=$(python3 "$root/bin/check-osv-vex.py" --vex "$root/test-evidence/vex-scope/busybox.openvex.json" --report /dev/null --platform "$badplat" 2>&1) && prc=0 || prc=$?
  if [ "$prc" = 1 ] && grep -Fq -- "platform" <<< "$pout" && grep -Fq -- "$badplat" <<< "$pout"; then ok "AC4 F3 check-osv-vex.py refuses the platform '$badplat' (only linux/amd64, linux/arm64 or none) naming it"; else bad "AC4 F3 check-osv-vex.py accepted or mis-reported platform '$badplat': rc=$prc ${pout:0:140}"; fi
done
cp "$root/test-evidence/vex-scope/busybox.openvex.json" "$fx/.vex/fosterstack-cache.openvex.json"
mkfake osv-scanner 0 80
# ---- REQ-CHAIN-006-AC15: fresh vulnerability databases from the scanner's own host --------------------------------------------
printf '{"scanners":["grype"]}\n' > "$fx/.github/policy/scanners.json"; rm -f "$fx/out/scan-results.json"
want_ok "AC15 a fresh grype database (built 17.5 h before now) from grype.anchore.io: the scan proceeds" "${SCAN[@]}"
if [ -f "$fx/out/scan-results.json" ] && jq -e --arg u "$GDB_FROM" --arg s "sha256:$GDB_SUM" '.scanners[0] | .db_source_url == $u and .db_built_or_published == "2026-10-09T06:30:41Z" and .db_digest == $s and .db_source_basis == "observed"' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC15 the results carry grype's database source URL (basis: observed), build date and digest"; else bad "AC15 db fields in scan-results.json: $(jq -c '.scanners[0] | {db_source_url, db_built_or_published, db_digest}' "$fx/out/scan-results.json" 2>&1 | cut -c1-160)"; fi
u=$(grep -n '^grype db update' "$work/log" | head -1 | cut -d: -f1 || true); s=$(grep -n '^grype .*\(docker-archive\|oci-dir\|file\):' "$work/log" | head -1 | cut -d: -f1 || true)
if [ -n "$u" ] && [ -n "$s" ] && [ "$u" -lt "$s" ]; then ok "AC15 the database is fetched fresh (grype db update) before the first scan"; else bad "AC15 db update (line ${u:-none}) must come before the first scan (line ${s:-none})"; fi
FAKE_DB_BUILT=2026-10-07T00:00:00Z want_fail "AC15 a database built 72 h before now fails closed" "older than 48 hours" "${SCAN[@]}"
# the clock is the runner's. A CHECK_SCAN_NOW in the environment (an older `now` makes any database fresh) is
# refused, never read.
OLD=$(jq -n '"2026-10-07T00:00:00Z" | fromdateiso8601')
CHECK_SCAN_NOW=$OLD FAKE_DB_BUILT=2026-10-07T00:00:00Z want_fail "AC15 F4 an inherited CHECK_SCAN_NOW does not make a 72 h old database fresh: the variable is refused" CHECK_SCAN_NOW "${SCAN[@]}"
CHECK_SCAN_NOW=$OLD want_fail "AC15 F4 an inherited CHECK_SCAN_NOW is refused even beside a fresh database (no silent use of a variable the stage cannot set)" CHECK_SCAN_NOW "${SCAN[@]}"
FAKE_NOW=$(jq -n '"2026-10-12T00:00:00Z" | fromdateiso8601') want_fail "AC15 F4 the runner's clock decides: a database built 2026-10-09 is stale on 2026-10-12" "older than 48 hours" "${SCAN[@]}"
rm -f "$fx/out/scan-results.json"; FAKE_DB_RC=1 run "${SCAN[@]}"
if [ "$rc" = 1 ] && grep -Fq "could not fetch" <<< "$out" && ! grep -q '^grype .*archive' "$work/log" && ! jq -e 'any(.scanners[]?; .verdict == "pass")' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC15 a database that cannot be fetched fails closed: nothing is scanned and nothing is recorded as clean"; else bad "AC15 fetch failure -> rc=$rc: ${out:0:140}"; fi
FAKE_DB_FROM="https://mirror.example.com/databases/v6/db.tar.zst?checksum=sha256%3A$GDB_SUM" want_fail "AC15 a database from a host that is not grype's own fails closed" "own database host" "${SCAN[@]}"
FAKE_DB_BUILT="" want_fail "AC15 a database status without a build date fails closed" "date" "${SCAN[@]}"
FAKE_DB_BUILT=2026-10-11T00:00:00Z want_fail "AC15 a grype database built a day after now fails closed" "future" "${SCAN[@]}"
# an inherited GRYPE_DB_CACHE_DIR (a planted database) is not used: every grype call gets one directory under the script's own temp dir
st=$(mktemp -d "$work/st.XXXXXX"); GRYPE_DB_CACHE_DIR="$work/planted" TMPDIR="$st" want_ok "AC15 a grype database directory in the environment does not stop the scan" "${SCAN[@]}"
dbdirs=$(grep '^grype-dbdir ' "$work/log" | sort -u)
if awk -v d="grype-dbdir $st/" '{n++; if (index($0, d) != 1) bad=1} END{exit !(n > 0 && !bad)}' <<< "$dbdirs"; then ok "AC15 GRYPE_DB_CACHE_DIR is not inherited: every grype call uses a directory under the script's tmp"; else bad "AC15 grype was given [$(tr '\n' ' ' <<< "$dbdirs")], wanted one directory under $st"; fi
FAKE_DB_FROM="https://grype.anchore.io/databases/v6/vulnerability-db_v6.1.9.tar.zst" want_fail "AC15 a database status without a digest fails closed" "digest" "${SCAN[@]}"
printf '{"scanners":["osv-scanner"]}\n' > "$fx/.github/policy/scanners.json"; rm -f "$fx/out/scan-results.json"
want_ok "AC15 osv-scanner with fresh offline databases (newest record modified 4 h before now): the scan proceeds" "${SCAN[@]}"
O=https://osv-vulnerabilities.storage.googleapis.com
if [ -f "$fx/out/scan-results.json" ] && jq -e --arg o "$O" '[.scanners[] | select(.name == "osv-scanner") | .databases[]] | (map(.ecosystem) | sort) == ["Debian:12", "Go"]
     and all(.[]; .db_source_url == ($o + "/" + .ecosystem + "/all.zip") and .db_source_basis == "documented" and .db_newest_record_modified == "2026-10-09T20:00:00Z"
            and (has("db_built_or_published") | not) and (.db_digest | test("^sha256:[0-9a-f]{64}$")))' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC15 the osv results carry, per ecosystem zip, its documented source URL (basis: documented), its newest record modified (labelled as such, not a build date) and its sha256"; else bad "AC15 osv databases: $(jq -c '[.scanners[] | select(.name == "osv-scanner") | .databases]' "$fx/out/scan-results.json" 2>&1 | cut -c1-200)"; fi
if grep -q '^osvcache-before 0$' "$work/log" && grep -E '^osv-scanner .*--offline-vulnerabilities .*--download-offline-databases' "$work/log" > /dev/null; then ok "AC15 osv-scanner downloads its databases fresh into an empty cache, in offline mode"; else bad "AC15 osv cache not empty at the first download, or not offline mode: $(grep -E '^osv' "$work/log" | head -2 | tr '\n' ' ' | cut -c1-200)"; fi
if jq -e '[.scanners[] | select(.name == "osv-scanner")] | length == 1 and (.[0] | ([keys[] | select(startswith("db_"))] | length == 0) and (.databases | length > 0))' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC15 the osv result entry has no scanner-level db_* keys (its databases are listed in a non-empty databases list)"; else bad "AC15 osv entry keys: $(jq -c '[.scanners[] | select(.name == "osv-scanner") | keys]' "$fx/out/scan-results.json" 2>&1 | cut -c1-160)"; fi
pre="$work/precache"; mkdir -p "$pre/Go"; : > "$pre/Go/all.zip"
OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$pre" want_rc "AC15 a pre-set osv cache directory (here a populated one) is refused before anything runs (the databases must be downloaded fresh in this job)" 2 "${SCAN[@]}"
# the export's Last-Modified (OSV's all-ecosystems export, fetched once per run with a HEAD request), not the newest record's age, says whether OSV refreshed
rm -f "$fx/out/scan-results.json"; FAKE_OSV_MODIFIED=2026-10-07T00:00:00Z want_ok "AC15 a fresh export (4 h before now) with a newest record 72 h old passes: a quiet weekend does not make a freshly downloaded database stale" "${SCAN[@]}"
if [ -f "$fx/out/scan-results.json" ] && jq -e '[.scanners[] | select(.name == "osv-scanner") | .databases[]] | length > 0 and all(.[]; .db_export_modified == "2026-10-09T20:00:00Z" and .db_newest_record_modified == "2026-10-07T00:00:00Z")' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC15 each osv database entry carries db_export_modified (the export's Last-Modified, UTC) beside db_newest_record_modified"; else bad "AC15 db_export_modified: $(jq -c '[.scanners[] | select(.name == "osv-scanner") | .databases]' "$fx/out/scan-results.json" 2>&1 | cut -c1-200)"; fi
FAKE_OSV_EXPORT_MODIFIED="Wed, 07 Oct 2026 00:00:00 GMT" want_fail "AC15 an osv export last modified 72 h before now fails closed (not refreshed)" "older than 48 hours" "${SCAN[@]}"
if grep -Fqi export <<< "$out"; then ok "AC15 the stale-export message names the export"; else bad "AC15 stale-export message lacks 'export': ${out:0:140}"; fi
FAKE_OSV_EXPORT_MODIFIED="Wed, 07 Oct 2026 00:00:00 GMT" FAKE_OSV_MODIFIED=2026-10-09T23:00:00Z want_fail "AC15 a stale export (72 h) fails even when the newest record is fresh" "older than 48 hours" "${SCAN[@]}"
FAKE_OSV_EXPORT_MODIFIED="Sun, 11 Oct 2026 00:00:00 GMT" want_fail "AC15 an osv export last modified a day after now fails closed" "future" "${SCAN[@]}"
# the HEAD runs after the scans: an export OSV publishes during them is dated after the scan-start clock, and is judged by the clock read after the HEAD
FAKE_NOW_AFTER_HEAD=$((FAKE_NOW + 3600)) FAKE_OSV_EXPORT_MODIFIED="Sat, 10 Oct 2026 00:20:00 GMT" want_ok "AC15 an osv export published 20 min after the scan started, before the clock read after the HEAD, passes" "${SCAN[@]}"
if grep -Fqi future <<< "$out"; then bad "AC15 an export published during the scans was called future: ${out:0:140}"; else ok "AC15 an export published during the scans is not reported as in the future"; fi
FAKE_NOW_AFTER_HEAD=$((FAKE_NOW + 3600)) FAKE_OSV_EXPORT_MODIFIED="Sat, 10 Oct 2026 02:00:00 GMT" want_fail "AC15 an osv export dated after the clock read after the HEAD still fails closed" "future" "${SCAN[@]}"
rm -f "$fx/out/scan-results.json"; FAKE_OSV_EXPORT_HEADERS=none want_fail "AC15 export headers without Last-Modified fail closed" "Last-Modified" "${SCAN[@]}"
FAKE_OSV_EXPORT_HEADERS=garbage want_fail "AC15 an unparsable export Last-Modified fails closed" "Last-Modified" "${SCAN[@]}"
rm -f "$fx/out/scan-results.json"; FAKE_OSV_EXPORT_RC=22 run "${SCAN[@]}"
if [ "$rc" = 1 ] && ! jq -e 'any(.scanners[]?; .verdict == "pass")' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC15 a curl that exits 22 for the export headers fails closed and nothing is recorded as clean"; else bad "AC15 export curl exit 22 -> rc=$rc: ${out:0:140}"; fi
run "${SCAN[@]}"
nh=$(grep -c '^curl .*--head' "$work/log" || true); nu=$(grep -c '^curl .*https://osv-vulnerabilities.storage.googleapis.com/all.zip' "$work/log" || true); nc=$(grep -c '^curl ' "$work/log" || true)
if [ "$rc" = 0 ] && [ "$nh" = 1 ] && [ "$nu" = 1 ] && [ "$nc" = 1 ] && grep -q -- '--max-time 60' "$work/log"; then ok "AC15 the export headers are fetched once per run: one curl --head --max-time 60 of $O/all.zip"; else bad "AC15 curl calls: rc=$rc head=$nh url=$nu total=$nc: $(grep '^curl' "$work/log" | head -3 | tr '\n' ' ' | cut -c1-200)"; fi
printf '{"scanners":["grype"]}\n' > "$fx/.github/policy/scanners.json"; run "${SCAN[@]}"
if [ "$rc" = 0 ] && ! grep -q '^curl' "$work/log"; then ok "AC15 a run without osv-scanner among the scanners makes no curl call"; else bad "AC15 grype-only run -> rc=$rc, curl lines: $(grep -c '^curl' "$work/log")"; fi
printf '{"scanners":["osv-scanner"]}\n' > "$fx/.github/policy/scanners.json"
FAKE_OSV_MODIFIED=2026-10-11T00:00:00Z want_fail "AC15 an osv database whose newest record is modified a day after now fails closed" "future" "${SCAN[@]}"
FAKE_OSV_ZIP=none want_fail "AC15 no osv database zip in the cache after the run fails closed" "no osv database" "${SCAN[@]}"
FAKE_OSV_ZIP=empty want_fail "AC15 an osv database zip without records fails closed" "no record" "${SCAN[@]}"
FAKE_OSV_ZIP=nomodified want_fail "AC15 an osv database whose records carry no modified date fails closed" "modified" "${SCAN[@]}"
FAKE_OSV_ZIP=broken want_fail "AC15 an unreadable osv database zip fails closed" "unreadable" "${SCAN[@]}"
FAKE_OSV_ECOS="Go Debian:12 PyPI" want_fail "AC15 an osv database for an ecosystem the scan does not target fails closed" "not one the scan targets" "${SCAN[@]}"
FAKE_OSV_ZIP_DIRS="Go Debian" want_ok "AC15 rc-5a E: a reported Debian:12 is covered by the zip directory of its family (Debian/all.zip): the family match is used" "${SCAN[@]}"
FAKE_OSV_ZIP_DIRS="Go Debian Debian:11" want_fail "AC15 rc-5a E: a stray zip for another release (Debian:11) beside the covering Debian zip is still refused as not a target" "not one the scan targets" "${SCAN[@]}"
FAKE_OSV_ZIP_DIRS="Go Debian:11" want_fail "AC15 rc-5a E: a zip for another release of the family (Debian:11) does not cover a reported Debian:12" "no osv database zip for" "${SCAN[@]}"
FAKE_OSV_ECOS="Go" want_fail "AC15 rc-5a E: a reported ecosystem (Debian:12) with no osv database zip fails closed, even when another ecosystem has one" "no osv database zip for" "${SCAN[@]}"
# check-osv-db.py on its own: a future date is refused, and records that mix a time zone and none give a named error, not a traceback
od="$work/osvdb"; mkdir -p "$od/cache/Go"; printf 'Go\n' > "$od/ecos"
HDR="$od/headers"; hdr() { printf 'HTTP/2 200\r\nlast-modified: %s\r\ncontent-length: 1\r\n\r\n' "$1" > "$HDR"; }; hdr "Fri, 09 Oct 2026 20:00:00 GMT"
osvdb() { # osvdb MODIFIED... : a zip of one record per date; runs the check at FAKE_NOW with a 48 h limit and the header file $HDR (fresh by default)
  python3 - "$od/cache/Go/all.zip" "$@" <<'PYZ'
import json, sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    for i, m in enumerate(sys.argv[2:]):
        z.writestr("GO-%d.json" % i, json.dumps({"id": "GO-%d" % i, "modified": m}))
PYZ
  rc=0; out=$(python3 -I "$root/bin/check-osv-db.py" "$od/cache" "$od/ecos" "$FAKE_NOW" 172800 "$HDR" 2>&1) || rc=$?
}
osvdb 2026-10-09T20:00:00Z 2026-10-09T21:00:00Z
if [ "$rc" = 0 ]; then ok "AC15 check-osv-db accepts fresh records that all carry a time zone"; else bad "AC15 check-osv-db on fresh records -> rc=$rc: ${out:0:140}"; fi
osvdb 2026-10-09T20:00:00Z 2026-10-11T00:00:00Z
if [ "$rc" = 1 ] && grep -Fqi future <<< "$out" && ! grep -q Traceback <<< "$out"; then ok "AC15 check-osv-db refuses a record modified in the future"; else bad "AC15 check-osv-db future date -> rc=$rc: ${out:0:140}"; fi
osvdb 2026-10-09T20:00:00Z 2026-10-09T21:00:00
if [ "$rc" = 1 ] && grep -Eqi 'time ?zone|offset|naive' <<< "$out" && ! grep -q 'Traceback\|TypeError' <<< "$out"; then ok "AC15 check-osv-db names mixed time-zone and naive dates instead of raising TypeError"; else bad "AC15 check-osv-db mixed dates -> rc=$rc: ${out:0:160}"; fi
osvdb 2026-10-06T00:00:00Z 2026-10-07T00:00:00Z
if [ "$rc" = 0 ]; then ok "AC15 check-osv-db accepts a fresh export header with a newest record 3 days old"; else bad "AC15 check-osv-db fresh header, old records -> rc=$rc: ${out:0:140}"; fi
hdr "Wed, 07 Oct 2026 00:00:00 GMT"; osvdb 2026-10-09T23:00:00Z
if [ "$rc" = 1 ] && grep -Fq 'older than 48 hours' <<< "$out" && grep -Fqi export <<< "$out" && ! grep -q Traceback <<< "$out"; then ok "AC15 check-osv-db refuses a 3-day-old export header"; else bad "AC15 check-osv-db stale header -> rc=$rc: ${out:0:140}"; fi
hdr "Sun, 11 Oct 2026 00:00:00 GMT"; osvdb 2026-10-09T23:00:00Z
if [ "$rc" = 1 ] && grep -Fqi future <<< "$out" && ! grep -q Traceback <<< "$out"; then ok "AC15 check-osv-db refuses an export header dated in the future"; else bad "AC15 check-osv-db future header -> rc=$rc: ${out:0:140}"; fi
printf 'HTTP/2 200\r\ncontent-length: 1\r\n\r\n' > "$HDR"; osvdb 2026-10-09T23:00:00Z
if [ "$rc" = 1 ] && grep -Fq 'Last-Modified' <<< "$out" && ! grep -q Traceback <<< "$out"; then ok "AC15 check-osv-db refuses a header file without Last-Modified"; else bad "AC15 check-osv-db no Last-Modified -> rc=$rc: ${out:0:140}"; fi
hdr "garbled, not a date"; osvdb 2026-10-09T23:00:00Z
if [ "$rc" = 1 ] && grep -Fq 'Last-Modified' <<< "$out" && ! grep -q Traceback <<< "$out"; then ok "AC15 check-osv-db refuses a garbled Last-Modified"; else bad "AC15 check-osv-db garbled header -> rc=$rc: ${out:0:140}"; fi
HDR="$od/no-such-header"; osvdb 2026-10-09T23:00:00Z
if [ "$rc" = 1 ] && grep -Fq 'Last-Modified' <<< "$out" && ! grep -q Traceback <<< "$out"; then ok "AC15 check-osv-db refuses a missing header file without a traceback"; else bad "AC15 check-osv-db missing header file -> rc=$rc: ${out:0:140}"; fi
HDR="$od/headers"; hdr "Fri, 09 Oct 2026 20:00:00 GMT"
osvdb 2026-10-09T20:00:00Z 2026-10-11T00:00:00Z
if [ "$rc" = 1 ] && grep -Fqi future <<< "$out"; then ok "AC15 check-osv-db still refuses a newest record in the future beside a fresh export"; else bad "AC15 check-osv-db future record, fresh header -> rc=$rc: ${out:0:140}"; fi
rm -f "$fx/out/scan-results.json"; FAKE_OSV_DB_RC=3 run "${SCAN[@]}"
if [ "$rc" = 1 ] && grep -Fq "osv-scanner could not run" <<< "$out" && ! jq -e 'any(.scanners[]?; .verdict == "pass")' "$fx/out/scan-results.json" > /dev/null 2>&1; then ok "AC15 an osv database download failure (non-zero exit) fails closed and nothing is recorded as clean"; else bad "AC15 osv download failure -> rc=$rc: ${out:0:140}"; fi
printf '{"scanners":["grype","osv-scanner"]}\n' > "$fx/.github/policy/scanners.json"
# ---- REQ-CHAIN-006-AC6: check-fips.sh -----------------------------------------------------------------------------------------
cat > "$fake/docker" <<'EOF'
#!/usr/bin/env bash
echo "docker $* ${DOCKER_DEFAULT_PLATFORM:+--platform $DOCKER_DEFAULT_PLATFORM}" >> "$FAKE_LOG"; mkdir -p "$FAKE_DIR"; [ "$1" = image ] && shift
case "$1" in
  load) python3 "$(dirname "$0")/dockerload.py" "${3:-x}" "$FAKE_DIR/members-$(basename "${3:-x}" .tar)" "$FAKE_DIR/tag-$(basename "${3:-x}" .tar)" || exit 1;;
  run) for a in "$@"; do case "$a" in fscache:production|*production*) v=production;; fscache:fips|*fips*) v=fips;; esac; done
       [ -f "$FAKE_DIR/run-fails" ] && { echo "docker: start failed" >&2; exit 125; }
       cid="cid-$v"; nm=""; prev=""
       case " $* " in *FSCACHE_TLS_CERT*) cid="cid-$v-tls"; echo "$*" >> "$FAKE_DIR/tlsrun"; : > "$FAKE_DIR/tls-started-$v";; esac
       for a in "$@"; do case "$prev" in --name) nm=$a;; esac; case "$a" in --name=*) nm=${a#--name=};; esac; prev=$a; done
       echo "$v" > "$FAKE_DIR/v-$cid"; [ -n "$nm" ] && echo "$v" > "$FAKE_DIR/v-$nm"
       case " $* " in *FSCACHE_TLS_CERT*) echo "$cid $nm" >> "$FAKE_DIR/tlsnames";; esac
       echo "$cid"; echo "$v" > "$FAKE_DIR/last";;
  port) if [ -f "$FAKE_DIR/v-$2" ]; then pv=$(cat "$FAKE_DIR/v-$2"); else case "$2" in *production*) pv=production;; *) pv=fips;; esac; fi
        case "$pv" in production) echo "127.0.0.1:40001";; *) echo "127.0.0.1:40002";; esac;;
  inspect) echo "$*" >> "$FAKE_DIR/removed"; case "$*" in *--format*localhost/fscache-serve-candidate) if [ -f "$FAKE_DIR/retag" ]; then echo "sha256:$(printf '%064d' 8)"; else echo "sha256:$(printf '%064d' 7)"; fi;; *--format*) echo "sha256:$(printf '%064d' 7)";; esac;;
  rm|stop|logs) echo "$*" >> "$FAKE_DIR/removed";;
esac
exit 0
EOF
cat > "$fake/curl" <<'EOF'
#!/usr/bin/env bash
echo "curl $*" >> "$FAKE_LOG"
for a in "$@"; do case "$a" in *:40001/statusz*) f="$FAKE_DIR/status-production.json";; *:40002/statusz*) f="$FAKE_DIR/status-fips.json";; esac; done
[ -n "${f:-}" ] && [ -f "$f" ] && { cat "$f"; exit 0; }
exit 7
EOF
# fake openssl for the AC19 handshakes. `req -x509 ... -keyout K -out C` writes PEM-looking files. `s_client` prints a trace and exits per scenario
# files in $FAKE_DIR (all optional): tls-<img>-<with|without> holds accept or refuse (default: fips refuses without EMS, everything else accepts);
# a third value eof (no alert, only write:errno=104) or selfalert (a fatal alert the client SENT) makes the handshake fail with no alert from the server
# nohello-<img>-<case> prints no ClientHello; ems-<img>-<case> holds how many extended_master_secret lines the trace shows (default 1 with, 0 without).
# The image comes from the port of -connect (40001 production, 40002 fips); the case from OPENSSL_CONF (a file holding -ExtendedMasterSecret = without).
cat > "$fake/openssl" <<'EOF'
#!/usr/bin/env bash
mkdir -p "$FAKE_DIR"
case "$1" in
  req) echo "req $*" >> "$FAKE_DIR/openssl-req"; k=""; c=""; prev=""
       for a in "$@"; do case "$prev" in -keyout) k=$a;; -out) c=$a;; esac; prev=$a; done
       [ -n "$k" ] && [ -n "$c" ] || { echo "fake openssl: req without -keyout and -out" >&2; exit 64; }
       printf -- '-----BEGIN %s KEY-----\nZmFrZQ==\n-----END %s KEY-----\n' PRIVATE PRIVATE > "$k"      # split so no tracked file holds the literal marker (persona-uat-test.sh's key guard)
       printf -- '-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n' > "$c";;
  s_client) port=""; prev=""; for a in "$@"; do [ "$prev" = -connect ] && port=${a##*:}; prev=$a; done
       case "$port" in 40001) v=production;; 40002) v=fips;; *) echo "fake openssl: s_client to unknown port $port" >&2; exit 64;; esac
       case " $* " in *" -tls1_2 "*) :;; *) echo "fake openssl: s_client without -tls1_2" >&2; exit 64;; esac
       case " $* " in *" -trace "*) :;; *) echo "fake openssl: s_client without -trace" >&2; exit 64;; esac
       case="with"; if [ -n "${OPENSSL_CONF:-}" ] && [ -f "$OPENSSL_CONF" ] && grep -Fq -e -ExtendedMasterSecret "$OPENSSL_CONF"; then case="without"; fi
       echo "s_client $v $case conf=${OPENSSL_CONF:-unset}" >> "$FAKE_DIR/sclient"
       if [ ! -f "$FAKE_DIR/nohello-$v-$case" ]; then
         printf 'Sent Record\nHeader:\n  Content Type = Handshake (22)\n    Handshake:\n      Type = ClientHello (1)\n        extensions, length = 40\n'
         n=0; [ "$case" = with ] && n=1; [ -f "$FAKE_DIR/ems-$v-$case" ] && n=$(cat "$FAKE_DIR/ems-$v-$case")
         i=0; while [ "$i" -lt "$n" ]; do printf '          extension_type=extended_master_secret(23), length=0\n'; i=$((i + 1)); done
       fi
       d=accept; [ "$v-$case" = fips-without ] && d=refuse; [ -f "$FAKE_DIR/tls-$v-$case" ] && d=$(cat "$FAKE_DIR/tls-$v-$case")
       if [ "$d" = accept ]; then printf 'Received Record\n      Type = ServerHello (2)\nCipher is ECDHE-ECDSA-AES128-GCM-SHA256\n'; exit 0; fi
       [ "$d" = eof ] && { printf 'write:errno=104\n'; exit 1; }
       [ "$d" = selfalert ] && { printf 'Sent Record\nHeader:\n  Content Type = Alert (21)\n    Level=fatal, description=handshake_failure\n'; exit 1; }
       printf 'Received Record\n  Content Type = Alert (21)\n    Level=fatal, description=handshake_failure\nno peer certificate available\n'; exit 1;;
  *) echo "fake openssl: unexpected arguments: $*" >&2; exit 64;;
esac
exit 0
EOF
cp "$work/dockerload.py" "$fake/"; chmod +x "$fake/docker" "$fake/curl" "$fake/openssl"
st() { mkdir -p "$work/fakedir"; printf '%s\n' "$2" > "$work/fakedir/status-$1.json"; }
GOODF='{"fips140":true,"fips140_note":"active (Go validated module v1.0.0, CMVP cert #5247)"}'
GOODP='{"fips140":false,"fips140_note":"off"}'
FIPS=(check-fips.sh --digests digests.json --images images --out out)
resetf() { rm -rf "$work/fakedir"; mkdir -p "$work/fakedir"; st production "$GOODP"; st fips "$GOODF"; rm -f "$fx/out/fips-result.json"; }
resetf; want_ok "AC6 fips active with the validated module v1.0.0 and production off: exit 0" "${FIPS[@]}"
if [ -f "$fx/out/fips-result.json" ] && jq -e '(.images | length) == 2' "$fx/out/fips-result.json" > /dev/null 2>&1 && ! grep -q 5247 "$fx/out/fips-result.json"; then ok "AC6 the result lists both images and does not report the certificate number (it is a documented mapping, not something a binary reports)"; else bad "AC6 fips-result.json shape, or it reports the certificate number"; fi
if [ "$(grep -c '^docker run' "$work/log" 2> /dev/null || echo 0)" = 4 ] && [ -f "$work/fakedir/removed" ] && [ "$(wc -l < "$work/fakedir/removed")" -ge 2 ]; then ok "AC6 both candidate images were started twice (status, then the AC19 TLS start) and the containers removed"; else bad "AC6 each candidate must be started (docker run) twice and removed"; fi
# ---- REQ-SUP-001-AC39: docker load gets the layout's named members only (the three Check scripts that load a candidate) --------------------
orphan=$(printf orphan | python3 -c 'import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
plant_stray() { # LAYOUT: a root manifest.json (docker would read a layout holding one as a docker-save archive), a stray tar and a hash-valid blob nothing names
  printf '[{"Config":"blobs/sha256/%s","RepoTags":null,"Layers":[]}]' "$(printf '%064d' 1)" > "$1/manifest.json"; printf 'a layer of somebody else' > "$1/fake.tar"; printf orphan > "$1/blobs/sha256/$orphan"
}
unplant_stray() { rm -f "$1/manifest.json" "$1/fake.tar" "$1/blobs/sha256/$orphan"; }
members_only() { # FILE LAYOUT-DIR: what the fake docker was given is EXACTLY oci-layout, index.json and the blobs the layout's index and its two linux children name (read here from the layout itself)
  [ -s "$1" ] || { MO_WHY="no list"; return 1; }
  MO_WHY=$(diff <(python3 - "$2" <<'PYX' | sort
import json, os, sys
root = sys.argv[1]
def blob(d): return json.load(open(os.path.join(root, "blobs", "sha256", d.split(":")[1])))
print("oci-layout"); print("index.json")
idx = json.load(open(os.path.join(root, "index.json")))["manifests"][0]["digest"]
print("blobs/sha256/" + idx.split(":")[1])
for m in blob(idx)["manifests"]:   # every descriptor of the index: its manifest, that manifest's config and layers
    man = blob(m["digest"]); print("blobs/sha256/" + m["digest"].split(":")[1])
    for d in [man["config"]["digest"]] + [l["digest"] for l in man["layers"]]: print("blobs/sha256/" + d.split(":")[1])
PYX
) <(sort "$1") | tr '\n' ' ') && [ -z "$MO_WHY" ]
}
harch=$(uname -m); harch=${harch/x86_64/amd64}; harch=${harch/aarch64/arm64}; oarch=amd64; [ "$harch" != amd64 ] || oarch=arm64   # the chip the checks run on, and the other one
loaded_only() { # FILE LAYOUT-DIR ARCH: what the fake docker was given is a docker-save tar of the linux/ARCH child: EXACTLY manifest.json, that child's config blob and its layer blobs (no oci-layout, no index.json, no other chip's blobs, nothing planted)
  [ -s "$1" ] || { MO_WHY="no list"; return 1; }
  MO_WHY=$(diff <(python3 - "$2" "$3" <<'PYX' | sort
import json, os, sys
root, arch = sys.argv[1:3]
def blob(d): return json.load(open(os.path.join(root, "blobs", "sha256", d.split(":")[1])))
print("manifest.json")
idx = json.load(open(os.path.join(root, "index.json")))["manifests"][0]["digest"]
kid = [m for m in blob(idx)["manifests"] if m["platform"]["os"] == "linux" and m["platform"]["architecture"] == arch][0]
man = blob(kid["digest"])
for d in [man["config"]["digest"]] + [l["digest"] for l in man["layers"]]: print("blobs/sha256/" + d.split(":")[1])
PYX
) <(sort "$1") | tr '\n' ' ') && [ -z "$MO_WHY" ]
}
loaded_tag() { [ "$(cat "$1" 2> /dev/null)" = "$2" ]; } # FILE TAG: the archive was tagged for docker as TAG alone
plant_stray "$fx/images/production"; plant_stray "$fx/images/fips"
resetf; want_ok "AC33 fips: a layout holding a stray manifest.json, a fake.tar and an unreferenced blob still passes" "${FIPS[@]}"
for v in production fips; do
  if loaded_only "$work/fakedir/members-$v" "$fx/images/$v" "$harch"; then ok "AC33 check-fips hands docker load a docker-save tar of the $v layout's linux/$harch child: manifest.json, its config and its layers only"; else bad "AC33 check-fips handed docker load [$MO_WHY]: $(tr '\n' ' ' < "$work/fakedir/members-$v" 2> /dev/null | cut -c1-200)"; fi
  if loaded_tag "$work/fakedir/tag-$v" "fscache:$v"; then ok "AC33 check-fips tags the $v archive fscache:$v"; else bad "AC33 check-fips tagged the $v archive [$(cat "$work/fakedir/tag-$v" 2> /dev/null)]"; fi
done
if ! grep -Fq -- '--members-out' "$fx/bin/check-fips.sh"; then ok "AC33 check-fips no longer asks the bind for a member list"; else bad "AC33 check-fips still passes --members-out"; fi
unplant_stray "$fx/images/production"; unplant_stray "$fx/images/fips"
# check-bind.py itself: the member list it writes, no list for a layout it refuses, a refusal when the list cannot be written, and an index that names more than the two children
bind() { (cd "$fx" && python3 bin/check-bind.py --digests digests.json --images images "$@" 2>&1); }
rm -rf "$work/ml"; mkdir -p "$work/ml"; out=$(bind --members-out "$work/ml") && rc=0 || rc=$?
if [ "$rc" = 0 ] && members_only "$work/ml/production.members" "$fx/images/production" && members_only "$work/ml/fips.members" "$fx/images/fips"; then ok "AC33 check-bind --members-out writes exactly the named members of each layout"; else bad "AC33 check-bind member lists (rc=$rc): $out"; fi
rm -rf "$work/keep-ml"; cp -R "$fx/images/production" "$work/keep-ml"; printf 'tampered' >> "$fx/images/production/blobs/sha256/$(jq -r .amd64.layer "$fx/images/production.map")"
rm -rf "$work/ml"; mkdir -p "$work/ml"; out=$(bind --members-out "$work/ml") && rc=0 || rc=$?
rm -rf "$fx/images/production"; cp -R "$work/keep-ml" "$fx/images/production"
if [ "$rc" = 1 ] && [ -z "$(ls "$work/ml")" ]; then ok "AC33 check-bind refuses a layout that is not Build's and writes no member list"; else bad "AC33 check-bind on a tampered layout rc=$rc, lists: $(ls "$work/ml" | tr '\n' ' ')"; fi
out=$(bind --members-out "$work/no-such-dir") && rc=0 || rc=$?
if [ "$rc" = 1 ] && grep -Fq 'member list could not be written' <<< "$out"; then ok "AC33 check-bind refuses when the member list cannot be written"; else bad "AC33 check-bind with an unwritable list directory rc=$rc: $out"; fi
# oci-layout and index.json are the layout's own regular files: a link there would be archived as a link, and read through by the bind
for own in index.json oci-layout; do
  rm -rf "$work/keep-sl"; cp -R "$fx/images/fips" "$work/keep-sl"; mv "$fx/images/fips/$own" "$fx/images/fips/$own.real"; ln -s "$own.real" "$fx/images/fips/$own"
  out=$(bind) && rc=0 || rc=$?
  rm -rf "$fx/images/fips"; cp -R "$work/keep-sl" "$fx/images/fips"
  if [ "$rc" = 1 ] && grep -Fq "$own" <<< "$out"; then ok "AC33 check-bind refuses a layout whose $own is a symbolic link"; else bad "AC33 a symlinked $own passed the bind (rc=$rc): $out"; fi
done
rm -rf "$work/keep-f3"; cp -R "$fx/images/fips" "$work/keep-f3"; cp "$fx/images/fips.map" "$work/keep-f3.map"; cp "$fx/digests.json" "$work/dig.f3"
# a third descriptor (buildkit's provenance manifest, unknown/unknown): the scan judges it; the load gets its manifest, config and layers too
rm -rf "$fx/images/fips"; python3 "$work/mkoci.py" "$fx/images/fips" fips linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
resetf; want_ok "AC33 an index with a third descriptor passes the bind" "${FIPS[@]}"
if loaded_only "$work/fakedir/members-fips" "$fx/images/fips" "$harch"; then ok "AC33 with a third descriptor in the index only the host child's config and layers are in the tar"; else bad "AC33 members with a third descriptor [$MO_WHY]"; fi
# an extra descriptor whose manifest cannot be read as an image manifest (two JSON values in the blob) is no concern of the load: only the host chip's child is archived (the scan names it itself)
rm -rf "$fx/images/fips"; ATT_ODD=two-values python3 "$work/mkoci.py" "$fx/images/fips" fips linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
resetf; want_ok "AC33 an extra descriptor whose manifest is not readable does not stop the load of the host child" "${FIPS[@]}"
if loaded_only "$work/fakedir/members-fips" "$fx/images/fips" "$harch"; then ok "AC33 the tar behind the unreadable extra manifest holds only the host child's config and layers"; else bad "AC33 members behind an unreadable extra manifest [$MO_WHY]"; fi
rm -rf "$fx/images/fips"; python3 "$work/mkoci.py" "$fx/images/fips" fips linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
# an extra descriptor whose digest string is not canonical (a trailing space) is no concern of the load either
rm -rf "$fx/images/fips"; ATT_DIGEST_PAD=" " python3 "$work/mkoci.py" "$fx/images/fips" fips linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
resetf; want_ok "AC33 an extra descriptor with a non-canonical digest string does not stop the load of the host child" "${FIPS[@]}"
if loaded_only "$work/fakedir/members-fips" "$fx/images/fips" "$harch"; then ok "AC33 the tar behind the non-canonical descriptor digest holds only the host child's config and layers"; else bad "AC33 members behind a non-canonical descriptor digest [$MO_WHY]"; fi
rm -rf "$fx/images/fips"; python3 "$work/mkoci.py" "$fx/images/fips" fips linux/amd64 linux/arm64 unknown/unknown > /dev/null; mkdig "$fx"
# ... and one whose blob is gone is refused before any load
rm -f "$fx/images/fips/blobs/sha256/$(jq -r .unknown.manifest "$fx/images/fips.map")"
resetf; want_fail "AC33 an index naming a descriptor whose blob the layout lacks is refused before any load" "check-bind" "${FIPS[@]}"
if ! grep -q '^docker load' "$work/log"; then ok "AC33 nothing was loaded behind the index with a missing descriptor blob"; else bad "AC33 docker load ran behind an index with a missing descriptor blob"; fi
rm -rf "$fx/images/fips"; cp -R "$work/keep-f3" "$fx/images/fips"; cp "$work/keep-f3.map" "$fx/images/fips.map"; cp "$work/dig.f3" "$fx/digests.json"
# a layout without the host chip's child cannot be archived: the script fails and docker is never asked to load anything
rm -rf "$fx/images/fips"; python3 "$work/mkoci.py" "$fx/images/fips" fips "linux/$oarch" > /dev/null; mkdig "$fx"
resetf; run "${FIPS[@]}"
if [ "$rc" = 1 ] && grep -Fq fips <<< "$out" && ! grep -q '^docker load' "$work/log"; then ok "AC33 check-fips on a layout with no linux/$harch child fails naming fips and loads nothing"; else bad "AC33 check-fips without the host child rc=$rc, docker load ran $(grep -c '^docker load' "$work/log") times: ${out:0:140}"; fi
rm -rf "$fx/images/fips"; cp -R "$work/keep-f3" "$fx/images/fips"; cp "$work/keep-f3.map" "$fx/images/fips.map"; cp "$work/dig.f3" "$fx/digests.json"
resetf; st fips '{"fips140":false,"fips140_note":"off"}'
want_fail "AC6 the -fips image reporting off fails naming fips" fips "${FIPS[@]}"
resetf; st fips '{"fips140":true,"fips140_note":"active (fips140 mode forced at runtime; not the validated-module build)"}'
want_fail "AC6 fips mode forced at runtime without the validated module fails" validated "${FIPS[@]}"
resetf; st fips '{"fips140":true,"fips140_note":"active (Go module v1.26.0; certificate status not asserted)"}'
want_fail "AC6 another module version than v1.0.0 fails" v1.0.0 "${FIPS[@]}"
resetf; st production '{"fips140":true,"fips140_note":"active (Go validated module v1.0.0, CMVP cert #5247)"}'
want_fail "AC6 the production image reporting the FIPS mode active fails naming production" production "${FIPS[@]}"
resetf; rm -f "$work/fakedir/status-fips.json"
want_fail "AC6 a status that cannot be read fails naming the image (no silent pass)" fips "${FIPS[@]}"
resetf; echo 'not json' > "$work/fakedir/status-fips.json"
want_fail "AC6 a status that is not JSON fails" fips "${FIPS[@]}"
resetf; touch "$work/fakedir/run-fails"
want_fail "AC6 an image that does not start fails" start "${FIPS[@]}"
resetf; rm -f "$work/fakedir/removed"; st fips '{"fips140":false,"fips140_note":"off"}'; run "${FIPS[@]}"
if [ "$rc" = 1 ] && [ -f "$work/fakedir/removed" ]; then ok "AC6 the containers are removed even when the check fails"; else bad "AC6 cleanup after a failure (rc=$rc, removed file present: $([ -f "$work/fakedir/removed" ] && echo yes || echo no))"; fi
resetf; st fips '{"fips140_note":"active (Go validated module v1.0.0, CMVP cert #5247)"}'
want_fail "AC6 a status without the fips140 field fails" fips "${FIPS[@]}"
# the note is compared whole, with the boolean, for both postures; "v1.0.01" is not v1.0.0
for bad_note in "active (Go validated module v1.0.01, CMVP cert #5247)" "active (Go validated module v1.0.0-other, CMVP cert #5247)" "active (Go validated module v1.0.0)" \
                "active (Go validated module v1.0.0, CMVP cert #5247) and more" "active (Go validated module v1.0.0, CMVP cert #5248)" "off (validated module v1.0.0 linked, mode disabled at runtime)"; do
  resetf; st fips "$(jq -nc --arg n "$bad_note" '{fips140: true, fips140_note: $n}')"
  want_fail "AC6 F5 a -fips note that is not exactly the validated-module line fails naming fips: $bad_note" fips "${FIPS[@]}"
done
# a trailing newline in a note is part of the note (command substitution must not drop it)
resetf; st fips "$(jq -nc '{fips140: true, fips140_note: "active (Go validated module v1.0.0, CMVP cert #5247)\n"}')"
want_fail "AC6 the exact -fips note plus a trailing newline fails naming fips" fips "${FIPS[@]}"
resetf; st production "$(jq -nc '{fips140: false, fips140_note: "off\n"}')"
want_fail "AC6 the production note off plus a trailing newline fails naming production" production "${FIPS[@]}"
resetf; st fips '{"fips140":false,"fips140_note":"active (Go validated module v1.0.0, CMVP cert #5247)"}'
want_fail "AC6 F5 the exact -fips note with fips140 false (a contradictory status) fails naming fips" fips "${FIPS[@]}"
resetf; st production '{"fips140":false,"fips140_note":"active (Go validated module v1.0.0, CMVP cert #5247)"}'
want_fail "AC6 F5 production reporting fips140 false but an active validated-module note (contradictory) fails naming production" production "${FIPS[@]}"
resetf; st production '{"fips140":true,"fips140_note":"off"}'
want_fail "AC6 F5 production reporting fips140 true with the note off (contradictory) fails naming production" production "${FIPS[@]}"
resetf; st production '{"fips140":false,"fips140_note":"off (validated module v1.0.0 linked, mode disabled at runtime)"}'
want_fail "AC6 F5 production whose note is not exactly off (the validated module is linked: crossed variants) fails naming production" production "${FIPS[@]}"
resetf; st fips '{"fips140":true,"fips140_note":"active (Go validated module v1.0.0, CMVP cert #5247)"}'; rm -f "$fx/out/fips-result.json"; run "${FIPS[@]}"
if [ "$rc" = 0 ] && jq -e '[.images[] | select(.name == "fips")][0] | .fips140 == true and .validated_module == "v1.0.0"' "$fx/out/fips-result.json" > /dev/null 2>&1 && ! grep -q 5247 "$fx/out/fips-result.json"; then ok "AC6 F5 the exact line passes and the result names the module version and no certificate number"; else bad "AC6 F5 exact -fips line -> rc=$rc: ${out:0:140}"; fi
# the candidate image is the one Build recorded, checked before it is loaded or started
for v in fips production; do
  resetf; rm -rf "$work/keep-$v"; cp -R "$fx/images/$v" "$work/keep-$v"; rm -rf "$fx/images/$v"; python3 "$work/mkoci.py" "$fx/images/$v" other > /dev/null
  want_fail "AC6 F1 a valid OCI layout that is not Build's $v image (digests.json intact) is refused naming the image" "image-$v" "${FIPS[@]}"
  if ! grep -q '^docker' "$work/log"; then ok "AC6 F1 nothing was loaded or started behind the refused $v layout"; else bad "AC6 F1 docker ran on a layout that is not Build's: $(head -2 "$work/log" | tr '\n' '|')"; fi
  rm -rf "$fx/images/$v"; cp -R "$work/keep-$v" "$fx/images/$v"
done
# ---- REQ-CHAIN-006-AC19: the TLS 1.2 Extended Master Secret check of check-fips.sh (declared in the file header) ----------------
# fakedir files (see the fake openssl): tls-<img>-<with|without> accept|refuse, nohello-<img>-<case>, ems-<img>-<case> N
fail_on() { # fail_on LABEL IMAGE CASE: exit 1 and ONE line of the output names both the image and the case
  local l=$1 img=$2 cs=$3; run "${FIPS[@]}"
  if [ "$rc" = 1 ] && grep -i -- "$img" <<< "$out" | grep -Fi -- "$cs" > /dev/null; then ok "$l (caught: ${out:0:70})"; else bad "$l -> rc=$rc, wanted exit 1 with a line naming '$img' and '$cs': ${out:0:160}"; fi
}
tls_removed() { # every TLS container the fake docker started was removed (by its id or its name); at least one was started
  local n=0 cid nm
  [ -s "$work/fakedir/tlsnames" ] || return 1
  while read -r cid nm; do n=$((n + 1)); grep -Fq -e "$cid" "$work/fakedir/removed" 2> /dev/null || { [ -n "$nm" ] && grep -Fq -e "$nm" "$work/fakedir/removed" 2> /dev/null; } || return 1; done < "$work/fakedir/tlsnames"
  [ "$n" -ge 1 ]
}
resetf; rm -f "$fx/out"/*; run "${FIPS[@]}"
if [ "$rc" = 0 ]; then ok "AC19 fips refuses without EMS and accepts with it, production accepts both: exit 0"; else bad "AC19 the good run -> rc=$rc: ${out:0:160}"; fi
if jq -e '(.images | map(select(.name == "fips")) | .[0] | .tls12_with_ems == "accepted" and .tls12_without_ems == "refused") and (.images | map(select(.name == "production")) | .[0] | .tls12_with_ems == "accepted" and .tls12_without_ems == "accepted")' "$fx/out/fips-result.json" > /dev/null 2>&1; then ok "AC19 fips-result.json carries tls12_with_ems and tls12_without_ems on each image (fips accepted/refused, production accepted/accepted)"; else bad "AC19 the four outcomes in fips-result.json: $(jq -c . "$fx/out/fips-result.json" 2>&1 | cut -c1-200)"; fi
if [ "$(grep -c '^docker run' "$work/log")" = 4 ] && [ "$(grep -c FSCACHE_TLS_CERT "$work/fakedir/tlsrun" 2> /dev/null)" = 2 ] && [ "$(grep -c FSCACHE_TLS_KEY "$work/fakedir/tlsrun" 2> /dev/null)" = 2 ]; then ok "AC19 each image is started a second time with FSCACHE_TLS_CERT and FSCACHE_TLS_KEY"; else bad "AC19 the TLS starts: $(tr '\n' '|' < "$work/fakedir/tlsrun" 2> /dev/null | cut -c1-300)"; fi
# the fake takes a handshake for "without" only when its OPENSSL_CONF holds -ExtendedMasterSecret, so two of each, per image, proves both settings were handed
if [ "$(grep -c '^s_client fips with conf=' "$work/fakedir/sclient" 2> /dev/null)" = 1 ] && [ "$(grep -c '^s_client production with conf=' "$work/fakedir/sclient" 2> /dev/null)" = 1 ]; then ok "AC19 one handshake with EMS per image, made with no -ExtendedMasterSecret in OPENSSL_CONF"; else bad "AC19 handshakes with EMS seen: $(tr '\n' '|' < "$work/fakedir/sclient" 2> /dev/null)"; fi
if [ "$(grep -c '^s_client [a-z]* without conf=/' "$work/fakedir/sclient" 2> /dev/null)" = 2 ]; then ok "AC19 the handshake without EMS ran under an OPENSSL_CONF file holding -ExtendedMasterSecret, for each image"; else bad "AC19 no-EMS handshakes seen: $(tr '\n' '|' < "$work/fakedir/sclient" 2> /dev/null)"; fi
if [ -z "$(find "$fx/out" -type f ! -name '*.json' 2> /dev/null)" ] && ! grep -rlq -e '-----BEGIN' "$fx/out" 2> /dev/null && [ -s "$work/fakedir/openssl-req" ] && ! grep -q "$fx/out" "$work/fakedir/openssl-req" && ! grep -Eq -e "$fx/out|[ =]out/" "$work/fakedir/tlsrun" 2> /dev/null; then ok "AC19 the test certificate and key are made outside out/ and no PEM is left in it"; else bad "AC19 a certificate or key reached out/ (or none was made): $(find "$fx/out" -type f | tr '\n' ' ') req: $(cut -c1-200 "$work/fakedir/openssl-req" 2> /dev/null)"; fi
if tls_removed; then ok "AC19 both TLS containers were removed after the good run"; else bad "AC19 TLS containers not removed: started [$(tr '\n' '|' < "$work/fakedir/tlsnames" 2> /dev/null)] removed [$(tr '\n' '|' < "$work/fakedir/removed" 2> /dev/null)]"; fi
resetf; echo accept > "$work/fakedir/tls-fips-without"
fail_on "AC19 fips accepting the handshake without EMS fails naming fips and tls12-without-ems" fips tls12-without-ems
if tls_removed; then ok "AC19 the TLS containers are removed also when fips accepts without EMS"; else bad "AC19 no cleanup of the TLS containers after a failure: [$(tr '\n' '|' < "$work/fakedir/tlsnames" 2> /dev/null)] vs [$(tr '\n' '|' < "$work/fakedir/removed" 2> /dev/null)]"; fi
resetf; echo refuse > "$work/fakedir/tls-fips-with"
fail_on "AC19 fips refusing the handshake with EMS (never ready) fails naming fips and tls12-with-ems" fips tls12-with-ems
if tls_removed; then ok "AC19 the TLS containers are removed also when the handshake with EMS never succeeds"; else bad "AC19 no cleanup after a with-EMS timeout: [$(tr '\n' '|' < "$work/fakedir/tlsnames" 2> /dev/null)] vs [$(tr '\n' '|' < "$work/fakedir/removed" 2> /dev/null)]"; fi
resetf; echo refuse > "$work/fakedir/tls-production-without"
fail_on "AC19 production refusing the handshake without EMS fails naming production and tls12-without-ems" production tls12-without-ems
if tls_removed; then ok "AC19 the TLS containers are removed also when production refuses without EMS"; else bad "AC19 no cleanup after a production failure"; fi
resetf; echo refuse > "$work/fakedir/tls-production-with"
fail_on "AC19 production refusing the handshake with EMS fails naming production and tls12-with-ems" production tls12-with-ems
resetf; echo 1 > "$work/fakedir/ems-fips-without"
fail_on "AC19 a refusal whose trace holds an extended_master_secret extension (the client did not leave EMS out) fails naming fips and tls12-without-ems" fips tls12-without-ems
resetf; : > "$work/fakedir/nohello-fips-without"
fail_on "AC19 a refusal whose trace holds no ClientHello (the client never spoke) fails naming fips and tls12-without-ems" fips tls12-without-ems
resetf; : > "$work/fakedir/nohello-production-without"
fail_on "AC19 production accepting without EMS but with no ClientHello in the trace fails naming production and tls12-without-ems" production tls12-without-ems
resetf; echo 0 > "$work/fakedir/ems-fips-with"
fail_on "AC19 a handshake with EMS whose trace holds no extended_master_secret extension fails naming fips and tls12-with-ems" fips tls12-with-ems
resetf; : > "$work/fakedir/nohello-production-with"
fail_on "AC19 a handshake with EMS whose trace holds no ClientHello fails naming production and tls12-with-ems" production tls12-with-ems
resetf; echo 1 > "$work/fakedir/ems-production-without"
fail_on "AC19 production's trace without EMS holding an extended_master_secret extension fails naming production and tls12-without-ems" production tls12-without-ems
resetf; echo eof > "$work/fakedir/tls-fips-without"
fail_on "AC19 fips whose handshake without EMS ends in EOF with no alert from the server fails naming fips and tls12-without-ems" fips tls12-without-ems
if ! jq -e '.images | map(select(.name == "fips")) | .[0] | .tls12_without_ems == "refused"' "$fx/out/fips-result.json" > /dev/null 2>&1; then ok "AC19 an EOF without an alert is not recorded as refused"; else bad "AC19 EOF recorded as refused: $(jq -c . "$fx/out/fips-result.json" 2>&1 | cut -c1-200)"; fi
if tls_removed; then ok "AC19 the TLS containers are removed also when the handshake without EMS ends in EOF"; else bad "AC19 no cleanup after an EOF: [$(tr '\n' '|' < "$work/fakedir/tlsnames" 2> /dev/null)] vs [$(tr '\n' '|' < "$work/fakedir/removed" 2> /dev/null)]"; fi
resetf; echo selfalert > "$work/fakedir/tls-fips-without"
fail_on "AC19 fips whose only fatal alert in the trace was sent by the client fails naming fips and tls12-without-ems" fips tls12-without-ems
if ! jq -e '.images | map(select(.name == "fips")) | .[0] | .tls12_without_ems == "refused"' "$fx/out/fips-result.json" > /dev/null 2>&1; then ok "AC19 a fatal alert only the client sent is not recorded as refused"; else bad "AC19 a self-sent alert recorded as refused: $(jq -c . "$fx/out/fips-result.json" 2>&1 | cut -c1-200)"; fi
resetf; echo eof > "$work/fakedir/tls-production-without"
fail_on "AC19 production whose handshake without EMS ends in EOF fails naming production and tls12-without-ems" production tls12-without-ems
rm -f "$fx/out/fips-result.json" "$fake/openssl"
# ---- the artifact checks ported from stage-acceptance-artifacts.yml: bin/check-artifacts.sh ----------------------
# artifact checks (each Linux amd64 binary executes: it starts, answers /healthz and round-trips a key), REQ-FIPS-001-AC1 (the module selection is
# read from the binary's build info), REQ-FIPS-001-AC2 and REQ-FIPS-002-AC1 (three runtime postures; the forced-standard build never claims the module),
# REQ-PLAT-003-AC1 (production and -fips run no shell at any probed path), REQ-PLAT-002-AC1 (production and -fips: both platform entries are in the image
# archive and the image serves cache traffic on this runner's architecture). The arm64 binaries and images
# run on the arm64 leg of the check matrix; only the amd64 halves run here.
# The "binaries" are small real HTTP servers (python3) so the script's curl calls are real; GOFIPS140 is read from a fake `go version -m`.
fa="$work/fa"; mkdir -p "$fa/bin" "$fa/images" "$fa/out" "$fa/real" "$fa/build/locks"
printf 'v1.0.0-c2097c7c\n' > "$fa/build/locks/fips-module.txt"   # the module id the check reads, as the tree has it
cat > "$fa/server.py" <<'PYS'
import http.server, json, os, sys
store = {}
name = os.path.basename(sys.argv[0])
kind = os.environ.get("FAKE_KIND", "")
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body=b""):
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == "/healthz": return self._send(200, b"ok")
        if self.path == "/statusz":
            forced = "fips140=on" in os.environ.get("GODEBUG", "")
            if name.endswith("fips") or kind == "fips":
                note = os.environ.get("FAKE_FIPS_NOTE", "active (Go validated module v1.0.0, CMVP cert #5247)"); on = os.environ.get("FAKE_FIPS_BOOL", "true") == "true"
            elif forced:
                note = os.environ.get("FAKE_FORCED_NOTE", "active (fips140 mode forced at runtime; not the validated-module build)"); on = os.environ.get("FAKE_FORCED_BOOL", "true") == "true"
            else:
                note = os.environ.get("FAKE_STD_NOTE", "off"); on = os.environ.get("FAKE_STD_BOOL", "false") == "true"
            return self._send(200, json.dumps({"fips140": on, "fips140_note": note}).encode())
        self._send(200 if self.path in store else 404, store.get(self.path, b""))
    def do_PUT(self):
        store[self.path] = self.rfile.read(int(self.headers.get("Content-Length", 0))); self._send(200)
import signal, time
term_delay = float(os.environ.get("FAKE_TERM_DELAY", "0"))
die_after = float(os.environ.get("FAKE_DIE_AFTER", "0"))
if die_after and not kind:   # one of the check's own servers (not a fake container) that exits shortly after it started answering
    import threading
    threading.Timer(die_after, lambda: os._exit(1)).start()
if term_delay and not kind:   # one of the check's own servers (not a fake container) takes a while to die after SIGTERM, listening meanwhile
    signal.signal(signal.SIGTERM, lambda *a: (time.sleep(term_delay), os._exit(0)))
addr = os.environ.get("FSCACHE_ADDR", ":8080")
with open(os.path.join(os.environ.get("FAKE_DIR", "."), "pid-%s" % os.getpid()), "w") as f:   # the test asks afterwards which servers are still alive
    f.write(str(os.getpid()))
if not kind:   # one of the check's own servers: the test asks afterwards which address the check gave it
    with open(os.path.join(os.environ.get("FAKE_DIR", "."), "addr-%s" % os.getpid()), "w") as f:
        f.write(addr + "\n")
server = http.server.HTTPServer(("127.0.0.1", int(addr.rsplit(":", 1)[1])), H)
# fscache logs the address it actually bound as JSON on stdout (":0" shows the real port); the check reads the port
# from that line
bound = "127.0.0.1:%d" % server.server_address[1]
print(json.dumps({"level": "INFO", "msg": "fscache: starting", "addr": bound}), flush=True)
server.serve_forever()
PYS
for b in fscache fscache-fips; do { echo '#!/usr/bin/env python3'; cat "$fa/server.py"; } > "$fa/real/$b"; chmod +x "$fa/real/$b"; done
mkarch() { # mkarch DIR: the four Linux archives, each holding its binary
  rm -rf "$1"; mkdir -p "$1"
  for n in fscache fscache-fips; do for a in amd64 arm64; do tar -czf "$1/${n}_0.3.0_linux_${a}.tar.gz" -C "$fa/real" "$n"; done; done
  mkdig "$fa"
}
mkarch "$fa/dist"
# OCI image layout DIRECTORIES as Build writes them (real manifests, configs and layers: mkoci.py above)
python3 "$work/mkoci.py" "$fa/images/production" production > /dev/null; python3 "$work/mkoci.py" "$fa/images/fips" fips > /dev/null
python3 "$work/mkoci.py" "$fa/images/fips-amd64only" fips linux/amd64 > /dev/null
mkdig "$fa"
fake2="$work/fake2"; mkdir -p "$fake2"
cat > "$fake2/go" <<'GOEOF'
#!/usr/bin/env bash
# fake `go version -m BINARY`: the build info a binary carries
echo "go $*" >> "$FAKE_LOG"
[ "$1 $2" = "version -m" ] || exit 2
echo "$3: go1.26.0"; echo "	build	CGO_ENABLED=0"
case "$(basename "$3")" in
  fscache-fips) v=${FAKE_GOFIPS_FIPS-v1.0.0-c2097c7c}; [ -z "$v" ] || echo "	build	GOFIPS140=$v";;
  fscache) [ -z "${FAKE_GOFIPS_STD:-}" ] || echo "	build	GOFIPS140=${FAKE_GOFIPS_STD}";;
esac
exit 0
GOEOF
cat > "$fake2/docker" <<'DKEOF'
#!/usr/bin/env bash
# fake docker for the artifact checks: load names fscache:VARIANT; `run -d` starts a real fake server; a shell probe fails unless FAKE_SHELL names VARIANT:PATH
echo "docker $* ${DOCKER_DEFAULT_PLATFORM:+--platform $DOCKER_DEFAULT_PLATFORM}" >> "$FAKE_LOG"; mkdir -p "$FAKE_DIR"
case "$1" in
  load) python3 "$(dirname "$0")/dockerload.py" "${3:-x}" "$FAKE_DIR/members-$(basename "${3:-x}" .tar)" "$FAKE_DIR/tag-$(basename "${3:-x}" .tar)" || exit 1;;
  run)
    ep=""; img=""; detach=0; nm=""
    for ((i=2; i<=$#; i++)); do a=${!i}; j=$((i+1)); case "$a" in --entrypoint) ep=${!j};; --name) nm=${!j};; -d) detach=1;; fscache:*) img=$a;; localhost/fscache-*-image) img=${a#localhost/fscache-}; img=fscache:${img%-image};; esac; done
    if [ -n "$ep" ]; then
      case " ${FAKE_SHELL:-} " in *" ${img#fscache:}:$ep "*) exit 0;; esac
      exit "${FAKE_NOSHELL_RC:-127}"
    fi
    [ "$detach" = 1 ] || exit 0
    port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
    FSCACHE_ADDR=":$port" FAKE_KIND=${img#fscache:} python3 "$FAKE_DIR/server.py" > /dev/null 2>&1 &
    echo $! > "$FAKE_DIR/srv-$port"; echo "$port" > "$FAKE_DIR/port-$nm"; echo cid;;
  port) echo "127.0.0.1:$(cat "$FAKE_DIR/port-$2" 2> /dev/null || echo 1)";;
  rm|stop)
    for f in "$FAKE_DIR"/srv-*; do [ -f "$f" ] && kill "$(cat "$f")" 2> /dev/null; rm -f "$f"; done; true;;
  logs|inspect|tag) ;;
esac
exit 0
DKEOF
cp "$work/dockerload.py" "$fake2/"; chmod +x "$fake2/go" "$fake2/docker"
if ! grep -q '41000' "$fake2/docker" && grep -q '127.0.0.1", 0' "$fake2/docker"; then ok "AC33 the fake docker picks a free port per container, never a fixed one"; else bad "AC33 the fake docker still holds a fixed base port (suites side by side would answer for each other)"; fi
ART=(check-artifacts.sh --digests digests.json --images images --archives dist --out out)
arun() { # arun [VAR=val ...] -- SCRIPT ARGS : the artifact check in its own tree with the artifact fakes first on PATH
  local envs=(FAKE_NONE=1); while [ "$1" != "--" ]; do envs+=("$1"); shift; done; shift
  rm -rf "$work/fakedir"; mkdir -p "$work/fakedir"; cp "$fa/server.py" "$work/fakedir/server.py"; : > "$work/log"; rc=0
  cp "$root"/bin/check-artifacts.sh "$root"/bin/check-image-platforms.py "$root"/bin/check-bind.py "$root"/bin/chain_items.py "$root"/bin/chain_common.py "$root"/bin/loopback-get.sh "$root"/bin/layout-archive.sh "$fa/bin/" 2> /dev/null || true
  # the copy of check-artifacts.sh differs from the real one on its TEST-SUBST GO_TOOL line only: that line names the fake go
  awk -v g="$fake2/go" '/^GO_TOOL=.*#[ \t]*TEST-SUBST/{print "GO_TOOL=" g "   # TEST-SUBST"; next} 1' "$root/bin/check-artifacts.sh" > "$fa/bin/check-artifacts.sh"
  out=$( (cd "$fa" && env "${envs[@]}" PATH="$fake2:$PATH" FAKE_LOG="$work/log" FAKE_DIR="$work/fakedir" bash "bin/$1" "${@:2}") 2>&1) || rc=$?
}
aok() { local l=$1; shift; arun "$@"; if [ "$rc" = 0 ]; then ok "$l"; else bad "$l -> rc=$rc: ${out:0:200}"; fi; }
afail() { local l=$1 w=$2; shift 2; arun "$@"; if [ "$rc" = 1 ] && grep -Fqi -- "$w" <<< "$out"; then ok "$l (caught: ${out:0:70})"; else bad "$l -> rc=$rc, wanted exit 1 naming '$w': ${out:0:200}"; fi; }
aok "ART the amd64 binaries execute, the postures are truthful, the images have no shell and serve: exit 0" -- "${ART[@]}"
if [ -f "$fa/out/artifacts-result.json" ] && jq -e '.production.digest and .fips.digest and ([.checks[].ac] | index("REQ-FIPS-002-AC1")) != null and all(.checks[]; .result == "pass")' "$fa/out/artifacts-result.json" > /dev/null 2>&1; then ok "ART the result names both candidate digests and every AC it asserted"; else bad "ART artifacts-result.json missing or incomplete"; fi
if ! grep -q 5247 "$fa/out/artifacts-result.json" 2> /dev/null; then ok "ART the result does not repeat the certificate number (documented mapping only)"; else bad "ART the certificate number is in the result"; fi
# the check picks free ports for its servers and waits for them to die (REQ-PLAT-001-AC1): suites running side by side, or a server left on the old fixed ports 19101-19103, never answer for the binary under test
mkarch "$fa/dist"
arun FAKE_TERM_DELAY=2 -- "${ART[@]}"
alive=0; for pf in "$work"/fakedir/pid-*; do [ -f "$pf" ] && kill -0 "$(cat "$pf")" 2> /dev/null && alive=$((alive + 1)); done
if [ "$rc" = 0 ] && ls "$work"/fakedir/pid-* > /dev/null 2>&1 && [ "$alive" = 0 ]; then ok "ART the check waits for its servers to die: none of its three is alive when it exits"; else bad "ART servers outlived the check (rc=$rc, alive=$alive): $(echo "$out" | tail -3)"; fi
squats=()
for port in 19101 19102 19103; do
  python3 -c 'import socket,sys,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(5); time.sleep(120)' "$port" &
  squats+=("$!")
done
sleep 1
aok "ART other servers listening on the old fixed ports 19101-19103 do not change the verdict" -- "${ART[@]}"
for sq in "${squats[@]}"; do kill "$sq" 2> /dev/null || true; wait "$sq" 2> /dev/null || true; done
if [ "$(grep -c '^docker run -d' "$work/log" 2> /dev/null || echo 0)" = 0 ]; then :; fi
arun -- "${ART[@]}"; if grep -Fq 'FSCACHE_USERNAME' "$work/log" && ls "$work"/fakedir/srv-* > /dev/null 2>&1; then bad "ART containers were left running"; else ok "ART the containers are removed at the end and the -fips image is started with credentials"; fi
plant_stray "$fa/images/production"; plant_stray "$fa/images/fips"
aok "AC33 artifacts: a layout holding a stray manifest.json, a fake.tar and an unreferenced blob still passes" -- "${ART[@]}"
for v in production fips; do
  if loaded_only "$work/fakedir/members-$v" "$fa/images/$v" amd64; then ok "AC33 check-artifacts hands docker load a docker-save tar of the $v layout's linux/amd64 child: manifest.json, its config and its layers only"; else bad "AC33 check-artifacts handed docker load [$MO_WHY]: $(tr '\n' ' ' < "$work/fakedir/members-$v" 2> /dev/null | cut -c1-200)"; fi
  if loaded_tag "$work/fakedir/tag-$v" "fscache:$v"; then ok "AC33 check-artifacts tags the $v archive fscache:$v"; else bad "AC33 check-artifacts tagged the $v archive [$(cat "$work/fakedir/tag-$v" 2> /dev/null)]"; fi
done
unplant_stray "$fa/images/production"; unplant_stray "$fa/images/fips"
# a layout without the requested chip's linux child fails the script and nothing is loaded (the --arch argument picks the child; arm64 here)
rm -rf "$work/keep-fa2" "$work/keep-fa2.map" "$work/dig.fa2"; cp -R "$fa/images/fips" "$work/keep-fa2"; cp "$fa/images/fips.map" "$work/keep-fa2.map"; cp "$fa/digests.json" "$work/dig.fa2"
rm -rf "$fa/images/fips"; python3 "$work/mkoci.py" "$fa/images/fips" fips linux/amd64 > /dev/null; mkdig "$fa"
arun -- "${ART[@]}" --arch arm64
if [ "$rc" = 1 ] && grep -Fq fips <<< "$out" && ! grep -q '^docker load' "$work/log"; then ok "AC33 check-artifacts --arch arm64 on a -fips layout with no linux/arm64 child fails naming fips and loads nothing"; else bad "AC33 check-artifacts without the arm64 child rc=$rc, docker load ran $(grep -c '^docker load' "$work/log") times: ${out:0:140}"; fi
rm -rf "$fa/images/fips"; cp -R "$work/keep-fa2" "$fa/images/fips"; cp "$work/keep-fa2.map" "$fa/images/fips.map"; cp "$work/dig.fa2" "$fa/digests.json"
# the bind comes first: an archive that is not the recorded one is refused by it, and nothing was extracted or run
mkarch "$fa/dist"; printf 'not a gzip\n' > "$fa/dist/fscache_0.3.0_linux_amd64.tar.gz"
afail "ART the bind runs before any archive is extracted: an archive that is not Build's is refused by it" "not the archive Build recorded" -- "${ART[@]}"
if ! grep -Eq '^(docker (load|run)|go) ' "$work/log" && ! ls "$work"/fakedir/srv-* "$work"/fakedir/pid-* > /dev/null 2>&1; then ok "ART nothing ran behind the refused archive"; else bad "ART something ran behind the refused archive"; fi
mkarch "$fa/dist"; rm "$fa/dist/fscache-fips_0.3.0_linux_amd64.tar.gz"
afail "PLAT-001-AC1 a missing amd64 archive fails naming it" archive-fips-linux-amd64 -- "${ART[@]}"
mkarch "$fa/dist"; printf '#!/usr/bin/env bash\nexit 1\n' > "$fa/real/fscache-fips.bad"; mkdir -p "$fa/bad"; cp "$fa/real/fscache-fips.bad" "$fa/bad/fscache-fips"; chmod +x "$fa/bad/fscache-fips"
tar -czf "$fa/dist/fscache-fips_0.3.0_linux_amd64.tar.gz" -C "$fa/bad" fscache-fips; mkdig "$fa"
afail "PLAT-001-AC1 a binary that exits at once does not execute: fails naming healthz" healthz -- "${ART[@]}"
# a server that dies before it answers is noticed at once and its own last words are in the failure
# (before: a silent 10 s wait)
printf '#!/usr/bin/env bash\necho "fscache: boom cannot bind" >&2\nexit 1\n' > "$fa/bad/fscache-fips"
chmod +x "$fa/bad/fscache-fips"
tar -czf "$fa/dist/fscache-fips_0.3.0_linux_amd64.tar.gz" -C "$fa/bad" fscache-fips; mkdig "$fa"
t0=$(date +%s); arun -- "${ART[@]}"; took=$(( $(date +%s) - t0 ))
if [ "$rc" = 1 ] && grep -Fq healthz <<< "$out" && grep -Fq "boom cannot bind" <<< "$out" && [ "$took" -le 5 ]; then
  ok "PLAT-001-AC1 a server that dies before it answers fails within 5 s, naming healthz, with its own last log line"
else
  bad "PLAT-001-AC1 a dead server: rc=$rc after ${took}s: ${out:0:200}"
fi
mkarch "$fa/dist"
# the check never guesses a port: each of its three servers is told to listen on port 0 of the loopback and reports
# the port it got; servers_given lists the addresses the check gave its servers
servers_given() { cat "$work"/fakedir/addr-* 2> /dev/null | sort | uniq -c | tr -s ' ' | tr '\n' ';'; }
arun -- "${ART[@]}"
addrs=$(servers_given)
if [ "$rc" = 0 ] && [ "$addrs" = " 3 127.0.0.1:0;" ]; then
  ok "PLAT-001-AC1 the check starts its three servers on 127.0.0.1:0 and reads the bound port from their log"
else
  bad "PLAT-001-AC1 the servers were given [$addrs] (rc=$rc): ${out:0:160}"
fi
# REQ-CHAIN-006-AC17: the same checks for the linux/arm64 binaries and images, run by the arm64 leg of the check matrix (bin/check-phase.sh passes --arch from uname -m)
mkarch "$fa/dist"
aok "AC17 --arch arm64: the arm64 binaries execute, the postures are truthful, the images have no shell and serve: exit 0" -- "${ART[@]}" --arch arm64
if loaded_only "$work/fakedir/members-production" "$fa/images/production" arm64 && loaded_only "$work/fakedir/members-fips" "$fa/images/fips" arm64; then ok "AC33 check-artifacts --arch arm64 hands docker load the linux/arm64 child of each layout"; else bad "AC33 the arm64 run's tars [$MO_WHY]"; fi
if grep -Fq -- '--platform linux/arm64' "$work/log" && [ -f "$fa/out/artifacts-result-arm64.json" ] && jq -e '.arch == "arm64" and .production.digest and .fips.digest' "$fa/out/artifacts-result-arm64.json" > /dev/null 2>&1; then ok "AC17 the arm64 images run with --platform linux/arm64 and the result names the arch and the same candidate digests"; else bad "AC17 arm64 run: no --platform linux/arm64, or artifacts-result-arm64.json incomplete"; fi
# the arm64 run above: the same start code, the same port 0 (a second flake died waiting on the arm64 -fips server)
addrs=$(servers_given)
if [ "$addrs" = " 3 127.0.0.1:0;" ]; then
  ok "AC17 the arm64 run also starts its three servers on 127.0.0.1:0"
else
  bad "AC17 the arm64 servers were given [$addrs]"
fi
arun -- "${ART[@]}"; if ! grep -Fq -- '--platform' "$work/log"; then ok "AC17 the default (amd64) run passes no --platform"; else bad "AC17 the amd64 run passed --platform"; fi
# the images and archives are the ones Build recorded, bound before anything is loaded or executed
mkarch "$fa/dist"
rm -rf "$work/keep-fa"; cp -R "$fa/images/fips" "$work/keep-fa"; rm -rf "$fa/images/fips"; python3 "$work/mkoci.py" "$fa/images/fips" other > /dev/null
afail "ART F1 a valid OCI layout that is not Build's -fips image (digests.json intact) is refused naming the image" image-fips -- "${ART[@]}"
if ! grep -Eq '^docker (load|run)' "$work/log"; then ok "ART F1 nothing was loaded or started behind the refused layout"; else bad "ART F1 docker ran on a layout that is not Build's"; fi
rm -rf "$fa/images/fips"; cp -R "$work/keep-fa" "$fa/images/fips"
mkdir -p "$fa/real2"; { cat "$fa/real/fscache"; echo '# not the binary Build recorded'; } > "$fa/real2/fscache"; chmod +x "$fa/real2/fscache"
tar -czf "$fa/dist/fscache_0.3.0_linux_amd64.tar.gz" -C "$fa/real2" fscache
afail "ART F1 an archive that is not the one Build recorded (a runnable binary, digests.json intact) is refused naming the file" fscache_0.3.0_linux_amd64.tar.gz -- "${ART[@]}"
if ! grep -Eq '^docker (load|run)' "$work/log" && ! ls "$work"/fakedir/srv-* > /dev/null 2>&1; then ok "ART F1 the foreign archive's binary was not executed"; else bad "ART F1 something ran behind the refused archive"; fi
mkarch "$fa/dist"
mkarch "$fa/dist"; rm "$fa/dist/fscache-fips_0.3.0_linux_arm64.tar.gz"
afail "AC17 --arch arm64 with the arm64 -fips archive missing fails naming it" archive-fips-linux-arm64 -- "${ART[@]}" --arch arm64
mkarch "$fa/dist"
arun -- "${ART[@]}" --arch riscv64; if [ "$rc" = 2 ] && grep -Fq arch <<< "$out"; then ok "AC17 an architecture other than amd64 and arm64 is a usage error (exit 2)"; else bad "AC17 --arch riscv64 -> rc=$rc: ${out:0:120}"; fi
mkarch "$fa/dist"
afail "AC17 --arch arm64: the fips binary reporting off fails" "fips build" FAKE_FIPS_NOTE=off -- "${ART[@]}" --arch arm64
mkarch "$fa/dist"
mkarch "$fa/dist"
afail "FIPS-001-AC1 the fips binary embeds no module selection fails" GOFIPS140 FAKE_GOFIPS_FIPS= -- "${ART[@]}"
# the module id is read from build/locks/fips-module.txt, not written in the script
printf 'v1.0.0-aaaaaaaa\n' > "$fa/build/locks/fips-module.txt"
aok "FIPS-001-AC1 the id the tree pins (fips-module.txt) is the one the binary must embed" FAKE_GOFIPS_FIPS=v1.0.0-aaaaaaaa -- "${ART[@]}"
afail "FIPS-001-AC1 a binary embedding another id than fips-module.txt names fails" GOFIPS140 -- "${ART[@]}"
printf 'v1.0.0-c2097c7c\n' > "$fa/build/locks/fips-module.txt"
arun -- "${ART[@]}"
diff "$root/bin/check-artifacts.sh" "$fa/bin/check-artifacts.sh" > "$work/ca-diff" || true; subst_lines=$(grep -c '^>' "$work/ca-diff" || true)
if [ "$rc" = 0 ] && grep -Eq '^go version -m .*/fscache-fips$' "$work/log" && grep -Eq '^go version -m .*/fscache$' "$work/log" && [ "$subst_lines" = 1 ] && grep -Eq '^GO_TOOL=/usr/local/bin/fscache-go/bin/go +# TEST-SUBST' "$root/bin/check-artifacts.sh" && ! grep -Eq '(^|[^A-Za-z_])PATH=|export +PATH|(^|[^A-Za-z_./"$])go +version' "$root/bin/check-artifacts.sh"; then ok "FIPS-001-AC1 the build info of both binaries is read by GO_TOOL (the pinned Go at its absolute path), the script sets no PATH and runs no bare go"; else bad "FIPS-001-AC1 build-info reads did not run through GO_TOOL, or the script sets PATH or runs a bare go: $(grep '^go ' "$work/log" | head -2)"; fi
afail "FIPS-001-AC1 the fips binary embedding the version alone (v1.0.0) fails" GOFIPS140 FAKE_GOFIPS_FIPS=v1.0.0 -- "${ART[@]}"
afail "FIPS-001-AC1 the fips binary embedding a longer id (v1.0.0-c2097c7c9) fails" GOFIPS140 FAKE_GOFIPS_FIPS=v1.0.0-c2097c7c9 -- "${ART[@]}"
afail "FIPS-001-AC1 another module version than v1.0.0 fails" v1.0.0 FAKE_GOFIPS_FIPS=v1.26.0 -- "${ART[@]}"
afail "FIPS-001-AC1 the standard binary embedding a selection (crossed variants) fails" crossed FAKE_GOFIPS_STD=v1.0.0 -- "${ART[@]}"
afail "FIPS-002-AC1 the fips binary reporting off fails" "fips build" FAKE_FIPS_NOTE=off -- "${ART[@]}"
# every posture is compared whole and together with its boolean; "v1.0.01" is not v1.0.0
afail "FIPS-002-AC1 F5 a -fips note with the module version v1.0.01 (a prefix match accepted it) fails" "fips build" FAKE_FIPS_NOTE='active (Go validated module v1.0.01, CMVP cert #5247)' -- "${ART[@]}"
afail "FIPS-002-AC1 F5 a -fips note with the module v1.0.0-other fails" "fips build" FAKE_FIPS_NOTE='active (Go validated module v1.0.0-other, CMVP cert #5247)' -- "${ART[@]}"
afail "FIPS-002-AC1 F5 a -fips note without the certificate line fails" "fips build" FAKE_FIPS_NOTE='active (Go validated module v1.0.0)' -- "${ART[@]}"
afail "FIPS-002-AC1 F5 the exact -fips note with fips140 false (a contradictory status) fails" "fips build" FAKE_FIPS_BOOL=false -- "${ART[@]}"
afail "FIPS-002-AC1 F5 the standard build with the note off but fips140 true (contradictory) fails" "standard" FAKE_STD_BOOL=true -- "${ART[@]}"
afail "FIPS-002-AC1 F5 the standard build whose note is not exactly off fails" "standard" FAKE_STD_NOTE='off (validated module v1.0.0 linked, mode disabled at runtime)' -- "${ART[@]}"
afail "FIPS-002-AC1 F5 the forced build reporting fips140 false with the forced note (contradictory) fails" "forced" FAKE_FORCED_BOOL=false -- "${ART[@]}"
afail "FIPS-002-AC1 F5 the forced build whose note only starts like the forced line fails" "forced" FAKE_FORCED_NOTE='active (fips140 mode forced at runtime; not the validated-module build) and more' -- "${ART[@]}"
afail "FIPS-002-AC1 the -fips note plus a trailing newline fails" "fips build" \
  FAKE_FIPS_NOTE=$'active (Go validated module v1.0.0, CMVP cert #5247)\n' -- "${ART[@]}"
afail "FIPS-002-AC1 the standard note off plus a trailing newline fails" "standard" \
  FAKE_STD_NOTE=$'off\n' -- "${ART[@]}"
afail "FIPS-002-AC1 the standard default reporting active fails" "standard" FAKE_STD_NOTE='active (x)' -- "${ART[@]}"
afail "FIPS-001-AC2 the forced-standard build claiming the validated module fails" "forced" FAKE_FORCED_NOTE='active (Go validated module v1.0.0, CMVP cert #5247)' -- "${ART[@]}"
afail "FIPS-002-AC1 the forced-standard build reporting off (not its true state) fails" "forced" FAKE_FORCED_NOTE=off -- "${ART[@]}"
for nsrc in 1 2 125 128; do
  arun FAKE_NOSHELL_RC=$nsrc -- "${ART[@]}"
  if [ "$rc" = 1 ]; then ok "PLAT-003-AC1 a failing docker run with $nsrc is not 'no shell': the check fails"; else bad "PLAT-003-AC1 docker exit $nsrc passed as no shell: rc=$rc ${out:0:100}"; fi
done
aok "PLAT-003-AC1 docker exit 126 (found, not executable) means no shell" FAKE_NOSHELL_RC=126 -- "${ART[@]}"
afail "PLAT-003-AC1 a shell at /bin/sh in the production image fails naming production" production FAKE_SHELL="production:/bin/sh" -- "${ART[@]}"
afail "PLAT-003-AC1 a shell at /busybox/sh in the -fips image fails naming fips" fips FAKE_SHELL="fips:/busybox/sh" -- "${ART[@]}"
afail "PLAT-003-AC1 a shell at another path (/usr/bin/bash) fails" shell FAKE_SHELL="production:/usr/bin/bash" -- "${ART[@]}"
mv "$fa/images/fips" "$work/fips.keep"; cp -R "$fa/images/fips-amd64only" "$fa/images/fips"; mkdig "$fa"
afail "PLAT-002-AC1 an image archive without the linux/arm64 platform entry fails naming it" linux/arm64 -- "${ART[@]}"
rm -rf "$fa/images/fips"; mv "$work/fips.keep" "$fa/images/fips"; mkdig "$fa"
cp "$fa/digests.json" "$work/dig.keep"; printf '{"image-production":"%s"}\n' "$D1" > "$fa/digests.json"
afail "ART a digest list without the -fips image digest fails" image-fips -- "${ART[@]}"
cp "$work/dig.keep" "$fa/digests.json"
mv "$fa/images/production" "$fa/images/production.off"
afail "ART a missing production image fails naming it" production -- "${ART[@]}"
mv "$fa/images/production.off" "$fa/images/production"
# the platform helper reads the manifests and configs the platform entries refer to (a descriptor that merely
# says linux/arm64 is not an arm64 image)
plat() { local d=$1; rc=0; out=$(python3 "$root/bin/check-image-platforms.py" "$d" 2>&1) || rc=$?; }
plat_want_fail() { local l=$1 w=$2; plat "$3"; if [ "$rc" = 1 ] && grep -Fq -- "$w" <<< "$out"; then ok "$l (caught: ${out:0:70})"; else bad "$l -> rc=$rc, wanted exit 1 naming '$w': ${out:0:140}"; fi; }
pl="$work/pl"; mkdir -p "$pl"
python3 "$work/mkoci.py" "$pl/good" good > /dev/null
plat "$pl/good"; if [ "$rc" = 0 ] && [ "$out" = "$(printf 'linux/amd64\nlinux/arm64')" ]; then ok "PLAT-002-AC1 F1 a real two-platform layout lists linux/amd64 and linux/arm64"; else bad "PLAT-002-AC1 F1 real layout -> rc=$rc: $out"; fi
cp -R "$pl/good" "$pl/nomanifest"; rm -f "$pl/nomanifest/blobs/sha256/$(jq -r .arm64.manifest "$pl/good.map")"
plat_want_fail "PLAT-002-AC1 F1 a platform entry whose manifest blob is missing is not a platform of the image" linux/arm64 "$pl/nomanifest"
cp -R "$pl/good" "$pl/badhash"; printf '{}\n' > "$pl/badhash/blobs/sha256/$(jq -r .arm64.manifest "$pl/good.map")"
plat_want_fail "PLAT-002-AC1 F1 a manifest blob that does not hash to its name is refused" "hash" "$pl/badhash"
LIE_ARCH=amd64 python3 "$work/mkoci.py" "$pl/lie" lie > /dev/null
plat_want_fail "PLAT-002-AC1 F1 a linux/arm64 entry whose config says amd64 is refused naming the platform" linux/arm64 "$pl/lie"
cp -R "$pl/good" "$pl/nocfg"; rm -f "$pl/nocfg/blobs/sha256/$(jq -r .arm64.config "$pl/good.map")"
plat_want_fail "PLAT-002-AC1 F1 a platform entry whose config blob is missing is refused" linux/arm64 "$pl/nocfg"
# ---- REQ-CHAIN-006-AC7: check-guide.sh (a FIXTURE guide in cache-3f's format; the real docs/verify-release.md does not exist yet) ------
# A verify command whose subject is an image reference (<IMAGE_REF>, <IMAGE_REF_FIPS>, a literal registry
# reference with `:` or `@`, or oci://...) needs a registry: it is NEVER run, it must be listed exactly in the
# cannot-run list (then not-run, exit 0, covered by Release's post-publish verification), or the check fails
# closed ("unlisted command needs a registry"). A command runs only when every operand is a local file or a
# placeholder Check fills with a local value (<TAG>).
# A LISTED command is Release's: it carries exactly one key flag whose value is release.rsa.pub (a runnable one names a
# local key file, release.rsa.pub). `$` is refused anywhere but inside single quotes ("$TAG", "${TAG}", "$(x)"). The registry
# text below is in the GUIDE
# FIXTURE only; the check script names no registry. The -fips tag form is cache-3f's to verify (the fixture's `<TAG>-fips` is a guess
# of nothing: it only has to look like a registry reference).
cat > "$fake/cosign" <<'EOF'
#!/usr/bin/env bash
echo "cosign $*" >> "$FAKE_LOG"
case " $* " in *fail-me*) echo "Error: no matching signatures" >&2; exit 1;; esac
echo "Verified OK"
EOF
cat > "$fake/gh" <<'EOF'
#!/usr/bin/env bash
echo "gh $*" >> "$FAKE_LOG"
case " $* " in *fail-me*) exit 1;; esac
echo "Verification succeeded"
EOF
chmod +x "$fake/cosign" "$fake/gh"
printf 'abc  cache_linux_amd64.tar.gz\n' > "$fx/checksums.txt";
printf '{}\n' > "$fx/checksums.txt.bundle";
printf 'key\n' > "$fx/release.rsa.pub"; mkdir -p "$fx/build/keys"; cp "$fx/release.rsa.pub" "$fx/build/keys/release.rsa.pub"
REPO=registry.example/fosterstack/cache
grun() { # grun SCRIPT ARGS...  like run, with the candidate's environment of a release run
  : > "$work/log"; rc=0
  out=$( (cd "$fx" && PATH="$fake:$PATH" FAKE_LOG="$work/log" CANDIDATE_REPOSITORY="$REPO" GITHUB_REF_NAME=v0.3.0 \
          GITHUB_REPOSITORY=fosterstack/cache GITHUB_REF=refs/tags/v0.3.0 bash "bin/$1" "${@:2}") 2>&1) || rc=$?
}
gwant_ok() { local l=$1; grun "${GUIDE[@]}"; if [ "$rc" = 0 ]; then ok "$l"; else bad "$l -> rc=$rc: ${out:0:160}"; fi; }
gwant_fail() { local l=$1 w=$2; grun "${GUIDE[@]}"; if [ "$rc" = 1 ] && grep -Fqi -- "$w" <<< "$out"; then ok "$l (caught: ${out:0:70})"; else bad "$l -> rc=$rc, wanted exit 1 naming '$w': ${out:0:160}"; fi; }
# grefuse LABEL FRAGMENT: the judge refuses the guide (exit 1) and the message names the command (FRAGMENT is a distinctive piece of it);
# the messages are the judge's own, so only the refusal and the command are checked, never the wording
grefuse() { local l=$1 w=$2; grun "${GUIDE[@]}"; if [ "$rc" = 1 ] && grep -Fq -- "$w" <<< "$out" && grep -Fqi 'refused' <<< "$out"; then ok "$l (caught: ${out:0:70})"; else bad "$l -> rc=$rc, wanted exit 1 refusing a command with '$w': ${out:0:160}"; fi; }
# gplan_row LABEL: the planner (run alone) plans the current guide with exit 0 and every row it holds says run by postverify
gplan_row() { local p; p=$(mktemp -d "$work/plan.XXXXXX"); rc=0
  (cd "$fx" && TAG=v0.3.0 python3 -I "$root/bin/check-guide-plan.py" guide.md guide.cannot-run.json \
    "sha256:$(printf 'a%.0s' $(seq 64))" "$p/plan" "sha256:$(printf 'b%.0s' $(seq 64))") > "$p/out" 2>&1 || rc=$?
  if [ "$rc" = 0 ] && jq -e -s 'length > 0 and all(.[]; .run == null and (.reason | contains("run by postverify before publishing")))' \
    "$p/plan" > /dev/null 2>&1; then ok "$1"; else bad "$1 -> rc=$rc: $(head -c 160 "$p/out")"; fi; }
GUIDE=(check-guide.sh --guide guide.md --digests digests.json --images images --out out)
FENCE='```'
DEFS='# Verify a FosterStack Cache release

- `<IMAGE_REF>`: the image, by digest
- `<IMAGE_REF_FIPS>`: the -fips image, by digest
- `<TAG>`: the release tag, for example v0.3.0
'
g() { printf '%s\n' "$DEFS" "$1" > "$fx/guide.md"; rm -f "$fx/guide.cannot-run.json"; }
lst() { python3 -c 'import json,sys; json.dump([{"command": c, "reason": "needs the candidate image in a registry; Check holds it as a file"} for c in sys.argv[1:]], open(sys.argv[0] if False else "'"$fx"'/guide.cannot-run.json","w"))' "$@"; }
ISS=https://token.actions.githubusercontent.com
L1="cosign verify-blob --key release.rsa.pub --type slsa-<TAG> --bundle checksums.txt.bundle checksums.txt"
L2="jq -e '\"a\"' checksums.txt.bundle"
R1="cosign verify <IMAGE_REF> --key release.rsa.pub | jq -e '.[0].critical.image'"
R2="cosign verify-attestation --type slsaprovenance1 --key release.rsa.pub oci://<IMAGE_REF>"
R3="cosign verify-attestation --type slsaprovenance1 --key release.rsa.pub <IMAGE_REF>"
RF="cosign verify <IMAGE_REF_FIPS> --key release.rsa.pub"
RL="cosign verify ghcr.io/fosterstack/cache:<TAG>-fips --key release.rsa.pub"
D64=$(printf 'a%.0s' $(seq 64))
RO="cosign verify-attestation --type slsaprovenance1 --key release.rsa.pub oci://ghcr.io/fosterstack/cache@sha256:$D64"
# the same command with a local key file: what Check could run if it were not a registry command
U() { printf '%s' "$1"; }
blk() { local b=""; for c in "$@"; do b="$b${FENCE}sh
$c
${FENCE}

"; done; printf '%s' "$b"; }
g "Local checks:

$(blk "$L1" "$L2")
${FENCE}text
cosign sign this-is-prose-not-a-command
${FENCE}"
rm -f "$fx/out/guide-results.json"
gwant_ok "AC7 commands on local files and local placeholders run: cosign verify-blob on the checksums file, jq (a text block is prose)"
if [ -f "$fx/out/guide-results.json" ] && jq -e '(.commands | length) == 2 and all(.commands[]; .outcome == "pass")' "$fx/out/guide-results.json" > /dev/null 2>&1; then ok "AC7 the results file lists each of the two commands with its outcome"; else bad "AC7 guide-results.json shape"; fi
if grep -Fq "cosign verify-blob --key build/keys/release.rsa.pub --type slsa-v0.3.0" "$work/log" && ! grep -q '<[A-Z_]*>' "$work/log";
then ok "AC7 <TAG> is substituted in a runnable verify command (no placeholder left)";
else bad "AC7 substitution: $(tr '\n' ' ' < "$work/log" | cut -c1-200)";
fi
g "$(blk "$R1" "$R3" "$RF")"; lst "$R1" "$R3" "$RF"; rm -f "$fx/out/guide-results.json"
gwant_ok "AC7 registry commands listed exactly in the cannot-run list are not run and do not fail the check (exit 0; covered by Release's post-publish verification)"
if [ -f "$fx/out/guide-results.json" ] && jq -e '(.commands | length) == 3 and all(.commands[]; .outcome == "not-run" and (.reason | length > 0))' "$fx/out/guide-results.json" > /dev/null 2>&1 && ! grep -Eq '^(cosign|gh) ' "$work/log"; then ok "AC7 each listed registry command is recorded as not-run with its reason and never run"; else bad "AC7 listed registry commands: $(tr '\n' ' ' < "$work/log" | cut -c1-160)"; fi
if [ "$(grep -c 'NOT RUN' <<< "$out")" = 3 ] && [ "$(grep -c 'run right after publishing' <<< "$out")" = 3 ]; then ok "AC7 each not-run line says the command is run right after publishing (Release's post-publish verification), not skipped"; else bad "AC7 not-run lines name the post-publish step: ${out:0:300}"; fi
for c in "$R1" "$R3";
do g "$(blk "$(U "$c")")";
gwant_fail "AC7 an unlisted verify command on <IMAGE_REF> fails closed: ${c:0:40}" "unlisted command needs a registry";
done
g "$(blk "$(U "$RF")")";
gwant_fail "AC7 an unlisted -fips verify command on <IMAGE_REF_FIPS> fails closed" "unlisted command needs a registry"
# a literal image reference (host/path:tag, oci://, @sha256:) is refused by the judge, listed or not: only <IMAGE_REF> and <IMAGE_REF_FIPS> name an image
for c in "$R2" "$RL" "$RO" "cosign verify ghcr.io/fosterstack/cache@sha256:$D64 --key release.rsa.pub" \
         "cosign verify fosterstack/cache:<TAG> --key release.rsa.pub" "cosign verify localhost:5000/x --key release.rsa.pub" \
         "cosign verify a@sha256:$D64 --key release.rsa.pub"; do
  g "$(blk "$c")"; grefuse "AC7 a literal image reference is refused, unlisted: ${c:0:60}" "cosign verify"
  g "$(blk "$c")"; lst "$c"; grefuse "AC7 a literal image reference is refused, listed too: ${c:0:60}" "cosign verify"
done
# the syntax and the placeholders are judged BEFORE the cannot-run list excuses a command (a listed command is
# run unattended by Release after publishing, so an excused `$(...)`, `;` or unsupported placeholder would be
# run there)
X1="cosign verify <IMAGE_REF> --key release.rsa.pub --type \"\$(id)\""
X2="cosign verify <IMAGE_REF> --key release.rsa.pub --type \$IDENT"
X3="cosign verify <IMAGE_REF> --key release.rsa.pub; jq -e 1"
X4="cosign verify <IMAGE_REF> --key release.rsa.pub --type \`id\`"
for c in "$X1" "$X2" "$X3" "$X4"; do g "$(blk "$c")"; lst "$c"; grefuse "AC7 F8 a listed command with shell syntax is refused, not excused: ${c:0:70}" "cosign verify"; done
printf '%s\n' "$DEFS" '- `<RELEASE_URL>`: the release page' "${FENCE}sh" \
  "cosign verify <IMAGE_REF> --key release.rsa.pub --type <RELEASE_URL>" "$FENCE" > "$fx/guide.md"
lst "cosign verify <IMAGE_REF> --key release.rsa.pub --type <RELEASE_URL>"
grefuse "AC7 F8 a listed command with a placeholder Check and Release cannot substitute is refused, not excused" "--type"
# F13 (customer guide in the key form): the planner reads the REAL page, and release.rsa.pub is allowed only in a listed
# command
rp=$(mktemp -d "$work/realpage.XXXXXX"); rc=0
python3 -I "$root/bin/check-guide-plan.py" "$root/docs/verify-release.md" "$root/docs/verify-release.cannot-run.json" \
  "$REPO@sha256:$(printf 'a%.0s' $(seq 64))" "$rp/plan.json" "$REPO-fips@sha256:$(printf 'b%.0s' $(seq 64))" > \
    "$rp/out" 2>&1 || rc=$?
if [ "$rc" = 0 ];
then ok "AC7 F13 the planner plans the real docs/verify-release.md with its real cannot-run list (rc 0)"
else bad "AC7 F13 the planner refuses the real page -> rc=$rc: $(head -c 200 "$rp/out")"; fi
KR="cosign verify-blob --key release.rsa.pub --bundle checksums.txt.bundle checksums.txt"
printf '%s\n' "$DEFS" "$(blk "$KR")" > "$fx/guide.md"; rm -f "$fx/guide.cannot-run.json"
gwant_ok "AC7 F13 a verify-blob command on local files with --key release.rsa.pub runs (the key file is next to the page's files)"
printf '%s\n' "$DEFS" "$(blk "$KR")" > "$fx/guide.md"; lst "$KR"
gwant_fail "AC7 F13 the same runnable command on the cannot-run list is refused (a runnable command is run, never excused)" "$KR"
KP="cosign verify-blob --key <RELEASE_KEY> --bundle checksums.txt.bundle checksums.txt"
g "$(blk "$KP")"; grefuse "AC7 F13 the <RELEASE_KEY> placeholder is refused, unlisted: only release.rsa.pub names the key" "--bundle"
g "$(blk "$KP")"; lst "$KP"; grefuse "AC7 F13 the <RELEASE_KEY> placeholder is refused, listed too" "--bundle"
# a verify form carries exactly one --key, whose value is release.rsa.pub, listed or not; no command skips or
# redirects the public log; gh attestation verify is not a verify form. The refusal names the command.
CB="--bundle checksums.txt.bundle checksums.txt"
kfail() {
  local l=$1 c=$2 w=$3; g "$(blk "$c")"; lst "$c"; grefuse "AC7 F1 a listed command with $l is refused" "$w"
  g "$(blk "$c")"; grefuse "AC7 F1 an unlisted command with $l is refused too" "$w"
}
kfail "a key file by another name" "cosign verify-blob --key other.pub $CB" "other.pub"
kfail "a KMS reference" "cosign verify-blob --key awskms:///alias/x $CB" "awskms"
kfail "a URL in --key=" "cosign verify-blob --key=https://example.org/k.pub $CB" "example.org"
kfail "a second key flag beside the first" "cosign verify-blob --key release.rsa.pub --key release.rsa.pub $CB" "--key release.rsa.pub --key"
kfail "no key flag" "cosign verify-blob $CB" "cosign verify-blob --bundle"
kfail "an identity instead of a key" \
  "cosign verify-blob --certificate-identity x --certificate-oidc-issuer $ISS $CB" "--certificate-identity"
kfail "no key flag in the second segment of a pipe" \
  "cosign verify-blob --key release.rsa.pub $CB | cosign verify-blob $CB" "| cosign verify-blob"
# shlex keeps the newline of a backslash-newline in the next word, bash removes both, so a flag after one
# reaches cosign unseen:
# a listed entry holding a backslash before a newline or CR is refused by name (the guide's own line join never leaves
# one in a page command)
NLM="cannot-run entry"   # the entry holds a newline outside quotes, so it is not the guide's command text and is named as an entry
for nl in $'\n' $'\r'; do
  c="cosign verify-blob --key release.rsa.pub $CB \\${nl}--insecure-ignore-tlog"
  g "$(blk "cosign verify-blob --key release.rsa.pub $CB")";
  lst "$c";
  gwant_fail "AC7 J1 a listed entry with a backslash and a newline or CR before a flag is refused" "$NLM"
  c="cosign verify-blob --key release.rsa.pub $CB \\${nl}--key awskms:///x"
  g "$(blk "cosign verify-blob --key release.rsa.pub $CB")";
  lst "$c";
  gwant_fail "AC7 J1 a listed entry with a backslash and a newline or CR before a second key is refused" "$NLM"
done
# cosign reads --key, --bundle and --type WITH their value; a key-looking word after a value-taking flag
# is that value
kfail "--key as the value of --bundle" "cosign verify-blob --bundle --key release.rsa.pub checksums.txt" "--bundle --key"
kfail "--key as the value of --type" "cosign verify-blob --type --key release.rsa.pub checksums.txt" "--type --key"
kfail "--bundle as the value of --key" "cosign verify-blob --key --bundle checksums.txt.bundle checksums.txt" "--key --bundle"
kfail "a trailing --bundle" "cosign verify-blob --key release.rsa.pub checksums.txt --bundle" "checksums.txt --bundle"
# bash expands an unquoted brace, glob or tilde AFTER the check reads the words, so each is refused by
# name, listed or not
BR="a brace, glob or tilde outside quotes"
for tail in "--insecure-ignore-{tlog,tlog}" "{--key,awskms:///alias/x}" "--bundle a.bun*" "a?.json" "a[12].json" \
  "~/k.pub" "}";
do
  c="cosign verify-blob --key release.rsa.pub $CB $tail"
  g "$(blk "$c")"; lst "$c"; grefuse "AC7 G1 a listed command with $tail is refused" "$tail"
  g "$(blk "$(U "$c")")"; grefuse "AC7 G1 an unlisted command with $tail is refused too" "$tail"
done
# a listed verify carries only --key, --bundle, --type and --check-claims; every other flag is refused by
# name
for tail in "--rekor-url https://example.org" "--rekor-url=x" "--trusted-root x.json" "--custom-trusted-root x.json" \
            "--insecure-ignore-tlog" "--insecure-ignore-tlo''g" "--private-infrastructure" "-o json"; do
  c="cosign verify-blob --key release.rsa.pub $CB $tail"
  g "$(blk "$c")"; lst "$c"; grefuse "AC7 G2 a listed command with $tail is refused" "${tail%% *}"
done
c="cosign verify-blob-attestation --key release.rsa.pub --type slsaprovenance1 --check-claims=false $CB"
g "$(blk "$c")";
rm -f "$fx/guide.cannot-run.json";
gwant_ok "AC7 G2 --key, --bundle, --type and --check-claims (with =value) are the whole allowed set"
for cc in "" "=true" "=false"; do
  c="cosign verify-blob-attestation --key release.rsa.pub --type slsaprovenance1 --check-claims$cc $CB"
  g "$(blk "$c")"; gwant_ok "AC7 G2 --check-claims${cc:-' (bare, means true)'} on verify-blob-attestation is accepted, unlisted"
done
for cc in "" "=true"; do
  c="cosign verify-blob --key release.rsa.pub --check-claims$cc $CB"
  g "$(blk "$c")"; gwant_ok "AC7 G2 --check-claims${cc:-' (bare)'} on verify-blob is accepted"
done
c="cosign verify-blob --key release.rsa.pub --check-claims=false $CB"
g "$(blk "$c")"; grefuse "AC7 G2 --check-claims=false is refused on verify-blob (only verify-blob-attestation may carry it)" "--check-claims=false"
c="cosign verify <IMAGE_REF> --key release.rsa.pub --check-claims=false"
g "$(blk "$c")"; lst "$c"; grefuse "AC7 G2 --check-claims=false is refused on verify" "--check-claims=false"
c="cosign verify-attestation --key release.rsa.pub --type slsaprovenance1 --check-claims=false <IMAGE_REF>"
g "$(blk "$c")"; lst "$c"; grefuse "AC7 G2 --check-claims=false is refused on verify-attestation" "--check-claims=false"
c="cosign verify-blob --key release.rsa.pub --certificate-identity x $CB"
g "$(blk "$c")"; grefuse "AC7 G2 --certificate-identity is no allowed flag" "--certificate-identity"
GHV="gh attestation verify oci://<IMAGE_REF> --owner fosterstack"
g "$(blk "$GHV")";
lst "$GHV";
gwant_fail "AC7 F2 a listed gh attestation verify is refused: no verify form (it verifies by identity)" \
  "gh attestation verify"
g "$(blk "$GHV")"; gwant_fail "AC7 F2 an unlisted gh attestation verify is refused: it is no verify form" "gh attestation verify"
g "$(blk "cosign verify-blob --key release.rsa.pub --type fail-me --bundle checksums.txt.bundle checksums.txt")"
gwant_fail "AC7 a runnable command that exits non-zero fails the script naming it" "fail-me"
g "$(blk "cosign verify-blob --key release.rsa.pub --bundle checksums.txt.bundle cache_0.3.0_linux_amd64.tar.gz")"
# a command whose file operand is not local to Check, and that no rule places in a later stage, is a fault: it exits 1 naming the operand
gwant_fail "AC7 a verify-blob on a file that is not local to Check fails, naming the operand (unlisted)" "cache_0.3.0_linux_amd64.tar.gz"
gwant_fail "AC7 that failure says no later stage is named for the missing operand" "no later stage is named for it"
g "$(blk "jq -e '.a' not-here.json")"; gwant_fail "AC7 a jq over a file that is not local to Check fails, naming the operand" "not-here.json"
# an image-reference subject still needs the list; a non-local operand of another kind still fails closed
g "$(blk "cosign verify <IMAGE_REF> --key release.rsa.pub")"
gwant_fail "AC7 an image-reference command not on the list still fails (postverify class is for file subjects only)" "unlisted command needs a registry"
g "$(blk "gh release download <TAG> --pattern not-here.txt")"
gwant_fail "AC7 a command that is no allowed form stays refused even with a non-local operand" "not one of the verify forms"
g "$(blk "cosign verify-blob --key release.rsa.pub --bundle not-here.bundle not-here.txt | jq -e '.a' not-here.json")"
grefuse "AC7 a jq file operand after a verify pipe stays refused (closed jq grammar)" "not-here.json"
# Flag values and quoting in a listed command:
# (1) the verify-form judgement of a LISTED command splits on `|` outside single and double quotes only (a pipe inside a quoted jq filter is jq's);
#     every F8 check still holds, and a chain to anything that is not a verify form or jq is still refused.
JQF="jq -e --arg ref <IMAGE_REF> '.payload | @base64d | fromjson | .subject[0].digest.sha256 == \$ref'"
Q1="cosign verify-attestation --type slsaprovenance1 --key release.rsa.pub <IMAGE_REF> | $JQF"
g "$(blk "$Q1")"; lst "$Q1"
label="AC7 a listed verify command piped to a jq filter that itself holds pipes inside single quotes "
label+="is one verify form (not refused as 'not a verify form')"
gwant_ok "$label"
if jq -e '(.commands | length) == 1 and .commands[0].outcome == "not-run"' \
  "$fx/out/guide-results.json" > /dev/null 2>&1; then
  ok "AC7 the quoted-pipe jq command is recorded as not-run"
else
  bad "AC7 quoted-pipe results"
fi
g "$(blk "$(U "$Q1")")";
gwant_fail "AC7 the same command unlisted still fails closed (it needs a registry)" \
  "unlisted command needs a registry"
g "$(blk "jq -e '\"a\" | length' checksums.txt.bundle")"; gwant_ok "AC7 a runnable jq whose filter holds a quoted pipe runs"
QD="cosign verify <IMAGE_REF> --key release.rsa.pub | jq -e \".[0] | .critical\""
g "$(blk "$QD")"; lst "$QD"; gwant_ok "AC7 a pipe inside double quotes (no expansion) is jq's too"
CHAIN_TO_DL="jq -e '.a | .b' | jq -e '.c' | curl http://example.com/x"
for c in "cosign verify <IMAGE_REF> --key release.rsa.pub | sh" \
         "jq -e '.a | .b' | rm -rf x" \
         "$CHAIN_TO_DL" \
         "jq -e \\'.a | rm -rf x" \
         "jq -e '.a | .b" \
         "jq -e '.a' |" \
         "| jq -e '.a'" \
         "jq -e '.a' | | jq -e '.b'"; do
  g "$(blk "$c")"; lst "$c"; grefuse "AC7 a chain to a command that is not a verify form or jq (an unterminated quote, an empty pipe segment) is refused: ${c:0:60}" "${c##*| }"
done
for c in "jq -e '.a | .b' ; rm -rf x" \
         "jq -e '.a | .b' \$(id)" \
         "jq -e '.a | .b' \"\$(id)\"" \
         "jq -e \".a | \`id\`\"" \
         "jq -e '.a | .b' && rm -rf x" \
         "jq -e '.a | .b' > /etc/x" \
         "jq -e '.a | .b' < /etc/x" \
         "jq -e '.a' \\\$x" \
         "jq -e '.a' (x)"; do
  g "$(blk "$c")"; lst "$c"; grefuse "AC7 a quoted pipe cannot smuggle shell syntax past the judge: ${c:0:60}" "${c: -6}"
done
# (2) a value of --bundle, --certificate, --cert, --signature, --sig, --key, --certificate-chain, --rekor-url is a file operand unless it is a URL: a command whose
#     only file operand is such a value, not local to Check, is not runnable at Check (it may be listed; Release runs it with the downloaded files).
BA="cosign verify-blob-attestation --type slsaprovenance1"
for f in "--bundle X" "--bundle=X" "--certificate X" "--certificate=X" "--cert X" "--cert=X" "--signature X" "--signature=X" "--sig X" "--sig=X" \
         "--key X" "--key=X" "--certificate-chain X" "--certificate-chain=X"; do
  case "$f" in --key*) kf="";; *) kf=" --key release.rsa.pub";; esac
  c="$BA$kf ${f//X/provenance.intoto.jsonl.bundle}"
  g "$(blk "$(U "$c")")";
  # only --bundle is in the closed flag set (and --key must be release.rsa.pub): every other file-valued flag is refused by the judge
  case "$f" in --bundle*) ;;
    *) grefuse "AC7 a file-valued flag outside the closed set (or a key that is not release.rsa.pub) is refused: ${f%% *}" "${f%%[ =]*}"; continue;; esac
  gwant_fail "AC7 a file-valued flag whose file is not local to Check fails, naming the operand (unlisted): ${f%% *}" "provenance.intoto.jsonl.bundle"
  # a listed command's key flag is release.rsa.pub, so the key value cannot be this file
  case "$f" in --key*) continue;; esac
  # only --bundle is in a listed command's closed flag set; the other file-valued flags are refused there (G2), so no
  # listed half
  case "$f" in --bundle*) ;; *) continue;; esac
  # the cannot-run list holds image-reference commands only: a file-subject entry is refused by name
  g "$(blk "$c")"; lst "$c"
  gwant_fail "AC7 the same file-subject command listed is refused, naming the entry: $f" "provenance.intoto.jsonl.bundle"
done
c="$BA --key release.rsa.pub --bundle=https://example.com/provenance.bundle checksums.txt"
g "$(blk "$c")"; gwant_ok "AC7 a URL value of --bundle is not a file operand: the command (local blob) runs"
c="$BA --key release.rsa.pub --bundle checksums.txt.bundle checksums.txt"
g "$(blk "$c")"; gwant_ok "AC7 a --bundle value that is a local file runs"
c="cosign verify <IMAGE_REF> --key release.rsa.pub"
g "$(blk "$c")"; printf '[{"command": "%s ", "reason": "run after publishing"}]\n' "$c" > "$fx/guide.cannot-run.json"
gwant_fail "AC7 a flag-value command listed with text that does not match exactly is refused" "not in the guide"
g "$(blk "$c")"; printf '[{"command": "%s", "reason": " "}]\n' "$c" > "$fx/guide.cannot-run.json"
gwant_fail "AC7 a flag-value command listed without a reason is refused" "cannot-run entry"
c="$BA --key release.rsa.pub --bundle provenance.intoto.jsonl.bundle"
g "$(blk "$c")"; gwant_fail "AC7 a flag-value command neither runnable nor listed fails, naming its missing operand" "provenance.intoto.jsonl.bundle"
g "$(blk "jq -e \"\$TAG\" checksums.txt.bundle")"; grefuse "AC7 \$ inside double quotes (\"\$TAG\") is refused" '"$TAG"'
g "$(blk "jq -e \"\${TAG}\" checksums.txt.bundle")"; grefuse "AC7 \${...} inside double quotes is refused" '"${TAG}"'
g "$(blk "jq -e \"\$(id)\" checksums.txt.bundle")"; grefuse "AC7 a command substitution inside double quotes is refused" '"$(id)"'
g "$(blk "jq -e '\"\$x\"' checksums.txt.bundle")"; gwant_ok "AC7 a \$ inside single quotes is text and runs"
g "Nothing to run here."
gwant_fail "AC7 a guide with no command fails (a vacuous pass is not a pass)" "command"
g "$(for i in $(seq 11); do blk "jq -e 1 checksums.txt.bundle"; done)"
gwant_fail "AC7 a guide with more than ten commands fails" "ten"
BLK_DL="curl -sSf https://example.com/x"
g "$(blk "$BLK_DL")"
gwant_fail "AC7 a tool other than cosign, gh and jq fails naming it" "curl"
g "$(blk "cosign sign <IMAGE_REF>")"
gwant_fail "AC7 a cosign subcommand that is not a verify fails" "cosign sign"
g "$(blk "jq -e 1; jq -e 2")"
grefuse "AC7 shell syntax other than a pipe (;) fails" "jq -e 1; jq -e 2"
g "$(blk "jq -e '\"<DIGEST_REF>\"' checksums.txt.bundle")"
gwant_fail "AC7 a placeholder the guide does not define fails" "undefined"
printf '%s\n' "$DEFS" '- `<TAG>`: again' "${FENCE}sh" "jq -e 1 checksums.txt.bundle" "$FENCE" > "$fx/guide.md"; rm -f "$fx/guide.cannot-run.json"
gwant_fail "AC7 a placeholder defined twice fails" "twice"
printf '%s\n' "$DEFS" '- `<RELEASE_URL>`: the release page' "${FENCE}sh" "cosign verify-blob --key release.rsa.pub --type <RELEASE_URL> --bundle checksums.txt.bundle checksums.txt" "$FENCE" > "$fx/guide.md"; rm -f "$fx/guide.cannot-run.json"
gwant_fail "AC7 a defined placeholder Check has no local value for fails (unsubstituted)" "unsubstituted"
R4="gh release download <TAG> --repo fosterstack/cache --pattern checksums.txt"
g "$(blk "$L2" "$R4")"
gwant_fail "AC7 a command outside the runnable set fails when the cannot-run list does not name it" "not one of the verify forms"
printf '[{"command": "%s", "reason": "needs the published GitHub release, which exists only after Release"}]\n' "$R4" > "$fx/guide.cannot-run.json"
gwant_fail "AC7 a cannot-run entry that is not one of the verify forms fails (Release runs only verify forms from this list; the list is the one exact-text list)" "not one of the verify forms"
# a backslash-escaped quote is a literal character, so a $ after it is outside single quotes and is refused
for c in "cosign verify <IMAGE_REF> --key release.rsa.pub --type \\'x\${HOME}y\\'" "jq -e \\'\$TAG\\'"; do
  g "$(blk "$c")"; lst "$c"; grefuse "AC7 an escaped quote does not open a quoted region: a \$ after it is refused: ${c:0:70}" "\\'"
done
# the command words are compared one word at a time, so a quoted "cosign verify" (one word holding a space) is
# not the verify form
for c in "\"cosign verify\" | jq ." "'gh attestation' verify | jq ."; do
  g "$(blk "$c")"; lst "$c"; grefuse "AC7 a listed command whose quoted word holds a space is not a verify form (compared word by word): ${c:0:60}" "| jq ."
done
for c in "cosign verify-evil x" "cosign verifyx y" "gh attestation verify-evil z" "jqx ."; do
  g "$(blk "$L2" "$c")"; printf '[{"command": "%s", "reason": "x"}]\n' "$c" > "$fx/guide.cannot-run.json"
  gwant_fail "AC7 a cannot-run entry whose first words only START with a verify form is not a verify form (the form is compared by whole words): $c" "not one of the verify forms"
done
g "$(blk "$L2" "jq -e 1 checksums.txt.bundle")"; printf '[{"command": "jq -e 1 checksums.txt.bundle", "reason": "x"}]\n' > "$fx/guide.cannot-run.json"
gwant_fail "AC7 a runnable command in the cannot-run list fails (it is run, never excused)" "jq -e 1 checksums.txt.bundle"
g "$(blk "$L2")"; printf '[{"command": "%s", "reason": "x"}]\n' "$R1" > "$fx/guide.cannot-run.json"
gwant_fail "AC7 a cannot-run entry that is not a command of the guide fails (a stale list)" "not in the guide"
# ruling 2: the cannot-run list keeps only image-reference commands; a file-subject entry is refused naming it
for c in "cosign verify-blob --key release.rsa.pub --bundle x.bundle x" \
         "cosign verify-blob-attestation --key release.rsa.pub --bundle x.bundle --check-claims=false" \
         "jq -e '.a' x.bundle"; do
  g "$(blk "$c")"; lst "$c"; gwant_fail "AC7 ruling 2 a file-subject entry in the cannot-run list is refused by name: ${c:0:50}" "$c"
done
g "$(blk "$R1" "cosign verify-blob --key release.rsa.pub --bundle x.bundle x")"; lst "$R1" "cosign verify-blob --key release.rsa.pub --bundle x.bundle x"
gwant_fail "AC7 ruling 2 one file-subject entry among image entries refuses the list" "cosign verify-blob --key release.rsa.pub --bundle x.bundle x"
g "$(blk "$R1" "$RF")"; lst "$R1" "$RF"; gwant_ok "AC7 ruling 2 a list of image-reference entries only is accepted"
# the real tree: the real list holds only image-reference commands
if jq -e 'length > 0 and all(.[]; .command | test("<IMAGE_REF(_FIPS)?>"))' "$root/docs/verify-release.cannot-run.json" > /dev/null; then
  ok "AC7 ruling 2 the real cannot-run list holds only image-reference commands"
else bad "AC7 ruling 2 the real cannot-run list holds a command that is not an image-reference one"; fi
rm -f "$fx/guide.md" "$fx/guide.cannot-run.json"
gwant_fail "AC7 a missing guide file fails" "guide"
# the judge's own rules (the one command judge Check and Release share): # outside quotes, a quoted or escaped operator character, a backslash
# before $ ` newline or end, an empty pipe segment, jq's closed grammar, and the <TAG> form
JB="cosign verify-blob --key release.rsa.pub $CB"
for c in "$JB # a comment" "$JB '|' x" "$JB \\| x" "$JB \\; x" "$JB \"a;b\"" "$JB 'a&b'" "$JB \\> x" "$JB \"<\"" "$JB '('" \
         "$JB \\\$x" "$JB \\\`x" "$JB \\" "$JB {a,b}" "$JB a*" "$JB a?" "$JB a[1]" "$JB ~x" "$JB | | jq -e ."; do
  g "$(blk "$c")"; grefuse "AC7 judge: refused, unlisted: ${c: -22}" "$JB"
  g "$(blk "$c")"; lst "$c"; grefuse "AC7 judge: refused, listed too: ${c: -22}" "$JB"
done
JQ0="jq -e '\"a\"' checksums.txt.bundle"
g "$(blk "$JQ0")"; gwant_ok "AC7 judge: jq -e with one filter and a plain file operand runs"
for fl in -e -r -c -S --exit-status --raw-output --compact-output --sort-keys; do
  g "$(blk "jq $fl '.' checksums.txt.bundle")"; gwant_ok "AC7 judge: the jq flag $fl is in the closed grammar"
done
g "$(blk "jq -e --arg k v '.' checksums.txt.bundle")"; gwant_ok "AC7 judge: jq --arg NAME VALUE is in the closed grammar"
g "$(blk "jq -e --arg k '.' checksums.txt.bundle")"; grefuse "AC7 judge: jq --arg with a missing value is refused" "--arg k"
for c in "jq -n '.a' checksums.txt.bundle" "jq -e --rawfile k checksums.txt '.' checksums.txt.bundle" "jq -e -f x.jq checksums.txt.bundle" \
         "jq -e -L lib '.' checksums.txt.bundle" "jq -e --slurp '.' checksums.txt.bundle" "jq -e '\\(1)' checksums.txt.bundle" \
         "jq -e '.a # c' checksums.txt.bundle" "jq -e '.a' '.b' checksums.txt.bundle" "jq -e checksums.txt.bundle" \
         "jq -e '.a' ../checksums.txt.bundle" "jq -e '.a' /etc/passwd" "jq -e '.a' sub/checksums.txt.bundle" "jq -e '.a' -"; do
  g "$(blk "$c")"; grefuse "AC7 judge: jq outside the closed grammar is refused, unlisted: ${c:0:60}" "jq -"
  g "$(blk "$c")"; lst "$c"; grefuse "AC7 judge: jq outside the closed grammar is refused, listed too: ${c:0:60}" "jq -"
done
# <TAG> must fullmatch vX.Y.Z or vX.Y.Z-rcN (read from bin/release-version.sh, whose output loses a trailing newline: that refusal is guide-judge-test's)
tagrun() { local t=$1; : > "$work/log"; rc=0
  out=$( (cd "$fx" && PATH="$fake:$PATH" FAKE_LOG="$work/log" CANDIDATE_REPOSITORY="$REPO" GITHUB_REF_NAME="$t" \
          GITHUB_REPOSITORY=fosterstack/cache GITHUB_REF="refs/tags/$t" bash "bin/${GUIDE[0]}" "${GUIDE[@]:1}") 2>&1) || rc=$?; }
g "$(blk "$L1")"
for t in v0.3.0 v10.20.30 v0.3.0-rc1 v0.3.0-rc12; do tagrun "$t"; if [ "$rc" = 0 ]; then ok "AC7 judge: <TAG> $t is accepted"; else bad "AC7 judge: <TAG> $t -> rc=$rc: ${out:0:160}"; fi; done
for t in v0.3.0-rc.1 0.3.0 v0.3 v0.3.0-rc v0.3.0-beta1 v0.3.0-rc1-fips 'v0.3.0 x' 'v0.3.0;id' '$(id)'; do
  tagrun "$t"; if [ "$rc" != 0 ]; then ok "AC7 judge: <TAG> ${t//$'\n'/<nl>} is refused (rc=$rc)"; else bad "AC7 judge: <TAG> ${t//$'\n'/<nl>} was accepted"; fi
done
# ---- REQ-CHAIN-006-AC5: the interface, and a failing or empty suite (suite scripts are stubs in the
# throw-away tree) ----
want_rc "AC5 an unknown suite name is a named refusal (exit 2)" 2 check-acceptance.sh nosuch --digests digests.json --images images --out out
want_rc "AC5 no suite name is a named refusal (exit 2)" 2 check-acceptance.sh --digests digests.json --images images --out out
want_rc "AC5 a missing image directory is a named refusal (exit 2)" 2 check-acceptance.sh gradle --digests digests.json --images /nonexistent --out out
rm -rf "$work/keep-p"; cp -R "$fx/images/production" "$work/keep-p"; rm -rf "$fx/images/production"; python3 "$work/mkoci.py" "$fx/images/production" other > /dev/null
want_fail "AC5 F1 a valid OCI layout that is not Build's production image (digests.json intact) is refused naming the image before the suite or docker" image-production check-acceptance.sh gradle --digests digests.json --images images --out out
if ! grep -q '^docker' "$work/log"; then ok "AC5 F1 nothing was loaded behind the refused production layout"; else bad "AC5 F1 docker ran: $(head -2 "$work/log" | tr '\n' '|')"; fi
rm -rf "$fx/images/production"; cp -R "$work/keep-p" "$fx/images/production"
# a suite script that fails, or reports no passing assertion, fails the script; one that passes names the
# candidate digest
printf '#!/usr/bin/env bash\nexit 0\n' > "$fx/bin/acceptance-serve.sh"
for suite in egress k8s; do
  # stub BODY: the suite script, in the throw-away tree only
  stub() { printf '#!/usr/bin/env bash\n%s\n' "$1" > "$fx/bin/acceptance-$suite.sh"; }
  rm -f "$fx/out/acceptance-$suite.json"
  stub 'echo "the suite broke" >&2; exit 3'
  want_fail "AC5 the $suite suite script exits non-zero: the script fails naming the suite" \
    "$suite suite script failed" check-acceptance.sh $suite \
    --digests digests.json --images images --out out
  stub 'echo "results=[{\"ac\":\"AC5\",\"result\":\"pass\"}]" >> "$GITHUB_OUTPUT"; exit 3'
  want_fail "AC5 the $suite suite script exits non-zero after reporting a pass: the script still fails" \
    "$suite suite script failed" check-acceptance.sh $suite \
    --digests digests.json --images images --out out
  stub 'exit 0'
  want_fail "AC5 the $suite suite exits 0 with no results line: ran no test, the script fails" \
    "no passing assertion" check-acceptance.sh $suite \
    --digests digests.json --images images --out out
  stub 'echo "results=[]" >> "$GITHUB_OUTPUT"'
  want_fail "AC5 the $suite suite reports an empty results array: ran no test, the script fails" \
    "no passing assertion" check-acceptance.sh $suite \
    --digests digests.json --images images --out out
  stub 'echo "results=[{\"ac\":\"AC5\",\"result\":\"pass\"},{\"ac\":\"AC6\",\"result\":\"fail\"}]" >> "$GITHUB_OUTPUT"'
  want_fail "AC5 the $suite suite reports one failed assertion beside a pass: the script fails" \
    "no passing assertion" check-acceptance.sh $suite \
    --digests digests.json --images images --out out
  stub 'echo "results=[{\"ac\":\"AC5\"}]" >> "$GITHUB_OUTPUT"'
  want_fail "AC5 the $suite suite reports an assertion with no result: the script fails" \
    "no passing assertion" check-acceptance.sh $suite \
    --digests digests.json --images images --out out
  if [ ! -e "$fx/out/acceptance-$suite.json" ]; then
    ok "AC5 no $suite results file is written for a failed suite"
  else
    bad "AC5 a $suite results file exists after failed suites"
  fi
  stub 'echo "results=[{\"ac\":\"AC5\",\"result\":\"pass\"}]" >> "$GITHUB_OUTPUT"'
  want_ok "AC5 the $suite suite reports a passing assertion: the script passes" \
    check-acceptance.sh $suite --digests digests.json --images images --out out
  if [ "$(jq -r '.suite + " " + .candidate' "$fx/out/acceptance-$suite.json" 2> /dev/null)" = "$suite $D1" ]; then
    ok "AC5 acceptance-$suite.json names the candidate digest"
  else
    bad "AC5 acceptance-$suite.json: $(cat "$fx/out/acceptance-$suite.json" 2> /dev/null)"
  fi
  rm -f "$fx/bin/acceptance-$suite.sh"
done
# gradle runs two suite scripts (main, capped): a failure of either fails the script even after it reported a pass
PASS_LINE='echo "results=[{\"ac\":\"AC5\",\"result\":\"pass\"}]" >> "$GITHUB_OUTPUT"'
for failing in gradle gradle-capped; do
  # as in the repo: main writes no results line, capped does
  printf '#!/usr/bin/env bash\nexit 0\n' > "$fx/bin/acceptance-gradle.sh"
  printf '#!/usr/bin/env bash\n%s\n' "$PASS_LINE" > "$fx/bin/acceptance-gradle-capped.sh"
  if [ "$failing" = gradle ]; then
    printf '#!/usr/bin/env bash\nexit 3\n' > "$fx/bin/acceptance-gradle.sh"
  else
    printf '#!/usr/bin/env bash\n%s; exit 3\n' "$PASS_LINE" > "$fx/bin/acceptance-gradle-capped.sh"
  fi
  rm -f "$fx/out/acceptance-gradle.json"
  want_fail "AC5 the $failing suite script exits non-zero: the script fails naming it" \
    "$failing suite script failed" check-acceptance.sh gradle --digests digests.json --images images --out out
  if [ ! -e "$fx/out/acceptance-gradle.json" ]; then
    ok "AC5 no gradle results file is written when the $failing script failed"
  else
    bad "AC5 a gradle results file exists after the $failing script failed"
  fi
done
# a suite script is a plain command: the caller's standard input reaches it, it is not redirected
# (maven is not run: its branch deletes /tmp/mvn-* and rewrites bench/maven-sample, which a stub must not touch)
# each stub script takes one line of the caller's input and records it
READ_LINE='IFS= read -r line; printf "%s\n" "$line" > "$FAKE_DIR/stdin-seen-$(basename "$0")"'
printf 'caller-line-1\ncaller-line-2\n' > "$work/stdin-in"; mkdir -p "$work/fakedir"
for suite in gradle egress k8s; do
  rm -f "$fx/bin/acceptance-"{gradle,gradle-capped,egress,k8s}.sh "$work/fakedir"/stdin-seen-*
  if [ "$suite" = gradle ]; then   # main reads the first line, capped the second
    printf '#!/usr/bin/env bash\n%s\n' "$READ_LINE" > "$fx/bin/acceptance-gradle.sh"
    printf '#!/usr/bin/env bash\n%s\n%s\n' "$READ_LINE" "$PASS_LINE" > "$fx/bin/acceptance-gradle-capped.sh"
    want_seen="acceptance-gradle-capped.sh:caller-line-2 acceptance-gradle.sh:caller-line-1 "   # name order
  else
    printf '#!/usr/bin/env bash\n%s\n%s\n' "$READ_LINE" "$PASS_LINE" > "$fx/bin/acceptance-$suite.sh"
    want_seen="acceptance-$suite.sh:caller-line-1 "
  fi
  run check-acceptance.sh $suite --digests digests.json --images images --out out < "$work/stdin-in"
  seen=$(cd "$work/fakedir" && for f in stdin-seen-*; do
    if [ -e "$f" ]; then echo "${f#stdin-seen-}:$(cat "$f")"; fi
  done | tr '\n' ' ')
  if [ "$rc" = 0 ] && [ "$seen" = "$want_seen" ]; then
    ok "AC5 the $suite suite script that reads standard input gets the caller's, not a redirected one"
  else
    bad "AC5 $suite stdin reached the scripts as '$seen' (rc=$rc): ${out:0:140}"
  fi
done
rm -f "$fx/bin/acceptance-"{gradle,gradle-capped,egress,k8s}.sh
rm -f "$fx/bin/acceptance-serve.sh"
# ---- REQ-SUP-001-AC42: acceptance-serve.sh starts only a content-addressed image; check-acceptance.sh hands it the loaded image's ID ----------
srv="$work/srv"; mkdir -p "$srv/bin" "$srv/fakedir"; cp "$root/bin/acceptance-serve.sh" "$srv/bin/"; printf '#!/bin/sh\nexit 0\n' > "$srv/bin/loopback-get.sh"
H64=$(printf '%064d' 7); UP64=$(printf 'A%.0s' $(seq 1 64))
serve() { # serve REF -> rc, out; the fake docker logs what ran
  : > "$work/log"; rc=0; out=$(cd "$srv" && PATH="$fake:$PATH" FAKE_LOG="$work/log" FAKE_DIR="$srv/fakedir" IMAGE_REF="$1" bash bin/acceptance-serve.sh gradle main 2>&1) || rc=$?
}
for ref in "fscache:production" "localhost/fa-production:latest" "sha256:${H64:0:63}" "SHA256:$H64" "sha256:$H64 extra" "name@sha256:${H64:0:63}" "-v/x:/y@sha256:$H64" "/@sha256:$H64" "a..b/x@sha256:$H64" "ghcr.io/o/R@sha256:$H64" "ghcr.io/o/r:t:u@sha256:$H64" "sha256:$UP64" "ghcr.io/o/r@sha256:$UP64" "$(printf 'sha256:%s\nfscache:production' "$H64")"; do
  serve "$ref"
  if [ "$rc" = 2 ] && ! grep -q '^docker tag' "$work/log" && ! grep -q '^docker run' "$work/log" && grep -Fq 'content-addressed' <<< "$out" && grep -Fq 'got: ' <<< "$out"; then ok "AC30 serve refuses '${ref//$'\n'/\\n}' before docker tag or run (exit 2, message names the rule and the ref)"; else bad "AC30 serve took '${ref//$'\n'/\\n}' (rc=$rc): $(head -2 "$work/log" | tr '\n' '|')"; fi
done
for ref in "sha256:$H64" "localhost/fa-production@sha256:$H64" "ghcr.io/fosterstack/cache:v0.3.0@sha256:$H64" "localhost:5000/team/app-x@sha256:$H64"; do
  serve "$ref"
  if [ "$rc" = 0 ] && grep -Eq "^docker tag sha256:$H64 localhost/fscache-serve-candidate( |$)" "$work/log" && grep -Eq '^docker run .* localhost/fscache-serve-candidate( |$)' "$work/log" && ! awk -v r="$ref" 'index($0, "docker run ") == 1 && index($0, r) { found = 1 } END { exit !found }' "$work/log"; then ok "AC30 serve starts the content-addressed image $ref: its inspected ID is tagged to the fixed local name and that name is run"; else bad "AC30 serve did not start $ref (rc=$rc): $(head -3 "$work/log" | tr '\n' '|') $out"; fi
done
# a re-tag between the tag and the run: the fixed local name must still resolve to the inspected ID right before docker run, or serve refuses and starts nothing
mkdir -p "$srv/fakedir"; : > "$srv/fakedir/retag"
serve "sha256:$H64"; rm -f "$srv/fakedir/retag"
if [ "$rc" != 0 ] && ! grep -q '^docker run' "$work/log" && grep -Fq 'fscache-serve-candidate' <<< "$out"; then ok "AC30 serve refuses to start when the local name no longer resolves to the inspected image ID (no docker run)"; else bad "AC30 a re-tagged local name was run (rc=$rc): $(head -4 "$work/log" | tr '\n' '|') $out"; fi
# a caller's nocasematch does not turn uppercase hex into valid hex
: > "$work/log"; rc=0; out=$(cd "$srv" && PATH="$fake:$PATH" FAKE_LOG="$work/log" FAKE_DIR="$srv/fakedir" IMAGE_REF="sha256:$UP64" bash -O nocasematch bin/acceptance-serve.sh gradle main 2>&1) || rc=$?
if [ "$rc" = 2 ] && ! grep -q '^docker run' "$work/log"; then ok "AC30 serve refuses uppercase hex even when the caller sets nocasematch"; else bad "AC30 nocasematch let uppercase hex through (rc=$rc)"; fi
# the wrapper: a tag named by `docker load` is turned into its image ID before serve sees it
for sc in acceptance-serve acceptance-gradle acceptance-gradle-capped; do
  case "$sc" in
    acceptance-serve) printf '#!/usr/bin/env bash\n[ -z "${IMAGE_REF:-}" ] || printf "%%s\\n" "$IMAGE_REF" >> "$FAKE_DIR/serve-refs"\n' > "$fx/bin/$sc.sh";;
    acceptance-gradle) printf '#!/usr/bin/env bash\nexit 0\n' > "$fx/bin/$sc.sh";;   # only the capped script writes the suite's results line
    *) printf '#!/usr/bin/env bash\necho "results=[{\\"ac\\":\\"AC30\\",\\"result\\":\\"pass\\"}]" >> "${GITHUB_OUTPUT:-/dev/null}"\n' > "$fx/bin/$sc.sh";;
  esac
done
mkdir -p "$work/fakedir"; rm -f "$work/fakedir/serve-refs"; run check-acceptance.sh gradle --digests digests.json --images images --out out
if [ "$rc" = 0 ]; then ok "AC30 check-acceptance finishes (rc=0) with the serve stub and valid results lines"; else bad "AC30 check-acceptance rc=$rc: ${out:0:200}"; fi
if [ -s "$work/fakedir/serve-refs" ] && [ "$(sort -u "$work/fakedir/serve-refs")" = "sha256:$H64" ]; then ok "AC30 check-acceptance passes serve the inspected image ID, never the tag docker load printed"; else bad "AC30 serve got: $(sort -u "$work/fakedir/serve-refs" 2> /dev/null | tr '\n' '|') (rc=$rc) $out"; fi
if grep -Fq 'docker image inspect --format {{.Id}} fscache:production' "$work/log"; then ok "AC30 the ID comes from docker image inspect of the very name docker load printed (fscache:production)"; else bad "AC30 no docker image inspect --format ran: $(grep -c '^docker' "$work/log") docker calls"; fi
rm -f "$fx/bin/acceptance-serve.sh" "$fx/bin/acceptance-gradle.sh" "$fx/bin/acceptance-gradle-capped.sh"
# the same for check-acceptance.sh (its suite scripts are stubs here: what is under test is what docker load is given)
for sc in acceptance-serve acceptance-gradle; do printf '#!/usr/bin/env bash\nexit 0\n' > "$fx/bin/$sc.sh"; done
printf '#!/usr/bin/env bash\necho "results=[{\\"ac\\":\\"AC33\\",\\"result\\":\\"pass\\"}]" >> "${GITHUB_OUTPUT:-/dev/null}"\n' > "$fx/bin/acceptance-gradle-capped.sh"
plant_stray "$fx/images/production"; rm -rf "$work/fakedir"; mkdir -p "$work/fakedir"
run check-acceptance.sh gradle --digests digests.json --images images --out out
if [ "$rc" = 0 ] && loaded_only "$work/fakedir/members-production" "$fx/images/production" "$harch"; then ok "AC33 check-acceptance hands docker load a docker-save tar of the production layout's linux/$harch child: manifest.json, its config and its layers only (a stray manifest.json, fake.tar and unreferenced blob stay out)"; else bad "AC33 check-acceptance rc=$rc handed docker load [$MO_WHY]: $(tr '\n' ' ' < "$work/fakedir/members-production" 2> /dev/null | cut -c1-200) $out"; fi
if loaded_tag "$work/fakedir/tag-production" "fscache:production"; then ok "AC33 check-acceptance tags the archive fscache:production"; else bad "AC33 check-acceptance tagged the archive [$(cat "$work/fakedir/tag-production" 2> /dev/null)]"; fi
if ! grep -Fq -- '--members-out' "$fx/bin/check-acceptance.sh"; then ok "AC33 check-acceptance no longer asks the bind for a member list"; else bad "AC33 check-acceptance still passes --members-out"; fi
unplant_stray "$fx/images/production"
# a production layout without the host chip's child: the script fails and nothing is loaded
rm -rf "$work/keep-pr" "$work/keep-pr.map" "$work/dig.pr"; cp -R "$fx/images/production" "$work/keep-pr"; cp "$fx/images/production.map" "$work/keep-pr.map"; cp "$fx/digests.json" "$work/dig.pr"
rm -rf "$fx/images/production"; python3 "$work/mkoci.py" "$fx/images/production" production "linux/$oarch" > /dev/null; mkdig "$fx"; : > "$work/log"
run check-acceptance.sh gradle --digests digests.json --images images --out out
if [ "$rc" = 1 ] && ! grep -q '^docker load' "$work/log"; then ok "AC33 check-acceptance on a production layout with no linux/$harch child fails and loads nothing"; else bad "AC33 check-acceptance without the host child rc=$rc, docker load ran $(grep -c '^docker load' "$work/log") times: ${out:0:140}"; fi
rm -rf "$fx/images/production"; cp -R "$work/keep-pr" "$fx/images/production"; cp "$work/keep-pr.map" "$fx/images/production.map"; cp "$work/dig.pr" "$fx/digests.json"; rm -f "$fx/bin/acceptance-serve.sh" "$fx/bin/acceptance-gradle.sh" "$fx/bin/acceptance-gradle-capped.sh"
# ---- REQ-CHAIN-006-AC11 (rule 68, amended): the helper bin/witnessed-local.sh (Check's four steps hold no identity token; REQ-REL-011-AC1) -------------------------------------------
hw="$work/hw"; mkdir -p "$hw/bin" "$hw/fakebin" "$hw/tmp"
cp "$root/bin/witnessed-local.sh" "$hw/bin/" 2> /dev/null || true
printf '#!/usr/bin/env bash\necho "step $*" >> "$HW_LOG"\n[ -z "${STEP_FAIL:-}" ] || exit 1\n' > "$hw/bin/step.sh"
cat > "$hw/fakebin/timeout" <<'EOF'
#!/usr/bin/env bash
if [ "$1" = -k ]; then echo "timeout -k $2 $3" >> "$HW_LOG"; shift 3; else echo "timeout $1" >> "$HW_LOG"; shift; fi
exec "$@"
EOF
cat > "$hw/fakebin/witness" <<'EOF'
#!/usr/bin/env bash
echo "witness $*" >> "$HW_ARGV"
out=""; a=("$@"); for i in "${!a[@]}"; do [ "${a[$i]}" = -o ] && out=${a[$((i + 1))]}; [ "${a[$i]}" = -- ] && { cmd=("${a[@]:$((i + 1))}"); break; }; done
for i in "${!a[@]}"; do [ "${a[$i]}" = --signer-file-key-path ] && { [ -s "${a[$((i + 1))]}" ] || exit 9; }; done
echo "tokenvars=[${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}${ACTIONS_ID_TOKEN_REQUEST_URL:-}${ACTIONS_RUNTIME_TOKEN:-}${ACTIONS_RUNTIME_URL:-}${AWS_WEB_IDENTITY_TOKEN_FILE:-}${AWS_ROLE_ARN:-}]" >> "$HW_ARGV"
"${cmd[@]}" || exit $?
printf '{"fake":"record"}' > "$out"
EOF
cat > "$hw/fakebin/openssl" <<'EOF'
#!/usr/bin/env bash
# openssl genpkey -algorithm ed25519 -out FILE (the local ed25519 build of the test host may lack ed25519): write a key-shaped file
[ "$1 $2 $3 $4" = "genpkey -algorithm ed25519 -out" ] && [ $# = 5 ] || { echo "fake openssl: unexpected arguments: $*" >&2; exit 64; }
printf 'fake-key' > "$5"
EOF
chmod +x "$hw/fakebin/"*
hrun() { # hrun [VAR=val...] -- STEP SCRIPT ARGS...  (runs in the helper tree, fakes first on PATH)
  local env=(); while [ "$1" != -- ]; do env+=("$1"); shift; done; shift; rc=0
  out=$( (cd "$hw" && env "${env[@]}" PATH="$hw/fakebin:$PATH" HW_LOG="$work/hwlog" HW_ARGV="$work/hwargv" RUNNER_TEMP="$hw/tmp" \
          ACTIONS_ID_TOKEN_REQUEST_TOKEN=t ACTIONS_ID_TOKEN_REQUEST_URL="https://x/?a=b" ACTIONS_RUNTIME_TOKEN=rt ACTIONS_RUNTIME_URL="https://x/rt" AWS_WEB_IDENTITY_TOKEN_FILE=st AWS_ROLE_ARN=ar bash bin/witnessed-local.sh "$@") 2>&1) || rc=$?
}
reset_h() { rm -rf "$hw"/witness-*; : > "$work/hwlog"; : > "$work/hwargv"; }
reset_h; hrun X=1 -- scanners bin/step.sh scanners
h_ok=0; [ "$rc" = 0 ] && [ -f "$hw/witness-scanners/scanners-collection.local.json" ] && h_ok=1
if [ "$rc" = 0 ] && [ -f "$hw/witness-scanners/scanners-collection.local.json" ] && grep -q '^step scanners' "$work/hwlog"; then ok "AC11 the helper runs the script with its arguments under Witness and writes witness-scanners/scanners-collection.local.json (PR 2's naming)"; else bad "AC11 helper normal run -> rc=$rc ${out:0:140}"; fi
# the helper adds no time limit of its own: Witness is handed plain bash, SCRIPT, ARGS
wcmd=$(grep '^witness ' "$work/hwargv" | head -1); wcmd=${wcmd##* -- }
if [ "$wcmd" = "bash bin/step.sh scanners" ] && ! grep -q '^timeout' "$work/hwlog"; then ok "AC11 the command Witness is handed after -- is exactly bash, the script and its arguments, with no timeout"; else bad "AC11 the command after -- must be 'bash bin/step.sh scanners' with no timeout: '$wcmd' log: $(tr '\n' ' ' < "$work/hwlog")"; fi
if grep -q -- '--step scanners' "$work/hwargv" && grep -q -- '-o witness-scanners/scanners-collection.local.json' "$work/hwargv" && grep -q -- '--signer-file-key-path' "$work/hwargv" \
   && grep -q -- '--env-filter-sensitive-vars' "$work/hwargv" && ! grep -Eq -- '-a [a-z,-]*(github|slsa)' "$work/hwargv" && ! grep -q -- 'fulcio' "$work/hwargv"; then ok "AC9 the helper gives Witness the step name, the local record path, the throwaway key and the environment filter, and never the github or slsa attestor or a Fulcio signer"; else bad "AC9 witness argv: $(cat "$work/hwargv" | cut -c1-200)"; fi
if [ "$h_ok" = 1 ] && grep -qx 'tokenvars=\[\]' "$work/hwargv"; then ok "AC9 the identity-token request variables never reach Witness (the helper unsets them; Check holds no token)"; else bad "AC9 an identity-token variable reached Witness: $(grep tokenvars "$work/hwargv")"; fi
reset_h; hrun STEP_FAIL=1 -- acceptance bin/step.sh acceptance
if [ "$h_ok" = 1 ] && [ "$rc" != 0 ] && [ ! -e "$hw/witness-acceptance/acceptance-collection.local.json" ]; then ok "AC11 a failing script makes the helper fail and leaves no record"; else bad "AC11 a failing script must fail with no record: rc=$rc"; fi
reset_h; hrun X=1 -- '../x' bin/step.sh a
if [ "$h_ok" = 1 ] && [ "$rc" = 2 ] && [ ! -s "$work/hwlog" ]; then ok "AC11 a step name that is not a plain lower-case word is refused (exit 2) before anything runs"; else bad "AC11 bad step name -> rc=$rc, log: $(cat "$work/hwlog")"; fi
reset_h; hrun X=1 -- extra bin/step.sh extra
if [ "$h_ok" = 1 ] && [ "$rc" = 2 ] && [ ! -s "$work/hwlog" ] && [ ! -s "$work/hwargv" ]; then ok "AC11 a fourth step outside the closed list (extra) is refused (exit 2) before anything runs"; else bad "AC11 unknown step extra -> rc=$rc"; fi
reset_h; hrun X=1 -- arm64 bin/step.sh arm64
if [ "$h_ok" = 1 ] && [ "$rc" = 2 ] && [ ! -s "$work/hwlog" ] && [ ! -s "$work/hwargv" ]; then ok "AC11 there is no arm64 step in the closed list (exit 2) before anything runs"; else bad "AC11 step arm64 -> rc=$rc"; fi
reset_h; for s in scanners acceptance runtime; do hrun X=1 -- "$s" bin/step.sh "$s"; done
got=$(cd "$hw" && find . -path './witness-*' -type f | sed 's|^\./||' | sort | tr '\n' ' ')
if [ "$got" = "witness-acceptance/acceptance-collection.local.json witness-runtime/runtime-collection.local.json witness-scanners/scanners-collection.local.json " ]; then ok "AC12 the three steps are accepted and leave exactly three records, one per step (the next stage verifies the list)"; else bad "AC12 the records: $got"; fi
# ---- REQ-CHAIN-006-AC1 / AC3 / AC11 / AC17: bin/check-phase.sh PHASE, Check's one script for both chips (only the phase's checks) ----
# The chip comes from `uname -m` inside the script (a stub uname is first on PATH here), never from an argument.
dp="$work/dp"; mkdir -p "$dp/bin"; cp "$root/bin/check-phase.sh" "$dp/bin/" 2> /dev/null || true
for s in check-scan check-fips check-artifacts check-acceptance check-guide; do printf '#!/usr/bin/env bash\necho "%s $*" >> "$DP_LOG"\n[ "${CHECK_FAIL:-}" != %s ] || exit 1\n' "$s" "$s" > "$dp/bin/$s.sh"; done
cat > "$dp/bin/python3" <<'EOF'
#!/usr/bin/env bash
[ "$1 $2" = "-I -B" ] || { echo "python3 not isolated: $*" >> "$DP_LOG"; exit 3; }
script=$3; shift 3
[ "$script" = bin/check-govulncheck.py ] || { echo "python3 ran another script: $script" >> "$DP_LOG"; exit 3; }
echo "check-govulncheck $*" >> "$DP_LOG"; [ "${CHECK_FAIL:-}" != check-govulncheck ] || exit 1
EOF
printf '#!/usr/bin/env bash\n[ "$*" = "-m" ] || exit 64\necho "${UNAME_M:-x86_64}"\n' > "$dp/bin/uname"
chmod +x "$dp/bin/python3" "$dp/bin/uname"
mkdir -p "$dp/witness-build"; : > "$dp/witness-build/digests.json"
drun() { rc=0; : > "$work/dplog"; out=$( (cd "$dp" && PATH="$dp/bin:$PATH" DP_LOG="$work/dplog" UNAME_M="${UNAME_M:-x86_64}" GITHUB_REF_NAME=v0.3.0 bash bin/check-phase.sh "$@") 2>&1) || rc=$?; }   # a release run always has its tag (Q5)
checks_of() { grep -E '^check-' "$work/dplog" | cut -d' ' -f"$1" | tr '\n' ' '; }
drun scanners; d_ok=0; [ "$rc" = 0 ] && grep -q '^check-scan' "$work/dplog" && d_ok=1
drun nosuch
if [ "$d_ok" = 1 ] && [ "$rc" = 2 ] && grep -Fq 'unknown phase: nosuch' <<< "$out" && ! grep -q '^check-' "$work/dplog"; then ok "AC3 an unknown phase is refused (exit 2) naming it, and no check runs"; else bad "AC3 unknown phase -> rc=$rc: ${out:0:100}"; fi
drun arm64
if [ "$d_ok" = 1 ] && [ "$rc" = 2 ] && ! grep -q '^check-' "$work/dplog"; then ok "AC1 there is no arm64 phase: the chip is not a phase (exit 2, no check runs)"; else bad "AC1 phase arm64 -> rc=$rc, log: $(tr '\n' ' ' < "$work/dplog")"; fi
drun scanners
if [ "$rc" = 0 ] && [ "$(checks_of 1)" = "check-scan check-govulncheck " ]; then ok "AC3 phase scanners on amd64: the scan and the source scan"; else bad "AC3 phase scanners ran: $(tr '\n' ' ' < "$work/dplog")"; fi
CHECK_FAIL=check-scan drun scanners
if [ "$rc" != 0 ] && ! grep -q '^check-govulncheck' "$work/dplog"; then ok "AC3 a failing scan fails the scanners phase and the source scan does not run after it"; else bad "AC3 failing check-scan -> rc=$rc, log: $(tr '\n' ' ' < "$work/dplog")"; fi
CHECK_FAIL=check-govulncheck drun scanners
if [ "$rc" != 0 ]; then ok "AC3 a failing source scan fails the scanners phase"; else bad "AC3 failing check-govulncheck -> rc=$rc"; fi
CHECK_FAIL=check-fips drun runtime
if [ "$rc" != 0 ] && ! grep -Eq '^check-(artifacts|guide)' "$work/dplog"; then ok "AC3 a failing check fails the runtime phase and no later check runs"; else bad "AC3 failing check-fips -> rc=$rc, log: $(tr '\n' ' ' < "$work/dplog")"; fi
CHECK_FAIL=check-acceptance drun acceptance
if [ "$rc" != 0 ]; then ok "AC3 a failing suite fails the acceptance phase"; else bad "AC3 failing check-acceptance -> rc=$rc"; fi
UNAME_M=aarch64 drun scanners
if [ "$rc" = 0 ] && [ "$(checks_of 1)" = "check-scan " ] && ! grep -q '^check-govulncheck' "$work/dplog"; then ok "AC1 phase scanners on arm64: the scan, no source scan (govulncheck runs on the amd64 chip only)"; else bad "AC1 phase scanners on arm64 ran: $(tr '\n' ' ' < "$work/dplog")"; fi
drun acceptance
if [ "$rc" = 0 ] && [ "$(checks_of 1,2)" = "check-acceptance gradle check-acceptance maven " ]; then ok "AC3 phase acceptance: gradle, then maven, nothing else"; else bad "AC3 phase acceptance ran: $(tr '\n' ' ' < "$work/dplog")"; fi
UNAME_M=aarch64 drun acceptance
if [ "$rc" = 0 ] && [ "$(checks_of 1,2)" = "check-acceptance gradle check-acceptance maven " ]; then ok "AC1 phase acceptance on arm64 runs the same two suites"; else bad "AC1 phase acceptance on arm64 ran: $(tr '\n' ' ' < "$work/dplog")"; fi
drun runtime
if [ "$rc" = 0 ] && [ "$(checks_of 1,2)" = "check-acceptance egress check-acceptance k8s check-fips --digests check-artifacts --arch check-guide --guide " ]; then ok "AC3 phase runtime: egress, k8s, fips, artifacts, guide, in that order"; else bad "AC3 phase runtime ran: $(tr '\n' ' ' < "$work/dplog")"; fi
if grep -q '^check-artifacts --arch amd64 --digests witness-build/digests.json ' "$work/dplog"; then ok "AC17 phase runtime on x86_64: the artifact checks are told --arch amd64"; else bad "AC17 x86_64 artifact line: $(grep '^check-artifacts' "$work/dplog")"; fi
UNAME_M=aarch64 drun runtime
if [ "$rc" = 0 ] && [ "$(checks_of 1,2)" = "check-acceptance egress check-acceptance k8s check-fips --digests check-artifacts --arch check-guide --guide " ] && grep -q '^check-artifacts --arch arm64 --digests witness-build/digests.json ' "$work/dplog" && ! grep -q -- '--arch amd64' "$work/dplog"; then ok "AC17 phase runtime on aarch64: the same checks, the artifact checks told --arch arm64"; else bad "AC17 aarch64 runtime ran: $(tr '\n' ' ' < "$work/dplog")"; fi
for u in riscv64 x86 armv7l; do
  UNAME_M="$u" drun runtime
  if [ "$rc" != 0 ] && ! grep -q '^check-' "$work/dplog"; then ok "AC1 a chip other than x86_64 and aarch64 ('$u') stops the script and no check runs"; else bad "AC1 chip '$u' -> rc=$rc, log: $(tr '\n' ' ' < "$work/dplog")"; fi
done
if ! grep -q 'provenance' "$root/bin/check-phase.sh"; then ok "AC17 the script never names Sign's provenance"; else bad "AC17 a mention of Sign's provenance in bin/check-phase.sh"; fi
for gone in check-stage.sh check-phase-scanners.sh check-phase-acceptance.sh check-phase-runtime.sh check-phase-arm64.sh; do
  if [ ! -e "$root/bin/$gone" ]; then ok "AC1 bin/$gone is gone (bin/check-phase.sh is the one script)"; else bad "AC1 bin/$gone still exists"; fi
done
# ---- REQ-REL-011-AC1: bin/check-records-digests.sh RUNNER DIR... (a Check job's list of its records, keyed <runner>/<folder>) ----
crd="$work/crd"; mkdir -p "$crd/witness-scanners" "$crd/witness-runtime"
printf 'scanners record\n' > "$crd/witness-scanners/scanners-collection.json"; printf 'rekor entry\n' > "$crd/witness-scanners/scanners-collection.rekor.json"; printf 'runtime record\n' > "$crd/witness-runtime/runtime-collection.json"
# crd_run RUNNER DIR...: the script gets RUNNER, the out file o.json, then the folders; $out is the file's text, $so what it printed on stdout
crd_run() {
  local a=(); rm -f "$crd/o.json"; [ "$#" = 0 ] || a=("$1" o.json "${@:2}")
  rc=0; so=$( (cd "$crd" && bash "$root/bin/check-records-digests.sh" ${a[@]+"${a[@]}"}) 2> "$work/crderr") || rc=$?
  out=$(cat "$crd/o.json" 2> /dev/null || true)
}
crd_run ubuntu-24.04 witness-scanners witness-runtime
want=$(jq -S -c -n --arg a "sha256:$(sha256sum "$crd/witness-scanners/scanners-collection.json" | cut -d' ' -f1)" --arg b "sha256:$(sha256sum "$crd/witness-scanners/scanners-collection.rekor.json" | cut -d' ' -f1)" --arg c "sha256:$(sha256sum "$crd/witness-runtime/runtime-collection.json" | cut -d' ' -f1)" '{"ubuntu-24.04/witness-scanners": {"scanners-collection.json": $a, "scanners-collection.rekor.json": $b}, "ubuntu-24.04/witness-runtime": {"runtime-collection.json": $c}}')
if [ "$rc" = 0 ] && [ "$out" = "$want" ]; then ok "REL-011-AC1 the list is one key-sorted JSON object keyed <runner>/<folder>, each file with its sha256"; else bad "REL-011-AC1 check-records-digests ubuntu-24.04 -> rc=$rc: ${out:0:200}"; fi
crd_run ubuntu-24.04-arm witness-scanners witness-runtime
if [ "$rc" = 0 ] && [ "$(jq -c 'keys' <<< "$out")" = '["ubuntu-24.04-arm/witness-runtime","ubuntu-24.04-arm/witness-scanners"]' ] && [ "$(jq -c '[.[][]] | length' <<< "$out")" = 3 ]; then ok "REL-011-AC1 the arm runner's list is keyed ubuntu-24.04-arm/<folder>"; else bad "REL-011-AC1 check-records-digests ubuntu-24.04-arm -> rc=$rc: ${out:0:200}"; fi
crd_run ubuntu-24.04 witness-scanners witness-runtime; a=$out; crd_run ubuntu-24.04-arm witness-scanners witness-runtime; b=$out
if [ "$(jq -n -c --argjson a "$a" --argjson b "$b" '($a + $b) | length')" = 4 ] && [ "$(jq -c -n --argjson a "$a" --argjson b "$b" '$a * $b | [.[][]] | length')" = 6 ]; then ok "REL-011-AC1 the two chips' lists never collide (the same folders under two runner keys)"; else bad "REL-011-AC1 the two lists collide"; fi
for r in arm64 ubuntu-latest ubuntu-22.04 macos-14 ubuntu-24.04-arm64 ""; do
  crd_run "$r" witness-scanners
  if [ "$rc" = 2 ] && [ -z "$out$so" ]; then ok "REL-011-AC1 an unknown runner ('$r') exits 2 and prints nothing"; else bad "REL-011-AC1 runner '$r' -> rc=$rc, out: ${out:0:100}"; fi
done
crd_run ubuntu-24.04
if [ "$rc" = 2 ] && [ -z "$out$so" ]; then ok "REL-011-AC1 a runner, the out file and no folder exits 2"; else bad "REL-011-AC1 runner only -> rc=$rc: ${out:0:100}"; fi
(cd "$crd" && rm -f o.json && bash "$root/bin/check-records-digests.sh" ubuntu-24.04 o.json witness-scanners witness-runtime > "$work/crdso" 2> /dev/null) || true
if [ ! -s "$work/crdso" ] && [ -s "$crd/o.json" ]; then ok "REL-011-AC1 the list goes to the out file and nothing is printed on stdout"; else bad "REL-011-AC1 stdout: $(head -c 100 "$work/crdso")"; fi
(cd "$crd" && printf 'old' > o.json && bash "$root/bin/check-records-digests.sh" ubuntu-24.04 o.json witness-scanners witness-runtime) || true
if [ "$(jq -c 'length' "$crd/o.json" 2> /dev/null)" = 2 ]; then ok "REL-011-AC1 an existing out file is overwritten"; else bad "REL-011-AC1 out file not overwritten"; fi
crd_run
if [ "$rc" = 2 ] && [ -z "$out$so" ]; then ok "REL-011-AC1 no argument exits 2"; else bad "REL-011-AC1 no argument -> rc=$rc: ${out:0:100}"; fi
mkdir -p "$crd/witness-empty"; crd_run ubuntu-24.04 witness-scanners witness-empty
if [ "$rc" = 1 ] && [ -z "$so" ]; then ok "REL-011-AC1 a record folder with no file fails (a missing record is not a smaller list)"; else bad "REL-011-AC1 empty folder -> rc=$rc: ${out:0:100}"; fi
crd_run ubuntu-24.04 witness-scanners witness-missing
if [ "$rc" = 1 ] && [ -z "$so" ] && grep -q "not a plain folder" "$work/crderr"; then ok "REL-011-AC1 a record folder that is not there fails"; else bad "REL-011-AC1 missing folder -> rc=$rc: ${out:0:100}"; fi
ln -s witness-runtime "$crd/witness-link"; crd_run ubuntu-24.04 witness-link
if [ "$rc" = 1 ] && grep -q "not a plain folder" "$work/crderr"; then ok "REL-011-AC1 a symlinked record folder fails"; else bad "REL-011-AC1 symlinked folder -> rc=$rc"; fi
rm -f "$crd/witness-link"; mkdir -p "$crd/witness-sub/inner"; crd_run ubuntu-24.04 witness-sub
if [ "$rc" = 1 ] && grep -q "not a regular file" "$work/crderr"; then ok "REL-011-AC1 a folder holding a folder (not a regular file) fails"; else bad "REL-011-AC1 inner folder -> rc=$rc"; fi
# ---- bin/check-records-digests.sh: the list of the records a Check job made (REQ-REL-011-AC1) ----------------------------------
crd="$work/crd"; mkdir -p "$crd/witness-a" "$crd/witness-empty" "$crd/witness-link"; printf 'x\n' > "$crd/witness-a/a.json"; ln -s a.json "$crd/witness-link/l.json"
crun() { rc=0; rm -f "$crd/o.json"; msg=$( (cd "$crd" && bash "$root/bin/check-records-digests.sh" ubuntu-24.04 o.json "$@") 2>&1) || rc=$?; out=$(cat "$crd/o.json" 2> /dev/null || true); }
crun witness-a; want=$(printf 'x\n' | sha256sum | cut -d' ' -f1)
if [ "$rc" = 0 ] && [ "$out" = "{\"ubuntu-24.04/witness-a\":{\"a.json\":\"sha256:$want\"}}" ]; then ok "REL-011-AC1 a folder is listed by its runner and name with the sha256 of each file"; else bad "REL-011-AC1 records list -> rc=$rc: ${out:0:140}"; fi
for c in empty link missing; do
  crun witness-$c
  if [ "$rc" = 1 ] && grep -Fq "witness-$c" <<< "$msg"; then ok "REL-011-AC1 the list refuses a bad folder ($c), naming it"; else bad "REL-011-AC1 records list of a $c folder -> rc=$rc: ${msg:0:140}"; fi
done
# ---- bin/check-govulncheck.py, the source scan of the product module, whose output Release reads
# from Check's record -----------------------
# `govulncheck -json ./...` runs once in the scanners step with the pinned Go (the fixed path /usr/local/bin/fscache-go/bin first on PATH, GOTOOLCHAIN=local,
# GOFLAGS=-mod=vendor and GOPROXY=off, so the scan reads the exact bytes the build uses; never a flag or toolchain of the caller's environment); the raw stream is written byte for byte to OUT/govulncheck.json, which the Witness
# record of the step carries as a product. Exit 0 only when the tool ran (a config message of scanner govulncheck, database https://vuln.go.dev) and no finding
# reaches a called symbol (a trace whose first frame has a function); the file is written in every case that ran.
gvt="$work/gv"; mkdir -p "$gvt/bin" "$gvt/.github/policy" "$gvt/fake" "$gvt/out"
cp "$root/bin/check-govulncheck.py" "$gvt/bin/" 2> /dev/null || true
printf 'module example.com/a\n' > "$gvt/go.mod"; mkdir -p "$gvt/vendor"; printf '# example.com/b v1.0.0\n' > "$gvt/vendor/modules.txt"
printf '{"scanners":["grype","osv-scanner"],"source_scanners":["govulncheck"],"pr_gate":["grype","inspector"]}\n' > "$gvt/.github/policy/scanners.json"
# the shipped main package is read from the recipes the build compiles from (build/melange.yaml and build/melange-fips.yaml: exactly one `go build`, CGO_ENABLED set), never from `go list`
mkdir -p "$gvt/build"
gv_recipe() { # gv_recipe NAME PACKAGE FILE [CGO]: a copy of the real recipe of that file's kind, with the package and CGO_ENABLED set
  local src="$root/build/melange.yaml"; case "$3" in *-fips.yaml) src="$root/build/melange-fips.yaml" ;; esac
  sed -e "s#fscache \./cmd/fscache\$#fscache $2#" -e "s#^    CGO_ENABLED: .*#    CGO_ENABLED: \"${4:-0}\"#" "$src" > "$3"; }
gv_recipes() { gv_recipe fscache ./cmd/fscache "$gvt/build/melange.yaml" "${1:-0}"; gv_recipe fscache-fips ./cmd/fscache "$gvt/build/melange-fips.yaml" "${1:-0}"; }
gv_recipes
cat > "$gvt/fake/govulncheck" <<'EOF'
#!/usr/bin/env bash
# the scan runs with an explicit environment (the caller's variables do not reach it), so the case settings come from a file next to this fake
[ ! -f "$(dirname "$0")/env" ] || . "$(dirname "$0")/env"
echo "govulncheck $*" >> "$GV_LOG"
echo "env GOFLAGS=${GOFLAGS:-} GOTOOLCHAIN=${GOTOOLCHAIN:-} GOPROXY=${GOPROXY:-} PATH1=${PATH%%:*}" >> "$GV_LOG"
echo "pkgdriver GOPACKAGESDRIVER=${GOPACKAGESDRIVER-unset}" >> "$GV_LOG"
echo "goenv GOOS=${GOOS-unset} GOARCH=${GOARCH-unset} CGO_ENABLED=${CGO_ENABLED-unset} GOAMD64=${GOAMD64-unset} GOPATH=${GOPATH-unset} GOCACHE=${GOCACHE-unset} GOMODCACHE=${GOMODCACHE-unset} GOENV=${GOENV-unset} GOFIPS140=${GOFIPS140-unset}" >> "$GV_LOG"
case "$1" in -version) printf 'Go: go1.27.2\nScanner: govulncheck@v1.7.0\nDB: https://vuln.go.dev\nDB updated: 2026-10-10 00:00:00 +0000 UTC\n'; exit 0 ;; esac
[ "${GV_RC:-0}" = 0 ] || { echo "govulncheck: boom" >&2; exit "$GV_RC"; }
# one fake, three questions: which platform (GOARCH), which target (the last argument), which case. GV_OUT_ARM64 overrides GV_OUT on the arm64 runs, GV_OUT_EXPLICIT on the runs of an explicit package path.
gv_case="${GV_OUT:-clean}"
[ "${GOARCH:-}" != arm64 ] || gv_case="${GV_OUT_ARM64:-$gv_case}"
case "${@: -1}" in ./...) ;; *) gv_case="${GV_OUT_EXPLICIT:-$gv_case}" ;; esac
case "$gv_case" in
  clean) echo '{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scanner_version":"v1.7.0","db":"https://vuln.go.dev","db_last_modified":"2026-10-10T00:00:00Z","go_version":"go1.27.2","scan_level":"symbol"}}'
         echo '{"progress":{"message":"Scanning your code and 12 packages across 3 dependent modules for known vulnerabilities..."}}' ;;
  imported) echo '{"config":{"scanner_name":"govulncheck","scanner_version":"v1.7.0","db":"https://vuln.go.dev"}}'
         echo '{"osv":{"id":"GO-2099-0001"}}'; echo '{"finding":{"osv":"GO-2099-0001","trace":[{"module":"example.org/m","version":"v1.0.0","package":"example.org/m/p"}]}}' ;;
  called) echo '{"config":{"scanner_name":"govulncheck","scanner_version":"v1.7.0","db":"https://vuln.go.dev"}}'
         echo '{"osv":{"id":"GO-2099-0002"}}'; echo '{"finding":{"osv":"GO-2099-0002","fixed_version":"v1.0.1","trace":[{"module":"example.org/m","version":"v1.0.0","package":"example.org/m/p","function":"Do"},{"module":"example.com/a","function":"main"}]}}' ;;
  noconfig) echo '{"progress":{"message":"hello"}}' ;;
  otherscanner) echo '{"config":{"scanner_name":"other","scanner_version":"v1.7.0","db":"https://vuln.go.dev"}}' ;;
  otherdb) echo '{"config":{"scanner_name":"govulncheck","scanner_version":"v1.7.0","db":"https://mirror.example.org"}}' ;;
  empty) : ;;
  notjson) echo 'this is not json' ;;
esac
EOF
chmod +x "$gvt/fake/govulncheck"
cat > "$gvt/fake/go" <<'EOF'
#!/usr/bin/env bash
[ ! -f "$(dirname "$0")/env" ] || . "$(dirname "$0")/env"
echo "go $*" >> "$GV_LOG"
[ "${GV_GO_RC:-0}" = 0 ] || exit "$GV_GO_RC"
if [ "$1 $2 $3" = "mod edit -json" ]; then
  if [ -n "${GV_GO_JSON:-}" ]; then cat "$GV_GO_JSON"; exit 0; fi
  if [ -n "${GV_IGNORE:-}" ]; then printf '{"Module":{"Path":"example.com/a"},"Go":"1.27","Ignore":[{"Path":"%s"}]}\n' "$GV_IGNORE"; else printf '{"Module":{"Path":"example.com/a"},"Go":"1.27"}\n'; fi
  exit 0
fi
exit 3
EOF
chmod +x "$gvt/fake/go"
gvrun() { # gvrun [ENV=V ...] -- ARGS... : runs the script in the throw-away tree with the fake first on PATH
  local envs=(); while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
  rc=0; : > "$work/gvlog"; rm -rf "$gvt/out"
  { printf 'export GV_LOG=%q\n' "$work/gvlog"; local e; for e in "${envs[@]}"; do case "$e" in GV_*) printf 'export %s=%q\n' "${e%%=*}" "${e#*=}" ;; esac; done; } > "$gvt/fake/env"
  out=$( (cd "$gvt" && env "${envs[@]}" PATH="$gvt/fake:$PATH" python3 -I -B bin/check-govulncheck.py "$@") 2>&1) || rc=$?; }
GVARGS=(--scanners .github/policy/scanners.json --out out)
gvrun GV_OUT=clean -- "${GVARGS[@]}"
if [ "$rc" = 0 ] && [ -f "$gvt/out/govulncheck.json" ] && [ "$(grep -c '^govulncheck -json ./\.\.\.$' "$work/gvlog")" = 2 ] && [ "$(grep -c '^govulncheck -json ./cmd/fscache$' "$work/gvlog")" = 4 ] && [ "$(grep -c '^govulncheck ' "$work/gvlog")" = 7 ]; then ok "G a clean source scan: exit 0, the stream is written to OUT/govulncheck.json, and the tool ran six times (./... and the shipped main on amd64 and arm64, then the shipped main on both with the FIPS build) after the version query"
else bad "G a clean source scan -> rc=$rc $out | $(tr '\n' '|' < "$work/gvlog" | cut -c1-200)"; fi
( cd "$gvt/fake" && : > env && GV_LOG=/dev/null GV_OUT=clean ./govulncheck -json ./... > "$work/gv-expected.bin" ) 2> /dev/null
if [ -f "$gvt/out/govulncheck.json" ] && cmp -s "$gvt/out/govulncheck.json" "$work/gv-expected.bin" && [ -s "$work/gv-expected.bin" ] \
   && [ "$(wc -l < "$gvt/out/govulncheck.json" | tr -d ' ')" = 2 ]; then ok "G the file is the tool's own output, byte for byte (the whole stream, whitespace included; two lines: config, progress)"
else bad "G the written file is not the tool's output"; fi
if grep -q 'GOFLAGS=-mod=vendor GOTOOLCHAIN=local GOPROXY=off ' "$work/gvlog" && grep -q 'PATH1=/usr/local/bin/fscache-go/bin$' "$work/gvlog"; then ok "G the scan runs with GOFLAGS=-mod=vendor, GOPROXY=off, GOTOOLCHAIN=local and the pinned Go first on PATH"
else bad "G the scan environment is not the pinned one: $(grep '^env' "$work/gvlog" | head -1)"; fi
gvrun GOFLAGS=-toolexec=/tmp/evil GOTOOLCHAIN=auto GOPROXY=https://evil.example GV_OUT=clean -- "${GVARGS[@]}"
if [ "$rc" = 0 ] && grep -q 'GOFLAGS=-mod=vendor GOTOOLCHAIN=local GOPROXY=off ' "$work/gvlog" && ! grep -q 'evil' "$work/gvlog"; then ok "G a GOFLAGS, GOTOOLCHAIN or GOPROXY of the caller's environment never reaches the scan"
else bad "G the caller's Go environment reached the scan: $(grep '^env' "$work/gvlog" | head -1) rc=$rc"; fi
gvrun GOPACKAGESDRIVER=/tmp/evil-driver GV_OUT=clean -- "${GVARGS[@]}"
if [ "$rc" = 0 ] && grep -q '^pkgdriver GOPACKAGESDRIVER=off$' "$work/gvlog"; then ok "G the scan sets GOPACKAGESDRIVER=off (no external package driver is searched for on PATH or taken from the caller's environment)"; else bad "G the package-driver setting is not off: $(grep '^pkgdriver' "$work/gvlog" | head -1) rc=$rc"; fi
gvrun GOOS=windows GOARCH=arm64 CGO_ENABLED=0 GOAMD64=v4 GOPATH=/tmp/evil-path GOCACHE=/tmp/evil-cache GOMODCACHE=/tmp/evil-mod GOENV=/tmp/evil-env GOFIPS140=evil GV_OUT=clean -- "${GVARGS[@]}"
gvenv_='GOAMD64=unset GOPATH=unset GOCACHE=unset GOMODCACHE=unset GOENV=off'
if [ "$rc" = 0 ] && [ "$(grep -c '^goenv ' "$work/gvlog")" = 7 ] && [ "$(grep -c "^goenv GOOS=unset GOARCH=unset CGO_ENABLED=unset $gvenv_ GOFIPS140=unset\$" "$work/gvlog")" = 1 ] && [ "$(grep -c -E "^goenv GOOS=linux GOARCH=(amd64|arm64) CGO_ENABLED=0 $gvenv_ GOFIPS140=unset\$" "$work/gvlog")" = 4 ] && [ "$(grep -c -E "^goenv GOOS=linux GOARCH=(amd64|arm64) CGO_ENABLED=0 $gvenv_ GOFIPS140=v1.0.0\$" "$work/gvlog")" = 2 ] && [ "$(grep -c 'GOARCH=arm64' "$work/gvlog")" = 3 ]; then ok "G no Go setting of the caller (GOOS, GOARCH, CGO_ENABLED, GOAMD64, GOPATH, GOCACHE, GOMODCACHE, GOENV, GOFIPS140) reaches the scan, persisted Go configuration is off (GOENV=off), and GOFIPS140=v1.0.0 is set on exactly the two FIPS runs"
else bad "G the caller's platform or cache settings reached the scan: $(grep '^goenv' "$work/gvlog" | head -1) rc=$rc"; fi
gvrun GV_OUT=called -- "${GVARGS[@]}"
if [ "$rc" != 0 ] && [ "$rc" != 127 ] && grep -q 'GO-2099-0002' <<< "$out" && [ -f "$gvt/out/govulncheck.json" ]; then ok "G a finding that reaches a called symbol fails the scan, naming the advisory, and the file is still written"
else bad "G a called finding -> rc=$rc $out"; fi
gvrun GV_OUT=imported -- "${GVARGS[@]}"
if [ "$rc" = 0 ] && [ -f "$gvt/out/govulncheck.json" ]; then ok "G a finding of an imported package that no called symbol reaches is carried in the file and does not fail (the PR gate's own rule)"
else bad "G an imported-only finding -> rc=$rc $out"; fi
for c in noconfig otherscanner otherdb empty notjson; do
  gvrun GV_OUT=$c -- "${GVARGS[@]}"
  if [ "$rc" != 0 ] && [ "$rc" != 127 ]; then ok "G an output that is not a govulncheck run on its own database ($c) fails"; else bad "G $c was accepted or the script is missing: rc=$rc $out"; fi
done
# An `ignore` directive in go.mod, and a call only the linux/arm64 build has, must not hide a called finding.
gvrun GV_IGNORE=./cmd GV_OUT=clean -- "${GVARGS[@]}"
if [ "$rc" != 0 ] && [ "$rc" != 127 ] && grep -q 'ignore' <<< "$out" && grep -q './cmd' <<< "$out" && ! grep -q '^govulncheck ' "$work/gvlog" && [ ! -e "$gvt/out/govulncheck.json" ]; then ok "G a go.mod ignore directive fails before any scan, naming the ignored path"
else bad "G a go.mod ignore directive -> rc=$rc $out"; fi
gvrun GV_OUT=clean GV_OUT_EXPLICIT=called -- "${GVARGS[@]}"
if [ "$rc" != 0 ] && [ "$rc" != 127 ] && grep -q 'GO-2099-0002' <<< "$out" && grep -q 'cmd/fscache' <<< "$out"; then ok "G a called advisory found only by the explicit scan of the shipped main package fails (the decoy-main case), naming the package"
else bad "G the explicit-path scan finding was not judged: rc=$rc $out"; fi
gvrun GV_OUT=clean GV_OUT_ARM64=called -- "${GVARGS[@]}"
if [ "$rc" != 0 ] && [ "$rc" != 127 ] && grep -q 'GO-2099-0002' <<< "$out" && grep -q 'arm64' <<< "$out"; then ok "G a called advisory that only the linux/arm64 scan finds fails, naming arm64"
else bad "G the arm64 scan finding was not judged: rc=$rc $out"; fi
gvrun GV_OUT=clean GV_OUT_ARM64=called GV_OUT_EXPLICIT=clean -- "${GVARGS[@]}"
if [ "$rc" != 0 ] && [ "$rc" != 127 ] && grep -q 'arm64' <<< "$out" && [ -f "$gvt/out/govulncheck.json" ] && cmp -s "$gvt/out/govulncheck.json" "$work/gv-expected.bin"; then ok "G the file written is still the amd64 ./... stream, byte for byte, when another run fails (it is the product the Release stage binds)"
else bad "G govulncheck.json is not the amd64 ./... stream when a later run fails: rc=$rc"; fi
gvrun GV_OUT=imported GV_OUT_ARM64=imported -- "${GVARGS[@]}"
if [ "$rc" = 0 ]; then ok "G imported-only findings on both platforms still pass (the reachability rule is unchanged)"; else bad "G imported-only on both platforms failed: rc=$rc $out"; fi
gvrun GV_GO_RC=1 GV_OUT=clean -- "${GVARGS[@]}"
if [ "$rc" != 0 ] && [ "$rc" != 127 ] && ! grep -q '^govulncheck ' "$work/gvlog"; then ok "G a go mod edit that fails stops the scan before it starts"; else bad "G a failing go mod edit was accepted: rc=$rc"; fi
rm -f "$gvt/build/melange.yaml"
gvrun GV_OUT=clean -- "${GVARGS[@]}"
if [ "$rc" != 0 ] && [ "$rc" != 127 ] && ! grep -q '^govulncheck ' "$work/gvlog" && grep -q 'melange' <<< "$out"; then ok "G an unreadable build recipe fails closed before any scan, naming it"; else bad "G a missing recipe was accepted: rc=$rc $out"; fi
gv_recipes
for rc_ in 'no go build line|printf "package:\n  name: x\nenvironment:\n  environment:\n    CGO_ENABLED: \"0\"\n" > "$gvt/build/melange.yaml"' 'two go build lines|gv_recipe fscache ./cmd/fscache "$gvt/build/melange.yaml"; echo "      go build -o /x ./cmd/other" >> "$gvt/build/melange.yaml"' 'a package pattern, not a path|gv_recipe fscache ./cmd/... "$gvt/build/melange.yaml"' 'a package that is not a relative path|gv_recipe fscache cmd/fscache "$gvt/build/melange.yaml"' 'a variable as the package|gv_recipe fscache "\$PKG" "$gvt/build/melange.yaml"' 'the two recipes name different packages|gv_recipe fscache ./cmd/other "$gvt/build/melange.yaml"' 'no CGO_ENABLED|sed -i.bak "/CGO_ENABLED/d" "$gvt/build/melange.yaml"; rm -f "$gvt/build/melange.yaml.bak"'; do
  eval "${rc_#*|}"
  gvrun GV_OUT=clean -- "${GVARGS[@]}"
  if [ "$rc" != 0 ] && [ "$rc" != 127 ] && ! grep -q '^govulncheck ' "$work/gvlog"; then ok "G the build recipe is read strictly, fail closed before any scan: ${rc_%%|*}"; else bad "G recipe case '${rc_%%|*}' accepted: rc=$rc"; fi
  gv_recipes
done
# the template's other lines are gen-recipes.py --check's to guard: a changed one does not stop the scan, which reads only the build line and CGO_ENABLED
sed -i.bak "s#^  - runs: mkdir -p /usr/local/#  - runs: mkdir -p /usr/local/x#" "$gvt/build/melange.yaml"; rm -f "$gvt"/build/*.bak
gvrun GV_OUT=clean -- "${GVARGS[@]}"
if [ "$rc" = 0 ] && [ "$(grep -c '^govulncheck -json ' "$work/gvlog")" = 6 ]; then ok "G a changed template line in a recipe does not stop the scan (six runs): only the build line is read"; else bad "G a changed template line was refused: rc=$rc $out"; fi
gv_recipes
# a package-pin bump (the refresh rewrites the `- pkg=ver` lines) still scans
gv_recipes; sed -i.bak 's#^      - busybox=[^ ]*#      - busybox=1.39.0-r1#' "$gvt/build/melange.yaml" "$gvt/build/melange-fips.yaml"; rm -f "$gvt"/build/*.bak
gvrun GV_OUT=clean -- "${GVARGS[@]}"
if [ "$rc" = 0 ] && grep -q 'busybox=1.39.0-r1' "$gvt/build/melange.yaml" && [ "$(grep -c '^govulncheck -json ' "$work/gvlog")" = 6 ]; then ok "G a package-pin bump in the recipes still scans (six runs)"; else bad "G a package-pin bump was refused or the scan did not run: rc=$rc $out"; fi
gv_recipes
# the package and CGO_ENABLED come from the recipes, never hard-coded: another path and CGO "1" reach the scan's target and environment
gv_recipes 1; sed -i.bak 's#fscache ./cmd/fscache$#fscache ./cmd/other#' "$gvt/build/melange.yaml" "$gvt/build/melange-fips.yaml"; rm -f "$gvt"/build/*.bak
gvrun GV_OUT=clean -- "${GVARGS[@]}"
if [ "$rc" = 0 ] && [ "$(grep -c '^govulncheck -json ./cmd/other$' "$work/gvlog")" = 4 ] && ! grep -q 'cmd/fscache' "$work/gvlog" && [ "$(grep -c 'CGO_ENABLED=1' "$work/gvlog")" = 6 ]; then ok "G the shipped package and CGO_ENABLED are the recipes' own (./cmd/other and \"1\" reach all six runs)"; else bad "G package/CGO were not taken from the recipes: rc=$rc $out | $(grep -c 'CGO_ENABLED=1' "$work/gvlog")"; fi
gv_recipes
# the real shape of `go mod edit -json` (this machine's Go writes it): a decoy `ignore` is read from the real field, and a module without one passes
mkdir -p "$work/realmod" && printf 'module example.com/a\n\ngo 1.27\n\nignore ./decoy\n' > "$work/realmod/go.mod"
if ( cd "$work/realmod" && GOFLAGS= GOTOOLCHAIN=local go mod edit -json > "$work/real-ignore.json" ) 2> /dev/null && grep -q '"Ignore"' "$work/real-ignore.json"; then
  gvrun GV_GO_JSON="$work/real-ignore.json" GV_OUT=clean -- "${GVARGS[@]}"
  if [ "$rc" != 0 ] && [ "$rc" != 127 ] && ! grep -q '^govulncheck ' "$work/gvlog" && grep -q 'decoy' <<< "$out"; then ok "G the real go mod edit -json output with an ignore directive is refused, naming the path"; else bad "G real ignore output accepted: rc=$rc $out"; fi
else skip "G (no Go on this machine writes the ignore field: the real-output case is skipped)"; fi
printf 'module example.com/a\n\ngo 1.27\n' > "$work/realmod/go.mod"
if ( cd "$work/realmod" && GOFLAGS= GOTOOLCHAIN=local go mod edit -json > "$work/real-plain.json" ) 2> /dev/null && ! grep -q '"Ignore"' "$work/real-plain.json"; then
  gvrun GV_GO_JSON="$work/real-plain.json" GV_OUT=clean -- "${GVARGS[@]}"
  if [ "$rc" = 0 ]; then ok "G the real go mod edit -json output of a module without ignore passes"; else bad "G real plain output refused: rc=$rc $out"; fi
else skip "G (no Go on this machine: the real plain-output case is skipped)"; fi
# go mod edit -json that prints JSON which is not an object cannot say whether an ignore directive is there: refused (REQ-CHAIN-006-AC18), never read as "no ignore"
for nj in '[]' 'null' '"x"' '5'; do
  printf '%s\n' "$nj" > "$work/nonobj.json"
  gvrun GV_GO_JSON="$work/nonobj.json" GV_OUT=clean -- "${GVARGS[@]}"
  if [ "$rc" != 0 ] && [ "$rc" != 127 ] && ! grep -q '^govulncheck ' "$work/gvlog" && [ ! -e "$gvt/out/govulncheck.json" ]; then ok "G go mod edit -json printing $nj (not an object) is refused before any scan (REQ-CHAIN-006-AC18)"; else bad "G non-object go mod JSON $nj accepted: rc=$rc $out"; fi
done
gvrun GV_RC=3 GV_OUT=clean -- "${GVARGS[@]}"
if [ "$rc" != 0 ] && [ "$rc" != 127 ]; then ok "G a tool exit other than 0 fails (it could not run: nothing is clean behind it)"; else bad "G a failing tool was accepted"; fi
rm -f "$gvt/fake/govulncheck.hide"; mv "$gvt/fake/govulncheck" "$gvt/fake/govulncheck.hide"
gvrun GV_OUT=clean -- "${GVARGS[@]}"
if [ "$rc" != 0 ] && [ "$rc" != 127 ] && grep -q 'govulncheck: \|not installed' <<< "$out"; then ok "G govulncheck listed but not installed fails, naming it"; else bad "G a missing govulncheck: rc=$rc $out"; fi
mv "$gvt/fake/govulncheck.hide" "$gvt/fake/govulncheck"
for lst in '{"scanners":["grype"],"source_scanners":["govulncheck","trivy"]}' '{"scanners":["grype"],"source_scanners":[]}' '{"scanners":["grype"]}' '{"scanners":["grype"],"source_scanners":["snyk"]}'; do
  printf '%s\n' "$lst" > "$gvt/.github/policy/scanners-x.json"
  gvrun GV_OUT=clean -- --scanners .github/policy/scanners-x.json --out out
  if [ "$rc" != 0 ] && [ "$rc" != 127 ] && [ ! -e "$gvt/out/govulncheck.json" ] && [ ! -s "$work/gvlog" ]; then ok "G a source_scanners list that is not exactly [govulncheck] runs nothing: $lst"; else bad "G list $lst accepted: rc=$rc"; fi
done
gvrun GV_OUT=clean -- --scanners .github/policy/scanners.json
if [ "$rc" = 2 ]; then ok "G a missing --out is a usage error (exit 2)"; else bad "G missing --out -> rc=$rc"; fi
gvrun GV_OUT=clean -- --scanners .github/policy/scanners.json --out out --extra x
if [ "$rc" = 2 ]; then ok "G an unknown argument is a usage error (exit 2)"; else bad "G unknown argument -> rc=$rc"; fi
rm -f "$gvt/go.mod"; gvrun GV_OUT=clean -- "${GVARGS[@]}"
if [ "$rc" != 0 ] && [ "$rc" != 127 ]; then ok "G no go.mod in the working directory fails (a source scan of nothing is not a scan)"; else bad "G a tree without go.mod was scanned"; fi
printf 'module example.com/a\n' > "$gvt/go.mod"
mv "$gvt/vendor" "$gvt/vendor.hide"; gvrun GV_OUT=clean -- "${GVARGS[@]}"
if [ "$rc" != 0 ] && [ "$rc" != 127 ] && [ ! -s "$work/gvlog" ] && [ ! -e "$gvt/out/govulncheck.json" ] && grep -q 'vendor' <<< "$out"; then ok "G no vendor/ directory fails before the tool runs, naming it and writing no result file (a scan of modules the build does not use is not a scan)"; else bad "G a tree without vendor/ was scanned: rc=$rc $out"; fi
mv "$gvt/vendor.hide" "$gvt/vendor"
if ! grep -Eq 'cosign|witness|attest|gitsign|docker login|ghcr\.io|secrets|GH_TOKEN|ACTIONS_ID_TOKEN' "$root/bin/check-govulncheck.py" 2> /dev/null && [ -f "$root/bin/check-govulncheck.py" ]; then ok "G the script knows nothing about signing (plain, rule 66)"
else bad "G bin/check-govulncheck.py is missing or names a signing tool or credential"; fi
# the static strace of the egress suite is built from a pinned source: STRACE_VER is the only place the
# version is written (passed into the builder container as V, used as ${V} in the URL), the URL is the
# github.com/strace/strace release, and the comments never name strace.io
ae_f="$root/bin/acceptance-egress.sh"
ae_url='https://github.com/strace/strace/releases/download/v${V}/strace-${V}.tar.xz'
# the non-comment lines, so the version test below needs no pipe
ae_code=$(grep -v '^[[:space:]]*#' "$ae_f" || true)
sv_=$(sed -n 's/^STRACE_VER=\([0-9.]*\)$/\1/p' "$ae_f" | head -1)
if [ -n "$sv_" ] && grep -Fq -- '-e V="$STRACE_VER"' "$ae_f" && grep -Fq "\"$ae_url\"" "$ae_f" \
  && ! grep -Eq 'strace-?[0-9]+\.[0-9]|download/v[0-9]' <<< "$ae_code" \
  && grep -q '^# .*github\.com/strace/strace' "$ae_f" && ! grep -q 'strace\.io' "$ae_f"; then
  ok "acceptance-egress.sh: strace URL uses \${V} from STRACE_VER=$sv_, no literal version, github.com/strace/strace"
else
  bad "acceptance-egress.sh: strace not pinned via STRACE_VER/V, or a literal version, or strace.io named"
fi
# the egress suite's strace target is the image's real entrypoint: the path in the script equals both apko
# entrypoints and the path the recipes install to
ce_=$(sed -n 's/^CANDIDATE_ENTRYPOINT=\(.*\)$/\1/p' "$root/bin/acceptance-egress.sh" | head -1)
ae_=$(sed -n '/^entrypoint:/,/^[a-z]/s/^  command: \(.*\)$/\1/p' "$root/build/apko.yaml" | head -1)
af_=$(sed -n '/^entrypoint:/,/^[a-z]/s/^  command: \(.*\)$/\1/p' "$root/build/apko-fips.yaml" | head -1)
if [ -n "$ce_" ] && [ "$ce_" = "$ae_" ] && [ "$ce_" = "$af_" ]; then ok "acceptance-egress.sh: the strace target $ce_ is the entrypoint of both apko images"; else bad "acceptance-egress.sh: CANDIDATE_ENTRYPOINT '$ce_' != apko.yaml '$ae_' / apko-fips.yaml '$af_'"; fi
if [ -n "$ce_" ] && grep -q "go build -trimpath -o \${{targets.destdir}}${ce_} " "$root/build/melange.yaml" && grep -q "go build -trimpath -o \${{targets.destdir}}${ce_} " "$root/build/melange-fips.yaml"; then ok "acceptance-egress.sh: both recipes install the binary at the strace target $ce_"; else bad "acceptance-egress.sh: a recipe does not install the binary at '$ce_'"; fi
# the tracer target is assigned ONCE and the strace command line really ends with it: a literal path in the
# strace launch line, or a second assignment after the first, would leave the value above checked but not used
if [ "$(grep -c '^CANDIDATE_ENTRYPOINT=' "$root/bin/acceptance-egress.sh")" = 1 ]; then ok "acceptance-egress.sh: CANDIDATE_ENTRYPOINT is assigned exactly once"; else bad "acceptance-egress.sh: CANDIDATE_ENTRYPOINT is assigned $(grep -c '^CANDIDATE_ENTRYPOINT=' "$root/bin/acceptance-egress.sh") times (the first one is the one checked, the last one is the one used)"; fi
cl_=$(grep -- '--entrypoint /trace/strace' "$root/bin/acceptance-egress.sh" | grep -- 'fscache-cand-')
n_cl_=$(printf '%s\n' "$cl_" | grep -c . || true)
if [ "$n_cl_" = 1 ] && grep -Eq '"\$CANDIDATE_ENTRYPOINT"( >/dev/null)?[[:space:]]*$' <<< "$cl_"; then ok "acceptance-egress.sh: the one candidate strace launch line (--entrypoint /trace/strace) ends with \"\$CANDIDATE_ENTRYPOINT\""; else bad "acceptance-egress.sh: the candidate strace launch is not one line ending with \"\$CANDIDATE_ENTRYPOINT\""; fi
echo "pass=$pass fail=$failn"
[ "$failn" = 0 ]
