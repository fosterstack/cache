"""Test infrastructure (not product code) for bin/chain-bind-test.sh: the ORACLE, which computes the expected apk,
image and archive items from the inputs of a tree, never from anything the implementation wrote, and the fake apk tool.

THE FAKE APK (PROPOSED/UNVERIFIED, cache is still changing which sections `apk-tool.py digest` covers): a text file whose first line is the
SIGNATURE (`SIG:<key>`) and whose rest is the control and data sections. `apk-tool.py digest` is sha256 of the rest, so it differs from the
whole-file sha256 and ignores the signature (the same apk re-signed with another key has the same digest; one changed byte elsewhere changes it).
THE ITEMS (PROPOSED/UNVERIFIED layout; cache-3f's note fixes the apk digest, the image index digest and the manifests):
  digests.json (Sign's only input, PR 1's schema): image-production, image-fips, apk-<standard|fips>-<amd64|arm64>, and the four Linux archives
      archive-linux-<amd64|arm64>, archive-fips-linux-<amd64|arm64> (the release archive names fscache_<ver>_linux_<arch>.tar.gz, fscache-fips_...).
  items.json: those archives and the apks (named by x86_64|aarch64), apkindex-<arch>,
      binary-<variant>-<arch> (sha256 of `apk-tool.py cat APK usr/bin/fscache`), modules-sbom-<variant>, inputs-manifest-<variant>, lock-<image>, image-<image>,
      image-<image>-manifest-<amd64|arm64>,
      sbom-<image>, archive-checksums.
"""
import hashlib, json, os, re

RUNNERS = [("ubuntu-24.04", "x86_64", "amd64"), ("ubuntu-24.04-arm", "aarch64", "arm64")]
SDE = "1700000000"
IMAGES = ("production", "fips")
VARIANT_OF = {"production": "standard", "fips": "fips"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pkgver(tag):
    """PROPOSED (cache-3f): 0.3.0 for v0.3.0, 0.3.0_rc1 for the release-candidate tag v0.3.0-rc1 (the tag grammar is vX.Y.Z-rcN, advisor 0383; the old dotted
    spelling v0.3.0-rc.1 is still mapped, for the snapshot version 0.0.0-rc.1)."""
    return re.sub(r"-rc\.?(\d+)$", r"_rc\1", tag[1:])


def apk_name(variant, tag):
    return {"standard": "fscache-%s-r0.apk", "fips": "fscache-fips-%s-r0.apk", "baselayout": "fscache-baselayout-%s-r0.apk"}[variant] % pkgver(tag)


def apk_bytes(variant, arch, tag, key="assembly"):
    return ("SIG:%s\napk|%s|%s|%s|%s" % (key, variant, arch, SDE, pkgver(tag))).encode()


def apk_digest(b):
    return "sha256:" + sha(b.split(b"\n", 1)[1])        # the signature line is not part of the digest


def apk_binary(b):
    """What `apk-tool.py cat APK usr/bin/fscache` prints: bytes derived from the apk's content, never from its signature line."""
    return b"BIN\n" + b.split(b"\n", 1)[1]


def write(path, data, mode=None):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    open(path, "wb" if isinstance(data, bytes) else "w").write(data)
    if mode: os.chmod(path, mode)


# ---- the oracle -------------------------------------------------------------------------------------------------------------------
def out_files(arch, tag):
    """What one native apk job leaves in out/: {path under out: bytes}."""
    f = {"%s/APKINDEX.tar.gz" % arch: ("idx|" + arch).encode(), "items-apk.json": b""}
    for v in ("standard", "fips"):
        f["%s/%s" % (arch, apk_name(v, tag))] = apk_bytes(v, arch, tag)
        s = "" if v == "standard" else "-fips"
        f["fscache-modules%s.spdx.json" % s] = ("sbom|" + v).encode()
        f["inputs-manifest%s.json" % s] = ("inputs|" + v).encode()
    f["%s/%s" % (arch, apk_name("baselayout", tag))] = apk_bytes("baselayout", arch, tag)      # 0710: the base-layout apk and its inputs manifest
    f["inputs-manifest-baselayout.json"] = b"inputs|baselayout"
    return f


def fragment(arch, tag):
    items = {}
    for v in ("standard", "fips"):
        items["apk-%s-%s" % (v, arch)] = apk_digest(apk_bytes(v, arch, tag))
        items["binary-%s-%s" % (v, arch)] = "sha256:" + sha(apk_binary(apk_bytes(v, arch, tag)))
        items["modules-sbom-" + v] = "sha256:" + sha(("sbom|" + v).encode())
        items["inputs-manifest-" + v] = "sha256:" + sha(("inputs|" + v).encode())
    items["apk-baselayout-" + arch] = apk_digest(apk_bytes("baselayout", arch, tag))
    items["inputs-manifest-baselayout"] = "sha256:" + sha(b"inputs|baselayout")
    items["apkindex-" + arch] = "sha256:" + sha(("idx|" + arch).encode())
    return {"arch": arch, "items": items}


def oci_parts(image, sde, body):
    """A REAL minimal OCI image index and its two child manifests, as JSON (the test oracle must parse like the real thing): returns
    (index blob bytes, {arch: (child digest, child blob bytes)}). The child manifest names an empty config and no layers and carries the build facts as
    annotations, so it is a pure function of (image, build date, apk bodies) like the digests of the real assemble."""
    children = {}
    for arch in ("amd64", "arm64"):
        man = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                          "config": {"mediaType": "application/vnd.oci.empty.v1+json", "digest": "sha256:" + sha(b"{}"), "size": 2}, "layers": [],
                          "annotations": {"org.opencontainers.image.ref.name": image, "test.arch": arch, "test.build": sha(("%s|%s|%s|%s" % (image, arch, sde, body)).encode())}},
                         sort_keys=True).encode()
        children[arch] = ("sha256:" + sha(man), man)
    index = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                        "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": children[a][0], "size": len(children[a][1]),
                                       "platform": {"architecture": a, "os": "linux"}} for a in ("amd64", "arm64")]}, sort_keys=True).encode()
    return index, children


def image_outputs(image, tag):
    """What assemble-image.sh writes for an image: a pure function of the apks it was given (both architectures) and the build date."""
    body = "|".join(apk_bytes(VARIANT_OF[image], a, tag).decode().split("\n", 1)[1] for _, a, _ in RUNNERS)
    blob, children = oci_parts(image, SDE, body)                      # the image index blob: its sha256 is the image digest
    digest = "sha256:" + sha(blob)
    manifests = ["%s %s" % (g, children[g][0]) for _, _, g in RUNNERS]
    return {"digest": digest, "blob": blob, "children": children, "manifests": manifests, "lock": ("lock|" + image).encode(), "sbom": ("sbom|" + image).encode()}


def layout_files(image, tag):
    """{path relative to out/<image>/: bytes}: the OCI layout directory assemble-image.sh leaves for an image (PROPOSED/UNVERIFIED, cache P5): oci-layout,
    index.json with ONE descriptor (the image index) and blobs/sha256/<hex> holding that index. The digest is the descriptor's, so it does not change
    between Build and a push of the directory (a docker-format tarball push does change it)."""
    o = image_outputs(image, tag)
    hexd = o["digest"].split(":", 1)[1]
    index = {"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.index.v1+json", "digest": o["digest"], "size": len(o["blob"])}]}
    files = {"oci-layout": b'{"imageLayoutVersion": "1.0.0"}', "index.json": json.dumps(index).encode(), "blobs/sha256/" + hexd: o["blob"]}
    for dg, data in o["children"].values():
        files["blobs/sha256/" + dg.split(":", 1)[1]] = data
    return files


def archive_files(tag):
    """{item name: (file name in dist, bytes)} for the four Linux archives (the release archive names; --version is the tag minus v)."""
    ver, out = tag[1:], {}
    for _, _, g in RUNNERS:
        out["archive-linux-" + g] = ("fscache_%s_linux_%s.tar.gz" % (ver, g), ("tar|std|%s|%s" % (g, ver)).encode())
        out["archive-fips-linux-" + g] = ("fscache-fips_%s_linux_%s.tar.gz" % (ver, g), ("tar|fips|%s|%s" % (g, ver)).encode())
    return out


def merge(frags, images, archives, archive_dir):
    """The items.json an honest items-merge writes. images: {image: image_outputs}; archives: {item: bytes}."""
    items = {}
    for f in frags:
        for k, v in f["items"].items():
            if k in items and items[k] != v:
                raise SystemExit("refused at build: digest: %s" % k)
            items[k] = v
    for image, o in images.items():
        items["image-" + image] = o["digest"]
        for line in o["manifests"]:
            g, d = line.split()
            items["image-%s-manifest-%s" % (image, g)] = d
        items["lock-" + image] = "sha256:" + sha(o["lock"])
        items["sbom-" + image] = "sha256:" + sha(o["sbom"])
    for k, b in archives.items():
        items[k] = "sha256:" + sha(b)
    listing = []
    for root, _, files in os.walk(archive_dir):
        for f in files:
            p = os.path.join(root, f); listing.append("%s  %s" % (sha(open(p, "rb").read()), os.path.relpath(p, archive_dir)))
    items["archive-checksums"] = "sha256:" + sha("\n".join(sorted(listing)).encode())
    return items


def digests_of(items):
    """digests.json: the images, the apks (named by amd64/arm64) and the archives; each equal to the same item of items.json."""
    d = {k: v for k, v in items.items() if k in ("image-production", "image-fips") or k.startswith(("archive-linux", "archive-fips-linux"))}
    for v in ("standard", "fips"):
        for _, a, g in RUNNERS:
            d["apk-%s-%s" % (v, g)] = items["apk-%s-%s" % (v, a)]
    return d


VEX_FILE = ".vex/fosterstack-cache.openvex.json"


def vex_final(o):
    """image_outputs with the digest of the FINAL index (REQ-REL-010-AC1): what the REAL vex-index.py makes of the built index and the repository's OpenVEX file"""
    import importlib.util
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location("vexidx_oracle", os.path.join(here, "bin", "vex-index.py"))
    tool = importlib.util.module_from_spec(spec); spec.loader.exec_module(tool)
    final_bytes, _blobs, _result = tool.compute(o["blob"], open(os.path.join(here, VEX_FILE), "rb").read())
    return dict(o, digest=tool.digest_of(final_bytes))


def expected(d, which, tag, vex=True):
    frags = [json.load(open("%s/apk/%s/items-apk.json" % (d, r))) for r, _, _ in RUNNERS]
    items = merge(frags, {i: (vex_final if vex else dict)(image_outputs(i, tag)) for i in IMAGES}, {k: b for k, (_, b) in archive_files(tag).items()}, d + "/archive")
    return digests_of(items) if which == "digests" else items


# ---- the fake apk tool: what the real apk-tool.py would print, reduced to what the test can observe ----------
FAKE_APKTOOL = '''#!/usr/bin/env python3
import hashlib, sys
a = sys.argv[1:]
body = open(a[1], "rb").read().split(b"\\n", 1)[1]
if a[0] == "digest":
    sys.stdout.write("sha256:" + hashlib.sha256(body).hexdigest() + "\\n")
elif a[0] == "cat" and a[2] == "usr/bin/fscache":
    sys.stdout.buffer.write(b"BIN\\n" + body)
'''
