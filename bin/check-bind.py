"""bin/check-bind.py --digests FILE --images DIR [--archives DIR]: binds each file Check is about to judge to the digest
Build recorded, before any scan, load or run (REQ-CHAIN-006-AC4, AC5, AC6). Any difference exits 1 naming the item;
nothing is written."""
import argparse, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chain_items                      # noqa: E402
from chain_common import Refuse, is_hex, is_sha256_digest, sha256_file  # noqa: E402

ARCHES = ("amd64", "arm64")


def fail(message):
    print("check-bind: " + message, file=sys.stderr)
    sys.exit(1)


def is_digest(value):
    return isinstance(value, str) and is_sha256_digest(value)


def archive_name(name):
    """(product, version, arch) of a Linux archive's file name, else None."""
    parts = name.split("_")
    if (len(parts) != 4 or parts[0] not in ("fscache", "fscache-fips") or not parts[1] or parts[2] != "linux"
            or parts[3] not in ("amd64.tar.gz", "arm64.tar.gz")):
        return None
    return parts[0], parts[1], parts[3].removesuffix(".tar.gz")


def bind_layout(images, variant, digest):
    key = "image-" + variant
    try:
        children = chain_items.check_layout(images, variant, digest)
    except Refuse as e:
        fail("%s: the layout %s/%s is not the image Build recorded (%s): %s" % (key, images, variant, digest, e.reason))
    for own in ("oci-layout", "index.json"):    # REQ-SUP-001-AC39: regular files of the layout, not links
        if os.path.islink(os.path.join(images, variant, own)) or not os.path.isfile(os.path.join(images, variant, own)):
            fail("%s: %s/%s is not a regular file of the layout" % (key, variant, own))
    blobs = os.path.join(images, variant, "blobs", "sha256")
    names = set()
    try:
        entries = list(os.scandir(blobs))
    except OSError as e:
        fail("%s: the layout has no readable blobs/sha256 directory (%s)" % (key, e))
    for e in entries:
        if e.is_symlink() or not e.is_file(follow_symlinks=False) or not is_hex(e.name, 64):
            fail("%s: blobs/sha256/%s is not a regular file named by a sha256" % (key, e.name))
        if sha256_file(e.path) != e.name:
            fail("%s: the blob %s does not hash to its name (the layout is not the digest Build recorded)"
                 % (key, e.name))
        names.add(e.name)
    # REQ-SUP-001-AC39: the scan judges a descriptor beyond the two linux children; the layout must hold its manifest
    # blob, config and layers
    try:
        with open(os.path.join(blobs, digest.split(":", 1)[1]), "rb") as f:
            listed = json.loads(f.read())["manifests"]
        extras = [m["digest"] for m in listed if isinstance(m, dict) and m.get("digest") not in children.values()]
    except (OSError, ValueError, KeyError, TypeError) as e:
        fail("%s: the index %s cannot be read for its descriptors (%s)" % (key, digest, e))
    manifests = [("the descriptor %s" % d, d, False) for d in extras if is_digest(d)]
    manifests += [("the linux/%s manifest %s" % (arch, child), child, True) for arch, child in sorted(children.items())]
    for what, d, required in manifests:
        if d.split(":", 1)[1] not in names:
            fail("%s: the index names a descriptor %s whose blob the layout does not hold" % (key, d))
        try:
            with open(os.path.join(blobs, d.split(":", 1)[1]), "rb") as f:
                manifest = json.loads(f.read())
            refs = [manifest["config"]["digest"]] + [layer["digest"] for layer in manifest["layers"]]
            digests = [r for r in refs if is_digest(r)]
            if required and digests != refs:
                raise ValueError("a config or layer digest is not a sha256 digest")
        except (OSError, ValueError, KeyError, TypeError) as e:
            if required:
                fail("%s: %s is not a readable image manifest (%s)" % (key, what, e))
            continue                    # the scan names it
        for r in digests:
            if r.split(":", 1)[1] not in names:
                fail("%s: %s names %s, which the layout does not hold" % (key, what, r))


def bind_archives(archives, digests):
    try:
        names = sorted(os.listdir(archives))
    except OSError as e:
        fail("the archive directory %s is not readable (%s)" % (archives, e))
    found, versions = {}, set()
    for name in names:
        m = archive_name(name)
        path = os.path.join(archives, name)
        if not m or os.path.islink(path) or not os.path.isfile(path):
            fail("%s in %s is not one of the four Linux archives Build recorded" % (name, archives))
        key = "archive-%slinux-%s" % ("fips-" if m[0] == "fscache-fips" else "", m[2])
        if key in found:
            fail("%s is the second archive for %s" % (name, key))
        found[key] = path
        versions.add(m[1])
    wanted = ["archive-linux-%s" % a for a in ARCHES] + ["archive-fips-linux-%s" % a for a in ARCHES]
    if len(versions) > 1:
        fail("the archives in %s are of more than one version: %s" % (archives, sorted(versions)))
    for key in wanted:
        want = digests.get(key)
        if not is_digest(want):
            fail("the digest list has no %s digest" % key)
        if key not in found:
            fail("the archive for %s is missing from %s" % (key, archives))
        got = "sha256:" + sha256_file(found[key])
        if got != want:
            fail("%s (%s) is not the archive Build recorded: it hashes to %s, the digest list holds %s"
                 % (os.path.basename(found[key]), key, got, want))


def main():
    ap = argparse.ArgumentParser(prog="check-bind.py")
    ap.add_argument("--digests", required=True)
    ap.add_argument("--images", required=True)
    ap.add_argument("--archives")
    a = ap.parse_args()
    try:
        with open(a.digests, "rb") as f:
            digests = json.loads(f.read())
        if not isinstance(digests, dict):
            raise ValueError("not an object")
    except (OSError, ValueError) as e:
        fail("the digest list %s is not readable JSON (%s)" % (a.digests, e))
    for variant in ("production", "fips"):
        d = digests.get("image-" + variant)
        if not is_digest(d):
            fail("the digest list has no image-%s digest" % variant)
        bind_layout(a.images, variant, d)
    if a.archives:
        bind_archives(a.archives, digests)
    print("check-bind: the layouts%s are the digests Build recorded" % (" and archives" if a.archives else ""))


main()
