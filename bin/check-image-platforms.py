"""bin/check-image-platforms.py IMAGE: the platforms an OCI image carries (REQ-PLAT-002-AC1: both platform entries
exist). IMAGE is an OCI layout directory or an OCI archive of one. Prints one os/architecture per line, sorted. A
platform counts only when its manifest and config blobs are present, hash to their names and say the same os and
architecture: an entry that merely says linux/arm64 is not an arm64 image. No readable index.json, no platform, or an
entry the blobs do not bear out exits 1 naming it."""
import hashlib, json, os, sys, tarfile


class Bad(Exception):
    pass


def blob(opener, digest, what):
    algo, _, hexd = str(digest).partition(":")
    if algo != "sha256" or len(hexd) != 64 or not set(hexd) <= set("0123456789abcdef"):
        raise Bad("%s digest %r is not a sha256 digest" % (what, digest))
    try:
        data = opener("blobs/sha256/" + hexd).read()
    except (KeyError, OSError, AttributeError):
        raise Bad("%s blob %s is missing" % (what, digest))
    if hashlib.sha256(data).hexdigest() != hexd:
        raise Bad("%s blob %s does not hash to its name" % (what, digest))
    return data


def platforms(opener, index, depth=0):
    found = set()
    for m in index.get("manifests", []) if isinstance(index, dict) else []:
        if not isinstance(m, dict):
            continue
        p = m.get("platform")
        if isinstance(p, dict) and p.get("os") and p.get("architecture"):
            name = "%s/%s" % (p["os"], p["architecture"])
            try:
                manifest = json.loads(blob(opener, m.get("digest", ""), "the %s manifest" % name))
                config = json.loads(blob(opener, manifest["config"]["digest"], "the %s config" % name))
            except (ValueError, KeyError, TypeError) as e:
                raise Bad("the %s entry's manifest is not a readable image manifest (%s)" % (name, e))
            said = config if isinstance(config, dict) else {}
            if (said.get("os"), said.get("architecture")) != (p["os"], p["architecture"]):
                raise Bad("the %s entry's config says %s/%s" % (name, said.get("os"), said.get("architecture")))
            found.add(name)
        elif "index" in str(m.get("mediaType", "")) and depth < 3:
            try:
                found |= platforms(opener, json.loads(blob(opener, m.get("digest", ""), "the image index")), depth + 1)
            except ValueError as e:
                raise Bad("the image index is not readable JSON (%s)" % e)
    return found


try:
    if os.path.isdir(sys.argv[1]):
        root = sys.argv[1]
        opener = lambda n: open(os.path.join(root, n), "rb")
        found = platforms(opener, json.load(opener("index.json")))
    else:
        with tarfile.open(sys.argv[1]) as t:
            opener = t.extractfile
            found = platforms(opener, json.load(opener("index.json")))
except Bad as e:
    print("check-image-platforms: %s: %s" % (sys.argv[1], e), file=sys.stderr)
    sys.exit(1)
except (OSError, KeyError, ValueError, tarfile.TarError, IndexError, AttributeError) as e:
    print("check-image-platforms: %s is not a readable OCI image (%s)" % (sys.argv[1:2], e), file=sys.stderr)
    sys.exit(1)
if not found:
    print("check-image-platforms: %s names no platform" % sys.argv[1], file=sys.stderr)
    sys.exit(1)
print("\n".join(sorted(found)))
