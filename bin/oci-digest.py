#!/usr/bin/env python3
"""What bin/assemble-image.sh asks of the image tools: read the apko image tar as an OCI layout and print or write
its digests, and judge the inputs the build trusts (key and index records, the apko config, the roots).

The image digest a customer pulls is the digest of the OCI INDEX, not of the tar. Every blob read must hash to its
name and every descriptor must tell the truth about its blob, so a tampered or half-written layout is refused (exit 1)
before a digest is printed; a refused input of the assembler exits 2 with the assembler's name on the line.
"""
import hashlib
import json
import os
import re
import sys
import tarfile


ASSEMBLER = "assemble-image.sh"   # the name every refusal of the assembler's checks carries (tests read it)
ARCHS = ("amd64", "arm64")
INDEX_MT = "application/vnd.oci.image.index.v1+json"
MANIFEST_MT = "application/vnd.oci.image.manifest.v1+json"
HEX = set("0123456789abcdef")


def fail(msg):
    print("oci-digest: " + msg, file=sys.stderr)
    sys.exit(1)


def norm(name):
    return name[2:] if name.startswith("./") else name


def read_members(t):
    """name (without a leading ./) -> bytes, regular files only; two members with the same normalised name are
    refused (no last-one-wins)"""
    out = {}
    for m in t.getmembers():
        if m.isfile():
            n = norm(m.name)
            if n in out:
                fail("the tar holds the member %s twice (duplicate member names are refused)" % n)
            out[n] = t.extractfile(m).read()
    return out


def check_manifests(mans, where):
    if not isinstance(mans, list) or not mans or not all(isinstance(m, dict) for m in mans):
        fail("%s: manifests must be a non-empty list of objects (exactly one amd64 and one arm64 manifest, "
             "each with a platform architecture)" % where)
    archs = []
    for m in mans:
        need(m, "digest", where + " entry")
        if not isinstance(m.get("platform"), dict):
            fail("%s: manifest %s has no platform object" % (where, m.get("digest")))
        if m.get("mediaType") != MANIFEST_MT:
            fail("%s: manifest %s has the media type %r, not %s"
                 % (where, m.get("digest"), m.get("mediaType"), MANIFEST_MT))
        if (m.get("platform") or {}).get("os") != "linux":
            fail("%s: manifest %s has platform.os %r, not linux"
                 % (where, m.get("digest"), (m.get("platform") or {}).get("os")))
        arch = (m.get("platform") or {}).get("architecture")
        if arch is not None and not isinstance(arch, str):
            fail("%s: manifest %s has a platform.architecture that is not a string" % (where, m.get("digest")))
        if not arch:
            fail("%s: manifest %s has no platform.architecture" % (where, m.get("digest")))
        archs.append(arch)
    digs = [m["digest"] for m in mans]
    if len(set(digs)) != len(digs):
        fail("%s: two manifest entries name the same manifest blob (%s); amd64 and arm64 must be different manifests"
             % (where, digs[0]))
    if sorted(archs) != sorted(ARCHS):
        fail("%s must list exactly one amd64 and one arm64 manifest, not %s" % (where, archs or "none"))


def need(entry, key, what):
    if not isinstance(entry, dict) or not isinstance(entry.get(key), str):
        fail("%s has no %s (a malformed entry)" % (what, key))
    return entry[key]


def is_hex64(text):
    return len(text) == 64 and set(text) <= HEX


def sha256_hex(digest, what):
    """the digest must be exactly sha256:<64 lowercase hex>: another algorithm label with the same hex text is a
    different claim"""
    if not isinstance(digest, str) or not digest.startswith("sha256:") or not is_hex64(digest[7:]):
        fail("the digest of %s is %r, not sha256:<64 lowercase hex digits>" % (what, digest))
    return digest[7:]


def standard_hex(name):
    """the hex of a blob member of a standard layout, blobs/sha256/<hex>, else None"""
    return name[13:] if name.startswith("blobs/sha256/") and is_hex64(name[13:]) else None


def apko_hex(name):
    """the hex of a blob member of the tar apko writes, [sha256:]<hex>[.tar.gz], else None.
    matches: sha256:<64 hex>.tar.gz; refuses: <63 hex> or <64 hex>.tar"""
    hexd = name.removeprefix("sha256:").removesuffix(".tar.gz")
    return hexd if is_hex64(hexd) else None


def check_blob(members, name, hexd, desc, what):
    """the blob NAME that the descriptor DESC names: in the tar, hashing to its name, of the size DESC says"""
    if name not in members:
        fail("%s is missing from the layout (%s)" % (name, what))
    if hashlib.sha256(members[name]).hexdigest() != hexd:
        fail("%s does not hash to its name (%s)" % (name, what))
    if desc.get("size") != len(members[name]):
        fail("the descriptor of %s (%s) says size %r but the blob holds %d bytes"
             % (name, what, desc.get("size"), len(members[name])))


def manifest_lines(members, mans, layout):
    """one '<arch> sha256:<hex>' line per manifest, each manifest blob and its config checked"""
    lines = []
    for m in mans:
        hexd = sha256_hex(m["digest"], "a per-architecture manifest")
        name = ("sha256:" if layout == "apko" else "blobs/sha256/") + hexd
        check_blob(members, name, hexd, m, "a per-architecture manifest")
        check_manifest_blob(members, members[name], layout, name, m["platform"]["architecture"])
        lines.append("%s %s" % (m["platform"]["architecture"], m["digest"]))
    return lines


def check_manifest_blob(members, raw, layout, what, platform_arch=None):
    """the manifest's config and layer blobs, where the tar carries them, must hash to their names; a config blob
    must be present"""
    try:
        man = json.loads(raw)
    except ValueError:
        fail("%s is not JSON" % what)
    cfg = man.get("config") if isinstance(man, dict) else None
    cdig = need(cfg, "digest", what + " config")
    hexd = sha256_hex(cdig, what + " config")
    if cfg.get("mediaType") != CONFIG_MT:
        fail("the config descriptor of %s has the media type %r, not %s" % (what, cfg.get("mediaType"), CONFIG_MT))
    cname = ("sha256:" + hexd) if layout == "apko" else ("blobs/sha256/" + hexd)
    check_blob(members, cname, hexd, cfg, "the config blob of " + what)
    try:
        conf = json.loads(members[cname])
        cfg_arch, cfg_os = conf.get("architecture"), conf.get("os")
    except (ValueError, AttributeError):
        fail("the config blob %s of %s is not JSON" % (cname, what))
    if platform_arch is not None and cfg_arch != platform_arch:
        fail(
            "the config of %s says architecture %r but the index lists the manifest as %r "
            "(the config must name its architecture)" % (what, cfg_arch, platform_arch))
    if cfg_os != "linux":
        fail("the config of %s says os %r, not linux" % (what, cfg_os))
    if man.get("schemaVersion") != 2:
        fail("the manifest blob of %s has schemaVersion %r, not 2" % (what, man.get("schemaVersion")))
    if man.get("mediaType", MANIFEST_MT) != MANIFEST_MT:
        fail("the manifest blob of %s has the media type %r, not %s (its own media type must agree with its index "
             "entry)" % (what, man.get("mediaType"), MANIFEST_MT))
    layers = man.get("layers")   # an empty list is allowed (valid OCI); a missing or non-list value is not
    if not isinstance(layers, list):
        fail("the layers of %s are missing or not a list (a malformed manifest)" % what)
    for layer in layers:
        lhex = sha256_hex(need(layer, "digest", what + " layer"), what + " layer")
        names = ("sha256:" + lhex, lhex + ".tar.gz", lhex) if layout == "apko" else ("blobs/sha256/" + lhex,)
        found = [n for n in names if n in members]
        if not found:
            fail("the layer blob %s of %s is missing from the tar" % (lhex, what))
        if hashlib.sha256(members[found[0]]).hexdigest() != lhex:
            fail("the layer blob %s of %s does not hash to its name" % (found[0], what))
        if layer.get("mediaType") not in LAYER_MTS:
            fail("the layer descriptor %s of %s has the media type %r, not an OCI layer type"
                 % (lhex, what, layer.get("mediaType")))
        if layer.get("size") != len(members[found[0]]):
            fail("the layer descriptor %s of %s says size %r but the blob holds %d bytes"
                 % (lhex, what, layer.get("size"), len(members[found[0]])))


def apko_layout(members, path):
    raw = members["index.json"]
    try:
        top = json.loads(raw)
        mans = top["manifests"]
    except (ValueError, KeyError, TypeError):
        fail("index.json in %s is not an OCI index" % path)
    if top.get("schemaVersion") != 2:
        fail("index.json in %s has schemaVersion %r, not 2" % (path, top.get("schemaVersion")))
    if top.get("mediaType") != INDEX_MT:
        fail("index.json in %s has the media type %r, not %s" % (path, top.get("mediaType"), INDEX_MT))
    check_manifests(mans, "index.json")
    return ["index sha256:" + hashlib.sha256(raw).hexdigest()] + manifest_lines(members, mans, "apko")


def standard_layout(members, path):
    try:
        top = json.loads(members["index.json"])
        entries = top["manifests"]
    except (ValueError, KeyError, TypeError):
        fail("index.json must name exactly one index blob")
    if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
        fail("index.json must name exactly one index blob")
    idx_digest = need(entries[0], "digest", "the index entry in index.json")
    if entries[0].get("mediaType") != INDEX_MT:
        fail("the index entry in index.json has the media type %r, not %s" % (entries[0].get("mediaType"), INDEX_MT))
    hexd = sha256_hex(idx_digest, "the index")
    name = "blobs/sha256/" + hexd
    check_blob(members, name, hexd, entries[0], "the index")
    try:
        idx = json.loads(members[name])
        mans = idx["manifests"]
    except (ValueError, KeyError, TypeError):
        fail("the index blob %s is not an OCI index" % idx_digest)
    if idx.get("schemaVersion") != 2 or top.get("schemaVersion") != 2:
        fail("index.json or the index blob %s has a schemaVersion other than 2" % idx_digest)
    if idx.get("mediaType") != INDEX_MT:
        fail("the index blob %s has the media type %r, not %s" % (idx_digest, idx.get("mediaType"), INDEX_MT))
    check_manifests(mans, "the index blob")
    return ["index " + idx_digest] + manifest_lines(members, mans, "standard")


def record_line(line, names):
    """(name, hex) of '<one of NAMES> sha256:<64 lowercase hex>', else None.
    matches: 'assembly.rsa.pub sha256:<64 hex>'; refuses: the same with upper-case hex or two spaces"""
    name, _, digest = line.partition(" ")
    if name in names and digest.startswith("sha256:") and is_hex64(digest[7:]):
        return name, digest[7:]
    return None


def check_keys(rec, kd):
    """the keyring directory holds exactly the two recorded keys with the recorded bytes (exit 2 on any refusal)"""
    def refuse(m):
        print(ASSEMBLER + ": " + m, file=sys.stderr)
        sys.exit(2)
    want = {}
    _t = open(rec, newline="").read()
    if "\r" in _t or (_t and not _t.endswith("\n")):
        refuse("the key record %s is malformed: lines must end in a plain newline (no carriage return, no missing "
               "final newline)" % rec)
    for l in [l for l in _t.splitlines() if l.strip()]:
        parsed = record_line(l, KEY_FILES)
        if not parsed or parsed[0] in want:
            refuse("key record %s has a malformed or repeated line: %r" % (rec, l))
        want[parsed[0]] = parsed[1]
    if sorted(want) != ["assembly.rsa.pub", "wolfi-signing.rsa.pub"]:
        refuse("key record %s must list exactly wolfi-signing.rsa.pub and assembly.rsa.pub" % rec)
    have = sorted(os.listdir(kd))
    if have != sorted(want):
        refuse("the keyring directory %s must hold exactly %s; found %s (an extra or missing key file, e.g. %s)"
               % (kd, ", ".join(sorted(want)), ", ".join(have), next((h for h in have if h not in want), "none")))
    for k in sorted(want):
        if os.path.islink(os.path.join(kd, k)) or not os.path.isfile(os.path.join(kd, k)):
            refuse("%s in %s is a symlink or not a regular file (symlink); the keyring files must be regular files "
                   "in the directory" % (k, kd))
        got = hashlib.sha256(open(os.path.join(kd, k), "rb").read()).hexdigest()
        if got != want[k]:
            refuse("%s in %s hashes to sha256:%s, not the recorded sha256:%s" % (k, kd, got, want[k]))


def check_index(rec, arch_dir):
    """{arch: path} of the archive's recorded package index of each architecture (exit 2 on any refusal)"""
    found = {}
    def refuse(msg):
        print(ASSEMBLER + ": " + msg, file=sys.stderr)
        sys.exit(2)
    _t = open(rec, newline="").read()
    if "\r" in _t or (_t and not _t.endswith("\n")):
        refuse("the index record %s is malformed: lines must end in a plain newline (no carriage return, no missing "
               "final newline)" % rec)
    lines = [l for l in _t.splitlines() if l.strip()]
    want = {}
    for l in lines:
        parsed = record_line(l, ARCH_NAMES)
        if not parsed:
            refuse("index record %s has a malformed line (expected '<arch> sha256:<64 hex>'): %r" % (rec, l))
        if parsed[0] in want:
            refuse("index record %s has two lines for %s (twice); exactly one per architecture" % (rec, parsed[0]))
        want[parsed[0]] = parsed[1]
    for a in ("x86_64", "aarch64"):
        if a not in want:
            refuse("index record %s has no line for %s" % (rec, a))
        # the index a build uses is the one the record names: index/APKINDEX-<recorded sha256>.tar.gz, a regular
        # file inside the archive (never whatever APKINDEX.tar.gz points at today: a rebuild of an old tag must see
        # the old index). A plain APKINDEX.tar.gz is accepted only when it is a regular file holding exactly those
        # bytes.
        for comp in (os.path.join(arch_dir, a), os.path.join(arch_dir, a, "index")):
            if os.path.islink(comp):
                refuse("%s is a symlink (every directory on the way to the index must be a real directory inside "
                       "the archive)" % comp)
        named = os.path.join(arch_dir, a, "index", "APKINDEX-%s.tar.gz" % want[a])
        plain = os.path.join(arch_dir, a, "APKINDEX.tar.gz")
        if os.path.lexists(named):
            if os.path.islink(named) or not os.path.isfile(named):
                refuse("%s is a symlink or not a regular file (outside the archive's own files); the recorded index "
                       "for %s must be a regular file in the archive" % (named, a))
            chosen = named
        elif os.path.isfile(plain) and not os.path.islink(plain):
            chosen = plain
        else:
            refuse("the archive has no %s (the recorded index for %s) and no plain regular APKINDEX.tar.gz holding "
                   "it; a symlink pointer alone is not accepted" % (named, a))
        if not os.path.realpath(chosen).startswith(os.path.realpath(arch_dir) + os.sep):
            refuse("%s resolves outside the archive (symlink); refusing" % chosen)
        got = hashlib.sha256(open(chosen, "rb").read()).hexdigest()
        if got != want[a]:
            refuse("the package index for %s in the archive (%s) hashes to sha256:%s, not the recorded sha256:%s "
                   "(index digest does not match its name or the record)" % (a, chosen, got, want[a]))
        found[a] = os.path.realpath(chosen)
    return found


CONFIG_MT = "application/vnd.oci.image.config.v1+json"
LAYER_MTS = ("application/vnd.oci.image.layer.v1.tar", "application/vnd.oci.image.layer.v1.tar+gzip",
             "application/vnd.oci.image.layer.v1.tar+zstd")


def make_view(rec, archive, view):
    """the archive as apko sees it: every apk of the archive linked under VIEW/<arch>/, and as APKINDEX.tar.gz
    exactly the recorded index (not the pointer); a file name holding a control character is refused (exit 2)"""
    idx = check_index(rec, archive)
    for a in ("x86_64", "aarch64"):
        for root, dirs, files in os.walk(os.path.join(archive, a)):
            for n in dirs + files:
                if any(ord(c) < 32 or ord(c) == 127 for c in n):
                    bad = "".join("?" if (ord(c) < 32 or ord(c) == 127) else c for c in n)
                    print("%s: a file name under %s/%s holds a control character: %s; refusing"
                          % (ASSEMBLER, archive, a, bad), file=sys.stderr)
                    sys.exit(2)
        os.makedirs(os.path.join(view, a), exist_ok=True)
        d = os.path.join(archive, a)
        for n in sorted(os.listdir(d)):
            if n.endswith(".apk") and os.path.exists(os.path.join(d, n)):
                os.symlink(os.path.join(d, n), os.path.join(view, a, n))
        os.symlink(idx[a], os.path.join(view, a, "APKINDEX.tar.gz"))


IMAGE_LABELS = {"@FSCACHE_TITLE@": "cache", "@FSCACHE_URL@": "https://github.com/fosterstack/cache",
                "@FSCACHE_DESCRIPTION@": "Self-hosted remote build cache for Gradle and Maven",
                "@FSCACHE_LICENSES@": "MIT"}


def render_config(config, out, version, label_version, revision):
    """the apko config with @FSCACHE_VERSION@ replaced by the apk version and the image labels filled: fixed values
    from the repository, the version the image carries and the commit hash; each label is a quoted string, and none
    is a time"""
    with open(config, newline="") as fh:
        text = fh.read()
    labels = dict(IMAGE_LABELS, **{"@FSCACHE_LABEL_VERSION@": label_version, "@FSCACHE_REVISION@": revision})
    for name, value in labels.items():
        text = text.replace(name, json.dumps(value))
    with open(out, "w", newline="") as fh:
        fh.write(text.replace("@FSCACHE_VERSION@", version))


def has_hidden_dots(path):
    """True when PATH has a . or .. component after another component (it could hide a symlinked root); leading ./ and
    ../ are allowed"""
    q = path
    while q.startswith("./"):
        q = q[2:]
    while q.startswith("../"):
        q = q[3:]
    parts = ("/" + q + "/")
    return "/./" in parts or "/../" in parts


def write_layout(members, standard, dest):
    """write the image as an OCI layout DIRECTORY: oci-layout, index.json, blobs/sha256/<hex> and nothing else, every
    blob hashing to its name, regular files with mode 0644 in directories 0755, written in sorted order (the same
    image gives the same bytes and the same listing). A standard layout is copied as it is; the tar real apko writes
    (blobs named sha256:<hex>, index.json the multi-architecture index itself, no oci-layout) gets a canonical
    oci-layout and a one-descriptor index.json naming the index blob (the sha256 of apko's index.json)."""
    blobs = {}
    for name in sorted(members):
        hexd = (standard_hex if standard else apko_hex)(name)
        if hexd:
            if hashlib.sha256(members[name]).hexdigest() != hexd:
                fail("%s does not hash to its name (not written)" % name)
            blobs[hexd] = members[name]
    files = {}
    if standard:
        files["oci-layout"] = members["oci-layout"]
        files["index.json"] = members["index.json"]
    else:
        raw = members["index.json"]
        h = hashlib.sha256(raw).hexdigest()
        blobs[h] = raw
        files["oci-layout"] = b'{"imageLayoutVersion":"1.0.0"}'
        index = {"schemaVersion": 2, "manifests": [{"mediaType": INDEX_MT, "digest": "sha256:" + h, "size": len(raw)}]}
        files["index.json"] = json.dumps(index, sort_keys=True, separators=(",", ":")).encode()
    if os.path.lexists(dest) and (os.path.islink(dest) or not os.path.isdir(dest) or os.listdir(dest)):
        fail("%s exists and is not an empty directory (the layout is written into a fresh directory)" % dest)
    os.makedirs(os.path.join(dest, "blobs", "sha256"), exist_ok=True)
    for d in (dest, os.path.join(dest, "blobs"), os.path.join(dest, "blobs", "sha256")):
        os.chmod(d, 0o755)
    for name in sorted(files):
        _put(os.path.join(dest, name), files[name])
    for h in sorted(blobs):
        _put(os.path.join(dest, "blobs", "sha256", h), blobs[h])


def _put(path, data):
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o644)


def read_digests(path):
    """the validated digest lines of the tar NAME, the member map and whether the layout is the standard one"""
    try:
        with tarfile.open(path) as t:
            members = read_members(t)
    except (OSError, tarfile.TarError) as e:
        fail("cannot read %s: %s" % (path, e))
    if "index.json" not in members:
        fail("%s has no index.json" % path)
    for name in sorted(members):   # a blob nothing refers to is still a blob: every one must hash to its name
        if name.startswith("blobs/") and standard_hex(name) is None:
            fail("%s: %s is in the blob namespace but is not blobs/sha256/<64 lowercase hex digits>" % (path, name))
        if name.startswith("sha256:") and not is_hex64(name[7:]):
            fail("%s: %s is named like a blob but is not sha256:<64 lowercase hex digits>" % (path, name))
        hexd = standard_hex(name) or apko_hex(name)
        if hexd and hashlib.sha256(members[name]).hexdigest() != hexd:
            fail("%s: %s does not hash to its name" % (path, name))
    if "oci-layout" in members:
        try:
            lay = json.loads(members["oci-layout"])
        except ValueError:
            lay = None
        if lay != {"imageLayoutVersion": "1.0.0"}:
            fail("%s: oci-layout is not exactly {\"imageLayoutVersion\": \"1.0.0\"}" % path)
        return standard_layout(members, path), members, True
    return apko_layout(members, path), members, False


def check_config(path):
    """the apko config is read as a CLOSED line grammar, so no YAML decoding can differ from the text this check
    reads: blank lines, comments, 'key:', 'key: plain-scalar', '- plain-scalar' and '- key: plain-scalar', where a
    plain scalar is [A-Za-z0-9_./@=+-]+ (no quote, backslash, bracket, brace, block-scalar indicator, anchor or
    tag). Anything else is refused (fail closed). Within that grammar: no '://' anywhere, no key that names a
    repository other than 'repositories', and exactly one such list holding exactly /work/archive and
    /work/melange-repo. Exit 2 on any refusal."""
    try:
        text = open(path, newline="").read()
    except OSError as e:
        print(ASSEMBLER + ": cannot read the config %s: %s" % (path, e), file=sys.stderr)
        sys.exit(2)

    def refuse(msg):
        print(ASSEMBLER + ": the config %s %s; packages come only from the archive and the local melange repository"
              % (path, msg), file=sys.stderr)
        sys.exit(2)
    # pure printable ASCII and LF: YAML also breaks lines at U+0085, U+2028 and U+2029, tabs and CR are not plain
    # (this search matches "name:<tab>x" and refuses "name: x")
    if re.search(r"[^\x20-\x7e\n]", text):
        refuse("holds a character outside printable ASCII and newline (a tab, a carriage return or a Unicode line "
               "break is not part of the plain grammar)")
    # the six line forms below match "- /work/archive", "name: x" and "# a comment", and refuse "name: 'x'" and
    # "my key: x" (a quote, a space in a key)
    PLAIN = r"[A-Za-z0-9_./@=+-]+"
    KEY = r"[A-Za-z0-9_.-]+"   # a dot too: the label names
    forms = (r"\s*", r"\s*#.*", r"\s*%s:\s*" % KEY, r"\s*%s:\s+%s\s*" % (KEY, PLAIN), r"\s*- %s\s*" % PLAIN,
             r"\s*- %s:\s+%s\s*" % (KEY, PLAIN))
    repos, in_block, indent, blocks = [], False, None, 0
    for n, ln in enumerate(text.split("\n"), 1):
        if "://" in ln and not re.match(r"\s*#", ln):
            refuse("line %d names a live repository or address" % n)
        if not any(re.fullmatch(f, ln) for f in forms):
            refuse("line %d is outside the closed plain grammar (no quoting, escapes, brackets, block scalars or "
                   "other YAML constructs): %r" % (n, ln.strip()[:60]))
        if re.match(r"\s*#", ln) or not ln.strip():
            continue
        km = re.match(r"\s*(?:- )?(%s):" % KEY, ln)
        if km and "repositor" in km.group(1).lower() and km.group(1) != "repositories":
            refuse("line %d has a repository-like key other than 'repositories'" % n)
        m = re.match(r"^(\s*)repositories:\s*$", ln)
        if m:
            blocks += 1
            in_block, indent = True, len(m.group(1))
            continue
        if in_block:
            if len(ln) - len(ln.lstrip()) <= indent and not ln.lstrip().startswith("- "):
                in_block = False
            else:
                repos.append(ln.strip())
    if blocks != 1 or repos != ["- /work/archive", "- /work/melange-repo"]:
        refuse("does not list exactly one repositories block of /work/archive and /work/melange-repo")


# ---- the decisions of the image assembler ----------------------------------------------------------------------------

ROOT_NAMES = ("--archive", "--melange-repo", "--keyring-dir", "--out", "--render-dir")
ARCH_NAMES = ("x86_64", "aarch64")
KEY_FILES = ("wolfi-signing.rsa.pub", "assembly.rsa.pub")


class Refused(Exception):
    def __init__(self, message, code=2):
        super().__init__(message)
        self.code = code


def check_roots(*values):
    """The five path arguments, one after the other: plain printable ASCII, not empty (the render directory may be), no
    hidden dots, no symlink."""
    for name, value in zip(ROOT_NAMES, values):
        if re.search(r"[^\x20-\x7e]", value):   # matches "a\nb" (a newline); refuses "a b" (printable ASCII)
            raise Refused("%s holds a control character or a byte outside printable ASCII (a newline, a C1 control or "
                "any byte >= 0x80); "
                          "refusing, the path arguments are plain ASCII text" % name)
        if name == "--render-dir" and not value:
            continue   # no render directory given: a private temporary one is used
        if not value:
            raise Refused("%s is empty; refusing (an empty value would silently mean the current directory)" % name)
        path = value
        while path.endswith("/") and path != "/":   # a trailing slash would hide the symlink from the link test
            path = path[:-1]
        if has_hidden_dots(path):
            raise Refused("%s %s has a . or .. component after another component (it could hide a symlinked root); "
                "give the real path"
                          % (name, path))
        if os.path.islink(path):
            raise Refused("%s %s is a symlink; refusing (a root of the inputs or the result must be a real "
                "directory)" % (name, value))


def check_inputs(archive, melrepo, keydir, config, baselock):
    for path in (archive, melrepo, keydir):
        if "://" in path:
            raise Refused("the archive, the melange repository and the keyring dir must be local directories, not "
                          "addresses (%s)" % path)
    if not os.path.isdir(archive):
        raise Refused("--archive is not a directory: " + archive)
    if not os.path.isdir(melrepo):
        raise Refused("--melange-repo is not a directory: " + melrepo)
    if not os.path.isfile(config):
        raise Refused("apko config not found: " + config)
    if not os.path.isfile(baselock):
        raise Refused("base lock not found: " + baselock)


def check_melrepo(melrepo, pkg, apkver):
    for arch in ARCH_NAMES:
        if not os.path.isfile("%s/%s/%s-%s-r0.apk" % (melrepo, arch, pkg, apkver)):
            raise Refused("the melange repository %s has no %s/%s-%s-r0.apk (our apk)" % (melrepo, arch, pkg, apkver))
        if not os.path.isfile("%s/%s/APKINDEX.tar.gz" % (melrepo, arch)):
            raise Refused("the melange repository %s has no %s/APKINDEX.tar.gz" % (melrepo, arch))


def prepare_render(render, tmp):
    """The directory the config is rendered in: the given one (made if it is not there) or a private one under TMP."""
    if not render:
        render = tmp + "/render"
        os.makedirs(render, exist_ok=True)
        return render
    if os.path.islink(render):
        raise Refused("--render-dir %s is a symlink; refusing (render files would be written through it)" % render)
    if not os.path.isdir(render):
        os.makedirs(render, exist_ok=True)
        return os.path.abspath(render)   # the sealed calls change directory: the path must not depend on where we are
    try:
        empty = not os.listdir(render)
    except OSError:
        empty = False   # a directory that cannot be listed is not empty
    if not empty:
        raise Refused("--render-dir %s is not empty or cannot be listed; refusing (a planted file would be used or "
            "written through)" % render)
    return render


def check_out(out, variant):
    """--out may hold the OTHER variant's result; this variant's own names must not exist."""
    if os.path.exists(out) and not os.path.isdir(out):
        raise Refused("--out %s is not a directory" % out)
    if not os.path.isdir(out):
        return
    for name in (variant, variant + ".digest", variant + ".manifests", variant + ".full.lock.json", variant + "-sbom"):
        if os.path.lexists(out + "/" + name):
            raise Refused("--out %s already holds %s; refusing to mix a new result with stale files (it is not "
                "empty)" % (out, name))
    try:
        os.listdir(out)
    except OSError:
        raise Refused("--out %s cannot be listed; refusing" % out)


def apko_verdict(kind, rc, probe):
    """rc: the exit status of the sealed apko call; probe: the exit status of the network probe, empty when it did not
    run."""
    if rc == "0":
        return
    if rc == "127":
        raise Refused("apko is not installed (the chain installs it before this step)", 1)
    if probe == "":
        raise Refused("apko %s failed (exit %s)" % (kind, rc), 1)
    if probe == "101":
        raise Refused("a network attempt was made inside the sealed apko call (the probe confirms the namespace has "
            "no route); "
                      "the build must use only declared inputs", 4)
    raise Refused("apko failed with a network error, but the probe says the namespace is not sealed (exit %s); fix "
        "the seal first" % probe, 1)


def pick_sbom(folder):
    """apko's one SBOM, or the multi-architecture index SBOM when it wrote one per architecture too; anything else is
    refused."""
    names = sorted(n for n in os.listdir(folder) if not n.startswith("."))
    index = folder + "/sbom-index.spdx.json"
    if len(names) == 1:
        chosen = folder + "/" + names[0]
    elif os.path.isfile(index):
        chosen = index
    else:
        chosen = ""
    if not chosen or not os.path.isfile(chosen):
        raise Refused("apko wrote %d SBOM files and none is the image index SBOM (sbom-index.spdx.json); "
                      "cannot choose the one image SBOM" % len(names), 1)
    return chosen


VICTIM_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-")


def base_lock_victim(lock, script):
    """The first package of the base lock by name and architecture. Its name and version become a path, so only plain
    characters are accepted."""
    try:
        packages = json.load(open(lock))["contents"]["packages"]
        first = min(packages, key=lambda p: (p["name"], p["architecture"]))
    except (OSError, ValueError, KeyError, TypeError):
        print("%s: %s is not a lock whose contents.packages name each package and its architecture" % (script, lock),
              file=sys.stderr)
        sys.exit(2)
    if first["architecture"] not in ("x86_64", "aarch64"):
        print("%s: the base lock's first package has the architecture %r, not x86_64 or aarch64" %
              (script, first["architecture"]), file=sys.stderr)
        sys.exit(2)
    for field in ("name", "version"):
        value = first.get(field)
        plain = isinstance(value, str) and not set(value) - VICTIM_CHARS
        if not plain or value in ("", ".") or value.startswith("-") or ".." in value:
            print("%s: the base lock's first package has the %s %r; only letters, digits and ._+- are accepted"
                  % (script, field, value), file=sys.stderr)
            sys.exit(2)
    return "%s/%s-%s.apk" % (first["architecture"], first["name"], first["version"])


# name -> (function, fewest words, most words); the answer a function returns is printed
DECISIONS = {
    "check-roots": (check_roots, 5, 5),
    "check-inputs": (check_inputs, 5, 5),
    "check-melrepo": (check_melrepo, 3, 3),
    "prepare-render": (prepare_render, 2, 2),
    "check-out": (check_out, 2, 2),
    "apko-verdict": (apko_verdict, 3, 3),
    "pick-sbom": (pick_sbom, 1, 1),
}


def decide(name, words):
    function, fewest, most = DECISIONS[name]
    if len(words) < fewest or len(words) > most:
        print("usage: oci-digest.py %s: wrong number of words" % name, file=sys.stderr)
        sys.exit(2)
    try:
        answer = function(*words)
    except Refused as e:
        print(ASSEMBLER + ": " + str(e), file=sys.stderr)
        sys.exit(e.code)
    if answer is not None:
        print(answer)


def main():
    a = sys.argv[1:]
    if a and a[0] in DECISIONS:
        decide(a[0], a[1:])
    elif len(a) == 5 and a[0] == "unpack":
        for side in (a[3], a[4]):   # the two result files: never through a link, never inside the layout directory,
            # never the same file
            if os.path.islink(side) or (os.path.lexists(side) and not os.path.isfile(side)):
                fail("%s is a link or not a regular file; refusing to write through it" % side)
        both_there = os.path.exists(a[3]) and os.path.exists(a[4])
        if os.path.realpath(a[3]) == os.path.realpath(a[4]) or (both_there and os.path.samefile(a[3], a[4])):
            fail("the digest file and the manifests file are the same file (or hard links of one)")
        for side in (a[3], a[4]):
            if os.path.realpath(side).startswith(os.path.realpath(a[2]) + os.sep):
                fail("%s is inside the layout directory %s (it would be mixed into the image)" % (side, a[2]))
        lines, members, standard = read_digests(a[1])
        write_layout(members, standard, a[2])
        with open(a[3], "w") as fh:
            fh.write("".join(l.split(" ", 1)[1] + "\n" for l in lines if l.startswith("index ")))
        with open(a[4], "w") as fh:
            fh.write("".join(l + "\n" for l in lines if not l.startswith("index ")))
    elif len(a) == 4 and a[0] == "make-view":
        make_view(a[1], a[2], a[3])
    elif len(a) == 6 and a[0] == "render-config":
        render_config(*a[1:])
    elif len(a) == 2 and a[0] == "check-config":
        check_config(a[1])
    elif len(a) == 3 and a[0] == "check-keys":
        check_keys(a[1], a[2])
    elif len(a) == 3 and a[0] == "check-index":
        for arch, path in sorted(check_index(a[1], a[2]).items()):
            print("%s\t%s" % (arch, path))
    elif len(a) == 3 and a[0] == "base-lock-victim":
        print(base_lock_victim(a[1], a[2]))
    elif len(a) == 1:
        print("\n".join(read_digests(a[0])[0]))
    else:
        print("usage: oci-digest.py TAR | unpack TAR DIR DIGEST MANIFESTS | make-view REC ARCHIVE VIEW | "
              "render-config CONFIG OUT VERSION LABELVERSION REVISION | check-keys REC DIR | check-index REC ARCHIVE "
              "| base-lock-victim LOCK SCRIPT | " + " | ".join(sorted(DECISIONS)) + " ...", file=sys.stderr)
        sys.exit(2)


main()
