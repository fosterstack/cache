#!/usr/bin/env python3
"""The Python half of .github/scripts/refresh.sh: the shell runs the tools, this file makes every check and every file
and downloads what it needs. Run as `python3 -I -B refresh.py MODE REPO ARGS...`; the modes and their arguments:

  pinned-key REPO LIVE_KEY                         the live Wolfi key is the pinned one
  bootstrap REPO LIVE_KEY ARCHIVE                  seed an empty archive with the pinned key
  commit-input REPO SLUG OUT BRANCH BASE HEADLINE BODY PATH...   write the API request that creates the commit
  prepare REPO TMP                                 read the package lists and locks before any network call
  configs REPO TMP                                 write the apko configs that resolve against live Wolfi
  refresh REPO ARCHIVE TMP                         the refresh itself
  fips-module REPO GOROOT MODFILE TMP              move the FIPS build to the module Go's own file certifies

Exit codes: 0 ok, 1 verification failed, 2 refused (bad input), 3 the Wolfi signing key changed.
"""
import base64, hashlib, io, json, os, re, secrets, shutil, subprocess, sys, tarfile, zlib

mode, repo = sys.argv[1:3]
BINDIR = os.path.abspath(os.path.dirname(os.path.abspath(__file__)) + "/../../bin")
ARCHS = ["x86_64", "aarch64"]
# a package name matches "busybox" and "libstdc++6", and refuses "/etc" and ".hidden"
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
# a version matches "1.37.0-r5" and "20260102~rc1-r0", and refuses "" and "1 0"
VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~-]*")
# a module id matches "v1.0.0-a1b2c3d4" and refuses "v1.0.00-a1b2c3d4" (a leading zero is another spelling)
NUM = r"(0|[1-9][0-9]*)"
MODULE_RE = re.compile(r"^v%s\.%s\.%s-[0-9a-f]{8}$" % (NUM, NUM, NUM))
INFLATE_CAP = 128 * 1024 * 1024   # the live index is about 42 MiB decompressed today
WOLFI_URL = "https://packages.wolfi.dev/os/"
POINTER_PATH = repo + "/build/archive.json"
RECORD_PATH = repo + "/build/locks/archive-index.sha256"
MEL_PATH = repo + "/build/locks/melange.lock"
HOST_PATH = repo + "/build/locks/host-tools.lock"


def fail(msg, code=1, hint=""):
    print("refresh.sh: " + msg + hint, file=sys.stderr)
    sys.exit(code)


def stop(msg):
    print("refresh.sh: %s; stopping, a human must look" % msg, file=sys.stderr)
    sys.exit(3)


def is_sha256(s):
    return len(s) == 64 and set(s) <= set("0123456789abcdef")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def damaged(path):
    return (" (%s is in the archive but is wrong or truncated: delete that file and run again, or find out how it got "
            "damaged)" % path)


def write_stream(dest, src):
    """src's bytes to dest through a temp name in dest's directory opened with O_EXCL, fsync, then rename: nothing
    appears under the final name half-written and a planted symlink at the temp name is never followed"""
    t = "%s.tmp-%s" % (dest, secrets.token_hex(8))
    with open(t, "xb") as d:
        shutil.copyfileobj(src, d)
        d.flush()
        os.fsync(d.fileno())
    os.replace(t, dest)


def write_atomic(path, text):
    write_stream(path, io.BytesIO(text.encode()))


def place(src, dest):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(src, "rb") as s:
        write_stream(dest, s)


def pinned_live_key(live):
    """The live Wolfi key must be the one pinned in build/locks/archive-keys.sha256, else exit 3. Returns its bytes."""
    try:
        rows = [l
                for l in open(repo + "/build/locks/archive-keys.sha256", "rb").read().decode("utf-8",
                "strict").split("\n") if l.strip()]
    except (OSError, UnicodeError):
        stop("build/locks/archive-keys.sha256 is missing or unreadable, so there is no pinned Wolfi key to check the "
             "live one against")
    mine = [l for l in rows if l.split(" ")[0] == "wolfi-signing.rsa.pub"]
    name, _, sha = (mine[0] if len(mine) == 1 else "").partition(" sha256:")
    if name != "wolfi-signing.rsa.pub" or not is_sha256(sha):
        stop("build/locks/archive-keys.sha256 must hold exactly one line 'wolfi-signing.rsa.pub sha256:<64 hex>'")
    raw = open(live, "rb").read()
    if hashlib.sha256(raw).hexdigest() != sha:
        stop("the live Wolfi signing key is not the key pinned in build/locks/archive-keys.sha256")
    return raw


def bootstrap(live, archive):
    raw = pinned_live_key(live)
    os.makedirs(archive + "/keys", exist_ok=True)
    with open(archive + "/keys/wolfi-signing.rsa.pub", "xb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    print("bootstrap: the archive was seeded with the pinned Wolfi signing key")


def bad_paths(paths, outcome):
    """Print each path that is not a regular file of the repository (a symlink, outside it, under .git); count them."""
    root = os.path.realpath(repo)
    bad = 0
    for p in paths:
        full = repo + "/" + p
        n_ = os.path.normpath(p)
        if (p.startswith("/") or ".." in p.split("/") or n_ == ".git" or n_.startswith((".git/", "../"))
            or os.path.islink(full) or not os.path.isfile(full)
            or os.path.commonpath([root, os.path.realpath(full)]) != root):
            print("refresh.sh: %r is not a regular file of the repository (a symlink, a path outside it or its "
                  ".git is refused); %s" % (p, outcome), file=sys.stderr)
            bad += 1
    return bad


def commit_input(slug, out, branch, base, headline, body, *paths):
    """The GraphQL request that creates the one commit through the API."""
    if bad_paths(paths, "no commit was made"):
        sys.exit(1)
    adds, seen = [], set()
    for p in paths:
        if p in seen:
            continue   # the API refuses a path twice, and the plan may already name build/archive.json
        seen.add(p)
        adds.append({"path": p, "contents": base64.b64encode(open(repo + "/" + p, "rb").read()).decode()})
    q = "mutation($input: CreateCommitOnBranchInput!){createCommitOnBranch(input:$input){commit{oid}}}"
    inp = {"branch": {"repositoryNameWithOwner": slug, "branchName": branch},
           "message": {"headline": headline, "body": body},
           "fileChanges": {"additions": adds}, "expectedHeadOid": base}
    json.dump({"query": q, "variables": {"input": inp}}, open(out, "w"))


def prepare(tmp):
    import yaml
    def refuse(msg):
        print("refresh.sh: refused: %s" % msg, file=sys.stderr); sys.exit(2)
    def read_list(yaml_rel, lock_rel):
        """The names in a package list file, after the strict reading of the file and of its committed lock."""
        class StrictLoader(yaml.SafeLoader):
            pass
        def _no_dup(loader, node, deep=False):
            seen = set()
            for k, _ in node.value:
                key = loader.construct_object(k, deep=True)
                if not isinstance(key, str):
                    refuse("%s has a key that is not a plain string: %r" % (yaml_rel, key))
                if key in seen:
                    refuse("%s has the key %r twice" % (yaml_rel, key))
                seen.add(key)
            return yaml.SafeLoader.construct_mapping(loader, node, deep)
        StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_dup)
        try:
            h = yaml.load(open(repo + "/" + yaml_rel), Loader=StrictLoader)
        except yaml.YAMLError as e:
            refuse("%s is not valid YAML (%s)" % (yaml_rel, str(e).splitlines()[0]))
        if not isinstance(h, dict) or set(h) != {"packages"}:
            refuse("%s must hold exactly one key, packages" % yaml_rel)
        names = h["packages"]
        plain = (isinstance(names, list)
                 and all(isinstance(n, str) and NAME_RE.fullmatch(n) and ".." not in n for n in names))
        if not plain or not names or len(set(names)) != len(names):
            refuse("%s packages must be a non-empty list of unique plain package names (no version, no path)"
                   % yaml_rel)
        seen_n = set()
        text = open(repo + "/" + lock_rel, newline="").read()   # a CR is a bad row, not a line end
        if text and not text.endswith("\n"):
            refuse("%s must end with a line end" % lock_rel)
        for row in (text.split("\n")[:-1] if text else []):
            n, eq, v = row.partition("=")
            if (not eq or not NAME_RE.fullmatch(n) or not VERSION_RE.fullmatch(v) or ".." in n or ".." in v
                or n in seen_n):
                refuse("%s has a row that is not a name=version of the closed grammar, or a name twice: %r"
                       % (lock_rel, row))
            seen_n.add(n)
        return names
    hnames = read_list("build/host-tools.yaml", "build/locks/host-tools.lock")
    yaml.safe_dump({"contents": {"repositories": [], "keyring": [], "packages": hnames},
                    "archs": ["x86_64", "aarch64"]},
                   open(tmp + "/host/host-tools-env.yaml", "w"))


def configs(tmp):
    import yaml
    for src, out in (("apko.yaml", "production/apko.yaml"), ("apko-fips.yaml", "fips/apko-fips.yaml")):
        # the image labels hold placeholders (a plain scalar cannot start with @) and the lock does not need them
        kept, skip = [], False
        for line in open("%s/build/%s" % (repo, src)).read().splitlines():
            if line and line[0] not in " #":
                skip = line.split("#", 1)[0].rstrip() == "annotations:"
            if not skip:
                kept.append(line)
        d = yaml.safe_load("\n".join(kept))
        c = d.setdefault("contents", {})
        c["repositories"] = []; c["keyring"] = []
        c["packages"] = [p for p in c.get("packages", []) if not str(p).startswith("fscache")]
        yaml.safe_dump(d, open("%s/%s" % (tmp, out), "w"))
    m = yaml.safe_load(open(repo + "/build/melange.yaml"))
    names = [str(p).split("=")[0] for p in m["environment"]["contents"]["packages"]]
    yaml.safe_dump({"contents": {"repositories": [], "keyring": [], "packages": names}, "archs": ["x86_64", "aarch64"]},
                   open(tmp + "/melange/melange-env.yaml", "w"))


def gen_recipes(melange_lock, fips_module_file, gen_dir):
    """{path: new text} of the recipes the generator makes from the two data files that differ from the tree."""
    os.makedirs(gen_dir, exist_ok=True)
    r = subprocess.run(["/usr/bin/python3", "-I", "-B", BINDIR + "/gen-recipes.py", "--template", repo
                        + "/build/melange.yaml.tmpl", "--baselayout-template", repo
                        + "/build/melange-baselayout.yaml.tmpl", "--melange-lock", melange_lock,
                        "--fips-module", fips_module_file, "--emit", gen_dir], capture_output=True, text=True)
    if r.returncode != 0:
        fail("the recipe generator refused (%s): %s" % (r.returncode, r.stderr.strip()[:300]), 1)
    changed = {}
    for rf in ("melange.yaml", "melange-fips.yaml", "melange-baselayout.yaml"):
        path = "%s/build/%s" % (repo, rf)
        out = open("%s/%s" % (gen_dir, rf)).read()
        if out != open(path).read():
            changed[path] = out
    return changed


def module_version(module):
    return tuple(int(x) for x in MODULE_RE.match(module).groups())


def certified_module(cert):
    """The one module id Go's own certified.txt names."""
    if not os.path.isfile(cert):
        fail("%s is missing; cannot tell which Go Cryptographic Module is certified" % cert, 2)
    try:
        cert_text = open(cert, "rb").read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        fail("%s is not readable as UTF-8 text (%s); cannot tell which Go Cryptographic Module is certified"
             % (cert, e), 2)
    mods = []
    for ln in cert_text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        if not MODULE_RE.match(ln):
            fail("%s: unreadable module value %r (expected vMAJOR.MINOR.PATCH-<8 hex>)" % (cert, ln), 2)
        mods.append(ln)
    if not mods:
        fail("%s is empty; cannot tell which Go Cryptographic Module is certified" % cert, 2)
    if len(mods) != 1:
        fail("%s must hold exactly one module line (found %d); which one counts is a human decision"
             % (cert, len(mods)), 2)
    return mods[0]


def current_module(modfile):
    """The module the FIPS build uses now, read with the same closed grammar."""
    try:
        raw = open(modfile, "rb").read().decode("ascii")
    except (OSError, UnicodeDecodeError):
        fail("%s is not readable as plain ASCII text" % modfile, 2)
    if not raw.endswith("\n") or "\r" in raw or raw.count("\n") != 1 or not MODULE_RE.match(raw[:-1]):
        fail("%s must hold exactly one line vMAJOR.MINOR.PATCH-<8 hex> and a plain newline; refusing" % modfile, 2)
    return raw[:-1]


def fips_module(goroot, modfile, tmp):
    cert = os.path.join(goroot, "lib", "fips140", "certified.txt")
    newest = certified_module(cert)
    cur = current_module(modfile)
    if module_version(cur) > module_version(newest):
        print("up to date: the FIPS build uses %s, ahead of Go's certified module %s; the lock is kept, no pull request"
              % (cur, newest))
        open(tmp + "/new", "w").write("")
        sys.exit(0)
    if module_version(cur) == module_version(newest) and cur != newest:
        fail("%s names %s, the SAME version as the %s the FIPS build uses with a different hash; refusing, a human "
             "must look" % (cert, newest, cur), 2)
    if cur == newest:
        print("up to date: Go's certified module %s is the one the FIPS build already uses; no pull request" % cur)
        open(tmp + "/new", "w").write("")
        sys.exit(0)
    # only the data file changes; the recipes are what the generator makes of it, and the template is never touched
    open(tmp + "/fips-module.new", "w").write(newest + "\n")
    writes = list(gen_recipes(MEL_PATH, tmp + "/fips-module.new", tmp + "/gen").items())
    writes.append((modfile, newest + "\n"))   # the data file last: a run killed half-way is redone whole next time
    for path, _ in writes:
        pdir = os.path.dirname(path)
        if os.path.isdir(path) or not os.access(pdir, os.W_OK | os.X_OK):   # a rename needs the directory
            fail("%s cannot be written: its directory %s is not writable; changing nothing" % (path, pdir), 1)
    for path, content in writes:
        write_atomic(path, content)
    open(tmp + "/new", "w").write(newest + "\n" + cur + "\n")
    print("a newer certified module: %s (the FIPS build uses %s)" % (newest, cur))


# ---- refresh: what the archive and the locks hold, and what live Wolfi offers ----

def inflate(rest, what, cap=None, hint=""):
    """One gzip stream from the front of rest, decompressed to at most cap: (compressed bytes, data, the remainder)."""
    cap = INFLATE_CAP if cap is None else cap
    d = zlib.decompressobj(31)
    data = d.decompress(rest, cap + 1)
    if len(data) > cap or d.unconsumed_tail:
        fail("%s decompresses to more than 128 MiB (too large; refusing before anything is checked)" % what,
             hint=hint)
    if not d.eof:
        fail("%s is not a complete gzip stream (its trailer is missing); a human must look" % what, hint=hint)
    used = len(rest) - len(d.unused_data) - len(d.unconsumed_tail)
    return rest[:used], data, d.unused_data


def members(raw, what, max_n=None, hint=""):
    """The (compressed, data) parts of the gzip members of raw, inflated within one INFLATE_CAP budget; a member
    beyond max_n raises ValueError before it is inflated."""
    parts, rest, budget = [], raw, INFLATE_CAP
    while rest:
        if len(parts) == max_n:
            raise ValueError("more than %d gzip members" % max_n)
        comp, data, rest = inflate(rest, what, budget, hint)
        budget -= len(data)
        parts.append((comp, data))
    return parts


def b64(raw): return base64.b64encode(raw).decode()


def digest(kind, raw):
    return {"sha1": hashlib.sha1, "sha256": hashlib.sha256}[kind](raw).digest()


def parse_range(text):
    """(first, last) of 'bytes=first-last', or None."""
    head, _, span = text.partition("=")
    bits = span.split("-")
    if head != "bytes" or len(bits) != 2 or not all(b.isascii() and b.isdigit() for b in bits):
        return None
    return int(bits[0]), int(bits[1])


def datahashes(pkginfo):
    """The sha256 values of the 'datahash = <64 hex>' lines of a .PKGINFO."""
    rows = (l.partition(" = ") for l in pkginfo.split("\n"))
    return [v for k, _, v in rows if k == "datahash" and is_sha256(v)]


def verify(path, e, hint=""):
    """The bytes match every checksum the lock records; the control and data ranges are required."""
    raw = open(path, "rb").read()
    who = "%s-%s.apk (%s)" % (e["name"], e["version"], e["architecture"])
    spans, pos = {}, 0
    for part in ("signature", "control", "data"):
        p = e.get(part) or {}
        if not p.get("range"):
            if part == "signature":
                continue   # Wolfi's individual apks carry no per-package signature (the signed index does)
            fail("the lock has no %s range for %s-%s (%s); refusing a package with nothing to check"
                 % (part, e["name"], e["version"], e["architecture"]), hint=hint)
        span = parse_range(p["range"])
        kind, _, want = p["checksum"].partition("-")
        if not span or kind not in ("sha1", "sha256"):
            fail("cannot read the %s checksum of %s" % (part, e["name"]), 2, hint)
        lo, hi = span
        got = b64(digest(kind, raw[lo:hi + 1]))
        if got != want:
            fail("checksum mismatch: %s-%s.apk (%s) %s section is %s-%s, the lock says %s-%s"
                 % (e["name"], e["version"], e["architecture"], part, kind, got, kind, want), hint=hint)
        if lo != pos:
            fail("%s: the %s range starts at byte %d, the previous section ends at %d (ranges must be contiguous)"
                 % (who, part, lo, pos), hint=hint)
        pos = hi + 1
        spans[part] = (lo, hi)
    if pos != len(raw):
        fail("%s: the lock's ranges end at byte %d but the file has %d bytes (bytes after the last range, or a short "
             "file: the end of the file is not covered)" % (who, pos, len(raw)), hint=hint)
    lo, hi = spans["control"]
    cbytes = raw[lo:hi + 1]
    if "Q1" + b64(hashlib.sha1(cbytes).digest()) != e["checksum"]:
        fail("checksum mismatch: %s package identity differs from the lock" % who, hint=hint)
    try:
        pk = tarfile.open(fileobj=io.BytesIO(inflate(cbytes, "the control section", hint=hint)[1])
                          ).extractfile(".PKGINFO").read().decode()
        dhs = datahashes(pk)
        if len(dhs) != 1:
            fail("%s: the control section must hold exactly one datahash line (found %d)" % (who, len(dhs)),
                 hint=hint)
    except SystemExit:
        raise
    except Exception:
        fail("%s: the control section has no readable .PKGINFO datahash" % who, hint=hint)
    lo, hi = spans["data"]
    if hashlib.sha256(raw[lo:hi + 1]).hexdigest() != dhs[0]:
        fail("%s: the data stream does not hash to the datahash in its (checksummed) control section" % who,
             hint=hint)


def verify_integrity(path, what, hint=""):
    """The integrity floor for a package a lock without checksums names: every gzip stream inflates, there are two or
    three, and the control section's datahash equals the sha256 of the data stream."""
    raw = open(path, "rb").read()
    try:
        parts = members(raw, what, 3, hint)
        if len(parts) not in (2, 3):
            raise ValueError("an apk has two or three gzip streams")
        pk = tarfile.open(fileobj=io.BytesIO(parts[-2][1])).extractfile(".PKGINFO").read().decode()
        dhs = datahashes(pk)
        if len(dhs) != 1 or hashlib.sha256(parts[-1][0]).hexdigest() != dhs[0]:
            raise ValueError("the data stream does not hash to the datahash of the control section")
    except SystemExit:
        raise
    except Exception as ex:
        fail("checksum mismatch: %s is damaged, truncated or not an apk (%s)" % (what, str(ex)[:120]), hint=hint)


def ident(e):
    """Every field a lock records about the bytes."""
    sig = e.get("signature") or {}
    return (e["name"], e["version"], e["architecture"], e.get("checksum"), sig.get("checksum"), sig.get("range"),
            e["control"]["checksum"], e["control"].get("range"), e["data"]["checksum"], e["data"].get("range"))


def check_entry(e, where):
    """Names, versions and architectures become archive paths: refuse anything else."""
    for k, rx in (("name", NAME_RE), ("version", VERSION_RE)):
        if not isinstance(e.get(k), str) or not rx.fullmatch(e[k]) or ".." in e[k]:
            fail("refused: invalid package %s %r in %s" % (k, e.get(k), where), 2)
    if e.get("architecture") not in ARCHS:
        fail("refused: invalid architecture %r for %s in %s" % (e.get("architecture"), e.get("name"), where), 2)


def load_live(path):
    pk = json.load(open(path))["contents"]["packages"]
    for e in pk:
        check_entry(e, os.path.basename(path))
    per = {a: {e["name"]: e["version"] for e in pk if e["architecture"] == a} for a in ARCHS}
    for a in ARCHS:
        if not per[a]:
            fail("the live lock %s has no package for %s" % (os.path.basename(path), a))
    if per["x86_64"] != per["aarch64"]:
        diff = sorted(n for n in set(per["x86_64"]) | set(per["aarch64"])
                      if per["x86_64"].get(n) != per["aarch64"].get(n))
        fail("the live lock %s resolves different versions on the two architectures (%s)"
             % (os.path.basename(path), ", ".join(diff)))
    return pk


def local_url(e): return "/work/archive/%s/%s-%s.apk" % (e["architecture"], e["name"], e["version"])


def plain_package(name, version):
    return bool(NAME_RE.fullmatch(name) and VERSION_RE.fullmatch(version) and ".." not in name and ".." not in version)


def read_locks():
    """What the repository holds now and what live Wolfi resolves to."""
    base = {}
    for kind, f in (("production", "apko.base.lock.json"), ("fips", "apko-fips.base.lock.json")):
        path = "%s/build/locks/%s" % (repo, f)
        base[kind] = {"path": path, "doc": json.load(open(path))}
    old_mel = [l for l in open(MEL_PATH).read().splitlines() if l]
    old_host = [l for l in open(HOST_PATH).read().splitlines() if l]
    live = {"production": load_live(tmp + "/production.lock.json"), "fips": load_live(tmp + "/fips.lock.json"),
            "melange": load_live(tmp + "/melange.lock.json"), "host": load_live(tmp + "/host-tools.lock.json")}
    return base, old_mel, old_host, live


def check_signature(path, arch, what):
    """An apk index is two gzip members, the signature stream and the index stream, which the archived Wolfi key
    must verify. Returns the two (compressed, data) parts."""
    raw = open(path, "rb").read()
    label = "the %s %s package index" % (what, arch)
    try:
        try:
            parts = members(raw, label, 2)
        except ValueError:
            fail("%s has more than two gzip members (refused before the rest is inflated)" % label)
        tf = tarfile.open(fileobj=io.BytesIO(parts[0][1])); m = tf.getmembers()[0]; sig = tf.extractfile(m).read()
        if len(parts) != 2:
            raise ValueError("an apk index is a signature stream and an index stream")
    except SystemExit:
        raise
    except Exception:
        fail("%s is not a signed apk index (a signature stream, then the index stream); signature not verified"
             % label)
    # matches ".SIGN.RSA256.wolfi-signing.rsa.pub" and refuses ".SIGN.DSA.wolfi-signing.rsa.pub"
    mm = re.fullmatch(r"\.SIGN\.RSA(256|512)\.(.+)", m.name)
    if not mm:
        fail("%s signature %s is not an RSA-256/512 signature; refused" % (label, m.name))
    sp, ip = "%s/index-%s.sig" % (stage, arch), "%s/index-%s.stream" % (stage, arch)
    os.makedirs(stage, exist_ok=True)
    open(sp, "wb").write(sig); open(ip, "wb").write(parts[1][0])
    r = subprocess.run(["/usr/bin/openssl", "dgst", "-sha" + mm.group(1), "-verify", archived_key, "-signature", sp,
                        ip], capture_output=True)
    if r.returncode != 0:
        fail("%s signature does not verify against the archived Wolfi key; refused" % label)
    return parts


def check_archive_files():
    """No directory into the archive is a link, every index file hashes to its own name, a pointer is a signed
    regular file."""
    for arch in ARCHS:
        idir, cur = "%s/%s/index" % (archive, arch), "%s/%s/APKINDEX.tar.gz" % (archive, arch)
        if os.path.islink(idir) or os.path.islink("%s/%s" % (archive, arch)):
            fail("%s/%s (or its index/ directory) is a symlink; every directory on the way into the archive must be "
                 "a real directory (symlink)" % (archive, arch))
        if os.path.isdir(idir):
            for f in sorted(os.listdir(idir)):
                # matches "APKINDEX-<64 hex>.tar.gz" and refuses "APKINDEX-abc.tar.gz" and an upper-case digit
                mm = re.fullmatch(r"APKINDEX-([0-9a-f]{64})\.tar\.gz", f)
                p = "%s/%s" % (idir, f)
                if mm and (os.path.islink(p) or not os.path.isfile(p) or sha256_file(p) != mm.group(1)):
                    fail("the index file %s is a link, not a regular file, or does not hash to its own name (hash "
                         "mismatch); restore it or delete it and run again" % p)
        if os.path.islink(cur):
            fail("the archive's %s pointer %s is a symlink; it must be a regular-file copy of its "
                 "index/APKINDEX-<sha256>.tar.gz (symlink)" % (arch, cur))
        if os.path.isfile(cur):
            check_signature(cur, arch, "legacy archived")


def first_fill_state():
    """The archive holds exactly the pinned key and main has no pointer: the committed versions are fetched."""
    if os.path.lexists(POINTER_PATH):
        return False
    try:
        if os.path.islink(archive) or not os.path.isdir(archive) or os.listdir(archive) != ["keys"]:
            return False
        kd = archive + "/keys"
        if os.path.islink(kd) or not os.path.isdir(kd) or os.listdir(kd) != ["wolfi-signing.rsa.pub"]:
            return False
        return (os.lstat(archived_key).st_mode & 0o170000) == 0o100000
    except OSError:
        return False


def check_record(first_fill):
    """The archive's indexes against build/locks/archive-index.sha256. A pointer newer than the record is the state
    after an earlier run stored the archive and its pull request is not merged: returns those (arch, pointer sha,
    recorded sha), and the run then stores the verified live index and moves the record."""
    ahead = []
    if not os.path.exists(RECORD_PATH):
        return ahead
    text = open(RECORD_PATH, newline="").read()   # newline="": a carriage return stays visible
    if not text.endswith("\n") or "\r" in text:
        fail("build/locks/archive-index.sha256 is malformed: it must be exactly two lines, each ending in a plain "
             "newline (no carriage return, no missing final newline)", 2)
    rec = {}
    for line in text[:-1].split("\n"):
        arch, _, sha = line.partition(" sha256:")
        if arch not in ARCHS or not is_sha256(sha) or arch in rec:
            fail("build/locks/archive-index.sha256 is malformed (line %r): exactly one 'x86_64 sha256:<hex>' and one "
                 "'aarch64 sha256:<hex>' line are expected" % line, 2)
        rec[arch] = sha
    if sorted(rec) != sorted(ARCHS):
        fail("build/locks/archive-index.sha256 is malformed: it must have exactly the two lines x86_64 and aarch64", 2)
    if first_fill:
        return ahead   # a key-only archive has no index for the record to name yet
    for arch in ARCHS:
        cur, idir = "%s/%s/APKINDEX.tar.gz" % (archive, arch), "%s/%s/index" % (archive, arch)
        rf = "%s/APKINDEX-%s.tar.gz" % (idir, rec[arch])
        # the recorded index, if stored, was hashed by check_archive_files; if absent, only a plain pointer that IS
        # the recorded index (the state before the first versioned file) is accepted
        if not os.path.lexists(rf) and (os.path.islink(cur) or not os.path.isfile(cur)
                                        or sha256_file(cur) != rec[arch]):
            fail("the recorded %s package index %s is missing (missing index) and the pointer is not a plain file "
                 "holding it (hash mismatch); restore it from backup: a human must look" % (arch, rf))
        if not os.path.isfile(cur):
            fail("the archive has no %s package index at %s although a record exists (missing index); restore it from "
                 "index/ and run again" % (arch, cur))
        sha = sha256_file(cur)
        if sha == rec[arch]:
            continue
        stored = "%s/APKINDEX-%s.tar.gz" % (idir, sha)   # a copy of a stored version (its hash was checked above)
        if not os.path.isfile(stored) or os.path.islink(stored):
            fail("the archive's %s package index %s is a plain file that is not the one recorded in "
                 "build/locks/archive-index.sha256 (hash mismatch); it was replaced or damaged: a human must look"
                 % (arch, cur))
        ahead.append((arch, sha, rec[arch]))
    if ahead:
        print("note: the archive's package index is ahead of build/locks/archive-index.sha256 (a refresh PR is "
              "waiting, or its pull request was not merged); reconciling")
    return ahead


def merge_live(live):
    """Every package any live lock names, once: {(name, version, arch): entry}; the locks must agree."""
    groups = {}
    for lk in live.values():
        for e in lk:
            groups.setdefault((e["name"], e["version"], e["architecture"]), []).append(e)
    seen_file = {}
    for (n, v, a) in groups:
        f = ("%s/%s-%s.apk" % (a, n, v)).lower()   # compared case-insensitively: some file systems would merge them
        if f in seen_file and seen_file[f] != (n, v):
            fail("two different packages map to the same archive file %s (%s %s and %s %s); refusing"
                 % (f.split("/")[1], seen_file[f][0], seen_file[f][1], n, v))
        seen_file[f] = (n, v)
    fresh = {}
    for k, es in groups.items():
        if len({ident(e) for e in es}) != 1:
            fail("the production, FIPS, melange and host-tools locks disagree about %s-%s (%s): the same package has "
                 "different checksums; refusing" % k)
        fresh[k] = es[0]
    return fresh


def check_committed(base, old_mel, old_host, fresh, first_fill):
    """The archived inputs the committed locks require are checked too: damage to an old version that an upgrade PR
    leaves behind is found before any guard can return. Returns what the first fill must fetch: the committed
    entries {key: entry}, and the (name, version, arch) only melange.lock and host-tools.lock name."""
    committed = {}
    for kind in ("production", "fips"):
        for e in base[kind]["doc"]["contents"]["packages"]:
            committed.setdefault((e["name"], e["version"], e["architecture"]), []).append(e)
    ff_locked = {}
    for k, es in sorted(committed.items()):
        if len({ident(e) for e in es}) != 1:
            fail("the committed production and FIPS locks disagree about %s-%s (%s): the same package has different "
                 "checksums; refusing" % k)
        if k in fresh:
            if ident(fresh[k]) != ident(es[0]):
                fail("the committed lock and the live resolution disagree about %s-%s (%s): the same version has "
                     "different checksums; refusing" % k)
            continue   # checked from the live entry
        dest = "%s/%s/%s-%s.apk" % (archive, k[2], k[0], k[1])
        if not os.path.exists(dest) and first_fill:
            if not plain_package(k[0], k[1]) or k[2] not in ARCHS:
                fail("refused: invalid package name, version or architecture %r in the committed lock" % (k,), 2)
            ff_locked[k] = es[0]
            continue
        if not os.path.exists(dest):
            fail("the committed lock names %s-%s.apk (%s), which the archive does not hold; an older version the "
                 "archive must keep (restore it from backup): a human must look" % k)
        verify(dest, es[0], damaged(dest))
    # melange.lock and host-tools.lock are name=version rows with no checksums, and name archived packages too
    ff_mel, ff_host = [], []
    for lockname, old, ff in (("melange.lock", old_mel, ff_mel), ("host-tools.lock", old_host, ff_host)):
        for row in old:
            n, _, v = row.partition("=")
            for a in ARCHS:
                if (n, v, a) in committed or (n, v, a) in fresh:
                    continue   # checked against its lock checksums
                dest = "%s/%s/%s-%s.apk" % (archive, a, n, v)
                if not os.path.exists(dest) and first_fill:
                    if not plain_package(n, v):
                        fail("refused: invalid package name or version %r in the committed %s" % (row, lockname), 2)
                    ff.append((n, v, a))
                    continue
                if not os.path.exists(dest):
                    fail("the committed %s names %s-%s.apk (%s), which the archive does not hold; an older version "
                         "the archive must keep (restore it from backup): a human must look" % (lockname, n, v, a))
                verify_integrity(dest, "%s-%s.apk (%s)" % (n, v, a), damaged(dest))
    return ff_locked, ff_mel, ff_host


# matches "go1.27.2.linux-amd64.tar.gz" and "go1.27.linux-arm64.tar.gz", and refuses "go1.27.2.darwin-amd64.tar.gz"
GO_FILE = re.compile(r"go[0-9]+(?:\.[0-9]+){1,2}\.linux-(?:amd64|arm64)\.tar\.gz")
GO_URL = "https://go.dev/dl/"


def go_pins():
    """{file: sha256} of the Go tarballs the two recipes pin; a pin that is missing, malformed or in conflict stops the
    job."""
    import yaml
    pins, seen_in = {}, {}
    for rf in ("melange.yaml", "melange-fips.yaml"):
        try:
            doc = yaml.safe_load(open("%s/build/%s" % (repo, rf)))
            steps = [st for st in (doc.get("pipeline") or []) if isinstance(st, dict) and st.get("uses") == "fetch"]
        except Exception as e_:
            fail("build/%s cannot be read for its Go pins: %s" % (rf, e_), 2)
        for st in steps:
            w_ = st.get("with") if isinstance(st.get("with"), dict) else {}
            uri, sha = str(w_.get("uri", "")), w_.get("expected-sha256")
            if not uri.startswith(GO_URL) or not GO_FILE.fullmatch(uri[len(GO_URL):]):
                fail("build/%s: a fetch step names %r, which is not %s followed by a Go tarball file name; refusing"
                     % (rf, uri, GO_URL), 2)
            f_ = uri[len(GO_URL):]
            if not isinstance(sha, str) or not is_sha256(sha):
                fail("build/%s: the Go fetch of %s has no valid expected-sha256 pin (64 lower-case hex); refusing"
                     % (rf, f_), 2)
            if f_ in pins and pins[f_] != sha:
                fail("build/%s and build/%s pin %s with two different sha256 values; refusing" % (seen_in[f_], rf, f_),
                     1)
            pins[f_], seen_in[f_] = sha, rf
    return pins


def go_ahead():
    """{file: sha256} of the linux tarballs of the newest stable release of go.mod's Go line, from go.dev's own list."""
    for ln in open(repo + "/go.mod"):
        without_comment = ln.split("//")[0]
        words = without_comment.split()
        if words[:1] == ["go"] and len(words) == 2:
            line = ".".join(words[1].split(".")[:2])
            break
    else:
        fail("go.mod has no go directive, so the Go line to archive is unknown; refusing", 2)
    listing = tmp + "/go-releases.json"
    download(GO_URL + "?mode=json&include=all", listing, 33554432, 120, "go.dev's list of Go releases")
    try:
        releases = json.load(open(listing))
        release = next(r for r in releases if r["stable"] and (r["version"] + ".").startswith("go%s." % line))
        ahead = {f["filename"]: f["sha256"] for f in release["files"]
                 if f["os"] == "linux" and f["arch"] in ("amd64", "arm64") and f["kind"] == "archive"}
    except StopIteration:
        fail("go.dev's list has no stable release of Go %s, the line go.mod names" % line, 1)
    except (ValueError, KeyError, TypeError) as e_:
        fail("go.dev's list of Go releases cannot be read: %r" % e_, 1)
    if len(ahead) != 2 or not all(GO_FILE.fullmatch(f) and is_sha256(h) for f, h in ahead.items()):
        fail("go.dev lists %s without one valid linux amd64 and one linux arm64 tarball; refusing" % release["version"],
             1)
    return ahead


def check_go():
    """The Go tarballs in the archive are the pinned ones and the newest of go.mod's line, as go.dev lists them.
    Returns the pins and the files the archive lacks."""
    pins = go_pins()
    for f, sha in go_ahead().items():
        pins.setdefault(f, sha)
    go_dir = archive + "/go"
    if os.path.lexists(go_dir) and (os.path.islink(go_dir) or not os.path.isdir(go_dir)):
        fail("%s is a symlink or not a directory; the archive's Go directory must be a real directory (nothing was "
             "written)" % go_dir, 1)
    missing = []
    for f, sha in sorted(pins.items()):
        dest = "%s/%s" % (go_dir, f)
        if not os.path.lexists(dest):
            missing.append(f)
        elif os.path.islink(dest) or not os.path.isfile(dest) or sha256_file(dest) != sha:
            fail("go/%s is in the archive but does not have the sha256 pinned for it (%s): delete that file and run "
                 "again, or find out how it got damaged" % (f, sha), 1)
    return pins, missing


def check_dirs():
    """Every directory on the way into the archive is a real directory."""
    if os.path.islink(archive.rstrip("/") or archive):
        fail("%s is a symlink; the archive directory itself must be a real directory (nothing was written)" % archive)
    for arch in ARCHS:
        for comp in ("%s/%s" % (archive, arch), "%s/%s/index" % (archive, arch)):
            if os.path.islink(comp):
                fail("%s is a symlink; every directory on the way into the archive must be a real directory (nothing "
                     "was written)" % comp)


def writable(path):
    """Files are written under a temp name and renamed, so what matters is the directory: write and search."""
    if os.path.isdir(path) and not os.path.islink(path):
        return False
    d = os.path.dirname(path)
    while not os.path.exists(d):
        d = os.path.dirname(d)
    return os.path.isdir(d) and os.access(d, os.W_OK | os.X_OK)


def preflight(targets):
    check_dirs()
    for t in targets:
        if not writable(t):
            fail("%s cannot be written: its directory %s is not writable; refusing before anything is changed (nothing "
                 "was written)" % (t, os.path.dirname(t)))


def download(url, out, max_bytes, max_seconds, what):
    r = subprocess.run(["/usr/bin/curl", "-q", "-fsSL", "-g", "--max-filesize", str(max_bytes), "--max-time",
                        str(max_seconds), "--proto", "=https", "--tlsv1.2", "-o", out, url])
    if r.returncode != 0:
        fail("could not download " + what)


def download_package(arch, name, ver, part):
    print("refresh.sh: fetching %s/%s-%s.apk" % (arch, name, ver))
    os.makedirs(os.path.dirname(part), exist_ok=True)
    download("%s%s/%s-%s.apk" % (WOLFI_URL, arch, name, ver), part, 536870912, 900, "a package from live Wolfi")


def plan_packages(fresh, ff_locked, ff_mel, ff_host):
    """Verify what is archived, and the downloaded rest before it is kept. Returns the files to keep and the
    first-fill melange and host-tool packages that need the signed index."""
    keep, ff_mel_parts = [], []
    for (name, ver, arch), e in sorted(list(fresh.items()) + list(ff_locked.items())):
        dest = "%s/%s/%s-%s.apk" % (archive, arch, name, ver)
        if os.path.exists(dest):
            verify(dest, e, damaged(dest))   # the same name and version is archived: the bytes must be the same
            continue
        part = "%s/%s/%s-%s.apk" % (stage, arch, name, ver)
        download_package(arch, name, ver, part)
        verify(part, e)
        keep.append((part, dest, name, ver, arch))
    for (name, ver, arch) in sorted(set(ff_mel) | set(ff_host)):
        part = "%s/%s/%s-%s.apk" % (stage, arch, name, ver)
        download_package(arch, name, ver, part)
        verify_integrity(part, "%s-%s.apk (%s)" % (name, ver, arch))
        ff_mel_parts.append((part, "%s/%s/%s-%s.apk" % (archive, arch, name, ver), name, ver, arch))
    return keep, ff_mel_parts


def plan_go(go_pin, go_missing):
    keep_go = []
    for f in go_missing:
        part = "%s/go/%s" % (stage, f)
        os.makedirs(os.path.dirname(part), exist_ok=True)
        print("refresh.sh: fetching the Go toolchain " + f)
        download(GO_URL + f, part, 268435456, 900, "a Go toolchain from go.dev")
        if sha256_file(part) != go_pin[f]:
            fail("checksum mismatch: %s fetched from go.dev does not have the sha256 pinned for it (%s); nothing was "
                 "stored" % (f, go_pin[f]), 1)
        keep_go.append((part, "%s/go/%s" % (archive, f), f))
    return keep_go


def verify_index(path, arch, live, ff_locked):
    """The live signed index backs every locked package. Returns the (name, version, checksum) it lists."""
    parts = check_signature(path, arch, "live")
    try:
        text = tarfile.open(fileobj=io.BytesIO(parts[1][1])).extractfile("APKINDEX").read().decode()
    except Exception:
        fail("the live %s package index has no readable APKINDEX member" % arch)
    listed = set()
    for st in text.split("\n\n"):
        f = dict(l.split(":", 1) for l in st.split("\n") if len(l) > 2 and l[1] == ":")
        if "P" in f and "V" in f and "C" in f:
            listed.add((f["P"], f["V"], f["C"]))
    for (n, v, a), e in sorted(ff_locked.items()):
        if a == arch and (n, v, e["checksum"]) not in listed:
            fail("the signed %s package index does not list the committed package %s-%s (%s); it cannot be checked "
                 "against the index, a human must look" % (arch, n, v, e["checksum"]))
    for lockpk in live.values():
        for e in lockpk:
            if e["architecture"] == arch and (e["name"], e["version"], e["checksum"]) not in listed:
                fail("the signed %s package index does not list the locked package %s-%s (%s); the lock is not backed "
                     "by the index, refused" % (arch, e["name"], e["version"], e["checksum"]))
    return listed


def fetch_indexes(live, ff_locked):
    """The live signed index of each architecture. Returns ({arch: (path, sha256)}, {arch: the (name, version,
    checksum) it lists})."""
    index_parts, index_listed = {}, {}
    for arch in ARCHS:
        part = "%s/index/%s/APKINDEX.tar.gz" % (stage, arch)
        os.makedirs(os.path.dirname(part), exist_ok=True)
        download("%s%s/APKINDEX.tar.gz" % (WOLFI_URL, arch), part, 268435456, 600, "the live package index")
        index_listed[arch] = verify_index(part, arch, live, ff_locked)
        index_parts[arch] = (part, sha256_file(part))
    return index_parts, index_listed


def plan_locks(base, old_mel, old_host, live):
    """The new lock contents. Returns the changed paths, the notes, and the new melange and host-tool rows."""
    changed, notes = [], []
    for kind in ("production", "fips"):
        doc = base[kind]["doc"]
        old_pk = doc["contents"]["packages"]
        new_pk = []
        for e in live[kind]:
            e = dict(e); e["url"] = local_url(e); new_pk.append(e)
        if sorted(map(ident, old_pk)) != sorted(map(ident, new_pk)):
            doc["contents"]["packages"] = new_pk
            changed.append(base[kind]["path"])
            newset = {(e["name"], e["version"]) for e in new_pk}
            for e in old_pk:
                if (e["name"], e["version"]) not in newset and e["architecture"] == "x86_64":
                    notes.append("%s %s is no longer in live Wolfi's resolution (%s lock); the archived copy is kept"
                                 % (e["name"], e["version"], kind))
    mel_names = {e["name"]: e["version"] for e in live["melange"] if e["architecture"] == "x86_64"}
    new_mel = sorted("%s=%s" % p for p in mel_names.items())
    host_names = {e["name"]: e["version"] for e in live["host"] if e["architecture"] == "x86_64"}
    new_host = sorted("%s=%s" % p for p in host_names.items())
    if sorted(old_host) != new_host:
        changed.append(HOST_PATH)
        for n, v in sorted(dict(l.split("=", 1) for l in old_host).items()):
            if host_names.get(n) != v:
                notes.append("%s %s is no longer in live Wolfi's resolution (host tools); the archived copy is kept"
                             % (n, v))
    if sorted(old_mel) != new_mel:
        changed.append(MEL_PATH)
        for n, v in sorted(dict(l.split("=", 1) for l in old_mel).items()):
            if mel_names.get(n) != v:
                notes.append("%s %s is no longer in live Wolfi's resolution (melange build tools); the archived copy "
                             "is kept" % (n, v))
    return changed, notes, new_mel, new_host


def first_fill_melange(ff_mel_parts, index_listed):
    """A first-fill package only melange.lock or host-tools.lock names has no checksum in a lock: its identity
    checksum must be the one the signed live index lists. Returns the files to keep."""
    keep = []
    for part, dest, name, ver, arch in ff_mel_parts:
        wants = {c for (p, v, c) in index_listed[arch] if p == name and v == ver}
        if not wants:
            fail("the signed %s package index has no entry for %s-%s, which only a committed melange.lock or "
                 "host-tools.lock names; it cannot be checked, a human must look" % (arch, name, ver))
        parts = members(open(part, "rb").read(), "%s-%s.apk" % (name, ver))
        if "Q1" + b64(hashlib.sha1(parts[-2][0]).digest()) not in wants:
            fail("checksum mismatch: %s-%s.apk (%s) does not have the package checksum the signed live index lists "
                 "for it" % (name, ver, arch))
        keep.append((part, dest, name, ver, arch))
    return keep


def write_archive(keep, keep_go, index_parts):
    """Everything is verified: the packages, the Go tarballs and the indexes go into the archive. The index is kept
    immutable and versioned by its sha256, and APKINDEX.tar.gz is a regular-file copy of the newest."""
    for part, dest, *_ in keep + keep_go:
        place(part, dest)
    for arch in ARCHS:
        part, sha = index_parts[arch]
        vdir, cur = "%s/%s/index" % (archive, arch), "%s/%s/APKINDEX.tar.gz" % (archive, arch)
        os.makedirs(vdir, exist_ok=True)
        if os.path.exists(cur):   # the old pointer copy stays under its own digest
            keepold = "%s/APKINDEX-%s.tar.gz" % (vdir, sha256_file(cur))
            if not os.path.exists(keepold):
                place(cur, keepold)
        dest = "%s/APKINDEX-%s.tar.gz" % (vdir, sha)
        if not os.path.exists(dest):
            place(part, dest)
        place(dest, cur)


def report_text(changed, notes, keep, keep_go, index_parts, ahead):
    lines = (["- archived go/%s (a Go toolchain, checked against its recipe pin or go.dev's list)" % f
              for _, _, f in keep_go]
             + ["- archived %s-%s.apk (%s)" % (n, v, a) for _, _, n, v, a in keep]
             + ["- stored the live signed package index (%s) as index/APKINDEX-%s.tar.gz" % (a, index_parts[a][1])
                for a in ARCHS])
    ahead_note = []
    if ahead:
        ahead_note = (["The archive's package index was ahead of build/locks/archive-index.sha256, so the record now "
                       "names the live index stored below:"]
                      + ["- %s: the record named sha256:%s, the archive held sha256:%s, the record now names the live "
                         "index sha256:%s" % (a, rec, sha, index_parts[a][1]) for a, sha, rec in ahead] + [""])
    return "\n".join(["The daily input refresh found changes against live Wolfi.", ""] + ahead_note + lines + [""]
                     + ["- " + n for n in notes] + [""]
                     + ["Files: " + ", ".join(os.path.relpath(p, repo) for p in changed)])


def main():
    base, old_mel, old_host, live = read_locks()
    check_archive_files()
    first_fill = first_fill_state()
    ahead = check_record(first_fill)
    fresh = merge_live(live)
    ff_locked, ff_mel, ff_host = check_committed(base, old_mel, old_host, fresh, first_fill)
    go_pin, go_missing = check_go()
    keep, ff_mel_parts = plan_packages(fresh, ff_locked, ff_mel, ff_host)
    keep_go = plan_go(go_pin, go_missing)
    changed, notes, new_mel, new_host = plan_locks(base, old_mel, old_host, live)
    # the recipes are compared on every run, so a run killed between the lock write and the recipe writes is repaired
    open(tmp + "/melange.lock.new", "w").write("".join(l + "\n" for l in new_mel))
    recipes = gen_recipes(tmp + "/melange.lock.new", repo + "/build/locks/fips-module.txt", tmp + "/gen")
    changed += list(recipes)
    for n in notes:
        print("note: " + n)
    if go_missing:
        notes.append("the archive gains the Go toolchain tarball(s): %s" % ", ".join(go_missing))
        changed.append(POINTER_PATH)   # the commit step writes the pointer once the archive is stored
    if not changed and os.path.exists(RECORD_PATH) and not ahead:
        if keep:   # archived packages that were missing are put back; the archive is not in git
            preflight([dest for _, dest, *_ in keep])
            fetch_indexes(live, ff_locked)
        for part, dest, *_ in keep:
            place(part, dest)
        print("nothing changed against live Wolfi; no commit, no pull request"
              + ("; %d missing archived package(s) were fetched again" % len(keep) if keep else ""))
        open(tmp + "/changed", "w").write("")
        return
    index_parts, index_listed = fetch_indexes(live, ff_locked)
    keep += first_fill_melange(ff_mel_parts, index_listed)
    record_text = "".join("%s sha256:%s\n" % (a, index_parts[a][1]) for a in ARCHS)
    if not os.path.exists(RECORD_PATH) or open(RECORD_PATH).read() != record_text:
        changed.append(RECORD_PATH)
    targets = changed + [dest for _, dest, *_ in keep + keep_go]
    for arch in ARCHS:
        targets += ["%s/%s/APKINDEX.tar.gz" % (archive, arch),
                    "%s/%s/index/APKINDEX-%s.tar.gz" % (archive, arch, index_parts[arch][1])]
    preflight(targets)
    write_archive(keep, keep_go, index_parts)
    if RECORD_PATH in changed:
        write_atomic(RECORD_PATH, record_text)
    for kind in ("production", "fips"):
        if base[kind]["path"] in changed:
            write_atomic(base[kind]["path"], json.dumps(base[kind]["doc"], indent=2) + "\n")
    if MEL_PATH in changed:
        write_atomic(MEL_PATH, "".join(l + "\n" for l in new_mel))
    if HOST_PATH in changed:
        write_atomic(HOST_PATH, "".join(l + "\n" for l in new_host))
    for path, out in recipes.items():
        write_atomic(path, out)
    open(tmp + "/changed", "w").write("".join(os.path.relpath(p, repo) + "\n" for p in changed))
    open(tmp + "/body", "w").write(report_text(changed, notes, keep, keep_go, index_parts, ahead))


MODES = {"pinned-key": pinned_live_key, "bootstrap": bootstrap, "commit-input": commit_input, "prepare": prepare,
         "configs": configs, "fips-module": fips_module}
if mode != "refresh":
    MODES[mode](*sys.argv[3:])
    sys.exit(0)
archive, tmp = sys.argv[3:5]
stage = tmp + "/dl"
archived_key = archive + "/keys/wolfi-signing.rsa.pub"
main()
