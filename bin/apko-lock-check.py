#!/usr/bin/env python3
"""The lock-file checks bin/apko-lock.sh runs for the image build (compare, arch-check, verify-archive, evidence).

The image is built from a base lock plus our own apks. These checks make that lock, and the archive it is checked
against, prove it: a package changed, added, dropped or tampered with is refused before apko builds anything.
"""
import base64
import hashlib
import io
import json
import os
import shutil
import string
import subprocess
import sys
import tarfile
import zlib

LOCKER = "apko-lock.sh"   # the name every refusal carries (the tests and the proofs read it)
ARCH_ERR = 2
KINDS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256}   # the checksum kinds a lock section may use
ALNUM = set(string.ascii_letters + string.digits)


class Check(ValueError):
    pass


def ok(cond):
    """an explicit check (python -O would drop an assert)"""
    if not cond:
        raise Check("check failed")


def die(msg, code=1):
    print(LOCKER + ": " + msg, file=sys.stderr)
    sys.exit(code)


def plain(text, rest):
    """TEXT starts with a letter or digit and holds only letters, digits and the characters of REST"""
    return bool(text) and text[0] in ALNUM and set(text) <= ALNUM | set(rest)


def load(path, allow_dup=()):
    try:
        d = json.load(open(path))
        pk = d["contents"]["packages"]
        ok(d.get("version") == "v1" and isinstance(pk, list))
    except (OSError, ValueError, KeyError) as e:
        die("cannot read lock file %s: %s" % (path, e), 2)
    for i, e in enumerate(pk):
        try:
            ok(all(isinstance(e[k], str) and e[k] for k in ("name", "version", "architecture")))
            ok(plain(e["name"], "._+-") and ".." not in e["name"])
            ok(plain(e["version"], "._+~-") and ".." not in e["version"])
            ok(set(e["architecture"]) <= set(string.ascii_lowercase + string.digits + "_"))
            ok(all(isinstance(e[p]["checksum"], str) for p in ("control", "data")))
        except (KeyError, TypeError, ValueError):
            die("malformed lock entry %d in %s (%s): name, version, architecture and the control and data checksums "
                "are required" % (i, path, e.get("name", "?") if isinstance(e, dict) else "?"), 2)
    seen = {}
    for e in pk:   # a set comparison would silently merge a repeated entry: a lock names each entry once
        k = (e["name"], e["version"], e["architecture"])
        if k in seen and e["name"] not in allow_dup:   # allow_dup: compare counts the entries of OUR apks itself
            die("the lock file %s lists %s %s (%s) more than once" % (path, k[0], k[1], k[2]), 2)
        seen[k] = True
    return d, pk


def key(e):
    sig = (e.get("signature") or {}).get("checksum", "")
    return (e["name"], e["version"], e["architecture"], e["control"]["checksum"], e["data"]["checksum"], sig,
            e.get("checksum", ""))


def b64(raw):
    return base64.b64encode(raw).decode()


def opts(argv, names):
    out, i = {}, 0
    while i < len(argv):
        if argv[i] in names and i + 1 < len(argv):
            out[argv[i]] = argv[i + 1]
            i += 2   # a repeated flag: the last one wins
        else:
            die("unknown or incomplete argument: %s" % argv[i], 2)
    return out


def compare(argv):
    if len(argv) < 2:
        die("usage: compare BASE FULL --apk NAME[,NAME...]", 2)
    base_p, full_p, o = argv[0], argv[1], opts(argv[2:], ("--apk",))
    names = (o.get("--apk") or die("--apk NAME is required", 2)).split(",")
    _, bpk = load(base_p)
    _, fpk = load(full_p, allow_dup=names)
    archs = sorted({e["architecture"] for e in bpk})
    for apk in names:
        check_our_apk(apk, base_p, bpk, fpk, archs)
    rest = {key(e) for e in fpk if e["name"] not in names}
    base = {key(e) for e in bpk}
    msgs = []
    for k in sorted(base - rest):
        msgs.append("%s %s (%s) is in the base lock but not, or not identically, in the full lock" % (k[0], k[1], k[2]))
    for k in sorted(rest - base):
        msgs.append("%s %s (%s) is in the full lock but not, or not identically, in the base lock" % (k[0], k[1], k[2]))
    if msgs:
        die("the full lock is not the base lock plus %s:\n  %s" % (", ".join(names), "\n  ".join(msgs)))


def check_our_apk(apk, base_p, bpk, fpk, archs):
    """One of our apks: absent from the base lock, and in the full lock once per architecture, at one version."""
    if any(e["name"] == apk for e in bpk):
        die("the base lock %s already holds %s; the base lock must not hold our apk" % (base_p, apk), 2)
    ours = [e for e in fpk if e["name"] == apk]
    if not ours:
        die("the full lock has no entry for our apk %s" % apk)
    for a in archs:
        n = sum(1 for e in ours if e["architecture"] == a)
        if n == 0:
            die("our apk %s is missing for architecture %s in the full lock" % (apk, a))
        if n != 1:
            die("the full lock has %d entries for our apk %s on %s; exactly one is expected" % (n, apk, a))
    extra = sorted({e["architecture"] for e in ours} - set(archs))
    if extra:
        die("the full lock holds our apk %s for architecture(s) %s that the base lock does not have"
            % (apk, ", ".join(extra)))
    if len({e["version"] for e in ours}) != 1:
        die("the full lock holds our apk %s at more than one version" % apk)


def arch_check(argv):
    if len(argv) != 1:
        die("usage: arch-check LOCK", 2)
    _, pk = load(argv[0])
    archs = {e["architecture"] for e in pk}
    if archs != {"x86_64", "aarch64"}:
        die("the lock must cover exactly the architectures x86_64 and aarch64; it covers %s"
            % (", ".join(sorted(archs)) or "none"), ARCH_ERR)
    per = {}
    for e in pk:
        per.setdefault(e["name"], {}).setdefault(e["architecture"], set()).add(e["version"])
    bad = []
    for n, by_arch in sorted(per.items()):
        vers = {a: v for a, v in by_arch.items()}
        if set(vers) != archs:
            bad.append("%s is locked for %s only" % (n, ", ".join(sorted(vers))))
        elif any(len(v) != 1 for v in vers.values()) or len({next(iter(v)) for v in vers.values()}) != 1:
            bad.append("%s resolves to different or several versions (%s)"
                       % (n, "; ".join("%s: %s" % (a, ",".join(sorted(v))) for a, v in sorted(vers.items()))))
    if bad:
        die("these packages do not resolve identically on both architectures: " + "; ".join(bad), 1)


def byte_range(text):
    """(lo, hi) of "bytes=<digits>-<digits>", else None"""
    lo, _, hi = text.removeprefix("bytes=").partition("-")
    if text.startswith("bytes=") and all(s.isascii() and s.isdigit() for s in (lo, hi)):
        return int(lo), int(hi)
    return None


def datahash(pkginfo):
    """the one 'datahash = <64 lowercase hex>' line of a .PKGINFO"""
    lines = [ln[11:] for ln in pkginfo.split("\n") if ln.startswith("datahash = ")]
    found = [h for h in lines if len(h) == 64 and set(h) <= set("0123456789abcdef")]
    ok(len(found) == 1)
    return found[0]


def verify_apk(path, e):
    """Every byte of the apk must be covered by the lock: contiguous signature (optional, Wolfi's apks have none),
    control and data ranges that end exactly at the end of the file, each with its checksum, and the data stream
    hashes to the datahash in the control."""
    raw = open(path, "rb").read()
    fname = os.path.basename(path)
    spans = []
    for part in ("signature", "control", "data"):
        p = e.get(part) or {}
        if not p.get("range"):
            if part == "signature":
                continue
            die("%s: the lock has no %s range; an entry with nothing to check is not accepted" % (fname, part))
        rng = byte_range(p["range"])
        kind, _, want = p.get("checksum", "").partition("-")
        if not rng or kind not in KINDS:
            die("%s: cannot read the %s range or checksum in the lock" % (fname, part))
        lo, hi = rng
        got = b64(KINDS[kind](raw[lo:hi + 1]).digest())
        if got != want:
            die("%s: %s section does not match the lock (%s-%s, lock says %s-%s)"
                % (fname, part, kind, got, kind, want))
        spans.append((part, lo, hi))
    span = {part: (lo, hi) for part, lo, hi in spans}
    pos = 0
    for part, lo, hi in spans:
        if lo != pos:
            die("%s: the %s range starts at byte %d but the previous section ends at %d; the lock's ranges must be "
                "contiguous" % (fname, part, lo, pos))
        pos = hi + 1
    if pos != len(raw):
        die("%s: the lock's ranges end at byte %d but the file has %d bytes; bytes after the last range (or a short "
            "file) are not accepted: size/length mismatch, the end of the file is not covered" % (fname, pos, len(raw)))
    control_lo, control_hi = span["control"]
    data_lo, data_hi = span["data"]
    try:
        control = zlib.decompressobj(31).decompress(raw[control_lo:control_hi + 1], 16 * 1024 * 1024)
        pk = tarfile.open(fileobj=io.BytesIO(control)).extractfile(".PKGINFO").read().decode()
        dh = datahash(pk)
    except Exception:
        die("%s: the control section has no readable .PKGINFO datahash (exactly one datahash line is required)" % fname)
    if hashlib.sha256(raw[data_lo:data_hi + 1]).hexdigest() != dh:
        die("%s: the data stream does not hash to the datahash in its control section" % fname)


def recorded_index(record, archive):
    """{arch: path} of the archive's recorded package index, as oci-digest.py check-index reads it (it exits 2 and
    says why on a refusal); python -I cannot import it, and one copy of the record's grammar is enough"""
    helper = os.path.join(os.path.dirname(os.path.abspath(__file__)), "oci-digest.py")
    r = subprocess.run([sys.executable, "-I", "-B", helper, "check-index", record, archive], stdout=subprocess.PIPE,
                       text=True)
    if r.returncode:
        sys.exit(r.returncode)
    return dict(line.split("\t") for line in r.stdout.splitlines())


def verify_archive(argv):
    o = opts(argv, ("--lock", "--archive", "--melange-repo", "--index-record"))
    if "--lock" not in o or "--archive" not in o:
        die("usage: verify-archive --lock L --archive DIR [--melange-repo DIR] [--index-record REC]", 2)
    _, pk = load(o["--lock"])
    if not pk:
        die("the lock file %s lists no package; an empty lock proves nothing about the archive" % o["--lock"], 2)
    repos = [o["--archive"]] + ([o["--melange-repo"]] if "--melange-repo" in o else [])
    for r in repos:
        if not os.path.isdir(r):
            die("%s is not a directory (the archive and the melange repository must exist)" % r, 2)
    used = set()
    for e in sorted(pk, key=lambda e: (e["architecture"], e["name"], e["version"])):
        rel = "%s/%s-%s.apk" % (e["architecture"], e["name"], e["version"])
        for r in repos:
            if os.path.isfile(os.path.join(r, rel)):
                verify_apk(os.path.join(r, rel), e)
                used.add((r, e["architecture"]))
                break
        else:
            die("%s is not in the archive%s (needed by the lock)"
                % (rel, " or the melange repository" if len(repos) > 1 else ""))
    recorded = recorded_index(o["--index-record"], o["--archive"]) if "--index-record" in o else {}
    for r, a in sorted(used):   # the archive's index is the RECORDED one (a moved pointer is not consulted)
        ix = recorded[a] if (r == o["--archive"] and a in recorded) else os.path.join(r, a, "APKINDEX.tar.gz")
        if not os.path.isfile(ix):
            die("%s/%s/APKINDEX.tar.gz is missing; assembly needs the package index" % (r, a))
        if os.path.getsize(ix) == 0:
            die("%s/%s/APKINDEX.tar.gz is empty; assembly needs the package index" % (r, a))


def evidence(argv):
    o = opts(argv, ("--lock", "--archive", "--out"))
    if not all(k in o for k in ("--lock", "--archive", "--out")):
        die("usage: evidence --lock L --archive DIR --out DIR", 2)
    _, pk = load(o["--lock"])
    if not os.path.isdir(o["--archive"]):
        die("the archive %s is not a directory" % o["--archive"])
    for e in pk:   # evidence of a release must describe an archive that holds everything the lock needs
        rel = "%s/%s-%s.apk" % (e["architecture"], e["name"], e["version"])
        if not os.path.isfile(os.path.join(o["--archive"], rel)):
            die("%s is in the lock but not in the archive" % rel)
    os.makedirs(o["--out"], exist_ok=True)
    shutil.copyfile(o["--lock"], os.path.join(o["--out"], os.path.basename(o["--lock"])))
    rows = []
    for root, _, files in os.walk(o["--archive"]):
        for f in files:
            p = os.path.join(root, f)
            rel = os.path.relpath(p, o["--archive"]).replace(os.sep, "/")
            rows.append((rel, hashlib.sha256(open(p, "rb").read()).hexdigest()))
    if not rows:
        die("the archive %s is empty" % o["--archive"])
    with open(os.path.join(o["--out"], "archive-checksums.txt"), "w") as f:
        for p, h in sorted(rows, key=lambda r: r[0].encode()):
            f.write("%s  %s\n" % (h, p))


def main(argv):
    cmds = {"compare": compare, "arch-check": arch_check, "verify-archive": verify_archive, "evidence": evidence}
    if len(argv) < 1 or argv[0] not in cmds:
        die("usage: " + LOCKER + " compare|arch-check|verify-archive|evidence ...", 2)
    try:
        cmds[argv[0]](argv[1:])
    except (KeyError, TypeError, AttributeError) as exc:
        die("malformed lock entry (missing or mistyped key %s)" % exc, 2)


main(sys.argv[1:])
