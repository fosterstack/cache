#!/usr/bin/env python3
"""Unpack the host tools (bubblewrap and what it needs) from the pulled archive (REQ-CHAIN-004-AC17; rules 15, 38a).

  install-host-bwrap.py --archive archive --lock build/locks/host-tools.lock --root host-tools
                        [--bin /usr/local/bin] [--arch x86_64|aarch64]

melange's bubblewrap runner needs bwrap on the machine. The hosted images do not ship it: the software lists of
actions/runner-images Ubuntu2404-Readme.md (image 20261129.29.1) and of the ubuntu-24.04-arm image have no bubblewrap
(both read 2026-12-09). It comes from the archive like every other build tool, never from a package manager: the
packages the committed lock names (name=version rows, REQ-REFRESH-001-AC35) are read for this machine's architecture
from archive/<arch>/<name>-<version>.apk, which the pull step before this one has already checked against the
committed pointer. Each is checked once more here: the file is there, its control segment names the lock's name and
version and this architecture, and the sha256 of its data segment equals the datahash the control segment records
(REQ-CHAIN-004-AC17). The packages are unpacked into the NEW directory --root, and a small wrapper --bin/bwrap runs
the extracted loader with --library-path over the extracted libraries and the extracted usr/bin/bwrap (the glibc of
the archive, not the runner's).

Nothing is fetched, no other program is started and nothing needs a privilege: the apk is read as data. Everything is
checked and unpacked in a staging directory beside --root and renamed to --root only when every check passed; a
refusal leaves nothing at --root and no wrapper. An existing --root is refused untouched.
A hard link is copied, never linked, and only when its target is a regular file the same package already unpacked
(REQ-CHAIN-004-AC18). A symlink directory such as usr/lib64 -> lib lets another package place files below it (they
land in lib) while no file path has two owners.
Exit codes: 0 done | 1 a file is missing, does not match its record or is unsafe, the loader or bwrap is missing
(nothing written) | 2 refused: bad arguments, a lock that is empty or not closed, an unsupported architecture, an
existing --root.
"""
import gzip
import hashlib
import io
import os
import shutil
import string
import sys
import tarfile
import zlib

ARCHS = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}
ALNUM = set(string.ascii_letters + string.digits)
LOWER_HEX = set("0123456789abcdef")
INFLATE_CAP = 1 << 30   # 1 GiB for all the segments of one package
SKIPPED = "an absolute link that was not created"
USAGE = ("usage: install-host-bwrap.py --archive DIR --lock FILE --root DIR [--bin DIR] "
         "[--arch x86_64|aarch64]")


def plain(text, extra):
    return bool(text) and text[0] in ALNUM and set(text) <= ALNUM | set(extra)


def die(msg, code=1):
    sys.stderr.write("install-host-bwrap.py: %s\n" % msg)
    sys.exit(code)


def read_lock(path):
    try:
        text = open(path, "rb").read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        die("cannot read the lock %s: %s" % (path, e), 2)
    if not text:
        die("the host tools lock %s is empty: the refresh job has not filled it yet" % path, 2)
    if not text.endswith("\n"):
        die("the host tools lock %s does not end with a line end" % path, 2)
    rows, seen = [], set()
    for row in text.split("\n")[:-1]:
        name, eq, ver = row.partition("=")
        if not eq or not plain(name, "._+-") or not plain(ver, "._+~-") or ".." in name or ".." in ver:
            die("the host tools lock %s has a row that is not name=version: %r" % (path, row), 2)
        if name in seen:
            die("the host tools lock %s names %s twice" % (path, name), 2)
        seen.add(name)
        rows.append((name, ver))
    return rows


def members(raw, what):
    """Split an apk into its gzip members (the signature is optional): the raw bytes of each and what it inflates to."""
    out, rest, budget = [], raw, INFLATE_CAP
    while rest:
        d = zlib.decompressobj(31)
        try:
            data = d.decompress(rest, budget + 1)
        except zlib.error as e:
            die("%s is not an apk (gzip: %s)" % (what, e))
        budget -= len(data)
        if budget < 0:
            die("%s decompresses to more than %d MiB (refusing)" % (what, INFLATE_CAP >> 20))
        if not d.eof:
            die("%s is truncated" % what)
        used = len(rest) - len(d.unused_data)
        out.append((rest[:used], data))
        rest = d.unused_data
    if len(out) not in (2, 3):
        die("%s is not an apk: %d gzip members, expected a control and a data segment (and perhaps a signature)"
            % (what, len(out)))
    return out


def pkginfo(ctl, what):
    try:
        with tarfile.open(fileobj=io.BytesIO(ctl), mode="r:") as t:
            f = t.extractfile(".PKGINFO")
            if f is None:
                die("%s has no .PKGINFO" % what)
            text = f.read().decode("utf-8")
    except (tarfile.TarError, KeyError, UnicodeDecodeError) as e:
        die("%s has no readable .PKGINFO (%s)" % (what, e))
    info = {}
    for line in text.splitlines():
        k, eq, v = line.partition(" = ")
        if eq and k in ("pkgname", "pkgver", "arch", "datahash") and k not in info:
            info[k] = v.strip()
    return info


def place_of(stage, norm):
    """Where an entry lands once the symlinks of its directory are followed (usr/lib64/x is usr/lib/x)."""
    dest = os.path.join(stage, norm)
    return os.path.join(os.path.realpath(os.path.dirname(dest)), os.path.basename(dest))


def meets_skipped(owners, place, is_dir):
    """Nothing is placed at or below the path of a link that was not created, nor over it unless it is a directory."""
    return any(v == SKIPPED and (place == k or place.startswith(k + "/") or (not is_dir and k.startswith(place + "/")))
               for k, v in owners.items())


def check_links(stage):
    """Every symlink of the finished tree stays inside it however the other links are chained, and none loops."""
    root = os.path.realpath(stage)
    for dirpath, dirs, files in os.walk(stage):
        for n in dirs + files:
            p = os.path.join(dirpath, n)
            if os.path.islink(p):
                try:
                    os.stat(p)
                except FileNotFoundError:
                    pass
                except OSError:
                    die("the symlink %s loops" % os.path.relpath(p, stage))
                if os.path.commonpath([root, os.path.realpath(p)]) != root:
                    die("the symlink %s leaves the directory once the other links are followed"
                        % os.path.relpath(p, stage))


def unpack(data, stage, owner, owners, what):
    try:
        t = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
        infos = t.getmembers()
    except tarfile.TarError as e:
        die("%s: the data segment is not a tar archive (%s)" % (what, e))
    for m in infos:
        parts = m.name.split("/")
        if m.name.startswith("/") or ".." in parts or not m.name or "\0" in m.name:
            die("%s: unsafe path %r in the data segment" % (what, m.name))
        norm = "/".join(p for p in parts if p not in ("", "."))
        if not norm:
            continue
        dest = os.path.join(stage, norm)
        place = place_of(stage, norm)
        if meets_skipped(owners, place, m.isdir()):
            die("%s: %s lies on or above the path of an absolute symlink that was not created" % (what, norm))
        if m.isdir():
            if os.path.islink(dest) or (os.path.lexists(dest) and not os.path.isdir(dest)):
                die("%s: the place of %s is already taken" % (what, norm))
            t.extract(m, stage, filter="data")
            continue
        if place in owners:
            shown = os.path.relpath(place, os.path.realpath(stage))
            die("%s: the path %s is also in %s" % (what, shown, owners[place]))
        parent = os.path.dirname(dest)
        if os.path.lexists(dest) or (os.path.lexists(parent) and not os.path.isdir(parent)):
            die("%s: the place of %s is already taken" % (what, norm))
        if m.issym() and not m.linkname:
            die("%s: the symlink %s has an empty target" % (what, norm))
        if m.issym() and m.linkname.startswith("/"):
            # resolved on the host, not in the unpacked tree, by whatever reads it later
            print("install-host-bwrap.py: skipped absolute link %s -> %s (%s)" % (norm, m.linkname, what))
            owners[place] = SKIPPED
            continue
        if m.islnk():
            copy_hard_link(m, stage, dest, owner, owners, what)
        elif m.issym():
            refuse_outside(m, stage)
            os.makedirs(parent, exist_ok=True)
            os.symlink(m.linkname, dest)
        elif m.isfile():
            t.extract(m, stage, filter="data")
            os.chmod(dest, 0o755 if m.mode & 0o111 else 0o644)
        else:
            die("%s: %s is a device, a fifo or another kind of entry that is not unpacked" % (what, norm))
        owners[place] = owner


def refuse_outside(m, stage):
    tarfile.data_filter(m, stage)


def copy_hard_link(m, stage, dest, owner, owners, what):
    """The bytes of the regular file this same package already unpacked, in a file of their own."""
    parts = m.linkname.split("/")
    if m.linkname.startswith("/") or any(p in ("", ".", "..") for p in parts) or "\0" in m.linkname:
        die("%s: the hard link target %r is not a plain relative path" % (what, m.linkname))
    src = os.path.join(stage, m.linkname)
    if owners.get(place_of(stage, m.linkname)) != owner or os.path.islink(src) or not os.path.isfile(src):
        die("%s: the hard link target %s is not a regular file this package already unpacked" % (what, m.linkname))
    refuse_outside(m, stage)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    shutil.copyfile(src, dest)
    os.chmod(dest, 0o755 if os.stat(src).st_mode & 0o111 else 0o644)


def loader_of(root):
    found = []
    for d in ("usr/lib", "lib"):
        full = os.path.join(root, d)
        if os.path.isdir(full) and not os.path.islink(full):
            for f in sorted(os.listdir(full)):
                p = os.path.join(full, f)
                stem, _, number = f.rpartition(".so.")
                if (stem.startswith("ld-linux-") and set(stem) <= ALNUM | set("._-") and number.isdigit()
                        and os.path.isfile(p) and not os.path.islink(p)):
                    found.append(p)
    return found


def main(argv):
    args, i = {}, 0
    while i < len(argv):
        a = argv[i]
        if a in ("--archive", "--lock", "--root", "--bin", "--arch") and i + 1 < len(argv):
            if a in args:
                die("%s given twice" % a, 2)
            args[a] = argv[i + 1]
            i += 2
        else:
            die("unknown or incomplete argument %r\n%s" % (a, USAGE), 2)
    for need in ("--archive", "--lock", "--root"):
        if need not in args:
            die(USAGE, 2)
    arch = ARCHS.get(args.get("--arch") or os.uname().machine)
    if arch is None:
        die("unsupported architecture %r (x86_64 or aarch64)" % (args.get("--arch") or os.uname().machine), 2)
    binary = args.get("--bin", "/usr/local/bin")
    root = os.path.abspath(args["--root"])
    if not (root and set(root) <= ALNUM | set("_./+-")):
        die("the directory %s has characters the wrapper does not quote" % root, 2)
    if os.path.lexists(root):
        die("%s exists: the host tools are unpacked into a new directory" % root, 2)
    rows = read_lock(args["--lock"])

    owners, plan = {}, []
    for name, ver in rows:
        path = "%s/%s/%s-%s.apk" % (args["--archive"], arch, name, ver)
        what = "%s-%s.apk (%s)" % (name, ver, arch)
        if os.path.islink(path) or not os.path.isfile(path):
            die("%s is not in the archive (%s): the lock names it, so the archive must hold it" % (what, path))
        raw = open(path, "rb").read()
        parts = members(raw, what)
        info = pkginfo(parts[-2][1], what)
        if info.get("pkgname") != name or info.get("pkgver") != ver:
            die("%s: its control segment names %s-%s, the lock row is %s-%s"
                % (what, info.get("pkgname"), info.get("pkgver"), name, ver))
        if info.get("arch") not in (arch, "noarch"):
            die("%s: its control segment says architecture %s" % (what, info.get("arch")))
        want = info.get("datahash", "")
        if len(want) != 64 or not set(want) <= LOWER_HEX or hashlib.sha256(parts[-1][0]).hexdigest() != want:
            die("%s: the sha256 of its data segment is not the datahash its control segment records" % what)
        plan.append((name, ver, what, parts[-1][1]))

    stage = root + ".staging"
    if os.path.lexists(stage):
        die("%s exists: a staging directory of an earlier run" % stage, 2)
    os.makedirs(stage)
    try:
        for name, ver, what, data in plan:
            unpack(data, stage, "%s-%s" % (name, ver), owners, what)
        check_links(stage)
        bw = os.path.join(stage, "usr/bin/bwrap")
        if not os.path.isfile(bw) or os.path.islink(bw):
            die("the unpacked packages hold no usr/bin/bwrap")
        loaders = loader_of(stage)
        if len(loaders) != 1:
            die("the unpacked packages hold %d dynamic loaders (usr/lib or lib, ld-linux-*.so.N), expected exactly one"
                % len(loaders))
        loader = os.path.relpath(loaders[0], stage)
        os.rename(stage, root)
    except BaseException as e:
        shutil.rmtree(stage, ignore_errors=True)
        if isinstance(e, SystemExit):
            raise
        die("cannot unpack the host tools (%s: %s); nothing was written" % (type(e).__name__, e))
    wrapper = ('#!/bin/sh\nexec %s/%s --library-path %s/usr/lib:%s/lib %s/usr/bin/bwrap "$@"\n'
               % (root, loader, root, root, root))
    tmp = os.path.join(binary, ".bwrap.%d" % os.getpid())
    try:
        os.makedirs(binary, exist_ok=True)
        with open(tmp, "w") as f:
            f.write(wrapper)
        os.chmod(tmp, 0o755)
        os.replace(tmp, os.path.join(binary, "bwrap"))
    except OSError as e:
        shutil.rmtree(root, ignore_errors=True)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        die("cannot write the wrapper in %s: %s" % (binary, e))
    print("installed bubblewrap and %d package(s) from the archive (%s) into %s; wrapper %s/bwrap"
          % (len(plan), arch, root, binary))


if __name__ == "__main__":
    main(sys.argv[1:])
