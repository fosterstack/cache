#!/usr/bin/env python3
"""Unpack the host tools (apko, melange, bubblewrap and what they need) from the pulled archive and install them.

  install-host-tools.py --archive DIR --lock build/locks/host-tools.lock --root DIR [--bin DIR]
                        [--arch x86_64|aarch64]

The packages the lock names (name=version rows) are read from the archive the pull step has already checked file by
file, and unpacked into the NEW directory --root. apko and melange are static programs, copied to --bin. bwrap is not:
--bin gets a wrapper that runs it with the archive's own loader and libraries.
Exit codes: 0 done | 1 a package, a program or the loader is missing | 2 refused: bad arguments, an empty lock, an
unsupported architecture, an existing --root.
"""
import argparse
import glob
import os
import shlex
import shutil
import sys
import tarfile

ARCHS = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}


def die(msg, code=1):
    sys.stderr.write("install-host-tools.py: %s\n" % msg)
    sys.exit(code)


def package_files(member, destination):
    """the tarfile filter: the package's own records (.PKGINFO, .SIGN.*) stay out, and so does an absolute symlink
    (wolfi-baselayout has two), which would point into the runner"""
    record = member.name.startswith(".") and "/" not in member.name
    if record or (member.issym() and member.linkname.startswith("/")):
        return None
    return tarfile.data_filter(member, destination)


def unpack(args, arch):
    try:
        with open(args.lock) as f:
            rows = f.read().split()
    except OSError as e:
        die("cannot read the lock %s: %s" % (args.lock, e), 2)
    if not rows:
        die("the host tools lock %s is empty: the refresh job has not filled it yet" % args.lock, 2)
    try:
        os.makedirs(args.root)
    except FileExistsError:
        die("%s exists: the host tools are unpacked into a new directory" % args.root, 2)
    for row in rows:
        apk = os.path.join(args.archive, arch, "%s.apk" % row.replace("=", "-", 1))
        try:
            # an apk is concatenated gzip streams, each a tar segment: read them as one
            with tarfile.open(apk, "r:gz", ignore_zeros=True) as tar:
                tar.extractall(args.root, filter=package_files)
        except (OSError, tarfile.TarError) as e:
            die("cannot unpack %s: %s" % (apk, e))
    print("unpacked %d package(s) from the archive (%s) into %s" % (len(rows), arch, args.root))


def write_wrapper(root, bin_dir):
    loaders = [p for d in ("usr/lib", "lib") if not os.path.islink(os.path.join(root, d))
               for p in glob.glob(os.path.join(root, d, "ld-linux-*.so.*"))]
    bwrap = os.path.join(root, "usr/bin/bwrap")
    if len(loaders) != 1 or not os.path.isfile(bwrap):
        die("the unpacked packages hold %d dynamic loaders (expected one) and %s usr/bin/bwrap"
            % (len(loaders), "a" if os.path.isfile(bwrap) else "no"))
    command = [loaders[0], "--library-path", "%s/usr/lib:%s/lib" % (root, root), bwrap]
    os.makedirs(bin_dir, exist_ok=True)
    wrapper = os.path.join(bin_dir, "bwrap")
    with open(wrapper, "w") as f:
        f.write('#!/bin/sh\nexec %s "$@"\n' % shlex.join(command))
    os.chmod(wrapper, 0o755)
    print("wrote the wrapper %s" % wrapper)


def install_programs(root, bin_dir):
    for name in ("apko", "melange"):
        program = os.path.join(root, "usr/bin", name)
        if not os.path.isfile(program):
            die("the unpacked packages hold no usr/bin/%s" % name)
        shutil.copy(program, os.path.join(bin_dir, name))
        print("installed %s to %s" % (name, bin_dir))


def main(argv):
    parser = argparse.ArgumentParser(prog="install-host-tools.py", allow_abbrev=False)
    for name in ("--archive", "--lock", "--root"):
        parser.add_argument(name, required=True)
    parser.add_argument("--bin", default="/usr/local/bin")
    parser.add_argument("--arch", default=os.uname().machine)
    args = parser.parse_args(argv)
    arch = ARCHS.get(args.arch)
    if arch is None:
        die("unsupported architecture %r (x86_64 or aarch64)" % args.arch, 2)
    args.root = os.path.abspath(args.root)
    unpack(args, arch)
    write_wrapper(args.root, args.bin)
    install_programs(args.root, args.bin)


if __name__ == "__main__":
    main(sys.argv[1:])
