#!/usr/bin/env python3
"""The archive tools' checker and packer (REQ-ARCHIVE-001; rules 26, 27, 29, 30, 44).

  archive-verify.py verify --pointer FILE --dir DIR [--pushed-digest sha256:HEX]
  archive-verify.py pointer-check --pointer FILE
  archive-verify.py artifact --pointer FILE        print the artifact the pointer names
  archive-verify.py pack --dir DIR --layout DIR    write an OCI layout; print REPO@sha256:<manifest digest>
  archive-verify.py unpack --pointer FILE --layout DIR --out DIR
  archive-verify.py make-pointer --dir DIR --digest sha256:HEX --out FILE
                                                 write the pointer naming that artifact and DIR's files

Exit codes: 0 ok, 1 verification failed (names the file), 2 refused (bad input).
This file reads nothing from its caller's surroundings and runs no other program;
it uses argparse, hashlib, json, os, re, shutil, signal, string and sys only.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import string
import sys

REPO = "ghcr.io/fosterstack/cache-archive"
LOWER_HEX = set("0123456789abcdef")
NAME_CHARS = set(string.ascii_letters + string.digits + "._+~-")
# matches "fscache-0.3.0-r0.apk"; refuses "fscache.apk"
APK = re.compile(r"(.+)-([0-9][A-Za-z0-9._+~]*-r[0-9]+)\.apk")
T_TITLE = "org.opencontainers.image.title"
T_VERSION = "org.fosterstack.cache-archive.version"
T_SHA = "org.fosterstack.cache-archive.sha256"
M_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
M_CONFIG = "application/vnd.fosterstack.cache-archive.config.v1+json"
M_FILE = "application/vnd.fosterstack.cache-archive.file.v1"


def die(msg, rc=2):
    sys.stderr.write("archive-verify.py: %s\n" % msg)
    sys.exit(rc)


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def is_hex(text):
    return len(text) == 64 and set(text) <= LOWER_HEX


def is_digest(text):
    return isinstance(text, str) and text.startswith("sha256:") and is_hex(text[7:])


def safe_name(name):
    return isinstance(name, str) and all(c and c[0] != "." and set(c) <= NAME_CHARS for c in name.split("/"))


def load_pointer(path):
    """Return (digest 'sha256:<hex>', {name: sha256}); refuse anything but the exact schema."""
    try:
        with open(path, "rb") as f:
            d = json.loads(f.read().decode("utf-8"))
    except (OSError, ValueError) as e:
        die("pointer %s is not readable JSON: %s" % (path, e))
    if not isinstance(d, dict) or sorted(d) != ["artifact", "files", "schema"]:
        die("pointer %s must hold exactly schema, artifact and files" % path)
    if type(d["schema"]) is not int or d["schema"] != 1:
        die("pointer %s: schema must be the number 1" % path)
    prefix = REPO + "@sha256:"
    artifact = d["artifact"]
    if not (isinstance(artifact, str) and artifact.startswith(prefix) and is_hex(artifact[len(prefix):])):
        die("pointer %s: artifact must be %s@sha256:<64 lower-case hex> (by digest only)" % (path, REPO))
    files = d["files"]
    if not isinstance(files, list) or not files:
        die("pointer %s: files must be a non-empty list" % path)
    want, last = {}, None
    for e in files:
        if not isinstance(e, dict) or sorted(e) != ["name", "sha256"]:
            die("pointer %s: each file must hold exactly name and sha256" % path)
        n, h = e["name"], e["sha256"]
        if not safe_name(n):
            die("pointer %s: unsafe file name %r" % (path, n))
        if not isinstance(h, str) or not is_hex(h):
            die("pointer %s: %s: sha256 must be 64 lower-case hex" % (path, n))
        if last is not None and n <= last:
            die("pointer %s: files must be sorted and unique (at %s)" % (path, n))
        last = n
        want[n] = h
    return "sha256:" + artifact[len(prefix):], want


def scan(d):
    """{name: sha256} of the regular files under d; also the problems: symlinks, other entries, empty directories."""
    have, extra = {}, []
    if not os.path.isdir(d) or os.path.islink(d):
        die("%s is not a directory" % d, 1)
    for root, dirs, files in os.walk(d):
        for n in sorted(dirs):
            p = os.path.join(root, n)
            rel = os.path.relpath(p, d)
            if os.path.islink(p):
                extra.append("%s (a symlink)" % rel)
            elif not any(True for _ in os.scandir(p)):
                extra.append("%s (an empty directory)" % rel)
        for n in sorted(files):
            p = os.path.join(root, n)
            rel = os.path.relpath(p, d)
            if os.path.islink(p) or not os.path.isfile(p):
                extra.append("%s (not a regular file)" % rel)
                continue
            with open(p, "rb") as f:
                have[rel] = sha(f.read())
    return have, extra


def verify_dir(d, want):
    have, odd = scan(d)
    missing = sorted(set(want) - set(have))
    extra = sorted(set(have) - set(want))
    altered = sorted(n for n in want if n in have and have[n] != want[n])
    problems = (["missing: %s" % n for n in missing] + ["extra: %s" % n for n in extra]
                + ["altered: %s" % n for n in altered] + ["extra: %s" % n for n in odd])
    return problems


def cmd_verify(a):
    digest, want = load_pointer(a.pointer)
    pushed = a.pushed_digest
    if pushed is not None and not is_digest(pushed):
        die("--pushed-digest must be sha256:<64 lower-case hex>")
    if pushed is not None and pushed != digest:
        die("the pointer names %s but the job pushed %s" % (digest, pushed), 1)
    try:
        problems = verify_dir(a.dir, want)
    except OSError as e:
        die("%s cannot be read: %s" % (a.dir, e))
    if problems:
        die("%s does not match the pointer:\n  %s" % (a.dir, "\n  ".join(problems)), 1)


def cmd_pointer_check(a):
    load_pointer(a.pointer)


def cmd_artifact(a):
    digest, _ = load_pointer(a.pointer)
    print("%s@%s" % (REPO, digest))


def cmd_make_pointer(a):
    digest = a.digest
    if not is_digest(digest):
        die("--digest must be sha256:<64 lower-case hex>")
    have, odd = scan(a.dir)
    if odd:
        die("%s holds what a pointer cannot name:\n  %s" % (a.dir, "\n  ".join(sorted(odd))), 1)
    if not have:
        die("%s holds no file" % a.dir, 1)
    for rel in sorted(have):
        if not safe_name(rel):
            die("%s: file names are letters, digits and . _ + ~ - only, never starting with a dot" % rel)
    doc = {"schema": 1, "artifact": "%s@%s" % (REPO, digest),
           "files": [{"name": n, "sha256": have[n]} for n in sorted(have)]}
    out = a.out
    tmp = "%s.tmp-%s" % (out, os.urandom(8).hex())
    with open(tmp, "x", encoding="utf-8") as f:
        f.write(json.dumps(doc, indent=1) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, out)


def put(layout, data):
    h = sha(data)
    with open(os.path.join(layout, "blobs", "sha256", h), "wb") as f:
        f.write(data)
    return "sha256:" + h


def cmd_pack(a):
    d, layout = a.dir, a.layout
    if not os.path.isdir(d) or os.path.islink(d):
        die("%s is not a directory" % d)
    have, odd = scan(d)
    if odd:
        die("%s holds what the archive cannot hold:\n  %s" % (d, "\n  ".join(sorted(odd))))
    if not have:
        die("%s holds no file" % d)
    names = sorted(have)
    for rel in names:
        if not safe_name(rel):
            die("%s: file names are letters, digits and . _ + ~ - only, never starting with a dot" % rel)
    if os.path.exists(layout):
        die("%s exists" % layout)
    os.makedirs(os.path.join(layout, "blobs", "sha256"))
    layers = []
    for rel in names:
        with open(os.path.join(d, rel), "rb") as f:
            data = f.read()
        m = APK.fullmatch(rel.split("/")[-1])
        digest = put(layout, data)
        layers.append({"mediaType": M_FILE, "digest": digest, "size": len(data),
                       "annotations": {T_TITLE: rel, T_VERSION: m.group(2) if m else "", T_SHA: digest[7:]}})
    config_bytes = canon({"schema": 1, "files": [x["annotations"][T_TITLE] for x in layers]})
    config = put(layout, config_bytes)
    manifest = {"schemaVersion": 2, "mediaType": M_MANIFEST,
                "config": {"mediaType": M_CONFIG, "digest": config, "size": len(config_bytes)},
                "layers": layers}
    raw = canon(manifest)
    md = put(layout, raw)
    with open(os.path.join(layout, "oci-layout"), "wb") as f:
        f.write(canon({"imageLayoutVersion": "1.0.0"}))
    with open(os.path.join(layout, "index.json"), "wb") as f:
        f.write(canon({"schemaVersion": 2, "manifests": [{"mediaType": M_MANIFEST, "digest": md, "size": len(raw)}]}))
    print("%s@%s" % (REPO, md))


def blob(layout, digest):
    if not is_digest(digest):
        die("bad digest %r in the artifact" % digest, 1)
    p = os.path.join(layout, "blobs", "sha256", digest[7:])
    try:
        with open(p, "rb") as f:
            data = f.read()
    except OSError:
        die("the artifact lacks the blob %s" % digest, 1)
    if sha(data) != digest[7:]:
        die("the blob %s does not hash to its name" % digest, 1)
    return data


def cmd_unpack(a):
    digest, want = load_pointer(a.pointer)
    layout, out = a.layout, a.out
    if os.path.lexists(out):
        die("%s exists" % out)
    try:
        with open(os.path.join(layout, "index.json"), "rb") as f:
            idx = json.loads(f.read().decode("utf-8"))
        ms = idx["manifests"]
        if not (isinstance(ms, list) and len(ms) == 1 and ms[0]["digest"] == digest):
            raise ValueError("wrong manifest list")
    except (OSError, ValueError, KeyError, TypeError):
        die("the layout's index.json does not name exactly the committed manifest %s" % digest, 1)
    raw = blob(layout, digest)
    try:
        manifest = json.loads(raw.decode("utf-8"))
        layers = manifest["layers"]
        if not isinstance(layers, list):
            raise ValueError("layers is not a list")
    except (ValueError, KeyError):
        die("the manifest is not an archive manifest", 1)
    got = {}
    for L in layers:
        try:
            ann = L["annotations"]
            name, h = ann[T_TITLE], ann[T_SHA]
            ld = L["digest"]
        except (KeyError, TypeError):
            die("a layer lacks its annotations", 1)
        if not safe_name(name):
            die("unsafe layer name %r" % name, 1)
        if name in got:
            die("%s appears twice in the artifact" % name, 1)
        if h != str(ld)[7:]:
            die("%s: the layer does not match its sha256 annotation" % name, 1)
        got[name] = h
    # the artifact must be exactly the pointer's list before anything is written
    bad = ["missing: %s" % n for n in sorted(set(want) - set(got))] \
        + ["extra: %s" % n for n in sorted(set(got) - set(want))] \
        + ["altered: %s" % n for n in sorted(n for n in want if n in got and got[n] != want[n])]
    if bad:
        die("the artifact does not match the pointer:\n  %s" % "\n  ".join(bad), 1)
    stage = out + ".stage"
    if os.path.lexists(stage):
        die("%s exists" % stage)
    # a terminating signal during the extraction must run the cleanup below: the default SIGTERM action ends the
    # process without it
    # (REQ-ARCHIVE-001-AC6: an interrupted pull leaves nothing at the output path or beside it)
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        for L in layers:
            p = os.path.join(stage, L["annotations"][T_TITLE])
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "xb") as f:
                f.write(blob(layout, L["digest"]))
            os.chmod(p, 0o644)
        os.rename(stage, out)
    except BaseException:
        _ignore_signals()           # whatever failed, the cleanup that follows is not interrupted by a signal
        if os.path.lexists(stage):  # a failed or interrupted extraction leaves neither the stage nor the output
            shutil.rmtree(stage)
        raise


def _stop(signum, frame):
    _ignore_signals()          # a second signal must not interrupt the cleanup the first one starts
    raise SystemExit(128 + signum)


def _ignore_signals():
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    signal.signal(signal.SIGINT, signal.SIG_IGN)


COMMANDS = (("verify", cmd_verify, ("--pointer", "--dir"), ("--pushed-digest",)),
            ("pointer-check", cmd_pointer_check, ("--pointer",), ()),
            ("artifact", cmd_artifact, ("--pointer",), ()),
            ("pack", cmd_pack, ("--dir", "--layout"), ()),
            ("unpack", cmd_unpack, ("--pointer", "--layout", "--out"), ()),
            ("make-pointer", cmd_make_pointer, ("--dir", "--digest", "--out"), ()))


def main(argv):
    parser = argparse.ArgumentParser(prog="archive-verify.py", allow_abbrev=False)
    commands = parser.add_subparsers(required=True)
    for name, func, required, optional in COMMANDS:
        command = commands.add_parser(name, allow_abbrev=False)
        for option in required:
            command.add_argument(option, required=True)
        for option in optional:
            command.add_argument(option)
        command.set_defaults(func=func)
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main(sys.argv[1:])
