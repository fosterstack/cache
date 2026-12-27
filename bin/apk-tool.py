#!/usr/bin/env python3
"""Read an apk the build made: digest, signer, signature check, files and inputs manifest.

  apk-tool.py digest APK             sha256:<hex> of the control and data streams; re-signing never changes it
  apk-tool.py signer APK             the signing key's file name (<name>.rsa.pub), or "unsigned"
  apk-tool.py verify APK PUBKEY      "verified:<name>" when the signature is valid for the key file PUBKEY
  apk-tool.py control APK OUT        the control stream as stored (the bytes the signature covers) into new file OUT
  apk-tool.py attach-signature APK SIG OUT
                                     a copy of APK in new file OUT, signed .SIGN.RSA256.release.rsa.pub = SIG
  apk-tool.py cat APK MEMBER         one file of the data stream
  apk-tool.py members APK            one line per data entry: <d|f|l> <mode in octal> <name>
  apk-tool.py inputs-manifest --apk APK --melange-lock FILE --out FILE
                                     the melange lock and the build environment the apk records, which the lock
                                     must hold, as JSON
Exit codes: 0 ok, 1 the check failed, 2 refused (unreadable or malformed input).
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apk_sections                      # noqa: E402

OPENSSL = "/usr/bin/openssl"
SIGN_PREFIX = ".SIGN.RSA256."


def refuse(msg, code=2):
    print("apk-tool: " + msg, file=sys.stderr)
    sys.exit(code)


def sections(path):
    """(signature or None, control, data) of an apk"""
    with open(path, "rb") as f:
        found = apk_sections.streams(f.read())
    if len(found) not in (2, 3):
        refuse("%s has %d gzip streams; an apk is signature + control + data or control + data" % (path, len(found)))
    signature = found[0] if len(found) == 3 else None
    return signature, found[-2], found[-1]


def signature_member(path, signature):
    """(key name, signature bytes) of the signature stream's one member"""
    with tarfile.open(fileobj=io.BytesIO(signature), mode="r:gz") as tar:
        [entry] = tar.getmembers()
        key = entry.name.removeprefix(SIGN_PREFIX)
        if key in ("", entry.name):
            refuse("unrecognised signature member %s in %s" % (entry.name, path))
        return key, tar.extractfile(entry).read()


def cmd_digest(a):
    _, control, data = sections(a.apk)
    digest = hashlib.sha256()
    for stream in (control, data):
        digest.update(len(stream).to_bytes(8, "big") + stream)
    print("sha256:" + digest.hexdigest())


def write_new(path, data):
    with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as f:
        f.write(data)


def cmd_control(a):
    write_new(a.out, sections(a.apk)[1])


def cmd_attach_signature(a):
    with open(a.sig, "rb") as f:
        sig = f.read()
    if not sig:
        refuse("the signature file %s is empty" % a.sig)
    _, control, data = sections(a.apk)
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w", format=tarfile.GNU_FORMAT) as t:
        i = tarfile.TarInfo(".SIGN.RSA256.release.rsa.pub")
        i.size, i.mtime, i.mode = len(sig), 0, 0o644
        t.addfile(i, io.BytesIO(sig))
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode="wb", mtime=0) as g:
        # no end-of-archive blocks: apk reads the three streams as one tar, and they would hide .PKGINFO
        g.write(tar.getvalue()[:512 + (len(sig) + 511) // 512 * 512])
    write_new(a.out, gz.getvalue() + control + data)


def cmd_signer(a):
    signature = sections(a.apk)[0]
    print(signature_member(a.apk, signature)[0] if signature else "unsigned")


def cmd_verify(a):
    """openssl checks the member's RSA signature over the control stream as stored; the control's datahash binds the
    data stream to it (REQ-BUILDAPK-001-AC4, AC7)"""
    signature, control, data = sections(a.apk)
    if not signature:
        refuse("%s is unsigned: nothing to verify" % a.apk, 1)
    key, signed = signature_member(a.apk, signature)
    try:
        recorded = apk_sections.datahash(control)
    except ValueError:
        refuse("%s: the control section has no single datahash line" % a.apk, 1)
    if recorded != hashlib.sha256(data).hexdigest():
        refuse("%s: the data section does not match the datahash the signature covers" % a.apk, 1)
    with tempfile.NamedTemporaryFile() as sig:
        sig.write(signed)
        sig.flush()
        result = subprocess.run([OPENSSL, "dgst", "-sha256", "-verify", a.pubkey, "-signature", sig.name],
                                input=control, capture_output=True)
    if result.returncode:
        refuse("%s: the signature does not verify against %s" % (a.apk, a.pubkey), 1)
    print("verified:" + key)


def cmd_cat(a):
    content = apk_sections.read_member(sections(a.apk)[2], a.member)
    if content is None:
        refuse("%s is not in %s" % (a.member, a.apk))
    sys.stdout.buffer.write(content)


def cmd_members(a):
    with tarfile.open(fileobj=io.BytesIO(sections(a.apk)[2]), mode="r:gz") as tar:
        for m in tar:
            print("%s %04o %s" % ("d" if m.isdir() else "f" if m.isfile() else "l", m.mode, m.name))


def cmd_inputs_manifest(a):
    import yaml
    recipe = apk_sections.read_member(sections(a.apk)[1], ".melange.yaml")
    if recipe is None:
        refuse("%s has no .melange.yaml in its control section" % a.apk)
    try:
        env = yaml.safe_load(recipe)["environment"]["contents"]["packages"]
    except yaml.YAMLError as e:
        refuse("cannot read the build environment: %s" % e)
    if not isinstance(env, list) or not all(isinstance(p, str) for p in env):
        refuse("the build environment in %s lists a package that is not a plain string" % a.apk, 1)
    if not env:
        refuse("the build environment in %s lists no packages: it proves nothing about the inputs" % a.apk, 1)
    with open(a.melange_lock) as f:
        lock = [line for line in f.read().splitlines() if line.strip()]
    missing = sorted(set(env) - set(lock))
    if missing:
        refuse("the build environment in the apk has packages that are not in the melange lock: "
               + ", ".join(missing), 1)
    with open(a.out, "w") as f:
        json.dump({"melange_lock": sorted(lock), "apk_environment": sorted(env)}, f, indent=1, sort_keys=True)
        f.write("\n")


COMMANDS = (("digest", cmd_digest, ("apk",)),
            ("signer", cmd_signer, ("apk",)),
            ("verify", cmd_verify, ("apk", "pubkey")),
            ("control", cmd_control, ("apk", "out")),
            ("attach-signature", cmd_attach_signature, ("apk", "sig", "out")),
            ("cat", cmd_cat, ("apk", "member")),
            ("members", cmd_members, ("apk",)),
            ("inputs-manifest", cmd_inputs_manifest, ("--apk", "--melange-lock", "--out")))


def main(argv):
    parser = argparse.ArgumentParser(prog="apk-tool.py", allow_abbrev=False)
    commands = parser.add_subparsers(required=True)
    for name, func, arguments in COMMANDS:
        command = commands.add_parser(name, allow_abbrev=False)
        for argument in arguments:
            command.add_argument(argument, **({"required": True} if argument.startswith("--") else {}))
        command.set_defaults(func=func)
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except (OSError, ValueError, KeyError, TypeError, zlib.error, tarfile.TarError) as e:
        refuse(str(e))


if __name__ == "__main__":
    main(sys.argv[1:])
