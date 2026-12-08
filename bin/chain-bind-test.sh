#!/usr/bin/env bash
# proves: REQ-CHAIN-004-AC12, REQ-CHAIN-004-AC13, REQ-CHAIN-004-AC3, REQ-CHAIN-004-AC9, REQ-CHAIN-005-AC7, REQ-REL-017-AC12 — the assemble job binds every file it uses to the verified record (rule 58); digests.json and items.json are what an honest merge writes; Rebuild binds the same way
#
# The REAL chain-verify.py subcommands that bin/chain-test-harness.py only fakes. Needs: python3, ubuntu-24.04 or macOS. No network, no keys.
# Records are DSSE envelopes built here (the shape of Witness 0.12.0's collections): `bind` and `items-*` never check a
# signature, because the
# `verify` line that runs right before `bind` in the stage script does that (the script order is pinned in bin/chain-build-wiring-test.sh).
# Every command runs from the repository root of a throw-away tree with RELATIVE paths, as the stage scripts do.
#
# THE CLI THIS TEST ASSUMES:
#   chain-verify.py bind --step apk --record REC.json --dir DIR --as PREFIX      (--dir and --as are relative paths)
#     REC.json   the Witness collection of the apk matrix job (step apk). Its Statement holds product
#                subjects https://witness.dev/attestations/product/v0.1/file:PREFIX/<path relative to DIR> with digests {sha256, gitoid...}.
#                Witness runs from the repo root, so the artifact DIR is the job's `out` and PREFIX is out (in-toto-witness
#                docs/tutorials/artifact-policy.md:58-70).
#     exit 0 only when EVERY regular file under DIR is the product the record holds under PREFIX/<its path> with the same sha256, and the record
#     holds no product under PREFIX/ that has no file in DIR. Exit 1, first stderr line `refused at build: <cause>:
#     <paths>` (the paths
#     it names, space separated, as PREFIX/<path>), cause one of
#       digest   a file's sha256 differs from the product's; a file has no product; a product has no file; two products for one name;
#                a subject of another kind (material) for the name does not count; a product with no sha256 key
#       step     the record's collection name is not the --step (a record of another step given to --step apk)
#       empty    DIR holds no file
#       symlink  DIR holds a symbolic link, to a file or to a directory, dangling or not (what it points at is not what the record covers)
#       hidden   DIR holds a file or directory whose name starts with a dot. upload-artifact leaves hidden files out of an artifact by default, so a
#                dotfile in out/ would be a product with no file after the upload: refused here instead of relied on
#       record   the file is not a DSSE envelope of a Witness collection
#     Exit 2 (usage, never a pass): an unreadable record, a missing option, --dir or --as absolute or holding `..`, an unknown --step.
#   chain-verify.py bind --local --step apk --record STEP-collection.local.json --dir DIR --as PREFIX (the Witness move,
#   owner Oct 22)
#     Build's Witness records are made inside the building job with a throwaway key, so they are UNTRUSTED until Sign
#     re-signs them
#     keyless. The building jobs' assemble steps still bind their files to the record they just made: --local says the record is such a file. It is a
#     DSSE envelope of a Witness collection whose NAME ends in .local.json (the throwaway-key form: signatures [{keyid, sig}], no certificate), and the
#     product binding is the same as without --local; no signature or identity is checked (there is nothing to check). WITHOUT --local a record whose name
#     ends in .local.json is refused (cause record: an unsigned local record is not a trusted record), and WITH --local a record whose name does not end in
#     .local.json is refused (cause record) too, so a signed record can never pass as a local one nor the reverse. Step names, snapshot steps and the other
#     causes are as without --local.
#   chain-verify.py sign-records --stage build|release --template T.json --digests FILE --out DIR --record-dir D...
#   [--artifacts-dir A]
#     Sign's check-and-stage step. Each --record-dir D holds exactly one <step>-collection.local.json (step apk, build
#     or scanners for
#     --stage build) and its data files (digests.json, items.json); a snapshot- step, another step, a record whose name
#     is not
#     <step>-collection.local.json, two records, or a file that is neither is refused. The record is a DSSE envelope of
#     a Witness collection
#     whose name is the step, whose attestors are EXACTLY environment, git, material, command-run and product, which
#     names no token variable
#     or value (record-env) and whose git commit is the run's commit (RELEASE_COMMIT, a 40-hex). The policy is made from
#     --template, the
#     run's GITHUB_REF and GITHUB_EVENT_NAME and RELEASE_TAG (vX.Y.Z): the pushed tag, or a workflow_dispatch on main.
#     Every artifact file
#     Sign RECEIVES (the files under A/<D-name>/ and the data files of D) must be a product of the record with the same
#     sha256; the required
#     names are digests.json and items.json (build) and check-results/govulncheck.json (scanners); the two OCI layouts
#     out/production and
#     out/fips are never received. On success it writes, per record, OUT/<D-name>/<step>-collection.payload (the DSSE
#     payload, byte for
#     byte) and the data files unchanged, and prints one line per record
#     `OUT/<D-name>/<step>-collection.payload<TAB>signed/<D-name>/<step>-collection.json`. Any refusal: exit 1, `refused
#     at <build|sign>:
#     <reason>`, and OUT is not created. Exit 2: --out exists, a usage error.
#     --stage release (ruling Q-e, REQ-CHAIN-007-AC1): exactly two --record-dir, witness-release-verify and witness-release-publish (the folder is witness-<step> for its record's
#     step), each holding only <step>-collection.local.json (step release-verify / release-publish; any other step, a snapshot name, a third or a missing folder, or a data file is refused),
#     the same record checks as the other stages (DSSE, collection name, no token, exactly the five attestors, Sign's ref, the run's commit), exactly one material subject
#     file:witness-build/digests.json equal to --digests, no product or data-file matching, and neither --expect-digests nor --artifacts-dir; the staged tree is
#     OUT/<folder>/<step>-collection.payload and the plan lines are `OUT/<folder>/<step>-collection.payload<TAB>signed/<folder>/<step>-collection.json`.
#   chain-verify.py items-apk --out-dir out/ARCH --result FILE
#     reads the apks in out/ARCH by their names (fscache-VERSION-r0.apk for standard, fscache-fips-VERSION-r0.apk for fips; exactly one each) and
#     writes the fragment {"arch","items"}. The apk item is `python3 bin/apk-tool.py digest APK`, run from the working directory (cache's tool, by
#     name: the sections it covers are cache's to change; this test only needs it to differ from the whole-file sha256 and to ignore the signature).
#     The binary item is the sha256 of the stdout of `python3 bin/apk-tool.py cat APK usr/bin/fscache`. The modules SBOM and the inputs manifest
#     items are read from out/ (the parent of --out-dir), and the index item from out/ARCH/APKINDEX.tar.gz. A file or directory whose name starts
#     with a dot under out/ is refused (exit 1, cause hidden), like bind.
#   chain-verify.py items-merge --fragment F... --images DIR --archives DIR --version V --archive DIR [--digests FILE] --items FILE
#     merges the fragments and adds the image, manifest, lock and SBOM items from DIR (the files assemble-image.sh writes), the archive items from
#     --archives (the four Linux archives, goreleaser's names) and archive-checksums from --archive; writes --items and (optionally) --digests.
#     Exit 1 with nothing written, first line `refused at build: <cause>: <names>`: digest (two fragments naming one item with different values),
#     arch (the fragments are not exactly one for x86_64 and one for aarch64: a missing or a doubled architecture is named), missing (an input file
#     is missing), unexpected (a fragment names an item the committed list does not have).
# The items layout and the archive file names are the oracle's: bin/chain-test-harness.py documents them.
exec python3 - "$(cd "$(dirname "$0")/.." && pwd)" <<'PY'
import atexit, base64, hashlib, importlib.util, json, os, shutil, subprocess, sys, tempfile

root = sys.argv[1]
CV = root + "/bin/chain-verify.py"
spec = importlib.util.spec_from_file_location("h", root + "/bin/chain-test-harness.py")
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)
work = tempfile.mkdtemp()
atexit.register(shutil.rmtree, work, ignore_errors=True)      # a failing or aborted run leaves nothing in TMPDIR
passed = failed = 0
PRODUCT = "https://witness.dev/attestations/product/v0.1/file:"
MATERIAL = "https://witness.dev/attestations/material/v0.1/file:"
FILES = {"x86_64/fscache-0.3.0-r0.apk": b"SIG:assembly\napk-x", "x86_64/APKINDEX.tar.gz": b"index", "items-apk.json": b"{}"}


def check(label, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print("ok   " + label)
    else:
        failed += 1
        print("FAIL %s %s" % (label, detail))


def run(args, cwd, cv=None):
    cv = cv or CV
    try:
        p = subprocess.run([sys.executable, cv] + args, capture_output=True, text=True, cwd=cwd, timeout=60)
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after 60 seconds"
    return p.returncode, p.stdout, p.stderr


def record(path, subjects, name="apk"):
    statement = {"_type": "https://in-toto.io/Statement/v0.1", "predicateType": "https://witness.testifysec.com/attestation-collection/v0.1",
                 "subject": subjects, "predicate": {"name": name, "attestations": []}}
    payload = base64.b64encode(json.dumps(statement).encode()).decode()
    json.dump({"payloadType": "application/vnd.in-toto+json", "payload": payload, "signatures": []}, open(path, "w"))


def subject(name, data, kind=PRODUCT, sha_key=True):
    digest = {"gitoid:sha1": "gitoid:blob:sha1:" + "0" * 40}
    if sha_key:
        digest["sha256"] = hashlib.sha256(data).hexdigest()
    return {"name": kind + name, "digest": digest}


def tree(name, files=FILES):
    """A throw-away repository root with the artifact in dir/ and the record in rec.json."""
    d = "%s/%s" % (work, name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d + "/dir")
    for rel, data in files.items():
        os.makedirs(os.path.dirname("%s/dir/%s" % (d, rel)), exist_ok=True)
        open("%s/dir/%s" % (d, rel), "wb").write(data)
    return d


def good_subjects(files=FILES):
    return [subject("out/" + rel, data) for rel, data in files.items()]


def bind(label, d, want_rc, cause=None, names=None, step="apk", flags=(), **override):
    """Run bind from the root d with relative paths, and judge the exit code, the first line and the exact set of paths it names."""
    args = {"--step": step, "--record": "rec.json", "--dir": "dir", "--as": "out"}
    args.update({"--" + k: v for k, v in override.items()})
    rc, out, err = run(["bind"] + list(flags) + [x for kv in args.items() for x in kv], d)
    first = err.split("\n", 1)[0]
    ok = rc == want_rc and "Traceback" not in err
    if want_rc == 1:
        ok = ok and first.startswith("refused at build: %s: " % cause)
        ok = ok and (names is None or set(first.split(": ", 2)[2].split()) == set(names))
    check(label, ok, "exit %s, first line %r" % (rc, first[:160]))


check("bin/chain-verify.py exists", os.path.exists(CV), "(every case below needs it)")
# ---- bind ----------------------------------------------------------------------------------------------------------------------------
APK, INDEX, FRAG = "out/x86_64/fscache-0.3.0-r0.apk", "out/x86_64/APKINDEX.tar.gz", "out/items-apk.json"
d = tree("ok")
record(d + "/rec.json", good_subjects())
bind("bind: every file is the product the record holds", d, 0)

d = tree("flip")
record(d + "/rec.json", good_subjects())
open(d + "/dir/x86_64/fscache-0.3.0-r0.apk", "ab").write(b"x")
bind("bind: one changed byte in a file is refused and names it", d, 1, "digest", [APK])

d = tree("nosubject")
record(d + "/rec.json", [s for s in good_subjects() if not s["name"].endswith("items-apk.json")])
bind("bind: a file with no product in the record is refused", d, 1, "digest", [FRAG])

d = tree("nofile")
record(d + "/rec.json", good_subjects() + [subject("out/x86_64/extra.apk", b"e")])
bind("bind: a product with no file in the artifact is refused", d, 1, "digest", ["out/x86_64/extra.apk"])

d = tree("material")
record(d + "/rec.json", [subject("out/" + r, b, MATERIAL if r == "items-apk.json" else PRODUCT) for r, b in FILES.items()])
bind("bind: a material subject of the right name is not the product", d, 1, "digest", [FRAG])

d = tree("two")
record(d + "/rec.json", good_subjects() + [subject("out/items-apk.json", b"other")])
bind("bind: two products for one name are refused", d, 1, "digest", [FRAG])

d = tree("bak")
record(d + "/rec.json", [subject("out/" + r + (".bak" if r == "items-apk.json" else ""), b) for r, b in FILES.items()])
bind("bind: a product named items-apk.json.bak does not cover items-apk.json", d, 1, "digest", [FRAG, FRAG + ".bak"])

d = tree("nosha")
record(d + "/rec.json", [subject("out/" + r, b, sha_key=(r != "items-apk.json")) for r, b in FILES.items()])
bind("bind: a product with a gitoid digest and no sha256 is refused", d, 1, "digest", [FRAG])

d = tree("wrongstep")
record(d + "/rec.json", good_subjects(), name="rapk")
bind("bind: a Rebuild apk record (step rapk) given to Build (--step apk) is refused", d, 1, "step", ["rapk"])
d = tree("snapwrong2")
record(d + "/rec.json", good_subjects(), name="snapshot-apk")
bind("bind: a snapshot record given to the release step (--step apk) is refused as another step", d, 1, "step", ["snapshot-apk"])
d = tree("snapevil")
record(d + "/rec.json", good_subjects(), name="snapshot-evil")
bind("bind: a step that is not apk is a usage error", d, 2, step="snapshot-evil")

d = tree("prefix")
record(d + "/rec.json", [subject("other/" + r, b) for r, b in FILES.items()])
bind("bind: the same bytes under another prefix are not the files of --as out", d, 1, "digest", [APK, INDEX, FRAG])

d = tree("empty", {})
record(d + "/rec.json", good_subjects())
bind("bind: an empty artifact directory is refused", d, 1, "empty")

d = tree("link")
record(d + "/rec.json", good_subjects())
os.symlink("/etc/passwd", d + "/dir/x86_64/link")
bind("bind: a symbolic link to a file is refused", d, 1, "symlink", ["out/x86_64/link"])
d = tree("dirlink")
record(d + "/rec.json", good_subjects())
os.symlink("/etc", d + "/dir/x86_64/etc")
bind("bind: a symbolic link to a directory is refused (it is not walked into)", d, 1, "symlink", ["out/x86_64/etc"])
d = tree("dangling")
record(d + "/rec.json", good_subjects())
os.symlink("/nonexistent/target", d + "/dir/x86_64/gone")
bind("bind: a dangling symbolic link is refused", d, 1, "symlink", ["out/x86_64/gone"])

HIDDEN = dict(FILES, **{".secret": b"s"})
d = tree("hidden", HIDDEN)
record(d + "/rec.json", good_subjects(HIDDEN))
bind("bind: a dotfile in the artifact is refused even when the record holds it (upload-artifact would drop it)", d, 1, "hidden", ["out/.secret"])
HIDDIR = dict(FILES, **{"x86_64/.cache/x": b"s"})
d = tree("hiddendir", HIDDIR)
record(d + "/rec.json", good_subjects(HIDDIR))
bind("bind: a dot directory in the artifact is refused", d, 1, "hidden", ["out/x86_64/.cache"])

d = tree("bare")
json.dump({"_type": "x", "predicate": {}}, open(d + "/rec.json", "w"))
bind("bind: a record that is not a DSSE envelope is refused", d, 1, "record")
d = tree("unreadable")
bind("bind: an unreadable record is a usage error, never a pass", d, 2)
d = tree("abs")
record(d + "/rec.json", good_subjects())
bind("bind: an absolute --as is a usage error", d, 2, **{"as": "/out"})
d = tree("absdir")
record(d + "/rec.json", good_subjects())
bind("bind: an absolute --dir is a usage error", d, 2, dir=d + "/dir")
d = tree("dots")
record(d + "/rec.json", good_subjects())
bind("bind: a --dir holding .. is a usage error", d, 2, dir="dir/../dir")
d = tree("step")
record(d + "/rec.json", good_subjects())
bind("bind: an unknown --step is a usage error", d, 2, step="build")


# ---- items-apk: the apk digest is cache's `apk-tool.py digest`, not the whole-file sha256 ---------------------------------------------------
def apk_tree(name, tag="v0.3.0", key="assembly", edit=None):
    """A throw-away root with out/x86_64 laid out as the apk job leaves it, and the fake apk-tool in bin/."""
    d = "%s/%s" % (work, name)
    shutil.rmtree(d, ignore_errors=True)
    for rel, data in h.out_files("x86_64", tag).items():
        if rel.endswith(".apk"):
            data = h.apk_bytes("fips" if "fips" in rel else "baselayout" if "baselayout" in rel else "standard", "x86_64", tag, key)
        h.write("%s/out/%s" % (d, rel), data)
    h.write(d + "/bin/apk-tool.py", h.FAKE_APKTOOL, 0o755)
    if edit:
        edit(d)
    return d


def fragment_of(d):
    rc, out, err = run(["items-apk", "--out-dir", "out/x86_64", "--result", "frag.json"], d, cv=APK_CV)
    return rc, (json.load(open(d + "/frag.json")) if rc == 0 and os.path.exists(d + "/frag.json") else None), err


def flip_a_byte(d):
    open(d + "/out/x86_64/fscache-0.3.0-r0.apk", "ab").write(b"!")


def add_second_apk(d):
    h.write(d + "/out/x86_64/fscache-0.3.1-r0.apk", h.apk_bytes("standard", "x86_64", "v0.3.1"))


def add_dotfile(d):
    h.write(d + "/out/.cache/x", b"s")


# S2: the apk digests come from the interpreter that runs the verifier and the apk-tool.py beside chain_items.py, not from PATH's python3 and the current directory's bin/
def verifier_copy(name):
    """A copy of the verifier's tree whose bin/ holds the fake apk-tool: the one items-apk must use, wherever it is run from."""
    c = "%s/%s" % (work, name)
    shutil.rmtree(c, ignore_errors=True)
    os.makedirs(c + "/bin")
    shutil.copytree(root + "/.github/policy", c + "/.github/policy")
    for f in ("chain-verify.py", "chain_common.py", "chain_hostile.py", "chain_items.py"):
        shutil.copy(root + "/bin/" + f, c + "/bin/" + f)
    h.write(c + "/bin/apk-tool.py", h.FAKE_APKTOOL, 0o755)
    return c + "/bin/chain-verify.py"


def run_items_apk(cv, d, path):
    p = subprocess.run([sys.executable, cv, "items-apk", "--out-dir", "out/x86_64", "--result", "frag.json"], capture_output=True, text=True, cwd=d,
                       env=dict(os.environ, PATH=path), timeout=60)
    return p.returncode, (json.load(open(d + "/frag.json")) if p.returncode == 0 and os.path.exists(d + "/frag.json") else None), p.stderr


APK_CV = verifier_copy("cvcopy")
d1 = apk_tree("apk1")
rc, frag1, err = fragment_of(d1)
whole = hashlib.sha256(open(d1 + "/out/x86_64/fscache-0.3.0-r0.apk", "rb").read()).hexdigest()
check("items-apk: the items are exactly the oracle's (apk by apk-tool digest, binary by apk-tool cat), and the apk item is not the whole-file sha256",
      rc == 0 and frag1 == h.fragment("x86_64", "v0.3.0") and frag1["items"]["apk-standard-x86_64"] != "sha256:" + whole, "exit %s %s" % (rc, err[:120]))
rc, frag2, err = fragment_of(apk_tree("apk2", key="release"))
check("items-apk: the same apk re-signed with another key has the same apk and binary items (the signature is not covered)",
      rc == 0 and frag1 and frag2 and frag1["items"] == frag2["items"], "exit %s" % rc)
rc, frag3, err = fragment_of(apk_tree("apk3", edit=flip_a_byte))
check("items-apk: one changed byte outside the signature changes the apk and the binary item",
      rc == 0 and frag1 and frag3 and all(frag1["items"][k] != frag3["items"][k] for k in ("apk-standard-x86_64", "binary-standard-x86_64")), "exit %s" % rc)
rc, frag4, err = fragment_of(apk_tree("apk4", tag="v0.3.0-rc1"))
check("items-apk: a release candidate's apk (fscache-0.3.0_rc1-r0.apk, PROPOSED) is found by its variant",
      rc == 0 and frag4 == h.fragment("x86_64", "v0.3.0-rc1"), "exit %s %s" % (rc, err[:120]))
rc, frag4b, err = fragment_of(apk_tree("apk4b", tag="v0.0.0-rc.1"))
check("items-apk: a SNAPSHOT build's apks (fscache-0.0.0_rc1-r0.apk and the fips one) are found and itemized (the 0.0.0 refusal is the verifiers')",
      rc == 0 and frag4b == h.fragment("x86_64", "v0.0.0-rc.1"), "exit %s %s" % (rc, err[:120]))
rc, _, err = fragment_of(apk_tree("apk5", edit=add_second_apk))
check("items-apk: two standard apks in one directory are refused (exactly one per variant)",
      rc == 1 and err.startswith("refused at build"), "exit %s %s" % (rc, err[:100]))
rc, _, err = fragment_of(apk_tree("apk6", edit=add_dotfile))
check("items-apk: a dot directory under out/ is refused (upload-artifact would drop it)",
      rc == 1 and err.startswith("refused at build: hidden: "), "exit %s %s" % (rc, err[:100]))


def drop_baselayout_apk(d):
    os.remove(d + "/out/x86_64/fscache-baselayout-0.3.0-r0.apk")


def add_second_baselayout_apk(d):
    h.write(d + "/out/x86_64/fscache-baselayout-0.3.1-r0.apk", h.apk_bytes("baselayout", "x86_64", "v0.3.1"))


def drop_baselayout_inputs(d):
    os.remove(d + "/out/inputs-manifest-baselayout.json")


rc, _, err = fragment_of(apk_tree("apk7", edit=drop_baselayout_apk))
check("items-apk: no base-layout apk in the directory is refused, naming it (0710)",
      rc == 1 and err.startswith("refused at build: apk: ") and "baselayout" in err.split("\n", 1)[0], "exit %s %s" % (rc, err[:100]))
rc, _, err = fragment_of(apk_tree("apk8", edit=add_second_baselayout_apk))
check("items-apk: two base-layout apks in one directory are refused (exactly one)",
      rc == 1 and err.startswith("refused at build: apk: ") and "baselayout" in err.split("\n", 1)[0], "exit %s %s" % (rc, err[:100]))
rc, _, err = fragment_of(apk_tree("apk9", edit=drop_baselayout_inputs))
check("items-apk: no inputs-manifest-baselayout.json beside the apks is refused, naming it",
      rc == 1 and err.startswith("refused at build: missing: ") and "inputs-manifest-baselayout.json" in err, "exit %s %s" % (rc, err[:100]))
check("items-apk: the fragment holds the base-layout apk by apk-tool digest (and no binary item for it)",
      frag1 is not None and frag1["items"].get("apk-baselayout-x86_64") == h.apk_digest(h.apk_bytes("baselayout", "x86_64", "v0.3.0"))
      and not [k for k in frag1["items"] if k.startswith("binary-baselayout")], "")


cv2 = APK_CV
d = apk_tree("apk10")
os.remove(d + "/bin/apk-tool.py")
os.rmdir(d + "/bin")
rc, frag, err = run_items_apk(cv2, d, os.environ["PATH"])
check("items-apk: apk-tool.py is the one beside chain_items.py, not bin/apk-tool.py of the current directory (none there)",
      rc == 0 and frag == h.fragment("x86_64", "v0.3.0"), "exit %s %s" % (rc, err[:120]))
d = apk_tree("apk11")
h.write(d + "/bin/apk-tool.py", "#!/bin/sh\necho sha256:" + "0" * 64 + "\n", 0o755)
h.write(d + "/fakepath/python3", "#!/bin/sh\ntouch '%s/fake-python-ran'\nexit 1\n" % d, 0o755)
rc, frag, err = run_items_apk(cv2, d, d + "/fakepath:" + os.environ["PATH"])
check("items-apk: python3 of PATH is never run (sys.executable is), and a bin/apk-tool.py of the current directory is not used",
      rc == 0 and frag == h.fragment("x86_64", "v0.3.0") and not os.path.exists(d + "/fake-python-ran"), "exit %s ran=%s %s" % (rc, os.path.exists(d + "/fake-python-ran"), err[:120]))


# ---- items-merge ---------------------------------------------------------------------------------------------------------------------------
def merge_tree(name, tag="v0.3.0"):
    d = "%s/%s" % (work, name)
    shutil.rmtree(d, ignore_errors=True)
    for runner, arch, _ in h.RUNNERS:
        h.write("%s/apk/%s/items-apk.json" % (d, runner), json.dumps(h.fragment(arch, tag)))
    for image in h.IMAGES:
        o = h.image_outputs(image, tag)
        for rel, data in h.layout_files(image, tag).items():
            h.write("%s/out/%s/%s" % (d, image, rel), data)
        h.write("%s/out/%s.digest" % (d, image), o["digest"] + "\n")
        h.write("%s/out/%s.manifests" % (d, image), "\n".join(o["manifests"]) + "\n")
        h.write("%s/out/%s.full.lock.json" % (d, image), o["lock"])
        h.write("%s/out/%s-sbom/sbom.json" % (d, image), o["sbom"])
    for _, (file, data) in h.archive_files(tag).items():
        h.write("%s/dist/%s" % (d, file), data)
    h.write(d + "/archive/keys/wolfi-signing.rsa.pub", "w")
    h.write(d + "/archive/x86_64/pkg-1.apk", "p1")
    return d


def do_merge(d, fragments=None, tag="v0.3.0"):
    fragments = fragments or ["apk/%s/items-apk.json" % runner for runner, _, _ in h.RUNNERS]
    args = ["items-merge"] + [x for f in fragments for x in ("--fragment", f)]
    args += ["--images", "out", "--archives", "dist", "--version", tag[1:], "--archive", "archive", "--digests", "digests.json", "--items", "items.json"]
    return run(args, d)


def refused(label, d, result, cause, name=None):
    rc, out, err = result
    first = err.split("\n", 1)[0]
    written = [f for f in ("items.json", "digests.json") if os.path.exists(d + "/" + f)]
    ok = rc == 1 and first.startswith("refused at build: %s: " % cause) and (name is None or name in first.split()) and not written and "Traceback" not in err
    check(label, ok, "exit %s, first line %r, files written: %s" % (rc, first[:120], written))


d = merge_tree("m1")
rc, out, err = do_merge(d)
expected_items, expected_digests = h.expected(d, "assemble", "items", "v0.3.0", vex=False), h.expected(d, "assemble", "digests", "v0.3.0", vex=False)
got_items = json.load(open(d + "/items.json")) if os.path.exists(d + "/items.json") else None
got_digests = json.load(open(d + "/digests.json")) if os.path.exists(d + "/digests.json") else None
check("items-merge: items.json is exactly the oracle's 32 items",
      rc == 0 and got_items == expected_items and len(expected_items) == 32, "exit %s %s" % (rc, err[:120]))
check("items-merge: digests.json is exactly the oracle's: 2 images, 4 apks, 4 archives, each equal to its item",
      rc == 0 and got_digests == expected_digests and len(expected_digests) == 10, "exit %s" % rc)
check("items-merge: digests.json names no base-layout apk (assembled into the images only, not released: 0710)",
      rc == 0 and got_digests is not None and not [k for k in got_digests if "baselayout" in k] and "apk-baselayout-x86_64" in (got_items or {}), "exit %s" % rc)


# Build's stage output is `jq -c . digests.json` through a command substitution, and Sign writes that text
# with printf '%s'. The file the
# Witness product hashes must therefore BE those bytes (compact, no trailing newline), or Sign's byte binding refuses every release. The test hashes what Sign
# actually receives and runs the REAL verifier comparison on it.
original = open(d + "/digests.json", "rb").read() if os.path.exists(d + "/digests.json") else b""
transported = subprocess.run(["jq", "-c", "."], input=original, capture_output=True).stdout.rstrip(b"\n")      # the stage output text, as Sign's printf writes it
check("items-merge: digests.json is byte-identical to what the stage output transports to Sign (compact JSON, no trailing newline)",
      rc == 0 and original != b"" and original == transported, "%d bytes written, %d transported" % (len(original), len(transported)))
_cv = importlib.util.spec_from_file_location("cv", root + "/bin/chain-verify.py"); cv = importlib.util.module_from_spec(_cv)
sys.path.insert(0, root + "/bin"); _cv.loader.exec_module(cv)
stmt = {"subject": [{"name": cv.PRODUCT, "digest": {"sha256": hashlib.sha256(original).hexdigest()}}]}      # the product the Witness record holds for the file
try:
    cv.digest_compare("build", stmt, transported, json.loads(transported)); bound = True
except cv.Refuse:
    bound = False
check("items-merge: Sign's byte binding (digest_compare, the real verifier) accepts the text the stage output carries", bound, "refused")


def edit_fragment(d, runner, edit):
    path = "%s/apk/%s/items-apk.json" % (d, runner)
    fragment = json.load(open(path))
    edit(fragment)
    h.write(path, json.dumps(fragment))


d = merge_tree("m2")
edit_fragment(d, "ubuntu-24.04-arm", lambda f: f["items"].update({"modules-sbom-standard": "sha256:" + "0" * 64}))
refused("items-merge: two fragments with different values for one item are refused and nothing is written", d, do_merge(d), "digest", "modules-sbom-standard")
d = merge_tree("m3")
edit_fragment(d, "ubuntu-24.04", lambda f: f["items"].update({"unlisted-item": "sha256:" + "0" * 64}))
refused("items-merge: an item that is not on the committed list is refused", d, do_merge(d), "unexpected", "unlisted-item")
d = merge_tree("m4")
os.remove(d + "/out/fips.manifests")
refused("items-merge: a missing image file is refused", d, do_merge(d), "missing", "fips.manifests")
def edit_manifests(d, image, edit):
    path = "%s/out/%s.manifests" % (d, image)
    lines = [l for l in open(path).read().split("\n") if l.strip()]
    h.write(path, "\n".join(edit(lines)) + "\n")


d = merge_tree("m4a")
edit_manifests(d, "production", lambda L: [L[0].split()[0] + " sha256:" + "9" * 64] + L)
refused("items-merge: an architecture repeated in <image>.manifests is refused (a later line must not overwrite the first digest)", d, do_merge(d), "manifests", "production.manifests")
d = merge_tree("m4b")
edit_manifests(d, "fips", lambda L: L[:1])
refused("items-merge: an architecture missing from <image>.manifests is refused", d, do_merge(d), "manifests", "fips.manifests")
d = merge_tree("m4c")
edit_manifests(d, "fips", lambda L: L + ["s390x sha256:" + "8" * 64])
refused("items-merge: an architecture outside amd64 and arm64 in <image>.manifests is refused", d, do_merge(d), "manifests", "fips.manifests")
d = merge_tree("m4d")
edit_manifests(d, "production", lambda L: [L[0] + " extra"] + L[1:])
refused("items-merge: a malformed line in <image>.manifests is refused, never a traceback", d, do_merge(d), "manifests", "production.manifests")
# Build's images artifact ships each variant as an OCI LAYOUT directory out/<variant>/ (oci-layout, index.json, blobs/), so the digest does not change between
# Build and a push (a docker-format tarball push changes the digest, a layout directory keeps it).
def layout_refused(label, edit, fragment):
    dd = merge_tree("lay-" + label.split()[0])
    edit(dd)
    refused("items-merge: " + label, dd, do_merge(dd), "layout", fragment)


def child_digest(image, arch):
    return h.image_outputs(image, "v0.3.0")["children"][arch][0]


def flip_sidecar(dd):          # the sidecar names another amd64 child than the index blob does
    p = dd + "/out/production.manifests"; lines = open(p).read().split("\n")
    lines[0] = "amd64 sha256:" + "5" * 64; open(p, "w").write("\n".join(lines))


def drop_child(dd):
    os.remove("%s/out/production/blobs/sha256/%s" % (dd, child_digest("production", "arm64").split(":")[1]))


def corrupt_child(dd):
    open("%s/out/fips/blobs/sha256/%s" % (dd, child_digest("fips", "amd64").split(":")[1]), "ab").write(b" ")


def non_json_index(dd):
    # an index blob that is not JSON (the old test oracle's shape), with a descriptor and a name that match
    blob = b"image|production|not json"; dg = hashlib.sha256(blob).hexdigest()
    shutil.rmtree(dd + "/out/production/blobs"); h.write("%s/out/production/blobs/sha256/%s" % (dd, dg), blob)
    h.write(dd + "/out/production/index.json", json.dumps({"manifests": [{"digest": "sha256:" + dg}]}))
    h.write(dd + "/out/production.digest", "sha256:" + dg + "\n")


def drop_layout(dd, image="production"):
    shutil.rmtree("%s/out/%s" % (dd, image))


d = merge_tree("lay-ok")
rc, out, err = do_merge(d)
check("items-merge: the digest Build records equals the descriptor of the image index in the uploaded layout (production and fips)",
      rc == 0 and json.load(open(d + "/items.json"))["image-production"] == h.image_outputs("production", "v0.3.0")["digest"], "exit %s %s" % (rc, err[:120]))
layout_refused("a docker-save tarball shape (manifest.json at the root, no oci-layout) is refused", lambda dd: (os.remove(dd + "/out/production/oci-layout"),
               h.write(dd + "/out/production/manifest.json", "[]")), "production")
layout_refused("a layout directory missing for a variant (only the old <variant>.tar file) is refused", lambda dd: (drop_layout(dd), h.write(dd + "/out/production.tar", "tar")), "production")
def other_digest(dd):
    p = dd + "/out/fips/index.json"; ix = json.load(open(p)); ix["manifests"][0]["digest"] = "sha256:" + "7" * 64; open(p, "w").write(json.dumps(ix))
layout_refused("an index.json whose descriptor is not the recorded digest is refused", other_digest, "fips")
def two_descriptors(dd):
    p = dd + "/out/fips/index.json"; ix = json.load(open(p)); ix["manifests"] = ix["manifests"] * 2; open(p, "w").write(json.dumps(ix))
layout_refused("an index.json with two descriptors is refused", two_descriptors, "fips")
def no_blob(dd):
    hexd = h.image_outputs("production", "v0.3.0")["digest"].split(":", 1)[1]; os.remove("%s/out/production/blobs/sha256/%s" % (dd, hexd))
layout_refused("a layout whose index blob is missing is refused", no_blob, "production")
def bad_blob(dd):
    hexd = h.image_outputs("production", "v0.3.0")["digest"].split(":", 1)[1]; open("%s/out/production/blobs/sha256/%s" % (dd, hexd), "ab").write(b"x")
layout_refused("a layout whose blob does not hash to its name is refused", bad_blob, "production")
def bad_version(dd):
    open(dd + "/out/production/oci-layout", "w").write('{"imageLayoutVersion": "2.0.0"}')
layout_refused("an oci-layout file of another version is refused", bad_version, "production")
# The sidecar digests are bound to the platform descriptors of the parsed index blob, and the child blobs
# exist and hash to their names
d = merge_tree("idx-ok")
rc, out, err = do_merge(d)
ix = json.loads(open("%s/out/production/blobs/sha256/%s" % (d, h.image_outputs("production", "v0.3.0")["digest"].split(":")[1])).read())
check("items-merge: the oracle's image index is real OCI JSON with a linux/amd64 and a linux/arm64 descriptor equal to the sidecar",
      rc == 0 and sorted((m["platform"]["architecture"], m["platform"]["os"]) for m in ix["manifests"]) == [("amd64", "linux"), ("arm64", "linux")]
      and sorted(m["digest"] for m in ix["manifests"]) == sorted(l.split()[1] for l in h.image_outputs("production", "v0.3.0")["manifests"]), "exit %s" % rc)
layout_refused("a sidecar digest that is not the index's platform descriptor is refused", flip_sidecar, "production")
layout_refused("a child manifest blob that is missing is refused", drop_child, "production")
layout_refused("a child manifest blob that does not hash to its name is refused", corrupt_child, "fips")
layout_refused("an index blob that is not JSON is refused", non_json_index, "production")
d = merge_tree("m5")
os.remove(d + "/dist/" + h.archive_files("v0.3.0")["archive-fips-linux-arm64"][0])
refused("items-merge: a missing archive is refused", d, do_merge(d), "missing", "archive-fips-linux-arm64")
d = merge_tree("m6")
refused("items-merge: the same architecture twice (aarch64 missing) is refused and the missing architecture is named", d,
        do_merge(d, ["apk/ubuntu-24.04/items-apk.json"] * 2), "arch", "aarch64")
d = merge_tree("m6b")
refused("items-merge: one architecture only (aarch64 missing) is refused and named", d, do_merge(d, ["apk/ubuntu-24.04/items-apk.json"]), "arch", "aarch64")
d = merge_tree("m9")
os.symlink(d + "/dist", d + "/archive/linked-dir")
refused("items-merge: a symbolic link to a directory in the pinned upstream archive is refused (it is not skipped)", d, do_merge(d), "symlink")
d = merge_tree("m10")
os.symlink(d + "/archive/x86_64/pkg-1.apk", d + "/archive/x86_64/pkg-2.apk")
refused("items-merge: a symbolic link to a file in the pinned upstream archive is refused (it is not followed)", d, do_merge(d), "symlink")
d = merge_tree("m8", "v0.0.0-rc.1")
rc, out, err = do_merge(d, tag="v0.0.0-rc.1")
check("items-merge: a snapshot build's files (version 0.0.0-rc.1, archives fscache_0.0.0-rc.1_linux_*) merge to the oracle's items",
      rc == 0 and os.path.exists(d + "/items.json") and json.load(open(d + "/items.json")) == h.expected(d, "assemble", "items", "v0.0.0-rc.1", vex=False),
      "exit %s %s" % (rc, err[:100]))
d = merge_tree("m7", "v0.3.0-rc1")
rc, out, err = do_merge(d, tag="v0.3.0-rc1")
check("items-merge: a release candidate's files merge to the oracle's items (PROPOSED names)",
      rc == 0 and os.path.exists(d + "/items.json") and json.load(open(d + "/items.json")) == h.expected(d, "assemble", "items", "v0.3.0-rc1", vex=False),
      "exit %s %s" % (rc, err[:100]))

# ---- bind --local (the Witness move: a Build record made with a throwaway key, untrusted until Sign)
# ---------------------------------------------
def local_record(path, subjects, name="apk"):
    """The throwaway-key form Witness 0.12.0 writes with a file key: signatures [{keyid, sig}], no certificate (pipeline-cc's probe)."""
    record(path, subjects, name)
    env = json.load(open(path))
    env["signatures"] = [{"keyid": "ab" * 32, "sig": base64.b64encode(b"x" * 64).decode()}]
    json.dump(env, open(path, "w"))


d = tree("loc1")
local_record(d + "/apk-collection.local.json", good_subjects())
bind("bind --local: a throwaway-key record named *.local.json binds the files as without --local", d, 0, flags=["--local"], record="apk-collection.local.json")
d = tree("loc3")
local_record(d + "/apk-collection.local.json", good_subjects(), "rapk")
bind("bind --local: a rapk local record given to the apk step is refused as another step", d, 1, "step", ["rapk"], flags=["--local"], record="apk-collection.local.json")
d = tree("loc4")
local_record(d + "/apk-collection.local.json", good_subjects())
open(d + "/dir/" + "x86_64/fscache-0.3.0-r0.apk", "ab").write(b"!")
bind("bind --local: a changed file is refused by digest exactly as without --local", d, 1, "digest", [APK], flags=["--local"], record="apk-collection.local.json")
d = tree("loc5")
local_record(d + "/apk-collection.local.json", good_subjects())
bind("bind WITHOUT --local: a record named *.local.json is refused (an unsigned local record is not a trusted record)", d, 1, "record", None, record="apk-collection.local.json")
d = tree("loc6")
local_record(d + "/rec.json", good_subjects())
bind("bind --local: a record whose name does not end in .local.json is refused (a signed record cannot pass as a local one)", d, 1, "record", None, flags=["--local"])
d = tree("loc7")
local_record(d + "/apk-collection.local.json", good_subjects())
j = json.load(open(d + "/apk-collection.local.json")); j["payload"] = base64.b64encode(json.dumps({"_type": "https://in-toto.io/Statement/v0.1", "predicateType": "https://slsa.dev/provenance/v1", "subject": [], "predicate": {}}).encode()).decode(); json.dump(j, open(d + "/apk-collection.local.json", "w"))
bind("bind --local: a *.local.json whose payload is not a Witness collection (a provenance statement) is refused", d, 1, "record", None, flags=["--local"], record="apk-collection.local.json")
d = tree("loc8")
open(d + "/apk-collection.local.json", "w").write("not json at all")
rc, out, err = run(["bind", "--local", "--step", "apk", "--record", "apk-collection.local.json", "--dir", "dir", "--as", "out"], d)
check("bind --local: a *.local.json that is not JSON is a usage error, never a pass", rc == 2 and "Traceback" not in err, "exit %s" % rc)
# ---- sign-records (the Witness move: Sign checks the building jobs' local records, then re-signs the payloads keyless) ------------------------------------------
TAGSHA = "f" * 40
ATT = ["environment", "git", "material", "command-run", "product"]      # the five kinds pinned Witness 0.12.0 `run` writes, in its order
GOODENV = {"GITHUB_REF": "refs/tags/v0.3.0", "GITHUB_EVENT_NAME": "push", "RELEASE_TAG": "v0.3.0",
    "RELEASE_COMMIT": TAGSHA}


def run_env(args, cwd, env):
    e = {"PATH": os.environ["PATH"], "HOME": work}
    e.update(env)
    p = subprocess.run([sys.executable, CV] + args, capture_output=True, text=True, cwd=cwd, timeout=120, env=e)
    return p.returncode, p.stdout, p.stderr


SR_REF = "refs/tags/v0.3.0"        # the ref the environment attestor of a made record carries (Sign's own, unless a case sets another)


def coll_record(path, name, products, material=(), commit=TAGSHA, attestors=ATT,
                ptype="application/vnd.in-toto+json", env_vars=None, ref=None, stdout="built\n", env_raw=None, material_raw=None, forged=()):
    """A Witness collection, the throwaway-key form: {payloadType, payload, signatures:[{keyid,sig}]}; products {relative name: bytes}.
    material [(path, bytes)] is written where the pinned Witness 0.12.0 writes it: in the BODY of the material attestation ({path: {sha256}}), never as a subject;
    material_raw replaces that body (a malformed one); forged [(path, bytes)] are material SUBJECTS, which no real record has and which nothing may read."""
    ref = ref or SR_REF
    subs = [subject(n, d) for n, d in products.items()] + [subject(n, d, MATERIAL) for n, d in forged]
    if commit:
        subs.append({"name": "https://witness.dev/attestations/git/v0.1/commithash:" + commit, "digest": {"gitoid:sha1": "gitoid:commit:sha1:" + commit}})
    def attestation(k):
        if k == "environment":
            if env_raw is not None:      # variables that are not an object (a list or a string): the check must refuse, never fail with a traceback
                return {"variables": env_raw}
            return {"variables": dict({"GITHUB_REF": ref}, **(env_vars or {}))}
        if k == "command-run":      # the real shape (pinned Witness 0.12.0): the command, its whole output and its exit code
            return {"cmd": ["bash", "bin/build-stage.sh"], "stdout": stdout, "stderr": "", "exitcode": 0}
        if k == "material":
            return material_raw if material_raw is not None else {n: {"sha256": hashlib.sha256(d).hexdigest()} for n, d in material}
        return {}
    atts = [dict({"type": "https://witness.dev/attestations/%s/v0.1" % k, "attestation": attestation(k)}, **({"starttime": "2026-10-31T00:00:00Z", "endtime": "2026-10-31T00:00:01Z"} if k == "command-run" else {})) for k in attestors]
    statement = {"_type": "https://in-toto.io/Statement/v0.1", "predicateType": "https://witness.testifysec.com/attestation-collection/v0.1",
                 "subject": subs, "predicate": {"name": name, "attestations": atts}}
    payload = json.dumps(statement).encode()
    json.dump({"payloadType": ptype, "payload": base64.b64encode(payload).decode(), "signatures": [{"keyid": "ab" * 32, "sig": base64.b64encode(b"x" * 64).decode()}]}, open(path, "w"))
    return payload


BUILD_DATA = {"digests.json": b'{"apk":"sha256:' + b"c" * 64 + b'"}', "items.json": b'{"items":1}'}
BUILD_ART = {"dist/fscache_0.3.0_linux_amd64.tar.gz": b"archive-bytes", "out/production/index.json": b"{}"}   # Sign downloads Build's images to artifacts/witness-build/out and dist to artifacts/witness-build/dist (stage-sign.yml)


def put(root, rel, data):
    os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
    open(os.path.join(root, rel), "wb").write(data)


SCANNERS_PROD = b'{"vulns":[]}'      # govulncheck's result, the one product of the scanners record
REL_STEPS = ("release-verify", "release-publish")
REL_PRODS = {"release-verify": {"release-policy/policy.json": b'{"policy":1}'}, "release-publish": {"release-publish/published.json": b'{"published":1}'}}   # no product is matched: any names


def rel_dir(step):
    return "rec-release/witness-" + step


def sr_tree(name, stage="build"):
    """A Sign job's working tree: record dirs, received artifacts, Build's digests.json. Returns (root, payloads by dir)."""
    root = "%s/%s" % (work, name)
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root)
    put(root, "digests.json", BUILD_DATA["digests.json"])
    pays = {}
    if stage == "build":
        prods = dict(BUILD_DATA); prods.update(BUILD_ART); prods["admission.json"] = b"not an artifact: a product Sign never receives"
        pays["witness-build"] = coll_record(root + "/witness-build.rec", "build", prods)
        os.makedirs(root + "/witness-build"); os.rename(root + "/witness-build.rec", root + "/witness-build/build-collection.local.json")
        for n, d in BUILD_DATA.items():
            put(root, "witness-build/" + n, d)
        for n, d in BUILD_ART.items():
            put(root, "artifacts/witness-build/" + n, d)
        os.makedirs(root + "/witness-apk-ubuntu-24.04")
        pays["witness-apk-ubuntu-24.04"] = coll_record(root + "/witness-apk-ubuntu-24.04/apk-collection.local.json", "apk", {"out/x86_64/fscache-0.3.0-r0.apk": b"apk-x", "out/x86_64/APKINDEX.tar.gz": b"idx", "admission.json": b"{}"})
        put(root, "artifacts/witness-apk-ubuntu-24.04/out/x86_64/fscache-0.3.0-r0.apk", b"apk-x"); put(root, "artifacts/witness-apk-ubuntu-24.04/out/x86_64/APKINDEX.tar.gz", b"idx")
        os.makedirs(root + "/witness-scanners")
        pays["witness-scanners"] = coll_record(root + "/witness-scanners/scanners-collection.local.json", "scanners",
                                               {"check-results/govulncheck.json": SCANNERS_PROD})
        put(root, "artifacts/witness-scanners/check-results/govulncheck.json", SCANNERS_PROD)
    else:
        mat = [("witness-build/digests.json", BUILD_DATA["digests.json"])]
        for step in REL_STEPS:
            os.makedirs(root + "/" + rel_dir(step))
            pays[step] = coll_record(root + "/" + rel_dir(step) + "/" + step + "-collection.local.json", step, REL_PRODS[step], mat)
    return root, pays


def sr_args(stage, root, dirs=None, out="staged", artifacts=True):
    dirs = dirs or (["witness-build", "witness-apk-ubuntu-24.04", "witness-scanners"] if stage == "build"
                    else [rel_dir(st) for st in REL_STEPS])
    a = ["sign-records", "--stage", stage, "--template", REPO_TEMPLATE, "--digests", "digests.json", "--out", out]
    if artifacts and stage == "build":
        a += ["--artifacts-dir", "artifacts"]      # the release stage takes no --artifacts-dir
    for x in dirs:
        a += ["--record-dir", x]
    return a


REPO_ROOT = root


def make_keys_dir():
    """A key manifest made here: an offline root key and a release key from openssl, the manifest signed by
    the root key. The
    committed manifest does not exist yet (the owner makes the root key), and sign-records checks one before it reads a record."""
    d = work + "/keys"
    os.makedirs(d)
    def ssl(*a, **kw):
        return subprocess.run(("openssl",) + a, check=True, capture_output=True, **kw).stdout
    for n in ("root", "rel"):
        ssl("genpkey", *(("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256") if n == "root" else ("-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096")), "-out", "%s/%s.key" % (d, n))
        ssl("pkey", "-in", "%s/%s.key" % (d, n), "-pubout", "-out", "%s/%s.pub" % (d, n))
    der = ssl("pkey", "-pubin", "-in", d + "/rel.pub", "-outform", "DER")
    body = json.dumps({"public_key": open(d + "/rel.pub").read(), "key_id": hashlib.sha256(der).hexdigest(), "valid_from": "2026-01-01T00:00:00Z"}, sort_keys=True, indent=1).encode() + b"\n"
    open(d + "/release-key-manifest.json", "wb").write(body)
    sig = ssl("dgst", "-sha256", "-sign", d + "/root.key", d + "/release-key-manifest.json")
    open(d + "/release-key-manifest.sig", "w").write(base64.b64encode(sig).decode() + "\n")
    shutil.copy(d + "/root.pub", d + "/release-key-root.pub")
    return d


KEYS_DIR = make_keys_dir()
for _f in ("release-policy.template.json", "sigstore-trust.json", "rekor.pub"):      # the key files sit beside the template: no flag points elsewhere
    shutil.copy(root + "/.github/policy/" + _f, KEYS_DIR + "/" + _f)
REPO_TEMPLATE = KEYS_DIR + "/release-policy.template.json"


def sr(label, root, stage, want_rc, words=(), env=None, args=None, at=None):
    rc, out, err = run_env(args or sr_args(stage, root), root, dict(GOODENV, **(env or {})))
    first = err.split("\n", 1)[0].lower()
    ok = rc == want_rc and "Traceback" not in err
    if want_rc == 1:
        ok = ok and first.startswith("refused at %s: " % (at or stage)) and all(w.lower() in first for w in words) and not os.path.exists(root + "/staged")
    check(label, ok, "exit %s, first line %r, stdout %r" % (rc, first[:200], out[:80]))
    return rc, out, err


d, pays = sr_tree("sr1")
rc, out, err = sr("sign-records build: a valid set (Build's record, one apk leg and the scanners record) is accepted",
    d, "build", 0)
lines = [l.split("\t") for l in out.strip().split("\n") if l]
check("sign-records build: one `payload<TAB>final` line per record, the final name is signed/<dir>/<step>-collection.json",
      sorted(lines) == sorted([["staged/witness-build/build-collection.payload", "signed/witness-build/build-collection.json"],
                               ["staged/witness-apk-ubuntu-24.04/apk-collection.payload",
                                   "signed/witness-apk-ubuntu-24.04/apk-collection.json"],
                               ["staged/witness-scanners/scanners-collection.payload",
                                   "signed/witness-scanners/scanners-collection.json"]]), repr(lines))
check("sign-records build: OUT/plan.txt is the printed list, line for line (the signing step signs exactly it)", rc == 0 and open(d + "/staged/plan.txt").read() == out.strip("\n") + "\n")
check("sign-records build: the staged payload is the record's payload byte for byte", rc == 0 and open(d + "/staged/witness-build/build-collection.payload", "rb").read() == pays["witness-build"])
check("sign-records build: the data files are copied unchanged and no *.local.json is staged",
      rc == 0 and all(open(d + "/staged/witness-build/" + n, "rb").read() == v for n, v in BUILD_DATA.items())
      and not [f for r, _, fs in os.walk(d + "/staged") for f in fs if f.endswith(".local.json")])
d, _ = sr_tree("sr2"); put(d, "artifacts/witness-build/dist/fscache_0.3.0_linux_amd64.tar.gz", b"changed-after-the-record")
sr("sign-records build: a received file whose bytes differ from the record's product is refused", d, "build", 1, ["dist/fscache_0.3.0_linux_amd64.tar.gz"])
d, _ = sr_tree("sr3"); put(d, "artifacts/witness-build/dist/extra.txt", b"x")
sr("sign-records build: a received file the record does not name is refused", d, "build", 1, ["dist/extra.txt"])
d, _ = sr_tree("sr4"); os.remove(d + "/witness-build/items.json")
sr("sign-records build: a required name the record holds but Sign did not receive (items.json) is refused", d, "build", 1, ["items.json"])
d, _ = sr_tree("sr5"); put(d, "witness-build/digests.json", b'{"apk":"sha256:' + b"d" * 64 + b'"}')
sr("sign-records build: a data file whose bytes differ from the record's product is refused", d, "build", 1, ["digests.json"])
for _st in ("build", "release"):
    d, _ = sr_tree("sr6-" + _st, _st)
    sr("sign-records %s: a real-shaped record (environment, git, material, command-run, product, as Witness 0.12.0 writes it) is accepted" % _st, d, _st, 0)
d, _ = sr_tree("sr6a"); coll_record(d + "/witness-build/build-collection.local.json", "build", dict(BUILD_DATA, **BUILD_ART), attestors=["environment", "git", "material", "product"])
sr("sign-records build: a record without command-run is refused (every record comes from `witness run -- command`; the attestors are exactly the five)", d, "build", 1, ["command-run"])
d, _ = sr_tree("sr6c"); coll_record(d + "/witness-build/build-collection.local.json", "build", dict(BUILD_DATA, **BUILD_ART), attestors=ATT + ["command-run"])
sr("sign-records build: command-run twice is refused (a repeated attestor)", d, "build", 1, ["repeated"])
for _extra in ("github", "slsa"):
    d, _ = sr_tree("sr6-" + _extra); coll_record(d + "/witness-build/build-collection.local.json", "build", dict(BUILD_DATA, **BUILD_ART), attestors=ATT + [_extra])
    sr("sign-records build: an added %s attestor is refused" % _extra, d, "build", 1, [_extra])
d, _ = sr_tree("sr6b"); coll_record(d + "/witness-build/build-collection.local.json", "build", dict(BUILD_DATA, **BUILD_ART), attestors=["environment", "git", "command-run", "product"])
sr("sign-records build: a record without the material attestor is refused (the attestors are exactly the five)", d, "build", 1, ["material"])
d, _ = sr_tree("sr6d"); coll_record(d + "/witness-build/build-collection.local.json", "build", dict(BUILD_DATA, **BUILD_ART), stdout="log line\nGITHUB_TOKEN=ghp_" + "a" * 36 + "\n")
sr("sign-records build: a GitHub token printed in command-run's stdout is refused (the record scan covers the new attestor)", d, "build", 1, ["env"])
# the REAL records: made by the pinned Witness 0.12.0 through bin/witnessed-local.sh (steps build and apk, one commit, GITHUB_REF refs/tags/v0.3.0, a clean
# environment), committed under test-evidence/witness-real/; their products are the bytes of the fixture tree (BUILD_DATA, BUILD_ART, the apk leg)
REAL_SHA = "5a3e9d23730aaa052794e767258134daba956e54"
def write_real(step, dest):
    """Rebuild the DSSE envelope of a committed real record (test-evidence/witness-real/<step>-collection.real.txt: header lines, then the base64 payload wrapped)."""
    fields, payload, in_payload = {}, [], False
    for line in open(REPO_ROOT + "/test-evidence/witness-real/%s-collection.real.txt" % step).read().split("\n"):
        if line.startswith("#") or not line:
            continue
        if line == "payload:":
            in_payload = True
        elif in_payload:
            payload.append(line)
        else:
            key, _, value = line.partition(": ")
            fields[key] = value
    json.dump({"payload": "".join(payload), "payloadType": fields["payloadType"], "signatures": [{"keyid": fields["keyid"], "sig": fields["sig"]}]}, open(dest, "w"))


def real_tree(name):
    d, _ = sr_tree(name)
    write_real("build", d + "/witness-build/build-collection.local.json")
    write_real("apk", d + "/witness-apk-ubuntu-24.04/apk-collection.local.json")
    return d
ARGS_REAL = ["witness-build",
    "witness-apk-ubuntu-24.04"]      # the records of the real tree; the scanners record has its own commit
d = real_tree("srreal1")
sr("sign-records build: the records the pinned Witness really writes (environment, git, material, command-run, "
    "product) are accepted", d, "build", 0, env={"RELEASE_COMMIT": REAL_SHA}, args=sr_args("build", d, ARGS_REAL))
d = real_tree("srreal2")
sr("sign-records build: the same real records at another tag (Sign at v0.3.1) are refused by the ref in their "
    "environment attestor", d, "build", 1, ["ref"],
   env={"RELEASE_COMMIT": REAL_SHA, "GITHUB_REF": "refs/tags/v0.3.1", "RELEASE_TAG": "v0.3.1"}, args=sr_args("build",
       d, ARGS_REAL))
d = real_tree("srreal3")
sr("sign-records build: the same real records at another commit than Sign's are refused", d, "build", 1, ["commit"],
    env={"RELEASE_COMMIT": "e" * 40}, args=sr_args("build", d, ARGS_REAL))
d, _ = sr_tree("sr7"); coll_record(d + "/witness-build/build-collection.local.json", "build", dict(BUILD_DATA, **BUILD_ART), env_vars={"GITHUB_TOKEN": "x"})
sr("sign-records build: a record that names a token variable is refused (record-env)", d, "build", 1, ["env", "GITHUB_TOKEN"])
d, _ = sr_tree("sr7l"); coll_record(d + "/witness-build/build-collection.local.json", "build", dict(BUILD_DATA, **BUILD_ART), env_raw=["GITHUB_REF=refs/tags/v0.3.0"])
sr("sign-records build: environment variables that are a list are refused (no traceback)", d, "build", 1, ["ref"])
d, _ = sr_tree("sr7s"); coll_record(d + "/witness-build/build-collection.local.json", "build", dict(BUILD_DATA, **BUILD_ART), env_raw="GITHUB_REF=refs/tags/v0.3.0")
sr("sign-records build: environment variables that are a string are refused (no traceback)", d, "build", 1, ["ref"])
d, _ = sr_tree("sr8"); os.rename(d + "/witness-apk-ubuntu-24.04/apk-collection.local.json", d + "/witness-apk-ubuntu-24.04/snapshot-apk-collection.local.json")
sr("sign-records build: a snapshot step file name is refused", d, "build", 1, ["snapshot"])
d, _ = sr_tree("sr9"); coll_record(d + "/witness-apk-ubuntu-24.04/apk-collection.local.json", "build", {"out/x86_64/fscache-0.3.0-r0.apk": b"apk-x", "out/x86_64/APKINDEX.tar.gz": b"idx"})
sr("sign-records build: a record whose collection name is not the file's step is refused", d, "build", 1, ["step"])
d, _ = sr_tree("sr10"); coll_record(d + "/witness-apk-ubuntu-24.04/apk-collection.local.json", "snapshot-apk", {"out/x86_64/fscache-0.3.0-r0.apk": b"apk-x", "out/x86_64/APKINDEX.tar.gz": b"idx"})
sr("sign-records build: a snapshot collection name is refused", d, "build", 1, ["snapshot"])
d, _ = sr_tree("sr11")
sr("sign-records build: a git commit that is not the run's commit is refused", d, "build", 1, ["commit"],
    env={"RELEASE_COMMIT": "e" * 40})
d, _ = sr_tree("sr12"); coll_record(d + "/witness-build/build-collection.local.json", "build", dict(BUILD_DATA, **BUILD_ART), commit=None)
sr("sign-records build: a record with no git commit subject is refused", d, "build", 1, ["commit"])
d, _ = sr_tree("sr13"); put(d, "witness-build/build-collection.json", b"{}")
sr("sign-records build: a signed-looking record file beside the local one is refused (only <step>-collection.local.json)", d, "build", 1, ["build-collection.json"])
d, _ = sr_tree("sr14"); put(d, "witness-build/notes.txt", b"x")
sr("sign-records build: a file in a record directory that is neither the record nor a known data file is refused", d, "build", 1, ["notes.txt"])
d, _ = sr_tree("sr15"); shutil.copy(d + "/witness-build/build-collection.local.json", d + "/witness-build/apk-collection.local.json")
sr("sign-records build: two records in one directory are refused", d, "build", 1, ["one"])
d, _ = sr_tree("sr16"); coll_record(d + "/witness-build/build-collection.local.json", "build", dict(BUILD_DATA, **BUILD_ART), ptype="text/plain")
sr("sign-records build: a payloadType other than application/vnd.in-toto+json is refused", d, "build", 1, ["payloadtype"])
d, _ = sr_tree("sr17"); os.symlink("/etc/passwd", d + "/artifacts/witness-build/link")
sr("sign-records build: a symlink among the received files is refused", d, "build", 1, ["symlink"])
d, _ = sr_tree("sr18"); os.makedirs(d + "/staged")
rc, out, err = run_env(sr_args("build", d), d, GOODENV)
check("sign-records: an existing --out is a usage error (exit 2), nothing overwritten", rc == 2 and "Traceback" not in err and os.listdir(d + "/staged") == [], "exit %s" % rc)
d, _ = sr_tree("sr19")
sr("sign-records: GITHUB_REF that is neither the pushed tag nor a dispatch on main is refused", d, "build", 1,
    ["github_ref"], env={"GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "push"}, at="sign")
SR_REF = "refs/heads/main"
d, _ = sr_tree("sr20")
SR_REF = "refs/tags/v0.3.0"
sr("sign-records: a hotfix start (workflow_dispatch on main) is accepted", d, "build", 0,
    env={"GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch"})
SR_REF = "refs/heads/dry"
d, _ = sr_tree("sr20b")
SR_REF = "refs/tags/v0.3.0"
sr("sign-records: a workflow_dispatch on a branch other than main is refused", d, "build", 1, ["github_ref"],
   env={"GITHUB_REF": "refs/heads/dry", "GITHUB_EVENT_NAME": "workflow_dispatch"}, at="sign")
d, _ = sr_tree("sr20c")
sr("sign-records: a RELEASE_TAG that is not vX.Y.Z is refused", d, "build", 1, ["release_tag"],
    env={"RELEASE_TAG": "v0.3.0-rc1"}, at="sign")
for _lab, _r in (("the rc tag", "refs/tags/v0.3.0-rc1"), ("another tag", "refs/tags/v0.3.1"), ("a branch", "refs/heads/v0.3.0")):
    SR_REF = _r
    d, _ = sr_tree("sr20x")
    SR_REF = "refs/tags/v0.3.0"
    sr("sign-records: a record made at %s is refused at Sign's tag (the KMS key never signs a collection of another ref)" % _lab, d, "build", 1, ["ref"])
# the scanners record (step scanners, folder witness-scanners): a record of stage build whose one product is
# govulncheck's result,
# check-results/govulncheck.json, received in artifacts/witness-scanners/
SC = "witness-scanners"
SCP = "check-results/govulncheck.json"


def sc_rec(d, products=None, **kw):
    """Rewrite the scanners record of the tree; its product defaults to govulncheck's result."""
    products = {SCP: SCANNERS_PROD} if products is None else products
    return coll_record("%s/%s/scanners-collection.local.json" % (d, SC), "scanners", products, **kw)


def sc_run(label, d, want_rc, words=(), env=None):
    """The scanners record alone, as the sign-records call of the build stage takes it among the others."""
    return sr(label, d, "build", want_rc, words, env=env, args=sr_args("build", d, [SC]))


d, pays = sr_tree("ck1")
rc, out, err = sc_run("sign-records build: the scanners record alone, with govulncheck's result, is accepted", d, 0)
check("sign-records build: the scanners record's final name is signed/witness-scanners/scanners-collection.json and "
    "its payload is the record's, byte for byte",
      rc == 0 and out.strip().split("\t")[1] == "signed/%s/scanners-collection.json" % SC
      and open(d + "/staged/%s/scanners-collection.payload" % SC, "rb").read() == pays[SC])
d, _ = sr_tree("ck2"); put(d, "artifacts/%s/%s" % (SC, SCP), b'{"vulns":["changed after the record"]}')
sc_run("sign-records build: a govulncheck result whose bytes differ from the record's product is refused", d, 1, [SCP])
d, _ = sr_tree("ck3"); put(d, "artifacts/%s/check-results/extra.txt" % SC, b"x")
sc_run("sign-records build: a received file the scanners record does not name is refused", d, 1,
    ["check-results/extra.txt"])
d, _ = sr_tree("ck4"); os.remove(d + "/artifacts/%s/%s" % (SC, SCP))
sc_run("sign-records build: govulncheck's result, named by the record but not received, is refused", d, 1, [SCP])
d, _ = sr_tree("ck4b"); sc_rec(d, {"check-results/other.json": b"{}"}); shutil.rmtree(d + "/artifacts/" + SC)
sc_run("sign-records build: a scanners record that does not name govulncheck's result is refused", d, 1, [SCP])
d, _ = sr_tree("ck8"); os.symlink("/etc/passwd", d + "/artifacts/%s/check-results/link" % SC)
sc_run("sign-records build: a symlink among the received scanner results is refused", d, 1, ["symlink"])
d, _ = sr_tree("ck16"); os.rename(d + "/" + SC + "/scanners-collection.local.json",
    d + "/" + SC + "/acceptance-collection.local.json")
sc_run("sign-records build: an acceptance record (a step the release no longer runs) in the scanners folder is "
    "refused", d, 1, ["step"])
d, _ = sr_tree("ck17"); os.rename(d + "/" + SC + "/scanners-collection.local.json",
    d + "/" + SC + "/rebuild-collection.local.json")
sc_run("sign-records build: a Rebuild record (rebuild-collection.local.json) passed off as the scanners record is "
    "refused", d, 1, ["step"])
d, _ = sr_tree("ck20"); sc_rec(d, env_vars={"GH_TOKEN": "x"})
sc_run("sign-records build: a scanners record that names a token variable is refused (record-env)", d, 1, ["env",
    "GH_TOKEN"])
d, _ = sr_tree("ck21"); sc_rec(d, env_vars={"X": "github_pat_" + "A" * 30})
sc_run("sign-records build: a scanners record that holds a github_pat_ token value is refused (record-env)", d, 1,
    ["env", "token"])
# the REAL record: the scanners record as the pinned Witness 0.12.0 wrote it (committed under
# test-evidence/witness-real/)
SCANNERS_SHA = "6879d71cfc3552de83bb67b1d4b0919daa063ee0"      # the commit of the committed real scanners record
d, _ = sr_tree("ck26"); write_real("scanners", d + "/" + SC + "/scanners-collection.local.json")
put(d, "artifacts/%s/%s" % (SC, SCP), b"{}\n")
sc_run("sign-records build: the real scanners record is accepted", d, 0, env={"RELEASE_COMMIT": SCANNERS_SHA})
d, _ = sr_tree("sr26"); os.makedirs(d + "/artifacts/witness-build/dist/locked"); put(d, "artifacts/witness-build/dist/locked/f", b"x"); os.chmod(d + "/artifacts/witness-build/dist/locked", 0)
sr("sign-records build: an unreadable folder among the received files is refused, not counted as empty", d, "build", 1, ["unreadable"]); os.chmod(d + "/artifacts/witness-build/dist/locked", 0o755)
d, _ = sr_tree("sr27"); coll_record(d + "/witness-build/build-collection.local.json", "build", dict(BUILD_DATA, **BUILD_ART), env_vars={"X": "github_pat_" + "A" * 30})
sr("sign-records build: a record that holds a fine-grained github_pat_ token value is refused (record-env)", d, "build", 1, ["env", "token"])
d, _ = sr_tree("sr28"); coll_record(d + "/witness-build/build-collection.local.json", "build", dict(BUILD_DATA, **BUILD_ART, **{"out/never-received.tar": b"z"}))
sr("sign-records build: a Build product under out/ that Sign did not receive is refused", d, "build", 1, ["out/never-received.tar"])
d, _ = sr_tree("sr30"); os.rename(d + "/witness-build/build-collection.local.json", d + "/witness-build/rebuild-collection.local.json")
sr("sign-records build: a Rebuild record (rebuild-collection.local.json) passed off as Build's is refused", d, "build", 1, ["step"])
d, _ = sr_tree("sr31"); os.rename(d + "/witness-apk-ubuntu-24.04/apk-collection.local.json", d + "/witness-apk-ubuntu-24.04/rapk-collection.local.json")
sr("sign-records build: a rapk record (Rebuild's apk leg) passed off as Build's apk leg is refused", d, "build", 1, ["step"])
# REQ-CHAIN-002-AC2: the policy made from the committed template names the one release file in every stage, and no stage-*.yml file
_pd = work + "/polmake"; os.makedirs(_pd)
_pr = subprocess.run([sys.executable, CV, "policy", "make", "--template", REPO_TEMPLATE, "--tag", "v0.3.0", "--ref",
    "refs/tags/v0.3.0", "--out", _pd + "/policy.json"], capture_output=True, text=True, cwd=_pd,
    timeout=120, env={"PATH": os.environ["PATH"], "HOME": work})
_pol = json.load(open(_pd + "/policy.json")) if _pr.returncode == 0 else {}
_stages = _pol.get("stages", [])
_text = json.dumps(_pol)
check("policy make: the policy made from the committed template exits 0 and has stages", _pr.returncode == 0 and bool(_stages), _pr.stderr[:200])
check("policy make: every stage of the made policy names .github/workflows/release.yml, and no stage-*.yml is named anywhere in it (REQ-CHAIN-002-AC2)",
      bool(_stages) and ".github/workflows/release.yml" in _text and "stage-" not in _text
      and all(".github/workflows/release.yml" in json.dumps(_s) for _s in _stages if isinstance(_s, dict)), "stages %s" % json.dumps(_stages)[:300])

# ---- sign-records --stage release (ruling Q-e: sign-release signs the release stage's two local records, as sign signs
# its own) ----------
VF, PF = rel_dir("release-verify"), rel_dir("release-publish")
def rr(d, step, **kw):      # rewrite one release record in place (name, products and the rest as coll_record takes them)
    kw.setdefault("material", [("witness-build/digests.json", BUILD_DATA["digests.json"])])
    return coll_record("%s/%s/%s-collection.local.json" % (d, rel_dir(step), step), kw.pop("name", step), REL_PRODS[step], **kw)
d, pays = sr_tree("rl1", "release")
rc, out, err = sr("sign-records release: a valid set (the release-verify and release-publish records, nothing else, no --expect-digests, no --artifacts-dir) is accepted", d, "release", 0)
lines = [l.split("\t") for l in out.strip().split("\n") if l]
check("sign-records release: one `payload<TAB>final` line per record, signed/witness-release-<step>/<step>-collection.json",
      sorted(lines) == sorted([["staged/witness-release-verify/release-verify-collection.payload", "signed/witness-release-verify/release-verify-collection.json"],
                               ["staged/witness-release-publish/release-publish-collection.payload", "signed/witness-release-publish/release-publish-collection.json"]]), repr(lines))
check("sign-records release: OUT/plan.txt is the printed list, line for line", rc == 0 and open(d + "/staged/plan.txt").read() == out.strip("\n") + "\n")
check("sign-records release: the staged payloads are the records' payloads byte for byte",
      rc == 0 and all(open("%s/staged/witness-%s/%s-collection.payload" % (d, st, st), "rb").read() == pays[st] for st in REL_STEPS))
d, _ = sr_tree("rl2", "release"); shutil.copytree(d + "/rec-release/witness-release-verify", d + "/rec-release/witness-build")
os.rename(d + "/rec-release/witness-build/release-verify-collection.local.json", d + "/rec-release/witness-build/build-collection.local.json")
sr("sign-records release: a third record folder is refused", d, "release", 1, ["record"], args=sr_args("release", d, [VF, PF, "rec-release/witness-build"]))
d, _ = sr_tree("rl3", "release")
sr("sign-records release: the release-publish folder missing is refused", d, "release", 1, ["record"], args=sr_args("release", d, [VF]))
sr("sign-records release: the release-verify folder missing is refused", d, "release", 1, ["record"], args=sr_args("release", d, [PF]))
sr("sign-records release: the same folder twice is refused", d, "release", 1, ["record"], args=sr_args("release", d, [VF, VF]))
for _bad in ("apk", "build", "rebuild", "release-assets", "release-postverify", "release-apks"):
    d, _ = sr_tree("rl4" + _bad, "release"); rr(d, "release-publish", name=_bad)
    os.rename(d + "/" + PF + "/release-publish-collection.local.json", d + "/" + PF + "/%s-collection.local.json" % _bad)
    sr("sign-records release: a %s record passed off as release-publish is refused (a record that is neither release-verify nor release-publish)" % _bad, d, "release", 1, ["step"])
d, _ = sr_tree("rl5", "release"); rr(d, "release-publish", name="release-verify")
sr("sign-records release: a record whose collection name is not the file's step is refused", d, "release", 1, ["step"])
d, _ = sr_tree("rl5b", "release"); rr(d, "release-verify", name="snapshot-release-verify")
sr("sign-records release: a snapshot collection name is refused", d, "release", 1, ["snapshot"])
d, _ = sr_tree("rl5c", "release"); os.rename(d + "/" + VF + "/release-verify-collection.local.json", d + "/" + VF + "/snapshot-release-verify-collection.local.json")
sr("sign-records release: a snapshot step file name is refused", d, "release", 1, ["snapshot"])
d, _ = sr_tree("rl6", "release"); os.rename(d + "/" + PF, d + "/rec-release/witness-release-extra")
sr("sign-records release: a record folder not named witness-<its step> is refused, in the words the other sign stages use", d, "release", 1,
   ["record: the folder witness-release-extra holds the release-publish record; Release's folders are witness-release-publish witness-release-verify, each named for its step"],
   args=sr_args("release", d, [VF, "rec-release/witness-release-extra"]))
d, _ = sr_tree("rl6b", "release"); os.rename(d + "/" + VF, d + "/rec-release/tmp"); os.rename(d + "/" + PF, d + "/" + VF); os.rename(d + "/rec-release/tmp", d + "/" + PF)
sr("sign-records release: the two records in each other's folders (a folder not named witness-<its record's step>) are refused, in the words the other sign stages use", d, "release", 1,
   ["record: the folder witness-release-verify holds the release-publish record; Release's folders are witness-release-publish witness-release-verify, each named for its step"])
# Q-h: the release material is checked against Build's digests only; a flag that would do nothing is an error, and nothing is staged
d, _ = sr_tree("rl6d", "release"); os.makedirs(d + "/artifacts")
sr("sign-records release: --artifacts-dir is refused (the release stage receives no artifacts)", d, "release", 1,
   ["flag: --artifacts-dir is not taken by the release stage"], args=sr_args("release", d) + ["--artifacts-dir", "artifacts"])
d, _ = sr_tree("rl7", "release"); rr(d, "release-verify", env_vars={"GH_TOKEN": "x"})
sr("sign-records release: a record that names a token variable is refused (record-env)", d, "release", 1, ["env", "GH_TOKEN"])
d, _ = sr_tree("rl7b", "release"); rr(d, "release-publish", env_vars={"DOCKERHUB_TOKEN": "x"})
sr("sign-records release: a release-publish record that names DOCKERHUB_TOKEN is refused (record-env)", d, "release", 1, ["env", "DOCKERHUB_TOKEN"])
d, _ = sr_tree("rl7c", "release"); rr(d, "release-publish", env_vars={"X": "github_pat_" + "A" * 30})
sr("sign-records release: a record that holds a github_pat_ token value is refused (record-env)", d, "release", 1, ["env", "token"])
d, _ = sr_tree("rl7d", "release"); rr(d, "release-verify", stdout="log\nGITHUB_TOKEN=ghp_" + "a" * 36 + "\n")
sr("sign-records release: a GitHub token printed in command-run's stdout is refused", d, "release", 1, ["env"])
d, _ = sr_tree("rl8", "release")
sr("sign-records release: a git commit that is not the run's commit is refused", d, "release", 1, ["commit"],
    env={"RELEASE_COMMIT": "e" * 40})
d, _ = sr_tree("rl8b", "release"); rr(d, "release-publish", commit=None)
sr("sign-records release: a record with no git commit subject is refused", d, "release", 1, ["commit"])
for _lab, _r in (("the rc tag", "refs/tags/v0.3.0-rc1"), ("another tag", "refs/tags/v0.3.1"), ("a branch", "refs/heads/v0.3.0")):
    d, _ = sr_tree("rl9", "release"); rr(d, "release-publish", ref=_r)
    sr("sign-records release: a record made at %s is refused at Sign's ref (the environment attestor)" % _lab, d, "release", 1, ["ref"])
for _att, _w, _lab in ((["environment", "git", "material", "product"], "command-run", "without command-run"), (["environment", "git", "command-run", "product"], "material", "without the material attestor"),
                       (ATT + ["github"], "github", "with an added github attestor"), (ATT + ["command-run"], "repeated", "with command-run twice")):
    d, _ = sr_tree("rl10", "release"); rr(d, "release-verify", attestors=_att)
    sr("sign-records release: a record %s is refused (the attestors are exactly the five)" % _lab, d, "release", 1, [_w])
d, _ = sr_tree("rl11", "release"); rr(d, "release-verify", material=[("witness-build/digests.json", b"another list")])
sr("sign-records release: a record whose material digests.json is not Build's attested list (--digests) is refused", d, "release", 1, ["material"])
d, _ = sr_tree("rl11b", "release"); rr(d, "release-publish", material=())
sr("sign-records release: a record with no material at all is refused", d, "release", 1, ["material"])
d, _ = sr_tree("rl11c", "release"); rr(d, "release-publish", attestors=ATT + ["material"], material=[("witness-build/digests.json", BUILD_DATA["digests.json"])])
sr("sign-records release: a record with two material attestations is refused (exactly one)", d, "release", 1, ["repeated"])
d, _ = sr_tree("rl11d", "release"); rr(d, "release-verify", material=[("witness-build/digests.json", BUILD_DATA["digests.json"]), ("witness-build/items.json", b"{}"), (".git/HEAD", b"ref")])
sr("sign-records release: other files in the material body (the real one holds the whole working tree) do not matter: witness-build/digests.json is the one that counts", d, "release", 0)
d, _ = sr_tree("rl11e", "release"); rr(d, "release-verify", material=[("digests.json", BUILD_DATA["digests.json"])])
sr("sign-records release: a record whose material is named digests.json, not witness-build/digests.json, is refused", d, "release", 1, ["material"])
# B-F2: the digest is read from the material attestation's BODY ({path: {sha256}}); a material SUBJECT is never read, and a malformed body is a refusal, never a traceback
_BD = hashlib.sha256(BUILD_DATA["digests.json"]).hexdigest()
for _lab, _kw in (("only a forged material SUBJECT with Build's digest and no body entry", dict(material=(), forged=[("witness-build/digests.json", BUILD_DATA["digests.json"])])),
                  ("a material body that is a list", dict(material_raw=[]) ), ("a material body that is a string", dict(material_raw="x")),
                  ("a body entry that is not an object", dict(material_raw={"witness-build/digests.json": _BD})),
                  ("a body entry with no sha256", dict(material_raw={"witness-build/digests.json": {}})),
                  ("a body entry whose sha256 is a number", dict(material_raw={"witness-build/digests.json": {"sha256": 5}})),
                  ("a body entry whose sha256 is a list", dict(material_raw={"witness-build/digests.json": {"sha256": [_BD]}}))):
    _fg = [("witness-build/digests.json", BUILD_DATA["digests.json"])] if "forged" in _kw else []      # the other records carry the forged subject too, so only the record under test lacks a body entry
    d, _ = sr_tree("rl13", "release"); rr(d, "release-verify", forged=_fg); rr(d, "release-publish", **_kw)
    sr("sign-records release: a record with %s is refused naming material" % _lab, d, "release", 1, ["material"])
d, _ = sr_tree("rl12", "release"); put(d, VF + "/digests.json", b"{}")
sr("sign-records release: a data file in a release record folder (digests.json) is refused: the folder holds only its record", d, "release", 1, ["witness-release-verify", "digests.json"])
d, _ = sr_tree("rl12b", "release"); put(d, PF + "/notes.txt", b"x")
sr("sign-records release: a file in a record folder that is not the record is refused", d, "release", 1, ["notes.txt"])
d, _ = sr_tree("rl13", "release"); put(d, VF + "/release-verify-collection.json", b"{}")
sr("sign-records release: a signed-looking record file beside the local one is refused (only <step>-collection.local.json)", d, "release", 1, ["release-verify-collection.json"])
d, _ = sr_tree("rl13b", "release"); shutil.copy(d + "/" + PF + "/release-publish-collection.local.json", d + "/" + VF + "/release-publish-collection.local.json")
sr("sign-records release: two records in one folder are refused", d, "release", 1, ["one"])
d, _ = sr_tree("rl14", "release"); rr(d, "release-verify", ptype="text/plain")
sr("sign-records release: a payloadType other than application/vnd.in-toto+json is refused", d, "release", 1, ["payloadtype"])
d, _ = sr_tree("rl15", "release"); rr(d, "release-publish", env_raw=["GITHUB_REF=refs/tags/v0.3.0"])
sr("sign-records release: environment variables that are a list are refused (no traceback)", d, "release", 1, ["ref"])
SR_REF = "refs/heads/main"
d, _ = sr_tree("rl15b", "release")
SR_REF = "refs/tags/v0.3.0"
sr("sign-records release: a hotfix start (workflow_dispatch on main) is accepted", d, "release", 0,
    env={"GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch"})
d, _ = sr_tree("rl16", "release")
sr("sign-records release: GITHUB_REF that is not a pushed tag is refused", d, "release", 1, ["github_ref"], env={"GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "push"}, at="sign")
d, _ = sr_tree("rl17", "release"); os.makedirs(d + "/staged")
rc, out, err = run_env(sr_args("release", d), d, GOODENV)
check("sign-records release: an existing --out is a usage error (exit 2), nothing overwritten", rc == 2 and "Traceback" not in err and os.listdir(d + "/staged") == [], "exit %s" % rc)
shutil.rmtree(work, ignore_errors=True)
print("pass=%d fail=%d" % (passed, failed))
sys.exit(1 if failed else 0)
PY
