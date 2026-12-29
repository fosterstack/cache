#!/usr/bin/env bash
# proves: REQ-REFRESH-001-AC48, REQ-REFRESH-001-AC49, REQ-REFRESH-001-AC50, REQ-REFRESH-001-AC51
# apko and melange are Wolfi packages: one script unpacks them for every job, and the weekly refresh moves them.
# The real scripts run offline against a made-up Wolfi whose apko is a stand-in inside its own package, so the run shows
# which apko made the lock. Only curl (a fixed path) and the two archive transports are replaced.
# Needs bash, git, openssl and python3 with PyYAML.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d -t host-tools.XXXXXX)
trap '[ -d "$work" ] && rm -rf -- "$work"' EXIT
python3 -I - "$root" "$work" <<'PY'
import base64, glob, gzip, hashlib, io, json, os, shutil, subprocess, sys, tarfile, yaml

root, work = sys.argv[1:]
ARCHS = ["x86_64", "aarch64"]
TOOLS = ["apko", "melange"]
passed = failed = 0

def check(ok, what, detail=""):
    global passed, failed
    if ok: passed += 1; print("ok   " + what)
    else: failed += 1; print("FAIL " + what + (": " + detail.strip()[-300:] if detail else ""))

def read(path): return open(path, "rb").read()
def write(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f: f.write(data.encode() if isinstance(data, str) else data)
    os.chmod(path, mode)

def run(cmd, cwd=None, env=None):
    return subprocess.run(cmd, cwd=cwd, env={**os.environ, **(env or {})}, capture_output=True, text=True, timeout=120)

# ---- made-up packages ----
def tar_of(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name); info.size = len(data); info.mode = 0o755
            t.addfile(info, io.BytesIO(data))
    return out.getvalue()

def b64(data): return base64.b64encode(data).decode()

# the stand-in apko: `lock` resolves the config's package names against the made-up Wolfi, and says which apko ran
APKO = """#!/usr/bin/python3
import json, sys, yaml
args = sys.argv[1:]
world = json.load(open(%r))
open(%r, "a").write("%%s %%s %%s\\n" %% (%r, sys.argv[0], args[0]))
names = yaml.safe_load(open(args[-1]))["contents"]["packages"]
found = [world[n][a] for n in names for a in ("x86_64", "aarch64")]
json.dump({"contents": {"packages": found}}, open(args[args.index("--output") + 1], "w"))
"""
LOADER = {"x86_64": "usr/lib/ld-linux-x86-64.so.2", "aarch64": "usr/lib/ld-linux-aarch64.so.1"}

def files_of(name, version, arch, world_dir):
    if name == "apko":
        return {"usr/bin/apko": (APKO % (world_dir + "/world.json", world_dir + "/apko.log", version)).encode()}
    if name == "melange": return {"usr/bin/melange": ("#!/bin/sh\necho melange %s\n" % version).encode()}
    if name == "bubblewrap": return {"usr/bin/bwrap": b"#!/bin/sh\n"}
    if name == "ld-linux": return {LOADER[arch]: b"loader\n"}
    return {"usr/share/%s" % name: version.encode()}

def make_apk(name, version, arch, files):
    """(bytes, lock entry) of one package as Wolfi ships it: a control stream, then the data stream."""
    data = gzip.compress(tar_of(files), mtime=0)
    info = "pkgname = %s\ndatahash = %s\n" % (name, hashlib.sha256(data).hexdigest())
    control = gzip.compress(tar_of({".PKGINFO": info.encode()}), mtime=0)
    cut = len(control)
    entry = {"name": name, "version": version, "architecture": arch,
             "url": "https://packages.wolfi.dev/os/%s/%s-%s.apk" % (arch, name, version), "signature": {},
             "control": {"range": "bytes=0-%d" % (cut - 1), "checksum": "sha1-" + b64(hashlib.sha1(control).digest())},
             "data": {"range": "bytes=%d-%d" % (cut, cut + len(data) - 1),
                      "checksum": "sha256-" + b64(hashlib.sha256(data).digest())},
             "checksum": "Q1" + b64(hashlib.sha1(control).digest())}
    return control + data, entry

# ---- AC48: the one unpack script ----
UNPACK = root + "/bin/install-host-tools.py"
HOST = ["apko", "melange", "bubblewrap", "ld-linux"]

def archive_of(where, arch, holds=None):
    """An archive with the four host packages and their lock; holds replaces the files of one of them."""
    for name in HOST:
        files = (holds or {}).get(name) or files_of(name, "1-r0", arch, where)
        write("%s/archive/%s/%s-1-r0.apk" % (where, arch, name), make_apk(name, "1-r0", arch, files)[0])
    write(where + "/lock", "".join(n + "=1-r0\n" for n in HOST))

def unpack(where, arch, lock="lock"):
    return run([sys.executable, "-I", UNPACK, "--archive", where + "/archive", "--lock", where + "/" + lock,
                "--root", where + "/root", "--bin", where + "/bin", "--arch", arch])

def unpack_tests():
    for arch in ARCHS:
        where = "%s/unpack-%s" % (work, arch); archive_of(where, arch)
        r = unpack(where, arch)
        check(r.returncode == 0, "AC48 %s: the host tools unpack from the archive" % arch, r.stderr)
        for tool in TOOLS:
            path = "%s/bin/%s" % (where, tool)
            want = files_of(tool, "1-r0", arch, where)["usr/bin/" + tool]
            check(os.path.isfile(path) and not os.path.islink(path) and os.access(path, os.X_OK) and read(path) == want,
                  "AC48 %s: --bin/%s is the package's program, a regular executable file" % (arch, tool))
        check(os.access(where + "/bin/bwrap", os.X_OK), "AC48 %s: the bwrap wrapper is still written" % arch)
    for tool in TOOLS:
        where = "%s/none-%s" % (work, tool); archive_of(where, "x86_64", {tool: {"usr/share/x": b"x"}})
        r = unpack(where, "x86_64")
        check(r.returncode == 1 and tool in r.stderr,
              "AC51 packages with no %s program: exit 1, names %s" % (tool, tool), "%d %s" % (r.returncode, r.stderr))
        for what, damage in (("missing", os.remove), ("damaged", lambda p: write(p, b"not an apk"))):
            where = "%s/%s-%s" % (work, what, tool); archive_of(where, "x86_64")
            damage("%s/archive/x86_64/%s-1-r0.apk" % (where, tool))
            r = unpack(where, "x86_64")
            check(r.returncode == 1 and "%s-1-r0.apk" % tool in r.stderr,
                  "AC51 a %s %s package: exit 1, names it" % (what, tool), "%d %s" % (r.returncode, r.stderr))
    where = work + "/refused"; archive_of(where, "x86_64"); write(where + "/empty", "")
    r = unpack(where, "x86_64", "empty")
    check(r.returncode == 2, "AC48 an empty lock is refused (exit 2)", "%d %s" % (r.returncode, r.stderr))
    os.makedirs(where + "/root", exist_ok=True)
    r = unpack(where, "x86_64")
    check(r.returncode == 2 and os.path.exists(UNPACK), "AC48 an existing --root is refused (exit 2)",
          "%d %s" % (r.returncode, r.stderr))

# ---- AC48: the repository and its workflows ----
def repository_tests():
    names = yaml.safe_load(read(root + "/build/host-tools.yaml"))["packages"]
    rows = [r.partition("=")[0] for r in read(root + "/build/locks/host-tools.lock").decode().split()]
    for tool in TOOLS + ["bubblewrap"]:
        check(tool in names and tool in rows, "AC48 %s is in build/host-tools.yaml and its lock" % tool)
    check(not os.path.exists(root + "/bin/install-build-tools.sh"), "AC48 bin/install-build-tools.sh is gone")
    for path in sorted(glob.glob(root + "/.github/workflows/*.yml")):
        text = read(path).decode()
        old = [w for w in ("install-build-tools", "install-host-bwrap", "chainguard-dev/apko/releases",
                           "chainguard-dev/melange/releases") if w in text]
        check(not old, "AC48 %s installs no tool the old way" % os.path.basename(path), ", ".join(old))
    command = ("python3 -I bin/install-host-tools.py --archive archive --lock build/locks/host-tools.lock "
               "--root host-tools")
    for name, jobs in (("ci.yml", ["ci", "candidate"]), ("release.yml", ["build-arm64", "build-amd64"])):
        workflow = yaml.safe_load(read(root + "/.github/workflows/" + name))["jobs"]
        for job in jobs:
            steps = workflow[job]["steps"]
            runs = [" ".join(str(s.get("run", "")).split()) for s in steps]
            pulls = [i for i, r in enumerate(runs) if "bin/archive-pull.sh" in r]
            unpacks = [i for i, r in enumerate(runs) if r == command]
            uses = [i for i, r in enumerate(runs) if ".github/scripts/build.sh" in r]
            ordered = len(pulls) == 1 and len(unpacks) == 1 and bool(uses) and pulls[0] < unpacks[0] < uses[0]
            check(ordered and steps[unpacks[0]].get("if") == steps[pulls[0]].get("if"),
                  "AC48 %s job %s: pulls the archive, unpacks the host tools, then builds" % (name, job))

# ---- AC49, AC50, AC51: the real refresh ----
tool_tree = work + "/tool"
CURL = """#!/usr/bin/python3
import shutil, sys, os
args = sys.argv[1:]
url, out = args[-1], args[args.index("-o") + 1]
world = os.environ["WORLD"]
open(world + "/curl.log", "a").write(url + "\\n")
for prefix, folder in (("https://packages.wolfi.dev/os/", "/os/"), ("https://go.dev/dl/", "/go/")):
    if url.startswith(prefix):
        path = world + folder + (url[len(prefix):].split("?")[0] or "list.json")
        if os.path.isfile(path):
            shutil.copy(path, out); sys.exit(0)
sys.exit(22)
"""
PULL = """#!/usr/bin/env bash
while [ $# -gt 0 ]; do [ "$1" != --out ] || out=$2; shift; done
cp -R "$WORLD/registry" "$out"
"""
PUSH = """#!/usr/bin/env bash
rm -rf -- "$WORLD/registry" && cp -R "$2" "$WORLD/registry" && echo "sha256:$(printf 'b%.0s' {1..64})"
"""

def make_tool_tree():
    shutil.copytree(root + "/bin", tool_tree + "/bin", ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("refresh.sh", "refresh.py"):
        text = read("%s/.github/scripts/%s" % (root, name)).decode().replace("/usr/bin/curl", work + "/curl")
        write("%s/.github/scripts/%s" % (tool_tree, name), text, 0o755)
    write(work + "/curl", CURL, 0o755)
    write(tool_tree + "/bin/archive-pull.sh", PULL, 0o755)
    write(tool_tree + "/bin/archive-push.sh", PUSH, 0o755)

def signed_index(world, entries, key):
    text = "".join("C:%s\nP:%s\nV:%s\n\n" % (e["checksum"], e["name"], e["version"]) for e in entries)
    body = gzip.compress(tar_of({"APKINDEX": text.encode()}), mtime=0)
    write(world + "/body", body)
    subprocess.run(["openssl", "dgst", "-sha256", "-sign", key, "-out", world + "/sig", world + "/body"], check=True)
    head = gzip.compress(tar_of({".SIGN.RSA256.wolfi-signing.rsa.pub": read(world + "/sig")}), mtime=0)
    return head + body

def pointer(repo, registry):
    r = run([sys.executable, "-I", tool_tree + "/bin/archive.py", "make-pointer", "--dir", registry, "--digest",
             "sha256:" + "a" * 64, "--out", repo + "/build/archive.json"])
    assert r.returncode == 0, r.stderr

def git(repo, *args):
    return run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t"] + list(args)).stdout

def make_key():
    subprocess.run(["openssl", "genrsa", "-out", work + "/key.pem", "2048"], check=True, capture_output=True)
    subprocess.run(["openssl", "rsa", "-in", work + "/key.pem", "-pubout", "-out", work + "/key.pub"], check=True,
                   capture_output=True)

def make_packages(world, old, new):
    registry = world + "/registry"
    live, held = {}, {}
    for package, version in old.items():
        for arch in ARCHS:
            apk, entry = make_apk(package, version, arch, files_of(package, version, arch, world))
            write("%s/%s/%s-%s.apk" % (registry, arch, package, version), apk)
            held.setdefault(package, {})[arch] = entry
            apk, entry = make_apk(package, new[package], arch, files_of(package, new[package], arch, world))
            write("%s/os/%s/%s-%s.apk" % (world, arch, package, new[package]), apk)
            live.setdefault(package, {})[arch] = entry
    write(world + "/world.json", json.dumps(live))
    return held, live

def make_indexes(world, held, live):
    """Signs both sides' indexes under the one key and returns the record of the archived ones."""
    registry = world + "/registry"
    for folder in (world + "/os", registry + "/keys"):
        write(folder + "/wolfi-signing.rsa.pub", read(work + "/key.pub"))
    record = ""
    for arch in ARCHS:
        was = signed_index(world, [held[p][arch] for p in held], work + "/key.pem")
        write("%s/%s/APKINDEX.tar.gz" % (registry, arch), was)
        record += "%s sha256:%s\n" % (arch, hashlib.sha256(was).hexdigest())
        write("%s/os/%s/APKINDEX.tar.gz" % (world, arch),
              signed_index(world, [live[p][arch] for p in live], work + "/key.pem"))
    return record

def write_locks(repo, old, held, record):
    write(repo + "/build/locks/archive-keys.sha256",
          "wolfi-signing.rsa.pub sha256:%s\n" % hashlib.sha256(read(work + "/key.pub")).hexdigest())
    write(repo + "/build/locks/archive-index.sha256", record)
    write(repo + "/build/host-tools.yaml", "packages:\n" + "".join("  - %s\n" % p for p in HOST))
    write(repo + "/build/locks/host-tools.lock", "".join("%s=%s\n" % (p, old[p]) for p in sorted(HOST)))
    for lock, package in (("apko.base.lock.json", "tzdata"), ("apko-fips.base.lock.json", "tzdata")):
        path = "%s/build/locks/%s" % (repo, lock)
        doc = json.loads(read(path))
        doc["contents"]["packages"] = [dict(held[package][a],
                                            url="/work/archive/%s/%s-%s.apk" % (a, package, old[package]))
                                       for a in ARCHS]
        write(path, json.dumps(doc, indent=2) + "\n")
    write(repo + "/build/locks/melange.lock", "builddep=%s\n" % old["builddep"])

def make_recipes(repo):
    r = run([sys.executable, "-I", tool_tree + "/bin/gen-recipes.py", "--template", repo + "/build/melange.yaml.tmpl",
             "--baselayout-template", repo + "/build/melange-baselayout.yaml.tmpl", "--melange-lock",
             repo + "/build/locks/melange.lock", "--fips-module", repo + "/build/locks/fips-module.txt",
             "--emit", repo + "/build"])
    assert r.returncode == 0, r.stderr

def make_go_stand_ins(world):
    repo = world + "/repo"; registry = world + "/registry"
    # the recipes' Go toolchains: stand-ins, already archived, and pinned as such
    releases, go_files = {}, []
    for recipe in ("melange.yaml", "melange-fips.yaml"):
        for step in yaml.safe_load(read("%s/build/%s" % (repo, recipe)))["pipeline"]:
            if step.get("uses") == "fetch":
                go_files.append((step["with"]["uri"].rsplit("/", 1)[1], step["with"]["expected-sha256"]))
    sha = hashlib.sha256(b"go").hexdigest()
    for path in glob.glob(repo + "/build/melange*"):
        text = read(path).decode()
        for _, pin in go_files: text = text.replace(pin, sha)
        write(path, text)
    for go_file, _ in go_files:
        write(registry + "/go/" + go_file, b"go")
        version = go_file.rsplit(".linux-", 1)[0]
        releases.setdefault(version, {})[go_file] = {"filename": go_file, "os": "linux", "kind": "archive",
                                                     "arch": go_file.split("linux-")[1].split(".")[0], "sha256": sha}
    write(world + "/go/list.json", json.dumps([{"version": v, "stable": True, "files": list(f.values())}
                                               for v, f in releases.items()]))

def make_world(name, old, new):
    """A repository and archive that hold the `old` versions, and a live Wolfi that offers the `new` ones."""
    world = "%s/%s" % (work, name); repo = world + "/repo"; registry = world + "/registry"
    held, live = make_packages(world, old, new)
    record = make_indexes(world, held, live)
    shutil.copytree(root + "/build", repo + "/build")
    shutil.copy(root + "/go.mod", repo + "/go.mod")
    write_locks(repo, old, held, record)
    make_recipes(repo)
    make_go_stand_ins(world)
    pointer(repo, registry)
    git(repo, "init", "-q"); git(repo, "add", "-A"); git(repo, "commit", "-qm", "base")
    return world

def refresh(world):
    tmp = world + "/tmp"; os.makedirs(tmp)
    return run(["bash", tool_tree + "/.github/scripts/refresh.sh", "--repo-dir", world + "/repo", "--summary",
                world + "/summary.md"], cwd=tool_tree, env={"WORLD": world, "TMPDIR": tmp})

def snapshot(folder):
    return {os.path.relpath(os.path.join(d, f), folder): read(os.path.join(d, f))
            for d, _, files in os.walk(folder) for f in files}

OLD = {"apko": "1-r0", "melange": "1-r0", "bubblewrap": "1-r0", "ld-linux": "1-r0", "tzdata": "1-r0",
       "builddep": "1-r0"}
TOOLS_MOVE = {**OLD, "apko": "2-r0", "melange": "3-r0"}

def host_lock(world): return read(world + "/repo/build/locks/host-tools.lock").decode().split()
def changed(world): return sorted(l[3:] for l in git(world + "/repo", "status", "--porcelain").split("\n") if l)

def moved_tests():
    world = make_world("together", OLD, {**TOOLS_MOVE, "tzdata": "2-r0"})
    r = refresh(world)
    check(r.returncode == 0, "AC49 a refresh with a newer apko and melange succeeds", r.stdout + r.stderr)
    rows = host_lock(world)
    check("apko=2-r0" in rows and "melange=3-r0" in rows, "AC49 the lock moves apko and melange to Wolfi's latest",
          " ".join(rows))
    files = changed(world)
    check("build/locks/host-tools.lock" in files and "build/locks/apko.base.lock.json" in files
          and os.path.exists(world + "/summary.md"),
          "AC49 the tools and the other packages change in one tree, with one pull request text", " ".join(files))
    for arch in ARCHS:
        for package in ("apko-2-r0", "melange-3-r0"):
            check(os.path.isfile("%s/registry/%s/%s.apk" % (world, arch, package)),
                  "AC49 the archive stores %s (%s)" % (package, arch))
    log = [l.split() for l in read(world + "/apko.log").decode().split("\n") if l] \
        if os.path.exists(world + "/apko.log") else []
    check(len(log) == 4 and all(v == "1-r0" and p.startswith(world + "/tmp/") and c == "lock" for v, p, c in log),
          "AC48 every lock is made by the committed lock's apko, unpacked into the run's own folder", str(log))

def alone_test():
    world = make_world("alone", OLD, TOOLS_MOVE)
    r = refresh(world)
    files = changed(world)
    check(r.returncode == 0 and files == ["build/archive.json", "build/locks/archive-index.sha256",
                                          "build/locks/host-tools.lock"],
          "AC50 a new apko and melange alone change only the lock and the archive's records",
          "%d %s %s" % (r.returncode, files, r.stderr))
    r = run(["bash", root + "/bin/nothing-to-release.sh", "HEAD"], cwd=world + "/repo")
    check("build/locks/host-tools.lock" in files and r.returncode == 0, "AC50 and those files make no release",
          r.stdout + r.stderr)

def refused(name, what, damage, must_name):
    """The refresh of a damaged world fails, names each of must_name in one error line, and leaves nothing."""
    world = make_world(name, OLD, TOOLS_MOVE)
    damage(world)
    git(world + "/repo", "commit", "-qam", "damaged")
    before = snapshot(world + "/registry")
    r = refresh(world)
    named = any(all(n in line for n in must_name) for line in r.stderr.split("\n"))
    check(r.returncode != 0 and named, "AC51 %s: the refresh fails and says which tool" % what,
          "%d %s" % (r.returncode, r.stderr))
    untouched = changed(world) == [] and snapshot(world + "/registry") == before
    check(untouched and not os.path.exists(world + "/summary.md"),
          "AC51 %s: no change, no pull request text, nothing stored" % what, " ".join(changed(world)))

def corrupt(path):
    data = bytearray(read(path)); data[-1] ^= 1; write(path, bytes(data))

def unlisted(world, package):
    """The live index, rightly signed, does not list the package the lock step resolved."""
    live = json.loads(read(world + "/world.json"))
    for arch in ARCHS:
        write("%s/os/%s/APKINDEX.tar.gz" % (world, arch),
              signed_index(world, [live[p][arch] for p in live if p != package], work + "/key.pem"))

def refusal_tests():
    for tool in TOOLS:
        version = TOOLS_MOVE[tool]
        apk = "os/aarch64/%s-%s.apk" % (tool, version)
        refused("gone-" + tool, "%s's package cannot be downloaded" % tool,
                lambda w: os.remove("%s/%s" % (w, apk)), [tool, version, "aarch64"])
        refused("bytes-" + tool, "%s's package fails its checksum" % tool,
                lambda w: corrupt("%s/%s" % (w, apk)), ["checksum", tool, version])
        refused("unlisted-" + tool, "the signed index does not list %s" % tool,
                lambda w: unlisted(w, tool), [tool, version])
        refused("archived-" + tool, "the committed %s package is not in the archive" % tool,
                lambda w: (os.remove("%s/registry/x86_64/%s-1-r0.apk" % (w, tool)),
                           os.remove("%s/registry/aarch64/%s-1-r0.apk" % (w, tool)),
                           pointer(w + "/repo", w + "/registry")), ["%s-1-r0.apk" % tool])

def no_pointer_test():
    world = make_world("nopointer", OLD, TOOLS_MOVE)
    os.remove(world + "/repo/build/archive.json")
    r = refresh(world)
    check(r.returncode == 2 and "missing build/archive.json" in r.stderr and not os.path.exists(world + "/curl.log"),
          "AC48 a missing build/archive.json is a missing file: refused before any network call",
          "%d %s" % (r.returncode, r.stderr))

for test in (unpack_tests, repository_tests, make_tool_tree, make_key, moved_tests, alone_test, refusal_tests,
             no_pointer_test):
    try:
        test()
    except Exception as e:
        check(False, "%s did not run to its end" % test.__name__, repr(e))
print("host-tools: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
PY
