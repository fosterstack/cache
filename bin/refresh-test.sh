#!/usr/bin/env bash
# proves: REQ-REFRESH-001-AC1, REQ-REFRESH-001-AC2, REQ-REFRESH-001-AC3, REQ-REFRESH-001-AC4, REQ-REFRESH-001-AC6, REQ-REFRESH-001-AC7, REQ-REFRESH-001-AC8, REQ-REFRESH-001-AC10, REQ-REFRESH-001-AC11, REQ-REFRESH-001-AC12, REQ-REFRESH-001-AC13, REQ-REFRESH-001-AC14, REQ-REFRESH-001-AC16, REQ-REFRESH-001-AC17, REQ-REFRESH-001-AC18, REQ-REFRESH-001-AC19, REQ-REFRESH-001-AC20, REQ-REFRESH-001-AC21, REQ-REFRESH-001-AC22, REQ-REFRESH-001-AC23, REQ-REFRESH-001-AC30
# proves: REQ-REFRESH-001-AC32, REQ-REFRESH-001-AC33, REQ-REFRESH-001-AC35, REQ-REFRESH-001-AC36
# proves: REQ-REFRESH-001-AC37, REQ-REFRESH-001-AC38, REQ-REFRESH-001-AC43, REQ-REFRESH-001-AC46
# Tests of the daily input refresh script .github/scripts/refresh.sh (v0.4; it replaced .github/scripts/refresh.sh). The script rewrites
# the locks in git and stores the packages in the archive; it never runs git or gh, never branches, commits, pushes or opens a pull
# request (the Wolfi refresh workflow does that).
# Every assertion runs offline against PATH stubs; nothing here calls a real sudo, sysctl, unshare, melange or apko (the harness
# refuses to run on a non-Linux host unless the stubs are in front). The archive store is a directory, $work/ar: the stub
# bin/archive-pull.sh copies it to the place the script asks for, the stub bin/archive-push.sh replaces it with what the script
# hands over and prints a fixed digest. Both stubs sit in the script copy's own bin/, where the script finds them by path.
. "$(cd "$(dirname "$0")" && pwd)/melange-apko-lib.sh"
RF="$root/.github/scripts/refresh.sh"
DIGEST_X=sha256:$(printf 'a%.0s' $(seq 1 64))
: >"$work/allcalls"
# the script runs its Python by a relative path: a run of a copy has the copy tree's root (above its .github/) as the working directory
rfroot() { local a; for a in "$@"; do
  case $a in */.github/scripts/refresh.sh) cd "${a%/.github/scripts/refresh.sh}" || return; return;; esac; done; }
# the snapshot ($work/rp.before) is what the repository was before the run: the changed files are the difference
run_r() { : >"$CALLS"; rm -f "$work/summary.md" "$CALLS.pullout" "$CALLS.pushdir"; chmod -R u+w "$work/rp.before" "$work/rp3.before" 2>/dev/null; rm -rf "$work/rp.before" "$work/rp3.before"
  [ ! -d "$work/rp" ] || cp -a "$work/rp" "$work/rp.before"; [ ! -d "$work/rp3" ] || cp -a "$work/rp3" "$work/rp3.before"
  ( rfroot "$@";
  PATH="$stubs2:$stubs:$PATH" CALLS="$CALLS" STUB_LIB="$work/lib.py" ARCHIVE_REG="$work/ar" PUSH_DIGEST="$DIGEST_X" "$@" >"$work/log" 2>&1 </dev/null )
  echo $? >"$work/rc"; cat "$CALLS" >>"$work/allcalls"; }
cat >"$work/changed.py" <<'P'
import os, sys
a, b = sys.argv[1:3]
def files(root):
    out = {}
    for d, ds, fs in os.walk(root):
        for n in fs:
            p = os.path.join(d, n)
            out[os.path.relpath(p, root)] = open(p, "rb").read() if not os.path.islink(p) else b"L" + os.readlink(p).encode()
    return out
fa, fb = files(a), files(b)
print("\n".join(r for r in sorted(set(fa) | set(fb)) if fa.get(r) != fb.get(r)))
P
GHPATHS="python3 '$work/changed.py' '$work/rp.before' '$work/rp'"     # the files the run changed in the working tree
GHPATHS3="python3 '$work/changed.py' '$work/rp3.before' '$work/rp3'"
# The production script names its tools by fixed path (TEST-SUBST lines). The suite runs a COPY, beside the real helpers, in which exactly those lines
# point at dispatchers that exec the tool by NAME on the run's PATH (so the stubs of run_r), and checks the copy differs in no other line.
RF_PROD="$RF"
RFPY_PROD="$(dirname "$RF")/refresh.py"
# the one place this suite names the download tool: stubs, call-log patterns and the fixed-path checks all use $FETCH
printf -v FETCH %s curl
export FETCH
rfd=$(mktemp -d "$work/rf.XXXXXX")   # this file's own scratch: the stub tool dispatchers and the script copies
mkdir -p "$rfd/tools" "$work/stubs4"
for t_ in python3 "$FETCH" apko openssl cmp mktemp rm mkdir; do printf '#!/bin/bash\nexec %s "$@"\n' "$t_" >"$rfd/tools/$t_"; chmod +x "$rfd/tools/$t_"; done
python3 - "$RF_PROD" "$rfd" "$fx" "$root" <<'P'
import os, re, shutil, sys
prod, work, fxdir, root = sys.argv[1:5]
# the production script names every tool by its literal fixed path at the call; the copy is the same bytes with each occurrence of one of the eight fixed
# paths replaced, one for one, by the dispatcher of that tool (REQ-REFRESH-001-AC23)
paths = {"/usr/bin/python3": "python3", "/usr/bin/" + os.environ["FETCH"]: os.environ["FETCH"], "/usr/local/bin/apko": "apko",
         "/usr/bin/openssl": "openssl", "/usr/bin/cmp": "cmp", "/usr/bin/mktemp": "mktemp", "/bin/rm": "rm", "/bin/mkdir": "mkdir"}
text = open(prod).read()
py_text = open(os.path.dirname(prod) + "/refresh.py").read()
for d, over in (("rfcopy", {}), ("rfcopy-nossl", {"/usr/bin/openssl": "/nonexistent/openssl"})):
    out = text
    for path, name in paths.items():
        assert re.search(r"(?<![\w./-])%s(?![\w.-])" % re.escape(path), out), "the production file never names " + path
        out = re.sub(r"(?<![\w./-])%s(?![\w.-])" % re.escape(path), lambda m, n=name, o=over, pth=path: o.get(pth, work + "/tools/" + n), out)
    sdst = "%s/%s/.github/scripts" % (work, d); bdst = "%s/%s/bin" % (work, d)
    os.makedirs(sdst); os.makedirs(bdst)
    open(sdst + "/refresh.sh", "w").write(out); os.chmod(sdst + "/refresh.sh", 0o755)
    out = py_text   # the program holds the checks and runs openssl, python3 and the download tool itself
    for path in ("/usr/bin/openssl", "/usr/bin/python3", "/usr/bin/" + os.environ["FETCH"]):
        out = re.sub(r"(?<![\w./-])%s(?![\w.-])" % re.escape(path),
                     lambda m, n=paths[path], o=over, pth=path: o.get(pth, work + "/tools/" + n), out)
    open(sdst + "/refresh.py", "w").write(out)
    # the helpers sit in bin/ in the repository; the copy also holds them beside the program, so either place works
    for h in ("apk-tool.py", "apko-lock.sh", "archive.py"):
        for dst in (bdst, sdst):
            shutil.copy(root + "/bin/" + h, dst + "/" + h)
    for dst in (bdst, sdst):
        shutil.copy(fxdir + "/gen-recipes.py", dst + "/gen-recipes.py")   # the generator copy (no test switch in the real one)
P
for c_ in rfcopy rfcopy-nossl; do
cat >"$rfd/$c_/bin/archive-pull.sh" <<'S'
#!/bin/bash
echo "archive-pull.sh $*" >>"$CALLS"
ptr= out=
while [ $# -gt 0 ]; do case $1 in --pointer) ptr=$2; shift 2;; --out) out=$2; shift 2;; --digest) shift 2;; *) echo "stub archive-pull: bad argument $1" >&2; exit 2;; esac; done
[ -f "$ptr" ] || { echo "stub archive-pull: no pointer file $ptr" >&2; exit 2; }
{ [ ! -e "$out" ] && [ ! -L "$out" ]; } || { echo "stub archive-pull: $out exists" >&2; exit 2; }
[ -z "${STUB_PULL_FAIL:-}" ] || { echo "stub archive-pull: the pull failed" >&2; exit 1; }
[ -d "$ARCHIVE_REG" ] || { echo "stub archive-pull: the registry holds no archive" >&2; exit 1; }
cp -a "$ARCHIVE_REG" "$out" && echo "$out" >"$CALLS.pullout" || exit 1
# a file the pull leaves unreadable (permission denied): archive must stop the run with its own exit 2
[ -z "${STUB_PULL_UNREADABLE:-}" ] || chmod 000 "$out/$STUB_PULL_UNREADABLE"
S
cat >"$rfd/$c_/bin/archive-push.sh" <<'S'
#!/bin/bash
echo "archive-push.sh $*" >>"$CALLS"
{ [ "${1:-}" = --dir ] && [ -d "${2:-}" ]; } || { echo "stub archive-push: usage" >&2; exit 2; }
[ -z "${STUB_PUSH_FAIL:-}" ] || { echo "stub archive-push: skopeo copy failed" >&2; exit 1; }
echo "$2" >"$CALLS.pushdir"
rm -rf "$ARCHIVE_REG" && cp -a "$2" "$ARCHIVE_REG" && echo "$PUSH_DIGEST"
S
chmod +x "$rfd/$c_/bin/archive-pull.sh" "$rfd/$c_/bin/archive-push.sh"
done
RFPY="$rfd/rfcopy/.github/scripts/refresh.py"
RF="$rfd/rfcopy/.github/scripts/refresh.sh"; RFN="$rfd/rfcopy-nossl/.github/scripts/refresh.sh"
AV="$rfd/rfcopy/bin/archive.py"
# the repository's pointer file as main holds it: it names the archive $work/ar holds now, so the run finds the archive
# matching it; without that archive (the registry is empty) it is a pointer to a one-file archive the stub cannot serve
mkptr_static() {
  if [ -d "$work/ar" ]; then
    python3 "$AV" make-pointer --dir "$work/ar" --digest "$DIGEST_X" --out "$work/rp/build/archive.json"
  else
    { printf '{"schema":1,"artifact":"ghcr.io/fosterstack/cache-archive@sha256:%s",' "$(printf 'c%.0s' $(seq 1 64))"
      printf '"files":[{"name":"keys/wolfi-signing.rsa.pub","sha256":"%s"}]}\n' "$(printf 'b%.0s' $(seq 1 64))"
    } >"$work/rp/build/archive.json"
  fi
}
# ---- begin ported sections ----
# ===== rules 44-49: the refresh job ======================================================================================
t "rule 45" "dependabot.yml has no apk, apko, melange or lock-file entry (this refresh job is their only updater)" bash -c "test -x '$RF' && python3 '$work/chk.py' dependabot '$root/.github/dependabot.yml'"
t "rule 45" "refresh.sh says it is the only updater of image recipes, apk packages and lock files" bash -c "grep -Eqi 'only updater' '$RF'"
# ---- P3 review round 1 (Opus): signed index fixtures and tree-hash helpers (added after the mechanical split) ------------------------
# The archive keeps the ORIGINAL Wolfi-signed index per arch. The fixtures therefore need a real RSA key and real signed indexes
# (apk v2: a signature tar stream, then the index tar stream; the signature covers the second gzip stream's bytes).
python3 - "$fx" <<'P'
import gzip, hashlib, io, json, os, subprocess, sys, tarfile
fx = sys.argv[1]
def run(*a, **k): return subprocess.run(a, check=True, capture_output=True, **k).stdout
def gz(b):
    o = io.BytesIO()
    with gzip.GzipFile(fileobj=o, mode="wb", mtime=0) as g: g.write(b)
    return o.getvalue()
def tarb(members):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.GNU_FORMAT) as t:
        for n, d in members:
            i = tarfile.TarInfo(n); i.size = len(d); i.mtime = 0; t.addfile(i, io.BytesIO(d))
    return b.getvalue()
def keypair(name):
    run("openssl", "genrsa", "-out", "%s/%s.pem" % (fx, name), "2048")
    open("%s/%s.pub" % (fx, name), "wb").write(run("openssl", "rsa", "-in", "%s/%s.pem" % (fx, name), "-pubout"))
def signed_index(path, key, text, alg="sha256", member="RSA256"):
    idx = gz(tarb([("APKINDEX", text), ("DESCRIPTION", b"fixture")]))
    open(path + ".idx", "wb").write(idx)
    sig = run("openssl", "dgst", "-" + alg, "-sign", "%s/%s.pem" % (fx, key), path + ".idx")
    os.remove(path + ".idx")
    open(path, "wb").write(gz(tarb([(".SIGN.%s.wolfi-signing.rsa.pub" % member, sig)])) + idx)
def index_text(a, skip=()):
    seen, out = set(), []
    for f in ("live-same", "live-new", "live-mel", "live-mel-new"):
        for e in json.load(open("%s/%s.lock.json" % (fx, f)))["contents"]["packages"]:
            k = (e["name"], e["version"], e["checksum"])
            if e["architecture"] == a and k not in seen and e["name"] not in skip:
                seen.add(k); out.append("C:%s\nP:%s\nV:%s\n" % (e["checksum"], e["name"], e["version"]))
    return "\n".join(out).encode()
keypair("idxkey"); keypair("otherkey")
open(fx + "/archive/keys/wolfi-signing.rsa.pub", "wb").write(open(fx + "/idxkey.pub", "rb").read())
for a in ("x86_64", "aarch64"):
    open("%s/itext-%s" % (fx, a), "wb").write(index_text(a))
    signed_index("%s/live/%s/APKINDEX.tar.gz" % (fx, a), "idxkey", index_text(a))
    signed_index("%s/archive/%s/APKINDEX.tar.gz" % (fx, a), "idxkey", index_text(a, skip=("tzdata",)))   # the archive's own (older) signed index: the legacy plain pointer
    os.makedirs("%s/live-forged/%s" % (fx, a), exist_ok=True)
    signed_index("%s/live-forged/%s/APKINDEX.tar.gz" % (fx, a), "otherkey", index_text(a))
P
treehash() { python3 - "$@" <<'P'
import hashlib, os, sys
h = hashlib.sha256()
for root in sys.argv[1:]:
    for d, ds, fs in sorted(os.walk(root)):
        ds.sort()
        for n in sorted(fs + [x for x in ds if os.path.islink(os.path.join(d, x))]):
            p = os.path.join(d, n); rel = os.path.relpath(p, root)
            h.update(rel.encode() + b"\0")
            h.update((b"L" + os.readlink(p).encode()) if os.path.islink(p) else (b"F" + open(p, "rb").read()))
print(h.hexdigest())
P
}
# the pinned Wolfi key line of the fixture repository (the refresh checks the live key against it right after the fetch)
mkdir -p "$fx/repo/build/locks"; printf 'wolfi-signing.rsa.pub sha256:%s\n' "$(shasum -a 256 "$fx/archive/keys/wolfi-signing.rsa.pub" | cut -d' ' -f1)" >"$fx/repo/build/locks/archive-keys.sha256"
# REQ-REFRESH-001-AC35: the packages the Build jobs run ON the runner (data file) and the committed lock of their resolution; the fixture holds the same closure as melange.lock
printf 'packages:\n  - busybox\n  - ca-certificates-bundle\n' >"$fx/repo/build/host-tools.yaml"; cp "$fx/melange.lock" "$fx/repo/build/locks/host-tools.lock"
printf 'module example.com/fixture\n\ngo 1.27.5\n' >"$fx/repo/go.mod"   # REQ-REFRESH-001-AC46: the Go line
cat >"$work/golist.py" <<'P'
# golist.py OUT DLDIR FXGO SPEC...: writes go.dev's list (newest first) and the tarballs it describes into DLDIR
# SPEC = go<version>[:flag,...]; flags: u unstable, noarm64, noamd64 (no such linux archive), badsha (wrong list sha256)
import hashlib, json, os, shutil, sys
out, dl, fxgo = sys.argv[1:4]
os.makedirs(dl, exist_ok=True)
releases = []


def listed(filename, os_name, arch, version, sha256, kind):
    return {"filename": filename, "os": os_name, "arch": arch, "version": version, "sha256": sha256, "kind": kind}


for spec in sys.argv[4:]:
    version, _, flag_text = spec.partition(":")
    flags = flag_text.split(",")
    files = []
    for arch in ("amd64", "arm64"):
        if "no" + arch in flags:
            continue
        name = "%s.linux-%s.tar.gz" % (version, arch)
        if version == "go1.27.2":
            shutil.copy("%s/go1.27.2.linux-%s.tar.gz" % (fxgo, arch), dl + "/" + name)
        else:
            open(dl + "/" + name, "wb").write(("fake-%s-%s" % (version, arch)).encode())
        sha256 = hashlib.sha256(open(dl + "/" + name, "rb").read()).hexdigest()
        if "badsha" in flags:
            sha256 = "0" * 64
        files.append(listed(name, "linux", arch, version, sha256, "archive"))
    files.append(listed(version + ".src.tar.gz", "", "", version, "1" * 64, "source"))
    files.append(listed(version + ".windows-amd64.zip", "windows", "amd64", version, "2" * 64, "archive"))
    files.append(listed(version + ".linux-armv6l.tar.gz", "linux", "armv6l", version, "3" * 64, "archive"))
    releases.append({"version": version, "stable": "u" not in flags, "files": files})
json.dump(releases, open(out, "w"))
P
mkrepo() { rm -rf "$work/rp"; mkdir -p "$work/rp"; cp -R "$fx/repo/." "$work/rp/"; rm -rf "$work/ar"; cp -R "$fx/archive" "$work/ar"; for a in x86_64 aarch64; do cp -n "$fx/envrepo/$a/"*.apk "$work/ar/$a/"; done   # melange's build tools are archived too
  printf 'x86_64 sha256:%s\naarch64 sha256:%s\n' "$(shasum -a 256 "$fx/archive/x86_64/APKINDEX.tar.gz" | cut -d' ' -f1)" "$(shasum -a 256 "$fx/archive/aarch64/APKINDEX.tar.gz" | cut -d' ' -f1)" >"$work/rp/build/locks/archive-index.sha256"; mkptr_static; }   # the record names the index the archive holds now
# go.dev's list unless a test says otherwise: the newest stable 1.27 release is the one the recipes pin (go1.27.2)
python3 "$work/golist.py" "$fx/golist.json" "$work/golist-dl" "$fx/archive/go" \
  go1.28rc1:u go1.27.3rc1:u go1.27.2 go1.26.9 go1.27.1
export STUB_GOLIST="$fx/golist.json"
rfe=(env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live")
RUNNER=run_r
GHPATHS="python3 '$work/changed.py' '$work/rp.before' '$work/rp'"   # (the header holds the real definition)
mkrepo; before=$(treehash "$work/rp" "$work/ar"); run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
if [ "$(rc)" = 0 ] && [ "$(grep -c '^apko lock ' "$CALLS")" -ge 3 ]; then ok; else bad "rule 44" "refresh: apko lock runs for production, fips and the melange environment (>= 3 calls)"; fi
if [ "$(rc)" = 0 ] && grep '^apko lock ' "$CALLS" | grep -q -- '--repository-append https://packages.wolfi.dev/os'; then ok; else bad "rule 44" "refresh: the locks are made against live Wolfi (--repository-append https://packages.wolfi.dev/os)"; fi
if [ "$(rc)" = 0 ] && ! grep -Eq '^(gh |git |archive-push)' "$CALLS" && [ ! -e "$work/summary.md" ] && [ "$(treehash "$work/rp" "$work/ar")" = "$before" ]; then ok; else bad "rule 44" "refresh: nothing changed -> exit 0, no store, no git or gh call, no summary, repository and archive byte for byte unchanged (AC43 R3)"; fi
if [ "$(rc)" = 0 ] && grep -Eq "^$FETCH .*https://packages\.wolfi\.dev/os/.*wolfi-signing\.rsa\.pub" "$CALLS"; then ok; else bad "rule 32" "refresh compares the live Wolfi key to the archived one on every run (even when nothing changed)"; fi
lock_archs() {   # the config's apko lock was made once, for both chips
  # every lock line that names the config counts, with or without --arch: a second call with another --arch must fail it
  # the real call always has a word after the arch list (--repository-append), so a space follows it
  [ "$(grep '^apko lock ' "$CALLS" | grep -cF -- "$1")" = 1 ] \
    && grep '^apko lock ' "$CALLS" | grep -F -- "$1" | grep -qF -- ' --arch x86_64,aarch64 '
}
t "rule 44" "refresh: the production, fips, melange and host-tool locks are made for both chips, each once" \
  bash -c "$(declare -f lock_archs); CALLS='$CALLS'
  for c in production/apko.yaml fips/apko-fips.yaml melange/melange-env.yaml host/host-tools-env.yaml; do
    lock_archs \$c || exit 1; done"
# lock_archs can fail: a second lock for the same config (with another --arch, and one with no --arch) is refused
printf 'apko lock --arch x86_64,aarch64 production/apko.yaml\n' >"$work/lk2"
printf 'apko lock --arch x86_64 production/apko.yaml\n' >>"$work/lk2"
printf 'apko lock production/apko.yaml\n' >"$work/lk3"
printf 'apko lock --arch x86_64,aarch64 production/apko.yaml\n' >>"$work/lk3"
printf 'apko lock --arch x86_64 production/apko.yaml\n' >"$work/lk4"
t "rule 44" "refresh: lock_archs refuses a config locked twice, or locked for one chip only" \
  bash -c "$(declare -f lock_archs); CALLS='$work/lk2'; ! lock_archs production/apko.yaml \
    && CALLS='$work/lk3' && ! lock_archs production/apko.yaml && CALLS='$work/lk4' && ! lock_archs production/apko.yaml"
# the config's annotations header may carry a comment or trailing spaces: it is still the annotations block,
# which is left out
mkrepo
printf 'annotations:  # labels\n  org.example.version: @FSCACHE_VERSION@\n' >>"$work/rp/build/apko.yaml"
printf 'annotations: \n  org.example.version: @FSCACHE_VERSION@\n' >>"$work/rp/build/apko-fips.yaml"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 44" "refresh: an annotations header with a comment or trailing spaces is accepted like the plain one (exit 0, \
nothing stored, every lock made)" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && ! grep -q '^archive-push.sh ' '$CALLS' \
    && test \"\$(grep -c '^apko lock ' '$CALLS')\" -ge 3"
# a file of the pulled archive that cannot be read, and that the pointer does not name, so only verify's final scan
# reads it (run by refresh.sh): verify exits 2, the run stops with exit 2, nothing is stored
if [ "$(id -u)" = 0 ]; then echo "refresh-test: skipped the unreadable-archive case: root can read a mode 000 file"
else
  mkrepo; printf 'extra' >"$work/ar/x86_64/extra-1.0-r0.apk"
  cp "$work/rp/build/archive.json" "$work/ptr.before"
  run_r "${rfe[@]}" STUB_PULL_UNREADABLE=x86_64/extra-1.0-r0.apk "$RF" --repo-dir "$work/rp" \
    --summary "$work/summary.md"
  t "AC43" "R3: an archive file the pointer does not name that cannot be read stops the run (exit 2, from verify), \
nothing is stored, the pointer is byte for byte unchanged" \
    bash -c "test \"\$(cat '$work/rc')\" = 2 && ! grep -q '^archive-push.sh ' '$CALLS' \
      && grep -q '^archive-pull.sh ' '$CALLS' && cmp -s '$work/rp/build/archive.json' '$work/ptr.before'"
  rm -f "$work/ptr.before"
fi
# the archive is stored only when it no longer matches the pointer (AC43 R3): the same locks, three pointers
stored_once() { [ "$(cat "$work/rc")" = 0 ] && [ "$(grep -c '^archive-push.sh ' "$CALLS")" = 1 ]; }
mkrepo; printf 'extra' >"$work/ar/x86_64/extra-1.0-r0.apk"   # the archive holds a file the pointer does not name
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC43" "R3: an archive that no longer matches the pointer is stored once, the pointer is rewritten, the summary \
names the digest" \
  bash -c "$(declare -f stored_once); work='$work'; CALLS='$CALLS'
    stored_once && grep -qF '$DIGEST_X' '$work/summary.md' \
    && python3 '$AV' verify --pointer '$work/rp/build/archive.json' --dir '$work/ar' --pushed-digest '$DIGEST_X'"
mkrepo; printf 'this is not a pointer\n' >"$work/rp/build/archive.json"
cp "$work/rp/build/archive.json" "$work/ptr.before"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC43" "R3: a pointer the check cannot read stops the run with its own non-zero exit, nothing is stored, pointer \
untouched" \
  bash -c "test \"\$(cat '$work/rc')\" = 2 && ! grep -q '^archive-push.sh ' '$CALLS' \
    && cmp -s '$work/rp/build/archive.json' '$work/ptr.before'"
rm -f "$work/ptr.before"
# refresh.py has no tree-hash mode any more: asking for it is refused, and no digest is printed
t "AC43" "R3: refresh.py refuses the retired tree-hash mode (non-zero exit, no digest)" \
  bash -c "out=\$(python3 -I -B '$RFPY' tree-hash '$work/rp' '$work/ar' 2>/dev/null); rc=\$?
    test \$rc -ne 0 && test -z \"\$out\""
cp "$fx/live-new.lock.json" "$work/ln.json"
mkrepo; rfn=(env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln.json" STUB_LOCK_FIPS="$work/ln.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live")
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 44" "refresh: a new tzdata is archived (the new apk is in the archive, for both archs)" bash -c "test \"\$(cat '$work/rc')\" = 0 && test -f '$work/ar/x86_64/tzdata-2026b-r0.apk' && test -f '$work/ar/aarch64/tzdata-2026b-r0.apk'"
t "rule 44" "refresh: the base locks in the repo are updated (new tzdata, archive paths)" bash -c "python3 - '$work/rp' <<'P'
import json, sys
for f in ('apko.base.lock.json', 'apko-fips.base.lock.json'):
    d = json.load(open(sys.argv[1] + '/build/locks/' + f)); z = [e for e in d['contents']['packages'] if e['name'] == 'tzdata']
    assert z and all(e['version'] == '2026b-r0' and e['url'].startswith('/work/archive/') for e in z), f
P"
t "rule 44" "refresh: the new lock still verifies against the archive (checksums checked before the PR)" "$LK" verify-archive --lock "$work/rp/build/locks/apko.base.lock.json" --archive "$work/ar"
t "rule 44" "refresh: the update is left in the working tree, uncommitted, with a summary; the archive is stored once; git is never touched" bash -c "test -s '$work/summary.md' && test \"\$(grep -c '^archive-push.sh ' '$CALLS')\" = 1 && ! grep -Eq '^(git|gh) ' '$CALLS'"
t "rule 44" "refresh: the archive's package index is replaced by the live signed index for both archs (apko reads the original Wolfi-signed index from the archive)" bash -c "cmp '$work/ar/x86_64/APKINDEX.tar.gz' '$fx/live/x86_64/APKINDEX.tar.gz' && cmp '$work/ar/aarch64/APKINDEX.tar.gz' '$fx/live/aarch64/APKINDEX.tar.gz'"
t "rule 49" "refresh: no gh, no git, no merge, no --admin, no --auto, no --no-verify, no skip-ci in any call" bash -c "! grep -Eq '^(gh|git) |--admin|--auto|--no-verify|skip ci' '$CALLS'"
t "rule 47" "refresh: the old version (tzdata 2026a) is no longer in live Wolfi -> noted in the output, exit 0, archive copy kept" bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -Eqi 'no longer|disappeared|gone' '$work/log' && grep -q 2026a '$work/log' && test -f '$work/ar/x86_64/tzdata-2026a-r0.apk'"
mkrepo; mkdir -p "$work/badfetch/x86_64" "$work/badfetch/aarch64"; cp "$fx/live/x86_64/tzdata-2026b-r0.apk" "$work/badfetch/x86_64/"; cp "$fx/live/aarch64/tzdata-2026b-r0.apk" "$work/badfetch/aarch64/"; python3 "$work/lib.py" tamper "$work/badfetch/x86_64/tzdata-2026b-r0.apk"
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln.json" STUB_LOCK_FIPS="$work/ln.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$work/badfetch" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: a downloaded package that fails its lock checksum stops the job (non-zero, names the checksum), no PR" bash -c "test -x '$RF' && test \"\$(cat '$work/rc')\" != 0 && test \"\$(cat '$work/rc')\" != 127 && grep -Eqi 'checksum|tamper|mismatch' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS'"
mkrepo; run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel-new.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 15" "refresh: a build tool added to melange's resolved closure (zlib) is archived, put in melange.lock and pinned in BOTH recipes, which stay equal to the lock (the recipe pins the whole closure)" bash -c "test \"\$(cat '$work/rc')\" = 0 && test -f '$work/ar/x86_64/zlib-1.3.2-r0.apk' && python3 - '$work/rp' <<'P'
import sys, yaml
r = sys.argv[1]; lock = sorted(l.strip() for l in open(r + '/build/locks/melange.lock') if l.strip())
assert 'zlib=1.3.2-r0' in lock, lock
for f in ('melange.yaml', 'melange-fips.yaml'):
    assert sorted(yaml.safe_load(open(r + '/build/' + f))['environment']['contents']['packages']) == lock, f
P"
echo "-----BEGIN PUBLIC KEY-----
rotated
-----END PUBLIC KEY-----" >"$work/rotated.pub"
mkrepo; run_r env STUB_LIVE_KEY="$work/rotated.pub" STUB_LOCK="$fx/live-same.lock.json" STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 46" "refresh: the live Wolfi key differs from the archived one -> exit 3, message names the signing key and a human, no apko call, no PR" bash -c "test \"\$(cat '$work/rc')\" = 3 && grep -Eqi 'signing key' '$work/log' && grep -Eqi 'human' '$work/log' && ! grep -Eq '^(apko|gh )' '$CALLS'"
# rule 73: the certified-module check (daily, in the same job)
gr="$work/goroot"; mkdir -p "$gr/lib/fips140"
fr() { mkrepo; rm -rf "$work/rp3"; mv "$work/rp" "$work/rp3"; }   # a full repository for the FIPS cases: the certified-module check is part of the one run
run_f() { run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp3" --go-root "$1" --summary "$work/summary.md"; }
printf '#!/bin/bash\ncd "$(dirname "$0")/rp3/build" && find . -type f ! -name '*.tmp-*' | sort | xargs shasum -a 256 | shasum -a 256 | cut -d" " -f1\n' >"$work/bhash.sh"
echo "v1.0.0-c2097c7c" >"$gr/lib/fips140/certified.txt"; fr
run_f "$gr"
t "rule 73" "fips-module: Go's certified.txt names the module we already build (v1.0.0-c2097c7c) -> up to date, exit 0, no PR" bash -c "test \"\$(cat '$work/rc')\" = 0 && ! grep -q '^archive-push.sh ' '$CALLS' && grep -Eqi 'up to date|unchanged|current' '$work/log'"   # certified.txt: Go 1.27.2 lib/fips140/certified.txt (VERIFIED locally)
echo "v1.1.0-deadbeef" >"$gr/lib/fips140/certified.txt"; fr
run_f "$gr"
t "rule 73" "fips-module: a newer certified module -> the fips recipe moves to it (GOFIPS140 and the proof value) and a PR is opened" bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -q 'v1.1.0' '$work/rp3/build/melange-fips.yaml' && grep -qF 'GOFIPS140=v1\\.1\\.0-deadbeef' '$work/rp3/build/melange-fips.yaml' && test -s '$work/summary.md'"
t "rule 73" "fips-module: refresh.sh opens nothing and runs no git or gh: the change is only in the working tree" bash -c "test -s '$work/summary.md' && ! grep -Eq '^(gh|git) ' '$CALLS' && ! grep -q '^archive-push.sh ' '$CALLS'"
t "rule 73" "fips-module: the PR body names every file a human must change for a new certificate, each of them really carries the current module or certificate, and no other file that carries it is missing from the body or from the list of fixtures and generated files (rc-3 item 7)" bash -c "l=\$(cat '$work/summary.md'); python3 -I - \"\$l\" '$root' <<'PY'
import re, subprocess, sys
body, root = sys.argv[1], sys.argv[2]
need = ['bin/check-artifacts.sh', 'bin/check-fips.sh', 'internal/buildinfo/buildinfo.go', 'internal/buildinfo/buildinfo_test.go', '.github/workflows/ci.yml',
        'docs/install.md', 'docs/offline-install.md', 'docs/docker-deploy.md']
bad = ['the body does not name ' + f for f in need if f not in body]
lit = re.compile(r'GOFIPS140=v[0-9]|CMVP cert #[0-9]+|cert #[0-9]+|#[0-9]{4} ')
for f in need:
    try:
        if not lit.search(open(root + '/' + f).read()):
            bad.append(f + ' no longer carries the module or certificate literal: the list is stale')
    except OSError:
        bad.append(f + ' does not exist')
# a file that carries the literal and is neither named nor a fixture, a generated file, a test of something else or a record is a file the body would have to name
exempt = ('build/', 'docs/quality/', 'requirements/', 'test-evidence/', 'audits/')
exempt_files = {'bin/build-apk.sh', 'bin/melange-apko-lib.sh', 'bin/check-version-literals.sh', 'bin/build-apk-test.sh', 'bin/build-helpers-test.sh', 'bin/chain-check-scripts-test.sh',
                'bin/refresh-test.sh', 'internal/server/tls_test.go',
                '.vex/fosterstack-cache.openvex.json'}
for f in subprocess.run(['git', '-C', root, 'ls-files'], capture_output=True, text=True).stdout.split():
    if f in need or f in exempt_files or f.startswith(exempt):
        continue
    try:
        text = open(root + '/' + f, errors='replace').read()
        if re.search(r'GOFIPS140=v1\.(0|26)\.0|CMVP cert #(5247|5581)|c2097c7c|cd900eea', text):
            bad.append(f + ' carries the module or certificate and is neither named in the body nor an exempt fixture')
    except OSError:
        pass
print(chr(10).join(bad))
sys.exit(1 if bad else 0)
PY"
rm -f "$gr/lib/fips140/certified.txt"; fr
sf "rule 73" "fips-module: a missing certified.txt fails closed and names the file" 'certified\.txt' "${rfe[@]}" "$RF" --repo-dir "$work/rp3" --go-root "$gr" --summary "$work/summary.md"
: >"$gr/lib/fips140/certified.txt"
sf "rule 73" "fips-module: an empty certified.txt fails closed" 'certified\.txt|empty' "${rfe[@]}" "$RF" --repo-dir "$work/rp3" --go-root "$gr" --summary "$work/summary.md"
echo "not-a-module" >"$gr/lib/fips140/certified.txt"
sf "rule 73" "fips-module: an unreadable value fails closed" 'certified|format|module' "${rfe[@]}" "$RF" --repo-dir "$work/rp3" --go-root "$gr" --summary "$work/summary.md"

# ---- P3 review round 1 (Opus): blockers B1-B7 and residuals R1, R2, R4, R7 (tests first) -------------------------------------------
# B6 (AC7, rule 48): the SCRIPT has no cooldown, 7-day or minimum-age rule (the job text part waits for the workflow PR)
t "rule 48" "refresh.sh and refresh.py have no cooldown, 7-day or minimum-age rule anywhere" \
  bash -c "test -f '$RF' && ! grep -Eqi 'cooldown|7[ -]?day|min(imum)?[-_ ]?age|-mtime' '$RF' '$RFPY'"
# B7 (AC3): every apko lock is given the ARCHIVED key and only that key, and never a switch that skips signature checks
mkrepo; run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 32" "refresh: every apko lock carries exactly one --keyring-append, the key file of the pulled archive (the scratch directory the pull was asked to make), no URL" bash -c "test \"\$(grep -c '^apko lock ' '$CALLS')\" -ge 3 && ! grep '^apko lock ' '$CALLS' | grep -v -- \"--keyring-append \$(cat '$CALLS.pullout')/keys/wolfi-signing.rsa.pub \" | grep -q . && test \"\$(grep '^apko lock ' '$CALLS' | grep -o -- '--keyring-append' | wc -l | tr -d ' ')\" = \"\$(grep -c '^apko lock ' '$CALLS')\" && ! grep '^apko lock ' '$CALLS' | grep -Eq -- '--keyring-append [a-z]+://'"
t "rule 19" "refresh: no apko call skips signature checks (--ignore-signatures, --allow-untrusted, --insecure)" bash -c "test \"\$(grep -c '^apko ' '$CALLS')\" -ge 3 && ! grep -Eq -- 'ignore-signatures|allow-untrusted|--insecure' '$CALLS'"
# B1 (rules 47, 30, 31, 48; AC6): indexes are immutable, versioned by sha256, verified against the archived key, never overwritten
live_sha_x=$(shasum -a 256 "$fx/live/x86_64/APKINDEX.tar.gz" | cut -d' ' -f1); live_sha_a=$(shasum -a 256 "$fx/live/aarch64/APKINDEX.tar.gz" | cut -d' ' -f1)
old_sha_x=$(shasum -a 256 "$fx/archive/x86_64/APKINDEX.tar.gz" | cut -d' ' -f1)
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 47" "refresh: the live signed index is stored under a name made of its sha256 (index/APKINDEX-<sha256>.tar.gz), byte for byte" bash -c "test \"\$(cat '$work/rc')\" = 0 && cmp '$work/ar/x86_64/index/APKINDEX-$live_sha_x.tar.gz' '$fx/live/x86_64/APKINDEX.tar.gz' && cmp '$work/ar/aarch64/index/APKINDEX-$live_sha_a.tar.gz' '$fx/live/aarch64/APKINDEX.tar.gz'"
t "rule 31" "refresh: APKINDEX.tar.gz is a regular-file COPY of that versioned file (same sha256, no symlink; AC13 amended), so apko still reads the original signed index" bash -c "test -f '$work/ar/x86_64/APKINDEX.tar.gz' && test ! -L '$work/ar/x86_64/APKINDEX.tar.gz' && cmp '$work/ar/x86_64/APKINDEX.tar.gz' '$fx/live/x86_64/APKINDEX.tar.gz' && cmp '$work/ar/x86_64/APKINDEX.tar.gz' '$work/ar/x86_64/index/APKINDEX-$live_sha_x.tar.gz' && test \"\$(shasum -a 256 '$work/ar/x86_64/APKINDEX.tar.gz' | cut -d' ' -f1)\" = '$live_sha_x'"
t "rule 47" "refresh: the previous index is kept (a version that disappeared upstream stays resolvable from the archive's older index)" bash -c "cmp '$work/ar/x86_64/index/APKINDEX-$old_sha_x.tar.gz' '$fx/archive/x86_64/APKINDEX.tar.gz'"
t "rule 31" "refresh: the index digests are recorded in build/locks/archive-index.sha256 (one line per arch) so a build can refuse a different index" bash -c "grep -qx 'x86_64 sha256:$live_sha_x' '$work/rp/build/locks/archive-index.sha256' && grep -qx 'aarch64 sha256:$live_sha_a' '$work/rp/build/locks/archive-index.sha256'"
before=$(treehash "$work/ar" "$work/rp")
rm -rf "$work/live-forged2"; cp -R "$fx/live" "$work/live-forged2"; for a in x86_64 aarch64; do cp "$fx/live-forged/$a/APKINDEX.tar.gz" "$work/live-forged2/$a/APKINDEX.tar.gz"; done
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln.json" STUB_LOCK_FIPS="$work/ln.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$work/live-forged2" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 32" "refresh: an index not signed by the archived key (all packages fine) fails closed naming the index signature, archive and repo untouched, no PR" bash -c "test \"\$(cat '$work/rc')\" != 0 && test \"\$(cat '$work/rc')\" != 127 && grep -Eqi 'index.*signature|signature.*index' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS'"
t "rule 48" "refresh: after that refusal the archive and the repository are byte-for-byte what they were" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# B3 (AC4): after a checksum failure nothing was copied or written (mutants: copy before verify, write the lock before verify)
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln.json" STUB_LOCK_FIPS="$work/ln.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$work/badfetch" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: after a checksum failure the archive and the repository are byte-for-byte unchanged (nothing copied, no lock written before verification)" bash -c "test \"\$(cat '$work/rc')\" != 0 && test \"\$(cat '$work/rc')\" != 127"
t "rule 48" "refresh: ...and that is the same tree as before the run" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# R1: the same name-version already in the archive with DIFFERENT bytes is refused, never replaced
mkrepo; printf 'not the same tzdata' >"$work/ar/x86_64/tzdata-2026b-r0.apk"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: an archived package with the same version but different bytes is refused (checksum named) and nothing changes" bash -c "test \"\$(cat '$work/rc')\" != 0 && grep -Eqi 'checksum|differs' '$work/log'" 
t "rule 48" "refresh: ...archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# R4: names, versions and architectures from a lock are validated before they become archive paths
python3 - "$work/ln.json" "$work/evil.json" <<'P'
import json, sys
d = json.load(open(sys.argv[1]))
for e in d["contents"]["packages"]:
    if e["name"] == "tzdata": e["name"] = "../../evil"
json.dump(d, open(sys.argv[2], "w"))
P
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/evil.json" STUB_LOCK_FIPS="$work/evil.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: a package name with a path in it is refused (exit 2, named), nothing is written, nothing escapes the archive" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -Eqi 'invalid|refus' '$work/log' && ! ls '$work' | grep -q evil.apk"
t "rule 48" "refresh: ...archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# B2 (rule 73): the ratified cadence is DAILY, in the daily job; no weekly wording in the script
t "rule 73" "refresh.sh does not describe the certified-module check as weekly (rule 73: the daily job reads \
Go's certified file)" \
  bash -c "! grep -Eqi 'weekly|once a week' '$RF' '$RFPY'"
# B4 (AC12): an OLDER certified module is refused, and on every refusal the recipe is byte-for-byte unchanged
fhash() { bash "$work/bhash.sh"; }
rc_is() { test "$(cat "$work/rc")" = "$1"; }
ok_no_pr() { rc_is 0 && ! grep -q '^archive-push.sh ' "$CALLS" && ! test -e "$work/summary.md"; }
logged() { grep -q "$1" "$work/log"; }
unchanged() { test "$(fhash)" = "$1"; }
lock_kept() { ok_no_pr && unchanged "$1" && logged "$2" && logged "$3"; }
up_to_date() { ok_no_pr && grep -Eqi 'up to date' "$work/log" && unchanged "$1"; }
moved_forward() {
  local b="$work/rp3/build"
  rc_is 0 && grep -qx 'v1.26.0-cd900eea' "$b/locks/fips-module.txt" &&
    grep -qF 'GOFIPS140=v1\.26\.0-cd900eea' "$b/melange-fips.yaml" && test -s "$work/summary.md"
}
refused_same_version() { rc_is 2 && grep -qi 'same version' "$work/log" && unchanged "$1"; }
refused_untouched() { ! rc_is 0 && ! logged Traceback && unchanged "$1"; }
echo "v0.9.0-deadbeef" >"$gr/lib/fips140/certified.txt"; fr; h=$(fhash)
run_f "$gr"
t "rule 73" "fips-module: a certified.txt older than the recipe's module is not an error: exit 0, no PR" ok_no_pr
t "rule 73" "fips-module: ...recipe bytes unchanged after an older certified.txt" test "$(fhash)" = "$h"
rm -f "$gr/lib/fips140/certified.txt"; fr; h=$(fhash); run_f "$gr"
t "rule 73" "fips-module: recipe unchanged after a missing certified.txt" test "$(fhash)" = "$h"
: >"$gr/lib/fips140/certified.txt"; fr; h=$(fhash); run_f "$gr"
t "rule 73" "fips-module: recipe unchanged after an empty certified.txt" test "$(fhash)" = "$h"
echo "not-a-module" >"$gr/lib/fips140/certified.txt"; fr; h=$(fhash); run_f "$gr"
t "rule 73" "fips-module: recipe unchanged after an unreadable value" test "$(fhash)" = "$h"
# R2: a certified.txt that is not UTF-8 is refused naming the file (exit 2), not a traceback
printf '# caf\351\nv1.1.0-deadbeef\n' >"$gr/lib/fips140/certified.txt"; fr; h=$(fhash); run_f "$gr"
t "rule 73" "fips-module: a certified.txt with a non-UTF-8 byte (even beside a valid newer line) exits 2 naming the file, with no traceback, recipe unchanged" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -q 'certified.txt' '$work/log' && ! grep -q Traceback '$work/log' && test \"\$(bash '$work/bhash.sh')\" = '$h'"
# B5 (AC11): the new version appears exactly, followed by a character that is not part of a longer version
echo "v1.1.0-deadbeef" >"$gr/lib/fips140/certified.txt"; fr; run_f "$gr"
t "rule 73" "fips-module: GOFIPS140=v1.1.0 appears exactly (next character is not - . or a word character) and the proof value v1.1.0-deadbeef too, and the old value is gone" bash -c "grep -Eq 'GOFIPS140=v1\\.1\\.0([^-.0-9A-Za-z]|\$)' '$work/rp3/build/melange-fips.yaml' && grep -q 'GOFIPS140=v1\\\\.1\\\\.0-deadbeef' '$work/rp3/build/melange-fips.yaml' && ! grep -q 'c2097c7c' '$work/rp3/build/melange-fips.yaml' && ! grep -Eq 'GOFIPS140=v1\\.0\\.0' '$work/rp3/build/melange-fips.yaml'"

# ---- P3 review round 1 (Sonnet): every section of a downloaded apk is checked, FIPS lock path, exit codes, git calls ----------------
# tamper each section (signature, control, data) and the package identity: refused, and the archive and repo are byte-identical afterwards
python3 - "$work" "$fx" <<'P'
import os, shutil, sys
sys.path.insert(0, sys.argv[1]); import lib
w, fx = sys.argv[1:3]
raw = open(fx + "/live/x86_64/tzdata-2026b-r0.apk", "rb").read()
parts = lib.split(raw)
assert len(parts) == 3, len(parts)
for i, name in enumerate(("sig", "ctl", "data")):
    d = "%s/badfetch-%s" % (w, name); shutil.rmtree(d, ignore_errors=True); shutil.copytree(fx + "/live", d)
    off = sum(len(p[0]) for p in parts[:i]) + len(parts[i][0]) // 2
    b = bytearray(raw); b[off] ^= 0xFF
    open(d + "/x86_64/tzdata-2026b-r0.apk", "wb").write(bytes(b))
P
for sec in sig ctl data; do
  mkrepo; before=$(treehash "$work/ar" "$work/rp")
  run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln.json" STUB_LOCK_FIPS="$work/ln.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$work/badfetch-$sec" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 48" "refresh: a flipped byte in the $sec section of a downloaded apk is refused (checksum named) and the archive and repo are byte-identical afterwards" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -Eqi 'checksum' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS'"
  t "rule 48" "refresh: ...$sec: the trees are the same as before the run" test "$(treehash "$work/ar" "$work/rp")" = "$before"
done
python3 - "$work/ln.json" "$work/ln-id.json" <<'P'
import json, sys
d = json.load(open(sys.argv[1]))
for e in d["contents"]["packages"]:
    if e["name"] == "tzdata" and e["architecture"] == "x86_64": e["checksum"] = "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA="
json.dump(d, open(sys.argv[2], "w"))
P
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln-id.json" STUB_LOCK_FIPS="$work/ln-id.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: a package whose identity checksum (Q1...) differs from its bytes is refused and nothing changes" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -Eqi 'identity|checksum' '$work/log'"
t "rule 48" "refresh: ...identity: the trees are the same as before the run" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# the FIPS lock path: a change that shows up ONLY in the fips lock is archived and written to the fips base lock (the production lock is untouched)
mkrepo; prod_before=$(shasum -a 256 "$work/rp/build/locks/apko.base.lock.json" | cut -d' ' -f1)
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" STUB_LOCK_FIPS="$work/ln.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 44" "refresh: a new package that only the FIPS lock resolves is archived and written to apko-fips.base.lock.json; the production base lock is unchanged" bash -c "test \"\$(cat '$work/rc')\" = 0 && test -f '$work/ar/x86_64/tzdata-2026b-r0.apk' && grep -q '2026b-r0' '$work/rp/build/locks/apko-fips.base.lock.json' && test \"\$(shasum -a 256 '$work/rp/build/locks/apko.base.lock.json' | cut -d' ' -f1)\" = '$prod_before'"
# key changed (rule 46): not a single git command either (no branch, no commit, no push)
mkrepo; run_r env STUB_LIVE_KEY="$work/rotated.pub" STUB_LOCK="$fx/live-same.lock.json" STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 46" "refresh: after a key change there is no git and no gh call at all" bash -c "test \"\$(cat '$work/rc')\" = 3 && ! grep -Eq '^(git|gh) ' '$CALLS'"
fl() {
  local b="$work/rp3/build"
  fr; printf '%s\n' "$1" >"$b/locks/fips-module.txt"
  python3 "$root/bin/gen-recipes.py" --template "$b/melange.yaml.tmpl" \
    --regular "$b/melange.yaml" --fips "$b/melange-fips.yaml" \
    --baselayout-template "$b/melange-baselayout.yaml.tmpl" --baselayout "$b/melange-baselayout.yaml" \
    --melange-lock "$b/locks/melange.lock" --fips-module "$b/locks/fips-module.txt" --write
}
echo "v1.0.0-c2097c7c" >"$gr/lib/fips140/certified.txt"; fl "v1.26.0-cd900eea"; h=$(fhash); run_f "$gr"
n="fips-module: a lock newer than Go's certified.txt is kept: exit 0, lock and recipes unchanged, no PR, "
n+="one line naming both modules"
t "rule 73" "$n" lock_kept "$h" 'v1\.26\.0-cd900eea' 'v1\.0\.0-c2097c7c'
t "rule 73" "fips-module: ...the lock file still holds the newer module" \
  grep -qx 'v1.26.0-cd900eea' "$work/rp3/build/locks/fips-module.txt"
echo "v1.9.0-0123abcd" >"$gr/lib/fips140/certified.txt"; fl "v1.26.0-cd900eea"; h=$(fhash); run_f "$gr"
n="fips-module: 1.26.0 is newer than 1.9.0 (numbers, not text): the lock is kept, exit 0, no PR"
t "rule 73" "$n" lock_kept "$h" 'v1\.26\.0-cd900eea' 'v1\.9\.0-0123abcd'
echo "v1.26.0-cd900eea" >"$gr/lib/fips140/certified.txt"; fl "v1.9.0-0123abcd"; run_f "$gr"
n="fips-module: a lock older than certified.txt (1.9.0 against 1.26.0) moves forward: "
n+="lock and recipe hold the new module, a summary is left"
t "rule 73" "$n" moved_forward
echo "v1.26.0-deadbeef" >"$gr/lib/fips140/certified.txt"; fl "v1.26.0-cd900eea"; h=$(fhash); run_f "$gr"
t "rule 73" "fips-module: the same version with another hash (1.26.0) is refused (exit 2), nothing changed" \
  refused_same_version "$h"
echo "v1.26.0-cd900eea" >"$gr/lib/fips140/certified.txt"
for bad in "v1.26.0" "v1.26.0-CD900EEA" "v1.26-cd900eea"; do
  fl "v1.26.0-cd900eea"; printf '%s\n' "$bad" >"$work/rp3/build/locks/fips-module.txt"; h=$(fhash); run_f "$gr"
  t "rule 73" "fips-module: a lock holding '$bad' is refused, no traceback, nothing changed" refused_untouched "$h"
done
printf 'v1.26.0-cd900eea\nv1.27.0-aaaaaaaa\n' >"$work/lock2"
fl "v1.26.0-cd900eea"; cp "$work/lock2" "$work/rp3/build/locks/fips-module.txt"; h=$(fhash); run_f "$gr"
t "rule 73" "fips-module: a lock of two lines is refused, no traceback, nothing changed" refused_untouched "$h"
echo "v1.0.0-c2097c7c" >"$gr/lib/fips140/certified.txt"; echo "v1.30.0-aaaaaaaa" >"$gr/lib/fips140/inprocess.txt"
fl "v1.26.0-cd900eea"; h=$(fhash); run_f "$gr"
t "rule 73" "fips-module: an inprocess.txt naming a still newer module changes nothing: the newer lock is kept" \
  lock_kept "$h" 'v1\.26\.0-cd900eea' 'v1\.0\.0-c2097c7c'
fl "v1.0.0-c2097c7c"; echo "v1.26.0-cd900eea" >"$gr/lib/fips140/inprocess.txt"; h=$(fhash); run_f "$gr"
n="fips-module: only inprocess.txt names a newer module than certified.txt: "
n+="up to date, lock and recipes unchanged, no PR"
t "rule 73" "$n" up_to_date "$h"
rm -f "$gr/lib/fips140/inprocess.txt"
# AC11/AC12: the refusals are exit 2 exactly, never a traceback, whatever the certified.txt holds
for c in missing empty unreadable nonutf8; do
  rm -f "$gr/lib/fips140/certified.txt"
  case $c in
    empty) : >"$gr/lib/fips140/certified.txt";;
    unreadable) echo "not-a-module" >"$gr/lib/fips140/certified.txt";;
    nonutf8) printf '\377\n' >"$gr/lib/fips140/certified.txt";;
  esac
  fr; run_f "$gr"
  t "rule 73" "fips-module ($c certified.txt): exit exactly 2, the file is named, no traceback" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -q 'certified.txt' '$work/log' && ! grep -q Traceback '$work/log'"
done
mkdir -p "$work/gr-nodir"; fr; run_f "$work/gr-nodir"
t "rule 73" "fips-module: a Go root with no lib/fips140 at all is exit 2, no traceback" bash -c "test \"\$(cat '$work/rc')\" = 2 && ! grep -q Traceback '$work/log'"

# ---- P3 review round 2 (Opus): NB1, NB2 and residuals R1, R6 (tests first) ------------------------------------------------------------------
sha_x=$(shasum -a 256 "$fx/live/x86_64/APKINDEX.tar.gz" | cut -d' ' -f1)
# NB1: an existing versioned index file is trusted only if it hashes to its name; a bad one fails closed, and the write is atomic
mkrepo; mkdir -p "$work/ar/x86_64/index"; printf garbage >"$work/ar/x86_64/index/APKINDEX-$sha_x.tar.gz"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "refresh: an existing index/APKINDEX-<sha256>.tar.gz holding other bytes (garbage) is refused, naming the file, exit 1, no PR" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'APKINDEX-$sha_x.tar.gz' '$work/log' && grep -Eqi 'hash' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS'"
t "rule 31" "refresh: ...and the archive and repo are byte-identical afterwards" test "$(treehash "$work/ar" "$work/rp")" = "$before"
mkrepo; mkdir -p "$work/ar/x86_64/index"; head -c 100 "$fx/live/x86_64/APKINDEX.tar.gz" >"$work/ar/x86_64/index/APKINDEX-$sha_x.tar.gz"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "refresh: a TRUNCATED versioned index (a killed earlier copy) is refused too, trees unchanged" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -Eqi 'hash' '$work/log'"
t "rule 31" "refresh: ...truncated: archive and repo byte-identical" test "$(treehash "$work/ar" "$work/rp")" = "$before"
mkrepo; mkdir -p "$work/ar/x86_64/index"; cp "$fx/live/x86_64/APKINDEX.tar.gz" "$work/ar/x86_64/index/APKINDEX-$sha_x.tar.gz"
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "refresh: an existing versioned index that DOES hash to its name is accepted and reused (exit 0)" test "$(cat "$work/rc")" = 0
t "rule 31" "refresh: no temp file is left behind in index/ after a successful run" bash -c "! ls '$work/ar/x86_64/index' '$work/ar/aarch64/index' | grep -q '\.tmp-'"
# R1: index shape and signature algorithm. Streams must be exactly two; only RSA256/RSA512 signatures are accepted (not the bare SHA-1 RSA)
python3 - "$fx" "$work" <<'P'
import gzip, io, os, shutil, subprocess, sys, tarfile
fx, w = sys.argv[1:3]
def run(*a): return subprocess.run(a, check=True, capture_output=True).stdout
def gz(b):
    o = io.BytesIO()
    with gzip.GzipFile(fileobj=o, mode="wb", mtime=0) as g: g.write(b)
    return o.getvalue()
def tarb(members):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.GNU_FORMAT) as t:
        for n, d in members:
            i = tarfile.TarInfo(n); i.size = len(d); i.mtime = 0; t.addfile(i, io.BytesIO(d))
    return b.getvalue()
def signed(path, alg, member, extra=b""):
    itext = open("%s/itext-%s" % (fx, os.path.basename(os.path.dirname(path))), "rb").read()
    idx = gz(tarb([("APKINDEX", itext), ("DESCRIPTION", b"fixture")]))
    open(path + ".i", "wb").write(idx)
    sig = run("openssl", "dgst", "-" + alg, "-sign", fx + "/idxkey.pem", path + ".i"); os.remove(path + ".i")
    open(path, "wb").write(gz(tarb([(member, sig)])) + idx + extra)
for name, alg, member, extra in (("three", "sha256", ".SIGN.RSA256.wolfi-signing.rsa.pub", gz(b"extra stream")),
                                  ("sha1", "sha1", ".SIGN.RSA.wolfi-signing.rsa.pub", b""),
                                  ("sha512", "sha512", ".SIGN.RSA512.wolfi-signing.rsa.pub", b"")):
    d = "%s/live-%s" % (w, name); shutil.rmtree(d, ignore_errors=True); shutil.copytree(fx + "/live", d)
    for a in ("x86_64", "aarch64"): signed("%s/%s/APKINDEX.tar.gz" % (d, a), alg, member, extra)
P
for v in three sha1; do
  mkrepo; before=$(treehash "$work/ar" "$work/rp")
  run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln.json" STUB_LOCK_FIPS="$work/ln.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$work/live-$v" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 32" "refresh: a package index of the wrong shape or algorithm ($v) is refused (exit 1, names the index) and nothing changes" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -Eqi 'not a signed apk index|not an RSA-256/512|more than two gzip members' '$work/log'"
  t "rule 32" "refresh: ...($v): archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
done
mkrepo
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln.json" STUB_LOCK_FIPS="$work/ln.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$work/live-sha512" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 32" "refresh: an RSA512-signed index that verifies is accepted (exit 0)" test "$(cat "$work/rc")" = 0
# R4 (rest): a version with a slash and an unknown architecture are each refused with exit 2
for bad in version arch; do
  python3 - "$work/ln.json" "$work/evil-$bad.json" "$bad" <<'P'
import json, sys
d = json.load(open(sys.argv[1]))
for e in d["contents"]["packages"]:
    if e["name"] == "tzdata" and e["architecture"] == "x86_64":
        if sys.argv[3] == "version": e["version"] = "1/../x"
        else: e["architecture"] = "armv7"
json.dump(d, open(sys.argv[2], "w"))
P
  mkrepo; before=$(treehash "$work/ar" "$work/rp")
  run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/evil-$bad.json" STUB_LOCK_FIPS="$work/evil-$bad.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 48" "refresh: an invalid package $bad in a lock is refused (exit 2, 'invalid package' or 'invalid architecture')" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -Eqi 'invalid (package|architecture)' '$work/log'"
  t "rule 48" "refresh: ...$bad: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
done
# the url of a lock entry is not looked at: nothing fetches it and plan_locks overwrites it
n=0; for u in missing 'https://evil.example/os/%s/tzdata-2026b-r0.apk' \
    'https://packages.wolfi.dev/os/../x/%s/tzdata-2026b-r0.apk' \
    'https://packages.wolfi.dev/os/%s/tzdata 2026b-r0.apk' \
    'http://packages.wolfi.dev/os/%s/tzdata-2026b-r0.apk' \
    'https://user@packages.wolfi.dev:444/os/%s/{a,b}.apk'; do
  n=$((n+1)); python3 - "$work/ln.json" "$work/odd-url$n.json" "$u" <<'P'
import json, sys
d = json.load(open(sys.argv[1]))
for e in d["contents"]["packages"]:
    if e["name"] != "tzdata": continue
    if sys.argv[3] == "missing": del e["url"]
    else: e["url"] = sys.argv[3] % e["architecture"]
json.dump(d, open(sys.argv[2], "w"))
P
  mkrepo
  run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/odd-url$n.json" \
    STUB_LOCK_FIPS="$work/odd-url$n.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live" \
    "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 32" \
    "refresh: a lock entry with url '$u' is accepted: exit 0, nothing fetched from it, package archived, locks moved" \
    bash -c "test \"\$(cat '$work/rc')\" = 0 && ! grep -Eq 'evil|:444|user@' '$CALLS' \
      && cmp '$work/ar/x86_64/tzdata-2026b-r0.apk' '$fx/live/x86_64/tzdata-2026b-r0.apk' \
      && python3 - '$work/rp' <<'P'
import json, sys
for f in ('apko.base.lock.json', 'apko-fips.base.lock.json'):
    z = [e for e in json.load(open(sys.argv[1] + '/build/locks/' + f))['contents']['packages'] if e['name'] == 'tzdata']
    assert z and all(e['version'] == '2026b-r0' and e['url'].startswith('/work/archive/') for e in z), f
P"
done

# ---- P3 review round 2 (Sonnet extras): pointer, certified.txt shape, index tied to the locks, datahash, ranges, fetch flags, openssl -----------------------------
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "refresh: no symlink anywhere in the archive after a run (the pointers and every index file are regular files; AC13 amended)" bash -c "test -z \"\$(find '$work/ar' -type l)\" && test -f '$work/ar/aarch64/APKINDEX.tar.gz' && test -f '$work/ar/aarch64/index/APKINDEX-$live_sha_a.tar.gz'"
t "rule 32" "refresh: every download call is HTTPS-only with TLS 1.2 or newer (--proto =https --tlsv1.2)" bash -c "grep '^$FETCH ' '$CALLS' | grep -vq -- '--proto =https --tlsv1.2' && exit 1; test \"\$(grep -c '^$FETCH ' '$CALLS')\" -ge 3"
# certified.txt: exactly one module line
printf 'v1.0.0-c2097c7c\nv1.1.0-deadbeef\n' >"$gr/lib/fips140/certified.txt"; fr; h=$(fhash); run_f "$gr"
t "rule 73" "fips-module: a certified.txt with TWO module lines is refused (exit 2, 'exactly one'), recipe unchanged" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -qi 'exactly one' '$work/log' && test \"\$(bash '$work/bhash.sh')\" = '$h'"
printf '# the certified module\n\nv1.0.0-c2097c7c\n' >"$gr/lib/fips140/certified.txt"; fr; run_f "$gr"
t "rule 73" "fips-module: comments and blank lines around the one module line are fine (up to date, exit 0)" test "$(cat "$work/rc")" = 0
printf 'v1.0.0-deadbeef\n' >"$gr/lib/fips140/certified.txt"; fr; h=$(fhash); run_f "$gr"
t "rule 73" "fips-module: the SAME version with a different hash than the recipe builds is refused (exit 2), recipe unchanged, no PR" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -qi 'same version' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS' && test \"\$(bash '$work/bhash.sh')\" = '$h'"
# the signed index must list every locked package (name, version, Q1 checksum); a lock the index does not back is refused
python3 - "$fx" "$work" <<'P'
import gzip, io, json, os, shutil, subprocess, sys, tarfile
fx, w = sys.argv[1:3]
def run(*a): return subprocess.run(a, check=True, capture_output=True).stdout
def gz(b):
    o = io.BytesIO()
    with gzip.GzipFile(fileobj=o, mode="wb", mtime=0) as g: g.write(b)
    return o.getvalue()
def tarb(m):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.GNU_FORMAT) as t:
        for n, d in m:
            i = tarfile.TarInfo(n); i.size = len(d); i.mtime = 0; t.addfile(i, io.BytesIO(d))
    return b.getvalue()
def signed(path, text):
    idx = gz(tarb([("APKINDEX", text), ("DESCRIPTION", b"x")])); open(path + ".i", "wb").write(idx)
    sig = run("openssl", "dgst", "-sha256", "-sign", fx + "/idxkey.pem", path + ".i"); os.remove(path + ".i")
    open(path, "wb").write(gz(tarb([(".SIGN.RSA256.wolfi-signing.rsa.pub", sig)])) + idx)
for name, skip in (("noz", "zlib"), ("notz", "tzdata")):
    d = "%s/live-%s" % (w, name); shutil.rmtree(d, ignore_errors=True); shutil.copytree(fx + "/live", d)
    for a in ("x86_64", "aarch64"):
        text = open("%s/itext-%s" % (fx, a)).read().split("\n\n")
        signed("%s/%s/APKINDEX.tar.gz" % (d, a), "\n\n".join(st for st in text if "P:%s\n" % skip not in st).encode())
P
for v in "noz live-mel-new.lock.json zlib" "notz ln-json tzdata"; do
  set -- $v; lockf="$fx/$2"; [ "$2" = ln-json ] && lockf="$work/ln.json"; melf="$fx/live-mel.lock.json"; [ "$1" = noz ] && melf="$fx/live-mel-new.lock.json" && lockf="$fx/live-same.lock.json"
  mkrepo; before=$(treehash "$work/ar" "$work/rp")
  run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$lockf" STUB_LOCK_FIPS="$lockf" STUB_LOCK_MEL="$melf" STUB_CURL_DIR="$work/live-$1" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 32" "refresh: a signed index that does not list the locked package $3 is refused (exit 1, names the package and the index), no PR" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q '$3' '$work/log' && grep -qi 'index' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS'"
  t "rule 32" "refresh: ...($3 missing from the index): archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
done
# a downloaded apk must carry a datahash equal to the sha256 of its data stream, and the lock must give control and data ranges
python3 - "$work" "$fx" <<'P'
import json, shutil, sys
sys.path.insert(0, sys.argv[1]); import lib
w, fx = sys.argv[1:3]
d = w + "/live-baddh"; shutil.rmtree(d, ignore_errors=True); shutil.copytree(fx + "/live", d)
sig, ctl, data = lib.mkapk(d + "/x86_64/tzdata-2026b-r0.apk", "tzdata", "2026b-r0", {"usr/share/tzdata/data": b"tzdata-2026b-r0-x86_64"}, signer="wolfi-signing.rsa.pub", datahash="0" * 64)
lk = json.load(open(w + "/ln.json"))
for e in lk["contents"]["packages"]:
    if e["name"] == "tzdata" and e["architecture"] == "x86_64":
        e.update(lib.entry("tzdata", "2026b-r0", "x86_64", e["url"], (sig, ctl, data)))
json.dump(lk, open(w + "/ln-baddh.json", "w"))
ln2 = json.load(open(w + "/ln.json"))
for e in ln2["contents"]["packages"]:
    if e["name"] == "tzdata" and e["architecture"] == "x86_64": e["data"] = {"range": "", "checksum": ""}
json.dump(ln2, open(w + "/ln-norange.json", "w"))
P
for v in baddh norange; do
  mkrepo; before=$(treehash "$work/ar" "$work/rp"); cdir="$fx/live"; [ $v = baddh ] && cdir="$work/live-baddh"
  run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln-$v.json" STUB_LOCK_FIPS="$work/ln-$v.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$cdir" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 48" "refresh: $v -> refused (exit 1; the datahash in the control section must equal the sha256 of the data stream, and control and data ranges are required)" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -Eqi 'datahash|range' '$work/log'"
  t "rule 48" "refresh: ...$v: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
done
# openssl is needed to verify the index: a missing one is a named refusal (exit 2), not a traceback
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r env "${rfn[@]:1}" "$RFN" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 32" "refresh: openssl missing -> exit 2 naming openssl, no traceback, trees unchanged" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -qi 'openssl' '$work/log' && ! grep -q Traceback '$work/log'"
t "rule 32" "refresh: ...openssl missing: unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"

# ---- P3 round 3 (Sonnet + Opus): ASCII digits, the index must list every lock entry in EACH index, atomic writes, preflight, fail-closed PR lookup ----
# non-ASCII digits are not digits: Arabic-Indic and fullwidth digits in certified.txt are refused
for nm in "v١.٠.٠-c2097c7d" "v１.０.０-c2097c7d"; do
  printf '%s\n' "$nm" >"$gr/lib/fips140/certified.txt"; fr; h3=$(bash "$work/bhash.sh")
  run_f "$gr"
  t "rule 73" "fips-module: a certified.txt value written with non-ASCII digits ($nm) is refused (exit 2, names certified.txt), recipe unchanged, no PR" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -q 'certified.txt' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS' && test \"\$(bash '$work/bhash.sh')\" = '$h3'"
done
# signed-index variants: the same signed fixtures as above, one thing changed per variant
cat >"$work/mkidx.py" <<'P'
import gzip, hashlib, io, json, os, shutil, subprocess, sys, tarfile
fx, w = sys.argv[1:3]
def run(*a): return subprocess.run(a, check=True, capture_output=True).stdout
def gz(b):
    o = io.BytesIO()
    with gzip.GzipFile(fileobj=o, mode="wb", mtime=0) as g: g.write(b)
    return o.getvalue()
def tarb(members):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.GNU_FORMAT) as t:
        for n, d in members:
            i = tarfile.TarInfo(n); i.size = len(d); i.mtime = 0; t.addfile(i, io.BytesIO(d))
    return b.getvalue()
def signed(path, text, alg="sha256", member="RSA256", pad=0):
    idx = gz(tarb([("APKINDEX", text + b"#" * pad), ("DESCRIPTION", b"fixture")]))
    open(path + ".idx", "wb").write(idx)
    sig = run("openssl", "dgst", "-" + alg, "-sign", fx + "/idxkey.pem", path + ".idx"); os.remove(path + ".idx")
    open(path, "wb").write(gz(tarb([(".SIGN.%s.wolfi-signing.rsa.pub" % member, sig)])) + idx)
def mutate(text, how):
    recs = text.split(b"\n\n")
    for i, r in enumerate(recs):
        if b"P:tzdata\nV:2026b-r0" in r:
            recs[i] = r.replace(b"V:2026b-r0", b"V:2026b-r9") if how == "v" else r.replace(b"C:Q1", b"C:Q2", 1)
    return b"\n\n".join(recs)
def variant(name, arch, **kw):
    d = "%s/lv-%s" % (w, name); shutil.rmtree(d, ignore_errors=True); shutil.copytree(fx + "/live", d)
    text = open("%s/itext-%s" % (fx, arch), "rb").read()
    how = kw.pop("how", None)
    signed("%s/%s/APKINDEX.tar.gz" % (d, arch), mutate(text, how) if how else text, **kw)
for arch in ("x86_64", "aarch64"):
    for how in ("c", "v"):
        variant("%s-%s" % (arch, how), arch, how=how)
variant("legacy", "x86_64", alg="sha1", member="RSA")
variant("bomb", "aarch64", pad=130 * 1024 * 1024)
P
python3 "$work/mkidx.py" "$fx" "$work"
for v in aarch64-c aarch64-v x86_64-c x86_64-v; do
  mkrepo; before=$(treehash "$work/ar" "$work/rp")
  run_r "${rfn[@]}" STUB_CURL_DIR="$work/lv-$v" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 48" "refresh: a signed index ($v: tzdata listed with another ${v##*-}) that does not list a locked package with its version and checksum is refused (exit 1, 'does not list'), whichever architecture it is" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'does not list' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS'"
  t "rule 48" "refresh: ...$v: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
done
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfn[@]}" STUB_CURL_DIR="$work/lv-legacy" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: a legacy sha1 signature (.SIGN.RSA.<key>) on the index is refused (exit 1, names RSA-256/512)" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -Eqi 'RSA-256/512|not an RSA' '$work/log'"
t "rule 48" "refresh: ...legacy: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfn[@]}" STUB_CURL_DIR="$work/lv-bomb" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: an index that decompresses to more than 128 MiB is refused before its signature is checked (exit 1, names the limit)" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -Eqi '128 MiB|too large' '$work/log'"
t "rule 48" "refresh: ...bomb: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# the PREVIOUS index (a plain APKINDEX.tar.gz) is also hashed against its digest name before it is kept
oldsha=$(shasum -a 256 "$fx/archive/aarch64/APKINDEX.tar.gz" | cut -d' ' -f1)
mkrepo; mkdir -p "$work/ar/aarch64/index"; printf garbage >"$work/ar/aarch64/index/APKINDEX-$oldsha.tar.gz"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "refresh: garbage under the digest name of the PREVIOUS plain index (the 'keep it first' copy) is refused (exit 1, 'hash'), nothing changed" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -Eqi 'hash' '$work/log'"
t "rule 31" "refresh: ...previous index: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# a lock whose CONTROL range is empty is refused like one whose data range is empty
python3 - "$work/ln.json" "$work/ln-noctl.json" <<'P'
import json, sys
d = json.load(open(sys.argv[1]))
for e in d["contents"]["packages"]:
    if e["name"] == "tzdata" and e["architecture"] == "x86_64": e["control"] = {"range": "", "checksum": ""}
json.dump(d, open(sys.argv[2], "w"))
P
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln-noctl.json" STUB_LOCK_FIPS="$work/ln-noctl.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: a lock entry with no CONTROL range is refused (exit 1, names range): the identity checksum and the datahash cannot be checked without it" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -Eqi 'control range|range' '$work/log'"
t "rule 48" "refresh: ...no control range: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# production and FIPS locks that disagree about the same package are refused (both are checked against the bytes)
python3 - "$work/ln.json" "$work/ln-fipsdiff.json" <<'P'
import json, sys
d = json.load(open(sys.argv[1]))
for e in d["contents"]["packages"]:
    if e["name"] == "tzdata" and e["architecture"] == "x86_64": e["data"]["checksum"] = "sha256-" + "A" * 43 + "="
json.dump(d, open(sys.argv[2], "w"))
P
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln.json" STUB_LOCK_FIPS="$work/ln-fipsdiff.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: the production and FIPS locks name the same package with different checksums -> refused (exit 1, 'disagree'), nothing changed" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'disagree' '$work/log'"
t "rule 48" "refresh: ...disagreement: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# an .apk with two datahash lines in its control section is refused
python3 - "$work" "$fx" <<'P'
import copy, json, os, shutil, sys
sys.path.insert(0, sys.argv[1]); import lib
w, fx = sys.argv[1:3]
d = w + "/dup-live"; shutil.rmtree(d, ignore_errors=True); shutil.copytree(fx + "/live", d)
lk = json.load(open(w + "/ln.json"))
for arch in ("x86_64", "aarch64"):
    data = lib.gz(lib.tarb([("usr/share/tzdata/data", ("tzdata-2026b-r0-" + arch).encode())]))
    dh = lib.hashlib.sha256(data).hexdigest()
    ctrl = lib.gz(lib.tarb([(".PKGINFO", ("pkgname = tzdata\npkgver = 2026b-r0\ndatahash = %s\ndatahash = %s\n" % (dh, "0" * 64)).encode())]))
    open("%s/%s/tzdata-2026b-r0.apk" % (d, arch), "wb").write(ctrl + data)
    for e in lk["contents"]["packages"]:
        if e["name"] == "tzdata" and e["architecture"] == arch:
            ne = lib.entry("tzdata", "2026b-r0", arch, e["url"], (b"", ctrl, data)); e.update({k: ne[k] for k in ("control", "data", "checksum", "signature")})
json.dump(lk, open(w + "/ln-dup.json", "w"))
P
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln-dup.json" STUB_LOCK_FIPS="$work/ln-dup.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$work/dup-live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: an apk whose control section has two datahash lines is refused (exit 1, 'datahash'), nothing changed" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'datahash' '$work/log'"
t "rule 48" "refresh: ...two datahash lines: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# no test hook in the production script; the test copy differs from it on the TEST-SUBST lines only (REQ-REFRESH-001-AC23)
sr2() { local ac=$1 d=$2 kw=$3; shift 3; "$@"; if [ "$(rc)" = 2 ] && grep -Eqi -- "$kw" "$work/log"; then ok; else bad "$ac" "$d (exit $(rc), wanted 2 naming '$kw')"; fi; }
t "AC23" "refresh.sh and refresh.py have no test hook: no REFRESH_OPENSSL and no FSCACHE_ variable in the production files" \
  bash -c "! grep -Eq 'REFRESH_OPENSSL|FSCACHE_TEST_MODE|FSCACHE_[A-Z_]+' '$RF_PROD' '$RFPY_PROD'"
t "AC23" "the test copy of refresh.sh differs from the production file ONLY in occurrences of the eight fixed paths, each replaced one for one by the dispatcher of that tool (any other byte difference fails)" python3 - "$RF_PROD" "$RF" "$rfd/tools" <<'P'
import os, re, sys
a = open(sys.argv[1]).read(); b = open(sys.argv[2]).read(); tools = sys.argv[3]
paths = {"python3": "/usr/bin/python3", os.environ["FETCH"]: "/usr/bin/" + os.environ["FETCH"], "apko": "/usr/local/bin/apko",
         "openssl": "/usr/bin/openssl", "cmp": "/usr/bin/cmp", "mktemp": "/usr/bin/mktemp", "rm": "/bin/rm", "mkdir": "/bin/mkdir"}
pa = re.compile(r"(?<![\w./-])(%s)(?![\w.-])" % "|".join(re.escape(p) for p in sorted(paths.values(), key=len, reverse=True)))
pb = re.compile(r"(?<![\w./-])%s/(%s)(?![\w.-])" % (re.escape(tools), "|".join(re.escape(n) for n in paths)))
fa = pa.findall(a); fb = pb.findall(b)
assert len(fa) == len(fb) and [paths[n] for n in fb] == fa, ("occurrences differ", len(fa), len(fb))
assert pb.sub(lambda m: paths[m.group(1)], b) == a, "the copy differs from the production file in more than the eight fixed paths"
assert set(fa) == set(paths.values()), sorted(set(paths.values()) - set(fa))
P
t "AC23" \
  "the test copy of refresh.py differs from the production file only in the fixed paths of openssl, python3 and curl" \
  python3 - "$RFPY_PROD" "$RFPY" "$rfd/tools" <<'P'
import os, re, sys
a = open(sys.argv[1]).read(); b = open(sys.argv[2]).read(); tools = sys.argv[3]
paths = {"python3": "/usr/bin/python3", "openssl": "/usr/bin/openssl",
         os.environ["FETCH"]: "/usr/bin/" + os.environ["FETCH"]}
pb = re.compile(r"(?<![\w./-])%s/(%s)(?![\w.-])" % (re.escape(tools), "|".join(paths)))
assert pb.sub(lambda m: paths[m.group(1)], b) == a, \
    "the copy differs from the program in more than the three fixed paths"
assert all(p in a for p in paths.values())
P
t "AC23" "refresh.sh names curl, apko, openssl, python3, cmp, mktemp, rm and mkdir by their literal fixed absolute path at the call (no variable holds a program), never names git or gh, and runs every python3 with -I -B" python3 - "$RF_PROD" <<'P'
import os, re, sys
s = open(sys.argv[1]).read()
for want in ("/usr/bin/python3", "/usr/bin/" + os.environ["FETCH"], "/usr/local/bin/apko", "/usr/bin/openssl", "/usr/bin/cmp", "/usr/bin/mktemp", "/bin/rm", "/bin/mkdir"):
    assert want in s, want
code = [l for l in s.split("\n") if not l.lstrip().startswith("#")]
inh = None; bad = []
for n, l in enumerate(code, 1):
    if inh:
        if l.strip() == inh: inh = None
        continue
    m = re.search(r"<<'(\w+)'", l)
    if m: inh = m.group(1)
    # a program named by a variable at the start of a command: 'x=$(  $CURL -s u' and 'then "$PY3" f' match,
    # 'echo $CURL' (an argument, not a command) does not
    if re.search(r"(?:^|[;&|(]|\$\(|\bthen |\bdo |\belse |\|\| |&& |! )\s*\"?\$\{?(PY3|CURL|APKO|OPENSSL|CMP|MKTEMP|RM|MKDIR)\}?\"?\s", l): bad.append("%d: %s" % (n, l.strip()[:90]))
    # a line that puts a program in a variable: 'CURL=/usr/bin/curl' and 'printf -v CURL %s curl' match,
    # 'CURLY=1' does not
    if re.match(r"^(?:printf -v )?(PY3|CURL|APKO|OPENSSL|CMP|MKTEMP|RM|MKDIR)(?:=| %s )", l): bad.append("assignment: " + l[:60])
    # git or gh run as a command: '/usr/bin/git log' and 'then gh pr list' match, 'echo git is not used' does not
    if (re.search(r"/usr/bin/(git|gh)\b", l)
            or re.search(r"(?:^|[;&|(]|\$\(|\bthen |\bdo |\belse |\|\| |&& |! )\s*(git|gh)\s", l)):
        bad.append("git or gh: " + l.strip()[:90])
assert not bad, bad
# the shell calls of python3 (the calls inside the heredocs are judged by the subprocess test):
# '/usr/bin/python3 -I -B x.py' matches, 'echo "/usr/bin/python3"' (the path ends at a quote) does not
uses = re.findall(r"/usr/bin/python3(?!\")[^\n]*", "\n".join(code))
assert len(uses) >= 3 and all(u.startswith("/usr/bin/python3 -I -B") for u in uses), uses
P
t "AC43" "refresh.sh calls bin/archive-pull.sh and bin/archive-push.sh by path, and refresh.py never runs git or gh and neither file reads a token or runs a pull request lookup" python3 - "$RF_PROD" "$RFPY_PROD" <<'P'
import re, sys
sh, py = (open(p).read() for p in sys.argv[1:3])
code = "\n".join(l for f in (sh, py) for l in f.split("\n") if not l.lstrip().startswith("#"))
assert "bin/archive-pull.sh" in sh and "bin/archive-push.sh" in sh
assert "archive.py" in sh + py and "make-pointer" in sh + py
for word in ("GH_TOKEN", "GITHUB_TOKEN", "x-access-token", "AUDITOR_APP", "pr list"):
    assert word not in code, word
assert not re.search(r"subprocess\.\w+\(\s*\[\s*\"(?:/usr/bin/)?(?:git|gh)\"", py), "refresh.py runs git or gh"
P
t "AC23" "every program the embedded Python runs is a literal fixed absolute path in the call itself \
(subprocess.run([\"/usr/bin/...\", ...]): no GH, CURL, OPENSSL or sys.executable variable names a program)" \
  python3 - "$RFPY_PROD" <<'P'
import re, sys
s = open(sys.argv[1]).read()
calls = re.findall(r"subprocess\.(?:run|Popen|check_output|check_call|call)\(\s*\[\s*([^,\]\n]+)", s)
assert calls, "no subprocess call found"
bad = [c for c in calls if not re.fullmatch(r'"/(?:usr/(?:local/)?bin|bin)/[a-z0-9]+"', c.strip())]
assert not bad, bad
assert not re.search(r"(?m)^(GH|CURL|OPENSSL)(?:\s*,\s*(GH|CURL|OPENSSL))*\s*=\s*sys\.argv", s), "a program is read from argv"
P
# nothing changed against live Wolfi but the index record is missing -> the record is written from the verified live index and left in the working tree
mkrepo; rm -f "$work/rp/build/locks/archive-index.sha256"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "AC16: nothing changed against live Wolfi but build/locks/archive-index.sha256 is missing -> the record is written (from the verified index) in the working tree and a summary is left" bash -c "test \"\$(cat '$work/rc')\" = 0 && test -s '$work/rp/build/locks/archive-index.sha256' && test -s '$work/summary.md' && grep -q 'x86_64 sha256:$live_sha_x' '$work/rp/build/locks/archive-index.sha256'"
# an archived package that is missing although its lock entry did not change is fetched again (nothing to commit: the archive is not in git)
mkrepo; rm -f "$work/ar/x86_64/tzdata-2026a-r0.apk"; rm -rf "$work/live-restore"; cp -R "$fx/live" "$work/live-restore"; cp "$fx/archive/x86_64/tzdata-2026a-r0.apk" "$work/live-restore/x86_64/"
mkptr_static   # the pointer describes the archive as the registry holds it, damaged
run_r "${rfe[@]}" STUB_CURL_DIR="$work/live-restore" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 27" "refresh: nothing changed but an archived package file is missing -> it is fetched again and verified (exit 0)" bash -c "test \"\$(cat '$work/rc')\" = 0 && test -f '$work/ar/x86_64/tzdata-2026a-r0.apk'"
# a missing archived package that cannot be fetched again (upstream gone) fails the job naming the package
mkrepo; rm -f "$work/ar/x86_64/tzdata-2026a-r0.apk"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 27" "refresh: a missing archived package that live Wolfi no longer serves fails the job (exit 1) naming tzdata-2026a-r0, no PR" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'tzdata-2026a-r0' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS'"
t "rule 27" "refresh: ...nothing changed" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# re-downloaded packages are stored only after the signed index verifies (the nothing-changed path)
printf 'not an index' >"$work/garbage-index"
for v_ in forged garbage; do
  mkrepo; rm -f "$work/ar/x86_64/tzdata-2026a-r0.apk"; rm -rf "$work/live-bad"; cp -R "$fx/live" "$work/live-bad"
  cp "$fx/archive/x86_64/tzdata-2026a-r0.apk" "$work/live-bad/x86_64/"
  if [ $v_ = forged ]; then
    cp "$fx/live-forged/x86_64/APKINDEX.tar.gz" "$work/live-bad/x86_64/"
  else cp "$work/garbage-index" "$work/live-bad/x86_64/APKINDEX.tar.gz"; fi
  before=$(treehash "$work/ar" "$work/rp")
  run_r "${rfe[@]}" STUB_CURL_DIR="$work/live-bad" \
    "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 27" "refresh: re-downloaded packages with a $v_ index are refused (exit 1, index named), not stored, no PR" \
    bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'index' '$work/log' && \
      test ! -e '$work/ar/x86_64/tzdata-2026a-r0.apk' && ! grep -q '^archive-push.sh ' '$CALLS'"
  t "rule 27" "refresh: ...archive and repo unchanged after the $v_ index" \
    test "$(treehash "$work/ar" "$work/rp")" = "$before"
done
mkrepo; rm -f "$work/ar/x86_64/tzdata-2026a-r0.apk"; mkptr_static
run_r "${rfe[@]}" STUB_CURL_DIR="$work/live-restore" \
  "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 27" "refresh: re-downloaded packages with a verified index are stored (index downloaded, \
exit 0, file present)" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -q 'APKINDEX' '$CALLS' && \
    cmp '$work/ar/x86_64/tzdata-2026a-r0.apk' '$fx/archive/x86_64/tzdata-2026a-r0.apk'"
# -- atomic placement: a copy that dies half-way leaves nothing under a final name, and the next run still succeeds
# the production script runs python3 -I (the caller's PYTHONPATH is ignored); the fault injection needs the interpreter's site hook, so for these runs only
# the python3 found by name is a wrapper that drops -I and runs the real interpreter
mkdir -p "$work/faultbin"; real_py=$(command -v python3)
printf '#!/bin/bash\nargs=(); for a in "$@"; do [ "$a" = -I ] || args+=("$a"); done\nexec %s "${args[@]}"\n' "$real_py" >"$work/faultbin/python3"; chmod +x "$work/faultbin/python3"
mkdir -p "$work/faultinj"; cat >"$work/faultinj/sitecustomize.py" <<'P'
import os, shutil, sys
here = os.path.abspath(os.path.dirname(__file__))
sys.path = [p for p in sys.path if os.path.abspath(p or ".") != here]   # chain to the interpreter's own sitecustomize (it sets up the site-packages)
sys.modules.pop("sitecustomize", None)
try:
    import sitecustomize
except ImportError:
    pass
what = os.environ.get("FAULT_COPY")
if what:
    def boom(src, dst, *a, **k):
        if what in str(dst):
            open(dst, "wb").write(open(src, "rb").read()[:20]); os._exit(137)
        return real(src, dst, *a, **k)
    _cfo = shutil.copyfileobj
    def _cfo_boom(src, dst, *a, **k):
        if what in str(getattr(dst, "name", "")):
            dst.write(src.read(20)); dst.flush(); os._exit(137)
        return _cfo(src, dst, *a, **k)
    shutil.copyfileobj = _cfo_boom
    for n in ("copy2", "copyfile", "copy", "move"):
        real = getattr(shutil, n); setattr(shutil, n, (lambda r: (lambda src, dst, *a, **k: boom_with(r, src, dst, *a, **k)))(real))
    def boom_with(r, src, dst, *a, **k):
        if what in str(dst):
            open(dst, "wb").write(open(src, "rb").read()[:20]); os._exit(137)
        return r(src, dst, *a, **k)
P
for what in APKINDEX .apk; do
  mkrepo; run_r env PATH="$work/faultbin:$work/stubs4:$stubs2:$stubs:$PATH" PYTHONPATH="$work/faultinj:${PYTHONPATH:-}" FAULT_COPY="$what" "${rfn[@]:1}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 31" "refresh: a copy into a '$what' file is killed half-way (the run dies with exit 137)" test "$(cat "$work/rc")" = 137
  t "rule 31" "refresh: ...and leaves no file under a final name in the archive (temp names only)" test "$(find "$work/ar" -type f \( -path "*/index/APKINDEX-*" -o -name "tzdata-2026b-r0.apk*" \) | grep "$([ "$what" = APKINDEX ] && echo APKINDEX || echo 'r0\.apk')" | grep -vc '\.tmp-')" = 0
  run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 31" "refresh: ...and the next run (stale temp files left behind) succeeds" test "$(cat "$work/rc")" = 0
done
# a truncated or wrong apk already under its final name is a named human stop (what to delete), not a silent re-use
mkrepo; head -c 100 "$fx/live/x86_64/tzdata-2026b-r0.apk" >"$work/ar/x86_64/tzdata-2026b-r0.apk"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "refresh: a truncated apk under its final archive name stops the job (exit 1), names the file and says to delete it" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'tzdata-2026b-r0.apk' '$work/log' && grep -Eqi 'delete' '$work/log'"
t "rule 31" "refresh: ...truncated apk: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# writability is checked before anything changes
if [ "$(id -u)" != 0 ]; then
  mkrepo; chmod 555 "$work/rp/build/locks"; before=$(treehash "$work/ar" "$work/rp")
  run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  chmod 755 "$work/rp/build/locks"
  t "rule 48" "refresh: a repository DIRECTORY that cannot take the rename (build/locks mode 555) is refused BEFORE any change (exit 1, names the path, no traceback)" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'build/locks' '$work/log' && ! grep -q Traceback '$work/log'"
  t "rule 48" "refresh: ...unwritable directory: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
  # a read-only FILE in a writable directory is fine (it is replaced by a rename), also an archived index file and a read-only pointer target
  mkrepo; chmod 444 "$work/rp/build/locks/apko.base.lock.json" "$work/ar/x86_64/APKINDEX.tar.gz"
  run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 48" "refresh: read-only FILES in writable directories (a lock file, the previous index) are not a reason to refuse: they are replaced by rename" test "$(cat "$work/rc")" = 0
  mkrepo; mkdir -p "$work/ar/x86_64/APKINDEX.tar.gz.new"; : >"$work/ar/x86_64/APKINDEX.tar.gz.new/keep"
  run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 48" \
    "refresh: a directory at APKINDEX.tar.gz.new does not stop the run: exit 0, the new package is archived" \
    bash -c "test \"\$(cat '$work/rc')\" = 0 && test -f '$work/ar/x86_64/tzdata-2026b-r0.apk'"
fi
# every directory on the way into the archive is a real directory
mkrepo; mkdir -p "$work/ic-out/index"; mv "$work/ar/x86_64/index" "$work/ic-out/index-moved" 2>/dev/null || true; ln -s "$work/ic-out/index" "$work/ar/x86_64/index"; before=$(treehash "$work/rp")
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "refresh: an index/ directory in the archive that is a symlink out of it is refused (exit 1, names symlink); nothing was written through it" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'symlink' '$work/log' && test -z \"\$(ls -A '$work/ic-out/index')\""

# ---- snapshot-4 round 4 (Sonnet P3): every archived file is verified on every run; the preflight comes first on every path; repo files are atomic; PR check first ----
first_apk=$(cd "$fx/archive/x86_64" && ls *.apk | head -1)
mkrepo; : >"$work/trunc"; head -c 50 "$work/ar/x86_64/$first_apk" >"$work/trunc"; cp "$work/trunc" "$work/ar/x86_64/$first_apk"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 27" "refresh: an archived file truncated to 50 bytes while the lock is UNCHANGED stops the job (exit 1), names the file and says to delete it" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q '$first_apk' '$work/log' && grep -qi 'delete' '$work/log'"
t "rule 27" "refresh: ...truncated, unchanged lock: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
mkrepo; printf 'other bytes entirely' >"$work/ar/x86_64/$first_apk"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 27" "refresh: an archived file with other bytes under an unchanged lock stops the job (exit 1, names it)" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q '$first_apk' '$work/log'"
mel_apk=$(cd "$fx/envrepo/x86_64" && ls *.apk | grep -v -F -f <(cd "$fx/archive/x86_64" && ls *.apk) | head -1)
if [ -n "$mel_apk" ]; then
  mkrepo; printf 'damaged build tool' >"$work/ar/x86_64/$mel_apk"
  run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 27" "refresh: a damaged archived BUILD TOOL (a melange-only package) is found too" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q '$mel_apk' '$work/log'"
fi
# the preflight also guards the re-fetch path
mkrepo; mkdir -p "$work/outside"; rm -f "$work/ar/x86_64/tzdata-2026a-r0.apk"; mv "$work/ar/x86_64" "$work/outside/x86_64-real"; ln -s "$work/outside/x86_64-real" "$work/ar/x86_64"; rm -rf "$work/live-restore"; cp -R "$fx/live" "$work/live-restore"; cp "$fx/archive/x86_64/tzdata-2026a-r0.apk" "$work/live-restore/x86_64/" 2>/dev/null || cp "$work/outside/x86_64-real/"tzdata-2026a-r0.apk "$work/live-restore/x86_64/" 2>/dev/null || true
run_r "${rfe[@]}" STUB_CURL_DIR="$work/live-restore" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 44" "refresh: with archive/x86_64 a symlink to an outside directory the re-fetch path refuses (exit 1, names symlink) and writes nothing through it" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi symlink '$work/log' && test ! -e '$work/outside/x86_64-real/tzdata-2026a-r0.apk'"
# repo files are written under a temp name and renamed: a kill mid-write leaves the old file whole
for f in build/locks/apko.base.lock.json build/locks/melange.lock build/locks/archive-index.sha256 build/melange.yaml; do
  mkrepo; rm -f "$work/rp/build/locks/archive-index.sha256"; [ "$f" = build/locks/archive-index.sha256 ] || cp "$fx/repo/build/locks/archive-index.sha256" "$work/rp/build/locks/" 2>/dev/null; oldsum=$(shasum -a 256 "$work/rp/$f" 2>/dev/null | cut -d' ' -f1)
  run_r env PATH="$work/faultbin:$work/stubs4:$stubs2:$stubs:$PATH" PYTHONPATH="$work/faultinj:${PYTHONPATH:-}" FAULT_COPY="$(basename "$f")" "${rfn[@]:1}" STUB_LOCK_MEL="$fx/live-mel-new.lock.json" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 44" "refresh: a kill (137) while writing $f leaves the file as it was (temp name, then rename)" bash -c "test \"\$(cat '$work/rc')\" = 137 && { test ! -e '$work/rp/$f' && test -z '$oldsum' || test \"\$(shasum -a 256 '$work/rp/$f' | cut -d' ' -f1)\" = '$oldsum'; }"
done
# bytes after the last range are rejected when the package is downloaded, not only later
rm -rf "$work/live-trail"; cp -R "$fx/live" "$work/live-trail"; printf 'TRAILING' >>"$work/live-trail/x86_64/tzdata-2026b-r0.apk"
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfn[@]}" STUB_CURL_DIR="$work/live-trail" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: bytes after the last range of a downloaded apk are refused (exit 1, names the end of the file)" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -Eqi 'end|trailing|range' '$work/log'"
t "rule 48" "refresh: ...trailing bytes: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# fetch flags and caps
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 32" "refresh: every package and index download is globoff (-g), size-capped (--max-filesize) and time-capped (--max-time)" bash -c "grep '^$FETCH ' '$CALLS' | grep -E 'tzdata|APKINDEX' | grep -v -E -- '(-g|--globoff).*--max-filesize|--max-filesize.*(-g|--globoff)' | grep -q . && exit 1; grep '^$FETCH ' '$CALLS' | grep -E 'tzdata|APKINDEX' | grep -q -- '--max-time'"
t "AC23" \
  "refresh.sh runs refresh.py once, outside any loop; neither file has exit 75, want-* files or download requests" \
  python3 -I - "$RF_PROD" "$RFPY_PROD" <<'P'
import sys
sh, py = (open(p).read() for p in sys.argv[1:3])
calls = [l for l in sh.split("\n") if 'refresh.py" refresh ' in l and not l.lstrip().startswith("#")]
assert len(calls) == 1 and not calls[0].startswith(" "), calls
for word in ("exit 75", "want-", "asked for downloads", "_pass"):
    assert word not in sh, word
for word in ("exit 75", "exit(75)", "want-", "need_download"):
    assert word not in py, word
P
t "AC23" "refresh.py downloads by the one fixed path /usr/bin/curl and by no other means" \
  python3 -I - "$RFPY_PROD" <<'P'
import sys
py = open(sys.argv[1]).read()
assert py.count("/usr/bin/curl") == 1, py.count("/usr/bin/curl")
assert not [name for name in ("urllib", "http.client", "requests", "socket", "ftplib") if name in py]
P
realpy=$(command -v python3); mkdir -p "$work/pyshim"
printf '#!/bin/bash\necho "$*" >>"$PYLOG"\nexec %s "$@"\n' "$realpy" >"$work/pyshim/python3"
printf '#!/bin/bash\necho "$(ps -o comm= -p $PPID) $*" >>"$CURLLOG"\nexec %s "$@"\n' "$stubs/curl" >"$work/pyshim/curl"
chmod +x "$work/pyshim/python3" "$work/pyshim/curl"
mkrepo; : >"$work/pylog"; : >"$work/curllog"
run_r env PATH="$work/pyshim:$stubs2:$stubs:$PATH" PYLOG="$work/pylog" CURLLOG="$work/curllog" \
  "${rfn[@]:1}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC23" "a run that has to download packages and the live indexes runs refresh.py refresh exactly once" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && test -f '$work/ar/x86_64/tzdata-2026b-r0.apk' \
    && test \"\$(grep -c 'refresh\.py refresh ' '$work/pylog')\" = 1"
CURLFL='-q -fsSL -g --max-filesize'
CURLTL='--proto =https --tlsv1\.2 -o'
WOLFI_RE='https://packages\.wolfi\.dev/os'
for a_ in x86_64 aarch64; do
  pkg_="$a_/tzdata-2026b-r0"; idx_="$a_/APKINDEX\.tar\.gz"
  want_pkg="^python3 $CURLFL 536870912 --max-time 900 $CURLTL [^ ]+/dl/$pkg_\.apk $WOLFI_RE/$pkg_\.apk\$"
  want_idx="^python3 $CURLFL 268435456 --max-time 600 $CURLTL [^ ]+/dl/index/$idx_ $WOLFI_RE/$idx_\$"
  t "AC23" \
    "refresh.py itself downloads the $a_ package (max 536870912 bytes, 900 s) to TMP/dl/$a_/, and refresh.sh says so" \
    bash -c "grep -Eq '$want_pkg' '$work/curllog' && grep -q 'refresh.sh: fetching $pkg_.apk' '$work/log'"
  t "AC23" "refresh.py itself downloads the live $a_ index (max 268435456 bytes, 600 s) to TMP/dl/index/$a_/" \
    bash -c "grep -Eq '$want_idx' '$work/curllog'"
done
want_key="^bash $CURLFL 65536 --max-time 60 $CURLTL [^ ]+ $WOLFI_RE/wolfi-signing\.rsa\.pub\$"
t "AC23" \
  "refresh.sh still fetches the live signing key (max 65536 bytes, 60 s); only refresh.py fetches anything else" \
  bash -c "grep -Eq '$want_key' '$work/curllog' \
    && test \"\$(grep -vc '^python3 \|wolfi-signing' '$work/curllog')\" = 0"
mkrepo; rm -rf "$work/live-nopkg"; cp -R "$fx/live" "$work/live-nopkg"
rm -f "$work/live-nopkg"/*/tzdata-2026b-r0.apk; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfn[@]}" STUB_CURL_DIR="$work/live-nopkg" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
if [ "$(cat "$work/rc")" = 1 ] && grep -q 'could not download a package from live Wolfi' "$work/log" \
    && [ "$(treehash "$work/ar" "$work/rp")" = "$before" ]; then ok
else
  bad AC23 "a package that cannot be downloaded stops the run: exit 1, with the download message, nothing changed"
fi
mkrepo; rm -rf "$work/live-noidx"; cp -R "$fx/live" "$work/live-noidx"
rm -f "$work/live-noidx"/*/APKINDEX.tar.gz; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfn[@]}" STUB_CURL_DIR="$work/live-noidx" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
if [ "$(cat "$work/rc")" = 1 ] && grep -q 'could not download the live package index' "$work/log" \
    && [ "$(treehash "$work/ar" "$work/rp")" = "$before" ]; then ok
else
  bad AC23 "a live index that cannot be downloaded stops the run: exit 1, with the download message, nothing changed"
fi
t "rule 32" \
  "the live key fetch is the one shell fetch line of refresh.sh, in the ruled grammar (fixed flags, literal operand)" \
  python3 -I - "$RF_PROD" <<'PYT'
import os, re, sys
s = open(sys.argv[1]).read()
# a command wrapped with backslash-newline is one logical line: join its parts with one space each
logical, part = [], []
for raw in s.split("\n"):
    part.append(raw if not part else raw.strip())
    if part[-1].endswith("\\"):
        part[-1] = part[-1][:-1].rstrip()
    else:
        logical.append(" ".join(part)); part = []
# the one download program line: the lines carrying the fixed flag cluster; there is exactly one, inside fetch()
lines = [l for l in logical if " -fsSL " in l and not l.lstrip().startswith("#")]
assert len(lines) == 1, "exactly one download line, found %d" % len(lines)
FETCHLINE = (r'^\s*/usr/bin/[a-z]+ -q -fsSL -g --max-filesize "\$3" --max-time "\$4" --proto =https --tlsv1\.2'
             r' -o "\$2" "\$1"$')
f = re.compile(FETCHLINE)
head = "  /usr/bin/%s " % os.environ["FETCH"]   # the suite names the download tool in one place only
FL = '-q -fsSL -g --max-filesize "$3" --max-time "$4" --proto =https --tlsv1.2 -o "$2" "$1"'
assert f.match(lines[0]), "the download line is the ruled one: " + lines[0]
assert f.match(head + FL), "the ruled line is admitted"
i = logical.index(lines[0])
assert re.match(r"^fetch\(\) \{\s*(#.*)?$", logical[i - 1]) and logical[i + 1] == "}", \
    "the line is the whole body of fetch()"
# the line stays exactly: the fixed flags, one operand, nothing added, nothing missing
fvariants = {
    "a second operand": head + FL + ' "$5"',
    "no --proto =https": head + FL.replace(" --proto =https", ""),
    "no --tlsv1.2": head + FL.replace(" --tlsv1.2", ""),
    "an added flag": head + "--insecure " + FL,
    "an added flag after the proto": head + FL.replace("--tlsv1.2", "--tlsv1.2 --max-redirs 9"),
    "no -g": head + FL.replace(" -g", ""),
    "no --max-filesize": head + FL.replace(' --max-filesize "$3"', ""),
    "no --max-time": head + FL.replace(' --max-time "$4"', ""),
    "no -q": head + FL.replace("-q ", ""),
    "no output file": head + FL.replace(' -o "$2"', ""),
    "the flags in another order (-o first)": head + '-o "$2" ' + FL.replace(' -o "$2"', ""),
    "a literal operand in place of $1": head + FL.replace('"$1"', '"https://go.dev/dl/x"'),
    "-k added": head + FL.replace("-fsSL", "-fsSLk"),
}
for what, line in fvariants.items():
    assert not f.match(line), "refused: " + what
# the only caller of fetch(): the live signing key, the output, the two caps and its own die text
callers = [l.strip() for l in logical if re.match(r"^\s*fetch \S", l)]
assert len(callers) == 1, "fetch has one caller, found %d" % len(callers)
URLS = r'("\$WOLFI/wolfi-signing\.rsa\.pub")'
g = re.compile(r'^fetch ' + URLS + r' "[^"]*" [0-9]+ [0-9]+ \|\| die "[^"$]*" 1$')
bad = [l for l in callers if not g.match(l)]
assert not bad, bad
assert callers[0].startswith('fetch "$WOLFI/wolfi-signing.rsa.pub"'), callers
assert re.search(r"(?m)^WOLFI=https://packages\.wolfi\.dev/os$", s), "WOLFI is the one Wolfi origin"
ok = 'fetch "$WOLFI/wolfi-signing.rsa.pub" "$tmp/x" 9 9 || die "no" 1'
assert g.match(ok), "the key form is admitted"
for u in ('"$WOLFI/$p"', '"https://go.dev/dl/$f"', '"https://go.dev/dl/$f/../x"', '"http://go.dev/dl/$f"',
          '"https://example.invalid/dl/$f"',
          '"https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/$f"', '"http://packages.wolfi.dev/os/$p"',
          '"$WOLFI/../$p"', '"$WOLFI/$p/.."', '"https://packages.wolfi.dev/os/$p"', '"$1"', '$WOLFI/$p'):
    assert not g.match('fetch ' + u + ' "$tmp/x" 9 9 || die "no" 1'), "refused: " + u
assert not g.match('fetch "$WOLFI/wolfi-signing.rsa.pub" "$tmp/x" 9 9'), "refused: a caller with no die"
assert not g.match('fetch "$WOLFI/wolfi-signing.rsa.pub" "$tmp/x" 9 9 || die "no" 2'), \
    "refused: a die code other than 1"
assert not g.match('fetch "$WOLFI/wolfi-signing.rsa.pub" "$tmp/x" 9 9 || true'), \
    "refused: a caller that swallows the failure"
assert s.count("/usr/bin/curl") == 1, "no other line names the download program"
assert '"-fsSL"' not in s   # the embedded Python passes no fetch flags: it runs no download
PYT
t "rule 31" "refresh: the temp files are opened exclusively (O_EXCL) with an unpredictable name, so a planted symlink \
is never followed" \
  bash -c "grep -q 'O_EXCL' '$RFPY' && grep -q 'secrets\\|token_hex\\|urandom' '$RFPY'"
# the previous pointer's TARGET is hashed too
mkrepo; mkdir -p "$work/ar/x86_64/index"; tgt="APKINDEX-$live_sha_x.tar.gz"; cp "$fx/live/x86_64/APKINDEX.tar.gz" "$work/ar/x86_64/index/$tgt"; rm -f "$work/ar/x86_64/APKINDEX.tar.gz"; ln -s "index/$tgt" "$work/ar/x86_64/APKINDEX.tar.gz"; before=$(treehash "$work/ar" "$work/rp")
run_r env "${rfn[@]:1}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "refresh: a pointer that is a symlink is refused whatever it points to (the pointer is a regular-file copy; AC13 amended): exit 1, names symlink, nothing changed" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'symlink' '$work/log'"
t "rule 31" "refresh: ...previous pointer target: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"

# FIPS module: a leading zero is not the same version spelled differently
for v in "v1.0.00-deadbeef" "v01.0.0-deadbeef" "v1.00.0-deadbeef"; do
  echo "$v" >"$gr/lib/fips140/certified.txt"; fr; h3=$(bash "$work/bhash.sh")
  run_f "$gr"
  t "rule 73" "fips-module: '$v' (a leading zero) is refused (exit 2, names certified.txt), recipe unchanged, no PR" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -q 'certified.txt' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS' && test \"\$(bash '$work/bhash.sh')\" = '$h3'"
done
# a lock range with a non-ASCII digit, an existing versioned index that is a symlink, and two packages that map to the same archive file name
python3 - "$work/ln.json" "$work/ln-arabic.json" "$work/ln-collide.json" <<'P'
import copy, json, sys
d = json.load(open(sys.argv[1]))
a = copy.deepcopy(d)
for e in a["contents"]["packages"]:
    if e["name"] == "tzdata" and e["architecture"] == "x86_64": e["control"]["range"] = e["control"]["range"].replace("bytes=", "bytes=١")
json.dump(a, open(sys.argv[2], "w"))
c = copy.deepcopy(d)
for arch in ("x86_64", "aarch64"):
    base_e = [e for e in c["contents"]["packages"] if e["name"] == "tzdata" and e["architecture"] == arch][0]
    e1 = copy.deepcopy(base_e); e1["name"], e1["version"] = "a-1", "2"
    e2 = copy.deepcopy(base_e); e2["name"], e2["version"] = "a", "1-2"
    c["contents"]["packages"] += [e1, e2]
json.dump(c, open(sys.argv[3], "w"))
P
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln-arabic.json" STUB_LOCK_FIPS="$work/ln-arabic.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: a lock range written with a non-ASCII digit is refused (exit 1, names the checksum or range), nothing changed" bash -c "test \"\$(cat '$work/rc')\" != 0 && test \"\$(cat '$work/rc')\" != 127 && ! grep -q Traceback '$work/log'"
t "rule 48" "refresh: ...non-ASCII digit: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln-collide.json" STUB_LOCK_FIPS="$work/ln-collide.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: two packages that map to the same archive file name (a-1 version 2, and a version 1-2) are refused (exit 1, names the file)" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'a-1-2.apk' '$work/log'"
t "rule 48" "refresh: ...name collision: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
mkrepo; mkdir -p "$work/ar/x86_64/index"; sha_live_x=$(shasum -a 256 "$fx/live/x86_64/APKINDEX.tar.gz" | cut -d' ' -f1); cp "$fx/live/x86_64/APKINDEX.tar.gz" "$work/real-index"; ln -s "$work/real-index" "$work/ar/x86_64/index/APKINDEX-$sha_live_x.tar.gz"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "refresh: an existing index/APKINDEX-<sha256> that is a SYMLINK (even to the right bytes) is refused (exit 1)" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'hash\|symlink\|regular' '$work/log'"
t "rule 31" "refresh: ...index symlink: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"

# ---- snapshot-5 round 5 (Sonnet/Opus P3) -------------------------------------------------------------------------------------------------------------------------
# the archive's index is re-checked on EVERY run (a day with no lock change too)
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
named="$work/ar/x86_64/index/APKINDEX-$live_sha_x.tar.gz"; printf 'garbage' >"$named"
before=$(treehash "$work/ar" "$work/rp")
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "refresh: nothing changed in the locks but the archive's index file was replaced by garbage: exit 1, names the index, not 'nothing changed'" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'index' '$work/log' && ! grep -q 'nothing changed' '$work/log'"
t "rule 31" "refresh: ...archive index check: nothing was changed" test "$(treehash "$work/ar" "$work/rp")" = "$before"
# the FIPS recipe is written atomically and preflighted like every other repository file
echo "v1.1.0-deadbeef" >"$gr/lib/fips140/certified.txt"; fr; old3=$(bash "$work/bhash.sh")
run_r env PATH="$work/faultbin:$work/stubs4:$stubs2:$stubs:$PATH" PYTHONPATH="$work/faultinj:${PYTHONPATH:-}" FAULT_COPY="melange-fips.yaml" "${rfe[@]:1}" "$RF" --repo-dir "$work/rp3" --go-root "$gr" --summary "$work/summary.md"
t "rule 73" "fips-module: a kill (137) while writing the recipe leaves it as it was" bash -c "test \"\$(cat '$work/rc')\" = 137 && test \"\$(bash '$work/bhash.sh')\" = '$old3'"
if [ "$(id -u)" != 0 ]; then
  fr; chmod 555 "$work/rp3/build"; run_f "$gr"; chmod 755 "$work/rp3/build"
  t "rule 73" "fips-module: an unwritable build directory is refused before the change (exit 1, names the path), no PR" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'build' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS' && ! grep -q Traceback '$work/log'"
fi
# a proof value with one more hex digit is not the value the recipe builds
fr; printf 'v1.0.0-c2097c7c9\n' >"$work/rp3/build/locks/fips-module.txt"; h9=$(bash "$work/bhash.sh")
run_f "$gr"
t "rule 73" "fips-module: a recipe value with a ninth hex digit is refused by the recipe generator (exit 1), never \
rewritten to a corrupt value; recipe unchanged, no PR" \
  bash -c "test \"\$(cat '$work/rc')\" = 1 && ! grep -q '^archive-push.sh ' '$CALLS' \
    && test \"\$(bash '$work/bhash.sh')\" = '$h9'"
# archive names compared case-insensitively
python3 - "$work/ln.json" "$work/ln-case.json" <<'P'
import copy, json, sys
c = json.load(open(sys.argv[1]))
for arch in ("x86_64", "aarch64"):
    b = [e for e in c["contents"]["packages"] if e["name"] == "tzdata" and e["architecture"] == arch][0]
    e1 = copy.deepcopy(b); e1["name"], e1["version"] = "A-1", "2"
    e2 = copy.deepcopy(b); e2["name"], e2["version"] = "a", "1-2"
    c["contents"]["packages"] += [e1, e2]
json.dump(c, open(sys.argv[2], "w"))
P
mkrepo; run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln-case.json" STUB_LOCK_FIPS="$work/ln-case.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "refresh: A-1 version 2 and a version 1-2 collide on a case-insensitive file system and are refused too" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'a-1-2.apk' '$work/log'"
# no assert is used as a check: python -O (PYTHONOPTIMIZE) would drop it
t "rule 48" "no 'assert' statement is used as a check in any build script (python -O removes assert)" bash -c "! grep -nE '^[[:space:]]*assert ' '$root'/.github/scripts/refresh.sh '$root'/bin/apko-lock.sh '$root'/bin/apk-tool.py '$root'/bin/gen-recipes.py '$root'/bin/go-module-sbom.py '$root'/bin/oci-digest.py '$root'/bin/net-probe.py '$root'/bin/assemble-image.sh '$root'/bin/build-apk.sh '$root'/bin/lock-proof.sh '$root'/bin/sealed-proof.sh '$root'/bin/release-sign-apks.sh '$root'/bin/install-build-tools.sh"
for v in three; do
  mkrepo; run_r env PYTHONOPTIMIZE=1 STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln.json" STUB_LOCK_FIPS="$work/ln.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$work/live-$v" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 32" "refresh under PYTHONOPTIMIZE=1: a three-stream index is still refused (the shape check is not an assert)" bash -c "test \"\$(cat '$work/rc')\" = 1"
done

# ---- snapshot-6 round 6 (Sonnet P3): a waiting refresh PR is not a human stop; the closed-unmerged case reconciles; the record is strict ----------------------------
reset_repo_keep_archive() { rm -rf "$work/rp"; mkdir -p "$work/rp"; cp -R "$fx/repo/." "$work/rp/"; printf 'x86_64 sha256:%s\naarch64 sha256:%s\n' "$(shasum -a 256 "$fx/archive/x86_64/APKINDEX.tar.gz" | cut -d' ' -f1)" "$(shasum -a 256 "$fx/archive/aarch64/APKINDEX.tar.gz" | cut -d' ' -f1)" >"$work/rp/build/locks/archive-index.sha256"; mkptr_static; }
# ---- AC22 / AC43 (R6): the archive's index is ahead of the committed record -> the run reconciles; there is no pull request lookup, so the summary
# says the record moved because the archive was ahead and makes no claim about an earlier pull request
t "AC43" "R6: refresh.sh and refresh.py hold no open-pull-request lookup (no 'pr list', no closed-pull-request sentence)" \
  bash -c "! grep -Eqi 'pr list|supersedes|closed unmerged|earlier (refresh )?pull request' '$RF_PROD' '$RFPY_PROD'"
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"   # day 1: a changed lock, the archive moves on
reset_repo_keep_archive   # day 2: main is as before (the earlier change was never merged); the archive is ahead
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "day 2, the archive ahead of the record: the run says it is reconciling and rewrites the record from the verified live index (exit 0)" bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -qi 'reconcil' '$work/log' && grep -q 'x86_64 sha256:$live_sha_x' '$work/rp/build/locks/archive-index.sha256'"
t "AC43" "R6: ...its summary says the record moved because the archive was ahead" bash -c "grep -qi 'ahead' '$work/summary.md'"
t "AC43" "R6: ...and makes no claim about an earlier pull request (no 'supersedes', no 'closed unmerged', no 'earlier', no branch or pull request number)" bash -c "! grep -Eqi 'supersed|closed unmerged|earlier|previous refresh|refresh/|#[0-9]' '$work/summary.md'"
reset_repo_keep_archive
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "AC22: the archive ahead of the record with UNCHANGED locks: the run reconciles, the record is rewritten to the live digest, the summary says the archive was ahead" bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -qi 'reconcil' '$work/log' && grep -q 'x86_64 sha256:$live_sha_x' '$work/rp/build/locks/archive-index.sha256' && grep -qi 'ahead' '$work/summary.md'"
# AC43 R6: Wolfi published a newer index after the pointer was stored: the live one is not the recorded or the held one
python3 - "$fx" "$work/live-newer" <<'P'
import gzip, io, shutil, subprocess, sys, tarfile
fx, dst = sys.argv[1:3]
shutil.copytree(fx + "/live", dst)
def gz(b):
    o = io.BytesIO()
    with gzip.GzipFile(fileobj=o, mode="wb", mtime=0) as g: g.write(b)
    return o.getvalue()
def tarb(members):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.GNU_FORMAT) as t:
        for n, d in members:
            i = tarfile.TarInfo(n); i.size = len(d); i.mtime = 0; t.addfile(i, io.BytesIO(d))
    return b.getvalue()
for a in ("x86_64", "aarch64"):
    text = open("%s/itext-%s" % (fx, a), "rb").read() + b"\nC:Q1" + b"A" * 27 + b"=\nP:newer-only\nV:1.0-r0\n"
    idx = gz(tarb([("APKINDEX", text), ("DESCRIPTION", b"fixture")]))
    open("%s/idx.tmp" % dst, "wb").write(idx)
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", fx + "/idxkey.pem", dst + "/idx.tmp"],
                         check=True, capture_output=True).stdout
    signature = gz(tarb([(".SIGN.RSA256.wolfi-signing.rsa.pub", sig)]))
    open("%s/%s/APKINDEX.tar.gz" % (dst, a), "wb").write(signature + idx)
P
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
reset_repo_keep_archive
run_r "${rfn[@]}" STUB_CURL_DIR="$work/live-newer" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC43" \
  "R6: the archive ahead of the record and a newer live index: exit 0, the record names the live index, both chips" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && for a in x86_64 aarch64; do \
    grep -qx \"\$a sha256:\$(shasum -a 256 '$work/live-newer'/\$a/APKINDEX.tar.gz | cut -d' ' -f1)\" \
      '$work/rp/build/locks/archive-index.sha256' || exit 1; done"
for a_ in x86_64 aarch64; do
  live_=$(shasum -a 256 "$work/live-newer/$a_/APKINDEX.tar.gz" | cut -d' ' -f1)
  held_=$(shasum -a 256 "$fx/live/$a_/APKINDEX.tar.gz" | cut -d' ' -f1)
  old_=$(shasum -a 256 "$fx/archive/$a_/APKINDEX.tar.gz" | cut -d' ' -f1)
  t "AC43" \
    "R6: the summary names the recorded, held and live sha256 of $a_ and does not call the held one the record" \
    python3 -I - "$work/summary.md" "$work/rp/build/locks/archive-index.sha256" $a_ $live_ $held_ $old_ <<'P'
import sys
text, record, arch, live, held, old = open(sys.argv[1]).read(), open(sys.argv[2]).read(), *sys.argv[3:7]
assert "%s sha256:%s\n" % (arch, live) in record, "the record file does not name the live index"
assert any(old in l and held in l and live in l for l in text.split("\n")), \
    "no line names the recorded, held and live digests of " + arch
for sentence in text.replace(". ", ".\n").replace("; ", ";\n").split("\n"):
    if live in sentence: assert "live" in sentence.lower(), sentence
    if any(word in sentence.lower() for word in ("now names", "moves to", "record is", "record becomes", "new record")):
        assert not (held in sentence and live not in sentence), sentence
P
done
OLD_SUMMARY='an old summary that must not survive'
fips_summary() {   # $1 = the summary file; only Go's certified FIPS module differs from the repository
  fr; echo "v1.1.0-deadbeef" >"$gr/lib/fips140/certified.txt"
  run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp3" --go-root "$gr" --summary "$1"; }
rm -f "$work/sum-fresh.md" "$work/sum-old.md"; fips_summary "$work/sum-fresh.md"
printf '%s\n\n' "$OLD_SUMMARY" >"$work/sum-old.md"; fips_summary "$work/sum-old.md"
echo "v1.0.0-c2097c7c" >"$gr/lib/fips140/certified.txt"
t "AC43" "R9: a run that changes only the FIPS module replaces an old summary file: only this run's text is in it" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -q 'v1.1.0-deadbeef' '$work/sum-old.md' \
    && ! grep -q '$OLD_SUMMARY' '$work/sum-old.md' && cmp -s '$work/sum-old.md' '$work/sum-fresh.md'"
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/sum-fresh.md"
printf '%s\n\n' "$OLD_SUMMARY" >"$work/sum-old.md"
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/sum-old.md"
t "AC43" "R9: a run that changes locks and stores the archive replaces an old summary: only this run's text is in it" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -q 'tzdata' '$work/sum-old.md' \
    && ! grep -q '$OLD_SUMMARY' '$work/sum-old.md' && cmp -s '$work/sum-old.md' '$work/sum-fresh.md'"
printf '%s\n' "$OLD_SUMMARY" >"$work/sum-old.md"; touch -d '2020-01-01 00:00:00' "$work/sum-old.md"
stamp_=$(stat -c %y "$work/sum-old.md")
mkrepo; run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/sum-old.md"
t "AC43" "R9: a run that changes nothing does not touch the summary file" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && test \"\$(cat '$work/sum-old.md')\" = '$OLD_SUMMARY' \
    && test \"\$(stat -c %y '$work/sum-old.md')\" = '$stamp_'"
# damage stays unconditional, also for a plain or missing pointer
mkrepo; cp "$fx/live/x86_64/APKINDEX.tar.gz" "$work/ar/x86_64/APKINDEX.tar.gz"; before=$(treehash "$work/ar" "$work/rp")   # a SIGNED index that is not the recorded one
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "a plain APKINDEX.tar.gz that is not the recorded index (locks unchanged) stops the job: exit 1, hash mismatch, not 'nothing changed'" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'hash mismatch' '$work/log' && ! grep -q 'nothing changed' '$work/log'"
mkrepo; rm -f "$work/ar/aarch64/APKINDEX.tar.gz"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "a MISSING APKINDEX.tar.gz while the record exists stops the job (exit 1, 'missing index')" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'missing index' '$work/log'"
# the record itself is strict
mkrepo; printf 'x86_64 sha256:%s\n' "$live_sha_x" >"$work/rp/build/locks/archive-index.sha256"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "a record with no aarch64 line is refused (exit 2) instead of leaving that architecture unchecked" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -qi 'malformed' '$work/log' && ! grep -q Traceback '$work/log'"
mkrepo; printf 'x86_64 sha256:%s sha256:%s\naarch64 sha256:%s\n' "$live_sha_x" "$live_sha_x" "$live_sha_a" >"$work/rp/build/locks/archive-index.sha256"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "a record line with two sha256 separators is a clean refusal (exit 2), not a traceback" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -qi 'malformed' '$work/log' && ! grep -q Traceback '$work/log'"
# ---- snapshot-6 round 6 (Opus P3): the recorded index file itself must be there; a proof value with a dot is not the value; author decorations -------------------------
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"   # day 1 gives a versioned archive and a record
reset_repo_keep_archive   # main still records the OLD index (the PR is not merged); remove that index's own file from index/
oldsha_x=$(shasum -a 256 "$fx/archive/x86_64/APKINDEX.tar.gz" | cut -d' ' -f1); rm -f "$work/ar/x86_64/index/APKINDEX-$oldsha_x.tar.gz"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "with a copy pointer, the record's own index file index/APKINDEX-<recorded>.tar.gz missing: exit 1 (assembly would fail), not 'nothing changed'" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'recorded' '$work/log' && ! grep -q 'nothing changed' '$work/log'"
for v in "c2097c7c.9" "c2097c7c_9" "c2097c7c-9"; do
  fr; printf 'v1.0.0-%s\n' "$v" >"$work/rp3/build/locks/fips-module.txt"; hx=$(bash "$work/bhash.sh")
  echo "v1.1.0-deadbeef" >"$gr/lib/fips140/certified.txt"
  run_f "$gr"
  t "rule 73" "fips-module: a recipe proof value followed by '${v#c2097c7c}' is not the value the recipe builds: \
refused by the recipe generator (exit 1), recipe unchanged, no PR" \
    bash -c "test \"\$(cat '$work/rc')\" = 1 && ! grep -q '^archive-push.sh ' '$CALLS' \
      && test \"\$(bash '$work/bhash.sh')\" = '$hx'"
done

# ---- snapshot-7 round 7 (Sonnet/Opus P3) -----------------------------------------------------------------------------------------------------------------------
# the reconcile gate: closed-unmerged with UNCHANGED locks must still reconcile (nothing else in the repository changes, the record does)
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"; reset_repo_keep_archive
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "AC22: the archive ahead of the record with UNCHANGED locks: the run reconciles - exit 0, the record is rewritten to the live digest" bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -qi 'reconcil' '$work/log' && grep -q 'x86_64 sha256:$live_sha_x' '$work/rp/build/locks/archive-index.sha256'"
# nothing to commit after the repointing (the live index IS the recorded one): exit 0, no PR, no 'git add -- \"\"'
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
oldsha_x2=$(shasum -a 256 "$fx/archive/x86_64/APKINDEX.tar.gz" | cut -d' ' -f1); oldsha_a2=$(shasum -a 256 "$fx/archive/aarch64/APKINDEX.tar.gz" | cut -d' ' -f1)
for a in x86_64 aarch64; do rm -f "$work/ar/$a/APKINDEX.tar.gz"; cp "$work/ar/$a/index/APKINDEX-$(shasum -a 256 "$fx/archive/$a/APKINDEX.tar.gz" | cut -d' ' -f1).tar.gz" "$work/ar/$a/APKINDEX.tar.gz"; done   # the pointer copies sit on the OLD index
printf 'x86_64 sha256:%s\naarch64 sha256:%s\n' "$live_sha_x" "$live_sha_a" >"$work/rp/build/locks/archive-index.sha256"; cp "$fx/repo/build/locks/"*.lock* "$work/rp/build/locks/" 2>/dev/null || true
cp "$work/rp/build/locks/apko.base.lock.json" "$work/keep.lock" 2>/dev/null; python3 - "$work/rp" "$work/ln.json" <<'P'
import json, sys
# make the repository's base locks equal the live (changed) locks, so only the pointer is "behind"
rp, ln = sys.argv[1:3]
live = json.load(open(ln))
for f in ("apko.base.lock.json", "apko-fips.base.lock.json"):
    d = json.load(open("%s/build/locks/%s" % (rp, f)))
    d["contents"]["packages"] = [dict(e, url="/work/archive/%s/%s-%s.apk" % (e["architecture"], e["name"], e["version"])) for e in live["contents"]["packages"]]
    json.dump(d, open("%s/build/locks/%s" % (rp, f), "w"), indent=2)
P
mkptr_static   # the pointer describes the archive as the registry holds it now, its index copies on the old index
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "AC22: when re-copying the pointer leaves nothing to change in the repository the run exits 0 and the archive's pointer is a regular-file copy of the live index" bash -c "test \"\$(cat '$work/rc')\" = 0 && test ! -L '$work/ar/x86_64/APKINDEX.tar.gz' && cmp '$work/ar/x86_64/APKINDEX.tar.gz' '$work/ar/x86_64/index/APKINDEX-$live_sha_x.tar.gz'"
# the recorded index file is checked whatever the pointer is
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
cmp "$work/ar/x86_64/APKINDEX.tar.gz" "$work/ar/x86_64/index/APKINDEX-$live_sha_x.tar.gz"   # the pointer is a copy equal to the record
printf 'garbage' >"$work/ar/x86_64/index/APKINDEX-$live_sha_x.tar.gz"
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "a PLAIN pointer equal to the record with a damaged recorded file index/APKINDEX-<recorded> stops the job (exit 1, names it)" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -Eqi 'recorded|index file .*hash' '$work/log'"
mkrepo; mkdir -p "$work/outside-idx"; mv "$work/ar/x86_64/index" "$work/outside-idx/x" 2>/dev/null; ln -s "$work/outside-idx/x" "$work/ar/x86_64/index" 2>/dev/null || true
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "a symlinked index/ directory is refused on every run (exit 1, names symlink)" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'symlink' '$work/log'"
# the record parser: a duplicated arch line, and a damaged symlink target caught by the every-run check itself
mkrepo; printf 'x86_64 sha256:%s\nx86_64 sha256:%s\naarch64 sha256:%s\n' "$live_sha_x" "$live_sha_x" "$live_sha_a" >"$work/rp/build/locks/archive-index.sha256"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "a record with a DUPLICATED architecture line is refused (exit 2, malformed)" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -qi 'malformed' '$work/log'"

# a plain pointer that is NOT the recorded index while the recorded file index/APKINDEX-<recorded> is fine: the pointer itself is the damage
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
for a in x86_64 aarch64; do rm -f "$work/ar/$a/APKINDEX.tar.gz" "$work/ar/$a/index/APKINDEX-$(shasum -a 256 "$fx/archive/$a/APKINDEX.tar.gz" | cut -d' ' -f1).tar.gz"; cp "$fx/archive/$a/APKINDEX.tar.gz" "$work/ar/$a/APKINDEX.tar.gz"; done   # the OLD signed index with no versioned file: signed, but neither the recorded one nor a stored version
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "a plain pointer that is not the recorded index, with the recorded file intact, stops the job (exit 1, 'plain file')" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'plain file' '$work/log'"

# the record must be exactly what the job writes
for v in crlf nofinalnl; do
  mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  case $v in crlf) python3 - "$work/rp/build/locks/archive-index.sha256" <<'P'
import sys; p = sys.argv[1]; s = open(p).read(); assert s.count("\n") == 2; open(p, "w", newline="").write(s.replace("\n", "\r\n"))
P
  ;; nofinalnl) python3 - "$work/rp/build/locks/archive-index.sha256" <<'P'
import sys; p = sys.argv[1]; open(p, "w").write(open(p).read().rstrip("\n"))
P
  ;; esac
  run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 31" "a record with $v is malformed (exit 2), not silently accepted" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -qi 'malformed' '$work/log'"
done
# a symlinked architecture directory is refused on a run where nothing changed
mkrepo; mv "$work/ar/x86_64" "$work/ar-x86-real"; ln -s "$work/ar-x86-real" "$work/ar/x86_64"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "a symlinked architecture directory is refused on a no-change run (exit 1, names symlink)" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'symlink' '$work/log'"



# ---- ruling (P3 finding 1): after BOTH daily jobs the generator --check stays green, and the template is never touched ----------------------------------------
gcheck() { python3 "$root/bin/gen-recipes.py" --template "$1/build/melange.yaml.tmpl" --regular "$1/build/melange.yaml" --fips "$1/build/melange-fips.yaml" --baselayout-template "$1/build/melange-baselayout.yaml.tmpl" --baselayout "$1/build/melange-baselayout.yaml" --melange-lock "$1/build/locks/melange.lock" --fips-module "$1/build/locks/fips-module.txt" --check; }
tsha() { shasum -a 256 "$1/build/melange.yaml.tmpl" | cut -d' ' -f1; }
mkrepo; tpl_before=$(tsha "$work/rp"); gcheck "$work/rp" >/dev/null 2>&1 || echo "FIXTURE: the fixture repo does not pass the generator check before the job" >&2
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel-new.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 21" "refresh: after a closure change the generator --check passes on the job's output (the job edits the lock; the recipes are the generator's output)" bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -q 'zlib=1.3.2-r0' '$work/rp/build/locks/melange.lock' && grep -q 'zlib=1.3.2-r0' '$work/rp/build/melange.yaml' && grep -q 'zlib=1.3.2-r0' '$work/rp/build/melange-fips.yaml'" && t "rule 21" "...--check passes" gcheck "$work/rp"
t "rule 21" "...the template is byte-for-byte what it was (an automated change never edits the template)" test "$(tsha "$work/rp")" = "$tpl_before"
t "rule 21" "...and the daily PR adds the lock and the two regenerated recipes, never the template" bash -c "$GHPATHS | grep -q 'melange.lock' && $GHPATHS | grep -q 'build/melange.yaml' && ! $GHPATHS | grep -q 'tmpl'"
fr; tpl_before=$(tsha "$work/rp3" 2>/dev/null || shasum -a 256 "$work/rp3/build/melange.yaml.tmpl" | cut -d' ' -f1)
mkdir -p "$work/gr3/lib/fips140"; echo "v1.1.0-deadbeef" >"$work/gr3/lib/fips140/certified.txt"
run_f "$work/gr3"
t "rule 21" "fips-module: after the job the generator --check passes, the data file holds the new module, and the template is unchanged" bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -qx 'v1.1.0-deadbeef' '$work/rp3/build/locks/fips-module.txt' && test \"\$(shasum -a 256 '$work/rp3/build/melange.yaml.tmpl' | cut -d' ' -f1)\" = '$tpl_before'" && t "rule 21" "...--check passes" gcheck "$work/rp3"
t "rule 21" "fips-module: the PR adds the data file and the regenerated FIPS recipe, never the template" bash -c "$GHPATHS3 | grep -q 'fips-module.txt' && $GHPATHS3 | grep -q 'melange-fips.yaml' && ! $GHPATHS3 | grep -q 'tmpl'"

# ---- Codex security-final on P3 (findings 2, 3, 5) ----------------------------------------------------------------------------------------------------------------------
# F2: the archived inputs the COMMITTED locks require are checked before either guard can return success
for state in ahead equal; do
  mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"; reset_repo_keep_archive
  if [ $state = equal ]; then python3 - "$work/ar" "$work/rp/build/locks/archive-index.sha256" <<'P'
import os, sys
ar, rec = sys.argv[1:3]
open(rec, "w").write("".join("%s sha256:%s\n" % (a, __import__("hashlib").sha256(open("%s/%s/APKINDEX.tar.gz" % (ar, a), "rb").read()).hexdigest()) for a in ("x86_64", "aarch64")))
P
  fi
  old=$(ls "$work/ar/x86_64"/tzdata-2026a-r0.apk 2>/dev/null | head -1); [ -n "$old" ] || echo "FIXTURE: no old tzdata in the archive" >&2
  head -c 100 "$old" >"$old.cut"; mv "$old.cut" "$old"
  run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 27" "AC17: the OLD version a waiting upgrade PR leaves behind (tzdata 2026a, named by the committed lock) is damaged ($state): exit 1 naming the file, not 'wait'" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'tzdata-2026a-r0.apk' '$work/log' && ! grep -qi 'earlier pull request' '$work/log'"
done
# F3: pointers and digest-named files are validated whether or not a record exists
mkrepo; rm -f "$work/rp/build/locks/archive-index.sha256"; printf 'garbage' >"$work/ar/x86_64/index/APKINDEX-$(printf 'a%.0s' $(seq 64)).tar.gz" 2>/dev/null || { mkdir -p "$work/ar/x86_64/index"; printf 'garbage' >"$work/ar/x86_64/index/APKINDEX-$(printf 'a%.0s' $(seq 64)).tar.gz"; }
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "a digest-named index file that does not hash to its name stops the job (exit 1, names it) even when NO record exists yet" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'does not hash to its own name' '$work/log'"
mkrepo; rm -f "$work/rp/build/locks/archive-index.sha256"; ln -sfn "index/APKINDEX-$(printf 'b%.0s' $(seq 64)).tar.gz" "$work/ar/x86_64/APKINDEX.tar.gz"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "a pointer that is a symlink stops the job even when NO record exists yet (exit 1, names symlink)" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'symlink' '$work/log'"
# F3: a legacy plain pointer is kept under its digest only if it is a SIGNED index
mkrepo; printf 'not an index at all' >"$work/ar/x86_64/APKINDEX.tar.gz"; printf 'x86_64 sha256:%s\naarch64 sha256:%s\n' "$(shasum -a 256 "$work/ar/x86_64/APKINDEX.tar.gz" | cut -d' ' -f1)" "$(shasum -a 256 "$work/ar/aarch64/APKINDEX.tar.gz" | cut -d' ' -f1)" >"$work/rp/build/locks/archive-index.sha256"
run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "an unsigned/garbage legacy plain pointer is NOT preserved: exit 1 naming the legacy index, no PR" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'legacy' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS'"
# F5: extra gzip members are refused BEFORE they are inflated; the limit is cumulative
python3 - "$work" "$fx" <<'P'
import gzip, io, os, shutil, subprocess, sys, tarfile
w, fx = sys.argv[1:3]
def gz(b):
    o = io.BytesIO()
    with gzip.GzipFile(fileobj=o, mode="wb", mtime=0) as g: g.write(b)
    return o.getvalue()
def tarb(ms):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.GNU_FORMAT) as t:
        for n, d in ms:
            i = tarfile.TarInfo(n); i.size = len(d); i.mtime = 0; t.addfile(i, io.BytesIO(d))
    return b.getvalue()
bomb = gz(b"\0" * (5 << 20))
for name, build in (("many", lambda good: good + bomb * 38), ("cumul", lambda good: gz(tarb([(".SIGN.RSA256.wolfi-signing.rsa.pub", b"\0" * (100 << 20))])) + gz(tarb([("APKINDEX", b"\0" * (100 << 20))])))):
    d = "%s/live-%s" % (w, name); shutil.rmtree(d, ignore_errors=True); shutil.copytree(fx + "/live", d)
    for a in ("x86_64", "aarch64"):
        p = "%s/%s/APKINDEX.tar.gz" % (d, a); open(p, "wb").write(build(open(p, "rb").read()))
P
for v in many cumul; do
  mkrepo; before=$(treehash "$work/ar" "$work/rp")
  run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln.json" STUB_LOCK_FIPS="$work/ln.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$work/live-$v" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  case $v in many) kw='more than two gzip members';; cumul) kw='more than 128 MiB';; esac
  t "rule 32" "refresh: an index of the shape '$v' (40 gzip members / two members inflating to 200 MiB together) is refused naming '$kw', nothing changed" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q '$kw' '$work/log'" && t "rule 32" "...($v): archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
done

# ---- advisor ruling on 9d P3 (Sonnet probes A and B): the closed-rule fixes -----------------------------------------------------------------------------------------
# A (AC17): the committed melange.lock names an archived package no live resolution names any more; damage to it must stop the job even while an upgrade PR waits
mkrepo; cp "$fx/melange.lock" "$work/mel.keep"
python3 - "$work/rp/build/locks/melange.lock" <<'P'
import sys
p = sys.argv[1]; L = [l for l in open(p).read().split("\n") if l]
print(L[:2], file=sys.stderr)
P
oldbb=$(grep '^busybox=' "$work/rp/build/locks/melange.lock" | head -1); [ -n "$oldbb" ] || { echo "FIXTURE: melange.lock has no busybox" >&2; }
bbv=${oldbb#busybox=}
# the live melange resolution moves busybox to 9.9.9-r0: a copy of the live melange lock with that version, and the new apk in the live archive/fetch dir
python3 - "$fx/live-mel.lock.json" "$work/live-mel-moved.json" "$bbv" <<'P'
import json, sys
d = json.load(open(sys.argv[1]))
for e in d["contents"]["packages"]:
    if e["name"] == "busybox": e["version"] = "9.9.9-r0"
json.dump(d, open(sys.argv[2], "w"))
P
for dmg in truncate flip delete swapdata trailer; do
  mkrepo; wbm=; mkdir -p "$work/ar"; f="$work/ar/x86_64/busybox-$bbv.apk"; [ -f "$f" ] || echo "FIXTURE: no archived busybox-$bbv.apk" >&2
  case $dmg in trailer) head -c "$(( $(wc -c <"$f") - 8 ))" "$f" >"$f.cut"; mv "$f.cut" "$f";; truncate) head -c 100 "$f" >"$f.cut"; mv "$f.cut" "$f";; flip) python3 - "$f" <<'P'
import sys
p = sys.argv[1]; b = bytearray(open(p, "rb").read()); b[len(b)//2] ^= 0xFF; open(p, "wb").write(bytes(b))
P
  ;; delete) rm -f "$f";; swapdata) python3 - "$f" <<'SWAP'
import gzip, sys, zlib
p = sys.argv[1]; raw = open(p, "rb").read(); parts = []; rest = raw
while rest:
    d = zlib.decompressobj(31); d.decompress(rest); used = len(rest) - len(d.unused_data); parts.append(rest[:used]); rest = d.unused_data
parts[-1] = gzip.compress(b"a different data stream", mtime=0)
open(p, "wb").write(b"".join(parts))
SWAP
  ;; esac
  run_r "${rfn[@]}" STUB_LOCK_MEL="$work/live-mel-moved.json" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "rule 27" "AC17 probe A ($dmg): the archived busybox-$bbv.apk named only by the committed melange.lock is damaged while an upgrade PR waits: exit 1 (checksum mismatch / a human must look), not 'still open'" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -Eqi 'checksum mismatch|a human must look' '$work/log' && ! grep -qi 'still open' '$work/log'"
done
# ---- REQ-REFRESH-001-AC32: the first fill (advisor reading Oct 16): an archive that holds only the pinned key, and no build/archive.json on main --------------------------
# The committed locks may name versions the live resolution has moved past; with an empty archive they can never already be there, so the job fetches those Wolfi still
# serves and verifies each (a locked one against its lock checksums; a melange.lock one, which has no checksums, against the signed live index) before archiving it.
ffl="$work/ff-live"; rm -rf "$ffl"; mkdir -p "$ffl/dl"; cp "$fx/archive/go/"*.tar.gz "$ffl/dl/"
mkrepo; cp "$fx/melange.lock" "$work/mel.keep"
oldbb=$(grep '^busybox=' "$work/rp/build/locks/melange.lock" | head -1); ffbv=${oldbb#busybox=}
python3 - "$fx/live-mel.lock.json" "$work/ff-mel-moved.json" "$ffbv" <<'P'
import json, sys
d = json.load(open(sys.argv[1]))
for e in d["contents"]["packages"]:
    if e["name"] == "busybox": e["version"] = "9.9.9-r0"
json.dump(d, open(sys.argv[2], "w"))
P
python3 - "$fx" "$ffl" "$work" "$ffbv" <<'P'
import gzip, io, json, os, shutil, subprocess, sys, tarfile
fx, ffl, work, bbv = sys.argv[1:5]
def run(*a): return subprocess.run(a, check=True, capture_output=True).stdout
def gz(b):
    o = io.BytesIO()
    with gzip.GzipFile(fileobj=o, mode="wb", mtime=0) as g: g.write(b)
    return o.getvalue()
def tarb(members):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.GNU_FORMAT) as t:
        for n, d in members:
            i = tarfile.TarInfo(n); i.size = len(d); i.mtime = 0; t.addfile(i, io.BytesIO(d))
    return b.getvalue()
def signed_index(path, text):
    idx = gz(tarb([("APKINDEX", text), ("DESCRIPTION", b"fixture")]))
    open(path + ".idx", "wb").write(idx)
    sig = run("openssl", "dgst", "-sha256", "-sign", fx + "/idxkey.pem", path + ".idx")
    os.remove(path + ".idx")
    open(path, "wb").write(gz(tarb([(".SIGN.RSA256.wolfi-signing.rsa.pub", sig)])) + idx)
moved = json.load(open(work + "/ff-mel-moved.json"))
for a in ("x86_64", "aarch64"):
    os.makedirs("%s/%s" % (ffl, a))
    for src in (fx + "/live/" + a, fx + "/envrepo/" + a, fx + "/archive/" + a):
        for f in os.listdir(src):
            if f.endswith(".apk") and not os.path.exists("%s/%s/%s" % (ffl, a, f)):
                shutil.copy("%s/%s" % (src, f), "%s/%s/%s" % (ffl, a, f))
    old = "%s/envrepo/%s/busybox-%s.apk" % (fx, a, bbv)
    if os.path.exists(old):
        shutil.copy(old, "%s/%s/busybox-%s.apk" % (ffl, a, bbv))
        shutil.copy(old, "%s/%s/busybox-9.9.9-r0.apk" % (ffl, a))   # the moved live version carries the old bytes
    oldtz = "%s/archive/%s/tzdata-2026a-r0.apk" % (fx, a)
    if os.path.exists(oldtz):
        shutil.copy(oldtz, "%s/%s/tzdata-2026a-r0.apk" % (ffl, a))
    text = open("%s/itext-%s" % (fx, a), "rb").read().decode()
    extra = "".join("C:%s\nP:%s\nV:%s\n\n" % (e["checksum"], e["name"], e["version"]) for e in moved["contents"]["packages"] if e["architecture"] == a and e["name"] == "busybox")
    signed_index("%s/%s/APKINDEX.tar.gz" % (ffl, a), (text.rstrip("\n") + "\n\n" + extra).encode())
    noold = "\n\n".join(st for st in text.split("\n\n") if not {"P:busybox", "V:" + bbv} <= set(st.split("\n")))
    signed_index("%s/%s/APKINDEX-noold.tar.gz" % (ffl, a), (noold.rstrip("\n") + "\n\n" + extra).encode())
    def wrongc(st):   # the stanza of the old busybox lists another package checksum; the package itself stays whole and well-formed
        L_ = st.split("\n")
        return "\n".join(("C:Q1" + "A" * 27) if l_.startswith("C:") else l_ for l_ in L_) if {"P:busybox", "V:" + bbv} <= set(L_) else st
    signed_index("%s/%s/APKINDEX-wrongc.tar.gz" % (ffl, a), ("\n\n".join(wrongc(st) for st in text.split("\n\n")).rstrip("\n") + "\n\n" + extra).encode())
    noprod = "\n\n".join(st for st in text.split("\n\n") if not {"P:tzdata", "V:2026a-r0"} <= set(st.split("\n")))
    signed_index("%s/%s/APKINDEX-noprod.tar.gz" % (ffl, a), noprod.encode())
P
ffrun() {   # $1 = live fetch dir; the live melange resolution has moved busybox on, the production lock is unchanged
  run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$work/ff-mel-moved.json" STUB_CURL_DIR="$1" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"; }
ffprod() {   # the live production and FIPS locks have moved tzdata on (2026a to 2026b)
  run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-new.lock.json" STUB_LOCK_FIPS="$fx/live-new.lock.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$1" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"; }
ffempty() { mkrepo; /bin/rm -f "$work/rp/build/locks/archive-index.sha256" "$work/rp/build/archive.json"; /bin/rm -rf "$work/ar"; }   # no pointer: the script seeds the archive itself, the registry is not asked
ffempty; ffrun "$ffl"
t "AC32" "first fill: an archive with only the key, no build/archive.json, a committed melange.lock version the live resolution moved past, still served and listed in the signed live index: exit 0 and the old version is archived, byte for byte" bash -c "test \"\$(cat '$work/rc')\" = 0 && test -f '$work/ar/x86_64/busybox-$ffbv.apk' && cmp -s '$work/ar/x86_64/busybox-$ffbv.apk' '$ffl/x86_64/busybox-$ffbv.apk'"
t "AC32" "first fill: the old version was fetched (its package file name is in the fetch log)" bash -c "grep -q 'busybox-$ffbv.apk' '$CALLS'"
ffempty; mkptr_static; mkdir -p "$work/ar/keys"; cp "$fx/archive/keys/wolfi-signing.rsa.pub" "$work/ar/keys/"; ffrun "$ffl"
t "AC32" "first fill mutant: a build/archive.json in the repository never takes the first-fill path (the archive is pulled, it holds only the key): exit 1, the old version is not fetched" bash -c "test \"\$(cat '$work/rc')\" = 1 && ! grep -q 'busybox-$ffbv.apk' '$CALLS'"
rm -rf "$work/ff-bad"; cp -R "$ffl" "$work/ff-bad"; python3 "$work/lib.py" tamper "$work/ff-bad/x86_64/busybox-$ffbv.apk"
ffempty; ffrun "$work/ff-bad"
t "AC32" "first fill mutant: a damaged old melange.lock package (a flipped byte) is refused: exit 1 naming busybox, no package archived" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'busybox' '$work/log' && grep -Eqi 'checksum|mismatch|differ|incorrect' '$work/log' && ! ls '$work/ar'/x86_64/*.apk >/dev/null 2>&1"
rm -rf "$work/ff-wrongc"; cp -R "$ffl" "$work/ff-wrongc"; for a_ in x86_64 aarch64; do cp "$ffl/$a_/APKINDEX-wrongc.tar.gz" "$work/ff-wrongc/$a_/APKINDEX.tar.gz"; done
ffempty; ff_before=$(treehash "$work/ar" "$work/rp"); ffrun "$work/ff-wrongc"; ff_after=$(treehash "$work/ar" "$work/rp")
t "AC32" "first fill mutant: a WELL-FORMED old melange.lock package whose identity checksum differs from the one the signed live index lists is refused by the index comparison itself: exit 1, the identity-mismatch message, the archive and the repository unchanged" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'does not have the package checksum the signed live index lists' '$work/log' && test '$ff_before' = '$ff_after'"
rm -rf "$work/ff-noidx"; cp -R "$ffl" "$work/ff-noidx"; for a_ in x86_64 aarch64; do cp "$ffl/$a_/APKINDEX-noold.tar.gz" "$work/ff-noidx/$a_/APKINDEX.tar.gz"; done
ffempty; ffrun "$work/ff-noidx"
t "AC32" "first fill mutant: the old melange.lock version has no entry in the signed live index: exit 1 naming busybox and the index, no package archived" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'busybox' '$work/log' && grep -Eqi 'index' '$work/log' && ! ls '$work/ar'/x86_64/*.apk >/dev/null 2>&1"
rm -rf "$work/ff-gone"; cp -R "$ffl" "$work/ff-gone"; /bin/rm -f "$work/ff-gone"/*/busybox-$ffbv.apk
ffempty; ffrun "$work/ff-gone"
t "AC32" "first fill mutant: the old version is no longer served: exit 1 naming busybox, no package archived" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'busybox' '$work/log' && ! ls '$work/ar'/x86_64/*.apk >/dev/null 2>&1"
ffempty; ffprod "$ffl"
t "AC32" "first fill: a version named by the committed production lock that the live resolution moved past (tzdata 2026a) is fetched and checked against the lock: exit 0, archived" bash -c "test \"\$(cat '$work/rc')\" = 0 && test -f '$work/ar/x86_64/tzdata-2026a-r0.apk' && cmp -s '$work/ar/x86_64/tzdata-2026a-r0.apk' '$ffl/x86_64/tzdata-2026a-r0.apk'"
rm -rf "$work/ff-badprod"; cp -R "$ffl" "$work/ff-badprod"; python3 "$work/lib.py" tamper "$work/ff-badprod/x86_64/tzdata-2026a-r0.apk"
ffempty; ffprod "$work/ff-badprod"
t "AC32" "first fill mutant: the committed production lock version fails its lock checksum: exit 1 naming tzdata, no package archived" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'tzdata' '$work/log' && grep -Eqi 'checksum|mismatch' '$work/log' && ! ls '$work/ar'/x86_64/*.apk >/dev/null 2>&1"
rm -rf "$work/ff-noprod"; cp -R "$ffl" "$work/ff-noprod"; for a_ in x86_64 aarch64; do cp "$ffl/$a_/APKINDEX-noprod.tar.gz" "$work/ff-noprod/$a_/APKINDEX.tar.gz"; done
ffempty; ff_before=$(treehash "$work/ar" "$work/rp"); ffprod "$work/ff-noprod"; ff_after=$(treehash "$work/ar" "$work/rp")
t "AC32" "first fill mutant: a committed production lock version (tzdata 2026a) that the signed live index does not list is refused although its lock checksums hold: exit 1 naming tzdata and the index, the archive and the repository unchanged" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'tzdata' '$work/log' && grep -qi 'index' '$work/log' && test '$ff_before' = '$ff_after'"
ffempty; python3 - "$work/rp/build/locks/apko.base.lock.json" <<'P'
import json, sys
d = json.load(open(sys.argv[1]))
d["contents"]["packages"] = [e for e in d["contents"]["packages"] if e["name"] != "tzdata"]   # the version is now named by the committed FIPS lock only
json.dump(d, open(sys.argv[1], "w"), indent=2)
P
ffprod "$ffl"
t "AC32" "first fill: a version named by the committed FIPS lock only (tzdata 2026a) is fetched and checked against that lock: exit 0, archived" bash -c "test \"\$(cat '$work/rc')\" = 0 && test -f '$work/ar/x86_64/tzdata-2026a-r0.apk'"
# the gate is exact: a FIFO, a socket, an empty extra directory, a symlinked archive directory and a symlinked keys directory are not the key-only state
# AC32: the first-fill state is decided before the recorded archive index is looked for: the committed record may be present (the archive holds no index to check it against)
ffrec() { printf 'x86_64 sha256:%s\naarch64 sha256:%s\n' "$(printf 'a%.0s' $(seq 64))" "$(printf 'b%.0s' $(seq 64))" >"$work/rp/build/locks/archive-index.sha256"; }
ffempty; ffrec; ffrun "$ffl"
t "AC32" "first fill with the committed archive-index.sha256 record present (no build/archive.json): exit 0 and the old version is archived, byte for byte" bash -c "test \"\$(cat '$work/rc')\" = 0 && test -f '$work/ar/x86_64/busybox-$ffbv.apk' && cmp -s '$work/ar/x86_64/busybox-$ffbv.apk' '$ffl/x86_64/busybox-$ffbv.apk'"
# AC32 + AC33 together, the first fill that also lacks the Go tarballs: the archive holds only the pinned key, the
# repository has no build/archive.json and no archive-index record, the committed locks equal live Wolfi (melange.lock
# current) and the committed recipes pin Go tarballs the archive lacks. The run must ask for the Go downloads (not
# fail with exit 1), end 0 once they are supplied, and store everything.
ffgo_run() {   # $1 = the fetch directory
  ffempty; /bin/rm -f "$work/rp/build/locks/archive-index.sha256"
  run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" \
    STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$1" \
    "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"; }
ffgo_run "$ffl"
ffgo_fetched=1
for f_ in $(cd "$fx/archive/go" && ls *.tar.gz); do
  grep -q "go.dev/dl/$f_" "$CALLS" || ffgo_fetched=0
  cmp -s "$work/ar/go/$f_" "$fx/archive/go/$f_" || ffgo_fetched=0
done
ffgo_idx=1; for a_ in x86_64 aarch64; do ls "$work/ar/$a_/index/"APKINDEX-*.tar.gz >/dev/null 2>&1 || ffgo_idx=0; done
t "AC32" "first fill, Go tarballs missing from the archive: no exit 1, ends 0 once the Go downloads are supplied" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && ! grep -q 'could not' '$work/log'"
t "AC32" "first fill, Go tarballs missing: the run asked for each Go download and stored it, byte for byte" \
  bash -c "test $ffgo_fetched = 1 && grep -q 'fetching the Go toolchain' '$work/log'"
t "AC32" "first fill, Go tarballs missing: the changed files name build/archive.json" \
  bash -c "$GHPATHS | grep -q '^build/archive.json\$'"
t "AC32" "first fill, Go tarballs missing: the signed indexes are stored, the archive verifies" \
  bash -c "test $ffgo_idx = 1 && python3 '$AV' verify --pointer '$work/rp/build/archive.json' --dir '$work/ar' \
    --pushed-digest '$DIGEST_X'"
rm -rf "$work/ff-nogo"; cp -R "$ffl" "$work/ff-nogo"; /bin/rm -f "$work/ff-nogo"/dl/*.tar.gz
ffgo_run "$work/ff-nogo"
t "AC32" "first fill, Go tarballs missing and not served: exit 1 naming the Go download, and no pointer is created" \
  bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'could not download a Go toolchain' '$work/log' && \
    test ! -e '$work/rp/build/archive.json'"
# the mode check-paths is gone: running it is refused, and neither script names it
t "AC32" "refresh.py has no check-paths mode: it is refused (non-zero) and neither script names it" \
  bash -c "python3 -I -B '$RFPY_PROD' check-paths '$work/rp' '$work/ar' '$work/rfx' >/dev/null 2>&1; \
    test \$? -ne 0 && ! grep -q 'check-paths' '$RFPY_PROD' '$RF_PROD'"
# ---- REQ-REFRESH-001-AC33: the Go toolchain tarballs the committed recipes pin are kept in the archive (rule 12; advisor reading Oct 16, release review R1) -----------------------
# The recipes (build/melange.yaml, build/melange-fips.yaml) pin each Go tarball by its go.dev file name and sha256; build-apk.sh requires archive/go/<file> and checks the same
# sha256. The refresh job stores a missing one only after the sha256 it fetched equals the pin; a present one must equal the pin; old files are never removed.
gofx="$work/go-live"; rm -rf "$gofx"; mkdir -p "$gofx/dl"
cp "$fx/archive/go/"*.tar.gz "$gofx/dl/"
for a_ in x86_64 aarch64; do mkdir -p "$gofx/$a_"; cp "$fx/live/$a_/APKINDEX.tar.gz" "$gofx/$a_/"; done   # the run also fetches and checks the live index
gofiles=$(cd "$fx/archive/go" && ls *.tar.gz)
gorun() {   # $1 = the fetch directory (its dl/ holds the go.dev files); the live resolution equals the committed locks, so nothing but the Go files can change
  run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$1" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"; }
gorepo() {   # the repository as main holds it (a pointer exists), the archive without its go/ directory
  mkrepo; printf '{"schema":1,"artifact":"ghcr.io/fosterstack/cache-archive@sha256:%s","files":[{"name":"keys/wolfi-signing.rsa.pub","sha256":"%s"}]}\n' "$(printf 'a%.0s' $(seq 64))" "$(printf 'b%.0s' $(seq 64))" >"$work/rp/build/archive.json"
  /bin/rm -rf "$work/ar/go"; }
gorepo; ff_go_before=$(treehash "$work/rp"); gorun "$gofx"
go_same=1; for f_ in $gofiles; do cmp -s "$work/ar/go/$f_" "$gofx/dl/$f_" || go_same=0; done
t "AC33" "Go archive: a recipe-pinned Go tarball that the archive lacks is fetched, checked against the recipe's sha256 and stored: exit 0, both files archived byte for byte" bash -c "test \"\$(cat '$work/rc')\" = 0 && test $go_same = 1"
t "AC33" "Go archive: the fetch names the go.dev file and the pointer moves even though no other file changed (the stored archive verifies against the new pointer)" bash -c "grep -q 'go.dev/dl/go1.27.2' '$CALLS' && python3 '$AV' verify --pointer '$work/rp/build/archive.json' --dir '$work/ar' --pushed-digest '$DIGEST_X'"
gorepo; : >"$work/curllog"
run_r env PATH="$work/pyshim:$stubs2:$stubs:$PATH" PYLOG="$work/pylog" CURLLOG="$work/curllog" \
  STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" \
  STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$gofx" \
  "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
for f_ in $gofiles; do
  want_go="^python3 $CURLFL 268435456 --max-time 900 $CURLTL [^ ]+/dl/go/$f_ https://go\.dev/dl/$f_\$"
  t "AC33" \
    "Go archive: refresh.py downloads $f_ from go.dev (max 268435456 bytes, 900 s) to TMP/dl/go/; refresh.sh says so" \
    bash -c "grep -Eq '$want_go' '$work/curllog' \
      && grep -q 'refresh.sh: fetching the Go toolchain $f_' '$work/log'"
done
gorepo; gorun "$work/no-such-dir"
t "AC33" "Go archive: a tarball that is not served stops the job (exit 1) naming the file, nothing stored" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'go1.27.2' '$work/log' && ! test -d '$work/ar/go'"
rm -rf "$work/go-bad"; mkdir -p "$work/go-bad/dl"; for f in $gofiles; do printf 'not the pinned bytes' >"$work/go-bad/dl/$f"; done
gorepo; gorun "$work/go-bad"
t "AC33" "Go archive: a fetched tarball whose sha256 differs from the recipe's pin stops the job (exit 1, names the file and the checksum), nothing stored" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'sha256' '$work/log' && grep -q 'go1.27.2' '$work/log' && ! test -d '$work/ar/go'"
mkrepo; for f in $gofiles; do printf 'damaged' >"$work/ar/go/$f"; done; gorun "$gofx"
t "AC33" \
  "Go archive: an archived tarball whose sha256 is not the pin stops the job (exit 1), names the file and says to \
delete it, and no tarball is fetched" \
  bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'go1.27.2' '$work/log' && grep -qi 'delete' '$work/log' && \
    ! grep -q 'go.dev/dl/go' '$CALLS'"
mkrepo; gtree_before=$(treehash "$work/ar" "$work/rp"); gorun "$gofx"; gtree_after=$(treehash "$work/ar" "$work/rp")
t "AC33" \
  "Go archive: with every pinned tarball archived and correct, nothing but the list is fetched from go.dev and no \
pull request is opened (exit 0)" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && ! grep -q 'go.dev/dl/go' '$CALLS' && \
    ! grep -q '^archive-push.sh ' '$CALLS'"
t "AC33" "Go archive: the archive and the repository are byte for byte unchanged after a run that has nothing to add" test "$gtree_before" = "$gtree_after"
mkrepo; printf 'older' >"$work/ar/go/go1.26.0.linux-amd64.tar.gz"; gorun "$gofx"
t "AC33" "Go archive: an older Go tarball that no recipe pins any more is kept, untouched" bash -c "test \"\$(cat '$work/rc')\" = 0 && test \"\$(cat '$work/ar/go/go1.26.0.linux-amd64.tar.gz')\" = older"
gorepo; ( cd "$work/rp" && python3 - <<'P'
import re
p = "build/melange.yaml"; s = open(p).read()
s2 = re.sub(r"https://go\.dev/dl/(go[0-9.]+\.linux-amd64\.tar\.gz)", r"https://evil.example/dl/\1", s, count=1); assert s2 != s
open(p, "w").write(s2)
P
); gorun "$gofx"
t "AC33" "Go archive: a recipe fetch that is not https://go.dev/dl/<go file> is refused (exit non-zero), nothing is fetched from there" bash -c "test \"\$(cat '$work/rc')\" != 0 && ! grep -q 'evil.example' '$CALLS' && ! test -d '$work/ar/go'"
gorepo; ( cd "$work/rp" && python3 - <<'P'
import re
p = "build/melange.yaml"; s = open(p).read()
s2 = re.sub(r"expected-sha256: [0-9a-f]{64}", "expected-sha256: nothex", s, count=1); assert s2 != s
open(p, "w").write(s2)
P
); gorun "$gofx"
t "AC33" \
  "Go archive: a recipe whose Go fetch has no valid sha256 pin stops the job (exit 2, names the recipe), no tarball \
fetched" \
  bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -q 'melange.yaml' '$work/log' && ! grep -q 'go.dev/dl/go' '$CALLS'"
gorepo; ( cd "$work/rp" && python3 - <<'P'
import re
p = "build/melange-fips.yaml"; s = open(p).read()
s2 = re.sub(r"expected-sha256: [0-9a-f]{64}", "expected-sha256: " + "a" * 64, s, count=1); assert s2 != s
open(p, "w").write(s2)
P
); gorun "$gofx"
t "AC33" \
  "Go archive: the two recipes pinning the same file with two different sha256 values stop the job (exit 1, names the \
file), no tarball fetched" \
  bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'go1.27.2' '$work/log' && ! grep -q 'go.dev/dl/go' '$CALLS'"
gorepo; ln -s "$work/no-such-go-target" "$work/ar/go"; gorun "$gofx"
t "AC33" "Go archive: a go entry that is a symlink stops the job (exit 1)" bash -c "test \"\$(cat '$work/rc')\" = 1"
# ---- REQ-REFRESH-001-AC46: the Go of go.mod's line is archived ahead of need, from go.dev's list of releases ----
# The newest stable release of go.mod's line (1.27 for go 1.27.5) is archived under go/ even when no recipe pins it.
gl() {
  local n=$1; shift
  rm -rf "$work/gl-$n"; mkdir -p "$work/gl-$n"
  python3 "$work/golist.py" "$work/gl-$n/list.json" "$work/gl-$n/dl" "$fx/archive/go" "$@"
  for a_ in x86_64 aarch64; do mkdir -p "$work/gl-$n/$a_"; cp "$fx/live/$a_/APKINDEX.tar.gz" "$work/gl-$n/$a_/"; done
}   # the run also fetches and checks the live index
glrun() {   # glrun NAME [LIST]: a run served case NAME's tarballs and, as go.dev's list, LIST (default: the case's own)
  run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" \
    STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$work/gl-$1" \
    STUB_GOLIST="${2:-$work/gl-$1/list.json}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
}
N3a=go1.27.3.linux-amd64.tar.gz; N3b=go1.27.3.linux-arm64.tar.gz
gl a go1.28.0 go1.27.4rc1:u go1.26.9 go1.27.3 go1.27.2 go1.27.1
gorepo; glrun a
a_same=1; for f_ in $N3a $N3b; do cmp -s "$work/ar/go/$f_" "$work/gl-a/dl/$f_" || a_same=0; done
t "AC46" \
  "Go ahead: the newest stable 1.27 release, pinned by no recipe and not archived, is fetched and stored under go/ \
for both chips, byte for byte (exit 0)" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && test $a_same = 1"
t "AC46" \
  "Go ahead: both tarballs are fetched from go.dev by file name, once the list is read" \
  bash -c "grep -q 'go.dev/dl/?mode=json&include=all' '$CALLS' && grep -q 'go.dev/dl/$N3a' '$CALLS' && \
    grep -q 'go.dev/dl/$N3b' '$CALLS'"
t "AC46" \
  "Go ahead: build/archive.json moves and the stored archive verifies against it" \
  bash -c "$GHPATHS | grep -q '^build/archive.json\$' && \
    python3 '$AV' verify --pointer '$work/rp/build/archive.json' --dir '$work/ar' --pushed-digest '$DIGEST_X'"
t "AC46" \
  "Go ahead: the pull request summary lists both new tarballs" \
  bash -c "grep -q '$N3a' '$work/summary.md' && grep -q '$N3b' '$work/summary.md'"
t "AC46" \
  "Go ahead: a recipe-pinned tarball (go1.27.2) is still archived beside them" \
  bash -c "test -f '$work/ar/go/go1.27.2.linux-amd64.tar.gz' && test -f '$work/ar/go/go1.27.2.linux-arm64.tar.gz'"
t "AC46" \
  "Go ahead: an unstable release (rc) of the line, ahead in the list, is not chosen, fetched or stored" \
  bash -c "! ls '$work/ar/go' | grep -q 'rc' && ! grep -q 'go1.27.4rc1' '$CALLS'"
t "AC46" \
  "Go ahead: a release of another line (1.28, 1.26) is not chosen, fetched or stored" \
  bash -c "! ls '$work/ar/go' | grep -Eq 'go1\.(28|26)' && ! grep -Eq 'go.dev/dl/go1\.(28|26)' '$CALLS'"
t "AC46" \
  "Go ahead: an older release of the line that nothing pins (go1.27.1) is not fetched or stored" \
  bash -c "! ls '$work/ar/go' | grep -q 'go1.27.1' && ! grep -q 'go.dev/dl/go1.27.1' '$CALLS'"
t "AC46" \
  "Go ahead: only the linux amd64 and arm64 archives are stored (no source, windows or armv6l file)" \
  bash -c "test \"\$(ls '$work/ar/go' | wc -l | tr -d ' ')\" = 4"
# go.mod names the line
gorepo; printf 'module example.com/fixture\n\ngo 1.26.4\n' >"$work/rp/go.mod"; glrun a
t "AC46" \
  "Go ahead: the line is go.mod's: for go 1.26.4 the newest stable 1.26 release is archived and 1.27.3 is not" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && test -f '$work/ar/go/go1.26.9.linux-amd64.tar.gz' && \
    test -f '$work/ar/go/go1.26.9.linux-arm64.tar.gz' && ! test -e '$work/ar/go/$N3a'"
mkrepo; gorepo; printf 'module example.com/fixture\n\ngo 1.27.5 // note\n' >"$work/rp/go.mod"; glrun a
t "AC46" \
  "Go ahead: a trailing // comment on the go directive is ignored: for go 1.27.5 // note the newest stable 1.27 \
release is archived (exit 0)" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && test -f '$work/ar/go/$N3a' && test -f '$work/ar/go/$N3b'"
# already archived and equal: not fetched again
mkrepo
cp "$work/gl-a/dl/$N3a" "$work/gl-a/dl/$N3b" "$work/ar/go/"
printf 'older' >"$work/ar/go/go1.26.0.linux-amd64.tar.gz"
mkptr_static
b_before=$(treehash "$work/ar" "$work/rp")
glrun a
b_after=$(treehash "$work/ar" "$work/rp")
t "AC46" \
  "Go ahead: with every tarball already archived and equal, only the list is fetched from go.dev and nothing is \
stored (exit 0)" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -q 'go.dev/dl/?mode=json' '$CALLS' && \
    ! grep -q 'go.dev/dl/go' '$CALLS' && ! grep -q '^archive-push.sh ' '$CALLS'"
t "AC46" \
  "Go ahead: the archive and the repository are byte for byte unchanged after that run, an older tarball no longer \
needed included" \
  test "$b_before" = "$b_after"
# archived but damaged
mkrepo
cp "$work/gl-a/dl/$N3a" "$work/gl-a/dl/$N3b" "$work/ar/go/"
printf 'damaged' >"$work/ar/go/$N3b"
c_before=$(treehash "$work/ar" "$work/rp")
glrun a
c_after=$(treehash "$work/ar" "$work/rp")
t "AC46" \
  "Go ahead: an archived tarball whose sha256 is not the list's stops the job (exit 1), names the file, says to \
delete it" \
  bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q '$N3b' '$work/log' && grep -qi 'delete' '$work/log'"
t "AC46" \
  "Go ahead: ...and nothing is fetched from go.dev but the list, and nothing is changed" \
  bash -c "! grep -q 'go.dev/dl/go' '$CALLS' && test $c_before = $c_after"
# a tarball that does not match the list
gl d go1.27.3:badsha go1.27.2
gorepo
d_before=$(treehash "$work/ar" "$work/rp")
glrun d
d_after=$(treehash "$work/ar" "$work/rp")
t "AC46" \
  "Go ahead: a fetched tarball whose sha256 differs from the list's stops the job (exit 1, names the file and \
sha256), nothing stored" \
  bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'go1.27.3' '$work/log' && grep -qi 'sha256' '$work/log' && \
    ! test -d '$work/ar/go' && ! grep -q '^archive-push.sh ' '$CALLS' && test $d_before = $d_after"
# the list
gorepo
e_before=$(treehash "$work/ar" "$work/rp")
glrun a "$work/no-such-list.json"
e_after=$(treehash "$work/ar" "$work/rp")
t "AC46" \
  "Go ahead: a list that is not served stops the job (non-zero), nothing stored, nothing changed" \
  bash -c "test \"\$(cat '$work/rc')\" != 0 && ! test -d '$work/ar/go' && ! grep -q '^archive-push.sh ' '$CALLS' && \
    test $e_before = $e_after"
printf 'not json{' >"$work/gl-bad1.json"
printf '{"version":"go1.27.3","stable":true}' >"$work/gl-bad2.json"
printf '[]' >"$work/gl-bad3.json"
for n_ in 1 2 3; do gorepo; glrun a "$work/gl-bad$n_.json"
  t "AC46" \
    "Go ahead: a list that cannot be read as releases (case $n_: not JSON, an object, an empty array) stops the job \
(non-zero), nothing stored" \
    bash -c "test \"\$(cat '$work/rc')\" != 0 && ! test -d '$work/ar/go' && ! grep -q '^archive-push.sh ' '$CALLS'"
done
gl g go1.28rc1:u go1.27.3rc1:u go1.26.9 go1.27.2:u; gorepo; glrun g
t "AC46" \
  "Go ahead: a line with no stable release in the list (only rc and other lines) stops the job (exit 1 or 2), names \
the line, nothing stored" \
  bash -c "test \"\$(cat '$work/rc')\" -ge 1 && test \"\$(cat '$work/rc')\" -le 2 && grep -q '1.27' '$work/log' && \
    ! test -d '$work/ar/go' && ! grep -q '^archive-push.sh ' '$CALLS'"
for miss_ in noarm64 noamd64; do gl h-$miss_ go1.27.3:$miss_ go1.27.2; gorepo; glrun h-$miss_
  t "AC46" \
    "Go ahead: a newest release without a linux ${miss_#no} archive ($miss_) stops the job (exit 1 or 2) naming it, \
with no fall back to an older release, nothing stored" \
    bash -c "test \"\$(cat '$work/rc')\" -ge 1 && test \"\$(cat '$work/rc')\" -le 2 && \
      grep -q 'go1.27.3' '$work/log' && ! test -d '$work/ar/go' && ! grep -q '^archive-push.sh ' '$CALLS'"
done
gorepo
printf 'module example.com/fixture\n' >"$work/rp/go.mod"
g_before=$(treehash "$work/ar" "$work/rp")
glrun a
g_after=$(treehash "$work/ar" "$work/rp")
t "AC46" \
  "Go ahead: a go.mod without a go directive stops the job (exit 2), nothing fetched but at most the list, nothing \
stored" \
  bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -q 'go.mod' '$work/log' && ! grep -q 'go.dev/dl/go' '$CALLS' && \
    ! test -d '$work/ar/go' && test $g_before = $g_after"
# the list is fetched with the same curl form as the tarballs
gorepo; : >"$work/pylog"; : >"$work/curllog"
run_r env PATH="$work/pyshim:$stubs2:$stubs:$PATH" PYLOG="$work/pylog" CURLLOG="$work/curllog" \
  STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" \
  STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$work/gl-a" \
  STUB_GOLIST="$work/gl-a/list.json" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC46" \
  "Go ahead: refresh.py fetches the list over HTTPS only, size- and time-capped, to TMP, like every other download" \
  bash -c "grep -Eq \
    '^python3 $CURLFL [0-9]+ --max-time [0-9]+ $CURLTL [^ ]+ https://go\.dev/dl/\?mode=json&include=all\$' \
    '$work/curllog'"
# ---- round 1 of the second review (both seats named these; the fixes are tests-first) ----------------------------------------------------------
# AC21: locks that disagree ONLY in the package identity checksum or the signature checksum are refused like a data-checksum disagreement
for fld in identity signature; do
python3 - "$work/ln.json" "$work/ln-$fld.json" "$fld" <<'P'
import json, sys
d = json.load(open(sys.argv[1]))
for e in d["contents"]["packages"]:
    if e["name"] == "tzdata" and e["architecture"] == "x86_64":
        if sys.argv[3] == "identity": e["checksum"] = "Q1" + "A" * 27
        else: e["signature"] = {"range": e.get("signature", {}).get("range", ""), "checksum": "sha1-" + "A" * 27}
json.dump(d, open(sys.argv[2], "w"))
P
mkrepo; before=$(treehash "$work/ar" "$work/rp")
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$work/ln.json" STUB_LOCK_FIPS="$work/ln-$fld.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 48" "AC21: production and FIPS locks that differ only in the $fld checksum of one package are refused (exit 1, 'disagree'), nothing changed" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'disagree' '$work/log' && test \"\$(cat '$work/rc')\" = 1"
t "rule 48" "AC21: ...$fld checksum disagreement: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
done
# AC18: the melange lock already holds the live resolution but the recipes are stale (a run was interrupted between the two writes): the next run regenerates them
mkrepo
python3 - "$work/rp/build/locks/melange.lock" "$fx/live-mel-new.lock.json" <<'P'
import json, sys
live = json.load(open(sys.argv[2]))["contents"]["packages"]
names = {e["name"]: e["version"] for e in live if e["architecture"] == "x86_64"}
assert names.get("zlib") == "1.3.2-r0", names.get("zlib")
open(sys.argv[1], "w").write("".join("%s=%s\n" % kv for kv in sorted(names.items())))   # the lock is exactly the live resolution; the recipes were not regenerated
P
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel-new.lock.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 21" "AC18: a lock that is already current with recipes that are not (an interrupted run) is repaired by the next run: exit 0 and the recipes carry zlib=1.3.2-r0" bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -q 'zlib=1.3.2-r0' '$work/rp/build/melange.yaml' && grep -q 'zlib=1.3.2-r0' '$work/rp/build/melange-fips.yaml'"
t "rule 21" "AC18: ...after the repair the generator --check passes" gcheck "$work/rp"
# AC23 (rule 4): no utility is called by bare name anywhere in the script (rm, mkdir, dirname, cat and sed included; builtins or fixed paths)
t "rule 4" "AC23: .github/scripts/refresh.sh calls no utility by bare name (rm, mkdir, dirname, cat, sed, ls, wc are fixed paths, builtins or parameter expansions)" python3 - "$RF_PROD" <<'P'
import re, sys
inh = None; bad = []
for n, l in enumerate(open(sys.argv[1]).read().split("\n"), 1):
    if inh:                                   # the python heredocs are not shell commands
        if l.strip() == inh: inh = None
        continue
    m = re.search(r"<<'(\w+)'", l)
    if m: inh = m.group(1)
    if l.lstrip().startswith("#"): continue
    if re.search(r"(?:^|[;&|(]|\$\(|\bthen |\bdo |\belse )\s*(?:rm|mkdir|dirname|cat|sed|ls|wc|tr|sort|head|tail|cut|awk|find|xargs|grep|basename|date|env|touch|cp|mv|tee|uniq|test)\s", re.sub(r"#\s*TEST-SUBST.*$", "", l)): bad.append("%d: %s" % (n, l.strip()[:100]))
assert not bad, bad
P
# B (AC22): a legacy plain pointer must be a signed index BEFORE any early exit, also when it equals the record
mkrepo
for a in x86_64 aarch64; do
  rm -rf "$work/ar/$a/index"; printf 'junk-unsigned-%s' "$a" >"$work/ar/$a/APKINDEX.tar.gz"
done
{ printf 'x86_64 sha256:%s\n' "$(shasum -a 256 "$work/ar/x86_64/APKINDEX.tar.gz" | cut -d' ' -f1)"
  printf 'aarch64 sha256:%s\n' "$(shasum -a 256 "$work/ar/aarch64/APKINDEX.tar.gz" | cut -d' ' -f1)"
} >"$work/rp/build/locks/archive-index.sha256"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "AC22 probe B: an unsigned legacy plain pointer equal to the record stops the job (exit 1, names the \
legacy index), never 'wait' or 'nothing changed'" \
  bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -qi 'legacy' '$work/log' \
    && ! grep -Eqi 'nothing changed|still open' '$work/log'"
mkrepo
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "rule 31" "AC22 probe B (B0): a SIGNED legacy plain pointer equal to the record is accepted (exit 0, nothing changed)" bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -qi 'nothing changed' '$work/log'"

# refresh: the live key's sha256 is checked against build/locks/archive-keys.sha256 right after the fetch and before any use (and the byte compare with the archived key stays)
mkrepo; printf 'wolfi-signing.rsa.pub sha256:%s\n' "$(printf 'c%.0s' $(seq 1 64))" >"$work/rp/build/locks/archive-keys.sha256"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC30" "refresh: a live key that is the archived key but not the pinned one stops before anything is used (exit 3, a human must look, no apko call)" bash -c "test \"\$(cat '$work/rc')\" = 3 && grep -qi 'archive-keys.sha256' '$work/log' && test \"\$(grep -c '^apko lock ' '$CALLS')\" -eq 0"
t "AC30" "refresh: ...pinned-key mismatch: archive and repo unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
mkrepo; rm -f "$work/rp/build/locks/archive-keys.sha256"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC30" "refresh: no pinned key line is exit 3 (never trust the archived key alone) before anything is used" bash -c "test \"\$(cat '$work/rc')\" = 3 && test \"\$(grep -c '^apko lock ' '$CALLS')\" -eq 0"
mkrepo; printf 'wolfi-signing.rsa.pub sha256:%s\n' "$(shasum -a 256 "$fx/archive/keys/wolfi-signing.rsa.pub" | cut -d' ' -f1)" >"$work/rp/build/locks/archive-keys.sha256"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC30" "refresh: the pinned key, the archived key and the live key all equal -> the run proceeds (exit 0)" bash -c "test \"\$(cat '$work/rc')\" = 0"
pin_=$(shasum -a 256 "$fx/archive/keys/wolfi-signing.rsa.pub" | cut -d' ' -f1)
for v in 63-digits upper-case extra-text second-row wrong-name two-spaces no-prefix; do
  case $v in
    63-digits) row="wolfi-signing.rsa.pub sha256:${pin_:0:63}";;
    upper-case) row="wolfi-signing.rsa.pub sha256:${pin_^^}";;
    extra-text) row="wolfi-signing.rsa.pub sha256:$pin_ extra";;
    second-row) row=$(printf 'wolfi-signing.rsa.pub sha256:%s\nwolfi-signing.rsa.pub sha256:%s' "$pin_" "$pin_");;
    wrong-name) row="wolfi-signing.pub sha256:$pin_";;
    two-spaces) row="wolfi-signing.rsa.pub  sha256:$pin_";;
    no-prefix) row="wolfi-signing.rsa.pub $pin_";;
  esac
  mkrepo; printf '%s\n' "$row" >"$work/rp/build/locks/archive-keys.sha256"; before=$(treehash "$work/ar" "$work/rp")
  run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  if [ "$(cat "$work/rc")" = 3 ] && grep -qi 'archive-keys.sha256' "$work/log" \
      && [ "$(grep -c '^apko lock ' "$CALLS")" -eq 0 ] \
      && [ "$(treehash "$work/ar" "$work/rp")" = "$before" ]; then ok
  else
    bad AC30 "refresh: a pinned key row with $v is refused (exit 3, a human must look), nothing used or changed"
  fi
done
# ===== REQ-REFRESH-001-AC35..AC38: the host tools (bubblewrap and its libraries, run on the runner by the Build jobs) are resolved, archived and locked like melange's build tools ==========
# live host resolution = the fixture's "new melange closure" (adds zlib); melange's own live resolution is unchanged, so only the host lock and the archive move
hostenv=(env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_LOCK_HOST="$fx/live-mel-new.lock.json" STUB_CURL_DIR="$fx/live")
mkrepo; run_r "${hostenv[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC35" "refresh: apko lock also runs for the host tools (a fourth lock, made against live Wolfi from build/host-tools.yaml)" bash -c "test \"\$(cat '$work/rc')\" = 0 && test \"\$(grep -c '^apko lock ' '$CALLS')\" -ge 4 && grep '^apko lock ' '$CALLS' | grep -q 'host-tools'"
t "AC35" "refresh: a package only the host tools' live resolution adds (zlib) is archived for both architectures" bash -c "test -f '$work/ar/x86_64/zlib-1.3.2-r0.apk' && test -f '$work/ar/aarch64/zlib-1.3.2-r0.apk'"
t "AC35" "refresh: build/locks/host-tools.lock holds the live host resolution (sorted name=version lines, zlib included) and melange.lock is untouched" bash -c "python3 - '$work/rp' '$fx' <<'P'
import sys
r, fx = sys.argv[1:3]
lock = [l.strip() for l in open(r + '/build/locks/host-tools.lock') if l.strip()]
assert lock == sorted(lock) and 'zlib=1.3.2-r0' in lock, lock
assert open(r + '/build/locks/melange.lock').read() == open(fx + '/melange.lock').read()
P"
t "AC38" "refresh: the host lock change goes in the one refresh pull request (one gh pr create, the lock among the committed paths)" bash -c "test -s '$work/summary.md' && $GHPATHS | grep -q 'build/locks/host-tools.lock' && ! grep -Eq '^gh pr merge|--admin|--auto|--no-verify' '$CALLS'"
t "AC38" "refresh: the host tools carry no waiting period (a version resolved today is archived today: no cooldown or minimum age in the output)" bash -c "! grep -Eqi 'cooldown|too young|minimum age|waiting period' '$work/log'"
# nothing moved: the host resolution equals the committed host lock -> still no commit, no push, no pull request
mkrepo; run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC35" "refresh: a host resolution equal to the committed host-tools.lock changes nothing (exit 0, no commit, no push, no pull request)" bash -c "test \"\$(cat '$work/rc')\" = 0 && ! grep -Eq '^(gh |git |archive-push)' '$CALLS'"
# AC35: both data file and lock are required inputs of the repository
mkrepo; rm -f "$work/rp/build/host-tools.yaml"; run_r "${hostenv[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC35" "refresh: a repository without build/host-tools.yaml is refused (non-zero, names the file), nothing archived, no pull request" bash -c "test \"\$(cat '$work/rc')\" != 0 && grep -q 'host-tools.yaml' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS' && test ! -e '$work/ar/x86_64/zlib-1.3.2-r0.apk'"
mkrepo; rm -f "$work/rp/build/locks/host-tools.lock"; run_r "${hostenv[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC35" "refresh: a repository without build/locks/host-tools.lock is refused (non-zero, names the file), no pull request" bash -c "test \"\$(cat '$work/rc')\" != 0 && grep -q 'host-tools.lock' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS'"
# AC36: a host package that fails its lock checksum stops the job
mkrepo; mkdir -p "$work/badhost/x86_64" "$work/badhost/aarch64"; cp "$fx/live/x86_64/zlib-1.3.2-r0.apk" "$work/badhost/x86_64/"; cp "$fx/live/aarch64/zlib-1.3.2-r0.apk" "$work/badhost/aarch64/"; python3 "$work/lib.py" tamper "$work/badhost/x86_64/zlib-1.3.2-r0.apk"
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_LOCK_HOST="$fx/live-mel-new.lock.json" STUB_CURL_DIR="$work/badhost" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC36" "refresh: a downloaded host-tools package that fails its checksum stops the job (non-zero, names the checksum), keeps nothing, changes no lock, opens no pull request" bash -c "test \"\$(cat '$work/rc')\" != 0 && test \"\$(cat '$work/rc')\" != 127 && grep -Eqi 'checksum|tamper|mismatch' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS' && test ! -e '$work/ar/x86_64/zlib-1.3.2-r0.apk' && cmp '$work/rp/build/locks/host-tools.lock' '$fx/melange.lock'"
# AC36: the committed host lock names a version the archive does not hold (an older version the archive must keep)
mkrepo; printf 'busybox=1.37.0-r5\nca-certificates-bundle=20260102-r0\nnosuchtool=9.9.9-r0\n' >"$work/rp/build/locks/host-tools.lock"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC36" "refresh: the committed host-tools.lock names a package the archive does not hold: exit 1 naming host-tools.lock and the file, nothing changed" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'host-tools.lock' '$work/log' && grep -q 'nosuchtool-9.9.9-r0.apk' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS'"
# AC36 (round 1 of cache#491): a committed host version that live Wolfi still resolves and the archive lacks is downloaded again (the repair of AC17/AC32), not refused
mkrepo; rm -rf "$work/lv"; cp -R "$fx/live" "$work/lv"; for a in x86_64 aarch64; do mkdir -p "$work/lv/$a"; cp "$work/ar/$a/busybox-1.37.0-r5.apk" "$work/lv/$a/"; done; rm -f "$work"/ar/*/busybox-1.37.0-r5.apk
mkptr_static   # the pointer describes the archive as the registry holds it, damaged
run_r "${rfe[@]}" STUB_CURL_DIR="$work/lv" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC36" "refresh: a host package the committed lock names and live Wolfi still resolves is downloaded again when the archive lacks it (exit 0, restored, verified)" bash -c "test \"\$(cat '$work/rc')\" = 0 && ls '$work'/ar/*/busybox-1.37.0-r5.apk >/dev/null 2>&1"
# AC36: a damaged archived copy of a host package stops the job on every run
mkrepo; bb=$(ls "$work/ar/x86_64/" | grep '^busybox-' | head -1); printf 'X' >>"$work/ar/x86_64/$bb"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC36" "refresh: a damaged archived host package is found (exit 1, names the file), no pull request" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q '$bb' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS'"
# AC37: a version the live host resolution no longer names is noted and its archived copy kept
mkrepo; python3 - "$fx/live-mel.lock.json" "$work/live-host-drop.json" <<'P'
import json, sys
d = json.load(open(sys.argv[1])); d["contents"]["packages"] = [e for e in d["contents"]["packages"] if e["name"] != "busybox"]
json.dump(d, open(sys.argv[2], "w"))
P
run_r env STUB_LIVE_KEY="$fx/archive/keys/wolfi-signing.rsa.pub" STUB_LOCK="$fx/live-same.lock.json" STUB_LOCK_FIPS="$fx/live-same.lock.json" STUB_LOCK_MEL="$fx/live-mel.lock.json" STUB_LOCK_HOST="$work/live-host-drop.json" STUB_CURL_DIR="$fx/live" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC37" "refresh: a host package version live Wolfi no longer resolves (busybox) is noted as a host tool, exit 0, the archived copy kept, the lock moves to the live resolution" bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -Eqi 'busybox.*host tools|host tools.*busybox' '$work/log' && grep -qi 'no longer' '$work/log' && ls '$work/ar/x86_64/' | grep -q '^busybox-' && ! grep -q '^busybox=' '$work/rp/build/locks/host-tools.lock'"
# round 1 of the seats (cache#475): the data file and the committed lock are fully validated before any use (fail closed), and the tests prove what they claim
mkrepo; run_r "${hostenv[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC35" "refresh: the host-tools lock is asked to resolve exactly the packages of build/host-tools.yaml (the configuration given to apko, not a canned answer)" bash -c "python3 - '$CALLS.hostcfg' <<'P'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
assert d['contents']['packages'] == ['busybox', 'ca-certificates-bundle'], d
assert d['contents']['repositories'] == [] and d['contents']['keyring'] == [], d
P"
bad_ht() { # bad_ht LABEL TEXT   a host-tools.yaml that must be refused before any lock is made
  mkrepo; printf '%b' "$2" >"$work/rp/build/host-tools.yaml"; run_r "${hostenv[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "AC35" "refresh: build/host-tools.yaml $1 is refused (exit 2, names the file), before any apko call, nothing archived, no pull request" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -q 'host-tools.yaml' '$work/log' && test \"\$(grep -c '^apko lock ' '$CALLS')\" -eq 0 && ! grep -q '^archive-push.sh ' '$CALLS' && test ! -e '$work/ar/x86_64/zlib-1.3.2-r0.apk'"
}
bad_ht "with a duplicate packages key" 'packages:\n  - busybox\npackages:\n  - zlib\n'
bad_ht "whose packages is a mapping" 'packages: {busybox: null}\n'
bad_ht "with an empty package list" 'packages: []\n'
bad_ht "with a package that pins a version" 'packages:\n  - busybox=1.37.0-r5\n'
bad_ht "with a package name that is a path" 'packages:\n  - ../busybox\n'
bad_ht "with a package named twice" 'packages:\n  - busybox\n  - busybox\n'
bad_ht "with a key that is a list (not a plain key)" '? [packages]\n: [busybox]\n'
bad_ht "with another top-level key" 'packages:\n  - busybox\nrepositories:\n  - https://example.invalid\n'
bad_hl() { # bad_hl LABEL TEXT   a host-tools.lock that must be refused before any lock is made
  mkrepo; printf '%b' "$2" >"$work/rp/build/locks/host-tools.lock"; run_r "${hostenv[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
  t "AC36" "refresh: build/locks/host-tools.lock $1 is refused (exit 2, names the file), nothing archived, no pull request" bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -q 'host-tools.lock' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS' && test ! -e '$work/ar/x86_64/zlib-1.3.2-r0.apk'"
}
bad_hl "with a row that is not name=version" 'busybox=1.37.0-r5\nnonsense\n'
bad_hl "with a package named twice" 'busybox=1.37.0-r5\nbusybox=1.36.0-r0\n'
bad_hl "with a name that is a path" '../busybox=1.37.0-r5\n'
bad_hl "with a version that is a path" 'busybox=../1.37.0-r5\n'
bad_hl "with a blank row between two rows" 'busybox=1.37.0-r5\n\nca-certificates-bundle=20260102-r0\n'
bad_hl "with a carriage return in a row" 'busybox=1.37.0-r5\r\nca-certificates-bundle=20260102-r0\n'
bad_hl "whose last row has no line end" 'busybox=1.37.0-r5\nca-certificates-bundle=20260102-r0'
# a retained host-only package (zlib) is checked on every run, not only the ones the melange lock shares
mkrepo; run_r "${hostenv[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"; cp "$work/rp/build/locks/host-tools.lock" "$work/ht.lock"
mkrepo; cp "$work/ht.lock" "$work/rp/build/locks/host-tools.lock"; printf 'X' >>"$work/ar/x86_64/zlib-1.3.2-r0.apk" 2>/dev/null || { cp "$fx/live/x86_64/zlib-1.3.2-r0.apk" "$work/ar/x86_64/"; printf 'X' >>"$work/ar/x86_64/zlib-1.3.2-r0.apk"; }; cp -n "$fx/live/aarch64/zlib-1.3.2-r0.apk" "$work/ar/aarch64/"
run_r "${hostenv[@]}" "$RF" --repo-dir "$work/rp" --summary "$work/summary.md"
t "AC36" "refresh: a damaged archived package that only the host tools name (zlib) is found: exit 1, names the file, no pull request" bash -c "test \"\$(cat '$work/rc')\" = 1 && grep -q 'zlib-1.3.2-r0.apk' '$work/log' && ! grep -q '^archive-push.sh ' '$CALLS'"
# F1: the image assembler's key check keeps passing: archive-keys.sha256 is unchanged, no new pin file exists
t "rule 32" "the committed archive-keys.sha256 holds only Wolfi and assembly lines and passes the assembler's check" \
  python3 -I - "$root" "$work" <<'P'
import hashlib, os, re, shutil, subprocess, sys
root, work = sys.argv[1:3]
rec = open(root + "/build/locks/archive-keys.sha256", newline="").read()
names = sorted(l.split(" ")[0] for l in rec.splitlines() if l)
assert names == ["assembly.rsa.pub", "wolfi-signing.rsa.pub"], names
assert rec == ("wolfi-signing.rsa.pub sha256:f0031424cf46f7db780ce63a45f0fd6aa6f85f601e6bb3b7a91fe3d4d5b7d2cc\n"
               "assembly.rsa.pub sha256:87fbcae7d56920b718980d702c0fefa8a4959a018955088df6f38b886e24deb5\n"), rec
kd = work + "/f1-keys"
shutil.rmtree(kd, ignore_errors=True); os.makedirs(kd)
open(kd + "/wolfi-signing.rsa.pub", "wb").write(b"stand-in")
shutil.copy(root + "/build/keys/assembly.rsa.pub", kd + "/assembly.rsa.pub")
# only the Wolfi hash is replaced (that key is not in the repository); every other byte is the committed record
stand = hashlib.sha256(b"stand-in").hexdigest()
out = re.sub(r"^(wolfi-signing\.rsa\.pub sha256:)[0-9a-f]{64}$", lambda m: m.group(1) + stand, rec, flags=re.M)
open(work + "/f1-rec", "w", newline="").write(out)
r = subprocess.run(["python3", "-I", "-B", root + "/bin/oci-digest.py", "check-keys", work + "/f1-rec", kd],
                   capture_output=True, text=True)
assert r.returncode == 0, r.stderr
P
# ===== REQ-REFRESH-001-AC43: refresh.sh in v0.4: the order of a run, the key checks, the store, the pointer ==
SUM="$work/summary.md"
run_r "$RF"
t "AC43" "no arguments: the usage (exit 2) names --repo-dir, --go-root and --summary" \
  bash -c "test \"\$(cat '$work/rc')\" = 2 \
    && for w in --repo-dir --go-root --summary; do grep -qF -- \"\$w\" '$work/log' || exit 1; done"
# R1 (a)-(f): the order of a run, read off the call log of a run that changes everything: the key, the pull, the locks,
# the store
echo "v1.0.0-c2097c7c" >"$gr/lib/fips140/certified.txt"
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --go-root "$gr" --summary "$SUM"
t "AC43" "R1: a run that changes things exits 0, stores the archive exactly once and leaves a summary" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && test \"\$(grep -c '^archive-push.sh ' '$CALLS')\" = 1 \
    && test -s '$SUM'"
ordered "AC43" "R1: the live Wolfi key is fetched before the archive is pulled" \
  "^$FETCH .*wolfi-signing\.rsa\.pub" '^archive-pull\.sh '
ordered "AC43" "R1: the archive is pulled before the first apko lock" '^archive-pull\.sh ' '^apko lock '
ordered "AC43" "R1: the archive is stored after the locks are made" '^apko lock ' '^archive-push\.sh '
t "AC43" "R1: no download of anything precedes the key fetch (the key is the first call)" \
  bash -c "head -1 '$CALLS' | grep -Eq '^$FETCH .*wolfi-signing\.rsa\.pub'"
t "AC43" "R1: the archive is pulled by the committed pointer of the repository (--pointer \
<repo-dir>/build/archive.json) into a new directory outside it" \
  bash -c "set -- \$(grep '^archive-pull.sh ' '$CALLS') && while [ \$# -gt 0 ] && [ \"\$1\" != --pointer ]; do \
      shift; done \
    && test \"\$2\" = '$work/rp/build/archive.json' && grep -q -- ' --out ' '$CALLS' && out=\$(cat '$CALLS.pullout') \
    && case \$out in '$work/rp'/*|'$work/ar') exit 1;; esac"
t "AC43" "R1: the archive is stored with bin/archive-push.sh --dir DIR, a directory outside the repository" \
  bash -c "grep -q '^archive-push.sh --dir ' '$CALLS' && out=\$(cat '$CALLS.pushdir') \
    && case \$out in '$work/rp'/*|'$work/ar') exit 1;; esac"
t "AC43" "R1: build/archive.json then names the stored digest and the archive's files (archive.py verify passes \
on the stored archive)" \
  python3 "$AV" verify --pointer "$work/rp/build/archive.json" --dir "$work/ar" --pushed-digest "$DIGEST_X"
t "AC43" "R4: the changed lock files and the pointer are left in the working tree, uncommitted (no .git was touched, \
no commit exists)" \
  bash -c "$GHPATHS | grep -q '^build/locks/apko.base.lock.json\$' && $GHPATHS | grep -q '^build/archive.json\$' \
    && test ! -e '$work/rp/.git'"
t "AC43" "R4: the summary names what was archived and which files changed" \
  bash -c "grep -q 'tzdata' '$SUM' && grep -q 'build/locks/apko.base.lock.json' '$SUM'"
t "AC43" "R4: a summary is a file the script writes only where --summary says (the repository gets no summary file)" \
  bash -c "test \"\$($GHPATHS | grep -ci summary)\" = 0"
# R4: without --summary nothing is written, and the repository and the archive end the same as with it
treehash_with=$(treehash "$work/rp" "$work/ar")
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp"
t "AC43" "R4: without --summary the run succeeds and writes no summary file anywhere" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && test ! -e '$SUM' \
    && test -z \"\$(find '$work/rp' -iname '*summary*')\""
t "AC43" "R4: ...and the repository and the archive are the same as after the run with --summary" \
  test "$(treehash "$work/rp" "$work/ar")" = "$treehash_with"
# R1 (f): a failed store is exit 1 and the pointer stays as it was; a failed pull stops before any lock is made
mkrepo; run_r env STUB_PUSH_FAIL=1 "${rfn[@]:1}" "$RF" --repo-dir "$work/rp" --summary "$SUM"
t "AC43" "R1: a failed store (archive-push.sh fails) is exit 1 and build/archive.json is byte for byte what it was" \
  bash -c "test \"\$(cat '$work/rc')\" = 1 && cmp -s '$work/rp/build/archive.json' '$work/rp.before/build/archive.json'"
mkrepo; run_r env STUB_PULL_FAIL=1 "${rfn[@]:1}" "$RF" --repo-dir "$work/rp" --summary "$SUM"
t "AC43" "R1: a failed pull stops the run (non-zero), no lock is made, nothing is stored, the repository is unchanged" \
  bash -c "test \"\$(cat '$work/rc')\" != 0 && test \"\$(cat '$work/rc')\" != 127 && ! grep -Eq '^(apko lock|archive-push)' '$CALLS' && test -z \"\$($GHPATHS)\""
# R2: the key checks happen on every run, also when nothing else changed; a changed key stops everything
mkrepo; run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$SUM"
t "AC43" "R2: a run in which nothing changes still fetches the live key and pulls the archive (both key checks ran)" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -q '^$FETCH .*wolfi-signing\.rsa\.pub' '$CALLS' && grep -q '^archive-pull.sh ' '$CALLS'"
mkrepo; printf 'wolfi-signing.rsa.pub sha256:%s\n' "$(printf 'c%.0s' $(seq 1 64))" >"$work/rp/build/locks/archive-keys.sha256"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$SUM"
t "AC43" "R2: the live key is not the pinned one: exit 3 before the archive is pulled, no apko call, nothing stored, no summary" \
  bash -c "test \"\$(cat '$work/rc')\" = 3 && grep -qi 'human' '$work/log' && ! grep -Eq '^(archive-pull|archive-push|apko)' '$CALLS' && test ! -e '$SUM'"
t "AC43" "R2: ...the repository and the archive are byte for byte unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
mkrepo; printf 'another key\n' >"$work/ar/keys/wolfi-signing.rsa.pub"; before=$(treehash "$work/ar" "$work/rp")
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$SUM"
t "AC30" "R2: the live key is the pinned one but not the archive's key: exit 3 saying the signing key and a human, no apko call, nothing stored, no summary" \
  bash -c "test \"\$(cat '$work/rc')\" = 3 && grep -qi 'signing key' '$work/log' && grep -qi 'human' '$work/log' && grep -q '^archive-pull.sh ' '$CALLS' && ! grep -Eq '^(archive-push|apko)' '$CALLS' && test ! -e '$SUM'"
t "AC43" "R2: ...the repository and the archive are byte for byte unchanged" test "$(treehash "$work/ar" "$work/rp")" = "$before"
mkrepo; rm -f "$work/ar/keys/wolfi-signing.rsa.pub"
run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$SUM"
t "AC30" "R2: the pulled archive holds no Wolfi key: exit 3, no apko call, nothing stored" bash -c "test \"\$(cat '$work/rc')\" = 3 && ! grep -Eq '^(archive-push|apko)' '$CALLS'"
# R1 (b): no build/archive.json -> nothing is pulled; the archive is seeded with the pinned key, refreshed and stored; the pointer is then written
ffempty; ffrun "$ffl"
t "AC43" "R1: a repository without build/archive.json pulls nothing: the archive is seeded with the pinned key (the registry held none), exit 0" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && ! grep -q '^archive-pull.sh ' '$CALLS' && cmp -s '$work/ar/keys/wolfi-signing.rsa.pub' '$fx/archive/keys/wolfi-signing.rsa.pub'"
t "AC43" "R1: ...it is stored once and build/archive.json is written, naming the stored digest and the archive's files" \
  bash -c "test \"\$(grep -c '^archive-push.sh ' '$CALLS')\" = 1 && python3 '$AV' verify --pointer '$work/rp/build/archive.json' --dir '$work/ar' --pushed-digest '$DIGEST_X'"
for v in wrong missing repeated; do
  ffempty; case $v in
    wrong) printf 'wolfi-signing.rsa.pub sha256:%s\n' "$(printf 'b%.0s' $(seq 1 64))" >"$work/rp/build/locks/archive-keys.sha256";;
    missing) rm -f "$work/rp/build/locks/archive-keys.sha256";;
    repeated) l_=$(cat "$work/rp/build/locks/archive-keys.sha256"); printf '%s\n%s\n' "$l_" "$l_" >"$work/rp/build/locks/archive-keys.sha256";; esac
  before=$(treehash "$work/rp"); ffrun "$ffl"
  t "AC30" "R1: no pointer and the pinned key line is $v: exit 3 (never trust on first use), no archive is made or stored" \
    bash -c "test \"\$(cat '$work/rc')\" = 3 && ! test -e '$work/ar' && ! grep -Eq '^(archive-pull|archive-push|apko)' '$CALLS'"
  t "AC30" "R1: ...pinned key line $v: the repository is byte for byte unchanged" test "$(treehash "$work/rp")" = "$before"
done
# R5: a token in the environment is never read or passed on
mkrepo; run_r env GH_TOKEN=SENTINELTOKEN123 GITHUB_TOKEN=SENTINELTOKEN123 "${rfn[@]:1}" "$RF" --repo-dir "$work/rp" --summary "$SUM"
t "AC43" "R5: with GH_TOKEN and GITHUB_TOKEN set the run succeeds and the token appears in no call, no log, no summary and no repository file" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && ! grep -rq SENTINELTOKEN123 '$work/log' '$CALLS' '$SUM' '$work/rp' '$work/ar'"
# R7: --go-root absent: no FIPS check and no Go toolchain; present: the recipe change lands in the same working tree and the same summary
echo "v1.1.0-deadbeef" >"$gr/lib/fips140/certified.txt"
mkrepo; run_r "${rfe[@]}" "$RF" --repo-dir "$work/rp" --summary "$SUM"
t "AC43" "R7: without --go-root the FIPS recipe stays as it was even when Go's certified.txt names a newer module, no Go program is called, nothing is written" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && cmp -s '$work/rp/build/melange-fips.yaml' '$work/rp.before/build/melange-fips.yaml' && ! grep -q '^go ' '$CALLS' && test ! -e '$SUM'"
mkrepo; run_r "${rfn[@]}" "$RF" --repo-dir "$work/rp" --go-root "$gr" --summary "$SUM"
t "AC43" "R7: with --go-root the lock changes and the FIPS recipe change land in the same working tree, uncommitted" \
  bash -c "test \"\$(cat '$work/rc')\" = 0 && grep -q 'GOFIPS140=v1\\.1\\.0' '$work/rp/build/melange-fips.yaml' && $GHPATHS | grep -q '^build/locks/apko.base.lock.json\$' && $GHPATHS | grep -q '^build/melange-fips.yaml\$'"
t "AC43" "R7: ...and in the same summary (the new module and what was archived)" bash -c "grep -q 'v1.1.0-deadbeef' '$SUM' && grep -q 'tzdata' '$SUM'"
echo "v1.0.0-c2097c7c" >"$gr/lib/fips140/certified.txt"
# R5, every run: not one call of git or gh in any run of this suite, and the stubs that would have logged them were on the search path
t "AC43" "R5: in every run of this suite (all of the above) refresh.sh made no git call and no gh call" bash -c "test \"\$(wc -l <'$work/allcalls')\" -gt 100 && ! grep -Eq '^(git|gh) ' '$work/allcalls'"

echo "refresh-test: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
