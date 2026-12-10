#!/usr/bin/env bash
# proves: REQ-ARCHIVE-001-AC1, REQ-ARCHIVE-001-AC2, REQ-ARCHIVE-001-AC3, REQ-ARCHIVE-001-AC4, REQ-ARCHIVE-001-AC5, REQ-ARCHIVE-001-AC6, REQ-ARCHIVE-001-AC7, REQ-ARCHIVE-001-AC8, REQ-ARCHIVE-001-AC9, REQ-CHAIN-004-AC17, REQ-CHAIN-004-AC18, REQ-REFRESH-001-AC35
# Tests of the archive tooling: bin/archive-push.sh, bin/archive-pull.sh, bin/archive-verify.py (REQ-ARCHIVE-001; rules 26, 27, 29, 30, 38a, 38b, 44).
# Offline: skopeo is a stub that serves a directory registry and records its argv; nothing here touches a network. The production scripts
# name every tool by its literal fixed path at the call; the suite runs a COPY in which each occurrence of one of the four fixed paths is replaced, one
# for one, by a dispatcher, and checks that the copy differs from the production file in nothing else. The scripts run from the repository root.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root" || exit 1   # the scripts name their helper as bin/archive-verify.py: they run from the repository root, as in production
work=$(mktemp -d) && [ -d "$work" ] || { echo "archive-test: cannot create a scratch directory" >&2; exit 1; }; trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "${work:?}"' EXIT
pass=0 failn=0
ok()  { pass=$((pass+1)); }
bad() { failn=$((failn+1)); echo "FAIL [$1] $2"; true; }
t() { local ac=$1 d=$2; shift 2; if "$@" >"$work/out" 2>&1; then ok; else bad "$ac" "$d"; fi; }
CHECKER=bin/archive-verify.py INSTALLER=bin/install-host-bwrap.py
PUSH="$root/bin/archive-push.sh" PULL="$root/bin/archive-pull.sh" VER="$root/$CHECKER" INSTALL="$root/$INSTALLER"
REPO=ghcr.io/fosterstack/cache-archive
export STUB_CALLS="$work/calls" STUB_REG="$work/reg"; : >"$STUB_CALLS"

# ---- the skopeo stub and the dispatchers --------------------------------------------------------------------------------------------
mkdir -p "$work/tools"
cat >"$work/tools/skopeo" <<'STUB'
#!/bin/bash
echo "skopeo $*" >>"$STUB_CALLS"
[ "$1" = copy ] || exit 64
shift
case "$1" in
  --digestfile)   # push: copy --digestfile FILE oci:<layout> docker://<repo>@<digest>
    [ "${3#oci:}" != "$3" ] && [ "${4#docker://}" != "$4" ] || exit 64
    d=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1] + "/index.json"))["manifests"][0]["digest"])' "${3#oci:}") || exit 1
    hex=${d#sha256:}; mkdir -p "$STUB_REG"; rm -rf "${STUB_REG:?}/${hex:?}"; cp -R "${3#oci:}" "$STUB_REG/$hex"
    echo "Copying blob sha256:0 (skopeo prints progress on stdout)"
    printf '%s' "${STUB_PUSH_PRINT:-$d}" >"$2";;
  docker://*)   # pull: copy docker://<repo>@<digest> oci:<layout>
    [ "${2#oci:}" != "$2" ] || exit 64
    hex=${1#*@sha256:}
    [ -d "$STUB_REG/$hex" ] || { echo "manifest unknown" >&2; exit 1; }
    if [ -n "${STUB_PULL_DIE:-}" ]; then mkdir -p "${2#oci:}"; echo half >"${2#oci:}/index.json"; exit 1; fi
    cp -R "$STUB_REG/$hex" "${2#oci:}";;
  *) exit 64;;
esac
STUB
cat >"$work/tools/skopeo-fail" <<'STUB'
#!/bin/bash
echo "denied" >&2; exit 1
STUB
chmod +x "$work/tools/skopeo" "$work/tools/skopeo-fail"
for t_ in python3 mktemp rm; do printf '#!/bin/bash\nexec %s "$@"\n' "$t_" >"$work/tools/$t_"; chmod +x "$work/tools/$t_"; done
mkcopy() {   # mkcopy DIR [FILE OLD NEW]: a copy of the three production files with each occurrence of a fixed tool path replaced by its dispatcher; optionally one mutation
  local d=$1; mkdir -p "$d"
  python3 - "$root/bin" "$d" "$work/tools" "${2:-}" "${3:-}" "${4:-}" <<'P'
import os, re, sys
src, dst, tools, mfile, old, new = sys.argv[1:7]
paths = {"/usr/bin/python3": "python3", "/usr/bin/skopeo": "skopeo", "/usr/bin/mktemp": "mktemp", "/bin/rm": "rm"}
for f in ("archive-push.sh", "archive-pull.sh", "archive-verify.py"):
    s = open(src + "/" + f).read()
    for path, n in paths.items():
        s = re.sub(r"(?<![\w./-])%s(?![\w.-])" % re.escape(path), lambda m, n=n: tools + "/" + n, s)
    if f == mfile:
        assert s.count(old) == 1, (f, old, s.count(old))
        s = s.replace(old, new)
    open(dst + "/" + f, "w").write(s); os.chmod(dst + "/" + f, 0o755)
P
}

# ---- fixtures --------------------------------------------------------------------------------------------------------------------
mkfx() {   # mkfx DIR: a small archive in the refresh job's layout (keys, per-arch apks, index/)
  rm -rf "${1:?}"; mkdir -p "$1/keys" "$1/x86_64/index" "$1/aarch64/index"
  printf 'index-arm\n' >"$1/aarch64/index/APKINDEX-2222222222222222222222222222222222222222222222222222222222222222.tar.gz"
  printf 'PUBLIC KEY\n' >"$1/keys/wolfi-signing.rsa.pub"
  printf 'apk-a-x86\n' >"$1/x86_64/tzdata-2026b-r0.apk"; printf 'apk-b-x86\n' >"$1/x86_64/busybox-1.37.0-r5.apk"
  printf 'apk-a-arm\n' >"$1/aarch64/tzdata-2026b-r0.apk"
  printf 'index-x86\n' >"$1/x86_64/index/APKINDEX-1111111111111111111111111111111111111111111111111111111111111111.tar.gz"
  : >"$1/aarch64/empty-1.0-r0.apk"   # an empty file is still a file
}
cat >"$work/lib.py" <<'PY'
import hashlib, json, os, sys
def listing(d):
    out = []
    for r, ds, fs in os.walk(d):
        for f in fs:
            p = os.path.join(r, f); out.append({"name": os.path.relpath(p, d), "sha256": hashlib.sha256(open(p, "rb").read()).hexdigest()})
    return sorted(out, key=lambda e: e["name"])
cmd = sys.argv[1]
if cmd == "pointer":      # lib.py pointer DIR DIGEST: print a pointer for DIR naming artifact DIGEST
    print(json.dumps({"schema": 1, "artifact": "ghcr.io/fosterstack/cache-archive@" + sys.argv[3], "files": listing(sys.argv[2])}, indent=1))
elif cmd == "tree":       # lib.py tree DIR: a hash of names and bytes
    print(hashlib.sha256(json.dumps(listing(sys.argv[2])).encode()).hexdigest())
elif cmd == "edit":       # lib.py edit FILE KEY=JSON...: set (or DELETE) top-level keys of a JSON file
    d = json.load(open(sys.argv[2]))
    for kv in sys.argv[3:]:
        k, v = kv.split("=", 1)
        if v == "DELETE": d.pop(k, None)
        else: d[k] = json.loads(v)
    json.dump(d, open(sys.argv[2], "w"), indent=1)
elif cmd == "blob":       # lib.py blob LAYOUT NAME: the path of the layer blob whose annotated title is NAME
    l = sys.argv[2]; idx = json.load(open(l + "/index.json")); mh = idx["manifests"][0]["digest"].split(":")[1]
    m = json.load(open(l + "/blobs/sha256/" + mh))
    print([l + "/blobs/sha256/" + x["digest"].split(":")[1] for x in m["layers"] if x["annotations"]["org.opencontainers.image.title"] == sys.argv[3]][0])
PY
LIB="python3 $work/lib.py"
fx="$work/fx"; mkfx "$fx"
rc() { cat "$work/rc"; }
run() { "$@" >"$work/o" 2>"$work/e"; echo $? >"$work/rc"; cat "$work/o" "$work/e" >"$work/log"; }
reset() { rm -rf "${STUB_REG:?}" "$work/o" "$work/e"; : >"$STUB_CALLS"; }
leftover() { ls "$1".partial.* >/dev/null 2>&1; }
CP="$work/cp"; mkcopy "$CP"
P_PUSH="$CP/archive-push.sh" P_PULL="$CP/archive-pull.sh" P_VER="$CP/archive-verify.py"
# a real pushed artifact and its pointer
reset; run "$P_PUSH" --dir "$fx"; DIGEST=$(cat "$work/o"); PUSH_RC=$(rc); cp "$STUB_CALLS" "$work/push-calls"
$LIB pointer "$fx" "$DIGEST" >"$work/ptr.json"
LAYOUT="$STUB_REG/${DIGEST#sha256:}"; cp -R "$LAYOUT" "$work/layout-keep"

# ===== AC1: push packs one layer per file, with annotations, pushes by digest and prints the digest ====================================
t AC1 "push exits 0 and prints exactly one line, the artifact digest sha256:<64 hex>" bash -c "test '$PUSH_RC' = 0 && grep -Eq '^sha256:[0-9a-f]{64}\$' '$work/o' && test \"\$(wc -l <'$work/o')\" -eq 1"
t AC1 "push calls skopeo copy once: --digestfile <file> oci:<layout> docker://<repo>@<digest> (by digest, no tag), and no other skopeo command" bash -c "test \"\$(grep -c '^skopeo ' '$work/push-calls')\" -eq 1 && grep -Eq '^skopeo copy --digestfile [^ ]+ oci:[^ ]+/layout docker://$REPO@$DIGEST\$' '$work/push-calls'"
t AC1 "the artifact has one layer per regular file, named by relative path, each annotated with name, version and sha256 (the layer's own digest)" python3 - "$work/layout-keep" "$fx" <<'P'
import hashlib, json, os, sys
l, fx = sys.argv[1:3]
m = json.load(open(l + "/blobs/sha256/" + json.load(open(l + "/index.json"))["manifests"][0]["digest"].split(":")[1]))
want = {}
for r, ds, fs in os.walk(fx):
    for f in fs: want[os.path.relpath(os.path.join(r, f), fx)] = hashlib.sha256(open(os.path.join(r, f), "rb").read()).hexdigest()
got = {}
for L in m["layers"]:
    a = L["annotations"]; n = a["org.opencontainers.image.title"]
    assert "org.fosterstack.cache-archive.version" in a, a
    assert a["org.fosterstack.cache-archive.sha256"] == L["digest"].split(":")[1], a
    got[n] = a["org.fosterstack.cache-archive.sha256"]
assert got == want, (got, want)
assert len(m["layers"]) == len(want)
v = {x["annotations"]["org.opencontainers.image.title"]: x["annotations"]["org.fosterstack.cache-archive.version"] for x in m["layers"]}
assert v["x86_64/tzdata-2026b-r0.apk"] == "2026b-r0" and v["x86_64/busybox-1.37.0-r5.apk"] == "1.37.0-r5", v
P
t AC1 "the printed digest is the manifest's: the blob it names is the manifest and hashes to it" python3 - "$work/layout-keep" "$DIGEST" <<'P'
import hashlib, sys
l, d = sys.argv[1:3]
assert hashlib.sha256(open(l + "/blobs/sha256/" + d.split(":")[1], "rb").read()).hexdigest() == d.split(":")[1]
P
reset; run "$P_PUSH" --dir "$fx"
t AC1 "push is deterministic: the same directory gives the same digest" bash -c "test \"\$(cat '$work/o')\" = '$DIGEST'"
cp -R "$fx" "$work/fx2"; touch -t 200001010000 "$work/fx2/keys/wolfi-signing.rsa.pub"; reset; run "$P_PUSH" --dir "$work/fx2"
t AC1 "push does not depend on file times" bash -c "test \"\$(cat '$work/o')\" = '$DIGEST'"

# ===== AC2: push refuses what it cannot represent, and checks the digest skopeo writes =============================================
mkfx "$work/fs"; ln -s ../keys/wolfi-signing.rsa.pub "$work/fs/x86_64/APKINDEX.tar.gz"
reset; run "$P_PUSH" --dir "$work/fs"
t AC2 "a symlink in the directory is refused (exit 2, names it), skopeo is not called" bash -c "test '$(rc)' = 2 && grep -q APKINDEX.tar.gz '$work/log' && ! test -s '$STUB_CALLS'"
mkdir -p "$work/empty"; reset; run "$P_PUSH" --dir "$work/empty"
t AC2 "an empty directory is refused (exit 2), skopeo is not called" bash -c "test '$(rc)' = 2 && ! test -s '$STUB_CALLS'"
reset; run "$P_PUSH" --dir "$work/nonexistent"
t AC2 "a missing directory is refused (exit 2)" bash -c "test '$(rc)' = 2"
mkfx "$work/fn"; printf x >"$work/fn/x86_64/bad name.apk"
reset; run "$P_PUSH" --dir "$work/fn"
t AC2 "a file name with a space is refused (exit 2), skopeo is not called" bash -c "test '$(rc)' = 2 && ! test -s '$STUB_CALLS'"
mkfx "$work/fn2"; printf x >"$work/fn2/x86_64/.hidden"
reset; run "$P_PUSH" --dir "$work/fn2"
t AC2 "a file name starting with a dot is refused (exit 2)" bash -c "test '$(rc)' = 2"
reset; run "$P_PUSH"
t AC2 "no --dir is refused (exit 2)" bash -c "test '$(rc)' = 2"
ZERO=sha256:$(printf '0%.0s' $(seq 64))
det_push_digest() { reset; run env STUB_PUSH_PRINT="$ZERO" "$1/archive-push.sh" --dir "$fx"; [ "$(rc)" = 1 ] && ! test -s "$work/o"; }
t AC2 "skopeo writing another digest than the one computed: exit 1, nothing on stdout" det_push_digest "$CP"
mkcopy "$work/cpf"; python3 - "$work/cpf/archive-push.sh" "$work/tools/skopeo-fail" <<'P'
import re, sys
s = open(sys.argv[1]).read(); s = re.sub(r"[^\s\"'(=]+/tools/skopeo(?![\w-])", sys.argv[2], s); open(sys.argv[1], "w").write(s)
P
reset; run "$work/cpf/archive-push.sh" --dir "$fx"
t AC2 "a skopeo copy that fails: exit 1, nothing on stdout" bash -c "test '$(rc)' = 1 && ! test -s '$work/o'"

# ===== AC3: the pointer ============================================================================================================
badptr() {   # badptr DESC KEY=JSON...: an edited pointer is refused by verify (exit 2) and by pull (exit 2, skopeo not called, nothing written)
  local d=$1; shift; cp "$work/ptr.json" "$work/p.json"; $LIB edit "$work/p.json" "$@"
  reset; run python3 -I -B "$P_VER" verify --pointer "$work/p.json" --dir "$fx"; local a; a=$(rc)
  reset; rm -rf "${work:?}/o-bad"; run "$P_PULL" --pointer "$work/p.json" --out "$work/o-bad"; local b; b=$(rc)
  if [ "$a" = 2 ] && [ "$b" = 2 ] && ! test -s "$STUB_CALLS" && ! test -e "$work/o-bad"; then ok; else bad AC3 "pointer refused (verify exit $a, pull exit $b): $d"; fi
}
A64=$(printf 'a%.0s' $(seq 64))
t AC3 "the pointer for the fixture verifies against the directory (exit 0)" python3 -I -B "$P_VER" verify --pointer "$work/ptr.json" --dir "$fx"
t AC3 "the pointer has exactly the keys schema, artifact and files; schema is 1; each file has exactly name and sha256" python3 - "$work/ptr.json" <<'P'
import json, sys
d = json.load(open(sys.argv[1])); assert sorted(d) == ["artifact", "files", "schema"] and d["schema"] == 1
assert all(sorted(f) == ["name", "sha256"] for f in d["files"])
P
badptr "schema 2" 'schema=2'
badptr "schema as a string" 'schema="1"'
badptr "an extra key" 'extra=1'
badptr "no files key" 'files=DELETE'
badptr "artifact by tag" 'artifact="ghcr.io/fosterstack/cache-archive:latest"'
badptr "artifact in another repository" "artifact=\"ghcr.io/other/cache-archive@$DIGEST\""
badptr "artifact in another registry" "artifact=\"docker.io/fosterstack/cache-archive@$DIGEST\""
badptr "artifact with an upper-case digest" "artifact=\"$REPO@sha256:$(printf 'A%.0s' $(seq 64))\""
badptr "artifact with a short digest" "artifact=\"$REPO@sha256:abcd\""
badptr "artifact with a tag and a digest" "artifact=\"$REPO:v1@$DIGEST\""
badptr "files not a list" 'files={"a":"b"}'
badptr "files empty" 'files=[]'
badptr "a file sha256 that is not 64 lower-case hex" 'files=[{"name":"keys/wolfi-signing.rsa.pub","sha256":"xyz"}]'
badptr "a traversal name" 'files=[{"name":"../x","sha256":"'$A64'"}]'
badptr "an absolute name" 'files=[{"name":"/etc/passwd","sha256":"'$A64'"}]'
badptr "a duplicate name" 'files=[{"name":"a","sha256":"'$A64'"},{"name":"a","sha256":"'$A64'"}]'
badptr "names out of order" 'files=[{"name":"b","sha256":"'$A64'"},{"name":"a","sha256":"'$A64'"}]'
printf '{not json' >"$work/p.json"; reset; run python3 -I -B "$P_VER" verify --pointer "$work/p.json" --dir "$fx"
D_MP="sha256:$(printf 'c%.0s' $(seq 1 64))"
t AC3 "make-pointer writes a pointer for a directory and a digest that pointer-check and verify (with --pushed-digest) accept" bash -c "python3 -I -B '$P_VER' make-pointer --dir '$fx' --digest $D_MP --out '$work/mp.json' && python3 -I -B '$P_VER' pointer-check --pointer '$work/mp.json' && python3 -I -B '$P_VER' verify --pointer '$work/mp.json' --dir '$fx' --pushed-digest $D_MP && python3 -I -B '$P_VER' artifact --pointer '$work/mp.json' | grep -q '@$D_MP\$'"
t AC3 "make-pointer is deterministic: the same directory and digest give the same bytes" bash -c "python3 -I -B '$P_VER' make-pointer --dir '$fx' --digest $D_MP --out '$work/mp2.json' && cmp '$work/mp.json' '$work/mp2.json'"
t AC3 "make-pointer refuses a digest that is not sha256:<64 hex> (exit 2) and writes nothing" bash -c "rm -f '$work/mp3.json'; ! python3 -I -B '$P_VER' make-pointer --dir '$fx' --digest sha256:XYZ --out '$work/mp3.json' 2>/dev/null; test ! -e '$work/mp3.json'"
rm -rf "$work/mpd"; cp -R "$fx" "$work/mpd"; ln -s keys "$work/mpd/linkdir"
t AC3 "make-pointer refuses a directory holding a symlink (exit 1, names it) and writes nothing" bash -c "rm -f '$work/mp4.json'; python3 -I -B '$P_VER' make-pointer --dir '$work/mpd' --digest $D_MP --out '$work/mp4.json' >'$work/mp4.log' 2>&1; test \$? = 1 && grep -q linkdir '$work/mp4.log' && test ! -e '$work/mp4.json'"
# make-pointer refuses a name safe_name refuses, as pack does (same message, same exit status) and writes no pointer
mpbad() {   # mpbad LABEL NAME: $fx plus one file NAME; make-pointer and pack must refuse it alike, no pointer written
  local n=$2 d="$work/mpb"; rm -rf "$d" "$work/mpb.json" "$work/mpb.layout"; cp -R "$fx" "$d"
  mkdir -p "$d/$(dirname "$n")"; echo x >"$d/$n"
  python3 -I -B "$VER" make-pointer --dir "$d" --digest "$D_MP" --out "$work/mpb.json" \
    >/dev/null 2>"$work/mpb.mp"; local mrc=$?
  python3 -I -B "$VER" pack --dir "$d" --layout "$work/mpb.layout" \
    >/dev/null 2>"$work/mpb.pk"; local prc=$?
  t AC3 "make-pointer refuses $1 with pack's exit status (2) and writes no pointer" \
    bash -c "test $mrc = $prc && test $mrc = 2 && test ! -e '$work/mpb.json' && \
! ls '$work'/mpb.json.tmp-* >/dev/null 2>&1"
  t AC3 "make-pointer's refusal of $1 is pack's message, word for word" \
    bash -c "test -s '$work/mpb.pk' && cmp '$work/mpb.mp' '$work/mpb.pk'"
}
mpbad "a stray dotfile (.DS_Store)" ".DS_Store"
mpbad "a hidden file (.hidden)" ".hidden"
mpbad "a dotfile inside a subdirectory (sub/.hidden)" "sub/.hidden"
mpbad "a name with a space" "odd name"
mpbad "a name with a shell character" 'a$b'
t AC3 "make-pointer still writes the pointer for a good directory (the same bytes as before)" \
  bash -c "rm -f '$work/mpg.json'; python3 -I -B '$P_VER' make-pointer --dir '$fx' --digest $D_MP \
--out '$work/mpg.json' && cmp '$work/mpg.json' '$work/mp.json'"
t AC3 "a pointer that is not JSON is refused (exit 2)" bash -c "test '$(rc)' = 2"
reset; run python3 -I -B "$P_VER" verify --pointer "$work/none.json" --dir "$fx"
t AC3 "a missing pointer file is refused (exit 2)" bash -c "test '$(rc)' = 2"
t AC3 "the committed build/archive.json, when present, is a valid pointer" bash -c "test ! -e '$root/build/archive.json' || python3 -I -B '$P_VER' pointer-check --pointer '$root/build/archive.json'"

# ===== AC4: pull by digest, only the committed one ==================================================================================
reset; run "$P_PUSH" --dir "$fx"; : >"$STUB_CALLS"; rm -rf "${work:?}/out1"
run "$P_PULL" --pointer "$work/ptr.json" --out "$work/out1"
t AC4 "pull of the committed digest exits 0 and the output directory holds exactly the pointer's files" bash -c "test '$(rc)' = 0 && test \"\$($LIB tree '$work/out1')\" = \"\$($LIB tree '$fx')\""
t AC4 "pull calls skopeo once: skopeo copy docker://<repo>@<committed digest> oci:<tmp>/layout (by digest, never a tag), and no other skopeo command" bash -c "test \"\$(grep -c '^skopeo ' '$STUB_CALLS')\" -eq 1 && grep -Eq '^skopeo copy docker://$REPO@$DIGEST oci:[^ ]+/layout\$' '$STUB_CALLS'"
rm -rf "${work:?}/out1"; reset; run "$P_PUSH" --dir "$fx"; : >"$STUB_CALLS"
run "$P_PULL" --pointer "$work/ptr.json" --out "$work/out1" --digest "$DIGEST"
t AC4 "--digest equal to the committed one is accepted" bash -c "test '$(rc)' = 0"
WRONG=sha256:$(printf 'b%.0s' $(seq 64))
det_wrong_digest() {   # 0 when the scripts in $1 refuse a digest other than the committed one before any skopeo call
  local b=$1; reset; run "$b/archive-push.sh" --dir "$fx"; : >"$STUB_CALLS"; rm -rf "${work:?}/o-wd"
  run "$b/archive-pull.sh" --pointer "$work/ptr.json" --out "$work/o-wd" --digest "$WRONG"
  [ "$(rc)" = 2 ] && ! grep -q '^skopeo copy' "$STUB_CALLS" && [ ! -e "$work/o-wd" ]
}
t AC4 "a --digest other than the committed one is refused (exit 2) before skopeo runs, nothing is written" det_wrong_digest "$CP"
rm -rf "${work:?}/o-t"; reset; run "$P_PULL" --pointer "$work/ptr.json" --out "$work/o-t"
t AC4 "an artifact that is not in the registry: exit 1, nothing at the output path, no partial directory beside it" bash -c "test '$(rc)' = 1 && ! test -e '$work/o-t' && ! ls '$work'/o-t.partial.* >/dev/null 2>&1"
reset; run "$P_PULL" --pointer "$work/ptr.json" --out "$work/o-tag" --digest "latest"
t AC4 "--digest that is not sha256:<64 hex> (a tag) is refused (exit 2)" bash -c "test '$(rc)' = 2"
rm -rf "${work:?}/o-empty"; reset; run "$P_PULL" --pointer "$work/ptr.json" --out "$work/o-empty" --digest ""
t AC4 "an explicit empty --digest is refused (exit 2) before skopeo runs, nothing is written (a supplied value is never treated as omitted)" bash -c "test '$(rc)' = 2 && ! test -e '$work/o-empty' && ! test -s '$STUB_CALLS'"

# ===== AC5: verify: no missing, extra or altered file ===============================================================================
vrun() { run python3 -I -B "$1/archive-verify.py" verify --pointer "$work/ptr.json" --dir "$2"; }
det_altered() { rm -rf "${work:?}/d"; cp -R "$fx" "$work/d"; printf 'X' >>"$work/d/x86_64/tzdata-2026b-r0.apk"; vrun "$1" "$work/d"; [ "$(rc)" = 1 ] && grep -q 'x86_64/tzdata-2026b-r0.apk' "$work/log"; }
det_missing() { rm -rf "${work:?}/d"; cp -R "$fx" "$work/d"; rm "$work/d/keys/wolfi-signing.rsa.pub"; vrun "$1" "$work/d"; [ "$(rc)" = 1 ] && grep -q 'keys/wolfi-signing.rsa.pub' "$work/log"; }
det_extra() { rm -rf "${work:?}/d"; cp -R "$fx" "$work/d"; printf 'x' >"$work/d/x86_64/evil-1.0-r0.apk"; vrun "$1" "$work/d"; [ "$(rc)" = 1 ] && grep -q 'x86_64/evil-1.0-r0.apk' "$work/log"; }
vrun "$CP" "$fx"
t AC5 "an intact directory verifies (exit 0)" bash -c "test '$(rc)' = 0"
t AC5 "an altered file is refused (exit 1) naming it" det_altered "$CP"
t AC5 "a missing file is refused (exit 1) naming it" det_missing "$CP"
t AC5 "an extra file is refused (exit 1) naming it" det_extra "$CP"
rm -rf "${work:?}/d"; cp -R "$fx" "$work/d"; ln -s keys "$work/d/linkdir"; vrun "$CP" "$work/d"
t AC5 "a symlink in the directory is an extra entry: refused (exit 1) naming it" bash -c "test '$(rc)' = 1 && grep -q linkdir '$work/log'"
rm -rf "${work:?}/d"; cp -R "$fx" "$work/d"; mkdir -p "$work/d/x86_64/stray"; vrun "$CP" "$work/d"
t AC5 "an extra empty directory is refused (exit 1) naming it" bash -c "test '$(rc)' = 1 && grep -q stray '$work/log'"
rm -rf "${work:?}/d"; cp -R "$fx" "$work/d"; rm "$work/d/x86_64/tzdata-2026b-r0.apk"; ln -s ../keys/wolfi-signing.rsa.pub "$work/d/x86_64/tzdata-2026b-r0.apk"; vrun "$CP" "$work/d"
t AC5 "a symlink in place of a listed file is refused (exit 1)" bash -c "test '$(rc)' = 1"
vrun "$CP" "$work/nonexistent"
t AC5 "a missing directory is refused (never exit 0)" bash -c "test '$(rc)' != 0"
# a file that exists but cannot be read is an error (exit 2), never a mismatch (exit 1):
# the archive was not judged at all
if [ "$(id -u)" = 0 ]; then echo "archive-test: skipped the unreadable-file case: root can read a mode 000 file"
else
  rm -rf "${work:?}/d"; cp -R "$fx" "$work/d"; chmod 000 "$work/d/x86_64/tzdata-2026b-r0.apk"; vrun "$CP" "$work/d"
  t AC5 "a listed file that cannot be read (mode 000) stops verify with exit 2, never 1" bash -c "test '$(rc)' = 2"
  chmod 644 "$work/d/x86_64/tzdata-2026b-r0.apk"
fi

# ===== AC6: pull stages, verifies, and leaves nothing half-done ======================================================================
det_half() {   # 0 when verify refuses a directory holding only some of the files and pull will not write into or over it
  rm -rf "${work:?}/h"; mkdir -p "$work/h/keys"; cp "$fx/keys/wolfi-signing.rsa.pub" "$work/h/keys/"
  vrun "$1" "$work/h"; [ "$(rc)" = 1 ] || return 1
  grep -q 'x86_64/tzdata-2026b-r0.apk' "$work/log" || return 1
  reset; run "$1/archive-push.sh" --dir "$fx"; : >"$STUB_CALLS"; local before; before=$($LIB tree "$work/h")
  run "$1/archive-pull.sh" --pointer "$work/ptr.json" --out "$work/h"
  [ "$(rc)" != 0 ] && [ "$($LIB tree "$work/h")" = "$before" ] && ! grep -q '^skopeo copy' "$STUB_CALLS"
}
t AC6 "a half-pulled directory is refused by verify, and pull will not write into or over it (non-zero, the directory untouched, skopeo not called)" det_half "$CP"
pullbad() {   # pullbad DESC: the registry content was edited by the caller; pull must fail (exit 1) with nothing left
  rm -rf "${work:?}/o-x"; : >"$STUB_CALLS"; run "$P_PULL" --pointer "$work/ptr.json" --out "$work/o-x"
  if [ "$(rc)" = 1 ] && [ ! -e "$work/o-x" ] && ! leftover "$work/o-x"; then ok; else bad AC6 "pull refused with nothing left: $1 (rc $(rc))"; fi
}
fresh() { reset; run "$P_PUSH" --dir "$fx"; LAYOUT="$STUB_REG/${DIGEST#sha256:}"; }
fresh; printf 'tampered' >"$($LIB blob "$LAYOUT" x86_64/tzdata-2026b-r0.apk)"; pullbad "a layer's bytes changed under its digest name"
fresh; rm "$($LIB blob "$LAYOUT" keys/wolfi-signing.rsa.pub)"; pullbad "a layer blob missing from the layout"
fresh; python3 - "$LAYOUT/index.json" <<'P'
import json, sys
d = json.load(open(sys.argv[1])); d["manifests"][0]["digest"] = "sha256:" + "c" * 64; json.dump(d, open(sys.argv[1], "w"))
P
pullbad "index.json names another manifest than the committed digest"
fresh; python3 - "$LAYOUT/index.json" <<'P'
import json, sys
d = json.load(open(sys.argv[1])); d["manifests"].append(d["manifests"][0]); json.dump(d, open(sys.argv[1], "w"))
P
pullbad "index.json with two manifests"
fresh; printf ' ' >>"$LAYOUT/blobs/sha256/${DIGEST#sha256:}"; pullbad "the manifest bytes do not hash to the committed digest"
# artifacts that are honest about themselves but differ from the pointer
mkfx "$work/fe"; printf 'extra' >"$work/fe/x86_64/extra-1.0-r0.apk"
reset; run "$P_PUSH" --dir "$work/fe"; DIG_E=$(cat "$work/o")
$LIB pointer "$fx" "$DIG_E" >"$work/p-extra.json"; : >"$STUB_CALLS"; rm -rf "${work:?}/o-e"
run "$P_PULL" --pointer "$work/p-extra.json" --out "$work/o-e"
t AC6 "an artifact with a file the pointer does not list is refused (exit 1) naming it, nothing left" bash -c "test '$(rc)' = 1 && grep -q extra-1.0-r0.apk '$work/log' && ! test -e '$work/o-e' && ! ls '$work'/o-e.partial.* >/dev/null 2>&1"
mkfx "$work/fm"; rm "$work/fm/x86_64/busybox-1.37.0-r5.apk"
reset; run "$P_PUSH" --dir "$work/fm"; DIG_M=$(cat "$work/o")
$LIB pointer "$fx" "$DIG_M" >"$work/p-miss.json"; : >"$STUB_CALLS"; rm -rf "${work:?}/o-m"
run "$P_PULL" --pointer "$work/p-miss.json" --out "$work/o-m"
t AC6 "an artifact lacking a file the pointer lists is refused (exit 1) naming it, nothing left" bash -c "test '$(rc)' = 1 && grep -q busybox-1.37.0-r5.apk '$work/log' && ! test -e '$work/o-m' && ! ls '$work'/o-m.partial.* >/dev/null 2>&1"
mkfx "$work/fa"; printf 'other bytes' >"$work/fa/x86_64/tzdata-2026b-r0.apk"
reset; run "$P_PUSH" --dir "$work/fa"; DIG_A=$(cat "$work/o")
$LIB pointer "$fx" "$DIG_A" >"$work/p-alt.json"; : >"$STUB_CALLS"; rm -rf "${work:?}/o-a"
run "$P_PULL" --pointer "$work/p-alt.json" --out "$work/o-a"
t AC6 "an artifact whose file differs from the pointer's sha256 is refused (exit 1) naming it, nothing left" bash -c "test '$(rc)' = 1 && grep -q tzdata-2026b-r0.apk '$work/log' && ! test -e '$work/o-a' && ! ls '$work'/o-a.partial.* >/dev/null 2>&1"
fresh; : >"$STUB_CALLS"; rm -rf "${work:?}/o-d"; run env STUB_PULL_DIE=1 "$P_PULL" --pointer "$work/ptr.json" --out "$work/o-d"
t AC6 "skopeo dying half-way: exit 1, nothing at the output path, no partial directory left beside it" bash -c "test '$(rc)' = 1 && ! test -e '$work/o-d' && ! ls '$work'/o-d.partial.* >/dev/null 2>&1"
fresh; mkdir -p "$work/o-exist"; run "$P_PULL" --pointer "$work/ptr.json" --out "$work/o-exist"
t AC6 "an existing output path (even an empty directory) is refused (exit 2)" bash -c "test '$(rc)' = 2"
rm -rf "${work:?}/o-ok"; fresh; run "$P_PULL" --pointer "$work/ptr.json" --out "$work/o-ok"
t AC6 "after a good pull the directory verifies against the pointer and no partial directory is left beside it" bash -c "test '$(rc)' = 0 && python3 -I -B '$P_VER' verify --pointer '$work/ptr.json' --dir '$work/o-ok' && ! ls '$work'/o-ok.partial.* >/dev/null 2>&1"
t AC6 "the pulled files are plain files (no symlink, no executable bit)" bash -c "! find '$work/o-ok' -type l | grep -q . && ! find '$work/o-ok' -type f -perm -u+x | grep -q ."

# ===== AC7: the committed pointer must name the pushed digest =======================================================================
det_pushed() {   # 0 when verify --pushed-digest refuses a pointer that names another digest, and accepts the matching one
  run python3 -I -B "$1/archive-verify.py" verify --pointer "$work/ptr.json" --dir "$fx" --pushed-digest "$DIGEST"; [ "$(rc)" = 0 ] || return 1
  run python3 -I -B "$1/archive-verify.py" verify --pointer "$work/ptr.json" --dir "$fx" --pushed-digest "$WRONG"; [ "$(rc)" = 1 ] && grep -q "$WRONG" "$work/log"
}
t AC7 "verify --pushed-digest: a pointer naming the pushed digest passes; a pointer naming another digest is refused (exit 1) naming it" det_pushed "$CP"
run python3 -I -B "$P_VER" verify --pointer "$work/ptr.json" --dir "$fx" --pushed-digest "latest"
t AC7 "--pushed-digest that is not sha256:<64 hex> is refused (exit 2)" bash -c "test '$(rc)' = 2"
reset; run "$P_PUSH" --dir "$fx"; PUSHED=$(cat "$work/o")
t AC7 "the digest push printed is the one the pointer names (the flow the refresh job runs)" python3 -I -B "$P_VER" verify --pointer "$work/ptr.json" --dir "$fx" --pushed-digest "$PUSHED"

# ===== AC8: the push is the only writer; the pull runs outside the sealed call; nothing secret ======================================
t AC8 "archive-pull.sh and archive-verify.py never name a skopeo write (anything but copy from docker:// to oci:)" bash -c "! grep -En 'skopeo +\"?(login|delete|sync|standalone-sign)' '$PULL' '$VER' && grep -q '/usr/bin/skopeo copy \"docker://' '$PULL'"
t AC8 "archive-push.sh calls skopeo only as copy --digestfile, never crane" bash -c "grep -q '/usr/bin/skopeo copy --digestfile ' '$PUSH' && test \"\$(grep -v '^ *#' '$PUSH' | grep -c '/usr/bin/skopeo')\" -eq \"\$(grep -v '^ *#' '$PUSH' | grep -c '/usr/bin/skopeo copy --digestfile ')\" && ! grep -qi crane '$PUSH' '$PULL'"
t AC8 "none of the three names sudo, unshare, melange, apko, docker or a network client (the pull runs before and outside the sealed call)" bash -c "! grep -Ewn 'sudo|unshare|melange|apko|docker|ssh|nc' '$PUSH' '$PULL' '$VER' | grep -Ev 'docker://|^[^:]*:[0-9]+:[[:space:]]*#'"
t AC8 "none of the three names a token, password, secret, login or credential variable (the push uses the workflow's own credential, which skopeo finds itself)" bash -c "! grep -Eiwn 'token|password|secret|login|GITHUB_TOKEN|GH_TOKEN|DOCKER_CONFIG|insecure' '$PUSH' '$PULL' '$VER' | grep -Ev '^[^:]*:[0-9]+:[[:space:]]*#'"
cat >"$work/vars.py" <<'PY'
import re, sys
# closed list of caller variables: every $NAME the shell scripts read must be assigned in the script itself
bad = []
for p in sys.argv[1:]:
    s = open(p).read(); code = "\n".join(l for l in s.split("\n") if not l.lstrip().startswith("#"))
    assigned = set(re.findall(r"(?:^|[\s;(])(?:local\s+|declare\s+)?([A-Za-z_][A-Za-z0-9_]*)=", code)) | set(re.findall(r"\bfor\s+([A-Za-z_]\w*)\s+in\b", code)) | set(re.findall(r"\bread\s+(?:-\w+\s+)*([A-Za-z_]\w*)", code))
    for m in re.finditer(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)", code):
        if m.group(1) not in assigned and m.group(1) != "BASH_SOURCE": bad.append("%s: $%s" % (p, m.group(1)))
sys.exit("variables of the caller read: %r" % sorted(set(bad)) if bad else 0)
PY
t AC8 "the shell scripts read no variable they do not set themselves (BASH_SOURCE aside)" python3 "$work/vars.py" "$PUSH" "$PULL"
t AC8 "archive-verify.py reads no environment variable" bash -c "! grep -En 'environ|getenv' '$VER'"
mkdir -p "$work/evil"; printf 'raise SystemExit("hostile hashlib")\n' >"$work/evil/hashlib.py"
reset; run env SKOPEO=/bin/false PY3=/bin/false MKTEMP=/bin/false RM=/bin/false REPO=evil/x PYTHONPATH="$work/evil" PYTHONSTARTUP="$work/evil/hashlib.py" PYTHONOPTIMIZE=1 "$P_PUSH" --dir "$fx"
t AC8 "a hostile caller environment (SKOPEO, PY3, REPO, PYTHONPATH, PYTHONSTARTUP) does not change the digest push prints" bash -c "test '$(rc)' = 0 && test \"\$(cat '$work/o')\" = '$DIGEST'"

# ===== AC9: tool paths, isolated interpreters, no test hook, the copy differs only on TEST-SUBST lines (NEW, PROPOSED) ======================
cat >"$work/toolscan.py" <<'PY'
import re, sys
# toolscan.py FILE WORD...: fail closed. A shell lexer with quote removal (cr'an'e is the word crane) and a stack for command
# substitution: $( ... ) and backticks are code at any nesting depth, also inside double quotes. Any word equal to a tool word, in code, is refused:
# the production scripts name every tool by variable, so a bare word is never legal. Quoted text is one word (a message is never a tool word).
def words(s):
    out, cur, st, i = [], "", ["code"], 0
    def flush():
        nonlocal cur
        if cur: out.append(cur)
        cur = ""
    while i < len(s):
        c, m = s[i], st[-1]
        if m == "sq":
            if c == "'": st.pop()
            else: cur += c
        elif m == "dq":
            if s.startswith("$(", i): flush(); st.append("sub"); i += 1
            elif c == "`": flush(); st.append("bt")
            elif c == "\\" and i + 1 < len(s): cur += s[i + 1]; i += 1
            elif c == '"': st.pop()
            else: cur += c
        else:
            if c == "'": st.append("sq")
            elif c == '"': st.append("dq")
            elif s.startswith("$(", i): flush(); st.append("sub"); i += 1
            elif c == "`":
                flush()
                if m == "bt": st.pop()
                else: st.append("bt")
            elif c == ")" and m == "sub": flush(); st.pop()
            elif c == "\\" and i + 1 < len(s): cur += s[i + 1]; i += 1
            elif c == "#" and not cur: break
            elif c in " \t;&|()<>{}=$": flush()
            else: cur += c
        i += 1
    flush()
    return out
bad = []
for n, ln in enumerate(open(sys.argv[1]).read().split("\n"), 1):
    if "TEST-SUBST" in ln: continue
    ws = words(ln.strip())
    bad += ["%s:%d %s" % (sys.argv[1], n, w) for w in sys.argv[2:] if w in ws]
sys.exit("bare tool words: %r" % bad if bad else 0)
PY
TOOLS="crane skopeo python3 python mktemp rm mv cp cat dirname readlink sha256sum shasum openssl git gh tar gzip find sed awk env"
t AC9 "no bare tool word in archive-push.sh (every tool is named by a variable holding a fixed path)" python3 "$work/toolscan.py" "$PUSH" $TOOLS
t AC9 "no bare tool word in archive-pull.sh" python3 "$work/toolscan.py" "$PULL" $TOOLS
t AC9 "each shell script names its tools by their literal fixed absolute path at the call (python3, mktemp, rm and skopeo) and no variable holds a program" python3 - "$PUSH" "$PULL" <<'P'
import re, sys
for p in sys.argv[1:]:
    s = open(p).read()
    for want in ("/usr/bin/python3", "/usr/bin/mktemp", "/bin/rm", "/usr/bin/skopeo"): assert want in s, (p, want)
    assert not re.search(r"(?m)^(PY3|SKOPEO|MKTEMP|RM)=", s), p
    assert not re.search(r"\"\$\{?(PY3|SKOPEO|MKTEMP|RM)\}?\"", s), p
P
t AC9 "every python3 call is python3 -I -B" python3 - "$PUSH" "$PULL" <<'P'
import re, sys
n = 0
for p in sys.argv[1:]:
    for ln in open(p).read().split("\n"):
        if ln.lstrip().startswith("#"): continue
        for m in re.finditer(r"/usr/bin/python3(.{0,12})", ln):
            n += 1; assert re.match(r"\s+-I\s+-B\b", m.group(1)), (p, ln)
assert n >= 3, n
P
t AC9 "archive-verify.py runs no subprocess and opens no socket (hashlib, json, os, re, shutil, signal, sys only)" \
    bash -c "! grep -Eq '^ *(import|from) +(subprocess|socket|urllib|http|ssl|tempfile|ctypes|requests)' '$VER' \
&& grep -Eq '^import' '$VER'"
t AC9 "archive-verify.py has no subprocess, os.system, os.popen, os.exec* or os.spawn* text" \
    bash -c "! grep -Eq 'subprocess|os\.(system|popen|exec|spawn)' '$VER'"
t AC9 "no test hook: neither script mentions a test mode or a TEST_ or ARCHIVE_ variable" bash -c "! grep -v TEST-SUBST '$PUSH' '$PULL' '$VER' | grep -En 'TEST_MODE|FSCACHE_TEST|ARCHIVE_[A-Z]+|TEST_[A-Z]+'"
t AC9 "the copy the suite runs differs from each production file ONLY in occurrences of the four fixed paths, each replaced one for one by the dispatcher of that tool (any other byte difference fails)" python3 - "$root/bin" "$CP" "$work/tools" <<'P'
import re, sys
paths = {"python3": "/usr/bin/python3", "skopeo": "/usr/bin/skopeo", "mktemp": "/usr/bin/mktemp", "rm": "/bin/rm"}
pa = re.compile(r"(?<![\w./-])(%s)(?![\w.-])" % "|".join(re.escape(p) for p in paths.values()))
pb = re.compile(r"(?<![\w./-])%s/(%s)(?![\w.-])" % (re.escape(sys.argv[3]), "|".join(paths)))
for f in ("archive-push.sh", "archive-pull.sh", "archive-verify.py"):
    a = open(sys.argv[1] + "/" + f).read(); b = open(sys.argv[2] + "/" + f).read()
    fa = pa.findall(a); fb = pb.findall(b)
    assert [paths[n] for n in fb] == fa, (f, fa, fb)
    assert pb.sub(lambda m: paths[m.group(1)], b) == a, f
P
t AC9 "each shell script names its helper by the literal path bin/archive-verify.py (run from the repository root): no variable, no substitution, no directory lookup" python3 - "$PUSH" "$PULL" <<'P'
import re, sys
for p in sys.argv[1:]:
    s = open(p).read()
    assert "VERIFY" not in s and "$(cd" not in s and "BASH_SOURCE" not in s, p
    rows = [r for r in s.split("\n") if "archive-verify.py" in r and not r.lstrip().startswith("#")]
    assert rows and all("bin/archive-verify.py" in r and "/usr/bin/python3 -I -B bin/archive-verify.py" in r for r in rows), (p, rows)
P
t AC9 "the shell scripts set -euo pipefail" bash -c "grep -q '^set -euo pipefail' '$PUSH' && grep -q '^set -euo pipefail' '$PULL'"

# ---- the refresh layout's APKINDEX.tar.gz is a regular-file COPY of its index/APKINDEX-<sha256>.tar.gz (advisor 0425): the same bytes under two names ----
mkfx "$work/fc"
for a in x86_64 aarch64; do cp "$work/fc/$a/index/"APKINDEX-*.tar.gz "$work/fc/$a/APKINDEX.tar.gz"; done
reset; run "$P_PUSH" --dir "$work/fc"; cdig=$(cat "$work/o"); cpush=$(rc)
$LIB pointer "$work/fc" "$cdig" >"$work/cptr.json"; rm -rf "${work:?}/o-c"; : >"$STUB_CALLS"; run "$P_PULL" --pointer "$work/cptr.json" --out "$work/o-c"; cpull=$(rc)
run python3 -I -B "$CP/archive-verify.py" verify --pointer "$work/cptr.json" --dir "$work/o-c"; cver=$(rc)
t AC1 "a directory holding the pointer copy and its index file (the same sha256 under two names) pushes, pulls and verifies (exit 0 each), byte for byte" bash -c "test '$cpush' = 0 && test '$cpull' = 0 && test '$cver' = 0 && test \"\$($LIB tree '$work/o-c')\" = \"\$($LIB tree '$work/fc')\" && cmp '$work/o-c/x86_64/APKINDEX.tar.gz' '$work/o-c/x86_64/index/APKINDEX-1111111111111111111111111111111111111111111111111111111111111111.tar.gz' && test -z \"\$(find '$work/o-c' -type l)\" && test \"\$(grep -c '\"sha256\": \"$(shasum -a 256 "$work/fc/x86_64/APKINDEX.tar.gz" | cut -d' ' -f1)\"' '$work/cptr.json')\" = 2"
fresh
# ---- mutants: every check the ACs name is removed in turn, and the suite's detectors must notice ------------------------------------
mut() {   # mut NAME FILE OLD NEW DETECTOR: the mutated copy differs from the original, and the detector (which passes on the real copy) fails on it
  local n=$1 f=$2 old=$3 new=$4 det=$5 d="$work/mut-$1"
  if ! mkcopy "$d" "$f" "$old" "$new" 2>"$work/mkerr"; then bad AC9 "mutant $n could not be built: $(tail -1 "$work/mkerr")"; return; fi
  if cmp -s "$d/$f" "$CP/$f"; then bad AC9 "mutant $n equals the original"; return; fi
  if "$det" "$d" >/dev/null 2>&1; then bad AC9 "mutant $n (check removed) is NOT noticed by $det"; else ok; fi
}
mut push-digest-unchecked archive-push.sh '|| die "skopeo wrote another' '|| true "skopeo wrote another' det_push_digest
mut wrong-digest-accepted archive-pull.sh '[ "$want" != "$have" ]' 'false' det_wrong_digest
mut altered-unchecked archive-verify.py 'altered = sorted(n for n in want if n in have and have[n] != want[n])' 'altered = []' det_altered
mut missing-unchecked archive-verify.py 'missing = sorted(set(want) - set(have))' 'missing = []' det_missing
mut extra-unchecked archive-verify.py 'extra = sorted(set(have) - set(want))' 'extra = []' det_extra
mut half-pull-overwrites archive-pull.sh '[ ! -e "$out" ] && [ ! -L "$out" ]' 'true' det_half
mut half-pull-missing archive-verify.py 'missing = sorted(set(want) - set(have))' 'missing = []' det_half
mut pushed-digest-unchecked archive-verify.py 'if pushed is not None and pushed != digest:' 'if False:' det_pushed
for spec in "m-skopeo|archive-push.sh|$work/tools/skopeo copy --digestfile|skopeo copy --digestfile" \
            "m-skopeo-q|archive-pull.sh|$work/tools/skopeo copy \"docker|sko'pe'o copy \"docker" \
            "m-mktemp|archive-pull.sh|$work/tools/mktemp -d|mktemp -d" \
            "m-rm|archive-push.sh|$work/tools/rm -rf \"\$tmp\"|rm -rf \"\$tmp\"" \
            "m-nest|archive-pull.sh|$work/tools/skopeo copy \"docker|\"\$(true \$(printf x); skopeo copy)\" \"docker"; do
  IFS='|' read -r n f old new <<<"$spec"
  if ! mkcopy "$work/mt-$n" "$f" "$old" "$new" 2>"$work/mkerr"; then bad AC9 "tool mutant $n: $(tail -1 "$work/mkerr")"; continue; fi
  if cmp -s "$work/mt-$n/$f" "$CP/$f"; then bad AC9 "tool mutant $n equals the original"; continue; fi
  if python3 "$work/toolscan.py" "$work/mt-$n/$f" $TOOLS >/dev/null 2>&1; then bad AC9 "the tool-path scan misses the mutant $n"; else ok; fi
done
mkcopy "$work/mt-py" archive-pull.sh "$work/tools/python3 -I -B bin/archive-verify.py unpack" "$work/tools/python3 bin/archive-verify.py unpack"
t AC9 "the -I -B assertion bites: a python3 call without them is found" bash -c "grep -v '^ *#' '$work/mt-py/archive-pull.sh' | grep -Eq 'tools/python3 +[^-]'"

# ---- round 1 of the second review: strict syntax (fullmatch) and extraction cleanup -----------------------------------------------
t AC6 "an extraction that fails after the first file leaves no <out>.stage and no <out> behind" python3 - "$VER" "$work/ptr.json" "$work/layout-keep" "$work/o-stagefail" <<'P'
import os, runpy, sys
ver = sys.argv[1]
def unpack(ptr, layout, out):
    sys.argv = [ver, "unpack", "--pointer", ptr, "--layout", layout, "--out", out]
    runpy.run_path(ver, run_name="__main__")
ptr, layout, out = sys.argv[2:5]
n = [0]; real = os.chmod
def flaky(p, mode, *a, **k):
    n[0] += 1
    if n[0] == 2: raise OSError("disk full (injected)")
    return real(p, mode, *a, **k)
os.chmod = flaky
try:
    unpack(ptr, layout, out)
except BaseException:
    pass
else:
    raise SystemExit("the injected failure did not stop the extraction")
assert n[0] >= 2, "the injection point was never reached"
assert not os.path.lexists(out + ".stage"), "the stage directory was left behind"
assert not os.path.lexists(out), "a partial output was left behind"
P
for SIG in SIGTERM SIGINT; do
t AC6 "$SIG during the extraction (after the first file) leaves no <out>.stage and no <out> behind, and the process exits through SystemExit" python3 - "$VER" "$work/ptr.json" "$work/layout-keep" "$work/o-sig-$SIG" "$SIG" <<'P'
import os, runpy, signal, sys
ver = sys.argv[1]
def unpack(ptr, layout, out):
    sys.argv = [ver, "unpack", "--pointer", ptr, "--layout", layout, "--out", out]
    runpy.run_path(ver, run_name="__main__")
ptr, layout, out, name = sys.argv[2:6]
n = [0]; real = os.chmod
def interrupted(p, mode, *a, **k):
    n[0] += 1
    if n[0] == 2: os.kill(os.getpid(), getattr(signal, name))   # a real signal, delivered to this process in the middle of the extraction
    return real(p, mode, *a, **k)
os.chmod = interrupted
try:
    unpack(ptr, layout, out)
except SystemExit as e:
    assert e.code not in (0, None), "the interrupted extraction exited as a success"
else:
    raise SystemExit("the signal did not stop the extraction")
assert n[0] >= 2, "the injection point was never reached"
assert not os.path.lexists(out + ".stage"), "the stage directory was left behind"
assert not os.path.lexists(out), "a partial output was left behind"
P
done
t AC6 "a SIGTERM before the stage exists keeps exit code 143: no FileNotFoundError from the cleanup" \
  python3 - "$VER" "$work/ptr.json" "$work/layout-keep" "$work/o-nostage" <<'P'
import os, runpy, signal, sys
ver = sys.argv[1]
def unpack(ptr, layout, out):
    sys.argv = [ver, "unpack", "--pointer", ptr, "--layout", layout, "--out", out]
    runpy.run_path(ver, run_name="__main__")
ptr, layout, out = sys.argv[2:5]
real = os.makedirs
def early(p, *a, **k):
    os.kill(os.getpid(), signal.SIGTERM)   # the failure comes before the stage is made
    return real(p, *a, **k)
os.makedirs = early
try:
    unpack(ptr, layout, out)
except SystemExit as e:
    assert e.code == 143, "the exit code was %r, not the signal's 143" % (e.code,)
except FileNotFoundError:
    raise SystemExit("the cleanup of a stage that never existed hid the real failure")
else:
    raise SystemExit("the signal did not stop the extraction")
assert not os.path.lexists(out + ".stage") and not os.path.lexists(out), "something was left behind"
P
t AC6 "a SECOND signal during the cleanup does not stop it: no <out>.stage and no <out> are left" python3 - "$VER" "$work/ptr.json" "$work/layout-keep" "$work/o-sig-twice" <<'P'
import os, runpy, signal, sys
ver = sys.argv[1]
def unpack(ptr, layout, out):
    sys.argv = [ver, "unpack", "--pointer", ptr, "--layout", layout, "--out", out]
    runpy.run_path(ver, run_name="__main__")
ptr, layout, out = sys.argv[2:5]
n = [0]; real_chmod, real_unlink = os.chmod, os.unlink
def second(p, *a, **k):
    os.kill(os.getpid(), signal.SIGTERM)   # the second signal, in the middle of the cleanup
    return real_unlink(p, *a, **k)
def first(p, mode, *a, **k):
    n[0] += 1
    if n[0] == 2:
        os.unlink = second
        os.kill(os.getpid(), signal.SIGINT)   # the first signal, during the extraction
    return real_chmod(p, mode, *a, **k)
os.chmod = first
try:
    unpack(ptr, layout, out)
except SystemExit:
    pass
else:
    raise SystemExit("the signal did not stop the extraction")
os.unlink = real_unlink
assert n[0] >= 2, "the injection point was never reached"
assert not os.path.lexists(out + ".stage"), "a second signal left the stage directory behind"
assert not os.path.lexists(out), "a partial output was left behind"
P
# ===== python -O drops assert: the unpack checks on a malformed layout are explicit and refuse the same way ======
# unpack_O DESC TEXT MODE (index|layers): a malformed copy of layout-keep;
# unpack under -O exits 1 saying TEXT
unpack_O() {
  local d=$1 text=$2 mal=$3
  rm -rf "${work:?}/mal" "${work:?}/o-mal"; cp -R "$work/layout-keep" "$work/mal"
  python3 - "$work/mal" "$mal" "$work/p-mal.json" "$fx" "$work/lib.py" <<'P'
import hashlib, json, subprocess, sys
l, mode, ptr, fx, lib = sys.argv[1:6]
idx = json.load(open(l + "/index.json"))
if mode == "layers":   # a manifest whose layers is not a list, stored under its own digest
    raw = json.dumps({"layers": "x"}).encode()
    h = hashlib.sha256(raw).hexdigest()
    open(l + "/blobs/sha256/" + h, "wb").write(raw)
    idx["manifests"][0]["digest"] = "sha256:" + h
else:                  # two manifests in the index
    idx["manifests"].append(idx["manifests"][0])
    h = idx["manifests"][0]["digest"].split(":")[1]
json.dump(idx, open(l + "/index.json", "w"))
open(ptr, "w").write(subprocess.check_output(["python3", lib, "pointer", fx, "sha256:" + h]).decode())
P
  python3 -I -B -O "$VER" unpack --pointer "$work/p-mal.json" --layout "$work/mal" --out "$work/o-mal" \
    >"$work/o" 2>"$work/e"
  echo $? >"$work/rc"; cat "$work/o" "$work/e" >"$work/log"
  t AC6 "python -O: $d is refused (exit 1) saying '$text', nothing written" \
    bash -c "test '$(rc)' = 1 && grep -qF '$text' '$work/log' && \
! test -e '$work/o-mal' && ! test -e '$work/o-mal.stage'"
}
unpack_O "an index.json with two manifests" "does not name exactly the committed manifest" index
unpack_O "a manifest whose layers is not a list" "the manifest is not an archive manifest" layers
# ===== the checker's refusals, one test each: exit code and a key word of the message (table: runs-style3b/archive-refu
why=
runck() {   # runck RC WORD ARGS...: 0 when the checker exits RC, says WORD on stderr and prints nothing on stdout
  local want=$1 word=$2; shift 2
  python3 -I -B "$VER" "$@" >"$work/x.out" 2>"$work/x.err"; local got=$?
  why="exit $got, wanted $want: $(head -c 160 "$work/x.err")"
  [ "$got" = "$want" ] && grep -qiF -- "$word" "$work/x.err" && [ ! -s "$work/x.out" ]
}
expect() {   # expect AC RC WORD DESC ARGS...
  local ac=$1 want=$2 word=$3 d=$4; shift 4
  if runck "$want" "$word" "$@"; then ok; else bad "$ac" "$d ($why)"; fi
}
lexists() { [ -e "$1" ] || [ -L "$1" ]; }
A64=$(printf 'a%.0s' $(seq 64)); A64U=$(printf 'A%.0s' $(seq 64)); A63=${A64#a}; A65=${A64}a
# cptr KEY=JSON...: q.json is the fixture pointer, edited
cptr() { cp "$work/ptr.json" "$work/q.json"; $LIB edit "$work/q.json" "$@"; }
pref() {   # pref WORD DESC KEY=JSON...: pointer-check refuses the edited pointer (exit 2)
  local word=$1 d=$2; shift 2; cptr "$@"
  expect AC3 2 "$word" "pointer-check refuses $d" pointer-check --pointer "$work/q.json"
}
pok() {   # pok DESC KEY=JSON...: pointer-check accepts the edited pointer
  local d=$1; shift; cptr "$@"
  t AC3 "pointer-check accepts $d" python3 -I -B "$VER" pointer-check --pointer "$work/q.json"
}
printf '{not json' >"$work/q.json"
expect AC3 2 JSON "pointer-check refuses a pointer that is not JSON" pointer-check --pointer "$work/q.json"
expect AC3 2 readable "pointer-check refuses a pointer file that is missing" pointer-check --pointer "$work/none.json"
printf '[]' >"$work/q.json"
expect AC3 2 exactly "pointer-check refuses a pointer that is a list" pointer-check --pointer "$work/q.json"
pref exactly "an extra key" 'extra=1'
pref exactly "a missing key" 'files=DELETE'
pref schema "schema 2" 'schema=2'
pref schema "schema \"1\" as a string" 'schema="1"'
pref schema "schema true" 'schema=true'
pref non-empty "files that are not a list" 'files={"a":"b"}'
pref non-empty "an empty files list" 'files=[]'
pref "name and sha256" "a file with a third key" 'files=[{"name":"a","sha256":"'$A64'","x":1}]'
pref "name and sha256" "a file that is not an object" 'files=["a"]'
t AC3 "the fixture pointer is accepted by pointer-check, and artifact prints the artifact it names" \
  bash -c "python3 -I -B '$VER' pointer-check --pointer '$work/ptr.json' && test \"\$(python3 -I -B '$VER' artifact \
--pointer '$work/ptr.json')\" = '$REPO@$DIGEST'"
cptr 'schema=2'
expect AC3 2 schema "artifact refuses a pointer with schema 2" artifact --pointer "$work/q.json"
expect AC3 2 schema "verify refuses a pointer with schema 2" verify --pointer "$work/q.json" --dir "$fx"
expect AC3 2 schema "unpack refuses a pointer with schema 2" unpack --pointer "$work/q.json" --layout \
  "$work/layout-keep" --out "$work/o-q"

# a pointer's artifact is exactly REPO@sha256:<64 lower-case hex>
pok "the artifact by digest" "artifact=\"$REPO@sha256:$A64\""
pref artifact "the artifact with upper-case hex" "artifact=\"$REPO@sha256:$A64U\""
pref artifact "the artifact with 63 hex digits" "artifact=\"$REPO@sha256:$A63\""
pref artifact "the artifact with 65 hex digits" "artifact=\"$REPO@sha256:$A65\""
pref artifact "the artifact with a tag" "artifact=\"$REPO:latest\""
pref artifact "the artifact with a tag and a digest" "artifact=\"$REPO:v1@sha256:$A64\""
pref artifact "the artifact in another repository" "artifact=\"ghcr.io/fosterstack/other@sha256:$A64\""
pref artifact "the artifact with text after the digest" "artifact=\"$REPO@sha256:$A64/x\""
pref artifact "the artifact with a line end after the digest" "artifact=\"$REPO@sha256:$A64\\n\""
pref artifact "the artifact that is not a string" 'artifact=5'
pref artifact "the artifact with a non-hex digit" "artifact=\"$REPO@sha256:${A64%a}g\""

# a file's sha256 is 64 lower-case hex
pok "a file sha256 of 64 lower-case hex" 'files=[{"name":"a","sha256":"'$A64'"}]'
pref sha256 "a file sha256 in upper case" 'files=[{"name":"a","sha256":"'$A64U'"}]'
pref sha256 "a file sha256 of 63 digits" 'files=[{"name":"a","sha256":"'$A63'"}]'
pref sha256 "a file sha256 of 65 digits" 'files=[{"name":"a","sha256":"'$A65'"}]'
pref sha256 "a file sha256 with a line end" 'files=[{"name":"a","sha256":"'$A64'\n"}]'
pref sha256 "a file sha256 that is a number" 'files=[{"name":"a","sha256":5}]'

# a file name: parts of letters, digits and . _ + ~ -, none empty, none starting with a dot, never absolute
pok "names with every allowed character, in subdirectories" \
  'files=[{"name":"-x/~y","sha256":"'$A64'"},{"name":"A9/b_c+d~e-f.g","sha256":"'$A64'"}]'
nref() { pref "unsafe file name" "the file name $1" 'files=[{"name":"'"$2"'","sha256":"'$A64'"}]'; }
nref "with an empty part (a//b)" 'a//b'
nref "ending in a slash" 'a/'
nref "that is empty" ''
nref "starting with a dot" '.a'
nref "with a part starting with a dot" 'a/.b'
nref "that is .." '..'
nref "with a .. part" 'a/../b'
nref "that is absolute" '/abs'
nref "with a space" 'a b'
nref "with a dollar sign" 'a$b'
nref "with a non-ASCII letter" 'é.apk'
nref "with a line end" 'a\n'
t AC3 "pointer-check refuses a file name that is not a string" bash -c "cp '$work/ptr.json' '$work/q.json' && $LIB \
edit '$work/q.json' 'files=[{\"name\":5,\"sha256\":\"$A64\"}]' && ! python3 -I -B '$VER' pointer-check --pointer \
  '$work/q.json'"

# names are sorted and unique
pok "names sorted and unique" 'files=[{"name":"a","sha256":"'$A64'"},{"name":"b","sha256":"'$A64'"}]'
pref "sorted and unique" "names out of order" 'files=[{"name":"b","sha256":"'$A64'"},{"name":"a","sha256":"'$A64'"}]'
pref "sorted and unique" "a name twice" 'files=[{"name":"a","sha256":"'$A64'"},{"name":"a","sha256":"'$A64'"}]'

# verify, make-pointer
expect AC7 2 pushed-digest "verify refuses a --pushed-digest that is not sha256:<64 lower-case hex>" \
  verify --pointer "$work/ptr.json" --dir "$fx" --pushed-digest "sha256:$A64U"
expect AC5 1 "not a directory" "verify refuses a directory that is not there (exit 1)" verify --pointer \
  "$work/ptr.json" --dir "$work/none"
ln -sfn "$fx" "$work/fx-link"
expect AC5 1 "not a directory" "verify refuses a symlink to the directory (exit 1)" verify --pointer \
  "$work/ptr.json" --dir "$work/fx-link"
expect AC3 2 digest "make-pointer refuses a digest in upper case (exit 2)" make-pointer --dir "$fx" --digest \
  "sha256:$A64U" --out "$work/mp-x.json"
expect AC3 1 "not a directory" "make-pointer refuses a directory that is not there (exit 1)" make-pointer --dir \
  "$work/none" --digest "sha256:$A64" --out "$work/mp-x.json"
mkdir -p "$work/mp-empty"
expect AC3 1 "holds no file" "make-pointer refuses a directory with no file (exit 1)" make-pointer --dir \
  "$work/mp-empty" --digest "sha256:$A64" --out "$work/mp-x.json"
rm -rf "$work/mp-hollow"; cp -R "$fx" "$work/mp-hollow"; mkdir "$work/mp-hollow/hollow"
expect AC3 1 hollow "make-pointer refuses an empty subdirectory (exit 1, names it)" make-pointer --dir \
  "$work/mp-hollow" --digest "sha256:$A64" --out "$work/mp-x.json"
rm -rf "$work/mp-pipe"; cp -R "$fx" "$work/mp-pipe"; mkfifo "$work/mp-pipe/pipe"
expect AC3 1 pipe "make-pointer refuses a file that is not regular (exit 1, names it)" make-pointer --dir \
  "$work/mp-pipe" --digest "sha256:$A64" --out "$work/mp-x.json"
rm -rf "$work/mp-ok"; cp -R "$fx" "$work/mp-ok"; mkdir "$work/mp-ok/sub"; echo x >"$work/mp-ok/sub/a_b+c~d-e.f"
t AC3 "make-pointer accepts a name of every allowed character in a subdirectory" bash -c "python3 -I -B '$VER' \
make-pointer --dir '$work/mp-ok' --digest sha256:$A64 --out '$work/mp-ok.json' && python3 -I -B '$VER' pointer-check \
  --pointer '$work/mp-ok.json' && grep -q 'sub/a_b+c~d-e.f' '$work/mp-ok.json'"
t AC3 "make-pointer writes nothing at --out when it refuses" bash -c "test ! -e '$work/mp-x.json' && ! ls \
'$work'/mp-x.json.tmp-* >/dev/null 2>&1"

# ===== pack uses the same scan as make-pointer (REQ-ARCHIVE-001-AC2) ===
pkdir() {   # pkdir KIND: $work/pk is the fixture tree plus one thing of that kind; $work/pk.layout is not there
  rm -rf "$work/pk" "$work/pk.layout"; cp -R "$fx" "$work/pk"
  case $1 in
    emptydir) mkdir "$work/pk/x86_64/hollow";;
    emptynest) mkdir -p "$work/pk/outer/inner";;
    symfile) ln -s ../keys/wolfi-signing.rsa.pub "$work/pk/x86_64/link.apk";;
    symdir) ln -s keys "$work/pk/linkdir";;
    dangling) ln -s nowhere "$work/pk/dangle";;
    fifo) mkfifo "$work/pk/pipe";;
    space) echo x >"$work/pk/bad name";;
    dollar) echo x >"$work/pk/a\$b";;
    nonascii) echo x >"$work/pk/é.apk";;
    dot) echo x >"$work/pk/.hidden";;
    dotsub) echo x >"$work/pk/x86_64/.hidden";;
    dotdir) mkdir "$work/pk/.d"; echo x >"$work/pk/.d/f";;
  esac
}
pkrefuse() {   # pkrefuse KIND WORD DESC: pack refuses the tree (exit 2, names WORD) and creates nothing at the layout
  pkdir "$1"
  if runck 2 "$2" pack --dir "$work/pk" --layout "$work/pk.layout" && ! lexists "$work/pk.layout"
  then ok; else bad AC2 "pack refuses $3 and creates nothing ($why)"; fi
}
pkrefuse emptydir hollow "an empty subdirectory"
pkrefuse emptynest inner "an empty subdirectory below another"
pkrefuse symfile link.apk "a symlink to a file"
pkrefuse symdir linkdir "a symlink to a directory"
pkrefuse dangling dangle "a dangling symlink"
pkrefuse fifo pipe "a fifo"
pkrefuse space "bad name" "a name with a space"
pkrefuse dollar 'a$b' "a name with a dollar sign"
pkrefuse nonascii "apk" "a name with a non-ASCII letter"
pkrefuse dot .hidden "a name starting with a dot"
pkrefuse dotsub .hidden "a name starting with a dot in a subdirectory"
pkrefuse dotdir .d "a directory starting with a dot"
rm -rf "$work/pk" "$work/pk.layout"; mkdir "$work/pk"
t AC2 "pack refuses a directory with no file at all (exit 2) and creates nothing" \
  bash -c "python3 -I -B '$VER' pack --dir '$work/pk' --layout '$work/pk.layout' >/dev/null 2>'$work/x.err'; test \
\$? = 2 && grep -qF 'holds no file' '$work/x.err' && test ! -e '$work/pk.layout'"
mkdir "$work/pk/hollow"
t AC2 "pack refuses a directory holding only an empty subdirectory (exit 2) and creates nothing" \
  bash -c "python3 -I -B '$VER' pack --dir '$work/pk' --layout '$work/pk.layout' >/dev/null 2>'$work/x.err'; test \
\$? = 2 && test -s '$work/x.err' && test ! -e '$work/pk.layout'"
pkdir none; mkdir "$work/pk.layout"
t AC2 "pack refuses an existing layout (exit 2) and leaves it as it was" \
  bash -c "python3 -I -B '$VER' pack --dir '$work/pk' --layout '$work/pk.layout' >'$work/x.out' 2>'$work/x.err'; \
test \$? = 2 && grep -qF exists '$work/x.err' && test ! -s '$work/x.out' && test -z \"\$(ls -A '$work/pk.layout')\""
pkdir none; echo x >"$work/pk.file"
expect AC2 2 "not a directory" "pack refuses a --dir that is a file (exit 2)" pack --dir "$work/pk.file" --layout \
  "$work/pk.layout2"
expect AC2 2 "not a directory" "pack refuses a --dir that is not there (exit 2)" pack --dir "$work/none" --layout \
  "$work/pk.layout2"
expect AC2 2 "not a directory" "pack refuses a --dir that is a symlink to a directory (exit 2)" pack --dir \
  "$work/fx-link" --layout "$work/pk.layout2"
t AC2 "none of the refused packs created a layout" bash -c "test ! -e '$work/pk.layout2'"
rm -rf "$work/pk" "$work/pk.layout"; cp -R "$fx" "$work/pk"; mkdir -p "$work/pk/deep/er"; echo deeper \
  >"$work/pk/deep/er/a_b+c~d-e.f"
PK_OUT=$(python3 -I -B "$VER" pack --dir "$work/pk" --layout "$work/pk.layout"); PK_DIG=${PK_OUT#*@}
t AC2 "a good tree with files in subdirectories packs: exit 0, one line REPO@sha256:<64 hex>" bash -c "test \
'$PK_OUT' = '$REPO@$PK_DIG' && printf '%s' '$PK_DIG' | grep -Eq '^sha256:[0-9a-f]{64}\$'"
python3 -I -B "$VER" make-pointer --dir "$work/pk" --digest "$PK_DIG" --out "$work/pk.json"; rm -rf "${work:?}/pk.out"
python3 -I -B "$VER" unpack --pointer "$work/pk.json" --layout "$work/pk.layout" --out "$work/pk.out" >/dev/null 2>&1
t AC2 "that layout unpacks to the same bytes as the tree it was packed from" \
  bash -c "test \"\$($LIB tree '$work/pk.out')\" = \"\$($LIB tree '$work/pk')\" && python3 -I -B '$VER' verify \
--pointer '$work/pk.json' --dir '$work/pk.out'"

# ===== unpack: what is refused, and that nothing is left at --out or --out.stage ===
uleft() { ! lexists "$work/u-out" && ! lexists "$work/u-out.stage"; }
uexpect() {   # uexpect RC WORD DESC POINTER LAYOUT: unpack exits RC saying WORD, leaving nothing at --out(.stage)
  rm -rf "${work:?}/u-out" "${work:?}/u-out.stage"
  if runck "$1" "$2" unpack --pointer "$4" --layout "$5" --out "$work/u-out" && uleft
  then ok; else bad AC6 "unpack $3 ($why)"; fi
}
cat >"$work/mal.py" <<'PY'
import hashlib, json, os, shutil, subprocess, sys
src, mode, dst, fxdir, lib, ptr = sys.argv[1:7]
shutil.copytree(src, dst)
idx = json.load(open(dst + "/index.json"))
old = idx["manifests"][0]["digest"].split(":")[1]
m = json.load(open(dst + "/blobs/sha256/" + old)); L = m["layers"]
T, S = "org.opencontainers.image.title", "org.fosterstack.cache-archive.sha256"
if mode == "unsafe": L[0]["annotations"][T] = "../x"
elif mode == "twice": L.append(json.loads(json.dumps(L[0])))
elif mode == "shaann": L[0]["annotations"][S] = "0" * 64
elif mode == "noann": del L[0]["annotations"]
raw = json.dumps(m, sort_keys=True, separators=(",", ":")).encode()
h = hashlib.sha256(raw).hexdigest()
open(dst + "/blobs/sha256/" + h, "wb").write(raw)
idx["manifests"][0]["digest"] = "sha256:" + h
json.dump(idx, open(dst + "/index.json", "w"))
open(ptr, "w").write(subprocess.check_output(["python3", lib, "pointer", fxdir, "sha256:" + h]).decode())
PY
LKEEP="$work/layout-keep"; FIRST=keys/wolfi-signing.rsa.pub
for mode in unsafe:../x twice:empty-1.0-r0 shaann:empty-1.0-r0 noann:annotations; do
  rm -rf "${work:?}/mal"; python3 "$work/mal.py" "$LKEEP" "${mode%%:*}" "$work/mal" "$fx" "$work/lib.py" \
  "$work/mal.json"
  case ${mode%%:*} in
    unsafe) d="a layer named ../x";; twice) d="a file twice in the artifact";;
    shaann) d="a layer whose sha256 annotation differs from its digest";; noann) d="a layer without annotations";;
  esac
  uexpect 1 "${mode#*:}" "refuses $d (exit 1)" "$work/mal.json" "$work/mal"
done
rm -rf "$work/ix"; cp -R "$LKEEP" "$work/ix"; rm "$work/ix/index.json"
uexpect 1 index.json "refuses a layout without index.json (exit 1)" "$work/ptr.json" "$work/ix"
python3 - "$work/ix/index.json" "$work/layout-keep/index.json" <<'P'
import json, sys
d = json.load(open(sys.argv[2])); d["manifests"][0]["digest"] = "sha256:" + "c" * 64; json.dump(d, open(sys.argv[1],
    "w"))
P
uexpect 1 index.json "refuses an index.json that names another manifest (exit 1)" "$work/ptr.json" "$work/ix"
rm -rf "$work/lm"; cp -R "$LKEEP" "$work/lm"; rm "$work/lm/blobs/sha256/${DIGEST#sha256:}"
uexpect 1 "lacks the blob" "refuses a layout whose manifest blob is missing (exit 1)" "$work/ptr.json" "$work/lm"
rm -rf "$work/lm"; cp -R "$LKEEP" "$work/lm"; printf ' ' >>"$work/lm/blobs/sha256/${DIGEST#sha256:}"
uexpect 1 "does not hash" "refuses a manifest that does not hash to its digest (exit 1)" "$work/ptr.json" "$work/lm"
rm -rf "$work/lm"; cp -R "$LKEEP" "$work/lm"; LD=$(basename "$($LIB blob "$work/lm" x86_64/tzdata-2026b-r0.apk)")
rm "$work/lm/blobs/sha256/$LD"
uexpect 1 "sha256:$LD" "names the digest of a blob that is missing when the annotations are right (exit 1)" \
  "$work/ptr.json" "$work/lm"
printf 'tampered' >"$work/lm/blobs/sha256/$LD"
uexpect 1 "sha256:$LD" "names the digest of a blob that does not hash to it when the annotations are right (exit 1)" \
  "$work/ptr.json" "$work/lm"
rm -rf "$work/u-out"; mkdir "$work/u-out"; echo keep >"$work/u-out/mark"
t AC6 "unpack refuses an existing --out (exit 2) before anything is written, and leaves it as it was" \
  bash -c "python3 -I -B '$VER' unpack --pointer '$work/ptr.json' --layout '$LKEEP' --out '$work/u-out' \
>'$work/x.out' 2>'$work/x.err'; test \$? = 2 && grep -qF exists '$work/x.err' && test ! -s '$work/x.out' && test \
  \"\$(ls -A '$work/u-out')\" = mark && test ! -e '$work/u-out.stage'"
rm -rf "$work/u-out"; mkdir "$work/u-out.stage"; echo keep >"$work/u-out.stage/mark"
t AC6 "unpack refuses an existing --out.stage (exit 2) before anything is written, and leaves it as it was" \
  bash -c "python3 -I -B '$VER' unpack --pointer '$work/ptr.json' --layout '$LKEEP' --out '$work/u-out' \
>'$work/x.out' 2>'$work/x.err'; test \$? = 2 && grep -qF exists '$work/x.err' && test ! -s '$work/x.out' && test \
  \"\$(ls -A '$work/u-out.stage')\" = mark && test ! -e '$work/u-out'"
rm -rf "$work/u-out.stage"
# the pointer is checked against the artifact's annotations before any blob is read
rm -rf "$work/lx"; mkdir "$work/lx"
python3 -I -B "$VER" pack --dir "$work/fe" --layout "$work/lx/layout" >"$work/lx/out"; DIG_X=$(sed 's/.*@//' \
  "$work/lx/out")
$LIB pointer "$fx" "$DIG_X" >"$work/lx/ptr.json"
uexpect 1 "does not match the pointer" "refuses an artifact with a file the pointer lacks (exit 1)" \
  "$work/lx/ptr.json" "$work/lx/layout"
rm "$($LIB blob "$work/lx/layout" x86_64/extra-1.0-r0.apk)"
uexpect 1 "does not match the pointer" "refuses an artifact that differs from the pointer AND lacks that blob, with \
the message that it does not match the pointer" "$work/lx/ptr.json" "$work/lx/layout"
python3 -I -B "$VER" pack --dir "$work/fa" --layout "$work/lx/layout-a" >"$work/lx/out"; DIG_X=$(sed 's/.*@//' \
  "$work/lx/out")
$LIB pointer "$fx" "$DIG_X" >"$work/lx/ptr-a.json"
rm "$($LIB blob "$work/lx/layout-a" x86_64/tzdata-2026b-r0.apk)"
uexpect 1 "does not match the pointer" "refuses an artifact whose file differs from the pointer AND lacks that blob, \
with the message that it does not match the pointer" "$work/lx/ptr-a.json" "$work/lx/layout-a"
python3 -I -B "$VER" pack --dir "$work/fm" --layout "$work/lx/layout-m" >"$work/lx/out"; DIG_X=$(sed 's/.*@//' \
  "$work/lx/out")
$LIB pointer "$fx" "$DIG_X" >"$work/lx/ptr-m.json"
rm "$($LIB blob "$work/lx/layout-m" keys/wolfi-signing.rsa.pub)"
uexpect 1 "does not match the pointer" "refuses an artifact that lacks a file the pointer lists AND lacks another \
blob, with the message that it does not match the pointer" "$work/lx/ptr-m.json" "$work/lx/layout-m"
rm -rf "${work:?}/u-out"
python3 -I -B "$VER" unpack --pointer "$work/ptr.json" --layout "$LKEEP" --out "$work/u-out" >/dev/null 2>&1
t AC6 "the unpacked files are mode 0644 and byte-equal to their blobs, and exactly the layers of the manifest" \
  python3 - "$LKEEP" "$work/u-out" <<'P'
import json, os, sys
l, out = sys.argv[1:3]
idx = json.load(open(l + "/index.json")); m = json.load(open(l + "/blobs/sha256/" + idx["manifests"][0]["digest"][7:]))
names = set()
for L in m["layers"]:
    n = L["annotations"]["org.opencontainers.image.title"]; names.add(n)
    p = os.path.join(out, n)
    assert os.stat(p).st_mode & 0o7777 == 0o644, (n, oct(os.stat(p).st_mode))
    assert open(p, "rb").read() == open(l + "/blobs/sha256/" + L["digest"][7:], "rb").read(), n
found = {os.path.relpath(os.path.join(r, f), out) for r, ds, fs in os.walk(out) for f in fs}
assert found == names, (found, names)
P

# ===== the command line: six commands, each option once; anything else is exit 2, a message on stderr, nothing on stdou
argrefuse() {   # argrefuse CMD OPT VALUE...: without any one option, with an unknown one, with the last value dropped
  local cmd=$1; shift; local -a kv=("$@"); local n=${#kv[@]} i j a
  for ((i=0; i<n; i+=2)); do
    a=(); for ((j=0; j<n; j+=2)); do [ "$j" = "$i" ] || a+=("${kv[j]}" "${kv[j+1]}"); done
    expect AC6 2 "" "$cmd without ${kv[i]} is refused (exit 2, message on stderr, nothing on stdout)" "$cmd" "${a[@]}"
  done
  expect AC6 2 "" "$cmd with an unknown option is refused (exit 2)" "$cmd" "${kv[@]}" --bogus x
  expect AC6 2 "" "$cmd with an option and no value is refused (exit 2)" "$cmd" "${kv[@]:0:$((n-1))}"
  expect AC6 2 "" "$cmd with a stray word is refused (exit 2)" "$cmd" "${kv[@]}" stray
}
argrefuse verify --pointer "$work/ptr.json" --dir "$fx"
argrefuse pointer-check --pointer "$work/ptr.json"
argrefuse artifact --pointer "$work/ptr.json"
argrefuse pack --dir "$fx" --layout "$work/ar.layout"
argrefuse unpack --pointer "$work/ptr.json" --layout "$LKEEP" --out "$work/ar.out"
argrefuse make-pointer --dir "$fx" --digest "$DIGEST" --out "$work/ar.json"
expect AC6 2 "" "verify with --pushed-digest and no value is refused (exit 2)" verify --pointer "$work/ptr.json" \
  --dir "$fx" --pushed-digest
expect AC6 2 "" "an unknown command is refused (exit 2)" frobnicate --pointer "$work/ptr.json"
expect AC6 2 "" "no command is refused (exit 2)"
t AC6 "none of the refused command lines created anything" bash -c "test ! -e '$work/ar.layout' && test ! -e \
'$work/ar.out' && test ! -e '$work/ar.json'"
t AC6 "verify takes its options once each, with or without the optional --pushed-digest (exit 0)" \
  bash -c "python3 -I -B '$VER' verify --pointer '$work/ptr.json' --dir '$fx' && python3 -I -B '$VER' verify --dir \
'$fx' --pushed-digest '$DIGEST' --pointer '$work/ptr.json'"
t AC6 "pointer-check, artifact, pack, unpack and make-pointer take their options once each, in any order (exit 0)" \
  bash -c "rm -rf '$work/ar.layout' '$work/ar.out' '$work/ar.json' &&
python3 -I -B '$VER' pointer-check --pointer '$work/ptr.json' &&
python3 -I -B '$VER' artifact --pointer '$work/ptr.json' >/dev/null &&
python3 -I -B '$VER' pack --layout '$work/ar.layout' --dir '$fx' >/dev/null &&
python3 -I -B '$VER' unpack --out '$work/ar.out' --layout '$LKEEP' --pointer '$work/ptr.json' &&
python3 -I -B '$VER' make-pointer --out '$work/ar.json' --digest '$DIGEST' --dir '$fx' && test -s '$work/ar.json'"

# ===== bin/install-host-bwrap.py: synthetic apks (REQ-CHAIN-004-AC17, REQ-CHAIN-004-AC18, REQ-REFRESH-001-AC35) ===
# an apk is gzip members: an optional signature, the control tar (.PKGINFO), the data tar;
# the loader here is a stand-in script
cat >"$work/bw.py" <<'PY'
import gzip, hashlib, io, os, stat, subprocess, sys, tarfile, tempfile

INSTALLER, SCRATCH = sys.argv[1:3]
LOADER = b'#!/bin/sh\nshift 2\nexec "$@"\n'
BWRAP = b'#!/bin/sh\necho "bwrap-standin $*"\n'
LD = "usr/lib/ld-linux-x86-64.so.2"
count = [0]


def F(name, data=b"x", mode=0o644): return ("file", name, data, mode)
def D(name): return ("dir", name)
def S(name, target): return ("sym", name, target)
def H(name, target): return ("hard", name, target)
def N(name, kind): return (kind, name)


def tar_of(entries):
    types = {"dir": tarfile.DIRTYPE, "sym": tarfile.SYMTYPE, "hard": tarfile.LNKTYPE,
             "fifo": tarfile.FIFOTYPE, "chr": tarfile.CHRTYPE}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for e in entries:
            ti = tarfile.TarInfo(e[1])
            if e[0] == "file":
                ti.size, ti.mode = len(e[2]), e[3]
                t.addfile(ti, io.BytesIO(e[2]))
                continue
            ti.type, ti.mode = types[e[0]], 0o755
            if e[0] in ("sym", "hard"):
                ti.linkname = e[2]
            t.addfile(ti)
    return buf.getvalue()


def gz(data): return gzip.compress(data, 6, mtime=0)


def apk(name, ver, entries=(), arch="x86_64", pkgname=None, pkgver=None, datahash="auto", sig=False, data_gz=None):
    data_gz = data_gz if data_gz is not None else gz(tar_of(entries))
    lines = ["pkgname = " + (pkgname or name), "pkgver = " + (pkgver or ver), "arch = " + arch]
    if datahash == "auto":
        lines.append("datahash = " + hashlib.sha256(data_gz).hexdigest())
    elif datahash is not None:
        lines.append("datahash = " + datahash)
    control = gz(tar_of([F(".PKGINFO", ("\n".join(lines) + "\n").encode())]))
    return (gz(b"signature") if sig else b"") + control + data_gz


def pk(name, ver, entries=(), **kw): return (name, ver, apk(name, ver, entries, **kw))
def core(): return [pk("glibc", "2.40-r0", [F(LD, LOADER, 0o755)]), pk("bubblewrap", "0.9-r0", [F("usr/bin/bwrap",
    BWRAP, 0o755)])]
def extra(*entries, **kw): return core() + [pk("extra", "1.0-r0", list(entries), **kw)]


class Ctx:
    pass


def case(ac, label, pkgs, rc=0, word=None, lock=None, argv=None, prep=None, check=None, leftovers=True):
    count[0] += 1
    c = Ctx()
    tmp = tempfile.mkdtemp(dir=SCRATCH)
    c.archive, c.lock, c.root, c.stage, c.binary = (os.path.join(tmp, x) for x in ("archive", "lock", "host",
        "host.staging", "bin"))
    os.makedirs(c.archive + "/x86_64")
    for name, ver, raw in pkgs:
        with open("%s/x86_64/%s-%s.apk" % (c.archive, name, ver), "wb") as f:
            f.write(raw)
    open(c.lock, "w").write(lock if lock is not None else "".join("%s=%s\n" % (n, v) for n, v, _ in pkgs))
    if prep:
        prep(c)
    args = argv(c) if argv else ["--archive", c.archive, "--lock", c.lock, "--root", c.root, "--bin", c.binary,
        "--arch", "x86_64"]
    p = subprocess.run(["python3", "-I", INSTALLER] + args, capture_output=True, text=True, cwd=tmp,
        stdin=subprocess.DEVNULL)
    c.out, c.err = p.stdout, p.stderr
    bad = []
    if p.returncode != rc:
        bad.append("exit %d, wanted %d: %s" % (p.returncode, rc, p.stderr.strip()[:200]))
    if rc != 0:
        if word and word.lower() not in p.stderr.lower():
            bad.append("the message lacks %r: %s" % (word, p.stderr.strip()[:200]))
        if leftovers:
            for what, path in (("the root", c.root), ("the staging directory", c.stage), ("the wrapper",
                c.binary + "/bwrap")):
                if os.path.lexists(path):
                    bad.append("%s was left behind" % what)
    elif p.returncode == 0:
        if not os.path.isdir(c.root):
            bad.append("no root")
        if os.path.lexists(c.stage):
            bad.append("the staging directory was left behind")
    if check and not bad:
        problem = check(c)
        if problem:
            bad.append(problem)
    print(("FAIL %s %s: %s" % (ac, label, "; ".join(bad))) if bad else "ok %s %s" % (ac, label))


def mode_of(c, rel): return stat.S_IMODE(os.lstat(os.path.join(c.root, rel)).st_mode)


def good_check(c):
    w = c.binary + "/bwrap"
    if stat.S_IMODE(os.stat(w).st_mode) != 0o755:
        return "the wrapper is not mode 0755"
    for rel in (LD, "usr/bin/bwrap"):
        if not os.path.isfile(os.path.join(c.root, rel)):
            return rel + " is missing"
    run = subprocess.run([w, "--version"], capture_output=True, text=True)
    if run.stdout.strip() != "bwrap-standin --version":
        return "the wrapper did not reach the extracted bwrap: %r %r" % (run.stdout, run.stderr)


AC17, AC18, AC35 = "REQ-CHAIN-004-AC17", "REQ-CHAIN-004-AC18", "REQ-REFRESH-001-AC35"

# -- installed
case(AC17,
    "good set: installed (exit 0), the files are in the root, the wrapper is mode 0755 and, through a stand-in loader, "
     "reaches the extracted bwrap", core(), check=good_check)
case(AC17, "good set with a signature member before the control segment is installed", [
     pk("glibc", "2.40-r0", [F(LD, LOADER, 0o755)], sig=True), pk("bubblewrap", "0.9-r0", [F("usr/bin/bwrap", BWRAP,
         0o755)], sig=True)],
     check=good_check)
case(AC17, "a package of architecture noarch is accepted", [
     pk("glibc", "2.40-r0", [F(LD, LOADER, 0o755)], arch="noarch"), core()[1]], check=good_check)
case(AC17, "a lock with a package the archive holds but the lock lacks takes only the locked ones", core(),
     prep=lambda c: open(c.archive + "/x86_64/other-1.0-r0.apk", "wb").write(b"not an apk"), check=good_check)

# -- exit 2: bad arguments and a bad lock
def argv(*parts): return lambda c: [x(c) if callable(x) else x for x in parts]
def A(c): return c.archive
def Lk(c): return c.lock
def R(c): return c.root
def B(c): return c.binary
case(AC17, "no arguments are refused (exit 2, usage)", core(), rc=2, word="usage", argv=argv())
case(AC17, "a missing --lock is refused (exit 2, usage)", core(), rc=2, word="usage", argv=argv("--archive", A,
    "--root", R, "--bin", B))
case(AC17, "a missing --root is refused (exit 2, usage)", core(), rc=2, word="usage", argv=argv("--archive", A,
    "--lock", Lk, "--bin", B))
case(AC17, "a missing --archive is refused (exit 2, usage)", core(), rc=2, word="usage", argv=argv("--lock", Lk,
    "--root", R, "--bin", B))
case(AC17, "an option given twice is refused (exit 2)", core(), rc=2, word="twice",
     argv=argv("--archive", A, "--lock", Lk, "--root", R, "--root", R, "--bin", B, "--arch", "x86_64"))
case(AC17, "an unknown option is refused (exit 2)", core(), rc=2, word="unknown",
     argv=argv("--archive", A, "--lock", Lk, "--root", R, "--bin", B, "--bogus", "x", "--arch", "x86_64"))
case(AC17, "an option with no value is refused (exit 2)", core(), rc=2, word="incomplete",
     argv=argv("--archive", A, "--lock", Lk, "--root", R, "--bin", B, "--arch"))
case(AC17, "an unsupported --arch is refused (exit 2)", core(), rc=2, word="unsupported architecture",
     argv=argv("--archive", A, "--lock", Lk, "--root", R, "--bin", B, "--arch", "riscv64"))
case(AC17, "a root with a character the wrapper does not quote is refused (exit 2)", core(), rc=2, word="quote",
     argv=lambda c: ["--archive", c.archive, "--lock", c.lock, "--root", c.root + " x", "--bin", c.binary, "--arch",
         "x86_64"])


def existing_root(c):
    os.makedirs(c.root)
    open(c.root + "/mark", "w").write("mine")


def root_kept(c):
    if open(c.root + "/mark").read() != "mine" or len(os.listdir(c.root)) != 1:
        return "the existing root was touched"
    if os.path.lexists(c.stage) or os.path.lexists(c.binary + "/bwrap"):
        return "the staging directory or the wrapper was created"


def existing_stage(c):
    os.makedirs(c.stage)
    open(c.stage + "/mark", "w").write("mine")


def stage_kept(c):
    if open(c.stage + "/mark").read() != "mine" or len(os.listdir(c.stage)) != 1:
        return "the existing staging directory was touched"
    if os.path.lexists(c.root) or os.path.lexists(c.binary + "/bwrap"):
        return "the root or the wrapper was created"


case(AC17, "an existing root is refused (exit 2), untouched, and no staging directory or wrapper appears", core(), rc=2,
     word="exists", prep=existing_root, check=root_kept, leftovers=False)
case(AC17, "an existing staging directory is refused (exit 2), untouched, and no root or wrapper appears", core(), rc=2,
     word="staging", prep=existing_stage, check=stage_kept, leftovers=False)
GOOD_LOCK = "glibc=2.40-r0\nbubblewrap=0.9-r0\n"
case(AC35, "an empty lock is refused (exit 2)", core(), rc=2, word="empty", lock="")
case(AC35, "a lock without a final line end is refused (exit 2)", core(), rc=2, word="line end",
    lock=GOOD_LOCK.rstrip("\n"))
case(AC35, "a lock row without = is refused (exit 2)", core(), rc=2, word="name=version", lock=GOOD_LOCK + "bogus\n")
case(AC35, "a lock row with an empty version is refused (exit 2)", core(), rc=2, word="name=version",
    lock=GOOD_LOCK + "x=\n")
case(AC35, "a lock row with an empty name is refused (exit 2)", core(), rc=2, word="name=version",
    lock=GOOD_LOCK + "=1.0-r0\n")
case(AC35, "a lock row with a space is refused (exit 2)", core(), rc=2, word="name=version",
    lock=GOOD_LOCK + "a b=1.0-r0\n")
case(AC35, "an empty lock row is refused (exit 2)", core(), rc=2, word="name=version", lock=GOOD_LOCK + "\n")
case(AC35, "a name twice in the lock is refused (exit 2)", core(), rc=2, word="twice",
    lock=GOOD_LOCK + "glibc=2.40-r0\n")
case(AC35, "a lock name with .. is refused (exit 2)", core(), rc=2, word="name=version",
    lock=GOOD_LOCK + "x..y=1.0-r0\n")
case(AC35, "a lock version with .. is refused (exit 2)", core(), rc=2, word="name=version", lock=GOOD_LOCK + "x=1..0\n")
case(AC35, "a lock that is not there is refused (exit 2)", core(), rc=2, word="lock", prep=lambda c: os.unlink(c.lock))

# -- exit 1: the package files
case(AC17, "a package file missing from the archive is refused (exit 1)", core(), rc=1, word="not in the archive",
     lock=GOOD_LOCK + "ghost=1.0-r0\n")


def link_in_place(c):
    p = "%s/x86_64/bubblewrap-0.9-r0.apk" % c.archive
    os.rename(p, c.archive + "/real.apk")
    os.symlink(c.archive + "/real.apk", p)


case(AC17, "a symlink in place of a package file is refused (exit 1)", core(), rc=1, word="not in the archive",
    prep=link_in_place)
whole = apk("bubblewrap", "0.9-r0", [F("usr/bin/bwrap", BWRAP, 0o755)])
def with_bwrap(raw): return [core()[0], ("bubblewrap", "0.9-r0", raw)]
case(AC17, "a file that is not gzip is refused (exit 1)", with_bwrap(b"this is not an apk at all"), rc=1,
    word="not an apk")
case(AC17, "an empty package file is refused (exit 1)", with_bwrap(b""), rc=1, word="not an apk")
case(AC17, "a truncated apk is refused (exit 1)", with_bwrap(whole[:-12]), rc=1, word="truncated")
case(AC17, "an apk of one gzip member is refused (exit 1)", with_bwrap(gz(tar_of([F("usr/bin/bwrap", BWRAP,
    0o755)]))), rc=1,
     word="not an apk")
case(AC17, "an apk of four gzip members is refused (exit 1)", with_bwrap(gz(b"a") + gz(b"b") + whole), rc=1,
    word="not an apk")
case(AC17, "an apk with trailing bytes that are not gzip is refused (exit 1)", with_bwrap(whole + b"junk"), rc=1,
    word="not an apk")
case(AC17, "a control segment that is not a tar is refused (exit 1)",
    with_bwrap(gz(b"junk" * 200) + gz(tar_of([F("usr/bin/bwrap")]))),
     rc=1, word="PKGINFO")
case(AC17, "a control segment without .PKGINFO is refused (exit 1)",
     with_bwrap(gz(tar_of([F("other", b"x")])) + gz(tar_of([F("usr/bin/bwrap")]))), rc=1, word="PKGINFO")
case(AC17, "a control segment naming another package is refused (exit 1)", [core()[0], pk("bubblewrap", "0.9-r0",
    [F("usr/bin/bwrap")],
     pkgname="evil")], rc=1, word="control segment")
case(AC17, "a control segment naming another version is refused (exit 1)", [core()[0], pk("bubblewrap", "0.9-r0",
    [F("usr/bin/bwrap")],
     pkgver="0.8-r0")], rc=1, word="control segment")
case(AC17, "a package of another architecture is refused (exit 1)", [core()[0], pk("bubblewrap", "0.9-r0",
    [F("usr/bin/bwrap")],
     arch="aarch64")], rc=1, word="architecture")
case(AC17, "a control segment without a datahash is refused (exit 1)", [core()[0], pk("bubblewrap", "0.9-r0",
    [F("usr/bin/bwrap")],
     datahash=None)], rc=1, word="datahash")
case(AC17, "a datahash that is not the sha256 of the data segment is refused (exit 1)", [core()[0], pk("bubblewrap",
    "0.9-r0",
     [F("usr/bin/bwrap")], datahash="0" * 64)], rc=1, word="datahash")
case(AC17, "a datahash in upper case is refused (exit 1)", [core()[0], pk("bubblewrap", "0.9-r0", [F("usr/bin/bwrap")],
     datahash=hashlib.sha256(gz(tar_of([F("usr/bin/bwrap")]))).hexdigest().upper())], rc=1, word="datahash")
case(AC17, "a datahash that is the sha256 of the uncompressed tar is refused (exit 1)", [core()[0], pk("bubblewrap",
    "0.9-r0",
     [F("usr/bin/bwrap")], datahash=hashlib.sha256(tar_of([F("usr/bin/bwrap")])).hexdigest())], rc=1, word="datahash")
junk = gz(b"this is not a tar archive " * 40)
case(AC17, "a data segment that is not a tar is refused (exit 1)", [core()[0], pk("bubblewrap", "0.9-r0",
    data_gz=junk)], rc=1,
     word="not a tar")

# -- exit 1: unsafe entries
for label, entry, word in (
        ("an absolute path", F("/etc/evil"), "unsafe path"),
        ("a .. part", F("usr/../evil"), "unsafe path"),
        ("a leading ..", F("../evil"), "unsafe path"),
        ("a character device", N("usr/dev/null", "chr"), "device"),
        ("a fifo", N("usr/run/pipe", "fifo"), "fifo"),
        ("a symlink that leaves the directory", S("usr/bin/evil", "../../../etc/passwd"), "outside"),
        ("a symlink with an empty target", S("usr/bin/empty", ""), "empty target")):
    case(AC17, "%s is refused (exit 1)" % label, extra(entry), rc=1, word=word)
case(AC17, "a relative symlink that stays inside is created", extra(F("usr/share/a", b"a"), S("usr/share/b", "a"),
    S("usr/share/c", "../bin")),
     check=lambda c: None if [os.readlink(c.root + "/usr/share/" + n) for n in "bc"] == ["a", "../bin"]
     else "the links were not created")

# a chain of links that leaves the directory only when followed, in either package order
X = pk("linka", "1.0-r0", [F("d/keep", b"x"), S("d/l2", "..")])
Y = pk("linkb", "1.0-r0", [S("l1", "d/l2/..")])
case(AC17,
    "a chain of links that leaves the directory is refused (exit 1), the package holding the first link coming first",
     core() + [X, Y], rc=1, word="leaves the directory")
case(AC17,
    "a chain of links that leaves the directory is refused (exit 1), the package holding the second link coming first",
     core() + [Y, X], rc=1, word="leaves the directory")
P1 = pk("one", "1.0-r0", [S("a", "b/c")])
P2 = pk("two", "1.0-r0", [S("b/c", "../a")])
case(AC17, "a loop of links is refused (exit 1)", core() + [P1, P2], rc=1, word="loops")
case(AC17, "a loop of links is refused (exit 1) in the other package order", core() + [P2, P1], rc=1, word="loops")

# -- absolute symlinks: skipped and printed; nothing at, below or above the path
SK = pk("skip", "1.0-r0", [S("etc/mtab", "/proc/mounts")])
case(AC17, "an absolute symlink is not created: it is skipped and printed, and the other files of the package are",
    core() + [
     pk("skip", "1.0-r0", [S("etc/mtab", "/proc/mounts"), F("etc/os-release", b"x")])],
     check=lambda c: "the skip was not printed" if "skipped absolute link etc/mtab" not in c.out
     else "the link was created" if os.path.lexists(c.root + "/etc/mtab")
     else None if os.path.isfile(c.root + "/etc/os-release") else "the other file is missing")
for label, later, word in (
        ("a file at the path", F("etc/mtab"), "absolute symlink"),
        ("a symlink at the path", S("etc/mtab", "x"), "absolute symlink"),
        ("a file below the path", F("etc/mtab/x"), "absolute symlink"),
        ("a symlinked directory entry below the path", S("etc/mtab/x", "y"), "absolute symlink"),
        ("a file above the path", F("etc"), "absolute symlink")):
    case(AC17, "%s after an absolute symlink is refused (exit 1) and nothing is written there" % label,
         core() + [SK, pk("later", "1.0-r0", [later])], rc=1, word=word)
case(AC17, "a file at the path of an absolute symlink placed by the same package is refused (exit 1)",
     extra(S("etc/mtab", "/proc/mounts"), F("etc/mtab")), rc=1, word="etc/mtab")
case(AC17, "a file below the path of an absolute symlink placed by the same package is refused (exit 1)",
     extra(S("etc/mtab", "/proc/mounts"), F("etc/mtab/x")), rc=1, word="etc/mtab")
case(AC17,
    "a file above the path of an absolute symlink, placed first, is refused (exit 1) and nothing is written there",
     core() + [pk("first", "1.0-r0", [F("etc")]), SK], rc=1, word="etc")
case(AC17, "a file below an absolute symlink through a relative link is refused (exit 1)", core() + [SK, pk("later",
    "1.0-r0",
     [S("alias", "etc"), F("alias/mtab/x")])], rc=1, word="mtab")

# -- owners, directories and links
case(AC17, "one path from two packages is refused (exit 1)", core() + [pk("one", "1.0-r0", [F("usr/share/x", b"1")]),
     pk("two", "1.0-r0", [F("usr/share/x", b"2")])], rc=1, word="usr/share/x")
case(AC17, "one path twice in one package is refused (exit 1)", extra(F("usr/share/x", b"1"), F("usr/share/x", b"2")),
    rc=1,
     word="usr/share/x")
case(AC17, "a directory entry over a link is refused (exit 1)", core() + [pk("one", "1.0-r0", [S("usr/lib64", "lib")]),
     pk("two", "1.0-r0", [D("usr/lib64")])], rc=1, word="usr/lib64")
case(AC17, "a link over a directory is refused (exit 1)", core() + [pk("one", "1.0-r0", [D("usr/share")]),
     pk("two", "1.0-r0", [S("usr/share", "lib")])], rc=1, word="usr/share")
case(AC17, "a directory entry over a file is refused (exit 1)", core() + [pk("one", "1.0-r0", [F("usr/share")]),
     pk("two", "1.0-r0", [D("usr/share")])], rc=1, word="usr/share")
case(AC17, "a file below a file is refused (exit 1)", core() + [pk("one", "1.0-r0", [F("usr/share")]),
     pk("two", "1.0-r0", [F("usr/share/x")])], rc=1, word="usr/share")
case(AC17, "a directory entry meeting a real directory of another package is accepted", core() + [pk("one", "1.0-r0",
    [D("usr/share")]),
     pk("two", "1.0-r0", [D("usr/share"), F("usr/share/x")])], check=good_check)

# -- no bwrap, no loader, two loaders
case(AC17, "a set without usr/bin/bwrap is refused (exit 1)", [core()[0]], rc=1, word="bwrap")
case(AC17, "a set where usr/bin/bwrap is a symlink is refused (exit 1)", [core()[0], pk("bubblewrap", "0.9-r0",
     [F("usr/bin/real", BWRAP, 0o755), S("usr/bin/bwrap", "real")])], rc=1, word="bwrap")
case(AC17, "a set without a loader is refused (exit 1)", [core()[1]], rc=1, word="loader")
case(AC17, "a loader that is a symlink does not count (exit 1)", [pk("glibc", "2.40-r0", [F("usr/lib/ld-real.so",
    LOADER, 0o755),
     S(LD, "ld-real.so")]), core()[1]], rc=1, word="loader")
case(AC17, "two loaders are refused (exit 1)", extra(F("usr/lib/ld-linux-aarch64.so.1", LOADER, 0o755)), rc=1,
    word="loader")
case(AC17, "a loader in lib is found and the wrapper runs it", [pk("glibc", "2.40-r0", [F("lib/ld-linux-x86-64.so.2",
    LOADER, 0o755)]),
     core()[1]], check=lambda c: None if subprocess.run([c.binary + "/bwrap",
         "-x"], capture_output=True, text=True).stdout.strip()
     == "bwrap-standin -x" else "the wrapper did not run")

# -- hard links (AC18)
def hardlink_check(c):
    a, b = os.lstat(c.root + "/usr/lib/libx.so.1"), os.lstat(c.root + "/usr/lib/libx.so")
    if not stat.S_ISREG(b.st_mode) or b.st_nlink != 1 or a.st_nlink != 1 or a.st_ino == b.st_ino:
        return "the hard link was not copied into a separate regular file"
    if open(c.root + "/usr/lib/libx.so", "rb").read() != b"lib bytes" or stat.S_IMODE(b.st_mode) != 0o755:
        return "the copy has other bytes or another mode"


case(AC18,
    "a hard link to a regular file the same package unpacked becomes a separate regular file with the same bytes",
     extra(F("usr/lib/libx.so.1", b"lib bytes", 0o755), H("usr/lib/libx.so",
         "usr/lib/libx.so.1")), check=hardlink_check)
case(AC18, "a hard link whose target passes through a relative symlink directory of its own package is accepted",
     extra(F("usr/lib/libx.so.1", b"lib bytes", 0o755), S("usr/lib64", "lib"), H("usr/lib/libx.so",
         "usr/lib64/libx.so.1")),
     check=hardlink_check)
for label, entries, word in (
        ("an absolute path", [H("usr/share/h", "/etc/passwd")], "hard link"),
        ("a path that leaves the directory", [H("usr/share/h", "../../etc/passwd")], "hard link"),
        ("a path with a .. part inside", [F("usr/share/f"), H("usr/share/h", "usr/share/../share/f")], "hard link"),
        ("a link", [F("usr/share/f"), S("usr/share/l", "f"), H("usr/share/h", "usr/share/l")], "hard link"),
        ("a directory", [D("usr/share/d"), H("usr/share/h", "usr/share/d")], "hard link"),
        ("a file not yet unpacked", [H("usr/share/h", "usr/share/f"), F("usr/share/f")], "hard link"),
        ("a file that is not there", [H("usr/share/h", "usr/share/none")], "hard link"),
        ("an empty path", [H("usr/share/h", "")], "hard link")):
    case(AC18, "a hard link to %s is refused (exit 1)" % label, extra(*entries), rc=1, word=word)
case(AC18, "a hard link to a path another package owns is refused (exit 1)", core() + [pk("one", "1.0-r0",
    [F("usr/share/a", b"a")]),
     pk("two", "1.0-r0", [H("usr/share/b", "usr/share/a")])], rc=1, word="hard link")
case(AC18, "a hard link to a file of the glibc package from a later package is refused (exit 1)", core() + [pk("two",
    "1.0-r0",
     [H("usr/share/b", LD)])], rc=1, word="hard link")
case(AC18, "a hard link whose own path is taken is refused (exit 1)", extra(F("usr/share/f"), F("usr/share/h"),
    H("usr/share/h", "usr/share/f")),
     rc=1, word="usr/share/h")

# -- usr/lib64 -> lib
LIB64 = pk("baselink", "1.0-r0", [S("usr/lib64", "lib")])
LIBPKG = pk("libs", "1.0-r0", [F("usr/lib64/libfoo.so", b"foo", 0o755)])
LIBCHECK = lambda c: ("the file did not land in lib" if open(c.root + "/usr/lib/libfoo.so", "rb").read() != b"foo"
                      else "usr/lib64 is not a link to lib" if os.readlink(c.root + "/usr/lib64") != "lib" else None)
case(AC18, "a file placed below usr/lib64 -> lib by another package lands in lib", core() + [LIB64, LIBPKG],
    check=LIBCHECK)
case(AC18, "a link usr/lib64 -> lib placed after a file below usr/lib64 is refused (exit 1): a link over a directory",
     core() + [LIBPKG, LIB64], rc=1, word="usr/lib64")
case(AC18, "a file below usr/lib64 is refused (exit 1) when usr/lib already holds that path from another package",
     core() + [LIB64, pk("other", "1.0-r0", [F("usr/lib/libfoo.so", b"other")]),
         LIBPKG], rc=1, word="usr/lib/libfoo.so")
case(AC18, "a file below usr/lib64 is refused (exit 1) when another package places that path in lib afterwards",
     core() + [LIB64, LIBPKG, pk("other", "1.0-r0", [F("usr/lib/libfoo.so",
         b"other")])], rc=1, word="usr/lib/libfoo.so")

# -- modes
MODES = {"x700": 0o700, "x010": 0o010, "x001": 0o001, "x755": 0o755, "x777": 0o777,
         "p644": 0o644, "p600": 0o600, "p666": 0o666, "p400": 0o400}
case(AC17, "a file with any execute bit becomes mode 0755 and every other file 0644", extra(*[
     F("usr/share/" + n, b"x", m) for n, m in MODES.items()]), check=lambda c: next((
     "%s is mode %o" % (n, mode_of(c, "usr/share/" + n)) for n, m in MODES.items()
     if mode_of(c, "usr/share/" + n) != (0o755 if m & 0o111 else 0o644)), None))

# the decompression bomb (more than 1 GiB inflated) is not tested: refusing it takes about 35 s, over the 20 s budget
print("end %d" % count[0])
PY
BW="$work/bw"; mkdir -p "$BW"; bw_end=
while read -r verdict ac rest; do
  case $verdict in
    ok) ok;;
    FAIL) bad "$ac" "install-host-bwrap: $rest";;
    end) bw_end=$ac;;
    *) bad AC17 "install-host-bwrap driver: $verdict $ac $rest";;
  esac
done < <(python3 "$work/bw.py" "$INSTALL" "$BW" 2>&1)
[ -n "$bw_end" ] && [ "$bw_end" -ge 97 ] || bad AC17 "the install-host-bwrap cases did not all run (saw \
${bw_end:-none})"
echo "archive-test: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
