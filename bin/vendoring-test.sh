#!/usr/bin/env bash
# proves: REQ-VEND-001-AC2, REQ-VEND-001-AC3, REQ-VEND-001-AC11
# The vendored tree's regenerate-and-compare check (REQ-VEND-001, owner "code it" Oct 14): bin/vendor-check.sh, the vendor steps of the build job in
# ci.yml, and the listable shape of the script. Offline: the Go fixture module is served from a file:// proxy and no step reaches the
# network. Run it from the repository root, with stdin closed. (The provenance file, its check and the vendored tree ship in the
# later vendored-tree PR with the rest of REQ-VEND-001.)
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
umask 022   # the fixtures are built as CI builds them: vendor-check.sh refuses mode 600 files, so the caller's umask must not decide the verdict
work=$(mktemp -d); trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
pass=0 failn=0
ok()  { pass=$((pass+1)); }
bad() { failn=$((failn+1)); echo "FAIL [$1] $2"; }
t()  { local ac=$1 d=$2; shift 2; if "$@" >"$work/out" 2>&1; then ok; else bad "$ac" "$d"; fi; }
bin_vc="$root/bin/vendor-check.sh"
# rc: passes when the command exits with exactly the code (a missing tool is a failure, never a pass)
rc() { local ac=$1 d=$2 want=$3; shift 3; if [ ! -e "$bin_vc" ]; then bad "$ac" "$d (tool missing)"; return; fi
       "$@" >"$work/out" 2>&1 </dev/null; local got=$?; if [ "$got" = "$want" ]; then ok; else bad "$ac" "$d (exit $got, want $want)"; fi; }
# says: passes when the last output of rc/t holds the text
says() { local ac=$1 d=$2 text=$3; if grep -qF -- "$text" "$work/out"; then ok; else bad "$ac" "$d (output lacks: $text)"; fi; }
vc() { bash "$bin_vc" "$@"; }

# ===== AC2: the regenerate-and-compare (a fixture module through a file:// proxy; offline) =====
fx="$work/gofix"; proxy="$work/proxy"; mkdir -p "$proxy/example.test/dep/@v" "$fx"
python3 - "$proxy" <<'PY'
import sys, zipfile, json
p = sys.argv[1] + "/example.test/dep/@v"
open(p + "/list", "w").write("v1.0.0\n")
open(p + "/v1.0.0.info", "w").write(json.dumps({"Version": "v1.0.0", "Time": "2024-01-01T00:00:00Z"}))
open(p + "/v1.0.0.mod", "w").write("module example.test/dep\n\ngo 1.20\n")
with zipfile.ZipFile(p + "/v1.0.0.zip", "w") as z:
    z.writestr("example.test/dep@v1.0.0/go.mod", "module example.test/dep\n\ngo 1.20\n")
    z.writestr("example.test/dep@v1.0.0/dep.go", "package dep\n\nfunc Name() string { return \"dep\" }\n")
PY
printf 'module example.test/app\n\ngo 1.20\n\nrequire example.test/dep v1.0.0\n' >"$fx/go.mod"
printf 'package main\n\nimport "example.test/dep"\n\nfunc main() { println(dep.Name()) }\n' >"$fx/main.go"
export GOPROXY="file://$proxy" GOSUMDB=off GOFLAGS=-mod=mod GOMODCACHE="$work/modcache" GOCACHE="$work/gocache" GOTOOLCHAIN=local
( cd "$fx" && go mod tidy && go mod vendor ) >"$work/fixsetup.log" 2>&1 || echo "fixture setup failed: $(tail -3 "$work/fixsetup.log")"
# a module whose package embeds a dot file: go mod vendor copies it, so regeneration alone would accept it
python3 - "$proxy" <<'PY'
import sys, zipfile, json, os
p = sys.argv[1] + "/example.test/emb/@v"
os.makedirs(p, exist_ok=True)
open(p + "/list", "w").write("v1.0.0\n")
open(p + "/v1.0.0.info", "w").write(json.dumps({"Version": "v1.0.0", "Time": "2024-01-01T00:00:00Z"}))
open(p + "/v1.0.0.mod", "w").write("module example.test/emb\n\ngo 1.20\n")
with zipfile.ZipFile(p + "/v1.0.0.zip", "w") as z:
    z.writestr("example.test/emb@v1.0.0/go.mod", "module example.test/emb\n\ngo 1.20\n")
    z.writestr("example.test/emb@v1.0.0/.hidden", "secret\n")
    z.writestr("example.test/emb@v1.0.0/emb.go", "package emb\n\nimport _ \"embed\"\n\n//go:embed .hidden\nvar hidden string\n\nfunc Name() string { return hidden }\n")
PY
fxe="$work/gofix-emb"; mkdir -p "$fxe"
printf 'module example.test/app2\n\ngo 1.20\n\nrequire example.test/emb v1.0.0\n' >"$fxe/go.mod"
printf 'package main\n\nimport "example.test/emb"\n\nfunc main() { println(emb.Name()) }\n' >"$fxe/main.go"
( cd "$fxe" && go mod tidy && go mod vendor ) >"$work/fixsetup2.log" 2>&1 || echo "embed fixture setup failed: $(tail -3 "$work/fixsetup2.log")"
H1=h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
cp -R "$fx" "$work/fx-clean"
rc AC2 "a clean fixture tree passes the regeneration check" 0 vc "$work/fx-clean"
mkcase() { rm -rf "$work/fx-$1"; cp -R "$fx" "$work/fx-$1"; }
dep() { find "$work/fx-$1/vendor/example.test" -name dep.go; }
mkcase byte;  printf 'X' | dd of="$(dep byte)" bs=1 seek=0 count=1 conv=notrunc 2>/dev/null
mkcase add;   echo "package dep" >"$work/fx-add/vendor/example.test/dep/extra.go"
mkcase del;   rm "$(dep del)"
mkcase mtxt;  echo "# stray" >>"$work/fx-mtxt/vendor/modules.txt"
mkcase gosum; echo "example.test/dep v1.0.0 $H1" >"$work/fx-gosum/go.sum"
mkcase dot;   echo "x" >"$work/fx-dot/vendor/.hidden"
mkcase dotdir; mkdir -p "$work/fx-dotdir/vendor/.github" && echo "x" >"$work/fx-dotdir/vendor/.github/w.yml"
mkcase emptydir; mkdir -p "$work/fx-emptydir/vendor/example.test/dep/sub"   # what a checked-out gitlink looks like
mkcase symfile; ln -s dep.go "$work/fx-symfile/vendor/example.test/dep/link.go"
mkcase symrepl; f=$(dep symrepl); rm "$f"; ln -s "$work/fx-clean/vendor/example.test/dep/dep.go" "$f"   # same bytes through a link
mkcase symdir;  ln -s dep "$work/fx-symdir/vendor/example.test/depl"
mkcase fifo;    mkfifo "$work/fx-fifo/vendor/example.test/dep/pipe"
mkcase exec;    chmod 755 "$(dep exec)"
mkcase m600;    chmod 600 "$(dep m600)"
mkcase m666;    chmod 666 "$(dep m666)"
mkcase m444;    chmod 444 "$(dep m444)"
for c in byte add del mtxt gosum dot dotdir emptydir symfile symrepl symdir fifo exec m600 m666 m444; do
  rc AC2 "the regeneration check refuses: $c" 1 vc "$work/fx-$c"
done
rc AC2 "(byte case) the failure names the changed path" 1 vc "$work/fx-byte"
says AC2 "(byte case) the failure names dep.go" "dep.go"
rc AC2 "(exec case) the failure names the mode" 1 vc "$work/fx-exec"
says AC2 "(exec case) the failure says mode" "mode"
mkcase lnksum;  cp "$work/fx-lnksum/go.sum" "$work/lnksum-target" && rm "$work/fx-lnksum/go.sum" && ln -s "$work/lnksum-target" "$work/fx-lnksum/go.sum"
rc AC2 "a go.sum that is a link is refused (2): a repair would land in the link's target and hide from the comparison" 2 vc "$work/fx-lnksum"
mkcase lnkmod;  cp "$work/fx-lnkmod/go.mod" "$work/lnkmod-target" && rm "$work/fx-lnkmod/go.mod" && ln -s "$work/lnkmod-target" "$work/fx-lnkmod/go.mod"
rc AC2 "a go.mod that is a link is refused (2)" 2 vc "$work/fx-lnkmod"
# a toolchain whose regenerated files are not mode 644 (whatever the umask): the regenerated tree is judged for mode too
realgo=$(command -v go); mkdir -p "$work/modego"
printf '#!/bin/sh\n"%s" "$@"; rc=$?; if [ "$1 $2" = "mod vendor" ]; then find vendor -name dep.go -exec chmod 600 {} +; fi; exit $rc\n' "$realgo" >"$work/modego/go"; chmod 755 "$work/modego/go"
rc AC2 "regenerated files that are not mode 644 are refused (1)" 1 env PATH="$work/modego:$PATH" bash "$bin_vc" "$work/fx-clean"
rc AC2 "a caller's umask 077 does not change the verdict on a clean tree (0)" 0 bash -c "umask 077; bash '$bin_vc' '$work/fx-clean'"
# go mod verify itself must be what refuses a module cache that was altered; vendoring never runs after it
cp -R "$work/modcache" "$work/modcache-bad"; chmod -R u+w "$work/modcache-bad"
find "$work/modcache-bad" -name dep.go -exec sh -c 'echo "// altered" >>"$1"' _ {} \;
rc AC2 "a module cache that go mod verify refuses is a failure (1)" 1 env GOMODCACHE="$work/modcache-bad" bash "$bin_vc" "$work/fx-clean"
says AC2 "(verify failure) the failure names go mod verify" "go mod verify failed"
cp "$fx/go.mod" "$work/fx-clean/alternate.mod"; cp "$fx/go.sum" "$work/fx-clean/alternate.sum"
rc AC2 "GOFLAGS that redirects the module file (-modfile) is refused (2): the committed go.sum is what is judged" 2 env GOFLAGS='-mod=mod -modfile=alternate.mod' bash "$bin_vc" "$work/fx-clean"
rc AC2 "GOFLAGS with -overlay is refused (2)" 2 env GOFLAGS='-mod=mod -overlay=x.json' bash "$bin_vc" "$work/fx-clean"
rc AC2 "GOFLAGS with -o is refused (2)" 2 env GOFLAGS='-o=/tmp/x' bash "$bin_vc" "$work/fx-clean"
rc AC2 "an empty GOFLAGS is accepted (0)" 0 env GOFLAGS= bash "$bin_vc" "$work/fx-clean"
# an empty directory that regeneration itself reproduces (a package directory whose only sources were links): refused, by name
mkdir -p "$work/emptygo"; printf '#!/bin/sh\n"%s" "$@"; rc=$?; if [ "$1 $2" = "mod vendor" ]; then mkdir -p vendor/example.test/dep/emptied; fi; exit $rc\n' "$realgo" >"$work/emptygo/go"; chmod 755 "$work/emptygo/go"
mkcase emptyboth; mkdir -p "$work/fx-emptyboth/vendor/example.test/dep/emptied"
rc AC2 "an empty directory that regeneration also produces is refused (1)" 1 env PATH="$work/emptygo:$PATH" bash "$bin_vc" "$work/fx-emptyboth"
says AC2 "(empty directory) the failure names the empty directory and its name" "emptied"
# GOFLAGS from the Go tool's own configuration file is the effective value: judged like the environment's
printf 'GOFLAGS=-mod=mod -modfile=alternate.mod\n' >"$work/go.env"
rc AC2 "a -modfile set through GOENV's file is refused (2)" 2 env -u GOFLAGS GOENV="$work/go.env" bash "$bin_vc" "$work/fx-clean"
printf 'GOFLAGS=-o=/tmp/x\n' >"$work/go-o.env"
rc AC2 "an -o set through GOENV's file is refused (2)" 2 env -u GOFLAGS GOENV="$work/go-o.env" bash "$bin_vc" "$work/fx-clean"
# every Go invocation (go env GOFLAGS, go mod verify, go mod vendor) runs with GOAUTH=off, and verification comes before vendoring and stops it
mkdir -p "$work/reccgo"; printf '#!/bin/sh\necho "$* GOAUTH=${GOAUTH-unset}" >>"$RECORD"\nexec "%s" "$@"\n' "$realgo" >"$work/reccgo/go"; chmod 755 "$work/reccgo/go"
rm -f "$work/rec.txt"; rc AC2 "a clean tree with a recording go: passes (0)" 0 env RECORD="$work/rec.txt" GOAUTH=audit-sentinel PATH="$work/reccgo:$PATH" bash "$bin_vc" "$work/fx-clean"
t AC2 "every go invocation ran with GOAUTH=off (env, verify, vendor)" bash -c "[ \$(wc -l <'$work/rec.txt') -ge 3 ] && ! grep -v 'GOAUTH=off\$' '$work/rec.txt'"
t AC2 "go env GOFLAGS comes first, then mod verify, then mod vendor" bash -c "[ \"\$(sed -n 1p '$work/rec.txt' | cut -d' ' -f1-2)\" = 'env GOFLAGS' ] && grep -n 'mod verify' '$work/rec.txt' | head -1 | grep -q '^2:' && grep -n 'mod vendor' '$work/rec.txt' | head -1 | grep -q '^3:'"
rm -f "$work/rec.txt"; rc AC2 "verify failure with a recording go (1)" 1 env RECORD="$work/rec.txt" GOMODCACHE="$work/modcache-bad" PATH="$work/reccgo:$PATH" bash "$bin_vc" "$work/fx-clean"
t AC2 "after a failed go mod verify, go mod vendor never ran" bash -c "grep -q 'mod verify' '$work/rec.txt' && ! grep -q 'mod vendor' '$work/rec.txt'"
rc AC2 "an unknown argument exits 2" 2 vc --frobnicate
rc AC2 "two arguments exit 2" 2 vc "$work/fx-clean" extra
rc AC2 "an unreadable tree exits 2" 2 vc "$work/does-not-exist"
mkcase noperm; chmod 000 "$work/fx-noperm/vendor"
rc AC2 "a tree whose vendor/ cannot be read is a failure, never a pass (1)" 1 vc "$work/fx-noperm"
chmod 755 "$work/fx-noperm/vendor"
for pair in "byte:dep.go" "del:example.test/dep" "mtxt:modules.txt" "exec:dep.go" "m600:dep.go" "m666:dep.go" "m444:dep.go" "symrepl:dep.go" "symfile:link.go" "symdir:depl" "fifo:pipe" "emptydir:sub" "add:extra.go" "dot:.hidden" "dotdir:.github"; do
  c=${pair%%:*}; nm=${pair#*:}
  rc AC2 "($c case) refused (1)" 1 vc "$work/fx-$c"
  says AC2 "($c case) the failure names the offending path $nm" "$nm"
done
mkdir -p "$work/nogo"; cp -R "$fx/vendor" "$work/nogo/vendor"
rc AC2 "a tree with vendor/ but no go.mod or go.sum exits 2" 2 vc "$work/nogo"
# fail closed: a proxy that cannot serve the module, and a toolchain that is not there, are failures, never a pass
# ruling D (advisor, Oct 14): a dot-named FILE is allowed exactly when it is what go mod vendor regenerates, byte for byte and mode 100644
rc AC2 "an embedded dot file that go mod vendor regenerates passes (0)" 0 vc "$fxe"
t AC2 "(embedded dot file) the vendored tree builds" bash -c "cd '$fxe' && GOFLAGS=-mod=vendor GOPROXY=off go build ./..."
rm -rf "$work/fx-dotbyte" "$work/fx-dotmode" "$work/fx-dotextra"; cp -R "$fxe" "$work/fx-dotbyte"; cp -R "$fxe" "$work/fx-dotmode"; cp -R "$fxe" "$work/fx-dotextra"
echo "changed" >"$work/fx-dotbyte/vendor/example.test/emb/.hidden"
chmod 600 "$work/fx-dotmode/vendor/example.test/emb/.hidden"
echo x >"$work/fx-dotextra/vendor/example.test/emb/.extra"
rc AC2 "a regenerated dot file with a changed byte is refused (1)" 1 vc "$work/fx-dotbyte"
rc AC2 "a regenerated dot file that is not mode 644 is refused (1)" 1 vc "$work/fx-dotmode"
rc AC2 "a dot file that regeneration does not produce is refused (1)" 1 vc "$work/fx-dotextra"
rc AC2 "a dot DIRECTORY is refused (1), by name" 1 vc "$work/fx-dotdir"
says AC2 "(dot directory) the failure names the dot directory" "dot directory"
mkcase gosumempty; : >"$work/fx-gosumempty/go.sum"
rc AC2 "a go.sum that go mod vendor would have to repair is refused (1), with GOFLAGS=-mod=mod in the caller's environment" 1 vc "$work/fx-gosumempty"
mkcase gomodedit; printf 'module example.test/app\n\ngo 1.20\n' >"$work/fx-gomodedit/go.mod"   # the require line is missing: go mod vendor (GOFLAGS=-mod=mod) would add it
rc AC2 "a go.mod that go mod vendor has to rewrite is refused (1)" 1 vc "$work/fx-gomodedit"
says AC2 "(go.mod missing its require) the failure names go mod vendor" "go mod vendor failed"
# a toolchain whose go mod vendor rewrites go.mod (or go.sum) in the scratch tree: refused by name
for mf in go.mod go.sum; do
  mkdir -p "$work/rw-$mf"; printf '#!/bin/sh\n"%s" "$@"; rc=$?; if [ "$1 $2" = "mod vendor" ]; then echo "// rewritten" >>%s; fi; exit $rc\n' "$realgo" "$mf" >"$work/rw-$mf/go"; chmod 755 "$work/rw-$mf/go"
  rc AC2 "go mod vendor rewriting $mf is refused (1)" 1 env PATH="$work/rw-$mf:$PATH" bash "$bin_vc" "$work/fx-clean"
  says AC2 "(rewritten $mf) the failure names $mf" "changed $mf"
done
rc AC2 "(go.sum repair, again) refused (1)" 1 vc "$work/fx-gosumempty"
says AC2 "(go.sum repair) the failure names go.sum" "go.sum"
mkdir -p "$work/emptybin"
rc AC2 "an unreachable proxy fails (1)" 1 env GOPROXY="file://$work/no-such-proxy" GOMODCACHE="$work/modcache-empty" bash "$bin_vc" "$work/fx-clean"
rc AC2 "a missing go toolchain fails (1)" 1 env PATH="$work/emptybin" /bin/bash "$bin_vc" "$work/fx-clean"
says AC2 "(missing toolchain) the failure names the toolchain" "go toolchain not found"

# the narrow no-vendor branch (advisor ruling Oct 14): passes, with the printed line, only when vendor/ is absent from BOTH origin/main
# and the tree under test; any vendor path anywhere in the tree runs the full check; every other oddity fails
mkgit() { # NAME: a git work tree with go.mod/go.sum, a commit, and refs/remotes/origin/main at that commit
  local d="$work/g-$1"; rm -rf "$d"; mkdir -p "$d"
  cp "$fx/go.mod" "$fx/go.sum" "$fx/main.go" "$d/"
  ( cd "$d" && git init -q && git add -A && git -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qm base \
      && git update-ref refs/remotes/origin/main HEAD ) >/dev/null 2>&1
}
mkgit absent
rc AC2 "no vendor/ here and none on origin/main: passes" 0 vc "$work/g-absent"
says AC2 "(absent case) the pass line is printed" "no vendor/ in this tree and none on origin/main"
mkgit basehas
( cd "$work/g-basehas" && cp -R "$fx/vendor" vendor && git add -A && git -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qm v \
    && git update-ref refs/remotes/origin/main HEAD && git rm -rq --cached vendor && rm -rf vendor && git -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qm rmv ) >/dev/null 2>&1
rc AC2 "vendor/ deleted in the tree but present on origin/main: fails (1)" 1 vc "$work/g-basehas"
mkgit nobase
( cd "$work/g-nobase" && git update-ref -d refs/remotes/origin/main ) >/dev/null 2>&1
rc AC2 "origin/main cannot be read: fails (1)" 1 vc "$work/g-nobase"
mkdir -p "$work/g-nogit"; cp "$fx/go.mod" "$fx/go.sum" "$work/g-nogit/"
rc AC2 "no git tree to read origin/main from: fails (1)" 1 vc "$work/g-nogit"
mkdir -p "$work/inherited-scratch"; echo keep >"$work/inherited-scratch/marker"
rc AC2 "an early refusal with scratch inherited from the caller's environment: fails (1)" 1 env scratch="$work/inherited-scratch" bash "$bin_vc" "$work/g-nogit"
t AC2 "(inherited scratch) the caller's directory and its marker file are not deleted" test -f "$work/inherited-scratch/marker"
mkdir -p "$work/findfail"; printf '#!/bin/sh\nexit 1\n' >"$work/findfail/find"; chmod 755 "$work/findfail/find"
rc AC2 "a listing of the tree that fails is no proof of absence: fails (1)" 1 env PATH="$work/findfail:$PATH" bash "$bin_vc" "$work/g-absent"
for nm in "vendor/a	b.go" "vendor/caf$(printf '\303\251').go" 'vendor/a"b.go'; do
  mkgit quoted
  ( cd "$work/g-quoted" && mkdir -p vendor && : >"$nm" && git add -A && git -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qm q \
      && git update-ref refs/remotes/origin/main HEAD && git rm -rq --cached vendor && rm -rf vendor && git -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qm rmq ) >/dev/null 2>&1
  rc AC2 "a vendor path with an unusual name on origin/main is found (1): $(printf '%s' "$nm" | tr '\t' '~')" 1 vc "$work/g-quoted"
done
mkgit alias;    mkdir -p "$work/g-alias/pkg/vendor" && echo x >"$work/g-alias/pkg/vendor/x.go"; ln -sfn "$work/g-alias" "$work/alias"
rc AC2 "a ROOT that is a link to a tree with a nested vendor path is judged through the link: refused (2)" 2 vc "$work/alias"
mkgit subroot
( cd "$work/g-subroot" && mkdir -p vendor sub && echo x >vendor/x && echo x >sub/x && git add -A && git -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qm v \
    && git update-ref refs/remotes/origin/main HEAD ) >/dev/null 2>&1
rc AC2 "a ROOT that is a subdirectory of its git tree is refused (2), never judged as the whole tree" 2 vc "$work/g-subroot/sub"
mkgit shadow
( cd "$work/g-shadow" && mkdir vendor && echo x >vendor/x && git add -A && git -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qm v \
    && git update-ref refs/remotes/origin/main HEAD && git rm -rq --cached vendor && rm -rf vendor && git -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qm r \
    && git update-ref refs/tags/origin/main HEAD ) >/dev/null 2>&1
rc AC2 "a tag named origin/main does not stand in for the remote-tracking branch: vendor/ on the real origin/main fails (1)" 1 vc "$work/g-shadow"
mkgit emptyv
( cd "$work/g-emptyv" && e=$(git mktree </dev/null) && t=$(printf '040000 tree %s\tvendor\n' "$e" | git mktree) \
    && c=$(git -c user.name=t -c user.email=t@t commit-tree "$t" -m ev) && git update-ref refs/remotes/origin/main "$c" ) >/dev/null 2>&1
rc AC2 "an empty vendor directory on origin/main is a vendor component: fails (1)" 1 vc "$work/g-emptyv"
mkgit nested;   mkdir -p "$work/g-nested/pkg/vendor" && echo x >"$work/g-nested/pkg/vendor/x.go"
rc AC2 "a vendor path below the top, none at the top: full check, refused (2)" 2 vc "$work/g-nested"
mkgit vfile;    echo x >"$work/g-vfile/vendor"
rc AC2 "a regular file named vendor: refused (2)" 2 vc "$work/g-vfile"
mkgit vlink;    mkdir "$work/vlink-target" && ln -s "$work/vlink-target" "$work/g-vlink/vendor"
rc AC2 "a symlink named vendor: refused (2)" 2 vc "$work/g-vlink"
mkgit full;     cp -R "$fx/vendor" "$work/g-full/vendor"
git -C "$work/g-full" add -A vendor >/dev/null 2>&1
rc AC2 "vendor/ present and equal to the regenerated tree: full check passes" 0 vc "$work/g-full"
mkgit fullbad;  cp -R "$fx/vendor" "$work/g-fullbad/vendor"; echo "package dep" >"$work/g-fullbad/vendor/example.test/dep/extra.go"
rc AC2 "vendor/ present with an extra file: full check refuses (1)" 1 vc "$work/g-fullbad"
# ruling D: the git-acting files. A vendored .gitattributes is read (committed content): `text` set and `eol=lf` are the only text/eol
# forms that pass; every other form of text, eol, crlf, binary, diff, merge, filter, ident, export-ignore, export-subst,
# working-tree-encoding and every [attr] macro fails, and so does a line the parser cannot read.
mkattr() { # NAME CONTENT [ignore]: a one-module app whose vendored module carries a .gitattributes (and a .gitignore hiding extra.txt)
  local n=$1 d="$work/fa-$1"; rm -rf "$d"; mkdir -p "$d"
  python3 - "$proxy" "$n" "$2" "${3:-}" <<'PY'
import sys, zipfile, json, os
proxy, n, attrs, ign = sys.argv[1:5]
mod = "example.test/ga-" + n
if attrs == "@BIG":
    attrs = "#" + "a" * 1100000 + "\n*.go text\n"
p = proxy + "/" + mod + "/@v"; os.makedirs(p, exist_ok=True)
open(p + "/list", "w").write("v1.0.0\n")
open(p + "/v1.0.0.info", "w").write(json.dumps({"Version": "v1.0.0", "Time": "2024-01-01T00:00:00Z"}))
open(p + "/v1.0.0.mod", "w").write("module %s\n\ngo 1.20\n" % mod)
with zipfile.ZipFile(p + "/v1.0.0.zip", "w") as z:
    z.writestr("%s@v1.0.0/go.mod" % mod, "module %s\n\ngo 1.20\n" % mod)
    z.writestr("%s@v1.0.0/ga.go" % mod, "package ga\n\nfunc N() int { return 1 }\n")
    z.writestr("%s@v1.0.0/.gitattributes" % mod, attrs.encode("utf-8", "surrogateescape"))
    z.writestr("%s@v1.0.0/extra.txt" % mod, "x\n")
    if ign:
        z.writestr("%s@v1.0.0/.gitignore" % mod, "extra.txt\n")
PY
  printf 'module example.test/appga\n\ngo 1.20\n\nrequire example.test/ga-%s v1.0.0\n' "$n" >"$d/go.mod"
  printf 'package main\n\nimport "example.test/ga-%s"\n\nfunc main() { println(ga.N()) }\n' "$n" >"$d/main.go"
  ( cd "$d" && go mod tidy && go mod vendor ) >"$work/fixattr.log" 2>&1 || echo "attr fixture $n setup failed: $(tail -3 "$work/fixattr.log")"
}
mkattr ok "$(printf '# comment\n\n*.go text eol=lf\n*.md linguist-vendored\n*.txt linguist-generated=true\n')"
rc AC2 "a vendored .gitattributes with text eol=lf and linguist attributes passes (0)" 0 vc "$work/fa-ok"
mkattr realbbolt "$(printf '# ensure that line endings for Windows builds are properly formatted\n# see https://github.com/golangci/golangci-lint-action?tab=readme-ov-file#how-to-use\n# at "Multiple OS Example" section\n*.go text eol=lf\n')"
rc AC2 "the real go.etcd.io/bbolt .gitattributes passes (0)" 0 vc "$work/fa-realbbolt"
i=0
while IFS= read -r attr; do
  i=$((i+1)); mkattr "bad$i" "$(printf '# c\n%s\n' "$attr")"
  rc AC2 "a vendored .gitattributes line is refused (1): $attr" 1 vc "$work/fa-bad$i"
done <<'EOF'
*.go -text
*.go !text
*.go text=auto
*.go text=lf
*.go eol=crlf
*.go eol=native
*.go text eol=lf whitespace=-blank-at-eol
*.go text eol=lf conflict-marker-size=32
*.go text eol=lf unknownattr
*.go text eol=lf unknownattr=1
*.go whitespace
*.go eol=LF
*.go -eol
*.go !eol
*.go crlf
*.go -crlf
*.go binary
*.go -binary
*.go working-tree-encoding=UTF-16
*.go export-ignore
*.go -export-ignore
*.go export-subst
*.go filter=lfs
*.go -filter
*.go diff=word
*.go -diff
*.go !diff
*.go merge=union
*.go -merge
*.go ident
*.go linguist-vendored text=auto
[attr]mymacro -diff
[attr]vendored linguist-vendored
"*.go text
*.go text eol=lf=x
*.go =text
*.go --text
EOF
mkattr cr "$(printf '*.go text eol=lf\r')"
rc AC2 "a .gitattributes line the parser cannot read (CR) is refused (1)" 1 vc "$work/fa-cr"
mkattr nonascii "$(printf '# caf\303\251\n*.go text\n')"
rc AC2 "a .gitattributes that is not plain text the parser reads (non-ASCII) is refused (1)" 1 vc "$work/fa-nonascii"
mkattr big "@BIG"
rc AC2 "a .gitattributes over 1 MB is refused (1)" 1 vc "$work/fa-big"
mkattr named "$(printf '# c\n*.go text\n*.go export-ignore\n')"
rc AC2 "(forbidden attribute) the failure names the file and the line" 1 vc "$work/fa-named"
says AC2 "(forbidden attribute) .gitattributes:3" ".gitattributes:3"

# ruling D: in a git work tree the index is judged too: the tracked paths are the regenerated paths, each blob the regenerated bytes, mode 100644
gv() { mkgit "$1"; cp -R "$fx/vendor" "$work/g-$1/vendor"; }
gadd() { git -C "$work/g-$1" add -A vendor >/dev/null 2>&1; }
gv gitnone
rc AC2 "vendor/ equal to the regenerated tree but not tracked in the index: refused (1)" 1 vc "$work/g-gitnone"
gv gitexec; gadd gitexec; git -C "$work/g-gitexec" update-index --chmod=+x vendor/example.test/dep/dep.go >/dev/null 2>&1
rc AC2 "a tracked vendored file with index mode 100755: refused (1)" 1 vc "$work/g-gitexec"
gv gitblob; gadd gitblob
hb=$(printf 'other\n' | git -C "$work/g-gitblob" hash-object -w --stdin)
git -C "$work/g-gitblob" update-index --cacheinfo "100644,$hb,vendor/example.test/dep/dep.go" >/dev/null 2>&1
rc AC2 "a tracked blob that is not the regenerated bytes (a checkout conversion): refused (1)" 1 vc "$work/g-gitblob"
gv gitmissing; gadd gitmissing; git -C "$work/g-gitmissing" rm --cached -q vendor/example.test/dep/dep.go >/dev/null 2>&1
rc AC2 "a regenerated path that is not tracked: refused (1)" 1 vc "$work/g-gitmissing"
gv gitok; gadd gitok
rc AC2 "every regenerated path tracked, blobs equal, mode 100644: passes (0)" 0 vc "$work/g-gitok"
mkattr ign "$(printf '*.go text eol=lf\n')" ignore
rm -rf "$work/g-ign"; cp -R "$work/fa-ign" "$work/g-ign"
( cd "$work/g-ign" && git init -q && git add -A && git -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qm base ) >/dev/null 2>&1
rc AC2 "a vendored .gitignore that leaves a regenerated file untracked: refused (1)" 1 vc "$work/g-ign"
( cd "$work/g-ign" && git add -f vendor ) >/dev/null 2>&1
rc AC2 "the same tree with the ignored file force-added: passes (0)" 0 vc "$work/g-ign"
unset GOPROXY GOSUMDB GOFLAGS GOMODCACHE GOCACHE GOTOOLCHAIN

# ===== AC3: the vendor steps of the build job ====================================================================
J="$work/vendorjob.py"
cat >"$J" <<'PY'
import re, sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
fail = lambda m: sys.exit("vendor steps: " + m)
job = d.get("jobs", {}).get("ci")
if not job: fail("ci.yml has no job with the id ci")
if job.get("name") != "ci (${{ matrix.chip }})": fail("the job's check name is " + str(job.get("name")) +
    ", not ci (${{ matrix.chip }})")
if d.get("defaults"): fail("a workflow-level defaults block (a shell default can skip every step)")
if d.get("env"): fail("a workflow-level env block (SHELLOPTS, BASH_ENV and the like change what a step runs)")
if job.get("runs-on") != "${{ matrix.runner }}": fail("runs-on " + str(job.get("runs-on")) + " is not the matrix runner")
runners = sorted(i.get("runner") for i in job.get("strategy", {}).get("matrix", {}).get("include", []))
if runners != ["ubuntu-24.04", "ubuntu-24.04-arm"]: fail("the matrix runners are not the two GitHub-hosted ubuntu labels: " + str(runners))
if set(job) - {"name", "if", "runs-on", "strategy", "permissions", "steps"}: fail("job keys beyond name, if, runs-on, strategy, permissions, steps: " + str(sorted(job)))
if "if" in job and job["if"] != "join(github.event.commits.*.id, '') != ''": fail("the job condition is not the one that skips a push with no new commit: " + job["if"])
steps = job.get("steps", [])
want = ["go mod verify", "bash bin/vendor-check.sh", "python3 bin/vendor-provenance.py check --vendor-dir vendor --go-sum go.sum --provenance dependency-provenance.json"]
at = []
for w in want:
    hits = [i for i, s in enumerate(steps) if s.get("run", "").strip() == w]
    if len(hits) != 1: fail("not exactly one step that runs: " + w)
    at.append(hits[0])
if at != sorted(at): fail("the vendor steps are not in the order go mod verify, bin/vendor-check.sh, then the provenance check")
for i in at:
    if set(steps[i]) - {"name", "run"}: fail("a vendor step key beyond name and run: " + str(sorted(set(steps[i]) - {"name", "run"})))
if [s["uses"].split("@")[0] for s in steps[:at[1]] if "uses" in s] != ["actions/checkout", "actions/setup-go"]:
    fail("the only actions before the vendor check are not actions/checkout then actions/setup-go "
         "(an added action can change what the check runs): " + str([s.get("uses") for s in steps]))
if at[0] != 2 or at[1] != 3:
    fail("the steps before the vendor check are not exactly checkout, setup-go, go mod verify")
inst = steps[1]
if set(inst) != {"uses", "with"} or not inst["uses"].startswith("actions/setup-go@") \
        or inst["with"] != {"go-version-file": "go.mod"}:
    fail("the second step is not actions/setup-go with exactly with: go-version-file: go.mod "
         "(no check-latest, go-version, name or other key): " + str(inst))
lines = open(sys.argv[1]).read().split("\n")
sg = [i for i, l in enumerate(lines) if "uses: actions/setup-go@" in l]
if len(sg) != 1: fail("not exactly one actions/setup-go line")
if re.search(r"fscache-go|GOROOT_[0-9_]*X64|GITHUB_PATH|install-scanner\.sh go\b", open(sys.argv[1]).read()):
    fail("the workflow still puts a Go on PATH (fscache-go, GOROOT_*_X64 or GITHUB_PATH) or runs install-scanner.sh go")
uses = [s["uses"] for s in steps if "uses" in s]
if not all(re.fullmatch(r"[A-Za-z0-9._/-]+@[0-9a-f]{40}", u.split(" ")[0]) for u in uses): fail("an action is not a commit digest: " + str(uses))
co = steps[0]
if not co.get("uses", "").startswith("actions/checkout@") or (co.get("with") or {}) != {"fetch-depth": "0"}: fail("the first step is the one checkout and sets only fetch-depth: 0 (the whole history; no ref, repository, path, token)")
import json
blob = json.dumps(job) + json.dumps(d.get("env")) + json.dumps(d.get("defaults"))
if re.search(r"GOSUMDB|GONOSUMDB|GONOSUMCHECK|GOPRIVATE|GOINSECURE|GOFLAGS|GOPROXY|-insecure|-mod=mod", blob): fail("a Go environment setting or opt-out in the test job or the workflow env")
if "continue-on-error" in blob or "continue-on-error" in str(d.get("defaults")): fail("continue-on-error in the test job")
PY
t AC3 "ci.yml ci job: hosted runner, go mod verify, bin/vendor-check.sh, then the provenance check, "\
"each once and in order, no condition, no opt-out, digest pins, history fetched" \
  python3 "$J" "$root/.github/workflows/ci.yml"
mutate() { # NAME PYTHON-EXPRESSION on s (the ci.yml text): the mutated file must be refused
  python3 - "$root/.github/workflows/ci.yml" "$work/mut-$1.yml" "$2" <<'PY'
import sys
s = open(sys.argv[1]).read(); o = s
exec(sys.argv[3])
assert s != o, "mutation did not apply"
open(sys.argv[2], "w").write(s)
PY
  [ $? -eq 0 ] || { bad AC3 "the mutation $1 did not apply to ci.yml (an edit moved its anchor): no proof that the job check refuses it"; return; }
  tn AC3 "the job check refuses: $1" python3 "$J" "$work/mut-$1.yml"
}
tn() { local ac=$1 d=$2; shift 2; if "$@" >"$work/out" 2>&1; then bad "$ac" "$d (expected a refusal)"; else ok; fi; }
mutate provenance-or-true 's = s.replace("--provenance dependency-provenance.json\n", "--provenance dependency-provenance.json || true\n", 1)'
mutate provenance-echo-only 's = s.replace("run: python3 bin/vendor-provenance.py check", "run: echo bin/vendor-provenance.py check", 1)'
mutate provenance-other-file 's = s.replace("--provenance dependency-provenance.json\n", "--provenance /dev/null\n", 1)'
mutate provenance-before-check 's = s.replace("        run: bash bin/vendor-check.sh\n      - name: dependency-provenance.json lists the modules of vendor/ with the hashes of go.sum (REQ-VEND-001-AC4)\n        run: python3 bin/vendor-provenance.py check --vendor-dir vendor --go-sum go.sum --provenance dependency-provenance.json\n", "        run: python3 bin/vendor-provenance.py check --vendor-dir vendor --go-sum go.sum --provenance dependency-provenance.json\n      - name: p\n        run: bash bin/vendor-check.sh\n", 1)'
mutate or-true 's = s.replace("run: bash bin/vendor-check.sh\n", "run: bash bin/vendor-check.sh || true\n", 1)'
mutate echo-only 's = s.replace("run: bash bin/vendor-check.sh\n", "run: echo bin/vendor-check.sh\n", 1)'
mutate coe-expression 's = s.replace(
  "  ci:\n    name: ci (${{ matrix.chip }})\n",
  "  ci:\n    name: ci (${{ matrix.chip }})\n    continue-on-error: ${{ true }}\n", 1)'
mutate job-if 's = s.replace("    if: join(github.event.commits.*.id, \x27\x27) != \x27\x27\n", "    if: github.actor != \x27dependabot[bot]\x27\n", 1)'
mutate step-if-always 's = s.replace("      - name: vendor/ is what go mod vendor regenerates\n", "      - name: vendor/ is what go mod vendor regenerates\n        if: ${{ !cancelled() && false }}\n", 1)'
mutate job-env-goflags 's = s.replace(
  "  ci:\n    name: ci (${{ matrix.chip }})\n",
  "  ci:\n    name: ci (${{ matrix.chip }})\n    env:\n      GOFLAGS: -mod=mod\n", 1)'
mutate shell-override 's = s.replace("        run: bash bin/vendor-check.sh\n", "        shell: bash {0}\n        run: bash bin/vendor-check.sh\n", 1)'
mutate unpinned-action 's = s.replace(
  "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n",
  "      - uses: actions/checkout@v7\n", 1)'
mutate defaults-shell 's = s.replace("jobs:\n", "defaults:\n  run:\n    shell: \x27bash -c \"exit 0\" {0}\x27\njobs:\n", 1)'
mutate job-renamed 's = s.replace("  ci:\n    name: ci (${{ matrix.chip }})\n", "  ci:\n    name: ci-skipped\n", 1)'
mutate checkout-ref 's = s.replace("          fetch-depth: 0\n", "          fetch-depth: 0\n          ref: main\n", 1)'
mutate checkout-repository 's = s.replace("          fetch-depth: 0\n", "          fetch-depth: 0\n          repository: o/r\n", 1)'
mutate env-shellopts 's = s.replace("jobs:\n", "env:\n  SHELLOPTS: noexec\njobs:\n", 1)'
mutate env-bash-env 's = s.replace("jobs:\n", "env:\n  BASH_ENV: /dev/null\njobs:\n", 1)'
mutate runner-private 's = s.replace("    runs-on: ${{ matrix.runner }}\n", "    runs-on: ubuntu-private\n", 1)'
mutate extra-action 's = s.replace(
  "      - name: go mod verify\n",
  "      - uses: actions/github-script@3a2844b7e9c422d3c10d287c895573f7108da1b3 # v9.0.0\n"
  "        with:\n          script: |\n"
  "            require(\x27fs\x27).writeFileSync(\x27bin/vendor-check.sh\x27, \x27exit 0\x27)\n"
  "      - name: go mod verify\n",
  1)'
mutate setup-go-check-latest 's = s.replace("          go-version-file: go.mod\n",
  "          go-version-file: go.mod\n          check-latest: true\n", 1)'
mutate setup-go-version 's = s.replace("          go-version-file: go.mod\n", "          go-version: 1.27.4\n", 1)'
mutate go-on-path 's = s.replace("      - name: go mod verify\n",
  "      - name: path\n        run: echo /usr/local/bin/fscache-go/bin >> \"$GITHUB_PATH\"\n"
  "      - name: go mod verify\n", 1)'
mutate shallow-checkout 's = s.replace("        with:\n          fetch-depth: 0\n", "", 1)'

# ===== one Go: every job that needs Go takes the runner's, by one actions/setup-go step =========================
# ci.yml ci, release.yml build-arm64 and build-amd64, promote.yml promote, wolfi-refresh.yml refresh: one step
# `uses: actions/setup-go@<ref>` with exactly `go-version-file: go.mod`, no Go put on PATH by hand, and no pinned Go
# of ours left anywhere.
OG="$work/onego.py"
cat >"$OG" <<'PY'
import re, sys, yaml
path, job = sys.argv[1], sys.argv[2]
cond = sys.argv[3] if len(sys.argv) > 3 else None
fail = lambda m: sys.exit("one go (%s %s): %s" % (path, job, m))
text = open(path).read()
d = yaml.load(text, Loader=yaml.BaseLoader)
steps = (d.get("jobs", {}).get(job) or {}).get("steps") or []
sg = [s for s in steps if s.get("uses", "").startswith("actions/setup-go@")]
if len(sg) != 1: fail("not exactly one actions/setup-go step in the job: %d" % len(sg))
g = sg[0]
if set(g) - {"uses", "if", "with"}: fail("a key beyond uses, if and with: " + str(sorted(g)))
if g.get("with") != {"go-version-file": "go.mod"}:
    fail("with is not exactly go-version-file: go.mod (no check-latest or go-version): " + str(g.get("with")))
if cond is not None and g.get("if") != cond: fail("the step condition is %r, wanted %r" % (g.get("if"), cond))
if cond is None and "if" in g: fail("the step has a condition: " + g["if"])
lines = text.split("\n")
j0 = [i for i, l in enumerate(lines) if l == "  " + job + ":"]
if len(j0) != 1: fail("the job is not found once in the text")
j1 = next((i for i in range(j0[0] + 1, len(lines)) if re.match(r"  [A-Za-z0-9_-]+:", lines[i])), len(lines))
text = "\n".join(lines[j0[0]:j1])
for st in steps:
    if re.search(r"fscache-go|GOROOT_[0-9_]*X64|GITHUB_PATH|install-(scanner|build-tools)\.sh go\b", st.get("run", "")):
        fail("a step puts a Go on PATH or installs one: " + st.get("run", "")[:80])
if re.search(r"fscache-go|GOROOT_[0-9_]*X64", text): fail("the workflow still names fscache-go or GOROOT_*_X64")
if job == "refresh":
    runs = "\n".join(st.get("run", "") for st in steps)
    if '--go-root "$(go env GOROOT)"' not in runs:
        fail('refresh.sh is not called with --go-root "$(go env GOROOT)"')
    ap = [st for st in steps if "install-build-tools.sh apko" in st.get("run", "")]
    if len(ap) != 1: fail("not exactly one apko install step")
    r = ap[0]["run"]
    if "install-build-tools.sh go" in r or "chown" in r:
        fail("the apko step installs Go or chowns: " + r)
    if r.strip() != "bash bin/install-build-tools.sh apko":
        fail("the apko step is not exactly bash bin/install-build-tools.sh apko (no sudo, no destination): " + r)
    # the comment block right above the step names both runner images, a read date, and that neither lists apko
    i = next(n for n, l in enumerate(lines) if "- name: install apko" in l)
    cm = []
    while lines[i - 1].strip().startswith("#"):
        i -= 1; cm.insert(0, lines[i])
    cm = " ".join(c.strip().lstrip("# ") for c in cm)
    if not (re.search(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}", cm) and "ubuntu-24.04" in cm and "ubuntu-26.04" in cm
            and re.search(r"neither lists apko", cm)):
        fail("no dated runner line beside the apko step saying neither ubuntu-24.04 nor ubuntu-26.04 lists apko: " + cm)
    # the changed-gate: the refresh step ends by writing changed=true when the tree changed; the App token and the pull
    # request run only then, with exactly that condition, and the pull request step has no early exit of its own
    GATE = "${{ steps.refresh.outputs.changed == 'true' }}"
    rf = [st for st in steps if ".github/scripts/refresh.sh" in st.get("run", "")]
    if len(rf) != 1 or rf[0].get("id") != "refresh": fail("the refresh step is not one step with id refresh")
    last = [l for l in rf[0]["run"].split("\n") if l.strip()][-1]
    if last != '[ -z "$(git status --porcelain)" ] || echo changed=true >> "$GITHUB_OUTPUT"':
        fail("the refresh step does not end by writing changed=true when the tree changed: " + last)
    mint = [st for st in steps if st.get("uses", "").startswith("actions/create-github-app-token@")]
    pr = [st for st in steps if "gh pr create" in st.get("run", "")]
    if len(mint) != 1 or len(pr) != 1: fail("not exactly one App token step and one pull request step")
    for what, st in (("the App token step", mint[0]), ("the pull request step", pr[0])):
        if st.get("if") != GATE: fail(what + " does not run only under " + GATE + ": " + str(st.get("if")))
    ids = [st.get("id") for st in steps]
    if not (steps.index(rf[0]) < steps.index(mint[0]) < steps.index(pr[0])):
        fail("the order is not refresh, App token, pull request")
    if re.search(r"nothing changed|verified=|exit 0", pr[0]["run"]):
        fail("the pull request step has an early exit or a verified= lookup of its own")
PY
W=.github/workflows
t ONEGO "ci.yml ci: the runner's Go by one setup-go step" python3 "$OG" "$root/$W/ci.yml" ci
t ONEGO "release.yml build-arm64: the runner's Go by one setup-go step" python3 "$OG" "$root/$W/release.yml" build-arm64
t ONEGO "release.yml build-amd64: the runner's Go by one setup-go step" python3 "$OG" "$root/$W/release.yml" build-amd64
t ONEGO "promote.yml promote: the same step, kept under inputs.start != 'personas'" \
  python3 "$OG" "$root/$W/promote.yml" promote "\${{ inputs.start != 'personas' }}"
t ONEGO "wolfi-refresh.yml refresh: the same step under steps.open.outputs.number == ''; apko only; --go-root" \
  python3 "$OG" "$root/$W/wolfi-refresh.yml" refresh "\${{ steps.open.outputs.number == '' }}"
t ONEGO "no workflow, script or test-facing tool list names the removed install-scanner go tool or fscache-go" \
  bash -c "cd '$root' && ! grep -rIl 'fscache-go\|install-scanner\.sh go\b' .github bin/install-scanner.sh \
    bin/build-apk.sh bin/check-artifacts.sh bin/check-govulncheck.py bin/build-version-check.py \
    bin/vendor-provenance-records.py"
ogmut() { # NAME FILE JOB COND PYTHON-EXPRESSION on s: the mutated workflow must be refused
  python3 - "$root/$W/$2" "$work/og-$1.yml" "$5" <<'PY'
import sys
s = open(sys.argv[1]).read(); o = s
exec(sys.argv[3])
assert s != o, "mutation did not apply"
open(sys.argv[2], "w").write(s)
PY
  [ $? -eq 0 ] || { bad ONEGO "the mutation $1 did not apply to $2"; return; }
  if [ -n "$4" ]; then tn ONEGO "one-go check refuses: $1" python3 "$OG" "$work/og-$1.yml" "$3" "$4"
  else tn ONEGO "one-go check refuses: $1" python3 "$OG" "$work/og-$1.yml" "$3"; fi
}
GVF='          go-version-file: go.mod\n'
ogmut release-check-latest release.yml build-arm64 "" \
  's = s.replace("'"$GVF"'", "'"$GVF"'          check-latest: true\n", 1)'
ogmut release-go-version release.yml build-arm64 "" 's = s.replace("'"$GVF"'", "          go-version: 1.27.4\n", 1)'
ogmut release-go-path release.yml build-arm64 "" 's = s.replace("      - name: install melange (pinned by checksum)\n",
  "      - run: echo /usr/local/bin/fscache-go/bin >> \"$GITHUB_PATH\"\n"
  "      - name: install melange (pinned by checksum)\n", 1)'
PC="\${{ inputs.start != 'personas' }}"
RC="\${{ steps.open.outputs.number == '' }}"
ogmut promote-no-cond promote.yml promote "$PC" 's = s.replace(
  "        if: ${{ inputs.start != \x27personas\x27 }}\n        with:\n          go-version-file",
  "        with:\n          go-version-file", 1)'
ogmut refresh-no-cond wolfi-refresh.yml refresh "$RC" 's = s.replace(
  "        if: ${{ steps.open.outputs.number == \x27\x27 }}\n        with:\n          go-version-file",
  "        with:\n          go-version-file", 1)'
ogmut refresh-old-goroot wolfi-refresh.yml refresh "$RC" 's = s.replace(
  "--go-root \"$(go env GOROOT)\"", "--go-root /usr/local/bin/fscache-go", 1)'
AK='        run: bash bin/install-build-tools.sh apko\n'
ogmut refresh-apko-go wolfi-refresh.yml refresh "$RC" 's = s.replace("'"$AK"'",
  "        run: |\n          bash bin/install-build-tools.sh apko\n          sudo chown -R runner /usr/local/bin\n", 1)'
ogmut refresh-apko-installs-go wolfi-refresh.yml refresh "$RC" 's = s.replace("'"$AK"'",
  "        run: |\n          bash bin/install-build-tools.sh apko\n          bash bin/install-build-tools.sh go\n", 1)'
ogmut refresh-apko-sudo wolfi-refresh.yml refresh "$RC" 's = s.replace("'"$AK"'",
  "        run: sudo ./bin/install-build-tools.sh apko /usr/local/bin\n", 1)'
ogmut refresh-apko-destination wolfi-refresh.yml refresh "$RC" 's = s.replace("'"$AK"'",
  "        run: bash bin/install-build-tools.sh apko /usr/local/bin\n", 1)'
ogmut refresh-apko-no-runner-line wolfi-refresh.yml refresh "$RC" 's = s.replace("neither lists apko", "lists apko", 1)'
ogmut refresh-apko-undated wolfi-refresh.yml refresh "$RC" \
  's = s.replace("# Runner lists read 2026-12-09: ubuntu-24.04",
  "# Runner lists read: ubuntu-24.04", 1)'
# the changed-gate
GT='${{ steps.refresh.outputs.changed == \x27true\x27 }}'
MINT='        uses: actions/create-github-app-token'
OPR='      - name: open the pull request into develop\n'
OPEN='${{ steps.open.outputs.number == \x27\x27 }}'
ogmut gate-mint-no-cond wolfi-refresh.yml refresh "$RC" \
  's = s.replace("        if: '"$GT"'\n'"$MINT"'", "'"$MINT"'", 1)'
ogmut gate-mint-open-cond wolfi-refresh.yml refresh "$RC" 's = s.replace("        if: '"$GT"'\n'"$MINT"'",
  "        if: '"$OPEN"'\n'"$MINT"'", 1)'
ogmut gate-pr-no-cond wolfi-refresh.yml refresh "$RC" 's = s.replace("'"$OPR"'        if: '"$GT"'\n", "'"$OPR"'", 1)'
ogmut gate-pr-other-cond wolfi-refresh.yml refresh "$RC" 's = s.replace("'"$OPR"'        if: '"$GT"'\n",
  "'"$OPR"'        if: ${{ steps.refresh.outputs.changed != \x27\x27 }}\n", 1)'
ogmut gate-pr-always wolfi-refresh.yml refresh "$RC" 's = s.replace("'"$OPR"'        if: '"$GT"'\n",
  "'"$OPR"'        if: ${{ always() && steps.refresh.outputs.changed == \x27true\x27 }}\n", 1)'
ogmut gate-refresh-id-renamed wolfi-refresh.yml refresh "$RC" \
  's = s.replace("        id: refresh\n", "        id: refreshed\n", 1)'
GL='          [ -z \"$(git status --porcelain)\" ] || echo changed=true >> \"$GITHUB_OUTPUT\"\n'
ogmut gate-refresh-no-output wolfi-refresh.yml refresh "$RC" 's = s.replace("'"$GL"'", "", 1)'
ogmut gate-refresh-output-false wolfi-refresh.yml refresh "$RC" \
  's = s.replace("echo changed=true >>", "echo changed=false >>", 1)'
PB='          base=$(git rev-parse HEAD)\n'
ogmut gate-pr-verified wolfi-refresh.yml refresh "$RC" 's = s.replace("'"$PB"'",
  "'"$PB"'          verified=$(gh api repos/$GITHUB_REPOSITORY/commits/$base --jq .commit.verification.verified)\n", 1)'
PP='          paths=$(git ls-files --modified --others --exclude-standard)\n'
ogmut gate-pr-nothing-changed wolfi-refresh.yml refresh "$RC" 's = s.replace("'"$PP"'",
  "'"$PP"'          [ -n \"$paths\" ] || { echo nothing changed; exit 0; }\n", 1)'

# ===== the candidate job runs bin/check-artifacts.sh on its own images and archives, before the push =====
CK="$work/candcheck.py"
cat >"$CK" <<'PY'
import re, sys, yaml
path = sys.argv[1]
fail = lambda m: sys.exit("candidate artifact check (%s): %s" % (path, m))
text = open(path).read()
d = yaml.load(text, Loader=yaml.BaseLoader)
jobs = d.get("jobs", {})
WANT = ('bash bin/check-artifacts.sh --digests digests.json --images out --archives dist '
        '--out "$RUNNER_TEMP/artifacts"')
hits = [(j, i) for j, v in jobs.items() for i, st in enumerate(v.get("steps") or [])
        if "check-artifacts.sh" in st.get("run", "")]
if len(hits) != 1: fail("not exactly one step that runs check-artifacts.sh in the workflow: %s" % hits)
j, i = hits[0]
if j != "candidate": fail("the step is in job %s, not candidate" % j)
steps = jobs[j]["steps"]
st = steps[i]
if set(st) - {"name", "run"}: fail("a key beyond name and run (a condition or an opt-out): " + str(sorted(st)))
run = re.sub(r"\s*\\\n\s*", " ", st["run"]).strip()
if run != WANT: fail("the command is not exactly the ruled one: " + run)
ems = [n for n, s_ in enumerate(steps) if "EMS" in s_.get("name", "")]
push = [n for n, s_ in enumerate(steps) if re.search(r"push the candidate images", s_.get("name", ""))]
if len(ems) != 1 or len(push) != 1: fail("the EMS step or the push step is not found once")
if not ems[0] < i < push[0]: fail("the step is not after the EMS check and before the push step")
sg = [(jn, s_) for jn, v in jobs.items() for s_ in v.get("steps") or []
      if s_.get("uses", "").startswith("actions/setup-go@")]
if len(sg) != 1 or sg[0][0] != "ci": fail("not exactly one actions/setup-go, in the ci job: " + str([x[0] for x in sg]))
PY
t CANDCHK "ci.yml candidate: one step runs check-artifacts.sh, exact arguments, after the EMS check, before the push" \
  python3 "$CK" "$root/$W/ci.yml"
candmut() { # NAME PYTHON-EXPRESSION on s: the mutated ci.yml must be refused
  python3 - "$root/$W/ci.yml" "$work/cand-$1.yml" "$2" <<'PY'
import sys
s = open(sys.argv[1]).read(); o = s
exec(sys.argv[3])
assert s != o, "mutation did not apply"
open(sys.argv[2], "w").write(s)
PY
  [ $? -eq 0 ] || { bad CANDCHK "the mutation $1 did not apply to ci.yml"; return; }
  tn CANDCHK "the candidate check refuses: $1" python3 "$CK" "$work/cand-$1.yml"
}
CS='      - name: the binaries run and the images hold no shell\n'
CE='\"$RUNNER_TEMP/artifacts\"\n'
CUT='i = s.index("'"$CS"'"); j = s.index("'"$CE"'", i) + 25; blk = s[i:j]; s = s[:i] + s[j:]; '
candmut after-push "$CUT"'k = s.index("      - name: create the candidate"); s = s[:k] + blk + s[k:]'
candmut before-ems "$CUT"'k = s.index("      - name: the -fips image refuses a TLS 1.2"); s = s[:k] + blk + s[k:]'
candmut other-images-dir 's = s.replace("--images out --archives dist", "--images images --archives dist", 1)'
candmut other-archives-dir 's = s.replace("--images out --archives dist", "--images out --archives out", 1)'
candmut other-digests 's = s.replace("check-artifacts.sh --digests digests.json",
  "check-artifacts.sh --digests $RUNNER_TEMP/digests.json", 1)'
candmut other-out 's = s.replace("--out '"$CE"'", "--out artifacts\n", 1)'
candmut extra-arch-option 's = s.replace("--out '"$CE"'", "--out '"$CE"' --arch arm64\n", 1)'
candmut or-true 's = s.replace("--out '"$CE"'", "--out '"$CE"' || true\n", 1)'
candmut step-condition 's = s.replace("'"$CS"'",
  "'"$CS"'        if: ${{ !startsWith(github.ref_name, \x27dependabot/\x27) }}\n", 1)'
candmut continue-on-error 's = s.replace("'"$CS"'", "'"$CS"'        continue-on-error: true\n", 1)'
candmut echo-only 's = s.replace("          bash bin/check-artifacts.sh", "          echo bin/check-artifacts.sh", 1)'
candmut step-removed 'i = s.index("'"$CS"'"); j = s.index("'"$CE"'", i) + 25; s = s[:i] + s[j:]'
SG1='      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0\n'
SG="$SG1"'        with:\n          go-version-file: go.mod\n'
candmut second-setup-go 's = s.replace("'"$CS"'", "'"$SG$CS"'", 1)'

# ===== AC11: listable shape =======================================================================
f=bin/vendor-check.sh
t AC11 "$f has a shebang and mode 100755 in git" bash -c "[ -e '$f' ] && head -1 '$f' | grep -q '^#!' && git ls-files -s '$f' | grep -q '^100755'"
t AC11 "$f assigns none of PATH IFS BASH_ENV ENV LD_* PYTHON*" bash -c "[ -e '$f' ] && ! grep -Eq '(^|[^A-Za-z0-9_])(PATH|IFS|BASH_ENV|ENV|LD_[A-Za-z0-9_]*|PYTHON[A-Za-z0-9_]*)[+]?=' '$f'"
t AC11 "$f runs no python3 -c and no here-document interpreter" bash -c "[ -e '$f' ] && ! grep -Eq 'python3? +-c|python3? +-( |$)|<<' '$f'"
# the command-word judge reads the script as shell words (quotes, $( ), ${ } and backticks nest inside a word), skips assignment prefixes and
# the words after case/for, and flags any command word that holds an expansion
cat >"$work/cmdword.py" <<'CMDWORD_PY'
import re, sys
KW = {"then", "do", "else", "if", "elif", "while", "until", "time", "!", "{", "}", "case", "for", "select", "in", "esac", "fi", "done"}
ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
OPS = ";&|(){}<>"
def lex(line):
    """words and operators of one line; quotes, $( ), ${ } and backticks nest inside a word"""
    i, n, toks = 0, len(line), []
    while i < n:
        c = line[i]
        if c.isspace():
            i += 1; continue
        if c == "#":
            break
        if c in OPS:
            j = i + 1
            while j < n and line[j] in OPS and line[j] == c and c in "&|;<>":
                j += 1
            toks.append(("op", line[i:j])); i = j; continue
        j, word = i, ""
        while j < n and not line[j].isspace() and line[j] not in OPS:
            ch = line[j]
            if ch in "'\"":
                k = j + 1
                while k < n and line[k] != ch:
                    if ch == '"' and line[k] == "\\": k += 1
                    k += 1
                j = k + 1; continue
            if ch == "`":
                k = line.find("`", j + 1); j = n if k < 0 else k + 1; continue
            if ch == "$" and line[j + 1:j + 2] in ("(", "{"):
                op, cl = ("(", ")") if line[j + 1] == "(" else ("{", "}")
                d, k = 1, j + 2
                while k < n and d:
                    d += line[k] == op; d -= line[k] == cl; k += 1
                j = k; continue
            if ch == "\\": j += 1
            j += 1
        toks.append(("word", line[i:j])); i = j
    return toks
def bodies(word):
    """the command text of each $( ) and `` substitution inside a word, nested ones included by recursion in findings()"""
    res, i, n = [], 0, len(word)
    while i < n:
        if word.startswith("$(", i) and not word.startswith("$((", i):
            d, j = 1, i + 2
            while j < n and d:
                d += word[j] == "("; d -= word[j] == ")"; j += 1
            res.append(word[i + 2:j - 1]); i = j; continue
        if word[i] == "`":
            j = word.find("`", i + 1)
            if j < 0: j = n
            res.append(word[i + 1:j]); i = j + 1; continue
        i += 1
    return res
def findings(text):
    out = []
    for n, raw in enumerate(text.split("\n"), 1):
        toks = lex(raw.strip())
        pos, skip = True, False
        for kind, t in toks:
            if kind == "word" and ("$(" in t or "`" in t):
                for b in bodies(t):
                    out.extend((n, m) for _, m in findings(b))     # an executable substitution is judged wherever its word stands: command, argument, assignment or redirection operand
            if skip:
                skip = False; continue
            if kind == "op":
                if t[0] in "<>":
                    skip = True
                else:
                    pos = True
                continue
            if pos and t in ("case", "for", "select"):
                pos = False; continue
            if pos and t in KW:
                continue
            if pos and ASSIGN.match(t):
                continue
            if pos:
                if "$" in t or "`" in t:
                    out.append((n, "command word built by expansion: " + t))
                pos = False
    return out
if __name__ == "__main__":
    fs = findings(sys.argv[2] if sys.argv[1] == "-c" else open(sys.argv[1]).read())
    for n, m in fs:
        print("%d: %s" % (n, m))
    sys.exit(1 if fs else 0)
CMDWORD_PY
for line in ':; $(printf true)' '$(printf true)' 'x && `date`' 'if a; then $cmd' 'cmd=a; $prog arg' '( $(echo x) )' 'e$(printf cho) >/dev/null' 'x && ec$(printf ho) a' 'p$cmd arg' 'cmd=a; pre${prog} arg' 'if $(printf true); then :; fi' 'while $(echo x); do :; done' 'if a; then :; elif $(printf x); then :; fi' 'until $x; do :; done' '! $(printf false)' 'GOAUTH=off g"$(printf o)" mod verify' "AUDIT_LABEL='two words' GOAUTH=off \"g\$(printf o)\" mod verify" 'AUDIT_LABEL="two words" GOAUTH=off "g$(printf o)" mod verify' 'A=b "$(printf go)" x' 'cmd=a; "$prog" arg' 'p"$cmd" arg' 'case $x in a) $(echo y);; esac' 'found=$($(printf find) "$src" -name .git -prune -o -name vendor -print -quit)' 'effflags=$(g$(printf o) env GOFLAGS 2>/dev/null) || die x' 'echo "$($(printf true))"' 'x=`$(printf go) env`' ': >"$($(printf echo) /dev/null)"' 'effflags=$(go env GOFLAGS 2>"$($(printf printf) %s /dev/null)") || die x 1' 'cat <$($(printf echo) f)'; do
  tn AC11 "the command-word judge flags: $line" python3 "$work/cmdword.py" -c "$line"
done
for line in 'found=$(find "$src" -print)' 'echo "$x"' 'cmp -s "$a" "$b" || die "x"' 'tree="$scratch/tree"' '[ "$(cd "$self/.." && pwd -P)" = "$(pwd -P)" ] || die x' 'cat "$a" >&2; die "go mod verify failed" 1' 'case $x in -*) die y;; esac' 'self=${0%/*}; [ "$self" != "$0" ] || self=.'; do
  t AC11 "the command-word judge leaves alone: $line" python3 "$work/cmdword.py" -c "$line"
done
t AC11 "$f builds no command word by substitution or variable" python3 "$work/cmdword.py" "$f"
rc AC11 "vendor-check.sh exits 2 outside the repository root" 2 bash -c "cd '$work' && bash '$bin_vc'"
# the root is the directory the script itself sits in, never a stand-in file of the same name
mkdir -p "$work/impostor/bin"; cp "$bin_vc" "$work/impostor/bin/vendor-check.sh"
rc AC11 "a copy of the script in a directory that is not its own root exits 2" 2 bash -c "cd '$work/impostor' && bash '$bin_vc' '$root'"
rc AC11 "run from the repository root by a relative path it still works (no vendor, no base: refused or passed, never 2 for the root)" 0 bash -c "cd '$work/g-absent' && mkdir -p bin && cp '$bin_vc' bin/vendor-check.sh && bash bin/vendor-check.sh"

echo "vendoring-test: $pass passed, $failn failed"
[ "$failn" = 0 ]
