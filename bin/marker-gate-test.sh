#!/usr/bin/env bash
# The marker-only pull request gate (slice 4b-6; orchestrator ruling Oct 13: AC6 "whose CI verifies"). bin/marker-pr-gate.py judges a pull request that commits the rc-proof
# marker: it must change exactly the marker file and test-evidence/known-red.json, and the second must differ from the base only by the removal of the one KR-CUTOVER
# entry; the run the marker names must be this repository's release.yml, a push of the marker's rc tag, at that tag's commit, completed with success; its artifacts are
# downloaded into the layout `chain-verify.py rc-proof` reads, and that command (the BASE branch's copy, never the head's) gives the gate's exit status. A pull request that
# touches no marker is not this job's business and passes without a read. The job that ran it in ci.yml (marker-gate) is deleted with the pull-request jobs (v0.4, C6): this suite now judges the script alone.
# LIMIT, in plain words: this gate stops a marker PR that carries anything else or names a run that does not verify.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0; failn=0
ok()  { pass=$((pass+1)); echo "ok   $1"; }
bad() { failn=$((failn+1)); echo "FAIL $1"; }
GATE="$root/bin/marker-pr-gate.py"
TAG=v0.3.0-rc1; RUN=424242; REPO=fosterstack/cache

mkbase() { # mkbase DIR: a base checkout with a stub verifier that logs its arguments and exits with MG_VERIFY_RC
  local d=$1; rm -rf "$d"; mkdir -p "$d/bin" "$d/.github/policy" "$d/test-evidence"
  cat > "$d/bin/chain-verify.py" <<'PY'
import json, os, sys
a = sys.argv[1:]
open(os.environ["MG_LOG"], "a").write("verify " + " ".join(a) + "\n")
rec = a[a.index("--records") + 1]
need = ["witness-build/build-collection.json", "witness-build/digests.json", "witness-build/items.json", "provenance/provenance.json", "provenance/provenance.rekor.json",
        "witness-rebuild/rebuild-collection.json", "hostile-results/hostile-results.json"]
RUNNERS = ["ubuntu-24.04", "ubuntu-24.04-arm"]
KEYS = ["build", "sign", "rekor", "rebuild", "hostile_verdict"] + ["%s-%s" % (s, r) for r in RUNNERS for s in ("scanners", "acceptance", "runtime")]
want_check = sorted("%s/witness-%s/%s-collection.json" % (r, s, s) for r in RUNNERS for s in ("scanners", "acceptance", "runtime"))
miss = [n for n in need if not os.path.isfile(os.path.join(rec, n))]
extra = []
for dp, dn, fn in os.walk(os.path.join(rec, "witness-check")):
    for f in fn:
        extra.append(os.path.relpath(os.path.join(dp, f), os.path.join(rec, "witness-check")))
if miss:
    sys.stderr.write("refused at marker: missing %s\n" % miss); sys.exit(1)
if sorted(extra) != want_check:
    sys.stderr.write("refused at check: an extra, missing or misplaced Check record %s\n" % extra); sys.exit(1)
if sorted(json.load(open(a[a.index("--marker") + 1]))["records"]) != sorted(KEYS):
    sys.stderr.write("refused at marker: the marker's records are not build, sign, rekor, rebuild, hostile_verdict and <step>-<runner>\n"); sys.exit(1)
sys.exit(int(os.environ.get("MG_VERIFY_RC", "0")))
PY
  printf '{"x":1}\n' > "$d/.github/policy/release-policy.template.json"
  python3 - "$d/test-evidence/known-red.json" <<'PY'
import json, sys
json.dump({"entries": [{"id": "KR-CUTOVER", "suite": "s", "case": "c", "reason": "r", "green_by": "g"},
                       {"id": "KR-OTHER", "suite": "s2", "case": "c2", "reason": "r2", "green_by": "g2"}]}, open(sys.argv[1], "w"), indent=1, sort_keys=True)
PY
}
mkhead() { # mkhead DIR BASE: a head checkout: a git repository with the rc tag, the marker, and known-red.json without KR-CUTOVER
  local d=$1 b=$2; rm -rf "$d"; mkdir -p "$d/.github/policy" "$d/test-evidence" "$d/bin"
  cp "$b/test-evidence/known-red.json" "$d/test-evidence/known-red.json"
  python3 - "$d/test-evidence/known-red.json" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p)); d["entries"] = [e for e in d["entries"] if e["id"] != "KR-CUTOVER"]
json.dump(d, open(p, "w"), indent=1, sort_keys=True)
PY
  printf 'import sys\nsys.exit(0)\n' > "$d/bin/chain-verify.py"      # a head's own verifier: must never be the one that runs
  git -C "$d" init -q -b main
  git -C "$d" -c user.name=t -c user.email=t@t -c commit.gpgsign=false add -A
  git -C "$d" -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qm rc
  git -C "$d" tag "$TAG"
  python3 - "$d/.github/policy/rc-proof.json" "$RUN" <<'PY'
import json, sys
keys = ["build", "sign", "rekor", "rebuild", "hostile_verdict"] + ["%s-%s" % (s, r) for r in ("ubuntu-24.04", "ubuntu-24.04-arm") for s in ("scanners", "acceptance", "runtime")]
json.dump({"rc_tag": "v0.3.0-rc1", "run_id": sys.argv[2], "chain_sha256": "a" * 64, "records": {k: "b" * 64 for k in keys}}, open(sys.argv[1], "w"))
PY
}
mkbin() { # mkbin DIR: a fake gh on PATH: `gh api repos/R/actions/runs/ID` prints $MG_RUN; `gh run download` makes each artifact's directory with a file
  mkdir -p "$1"
  cat > "$1/gh" <<'SH'
#!/bin/sh
echo "gh $*" >> "$MG_LOG"
case "$1 $2" in
  "api repos/"*) [ -z "${MG_API_FAIL:-}" ] || exit 1; cat "$MG_RUN" ;;
  "run download")
    name=""; dir=""
    while [ $# -gt 0 ]; do case "$1" in -n) name=$2; shift ;; -D) dir=$2; shift ;; esac; shift; done
    [ "$name" != "${MG_DL_FAIL:-}" ] || exit 1
    mkdir -p "$dir"
    case "$name" in
      witness-build) echo "{}" > "$dir/build-collection.json" ;;
      digests) echo "{}" > "$dir/digests.json" ;;
      items) echo "{}" > "$dir/items.json" ;;
      provenance) echo "{}" > "$dir/provenance.json"; echo "{}" > "$dir/provenance.rekor.json" ;;
      witness-rebuild) echo "{}" > "$dir/rebuild-collection.json" ;;
      witness-check-ubuntu-24.04|witness-check-ubuntu-24.04-arm) for s in scanners acceptance runtime; do mkdir -p "$dir/witness-$s"; echo "{}" > "$dir/witness-$s/$s-collection.json"; done ;;
      hostile-results) echo "{}" > "$dir/hostile-results.json" ;;
    esac ;;
  *) exit 3 ;;
esac
SH
  chmod +x "$1/gh"
}
rungood() { python3 - "$1" "$2" <<'PY'
import json, sys
json.dump({"id": 424242, "status": "completed", "conclusion": "success", "event": "push", "head_branch": "v0.3.0-rc1", "head_sha": sys.argv[2],
           "path": ".github/workflows/release.yml", "repository": {"full_name": "fosterstack/cache"}, "run_attempt": 1}, open(sys.argv[1], "w"))
PY
}
mkbase "$work/base"; mkhead "$work/head" "$work/base"; mkbin "$work/bin"
HEADSHA=$(git -C "$work/head" rev-parse "$TAG^{commit}")
rungood "$work/run.json" "$HEADSHA"
files() { python3 -c 'import json,sys; [print(json.dumps(a)) for a in sys.argv[1:]]' "$@" > "$work/files.txt"; }
MARK=.github/policy/rc-proof.json; KRF=test-evidence/known-red.json
gate() { # gate LABEL WANT_RC WORD [ENV=V ...]: run the gate with the fake gh first on PATH; WORD must be in the first line of stderr for a refusal
  local label=$1 want=$2 word=$3; shift 3
  : > "$work/log"; local rc=0
  env "$@" PATH="$work/bin:$PATH" MG_LOG="$work/log" MG_RUN="${MG_RUN_FILE:-$work/run.json}" GH_TOKEN=x python3 -I -B "$GATE" --base-dir "${BASE_DIR:-$work/base}" --head-dir "${HEAD_DIR:-$work/head}" \
      --files "$work/files.txt" --repository "$REPO" > "$work/out" 2> "$work/err" || rc=$?
  local first; first=$(head -n 1 "$work/err")
  if [ "$rc" = "$want" ] && ! grep -q Traceback "$work/err" && { [ "$want" = 0 ] || grep -F -q -- "$word" <<< "$first"; }; then ok "$label"
  else bad "$label (exit $rc, wanted $want${word:+ with '$word'}: $first | $(head -c 160 "$work/out"))"; fi
}
nlog() { grep -c "^$1" "$work/log" 2> /dev/null || true; }

# ---- not a marker pull request: nothing is read ----
files bin/other.sh docs/a.md
gate "a pull request that does not touch the marker passes without reading anything" 0 ""
[ "$(nlog gh)" = 0 ] && [ "$(nlog verify)" = 0 ] && ok "not applicable: no API call and no verifier run" || bad "not applicable: the gate read something ($(cat "$work/log" | head -c 100))"
# ---- the file set ----
files $MARK $KRF
files $MARK $KRF .github/workflows/ci.yml
gate "the marker plus the removal plus an edit of ci.yml is refused, naming the file" 1 ".github/workflows/ci.yml"
files $MARK $KRF bin/chain-verify.py
gate "the marker plus the removal plus an edit of the verifier is refused" 1 "bin/chain-verify.py"
files $MARK
gate "the marker alone (no removal of KR-CUTOVER) is refused" 1 "known-red.json"
files $KRF
gate "the removal alone (no marker) is not a marker pull request: the known-red list is not this gate's business" 0 ""
# ---- the known-red change is exactly one entry ----
cp "$work/head/$KRF" "$work/keep.json"
python3 - "$work/head/$KRF" "$work/base/$KRF" <<'PY'
import json, sys
h, b = sys.argv[1:3]
d = json.load(open(h)); d["entries"] = []            # KR-OTHER removed too
json.dump(d, open(h, "w"))
PY
files $MARK $KRF
gate "the removal of KR-CUTOVER and of another entry is refused" 1 "KR-OTHER"
cp "$work/base/$KRF" "$work/head/$KRF"
gate "a known-red.json that still holds KR-CUTOVER is refused" 1 "KR-CUTOVER"
python3 - "$work/head/$KRF" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p)); d["entries"] = [e for e in d["entries"] if e["id"] != "KR-CUTOVER"]
d["entries"][0]["reason"] = "reworded"; json.dump(d, open(p, "w"))
PY
gate "the removal with another entry edited is refused" 1 "KR-OTHER"
python3 - "$work/head/$KRF" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p)); d["entries"][0]["reason"] = "r2"; d["entries"].append({"id": "KR-NEW", "suite": "s", "case": "c", "reason": "r", "green_by": "g"}); json.dump(d, open(p, "w"))
PY
gate "the removal with a new entry added is refused" 1 "KR-NEW"
cp "$work/keep.json" "$work/head/$KRF"
# ---- the whole document, and the file names exactly as the API gave them ----
python3 - "$work/head/$KRF" "$work/keep.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[2])); d["_note"] = "edited"; json.dump(d, open(sys.argv[1], "w"))
PY
files $MARK $KRF; gate "the removal plus an edited _note is refused" 1 "_note"
python3 - "$work/head/$KRF" "$work/keep.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[2])); d["extra_field"] = 1; json.dump(d, open(sys.argv[1], "w"))
PY
gate "the removal plus a new top-level field is refused" 1 "extra_field"
cp "$work/keep.json" "$work/head/$KRF"
files "$MARK" "$KRF" " "; gate "a file whose name is one space is refused" 1 " "
files "$MARK " "$MARK" "$KRF"; gate "a space-padded marker path is a different file and is refused" 1 "$MARK "
files "$MARK" "$KRF" "a
b"; gate "a file name with a newline in it is refused as an extra file" 1 "a"
printf '%s\n%s\n' ".github/policy/rc-proof.json" '"test-evidence/known-red.json"' > "$work/files.txt"
gate "a file list line that is not a JSON string is refused" 1 "not a JSON string"
files $MARK $KRF
# The cases of the run the marker names, its artifacts, the verifier call and which copy of the verifier runs were deleted on Nov 23: the one tag
# grammar admits no rc tag since release candidates as rc tags were removed, so read_marker refuses every marker before any of
# those checks is reached; what is left here is judged before the marker is read, or is the marker's own refusal.
printf '{not json' > "$work/head/$MARK"; files $MARK $KRF
gate "an unreadable marker is refused" 1 "marker"
rungood "$work/run.json" "$HEADSHA"
files; : > "$work/files.txt"
gate "an empty file list (the API gave nothing) is refused, never read as 'no marker'" 1 "file list"

echo "pass=$pass fail=$failn"
[ "$failn" = 0 ]
