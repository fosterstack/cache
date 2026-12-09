#!/usr/bin/env bash
# proves: REQ-REL-009-AC5, REQ-REL-009-AC8, REQ-REL-009-AC13, REQ-REL-018-AC8, REQ-REL-018-AC14
# bin/tag-sign.py: the two offline halves of signing a patch tag with the one release KMS key (the signing job of
# release.yml,
# the hotfix start of REQ-REL-018). bin/tag-sign-prepare.sh TAG COMMIT runs `prepare` (its time is the clock's, its
# notes are
# 'Patch release TAG'), then the KMS call (one line of the workflow step), then `assemble`.
# No AWS, no network: the KMS call is stood in for here by `openssl pkeyutl` with a fixture RSA key made at test time
# (RSASSA-PKCS1-v1_5 over the 32-byte sha256 digest, as KMS signs a DIGEST with RSASSA_PKCS1_V1_5_SHA_256). The oracle
# is git itself: the assembled tag is verified with `git verify-tag` against a one-line
# allowed-signers file, the check a verifier makes.
#
# THE CLI THIS TEST ASSUMES (bin/tag-sign.py; the one file this test needs the implementation to add; TAG_SIGN=path overrides the script):
#   tag-sign.py prepare  --tag vX.Y.Z --commit SHA40 --notes FILE --tagger 'Name <email>' --time EPOCH --object OUT --digest OUT
#       writes the annotated tag object WITHOUT a signature (what `git cat-file tag` prints minus the signature: object, type commit, tag, tagger
#       `NAME <EMAIL> EPOCH +0000`, a blank line, the notes file's bytes verbatim as the message) to --object, and to --digest the lowercase hex
#       sha256 of the OpenSSH SSHSIG signed-data blob (namespace git) over that object, one line: the digest the KMS key signs. Only a patch tag
#       vX.Y.Z with Z >= 1 is accepted (the release key signs no other tag); anything else exits non-zero and writes nothing.
#   tag-sign.py assemble --object FILE --signature FILE --signer-file FILE --out OUT
#       --signature is the raw RSA signature bytes (what kms-sign writes as --out); --signer-file is a one-line allowed-signers file
#       (.github/policy/release_tag_signer: `PRINCIPAL ssh-rsa KEY`) whose key goes into the signature block. Writes to --out the --object bytes
#       followed by one `-----BEGIN SSH SIGNATURE-----` block (sig algorithm rsa-sha2-256, namespace git): the signed tag object, ready for
#       `git hash-object -t tag -w`. No ssh-rsa key in the file, or an empty signature: exit non-zero, nothing written.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
TS="${TAG_SIGN:-$root/bin/tag-sign.py}"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
pass=0 failn=0
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
for t in git ssh-keygen openssl python3; do command -v "$t" > /dev/null || { echo "FAIL $t is required"; exit 1; }; done
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
# ---- fixtures: an RSA key (the stand-in for the KMS key), another RSA key, a repo with one commit, notes as decide generates them ----
for k in kms other; do ssh-keygen -q -t rsa -b 3072 -N "" -C "$k" -f "$W/$k"; done
cp "$W/kms" "$W/kms.pem"; ssh-keygen -q -p -m PEM -N "" -f "$W/kms.pem" > /dev/null
printf 'release@fosterstack ssh-rsa %s\n' "$(cut -d' ' -f2 "$W/kms.pub")" > "$W/signer"
printf 'release@fosterstack ssh-rsa %s\n' "$(cut -d' ' -f2 "$W/other.pub")" > "$W/signer-other"
git init -q "$W/repo"; git -C "$W/repo" commit -q --allow-empty -m c; SHA=$(git -C "$W/repo" rev-parse HEAD)
NOTES_TXT=$'Patch release v0.3.1\n\n### Fixes\n- none (dependency or VEX maintenance only)\n\n### VEX\n- no change\n'
printf '%s' "$NOTES_TXT" > "$W/notes.md"
TAGGER='fosterstack release <release@users.noreply.github.com>'
prep() { python3 "$TS" prepare --tag "${1:-v0.3.1}" --commit "${2:-$SHA}" --notes "${3:-$W/notes.md}" --tagger "${4:-$TAGGER}" --time "${5:-1700000000}" \
           --object "${6:-$W/obj}" --digest "${7:-$W/digest}"; }
kms_sign() { # KMS stand-in: sign the hex digest file $1 as KMS does a DIGEST message, write the raw signature to $2
  python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(open(sys.argv[1]).read().strip()))' "$1" > "$W/digest.bin"
  openssl pkeyutl -sign -inkey "$W/kms.pem" -pkeyopt digest:sha256 -in "$W/digest.bin" -out "$2" 2> /dev/null; }
verify() { # verify OBJFILE SIGNERFILE : put the tag object into the repo and run git verify-tag; sets VOUT
  local id; id=$(git -C "$W/repo" hash-object -t tag -w "$1") || return 1
  git -C "$W/repo" update-ref refs/tags/v0.3.1 "$id"
  VOUT=$(LC_ALL=C git -C "$W/repo" -c gpg.ssh.allowedSignersFile="$2" verify-tag v0.3.1 2>&1) || return 1; }
if [ -f "$TS" ]; then ok "bin/tag-sign.py exists"
else bad "bin/tag-sign.py does not exist (the sign-tag job's offline half): none of the cases below can run"; echo "pass=$pass fail=$failn"; exit 1; fi
# ---- prepare ----
rm -f "$W/obj" "$W/digest"; rc=0; prep > "$W/prep.out" 2>&1 || rc=$?
if [ "$rc" = 0 ] && [ -s "$W/obj" ] && [ -s "$W/digest" ]; then ok "prepare writes the tag object and the digest"; else bad "prepare exit $rc: $(head -c 200 "$W/prep.out" 2> /dev/null)"; fi
python3 - "$W/obj" "$SHA" "$TAGGER" "$NOTES_TXT" <<'PY' && ok "the tag object is the four header lines, a blank line and the notes verbatim, with no signature" || bad "the tag object is not header + notes: $(head -c 300 "$W/obj" 2> /dev/null | tr '\n' '|')"
import sys
got = open(sys.argv[1], "rb").read()
want = "object %s\ntype commit\ntag v0.3.1\ntagger %s 1700000000 +0000\n\n%s" % tuple(sys.argv[2:5])
assert got == want.encode(), got
PY
git -C "$W/repo" mktag < "$W/obj" > /dev/null 2> "$W/mktag.err" && ok "git mktag accepts the prepared tag object (a well-formed tag of the commit)" || bad "git mktag refuses it: $(cat "$W/mktag.err")"
grep -Eqx '[0-9a-f]{64}' "$W/digest" && [ "$(wc -l < "$W/digest")" = 1 ] && ok "the digest file is one line of 64 lowercase hex characters" || bad "the digest file is not one sha256 hex line: $(head -c 100 "$W/digest")"
python3 - "$W/obj" "$W/digest" <<'PY' && ok "the digest is the sha256 of the SSHSIG signed-data blob (namespace git, reserved empty) over the object, for the hash algorithm the blob names" || bad "the digest is not sha256 of an SSHSIG signed-data blob over the object"
import hashlib, struct, sys
obj, want = open(sys.argv[1], "rb").read(), open(sys.argv[2]).read().strip()
s = lambda b: struct.pack(">I", len(b)) + b
cands = set()
for alg in ("sha256", "sha512"):
    blob = b"SSHSIG" + s(b"git") + s(b"") + s(alg.encode()) + s(hashlib.new(alg, obj).digest())
    cands.add(hashlib.sha256(blob).hexdigest())
assert want in cands, (want, cands)
PY
cp "$W/obj" "$W/obj1"; cp "$W/digest" "$W/digest1"; prep > /dev/null 2>&1 || true
cmp -s "$W/obj" "$W/obj1" && cmp -s "$W/digest" "$W/digest1" && ok "prepare is deterministic: the same inputs give the same object and digest" || bad "prepare differs between two runs"
rc=0; prep v0.3.1 "$SHA" "$W/notes.md" "$TAGGER" 1700000000 "$W/nest/a/obj" "$W/nest/b/digest" > "$W/nest.out" 2>&1 || rc=$?
{ [ "$rc" = 0 ] && cmp -s "$W/nest/a/obj" "$W/obj" && cmp -s "$W/nest/b/digest" "$W/digest"; } && ok "prepare creates the parent directory of --object and --digest when it does not exist (the workflow step runs no mkdir)" || bad "prepare into a not-yet-existing directory -> exit $rc: $(head -c 200 "$W/nest.out")"
printf '%s' "${NOTES_TXT/no change/other}" > "$W/notes2.md"
other=$(git -C "$W/repo" commit-tree -m x "$(git -C "$W/repo" rev-parse 'HEAD^{tree}')")
for v in "tag:v0.3.2" "commit:$other" "notes:$W/notes2.md" "tagger:fosterstack release <x@users.noreply.github.com>" "time:1700000001"; do
  k=${v%%:*}; val=${v#*:}; rm -f "$W/obj2" "$W/digest2"
  case "$k" in
    tag) prep "$val" "" "" "" "" "$W/obj2" "$W/digest2" ;; commit) prep v0.3.1 "$val" "" "" "" "$W/obj2" "$W/digest2" ;;
    notes) prep v0.3.1 "" "$val" "" "" "$W/obj2" "$W/digest2" ;; tagger) prep v0.3.1 "" "" "$val" "" "$W/obj2" "$W/digest2" ;;
    time) prep v0.3.1 "" "" "" "$val" "$W/obj2" "$W/digest2" ;;
  esac > /dev/null 2>&1 || true
  [ -s "$W/digest2" ] && ! cmp -s "$W/digest2" "$W/digest" && ok "the digest changes with the $k" || bad "the digest does not change with the $k"
done
# refusals: the release key signs patch tags only
for t in v0.3.0 v0.3.1-rc1 v1.0.0 v0.3 main "v0.3.1 " v0.3.01; do
  rm -f "$W/o3" "$W/d3"; rc=0; prep "$t" "" "" "" "" "$W/o3" "$W/d3" > /dev/null 2>&1 || rc=$?
  [ "$rc" != 0 ] && [ ! -e "$W/o3" ] && [ ! -e "$W/d3" ] && ok "prepare refuses the tag name '$t' (not vX.Y.Z with Z >= 1) and writes nothing" || bad "prepare accepted '$t' (exit $rc)"
done
rm -f "$W/o3" "$W/d3"; rc=0; prep v0.3.1 abc123 "" "" "" "$W/o3" "$W/d3" > /dev/null 2>&1 || rc=$?
[ "$rc" != 0 ] && [ ! -e "$W/o3" ] && ok "prepare refuses a commit that is not 40 hex characters" || bad "prepare accepted a short commit (exit $rc)"
# notes that do not end in a newline: the signature block would follow on the last notes line and git cannot find it ("no signature found"), so prepare refuses them (an empty file too) and writes nothing
printf '%s' "${NOTES_TXT%$'\n'}" > "$W/notes-nonl.md"; : > "$W/notes-empty.md"; printf 'one line, no newline' > "$W/notes-one.md"
for n in notes-nonl notes-empty notes-one; do
  rm -f "$W/o5" "$W/d5"; rc=0; prep v0.3.1 "" "$W/$n.md" "" "" "$W/o5" "$W/d5" > "$W/p5.out" 2>&1 || rc=$?
  [ "$rc" != 0 ] && [ ! -e "$W/o5" ] && [ ! -e "$W/d5" ] && grep -qi 'notes' "$W/p5.out" && grep -qi 'newline' "$W/p5.out" && ok "prepare refuses the notes file '$n' (no final newline), naming the notes and the final newline, and writes neither the object nor the digest" || bad "prepare with '$n' -> exit $rc, object $([ -e "$W/o5" ] && echo written || echo none), digest $([ -e "$W/d5" ] && echo written || echo none): $(head -c 200 "$W/p5.out")"
done
# ---- assemble and the oracle: git verify-tag ----
kms_sign "$W/digest" "$W/sig"
rc=0; rm -f "$W/signed"; python3 "$TS" assemble --object "$W/obj" --signature "$W/sig" --signer-file "$W/signer" --out "$W/signed" > "$W/asm.out" 2>&1 || rc=$?
[ "$rc" = 0 ] && [ -s "$W/signed" ] && ok "assemble writes the signed tag object" || bad "assemble exit $rc: $(head -c 200 "$W/asm.out" 2> /dev/null)"
if verify "$W/signed" "$W/signer"; then ok "git verify-tag accepts the assembled tag against the one-line allowed-signers file ($(sed -n 's/.*Good/Good/p' <<< "$VOUT" | head -1 | cut -c1-70))"
else bad "git verify-tag refuses the assembled tag: $VOUT"; fi
grep -q 'with RSA key' <<< "${VOUT:-}" && ok "the signer is the RSA key" || bad "the verified signer is not an RSA key: ${VOUT:-}"
python3 - "$W/obj" "$W/signed" <<'PY' && ok "the signed object is the prepared object followed by exactly one SSH SIGNATURE block, last" || bad "the signed object is not object + one SSH SIGNATURE block"
import base64, re, sys
obj, signed = open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read()
assert signed.startswith(obj)
tail = signed[len(obj):].decode()
m = re.fullmatch(r"-----BEGIN SSH SIGNATURE-----\n([A-Za-z0-9+/=\n]+)\n-----END SSH SIGNATURE-----\n", tail)
assert m, tail[:80]
assert signed.count(b"-----BEGIN ") == 1
PY
python3 - "$W/signed" <<'PY' && ok "the signature blob is SSHSIG version 1, namespace git, and the algorithm is rsa-sha2-256 (the KMS key signs RSASSA-PKCS1-v1_5 SHA-256)" || bad "the signature blob is not SSHSIG/git/rsa-sha2-256"
import base64, re, struct, sys
t = open(sys.argv[1], "rb").read().decode()
b = base64.b64decode("".join(re.search(r"-----BEGIN SSH SIGNATURE-----\n(.*)\n-----END SSH SIGNATURE-----", t, re.S).group(1).split()))
assert b[:6] == b"SSHSIG" and struct.unpack(">I", b[6:10])[0] == 1
def rd(o):
    n = struct.unpack(">I", b[o:o + 4])[0]; return b[o + 4:o + 4 + n], o + 4 + n
pk, o = rd(10); ns, o = rd(o); rs, o = rd(o); ha, o = rd(o); sg, o = rd(o)
assert ns == b"git" and rs == b"", (ns, rs)
assert ha in (b"sha256", b"sha512"), ha
n = struct.unpack(">I", sg[:4])[0]
assert sg[4:4 + n] == b"rsa-sha2-256", sg[4:4 + n]
n2 = struct.unpack(">I", pk[:4])[0]
assert pk[4:4 + n2] == b"ssh-rsa"
PY
# the binding: a changed message, another key, another signer file
sed 's/dependency or VEX maintenance only/changed after signing/' "$W/signed" > "$W/tampered"
verify "$W/tampered" "$W/signer" && bad "git verify-tag accepts a tag whose notes changed after signing" || ok "a tag whose notes changed after signing does not verify"
verify "$W/signed" "$W/signer-other" && bad "git verify-tag accepts the signature under another key" || ok "the signature does not verify under another RSA key"
rc=0; python3 "$TS" assemble --object "$W/obj" --signature "$W/sig" --signer-file "$W/signer-other" --out "$W/signed-other" > /dev/null 2>&1 || rc=$?
if [ "$rc" = 0 ]; then verify "$W/signed-other" "$W/signer-other" && bad "a signature made by one key verifies under another's key block" || ok "a signature assembled with another key's block does not verify"; else ok "assemble refuses a signature that does not match the key (exit $rc)"; fi
# git itself, on notes of other shapes that end in a newline (one line; a blank line last): each prepared, signed and assembled tag verifies
for n in $'one line\n' $'first\n\nlast paragraph\n\n'; do
  printf '%s' "$n" > "$W/notes-e.md"; rm -f "$W/oe" "$W/de" "$W/se" "$W/ge"
  if prep v0.3.1 "" "$W/notes-e.md" "" "" "$W/oe" "$W/de" > /dev/null 2>&1 && kms_sign "$W/de" "$W/se" && python3 "$TS" assemble --object "$W/oe" --signature "$W/se" --signer-file "$W/signer" --out "$W/ge" > /dev/null 2>&1 && verify "$W/ge" "$W/signer"
  then ok "git verify-tag accepts a tag whose notes end in a newline ($(printf '%s' "$n" | head -c 12 | tr '\n' '|'))"
  else bad "a tag with newline-terminated notes ($(printf '%s' "$n" | head -c 12 | tr '\n' '|')) does not prepare, assemble and verify: ${VOUT:-}"; fi
done
# unterminated notes never reach assemble: there is no object to hand it, and the prepared file of an earlier run is not reused
rm -f "$W/oe" "$W/de"; rc=0; prep v0.3.1 "" "$W/notes-nonl.md" "" "" "$W/oe" "$W/de" > /dev/null 2>&1 || rc=$?
{ [ "$rc" != 0 ] && [ ! -e "$W/oe" ]; } && ok "unterminated notes give no object for assemble (prepare exits $rc with nothing written)" || bad "unterminated notes: prepare exit $rc, object $([ -e "$W/oe" ] && echo written || echo none)"
# assemble refusals
printf 'release@fosterstack ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA==\n' > "$W/signer-ed"; : > "$W/empty"
for c in "signer-ed:sig" "signer:empty" "nosuch:sig" "signer:nosuch"; do
  rm -f "$W/o4"; rc=0
  python3 "$TS" assemble --object "$W/obj" --signature "$W/${c#*:}" --signer-file "$W/${c%%:*}" --out "$W/o4" > /dev/null 2>&1 || rc=$?
  [ "$rc" != 0 ] && [ ! -e "$W/o4" ] && ok "assemble refuses (signer file $(echo "${c%%:*}"), signature $(echo "${c#*:}")) and writes nothing" || bad "assemble accepted signer=${c%%:*} signature=${c#*:} (exit $rc)"
done
# ---- the notes are read back from the signed tag (REQ-REL-009-AC8; R4): patch-decide tag-notes ----
verify "$W/signed" "$W/signer" > /dev/null 2>&1 || true
git -C "$W/repo" cat-file tag v0.3.1 > "$W/raw"
rc=0; python3 "$root/bin/patch-decide.py" tag-notes < "$W/raw" > "$W/n1.out" 2> "$W/n1.err" || rc=$?
{ [ "$rc" = 0 ] && [ "$(cat "$W/n1.out")" = "${NOTES_TXT%$'\n'}" ]; } && ok "patch-decide tag-notes reads the notes of the KMS-signed generated tag (heading, fixes, VEX), the signature dropped" || bad "patch-decide tag-notes -> exit $rc: $(head -c 200 "$W/n1.err") out: $(head -c 100 "$W/n1.out")"
sed 's/^tagger .*/tagger Someone <s@example.com> 1700000000 +0000/' "$W/raw" > "$W/raw-other"
rc=0; python3 "$root/bin/patch-decide.py" tag-notes < "$W/raw-other" > "$W/n3.out" 2> /dev/null || rc=$?
{ [ "$rc" = 1 ] && [ ! -s "$W/n3.out" ]; } && ok "patch-decide tag-notes: the same tag under another tagger carries no notes (exit 1)" || bad "patch-decide tag-notes with another tagger -> exit $rc"
# a refused form in the notes is refused (exit 2, the line named) even though the tag is genuinely signed: the notes are checked when they are read
printf '%s' "${NOTES_TXT/no change/-----BEGIN x}" > "$W/notes-bad.md"
prep v0.3.1 "" "$W/notes-bad.md" "" "" "$W/obj-bad" "$W/digest-bad" > /dev/null 2>&1 || true
if [ -s "$W/obj-bad" ]; then
  kms_sign "$W/digest-bad" "$W/sig-bad"; python3 "$TS" assemble --object "$W/obj-bad" --signature "$W/sig-bad" --signer-file "$W/signer" --out "$W/signed-bad" > /dev/null 2>&1 || true
  id=$(git -C "$W/repo" hash-object -t tag -w "$W/signed-bad" 2> /dev/null || echo none)
  if [ "$id" != none ]; then
    git -C "$W/repo" cat-file tag "$id" > "$W/raw-bad"; rc=0; python3 "$root/bin/patch-decide.py" tag-notes < "$W/raw-bad" > /dev/null 2> "$W/n5.err" || rc=$?
    { [ "$rc" = 2 ] && grep -q 'tag message:' "$W/n5.err"; } && ok "patch-decide tag-notes refuses a '-----BEGIN ' in the notes of a signed generated tag (exit 2, the line named)" || bad "tag-notes on a notes line holding BEGIN -> exit $rc: $(head -c 150 "$W/n5.err")"
  else bad "the tag with a BEGIN line in its notes could not be stored"; fi
else bad "prepare wrote no object for the notes holding a BEGIN line (the notes are decide's to check, not prepare's)"; fi
# the notes' free-text lines as patch-decide prints them: a hand-made generated tag (the release tagger, an SSH signature
# block) around the given notes, read back by `patch-decide.py tag-notes`
pd_notes() { # NOTES (after the heading line) -> exit code in $pd_rc, stdout in $pd_out, stderr in $pd_err
  printf 'object %s\ntype commit\ntag v0.3.1\n' "$(printf '%040d' 0)" > "$W/pd.raw"
  printf 'tagger fosterstack release <release@users.noreply.github.com> 1 +0000\n\n' >> "$W/pd.raw"
  printf 'Patch release v0.3.1\n%s' "$1" >> "$W/pd.raw"
  printf -- '-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n' >> "$W/pd.raw"
  pd_rc=0; python3 "$root/bin/patch-decide.py" tag-notes < "$W/pd.raw" > "$W/pd.out" 2> "$W/pd.err" || pd_rc=$?
  pd_out=$(cat "$W/pd.out"; echo x); pd_out=${pd_out%x}; pd_err=$(cat "$W/pd.err")
}
pd_notes $'- fixed a plain bug\n'
{ [ "$pd_rc" = 0 ] && [ "$pd_out" = $'Patch release v0.3.1\n- fixed a plain bug\n' ]; } \
  && ok "patch-decide tag-notes prints a free-text line without the marker unchanged" \
  || bad "tag-notes on a plain line -> exit $pd_rc: $pd_out $pd_err"
pd_notes $'- fixed a Gemini bug\n'
{ [ "$pd_rc" = 0 ] && [ "$pd_out" = $'Patch release v0.3.1\n- fixed a \\(redacted\\) bug\n' ]; } \
  && ok "patch-decide tag-notes escapes every punctuation mark of a line that holds the marker (the bullet stays one)" \
  || bad "tag-notes on a line naming a model -> exit $pd_rc: $pd_out $pd_err"
pd_notes $'plain text\n\nGemini says so.\n'
{ [ "$pd_rc" = 0 ] && [ "$pd_out" = $'Patch release v0.3.1\nplain text\n\n\\(redacted\\) says so\\.\n' ]; } \
  && ok "patch-decide tag-notes escapes a marker line after a blank line (it starts a block)" \
  || bad "tag-notes on a marker line after a blank line -> exit $pd_rc: $pd_out $pd_err"
pd_notes $'### Fixes\nGemini says so.\n'
{ [ "$pd_rc" = 0 ] && [ "$pd_out" = $'Patch release v0.3.1\n### Fixes\n\\(redacted\\) says so\\.\n' ]; } \
  && ok "patch-decide tag-notes escapes a marker line right after a heading" \
  || bad "tag-notes on a marker line after a heading -> exit $pd_rc: $pd_out $pd_err"
pd_notes $'plain text\nGemini says so.\n'
{ [ "$pd_rc" = 2 ] && [ -z "$pd_out" ] && grep -q 'tag message:3: .*continues the line above' <<< "$pd_err"; } \
  && ok "patch-decide tag-notes refuses a marker line that continues the line above it (exit 2, the line named, no notes)" \
  || bad "tag-notes on a continued marker line -> exit $pd_rc: $pd_out $pd_err"
pd_notes $'- Claude fixed it\n- Gemini fixed it\n'
{ [ "$pd_rc" = 2 ] && [ -z "$pd_out" ] && grep -q 'two entries publish the same line' <<< "$pd_err"; } \
  && ok "patch-decide tag-notes refuses two bullets that publish one line once cleaned (exit 2)" \
  || bad "tag-notes on two bullets publishing one line -> exit $pd_rc: $pd_out $pd_err"
pd_notes $'### Fixes\n- a\n### VEX\n- a\n'
{ [ "$pd_rc" = 2 ] && grep -q 'two entries publish the same line' <<< "$pd_err"; } \
  && ok "patch-decide tag-notes: a '### ' heading does not start a new release block (the same bullet under two is refused)" \
  || bad "tag-notes on one bullet under two ### headings -> exit $pd_rc: $pd_out $pd_err"
# ---- bin/tag-sign-prepare.sh TAG COMMIT: the first step of the signing job, in a scratch tree as the job lays it out
# ----
# The time is the clock's (read back from the object, between the two reads of `date`), the notes are 'Patch release
# TAG',
# the tagger the fixed release identity; only a patch tag vX.Y.Z (Z >= 1) and a 40-hex commit are accepted, and nothing
# is
# written otherwise.
S="$W/job"; mkdir -p "$S/bin"
cp "$TS" "$S/bin/tag-sign.py"; cp "$root/bin/tag-sign-prepare.sh" "$root/bin/patch-decide.py" "$S/bin/"
t0=$(date -u +%s)
rc=0; (cd "$S" && env -u GITHUB_SHA bash bin/tag-sign-prepare.sh v0.3.1 "$SHA") > "$W/job-prep.out" 2>&1 || rc=$?
t1=$(date -u +%s)
when=$(sed -n 's/^tagger .* \([0-9]*\) +0000$/\1/p' "$S/tag-work/tag.object" 2> /dev/null || true)
printf 'Patch release v0.3.1\n' > "$W/job-notes.md"
prep v0.3.1 "$SHA" "$W/job-notes.md" "$TAGGER" "${when:-0}" "$W/ref.obj" "$W/ref.digest" > /dev/null 2>&1 || true
if [ "$rc" = 0 ] && [ -n "$when" ] && [ "$when" -ge "$t0" ] && [ "$when" -le "$t1" ] \
  && cmp -s "$S/tag-work/tag.object" "$W/ref.obj" && cmp -s "$S/tag-work/tag.digest" "$W/ref.digest"; then
  ok "bin/tag-sign-prepare.sh TAG COMMIT makes the object and the digest (clock time, 'Patch release TAG')"
else
  bad "prepare.sh v0.3.1 COMMIT -> exit $rc, time '${when:-none}' not in [$t0,$t1] or differs"
fi
if [ ! -e "$S/tag-request" ]; then ok "bin/tag-sign-prepare.sh needs and makes no tag-request directory"
else bad "bin/tag-sign-prepare.sh made a tag-request directory"; fi
# ---- REQ-REL-009-AC13: the notes are 'Patch release TAG' and the CHANGELOG.md entry of TAG, no other version's ----
notes_case() { # NAME CHANGELOG-TEXT-or-"-" EXPECTED-NOTES
  rm -rf "$S/tag-work" "$S/CHANGELOG.md"; [ "$2" = - ] || printf '%s' "$2" > "$S/CHANGELOG.md"
  rc=0; (cd "$S" && bash bin/tag-sign-prepare.sh v0.3.1 "$SHA") > "$W/nc.out" 2>&1 || rc=$?
  if [ "$rc" = 0 ] && [ "$(cat "$S/tag-work/notes.md"; echo x)" = "$3x" ] \
    && grep -qxF 'Patch release v0.3.1' "$S/tag-work/tag.object"; then ok "notes.md $1"
  else bad "notes.md $1 -> exit $rc, got: $(head -c 200 "$S/tag-work/notes.md" 2> /dev/null)"; fi
}
notes_case "holds the heading and the entry of v0.3.1 only, the entry's own heading not repeated" \
  $'# Changelog\n## v0.3.2\n- later\n## v0.3.1\n- fixed a\n- fixed b\n## v0.3.0\n- first\n' \
  $'Patch release v0.3.1\n- fixed a\n- fixed b\n'
notes_case "is the heading only when the changelog has an entry of another version only" \
  $'# Changelog\n\n## v0.3.2\n\n- later\n' $'Patch release v0.3.1\n'
notes_case "is the heading only without a CHANGELOG.md" - $'Patch release v0.3.1\n'
notes_case "takes the last entry of the file, with no heading after it" \
  $'## v0.3.0\n\n- first\n\n## v0.3.1\n- last one\n' $'Patch release v0.3.1\n- last one\n'
notes_case "keeps a non-ASCII arrow in the entry" $'## v0.3.1\n- a \u2192 b\n' $'Patch release v0.3.1\n- a \u2192 b\n'
notes_case "holds a Fixes and VEX entry with one '- none' as it is" \
  $'## v0.3.1\n### Fixes\n- fixed a\n### VEX\n- none\n' $'Patch release v0.3.1\n### Fixes\n- fixed a\n### VEX\n- none\n'
notes_case "prints one entry only, so the same bullet under another version's heading is never a repetition" \
  $'## v0.3.1\n- same\n## v0.3.0\n- same\n' $'Patch release v0.3.1\n- same\n'
# an entry the notes reader refuses (an HTML entity; two bullets of one block publishing one line) stops the release
refused_case() { # NAME CHANGELOG-TEXT
  rm -rf "$S/tag-work"; printf '%s' "$2" > "$S/CHANGELOG.md"; rc=0
  (cd "$S" && bash bin/tag-sign-prepare.sh v0.3.1 "$SHA") > "$W/rf.out" 2>&1 || rc=$?
  if [ "$rc" != 0 ] && grep -q 'CHANGELOG.md' "$W/rf.out"; then
    ok "bin/tag-sign-prepare.sh $1"
  else bad "bin/tag-sign-prepare.sh $1 -> exit $rc: $(head -c 200 "$W/rf.out")"; fi
}
refused_case "stops on an entry with an HTML entity, naming CHANGELOG.md" $'## v0.3.1\n- fix &amp; more\n'
refused_case "stops on an entry listing '- none' under both headings, naming CHANGELOG.md" \
  $'## v0.3.1\n### Fixes\n- none\n### VEX\n- none\n'
# the entry reaches the tag object's body
rm -rf "$S/tag-work"; printf '## v0.3.1\n- body line\n' > "$S/CHANGELOG.md"
(cd "$S" && bash bin/tag-sign-prepare.sh v0.3.1 "$SHA") > /dev/null 2>&1 || true
grep -qxF -- '- body line' "$S/tag-work/tag.object" 2> /dev/null \
  && ok "the CHANGELOG entry is in the body of tag.object" \
  || bad "the CHANGELOG entry of v0.3.1 is not in tag.object"
rm -f "$S/CHANGELOG.md"
for args in "v0.3.0 $SHA" "0.3.1 $SHA" "v0.3 $SHA" "v0.3.1-rc1 $SHA" "v0.3.1 ${SHA:0:12}" "v0.3.1" "" \
  "v0.3.1 $SHA extra"; do
  rm -rf "$S/tag-work"; rc=0
  # shellcheck disable=SC2086 # the words are plain names without spaces
  (cd "$S" && bash bin/tag-sign-prepare.sh $args) > "$W/job-bad.out" 2>&1 || rc=$?
  if [ "$rc" != 0 ] && [ ! -e "$S/tag-work/tag.object" ] && [ ! -e "$S/tag-work/tag.digest" ]; then
    ok "bin/tag-sign-prepare.sh '${args:0:20}...' is refused and writes nothing"
  else bad "bin/tag-sign-prepare.sh '$args' -> exit $rc, object $(ls "$S/tag-work" 2> /dev/null | tr '\n' ' ')"; fi
done
# ---- REQ-REL-018-AC14: the real release_tag_signer is the signed manifest's key, on one line, under a CI identity ----
# The files are the repository's own: .github/policy/release-key-manifest.json (the offline root's signature covers it, checked by bin/chain-verify.py's check_manifest), release_tag_signer.
# The ssh-rsa line is derived from the manifest's public_key and the file must be exactly `release@fosterstack-ci ssh-rsa KEY` and a newline. Two copies prove the comparison can fail.
cat > "$W/ac14.py" <<'PY'
import importlib.util, json, os, re, subprocess, sys, tempfile
root, work = sys.argv[1:3]
policy = os.path.join(root, ".github/policy")
PRINCIPAL = "release@fosterstack-ci"
spec = importlib.util.spec_from_file_location("chain_verify", os.path.join(root, "bin/chain-verify.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.check_manifest(policy, window=False)                  # the manifest is the one the offline root key signed (it raises, or exits, if not)
manifest = json.load(open(os.path.join(policy, "release-key-manifest.json")))
pem = os.path.join(work, "manifest-key.pem")
open(pem, "w").write(manifest["public_key"])
derived = subprocess.run(["ssh-keygen", "-i", "-m", "PKCS8", "-f", pem], capture_output=True, text=True, check=True).stdout.strip()
parts = derived.split(" ")
assert len(parts) == 2 and parts[0] == "ssh-rsa", derived
key = parts[1]
def problems(path):
    """why a signer file is not the line of the manifest's key under the CI identity (empty list: it is)"""
    raw = open(path, "rb").read()
    out = []
    if not raw.endswith(b"\n") or raw.count(b"\n") != 1:
        out.append("not exactly one line ending in a newline")
    f = raw.decode("utf-8", "replace").rstrip("\n").split(" ")
    if len(f) != 3:
        out.append("not exactly the three fields PRINCIPAL ssh-rsa KEY (a comment or a missing field): %r" % f[:2])
        return out
    if not re.fullmatch(r"[a-z0-9][a-z0-9@._-]*", f[0]):
        out.append("the principal %r is not of the form [a-z0-9][a-z0-9@._-]*" % f[0])
    if f[0] != PRINCIPAL:
        out.append("the principal is %r, a CI identity %s is wanted, never a person's name or address" % (f[0], PRINCIPAL))
    if f[1] != "ssh-rsa":
        out.append("the key type is %r, not ssh-rsa" % f[1])
    if f[2] != key:
        out.append("the key is not the public key of the signed manifest")
    return out
real = os.path.join(policy, "release_tag_signer")
if not os.path.isfile(real):
    print("FAIL the file .github/policy/release_tag_signer does not exist"); sys.exit(1)
got = problems(real)
if got:
    print("FAIL .github/policy/release_tag_signer: " + "; ".join(got)); sys.exit(1)
# the comparison can fail: another RSA key, another principal, a comment, two lines
other = subprocess.run(["ssh-keygen", "-q", "-t", "rsa", "-b", "3072", "-N", "", "-f", os.path.join(work, "ac14-other")], capture_output=True, check=True)
other_key = open(os.path.join(work, "ac14-other.pub")).read().split(" ")[1]
for name, text, want in (
        ("another RSA key", "%s ssh-rsa %s\n" % (PRINCIPAL, other_key), "not the public key of the signed manifest"),
        ("another principal", "someone@example.com ssh-rsa %s\n" % key, "a CI identity"),
        ("a person's name as the principal", "jane.doe@example.com ssh-rsa %s\n" % key, "a CI identity"),
        ("a comment field", "%s ssh-rsa %s release key\n" % (PRINCIPAL, key), "three fields"),
        ("no trailing newline", "%s ssh-rsa %s" % (PRINCIPAL, key), "one line ending in a newline"),
        ("two lines", "%s ssh-rsa %s\n%s ssh-rsa %s\n" % (PRINCIPAL, key, PRINCIPAL, key), "one line ending in a newline")):
    cp = os.path.join(work, "ac14-copy")
    open(cp, "w").write(text)
    why = problems(cp)
    if not any(want in w for w in why):
        print("FAIL a copy with %s is not refused for %r: %s" % (name, want, why)); sys.exit(1)
print("ok")
PY
rc=0; python3 -I "$W/ac14.py" "$root" "$W" > "$W/ac14.out" 2>&1 || rc=$?
{ [ "$rc" = 0 ] && [ "$(cat "$W/ac14.out")" = ok ]; } && ok "AC14 .github/policy/release_tag_signer is one line 'release@fosterstack-ci ssh-rsa KEY' with exactly the key of the root-signed manifest (and the same comparison refuses another key, another principal, a comment, two lines)" || bad "AC14 release_tag_signer (exit $rc): $(head -c 400 "$W/ac14.out")"
echo "pass=$pass fail=$failn"
[ "$failn" = 0 ]
