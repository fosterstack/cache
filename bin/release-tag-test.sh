#!/usr/bin/env bash
# proves: REQ-REL-018-AC8, REQ-REL-018-AC13
# bin/release-tag.sh: the hotfix tag in the job that signs and publishes (the tag is made there, not in a request file).
#   release-tag.sh find TAG COMMIT   fetches TAG from origin; prints have=false when origin has none; when it has one,
# it must be an
#                                    annotated tag of COMMIT with that name, signed by the key in
# .github/policy/release_tag_signer,
#                                    and then prints have=true and leaves it as the local refs/tags/TAG; otherwise exit
# 1 and one
#                                    stderr line "release-tag: <what>"
#   release-tag.sh push TAG COMMIT   the local refs/tags/TAG must be such a tag too; pushes it to origin (with GH_TOKEN
# as an http
#                                    extraheader for https URLs only), or pushes nothing when origin holds the same tag
# already
# Every case uses a real bare origin (a folder, whose pre-receive hook logs each push and can refuse it) and ssh-signed
# tags; the
# https case puts a logging `git` first on PATH and an unreachable https origin, so nothing touches the network. Needs
# git,
# ssh-keygen.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/release-tag.sh"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_TERMINAL_PROMPT=0
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
pass=0 failn=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
real_git=$(command -v git)
TOKEN=ghs_testtoken1234567890

# rel: the release key (RSA, as the KMS key is); other: a key release_tag_signer does not list
ssh-keygen -q -t rsa -b 3072 -N '' -C rel -f "$work/rel"
ssh-keygen -q -t ed25519 -N '' -C other -f "$work/other"

# new_case NAME: bare origin with a logging hook, a seed with one commit holding release_tag_signer, pushed; a clone (no
# tags) of it.
# Sets R, COMMIT, O (the origin folder). The hook appends a line to $R/pushes for each push and refuses when $R/refuse
# exists.
new_case() {
  R="$work/$1"; O="$R/origin.git"; mkdir -p "$R"
  git init -q --bare -b main "$O"
  printf '#!/bin/sh\necho push >> "%s/pushes"\n[ ! -f "%s/refuse" ] || { echo "hook: refused" >&2; exit 1; }\n' \
    "$R" "$R" > "$O/hooks/pre-receive"
  chmod +x "$O/hooks/pre-receive"
  git init -q -b main "$R/seed"
  mkdir -p "$R/seed/.github/policy"
  printf 'release@fosterstack %s\n' "$(cut -d' ' -f1,2 "$work/rel.pub")" > "$R/seed/.github/policy/release_tag_signer"
  git -C "$R/seed" add -A; git -C "$R/seed" -c commit.gpgsign=false commit -q -m base
  echo more > "$R/seed/f.txt"; git -C "$R/seed" add -A; git -C "$R/seed" -c commit.gpgsign=false commit -q -m second
  git -C "$R/seed" remote add origin "$O"; git -C "$R/seed" push -q origin main; rm -f "$R/pushes"
  COMMIT=$(git -C "$R/seed" rev-parse HEAD)
  git clone -q --no-tags "$O" "$R/clone"
}
# sign REPO TAG [KEY [REV]]: annotated tag signed with KEY (default rel) on REV (default HEAD)
sign() {
  git -C "$1" -c gpg.format=ssh -c "user.signingkey=$work/${3:-rel}" tag -s -m "Patch release $2" "$2" "${4:-HEAD}"
}
# run SUBCOMMAND ARG...: release-tag.sh in the clone with GH_TOKEN set; rc, $R/out, $R/err; the push log starts empty
run() {
  rc=0; rm -f "$R/pushes"
  ( cd "$R/clone" \
    && GH_TOKEN="$TOKEN" PATH="${EXTRA_PATH:+$EXTRA_PATH:}$PATH" bash "$script" "$@" ) > "$R/out" 2> "$R/err" \
    || rc=$?
}
origin_ref() { git -C "$O" rev-parse -q --verify "refs/tags/$1" 2> /dev/null || true; }
pushes() { if [ -f "$R/pushes" ]; then wc -l < "$R/pushes"; else echo 0; fi; }
# one_line NAME: stderr is exactly one line and it starts "release-tag: "
one_line() {
  if [ "$(wc -l < "$R/err")" = 1 ] && [ "$(head -1 "$R/err" | cut -c1-13)" = 'release-tag: ' ]; then return 0; fi
  bad "$1: stderr is not the one line 'release-tag: ...': $(head -c 300 "$R/err")"; return 1
}
# find_refused NAME: exit 1, one line, no have=true, nothing pushed
find_refused() {
  if [ "$rc" != 1 ]; then bad "$1: exit $rc, wanted 1 (stdout: $(head -c 100 "$R/out"))"; return; fi
  one_line "$1" || return
  if grep -qF have=true "$R/out"; then bad "$1: printed have=true on a refusal"; return; fi
  if [ "$(pushes)" != 0 ]; then bad "$1: something was pushed"; return; fi
  ok "$1 -> refused: $(head -1 "$R/err")"
}
# push_refused NAME TAG: exit 1, one line, and origin holds no tag TAG that it did not hold before ($before)
push_refused() {
  if [ "$rc" != 1 ]; then bad "$1: exit $rc, wanted 1 (stderr: $(head -c 200 "$R/err"))"; return; fi
  one_line "$1" || return
  if [ "$(origin_ref "$2")" != "$before" ]; then bad "$1: origin's tag $2 changed"; return; fi
  if [ "$(pushes)" != 0 ]; then bad "$1: a push reached origin"; return; fi
  ok "$1 -> refused: $(head -1 "$R/err")"
}

# ---------------- find ----------------
new_case find-absent; run find v1.1.1 "$COMMIT"
if [ "$rc" = 0 ] && [ "$(cat "$R/out")" = have=false ] && [ ! -s "$R/err" ] \
  \
    && [ -z "$(git -C "$R/clone" tag -l)" ]
  then ok "find: origin has no such tag: exit 0, have=false, quiet, no local tag"
else bad "find absent: exit $rc, stdout '$(head -c 100 "$R/out")', stderr '$(head -c 200 "$R/err")'"; fi

new_case find-present
sign "$R/seed" v1.1.1
git -C "$R/seed" push -q origin refs/tags/v1.1.1
run find v1.1.1 "$COMMIT"
if [ "$rc" = 0 ] && [ "$(cat "$R/out")" = have=true ] \
  && [ "$(git -C "$R/clone" rev-parse refs/tags/v1.1.1)" = "$(origin_ref v1.1.1)" ]; then
  ok "find: origin has a signed annotated tag of the commit: exit 0, have=true, the local tag is origin's object"
else bad "find present: exit $rc, stdout '$(head -c 100 "$R/out")', stderr '$(head -c 200 "$R/err")'"; fi

new_case find-other-tag
sign "$R/seed" v1.1.2
git -C "$R/seed" push -q origin refs/tags/v1.1.2
run find v1.1.1 "$COMMIT"
if [ "$rc" = 0 ] \
  && [ "$(cat "$R/out")" = have=false ]
then ok "find: a tag of another name at origin is no tag of this name"
else bad "find other name: exit $rc, stdout '$(head -c 100 "$R/out")'"; fi

new_case find-light
git -C "$R/seed" tag v1.1.1
git -C "$R/seed" push -q origin refs/tags/v1.1.1
run find v1.1.1 "$COMMIT"
find_refused "find: a lightweight tag at origin"

new_case find-other-commit
sign "$R/seed" v1.1.1 rel HEAD~1
git -C "$R/seed" push -q origin refs/tags/v1.1.1
run find v1.1.1 "$COMMIT"
find_refused "find: an annotated tag that names another commit"

new_case find-name-inside; sign "$R/seed" v1.1.2; git -C "$R/seed" push -q origin refs/tags/v1.1.2:refs/tags/v1.1.1
run find v1.1.1 "$COMMIT"
find_refused "find: the tag object inside says v1.1.2 under the ref v1.1.1"

new_case find-unsigned; git -C "$R/seed" -c tag.gpgsign=false tag -a -m "Patch release v1.1.1" v1.1.1
git -C "$R/seed" push -q origin refs/tags/v1.1.1; run find v1.1.1 "$COMMIT"
find_refused "find: an annotated tag with no signature"

new_case find-other-key
sign "$R/seed" v1.1.1 other
git -C "$R/seed" push -q origin refs/tags/v1.1.1
run find v1.1.1 "$COMMIT"
find_refused "find: a tag signed by a key release_tag_signer does not list"

# the signer file is the clone's own (the checked-out commit), so a clone whose file lists another key refuses the
# release key's tag
new_case find-signer-file; sign "$R/seed" v1.1.1; git -C "$R/seed" push -q origin refs/tags/v1.1.1
printf 'release@fosterstack %s\n' "$(cut -d' ' -f1,2 "$work/other.pub")" > "$R/clone/.github/policy/release_tag_signer"
run find v1.1.1 "$COMMIT"
find_refused "find: the tag is checked against .github/policy/release_tag_signer of the clone"

# ---------------- push ----------------
new_case push-ok; sign "$R/clone" v1.1.1; before=""
run push v1.1.1 "$COMMIT"
if [ "$rc" = 0 ] \
  && [ "$(origin_ref v1.1.1)" = "$(git -C "$R/clone" rev-parse refs/tags/v1.1.1)" ] \
  && [ "$(pushes)" = 1 ]
then
  ok "push: a signed annotated tag of the commit reaches origin as the same object"
else bad "push ok: exit $rc, origin's tag '$(origin_ref v1.1.1)', pushes $(pushes), stderr '$(head -c 200 "$R/err")'"
fi
if [ "$(git -C "$R/clone" remote get-url origin)" = "$O" ]; then ok "push: the origin URL is untouched"
else bad "push: the origin URL changed to $(git -C "$R/clone" remote get-url origin)"; fi
if grep -qF "$TOKEN" "$R/out" "$R/err"
then bad "push: the token is printed"
else ok "push: the token is never printed"
fi
run push v1.1.1 "$COMMIT"
if [ "$rc" = 0 ] && [ "$(pushes)" = 0 ]; then ok "push: origin already holds the same object: exit 0 and nothing pushed"
else bad "push again: exit $rc, pushes $(pushes), stderr '$(head -c 200 "$R/err")'"; fi

new_case push-missing; before=""; run push v1.1.1 "$COMMIT"
push_refused "push: no local tag" v1.1.1

new_case push-light; git -C "$R/clone" tag v1.1.1; before=""; run push v1.1.1 "$COMMIT"
push_refused "push: a lightweight local tag" v1.1.1

new_case push-other-commit; sign "$R/clone" v1.1.1 rel HEAD~1; before=""; run push v1.1.1 "$COMMIT"
push_refused "push: an annotated tag that names another commit" v1.1.1

new_case push-name-inside; sign "$R/clone" v1.1.2
git -C "$R/clone" update-ref refs/tags/v1.1.1 "$(git -C "$R/clone" rev-parse refs/tags/v1.1.2)"; before=""
run push v1.1.1 "$COMMIT"
push_refused "push: the tag object inside says v1.1.2 under the ref v1.1.1" v1.1.1

new_case push-unsigned; git -C "$R/clone" -c tag.gpgsign=false tag -a -m "Patch release v1.1.1" v1.1.1; before=""
run push v1.1.1 "$COMMIT"
push_refused "push: an annotated tag with no signature" v1.1.1

new_case push-other-key; sign "$R/clone" v1.1.1 other; before=""; run push v1.1.1 "$COMMIT"
push_refused "push: a tag signed by a key release_tag_signer does not list" v1.1.1
grep -qxF "release-tag: v1.1.1 is not signed by the release key" "$R/err" && ok "push: the other key is named a wrong signer" || bad "push other key: stderr $(head -c 200 "$R/err")"

new_case push-refused; sign "$R/clone" v1.1.1; touch "$R/refuse"; before=""; run push v1.1.1 "$COMMIT"
if [ "$rc" = 1 ] && grep -qxF "release-tag: origin refused the tag" "$R/err" && [ -z "$(origin_ref v1.1.1)" ]; then
  ok "push: origin refuses the push: exit 1 and the line 'release-tag: origin refused the tag'"
else bad "push refused by origin: exit $rc, stderr '$(head -c 300 "$R/err")'"; fi

# origin holds another object under the name: the push does not replace it
new_case push-other-object
sign "$R/seed" v1.1.1 other
git -C "$R/seed" push -q origin refs/tags/v1.1.1
rm -f "$R/pushes"
before=$(origin_ref v1.1.1); sign "$R/clone" v1.1.1; run push v1.1.1 "$COMMIT"
push_refused "push: origin holds another object under the tag's name" v1.1.1

# the token: an https origin gets it as an http.extraheader (logged by a `git` first on PATH), a folder origin gets none
mkdir "$work/logbin"
cat > "$work/logbin/git" <<EOF
#!/usr/bin/env bash
{ echo "args: \$*"; env | grep '^GIT_CONFIG_' || true; } >> "\$GITLOG"
exec "$real_git" "\$@"
EOF
chmod +x "$work/logbin/git"
export GITLOG="$work/git.log"
b64=$(printf 'x-access-token:%s' "$TOKEN" | base64 -w0)
new_case push-https; sign "$R/clone" v1.1.1; before=""
git -C "$R/clone" remote set-url origin https://127.0.0.1:9/fosterstack/cache.git; : > "$GITLOG"
EXTRA_PATH="$work/logbin" run push v1.1.1 "$COMMIT"
if grep -qF "http.extraheader" "$GITLOG" && grep -qF "AUTHORIZATION: basic $b64" "$GITLOG"; then
  ok "push: an https origin gets the token as http.extraheader AUTHORIZATION: basic <base64 x-access-token:TOKEN>"
else bad "push https: the git calls carry no extraheader with the basic token: $(head -c 600 "$GITLOG")"; fi
if grep -qF "$TOKEN" "$GITLOG" "$R/out" "$R/err"
then bad "push https: the raw token appears in a git call or in the output"
else ok "push https: the raw token appears in no git call and in no output"; fi
if grep -q '^::add-mask::' "$R/out" && grep -F '::add-mask::' "$R/out" | grep -qF "$b64"; then
  ok "push https: the header value is masked with ::add-mask::"
else bad "push https: no ::add-mask:: line holds the header value: stdout '$(head -c 300 "$R/out")'"; fi
if [ "$(git -C "$R/clone" remote get-url origin)" = "https://127.0.0.1:9/fosterstack/cache.git" ]; then
  ok "push https: the remote URL never holds the token"
else bad "push https: the remote URL is $(git -C "$R/clone" remote get-url origin)"; fi
if [ "$rc" = 1 ] \
  && grep -qxF "release-tag: origin refused the tag" "$R/err"
then ok "push https: an unreachable origin is a refusal"
else bad "push https: exit $rc, stderr '$(head -c 300 "$R/err")'"; fi
new_case push-folder; sign "$R/clone" v1.1.1; : > "$GITLOG"; EXTRA_PATH="$work/logbin" run push v1.1.1 "$COMMIT"
if [ "$rc" = 0 ] && ! grep -qF "extraheader" "$GITLOG" && ! grep -q '^::add-mask::' "$R/out"; then
  ok "push: a folder origin gets no header and no mask line"
else bad "push folder origin: exit $rc, extraheader in the git calls: $(grep -c extraheader "$GITLOG")"; fi

# usage: not a subcommand, or the wrong number of arguments
new_case usage
for args in "" "frobnicate v1.1.1 $COMMIT" "find v1.1.1" "push" "find v1.1.1 $COMMIT extra"; do
  # shellcheck disable=SC2086 # the words are plain names without spaces
  run $args
  if [ "$rc" = 1 ] && one_line "usage '$args'" && [ "$(pushes)" = 0 ]; then ok "usage: '$args' is refused with one line"
  elif [ "$rc" != 1 ]; then bad "usage '$args': exit $rc, wanted 1"; fi
done

echo "release-tag: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
