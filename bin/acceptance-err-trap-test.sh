#!/usr/bin/env bash
# The error trap the acceptance scripts share: every script loads the same file, the file holds one ERR trap with errtrace on,
# a failing command with no message of its own is named on stderr (::error::, script, line, command), a handled failure is not.
set -euo pipefail
root=${ACC_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
S=$(mktemp -d -t cache5-trapt.XXXXXX)
trap '[ -d "$S" ] && rm -rf -- "$S"' EXIT
fails=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1 -- $2"; fails=$((fails + 1)); }
scripts="gradle gradle-capped gradle-pq maven maven-capped egress k8s serve"
# the shared file is what the pq script sources, never a name chosen here
shared=$(sed -nE 's/^(source|\.) +.*[/"]([A-Za-z0-9_.-]+\.sh)"?.*$/\2/p' "$root/bin/acceptance-gradle-pq.sh" | head -1)
srcline() { grep -E "^(source|\\.) +.*$1" "$root/bin/acceptance-$2.sh" || true; }

if [ -z "$shared" ] || [ ! -f "$root/bin/$shared" ]; then
  bad "the shared trap file" "bin/acceptance-gradle-pq.sh sources no file in bin/ (no source or . line): the fix does not exist yet"
  exit 1
fi
ok "bin/acceptance-gradle-pq.sh sources bin/$shared"

for n in $scripts; do
  [ -n "$(srcline "$shared" "$n")" ] && ok "bin/acceptance-$n.sh sources bin/$shared" ||
    bad "bin/acceptance-$n.sh sources bin/$shared" "no source or . line naming it"
done
[ "$(grep -cE '^[[:space:]]*trap .* ERR([[:space:]]|$)' "$root/bin/$shared")" = 1 ] &&
  ok "bin/$shared has exactly one trap ... ERR line" || bad "bin/$shared has exactly one trap ... ERR line" "count $(grep -cE '^[[:space:]]*trap .* ERR' "$root/bin/$shared")"
grep -qE '^[[:space:]]*set (-[a-zA-Z]*E[a-zA-Z]*|-o errtrace)([[:space:]]|$)' "$root/bin/$shared" &&
  ok "bin/$shared sets errtrace (set -E), so functions and subshells are covered" || bad "bin/$shared sets errtrace" "no set -E or set -o errtrace"

# behaviour: run a tiny script that sources the shared file
mk() { # NAME BODY-LINES... : writes $S/NAME.sh with errexit, the shared file, then the lines
  local f="$S/$1.sh"; shift
  { echo '#!/usr/bin/env bash'; echo 'set -euo pipefail'; echo "source \"$root/bin/$shared\""; printf '%s\n' "$@"; } >"$f"
}
runit() { RC=0; bash "$S/$1.sh" >"$S/$1.out" 2>"$S/$1.err" </dev/null || RC=$?; }

mk sub 'f() {' '  ( false )' '}' 'f'
runit sub
fl=$(grep -n '( false )' "$S/sub.sh" | cut -d: -f1)
hit=$(grep '^::error::' "$S/sub.err" | grep -F "$S/sub.sh" | grep -E "(^|[^0-9])$fl([^0-9]|\$)" | grep 'false' | head -1 || true)
[ "$RC" != 0 ] && [ -n "$hit" ] && ok "a failing command in a subshell inside a function: ::error:: with the script path, line $fl and 'false'" ||
  bad "a failing command in a subshell inside a function: ::error:: with the script path, line $fl and 'false'" "exit $RC: $(tr '\n' '|' <"$S/sub.err")"

mk top 'echo before' 'false' 'echo after'
runit top
tl=$(grep -n '^false$' "$S/top.sh" | cut -d: -f1)
grep '^::error::' "$S/top.err" | grep -F "$S/top.sh" | grep -qE "(^|[^0-9])$tl([^0-9]|\$)" && [ "$RC" != 0 ] && ! grep -q after "$S/top.out" &&
  ok "a failing command at the top level: ::error:: line, the script still stops there" ||
  bad "a failing command at the top level: ::error:: line, the script still stops there" "exit $RC: $(tr '\n' '|' <"$S/top.err")"

# handled failures print nothing
mk handled 'false || echo or-list' 'if false; then echo no; else echo if-else; fi' 'f() { false; }' 'f || echo func-or' \
  'while false; do :; done' 'x=$(false || echo sub-or)' '! false' 'echo done'
runit handled
[ "$RC" = 0 ] && grep -qx done "$S/handled.out" && ! grep -q '::error::' "$S/handled.err" &&
  ok "failures handled by ||, if, while, ! or a command substitution's || print no ::error:: line" ||
  bad "failures handled by ||, if, while, ! or a command substitution's || print no ::error:: line" "exit $RC: $(tr '\n' '|' <"$S/handled.err")"
mk clean 'true' 'echo fine'
runit clean
[ "$RC" = 0 ] && [ ! -s "$S/clean.err" ] && ok "a script that succeeds prints nothing on stderr" || bad "a script that succeeds prints nothing on stderr" "exit $RC: $(cat "$S/clean.err")"
exit $((fails > 0))
