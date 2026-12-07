#!/usr/bin/env bash
# The reviewer program's wiring that the audit-record gate still relies on (register rows 75, 80): bin/dependabot-reviewer.py only
# ever reads (it opens no pull request, edits nothing, runs no scanner), and bin/dependabot-reviewer-version.sh prints
# the reviewer's version over its three files. No workflow handles Dependabot any more (dependabot-reviewer.yml and
# dependabot-auto-merge.yml are deleted; a lane reviews and arms Dependabot pull requests like any other), so no
# workflow is read here. Each real file must pass; each mutated copy must be caught.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
work_am=$work/am.out

judge() { python3 - "$1" "$2" <<'PY'
import re, sys
kind, path = sys.argv[1], sys.argv[2]
bad = []
if kind == "reviewer-py":
    # the reviewer's own code: no call that opens, edits or pushes anything, however it is spelled
    import ast
    tree = ast.parse(open(path).read())
    seqs, strings = [], []
    # mask_tree rewrites the evidence directory it is given (the workflow passes $RUNNER_TEMP/work, pinned below)
    mask_fns = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "mask_tree"]
    def flat(n):
        """a command list as written, concatenations joined; a non-literal element is None (unknown)"""
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            return flat(n.left) + flat(n.right)
        if isinstance(n, (ast.List, ast.Tuple)):
            return [e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else None for e in n.elts]
        return [None]
    for node in ast.walk(tree):
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            seqs.append(flat(node))
        elif isinstance(node, (ast.List, ast.Tuple)):
            seqs.append(flat(node))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            strings.append(node.value)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "open" and len(node.args) > 1 \
                and not any(fn.name == "mask_tree" and fn.lineno <= node.lineno <= fn.end_lineno for fn in mask_fns):
            mode = node.args[1].value if isinstance(node.args[1], ast.Constant) else None
            target = node.args[0]
            # the reviewer writes only its own outputs (under the --out directory it is given)
            if mode is None or any(c in str(mode) for c in "wax+"):
                is_out = lambda n: isinstance(n, ast.Attribute) and n.attr == "out"
                under_out = isinstance(target, ast.Call) and getattr(target.func, "attr", "") == "join" and target.args and is_out(target.args[0])
                if not (is_out(target) or under_out):
                    bad.append("the reviewer writes a file outside its output directory (open(..., %r))" % (mode,))
    forbidden = [("gh", "pr", "create"), ("gh", "pr", "edit"), ("gh", "pr", "close"), ("gh", "release"),
                 ("git", "push"), ("git", "commit"),
                 ("grype",), ("trivy",), ("syft",), ("osv-scanner",), ("snyk",), ("docker",), ("govulncheck",)]
    for sq in seqs:
        # the reviewer's own code only ever READS the API: a write method or a field in a gh api call is refused
        if True:  # any sequence: _gh_json prepends `gh api` at run time, so its callers' lists count too
            for i, a in enumerate(sq):
                if a in ("-X", "--method") and (i + 1 >= len(sq) or sq[i + 1] is None or sq[i + 1].upper() != "GET"):
                    bad.append("the reviewer writes through the API (%s %s)" % (a, sq[i + 1] if i + 1 < len(sq) else ""))
                if isinstance(a, str) and a.startswith(("--method=", "-X=")) and a.split("=", 1)[1].upper() != "GET":
                    bad.append("the reviewer writes through the API (" + a + ")")
                if a in ("-f", "-F", "--field", "--raw-field", "--input"):
                    bad.append("the reviewer sends fields through the API (" + a + ")")
        for f in forbidden:
            for i in range(len(sq) - len(f) + 1):
                if tuple(sq[i:i + len(f)]) == f:
                    bad.append("the reviewer calls " + " ".join(f))
    for st in strings:
        for pat in (r"^(grype|trivy|syft|osv-scanner|snyk|docker|govulncheck)\b", r"\bgh\s+pr\s+(create|edit|close)\b", r"\bgh\s+release\b", r"\bgit\s+(push|commit)\b",
                    r"/contents/\S*.*-X\s*(PUT|DELETE)", r"-X\s*(PUT|DELETE)\b.*/contents/"):
            if re.search(pat, st):
                bad.append("the reviewer runs: " + st[:60])
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}

pycase() {  # pycase <name> <expect> <python source line appended to a copy of the reviewer, or empty>
  local f="$work/$1.py"
  cp "$root/bin/dependabot-reviewer.py" "$f"
  [ -n "$3" ] && printf '\n%s\n' "$3" >> "$f"
  if out=$(judge reviewer-py "$f"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS $1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL $1 → $got, want $2 ($out)"; fi
}


pycase reviewer-py-real        ok  ""
pycase reviewer-py-pr-create   bad 'subprocess.run(["gh", "pr", "create", "--fill"])'
pycase reviewer-py-push        bad '_run(["git", "push", "origin", "HEAD"])'
pycase reviewer-py-shell       bad 'os.system("gh pr edit 99 --add-label x")'
pycase reviewer-py-contents    bad '_run(["gh", "api", "-X", "PUT", "repos/o/r/contents/x"])'
pycase reviewer-py-field-post  bad '_run(["gh", "api", "repos/o/r/issues", "-f", "title=x"])'
pycase reviewer-py-via-helper  bad '_gh_json(["repos/o/r/contents/x", "-X", "DELETE"])'
pycase reviewer-py-concat      bad 'subprocess.run(["gh", "pr"] + ["create", "--fill"])'
pycase reviewer-py-method-eq   bad '_gh_json(["repos/o/r/contents/x", "--method=DELETE"])'
pycase reviewer-py-method-var  bad 'm = "PUT"; _gh_json(["repos/o/r/contents/x", "-X", m])'
pycase reviewer-py-scans       bad '_run(["grype", "dir:."])'
pycase reviewer-py-edits-file  bad 'open("go.mod", "w").write("module changed")'

# REQ-DEP-001-AC14: bin/dependabot-reviewer-version.sh, run from a checkout root, prints the version: the sha256 of the
# output of sha256sum over the three files in order (computed here, not by the script); --files prints the three paths one
# per line; a file it cannot read fails it. The root folder may be its argument (from any working directory); with none
# it works in the current directory.
if python3 - "$root" "$work" <<'PY'
import hashlib, os, shutil, subprocess, sys
root, work = sys.argv[1], sys.argv[2]
PATHS = ["bin/dependabot-reviewer.py", ".github/policy/dependabot-reviewer-prompt.txt",
         ".github/policy/required-checks.json"]
SCRIPT = "bin/dependabot-reviewer-version.sh"
def expected(tree):
    lines = "".join("%s  %s\n" % (hashlib.sha256(open(os.path.join(tree, p), "rb").read()).hexdigest(),
            p) for p in PATHS)
    return hashlib.sha256(lines.encode()).hexdigest()
def run(tree, *args):
    p = subprocess.run(["bash", SCRIPT, *args], cwd=tree, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr
def run_with_root(tree):
    """the script with the root folder as its argument, from a working directory that is not the root"""
    other = os.path.join(work, "version-elsewhere"); os.makedirs(other, exist_ok=True)
    p = subprocess.run(["bash", os.path.join(tree, SCRIPT), tree], cwd=other, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr
def fixture(name):
    tree = os.path.join(work, "version-" + name); shutil.rmtree(tree, ignore_errors=True)
    for p in PATHS:
        os.makedirs(os.path.dirname(os.path.join(tree, p)), exist_ok=True)
        open(os.path.join(tree, p), "w").write("fixture %s\nsecond line\n" % p)
    os.makedirs(os.path.join(tree, "bin"), exist_ok=True)
    if os.path.exists(os.path.join(root, SCRIPT)): shutil.copy(os.path.join(root, SCRIPT), os.path.join(tree, SCRIPT))
    return tree
bad = []
tree = fixture("a")
rc, out, err = run(tree)
if rc != 0 or out.strip() != expected(tree) or len(out.strip()) != 64:
    bad.append("the version of the fixture tree: want %s, got rc %s %r %r" % (expected(tree), rc, out, err[-80:]))
rc, out, err = run(tree, "--files")
if rc != 0 or out.split("\n") != PATHS + [""]:
    bad.append("--files: want the three paths in order, one per line; got rc %s %r %r" % (rc, out, err[-80:]))
rc, out, err = run(root)
if rc != 0 or out.strip() != expected(root):
    bad.append("the version of this checkout: want %s, got rc %s %r %r" % (expected(root), rc, out, err[-80:]))
for what, folder in (("the fixture tree", tree), ("this checkout", root)):
    rc, out, err = run_with_root(folder)
    if rc != 0 or out.strip() != expected(folder):
        bad.append("the root of %s as the argument, from another directory: want %s, got rc %s %r %r" % (what,
                expected(folder), rc, out, err[-80:]))
gone = fixture("gone-by-argument")
os.remove(os.path.join(gone, PATHS[1]))
if run_with_root(gone)[0] == 0:
    bad.append("a file missing under the root given as the argument must fail the script")
for path in (PATHS[2],):
    changed = fixture("changed")
    before = run(changed)[1].strip()
    open(os.path.join(changed, path), "a").write("one more line\n")
    rc, out, err = run(changed)
    if rc != 0 or not before or out.strip() == before or out.strip() != expected(changed):
        bad.append("a change to %s must change the version (before %r, after rc %s %r)" % (path, before, rc, out))
for path in PATHS:
    gone = fixture("gone")
    if run(gone)[0] != 0: bad.append("the intact tree must give a version before a file goes missing"); break
    os.remove(os.path.join(gone, path))
    rc, out, err = run(gone)
    if rc == 0 or rc == 127 or out.strip() == expected(tree):
        bad.append("a missing %s must fail the script (rc %s, stdout %r)" % (path, rc, out))
print("version script: " + ("ok" if not bad else "; ".join(bad)))
sys.exit(1 if bad else 0)
PY
then pass=$((pass+1)); echo "PASS reviewer-version-script"
else failn=$((failn+1)); echo "FAIL reviewer-version-script"; fi

echo "dependency-lanes: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
