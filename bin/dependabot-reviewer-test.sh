#!/usr/bin/env bash
# Offline suite for bin/dependabot-reviewer.py (register row 75; no workflow runs it any more, the audit-record gate still reads its verdict). Pure functions only:
# `gather` and `read` need gh / the model and are never called here; release_notes is
# exercised with `_gh_json` stubbed. Real Dependabot PR bodies from this repository are in
# test-evidence/dependabot-reviewer/ (#99 single major whose notes quote upstream's own
# bumps; #91 major whose commit list names certifi 2020->2024; #124 a four-member group;
# #90 a patch). The rest are written in Dependabot's own format.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; repo="$(cd "$here/.." && pwd)"
export REVIEWER_PY="$here/dependabot-reviewer.py" FIX="$repo/test-evidence/dependabot-reviewer"
python3 - <<'PY'
import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("reviewer", os.environ["REVIEWER_PY"])
r = importlib.util.module_from_spec(spec); spec.loader.exec_module(r)
FIX = os.environ["FIX"]
passed = failed = 0

def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print("ok: " + name); passed += 1
    else:
        print("FAIL: %s %s" % (name, detail)); failed += 1

def real(n):
    d = json.load(open(os.path.join(FIX, "pr-%d.json" % n)))
    return r.parse_updates(d["title"], d["body"])

def triples(u):
    return [(x["name"], x["from"], x["to"], x["major"]) for x in u]

# --- updates: real bodies
u = real(99)
check("real #99: exactly checkout 4->7, major (upstream's own bumps in the notes ignored)",
      triples(u) == [("actions/checkout", "4", "7", True)], triples(u))
u = real(91)
check("real #91: only setup-python 5.6.0->7.0.0 (certifi in the commit list ignored)",
      triples(u) == [("actions/setup-python", "5.6.0", "7.0.0", True)], triples(u))
u = real(124)
check("real #124 group: four codeql-action members, none major",
      len(u) == 4 and all(x["name"].startswith("github/codeql-action/") and not x["major"] for x in u), triples(u))
u = real(90)
check("real #90 patch: setup-java 6.0.0->6.0.1, not major",
      triples(u) == [("actions/setup-java", "6.0.0", "6.0.1", False)], triples(u))

# --- updates: Dependabot-format bodies
grouped = ("Bumps the actions group with 2 updates: [actions/cache](https://github.com/actions/cache) "
           "and [actions/setup-node](https://github.com/actions/setup-node).\n\n"
           "Updates `actions/cache` from 4.2.0 to 5.0.1\n<details>\n<summary>Release notes</summary>\n"
           "<blockquote>Bump foo/bar from 1 to 9</blockquote>\n</details>\n\n"
           "Updates `actions/setup-node` from 4.1.0 to 4.4.0\n<details>\n<summary>Commits</summary>\n"
           "<ul><li>Bumps [x/y](https://e) from 2 to 3.</li></ul>\n</details>\n")
u = r.parse_updates("Build(deps): bump the actions group with 2 updates", grouped)
check("group: one major + one minor, nothing from inside <details>",
      triples(u) == [("actions/cache", "4.2.0", "5.0.1", True), ("actions/setup-node", "4.1.0", "4.4.0", False)], triples(u))
u = r.parse_updates("Build(deps): bump golang from `3f3c01a` to `9e8d7c6`",
                    "Bumps golang from `3f3c01a` to `9e8d7c6`.\n\n---\n")
check("docker digest bump (digits-first digests) is NOT major",
      len(u) == 1 and u[0]["major"] is False and u[0]["from"] == "3f3c01a", triples(u))
u = r.parse_updates("", "Bumps golang from `sha256:abcdef0123456789` to `sha256:0123456789abcdef`.\n")
check("sha256:-prefixed digest bump is NOT major", len(u) == 1 and u[0]["major"] is False, triples(u))
u = r.parse_updates("Build(deps): bump golang.org/x/net from 0.21.0 to 0.22.0",
                    "Bumps [golang.org/x/net](https://github.com/golang/net) from 0.21.0 to 0.22.0.\n<details></details>")
check("gomod 0.x minor is NOT major", triples(u) == [("golang.org/x/net", "0.21.0", "0.22.0", False)], triples(u))
u = r.parse_updates("Build(deps): bump actions/setup-go from 5 to 7", "")
check("title-only fallback (empty body)", triples(u) == [("actions/setup-go", "5", "7", True)], triples(u))
u = r.parse_updates("Build(deps): bump actions/setup-go from 5 to 7", None)
check("title-only fallback (null body)", triples(u) == [("actions/setup-go", "5", "7", True)], triples(u))
# --- flagged: a non-major whose release notes (the <details> blocks) say "breaking" or "deprecat"
# goes the major path (REQ-DEP-001-AC10); the real #400 codeql group quotes a "Breaking change" note
u = real(400)
check("real #400: four non-major codeql members, all flagged (4.39.0 notes say 'Breaking change')",
      len(u) == 4 and all(x["major"] is False and x["flagged"] is True for x in u), [(x["name"], x["major"], x.get("flagged")) for x in u])
check("real #124, #90 (no such words in their notes): not flagged",
      not any(x["flagged"] for x in real(124) + real(90)), "")
check("a major is never also 'flagged' (it is already the major path); real #99 and #91",
      all(x["major"] and not x["flagged"] for x in real(99) + real(91)), "")
def one(body, title="Build(deps): bump x/y from 1.2.0 to 1.3.0"):
    return r.parse_updates(title, body)
NOTE = "Bumps x/y from 1.2.0 to 1.3.0.\n<details>\n<summary>Release notes</summary>\n<p>%s</p>\n</details>\n"
check("flagged: 'breaking' in the notes", one(NOTE % "Breaking change: drop old API")[0]["flagged"] is True, "")
check("flagged: 'deprecat' in the notes (Deprecated, DEPRECATION, deprecates)",
      all(one(NOTE % w)[0]["flagged"] is True for w in ("Deprecated the flag", "DEPRECATION notice", "deprecates foo")), "")
check("flagged: the words in the commit list <details> count too",
      one("Bumps x/y from 1.2.0 to 1.3.0.\n<details><summary>Commits</summary><ul><li>deprecate old</li></ul></details>")[0]["flagged"] is True, "")
check("not flagged: ordinary notes", one(NOTE % "Fixes a typo")[0]["flagged"] is False, "")
check("flagged: the words OUTSIDE the <details> blocks count too (the whole body is read; over-flagging only reaches the readers)",
      one("Bumps x/y from 1.2.0 to 1.3.0. This is a breaking or deprecated thing.\n<details><summary>Release notes</summary>fine</details>")[0]["flagged"] is True, "")
check("not flagged: no notes at all (a digest bump)",
      one("Bumps golang from `3f3c01a` to `9e8d7c6`.\n", "Build(deps): bump golang from `3f3c01a` to `9e8d7c6`")[0]["flagged"] is False, "")
check("flagged: a words-in-nested-details body still flags", 
      one("Bumps x/y from 1.2.0 to 1.3.0.\n<details><summary>a</summary><details><summary>b</summary>breaking</details></details>")[0]["flagged"] is True, "")
check("unclosed / stray <details> tags without those words are not flagged; with them they are",
      [one("Bumps x/y from 1.2.0 to 1.3.0.\n%s" % b)[0]["flagged"] for b in ("<details><summary>Release notes</summary>fine", "</details> stray", "<details>unclosed breaking")] == [False, False, True], "")
check("flagged: <details open> is a block like any other, its words count",
      one("Bumps x/y from 1.2.0 to 1.3.0.\n<details open>Breaking change</details>")[0]["flagged"] is True, "")
check("not flagged: <details open> with ordinary notes, balanced",
      one("Bumps x/y from 1.2.0 to 1.3.0.\n<details open><summary>s</summary>fine</details>")[0]["flagged"] is False, "")
# what the reader sees (round 2): comments, quoted attributes, references, code, fences
RENDERED = ["break<b>ing</b> change", "depre&#99;ated", "&lt;breaking change&gt;", "break<!-- > -->ing", "depre<span title=\">\">cat</span>ed",
            "<code>&lt;breaking&gt;</code>", "<!-- </details> -->Breaking change<!-- <details> -->", "```\n<details>deprecated</details>\n```", "DEPRECATION", "BrEaKiNg"]
check("flagged: every shape of the words a reader sees (tags/comments splitting a word, references, entity-escaped code, fences, case)",
      all(one("Bumps x/y from 1.2.0 to 1.3.0.\n<details>%s</details>" % w)[0]["flagged"] is True for w in RENDERED),
      [w for w in RENDERED if not one("Bumps x/y from 1.2.0 to 1.3.0.\n<details>%s</details>" % w)[0]["flagged"]])
MDSPLIT = ["**Break**ing change", "Depre*cat*ed API", "[Break](https://example.invalid)ing change", "break**ing** change", "![break*ing*](https://example.invalid/i.png)",
           "break_ing_ change", "~~brea~~king", "`break`ing"]
check("flagged: Markdown formatting, links and image alt text splitting the words (round 3)",
      all(one("Bumps x/y from 1.2.0 to 1.3.0.\n\n<details>\n\n%s\n\n</details>" % w)[0]["flagged"] is True for w in MDSPLIT),
      [w for w in MDSPLIT if not one("Bumps x/y from 1.2.0 to 1.3.0.\n\n<details>\n\n%s\n\n</details>" % w)[0]["flagged"]])
MDLINK = ["[Break][ref]ing change\n\n[ref]: https://example.invalid", "[Break](https://example.invalid/(a)b)ing change", "[Break](https://example.invalid/a(b)c)ing",
          "[Break](u \"a)b\")ing", "[Break]ing change\n\n[break]: https://e.invalid", "x[Break](u)ing"]
check("flagged: valid Markdown link/reference forms that hide the word's pieces are unresolvable and flagged (round 4)",
      all(one("Bumps x/y from 1.2.0 to 1.3.0.\n\n<details>\n\n%s\n\n</details>" % w)[0]["flagged"] is True for w in MDLINK),
      [w for w in MDLINK if not one("Bumps x/y from 1.2.0 to 1.3.0.\n\n<details>\n\n%s\n\n</details>" % w)[0]["flagged"]])
MDCOMBO = ["[Break](https://example.invalid/a(b)/c)**ing** change", "[Depre](u(a)/b)*cat*ed", "[Break][ref]**ing** change\n\n[ref]: https://example.invalid",
           "[Break][ref]<b>ing</b> change\n\n[ref]: https://example.invalid", "[Break](https://e.invalid/\n(x))ing", "[Break](u \"a)b\")**ing**", "[Break](unterminated"]
check("flagged: combined link, reference and formatting forms (round 5)",
      all(one("Bumps x/y from 1.2.0 to 1.3.0.\n\n<details>\n\n%s\n\n</details>" % w)[0]["flagged"] is True for w in MDCOMBO),
      [w for w in MDCOMBO if not one("Bumps x/y from 1.2.0 to 1.3.0.\n\n<details>\n\n%s\n\n</details>" % w)[0]["flagged"]])
MDEXO = ["[Break][ref\\]*x]**ing** change\n\n[ref\\]*x]: https://example.invalid", "[Break][r\\] x]**ing** change\n\n[r\\] x]: https://example.invalid",
         "[Depre][r\\] x]**cated**\n\n[r\\] x]: https://e.invalid", "[Break](<#a)/b>)**ing** change", "[Depre](<../a)/b>)*cat*ed", "[Break][r&#93; x]**ing**\n\n[r&#93; x]: u",
         "[Break][r&#x5d; x]**ing**", "[Break][r&rbrack; x]**ing**",
         "[Break](a&#41;b)<em>ing</em>", "[Break](a&#x29;b)<b>ing</b>", "[Break](a&rpar;b)**ing**", "[Depre](a&#0041;b)<i>cat</i>ed", "[Break](a&#40;b)<em>ing</em>", "[Break](a&lpar;b)<em>ing</em>",
         "[Break](a&#X29;b)<em>ing</em>", "[Break](a&#x0029;b)<em>ing</em>", "[Break](a&#00000041;b)<em>ing</em>", "[Break](a&#41b)<em>ing</em>", "[Break](a&RPAR;b)<em>ing</em>",
         "[Break](a&Rpar;b)<em>ing</em>", "[Depre](a&#x29;b)*cat*ed", "[Break](a&#9;b)<em>ing</em>", "[Break](a&Tab;b)<em>ing</em>", "[Break](a&amp;b)<em>ing</em>"]
check("flagged: escaped or encoded brackets and <angle> destinations are unresolved link syntax and flagged (round 6, the class closed)",
      all(one("Bumps x/y from 1.2.0 to 1.3.0.\n\n<details>\n\n%s\n\n</details>" % w)[0]["flagged"] is True for w in MDEXO),
      [w for w in MDEXO if not one("Bumps x/y from 1.2.0 to 1.3.0.\n\n<details>\n\n%s\n\n</details>" % w)[0]["flagged"]])
check("not flagged: a URL's &key=value (Dependabot's own badge URL) is not a character reference",
      one("Bumps x/y from 1.2.0 to 1.3.0.\n\n[![c](https://example.invalid/badge?dependency-name=x%2Fy&package-manager=github_actions&previous-version=1.2.0&new-version=1.3.0)](https://example.invalid/docs)")[0]["flagged"] is False, "")
check("a body with a character reference but NO link syntax is judged on its words alone (no blanket flag)",
      one("Bumps x/y from 1.2.0 to 1.3.0.\n\n<details>Fixes &amp; speeds up &lt;things&gt;</details>")[0]["flagged"] is False, "")
check("not flagged: real Dependabot bodies #90, #91, #124 still pass the closed class", not any(r.is_flagged(json.load(open(os.path.join(FIX, "pr-%d.json" % n)))["body"]) for n in (90, 91, 124)), "")
check("not flagged: Markdown links with ordinary words, nested parentheses and titles",
      one("Bumps x/y from 1.2.0 to 1.3.0.\n\n<details>\n\nSee [the docs](https://e.invalid/a(b)/c \"a title\") and [more][ref] for **details**.\n\n[ref]: https://e.invalid\n\n</details>")[0]["flagged"] is False, "")
check("not flagged: ordinary Markdown with links and emphasis",
      one("Bumps x/y from 1.2.0 to 1.3.0.\n\n<details>\n\n**Fixes** a [typo](https://example.invalid/typo) and `speeds` up *parsing*.\n\n</details>")[0]["flagged"] is False, "")
check("not flagged: tags, comments and references around ordinary words",
      one("Bumps x/y from 1.2.0 to 1.3.0.\n<details><p>Fixes &amp; <b>speed</b><!-- note --></p></details>")[0]["flagged"] is False, "")
_T = r._Text
r._Text = None
_unreadable = r.is_flagged("x")
r._Text = _T
check("a body the parser cannot read is flagged (fail toward the readers)", _unreadable is True, "")
# a body whose update lines cannot be read is still read: one placeholder, flagged or not (round 2, seat A; every bump
# is read)
u = r.parse_updates("Bump the actions group with 1 update",
    "Bumps the actions group with 1 update.\n<!-- <details> -->\nUpdates `x/y` from 1.0.0 to 1.1.0\n<details><summary>Release notes</summary>Breaking: removed.</details>\n<!-- </details> -->\n<!-- <details> -->\n")
check("flagged body with unreadable update lines -> one placeholder of its own kind (unparsed), flagged, major false",
      len(u) == 1 and u[0]["kind"] == "unparsed" and u[0]["flagged"] is True and u[0]["major"] is False
      and "unparsed" in u[0]["name"], u)
u = r.parse_updates("t", "nothing to see")
check(
      "an unflagged body with no update lines -> one placeholder too, kind unparsed (never not-major: it is not the "
      "lane's), not flagged: the pull request is still read",
      len(u) == 1 and u[0]["kind"] == "unparsed" and u[0]["flagged"] is False and u[0]["major"] is False
      and "unparsed" in u[0]["name"], u)
check("title-only fallback (no body) is not flagged", one("", "Build(deps): bump x/y from 1.2.0 to 1.3.0")[0]["flagged"] is False, "")
check("kind = major, else flagged, else not-major (what the bundle calls the update)",
      [x["kind"]
      for x in r.parse_updates("t",
      "Updates `a/b` from 1.0.0 to 2.0.0\nUpdates `c/d` from 1.0.0 to 1.1.0\n<details>breaking</details>")]
      == ["major", "flagged"]
      and [x["kind"] for x in one(NOTE % "Fixes a typo")] == ["not-major"], "")
# gather fetches notes and our usage for EVERY update (a plain patch or minor too) and says what each one is
calls = []
_saved = (r._run, r.release_notes, r.our_usage, r._gh_json)
r._run = lambda cmd: ("diff --git a/x b/x\n", 0)
r._gh_json = lambda args: [
      {"sha": "d" * 40, "parents": [{}], "author": {"login": "dependabot[bot]", "id": 49699333, "type": "Bot"},
                            "committer": {"login": "web-flow"},
                            "commit": {"message": "Bump a/flag", "verification": {"verified": True}}}]
r.release_notes = lambda n, o, nw: (calls.append(n) or ("notes of " + n + "\n", 1))
r.our_usage = lambda n: "usage of " + n + "\n"
import tempfile
def gathered(updates):
    del calls[:]
    d = tempfile.mkdtemp(); p = os.path.join(d, "u.json"); json.dump(updates, open(p, "w"))
    class A: pass
    a = A(); a.pr, a.sha, a.base, a.updates, a.out = 7, "d" * 40, "main", p, os.path.join(d, "out")
    r.cmd_gather(a)
    return open(os.path.join(a.out, "bundle.md")).read()
import io as _gio, contextlib as _gcl
with _gcl.redirect_stdout(_gio.StringIO()):
    b = gathered(
          [{"name": "a/flag", "from": "1.0.0", "to": "1.1.0", "major": False, "flagged": True, "kind": "flagged"},
                  {"name": "a/plain", "from": "1.0.0", "to": "1.0.1", "major": False, "flagged": False,
                  "kind": "not-major"},
                  {"name": "a/big", "from": "1.0.0", "to": "2.0.0", "major": True, "flagged": False, "kind": "major"}])
    calls_all = list(calls)
    b_old = gathered(
          [{"name": "a/old", "from": "1.0.0", "to": "2.0.0", "major": True},
          {"name": "a/oldminor", "from": "1.0.0", "to": "1.0.1", "major": False}])
r._run, r.release_notes, r.our_usage, r._gh_json = _saved
check("gather: notes and usage for every update: the flagged, the plain patch and the major",
      calls_all == ["a/flag", "a/plain", "a/big"], calls_all)
check("gather: the bundle calls each update what it is (FLAGGED, not major, MAJOR)",
      "a/flag: 1.0.0 -> 1.1.0 (FLAGGED" in b and "a/flag: 1.0.0 -> 1.1.0 (MAJOR" not in b and "a/plain: 1.0.0 -> 1.0.1 (not major)" in b and "a/big: 1.0.0 -> 2.0.0 (MAJOR)" in b, b[:400])
check("gather: an update with no `kind` is named from its own fields",
      "a/old: 1.0.0 -> 2.0.0 (MAJOR)" in b_old and "a/oldminor: 1.0.0 -> 1.0.1 (not major)" in b_old, b_old[:300])
# --- the commit list: which commits are not Dependabot's own (REQ-DEP-001-AC2)
def commit(sha, login="dependabot[bot]", uid=49699333, typ="Bot", committer="web-flow", verified=True, parents=1,
      msg="Bump x"):
    return {"sha": sha * 40, "parents": [{}] * parents,
          "author": {"login": login, "id": uid, "type": typ} if login else None,
            "committer": {"login": committer},
            "commit": {"message": msg, "author": {"name": "git name"}, "verification": {"verified": verified}}}
_saved_gh = r._gh_json
def commits_of(pages, repo="o/r", sha=None):
    asked = []
    if sha is None:   # the commit the verdict is for: by default the last one listed
        listed = [c for pg in pages if pg for c in pg]
        sha = listed[-1]["sha"] if listed else "0" * 40
    r._gh_json = lambda args: (asked.append(args[0]) or (pages[len(asked) - 1] if len(asked) <= len(pages) else []))
    was = os.environ.pop("GITHUB_REPOSITORY", None)
    if repo:
        os.environ["GITHUB_REPOSITORY"] = repo
    try:
        return r.pr_commits(7, sha) + (asked,)
    finally:
        r._gh_json = _saved_gh
        os.environ.pop("GITHUB_REPOSITORY", None)
        if was is not None:
            os.environ["GITHUB_REPOSITORY"] = was
text, ok, asked = commits_of(
      [
      [commit("a"),
      commit("b", login="some-writer", uid=7, typ="User", committer="some-writer", msg="Keep our pin\n\nbody"),
                               commit("c", login="lane[bot]", uid=9, committer="web-flow", parents=2,
                               msg="Merge branch 'main' into x")]])
check(
      "commits: Dependabot's own commit is unmarked; a writer's commit and a merge of main are marked NOT "
      "Dependabot's, first line only",
      ok == "ok"
      and text.splitlines()
      == ["- aaaaaaaaaa dependabot[bot]: Bump x", "- bbbbbbbbbb NOT Dependabot's — some-writer: Keep our pin",
                                   "- cccccccccc NOT Dependabot's — lane[bot] (a merge commit): Merge branch "
                                   "'main' into x"], text)
check("commits: the list is read from this repository's pull request, page 1",
      asked == ["repos/o/r/pulls/7/commits?per_page=100&page=1"], asked)
_, _, asked = commits_of([[commit("a")]], repo=None)
check("commits: with no GITHUB_REPOSITORY the repository is left to gh (its {owner}/{repo} of the checkout)",
      asked == ["repos/{owner}/{repo}/pulls/7/commits?per_page=100&page=1"], asked)
IMPOSTORS = {"author spelled as Dependabot but not signed (anyone can write an author line)":
      commit("d", verified=False),
             "author Dependabot, committed by somebody else": commit("d", committer="some-writer"),
             "another account with the same login": commit("d", uid=1),
             "a user, not a bot": commit("d", typ="User"),
             "a merge commit authored by Dependabot": commit("d", parents=2),
             "no account on the author": commit("d", login=None)}
for why, c in IMPOSTORS.items():
    text, ok, _ = commits_of([[c]])
    check("commits: %s is marked NOT Dependabot's" % why, ok == "ok" and "NOT Dependabot's" in text, text)
text, ok, _ = commits_of([None])
check("commits: a failed read is UNAVAILABLE and not ok, never an empty list",
      ok == "unavailable" and "commit list UNAVAILABLE" in text, text)
text, ok, _ = commits_of([[]])
check("commits: an empty answer (no open pull request has no commit) is UNAVAILABLE and not ok",
      ok == "unavailable" and "UNAVAILABLE" in text, text)
text, ok, _ = commits_of([[commit("a")] * 100, None])
check("commits: a later page that cannot be read is UNAVAILABLE too", ok == "unavailable" and "UNAVAILABLE" in text,
      text)
text, ok, asked = commits_of(
      [[commit("a")] * 100, [commit("b", login="w", uid=7, typ="User")] * 100, [commit("c")] * 50])
check(
      "commits: 250 listed commits (GitHub lists no more, so the list cannot be shown to end at the head) is "
      "UNAVAILABLE, after all three pages were read",
      ok == "unavailable" and len(asked) == 3 and "at most 250 commits" in text, (ok, len(asked)))
text, ok, _ = commits_of([[commit("a"), commit("b", login="w", uid=7, typ="User")]], sha="a" * 40)
check(
      "commits: a list whose last commit is not the commit the verdict is for -> moved (the head is another commit "
      "by now)", ok == "moved" and "no longer " + "a" * 40 in text, (ok, text))
text, ok, _ = commits_of([[commit("a"), commit("b", login="w", uid=7, typ="User")]], sha="b" * 40)
check("commits: the list ends at the commit the verdict is for -> ok", ok == "ok", (ok, text))

# --- the diff the readers get: whole, never cut; vendored module files by header only while the vendor check is
# required
VDIFF = (
      "diff --git a/go.mod b/go.mod\nindex 1..2 100644\n--- a/go.mod\n+++ b/go.mod\n@@ -1 +1 @@\n-require a/b "
      "v1.0.0\n+require a/b v1.1.0\n"
         "diff --git a/vendor/a/b/x.go b/vendor/a/b/x.go\nindex 3..4 100644\n--- a/vendor/a/b/x.go\n+++ "
         "b/vendor/a/b/x.go\n@@ -1,2 +1,3 @@\n package b\n-old()\n+new()\n+more()\n"
         "diff --git a/internal/vendor/y.go b/internal/vendor/y.go\nindex 5..6 100644\n--- "
         "a/internal/vendor/y.go\n+++ b/internal/vendor/y.go\n@@ -1 +1 @@\n-ours()\n+OURS()\n"
         "diff --git a/vendor/a b.go b/vendor/a b.go\nindex 7..8 100644\n--- a/vendor/a b.go\n+++ b/vendor/a "
         "b.go\n@@ -1 +1 @@\n-spaced()\n+SPACED()\n"
         "diff --git a/cmd/z.go b/vendor/z.go\nsimilarity index 90%\nrename from cmd/z.go\nrename to vendor/z.go\n@@ "
         "-1 +1 @@\n-moved()\n+MOVED()\n")
sd = r.shown_diff(VDIFF, True)
check(
      "shown_diff: a file under vendor/ keeps its header and says how many lines are not shown and which required "
      "check judges them",
      "diff --git a/vendor/a/b/x.go b/vendor/a/b/x.go\n(a vendored module file: 2 added and 1 removed line(s) not "
      "shown; the required `vendor` check" in sd
      and "+new()" not in sd and "+more()" not in sd, sd)
check(
      "shown_diff: every other file is whole: ours, a path that only contains vendor, a path with a space, a file "
      "moved INTO vendor/ from outside",
      all(x in sd for x in ("+require a/b v1.1.0", "+OURS()", "+SPACED()", "+MOVED()", "rename from cmd/z.go")), sd)
check("shown_diff: with the vendor check not required, nothing is left out", r.shown_diff(VDIFF, False) == VDIFF, "")
ran = []
RULES_GOT = []
def ruleset(*contexts):
    return [{"type": "required_status_checks", "parameters": {"required_status_checks": [
        {"context": c, "integration_id": 15368} for c in contexts]}}]
RULES_VENDOR = ruleset("lint", "vendor")
RULES_NO_VENDOR = ruleset("lint", "test")
def gather_diff(diff, required, sha="a" * 40, rules="default"):
    # required: True/False = main's ruleset lists `vendor` / does not; rules: the answer of the ruleset read itself
    # (a JSON value, or None for a read that failed), overriding that
    del ran[:]
    d = tempfile.mkdtemp()
    u = os.path.join(d, "u.json")
    json.dump([{"name": "a/b", "from": "1.0.0", "to": "1.1.0", "major": True, "kind": "not-major"}], open(u, "w"))
    class A: pass
    a = A(); a.pr, a.sha, a.base, a.updates, a.out = 7, sha, "main", u, os.path.join(d, "out")
    saved = (r._run, r.release_notes, r.our_usage, r._gh_json)
    del RULES_GOT[:]
    if rules == "default":
        rules = RULES_VENDOR if required else RULES_NO_VENDOR
    def gh_json(args):
        if args == ["repos/%s/rules/branches/main" % (os.environ.get("GITHUB_REPOSITORY") or "{owner}/{repo}")]:
            RULES_GOT.append(args)
            return rules
        return [commit("a")]
    r._run = lambda cmd: (ran.append(cmd) or (diff, 0))
    r._gh_json = gh_json
    r.release_notes = lambda n, o, nw: ("notes\n", 1)
    r.our_usage = lambda n: "usage\n"
    try:
        with _gcl.redirect_stdout(_gio.StringIO()), _gcl.redirect_stderr(_gio.StringIO()) as err:
            try:
                r.cmd_gather(a); code = 0
            except SystemExit as e:
                code = e.code
        return code, (open(os.path.join(a.out, "bundle.md")).read()
              if os.path.exists(os.path.join(a.out, "bundle.md")) else None), err.getvalue()
    finally:
        r._run, r.release_notes, r.our_usage, r._gh_json = saved
# well over the 20000 the diff used to be cut at
big = "diff --git a/x b/x\n" + "".join("+line %06d of what the pull request changes\n" % i for i in range(1200))
code, b, _ = gather_diff(big, False)
check(
      "gather: a diff of %d characters reaches the readers whole: its last line is in the bundle and nothing says "
      "truncated" % len(big),
      code == 0 and "+line 001199 of what the pull request changes" in b and "truncated" not in b, code)
over = "diff --git a/x b/x\n" + "+" + "y" * r.CAP_DIFF + "\n"
code, b, err = gather_diff(over, False)
check("gather: a diff over the readers' limit is never cut: exit 3, no bundle, so no reader and no verdict",
      code == 3 and b is None and "over the %d" % r.CAP_DIFF in err, (code, err))
vend = ("diff --git a/go.mod b/go.mod\n+require a/b v1.1.0\n"
        + "diff --git a/vendor/a/b/x.go b/vendor/a/b/x.go\n--- a/vendor/a/b/x.go\n+++ b/vendor/a/b/x.go\n"
        "@@ -1 +1,2 @@\n"
        + "+" + "y" * r.CAP_DIFF + "\n")
code, b, _ = gather_diff(vend, True)
check(
      "gather: a module bump whose vendored files alone exceed the limit is judged: go.mod whole, the vendored file "
      "by header",
      code == 0 and "+require a/b v1.1.0" in b
      and "a vendored module file: 1 added and 0 removed line(s) not shown" in b and "yyyy" not in b, code)
code, b, _ = gather_diff(vend, False)
check(
      "gather: the same bump while `vendor` is NOT a required check is shown whole, so it is over the limit: no "
      "bundle", code == 3 and b is None, code)

# REQ-DEP-001-AC2: vendored files are given by header only while main's ruleset lists the vendor check, read once at
# gather time; a read that fails, or a ruleset without vendor, shows them in full
code, b, _ = gather_diff(vend, True)
check("gather: main's ruleset lists `vendor` -> a vendored file is given by its header and a count of the lines not shown",
      code == 0 and "a vendored module file: 1 added and 0 removed line(s) not shown" in b and "yyyy" not in b, code)
code, b, _ = gather_diff(VDIFF, False)
check("gather: main's ruleset lists checks but not `vendor` -> vendored files are shown in full",
      code == 0 and "+new()" in b and "+more()" in b and "not shown" not in b, code)
code, b, _ = gather_diff(VDIFF, True, rules=[])
check("gather: main's ruleset has no rules at all -> vendored files are shown in full",
      code == 0 and "+new()" in b and "not shown" not in b, code)
code, b, _ = gather_diff(VDIFF, True, rules=[{"type": "pull_request", "parameters": {}}])
check("gather: main's ruleset has no required_status_checks rule -> vendored files are shown in full",
      code == 0 and "+new()" in b and "not shown" not in b, code)
code, b, _ = gather_diff(VDIFF, True, rules=ruleset())
check("gather: main's ruleset lists an empty set of required checks -> vendored files are shown in full",
      code == 0 and "+new()" in b and "not shown" not in b, code)
code, b, _ = gather_diff(VDIFF, True, rules=ruleset("lint") + ruleset("vendor"))
check("gather: `vendor` listed in a second required_status_checks rule -> vendored files are given by header",
      code == 0 and "+new()" not in b and "x.go b/vendor/a/b/x.go\n(a vendored module file:" in b, code)
code, b, _ = gather_diff(VDIFF, True, rules=None)
check("gather: the ruleset read fails -> vendored files are shown in full",
      code == 0 and "+new()" in b and "+more()" in b and "not shown" not in b, code)
code, b, _ = gather_diff(VDIFF, True, rules={"message": "Not Found"})
check("gather: the ruleset answer is not a list of rules -> vendored files are shown in full",
      code == 0 and "+new()" in b and "not shown" not in b, code)
code, b, _ = gather_diff(VDIFF, True, rules=[{"type": "required_status_checks", "parameters": {}}, "x", None])
check("gather: a ruleset answer with malformed entries lists no vendor -> shown in full, no crash",
      code == 0 and "+new()" in b and "not shown" not in b, code)
code, b, _ = gather_diff(vend, False, rules=None)
check("gather: the ruleset read fails and the vendored file alone is over the limit -> exit 3, no bundle",
      code == 3 and b is None, code)
code, b, _ = gather_diff(VDIFF, True)
check("gather: the ruleset is read once per gather, as repos/<repo>/rules/branches/main",
      code == 0 and len(RULES_GOT) == 1, RULES_GOT)

# --- the verdict's commit (REQ-DEP-001-AC2): the diff is GitHub's diff of exactly that commit against main, read by
# its id
code, b, _ = gather_diff("diff --git a/x b/x\n+one\n", False)
check(
      "gather: the diff is read as compare/main...<the commit's full id>, with gh api and nothing else (never the "
      "pull request's diff of the moment)",
      code == 0
      and ran
      == [
      ["gh", "api", "-H", "Accept: application/vnd.github.diff",
      "repos/%s/compare/main...%s" % (os.environ.get("GITHUB_REPOSITORY") or "{owner}/{repo}", "a" * 40)]], ran)
check("gather: the bundle names the commit it is for, in its title and over the diff",
      b.startswith("# Bundle for Dependabot PR #7 at its head %s\n" % ("a" * 40))
      and "every commit above: %s against main)" % ("a" * 40) in b, b[:200])
code, b, err = gather_diff("diff --git a/x b/x\n+one\n", False, sha="b" * 40)
check(
      "gather: the pull request's commits end at another commit than the one the verdict is for -> exit 5, no diff "
      "read, no bundle",
      code == 5 and b is None and ran == [] and "moved" in err, (code, ran, err))
for bad_sha in ("main", "a" * 39, "A" * 40, "refs/pull/7/head"):
    code, b, err = gather_diff("diff --git a/x b/x\n+one\n", False, sha=bad_sha)
    check("gather: %r is not a full commit id -> exit 3, nothing read, no bundle" % bad_sha,
          code == 3 and b is None and ran == [], (code, ran))

# --- a binary file's bytes are not in a diff: gather refuses such a diff, with the test same-diff uses
# (REQ-DEP-001-AC2)
BIN_FILE = ("diff --git a/go.mod b/go.mod\n+require a/b v1.1.0\ndiff --git a/tool.bin b/tool.bin\nindex 1..2 100755\n"
            "Binary files a/tool.bin and b/tool.bin differ\n")
code, b, err = gather_diff(BIN_FILE, False)
check("gather: a diff that names a changed binary file -> exit 3, no bundle (the readers cannot be given its bytes)",
      code == 3 and b is None and "binary file" in err, (code, err))
code, b, err = gather_diff("diff --git a/x.bin b/x.bin\nindex 1..2 100644\nGIT binary patch\nliteral 3\n", False)
check("gather: a git binary patch -> exit 3, no bundle", code == 3 and b is None and "binary file" in err, (code, err))
code, b, _ = gather_diff(
      "diff --git a/x b/x\n+Binary files are mentioned in a changed line\n-GIT binary patch, said a removed line\n",
      False)
check("gather: the words inside a changed line are not a binary file: bundled",
      code == 0 and "+Binary files are mentioned" in b, code)
VBIN = ("diff --git a/go.mod b/go.mod\n+require a/b v1.1.0\n"
        "diff --git a/vendor/a/b/data.bin b/vendor/a/b/data.bin\nindex 1..2 100644\n"
        "Binary files a/vendor/a/b/data.bin and b/vendor/a/b/data.bin differ\n")
code, b, _ = gather_diff(VBIN, True)
check(
      "gather: a binary file under vendor/ while the vendor check is required is shown by its header like any "
      "vendored file (that check compares its bytes): bundled",
      code == 0 and "diff --git a/vendor/a/b/data.bin b/vendor/a/b/data.bin\n(a vendored module file:" in b
      and "Binary files" not in b, code)
code, b, _ = gather_diff(VBIN, False)
check("gather: the same vendored binary file while the vendor check is NOT required -> exit 3, no bundle",
      code == 3 and b is None, code)
_src = open(os.environ["REVIEWER_PY"]).read()
check("gather and same-diff use one test for a binary file",
      r._has_binary(BIN_FILE) and "_has_binary(texts[0])" in _src and "_has_binary(diff)" in _src, "")
# SCF rule 7: _has_binary is true only when a line of the diff starts with "Binary files " or "GIT binary patch"
for name, diff, want in (
        ("a Binary files line", "diff --git a/t.bin b/t.bin\nBinary files a/t.bin and b/t.bin differ\n", True),
        ("a GIT binary patch line", "diff --git a/t.bin b/t.bin\nGIT binary patch\nliteral 3\n", True),
        ("the words Binary files in an added line", "diff --git a/n.md b/n.md\n+Binary files are not shown\n", False),
        ("the words Binary files in a context line", "diff --git a/n.md b/n.md\n Binary files are not shown\n", False),
        ("the words GIT binary patch in a removed line", "diff --git a/n.md b/n.md\n-GIT binary patch\n", False),
        ("the words Binary files in the middle of a line",
         "diff --git a/n.md b/n.md\n@@ -1 +1 @@ see Binary files here\n", False),
        ("a diff with no binary line", "diff --git a/go.mod b/go.mod\n+require a/b v1.1.0\n", False)):
    check("_has_binary: %s -> %s" % (name, want), r._has_binary(diff) is want, r._has_binary(diff))
# _is_vendored is true only for the header of a file under vendor/ that is not renamed, with no space in its new path
for name, head, want in (
        ("a vendor file header", "diff --git a/vendor/x/y.go b/vendor/x/y.go", True),
        ("a file outside vendor/", "diff --git a/go.mod b/go.mod", False),
        ("a rename from vendor/ to another path", "diff --git a/vendor/x/y.go b/other/y.go", False),
        ("a rename from another path into vendor/", "diff --git a/other/y.go b/vendor/x/y.go", False),
        ("a vendor-like path that is not vendor/", "diff --git a/vendors/x b/vendors/x", False),
        ("a new path with a space", "diff --git a/vendor/x b/vendor/x y", False),
        ("a line that is not a header", "+diff --git a/vendor/x b/vendor/x", False)):
    check("_is_vendored: %s -> %s" % (name, want), r._is_vendored(head) is want, r._is_vendored(head))

# --- same-diff: the spend guard's proof that two heads change main in the same way (REQ-DEP-001-AC11)
D1 = ("diff --git a/go.mod b/go.mod\nindex 1..2 100644\n--- a/go.mod\n+++ b/go.mod\n@@ -1 +1 @@\n"
      "-require a/b v1.0.0\n+require a/b v1.1.0\n")
def same(diffs, fail=()):
    asked = []
    saved = r._run
    r._run = lambda cmd: (asked.append(cmd)
          or (("", 1) if cmd[-1].rsplit("...", 1)[1] in fail else (diffs[cmd[-1].rsplit("...", 1)[1]], 0)))
    try:
        return r.same_diff("o/r", "main", ["old", "new"]) + (asked,)
    finally:
        r._run = saved
ok, why, asked = same({"old": D1, "new": D1})
check("same-diff: byte for byte the same diff against main -> the same", ok is True, why)
check("same-diff: both diffs are GitHub's diff of the commit against its merge base with main, read and nothing else",
      asked
      == [["gh", "api", "-H", "Accept: application/vnd.github.diff", "repos/o/r/compare/main...%s" % x]
      for x in ("old", "new")], asked)
for name, new in (("one more changed line", D1 + "+one more\n"), ("another version", D1.replace("v1.1.0", "v1.1.1")),
      ("a shifted hunk", D1.replace("@@ -1 +1 @@", "@@ -2 +2 @@")),
                  ("a mode change",
                  D1.replace("index 1..2 100644\n", "old mode 100644\nnew mode 100755\nindex 1..2\n")),
                  ("one byte of trailing space", D1 + " ")):
    ok, why, _ = same({"old": D1, "new": new})
    check("same-diff: %s -> not the same" % name, ok is False and "differ" in why, why)
ok, why, _ = same({"old": D1, "new": D1}, fail=("old",))
check("same-diff: a diff that cannot be read -> not the same", ok is False and "could not be read" in why, why)
ok, why, _ = same({"old": "", "new": ""})
check("same-diff: two empty diffs -> not the same (an empty answer is not a diff)", ok is False, why)
BIN = "diff --git a/x.bin b/x.bin\nindex 1..2 100644\nBinary files a/x.bin and b/x.bin differ\n"
ok, why, _ = same({"old": BIN, "new": BIN})
check("same-diff: the same text naming a binary file -> not the same (the bytes are not in a diff)",
      ok is False and "binary" in why, why)
GBIN = "diff --git a/x.bin b/x.bin\nindex 1..2 100644\nGIT binary patch\nliteral 3\n"
ok, why, _ = same({"old": GBIN, "new": GBIN})
check("same-diff: a git binary patch -> not the same", ok is False and "binary" in why, why)
TXT = D1 + "+Binary files are mentioned in a changed line\n"
ok, why, _ = same({"old": TXT, "new": TXT})
check("same-diff: the words 'Binary files' inside a changed line are not a binary file", ok is True, why)
HUGE = "diff --git a/x b/x\n+" + "y" * r.CAP_DIFF + "\n"
ok, why, _ = same({"old": HUGE, "new": HUGE})
check("same-diff: over the readers' limit -> not the same", ok is False and "over" in why, why)
check("is_major: v1.2.3 -> v2.0.0", r.is_major("v1.2.3", "v2.0.0") is True)
check("is_major: 0.21.0 -> 0.22.0 is not", r.is_major("0.21.0", "0.22.0") is False)
check("is_major: unparseable is not", r.is_major("latest", "stable") is False)

# --- release-note range (floating major pins) and release_notes with _gh_json stubbed
V = r._vertuple
got = [t for t in ("v4.2.0", "v5.0.0", "v6.1.0", "v7.0.0", "v7.0.1", "v8.0.0") if r.in_range(V(t), V("4"), V("7"))]
check("range 4 -> 7 = every 5.x..7.x, no 4.x, no 8", got == ["v5.0.0", "v6.1.0", "v7.0.0", "v7.0.1"], got)
got = [t for t in ("v5.6.0", "v5.6.1", "v6.0.0", "v7.0.0", "v7.0.1") if r.in_range(V(t), V("5.6.0"), V("7.0.0"))]
check("range 5.6.0 -> 7.0.0 is exact", got == ["v5.6.1", "v6.0.0", "v7.0.0"], got)
r._gh_json = lambda args: [{"tag_name": "v7.0.0", "name": "seven", "body": "removed input foo"},
                           {"tag_name": "v4.3.0", "name": "old", "body": "not ours"},
                           {"tag_name": "v5.0.0", "name": "five", "body": "node24"}]
text, n = r.release_notes("actions/checkout", "4", "7")
check("release_notes: in-range releases oldest first, counted",
      n == 2 and text.index("v5.0.0") < text.index("v7.0.0") and "v4.3.0" not in text, (n, text))
r._gh_json = lambda args: [{"tag_name": "v3.0.0", "body": "older"}]
text, n = r.release_notes("actions/checkout", "4", "7")
check("release_notes: none found is said, count 0", n == 0 and "no upstream release notes found" in text, (n, text))
r._gh_json = lambda args: None
text, n = r.release_notes("actions/checkout", "4", "7")
check("release_notes: a failed API read is UNAVAILABLE (count None), never 'none found' (owner, Oct 1)",
      n is None and "UNAVAILABLE" in text and "no upstream release notes found" not in text, (n, text))
_newer = [{"tag_name": "v9.%d.0" % i, "body": "later"} for i in range(100)]
r._gh_json = lambda args: (_newer if args[0].endswith(("&page=1", "&page=2", "&page=3"))
                           else [{"tag_name": "v7.0.0", "body": "the one"}, {"tag_name": "v4.0.0", "body": "old"}])
text, n = r.release_notes("actions/checkout", "4", "7")
check("release_notes: an in-range release on page 4 is found, never 'none found' (round 1 B2)", n == 1 and "the one" in text, (n, text[:120]))
_bp = [{"tag_name": "v9.%d.0" % i, "body": "later"} for i in range(99)] + [{"tag_name": "v4.2.1", "body": "backport"}]
r._gh_json = lambda args: (_bp if args[0].endswith("&page=1") else
                           [{"tag_name": "v5.0.0", "body": "removed foo"}, {"tag_name": "nightly", "body": "n"},
                            {"tag_name": "codeql-bundle-20260101", "body": "b"}] if args[0].endswith("&page=2") else [])
text, n = r.release_notes("actions/checkout", "4.2.2", "7")
check("release_notes: a backport interleaved on page 1 never ends the read early; v5.0.0 on page 2 is found (round 2 B2)",
      n == 1 and "removed foo" in text, (n, text[:120]))
check("release_notes: non-version tags (nightly, codeql-bundle-*) never crash the read (round 2 Sonnet)", True, "")
r._gh_json = lambda args: _newer
text, n = r.release_notes("actions/checkout", "4", "7")
check("release_notes: pages run out before the old version is reached -> UNAVAILABLE (round 1 B2)", n is None and "UNAVAILABLE" in text, (n, text[:120]))
text, n = r.release_notes("golang", "`3f3c01a`", "`9e8d7c6`")
check("release_notes: non-GitHub dependency is said, count 0", n == 0 and "not a GitHub-hosted" in text, (n, text))

# --- normalize_findings: errors, never a pass
f, e = r.normalize_findings({"findings": [{"severity": "critical", "title": "x"}]})
check("unknown severity is an error", f is None and "no known severity" in e, (f, e))
f, e = r.normalize_findings({"verdict": "fine"})
check("missing findings list is an error", f is None and e, (f, e))
f, e = r.normalize_findings(None)
check("unparseable answer is an error", f is None and e, (f, e))
f, e = r.normalize_findings({"findings": ["just a string"]})
check("non-object finding is an error", f is None and e, (f, e))
f, e = r.normalize_findings({"findings": [{"severity": "noise", "title": "n"}, {"severity": "Breaks-Us", "title": "b"},
                                          {"severity": "check", "title": "c"}]})
check("valid answer ranked breaks-us, check, noise (case-insensitive)",
      e is None and [x["severity"] for x in f] == ["breaks-us", "check", "noise"], (f, e))
f, e = r.normalize_findings(r.parse_answer('```json\n{"findings": []}\n```'))
check("one object in one code fence = read, nothing found", e is None and f == [], (f, e))
f, e = r.normalize_findings(r.parse_answer('{"findings": []}'))
check("bare object = read, nothing found", e is None and f == [], (f, e))
f, e = r.normalize_findings(r.parse_answer('{"findings": [], "unfinished": {"findings": []}'))
check("truncated answer is an error, not an inner object (round-1 P1)", f is None and e, (f, e))
f, e = r.normalize_findings(r.parse_answer('{"findings": []}\n{"findings": [{"severity": "breaks-us", "title": "x"}]}'))
check("two objects is an error, never the first one only", f is None and e, (f, e))
f, e = r.normalize_findings(r.parse_answer('Here you go:\n{"findings": []}'))
check("prose around the object is an error", f is None and e, (f, e))
f, e = r.normalize_findings({"findings": [{"severity": "claude-opus-9 says critical", "title": "x"}]})
check("the unknown-severity error never echoes the value", f is None and "claude" not in e.lower() and "opus" not in e.lower(), e)
os.environ["AUDITOR_MODEL_FALLBACK"] = "Secret-Model-X"
f, e = r.normalize_findings({"findings": [{"severity": "SECRET-MODEL-X", "title": "x"}]})
check("a configured identifier in a transformed severity never reaches the error", f is None and "secret-model-x" not in e.lower(), e)
f, e = r.normalize_findings({"findings": [{"severity": 3, "title": "x"}]})
check("a non-string severity is an error", f is None and e, (f, e))
f, e = r.normalize_findings(r.parse_answer('{"findings": [], "error": "I could not complete this review: the bundle was too long."}'))
check("an extra top-level field (a declared failure) is an error, never a clean answer (round-3 P1)", f is None and e, (f, e))
f, e = r.normalize_findings(r.parse_answer('{"findings": [], "more_findings": [{"severity": "breaks-us", "title": "x"}]}'))
check("a second findings-like list is an error (round-3 P1)", f is None and e, (f, e))
f, e = r.normalize_findings({"findings": [{"severity": "check", "title": "t", "verdict": "safe to merge"}]})
check("a finding with a field outside the schema is an error", f is None and e, (f, e))
f, e = r.normalize_findings({"findings": [{"severity": "check", "title": "t", "why": {"error": "I could not complete the review"}}]})
check("a non-text field value is an error, never stringified (round-4 P1)", f is None and e, (f, e))
f, e = r.normalize_findings({"findings": [{"severity": "noise", "title": ["a"]}]})
check("a list-valued field is an error", f is None and e, (f, e))
f, e = r.normalize_findings(r.parse_answer('{"findings": [{"severity": "breaks-us", "title": "x"}], "findings": []}'))
check("duplicate findings key is an error, never the later empty list (round-2 P1)", f is None and e, (f, e))
f, e = r.normalize_findings(r.parse_answer('{"findings": [{"severity": "breaks-us", "severity": "noise", "title": "x"}]}'))
check("duplicate severity key is an error (round-2 P1)", f is None and e, (f, e))
os.environ["AUDITOR_MODEL_PRIMARY"] = "Private-Model-X"
check("mask: a configured identifier in ANY letter case is redacted (owner, Oct 1)",
      r.mask("uses PRIVATE-model-x and private-model-X") == "uses <AUDITOR_MODEL_PRIMARY> and <AUDITOR_MODEL_PRIMARY>", r.mask("uses PRIVATE-model-x and private-model-X"))
import tempfile as _tf
_ev = _tf.mkdtemp(); os.makedirs(os.path.join(_ev, "pr-99"))
open(os.path.join(_ev, "pr-99", "bundle.md"), "w").write("notes: PRIVATE-MODEL-X and Claude\n")
open(os.path.join(_ev, "candidates.txt"), "w").write("99 abc none\n")
open(os.path.join(_ev, "pr-99", "reader-X.json"), "w").write('{"raw": "\\u0050RIVATE-MODEL-X said so"}')
r.mask_tree(_ev)
_j = json.load(open(os.path.join(_ev, "pr-99", "reader-X.json")))
open(os.path.join(_ev, "pr-99", "reader-Y.json"), "w").write(json.dumps({"raw": '{"findings": [{"title": "\\u0050RIVATE-MODEL-X"}]}'}))
r.mask_tree(_ev)
_y = json.load(open(os.path.join(_ev, "pr-99", "reader-Y.json")))["raw"]
check("mask_tree: an identifier escaped inside the raw answer (JSON in a JSON string) is masked (round 2 B3)",
      "PRIVATE-MODEL-X" not in json.loads(_y)["findings"][0]["title"].upper(), _y)
check("mask: \\uXXXX escapes are decoded before masking", "PRIVATE" not in r.mask("\\u0050RIVATE-MODEL-X").upper(), r.mask("\\u0050RIVATE-MODEL-X"))
check("mask_tree: a JSON-escaped identifier is masked after decoding (round 1 B3)",
      "PRIVATE-MODEL-X" not in json.dumps(_j, ensure_ascii=False).upper(), _j)
_b = open(os.path.join(_ev, "pr-99", "bundle.md")).read()
check("mask_tree: the evidence bundle is masked in place before upload (owner, Oct 1)",
      "PRIVATE" not in _b.upper().replace("<AUDITOR_MODEL_PRIMARY>", "") and "Claude" not in _b and "<AUDITOR_MODEL_PRIMARY>" in _b, _b)
del os.environ["AUDITOR_MODEL_PRIMARY"]
check("mask: plain vendor and model names", r.mask("As Claude (Anthropic), like GPT-4o or Gemini") ==
      "As <model> (<model>), like <model> or <model>", r.mask("As Claude (Anthropic), like GPT-4o or Gemini"))

# --- usage: a workflow hit comes with its whole step (inputs included); others as is
wf = ["jobs:", "  a:", "    steps:", "      - name: get", "        uses: actions/checkout@v4", "        with:",
      "          fetch-depth: 0", "          persist-credentials: false", "", "      - run: echo next"]
check("step_context: from the `- ` to the step's end, inputs included", r.step_context(wf, 4) == (3, 7), r.step_context(wf, 4))
txt = r.usage_blocks([".github/workflows/x.yml:5:        uses: actions/checkout@v4", "go.mod:3:require x v1"],
                     lambda p: wf)
check("usage_blocks: numbered step with fetch-depth and persist-credentials; non-workflow hit kept",
      ".github/workflows/x.yml:7:           fetch-depth: 0" in txt and "persist-credentials" in txt
      and "echo next" not in txt and "go.mod:3:require x v1" in txt, txt)
txt = r.usage_blocks([".github/workflows/x.yml:5:  uses: a", ".github/workflows/x.yml:7:  fetch-depth: 0"], lambda p: wf)
check("usage_blocks: two hits in one step print it once", txt.count("uses: actions/checkout@v4") == 1, txt)

# --- mask: no model id or configured identifier reaches a finding
os.environ["AUDITOR_MODEL_PRIMARY"] = "some-private-model-7"
f, e = r.normalize_findings({"findings": [{"severity": "check", "title": "as claude-opus-9-9 I think",
                                           "why": "some-private-model-7 says so; Bearer abcdefghij"}]})
check("mask: model ids and bearer tokens redacted in findings",
      e is None and "claude-" not in json.dumps(f) and "some-private-model-7" not in json.dumps(f)
      and "abcdefghij" not in json.dumps(f) and "<model-id>" in f[0]["title"], f)

# --- answer_of: how the answer ended (first live run: every primary answer cut off mid-JSON)
class B:
    def __init__(self, t, x=""): self.type, self.text = t, x
class U:
    output_tokens = 2048
class M:
    def __init__(self, blocks, stop, usage=True): self.content, self.stop_reason, self.usage = blocks, stop, (U() if usage else None)
t, m, e = r.answer_of(M([B("text", '{"findings": [{"severity": "check", "title": "Action internals upgraded to ')], "max_tokens"))
check("answer_of: cut off at the token limit is an explicit error (live run 36640316796)",
      e and "token limit" in e and m["stop_reason"] == "max_tokens" and m["output_tokens"] == 2048, (e, m))
t, m, e = r.answer_of(M([B("thinking")], "max_tokens"))
check("answer_of: reasoning only, no text, at the limit -> the token-limit error", e and "token limit" in e, (e, m))
t, m, e = r.answer_of(M([B("thinking")], "end_turn"))
check("answer_of: no text block -> 'no text', block types recorded", e and "no text" in e and m["blocks"] == ["thinking"], (e, m))
t, m, e = r.answer_of(M([B("thinking"), B("text", '{"findings": []}')], "end_turn", usage=False))
check("answer_of: reasoning then a complete answer -> the text only, no error", e is None and t == '{"findings": []}', (t, e))
for stop in ("refusal", "stop_sequence", "pause_turn", None):
    t, m, e = r.answer_of(M([B("text", '{"findings": []}')], stop))
    check("answer_of: a clean-looking answer that ended %r is an error, never a clean read (backfill r2 B2)" % (stop,),
          e and "did not finish normally" in e and m["stop_reason"] == stop, (e, m))
check("the reader budget is well above the 2048 that cut every answer", r.MAX_TOKENS >= 16000, r.MAX_TOKENS)

# --- decide: mechanical
clean = lambda n: {"reader": n, "findings": [{"severity": "check", "title": "t"}], "error": None}
brk = {"reader": "B", "findings": [{"severity": "breaks-us", "title": "removed foo"}], "error": None}
err = {"reader": "B", "findings": None, "error": "model-call step failed"}
d = r.decide([clean("A"), clean("B")])
check("decide: both clean -> merge", d["decision"] == "merge" and d["breaks_us"] == [], d)
d = r.decide([clean("A"), brk])
check("decide: one breaks-us -> hold, attributed", d["decision"] == "hold" and d["breaks_us"][0]["reader"] == "B", d)
d = r.decide([clean("A"), err])
check("decide: one reader errored -> error", d["decision"] == "error" and "model-call" in d["reason"], d)
d = r.decide([brk, dict(err, reader="A")])
check("decide: breaks-us + an error -> HOLD, attributed; the errored reader is carried with its error (owner, Oct 1)",
      d["decision"] == "hold" and d["breaks_us"][0]["reader"] == "B"
      and any(x["reader"] == "A" and x.get("error") for x in d["readers"]), d)
import tempfile as _tf2
_dd = _tf2.mkdtemp(); json.dump(brk, open(os.path.join(_dd, "reader-AUDITOR_MODEL_PRIMARY.json"), "w"))
class _DA: reader = [os.path.join(_dd, "reader-AUDITOR_MODEL_PRIMARY.json"), os.path.join(_dd, "reader-AUDITOR_MODEL_FALLBACK.json")]; out = os.path.join(_dd, "d.json")
import io as _io, contextlib as _cl
with _cl.redirect_stdout(_io.StringIO()):
    r.cmd_decide(_DA)
_d = json.load(open(_DA.out))
check("decide: a missing answer file is an errored reader, and the other's breaks-us still holds (round 1 B4)",
      _d["decision"] == "hold" and any(x["reader"] == "AUDITOR_MODEL_FALLBACK" and "no answer" in x.get("error", "") for x in _d["readers"]), _d)
d = r.decide([err, dict(err, reader="A")])
check("decide: two errors and no breaks-us -> error (no verdict, retry)", d["decision"] == "error", d)
d = r.decide([clean("A")] + [{"reader": "B", "findings": None, "error": None}])
check("decide: a reader with no findings and no error -> error", d["decision"] == "error", d)
check("decide: no readers -> error", r.decide([])["decision"] == "error")

# rc-5a astra R9: the bundle marks an update MAJOR or FLAGGED and the program sends both to the readers, so the prompt asks for findings for both
_pt = open(os.path.join(os.path.dirname(os.environ["REVIEWER_PY"]), "..", ".github", "policy", "dependabot-reviewer-prompt.txt")).read()
check("prompt: the task asks for findings for each update, of any kind (main: every Dependabot pull request is read)",
      "for each update, of any kind" in _pt and "for each MAJOR update" not in _pt)

print("----")
print("dependabot-reviewer: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
PY
py_rc=$?
# The act, candidates, settle and streak steps of dependabot-reviewer.yml were tested here; that workflow is deleted
# (Dependabot pull requests are lane work), so only the program's own behaviour above is tested.
exit "$py_rc"
