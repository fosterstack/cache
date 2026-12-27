package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
)

// A test file says which ACs it proves in a comment line `proves: <AC>[, <AC>...]`, optionally
// followed by ` — ` and prose. The line is `#` in shell and Python files and `//` in Go files.

func isTestFile(path string) bool {
	name := filepath.Base(path)
	return strings.HasSuffix(name, "-test.sh") ||
		strings.HasSuffix(name, "_test.go") ||
		(strings.HasPrefix(name, "test_") && strings.HasSuffix(name, ".py"))
}

// testFiles lists the test files in the repository, never looking inside .git. A directory it
// cannot read is an error, so it never counts as holding no tests.
func testFiles() (files, errs []string) {
	_ = filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s cannot be read while looking for test files: %v", path, err))
			return nil
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if d.Type()&os.ModeSymlink != 0 {
			// the walk does not follow links, so a test file or test directory behind one would go unseen
			if isTestFile(path) {
				errs = append(errs, fmt.Sprintf(
					"%s is a test-named symlink (never followed; a test file must be a regular file)", path))
			} else if info, err := os.Stat(path); err == nil && info.IsDir() {
				errs = append(errs, fmt.Sprintf(
					"%s is a symlinked directory (never followed; test files behind it would go unseen)", path))
			}
			return nil
		}
		if d.Type().IsRegular() && isTestFile(path) {
			files = append(files, filepath.ToSlash(path))
		}
		return nil
	})
	return files, errs
}

func declaredACs(file string) (acs, problems []string, err error) {
	content, err := os.ReadFile(file)
	if err != nil {
		return nil, nil, err
	}
	commentMarker := "#"
	if strings.HasSuffix(file, ".go") {
		commentMarker = "//"
	}
	lines := strings.Split(strings.TrimPrefix(string(content), "\uFEFF"), "\n")
	inHeader := headerLines(file, content, lines)
	for i, line := range lines {
		marker, rest, isProves := splitProvesLine(line)
		if !isProves {
			continue
		}
		where := fmt.Sprintf("%s:%d", file, i+1)
		declared, wellFormed := parseDeclaration(rest)
		switch {
		case !inHeader[i]:
			problems = append(problems, where+
				": a `proves` line outside the file's header (a heredoc, string or docstring is never a declaration)")
		case marker != commentMarker:
			problems = append(problems, fmt.Sprintf(
				"%s: a `proves` declaration must be a %q comment in this file", where, commentMarker))
		case !wellFormed:
			problems = append(problems, fmt.Sprintf(
				"%s: a malformed `proves` declaration (want `proves: <AC>[, <AC>]`, optional ` — prose`): %q",
				where, strings.TrimSpace(line)))
		default:
			acs = append(acs, declared...)
		}
	}
	return acs, problems, nil
}

const spaces = " \t\n\r\f"

func splitProvesLine(line string) (marker, rest string, ok bool) {
	line = strings.TrimLeft(line, spaces)
	for _, candidate := range []string{"#", "//"} {
		after, found := strings.CutPrefix(line, candidate)
		if !found {
			continue
		}
		after, found = strings.CutPrefix(strings.TrimLeft(after, spaces), "proves")
		if !found || (after != "" && strings.ContainsRune(wordCharacters, rune(after[0]))) {
			return "", "", false
		}
		return candidate, after, true
	}
	return "", "", false
}

const (
	digits         = "0123456789"
	wordCharacters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_" + digits
)

func parseDeclaration(rest string) (acs []string, ok bool) {
	list, isDeclaration := strings.CutPrefix(rest, ": ")
	if !isDeclaration {
		return nil, false
	}
	list, _, _ = strings.Cut(list, " — ")
	acs = strings.Split(list, ", ")
	for _, ac := range acs {
		if !isACID(ac) {
			return nil, false
		}
	}
	return acs, true
}

func isACID(s string) bool {
	parts := strings.Split(s, "-")
	if len(parts) != 4 || parts[0] != "REQ" {
		return false
	}
	group, number, ac := parts[1], parts[2], parts[3]
	acNumber, hasACPrefix := strings.CutPrefix(ac, "AC")
	return onlyUses(group, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"+digits) &&
		len(number) == 3 && onlyUses(number, digits) &&
		hasACPrefix && onlyUses(acNumber, digits)
}

func onlyUses(s, allowed string) bool {
	return s != "" && strings.Trim(s, allowed) == ""
}

// headerLines marks the lines where a declaration may stand: the comment block at the top of the file
// (after a shebang), and in Go the comments before the package clause and the doc comment of each
// top-level Test function. A `proves` line anywhere else, such as in a string, is not a declaration.
// A Go file that does not parse has no header.
func headerLines(file string, content []byte, lines []string) map[int]bool {
	inHeader := map[int]bool{}
	if !strings.HasSuffix(file, ".go") {
		for i, line := range lines {
			text := strings.TrimSpace(line)
			if i == 0 && strings.HasPrefix(text, "#!") {
				continue
			}
			if text != "" && !strings.HasPrefix(text, "#") && !strings.HasPrefix(text, "//") {
				break
			}
			inHeader[i] = true
		}
		return inHeader
	}
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, file, content, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return inHeader
	}
	markComments := func(group *ast.CommentGroup) {
		for _, c := range group.List {
			for line := fset.Position(c.Pos()).Line; line <= fset.Position(c.End()).Line; line++ {
				inHeader[line-1] = true
			}
		}
	}
	for _, group := range parsed.Comments {
		if group.End() < parsed.Package {
			markComments(group)
		}
	}
	for _, decl := range parsed.Decls {
		fn, isFunc := decl.(*ast.FuncDecl)
		if isFunc && fn.Recv == nil && fn.Doc != nil && strings.HasPrefix(fn.Name.Name, "Test") {
			markComments(fn.Doc)
		}
	}
	return inHeader
}

func shellTestProblem(ref, ac string) string {
	if !isTestFile(ref) || !isPlainRelativePath(ref) {
		return fmt.Sprintf("shell-test %s is not a test file in this repository", ref)
	}
	if info, err := os.Lstat(ref); err != nil || !info.Mode().IsRegular() {
		return fmt.Sprintf("shell-test %s does not exist", ref)
	}
	if runsThroughSymlink(ref) {
		return fmt.Sprintf("shell-test %s runs through a symlink", ref)
	}
	declared, problems, err := declaredACs(ref)
	if err != nil {
		return fmt.Sprintf("shell-test %s cannot be read: %v", ref, err)
	}
	if len(problems) > 0 {
		return problems[0]
	}
	for _, d := range declared {
		if d == ac {
			return ""
		}
	}
	return fmt.Sprintf("%s does not declare %s (a `# proves: %s` line)", ref, ac, ac)
}

func isPlainRelativePath(path string) bool {
	return path == filepath.Clean(path) && filepath.IsLocal(path)
}

func runsThroughSymlink(path string) bool {
	real, err := filepath.EvalSymlinks(path)
	return err != nil || real != path
}
