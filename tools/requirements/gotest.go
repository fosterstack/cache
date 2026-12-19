package main

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// goTestExists reports whether dir holds a Go test function called name that `go test` would run
// (REQ-REL-007-AC3). The Go toolchain decides which files count: `go list` is run for linux on amd64
// and arm64, each with cgo off and on, and the file must be a test file in all four runs. If `go list`
// fails or reports any error, the test does not count.
func goTestExists(dir, name string) bool {
	if !isPlainRelativeDir(dir) || name == "TestMain" || !isTestName(name) {
		return false
	}
	if real, err := filepath.EvalSymlinks(dir); err != nil || real != dir {
		return false
	}
	var inEveryBuild map[string]bool
	for _, arch := range []string{"amd64", "arm64"} {
		for _, cgo := range []string{"0", "1"} {
			files, ok := listTestFiles(dir, arch, cgo)
			if !ok {
				return false
			}
			inEveryBuild = keepCommon(inEveryBuild, files)
		}
	}
	for file := range inEveryBuild {
		path := filepath.Join(dir, file)
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && declaresTest(path, name) {
			return true
		}
	}
	return false
}

func isPlainRelativeDir(dir string) bool {
	return dir == filepath.Clean(dir) && !filepath.IsAbs(dir) && dir != ".." && !strings.HasPrefix(dir, "../")
}

// keepCommon returns the names in both sets. A nil first set means "no run yet", so it gives the second.
func keepCommon(first, second map[string]bool) map[string]bool {
	if first == nil {
		return second
	}
	common := map[string]bool{}
	for name := range first {
		if second[name] {
			common[name] = true
		}
	}
	return common
}

// isTestName is the rule `go test` uses: "Test", then nothing or a character that is not a lower-case letter.
func isTestName(name string) bool {
	rest, found := strings.CutPrefix(name, "Test")
	if !found {
		return false
	}
	first, _ := utf8.DecodeRuneInString(rest)
	return rest == "" || !unicode.IsLower(first)
}

// declaresTest reports whether the file declares a top-level function called name that is a test:
// no receiver, no type parameters, no results, and one parameter of type *testing.T. `go list`
// rejects most wrong signatures but only reads the spelling `*T`, so the type is checked here.
func declaresTest(path, name string) bool {
	if parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution); err == nil {
		wantType := "*" + testingImportName(parsed) + ".T"
		for _, decl := range parsed.Decls {
			if fn, isFunc := decl.(*ast.FuncDecl); isFunc && fn.Name.Name == name && isTestSignature(fn, wantType) {
				return true
			}
		}
	}
	return false
}

func isTestSignature(fn *ast.FuncDecl, wantParamType string) bool {
	params := fn.Type.Params.List
	return fn.Recv == nil && fn.Type.TypeParams == nil && fn.Type.Results.NumFields() == 0 &&
		len(params) == 1 && len(params[0].Names) <= 1 && types.ExprString(params[0].Type) == wantParamType
}

// testingImportName is the name the file gives the "testing" import. A file without that import gets
// a name no expression can have, so nothing in it is a test.
func testingImportName(f *ast.File) string {
	for _, imp := range f.Imports {
		if imp.Path.Value == `"testing"` {
			if imp.Name != nil {
				return imp.Name.Name
			}
			return "testing"
		}
	}
	return "?"
}

// goListPackage is the part of `go list -json` output that is read here.
type goListPackage struct {
	TestGoFiles  []string
	XTestGoFiles []string
	Incomplete   bool
	Error        *struct{ Err string }
	DepsErrors   []struct{ Err string }
}

func (p goListPackage) hasErrors() bool {
	return p.Error != nil || p.Incomplete || len(p.DepsErrors) > 0
}

// testFileCache keeps the answers of one run, because each go-test mapping asks about the same few directories.
// The working directory is part of the key since the same relative path means different things in different tests.
var testFileCache = map[string]map[string]bool{}

// listTestFiles returns the test files `go list` reports for the package in dir on linux/<arch> with
// CGO_ENABLED=<cgo>. It returns false when go list fails or reports any error.
func listTestFiles(dir, arch, cgo string) (map[string]bool, bool) {
	abs, _ := filepath.Abs(dir)
	key := strings.Join([]string{arch, cgo, abs}, "\x00")
	files, cached := testFileCache[key]
	if !cached {
		files = runGoList(dir, arch, cgo)
		testFileCache[key] = files
	}
	return files, files != nil
}

// runGoList returns nil when the package, its test variants or their dependencies have any error.
func runGoList(dir, arch, cgo string) map[string]bool {
	goBin, err := exec.LookPath("go")
	if err != nil {
		return nil
	}
	cmdEnv := goListEnv(arch, cgo)
	list := func(args ...string) []goListPackage {
		cmd := exec.Command(goBin, append([]string{"list", "-e", "-json"}, args...)...)
		cmd.Dir = dir
		cmd.Env = cmdEnv
		out, err := cmd.Output()
		if err != nil {
			return nil
		}
		var packages []goListPackage
		decoder := json.NewDecoder(bytes.NewReader(out))
		for decoder.More() {
			var p goListPackage
			if err := decoder.Decode(&p); err != nil {
				return nil
			}
			packages = append(packages, p)
		}
		return packages
	}
	// Listing the package alone gives exactly its own files; a test variant cannot add one.
	self := list(".")
	if len(self) != 1 || self[0].hasErrors() {
		return nil
	}
	// Listing with -test also covers the test packages and the generated test main.
	withTests := list("-test", ".")
	if len(withTests) == 0 {
		return nil
	}
	for _, p := range withTests {
		if p.hasErrors() {
			return nil
		}
	}
	files := map[string]bool{}
	for _, name := range append(self[0].TestGoFiles, self[0].XTestGoFiles...) {
		files[name] = true
	}
	return files
}

// goListEnv is the caller's environment for the target platform, with nothing that changes which files
// count: no GOFLAGS, no tags, and GOENV=off so `go env -w` settings are not read.
func goListEnv(arch, cgo string) []string {
	var env []string
	for _, kv := range os.Environ() {
		switch name, _, _ := strings.Cut(kv, "="); name {
		case "GOOS", "GOARCH", "CGO_ENABLED", "GOFLAGS", "GOENV":
		default:
			env = append(env, kv)
		}
	}
	return append(env, "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED="+cgo, "GOFLAGS= ", "GOENV=off")
}
