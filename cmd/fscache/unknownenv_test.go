package main

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// REQ-CFG-005

const unknownMsg = "fscache: unknown environment variable ignored"

func captureWarnings(t *testing.T, environ []string) (string, []logRecord) {
	t.Helper()
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	warnUnknownEnv(log, environ)
	return buf.String(), decodeLog(t, buf.String())
}

// AC1: sorted by name; the FSCACHE_ prefix is case-sensitive.
func TestUnknownEnvOneWarningPerName(t *testing.T) {
	_, recs := captureWarnings(t, []string{
		"FSCACHE_MAX_BYTE=1", "FSCACHE_FOO=x", "fscache_addr=:1", "PATH=/bin", "FSCACHE_ADDR=:9",
	})
	if len(recs) != 2 {
		t.Fatalf("got %d warnings, want 2: %+v", len(recs), recs)
	}
	for _, r := range recs {
		if r.Level != "WARN" || r.Msg != unknownMsg {
			t.Errorf("record %+v: want WARN %q", r, unknownMsg)
		}
	}
	if recs[0].Name != "FSCACHE_FOO" || recs[1].Name != "FSCACHE_MAX_BYTE" {
		t.Errorf("names = %q, %q; want sorted FSCACHE_FOO, FSCACHE_MAX_BYTE", recs[0].Name, recs[1].Name)
	}
}

// AC1 (exit status)
func TestUnknownEnvDoesNotStopStartup(t *testing.T) {
	openEnv(t)
	t.Setenv("FSCACHE_DATA_DIR", t.TempDir())
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	t.Setenv("FSCACHE_MAX_BYTE", "1")
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	if err := serveOnce(t, log, nil); err != nil {
		t.Fatalf("serve returned %v with an unknown variable set", err)
	}
	if strings.Count(buf.String(), unknownMsg) != 1 || !strings.Contains(buf.String(), "FSCACHE_MAX_BYTE") {
		t.Errorf("expected exactly one unknown-variable warning in the log, got: %s", buf.String())
	}
}

// AC1 (config still wins)
func TestUnknownEnvDoesNotMaskInvalidConfig(t *testing.T) {
	openEnv(t)
	t.Setenv("FSCACHE_MAX_BYTES", "20GiB")
	t.Setenv("FSCACHE_TYPO", "1")
	if _, err := loadConfig(); err == nil {
		t.Fatal("invalid config accepted")
	}
}

// AC2
func TestUnknownEnvDuplicateNameWarnsOnce(t *testing.T) {
	_, recs := captureWarnings(t, []string{"FSCACHE_FOO=1", "FSCACHE_FOO=2"})
	if len(recs) != 1 {
		t.Fatalf("got %d warnings, want 1", len(recs))
	}
}

// AC3
func TestUnknownEnvNeverLogsTheValue(t *testing.T) {
	raw, recs := captureWarnings(t, []string{"FSCACHE_PASWORD=hunter2-secret", "FSCACHE_X=a=b=hunter2-secret"})
	if len(recs) != 2 {
		t.Fatalf("got %d warnings, want 2", len(recs))
	}
	if strings.Contains(raw, "hunter2") || strings.Contains(raw, "secret") {
		t.Errorf("a value reached the log: %s", raw)
	}
}

// AC4, both ways.
func TestKnownEnvMatchesREADMETable(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	var documented []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "| `FSCACHE_") {
			documented = append(documented, envNamesIn(line)...)
		}
	}
	if len(documented) == 0 {
		t.Fatal("found no documented variables in the README table")
	}
	for _, d := range documented {
		if !slices.Contains(knownEnv, d) {
			t.Errorf("documented variable %s is not in knownEnv", d)
		}
	}
	for _, k := range knownEnv {
		if !slices.Contains(documented, k) {
			t.Errorf("known variable %s is not documented in the README table", k)
		}
	}
}

// AC4: every whole-literal name in non-test code must be in knownEnv, so one
// behind any helper is found; an entry counts as read only as an argument of an
// env-reading call, so a map that lists it does not count.
func TestKnownEnvMatchesNamesReadInCode(t *testing.T) {
	names, reads := scanEnvNames(t, "../../cmd", "../../internal")
	if len(names) == 0 {
		t.Fatal("scan found no FSCACHE_ names at all")
	}
	for name, file := range names {
		if !slices.Contains(knownEnv, name) {
			t.Errorf("%s mentions %s, which is not in knownEnv", file, name)
		}
	}
	for _, k := range knownEnv {
		if _, ok := reads[k]; !ok {
			t.Errorf("knownEnv lists %s but no non-test code reads it", k)
		}
	}
}

// Matched by name, not type: a wrapper under another name is not seen as a read.
var envReaders = map[string]bool{"os.Getenv": true, "os.LookupEnv": true, "envOr": true, "envSize": true}

const envPrefix = "FSCACHE_"

// FSCACHE_ADDR is a name; "FSCACHE_ADDR is unset" is not.
func isEnvName(s string) bool {
	rest, ok := strings.CutPrefix(s, envPrefix)
	return ok && rest != "" && strings.Trim(rest, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == ""
}

func envNamesIn(text string) []string {
	var names []string
	words := strings.FieldsFunc(text, func(r rune) bool {
		return r != '_' && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	})
	for _, w := range words {
		if i := strings.Index(w, envPrefix); i >= 0 && isEnvName(w[i:]) {
			names = append(names, w[i:])
		}
	}
	return names
}

// Returns every whole-literal name by file, and the subset read from the environment.
func scanEnvNames(t *testing.T, roots ...string) (names, reads map[string]string) {
	t.Helper()
	names, reads = map[string]string{}, map[string]string{}
	fset := token.NewFileSet()
	lit := func(e ast.Expr) (string, bool) {
		bl, ok := e.(*ast.BasicLit)
		if !ok || bl.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(bl.Value)
		return v, err == nil && isEnvName(v)
	}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if n := d.Name(); p != root && (n == "testdata" || strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_")) {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					fn := ""
					switch f := call.Fun.(type) {
					case *ast.Ident:
						fn = f.Name
					case *ast.SelectorExpr:
						if x, ok := f.X.(*ast.Ident); ok {
							fn = x.Name + "." + f.Sel.Name
						}
					}
					if envReaders[fn] {
						for _, a := range call.Args {
							if v, ok := lit(a); ok {
								reads[v] = p
							}
						}
					}
				}
				if v, ok := lit(exprOf(n)); ok {
					names[v] = p
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return names, reads
}

func exprOf(n ast.Node) ast.Expr {
	e, _ := n.(ast.Expr)
	return e
}

// AC5
func TestKnownEnvNamesNeverWarned(t *testing.T) {
	var environ []string
	for _, k := range knownEnv {
		environ = append(environ, k+"=")
	}
	environ = append(environ, "FSCACHE_USERNAME=")
	if len(knownEnv) == 0 {
		t.Fatal("knownEnv is empty")
	}
	if _, recs := captureWarnings(t, environ); len(recs) != 0 {
		t.Errorf("known names produced warnings: %+v", recs)
	}
}

// AC6: a name within Levenshtein distance 2 of a known one carries did_you_mean.
func TestUnknownEnvDidYouMean(t *testing.T) {
	cases := map[string]string{
		"FSCACHE_MAX_BYTE":     "FSCACHE_MAX_BYTES",
		"FSCACHE_DATADIR":      "FSCACHE_DATA_DIR",
		"FSCACHE_PASWORD":      "FSCACHE_PASSWORD",
		"FSCACHE_ADRS":         "FSCACHE_ADDR",
		"FSCACHE_AXXR":         "FSCACHE_ADDR", // two substitutions: distance 2, a hint
		"FSCACHE_AXXXR":        "",             // distance 3 from FSCACHE_ADDR: the boundary, no hint
		"FSCACHE_COMPLETELY_X": "",
		"FSCACHE_":             "",
	}
	for name, want := range cases {
		_, recs := captureWarnings(t, []string{name + "=v"})
		if len(recs) != 1 {
			t.Fatalf("%s: got %d warnings", name, len(recs))
		}
		if recs[0].DidYouMean != want {
			t.Errorf("%s: did_you_mean = %q, want %q", name, recs[0].DidYouMean, want)
		}
	}
}

// AC6 tie-break: the earlier knownEnv entry wins a tie, the nearer one otherwise.
func TestUnknownEnvDidYouMeanTieAndNearest(t *testing.T) {
	orig := knownEnv
	defer func() { knownEnv = orig }()
	knownEnv = []string{"FSCACHE_AAAA", "FSCACHE_AAAB", "FSCACHE_ZZZZ"}
	if got := nearestKnown("FSCACHE_AAAC"); got != "FSCACHE_AAAA" {
		t.Errorf("tie: got %q, want the first of the equally near names, FSCACHE_AAAA", got)
	}
	knownEnv = []string{"FSCACHE_AAXX", "FSCACHE_AAAB", "FSCACHE_ZZZZ"}
	if got := nearestKnown("FSCACHE_AAAC"); got != "FSCACHE_AAAB" {
		t.Errorf("nearest: got %q, want the nearer FSCACHE_AAAB over the earlier, farther FSCACHE_AAXX", got)
	}
}

func TestScanEnvNamesRules(t *testing.T) {
	root := t.TempDir()
	write := func(rel, src string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a/a.go", "package a\nimport \"os\"\nvar knownEnv = os.Getenv(\"FSCACHE_HIDDEN\")\n")
	write("a/testdata/x.go", "package x\nvar v = \"FSCACHE_IN_TESTDATA\"\n")
	write("a/m.go", "package a\n"+
		"var m = map[string]bool{\"FSCACHE_ONLY_LISTED\": true}\n"+
		"var r = envOr(\"FSCACHE_READ\", \"\")\n"+
		"func f() { var knownEnv = []string{\"FSCACHE_LOCAL\"}; _ = knownEnv }\n")
	write("a/.dot/d.go", "package d\nvar v = \"FSCACHE_IN_DOT_DIR\"\n")
	write("a/_under/u.go", "package u\nvar v = \"FSCACHE_IN_UNDERSCORE_DIR\"\n")
	names, reads := scanEnvNames(t, root)
	for _, skipped := range []string{"FSCACHE_IN_DOT_DIR", "FSCACHE_IN_UNDERSCORE_DIR"} {
		if _, ok := names[skipped]; ok {
			t.Errorf("%s: a dot or underscore directory was scanned", skipped)
		}
	}
	for _, want := range []string{"FSCACHE_HIDDEN", "FSCACHE_ONLY_LISTED", "FSCACHE_READ", "FSCACHE_LOCAL"} {
		if _, ok := names[want]; !ok {
			t.Errorf("scan missed %s", want)
		}
	}
	if _, ok := names["FSCACHE_IN_TESTDATA"]; ok {
		t.Error("testdata was scanned")
	}
	if _, ok := reads["FSCACHE_ONLY_LISTED"]; ok {
		t.Error("a map literal counted as a read")
	}
	for _, want := range []string{"FSCACHE_HIDDEN", "FSCACHE_READ"} {
		if _, ok := reads[want]; !ok {
			t.Errorf("%s is read through an env call but not reported", want)
		}
	}
}

// The duration lets an operator size a startupProbe from a copy of the volume.
func TestReconciledLineCarriesDuration(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	if err := writeMarker(uncleanMarkerPath(dir)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	ctx, cancel := context.WithCancel(context.Background())
	if err := serve(ctx, log, func() { cancel() }); err != nil {
		t.Fatalf("serve: %v", err)
	}
	logs := buf.String()
	reconciled := recordsWithMsg(t, logs, "fscache: reconciled")
	for _, rec := range reconciled {
		if d, err := time.ParseDuration(rec.Duration); err != nil || d < 0 {
			t.Errorf("duration %q is not a Go duration: %v", rec.Duration, err)
		}
	}
	if len(reconciled) == 0 {
		t.Errorf("no reconciled line:\n%s", logs)
	}
}
