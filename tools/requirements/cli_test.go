package main

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func runCommand(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errs bytes.Buffer
	code = runCLI(append([]string{"requirements"}, args...), &out, &errs)
	return code, out.String(), errs.String()
}

func wantValidateError(t *testing.T, f File, m Mappings, fragment string) {
	t.Helper()
	err := validate(f, m)
	if err == nil || !strings.Contains(err.Error(), fragment) {
		t.Fatalf("validate = %v, want mention of %q", err, fragment)
	}
}

func wantSchemaFailure(t *testing.T, f File, m Mappings) string {
	t.Helper()
	err := validate(f, m)
	if err == nil || !strings.HasPrefix(err.Error(), "compile schema:") {
		t.Fatalf("validate = %v, want a failure starting %q", err, "compile schema:")
	}
	return err.Error()
}

func fakeGit(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func gitInitHere(t *testing.T) {
	t.Helper()
	out, err := exec.Command("git", "init", "-q", ".").CombinedOutput()
	if err != nil {
		t.Skipf("git init unavailable: %v (%s)", err, out)
	}
}

func chdirTemp(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
}

const richYAML = `baseline:
  extracted_from: acd8bac2f9427dee63c71384dcbfecdb5c7ccf1b
  extracted_on: 2026-09-08
  approved: true
  approved_on: 2026-09-11
requirements:
  - id: REQ-PROTO-001
    title: Proto requirement
    statement: The server shall speak the protocol correctly.
    source: [docs/proto.md]
    tier: community
    introduced: v0.1.0
    confidence: documented
    notes: |
      Multi-line
      note text.
    acceptance_criteria:
      - id: REQ-PROTO-001-AC1
        given: a running server
        when: a client sends | a request
        then: it responds
        verification: { method: unit, release_blocking: true }
        status: approved
      - id: REQ-PROTO-001-AC2
        given: a running server
        when: something else happens
        then: it still responds
        verification: { method: manual }
        status: approved
  - id: REQ-ZZZQ-001
    title: Unknown group requirement
    statement: The server shall also do the unknown-group thing.
    source: [docs/zzz.md]
    tier: team
    introduced: v0.1.0
    confidence: implementation-only
    acceptance_criteria:
      - id: REQ-ZZZQ-001-AC1
        given: some context
        when: some action
        then: some outcome
        verification: { method: inspection, release_blocking: false }
        status: approved
  - id: REQ-REL-001
    title: Release requirement
    statement: Releases shall be signed and verifiable by anyone.
    source: [docs/release.md]
    tier: community
    introduced: v0.1.0
    confidence: documented
    acceptance_criteria:
      - id: REQ-REL-001-AC1
        given: a published release
        when: a verifier checks the signature
        then: verification succeeds
        verification: { method: acceptance-release-artifact, release_blocking: true }
        status: approved
  - id: REQ-OLD-001
    title: Old deprecated requirement
    statement: The server shall do the old thing nobody needs.
    source: [docs/old.md]
    tier: community
    introduced: v0.1.0
    confidence: documented
    deprecated: true
    deprecated_reason: replaced by the new thing
    acceptance_criteria:
      - id: REQ-OLD-001-AC1
        given: old context
        when: old action
        then: old outcome
        verification: { method: unit, release_blocking: true }
        status: approved
`

const richMappings = `mappings:
  - ac: REQ-PROTO-001-AC1
    evidence:
      - type: manual
        ref: docs/manual-check.md
`

func richFixture(t *testing.T) {
	t.Helper()
	fixture(t, richYAML)
	writeFile(t, "test-evidence/mappings.yaml", richMappings)
}

const runMainEnv = "REQUIREMENTS_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		main()
	}
	os.Exit(m.Run())
}

func TestMainExitsWithTheStatusOfRunCLI(t *testing.T) {
	cases := map[string]struct {
		extra          string
		code           int
		stdout, stderr string
	}{
		"success": {"", 0, "requirements: valid", ""},
		"failure": {"    deprecated: true", 1, "", "deprecated without a deprecated_reason"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := fixture(t, minimal("false", "", "2026-09-08", "proposed", c.extra))
			cmd := exec.Command(os.Args[0], "validate")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), runMainEnv+"=1",
				"GOCOVERDIR="+flag.Lookup("test.gocoverdir").Value.String())
			var out, errs bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errs
			var exitErr *exec.ExitError
			if err := cmd.Run(); err != nil && !errors.As(err, &exitErr) {
				t.Fatal(err)
			}
			if got := cmd.ProcessState.ExitCode(); got != c.code {
				t.Fatalf("exit status = %d, want %d (stderr %q)", got, c.code, errs.String())
			}
			if !strings.Contains(out.String(), c.stdout) || !strings.Contains(errs.String(), c.stderr) {
				t.Fatalf("stdout=%q stderr=%q", out.String(), errs.String())
			}
		})
	}
}

func TestRunCLIWithoutSubcommandPrintsUsage(t *testing.T) {
	code, _, stderr := runCommand(t)
	if code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "usage: requirements validate|generate|check") {
		t.Fatalf("stderr %q lacks usage", stderr)
	}
}

func TestRunCLIUnknownCommandFails(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	code, _, stderr := runCommand(t, "frobnicate")
	if code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr, `unknown command "frobnicate"`) {
		t.Fatalf("stderr %q lacks unknown-command message", stderr)
	}
}

func TestRunCLIValidateSucceeds(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	code, stdout, _ := runCommand(t, "validate")
	if code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if !strings.Contains(stdout, "requirements: valid") {
		t.Fatalf("stdout %q lacks success message", stdout)
	}
}

func TestRunCLIValidateReportsSemanticErrorsAndExits1(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", "    deprecated: true"))
	code, _, stderr := runCommand(t, "validate")
	if code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "deprecated without a deprecated_reason") {
		t.Fatalf("stderr %q lacks the validation error", stderr)
	}
}

func TestRunCLIReportsOneLinePerProblem(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "approved", "    deprecated: true"))
	code, _, stderr := runCommand(t, "validate")
	if code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("stderr %q, want two lines", stderr)
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "requirements: ") {
			t.Errorf("line %q lacks the prefix", line)
		}
	}
	for _, want := range []string{"deprecated without a deprecated_reason", `must be "proposed"`} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr %q lacks %q", stderr, want)
		}
		f, m := mustLoadOK(t)
		wantValidateError(t, f, m, want)
	}
}

func TestRunCLIValidateFailsWhenLoadFails(t *testing.T) {
	fixture(t, "bogus_top_level: true\n"+minimal("false", "", "2026-09-08", "proposed", ""))
	code, _, stderr := runCommand(t, "validate")
	if code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "parse requirements/requirements.yaml") {
		t.Fatalf("stderr %q lacks parse error", stderr)
	}
}

func TestRunCLIGenerateWritesRenderedMatrix(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	code, stdout, _ := runCommand(t, "generate")
	if code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if !strings.Contains(stdout, "wrote docs/quality/traceability.md") {
		t.Fatalf("stdout %q lacks wrote message", stdout)
	}
	got, err := os.ReadFile("docs/quality/traceability.md")
	if err != nil {
		t.Fatal(err)
	}
	f, m := mustLoadOK(t)
	if string(got) != render(f, m) {
		t.Fatal("generated file does not match render output")
	}
}

func TestRunCLIGenerateRefusesAnInvalidFile(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", "    deprecated: true"))
	code, _, stderr := runCommand(t, "generate")
	if code != 1 || !strings.Contains(stderr, "deprecated without a deprecated_reason") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Stat("docs/quality/traceability.md"); !os.IsNotExist(err) {
		t.Fatalf("generate wrote the matrix: %v", err)
	}
}

func TestRunCLIGenerateFailsWhenOutputUnwritable(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	if err := os.RemoveAll("docs/quality"); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCommand(t, "generate")
	if code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "write docs/quality/traceability.md") {
		t.Fatalf("stderr %q lacks write error", stderr)
	}
}

func TestRunCLICheckFreshStaleAndMissing(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	// this test is about matrix freshness: its one AC is a named residual (REQ-REL-007-AC1)
	writeFile(t, "test-evidence/unmapped.yaml", "unmapped:\n  - ac: REQ-TEST-001-AC1\n    reason: fixture\n")
	if code, _, _ := runCommand(t, "generate"); code != 0 {
		t.Fatal("generate failed")
	}
	code, stdout, _ := runCommand(t, "check")
	if code != 0 || !strings.Contains(stdout, "requirements: valid; matrix fresh") {
		t.Fatalf("fresh check: code=%d stdout=%q", code, stdout)
	}

	writeFile(t, "docs/quality/traceability.md", "stale content\n")
	code, _, stderr := runCommand(t, "check")
	if code != 1 || !strings.Contains(stderr, "STALE") {
		t.Fatalf("stale check: code=%d stderr=%q", code, stderr)
	}

	if err := os.Remove("docs/quality/traceability.md"); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCommand(t, "check")
	if code != 1 || !strings.Contains(stderr, "missing") {
		t.Fatalf("missing check: code=%d stderr=%q", code, stderr)
	}
}

func TestRunCLIChdirsToGitRepoRoot(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	gitInitHere(t)
	t.Chdir("docs")
	code, stdout, stderr := runCommand(t, "validate")
	if code != 0 {
		t.Fatalf("code = %d, want 0 (stderr %q)", code, stderr)
	}
	if !strings.Contains(stdout, "requirements: valid") {
		t.Fatalf("stdout %q lacks success message", stdout)
	}
}

func TestRunCLIFailsOutsideGitRepoWithoutRequirements(t *testing.T) {
	fakeGit(t, "exit 1")
	chdirTemp(t)
	code, _, stderr := runCommand(t, "validate")
	if code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "not in a git repository") {
		t.Fatalf("stderr %q lacks repo-root error", stderr)
	}
}

func TestRunCLIFailsWhenRepoRootIsNotChdirable(t *testing.T) {
	fakeGit(t, "echo /nonexistent/definitely-not-a-dir")
	chdirTemp(t)
	code, _, stderr := runCommand(t, "validate")
	if code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "chdir repo root") {
		t.Fatalf("stderr %q lacks chdir error", stderr)
	}
}

func TestGoTestExistsSkipsAndErrors(t *testing.T) {
	chdirTemp(t)
	writeFixtureModule(t)
	dir := "pkg"
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// A subdirectory whose name carries the test suffix must be skipped.
	if err := os.Mkdir(filepath.Join(dir, "aaa_dir_test.go"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A non-test file mentioning the needle must not count (own directory: it is the only file there).
	real := "package p\n\nimport \"testing\"\n\nfunc TestReal(t *testing.T) {}\n"
	writeFile(t, "pkgnotatest/notatest.go", real)
	// A dangling symlink with the suffix is not a regular file and is not searched; the loader follows a symlink and
	// this tool does not, so it keeps its own package from counting.
	if err := os.Mkdir("pkgdangling", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", filepath.Join("pkgdangling", "dangling_test.go")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, "pkgdangling/real_test.go", real)
	if goTestExists("pkgdangling", "TestReal") {
		t.Error("a package with a symlinked Go file was accepted")
	}
	// An unparsable test file is never searched as text, and it keeps its package from loading (own directory).
	writeFile(t, "pkgbroken/broken_test.go", "func TestBroken(t *testing.T) {\n")
	// a function the toolchain skips (helper, Testhelper) is not a test; one it rejects (wrong signature) fails
	// its whole package, so it sits in a directory of its own
	sig := real + "func TestTwo(a, b *testing.T) {}\nfunc TestB(b *testing.B) {}\n" +
		"func TestRet(t *testing.T) error { return nil }\nfunc TestVal(t testing.T) {}\n" +
		"type T struct{}\nfunc TestLocal(t *T) {}\n"
	writeFile(t, "pkgsig/sig_test.go", sig)
	for _, name := range []string{"TestReal", "TestTwo", "TestB", "TestRet", "TestVal", "TestLocal"} {
		if goTestExists("pkgsig", name) {
			t.Errorf("%s is in a package the toolchain rejects but was accepted", name)
		}
	}
	writeFile(t, filepath.Join(dir, "real_test.go"), real+"func helper() {}\nfunc Testhelper(t *testing.T) {}\n")
	if !goTestExists(dir, "TestReal") {
		t.Error("TestReal exists in real_test.go but was not found")
	}
	if goTestExists("pkgbroken", "TestBroken") || goTestExists("pkgnotatest", "TestReal") {
		t.Error("a name in an unparsable or non-test file was accepted")
	}
	// only a function `go test` runs is a test
	for _, name := range []string{"helper", "Testhelper"} {
		if goTestExists(dir, name) {
			t.Errorf("%s is not a runnable test but was accepted", name)
		}
	}
	if goTestExists(filepath.Join(dir, "absent"), "TestReal") {
		t.Error("nonexistent directory reported a test")
	}
	if goTestExists(filepath.Join(dir, "real_test.go"), "TestReal") {
		t.Error("a file named as the package directory reported a test")
	}
	// the package must be this repository's, reached through no symlink
	abs, _ := filepath.Abs(dir)
	if err := os.Symlink(dir, "linked"); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{abs, "../pkg", "./pkg", "linked"} {
		if goTestExists(d, "TestReal") {
			t.Errorf("directory %q outside the repository or through a symlink was accepted", d)
		}
	}
}

func TestLoadFailsWhenRequirementsFileMissing(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	if err := os.Remove("requirements/requirements.yaml"); err != nil {
		t.Fatal(err)
	}
	_, _, err := load()
	if err == nil || !strings.Contains(err.Error(), "read requirements/requirements.yaml") {
		t.Fatalf("err = %v, want read error for requirements.yaml", err)
	}
}

func TestLoadFailsOnMappingsUnknownField(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	writeFile(t, "test-evidence/mappings.yaml", "bogus_field: 1\nmappings: []\n")
	_, _, err := load()
	if err == nil || !strings.Contains(err.Error(), "parse test-evidence/mappings.yaml") {
		t.Fatalf("err = %v, want parse error for mappings.yaml", err)
	}
}

func TestDuplicateRequirementIDFails(t *testing.T) {
	dup := minimal("false", "", "2026-09-08", "proposed", "")
	block := dup[strings.Index(dup, "  - id: REQ-TEST-001"):]
	block = strings.ReplaceAll(block, "REQ-TEST-001-AC1", "REQ-TEST-001-AC2")
	fixture(t, dup+block)
	wantInvalid(t, "duplicate requirement id REQ-TEST-001")
}

func TestDuplicateACIDFails(t *testing.T) {
	doc := minimal("false", "", "2026-09-08", "proposed", "")
	acBlock := `      - id: REQ-TEST-001-AC1
        given: another fixture
        when: the validator runs again
        then: the duplicate is caught
        verification: { method: unit, release_blocking: false }
        status: proposed
`
	fixture(t, doc+acBlock)
	wantInvalid(t, "duplicate AC id REQ-TEST-001-AC1")
}

func TestACPrefixMismatchFails(t *testing.T) {
	doc := strings.Replace(minimal("false", "", "2026-09-08", "proposed", ""),
		"REQ-TEST-001-AC1", "REQ-OTHER-001-AC1", 1)
	fixture(t, doc)
	wantInvalid(t, "AC REQ-OTHER-001-AC1 does not belong to its requirement REQ-TEST-001")
}

func TestMappingToUnknownACFails(t *testing.T) {
	fixtureWithMappings(t, `mappings:
  - ac: REQ-NOPE-001-AC1
    evidence:
      - type: manual
        ref: docs/somewhere.md
`)
	wantInvalid(t, "unknown AC REQ-NOPE-001-AC1")
}

func TestMappingWithNoEvidenceFails(t *testing.T) {
	fixtureWithMappings(t, `mappings:
  - ac: REQ-TEST-001-AC1
    evidence: []
`)
	wantInvalid(t, "lists no evidence")
}

func TestMappingWithEmptyRefFails(t *testing.T) {
	fixtureWithMappings(t, `mappings:
  - ac: REQ-TEST-001-AC1
    evidence:
      - type: manual
        ref: "   "
`)
	wantInvalid(t, "empty manual ref")
}

func TestSchemaViolationIsReportedNotFatal(t *testing.T) {
	doc := strings.Replace(minimal("false", "", "2026-09-08", "proposed", ""),
		"tier: community", "tier: platinum", 1)
	fixture(t, doc)
	wantInvalid(t, "schema:")
}

func TestApprovedWithoutApprovedOnFails(t *testing.T) {
	fixture(t, minimal("true", "", "2026-09-08", "approved", ""))
	wantInvalid(t, "approved without approved_on")
}

func TestValidateFatalWhenSchemaMissing(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	f, m := mustLoadOK(t)
	if err := os.Remove("requirements/schema.json"); err != nil {
		t.Fatal(err)
	}
	if got := wantSchemaFailure(t, f, m); !strings.Contains(got, "requirements/schema.json") {
		t.Fatalf("%q does not name the schema", got)
	}
	code, _, stderr := runCommand(t, "validate")
	if code != 1 || !strings.HasPrefix(stderr, "requirements: compile schema:") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestValidateFatalWhenSchemaNotJSON(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	f, m := mustLoadOK(t)
	writeFile(t, "requirements/schema.json", "not json {")
	if got := wantSchemaFailure(t, f, m); !strings.Contains(got, "requirements/schema.json") {
		t.Fatalf("%q does not name the schema", got)
	}
}

func TestValidateFatalWhenSchemaIsNotASchema(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	f, m := mustLoadOK(t)
	writeFile(t, "requirements/schema.json", `{"type": 12}`)
	if got := wantSchemaFailure(t, f, m); !strings.Contains(got, "requirements/schema.json") {
		t.Fatalf("%q does not name the schema", got)
	}
}

func TestValidateFatalWhenSchemaDoesNotCompile(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	f, m := mustLoadOK(t)
	// Valid JSON, but the $ref points at an unloadable URL, so Compile fails.
	writeFile(t, "requirements/schema.json", `{"$ref": "http://absent.invalid/schema.json"}`)
	wantSchemaFailure(t, f, m)
}

func TestValidateFatalWhenRequirementsUnreadableAtValidation(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	f, m := mustLoadOK(t)
	if err := os.Remove("requirements/requirements.yaml"); err != nil {
		t.Fatal(err)
	}
	wantValidateError(t, f, m, "read requirements/requirements.yaml")
}

func TestValidateFatalWhenRequirementsUnparseableAtValidation(t *testing.T) {
	fixture(t, minimal("false", "", "2026-09-08", "proposed", ""))
	f, m := mustLoadOK(t)
	writeFile(t, "requirements/requirements.yaml", "requirements: [unclosed\n")
	wantValidateError(t, f, m, "parse requirements/requirements.yaml")
}

func TestToJSONTypesConvertsEveryShape(t *testing.T) {
	in := map[string]any{
		"list": []any{1, "s", true, time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC)},
		"n":    2,
		"nested": map[string]any{
			"when": time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC),
		},
	}
	want := map[string]any{
		"list": []any{float64(1), "s", true, "2026-09-08"},
		"n":    float64(2),
		"nested": map[string]any{
			"when": "2025-01-02",
		},
	}
	if got := toJSONTypes(in); !reflect.DeepEqual(got, want) {
		t.Fatalf("toJSONTypes = %#v, want %#v", got, want)
	}
}

func TestGroupTitleKnownAndUnknown(t *testing.T) {
	if got := groupTitle("PROTO"); got != "Cache protocol" {
		t.Errorf(`groupTitle("PROTO") = %q`, got)
	}
	if got := groupTitle("XYZQ"); got != "XYZQ" {
		t.Errorf(`groupTitle("XYZQ") = %q, want the group echoed back`, got)
	}
}

func TestRenderApprovedBaselineWithEvidenceAndGroups(t *testing.T) {
	richFixture(t)
	f, m := wantValid(t)
	out := render(f, m)

	for _, want := range []string{
		"approved on 2026-09-11.",
		"## Cache protocol",
		"## ZZZQ",
		"## Release evidence",
		"## OLD",
		"### REQ-OLD-001 — Old deprecated requirement (DEPRECATED)",
		"> **Deprecated:** replaced by the new thing",
		"> Multi-line note text.",
		"a client sends \\| a request",
		"| Active requirements | 3 |",
		"| Acceptance criteria | 4 |",
		"| Release-blocking ACs | 2 |",
		"| ACs with mapped evidence | 1 |",
		"| Release-blocking ACs with mapped evidence | 1 |",
		"| Confidence: documented | 2 |",
		"| Confidence: implementation-only | 1 |",
		"| unit | yes | approved | 1 item(s) |",
		"| manual |  | approved | none mapped |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered output lacks %q", want)
		}
	}
	if !strings.HasSuffix(out, "|\n") || strings.HasSuffix(out, "\n\n") {
		t.Error("rendered output must end with exactly one trailing newline")
	}
}

func TestRenderUnapprovedBaselineHasNoShopWords(t *testing.T) {
	richFixture(t)
	f, m := wantValid(t)
	f.Baseline.Approved = false
	f.Baseline.ApprovedOn = ""
	out := render(f, m)

	if strings.Contains(strings.ToLower(out), "owner") {
		t.Error("customer page must not contain the word \"owner\"")
	}
	// The sentence is wrapped over source lines; compare it on one line.
	oneLine := strings.Join(strings.Fields(out), " ")
	for _, want := range []string{
		"pending",
		"`proposed`",
	} {
		if !strings.Contains(oneLine, want) {
			t.Errorf("rendered output lacks %q", want)
		}
	}
	if strings.Contains(oneLine, "no test mapping happens") {
		t.Error("customer page still says test mapping waits for approval")
	}
}

func TestRenderCountsEveryMappingEntryOfAnAC(t *testing.T) {
	doc := strings.Replace(minimal("false", "", "2026-09-08", "proposed", ""),
		"release_blocking: false", "release_blocking: true", 1)
	fixture(t, doc)
	writeFile(t, "test-evidence/mappings.yaml", `mappings:
  - ac: REQ-TEST-001-AC1
    evidence:
      - type: manual
        ref: docs/first.md
  - ac: REQ-TEST-001-AC1
    evidence:
      - type: manual
        ref: docs/second.md
`)
	f, m := wantValid(t)
	out := render(f, m)
	for _, want := range []string{
		"| 2 item(s) |",
		"| ACs with mapped evidence | 1 |",
		"| Release-blocking ACs with mapped evidence | 1 |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered output lacks %q", want)
		}
	}
}

func rowWith(t *testing.T, out, fragment string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, fragment) {
			return line
		}
	}
	t.Fatalf("no line holds %q in:\n%s", fragment, out)
	return ""
}

func TestRenderKeepsATableCellOnOneLine(t *testing.T) {
	doc := minimal("false", "", "2026-09-08", "proposed", "")
	for _, key := range []string{"given", "when", "then"} {
		start := strings.Index(doc, "        "+key+": ")
		end := start + strings.Index(doc[start:], "\n")
		block := "        " + key + ": |\n          " + key + "-first\n          " + key + "-second"
		doc = doc[:start] + block + doc[end:]
	}
	fixture(t, doc)
	f, m := wantValid(t)
	row := rowWith(t, render(f, m), "given-first")
	for _, want := range []string{"given-first given-second", "when-first when-second", "then-first then-second"} {
		if !strings.Contains(row, want) {
			t.Errorf("row %q lacks %q", row, want)
		}
	}
	if !strings.HasPrefix(row, "|") || !strings.HasSuffix(row, "| none mapped |") {
		t.Errorf("not one whole table row: %q", row)
	}
}

func TestRenderShowsPlaceholdersInATableCell(t *testing.T) {
	doc := strings.Replace(minimal("false", "", "2026-09-08", "proposed", ""),
		"given: a fixture", "given: 'set <name> to `<value>` | now'", 1)
	doc = strings.Replace(doc, "when: the validator runs", "when: '`<x> | <y>` precedes <z>'", 1)
	fixture(t, doc)
	f, m := wantValid(t)
	row := rowWith(t, render(f, m), "set ")
	for _, want := range []string{"set &lt;name> to `<value>` \\| now", "`<x> \\| <y>` precedes &lt;z>"} {
		if !strings.Contains(row, want) {
			t.Errorf("row %q lacks %q", row, want)
		}
	}
}

func writeFixtureModule(t *testing.T) {
	t.Helper()
	if err := os.WriteFile("go.mod", []byte("module fixture\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A mapped Go test counts only when `go list -e -test`, run for linux/amd64 and linux/arm64 with cgo off and on, lists
// its file as a test file of the package with no error in all four runs; the tool reads no constraint itself.
func TestGoTestExistsAsksTheToolchain(t *testing.T) {
	chdirTemp(t)
	writeFixtureModule(t)
	write := func(dir, file, src string) {
		t.Helper()
		writeFile(t, filepath.Join(dir, file), src)
	}
	fn := func(name string) string { return "import \"testing\"\n\nfunc " + name + "(t *testing.T) {}\n" }
	body := func(name, constraint string) string { return constraint + "package p\n\n" + fn(name) }
	type c struct {
		dir, name string
		want      bool
	}
	var cases []c
	// one package, many files: each file is judged by the toolchain alone
	for name, f := range map[string]struct {
		file, constraint string
		want             bool
	}{
		"TestPlain":          {"plain_test.go", "", true},
		"TestLinuxSuffix":    {"a_linux_test.go", "", true},
		"TestBothArch":       {"b_test.go", "//go:build linux && (amd64 || arm64)\n\n", true},
		"TestUnix":           {"unix_test.go", "//go:build unix\n\n", true},
		"TestRelease":        {"rel_test.go", "//go:build go1.1\n\n", true},
		"TestNotRace":        {"race_test.go", "//go:build !race\n\n", true},
		"TestNotIntegration": {"integ_test.go", "//go:build !integration\n\n", true},
		"TestLegacyLinux":    {"leg_test.go", "// +build linux\n\n", true},
		"TestDocBuildLine":   {"doc_test.go", "// Package p documents a flag.\n// +build integration\n", true},
		"TestBom":            {"bom_test.go", "\ufeff//go:build linux\n\n", true},
		"TestWindowsSuffix":  {"w_windows_test.go", "", false},
		"TestIgnore":         {"ign_test.go", "//go:build ignore\n\n", false},
		"TestNotLinux":       {"nl_test.go", "//go:build !linux\n\n", false},
		"TestAmd64Only":      {"am_test.go", "//go:build linux && amd64\n\n", false},
		"TestArm64Only":      {"ar_test.go", "//go:build linux && arm64\n\n", false},
		"TestNeedsCgo":       {"cgo_test.go", "//go:build cgo\n\n", false},
		"TestNeedsNoCgo":     {"nocgo_test.go", "//go:build !cgo\n\n", false},
		"TestCustomTag":      {"cust_test.go", "//go:build integration\n\n", false},
		"TestNoFeature":      {"feat_test.go", "//go:build !amd64.v1\n\n", false},
		"TestBomCgo":         {"bomcgo_test.go", "\ufeff//go:build !cgo\n\n", false},
		"TestOldWindows":     {"oldw_test.go", "// +build windows\n\n", false},
	} {
		src := f.constraint + "package p\n\n" + fn(name)
		write("sel", f.file, src)
		cases = append(cases, c{"sel", name, f.want})
	}
	// a test in package documentation is not a test file of the package; the external test package is
	write("pkgs", "a.go", "package p\n")
	write("pkgs", "doc_test.go", "package documentation\n\n"+fn("TestDocumentationPkg"))
	write("pkgs", "x_test.go", "package p_test\n\n"+fn("TestExternal"))
	write("pkgs", "y_test.go", "package p\n\n"+fn("TestInternal"))
	// the toolchain rejects a test function with type parameters: its package does not count
	write("generic", "generic_test.go", "package p\n\nimport \"testing\"\n\n"+
		"func TestGeneric[P any](t *testing.T) {}\nfunc TestSibling(t *testing.T) {}\n")
	write("pkgs", "n_test.go",
		"package p\n\nimport \"testing\"\n\nfunc Testé(t *testing.T) {}\nfunc TestÉ(t *testing.T) {}\n")
	cases = append(cases,
		c{"pkgs", "TestDocumentationPkg", false}, c{"pkgs", "TestExternal", true}, c{"pkgs", "TestInternal", true},
		c{"generic", "TestGeneric", false}, c{"generic", "TestSibling", false},
		c{"pkgs", "Testé", false}, c{"pkgs", "TestÉ", true})
	// whatever the toolchain reports an error for keeps the package from counting
	write("badcon", "a.go", "package p\n")
	write("badcon", "p_test.go", body("TestBadConstraint", "")+"\n")
	write("badcon", "bad.go", "//go:build &&\n\npackage p\n")
	write("mixed", "a.go", "package a\n")
	write("mixed", "p_test.go", "package b\n\n"+fn("TestMixed"))
	write("embed", "a.go", "package p\n\nimport _ \"embed\"\n\n//go:embed missing.txt\nvar s string\n")
	write("embed", "p_test.go", body("TestEmbedMissing", ""))
	write("badimp", "p_test.go", "package p\n\nimport (\n\t\"testing\"\n\t_ \"fixture/does/not/exist\"\n)\n\n"+
		"func TestMissingImport(t *testing.T) {}\n")
	cases = append(cases, c{"badcon", "TestBadConstraint", false}, c{"mixed", "TestMixed", false},
		c{"embed", "TestEmbedMissing", false}, c{"badimp", "TestMissingImport", false})
	for _, k := range cases {
		if got := goTestExists(k.dir, k.name); got != k.want {
			t.Errorf("%s/%s: counted=%v, want %v", k.dir, k.name, got, k.want)
		}
	}
	// no module around the directory, no such directory: the toolchain cannot answer, the check fails
	if goTestExists("absentdir", "TestPlain") {
		t.Error("a missing directory counted")
	}
}

// With no module the toolchain cannot list the package: nothing counts (fail closed).
func TestGoTestExistsFailsClosedWithoutAModule(t *testing.T) {
	chdirTemp(t)
	writeFile(t, "p/p_test.go", "package p\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) {}\n")
	if goTestExists("p", "TestX") {
		t.Error("counted although go list could not list the package")
	}
}

// A persisted `go env -w GOFLAGS=-tags=...` does not change the answer: the toolchain is asked with a clean
// configuration, so a file that only a custom tag selects does not count.
func TestGoTestExistsIgnoresPersistedGoFlags(t *testing.T) {
	chdirTemp(t)
	writeFixtureModule(t)
	cfg := filepath.Join(t.TempDir(), "goenv")
	if err := os.WriteFile(cfg, []byte("GOFLAGS=-tags=integration\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOENV", cfg)
	t.Setenv("GOFLAGS", "")
	src := "//go:build integration\n\npackage p\n\nimport \"testing\"\n\nfunc TestOnlyWithTag(t *testing.T) {}\n"
	writeFile(t, "p/tag_test.go", src)
	if goTestExists("p", "TestOnlyWithTag") {
		t.Error("a test selected only by a persisted GOFLAGS tag was counted")
	}
}

// A package whose directory (and so import path) ends in .test is an ordinary package, not the generated test main.
func TestGoTestExistsAcceptsAPackagePathEndingInTest(t *testing.T) {
	chdirTemp(t)
	writeFixtureModule(t)
	src := "package widget\n\nimport \"testing\"\n\nfunc TestWidget(t *testing.T) {}\n"
	writeFile(t, "widget.test/w_test.go", src)
	if !goTestExists("widget.test", "TestWidget") {
		t.Error("a test in a package directory ending in .test was not found")
	}
}

// The bare name Test is registered by go test; a symlinked test file is not searched (the repository's own rule for
// mapped evidence), and when go itself is missing or answers something unreadable nothing counts.
func TestGoTestExistsEdgesOfTheAnswer(t *testing.T) {
	chdirTemp(t)
	writeFixtureModule(t)
	src := "package p\n\nimport \"testing\"\n\nfunc Test(t *testing.T) {}\n"
	writeFile(t, "bare/b_test.go", src)
	if !goTestExists("bare", "Test") {
		t.Error("the bare name Test was not found")
	}
	writeFile(t, "sym/target.src", strings.Replace(src, "func Test(", "func TestViaLink(", 1))
	if err := os.Symlink("target.src", filepath.Join("sym", "link_test.go")); err != nil {
		t.Fatal(err)
	}
	if goTestExists("sym", "TestViaLink") {
		t.Error("a test in a symlinked file was counted")
	}
	// go missing: no PATH entry holds it (a directory of its own: answers are cached per directory)
	writeFile(t, "nogo/b_test.go", src)
	t.Setenv("PATH", t.TempDir())
	if goTestExists("nogo", "Test") {
		t.Error("counted although the go command was not found")
	}
	// go present but answering garbage, then nothing: unreadable answers do not count
	stub := t.TempDir()
	script := "#!/bin/sh\ncase \"$*\" in\n*-test*) exit 0 ;;\n*) echo '{\"ImportPath\": \"x\"}' ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(stub, "go"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stub)
	if err := os.MkdirAll("stubbed", 0o755); err != nil {
		t.Fatal(err)
	}
	if goTestExists("stubbed", "Test") {
		t.Error("counted although go list printed no test variants")
	}
	garbage := "#!/bin/sh\necho 'not json'\n"
	if err := os.WriteFile(filepath.Join(stub, "go"), []byte(garbage), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("garbled", 0o755); err != nil {
		t.Fatal(err)
	}
	if goTestExists("garbled", "Test") {
		t.Error("counted although go list printed something unreadable")
	}
}

// A test function must be spelled func TestX(t *testing.T) under the file's own name for the testing import: the
// toolchain's scanner accepts *T by name, and TestMain is a runner hook.
func TestGoTestExistsChecksTheSignatureTheToolchainDoesNot(t *testing.T) {
	chdirTemp(t)
	writeFixtureModule(t)
	files := map[string]string{
		"alias_test.go":   "package p\n\nimport tt \"testing\"\n\nfunc TestAliased(t *tt.T) {}\n",
		"empty_test.go":   "package p\n\nimport \"testing\"\n\nfunc TestEmptyResults(t *testing.T) () {}\n",
		"unnamed_test.go": "package p\n\nimport \"testing\"\n\nfunc TestUnnamed(*testing.T) {}\n",
		"main_test.go":    "package p\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) {}\n",
		"local_test.go": "package p\n\nimport \"testing\"\n\ntype T struct{}\n\nfunc TestLocalType(t *T) {}\n\n" +
			"var _ = testing.Short\n",
		"dot_test.go": "package p\n\nimport . \"testing\"\n\nfunc TestDot(t *T) {}\n",
	}
	for n, src := range files {
		writeFile(t, filepath.Join("sig", n), src)
	}
	for name, want := range map[string]bool{"TestAliased": true, "TestEmptyResults": true, "TestUnnamed": true,
		"TestMain": false, "TestLocalType": false, "TestDot": false} {
		if got := goTestExists("sig", name); got != want {
			t.Errorf("%s: counted=%v, want %v", name, got, want)
		}
	}
}
