// Command requirements checks the product promises in requirements/requirements.yaml
// and writes the traceability page docs/quality/traceability.md.
//
//	go run . validate        schema and consistency checks
//	go run . generate        write docs/quality/traceability.md
//	go run . check           validate, require a test for every promise, and fail if
//	                         the committed page is stale (what CI runs; CI never commits)
//	go run . freeze <v>      write the release baseline requirements/releases/<v>.yaml
//	go run . verify-freeze <v>
//	                         check that baseline against the commit it names
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const (
	reqFile      = "requirements/requirements.yaml"
	schemaFile   = "requirements/schema.json"
	mapFile      = "test-evidence/mappings.yaml"
	unmappedFile = "test-evidence/unmapped.yaml"
	outFile      = "docs/quality/traceability.md"
)

const usage = "usage: requirements validate|generate|check|freeze <version>|verify-freeze <version>"

// exit is a variable so tests can call main without ending the test binary.
var exit = os.Exit

func main() {
	exit(runCLI(os.Args))
}

// exitCode is what fatal panics with; runCLI turns it back into the process exit status.
type exitCode int

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "requirements: "+format+"\n", a...)
	panic(exitCode(1))
}

// runCLI runs one command and returns the exit status. It takes the arguments and
// returns the status, rather than calling os.Exit, so tests can drive it.
func runCLI(args []string) (code int) {
	defer func() {
		if r := recover(); r != nil {
			code = int(r.(exitCode)) // any other panic is a bug, so this assertion lets it through
		}
	}()
	if len(args) < 2 {
		fatal(usage)
	}
	goToRepoRoot()
	switch args[1] {
	case "validate":
		f, m := mustLoad()
		mustBeValid(f, m)
		fmt.Println("requirements: valid")
	case "generate":
		runGenerate()
	case "check":
		runCheck()
	case "freeze":
		freeze(args)
	case "verify-freeze":
		runVerifyFreeze(args)
	default:
		fatal("unknown command %q", args[1])
	}
	return 0
}

func runGenerate() {
	f, m := mustLoad()
	mustBeValid(f, m)
	if err := os.WriteFile(outFile, []byte(render(f, m)), 0o644); err != nil {
		fatal("write %s: %v", outFile, err)
	}
	fmt.Println("wrote", outFile)
}

func runCheck() {
	f, m := mustLoad()
	mustBeValid(f, m)
	mustTrace(f, m)
	committed, err := os.ReadFile(outFile)
	if err != nil {
		fatal("%s missing — run `go -C tools/requirements run . generate` and commit it", outFile)
	}
	if string(committed) != render(f, m) {
		fatal("%s is STALE relative to the requirements sources — run `go -C tools/requirements run . generate` and commit it (CI never commits generated output itself)", outFile)
	}
	fmt.Println("requirements: valid; matrix fresh")
}

func runVerifyFreeze(args []string) {
	if len(args) != 3 {
		fatal("usage: requirements verify-freeze <version>")
	}
	fixedAt, err := verifyFreeze(args[2])
	if err != nil {
		fatal("frozen baseline inconsistent: %v", err)
	}
	fmt.Printf("frozen baseline %s is consistent with %s at %s\n", args[2], reqFile, fixedAt)
}

// goToRepoRoot makes the paths above work from any directory.
func goToRepoRoot() {
	if _, err := os.Stat(reqFile); err == nil {
		return
	}
	if err := os.Chdir(repoRoot()); err != nil {
		fatal("chdir repo root: %v", err)
	}
}

func repoRoot() string {
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		fatal("not in a git repository and %s not found", reqFile)
	}
	return strings.TrimSpace(string(out))
}

func mustLoad() (File, Mappings) {
	f, m, err := load()
	if err != nil {
		fatal("%v", err)
	}
	return f, m
}

func mustBeValid(f File, m Mappings) {
	errs := validate(f, m)
	for _, e := range errs {
		fmt.Fprintln(os.Stderr, "requirements:", e)
	}
	if len(errs) > 0 {
		panic(exitCode(1))
	}
}
