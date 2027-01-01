// Command requirements checks the product promises in requirements/requirements.yaml
// and writes the traceability page docs/quality/traceability.md.
//
//	go run . validate        schema and consistency checks
//	go run . generate        write docs/quality/traceability.md
//	go run . check           validate, require a test for every promise, and fail if
//	                         the committed page is stale (what CI runs; CI never commits)
package main

import (
	"errors"
	"fmt"
	"io"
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

const usage = "usage: requirements validate|generate|check"

func main() {
	os.Exit(runCLI(os.Args, os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if err := run(args, stdout); err != nil {
		fmt.Fprintf(stderr, "requirements: %v\n", err)
		return 1
	}
	return 0
}

func run(args []string, stdout io.Writer) error {
	if len(args) < 2 {
		return errors.New(usage)
	}
	if err := goToRepoRoot(); err != nil {
		return err
	}
	switch args[1] {
	case "validate":
		if _, _, err := loadValid(); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "requirements: valid")
		return nil
	case "generate":
		return runGenerate(stdout)
	case "check":
		return runCheck(stdout)
	default:
		return fmt.Errorf("unknown command %q", args[1])
	}
}

func runGenerate(stdout io.Writer) error {
	f, m, err := loadValid()
	if err != nil {
		return err
	}
	if err := os.WriteFile(outFile, []byte(render(f, m)), 0o644); err != nil {
		return fmt.Errorf("write %s: %v", outFile, err)
	}
	fmt.Fprintln(stdout, "wrote", outFile)
	return nil
}

func runCheck(stdout io.Writer) error {
	f, m, err := loadValid()
	if err != nil {
		return err
	}
	if err := trace(f, m, stdout); err != nil {
		return err
	}
	committed, err := os.ReadFile(outFile)
	if err != nil {
		return fmt.Errorf("%s missing — run `go -C tools/requirements run . generate` and commit it", outFile)
	}
	if string(committed) != render(f, m) {
		return fmt.Errorf("%s is STALE relative to the requirements sources — "+
			"run `go -C tools/requirements run . generate` and commit it (CI never commits generated output itself)",
			outFile)
	}
	fmt.Fprintln(stdout, "requirements: valid; matrix fresh")
	return nil
}

// goToRepoRoot makes the paths above work from any directory.
func goToRepoRoot() error {
	if _, err := os.Stat(reqFile); err == nil {
		return nil
	}
	root, err := repoRoot()
	if err != nil {
		return err
	}
	if err := os.Chdir(root); err != nil {
		return fmt.Errorf("chdir repo root: %v", err)
	}
	return nil
}

func repoRoot() (string, error) {
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return "", fmt.Errorf("not in a git repository and %s not found", reqFile)
	}
	return strings.TrimSpace(string(out)), nil
}

func loadValid() (File, Mappings, error) {
	f, m, err := load()
	if err != nil {
		return f, m, err
	}
	return f, m, validate(f, m)
}
