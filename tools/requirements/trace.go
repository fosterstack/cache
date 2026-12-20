package main

import (
	"fmt"
	"os"
	"strings"
)

// mustTrace fails `check` unless every AC has a test mapping or is a listed residual with a reason
// (REQ-REL-007-AC1). The residuals are printed for the release manager.
func mustTrace(f File, m Mappings) {
	var residuals Unmapped
	if _, err := os.Stat(unmappedFile); err == nil {
		if err := unmarshalStrict(unmappedFile, &residuals); err != nil {
			fatal("%v", err)
		}
	}
	problems := traceGaps(f, m, residuals)
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, "requirements:", p)
	}
	if len(problems) > 0 {
		panic(exitCode(1))
	}
	for _, r := range residuals.Unmapped {
		fmt.Printf("requirements: residual %s (no test) — %s\n", r.AC, strings.TrimSpace(r.Reason))
	}
}

func traceGaps(f File, m Mappings, residuals Unmapped) []string {
	var problems problemList
	known, mapped, listed := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, r := range f.Requirements {
		for _, ac := range r.ACs {
			known[ac.ID] = true
		}
	}
	for _, mapping := range m.Mappings {
		if len(mapping.Evidence) > 0 {
			mapped[mapping.AC] = true
		}
	}
	for _, r := range residuals.Unmapped {
		switch {
		case !known[r.AC]:
			problems.add("residual %s is not an AC", r.AC)
		case listed[r.AC]:
			problems.add("residual %s is listed twice", r.AC)
		case mapped[r.AC]:
			problems.add("residual %s is also mapped - remove it from %s", r.AC, unmappedFile)
		case strings.TrimSpace(r.Reason) == "":
			problems.add("residual %s gives no reason", r.AC)
		}
		listed[r.AC] = true
	}
	for _, r := range f.Requirements { // deprecated requirements need a test too
		for _, ac := range r.ACs {
			if !mapped[ac.ID] && !listed[ac.ID] {
				problems.add("%s has no test mapping and is not a listed residual (%s)", ac.ID, unmappedFile)
			}
		}
	}
	return problems
}
