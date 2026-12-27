package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// trace fails `check` unless every AC has a test mapping or is a listed residual with a reason
// (REQ-REL-007-AC1). The residuals are printed for the release manager.
func trace(f File, m Mappings, stdout io.Writer) error {
	var residuals Unmapped
	if _, err := os.Stat(unmappedFile); err == nil {
		if err := unmarshalStrict(unmappedFile, &residuals); err != nil {
			return err
		}
	}
	if problems := traceGaps(f, m, residuals); len(problems) > 0 {
		return problems
	}
	for _, r := range residuals.Unmapped {
		fmt.Fprintf(stdout, "requirements: residual %s (no test) — %s\n", r.AC, strings.TrimSpace(r.Reason))
	}
	return nil
}

func traceGaps(f File, m Mappings, residuals Unmapped) problemList {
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
