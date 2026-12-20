package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

// newCompiler is a variable so a test can make AddResource fail, which it cannot on its own.
var newCompiler = jsonschema.NewCompiler

type problemList []string

func (p *problemList) add(format string, a ...any) {
	*p = append(*p, fmt.Sprintf(format, a...))
}

// validate returns every problem it finds. A file it cannot read at all stops the run with fatal.
func validate(f File, m Mappings) []string {
	var problems problemList
	checkSchema(&problems)
	knownACs := checkIDs(&problems, f)
	checkMappings(&problems, m, knownACs)
	checkTestDeclarations(&problems, m, knownACs)
	checkApproval(&problems, f)
	checkDates(&problems, f)
	checkDeprecations(&problems, f)
	return problems
}

// checkSchema holds requirements.yaml to schema.json, so the schema is the contract and not just documentation.
func checkSchema(problems *problemList) {
	schemaJSON, err := os.ReadFile(schemaFile)
	if err != nil {
		fatal("read %s: %v", schemaFile, err)
	}
	schemaDoc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(schemaJSON)))
	if err != nil {
		fatal("parse %s: %v", schemaFile, err)
	}
	compiler := newCompiler()
	compiler.AssertFormat() // without this, `format: date` is not enforced
	if err := compiler.AddResource(schemaFile, schemaDoc); err != nil {
		fatal("schema: %v", err)
	}
	schema, err := compiler.Compile(schemaFile)
	if err != nil {
		fatal("compile schema: %v", err)
	}
	raw, err := os.ReadFile(reqFile)
	if err != nil {
		fatal("read %s: %v", reqFile, err)
	}
	var generic any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		fatal("parse %s: %v", reqFile, err)
	}
	if err := schema.Validate(toJSONTypes(generic)); err != nil {
		problems.add("schema: %v", err)
	}
}

// toJSONTypes turns what the YAML decoder returns into the types the schema library reads.
func toJSONTypes(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, val := range t {
			out[key] = toJSONTypes(val)
		}
		return out
	case []any:
		for i := range t {
			t[i] = toJSONTypes(t[i])
		}
		return t
	case int:
		return float64(t)
	case time.Time: // YAML reads an ISO date as a time, and the schema wants a string
		return t.Format("2006-01-02")
	default:
		return v
	}
}

// checkIDs reports repeated IDs and ACs filed under the wrong requirement. It returns every AC ID.
func checkIDs(problems *problemList, f File) map[string]bool {
	seenRequirement := map[string]bool{}
	seenAC := map[string]bool{}
	for _, r := range f.Requirements {
		if seenRequirement[r.ID] {
			problems.add("duplicate requirement id %s", r.ID)
		}
		seenRequirement[r.ID] = true
		for _, ac := range r.ACs {
			if seenAC[ac.ID] {
				problems.add("duplicate AC id %s", ac.ID)
			}
			seenAC[ac.ID] = true
			if !strings.HasPrefix(ac.ID, r.ID+"-AC") {
				problems.add("AC %s does not belong to its requirement %s", ac.ID, r.ID)
			}
		}
	}
	return seenAC
}

// checkMappings checks that each mapping names a known AC and that each piece of evidence holds up.
func checkMappings(problems *problemList, m Mappings, knownACs map[string]bool) {
	for _, mapping := range m.Mappings {
		if !knownACs[mapping.AC] {
			problems.add("mappings.yaml references unknown AC %s", mapping.AC)
		}
		if len(mapping.Evidence) == 0 {
			problems.add("mapping for %s lists no evidence", mapping.AC)
		}
		for _, ev := range mapping.Evidence {
			checkEvidence(problems, mapping.AC, ev)
		}
	}
}

func checkEvidence(problems *problemList, ac string, ev Evidence) {
	switch ev.Type {
	case "go-test":
		dir, name, ok := strings.Cut(ev.Ref, ":")
		if !ok || dir == "" || name == "" {
			problems.add("mapping for %s: go-test ref %q is not <dir>:<TestName>", ac, ev.Ref)
		} else if !goTestExists(dir, name) {
			problems.add("mapping for %s references go-test %s in %s, which does not exist", ac, name, dir)
		}
	case "shell-test":
		if msg := shellTestProblem(ev.Ref, ac); msg != "" {
			problems.add("mapping for %s: %s", ac, msg)
		}
	case "workflow-job", "manual", "inspection", "red-run":
		if strings.TrimSpace(ev.Ref) == "" {
			problems.add("mapping for %s: empty %s ref", ac, ev.Type)
		}
	default:
		problems.add("mapping for %s: unknown evidence type %q", ac, ev.Type)
	}
}

// checkTestDeclarations checks every test file that says which ACs it proves (REQ-REL-007-AC2):
// the ACs must exist, and the mappings must point back at that file.
func checkTestDeclarations(problems *problemList, m Mappings, knownACs map[string]bool) {
	shellProves, goProves := provenByFile(m)
	files, walkErrors := testFiles()
	for _, e := range walkErrors {
		problems.add("%s", e)
	}
	for _, file := range files {
		declared, badLines, err := declaredACs(file)
		if err != nil {
			problems.add("%s cannot be read: %v", file, err)
		}
		for _, line := range badLines {
			problems.add("%s", line)
		}
		dir := filepath.Dir(file)
		for _, ac := range declared {
			switch {
			case !knownACs[ac]:
				problems.add("%s declares %s, which is not an AC", file, ac)
			case strings.HasSuffix(file, "_test.go"):
				if !goProves[dir][ac] {
					problems.add("%s declares %s but no go-test mapping names a test in %s", file, ac, dir)
				}
			case !shellProves[file][ac]:
				problems.add("%s declares %s but no shell-test mapping names it", file, ac)
			}
		}
	}
}

// provenByFile lists the ACs each shell test file is mapped to, and the ACs each Go package directory is mapped to.
func provenByFile(m Mappings) (shellProves, goProves map[string]map[string]bool) {
	shellProves = map[string]map[string]bool{}
	goProves = map[string]map[string]bool{}
	add := func(into map[string]map[string]bool, key, ac string) {
		if into[key] == nil {
			into[key] = map[string]bool{}
		}
		into[key][ac] = true
	}
	for _, mapping := range m.Mappings {
		for _, ev := range mapping.Evidence {
			switch ev.Type {
			case "go-test":
				dir, _, _ := strings.Cut(ev.Ref, ":")
				add(goProves, dir, mapping.AC)
			case "shell-test":
				add(shellProves, ev.Ref, mapping.AC)
			}
		}
	}
	return shellProves, goProves
}

// checkApproval needs every AC to be "proposed", or "approved" once the release manager approved the baseline;
// an approved baseline still holds proposed ACs, which wait for his yes. A missing status is a
// problem, never a default.
func checkApproval(problems *problemList, f File) {
	for _, r := range f.Requirements {
		for _, ac := range r.ACs {
			if ac.Status == "proposed" || (f.Baseline.Approved && ac.Status == "approved") {
				continue
			}
			want := `"proposed"`
			if f.Baseline.Approved {
				want = `"proposed" or "approved"`
			}
			problems.add("AC %s has status %q; every AC must be %s while the baseline approved=%v (an omitted status is not defaulted)",
				ac.ID, ac.Status, want, f.Baseline.Approved)
		}
	}
	if f.Baseline.Approved && f.Baseline.ApprovedOn == "" {
		problems.add("baseline approved without approved_on")
	}
}

func checkDates(problems *problemList, f File) {
	if _, err := time.Parse("2006-01-02", f.Baseline.ExtractedOn); err != nil {
		problems.add("baseline.extracted_on %q is not a valid date: %v", f.Baseline.ExtractedOn, err)
	}
	if f.Baseline.ApprovedOn == "" {
		return
	}
	if _, err := time.Parse("2006-01-02", f.Baseline.ApprovedOn); err != nil {
		problems.add("baseline.approved_on %q is not a valid date: %v", f.Baseline.ApprovedOn, err)
	}
}

func checkDeprecations(problems *problemList, f File) {
	for _, r := range f.Requirements {
		if r.Deprecated && strings.TrimSpace(r.DeprecatedReason) == "" {
			problems.add("requirement %s is deprecated without a deprecated_reason", r.ID)
		}
	}
}
