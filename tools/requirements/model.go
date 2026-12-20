package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

type AC struct {
	ID           string `yaml:"id"`
	Given        string `yaml:"given"`
	When         string `yaml:"when"`
	Then         string `yaml:"then"`
	Verification struct {
		Method          string `yaml:"method"`
		ReleaseBlocking bool   `yaml:"release_blocking"`
	} `yaml:"verification"`
	Status string `yaml:"status"`
}

type Requirement struct {
	ID               string   `yaml:"id"`
	Title            string   `yaml:"title"`
	Statement        string   `yaml:"statement"`
	Source           []string `yaml:"source"`
	Tier             string   `yaml:"tier"`
	Introduced       string   `yaml:"introduced"`
	Origin           string   `yaml:"origin"`
	Deprecated       bool     `yaml:"deprecated"`
	DeprecatedReason string   `yaml:"deprecated_reason"`
	Confidence       string   `yaml:"confidence"`
	Notes            string   `yaml:"notes"`
	ACs              []AC     `yaml:"acceptance_criteria"`
}

// File is requirements/requirements.yaml.
type File struct {
	Baseline struct {
		ExtractedFrom string `yaml:"extracted_from"`
		ExtractedOn   string `yaml:"extracted_on"`
		Approved      bool   `yaml:"approved"`
		ApprovedOn    string `yaml:"approved_on"`
		Note          string `yaml:"note"`
	} `yaml:"baseline"`
	Requirements []Requirement `yaml:"requirements"`
}

// Evidence is one proof of an AC: a test, a workflow job, an inspection and so on.
type Evidence struct {
	Type string `yaml:"type"`
	Ref  string `yaml:"ref"`
}

// Mappings is test-evidence/mappings.yaml: the evidence for each AC.
type Mappings struct {
	Mappings []struct {
		AC       string     `yaml:"ac"`
		Evidence []Evidence `yaml:"evidence"`
	} `yaml:"mappings"`
}

// Unmapped is test-evidence/unmapped.yaml: ACs with no test, each with the reason the
// release manager decides on (REQ-REL-007-AC1). The file is optional.
type Unmapped struct {
	Unmapped []struct {
		AC     string `yaml:"ac"`
		Reason string `yaml:"reason"`
	} `yaml:"unmapped"`
}

func load() (File, Mappings, error) {
	var f File
	var m Mappings
	if err := unmarshalStrict(reqFile, &f); err != nil {
		return f, m, err
	}
	err := unmarshalStrict(mapFile, &m)
	return f, m, err
}

// unmarshalStrict rejects unknown fields and a second YAML document, which a reader
// would take as part of the file while the tools ignore it.
func unmarshalStrict(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("parse %s: more than one YAML document in the file — everything after the first document is ignored by tooling and must not exist", path)
	}
	return nil
}
