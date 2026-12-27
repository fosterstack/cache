package buildinfo

import (
	"crypto/fips140"
	"runtime/debug"
	"strings"
	"testing"
)

func TestReadAlwaysReportsAVersion(t *testing.T) {
	got := Read()
	if want := fromBuildInfo(debug.ReadBuildInfo()); got != want {
		t.Errorf("Read() = %+v, want %+v", got, want)
	}
	if got.Version == "" {
		t.Error("Version is empty; it must always report something, even for a devel build")
	}
}

// FIPSNote feeds the startup log and the status page, so it must never be
// empty: "off" is a real answer, "" is a broken one. It must also track
// the actual runtime state rather than a build tag someone forgot to set.
func TestFIPSNoteMatchesRuntimeState(t *testing.T) {
	got := Read()

	if got.FIPS140 != fips140.Enabled() {
		t.Errorf("FIPS140 = %v, want %v (crypto/fips140.Enabled)", got.FIPS140, fips140.Enabled())
	}

	note := got.FIPSNote()
	if note == "" {
		t.Fatal("FIPSNote() is empty; it must always report a posture")
	}
	if strings.HasPrefix(note, "active") != got.FIPS140 {
		t.Errorf("FIPSNote() = %q with mode enabled = %v", note, got.FIPS140)
	}
	if strings.Contains(note, "5581") != (got.FIPS140 && got.validatedModule()) {
		t.Errorf("FIPSNote() = %q with mode enabled = %v and module %q", note, got.FIPS140, got.FIPSModule)
	}
}

// REQ-FIPS-002: the posture line must tell the truth in every
// combination of runtime mode and build-time module selection.
func TestFIPSNoteIsTruthfulPerModeAndModule(t *testing.T) {
	cases := []struct {
		name string
		info Info
		want string
	}{
		{
			name: "validated build, mode on",
			info: Info{FIPS140: true, FIPSModule: "v1.26.0-cd900eea"},
			want: "active (Go validated module v1.26.0, CMVP cert #5581)",
		},
		{
			name: "validated build with the bare module version, mode on",
			info: Info{FIPS140: true, FIPSModule: "v1.26.0"},
			want: "active (Go validated module v1.26.0, CMVP cert #5581)",
		},
		{
			name: "old module never claims the certificate, mode on",
			info: Info{FIPS140: true, FIPSModule: "v1.0.0-c2097c7c"},
			want: "active (Go module v1.0.0-c2097c7c; certificate status not asserted)",
		},
		{
			name: "old module, mode off",
			info: Info{FIPS140: false, FIPSModule: "v1.0.0-c2097c7c"},
			want: "off",
		},
		{
			name: "near-miss module version never claims the certificate",
			info: Info{FIPS140: true, FIPSModule: "v1.26.01"},
			want: "active (Go module v1.26.01; certificate status not asserted)",
		},
		{
			name: "standard build, mode forced at runtime",
			info: Info{FIPS140: true, FIPSModule: ""},
			want: "active (fips140 mode forced at runtime; not the validated-module build)",
		},
		{
			name: "validated module linked, mode disabled",
			info: Info{FIPS140: false, FIPSModule: "v1.26.0-cd900eea"},
			want: "off (validated module v1.26.0 linked, mode disabled at runtime)",
		},
		{
			name: "standard build, mode off",
			info: Info{FIPS140: false, FIPSModule: ""},
			want: "off",
		},
		{
			name: "unrecognized module version never claims the certificate",
			info: Info{FIPS140: true, FIPSModule: "v1.1.0"},
			want: "active (Go module v1.1.0; certificate status not asserted)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.info.FIPSNote(); got != tc.want {
				t.Fatalf("FIPSNote() = %q, want %q", got, tc.want)
			}
		})
	}
}

// A binary stripped of build info (ok=false) must still report a usable
// Info: Version "unknown", no VCS fields, and the real runtime FIPS mode.
func TestReadWithoutBuildInfoReportsUnknown(t *testing.T) {
	got := fromBuildInfo(nil, false)
	if got.Version != "unknown" {
		t.Errorf("Version = %q, want %q", got.Version, "unknown")
	}
	if got.Revision != "" || got.Modified {
		t.Errorf("Revision/Modified = %q/%v, want empty/false with no build info", got.Revision, got.Modified)
	}
	if got.FIPSModule != "" {
		t.Errorf("FIPSModule = %q, want empty with no build info", got.FIPSModule)
	}
	if got.FIPS140 != fips140.Enabled() {
		t.Errorf("FIPS140 = %v, want %v (must still reflect the runtime)", got.FIPS140, fips140.Enabled())
	}
}

// An empty Main.Version (as some stripped or pre-1.24 test binaries
// report) must fall back to "unknown", never an empty string.
func TestReadEmptyMainVersionFallsBackToUnknown(t *testing.T) {
	if got := fromBuildInfo(&debug.BuildInfo{}, true); got.Version != "unknown" {
		t.Errorf("Version = %q, want %q for an empty Main.Version", got.Version, "unknown")
	}
}

// fromBuildInfo must pick the VCS and FIPS settings out of the build-info settings
// list — the release binary's version/commit line depends on exactly this.
func TestReadParsesVersionAndSettings(t *testing.T) {
	bi := &debug.BuildInfo{}
	bi.Main.Version = "v0.2.0"
	bi.Settings = []debug.BuildSetting{
		{Key: "vcs.revision", Value: "deadbeefcafe"},
		{Key: "vcs.modified", Value: "true"},
		{Key: "GOFIPS140", Value: "v1.26.0-cd900eea"},
		{Key: "CGO_ENABLED", Value: "0"}, // unrelated keys are ignored
	}

	got := fromBuildInfo(bi, true)
	if got.Version != "v0.2.0" {
		t.Errorf("Version = %q, want v0.2.0", got.Version)
	}
	if got.Revision != "deadbeefcafe" {
		t.Errorf("Revision = %q, want deadbeefcafe", got.Revision)
	}
	if !got.Modified {
		t.Error("Modified = false, want true for vcs.modified=true")
	}
	if got.FIPSModule != "v1.26.0-cd900eea" {
		t.Errorf("FIPSModule = %q, want v1.26.0-cd900eea", got.FIPSModule)
	}
}

// vcs.modified with any value other than "true" means a clean tree.
func TestReadCleanTreeIsNotModified(t *testing.T) {
	bi := &debug.BuildInfo{}
	bi.Main.Version = "v0.2.0"
	bi.Settings = []debug.BuildSetting{{Key: "vcs.modified", Value: "false"}}

	if got := fromBuildInfo(bi, true); got.Modified {
		t.Error("Modified = true, want false for vcs.modified=false")
	}
}
