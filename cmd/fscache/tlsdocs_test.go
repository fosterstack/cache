package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

const (
	readmePage = "../../README.md"
	kubePage   = "../../docs/kubernetes.md"
	dockerPage = "../../docs/docker-deploy.md"
	gradlePage = "../../docs/gradle.md"
)

// tlsPages are the pages REQ-TLS-001-AC7 names.
var tlsPages = []string{readmePage, kubePage, dockerPage, gradlePage}

// Matched in lower case with any run of spaces or hyphens between words.
var bannedPhrases = []string{
	"immune", "secure by design", "secure by default", "cisa", "pledge", "certified", "compliant", "guarantee",
}

func bannedWording(text string) string {
	norm := strings.Join(strings.Fields(strings.ReplaceAll(strings.ToLower(text), "-", " ")), " ")
	for _, b := range bannedPhrases {
		if strings.Contains(norm, b) {
			return b
		}
	}
	return ""
}

// Blockquote markers go too, so a phrase wrapped across lines still matches.
func normSpace(s string) string {
	var words []string
	for _, line := range strings.Split(s, "\n") {
		words = append(words, strings.Fields(strings.TrimLeft(line, " \t>"))...)
	}
	return strings.Join(words, " ")
}

func TestNormSpaceFoldsBlockquoteMarkers(t *testing.T) {
	const want = "read only at startup"
	if got := normSpace("> read only at\n> startup"); got != want {
		t.Errorf("normSpace = %q, want %q", got, want)
	}
}

// proves: REQ-TLS-001-AC7 — both variables and both options are documented, and
// every page says a rotation needs a restart
func TestTLSDocsDescribeBothOptions(t *testing.T) {
	text := readTLSPages(t)
	checkREADMERow(t, text[readmePage])
	checkLimitAndDiagnosis(t, text)
	checkKubernetesPage(t, text[kubePage])
	checkKubernetesExample(t, text[kubePage])
	checkGradlePage(t, text[gradlePage])
}

func readTLSPages(t *testing.T) map[string]string {
	t.Helper()
	text := map[string]string{}
	for _, p := range tlsPages {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		text[p] = string(b)
		wantAll(t, p, normSpace(string(b)), "FSCACHE_TLS_CERT", "FSCACHE_TLS_KEY", "read only at startup", "restart")
		if w := bannedWording(string(b)); w != "" {
			t.Errorf("%s uses the wording %q", p, w)
		}
	}
	return text
}

func wantAll(t *testing.T, page, text string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("%s does not say %q", page, want)
		}
	}
}

func checkREADMERow(t *testing.T, readme string) {
	t.Helper()
	// One table row, both variables, required together, default unset.
	var row string
	for _, line := range strings.Split(readme, "\n") {
		if strings.HasPrefix(line, "| `FSCACHE_TLS_CERT`") {
			row = line
		}
	}
	if row == "" {
		t.Fatal("the README configuration table has no FSCACHE_TLS_CERT row")
	}
	cells := strings.Split(row, "|")
	if len(cells) < 4 || !strings.Contains(cells[1], "`FSCACHE_TLS_KEY`") ||
		!strings.HasPrefix(strings.TrimSpace(cells[2]), "unset") || !strings.Contains(row, "required together") {
		t.Errorf("README row %q must list both variables, default unset, required together", row)
	}
}

func checkLimitAndDiagnosis(t *testing.T, text map[string]string) {
	t.Helper()
	// The server logs handshake failures only at DEBUG, so the deployment pages
	// say how to diagnose one from the client side.
	for _, p := range []string{readmePage, kubePage, dockerPage} {
		if !strings.Contains(strings.ToLower(normSpace(text[p])), "each file may be at most 1 mib") {
			t.Errorf("%s does not say each file may be at most 1 MiB", p)
		}
	}
	for _, p := range []string{kubePage, dockerPage} {
		wantAll(t, p, normSpace(text[p]), "openssl s_client -connect HOST:PORT -alpn http/1.1",
			"The server does not log handshake failures at the default log level.")
	}
}

func checkKubernetesPage(t *testing.T, k string) {
	t.Helper()
	flat := normSpace(k)
	if strings.Contains(flat, "no certificate handling of its own") {
		t.Error(`kubernetes.md still says "no certificate handling of its own"`)
	}
	wantAll(t, "kubernetes.md", flat, "TLS in front", "secretName:", "readOnly: true", "scheme: HTTPS",
		"FSCACHE_TLS_CERT", "FSCACHE_TLS_KEY")
	if !strings.Contains(flat, "readable by the container's non-root user") {
		t.Error("kubernetes.md does not say the files must be readable by the container's non-root user")
	}
}

func yamlBlocks(page string) []string {
	var blocks []string
	for {
		_, rest, opened := strings.Cut(page, "```yaml\n")
		block, after, closed := strings.Cut(rest, "```")
		if !opened || !closed {
			return blocks
		}
		blocks = append(blocks, block)
		page = after
	}
}

func checkKubernetesExample(t *testing.T, k string) {
	t.Helper()
	// The TLS example is the fenced yaml block that sets FSCACHE_TLS_CERT.
	var example string
	for _, block := range yamlBlocks(k) {
		if strings.Contains(block, "FSCACHE_TLS_CERT") {
			example = block
			break
		}
	}
	if example == "" {
		t.Fatal("kubernetes.md has no yaml example setting FSCACHE_TLS_CERT")
	}
	checkExampleExtendsDeployment(t, k, example)
	for _, want := range []string{"FSCACHE_TLS_KEY", "secretName:", "readOnly: true"} {
		if !strings.Contains(example, want) {
			t.Errorf("the kubernetes.md TLS example does not set %q", want)
		}
	}
	checkExampleSecretName(t, k, example)
	if n, m := strings.Count(example, "httpGet:"), strings.Count(example, "scheme: HTTPS"); n < 2 || m != n {
		t.Errorf("kubernetes.md TLS example: %d httpGet probes, %d with scheme: HTTPS; want at least two, all HTTPS",
			n, m)
	}
}

func checkExampleExtendsDeployment(t *testing.T, k, example string) {
	t.Helper()
	// Taking out exactly the TLS lines gives back the Deployment block verbatim, so
	// applying the example neither duplicates a key nor drops the data volume.
	_, section, _ := strings.Cut(k, "## Deployment\n")
	blocks := yamlBlocks(section)
	if len(blocks) == 0 {
		t.Fatal("kubernetes.md has no Deployment block")
	}
	tlsMarks := []string{"FSCACHE_TLS_", "/etc/fscache/tls", "scheme: HTTPS", "- name: tls", "readOnly: true",
		"secret:", "secretName: fscache-server-tls"}
	var kept []string
	for _, line := range strings.Split(example, "\n") {
		if !slices.ContainsFunc(tlsMarks, func(mark string) bool { return strings.Contains(line, mark) }) {
			kept = append(kept, line)
		}
	}
	if got := strings.Join(kept, "\n"); got != blocks[0] {
		t.Errorf("the TLS example minus its TLS lines is not the Deployment block:\n--- got\n%s\n--- want\n%s",
			got, blocks[0])
	}
}

func checkExampleSecretName(t *testing.T, k, example string) {
	t.Helper()
	// A name of its own: the ingress example has another.
	_, after, _ := strings.Cut(example, "secretName:")
	fields := strings.Fields(after)
	if len(fields) == 0 {
		t.Error("the kubernetes.md TLS example names no Secret")
	} else if n := strings.Count(k, "secretName: "+fields[0]); n != 1 {
		t.Errorf("the TLS example's Secret %q is named %d times on the page, want once", fields[0], n)
	}
}

func checkGradlePage(t *testing.T, g string) {
	t.Helper()
	// §3 stays and points to the new option.
	s3 := strings.Index(g, "## 3. Trying it out without TLS")
	if s3 < 0 {
		t.Fatal(`gradle.md lost "## 3. Trying it out without TLS"`)
	}
	sec := g[s3:]
	if end := strings.Index(sec[1:], "\n## "); end >= 0 {
		sec = sec[:end+1]
	}
	if !strings.Contains(sec, "FSCACHE_TLS_CERT") {
		t.Error("gradle.md §3 does not point to FSCACHE_TLS_CERT / FSCACHE_TLS_KEY")
	}
}

// proves: REQ-TLS-001-AC7 — the banned-wording check catches each phrase, hyphenated or spaced, in any case
func TestTLSDocsBannedWordingIsCaught(t *testing.T) {
	for _, s := range []string{"Immune to X", "secure by design", "Secure-By-Design", "secure-by-default", "per CISA",
		"the pledge", "FIPS certified", "compliant with", "we guarantee", "guarantees", "secure  by\n design"} {
		if bannedWording(s) == "" {
			t.Errorf("bannedWording(%q) found nothing", s)
		}
	}
	if w := bannedWording("compliance-tier buyers; a design rule; the default; a certificate"); w != "" {
		t.Errorf("bannedWording flagged ordinary text: %q", w)
	}
}
