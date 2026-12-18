package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/theLabXHQ/jsift/core/finding"
)

func TestTemplateRendersFindings(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.tmpl")
	tmpl := `{{ len .Findings }} findings, {{ countKind "secret" .Findings }} secret
{{- range .Findings }}
{{ upper .Severity }} {{ .Detector }} {{ .Location.Source }}:{{ .Location.Line }} {{ .Score }} {{ join .ScoreReasons "," }}
{{- end }}`
	if err := os.WriteFile(p, []byte(tmpl), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := []finding.Finding{
		{Detector: "stripe-secret-key", Kind: "secret", Severity: "critical", Score: 80, ScoreReasons: []string{"critical", "secret"}, Location: finding.Location{Source: "a.js", Line: 7}},
		{Detector: "generic-secret", Kind: "suspicious", Severity: "medium", Score: 24, Location: finding.Location{Source: "b.js", Line: 1}},
	}
	var b bytes.Buffer
	if err := Template(&b, p, fs, Summary{}, "9.9.9"); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	for _, want := range []string{"2 findings, 1 secret", "CRITICAL stripe-secret-key a.js:7 80 critical,secret", "MEDIUM generic-secret b.js:1 24"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestTemplateReportsABadTemplate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad.tmpl")
	if err := os.WriteFile(p, []byte("{{ .Findings "), 0o600); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := Template(&b, p, nil, Summary{}, "1"); err == nil || !strings.Contains(err.Error(), "bad.tmpl") {
		t.Fatalf("err = %v, want the file named", err)
	}
	if err := Template(&b, filepath.Join(t.TempDir(), "missing.tmpl"), nil, Summary{}, "1"); err == nil {
		t.Fatal("a missing template should be an error")
	}
}

// No findings is a valid report, not a nil dereference.
func TestTemplateEmpty(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.tmpl")
	if err := os.WriteFile(p, []byte("{{ len .Findings }}|{{ .Version }}"), 0o600); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := Template(&b, p, nil, Summary{}, "1.2.3"); err != nil {
		t.Fatal(err)
	}
	if b.String() != "0|1.2.3" {
		t.Fatalf("got %q", b.String())
	}
}
