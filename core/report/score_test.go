package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/theLabXHQ/jsift/core/finding"
)

func scoredFindings() []finding.Finding {
	fs := []finding.Finding{
		{Detector: "github-token", Name: "GitHub token", Kind: "secret", Severity: "critical", Secret: "ghp_…",
			Location: finding.Location{Source: "src/a.js", Line: 3, Column: 1}, Verification: &finding.Verification{Status: "live"}},
		{Detector: "github-token", Name: "GitHub token", Kind: "secret", Severity: "critical", Secret: "ghp_…",
			Location: finding.Location{Source: "test/b.js", Line: 1, Column: 1}, Dropped: "placeholder"},
		{Detector: "endpoint", Name: "Endpoint", Kind: "intel", Severity: "info", Secret: "/api",
			Location: finding.Location{Source: "src/a.js", Line: 9, Column: 1}},
	}
	finding.SetScores(fs)
	return fs
}

func TestJSONLScore(t *testing.T) {
	var b bytes.Buffer
	if err := JSONL(&b, scoredFindings()); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first["score"] != float64(100) {
		t.Fatalf("score %v, want 100", first["score"])
	}
	if r, _ := first["score_reasons"].([]any); len(r) == 0 {
		t.Fatalf("no score_reasons: %s", lines[0])
	}
	if first["schema_version"] == nil {
		t.Fatal("schema_version missing")
	}
	// a zero score is still written
	var last map[string]any
	_ = json.Unmarshal([]byte(lines[2]), &last)
	if _, ok := last["score"]; !ok {
		t.Fatalf("score left out at %v: %s", last["score"], lines[2])
	}
}

func TestSARIFSecuritySeverity(t *testing.T) {
	var b bytes.Buffer
	if err := SARIF(&b, scoredFindings(), "test", Summary{}); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	want := []string{"10.0", "1.5", "0.2"}
	for i, r := range run.Results {
		if got := r.Properties["security-severity"]; got != want[i] {
			t.Errorf("result %d security-severity %v, want %s", i, got, want[i])
		}
		if _, ok := r.Properties["score"]; !ok {
			t.Errorf("result %d: no score", i)
		}
	}
	for _, r := range run.Tool.Driver.Rules {
		want := map[string]string{"github-token": "10.0", "endpoint": "0.2"}[r.ID]
		if got := r.Properties["security-severity"]; got != want {
			t.Errorf("rule %s security-severity %v, want %s (highest of its results)", r.ID, got, want)
		}
	}
}

func TestTextScore(t *testing.T) {
	var b bytes.Buffer
	Text(&b, scoredFindings(), Summary{}, false)
	// the block names the finding, its severity and its score, and the
	// risk line carries only the reasons the block has not already given
	out := b.String()
	for _, want := range []string{"found: ghp_", "GitHub token, secret, critical", "Risk 100: live"} {
		if !strings.Contains(out, want) {
			t.Fatalf("%q not in the report:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Risk 100: critical") {
		t.Errorf("the risk line repeats the severity:\n%s", out)
	}
}

// A report says which rules and which engine produced it, so that a scan
// can be repeated: the hash alone cannot be looked up, but a changed hash
// says the difference is in the rules rather than in the input.
func TestReportsCarryRulesAndEngine(t *testing.T) {
	const hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	sum := Summary{Sources: 1, RulesHash: hash, Engine: "stdlib go1.26.4"}
	fs := scoredFindings()

	var text bytes.Buffer
	Text(&text, fs, sum, false)
	if !strings.Contains(text.String(), "rules 0123456789ab") {
		t.Errorf("text report does not carry the short hash:\n%s", text.String())
	}
	if strings.Contains(text.String(), hash) {
		t.Error("text report carries the whole hash; the short form is what fits a terminal")
	}
	if !strings.Contains(text.String(), "regexp engine stdlib go1.26.4") {
		t.Error("text report does not name the engine")
	}

	var html bytes.Buffer
	if err := HTML(&html, fs, sum, "test"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html.String(), "rules 0123456789ab") || !strings.Contains(html.String(), "regexp engine stdlib go1.26.4") {
		t.Error("HTML report does not carry the rules hash and engine")
	}

	var sarif bytes.Buffer
	if err := SARIF(&sarif, fs, "test", sum); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Properties struct {
						RulesHash    string `json:"rulesHash"`
						RegexpEngine string `json:"regexpEngine"`
					} `json:"properties"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarif.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	props := log.Runs[0].Tool.Driver.Properties
	// SARIF is machine-read, so it carries the whole hash.
	if props.RulesHash != hash {
		t.Errorf("SARIF rulesHash = %q, want %q", props.RulesHash, hash)
	}
	if props.RegexpEngine != "stdlib go1.26.4" {
		t.Errorf("SARIF regexpEngine = %q", props.RegexpEngine)
	}
}

// A caller that sets neither gets a report that says nothing about them,
// rather than an empty "rules" line.
func TestReportsOmitRulesAndEngineWhenUnset(t *testing.T) {
	var text bytes.Buffer
	Text(&text, scoredFindings(), Summary{Sources: 1}, false)
	if strings.Contains(text.String(), "rules ") || strings.Contains(text.String(), "regexp engine") {
		t.Errorf("text report invents a rules line:\n%s", text.String())
	}
	var sarif bytes.Buffer
	if err := SARIF(&sarif, scoredFindings(), "test", Summary{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sarif.String(), "rulesHash") {
		t.Error("SARIF carries an empty rulesHash")
	}
}
