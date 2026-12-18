package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/theLabXHQ/jsift/core/detect"
)

func runRules(t *testing.T, argv ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Rules(argv, &out, &errb)
	return out.String(), errb.String(), code
}

func TestRulesHash(t *testing.T) {
	out, errs, code := runRules(t, "hash")
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, errs)
	}
	h := strings.TrimSpace(out)
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(h) {
		t.Fatalf("hash = %q, want 64 hex characters", h)
	}
	// The same configuration hashes the same way twice.
	again, _, _ := runRules(t, "hash")
	if strings.TrimSpace(again) != h {
		t.Errorf("two runs disagree: %q vs %q", h, strings.TrimSpace(again))
	}
	// And the scan reports that same string.
	if !strings.HasPrefix(RulesHash(), h) {
		t.Errorf("RulesHash() = %q, want the hash the command prints", RulesHash())
	}
}

func TestRulesHashOneDetector(t *testing.T) {
	id := detect.All()[0].ID
	out, errs, code := runRules(t, "hash", id)
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, errs)
	}
	whole, _, _ := runRules(t, "hash")
	if strings.TrimSpace(out) == strings.TrimSpace(whole) {
		t.Error("one detector's hash is the whole configuration's hash")
	}
	if _, _, code := runRules(t, "hash", "no-such-detector"); code != 2 {
		t.Errorf("exit %d for an unknown detector, want 2", code)
	}
	if _, _, code := runRules(t, "hash", "a", "b"); code != 2 {
		t.Errorf("exit %d for two detector IDs, want 2", code)
	}
}

func TestRulesListChecks(t *testing.T) {
	out, errs, code := runRules(t, "list", "--checks")
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, errs)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	last := lines[len(lines)-1]
	if !strings.Contains(last, "with a read-only check") || !strings.Contains(last, "configuration") {
		t.Errorf("last line = %q, want the totals", last)
	}
	id := detect.All()[0].ID
	if !strings.Contains(out, id) {
		t.Errorf("list does not mention %s", id)
	}
	for _, l := range lines[:len(lines)-2] {
		if !strings.Contains(l, "verified") && !strings.Contains(l, "unverified") {
			t.Errorf("line %q says nothing about the check", l)
			break
		}
	}
	// Without --checks the hash is still there and the state is not.
	plain, _, _ := runRules(t, "list")
	if strings.Contains(plain, "unverified") {
		t.Error("list without --checks shows the check state")
	}
}

func TestRulesEngines(t *testing.T) {
	out, _, code := runRules(t, "engines")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.HasPrefix(out, "stdlib\t") {
		t.Errorf("engines = %q, want stdlib first", out)
	}
}

func TestRulesUnknownAndEmpty(t *testing.T) {
	if _, errs, code := runRules(t, "nope"); code != 2 || !strings.Contains(errs, "unknown command") {
		t.Errorf("exit %d, stderr %q", code, errs)
	}
	if _, errs, code := runRules(t); code != 2 || !strings.Contains(errs, "USAGE") {
		t.Errorf("exit %d, stderr %q", code, errs)
	}
}

func TestRulesHashCoversARuleFile(t *testing.T) {
	before, _, _ := runRules(t, "hash")
	dir := t.TempDir()
	path := filepath.Join(dir, "extra.yaml")
	const rule = `rules:
  - id: rules-cmd-extra
    name: Rules command extra
    kind: secret
    severity: high
    keywords: [rulescmdtok]
    regex: 'rulescmdtok_[a-z0-9]{10}'
    examples: ['const t = "rulescmdtok_a9f3b1c7d2"']
`
	if err := os.WriteFile(path, []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { detect.Unregister("rules-cmd-extra") })
	after, errs, code := runRules(t, "hash", "--rules", path)
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, errs)
	}
	if strings.TrimSpace(after) == strings.TrimSpace(before) {
		t.Fatal("a --rules file left the hash unchanged: two scans that looked for different things would claim the same rules")
	}
}
