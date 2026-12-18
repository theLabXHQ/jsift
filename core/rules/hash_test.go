package rules

import (
	"strings"
	"testing"

	"github.com/theLabXHQ/jsift/core/detect"
)

func det(id, pattern string) *detect.Detector {
	return &detect.Detector{
		ID: id, Name: id, Kind: detect.Secret, Severity: "high",
		Keywords: []string{"tok"},
		Pattern:  detect.Lazy(pattern),
	}
}

func register(t *testing.T, ds ...*detect.Detector) {
	t.Helper()
	detect.Register(ds...)
	t.Cleanup(func() {
		for _, d := range ds {
			detect.Unregister(d.ID)
		}
	})
}

func TestHashIsHexAndStable(t *testing.T) {
	h := Hash()
	if len(h) != 64 {
		t.Fatalf("hash = %q, want 64 hex characters", h)
	}
	if strings.TrimLeft(h, "0123456789abcdef") != "" {
		t.Errorf("hash = %q, want lower-case hex", h)
	}
	if h2 := Hash(); h2 != h {
		t.Errorf("two calls disagree: %q vs %q", h, h2)
	}
}

func TestHashChangesWithTheRules(t *testing.T) {
	before := Hash()
	register(t, det("hash-test-a", `tok_[a-z]{8}`))
	after := Hash()
	if after == before {
		t.Fatal("adding a detector left the hash unchanged")
	}
	// And taking it away again restores the old hash: the hash says what
	// the configuration is, not how it got there.
	detect.Unregister("hash-test-a")
	if back := Hash(); back != before {
		t.Errorf("hash after removing the detector = %q, want %q", back, before)
	}
	detect.Register(det("hash-test-a", `tok_[a-z]{8}`)) // the cleanup removes it
}

func TestHashIgnoresRegistrationOrder(t *testing.T) {
	a, b := det("hash-test-ord-a", `tok_[a-z]{8}`), det("hash-test-ord-b", `tok_[0-9]{8}`)
	detect.Register(a, b)
	first := Hash()
	detect.Unregister(a.ID)
	detect.Unregister(b.ID)
	register(t, det(b.ID, `tok_[0-9]{8}`), det(a.ID, `tok_[a-z]{8}`))
	if second := Hash(); second != first {
		t.Errorf("registration order changed the hash: %q vs %q", first, second)
	}
}

func TestEachFieldIsHashed(t *testing.T) {
	base := det("hash-test-field", `tok_[a-z]{8}`)
	register(t, base)
	want := RuleHashes()[base.ID]
	if want == "" {
		t.Fatal("no hash for the registered detector")
	}
	for _, tc := range []struct {
		name string
		edit func(d *detect.Detector)
	}{
		{"name", func(d *detect.Detector) { d.Name = "other" }},
		{"kind", func(d *detect.Detector) { d.Kind = detect.Review }},
		{"severity", func(d *detect.Detector) { d.Severity = "low" }},
		{"keywords", func(d *detect.Detector) { d.Keywords = []string{"tok", "key"} }},
		{"pattern", func(d *detect.Detector) { d.Pattern = detect.Lazy(`tok_[a-z]{9}`) }},
		{"context", func(d *detect.Detector) { d.Context = []string{"authorization"} }},
		{"redaction", func(d *detect.Detector) { d.Redact = [2]int{4, 4} }},
		{"note", func(d *detect.Detector) { d.CheckNote = "no public endpoint" }},
		{"source", func(d *detect.Detector) { d.Source = "vendor docs" }},
		{"strict", func(d *detect.Detector) { d.Strict = !d.Strict }},
		{"matcher", func(d *detect.Detector) {
			d.Match = func(detect.Input) []detect.Span { return nil }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detect.Unregister(base.ID)
			edited := det(base.ID, `tok_[a-z]{8}`)
			tc.edit(edited)
			detect.Register(edited)
			if got := RuleHashes()[base.ID]; got == want {
				t.Errorf("changing %s left the rule hash unchanged", tc.name)
			}
		})
	}
	// Leave the registry as the other tests expect it.
	detect.Unregister(base.ID)
	detect.Register(base)
}

func TestRuleHash(t *testing.T) {
	register(t, det("hash-test-one", `tok_[a-z]{8}`))
	h, err := RuleHash("hash-test-one")
	if err != nil {
		t.Fatal(err)
	}
	if h != RuleHashes()["hash-test-one"] {
		t.Error("RuleHash and RuleHashes disagree")
	}
	if h == Hash() {
		t.Error("one rule's hash is the whole configuration's hash")
	}
	if _, err := RuleHash("no-such-detector"); err == nil {
		t.Error("want an error for a detector that is not registered")
	}
}

func TestRuleHashesCoversEveryDetector(t *testing.T) {
	hs := RuleHashes()
	if len(hs) != len(detect.All()) {
		t.Errorf("RuleHashes() has %d entries, want %d", len(hs), len(detect.All()))
	}
	for _, d := range detect.All() {
		if hs[d.ID] == "" {
			t.Errorf("no hash for %s", d.ID)
		}
	}
}
