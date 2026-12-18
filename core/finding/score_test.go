package finding

import (
	"slices"
	"testing"
)

func TestScore(t *testing.T) {
	loc := func(src string) Location { return Location{Source: src, Offset: 10} }
	live := &Verification{Status: "live"}
	cases := []struct {
		name     string
		f        Finding
		min, max int
		reason   string
	}{
		{"critical secret, local", Finding{Kind: "secret", Severity: "critical", Location: loc("src/config.ts")}, 80, 80, "critical"},
		{"high secret, local", Finding{Kind: "secret", Severity: "high", Location: loc("src/config.ts")}, 60, 60, "high"},
		{"live critical", Finding{Kind: "secret", Severity: "critical", Location: loc("src/a.js"), Verification: live}, 100, 100, "live"},
		{"live medium", Finding{Kind: "secret", Severity: "medium", Location: loc("src/a.js"), Verification: live}, 90, 90, "live"},
		{"live high, admin", Finding{Kind: "secret", Severity: "high", Location: loc("src/a.js"),
			Verification: &Verification{Status: "live", Access: "admin on 14 private repositories"}}, 100, 100, "admin access"},
		{"live high, orgs", Finding{Kind: "secret", Severity: "high", Location: loc("src/a.js"),
			Verification: &Verification{Status: "live", Access: "orgs: acme"}}, 95, 95, "write/org access"},
		{"live in test path", Finding{Kind: "secret", Severity: "high", Location: loc("test/a.js"), Verification: live}, 90, 90, "test path"},
		{"revoked critical", Finding{Kind: "secret", Severity: "critical", Location: loc("https://x.com/app.js"),
			Verification: &Verification{Status: "revoked"}}, 0, 10, "revoked"},
		{"unknown unchanged", Finding{Kind: "secret", Severity: "high", Location: loc("src/a.js"),
			Verification: &Verification{Status: "unknown"}}, 60, 60, "high"},
		{"dropped", Finding{Kind: "secret", Severity: "critical", Location: loc("src/a.js"), Dropped: "placeholder"}, 0, 15, "dropped"},
		{"intel low", Finding{Kind: "intel", Severity: "info", Location: loc("https://x.com/app.js")}, 0, 10, "intel"},
		{"intel medium", Finding{Kind: "intel", Severity: "medium", Location: loc("src/a.js")}, 12, 12, "intel"},
		{"suspicious high", Finding{Kind: "suspicious", Severity: "high", Location: loc("src/a.js")}, 36, 36, "suspicious"},
		{"review high", Finding{Kind: "review", Severity: "high", Location: loc("src/a.js")}, 30, 30, "review"},
		{"public URL", Finding{Kind: "secret", Severity: "high", Location: loc("https://x.com/api/config")}, 65, 65, "public URL"},
		{"public bundle", Finding{Kind: "secret", Severity: "high", Location: loc("https://x.com/static/js/main.4f2a.js")}, 65, 65, "public bundle"},
		{"source map position", Finding{Kind: "secret", Severity: "high",
			Location: Location{Source: "dist/main.js", Original: &Original{File: "src/a.ts", Line: 1}}}, 65, 65, "public bundle"},
		{"image layer", Finding{Kind: "secret", Severity: "high", Location: loc("ghcr.io/o/a:1@layer3:app/.env")}, 65, 65, "image layer"},
		{"history only", Finding{Kind: "secret", Severity: "high", Location: loc("repo/.env@blob:abcdef123456"),
			Extra: map[string]string{"history": "not in HEAD"}}, 55, 55, "git history only"},
		{"test path", Finding{Kind: "secret", Severity: "high", Location: loc("src/__tests__/a.test.js")}, 45, 45, "test path"},
		{"example path", Finding{Kind: "secret", Severity: "high", Location: loc("examples/demo/config.js")}, 45, 45, "test path"},
		{"floor at 0", Finding{Kind: "intel", Severity: "info", Location: loc("test/x.js")}, 0, 0, "test path"},
	}
	for _, c := range cases {
		s, why := Score(c.f)
		if s < c.min || s > c.max {
			t.Errorf("%s: score %d, want %d..%d (%v)", c.name, s, c.min, c.max, why)
		}
		if !slices.Contains(why, c.reason) {
			t.Errorf("%s: reasons %v, want %q", c.name, why, c.reason)
		}
	}
}

// The same finding in a test path scores lower than anywhere else.
func TestScoreTestPathLower(t *testing.T) {
	f := Finding{Kind: "secret", Severity: "high", Location: Location{Source: "src/config.js"}}
	g := f
	g.Location.Source = "src/tests/config.js"
	a, _ := Score(f)
	b, _ := Score(g)
	if b >= a {
		t.Fatalf("test path %d, elsewhere %d", b, a)
	}
}

func TestSortByScore(t *testing.T) {
	fs := []Finding{
		{Name: "a", Kind: "secret", Severity: "high", Location: Location{Source: "b.js"}},
		{Name: "b", Kind: "secret", Severity: "medium", Location: Location{Source: "a.js"}, Verification: &Verification{Status: "live"}},
		{Name: "c", Kind: "intel", Severity: "info", Location: Location{Source: "a.js"}},
		{Name: "d", Kind: "secret", Severity: "high", Location: Location{Source: "a.js"}},
		{Name: "e", Kind: "secret", Severity: "critical", Location: Location{Source: "z.js"}},
	}
	SetScores(fs)
	SortByScore(fs)
	var got string
	for _, f := range fs {
		got += f.Name
	}
	// live medium 90, critical 80, then the two highs by source, intel last
	if got != "bedac" {
		t.Fatalf("order %s", got)
	}
}
