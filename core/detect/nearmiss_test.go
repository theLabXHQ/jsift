package detect

import (
	"strings"
	"testing"
)

func TestPatternLeadsReadsTheLiteralAndLength(t *testing.T) {
	cases := []struct {
		pat  string
		want []nmLead
	}{
		// boundary() keeps the format in the "secret" group
		{boundary(`shpat_[a-fA-F0-9]{32}`).String(), []nmLead{{"shpat_", 38, 38}}},
		// an alternation inside the prefix gives one lead per branch
		{boundary(`shp(?:at|ca|pa)_[a-fA-F0-9]{32}`).String(), []nmLead{
			{"shpat_", 38, 38}, {"shpca_", 38, 38}, {"shppa_", 38, 38}}},
		// a leading alternation of whole prefixes
		{boundary(`(?:AKIA|ASIA)[A-Z2-7]{16}`).String(), []nmLead{{"AKIA", 20, 20}, {"ASIA", 20, 20}}},
		// a range, and a class with no literal at all
		{boundary(`glpat-[A-Za-z0-9_\-]{20,50}`).String(), []nmLead{{"glpat-", 26, 56}}},
		{boundary(`[0-9a-f]{32}`).String(), []nmLead{{"", 32, 32}}},
	}
	for _, c := range cases {
		got := patternLeads(c.pat)
		if len(got) != len(c.want) {
			t.Fatalf("%s: got %v, want %v", c.pat, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: lead %d = %v, want %v", c.pat, i, got[i], c.want[i])
			}
		}
	}
}

func TestNearMissLiteralKeepsOnlyProviderPrefixes(t *testing.T) {
	for _, l := range []string{"shpat_", "amzn.mws.", "PMAK-", "xkeysib-", "AKIAX"} {
		if !nearMissLiteral(l) {
			t.Errorf("%q should be usable as a prefix", l)
		}
	}
	// too short, a bare word, a URL or a connection string: not a prefix
	for _, l := range []string{"shp", "key-", "token", "https://", "Endpoint=", "a_bc_", "user:"} {
		if nearMissLiteral(l) {
			t.Errorf("%q should not be usable as a prefix", l)
		}
	}
}

func TestNearMissReportsABrokenAlphabetAndNothingElse(t *testing.T) {
	// one character of the body is not hex, so shopify-token cannot match
	broken := "shpat_6b18ae00b739f2ca1617dd7c5b99e1cO"
	sp := nearMiss(Input{Value: `var t="` + broken + `"`})
	if len(sp) != 1 {
		t.Fatalf("got %d spans for a broken Shopify token, want 1", len(sp))
	}
	if sp[0].Secret != broken {
		t.Errorf("secret = %q, want %q", sp[0].Secret, broken)
	}
	if !strings.Contains(sp[0].Dropped, "shpat_") || !strings.Contains(sp[0].Dropped, "alphabet") {
		t.Errorf("dropped reason does not say what is wrong: %q", sp[0].Dropped)
	}
	// a valid token belongs to its own detector, so the net stays out
	valid := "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"
	if sp := nearMiss(Input{Value: `var t="` + valid + `"`}); len(sp) != 0 {
		t.Errorf("the net reported a valid token: %q", sp[0].Secret)
	}
	// the right length is part of the format: a short value is not a
	// near miss, it is something else entirely
	if sp := nearMiss(Input{Value: `var t="shpat_6b18ae00"`}); len(sp) != 0 {
		t.Errorf("the net reported a value of the wrong length: %q", sp[0].Secret)
	}
}

func TestNearMissIgnoresAPrefixInsideAWord(t *testing.T) {
	// the literal has to start a value, not sit inside a longer name,
	// which is what flooded the clean corpus before the boundary
	in := Input{Value: `parser.shpat_6b18ae00b739f2ca1617dd7c5b99e1cO`}
	if sp := nearMiss(in); len(sp) != 0 {
		t.Errorf("matched inside a word: %q", sp[0].Secret)
	}
}

func TestNearMissTableIsDerivedFromTheRules(t *testing.T) {
	tab, find := nearMissReady()
	if find == nil || len(tab) < 100 {
		t.Fatalf("table has %d literals, want at least 100 derived from the registry", len(tab))
	}
	for lit, p := range tab {
		if !nearMissLiteral(lit) {
			t.Errorf("%q is in the table but is not a usable prefix", lit)
		}
		if p.lo < len(lit)+4 || p.hi < p.lo || len(p.owners) == 0 {
			t.Errorf("%q: lo=%d hi=%d owners=%d", lit, p.lo, p.hi, len(p.owners))
		}
	}
	// the net gets the literals as keywords, so a scan's gate reaches it
	d := ByID("near-miss-provider-value")
	if len(d.Keywords) != len(tab) {
		t.Errorf("the net has %d keywords for %d literals", len(d.Keywords), len(tab))
	}
}
