package finding

import "testing"

func tr(b bool) *bool { return &b }

func TestConfidence(t *testing.T) {
	cases := []struct {
		name string
		f    Finding
		want string
	}{
		{"provider format", Finding{Kind: "secret", Severity: "critical"}, High},
		{"live wins over kind", Finding{Kind: "suspicious", Verification: &Verification{Status: "live"}}, High},
		{"account-dependent key", Finding{Kind: "review"}, Medium},
		{"public by design", Finding{Kind: "public-by-design"}, Medium},
		{"generic match", Finding{Kind: "suspicious"}, Low},
		{"recon intel", Finding{Kind: "intel"}, Low},
		{"dropped placeholder", Finding{Kind: "secret", Dropped: "placeholder"}, Low},
		{"soft checksum missed", Finding{Kind: "secret", LocallyValid: tr(false)}, Medium},
		{"checksum passed", Finding{Kind: "secret", LocallyValid: tr(true)}, High},
		{"partly rebuilt", Finding{Kind: "secret", Partial: true}, Medium},
		{"partly rebuilt generic", Finding{Kind: "suspicious", Partial: true}, Low},
		{"unknown kind", Finding{Kind: "something"}, Low},
		{"revoked keeps its level", Finding{Kind: "secret", Verification: &Verification{Status: "revoked"}}, High},
	}
	for _, c := range cases {
		if got := Confidence(c.f); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestConfidenceRank(t *testing.T) {
	if ConfidenceRank(Low) >= ConfidenceRank(Medium) || ConfidenceRank(Medium) >= ConfidenceRank(High) {
		t.Fatal("levels must rise from low to high")
	}
	if ConfidenceRank("") != 0 || ConfidenceRank("huge") != 0 {
		t.Fatal("a value that is not a level must rank 0, so a flag can reject it")
	}
}

func TestSetConfidence(t *testing.T) {
	fs := []Finding{{Kind: "secret"}, {Kind: "intel"}}
	SetConfidence(fs)
	if fs[0].Confidence != High || fs[1].Confidence != Low {
		t.Fatalf("got %q and %q", fs[0].Confidence, fs[1].Confidence)
	}
}
