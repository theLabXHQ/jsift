package verify

import "testing"

// Every checks_b2b check builds a request its own allowlist accepts; the rest
// say why they have no check.
func TestGapG2Checks(t *testing.T) {
	ids := []string{}
	for _, c := range g2Checks {
		ids = append(ids, c.detector)
	}
	for _, c := range g2Post {
		ids = append(ids, c.detector)
	}
	for _, id := range ids {
		v, _ := For(id)
		if v == nil {
			t.Errorf("%s: no verifier", id)
			continue
		}
		s := "Q2w9E8r7T6y5U4i3O2p1ZaXsDcVfBgHn"
		r, err := v.Build(Input{Secret: s})
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		if err := v.Allowed(r, s); err != nil {
			t.Errorf("%s: %s %s: %v", id, r.Method, r.URL, err)
		}
	}
	// paired: the companion is the Basic user or the account subdomain
	for _, c := range append(append([]simpleCheck{}, g2Paired...), g2Hosts...) {
		v, _ := For(c.detector)
		if v == nil {
			t.Errorf("%s: no verifier", c.detector)
			continue
		}
		s := "Q2w9E8r7T6y5U4i3O2p1ZaXsDcVfBgHn"
		if _, err := v.Build(Input{Secret: s}); err == nil {
			t.Errorf("%s: built a request without the companion", c.detector)
		}
		r, err := v.Build(Input{Secret: s, Pair: "acme"})
		if err != nil {
			t.Errorf("%s: %v", c.detector, err)
			continue
		}
		if err := v.Allowed(r, s); err != nil {
			t.Errorf("%s: %s %s: %v", c.detector, r.Method, r.URL, err)
		}
	}
	for _, c := range g2Hosts {
		if v, _ := For(c.detector); v != nil && (!v.OptIn || v.OptInClass != "hosts") {
			t.Errorf("%s: a per-account host must be opt-in (hosts)", c.detector)
		}
	}
	for _, id := range []string{"greenhouse-api-key", "n8n-encryption-key", "segment-write-key", "plaid-processor-token", "waveapps-access-token"} {
		if _, ok := Never[id]; !ok {
			t.Errorf("%s: neither verified nor listed in Never", id)
		}
	}
}
