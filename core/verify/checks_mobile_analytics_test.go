package verify

import "testing"

// Every checks_mobile_analytics check builds a request its own allowlist accepts; every
// other checks_mobile_analytics detector says why it has no check.
func TestGapD2Checks(t *testing.T) {
	for _, c := range d2Checks {
		v, _ := For(c.detector)
		if v == nil {
			t.Errorf("%s: no verifier", c.detector)
			continue
		}
		s := "Q2w9E8r7T6y5U4i3O2p1ZaXsDcVfBgHn"
		r, err := v.Build(Input{Secret: s})
		if err != nil {
			t.Errorf("%s: %v", c.detector, err)
			continue
		}
		if err := v.Allowed(r, s); err != nil {
			t.Errorf("%s: %s %s: %v", c.detector, r.Method, r.URL, err)
		}
	}
	for _, id := range []string{"tbank-invest-api-token", "branch-io-secret", "openpipe-api-key", "chainstack-node-url", "infobip-api-key"} {
		if _, ok := Never[id]; !ok {
			t.Errorf("%s: neither verified nor listed in Never", id)
		}
	}
}
