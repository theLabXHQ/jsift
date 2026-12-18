package verify

import "testing"

// Every checks_ai_agents check builds a request its own allowlist accepts; metered
// checks are opt-in; the rest say why they have no check.
func TestGapH2Checks(t *testing.T) {
	for _, c := range h2Checks {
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
		if r.Method != "GET" {
			t.Errorf("%s: %s is not a GET", c.detector, r.Method)
		}
		if _, m := h2Metered[c.detector]; m && !v.OptIn {
			t.Errorf("%s: the metered check must be opt-in", c.detector)
		}
	}
	for _, id := range []string{"checkout-nas-secret-key", "vespa-cloud-data-plane-token", "veracode-api-key-secret", "wechat-pay-api-key", "checkout-nas-public-key", "tencent-cloud-secret-key"} {
		if _, ok := Never[id]; !ok {
			t.Errorf("%s: neither verified nor listed in Never", id)
		}
	}
}
