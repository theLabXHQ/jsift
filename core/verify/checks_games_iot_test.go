package verify

import "testing"

// Every checks_games_iot check builds a request its own allowlist accepts; metered
// checks are opt-in; the rest say why they have no check.
func TestGapF2Checks(t *testing.T) {
	for _, c := range f2Checks {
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
		if _, m := f2Metered[c.detector]; m && !v.OptIn {
			t.Errorf("%s: the metered check must be opt-in", c.detector)
		}
	}
	for _, id := range []string{"playfab-secret-key", "home-assistant-long-lived-token", "photon-app-id", "azure-iot-sas-token", "storacha-agent-private-key"} {
		if _, ok := Never[id]; !ok {
			t.Errorf("%s: neither verified nor listed in Never", id)
		}
	}
}
