package verify

import "testing"

// Every checks_devtools check builds a request its own allowlist accepts, with the
// secret kept out of the URL; the others are listed in Never.
func TestGapD1Checks(t *testing.T) {
	secrets := map[string]string{
		"permit-api-key":      "permit_key_Q2w9E8r7T6y5U4i3O2p1ZaXsDcVfBgHnJmKlQ2w9E8r7T6y5U4i3O2p1ZaXsDcVfBgHnJmKlQ2w9E8r7T6y5U4i3O2p",
		"promptlayer-api-key": "pl_0f1e2d3c4b5a69788796a5b4c3d2e1f0",
		"svix-api-key":        "sk_Q2w9E8r7T6y5U4i3O2p1ZaXsDcVfBg.eu",
	}
	for id, s := range secrets {
		v, _ := For(id)
		if v == nil {
			t.Errorf("%s: no verifier", id)
			continue
		}
		r, err := v.Build(Input{Secret: s})
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		if err := v.Allowed(r, s); err != nil {
			t.Errorf("%s: %s %s: %v", id, r.Method, r.URL, err)
		}
	}
	if v, _ := For("svix-api-key"); v != nil {
		if _, err := v.Build(Input{Secret: "testsk_Q2w9E8r7T6y5U4i3O2p1ZaXs"}); err == nil {
			t.Errorf("svix-api-key: a token without a region must be skipped")
		}
	}
	for _, id := range []string{"coralogix-api-key", "depot-org-token", "transbank-api-key-secret", "vtex-app-token", "dune-api-key"} {
		if _, ok := Never[id]; !ok {
			t.Errorf("%s: neither verified nor listed in Never", id)
		}
	}
}
