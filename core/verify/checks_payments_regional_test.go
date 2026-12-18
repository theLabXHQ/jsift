package verify

import "testing"

// Every checks_payments_regional check builds a request its own allowlist accepts, with the
// secret kept out of the URL.
func TestGapC4Checks(t *testing.T) {
	secrets := map[string]string{
		"omise-secret-key":          "skey_test_5x0k2m9q8w7e6r5t4y3",
		"circle-api-key":            "TEST_API_KEY:0123456789abcdef0123456789abcdef:fedcba9876543210fedcba9876543210",
		"flagsmith-server-side-key": "ser.Q2w9E8r7T6y5U4i3O2p1Za",
		"steel-api-key":             "ste-Q2w9E8r7T6y5U4i3O2p1ZaXs",
		"chroma-cloud-api-key":      "ck-Q2w9E8r7T6y5U4i3O2p1ZaXs",
		"chatwork-api-token":        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
		"gcore-api-token":           "7711_0f1e2d3c4b5a69788796a5b4c3d2e1f0",
		"growthbook-secret-key":     "secret_admin_Q2w9E8r7T6y5U4i3",
		"kakao-rest-api-key":        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
		"blockfrost-project-id":     "previewQ2w9E8r7T6y5U4i3O2p1ZaXsDcVfBg",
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
	if v, _ := For("kakao-rest-api-key"); v == nil || !v.OptIn {
		t.Errorf("kakao-rest-api-key: the metered check must be opt-in")
	}
	for _, id := range []string{"wompi-private-key", "tosspayments-secret-key", "turbopuffer-api-key", "zapier-mcp-connection-url"} {
		if _, ok := Never[id]; !ok {
			t.Errorf("%s: neither verified nor listed in Never", id)
		}
	}
}
