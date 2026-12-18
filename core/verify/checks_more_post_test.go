package verify

import "testing"

// Every checks_more_post check builds a request its own allowlist accepts, the
// billed ones are opt-in, and the detectors the probe ruled out say why.
func TestGapJ2Checks(t *testing.T) {
	all := append([]simpleCheck{}, j2Checks...)
	for _, p := range j2Posts {
		all = append(all, p.simpleCheck)
	}
	for _, c := range all {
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
		if _, m := j2Metered[c.detector]; m && !v.OptIn {
			t.Errorf("%s: the billed check must be opt-in", c.detector)
		}
	}
	for _, p := range j2Posts {
		v, _ := For(p.detector)
		if v != nil && v.Endpoint.Method != "POST" {
			t.Errorf("%s: %s is not a POST", p.detector, v.Endpoint.Method)
		}
		if v != nil && !v.Endpoint.ReadOnlyPost {
			t.Errorf("%s: a POST check must be marked read-only", p.detector)
		}
	}
	for _, id := range []string{
		"meaningcloud-key", "unifyid-key", "postageapp-key", "paralleldots-key",
		"moderation-key", "exportsdk-key", "jupiterone-key", "mesibo-key", "endorlabs-api-key",
	} {
		if _, ok := Never[id]; !ok {
			t.Errorf("%s: neither verified nor listed in Never", id)
		}
	}
}

// The answers the probe recorded must read as the probe read them.
func TestGapJ2Interpreters(t *testing.T) {
	cases := []struct {
		det    string
		status int
		body   string
		want   Status
	}{
		{"dynalist-key", 200, `{"_code":"InvalidToken","_msg":"Token Invalid"}`, Revoked},
		{"dynalist-key", 200, `{"_code":"Ok","files":[]}`, Live},
		{"uptimerobot-key", 200, `{"stat":"fail","error":{"message":"api_key is invalid."}}`, Revoked},
		{"uptimerobot-key", 200, `{"stat":"ok","monitors":[]}`, Live},
		{"uclassify-api-key", 400, `{"statusCode":400,"message":"The api key 'x' doesn't exist."}`, Revoked},
		{"oopspam-key", 403, `{"error":{"code":"API_KEY_INVALID"}}`, Revoked},
	}
	for _, c := range cases {
		f, ok := j2Interpret[c.det]
		if !ok {
			t.Errorf("%s: no interpreter", c.det)
			continue
		}
		if got, _ := f(Response{Status: c.status, Body: []byte(c.body)}); got != c.want {
			t.Errorf("%s %d: got %v, want %v", c.det, c.status, got, c.want)
		}
	}
}

// The probe found what was only guessed at before: the more
// precise reason is the one the report shows.
func TestProbedReasonsReplaceThePlaceholders(t *testing.T) {
	for _, id := range []string{"timezoneapi-token", "viewneo-api-key", "reallysimplesystems-api-key", "getemail-io-api-key"} {
		_, why := For(id)
		if why == "no read-only endpoint confirmed in the provider's documentation" {
			t.Errorf("%s: still the placeholder reason", id)
		}
	}
}
