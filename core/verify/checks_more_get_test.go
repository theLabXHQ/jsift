package verify

import "testing"

// Every checks_more_get check builds a GET its own allowlist accepts, metered
// checks are opt-in, and the detectors the probe ruled out say why.
func TestGapJ1Checks(t *testing.T) {
	for _, c := range j1Checks {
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
		if _, m := j1Metered[c.detector]; m && !v.OptIn {
			t.Errorf("%s: the metered check must be opt-in", c.detector)
		}
	}
	for _, id := range []string{
		"checio-key", "commercejs-key", "holistic-key", "sigopt-key", "timezoneapi-token",
		"lexigram-key", "iexcloud-key", "clinchpad-key", "nicereply-key", "sourcegraph-cody-key",
		"formcraft-key", "fxmarket-key", "qualaroo-key", "sherpadesk-key", "fileio-secret-key",
		"reallysimplesystems-api-key", "viewneo-api-key", "zipapi-key", "raven-key",
		"getemail-io-api-key", "shipday-key", "larksuite-app-access-token",
	} {
		if _, ok := Never[id]; !ok {
			t.Errorf("%s: neither verified nor listed in Never", id)
		}
	}
}

// The answers the probe recorded must read as the probe read them.
func TestGapJ1Interpreters(t *testing.T) {
	cases := []struct {
		det    string
		status int
		body   string
		want   Status
	}{
		{"fetchrss-api-key", 200, `{"success":false,"error":{"message":"Not authorised","code":401}}`, Revoked},
		{"fetchrss-api-key", 200, `{"success":true,"result":[]}`, Live},
		{"geocode-key", 200, `{"error":{"description":"Authentication token: abc not found."}}`, Revoked},
		{"geocode-key", 200, `{"success":false,"error":{"code":"006","message":"Request Throttled."}}`, Unknown},
		{"geocodio-key", 403, `{"error":"Invalid API key"}`, Revoked},
		{"humanity-key", 200, `{"status":3,"data":"Invalid token key - Please re-authenticate"}`, Revoked},
		{"larksuite-user-access-token", 200, `{"code":20005,"msg":"invalid access token"}`, Revoked},
		{"larksuite-user-access-token", 200, `{"code":0,"data":{"name":"Ann"}}`, Live},
		{"moosend-key", 200, `{"Code":100,"Error":"USER_NOT_FOUND","Context":null}`, Revoked},
		{"moosend-key", 200, `{"Code":0,"Error":null,"Context":{}}`, Live},
		{"parseur-api-key", 403, `{"non_field_errors":"Authentication failed"}`, Revoked},
		{"pubnub-subscription-key", 400, `{"error":true,"status":400,"message":"Invalid Subscribe Key"}`, Revoked},
		{"pubnub-subscription-key", 403, `{"message":"Token is required"}`, Live},
		{"pubnub-subscription-key", 200, `{"status":200,"data":[]}`, Live},
		{"semaphore-key", 200, `{"apikey":["The selected apikey is invalid."]}`, Revoked},
	}
	for _, c := range cases {
		f, ok := j1Interpret[c.det]
		if !ok {
			t.Errorf("%s: no interpreter", c.det)
			continue
		}
		got, _ := f(Response{Status: c.status, Body: []byte(c.body)})
		if got != c.want {
			t.Errorf("%s %d: got %v, want %v", c.det, c.status, got, c.want)
		}
	}
}
