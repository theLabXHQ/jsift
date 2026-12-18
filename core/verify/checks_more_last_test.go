package verify

import "testing"

// Every checks_more_last check builds a request its own allowlist accepts, and the
// billed one is opt-in.
func TestGapJ3Checks(t *testing.T) {
	all := append([]simpleCheck{}, j3Checks...)
	for _, p := range j3Posts {
		all = append(all, p.simpleCheck)
	}
	for _, c := range all {
		v, _ := For(c.detector)
		if v == nil {
			t.Errorf("%s: no verifier", c.detector)
			continue
		}
		s := "M3n8B7v6C5x4Z3a2S1d9F8g7H6j5K4l3"
		r, err := v.Build(Input{Secret: s})
		if err != nil {
			t.Errorf("%s: %v", c.detector, err)
			continue
		}
		if err := v.Allowed(r, s); err != nil {
			t.Errorf("%s: %s %s: %v", c.detector, r.Method, r.URL, err)
		}
		if !v.Control {
			t.Errorf("%s: a generated check must be confirmed with a made-up key", c.detector)
		}
		if _, m := j3Metered[c.detector]; m && !v.OptIn {
			t.Errorf("%s: the billed check must be opt-in", c.detector)
		}
	}
}

// The answers the probe saw from each provider map to the right status.
func TestGapJ3Interpret(t *testing.T) {
	cases := []struct {
		id     string
		status int
		body   string
		want   Status
	}{
		{"ethplorer-key", 401, `{"error":{"code":1,"message":"Invalid API key"}}`, Revoked},
		{"ethplorer-key", 200, `{"address":"0xdac1","symbol":"USDT"}`, Live},
		{"refiner-api-key", 404, `{"message":"API key not valid or does not exist"}`, Revoked},
		{"refiner-api-key", 404, `{"error":"Resource or route not found."}`, Unknown},
		{"refiner-api-key", 200, `[]`, Live},
		{"speechtext-ai-api-key", 400, `{"error": "API key is expired or you don't have permissions to call this endpoint!"}`, Revoked},
		{"speechtext-ai-api-key", 400, `{"error": "task not found"}`, Live},
		{"lessannoyingcrm-api-key", 400, `{"ErrorCode":"x","ErrorDescription":"Invalid credentials. Please make sure your authentication is correct."}`, Revoked},
		{"lessannoyingcrm-api-key", 200, `{"Result":{"UserName":"x"}}`, Live},
		{"thousandeyes-key", 401, `{"error":"invalid_token","error_description":"Invalid access token"}`, Revoked},
		{"composio-org-api-key", 401, `{"error":{"message":"Invalid API key","code":801}}`, Revoked},
		{"eraser-api-key", 401, `Unauthenticated`, Revoked},
		{"bombbomb-api-key", 401, ``, Revoked},
		{"customerio-app-api-key", 401, `{"errors":[{"detail":"unauthorized","status":"401"}]}`, Revoked},
		{"nightfall-api-key", 401, `{"code":40101,"message":"Unauthorized"}`, Revoked},
	}
	for _, c := range cases {
		v, _ := For(c.id)
		if v == nil {
			t.Errorf("%s: no verifier", c.id)
			continue
		}
		if got, why := v.Interpret(Response{Status: c.status, Body: []byte(c.body)}); got != c.want {
			t.Errorf("%s %d %s: got %v (%s), want %v", c.id, c.status, c.body, got, why, c.want)
		}
	}
}

// The detectors the probe ruled out say why in their own words: no
// placeholder is left in the list the round went through.
func TestGapJ3ReasonsAreSpecific(t *testing.T) {
	for _, id := range []string{
		"alibaba-access-key-id", "cloudinary-url", "customerio-key", "docker-hub-token",
		"infura-api-key-secret", "linenotify-key", "metabase-key", "nuget-api-key",
		"paymongo-key", "pubnubpublishkey-sub-key", "salescookie-key", "solarwindsobservability-key",
		"storychief-api-key", "typetalk-key", "upstash-redis-token",
	} {
		v, why := For(id)
		if v != nil {
			continue
		}
		if placeholderReason(why) {
			t.Errorf("%s: still a placeholder reason: %s", id, why)
		}
	}
}
