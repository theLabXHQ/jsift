package verify

import (
	"strings"
	"testing"
)

// Each two-part check builds a request its own endpoint accepts
// when the companion was found, and is skipped with a reason when it was
// not. The single-value three need no companion.
func TestK2ChecksNeedTheirCompanion(t *testing.T) {
	const secret = "jsift0probe0value0000000000000000"
	const pair = "jsiftprobecompanion"
	type row struct {
		id     string
		method string
		paired bool
	}
	var rows []row
	for _, c := range k2PairChecks {
		rows = append(rows, row{c.detector, "GET", true})
	}
	for _, c := range k2PairPostChecks {
		rows = append(rows, row{c.detector, "POST", true})
	}
	for _, c := range k2SingleChecks {
		rows = append(rows, row{c.detector, "GET", false})
	}
	for _, r := range rows {
		v, why := For(r.id)
		if v == nil {
			t.Errorf("%s: no verifier (%s)", r.id, why)
			continue
		}
		if v.Endpoint.Method != r.method {
			t.Errorf("%s: method %s, want %s", r.id, v.Endpoint.Method, r.method)
		}
		req, err := v.Build(Input{Secret: secret, Pair: pair})
		if err != nil {
			t.Errorf("%s: build with a companion: %v", r.id, err)
			continue
		}
		if err := v.Allowed(req, secret); err != nil {
			t.Errorf("%s: %s %s: %v", r.id, req.Method, req.URL, err)
		}
		if !strings.HasPrefix(req.URL, "https://") {
			t.Errorf("%s: not https: %s", r.id, req.URL)
		}
		_, err = v.Build(Input{Secret: secret})
		if r.paired {
			if reason, ok := IsSkip(err); !ok {
				t.Errorf("%s: ran without a companion", r.id)
			} else if reason == "" {
				t.Errorf("%s: skipped without saying why", r.id)
			}
		} else if err != nil {
			t.Errorf("%s: needs no companion but refused one: %v", r.id, err)
		}
	}
}

// A two-part check never claims a key is dead: the rejection could be the
// companion. The providers that answer 200 with the verdict in the body are
// read the same way.
func TestK2RejectionsReadAsUnknown(t *testing.T) {
	cases := []struct {
		id     string
		status int
		body   string
		want   Status
	}{
		{"atlassian-api-token", 401, `{"code":401,"message":"Unauthorized"}`, Unknown},
		{"atlassian-api-token", 200, `{"account_id":"x"}`, Live},
		{"cloudflare-global-api-key", 403, `{"errors":[{"code":9103,"message":"Unknown X-Auth-Key or X-Auth-Email"}]}`, Unknown},
		{"saucelabs-access-key", 401, `{"detail":"Authorization failed"}`, Unknown},
		{"paypal-oauth-secret", 401, `{"error":"invalid_client"}`, Unknown},
		{"skybiometry-key", 400, `{"error_code":201,"error_message":"API_KEY_DOES_NOT_EXIST"}`, Unknown},
		{"apptivo-key", 200, `{"reason":"Api Key/ Access Key Wrong","status":"FAILURE"}`, Unknown},
		{"apptivo-key", 200, `{"status":"SUCCESS","data":[]}`, Live},
		{"larksuiteapikey-key", 200, `{"code":10014,"msg":"app id not exists"}`, Unknown},
		{"larksuiteapikey-key", 200, `{"code":0,"tenant_access_token":"t-x"}`, Live},
		// the three that need no companion do report a dead key
		{"bitbucket-token", 401, `{"error":{"message":"Token is invalid"}}`, Revoked},
		{"trulioo-api-key", 401, ``, Revoked},
		{"bridge-api-server-token", 401, `{"code":"not_allowed"}`, Revoked},
	}
	for _, c := range cases {
		v, _ := For(c.id)
		if v == nil {
			t.Errorf("%s: no verifier", c.id)
			continue
		}
		if got, why := v.Interpret(Response{Status: c.status, Body: []byte(c.body)}); got != c.want {
			t.Errorf("%s %d: got %v (%s), want %v", c.id, c.status, got, why, c.want)
		}
	}
}

// The replaced reasons are gone, and the measured ones are there.
func TestK2ReasonsWereReplaced(t *testing.T) {
	for _, id := range []string{"atlassian-api-token", "bitbucket-token", "docker-hub-token", "mongodb-atlas-sa", "planetscale-token"} {
		if why, ok := Never[id]; ok {
			t.Errorf("%s: still refused with %q", id, why)
		}
		if v, _ := For(id); v == nil {
			t.Errorf("%s: no verifier", id)
		}
	}
	for _, id := range []string{"aylien-key", "okendo-api-key", "glean-api-token", "plaid-secret-key"} {
		if Never[id] == "" {
			t.Errorf("%s: no reason recorded", id)
		}
	}
}
