package verify

import (
	"strings"
	"testing"
)

// Every check of checks_documented.go builds a request its own endpoint accepts, and
// no check sends the secret in the URL unless the endpoint says so.
func TestK1ChecksBuildAllowedRequests(t *testing.T) {
	const secret = "jsift0probe0value0000000000000000"
	type row struct {
		c      simpleCheck
		method string
		body   string
	}
	var rows []row
	for _, c := range k1Checks {
		rows = append(rows, row{c, "GET", ""})
	}
	for _, c := range k1PostChecks {
		rows = append(rows, row{c.simpleCheck, "POST", c.body})
	}
	for _, r := range rows {
		v, why := For(r.c.detector)
		if v == nil {
			t.Errorf("%s: no verifier (%s)", r.c.detector, why)
			continue
		}
		if v.Endpoint.Method != r.method {
			t.Errorf("%s: method %s, want %s", r.c.detector, v.Endpoint.Method, r.method)
		}
		req, err := v.Build(Input{Secret: secret})
		if err != nil {
			t.Errorf("%s: build: %v", r.c.detector, err)
			continue
		}
		if err := v.Allowed(req, secret); err != nil {
			t.Errorf("%s: %s %s: %v", r.c.detector, req.Method, req.URL, err)
		}
		if !strings.HasPrefix(req.URL, "https://") {
			t.Errorf("%s: not https: %s", r.c.detector, req.URL)
		}
	}
}

// The answers these providers gave a made-up key: each reads as a
// rejection, while the status alone - a rate limit or a block - does not.
func TestK1RejectionsReadAsRevoked(t *testing.T) {
	cases := []struct {
		id     string
		status int
		body   string
		want   Status
	}{
		{"brave-search-api-key", 422, `{"error":{"status":422,"detail":"The provided API key is invalid."}}`, Revoked},
		{"brave-search-api-key", 429, `{}`, Unknown},
		{"brex-access-token", 403, `{"type":"FORBIDDEN","message":"Invalid or Revoked Token"}`, Revoked},
		{"brex-access-token", 403, `{"type":"FORBIDDEN","message":"quota exceeded"}`, Unknown},
		{"crossmint-api-key", 403, `{"error":true,"message":"Malformed API key."}`, Revoked},
		{"datadog-identifiable-token", 403, `{"errors":["Forbidden"]}`, Revoked},
		{"datadog-identifiable-token", 200, `{"valid":true}`, Live},
		{"devin-api-key", 403, `{"detail":"Unauthorized"}`, Revoked},
		{"liveblocks-secret-key", 403, `{"error":"INVALID_SECRET_KEY","message":"Invalid secret key"}`, Revoked},
		{"maptiler-api-key", 403, `Invalid key - Get your FREE key at https://cloud.maptiler.com/`, Revoked},
		{"mezmo-iam-key", 400, `{"error":"Service Key Validation Error: Invalid or deactivated servicekey"}`, Revoked},
		{"ngrok-personal-access-token", 403, `{"error_code":"ERR_NGROK_203","msg":"properly formed, but it is invalid"}`, Revoked},
		{"novita-ai-api-key", 403, `{"code":403,"reason":"INVALID_API_KEY"}`, Revoked},
		{"paddle-api-key", 403, `{"error":{"code":"authentication_malformed"}}`, Revoked},
		{"tinybird-token", 403, `{"error":"invalid authentication token."}`, Revoked},
		{"configcat-sdk-key", 403, `<Error><Code>AccessDenied</Code></Error>`, Revoked},
		{"devcycle-sdk-key", 403, `<Error><Code>AccessDenied</Code></Error>`, Revoked},
		// the plain 401 providers of the round need no mapping
		{"anthropic-oauth-token", 401, `{"error":{"type":"authentication_error"}}`, Revoked},
		{"stripe-org-key", 401, `{"error":{"message":"Invalid API Key provided"}}`, Revoked},
		{"unkey-root-key", 401, `{"error":{"detail":"The provided root key is invalid."}}`, Revoked},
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
