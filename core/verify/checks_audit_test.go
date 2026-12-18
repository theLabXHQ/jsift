package verify

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Checks corrected by the verifier audit: each answer the provider
// documents maps to the right status.
func TestGapAuditInterpret(t *testing.T) {
	cases := []struct {
		id     string
		status int
		body   string
		want   Status
	}{
		{"blockfrost-project-id", 403, `{"status_code":403,"error":"Forbidden","message":"Invalid project token."}`, Revoked},
		{"blockfrost-project-id", 200, `{"hash":"x"}`, Live},
		{"blockfrost-project-id", 402, `{}`, Unknown},
		{"argocd-api-token", 200, `{"loggedIn":true,"username":"admin","iss":"argocd"}`, Live},
		{"argocd-api-token", 200, `{"loggedIn":false}`, Revoked},
		{"argocd-api-token", 200, `{}`, Revoked},
		{"nagios-xi-api-key", 200, `{"error":"Invalid API Key"}`, Revoked},
		{"nagios-xi-api-key", 200, `{"product":"nagiosxi","running":true}`, Live},
		{"nomad-acl-token", 403, `ACL token not found`, Revoked},
		{"nomad-acl-token", 403, `Permission denied`, Unknown},
		{"borgbase-api-token", 200, `{"data":{"sshList":null},"errors":[{"message":"x","extensions":{"code":"UNAUTHENTICATED"}}]}`, Revoked},
		{"borgbase-api-token", 200, `{"data":{"sshList":[]}}`, Live},
		{"wit-ai-server-token", 400, `{"error":"Bad auth","code":"no-auth"}`, Revoked},
		{"hostio-api-token", 403, `{"title":"Unknown Token"}`, Revoked},
		{"phrase-access-token", 401, `{}`, Unknown},
		{"aws-codecatalyst-pat", 403, `{"message":"AccessDeniedException"}`, Unknown},
		{"murf-api-key", 403, `{}`, Revoked},
		{"yandex-dictionary-api-key", 403, `{"code":401,"message":"API key is invalid"}`, Revoked},
		{"yandex-dictionary-api-key", 402, `{"code":402}`, Revoked},
		{"onyphe-api-key", 400, `{"status":"nok","error":3,"text":"Invalid API key format"}`, Revoked},
		{"malshare-api-key", 400, `Sorry, User specified in api_key GET variable does not exist`, Revoked},
		{"synthesia-api-key", 403, `{"context":"User is not authenticated"}`, Revoked},
		{"synthesia-api-key", 403, `{"context":"missing scope"}`, Unknown},
		{"kochava-api-key", 403, `Forbidden`, Revoked},
		{"signnow-token", 400, `{"error":"invalid_token","code":1537}`, Unknown},
		{"tyk-gateway-secret", 403, `{"status":"error","message":"Attempted administrative access with invalid or missing key!"}`, Revoked},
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

// The ArgoCD check, run against a stand-in server: a good token is live
// with its user, a wrong one (still HTTP 200) is revoked.
func TestGapAuditArgoServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/session/userinfo" {
			w.WriteHeader(404)
			return
		}
		if r.Header.Get("Authorization") != "Bearer good" {
			w.Write([]byte(`{"loggedIn":false}`))
			return
		}
		w.Write([]byte(`{"loggedIn":true,"username":"admin","iss":"argocd"}`))
	}))
	defer srv.Close()
	v, _ := For("argocd-api-token")
	for tok, want := range map[string]Status{"good": Live, "bad": Revoked} {
		req, err := v.Build(Input{Secret: tok, Pair: srv.Listener.Addr().String()})
		if err != nil {
			t.Fatal(err)
		}
		hr, _ := http.NewRequest(req.Method, req.URL, nil)
		for k, val := range req.Header {
			hr.Header.Set(k, val)
		}
		res, err := srv.Client().Do(hr)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		r := Response{Status: res.StatusCode, Body: body}
		if got, why := v.Interpret(r); got != want {
			t.Errorf("%s: got %v (%s), want %v", tok, got, why, want)
		}
		if tok == "good" && Identity("argocd-api-token", r) == "" {
			t.Error("no identity read")
		}
	}
}
