package verify

import (
	"context"
	"strings"
	"testing"
)

func TestAccessGitHub(t *testing.T) {
	var asked []string
	send := func(_ context.Context, r Request) (Response, error) {
		asked = append(asked, r.Method+" "+r.URL+" auth="+r.Header["Authorization"])
		switch {
		case strings.Contains(r.URL, "/user/repos"):
			return Response{Status: 200, Body: []byte(`[{"full_name":"acme/api","private":true,"permissions":{"admin":true,"push":true}},{"full_name":"acme/site","private":false,"permissions":{"admin":false,"push":true}}]`)}, nil
		case strings.Contains(r.URL, "/user/orgs"):
			return Response{Status: 200, Body: []byte(`[{"login":"acme"},{"login":"acme-labs"}]`)}, nil
		}
		return Response{Status: 404}, nil
	}
	base := Request{Method: "GET", URL: "https://api.github.com/user", Header: map[string]string{"Authorization": "Bearer tok123"}}
	got := Access(context.Background(), "github-token", "tok123", base, send)
	want := "repos=2 (private 1, push 2, admin 1) admin on acme/api; orgs=2 (acme,acme-labs)"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	for _, a := range asked {
		if !strings.HasPrefix(a, "GET https://api.github.com/") || !strings.HasSuffix(a, "auth=Bearer tok123") {
			t.Errorf("unexpected request %s", a)
		}
	}
}

func TestAccessSkipsKeyInURL(t *testing.T) {
	sent := false
	send := func(context.Context, Request) (Response, error) { sent = true; return Response{}, nil }
	base := Request{Method: "GET", URL: "https://api.github.com/user?token=tok123", Header: map[string]string{}}
	if Access(context.Background(), "github-token", "tok123", base, send) != "" || sent {
		t.Fatal("a key sent in the URL must not be re-sent")
	}
}

func TestAccessSummarizers(t *testing.T) {
	if s := fields("token", "scopes[]", "expires_at")([]byte(`{"scopes":["read_api","api"],"expires_at":"2027-01-01"}`)); s != "token scopes=api,read_api expires_at=2027-01-01" {
		t.Errorf("fields: %q", s)
	}
	if s := countIn("result", "zones", "name")([]byte(`{"result":[{"name":"a.com"},{"name":"b.com"}]}`)); s != "zones=2 (a.com,b.com)" {
		t.Errorf("countIn: %q", s)
	}
	if s := total("droplets", "meta.total")([]byte(`{"meta":{"total":7}}`)); s != "droplets=7" {
		t.Errorf("total: %q", s)
	}
}

func TestAccessStepsReadOnly(t *testing.T) {
	for det, steps := range accessSteps {
		if v, _ := For(det); v == nil {
			t.Errorf("%s: access steps without a verifier", det)
		}
		for _, s := range steps {
			if !strings.HasPrefix(s.Path, "/") || strings.Contains(s.Path, "{") {
				t.Errorf("%s: bad path %s", det, s.Path)
			}
		}
	}
}
