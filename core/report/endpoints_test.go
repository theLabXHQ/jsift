package report

import (
	"bytes"
	"testing"

	"github.com/theLabXHQ/jsift/core/finding"
)

func TestEndpoints(t *testing.T) {
	ep := func(v string, extra map[string]string) finding.Finding {
		return finding.Finding{Detector: "api-endpoint", Value: v, Secret: v, Extra: extra}
	}
	fs := []finding.Finding{
		ep("/api/v1/users", map[string]string{"method": "POST", "params": "email,role"}),
		ep("/api/v1/users", map[string]string{"method": "POST", "params": "role,name"}),
		ep("/api/v1/users", nil), // GET? hidden: the URL is known with its method
		ep("/api/v1/search?q=x", map[string]string{"params": "q"}),
		ep("/teams/{id}", map[string]string{"method": "GET,DELETE", "base": "https://api.acme.io/v2/"}),
		ep("https://staging.acme.io/v1", nil),
		ep("/api/v1/gone", map[string]string{"method": "PUT"}),
		{Detector: "app-route", Secret: "/admin/[id]"},
		{Detector: "app-route", Value: "/admin/[id]"},
		{Detector: "aws-access-key", Value: "AKIA..."},
		{Detector: "api-endpoint", Value: "/dropped/x", Dropped: "placeholder"},
	}
	fs[6].Seen = "resolved"
	var buf bytes.Buffer
	if err := Endpoints(&buf, fs); err != nil {
		t.Fatal(err)
	}
	want := "ROUTE /admin/[id]\n" +
		"GET? /api/v1/search?q=x [q]\n" +
		"POST /api/v1/users [email,role,name]\n" +
		"DELETE https://api.acme.io/v2/teams/{id}\n" +
		"GET https://api.acme.io/v2/teams/{id}\n" +
		"GET? https://staging.acme.io/v1\n"
	if buf.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", buf.String(), want)
	}
}
