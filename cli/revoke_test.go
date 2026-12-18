package cli

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRevokeListsOnlyDocumentedFormats(t *testing.T) {
	var out, errb bytes.Buffer
	if code := Revoke([]string{"--list"}, nil, &out, &errb); code != 0 {
		t.Fatalf("exit %d", code)
	}
	got := out.String()
	for _, want := range []string{"slack-token", "gitlab-token", "api.fastly.com/tokens/self"} {
		if !strings.Contains(got, want) {
			t.Errorf("--list is missing %q:\n%s", want, got)
		}
	}
	for _, r := range revokers {
		if !strings.HasPrefix(r.url, "https://") {
			t.Errorf("%s: a revocation must go over https, got %q", r.provider, r.url)
		}
		if r.doc == "" || r.ok == nil || r.method == "" {
			t.Errorf("%s: every entry needs a method, an answer test and the provider's documentation", r.provider)
		}
		for _, d := range r.detectors {
			if revokerFor(d) == nil {
				t.Errorf("%s: detector %q does not resolve back", r.provider, d)
			}
		}
	}
}

func TestRevokeSendsNothingWithoutConfirm(t *testing.T) {
	var out, errb bytes.Buffer
	// a well-formed Slack bot token: the format is recognised offline
	code := Revoke([]string{"xoxb-7302948561-6029384756102-HzcrWZFyWdaPCQCQfFmSsUpl"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	got := out.String()
	if !strings.Contains(got, "nothing was sent") || !strings.Contains(got, "auth.revoke") {
		t.Errorf("a dry run must print the request and say nothing was sent, got:\n%s", got)
	}
	if strings.Contains(got, "HzcrWZFyWdaPCQCQfFmSsUpl") {
		t.Error("the middle of the value must stay hidden")
	}
}

func TestRevokeUnknownFormat(t *testing.T) {
	var out, errb bytes.Buffer
	if code := Revoke([]string{"just-some-string-9fj3"}, nil, &out, &errb); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(out.String(), "rotate it in the provider's console") {
		t.Errorf("got %q", out.String())
	}
}

func TestRevokeRejectsDetectorWithoutRevocation(t *testing.T) {
	var out, errb bytes.Buffer
	if code := Revoke([]string{"--detector", "stripe-secret-key", "x"}, nil, &out, &errb); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "no documented self-revocation") {
		t.Errorf("got %q", errb.String())
	}
}

func TestRevokeInputsFromReport(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "r.jsonl")
	lines := `{"detector":"slack-token","secret":"xoxb-1-2-abc","dropped":""}
{"detector":"stripe-secret-key","secret":"sk_live_dropped","dropped":"placeholder"}
not json
{"detector":"gitlab-token","secret":"glpat-abc"}
`
	if err := os.WriteFile(p, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := revokeInputs(nil, p, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].detector != "slack-token" || got[1].value != "glpat-abc" {
		t.Fatalf("got %+v", got)
	}
}

func TestRevokeInputsRefusesRedactedReport(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "r.jsonl")
	if err := os.WriteFile(p, []byte(`{"detector":"slack-token","secret":"xoxb-1…abc"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := revokeInputs(nil, p, "", nil); err == nil || !strings.Contains(err.Error(), "--redact") {
		t.Fatalf("want a redacted-report error, got %v", err)
	}
}

func TestSendRevokeReadsTheProvidersAnswer(t *testing.T) {
	var gotHeader, gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader, gotMethod = r.Header.Get("PRIVATE-TOKEN"), r.Method
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	r := &revoker{method: "DELETE", url: srv.URL, headers: []string{"PRIVATE-TOKEN", "{secret}"}, ok: emptyOrNoContent}
	done, why := sendRevoke(context.Background(), 5*time.Second, r, "glpat-secret")
	if !done {
		t.Fatalf("not revoked: %s", why)
	}
	if gotHeader != "glpat-secret" || gotMethod != "DELETE" {
		t.Errorf("got %s %q", gotMethod, gotHeader)
	}
}

func TestSendRevokeRefusesRedirects(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the secret must not follow a redirect to another host")
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	r := &revoker{method: "POST", url: srv.URL, ok: emptyOrNoContent}
	if done, why := sendRevoke(context.Background(), 5*time.Second, r, "s"); done || !strings.Contains(why, "redirect") {
		t.Fatalf("done=%v why=%q", done, why)
	}
}

func TestSlackOK(t *testing.T) {
	if done, _ := slackOK(200, []byte(`{"ok":true,"revoked":true}`)); !done {
		t.Error("ok:true is a revocation")
	}
	if done, why := slackOK(200, []byte(`{"ok":false,"error":"invalid_auth"}`)); done || !strings.Contains(why, "invalid_auth") {
		t.Errorf("done=%v why=%q", done, why)
	}
	if done, _ := slackOK(500, nil); done {
		t.Error("a 500 is not a revocation")
	}
}

func TestRedactValue(t *testing.T) {
	if got := redactValue("short"); got != "*****" {
		t.Errorf("a short value must be hidden whole, got %q", got)
	}
	if got := redactValue("xoxb-1234567890-abcdef"); !strings.HasPrefix(got, "xoxb-1") || !strings.HasSuffix(got, "cdef") {
		t.Errorf("got %q", got)
	}
}
