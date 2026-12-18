package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/verify"
)

// analyzeOut runs the subcommand and returns stdout, stderr and the code.
func analyzeOut(t *testing.T, argv []string, stdin string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Analyze(argv, strings.NewReader(stdin), &out, &errb)
	return out.String(), errb.String(), code
}

func TestAnalyzeNamesTheFormatWithoutSending(t *testing.T) {
	out, _, code := analyzeOut(t, []string{"--no-verify", "sk_live_4eC39HqLyjWDarjtT1zdp7dc"}, "")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	for _, want := range []string{"stripe-secret-key", "critical", "api.stripe.com", "--no-verify: nothing was sent"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "4eC39HqLyjWDarjtT1zdp7dc") {
		t.Errorf("the whole secret is echoed:\n%s", out)
	}
}

func TestAnalyzeUnknownValue(t *testing.T) {
	out, _, code := analyzeOut(t, []string{"--no-verify", "hello-world"}, "")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out, "no detector claims this value") {
		t.Errorf("got:\n%s", out)
	}
}

// A value the scan would drop is still named, with the reason it was
// dropped: analyze is asked about one value on purpose.
func TestAnalyzeKeepsDropped(t *testing.T) {
	out, _, _ := analyzeOut(t, []string{"--no-verify", "AKIAIOSFODNN7EXAMPLE"}, "")
	if !strings.Contains(out, "aws-access-key-id") || !strings.Contains(out, "documentation example") {
		t.Errorf("got:\n%s", out)
	}
}

func TestAnalyzeJSONAndStdin(t *testing.T) {
	out, _, code := analyzeOut(t, []string{"--no-verify", "--json", "-"}, "sk_live_4eC39HqLyjWDarjtT1zdp7dc\n\n")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var a analysis
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &a); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if a.Detector != "stripe-secret-key" || a.Score == 0 || a.Confidence == "" {
		t.Errorf("thin JSON: %+v", a)
	}
}

func TestAnalyzeMeteredWaitsForTheFlag(t *testing.T) {
	// clearbit-key's only documented GET is billed, so it is opt-in.
	out, _, _ := analyzeOut(t, []string{"--no-verify", "--json", "clearbit_key=" + strings.Repeat("a", 35)}, "")
	_ = out
	v, _ := verify.For("clearbit-key")
	if v == nil || !v.OptIn || v.OptInClass != "metered" {
		t.Fatalf("clearbit-key should be a metered opt-in check, got %+v", v)
	}
}

func TestAnalyzeRefusesARedactedReport(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.jsonl")
	line := `{"detector":"stripe-secret-key","secret":"sk_li…p7dc"}` + "\n"
	if err := os.WriteFile(p, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	_, errb, code := analyzeOut(t, []string{"--no-verify", "--from", p}, "")
	if code == 0 || !strings.Contains(errb, "--redact") {
		t.Fatalf("exit %d, stderr %q", code, errb)
	}
}

// The provider's answer and the identity read from it reach the text
// output: the same verifier the scan uses, pointed at a test server.
func TestAnalyzeRendersTheProvidersAnswer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk_live_4eC39HqLyjWDarjtT1zdp7dc" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"email":"ops@example.com"}`))
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := verify.For("stripe-secret-key")
	verify.Unregister("stripe-secret-key")
	defer func() {
		verify.Unregister("stripe-secret-key")
		if old != nil {
			verify.Register(old)
		}
	}()
	verify.Register(&verify.Verifier{
		Detector: "stripe-secret-key",
		Provider: "test",
		Endpoint: verify.Endpoint{Method: "GET", Host: u.Host, Path: "/me"},
		Build: func(in verify.Input) (verify.Request, error) {
			return verify.Request{Method: "GET", URL: srv.URL + "/me", Header: map[string]string{"Authorization": "Bearer " + in.Secret}}, nil
		},
		Interpret:      verify.ByStatus,
		IdentityFields: []string{"email"},
	})

	fs := []finding.Finding{{Detector: "stripe-secret-key", Name: "Stripe secret or restricted key", Kind: "secret", Severity: "critical", Value: "sk_live_4eC39HqLyjWDarjtT1zdp7dc", Fingerprint: "f1"}}
	vf := NewVerifier(10*time.Second, []string{"stripe-secret-key"})
	vf.Client = srv.Client() // trusts the test server's certificate
	vf.Run(context.Background(), fs)
	if fs[0].Verification == nil || fs[0].Verification.Status != "live" {
		t.Fatalf("verification %+v", fs[0].Verification)
	}

	var b bytes.Buffer
	printAnalysis(&b, analysis{Secret: redactValue(fs[0].Value), Detector: fs[0].Detector, Name: fs[0].Name,
		Kind: fs[0].Kind, Severity: fs[0].Severity, Score: 80, Confidence: "high", Verify: fs[0].Verification})
	for _, want := range []string{"stripe-secret-key", "status    live", "ops@example.com", "risk 80"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
}
