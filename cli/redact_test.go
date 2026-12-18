package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const liveStripe = "sk_live_51Hq8kLJ2eZvKYlo2CxXp9WqRtYuIoPaSdFgHjKlZ"

func TestRedactWritesToStdout(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "conf.env")
	body := "STRIPE_KEY=" + liveStripe + "\nAPI=https://api.acme.io/v2/users\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := Redact([]string{"-q", p}, nil, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	got := out.String()
	if strings.Contains(got, liveStripe) {
		t.Error("the secret is still in the output")
	}
	if !strings.Contains(got, "[redacted:") {
		t.Errorf("no marker in %q", got)
	}
	if !strings.Contains(got, "https://api.acme.io/v2/users") {
		t.Error("recon intel is not a credential and must stay")
	}
	if b, _ := os.ReadFile(p); string(b) != body {
		t.Error("the file was rewritten without -i")
	}
}

func TestRedactInPlaceKeepsMode(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k.env")
	if err := os.WriteFile(p, []byte("K="+liveStripe+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := Redact([]string{"-i", "-q", p}, nil, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if out.Len() != 0 {
		t.Error("-i must not also write to stdout")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), liveStripe) {
		t.Errorf("not redacted: %q", b)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Errorf("mode changed to %v", st.Mode().Perm())
	}
}

func TestRedactMarkerAndStdin(t *testing.T) {
	var out, errb bytes.Buffer
	in := strings.NewReader("K=" + liveStripe + "\n")
	if code := Redact([]string{"--marker", "XXX", "-q", "-"}, in, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if out.String() != "K=XXX\n" {
		t.Errorf("got %q", out.String())
	}
}

func TestRedactReportsRebuiltValues(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.js")
	// the value exists only as two pieces, so there is nothing to replace
	if err := os.WriteFile(p, []byte(`const k="sk_live_"+"51Hq8kLJ2eZvKYlo2CxXp9WqRtYuIoPaSdFgHjKlZ";`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := Redact([]string{p}, nil, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "not literal in the file (stripe-secret-key)") {
		t.Errorf("a rebuilt value must be named, got %q", errb.String())
	}
	if !strings.Contains(out.String(), "sk_live_") {
		t.Error("a value jsift cannot place must be left as it is, never guessed at")
	}
}

func TestRedactRefusesSeveralFilesToStdout(t *testing.T) {
	var out, errb bytes.Buffer
	if code := Redact([]string{"a", "b"}, nil, &out, &errb); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "needs -i") {
		t.Errorf("got %q", errb.String())
	}
}

func TestRedactRejectsBadConfidence(t *testing.T) {
	var out, errb bytes.Buffer
	if code := Redact([]string{"--min-confidence", "huge", "x"}, nil, &out, &errb); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}
