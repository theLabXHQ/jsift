package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/scan"
)

func uiTestServer(t *testing.T) *uiServer {
	t.Helper()
	return &uiServer{
		token: "deadbeef",
		opt: UIOptions{
			Stderr:     os.Stderr,
			MaxTargets: 10,
			Scan:       scan.Options{Detectors: detect.All(), ShowSecrets: true, KeepDropped: true, Intel: true},
			Config:     Config{Concurrency: 2, MaxSize: 1 << 20, Fetcher: NewFetcher(10*time.Second, 1<<20, 0, nil)},
		},
	}
}

// Without the right token the scan endpoint says no: a page on any
// other site can post to localhost, and that must not be enough to make
// this machine fetch an address of that page's choosing.
func TestUITokenGuard(t *testing.T) {
	s := uiTestServer(t)
	h := s.guard(s.scan)
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"none", "", http.StatusForbidden},
		{"wrong", "cafebabe", http.StatusForbidden},
		{"right", "deadbeef", http.StatusBadRequest}, // past the guard, no target
	} {
		r := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(`{}`))
		r.Host = "127.0.0.1:7788"
		if tc.token != "" {
			r.Header.Set("X-Jsift-Token", tc.token)
		}
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != tc.want {
			t.Errorf("token %s: got %d, want %d (%s)", tc.name, w.Code, tc.want, w.Body.String())
		}
	}
}

// A Host header that is not this machine is refused, because a name
// that resolves to 127.0.0.1 would otherwise let the page it serves
// talk to this server as same-origin.
func TestUIHostGuard(t *testing.T) {
	s := uiTestServer(t)
	h := s.guard(s.scan)
	r := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(`{}`))
	r.Host = "scanner.example.com"
	r.Header.Set("X-Jsift-Token", "deadbeef")
	w := httptest.NewRecorder()
	h(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("a foreign Host got %d, want 403", w.Code)
	}
}

// The stream carries the same findings the text report would, at the
// width the request asked for.
func TestUIScanStream(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Write([]byte("const dbPassword = \"Kq7#mVz2!pLwX9rT\";\nfetch(\"/api/v2/admin/users?role=all\");\n"))
	}))
	defer site.Close()
	for _, tc := range []struct {
		width      string
		wantSecret bool
		wantIntel  bool
	}{
		{"secret", true, false},
		{"default", true, false},
		{"all", true, true},
	} {
		s := uiTestServer(t)
		body, _ := json.Marshal(uiScanRequest{Target: site.URL + "/app.js", Width: tc.width})
		r := httptest.NewRequest(http.MethodPost, "/scan", bytes.NewReader(body))
		w := httptest.NewRecorder()
		s.scan(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("width %s: %d %s", tc.width, w.Code, w.Body.String())
		}
		var secret, intel, summary, scored bool
		for _, line := range strings.Split(strings.TrimSpace(w.Body.String()), "\n") {
			var e uiEvent
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				t.Fatalf("width %s: %v: %s", tc.width, err, line)
			}
			switch {
			case e.Kind == "summary":
				summary = true
			case e.Kind != "finding":
			case e.Finding.Secret == "Kq7#mVz2!pLwX9rT":
				secret = true
				// the page says the same two readings the text report
				// does, so both have to reach it
				scored = e.Finding.Score > 0 && e.Finding.Confidence != ""
			case e.Finding.Kind == string(detect.Intel):
				intel = true
			}
		}
		if !summary {
			t.Errorf("width %s: no summary event", tc.width)
		}
		if tc.wantSecret && !scored {
			t.Errorf("width %s: the finding carries no score or confidence", tc.width)
		}
		if secret != tc.wantSecret {
			t.Errorf("width %s: secret reported %v, want %v", tc.width, secret, tc.wantSecret)
		}
		if intel != tc.wantIntel {
			t.Errorf("width %s: recon reported %v, want %v", tc.width, intel, tc.wantIntel)
		}
	}
}

// The page scans links and nothing else: a path on this machine is the
// command line's job, and a server that reads local files on request is
// a server that reads local files on someone else's request.
func TestUITargetsLinksOnly(t *testing.T) {
	s := uiTestServer(t)
	// a host that really ends in a file-like name is still reachable:
	// write the scheme and the word is taken as given
	ts, err := s.targets("example.com\nhttps://example.org/a.js  http://10.0.0.1:8080/x  https://internal.log  10.0.0.5  app.dev")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range ts {
		got = append(got, x.Name)
	}
	want := "https://example.com https://example.org/a.js http://10.0.0.1:8080/x " +
		"https://internal.log https://10.0.0.5 https://app.dev"
	if strings.Join(got, " ") != want {
		t.Errorf("targets:\n got %v\nwant %s", got, want)
	}
	for _, bad := range []string{
		"/etc/passwd",
		"./app.js",
		"ftp://example.com/x",
		"file:///etc/shadow",
		"app",
		"C:\\keys.txt",
		"..",
		"-bad.example.com",
		"example.com:99999999",
		"exam ple.com",
		// a file someone pasted, not a host: these endings are no TLD
		"app.js", "bundle.min.js", "config.json", "secrets.env", ".env.local",
		"id_rsa.pem", "web.config.xml", "dump.sql",
	} {
		if _, err := s.targets(bad); err == nil {
			t.Errorf("%q was accepted; the page scans links only", bad)
		}
	}
}

// The page loads nothing from anywhere else and may not be framed.
func TestUIPageHeaders(t *testing.T) {
	s := uiTestServer(t)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	s.page(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("page: %d", w.Code)
	}
	for k, want := range map[string]string{
		"Content-Security-Policy": "default-src 'self'",
		"X-Frame-Options":         "DENY",
	} {
		if got := w.Header().Get(k); !strings.Contains(got, want) {
			t.Errorf("%s = %q, want it to carry %q", k, got, want)
		}
	}
	for _, path := range []string{"/app.css", "/app.js"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		s.page(w, r)
		if w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Errorf("%s: %d, %d bytes", path, w.Code, w.Body.Len())
		}
	}
}

func TestUIIsLoopback(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:7788", true},
		{"[::1]:7788", true},
		{"0.0.0.0:7788", false},
		{"192.168.1.5:7788", false},
	} {
		a, err := net.ResolveTCPAddr("tcp", tc.addr)
		if err != nil {
			t.Fatal(err)
		}
		if got := isLoopback(a); got != tc.want {
			t.Errorf("isLoopback(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

// Two scans at once are refused: a scan is the machine's CPU for a
// while, and a double click would halve both.
func TestUIOneScanAtATime(t *testing.T) {
	s := uiTestServer(t)
	s.busy = true
	body, _ := json.Marshal(uiScanRequest{Target: "example.com"})
	r := httptest.NewRequest(http.MethodPost, "/scan", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.scan(w, r)
	if w.Code != http.StatusConflict {
		t.Errorf("a second scan got %d, want 409", w.Code)
	}
}

func TestServeUIStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ServeUI(ctx, UIOptions{Addr: "127.0.0.1:0", Stderr: new(bytes.Buffer)})
	}()
	cancel()
	if err := <-done; err != nil {
		t.Errorf("ServeUI: %v", err)
	}
}

// The history kept between sessions holds counts and never a value.
func TestUIHistoryKeepsNoValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "history.json")
	s := &uiServer{opt: UIOptions{StatePath: path}}
	s.history = []uiRun{{Target: "example.com", Secrets: 2, Findings: 77}}
	s.saveHistory()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw []map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	for k := range raw[0] {
		switch k {
		case "secret", "value", "snippet", "findings_list", "fingerprint":
			t.Fatalf("the history file carries %q", k)
		}
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("history file mode = %v, want 0600", st.Mode().Perm())
	}
	again := &uiServer{opt: UIOptions{StatePath: path}}
	again.loadHistory()
	if len(again.history) != 1 || again.history[0].Findings != 77 {
		t.Fatalf("history did not survive a restart: %+v", again.history)
	}
}
