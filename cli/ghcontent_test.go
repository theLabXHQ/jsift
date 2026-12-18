package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/theLabXHQ/jsift/core/scan"
)

func TestGitHubIssuesAndLogs(t *testing.T) {
	key := testKey()
	logZip, _ := zipOf([]zipEntry{{"build/3_deploy.txt", []byte("2026-12-01T10:00:00Z export STRIPE_SECRET_KEY=" + key + "\n")}})
	var srv *httptest.Server
	var dlAuth string
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/orgs/acme/repos":
			fmt.Fprint(w, `[{"full_name":"acme/api","clone_url":"https://github.com/acme/api.git","size":10}]`)
		case p == "/repos/acme/api/issues":
			if r.URL.Query().Get("page") == "1" {
				w.Header().Set("Link", `<x>; rel="next"`)
				fmt.Fprint(w, `[{"number":1,"title":"login broken","body":"works with my key: no"}]`)
			} else {
				b, _ := json.Marshal([]map[string]any{{"number": 7, "title": "deploy fails", "body": "using stripe_secret_key = " + key}})
				w.Write(b)
			}
		case p == "/repos/acme/api/issues/comments", p == "/repos/acme/api/pulls/comments":
			fmt.Fprint(w, `[]`)
		case p == "/repos/acme/api/actions/runs":
			fmt.Fprint(w, `{"workflow_runs":[{"id":5},{"id":6}]}`)
		case p == "/repos/acme/api/actions/runs/5/logs":
			http.Redirect(w, r, srv.URL+"/dl/5.zip", http.StatusFound)
		case p == "/repos/acme/api/actions/runs/6/logs":
			w.WriteHeader(410) // expired
		case p == "/dl/5.zip":
			dlAuth = r.Header.Get("Authorization")
			w.Write(logZip)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := GitHubAPI
	GitHubAPI = srv.URL
	defer func() { GitHubAPI = old }()

	ts, err := GitHubTargets(context.Background(), "acme", OrgOptions{Issues: true, Limit: 1, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 5 {
		t.Fatalf("want repo + 4 content targets, got %d: %+v", len(ts), ts)
	}
	var content []Target
	for _, x := range ts {
		if x.Load != nil {
			content = append(content, x)
		}
	}
	e := NewEngine(Config{Scan: scan.Options{Intel: true, KeepDropped: true}})
	e.Run(context.Background(), content)
	fs, _, _ := e.Results()
	var where []string
	for _, f := range fs {
		if f.Value == key {
			where = append(where, f.Location.Source)
			for _, a := range f.Also {
				where = append(where, a.Source)
			}
		}
	}
	got := strings.Join(where, " ")
	for _, want := range []string{"acme/api/issues.json", "actions-logs.zip!run-5.zip!build/3_deploy.txt"} {
		if !strings.Contains(got, want) {
			t.Errorf("key not found in %s; found in: %s", want, got)
		}
	}
	_ = dlAuth // same host in the test, so the header may stay; cross-host stripping is in ghDownload
}
