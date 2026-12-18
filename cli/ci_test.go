package cli

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/theLabXHQ/jsift/core/scan"
)

// CircleCI: pipelines, then workflows, then jobs, then the output of each
// step of a job - some inline, some behind a pre-signed storage URL.
func TestCircleCIJobLogs(t *testing.T) {
	key := testKey()
	var sawToken string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if t := r.Header.Get("Circle-Token"); t != "" {
			sawToken = t
		}
		switch p := r.URL.Path; p {
		case "/v2/project/gh/acme/api/pipeline":
			fmt.Fprint(w, `{"items":[{"id":"p1"}]}`)
		case "/v2/pipeline/p1/workflow":
			fmt.Fprint(w, `{"items":[{"id":"w1"}]}`)
		case "/v2/workflow/w1/job":
			fmt.Fprint(w, `{"items":[{"job_number":42,"name":"deploy"},{"job_number":0,"name":"approval"}]}`)
		case "/v1.1/project/gh/acme/api/42":
			fmt.Fprintf(w, `{"steps":[{"name":"Spin up","actions":[{"output":"ok"}]},
			  {"name":"deploy","actions":[{"output_url":"%s/store/42.txt"}]}]}`, srv.URL)
		case "/store/42.txt":
			if r.Header.Get("Circle-Token") != "" {
				t.Error("the token was sent to the storage URL")
			}
			fmt.Fprintf(w, "+ export STRIPE_SECRET_KEY=%s\n", key)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := CircleCIAPI
	CircleCIAPI = srv.URL
	defer func() { CircleCIAPI = old }()
	t.Setenv("CIRCLECI_TOKEN", "circle-test-token")

	ts, err := CircleCITargets(context.Background(), "gh/acme/api", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 1 || !strings.Contains(ts[0].Name, "42-deploy.log") {
		t.Fatalf("targets: %+v", ts)
	}
	if sawToken != "circle-test-token" {
		t.Errorf("token header %q", sawToken)
	}
	if !scanFinds(t, ts, key) {
		t.Error("the key in the job log was not reported")
	}
}

func TestCircleCIRejectsABadSlug(t *testing.T) {
	if _, err := CircleCITargets(context.Background(), "acme/api", time.Second); err == nil {
		t.Fatal("want an error for a two-part slug")
	}
}

func TestTravisJobLogs(t *testing.T) {
	key := testKey()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Travis-API-Version") != "3" {
			t.Errorf("missing the API version header")
		}
		switch p := r.URL.Path; p {
		case "/repo/acme/api/builds": // the server decodes %2F
			fmt.Fprint(w, `{"builds":[{"number":"7","jobs":[{"id":101}]}]}`)
		case "/job/101/log.txt":
			fmt.Fprintf(w, "$ deploy\nSTRIPE_SECRET_KEY=%s\n", key)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := TravisAPI
	TravisAPI = srv.URL
	defer func() { TravisAPI = old }()

	ts, err := TravisCITargets(context.Background(), "acme/api", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 1 || !strings.Contains(ts[0].Name, "/7/job-101.log") {
		t.Fatalf("targets: %+v", ts)
	}
	if !scanFinds(t, ts, key) {
		t.Error("the key in the Travis log was not reported")
	}
}

// Elasticsearch: without an index every listed index is read; the system
// indexes are left out.
func TestElasticsearchIndexes(t *testing.T) {
	key := testKey()
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		switch {
		case r.URL.Path == "/_cat/indices":
			fmt.Fprint(w, `[{"index":"app-logs"},{"index":".security-7"}]`)
		case r.URL.Path == "/app-logs/_search":
			if r.URL.Query().Get("size") == "" {
				t.Error("no size on the search")
			}
			fmt.Fprintf(w, `{"hits":{"hits":[{"_source":{"msg":"calling api","stripe_secret_key":"%s"}}]}}`, key)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("ELASTIC_API_KEY", "es-key")

	ts, err := ElasticsearchTargets(context.Background(), srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 1 || !strings.HasSuffix(ts[0].Name, "/app-logs/_search.json") {
		t.Fatalf("targets: %+v", ts)
	}
	if !scanFinds(t, ts, key) {
		t.Error("the key in the index was not reported")
	}
	if auth != "ApiKey es-key" {
		t.Errorf("auth header %q", auth)
	}
}

func TestElasticsearchNamedIndex(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "_cat") {
			t.Error("listed the indexes although one was named")
		}
		fmt.Fprint(w, `{"hits":{"hits":[]}}`)
	}))
	defer srv.Close()
	ts, err := ElasticsearchTargets(context.Background(), srv.URL+"/events", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 1 || !strings.HasSuffix(ts[0].Name, "/events/_search.json") {
		t.Fatalf("targets: %+v", ts)
	}
	if _, err := ts[0].Load(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// scanFinds runs the targets through the engine and reports whether the
// value turned up.
func scanFinds(t *testing.T, ts []Target, want string) bool {
	t.Helper()
	e := NewEngine(Config{Scan: scan.Options{ShowSecrets: true, KeepDropped: true}})
	e.Run(context.Background(), ts)
	fs, dropped, _ := e.Results()
	for _, f := range append(fs, dropped...) {
		if f.Value == want {
			return true
		}
	}
	return false
}
