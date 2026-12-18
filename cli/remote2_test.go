package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// authLog records the Authorization header each path received.
type authLog struct {
	mu sync.Mutex
	m  map[string]string
}

func (a *authLog) rec(r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.m == nil {
		a.m = map[string]string{}
	}
	a.m[r.URL.Path] = r.Header.Get("Authorization")
}

func (a *authLog) get(p string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	v, ok := a.m[p]
	return v, ok
}

func names(ts []Target) []string {
	var s []string
	for _, t := range ts {
		s = append(s, t.Name)
	}
	return s
}

func TestHuggingFaceTargets(t *testing.T) {
	t.Setenv("HF_TOKEN", "hf_test")
	key := testKey()
	var log, otherLog authLog
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherLog.rec(r)
		fmt.Fprint(w, `[{"id":"acme/model-c"}]`)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.rec(r)
		q := r.URL.Query()
		switch r.URL.Path {
		case "/api/models":
			if q.Get("author") != "acme" {
				t.Errorf("author = %q", q.Get("author"))
			}
			// the next page is on another host: followed, without the token
			w.Header().Set("Link", `<`+other.URL+`/api/models?cursor=x>; rel="next"`)
			fmt.Fprint(w, `[{"id":"acme/model-a"},{"id":"acme/model-b"}]`)
		case "/api/datasets":
			fmt.Fprint(w, `[{"id":"acme/data"}]`)
		case "/api/spaces":
			fmt.Fprint(w, `[{"id":"acme/demo"},{"id":"acme/demo2"}]`)
		case "/api/models/acme/model-a/discussions":
			switch q.Get("p") {
			case "0":
				fmt.Fprint(w, `{"discussions":[{"num":1},{"num":2}],"count":3,"start":0,"numItemsPerPage":2}`)
			case "1":
				fmt.Fprint(w, `{"discussions":[{"num":3}],"count":3,"start":2,"numItemsPerPage":2}`)
			}
		case "/api/models/acme/model-a/discussions/1", "/api/models/acme/model-a/discussions/2":
			fmt.Fprint(w, `{"num":1,"events":[{"type":"comment","data":{"latest":{"raw":"hello"}}}]}`)
		case "/api/models/acme/model-a/discussions/3":
			b, _ := json.Marshal(map[string]any{"num": 3, "isPullRequest": true, "diff": "+OPENAI_API_KEY=" + key})
			w.Write(b)
		default:
			w.WriteHeader(403) // discussions disabled
		}
	}))
	defer srv.Close()
	old := HuggingFaceAPI
	HuggingFaceAPI = srv.URL
	defer func() { HuggingFaceAPI = old }()

	ts, err := HuggingFaceTargets(context.Background(), "https://huggingface.co/acme", OrgOptions{Issues: true, Limit: 5, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var repos []string
	for _, x := range ts {
		if x.Repo != "" {
			repos = append(repos, x.Repo)
		}
	}
	want := []string{"https://huggingface.co/acme/model-a", "https://huggingface.co/acme/model-b", "https://huggingface.co/acme/model-c",
		"https://huggingface.co/datasets/acme/data", "https://huggingface.co/spaces/acme/demo"}
	if strings.Join(repos, " ") != strings.Join(want, " ") {
		t.Fatalf("repos (limit 5):\n%v\nwant\n%v", repos, want)
	}
	if len(ts) != 10 {
		t.Fatalf("want 5 repos + 5 discussion targets, got %d: %v", len(ts), names(ts))
	}
	if a, _ := log.get("/api/models"); a != "Bearer hf_test" {
		t.Errorf("api auth = %q", a)
	}
	if a, ok := otherLog.get("/api/models"); !ok || a != "" {
		t.Errorf("other host: called %v, auth %q (want called, no auth)", ok, a)
	}
	var disc Target
	for _, x := range ts {
		if x.Name == "https://huggingface.co/acme/model-a/discussions.json" {
			disc = x
		}
	}
	if disc.Load == nil {
		t.Fatalf("no discussions target for model-a: %v", names(ts))
	}
	b, err := disc.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var ds []map[string]any
	if err := json.Unmarshal(b, &ds); err != nil || len(ds) != 3 || !strings.Contains(string(b), key) {
		t.Fatalf("discussions: %d items, err %v: %s", len(ds), err, b)
	}
	// disabled discussions are empty, not an error
	for _, x := range ts {
		if x.Name == "https://huggingface.co/spaces/acme/demo/discussions.json" {
			if b, err := x.Load(context.Background()); err != nil || string(b) != "[]" {
				t.Errorf("disabled discussions: %s %v", b, err)
			}
		}
	}
}

func TestBitbucketTargets(t *testing.T) {
	t.Setenv("BITBUCKET_USER", "")
	t.Setenv("BITBUCKET_APP_PASSWORD", "")
	t.Setenv("BITBUCKET_TOKEN", "bbtok")
	var log, otherLog authLog
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherLog.rec(r)
		fmt.Fprint(w, `{"values":[]}`)
	}))
	defer other.Close()
	repo := func(name string, fork bool) string {
		p := ""
		if fork {
			p = `"parent":{"full_name":"up/x"},`
		}
		return fmt.Sprintf(`{"full_name":"acme/%s",%s"size":1000,"links":{"clone":[{"name":"ssh","href":"git@bitbucket.org:acme/%s.git"},{"name":"https","href":"https://someone@bitbucket.org/acme/%s.git"}],"html":{"href":"https://bitbucket.org/acme/%s"}}}`, name, p, name, name, name)
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.rec(r)
		if r.URL.Path != "/repositories/acme" {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Query().Get("page") {
		case "":
			fmt.Fprintf(w, `{"values":[%s,%s],"next":"%s/repositories/acme?pagelen=100&page=2"}`, repo("api", false), repo("fork", true), srv.URL)
		case "2":
			fmt.Fprintf(w, `{"values":[%s,%s],"next":"%s/repositories/acme?page=3"}`, repo("web", false), repo("ops", false), other.URL)
		default:
			t.Errorf("page %s read past the limit", r.URL.Query().Get("page"))
		}
	}))
	defer srv.Close()
	old := BitbucketAPI
	BitbucketAPI = srv.URL
	defer func() { BitbucketAPI = old }()

	ts, err := BitbucketTargets(context.Background(), "acme", OrgOptions{Limit: 2, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 2 || ts[0].Repo != "https://bitbucket.org/acme/api.git" || ts[1].Repo != "https://bitbucket.org/acme/web.git" || ts[0].Name != "https://bitbucket.org/acme/api" {
		t.Fatalf("got %+v", ts)
	}
	if a, _ := log.get("/repositories/acme"); a != "Bearer bbtok" {
		t.Errorf("api auth = %q", a)
	}

	// forks included, no limit: the third page is on another host and gets no token
	ts, err = BitbucketTargets(context.Background(), "https://bitbucket.org/acme/", OrgOptions{Forks: true, Timeout: 5 * time.Second})
	if err != nil || len(ts) != 4 {
		t.Fatalf("with forks: %v %v", names(ts), err)
	}
	if a, ok := otherLog.get("/repositories/acme"); !ok || a != "" {
		t.Errorf("other host: called %v, auth %q", ok, a)
	}

	// app passwords are basic auth, for the API and for git
	t.Setenv("BITBUCKET_USER", "me")
	t.Setenv("BITBUCKET_APP_PASSWORD", "app")
	if _, err := BitbucketTargets(context.Background(), "acme", OrgOptions{Limit: 1, Timeout: 5 * time.Second}); err != nil {
		t.Fatal(err)
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("me:app"))
	if a, _ := log.get("/repositories/acme"); a != basic {
		t.Errorf("app password auth = %q", a)
	}
	if env := strings.Join(gitAuth("https://bitbucket.org/acme/api.git"), " "); !strings.Contains(env, basic) {
		t.Errorf("git auth = %q", env)
	}
}

func TestAzureDevOpsTargets(t *testing.T) {
	t.Setenv("AZURE_DEVOPS_PAT", "")
	if _, err := AzureDevOpsTargets(context.Background(), "acme", OrgOptions{}); err == nil {
		t.Fatal("no PAT: want an error")
	}
	t.Setenv("AZURE_DEVOPS_PAT", "pat123")
	var log authLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.rec(r)
		if r.URL.Query().Get("api-version") != "7.1" {
			t.Errorf("api-version = %q", r.URL.Query().Get("api-version"))
		}
		switch r.URL.Path {
		case "/acme/_apis/git/repositories", "/acme/Big Project/_apis/git/repositories":
			fmt.Fprint(w, `{"count":4,"value":[
{"name":"api","remoteUrl":"https://acme@dev.azure.com/acme/Big%20Project/_git/api","webUrl":"https://dev.azure.com/acme/Big%20Project/_git/api","size":100},
{"name":"fork","remoteUrl":"https://acme@dev.azure.com/acme/Big%20Project/_git/fork","isFork":true},
{"name":"old","remoteUrl":"https://acme@dev.azure.com/acme/Big%20Project/_git/old","isDisabled":true},
{"name":"web","remoteUrl":"https://acme@dev.azure.com/acme/Web/_git/web","size":100}]}`)
		default:
			w.WriteHeader(203) // what Azure answers a refused token with: a sign-in page
		}
	}))
	defer srv.Close()
	old := AzureDevOpsAPI
	AzureDevOpsAPI = srv.URL
	defer func() { AzureDevOpsAPI = old }()

	ts, err := AzureDevOpsTargets(context.Background(), "acme", OrgOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 2 || ts[0].Repo != "https://dev.azure.com/acme/Big%20Project/_git/api" || ts[0].Name != "https://dev.azure.com/acme/Big%20Project/_git/api" {
		t.Fatalf("got %+v", ts)
	}
	if a, _ := log.get("/acme/_apis/git/repositories"); a != "Basic "+base64.StdEncoding.EncodeToString([]byte(":pat123")) {
		t.Errorf("auth = %q", a)
	}
	ts, err = AzureDevOpsTargets(context.Background(), "https://dev.azure.com/acme/Big%20Project", OrgOptions{Forks: true, Limit: 2, Timeout: 5 * time.Second})
	if err != nil || len(ts) != 2 || !strings.HasSuffix(ts[1].Repo, "/_git/fork") {
		t.Fatalf("project, forks, limit 2: %v %v", names(ts), err)
	}
	if _, err := AzureDevOpsTargets(context.Background(), "nope", OrgOptions{Timeout: 5 * time.Second}); err == nil || !strings.Contains(err.Error(), "203") {
		t.Errorf("refused token: %v", err)
	}
	if env := strings.Join(gitAuth(ts[0].Repo), " "); !strings.Contains(env, base64.StdEncoding.EncodeToString([]byte(":pat123"))) {
		t.Errorf("git auth = %q", env)
	}
}

func TestGiteaTargets(t *testing.T) {
	t.Setenv("GITEA_TOKEN", "gtok")
	var log authLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.rec(r)
		page := r.URL.Query().Get("page")
		switch r.URL.Path {
		case "/git/api/v1/orgs/team/repos":
			if r.URL.Query().Get("limit") != "50" {
				t.Errorf("limit = %q", r.URL.Query().Get("limit"))
			}
			if page == "1" {
				w.Header().Set("Link", `<`+r.URL.Path+`?limit=50&page=2>; rel="next"`)
				fmt.Fprint(w, `[{"full_name":"team/a","clone_url":"https://git.acme.test/team/a.git","html_url":"https://git.acme.test/team/a"},
{"full_name":"team/f","clone_url":"https://git.acme.test/team/f.git","fork":true},
{"full_name":"team/e","clone_url":"https://git.acme.test/team/e.git","empty":true}]`)
			} else if page == "2" {
				fmt.Fprint(w, `[{"full_name":"team/b","clone_url":"https://git.acme.test/team/b.git"}]`)
			} else {
				fmt.Fprint(w, `[]`)
			}
		case "/git/api/v1/users/bob/repos":
			fmt.Fprint(w, `[{"full_name":"bob/x","clone_url":"https://git.acme.test/bob/x.git"},{"full_name":"bob/y","clone_url":"https://git.acme.test/bob/y.git"}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ts, err := GiteaTargets(context.Background(), srv.URL+"/git/team", OrgOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 2 || ts[0].Name != "https://git.acme.test/team/a" || ts[1].Repo != "https://git.acme.test/team/b.git" {
		t.Fatalf("org: %+v", ts)
	}
	if a, _ := log.get("/git/api/v1/orgs/team/repos"); a != "token gtok" {
		t.Errorf("auth = %q", a)
	}
	ts, err = GiteaTargets(context.Background(), srv.URL+"/git/bob", OrgOptions{Limit: 1, Timeout: 5 * time.Second})
	if err != nil || len(ts) != 1 || ts[0].Repo != "https://git.acme.test/bob/x.git" {
		t.Fatalf("user, limit 1: %v %v", names(ts), err)
	}
	// the token goes to git only for a host named on the command line
	if env := gitAuth("https://127.0.0.1/team/a.git"); len(env) == 0 {
		t.Error("named Gitea host: no git auth")
	}
	if env := gitAuth("https://git.acme.test/team/a.git"); len(env) != 0 {
		t.Errorf("unnamed host got git auth: %v", env)
	}
}

func TestForgeGitAuthHosts(t *testing.T) {
	t.Setenv("HF_TOKEN", "hf_x")
	t.Setenv("AZURE_DEVOPS_PAT", "pat")
	t.Setenv("BITBUCKET_TOKEN", "bb")
	t.Setenv("BITBUCKET_USER", "")
	t.Setenv("GITHUB_TOKEN", "")
	for u, want := range map[string]string{
		"https://huggingface.co/spaces/acme/demo":        "hf_user:hf_x",
		"https://dev.azure.com/acme/p/_git/r":            ":pat",
		"https://acme.visualstudio.com/p/_git/r":         ":pat",
		"https://bitbucket.org/acme/r.git":               "x-token-auth:bb",
		"https://huggingface.co.evil.test/acme/m":        "",
		"https://github.com/acme/r.git":                  "",
		"https://evil.test/dev.azure.com/acme/p/_git/r":  "",
		"https://api.bitbucket.org.evil.test/acme/r.git": "",
	} {
		env := strings.Join(gitAuth(u), " ")
		if want == "" {
			if env != "" {
				t.Errorf("%s: got auth %q", u, env)
			}
			continue
		}
		if !strings.Contains(env, base64.StdEncoding.EncodeToString([]byte(want))) {
			t.Errorf("%s: %q, want %s", u, env, want)
		}
	}
}
