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

// The repository's events show a force push: the head of the first push
// is not where the second one started, so that head is unreachable. A
// pull request whose fork is deleted keeps its head commit on the
// upstream repository. Both patches are scanned.
func TestGitHubDanglingCommits(t *testing.T) {
	key := testKey()
	const orphan = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const prHead = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const alive = "cccccccccccccccccccccccccccccccccccccccc"
	var patchAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/orgs/acme/repos":
			fmt.Fprint(w, `[{"full_name":"acme/api","clone_url":"https://github.com/acme/api.git","size":10}]`)
		case p == "/repos/acme/api/events":
			if r.URL.Query().Get("page") != "1" {
				fmt.Fprint(w, `[]`)
				return
			}
			// newest first, as the API sends them
			fmt.Fprintf(w, `[
			  {"type":"PushEvent","payload":{"ref":"refs/heads/main","before":"%s","head":"%s","commits":[]}},
			  {"type":"PushEvent","payload":{"ref":"refs/heads/main","before":"dddd","head":"%s","commits":[]}},
			  {"type":"WatchEvent","payload":{}}
			]`, alive, alive, orphan)
		case p == "/repos/acme/api/pulls":
			if r.URL.Query().Get("page") != "1" {
				fmt.Fprint(w, `[]`)
				return
			}
			fmt.Fprintf(w, `[{"number":12,"head":{"sha":"%s","repo":null}},
			                 {"number":13,"head":{"sha":"%s","repo":{"full_name":"acme/api"}}}]`, prHead, alive)
		case strings.HasPrefix(p, "/repos/acme/api/commits/"):
			patchAccept = r.Header.Get("Accept")
			sha := strings.TrimPrefix(p, "/repos/acme/api/commits/")
			switch sha {
			case orphan:
				fmt.Fprintf(w, "From %s\nSubject: [PATCH] wip\n\n--- a/.env\n+++ b/.env\n-STRIPE_SECRET_KEY=%s\n", sha, key)
			case prHead:
				fmt.Fprintf(w, "From %s\nSubject: [PATCH] try\n\n--- a/cfg\n+++ b/cfg\n+token = \"%s\"\n", sha, key)
			default:
				http.NotFound(w, r)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := GitHubAPI
	GitHubAPI = srv.URL
	defer func() { GitHubAPI = old }()

	ts, err := GitHubTargets(context.Background(), "acme", OrgOptions{Dangling: true, Limit: 1, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var patches []Target
	for _, x := range ts {
		if x.Load != nil {
			patches = append(patches, x)
		}
	}
	if len(patches) != 2 {
		var names []string
		for _, p := range patches {
			names = append(names, p.Name)
		}
		t.Fatalf("want the two unreachable commits, got %d: %v", len(patches), names)
	}

	e := NewEngine(Config{Scan: scan.Options{KeepDropped: true}})
	e.Run(context.Background(), patches)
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
	for _, want := range []string{orphan + ".patch#force-pushed-over", prHead + ".patch#pr12-fork-deleted"} {
		if !strings.Contains(got, want) {
			t.Errorf("no finding from %s; found in: %s", want, got)
		}
	}
	if patchAccept != "application/vnd.github.patch" {
		t.Errorf("Accept header %q, want the patch media type", patchAccept)
	}
	if strings.Contains(got, alive) {
		t.Errorf("a reachable commit was fetched: %s", got)
	}
}

// Without the flag nothing extra is requested.
func TestGitHubDanglingOffByDefault(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/orgs/acme/repos" {
			fmt.Fprint(w, `[{"full_name":"acme/api","clone_url":"https://github.com/acme/api.git","size":10}]`)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	old := GitHubAPI
	GitHubAPI = srv.URL
	defer func() { GitHubAPI = old }()

	ts, err := GitHubTargets(context.Background(), "acme", OrgOptions{Limit: 1, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 1 {
		t.Fatalf("want the repository alone, got %d", len(ts))
	}
	for _, p := range paths {
		if strings.Contains(p, "/events") || strings.Contains(p, "/pulls") {
			t.Errorf("asked for %s without --include-dangling", p)
		}
	}
}
