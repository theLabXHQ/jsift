package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func postmanFixture(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		if r.Header.Get("User-Agent") != UserAgent {
			t.Errorf("User-Agent %q", r.Header.Get("User-Agent"))
		}
		data := func(v string) { io.WriteString(w, `{"data":`+v+`}`) }
		switch r.URL.Path {
		case "/_api/ws/proxy":
			var q struct {
				Service string `json:"service"`
				Path    string `json:"path"`
				Body    struct {
					QueryText string `json:"queryText"`
					From      int    `json:"from"`
					Domain    string `json:"domain"`
				} `json:"body"`
			}
			json.NewDecoder(r.Body).Decode(&q)
			if r.Method != "POST" || q.Service != "search" || q.Path != "/search-all" || q.Body.QueryText != "acme" || q.Body.Domain != "public" {
				t.Errorf("search request %s %+v", r.Method, q)
			}
			if q.Body.From > 0 {
				data(`[]`)
				return
			}
			data(`[
			 {"document":{"documentType":"workspace","id":"ws1","name":"Acme Public","isPublic":true}},
			 {"document":{"documentType":"collection","id":"9-c2","name":"Billing","isPublic":true,"workspaceId":"ws2","workspaceName":"Acme Staff"}},
			 {"document":{"documentType":"environment","id":"9-e2","name":"prod","isPublic":true,"workspaces":[{"id":"ws2","name":"Acme Staff"}]}},
			 {"document":{"documentType":"request","id":"9-r9","name":"Login","isPublic":true,"workspaceId":"ws2","collection":{"id":"9-c2","name":"Billing"}}},
			 {"document":{"documentType":"request","id":"9-r7","name":"Lonely","isPublic":true,"workspaceId":"ws2","collection":{"id":"9-gone","name":"Old/API"}}},
			 {"document":{"documentType":"collection","id":"9-priv","name":"Private","isPublic":false,"workspaceId":"ws3"}},
			 {"document":{"documentType":"team","id":"t1","name":"Acme"}}
			]`)
		case "/_api/workspace/ws1":
			data(`{"name":"Acme Public","dependencies":{"collections":["9-c1"],"environments":["9-e1"]}}`)
		case "/_api/workspace/ws1/globals":
			data(`{"values":[{"key":"adminToken","value":"glob-value-1"}]}`)
		case "/_api/workspace/ws2/globals":
			data(`{"values":[]}`)
		case "/_api/collection/9-c1":
			if r.URL.Query().Get("populate") != "true" {
				t.Errorf("collection without populate: %s", r.URL)
			}
			data(`{"name":"Orders","auth":{"type":"bearer","bearer":[{"key":"token","value":"coll-auth"}]},
			 "variables":[{"key":"baseUrl","value":"https://api.acme.test"}],
			 "requests":[{"id":"r1","name":"List orders","url":"https://api.acme.test/orders?api_key=q",
			   "headerData":[{"key":"X-Api-Key","value":"hdr"}],"rawModeData":"{\"password\":\"body\"}"},
			  {"id":"r2","name":"a/b","url":"https://api.acme.test/x"}]}`)
		case "/_api/collection/9-c2":
			data(`{"name":"Billing","requests":[{"id":"r3","name":"Charge","auth":{"type":"apikey"}}]}`)
		case "/_api/environment/9-e1":
			data(`{"name":"staging","values":[{"key":"secret","value":"env-1"}]}`)
		case "/_api/environment/9-e2":
			data(`{"name":"prod","values":[{"key":"secret","value":"env-2"}]}`)
		case "/_api/request/9-r7":
			data(`{"name":"Lonely","url":"https://old.acme.test","headers":"Authorization: Basic x"}`)
		default:
			w.WriteHeader(404)
			io.WriteString(w, `{}`)
		}
	}))
	old, oldI := PostmanWeb, PostmanSearchInterval
	PostmanWeb, PostmanSearchInterval = srv.URL, 0
	t.Cleanup(func() { PostmanWeb, PostmanSearchInterval = old, oldI; srv.Close() })
	t.Setenv("POSTMAN_API_KEY", "")
	return srv, &paths
}

func TestPostmanSearchTargets(t *testing.T) {
	_, paths := postmanFixture(t)
	ts, err := PostmanSearchTargets(context.Background(), "acme", 50, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "1 Postman entities") {
		t.Errorf("want one unreadable entity (9-gone), got %v", err)
	}
	var names []string
	byName := map[string]string{}
	for _, tg := range ts {
		if !tg.HasData {
			t.Errorf("%s not preloaded", tg.Name)
		}
		names = append(names, tg.Name)
		byName[tg.Name] = string(tg.Data)
	}
	sort.Strings(names)
	want := []string{
		"postman:Acme Public/Orders.json",
		"postman:Acme Public/Orders/List orders.json",
		"postman:Acme Public/Orders/a-b.json",
		"postman:Acme Public/environment staging.json",
		"postman:Acme Public/globals.json",
		"postman:Acme Staff/Billing.json",
		"postman:Acme Staff/Billing/Charge.json",
		"postman:Acme Staff/Old-API/Lonely.json",
		"postman:Acme Staff/environment prod.json",
	}
	if strings.Join(names, "\n") != strings.Join(want, "\n") {
		t.Fatalf("targets:\n%s\nwant:\n%s", strings.Join(names, "\n"), strings.Join(want, "\n"))
	}
	if c := byName["postman:Acme Public/Orders.json"]; !strings.Contains(c, "coll-auth") || !strings.Contains(c, "baseUrl") || strings.Contains(c, "List orders") {
		t.Errorf("collection target: %s", c)
	}
	if r := byName["postman:Acme Public/Orders/List orders.json"]; !strings.Contains(r, "X-Api-Key") || !strings.Contains(r, "password") || !strings.Contains(r, "api_key=q") {
		t.Errorf("request target: %s", r)
	}
	for _, p := range *paths {
		if strings.Contains(p, "9-priv") || strings.Contains(p, "/request/9-r9") {
			t.Errorf("unexpected fetch %s", p)
		}
	}
}

func TestPostmanSearchLimit(t *testing.T) {
	_, paths := postmanFixture(t)
	ts, _ := PostmanSearchTargets(context.Background(), "acme", 2, 5*time.Second)
	// ws1 (workspace) and its globals: the limit is reached before its collections.
	if len(ts) != 1 || ts[0].Name != "postman:Acme Public/globals.json" {
		t.Errorf("targets %v", ts)
	}
	gets := 0
	for _, p := range *paths {
		if strings.HasPrefix(p, "GET ") {
			gets++
		}
	}
	if gets != 2 {
		t.Errorf("%d fetches, want 2: %v", gets, *paths)
	}
}

func TestPostmanSearchOfficialFallback(t *testing.T) {
	_, _ = postmanFixture(t)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "k" || r.URL.Path != "/collections/9-gone" {
			w.WriteHeader(404)
			return
		}
		io.WriteString(w, `{"collection":{"item":[{"name":"x"}]}}`)
	}))
	defer api.Close()
	old := PostmanAPI
	PostmanAPI = api.URL
	defer func() { PostmanAPI = old }()
	t.Setenv("POSTMAN_API_KEY", "k")
	ts, err := PostmanSearchTargets(context.Background(), "acme", 50, 5*time.Second)
	if err != nil {
		t.Errorf("err %v", err)
	}
	found := false
	for _, tg := range ts {
		if tg.Name == "postman:Acme Staff/9-gone.json" {
			found = true
		}
		if strings.Contains(tg.Name, "Lonely") {
			t.Errorf("request fetched although its collection was read: %s", tg.Name)
		}
	}
	if !found {
		t.Errorf("official API collection missing")
	}
}

func TestPostmanSearchFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
	defer srv.Close()
	old := PostmanWeb
	PostmanWeb = srv.URL
	defer func() { PostmanWeb = old }()
	if _, err := PostmanSearchTargets(context.Background(), "acme", 5, time.Second); err == nil {
		t.Error("want error")
	}
	if _, err := PostmanSearchTargets(context.Background(), " ", 5, time.Second); err == nil {
		t.Error("want error for empty term")
	}
}
