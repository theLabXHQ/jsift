package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// --postman-search TERM searches Postman's public API network (the search
// behind postman.com's search box) for workspaces, collections, requests
// and environments matching the term, and scans what it finds: every
// request (URL, headers, auth, body, saved responses, scripts), the
// collection and folder auth, variables and scripts, environment values and
// workspace globals. Staff often leave live keys in public workspaces.
//
// No login is needed. The endpoints are those the web app calls, not the
// documented Postman API:
//
//	POST /_api/ws/proxy                      {"service":"search","path":"/search-all",...}
//	GET  /_api/workspace/{id}                name and dependency uids
//	GET  /_api/workspace/{id}/globals        globals
//	GET  /_api/collection/{uid}?populate=true collection with folders and requests
//	GET  /_api/environment/{uid}             environment values
//	GET  /_api/request/{uid}                 a single request
//
// With POSTMAN_API_KEY set, a collection the web endpoint refuses is read
// with the documented API (GET /collections/{uid}) instead.

// PostmanWeb is the postman.com base (a variable for tests).
var PostmanWeb = "https://www.postman.com"

// PostmanSearchInterval is the least time between two requests to Postman.
var PostmanSearchInterval = 500 * time.Millisecond

var postmanSearchIndices = []string{"collaboration.workspace", "runtime.collection", "runtime.request", "runtime.environment"}

type postmanSearch struct {
	ctx     context.Context
	c       *http.Client
	last    time.Time
	limit   int // entities fetched at most
	fetched int
	seen    map[string]bool
	wsName  map[string]string
	out     []Target
	failed  int
	lastErr error
}

// PostmanSearchTargets searches Postman's public network for term and
// returns the requests, collections, environments and globals of at most
// limit matching entities (each workspace, collection, environment, globals
// or request fetched counts once) as preloaded JSON targets.
func PostmanSearchTargets(ctx context.Context, term string, limit int, timeout time.Duration) ([]Target, error) {
	term = strings.TrimSpace(term)
	if term == "" {
		return nil, fmt.Errorf("empty search term")
	}
	if limit <= 0 {
		limit = 50
	}
	s := &postmanSearch{ctx: ctx, c: &http.Client{Timeout: timeout * 3}, limit: limit,
		seen: map[string]bool{}, wsName: map[string]string{}}
	size := 25
	if limit < size {
		size = limit
	}
	for from, page := 0, 0; s.fetched < s.limit && page < 20; from, page = from+size, page+1 {
		hits, err := s.search(term, from, size)
		if err != nil {
			if page == 0 {
				return nil, err
			}
			break
		}
		if len(hits) == 0 {
			break
		}
		for _, h := range hits {
			if s.fetched >= s.limit || ctx.Err() != nil {
				break
			}
			s.hit(h)
		}
	}
	if len(s.out) == 0 && s.lastErr != nil {
		return nil, s.lastErr
	}
	if s.failed > 0 {
		return s.out, fmt.Errorf("%d Postman entities could not be read (last: %v)", s.failed, s.lastErr)
	}
	return s.out, nil
}

type postmanHit struct {
	DocumentType  string `json:"documentType"`
	ID            string `json:"id"`
	Name          string `json:"name"`
	IsPublic      *bool  `json:"isPublic"`
	WorkspaceID   string `json:"workspaceId"`
	WorkspaceName string `json:"workspaceName"`
	Workspaces    []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"workspaces"`
	Collection struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"collection"`
}

func (s *postmanSearch) search(term string, from, size int) ([]postmanHit, error) {
	body, _ := json.Marshal(map[string]any{
		"service": "search", "method": "POST", "path": "/search-all",
		"body": map[string]any{
			"queryIndices": postmanSearchIndices, "queryText": term, "size": size, "from": from,
			"requestOrigin": "srp", "mergeEntities": true, "nonNestedRequests": true, "domain": "public",
		},
	})
	b, err := s.do("POST", PostmanWeb+"/_api/ws/proxy", body, nil)
	if err != nil {
		return nil, fmt.Errorf("postman search: %v", err)
	}
	var res struct {
		Data []struct {
			Document postmanHit `json:"document"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &res); err != nil {
		return nil, fmt.Errorf("postman search: %v", err)
	}
	hits := make([]postmanHit, 0, len(res.Data))
	for _, d := range res.Data {
		if d.Document.IsPublic != nil && !*d.Document.IsPublic {
			continue
		}
		hits = append(hits, d.Document)
	}
	return hits, nil
}

func (s *postmanSearch) hit(h postmanHit) {
	ws := h.WorkspaceID
	if ws == "" && len(h.Workspaces) > 0 {
		ws = h.Workspaces[0].ID
	}
	if ws != "" && s.wsName[ws] == "" {
		name := h.WorkspaceName
		if name == "" && len(h.Workspaces) > 0 {
			name = h.Workspaces[0].Name
		}
		s.wsName[ws] = name
	}
	switch h.DocumentType {
	case "workspace":
		s.workspace(h.ID, h.Name)
	case "collection":
		s.collection(h.ID, ws)
		s.globals(ws)
	case "environment":
		s.environment(h.ID, ws)
		s.globals(ws)
	case "request":
		// The whole collection holds the request and its siblings.
		if h.Collection.ID == "" || !s.collection(h.Collection.ID, ws) {
			s.request(h.ID, ws, h.Collection.Name)
		}
		s.globals(ws)
	}
}

// take reserves one fetch for key, once.
func (s *postmanSearch) take(key string) bool {
	if key == "" || s.seen[key] || s.fetched >= s.limit || s.ctx.Err() != nil {
		return false
	}
	s.seen[key] = true
	s.fetched++
	return true
}

func (s *postmanSearch) get(path string) (json.RawMessage, error) {
	b, err := s.do("GET", PostmanWeb+path, nil, nil)
	if err != nil {
		s.failed++
		s.lastErr = err
		return nil, err
	}
	var res struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &res); err != nil || len(res.Data) == 0 || string(res.Data) == "null" {
		s.failed++
		s.lastErr = fmt.Errorf("%s: no data", path)
		return nil, s.lastErr
	}
	return res.Data, nil
}

func (s *postmanSearch) workspace(id, name string) {
	if !s.take("ws:" + id) {
		return
	}
	data, err := s.get("/_api/workspace/" + url.PathEscape(id))
	if err != nil {
		return
	}
	var ws struct {
		Name string `json:"name"`
		Deps struct {
			Collections  []string `json:"collections"`
			Environments []string `json:"environments"`
		} `json:"dependencies"`
	}
	json.Unmarshal(data, &ws)
	if ws.Name != "" {
		name = ws.Name
	}
	s.wsName[id] = name
	s.globals(id)
	for _, uid := range ws.Deps.Collections {
		s.collection(uid, id)
	}
	for _, uid := range ws.Deps.Environments {
		s.environment(uid, id)
	}
}

func (s *postmanSearch) globals(ws string) {
	if ws == "" || !s.take("globals:"+ws) {
		return
	}
	data, err := s.get("/_api/workspace/" + url.PathEscape(ws) + "/globals")
	if err != nil {
		return
	}
	var g struct {
		Values []json.RawMessage `json:"values"`
	}
	if json.Unmarshal(data, &g); len(g.Values) == 0 {
		return
	}
	s.add(ws, "globals", "", data)
}

func (s *postmanSearch) environment(uid, ws string) {
	if !s.take("env:" + uid) {
		return
	}
	data, err := s.get("/_api/environment/" + url.PathEscape(uid))
	if err != nil {
		return
	}
	var e struct {
		Name string `json:"name"`
	}
	json.Unmarshal(data, &e)
	s.add(ws, "environment "+firstNonEmpty(e.Name, uid), "", data)
}

// collection reads a collection with its folders and requests: one target
// for the collection (auth, variables, scripts, folders) and one per
// request. It reports whether the collection was read (or already was).
func (s *postmanSearch) collection(uid, ws string) bool {
	if s.seen["coll:"+uid] {
		return true
	}
	if !s.take("coll:" + uid) {
		return false
	}
	data, err := s.get("/_api/collection/" + url.PathEscape(uid) + "?populate=true")
	if err != nil {
		if b, kerr := s.official(uid); kerr == nil {
			s.failed-- // recovered
			s.add(ws, uid, "", b)
			return true
		}
		return false
	}
	var c map[string]json.RawMessage
	if err := json.Unmarshal(data, &c); err != nil {
		return false
	}
	var name string
	json.Unmarshal(c["name"], &name)
	name = firstNonEmpty(name, uid)
	var reqs []json.RawMessage
	json.Unmarshal(c["requests"], &reqs)
	delete(c, "requests")
	rest, _ := json.Marshal(c)
	s.add(ws, name, "", rest)
	for _, r := range reqs {
		var rn struct {
			Name string `json:"name"`
			ID   string `json:"id"`
		}
		json.Unmarshal(r, &rn)
		s.add(ws, name, firstNonEmpty(rn.Name, rn.ID), r)
	}
	return true
}

func (s *postmanSearch) request(uid, ws, coll string) {
	if !s.take("req:" + uid) {
		return
	}
	data, err := s.get("/_api/request/" + url.PathEscape(uid))
	if err != nil {
		return
	}
	var r struct {
		Name string `json:"name"`
	}
	json.Unmarshal(data, &r)
	s.add(ws, firstNonEmpty(coll, "collection"), firstNonEmpty(r.Name, uid), data)
}

// official reads a public collection with the documented API when
// POSTMAN_API_KEY is set.
func (s *postmanSearch) official(uid string) ([]byte, error) {
	key := os.Getenv("POSTMAN_API_KEY")
	if key == "" {
		return nil, fmt.Errorf("no POSTMAN_API_KEY")
	}
	return s.do("GET", PostmanAPI+"/collections/"+url.PathEscape(uid), nil, map[string]string{"X-Api-Key": key})
}

func (s *postmanSearch) add(ws, coll, req string, data []byte) {
	name := "postman:" + postmanPart(firstNonEmpty(s.wsName[ws], ws, "workspace")) + "/" + postmanPart(coll)
	if req != "" {
		name += "/" + postmanPart(req)
	}
	s.out = append(s.out, Target{Name: name + ".json", Data: data, HasData: true})
}

// postmanPart keeps a name to one path segment of the target name.
func postmanPart(s string) string {
	s = strings.TrimSpace(strings.NewReplacer("/", "-", "\n", " ", "\r", " ").Replace(s))
	if s == "" {
		return "-"
	}
	return s
}

// do sends one request, spaced PostmanSearchInterval from the last, and
// retries once after a 429.
func (s *postmanSearch) do(method, u string, body []byte, hdr map[string]string) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		if wait := PostmanSearchInterval - time.Since(s.last); wait > 0 {
			select {
			case <-s.ctx.Done():
				return nil, s.ctx.Err()
			case <-time.After(wait):
			}
		}
		s.last = time.Now()
		req, err := http.NewRequestWithContext(s.ctx, method, u, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", UserAgent)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := s.c.Do(req)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests && attempt == 0 {
			d := 10 * time.Second
			if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n >= 0 && n <= 60 {
				d = time.Duration(n) * time.Second
			}
			select {
			case <-s.ctx.Done():
				return nil, s.ctx.Err()
			case <-time.After(d):
			}
			continue
		}
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("%s: HTTP %d", redactURL(u), resp.StatusCode)
		}
		return b, err
	}
}
