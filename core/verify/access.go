package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// Access mapping: once a key is live, what it can reach. "Live" alone is
// weak; "admin on 14 private repositories" is the finding. Each step is a
// read-only GET to the same host as the verification request, with the
// same headers; at most a few per key. The key owner can see these calls
// in their audit logs, as with the verification itself.

// AccessStep is one follow-up read.
type AccessStep struct {
	Path      string                   // path and query on the verification host
	Summarize func(body []byte) string // "" when nothing useful came back
}

// MaxAccessSteps bounds the follow-up requests per key.
const MaxAccessSteps = 3

var accessSteps = map[string][]AccessStep{
	"github-token":              githubAccess,
	"github-fine-grained-token": githubAccess,
	"gitlab-token": {
		{"/api/v4/personal_access_tokens/self", fields("token", "scopes[]", "expires_at")},
		{"/api/v4/projects?min_access_level=40&per_page=100&simple=true", count("maintainer+ projects", "path_with_namespace", "")},
		{"/api/v4/groups?min_access_level=50&per_page=100", count("owned groups", "full_path", "")},
	},
	"stripe-secret-key": {
		{"/v1/account", fields("account", "business_profile.name", "country", "charges_enabled", "payouts_enabled")},
	},
	"cloudflare-api-token": {
		{"/client/v4/accounts?per_page=50", countIn("result", "accounts", "name")},
		{"/client/v4/zones?per_page=50", countIn("result", "zones", "name")},
	},
	"digitalocean-token": {
		{"/v2/droplets?per_page=1", total("droplets", "meta.total")},
		{"/v2/kubernetes/clusters", countIn("kubernetes_clusters", "kubernetes clusters", "name")},
		{"/v2/databases", countIn("databases", "databases", "name")},
	},
	"heroku-api-key":    herokuAccess,
	"heroku-api-key-v2": herokuAccess,
	"vercel-token": {
		{"/v9/projects?limit=100", countIn("projects", "projects", "name")},
		{"/v2/teams", countIn("teams", "teams", "slug")},
	},
	"netlify-token": {
		{"/api/v1/sites?per_page=100", count("sites", "name", "")},
	},
	"sentry-auth-token": {
		{"/api/0/organizations/", count("organizations", "slug", "")},
	},
	"circleci-token": {
		{"/api/v2/me/collaborations", count("organizations", "name", "")},
	},
}

var githubAccess = []AccessStep{
	{"/user/repos?per_page=100&affiliation=owner,collaborator,organization_member&sort=pushed", githubRepos},
	{"/user/orgs?per_page=100", count("orgs", "login", "")},
}

var herokuAccess = []AccessStep{{"/apps", count("apps", "name", "")}}

// AccessFor lists the access steps of a detector.
func AccessFor(detector string) []AccessStep { return accessSteps[detector] }

// Access runs the steps for a live key. base is the verification request
// that succeeded: its host and headers are reused, its path is not.
func Access(ctx context.Context, detector, secret string, base Request, send func(context.Context, Request) (Response, error)) string {
	steps := accessSteps[detector]
	if len(steps) == 0 || base.Header == nil {
		return ""
	}
	bu, err := url.Parse(base.URL)
	if err != nil || bu.Scheme != "https" || strings.Contains(base.URL, secret) {
		return "" // a key sent in the URL is not re-sent to other paths
	}
	var parts []string
	for i, st := range steps {
		if i >= MaxAccessSteps {
			break
		}
		u := "https://" + bu.Host + st.Path
		req := Request{Method: "GET", URL: u, Header: base.Header}
		if !accessAllowed(req, bu.Host, secret) {
			continue
		}
		r, err := send(ctx, req)
		if err != nil || r.Status != 200 {
			continue
		}
		if s := st.Summarize(r.Body); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "; ")
}

func accessAllowed(r Request, host, secret string) bool {
	u, err := url.Parse(r.URL)
	return err == nil && r.Method == "GET" && u.Scheme == "https" && u.Host == host && u.User == nil && !strings.Contains(r.URL, secret)
}

// ---- summarizers

func githubRepos(body []byte) string {
	var repos []struct {
		FullName    string `json:"full_name"`
		Private     bool   `json:"private"`
		Permissions struct {
			Admin bool `json:"admin"`
			Push  bool `json:"push"`
		} `json:"permissions"`
	}
	if json.Unmarshal(body, &repos) != nil || len(repos) == 0 {
		return ""
	}
	priv, admin, push := 0, 0, 0
	var adminPriv []string
	for _, r := range repos {
		if r.Private {
			priv++
		}
		if r.Permissions.Admin {
			admin++
			if r.Private && len(adminPriv) < 5 {
				adminPriv = append(adminPriv, r.FullName)
			}
		}
		if r.Permissions.Push {
			push++
		}
	}
	n := fmt.Sprint(len(repos))
	if len(repos) == 100 {
		n = "100+"
	}
	s := fmt.Sprintf("repos=%s (private %d, push %d, admin %d)", n, priv, push, admin)
	if len(adminPriv) > 0 {
		s += " admin on " + strings.Join(adminPriv, ",")
	}
	return s
}

// count summarises a top-level JSON array: "label=N (a,b,c)".
func count(label, nameField, _ string) func([]byte) string {
	return func(body []byte) string {
		var arr []map[string]any
		if json.Unmarshal(body, &arr) != nil {
			return ""
		}
		return listSummary(label, arr, nameField)
	}
}

// countIn summarises an array held in a top-level field.
func countIn(field, label, nameField string) func([]byte) string {
	return func(body []byte) string {
		var obj map[string]json.RawMessage
		if json.Unmarshal(body, &obj) != nil {
			return ""
		}
		var arr []map[string]any
		if json.Unmarshal(obj[field], &arr) != nil {
			return ""
		}
		return listSummary(label, arr, nameField)
	}
}

func listSummary(label string, arr []map[string]any, nameField string) string {
	var names []string
	for _, x := range arr {
		if s, ok := x[nameField].(string); ok && s != "" && len(names) < 5 {
			names = append(names, s)
		}
	}
	s := fmt.Sprintf("%s=%d", label, len(arr))
	if len(arr) == 0 {
		return s
	}
	if len(names) > 0 {
		s += " (" + strings.Join(names, ",")
		if len(arr) > len(names) {
			s += ",…"
		}
		s += ")"
	}
	return s
}

// total reads a number at a dotted path.
func total(label, path string) func([]byte) string {
	return func(body []byte) string {
		var v any
		if json.Unmarshal(body, &v) != nil {
			return ""
		}
		x := dig(v, path)
		if x == nil {
			return ""
		}
		return fmt.Sprintf("%s=%v", label, x)
	}
}

// fields reads named dotted paths of an object ("a[]" joins an array).
func fields(label string, paths ...string) func([]byte) string {
	return func(body []byte) string {
		var v any
		if json.Unmarshal(body, &v) != nil {
			return ""
		}
		var parts []string
		for _, p := range paths {
			arr := strings.HasSuffix(p, "[]")
			x := dig(v, strings.TrimSuffix(p, "[]"))
			if x == nil {
				continue
			}
			key := p[strings.LastIndexByte(strings.TrimSuffix(p, "[]"), '.')+1:]
			key = strings.TrimSuffix(key, "[]")
			if a, ok := x.([]any); ok && arr {
				var ss []string
				for _, e := range a {
					ss = append(ss, fmt.Sprint(e))
				}
				sort.Strings(ss)
				parts = append(parts, key+"="+strings.Join(ss, ","))
				continue
			}
			parts = append(parts, fmt.Sprintf("%s=%v", key, x))
		}
		if len(parts) == 0 {
			return ""
		}
		return label + " " + strings.Join(parts, " ")
	}
}

func dig(v any, path string) any {
	for _, k := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}
