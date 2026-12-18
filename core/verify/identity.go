package verify

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// identityFields: per verifier, the fields of its (already made) response
// that say who a live credential acts as and what it may do. Paths are
// dotted; "[]" walks every element of an array. "header:" reads a header.
var identityFields = map[string][]string{
	"github-token":              {"login", "header:X-OAuth-Scopes", "header:Github-Authentication-Token-Expiration"},
	"github-fine-grained-token": {"login", "header:Github-Authentication-Token-Expiration"},
	"gitlab-token":              {"username", "is_admin"},
	"npm-token":                 {"username"},
	"slack-token":               {"user", "team", "url", "header:X-OAuth-Scopes"},
	"square-token":              {"merchant.business_name", "merchant.country"},
	"openai-api-key":            {"header:Openai-Organization"},
	"huggingface-token":         {"name", "auth.accessToken.role", "orgs[].name"},
	"sendgrid-api-key":          {"scopes[]"},
	"digitalocean-token":        {"account.email", "account.team.name", "account.status"},
	"telegram-bot-token":        {"result.username"},
	"discord-bot-token":         {"username", "id"},
	"doppler-token":             {"workplace.name", "type"},
	"posthog-personal-key":      {"email", "organization.name"},
	"launchdarkly-key":          {"accountId", "tokenName", "tokenKind"},
	"cloudflare-api-token":      {"result.status", "result.expires_on"},
	"notion-token":              {"name", "bot.owner.type", "bot.workspace_name"},
	"figma-pat":                 {"email", "handle"},
	"postman-api-key":           {"user.username", "user.teamName"},
	"postman-access-token":      {"user.username", "user.teamName"},
	"vercel-token":              {"user.username", "user.email"},
	"heroku-api-key":            {"email"},
	"heroku-api-key-v2":         {"email"},
	"netlify-token":             {"email", "full_name"},
	"airtable-pat":              {"id", "email", "scopes[]"},
	"asana-pat":                 {"data.email", "data.workspaces[].name"},
	"openrouter-api-key":        {"data.label", "data.limit", "data.usage"},
	"replicate-api-token":       {"username", "type"},
	"elevenlabs-api-key":        {"subscription.tier"},
	"circleci-token":            {"login", "name"},
	"buildkite-token":           {"user.name", "scopes[]"},
	"clickup-api-token":         {"user.username", "user.email"},
	"mapbox-secret-token":       {"[].scopes[]"},
	"supabase-access-token":     {"[].name"},
	"mailgun-api-key":           {"items[].name"},
}

// Identity summarises a live verification response: "user=octocat
// scopes=repo,admin:org". Empty when nothing is known for the verifier.
func Identity(detector string, r Response) string {
	fields := identityFields[detector]
	if v := registry[detector]; len(fields) == 0 && v != nil {
		fields = v.IdentityFields
	}
	if len(fields) == 0 {
		return ""
	}
	var doc any
	_ = json.Unmarshal(r.Body, &doc)
	var parts []string
	for _, f := range fields {
		var vals []string
		if h, ok := strings.CutPrefix(f, "header:"); ok {
			if r.Header != nil && r.Header.Get(h) != "" {
				vals = []string{r.Header.Get(h)}
			}
		} else {
			vals = walk(doc, strings.Split(f, "."))
		}
		if len(vals) == 0 {
			continue
		}
		if len(vals) > 8 {
			vals = append(vals[:8], fmt.Sprintf("+%d more", len(vals)-8))
		}
		name := f
		if i := strings.LastIndexAny(f, ".:"); i >= 0 {
			name = f[i+1:]
		}
		name = strings.TrimSuffix(strings.ToLower(name), "[]")
		if name == "" {
			name = "items"
		}
		parts = append(parts, name+"="+strings.Join(vals, ","))
	}
	return strings.Join(parts, " ")
}

func walk(v any, path []string) []string {
	if len(path) == 0 {
		switch x := v.(type) {
		case nil:
			return nil
		case string:
			if x == "" {
				return nil
			}
			return []string{x}
		case float64:
			return []string{fmt.Sprint(x)}
		case bool:
			return []string{fmt.Sprint(x)}
		case []any:
			var out []string
			for _, e := range x {
				out = append(out, walk(e, nil)...)
			}
			sort.Strings(out)
			return out
		}
		return nil
	}
	p := path[0]
	if p == "[]" || strings.HasSuffix(p, "[]") {
		key := strings.TrimSuffix(p, "[]")
		if key != "" {
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			v = m[key]
		}
		arr, ok := v.([]any)
		if !ok {
			return nil
		}
		var out []string
		for _, e := range arr {
			out = append(out, walk(e, path[1:])...)
		}
		return out
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	return walk(m[p], path[1:])
}
