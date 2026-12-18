package verify

import (
	"encoding/json"
	"net/url"
)

// Checks for core/detect/providers_ai_devtools.go: one documented read-only request each
// (or a token exchange that only issues a token), on the provider's own
// host.

var c2Simple = []simpleCheck{
	{"amp-access-token", "amp", "https://ampcode.com/api/v2/actor", []string{"Authorization", "Bearer {secret}"}},
	{"browserbase-api-key", "browserbase", "https://api.browserbase.com/v1/projects", []string{"X-BB-API-Key", "{secret}"}},
	// the documented blog-info call; staff.tumblr.com is Tumblr's own blog
	{"tumblr-consumer-key", "tumblr", "https://api.tumblr.com/v2/blog/staff.tumblr.com/info?api_key={secret}", []string{}},
	// VerifySession returns the CodeCatalyst user ID
	{"aws-codecatalyst-pat", "codecatalyst", "https://codecatalyst.global.api.aws/session", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
}

// a rejection here can mean something other than a dead key
var c2Ambiguous = map[string]struct {
	c   simpleCheck
	why string
}{
	// 403: the key is limited to other source IPs
	"venice-api-key": {simpleCheck{"venice-api-key", "venice", "https://api.venice.ai/api/v1/api_keys/rate_limits", []string{"Authorization", "Bearer {secret}"}},
		"HTTP 403: the key only works from its allowed IP addresses"},
	// 403: a key without the workspace read scope
	"lovable-api-key": {simpleCheck{"lovable-api-key", "lovable", "https://api.lovable.dev/v1/workspaces", []string{"Lovable-API-Key", "{secret}", "Lovable-Version", "2026-09-11", "Accept", "application/json"}},
		"HTTP 403: the key lacks the workspace read scope"},
	// 401: a key of the EU data center, or a JavaScript / mobile key
	"iterable-api-key": {simpleCheck{"iterable-api-key", "iterable", "https://api.iterable.com/api/channels", []string{"Api-Key", "{secret}"}},
		"rejected on the US host: revoked, a key of the EU data center, or a client-side (JavaScript / mobile) key"},
}

func init() {
	for _, c := range c2Simple {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			if c.detector == "aws-codecatalyst-pat" {
				// a bad token and no token both get 403 AccessDeniedException
				v.Interpret = func(r Response) (Status, string) {
					if r.Status == 403 {
						return Unknown, "HTTP 403: a dead PAT, or a PAT not accepted for VerifySession"
					}
					return ByStatus(r)
				}
			}
			Register(v)
		}
	}
	for id, a := range c2Ambiguous {
		if _, has := registry[id]; has {
			continue
		}
		v := a.c.verifier()
		if v == nil {
			continue
		}
		why := a.why
		v.Control = true
		v.Interpret = func(r Response) (Status, string) {
			if r.Status == 403 || (r.Status == 401 && id == "iterable-api-key") {
				return Unknown, why
			}
			return ByStatus(r)
		}
		Register(v)
	}
	if _, has := registry["attio-api-token"]; !has {
		v := simpleCheck{"attio-api-token", "attio", "https://api.attio.com/v2/self", []string{"Authorization", "Bearer {secret}"}}.verifier()
		if v != nil {
			v.Control = true
			// /v2/self answers 200 for any token: "active" says whether it works
			v.Interpret = func(r Response) (Status, string) {
				if r.Status != 200 {
					return ByStatus(r)
				}
				var s struct {
					Active *bool `json:"active"`
				}
				if json.Unmarshal(r.Body, &s) != nil || s.Active == nil {
					return Unknown, "unexpected answer"
				}
				if *s.Active {
					return Live, ""
				}
				return Revoked, "token is not active"
			}
			Register(v)
		}
	}
	if _, has := registry["mulesoft-connected-app-secret"]; !has {
		Register(&Verifier{
			Detector: "mulesoft-connected-app-secret", Provider: "mulesoft", Control: true,
			// the documented client-credentials exchange: it issues a token
			// and changes nothing
			Endpoint: Endpoint{Method: "POST", Host: "anypoint.mulesoft.com", Path: "/accounts/api/v2/oauth2/token", ReadOnlyPost: true},
			Build: func(in Input) (Request, error) {
				if in.Pair == "" {
					return Request{}, errSkip("needs the connected app's client ID next to the secret; none found")
				}
				return Request{Method: "POST", URL: "https://anypoint.mulesoft.com/accounts/api/v2/oauth2/token",
					Header: map[string]string{"Content-Type": formCT, "Accept": "application/json"},
					Body:   "grant_type=client_credentials&client_id=" + url.QueryEscape(in.Pair) + "&client_secret=" + url.QueryEscape(in.Secret)}, nil
			},
			Interpret: func(r Response) (Status, string) {
				if r.Status == 400 || r.Status == 401 || r.Status == 403 {
					// a wrong client ID, or an app of the EU / Gov control plane
					return Unknown, "rejected: the secret or the client ID found next to it is wrong, or the app is on another control plane (EU, Gov)"
				}
				return ByStatus(r)
			},
		})
	}
	identityFields["venice-api-key"] = []string{"data.apiTier.id", "data.keyExpiration"}
	identityFields["attio-api-token"] = []string{"workspace_name", "token_level", "scope"}
	identityFields["aws-codecatalyst-pat"] = []string{"identity"}
	noChecks(map[string]string{
		"blacksmith-api-token":       "no documented HTTP API to check a token (CLI only)",
		"dagger-cloud-token":         "no documented endpoint to check a token",
		"higgsfield-api-secret":      "no documented read-only endpoint; the check needs the key ID too",
		"luma-dream-machine-api-key": "the documented ping is a liveness probe; whether it rejects a bad key is not stated",
		"meta-llama-api-key":         "no read-only endpoint confirmed in the provider's documentation",
		"opencode-api-key":           "the documented model list needs no key; every other call is metered",
		"prime-intellect-api-key":    "no read-only endpoint confirmed in the provider's documentation",
		"tumblr-consumer-secret":     "an OAuth signing secret: checking it needs the consumer key and a user grant",
		"freemius-secret-key":        "requests are signed with the developer or product ID and the public key as well",
		"tuist-account-token":        "no documented endpoint to check a token",
		"litellm-api-key":            "the proxy is self-hosted: the host is the target's own",
		"upstash-vector-token":       "needs the index's REST URL",
		"filezilla-password":         "testing the password would log in to the target's server",
		"vmware-powercli-password":   "testing the password would log in to the target's vCenter",
		"firefox-encrypted-login":    "encrypted with the profile's key4.db: offline only",
		"rdp-file-password":          "DPAPI-protected: offline only, with the user's master key",
		"cisco-snmp-community":       "testing it would query the target's device",
	})
}
