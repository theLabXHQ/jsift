package verify

import "strings"

// Read-only "who am I" checks from vendor docs. None changes state, costs money or revokes the credential;
// endpoints that do (Slack auth.revoke, GitHub credential revoke, Vercel
// token delete, chat completions) are deliberately absent.

func header(url string, kv ...string) func(Input) (Request, error) {
	return func(in Input) (Request, error) {
		h := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			h[kv[i]] = strings.ReplaceAll(kv[i+1], "{secret}", in.Secret)
		}
		return Request{Method: "GET", URL: url, Header: h}, nil
	}
}

func get(host, path string) Endpoint { return Endpoint{Method: "GET", Host: host, Path: path} }

func init() {
	Register(
		&Verifier{
			Detector: "cloudflare-api-token", Provider: "cloudflare",
			Endpoint: get("api.cloudflare.com", "/client/v4/user/tokens/verify"),
			Build:    bearer("https://api.cloudflare.com/client/v4/user/tokens/verify"),
			Interpret: func(r Response) (Status, string) {
				if r.Status == 200 {
					if st, _ := jsonField(r.Body, "result", "status"); st == "active" {
						return Live, ""
					}
					st, _ := jsonField(r.Body, "result", "status")
					s, _ := st.(string)
					return Revoked, "token status " + s
				}
				if r.Status == 401 || r.Status == 403 {
					return Unknown, "rejected by the user-token check (account tokens verify per account)"
				}
				return ByStatus(r)
			},
		},
		&Verifier{
			Detector: "linear-api-key", Provider: "linear",
			Endpoint: Endpoint{Method: "POST", Host: "api.linear.app", Path: "/graphql"},
			Build: func(in Input) (Request, error) {
				// a query, not a mutation: reads the caller's id only
				return Request{Method: "POST", URL: "https://api.linear.app/graphql", Body: `{"query":"{ viewer { id } }"}`,
					Header: map[string]string{"Authorization": in.Secret, "Content-Type": "application/json"}}, nil
			},
			Interpret: func(r Response) (Status, string) {
				if r.Status == 200 {
					if id, _ := jsonField(r.Body, "data", "viewer", "id"); id != nil {
						return Live, ""
					}
				}
				return ByStatus(r)
			},
		},
		&Verifier{
			Detector: "notion-token", Provider: "notion",
			Endpoint:  get("api.notion.com", "/v1/users/me"),
			Build:     bearer("https://api.notion.com/v1/users/me", "Notion-Version", "2022-06-28"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "figma-pat", Provider: "figma",
			Endpoint:  get("api.figma.com", "/v1/me"),
			Build:     header("https://api.figma.com/v1/me", "X-Figma-Token", "{secret}"),
			Interpret: byStatus403Revoked,
		},
		&Verifier{
			Detector: "postman-api-key", Provider: "postman",
			Endpoint:  get("api.getpostman.com", "/me"),
			Build:     header("https://api.getpostman.com/me", "X-Api-Key", "{secret}"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "postman-access-token", Provider: "postman",
			Endpoint:  get("api.getpostman.com", "/me"),
			Build:     header("https://api.getpostman.com/me", "X-Api-Key", "{secret}"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "vercel-token", Provider: "vercel",
			Endpoint:  get("api.vercel.com", "/v2/user"),
			Build:     bearer("https://api.vercel.com/v2/user"),
			Interpret: byStatus403Revoked,
		},
		&Verifier{
			Detector: "sentry-auth-token", Provider: "sentry",
			Endpoint: get("sentry.io", "/api/0/"),
			Build:    bearer("https://sentry.io/api/0/"),
			Interpret: func(r Response) (Status, string) {
				if r.Status == 200 {
					if a, _ := jsonField(r.Body, "auth"); a != nil {
						return Live, ""
					}
					return Unknown, "accepted without an auth context (self-hosted or regional token?)"
				}
				return ByStatus(r)
			},
		},
		&Verifier{
			Detector: "heroku-api-key", Provider: "heroku",
			Endpoint:  get("api.heroku.com", "/account"),
			Build:     bearer("https://api.heroku.com/account", "Accept", "application/vnd.heroku+json; version=3"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "heroku-api-key-v2", Provider: "heroku",
			Endpoint:  get("api.heroku.com", "/account"),
			Build:     bearer("https://api.heroku.com/account", "Accept", "application/vnd.heroku+json; version=3"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "netlify-token", Provider: "netlify",
			Endpoint:  get("api.netlify.com", "/api/v1/user"),
			Build:     bearer("https://api.netlify.com/api/v1/user"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "airtable-pat", Provider: "airtable",
			Endpoint:  get("api.airtable.com", "/v0/meta/whoami"),
			Build:     bearer("https://api.airtable.com/v0/meta/whoami"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "asana-pat", Provider: "asana",
			Endpoint:  get("app.asana.com", "/api/1.0/users/me"),
			Build:     bearer("https://app.asana.com/api/1.0/users/me"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "groq-api-key", Provider: "groq",
			Endpoint:  get("api.groq.com", "/openai/v1/models"),
			Build:     bearer("https://api.groq.com/openai/v1/models"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "openrouter-api-key", Provider: "openrouter",
			Endpoint:  get("openrouter.ai", "/api/v1/key"),
			Build:     bearer("https://openrouter.ai/api/v1/key"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "replicate-api-token", Provider: "replicate",
			Endpoint:  get("api.replicate.com", "/v1/account"),
			Build:     bearer("https://api.replicate.com/v1/account"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "elevenlabs-api-key", Provider: "elevenlabs",
			Endpoint:  get("api.elevenlabs.io", "/v1/user"),
			Build:     header("https://api.elevenlabs.io/v1/user", "xi-api-key", "{secret}"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "circleci-token", Provider: "circleci",
			Endpoint:  get("circleci.com", "/api/v2/me"),
			Build:     header("https://circleci.com/api/v2/me", "Circle-Token", "{secret}"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "buildkite-token", Provider: "buildkite",
			Endpoint:  get("api.buildkite.com", "/v2/access-token"),
			Build:     bearer("https://api.buildkite.com/v2/access-token"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "clickup-api-token", Provider: "clickup",
			Endpoint:  get("api.clickup.com", "/api/v2/user"),
			Build:     header("https://api.clickup.com/api/v2/user", "Authorization", "{secret}"),
			Interpret: ByStatus,
		},
	)
}

// byStatus403Revoked: providers that answer 403 to an invalid token.
func byStatus403Revoked(r Response) (Status, string) {
	if r.Status == 403 {
		return Revoked, "HTTP 403"
	}
	return ByStatus(r)
}
