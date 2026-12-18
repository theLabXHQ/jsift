package verify

import (
	"encoding/json"
	"strings"
)

// Checks for the detectors of core/detect/providers_saas_webhooks.go: one read-only
// request each, on the provider's own host, as its documentation shows.

var b1Checks = []simpleCheck{
	// ListProjects; any read endpoint works for both token types
	{"hex-api-token", "hex", "https://app.hex.tech/api/v1/projects?limit=1", []string{"Authorization", "Bearer {secret}"}},
	{"box-access-token", "box", "https://api.box.com/2.0/users/me", []string{"Authorization", "Bearer {secret}"}},
	{"codemagic-api-token", "codemagic", "https://api.codemagic.io/apps", []string{"x-auth-token", "{secret}", "Content-Type", "application/json"}},
	{"lambda-cloud-api-key", "lambdacloud", "https://cloud.lambda.com/api/v1/instances", []string{"Authorization", "Bearer {secret}"}},
	// Basic token_id:token_secret
	{"mux-token-secret", "mux", "https://api.mux.com/video/v1/assets?limit=1", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	// Basic username:api_key
	{"clicksend-api-key", "clicksend", "https://rest.clicksend.com/v3/account", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	// the app ID goes in x-apideck-app-id; listing Vault consumers reads only
	{"apideck-api-key", "apideck", "https://unify.apideck.com/vault/consumers", []string{"Authorization", "Bearer {secret}", "x-apideck-app-id", "{pair}"}},
	{"braintrust-api-key", "braintrust", "https://api.braintrust.dev/v1/project?limit=1", []string{"Authorization", "Bearer {secret}"}},
	{"hightouch-api-key", "hightouch", "https://api.hightouch.com/api/v1/syncs?limit=1", []string{"Authorization", "Bearer {secret}"}},
	{"turso-api-token", "turso", "https://api.turso.tech/v1/auth/validate", []string{"Authorization", "Bearer {secret}"}},
	{"upstash-qstash-token", "qstash", "https://qstash.upstash.io/v2/keys", []string{"Authorization", "Bearer {secret}"}},
	{"pendo-integration-key", "pendo", "https://app.pendo.io/api/v1/page", []string{"x-pendo-integration-key", "{secret}", "Content-Type", "application/json"}},
}

func init() {
	for _, c := range b1Checks {
		if _, has := registry[c.detector]; has {
			continue
		}
		v := c.verifier()
		if v == nil {
			continue
		}
		v.Control = true
		if c.detector == "pendo-integration-key" {
			// app.pendo.io is the US host; a key of the EU or JP
			// subscription is rejected there without being revoked
			v.Interpret = func(r Response) (Status, string) {
				if r.Status == 401 || r.Status == 403 {
					return Unknown, "rejected on the US host: revoked, or a key of another region (EU, JP)"
				}
				return ByStatus(r)
			}
		}
		Register(v)
	}
	if _, has := registry["lark-app-secret"]; !has {
		Register(&Verifier{
			Detector: "lark-app-secret", Provider: "lark",
			// the documented internal-app token exchange: it issues a
			// short-lived tenant token and changes nothing
			Endpoint: Endpoint{Method: "POST", Host: "open.larksuite.com", Path: "/open-apis/auth/v3/tenant_access_token/internal", ReadOnlyPost: true},
			Build: func(in Input) (Request, error) {
				if !strings.HasPrefix(in.Pair, "cli_") {
					return Request{}, errSkip("needs the app ID (cli_…) next to the secret; none found")
				}
				body, _ := json.Marshal(map[string]string{"app_id": in.Pair, "app_secret": in.Secret})
				return Request{Method: "POST", URL: "https://open.larksuite.com/open-apis/auth/v3/tenant_access_token/internal",
					Header: map[string]string{"Content-Type": "application/json; charset=utf-8"}, Body: string(body)}, nil
			},
			Interpret: func(r Response) (Status, string) {
				if r.Status != 200 {
					return ByStatus(r)
				}
				var resp struct {
					Code *int   `json:"code"`
					Msg  string `json:"msg"`
				}
				if json.Unmarshal(r.Body, &resp) != nil || resp.Code == nil {
					return Unknown, "unexpected answer"
				}
				if *resp.Code == 0 {
					return Live, "tenant access token issued"
				}
				// a Feishu (China) app is not known on larksuite.com
				return Unknown, "code " + itoa(*resp.Code) + ": " + resp.Msg + " (wrong secret, or a Feishu app)"
			},
		})
	}
	noChecks(map[string]string{
		"modal-token-secret":          "no documented HTTP API to check a token (CLI only)",
		"browser-use-api-key":         "no read-only endpoint confirmed in the provider's documentation",
		"luma-agents-api-key":         "the API host of the credits endpoint is not confirmed in the provider's documentation",
		"slack-workflow-webhook":      "the only check is starting the workflow",
		"mattermost-incoming-webhook": "the only check is posting a message to the target's server",
		"stripe-intent-client-secret": "scoped to one payment; checking it means calling Stripe with the publishable key of the target",
		"fcm-legacy-server-key":       "the legacy FCM API was shut down in 2024",
		"auth0-management-api-token":  "the tenant host may be regional or a custom domain; read the token's exp and scope",
		"gpp-cpassword":               "decryptable offline; testing the password would touch the target's domain",
		"windows-unattend-password":   "testing the password would touch the target's machines",
		"windows-command-password":    "testing the password would touch the target's machines",
		"ansible-vault-envelope":      "encrypted value: offline cracking only",
		"box-client-secret":           "the token exchange needs the client ID and the enterprise ID or the JWT key",
		"docusign-secret-key":         "the token exchange needs a user's authorization code",
		"hygraph-token":               "the check is a query to the project's own content endpoint",
		"zulip-api-key":               "needs the realm URL and the bot's email",
		"glean-api-token":             "needs the customer's instance host",
		"turso-database-token":        "the check would run SQL on the target's database",
		"aws-codecommit-git-password": "needs the Git user name and a repository; the check is a Git request",
		"polymarket-clob-api-secret":  "an L2 request is signed with the key, secret, passphrase and wallet address together",
		"upstash-qstash-signing-key":  "a signing key has no provider to ask",
		"atlassian-datacenter-pat":    "the host is the target's own Jira, Confluence or Bitbucket server",
		"airbrake-project-key":        "the only check is sending a notice",
		"github-oauth-client-secret":  "GitHub documents no answer that tells valid client credentials apart without a user token",
	})
}
