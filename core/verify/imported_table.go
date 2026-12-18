package verify

import "github.com/theLabXHQ/jsift/core/detect"

// The read-only GET checks for these provider token formats, from each
// provider's documented validation endpoint; ones that cost credits (Kagi
// search) or use one region's host (InfluxDB Cloud) were left out. Checks
// run with a control request.
var importedChecks = []simpleCheck{
	{"aiven-auth-token", "aiven", "https://api.aiven.io/v1/project", []string{"Authorization", "aivenv1 {secret}", "Accept", "application/json"}},
	{"bitrise-access-token", "bitrise", "https://api.bitrise.io/v0.1/apps", []string{"Authorization", "{secret}", "Accept", "application/json"}},
	{"circleci-project-token", "circleci", "https://circleci.com/api/v1.1/projects", []string{"Circle-Token", "{secret}", "Accept", "application/json"}},
	{"cisco-meraki-api-key", "cisco", "https://api.meraki.com/api/v1/organizations", []string{"X-Cisco-Meraki-API-Key", "{secret}", "Accept", "application/json"}},
	{"couchbase-capella-api-key", "couchbase", "https://cloudapi.cloud.couchbase.com/v4/organizations", []string{"Accept", "application/json", "Authorization", "Bearer {secret}"}},
	{"crates-io-api-key", "crates", "https://crates.io/api/v1/crates?following=1&per_page=1", []string{"Authorization", "{secret}", "Accept", "application/json", "User-Agent", "jsift"}},
	{"datagov-api-key", "datagov", "https://developer.nrel.gov/api/alt-fuel-stations/v1.json?limit=1&api_key={secret}", []string{"Accept", "application/json"}},
	{"figma-personal-access-header-token", "figma", "https://api.figma.com/v1/me", []string{"X-Figma-Token", "{secret}"}},
	{"figma-personal-access-token", "figma", "https://api.figma.com/v1/me", []string{"X-Figma-Token", "{secret}"}},
	{"freshbooks-access-token", "freshbooks", "https://api.freshbooks.com/auth/api/v1/users/me", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"fullstory-api-key", "fullstory", "https://api.fullstory.com/me", []string{"Authorization", "Basic {secret}", "Accept", "application/json"}},
	{"gocardless-api-token", "gocardless", "https://api.gocardless.com/customers?limit=1", []string{"Authorization", "Bearer {secret}", "Accept", "application/json", "GoCardless-Version", "2015-07-06"}},
	{"gumroad-access-token", "gumroad", "https://api.gumroad.com/v2/user?access_token={secret}", []string{"Accept", "application/json"}},
	{"hunter-api-key.1", "hunter", "https://api.hunter.io/v2/account", []string{"X-API-KEY", "{secret}", "Accept", "application/json"}},
	{"infomaniak-api-token", "infomaniak", "https://api.infomaniak.com/1/profile", []string{"Authorization", "Bearer {secret}"}},
	{"instantly-api-key.1", "instantly", "https://api.instantly.ai/api/v2/accounts?limit=1", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"jina-ai-api-key", "jina", "https://api.jina.ai/v1/batches?limit=1", []string{"Authorization", "Bearer {secret}", "User-Agent", "jsift"}},
	{"jumpcloud-api-key", "jumpcloud", "https://console.jumpcloud.com/api/systemusers?limit=1&skip=0", []string{"x-api-key", "{secret}", "Accept", "application/json"}},
	{"kimi-api-key", "kimi", "https://api.moonshot.ai/v1/models", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"klaviyo-api-key", "klaviyo", "https://a.klaviyo.com/api/accounts", []string{"Revision", "2023-02-22", "Authorization", "Klaviyo-API-Key {secret}", "Accept", "application/json"}},
	{"labelbox-recursion-api-key", "labelbox", "https://api.recursion.labelbox.com/managed-agents/v1/models", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"launchdarkly-access-token", "launchdarkly", "https://app.launchdarkly.com/api/v2/caller-identity", []string{"Authorization", "{secret}", "Accept", "application/json"}},
	{"lighton-paradigm-api-key", "lighton", "https://paradigm.lighton.ai/api/v2/models", []string{"Authorization", "Bearer {secret}"}},
	{"ngrok-api-key.1", "ngrok", "https://api.ngrok.com/agent_ingresses", []string{"Authorization", "Bearer {secret}", "ngrok-version", "2", "Accept", "application/json"}},
	{"nx-cloud-access-token", "nx", "https://cloud.nx.app/nx-cloud/data/v1/cipes?limit=1", []string{"Authorization", "Bearer {secret}", "User-Agent", "jsift"}},
	{"pagerduty-authorization-token.1", "pagerduty", "https://api.pagerduty.com/users?limit=1", []string{"Authorization", "Token token={secret}", "Accept", "application/vnd.pagerduty+json;version=2"}},
	{"upstage-api-key", "upstage", "https://api.upstage.ai/v1/models", []string{"Authorization", "Bearer {secret}"}},
	{"vercel-api-token", "vercel", "https://api.vercel.com/v2/user", []string{"Authorization", "Bearer {secret}"}},
	{"vultr-api-key.1", "vultr", "https://api.vultr.com/v2/account", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"wakatime-api-key.2", "wakatime", "https://api.wakatime.com/api/v1/users/current?api_key={secret}", []string{"Accept", "application/json"}},
}

func init() {
	for _, c := range importedChecks {
		if _, has := registry[c.detector]; has || detect.ByID(c.detector) == nil {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			Register(v)
		}
	}
}
