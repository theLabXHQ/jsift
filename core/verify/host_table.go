package verify

// Checks on a provider's per-account subdomain ({pair}.billomat.net,
// {pair}.myshopify.com): the subdomain is found next to the key, and only
// one DNS label of letters, digits and hyphens is accepted, so the request
// stays on the provider's own domain. Endpoints and headers are API facts
// (the providers' documented checks, reviewed by hand). Two-part
// rules apply: a rejection reads as unknown.
var hostChecks = []simpleCheck{
	{"billomat-key", "billomat", "https://{pair}.billomat.net/api/v2/clients/myself", []string{"Accept", "application/json", "X-BillomatApiKey", "{secret}"}},
	{"clientary-key", "clientary", "https://{pair}.clientary.com/api/v2/invoices", []string{"Accept", "application/json", "Authorization", "Basic {b64:{secret}:{secret}}"}},
	{"flowflu-key", "flowlu", "https://{pair}.flowlu.com/api/v1/module/crm/lead/list?api_key={secret}", []string{}},
	{"myfreshworks-key", "myfreshworks", "https://{pair}.myfreshworks.com/crm/sales/api/sales_accounts/filters", []string{"Authorization", "Token token={secret}"}},
	{"planviewleankit-key", "leankit", "https://{pair}.leankit.com/io/account", []string{"Authorization", "Bearer {secret}"}},
	{"repairshopr-key", "repairshopr", "https://{pair}.repairshopr.com/api/v1/appointment_types", []string{"Accept", "application/vnd.sugester+json; version=3", "Authorization", "Bearer {secret}"}},
	{"scalr-api-token", "scalr", "https://{pair}.scalr.io/api/iacp/v3/agents", []string{"Authorization", "Bearer {secret}", "Content-Type", "application/vnd.api+json", "Prefer", "profile=preview"}},
	{"sendbird-access-token", "sendbird", "https://api-{pair}.sendbird.com/v3/users?limit=1", []string{"Api-Token", "{secret}"}},
	{"shopify-token", "shopify", "https://{pair}.myshopify.com/admin/oauth/access_scopes.json", []string{"X-Shopify-Access-Token", "{secret}"}},
	{"okta-api-token", "okta", "https://{pair}.okta.com/api/v1/users/me", []string{"Accept", "application/json", "Authorization", "{secret}"}},
	{"freshdesk-key", "freshdesk", "https://{pair}.freshdesk.com/api/v2/tickets?per_page=1", []string{"Content-Type", "application/json", "Authorization", "Basic {b64:{secret}:X}"}},
	{"databricks-token", "databricks", "https://{pair}.cloud.databricks.com/api/2.0/preview/scim/v2/Me", []string{"Authorization", "Bearer {secret}"}},
	{"invoiceocean-key", "invoiceocean", "https://{pair}.invoiceocean.com/invoices.json?period=this_month&api_token={secret}", []string{"Content-Type", "application/json"}},
	{"loggly-key", "loggly", "https://{pair}.loggly.com/apiv2/customer", []string{"Authorization", "Bearer {secret}"}},
	{"liveagent-key", "liveagent", "https://{pair}.ladesk.com/api/v3/agents?_perPage=1", []string{"apikey", "{secret}"}},
	{"algolia-key", "algolia", "https://{pair}.algolia.net/1/keys/{secret}", []string{"X-Algolia-Application-Id", "{pair}", "X-Algolia-API-Key", "{secret}"}},
	{"algoliaadminkey-key", "algolia", "https://{pair}.algolia.net/1/keys/{secret}", []string{"X-Algolia-Application-Id", "{pair}", "X-Algolia-API-Key", "{secret}"}},
}

func init() {
	for _, c := range hostChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			Register(v)
		}
	}
}
