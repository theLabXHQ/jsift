package verify

// Hand-written read-only checks for providers that had no detector yet,
// or where a different credential is checked. Each is a GET to the
// provider's documented "who am I" or list endpoint on its single global
// host: no region-specific hosts (a valid EU key would read as revoked),
// no sandbox hosts, no calls that use credits. They run with a control
// request, like the generated checks.
var manualChecks = []simpleCheck{
	// AI and inference
	{"cerebras-api-key", "cerebras", "https://api.cerebras.ai/v1/models", []string{"Authorization", "Bearer {secret}"}},
	{"cohere-api-key", "cohere", "https://api.cohere.com/v1/models", []string{"Authorization", "Bearer {secret}"}},
	{"mistral-api-key", "mistral", "https://api.mistral.ai/v1/models", []string{"Authorization", "Bearer {secret}"}},
	{"moonshot-api-key", "moonshot", "https://api.moonshot.ai/v1/models", []string{"Authorization", "Bearer {secret}"}},
	{"stability-api-key", "stability", "https://api.stability.ai/v1/user/account", []string{"Authorization", "Bearer {secret}"}},
	{"tavily-api-key", "tavily", "https://api.tavily.com/usage", []string{"Authorization", "Bearer {secret}"}},
	{"firecrawl-api-key", "firecrawl", "https://api.firecrawl.dev/v1/team/credit-usage", []string{"Authorization", "Bearer {secret}"}},
	{"jina-api-key", "jina", "https://api.jina.ai/v1/batches?limit=1", []string{"Authorization", "Bearer {secret}"}},
	{"llamacloud-api-key", "llamacloud", "https://api.cloud.llamaindex.ai/api/v1/projects", []string{"Authorization", "Bearer {secret}"}},
	{"mem0-api-key", "mem0", "https://api.mem0.ai/v1/ping/", []string{"Authorization", "Token {secret}"}},
	{"retell-api-key", "retell", "https://api.retellai.com/list-agents", []string{"Authorization", "Bearer {secret}"}},
	{"vapi-api-key", "vapi", "https://api.vapi.ai/assistant?limit=1", []string{"Authorization", "Bearer {secret}"}},
	{"deepl-api-key", "deepl", "https://api.deepl.com/v2/usage", []string{"Authorization", "DeepL-Auth-Key {secret}"}},
	{"scale-api-key", "scale", "https://api.scale.com/v1/projects", []string{"Authorization", "Basic {b64:{secret}:}"}},
	// cloud and developer platforms
	{"render-api-key", "render", "https://api.render.com/v1/owners?limit=1", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"linode-api-token", "linode", "https://api.linode.com/v4/profile", []string{"Authorization", "Bearer {secret}"}},
	{"hetzner-api-token", "hetzner", "https://api.hetzner.cloud/v1/servers?per_page=1", []string{"Authorization", "Bearer {secret}"}},
	{"upcloud-api-token", "upcloud", "https://api.upcloud.com/1.3/account", []string{"Authorization", "Bearer {secret}"}},
	{"civo-api-key", "civo", "https://api.civo.com/v2/sshkeys", []string{"Authorization", "Bearer {secret}"}},
	{"cockroachdb-api-key", "cockroachdb", "https://cockroachlabs.cloud/api/v1/clusters", []string{"Authorization", "Bearer {secret}"}},
	{"datastax-astra-token", "datastax", "https://api.astra.datastax.com/v2/databases", []string{"Authorization", "Bearer {secret}"}},
	{"temporal-cloud-api-key", "temporal", "https://saas-api.tmprl.cloud/cloud/namespaces", []string{"Authorization", "Bearer {secret}"}},
	{"defined-networking-api-token", "definednet", "https://api.defined.net/v1/hosts?pageSize=1", []string{"Authorization", "Bearer {secret}"}},
	{"zuplo-api-key", "zuplo", "https://dev.zuplo.com/v1/who-am-i", []string{"Authorization", "Bearer {secret}"}},
	{"valtown-token", "valtown", "https://api.val.town/v1/me", []string{"Authorization", "Bearer {secret}"}},
	{"nango-secret-key", "nango", "https://api.nango.dev/connection", []string{"Authorization", "Bearer {secret}"}},
	{"tolgee-api-key", "tolgee", "https://app.tolgee.io/v2/projects?size=1", []string{"X-API-Key", "{secret}"}},
	{"ionic-personal-access-token", "ionic", "https://api.ionicjs.com/users/self", []string{"Authorization", "Bearer {secret}"}},
	{"particle-io-access-token", "particle", "https://api.particle.io/v1/user", []string{"Authorization", "Bearer {secret}"}},
	{"npm-legacy-token", "npm", "https://registry.npmjs.org/-/whoami", []string{"Authorization", "Bearer {secret}"}},
	{"netlify-access-token", "netlify", "https://api.netlify.com/api/v1/user", []string{"Authorization", "Bearer {secret}"}},
	{"netlify-api-key", "netlify", "https://api.netlify.com/api/v1/user", []string{"Authorization", "Bearer {secret}"}},
	{"circleci-api-personal-access-token", "circleci", "https://circleci.com/api/v2/me", []string{"Circle-Token", "{secret}"}},
	{"sentry-access-token", "sentry", "https://sentry.io/api/0/organizations/", []string{"Authorization", "Bearer {secret}"}},
	{"datadog-api-key", "datadog", "https://api.datadoghq.com/api/v1/validate", []string{"DD-API-KEY", "{secret}"}},
	{"rollbar-access-token", "rollbar", "https://api.rollbar.com/api/1/project", []string{"X-Rollbar-Access-Token", "{secret}"}},
	{"axiom-token", "axiom", "https://api.axiom.co/v2/user", []string{"Authorization", "Bearer {secret}"}},
	// business, payments, messaging
	{"easypost-api-key", "easypost", "https://api.easypost.com/v2/addresses?page_size=1", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"lob-api-key", "lob", "https://api.lob.com/v1/addresses?limit=1", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"xendit-secret-key", "xendit", "https://api.xendit.co/balance", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"databento-api-key", "databento", "https://hist.databento.com/v0/metadata.list_datasets", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"mercadopago-access-token", "mercadopago", "https://api.mercadopago.com/users/me", []string{"Authorization", "Bearer {secret}"}},
	{"mercury-api-token", "mercury", "https://api.mercury.com/api/v1/accounts", []string{"Authorization", "Bearer {secret}"}},
	{"persona-api-key", "persona", "https://withpersona.com/api/v1/accounts?page%5Bsize%5D=1", []string{"Authorization", "Bearer {secret}"}},
	{"seam-api-key", "seam", "https://connect.getseam.com/workspaces/get", []string{"Authorization", "Bearer {secret}"}},
	{"calcom-api-key", "calcom", "https://api.cal.com/v2/me", []string{"Authorization", "Bearer {secret}"}},
	{"salesloft-api-key", "salesloft", "https://api.salesloft.com/v2/me", []string{"Authorization", "Bearer {secret}"}},
	{"mailersend-api-token", "mailersend", "https://api.mailersend.com/v1/domains?limit=10", []string{"Authorization", "Bearer {secret}"}},
	{"postmark-server-token", "postmark", "https://api.postmarkapp.com/server", []string{"X-Postmark-Server-Token", "{secret}", "Accept", "application/json"}},
	{"redirect-pizza-api-token", "redirectpizza", "https://redirect.pizza/api/v1/redirects", []string{"Authorization", "Bearer {secret}"}},
	{"intercom-api-key", "intercom", "https://api.intercom.io/me", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"beamer-api-token", "beamer", "https://api.getbeamer.com/v0/ping", []string{"Beamer-Api-Key", "{secret}"}},
	{"baremetrics-api-key", "baremetrics", "https://api.baremetrics.com/v1/account", []string{"Authorization", "Bearer {secret}"}},
	{"line-messaging-api-token", "line", "https://api.line.me/v2/bot/info", []string{"Authorization", "Bearer {secret}"}},
	// two-part: the second value is found next to the key ({pair})
	{"twilio-auth-token", "twilio", "https://api.twilio.com/2010-04-01/Accounts/{pair}.json", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"twilio-api-key", "twilio", "https://api.twilio.com/2010-04-01/Accounts.json?PageSize=1", []string{"Authorization", "Basic {b64:{secret}:{pair}}"}},
	{"confluent-api-secret", "confluent", "https://api.confluent.cloud/iam/v2/api-keys?page_size=1", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	// account and status endpoints of scraping APIs: free, unlike a scrape
	{"scraperapi-key", "scraperapi", "https://api.scraperapi.com/account?api_key={secret}", []string{}},
	{"scrapfly-api-key", "scrapfly", "https://api.scrapfly.io/account?key={secret}", []string{}},
	{"zenserp-key", "zenserp", "https://app.zenserp.com/api/v2/status?apikey={secret}", []string{}},
	// social and media
	{"instagram-access-token", "instagram", "https://graph.instagram.com/me?access_token={secret}", []string{}},
	{"facebook-app-access-token", "facebook", "https://graph.facebook.com/app?access_token={secret}", []string{}},
	{"pinterest-token", "pinterest", "https://api.pinterest.com/v5/user_account", []string{"Authorization", "Bearer {secret}"}},
	{"deviantart-access-token", "deviantart", "https://www.deviantart.com/api/v1/oauth2/placebo?access_token={secret}", []string{}},
	{"lichess-personal-access-token", "lichess", "https://lichess.org/api/account", []string{"Authorization", "Bearer {secret}"}},
	{"lichess-token", "lichess", "https://lichess.org/api/account", []string{"Authorization", "Bearer {secret}"}},
	{"riot-api-key", "riot", "https://euw1.api.riotgames.com/lol/status/v4/platform-data", []string{"X-Riot-Token", "{secret}"}},
	{"riot-games-api-key", "riot", "https://euw1.api.riotgames.com/lol/status/v4/platform-data", []string{"X-Riot-Token", "{secret}"}},
	{"nasa-api-key", "nasa", "https://api.nasa.gov/neo/rest/v1/stats?api_key={secret}", []string{}},
	{"etsy-open-api-key", "etsy", "https://openapi.etsy.com/v3/application/openapi-ping", []string{"x-api-key", "{secret}"}},
	{"wakatime-api-key", "wakatime", "https://api.wakatime.com/api/v1/users/current?api_key={secret}", []string{}},
	{"toggltrack-key", "toggltrack", "https://api.track.toggl.com/api/v9/me", []string{"Authorization", "Basic {b64:{secret}:api_token}"}},
	{"wakatime-api-key-legacy", "wakatime", "https://api.wakatime.com/api/v1/users/current?api_key={secret}", []string{}},
}

func init() {
	for _, c := range manualChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			Register(v)
		}
	}
}
