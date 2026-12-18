package verify

// For the provider formats of core/detect/keyed_complex_table.go: the read-only GET check of each
// provider, kept under the same rules as keyed_table.go. Checks run with a
// control request.
var import2Checks = []simpleCheck{
	{"caflou-key", "caflou", "https://app.caflou.com/api/v1/accounts", []string{"Authorization", "Bearer {secret}"}},
	{"capsulecrm-key", "capsulecrm", "https://api.capsulecrm.com/api/v2/users", []string{"Authorization", "Bearer {secret}"}},
	{"chatbot-key", "chatbot", "https://api.chatbot.com/stories", []string{"Authorization", "Bearer {secret}"}},
	{"closecrm-key", "closecrm", "https://api.close.com/api/v1/me/", []string{"Authorization", "Basic {b64:{secret}:}", "Content-Type", "application/json"}},
	{"cloverly-key", "cloverly", "https://api.cloverly.com/2019-03-beta/account", []string{"Authorization", "Bearer {secret}"}},
	{"dailyco-key", "dailyco", "https://api.daily.co/v1/rooms", []string{"Authorization", "Bearer {secret}"}},
	{"envoyapikey-key", "envoyapikey", "https://api.envoy.com/v1/locations", []string{"Accept", "application/vnd.envoy+json; version=3", "X-Api-Key", "{secret}"}},
	{"flatio-key", "flatio", "https://api.flat.io/v2/me", []string{"Accept", "application/json", "Authorization", "Bearer {secret}"}},
	{"fulcrum-key", "fulcrum", "https://api.fulcrumapp.com/api/v2/forms.json", []string{"Accept", "application/json", "X-ApiToken", "{secret}"}},
	{"hiveage-key", "hiveage", "https://mltb8350.hiveage.com/api/network", []string{"Accept", "application/json", "Authorization", "Basic {b64:{secret}:}"}},
	{"juro-key", "juro", "https://api.juro.com/v3/templates", []string{"x-api-key", "{secret}"}},
	{"karmacrm-key", "karmacrm", "https://app.karmacrm.com/api/v3/contacts.json?api_token={secret}&page=1", []string{"Accept", "application/vnd.karmacrm+json; version=3", "Authorization", "Bearer {secret}"}},
	{"logzio-key", "logzio", "https://api.logz.io/v2/whoami", []string{"X-API-TOKEN", "{secret}", "Content-Type", "application/json; charset=utf-8"}},
	{"manifest-key", "manifest", "https://api.manifest.ly/api/v1/checklists/?api_key={secret}", []string{}},
	{"nimble-key", "nimble", "https://app.nimble.com/api/v1/myself", []string{"Authorization", "Bearer {secret}"}},
	{"optimizely-key", "optimizely", "https://api.optimizely.com/v2/projects", []string{"Authorization", "Bearer {secret}"}},
	{"overloop-key", "overloop", "https://api.overloop.com/public/v1/users", []string{"Authorization", "{secret}"}},
	{"prospectcrm-key", "prospectcrm", "https://api-batch-v1.prospect365.com/Contacts", []string{"Authorization", "Bearer {secret}"}},
	{"protocolsio-key", "protocolsio", "https://www.protocols.io/api/v3/session/profile", []string{"Authorization", "Bearer {secret}"}},
	{"qase-key", "qase", "https://api.qase.io/v1/user", []string{"Content-Type", "application/json", "Token", "{secret}"}},
	{"simplynoted-key", "simplynoted", "https://api.simplynoted.com/api/products", []string{"Authorization", "Bearer {secret}"}},
	{"sparkpost-key", "sparkpost", "https://api.sparkpost.com/api/v1/account", []string{"Authorization", "{secret}"}},
	{"streak-key", "streak", "https://www.streak.com/api/v1/pipelines", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"tatumio-key", "tatumio", "https://api-eu1.tatum.io/v3/ledger/account?pageSize=10&offset=0&accountCode=AC_1011_B", []string{"Accept", "application/vnd.tatumio+json; version=3", "x-api-key", "{secret}"}},
	{"teamworkcrm-key", "teamworkcrm", "https://example.teamwork.com/crm/api/v2/users.json", []string{"Authorization", "Bearer {secret}"}},
	{"upwave-key", "upwave", "https://api.upwave.io/workspaces/", []string{"Content-Type", "application/json", "Authorization", "Token {secret}"}},
	{"vyte-key", "vyte", "https://api.vyte.in/v2/events", []string{"Accept", "application/vnd.vyte+json; version=3", "Authorization", "{secret}"}},
	{"zeplin-key", "zeplin", "https://api.zeplin.dev/v1/users/me", []string{"Authorization", "Bearer {secret}"}},
	{"customerguru-key", "customerguru", "https://customer.guru/export/customers?api_secret={pair}&api_token={secret}", []string{}},
	{"fmfw-key", "fmfw", "https://api.fmfw.io/api/3/spot/balance", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"harvest-key", "harvest", "https://api.harvestapp.com/v2/users/me?access_token={secret}&account_id={pair}", []string{}},
	{"keenio-key", "keenio", "https://api.keen.io/3.0/organizations/{pair}/projects", []string{"Content-Type", "application/json", "Authorization", "{secret}"}},
	{"luno-key", "luno", "https://api.luno.com/api/1/balance", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
}

func init() {
	noCheck("the check needs the user ID issued with the key (user_id and api_key), and only the key is found", "hive-key")
	for _, c := range import2Checks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			Register(v)
		}
	}
}
