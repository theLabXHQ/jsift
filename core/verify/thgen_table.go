package verify

// Table: the read-only GET check for each provider
// (method, URL and headers are API facts; no code was copied), mapped onto
// jsift detectors whose example the provider's own pattern matches. Kept only
// when the host is the provider's own, the path does not write, and the
// request carries exactly one secret. Checks run with a control request.
var thChecks = []simpleCheck{
	{"abyssale-key", "abyssale", "https://api.abyssale.com/ready", []string{"x-api-key", "{secret}"}},
	{"airvisual-key", "airvisual", "https://api.airvisual.com/v2/countries?key={secret}", []string{"Accept", "application/vnd.airvisual+json; version=3", "Authorization", "Bearer {secret}"}},
	{"bitbar-key", "bitbar", "https://cloud.bitbar.com/api/me", []string{"Content-Type", "application/json", "Authorization", "Basic {b64:{secret}:}"}},
	{"bugherd-key", "bugherd", "https://www.bugherd.com/api_v2/projects.json", []string{"Content-Type", "application/json", "Authorization", "Basic {b64:{secret}:x}"}},
	{"chartmogul-key", "chartmogul", "https://api.chartmogul.com/v1/ping", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"doppler-service-token", "doppler", "https://api.doppler.com/v3/me", []string{"Accept", "application/json", "Authorization", "Bearer {secret}"}},
	{"gtmetrix-key", "gtmetrix", "https://gtmetrix.com/api/2.0/status", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"helpscout-key", "helpscout", "https://docsapi.helpscout.net/v1/collections", []string{"Authorization", "Basic {b64:{secret}:X}"}},
	{"imagekit-key", "imagekit", "https://api.imagekit.io/v1/files", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"insightly-key", "insightly", "https://api.na1.insightly.com/v3.1/Contacts?top=2", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"jotform-api-key", "jotform", "https://api.jotform.com/user?apiKey={secret}", []string{}},
	{"lemlist-key", "lemlist", "https://api.lemlist.com/api/team", []string{"Authorization", "Basic {b64::{secret}}"}},
	{"madkudu-key", "madkudu", "https://api.madkudu.com/v1/ping", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"packagecloud-key", "packagecloud", "https://packagecloud.io/api/v1/repos", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"pdfshift-key", "pdfshift", "https://api.pdfshift.io/v3/credits/usage", []string{"Content-Type", "application/json", "Authorization", "Basic {b64:api:{secret}}"}},
	{"posthog-personal-api-key", "posthog", "https://app.posthog.com/api/event/?personal_api_key={secret}", []string{"Content-Type", "application/json"}},
	{"readme-api-key", "readme", "https://dash.readme.com/api/v1", []string{"accept", "application/json", "Authorization", "Basic {b64:{secret}:}"}},
	{"salesblink-key", "salesblink", "https://run.salesblink.io/api/public/lists", []string{"Authorization", "{secret}"}},
	{"snipcart-key", "snipcart", "https://app.snipcart.com/api/orders", []string{"Accept", "application/json", "Authorization", "Basic {b64:{secret}:}"}},
	{"telegram-bot-api-token", "telegrambottoken", "https://api.telegram.org/bot{secret}/getMe", []string{}},
	{"tickettailor-api-key", "tickettailor", "https://api.tickettailor.com/v1/orders", []string{"Accept", "application/json", "Authorization", "Basic {b64:{secret}:}"}},
	{"travis-ci-token", "travisci", "https://api.travis-ci.com/user", []string{"Authorization", "token {secret}", "Travis-API-Version", "3"}},
	{"worksnaps-key", "worksnaps", "https://api.worksnaps.com/api/projects.xml", []string{"Authorization", "Basic {b64:{secret}:ignored}"}},
	{"yousign-key", "yousign", "https://api.yousign.com/users", []string{"Content-Type", "application/json", "Authorization", "Bearer {secret}"}},
}

func init() {
	for _, c := range thChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			Register(v)
		}
	}
}
