package verify

// Checks for the detectors of core/detect/providers_mobile_analytics.go and providers_mobile_analytics_named.go: one
// read-only GET each, on the provider's own host, as its documentation
// shows.

var d2Checks = []simpleCheck{
	{"appsflyer-api-token", "appsflyer", "https://hq1.appsflyer.com/api/mng/apps", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"raygun-personal-access-token", "raygun", "https://api.raygun.com/v3/applications", []string{"Authorization", "Bearer {secret}"}},
	{"honeybadger-personal-auth-token", "honeybadger", "https://app.honeybadger.io/v2/projects", []string{"Authorization", "Basic {b64:{secret}:}", "Accept", "application/json"}},
	{"split-admin-api-key", "split", "https://api.split.io/internal/api/v2/workspaces", []string{"Authorization", "Bearer {secret}"}},
	{"vimeo-access-token", "vimeo", "https://api.vimeo.com/me", []string{"Authorization", "Bearer {secret}"}},
	{"api-video-api-key", "apivideo", "https://ws.api.video/videos?pageSize=1", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"fast2sms-api-key", "fast2sms", "https://www.fast2sms.com/dev/wallet?authorization={secret}", []string{}},
	{"mollie-api-key", "mollie", "https://api.mollie.com/v2/methods", []string{"Authorization", "Bearer {secret}"}},
	{"mollie-access-token", "mollie", "https://api.mollie.com/v2/organizations/me", []string{"Authorization", "Bearer {secret}"}},
	{"revenuecat-secret-key", "revenuecat", "https://api.revenuecat.com/v2/projects", []string{"Authorization", "Bearer {secret}"}},
	{"recurly-api-key", "recurly", "https://v3.recurly.com/sites", []string{"Authorization", "Basic {b64:{secret}:}", "Accept", "application/vnd.recurly.v2021-02-25"}},
	{"shipstation-api-key", "shipstation", "https://api.shipstation.com/v2/carriers", []string{"API-Key", "{secret}"}},
	{"shipengine-api-key", "shipengine", "https://api.shipengine.com/v1/carriers", []string{"API-Key", "{secret}"}},
	{"printful-api-token", "printful", "https://api.printful.com/stores", []string{"Authorization", "Bearer {secret}"}},
	{"printify-api-token", "printify", "https://api.printify.com/v1/shops.json", []string{"Authorization", "Bearer {secret}", "User-Agent", "jsift verify (security scan)"}},
	{"moyasar-secret-key", "moyasar", "https://api.moyasar.com/v1/payments", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"openexchangerates-app-id", "openexchangerates", "https://openexchangerates.org/api/usage.json?app_id={secret}", []string{}},
	{"adyen-api-key", "adyen", "https://management-live.adyen.com/v3/me", []string{"X-API-Key", "{secret}"}},
	{"envato-personal-token", "envato", "https://api.envato.com/v1/market/private/user/username.json", []string{"Authorization", "Bearer {secret}"}},
	{"vellum-api-key", "vellum", "https://api.vellum.ai/v1/deployments", []string{"X-API-KEY", "{secret}"}},
	{"leonardo-api-key", "leonardo", "https://cloud.leonardo.ai/api/rest/v2/models", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"speechmatics-api-key", "speechmatics", "https://eu1.asr.api.speechmatics.com/v2/jobs/", []string{"Authorization", "Bearer {secret}"}},
	{"revai-access-token", "revai", "https://api.rev.ai/speechtotext/v1/account", []string{"Authorization", "Bearer {secret}"}},
	{"gladia-api-key", "gladia", "https://api.gladia.io/v2/pre-recorded?limit=1", []string{"x-gladia-key", "{secret}"}},
	{"heygen-api-key", "heygen", "https://api.heygen.com/v3/users/me", []string{"x-api-key", "{secret}", "Accept", "application/json"}},
	{"siliconflow-api-key", "siliconflow", "https://api.siliconflow.com/v1/models", []string{"Authorization", "Bearer {secret}"}},
	{"zilliz-cloud-api-key", "zilliz", "https://api.cloud.zilliz.com/v2/clusters", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"mixedbread-api-key", "mixedbread", "https://api.mixedbread.com/v1/stores", []string{"Authorization", "Bearer {secret}"}},
	{"papertrail-api-token", "papertrail", "https://papertrailapp.com/api/v1/systems.json", []string{"X-Papertrail-Token", "{secret}"}},
	{"pingdom-api-token", "pingdom", "https://api.pingdom.com/api/3.1/checks", []string{"Authorization", "Bearer {secret}"}},
	{"healthchecks-api-key", "healthchecks", "https://healthchecks.io/api/v3/checks/", []string{"X-Api-Key", "{secret}"}},
	{"cronitor-api-key", "cronitor", "https://cronitor.io/api/monitors", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"firehydrant-api-key", "firehydrant", "https://api.firehydrant.io/v1/environments", []string{"Authorization", "Bearer {secret}"}},
	{"datocms-api-token", "datocms", "https://site-api.datocms.com/site", []string{"Authorization", "Bearer {secret}", "X-Api-Version", "3", "Accept", "application/json"}},
	{"beehiiv-api-key", "beehiiv", "https://api.beehiiv.com/v2/publications", []string{"Authorization", "Bearer {secret}"}},
	{"dropbox-sign-api-key", "dropboxsign", "https://api.hellosign.com/v3/account", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"lusha-api-key", "lusha", "https://api.lusha.com/v3/account/usage", []string{"api_key", "{secret}"}},
}

// d2Elsewhere: a rejection that may only mean the key belongs to another
// host, region or product of the provider.
var d2Elsewhere = map[string]string{
	"honeybadger-personal-auth-token": "rejected by app.honeybadger.io: revoked, or a token of the EU region (eu-app.honeybadger.io)",
	"api-video-api-key":               "rejected by ws.api.video: revoked, or a sandbox key (sandbox.api.video)",
	"revenuecat-secret-key":           "rejected by the v2 API: revoked, or a v1 secret key",
	"recurly-api-key":                 "rejected by v3.recurly.com: revoked, or a key of the EU data center (v3.eu.recurly.com)",
	"shipstation-api-key":             "rejected by the v2 API: revoked, or a v1 key (with its secret, on ssapi.shipstation.com)",
	"adyen-api-key":                   "rejected by the live Management API: revoked, a test key (management-test.adyen.com), or a key without the Management API role",
	"speechmatics-api-key":            "rejected by eu1: revoked, or a key of another region (us1, au1)",
	"siliconflow-api-key":             "rejected by api.siliconflow.com: revoked, or a key of the China site (api.siliconflow.cn)",
	"healthchecks-api-key":            "rejected by healthchecks.io: revoked, or a key of a self-hosted Healthchecks",
	"split-admin-api-key":             "rejected by the admin API: revoked, or an SDK key (server- or client-side)",
	"mollie-access-token":             "rejected by the organizations endpoint: revoked, or a token without the organizations.read scope",
	"appsflyer-api-token":             "rejected by the app list API: revoked, or a token without that permission",
}

func init() {
	for _, c := range d2Checks {
		if _, has := registry[c.detector]; has {
			continue
		}
		v := c.verifier()
		if v == nil {
			continue
		}
		v.Control = true
		if why, ok := d2Elsewhere[c.detector]; ok {
			v.Interpret = func(r Response) (Status, string) {
				if r.Status == 401 || r.Status == 403 {
					return Unknown, why
				}
				return ByStatus(r)
			}
		}
		Register(v)
	}
	noChecks(map[string]string{
		"infobip-api-key":                "the base URL is per account",
		"eppo-sdk-key":                   "SDK keys are fetched by SDKs only; no documented account endpoint",
		"2factor-api-key-url":            "no read-only endpoint confirmed in the provider's documentation",
		"revenuecat-public-sdk-key":      "public by design; the check would only show the key is live",
		"branch-io-secret":               "needs the Branch key next to it (app settings endpoint)",
		"aftership-api-key":              "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"openpipe-api-key":               "no read-only endpoint confirmed in the provider's documentation",
		"deepsource-pat":                 "the API is GraphQL over POST",
		"chromatic-project-token":        "the index is GraphQL over POST",
		"smtp2go-api-key":                "the API is POST only",
		"thegraph-gateway-api-key":       "the gateway only answers GraphQL POST queries that spend fees",
		"chainstack-node-url":            "the node only answers JSON-RPC POST calls",
		"getblock-access-token-url":      "the endpoint only answers JSON-RPC POST calls",
		"cronitor-telemetry-url":         "a ping would write a run into the owner's monitor",
		"tbank-invest-api-token":         "the API only answers POST (gRPC or REST) calls",
		"yoomoney-oauth-token":           "account-info is a POST call",
		"appsflyer-dev-key":              "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"adjust-api-token":               "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"singular-api-key":               "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"airbridge-api-token":            "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"rudderstack-access-token":       "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"braze-rest-api-key":             "the REST host is per cluster",
		"clevertap-passcode":             "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"moengage-data-api-key":          "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"pushwoosh-api-token":            "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"smartlook-api-token":            "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"vwo-api-token":                  "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"eppo-api-key":                   "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"exotel-api-token":               "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"gupshup-api-key":                "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"mappls-api-key":                 "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"jpush-master-secret":            "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"rongcloud-app-secret":           "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"netease-yunxin-app-secret":      "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"qiniu-secret-key":               "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"upyun-operator-password":        "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"bigcommerce-access-token":       "needs the store hash",
		"magento-integration-token":      "the store host is per installation",
		"sendcloud-secret-key":           "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"gorgias-api-key":                "needs the account domain and email",
		"yotpo-api-secret":               "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"cloudpayments-api-secret":       "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"authorize-net-transaction-key":  "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"sumsub-app-token":               "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"veriff-shared-secret":           "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"dadata-secret-key":              "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"selectel-static-token":          "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"timeweb-cloud-api-token":        "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"smsru-api-id":                   "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"smsc-api-key":                   "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"smsaero-api-key":                "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"unisender-api-key":              "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"okx-api-secret":                 "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"bybit-api-secret":               "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"gateio-api-secret":              "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"htx-api-secret":                 "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"mexc-api-secret":                "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"alphavantage-api-key":           "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"eodhd-api-token":                "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"portkey-api-key":                "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"arize-api-key":                  "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"traceloop-api-key":              "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"lunary-private-key":             "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"agentops-api-key":               "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"keywordsai-api-key":             "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"openmeter-api-token":            "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"unstructured-api-key":           "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"serper-api-key":                 "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"browserless-api-token":          "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"ideogram-api-key":               "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"playht-secret-key":              "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"hyperbolic-api-key":             "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"typesense-api-key":              "the host is per cluster",
		"meilisearch-master-key":         "the host is per instance",
		"lancedb-cloud-api-key":          "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"squadcast-refresh-token":        "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"lambdatest-access-key":          "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"akeyless-access-key":            "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"spacelift-api-key-secret":       "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"env0-api-key-secret":            "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"descope-management-key":         "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"frontegg-api-key":               "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"fusionauth-api-key":             "self-hosted: the host is per installation",
		"strapi-api-token":               "self-hosted: the host is per installation",
		"directus-static-token":          "self-hosted: the host is per installation",
		"prismic-access-token":           "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"activecampaign-api-key":         "needs the account URL",
		"livechat-personal-access-token": "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"snov-client-secret":             "no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"jwplayer-api-secret":            "needs the property (site) ID",
		"opentok-api-secret":             "needs the API key to sign a JWT",
	})
}
