package verify

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// Checks for the detectors of core/detect/providers_prefixed.go and providers_named.go: one
// read-only request each, on the provider's own host, as its documentation
// shows.

var c3Checks = []simpleCheck{
	// returns the key's name, team, type, scopes and spend
	{"fish-audio-api-key", "fishaudio", "https://api.fish.audio/apikey/self", []string{"Authorization", "Bearer {secret}"}},
	{"instatus-api-key", "instatus", "https://api.instatus.com/v2/pages?per_page=1", []string{"Authorization", "Bearer {secret}"}},
	// the documented key check: active, tokenType, subjectType, scopes
	{"lightfield-api-key", "lightfield", "https://api.lightfield.app/v1/auth/validate", []string{"Authorization", "Bearer {secret}", "Lightfield-Version", "2026-03-01"}},
	// free: does not count toward the monthly quota; returns account_email
	{"serpapi-api-key", "serpapi", "https://serpapi.com/account.json?api_key={secret}", []string{}},
	{"comet-api-key", "comet", "https://www.comet.com/api/rest/v2/workspaces", []string{"Authorization", "{secret}"}},
	{"murf-api-key", "murf", "https://api.murf.ai/v1/speech/voices?model=gen3", []string{"api-key", "{secret}"}},
	{"tavus-api-key", "tavus", "https://tavusapi.com/v2/replicas?limit=1", []string{"x-api-key", "{secret}"}},
	{"socket-dev-api-token", "socketdev", "https://api.socket.dev/v0/quota", []string{"Authorization", "Bearer {secret}"}},
	{"yandex-dictionary-api-key", "yandexdictionary", "https://dictionary.yandex.net/api/v1/dicservice.json/getLangs?key={secret}", []string{}},
	// Basic application_id:secret on the user's own record
	{"planning-center-pat-secret", "planningcenter", "https://api.planningcenteronline.com/people/v2/me", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	// key info: plan and usage; does not spend credits
	{"coinmarketcap-api-key", "coinmarketcap", "https://pro-api.coinmarketcap.com/v1/key/info", []string{"X-CMC_PRO_API_KEY", "{secret}", "Accept", "application/json"}},
	{"fullhunt-api-key", "fullhunt", "https://fullhunt.io/api/v1/auth/status", []string{"X-API-KEY", "{secret}"}},
	{"onyphe-api-key", "onyphe", "https://www.onyphe.io/api/v2/user", []string{"Authorization", "bearer {secret}", "Content-Type", "application/json"}},
	{"malshare-api-key", "malshare", "https://malshare.com/api.php?api_key={secret}&action=getlimit", []string{}},
}

// spend one request of the key's quota
var c3Metered = []simpleCheck{
	{"giphy-api-key", "giphy", "https://api.giphy.com/v1/gifs/trending?api_key={secret}&limit=1", []string{}},
	{"brapi-token", "brapi", "https://brapi.dev/api/v2/stocks/quote?symbols=WEGE3", []string{"Authorization", "Bearer {secret}"}},
}

// c3Interpret: answers to a bad key that are not a plain 401.
var c3Interpret = map[string]func(Response) (Status, string){
	// "403 Invalid or expired token"
	"murf-api-key": func(r Response) (Status, string) {
		if r.Status == 403 {
			return Revoked, "HTTP 403: invalid or expired key"
		}
		return ByStatus(r)
	},
	// ERR_KEY_INVALID (code 401, sent with HTTP 403) and ERR_KEY_BLOCKED (402)
	"yandex-dictionary-api-key": func(r Response) (Status, string) {
		if r.Status == 402 {
			return Revoked, "key blocked"
		}
		if r.Status == 403 && bytes.Contains(r.Body, []byte(`"code":401`)) {
			return Revoked, "key invalid"
		}
		return ByStatus(r)
	},
	// {"status":"nok","error":N,...}
	"onyphe-api-key": func(r Response) (Status, string) {
		if (r.Status == 400 || r.Status == 401 || r.Status == 403) && bytes.Contains(r.Body, []byte(`"status":"nok"`)) {
			return Revoked, "HTTP " + strconv.Itoa(r.Status) + ": key not accepted"
		}
		return ByStatus(r)
	},
	"malshare-api-key": rejectedBy(400, "does not exist", "HTTP 400: no user with that key"),
}

func init() {
	for _, c := range c3Checks {
		if _, has := registry[c.detector]; has {
			continue
		}
		v := c.verifier()
		if v == nil {
			continue
		}
		v.Control = true
		if f := c3Interpret[c.detector]; f != nil {
			v.Interpret = f
		}
		Register(v)
	}
	for _, c := range c3Metered {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			v.OptIn, v.OptInClass = true, "metered"
			v.OptInReason = "each check spends one request of the key's quota; jsift --verify runs it"
			Register(v)
		}
	}
	if _, has := registry["kie-ai-api-key"]; !has {
		if v := (simpleCheck{"kie-ai-api-key", "kieai", "https://api.kie.ai/api/v1/chat/credit", []string{"Authorization", "Bearer {secret}"}}).verifier(); v != nil {
			v.Control = true
			// the HTTP status is 200 for errors too: the body's code says
			v.Interpret = func(r Response) (Status, string) {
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
				switch *resp.Code {
				case 200:
					return Live, "credits readable"
				case 401, 403:
					return Revoked, "code " + strconv.Itoa(*resp.Code) + ": " + resp.Msg
				}
				return Unknown, "code " + strconv.Itoa(*resp.Code) + ": " + resp.Msg
			}
			Register(v)
		}
	}
	noChecks(map[string]string{
		"yandex-legacy-api-key":          "the legacy Translate v1.5 and Predictor APIs no longer answer key checks",
		"amazon-lwa-client-id":           "a public client ID: nothing to check without the client secret",
		"coinranking-api-key":            "no account endpoint; every call spends quota",
		"adobe-ims-token":                "read the token's type, client_id, created_at and expires_in claims; IMS has no documented read-only introspection for third parties",
		"mojoauth-api-key":               "no read-only endpoint documented",
		"duplocloud-api-token":           "the API host is the customer's own portal",
		"remita-api-key":                 "the provider's documentation could not be reached",
		"payhere-merchant-secret":        "a checkout hash secret; the retrieval API needs the app ID too",
		"qq-bot-app-secret":              "the token exchange needs the AppID next to the secret",
		"apiclub-api-key":                "every documented endpoint is a paid lookup",
		"fieldguide-api-token":           "the API host is not confirmed in the provider's documentation",
		"lightspeed-xseries-token":       "the API host carries the retailer's domain prefix",
		"limbar-api-token":               "no read-only endpoint documented",
		"localstack-auth-token":          "no public endpoint checks a token; it is validated when the emulator starts",
		"proctorio-api-key":              "the API host depends on the institution's region",
		"shopee-partner-key":             "calls are HMAC-signed with the partner ID and a shop's access token",
		"sindri-api-key":                 "no read-only endpoint confirmed in the provider's documentation",
		"starlink-client-secret":         "the token exchange needs the client ID and is not confirmed in public docs",
		"wiseflow-api-key":               "the API base depends on the institution's region",
		"zenhub-api-key":                 "the legacy API needs a repository ID; the GraphQL check is a POST",
		"gemstash-api-key":               "the host is the company's own Gemstash server",
		"aiproxy-partial-key":            "half of a split key: AIProxy also requires a device check",
		"birdeye-api-key":                "no read-only endpoint confirmed in the provider's documentation",
		"clipdrop-api-key":               "every endpoint is a paid image operation",
		"cloudera-model-api-key":         "the host is the customer's own workspace",
		"hume-api-key":                   "no read-only endpoint confirmed in the provider's documentation",
		"logflare-access-token":          "the documented read returns every source's ingest token",
		"modelscope-access-token":        "no read-only endpoint that requires the token is documented",
		"zegocloud-server-secret":        "a signing secret: it mints tokens offline",
		"brightcove-client-secret":       "the token grant needs the client ID next to the secret",
		"carto-api-access-token":         "the API host depends on the account's region",
		"appsignal-api-token":            "the token check endpoint is not confirmed in the provider's documentation",
		"crowdsec-bouncer-key":           "the host is the target's own CrowdSec local API",
		"odoo-api-key":                   "the host and database are the company's own Odoo",
		"nessus-linking-key":             "linking a scanner would change the target's Tenable setup",
		"neoload-api-token":              "the API host may be the customer's own NeoLoad Web",
		"moneywave-api-secret":           "the token exchange needs the API key next to the secret",
		"xray-cloud-client-secret":       "the authenticate call needs the client ID next to the secret",
		"yahoo-oauth-client-secret":      "the token exchange needs the client ID and a user's code or refresh token",
		"ninzasms-api-key":               "no read-only endpoint documented",
		"polyapi-api-key":                "the API host depends on the tenant's instance",
		"obsidian-local-rest-api-key":    "the host is the user's own machine",
		"openclaw-gateway-token":         "the gateway is the owner's own host",
		"foodsafetykorea-api-key":        "every call spends quota; low value",
		"aes-cipher-key":                 "a cipher key has no provider to ask",
		"apify-proxy-password":           "the check would route traffic through the proxy",
		"langsmith-scim-token":           "the SCIM base URL depends on the organization",
		"langsmith-license-key":          "validated by the self-hosted deployment at start-up",
		"google-gemini-session-cookie":   "using a session cookie would act as the account's user",
		"1forge-api-key":                 "every call spends quota",
		"adoptapet-api-key":              "every call spends quota",
		"amdoren-api-key":                "every call spends quota",
		"api2convert-api-key":            "no read-only endpoint confirmed in the provider's documentation",
		"bhagavadgita-api-key":           "low value; every call spends quota",
		"api-bible-key":                  "every call spends quota",
		"binaryedge-api-key":             "every call spends query credits",
		"bing-maps-api-key":              "every call is a billable transaction",
		"blockchain-com-api-key":         "no endpoint tells a valid key apart",
		"bravenewcoin-api-key":           "every call spends quota",
		"c99-api-key":                    "every call spends quota",
		"projectdiscovery-api-key":       "no read-only identity endpoint confirmed in the provider's documentation",
		"charity-api-key":                "every call spends quota",
		"codestats-api-key":              "the only authenticated call posts a pulse",
		"cooperhewitt-access-token":      "low value; every call spends quota",
		"ddownload-api-key":              "the key goes in the URL of a third-party file host",
		"dribbble-access-token":          "low value",
		"europeana-api-key":              "every call spends quota",
		"festivo-api-key":                "every call spends quota",
		"flowdash-api-key":               "no read-only endpoint confirmed in the provider's documentation",
		"fontawesome-package-token":      "the check is an npm registry install request",
		"gofile-api-token":               "no read-only identity endpoint confirmed in the provider's documentation",
		"gorest-access-token":            "the public API answers without a token",
		"harvardart-api-key":             "every call spends quota",
		"hirak-rates-api-key":            "every call spends quota",
		"intelx-api-key":                 "the API host depends on the plan (free or paid)",
		"intigriti-api-token":            "company and researcher tokens use different API hosts",
		"ip2whois-api-key":               "every call spends quota",
		"ipdata-api-key":                 "every call spends quota",
		"iucn-api-token":                 "every call spends quota",
		"jsonbin-master-key":             "no read-only identity endpoint confirmed in the provider's documentation",
		"loqate-api-key":                 "every call spends credit",
		"mailboxvalidator-api-key":       "every call spends credit",
		"abusech-auth-key":               "the public APIs answer without a key",
		"myanimelist-client-credentials": "a client ID is public; a secret needs a user's code",
		"networksdb-api-key":             "every call spends quota",
		"notolytix-api-key":              "no documentation found",
		"nownodes-api-key":               "every call spends quota",
		"opengraphr-api-key":             "every call spends quota",
		"orbintelligence-api-key":        "every call spends quota",
		"pagecdn-api-key":                "no read-only endpoint confirmed in the provider's documentation",
		"petfinder-client-secret":        "the token grant needs the client ID next to the secret",
		"prexview-api-key":               "every call renders a document",
		"proxykingdom-api-key":           "every call spends quota",
		"rijksmuseum-api-key":            "every call spends quota",
		"savepage-api-key":               "every call renders a page",
		"scrapingdog-api-key":            "every call spends credits",
		"supportivekoala-api-key":        "every call renders an image",
		"taiga-auth-token":               "the host may be the company's own Taiga",
		"thecatapi-api-key":              "low value",
		"thedogapi-api-key":              "low value",
		"tinypng-api-key":                "every call spends compressions",
		"weglot-api-key":                 "no read-only endpoint confirmed in the provider's documentation",
		"wordcloud-api-key":              "every call spends quota",
		"wordnik-api-key":                "every call spends quota",
		"zoomeye-api-key":                "the user-info call is a POST",
		"sportybet-token":                "using a session token would act as the account's user",
		"shoppable-api-token":            "no public documentation",
	})
}
