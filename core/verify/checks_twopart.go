package verify

import "strings"

// The two-part checks. Each of these detectors carried a reason
// that said the provider's call needs the ID, host, user name or second
// secret issued beside the value, so no check was written; the machinery
// for exactly that case was already here (see pair_table.go), and a
// rejection reads as unknown because it cannot tell a dead key from a
// wrong companion. The scanner finds the companion with the patterns of
// core/detect/pairs_twopart.go; without one the check is skipped and says so.
//
// Every endpoint was sent the detector's own example value with a made-up
// companion first and kept only because the provider answered; the ones
// whose answer did not depend on the credentials at all are in Never with
// what the probe found.
var k2PairChecks = []simpleCheck{
	{"africastalking-api-key", "africastalking", "https://api.africastalking.com/version1/user?username={pair}", []string{"apiKey", "{secret}", "Accept", "application/json"}},
	{"alegra-key", "alegra", "https://api.alegra.com/api/v1/users/self", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"alloy-api-secret", "alloy", "https://sandbox.alloy.co/v1/journeys", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"amplitude-secret-key", "amplitude", "https://amplitude.com/api/2/taxonomy/category", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"apifonica-api-token", "apifonica", "https://api.apifonica.com/v2/accounts/{pair}/balance", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"apptivo-key", "apptivo", "https://api.apptivo.com/app/dao/v6/contacts?a=getAllContacts&apiKey={secret}&accessKey={pair}", []string{}},
	{"atlassian-api-token", "atlassian", "https://api.atlassian.com/me", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"chargebee-api-key", "chargebee", "https://{pair}.chargebee.com/api/v2/subscriptions?limit=1", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"cloudelements-key", "cloudelements", "https://api.cloud-elements.com/elements/api-v2/hubs", []string{"Authorization", "User {secret}, Organization {pair}"}},
	{"cloudflare-global-api-key", "cloudflare", "https://api.cloudflare.com/client/v4/user", []string{"X-Auth-Email", "{pair}", "X-Auth-Key", "{secret}"}},
	{"dovico-key", "dovico", "https://api.dovico.com/Employees/?version=5", []string{"Authorization", `WRAP access_token="client={pair}&user_token={secret}"`}},
	{"dyte-api-key", "dyte", "https://api.dyte.io/v2/meetings", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"fastspring-api-password", "fastspring", "https://api.fastspring.com/accounts?limit=1", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"judgeme-private-token", "judgeme", "https://judge.me/api/v1/reviews?api_token={secret}&shop_domain={pair}", []string{}},
	{"kaleyra-api-key", "kaleyra", "https://api.kaleyra.io/v1/{pair}/messages?limit=1", []string{"api-key", "{secret}"}},
	{"kontent-ai-api-key", "kontentai", "https://manage.kontent.ai/v2/projects/{pair}/items", []string{"Authorization", "Bearer {secret}"}},
	{"mywot-api-key", "mywot", "https://scorecard.api.mywot.com/v3/targets?t=example.com", []string{"x-user-id", "{pair}", "x-api-key", "{secret}"}},
	{"nutritionix-key", "nutritionix", "https://trackapi.nutritionix.com/v2/search/instant?query=apple", []string{"x-app-id", "{pair}", "x-app-key", "{secret}"}},
	{"nuvemshop-access-token", "nuvemshop", "https://api.tiendanube.com/v1/{pair}/store", []string{"Authentication", "bearer {secret}"}},
	{"openpay-private-key", "openpay", "https://sandbox-api.openpay.mx/v1/{pair}/customers", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"planetscale-token", "planetscale", "https://api.planetscale.com/v1/organizations", []string{"Authorization", "{pair}:{secret}"}},
	{"rev-api-key", "rev", "https://api.rev.com/api/v1/orders", []string{"Authorization", "Rev user_key={secret}, client_key={pair}"}},
	{"sardine-client-secret", "sardine", "https://api.sardine.ai/v1/customers", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"saucelabs-access-key", "saucelabs", "https://api.us-west-1.saucelabs.com/team-management/v1/users/", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"scanii-api-key", "scanii", "https://api-us1.scanii.com/v2.1/account.json", []string{"Authorization", "Basic {b64:{secret}:{pair}}"}},
	{"skybiometry-key", "skybiometry", "https://api.skybiometry.com/fc/account/users?api_key={secret}&api_secret={pair}", []string{}},
	{"stytch-secret", "stytch", "https://api.stytch.com/v1/sessions/jwks/{pair}", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"sumologic-access-token", "sumologic", "https://api.sumologic.com/api/v1/users?limit=1", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"testingbot-key", "testingbot", "https://api.testingbot.com/v1/user", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"thinkific-key", "thinkific", "https://api.thinkific.com/api/public/v1/users", []string{"X-Auth-API-Key", "{secret}", "X-Auth-Subdomain", "{pair}"}},
	{"privy-app-secret", "privy", "https://auth.privy.io/api/v1/apps/{pair}", []string{"Authorization", "Basic {b64:{pair}:{secret}}", "privy-app-id", "{pair}"}},
}

// k2PairPostChecks: pair checks where the provider's only documented
// read is a POST - a client-credentials token exchange, or a listing call
// that takes its arguments in the body. A token exchange mints a token for
// the credential's own account and writes nothing.
var k2PairPostChecks = []postCheck{
	{simpleCheck{"anypointoauth2-key", "anypoint", "https://anypoint.mulesoft.com/accounts/api/v2/oauth2/token", []string{"Content-Type", "application/json"}}, `{"grant_type":"client_credentials","client_id":"{pair}","client_secret":"{secret}"}`},
	{simpleCheck{"autodesk-key", "autodesk", "https://developer.api.autodesk.com/authentication/v2/token", []string{"Authorization", "Basic {b64:{secret}:{pair}}", "Content-Type", "application/x-www-form-urlencoded"}}, "grant_type=client_credentials&scope=data:read"},
	{simpleCheck{"docker-hub-token", "dockerhub", "https://hub.docker.com/v2/users/login", []string{"Content-Type", "application/json"}}, `{"username":"{pair}","password":"{secret}"}`},
	{simpleCheck{"dwolla-key", "dwolla", "https://api.dwolla.com/token", []string{"Authorization", "Basic {b64:{secret}:{pair}}", "Content-Type", "application/x-www-form-urlencoded"}}, "grant_type=client_credentials"},
	{simpleCheck{"infura-api-key-secret", "infura", "https://mainnet.infura.io/v3/{pair}", []string{"Authorization", "Basic {b64::{secret}}", "Content-Type", "application/json"}}, `{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}`},
	{simpleCheck{"intra42-secret", "intra42", "https://api.intra.42.fr/oauth/token", []string{"Content-Type", "application/x-www-form-urlencoded"}}, "grant_type=client_credentials&client_id={pair}&client_secret={secret}"},
	{simpleCheck{"jumio-client-secret", "jumio", "https://auth.amer-1.jumio.ai/oauth2/token", []string{"Authorization", "Basic {b64:{pair}:{secret}}", "Content-Type", "application/x-www-form-urlencoded"}}, "grant_type=client_credentials"},
	{simpleCheck{"kairos-app-key", "kairos", "https://api.kairos.com/gallery/list_all", []string{"app_id", "{pair}", "app_key", "{secret}", "Content-Type", "application/json"}}, `{}`},
	{simpleCheck{"larksuiteapikey-key", "larksuite", "https://open.larksuite.com/open-apis/auth/v3/tenant_access_token/internal", []string{"Content-Type", "application/json"}}, `{"app_id":"{pair}","app_secret":"{secret}"}`},
	{simpleCheck{"mongodb-atlas-sa", "mongodbatlas", "https://cloud.mongodb.com/api/oauth/token", []string{"Authorization", "Basic {b64:{pair}:{secret}}", "Content-Type", "application/x-www-form-urlencoded", "Accept", "application/json"}}, "grant_type=client_credentials"},
	{simpleCheck{"neutrinoapi-key", "neutrinoapi", "https://neutrinoapi.net/ip-info", []string{"Content-Type", "application/x-www-form-urlencoded"}}, "user-id={pair}&api-key={secret}&ip=1.1.1.1"},
	{simpleCheck{"paypal-oauth-secret", "paypal", "https://api-m.paypal.com/v1/oauth2/token", []string{"Authorization", "Basic {b64:{pair}:{secret}}", "Content-Type", "application/x-www-form-urlencoded"}}, "grant_type=client_credentials"},
	{simpleCheck{"ringcentral-key", "ringcentral", "https://platform.ringcentral.com/restapi/oauth/token", []string{"Authorization", "Basic {b64:{pair}:{secret}}", "Content-Type", "application/x-www-form-urlencoded"}}, "grant_type=client_credentials"},
	{simpleCheck{"roaring-client-key", "roaring", "https://api.roaring.io/token", []string{"Authorization", "Basic {b64:{secret}:{pair}}", "Content-Type", "application/x-www-form-urlencoded"}}, "grant_type=client_credentials"},
	{simpleCheck{"shufti-secret-key", "shufti", "https://api.shuftipro.com/status", []string{"Authorization", "Basic {b64:{pair}:{secret}}", "Content-Type", "application/json"}}, `{"reference":"jsift-verifier-check"}`},
	{simpleCheck{"zoominfo-client-secret", "zoominfo", "https://api.zoominfo.com/authenticate", []string{"Content-Type", "application/json"}}, `{"username":"{pair}","password":"{secret}"}`},
}

// k2SingleChecks: providers that take the value on its own, with no
// companion value.
var k2SingleChecks = []simpleCheck{
	{"bitbucket-token", "bitbucket", "https://api.bitbucket.org/2.0/user", []string{"Authorization", "Bearer {secret}"}},
	{"bridge-api-server-token", "bridge", "https://api.bridge.xyz/v0/customers?limit=1", []string{"Api-Key", "{secret}"}},
	{"trulioo-api-key", "trulioo", "https://api.globaldatacompany.com/configuration/v1/testentities/Identity%20Verification/US", []string{"x-trulioo-api-key", "{secret}"}},
}

// k2Body: providers here that answer 200 and put the verdict in
// the body. Only the phrase makes it a rejection.
var k2Body = map[string]string{
	"apptivo-key":         "wrong",
	"larksuiteapikey-key": "not exists",
}

func init() {
	// probed with the detector's own example value and a made-up companion,
	// and rejected for the reason given rather than on the credentials
	probedNoChecks(map[string]string{
		"activecampaign-api-key":   "the API lives on the account's own host, and a made-up account answers a bare 404, so no check could be confirmed",
		"bigcommerce-access-token": "the store hash goes in the path and a made-up one answers a generic 404 before the token is read",
		"kanbantool-api-token":     "the account host answers a web page, whatever the token is",
		"salesmate-session-token":  "the account host answers route-not-found, so a made-up account cannot confirm the check",
		"sinchmessage-key":         "the project ID goes in the path and a made-up one answers 404 before the key is read",
		"nethunt-api-key":          "the documented path answers an empty 404",
		"glean-api-token":          "the API host is the customer's own Glean instance",
		"upstash-vector-token":     "the REST host is per index; a made-up one does not resolve, so no check could be confirmed",
		"aylien-key":               "the API host no longer resolves",
		"rownd-key":                "the provider's API host does not answer: its edge reports no origin",
		"easyinsight-key":          "the documented path answers 500 whatever the key is",
		"customerio-key":           "no documented read-only call takes the track API key",
		"okendo-api-key":           "the documented path answers 200 to an unauthenticated caller, so a rejection says nothing",
		"juspay-api-key":           "the production API answers 405 to the documented read; only the sandbox host answers",
		"ramp-api-secret":          "the token endpoint sits behind a challenge that answers whatever the key is",
		"flightstats-key":          "the answer names the application ID, not the key, so a rejection says nothing about the key",
		"websitepulse-key":         "the text server accepted no documented read-only method name",
		"gocanvas-api-key":         "the documented call answers permission-denied whatever the credentials are",
		"plaid-secret-key":         "the documented path answers without a key",
	})
	reg := func(c simpleCheck, v *Verifier) {
		if v == nil {
			return
		}
		v.Control = true
		if phrase, ok := k2Body[c.detector]; ok {
			base := v.Interpret
			v.Interpret = func(r Response) (Status, string) {
				if r.Status == 200 && strings.Contains(strings.ToLower(string(r.Body)), phrase) {
					return Unknown, "rejected: the key or the value found next to it is wrong"
				}
				return base(r)
			}
		}
		Register(v)
	}
	for _, c := range k2PairChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		reg(c, c.verifier())
	}
	for _, c := range k2PairPostChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		reg(c.simpleCheck, c.verifierWith("POST", c.body))
	}
	for _, c := range k2SingleChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		reg(c, c.verifier())
	}
}
