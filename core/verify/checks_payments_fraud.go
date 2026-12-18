package verify

import "bytes"

// Checks for the detectors of core/detect/providers_payments_fraud.go: one read-only GET
// each, on the provider's own host, as its documentation shows.

var e1Checks = []simpleCheck{
	{"tabby-secret-key", "tabby", "https://api.tabby.ai/api/v2/payments?limit=1", []string{"Authorization", "Bearer {secret}"}},
	{"portone-api-secret", "portone", "https://api.portone.io/payments", []string{"Authorization", "PortOne {secret}"}},
	{"kinsta-api-key", "kinsta", "https://api.kinsta.com/v2/validate", []string{"Authorization", "Bearer {secret}"}},
	{"surveymonkey-access-token", "surveymonkey", "https://api.surveymonkey.com/v3/users/me", []string{"Authorization", "Bearer {secret}"}},
	{"signnow-token", "signnow", "https://api.signnow.com/user", []string{"Authorization", "Bearer {secret}"}},
	{"whereby-api-key", "whereby", "https://api.whereby.dev/v1/meetings", []string{"Authorization", "Bearer {secret}"}},
	{"swaggerhub-api-key", "swaggerhub", "https://api.swaggerhub.com/user-management/v1/orgs", []string{"Authorization", "{secret}"}},
	{"basecamp-access-token", "basecamp", "https://launchpad.37signals.com/authorization.json", []string{"Authorization", "Bearer {secret}", "User-Agent", "jsift verify (security scan)"}},
	{"keycdn-api-key", "keycdn", "https://api.keycdn.com/zones.json", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"100ms-management-token", "100ms", "https://api.100ms.live/v2/rooms", []string{"Authorization", "Bearer {secret}"}},
	{"dropcontact-api-key", "dropcontact", "https://api.dropcontact.com/v1/account/credits", []string{"X-Access-Token", "{secret}"}},
	{"pika-api-key", "pika", "https://api.dev.pika.art/billing/balance", []string{"X-API-Key", "{secret}"}},
	{"synthesia-api-key", "synthesia", "https://api.synthesia.io/v2/videos", []string{"Authorization", "{secret}"}},
	{"stepfun-api-key", "stepfun", "https://api.stepfun.com/v1/models", []string{"Authorization", "Bearer {secret}"}},
	{"smile-io-api-key", "smileio", "https://api.smile.io/v1/customers", []string{"Authorization", "Bearer {secret}"}},
	{"attentive-api-key", "attentive", "https://api.attentivemobile.com/v1/me", []string{"Authorization", "Bearer {secret}"}},
	{"kochava-api-key", "kochava", "https://apps.api.kochava.com/apps?app_selector=true", []string{"Authentication-Key", "{secret}"}},
}

// e1Elsewhere: a rejection that may only mean the key belongs to another
// host, region or product of the provider.
var e1Elsewhere = map[string]string{
	"tabby-secret-key":          "rejected by api.tabby.ai: revoked, or a key of the Saudi site (api.tabby.sa)",
	"portone-api-secret":        "rejected by the V2 API: revoked, or a V1 (iamport) REST API secret",
	"surveymonkey-access-token": "rejected by api.surveymonkey.com: revoked, a token of the EU or Canada data center, or one without the users_read scope",
	"signnow-token":             "rejected by api.signnow.com: revoked, a sandbox token (api-eval.signnow.com), or a basic authorization token (it only works on the token endpoint)",
	"swaggerhub-api-key":        "rejected by api.swaggerhub.com: revoked, or a key of an on-premise SwaggerHub",
	"basecamp-access-token":     "rejected by Launchpad: revoked or expired (access tokens last two weeks), a DPoP-bound token, or an OAuth client secret",
	"stepfun-api-key":           "rejected by api.stepfun.com: revoked, or a key of the global site (api.stepfun.ai)",
	"smile-io-api-key":          "rejected by the customers endpoint: revoked, or a key without the customer:read scope",
	"synthesia-api-key":         "rejected by the v2 video API: revoked, or a key without the Legacy (v2) scope",
}

// e1Interpret: a bad key answered with something other than a 401.
var e1Interpret = map[string]func(Response) (Status, string){
	// a bad token gets 400 {"error":"invalid_token","code":1537}, and so
	// does a sandbox token on the production host: unknown, with the reason
	"signnow-token": func(r Response) (Status, string) {
		if r.Status == 400 && bytes.Contains(r.Body, []byte("invalid_token")) {
			return Unknown, "invalid_token: revoked or expired, or a sandbox token (api-eval.signnow.com)"
		}
		if r.Status == 401 || r.Status == 403 {
			return Unknown, e1Elsewhere["signnow-token"]
		}
		return ByStatus(r)
	},
	// 403 {"context":"User is not authenticated"}; other 403s are a
	// missing scope
	"synthesia-api-key": func(r Response) (Status, string) {
		if r.Status == 403 && bytes.Contains(r.Body, []byte("not authenticated")) {
			return Revoked, "HTTP 403: not authenticated"
		}
		if r.Status == 401 || r.Status == 403 {
			return Unknown, e1Elsewhere["synthesia-api-key"]
		}
		return ByStatus(r)
	},
	"kochava-api-key": func(r Response) (Status, string) {
		if r.Status == 403 {
			return Revoked, "HTTP 403"
		}
		return ByStatus(r)
	},
}

func init() {
	for _, c := range e1Checks {
		if _, has := registry[c.detector]; has {
			continue
		}
		v := c.verifier()
		if v == nil {
			continue
		}
		v.Control = true
		if f := e1Interpret[c.detector]; f != nil {
			v.Interpret = f
		} else if why, ok := e1Elsewhere[c.detector]; ok {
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
		"applitools-api-key":               "no documented read-only endpoint confirmed (the key-validation route is undocumented)",
		"tamara-api-token":                 "every read needs an order ID",
		"juspay-api-key":                   "needs the merchant ID (x-merchantid)",
		"2checkout-secret-key":             "requests are HMAC-signed with the merchant code",
		"robokassa-password":               "the passwords only sign payment requests and notifications",
		"seon-license-key":                 "every API call is a billed lookup (POST)",
		"socure-api-key":                   "the evaluation API is a billed POST",
		"arkose-private-key":               "the Verify API needs a session token from a solved challenge",
		"pantheon-machine-token":           "the token exchange is a POST that opens a session",
		"forminit-api-token":               "needs a form ID",
		"formspree-api-key":                "needs the form hashid; deploy keys only POST",
		"rocketchat-personal-access-token": "needs the user ID and the workspace host",
		"100ms-app-secret":                 "needs the access key to sign a management token",
		"appdynamics-api-client-secret":    "needs the client name, account and controller host",
		"testrail-api-key":                 "needs the user's email and the instance host",
		"filestack-app-secret":             "no endpoint checks the secret alone (it only signs policies)",
		"transloadit-auth-secret":          "needs the auth key to sign a request",
		"baichuan-api-key":                 "no read-only endpoint confirmed in the provider's documentation; chat calls are billed",
		"stamped-private-key":              "needs the public key and the store hash",
		"loox-api-key":                     "needs the public store ID",
		"okendo-api-key":                   "needs the Okendo user ID",
		"postscript-api-key":               "no read-only endpoint confirmed in the provider's documentation",
		"gelato-api-key":                   "no read-only endpoint confirmed in the provider's documentation",
		"upyun-form-api-secret":            "the secret only signs upload policies (a check would be a write)",
		"ksyun-secret-access-key":          "requests are signed with the AccessKey ID",
		"ucloud-private-key":               "requests are signed with the PublicKey",
		"getui-master-secret":              "needs the AppID and AppKey; the auth call is a POST",
		"umeng-master-secret":              "needs the Appkey; the API is signed POST only",
		"easemob-client-secret":            "needs the client ID, org and app names; the token call is a POST",
		"termii-api-key":                   "the base URL is per account",
	})
}
