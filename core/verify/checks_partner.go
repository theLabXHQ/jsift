package verify

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Checks for core/detect/providers_partner.go. Each is the provider's documented read
// call or token exchange; companions arrive in the pair as in
// checks_identity.go, and a rejection that a wrong companion could explain
// reads as unknown.

var b2Simple = []simpleCheck{
	{"gc-notify-api-key", "gcnotify", "https://api.notification.canada.ca/v2/notifications", []string{"Authorization", "ApiKey-v1 {secret}"}},
	{"moonpay-secret-key", "moonpay", "https://api.moonpay.com/v1/transactions", []string{"Authorization", "Api-Key {secret}", "Accept", "application/json"}},
	{"mailtrap-api-token", "mailtrap", "https://mailtrap.io/api/accounts", []string{"Api-Token", "{secret}", "Accept", "application/json"}},
	{"improvmx-api-key", "improvmx", "https://api.improvmx.com/v3/account", []string{"Authorization", "Basic {b64:api:{secret}}"}},
	{"appveyor-api-token", "appveyor", "https://ci.appveyor.com/api/roles", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"quip-access-token", "quip", "https://platform.quip.com/1/users/current", []string{"Authorization", "Bearer {secret}"}},
	{"lago-api-key", "lago", "https://api.getlago.com/api/v1/customers?per_page=1", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	// companions: the shopId (Basic user) and the Foundry stack's host label
	{"yookassa-secret-key", "yookassa", "https://api.yookassa.ru/v3/me", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"palantir-foundry-token", "palantir", "https://{pair}.palantirfoundry.com/api/v2/admin/users/getCurrent", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
}

// region- or kind-dependent: a 401 may be a key of another region or of
// another kind (a storage zone password), not a dead key.
var b2Ambiguous = map[string]simpleCheck{
	"bunny-api-key":   {"bunny-api-key", "bunny", "https://api.bunny.net/storagezone", []string{"AccessKey", "{secret}", "Accept", "application/json"}},
	"dbt-cloud-token": {"dbt-cloud-token", "dbtcloud", "https://cloud.getdbt.com/api/v3/accounts/", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
}

var b2AmbiguousWhy = map[string]string{
	"bunny-api-key":   "rejected: not the account API key (a storage zone password is checked on its zone's storage host)",
	"dbt-cloud-token": "rejected on cloud.getdbt.com: the account may be on another region or a single-tenant host",
}

func init() {
	for _, c := range b2Simple {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			Register(v)
		}
	}
	for id, c := range b2Ambiguous {
		if _, has := registry[id]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			why := b2AmbiguousWhy[id]
			v.Control = true
			v.Interpret = func(r Response) (Status, string) {
				if r.Status == 401 || r.Status == 403 {
					return Unknown, why
				}
				return ByStatus(r)
			}
			Register(v)
		}
	}

	// LeanIX: the API token is exchanged for a bearer token on the
	// workspace's host (Basic apitoken:TOKEN).
	lx := postCheck{simpleCheck{"leanix-api-token", "leanix", "https://{pair}.leanix.net/services/mtm/v1/oauth2/token",
		[]string{"Content-Type", formCT, "Authorization", "Basic {b64:apitoken:{secret}}"}}, "grant_type=client_credentials"}
	if _, has := registry[lx.detector]; !has {
		if v := lx.verifierWith("POST", lx.body); v != nil {
			v.Control = true
			Register(v)
		}
	}

	Register(
		// Turnstile: siteverify with a made-up response. A valid secret
		// gets invalid-input-response; an unknown one invalid-input-secret.
		&Verifier{
			Detector: "cloudflare-turnstile-secret-key", Provider: "turnstile",
			Endpoint: Endpoint{Method: "POST", Host: "challenges.cloudflare.com", Path: "/turnstile/v0/siteverify", ReadOnlyPost: true},
			Build: func(in Input) (Request, error) {
				return Request{Method: "POST", URL: "https://challenges.cloudflare.com/turnstile/v0/siteverify",
					Header: map[string]string{"Content-Type": "application/json"},
					Body:   `{"secret":"` + jsonEscape(in.Secret) + `","response":"jsift-verify-not-a-token"}`}, nil
			},
			Interpret: func(r Response) (Status, string) {
				switch {
				case bytes.Contains(r.Body, []byte("invalid-input-secret")):
					return Revoked, "invalid-input-secret"
				case bytes.Contains(r.Body, []byte("invalid-input-response")):
					return Live, "the secret was accepted (the made-up response was rejected)"
				}
				return Unknown, "HTTP " + itoa(r.Status)
			},
		},
		// WeChat: stable_token in normal mode (force_refresh false) returns
		// the current token without invalidating it; /cgi-bin/token would
		// replace the account's live token, so it is not used.
		&Verifier{
			Detector: "wechat-app-secret", Provider: "wechat",
			Endpoint: Endpoint{Method: "POST", Host: "api.weixin.qq.com", Path: "/cgi-bin/stable_token", ReadOnlyPost: true},
			Build: func(in Input) (Request, error) {
				p, err := pairOf(in, 1, "the AppID (wx…)")
				if err != nil {
					return Request{}, err
				}
				b, _ := json.Marshal(map[string]any{"grant_type": "client_credential", "appid": p[0], "secret": in.Secret, "force_refresh": false})
				return Request{Method: "POST", URL: "https://api.weixin.qq.com/cgi-bin/stable_token",
					Header: map[string]string{"Content-Type": "application/json"}, Body: string(b)}, nil
			},
			Interpret: func(r Response) (Status, string) {
				switch {
				case r.Status == 200 && bytes.Contains(r.Body, []byte(`"access_token"`)):
					return Live, ""
				case bytes.Contains(r.Body, []byte("40164")):
					return Unknown, "the call came from an IP not on the account's allowlist"
				case bytes.Contains(r.Body, []byte(`"errcode"`)):
					return Unknown, "rejected: the secret or the AppID found next to it is wrong"
				}
				return pairedStatus(r)
			},
		},
		// Cashfree: fetch a made-up order. 404 means the credentials were
		// accepted; 401 that the secret or the client ID is wrong.
		&Verifier{
			Detector: "cashfree-client-secret", Provider: "cashfree",
			Endpoint: Endpoint{Method: "GET", Host: "api.cashfree.com", Path: "/pg/orders/"},
			Build: func(in Input) (Request, error) {
				p, err := pairOf(in, 1, "the client (app) ID")
				if err != nil {
					return Request{}, err
				}
				if strings.HasPrefix(strings.ToUpper(p[0]), "TEST") {
					return Request{}, errSkip("a test (sandbox) client ID: production is the only host checked")
				}
				return Request{Method: "GET", URL: "https://api.cashfree.com/pg/orders/jsift-verify-0000000001",
					Header: map[string]string{"x-client-id": p[0], "x-client-secret": in.Secret, "x-api-version": "2025-01-01", "Accept": "application/json"}}, nil
			},
			Interpret: func(r Response) (Status, string) {
				if r.Status == 404 {
					return Live, "authenticated (the made-up order does not exist)"
				}
				return pairedStatus(r)
			},
		},
		// LogicMonitor: Bearer tokens only (LMv1 keys need the access ID
		// and a per-request HMAC).
		&Verifier{
			Detector: "logicmonitor-api-token", Provider: "logicmonitor", Control: true,
			Endpoint: Endpoint{Method: "GET", Host: "PAIR.logicmonitor.com", Path: "/santaba/rest/"},
			Build: func(in Input) (Request, error) {
				if !strings.HasPrefix(in.Secret, "lmb_") {
					return Request{}, errSkip("not a Bearer token: an LMv1 access key is checked with its access ID, which is not looked for")
				}
				p, err := pairOf(in, 1, "the portal (COMPANY.logicmonitor.com)")
				if err != nil {
					return Request{}, err
				}
				if !dnsLabel(p[0]) {
					return Request{}, errSkip("the portal name found next to the token is not a host label")
				}
				return Request{Method: "GET", URL: "https://" + p[0] + ".logicmonitor.com/santaba/rest/device/devices?size=1",
					Header: map[string]string{"Authorization": "Bearer " + in.Secret, "X-Version": "3", "Accept": "application/json"}}, nil
			},
			Interpret: pairedStatus,
		},
		// Huawei AppGallery Connect: client credentials.
		&Verifier{
			Detector: "huawei-agc-client-secret", Provider: "huaweiagc",
			Endpoint: Endpoint{Method: "POST", Host: "connect-api.cloud.huawei.com", Path: "/api/oauth2/v1/token", ReadOnlyPost: true},
			Build: func(in Input) (Request, error) {
				p, err := pairOf(in, 1, "the client ID")
				if err != nil {
					return Request{}, err
				}
				b, _ := json.Marshal(map[string]string{"grant_type": "client_credentials", "client_id": p[0], "client_secret": in.Secret})
				return Request{Method: "POST", URL: "https://connect-api.cloud.huawei.com/api/oauth2/v1/token",
					Header: map[string]string{"Content-Type": "application/json"}, Body: string(b)}, nil
			},
			Interpret: func(r Response) (Status, string) {
				if r.Status == 200 && bytes.Contains(r.Body, []byte(`"access_token"`)) {
					return Live, ""
				}
				if r.Status == 200 {
					return Unknown, "rejected: the secret or the client ID found next to it is wrong"
				}
				return pairedStatus(r)
			},
		},
		// Lacework: mint a short-lived API token (the documented way to
		// use a key).
		&Verifier{
			Detector: "lacework-api-secret", Provider: "lacework", Control: true,
			Endpoint: Endpoint{Method: "POST", Host: "PAIR.lacework.net", Path: "/api/v2/access/tokens", ReadOnlyPost: true},
			Build: func(in Input) (Request, error) {
				p, err := pairOf(in, 2, "the account (ACCOUNT.lacework.net) and keyId")
				if err != nil {
					return Request{}, err
				}
				if !dnsLabel(p[0]) {
					return Request{}, errSkip("the account found next to the secret is not a host label")
				}
				b, _ := json.Marshal(map[string]any{"keyId": p[1], "expiryTime": 3600})
				return Request{Method: "POST", URL: "https://" + p[0] + ".lacework.net/api/v2/access/tokens",
					Header: map[string]string{"Content-Type": "application/json", "X-LW-UAKS": in.Secret}, Body: string(b)}, nil
			},
			Interpret: func(r Response) (Status, string) {
				if r.Status == 201 {
					return Live, ""
				}
				return pairedStatus(r)
			},
		},
	)

	noChecks(map[string]string{
		"chief-tools-token":                     "Chief Tools documents no read-only endpoint common to its apps",
		"coveo-api-key":                         "every documented call needs the organization ID, which the key does not carry",
		"coveo-api-key-rotation-secret":         "the only use is rotating the key, which is a write",
		"meta-quest-app-access-token":           "no documented read-only call takes the app token alone",
		"yandex-smartcaptcha-server-key":        "validation needs a user's captcha token; no documented read call",
		"pydantic-logfire-token":                "write tokens, read tokens and gateway keys reach different APIs by region; no single documented check",
		"surrealdb-cloud-token":                 "the control-plane API host is not documented",
		"bifrost-virtual-key":                   "the gateway is self-hosted and only serves inference calls",
		"vercel-blob-read-write-token":          "no documented REST read call (SDK only)",
		"azure-iot-connection-string":           "the check would touch the target's own IoT hub",
		"azure-signalr-connection-string":       "the check would touch the target's own SignalR resource",
		"azure-web-pubsub-connection-string":    "the check would touch the target's own Web PubSub resource",
		"azure-communication-connection-string": "every call is signed per request and touches the target's resource",
		"azure-cognitive-key-legacy":            "the service and region of a legacy key are unknown; calls are metered",
		"cloudflare-tunnel-credentials":         "running a connector would take the tunnel's traffic",
		"aws-codeartifact-auth-token":           "short-lived, and the check needs the repository endpoint",
		"supabase-jwt-secret":                   "a signing key has no provider to ask",
		"jfrog-master-key":                      "an encryption key has no provider to ask",
		"iyzico-secret-key":                     "calls are HMAC-signed with the API key, which is not looked for",
		"highlevel-private-integration-token":   "every documented read needs a location ID",
		"signifyd-api-key":                      "no documented read-only endpoint",
		"surge-token":                           "no HTTP API is documented (CLI only)",
		"wso2-choreo-pat":                       "no HTTP API is documented (CLI only)",
		"fortitoken-cloud-client-secret":        "the login call needs the client ID and is not documented as read-only",
		"interswitch-client-secret":             "the token host is not confirmed in the provider's documentation",
		"momo-secret-key":                       "the only check is a signed query that needs a real order ID",
		"paymob-api-key":                        "the token call is not confirmed in the provider's documentation",
		"gemfury-token":                         "deploy and push tokens are scoped to repositories; no documented read call",
		"infor-ionapi-credentials":              "the token endpoint is the tenant's own and uses a password grant",
		"keycloak-token":                        "the issuer is the target's own Keycloak server",
		"fernet-key":                            "an encryption key has no provider to ask",
		"vapid-private-key":                     "a signing key has no provider to ask",
		"nextjs-server-actions-key":             "an encryption key has no provider to ask",
	})
}
