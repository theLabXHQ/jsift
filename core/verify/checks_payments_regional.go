package verify

import "strings"

// Checks for the detectors of core/detect/providers_payments_regional.go: one read-only GET
// each, on the provider's own host, as its documentation shows.

var c4Checks = []simpleCheck{
	// Account API: the same answer for test and live keys
	{"omise-secret-key", "omise", "https://api.omise.co/account", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"circle-api-key", "circle", "https://api.circle.com/v1/w3s/wallets?pageSize=1", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"flagsmith-server-side-key", "flagsmith", "https://edge.api.flagsmith.com/api/v1/flags/", []string{"X-Environment-Key", "{secret}"}},
	{"steel-api-key", "steel", "https://api.steel.dev/v1/sessions", []string{"steel-api-key", "{secret}"}},
	{"chroma-cloud-api-key", "chroma", "https://api.trychroma.com/api/v2/auth/identity", []string{"x-chroma-token", "{secret}"}},
	{"chatwork-api-token", "chatwork", "https://api.chatwork.com/v2/me", []string{"X-ChatWorkToken", "{secret}"}},
	{"gcore-api-token", "gcore", "https://api.gcore.com/iam/clients/me", []string{"Authorization", "APIKey {secret}"}},
	{"growthbook-secret-key", "growthbook", "https://api.growthbook.io/api/v1/features?limit=1", []string{"Authorization", "Bearer {secret}"}},
	// address search: each check spends one request of the app's daily quota
	{"kakao-rest-api-key", "kakao", "https://dapi.kakao.com/v2/local/search/address.json?query=%EC%84%9C%EC%9A%B8", []string{"Authorization", "KakaoAK {secret}"}},
}

// c4Elsewhere: a rejection that may only mean the key belongs to another
// host (self-hosted, or another product of the provider).
var c4Elsewhere = map[string]string{
	"circle-api-key":            "rejected by the Wallets API: revoked, or a key of another Circle product (Mint, CPN)",
	"flagsmith-server-side-key": "rejected by Flagsmith's SaaS: revoked, or a key of a self-hosted Flagsmith",
	"growthbook-secret-key":     "rejected by GrowthBook Cloud: revoked, or a key of a self-hosted GrowthBook",
}

func init() {
	for _, c := range c4Checks {
		if _, has := registry[c.detector]; has {
			continue
		}
		v := c.verifier()
		if v == nil {
			continue
		}
		v.Control = true
		if why, ok := c4Elsewhere[c.detector]; ok {
			v.Interpret = func(r Response) (Status, string) {
				if r.Status == 401 || r.Status == 403 {
					return Unknown, why
				}
				return ByStatus(r)
			}
		}
		if c.detector == "kakao-rest-api-key" {
			v.OptIn, v.OptInClass = true, "metered"
			v.OptInReason = "each check spends one request of the Kakao app's daily quota"
		}
		Register(v)
	}
	if _, has := registry["blockfrost-project-id"]; !has {
		Register(&Verifier{
			Detector: "blockfrost-project-id", Provider: "blockfrost",
			// the network is the key's prefix: cardano-mainnet, -preprod, -preview
			Endpoint: Endpoint{Method: "GET", Host: "cardano-PAIR.blockfrost.io", Path: "/api/v0/blocks/latest"},
			Build: func(in Input) (Request, error) {
				var net string
				for _, n := range []string{"mainnet", "preprod", "preview"} {
					if strings.HasPrefix(in.Secret, n) {
						net = n
					}
				}
				if net == "" {
					return Request{}, errSkip("not a Cardano project ID")
				}
				return Request{Method: "GET", URL: "https://cardano-" + net + ".blockfrost.io/api/v0/blocks/latest",
					Header: map[string]string{"project_id": in.Secret}}, nil
			},
			// the API answers 403, not 401, to a missing or invalid
			// project_id; 402 is the daily request limit
			Interpret: func(r Response) (Status, string) {
				if r.Status == 403 {
					return Revoked, "HTTP 403: project ID not accepted"
				}
				return ByStatus(r)
			},
			Control: true,
		})
	}
	noChecks(map[string]string{
		"wompi-private-key":         "no read-only endpoint confirmed in the provider's documentation for the private key alone",
		"wompi-events-secret":       "a signing secret has no provider to ask",
		"wompi-integrity-secret":    "a signing secret has no provider to ask",
		"tosspayments-secret-key":   "no documented read-only check: every query needs an existing payment key or order ID",
		"turbopuffer-api-key":       "the API host is per region and no read-only listing endpoint is confirmed in the provider's documentation",
		"zep-api-key":               "no read-only endpoint confirmed in the provider's documentation",
		"zapier-mcp-connection-url": "the only check is an MCP session on the owner's server",
		"smithery-mcp-url-api-key":  "the only check is an MCP session on the hosted server",
	})
}
