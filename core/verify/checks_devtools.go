package verify

import "strings"

// Checks for the detectors of core/detect/providers_devtools.go: one documented
// read-only GET each, on the provider's own host.

var d1Checks = []simpleCheck{
	// the key's own scope (organization, project, environment)
	{"permit-api-key", "permit", "https://api.permit.io/v2/api-key/scope", []string{"Authorization", "Bearer {secret}"}},
	// List Prompt Templates
	{"promptlayer-api-key", "promptlayer", "https://api.promptlayer.com/prompt-templates?page=1&per_page=1", []string{"X-API-KEY", "{secret}"}},
}

// d1SvixRegions: the region suffixes the Svix SDKs map to an API host.
var d1SvixRegions = []string{"us", "eu", "in", "ca", "au"}

func init() {
	for _, c := range d1Checks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			Register(v)
		}
	}
	if _, has := registry["svix-api-key"]; !has {
		Register(&Verifier{
			Detector: "svix-api-key", Provider: "svix",
			// List Applications on the token's regional host
			Endpoint: Endpoint{Method: "GET", Host: "api.PAIR.svix.com", Path: "/api/v1/app/"},
			Build: func(in Input) (Request, error) {
				i := strings.LastIndexByte(in.Secret, '.')
				if i < 0 {
					return Request{}, errSkip("no region suffix: the token's API host is not known")
				}
				region := in.Secret[i+1:]
				ok := false
				for _, r := range d1SvixRegions {
					ok = ok || r == region
				}
				if !ok {
					return Request{}, errSkip("unknown Svix region " + region)
				}
				return Request{Method: "GET", URL: "https://api." + region + ".svix.com/api/v1/app/?limit=1",
					Header: map[string]string{"Authorization": "Bearer " + in.Secret, "Accept": "application/json"}}, nil
			},
			Interpret: ByStatus,
			Control:   true,
		})
	}
	noChecks(map[string]string{
		"coralogix-api-key":          "the API host is per Coralogix domain (eu1, us1, ap1 and others) and the key does not name it",
		"depot-org-token":            "the API is Connect RPC; no documented read-only GET",
		"arcade-api-key":             "no read-only endpoint confirmed in the provider's documentation",
		"efi-pay-client-secret":      "the check needs the Client_Id and an OAuth token exchange (Pix also needs the account's certificate)",
		"coingecko-api-key":          "demo and Pro keys go to different hosts and each check spends a credit",
		"pimlico-rpc-url-api-key":    "the only check is a JSON-RPC call on a chain the key may not be enabled for",
		"vtex-app-token":             "needs the appKey and the store's account host",
		"transbank-api-key-secret":   "needs the commerce code and a transaction token; no read-only check",
		"hyperbrowser-api-key":       "no read-only endpoint confirmed in the provider's documentation",
		"featherless-api-key":        "no read-only endpoint confirmed in the provider's documentation",
		"conekta-private-key":        "no read-only check reviewed yet",
		"culqi-secret-key":           "no read-only check reviewed yet",
		"pagseguro-token":            "the token may belong to the legacy or the PagBank API; no single read-only check",
		"dlocal-secret-key":          "requests are signed with the X-Login and trans key pair",
		"kushki-private-merchant-id": "no read-only check reviewed yet",
		"iugu-api-token":             "no read-only check reviewed yet",
		"paytm-merchant-key":         "a signing key has no provider to ask",
		"phonepe-salt-key":           "a signing key has no provider to ask",
		"payu-merchant-salt":         "a signing salt has no provider to ask",
		"msg91-auth-key":             "no read-only check reviewed yet",
		"2c2p-secret-key":            "a signing key has no provider to ask",
		"billplz-api-key":            "no read-only check reviewed yet",
		"ipay88-merchant-key":        "a signing key has no provider to ask",
		"line-pay-channel-secret":    "a signing key that needs the channel ID",
		"backlog-api-key":            "the API host is the space's own (<space>.backlog.com / .jp)",
		"kintone-api-token":          "the API host is the customer's own (<sub>.cybozu.com / kintone.com)",
		"deepinfra-api-key":          "no read-only endpoint confirmed in the provider's documentation",
		"sambanova-api-key":          "no read-only endpoint confirmed in the provider's documentation",
		"nebius-api-key":             "no read-only endpoint confirmed in the provider's documentation",
		"dune-api-key":               "every documented call runs or reads a query and spends credits",
		"thirdweb-secret-key":        "no read-only endpoint confirmed in the provider's documentation",
	})
}
