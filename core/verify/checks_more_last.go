package verify

import "bytes"

// Providers whose own documentation offers a read-only call, probed the
// same way as checks_more_get.go with a syntactically valid made-up key,
// plus a reason for each detector that has no check. Most of those reasons are structural - the
// call needs a second value issued beside the key, or a host that only the
// account knows - and the rest is what the probe showed.

var j3Checks = []simpleCheck{
	{"thousandeyes-key", "thousandeyes", "https://api.thousandeyes.com/v7/account-groups", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"ethplorer-key", "ethplorer", "https://api.ethplorer.io/getTokenInfo/0xdac17f958d2ee523a2206206994597c13d831ec7?apiKey={secret}", []string{}},
	{"customerio-app-api-key", "customerio", "https://api.customer.io/v1/segments", []string{"Authorization", "Bearer {secret}"}},
	{"nightfall-api-key", "nightfall", "https://api.nightfall.ai/v3/detection-rules", []string{"Authorization", "Bearer {secret}"}},
	{"composio-org-api-key", "composio", "https://backend.composio.dev/api/v3/toolkits", []string{"x-api-key", "{secret}"}},
	{"composio-project-api-key", "composio", "https://backend.composio.dev/api/v3/toolkits", []string{"x-api-key", "{secret}"}},
	{"refiner-api-key", "refiner", "https://api.refiner.io/v1/segments", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"speechtext-ai-api-key", "speechtextai", "https://api.speechtext.ai/results?key={secret}&task=00000000", []string{}},
	{"bombbomb-api-key", "bombbomb", "https://api.bombbomb.com/v2/videos?api_key={secret}", []string{}},
}

var j3Posts = []postCheck{
	{simpleCheck{"lessannoyingcrm-api-key", "lessannoyingcrm", "https://api.lessannoyingcrm.com/v2/", []string{"Content-Type", "application/json", "Authorization", "{secret}"}}, `{"Function":"GetUser","Parameters":{}}`},
	{simpleCheck{"eraser-api-key", "eraser", "https://app.eraser.io/api/render/prompt", []string{"Content-Type", "application/json", "Authorization", "Bearer {secret}"}}, `{"text":"a -> b","diagramType":"sequence-diagram"}`},
}

// j3Metered: one call of the provider's paid rendering.
var j3Metered = map[string]string{
	"eraser-api-key": "the only documented call renders a diagram, and Eraser bills it",
}

var j3Interpret = map[string]func(Response) (Status, string){
	// {"error":{"code":1,"message":"Invalid API key"}}, HTTP 401.
	"ethplorer-key": func(r Response) (Status, string) {
		if bytes.Contains(r.Body, []byte("Invalid API key")) {
			return Revoked, "Ethplorer: invalid API key"
		}
		return ByStatus(r)
	},
	// {"message":"API key not valid or does not exist"} with HTTP 404.
	"refiner-api-key": func(r Response) (Status, string) {
		if r.Status == 404 {
			if bytes.Contains(r.Body, []byte("API key not valid")) {
				return Revoked, "Refiner does not know this key"
			}
			return Unknown, "HTTP 404"
		}
		return ByStatus(r)
	},
	// {"error": "API key is expired or you don't have permissions …"}, HTTP 400.
	"speechtext-ai-api-key": func(r Response) (Status, string) {
		if r.Status == 400 {
			switch {
			case bytes.Contains(r.Body, []byte("API key is expired")):
				return Revoked, "SpeechText.AI: the key is expired or has no permission"
			case bytes.Contains(r.Body, []byte("task")):
				// The key was accepted; the made-up task id was not.
				return Live, ""
			}
			return Unknown, "HTTP 400"
		}
		return ByStatus(r)
	},
	// {"ErrorCode":"…","ErrorDescription":"Invalid credentials…"}, HTTP 400.
	"lessannoyingcrm-api-key": func(r Response) (Status, string) {
		if r.Status == 400 && bytes.Contains(r.Body, []byte("Invalid credentials")) {
			return Revoked, "Less Annoying CRM: invalid credentials"
		}
		return ByStatus(r)
	},
}

func init() {
	add := func(v *Verifier, det string) {
		if v == nil {
			return
		}
		v.Control = true
		if f, ok := j3Interpret[det]; ok {
			v.Interpret = f
		}
		if why, ok := j3Metered[det]; ok {
			v.OptIn, v.OptInClass = true, "metered"
			v.OptInReason = why
		}
		Register(v)
	}
	for _, c := range j3Checks {
		if _, has := registry[c.detector]; !has {
			add(c.verifier(), c.detector)
		}
	}
	for _, c := range j3Posts {
		if _, has := registry[c.detector]; !has {
			add(c.verifierWith("POST", c.body), c.detector)
		}
	}

	// The key signs the request, so the check needs the signing secret and
	// a correct signature: a rejection would not name the key.
	noCheck("the API authenticates a signature made with the key, so a rejection would not say whether the key or the signature is wrong",
		"alibaba-access-key-id", "alibaba-access-key-secret", "alibaba-sts-access-key-id",
		"alibaba-sts-security-token", "azure-storage-account-key", "bitfinex-key", "bitmex-key",
		"cexio-key", "gengo-key", "kraken-access-token", "kucoin-access-token", "kucoin-api-secret",
		"mongodb-atlas-private-key", "netsuite-consumerkey-key", "poloniex-key")

	// A second value is issued beside the key and the call needs both.
	noCheck("the documented call needs the ID or secret issued beside this value, so a rejection would not say which of the two is wrong",
		"aylien-key",
		"braintreepayments-key", "customerio-key", "docker-hub-token",
		"easyinsight-key", "enablex-key", "flightstats-key",
		"kanbantool-api-token", "nethunt-api-key",
		"plaid-access-token",
		"plaid-processor-token", "plaid-secret-key", "ramp-api-secret", "rownd-key", "salesforceoauth2-consumerkey-key",
		"salesforceoauth2-consumersecret-key", "signalwire-key",
		"sinchmessage-key", "websitepulse-key", "zipbooks-key")

	// The API lives on a host only the account knows, so the only request
	// to make would go to a host the scanned file names.
	noCheck("the API host belongs to the account or is self-hosted, and jsift does not send a key to a host a scanned file names",
		"azure-openai-key-legacy", "cashboard-api-key", "deputy-key", "docker-config-auth",
		"docker-swarm-join-token", "fibery-key", "formsite-key", "hasura-key", "infura-project-url",
		"metabase-key", "salesforce-access-token", "salesforce-refresh-token", "sheety-key",
		"sugester-key", "trufflehog-enterprise-key",
		"upstash-redis-token", "vouchery-key")

	// Every documented call writes: sending one would change the target's data.
	noCheck("every documented call writes - publishing, posting or sending data to the target's account",
		"newrelicinsightsinsertkey-key", "newrelic-mobile-app-token", "nuget-api-key",
		"pastebin-key", "tines-webhook", "zapier-webhook")

	noCheck("public by design: the value is meant to ship in the client",
		"pubnubpublishkey-pub-key", "pubnubpublishkey-sub-key", "satismeterprojectkey-key")

	noCheck("a local key with no provider to ask",
		"docker-swarm-unlock-key", "duply-key", "openvpn-static-key")

	// Probed and kept out, with what the probe showed.
	noCheck("the provider's API host no longer resolves",
		"getsandbox-key", "linenotify-key", "metrilo-key", "wepay-access-token")
	noCheck("the documented path answers 410: the API was retired",
		"typetalk-key")
	noCheck("the documented path answers 404 with a web page, whatever the key is",
		"tefter-key")
	noCheck("the documented path redirects to the provider's own error page, whatever the key is",
		"salescookie-key")
	noCheck("the documented path answers 404 for the key's own account as well as for a made-up key, so a rejection says nothing",
		"storychief-api-key", "surveyanyplace-key")
	noCheck("the API answers that no credential was provided whatever the Authorization header carries, so the documented scheme cannot be confirmed",
		"solarwindsobservability-key")
	noCheck("the Basic credential PayMongo authenticates is the whole prefixed key, and the detected value carries only the part after the prefix",
		"paymongo-key")
	noCheck("the value is a URL that carries the cloud name, key and secret together, and the check would have to take it apart first",
		"cloudinary-url")
	noCheck("no read-only call is documented for this provider",
		"appsynergy-key", "collect2-key", "convier-key", "getemails-key", "postbacks-key",
		"serval-secret-key")
}

// placeholderReason reports whether a Never reason is one of the generic
// earlier generic lines, which a specific one may replace.
func placeholderReason(s string) bool {
	switch s {
	case "no read-only check for this detector",
		"no read-only endpoint confirmed in the provider's documentation",
		"no documented read-only check yet",
		"no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"no documented read-only check, or one that needs a companion value (ID, host or signature)",
		"no documented read-only endpoint",
		"no documented read-only check":
		return true
	}
	return false
}
