package verify

import (
	"bytes"
	"strings"
)

// Checks for detectors that had none: one read-only GET each, on the
// provider's own host, as its documentation shows. Every entry below was
// sent a syntactically valid but made-up key first: the
// endpoint has to answer, and it has to reject that key with an
// authentication error. A documented path that answered 404, 410 or a
// challenge page, and one that cannot tell a wrong key from a wrong
// companion value, is recorded in Never instead of guessed at.

var i1Checks = []simpleCheck{
	{"coinbase-access-token", "coinbase", "https://api.coinbase.com/v2/user", []string{"Authorization", "Bearer {secret}"}},
	{"clearbit-key", "clearbit", "https://person.clearbit.com/v2/people/email/support@clearbit.com", []string{"Authorization", "Bearer {secret}"}},
	{"conversiontools-key", "conversiontools", "https://api.conversiontools.io/v1/tasks", []string{"Authorization", "Bearer {secret}"}},
	{"d7-networks-api-token", "d7networks", "https://api.d7networks.com/messages/v1/balance", []string{"Authorization", "Bearer {secret}"}},
	{"column-key", "column", "https://api.column.com/transfers/ach", []string{"Authorization", "Basic {b64::{secret}}"}},
	{"checkout-secret-key", "checkout", "https://api.checkout.com/payments", []string{"Authorization", "Bearer {secret}"}},
	{"apiflash-key", "apiflash", "https://api.apiflash.com/v1/urltoimage/quota?access_key={secret}", []string{}},
	{"audd-key", "audd", "https://api.audd.io/getLimits/?api_token={secret}", []string{}},
	{"hubspot-private-app-token", "hubspot", "https://api.hubapi.com/crm/v3/objects/contacts?limit=1", []string{"Authorization", "Bearer {secret}"}},
	{"hubspot-api-key-legacy", "hubspot", "https://api.hubapi.com/contacts/v1/lists/all/contacts/all?count=1&hapikey={secret}", []string{}},
	{"tailscale-key", "tailscale", "https://api.tailscale.com/api/v2/tailnet/-/devices", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"strava-key", "strava", "https://www.strava.com/api/v3/athlete", []string{"Authorization", "Bearer {secret}"}},
	{"geckoboard-key", "geckoboard", "https://api.geckoboard.com/", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"elasticemail-key", "elasticemail", "https://api.elasticemail.com/v2/account/load?apikey={secret}", []string{}},
	{"onfleet-key", "onfleet", "https://onfleet.com/api/v2/auth/test", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"splunk-observability-token", "splunk", "https://api.us1.signalfx.com/v2/organization", []string{"X-SF-TOKEN", "{secret}"}},
	{"newrelic-user-key", "newrelic", "https://api.newrelic.com/v2/applications.json", []string{"Api-Key", "{secret}"}},
	{"pagarme-api-key", "pagarme", "https://api.pagar.me/core/v5/orders?size=1", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"shotstack-key", "shotstack", "https://api.shotstack.io/v1/templates", []string{"x-api-key", "{secret}"}},
	{"github-app-installation-token", "github", "https://api.github.com/installation/repositories?per_page=1", []string{"Authorization", "Bearer {secret}", "Accept", "application/vnd.github+json"}},
	{"youtubeapikey-key", "google", "https://www.googleapis.com/youtube/v3/search?part=snippet&maxResults=1&q=jsift&key={secret}", []string{}},
	{"numverify-key", "apilayer", "https://apilayer.net/api/validate?number=14158586273&access_key={secret}", []string{}},
	{"mailboxlayer-key", "apilayer", "https://apilayer.net/api/check?email=support@apilayer.com&access_key={secret}", []string{}},
	{"vatlayer-key", "apilayer", "https://apilayer.net/api/validate?vat_number=LU26375245&access_key={secret}", []string{}},
}

// i1Metered: a call that spends the account's quota, so it waits for
// --verify-metered.
var i1Metered = map[string]string{
	"clearbit-key":      "the only documented GET is an enrichment lookup, and a valid key is billed for it",
	"numverify-key":     "numverify bills a validation request",
	"mailboxlayer-key":  "mailboxlayer bills a lookup",
	"vatlayer-key":      "vatlayer bills a validation request",
	"youtubeapikey-key": "a search call spends YouTube Data API quota units",
}

// i1Interpret: providers that answer 200 or 400 for a wrong key and say
// so in the body.
var i1Interpret = map[string]func(Response) (Status, string){
	// {"success":false,"error":"APIKey Expired"} with HTTP 200.
	"elasticemail-key": func(r Response) (Status, string) {
		if r.Status == 200 {
			if bytes.Contains(r.Body, []byte(`"success":false`)) || bytes.Contains(r.Body, []byte(`"success": false`)) {
				why := "Elastic Email rejected the key"
				if i := bytes.Index(r.Body, []byte(`"error":`)); i >= 0 {
					why = "Elastic Email: " + strings.Trim(string(r.Body[i+8:min(i+80, len(r.Body))]), `"} `)
				}
				return Revoked, why
			}
			return Live, ""
		}
		return ByStatus(r)
	},
	// {"status":"error","error":{"error_code":900,...}} with HTTP 200.
	"audd-key": func(r Response) (Status, string) {
		if r.Status == 200 {
			if bytes.Contains(r.Body, []byte(`"status":"error"`)) {
				return Revoked, "AudD rejected the token"
			}
			if bytes.Contains(r.Body, []byte(`"status":"success"`)) {
				return Live, ""
			}
			return Unknown, "unexpected answer"
		}
		return ByStatus(r)
	},
	// Google answers 400 API_KEY_INVALID for a wrong key, 403 for a key
	// that is live but not allowed to call the API.
	"youtubeapikey-key": func(r Response) (Status, string) {
		switch {
		case r.Status == 400 && bytes.Contains(r.Body, []byte("API key not valid")):
			return Revoked, "Google: API key not valid"
		case r.Status == 400 && bytes.Contains(r.Body, []byte("API_KEY_INVALID")):
			return Revoked, "Google: API_KEY_INVALID"
		case r.Status == 403 && bytes.Contains(r.Body, []byte("API_KEY_SERVICE_BLOCKED")):
			return Live, "the key is live; the YouTube Data API is not enabled for its project"
		case r.Status == 403 && bytes.Contains(r.Body, []byte("quota")):
			return Live, "the key is live; its quota is spent"
		}
		return ByStatus(r)
	},
}

func init() {
	identityFields["coinbase-access-token"] = []string{"data.name", "data.email"}
	identityFields["strava-key"] = []string{"username", "id"}
	identityFields["onfleet-key"] = []string{"name", "email"}
	identityFields["tailscale-key"] = []string{"devices[].hostname"}
	identityFields["github-app-installation-token"] = []string{"repositories[].full_name"}
	identityFields["splunk-observability-token"] = []string{"organizationName", "email"}
	identityFields["hubspot-private-app-token"] = []string{"results[].id"}

	for _, c := range i1Checks {
		if _, has := registry[c.detector]; has {
			continue
		}
		v := c.verifier()
		if v == nil {
			continue
		}
		v.Control = true
		if f, ok := i1Interpret[c.detector]; ok {
			v.Interpret = f
		}
		if why, ok := i1Metered[c.detector]; ok {
			v.OptIn, v.OptInClass = true, "metered"
			v.OptInReason = why
		}
		Register(v)
	}

	// Probed and rejected, with the reason the probe showed.
	noCheck("the check needs the value found next to the key (account ID, user email, or a second secret), so a rejection would not say which of the two is wrong",
		"appcues-key", "clickhelp-key", "caspio-key")
	noCheck("the key identifies the client in a signed or login exchange; sent on its own, the provider rejects it even when it is live",
		"2checkout-secret-key", "currencycloud-key", "adobeio-key", "voiceflow-api-key")
	noCheck("the project key is per project, and the documented endpoint needs the project ID with it", "airbrake-project-key")
	noCheck("no documented host answered the key alone: the provider's API moved or was retired",
		"besnappy-key", "cloze-key", "cloudimage-key", "dareboost-key", "captaindata-key",
		"storychief-api-key", "web3storage-key", "composio-api-key", "amadeus-key")
}
