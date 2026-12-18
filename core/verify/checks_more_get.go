package verify

import "bytes"

// More detectors that had no check: one read-only GET
// each, on the provider's own host. Every entry was probed first with a
// syntactically valid but made-up key, and kept only when the endpoint
// answered and rejected that key with an authentication error. Hosts
// that no longer resolve, paths that answer 404 or 500, pages that
// answer 200 with HTML whatever the key is, and one host that answers
// 403 to any request at all, are recorded in Never with what the probe
// showed instead of being guessed at.

var j1Checks = []simpleCheck{
	{"alconost-key", "alconost", "https://nitro.alconost.com/api/v1/account", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"documo-api-key", "documo", "https://api.documo.com/v1/me", []string{"Authorization", "Basic {secret}"}},
	{"fetchrss-api-key", "fetchrss", "https://fetchrss.com/api/v1/feed/list?auth={secret}", []string{}},
	{"flightlabs-access-key", "flightlabs", "https://www.goflightlabs.com/airports-by-filter?access_key={secret}&iata_code=JFK", []string{}},
	{"geocode-key", "geocodexyz", "https://geocode.xyz/51.4647,0.0079?json=1&auth={secret}", []string{}},
	{"geocodio-key", "geocodio", "https://api.geocod.io/v1.6/geocode?q=Cheyenne+WY&api_key={secret}", []string{}},
	{"humanity-key", "humanity", "https://www.humanity.com/api/v2/me?access_token={secret}", []string{}},
	{"imagga-key", "imagga", "https://api.imagga.com/v2/usage", []string{"Authorization", "Basic {secret}"}},
	{"larksuite-user-access-token", "larksuite", "https://open.larksuite.com/open-apis/authen/v1/user_info", []string{"Authorization", "Bearer {secret}"}},
	{"mailjet-basic-auth", "mailjet", "https://api.mailjet.com/v3/REST/message?Limit=1", []string{"Authorization", "Basic {secret}"}},
	{"moosend-key", "moosend", "https://api.moosend.com/v3/lists.json?apikey={secret}&format=json", []string{}},
	{"paperform-api-key", "paperform", "https://api.paperform.co/v1/forms", []string{"Authorization", "Bearer {secret}"}},
	{"parseur-api-key", "parseur", "https://api.parseur.com/", []string{"Authorization", "Token {secret}"}},
	{"paymoapp-key", "paymoapp", "https://app.paymoapp.com/api/me", []string{"Accept", "application/json", "Authorization", "Basic {secret}"}},
	{"pubnub-subscription-key", "pubnub", "https://ps.pndsn.com/v2/objects/{secret}/uuids", []string{}},
	{"pubnubsubscriptionkey-key", "pubnub", "https://ps.pndsn.com/v2/objects/{secret}/uuids", []string{}},
	{"redhat-pyxis-api-key", "redhat", "https://catalog.redhat.com/api/containers/v1/projects/certification/requests/images?page_size=1&page=0", []string{"X-API-KEY", "{secret}"}},
	{"semaphore-key", "semaphore", "https://api.semaphore.co/api/v4/account?apikey={secret}", []string{}},
	{"signable-api-key", "signable", "https://api.signable.co.uk/v1/templates?offset=0&limit=1", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"sslmate-key", "sslmate", "https://sslmate.com/api/v2/certs/example.com?expand=current.crt", []string{"Authorization", "Basic {secret}"}},
	{"survicate-key", "survicate", "https://data-api.survicate.com/v1/surveys", []string{"Authorization", "Basic {secret}"}},
	{"tallyfy-api-token", "tallyfy", "https://api.tallyfy.com/me", []string{"Accept", "application/json", "Authorization", "Bearer {secret}"}},
	{"vbout-api-key", "vbout", "https://api.vbout.com/1/app/me.json?key={secret}", []string{}},
}

// j1Metered: a call the provider bills or counts against a lookup
// allowance, so it waits for --verify-metered.
var j1Metered = map[string]string{
	"geocode-key":           "the only documented call is a geocoding lookup, and geocode.xyz counts it",
	"geocodio-key":          "Geocodio bills a geocoding lookup",
	"flightlabs-access-key": "the only documented call is an airport query, and FlightLabs counts it",
}

// j1Interpret: providers that answer 200, 400 or 403 for a key they have
// rejected, and say so in the body.
var j1Interpret = map[string]func(Response) (Status, string){
	// {"success":false,"error":{"message":"Not authorised","code":401}} with HTTP 200.
	"fetchrss-api-key": func(r Response) (Status, string) {
		if r.Status == 200 {
			if bytes.Contains(r.Body, []byte(`"success":false`)) || bytes.Contains(r.Body, []byte("Not authorised")) {
				return Revoked, "FetchRSS rejected the key"
			}
			return Live, ""
		}
		return ByStatus(r)
	},
	// {"error":{"description":"Authentication token: ... not found."}} with HTTP 200;
	// code 006 is this scanner's own rate limit, not a verdict on the key.
	"geocode-key": func(r Response) (Status, string) {
		if r.Status == 200 {
			switch {
			case bytes.Contains(r.Body, []byte("Throttled")) || bytes.Contains(r.Body, []byte(`"006"`)):
				return Unknown, "rate limited"
			case bytes.Contains(r.Body, []byte("not found")) || bytes.Contains(r.Body, []byte("Authentication token")):
				return Revoked, "geocode.xyz did not know the token"
			}
			return Live, ""
		}
		return ByStatus(r)
	},
	// {"error":"Invalid API key"} with HTTP 403.
	"geocodio-key": func(r Response) (Status, string) {
		if r.Status == 403 && bytes.Contains(r.Body, []byte("Invalid API key")) {
			return Revoked, "Geocodio: invalid API key"
		}
		return ByStatus(r)
	},
	// {"status":3,"data":"Invalid token key - Please re-authenticate"} with HTTP 200.
	"humanity-key": func(r Response) (Status, string) {
		if r.Status == 200 {
			if bytes.Contains(r.Body, []byte("Invalid token key")) || bytes.Contains(r.Body, []byte(`"status":3`)) {
				return Revoked, "Humanity did not know the token"
			}
			return Live, ""
		}
		return ByStatus(r)
	},
	// {"code":20005,"msg":"invalid access token"} with HTTP 200; code 0 is success.
	"larksuite-user-access-token": func(r Response) (Status, string) {
		if r.Status == 200 {
			switch {
			case bytes.Contains(r.Body, []byte(`"code":0`)):
				return Live, ""
			case bytes.Contains(r.Body, []byte("invalid access token")) || bytes.Contains(r.Body, []byte("access token")):
				return Revoked, "Lark rejected the access token"
			}
			return Unknown, "unexpected answer"
		}
		return ByStatus(r)
	},
	// {"Code":100,"Error":"USER_NOT_FOUND"} with HTTP 200; Code 0 is success.
	"moosend-key": func(r Response) (Status, string) {
		if r.Status == 200 {
			switch {
			case bytes.Contains(r.Body, []byte(`"Code":0`)):
				return Live, ""
			case bytes.Contains(r.Body, []byte("USER_NOT_FOUND")) || bytes.Contains(r.Body, []byte(`"Error":"`)):
				return Revoked, "Moosend did not know the key"
			}
			return Unknown, "unexpected answer"
		}
		return ByStatus(r)
	},
	// {"non_field_errors":"Authentication failed"} with HTTP 403.
	"parseur-api-key": func(r Response) (Status, string) {
		if r.Status == 403 && bytes.Contains(r.Body, []byte("Authentication failed")) {
			return Revoked, "Parseur: authentication failed"
		}
		return ByStatus(r)
	},
	// {"error":true,"status":400,"message":"Invalid Subscribe Key"}; a key
	// PubNub knows answers 200, or 403 when Access Manager wants a token.
	"pubnub-subscription-key":   pubnubSubscribeKey,
	"pubnubsubscriptionkey-key": pubnubSubscribeKey,
	// {"apikey":["The selected apikey is invalid."]} with HTTP 200.
	"semaphore-key": func(r Response) (Status, string) {
		if r.Status == 200 {
			if bytes.Contains(r.Body, []byte("apikey is invalid")) || bytes.Contains(r.Body, []byte(`"apikey"`)) {
				return Revoked, "Semaphore: the apikey is invalid"
			}
			return Live, ""
		}
		return ByStatus(r)
	},
}

func pubnubSubscribeKey(r Response) (Status, string) {
	switch {
	case r.Status == 400 && bytes.Contains(r.Body, []byte("Invalid Subscribe Key")):
		return Revoked, "PubNub does not know this subscribe key"
	case r.Status == 403:
		return Live, "the key is live; Access Manager wants a token for this read"
	}
	return ByStatus(r)
}

func init() {
	identityFields["larksuite-user-access-token"] = []string{"data.name", "data.open_id", "data.tenant_key"}

	for _, c := range j1Checks {
		if _, has := registry[c.detector]; has {
			continue
		}
		v := c.verifier()
		if v == nil {
			continue
		}
		v.Control = true
		if f, ok := j1Interpret[c.detector]; ok {
			v.Interpret = f
		}
		if why, ok := j1Metered[c.detector]; ok {
			v.OptIn, v.OptInClass = true, "metered"
			v.OptInReason = why
		}
		Register(v)
	}

	// Probed and kept out, with what the probe showed.
	noCheck("the provider's API host no longer resolves",
		"checio-key", "commercejs-key", "holistic-key", "sigopt-key", "timezoneapi-token")
	noCheck("the documented host did not answer in time",
		"lexigram-key")
	noCheck("the documented host serves a certificate for another name: the API was retired",
		"iexcloud-key")
	noCheck("the documented path answers 404: the API moved or was retired",
		"clinchpad-key", "nicereply-key", "sourcegraph-cody-key")
	noCheck("the documented path answers 500 whatever the key is",
		"formcraft-key", "fxmarket-key", "qualaroo-key", "sherpadesk-key")
	noCheck("the documented path answers 200 with a web page, not an API answer, whatever the key is",
		"fileio-secret-key", "reallysimplesystems-api-key", "viewneo-api-key", "zipapi-key", "raven-key")
	noCheck("the documented path answers with the provider's own internal error, not a verdict on the key",
		"getemail-io-api-key")
	noCheck("the host answers 403 to any request, with or without a key, so a rejection says nothing",
		"shipday-key")
	noCheck("the documented endpoint takes a tenant token, not an app access token",
		"larksuite-app-access-token")
}
