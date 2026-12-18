package verify

import (
	"bytes"
	"encoding/json"
)

// Checks for the detectors of core/detect/providers_games_iot.go and providers_games_iot_named.go: one
// read-only call each, on the provider's own host, as its documentation
// shows.

var f2Checks = []simpleCheck{
	{"steam-web-api-key", "steam", "https://api.steampowered.com/ISteamWebAPIUtil/GetSupportedAPIList/v1/?key={secret}", []string{}},
	{"particle-cloud-access-token", "particle", "https://api.particle.io/v1/user", []string{"Authorization", "Bearer {secret}"}},
	{"balena-api-key", "balena", "https://api.balena-cloud.com/user/v1/whoami", []string{"Authorization", "Bearer {secret}"}},
	{"hologram-api-key", "hologram", "https://dashboard.hologram.io/api/1/users/me", []string{"Authorization", "Basic {b64:apikey:{secret}}"}},
	{"itch-io-api-key", "itchio", "https://api.itch.io/credentials/info", []string{"Authorization", "Bearer {secret}"}},
	{"edgegap-api-token", "edgegap", "https://api.edgegap.com/v1/apps?limit=1", []string{"Authorization", "token {secret}"}},
	{"edgegap-api-token-header", "edgegap", "https://api.edgegap.com/v1/apps?limit=1", []string{"Authorization", "token {secret}"}},
	{"losant-api-token", "losant", "https://api.losant.com/me", []string{"Authorization", "Bearer {secret}"}},
	{"imgix-api-key", "imgix", "https://api.imgix.com/api/v1/sources", []string{"Authorization", "Bearer {secret}"}},
	{"pinata-jwt", "pinata", "https://api.pinata.cloud/data/testAuthentication", []string{"Authorization", "Bearer {secret}"}},
	{"tmdb-read-access-token", "tmdb", "https://api.themoviedb.org/3/authentication", []string{"Authorization", "Bearer {secret}"}},
	{"tmdb-api-key", "tmdb", "https://api.themoviedb.org/3/authentication?api_key={secret}", []string{}},
	{"thingspeak-api-key", "thingspeak", "https://api.thingspeak.com/channels.json?api_key={secret}", []string{}},
	{"lighthouse-storage-api-key", "lighthouse", "https://api.lighthouse.storage/api/user/files_uploaded?lastKey=null", []string{"Authorization", "Bearer {secret}"}},
	{"api-data-gov-key", "apidatagov", "https://developer.nlr.gov/api/alt-fuel-stations/v1.json?limit=1", []string{"X-Api-Key", "{secret}"}},
	{"what3words-api-key", "what3words", "https://api.what3words.com/v3/available-languages", []string{"X-Api-Key", "{secret}"}},
	{"lastfm-api-key", "lastfm", "https://ws.audioscrobbler.com/2.0/?method=chart.gettopartists&limit=1&format=json&api_key={secret}", []string{}},
	{"weatherapi-key", "weatherapi", "https://api.weatherapi.com/v1/current.json?q=London&key={secret}", []string{}},
	{"omdb-api-key", "omdb", "https://www.omdbapi.com/?i=tt0111161&apikey={secret}", []string{}},
	{"gnews-api-key", "gnews", "https://gnews.io/api/v4/top-headlines?max=1&apikey={secret}", []string{}},
}

// f2Post: JSON-RPC checks reviewed as read-only (the body is fixed).
var f2Post = []postCheck{
	{simpleCheck{"helius-api-key", "helius", "https://mainnet.helius-rpc.com/?api-key={secret}", []string{"Content-Type", "application/json"}}, `{"jsonrpc":"2.0","id":"1","method":"getHealth"}`},
}

var f2Metered = map[string]string{
	"helius-api-key": "each check spends one credit of the Helius plan (getHealth)",
	"weatherapi-key": "each check spends one call of the WeatherAPI.com plan",
	"omdb-api-key":   "each check spends one request of the OMDb daily limit",
	"gnews-api-key":  "each check spends one request of the GNews daily quota",
}

// f2Elsewhere: a rejection that may only mean the key belongs to another
// product or kind of the provider.
var f2Elsewhere = map[string]string{
	"losant-api-token":   "rejected by /me: revoked, or an application API token (only user tokens read /me)",
	"thingspeak-api-key": "rejected by the channel list: revoked, or a channel write or read key (only the user key lists channels)",
	"steam-web-api-key":  "rejected by the Web API: revoked, or a publisher key that only the partner host accepts",
}

// f2Interpret: documented answers that need the status and the body.
var f2Interpret = map[string]func(Response) (Status, string){
	// a made-up key gets 403 {"errors":["invalid key"]}
	"itch-io-api-key": func(r Response) (Status, string) {
		if (r.Status == 200 || r.Status == 403 || r.Status == 401) && bytes.Contains(r.Body, []byte(`"errors"`)) {
			return Revoked, "itch.io answered with errors: the key is not valid"
		}
		return ByStatus(r)
	},
	// a bad key is 403 "Invalid API Key"; other 403s are the key's role
	"hologram-api-key": func(r Response) (Status, string) {
		if r.Status == 403 && bytes.Contains(r.Body, []byte("Invalid API Key")) {
			return Revoked, "HTTP 403: invalid API key"
		}
		return ByStatus(r)
	},
	// api.data.gov: 403 API_KEY_INVALID / API_KEY_DISABLED
	"api-data-gov-key": func(r Response) (Status, string) {
		if r.Status == 403 && (bytes.Contains(r.Body, []byte("API_KEY_INVALID")) || bytes.Contains(r.Body, []byte("API_KEY_DISABLED"))) {
			return Revoked, "HTTP 403: " + firstCode(r.Body)
		}
		return ByStatus(r)
	},
	// 401 code 2006 invalid, 403 code 2008 disabled; 2007 (quota used up)
	// and 2009 (plan) still mean a valid key
	"weatherapi-key": func(r Response) (Status, string) {
		var b struct {
			Error struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(r.Body, &b)
		switch {
		case b.Error.Code == 2006:
			return Revoked, "API key is invalid (2006)"
		case b.Error.Code == 2008:
			return Revoked, "API key has been disabled (2008)"
		case b.Error.Code == 2007:
			return Live, "the key's monthly quota is used up (2007)"
		case b.Error.Code == 2009:
			return Live, "the key's plan does not include this call (2009)"
		}
		return ByStatus(r)
	},
	// 403 with error 10 (invalid key) or 26 (suspended)
	"lastfm-api-key": func(r Response) (Status, string) {
		var b struct {
			Error int `json:"error"`
		}
		if json.Unmarshal(r.Body, &b) == nil && (b.Error == 10 || b.Error == 26) {
			return Revoked, "Last.fm error " + itoa(b.Error)
		}
		if b.Error != 0 {
			return Unknown, "Last.fm error " + itoa(b.Error)
		}
		return ByStatus(r)
	},
	// 401 "Invalid API key!" is a bad key; 401 "Request limit reached!"
	// a valid one; errors may also come back as 200 Response=False
	"omdb-api-key": func(r Response) (Status, string) {
		switch {
		case bytes.Contains(r.Body, []byte("Invalid API key")):
			return Revoked, "OMDb: invalid API key"
		case bytes.Contains(r.Body, []byte("limit reached")):
			return Live, "the key's daily request limit is used up"
		case r.Status == 200 && bytes.Contains(r.Body, []byte(`"Response":"False"`)):
			return Unknown, "OMDb answered Response=False"
		}
		return ByStatus(r)
	},
	// 401: no such account; 403: email not verified or quota used up
	"gnews-api-key": func(r Response) (Status, string) {
		if r.Status == 403 {
			return Unknown, "HTTP 403: the account's email is not verified or its daily quota is used up"
		}
		return ByStatus(r)
	},
	// JSON-RPC: a bad key is 401 (-32001 Unauthorized)
	"helius-api-key": func(r Response) (Status, string) {
		if r.Status == 200 && !bytes.Contains(r.Body, []byte(`"result"`)) {
			return Unknown, "answered without a result"
		}
		return ByStatus(r)
	},
}

// firstCode: the "code" value of an api.data.gov error body.
func firstCode(body []byte) string {
	var b struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &b) != nil || b.Error.Code == "" {
		return "rejected"
	}
	return b.Error.Code
}

func init() {
	identityFields["particle-cloud-access-token"] = []string{"username"}
	identityFields["balena-api-key"] = []string{"username", "email"}
	identityFields["itch-io-api-key"] = []string{"type", "scopes[]"}
	identityFields["edgegap-api-token"] = []string{"applications[].name"}
	identityFields["edgegap-api-token-header"] = []string{"applications[].name"}
	identityFields["losant-api-token"] = []string{"email", "fullName", "companyName"}
	identityFields["imgix-api-key"] = []string{"data[].attributes.name"}
	identityFields["thingspeak-api-key"] = []string{"[].name"}
	identityFields["lighthouse-storage-api-key"] = []string{"data.totalFiles"}

	register := func(v *Verifier, id string) {
		v.Control = true
		if why, ok := f2Elsewhere[id]; ok {
			v.Interpret = func(r Response) (Status, string) {
				if r.Status == 401 || r.Status == 403 {
					return Unknown, why
				}
				return ByStatus(r)
			}
		}
		if f, ok := f2Interpret[id]; ok {
			v.Interpret = f
		}
		if why, ok := f2Metered[id]; ok {
			v.OptIn, v.OptInClass = true, "metered"
			v.OptInReason = why
		}
		Register(v)
	}
	for _, c := range f2Checks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			register(v, c.detector)
		}
	}
	for _, c := range f2Post {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifierWith("POST", c.body); v != nil {
			register(v, c.detector)
		}
	}
	noCheck("no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"playfab-secret-key", "unity-service-account-secret", "epic-eos-client-secret", "hathora-developer-token",
		"roblox-open-cloud-api-key", "igdb-client-secret", "tuya-access-secret", "arduino-iot-client-secret",
		"losant-device-access-secret", "golioth-api-key", "soracom-auth-key", "emqx-cloud-app-secret",
		"here-access-key-secret", "biconomy-api-key",
		"blackboard-learn-app-secret", "fhir-client-secret", "redox-api-secret", "healthie-api-key",
		"nhs-api-platform-key", "genius-access-token", "soundcloud-client-secret", "deezer-app-secret")
	noCheck("needs two companions (the API key and the cloud name) next to the secret", "cloudinary-api-secret")
	noCheck("the key may belong to a standalone explorer with its own API host; a rejection by Etherscan proves nothing",
		"etherscan-family-api-key")
	noCheck("a signing secret has no provider to ask", "nakama-signing-key", "twitch-extension-secret",
		"gameanalytics-secret-key", "imgix-secure-url-token", "lastfm-shared-secret", "azure-iot-sas-token")
	noCheck("self-hosted: the host is per installation", "nakama-http-key", "nakama-server-key",
		"home-assistant-long-lived-token", "moodle-webservice-token", "moodle-webservice-token-url",
		"canvas-lms-access-token", "mqtt-broker-password")
	noCheck("public by design; the check would only show the key is live", "photon-app-id",
		"walletconnect-project-id", "stadia-maps-api-key")
	noCheck("the key is a UCAN signer; the protocol has no REST check", "storacha-agent-private-key")
}
