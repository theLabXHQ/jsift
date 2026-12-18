package verify

import "bytes"

// Read-only POST checks: a GraphQL type query, a
// list call that takes the token in its body, and a handful of providers
// whose only documented call is a single analysis request, which a live
// key is billed for, so those wait for --verify-metered. Probed the same
// way as checks_more_get.go: a syntactically valid made-up key, and the endpoint
// has to answer and reject it.

var j2Checks = []simpleCheck{
	{"mockaroo-api-key", "mockaroo", "https://api.mockaroo.com/api/types?key={secret}", []string{}},
	{"swiftype-key", "swiftype", "https://search-api.swiftype.com/api/v1/engines.json?auth_token={secret}", []string{}},
	{"html2pdf-key", "html2pdf", "https://api.html2pdf.app/v1/generate?apiKey={secret}&url=https%3A%2F%2Fexample.com", []string{}},
}

var j2Posts = []postCheck{
	{simpleCheck{"dynalist-key", "dynalist", "https://dynalist.io/api/v1/file/list", []string{"Content-Type", "application/json"}}, `{"token":"{secret}"}`},
	{simpleCheck{"enigma-api-key", "enigma", "https://api.enigma.com/graphql", []string{"Content-Type", "application/json", "x-api-key", "{secret}"}}, `{"query":"{ __typename }"}`},
	{simpleCheck{"noticeable-api-key", "noticeable", "https://api.noticeable.io/graphql", []string{"Content-Type", "application/json", "Authorization", "Apikey {secret}"}}, `{"query":"{ __typename }"}`},
	{simpleCheck{"uptimerobot-key", "uptimerobot", "https://api.uptimerobot.com/v2/getMonitors?api_key={secret}", []string{}}, ""},
	{simpleCheck{"cloudmersive-key", "cloudmersive", "https://api.cloudmersive.com/validate/email/address/syntaxOnly", []string{"Content-Type", "application/json", "Apikey", "{secret}"}}, `"probe@example.com"`},
	{simpleCheck{"deepai-key", "deepai", "https://api.deepai.org/api/text-tagging", []string{"Content-Type", "application/x-www-form-urlencoded", "api-key", "{secret}"}}, "text=hello+world"},
	{simpleCheck{"oopspam-key", "oopspam", "https://api.oopspam.com/v1/spamdetection", []string{"Content-Type", "application/json", "X-Api-Key", "{secret}"}}, `{"content":"hello world","checkForLength":false}`},
	{simpleCheck{"uclassify-api-key", "uclassify", "https://api.uclassify.com/v1/uClassify/Sentiment/classify", []string{"Content-Type", "application/json", "Authorization", "Token {secret}"}}, `{"texts":["hello world"]}`},
}

// j2Metered: one call of the provider's paid analysis or rendering.
var j2Metered = map[string]string{
	"cloudmersive-key":  "Cloudmersive counts the validation call against the key's allowance",
	"deepai-key":        "the only documented call is a tagging request, and DeepAI bills it",
	"html2pdf-key":      "the only documented call renders a page, and html2pdf bills it",
	"oopspam-key":       "OOPSpam counts the spam check against the key's allowance",
	"uclassify-api-key": "uClassify counts the classification against the key's allowance",
}

var j2Interpret = map[string]func(Response) (Status, string){
	// {"_code":"InvalidToken","_msg":"Token Invalid"} with HTTP 200; "Ok" is success.
	"dynalist-key": func(r Response) (Status, string) {
		if r.Status == 200 {
			switch {
			case bytes.Contains(r.Body, []byte(`"_code":"Ok"`)):
				return Live, ""
			case bytes.Contains(r.Body, []byte("InvalidToken")) || bytes.Contains(r.Body, []byte("Token Invalid")):
				return Revoked, "Dynalist: token invalid"
			}
			return Unknown, "unexpected answer"
		}
		return ByStatus(r)
	},
	// {"stat":"fail","error":{"message":"api_key is invalid."}} with HTTP 200.
	"uptimerobot-key": func(r Response) (Status, string) {
		if r.Status == 200 {
			switch {
			case bytes.Contains(r.Body, []byte(`"stat":"ok"`)):
				return Live, ""
			case bytes.Contains(r.Body, []byte("api_key is invalid")) || bytes.Contains(r.Body, []byte(`"stat":"fail"`)):
				return Revoked, "UptimeRobot: the api_key is invalid"
			}
			return Unknown, "unexpected answer"
		}
		return ByStatus(r)
	},
	// {"statusCode":400,"message":"The api key '…' doesn't exist."}
	"uclassify-api-key": func(r Response) (Status, string) {
		if r.Status == 400 && bytes.Contains(r.Body, []byte("doesn't exist")) {
			return Revoked, "uClassify does not know this key"
		}
		return ByStatus(r)
	},
	// {"error":{"code":"API_KEY_INVALID"}} with HTTP 403.
	"oopspam-key": func(r Response) (Status, string) {
		if r.Status == 403 && bytes.Contains(r.Body, []byte("API_KEY_INVALID")) {
			return Revoked, "OOPSpam: invalid api_key"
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
		if f, ok := j2Interpret[det]; ok {
			v.Interpret = f
		}
		if why, ok := j2Metered[det]; ok {
			v.OptIn, v.OptInClass = true, "metered"
			v.OptInReason = why
		}
		Register(v)
	}
	for _, c := range j2Checks {
		if _, has := registry[c.detector]; !has {
			add(c.verifier(), c.detector)
		}
	}
	for _, c := range j2Posts {
		if _, has := registry[c.detector]; !has {
			add(c.verifierWith("POST", c.body), c.detector)
		}
	}

	// Probed and kept out, with what the probe showed.
	noCheck("the provider's API host no longer resolves",
		"meaningcloud-key", "unifyid-key")
	noCheck("the documented host did not answer in time",
		"postageapp-key")
	noCheck("the documented path answers 404: the API moved or was retired",
		"paralleldots-key", "moderation-key")
	noCheck("the provider's own service answers that it is suspended",
		"exportsdk-key")
	noCheck("the GraphQL endpoint needs the account ID the key belongs to, so a rejection would not say which of the two is wrong",
		"jupiterone-key")
	noCheck("the only documented call adds a user to the target's account",
		"mesibo-key")
	noCheck("the auth call needs the key ID issued beside the secret",
		"endorlabs-api-key")
}
