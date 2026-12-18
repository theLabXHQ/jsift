package verify

// Table: POST checks that were reviewed as read-only, a
// client-credentials token exchange or a viewer/list query (method, URL,
// headers and body are API facts). Two-part ones take the value found
// next to the key ({pair}). Checks run with a control request.
type postCheck struct {
	simpleCheck
	body string
}

var postChecks = []postCheck{
	{simpleCheck{"artsy-key", "artsy", "https://api.artsy.net/api/tokens/xapp_token?client_id={pair}&client_secret={secret}", []string{}}, ""},
	{simpleCheck{"beebole-key", "beebole", "https://beebole-apps.com/api/v2", []string{"Content-Type", "application/json", "Authorization", "Basic {b64:{secret}:x}"}}, "{\"service\": \"custom_field.list\"}"},
	{simpleCheck{"budibase-key", "budibase", "https://budibase.app/api/public/v1/applications/search", []string{"Content-Type", "application/json", "x-budibase-api-key", "{secret}"}}, "{\"name\":\"qwerty\"}"},
	{simpleCheck{"cannyio-key", "cannyio", "https://canny.io/api/v1/boards/list", []string{"Content-Type", "application/x-www-form-urlencoded"}}, "apiKey={secret}"},
	{simpleCheck{"faceplusplus-key", "faceplusplus", "https://api-us.faceplusplus.com/facepp/v3/faceset/getfacesets?api_key={secret}&api_secret={pair}", []string{"Content-Type", "application/json"}}, ""},
	{simpleCheck{"instamojo-key", "instamojo", "https://api.instamojo.com/oauth2/token/", []string{"Content-Type", "application/x-www-form-urlencoded"}}, "grant_type=client_credentials&client_id={secret}&client_secret={pair}"},
	{simpleCheck{"monday-api-token.1", "monday", "https://api.monday.com/v2", []string{"Content-Type", "application/json", "Authorization", "{secret}"}}, "{\"query\":\"{boards(limit:1){id name}}\"}"},
	{simpleCheck{"sourcegraph-access-token", "sourcegraph", "https://sourcegraph.com/.api/graphql", []string{"Authorization", "token {secret}", "Content-Type", "application/json"}}, "{\"query\": \"query { currentUser { username } }\"}"},
}

func init() {
	for _, c := range postChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifierWith("POST", c.body); v != nil {
			v.Control = true
			Register(v)
		}
	}
}
