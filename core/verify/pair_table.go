package verify

// Table: read-only GET checks that need a second value
// besides the key (method, URL and headers are API facts). The scanner
// finds that value next to the key ({pair}); without it the check is
// skipped. A rejection cannot tell a dead key from a wrong companion, so
// it is reported as unknown; a live answer is confirmed with a control
// request.
var pairChecks = []simpleCheck{
	{"adzuna-key", "adzuna", "https://api.adzuna.com/v1/api/jobs/us/search/1?app_id={pair}&app_key={secret}", []string{}},
	{"aeroworkflow-key", "aeroworkflow", "https://api.aeroworkflow.com/api/{pair}/me", []string{"Accept", "application/json", "apikey", "{secret}"}},
	{"agora-key", "agora", "https://api.agora.io/dev/v1/projects", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"azuredevopspersonalaccesstoken-key", "azuredevopspersonalaccesstoken", "https://dev.azure.com/{pair}/_apis/projects", []string{"Authorization", "Basic {b64::{secret}}"}},
	{"censys-key", "censys", "https://search.censys.io/api/v1/account", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"clockworksms-key", "clockworksms", "https://api.textanywhere.com/API/v1.0/REST/status", []string{"user_key", "{secret}", "access_token", "{pair}"}},
	{"companyhub-key", "companyhub", "https://api.companyhub.com/v1/me", []string{"Authorization", "{pair} {secret}", "Content-Type", "application/json"}},
	{"copper-key", "copper", "https://api.copper.com/developer_api/v1/users/me", []string{"X-PW-AccessToken", "{secret}", "X-PW-Application", "developer_api", "X-PW-UserEmail", "{pair}", "Content-Type", "application/json"}},
	{"demio-key", "demio", "https://my.demio.com/api/v1/ping/query?api_key={secret}&api_secret={pair}", []string{}},
	{"dnscheck-key", "dnscheck", "https://www.dnscheck.co/api/v1/groups/{pair}?api_key={secret}", []string{}},
	{"edamam-key", "edamam", "https://api.edamam.com/auto-complete?app_id={pair}&app_key={secret}&q=", []string{"Content-Type", "application/json"}},
	{"foursquare-key", "foursquare", "https://api.foursquare.com/v2/venues/trending?client_id={secret}&client_secret={pair}&v=20211019&near=LA", []string{"Content-Type", "application/json"}},
	{"hypertrack-acc-key", "hypertrack", "https://v3.api.hypertrack.com/trips/", []string{"Content-Type", "application/json", "Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"nexmoapikey-key", "nexmoapikey", "https://rest.nexmo.com/account/get-balance?api_key={secret}&api_secret={pair}", []string{}},
	{"onepagecrm-key", "onepagecrm", "https://app.onepagecrm.com/api/v3/contacts.json?per_page=20&page=1", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"plivo-key", "plivo", "https://api.plivo.com/v1/Account/{pair}/Number/", []string{"Accept", "application/json", "Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"revampcrm-key", "revampcrm", "https://app.revampcrm.com/api/1.0/User/WhoAmI", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"runrunit-key", "runrunit", "https://runrun.it/api/v1.0/users", []string{"App-Key", "{secret}", "User-Token", "{pair}"}},
	{"shutterstock-key", "shutterstock", "https://api.shutterstock.com/v2/images/search", []string{"Accept", "application/json", "Authorization", "Basic {b64:{secret}:{pair}}"}},
	{"siteleaf-key", "siteleaf", "https://api.siteleaf.com/v2/sites", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"smartystreets-key", "smartystreets", "https://us-zipcode.api.smartystreets.com/lookup?auth-id={pair}&auth-token={secret}&state=CA&zipcode=94035", []string{}},
	{"smooch-key", "smooch", "https://api.smooch.io/v2/apps", []string{"Accept", "application/vnd.smooch+json; version=3", "Authorization", "Basic {b64:{secret}:{pair}}"}},
	{"swell-key", "swell", "https://api.swell.store/products?limit=100", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"teamgate-key", "teamgate", "https://api.teamgate.com/v4/users", []string{"X-Auth-Token", "{secret}", "X-App-Key", "{pair}"}},
	{"textmagic-key", "textmagic", "https://rest.textmagic.com/api/v2/user", []string{"Content-Type", "application/json", "Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"tokeet-key", "tokeet", "https://capi.tokeet.com/v1/user?account={pair}", []string{"Accept", "application/json", "Authorization", "{secret}"}},
	{"trelloapikey-key", "trelloapikey", "https://api.trello.com/1/members/me?key={secret}&token={pair}", []string{}},
	{"uploadcare-key", "uploadcare", "https://api.uploadcare.com/files/", []string{"Accept", "application/vnd.uploadcare-v0.5+json", "Authorization", "Uploadcare.Simple {pair}:{secret}"}},
}

func init() {
	for _, c := range pairChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			Register(v)
		}
	}
}
