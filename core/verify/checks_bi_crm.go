package verify

import (
	"bytes"
	"encoding/json"
)

// Checks for the detectors of core/detect/providers_bi_crm.go: one read-only
// request each, on the provider's own host, as its documentation shows.

var c1Checks = []simpleCheck{
	{"coda-api-token", "coda", "https://coda.io/apis/v1/whoami", []string{"Authorization", "Bearer {secret}"}},
	{"cloudconvert-api-key", "cloudconvert", "https://api.cloudconvert.com/v2/users/me", []string{"Authorization", "Bearer {secret}"}},
	{"gitbook-api-token", "gitbook", "https://api.gitbook.com/v1/user", []string{"Authorization", "Bearer {secret}"}},
	{"loops-api-key", "loops", "https://app.loops.so/api/v1/api-key", []string{"Authorization", "Bearer {secret}"}},
	{"loops-api-key-legacy", "loops", "https://app.loops.so/api/v1/api-key", []string{"Authorization", "Bearer {secret}"}},
	{"phrase-access-token", "phrase", "https://api.phrase.com/v2/user", []string{"Authorization", "token {secret}"}},
	{"wit-ai-server-token", "witai", "https://api.wit.ai/apps?offset=0&limit=1", []string{"Authorization", "Bearer {secret}"}},
	{"webex-access-token", "webex", "https://webexapis.com/v1/people/me", []string{"Authorization", "Bearer {secret}"}},
	{"ditto-api-key", "ditto", "https://api.dittowords.com/v2/projects", []string{"Authorization", "token {secret}"}},
	{"guardian-open-platform-key", "guardianapi", "https://content.guardianapis.com/search?page-size=1&api-key={secret}", []string{}},
	{"parsehub-api-key", "parsehub", "https://www.parsehub.com/api/v2/projects?api_key={secret}&limit=1", []string{}},
	{"debounce-api-key", "debounce", "https://api.debounce.io/v1/balance/?api={secret}", []string{}},
	{"myintervals-api-token", "myintervals", "https://api.myintervals.com/me/", []string{"Authorization", "Basic {b64:{secret}:X}", "Accept", "application/json"}},
}

// two-part credentials: the value found next to the key ({pair})
var c1PairChecks = []simpleCheck{
	{"bulksms-token-secret", "bulksms", "https://api.bulksms.com/v1/profile", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"checkvist-remote-key", "checkvist", "https://checkvist.com/auth/curr_user.json", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"dotdigital-api-password", "dotdigital", "https://r1-api.dotdigital.com/v2/account-info", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"guru-api-token", "guru", "https://api.getguru.com/api/v1/whoami", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	// the account's subdomain
	{"aha-api-key", "aha", "https://{pair}.aha.io/api/v1/me", []string{"Authorization", "Bearer {secret}"}},
	{"mite-api-key", "mite", "https://{pair}.mite.de/myself.json", []string{"X-MiteApiKey", "{secret}"}},
}

// read-only POSTs: a client-credentials token exchange or a list query
var c1PostChecks = []postCheck{
	{simpleCheck{"wiz-client-secret", "wiz", "https://auth.app.wiz.io/oauth/token", []string{"Content-Type", "application/x-www-form-urlencoded"}},
		"grant_type=client_credentials&audience=wiz-api&client_id={pair}&client_secret={secret}"},
	{simpleCheck{"sirv-client-secret", "sirv", "https://api.sirv.com/v2/token", []string{"Content-Type", "application/json"}},
		`{"clientId":"{pair}","clientSecret":"{secret}"}`},
	{simpleCheck{"borgbase-api-token", "borgbase", "https://api.borgbase.com/graphql", []string{"Content-Type", "application/json", "Authorization", "Bearer {secret}"}},
		`{"query":"{ sshList { id } }"}`},
}

// metered: each check spends a request of the key's quota
var c1MeteredChecks = []simpleCheck{
	{"scrapingbee-api-key", "scrapingbee", "https://app.scrapingbee.com/api/v1/usage", []string{"Authorization", "Bearer {secret}"}},
	{"hostio-api-token", "hostio", "https://host.io/api/web/example.com?token={secret}", []string{}},
}

// rejectedBy: a status whose body carries a marker the provider documents
// (or answers) for a bad key is a dead key; anything else as ByStatus.
func rejectedBy(status int, marker, why string) func(Response) (Status, string) {
	return func(r Response) (Status, string) {
		if r.Status == status && bytes.Contains(r.Body, []byte(marker)) {
			return Revoked, why
		}
		return ByStatus(r)
	}
}

// c1Interpret: checks whose answer needs more than ByStatus.
var c1Interpret = map[string]func(Response) (Status, string){
	// US-datacenter accounts live on api.us.app.phrase.com
	"phrase-access-token": func(r Response) (Status, string) {
		if r.Status == 401 {
			return Unknown, "rejected by the EU host: revoked, or a token of the US data center (api.us.app.phrase.com)"
		}
		return ByStatus(r)
	},
	// a missing or bad token is HTTP 400 {"code":"no-auth"}
	"wit-ai-server-token": rejectedBy(400, `"no-auth"`, "HTTP 400: no-auth"),
	"hostio-api-token":    rejectedBy(403, "Unknown Token", "HTTP 403: unknown token"),
	// GraphQL answers 200 with an UNAUTHENTICATED error for a bad token
	"borgbase-api-token": func(r Response) (Status, string) {
		if r.Status != 200 {
			return ByStatus(r)
		}
		var g struct {
			Data struct {
				SSHList json.RawMessage `json:"sshList"`
			} `json:"data"`
			Errors []struct {
				Extensions struct {
					Code string `json:"code"`
				} `json:"extensions"`
			} `json:"errors"`
		}
		if json.Unmarshal(r.Body, &g) != nil {
			return Unknown, "unexpected answer"
		}
		for _, e := range g.Errors {
			if e.Extensions.Code == "UNAUTHENTICATED" {
				return Revoked, "UNAUTHENTICATED"
			}
		}
		if len(g.Errors) == 0 && bytes.HasPrefix(bytes.TrimSpace(g.Data.SSHList), []byte("[")) {
			return Live, ""
		}
		return Unknown, "GraphQL error"
	},
}

func init() {
	for _, c := range append(c1Checks, c1PairChecks...) {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			if f := c1Interpret[c.detector]; f != nil {
				v.Interpret = f
			}
			Register(v)
		}
	}
	for _, c := range c1PostChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifierWith("POST", c.body); v != nil {
			v.Control = true
			if f := c1Interpret[c.detector]; f != nil {
				v.Interpret = f
			}
			Register(v)
		}
	}
	for _, c := range c1MeteredChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			if f := c1Interpret[c.detector]; f != nil {
				v.Interpret = f
			}
			v.OptIn, v.OptInClass = true, "metered"
			v.OptInReason = "each check spends one request of the key's quota; jsift --verify runs it"
			Register(v)
		}
	}
	noRO := "no read-only endpoint confirmed in the provider's documentation"
	noChecks(map[string]string{
		"delighted-api-key":                   "the API host no longer resolves: Delighted was shut down (delighted.com redirects to Qualtrics)",
		"tableau-pat-secret":                  "the sign-in goes to the target's own Tableau Server or Cloud pod and needs the token name and site",
		"cashboard-api-key":                   noRO,
		"databox-push-token":                  "the only check is pushing data into the target's dashboards",
		"eagle-eye-networks-api-key":          "the API host depends on the account's cluster",
		"8x8-api-key":                         noRO,
		"gocanvas-api-key":                    "needs the account username",
		"logscale-api-token":                  "the host is the customer's LogScale cluster or self-hosted server",
		"kanbantool-api-token":                noRO,
		"lendflow-api-token":                  "partner-only API with no public documentation",
		"mrticktock-password":                 "testing a password would sign in to the target's account",
		"nethunt-api-key":                     noRO,
		"pganalyze-api-key":                   noRO,
		"salesmate-session-token":             "needs the account's domain",
		"storychief-api-key":                  noRO,
		"tly-api-token":                       noRO,
		"truid-client-secret":                 "the token exchange needs the client ID and the project's region",
		"gcp-application-default-credentials": "redeeming the refresh token mints a new access token for the user; check it with the client ID and secret beside it",
		"azure-entra-refresh-token":           "redeeming it needs the client ID it was issued to and mints new tokens for the user",
	})
}
