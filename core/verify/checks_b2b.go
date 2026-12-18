package verify

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Checks for the detectors of core/detect/providers_b2b.go and providers_b2b_named.go (B2B
// SaaS sweep): one read-only call each, on the provider's own host, as its
// documentation shows. Ashby's API
// is RPC over POST only; version.list reads nothing but the API versions
// and needs no permission.

var g2Checks = []simpleCheck{
	{"lever-api-key", "lever", "https://api.lever.co/v1/users?limit=1", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"smartrecruiters-api-key", "smartrecruiters", "https://api.smartrecruiters.com/jobs?limit=1", []string{"X-SmartToken", "{secret}"}},
	{"smartrecruiters-smarttoken", "smartrecruiters", "https://api.smartrecruiters.com/jobs?limit=1", []string{"X-SmartToken", "{secret}"}},
	{"teamtailor-api-key", "teamtailor", "https://api.teamtailor.com/v1/company", []string{"Authorization", "Token token={secret}", "X-Api-Version", "20240404"}},
	{"rippling-api-token", "rippling", "https://rest.ripplingapis.com/companies/", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"gusto-api-token", "gusto", "https://api.gusto.com/v1/token_info", []string{"Authorization", "Bearer {secret}"}},
	{"remote-api-token", "remote", "https://gateway.remote.com/v1/identity/current", []string{"Authorization", "Bearer {secret}"}},
	{"codat-api-key", "codat", "https://api.codat.io/companies?page=1&pageSize=1", []string{"Authorization", "Basic {b64:{secret}}"}},
	{"finch-access-token", "finch", "https://api.tryfinch.com/introspect", []string{"Authorization", "Bearer {secret}", "Finch-API-Version", "2020-09-17"}},
	{"mailgun-api-key-v2", "mailgun", "https://api.mailgun.net/v4/domains?limit=1", []string{"Authorization", "Basic {b64:api:{secret}}"}},
	{"drip-api-token", "drip", "https://api.getdrip.com/v2/user", []string{"Authorization", "Basic {b64:{secret}:}", "User-Agent", "jsift verify (security scan)"}},
	{"campaign-monitor-api-key", "campaignmonitor", "https://api.createsend.com/api/v3.3/clients.json", []string{"Authorization", "Basic {b64:{secret}:x}"}},
	{"constant-contact-credential", "constantcontact", "https://api.cc.email/v3/account/summary", []string{"Authorization", "Bearer {secret}"}},
	{"signwell-api-key", "signwell", "https://www.signwell.com/api/v1/me", []string{"X-Api-Key", "{secret}"}},
	{"clio-api-credential", "clio", "https://app.clio.com/api/v4/users/who_am_i.json?fields=id,name,email", []string{"Authorization", "Bearer {secret}"}},
	{"dialpad-api-key", "dialpad", "https://dialpad.com/api/v2/company", []string{"Authorization", "Bearer {secret}"}},
	{"make-api-token", "make", "https://eu1.make.com/api/v2/users/me", []string{"Authorization", "Token {secret}"}},
	{"pipedream-api-key", "pipedream", "https://api.pipedream.com/v1/users/me", []string{"Authorization", "Bearer {secret}"}},
	{"workable-api-token", "workable", "https://www.workable.com/spi/v3/accounts", []string{"Authorization", "Bearer {secret}"}},
}

// g2Paired: the companion found next to the key (core/detect/providers_b2b_pairs.go)
// is the Basic auth user: the user ID, the API ID, the token identifier,
// the API key.
var g2Paired = []simpleCheck{
	{"acuity-api-key", "acuity", "https://acuityscheduling.com/api/v1/me", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"aircall-api-token", "aircall", "https://api.aircall.io/v1/ping", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"crisp-api-token", "crisp", "https://api.crisp.chat/v1/plugin/connect/account", []string{"Authorization", "Basic {b64:{pair}:{secret}}", "X-Crisp-Tier", "plugin"}},
	{"vonage-api-secret", "vonage", "https://rest.nexmo.com/account/get-balance", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
}

// g2Hosts: the account's own subdomain of the provider, found next to the
// key; opt-in like every per-account host.
var g2Hosts = []simpleCheck{
	{"bamboohr-api-key", "bamboohr", "https://{pair}.bamboohr.com/api/v1/meta/company", []string{"Authorization", "Basic {b64:{secret}:x}", "Accept", "application/json"}},
	{"zendesk-oauth-token", "zendesk", "https://{pair}.zendesk.com/api/v2/users/me.json", []string{"Authorization", "Bearer {secret}"}},
}

// g2Post: RPC-style checks reviewed as read-only.
var g2Post = []postCheck{
	{simpleCheck{"ashby-api-key", "ashby", "https://api.ashbyhq.com/version.list", []string{"Authorization", "Basic {b64:{secret}:}", "Content-Type", "application/json", "Accept", "application/json"}}, "{}"},
}

// g2Elsewhere: a rejection that may only mean the key belongs to another
// region, environment or kind of the provider.
var g2Elsewhere = map[string]string{
	"teamtailor-api-key":          "rejected by api.teamtailor.com: revoked, or a key of the North America stack (api.na.teamtailor.com)",
	"gusto-api-token":             "rejected by api.gusto.com: revoked, a demo token (api.gusto-demo.com), or an OAuth client secret",
	"rippling-api-token":          "rejected by the REST API: revoked or expired (30 days unused), or a token without the companies.read scope",
	"mailgun-api-key-v2":          "rejected by the US region: revoked, a key of the EU region (api.eu.mailgun.net), or a domain sending key (sends only)",
	"constant-contact-credential": "rejected by the v3 API: revoked or expired, or a client secret (only access tokens read the account)",
	"clio-api-credential":         "rejected by app.clio.com: revoked, a client secret, or a token of the EU, CA or AU region",
	"make-api-token":              "rejected by eu1.make.com: revoked, or a token of another zone (eu2, us1, us2)",
	"pipedream-api-key":           "rejected by /users/me: revoked, or an OAuth client secret",
	"smartrecruiters-smarttoken":  "rejected by the Job API: revoked, a partner key, or a key without the jobs scope",
	"smartrecruiters-api-key":     "rejected by the Job API: revoked, or a key without the jobs scope",
	"dialpad-api-key":             "rejected by dialpad.com: revoked, or a key of the sandbox (sandbox.dialpad.com)",
	"workable-api-token":          "rejected by /accounts: revoked, or a token without the r_jobs scope",
}

// g2Interpret: documented answers that need the status and the body.
var g2Interpret = map[string]func(Response) (Status, string){
	// 401 is a bad key; a bad key also gets 403 "Authentication
	// incorrect", while other 403s are the account's API settings
	"lever-api-key": func(r Response) (Status, string) {
		switch {
		case r.Status == 401:
			return Revoked, "HTTP 401"
		case r.Status == 403 && bytes.Contains(r.Body, []byte("Authentication incorrect")):
			return Revoked, "HTTP 403: authentication incorrect"
		case r.Status == 403:
			return Unknown, "HTTP 403: the account's API settings do not let this key read users"
		}
		return ByStatus(r)
	},
	// the gateway answers a bad or missing ra_live_ token with 401 or a
	// bare 403 {"message":"Forbidden"}
	"remote-api-token": func(r Response) (Status, string) {
		if r.Status == 403 && bytes.Contains(r.Body, []byte(`"Forbidden"`)) && len(r.Body) < 64 {
			return Revoked, "HTTP 403 Forbidden from the gateway"
		}
		if r.Status == 403 {
			return Unknown, "HTTP 403: the token may lack a scope"
		}
		return ByStatus(r)
	},
	// a missing key is 401, a wrong or deactivated one 403; other errors
	// come back as 200 with success=false
	"ashby-api-key": func(r Response) (Status, string) {
		if r.Status == 401 || r.Status == 403 {
			return Revoked, "HTTP " + itoa(r.Status)
		}
		if r.Status == 200 {
			var b struct {
				Success *bool `json:"success"`
			}
			if json.Unmarshal(r.Body, &b) != nil || b.Success == nil {
				return Unknown, "unexpected answer"
			}
			if !*b.Success {
				return Unknown, "answered success=false"
			}
			return Live, ""
		}
		return ByStatus(r)
	},
	// /users/me answers anonymous callers with 200 and a null user id
	"zendesk-oauth-token": func(r Response) (Status, string) {
		if r.Status == 200 {
			var b struct {
				User struct {
					ID any `json:"id"`
				} `json:"user"`
			}
			if json.Unmarshal(r.Body, &b) != nil || b.User.ID == nil {
				return Unknown, "answered as an anonymous user"
			}
			return Live, ""
		}
		if r.Status == 401 || r.Status == 403 {
			return Unknown, "rejected: the token is revoked or belongs to another Zendesk account"
		}
		return ByStatus(r)
	},
}

// g2NotHost: subdomains of the provider that are not a customer account.
var g2NotHost = map[string]bool{"www": true, "api": true, "app": true, "developer": true, "support": true, "help": true, "status": true}

func init() {
	identityFields["lever-api-key"] = []string{"data[].email"}
	identityFields["teamtailor-api-key"] = []string{"data.attributes.name"}
	identityFields["rippling-api-token"] = []string{"results[].name"}
	identityFields["gusto-api-token"] = []string{"resource.type", "resource_owner.type", "scope"}
	identityFields["remote-api-token"] = []string{"data.company.name", "data.user.email"}
	identityFields["finch-access-token"] = []string{"connection_type", "customer_email", "products[]"}
	identityFields["mailgun-api-key-v2"] = []string{"items[].name"}
	identityFields["drip-api-token"] = []string{"users[].email"}
	identityFields["campaign-monitor-api-key"] = []string{"[].Name"}
	identityFields["constant-contact-credential"] = []string{"organization_name"}
	identityFields["signwell-api-key"] = []string{"user.email", "account.name", "role"}
	identityFields["clio-api-credential"] = []string{"data.name", "data.email"}
	identityFields["dialpad-api-key"] = []string{"name"}
	identityFields["make-api-token"] = []string{"authUser.email"}
	identityFields["workable-api-token"] = []string{"accounts[].subdomain"}
	identityFields["acuity-api-key"] = []string{"email", "name"}
	identityFields["bamboohr-api-key"] = []string{"name", "domain"}
	identityFields["zendesk-oauth-token"] = []string{"user.email", "user.role"}
	identityFields["ashby-api-key"] = []string{"header:Ashby-Version"}

	elsewhere := func(why string) func(Response) (Status, string) {
		return func(r Response) (Status, string) {
			if r.Status == 401 || r.Status == 403 {
				return Unknown, why
			}
			return ByStatus(r)
		}
	}
	for _, c := range g2Checks {
		if _, has := registry[c.detector]; has {
			continue
		}
		v := c.verifier()
		if v == nil {
			continue
		}
		v.Control = true
		if why, ok := g2Elsewhere[c.detector]; ok {
			v.Interpret = elsewhere(why)
		}
		if f, ok := g2Interpret[c.detector]; ok {
			v.Interpret = f
		}
		if c.detector == "remote-api-token" {
			build := v.Build
			v.Build = func(in Input) (Request, error) {
				if strings.HasPrefix(in.Secret, "ra_test_") {
					return Request{}, errSkip("a sandbox ra_test_ token: it only works on gateway.remote-sandbox.com")
				}
				return build(in)
			}
		}
		Register(v)
	}
	for _, c := range g2Paired {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			Register(v)
		}
	}
	for _, c := range g2Hosts {
		if _, has := registry[c.detector]; has {
			continue
		}
		v := c.verifier()
		if v == nil {
			continue
		}
		v.Control = true
		if f, ok := g2Interpret[c.detector]; ok {
			v.Interpret = f
		}
		build := v.Build
		v.Build = func(in Input) (Request, error) {
			if g2NotHost[strings.ToLower(in.Pair)] {
				return Request{}, errSkip("the name found next to the key is not an account subdomain")
			}
			return build(in)
		}
		v.OptIn, v.OptInClass = true, "hosts"
		v.OptInReason = "the check goes to the account's own subdomain found next to the key; jsift --verify runs it"
		Register(v)
	}
	for _, c := range g2Post {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifierWith("POST", c.body); v != nil {
			v.Control = true
			if f, ok := g2Interpret[c.detector]; ok {
				v.Interpret = f
			}
			Register(v)
		}
	}
	noCheck("no documented read-only check, or one that needs a companion value (ID, host or signature)",
		"greenhouse-api-key", "personio-client-secret", "hibob-service-user-token", "deel-api-token",
		"workday-client-secret", "factorial-api-key", "paylocity-client-secret", "xero-client-secret",
		"quickbooks-client-secret", "sage-client-secret", "zoho-client-secret", "expensify-partner-secret",
		"billcom-api-credential", "merge-api-key", "merge-account-token", "finch-client-secret",
		"plaid-processor-token", "outreach-oauth-secret", "gong-access-key-secret", "clari-api-token",
		"chorus-api-token", "hubspot-cli-personal-access-key", "kustomer-api-key", "gladly-api-token",
		"tawkto-api-key", "zendesk-sunshine-secret", "heap-api-key", "hotjar-client-secret", "logrocket-api-key", "ironclad-api-token",
		"twilio-api-key-secret", "tray-io-token", "zapier-deploy-key")
	noCheck("the API host is per account (subdomain)", "freshsales-api-key")
	noCheck("the API is GraphQL over POST", "waveapps-access-token")
	noCheck("a signing secret has no provider to ask", "docusign-connect-hmac-key", "zoom-webhook-secret-token",
		"zoom-sdk-secret", "n8n-encryption-key")
	noCheck("public by design; the check would only show the key is live", "segment-write-key")
}
