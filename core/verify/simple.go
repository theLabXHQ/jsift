package verify

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
)

// Simple read-only checks: one GET to the provider's own API with the key
// in a header (or, where the provider offers nothing else, in the URL).
// Endpoints are facts about each provider's API, cross-checked against the
// providers' own documentation (method, URL and header of each check are
// public API facts; no third-party verifier code was copied). Each was reviewed: no state change,
// no cost, no third-party host, no sandbox-only host that would mislabel a
// live key. 200 means live, 401 revoked; anything else is unknown.

type simpleCheck struct {
	detector, provider, url string
	headers                 []string // name, value pairs; {secret} is replaced
}

var simpleChecks = []simpleCheck{
	{"alchemy-api-key", "alchemy", "https://eth-mainnet.g.alchemy.com/v2/{secret}", []string{}},
	{"apify-api-token", "apify", "https://api.apify.com/v2/acts?token={secret}", []string{}},
	{"assemblyai-api-key", "assemblyai", "https://api.assemblyai.com/v2/transcript", []string{"Authorization", "{secret}"}},
	{"bannerbear-api-key", "bannerbear", "https://api.bannerbear.com/v2/auth", []string{"Authorization", "Bearer {secret}"}},
	{"baseten-api-key", "baseten", "https://api.baseten.co/v1/users/me", []string{"Authorization", "Bearer {secret}"}},
	{"bugsnag-api-key", "bugsnag", "https://api.bugsnag.com/user/organizations?admin", []string{"Content-Type", "application/json", "Authorization", "token {secret}"}},
	{"cloudsmith-api-key", "cloudsmith", "https://api.cloudsmith.io/v1/user/self/", []string{"Accept", "application/json", "X-Api-Key", "{secret}"}},
	{"contentful-pat", "contentfulpersonalaccesstoken", "https://api.contentful.com/organizations", []string{"Authorization", "Bearer {secret}"}},
	{"deepgram-api-key", "deepgram", "https://api.deepgram.com/v1/projects", []string{"Content-Type", "application/json", "Authorization", "Token {secret}"}},
	{"deepseek-api-key", "deepseek", "https://api.deepseek.com/user/balance", []string{"Content-Type", "application/json; charset=utf-8", "Authorization", "Bearer {secret}"}},
	{"duffel-api-token", "duffeltoken", "https://api.duffel.com/identity/customer/users?limit=1", []string{"Authorization", "Bearer {secret}", "Duffel-Version", "v2", "Accept", "application/json"}},
	{"etherscan-api-key", "etherscan", "https://api.etherscan.io/api?module=account&action=balance&address=0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae&tag=latest&apikey={secret}", []string{}},
	{"fireworks-api-key", "fireworks", "https://api.fireworks.ai/inference/v1/models", []string{"Authorization", "Bearer {secret}"}},
	{"fleetbase-api-key", "fleetbase", "https://api.fleetbase.io/v1/contacts/", []string{"Authorization", "Bearer {secret}"}},
	{"flexport-api-key", "flexport", "https://logistics-api.flexport.com/logistics/api/2024-04/webhooks", []string{"Authorization", "Bearer {secret}"}},
	{"flutterwave-secret-key", "flutterwave", "https://api.flutterwave.com/v3/subaccounts", []string{"Authorization", "Bearer {secret}"}},
	{"frameio-token", "frameio", "https://api.frame.io/v2/me", []string{"Content-Type", "application/json", "Authorization", "Bearer {secret}"}},
	{"gocardless-access-token", "gocardless", "https://api.gocardless.com/customers/", []string{"Content-Type", "application/json", "Authorization", "Bearer {secret}", "GoCardless-Version", "2015-07-06"}},
	{"google-oauth-access-token", "googleoauth2", "https://www.googleapis.com/oauth2/v3/tokeninfo?access_token={secret}", []string{}},
	{"harness-token", "harness", "https://app.harness.io/ng/api/user/currentUser", []string{"x-api-key", "{secret}"}},
	{"honeycomb-api-key", "honeycomb", "https://api.honeycomb.io/1/auth", []string{"X-Honeycomb-Team", "{secret}"}},
	{"intercom-access-token", "intercom", "https://api.intercom.io/contacts?per_page=5", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"klaviyo-private-key", "klaviyo", "https://a.klaviyo.com/api/profiles", []string{"Revision", "2023-02-22", "Authorization", "Klaviyo-API-Key {secret}"}},
	{"langsmith-api-key", "langsmith", "https://api.smith.langchain.com/api/v1/api-key", []string{"X-API-Key", "{secret}"}},
	{"miro-access-token", "miro", "https://api.miro.com/v1/users/me", []string{"Accept", "application/json", "Authorization", "Bearer {secret}"}},
	{"nylas-api-key", "nylas", "https://api.nylas.com/account", []string{"Accept", "application/vnd.nylas+json; version=3", "Authorization", "Bearer {secret}"}},
	{"onesignal-api-key", "onesignal", "https://onesignal.com/api/v1/apps", []string{"Accept", "application/vnd.onesignal+json; version=3", "Authorization", "Basic {secret}"}},
	{"opsgenie-api-key", "opsgenie", "https://api.opsgenie.com/v2/account", []string{"Authorization", "GenieKey {secret}"}},
	{"paystack-secret-key", "paystack", "https://api.paystack.co/customer", []string{"Authorization", "Bearer {secret}"}},
	{"photoroom-api-key", "photoroom", "https://image-api.photoroom.com/v1/account", []string{"x-api-key", "{secret}"}},
	{"pinecone-api-key", "pinecone", "https://api.pinecone.io/indexes", []string{"Api-Key", "{secret}", "X-Pinecone-Api-Version", "2025-10", "Accept", "application/json"}},
	{"pipedream-webhook", "pipedream", "https://api.pipedream.com/v1/users/me", []string{"Authorization", "Bearer {secret}"}},
	{"posthog-secret-key", "posthog", "https://app.posthog.com/api/event/?personal_api_key={secret}", []string{"Content-Type", "application/json"}},
	{"pulumi-access-token", "pulumi", "https://api.pulumi.com/api/user/stacks", []string{"Accept", "application/vnd.pulumi+8", "Content-Type", "application/json", "Authorization", "token {secret}"}},
	{"pushbullet-token", "pushbulletapikey", "https://api.pushbullet.com/v2/users/me", []string{"Access-Token", "{secret}"}},
	{"recharge-api-key", "rechargepayments", "https://api.rechargeapps.com/token_information", []string{"Content-Type", "application/json", "X-Recharge-Access-Token", "{secret}"}},
	{"resend-api-key", "resend", "https://api.resend.com/api-keys", []string{"Authorization", "Bearer {secret}"}},
	{"rootly-api-key", "rootly", "https://api.rootly.com/v1/incidents", []string{"Authorization", "Bearer {secret}"}},
	{"rubygems-api-key", "rubygems", "https://rubygems.org/api/v1/gems.json", []string{"Accept", "*/*", "Authorization", "{secret}"}},
	{"saladcloud-api-key", "saladcloudapikey", "https://api.salad.com/api/public", []string{"Salad-Api-Key", "{secret}"}},
	{"scaleway-secret-key", "scalewaykey", "https://api.scaleway.com/instance/v1/zones/fr-par-1/servers", []string{"X-Auth-Token", "{secret}"}},
	{"shippo-api-token", "shippo", "https://api.goshippo.com/shippo-accounts?page=1&results=1", []string{"Authorization", "ShippoToken {secret}"}},
	{"snyk-token", "snykkey", "https://snyk.io/api/v1/user/me", []string{"Authorization", "token {secret}"}},
	{"spectralops-token", "spectralops", "https://get.spectralops.io/api/v1/users", []string{"Authorization", "Bearer {secret}"}},
	{"squarespace-api-key", "squarespace", "https://api.squarespace.com/1.0/profiles?sortField=email&sortDirection=asc&filter=isCustomer,true;hasAccount,true", []string{"Authorization", "Bearer {secret}"}},
	{"telnyx-api-key", "telnyx", "https://api.telnyx.com/v2/messaging_profiles", []string{"Accept", "application/vnd.telnyx+json; version=3", "Authorization", "Bearer {secret}"}},
	{"terraform-cloud-token", "terraformcloudpersonaltoken", "https://app.terraform.io/api/v2/account/details", []string{"Authorization", "Bearer {secret}"}},
	{"typeform-api-token", "typeform", "https://api.typeform.com/me", []string{"Authorization", "Bearer {secret}"}},
	{"ubidots-token", "ubidots", "https://industrial.api.ubidots.com/api/v1.6/variables/", []string{"Content-Type", "application/json", "X-Auth-Token", "{secret}"}},
	{"vultr-api-key", "vultrapikey", "https://api.vultr.com/v2/account", []string{"Authorization", "Bearer {secret}"}},
	{"xai-api-key", "xai", "https://api.x.ai/v1/api-key", []string{"Content-Type", "application/json", "Authorization", "Bearer {secret}"}},
	{"deno-deploy-token", "deno", "https://api.deno.com/user", []string{"Authorization", "Bearer {secret}"}},
	{"gemini-auth-key", "gemini", "https://generativelanguage.googleapis.com/v1/models", []string{"X-goog-api-key", "{secret}"}},
	{"heroku-api-key-legacy", "heroku", "https://api.heroku.com/account", []string{"Accept", "application/vnd.heroku+json; version=3", "Authorization", "Bearer {secret}"}},
	{"huggingface-org-token", "huggingface", "https://huggingface.co/api/whoami-v2", []string{"Authorization", "Bearer {secret}"}},
	{"kong-konnect-token", "konghq", "https://global.api.konghq.com/v3/organizations/me", []string{"Authorization", "Bearer {secret}"}},
	{"pinecone-api-key-legacy", "pinecone", "https://api.pinecone.io/indexes", []string{"Api-Key", "{secret}", "X-Pinecone-Api-Version", "2025-10", "Accept", "application/json"}},
	{"twitter-bearer-token", "twitter", "https://api.twitter.com/2/tweets/20", []string{"Authorization", "Bearer {secret}"}},
}

func (c simpleCheck) verifier() *Verifier { return c.verifierWith("GET", "") }

// verifierWith builds the check for a method and body template; a POST is
// only made for checks reviewed as read-only (postChecks).
func (c simpleCheck) verifierWith(method, body string) *Verifier {
	u, err := url.Parse(strings.NewReplacer("{secret}", "SECRET", "{pair}", "PAIR").Replace(c.url))
	if err != nil {
		return nil
	}
	inURL := strings.Contains(c.url, "{secret}")
	path := u.Path
	if inURL && strings.Contains(path, "SECRET") {
		path = strings.Replace(path, "SECRET", "{secret}", 1)
	}
	if i := strings.Index(path, "PAIR"); i >= 0 {
		path = path[:i] // the companion is a path segment: allow the prefix
		if j := strings.Index(path, "{secret}"); j >= 0 {
			path = path[:j]
		}
	}
	paired := strings.Contains(c.url+body, "{pair}") || strings.Contains(strings.Join(c.headers, " "), "{pair}")
	form := strings.Contains(strings.ToLower(strings.Join(c.headers, " ")), "x-www-form-urlencoded")
	hostPair := strings.Contains(u.Host, "PAIR")
	anyHost := u.Host == "PAIR"
	hdrs, raw, prov := c.headers, c.url, c.provider
	interpret := ByStatus
	if paired {
		interpret = func(r Response) (Status, string) {
			if r.Status == 401 || r.Status == 403 {
				return Unknown, "rejected: the key or the value found next to it is wrong"
			}
			return ByStatus(r)
		}
	}
	return &Verifier{
		Detector: c.detector, Provider: c.provider,
		Endpoint: Endpoint{Method: method, Host: u.Host, Path: path, SecretInURL: inURL, ReadOnlyPost: method == "POST"},
		Build: func(in Input) (Request, error) {
			if paired && in.Pair == "" {
				return Request{}, errSkip("needs the second value of a " + prov + " credential (an ID next to the key); none found")
			}
			if anyHost && !validHost(in.Pair) {
				return Request{}, errSkip("the host found next to the key is not a host name")
			}
			if hostPair && !anyHost && !dnsLabel(in.Pair) {
				return Request{}, errSkip("the account name found next to the key is not a host label")
			}
			h := map[string]string{}
			for i := 0; i+1 < len(hdrs); i += 2 {
				h[hdrs[i]] = expandHeader(strings.ReplaceAll(hdrs[i+1], "{pair}", in.Pair), in.Secret)
			}
			u := strings.Replace(raw, "{secret}", url.QueryEscape(in.Secret), 1)
			if anyHost {
				u = strings.Replace(u, "{pair}", in.Pair, 1) // validated host[:port]
			} else {
				u = strings.Replace(u, "{pair}", url.QueryEscape(in.Pair), 1)
			}
			b := body
			if b != "" {
				esc := jsonEscape
				if form {
					esc = url.QueryEscape
				}
				b = strings.NewReplacer("{secret}", esc(in.Secret), "{pair}", esc(in.Pair)).Replace(b)
			}
			return Request{Method: method, URL: u, Header: h, Body: b}, nil
		},
		Interpret: interpret,
	}
}

func jsonEscape(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

// expandHeader fills {secret} in a header template; {b64:...} is replaced
// by the base64 of its filled content (HTTP basic auth: "{b64:{secret}:}").
func expandHeader(tmpl, secret string) string {
	if i := strings.Index(tmpl, "{b64:"); i >= 0 {
		if j := strings.LastIndex(tmpl, "}"); j > i+5 {
			inner := strings.ReplaceAll(tmpl[i+5:j], "{secret}", secret)
			return strings.ReplaceAll(tmpl[:i], "{secret}", secret) + base64.StdEncoding.EncodeToString([]byte(inner)) + strings.ReplaceAll(tmpl[j+1:], "{secret}", secret)
		}
	}
	return strings.ReplaceAll(tmpl, "{secret}", secret)
}

func init() {
	for _, c := range simpleChecks {
		if _, has := registry[c.detector]; has {
			continue // a hand-written verifier wins
		}
		if v := c.verifier(); v != nil {
			Register(v)
		}
	}
}
