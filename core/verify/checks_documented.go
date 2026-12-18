package verify

import "strings"

// Read-only checks, one GET per provider. Each endpoint comes from
// the provider's own documentation and was kept only after a
// syntactically valid made-up key was sent to it and the provider answered
// with an authentication error; a host that no longer resolves, a path
// that answers 404, and any answer that does not depend on the key were
// recorded in Never with the reason instead. Checks run with a control
// request.
var k1Checks = []simpleCheck{
	{"ai21-api-key", "ai21", "https://api.ai21.com/studio/v1/library/files", []string{"Authorization", "Bearer {secret}"}},
	{"anthropic-oauth-token", "anthropic", "https://api.anthropic.com/v1/models", []string{"Authorization", "Bearer {secret}", "anthropic-version", "2023-06-01"}},
	{"asaas-api-key", "asaas", "https://api.asaas.com/v3/myAccount", []string{"access_token", "{secret}"}},
	{"bird-messagebird-api-key", "messagebird", "https://rest.messagebird.com/balance", []string{"Authorization", "AccessKey {secret}"}},
	{"brave-search-api-key", "brave", "https://api.search.brave.com/res/v1/web/search?q=jsift", []string{"X-Subscription-Token", "{secret}", "Accept", "application/json"}},
	{"brex-access-token", "brex", "https://platform.brexapis.com/v2/users/me", []string{"Authorization", "Bearer {secret}"}},
	{"codecov-token", "codecov", "https://api.codecov.io/api/v2/github/codecov/repos/", []string{"Authorization", "Bearer {secret}"}},
	{"configcat-sdk-key", "configcat", "https://cdn-global.configcat.com/configuration-files/{secret}/config_v6.json", []string{}},
	{"covalent-api-key", "covalent", "https://api.covalenthq.com/v1/chains/", []string{"Authorization", "Bearer {secret}"}},
	{"coze-personal-access-token", "coze", "https://api.coze.com/v1/workspaces", []string{"Authorization", "Bearer {secret}"}},
	{"crossmint-api-key", "crossmint", "https://www.crossmint.com/api/2022-06-09/collections/", []string{"X-API-KEY", "{secret}"}},
	{"cursor-api-key", "cursor", "https://api.cursor.com/teams/members", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"dashscope-api-key", "dashscope", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1/models", []string{"Authorization", "Bearer {secret}"}},
	{"datadog-identifiable-token", "datadog", "https://api.datadoghq.com/api/v1/validate", []string{"DD-API-KEY", "{secret}"}},
	{"daytona-api-key", "daytona", "https://app.daytona.io/api/sandbox", []string{"Authorization", "Bearer {secret}"}},
	{"devcycle-sdk-key", "devcycle", "https://config-cdn.devcycle.com/config/v1/server/{secret}.json", []string{}},
	{"devin-api-key", "devin", "https://api.devin.ai/v1/sessions", []string{"Authorization", "Bearer {secret}"}},
	{"discord-api-token", "discord", "https://discord.com/api/v10/users/@me", []string{"Authorization", "Bot {secret}"}},
	{"fal-api-key", "fal", "https://rest.alpha.fal.ai/billing/user_balance", []string{"Authorization", "Key {secret}"}},
	{"folk-api-key", "folk", "https://api.folk.app/v1/users/me", []string{"Authorization", "Bearer {secret}"}},
	{"foxglove-api-key", "foxglove", "https://api.foxglove.dev/v1/me", []string{"Authorization", "Bearer {secret}"}},
	{"friendli-token", "friendli", "https://api.friendli.ai/dedicated/v1/endpoints", []string{"Authorization", "Bearer {secret}"}},
	{"gamma-api-key", "gamma", "https://public-api.gamma.app/v0.2/generations/abcdefghij", []string{"X-API-KEY", "{secret}"}},
	{"greptile-api-key", "greptile", "https://api.greptile.com/v2/repositories/github%3Amain%3Aa%2Fb", []string{"Authorization", "Bearer {secret}"}},
	{"helicone-api-key", "helicone", "https://api.helicone.ai/v1/key/info", []string{"Authorization", "Bearer {secret}"}},
	{"here-api-key", "here", "https://geocode.search.hereapi.com/v1/geocode?q=berlin&apiKey={secret}", []string{}},
	{"incidentio-api-key", "incidentio", "https://api.incident.io/v2/incidents?page_size=1", []string{"Authorization", "Bearer {secret}"}},
	{"kagi-api-key", "kagi", "https://kagi.com/api/v0/search?q=jsift", []string{"Authorization", "Bot {secret}"}},
	{"liveblocks-secret-key", "liveblocks", "https://api.liveblocks.io/v2/rooms?limit=1", []string{"Authorization", "Bearer {secret}"}},
	{"magic-secret-key", "magic", "https://api.magic.link/v1/admin/auth/user/get?issuer=did%3Aethr%3A0x0", []string{"X-Magic-Secret-Key", "{secret}"}},
	{"maptiler-api-key", "maptiler", "https://api.maptiler.com/geocoding/berlin.json?key={secret}", []string{}},
	{"metaapi-key", "metaapi", "https://mt-provisioning-api-v1.agiliumtrade.agiliumtrade.ai/users/current/accounts", []string{"auth-token", "{secret}"}},
	{"mezmo-iam-key", "mezmo", "https://api.mezmo.com/v1/config/view", []string{"servicekey", "{secret}"}},
	{"new-relic-user-api-key", "newrelic", "https://api.newrelic.com/v2/users.json", []string{"X-Api-Key", "{secret}"}},
	{"newrelic-admin-key", "newrelic", "https://api.newrelic.com/v2/users.json", []string{"X-Api-Key", "{secret}"}},
	{"ngrok-personal-access-token", "ngrok", "https://api.ngrok.com/endpoints", []string{"Authorization", "Bearer {secret}", "Ngrok-Version", "2"}},
	{"nomic-api-key", "nomic", "https://api-atlas.nomic.ai/v1/user/", []string{"Authorization", "Bearer {secret}"}},
	{"novita-ai-api-key", "novita", "https://api.novita.ai/v3/user", []string{"Authorization", "Bearer {secret}"}},
	{"nylas-api-key.1", "nylas", "https://api.us.nylas.com/v3/grants?limit=1", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"nytimes-access-token", "nytimes", "https://api.nytimes.com/svc/books/v3/lists/names.json?api-key={secret}", []string{}},
	{"onfido-api-token", "onfido", "https://api.eu.onfido.com/v3.6/applicants", []string{"Authorization", "Token token={secret}"}},
	{"paddle-api-key", "paddle", "https://api.paddle.com/event-types", []string{"Authorization", "Bearer {secret}"}},
	{"pinata-key", "pinata", "https://api.pinata.cloud/data/testAuthentication", []string{"Authorization", "Bearer {secret}"}},
	{"pleo-api-key", "pleo", "https://external.pleo.io/v1/expenses?limit=1", []string{"Authorization", "Bearer {secret}"}},
	{"polar-access-token", "polar", "https://api.polar.sh/v1/users/me", []string{"Authorization", "Bearer {secret}"}},
	{"posthog-oauth-access-token", "posthog", "https://us.posthog.com/api/users/@me/", []string{"Authorization", "Bearer {secret}"}},
	{"proof-api-key", "proof", "https://api.notarize.com/v1/transactions", []string{"ApiKey", "{secret}"}},
	{"qovery-api-token", "qovery", "https://api.qovery.com/organization", []string{"Authorization", "Bearer {secret}"}},
	{"radar-secret-key", "radar", "https://api.radar.io/v1/geocode/forward?query=berlin", []string{"Authorization", "{secret}"}},
	{"rainforest-pay-key", "rainforestpay", "https://api.rainforestpay.com/v1/merchants", []string{"Authorization", "Bearer {secret}"}},
	{"rho-access-token", "rho", "https://api.rho.co/accounts", []string{"Authorization", "Bearer {secret}"}},
	{"runway-api-key", "runway", "https://api.dev.runwayml.com/v1/organization", []string{"Authorization", "Bearer {secret}", "X-Runway-Version", "2024-11-06"}},
	{"samsara-api-token", "samsara", "https://api.samsara.com/fleet/vehicles?limit=1", []string{"Authorization", "Bearer {secret}"}},
	{"stackhawk-api-key", "stackhawk", "https://api.stackhawk.com/api/v1/auth/login", []string{"X-ApiKey", "{secret}"}},
	{"stripe-org-key", "stripe", "https://api.stripe.com/v1/account", []string{"Authorization", "Bearer {secret}"}},
	{"thunderstore-token", "thunderstore", "https://thunderstore.io/api/experimental/current-user/", []string{"Authorization", "Bearer {secret}"}},
	{"tinybird-token", "tinybird", "https://api.tinybird.co/v0/tokens", []string{"Authorization", "Bearer {secret}"}},
	{"trendmicro-api-key", "trendmicro", "https://api.xdr.trendmicro.com/v3.0/healthcheck/connectivity", []string{"Authorization", "Bearer {secret}"}},
	{"triggerdev-key", "triggerdev", "https://api.trigger.dev/api/v1/whoami", []string{"Authorization", "Bearer {secret}"}},
	{"vast-ai-api-key", "vastai", "https://console.vast.ai/api/v0/users/current/", []string{"Authorization", "Bearer {secret}"}},
	{"vectara-api-key", "vectara", "https://api.vectara.io/v2/corpora", []string{"x-api-key", "{secret}", "Accept", "application/json"}},
	{"volcengine-ark-api-key", "volcengine", "https://ark.cn-beijing.volces.com/api/v3/models", []string{"Authorization", "Bearer {secret}"}},
	{"workato-developer-api-token", "workato", "https://www.workato.com/api/users/me", []string{"Authorization", "Bearer {secret}"}},
	{"zoho-oauth-token", "zoho", "https://www.zohoapis.com/crm/v2/users?type=CurrentUser", []string{"Authorization", "Zoho-oauthtoken {secret}"}},
}

// k1PostChecks: checks whose only documented read is a
// POST - a viewer query on a GraphQL API, or a listing call that takes its
// arguments in the body. None of them writes.
var k1PostChecks = []postCheck{
	{simpleCheck{"defined-api-key", "defined", "https://graph.defined.fi/graphql", []string{"Authorization", "{secret}", "Content-Type", "application/json"}}, `{"query":"{getNetworks{name}}"}`},
	{simpleCheck{"highnote-secret-live-key", "highnote", "https://api.us.highnote.com/graphql", []string{"Authorization", "Basic {b64:{secret}:}", "Content-Type", "application/json"}}, `{"query":"{__typename}"}`},
	{simpleCheck{"runpod-api-key", "runpod", "https://api.runpod.io/graphql?api_key={secret}", []string{"Content-Type", "application/json"}}, `{"query":"query{myself{id}}"}`},
	{simpleCheck{"scalingo-token", "scalingo", "https://auth.scalingo.com/v1/tokens/exchange", []string{"Authorization", "Basic {b64::{secret}}"}}, `{}`},
	{simpleCheck{"unkey-root-key", "unkey", "https://api.unkey.com/v2/apis.listKeys", []string{"Authorization", "Bearer {secret}", "Content-Type", "application/json"}}, `{"apiId":"api_jsiftprobe"}`},
}

// k1Reject: providers here that answer a wrong key with a status
// other than 401. Each pair is the status the probe saw and a phrase of
// that answer's body; only both together read as a rejection, so a 403 that
// means a rate limit or a geographic block still reads as unknown.
var k1Reject = map[string]struct {
	status int
	body   string
}{
	"brave-search-api-key":        {422, "api key is invalid"},
	"brex-access-token":           {403, "invalid or revoked token"},
	"configcat-sdk-key":           {403, "accessdenied"},
	"crossmint-api-key":           {403, "api key"},
	"datadog-identifiable-token":  {403, "forbidden"},
	"devcycle-sdk-key":            {403, "accessdenied"},
	"devin-api-key":               {403, "unauthorized"},
	"liveblocks-secret-key":       {403, "secret key"},
	"maptiler-api-key":            {403, "invalid key"},
	"mezmo-iam-key":               {400, "servicekey"},
	"ngrok-personal-access-token": {403, "invalid"},
	"novita-ai-api-key":           {403, "invalid_api_key"},
	"paddle-api-key":              {403, "authentication_"},
	"tinybird-token":              {403, "authentication token"},
}

func init() {
	for _, c := range k1Checks {
		if _, has := registry[c.detector]; has {
			continue
		}
		v := c.verifier()
		if v == nil {
			continue
		}
		v.Control = true
		if rj, ok := k1Reject[c.detector]; ok {
			st, phrase := rj.status, rj.body
			v.Interpret = func(r Response) (Status, string) {
				if r.Status == st && strings.Contains(strings.ToLower(string(r.Body)), phrase) {
					return Revoked, "HTTP " + itoa(st) + ": the key was not accepted"
				}
				return ByStatus(r)
			}
		}
		Register(v)
	}
	for _, c := range k1PostChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifierWith("POST", c.body); v != nil {
			v.Control = true
			Register(v)
		}
	}
}
