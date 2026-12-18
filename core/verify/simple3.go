package verify

import (
	"bytes"
	"strings"
)

// Hand-written checks: more providers, or another credential of one
// already covered. Same rules as simple2.go (documented read endpoints, one
// global host, no credits), plus read-only POSTs (a GraphQL viewer query,
// Dropbox's get_current_account, a client-credentials token) and two-part
// checks whose second value is found next to the key.
var manualChecks2 = []simpleCheck{
	{"together-ai-key", "together", "https://api.together.xyz/v1/models", []string{"Authorization", "Bearer {secret}"}},
	{"e2b-api-key", "e2b", "https://api.e2b.dev/sandboxes", []string{"X-API-Key", "{secret}"}},
	{"cartesia-api-key", "cartesia", "https://api.cartesia.ai/voices", []string{"X-API-Key", "{secret}", "Cartesia-Version", "2024-06-10"}},
	{"neon-api-key", "neon", "https://console.neon.tech/api/v2/projects?limit=1", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"flyio-access-token", "flyio", "https://api.machines.dev/v1/apps?org_slug=personal", []string{"Authorization", "Bearer {secret}"}},
	{"flyio-token", "flyio", "https://api.machines.dev/v1/apps?org_slug=personal", []string{"Authorization", "{secret}"}},
	{"elastic-cloud-key", "elasticcloud", "https://api.elastic-cloud.com/api/v1/deployments", []string{"Authorization", "ApiKey {secret}"}},
	{"segment-public-api-token", "segment", "https://api.segmentapis.com/", []string{"Authorization", "Bearer {secret}"}},
	{"brevo-api-key", "brevo", "https://api.brevo.com/v3/account", []string{"api-key", "{secret}", "Accept", "application/json"}},
	{"messagebird-key", "messagebird", "https://rest.messagebird.com/balance", []string{"Authorization", "AccessKey {secret}"}},
	{"webex-key", "webex", "https://webexapis.com/v1/people/me", []string{"Authorization", "Bearer {secret}"}},
	{"figma-token-other", "figma", "https://api.figma.com/v1/me", []string{"X-Figma-Token", "{secret}"}},
	{"airtable-api-key", "airtable", "https://api.airtable.com/v0/meta/whoami", []string{"Authorization", "Bearer {secret}"}},
	{"cloudflare-origin-ca-key", "cloudflare", "https://api.cloudflare.com/client/v4/certificates?zone_id=a", []string{"X-Auth-User-Service-Key", "{secret}"}},
	{"cloudflare-ca-key", "cloudflare", "https://api.cloudflare.com/client/v4/certificates?zone_id=a", []string{"X-Auth-User-Service-Key", "{secret}"}},
	{"carboninterface-key", "carboninterface", "https://www.carboninterface.com/api/v1/auth", []string{"Authorization", "Bearer {secret}"}},
	{"mergify-key", "mergify", "https://api.mergify.com/v1/application", []string{"Authorization", "Bearer {secret}"}},
	{"prefect-api-token", "prefect", "https://api.prefect.cloud/api/me/", []string{"Authorization", "Bearer {secret}"}},
	{"yandex-iam-token", "yandexcloud", "https://resource-manager.api.cloud.yandex.net/resource-manager/v1/clouds", []string{"Authorization", "Bearer {secret}"}},
	{"yandex-passport-oauth-token", "yandex", "https://login.yandex.ru/info?format=json", []string{"Authorization", "OAuth {secret}"}},
	{"gumroad-key", "gumroad", "https://api.gumroad.com/v2/user?access_token={secret}", []string{}},
	{"adafruit-io-key", "adafruit", "https://io.adafruit.com/api/v2/user", []string{"X-AIO-Key", "{secret}"}},
	{"adafruit-api-key", "adafruit", "https://io.adafruit.com/api/v2/user", []string{"X-AIO-Key", "{secret}"}},
	{"ably-api-key", "ably", "https://rest.ably.io/channels?limit=1", []string{"Authorization", "Basic {b64:{secret}}"}},
	{"facebook-access-token", "facebook", "https://graph.facebook.com/me?access_token={secret}", []string{}},
	{"mailjetsms-key", "mailjet", "https://api.mailjet.com/v4/sms?limit=1", []string{"Authorization", "Bearer {secret}"}},
	// two-part: {pair} is found next to the key
	{"datadogtoken-app-key", "datadog", "https://api.datadoghq.com/api/v1/org", []string{"DD-APPLICATION-KEY", "{secret}", "DD-API-KEY", "{pair}"}},
	{"langfuse-secret-key", "langfuse", "https://cloud.langfuse.com/api/public/projects", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
	{"clickhouse-cloud-key", "clickhouse", "https://api.clickhouse.cloud/v1/organizations", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
}

var manualPosts2 = []postCheck{
	{simpleCheck{"nvidia-api-key", "nvidia", "https://api.ngc.nvidia.com/v3/keys/get-caller-info", []string{"Content-Type", "application/x-www-form-urlencoded"}}, "credentials={secret}"},
	{simpleCheck{"wandb-api-key", "wandb", "https://api.wandb.ai/graphql", []string{"Content-Type", "application/json", "Authorization", "Basic {b64:api:{secret}}"}}, `{"query":"query Viewer { viewer { id } }"}`},
	{simpleCheck{"weights-and-biases-api-key", "wandb", "https://api.wandb.ai/graphql", []string{"Content-Type", "application/json", "Authorization", "Basic {b64:api:{secret}}"}}, `{"query":"query Viewer { viewer { id } }"}`},
	{simpleCheck{"weights-and-biases-api-key-v1", "wandb", "https://api.wandb.ai/graphql", []string{"Content-Type", "application/json", "Authorization", "Basic {b64:api:{secret}}"}}, `{"query":"query Viewer { viewer { id } }"}`},
	{simpleCheck{"linear-oauth-token", "linear", "https://api.linear.app/graphql", []string{"Content-Type", "application/json", "Authorization", "Bearer {secret}"}}, `{"query":"{ viewer { id } }"}`},
	{simpleCheck{"labelbox-api-key", "labelbox", "https://api.labelbox.com/graphql", []string{"Content-Type", "application/json", "Authorization", "Bearer {secret}"}}, `{"query":"{ user { id } }"}`},
	{simpleCheck{"wave-api-key", "wave", "https://gql.waveapps.com/graphql/public", []string{"Content-Type", "application/json", "Authorization", "Bearer {secret}"}}, `{"query":"{ user { id } }"}`},
	{simpleCheck{"dropbox-token", "dropbox", "https://api.dropboxapi.com/2/users/get_current_account", []string{"Authorization", "Bearer {secret}"}}, ""},
	{simpleCheck{"mandrill-api-key", "mandrill", "https://mandrillapp.com/api/1.0/users/info.json", []string{"Content-Type", "application/json"}}, `{"key":"{secret}"}`},
	{simpleCheck{"maxmind-license-key", "maxmind", "https://secret-scanning.maxmind.com/secrets/validate-license-key", []string{"Content-Type", "application/x-www-form-urlencoded"}}, "license_key={secret}"},
	// client-credentials tokens: the key and its pair issue an app token
	{simpleCheck{"twitter-api-key", "twitter", "https://api.twitter.com/oauth2/token", []string{"Content-Type", "application/x-www-form-urlencoded", "Authorization", "Basic {b64:{secret}:{pair}}"}}, "grant_type=client_credentials"},
	{simpleCheck{"twitter-api-secret", "twitter", "https://api.twitter.com/oauth2/token", []string{"Content-Type", "application/x-www-form-urlencoded", "Authorization", "Basic {b64:{pair}:{secret}}"}}, "grant_type=client_credentials"},
	{simpleCheck{"spotify-client-secret", "spotify", "https://accounts.spotify.com/api/token", []string{"Content-Type", "application/x-www-form-urlencoded", "Authorization", "Basic {b64:{pair}:{secret}}"}}, "grant_type=client_credentials"},
}

func init() {
	for _, c := range manualChecks2 {
		if _, has := registry[c.detector]; !has {
			if v := c.verifier(); v != nil {
				v.Control = true
				Register(v)
			}
		}
	}
	for _, c := range manualPosts2 {
		if _, has := registry[c.detector]; !has {
			if v := c.verifierWith("POST", c.body); v != nil {
				v.Control = true
				Register(v)
			}
		}
	}
	if v, ok := registry["clickhouse-cloud-key"]; ok {
		v.PairDetector = "clickhouse-cloud-key-id" // the key ID is a finding of its own
	}

	// Mailchimp: the data centre is the key's own suffix (…-us21).
	mc := simpleCheck{"mailchimp-api-key", "mailchimp", "https://{pair}.api.mailchimp.com/3.0/", []string{"Authorization", "Basic {b64:any:{secret}}"}}.verifier()
	build := mc.Build
	mc.Build = func(in Input) (Request, error) {
		i := strings.LastIndexByte(in.Secret, '-')
		if i < 0 {
			return Request{}, errSkip("no data centre suffix")
		}
		in.Pair = in.Secret[i+1:]
		return build(in)
	}
	mc.Interpret = ByStatus // the pair comes from the key itself: a 401 is the key's
	mc.Control = true
	Register(mc)

	// Endpoints that answer 200 either way and say in the body.
	sc := simpleCheck{"sonarcloud-token", "sonarcloud", "https://sonarcloud.io/api/authentication/validate", []string{"Authorization", "Bearer {secret}"}}.verifier()
	sc.Interpret = func(r Response) (Status, string) {
		switch {
		case r.Status == 200 && bytes.Contains(r.Body, []byte(`"valid":true`)):
			return Live, ""
		case r.Status == 200 && bytes.Contains(r.Body, []byte(`"valid":false`)):
			return Revoked, "token not valid"
		}
		return ByStatus(r)
	}
	Register(sc)
	vk := simpleCheck{"vk-access-token", "vk", "https://api.vk.com/method/users.get?access_token={secret}&v=5.199", []string{}}.verifier()
	vk.Interpret = func(r Response) (Status, string) {
		switch {
		case r.Status == 200 && bytes.Contains(r.Body, []byte(`"response"`)):
			return Live, ""
		case r.Status == 200 && bytes.Contains(r.Body, []byte(`"error_code":5`)):
			return Revoked, "user authorization failed"
		}
		return Unknown, "HTTP " + itoa(r.Status)
	}
	Register(vk)
	// GraphQL endpoints answer 200 with a null viewer for a bad key.
	graph := func(field string) func(Response) (Status, string) {
		return func(r Response) (Status, string) {
			switch {
			case r.Status == 200 && bytes.Contains(r.Body, []byte(`"`+field+`":{`)):
				return Live, ""
			case r.Status == 200 && (bytes.Contains(r.Body, []byte(`"`+field+`":null`)) || bytes.Contains(r.Body, []byte("UNAUTHENTICATED"))):
				return Revoked, "not authenticated"
			}
			return ByStatus(r)
		}
	}
	for id, field := range map[string]string{"wandb-api-key": "viewer", "weights-and-biases-api-key": "viewer", "weights-and-biases-api-key-v1": "viewer", "labelbox-api-key": "user", "wave-api-key": "user"} {
		if v, ok := registry[id]; ok {
			v.Interpret = graph(field)
		}
	}
}
