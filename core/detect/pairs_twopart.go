package detect

// Companion values for the two-part checks of
// core/verify/checks_twopart.go. Each row says what the provider's check needs
// beside the key - an application or client ID, an account name, a user
// name or email, a site host, or the second half of a key pair - and how
// to find it near the key. The formats are facts about each provider's
// own credentials; nothing was copied.
var _ = func() bool {
	const (
		email = `\b([A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{2,60}\.[A-Za-z]{2,10})\b`
		uuid  = `\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`
		hex32 = `\b([0-9a-f]{32})\b`
		hex8  = `\b([0-9a-f]{8})\b`
	)
	user := func(ws ...string) []string {
		return append(ws, "user", "username", "login", "account")
	}
	client := func(ws ...string) []string {
		return append(ws, "client", "client_id", "client-id", "clientid", "app_id", "app-id", "appid")
	}
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		// user name or email: the other half of a basic credential
		{"africastalking-api-key", user("africastalking", "africas_talking"), `\b([A-Za-z0-9_\-]{3,40})\b`},
		{"alegra-key", []string{"alegra"}, email},
		{"atlassian-api-token", user("atlassian", "jira", "confluence", "bitbucket", "email", "mail"), email},
		{"cloudflare-global-api-key", []string{"cloudflare", "cf_api", "email", "mail"}, email},
		{"docker-hub-token", user("docker", "dockerhub", "registry"), `\b([a-z0-9][a-z0-9_\-]{2,38})\b`},
		{"fastspring-api-password", user("fastspring"), `\b([A-Za-z0-9_\-]{4,40})\b`},
		{"saucelabs-access-key", user("sauce", "saucelabs"), `\b([A-Za-z0-9._\-]{3,48})\b`},
		{"zoominfo-client-secret", user("zoominfo"), `\b([A-Za-z0-9._@\-]{3,64})\b`},
		{"mywot-api-key", user("mywot", "wot"), `\b([0-9]{4,12})\b`},
		{"neutrinoapi-key", user("neutrino"), `\b([A-Za-z0-9_\-]{3,40})\b`},

		// an application or client ID issued beside the secret
		{"anypointoauth2-key", client("anypoint", "mulesoft"), hex32},
		{"autodesk-key", []string{"autodesk", "forge", "aps", "secret", "client_secret"}, `\b([A-Za-z0-9]{16,64})\b`},
		{"dovico-key", client("dovico"), `\b([A-Za-z0-9]{16,64})\b`},
		{"dwolla-key", []string{"dwolla", "secret", "client_secret"}, `\b([A-Za-z0-9]{32,64})\b`},
		{"jumio-client-secret", client("jumio"), `\b([A-Za-z0-9]{16,64})\b`},
		{"kairos-app-key", client("kairos"), hex8},
		{"nutritionix-key", client("nutritionix"), hex8},
		{"paypal-oauth-secret", client("paypal"), `\b(A[A-Za-z0-9_\-]{30,100})\b`},
		{"ringcentral-key", client("ringcentral"), `\b([A-Za-z0-9_\-]{16,48})\b`},
		{"roaring-client-key", []string{"roaring", "secret", "client_secret"}, `\b([A-Za-z0-9]{16,64})\b`},
		{"sardine-client-secret", client("sardine"), uuid},
		{"shufti-secret-key", client("shufti", "shuftipro"), `\b([A-Za-z0-9]{16,64})\b`},
		{"apptivo-key", []string{"apptivo", "accesskey", "access_key", "accessKey"}, `\b([A-Za-z0-9]{8,40})\b`},
		{"rev-api-key", []string{"rev", "client_key", "clientkey", "client"}, `\b([A-Za-z0-9_\-]{16,64})\b`},

		// an ID whose own shape names it, so the provider's name is not needed
		{"apifonica-api-token", nil, `\b(ac[0-9a-f]{32})\b`},
		{"intra42-secret", nil, `\b(u-s4t2ud-[a-f0-9]{64})\b`},
		{"judgeme-private-token", nil, `\b([a-z0-9][a-z0-9\-]{1,58}\.myshopify\.com)\b`},
		{"larksuiteapikey-key", nil, `\b(cli_[a-z0-9]{10,24})\b`},
		{"mongodb-atlas-sa", nil, `\b(mdb_sa_id_[A-Za-z0-9]{16,40})\b`},
		{"sumologic-access-token", nil, `\b(su[A-Za-z0-9]{10,14})\b`},
		{"stytch-secret", nil, `\b(project-(?:live|test)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`},
		{"privy-app-secret", client("privy"), `\b(c[a-z0-9]{20,28})\b`},

		// an account, organisation, store or project the key belongs to
		{"alloy-api-secret", []string{"alloy", "token", "key"}, hex32},
		{"amplitude-secret-key", []string{"amplitude", "api_key", "apikey"}, hex32},
		{"cloudelements-key", []string{"cloudelements", "cloud-elements", "organization", "org"}, hex32},
		{"dyte-api-key", []string{"dyte", "organization", "org_id", "orgid"}, uuid},
		{"infura-api-key-secret", []string{"infura", "project", "project_id", "projectid"}, hex32},
		{"kaleyra-api-key", []string{"kaleyra", "sid"}, `\b([A-Za-z0-9]{10,32})\b`},
		{"kontent-ai-api-key", []string{"kontent", "project", "environment"}, uuid},
		{"nuvemshop-access-token", []string{"nuvemshop", "tiendanube", "store", "store_id"}, `\b([0-9]{4,10})\b`},
		{"openpay-private-key", []string{"openpay", "merchant", "merchant_id"}, `\b([a-z0-9]{15,25})\b`},
		{"planetscale-token", []string{"planetscale", "token_id", "tokenid", "service_token"}, `\b([a-z0-9]{10,24})\b`},
		{"scanii-api-key", []string{"scanii", "secret"}, hex32},
		{"skybiometry-key", []string{"skybiometry", "secret"}, `\b([0-9a-zA-Z]{20,40})\b`},
		{"testingbot-key", []string{"testingbot", "secret"}, hex32},
		{"thinkific-key", []string{"thinkific", "subdomain", "domain"}, `\b([a-z0-9][a-z0-9\-]{1,48})\b`},

		// the account's own host: only its one label is taken
		{"chargebee-api-key", nil, `\b([a-z0-9][a-z0-9\-]{1,48})\.chargebee\.com\b`},
	}...)
	return true
}()
