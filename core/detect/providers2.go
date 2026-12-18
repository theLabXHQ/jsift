package detect

import (
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Provider detectors: prefix-anchored formats seen in front-end code.
// Formats come from provider docs where they exist, otherwise from the
// shape of published examples.

// fake builds a deterministic, random-looking example value.
func fake(seed uint32, n int, alphabet string) string {
	b := make([]byte, n)
	x := seed*2654435761 + 12345
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = alphabet[int(x)%len(alphabet)]
	}
	return string(b)
}

const (
	aB62  = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	aB64U = aB62 + "_-"
	aHex  = "0123456789abcdef"
	aUp   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	aLow  = "abcdefghijklmnopqrstuvwxyz0123456789"
	aB58  = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

type pdef struct {
	id, name string
	kind     Kind
	sev      Severity
	keywords []string
	core     string // regexp of the token, wrapped in boundary()
	raw      bool   // core is used as is (no boundary)
	example  string
	note     string
	source   string
	redact   [2]int
	checksum func(string) bool
	match    func(Input) []Span
	refine   func(Input, Span) (Kind, Severity, string)
}

func uuidOf(seed uint32) string {
	h := fake(seed, 32, aHex)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func init() {
	defs := []pdef{
		// ---- cloud, hosting, infra ----
		{id: "cloudflare-api-token", name: "Cloudflare API token", kind: Secret, sev: Critical, keywords: []string{"cfut_", "cfat_", "cfk_", "cfoat_", "cfast_"},
			core: `cf(?:ut|at|k|oat|ast)_[A-Za-z0-9]{40,60}`, example: "cfut_" + fake(1, 48, aB62), source: "https://developers.cloudflare.com/fundamentals/api/get-started/token-formats/"},
		{id: "vercel-token", name: "Vercel token", kind: Secret, sev: Critical, keywords: []string{"vcp_", "vci_", "vca_", "vcr_", "vck_"},
			core: `vc[piark]_[A-Za-z0-9_\-]{56}`, example: "vcp_" + fake(2, 56, aB64U), source: "https://vercel.com/docs/rest-api#authentication"},
		{id: "netlify-token", name: "Netlify personal access token", kind: Secret, sev: Critical, keywords: []string{"nfp_"},
			core: `nfp_[A-Za-z0-9]{36,40}`, example: "nfp_" + fake(3, 36, aB62), source: "https://docs.netlify.com/api/get-started/#authentication"},
		{id: "heroku-api-key", name: "Heroku API key", kind: Secret, sev: Critical, keywords: []string{"HRKU-"},
			core: `HRKU-AA[A-Za-z0-9_\-]{58}`, example: "HRKU-AA" + fake(4, 58, aB64U), source: "https://devcenter.heroku.com/articles/authentication"},
		{id: "flyio-token", name: "Fly.io token", kind: Secret, sev: Critical, keywords: []string{"FlyV1 "},
			core: `FlyV1 fm2_[A-Za-z0-9_+/=,\-]{40,}`, raw: true, example: "FlyV1 fm2_" + fake(5, 80, aB64U), source: "https://fly.io/docs/security/tokens/"},
		{id: "docker-hub-token", name: "Docker Hub access token", kind: Secret, sev: High, keywords: []string{"dckr_pat_", "dckr_oat_"},
			core: `dckr_(?:pat|oat)_[A-Za-z0-9_\-]{27,32}`, example: "dckr_pat_" + fake(6, 27, aB64U), source: "https://docs.docker.com/security/for-developers/access-tokens/"},
		{id: "terraform-cloud-token", name: "HCP Terraform token", kind: Secret, sev: Critical, keywords: []string{".atlasv1."},
			core: `[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=\-]{60,70}`, example: fake(7, 14, aB62) + ".atlasv1." + fake(8, 66, aB64U), source: "https://developer.hashicorp.com/terraform/cloud-docs/users-teams-organizations/api-tokens"},
		{id: "planetscale-token", name: "PlanetScale token or password", kind: Secret, sev: Critical, keywords: []string{"pscale_"},
			core: `pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_=.\-]{32,64}`, example: "pscale_pw_" + fake(9, 43, aB64U), source: "https://planetscale.com/docs/concepts/service-tokens"},
		{id: "neon-api-key", name: "Neon API key", kind: Secret, sev: Critical, keywords: []string{"napi_"},
			core: `napi_[A-Za-z0-9]{64}`, example: "napi_" + fake(10, 64, aB62), source: "https://neon.tech/docs/manage/api-keys"},
		{id: "mongodb-atlas-sa", name: "MongoDB Atlas service account secret", kind: Secret, sev: Critical, keywords: []string{"mdb_sa_sk_"},
			core: `mdb_sa_sk_[A-Za-z0-9_\-]{20,}`, example: "mdb_sa_sk_" + fake(11, 40, aB64U), source: "https://www.mongodb.com/docs/atlas/api/service-accounts-overview/"},
		{id: "grafana-token", name: "Grafana service account or Cloud token", kind: Secret, sev: High, keywords: []string{"glsa_", "glc_"},
			core: `(?:glsa_[A-Za-z0-9]{32}_[a-f0-9]{8}|glc_[A-Za-z0-9+/]{32,}={0,2})`, example: withGrafanaCRC("glsa_" + fake(12, 32, aB62)), checksum: grafanaCRC, source: "https://grafana.com/docs/grafana/latest/administration/service-accounts/"},
		{id: "elastic-cloud-key", name: "Elastic Cloud API key", kind: Secret, sev: High, keywords: []string{"essu_"},
			core: `essu_[A-Za-z0-9_+/=\-]{60,200}`, example: "essu_" + fake(14, 80, aB64U), source: "https://www.elastic.co/guide/en/cloud/current/ec-api-authentication.html"},
		{id: "onepassword-service-account", name: "1Password service account token", kind: Secret, sev: Critical, keywords: []string{"ops_eyJ"},
			core: `ops_eyJ[A-Za-z0-9+/=_\-]{250,}`, example: "ops_eyJ" + fake(15, 260, aB64U), source: "https://developer.1password.com/docs/service-accounts/"},
		{id: "azure-ad-client-secret", name: "Microsoft Entra client secret", kind: Secret, sev: Critical, keywords: []string{"Q~"},
			core: `[A-Za-z0-9_~.]{3}\dQ~[A-Za-z0-9_~.\-]{31,34}`, example: withAADChecksum(fake(16, 3, aB62) + "8Q~" + fake(17, 31, aB62)), checksum: aadSecretChecksum, source: "https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials"},
		{id: "azure-sas-url", name: "Azure Storage SAS token", kind: Review, sev: Medium, keywords: []string{"sig="}, match: azureSAS, refine: azureSASRefine,
			example: "https://acme.blob.core.windows.net/up?sv=2022-11-02&ss=b&srt=co&sp=rwdlac&se=2031-01-01T00:00:00Z&st=2024-01-01T00:00:00Z&spr=https&sig=" + fake(18, 43, aB62) + "%3D",
			source:  "https://learn.microsoft.com/en-us/rest/api/storageservices/create-service-sas", redact: [2]int{0, 6}},
		// ---- CMS, analytics, SaaS ----
		{id: "contentful-pat", name: "Contentful management token", kind: Secret, sev: Critical, keywords: []string{"CFPAT-"},
			core: `CFPAT-[A-Za-z0-9_\-]{43}`, example: "CFPAT-" + fake(19, 43, aB64U), source: "https://www.contentful.com/developers/docs/references/authentication/"},
		{id: "newrelic-user-key", name: "New Relic user API key", kind: Secret, sev: High, keywords: []string{"NRAK-"},
			core: `NRAK-[A-Z0-9]{27}`, example: "NRAK-" + fake(20, 27, aUp), source: "https://docs.newrelic.com/docs/apis/intro-apis/new-relic-api-keys/"},
		{id: "newrelic-insert-key", name: "New Relic insert key", kind: Secret, sev: Medium, keywords: []string{"NRII-"},
			core: `NRII-[A-Za-z0-9_\-]{32}`, example: "NRII-" + fake(21, 32, aB64U), source: "https://docs.newrelic.com/docs/apis/intro-apis/new-relic-api-keys/"},
		{id: "newrelic-browser-key", name: "New Relic browser key", kind: PublicByDesign, sev: Info, keywords: []string{"NRJS-"},
			core: `NRJS-[a-f0-9]{19}`, example: "NRJS-" + fake(22, 19, aHex), note: "Browser keys are meant for client code (ingest only).", source: "https://docs.newrelic.com/docs/apis/intro-apis/new-relic-api-keys/"},
		{id: "segment-public-api-token", name: "Segment public API token", kind: Secret, sev: High, keywords: []string{"sgp_"},
			core: `sgp_[A-Za-z0-9]{64}`, example: "sgp_" + fake(23, 64, aB62), source: "https://docs.segmentapis.com/tag/Getting-Started"},
		{id: "hubspot-private-app-token", name: "HubSpot private app token", kind: Secret, sev: Critical, keywords: []string{"pat-na", "pat-eu", "pat-ap"},
			core: `pat-(?:na|eu|ap)\d-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`, example: "pat-na1-" + uuidOf(24), source: "https://developers.hubspot.com/docs/api/private-apps"},
		{id: "airtable-pat", name: "Airtable personal access token", kind: Secret, sev: Critical, keywords: []string{"pat"},
			core: `pat[A-Za-z0-9]{14}\.[a-f0-9]{64}`, example: "pat" + fake(25, 14, aB62) + "." + fake(26, 64, aHex), source: "https://airtable.com/developers/web/guides/personal-access-tokens"},
		{id: "notion-token", name: "Notion integration token", kind: Secret, sev: Critical, keywords: []string{"ntn_", "secret_"},
			core: `(?:ntn_[A-Za-z0-9]{46}|secret_[A-Za-z0-9]{43})`, example: "ntn_" + fake(27, 46, aB62), source: "https://developers.notion.com/docs/authorization"},
		{id: "linear-api-key", name: "Linear API key", kind: Secret, sev: High, keywords: []string{"lin_api_"},
			core: `lin_api_[A-Za-z0-9]{40}`, example: "lin_api_" + fake(28, 40, aB62), source: "https://developers.linear.app/docs/graphql/working-with-the-graphql-api"},
		{id: "postman-api-key", name: "Postman API key", kind: Secret, sev: High, keywords: []string{"PMAK-"},
			core: `PMAK-[a-f0-9]{24}-[a-f0-9]{34}`, example: "PMAK-" + fake(29, 24, aHex) + "-" + fake(30, 34, aHex), source: "https://learning.postman.com/docs/developer/postman-api/authentication/"},
		{id: "atlassian-api-token", name: "Atlassian API token", kind: Secret, sev: Critical, keywords: []string{"ATATT", "ATCTT"},
			core: `AT(?:ATT|CTT)3xFfG[A-Za-z0-9_\-=]{100,}`, example: withAtlassianCRC("ATATT3xFfGF0" + fake(31, 170, aB64U) + "="), checksum: atlassianCRC, source: "https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/"},
		{id: "bitbucket-token", name: "Bitbucket app password or token", kind: Secret, sev: High, keywords: []string{"ATBB", "BBDC-"},
			core: `(?:ATBB[A-Za-z0-9]{32}|BBDC-[A-Za-z0-9+/]{32,}={0,2})`, example: withAtlassianCRC("ATBB" + fake(33, 24, aB62)), checksum: atlassianCRC, source: "https://support.atlassian.com/bitbucket-cloud/docs/app-passwords/"},
		{id: "datadog-client-token", name: "Datadog client token", kind: PublicByDesign, sev: Info, keywords: []string{"pub"},
			core: `pub[a-f0-9]{32}`, example: "pub" + fake(34, 32, aHex), note: "Client tokens are meant for browser RUM and logs; they cannot read data.", source: "https://docs.datadoghq.com/account_management/api-app-keys/#client-tokens"},
		{id: "google-oauth-client-id", name: "Google OAuth client ID", kind: PublicByDesign, sev: Info, keywords: []string{".apps.googleusercontent.com"},
			core: `\d{6,20}-[a-z0-9]{32}\.apps\.googleusercontent\.com`, example: "4815162342-" + fake(35, 32, aLow) + ".apps.googleusercontent.com", note: "Client IDs are public. Check that the client secret (GOCSPX-) is not shipped next to it.", source: "https://developers.google.com/identity/protocols/oauth2"},
		{id: "statsig-secret-key", name: "Statsig server or console key", kind: Secret, sev: High, keywords: []string{"secret-", "console-"},
			core: `(?:secret|console)-[A-Za-z0-9]{43}`, example: "secret-" + fake(36, 43, aB62), source: "https://docs.statsig.com/sdk-keys/api-keys"},
		{id: "statsig-client-key", name: "Statsig client SDK key", kind: PublicByDesign, sev: Info, keywords: []string{"client-"},
			core: `client-[A-Za-z0-9]{43}`, example: "client-" + fake(37, 43, aB62), note: "Client SDK keys are meant for browsers.", source: "https://docs.statsig.com/sdk-keys/api-keys"},
		// ---- messaging, email ----
		{id: "mailchimp-api-key", name: "Mailchimp API key", kind: Secret, sev: High, keywords: []string{"-us"},
			core: `[a-f0-9]{32}-us\d{1,2}`, example: fake(38, 32, aHex) + "-us21", source: "https://mailchimp.com/developer/marketing/guides/quick-start/"},
		{id: "brevo-api-key", name: "Brevo (Sendinblue) API key", kind: Secret, sev: High, keywords: []string{"xkeysib-", "xsmtpsib-"},
			core: `x(?:keysib|smtpsib)-[a-f0-9]{64}-[A-Za-z0-9]{16}`, example: "xkeysib-" + fake(39, 64, aHex) + "-" + fake(40, 16, aB62), source: "https://developers.brevo.com/docs/getting-started"},
		{id: "resend-api-key", name: "Resend API key", kind: Secret, sev: High, keywords: []string{"re_"},
			core: `re_[1-9A-HJ-NP-Za-km-z]{8}_[1-9A-HJ-NP-Za-km-z]{24}`, example: "re_" + fake(41, 8, aB58) + "_" + fake(42, 24, aB58), source: "https://resend.com/docs/dashboard/api-keys/introduction"},
		{id: "ably-api-key", name: "Ably API key", kind: Secret, sev: High, match: requireContext(boundary(`[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{6}:[A-Za-z0-9_+/=\-]{40,}`), "ably"),
			example: fake(43, 6, aB62) + "." + fake(44, 6, aB62) + ":" + fake(45, 43, aB64U), source: "https://ably.com/docs/auth/basic"},
		// ---- payments ----
		{id: "paystack-secret-key", name: "Paystack secret key", kind: Secret, sev: Critical, keywords: []string{"sk_live_", "sk_test_"},
			core: `sk_(?:live|test)_[a-f0-9]{40}`, example: "sk_live_" + fake(46, 40, aHex), source: "https://paystack.com/docs/api/authentication/"},
		{id: "paystack-public-key", name: "Paystack public key", kind: PublicByDesign, sev: Info, keywords: []string{"pk_live_", "pk_test_"},
			core: `pk_(?:live|test)_[a-f0-9]{40}`, example: "pk_live_" + fake(47, 40, aHex), note: "Public keys are meant for checkout. Check that the sk_live_ key is not shipped.", source: "https://paystack.com/docs/api/authentication/"},
		{id: "flutterwave-secret-key", name: "Flutterwave secret key", kind: Secret, sev: Critical, keywords: []string{"FLWSECK"},
			core: `FLWSECK(?:_TEST)?-[a-f0-9]{32}-X`, example: "FLWSECK-" + fake(48, 32, aHex) + "-X", source: "https://developer.flutterwave.com/docs/integration-guides/authentication"},
		{id: "flutterwave-public-key", name: "Flutterwave public key", kind: PublicByDesign, sev: Info, keywords: []string{"FLWPUBK"},
			core: `FLWPUBK(?:_TEST)?-[a-f0-9]{32}-X`, example: "FLWPUBK-" + fake(49, 32, aHex) + "-X", note: "Public keys are meant for checkout.", source: "https://developer.flutterwave.com/docs/integration-guides/authentication"},
		{id: "razorpay-key-id", name: "Razorpay key ID", kind: PublicByDesign, sev: Info, keywords: []string{"rzp_live_", "rzp_test_"},
			core: `rzp_(?:live|test)_[A-Za-z0-9]{14}`, example: "rzp_live_" + fake(50, 14, aB62), note: "Key IDs are meant for Checkout. Check that the key secret is not shipped next to it.", source: "https://razorpay.com/docs/api/authentication/"},
		{id: "braintree-access-token", name: "Braintree access token", kind: Secret, sev: Critical, keywords: []string{"access_token$production$"},
			core: `access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32}`, raw: true, example: "access_token$production$" + fake(51, 16, aLow) + "$" + fake(52, 32, aHex), source: "https://developer.paypal.com/braintree/docs/start/overview"},
		{id: "braintree-tokenization-key", name: "Braintree tokenization key", kind: PublicByDesign, sev: Info, keywords: []string{"production_"},
			core: `production_[a-z0-9]{8}_[a-z0-9]{16}`, example: "production_" + fake(53, 8, aLow) + "_" + fake(54, 16, aLow), note: "Tokenization keys are meant for client code.", source: "https://developer.paypal.com/braintree/docs/guides/authorization/tokenization-key"},
		{id: "square-application-id", name: "Square application ID", kind: PublicByDesign, sev: Info, keywords: []string{"sq0idp-"},
			core: `sq0idp-[A-Za-z0-9_\-]{22}`, example: "sq0idp-" + fake(55, 22, aB64U), note: "Application IDs are public.", source: "https://developer.squareup.com/docs/build-basics/access-tokens"},
		// ---- social, storage, identity ----
		{id: "facebook-access-token", name: "Meta (Facebook) access token", kind: Secret, sev: High, keywords: []string{"EAA"},
			core: `EAA[B-Z][A-Za-z0-9]{100,250}`, example: "EAAG" + fake(56, 160, aB62), source: "https://developers.facebook.com/docs/facebook-login/guides/access-tokens/"},
		{id: "twitter-bearer-token", name: "X (Twitter) bearer token", kind: Secret, sev: High, keywords: []string{"AAAAAAAAAAAAAAAAAAAA"},
			core: `A{20,24}[A-Za-z0-9%]{60,110}`, match: twitterBearer, example: strings.Repeat("A", 22) + fake(57, 90, aB62), source: "https://developer.x.com/en/docs/authentication/oauth-2-0/bearer-tokens"},
		{id: "dropbox-token", name: "Dropbox access token", kind: Secret, sev: High, keywords: []string{"sl."},
			core: `sl\.(?:u\.)?[A-Za-z0-9_\-]{130,}`, example: "sl." + fake(58, 138, aB64U), source: "https://developers.dropbox.com/oauth-guide"},
		{id: "okta-api-token", name: "Okta API token", kind: Secret, sev: Critical, keywords: []string{"SSWS"},
			core: `SSWS 00[A-Za-z0-9_\-]{40}`, raw: true, example: "SSWS 00" + fake(59, 40, aB64U), source: "https://developer.okta.com/docs/guides/create-an-api-token/"},
		{id: "hcaptcha-secret", name: "hCaptcha secret key", kind: Secret, sev: High, keywords: []string{"ES_"},
			core: `ES_[a-f0-9]{32}`, example: "ES_" + fake(60, 32, aHex), source: "https://docs.hcaptcha.com/#verify-the-user-response-server-side"},
		{id: "infisical-token", name: "Infisical service token", kind: Secret, sev: Critical, keywords: []string{"st."},
			core: `st\.[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\.[a-f0-9]{32}`, example: "st." + uuidOf(61) + "." + fake(62, 32, aHex), source: "https://infisical.com/docs/documentation/platform/token"},
		// ---- more prefix-anchored formats ----
		{id: "tailscale-key", name: "Tailscale key", kind: Secret, sev: Critical, keywords: []string{"tskey-"},
			core: `tskey-(?:auth|api|client|scim|webhook)-[A-Za-z0-9]{6,}-[A-Za-z0-9]{16,}`, example: "tskey-api-" + fake(72, 12, aB62) + "-" + fake(73, 32, aB62), source: "https://tailscale.com/kb/1085/auth-keys"},
		{id: "sourcegraph-token", name: "Sourcegraph access token", kind: Secret, sev: High, keywords: []string{"sgp_", "sgph_"},
			core: `sgph?_(?:[a-f0-9]{16}_)?[a-f0-9]{40}`, example: "sgp_" + fake(74, 16, aHex) + "_" + fake(75, 40, aHex), source: "https://sourcegraph.com/docs/cli/how-tos/creating_an_access_token"},
		{id: "figma-pat", name: "Figma personal access token", kind: Secret, sev: High, keywords: []string{"figd_"},
			core: `figd_[A-Za-z0-9_\-]{40}`, example: "figd_" + fake(76, 40, aB64U), source: "https://www.figma.com/developers/api#access-tokens"},
		{id: "sonarqube-token", name: "SonarQube token", kind: Secret, sev: High, keywords: []string{"sqa_", "sqp_", "squ_", "sqb_"},
			core: `sq[abpu]_[a-f0-9]{40}`, example: "squ_" + fake(77, 40, aHex), source: "https://docs.sonarsource.com/sonarqube-server/latest/user-guide/managing-tokens/"},
		{id: "together-ai-key", name: "Together AI API key", kind: Secret, sev: Critical, keywords: []string{"tgp_v1_"},
			core: `tgp_v1_[A-Za-z0-9_\-]{40,48}`, example: "tgp_v1_" + fake(78, 43, aB64U), source: "https://docs.together.ai/reference/authentication-1"},
		{id: "grafana-legacy-api-key", name: "Grafana API key (legacy)", kind: Secret, sev: High, keywords: []string{"eyJrIjoi"},
			core: `eyJrIjoi[A-Za-z0-9+/]{40,}={0,2}`, example: "eyJrIjoi" + fake(79, 80, aB62), source: "https://grafana.com/docs/grafana/latest/administration/api-keys/"},
		{id: "aws-bedrock-api-key", name: "Amazon Bedrock API key", kind: Secret, sev: Critical, keywords: []string{"ABSK"},
			core: `ABSK[A-Za-z0-9+/]{100,}={0,2}`, example: "ABSK" + fake(80, 124, aB62), source: "https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html"},
		{id: "paseto-token", name: "PASETO token", kind: Suspicious, sev: Medium, keywords: []string{".local.", ".public."},
			core: `v[1-4]\.(?:local|public)\.[A-Za-z0-9_\-]{40,}(?:\.[A-Za-z0-9_\-]+)?`, example: "v4.local." + fake(81, 120, aB64U), note: "", source: "https://github.com/paseto-standard/paseto-spec"},
		{id: "paserk-secret-key", name: "PASERK secret key", kind: Secret, sev: Critical, keywords: []string{".secret", ".local"},
			core: `k[1-4]\.(?:secret|local|secret-wrap|local-wrap|secret-pw|local-pw|seal)\.[A-Za-z0-9_\-]{20,}`, example: "k4.secret." + fake(82, 86, aB64U), source: "https://github.com/paseto-standard/paserk"},
		{id: "posthog-secret-key", name: "PostHog secret or project key", kind: Secret, sev: High, keywords: []string{"phs_", "phr_"},
			core: `ph[sr]_[A-Za-z0-9]{39,}`, example: "phs_" + fake(83, 46, aB62), source: "https://posthog.com/docs/api"},
		// ---- AI APIs ----
		{id: "groq-api-key", name: "Groq API key", kind: Secret, sev: Critical, keywords: []string{"gsk_"},
			core: `gsk_[A-Za-z0-9]{52}`, example: "gsk_" + fake(63, 52, aB62), source: "https://console.groq.com/docs/quickstart"},
		{id: "replicate-api-token", name: "Replicate API token", kind: Secret, sev: Critical, keywords: []string{"r8_"},
			core: `r8_[A-Za-z0-9]{37}`, example: "r8_" + fake(64, 37, aB62), source: "https://replicate.com/docs/topics/security/api-tokens"},
		{id: "perplexity-api-key", name: "Perplexity API key", kind: Secret, sev: Critical, keywords: []string{"pplx-"},
			core: `pplx-[A-Za-z0-9]{48}`, example: "pplx-" + fake(65, 48, aB62), source: "https://docs.perplexity.ai/guides/getting-started"},
		{id: "xai-api-key", name: "xAI API key", kind: Secret, sev: Critical, keywords: []string{"xai-"},
			core: `xai-[A-Za-z0-9_\-]{70,120}`, example: "xai-" + fake(66, 80, aB62), source: "https://docs.grok.com/docs/overview"},
		{id: "openrouter-api-key", name: "OpenRouter API key", kind: Secret, sev: Critical, keywords: []string{"sk-or-v1-"},
			core: `sk-or-v1-[a-f0-9]{64}`, example: "sk-or-v1-" + fake(67, 64, aHex), source: "https://openrouter.ai/docs/api-reference/authentication"},
		{id: "elevenlabs-api-key", name: "ElevenLabs API key", kind: Secret, sev: High, keywords: []string{"sk_"},
			core: `sk_[a-f0-9]{48}`, example: "sk_" + fake(68, 48, aHex), source: "https://elevenlabs.io/docs/api-reference/authentication"},
		{id: "pinecone-api-key", name: "Pinecone API key", kind: Secret, sev: Critical, keywords: []string{"pcsk_"},
			core: `pcsk_[A-Za-z0-9]{5,6}_[A-Za-z0-9]{63}`, example: "pcsk_" + fake(69, 6, aB62) + "_" + fake(70, 63, aB62), source: "https://docs.pinecone.io/guides/projects/manage-api-keys"},
		{id: "gemini-auth-key", name: "Google Gemini API key (new format)", kind: Secret, sev: Critical, keywords: []string{"AQ.Ab8RN6"},
			core: `AQ\.Ab8RN6[A-Za-z0-9_\-]{44}`, example: "AQ.Ab8RN6" + fake(71, 44, aB64U), source: ""},
	}
	for _, d := range defs {
		det := &Detector{
			ID: d.id, Name: d.name, Kind: d.kind, Severity: d.sev, Keywords: d.keywords,
			CheckNote: d.note, Source: d.source, Redact: d.redact, Match: d.match, Refine: d.refine, Checksum: d.checksum,
			Examples: []Example{{JS: `var cfg = {token: "` + strings.ReplaceAll(d.example, `"`, `\"`) + `"};`, Want: d.example}},
		}
		if d.match != nil && d.id == "ably-api-key" {
			det.Examples = []Example{{JS: `var r = new Ably.Realtime("` + d.example + `");`, Want: d.example}}
		}
		if d.id == "azure-sas-url" {
			det.Examples = []Example{{JS: `fetch("` + d.example + `")`, Want: d.example[strings.Index(d.example, "?")+1:]}}
		}
		if det.Redact == [2]int{} {
			det.Redact = [2]int{prefixLen(d.example), 4}
		}
		if d.core != "" {
			if d.raw {
				det.Pattern = Lazy(`(?P<secret>` + d.core + `)`)
			} else {
				det.Pattern = lazyBoundary(d.core)
			}
		}
		Register(det)
	}
}

// prefixLen keeps the readable prefix of a token when redacting.
func prefixLen(ex string) int {
	for i, c := range ex {
		if i > 0 && (c == '_' || c == '-' || c == '.') && i < 12 {
			return i + 1
		}
	}
	return 4
}

var sasRe = regexp.MustCompile(`(?:^|[?&])(sv=\d{4}-\d{2}-\d{2}[^"'\s<>]*?sig=[A-Za-z0-9%+/=]{30,}[^"'\s<>]*)`)

func azureSAS(in Input) []Span {
	var out []Span
	for _, m := range sasRe.FindAllStringSubmatchIndex(in.Value, -1) {
		q := in.Value[m[2]:m[3]]
		vals, err := url.ParseQuery(q)
		if err != nil || vals.Get("sig") == "" {
			continue
		}
		extra := map[string]string{"permissions": vals.Get("sp"), "expiry": vals.Get("se")}
		// a SAS carries its own constraints; reading them costs no request.
		// se alone is not the expiry: for a user delegation SAS the
		// delegation key's own end (ske) caps the token, and a SAS bound
		// to a stored access policy (si) carries neither sp nor se.
		for _, k := range []string{"si", "ske", "skt", "sip", "sr", "ss", "srt", "spr", "skoid", "sktid", "sdd"} {
			if v := vals.Get(k); v != "" {
				extra[k] = v
			}
		}
		switch {
		case vals.Get("skoid") != "":
			// signed with a user delegation key, which Azure caps at
			// seven days; the only SAS kind that is not account-key signed
			extra["sas_kind"] = "user delegation"
		case vals.Get("ss") != "" || vals.Get("srt") != "":
			extra["sas_kind"] = "account"
		default:
			extra["sas_kind"] = "service"
		}
		out = append(out, Span{Start: m[2], End: m[3], Secret: q, Extra: extra})
	}
	return out
}

// sasDestructive are the Azure SAS permission letters that let the holder
// change or destroy data: a Add, c Create, w Write, d Delete, x Delete
// version, y Permanent delete, m Move, o Ownership, p Permissions,
// i Set immutability policy, and u Update on an account SAS. The
// non-mutating letters are r, l, t, f and e.
const sasDestructive = "acwdxymopiu"

// sasTime parses the ISO-8601 forms Azure writes into se, ske and skt.
func sasTime(v string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04Z", "2006-01-02"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func azureSASRefine(_ Input, sp Span) (Kind, Severity, string) {
	perm := sp.Extra["permissions"]
	kind := sp.Extra["sas_kind"]

	// the effective end is the earlier of the SAS expiry and, for a user
	// delegation SAS, the delegation key's own expiry
	end, haveEnd := sasTime(sp.Extra["expiry"])
	shown := sp.Extra["expiry"]
	if ke, ok := sasTime(sp.Extra["ske"]); ok && (!haveEnd || ke.Before(end)) {
		end, haveEnd, shown = ke, true, sp.Extra["ske"]+" (the delegation key's own expiry, earlier than se)"
	}

	scope := kind + " SAS"
	if r := sp.Extra["sr"]; r != "" {
		scope += " over " + sasResource(r)
	} else if sp.Extra["ss"] != "" {
		scope += " over services " + sp.Extra["ss"]
	}

	k, sev, note := Secret, High, ""
	switch {
	case haveEnd && end.Before(time.Now()):
		k, sev = Suspicious, Low
		note = "Expired " + scope + " (ended " + shown + ")."
	case sp.Extra["si"] != "" && perm == "":
		// Azure documents that sp and se "must be omitted if specified in
		// an associated stored access policy": the real permissions and
		// expiry live server-side, so neither can be called read-only
		k, sev = Secret, High
		note = scope + " bound to stored access policy si=" + sp.Extra["si"] +
			": its permissions and expiry are set server-side and cannot be read from the token."
	case strings.ContainsAny(perm, sasDestructive):
		k, sev = Secret, High
		if kind == "account" {
			sev = Critical
		}
		note = scope + " with write/delete permissions (sp=" + perm + "): anyone can change the storage"
		if haveEnd {
			note += " until " + shown
		}
		note += "."
	default:
		k, sev = Review, Medium
		note = "Read-only " + scope + " (sp=" + perm + ")"
		if haveEnd {
			note += " valid until " + shown
		}
		note += ": check that the data it exposes is meant to be public."
	}

	// an IP-restricted SAS is unusable from outside that network
	if ip := sp.Extra["sip"]; ip != "" {
		if d := downOne(sev); d != sev {
			sev = d
			note += " Restricted to " + ip + ", so it is unusable from any other address."
		}
	}
	if kind == "account" {
		note += " An account SAS is signed with the storage account key: revoking it means rotating that key, which breaks everything else using it."
	}
	if kind == "user delegation" && sp.Extra["sktid"] != "" {
		note += " Signed by principal " + sp.Extra["skoid"] + " in tenant " + sp.Extra["sktid"] + "."
	}
	if pr := sp.Extra["spr"]; pr == "" || strings.Contains(pr, "http,") || pr == "https,http" {
		note += " It is replayable over plain HTTP (spr=" + pr + ")."
	}
	return k, sev, note
}

// downOne lowers a severity by one step, stopping at Low: a constraint
// that narrows where a credential works should not erase the finding.
func downOne(s Severity) Severity {
	switch s {
	case Critical:
		return High
	case High:
		return Medium
	case Medium:
		return Low
	}
	return s
}

// sasResource names the scope letter Azure puts in sr.
func sasResource(r string) string {
	switch r {
	case "b":
		return "one blob"
	case "bv":
		return "one blob version"
	case "bs":
		return "one blob snapshot"
	case "c":
		return "a whole container"
	case "d":
		return "a directory"
	case "f":
		return "one file"
	case "s":
		return "a whole file share"
	}
	return "sr=" + r
}

var twitterBearerRe = boundary(`A{20,24}[A-Za-z0-9%]{60,110}`)

// twitterBearer: the A-run is the token's zero-padded app id; the rest must
// be random, not more padding (base64 of zero-filled buffers).
func twitterBearer(in Input) []Span {
	var out []Span
	for _, s := range regexSpans(twitterBearerRe, in.Value) {
		body := strings.TrimLeft(s.Secret, "A")
		if len(body) < 50 || strings.Count(body, "A")*4 > len(body) || Entropy(body) < 4.0 {
			continue
		}
		out = append(out, s)
	}
	return out
}
