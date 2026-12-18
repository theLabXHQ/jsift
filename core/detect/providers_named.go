package detect

import "strings"

// Keys with no documented shape of their own (providers_prefixed.go): reported only
// when the key, path or call names the provider (ctx) and a credential
// word (ctx2, default keyWords), and the token is the whole value.

type c3k struct {
	id, name string
	kind     Kind
	sev      Severity
	ctx      []string
	ctx2     []string
	core     string
	ex       string
	check    func(string) bool
	// drop: why a value the check refused cannot be this format, when the
	// check is structural rather than a plausibility test.
	drop string
	note string
	src  string
}

const (
	c3Gen   = `[A-Za-z0-9_\-]{16,128}`
	c3Hex32 = `[0-9a-f]{32}`
	c3Hex64 = `[0-9a-f]{64}`
	c3JWT   = `eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}`
)

func (r c3k) detector() *Detector {
	kind, check, ctx2 := r.kind, r.check, r.ctx2
	if kind == "" {
		kind = Secret
	}
	if check == nil {
		check = tokenish
	}
	if ctx2 == nil {
		ctx2 = keyWords
	}
	name := exampleKey(r.ctx, ctx2)
	ph := strings.Repeat("x", len(r.ex))
	if strings.HasPrefix(r.ex, "eyJ") {
		ph = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4eHh4eHh4eHgifQ.xxxxxxxxxxxxxxxxxxxxxxxxxxxx"
	}
	not := `var o={"` + name + `":"` + ph + `"};`
	return commerceCtx(p3{id: r.id, name: r.name, kind: kind, sev: r.sev,
		core: r.core, whole: true, check: check, checkDrop: r.drop, ctx: r.ctx, ctx2: ctx2,
		ex: r.ex, not: []string{not}, note: r.note, src: r.src})
}

func c3Keyed() []*Detector {
	hex := func(n int) string { return fake(c3Seed(), n, aHex) }
	b62 := func(n int) string { return fake(c3Seed(), n, aB62) }
	b64u := func(n int) string { return fake(c3Seed(), n, aB64U) }
	up := func(n int) string { return fake(c3Seed(), n, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") }
	uid := func() string { return uuidOf(c3Seed()) }
	jwt := func(claims string) string {
		return makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"`+b62(16)+`","iat":1730000000,`+claims+`}`)
	}
	uuidOr := uuidRe + `|` + c3Gen
	rnd := b1Rand
	secret := []string{"secret"}

	rows := []c3k{
		// ---- SaaS ----
		{id: "mojoauth-api-key", name: "MojoAuth API key", sev: Medium, ctx: []string{"mojoauth"}, core: uuidOr, ex: uid(), check: rnd,
			note: "Calls the project's MojoAuth API: sends passwordless login emails and OTPs in its name and reads its users.", src: "https://mojoauth.com/docs/llm-reference-guide/"},
		{id: "duplocloud-api-token", name: "DuploCloud API token", sev: High, ctx: []string{"duplo"}, core: `[A-Za-z0-9_.+/=\-]{20,1000}`, ex: b64u(64),
			note: "Acts on the DuploCloud portal as its user: tenants, the cloud resources it provisions (hosts, Kubernetes, IAM) and their secrets.", src: "https://docs.duplocloud.com/docs/automation-platform/access-control/api-and-session-management/api-tokens"},
		{id: "remita-api-key", name: "Remita API key", sev: Medium, ctx: []string{"remita"}, core: `[A-Za-z0-9+/=_\-]{8,128}`, ex: b62(24),
			note: "With the merchant ID: the merchant's Remita payment requests, status lookups and (for payouts) transfers.", src: "https://remita.net/developers/"},
		{id: "payhere-merchant-secret", name: "PayHere merchant secret / app secret", sev: Medium, ctx: []string{"payhere"}, ctx2: secret, core: `[A-Za-z0-9+/=_\-]{16,128}`, ex: b64u(52),
			note: "Signs checkout hashes and verifies payment notifications (forged 'paid' callbacks); an app secret with its app ID reads the merchant's payments.", src: "https://support.payhere.lk/api-&-mobile-sdk/retrieval-api"},
		{id: "qq-bot-app-secret", name: "QQ Bot AppSecret", sev: High, ctx: []string{"qqbot", "qq_bot", "qq-bot", "bots.qq.com", "q.qq.com"}, ctx2: secret, core: `[A-Za-z0-9]{16,64}`, ex: b62(32),
			note: "With the AppID it mints the bot's access tokens: messages in every guild and group the bot is in.", src: "https://bot.q.qq.com/wiki/develop/api-v2/dev-prepare/interface-framework/api-use.html"},
		{id: "apiclub-api-key", name: "APIclub API key", sev: Medium, ctx: []string{"apiclub"}, core: c3Gen, ex: hex(32),
			note: "Paid KYC lookups (PAN, Aadhaar, vehicle, GST records) billed to the account: personal data on anyone.", src: "https://developer.apiclub.in/view/metadata/2sB2x8EAuG"},
		{id: "fieldguide-api-token", name: "Fieldguide API token", sev: High, ctx: []string{"fieldguide"}, core: c3JWT, check: jwtShaped, drop: jwtDropReason, ex: jwt(`"aud":"fieldguide"`),
			note: "The audit firm's Fieldguide engagements: requests, evidence files and client data.", src: "https://fieldguide.notion.site/Fieldguide-API-Documentation-650f03765dc0402c96ccb750ecd70eda"},
		{id: "lightfield-api-key", name: "Lightfield API key", sev: High, ctx: []string{"lightfield"}, core: `sk_lf_[A-Za-z0-9_\-]{16,128}|[A-Za-z0-9_\-]{24,128}`, ex: "sk_lf_" + b62(40),
			note: "The workspace's CRM records (accounts, contacts, opportunities, notes) with the key's scopes; an empty scope list means full access.", src: "https://docs.lightfield.app/using-the-api/api-keys/"},
		{id: "lightspeed-xseries-token", name: "Lightspeed Retail X-Series personal token", sev: High, ctx: []string{"lightspeed", "vendhq", "xseries", "x_series"}, core: `[A-Za-z0-9_\-]{20,128}`, ex: b64u(40),
			note: "The retailer's POS data: sales, customers, products, inventory and registers.", src: "https://x-series-api.lightspeedhq.com/docs/authorization"},
		{id: "limbar-api-token", name: "Limbar API token", sev: Medium, ctx: []string{"limbar", "lim_token", "lim-token"}, core: c3Gen, ex: b62(40),
			note: "Starts and controls the organization's cloud Android/iOS instances billed to it.", src: "https://limbar.io/docs/usage/api-tokens"},
		{id: "localstack-auth-token", name: "LocalStack auth token / API key", sev: Medium, ctx: []string{"localstack"},
			ctx2: []string{"auth_token", "authtoken", "auth-token", "api_key", "apikey", "api-key"}, core: `ls-[A-Za-z0-9\-]{20,80}|[A-Za-z0-9_\-]{20,80}`, ex: "ls-" + b62(8) + "-" + b62(4) + "-" + b62(4) + "-" + b62(4) + "-" + b62(12),
			note: "Activates the paid LocalStack license (Developer or CI seat) of the workspace and its Cloud Pods (saved emulator state).", src: "https://docs.localstack.cloud/getting-started/auth-token/"},
		{id: "planning-center-pat-secret", name: "Planning Center personal access token secret", sev: High,
			ctx: []string{"planning_center", "planningcenter", "planning-center", "pco_"}, ctx2: secret, core: `[A-Za-z0-9]{20,80}`, ex: hex(64),
			note: "With the application ID: the church's People, Giving, Services and Groups data as the token's user (members' personal and donation records).", src: "https://developer.planning.center/docs/#/overview/authentication"},
		{id: "proctorio-api-key", name: "Proctorio API key", sev: High, ctx: []string{"proctorio"}, core: `[A-Za-z0-9_\-]{32,128}`, ex: b62(64),
			note: "Launches and reads proctored exam sessions of the institution: recordings and flags about students.", src: "https://proctorio.com/developers/authentication"},
		{id: "shopee-partner-key", name: "Shopee Open Platform partner key", sev: High, ctx: []string{"shopee"},
			ctx2: []string{"partner_key", "partnerkey", "partner-key", "secret", "api_key"}, core: `[A-Za-z0-9]{32,80}`, ex: hex(64),
			note: "With the partner ID, signs Open Platform calls: the authorized shops' orders, buyers' addresses, products and payouts.", src: "https://open.shopee.com/developer-guide/20"},
		{id: "sindri-api-key", name: "Sindri API key", sev: Medium, ctx: []string{"sindri"}, core: c3Gen, ex: b62(40),
			note: "Uploads circuits and runs zero-knowledge proofs billed to the team; reads its circuits and proofs.", src: "https://sindri.app/docs/getting-started/api-keys/"},
		{id: "starlink-client-secret", name: "Starlink API client secret", sev: High, ctx: []string{"starlink"}, ctx2: secret, core: c3Gen, ex: b64u(48),
			note: "With the client ID: the account's Starlink terminals (locations, telemetry, service lines) through the enterprise API.", src: "https://starlink.com/support/article/c3be63c6-a7a3-c054-cbb3-2602fac52ccb"},
		{id: "wiseflow-api-key", name: "UNIwise WISEflow API key", sev: Medium, ctx: []string{"wiseflow", "uniwise"}, core: c3Gen, ex: uid(), check: rnd,
			note: "The institution's WISEflow exam flows, participants and submissions.", src: "https://help.wiseflow.net/service-centre/api-authentication"},
		{id: "zenhub-api-key", name: "ZenHub personal API key", sev: Medium, ctx: []string{"zenhub"}, core: `[A-Za-z0-9_\-]{20,200}`, ex: b62(64),
			note: "The workspaces' boards, epics and estimates on top of the linked GitHub repositories.", src: "https://github.com/ZenHubIO/API"},
		{id: "gemstash-api-key", name: "Gemstash API key", sev: High, ctx: []string{"gemstash"}, core: `[0-9a-f]{32,64}`, ex: hex(32), check: rnd,
			note: "Pushes (and yanks) private gems on the company's Gemstash server: a supply-chain foothold in every app that installs them.", src: "https://github.com/rubygems/gemstash/blob/main/docs/gemstash-private-gems.7.md"},
		{id: "africastalking-api-key", name: "Africa's Talking API key", sev: High, ctx: []string{"africastalking", "africas_talking", "africa_talking", "africas-talking"},
			core: `atsk_[0-9a-f]{40,128}|[A-Za-z0-9_\-]{40,128}`, ex: hex(64),
			note: "With the username: sends SMS, voice calls and airtime billed to the account, and reads its message history.", src: "https://developers.africastalking.com/docs/application"},
		{id: "aiproxy-partial-key", name: "AIProxy partial key", sev: Low, ctx: []string{"aiproxy"}, core: `[A-Za-z0-9+/=_\-]{20,200}`, ex: b64u(44),
			note: "The client half of a split provider key: with the device check bypassed it spends the developer's OpenAI/Anthropic quota through the proxy.", src: "https://www.aiproxy.com/docs/faqs.md"},
		{id: "birdeye-api-key", name: "Birdeye API key", sev: Medium, ctx: []string{"birdeye"}, core: c3Gen, ex: hex(32),
			note: "The business account's reviews, customers and messaging (or, for Birdeye's market data API, its paid quota).", src: "https://support.birdeye.com/en/articles/12654181-birdeye-s-developer-portal"},
		{id: "brapi-token", name: "brapi.dev token", sev: Low, ctx: []string{"brapi"}, core: `[A-Za-z0-9]{16,64}`, ex: b62(22),
			note: "Spends the plan's quota of Brazilian market data requests.", src: "https://brapi.dev/docs/authentication"},
		{id: "clipdrop-api-key", name: "Clipdrop API key", sev: Low, ctx: []string{"clipdrop"}, core: `[0-9a-f]{64,128}|` + c3Gen, ex: hex(96), check: rnd,
			note: "Image edits billed to the account's credits.", src: "https://clipdrop.co/apis/docs/authentication"},
		{id: "cloudera-model-api-key", name: "Cloudera AI (CML) model API key", sev: Medium, ctx: []string{"cloudera", "cdsw"}, core: `[A-Za-z0-9_.\-]{20,1000}`, ex: b62(32),
			note: "Calls the workspace's deployed models (and the data they return) as the key's user.", src: "https://docs.cloudera.com/machine-learning/latest/models/topics/ml-model-api-key-for-models.html"},
		{id: "comet-api-key", name: "Comet (Comet ML / Opik) API key", sev: Medium, ctx: []string{"comet_api", "cometml", "comet_ml", "comet-ml", "comet-api", "opik_api", "opik-api"},
			core: `[A-Za-z0-9]{20,64}`, ex: b62(25),
			note: "The workspaces' experiments, models, datasets and LLM traces (prompts and responses).", src: "https://www.comet.com/docs/v2/api-and-sdk/rest-api/read-endpoints/"},
		{id: "hume-api-key", name: "Hume AI API key / secret", sev: Medium, ctx: []string{"hume_api", "humeai", "hume_ai", "hume-ai", "hume-api", "x-hume", "hume_secret"},
			core: `[A-Za-z0-9]{32,64}`, ex: b62(48),
			note: "Voice and emotion-model calls billed to the account, its configs and chat histories.", src: "https://dev.hume.ai/docs/introduction/api-key"},
		{id: "kairos-app-key", name: "Kairos face recognition app key", sev: Medium, ctx: []string{"kairos"}, core: c3Hex32 + `|[A-Za-z0-9]{20,64}`, ex: hex(32),
			note: "With the app ID: enrolls, lists and deletes the faces in the app's galleries (biometric data).", src: "https://face.kairos.com/docs/api"},
		{id: "kie-ai-api-key", name: "Kie.ai API key", sev: Medium, ctx: []string{"kie_ai", "kieai", "kie-ai", "api.kie.ai"}, core: c3Hex32 + `|[A-Za-z0-9_\-]{24,128}`, ex: hex(32), check: rnd,
			note: "Image, video and music generations billed to the account's credits.", src: "https://docs.kie.ai/common-api/get-account-credits"},
		{id: "logflare-access-token", name: "Logflare access token", sev: Medium, ctx: []string{"logflare"}, core: c3Gen, ex: b64u(32),
			note: "Ingests into and queries the account's log sources (with a private or management scope, reads every source's events and ingest tokens).", src: "https://docs.logflare.app/concepts/access-tokens/"},
		{id: "modelscope-access-token", name: "ModelScope access token", sev: Medium, ctx: []string{"modelscope"}, core: `ms-` + uuidRe + `|[A-Za-z0-9_\-]{20,128}`, ex: "ms-" + uid(),
			note: "API-Inference calls on the account's quota, and its private models and datasets on the hub (push access with write scope).", src: "https://www.modelscope.cn/docs/model-service/API-Inference/intro"},
		{id: "murf-api-key", name: "Murf AI API key", sev: Medium, ctx: []string{"murf"}, core: `[A-Za-z0-9_\-]{20,128}`, ex: b62(40),
			note: "Voice generations billed to the account's characters.", src: "https://murf.ai/api/docs/api-reference/voices/get-voices"},
		{id: "serpapi-api-key", name: "SerpApi API key", sev: Medium, ctx: []string{"serpapi", "serp_api"}, core: c3Hex64, ex: hex(64), check: rnd,
			note: "Searches billed to the plan; the account API returns the owner's email.", src: "https://serpapi.com/account-api"},
		{id: "tavus-api-key", name: "Tavus API key", sev: Medium, ctx: []string{"tavus"}, core: c3Hex32 + `|[A-Za-z0-9_\-]{24,128}`, ex: hex(32), check: rnd,
			note: "The account's video replicas of real people (make them say anything), conversations and generated videos, billed to it.", src: "https://docs.tavus.io/api-reference/authentication"},
		{id: "zegocloud-server-secret", name: "ZEGOCLOUD ServerSecret", sev: High, ctx: []string{"zego"}, ctx2: secret, core: c3Hex32, ex: hex(32), check: rnd,
			note: "With the AppID it mints tokens for any user and room: join or impersonate in the app's calls and live streams; also signs server API calls.", src: "https://www.zegocloud.com/docs/video-call/token"},
		{id: "bridge-api-server-token", name: "Bridge Interactive (Zillow) API server token", sev: Medium, ctx: []string{"bridgedataoutput", "bridge_api", "bridge-api", "zillow"},
			core: c3Hex32 + `|` + c3Gen, ex: hex(32), check: rnd,
			note: "The MLS and public-record datasets the app is licensed for (listings, agents, owners).", src: "https://bridgedataoutput.com/docs/platform/"},

		// ---- grouped row ----
		{id: "brightcove-client-secret", name: "Brightcove OAuth client secret", sev: High, ctx: []string{"brightcove"}, ctx2: secret, core: `[A-Za-z0-9_\-]{60,100}`, ex: b64u(86),
			note: "With the client ID it gets access tokens for the account's CMS, Analytics and Ingest APIs: videos, players and private media.", src: "https://apis.support.brightcove.com/oauth/guides/getting-access-tokens.html"},
		{id: "carto-api-access-token", name: "CARTO API access token", sev: Medium, ctx: []string{"carto_api", "cartoapi", "carto_token", "carto-api", "carto_access", "carto.com", "carto_auth"},
			core: c3JWT, check: jwtShaped, drop: jwtDropReason, ex: jwt(`"iss":"https://auth.carto.com/"`),
			note: "Queries the connections and data sources it is scoped to (the warehouse tables behind the maps).", src: "https://docs.carto.com/carto-for-developers/key-concepts/authentication-methods/api-access-tokens"},
		{id: "appsignal-api-token", name: "AppSignal API token / push key", sev: Medium, ctx: []string{"appsignal"}, core: uuidOr, ex: uid(), check: rnd,
			note: "A personal token reads the organization's apps, errors and performance samples (request parameters, session data); a push key sends data into it.", src: "https://docs.appsignal.com/api/v2/overview"},
		{id: "crowdsec-bouncer-key", name: "CrowdSec bouncer / LAPI key", sev: Medium, ctx: []string{"crowdsec"}, core: `[A-Za-z0-9+/=_\-]{16,128}`, ex: hex(32), check: rnd,
			note: "Reads the local API's ban decisions (which IPs are blocked); a machine credential can also add or delete decisions.", src: "https://docs.crowdsec.net/docs/local_api/bouncers"},
		{id: "socket-dev-api-token", name: "Socket.dev API token", sev: Medium, ctx: []string{"socket_security", "socketsecurity", "socket.dev", "socketdev", "socket_cli"},
			core: `sktsec_[A-Za-z0-9_]{20,128}|[A-Za-z0-9_\-]{24,128}`, ex: "sktsec_" + b62(60),
			note: "The organization's dependency scans, alerts and SBOMs: which vulnerable or malicious packages its repositories use.", src: "https://docs.socket.dev/reference/authentication"},
		{id: "odoo-api-key", name: "Odoo API key", sev: High, ctx: []string{"odoo_", "odoo-", "odoo."}, ctx2: []string{"api_key", "apikey", "api-key", "password", "passwd"},
			core: `[0-9a-f]{40}`, ex: hex(40), check: rnd,
			note: "With the login and database: XML-RPC/JSON-RPC as that user on the company's Odoo ERP (customers, invoices, HR).", src: "https://www.odoo.com/documentation/18.0/developer/reference/external_api.html"},
		{id: "nessus-linking-key", name: "Tenable Nessus linking key", sev: Medium, ctx: []string{"nessus", "tenable"}, ctx2: []string{"linking", "link_key", "linkingkey"},
			core: c3Hex64, ex: hex(64), check: rnd,
			note: "Links a scanner to the organization's Tenable manager: a rogue scanner receives scan policies (and their target credentials) and feeds back results.", src: "https://docs.tenable.com/nessus/Content/RetrieveLinkingKey.htm"},
		{id: "neoload-api-token", name: "Tricentis NeoLoad Web API token", sev: Medium, ctx: []string{"neoload"}, core: c3Gen, ex: hex(48),
			note: "The workspace's load tests and results; starts tests that send load at the configured targets.", src: "https://documentation.tricentis.com/neoload/latest/en/content/reference_guide/neoload_web/api.htm"},
		{id: "moneywave-api-secret", name: "Moneywave API key / secret", sev: Medium, ctx: []string{"moneywave"}, core: c3Gen, ex: b62(32),
			note: "With the API key pair: wallet balance, transfers and disbursements of the merchant.", src: "https://moneywave.flutterwave.com/"},
		{id: "xray-cloud-client-secret", name: "Xray Cloud (Jira) API client secret", sev: High, ctx: []string{"xray_", "xray-", "getxray", "xpandit", "xray.cloud"},
			ctx2: []string{"client_secret", "clientsecret", "client-secret"}, core: c3Hex64, ex: hex(64), check: rnd,
			note: "With the client ID: the Jira site's test cases, executions and evidence through the Xray API, as an admin-level key.", src: "https://docs.getxray.app/display/XRAYCLOUD/Global+Settings%3A+API+Keys"},
		{id: "yahoo-oauth-client-secret", name: "Yahoo OAuth client secret", sev: Medium, ctx: []string{"yahoo"},
			ctx2: []string{"client_secret", "clientsecret", "client-secret", "consumer_secret", "consumersecret", "consumer-secret"}, core: `[0-9a-f]{40}`, ex: hex(40), check: rnd,
			note: "With the client ID: exchanges intercepted authorization codes and refresh tokens for user tokens of the app (Mail, Fantasy, Ads scopes).", src: "https://developer.yahoo.com/oauth2/guide/"},
		{id: "ninzasms-api-key", name: "NinzaSMS API key", sev: Medium, ctx: []string{"ninza"}, core: c3Gen, ex: b62(40),
			note: "Sends SMS and OTPs billed to the account's balance under its sender IDs.", src: "https://ninzasms.in.net/"},
		{id: "polyapi-api-key", name: "PolyAPI API key", sev: High, ctx: []string{"polyapi"}, core: uuidOr, ex: uid(), check: rnd,
			note: "Runs the tenant's server functions and reads its variables (often the API secrets of integrated systems).", src: "https://docs.polyapi.io/"},
		{id: "obsidian-local-rest-api-key", name: "Obsidian Local REST API key", sev: Medium, ctx: []string{"obsidian"}, core: c3Hex64, ex: hex(64), check: rnd,
			note: "Reads and writes every note in the vault through the plugin (reachable when its port is exposed or forwarded).", src: "https://coddingtonbear.github.io/obsidian-local-rest-api/"},
		{id: "openclaw-gateway-token", name: "OpenClaw gateway token / password", sev: High, ctx: []string{"openclaw"}, ctx2: []string{"token", "password", "key", "secret"}, core: c3Gen, ex: b64u(48),
			note: "Connects to the agent gateway as an operator: runs the agent with its tools (shell, browser, messaging accounts) on the owner's machine.", src: "https://docs.openclaw.ai/gateway/security"},
		{id: "foodsafetykorea-api-key", name: "Food Safety Korea open API key", sev: Low, ctx: []string{"foodsafetykorea", "foodsafety_korea", "foodsafety"}, core: `[0-9a-f]{20}|` + c3Gen, ex: hex(20), check: rnd,
			note: "Spends the key's quota on public food-safety datasets; no account data behind it.", src: "https://www.foodsafetykorea.go.kr/api/main.do"},
		{id: "aes-cipher-key", name: "AES cipher key (named in config)", sev: Medium, ctx: []string{"aes_key", "aes-key", "aeskey", "aes_secret", "aes_256_key", "aes256_key", "aes_encryption_key"}, ctx2: []string{""},
			core: `[0-9a-fA-F]{32}|[0-9a-fA-F]{48}|[0-9a-fA-F]{64}|[A-Za-z0-9+/]{22}==|[A-Za-z0-9+/]{32}|[A-Za-z0-9+/]{43}=`, ex: hex(64), check: rnd,
			note: "Decrypts (and forges) whatever the application encrypts with it: stored fields, tokens, cookies or backups.", src: "https://csrc.nist.gov/pubs/fips/197/final"},

		// ---- partial sub-types ----
		{id: "apify-proxy-password", name: "Apify Proxy password", sev: Medium, ctx: []string{"apify"}, ctx2: []string{"proxy_password", "proxypassword", "proxy-password", "proxy_pass"},
			core: `[A-Za-z0-9]{20,40}`, ex: b62(25),
			note: "Routes traffic through Apify's residential and datacenter proxies billed to the account.", src: "https://docs.apify.com/platform/proxy/usage"},
		{id: "langsmith-scim-token", name: "LangSmith SCIM bearer token", sev: High, ctx: []string{"langsmith", "langchain"}, ctx2: []string{"scim"}, core: `[A-Za-z0-9_.\-]{20,500}`, ex: b64u(48),
			note: "Provisions and deprovisions the organization's LangSmith users: add an account to see every project's traces.", src: "https://docs.langchain.com/langsmith/user-management"},
		{id: "langsmith-license-key", name: "LangSmith / LangGraph self-hosted license key", sev: Low, ctx: []string{"langsmith", "langgraph", "langchain"}, ctx2: []string{"license"}, core: `[A-Za-z0-9+/=_.\-]{20,1000}`, ex: b64u(64),
			note: "Activates a paid self-hosted LangSmith or LangGraph deployment under the owner's license.", src: "https://docs.langchain.com/langsmith/self-hosted"},
		{id: "google-gemini-session-cookie", name: "Google __Secure-1PSID session cookie", sev: High, ctx: []string{"1psid"}, ctx2: []string{""},
			core: `g\.a000[A-Za-z0-9_\-]{60,300}|[A-Za-z0-9_\-]{60,90}\.`, ex: "g.a000" + b64u(140),
			note: "A signed-in Google session: with its companion cookies it opens Gemini, Gmail and other Google services as the account.", src: "https://policies.google.com/technologies/cookies"},

		// ---- nuclei token sprays ----
		{id: "1forge-api-key", name: "1Forge API key", sev: Low, ctx: []string{"1forge"}, core: `[A-Za-z0-9]{32}`, ex: b62(32),
			note: "Spends the plan's forex quote quota.", src: "https://1forge.com/api"},
		{id: "adoptapet-api-key", name: "Adopt-a-Pet API key", sev: Low, ctx: []string{"adoptapet"}, core: c3Gen, ex: hex(32),
			note: "The shelter's pet listings API quota.", src: "https://www.adoptapet.com/public/apis/pet_list.html"},
		{id: "amdoren-api-key", name: "Amdoren API key", sev: Low, ctx: []string{"amdoren"}, core: `[A-Za-z0-9]{30}`, ex: b62(30),
			note: "Spends the plan's currency and time zone quota.", src: "https://www.amdoren.com/currency-api/"},
		{id: "api2convert-api-key", name: "API2Convert API key", sev: Low, ctx: []string{"api2convert"}, core: c3Hex32, ex: hex(32), check: rnd,
			note: "File conversions billed to the account; reads its earlier jobs and their output files.", src: "https://www.api2convert.com/docs/getting-started/authentication"},
		{id: "bhagavadgita-api-key", name: "Bhagavad Gita API key", sev: Low, ctx: []string{"bhagavadgita", "bhagavad_gita"}, core: c3Gen, ex: b62(32),
			note: "Read-only text API quota.", src: "https://bhagavadgita.io/api"},
		{id: "api-bible-key", name: "API.Bible key", sev: Low, ctx: []string{"bible_api", "bibleapi", "api_bible", "api.bible", "scripture_api"}, core: c3Hex32, ex: hex(32), check: rnd,
			note: "The application's licensed Bible texts quota.", src: "https://docs.api.bible/getting-started/setup-an-account"},
		{id: "binaryedge-api-key", name: "BinaryEdge API key", sev: Medium, ctx: []string{"binaryedge"}, core: uuidRe, ex: uid(), check: rnd,
			note: "Internet-scan and leak search on the account's quota (recon on any target).", src: "https://docs.binaryedge.io/api-v2/"},
		{id: "bing-maps-api-key", name: "Bing Maps API key", sev: Low, ctx: []string{"bingmaps", "bing_maps", "bing-maps", "virtualearth"}, core: `[A-Za-z0-9_\-]{64}`, ex: b64u(64),
			note: "Map transactions billed to the Bing Maps for Enterprise account.", src: "https://learn.microsoft.com/en-us/bingmaps/getting-started/bing-maps-dev-center-help/getting-a-bing-maps-key"},
		{id: "blockchain-com-api-key", name: "Blockchain.com API key", sev: Low, ctx: []string{"blockchain_info", "blockchain.info", "blockchain_com", "blockchain.com", "blockchaininfo"}, core: uuidRe, ex: uid(), check: rnd,
			note: "Raises request limits on the explorer and receive-payments APIs (with an xpub it creates payment addresses for the merchant).", src: "https://www.blockchain.com/explorer/api"},
		{id: "bravenewcoin-api-key", name: "BraveNewCoin API key", sev: Low, ctx: []string{"bravenewcoin"}, core: c3Gen, ex: b62(50),
			note: "Spends the plan's market data quota.", src: "https://bravenewcoin.com/developers"},
		{id: "c99-api-key", name: "C99.nl API key", sev: Medium, ctx: []string{"c99_", "c99api", "c99.nl", "c99-"}, core: `[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}|` + c3Gen,
			ex:   up(5) + "-" + up(5) + "-" + up(5) + "-" + up(5),
			note: "Recon lookups (subdomains, IP history, leaks) on the account's quota.", src: "https://api.c99.nl/"},
		{id: "projectdiscovery-api-key", name: "ProjectDiscovery Cloud / Chaos API key", sev: Medium, ctx: []string{"chaos_key", "chaos-key", "chaos_api", "chaos-api", "pdcp_api", "pdcp-api", "projectdiscovery"},
			core: uuidOr, ex: uid(), check: rnd,
			note: "The account's ProjectDiscovery Cloud: its asset inventories and vulnerability scan results, and Chaos subdomain data.", src: "https://docs.projectdiscovery.io/api-reference/introduction"},
		{id: "charity-api-key", name: "CharityAPI key", sev: Low, ctx: []string{"charityapi", "charity_api", "charity-api"}, core: c3Gen, ex: b62(32),
			note: "Read-only nonprofit data quota.", src: "https://www.charityapi.org/"},
		{id: "codestats-api-key", name: "Code::Stats machine API key", sev: Low, ctx: []string{"codestats", "code_stats", "code-stats"},
			core: `SFMyNTY\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,}|` + c3Gen, ex: "SFMyNTY." + b64u(40) + "." + b64u(43),
			note: "Posts coding pulses as the user's machine (falsifies their public stats).", src: "https://codestats.net/api-docs"},
		{id: "coinmarketcap-api-key", name: "CoinMarketCap API key", sev: Low, ctx: []string{"coinmarketcap", "cmc_pro", "x-cmc", "cmc_api"}, core: uuidRe, ex: uid(), check: rnd,
			note: "Spends the plan's credits on market data.", src: "https://coinmarketcap.com/api/documentation/v1/#section/Authentication"},
		{id: "cooperhewitt-access-token", name: "Cooper Hewitt collection API access token", sev: Low, ctx: []string{"cooperhewitt", "cooper_hewitt"}, core: c3Hex32, ex: hex(32), check: rnd,
			note: "Read access to the museum collection API as the token's user.", src: "https://collection.cooperhewitt.org/api/"},
		{id: "ddownload-api-key", name: "ddownload API key", sev: Medium, ctx: []string{"ddownload"}, core: c3Gen, ex: b62(24),
			note: "The account's stored files: lists, uploads and deletes them.", src: "https://ddownload.com/api"},
		{id: "dribbble-access-token", name: "Dribbble access token", sev: Low, ctx: []string{"dribbble"}, core: c3Hex64 + `|` + c3Gen, ex: hex(64), check: rnd,
			note: "The user's shots and profile; with upload scope it posts shots as them.", src: "https://developer.dribbble.com/v2/oauth/"},
		{id: "europeana-api-key", name: "Europeana API key", sev: Low, ctx: []string{"europeana"}, core: `[A-Za-z0-9]{8,40}`, ex: b62(9) + "7", check: c3Short,
			note: "Read-only cultural heritage API quota.", src: "https://pro.europeana.eu/page/get-api"},
		{id: "festivo-api-key", name: "Festivo API key", sev: Low, ctx: []string{"festivo"}, core: uuidOr, ex: uid(), check: rnd,
			note: "Spends the plan's holiday-calendar quota.", src: "https://docs.getfestivo.com/"},
		{id: "flowdash-api-key", name: "Flowdash API key", sev: Medium, ctx: []string{"flowdash"}, core: c3Gen, ex: b62(32),
			note: "The workspace's workflows and their records (often customer and operations data).", src: "https://docs.flowdash.com/docs/api-introduction"},
		{id: "fontawesome-package-token", name: "Font Awesome Pro package token", sev: Medium, ctx: []string{"fontawesome", "fortawesome", "font_awesome", "font-awesome"}, core: uuidOr, ex: uid(), check: rnd,
			note: "Installs the paid Font Awesome Pro packages from npm.fontawesome.com under the owner's license (and reads its kits).", src: "https://docs.fontawesome.com/web/setup/packages"},
		{id: "fullhunt-api-key", name: "FullHunt API key", sev: Medium, ctx: []string{"fullhunt"}, core: uuidRe, ex: uid(), check: rnd,
			note: "Attack-surface searches on the account's quota, and its monitored assets.", src: "https://api-docs.fullhunt.io/"},
		{id: "giphy-api-key", name: "GIPHY API key", sev: Low, ctx: []string{"giphy"}, core: `[A-Za-z0-9]{32}`, ex: b62(32),
			note: "Spends the app's request quota (and can get it rate-limited or banned).", src: "https://developers.giphy.com/docs/api/"},
		{id: "gofile-api-token", name: "Gofile account token", sev: Medium, ctx: []string{"gofile"}, core: `[A-Za-z0-9]{32}`, ex: b62(32),
			note: "The account's uploaded files and folders: reads, replaces and deletes them.", src: "https://gofile.io/api"},
		{id: "gorest-access-token", name: "GoREST access token", sev: Low, ctx: []string{"gorest"}, core: c3Hex64, ex: hex(64), check: rnd,
			note: "Writes to the test REST API as the token's user.", src: "https://gorest.co.in/"},
		{id: "harvardart-api-key", name: "Harvard Art Museums API key", sev: Low, ctx: []string{"harvardart", "harvard_art", "harvard-art"}, core: uuidRe, ex: uid(), check: rnd,
			note: "Read-only collection API quota.", src: "https://github.com/harvardartmuseums/api-docs"},
		{id: "hirak-rates-api-key", name: "Hirak exchange rates API key", sev: Low, ctx: []string{"hirak"}, core: c3Gen, ex: b62(32),
			note: "Spends the plan's exchange-rate quota.", src: "https://rates.hirak.site/"},
		{id: "intelx-api-key", name: "Intelligence X API key", sev: Medium, ctx: []string{"intelx", "intelligencex"}, core: uuidRe, ex: uid(), check: rnd,
			note: "Leak and darknet searches (credentials, documents) on the account's plan.", src: "https://github.com/IntelligenceX/SDK"},
		{id: "intigriti-api-token", name: "Intigriti API token", sev: Medium, ctx: []string{"intigriti"}, core: `[A-Za-z0-9_.\-]{20,1000}`, ex: b64u(48),
			note: "The company's (or researcher's) Intigriti programs and submissions: undisclosed vulnerability reports.", src: "https://kb.intigriti.com/en/articles/7948217-intigriti-api"},
		{id: "ip2whois-api-key", name: "IP2WHOIS API key", sev: Low, ctx: []string{"ip2whois"}, core: `[A-Z0-9]{32}`, ex: up(32),
			note: "Spends the plan's WHOIS lookup quota.", src: "https://www.ip2whois.com/developers-api"},
		{id: "ipdata-api-key", name: "ipdata API key", sev: Low, ctx: []string{"ipdata"}, core: `[0-9a-f]{56}`, ex: hex(56), check: rnd,
			note: "Spends the plan's IP geolocation and threat lookups.", src: "https://docs.ipdata.co/docs/authentication"},
		{id: "iucn-api-token", name: "IUCN Red List API token", sev: Low, ctx: []string{"iucn"}, core: c3Hex64 + `|` + c3Gen, ex: hex(64), check: rnd,
			note: "Read-only species data quota under the holder's licence terms.", src: "https://api.iucnredlist.org/"},
		{id: "jsonbin-master-key", name: "JSONBin master / access key", sev: High, ctx: []string{"jsonbin", "x-master-key", "x-access-key"}, ctx2: []string{""},
			core: `\$2[aby]\$10\$[./A-Za-z0-9]{53}`, ex: "$2a$10$" + fake(c3Seed(), 53, aB62+"./"), check: func(s string) bool { return tokenish(s[7:]) },
			note: "Reads, rewrites and deletes the account's bins (apps keep config and user data there).", src: "https://jsonbin.io/api-reference/access-keys"},
		{id: "loqate-api-key", name: "Loqate (PCA Predict) API key", sev: Low, ctx: []string{"loqate", "pcapredict", "addressy"},
			core:  `[A-Z]{2}[0-9]{2}-[A-Z]{2}[0-9]{2}-[A-Z]{2}[0-9]{2}-[A-Z]{2}[0-9]{2}`,
			ex:    fake(c3Seed(), 2, "ABCDEFGHJKLMNPRSTUWXYZ") + "12-" + fake(c3Seed(), 2, "ABCDEFGHJKLMNPRSTUWXYZ") + "34-" + fake(c3Seed(), 2, "ABCDEFGHJKLMNPRSTUWXYZ") + "56-" + fake(c3Seed(), 2, "ABCDEFGHJKLMNPRSTUWXYZ") + "78",
			check: func(s string) bool { return !strings.HasPrefix(s, "AA11-AA11") },
			note:  "Address lookups billed to the account's credit.", src: "https://www.loqate.com/developers/api/generic/authentication/"},
		{id: "mailboxvalidator-api-key", name: "MailboxValidator API key", sev: Low, ctx: []string{"mailboxvalidator"}, core: `[A-Z0-9]{20}`, ex: up(20),
			note: "Spends the plan's email validation credits.", src: "https://www.mailboxvalidator.com/api-email-free"},
		{id: "malshare-api-key", name: "MalShare API key", sev: Low, ctx: []string{"malshare"}, core: c3Hex64, ex: hex(64), check: rnd,
			note: "Malware sample searches and downloads on the account's daily quota.", src: "https://malshare.com/doc.php"},
		{id: "abusech-auth-key", name: "abuse.ch (MalwareBazaar / ThreatFox / URLhaus) Auth-Key", sev: Low, ctx: []string{"malwarebazaar", "abuse.ch", "abuse_ch", "abusech", "threatfox", "urlhaus"},
			core: `[0-9a-f]{48}|` + c3Gen, ex: hex(48), check: rnd,
			note: "Queries and submits samples and IOCs as the account (submissions are attributed to it).", src: "https://bazaar.abuse.ch/api/"},
		{id: "myanimelist-client-credentials", name: "MyAnimeList API client ID / secret", sev: Low, ctx: []string{"myanimelist", "x-mal-client", "mal_client"}, core: c3Hex32 + `|` + c3Hex64, ex: hex(32), check: rnd,
			note: "The app's API identity (the secret also exchanges user authorization codes for tokens that edit their lists).", src: "https://myanimelist.net/apiconfig/references/authorization"},
		{id: "mywot-api-key", name: "MyWOT API key", sev: Low, ctx: []string{"mywot"}, core: c3Gen, ex: hex(40),
			note: "With the user ID: reputation lookups on the plan's quota.", src: "https://www.mywot.com/developers"},
		{id: "networksdb-api-key", name: "NetworksDB API key", sev: Medium, ctx: []string{"networksdb"}, core: uuidOr, ex: uid(), check: rnd,
			note: "IP ownership and DNS recon lookups on the account's quota.", src: "https://networksdb.io/api/docs"},
		{id: "notolytix-api-key", name: "Notolytix API key", sev: Low, ctx: []string{"notolytix"}, core: c3Gen, ex: b62(32),
			note: "Spends the plan's quota.", src: "https://notolytix.com/"},
		{id: "nownodes-api-key", name: "NOWNodes API key", sev: Low, ctx: []string{"nownodes"}, core: uuidOr, ex: uid(), check: rnd,
			note: "Blockchain node requests (including transaction broadcast) on the plan's quota.", src: "https://nownodes.io/documentation"},
		{id: "onyphe-api-key", name: "ONYPHE API key", sev: Medium, ctx: []string{"onyphe"}, core: `[0-9a-f]{40}`, ex: hex(40), check: rnd,
			note: "Exposure and leak searches on the account's plan (recon on any target).", src: "https://www.onyphe.io/documentation/api"},
		{id: "opengraphr-api-key", name: "Opengraphr API key", sev: Low, ctx: []string{"opengraphr"}, core: c3Gen, ex: b62(32),
			note: "Spends the plan's Open Graph scraping quota.", src: "https://opengraphr.com/docs"},
		{id: "orbintelligence-api-key", name: "Orb Intelligence API key", sev: Low, ctx: []string{"orbintelligence", "orb_intelligence"}, core: c3Gen, ex: hex(32),
			note: "Company data lookups on the plan's quota.", src: "https://api.orb-intelligence.com/docs/"},
		{id: "pagecdn-api-key", name: "PageCDN API key", sev: Medium, ctx: []string{"pagecdn"}, core: c3Hex64, ex: hex(64), check: rnd,
			note: "The account's CDN repositories: replaces files that websites load (script injection).", src: "https://pagecdn.com/docs/public-api"},
		{id: "petfinder-client-secret", name: "Petfinder API client secret", sev: Low, ctx: []string{"petfinder"}, ctx2: secret, core: `[A-Za-z0-9]{40}`, ex: b62(40),
			note: "With the client ID: the app's Petfinder API quota.", src: "https://www.petfinder.com/developers/v2/docs/"},
		{id: "prexview-api-key", name: "PrexView API key", sev: Low, ctx: []string{"prexview"}, core: c3Gen, ex: b62(40),
			note: "Document renders billed to the account, with its templates.", src: "https://prexview.com/docs/"},
		{id: "proxykingdom-api-key", name: "ProxyKingdom API key", sev: Low, ctx: []string{"proxykingdom"}, core: c3Gen, ex: b62(32),
			note: "Proxy lookups on the plan's quota.", src: "https://proxykingdom.com/"},
		{id: "rijksmuseum-api-key", name: "Rijksmuseum API key", sev: Low, ctx: []string{"rijksmuseum", "rijks_"}, core: `[A-Za-z0-9]{8,40}`, ex: b62(7) + "4", check: c3Short,
			note: "Read-only collection API quota.", src: "https://data.rijksmuseum.nl/object-metadata/api/"},
		{id: "savepage-api-key", name: "SavePage.io API key", sev: Low, ctx: []string{"savepage"}, core: c3Hex32 + `|` + c3Gen, ex: hex(32), check: rnd,
			note: "Screenshots and PDFs billed to the account.", src: "https://www.savepage.io/"},
		{id: "scanii-api-key", name: "Scanii API key / secret", sev: Medium, ctx: []string{"scanii"}, core: c3Gen, ex: hex(32), check: rnd,
			note: "Submits files for malware scanning on the account and reads earlier results (with the file names of the app's users).", src: "https://docs.scanii.com/article/149-authentication"},
		{id: "scrapingdog-api-key", name: "Scrapingdog API key", sev: Low, ctx: []string{"scrapingdog"}, core: `[0-9a-f]{24}|` + c3Gen, ex: hex(24), check: rnd,
			note: "Scrapes billed to the plan's credits.", src: "https://docs.scrapingdog.com/"},
		{id: "supportivekoala-api-key", name: "Supportivekoala API key", sev: Low, ctx: []string{"supportivekoala"}, core: c3Gen, ex: b62(32),
			note: "Image generations billed to the account, with its templates.", src: "https://supportivekoala.com/docs"},
		{id: "taiga-auth-token", name: "Taiga API auth token", sev: Medium, ctx: []string{"taiga_", "taiga-", "taiga.io"}, core: `[A-Za-z0-9_.\-]{20,1000}`, ex: jwt(`"token_type":"access"`),
			note: "The user's Taiga projects: user stories, issues, wiki pages and members.", src: "https://docs.taiga.io/api.html#_authentication"},
		{id: "thecatapi-api-key", name: "TheCatAPI key", sev: Low, ctx: []string{"thecatapi", "the_cat_api", "cat_api"}, core: `live_[A-Za-z0-9]{40,80}|` + uuidOr, ex: "live_" + b62(64),
			note: "The account's favourites, votes and uploads.", src: "https://developers.thecatapi.com/"},
		{id: "thedogapi-api-key", name: "TheDogAPI key", sev: Low, ctx: []string{"thedogapi", "the_dog_api", "dog_api"}, core: `live_[A-Za-z0-9]{40,80}|` + uuidOr, ex: "live_" + b62(64),
			note: "The account's favourites, votes and uploads.", src: "https://developers.thedogapi.com/"},
		{id: "tinypng-api-key", name: "TinyPNG (Tinify) API key", sev: Low, ctx: []string{"tinypng", "tinify"}, core: `[A-Za-z0-9_\-]{32}`, ex: b62(32),
			note: "Compressions billed to the account.", src: "https://tinypng.com/developers/reference"},
		{id: "weglot-api-key", name: "Weglot API key", sev: Medium, ctx: []string{"weglot"}, core: `wg_[0-9a-f]{32}|` + c3Gen, ex: "wg_" + hex(32),
			note: "Edits the website's translations: content shown to its foreign-language visitors (defacement, phishing links).", src: "https://developers.weglot.com/api/reference"},
		{id: "wordcloud-api-key", name: "WordCloudAPI key", sev: Low, ctx: []string{"wordcloudapi", "wordcloud_api", "wordcloud-api"}, core: c3Gen, ex: b62(32),
			note: "Spends the plan's render quota.", src: "https://wordcloudapi.com/"},
		{id: "wordnik-api-key", name: "Wordnik API key", sev: Low, ctx: []string{"wordnik"}, core: `[a-z0-9]{40,50}`, ex: fake(c3Seed(), 45, aLow),
			note: "Spends the application's dictionary quota.", src: "https://developer.wordnik.com/"},
		{id: "zoomeye-api-key", name: "ZoomEye API key", sev: Medium, ctx: []string{"zoomeye"}, core: `[A-Za-z0-9\-]{30,40}`, ex: uid(), check: rnd,
			note: "Host and web searches on the account's points (recon on any target).", src: "https://www.zoomeye.ai/doc"},
		{id: "sportybet-token", name: "SportyBet access token", sev: Medium, ctx: []string{"sportybet"}, core: `[A-Za-z0-9_.\-]{20,1000}`, ex: b64u(48),
			note: "The betting account it belongs to: balance, bets and personal details.", src: "https://www.sportybet.com/"},
		{id: "shoppable-api-token", name: "Shoppable API token", sev: Low, ctx: []string{"shoppable"}, core: c3Gen, ex: b62(32),
			note: "The retailer's Shoppable catalog and cart API.", src: "https://www.shoppable.com/"},
	}
	out := make([]*Detector, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.detector())
	}
	return out
}
