package detect

import "strings"

// Regional providers: Gulf, Korean and Indian
// payments, fraud and identity verification, hosting, forms, video,
// testing and API tooling, Shopify review and loyalty apps, Chinese
// cloud and push, and SMS gateways. None documents a prefix of its own,
// so each key is reported only when the key, path or call names the
// provider (ctx) and a credential word (ctx2, default keyWords), and the
// token is the whole value. Formats come from each provider's own
// documentation or official SDK (src).

func init() {
	for _, d := range e1Detectors() {
		Register(d)
	}
}

// e1Seed hands out the example seeds of this file (11300-11599; the
// tests use 11600-11699).
var e1SeedN uint32 = 11299

func e1Seed() uint32 {
	e1SeedN++
	if e1SeedN > 11599 {
		panic("providers_payments_fraud: example seeds exhausted")
	}
	return e1SeedN
}

// e1HMSManagement: a 100ms management token, the HS256 JWT the REST API
// takes, whose claims carry the app access key and type "management".
func e1HMSManagement(s string) bool {
	_, claims, ok := JWTParts(s)
	if !ok {
		return false
	}
	ak, _ := claims["access_key"].(string)
	typ, _ := claims["type"].(string)
	return ak != "" && typ == "management"
}

func e1Detectors() []*Detector {
	hex := func(n int) string { return fake(e1Seed(), n, aHex) }
	b62 := func(n int) string { return fake(e1Seed(), n, aB62) }
	b64u := func(n int) string { return fake(e1Seed(), n, aB64U) }
	uid := func() string { return uuidOf(e1Seed()) }
	rnd := b1Rand
	secret := []string{"secret"}
	gen := c3Gen
	uuidOr := uuidRe + `|` + c3Gen
	any := `[A-Za-z0-9_.+/=\-]{16,1000}`

	rows := []c3k{
		// ---- BNPL and payments: Gulf, Korea, India, global ----
		{id: "tabby-secret-key", name: "Tabby secret key", sev: Critical, ctx: []string{"tabby_", "tabby-", "tabby.", "tabbysecret", "tabbyapi", "tabbykey", "tabbypay"},
			ctx2: []string{"secret", "api_key", "apikey", "api-key", "sk_"}, core: `sk_(?:test_)?[A-Za-z0-9_\-]{16,100}`, ex: "sk_test_" + uid(),
			note: "Server key of a Tabby (BNPL) merchant: reads every payment with the shopper's name, phone and address, and captures, refunds or closes orders.", src: "https://docs.tabby.ai/openapi.yaml"},
		{id: "tamara-api-token", name: "Tamara merchant API token", sev: Critical, ctx: []string{"tamara"},
			ctx2: []string{"api_token", "apitoken", "api-token", "token", "bearer"}, core: any, ex: b64u(48),
			note: "Tamara (BNPL) merchant token: creates checkout sessions, reads order details with the customer's identity, and authorises, captures, cancels or refunds orders.", src: "https://docs.tamara.co/reference/getorderdetails.md"},
		{id: "portone-api-secret", name: "PortOne (iamport) API secret", sev: Critical, ctx: []string{"portone_", "portone-", "portone.io", "portoneapi", "@portone", "iamport", "imp_secret"},
			ctx2: secret, core: `[A-Za-z0-9_\-]{20,128}`, ex: b62(80),
			note: "PortOne V2 API secret (sent as \"Authorization: PortOne\"): reads payments, billing keys and customers of the store, cancels payments and charges saved billing keys.", src: "https://developers.portone.io/api/rest-v2/auth"},
		{id: "juspay-api-key", name: "Juspay API key", sev: Critical, ctx: []string{"juspay"}, core: gen, ex: strings.ToUpper(hex(30)), check: rnd,
			note: "With the merchant ID: Juspay says it is like the account password: creates orders and refunds, reads orders and customers' saved payment methods.", src: "https://docs.juspay.io/api-reference/docs"},
		{id: "fastspring-api-password", name: "FastSpring API credential password", sev: High, ctx: []string{"fastspring"},
			ctx2: []string{"password", "passwd", "pass", "secret"}, core: gen, ex: b64u(22),
			note: "With the API username: reads and edits the store's products, prices, orders and subscriptions (cancel or change them) and customers' accounts.", src: "https://developer.fastspring.com/reference/getting-started-with-your-api"},
		{id: "2checkout-secret-key", name: "2Checkout (Verifone) secret key / secret word", sev: High, ctx: []string{"2checkout", "twocheckout", "2co_", "2co-", "avangate"},
			ctx2: secret, core: `[A-Za-z0-9_\-!@#$%^&*()+=?~]{12,128}`, ex: b64u(32),
			note: "With the merchant code it signs X-Avangate-Authentication: orders, subscriptions, refunds and customers of the account; the secret word forges IPN/INS payment notifications.", src: "https://docs.2checkout.com/get-started-with-the-2checkout-api/get-started-with-the-2checkout-api/authentication-and-use-cases/api-authentication.md"},
		{id: "robokassa-password", name: "Robokassa technical password (#1 / #2)", sev: High, ctx: []string{"robokassa"},
			ctx2: []string{"pass", "password", "secret"}, core: `[A-Za-z0-9_\-]{8,64}`, ex: b62(20), check: rnd,
			note: "Password #1 signs payment requests (pay a lower sum for an order) and password #2 checks ResultURL notifications (forge \"paid\" callbacks).", src: "https://docs.robokassa.ru/ru/pay-interface"},

		// ---- fraud, identity verification and bot defence ----
		{id: "seon-license-key", name: "SEON API license key", sev: High, ctx: []string{"seon_", "seon-", "seon.io", "seonapi", "seonlicense"},
			ctx2: []string{"license", "licence", "api_key", "apikey", "api-key", "x-api-key"}, core: gen, ex: uid(),
			note: "Runs fraud, email, phone and AML lookups billed to the account and reads its transactions, labels and the people they score.", src: "https://docs.seon.io/api-reference/index"},
		{id: "jumio-client-secret", name: "Jumio OAuth client secret / API secret", sev: High, ctx: []string{"jumio"}, ctx2: secret, core: any, ex: b62(32),
			note: "With the API token or client ID: starts identity verifications and retrieves completed ones, including ID document images, selfies and extracted personal data.", src: "https://documentation.jumio.ai/docs/developer-resources/API/authorization"},
		{id: "trulioo-api-key", name: "Trulioo API key / client secret", sev: High, ctx: []string{"trulioo"}, core: any, ex: b64u(40),
			note: "Runs identity and business verifications billed to the account and reads their transaction records (names, dates of birth, ID numbers, addresses).", src: "https://developer.trulioo.com/docs/keys-and-authentication"},
		{id: "shufti-secret-key", name: "Shufti Pro secret key", sev: High, ctx: []string{"shufti"}, ctx2: secret, core: any, ex: hex(64), check: rnd,
			note: "With the client ID: creates KYC/AML verifications and fetches their results, ID document images and the verified people's data.", src: "https://developers.shuftipro.com/docs/get_started"},
		{id: "socure-api-key", name: "Socure API key", sev: High, ctx: []string{"socure"}, core: uuidOr, ex: uid(), check: rnd,
			note: "Runs RiskOS / ID+ evaluations billed to the account, returning identity, fraud and watchlist data about the person submitted.", src: "https://help.socure.com/riskos/reference/authentication"},
		{id: "alloy-api-secret", name: "Alloy workflow / API secret", sev: High, ctx: []string{"alloy.co", "alloy_workflow", "alloy-workflow", "alloyworkflow", "alloy_api", "alloy-api", "alloyapi", "alloy_secret", "alloy-secret"},
			ctx2: secret, core: any, ex: b62(32),
			note: "With the token: full API access to the Alloy account: runs evaluations and reads entities with their identity documents, KYC results and bank data.", src: "https://developer.alloy.com/public/docs/authentication-guide"},
		{id: "sardine-client-secret", name: "Sardine client secret", sev: High, ctx: []string{"sardine"}, ctx2: secret, core: any, ex: uid(),
			note: "With the client ID: calls the risk, identity and payment APIs of the account (server-side only, per Sardine) and reads their customer and device intelligence.", src: "https://docs.payments.sardine.ai/integration_guides/identity/api_integration.md"},
		{id: "arkose-private-key", name: "Arkose Labs private key", sev: Medium, ctx: []string{"arkose", "funcaptcha"}, ctx2: []string{"private", "secret"}, core: uuidOr, ex: uid(), check: rnd,
			note: "The Verify API key Arkose says must stay server-side: reads session verdicts and risk data, and in a bundle shows the bot check is checked client-side.", src: "https://developer.arkoselabs.com/docs/server-side-integration"},

		// ---- hosting, forms, surveys, e-signature ----
		{id: "kinsta-api-key", name: "Kinsta API key", sev: Critical, ctx: []string{"kinsta"}, core: any, ex: b64u(48),
			note: "Company-wide Kinsta API: lists every site and environment, reads logs, clears caches, restarts PHP, pushes environments live and deletes sites.", src: "https://api-docs.kinsta.com/api-reference/authentication/validate-api-key"},
		{id: "pantheon-machine-token", name: "Pantheon (Terminus) machine token / personal access token", sev: Critical, ctx: []string{"pantheon", "terminus_", "terminus-"},
			ctx2: []string{"machine", "token", "pat"}, core: any, ex: b64u(43),
			note: "Logs Terminus in as the user: every site's code, databases and files (backups), environment variables and deploys.", src: "https://docs.pantheon.io/machine-tokens"},
		{id: "forminit-api-token", name: "Forminit (Getform) API token", sev: Medium, ctx: []string{"forminit_", "forminit-", "forminit.com", "getform.io", "getform_api", "getform-api", "getform_token"},
			core: any, ex: "fi_" + b62(32),
			note: "Reads the forms' submissions (names, emails, messages, uploaded files) and submits in Protected mode.", src: "https://forminit.com/docs/list-submissions-api/"},
		{id: "formspree-api-key", name: "Formspree master API key / deploy key", sev: Medium, ctx: []string{"formspree"},
			ctx2: []string{"deploy_key", "deploy-key", "deploykey", "master", "api_key", "apikey", "api-key", "secret"}, core: any, ex: hex(32), check: rnd,
			note: "A master key reads and deletes a form's submissions (visitors' names, emails, messages); a deploy key rewrites the project's forms and their notification targets.", src: "https://help.formspree.io/articles/the-forms-api/api-keys.md"},
		{id: "surveymonkey-access-token", name: "SurveyMonkey access token", sev: High, ctx: []string{"surveymonkey", "survey_monkey", "survey-monkey"},
			ctx2: []string{"access_token", "accesstoken", "access-token", "token", "bearer"}, core: any, ex: b64u(64),
			note: "With its scopes: the account's surveys, collectors and every response (respondents' answers, emails and IPs).", src: "https://api.surveymonkey.com/v3/docs"},
		{id: "signnow-token", name: "signNow API key / access token", sev: High, ctx: []string{"signnow", "sign_now", "sign-now"}, core: any, ex: hex(64), check: rnd,
			note: "Acts as the signNow user: reads and downloads documents (signed contracts), sends signing invites and edits templates.", src: "https://docs.signnow.com/docs/signnow/authentication"},
		{id: "rocketchat-personal-access-token", name: "Rocket.Chat personal access token", sev: High, ctx: []string{"rocketchat", "rocket_chat", "rocket-chat", "rocket.chat"},
			ctx2: []string{"token", "pat", "personal"}, core: `[A-Za-z0-9_\-]{43}`, ex: b62(43),
			note: "With the user ID: acts as the user on the workspace (an admin's token reads every room and message and manages users).", src: "https://github.com/RocketChat/Rocket.Chat/blob/develop/apps/meteor/imports/personal-access-tokens/server/api/methods/generateToken.ts"},

		// ---- video and realtime ----
		{id: "whereby-api-key", name: "Whereby Embedded API key", sev: Medium, ctx: []string{"whereby"}, core: any, ex: b64u(40),
			note: "Creates, lists and deletes the organization's meeting rooms (host room URLs included) and reads their insights and recordings.", src: "https://docs.whereby.com/reference/whereby-rest-api-reference"},
		{id: "100ms-app-secret", name: "100ms app secret", sev: High, ctx: []string{"100ms", "hms_secret", "hms-secret", "hmssecret"}, ctx2: secret, core: any, ex: b64u(64),
			note: "With the access key it signs management and auth tokens: joins any room with any role, lists and ends rooms and reads recordings.", src: "https://www.100ms.live/docs/server-side/v2/introduction/authentication-and-tokens"},
		{id: "dyte-api-key", name: "Dyte (Cloudflare RealtimeKit) API key", sev: High, ctx: []string{"dyte"}, core: uuidOr, ex: uid(), check: rnd,
			note: "With the organization ID: creates meetings and participant tokens (join any meeting) and reads recordings and sessions.", src: "https://docs.dyte.io/guides/rest-apis/quickstart"},

		// ---- observability, testing, API design ----
		{id: "appdynamics-api-client-secret", name: "AppDynamics API client secret", sev: High, ctx: []string{"appdynamics", "appd_", "appd-"}, ctx2: []string{"secret"}, core: uuidRe, ex: uid(), check: rnd,
			note: "With the client name and account: an OAuth token for the controller's REST API with the client's roles (applications, metrics, snapshots, configuration).", src: "https://help.splunk.com/en/appdynamics-on-premises/extend-appdynamics/26.11.0/extend-splunk-appdynamics/splunk-appdynamics-apis/api-clients"},
		{id: "testrail-api-key", name: "TestRail API key", sev: Medium, ctx: []string{"testrail"}, core: any, ex: b64u(30),
			note: "With the user's email: reads and edits projects, test cases, runs and results on the TestRail instance.", src: "https://github.com/gurock/testrail-api"},
		{id: "applitools-api-key", name: "Applitools API key", sev: Medium, ctx: []string{"applitools", "eyes_api_key", "eyes-api-key", "eyesapikey"}, core: any, ex: b62(48),
			note: "Runs visual tests on the account and reads its baselines and screenshots (pages of staging and internal apps).", src: "https://unpkg.com/@applitools/eyes-selenium@4.82.52/README.md"},
		{id: "swaggerhub-api-key", name: "SwaggerHub (API Hub) API key", sev: High, ctx: []string{"swaggerhub", "swagger_hub", "swagger-hub"}, core: uuidOr, ex: uid(), check: rnd,
			note: "Reads the user's and organizations' API definitions (private ones too), publishes and deletes versions and manages members.", src: "https://github.com/SmartBear/swaggerhub-cli"},
		{id: "basecamp-access-token", name: "Basecamp access token / OAuth secret", sev: High, ctx: []string{"basecamp", "37signals"},
			ctx2: []string{"token", "access", "bearer", "secret"}, core: any, ex: "BAhbB0ki" + b64u(60),
			note: "Acts as the user in every Basecamp account they belong to: projects, messages, files, to-dos and people.", src: "https://github.com/basecamp/bc3-api/blob/master/sections/authentication.md"},

		// ---- CDN and file processing ----
		{id: "keycdn-api-key", name: "KeyCDN API key", sev: High, ctx: []string{"keycdn"}, core: gen, ex: "sk_prod_" + b62(24),
			note: "Lists, edits and purges the account's zones (origin, caching, SSL settings), so traffic can be pointed elsewhere.", src: "https://www.keycdn.com/api"},
		{id: "filestack-app-secret", name: "Filestack app secret", sev: High, ctx: []string{"filestack"}, ctx2: []string{"secret"}, core: any, ex: b62(26),
			note: "Signs Filestack policies: reads, overwrites and deletes any file of the app when Security is on (the API key alone is public).", src: "https://www.filestack.com/docs/security/"},
		{id: "transloadit-auth-secret", name: "Transloadit auth secret", sev: High, ctx: []string{"transloadit"}, ctx2: []string{"secret"}, core: any, ex: hex(40), check: rnd,
			note: "With the auth key it signs Assembly requests: runs encodings billed to the account and reads its Assemblies with the stored files' URLs.", src: "https://transloadit.com/docs/api/authentication/"},

		// ---- sales data and AI media ----
		{id: "zoominfo-client-secret", name: "ZoomInfo client secret / API password", sev: High, ctx: []string{"zoominfo", "zoom_info", "zoom-info"},
			ctx2: []string{"secret", "password", "passwd"}, core: any, ex: b64u(40),
			note: "With the client ID or username: B2B contact and company data billed to the account's credits (names, direct phones, emails).", src: "https://docs.gtm.ai/docs/client-credentials-flow"},
		{id: "dropcontact-api-key", name: "Dropcontact API key", sev: Medium, ctx: []string{"dropcontact"}, core: any, ex: b62(30),
			note: "Enriches contacts (professional emails and phones) on the account's credits and reads the results of its enrichment requests.", src: "https://developer.dropcontact.com/en/authentication/"},
		{id: "pika-api-key", name: "Pika API key", sev: Medium, ctx: []string{"pika.art", "pika_api", "pika-api", "pikaapi", "pika_key", "pika-key", "pikaart"}, core: any, ex: b64u(40),
			note: "Generates videos billed to the organization's balance and reads its generations.", src: "https://dev.pika.art/models/quick-start"},
		{id: "synthesia-api-key", name: "Synthesia API key", sev: Medium, ctx: []string{"synthesia"}, core: any, ex: hex(32), check: rnd,
			note: "Creates AI avatar videos on the account's credits and lists, downloads or deletes its videos.", src: "https://docs.synthesia.io/reference/synthesia-api-quickstart"},
		{id: "baichuan-api-key", name: "Baichuan API key", sev: Medium, ctx: []string{"baichuan"}, core: any, ex: b62(40),
			note: "Runs Baichuan model calls billed to the account.", src: "https://github.com/baichuan-inc/baichuan-mcp-servers"},
		{id: "stepfun-api-key", name: "StepFun API key", sev: Medium, ctx: []string{"stepfun_", "stepfun-", "stepfun.com", "stepfun.ai", "step_api_key", "step-api-key"}, core: any, ex: b62(64),
			note: "Runs StepFun model calls billed to the account and reads its files.", src: "https://platform.stepfun.com/docs/api-reference/models/list"},

		// ---- Shopify loyalty, reviews and SMS marketing apps ----
		{id: "smile-io-api-key", name: "Smile.io API key / OAuth token", sev: High, ctx: []string{"smile.io", "smileio", "smile_io", "smile-io"},
			core: `(?:api|oa2)_[A-Za-z0-9]{12,128}`, ex: "api_" + b62(16),
			note: "The store's loyalty program: customers (emails, points balances), point adjustments and reward redemptions (issue discount codes).", src: "https://dev.smile.io/api/authentication"},
		{id: "stamped-private-key", name: "Stamped.io API private key", sev: Medium, ctx: []string{"stamped.io", "stamped_io", "stamped-io"},
			ctx2: []string{"private", "secret"}, core: any, ex: b62(32),
			note: "With the public key and store hash: reads, edits and deletes the store's reviews and reads reviewers' emails and orders.", src: "https://stampedsupport.stamped.io/hc/en-us/articles/10152777765659-Stamped-REST-API"},
		{id: "loox-api-key", name: "Loox merchant API key", sev: Medium, ctx: []string{"loox"}, core: any, ex: b64u(40),
			note: "With the public store ID: reads the store's reviews with reviewers' details through the Loox merchant API.", src: "https://help.loox.io/support/solutions/articles/501000356871-loox-reviews-api-and-webhooks"},
		{id: "okendo-api-key", name: "Okendo merchant API key", sev: Medium, ctx: []string{"okendo"}, core: gen, ex: b62(32),
			note: "With the Okendo user ID: the store's reviews, questions and reviewers' details through the merchant REST API.", src: "https://docs.okendo.io/merchant-rest-api"},
		{id: "judgeme-private-token", name: "Judge.me private API token", sev: Medium, ctx: []string{"judgeme", "judge.me", "judge_me", "judge-me"}, ctx2: []string{"private"}, core: gen, ex: b64u(27),
			note: "With the shop domain: reads every review with reviewers' emails, and edits, hides or deletes reviews.", src: "https://judge.me/help/en/articles/8409180-judge-me-api"},
		{id: "attentive-api-key", name: "Attentive API key", sev: High, ctx: []string{"attentivemobile", "attentive_api", "attentive-api", "attentiveapi", "attentive.com"},
			core: any, ex: b64u(48),
			note: "The company's SMS and email subscribers (phone numbers, emails), custom events and attributes, and its product catalog.", src: "https://docs.attentive.com/docs/test-authentication"},
		{id: "postscript-api-key", name: "Postscript private API key", sev: High, ctx: []string{"postscript.io", "postscript_api", "postscript-api", "postscriptapi", "postscript_private", "postscript_secret", "postscript_key", "postscriptio"},
			core: `sk_(?:partner_)?[A-Za-z0-9]{12,128}`, ex: "sk_" + b62(32),
			note: "The shop's SMS subscribers (phone numbers), keywords and messages: sends SMS to the whole list in the brand's name.", src: "https://developers.postscript.io/docs/api-authentication"},
		{id: "gelato-api-key", name: "Gelato (print on demand) API key", sev: High, ctx: []string{"gelatoapis", "gelato_print", "gelato-print", "gelatoprint"}, core: any, ex: uid(),
			note: "Places print-on-demand orders billed to the account and reads its orders with customers' shipping addresses.", src: "https://developers.gelato.com/docs/"},

		// ---- Chinese cloud, storage and push ----
		{id: "upyun-form-api-secret", name: "UPYUN form API secret", sev: Medium, ctx: []string{"upyun"},
			ctx2: []string{"form_api", "formapi", "form-api", "form_secret", "formsecret"}, core: `[A-Za-z0-9+/]{20,64}={0,2}`, ex: fake(e1Seed(), 27, aB62+"+/") + "=",
			note: "Signs upload policies of the bucket: upload or overwrite any file path (with content type and size of the attacker's choice).", src: "https://help.upyun.com/knowledge-base/form_api/"},
		{id: "ksyun-secret-access-key", name: "Kingsoft Cloud (ksyun) SecretAccessKey", sev: Critical, ctx: []string{"ksyun", "ks_secret_access", "ks-secret-access", "kingsoft"}, ctx2: secret, core: any, ex: b64u(40),
			note: "With the AccessKey ID: signs API calls to the account's Kingsoft Cloud resources (instances, storage, network) with the key's permissions.", src: "https://github.com/KscSDK/ksc-sdk-python"},
		{id: "ucloud-private-key", name: "UCloud API PrivateKey", sev: Critical, ctx: []string{"ucloud"}, ctx2: []string{"private", "secret"}, core: gen, ex: hex(40), check: rnd,
			note: "With the PublicKey: signs UCloud API calls for the account's projects (hosts, databases, storage, billing).", src: "https://docs.ucloud.cn/api/summary/signature"},
		{id: "getui-master-secret", name: "Getui (个推) MasterSecret", sev: High, ctx: []string{"getui_", "getui-", "getui.com", "igetui", "getuimaster"},
			ctx2: []string{"master", "secret"}, core: gen, ex: b62(22),
			note: "With the AppID and AppKey: push notifications to every device of the app (phishing links in the app's name) and reads push reports.", src: "https://docs.getui.com/getui/server/rest_v2/token/"},
		{id: "umeng-master-secret", name: "Umeng (友盟) App Master Secret", sev: High, ctx: []string{"umeng"}, ctx2: []string{"master", "secret"}, core: gen, ex: hex(32), check: rnd,
			note: "With the Appkey: signs push requests to every device of the app and reads push task status.", src: "https://devs.umeng.com/docs/67966/detail/68343"},
		{id: "easemob-client-secret", name: "Easemob (环信) client secret", sev: High, ctx: []string{"easemob", "huanxin"}, ctx2: []string{"secret"}, core: any, ex: b64u(31),
			note: "With the client ID: an app token for the IM REST API: reads users and chat history, sends messages as any user, and deletes accounts.", src: "https://doc.easemob.com/document/server-side/easemob_app_token.html"},

		// ---- messaging and attribution ----
		{id: "kochava-api-key", name: "Kochava API key", sev: High, ctx: []string{"kochava"}, core: uuidOr, ex: strings.ToUpper(uid()), check: rnd,
			note: "Reads the account's apps, attribution reports and raw install and event data (device identifiers, IPs) and edits app settings.", src: "https://support.kochava.com/articles/analytics-reports-api/20328-app-management-api/"},
		{id: "termii-api-key", name: "Termii API key", sev: Medium, ctx: []string{"termii"}, core: any, ex: b62(58),
			note: "Sends SMS, WhatsApp and voice OTPs billed to the account under its sender IDs, and reads its balance and message history.", src: "https://developers.termii.com/authentication"},
		{id: "kaleyra-api-key", name: "Kaleyra API key", sev: Medium, ctx: []string{"kaleyra"}, core: gen, ex: "A" + hex(31), check: rnd,
			note: "With the account SID: sends SMS, WhatsApp and voice messages billed to the account under its sender IDs.", src: "https://developers.kaleyra.io/docs/view-api-key-and-sid"},
	}
	out := make([]*Detector, 0, len(rows)+1)
	for _, r := range rows {
		out = append(out, r.detector())
	}

	hmsTok := makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"access_key":"`+hex(24)+`","type":"management","version":2,"iat":1730000000,"nbf":1730000000,"exp":1730604800,"jti":"`+uid()+`"}`)
	hmsApp := makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"access_key":"`+hex(24)+`","type":"app","version":2,"room_id":"`+hex(24)+`","user_id":"u1","role":"host","iat":1730000000,"jti":"`+uid()+`"}`)
	out = append(out, p3{id: "100ms-management-token", name: "100ms management token", kind: Secret, sev: High,
		kw: []string{"eyj"}, core: c3JWT, check: e1HMSManagement, ex: hmsTok, not: []string{hmsApp},
		note: "Bearer token of the 100ms REST API (valid up to 14 days): lists, creates and ends rooms, reads sessions and recordings, and mints room codes to join any room.",
		src:  "https://www.100ms.live/docs/server-side/v2/introduction/authentication-and-tokens"}.build())
	return out
}
