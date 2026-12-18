package detect

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// Provider sweep (2026): SaaS and API providers a pentester meets in JS
// bundles, mobile apps, repositories and CI that had no detector yet:
// mobile attribution, analytics and push SDK back ends, Indian and
// Chinese messaging and cloud, payments and commerce platforms, crypto
// exchanges, LLM tooling, monitoring and developer tools. Formats come
// from each provider's own documentation or official SDK (src). Keys
// with a documented prefix or URL get their own pattern; keys with no
// documented shape are reported only when the key, path or call names
// the provider and a credential word (c3k rows) and the token is the
// whole value.

func init() {
	for _, d := range d2Detectors() {
		Register(d)
	}
	for _, d := range d2Keyed() {
		Register(d)
	}
}

// d2Seed hands out the example seeds of this file (10800-11299).
var d2SeedN uint32 = 10799

func d2Seed() uint32 {
	d2SeedN++
	if d2SeedN > 11299 {
		panic("providers_mobile_analytics: example seeds exhausted")
	}
	return d2SeedN
}

var (
	d2InfobipHdr   = regexp.MustCompile(`App\s+(?P<secret>[0-9a-f]{32}-` + uuidRe + `)(?:$|[^0-9A-Za-z\-])`)
	d2InfobipWhole = regexp.MustCompile(`^\s*(?P<secret>[0-9a-f]{32}-` + uuidRe + `)\s*$`)
)

// d2Infobip: an Infobip API key after the documented "Authorization: App"
// scheme, or as the whole value of a key that names Infobip.
func d2Infobip(in Input) []Span {
	var spans []Span
	if strings.Contains(in.Value, "App") {
		spans = regexSpans(d2InfobipHdr, in.Value)
	}
	if len(spans) == 0 && ctxHas(in, []string{"infobip"}, nil) {
		spans = regexSpans(d2InfobipWhole, in.Value)
	}
	out := spans[:0]
	for _, sp := range spans {
		if Entropy(sp.Secret[:32]) >= 3.0 {
			out = append(out, sp)
		}
	}
	return out
}

func d2Detectors() []*Detector {
	hex := func(n int) string { return fake(d2Seed(), n, aHex) }
	b62 := func(n int) string { return fake(d2Seed(), n, aB62) }
	uid := func() string { return uuidOf(d2Seed()) }

	infobip := hex(32) + "-" + uid()
	eppo := b62(15) + "." + base64.RawURLEncoding.EncodeToString([]byte("eh="+fake(d2Seed(), 6, aLow)+".e.eppo.cloud&cs="+fake(d2Seed(), 6, aLow)))
	twoF := uid()
	mollie := "live_" + b62(30)
	mollieAT := "access_" + b62(40)
	rcSK := "sk_" + b62(32)
	rcPub := "appl_" + b62(27)
	branch := "secret_live_" + b62(32)
	asat := "asat_" + hex(32)
	tinv := "t." + fake(d2Seed(), 86, aB64U)
	yoo := "4100" + fake(d2Seed(), 11, "0123456789") + "." + fake(d2Seed(), 103, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	moyasar := "sk_live_" + b62(40)
	opk := "opk_" + hex(42)
	dsp := "dsp_" + b62(40)
	chpt := "chpt_" + hex(14)
	smtp2go := "api-" + strings.ToUpper(hex(32))
	graphKey := hex(32)
	chainKey := hex(32)
	gbKey := hex(32)
	cronKey := hex(32)

	ds := []p3{
		{id: "infobip-api-key", name: "Infobip API key", kind: Secret, sev: High,
			kw: []string{"infobip", "app"}, match: d2Infobip,
			ex: infobip, js: `fetch(base+"/sms/2/text/advanced",{headers:{Authorization:"App ` + infobip + `"}})`, redact: [2]int{4, 4},
			not:  []string{`var h={Authorization:"App ` + strings.Repeat("0", 32) + "-" + uuidOf(11299) + `"};`},
			note: "Sends SMS, WhatsApp, voice and email through the account's channels and sender IDs on its bill, and reads message logs (recipients' numbers and texts).",
			src:  "https://www.infobip.com/docs/essentials/api-essentials/api-authentication"},
		{id: "eppo-sdk-key", name: "Eppo SDK key", kind: Review, sev: Low,
			kw: []string{".zwg9"}, lit: ".ZWg9", core: `[A-Za-z0-9_\-]{10,64}\.ZWg9[A-Za-z0-9_\-]{8,400}`,
			check: func(s string) bool { return tokenish(s[:strings.IndexByte(s, '.')]) },
			ex:    eppo, not: []string{"aaaaaaaaaaaaaaa.ZWg9" + strings.Repeat("a", 20)},
			note: "Client SDK keys ship in apps; a server SDK key of the same shape downloads every flag's targeting rules and experiment allocations of the environment.",
			src:  "https://docs.rs/crate/eppo_core/latest/source/src/sdk_key.rs"},
		{id: "2factor-api-key-url", name: "2Factor.in API key in URL", kind: Secret, sev: Medium,
			kw: []string{"2factor.in"}, lit: "2factor.in", raw: true, core: `2factor\.in/API/V1/(?P<secret>` + uuidRe + `)/`,
			check: b1Rand, ex: twoF, js: `fetch("https://2factor.in/API/V1/` + twoF + `/SMS/"+phone+"/AUTOGEN")`, redact: [2]int{4, 4},
			note: "Sends OTP SMS and voice calls billed to the account's balance and checks OTPs it issued (an attacker can drain credit or flood users).",
			src:  "https://2factor.in/API/DOCS/SMS_OTP.html"},

		// ---- payments, subscriptions, commerce ----
		{id: "mollie-api-key", name: "Mollie API key", kind: Secret, sev: Critical,
			ctx: []string{"mollie"}, core: `(?:live|test)_[A-Za-z0-9]{30,40}`, check: c4Tail,
			ex: mollie, js: `var MOLLIE_API_KEY="` + mollie + `";`, redact: [2]int{5, 4},
			not:  []string{`var MOLLIE_API_KEY="live_` + strings.Repeat("x", 30) + `";`, `var api_key="` + mollie + `";`},
			note: "Server key of a Mollie profile: creates and refunds payments, reads payments, customers and their mandates; a live_ key moves real money.",
			src:  "https://github.com/mollie/mollie-api-php/blob/master/src/Http/Auth/TokenValidator.php"},
		{id: "mollie-access-token", name: "Mollie organization / OAuth access token", kind: Secret, sev: Critical,
			ctx: []string{"mollie"}, core: `access_[A-Za-z0-9]{30,64}`, check: c4Tail,
			ex: mollieAT, js: `var MOLLIE_ACCESS_TOKEN="` + mollieAT + `";`, redact: [2]int{7, 4},
			note: "Organization-level Mollie access: every profile's payments, refunds, settlements and invoices with the token's scopes.",
			src:  "https://github.com/mollie/mollie-api-php/blob/master/src/Http/Auth/TokenValidator.php"},
		{id: "revenuecat-secret-key", name: "RevenueCat secret API key", kind: Secret, sev: High,
			ctx: []string{"revenuecat", "revenue_cat", "revenue-cat"}, core: `sk_[A-Za-z0-9]{20,64}`, check: c4Tail,
			ex: rcSK, js: `var REVENUECAT_SECRET_KEY="` + rcSK + `";`, redact: [2]int{3, 4},
			not:  []string{`var stripe_secret="` + rcSK + `";`},
			note: "Reads and edits every customer's subscriptions and entitlements (grant premium access for free, revoke paying users) and the project's products and offerings.",
			src:  "https://www.revenuecat.com/docs/projects/authentication"},
		{id: "revenuecat-public-sdk-key", name: "RevenueCat public SDK key", kind: PublicByDesign, sev: Info,
			kw: []string{"appl_", "goog_", "amzn_", "rcb_", "strp_"}, core: `(?:appl|goog|amzn|rcb(?:_sb)?|strp(?:_sb)?)_[A-Za-z0-9]{20,40}`, check: c4Tail, strict: true,
			ex: rcPub, redact: [2]int{5, 4}, not: []string{"appl_" + strings.Repeat("A", 27), "goog_analytics_measurement_id"},
			note: "Ships in the app by design; with it anyone can read the subscription status and purchase history of any app user ID they can guess or observe.",
			src:  "https://www.revenuecat.com/docs/projects/authentication"},
		{id: "branch-io-secret", name: "Branch.io branch secret", kind: Secret, sev: High,
			kw: []string{"secret_live_", "secret_test_"}, core: `secret_(?:live|test)_[A-Za-z0-9]{24,48}`, check: c4Tail, strict: true,
			ex: branch, redact: [2]int{12, 4}, not: []string{"secret_live_" + strings.Repeat("x", 32)},
			note: "With the Branch key: edits the app's settings and deep links (redirect every link to an attacker's site) and exports its link and event data.",
			src:  "https://github.com/BranchMetrics/branch-deep-linking-public-api"},
		{id: "aftership-api-key", name: "AfterShip API key", kind: Secret, sev: High,
			kw: []string{"asat_"}, core: `asat_[0-9a-f]{32}`, check: func(s string) bool { return Entropy(s[5:]) >= 3.0 }, strict: true,
			ex: asat, not: []string{"asat_" + strings.Repeat("0", 32)},
			note: "Reads and edits the store's shipments: customers' names, emails, phone numbers and delivery addresses, and their tracking notifications.",
			src:  "https://www.aftership.com/docs/tracking/quickstart/authentication"},
		{id: "moyasar-secret-key", name: "Moyasar secret key", kind: Secret, sev: Critical,
			ctx: []string{"moyasar"}, core: `sk_(?:live|test)_[A-Za-z0-9]{20,64}`, check: c4Tail,
			ex: moyasar, js: `var MOYASAR_SECRET_KEY="` + moyasar + `";`, redact: [2]int{8, 4},
			note: "Server key of a Moyasar (Saudi Arabia) merchant: lists and refunds payments, voids authorizations and creates invoices.",
			src:  "https://docs.moyasar.com/authentication"},

		// ---- developer tools and LLM tooling ----
		{id: "openpipe-api-key", name: "OpenPipe API key", kind: Secret, sev: High,
			kw: []string{"opk_"}, core: `opk_[0-9a-f]{42}`, check: func(s string) bool { return Entropy(s[4:]) >= 3.0 }, strict: true,
			ex: opk, not: []string{"opk_" + strings.Repeat("0", 42)},
			note: "Reads the project's logged LLM requests and responses (prompts with user data) and datasets, and calls its fine-tuned models on the account's bill.",
			src:  "https://github.com/OpenPipe/OpenPipe"},
		{id: "deepsource-pat", name: "DeepSource personal access token", kind: Secret, sev: Medium,
			kw: []string{"dsp_"}, core: `dsp_[A-Za-z0-9]{20,80}`, check: func(s string) bool { return tokenBody(s[4:]) }, strict: true,
			ex: dsp, not: []string{"dsp_" + strings.Repeat("a", 30), "dsp_processSampleBufferForChannel"},
			note: "Reads the user's repositories' analysis results (vulnerabilities and secrets DeepSource found in their code) through the GraphQL API.",
			src:  "https://github.com/DeepSourceCorp/cli"},
		{id: "chromatic-project-token", name: "Chromatic project token", kind: Secret, sev: Medium,
			kw: []string{"chpt_"}, core: `chpt_[0-9a-f]{12,40}`, check: func(s string) bool { return Entropy(s[5:]) >= 2.5 }, strict: true,
			ex: chpt, not: []string{"chpt_" + strings.Repeat("0", 16)},
			note: "Publishes builds and Storybooks to the project and accepts or rejects its visual-test baselines (sneak UI changes past review).",
			src:  "https://github.com/chromaui/chromatic-cli"},
		{id: "smtp2go-api-key", name: "SMTP2GO API key", kind: Secret, sev: High,
			kw: []string{"api-"}, lit: "api-", core: `api-[0-9A-F]{32}`, check: func(s string) bool { return Entropy(s[4:]) >= 3.0 }, strict: true,
			ex: smtp2go, not: []string{"api-" + strings.Repeat("0", 32)},
			note: "Sends email from the account's verified sender domains (phishing that passes SPF/DKIM) and reads its activity and stats.",
			src:  "https://developers.smtp2go.com/reference/authentication"},

		// ---- web3 and monitoring URLs that carry their key ----
		{id: "thegraph-gateway-api-key", name: "The Graph gateway URL with API key", kind: Review, sev: Medium,
			kw: []string{"thegraph.com"}, lit: "thegraph.com", raw: true, core: `gateway(?:-[a-z]+)?\.thegraph\.com/api/(?P<secret>[0-9a-f]{32})/`,
			check: b1Rand, ex: graphKey, js: `const url="https://gateway.thegraph.com/api/` + graphKey + `/subgraphs/id/` + b62(44) + `";`, redact: [2]int{4, 4},
			note: "Often shipped in dapp frontends; spends the key's query fees (billed in GRT) unless it is restricted to the app's domains and subgraphs.",
			src:  "https://thegraph.com/docs/en/gateways/subgraphs/consumer-side/serving-queries/"},
		{id: "chainstack-node-url", name: "Chainstack node URL with key", kind: Review, sev: High,
			kw: []string{"p2pify.com", "chainstack.com"}, raw: true,
			core:  `(?:nd-[0-9]{3}-[0-9]{3}-[0-9]{3}\.p2pify\.com|[a-z0-9\-]+\.core\.chainstack\.com)/(?P<secret>[0-9a-f]{32})`,
			check: b1Rand, ex: chainKey, js: `const rpc="https://nd-123-456-789.p2pify.com/` + chainKey + `";`, redact: [2]int{4, 4},
			note: "Sends RPC calls (and archive or trace queries) on the node's plan; a dedicated node URL lets anyone use the owner's node and quota.",
			src:  "https://docs.chainstack.com/docs/authentication-methods-for-different-scenarios"},
		{id: "getblock-access-token-url", name: "GetBlock endpoint URL with access token", kind: Review, sev: High,
			kw: []string{"getblock."}, raw: true, core: `go\.getblock\.(?:io|us|asia)/(?P<secret>[A-Za-z0-9]{24,64})`,
			check: b1Rand, ex: gbKey, js: `const rpc="https://go.getblock.io/` + gbKey + `/";`, redact: [2]int{4, 4},
			note: "The token is the only credential: RPC calls on the owner's plan (compute units), on the chain the endpoint serves.",
			src:  "https://docs.getblock.io/getting-started/authentication-with-access-tokens"},
		{id: "cronitor-telemetry-url", name: "Cronitor telemetry URL with key", kind: Review, sev: Low,
			kw: []string{"cronitor.link"}, lit: "cronitor.link", raw: true, core: `cronitor\.link/p/(?P<secret>[A-Za-z0-9]{16,64})/`,
			check: b1Rand, ex: cronKey, js: `fetch("https://cronitor.link/p/` + cronKey + `/nightly-backup?state=complete")`, redact: [2]int{4, 4},
			note: "Reports job runs for every monitor of the account: fake \"complete\" pings hide failed backups and cron jobs from alerting.",
			src:  "https://cronitor.io/docs/api"},

		// ---- Russia ----
		{id: "tbank-invest-api-token", name: "T-Bank (Tinkoff) Invest API token", kind: Secret, sev: Critical,
			kw: []string{"t."}, lit: "t.", core: `t\.[A-Za-z0-9_\-]{60,120}`, check: func(s string) bool { return tokenBody(s[2:]) }, strict: true,
			ex: tinv, redact: [2]int{2, 4}, not: []string{"t." + strings.Repeat("a", 80), "t.constructor_prototype_has_own_property_of_the_object_wrapper_instance_value"},
			note: "Acts on the holder's brokerage accounts: portfolio and operations, and (for a full-access token) places and cancels orders.",
			src:  "https://github.com/RussianInvestments/investAPI/blob/main/src/docs/grpc.md"},
		{id: "yoomoney-oauth-token", name: "YooMoney wallet OAuth token", kind: Secret, sev: Critical,
			kw: []string{"4100"}, core: `4100[0-9]{8,16}\.[0-9A-Z]{64,200}`, check: func(s string) bool { return Entropy(s[strings.IndexByte(s, '.')+1:]) >= 3.5 }, strict: true,
			ex: yoo, redact: [2]int{17, 4}, not: []string{"410012345678901." + strings.Repeat("A", 103)},
			note: "Acts on the YooMoney wallet with its granted rights: balance and history, and (with payment rights) transfers money out of it.",
			src:  "https://yoomoney.ru/docs/wallet/using-api/authorization/protocol-rights"},
	}
	out := make([]*Detector, 0, len(ds))
	for _, d := range ds {
		det := d.build()
		if d.id == "infobip-api-key" {
			det.CtxKeywords = true
		}
		out = append(out, det)
	}
	return out
}
