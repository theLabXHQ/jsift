package detect

import (
	"regexp"
	"strings"
)

// Provider keys from provider documentation published or
// changed in 2025-2026: LATAM and Asian payment keys (Wompi, Omise / Opn,
// Toss Payments), USDC and Cardano infrastructure (Circle, Blockfrost),
// vector and agent infrastructure (turbopuffer, Chroma Cloud, Zep, Steel),
// MCP server URLs that carry their credential (Zapier MCP, Smithery),
// feature flags (Flagsmith server-side keys, GrowthBook secret keys) and
// regional SaaS keys sent in a provider-specific header (Kakao, Chatwork,
// Gcore). Formats come from each provider's documentation (src).

func init() {
	for _, d := range c4Detectors() {
		Register(d)
	}
}

var (
	c4ZapierRe   = regexp.MustCompile(`https://mcp\.zapier\.com/api/v1/connect\?(?:[^\s"'#<>]*&)?token=(?P<secret>[A-Za-z0-9_\-.%=]{16,512})`)
	c4SmitheryRe = regexp.MustCompile(`https://servers?\.smithery\.ai/[^\s"'?#<>]*\?(?:[^\s"'#<>]*&)?api_key=(?P<secret>[A-Za-z0-9_\-]{16,128})`)
	c4GcoreHdr   = regexp.MustCompile(`APIKey\s+(?P<secret>[0-9]{1,10}[_$][A-Za-z0-9]{32,256})(?:$|[^A-Za-z0-9])`)
	c4GcoreWhole = regexp.MustCompile(`^\s*(?P<secret>[0-9]{1,10}[_$][A-Za-z0-9]{32,256})\s*$`)
)

// c4Tail: the body after the last underscore of a prefixed key looks
// generated (the bodies are alphanumeric).
func c4Tail(s string) bool { return tokenBody(s[strings.LastIndexByte(s, '_')+1:]) }

// c4URLToken: a credential carried in a URL query parameter; the value
// must look generated (not a template such as YOUR_API_KEY).
func c4URLToken(re *regexp.Regexp) func(Input) []Span {
	return func(in Input) []Span {
		var out []Span
		for _, sp := range regexSpans(re, in.Value) {
			if tokenish(sp.Secret) {
				out = append(out, sp)
			}
		}
		return out
	}
}

// c4Gcore: a Gcore permanent API token, after the documented
// "Authorization: APIKey" scheme, or as the whole value of a key that
// names Gcore.
func c4Gcore(in Input) []Span {
	var spans []Span
	if strings.Contains(in.Value, "APIKey") {
		spans = regexSpans(c4GcoreHdr, in.Value)
	} else if ctxHas(in, []string{"gcore", "g_core", "g-core"}, nil) {
		spans = regexSpans(c4GcoreWhole, in.Value)
	}
	out := spans[:0]
	for _, sp := range spans {
		i := strings.IndexAny(sp.Secret, "_$")
		if i > 0 && Entropy(sp.Secret[i+1:]) >= 3.0 {
			out = append(out, sp)
		}
	}
	return out
}

func c4Detectors() []*Detector {
	wompiPrv := "prv_prod_" + fake(10000, 32, aB62)
	wompiEv := "prod_events_" + fake(10001, 32, aB62)
	wompiInt := "prod_integrity_" + fake(10002, 32, aB62)
	omise := "skey_" + fake(10003, 19, aLow)
	toss := "live_sk_" + fake(10004, 28, aB62)
	circle := "LIVE_API_KEY:" + fake(10005, 32, aHex) + ":" + fake(10006, 32, aHex)
	bf := "mainnet" + fake(10007, 32, aB62)
	tpuf := "tpuf_" + fake(10008, 32, aB62)
	flagsmith := "ser." + fake(10009, 22, aB62)
	steel := "ste-" + fake(10010, 40, aB64U)
	zep := "z_" + fake(10011, 120, aB64U)
	chroma := "ck-" + fake(10012, 44, aB62)
	zapTok := fake(10013, 64, aB64U)
	zapURL := "https://mcp.zapier.com/api/v1/connect?token=" + zapTok
	smKey := uuidOf(10014)
	smURL := "https://server.smithery.ai/@acme/crm-mcp/mcp?api_key=" + smKey + "&profile=" + fake(10015, 12, aLow)
	kakao := fake(10016, 32, aHex)
	chatwork := fake(10017, 32, aHex)
	gcore := "48213_" + fake(10018, 64, aHex)
	gb := "secret_admin_" + fake(10019, 32, aB62)

	ds := []p3{
		// ---- payments: LATAM / Asia ----
		{id: "wompi-private-key", name: "Wompi private key", kind: Secret, sev: High,
			kw: []string{"prv_prod_", "prv_test_"}, core: `prv_(?:prod|test)_[A-Za-z0-9]{24,48}`, check: c4Tail, strict: true,
			ex: wompiPrv, redact: [2]int{9, 4}, not: []string{"prv_prod_" + strings.Repeat("x", 32)},
			note: "Server-side Wompi (Bancolombia) key: reads the merchant's transactions and customers' payment data, creates payment links and voids or refunds card payments.",
			src:  "https://docs.wompi.co/en/docs/colombia/ambientes-y-llaves/"},
		{id: "wompi-events-secret", name: "Wompi events (webhook) secret", kind: Secret, sev: Medium,
			kw: []string{"prod_events_", "test_events_"}, core: `(?:prod|test)_events_[A-Za-z0-9]{24,48}`, check: c4Tail, strict: true,
			ex: wompiEv, redact: [2]int{12, 4},
			note: "Signs Wompi event notifications: with it, forged \"transaction APPROVED\" webhooks pass the merchant's checksum check and orders get fulfilled unpaid.",
			src:  "https://docs.wompi.co/en/docs/colombia/ambientes-y-llaves/"},
		{id: "wompi-integrity-secret", name: "Wompi integrity secret", kind: Secret, sev: Medium,
			kw: []string{"prod_integrity_", "test_integrity_"}, core: `(?:prod|test)_integrity_[A-Za-z0-9]{24,48}`, check: c4Tail, strict: true,
			ex: wompiInt, redact: [2]int{15, 4},
			note: "Signs the amount and reference of a Wompi checkout: shipped to the frontend, it lets a buyer sign a lower amount for the merchant's order reference.",
			src:  "https://docs.wompi.co/en/docs/colombia/ambientes-y-llaves/"},
		{id: "omise-secret-key", name: "Omise (Opn Payments) secret key", kind: Secret, sev: Critical,
			kw: []string{"skey_"}, core: `skey_(?:test_)?[A-Za-z0-9]{16,40}`, check: c4Tail, strict: true,
			ex: omise, redact: [2]int{5, 4}, not: []string{"skey_" + strings.Repeat("x", 20), "pkey_" + fake(10020, 19, aLow)},
			note: "Server key of an Omise / Opn merchant (Thailand, Japan, Singapore, Malaysia): charges, refunds, transfers to bank recipients, customers and their cards.",
			src:  "https://docs.omise.co/api-authentication"},
		{id: "tosspayments-secret-key", name: "Toss Payments secret key", kind: Secret, sev: Critical,
			kw: []string{"live_sk_", "test_sk_", "live_gsk_", "test_gsk_"}, core: `(?:live|test)_g?sk_[A-Za-z0-9]{20,48}`, check: c4Tail, strict: true,
			ex: toss, redact: [2]int{8, 4}, not: []string{"prj_live_sk_" + fake(10021, 28, aB62), "live_sk_" + strings.Repeat("x", 28)},
			note: "Toss Payments (Korea) server key, sent as Basic auth: confirms and cancels payments, reads payment and billing details; a live_ key moves real money.",
			src:  "https://docs.tosspayments.com/guides/v2/get-started/llms-quick-reference"},

		// ---- web3 infrastructure ----
		{id: "circle-api-key", name: "Circle API key (Web3 Services, USDC)", kind: Secret, sev: Critical,
			kw: []string{"test_api_key:", "live_api_key:"}, core: `(?:TEST|LIVE)_API_KEY:[0-9a-f]{32}:[0-9a-f]{32}`,
			check: func(s string) bool { return Entropy(s[13:]) >= 3.0 }, ex: circle, redact: [2]int{13, 4},
			note: "Acts on the Circle developer account: wallets, wallet sets and transfers of USDC (and other tokens) from developer-controlled wallets; LIVE_ is mainnet.",
			src:  "https://developers.circle.com/w3s/keys"},
		{id: "blockfrost-project-id", name: "Blockfrost project ID (Cardano API key)", kind: Secret, sev: Medium,
			kw: []string{"mainnet", "preprod", "preview"}, core: `(?:mainnet|preprod|preview)[A-Za-z0-9]{32}`,
			check: func(s string) bool { return tokenBody(s[7:]) }, strict: true,
			ex: bf, js: `fetch("https://cardano-mainnet.blockfrost.io/api/v0/blocks/latest",{headers:{project_id:"` + bf + `"}})`,
			redact: [2]int{7, 4}, not: []string{"mainnet" + strings.Repeat("A", 32), "previewImageUrlForTheProductCards"},
			note: "Blockfrost says it must stay secret: it spends the project's request quota on the network named by its prefix (and pins to IPFS on an ipfs project).",
			src:  "https://blockfrost.dev/overview/making-first-call"},

		// ---- vector / agent infrastructure ----
		{id: "turbopuffer-api-key", name: "turbopuffer API key", kind: Secret, sev: High,
			kw: []string{"tpuf_"}, core: `tpuf_[A-Za-z0-9]{32}`, check: func(s string) bool { return tokenBody(s[5:]) }, strict: true,
			ex: tpuf, not: []string{"tpuf_" + strings.Repeat("X", 32)},
			note: "Keys are admin by default: reads, overwrites and deletes every namespace (vectors and documents behind the target's search or RAG).",
			src:  "https://turbopuffer.com/docs/byoc/operations"},
		{id: "chroma-cloud-api-key", name: "Chroma Cloud API key", kind: Secret, sev: High,
			ctx: []string{"chroma"}, core: `ck-[A-Za-z0-9_\-]{20,128}`, check: func(s string) bool { return tokenBody(s[3:]) },
			ex: chroma, js: `const client=new CloudClient({apiKey:"` + chroma + `",tenant:t,database:"prod"});var CHROMA_API_KEY="` + chroma + `";`,
			note: "Reads and writes the tenant's Chroma Cloud databases: the embedded documents behind the target's RAG or search.",
			src:  "https://docs.trychroma.com/docs/cli/login"},
		{id: "zep-api-key", name: "Zep Cloud project API key", kind: Secret, sev: High,
			ctx: []string{"zep"}, core: `z_[A-Za-z0-9_\-.]{20,400}`, check: func(s string) bool { return tokenish(s[2:]) },
			ex: zep, js: `var ZEP_API_KEY="` + zep + `";`,
			note: "Reads the project's agent memory: users' chat histories, facts and knowledge graphs stored in Zep, and can add or delete them.",
			src:  "https://getzep.github.io/zep-python/zep_client.html"},
		{id: "steel-api-key", name: "Steel browser API key", kind: Secret, sev: High,
			kw: []string{"ste-"}, core: `ste-[A-Za-z0-9_\-]{24,128}`, check: func(s string) bool { return tokenBody(s[4:]) }, strict: true,
			ex: steel, not: []string{"ste-" + strings.Repeat("a", 30)},
			note: "One key grants the whole Steel organization: starts cloud browser sessions on its bill and reads live sessions, their recordings and saved credentials.",
			src:  "https://steel.dev/docs/account/api-keys"},

		// ---- feature flags ----
		{id: "flagsmith-server-side-key", name: "Flagsmith server-side environment key", kind: Secret, sev: High,
			kw: []string{"ser."}, lit: "ser.", core: `ser\.[A-Za-z0-9]{20,64}`, check: func(s string) bool { return tokenBody(s[4:]) }, strict: true,
			ex: flagsmith, not: []string{"ser." + strings.Repeat("a", 22), "user.getAccountSettings2024"},
			note: "Downloads the whole environment document (every flag, segment rule and remote config value) and reads or writes identities and their traits.",
			src:  "https://docs.flagsmith.com/advanced-use/edge-proxy"},
		{id: "growthbook-secret-key", name: "GrowthBook secret API key", kind: Secret, sev: High,
			ctx: []string{"growthbook", "growth_book"}, core: `secret_[A-Za-z0-9_]{12,128}`, check: func(s string) bool { return tokenish(s[7:]) },
			ex: gb, js: `var GROWTHBOOK_SECRET_KEY="` + gb + `";`,
			note: "REST API key with the admin or readonly role: features, experiments and their results, SDK connections; an admin key toggles flags in production.",
			src:  "https://docs.growthbook.io/api/introduction"},

		// ---- MCP servers ----
		{id: "zapier-mcp-connection-url", name: "Zapier MCP connection URL with token", kind: Secret, sev: Critical,
			kw: []string{"mcp.zapier.com"}, lit: "https://mcp.zapier.com/", match: c4URLToken(c4ZapierRe),
			ex: zapTok, js: `var mcp={url:"` + zapURL + `"};`, redact: [2]int{4, 4},
			note: "Zapier calls the token a password: it runs every action of the MCP server (send email, edit CRM records, post to Slack) with the owner's connected app accounts.",
			src:  "https://docs.zapier.com/mcp/get-started/authentication"},
		{id: "smithery-mcp-url-api-key", name: "Smithery MCP server URL with API key", kind: Secret, sev: High,
			kw: []string{"smithery.ai"}, lit: "smithery.ai", match: c4URLToken(c4SmitheryRe),
			ex: smKey, js: `var transport=new StreamableHTTPClientTransport(new URL("` + smURL + `"));`, redact: [2]int{4, 4},
			note: "The Smithery account key: connects to its hosted MCP servers with the saved configuration profiles (the third-party API keys stored in them).",
			src:  "https://smithery.ai/docs/use/profiles"},

		// ---- regional SaaS keys in a provider header ----
		{id: "kakao-rest-api-key", name: "Kakao REST API key", kind: Secret, sev: Medium,
			kw: []string{"kakaoak"}, lit: "KakaoAK", raw: true, core: `KakaoAK\s+(?P<secret>[0-9a-f]{32})(?:$|[^0-9A-Za-z])`,
			check: func(s string) bool { return Entropy(s) >= 3.0 },
			ex:    kakao, js: `axios.get(u,{headers:{Authorization:"KakaoAK ` + kakao + `"}})`, redact: [2]int{4, 4},
			note: "Server key of a Kakao app: calls Kakao Local, Search and Kakao Talk message APIs as the app (and, with an admin key, user management) on its quota.",
			src:  "https://developers.kakao.com/docs/en/local/dev-guide"},
		{id: "chatwork-api-token", name: "Chatwork API token", kind: Secret, sev: High,
			ctx: []string{"chatwork"}, core: `[0-9a-f]{32}`, whole: true, check: func(s string) bool { return Entropy(s) >= 3.0 },
			ex: chatwork, js: `var o={"X-ChatWorkToken":"` + chatwork + `"};`,
			note: "Acts as the Chatwork user: reads and posts messages in every room they belong to, downloads files, reads contacts and tasks.",
			src:  "https://developer.chatwork.com/"},
		{id: "gcore-api-token", name: "Gcore permanent API token", kind: Secret, sev: Critical,
			kw: []string{"apikey", "gcore"}, match: c4Gcore,
			ex: gcore, js: `fetch("https://api.gcore.com/iam/clients/me",{headers:{Authorization:"APIKey ` + gcore + `"}})`, redact: [2]int{6, 4},
			not:  []string{"APIKey 1_" + strings.Repeat("0", 40)},
			note: "Acts on the Gcore account with the token's role: CDN and DNS zones, cloud VMs and storage, WAAP rules (domain takeover or traffic interception).",
			src:  "https://docs.gcore.com/developer-tools/rest-api/authentication"},
	}
	out := make([]*Detector, 0, len(ds))
	for _, d := range ds {
		det := d.build()
		if d.id == "gcore-api-token" {
			// the ctx form has no keyword in the value
			det.CtxKeywords = true
		}
		out = append(out, det)
	}
	return out
}
