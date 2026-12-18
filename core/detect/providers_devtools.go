package detect

import (
	"regexp"
	"strings"
)

// Developer-tool and SaaS formats confirmed from the
// provider's own docs or official SDK/CLI source (src), plus context-gated
// keys of providers whose keys have no distinctive shape. A context-gated
// key is reported only when the key, path or call names the provider and a
// credential word, the token is the whole value, and it looks generated.

func init() {
	for _, d := range d1Detectors() {
		Register(d)
	}
}

// d1Seed hands out the example seeds of this file (10500-10799).
var d1SeedN uint32 = 10499

func d1Seed() uint32 {
	d1SeedN++
	if d1SeedN > 10799 {
		panic("providers_devtools: example seeds exhausted")
	}
	return d1SeedN
}

var (
	// a Svix token: the region after the dot picks the API host (svix SDK)
	d1SvixRe   = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(?P<secret>(?:test)?sk_(?:poll_)?[A-Za-z0-9_\-]{20,64}\.(?:us|eu|in|ca|au))(?:$|[^A-Za-z0-9_.\-])`)
	d1SvixTest = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(?P<secret>testsk_[A-Za-z0-9_\-]{20,64})(?:$|[^A-Za-z0-9_.\-])`)
	d1Pimlico  = regexp.MustCompile(`https://api\.pimlico\.io/v[12]/[^\s"'?#<>]*\?(?:[^\s"'#<>]*&)?apikey=(?P<secret>[A-Za-z0-9_\-]{16,128})`)
	d1CGRe     = regexp.MustCompile(`(?:^|[^A-Za-z0-9_\-])(?P<secret>CG-[A-Za-z0-9]{20,40})(?:$|[^A-Za-z0-9_\-])`)
)

// transbankIntegrationSecret is the Api-Key-Secret Transbank publishes for
// every integration (test) commerce code: public, never a finding.
const transbankIntegrationSecret = "579B532A7440BB0C9079DED94D31EA1615BACEB56610332264630D42D0A36B1C"

// d1Svix: region-suffixed Svix tokens anywhere; a testsk_ token without a
// region too. Stripe-like sk_live_/sk_test_ bodies are not Svix tokens.
func d1Svix(in Input) []Span {
	spans := regexSpans(d1SvixRe, in.Value)
	if strings.Contains(in.Value, "testsk_") {
		for _, sp := range regexSpans(d1SvixTest, in.Value) {
			dup := false
			for _, o := range spans {
				if strings.HasPrefix(o.Secret, sp.Secret) {
					dup = true
				}
			}
			if !dup {
				spans = append(spans, sp)
			}
		}
	}
	out := spans[:0]
	for _, sp := range spans {
		body := sp.Secret[strings.IndexByte(sp.Secret, '_')+1:]
		body = strings.TrimPrefix(body, "poll_")
		if i := strings.LastIndexByte(body, '.'); i > 0 {
			body = body[:i]
		}
		if strings.HasPrefix(body, "live_") || strings.HasPrefix(body, "test_") || !tokenBody(body) {
			continue
		}
		out = append(out, sp)
	}
	return out
}

// d1CoinGecko: a CG- key where the key, path or call, or the value itself
// (an API URL or header), names CoinGecko.
func d1CoinGecko(in Input) []Span {
	lv := strings.ToLower(in.Value)
	words := []string{"coingecko", "x-cg-", "x_cg_"}
	if !ctxHas(in, words, nil) && !containsAnyWord(lv, words) {
		return nil
	}
	var out []Span
	for _, sp := range regexSpans(d1CGRe, in.Value) {
		if tokenish(sp.Secret[3:]) {
			out = append(out, sp)
		}
	}
	return out
}

// d1k: a key with no distinctive shape (see providers_named.go), with words that
// must not be in the key (public / publishable keys of the same provider).
type d1k struct {
	id, name string
	sev      Severity
	ctx      []string
	ctx2     []string
	core     string
	ex       string
	check    func(string) bool
	not      []string
	note     string
	src      string
}

// d1Public: a key or path that names a public (client-side) key.
var d1Public = []string{"public", "publishable", "pubkey", "pub_key", "client_id", "clientid", "client-id"}

func (r d1k) detector() *Detector {
	check, ctx, ctx2 := r.check, r.ctx, r.ctx2
	if check == nil {
		check = tokenish
	}
	if ctx2 == nil {
		ctx2 = keyWords
	}
	re := regexp.MustCompile(`^\s*(?P<secret>(?:` + r.core + `))\s*$`)
	match := func(in Input) []Span {
		if !ctxHas(in, ctx, ctx2) {
			return nil
		}
		c := in.ctx
		if c == "" {
			c = in.context()
		}
		if containsAnyWord(c, d1Public) {
			return nil
		}
		var out []Span
		for _, sp := range regexSpans(re, in.Value) {
			if check(sp.Secret) {
				out = append(out, sp)
			}
		}
		return out
	}
	name := exampleKey(ctx, ctx2)
	ph := strings.Repeat("x", len(r.ex))
	not := append([]string{`var o={"` + name + `":"` + ph + `"};`}, r.not...)
	return commerceCtx(p3{id: r.id, name: r.name, kind: Secret, sev: r.sev, ctx: ctx, ctx2: ctx2,
		match: match, ex: r.ex, not: not, note: r.note, src: r.src})
}

// d1Mixed: a short key (12-40 characters, symbols allowed) with letters, a
// digit or symbol, and enough distinct characters.
func d1Mixed(s string) bool {
	l, o := 0, 0
	seen := map[rune]bool{}
	for _, c := range s {
		seen[c] = true
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			l++
		} else {
			o++
		}
	}
	return l > 0 && o > 0 && len(seen) >= 10 && Entropy(s) >= 3.0
}

// d1Hex: a hex key that is not a run or a placeholder.
func d1Hex(s string) bool { return Entropy(s) >= 3.0 }

func d1Detectors() []*Detector {
	b62 := func(n int) string { return fake(d1Seed(), n, aB62) }
	b64u := func(n int) string { return fake(d1Seed(), n, aB64U) }
	hex := func(n int) string { return fake(d1Seed(), n, aHex) }
	uhex := func(n int) string { return fake(d1Seed(), n, aUpHex) }
	uid := func() string { return uuidOf(d1Seed()) }

	cx := "cxtp_" + b62(30)
	permit := "permit_key_" + b64u(90)
	svix := "sk_" + b62(32) + ".eu"
	depot := "depot_org_" + b62(40)
	arcade := "arc_" + b62(40)
	efi := "Client_Secret_" + hex(40)
	cg := "CG-" + b62(25)
	pimKey := "pim_" + b62(22)
	pimURL := "https://api.pimlico.io/v2/8453/rpc?apikey=" + pimKey
	pl := "pl_" + hex(32)

	ds := []p3{
		{id: "coralogix-api-key", name: "Coralogix API key (personal cxup_ / team cxtp_)", kind: Secret, sev: High,
			kw: []string{"cxtp_", "cxup_"}, core: `cx[tu]p_[A-Za-z0-9]{20,64}`, check: func(s string) bool { return tokenBody(s[5:]) }, strict: true,
			ex: cx, redact: [2]int{5, 4}, not: []string{"cxtp_" + strings.Repeat("a", 25), "cxup_<YOUR_PERSONAL_KEY>"},
			note: "Acts on the Coralogix team with the key's role presets: queries its logs, traces and metrics (with whatever secrets they hold), edits alerts and parsing rules, sends data.",
			src:  "https://coralogix.com/docs/developer-portal/apis/olly.md"},
		{id: "permit-api-key", name: "Permit.io API key", kind: Secret, sev: Critical,
			kw: []string{"permit_key_"}, core: `permit_key_[A-Za-z0-9_\-]{86,256}`, check: func(s string) bool { return tokenish(s[11:]) }, strict: true,
			ex: permit, redact: [2]int{11, 4}, not: []string{"permit_key_" + strings.Repeat("a", 97)},
			note: "Manages the Permit.io authorization policy of the project or organization: grants roles to any user, rewrites policies, reads users and tenants.",
			src:  "https://github.com/permitio/permit-cli/blob/main/source/lib/auth.ts"},
		{id: "svix-api-key", name: "Svix API key", kind: Secret, sev: High,
			kw: []string{"testsk_", "sk_"}, match: d1Svix,
			ex: svix, redact: [2]int{3, 4}, not: []string{"sk_live_" + b62(24) + ".eu", "testsk_..."},
			note: "Acts on the Svix environment: lists the applications and endpoints (customers' webhook URLs and signing secrets) and sends webhooks to them in the sender's name.",
			src:  "https://github.com/svix/svix-webhooks/blob/main/javascript/src/request.ts"},
		{id: "depot-org-token", name: "Depot organization API token", kind: Secret, sev: High,
			kw: []string{"depot_org_"}, core: `depot_org_[A-Za-z0-9_\-]{20,128}`, check: func(s string) bool { return tokenBody(s[10:]) }, strict: true,
			ex: depot, redact: [2]int{10, 4}, not: []string{"depot_org_" + strings.Repeat("x", 30)},
			note: "Manages the Depot organization: creates and deletes projects, runs builds on its bill and pushes and pulls every project's registry images (supply-chain foothold).",
			src:  "https://github.com/depot/cli/blob/main/pkg/cmd/ci/migrate.go"},
		{id: "arcade-api-key", name: "Arcade.dev service API key", kind: Secret, sev: High,
			ctx: []string{"arcade"}, core: `arc_[A-Za-z0-9_\-]{20,128}`, check: func(s string) bool { return tokenBody(s[4:]) },
			ex: arcade, js: `var ARCADE_API_KEY="` + arcade + `";`,
			note: "Runs Arcade tools for the project's users with their authorized accounts (Gmail, Slack, GitHub and other OAuth grants the agent holds).",
			src:  "https://github.com/ArcadeAI/arcade-mcp/blob/main/libs/arcade-mcp-server/arcade_mcp_server/server.py"},
		{id: "efi-pay-client-secret", name: "Efí Pay (Gerencianet) Client_Secret", kind: Secret, sev: High,
			kw: []string{"client_secret_"}, lit: "Client_Secret_", core: `Client_Secret_[A-Za-z0-9]{20,64}`, check: func(s string) bool { return tokenish(s[14:]) }, strict: true,
			ex: efi, redact: [2]int{14, 4}, not: []string{"Client_Secret_Prod", "Client_Secret_Homolog", "Client_Secret_" + strings.Repeat("0", 40)},
			note: "With the Client_Id it gets the Efí account's OAuth token: issues and cancels boletos and card charges and reads payers' data (Pix calls also need the account's certificate).",
			src:  "https://github.com/efipay/sdk-node-apis-efi/blob/master/example-commonjs.cjs"},
		{id: "coingecko-api-key", name: "CoinGecko API key", kind: Secret, sev: Low,
			kw: []string{"coingecko", "x-cg-", "x_cg_"}, match: d1CoinGecko,
			ex: cg, js: `fetch("https://pro-api.coingecko.com/api/v3/ping",{headers:{"x-cg-pro-api-key":"` + cg + `"}})`,
			redact: [2]int{3, 4}, not: []string{`var o={"x-cg-pro-api-key":"CG-xxxxxxxxxxxxxxxxxxxxxxxxx"};`},
			note: "Spends the plan's monthly call credits (a paid Pro plan's quota) on market data requests.",
			src:  "https://github.com/coingecko/coingecko-cli/blob/main/internal/config/config_test.go"},
		{id: "pimlico-rpc-url-api-key", name: "Pimlico bundler / paymaster RPC URL with API key", kind: Secret, sev: Medium,
			kw: []string{"api.pimlico.io"}, lit: "api.pimlico.io", match: c4URLToken(d1Pimlico),
			ex: pimKey, js: `const pimlicoUrl="` + pimURL + `";`, redact: [2]int{4, 4},
			not:  []string{`const u="https://api.pimlico.io/v2/sepolia/rpc?apikey=YOUR_PIMLICO_API_KEY";`},
			note: "Sends user operations through the account's bundler and paymaster: gas sponsored from its balance and its credit quota spent.",
			src:  "https://docs.pimlico.io/guides/create-api-key"},
		{id: "promptlayer-api-key", name: "PromptLayer API key", kind: Secret, sev: Medium,
			ctx: []string{"promptlayer", "prompt_layer", "prompt-layer"}, core: `pl_[A-Za-z0-9]{20,64}`, check: func(s string) bool { return tokenish(s[3:]) },
			ex: pl, js: `var PROMPTLAYER_API_KEY="` + pl + `";`,
			note: "Reads the workspace's prompt templates and logged LLM requests (users' prompts and model answers) and edits the prompts production apps load.",
			src:  "https://docs.promptlayer.com/reference/list-prompt-templates"},
	}
	out := make([]*Detector, 0, 64)
	for _, d := range ds {
		if len(d.ctx) > 0 {
			out = append(out, commerceCtx(d))
			continue
		}
		det := d.build()
		if d.id == "coingecko-api-key" {
			// the key, path or call may hold the provider word
			det.CtxKeywords = true
		}
		out = append(out, det)
	}

	secret := []string{"secret"}
	uuidOr := uuidRe + `|[A-Za-z0-9_\-]{20,128}`
	gen := `[A-Za-z0-9_\-]{20,128}`
	jwt := makeJWT(`{"alg":"ES256","typ":"JWT"}`, `{"sub":"vtexappkey-`+fake(d1Seed(), 8, "abcdefghijklmnopqrstuvwxyz")+`-`+fake(d1Seed(), 6, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")+`","iat":1730000000}`)
	tbk := uhex(64)

	rows := []d1k{
		// ---- confirmed formats that need the provider's context ----
		{id: "vtex-app-token", name: "VTEX appToken", sev: Critical, ctx: []string{"vtex"}, ctx2: []string{"apptoken", "app_token", "app-token"},
			core: `[A-Z]{100}|eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}`, ex: jwt,
			check: func(s string) bool { return strings.HasPrefix(s, "eyJ") && jwtShaped(s) || Entropy(s) >= 4.0 },
			note:  "With its appKey: the store's VTEX APIs with the key's roles (orders and shoppers' personal data, catalog, prices, payments configuration).",
			src:   "https://developers.vtex.com/docs/guides/api-authentication-using-application-keys"},
		{id: "transbank-api-key-secret", name: "Transbank Webpay Api-Key-Secret", sev: High, ctx: []string{"transbank", "tbk", "webpay"}, ctx2: secret,
			core: `[0-9A-Fa-f]{64}`, ex: tbk,
			check: func(s string) bool { return !strings.EqualFold(s, transbankIntegrationSecret) && d1Hex(s) },
			not:   []string{`var o={"Tbk-Api-Key-Secret":"` + transbankIntegrationSecret + `"};`},
			note:  "With the commerce code (Api-Key-Id): creates Webpay transactions and refunds or reverses the merchant's card payments.",
			src:   "https://www.transbankdevelopers.cl/documentacion/como_empezar"},
		{id: "hyperbrowser-api-key", name: "Hyperbrowser API key", sev: High, ctx: []string{"hyperbrowser"}, core: gen, ex: "hb_" + b62(32),
			note: "Starts cloud browser sessions and scrapes billed to the account and reads its sessions, recordings and saved browser profiles (logged-in cookies).",
			src:  "https://github.com/hyperbrowserai/python-sdk/blob/main/hyperbrowser/config.py"},
		{id: "featherless-api-key", name: "Featherless API key", sev: Medium, ctx: []string{"featherless"}, core: `rc_[0-9a-f]{32,128}|` + gen, ex: "rc_" + hex(64),
			note: "Runs open-model inference on the subscription's concurrency.",
			src:  "https://featherless.ai/docs/api-overview-and-common-options"},

		// ---- payments, LATAM ----
		{id: "conekta-private-key", name: "Conekta private API key", sev: Critical, ctx: []string{"conekta"},
			core: `key_[A-Za-z0-9]{16,64}`, check: func(s string) bool { return tokenish(s[4:]) }, ex: "key_" + b62(27),
			note: "Conekta (Mexico) private key: creates charges and refunds and reads the merchant's orders and customers' data.",
			src:  "https://developers.conekta.com/docs/api-keys-producci%C3%B3n"},
		{id: "openpay-private-key", name: "Openpay private key", sev: Critical, ctx: []string{"openpay"},
			core: `sk_[0-9a-f]{32}|sk_[A-Za-z0-9]{24,40}`, check: func(s string) bool { return Entropy(s[3:]) >= 3.0 }, ex: "sk_" + hex(32),
			note: "With the merchant ID: Openpay (BBVA, Mexico, Colombia, Peru) charges, refunds, payouts and stored customers' cards.",
			src:  "https://documents.openpay.mx/en/api/#authentication"},
		{id: "culqi-secret-key", name: "Culqi secret key", sev: Critical, ctx: []string{"culqi"},
			core: `sk_(?:live|test)_[A-Za-z0-9]{16,40}`, check: func(s string) bool { return tokenish(s[8:]) }, ex: "sk_live_" + b62(16),
			note: "Culqi (Peru) server key: charges, refunds, customers and their saved cards.",
			src:  "https://docs.culqi.com/es/documentacion/primeros-pasos/llaves-api/"},
		{id: "pagseguro-token", name: "PagSeguro / PagBank token", sev: Critical, ctx: []string{"pagseguro", "pagbank"},
			core: `[A-Za-z0-9\-]{32,128}`, ex: uid() + b62(64),
			note: "The PagBank account's API: creates and cancels charges, refunds and reads orders and buyers' data.",
			src:  "https://developer.pagbank.com.br/docs/token-de-autenticacao"},
		{id: "dlocal-secret-key", name: "dLocal secret / trans key", sev: Critical, ctx: []string{"dlocal"},
			ctx2: []string{"secret", "trans_key", "transkey", "trans-key"}, core: gen, ex: b62(40),
			note: "With the X-Login: signs dLocal payment, refund and payout requests of the merchant across its emerging markets.",
			src:  "https://docs.dlocal.com/reference/payins-security"},
		{id: "kushki-private-merchant-id", name: "Kushki private merchant ID", sev: High, ctx: []string{"kushki"}, ctx2: []string{"private"},
			core: `[0-9a-f]{32}`, check: d1Hex, ex: hex(32),
			note: "Kushki (LATAM) server credential: charges, voids and refunds on the merchant account and its transactions.",
			src:  "https://docs.kushki.com/co/en/getting-started/credentials"},
		{id: "iugu-api-token", name: "iugu API token", sev: High, ctx: []string{"iugu"}, core: `[A-Za-z0-9]{32,64}`, ex: uhex(32),
			note: "The iugu (Brazil) account: invoices, charges, subscriptions, customers and withdrawals to bank accounts.",
			src:  "https://dev.iugu.com/reference/autentica%C3%A7%C3%A3o"},
		{id: "nuvemshop-access-token", name: "Nuvemshop / Tiendanube access token", sev: High, ctx: []string{"nuvemshop", "tiendanube"},
			ctx2: []string{"access_token", "accesstoken", "access-token", "token", "secret"}, core: `[A-Za-z0-9]{32,64}`, ex: hex(40),
			note: "The store's orders, customers' personal data, products and scripts injected into the storefront (with the app's scopes).",
			src:  "https://tiendanube.github.io/api-documentation/authentication"},

		// ---- payments and messaging, India / Asia ----
		{id: "paytm-merchant-key", name: "Paytm merchant key", sev: High, ctx: []string{"paytm"},
			ctx2: []string{"merchant_key", "merchantkey", "merchant-key", "mkey", "secret"}, core: `[A-Za-z0-9#@&%!$_]{16}`, check: d1Mixed, ex: fake(d1Seed(), 12, aB62) + "#" + fake(d1Seed(), 3, aB62),
			note: "Signs Paytm payment requests and verifies callbacks of the merchant: forged 'success' callbacks, refunds and status queries.",
			src:  "https://www.paytmpayments.com/docs/api/initiate-transaction-api"},
		{id: "phonepe-salt-key", name: "PhonePe salt key / client secret", sev: High, ctx: []string{"phonepe"},
			ctx2: []string{"salt", "secret"}, core: uuidOr, check: b1Rand, ex: uid(),
			note: "Signs PhonePe PG requests of the merchant: initiates payments, refunds and status checks, and forges checksums on callbacks.",
			src:  "https://developer.phonepe.com/v1/reference/pay-api-1"},
		{id: "payu-merchant-salt", name: "PayU merchant salt / API key", sev: High,
			ctx:  []string{"payu_", "payu-", "payumoney", "payubiz", "payulatam", "payu.in", "payusalt", "payukey", "payusecret", "payumerchant"},
			ctx2: []string{"salt", "secret", "key"}, core: `[A-Za-z0-9]{24,64}`, ex: b62(32),
			note: "Computes PayU payment hashes for the merchant: amount tampering on checkout, forged success responses, refunds through the merchant APIs.",
			src:  "https://docs.payu.in/docs/generate-hash-merchant-hosted"},
		{id: "msg91-auth-key", name: "MSG91 auth key", sev: Medium, ctx: []string{"msg91"},
			ctx2: []string{"authkey", "auth_key", "auth-key", "api_key", "apikey", "token"}, core: `[A-Za-z0-9]{16,40}`, ex: "4" + fake(d1Seed(), 5, "0123456789") + "A" + b62(16),
			note: "Sends SMS, OTP, WhatsApp and email billed to the account in its sender IDs (phishing from a trusted sender) and reads delivery reports.",
			src:  "https://docs.msg91.com/overview"},
		{id: "2c2p-secret-key", name: "2C2P merchant secret key", sev: High, ctx: []string{"2c2p"}, ctx2: secret,
			core: `[0-9A-Fa-f]{64}|` + gen, ex: uhex(64),
			note: "Signs 2C2P payment tokens and verifies backend notifications of the merchant (Southeast Asia): forged payment results and refunds.",
			src:  "https://developer.2c2p.com/v4.3.1/docs/api-payment-token"},
		{id: "billplz-api-key", name: "Billplz API secret key", sev: High, ctx: []string{"billplz"},
			ctx2: []string{"secret", "api_key", "apikey", "api-key", "signature"}, core: uuidOr, check: b1Rand, ex: uid(),
			note: "The Billplz (Malaysia) account: creates bills and collections and reads payers' data; the X Signature key forges paid callbacks.",
			src:  "https://www.billplz.com/api#authentication"},
		{id: "ipay88-merchant-key", name: "iPay88 merchant key", sev: High, ctx: []string{"ipay88"},
			ctx2: []string{"merchant_key", "merchantkey", "merchant-key", "secret"}, core: `[A-Za-z0-9]{8,40}`, check: c3Short, ex: b62(10),
			note: "Signs iPay88 payment requests and responses of the merchant: amount tampering and forged success responses.",
			src:  "https://www.ipay88.com/"},
		{id: "line-pay-channel-secret", name: "LINE Pay channel secret key", sev: High, ctx: []string{"linepay", "line_pay", "line-pay"}, ctx2: secret,
			core: `[0-9a-f]{32}`, check: d1Hex, ex: hex(32),
			note: "With the channel ID: signs LINE Pay API requests of the merchant (Taiwan, Thailand): payment requests, captures and refunds.",
			src:  "https://pay.line.me/developers/apis/onlineApis?locale=en_US"},

		// ---- SaaS, Japan ----
		{id: "backlog-api-key", name: "Backlog API key", sev: High, ctx: []string{"backlog"},
			ctx2: []string{"apikey", "api_key", "api-key"}, core: `[A-Za-z0-9]{40,80}`, ex: b62(64),
			note: "Acts as the Backlog (Nulab) user: projects' issues, wikis, files and Git repositories they can reach.",
			src:  "https://developer.nulab.com/docs/backlog/auth/#api-key"},
		{id: "kintone-api-token", name: "kintone API token", sev: High, ctx: []string{"kintone", "cybozu"},
			core: `[A-Za-z0-9]{40}`, ex: b62(40),
			note: "Reads and writes the records of the kintone apps the token is issued for (customer lists, case files) with its permissions.",
			src:  "https://cybozu.dev/ja/kintone/docs/rest-api/overview/authentication/"},

		// ---- AI inference and data ----
		{id: "deepinfra-api-key", name: "DeepInfra API key", sev: Medium, ctx: []string{"deepinfra", "deep_infra"}, core: gen, ex: b62(32),
			note: "Runs model inference and deployments billed to the account.",
			src:  "https://deepinfra.com/docs/getting-started"},
		{id: "sambanova-api-key", name: "SambaNova Cloud API key", sev: Medium, ctx: []string{"sambanova", "samba_nova"}, core: uuidOr, check: b1Rand, ex: uid(),
			note: "Runs model inference on the account's quota and bill.",
			src:  "https://docs.sambanova.ai/cloud/docs/get-started/overview"},
		{id: "nebius-api-key", name: "Nebius AI Studio API key", sev: Medium, ctx: []string{"nebius"},
			core: `[A-Za-z0-9_.\-]{20,1000}`, ex: makeJWT(`{"alg":"RS256","typ":"JWT"}`, `{"sub":"`+b62(16)+`","iss":"api_key_issuer","iat":1730000000}`),
			note: "Runs model inference and fine-tuning jobs billed to the Nebius account.",
			src:  "https://docs.nebius.com/studio/inference/quickstart"},
		{id: "dune-api-key", name: "Dune API key", sev: Medium, ctx: []string{"dune_", "dune-", "duneapi", "dune.com", "dunesim"}, core: `[A-Za-z0-9]{24,64}`, ex: b62(32),
			note: "Runs and reads the team's Dune queries on its credits, including private queries and uploaded tables.",
			src:  "https://docs.dune.com/api-reference/overview/authentication"},
		{id: "thirdweb-secret-key", name: "thirdweb secret key", sev: High, ctx: []string{"thirdweb"}, ctx2: secret, core: `[A-Za-z0-9_\-]{40,128}`, ex: b64u(86),
			not:  []string{`var o={"thirdweb_client_id":"` + hex(32) + `"};`},
			note: "Server key of the thirdweb project: its RPC, storage and Engine backend wallets (transactions signed and gas spent from them).",
			src:  "https://portal.thirdweb.com/account/api-keys"},
		{id: "privy-app-secret", name: "Privy app secret", sev: High, ctx: []string{"privy"}, ctx2: secret, core: `[A-Za-z0-9_\-]{40,128}`, ex: b62(80),
			note: "With the app ID: the app's Privy users (emails, phones, linked accounts) and its server wallets' signing requests.",
			src:  "https://docs.privy.io/basics/rest-api/setup"},
	}
	for _, r := range rows {
		out = append(out, r.detector())
	}
	return out
}
