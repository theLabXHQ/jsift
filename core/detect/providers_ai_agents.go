package detect

import "strings"

// AI agent platforms, security SaaS and regional providers:
// keys with a documented prefix or shape (Checkout.com NAS keys from the
// official SDK's validation pattern, Botpress, Vespa Cloud, CoreWeave,
// Factory, Requesty, PAY.JP, Composio project and org keys, Supermemory).
// Keys with no documented shape of their own are the ctx-gated rows of
// providers_ai_agents_named.go. Formats come from each provider's documentation or official
// SDK source (src).

func init() {
	for _, d := range h2Detectors() {
		Register(d)
	}
	for _, d := range h2Keyed() {
		Register(d)
	}
}

// h2Seed hands out the example seeds of this file (13400-13899; the
// tests use 13900-13999).
var h2SeedN uint32 = 13399

func h2Seed() uint32 {
	h2SeedN++
	if h2SeedN > 13899 {
		panic("providers_ai_agents: example seeds exhausted")
	}
	return h2SeedN
}

// h2CkoBody: the base32 body of a Checkout.com NAS key (sk_ / pk_, with or
// without sbox_): random keys carry several of the digits 2-7 and letters,
// identifiers such as sk_something_long do not.
func h2CkoBody(s string) bool {
	b := s[3:]
	b = strings.TrimPrefix(b, "sbox_")
	digits, letters := 0, 0
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c >= '2' && c <= '7':
			digits++
		case c >= 'a' && c <= 'z':
			letters++
		}
	}
	return digits >= 2 && letters >= 10 && Entropy(b) >= 3.5
}

// h2HexBody: the hex body after the last underscore has letters and
// digits and looks random.
func h2HexBody(s string) bool {
	b := s[strings.LastIndexByte(s, '_')+1:]
	return strings.ContainsAny(b, "abcdef") && strings.ContainsAny(b, "0123456789") && Entropy(b) >= 3.0
}

// h2After: tokenBody on what follows the prefix.
func h2After(prefix string) func(string) bool {
	return func(s string) bool { return tokenBody(s[len(prefix):]) }
}

func h2Detectors() []*Detector {
	b62 := func(n int) string { return fake(h2Seed(), n, aB62) }
	b32 := func(n int) string { return fake(h2Seed(), n, b32Low) }
	hex := func(n int) string { return fake(h2Seed(), n, aHex) }

	ckoLive := "sk_" + b32(27)
	ckoSbox := "sk_sbox_" + b32(27)
	ckoPub := "pk_" + b32(27)
	botpress := "bp_pat_" + b62(40)
	vespa := "vespa_cloud_" + b62(43)
	cw := "CW-SECRET-" + b62(40)
	factory := "fk-" + b62(48)
	requesty := "rqsty-sk-" + b62(64)
	payjp := "sk_live_" + hex(24)
	composio := "ak_" + b62(20)
	composioOrg := "oak_" + b62(20)
	supermem := "sm_" + b62(40)

	ds := []p3{
		// ---- payments ----
		{id: "checkout-nas-secret-key", name: "Checkout.com secret key (NAS / Default account)", kind: Secret, sev: Critical,
			kw: []string{"sk_"}, lit: "sk_", core: `sk_(?:sbox_)?[a-z2-7]{26}[a-z2-7*#$=]`, check: h2CkoBody, strict: true,
			ex: ckoLive, js: `var h={Authorization:"Bearer ` + ckoLive + `"};var s="` + ckoSbox + `";`, redact: [2]int{3, 4},
			not:  []string{"sk_" + strings.Repeat("a", 27), "sk_thisisnotarealcheckoutkeyx", "task_" + b32(27)},
			note: "Server key of a Checkout.com merchant: requests and refunds payments, issues payouts and reads customers, instruments and disputes within the key's scopes (sk_sbox_ is the sandbox).",
			src:  "https://github.com/checkout/checkout-sdk-python/blob/master/checkout_sdk/default_sdk.py"},
		{id: "checkout-nas-public-key", name: "Checkout.com public key (NAS / Default account)", kind: PublicByDesign, sev: Info,
			kw: []string{"pk_"}, lit: "pk_", core: `pk_(?:sbox_)?[a-z2-7]{26}[a-z2-7*#$=]`, check: h2CkoBody, strict: true,
			ex: ckoPub, redact: [2]int{3, 4}, not: []string{"pk_" + strings.Repeat("b", 27)},
			note: "Meant for the browser (card tokenization); it confirms the merchant's processing account and environment. Look for the matching sk_ key.",
			src:  "https://github.com/checkout/checkout-sdk-python/blob/master/checkout_sdk/default_sdk.py"},
		{id: "payjp-secret-key", name: "PAY.JP secret key", kind: Secret, sev: Critical,
			kw: []string{"sk_live_", "sk_test_"}, core: `sk_(?:live|test)_[0-9a-f]{24}`, check: h2HexBody, strict: true,
			ex: payjp, js: `fetch("https://api.pay.jp/v1/customers",{headers:{Authorization:"Basic "+btoa("` + payjp + `:")}})`,
			redact: [2]int{8, 4}, not: []string{"sk_live_" + strings.Repeat("0", 24), "sk_live_" + b62(24) + "Zz"},
			note: "Server key of a PAY.JP (Japan) merchant, sent as Basic auth: charges and refunds, customers and their cards, subscriptions and transfers; sk_live_ moves real money.",
			src:  "https://docs.pay.jp/v1/api/"},

		// ---- AI agent platforms and infrastructure ----
		{id: "botpress-personal-access-token", name: "Botpress personal access token", kind: Secret, sev: High,
			kw: []string{"bp_pat_"}, core: `bp_pat_[A-Za-z0-9]{20,128}`, check: h2After("bp_pat_"), strict: true,
			ex: botpress, redact: [2]int{7, 4}, not: []string{"bp_pat_" + strings.Repeat("x", 40)},
			note: "Botpress says a PAT has the same access as its user: every workspace and bot, their conversations, tables and files, and bot deployments.",
			src:  "https://botpress.com/docs/api-reference/authentication/"},
		{id: "vespa-cloud-data-plane-token", name: "Vespa Cloud data-plane token", kind: Secret, sev: High,
			kw: []string{"vespa_cloud_"}, core: `vespa_cloud_[A-Za-z0-9]{30,64}`, check: h2After("vespa_cloud_"), strict: true,
			ex: vespa, js: `var h={Authorization:"Bearer ` + vespa + `"};`, redact: [2]int{12, 4},
			not:  []string{"vespa_cloud_application_name_x", "vespa_cloud_" + strings.Repeat("x", 43)},
			note: "Queries and (with write permission) feeds or deletes documents of the Vespa Cloud application's token endpoint: the indexed data behind search or RAG.",
			src:  "https://blog.vespa.ai/announce-tokens-and-anonymous-endpoints/"},
		{id: "coreweave-api-access-token", name: "CoreWeave API access token", kind: Secret, sev: Critical,
			kw: []string{"cw-secret-"}, lit: "CW-SECRET-", core: `CW-SECRET-[A-Za-z0-9_\-]{16,128}`, check: h2After("CW-SECRET-"), strict: true,
			ex: cw, redact: [2]int{10, 4}, not: []string{"CW-SECRET-" + strings.Repeat("x", 20)},
			note: "Acts on the CoreWeave organization: CKS Kubernetes clusters (kubeconfig token), GPU workloads and AI Object Storage temporary credentials, within the token's permissions.",
			src:  "https://docs.coreweave.com/security/authn-authz/manage-api-access-tokens"},
		{id: "factory-api-key", name: "Factory (Droid) API key", kind: Secret, sev: High,
			kw: []string{"fk-"}, core: `fk-[A-Za-z0-9_\-]{24,200}`, check: h2After("fk-"), ctx: []string{"factory", "droid"},
			ex: factory, js: `var FACTORY_API_KEY="` + factory + `";`, redact: [2]int{3, 4},
			not:  []string{`var ARTIFACTORY_API_KEY="` + factory + `";`, `var fk_user="fk-user-id-references-users-table";`},
			note: "Runs Droid coding agents as the user (headless droid exec) on the organization's plan, and reads its sessions: the code and secrets they touched.",
			src:  "https://docs.factory.com/api-reference"},
		{id: "requesty-api-key", name: "Requesty LLM router API key", kind: Secret, sev: High,
			kw: []string{"rqsty-sk-"}, core: `rqsty-sk-[A-Za-z0-9_\-+/=]{20,256}`, check: h2After("rqsty-sk-"), strict: true,
			ex: requesty, redact: [2]int{9, 4}, not: []string{"rqsty-sk-" + strings.Repeat("x", 30)},
			note: "Calls every model routed through the Requesty account on its credits and budget, and can read the request logs of its keys.",
			src:  "https://docs.requesty.ai/integrations/cursor"},
		{id: "composio-project-api-key", name: "Composio project API key", kind: Secret, sev: Critical,
			kw: []string{"ak_"}, core: `ak_[A-Za-z0-9_\-]{16,64}`, check: h2After("ak_"), ctx: []string{"composio"},
			ex: composio, js: `var COMPOSIO_API_KEY="` + composio + `";`, redact: [2]int{3, 4},
			note: "Full access to the Composio project: executes tools with every connected account of its users (Gmail, Slack, GitHub, CRM OAuth grants).",
			src:  "https://docs.composio.dev/reference/api-reference/api-keys"},
		{id: "composio-org-api-key", name: "Composio organization API key", kind: Secret, sev: Critical,
			kw: []string{"oak_"}, core: `oak_[A-Za-z0-9_\-]{16,64}`, check: h2After("oak_"), ctx: []string{"composio"},
			ex: composioOrg, js: `var COMPOSIO_ORG_API_KEY="` + composioOrg + `";`, redact: [2]int{4, 4},
			note: "Organization-level Composio key: manages every project and its API keys, so it reaches all their connected accounts.",
			src:  "https://docs.composio.dev/reference/api-reference/api-keys"},
		{id: "supermemory-api-key", name: "Supermemory API key", kind: Secret, sev: High,
			kw: []string{"sm_"}, core: `sm_[A-Za-z0-9_\-]{20,128}`, check: h2After("sm_"), ctx: []string{"supermemory"},
			ex: supermem, js: `var SUPERMEMORY_API_KEY="` + supermem + `";`, redact: [2]int{3, 4},
			note: "Reads, searches and deletes the memories and documents stored for the account's users (their chat history and uploaded files).",
			src:  "https://supermemory.ai/docs/authentication"},
	}
	out := make([]*Detector, 0, len(ds))
	for _, d := range ds {
		det := d.build()
		if d.id == "factory-api-key" {
			// "factory" also ends "artifactory": the word must start a word
			det.Match = f2Bounded(det.Match, []string{"factory", "droid"})
		}
		out = append(out, det)
	}
	return out
}
