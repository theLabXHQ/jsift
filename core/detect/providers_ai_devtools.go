package detect

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// Provider keys: AI and developer-tool keys with a documented
// prefix (Venice, Amp, Lovable), SaaS keys with no shape of their own,
// reported only under a key, path or call that names the provider (Attio,
// Browserbase, Iterable, Tumblr, Freemius, CodeCatalyst, LiteLLM …), and
// credentials in client and device configuration files (FileZilla site
// manager, VMware PowerCLI command lines, Firefox logins.json, .rdp files,
// Cisco SNMP communities). Formats come from each provider's documentation
// (Source).

func init() {
	for _, d := range c2Detectors() {
		Register(d)
	}
}

// Companion values the providers' checks need.
var _ = func() bool {
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		// the connected app's client ID goes with its secret in the token request
		{"mulesoft-connected-app-secret", []string{"client_id", "clientid", "client-id"}, `[=:"'\s]\s*["']?([A-Za-z0-9]{20,64})\b`},
	}...)
	return true
}()

var (
	c2VeniceRe   = regexp.MustCompile(`(?:^|[^A-Za-z0-9_\-])(?P<secret>VENICE[_\-](?:INFERENCE|ADMIN)[_\-]KEY[_\-][A-Za-z0-9_\-]{20,128})(?:$|[^A-Za-z0-9_\-])`)
	c2TokenWhole = regexp.MustCompile(`^\s*(?P<secret>[A-Za-z0-9_\-]{24,200})\s*$`)
	c2FZPassRe   = regexp.MustCompile(`(?i)<Pass(\s+encoding\s*=\s*"base64")?\s*>([^<\r\n]{1,512})</Pass>`)
	c2VIServerRe = regexp.MustCompile(`(?i)\bconnect-viserver\b[^\r\n]*?\s-password\s+("[^"\r\n]+"|'[^'\r\n]+'|[^\s"'\x60]+)`)
	c2RDPRe      = regexp.MustCompile(`(?im)^[ \t]*password[ \t]+51:b:(?P<secret>[0-9A-Fa-f]{64,1000}[0-9A-Fa-f]*)[ \t]*\r?$`)
	c2SNMPRe     = regexp.MustCompile(`(?im)^[ \t]*snmp-server[ \t]+community[ \t]+(?:0[ \t]+)?(\S{1,64})(?:[ \t]+view[ \t]+\S+)?(?:[ \t]+(RO|RW))?`)
)

// c2Prefixed: either the documented prefix anywhere, or (for keys issued
// before the prefix, or with no shape at all) a whole value under a key,
// path or call naming the provider.
func c2Prefixed(re *regexp.Regexp, lit []string, ctx, ctx2 []string, check func(string) bool) func(Input) []Span {
	return func(in Input) []Span {
		for _, l := range lit {
			if strings.Contains(in.Value, l) {
				var out []Span
				for _, sp := range regexSpans(re, in.Value) {
					if check(sp.Secret) {
						out = append(out, sp)
					}
				}
				return out
			}
		}
		if len(ctx) == 0 || !ctxHas(in, ctx, ctx2) {
			return nil
		}
		var out []Span
		for _, sp := range regexSpans(c2TokenWhole, in.Value) {
			if tokenBody(sp.Secret) {
				out = append(out, sp)
			}
		}
		return out
	}
}

// c2Body: the part after a prefix of n bytes looks generated.
func c2Body(n int) func(string) bool {
	return func(s string) bool { return len(s) > n+16 && tokenBody(s[n:]) }
}

// c2Venice: the body after VENICE_<TYPE>_KEY_.
func c2Venice(s string) bool {
	i := strings.LastIndexAny(s[:len(s)-1], "_-")
	for _, p := range []string{"VENICE_INFERENCE_KEY_", "VENICE-INFERENCE-KEY-", "VENICE_ADMIN_KEY_", "VENICE-ADMIN-KEY-"} {
		if strings.HasPrefix(s, p) {
			i = len(p)
		}
	}
	return i > 0 && tokenish(s[i:])
}

// c2Freemius: sk_ then a generated body; Freemius secret keys may hold
// punctuation ($, %, ^ …), so the body is judged by its randomness.
func c2Freemius(s string) bool {
	b := s[3:]
	if len(b) < 20 || Entropy(b) < 3.5 {
		return false
	}
	low := strings.ToLower(b)
	return !strings.Contains(low, "your") && !strings.Contains(low, "secret") && !strings.Contains(low, "xxxx")
}

// c2FileZilla: the <Pass> of a FileZilla site manager / recent servers
// entry, plain or base64 (encoding="base64", FileZilla 3.13+).
func c2FileZilla(in Input) []Span {
	low := strings.ToLower(in.Value)
	if !strings.Contains(low, "</pass>") || !(strings.Contains(low, "<host>") || strings.Contains(low, "filezilla") || strings.Contains(strings.ToLower(in.Path), "filezilla") ||
		strings.Contains(strings.ToLower(in.Path), "sitemanager") || strings.Contains(strings.ToLower(in.Path), "recentservers")) {
		return nil
	}
	var out []Span
	for _, m := range c2FZPassRe.FindAllStringSubmatchIndex(in.Value, -1) {
		v := in.Value[m[4]:m[5]]
		if strings.TrimSpace(v) == "" || strings.Trim(v, "*") == "" {
			continue
		}
		ex := map[string]string{"encoding": "plain"}
		if m[2] >= 0 {
			dec, err := base64.StdEncoding.DecodeString(v)
			if err != nil || len(dec) == 0 || !isASCII(string(dec)) {
				continue
			}
			ex["encoding"] = "base64"
		}
		out = append(out, Span{Start: m[4], End: m[5], Secret: v, Extra: ex})
	}
	return out
}

// c2VIServer: the -Password argument of PowerCLI's Connect-VIServer.
func c2VIServer(in Input) []Span {
	if !strings.Contains(strings.ToLower(in.Value), "connect-viserver") {
		return nil
	}
	var out []Span
	for _, m := range c2VIServerRe.FindAllStringSubmatchIndex(in.Value, -1) {
		st, en := m[2], m[3]
		v := in.Value[st:en]
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
			st, en, v = st+1, en-1, v[1:len(v)-1]
		}
		if b1CmdValue(v) && !strings.HasPrefix(v, "(") {
			out = append(out, Span{Start: st, End: en, Secret: v, Extra: map[string]string{"command": "Connect-VIServer -Password"}})
		}
	}
	return out
}

// c2FirefoxLogin: logins.json encryptedPassword: base64 of a DER
// SEQUENCE (0x30) holding the 3DES/AES-encrypted password.
func c2FirefoxLogin(s string) bool {
	dec, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(dec) >= 30 && dec[0] == 0x30
}

// c2RDP: "password 51:b:" of a .rdp file. The blob is DPAPI-protected
// (it starts with the DPAPI provider header).
func c2RDP(s string) bool {
	return strings.HasPrefix(strings.ToUpper(s), "01000000D08C9DDF0115D1118C7A00C04FC297EB")
}

// c2SNMP: the community string of "snmp-server community <string> RO|RW"
// in a Cisco IOS / NX-OS configuration.
func c2SNMP(in Input) []Span {
	if !strings.Contains(strings.ToLower(in.Value), "snmp-server") {
		return nil
	}
	var out []Span
	for _, m := range c2SNMPRe.FindAllStringSubmatchIndex(in.Value, -1) {
		v := in.Value[m[2]:m[3]]
		ex := map[string]string{"access": "RO"}
		if m[4] >= 0 && strings.EqualFold(in.Value[m[4]:m[5]], "RW") {
			ex["access"] = "RW"
		}
		sp := Span{Start: m[2], End: m[3], Secret: v, Extra: ex}
		switch strings.ToLower(v) {
		case "public", "private":
			sp.Dropped = "the vendor default community: weak if the device really answers it, but also the usual documentation value"
		case "<string>", "string", "word", "community", "xxxx", "<community>":
			continue
		}
		if strings.ContainsAny(v, "<>{}$%") {
			continue
		}
		out = append(out, sp)
	}
	return out
}

func c2Detectors() []*Detector {
	// ---- documented prefixes ----
	venice := "VENICE_INFERENCE_KEY_" + fake(9400, 42, aB64U)
	veniceAdm := "VENICE-ADMIN-KEY-" + fake(9401, 42, aB64U)
	veniceOld := fake(9402, 43, aB64U)
	amp := "sgamp_user_" + fake(9403, 26, aUp) + "_" + fake(9404, 64, aHex)
	lov := "lov_" + fake(9405, 40, aB62)

	// ---- named by context ----
	attio := fake(9410, 64, aHex)
	bb := "bb_live_" + fake(9411, 27, aB64U)
	bsTok := fake(9412, 48, aB64U)
	dagger := fake(9413, 40, aB62)
	hfSecret := fake(9414, 64, aHex)
	luma := "luma-" + uuidOf(9415) + "-" + fake(9416, 32, aB62)
	llama := "LLM|" + fake(9417, 16, "0123456789") + "|" + fake(9418, 40, aB64U)
	opencode := "sk-" + fake(9419, 48, aB62)
	prime := fake(9420, 44, aB64U)
	tumblrKey := fake(9421, 50, aB62)
	tumblrSecret := fake(9422, 50, aB62)
	freemius := "sk_" + fake(9423, 29, aB62+"$%^+;") + "x"
	tuist := fake(9424, 44, aB64U)
	ccat := fake(9425, 48, aB64U)
	litellm := "sk-" + fake(9426, 22, aB64U)
	iterable := fake(9427, 32, aHex)
	muleSecret, muleID := fake(9428, 32, aHex), fake(9429, 32, aHex)
	vecTok := "AB" + fake(9430, 90, aB62) + "="

	// ---- configuration files ----
	fzPlain := fake(9440, 14, aB62)
	fzB64 := base64.StdEncoding.EncodeToString([]byte(fake(9441, 15, aB62)))
	viPw := fake(9442, 14, aB62) + "#"
	ffPw := base64.StdEncoding.EncodeToString(append([]byte{0x30, 0x3a, 0x04, 0x10}, []byte(fake(9443, 54, aB62))...))
	rdp := "01000000D08C9DDF0115D1118C7A00C04FC297EB01000000" + strings.ToUpper(fake(9444, 300, aHex))
	snmp := fake(9445, 12, aB62)

	ctxDet := func(d p3) *Detector { return commerceCtx(d) }
	tok := `[A-Za-z0-9_\-]{24,200}`

	return []*Detector{
		{
			ID: "venice-api-key", Name: "Venice.ai API key", Kind: Secret, Severity: High,
			Keywords: []string{"venice_inference_key_", "venice-inference-key-", "venice_admin_key_", "venice-admin-key-", "venice"}, CtxKeywords: true,
			Match:     c2Prefixed(c2VeniceRe, []string{"VENICE_", "VENICE-"}, []string{"venice"}, keyWords, c2Venice),
			Redact:    [2]int{21, 4},
			CheckNote: "Inference billed to the account's balance (USD, DIEM); an admin key also creates and deletes the account's API keys.",
			Source:    "https://docs.venice.ai/guides/getting-started/generating-api-key",
			Examples: []Example{
				{JS: `var h={Authorization:"Bearer ` + venice + `"};`, Want: venice},
				{JS: `var k="` + veniceAdm + `";`, Want: veniceAdm},
				{JS: `var VENICE_API_KEY="` + veniceOld + `";`, Want: veniceOld},
			},
			NotMatch: []string{`var k="VENICE_INFERENCE_KEY_your_key_here";`, `var VENICE_API_KEY="your-api-key";`},
		},
		(p3{id: "amp-access-token", name: "Amp (Sourcegraph) access token", kind: Secret, sev: High,
			kw: []string{"sgamp_"}, core: `sgamp_[A-Za-z0-9_\-]{20,200}`, check: c2Body(6), strict: true,
			ex: amp, js: `process.env.AMP_API_KEY="` + amp + `";`,
			not:  []string{"sgamp_your_access_token_here"},
			note: "Runs Amp agent threads billed to the user or workspace and reads their thread history; it also works as a Git password on Amp-hosted repositories.",
			src:  "https://ampcode.com/manual/sdk"}).build(),
		(p3{id: "lovable-api-key", name: "Lovable workspace API key", kind: Secret, sev: High,
			kw: []string{"lov_"}, core: `lov_[A-Za-z0-9_\-]{20,128}`, check: c2Body(4), strict: true,
			ex: lov, js: `var h={"Lovable-API-Key":"` + lov + `"};`,
			not:  []string{"lov_YOUR_KEY", "lov_" + strings.Repeat("x", 30)},
			note: "The workspace's projects through the Lovable API (read and, with write scope, change the apps and their code), billed to its credits.",
			src:  "https://docs.lovable.dev/features/api-keys"}).build(),

		ctxDet(p3{id: "attio-api-token", name: "Attio API access token", kind: Secret, sev: High,
			core: tok, whole: true, check: tokenBody, ctx: []string{"attio"}, ctx2: keyWords,
			ex: attio, js: `var ATTIO_API_TOKEN="` + attio + `";`,
			note: "The workspace's CRM records (people, companies, deals, notes) within the token's scopes.",
			src:  "https://docs.attio.com/rest-api/endpoint-reference/meta/identify"}),
		ctxDet(p3{id: "browserbase-api-key", name: "Browserbase API key", kind: Secret, sev: High,
			core: tok, whole: true, check: tokenBody, ctx: []string{"browserbase", "x-bb-api-key"},
			ex: bb, js: `var BROWSERBASE_API_KEY="` + bb + `";`, redact: [2]int{8, 4},
			note: "Starts headless browser sessions billed to the project and reads earlier sessions' recordings, logs and downloads.",
			src:  "https://docs.browserbase.com/reference/api/overview"}),
		ctxDet(p3{id: "blacksmith-api-token", name: "Blacksmith CLI / organization token", kind: Secret, sev: Medium,
			core: tok, whole: true, check: tokenBody, ctx: []string{"blacksmith"}, ctx2: keyWords,
			ex: bsTok, js: `var BLACKSMITH_API_TOKEN="` + bsTok + `";`,
			note: "Acts on the organization's CI runners through the Blacksmith CLI: its runs, logs and caches.",
			src:  "https://docs.blacksmith.sh/blacksmith-cli/overview.md"}),
		ctxDet(p3{id: "dagger-cloud-token", name: "Dagger Cloud token", kind: Secret, sev: Medium,
			core: tok, whole: true, check: tokenBody, ctx: []string{"dagger_cloud", "dagger-cloud", "daggercloud"},
			ex: dagger, js: `var DAGGER_CLOUD_TOKEN="` + dagger + `";`,
			note: "Sends pipeline traces to the organization's Dagger Cloud and reads its earlier runs (logs can hold build secrets).",
			src:  "https://docs.dagger.io/reference/configuration/cloud"}),
		ctxDet(p3{id: "higgsfield-api-secret", name: "Higgsfield API key secret", kind: Secret, sev: High,
			core: tok, whole: true, check: tokenBody, ctx: []string{"higgsfield", "hf_api_key_secret", "hf-secret", "hf_api_secret"}, ctx2: []string{"secret"},
			ex: hfSecret, js: `var HF_API_KEY_SECRET="` + hfSecret + `";`,
			note: "With the key ID: image and video generations billed to the account's credits.",
			src:  "https://docs.higgsfield.ai/docs/authentication"}),
		ctxDet(p3{id: "luma-dream-machine-api-key", name: "Luma AI Dream Machine API key", kind: Secret, sev: High,
			core: `[A-Za-z0-9_\-]{32,200}`, whole: true,
			check: func(s string) bool { return !strings.HasPrefix(s, "luma-api-") && tokenBody(s) },
			ctx:   []string{"lumaai", "luma_ai", "luma-ai", "lumalabs", "luma_api", "luma-api", "luma_key", "dream_machine", "dreammachine"}, ctx2: keyWords,
			ex: luma, js: `var LUMAAI_API_KEY="` + luma + `";`, redact: [2]int{9, 4},
			note: "Video and image generations billed to the account's credits, and its earlier generations.",
			src:  "https://docs.lumalabs.ai/reference/ping-1"}),
		ctxDet(p3{id: "meta-llama-api-key", name: "Meta Llama API key", kind: Secret, sev: High,
			core: `[A-Za-z0-9_|\-]{32,200}`, whole: true, check: tokenish,
			ctx: []string{"llama_api", "llama-api", "llamaapi", "api.llama.com", "meta_llama", "metallama", "meta-llama"}, ctx2: keyWords,
			ex: llama, js: `var LLAMA_API_KEY="` + llama + `";`, redact: [2]int{4, 4},
			note: "Model calls on the Llama API billed to the key's team.",
			src:  "https://llama.developer.meta.com/docs/api-keys"}),
		ctxDet(p3{id: "opencode-api-key", name: "OpenCode Console (Zen) API key", kind: Secret, sev: High,
			core: tok, whole: true, check: tokenBody, ctx: []string{"opencode"}, ctx2: keyWords,
			ex: opencode, js: `var OPENCODE_API_KEY="` + opencode + `";`,
			note: "Model, image and embedding calls through OpenCode's gateway billed to the account's balance.",
			src:  "https://opencode.ai/docs/zen/"}),
		ctxDet(p3{id: "prime-intellect-api-key", name: "Prime Intellect API key", kind: Secret, sev: High,
			core: tok, whole: true, check: tokenBody, ctx: []string{"primeintellect", "prime_intellect", "prime-intellect", "prime_api_key", "prime-api-key"},
			ex: prime, js: `var PRIME_API_KEY="` + prime + `";`,
			note: "Acts as the user who created it within its scopes: rents GPU pods and runs inference billed to the wallet, and reads its billing.",
			src:  "https://docs.primeintellect.ai/api-reference/api-keys.md"}),
		ctxDet(p3{id: "tumblr-consumer-key", name: "Tumblr OAuth consumer key (api_key)", kind: Secret, sev: Low,
			core: `[A-Za-z0-9\-]{30,60}`, whole: true, check: tokenBody, ctx: []string{"tumblr"}, ctx2: []string{"consumer_key", "consumerkey", "consumer-key", "api_key", "apikey", "api-key"},
			ex: tumblrKey, js: `var TUMBLR_CONSUMER_KEY="` + tumblrKey + `";`,
			note: "Calls the Tumblr API as the registered application (rate limits and abuse attributed to it); with the consumer secret, OAuth flows in its name.",
			src:  "https://www.tumblr.com/docs/en/api/v2"}),
		ctxDet(p3{id: "tumblr-consumer-secret", name: "Tumblr OAuth consumer secret", kind: Secret, sev: Medium,
			core: `[A-Za-z0-9\-]{30,60}`, whole: true, check: tokenBody, ctx: []string{"tumblr"}, ctx2: []string{"secret"},
			ex: tumblrSecret, js: `var TUMBLR_CONSUMER_SECRET="` + tumblrSecret + `";`,
			note: "With the consumer key: signs OAuth requests as the application, so user tokens obtained for it act on those users' blogs.",
			src:  "https://www.tumblr.com/docs/en/api/v2"}),
		ctxDet(p3{id: "freemius-secret-key", name: "Freemius API secret key", kind: Secret, sev: High,
			core: `sk_[!#-&(-~]{20,80}`, whole: true, check: c2Freemius,
			ctx: []string{"freemius", "fs__api_secret", "fs_api_secret"}, ctx2: []string{"secret"},
			ex: freemius, js: `var FS__API_SECRET_KEY="` + freemius + `";`, redact: [2]int{5, 3},
			not:  []string{`var FREEMIUS_SECRET_KEY="sk_YOUR_SECRET_KEY";`},
			note: "Signs Freemius API calls as the developer or product: licenses, installs, users and payments of the plugin, and license changes.",
			src:  "https://freemius.com/help/documentation/api/"}),
		ctxDet(p3{id: "tuist-account-token", name: "Tuist account token", kind: Secret, sev: Medium,
			core: tok, whole: true, check: tokenBody, ctx: []string{"tuist"}, ctx2: keyWords,
			ex: tuist, js: `var TUIST_TOKEN="` + tuist + `";`,
			note: "The account's projects on Tuist within its scopes: binary cache artifacts (read, and push poisoned builds with write scope), previews and analytics.",
			src:  "https://tuist.dev/en/docs/guides/server/authentication"}),
		ctxDet(p3{id: "aws-codecatalyst-pat", name: "Amazon CodeCatalyst personal access token", kind: Secret, sev: High,
			core: `[A-Za-z0-9_+/=\-]{24,200}`, whole: true, check: tokenBody, ctx: []string{"codecatalyst"}, ctx2: append([]string{"pat"}, keyWords...),
			ex: ccat, js: `var CODECATALYST_PAT="` + ccat + `";`,
			note: "As its user across every CodeCatalyst space: clone and push source repositories, and call the CodeCatalyst API.",
			src:  "https://docs.aws.amazon.com/codecatalyst/latest/userguide/ipa-tokens-keys.html"}),
		ctxDet(p3{id: "litellm-api-key", name: "LiteLLM proxy master / virtual key", kind: Secret, sev: High,
			core: `sk-[A-Za-z0-9_\-]{8,200}`, whole: true, check: func(s string) bool { return tokenish(s[3:]) },
			ctx: []string{"litellm"}, ctx2: keyWords,
			ex: litellm, js: `var LITELLM_MASTER_KEY="` + litellm + `";`,
			note: "Model calls through the proxy billed to its upstream provider keys; the master key also mints keys and reads the proxy's configuration and spend.",
			src:  "https://docs.litellm.ai/docs/proxy/virtual_keys"}),
		ctxDet(p3{id: "iterable-api-key", name: "Iterable API key", kind: Secret, sev: High,
			core: `[0-9a-f]{32}`, whole: true, check: b1Rand, ctx: []string{"iterable"}, ctx2: []string{"api_key", "apikey", "api-key"},
			ex: iterable, js: `var ITERABLE_API_KEY="` + iterable + `";`,
			note: "A server-side key reads and exports the project's users and events and sends campaigns; JavaScript and mobile keys are limited to their users.",
			src:  "https://api.iterable.com/api/docs"}),
		ctxDet(p3{id: "mulesoft-connected-app-secret", name: "MuleSoft Anypoint connected app client secret", kind: Secret, sev: High,
			core: `[A-Za-z0-9]{24,64}`, whole: true, check: tokenish,
			ctx: []string{"mulesoft", "anypoint", "connected_app", "connectedapp"}, ctx2: []string{"client_secret", "clientsecret", "client-secret"},
			ex: muleSecret, js: `var cfg={ANYPOINT_CLIENT_ID:"` + muleID + `",ANYPOINT_CLIENT_SECRET:"` + muleSecret + `"};`,
			note: "With the client ID it mints Anypoint Platform tokens with the app's scopes: deploy and change Mule applications, read their properties and secrets groups.",
			src:  "https://docs.mulesoft.com/access-management/connected-app-bearer-token-example"}),
		ctxDet(p3{id: "upstash-vector-token", name: "Upstash Vector / Search REST token", kind: Secret, sev: High,
			core: `[A-Za-z0-9+/=_\-]{40,400}`, whole: true, check: tokenish,
			ctx: []string{"upstash_vector", "upstash-vector", "upstashvector", "upstash_search", "upstash-search"}, ctx2: []string{"token"},
			ex: vecTok, js: `var UPSTASH_VECTOR_REST_TOKEN="` + vecTok + `";`,
			note: "Queries, upserts and deletes the index's vectors and their metadata (a read-only token only queries).",
			src:  "https://upstash.com/docs/vector/overall/getstarted"}),

		{
			ID: "filezilla-password", Name: "FileZilla saved server password", Kind: Secret, Severity: High,
			Keywords: []string{"</pass>"}, Match: c2FileZilla, Redact: [2]int{2, 2},
			CheckNote: "FTP/SFTP password of a saved site (sitemanager.xml, recentservers.xml): base64 is only an encoding. With the <Host> and <User> next to it, it logs in to that server.",
			Source:    "https://trac.filezilla-project.org/ticket/10270",
			Examples: []Example{
				{JS: "var x=`<Server><Host>ftp.acme-corp.io</Host><Port>21</Port><User>deploy</User><Pass>" + fzPlain + "</Pass></Server>`;", Want: fzPlain},
				{JS: "var x=`<Server><Host>sftp.acme-corp.io</Host><User>ops</User><Pass encoding=\"base64\">" + fzB64 + "</Pass></Server>`;", Want: fzB64},
			},
			NotMatch: []string{"<Server><Host>ftp.example.com</Host><Pass></Pass></Server>", `<label>Pass</label><span>Pass</span>`},
		},
		{
			ID: "vmware-powercli-password", Name: "Password on a PowerCLI Connect-VIServer command line", Kind: Secret, Severity: High,
			Keywords: []string{"connect-viserver"}, Match: c2VIServer, Redact: [2]int{2, 2},
			CheckNote: "The vCenter or ESXi account's password in a script: with -Server and -User next to it, it logs in to the virtualization platform.",
			Source:    "https://developer.broadcom.com/powercli",
			Examples:  []Example{{JS: `var c='Connect-VIServer -Server vc01.corp.local -User administrator@vsphere.local -Password "` + viPw + `"';`, Want: viPw}},
			NotMatch:  []string{`Connect-VIServer -Server vc01 -User admin -Password $env:VC_PASSWORD`, `Connect-VIServer -Server vc01 -Credential $cred`},
		},
		ctxDet(p3{id: "firefox-encrypted-login", name: "Firefox logins.json encrypted password", kind: Review, sev: Low,
			core: `M[A-Za-z0-9+/]{38,1000}={0,2}`, whole: true, check: c2FirefoxLogin,
			checkDrop: "Firefox writes an encrypted login as base64 of a DER SEQUENCE; this value does not decode to one, so it is not a saved password",
			ctx:       []string{"encryptedpassword"},
			ex:        ffPw, js: `var l={"hostname":"https://intranet.acme-corp.io","encryptedUsername":"` + fake(9446, 40, aB62) + `","encryptedPassword":"` + ffPw + `"};`,
			not:  []string{`{"encryptedPassword":"` + base64.StdEncoding.EncodeToString([]byte(fake(9447, 60, aB62))) + `"}`},
			note: "A saved browser password encrypted with the profile's key4.db: with that file (and no primary password, or a weak one) it decrypts offline. Look for key4.db next to it.",
			src:  "https://support.mozilla.org/en-US/kb/profiles-where-firefox-stores-user-data"}),
		(p3{id: "rdp-file-password", name: "Remote Desktop (.rdp) saved password blob", kind: Review, sev: Low,
			kw: []string{"51:b:"},
			match: func(in Input) []Span {
				var out []Span
				for _, sp := range regexSpans(c2RDPRe, in.Value) {
					if !c2RDP(sp.Secret) {
						// "password 51:b:" names the field and nothing
						// else does; a blob there without the DPAPI
						// provider header is not a saved password, and
						// is listed with that reason
						sp.Dropped = "the password field of an .rdp file holds a DPAPI blob, which starts with the provider header 01000000D08C9DDF…; this one does not"
					}
					out = append(out, sp)
				}
				return out
			},
			ex: rdp, js: "var f=`full address:s:10.20.0.5\nusername:s:CORP\\\\admin\npassword 51:b:" + rdp + "\n`;", redact: [2]int{8, 4},
			not:  []string{"password 51:b:" + strings.Repeat("0", 80)},
			note: "DPAPI-protected: it decrypts only as the Windows user who saved it (or with that user's master key), but names the host and account to target.",
			src:  "https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/rdp-files"}).build(),
		{
			ID: "cisco-snmp-community", Name: "Cisco SNMP community string", Kind: Secret, Severity: Medium,
			Keywords: []string{"snmp-server"}, Match: c2SNMP, Redact: [2]int{2, 2},
			CheckNote: "SNMP v1/v2c password of the device: RO reads its configuration and tables (routes, ARP, interfaces); RW can change configuration or pull it by TFTP.",
			Source:    "https://www.cisco.com/c/en/us/about/trust-center/resilient-infrastructure/protecting-secrets.html",
			Examples:  []Example{{JS: "var cfg=`hostname edge-01\nsnmp-server community " + snmp + " RW\nsnmp-server location dc1\n`;", Want: snmp}},
			NotMatch:  []string{"snmp-server community <string> RO", "snmp-server location dc1"},
		},
	}
}
