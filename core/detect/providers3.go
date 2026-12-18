package detect

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// Provider detectors. Prefix-anchored formats run on their own; formats
// without a distinctive prefix (UUID bodies, bare hex) require a key,
// header or call that names the provider. Regexps are written from the
// provider documentation where it describes the format, otherwise from
// the shape of published examples.

const (
	aB32L  = "abcdefghijklmnopqrstuvwxyz234567"
	aB64S  = aB62 + "+/"
	aUpHex = "0123456789ABCDEF"
)

// p3 describes one provider detector.
type p3 struct {
	id, name string
	kind     Kind
	sev      Severity
	kw       []string
	core     string // token regexp, wrapped in boundary() unless raw
	raw      bool
	strict   bool
	// ctx: the key, path or call must name one of these words.
	ctx []string
	// ctx2: and one of these (used with ctx).
	ctx2 []string
	// whole: with ctx, the token must be the whole value.
	whole bool
	sum   func(string) bool // offline checksum
	check func(string) bool
	// checkDrop, when set, says why a value the check refused cannot be
	// this format. The check is then structural, not a plausibility
	// test: the candidate is listed with this reason instead of being
	// dropped in silence.
	checkDrop string
	match     func(Input) []Span
	refine    func(Input, Span) (Kind, Severity, string)
	ex        string // example token
	js        string // example JS; default `var a="<ex>";`
	want      string // expected secret when it differs from ex
	not       []string
	note      string
	src       string
	redact    [2]int
	// lit: a case-sensitive literal the value must contain before the
	// regexp runs (keywords are matched lower-case, so "sts." also hits
	// "hosts."; the literal "STS." does not)
	lit string
}

func init() {
	for _, d := range providers3() {
		Register(d.build())
	}
}

func (d p3) build() *Detector {
	det := &Detector{
		ID: d.id, Name: d.name, Kind: d.kind, Severity: d.sev, Keywords: d.kw,
		CheckNote: d.note, Source: d.src, Redact: d.redact, Refine: d.refine, Strict: d.strict,
		NotMatch: d.not, Checksum: d.sum,
	}
	js := d.exampleJS()
	want := d.want
	if want == "" {
		want = d.ex
	}
	det.Examples = []Example{{JS: js, Want: want}}
	if det.Redact == [2]int{} {
		det.Redact = [2]int{prefixLen(want), 4}
	}
	var re *Re
	if d.core != "" {
		switch {
		case d.whole:
			re = Lazy(`^\s*(?P<secret>` + d.core + `)\s*$`)
		case d.raw && strings.Contains(d.core, "(?P<secret>"):
			re = Lazy(d.core)
		case d.raw:
			re = Lazy(`(?P<secret>` + d.core + `)`)
		default:
			re = lazyBoundary(d.core)
		}
		det.Pattern = re
	}
	defer func() {
		if d.lit == "" {
			return
		}
		lit, m, pat := d.lit, det.Match, det.Pattern
		det.Match = func(in Input) []Span {
			if !strings.Contains(in.Value, lit) {
				return nil
			}
			if m != nil {
				return m(in)
			}
			return regexSpans(pat.Get(), in.Value)
		}
	}()
	switch {
	case d.match != nil:
		det.Match = d.match
	case len(d.ctx) > 0 || d.check != nil:
		ctx, ctx2, check, drop := d.ctx, d.ctx2, d.check, d.checkDrop
		if len(ctx) > 0 && len(det.Keywords) == 0 {
			// ctxHas needs a ctx word in the key, path or call: gating on
			// those words (also read from the key, path and call) only
			// skips strings that could never match, instead of running
			// the detector on every string
			det.Keywords, det.CtxKeywords = append([]string(nil), ctx...), true
		}
		det.Match = func(in Input) []Span {
			if len(ctx) > 0 && !ctxHas(in, ctx, ctx2) {
				return nil
			}
			spans := regexSpans(re.Get(), in.Value)
			if check == nil {
				return spans
			}
			out := spans[:0]
			for _, sp := range spans {
				switch {
				case check(sp.Secret):
					out = append(out, sp)
				case drop != "":
					sp.Dropped = drop
					out = append(out, sp)
				}
			}
			return out
		}
	}
	return det
}

// exampleJS is the detector's example snippet. A detector gated on a
// context word (ctx) only fires when the key, path or call names the
// provider, so the default `var a="…"` could never match its own example:
// the generated key carries the context word instead.
func (d p3) exampleJS() string {
	if d.js != "" {
		return d.js
	}
	val := jsQuote(d.ex)
	name := exampleKey(d.ctx, d.ctx2)
	switch {
	case name == "":
		return `var a="` + val + `";`
	case jsIdent(name):
		return `var ` + name + `="` + val + `";`
	default:
		// a header name, URL or punctuated word: only a quoted property
		// key can hold it
		return `var o={"` + jsQuote(name) + `":"` + val + `"};`
	}
}

// exampleKey builds a key name that passes ctxHas: it contains one word
// of ctx (and one of ctx2, when the detector requires both).
func exampleKey(ctx, ctx2 []string) string {
	if len(ctx) == 0 {
		return ""
	}
	name := ctx[0]
	if len(ctx2) > 0 {
		name += "_" + ctx2[0]
	}
	if jsIdent(name) && !strings.Contains(name, "key") && !strings.Contains(name, "token") &&
		!strings.Contains(name, "secret") && !strings.Contains(name, "password") {
		name += "_key"
	}
	return name
}

// jsIdent: a name usable unquoted as a JavaScript variable.
func jsIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_', c == '$':
		case c >= '0' && c <= '9':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// jsQuote escapes a value for a double-quoted JavaScript string.
func jsQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

// ctxHas: the key, path or call names one word of a (and of b, if given).
func ctxHas(in Input, a, b []string) bool {
	if in.Key == "" && in.Path == "" && in.Call == "" {
		return false
	}
	c := in.ctx
	if jwtClaimKeys[strings.ToLower(in.Key)] && strings.Contains(in.Path, ".") {
		// a claim decoded out of a token (cfg.okx_api_secret.sub): the
		// parent names the token, not the claim, so only the claim's own
		// key and the call count
		c = strings.ToLower(in.Key + " " + in.Call)
	} else if c == "" {
		c = in.context()
	}
	return containsAnyWord(c, a) && (len(b) == 0 || containsAnyWord(c, b))
}

// jwtClaimKeys: registered and common JWT claims that hold identifiers,
// never the credential a provider-named parent key holds.
var jwtClaimKeys = map[string]bool{"jti": true, "sub": true, "iss": true, "aud": true, "kid": true, "sid": true, "azp": true,
	"nonce": true, "oid": true, "tid": true, "uid": true, "appid": true, "at_hash": true, "c_hash": true, "session_id": true}

// containsAnyWord reports whether c holds any of ws (no closure, so it does
// not allocate in the hot path).
func containsAnyWord(c string, ws []string) bool {
	for _, w := range ws {
		if strings.Contains(c, w) {
			return true
		}
	}
	return false
}

// tokenish: a token body, not an identifier: it has letters and a digit
// (or many letters of both cases without long lower-case runs, as random
// base62 has), and is not mostly separators.
func tokenish(s string) bool {
	d, lo, upc, sep, run, maxRun := 0, 0, 0, 0, 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			d++
			run = 0
		case c >= 'a' && c <= 'z':
			lo++
			run++
			if run > maxRun {
				maxRun = run
			}
		case c >= 'A' && c <= 'Z':
			upc++
			run = 0
		default:
			sep++
			run = 0
		}
	}
	if lo+upc == 0 || sep*5 > len(s) || Entropy(s) < 3.0 {
		return false
	}
	return d > 0 || (upc >= 4 && lo >= 4 && maxRun <= 5 && Entropy(s) >= 3.5)
}

const uuidRe = `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`

var keyWords = []string{"key", "token", "secret", "auth", "cred", "pass"}

// uuidKeyed: a provider key whose body is a bare UUID. Only reported when
// the key name says which provider it is for.
func uuidKeyed(id, name string, sev Severity, provider []string, keyName, src string, seed uint32) p3 {
	return p3{id: id, name: name, kind: Secret, sev: sev, kw: []string{"-"}, core: uuidRe, whole: true,
		ctx: provider, ctx2: keyWords, ex: uuidOf(seed), js: `var cfg={` + keyName + `:"` + uuidOf(seed) + `"};`,
		not: []string{uuidOf(seed + 1)}, src: src}
}

func providers3() []p3 {
	h := func(seed uint32, n int) string { return fake(seed, n, aHex) }
	b62 := func(seed uint32, n int) string { return fake(seed, n, aB62) }
	b64u := func(seed uint32, n int) string { return fake(seed, n, aB64U) }
	low := func(seed uint32, n int) string { return fake(seed, n, aLow) }
	up := func(seed uint32, n int) string { return fake(seed, n, aUp) }
	return []p3{
		// ---- big cloud ----
		{id: "salesforce-access-token", name: "Salesforce session or access token", kind: Secret, sev: Critical, kw: []string{"00D"},
			core: `00D[A-Za-z0-9]{12,15}![A-Za-z0-9._]{80,200}`, ex: "00D" + b62(301, 12) + "!" + fake(302, 96, aB62+"._"),
			src: "https://help.salesforce.com/s/articleView?id=sf.remoteaccess_oauth_flows.htm", redact: [2]int{16, 4}},
		{id: "salesforce-refresh-token", name: "Salesforce refresh token", kind: Secret, sev: Critical, kw: []string{"5Aep861"},
			core: `5Aep861[A-Za-z0-9._]{70,}`, ex: "5Aep861" + b62(303, 80),
			src: "https://help.salesforce.com/s/articleView?id=sf.remoteaccess_oauth_refresh_token_flow.htm", redact: [2]int{7, 4}},
		{id: "google-oauth-access-token", name: "Google OAuth access token", kind: Secret, sev: High, kw: []string{"ya29."},
			core: `ya29\.[A-Za-z0-9_\-]{30,1000}`, ex: "ya29.a0" + b64u(304, 150),
			note: "Short-lived (one hour) but grants the scopes of the user or service account.",
			src:  "https://developers.google.com/identity/protocols/oauth2"},
		{id: "google-oauth-refresh-token", name: "Google OAuth refresh token", kind: Secret, sev: Critical, kw: []string{"1//0"},
			core: `1//0[A-Za-z0-9_\-]{40,400}`, strict: true, check: func(s string) bool { return tokenish(s[4:]) },
			ex: "1//0" + b64u(305, 99), src: "https://developers.google.com/identity/protocols/oauth2", redact: [2]int{4, 4}},
		{id: "amazon-mws-token", name: "Amazon MWS auth token", kind: Secret, sev: High, kw: []string{"amzn.mws."},
			core: `amzn\.mws\.` + uuidRe, ex: "amzn.mws." + uuidOf(306),
			src: "https://developer-docs.amazon.com/sp-api/docs/migrating-from-mws"},
		{id: "azure-storage-account-key", name: "Azure storage account key", kind: Secret, sev: Critical, kw: []string{"AccountKey="},
			match: azureAccountKey, ex: b64s(307, 86) + "==", js: `var a="AccountName=acme;AccountKey=` + b64s(307, 86) + `==";`,
			src: "https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage", redact: [2]int{4, 4}},
		{id: "azure-app-configuration-connection-string", name: "Azure App Configuration connection string", kind: Secret, sev: Critical, kw: []string{".azconfig.io"},
			core: `Endpoint=https://[a-z0-9\-]+\.azconfig\.io;Id=[A-Za-z0-9+/=:\-]{4,};Secret=(?P<secret>[A-Za-z0-9+/]{40,}={0,2})`, raw: true,
			ex: "Endpoint=https://acme.azconfig.io;Id=" + b62(308, 4) + "-l1-s0:" + b62(309, 20) + ";Secret=" + b64s(310, 43) + "=", want: b64s(310, 43) + "=",
			src: "https://learn.microsoft.com/en-us/azure/azure-app-configuration/howto-best-practices", redact: [2]int{4, 4}},
		{id: "azure-apim-subscription-key", name: "Azure API Management subscription key", kind: Secret, sev: High,
			core: `[a-f0-9]{32}`, whole: true, ctx: []string{"ocp-apim", "apim", "subscription-key", "subscriptionkey", "subscription_key"}, ctx2: []string{"key"},
			ex: h(311, 32), js: `fetch(u,{headers:{"Ocp-Apim-Subscription-Key":"` + h(311, 32) + `"}});`,
			not: []string{h(312, 32)}, src: "https://learn.microsoft.com/en-us/azure/api-management/api-management-subscriptions"},
		{id: "pushbullet-token", name: "Pushbullet access token", kind: Secret, sev: High,
			core: `o\.[A-Za-z0-9]{32}`, whole: true, ctx: []string{"pushbullet", "pb_", "pb-", "pbkey", "pb_api", "pbtoken"},
			ex: "o." + b62(317, 32), js: `PB_API_KEY = "o.` + b62(317, 32) + `"`, want: "o." + b62(317, 32),
			src: "https://docs.pushbullet.com/#authentication"},
		{id: "teams-webhook", name: "Microsoft Teams incoming webhook", kind: Secret, sev: High, kw: []string{"webhookb2", "office.com/webhook/"},
			core: `https://(?:[a-z0-9\-]+\.webhook\.office\.com/webhookb2|outlook\.office(?:365)?\.com/webhook)/[A-Za-z0-9\-]{36}@[A-Za-z0-9\-]{36}/IncomingWebhook/[A-Za-z0-9]{32}/[A-Za-z0-9\-]{36}(?:/[A-Za-z0-9_\-]{20,})?`, raw: true,
			ex:  "https://acme.webhook.office.com/webhookb2/" + uuidOf(313) + "@" + uuidOf(314) + "/IncomingWebhook/" + h(315, 32) + "/" + uuidOf(316),
			src: "https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook", redact: [2]int{44, 4}},
		{id: "alibaba-access-key-id", name: "Alibaba Cloud AccessKey ID", kind: Secret, sev: High, kw: []string{"LTAI"},
			core: `LTAI[A-Za-z0-9]{12,20}`, strict: true, check: func(s string) bool { return tokenish(s[4:]) },
			ex: "LTAI5t" + b62(317, 18), src: "https://www.alibabacloud.com/help/en/ram/user-guide/create-an-accesskey-pair"},
		{id: "alibaba-access-key-secret", name: "Alibaba Cloud AccessKey secret", kind: Secret, sev: Critical,
			core: `[A-Za-z0-9]{30}`, whole: true, ctx: []string{"accesskeysecret", "access_key_secret", "aliyun", "alibaba"}, ctx2: []string{"secret"},
			check: tokenish, ex: b62(318, 30), js: `var c={accessKeyId:"LTAI5t` + b62(317, 18) + `",accessKeySecret:"` + b62(318, 30) + `"};`,
			src: "https://www.alibabacloud.com/help/en/ram/user-guide/create-an-accesskey-pair"},
		{id: "dynatrace-token", name: "Dynatrace API token", kind: Secret, sev: High, kw: []string{"dt0"},
			core: `dt0[a-z][0-9]{2}\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{64}`, ex: "dt0c01." + up(319, 24) + "." + up(320, 64),
			src: "https://docs.dynatrace.com/docs/manage/identity-access-management/access-tokens-and-oauth-clients/access-tokens", redact: [2]int{31, 4}},
		{id: "databricks-token", name: "Databricks personal access token", kind: Secret, sev: Critical, kw: []string{"dapi"},
			core: `dapi[a-f0-9]{32}(?:-\d)?`, strict: true, ex: "dapi" + h(321, 32),
			src: "https://docs.databricks.com/en/dev-tools/auth/pat.html"},
		{id: "pulumi-access-token", name: "Pulumi access token", kind: Secret, sev: Critical, kw: []string{"pul-"},
			core: `pul-[a-f0-9]{40}`, ex: "pul-" + h(322, 40), src: "https://www.pulumi.com/docs/pulumi-cloud/access-management/access-tokens/"},
		{id: "docker-swarm-join-token", name: "Docker Swarm join token", kind: Secret, sev: High, kw: []string{"SWMTKN-1-"},
			core: `SWMTKN-1-[a-z0-9]{50,60}-[a-z0-9]{24,30}`, ex: "SWMTKN-1-" + low(323, 50) + "-" + low(324, 25),
			src: "https://docs.docker.com/reference/cli/docker/swarm/join-token/", redact: [2]int{9, 4}},
		{id: "docker-swarm-unlock-key", name: "Docker Swarm unlock key", kind: Secret, sev: High, kw: []string{"SWMKEY-1-"},
			core: `SWMKEY-1-[A-Za-z0-9+/]{40,50}`, ex: "SWMKEY-1-" + b64s(325, 43),
			src: "https://docs.docker.com/engine/swarm/swarm_manager_locking/", redact: [2]int{9, 4}},
		{id: "docker-config-auth", name: "Docker registry credentials (config.json auths)", kind: Secret, sev: High, kw: []string{"auths"},
			match: dockerAuths, ex: b62(326, 20),
			js:  `var a='{"auths":{"registry.acme.io":{"auth":"` + base64.StdEncoding.EncodeToString([]byte("deploy:"+b62(326, 20))) + `"}}}';`,
			src: "https://docs.docker.com/reference/cli/docker/login/#credential-stores", redact: [2]int{0, 4}},
		{id: "kubernetes-bootstrap-token", name: "Kubernetes bootstrap token", kind: Secret, sev: High,
			match: k8sBootstrap, ex: low(327, 6) + "." + low(328, 16),
			js:  `var a="kubeadm join 10.0.0.1:6443 --token ` + low(327, 6) + "." + low(328, 16) + ` --discovery-token-ca-cert-hash sha256:` + h(329, 64) + `";`,
			not: []string{"jquery.min.js.map12345"}, src: "https://kubernetes.io/docs/reference/access-authn-authz/bootstrap-tokens/", redact: [2]int{7, 4}},
		{id: "vault-recovery-token", name: "HashiCorp Vault recovery token", kind: Secret, sev: Critical, kw: []string{"hvr."},
			core: `hvr\.[A-Za-z0-9_\-]{24,130}`, check: func(s string) bool { return tokenish(s[4:]) },
			ex: "hvr." + b62(330, 40), src: "https://developer.hashicorp.com/vault/docs/concepts/tokens#token-prefixes"},
		{id: "vault-unseal-key-named", name: "HashiCorp Vault unseal key (named in a key)", kind: Secret, sev: Critical,
			core: `[A-Za-z0-9+/]{43}[A-Za-z0-9+/=]`, whole: true, ctx: []string{"unseal"}, check: tokenish,
			ex: b64s(331, 44), js: `var cfg={unsealKey:"` + b64s(331, 44) + `"};`,
			src: "https://developer.hashicorp.com/vault/docs/concepts/seal"},
		{id: "heroku-api-key-v2", name: "Heroku API key (HRKU-, other shapes)", kind: Secret, sev: Critical, kw: []string{"HRKU-"},
			core:  `HRKU-(?:` + uuidRe + `|[A-Za-z0-9_\-]{60})`,
			check: func(s string) bool { return !strings.HasPrefix(s, "HRKU-AA") && tokenish(s[5:]) },
			ex:    "HRKU-" + b64u(332, 60), src: "https://devcenter.heroku.com/articles/authentication"},
		uuidKeyed("heroku-api-key-legacy", "Heroku API key (legacy UUID)", Critical, []string{"heroku"}, "herokuApiKey", "https://devcenter.heroku.com/articles/authentication", 333),
		{id: "cloudflare-origin-ca-key", name: "Cloudflare Origin CA key", kind: Secret, sev: High, kw: []string{"v1.0-"},
			core: `v1\.0-[a-f0-9]{24}-[a-f0-9]{146}`, ex: "v1.0-" + h(334, 24) + "-" + h(335, 146),
			src: "https://developers.cloudflare.com/fundamentals/api/get-started/ca-keys/", redact: [2]int{5, 4}},
		{id: "scalingo-token", name: "Scalingo API token", kind: Secret, sev: High, kw: []string{"tk-us-"},
			core: `tk-us-[A-Za-z0-9_\-]{48}`, ex: "tk-us-" + b64u(336, 48), src: "https://doc.scalingo.com/platform/cli/start#authentication"},
		{id: "cockroachdb-api-key", name: "CockroachDB Cloud API key", kind: Secret, sev: High, kw: []string{"CCDB1_"},
			core: `CCDB1_[A-Za-z0-9]{22}_[A-Za-z0-9]{40}`, ex: "CCDB1_" + b62(337, 22) + "_" + b62(338, 40),
			src: "https://www.cockroachlabs.com/docs/cockroachcloud/managing-access#api-access"},
		{id: "clickhouse-cloud-key", name: "ClickHouse Cloud API key secret", kind: Secret, sev: High, kw: []string{"4b1d"},
			core: `4b1d[A-Za-z0-9]{38}`, strict: true, check: func(s string) bool { return tokenish(s[4:]) },
			ex: "4b1d" + b62(339, 38), src: "https://clickhouse.com/docs/en/cloud/manage/openapi"},
		{id: "confluent-api-secret", name: "Confluent Cloud API secret", kind: Secret, sev: High, kw: []string{"cflt"},
			core: `cflt[A-Za-z0-9+/]{60}`, strict: true, check: func(s string) bool { return tokenish(s[4:]) },
			ex: "cflt" + b64s(340, 60), src: "https://docs.confluent.io/cloud/current/security/authenticate/workload-identities/service-accounts/api-keys/overview.html"},
		{id: "artifactory-token", name: "JFrog Artifactory API key or reference token", kind: Secret, sev: High, kw: []string{"AKCp", "cmVmdGtuOjAx"},
			core: `(?:AKCp[A-Za-z0-9]{69}|cmVmdGtuOjAx[A-Za-z0-9]{52})`, ex: "AKCp8" + b62(341, 68),
			src: "https://jfrog.com/help/r/jfrog-platform-administration-documentation/access-tokens"},
		{id: "aws-bedrock-short-term-key", name: "Amazon Bedrock short-term API key", kind: Secret, sev: High, kw: []string{"bedrock-api-key-"},
			core: `bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t[A-Za-z0-9+/%]{40,}={0,2}`, raw: true, ex: "bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t" + b64s(342, 200),
			src: "https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html", redact: [2]int{16, 4}},
		{id: "aws-appsync-api-key", name: "AWS AppSync API key", kind: Review, sev: Medium, kw: []string{"da2-"},
			core: `da2-[a-z0-9]{26}`, check: func(s string) bool { return tokenish(s[4:]) }, ex: "da2-" + low(343, 26),
			note: "AppSync API keys are often shipped to browsers on purpose; check that the API's resolvers do not expose private data or mutations to this key.",
			src:  "https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html#api-key-authorization"},
		// ---- AI ----
		{id: "anthropic-oauth-token", name: "Anthropic OAuth token", kind: Secret, sev: Critical, kw: []string{"sk-ant-o"},
			core: `sk-ant-o(?:at|rt)\d{2}-[A-Za-z0-9_\-]{40,}`, ex: "sk-ant-oat01-" + b64u(344, 95),
			src: "https://platform.claude.com/docs/en/api/overview"},
		{id: "langsmith-api-key", name: "LangSmith API key", kind: Secret, sev: High, kw: []string{"lsv2_"},
			core: `lsv2_(?:pt|sk|tr)_[a-f0-9]{32}_[a-f0-9]{10}`, ex: "lsv2_pt_" + h(345, 32) + "_" + h(346, 10),
			src: "https://docs.smith.langchain.com/administration/how_to_guides/organization_management/create_account_api_key"},
		{id: "langfuse-secret-key", name: "Langfuse secret key", kind: Secret, sev: High, kw: []string{"sk-lf-"},
			core: `sk-lf-` + uuidRe, ex: "sk-lf-" + uuidOf(347), src: "https://langfuse.com/docs/api"},
		{id: "wandb-api-key", name: "Weights & Biases API key", kind: Secret, sev: High, kw: []string{"wandb_v1_"},
			core: `wandb_v1_[A-Za-z0-9_]{77}`, ex: "wandb_v1_" + b62(348, 77), src: ""},
		{id: "cursor-api-key", name: "Cursor API key", kind: Secret, sev: High, kw: []string{"key_"},
			core: `key_[a-f0-9]{64}`, strict: true, ex: "key_" + h(349, 64), src: "https://docs.cursor.com/account/teams/admin-api"},
		{id: "retell-api-key", name: "Retell AI API key", kind: Secret, sev: High, kw: []string{"key_"},
			core: `key_[a-f0-9]{28}`, strict: true, check: func(s string) bool { return tokenish(s[4:]) }, ex: "key_" + h(350, 28),
			src: "https://docs.retellai.com/accounts/api-keys"},
		{id: "devin-api-key", name: "Devin (Cognition) API key", kind: Secret, sev: High, kw: []string{"cog_", "apk_"},
			core: `(?:cog_[a-z2-7]{52}|apk_(?:user_)?(?:dXNlci|b3Jn)[A-Za-z0-9+/]{70,180}={0,2})`, ex: "cog_" + fake(351, 52, aB32L),
			src: "https://docs.devin.ai/api-reference/overview"},
		{id: "e2b-api-key", name: "E2B API key", kind: Secret, sev: High, kw: []string{"e2b_"},
			core: `e2b_[a-f0-9]{40}`, ex: "e2b_" + h(352, 40), src: "https://e2b.dev/docs/api-key"},
		{id: "daytona-api-key", name: "Daytona API key", kind: Secret, sev: High, kw: []string{"dtn_"},
			core: `dtn_[a-f0-9]{64}`, ex: "dtn_" + h(353, 64), src: "https://www.daytona.io/docs/api-keys/"},
		{id: "coderabbit-api-key", name: "CodeRabbit API key", kind: Secret, sev: High, kw: []string{"cr-"},
			core: `cr-[a-f0-9]{58}`, ex: "cr-" + h(354, 58), src: "https://docs.coderabbit.ai/guides/agent-chat"},
		{id: "runpod-api-key", name: "RunPod API key", kind: Secret, sev: High, kw: []string{"rpa_"},
			core: `rpa_[A-Z0-9]{40}[A-Za-z0-9]{6}`, ex: "rpa_" + up(355, 40) + b62(356, 6), src: "https://docs.runpod.io/get-started/api-keys"},
		{id: "cartesia-api-key", name: "Cartesia API key", kind: Secret, sev: High, kw: []string{"sk_car_"},
			core: `sk_car_[A-Za-z0-9_]{20,}`, check: func(s string) bool { return tokenish(s[7:]) }, ex: "sk_car_" + b62(357, 24),
			src: "https://docs.cartesia.ai/get-started/make-an-api-request"},
		{id: "minimax-api-key", name: "MiniMax API key", kind: Secret, sev: High, kw: []string{"MINIMAX-"},
			core: `MINIMAX-[A-Z0-9]{8}(?:-[A-Z0-9]{8}){3}`, ex: "MINIMAX-" + up(358, 8) + "-" + up(359, 8) + "-" + up(360, 8) + "-" + up(361, 8),
			src: "https://platform.minimax.io/docs/guides/quickstart"},
		{id: "zhipu-api-key", name: "Zhipu / Z.ai API key", kind: Secret, sev: High, kw: []string{"."},
			core: `[a-f0-9]{32}\.[A-Za-z0-9]{16}`, ctx: []string{"zhipu", "bigmodel", "glm", "zai_", "z_ai", "zai-", "zaiapi", "zaikey"},
			ex: h(362, 32) + "." + b62(363, 16), js: `var cfg={zhipuApiKey:"` + h(362, 32) + "." + b62(363, 16) + `"};`,
			src: "https://docs.bigmodel.cn/cn/guide/start/quick-start"},
		{id: "fal-api-key", name: "fal.ai API key", kind: Secret, sev: High, kw: []string{":"},
			core: uuidRe + `:[a-f0-9]{32}`, strict: true, ex: uuidOf(364) + ":" + h(365, 32), src: "https://fal.ai/docs/authentication/key-based"},
		{id: "deepl-api-key", name: "DeepL API key", kind: Secret, sev: High, kw: []string{"-"},
			match: deeplKey, ex: uuidOf(366) + ":fx", src: "https://developers.deepl.com/docs/getting-started/auth"},
		uuidKeyed("pinecone-api-key-legacy", "Pinecone API key (legacy UUID)", High, []string{"pinecone"}, "pineconeApiKey", "https://docs.pinecone.io/guides/projects/manage-api-keys", 367),
		uuidKeyed("exa-api-key", "Exa API key", High, []string{"exa_api", "exa-api", "exaapi", "exa_key", "exakey"}, "exaApiKey", "https://docs.exa.ai/reference/getting-started", 368),
		uuidKeyed("vapi-api-key", "Vapi API key", High, []string{"vapi"}, "vapiPrivateKey", "https://docs.vapi.ai/api-reference", 369),
		uuidKeyed("ai21-api-key", "AI21 Studio API key", High, []string{"ai21"}, "ai21ApiKey", "https://docs.ai21.com/reference/authentication", 370),
		uuidKeyed("volcengine-ark-api-key", "Volcengine Ark API key", High, []string{"ark_api", "arkapi", "ark-api", "volcengine", "volc_"}, "ARK_API_KEY", "https://www.volcengine.com/docs/82379/1399008", 371),
		{id: "huggingface-org-token", name: "Hugging Face organization token", kind: Secret, sev: High, kw: []string{"api_org_"},
			core: `api_org_[A-Za-z]{34}`, ex: "api_org_" + fake(372, 34, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
			src: "https://huggingface.co/docs/hub/security-tokens"},
		{id: "baseten-api-key", name: "Baseten API key", kind: Secret, sev: High, kw: []string{"b10_"},
			core: `b10_[A-Za-z0-9]{8}\.[A-Za-z0-9]{32}`, ex: "b10_" + b62(373, 8) + "." + b62(374, 32), src: "https://docs.baseten.co/observability/api-keys"},
		{id: "gamma-api-key", name: "Gamma API key", kind: Secret, sev: High, kw: []string{"sk-gamma-"},
			core: `sk-gamma-[A-Za-z0-9_\-]{32,64}`, ex: "sk-gamma-" + b62(375, 40), src: "https://developers.gamma.app/docs/getting-started"},
		{id: "ai71-api-key", name: "AI71 API key", kind: Secret, sev: High, kw: []string{"ai71-api-"},
			core: `ai71-api-` + uuidRe, ex: "ai71-api-" + uuidOf(376), src: "https://marketplace.ai71.ai/api/docs"},
		{id: "hackclub-ai-key", name: "Hack Club AI key", kind: Secret, sev: Medium, kw: []string{"sk-hc-v1-"},
			core: `sk-hc-v1-[a-f0-9]{64}`, ex: "sk-hc-v1-" + h(377, 64), src: "https://ai.hackclub.com/"},
		// ---- payments, finance, commerce ----
		{id: "checkout-secret-key", name: "Checkout.com secret key", kind: Secret, sev: Critical, kw: []string{"sk_"},
			core: `sk_(?:test_|sbox_)?` + uuidRe, ex: "sk_" + uuidOf(378), src: "https://www.checkout.com/docs/developer-resources/api/manage-api-keys"},
		{id: "paddle-api-key", name: "Paddle API key", kind: Secret, sev: Critical, kw: []string{"pdl_"},
			core: `pdl_(?:live|sdbx)_apikey_[a-z0-9]{26}_[A-Za-z0-9]{22}_[A-Za-z0-9]{3}`, ex: "pdl_live_apikey_" + low(379, 26) + "_" + b62(380, 22) + "_" + b62(381, 3),
			src: "https://developer.paddle.com/api-reference/about/api-keys", redact: [2]int{16, 4}},
		{id: "mercury-api-token", name: "Mercury API token", kind: Secret, sev: Critical, kw: []string{"mercury_"},
			core: `mercury_(?:production|sandbox)_[a-z]{3,6}_[A-Za-z0-9]{40,50}_yrucrem`, ex: "mercury_production_wma_" + b62(382, 45) + "_yrucrem",
			src: "https://docs.mercury.com/reference/getting-started-with-your-api", redact: [2]int{23, 4}},
		{id: "shippo-api-token", name: "Shippo API token", kind: Secret, sev: High, kw: []string{"shippo_"},
			core: `shippo_(?:live|test)_[a-f0-9]{40}`, ex: "shippo_live_" + h(383, 40), src: "https://docs.goshippo.com/docs/guides_general/authentication/"},
		{id: "woocommerce-consumer-secret", name: "WooCommerce consumer secret", kind: Secret, sev: Critical, kw: []string{"cs_"},
			core: `cs_[a-f0-9]{40}`, strict: true, ex: "cs_" + h(384, 40), src: "https://woocommerce.github.io/woocommerce-rest-api-docs/#authentication"},
		{id: "woocommerce-consumer-key", name: "WooCommerce consumer key", kind: Secret, sev: Medium, kw: []string{"ck_"},
			core: `ck_[a-f0-9]{40}`, strict: true, ex: "ck_" + h(385, 40), note: "The consumer key is half of the REST credential; look for the cs_ secret next to it.",
			src: "https://woocommerce.github.io/woocommerce-rest-api-docs/#authentication"},
		{id: "ebay-client-secret", name: "eBay client secret (Cert ID)", kind: Secret, sev: High, kw: []string{"PRD-", "SBX-"},
			core: `(?:PRD|SBX)-[a-f0-9]{8,12}(?:-[a-f0-9]{4}){3}-[a-f0-9]{4,12}`, ex: "PRD-" + h(386, 12) + "-" + h(387, 4) + "-" + h(388, 4) + "-" + h(389, 4) + "-" + h(390, 4),
			src: "https://developer.ebay.com/api-docs/static/creating-edp-account.html"},
		{id: "asaas-api-key", name: "Asaas API key", kind: Secret, sev: Critical, kw: []string{"$aact_"},
			core: `\$aact_(?:prod|hmlg)_[A-Za-z0-9_\-]{20,200}`, raw: true, ex: "$aact_prod_" + b64u(391, 60),
			src: "https://docs.asaas.com/docs/autenticacao"},
		{id: "xendit-secret-key", name: "Xendit secret key", kind: Secret, sev: Critical, kw: []string{"xnd_"},
			core: `xnd_(?:production|development)_[A-Za-z0-9]{40,80}`, ex: "xnd_production_" + b62(392, 60), src: "https://docs.xendit.co/apidocs/authentication"},
		{id: "mercadopago-access-token", name: "Mercado Pago access token", kind: Secret, sev: Critical, kw: []string{"APP_USR-", "TEST-"},
			core: `(?:APP_USR|TEST)-\d{6,20}-\d{6}-[a-f0-9]{32}-\d{3,12}`, ex: "APP_USR-" + fake(393, 16, "0123456789") + "-120125-" + h(394, 32) + "-" + fake(395, 9, "0123456789"),
			src: "https://www.mercadopago.com/developers/en/docs/your-integrations/credentials"},
		{id: "ramp-api-secret", name: "Ramp client secret or token", kind: Secret, sev: Critical, kw: []string{"ramp_"},
			core: `ramp_(?:sec_[A-Za-z0-9]{48}|(?:business|user)_tok_[A-Za-z0-9]{42})`, ex: "ramp_sec_" + b62(396, 48), src: "https://docs.ramp.com/developer-api/v1/authorization"},
		{id: "persona-api-key", name: "Persona API key", kind: Secret, sev: Critical, kw: []string{"persona_"},
			core: `persona_(?:production|sandbox)_[A-Za-z0-9_\-]{20,80}`, check: func(s string) bool { return tokenish(s[strings.Index(s[8:], "_")+9:]) },
			ex: "persona_production_" + b62(397, 36), src: "https://docs.withpersona.com/reference/authentication"},
		{id: "rainforest-pay-key", name: "Rainforest Pay API key", kind: Secret, sev: Critical, kw: []string{"apikey_"},
			core: `(?:sbx_)?apikey_[a-f0-9]{64}`, ex: "apikey_" + h(398, 64), src: "https://docs.rainforestpay.com/docs/authentication"},
		{id: "wepay-access-token", name: "WePay access token", kind: Secret, sev: Critical, kw: []string{"STAGE_", "PRODUCTION_"},
			core: `(?:STAGE|PRODUCTION)_[a-f0-9]{60,68}`, ex: "PRODUCTION_" + h(399, 64), src: "https://developer.wepay.com/docs/basic-integration/authentication"},
		{id: "heartland-api-key", name: "Heartland / Global Payments secret key", kind: Secret, sev: Critical, kw: []string{"skapi_"},
			core: `skapi_(?:cert|prod)_[A-Za-z0-9]{34,42}`, ex: "skapi_prod_" + b62(400, 38), src: "https://developer.heartlandpaymentsystems.com/documentation"},
		{id: "plaid-access-token", name: "Plaid access token", kind: Secret, sev: Critical, kw: []string{"access-"},
			core: `access-(?:sandbox|development|production)-` + uuidRe, ex: "access-production-" + uuidOf(401),
			src: "https://plaid.com/docs/api/tokens/", redact: [2]int{18, 4}},
		{id: "klaviyo-private-key", name: "Klaviyo private API key", kind: Secret, sev: High, kw: []string{"pk_"},
			core: `pk_[a-f0-9]{34}`, strict: true, ex: "pk_" + h(402, 34), src: "https://developers.klaviyo.com/en/docs/authenticate_"},
		{id: "robinhood-api-key", name: "Robinhood API key", kind: Secret, sev: Critical, kw: []string{"rh-api-"},
			core: `rh-api-` + uuidRe, ex: "rh-api-" + uuidOf(403), src: "https://docs.robinhood.com/crypto/trading/"},
		{id: "easypost-api-key", name: "EasyPost API key", kind: Secret, sev: High, kw: []string{"EZAK", "EZTK"},
			core: `EZ[AT]K[A-Za-z0-9]{54}`, ex: "EZAK" + b62(404, 54), src: "https://docs.easypost.com/docs/authentication"},
		{id: "onfido-api-token", name: "Onfido API token", kind: Secret, sev: Critical, kw: []string{"api_live", "api_sandbox"},
			core: `api_(?:live|sandbox)(?:_us|_ca)?\.[A-Za-z0-9_\-]{20,80}`, check: func(s string) bool { return tokenish(s[strings.Index(s, ".")+1:]) },
			ex: "api_live." + b64u(405, 43), src: "https://documentation.onfido.com/api/latest/#authentication"},
		{id: "polar-access-token", name: "Polar access token", kind: Secret, sev: High, kw: []string{"polar_"},
			core: `polar_(?:pat|at|oat|rt)_[A-Za-z0-9_\-]{20,100}`, check: func(s string) bool { return tokenish(s[strings.Index(s[6:], "_")+7:]) },
			ex: "polar_pat_" + b62(406, 43), src: "https://docs.polar.sh/api-reference/introduction"},
		{id: "tickettailor-api-key", name: "Ticket Tailor API key", kind: Secret, sev: High, kw: []string{"sk_"},
			core: `sk_\d{4}_\d{6}_[a-f0-9]{32}`, ex: "sk_6551_225099_" + h(407, 32), src: "https://developers.tickettailor.com/#authentication"},
		{id: "crossmint-api-key", name: "Crossmint API key", kind: Secret, sev: High, kw: []string{"_staging_", "_production_"},
			core: `[cs]k_(?:staging|production)_[A-Za-z0-9]{24,120}`, refine: crossmintRefine, ex: "sk_production_" + b62(408, 40),
			note: "Client-side (ck_) keys are meant for browsers; check their scopes.", src: "https://docs.crossmint.com/introduction/platform/api-keys"},
		{id: "fleetbase-api-key", name: "Fleetbase API key", kind: Secret, sev: High, kw: []string{"flb_"},
			core: `flb_(?:live|test)_[A-Za-z0-9]{20,64}`, ex: "flb_live_" + b62(409, 24), src: "https://docs.fleetbase.io/"},
		{id: "pubnub-secret-key", name: "PubNub secret key", kind: Secret, sev: High, kw: []string{"sec-c-"},
			core: `sec-c-[A-Za-z0-9]{40,60}`, ex: "sec-c-" + b62(410, 48), src: "https://www.pubnub.com/docs/general/basics/initialize-pubnub"},
		{id: "pubnub-key", name: "PubNub publish or subscribe key", kind: PublicByDesign, sev: Info, kw: []string{"pub-c-", "sub-c-"},
			core: `(?:pub|sub)-c-` + uuidRe, ex: "pub-c-" + uuidOf(411), note: "Publish and subscribe keys ship in client apps; check that Access Manager is on and the sec-c- key is not shipped.",
			src: "https://www.pubnub.com/docs/general/basics/initialize-pubnub"},
		// ---- dev tools, CI, registries ----
		{id: "rubygems-api-key", name: "RubyGems API key", kind: Secret, sev: Critical, kw: []string{"rubygems_"},
			core: `rubygems_[a-f0-9]{48}`, ex: "rubygems_" + h(412, 48), src: "https://guides.rubygems.org/api-key-scopes/"},
		{id: "packagist-token", name: "Private Packagist token", kind: Secret, sev: High, kw: []string{"packagist_"},
			core: `packagist_(?:ack|acs|uut|cut|ort|out)_[a-f0-9]{28,96}`, ex: "packagist_uut_" + h(413, 68),
			src: "https://packagist.com/docs/api/authentication"},
		{id: "clojars-token", name: "Clojars deploy token", kind: Secret, sev: High, kw: []string{"CLOJARS_"},
			core: `CLOJARS_[A-Za-z0-9]{60}`, ex: "CLOJARS_" + h(414, 60), src: "https://github.com/clojars/clojars-web/wiki/Deploy-Tokens"},
		{id: "openvsx-token", name: "Open VSX access token", kind: Secret, sev: High, kw: []string{"ovsx"},
			core: `ovsx(?:at|p)_` + uuidRe, ex: "ovsxat_" + uuidOf(415), src: "https://github.com/eclipse/openvsx/wiki/Publishing-Extensions"},
		{id: "readme-api-key", name: "ReadMe API key", kind: Secret, sev: High, kw: []string{"rdme_"},
			core: `rdme_[a-z0-9]{70}`, ex: "rdme_" + low(416, 70), src: "https://docs.readme.com/main/reference/intro-to-the-readme-api#authentication"},
		{id: "cloudsmith-api-key", name: "Cloudsmith API key", kind: Secret, sev: High, kw: []string{"csa_"},
			core: `csa_[a-f0-9]{30}[A-Za-z0-9]{6}`, ex: "csa_" + h(417, 30) + b62(418, 6), src: "https://help.cloudsmith.io/docs/api-key"},
		{id: "rootly-api-key", name: "Rootly API key", kind: Secret, sev: High, kw: []string{"rootly_"},
			core: `rootly_[a-f0-9]{64}`, ex: "rootly_" + h(419, 64), src: "https://docs.rootly.com/api-reference/overview"},
		{id: "circleci-token", name: "CircleCI personal or project token", kind: Secret, sev: Critical, kw: []string{"CCIPAT_", "CCIPRJ_"},
			core: `CCIP(?:AT|RJ)_[A-Za-z0-9]{22}_[a-f0-9]{40}`, ex: "CCIPAT_" + b62(420, 22) + "_" + h(421, 40),
			src: "https://circleci.com/docs/managing-api-tokens/"},
		{id: "buildkite-token", name: "Buildkite API token", kind: Secret, sev: High, kw: []string{"bkua_"},
			core: `bkua_[a-z0-9]{40}(?:[a-z0-9]{13})?`, ex: "bkua_" + low(422, 40), src: "https://buildkite.com/docs/apis/managing-api-tokens"},
		{id: "harness-token", name: "Harness personal or service account token", kind: Secret, sev: Critical, kw: []string{"pat.", "sat."},
			core: `[ps]at\.[A-Za-z0-9_\-]{22}\.[0-9a-f]{24}\.[A-Za-z0-9]{20}`, ex: "pat." + b64u(423, 22) + "." + h(424, 24) + "." + b62(425, 20),
			src: "https://developer.harness.io/docs/platform/automation/api/add-and-manage-api-keys/"},
		{id: "gitlab-runner-registration-token", name: "GitLab runner registration token", kind: Secret, sev: High, kw: []string{"GR1348941"},
			core: `GR1348941[A-Za-z0-9_\-]{20}`, ex: "GR1348941" + b64u(426, 20), src: "https://docs.gitlab.com/ee/security/tokens/#runner-registration-tokens-deprecated"},
		{id: "gitlab-session-cookie", name: "GitLab session cookie", kind: Secret, sev: High, kw: []string{"_gitlab_session="},
			core: `_gitlab_session=(?P<secret>[a-z0-9]{32})`, raw: true, ex: "_gitlab_session=" + low(427, 32), want: low(427, 32),
			src: "https://docs.gitlab.com/ee/user/profile/#cookies-used-for-sign-in", redact: [2]int{0, 4}},
		{id: "sourcegraph-cody-key", name: "Sourcegraph Cody gateway key", kind: Secret, sev: High, kw: []string{"slk_"},
			core: `slk_[a-f0-9]{64}`, ex: "slk_" + h(428, 64), src: "https://sourcegraph.com/docs/cody/core-concepts/cody-gateway"},
		{id: "kaggle-api-token", name: "Kaggle API token", kind: Secret, sev: High, kw: []string{"KGAT_"},
			core: `KGAT_[a-f0-9]{32}`, ex: "KGAT_" + h(429, 32), src: "https://www.kaggle.com/docs/api"},
		{id: "tolgee-api-key", name: "Tolgee API key or PAT", kind: Secret, sev: High, kw: []string{"tgpat_", "tgpak_"},
			core: `tgpa[tk]_[a-z0-9]{45,64}`, ex: "tgpat_" + low(430, 52), src: "https://docs.tolgee.io/platform/account_settings/api_keys_and_pat_tokens"},
		{id: "zuplo-api-key", name: "Zuplo API key", kind: Secret, sev: High, kw: []string{"zpka_"},
			core: `zpka_[a-z0-9]{32}_[a-f0-9]{8}`, ex: "zpka_" + low(431, 32) + "_" + h(432, 8), src: "https://zuplo.com/docs/articles/api-key-management"},
		{id: "warpstream-api-key", name: "WarpStream API key", kind: Secret, sev: High, kw: []string{"aks_"},
			core: `aks_[a-f0-9]{64}`, ex: "aks_" + h(433, 64), src: "https://docs.warpstream.com/warpstream/reference/api-reference"},
		{id: "voiceflow-api-key", name: "Voiceflow API key", kind: Secret, sev: High, kw: []string{"VF.DM."},
			core: `VF\.DM\.[a-f0-9]{24}\.[A-Za-z0-9]{16}`, ex: "VF.DM." + h(434, 24) + "." + b62(435, 16), src: "https://docs.voiceflow.com/reference/authentication"},
		{id: "unleash-api-token", name: "Unleash API token", kind: Secret, sev: High, kw: []string{"."},
			core: `(?:\*|\[\]|[a-z0-9_\-]{1,40}):(?:\*|[a-z0-9_\-]{1,40})\.[a-f0-9]{56,64}`, strict: true,
			ex: "default:production." + h(436, 56), src: "https://docs.getunleash.io/reference/api-tokens-and-client-keys"},
		{id: "unleash-personal-token", name: "Unleash personal access token", kind: Secret, sev: High, kw: []string{"user:"},
			core: `user:[a-f0-9]{56}`, strict: true, ex: "user:" + h(437, 56), src: "https://docs.getunleash.io/reference/api-tokens-and-client-keys#personal-access-tokens"},
		{id: "configcat-sdk-key", name: "ConfigCat SDK key", kind: Review, sev: Low, kw: []string{"configcat-sdk-1/"},
			core: `configcat-sdk-1/[A-Za-z0-9_\-]{22}/[A-Za-z0-9_\-]{22}`, ex: "configcat-sdk-1/" + b64u(438, 22) + "/" + b64u(439, 22),
			note: "SDK keys read the config of one environment; fine in client apps unless the config holds sensitive values.",
			src:  "https://configcat.com/docs/sdk-reference/overview/", redact: [2]int{16, 4}},
		{id: "devcycle-sdk-key", name: "DevCycle SDK key", kind: Secret, sev: High, kw: []string{"dvc_"},
			core: `dvc_(?:server|client|mobile)_[A-Za-z0-9_\-]{8,}`, check: func(s string) bool { return tokenish(s[strings.Index(s[4:], "_")+5:]) },
			refine: devcycleRefine, ex: "dvc_server_" + b62(440, 36), src: "https://docs.devcycle.com/sdk/#sdk-keys"},
		{id: "builderio-private-key", name: "Builder.io private key", kind: Secret, sev: High, kw: []string{"bpk-"},
			core: `bpk-[a-f0-9]{32}`, ex: "bpk-" + h(441, 32), src: "https://www.builder.io/c/docs/using-your-api-key"},
		{id: "frameio-token", name: "Frame.io developer token", kind: Secret, sev: High, kw: []string{"fio-u-"},
			core: `fio-u-[A-Za-z0-9_\-=]{64}`, ex: "fio-u-" + b64u(442, 64), src: "https://developer.frame.io/docs/getting-started/authentication"},
		{id: "guardsquare-api-key", name: "Guardsquare AppSweep API key", kind: Secret, sev: High, kw: []string{"gs_appsweep_"},
			core: `gs_appsweep_[A-Za-z0-9_\-]{24,48}`, ex: "gs_appsweep_" + b62(443, 32), src: "https://help.guardsquare.com/en/articles/124221"},
		{id: "hop-token", name: "Hop personal access token", kind: Secret, sev: High, kw: []string{"hop_pat_"},
			core: `hop_pat_[A-Za-z0-9_\-]{20,50}`, check: func(s string) bool { return tokenish(s[8:]) }, ex: "hop_pat_" + b62(444, 30), src: "https://docs.hop.io/reference/authentication"},
		{id: "inngest-signing-key", name: "Inngest signing key", kind: Secret, sev: High, kw: []string{"signkey-"},
			core: `signkey-[a-z0-9_\-]{1,20}-[a-f0-9]{64}`, ex: "signkey-prod-" + h(445, 64), src: "https://www.inngest.com/docs/platform/signing-keys"},
		{id: "nylas-api-key", name: "Nylas API key", kind: Secret, sev: High, kw: []string{"nyk_v0_"},
			core: `nyk_v0_[A-Za-z0-9_\-]{64}`, ex: "nyk_v0_" + b64u(446, 64), src: "https://developer.nylas.com/docs/v3/auth/"},
		{id: "saladcloud-api-key", name: "SaladCloud API key", kind: Secret, sev: High, kw: []string{"salad_cloud_"},
			core: `salad_cloud_(?:user|org)_[A-Za-z0-9]{20,235}`, ex: "salad_cloud_user_" + b62(447, 49), src: "https://docs.salad.com/reference/api-usage"},
		{id: "seam-api-key", name: "Seam API key", kind: Secret, sev: High, kw: []string{"seam_"},
			core: `seam_(?:test|live)[A-Za-z0-9]{1,8}_[1-9A-HJ-NP-Za-km-z]{20,}`, ex: "seam_live" + b62(448, 4) + "_" + fake(449, 28, aB58), src: "https://docs.seam.co/latest/core-concepts/authentication/api-keys"},
		{id: "serval-secret-key", name: "Serval secret key", kind: Secret, sev: High, kw: []string{"svl_secret_"},
			core: `svl_secret_(?:pk|wk|mk)_[A-Za-z0-9]{49}`, ex: "svl_secret_pk_" + b62(450, 49), src: "https://docs.serval.com/"},
		{id: "settlemint-token", name: "SettleMint access token", kind: Secret, sev: High, kw: []string{"sm_aat_", "sm_pat_", "sm_sat_"},
			core: `sm_(?:aat|pat|sat)_[A-Za-z0-9]{16}`, strict: true, check: func(s string) bool { return tokenish(s[7:]) }, ex: "sm_pat_" + b62(451, 16),
			src: "https://console.settlemint.com/documentation/platform-components/security-and-authentication/personal-access-tokens"},
		{id: "spectralops-token", name: "SpectralOps personal token", kind: Secret, sev: High, kw: []string{"spu-"},
			core: `spu-[a-f0-9]{32}`, ex: "spu-" + h(452, 32), src: "https://guides.spectralops.io/docs/how-to-get-your-dsn"},
		{id: "stackhawk-api-key", name: "StackHawk API key", kind: Secret, sev: High, kw: []string{"hawk."},
			core: `hawk\.[A-Za-z0-9_\-]{20}\.[A-Za-z0-9_\-]{20}`, ex: "hawk." + b62(453, 20) + "." + b62(454, 20), src: "https://docs.stackhawk.com/apidocs.html"},
		{id: "tinybird-token", name: "Tinybird token", kind: Review, sev: Medium, kw: []string{"p.eyJ1I"},
			core: `p\.eyJ1I[A-Za-z0-9_\-]{80,400}\.[A-Za-z0-9_\-]{43}`, ex: "p.eyJ1I" + b64u(455, 120) + "." + b64u(456, 43),
			note: "Tinybird read tokens can be shipped to browsers; admin and workspace tokens cannot. Check its scopes.", src: "https://www.tinybird.co/docs/concepts/auth-tokens"},
		{id: "trendmicro-api-key", name: "Trend Micro Cloud One API key", kind: Secret, sev: High, kw: []string{"tmc1"},
			core: `tmc1[A-Za-z0-9]{26,32}:[A-Za-z0-9]{60,70}`, ex: "tmc1" + b62(457, 27) + ":" + b62(458, 64), src: "https://cloudone.trendmicro.com/docs/identity-and-account-management/api-keys/"},
		{id: "trufflehog-enterprise-key", name: "TruffleHog Enterprise key or secret", kind: Secret, sev: High, kw: []string{"thog-"},
			core: `thog-(?:key-[a-f0-9]{16}|secret-[a-f0-9]{32})`, ex: "thog-secret-" + h(459, 32), src: ""},
		{id: "ubidots-token", name: "Ubidots token", kind: Secret, sev: High, kw: []string{"BBFF-", "BBUS-"},
			core: `BB(?:FF-[A-Za-z0-9]{30}|US-[A-Za-z0-9]{28,40})`, ex: "BBFF-" + b62(460, 30), src: "https://docs.ubidots.com/reference/authentication"},
		{id: "valtown-token", name: "Val Town API token", kind: Secret, sev: High, kw: []string{"vtwn_"},
			core: `vtwn_[A-Za-z0-9_\-]{20,48}`, check: func(s string) bool { return tokenish(s[5:]) }, ex: "vtwn_" + b62(461, 24), src: "https://docs.val.town/api/authentication/"},
		{id: "aikido-token", name: "Aikido CI or API token", kind: Secret, sev: High, kw: []string{"AIK_"},
			core: `AIK_(?:CI|SECRET|REST)_[A-Za-z0-9]{20,64}`, ex: "AIK_CI_" + b62(462, 40), src: "https://help.aikido.dev/"},
		{id: "axiom-token", name: "Axiom API or personal token", kind: Secret, sev: High, kw: []string{"xaat-", "xapt-"},
			core: `xa[ap]t-` + uuidRe, ex: "xaat-" + uuidOf(463), src: "https://axiom.co/docs/reference/tokens"},
		{id: "blockprotocol-api-key", name: "Block Protocol API key", kind: Secret, sev: Medium, kw: []string{"b10ck5."},
			core: `b10ck5\.[A-Za-z0-9]{32}\.[A-Za-z0-9]{36}`, ex: "b10ck5." + b62(464, 32) + "." + b62(465, 36), src: "https://blockprotocol.org/docs"},
		{id: "mergify-key", name: "Mergify application key", kind: Secret, sev: High, kw: []string{"mergify_application_key_"},
			core: `mergify_application_key_[A-Za-z0-9_\-]{40,200}`, ex: "mergify_application_key_" + b62(466, 48),
			src: "https://docs.mergify.com/api-usage/", redact: [2]int{24, 4}},
		{id: "thunderstore-token", name: "Thunderstore service account token", kind: Secret, sev: Medium, kw: []string{"tss_"},
			core: `tss_[A-Za-z0-9_\-]{20,80}`, check: func(s string) bool { return tokenish(s[4:]) }, ex: "tss_" + b62(467, 32), src: "https://thunderstore.io/api/docs/"},
		{id: "endorlabs-api-key", name: "Endor Labs API key", kind: Secret, sev: High, kw: []string{"endr+"},
			core: `endr\+[A-Za-z0-9\-]{16}`, raw: true, ex: "endr+" + b62(468, 16), src: "https://docs.endorlabs.com/rest-api/using-the-rest-api/authentication/"},
		{id: "arcjet-key", name: "Arcjet site key", kind: Secret, sev: Medium, kw: []string{"ajkey_"},
			core: `ajkey_[a-z0-9]{26}`, ex: "ajkey_" + low(469, 26), src: "https://docs.arcjet.com/get-started"},
		{id: "bannerbear-api-key", name: "Bannerbear API key", kind: Secret, sev: Medium, kw: []string{"bb_pr_", "bb_ma_"},
			core: `bb_(?:pr|ma)_[a-f0-9]{30}`, ex: "bb_pr_" + h(470, 30), src: "https://developers.bannerbear.com/#authentication"},
		{id: "calcom-api-key", name: "Cal.com API key", kind: Secret, sev: High, kw: []string{"cal_live_", "cal_test_"},
			core: `cal_(?:live|test)_[a-f0-9]{32}`, ex: "cal_live_" + h(471, 32), src: "https://cal.com/docs/api-reference/v2/introduction"},
		{id: "dryrun-api-key", name: "DryRun Security API key", kind: Secret, sev: Medium, kw: []string{"dryrunsec_"},
			core: `dryrunsec_[A-Za-z0-9]{32}`, ex: "dryrunsec_" + b62(472, 32), src: "https://docs.dryrun.security/"},
		{id: "intra42-secret", name: "42 Intra API secret", kind: Secret, sev: Medium, kw: []string{"s-s4t2"},
			core: `s-s4t2(?:ud|af)-[a-f0-9]{64}`, ex: "s-s4t2ud-" + h(473, 64), src: "https://api.intra.42.fr/apidoc/guides/getting_started"},
		{id: "iterative-studio-token", name: "Iterative Studio access token", kind: Secret, sev: Medium, kw: []string{"isat_"},
			core: `isat_` + uuidRe, ex: "isat_" + uuidOf(474), src: "https://dvc.org/doc/studio/user-guide/account-management"},
		{id: "pangea-token", name: "Pangea service token", kind: Secret, sev: High, kw: []string{"pts_"},
			core: `pts_[a-z0-9]{32}`, strict: true, check: func(s string) bool { return tokenish(s[4:]) }, ex: "pts_" + low(475, 32), src: "https://pangea.cloud/docs/admin-guide/projects/credentials"},
		{id: "wundergraph-cosmo-key", name: "WunderGraph Cosmo API key", kind: Secret, sev: High, kw: []string{"cosmo_"},
			core: `cosmo_[a-f0-9]{32}`, ex: "cosmo_" + h(476, 32), src: "https://cosmo-docs.wundergraph.com/studio/api-keys"},
		{id: "defined-api-key", name: "Defined.fi API key", kind: Secret, sev: Medium, kw: []string{"dnkey-"},
			core: `dnkey-[A-Z0-9]{26}-[A-Z0-9]{52}`, ex: "dnkey-" + up(477, 26) + "-" + up(478, 52), src: "https://docs.defined.fi/"},
		{id: "postman-access-token", name: "Postman access token (PMAT)", kind: Secret, sev: High, kw: []string{"PMAT-"},
			core: `PMAT-[A-Z0-9]{26}`, ex: "PMAT-01" + up(479, 24), src: "https://learning.postman.com/docs/developer/postman-api/authentication/"},
		{id: "clickup-api-token", name: "ClickUp personal API token", kind: Secret, sev: High, kw: []string{"pk_"},
			core: `pk_\d{6,10}_[A-Z0-9]{32}`, ex: "pk_204249739_" + up(480, 32), src: "https://clickup.com/api/developer-portal/authentication/"},
		{id: "convex-deploy-key", name: "Convex deploy key", kind: Secret, sev: Critical, kw: []string{"|ey"},
			core: `(?:prod|dev|preview):[a-z0-9\-]{3,64}\|ey[A-Za-z0-9_\-=]{40,}`, strict: true,
			ex: "prod:happy-otter-123|eyJ2MiI6Ij" + b64u(481, 80), src: "https://docs.convex.dev/production/hosting/#deploy-keys"},
		{id: "ghost-admin-api-key", name: "Ghost Admin API key", kind: Secret, sev: Critical, kw: []string{":"},
			core: `[a-f0-9]{24}:[a-f0-9]{64}`, strict: true, ex: h(482, 24) + ":" + h(483, 64), src: "https://ghost.org/docs/admin-api/#token-authentication", redact: [2]int{4, 4}},
		{id: "asana-pat", name: "Asana personal access token", kind: Secret, sev: Critical, kw: []string{"1/", "2/", "0/"},
			match: asanaPAT, ex: "2/" + fake(484, 16, "0123456789") + "/" + fake(485, 16, "0123456789") + ":" + h(486, 32),
			src: "https://developers.asana.com/docs/personal-access-token", redact: [2]int{2, 4}},
		{id: "sidekiq-enterprise-credentials", name: "Sidekiq Pro/Enterprise gem credentials", kind: Secret, sev: Medium,
			core: `[a-f0-9]{8}:[a-f0-9]{8}`, whole: true, ctx: []string{"contribsys", "sidekiq"}, ex: h(487, 8) + ":" + h(488, 8),
			js: `var e={BUNDLE_ENTERPRISE__CONTRIBSYS__COM:"` + h(487, 8) + ":" + h(488, 8) + `"};`, src: "https://github.com/sidekiq/sidekiq/wiki/Pro-Installation"},
		{id: "npm-legacy-token", name: "npm legacy auth token (UUID)", kind: Secret, sev: Critical, kw: []string{"-"},
			match: npmLegacy, ex: uuidOf(489), js: `var a="//registry.npmjs.org/:_authToken=` + uuidOf(489) + `";`,
			src: "https://docs.npmjs.com/about-access-tokens"},
		uuidKeyed("opsgenie-api-key", "Opsgenie API key", High, []string{"opsgenie", "genie_key", "geniekey"}, "opsgenieApiKey", "https://support.atlassian.com/opsgenie/docs/api-key-management/", 490),
		uuidKeyed("cypress-record-key", "Cypress record key", Medium, []string{"cypress"}, "CYPRESS_RECORD_KEY", "https://docs.cypress.io/cloud/account-management/projects#Record-key", 491),
		uuidKeyed("splunk-token", "Splunk HEC or auth token", High, []string{"splunk", "hec_token", "hectoken"}, "splunkHecToken", "https://docs.splunk.com/Documentation/Splunk/latest/Data/UsetheHTTPEventCollector", 492),
		uuidKeyed("nango-secret-key", "Nango secret key", High, []string{"nango"}, "NANGO_SECRET_KEY", "https://docs.nango.dev/reference/api/authentication", 493),
		uuidKeyed("railway-token", "Railway API token", High, []string{"railway"}, "RAILWAY_TOKEN", "https://docs.railway.com/guides/public-api", 494),
		uuidKeyed("upstash-api-key", "Upstash management API key", High, []string{"upstash"}, "UPSTASH_API_KEY", "https://upstash.com/docs/devops/developer-api/authentication", 495),
		uuidKeyed("squarespace-api-key", "Squarespace API key", High, []string{"squarespace"}, "squarespaceApiKey", "https://developers.squarespace.com/commerce-apis/authentication-and-permissions", 496),
		uuidKeyed("postmark-server-token", "Postmark server token", High, []string{"postmark"}, "POSTMARK_SERVER_TOKEN", "https://postmarkapp.com/developer/api/overview#authentication", 497),
		uuidKeyed("snyk-token", "Snyk API token", High, []string{"snyk"}, "SNYK_TOKEN", "https://docs.snyk.io/snyk-api/authentication-for-api", 498),
		uuidKeyed("saucelabs-access-key", "Sauce Labs access key", High, []string{"sauce"}, "SAUCE_ACCESS_KEY", "https://docs.saucelabs.com/basics/acct-team-mgmt/managing-user-info/", 499),
		uuidKeyed("scaleway-secret-key", "Scaleway secret key", Critical, []string{"scaleway", "scw_"}, "SCW_SECRET_KEY", "https://www.scaleway.com/en/docs/iam/how-to/create-api-keys/", 500),
		uuidKeyed("kucoin-api-secret", "KuCoin API key or secret", High, []string{"kucoin"}, "kucoinApiSecret", "https://www.kucoin.com/docs/basic-info/connection-method/authentication/creating-a-request", 501),
		uuidKeyed("hubspot-api-key-legacy", "HubSpot API key (legacy hapikey)", High, []string{"hubspot", "hapikey"}, "hubspotApiKey", "https://developers.hubspot.com/docs/api/migrate-an-api-key-integration-to-a-private-app", 502),
		uuidKeyed("vault-approle-secret-id", "HashiCorp Vault AppRole secret ID", High, []string{"vault", "approle"}, "VAULT_SECRET_ID", "https://developer.hashicorp.com/vault/docs/auth/approle", 503),
		{id: "auth0-client-secret", name: "Auth0 client secret", kind: Secret, sev: Critical,
			match: auth0Secret, ex: b64u(504, 64),
			js:  `var c=new auth0.AuthenticationClient({domain:"acme.us.auth0.com",clientId:"` + b62(505, 32) + `",clientSecret:"` + b64u(504, 64) + `"});`,
			src: "https://auth0.com/docs/get-started/applications/application-settings#basic-information", redact: [2]int{4, 4}},
		// ---- messaging, SaaS, social ----
		{id: "slack-session-token", name: "Slack session token (xoxc/xoxd)", kind: Secret, sev: Critical, kw: []string{"xoxc-", "xoxd-"},
			core: `(?:xoxc-\d{9,15}-\d{9,15}-\d{9,15}-[a-f0-9]{64}|xoxd-[A-Za-z0-9%/+]{60,}={0,2})`,
			ex:   "xoxc-" + fake(506, 11, "0123456789") + "-" + fake(507, 13, "0123456789") + "-" + fake(508, 13, "0123456789") + "-" + h(509, 64),
			note: "A browser session token: it acts as the logged-in user.", src: "https://api.slack.com/authentication/token-types"},
		{id: "slack-app-token", name: "Slack app-level token", kind: Secret, sev: High, kw: []string{"xapp-"},
			core: `xapp-\d-[A-Z0-9]{9,12}-\d{10,15}-[a-f0-9]{64}`, ex: "xapp-1-A0" + up(510, 9) + "-" + fake(511, 13, "0123456789") + "-" + h(512, 64),
			src: "https://api.slack.com/authentication/token-types#app-level"},
		{id: "mailersend-api-token", name: "MailerSend API token", kind: Secret, sev: High, kw: []string{"mlsn."},
			core: `mlsn\.[A-Za-z0-9]{30,100}`, ex: "mlsn." + h(513, 64), src: "https://developers.mailersend.com/general.html#authentication"},
		{id: "ntlm-authenticate-message", name: "NTLM authenticate message (NetNTLM response)", kind: Review, sev: Medium, kw: []string{"TlRMTVNTUAAD"}, lit: "TlRMTVNTUAAD",
			core: `TlRMTVNTUAADAAAA[A-Za-z0-9+/]{60,}={0,2}`, ex: "TlRMTVNTUAADAAAA" + fake(516, 120, aB62),
			note: "An NTLM type-3 message carries the user name, domain and NetNTLMv1/v2 response; the response can be cracked offline for the password or relayed. Captured traffic and logs should not keep it.",
			src:  "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/033d32cc-88f9-4483-9bf2-b273055038ce"},
		{id: "zoho-oauth-token", name: "Zoho OAuth access or refresh token", kind: Secret, sev: High, kw: []string{"1000.", "1001."},
			core: `100[01]\.[a-f0-9]{32}\.[a-f0-9]{32}`, ex: "1000." + h(514, 32) + "." + h(515, 32), src: "https://www.zoho.com/accounts/protocol/oauth/web-apps/access-token.html"},
		{id: "facebook-app-access-token", name: "Meta (Facebook) app access token", kind: Secret, sev: High, kw: []string{"|", "%7c"},
			core: `\d{15,16}(?:\||%7[Cc])[A-Za-z0-9_\-]{27,40}`, strict: true,
			check: func(s string) bool {
				i := strings.IndexAny(s, "|%")
				t := s[i+1:]
				if s[i] == '%' {
					t = s[i+3:]
				}
				return tokenish(t) && !emptyDigest(t)
			},
			ex: fake(516, 15, "0123456789") + "|" + h(517, 32), src: "https://developers.facebook.com/docs/facebook-login/guides/access-tokens/#apptokens", redact: [2]int{16, 4}},
		{id: "instagram-access-token", name: "Instagram access token", kind: Secret, sev: High, kw: []string{"IGQVJ", "IGAA"},
			core: `(?:IGQVJ[A-Za-z0-9_\-]{50,300}|IGAA[A-Za-z0-9_\-]{40,300})`, ex: "IGQVJ" + b64u(518, 150), src: "https://developers.facebook.com/docs/instagram-basic-display-api/overview#instagram-user-access-tokens"},
		{id: "vk-access-token", name: "VK access token", kind: Secret, sev: High, kw: []string{"vk1.a."},
			core: `vk1\.a\.[A-Za-z0-9_\-]{100,250}`, ex: "vk1.a." + b64u(519, 160), src: "https://dev.vk.com/en/api/access-token/getting-started"},
		{id: "pinterest-token", name: "Pinterest access token", kind: Secret, sev: High, kw: []string{"pina_", "pinr_", "pinc_"},
			core: `pin[arc]_[A-Za-z0-9_\-]{40,200}`, check: func(s string) bool { return tokenish(s[5:]) }, ex: "pina_" + up(520, 96),
			src: "https://developers.pinterest.com/docs/getting-started/authentication-and-scopes/"},
		{id: "lichess-token", name: "Lichess API token", kind: Secret, sev: Low, kw: []string{"lip_"},
			core: `lip_[A-Za-z0-9]{16,30}`, strict: true, check: func(s string) bool { return tokenish(s[4:]) }, ex: "lip_" + b62(521, 20),
			src: "https://lichess.org/api#section/Introduction/Authentication"},
		{id: "riot-api-key", name: "Riot Games API key", kind: Secret, sev: Medium, kw: []string{"RGAPI-"},
			core: `RGAPI-` + uuidRe, ex: "RGAPI-" + uuidOf(522), src: "https://developer.riotgames.com/docs/portal"},
		{id: "datastax-astra-token", name: "DataStax Astra token", kind: Secret, sev: Critical, kw: []string{"AstraCS:"},
			core: `AstraCS:[A-Za-z0-9]{20,}(?::[a-f0-9]{64})?`, ex: "AstraCS:" + fake(523, 24, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") + ":" + h(524, 64),
			src: "https://docs.datastax.com/en/astra-db-serverless/administration/manage-application-tokens.html", redact: [2]int{8, 4}},
		{id: "newrelic-admin-key", name: "New Relic admin, REST or query key", kind: Secret, sev: High, kw: []string{"NRAA-", "NRRA-", "NRIQ-"},
			core: `(?:NRAA-[a-f0-9]{27}|NRRA-[a-f0-9]{42}|NRIQ-[A-Za-z0-9_\-]{25,32})`, ex: "NRAA-" + h(525, 27),
			src: "https://docs.newrelic.com/docs/apis/intro-apis/new-relic-api-keys/"},
		{id: "newrelic-license-key", name: "New Relic license (ingest) key", kind: Secret, sev: Medium, kw: []string{"NRAL"},
			core: `(?:[a-f0-9]{32}|eu01xx[a-f0-9]{26})FFFFNRAL`, ex: h(526, 32) + "FFFFNRAL",
			src: "https://docs.newrelic.com/docs/apis/intro-apis/new-relic-api-keys/#license-key"},
		{id: "pixie-api-key", name: "Pixie (New Relic) API or deploy key", kind: Secret, sev: High, kw: []string{"px-api-", "px-dep-"},
			core: `px-(?:api|dep)-` + uuidRe, ex: "px-api-" + uuidOf(527), src: "https://docs.px.dev/reference/admin/api-keys/"},
		{id: "onesignal-api-key", name: "OneSignal REST API key", kind: Secret, sev: High, kw: []string{"os_v2_"},
			core: `os_v2_(?:app|org)_[a-z2-7]{103}`, ex: "os_v2_app_" + fake(528, 103, aB32L), src: "https://documentation.onesignal.com/docs/keys-and-ids"},
		{id: "onepassword-recovery-key", name: "1Password recovery code", kind: Secret, sev: Critical, kw: []string{"1PRK-"},
			core: `1PRK(?:-[A-Z0-9]{4}){13}`, ex: "1PRK" + func() string {
				s := ""
				for i := uint32(0); i < 13; i++ {
					s += "-" + up(529+i, 4)
				}
				return s
			}(), src: "https://support.1password.com/account-recovery/", redact: [2]int{5, 4}},
		{id: "nats-nkey-seed", name: "NATS nkey seed", kind: Secret, sev: Critical,
			core: `S[UAONCXP][A-Z2-7]{56}`, ex: natsExample(fake(546, 32, aB62)), sum: natsSeed, src: "https://docs.nats.io/running-a-nats-service/configuration/securing_nats/auth_intro/nkey_auth"},
		{id: "age-secret-key", name: "age secret key", kind: Secret, sev: Critical, kw: []string{"AGE-SECRET-KEY-"},
			core: `AGE-SECRET-KEY-(?:PQ-)?1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58,}`, ex: ageExample(fake(545, 32, aB62)), sum: ageSecretKey,
			src: "https://github.com/C2SP/C2SP/blob/main/age.md", redact: [2]int{16, 4}},
		{id: "gocardless-access-token", name: "GoCardless access token", kind: Secret, sev: Critical, kw: []string{"live_", "sandbox_"},
			core: `(?:live|sandbox)_[A-Za-z0-9_\-]{40}`, whole: true, ctx: []string{"gocardless"}, check: func(s string) bool { return tokenish(s[strings.Index(s, "_")+1:]) },
			ex: "live_" + b62(546, 40), js: `var cfg={gocardlessToken:"live_` + b62(546, 40) + `"};`,
			src: "https://developer.gocardless.com/getting-started/api/making-your-first-request/"},
		{id: "lob-api-key", name: "Lob API key", kind: Secret, sev: High, kw: []string{"live_", "test_"},
			core: `(?:live|test)_[a-f0-9]{35}`, whole: true, ctx: []string{"lob"}, ex: "live_" + h(547, 35), js: `var cfg={lobApiKey:"live_` + h(547, 35) + `"};`,
			src: "https://docs.lob.com/#tag/Authentication"},
		{id: "salesloft-api-key", name: "Salesloft API key", kind: Secret, sev: High, kw: []string{"ak_"},
			core: `ak_[a-f0-9]{64}`, whole: true, ctx: []string{"salesloft"}, ex: "ak_" + h(548, 64), js: `var cfg={salesloftApiKey:"ak_` + h(548, 64) + `"};`,
			src: "https://developers.salesloft.com/docs/platform/api-basics/api-key-authentication/"},
		uuidKeyed("wakatime-api-key-legacy", "WakaTime API key (legacy UUID)", Medium, []string{"wakatime", "waka_time"}, "WAKATIME_API_KEY", "https://wakatime.com/developers#authentication", 550),
		func() p3 {
			d := uuidKeyed("mongodb-atlas-private-key", "MongoDB Atlas API private key", Critical, []string{"mongodb", "atlas"}, "MONGODB_ATLAS_PRIVATE_KEY", "https://www.mongodb.com/docs/atlas/configure-api-access/", 551)
			d.ctx2 = []string{"private", "secret", "apikey", "api_key"}
			return d
		}(),
		{id: "vault-token-short", name: "HashiCorp Vault token (short form)", kind: Secret, sev: Critical, kw: []string{"hvs.", "hvb."},
			core: `hv[sb]\.[A-Za-z0-9_\-]{24,89}`, check: func(s string) bool { return tokenish(s[4:]) },
			ex: "hvs." + b62(552, 40), src: "https://developer.hashicorp.com/vault/docs/concepts/tokens#token-prefixes"},
		{id: "ory-token", name: "Ory API key or token", kind: Secret, sev: High, kw: []string{"ory_"},
			core: `ory_(?:pat|apikey|wak|at|rt|ac|st)_[A-Za-z0-9_\-]{24,64}`, check: func(s string) bool { return tokenish(s[strings.Index(s[4:], "_")+5:]) },
			ex: "ory_pat_" + b62(553, 32), src: "https://www.ory.sh/docs/concepts/personal-access-token"},
		{id: "triggerdev-key", name: "Trigger.dev secret key or PAT", kind: Secret, sev: High, kw: []string{"tr_dev_", "tr_prod_", "tr_stg_", "tr_pat_"},
			core: `tr_(?:dev|prod|stg|pat)_[A-Za-z0-9]{20}`, check: func(s string) bool { return tokenish(s[strings.Index(s[3:], "_")+4:]) },
			ex: "tr_prod_" + b62(554, 20), src: "https://trigger.dev/docs/apikeys"},
		{id: "photoroom-api-key", name: "Photoroom API key", kind: Secret, sev: High, kw: []string{"sk_pr_"},
			core: `(?:sandbox_)?sk_pr_[A-Za-z0-9]{1,64}_[a-f0-9]{40}`, ex: "sk_pr_default_" + h(555, 40), src: "https://docs.photoroom.com/getting-started/how-to-get-your-api-key"},
		{id: "scrapfly-api-key", name: "Scrapfly API key", kind: Secret, sev: High, kw: []string{"scp-live-", "scp-test-"},
			core: `scp-(?:live|test)-[a-z0-9]{32}`, ex: "scp-live-" + low(556, 32), src: "https://scrapfly.io/docs/project#api-keys"},
		{id: "akamai-edgegrid-token", name: "Akamai EdgeGrid client or access token", kind: Secret, sev: Medium, kw: []string{"akab-"},
			core: `akab-[a-z0-9]{16}-[a-z0-9]{16}`, check: func(s string) bool { return tokenish(s[5:]) }, ex: "akab-" + low(557, 16) + "-" + low(558, 16),
			note: "Half of an EdgeGrid credential: look for the client_secret next to it.", src: "https://techdocs.akamai.com/developer/docs/set-up-authentication-credentials"},
		{id: "teamwork-token", name: "Teamwork API token", kind: Secret, sev: High, kw: []string{"tkn.v1_"},
			core: `tkn\.v1_[A-Za-z0-9+/]{40,120}={0,2}`, raw: true, ex: "tkn.v1_" + b62(559, 71) + "=", src: "https://apidocs.teamwork.com/guides/teamwork/authentication"},
		{id: "authress-key", name: "Authress service client key", kind: Secret, sev: High, kw: []string{".acc"},
			core: `(?:sc|ext|scauth|authress)_[A-Za-z0-9]{5,30}\.[A-Za-z0-9]{4,6}\.acc[_\-][a-z0-9\-]{10,32}\.[A-Za-z0-9+/_=\-]{30,120}`,
			ex:   "sc_" + b62(560, 24) + "." + low(561, 4) + ".acc-" + low(562, 13) + "." + b64s(563, 64), src: "https://authress.io/knowledge-base/docs/authorization/service-clients"},
		{id: "tink-keyset", name: "Tink cleartext keyset", kind: Secret, sev: Critical, kw: []string{"primaryKeyId"},
			match: tinkKeyset, ex: b64s(564, 44),
			js:  `var a='{"primaryKeyId":1749222394,"key":[{"keyData":{"typeUrl":"type.googleapis.com/google.crypto.tink.AesGcmKey","value":"` + b64s(564, 44) + `","keyMaterialType":"SYMMETRIC"},"status":"ENABLED","keyId":1749222394,"outputPrefixType":"TINK"}]}';`,
			src: "https://developers.google.com/tink/design/keysets", redact: [2]int{0, 4}},
		{id: "wakatime-api-key", name: "WakaTime API key", kind: Secret, sev: Medium, kw: []string{"waka_"},
			core: `waka_` + uuidRe, ex: "waka_" + uuidOf(549), src: "https://wakatime.com/developers#authentication"},
	}
}

func b64s(seed uint32, n int) string { return fake(seed, n, aB64S) }

var (
	acctKeyRe  = regexp.MustCompile(`AccountKey=(?P<secret>[A-Za-z0-9+/]{86}==)`)
	fullConnRe = regexp.MustCompile(`DefaultEndpointsProtocol=https?;AccountName=[a-z0-9]{3,24};AccountKey=$`)
)

// azureAccountKey reports AccountKey= values outside a full connection
// string (those are reported by azure-storage-connection-string).
func azureAccountKey(in Input) []Span {
	var out []Span
	for _, sp := range regexSpans(acctKeyRe, in.Value) {
		lo := sp.Start - 96
		if lo < 0 {
			lo = 0
		}
		if fullConnRe.MatchString(in.Value[lo:sp.Start]) {
			continue
		}
		// A Cosmos DB connection string (AccountEndpoint=https://x.documents.azure.com)
		// is azure-cosmosdb-key's, not a storage key.
		if lo := max(0, sp.Start-300); strings.Contains(strings.ToLower(in.Value[lo:sp.Start]), ".documents.azure.") {
			continue
		}
		out = append(out, sp)
	}
	return out
}

var dockerAuthRe = regexp.MustCompile(`"auth"\s*:\s*"(?P<secret>[A-Za-z0-9+/]{12,}={0,2})"`)

// dockerAuths: "auth" entries of a Docker config.json "auths" block whose
// value decodes to user:password.
func dockerAuths(in Input) []Span {
	if !strings.Contains(in.Value, `"auths"`) {
		return nil
	}
	var out []Span
	for _, sp := range regexSpans(dockerAuthRe, in.Value) {
		b, err := base64.StdEncoding.DecodeString(sp.Secret)
		if err != nil {
			continue
		}
		s := string(b)
		i := strings.IndexByte(s, ':')
		if i <= 0 || i == len(s)-1 {
			continue
		}
		ok := true
		for _, c := range s {
			if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
				ok = false
				break
			}
		}
		if ok {
			// report the password: base64 is only its transport
			out = append(out, Span{Start: sp.Start, End: sp.End, Secret: s[i+1:], Extra: map[string]string{"user": s[:i], "encoded": sp.Secret}})
		}
	}
	return out
}

var (
	k8sFlagRe  = regexp.MustCompile(`(?:--(?:discovery-)?token[= ]+|token:\s*["']?)(?P<secret>[a-z0-9]{6}\.[a-z0-9]{16})(?:$|[^a-z0-9.])`)
	k8sWholeRe = regexp.MustCompile(`^\s*(?P<secret>[a-z0-9]{6}\.[a-z0-9]{16})\s*$`)
)

func k8sBootstrap(in Input) []Span {
	var spans []Span
	if ctxHas(in, []string{"token", "bootstrap", "kubeadm", "kube"}, nil) {
		spans = regexSpans(k8sWholeRe, in.Value)
	}
	if len(spans) == 0 && strings.Contains(in.Lower(), "token") {
		spans = regexSpans(k8sFlagRe, in.Value)
	}
	out := spans[:0]
	for _, sp := range spans {
		if tokenish(strings.Replace(sp.Secret, ".", "", 1)) {
			out = append(out, sp)
		}
	}
	return out
}

var (
	deeplFreeRe = boundary(uuidRe + `:fx`)
	deeplProRe  = regexp.MustCompile(`^\s*(?P<secret>` + uuidRe + `)\s*$`)
)

func deeplKey(in Input) []Span {
	if strings.Contains(in.Value, ":fx") {
		if sp := regexSpans(deeplFreeRe, in.Value); len(sp) > 0 {
			return sp
		}
	}
	if ctxHas(in, []string{"deepl"}, keyWords) {
		return regexSpans(deeplProRe, in.Value)
	}
	return nil
}

var (
	asanaRe       = boundary(`(?:1/\d{14,16}|2/\d{14,16}/\d{14,16}):[a-f0-9]{32}`)
	asanaLegacyRe = regexp.MustCompile(`^\s*(?P<secret>0/[a-f0-9]{32})\s*$`)
)

func asanaPAT(in Input) []Span {
	if sp := regexSpans(asanaRe, in.Value); len(sp) > 0 {
		return sp
	}
	if strings.HasPrefix(strings.TrimSpace(in.Value), "0/") && ctxHas(in, []string{"asana"}, nil) {
		return regexSpans(asanaLegacyRe, in.Value)
	}
	return nil
}

var npmAuthRe = regexp.MustCompile(`_authToken\s*=\s*["']?(?P<secret>` + uuidRe + `)`)

func npmLegacy(in Input) []Span {
	if strings.Contains(in.Value, "_authToken") {
		return regexSpans(npmAuthRe, in.Value)
	}
	if ctxHas(in, []string{"npm_token", "npmtoken", "_authtoken", "npm_auth"}, nil) || ctxHas(in, []string{"npm"}, keyWords) {
		return regexSpans(deeplProRe, in.Value)
	}
	return nil
}

var auth0SecretRe = regexp.MustCompile(`^\s*(?P<secret>[A-Za-z0-9_\-]{64})\s*$`)

// auth0Secret: a 64-character client secret named for Auth0, or a client
// secret passed next to an *.auth0.com domain.
func auth0Secret(in Input) []Span {
	c := in.context()
	if !strings.Contains(c, "secret") {
		return nil
	}
	ok := strings.Contains(c, "auth0")
	if !ok && strings.Contains(c, "client") {
		for _, s := range in.Siblings {
			if strings.Contains(s, ".auth0.com") {
				ok = true
				break
			}
		}
	}
	if !ok {
		return nil
	}
	var out []Span
	for _, sp := range regexSpans(auth0SecretRe, in.Value) {
		if tokenish(sp.Secret) {
			out = append(out, sp)
		}
	}
	return out
}

var (
	tinkPrimaryRe = regexp.MustCompile(`"primaryKeyId"\s*:\s*\d+`)
	tinkValueRe   = regexp.MustCompile(`"typeUrl"\s*:\s*"type\.googleapis\.com/google\.crypto\.tink\.([A-Za-z0-9]+)"\s*,\s*"value"\s*:\s*"(?P<secret>[A-Za-z0-9+/]{16,}={0,2})"`)
)

// tinkKeyset: key material of a cleartext Tink keyset (public keys are
// skipped).
func tinkKeyset(in Input) []Span {
	if !tinkPrimaryRe.MatchString(in.Value) {
		return nil
	}
	var out []Span
	for _, m := range tinkValueRe.FindAllStringSubmatchIndex(in.Value, -1) {
		if strings.Contains(in.Value[m[2]:m[3]], "PublicKey") {
			continue
		}
		out = append(out, Span{Start: m[4], End: m[5], Secret: in.Value[m[4]:m[5]]})
	}
	return out
}

func crossmintRefine(_ Input, sp Span) (Kind, Severity, string) {
	if strings.HasPrefix(sp.Secret, "ck_") {
		return PublicByDesign, Info, ""
	}
	return Secret, High, ""
}

func devcycleRefine(_ Input, sp Span) (Kind, Severity, string) {
	if strings.HasPrefix(sp.Secret, "dvc_server_") {
		return Secret, High, ""
	}
	return PublicByDesign, Info, "Client and mobile SDK keys are meant for client apps."
}

// camelWords: the capitalised words of a token body (getFirmwareVersion).
var camelWords = regexp.MustCompile(`[A-Z][a-z]{3,}`)

// tokenBody: a prefixed token whose body is random, not an identifier
// (fw_getFirmwareVersionInfo1) or words (oak_tree_leaf_texture_map).
func tokenBody(s string) bool {
	if !tokenish(s) {
		return false
	}
	words := 0
	for _, w := range camelWords.FindAllString(s, -1) {
		if englishScore(strings.ToLower(w)) > -3.2 {
			words++
		}
	}
	return words < 2
}
