package detect

import (
	"regexp"
	"strings"
)

// Provider keys: BI, security-graph and CMS credentials, SaaS API keys of
// CRMs, SMS gateways, scrapers and productivity tools, Webex access
// tokens and Google application-default credentials. Most of these keys
// have no shape of their own: they are only reported under a key, path or
// call that names the provider, as the whole value. Formats come from
// each provider's documentation (Source).

func init() {
	for _, g := range c1Dets() {
		d := g.p.build()
		if len(g.p.ctx) > 0 && g.p.match == nil {
			d.Keywords = append(append([]string(nil), g.p.ctx...), g.p.kw...)
			d.CtxKeywords = true
		}
		if g.ctxKW != nil {
			d.Keywords, d.CtxKeywords = g.ctxKW, true
		}
		if g.pair != nil {
			d.Pair = g.pair
		}
		if m := d.Match; len(g.p.ctx) > 0 && g.p.match == nil && m != nil {
			// a claim of a JWT decoded under the provider's key (jti, sub)
			// is not the provider's key
			d.Match = func(in Input) []Span {
				if c1Claims[strings.ToLower(in.Key)] {
					return nil
				}
				return m(in)
			}
		}
		d.Examples = append(d.Examples, g.more...)
		Register(d)
	}
}

var c1Claims = map[string]bool{"jti": true, "sub": true, "iss": true, "aud": true, "kid": true, "sid": true, "azp": true, "nonce": true, "oid": true, "tid": true, "uid": true, "client_id": true, "appid": true, "at_hash": true}

type c1Det struct {
	p     p3
	ctxKW []string
	pair  func(src []byte, at int, secret string) string
	more  []Example
}

// c1 fills the defaults of a provider key with no shape of its own: a
// secret, the whole value under a key that names the provider and says
// key/token/secret, a generated-looking body, and a placeholder that must
// not match.
func c1(p p3) c1Det {
	if p.kind == "" {
		p.kind = Secret
	}
	if p.sev == "" {
		p.sev = High
	}
	if len(p.ctx) > 0 && p.match == nil {
		p.whole = true
		if p.ctx2 == nil {
			p.ctx2 = keyWords
		}
		if p.check == nil {
			p.check = tokenish
		}
		if p.not == nil {
			k := exampleKey(p.ctx, p.ctx2)
			if jsIdent(k) {
				p.not = []string{`var ` + k + `="your_api_key_here";`, `var ` + k + `="` + strings.Repeat("x", len(p.ex)) + `";`}
			} else {
				p.not = []string{`var o={"` + k + `":"your_api_key_here"};`}
			}
		}
	}
	return c1Det{p: p}
}

func (g c1Det) with(pair func([]byte, int, string) string) c1Det { g.pair = pair; return g }

const (
	c1JWT = `eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}`
	// an opaque bearer: a JWT, or a token with no dots
	c1Opaque = c1JWT + `|[A-Za-z0-9][A-Za-z0-9_\-]{18,254}[A-Za-z0-9]`
	c1Email  = `\b([A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24})\b`
)

func c1JWTOf(seed uint32) string {
	return makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"`+fake(seed, 12, aLow)+`","jti":"`+uuidOf(seed+1)+`","iat":1730000000}`)
}

var (
	c1TableauRe  = regexp.MustCompile(`(?:^|[^A-Za-z0-9+/])(?P<secret>[A-Za-z0-9+/]{14,24}==:[A-Za-z0-9_\-]{20,64})(?:$|[^A-Za-z0-9_\-])`)
	c1TableauCtx = []string{"tableau", "personalaccesstoken", "personal_access_token", "pat_secret", "patsecret", "pat-secret", "token_secret", "tokensecret"}
	c1WebexRe    = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(?P<secret>[A-Za-z0-9]{64}_[A-Z0-9]{4}_` + uuidRe + `)(?:$|[^A-Za-z0-9_\-])`)
	c1ADCType    = regexp.MustCompile(`\\?"type\\?"\s*:\s*\\?"authorized_user\\?"`)
	c1ADCRefresh = regexp.MustCompile(`\\?"refresh_token\\?"\s*:\s*\\?"(?P<secret>[A-Za-z0-9._/\-]{20,512})`)
	c1ADCClient  = regexp.MustCompile(`\\?"client_id\\?"\s*:\s*\\?"([0-9]{6,30}-[a-z0-9]{10,64}\.apps\.googleusercontent\.com)`)
	c1EntraRT    = `[01]\.A[A-Za-z0-9_\-]{6,}[A-Za-z0-9_\-.]{300,}`
)

// c1Tableau: a Tableau personal access token secret (base64 part, "==:",
// random part) where the key, call or text names Tableau or a PAT.
func c1Tableau(in Input) []Span {
	if !strings.Contains(in.Value, "==:") {
		return nil
	}
	if !ctxHas(in, c1TableauCtx, nil) {
		lv := strings.ToLower(in.Value)
		if !containsAnyWord(lv, c1TableauCtx) {
			return nil
		}
	}
	var out []Span
	for _, sp := range regexSpans(c1TableauRe, in.Value) {
		if i := strings.Index(sp.Secret, "==:"); i > 0 && tokenish(sp.Secret[i+3:]) {
			out = append(out, sp)
		}
	}
	return out
}

// c1Webex: a Webex access token (user, bot or integration): 64 base62
// characters, the cluster code and the organization ID.
func c1Webex(in Input) []Span {
	var out []Span
	for _, sp := range regexSpans(c1WebexRe, in.Value) {
		if tokenish(sp.Secret[:64]) {
			out = append(out, sp)
		}
	}
	return out
}

// c1ADC: the refresh token of a gcloud application-default credentials
// file (type authorized_user), reported with its OAuth client ID.
func c1ADC(in Input) []Span {
	if !strings.Contains(in.Value, "authorized_user") || !c1ADCType.MatchString(in.Value) {
		return nil
	}
	var out []Span
	idx := c1ADCRefresh.SubexpIndex("secret")
	for _, m := range c1ADCRefresh.FindAllStringSubmatchIndex(in.Value, -1) {
		v := in.Value[m[2*idx]:m[2*idx+1]]
		if Entropy(v) < 3.5 {
			continue
		}
		sp := Span{Start: m[2*idx], End: m[2*idx+1], Secret: v, Extra: map[string]string{}}
		if c := c1ADCClient.FindStringSubmatch(in.Value); c != nil {
			sp.Extra["client_id"] = c[1]
		}
		out = append(out, sp)
	}
	return out
}

func c1Dets() []c1Det {
	nearRe := func(kws []string, body string) func([]byte, int, string) string {
		return pairParts(pspec{re: near(kws, body)})
	}
	host := func(domain string, skip ...string) func([]byte, int, string) string {
		return pairParts(pspec{re: hostLabel(domain), skip: append([]string{"www", "api", "docs", "app", "help", "support"}, skip...)})
	}
	b62 := func(seed uint32, n int) string { return fake(seed, n, aB62) }
	hexRand := func(s string) bool { return Entropy(s) >= 3.0 }

	tabSecret := fake(9100, 22, aB64S) + "==:" + b62(9101, 32)
	wizSecret, wizID := b62(9102, 64), fake(9103, 53, aLow)
	webexTok := b62(9104, 64) + "_" + fake(9105, 4, aUp) + "_" + uuidOf(9106)
	adcRT := "1//0" + fake(9107, 99, aB64U)
	adcClient := "7640" + fake(9108, 8, "0123456789") + "-" + fake(9109, 32, aLow) + ".apps.googleusercontent.com"
	adcJSON := `{"client_id":"` + adcClient + `","client_secret":"d-` + fake(9110, 22, aB64U) + `","refresh_token":"` + adcRT + `","type":"authorized_user"}`
	entraRT := "0.A" + fake(9111, 6, aB64U) + fake(9112, 380, aB64U) + "." + fake(9113, 60, aB64U)
	loopsKey := "loops_ak_" + b62(9114, 48) + "_" + b62(9115, 6)

	out := []c1Det{
		// ---- keys with a shape of their own ----
		{p: p3{id: "tableau-pat-secret", name: "Tableau personal access token secret", kind: Secret, sev: High,
			kw: []string{"==:"}, match: c1Tableau, redact: [2]int{4, 4},
			ex: tabSecret, js: `server.auth.sign_in(TSC.PersonalAccessTokenAuth("ci-export","` + tabSecret + `",site_id="acme"))`,
			not: []string{
				`var tableau_token_secret="` + strings.Repeat("A", 22) + `==:` + strings.Repeat("b", 32) + `";`,
				`var a="` + tabSecret + `";`,
			},
			note: "With the token name and server URL: signs in to Tableau Server or Cloud as its user, with the dashboards, extracts and data-source credentials that user can reach.",
			src:  "https://help.tableau.com/current/api/rest_api/en-us/REST/rest_api_concepts_auth.htm"},
			pair: nearRe([]string{"personalAccessTokenName", "token_name", "tokenname", "pat_name", "PersonalAccessTokenAuth("}, `["'\s:=(]+["']?([A-Za-z0-9_.\- ]{1,64})["']`)},
		c1(p3{id: "wiz-client-secret", name: "Wiz service account client secret", sev: Critical,
			ctx: []string{"wiz_", "wiz-", "wizclient", "wiz.io", "wizsecret"}, ctx2: []string{"secret"}, core: `[A-Za-z0-9]{64}`,
			ex: wizSecret, js: `var env={WIZ_CLIENT_ID:"` + wizID + `",WIZ_CLIENT_SECRET:"` + wizSecret + `"};`,
			note: "With the client ID: the Wiz GraphQL API with the service account's scopes, typically the full cloud inventory, issues and attack paths of the tenant.",
			src:  "https://www.wiz.io/integrations"}).
			with(nearRe([]string{"wiz_client_id", "wizclientid", "wiz-client-id", "client_id", "clientid"}, `\b([a-z0-9]{53})\b`)),

		// ---- SaaS keys under a provider name ----
		c1(p3{id: "aha-api-key", name: "Aha! API key", ctx: []string{"aha_", "aha-", "ahaio", "aha.io"}, core: `[A-Za-z0-9]{32,64}`,
			ex: fake(9120, 64, aHex), note: "Reads and edits the account's roadmaps, features, ideas and users as the key's owner.",
			src: "https://www.aha.io/api"}).with(host("aha.io", "secure", "big", "www")),
		c1(p3{id: "apifonica-api-token", name: "Apifonica account token", ctx: []string{"apifonica"}, core: uuidRe + `|[A-Za-z0-9]{20,64}`,
			ex: uuidOf(9121), check: hexRand, note: "With the account SID: sends SMS and places calls billed to the account and reads message history.",
			src: "https://www.apifonica.com/en/docs/"}),
		c1(p3{id: "bombbomb-api-key", name: "BombBomb API key", ctx: []string{"bombbomb"}, core: uuidRe + `|[A-Za-z0-9]{20,64}`,
			ex: uuidOf(9122), check: hexRand, note: "Sends video emails as the account and reads its contacts and lists.",
			src: "https://developer.bombbomb.com/"}),
		c1(p3{id: "borgbase-api-token", name: "BorgBase API token", ctx: []string{"borgbase"}, core: c1Opaque,
			ex: c1JWTOf(9123), note: "Manages the account's backup repositories and SSH keys (full-access tokens can delete repositories or add a key that reads the backups).",
			src: "https://docs.borgbase.com/api/"}),
		c1(p3{id: "bulksms-token-secret", name: "BulkSMS API token secret", ctx: []string{"bulksms"}, ctx2: []string{"secret", "token", "pass"},
			core: `[A-Za-z0-9_\-]{20,64}`, ex: b62(9124, 32),
			note: "With the token ID: sends SMS as the account (spends its credit) and reads sent and received messages.",
			src:  "https://www.bulksms.com/developer/json/v1/"}).
			with(nearRe([]string{"bulksms_token_id", "bulksmstokenid", "token_id", "tokenid", "bulksms_user", "bulksms_username", "username"}, `["'\s:=]+["']?([A-Za-z0-9_\-@.]{3,64})["']?`)),
		c1(p3{id: "cashboard-api-key", name: "Cashboard API key", ctx: []string{"cashboard"}, core: `[A-Za-z0-9]{12,64}`,
			ex: b62(9125, 20), note: "Reads and edits the account's projects, time entries, estimates and invoices.",
			src: "https://cashboardapp.com/"}),
		c1(p3{id: "checkvist-remote-key", name: "Checkvist remote API key", ctx: []string{"checkvist"}, core: `[A-Za-z0-9]{10,64}`,
			ex: b62(9126, 24), note: "With the user's login: signs in to the API as the user and reads or edits every checklist they own.",
			src: "https://checkvist.com/auth/api"}).
			with(pairParts(pspec{re: near([]string{"checkvist_user", "checkvist_login", "checkvist_email", "username", "login", "email"}, c1Email)})),
		c1(p3{id: "cloudconvert-api-key", name: "CloudConvert API key", ctx: []string{"cloudconvert"}, core: c1Opaque,
			ex: c1JWTOf(9127), note: "Starts conversion jobs billed to the account and, with the task scopes, reads the files of past jobs.",
			src: "https://cloudconvert.com/api/v2"}),
		c1(p3{id: "coda-api-token", name: "Coda API token", ctx: []string{"coda_", "coda-", "codaio", "coda.io", "codaapi"}, core: uuidRe,
			ex: uuidOf(9128), check: hexRand, note: "Reads and writes the docs, tables and rows its user can open (unless restricted to read-only or one doc).",
			src: "https://coda.io/developers/apis/v1"}),
		c1(p3{id: "d7-networks-api-token", name: "D7 Networks API token", ctx: []string{"d7network", "d7_api", "d7api", "d7-api", "d7sms", "d7_sms", "d7_token"},
			core: c1Opaque, ex: c1JWTOf(9129), note: "Sends SMS, WhatsApp and verification messages billed to the account.",
			src: "https://d7networks.com/docs/"}),
		c1(p3{id: "databox-push-token", name: "Databox push token", ctx: []string{"databox"}, core: `[A-Za-z0-9]{20,64}`,
			ex: fake(9130, 32, aLow), note: "Pushes metric values into the account's data source, so dashboards and alerts show what the sender wants.",
			src: "https://developers.databox.com/"}),
		c1(p3{id: "debounce-api-key", name: "DeBounce API key", ctx: []string{"debounce_api", "debounceapi", "debounce-api", "debounce.io", "debounce_io", "debounceio"},
			core: `[A-Za-z0-9]{10,40}`, ex: b62(9131, 13), note: "Runs email validations billed to the account's credits and reads its bulk lists.",
			src: "https://developers.debounce.io/"}),
		c1(p3{id: "delighted-api-key", name: "Delighted API key", ctx: []string{"delighted"}, core: `[A-Za-z0-9]{32}`,
			ex: b62(9132, 32), note: "Reads survey responses and people (customer PII) and sends surveys as the account.",
			src: "https://app.delighted.com/docs/api"}),
		c1(p3{id: "ditto-api-key", name: "Ditto (dittowords) API key", ctx: []string{"dittowords", "dittoword", "api.dittowords.com"}, core: c1Opaque,
			ex: b62(9134, 40), note: "Reads and edits the workspace's product copy (text items, components, variants).",
			src: "https://developer.dittowords.com/api-reference/authentication"}),
		c1(p3{id: "documo-api-key", name: "Documo (mFax) API key", ctx: []string{"documo", "mfax"}, core: `[A-Za-z0-9+/=._\-]{20,256}`,
			ex: c1JWTOf(9135), note: "Sends and reads faxes of the account (fax content is often medical or legal documents).",
			src: "https://docs.documo.com/"}),
		c1(p3{id: "dotdigital-api-password", name: "Dotdigital API user password", sev: High,
			ctx: []string{"dotdigital", "dotmailer", "apiconnector"}, ctx2: []string{"pass", "pwd", "secret"}, core: `[^\s"'\x60]{8,64}`,
			ex: b62(9136, 16) + "#1", note: "With the API user (apiuser-…@apiconnector.com): the account's contacts, address books, campaigns and sending as the brand.",
			src: "https://developer.dotdigital.com/docs/getting-started-with-the-api"}).
			with(pairParts(pspec{re: regexp.MustCompile(`\b(apiuser-[a-z0-9]{8,16}@apiconnector\.com)\b`)})),
		c1(p3{id: "eagle-eye-networks-api-key", name: "Eagle Eye Networks API key", ctx: []string{"eagleeye", "eagle_eye", "eagle-eye", "een_api", "eenapi"},
			core: `[A-Za-z0-9_\-]{20,128}`, ex: b62(9137, 40), note: "With the account's credentials or token: live and recorded video of the account's cameras.",
			src: "https://developer.eagleeyenetworks.com/"}),
		c1(p3{id: "8x8-api-key", name: "8x8 API key", ctx: []string{"8x8", "eightxeight"}, core: `[A-Za-z0-9_\-]{20,128}`,
			ex: b62(9138, 43), note: "Sends SMS and chat-app messages and places calls as the account, and reads its message logs.",
			src: "https://developer.8x8.com/"}),
		c1(p3{id: "enigma-api-key", name: "Enigma API key", ctx: []string{"enigma_api", "enigmaapi", "enigma-api", "api.enigma.com", "enigma_key"},
			core: `[A-Za-z0-9]{20,64}`, ex: b62(9139, 40), note: "Runs business-data lookups billed to the account.",
			src: "https://documentation.enigma.com/"}),
		c1(p3{id: "fetchrss-api-key", name: "FetchRSS API key", ctx: []string{"fetchrss"}, core: `[A-Za-z0-9.]{20,64}`,
			ex: b62(9140, 32) + "." + b62(9141, 8), note: "Lists, creates and deletes the account's feeds.",
			src: "https://fetchrss.com/api"}),
		c1(p3{id: "flightlabs-access-key", name: "FlightLabs access key", ctx: []string{"flightlabs", "goflightlabs"}, core: c1Opaque,
			ex: c1JWTOf(9142), note: "Spends the account's request quota on flight-data calls.",
			src: "https://www.goflightlabs.com/"}),
		c1(p3{id: "getemail-io-api-key", name: "GetEmail.io API key", ctx: []string{"getemail.io", "getemailio", "getemail_io", "getemail_api", "getemailapi"},
			core: `[A-Za-z0-9]{20,64}`, ex: b62(9143, 32), note: "Runs email-finder lookups billed to the account's credits.",
			src: "https://getemail.io/"}),
		c1(p3{id: "gitbook-api-token", name: "GitBook API token", ctx: []string{"gitbook"}, core: `[A-Za-z0-9_\-]{20,128}`,
			ex: "gb_api_" + b62(9144, 40), note: "Reads and edits the spaces and organizations its user can reach, including private docs.",
			src: "https://gitbook.com/docs/developers/gitbook-api/authentication"}),
		c1(p3{id: "gocanvas-api-key", name: "GoCanvas API key", ctx: []string{"gocanvas"}, core: `[A-Za-z0-9+/=_\-]{16,128}`,
			ex: b62(9145, 32), note: "With the username: reads the account's form submissions (field data, signatures, photos).",
			src: "https://help.gocanvas.com/hc/en-us/articles/360019547832"}),
		c1(p3{id: "guardian-open-platform-key", name: "The Guardian Open Platform API key", sev: Low,
			ctx: []string{"guardian_api", "guardianapi", "guardian-api", "theguardian", "guardianapis"}, core: uuidRe,
			ex: uuidOf(9146), check: hexRand, note: "Spends the key's request quota on the content API (developer keys only read published content).",
			src: "https://open-platform.theguardian.com/documentation/"}),
		c1(p3{id: "guru-api-token", name: "Guru user API token", ctx: []string{"getguru", "guru_api", "guruapi", "guru-api", "guru_token", "guru_user_token"}, core: uuidRe,
			ex: uuidOf(9147), check: hexRand, note: "With the user's email: reads and edits the knowledge cards and collections the user can see.",
			src: "https://developer.getguru.com/docs/getting-started"}).
			with(pairParts(pspec{re: near([]string{"guru_user", "guru_email", "guru_username", "username", "email"}, c1Email)})),
		c1(p3{id: "hostio-api-token", name: "host.io API token", sev: Low, ctx: []string{"hostio", "host_io", "host.io", "host-io"}, core: `[A-Za-z0-9]{12,40}`,
			ex: fake(9148, 14, aHex), check: hexRand, note: "Spends the account's lookup quota on domain-data calls.",
			src: "https://host.io/docs"}),
		c1(p3{id: "logscale-api-token", name: "Falcon LogScale (Humio) API token", ctx: []string{"humio", "logscale"}, core: `[A-Za-z0-9~_\-]{30,128}`,
			ex: b62(9149, 32) + "~" + b62(9150, 28), note: "Queries the repositories the token can read (logs often carry tokens and PII); personal tokens act with all of their user's roles.",
			src: "https://library.humio.com/logscale-api/api-authentication.html"}),
		c1(p3{id: "kanbantool-api-token", name: "Kanban Tool API token", ctx: []string{"kanbantool", "kanban_tool", "kanban-tool"}, core: `[A-Za-z0-9]{12,64}`,
			ex: b62(9151, 12), note: "Reads and edits the boards and tasks of its user on the account's subdomain.",
			src: "https://kanbantool.com/developer/api-v3"}).with(host("kanbantool.com")),
		c1(p3{id: "kontent-ai-api-key", name: "Kontent.ai Management / Preview API key", ctx: []string{"kontent", "kentico"},
			core: `[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{16,}`, check: func(s string) bool { return Entropy(s) >= 4.0 },
			ex: c1JWTOf(9152), note: "Management keys edit the environment's content, types and workflow; preview keys read unpublished content.",
			src: "https://kontent.ai/learn/docs/apis/openapi/management-api-v2/"}),
		c1(p3{id: "lendflow-api-token", name: "Lendflow API token", sev: Critical, ctx: []string{"lendflow"}, core: c1Opaque,
			ex: c1JWTOf(9153), note: "Reads borrower applications (financial and identity data) and creates deals on the partner's account.",
			src: "https://docs.lendflow.com/"}),
		c1(p3{id: "lessannoyingcrm-api-key", name: "Less Annoying CRM API key", ctx: []string{"lessannoying", "lacrm"}, core: `[0-9]{1,12}-[A-Za-z0-9]{20,80}|[A-Za-z0-9\-]{20,80}`,
			ex: fake(9154, 7, "0123456789") + "-" + b62(9155, 40), note: "Reads and edits every contact, company, pipeline and note the user can see.",
			src: "https://www.lessannoyingcrm.com/help/topic/API"}),
		{p: p3{id: "loops-api-key", name: "Loops API key", kind: Secret, sev: High,
			kw: []string{"loops_ak_"}, lit: "loops_ak_", core: `loops_ak_[0-9A-Za-z]{48}_[0-9A-Za-z]{6}`, check: b1Prefixed(9), strict: true,
			ex: loopsKey, js: `fetch("https://app.loops.so/api/v1/contacts/find?email=a@b.c",{headers:{Authorization:"Bearer ` + loopsKey + `"}})`,
			not:  []string{`var k="loops_ak_` + strings.Repeat("a", 48) + `_aaaaaa";`},
			note: "Reads and edits the team's contacts (email list PII) and sends transactional emails and events as the team.",
			src:  "https://loops.so/docs/api-reference"}},
		c1(p3{id: "loops-api-key-legacy", name: "Loops API key (legacy hex)", ctx: []string{"loops_api", "loopsapi", "loops-api", "loops.so", "loops_key", "loopsso"},
			core: `[0-9a-f]{32}`, check: hexRand, ex: fake(9156, 32, aHex),
			note: "Reads and edits the team's contacts (email list PII) and sends transactional emails and events as the team.",
			src:  "https://loops.so/docs/api-reference"}),
		c1(p3{id: "mite-api-key", name: "mite API key", ctx: []string{"mite_api", "miteapi", "mite-api", "x-miteapikey", "mite.de", "mite_key", "mitekey"},
			core: `[0-9a-f]{16}`, check: hexRand, ex: fake(9157, 16, aHex),
			note: "Reads and edits the account's time entries, projects, customers and users (admin keys: all of them).",
			src:  "https://mite.de/en/api/"}).with(host("mite.de")),
		c1(p3{id: "mockaroo-api-key", name: "Mockaroo API key", sev: Low, ctx: []string{"mockaroo"}, core: `[0-9a-f]{8}`,
			check: func(s string) bool {
				return Entropy(s) >= 2.5 && strings.ContainsAny(s, "abcdef") && strings.ContainsAny(s, "0123456789")
			},
			ex: "3f9a1c7e", note: "Spends the account's generation quota and reads its saved schemas and datasets.",
			src: "https://www.mockaroo.com/docs"}),
		c1(p3{id: "mrticktock-password", name: "MrTicktock account password", ctx: []string{"mrticktock"}, ctx2: []string{"pass", "pwd"}, core: `[^\s"'\x60]{6,64}`,
			ex: b62(9158, 14), note: "With the email: signs in to the time-tracking account (timesheets, customers, users).",
			src: "https://www.mrticktock.com/"}),
		c1(p3{id: "myintervals-api-token", name: "Intervals API token", ctx: []string{"myintervals", "intervals_api", "intervalsapi", "intervals_token", "intervals-api"},
			core: `[A-Za-z0-9]{10,40}`, ex: fake(9159, 11, aLow), note: "Reads and edits the account's projects, tasks, time and invoices as its user.",
			src: "https://www.myintervals.com/api/"}),
		c1(p3{id: "nethunt-api-key", name: "NetHunt CRM API key", ctx: []string{"nethunt"}, core: uuidRe + `|[A-Za-z0-9\-]{20,64}`,
			ex: uuidOf(9160), check: hexRand, note: "With the user's email: reads and writes the CRM's folders and records (contacts, deals).",
			src: "https://nethunt.com/integration-api"}).
			with(pairParts(pspec{re: near([]string{"nethunt_email", "nethunt_user", "email", "username"}, c1Email)})),
		c1(p3{id: "noticeable-api-key", name: "Noticeable API key", ctx: []string{"noticeable"}, core: `[A-Za-z0-9]{20,64}`,
			ex: b62(9161, 20), note: "Creates and edits the project's changelog posts and reads its subscribers.",
			src: "https://noticeable.io/docs"}),
		c1(p3{id: "paperform-api-key", name: "Paperform API key", ctx: []string{"paperform"}, core: c1Opaque,
			ex: c1JWTOf(9162), note: "Reads the forms and every submission (respondent PII, payments) of the account.",
			src: "https://paperform.co/help/articles/api/"}),
		c1(p3{id: "parsehub-api-key", name: "ParseHub API key", ctx: []string{"parsehub"}, core: `[A-Za-z0-9_]{12,40}`,
			ex: b62(9163, 12), note: "Runs the account's scraping projects and reads their results.",
			src: "https://www.parsehub.com/docs/ref/api/v2/"}),
		c1(p3{id: "parseur-api-key", name: "Parseur API key", ctx: []string{"parseur"}, core: `[A-Za-z0-9]{20,64}`,
			ex: fake(9164, 40, aHex), note: "Reads the mailboxes' parsed documents (emails, invoices, PDFs) and edits parsers.",
			src: "https://help.parseur.com/en/articles/3566128-use-parseur-document-processing-api"}),
		c1(p3{id: "pganalyze-api-key", name: "pganalyze API key", ctx: []string{"pganalyze"}, core: `[A-Za-z0-9]{20,64}`,
			ex: b62(9165, 32), note: "Collector keys submit statistics for the organization's servers; read keys fetch query texts, schema and performance data.",
			src: "https://pganalyze.com/docs/api"}),
		c1(p3{id: "phrase-access-token", name: "Phrase (Strings) access token", ctx: []string{"phrase_access", "phraseaccess", "phrase-access", "phraseapp", "phrase_api", "phrase_token"},
			core: `[0-9a-f]{64}`, check: hexRand, ex: fake(9166, 64, aHex),
			note: "Reads and writes the projects' translation keys and locales (read scope: download everything, write scope: change shipped strings).",
			src:  "https://developers.phrase.com/api/"}),
		c1(p3{id: "reallysimplesystems-api-key", name: "Really Simple Systems CRM API key", ctx: []string{"reallysimplesystems", "really_simple_systems", "reallysimple"},
			core: c1Opaque, ex: c1JWTOf(9167), note: "Reads and edits the CRM's accounts, contacts and opportunities.",
			src: "https://www.reallysimplesystems.com/"}),
		c1(p3{id: "redhat-pyxis-api-key", name: "Red Hat Pyxis (certification) API key", ctx: []string{"pyxis"}, core: `[A-Za-z0-9]{20,64}`,
			ex: b62(9168, 32), note: "Acts on the partner's certification projects and container image records.",
			src: "https://catalog.redhat.com/api/containers/docs/"}),
		c1(p3{id: "refiner-api-key", name: "Refiner API key", ctx: []string{"refiner_api", "refinerapi", "refiner-api", "refiner.io", "refinerio", "refiner_key"},
			core: `[A-Za-z0-9\-]{20,64}`, ex: uuidOf(9169), note: "Reads survey responses and contacts and identifies users in the account.",
			src: "https://refiner.io/docs/api/"}),
		c1(p3{id: "rev-api-key", name: "Rev.com API key (client or user)", ctx: []string{"rev_client", "revclient", "rev_user", "revuser", "revcom", "rev.com", "rev_api", "revapi"},
			core: `[A-Za-z0-9_\-]{20,64}`, ex: b62(9170, 27), note: "With the other key of the pair: orders transcripts billed to the account and downloads its media and transcripts.",
			src: "https://www.rev.com/api/docs"}),
		c1(p3{id: "salesmate-session-token", name: "Salesmate session token", ctx: []string{"salesmate"}, core: `[A-Za-z0-9\-]{20,64}`,
			ex: uuidOf(9171), note: "With the account's domain: reads and edits the CRM's contacts, deals and activities.",
			src: "https://apidocs.salesmate.io/"}).with(host("salesmate.io")),
		c1(p3{id: "scrapingbee-api-key", name: "ScrapingBee API key", ctx: []string{"scrapingbee"}, core: `[A-Z0-9]{80}`,
			ex: fake(9172, 80, aUp), note: "Spends the account's credits on scraping requests through its proxies.",
			src: "https://www.scrapingbee.com/documentation/"}),
		c1(p3{id: "signable-api-key", name: "Signable API key", ctx: []string{"signable"}, core: `[A-Za-z0-9]{32}`,
			ex: fake(9173, 32, aHex), check: hexRand, note: "Reads signed documents and contacts and sends envelopes as the company.",
			src: "https://developers.signable.co.uk/"}),
		c1(p3{id: "sirv-client-secret", name: "Sirv API client secret", ctx: []string{"sirv"}, ctx2: []string{"secret"}, core: `[A-Za-z0-9+/=]{40,100}`,
			ex: fake(9174, 86, aB64S) + "==", note: "With the client ID: uploads, deletes and reads the account's files and image settings.",
			src: "https://apidocs.sirv.com/"}).
			with(nearRe([]string{"sirv_client_id", "sirvclientid", "clientid", "client_id"}, `["'\s:=]+["']?([A-Za-z0-9]{20,40})["']?`)),
		c1(p3{id: "speechtext-ai-api-key", name: "Speechtext.ai API key", ctx: []string{"speechtext"}, core: `[A-Za-z0-9]{20,64}`,
			ex: fake(9175, 32, aHex), check: hexRand, note: "Spends the account's transcription minutes and reads its past transcripts.",
			src: "https://speechtext.ai/speech-api"}),
		c1(p3{id: "storychief-api-key", name: "StoryChief API key", ctx: []string{"storychief"}, core: c1Opaque,
			ex: c1JWTOf(9176), note: "Reads and publishes the workspace's stories to its connected channels.",
			src: "https://developers.storychief.io/"}),
		c1(p3{id: "tallyfy-api-token", name: "Tallyfy API token", ctx: []string{"tallyfy"}, core: c1Opaque,
			ex: c1JWTOf(9177), note: "Acts as its user in the organization: processes, tasks and form data.",
			src: "https://tallyfy.com/products/pro/integrations/open-api/"}),
		c1(p3{id: "timezoneapi-token", name: "TimezoneAPI token", sev: Low, ctx: []string{"timezoneapi"}, core: `[A-Za-z0-9]{20,64}`,
			ex: b62(9178, 24), note: "Spends the account's lookup quota.",
			src: "https://timezoneapi.io/developers"}),
		c1(p3{id: "tly-api-token", name: "T.LY API token", ctx: []string{"tly_", "tly-", "t.ly", "tlyapi"}, core: `[A-Za-z0-9]{40,80}`,
			ex: b62(9179, 60), note: "Creates, edits and deletes the account's short links (redirect existing links anywhere) and reads their stats.",
			src: "https://t.ly/docs"}),
		c1(p3{id: "truid-client-secret", name: "tru.ID client secret", ctx: []string{"tru_id", "truid", "tru.id", "tru-id"}, ctx2: []string{"secret"},
			core: `[A-Za-z0-9._~\-]{20,64}`, ex: b62(9180, 32), note: "With the client ID: runs phone and SIM checks billed to the project.",
			src: "https://developer.tru.id/docs"}),
		c1(p3{id: "uclassify-api-key", name: "uClassify API key (read or write)", sev: Low, ctx: []string{"uclassify"}, core: `[A-Za-z0-9]{10,16}`,
			ex: b62(9181, 12), note: "Read keys run classifications on the account's quota; write keys train or delete its classifiers.",
			src: "https://www.uclassify.com/docs"}),
		c1(p3{id: "vbout-api-key", name: "VBOUT API key", ctx: []string{"vbout"}, core: `[0-9]{15,30}|[A-Za-z0-9]{20,40}`,
			ex: b62(9182, 24), note: "Reads and edits the account's contact lists and sends email campaigns as the brand.",
			src: "https://developers.vbout.com/"}),
		c1(p3{id: "viewneo-api-key", name: "viewneo API key", ctx: []string{"viewneo"}, core: c1Opaque,
			ex: c1JWTOf(9183), note: "Changes the playlists and content shown on the account's digital-signage screens.",
			src: "https://www.viewneo.com/"}),
		c1(p3{id: "wit-ai-server-token", name: "Wit.ai server access token", ctx: []string{"wit_ai", "witai", "wit.ai", "wit-ai", "wit_token", "wit_server", "wit_access"},
			core: `[A-Z0-9]{32}`, ex: fake(9184, 32, aUp), note: "Reads and edits the app's intents, entities and training utterances.",
			src: "https://wit.ai/docs/http"}),

		// ---- partial rows ----
		{p: p3{id: "webex-access-token", name: "Webex access token (bot, user or integration)", kind: Secret, sev: High,
			match: c1Webex, redact: [2]int{6, 4},
			ex: webexTok, js: `fetch("https://webexapis.com/v1/messages",{headers:{Authorization:"Bearer ` + webexTok + `"}})`,
			not:  []string{`var a="` + strings.Repeat("A", 64) + `_PF84_` + uuidOf(9185) + `";`},
			note: "Acts as the bot or user: reads the rooms and messages it is in and posts as it.",
			src:  "https://developer.webex.com/docs/bots"},
			ctxKW: []string{"webex", "spark", "bot", "bearer", "_pf84_", "_p0a1_", "_a52d_"}},
		{p: p3{id: "gcp-application-default-credentials", name: "Google application-default credentials (authorized_user)", kind: Secret, sev: Critical,
			kw: []string{"authorized_user"}, match: c1ADC, redact: [2]int{6, 4},
			ex: adcRT, js: `var adc='` + adcJSON + `';`,
			not:  []string{`var adc='{"type":"authorized_user","client_id":"x","client_secret":"y","refresh_token":"aaaaaaaaaaaaaaaaaaaaaaaa"}';`},
			note: "With the client ID and secret in the same file: mints access tokens as the Google user who ran gcloud auth application-default login, with their Cloud projects.",
			src:  "https://cloud.google.com/docs/authentication/application-default-credentials"}},
		c1(p3{id: "azure-entra-refresh-token", name: "Microsoft Entra ID refresh token", sev: Critical, ctx: []string{"refresh"}, ctx2: []string{"token", "rt"},
			core: c1EntraRT, check: func(s string) bool { return Entropy(s) >= 4.5 }, ex: entraRT, redact: [2]int{6, 4},
			note: "Redeemed with its client ID: new access tokens for the user's Microsoft 365 / Azure resources, for up to 90 days of inactivity.",
			src:  "https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens"}),
	}
	return out
}
