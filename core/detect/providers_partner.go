package detect

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
)

// Partner-program, regional payment, SaaS and framework credentials that
// GitHub secret scanning or GitGuardian name and jsift did not: AI app
// builders, BI and observability platforms, CDN and messaging services,
// Azure connection strings beyond Service Bus, Cloudflare Turnstile and
// Tunnel secrets, and framework encryption keys. Each format comes from
// the provider's own documentation (Source). A value with no shape of its
// own is only reported under a key, path or call that names the provider;
// the companion values a check needs (app ID, account host, cluster) are
// found next to it by Pair.

func init() {
	for _, g := range gapB2() {
		d := g.p.build()
		if len(g.p.ctx) > 0 && g.p.match == nil {
			d.Keywords = append(append([]string(nil), g.p.ctx...), g.p.kw...)
			d.CtxKeywords = true
		}
		if g.ctxKW != nil {
			d.Keywords = g.ctxKW
			d.CtxKeywords = true
		}
		if g.pair != nil {
			d.Pair = g.pair
		}
		d.Examples = append(d.Examples, g.more...)
		Register(d)
	}
}

type b2Det struct {
	p p3
	// ctxKW: keyword gate (also passing on the key, path or call) for a
	// detector with its own match function.
	ctxKW []string
	pair  func(src []byte, at int, secret string) string
	more  []Example
}

var (
	b2IoTRe  = regexp.MustCompile(`HostName=([A-Za-z0-9][A-Za-z0-9\-]{1,62})\.(azure-devices(?:-provisioning)?)\.net;(?:SharedAccessKeyName=([^;\s"'\x60]{1,256})|DeviceId=([^;\s"'\x60]{1,128})(?:;ModuleId=[^;\s"'\x60]{1,128})?);SharedAccessKey=(?P<secret>[A-Za-z0-9+/]{43}=)`)
	b2SigRRe = regexp.MustCompile(`(?i:endpoint)=https://([a-z0-9][a-z0-9\-]{1,62})\.service\.signalr\.net/?;(?:[A-Za-z]{1,20}=[^;\s"'\x60]{0,100};){0,3}(?i:accesskey)=(?P<secret>[A-Za-z0-9+/]{40,90}={0,2})`)
	b2WPSRe  = regexp.MustCompile(`(?i:endpoint)=https://([a-z0-9][a-z0-9\-]{1,62})\.webpubsub\.azure\.com/?;(?:[A-Za-z]{1,20}=[^;\s"'\x60]{0,100};){0,3}(?i:accesskey)=(?P<secret>[A-Za-z0-9+/]{40,90}={0,2})`)
	b2ACSRe  = regexp.MustCompile(`(?i:endpoint)=https://([a-z0-9][a-z0-9\-]{1,62})\.(?:[a-z0-9\-]{1,40}\.)?communication\.azure\.com/?;(?i:accesskey)=(?P<secret>[A-Za-z0-9+/]{40,90}={0,2})`)

	b2TunnelRe   = regexp.MustCompile(`\\?"TunnelSecret\\?"\s*:\s*\\?"(?P<secret>[A-Za-z0-9+/]{43}=)`)
	b2TunnelAcct = regexp.MustCompile(`\\?"AccountTag\\?"\s*:\s*\\?"([0-9a-f]{32})`)
	b2TunnelID   = regexp.MustCompile(`\\?"TunnelID\\?"\s*:\s*\\?"(` + uuidRe + `)`)

	b2CANpmrcRe = regexp.MustCompile(`//([a-z0-9][a-z0-9\-]{0,62}-[0-9]{12})\.d\.codeartifact\.([a-z0-9\-]{4,30})\.amazonaws\.com/[^\s:"'\x60]*:_authToken=(?P<secret>[A-Za-z0-9._\-+/=]{100}[A-Za-z0-9._\-+/=]*)`)
	b2CAURLRe   = regexp.MustCompile(`https://aws:(?P<secret>[A-Za-z0-9._\-+/=]{100}[A-Za-z0-9._\-+/=]*)@([a-z0-9][a-z0-9\-]{0,62}-[0-9]{12})\.d\.codeartifact\.([a-z0-9\-]{4,30})\.amazonaws\.com`)
	b2CAWhole   = regexp.MustCompile(`^\s*(?P<secret>[A-Za-z0-9._\-+/=]{100}[A-Za-z0-9._\-+/=]*)\s*$`)

	b2FuryURLRe = regexp.MustCompile(`https://(?P<secret>[A-Za-z0-9_\-]{12,64})(?::[^@\s"'\x60]{0,64})?@(?:[a-z]{2,10}\.)?fury\.io/([A-Za-z0-9_.\-]{1,64})`)

	b2IonTi   = regexp.MustCompile(`\\?"ti\\?"\s*:\s*\\?"([A-Za-z0-9_\-]{2,80})`)
	b2IonCi   = regexp.MustCompile(`\\?"ci\\?"\s*:\s*\\?"([^"\\\s]{4,200})`)
	b2IonCs   = regexp.MustCompile(`\\?"cs\\?"\s*:\s*\\?"(?P<secret>[^"\\\s]{16,200})`)
	b2IonSask = regexp.MustCompile(`\\?"sask\\?"\s*:\s*\\?"(?P<secret>[^"\\\s]{16,300})`)
	b2IonPu   = regexp.MustCompile(`\\?"pu\\?"\s*:\s*\\?"(https://[^"\\\s]{4,200})`)

	b2JWTRe = boundary(`eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}`)
)

// b2Conn: a connection string matched by re (group 1 the resource name):
// the access key, unless it is an identifiable key, which
// azure-identifiable-key reports with its service.
func b2Conn(re *regexp.Regexp, lit, extra string) func(Input) []Span {
	return func(in Input) []Span {
		if !strings.Contains(strings.ToLower(in.Value), lit) {
			return nil
		}
		var out []Span
		idx := re.SubexpIndex("secret")
		for _, m := range re.FindAllStringSubmatchIndex(in.Value, -1) {
			v := in.Value[m[2*idx]:m[2*idx+1]]
			if !notIdentifiable(v) || Entropy(v) < 3.5 {
				continue
			}
			out = append(out, Span{Start: m[2*idx], End: m[2*idx+1], Secret: v,
				Extra: map[string]string{extra: in.Value[m[2]:m[3]]}})
		}
		return out
	}
}

// b2IoT: an IoT Hub (service policy or device) or Device Provisioning
// Service connection string.
func b2IoT(in Input) []Span {
	if !strings.Contains(in.Value, "HostName=") {
		return nil
	}
	var out []Span
	for _, m := range b2IoTRe.FindAllStringSubmatchIndex(in.Value, -1) {
		v := in.Value[m[10]:m[11]]
		if !notIdentifiable(v) || Entropy(v) < 3.5 {
			continue
		}
		ex := map[string]string{"hub": in.Value[m[2]:m[3]]}
		if in.Value[m[4]:m[5]] == "azure-devices-provisioning" {
			ex = map[string]string{"dps": in.Value[m[2]:m[3]]}
		}
		if m[6] >= 0 {
			ex["policy"] = in.Value[m[6]:m[7]]
		}
		if m[8] >= 0 {
			ex["device"] = in.Value[m[8]:m[9]]
		}
		out = append(out, Span{Start: m[10], End: m[11], Secret: v, Extra: ex})
	}
	return out
}

// b2Tunnel: the TunnelSecret of a cloudflared tunnel credentials file.
func b2Tunnel(in Input) []Span {
	if !strings.Contains(in.Value, "TunnelSecret") {
		return nil
	}
	var out []Span
	for _, m := range b2TunnelRe.FindAllStringSubmatchIndex(in.Value, -1) {
		v := in.Value[m[2]:m[3]]
		if Entropy(v) < 3.5 {
			continue
		}
		sp := Span{Start: m[2], End: m[3], Secret: v, Extra: map[string]string{}}
		lo, hi := max(m[0]-2000, 0), min(m[1]+2000, len(in.Value))
		if a := b2TunnelAcct.FindStringSubmatch(in.Value[lo:hi]); a != nil {
			sp.Extra["account_tag"] = a[1]
		}
		if t := b2TunnelID.FindStringSubmatch(in.Value[lo:hi]); t != nil {
			sp.Extra["tunnel_id"] = t[1]
		}
		out = append(out, sp)
	}
	return out
}

// b2CodeArtifact: a CodeArtifact authorization token in an .npmrc
// (//DOMAIN-OWNER.d.codeartifact.REGION.amazonaws.com/…/:_authToken=),
// a pip/twine index URL (https://aws:TOKEN@…), or under a CodeArtifact
// key name.
func b2CodeArtifact(in Input) []Span {
	var out []Span
	if strings.Contains(in.Value, ".d.codeartifact.") {
		for _, m := range b2CANpmrcRe.FindAllStringSubmatchIndex(in.Value, -1) {
			v := in.Value[m[6]:m[7]]
			if tokenish(v) {
				out = append(out, Span{Start: m[6], End: m[7], Secret: v,
					Extra: map[string]string{"domain_owner": in.Value[m[2]:m[3]], "region": in.Value[m[4]:m[5]]}})
			}
		}
		for _, m := range b2CAURLRe.FindAllStringSubmatchIndex(in.Value, -1) {
			v := in.Value[m[2]:m[3]]
			if tokenish(v) {
				out = append(out, Span{Start: m[2], End: m[3], Secret: v,
					Extra: map[string]string{"domain_owner": in.Value[m[4]:m[5]], "region": in.Value[m[6]:m[7]]}})
			}
		}
		return out
	}
	if !ctxHas(in, []string{"codeartifact"}, keyWords) {
		return nil
	}
	for _, sp := range regexSpans(b2CAWhole, in.Value) {
		if tokenish(sp.Secret) {
			out = append(out, sp)
		}
	}
	return out
}

// b2Fury: a Gemfury token in a repository URL (https://TOKEN@pypi.fury.io/ACCOUNT/)
// or under a Gemfury key name.
var b2FuryKeyed = keyed(`[A-Za-z0-9_\-]{12,64}`, tokenBody, []string{"gemfury", "fury_"}, []string{"token", "key", "auth", "secret"}, nil)

func b2Fury(in Input) []Span {
	if strings.Contains(in.Value, "fury.io/") {
		var out []Span
		for _, m := range b2FuryURLRe.FindAllStringSubmatchIndex(in.Value, -1) {
			v := in.Value[m[2]:m[3]]
			if tokenBody(v) {
				out = append(out, Span{Start: m[2], End: m[3], Secret: v, Extra: map[string]string{"account": in.Value[m[4]:m[5]]}})
			}
		}
		return out
	}
	return b2FuryKeyed(in)
}

// b2Ionapi: an Infor ION API client file (.ionapi): tenant (ti), client
// ID (ci), client secret (cs), service-account access and secret keys
// (saak, sask) and the token URL (pu, ot). The client secret and the
// service-account secret key are reported.
func b2Ionapi(in Input) []Span {
	v := in.Value
	if !strings.Contains(v, "\"cs\"") && !strings.Contains(v, `\"cs\"`) {
		return nil
	}
	if b2IonTi.FindStringIndex(v) == nil || b2IonCi.FindStringIndex(v) == nil || b2IonPu.FindStringIndex(v) == nil {
		return nil
	}
	ex := map[string]string{}
	if m := b2IonTi.FindStringSubmatch(v); m != nil {
		ex["tenant"] = m[1]
	}
	if m := b2IonCi.FindStringSubmatch(v); m != nil {
		ex["client_id"] = m[1]
	}
	if m := b2IonPu.FindStringSubmatch(v); m != nil {
		ex["token_url_base"] = m[1]
	}
	var out []Span
	for _, re := range []*regexp.Regexp{b2IonCs, b2IonSask} {
		for _, m := range re.FindAllStringSubmatchIndex(v, -1) {
			s := v[m[2]:m[3]]
			if tokenish(s) {
				out = append(out, Span{Start: m[2], End: m[3], Secret: s, Extra: ex})
			}
		}
	}
	return out
}

// b2Keycloak: a JWT issued by a Keycloak realm (iss …/realms/NAME).
func b2Keycloak(in Input) []Span {
	if !strings.Contains(in.Value, "eyJ") {
		return nil
	}
	var out []Span
	for _, sp := range regexSpans(b2JWTRe, in.Value) {
		_, claims, ok := JWTParts(sp.Secret)
		if !ok {
			continue
		}
		iss, _ := claims["iss"].(string)
		if !strings.HasPrefix(iss, "http") || !strings.Contains(iss, "/realms/") {
			continue
		}
		sp.Extra = map[string]string{"issuer": iss}
		if t, _ := claims["typ"].(string); t != "" {
			sp.Extra["token_type"] = t
		}
		out = append(out, sp)
	}
	return out
}

// b2RawKey: the value is base64 (standard or URL alphabet) of a key of
// one of the given byte lengths.
func b2RawKey(lens ...int) func(string) bool {
	return func(s string) bool {
		b, err := decodeAnyB64(s)
		if err != nil {
			return false
		}
		for _, n := range lens {
			if len(b) == n {
				return tokenish(s)
			}
		}
		return false
	}
}

// b2Cognitive: a legacy 32-hex Azure AI services key (Speech, Translator,
// Maps, Vision, Language, Document Intelligence) under a key naming
// Azure or the service and a key.
var (
	b2CogSvc  = []string{"speech", "translator", "azure_maps", "azuremaps", "azure-maps", "cognitive", "computervision", "computer_vision", "textanalytics", "text_analytics", "formrecognizer", "form_recognizer", "documentintelligence", "document_intelligence", "contentmoderator", "customvision", "custom_vision", "face_api", "faceapi"}
	b2CogKey  = []string{"key", "subscription"}
	b2CogHex  = regexp.MustCompile(`^\s*(?P<secret>[0-9a-fA-F]{32})\s*$`)
	b2CogAzur = []string{"azure", "cognitive", "ocp-apim", "ocp_apim"}
)

func b2Cognitive(in Input) []Span {
	if !ctxHas(in, b2CogSvc, b2CogKey) || !ctxHas(in, b2CogAzur, nil) {
		return nil
	}
	var out []Span
	for _, sp := range regexSpans(b2CogHex, in.Value) {
		if Entropy(sp.Secret) >= 3.0 {
			out = append(out, sp)
		}
	}
	return out
}

// b2Bytes: n example key bytes (binary, so the scanner does not find a
// nested string in the decoded value).
func b2Bytes(seed uint32, n int) []byte {
	b, _ := hex.DecodeString(fake(seed, 2*n, aHex))
	return b
}

func gapB2() []b2Det {
	secretW := []string{"secret"}
	keyW := []string{"key", "token", "secret"}

	gcn := "gcntfy-deploy-alerts-" + uuidOf(7701) + "-" + uuidOf(7702)
	ctp := "ctp_" + fake(7703, 40, aB62)
	coveo := "xx" + uuidOf(7705)
	coveoRot := "coveo_apikey_rotation_v1_" + uuidOf(7706) + "_" + fake(7707, 8, aHex)
	oc := "OC|" + "4" + fake(7710, 15, "0123456789") + "|" + fake(7711, 32, aHex)
	ysc := "ysc2_" + fake(7712, 40, aB62)
	pylf := "pylf_v1_us_" + fake(7713, 48, aB62)
	sdbp := "sdbp_" + fake(7714, 40, aB64U)
	bf := "sk-bf-" + fake(7715, 48, aHex)
	blob := "vercel_blob_rw_" + fake(7716, 16, aB62) + "_" + fake(7717, 30, aB62)

	iotKey := fake(7718, 43, aB64S) + "="
	iotDev := fake(7719, 43, aB64S) + "="
	sigKey := fake(7720, 43, aB64S) + "="
	wpsKey := fake(7721, 43, aB64S) + "="
	acsKey := fake(7722, 86, aB64S) + "=="
	cogKey := fake(7723, 32, aHex)

	turn := "0x" + fake(7724, 33, aB64U)
	tunSecret := fake(7725, 43, aB64S) + "="
	tunJSON := `{"AccountTag":"` + fake(7726, 32, aHex) + `","TunnelSecret":"` + tunSecret + `","TunnelID":"` + uuidOf(7727) + `"}`
	caTok := "eyJ2ZXIiOjEsImlzdSI6" + fake(7728, 300, aB64U)
	sbJWT := fake(7729, 64, aB64S)
	jfMaster := fake(7730, 64, aHex)
	wxSecret := fake(7731, 32, aHex)
	wxID := "wx" + fake(7732, 16, aHex)
	pfTok := makeJWT(`{"alg":"ES256"}`, `{"sub":"`+uuidOf(7733)+`","jti":"`+uuidOf(7734)+`","org":"`+fake(7735, 8, aB62)+`"}`)
	cfSecret := "cfsk_ma_prod_" + fake(7736, 32, aHex) + "_" + fake(7737, 8, aHex)
	cfID := fake(7738, 34, aB62)
	lmTok := "lmb_" + fake(7739, 60, aB64U)
	mpKey := "sk_live_" + fake(7740, 32, aB62)
	ykKey := "live_" + fake(7741, 44, aB64U)
	iyz := "sandbox-" + fake(7742, 32, aB62)
	lago := uuidOf(7743)
	mtTok := fake(7745, 32, aHex)
	imx := "sk_" + fake(7746, 32, aHex)
	avTok := "v2." + fake(7747, 20, aB62)
	quip := fake(7748, 24, aB64S) + "=|" + fake(7749, 10, "0123456789") + "|" + fake(7750, 44, aB64S) + "="
	leanix := fake(7751, 40, aB62)
	bunny := uuidOf(7752) + "-" + uuidOf(7753)
	hwSecret := strings.ToUpper(fake(7756, 64, aHex))
	lwSecret := "_" + fake(7757, 32, aHex)
	lwKeyID := "ACME_" + strings.ToUpper(fake(7758, 50, aHex))
	dbt := "dbtc_" + fake(7760, 40, aB64U)
	fury := fake(7761, 20, aB62)
	ghl := "pit-" + uuidOf(7762)
	sig := fake(7763, 32, aB62)
	surge := fake(7764, 32, aHex)
	choreo := fake(7765, 64, aB64U)
	ftc := fake(7766, 40, aB62)
	isw := fake(7767, 40, aB62)
	momo := fake(7768, 32, aB62)
	paymob := "ZXlK" + fake(7769, 120, aB64S)
	ionCs := fake(7770, 40, aB64U)
	ionSask := fake(7771, 80, aB64U)
	ionJSON := `{"ti":"ACME_PRD","cn":"etl","dt":"12","ci":"ACME_PRD~` + fake(7772, 40, aB64U) + `","cs":"` + ionCs +
		`","iu":"https://mingle-ionapi.inforcloudsuite.com","pu":"https://mingle-sso.inforcloudsuite.com:443/ACME_PRD/as/","oa":"authorization.oauth2","ot":"token.oauth2","or":"revoke_token.oauth2","ev":"U1447","v":"1.0","saak":"ACME_PRD#` +
		fake(7773, 60, aB64U) + `","sask":"` + ionSask + `"}`
	kcJWT := makeJWT(`{"alg":"RS256","typ":"JWT","kid":"`+fake(7774, 43, aB64U)+`"}`,
		`{"exp":2045000000,"iat":1730000000,"jti":"`+uuidOf(7775)+`","iss":"https://sso.acme-corp.io/realms/internal","sub":"`+uuidOf(7776)+`","typ":"Offline","azp":"portal"}`)
	fernet := base64.URLEncoding.EncodeToString(b2Bytes(7777, 32))
	vapid := base64.RawURLEncoding.EncodeToString(b2Bytes(7778, 32))
	nextKey := base64.StdEncoding.EncodeToString(b2Bytes(7779, 32))

	return []b2Det{
		// ---- prefixed tokens ----
		{p: p3{id: "gc-notify-api-key", name: "GC Notify (Canadian Digital Service) API key", kind: Secret, sev: High,
			kw: []string{"gcntfy-"}, core: `gcntfy-[A-Za-z0-9_\-]{1,200}?-` + uuidRe + `-` + uuidRe, redact: [2]int{7, 4},
			ex: gcn, note: "Sends email and SMS as the service (Government of Canada sender) and reads its notification history.",
			src: "https://documentation.notification.canada.ca/en/start.html"}},
		{p: p3{id: "chief-tools-token", name: "Chief Tools access token", kind: Secret, sev: High,
			kw: []string{"ctp_", "ctt_", "cto_", "ctr_"}, core: `ct[ptor]_[A-Za-z0-9]{24,128}`, strict: true,
			check: func(s string) bool { return tokenBody(s[4:]) },
			ex:    ctp, note: "ctp_ personal, ctt_ team, cto_ OAuth access, ctr_ OAuth refresh token for the Chief Tools apps (domains, uptime, certificates).",
			src: "https://docs.chief.tools/developers/authentication"}},
		{p: p3{id: "coveo-api-key", name: "Coveo API key", kind: Secret, sev: High,
			kw: []string{"xx"}, core: `xx[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`,
			ex: coveo, not: []string{"xxxxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"},
			note: "Privileges are per key: a search key reads the organization's index; an admin key edits sources, security identities and content.",
			src:  "https://docs.coveo.com/en/82/"}},
		{p: p3{id: "coveo-api-key-rotation-secret", name: "Coveo API key rotation secret", kind: Secret, sev: High,
			kw: []string{"coveo_apikey_rotation_"}, core: `coveo_apikey_rotation_v1_` + uuidRe + `_[0-9A-Fa-f]{8}`, redact: [2]int{25, 4},
			ex: coveoRot, note: "Rotates its Coveo API key: whoever holds it can replace the key with one they know.",
			src: "https://docs.coveo.com/en/82/"}},
		{p: p3{id: "meta-quest-app-access-token", name: "Meta Quest (Oculus) app access token", kind: Secret, sev: High,
			kw: []string{"oc|"}, core: `OC\|[0-9]{8,20}\|[A-Za-z0-9]{16,64}`, check: func(s string) bool { return tokenish(s[strings.LastIndexByte(s, '|')+1:]) },
			ex: oc, redact: [2]int{3, 4},
			note: "OC|APP_ID|APP_SECRET: server-to-server calls as the app (entitlements, achievements, leaderboards, user data).",
			src:  "https://developers.meta.com/horizon/documentation/native/ps-s2s-basics/"}},
		{p: p3{id: "yandex-smartcaptcha-server-key", name: "Yandex SmartCaptcha server key", kind: Secret, sev: Medium,
			kw: []string{"ysc2_"}, core: `ysc2_[A-Za-z0-9]{30,64}`, check: func(s string) bool { return tokenBody(s[5:]) },
			ex: ysc, note: "The server key validates captcha tokens; with it the captcha's results can be forged or replayed by the holder's own backend. The client key (ysc1_) is public.",
			src: "https://yandex.cloud/en/docs/smartcaptcha/concepts/keys"}},
		{p: p3{id: "pydantic-logfire-token", name: "Pydantic Logfire / AI Gateway key", kind: Secret, sev: High,
			kw: []string{"pylf_v"}, core: `pylf_v[0-9]{1,2}_[A-Za-z0-9_]{20,200}`, check: func(s string) bool { return tokenish(s[6:]) },
			ex: pylf, note: "A Logfire write/read token or API key (telemetry that may hold request data and PII), or an AI Gateway key that spends the organization's LLM budget.",
			src: "https://pydantic.dev/docs/ai/overview/gateway/"}},
		{p: p3{id: "surrealdb-cloud-token", name: "SurrealDB Cloud personal access token", kind: Secret, sev: High,
			kw: []string{"sdbp_"}, core: `sdbp_[A-Za-z0-9_\-]{20,200}`, check: func(s string) bool { return tokenBody(s[5:]) },
			ex: sdbp, note: "Authenticates automation against the SurrealDB Cloud control plane with its scopes (for example write:cloud-instances).",
			src: "https://surrealdb.com/docs/reference/cli/surrealctl/commands/token"}},
		{p: p3{id: "bifrost-virtual-key", name: "Bifrost (Maxim) gateway virtual key", kind: Secret, sev: Medium,
			kw: []string{"sk-bf-"}, core: `sk-bf-[A-Za-z0-9_\-]{16,128}`, check: func(s string) bool { return tokenish(s[6:]) },
			ex: bf, note: "Calls the LLM providers behind the Bifrost gateway on the virtual key's budget and model list.",
			src: "https://docs.getbifrost.ai/features/governance/virtual-keys"}},
		{p: p3{id: "vercel-blob-read-write-token", name: "Vercel Blob read-write token", kind: Secret, sev: High,
			kw: []string{"vercel_blob_rw_"}, core: `vercel_blob_rw_[A-Za-z0-9]{8,32}_[A-Za-z0-9]{20,64}`, redact: [2]int{15, 4},
			ex: blob, note: "BLOB_READ_WRITE_TOKEN: lists, reads, overwrites and deletes every blob of the store (including private blobs).",
			src: "https://vercel.com/docs/vercel-blob/using-blob-sdk"}},

		// ---- Azure connection strings ----
		{p: p3{id: "azure-iot-connection-string", name: "Azure IoT Hub / Device Provisioning connection string", kind: Secret, sev: Critical,
			kw: []string{"azure-devices"}, match: b2IoT, redact: [2]int{4, 4},
			ex: iotKey, js: `var cs="HostName=acme-fleet.azure-devices.net;SharedAccessKeyName=iothubowner;SharedAccessKey=` + iotKey + `";`,
			note: "A policy key acts with that policy's rights on the whole hub (iothubowner: registry, twins, direct methods to every device); a device key connects as that device.",
			src:  "https://learn.microsoft.com/en-us/azure/iot-hub/authenticate-authorize-sas"},
			more: []Example{{JS: `var cs="HostName=acme-fleet.azure-devices.net;DeviceId=sensor-17;SharedAccessKey=` + iotDev + `";`, Want: iotDev}}},
		{p: p3{id: "azure-signalr-connection-string", name: "Azure SignalR Service connection string", kind: Secret, sev: High,
			kw: []string{"service.signalr.net"}, match: b2Conn(b2SigRRe, "accesskey=", "resource"), redact: [2]int{4, 4},
			ex: sigKey, js: `var cs="Endpoint=https://acme-chat.service.signalr.net;AccessKey=` + sigKey + `;Version=1.0;";`,
			note: "The access key signs any token for the service: send to every hub, group and user, and join as any user.",
			src:  "https://learn.microsoft.com/en-us/azure/azure-signalr/concept-connection-string"}},
		{p: p3{id: "azure-web-pubsub-connection-string", name: "Azure Web PubSub connection string", kind: Secret, sev: High,
			kw: []string{"webpubsub.azure.com"}, match: b2Conn(b2WPSRe, "accesskey=", "resource"), redact: [2]int{4, 4},
			ex: wpsKey, js: `var cs="Endpoint=https://acme-live.webpubsub.azure.com;AccessKey=` + wpsKey + `;Version=1.0;";`,
			note: "The access key signs client and server tokens for every hub: publish to and read any group.",
			src:  "https://learn.microsoft.com/en-us/azure/azure-web-pubsub/howto-websocket-connect"}},
		{p: p3{id: "azure-communication-connection-string", name: "Azure Communication Services connection string", kind: Secret, sev: High,
			kw: []string{"communication.azure.com"}, match: b2Conn(b2ACSRe, "accesskey=", "resource"), redact: [2]int{4, 4},
			ex: acsKey, js: `var cs="endpoint=https://acme-notify.communication.azure.com/;accesskey=` + acsKey + `";`,
			note: "Sends SMS and email and issues calling/chat identities and tokens on the resource's account (cost and phishing from its numbers).",
			src:  "https://learn.microsoft.com/en-us/azure/communication-services/concepts/authentication"}},
		{p: p3{id: "azure-cognitive-key-legacy", name: "Azure AI services key (legacy 32-hex: Speech, Translator, Maps, Vision…)", kind: Secret, sev: Medium,
			match: b2Cognitive, ex: cogKey, js: `var cfg={AZURE_SPEECH_KEY:"` + cogKey + `"};`, redact: [2]int{4, 4},
			not:  []string{`var speech_key="` + cogKey + `";`},
			note: "A resource key of an Azure AI service: paid calls on the target's subscription, and for Language/Vision/Document services the data sent to them.",
			src:  "https://learn.microsoft.com/en-us/azure/ai-services/authentication"},
			ctxKW: append(append([]string(nil), b2CogSvc...), "cognitive")},

		// ---- Cloudflare, AWS, Supabase, JFrog ----
		{p: p3{id: "cloudflare-turnstile-secret-key", name: "Cloudflare Turnstile secret key", kind: Secret, sev: Medium,
			ctx: []string{"turnstile"}, ctx2: secretW, whole: true, core: `0x[A-Za-z0-9_\-]{20,60}`, check: func(s string) bool { return tokenish(s[2:]) },
			ex: turn, js: `var env={TURNSTILE_SECRET_KEY:"` + turn + `"};`,
			not:  []string{`var env={TURNSTILE_SECRET_KEY:"1x0000000000000000000000000000000AA"};`},
			note: "The server-side key that validates Turnstile tokens; on its own it does not give account access, but it lets anyone validate (and so study) tokens for the widget.",
			src:  "https://developers.cloudflare.com/turnstile/get-started/server-side-validation/"}},
		{p: p3{id: "cloudflare-tunnel-credentials", name: "Cloudflare Tunnel credentials file (TunnelSecret)", kind: Secret, sev: Critical,
			kw: []string{"tunnelsecret"}, match: b2Tunnel, redact: [2]int{4, 4},
			ex: tunSecret, js: `var f='` + tunJSON + `';`,
			note: "The credentials file authenticates the tunnel: with it a cloudflared run by anyone registers as the origin connector and receives the tunnel's traffic.",
			src:  "https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/local-tunnel-terms/"}},
		{p: p3{id: "aws-codeartifact-auth-token", name: "AWS CodeArtifact authorization token", kind: Secret, sev: High,
			match: b2CodeArtifact, redact: [2]int{8, 4},
			ex: caTok, js: `var npmrc="//acme-123456789012.d.codeartifact.us-east-1.amazonaws.com/npm/internal/:_authToken=` + caTok + `";`,
			note: "Reads (and, with publish permission, writes) the domain's private package repositories for up to 12 hours.",
			src:  "https://docs.aws.amazon.com/codeartifact/latest/ug/tokens-authentication.html"},
			ctxKW: []string{".d.codeartifact.", "codeartifact"}},
		{p: p3{id: "supabase-jwt-secret", name: "Supabase JWT secret", kind: Secret, sev: Critical,
			ctx: []string{"supabase"}, ctx2: []string{"jwt"}, whole: true, core: `[A-Za-z0-9+/=_\-]{32,128}`, check: tokenish,
			ex: sbJWT, js: `var env={SUPABASE_JWT_SECRET:"` + sbJWT + `"};`,
			note: "Signs the project's auth JWTs: a token forged with it can claim the service_role and bypass every row-level security policy. Offline: no provider to ask.",
			src:  "https://supabase.com/docs/guides/auth/jwts"}},
		{p: p3{id: "jfrog-master-key", name: "JFrog Artifactory master key", kind: Secret, sev: High,
			ctx: []string{"jfrog", "artifactory"}, ctx2: []string{"master"}, whole: true, core: `[0-9a-fA-F]{64}|[0-9a-fA-F]{32}`,
			check: func(s string) bool { return Entropy(s) >= 3.0 },
			ex:    jfMaster, js: `var env={JFROG_MASTER_KEY:"` + jfMaster + `"};`,
			note: "Encrypts the secrets Artifactory stores (remote repository passwords, LDAP bind credentials, keys); with a database copy they decrypt. Offline: no provider to ask.",
			src:  "https://jfrog.com/help/r/jfrog-installation-setup-documentation/master-key"}},

		// ---- regional / partner credentials with a companion ----
		{p: p3{id: "wechat-app-secret", name: "WeChat Official Account / Mini Program AppSecret", kind: Secret, sev: High,
			ctx: []string{"wechat", "weixin", "wx_", "wxapp", "miniprogram", "mini_program"}, ctx2: secretW, whole: true, core: `[0-9a-f]{32}`,
			check: func(s string) bool { return Entropy(s) >= 3.0 },
			ex:    wxSecret, js: `var wx={appid:"` + wxID + `",wechat_app_secret:"` + wxSecret + `"};`,
			note: "With the AppID it obtains the account's access_token: messages to followers, user data, menus and payments set up on the account.",
			src:  "https://developers.weixin.qq.com/doc/service/en/api/base/api_getstableaccesstoken"},
			pair: pairParts(pspec{re: regexp.MustCompile(`\b(wx[0-9a-f]{16})\b`)})},
		{p: p3{id: "palantir-foundry-token", name: "Palantir Foundry bearer token", kind: Secret, sev: Critical,
			ctx: []string{"foundry", "palantir"}, ctx2: keyW, whole: true, core: `eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}`, check: jwtShaped, checkDrop: jwtDropReason,
			ex: pfTok, js: `var cfg={host:"acme.palantirfoundry.com",FOUNDRY_TOKEN:"` + pfTok + `"};`, redact: [2]int{10, 4},
			note: "Acts as its user (or service user) on the Foundry stack: datasets, ontology objects and code repositories it can see.",
			src:  "https://www.palantir.com/docs/foundry/api/general/overview/authentication/"},
			pair: pairParts(pspec{re: hostLabel("palantirfoundry.com"), skip: []string{"www", "docs", "community"}})},
		{p: p3{id: "cashfree-client-secret", name: "Cashfree client secret (Payments / Payouts)", kind: Secret, sev: Critical,
			ctx: []string{"cashfree"}, ctx2: []string{"secret"}, whole: true, core: `[A-Za-z0-9_]{20,120}`, check: tokenish,
			ex: cfSecret, js: `var cashfree={x_client_id:"` + cfID + `",cashfree_secret_key:"` + cfSecret + `"};`,
			note: "With the client (app) ID it authenticates every Cashfree API call of that product: orders, refunds and, for Payouts keys, transfers.",
			src:  "https://www.cashfree.com/docs/api-reference/authentication"},
			pair: pairParts(pspec{re: near([]string{"app_id", "appid", "client_id", "clientid", "client-id", "x-client-id", "x_client_id"}, `\b([A-Za-z0-9]{10,60})\b`)})},
		{p: p3{id: "logicmonitor-api-token", name: "LogicMonitor API token (Bearer or LMv1 access key)", kind: Secret, sev: High,
			ctx: []string{"logicmonitor", "lm_bearer", "lm_access"}, ctx2: keyW, whole: true, core: `[A-Za-z0-9_\-+/=!@#$%^&*()\[\]{}~.]{20,200}`, check: tokenish,
			ex: lmTok, js: `var cfg={company:"https://acme.logicmonitor.com",LM_BEARER_TOKEN:"` + lmTok + `"};`,
			note: "REST access to the portal: device inventory and credentials properties, and collectors that run scripts on monitored hosts.",
			src:  "https://www.logicmonitor.com/support/rest-api-authentication"},
			pair: pairParts(pspec{re: hostLabel("logicmonitor.com"), skip: []string{"www", "community", "support"}})},
		{p: p3{id: "moonpay-secret-key", name: "MoonPay secret key", kind: Secret, sev: High,
			ctx: []string{"moonpay"}, whole: true, core: `sk_(?:live|test)_[A-Za-z0-9]{20,64}`, check: func(s string) bool { return tokenish(s[8:]) },
			ex: mpKey, js: `var env={MOONPAY_SECRET_KEY:"` + mpKey + `"};`,
			not:  []string{`var stripe_key="` + mpKey + `";`},
			note: "Server-side MoonPay API: the account's transactions and customers, and signing of widget URLs.",
			src:  "https://dev.moonpay.com/api-reference/widget/using-the-api"}},
		{p: p3{id: "yookassa-secret-key", name: "YooKassa secret key", kind: Secret, sev: Critical,
			ctx: []string{"yookassa", "yoo_kassa", "yandex_kassa", "yandexkassa", "ykassa"}, ctx2: []string{"secret", "key"}, whole: true,
			core: `(?:live_|test_)?[A-Za-z0-9_\-]{30,80}`, check: tokenish,
			ex: ykKey, js: `var yookassa={shopId:"` + fake(7780, 6, "123456789") + `",yookassa_secret_key:"` + ykKey + `"};`,
			note: "With the shopId it is HTTP Basic auth for the YooKassa API: payments, refunds, receipts and, for gateways, payouts.",
			src:  "https://yookassa.ru/developers/using-api/basics"},
			pair: pairParts(pspec{re: near([]string{"shop_id", "shopid", "shop-id", "agent_id", "agentid"}, `\b([0-9]{4,10})\b`)})},
		{p: p3{id: "iyzico-secret-key", name: "iyzico API secret key", kind: Secret, sev: Critical,
			ctx: []string{"iyzico", "iyzipay"}, ctx2: []string{"secret"}, whole: true, core: `(?:sandbox-)?[A-Za-z0-9]{20,64}`, check: tokenish,
			ex: iyz, js: `var iyzipay={apiKey:"sandbox-` + fake(7781, 32, aB62) + `",iyzico_secret_key:"` + iyz + `"};`,
			note: "With the API key it signs (IYZWSv2 HMAC) iyzico calls: payments, refunds, stored cards and sub-merchants.",
			src:  "https://docs.iyzico.com/en/getting-started/preliminaries/authentication/hmacsha256-auth"}},
		{p: p3{id: "huawei-agc-client-secret", name: "Huawei AppGallery Connect API client secret", kind: Secret, sev: High,
			ctx: []string{"huawei", "agconnect", "appgallery"}, ctx2: []string{"secret"}, whole: true, core: `[A-Za-z0-9]{32,128}`, check: tokenish,
			ex: hwSecret, js: `var agc={client_id:"` + fake(7783, 18, "0123456789") + `",huawei_client_secret:"` + hwSecret + `"};`,
			note: "With the client ID it obtains a Connect API token: publish and update the organization's apps on AppGallery (supply chain).",
			src:  "https://developer.huawei.com/consumer/en/doc/AppGallery-connect-References/agcapi-obtain_token-0000001158365043"},
			pair: pairParts(pspec{re: near(idKeys, `\b([0-9]{8,24})\b`)})},
		{p: p3{id: "lacework-api-secret", name: "Lacework FortiCNAPP API secret", kind: Secret, sev: Critical,
			ctx: []string{"lacework", "forticnapp"}, ctx2: []string{"secret"}, whole: true, core: `_?[A-Za-z0-9_]{24,64}`, check: tokenish,
			ex: lwSecret, js: `var lw={account:"acme.lacework.net",keyId:"` + lwKeyID + `",lacework_secret:"` + lwSecret + `"};`,
			note: "With the key ID it mints API tokens for the account: the cloud inventory, vulnerabilities, compliance and alert data of the target's clouds.",
			src:  "https://docs.fortinet.com/document/forticnapp/latest/api-reference/932048/api-keys-and-access-tokens"},
			pair: pairParts(
				pspec{re: hostLabel("lacework.net"), skip: []string{"www", "docs", "api", "support"}},
				pspec{re: near([]string{"keyid", "key_id", "keyId"}, `\b([A-Z0-9_]{20,80})\b`)})},
		{p: p3{id: "leanix-api-token", name: "SAP LeanIX API token", kind: Secret, sev: High,
			ctx: []string{"leanix"}, ctx2: keyW, whole: true, core: `[A-Za-z0-9]{30,64}`, check: tokenBody,
			ex: leanix, js: `var cfg={host:"acme.leanix.net",LEANIX_API_TOKEN:"` + leanix + `"};`,
			note: "Exchanged for a bearer token on the workspace: the enterprise-architecture inventory (applications, interfaces, owners).",
			src:  "https://docs-eam.leanix.net/docs/authentication-for-managing-api-tokens"},
			pair: pairParts(pspec{re: hostLabel("leanix.net"), skip: []string{"www", "docs", "docs-eam", "app", "eu", "us"}})},

		// ---- keyed SaaS tokens (single value) ----
		{p: p3{id: "lago-api-key", name: "Lago API key", kind: Secret, sev: High,
			ctx: []string{"lago_", "lago-", "getlago", "lagoapi"}, ctx2: keyW, whole: true, core: uuidRe,
			ex: lago, js: `var env={LAGO_API_KEY:"` + lago + `"};`, not: []string{uuidOf(7784)},
			note: "The organization's Lago billing API: customers, subscriptions, invoices and wallets.",
			src:  "https://getlago.com/docs/api-reference/intro"}},
		{p: p3{id: "mailtrap-api-token", name: "Mailtrap API token", kind: Secret, sev: High,
			ctx: []string{"mailtrap"}, ctx2: keyW, whole: true, core: `[0-9a-f]{32}`, check: func(s string) bool { return Entropy(s) >= 3.0 },
			ex: mtTok, js: `var env={MAILTRAP_API_TOKEN:"` + mtTok + `"};`,
			note: "Reads testing inboxes (which often hold password-reset and sign-up mail) and sends email through the account's domains.",
			src:  "https://docs.mailtrap.io/developers/authentication"}},
		{p: p3{id: "improvmx-api-key", name: "ImprovMX API key", kind: Secret, sev: High,
			ctx: []string{"improvmx"}, ctx2: keyW, whole: true, core: `[A-Za-z0-9_]{20,64}`, check: tokenish,
			ex: imx, js: `var env={IMPROVMX_API_KEY:"` + imx + `"};`,
			note: "Controls email forwarding of the account's domains: an alias added for admin@ or a catch-all receives password resets (account takeover).",
			src:  "https://improvmx.com/api"}},
		{p: p3{id: "appveyor-api-token", name: "AppVeyor API token", kind: Secret, sev: High,
			ctx: []string{"appveyor"}, ctx2: keyW, whole: true, core: `(?:v2\.)?[A-Za-z0-9]{20,64}`, check: tokenish,
			ex: avTok, js: `var env={APPVEYOR_API_TOKEN:"` + avTok + `"};`,
			note: "The AppVeyor REST API as its user: projects, their environment variables and build history; starts builds.",
			src:  "https://www.appveyor.com/docs/api/"}},
		{p: p3{id: "quip-access-token", name: "Quip personal access token", kind: Secret, sev: High,
			ctx: []string{"quip"}, ctx2: keyW, whole: true, core: `[A-Za-z0-9+/=|_\-]{30,200}`, check: tokenish,
			ex: quip, js: `var env={QUIP_ACCESS_TOKEN:"` + quip + `"};`,
			note: "Reads and edits every Quip document, spreadsheet and chat its user can see.",
			src:  "https://quip.com/dev/automation/documentation/current"}},
		{p: p3{id: "bunny-api-key", name: "bunny.net API key / storage zone password", kind: Secret, sev: High,
			ctx: []string{"bunny"}, ctx2: []string{"key", "password", "token", "secret"}, whole: true,
			core: `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12,16}(?:-[0-9a-f]{4,8}(?:-[0-9a-f]{4}){2,3}-[0-9a-f]{12})?`,
			ex:   bunny, js: `var env={BUNNY_API_KEY:"` + bunny + `"};`,
			note: "The account key manages pull zones and storage zones (purge, origin changes); a storage zone password reads and replaces the zone's files (content tampering).",
			src:  "https://docs.bunny.net/reference/bunnynet-api-overview"}},
		{p: p3{id: "dbt-cloud-token", name: "dbt Cloud API token (service or personal)", kind: Secret, sev: High,
			ctx: []string{"dbt_cloud", "dbtcloud", "dbt-cloud", "dbt_api", "dbt_token", "dbt_service", "dbt_pat"}, whole: true,
			core: `(?:dbt[uc]_)?[A-Za-z0-9_\-]{30,200}`, check: tokenish,
			ex: dbt, js: `var env={DBT_CLOUD_API_TOKEN:"` + dbt + `"};`,
			note: "The dbt Cloud Administrative API: jobs, runs and their artifacts, and the warehouse connections behind them.",
			src:  "https://docs.getdbt.com/docs/dbt-apis/user-tokens"}},
		{p: p3{id: "gemfury-token", name: "Gemfury token (deploy / push / API)", kind: Secret, sev: High,
			match: b2Fury, ex: fury, js: `var idx="https://` + fury + `@pypi.fury.io/acme/";`,
			note: "Deploy tokens read the account's private packages; push and API tokens upload releases (supply chain).",
			src:  "https://gemfury.com/help/repository-url/"},
			ctxKW: []string{"fury.io/", "gemfury", "fury_"}},
		{p: p3{id: "highlevel-private-integration-token", name: "HighLevel (LeadConnector) private integration token", kind: Secret, sev: High,
			ctx: []string{"highlevel", "gohighlevel", "leadconnector", "ghl_"}, ctx2: keyW, whole: true, core: `(?:pit-)?[A-Za-z0-9\-]{30,80}`, check: tokenish,
			ex: ghl, js: `var env={GHL_PRIVATE_TOKEN:"` + ghl + `"};`,
			note: "The sub-account's or agency's CRM API: contacts (PII), conversations, opportunities and messaging.",
			src:  "https://marketplace.gohighlevel.com/docs/Authorization/PrivateIntegrationsToken/"}},
		{p: p3{id: "signifyd-api-key", name: "Signifyd API key", kind: Secret, sev: Medium,
			ctx: []string{"signifyd"}, ctx2: keyW, whole: true, core: `[A-Za-z0-9]{20,64}`, check: tokenBody,
			ex: sig, js: `var env={SIGNIFYD_API_KEY:"` + sig + `"};`,
			note: "The team's Signifyd API: order fraud decisions and the customer data submitted with orders.",
			src:  "https://developer.signifyd.com/main/reference/authentication"}},
		{p: p3{id: "surge-token", name: "Surge.sh token", kind: Secret, sev: Medium,
			ctx: []string{"surge_token", "surge-token", "surgetoken"}, whole: true, core: `[0-9a-f]{32}`, check: func(s string) bool { return Entropy(s) >= 3.0 },
			ex: surge, js: `var env={SURGE_TOKEN:"` + surge + `"};`,
			note: "Publishes over (or tears down) the account's surge.sh sites: defacement or takeover of the domains they serve.",
			src:  "https://surge.sh/help/integrating-with-circleci"}},
		{p: p3{id: "wso2-choreo-pat", name: "WSO2 Choreo personal access token", kind: Secret, sev: High,
			ctx: []string{"choreo"}, ctx2: []string{"token", "pat"}, whole: true, core: `[A-Za-z0-9._\-]{20}[A-Za-z0-9._\-]*`, check: tokenish,
			ex: choreo, js: `var env={CHOREO_TOKEN:"` + choreo + `"};`,
			note: "Logs the Choreo CLI in as its user: the organization's components, their deployments and configurations.",
			src:  "https://choreolabs.com/engineering-platform/developer-platform/docs/choreo-cli/manage-authentication-with-personal-access-tokens/"}},
		{p: p3{id: "fortitoken-cloud-client-secret", name: "FortiToken Cloud API client secret", kind: Secret, sev: High,
			ctx: []string{"fortitoken"}, ctx2: []string{"secret"}, whole: true, core: `[A-Za-z0-9_\-]{20,128}`, check: tokenish,
			ex: ftc, js: `var cfg={fortitoken_client_secret:"` + ftc + `"};`,
			note: "MFA management: users, tokens and authentication clients of the FortiToken Cloud account.",
			src:  "https://docs.fortinet.com/document/fortitoken-cloud/latest/rest-api/878669"}},
		{p: p3{id: "interswitch-client-secret", name: "Interswitch client secret", kind: Secret, sev: High,
			ctx: []string{"interswitch", "isw_"}, ctx2: []string{"secret"}, whole: true, core: `[A-Za-z0-9+/=_\-]{20,128}`, check: tokenish,
			ex: isw, js: `var cfg={interswitch_client_secret:"` + isw + `"};`,
			note: "With the client ID it obtains Interswitch Passport tokens for the merchant's payment APIs.",
			src:  "https://docs.interswitchgroup.com/docs/authentication"}},
		{p: p3{id: "momo-secret-key", name: "MoMo (Vietnam) payment secret key", kind: Secret, sev: High,
			ctx: []string{"momo"}, ctx2: []string{"secret"}, whole: true, core: `[A-Za-z0-9]{24,64}`, check: tokenish,
			ex: momo, js: `var momo={partnerCode:"MOMO` + strings.ToUpper(fake(7785, 8, aB62)) + `",accessKey:"` + fake(7786, 16, aB62) + `",momo_secret_key:"` + momo + `"};`,
			note: "Signs (HMAC-SHA256) the partner's MoMo payment requests: payments, refunds and transaction queries.",
			src:  "https://developers.momo.vn/v3/docs/payment/api/other/signature/"}},
		{p: p3{id: "paymob-api-key", name: "Paymob API / secret key", kind: Secret, sev: High,
			ctx: []string{"paymob"}, ctx2: keyW, whole: true, core: `[A-Za-z0-9+/=_\-]{30,600}`, check: tokenish,
			ex: paymob, js: `var env={PAYMOB_API_KEY:"` + paymob + `"};`,
			note: "The merchant's Paymob account: payments, refunds and voids; the HMAC secret validates its callbacks.",
			src:  "https://developers.paymob.com/paymob-docs/developers/webhook-callbacks-and-hmac/hmac"}},

		// ---- files and framework keys ----
		{p: p3{id: "infor-ionapi-credentials", name: "Infor ION API client file (.ionapi)", kind: Secret, sev: Critical,
			kw: []string{"\"cs\"", `\"cs\"`}, match: b2Ionapi, redact: [2]int{4, 4},
			ex: ionCs, js: `var f='` + ionJSON + `';`,
			note: "A complete ION API client: tenant, client ID and secret, and for backend clients the service-account keys that get tokens for the tenant's ERP APIs without a user.",
			src:  "https://docs.infor.com/inforos/2024.x/en-us/useradminlib_cloud/default.html?helpcontent=ionapiag/ezw1594663453003.html"}},
		{p: p3{id: "keycloak-token", name: "Keycloak access / refresh / offline token", kind: Secret, sev: High,
			kw: []string{"eyj"}, match: b2Keycloak, redact: [2]int{10, 4},
			ex: kcJWT, js: `var t="` + kcJWT + `";`,
			note: "A token of the Keycloak realm named in iss: an offline or refresh token gets new access tokens for its user until revoked.",
			src:  "https://www.keycloak.org/securing-apps/oidc-layers"}},
		{p: p3{id: "fernet-key", name: "Fernet key", kind: Secret, sev: High,
			ctx: []string{"fernet"}, ctx2: []string{"key", "secret"}, whole: true, core: `[A-Za-z0-9_\-]{43}=`, check: b2RawKey(32),
			ex: fernet, js: `var env={FERNET_KEY:"` + fernet + `"};`,
			note: "Decrypts and forges every Fernet token made with it (Airflow connections, Superset, Django field encryption). Offline: no provider to ask.",
			src:  "https://github.com/fernet/spec/blob/master/Spec.md"}},
		{p: p3{id: "vapid-private-key", name: "Web Push VAPID private key", kind: Secret, sev: Medium,
			ctx: []string{"vapid"}, ctx2: []string{"private", "secret"}, whole: true, core: `[A-Za-z0-9_\-]{43}=?`, check: b2RawKey(32),
			ex: vapid, js: `var env={VAPID_PRIVATE_KEY:"` + vapid + `"};`,
			note: "Signs Web Push requests as the application server: push notifications to every subscribed browser (phishing). Offline: no provider to ask.",
			src:  "https://datatracker.ietf.org/doc/html/rfc8292"}},
		{p: p3{id: "nextjs-server-actions-key", name: "Next.js server actions encryption key", kind: Secret, sev: Medium,
			ctx: []string{"next_server_actions_encryption_key"}, whole: true, core: `[A-Za-z0-9+/]{22,44}={0,2}`, check: b2RawKey(16, 24, 32),
			ex: nextKey, js: `var env={NEXT_SERVER_ACTIONS_ENCRYPTION_KEY:"` + nextKey + `"};`,
			note: "Encrypts the closed-over variables Next.js sends to the client with server actions: with it they can be read and forged. Offline: no provider to ask.",
			src:  "https://nextjs.org/docs/app/guides/data-security"}},
	}
}
