package detect

import (
	"regexp"
	"strings"
)

// Provider keys with a
// documented prefix (Fish Audio, Instatus, Yandex Dictionary, Login with
// Amazon, Coinranking), JWTs named by their issuer (Adobe IMS), and many smaller SaaS keys with no
// shape of their own, reported only under a key, path or call that names
// the provider (see providers_named.go). Formats come from each provider's
// documentation (Source).

func init() {
	for _, d := range c3Detectors() {
		Register(d)
	}
	for _, d := range c3Keyed() {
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
		// Basic application_id:secret
		{"planning-center-pat-secret", []string{"planning_center_app_id", "planningcenter_app_id", "pco_app_id", "pco_application_id", "planning_center_application_id", "pco_client_id", "planning_center_client_id"}, `[=:"'\s]\s*["']?([A-Za-z0-9]{20,80})\b`},
	}...)
	return true
}()

var (
	c3JWTRe       = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}`)
	c3YandexLegRe = regexp.MustCompile(`(?:trnsl|pdct)\.1\.1\.[0-9]{8}T[0-9]{6}Z\.[0-9a-f]{16}\.[0-9a-f]{40}`)
)

// c3Seed hands out the example seeds of this file (9700-9999), one per call.
var c3SeedN uint32 = 9700

func c3Seed() uint32 {
	c3SeedN++
	if c3SeedN > 9999 {
		panic("providers_prefixed: example seeds exhausted")
	}
	return c3SeedN
}

// c3Short: a short key (8-15 characters) with letters, digits and no long
// repeated run.
func c3Short(s string) bool {
	if len(s) >= 16 {
		return tokenish(s)
	}
	d, l, seen := 0, 0, map[byte]bool{}
	for i := 0; i < len(s); i++ {
		c := s[i]
		seen[c] = true
		switch {
		case c >= '0' && c <= '9':
			d++
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			l++
		}
	}
	return d > 0 && l > 0 && len(seen)*4 >= len(s)*3
}

// c3AdobeIMS: a JWT issued by Adobe IMS (header x5u on ims-*.cer, or the
// "as" claim naming an IMS cluster); the type claim names the token kind.
func c3AdobeIMS(in Input) []Span {
	if !strings.Contains(in.Value, "eyJ") {
		return nil
	}
	var out []Span
	for _, m := range c3JWTRe.FindAllStringIndex(in.Value, -1) {
		tok := in.Value[m[0]:m[1]]
		hdr, claims, ok := JWTParts(tok)
		if !ok {
			continue
		}
		x5u, _ := hdr["x5u"].(string)
		as, _ := claims["as"].(string)
		if !strings.HasPrefix(x5u, "ims-") && !strings.HasPrefix(as, "ims-") {
			continue
		}
		ex := map[string]string{}
		if t, _ := claims["type"].(string); t != "" {
			ex["token_type"] = t
		}
		if c, _ := claims["client_id"].(string); c != "" {
			ex["client_id"] = c
		}
		out = append(out, Span{Start: m[0], End: m[1], Secret: tok, Extra: ex})
	}
	return out
}

func c3Detectors() []*Detector {
	fish := "sk-fish-" + fake(c3Seed(), 32, aHex)
	inst := "inst_sk_" + fake(c3Seed(), 32, aB62)
	dict := "dict.1.1.20190412T084420Z." + fake(c3Seed(), 16, aHex) + "." + fake(c3Seed(), 40, aHex)
	trnsl := "trnsl.1.1.20180911T112233Z." + fake(c3Seed(), 16, aHex) + "." + fake(c3Seed(), 40, aHex)
	lwa := "amzn1.application-oa2-client." + fake(c3Seed(), 32, aHex)
	cr := "coinranking" + fake(c3Seed(), 48, aHex)
	imsAT := makeJWT(`{"alg":"RS256","x5u":"ims-na1-key-at-1.cer","kid":"ims-na1-key-at-1","itt":"at"}`,
		`{"id":"`+fake(c3Seed(), 30, aB62)+`","type":"access_token","client_id":"`+fake(c3Seed(), 32, aHex)+`","user_id":"`+fake(c3Seed(), 24, aUp)+`@AdobeID","as":"ims-na1","aa_id":"`+fake(c3Seed(), 24, aUp)+`@AdobeID","created_at":"1730000000000","expires_in":"86400000","scope":"openid,AdobeID,read_organizations"}`)
	imsOther := makeJWT(`{"alg":"RS256","kid":"`+fake(c3Seed(), 12, aB62)+`"}`, `{"iss":"https://login.acme.io/","type":"access_token","sub":"`+fake(c3Seed(), 20, aB62)+`","exp":2045000000}`)
	return []*Detector{
		(p3{id: "fish-audio-api-key", name: "Fish Audio API key", kind: Secret, sev: High,
			kw: []string{"sk-fish-"}, core: `sk-fish-[A-Za-z0-9_\-]{16,128}`, check: b1Prefixed(8), strict: true,
			ex: fish, js: `var h={Authorization:"Bearer ` + fish + `"};`,
			not:  []string{"sk-fish-****9f2a", "sk-fish-" + strings.Repeat("x", 32)},
			note: "Text-to-speech and voice cloning billed to the team, and its custom voice models.",
			src:  "https://docs.fish.audio/api-reference/endpoint/apikey/get-self-api-key"}).build(),
		(p3{id: "instatus-api-key", name: "Instatus API key", kind: Secret, sev: High,
			kw: []string{"inst_sk_"}, core: `inst_sk_[A-Za-z0-9_\-]{16,128}`, check: b1Prefixed(8), strict: true,
			ex: inst, js: `var h={Authorization:"Bearer ` + inst + `"};`,
			not:  []string{"inst_sk_" + strings.Repeat("a", 32)},
			note: "Edits the status pages and posts incidents and maintenance notices to their subscribers (a convincing phishing channel), unless the key is view-only.",
			src:  "https://instatus.com/help/api"}).build(),
		(p3{id: "yandex-dictionary-api-key", name: "Yandex Dictionary API key", kind: Secret, sev: Low,
			kw: []string{"dict.1.1."}, core: `dict\.1\.1\.[0-9]{8}T[0-9]{6}Z\.[0-9a-f]{16}\.[0-9a-f]{40}`,
			ex: dict, js: `fetch("https://dictionary.yandex.net/api/v1/dicservice.json/lookup?key=` + dict + `&lang=en-ru&text=time")`,
			note: "Spends the owner's daily dictionary lookup quota; no account data behind it.",
			src:  "https://yandex.com/dev/dictionary/doc/dg/concepts/api-overview.html"}).build(),
		(p3{id: "yandex-legacy-api-key", name: "Yandex Translate v1.5 / Predictor legacy API key", kind: Secret, sev: Low,
			kw: []string{"trnsl.1.1.", "pdct.1.1."}, core: `(?:trnsl|pdct)\.1\.1\.[0-9]{8}T[0-9]{6}Z\.[0-9a-f]{16}\.[0-9a-f]{40}`,
			match: func(in Input) []Span { return regexSpans(c3YandexLegRe, in.Value) },
			ex:    trnsl, js: `var YANDEX_TRANSLATE_KEY="` + trnsl + `";`,
			note: "Key of Yandex's legacy free Translate and Predictor APIs: translation quota of its owner; it also tells which Yandex account the project used.",
			src:  "https://yandex.com/dev/translate/"}).build(),
		(p3{id: "amazon-lwa-client-id", name: "Login with Amazon OAuth client ID", kind: PublicByDesign, sev: Info,
			kw: []string{"amzn1.application-oa2-client."}, core: `amzn1\.application-oa2-client\.[0-9a-f]{32}`,
			ex: lwa, js: `amazon.Login.setClientId("` + lwa + `");`, redact: [2]int{29, 4},
			note: "Identifies the Login with Amazon / Alexa app (public). Look for its client secret nearby: with it, authorization codes become tokens for the app's users.",
			src:  "https://developer.amazon.com/docs/login-with-amazon/glossary.html"}).build(),
		(p3{id: "coinranking-api-key", name: "Coinranking API key", kind: Secret, sev: Low,
			kw: []string{"coinranking"}, core: `coinranking[0-9a-f]{40,64}`, check: b1Prefixed(11),
			ex: cr, js: `var h={"x-access-token":"` + cr + `"};`,
			note: "Spends the plan's request quota on market data; no account data behind it.",
			src:  "https://developers.coinranking.com/api/documentation/authentication"}).build(),
		{
			ID: "adobe-ims-token", Name: "Adobe IMS token (access / refresh / device / authorization code)", Kind: Secret, Severity: High,
			Keywords: []string{"eyj"}, Match: c3AdobeIMS, Redact: [2]int{10, 4},
			CheckNote: "Bearer token of an Adobe IMS user or technical account: Creative Cloud, Experience Cloud and Admin Console APIs with its scopes until it expires (a refresh token mints new access tokens).",
			Source:    "https://developer.adobe.com/developer-console/docs/guides/authentication/",
			Examples:  []Example{{JS: `var h={Authorization:"Bearer ` + imsAT + `"};`, Want: imsAT}},
			NotMatch:  []string{imsOther},
		},
	}
}
