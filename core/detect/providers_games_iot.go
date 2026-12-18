package detect

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Games, IoT, maps and media, web3, education, health and open-data
// sweep (2026): credentials that ship in game and mobile clients,
// firmware images and hobby repositories. Formats with a documented
// structure (JWT claims, prefixes, URL shapes) are matched here; keys with
// no documented shape of their own are the ctx-gated rows of providers_games_iot_named.go.
// Formats come from each provider's documentation or official SDK (src).

func init() {
	for _, d := range f2Detectors() {
		Register(d)
	}
	for _, d := range f2Keyed() {
		Register(d)
	}
}

// f2Seed hands out the example seeds of this file (12200-12699; the
// tests use 12700-12799).
var f2SeedN uint32 = 12199

func f2Seed() uint32 {
	f2SeedN++
	if f2SeedN > 12699 {
		panic("providers_games_iot: example seeds exhausted")
	}
	return f2SeedN
}

var (
	f2JWTRe    = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}`)
	f2IoTSASRe = regexp.MustCompile(`SharedAccessSignature\s+([A-Za-z0-9%=&._\-+/]{30,1000})`)
	f2IoTSig   = regexp.MustCompile(`(?:^|&)sig=([A-Za-z0-9%+/=]{40,128})(?:&|$)`)
	f2MoodleRe = regexp.MustCompile(`/webservice/(?:rest|soap|xmlrpc|restful|pluginfile)(?:/[A-Za-z_]+)?\.php\?(?:[^\s"'#<>]*&)?(?:ws)?token=(?P<secret>[0-9a-f]{32})(?:[^0-9A-Za-z]|$)`)
	f2HexWhole = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// f2Bounded: the ctx words must start a word of the key, path or call
// (not follow a letter), so "unity_" does not open the gate on
// "COMMUNITY_SECRET", nor "steam" on "upsteam".
func f2Bounded(match func(Input) []Span, words []string) func(Input) []Span {
	return func(in Input) []Span {
		c := in.context()
		ok := false
		for _, w := range words {
			for i := 0; !ok; {
				j := strings.Index(c[i:], w)
				if j < 0 {
					break
				}
				j += i
				if j == 0 || !(c[j-1] >= 'a' && c[j-1] <= 'z') {
					ok = true
				}
				i = j + 1
			}
		}
		if !ok {
			return nil
		}
		return match(in)
	}
}

// f2JWTWith: a JWT whose claims pass want; facts names claims copied into
// the report.
func f2JWTWith(want func(claims map[string]any) bool, facts ...string) func(Input) []Span {
	return func(in Input) []Span {
		if !strings.Contains(in.Value, "eyJ") {
			return nil
		}
		var out []Span
		for _, m := range f2JWTRe.FindAllStringIndex(in.Value, -1) {
			tok := in.Value[m[0]:m[1]]
			_, claims, ok := JWTParts(tok)
			if !ok || !want(claims) {
				continue
			}
			ex := map[string]string{}
			for _, f := range facts {
				if s, ok := claims[f].(string); ok && s != "" {
					ex[f] = s
				}
			}
			out = append(out, Span{Start: m[0], End: m[1], Secret: tok, Extra: ex})
		}
		return out
	}
}

func f2Str(c map[string]any, k string) string { s, _ := c[k].(string); return s }

// f2TMDB: a TMDB v4 API read access token (claims aud = the 32-hex v3 API
// key, scopes ["api_read"], version 1).
func f2TMDB(c map[string]any) bool {
	sc, _ := c["scopes"].([]any)
	if len(sc) == 0 || !f2HexWhole.MatchString(f2Str(c, "aud")) {
		return false
	}
	for _, s := range sc {
		if s == "api_read" {
			return true
		}
	}
	return false
}

// f2Pinata: a Pinata API JWT (claims userInformation and the scoped key
// pair it stands for).
func f2Pinata(c map[string]any) bool {
	_, ui := c["userInformation"].(map[string]any)
	return ui && f2Str(c, "scopedKeyKey") != "" && f2Str(c, "scopedKeySecret") != ""
}

// f2HomeAssistant: a Home Assistant long-lived access token: iss is the
// 32-hex refresh token ID, and the claims are iss, iat and exp only.
func f2HomeAssistant(s string) bool {
	_, c, ok := JWTParts(s)
	if !ok || !f2HexWhole.MatchString(f2Str(c, "iss")) {
		return false
	}
	for k := range c {
		if k != "iss" && k != "iat" && k != "exp" {
			return false
		}
	}
	return true
}

// f2IoTSAS: a SAS token minted for an Azure IoT Hub or Device
// Provisioning Service (sr names *.azure-devices.net or
// *.azure-devices-provisioning.net); se gives its expiry.
func f2IoTSAS(in Input) []Span {
	if !strings.Contains(in.Value, "SharedAccessSignature") {
		return nil
	}
	var out []Span
	for _, m := range f2IoTSASRe.FindAllStringSubmatchIndex(in.Value, -1) {
		qs := in.Value[m[2]:m[3]]
		q, err := url.ParseQuery(qs)
		if err != nil {
			continue
		}
		sr := strings.ToLower(q.Get("sr"))
		if !strings.Contains(sr, ".azure-devices.net") && !strings.Contains(sr, ".azure-devices-provisioning.net") {
			continue
		}
		sm := f2IoTSig.FindStringSubmatchIndex(qs)
		if sm == nil {
			continue
		}
		start, end := m[2]+sm[2], m[2]+sm[3]
		sp := Span{Start: start, End: end, Secret: in.Value[start:end], Extra: map[string]string{"resource": sr}}
		if n, err := strconv.ParseInt(q.Get("se"), 10, 64); err == nil {
			sp.Extra["expires"] = time.Unix(n, 0).UTC().Format(time.RFC3339)
		}
		if k := q.Get("skn"); k != "" {
			sp.Extra["policy"] = k
		}
		out = append(out, sp)
	}
	return out
}

// f2IoTRefine: an expired SAS token is still a lead (the key that signed
// it is near) but no longer a credential.
func f2IoTRefine(in Input, sp Span) (Kind, Severity, string) {
	note := "Signed with an IoT Hub policy or device key: acts as that policy or device (send telemetry, receive cloud-to-device commands, or with a service policy manage devices) until it expires."
	if exp := sp.Extra["expires"]; exp != "" {
		if t, err := time.Parse(time.RFC3339, exp); err == nil && t.Before(time.Now()) {
			return Suspicious, Low, "SAS token expired at " + exp + " by its se field; the key that signed it is likely in the same source."
		}
	}
	return Secret, High, note
}

// f2HAJWT: an example Home Assistant long-lived token for a refresh token
// ID.
func f2HAJWT(iss string) string {
	return makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"iss":"`+iss+`","iat":1730000000,"exp":2045360000}`)
}

func f2Detectors() []*Detector {
	tmdbAud := fake(f2Seed(), 32, aHex)
	tmdb := makeJWT(`{"alg":"HS256"}`, `{"aud":"`+tmdbAud+`","nbf":1730000000.123,"sub":"`+fake(f2Seed(), 24, aHex)+`","scopes":["api_read"],"version":1}`)
	tmdbOther := makeJWT(`{"alg":"HS256"}`, `{"aud":"web","sub":"`+fake(f2Seed(), 24, aHex)+`","scopes":["api_read"]}`)
	pinata := makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"userInformation":{"id":"`+uuidOf(f2Seed())+`","email":"dev@acme.io","email_verified":true,"status":"ACTIVE"},"authenticationType":"scopedKey","scopedKeyKey":"`+fake(f2Seed(), 20, aHex)+`","scopedKeySecret":"`+fake(f2Seed(), 64, aHex)+`","exp":2045360000,"iat":1730000000}`)
	pinataOther := makeJWT(`{"alg":"HS256"}`, `{"userInformation":{"id":"x"},"exp":2045360000}`)
	sasSig := fake(f2Seed(), 43, aB62) + "%3D"
	sas := "SharedAccessSignature sr=acme-fleet.azure-devices.net%2Fdevices%2Fsensor-17&sig=" + sasSig + "&se=2045360000"
	sasSvc := "SharedAccessSignature sr=acme.servicebus.windows.net&sig=" + fake(f2Seed(), 43, aB62) + "%3D&se=2045360000&skn=RootManageSharedAccessKey"
	wst := fake(f2Seed(), 32, aHex)
	moodleURL := "https://lms.acme.edu/webservice/rest/server.php?wstoken=" + wst + "&wsfunction=core_webservice_get_site_info&moodlewsrestformat=json"
	edge := uuidOf(f2Seed())

	ds := []p3{
		{id: "azure-iot-sas-token", name: "Azure IoT Hub / DPS SAS token", kind: Secret, sev: High,
			kw: []string{"sharedaccesssignature"}, lit: "SharedAccessSignature", match: f2IoTSAS, refine: f2IoTRefine,
			ex: sasSig, js: `var mqttPassword="` + sas + `";`, redact: [2]int{4, 4},
			not:  []string{`var t="` + sasSvc + `";`},
			note: "Signed with an IoT Hub policy or device key: acts as that policy or device until the se time (send telemetry, receive commands, or with a service policy manage devices).",
			src:  "https://learn.microsoft.com/en-us/azure/iot-hub/authenticate-authorize-sas"},
		{id: "moodle-webservice-token-url", name: "Moodle web service URL with token", kind: Secret, sev: High,
			kw: []string{"/webservice/"}, lit: "/webservice/", match: c4URLToken(f2MoodleRe),
			ex: wst, js: `fetch("` + moodleURL + `")`, redact: [2]int{4, 4},
			not:  []string{`fetch("https://lms.acme.edu/webservice/rest/server.php?wstoken=` + strings.Repeat("0", 32) + `")`},
			note: "Calls the site's web service functions as the token's user: with a typical integration service, users' profiles, enrolments, grades and course content.",
			src:  "https://docs.moodle.org/dev/Creating_a_web_service_client"},
		{id: "tmdb-read-access-token", name: "TMDB API read access token (v4)", kind: Secret, sev: Low,
			kw: []string{"eyj"}, match: f2JWTWith(f2TMDB, "sub"),
			ex: tmdb, js: `var h={Authorization:"Bearer ` + tmdb + `"};`, redact: [2]int{10, 4},
			not:  []string{`var h={Authorization:"Bearer ` + tmdbOther + `"};`},
			note: "Read access to TMDB on the owner's API account (its rate limit, and v4 lists of the account).",
			src:  "https://developer.themoviedb.org/docs/authentication-application"},
		{id: "pinata-jwt", name: "Pinata API JWT", kind: Secret, sev: High,
			kw: []string{"eyj"}, match: f2JWTWith(f2Pinata, "scopedKeyKey"),
			ex: pinata, js: `var h={Authorization:"Bearer ` + pinata + `"};`, redact: [2]int{10, 4},
			not:  []string{`var h={Authorization:"Bearer ` + pinataOther + `"};`},
			note: "Acts on the Pinata account with the key's scopes: pins and unpins files (removes the target's hosted NFT or site content), reads its file list and gateways.",
			src:  "https://docs.pinata.cloud/account-management/api-keys"},
		{id: "edgegap-api-token-header", name: "Edgegap API token (Authorization: token)", kind: Secret, sev: High,
			ctx: []string{"edgegap"}, raw: true, core: `(?i)^\s*token\s+(?P<secret>` + uuidRe + `)\s*$`, check: b1Rand,
			ex: edge, js: `var edgegapHeaders={"authorization":"token ` + edge + `"};`,
			note: "Edgegap says it gives unlimited access to the account: deploys and stops game servers on its bill, reads deployments and their environment variables.",
			src:  "https://docs.edgegap.com/docs/api"},
	}
	out := make([]*Detector, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.build())
	}
	return out
}
