package detect

import (
	"regexp"
	"strings"
)

// Identity, IAM and cloud credentials. Each format is taken from the
// provider's own documentation (Source); where the provider documents no
// shape, the value is only reported when its key names the provider, and
// the companion values a check needs (client ID, account host, region)
// are found next to it by Pair. Several companions are packed into the
// pair one per line, in the order core/verify/checks_identity.go reads them.

const b32Low = "abcdefghijklmnopqrstuvwxyz234567"

func init() {
	for _, g := range gapIdentity() {
		d := g.p.build()
		if g.pair != nil {
			d.Pair = g.pair
		}
		if kw := gapIdentityGate[d.ID]; kw != nil && len(d.Keywords) == 0 {
			d.Keywords, d.CtxKeywords = kw, true
		}
		Register(d)
	}
}

// gapIdentityGate: the words the custom matchers need in the key, path or
// call (or, for the OCI profile, in the text), so the keyword gate skips
// strings that could never match instead of running them on every string.
var gapIdentityGate = map[string][]string{
	"ibm-cloud-api-key":                   {"ibm", "ic_api_key", "iaas_classic", "bluemix"},
	"bitwarden-api-client-secret":         {"bitwarden", "bw_client"},
	"snowflake-programmatic-access-token": {"snowflake"},
	"digitalocean-spaces-secret-key":      {"spaces", "digitalocean"},
	"oci-api-signing-key-config":          {"fingerprint", "ocid1."},
}

type gapDet struct {
	p    p3
	pair func(src []byte, at int, secret string) string
}

// pspec finds one companion: the groups of the match nearest the secret.
type pspec struct {
	re   *regexp.Regexp
	skip []string // values that are never the companion (lower case)
}

// near: a companion that follows one of the key words (client_id: "…").
func near(kws []string, body string) *regexp.Regexp {
	alts := make([]string, len(kws))
	for i, k := range kws {
		alts[i] = regexp.QuoteMeta(k)
	}
	return regexp.MustCompile(`(?i:` + strings.Join(alts, "|") + `)(?:.|[\n\r]){0,40}?` + body)
}

// pairParts finds every companion in the source around the secret and
// returns them one per line; empty unless all are found.
func pairParts(specs ...pspec) func(src []byte, at int, secret string) string {
	return func(src []byte, at int, secret string) string {
		lo, hi := max(at-pairWindow, 0), min(at+pairWindow, len(src))
		if lo >= hi {
			return ""
		}
		win := src[lo:hi]
		var parts []string
		for _, sp := range specs {
			best, dist := "", -1
		next:
			for _, m := range sp.re.FindAllSubmatchIndex(win, -1) {
				var gs []string
				for g := 2; g+1 < len(m); g += 2 {
					if m[g] < 0 {
						continue next
					}
					v := string(win[m[g]:m[g+1]])
					if v == secret || strings.Contains(secret, v) {
						continue next
					}
					for _, s := range sp.skip {
						if strings.EqualFold(v, s) {
							continue next
						}
					}
					gs = append(gs, v)
				}
				if len(gs) == 0 {
					continue
				}
				dd := lo + m[2] - at
				if dd < 0 {
					dd = -dd
				}
				if dist < 0 || dd < dist {
					best, dist = strings.Join(gs, "\n"), dd
				}
			}
			if best == "" {
				return ""
			}
			parts = append(parts, best)
		}
		return strings.Join(parts, "\n")
	}
}

// label before a provider domain, not itself a sub-label (xy1.us-east-1.…)
func hostLabel(domain string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^A-Za-z0-9.\-])([A-Za-z0-9][A-Za-z0-9\-]{0,62})\.` + regexp.QuoteMeta(domain) + `\b`)
}

var (
	idKeys  = []string{"client_id", "clientid", "client-id", "clientId"}
	uuidGrp = `\b(` + uuidRe + `)\b`
)

// ociFingerprint: an API signing key fingerprint, 16 colon-separated hex
// bytes (the MD5 of the public key, as the Console shows it).
const ociFP = `[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){15}`

var (
	ociConfFP  = regexp.MustCompile(`(?mi)^[ \t]*fingerprint[ \t]*[=:][ \t]*["']?(` + ociFP + `)\b`)
	ociOCID    = regexp.MustCompile(`\bocid1\.(user|tenancy)\.oc[0-9]+\.[a-z0-9\-]*\.[a-z0-9]{20,}\b`)
	ociWholeFP = regexp.MustCompile(`^\s*(` + ociFP + `)\s*$`)
	ociRegion  = regexp.MustCompile(`(?mi)^[ \t]*region[ \t]*[=:][ \t]*["']?([a-z]{2,}-[a-z]+-[0-9]+)\b`)
)

// ociConfig matches the fingerprint of an OCI SDK/CLI config profile:
// in a whole config text it needs a user or tenancy OCID beside it; as a
// lone value its key must name the fingerprint and OCI.
func ociConfig(in Input) []Span {
	v := in.Value
	if strings.Contains(v, "ocid1.") {
		ids := ociOCID.FindAllStringSubmatch(v, -1)
		if len(ids) == 0 {
			return nil
		}
		var out []Span
		for _, m := range ociConfFP.FindAllStringSubmatchIndex(v, -1) {
			sp := Span{Start: m[2], End: m[3], Secret: v[m[2]:m[3]], Extra: map[string]string{}}
			for _, id := range ids {
				if sp.Extra["oci_"+id[1]] == "" {
					sp.Extra["oci_"+id[1]] = id[0]
				}
			}
			if r := ociRegion.FindStringSubmatch(v); r != nil {
				sp.Extra["oci_region"] = r[1]
			}
			out = append(out, sp)
		}
		return out
	}
	if !strings.Contains(strings.ToLower(in.Key), "fingerprint") || !ctxHas(in, []string{"oci", "oracle"}, nil) {
		return nil
	}
	if m := ociWholeFP.FindStringSubmatchIndex(v); m != nil {
		return []Span{{Start: m[2], End: m[3], Secret: v[m[2]:m[3]]}}
	}
	return nil
}

// keyed: the whole value matches core and the key names the provider
// (any of a, and of b when given) or one of the exact env names.
func keyed(core string, check func(string) bool, a, b, names []string) func(Input) []Span {
	re := regexp.MustCompile(`^\s*(?P<secret>` + core + `)\s*$`)
	return func(in Input) []Span {
		if !ctxHas(in, a, b) && (len(names) == 0 || !ctxHas(in, names, nil)) {
			return nil
		}
		var out []Span
		for _, sp := range regexSpans(re, in.Value) {
			if check == nil || check(sp.Secret) {
				out = append(out, sp)
			}
		}
		return out
	}
}

// spacesKeyed: a Spaces secret under a key naming Spaces or DigitalOcean
// and a secret (not "namespaces_secret").
var spacesMatch = keyed(`[A-Za-z0-9+/]{43}`, tokenBody, []string{"spaces", "digitalocean"}, []string{"secret"}, nil)

func spacesKeyed(in Input) []Span {
	c := in.context()
	if !strings.Contains(strings.ReplaceAll(c, "namespaces", ""), "spaces") && !strings.Contains(c, "digitalocean") {
		return nil
	}
	return spacesMatch(in)
}

func fingerprintOf(seed uint32) string {
	h := fake(seed, 32, aHex)
	var b strings.Builder
	for i := 0; i < 32; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

func gapIdentity() []gapDet {
	secretW := []string{"secret"}

	// IBM Cloud IAM API key: no documented shape (IBM validates a minimum
	// of 32 characters); gated on the key name.
	ibmKey := fake(7101, 44, aB64U)

	// OCI SDK/CLI config profile.
	ociFPex := fingerprintOf(7102)
	ociUser := "ocid1.user.oc1..aaaaaaaa" + fake(7103, 52, b32Low)
	ociTen := "ocid1.tenancy.oc1..aaaaaaaa" + fake(7104, 52, b32Low)
	ociJS := `var cfg="[DEFAULT]\nuser=` + ociUser + `\nfingerprint=` + ociFPex + `\nkey_file=~/.oci/oci_api_key.pem\ntenancy=` + ociTen + `\nregion=us-ashburn-1\n";`

	// Bitwarden Secrets Manager access token, per the documented example:
	// 0.<uuid>.<secret>:<base64 encryption key>
	bwsTok := "0." + uuidOf(7105) + "." + fake(7106, 30, aB62) + ":" + fake(7107, 22, aB62+"+/") + "=="
	bwSecret := fake(7108, 30, aB62)
	bwOrg := "organization." + uuidOf(7109)

	sfPAT := fake(7110, 36, aB64U) + "." + fake(7111, 120, aB64U)
	olSecret := fake(7112, 64, aHex)
	olID := fake(7113, 64, aHex)
	pingSecret := fake(7114, 64, aB64U)
	jamfSecret := fake(7115, 64, aB64U)
	duoSkey := fake(7116, 40, aB62)
	duoIkey := "DI" + fake(7117, 18, aUp)
	zoomSecret := fake(7118, 32, aB62)
	zoomID := fake(7119, 22, aB62)
	zoomAcct := fake(7120, 22, aB64U)
	doSecret := fake(7121, 43, aB62+"+/")
	doKey := "DO" + fake(7122, 18, aUp)

	return []gapDet{
		{p: p3{id: "ibm-cloud-api-key", name: "IBM Cloud IAM API key", kind: Secret, sev: Critical,
			match: keyed(`[A-Za-z0-9_\-]{32,64}`, tokenBody, []string{"ibm"}, []string{"apikey", "api_key", "api-key"},
				[]string{"ic_api_key", "iaas_classic_api_key", "bluemix_api_key"}),
			ex: ibmKey, js: `var IBMCLOUD_API_KEY="` + ibmKey + `";`,
			not: []string{`var api_key="` + ibmKey + `";`},
			src: "https://cloud.ibm.com/apidocs/iam-identity-token-api"}},

		{p: p3{id: "oci-api-signing-key-config", name: "Oracle Cloud (OCI) API signing key profile", kind: Review, sev: High,
			match: ociConfig, ex: ociFPex, js: ociJS,
			not:  []string{`var cfg="fingerprint=` + ociFPex + `\nhost=example\n";`},
			note: "an OCI config profile: the user and tenancy OCIDs and the fingerprint of an API signing key; the private key named by key_file (or found next to it) signs API calls as that user",
			src:  "https://docs.oracle.com/en-us/iaas/Content/API/Concepts/sdkconfig.htm", redact: [2]int{47, 0}}},

		{p: p3{id: "bitwarden-sm-access-token", name: "Bitwarden Secrets Manager access token", kind: Secret, sev: Critical,
			kw:   []string{"0."},
			core: `0\.` + uuidRe + `\.[A-Za-z0-9]{20,64}:[A-Za-z0-9+/]{20,88}={0,2}`,
			ex:   bwsTok, not: []string{"0." + uuidOf(7105) + ".notatoken"},
			note: "the token also carries the key that decrypts the machine account's secrets",
			src:  "https://bitwarden.com/help/access-tokens/", redact: [2]int{6, 0}}},

		{p: p3{id: "bitwarden-api-client-secret", name: "Bitwarden personal / organization API key client secret", kind: Secret, sev: High,
			match: keyed(`[A-Za-z0-9]{20,64}`, tokenBody, []string{"bitwarden"}, secretW, []string{"bw_clientsecret", "bw_client_secret"}),
			ex:    bwSecret, js: `var env={BW_CLIENTID:"` + bwOrg + `",BW_CLIENTSECRET:"` + bwSecret + `"};`,
			src: "https://bitwarden.com/help/personal-api-key/"},
			pair: pairParts(pspec{re: regexp.MustCompile(`\b((?:organization|user)\.` + uuidRe + `)\b`)})},

		{p: p3{id: "snowflake-programmatic-access-token", name: "Snowflake programmatic access token", kind: Secret, sev: Critical,
			match: keyed(`[A-Za-z0-9._\-]{40,1000}`, tokenish, []string{"snowflake"}, []string{"pat", "token", "programmatic"}, nil),
			ex:    sfPAT, js: `var cfg={account:"myorg-acct1.snowflakecomputing.com",snowflake_pat:"` + sfPAT + `"};`,
			src: "https://docs.snowflake.com/en/user-guide/programmatic-access-tokens"},
			pair: pairParts(pspec{re: hostLabel("snowflakecomputing.com"), skip: []string{"app", "www", "docs", "community", "status"}})},

		{p: p3{id: "onelogin-api-client-secret", name: "OneLogin API client secret", kind: Secret, sev: Critical,
			ctx: []string{"onelogin"}, ctx2: secretW, whole: true, core: `[A-Za-z0-9]{32,80}`, check: tokenBody,
			ex: olSecret, js: `var onelogin={subdomain_url:"https://acme.onelogin.com",client_id:"` + olID + `",onelogin_client_secret:"` + olSecret + `"};`,
			src: "https://developers.onelogin.com/api-docs/2/oauth20-tokens/generate-tokens-2"},
			pair: pairParts(
				pspec{re: hostLabel("onelogin.com"), skip: []string{"api", "us", "eu", "www", "app", "developers", "support"}},
				pspec{re: near(idKeys, `\b([A-Za-z0-9]{16,80})\b`)})},

		{p: p3{id: "pingone-worker-client-secret", name: "PingOne worker application client secret", kind: Secret, sev: Critical,
			ctx: []string{"pingone"}, ctx2: secretW, whole: true, core: `[A-Za-z0-9._~\-]{32,128}`, check: tokenBody,
			ex: pingSecret, js: `var pingone={auth_url:"https://auth.pingone.eu/` + uuidOf(7123) + `/as/token",client_id:"` + uuidOf(7124) + `",pingone_client_secret:"` + pingSecret + `"};`,
			src: "https://developer.pingidentity.com/pingone-api/auth/openid-connect-oauth-2/token/token-admin-app-client_credentials.html"},
			pair: pairParts(
				pspec{re: regexp.MustCompile(`\b(?:auth|api)\.pingone\.(com|eu|asia|ca)/(?:v1/environments/)?(` + uuidRe + `)\b`)},
				pspec{re: near(idKeys, uuidGrp)})},

		{p: p3{id: "jamf-pro-api-client-secret", name: "Jamf Pro API client secret", kind: Secret, sev: Critical,
			ctx: []string{"jamf"}, ctx2: secretW, whole: true, core: `[A-Za-z0-9_\-]{40,128}`, check: tokenBody,
			ex: jamfSecret, js: `var jamf={url:"https://acme.jamfcloud.com",client_id:"` + uuidOf(7125) + `",jamf_client_secret:"` + jamfSecret + `"};`,
			src: "https://developer.jamf.com/jamf-pro/docs/client-credentials"},
			pair: pairParts(
				pspec{re: hostLabel("jamfcloud.com"), skip: []string{"www", "status", "learn"}},
				pspec{re: near(idKeys, uuidGrp)})},

		{p: p3{id: "duo-api-secret-key", name: "Cisco Duo API secret key (skey)", kind: Secret, sev: Critical,
			ctx: []string{"duo", "skey"}, whole: true, core: `[A-Za-z0-9]{40}`, check: tokenBody,
			ex: duoSkey, js: `var duo={ikey:"` + duoIkey + `",skey:"` + duoSkey + `",host:"api-1a2b3c4d.duosecurity.com"};`,
			note: "with its integration key and API host it signs Auth or Admin API calls (Admin API: users, bypass codes, devices)",
			src:  "https://duo.com/docs/authapi"},
			pair: pairParts(
				pspec{re: regexp.MustCompile(`\bapi-([a-z0-9]{8})\.duosecurity\.com\b`)},
				pspec{re: regexp.MustCompile(`\b(DI[0-9A-Z]{18})\b`)})},

		{p: p3{id: "zoom-s2s-client-secret", name: "Zoom Server-to-Server OAuth client secret", kind: Secret, sev: High,
			ctx: []string{"zoom"}, ctx2: secretW, whole: true, core: `[A-Za-z0-9]{20,64}`, check: tokenBody,
			ex: zoomSecret, js: `var zoom={account_id:"` + zoomAcct + `",client_id:"` + zoomID + `",zoom_client_secret:"` + zoomSecret + `"};`,
			src: "https://developers.zoom.us/docs/internal-apps/s2s-oauth/"},
			pair: pairParts(
				pspec{re: near([]string{"account_id", "accountid", "account-id", "accountId"}, `\b([A-Za-z0-9_\-]{16,40})\b`)},
				pspec{re: near(idKeys, `\b([A-Za-z0-9_\-]{16,40})\b`)})},

		{p: p3{id: "digitalocean-spaces-secret-key", name: "DigitalOcean Spaces secret key", kind: Secret, sev: High,
			match: spacesKeyed,
			ex:    doSecret, js: `var cfg={endpoint:"https://nyc3.digitaloceanspaces.com",SPACES_KEY:"` + doKey + `",SPACES_SECRET:"` + doSecret + `"};`,
			not: []string{`var namespaces_secret="` + doSecret + `";`},
			src: "https://docs.digitalocean.com/products/spaces/how-to/manage-access/"},
			pair: pairParts(
				pspec{re: regexp.MustCompile(`\b([a-z]{3}[0-9])\.(?:cdn\.)?digitaloceanspaces\.com\b`)},
				pspec{re: regexp.MustCompile(`\b(DO[0-9A-Z]{18})\b`)})},
	}
}
